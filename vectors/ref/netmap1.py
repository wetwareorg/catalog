"""Reference implementation of key-free `netmap/1` descriptors and bounded distributive grants."""

from __future__ import annotations

import json
import re
from typing import Collection, Iterable, Mapping

from blake3 import blake3

FORMAT = "netmap/1"
TIERS = ("direct", "peer", "blind")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
URI_RE = re.compile(r"^(?:https?|wss?)://[^\s]+$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.:/-]{0,63}$")
BANNED_FIELDS = {"oidc", "email", "scim", "node_key", "key_expiry", "pq_proof", "sig", "deny"}


class Refusal(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def b3(data: bytes) -> bytes:
    return blake3(data).digest()


def canonical_bytes(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def validate_netmap(doc: object) -> dict:
    """Validate closed key-free `netmap/1` descriptor (zero identity/expiry/deny fields)."""
    if not isinstance(doc, dict):
        raise Refusal("bad_netmap")
    expected = {"format", "mirrors", "relays", "via_groups", "candidate_pins"}
    if set(doc.keys()) != expected:
        if set(doc.keys()) & BANNED_FIELDS:
            raise Refusal("forbidden_field")
        raise Refusal("bad_netmap")
    if doc["format"] != FORMAT:
        raise Refusal("bad_netmap")
    mirrors = doc["mirrors"]
    if not isinstance(mirrors, list) or not mirrors:
        raise Refusal("bad_netmap")
    seen_ids: set[str] = set()
    for m in mirrors:
        if not isinstance(m, dict) or set(m.keys()) != {"id", "url", "tier"}:
            raise Refusal("bad_netmap")
        if not isinstance(m["id"], str) or not ID_RE.fullmatch(m["id"]) or m["id"] in seen_ids:
            raise Refusal("bad_netmap")
        if not isinstance(m["url"], str) or not URI_RE.fullmatch(m["url"]):
            raise Refusal("bad_netmap")
        if m["tier"] not in TIERS:
            raise Refusal("bad_netmap")
        seen_ids.add(m["id"])
    relays = doc["relays"]
    if not isinstance(relays, list):
        raise Refusal("bad_netmap")
    for r in relays:
        if not isinstance(r, dict) or set(r.keys()) != {"id", "url", "tier"}:
            raise Refusal("bad_netmap")
        if not isinstance(r["id"], str) or not ID_RE.fullmatch(r["id"]):
            raise Refusal("bad_netmap")
        if not isinstance(r["url"], str) or not URI_RE.fullmatch(r["url"]):
            raise Refusal("bad_netmap")
        if r["tier"] not in ("peer", "blind"):
            raise Refusal("bad_netmap")
    via_groups = doc["via_groups"]
    if not isinstance(via_groups, dict):
        raise Refusal("bad_netmap")
    for name, members in via_groups.items():
        if not isinstance(name, str) or not ID_RE.fullmatch(name):
            raise Refusal("bad_netmap")
        if not isinstance(members, list) or not members or any(x not in seen_ids for x in members):
            raise Refusal("bad_netmap")
    pins = doc["candidate_pins"]
    if not isinstance(pins, list) or any(not isinstance(p, str) or not HEX64.fullmatch(p) for p in pins):
        raise Refusal("bad_netmap")
    return doc


def netmap_id(doc: dict) -> bytes:
    validate_netmap(doc)
    return b3(b"netmap/1\0" + canonical_bytes(doc))


def project_netmap(doc: dict, allowed_mirrors: Collection[str]) -> dict:
    """Presheaf restriction functor pi_v: G -> G[N(v)] projecting a peer's local view."""
    validate_netmap(doc)
    allowed = set(allowed_mirrors)
    mirrors = [m for m in doc["mirrors"] if m["id"] in allowed]
    if not mirrors:
        raise Refusal("empty_projection")
    kept = {m["id"] for m in mirrors}
    via_groups = {
        name: [mid for mid in members if mid in kept]
        for name, members in doc["via_groups"].items()
    }
    via_groups = {name: members for name, members in via_groups.items() if members}
    return {
        "format": FORMAT,
        "mirrors": mirrors,
        "relays": list(doc["relays"]),
        "via_groups": via_groups,
        "candidate_pins": list(doc["candidate_pins"]),
    }


def grant_join(*grants: Iterable[str]) -> frozenset[str]:
    """Deny-by-default additive allow-only grant join (∪, zero `deny` rules)."""
    out: set[str] = set()
    for g in grants:
        out.update(g)
    return frozenset(out)


def grant_meet(capabilities: Iterable[str], membrane: Iterable[str]) -> frozenset[str]:
    """P16 meet attenuation (∩): delegation can only narrow."""
    return frozenset(capabilities) & frozenset(membrane)


def admits_via(required_groups: Mapping[str, list[str]] | dict[str, list[str]], observed_mirrors: Collection[str]) -> bool:
    """Every required `via` group must have at least one observed independent mirror."""
    obs = set(observed_mirrors)
    return all(any(mid in obs for mid in members) for members in required_groups.values())
