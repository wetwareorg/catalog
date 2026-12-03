"""Reference implementation of key-free `netmap/1` descriptors and bounded distributive grants."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Collection, Iterable, Mapping
from urllib.parse import urlsplit

from blake3 import blake3

import web1

FORMAT = "netmap/1"
TIERS = ("direct", "peer", "blind")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.:/-]{0,63}$")
BANNED_FIELDS = {"oidc", "email", "scim", "node_key", "key_expiry", "pq_proof", "sig", "deny"}
MAX_SCAN_DEPTH = 16
MAX_CANDIDATES = 256
MAX_PIN_BYTES = web1.MAX_BYTES
MAX_URL_LENGTH = 2048


class Refusal(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def b3(data: bytes) -> bytes:
    return blake3(data).digest()


def canonical_bytes(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def is_https_url(raw: object) -> bool:
    if not isinstance(raw, str) or not raw or len(raw) > MAX_URL_LENGTH:
        return False
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return False
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return False
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    return True


def _scan_banned_fields(value: object, depth: int = 0) -> None:
    if depth > MAX_SCAN_DEPTH:
        raise Refusal("bad_netmap")
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and key in BANNED_FIELDS:
                raise Refusal("forbidden_field")
            _scan_banned_fields(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _scan_banned_fields(item, depth + 1)


def validate_netmap(doc: object) -> dict:
    """Validate closed key-free `netmap/1` descriptor (zero identity/expiry/deny fields)."""
    if not isinstance(doc, dict):
        raise Refusal("bad_netmap")
    _scan_banned_fields(doc)
    expected = {"format", "mirrors", "relays", "via_groups", "candidate_pins"}
    if set(doc.keys()) != expected:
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
        if not is_https_url(m["url"]):
            raise Refusal("bad_netmap")
        if m["tier"] not in TIERS:
            raise Refusal("bad_netmap")
        seen_ids.add(m["id"])
    relays = doc["relays"]
    if not isinstance(relays, list):
        raise Refusal("bad_netmap")
    seen_relay_ids: set[str] = set()
    for r in relays:
        if not isinstance(r, dict) or set(r.keys()) != {"id", "url", "tier"}:
            raise Refusal("bad_netmap")
        if not isinstance(r["id"], str) or not ID_RE.fullmatch(r["id"]) or r["id"] in seen_relay_ids:
            raise Refusal("bad_netmap")
        if not is_https_url(r["url"]):
            raise Refusal("bad_netmap")
        if r["tier"] not in ("peer", "blind"):
            raise Refusal("bad_netmap")
        seen_relay_ids.add(r["id"])
    via_groups = doc["via_groups"]
    if not isinstance(via_groups, dict):
        raise Refusal("bad_netmap")
    for name, members in via_groups.items():
        if not isinstance(name, str) or not ID_RE.fullmatch(name):
            raise Refusal("bad_netmap")
        if (
            not isinstance(members, list)
            or not members
            or len(set(members)) != len(members)
            or any(not isinstance(x, str) or x not in seen_ids for x in members)
        ):
            raise Refusal("bad_netmap")
    pins = doc["candidate_pins"]
    if (
        not isinstance(pins, list)
        or len(pins) > MAX_CANDIDATES
        or len(set(pins)) != len(pins)
        or any(not isinstance(p, str) or not HEX64.fullmatch(p) for p in pins)
    ):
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
    relays = [r for r in doc["relays"] if r["id"] in kept]
    via_groups = {
        name: [mid for mid in members if mid in kept]
        for name, members in doc["via_groups"].items()
    }
    via_groups = {name: members for name, members in via_groups.items() if members}
    return {
        "format": FORMAT,
        "mirrors": mirrors,
        "relays": relays,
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
    """Every required `via` group must have at least one observed independent mirror (fail closed if empty)."""
    if not required_groups:
        return False
    obs = set(observed_mirrors)
    return all(bool(members) and any(mid in obs for mid in members) for members in required_groups.values())


def url_origin(url: str) -> str:
    if not is_https_url(url):
        raise Refusal("bad_netmap")
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    port = parsed.port or 443
    return f"https://{host}:{port}"


def admits_independent_origins(
    mirror_urls: Mapping[str, str],
    observed_mirrors: Collection[str],
    min_independent_paths: int = 2,
) -> bool:
    """Require at least `min_independent_paths` distinct HTTPS origins among observed witnesses."""
    if isinstance(min_independent_paths, bool) or min_independent_paths < 1:
        return False
    origins = {
        url_origin(mirror_urls[mid])
        for mid in observed_mirrors
        if mid in mirror_urls and is_https_url(mirror_urls[mid])
    }
    return len(origins) >= min_independent_paths


class LocalPinRegistry:
    """TKA-class split: untrusted discovery candidates never auto-enroll into active receiver pins."""

    def __init__(self, initial_pins: Mapping[str, bytes] | None = None) -> None:
        self._candidates: dict[str, bytes | None] = {}
        self._active_pins: dict[str, bytes] = {}
        if initial_pins is not None:
            for digest_hex, blob in initial_pins.items():
                self.admit_local_pin(digest_hex, blob)

    @property
    def candidates(self) -> frozenset[str]:
        return frozenset(self._candidates)

    @property
    def active_pins(self) -> Mapping[str, bytes]:
        return dict(self._active_pins)

    def advertise_candidate(self, digest_hex: str, blob: bytes | None = None) -> None:
        if not isinstance(digest_hex, str) or not HEX64.fullmatch(digest_hex):
            raise Refusal("bad_netmap")
        if blob is not None:
            if not isinstance(blob, (bytes, bytearray)):
                raise Refusal("bad_weight")
            raw = bytes(blob)
            if len(raw) > MAX_PIN_BYTES:
                raise Refusal("too_large")
            if hashlib.sha256(raw).hexdigest() != digest_hex:
                raise Refusal("root_mismatch")
        else:
            raw = None
        if digest_hex not in self._candidates and len(self._candidates) >= MAX_CANDIDATES:
            raise Refusal("too_large")
        self._candidates[digest_hex] = raw

    def admit_local_pin(self, digest_hex: str, blob: bytes) -> None:
        if not isinstance(digest_hex, str) or not HEX64.fullmatch(digest_hex):
            raise Refusal("bad_netmap")
        if not isinstance(blob, (bytes, bytearray)):
            raise Refusal("bad_weight")
        raw = bytes(blob)
        if len(raw) > MAX_PIN_BYTES:
            raise Refusal("too_large")
        if hashlib.sha256(raw).hexdigest() != digest_hex:
            raise Refusal("root_mismatch")
        try:
            web1.unpack(raw)
        except web1.WebRefusal as error:
            raise Refusal("bad_weight") from error
        self._active_pins[digest_hex] = raw
