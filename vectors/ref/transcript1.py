"""Reference builder and auditor for git1-transcript/1."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import bit1
import git1

FORMAT = "git1-transcript/1"
TOP_FIELDS = {"format", "catalog", "scope", "min_bits", "mirrors", "events"}
APPEND_FIELDS = {
    "kind", "mirror", "challenge", "stamp", "delta",
    "previous_root", "delta_root", "root", "step",
}
SYNC_FIELDS = {"kind", "from", "to", "previous_root", "root"}
REFUSE_FIELDS = APPEND_FIELDS | {"code"}
SCOPE_RE = re.compile(r"^[a-z0-9_.:/-]{1,64}$")
MIRROR_RE = re.compile(r"^[A-Z][A-Za-z0-9_-]{0,63}$")
HEX32_RE = re.compile(r"^[0-9a-f]{64}$")


class AuditError(ValueError):
    def __init__(self, event_index: int, code: str):
        self.event_index = event_index
        self.code = code
        super().__init__(f"event {event_index}: {code}")


def canonical_json(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()


def _hex(value: bytes) -> str:
    return value.hex()


def graph_json(graph: git1.Graph) -> dict[str, Any]:
    return {
        "vertices": [
            {
                "id": vertex.id,
                "rank": vertex.rank,
                "payload": vertex.payload.hex(),
                "vid": vertex.vid().hex(),
            }
            for vertex in graph.vertices
        ],
        "edges": [
            {
                "eid": edge.eid().hex(),
                "label": edge.label,
                "proof": edge.proof.hex(),
                "src": [{"vid": ref.vid.hex(), "rank": ref.rank} for ref in edge.src],
                "tgt": [{"vid": ref.vid.hex(), "rank": ref.rank} for ref in edge.tgt],
            }
            for edge in graph.edges
        ],
    }


def graph_from_json(value: object) -> git1.Graph:
    if not isinstance(value, dict) or set(value) != {"vertices", "edges"}:
        raise ValueError("bad_surface")
    if not isinstance(value["vertices"], list) or not isinstance(value["edges"], list):
        raise ValueError("bad_surface")
    vertices: list[git1.Vertex] = []
    for item in value["vertices"]:
        if not isinstance(item, dict) or set(item) != {"id", "rank", "payload", "vid"}:
            raise ValueError("bad_surface")
        if not isinstance(item["payload"], str) or not HEX32_RE.fullmatch(item["payload"]):
            raise ValueError("bad_surface")
        if not isinstance(item["vid"], str) or not HEX32_RE.fullmatch(item["vid"]):
            raise ValueError("bad_surface")
        vertex = git1.Vertex(item["id"], item["rank"], bytes.fromhex(item["payload"]))
        if vertex.vid().hex() != item["vid"]:
            raise ValueError("bad_surface")
        vertices.append(vertex)
    edges: list[git1.Edge] = []
    for item in value["edges"]:
        if not isinstance(item, dict) or set(item) != {"eid", "label", "proof", "src", "tgt"}:
            raise ValueError("bad_surface")
        if not isinstance(item["eid"], str) or not HEX32_RE.fullmatch(item["eid"]):
            raise ValueError("bad_surface")
        if not isinstance(item["proof"], str) or not HEX32_RE.fullmatch(item["proof"]):
            raise ValueError("bad_surface")
        refs: list[tuple[git1.Ref, ...]] = []
        for field in ("src", "tgt"):
            values = item[field]
            if not isinstance(values, list):
                raise ValueError("bad_surface")
            parsed_refs = []
            for ref in values:
                if not isinstance(ref, dict) or set(ref) != {"vid", "rank"}:
                    raise ValueError("bad_surface")
                if not isinstance(ref["vid"], str) or not HEX32_RE.fullmatch(ref["vid"]):
                    raise ValueError("bad_surface")
                parsed_refs.append(git1.Ref(bytes.fromhex(ref["vid"]), ref["rank"]))
            refs.append(tuple(parsed_refs))
            if len(refs[-1]) != len(values):
                raise ValueError("bad_surface")
        edge = git1.Edge(item["label"], refs[0], refs[1], bytes.fromhex(item["proof"]))
        if edge.eid().hex() != item["eid"]:
            raise ValueError("bad_surface")
        edges.append(edge)
    return git1.Graph(tuple(vertices), tuple(edges))


def _root(value: git1.Graph) -> str:
    return git1.root(value).hex()


def _validate_shape(value: object) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != TOP_FIELDS:
        raise ValueError("bad_stamp")
    if value.get("format") != FORMAT:
        raise ValueError("bad_stamp")
    if not isinstance(value.get("catalog"), str) or not re.fullmatch(r"[0-9a-f]{40}", value["catalog"]):
        raise ValueError("bad_stamp")
    if not isinstance(value.get("scope"), str) or not SCOPE_RE.fullmatch(value["scope"]):
        raise ValueError("bad_stamp")
    if isinstance(value.get("min_bits"), bool) or not isinstance(value.get("min_bits"), int) or not 0 <= value["min_bits"] <= 255:
        raise ValueError("bad_stamp")
    mirrors = value.get("mirrors")
    if not isinstance(mirrors, dict) or len(mirrors) < 2:
        raise ValueError("bad_stamp")
    for name, root in mirrors.items():
        if (
            not isinstance(name, str)
            or not MIRROR_RE.fullmatch(name)
            or not isinstance(root, str)
            or not HEX32_RE.fullmatch(root)
        ):
            raise ValueError("bad_stamp")
    if not isinstance(value.get("events"), list):
        raise ValueError("bad_stamp")
    return value


def _event_code(
    event: dict[str, Any],
    state: git1.Graph,
    scope: str,
    minimum: int,
    seen: set[bytes],
) -> tuple[str | None, git1.Graph | None]:
    try:
        delta = graph_from_json(event["delta"])
        joined = git1.join_validated(state, delta)
    except git1.Refusal as refusal:
        return refusal.code, None
    except (KeyError, TypeError, ValueError):
        return "bad_stamp", None

    try:
        previous_root = _root(state)
        delta_root = _root(delta)
        joined_root = _root(joined)
        if event["previous_root"] != previous_root or event["delta_root"] != delta_root or event["root"] != joined_root:
            return "root_mismatch", None
        if event["step"] != git1.step(state, delta).hex():
            return "bad_head", None
    except (KeyError, TypeError, ValueError):
        return "bad_head", None

    try:
        challenge = bytes.fromhex(event["challenge"])
        stamp = event["stamp"]
        if not isinstance(stamp, dict):
            return "bad_stamp", None
        if stamp.get("scope") != scope or stamp.get("payload") != delta_root or stamp.get("challenge") != event["challenge"]:
            return "stamp_mismatch", None
        code = bit1.verify(stamp, minimum, {challenge}, seen)
    except (KeyError, TypeError, ValueError):
        return "bad_stamp", None
    return (code, None) if code else (None, joined)


def audit(value: object, *, require_canonical: bool = False, raw: bytes | None = None) -> dict[str, git1.Graph]:
    transcript = _validate_shape(value)
    if require_canonical and (raw is None or canonical_json(transcript) != raw):
        raise AuditError(-1, "bad_stamp")

    states = {name: git1.Graph() for name in transcript["mirrors"]}
    seen: set[bytes] = set()
    for index, event in enumerate(transcript["events"]):
        if not isinstance(event, dict):
            raise AuditError(index, "bad_stamp")
        kind = event.get("kind")
        if kind in ("append", "refuse"):
            expected_fields = APPEND_FIELDS if kind == "append" else REFUSE_FIELDS
            if set(event) != expected_fields:
                raise AuditError(index, "bad_stamp")
            mirror = event.get("mirror")
            if not isinstance(mirror, str) or mirror not in states:
                raise AuditError(index, "bad_stamp")
            challenge_text = event.get("challenge")
            if not isinstance(challenge_text, str) or not HEX32_RE.fullmatch(challenge_text):
                raise AuditError(index, "bad_stamp")
            challenge = bytes.fromhex(challenge_text)
            state = states[mirror]
            actual, joined = _event_code(
                event, state, transcript["scope"], transcript["min_bits"], seen
            )
            if kind == "append":
                if actual:
                    raise AuditError(index, actual)
                states[mirror] = joined
            else:
                claimed = event.get("code")
                if actual is None or actual != claimed:
                    raise AuditError(index, actual or "bad_stamp")
            seen.add(challenge)
        elif kind == "sync":
            if (
                set(event) != SYNC_FIELDS
                or not isinstance(event.get("from"), str)
                or not isinstance(event.get("to"), str)
                or event["from"] not in states
                or event["to"] not in states
            ):
                raise AuditError(index, "bad_stamp")
            destination = states[event["to"]]
            if event.get("previous_root") != _root(destination):
                raise AuditError(index, "root_mismatch")
            try:
                joined = git1.join_validated(destination, states[event["from"]])
            except git1.Refusal as refusal:
                raise AuditError(index, refusal.code) from refusal
            if event.get("root") != _root(joined):
                raise AuditError(index, "root_mismatch")
            states[event["to"]] = joined
        else:
            raise AuditError(index, "bad_stamp")

    final_roots = {name: _root(graph) for name, graph in states.items()}
    if final_roots != transcript["mirrors"]:
        raise AuditError(len(transcript["events"]), "bad_head")
    if len(set(final_roots.values())) != 1:
        raise AuditError(len(transcript["events"]), "mismatch")
    return states


def audit_file(path: Path) -> dict[str, git1.Graph]:
    raw = path.read_bytes()
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as error:
        raise AuditError(-1, "bad_stamp") from error
    return audit(value, require_canonical=True, raw=raw)


def _make_delta(prefix: str, payload_byte: int) -> git1.Graph:
    first = git1.Vertex(f"{prefix}:0", 0, bytes([payload_byte]) * 32)
    second = git1.Vertex(f"{prefix}:1", 1, bytes([payload_byte + 1]) * 32)
    refs = (git1.Ref(first.vid(), 0),)
    target = (git1.Ref(second.vid(), 1),)
    edge = git1.Edge(f"{prefix}:edge", refs, target, bytes([payload_byte + 2]) * 32)
    return git1.Graph((first, second), (edge,))


def _append(
    mirror: str,
    state: git1.Graph,
    delta: git1.Graph,
    scope: str,
    challenge: bytes,
    minimum: int,
) -> dict[str, Any]:
    joined = git1.join_validated(state, delta)
    delta_root = _root(delta)
    return {
        "kind": "append",
        "mirror": mirror,
        "challenge": challenge.hex(),
        "stamp": bit1.mint(scope, bytes.fromhex(delta_root), challenge, minimum),
        "delta": graph_json(delta),
        "previous_root": _root(state),
        "delta_root": delta_root,
        "root": _root(joined),
        "step": git1.step(state, delta).hex(),
    }


def valid_fixture() -> dict[str, Any]:
    scope, minimum = "transcript.demo", 8
    delta_a, delta_b = _make_delta("A", 0x10), _make_delta("B", 0x20)
    empty = git1.Graph()
    challenge_a, challenge_b = bytes.fromhex("a1" * 32), bytes.fromhex("b2" * 32)
    append_a = _append("A", empty, delta_a, scope, challenge_a, minimum)
    append_b = _append("B", empty, delta_b, scope, challenge_b, minimum)
    state_a = delta_a
    stale = _append("A", state_a, delta_a, scope, challenge_a, minimum)
    stale["kind"] = "refuse"
    stale["code"] = "stale_challenge"
    joined_b = git1.join_validated(delta_b, state_a)
    sync_ab = {
        "kind": "sync", "from": "A", "to": "B",
        "previous_root": _root(delta_b), "root": _root(joined_b),
    }
    joined_a = git1.join_validated(delta_a, joined_b)
    sync_ba = {
        "kind": "sync", "from": "B", "to": "A",
        "previous_root": _root(delta_a), "root": _root(joined_a),
    }
    final_root = _root(joined_a)
    return {
        "format": FORMAT,
        "catalog": "cebd9f8fd0174d368ae644d744f639f025dad0d6",
        "scope": scope,
        "min_bits": minimum,
        "mirrors": {"A": final_root, "B": final_root},
        "events": [append_a, append_b, stale, sync_ab, sync_ba],
    }


def fixtures() -> dict[str, Any]:
    valid = valid_fixture()
    negatives: dict[str, tuple[dict[str, Any], str]] = {}

    value = copy.deepcopy(valid)
    value["events"][0]["previous_root"] = "00" * 32
    negatives["wrong-previous-root"] = (value, "root_mismatch")

    value = copy.deepcopy(valid)
    value["events"][0]["root"] = "00" * 32
    negatives["wrong-root"] = (value, "root_mismatch")

    value = copy.deepcopy(valid)
    step = value["events"][0]["step"]
    value["events"][0]["step"] = step[:214] + ("00" if step[-2:] != "00" else "01")
    negatives["wrong-step"] = (value, "bad_head")

    value = copy.deepcopy(valid)
    value["events"][0]["stamp"]["payload"] = "00" * 32
    negatives["payload-mismatch"] = (value, "stamp_mismatch")

    value = copy.deepcopy(valid)
    value["events"][1]["challenge"] = value["events"][0]["challenge"]
    value["events"][1]["stamp"] = bit1.mint(
        value["scope"],
        bytes.fromhex(value["events"][1]["delta_root"]),
        bytes.fromhex(value["events"][1]["challenge"]),
        value["min_bits"],
    )
    negatives["reused-challenge"] = (value, "stale_challenge")

    value = copy.deepcopy(valid)
    value["events"][0]["stamp"]["bits"] = value["min_bits"] - 1
    negatives["weak-stamp"] = (value, "weak_stamp")

    value = copy.deepcopy(valid)
    value["events"][3]["root"] = "00" * 32
    negatives["wrong-sync-root"] = (value, "root_mismatch")

    value = copy.deepcopy(valid)
    value["events"] = value["events"][:-1]
    final_a = _root(_make_delta("A", 0x10))
    full = git1.join_validated(_make_delta("B", 0x20), _make_delta("A", 0x10))
    value["mirrors"] = {"A": final_a, "B": _root(full)}
    negatives["not-converged"] = (value, "mismatch")

    value = copy.deepcopy(valid)
    value["events"][2]["code"] = "weak_stamp"
    negatives["wrong-refuse-code"] = (value, "stale_challenge")

    return {"valid": valid, "negatives": negatives}


def render_fixtures(root: Path) -> dict[Path, bytes]:
    data = fixtures()
    output = {root / "valid.json": canonical_json(data["valid"])}
    expected: dict[str, str] = {}
    for name, (value, code) in data["negatives"].items():
        path = root / f"negative-{name}.json"
        output[path] = canonical_json(value)
        expected[path.name] = code
    output[root / "expected.json"] = canonical_json(expected)
    return output
