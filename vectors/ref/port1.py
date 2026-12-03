"""Reference implementation of flat port1 edges and receiver-side `web1` Q30 replay."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Callable, Collection, Mapping

import web1

COMBINE_NONE = 0
COMBINE_ID = 1
COMBINE_CAT = 2
COMBINE_MAX = 3
VALID_COMBINES = (COMBINE_NONE, COMBINE_ID, COMBINE_CAT, COMBINE_MAX)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def lp32(values: list[bytes]) -> bytes:
    if len(values) > 0xFFFFFFFF or any(not isinstance(value, bytes) or len(value) != 32 for value in values):
        raise ValueError("lp32 requires a u32 count of 32-byte values")
    return len(values).to_bytes(4, "big") + b"".join(values)


@dataclass(frozen=True)
class Edge:
    src: bytes
    dst: bytes
    out: bytes
    iface: bytes
    combine: int

    def __post_init__(self) -> None:
        if any(not isinstance(value, bytes) or len(value) != 32 for value in (self.src, self.dst, self.out, self.iface)):
            raise ValueError("edge hashes must be 32 bytes")
        if isinstance(self.combine, bool) or self.combine not in VALID_COMBINES:
            raise ValueError("invalid combine value")

    def encode(self) -> bytes:
        return self.src + self.dst + self.out + self.iface + bytes((self.combine,))

    @property
    def id(self) -> bytes:
        return sha256(b"port1\0" + self.encode())


class Refusal(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def make_edge(src: bytes, iface: bytes, combine: int, levels: bytes) -> Edge:
    out = sha256(levels)
    dst = sha256(b"port1\0" + src + iface + bytes((combine,)) + out)
    return Edge(src, dst, out, iface, combine)


def join_edges(*sets: set[bytes] | frozenset[bytes]) -> frozenset[bytes]:
    result: set[bytes] = set()
    for edges in sets:
        result.update(edges)
    return frozenset(result)


def verify_pin_unpacked(iface: bytes, pins: Mapping[bytes, bytes]) -> tuple[bytes, dict]:
    """Resolve and canonically unpack a receiver-pinned `web1` shallow network.

    The SHA-256 `iface` digest is a cache key; canonical `web1` parsing and local
    Q30 evaluation are the post-quantum check. Non-`web1` pins refuse `bad_weight`.
    """
    if iface not in pins:
        raise Refusal("unpinned")
    pin_blob = pins[iface]
    if not isinstance(pin_blob, (bytes, bytearray)):
        raise Refusal("bad_weight")
    raw_blob = bytes(pin_blob)
    if sha256(raw_blob) != iface:
        raise Refusal("root_mismatch")
    try:
        unpacked = web1.unpack(raw_blob)
    except web1.WebRefusal as error:
        raise Refusal("bad_weight") from error
    return raw_blob, unpacked


def verify_pin(iface: bytes, pins: Mapping[bytes, bytes]) -> bytes:
    """Resolve and canonically unpack a receiver-pinned `web1` shallow network."""
    pin_blob, _ = verify_pin_unpacked(iface, pins)
    return pin_blob


def verify_edge(edge: Edge, levels: bytes) -> None:
    if sha256(levels) != edge.out:
        raise Refusal("mismatch")
    expected_dst = sha256(
        b"port1\0" + edge.src + edge.iface + bytes((edge.combine,)) + edge.out
    )
    if expected_dst != edge.dst:
        raise Refusal("bad_head")


def _prepare_cut(
    edges: list[Edge],
    pins: Mapping[bytes, bytes],
    attached_weights: Mapping[bytes, bytes] | None = None,
    expected_combine: int | None = None,
    trust_cone: Collection[bytes] | None = None,
    identify: Callable[[Edge], bytes] | None = None,
    require_trust_cone_for_max: bool = True,
) -> tuple[list[tuple[bytes, Edge]], int, bytes, dict]:
    if not edges:
        raise Refusal("no_head")
    id_fn = (lambda edge: edge.id) if identify is None else identify
    unique: dict[bytes, Edge] = {}
    for edge in edges:
        key = id_fn(edge)
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("port edge id must be 32 bytes")
        prior = unique.get(key)
        if prior is not None and prior != edge:
            raise Refusal("collision")
        unique[key] = edge
    ordered = [(key, unique[key]) for key in sorted(unique)]
    first = ordered[0][1]
    combine = first.combine if expected_combine is None else expected_combine
    if isinstance(combine, bool) or combine not in VALID_COMBINES:
        raise Refusal("combine_conflict")
    if any(edge.combine != combine for _, edge in ordered):
        raise Refusal("combine_conflict")
    if any(edge.iface != first.iface for _, edge in ordered):
        raise Refusal("root_mismatch")
    for key, edge in ordered:
        if attached_weights is not None and key in attached_weights:
            if sha256(attached_weights[key]) != edge.iface:
                raise Refusal("root_mismatch")
    pin_blob, unpacked = verify_pin_unpacked(first.iface, pins)
    if combine == COMBINE_MAX and trust_cone is None and require_trust_cone_for_max:
        raise Refusal("unpinned")
    if trust_cone is not None:
        cone = set(trust_cone)
        if any(edge.src not in cone for _, edge in ordered):
            raise Refusal("unpinned")
    if combine in (COMBINE_NONE, COMBINE_ID) and len(ordered) > 1:
        raise Refusal("no_head")
    return ordered, combine, pin_blob, unpacked


def _finalize_cut(ordered: list[tuple[bytes, Edge]], combine: int, edge_levels: list[bytes]) -> tuple[bytes, bytes]:
    if combine in (COMBINE_NONE, COMBINE_ID):
        joined_levels = edge_levels[0]
    elif combine == COMBINE_CAT:
        joined_levels = b"".join(edge_levels)
    else:
        lengths = {len(levels) for levels in edge_levels}
        if len(lengths) != 1:
            raise Refusal("mismatch")
        joined_levels = bytes(
            max(values) for values in zip(*edge_levels, strict=True)
        )

    head = sha256(
        b"port1-join\0"
        + bytes((combine,))
        + lp32([key for key, _ in ordered])
        + sha256(joined_levels)
    )
    return head, joined_levels


def join_cut(
    edges: list[Edge],
    levels_by_id: Mapping[bytes, bytes],
    pins: Mapping[bytes, bytes],
    attached_weights: Mapping[bytes, bytes] | None = None,
    expected_combine: int | None = None,
    trust_cone: Collection[bytes] | None = None,
    *,
    identify: Callable[[Edge], bytes] | None = None,
    require_trust_cone_for_max: bool = True,
) -> tuple[bytes, bytes]:
    ordered, combine, _, _ = _prepare_cut(
        edges,
        pins,
        attached_weights=attached_weights,
        expected_combine=expected_combine,
        trust_cone=trust_cone,
        identify=identify,
        require_trust_cone_for_max=require_trust_cone_for_max,
    )
    edge_levels: list[bytes] = []
    for key, edge in ordered:
        levels = levels_by_id.get(key)
        if levels is None:
            raise Refusal("mismatch")
        verify_edge(edge, levels)
        edge_levels.append(levels)
    return _finalize_cut(ordered, combine, edge_levels)


def replay_cut(
    edges: list[Edge],
    src_levels_by_id: Mapping[bytes, bytes],
    pins: Mapping[bytes, bytes],
    expected_combine: int,
    attached_weights: Mapping[bytes, bytes] | None = None,
    trust_cone: Collection[bytes] | None = None,
    *,
    identify: Callable[[Edge], bytes] | None = None,
    require_trust_cone_for_max: bool = True,
) -> tuple[bytes, bytes]:
    """Evaluate the receiver-pinned `web1` stage via Q30 `exact_forward` and join."""
    ordered, combine, _, unpacked = _prepare_cut(
        edges,
        pins,
        attached_weights=attached_weights,
        expected_combine=expected_combine,
        trust_cone=trust_cone,
        identify=identify,
        require_trust_cone_for_max=require_trust_cone_for_max,
    )
    edge_levels: list[bytes] = []
    for key, edge in ordered:
        src_levels = src_levels_by_id.get(key)
        if src_levels is None:
            src_levels = src_levels_by_id.get(edge.src)
        if src_levels is None:
            raise Refusal("mismatch")
        try:
            levels = web1.apply_stage_unpacked(unpacked, src_levels)
        except web1.WebRefusal as error:
            raise Refusal("mismatch") from error
        verify_edge(edge, levels)
        edge_levels.append(levels)
    return _finalize_cut(ordered, combine, edge_levels)
