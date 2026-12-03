"""Reference implementation of flat port1 edges and receiver-side `web1` Q30 replay."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Collection, Mapping

import web1

COMBINE_NONE = 0
COMBINE_ID = 1
COMBINE_CAT = 2
COMBINE_MAX = 3


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def lp32(values: list[bytes]) -> bytes:
    if len(values) > 0xFFFFFFFF or any(len(value) != 32 for value in values):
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
        if any(len(value) != 32 for value in (self.src, self.dst, self.out, self.iface)):
            raise ValueError("edge hashes must be 32 bytes")
        if self.combine not in (COMBINE_NONE, COMBINE_ID, COMBINE_CAT, COMBINE_MAX):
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


def verify_pin(iface: bytes, pins: Mapping[bytes, bytes]) -> bytes:
    """Resolve and canonically unpack a receiver-pinned `web1` shallow network.

    The SHA-256 `iface` digest is a cache key; canonical `web1` parsing and local
    Q30 evaluation are the post-quantum check. Non-`web1` pins refuse `bad_weight`.
    """
    if iface not in pins:
        raise Refusal("unpinned")
    pin_blob = pins[iface]
    if sha256(pin_blob) != iface:
        raise Refusal("root_mismatch")
    try:
        web1.unpack(pin_blob)
    except web1.WebRefusal as error:
        raise Refusal("bad_weight") from error
    return pin_blob


def verify_edge(edge: Edge, levels: bytes) -> None:
    if sha256(levels) != edge.out:
        raise Refusal("mismatch")
    expected_dst = sha256(
        b"port1\0" + edge.src + edge.iface + bytes((edge.combine,)) + edge.out
    )
    if expected_dst != edge.dst:
        raise Refusal("bad_head")


def join_cut(
    edges: list[Edge],
    levels_by_id: Mapping[bytes, bytes],
    pins: Mapping[bytes, bytes],
    attached_weights: Mapping[bytes, bytes] | None = None,
    expected_combine: int | None = None,
    trust_cone: Collection[bytes] | None = None,
) -> tuple[bytes, bytes]:
    if not edges:
        raise Refusal("no_head")
    unique = {edge.id: edge for edge in edges}
    ordered = [unique[key] for key in sorted(unique)]
    first = ordered[0]
    combine = first.combine if expected_combine is None else expected_combine
    if combine not in (COMBINE_NONE, COMBINE_ID, COMBINE_CAT, COMBINE_MAX):
        raise Refusal("combine_conflict")
    if any(edge.combine != combine for edge in ordered):
        raise Refusal("combine_conflict")
    if any(edge.iface != first.iface for edge in ordered):
        raise Refusal("root_mismatch")
    for edge in ordered:
        if attached_weights is not None and edge.id in attached_weights:
            if sha256(attached_weights[edge.id]) != edge.iface:
                raise Refusal("root_mismatch")
    verify_pin(first.iface, pins)
    if trust_cone is not None:
        cone = set(trust_cone)
        if any(edge.src not in cone for edge in ordered):
            raise Refusal("unpinned")

    edge_levels: list[bytes] = []
    for edge in ordered:
        levels = levels_by_id.get(edge.id)
        if levels is None:
            raise Refusal("mismatch")
        verify_edge(edge, levels)
        edge_levels.append(levels)

    if combine in (COMBINE_NONE, COMBINE_ID) and len(ordered) > 1:
        raise Refusal("no_head")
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
        + lp32([edge.id for edge in ordered])
        + sha256(joined_levels)
    )
    return head, joined_levels


def replay_cut(
    edges: list[Edge],
    src_levels_by_id: Mapping[bytes, bytes],
    pins: Mapping[bytes, bytes],
    expected_combine: int,
    attached_weights: Mapping[bytes, bytes] | None = None,
    trust_cone: Collection[bytes] | None = None,
) -> tuple[bytes, bytes]:
    """Evaluate the receiver-pinned `web1` stage via Q30 `exact_forward` and join."""
    if not edges:
        raise Refusal("no_head")
    first = edges[0]
    pin_blob = verify_pin(first.iface, pins)
    replayed: dict[bytes, bytes] = {}
    for edge in edges:
        src_levels = src_levels_by_id.get(edge.id)
        if src_levels is None:
            raise Refusal("mismatch")
        try:
            replayed[edge.id] = web1.apply_stage(pin_blob, src_levels)
        except web1.WebRefusal as error:
            raise Refusal("mismatch") from error
    return join_cut(
        edges,
        replayed,
        pins,
        attached_weights=attached_weights,
        expected_combine=expected_combine,
        trust_cone=trust_cone,
    )
