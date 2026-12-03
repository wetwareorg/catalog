"""Reference implementation of flat port1 edges and receiver-side joins."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Mapping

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
) -> tuple[bytes, bytes]:
    if not edges:
        raise Refusal("no_head")
    unique = {edge.id: edge for edge in edges}
    ordered = [unique[key] for key in sorted(unique)]
    first = ordered[0]
    if any(edge.combine != first.combine for edge in ordered):
        raise Refusal("combine_conflict")
    if any(edge.iface != first.iface for edge in ordered):
        raise Refusal("root_mismatch")
    for edge in ordered:
        if attached_weights is not None and edge.id in attached_weights:
            if sha256(attached_weights[edge.id]) != edge.iface:
                raise Refusal("root_mismatch")
    if first.iface not in pins:
        raise Refusal("unpinned")
    if sha256(pins[first.iface]) != first.iface:
        raise Refusal("root_mismatch")

    edge_levels: list[bytes] = []
    for edge in ordered:
        levels = levels_by_id.get(edge.id)
        if levels is None:
            raise Refusal("mismatch")
        verify_edge(edge, levels)
        edge_levels.append(levels)

    if first.combine in (COMBINE_NONE, COMBINE_ID) and len(ordered) > 1:
        raise Refusal("no_head")
    if first.combine in (COMBINE_NONE, COMBINE_ID):
        joined_levels = edge_levels[0]
    elif first.combine == COMBINE_CAT:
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
        + bytes((first.combine,))
        + lp32([edge.id for edge in ordered])
        + sha256(joined_levels)
    )
    return head, joined_levels
