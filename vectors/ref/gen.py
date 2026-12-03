"""Deterministically generate git/1, bit/1, port1, and netmap/1 golden vectors."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from blake3 import blake3

from bit1 import leading_zero_bits, mint, verify, work
from git1 import Edge as GitEdge
from git1 import (
    Graph,
    Ref,
    Vertex,
    b3 as git_b3,
    join,
    join_validated,
    prove,
    root,
    step,
    trie,
    validate,
    verify_proof,
)
from port1 import (
    COMBINE_CAT,
    COMBINE_ID,
    COMBINE_MAX,
    COMBINE_NONE,
    Edge as PortEdge,
    Refusal as PortRefusal,
    join_cut,
    join_edges,
    make_edge,
    replay_cut,
    sha256,
)
import netmap1
import transcript1
import web1

ROOT = Path(__file__).resolve().parents[2]
BLAKE3_LENGTHS = (
    0, 1, 1023, 1024, 1025, 2048, 2049, 3072, 3073, 4096, 4097,
    5120, 5121, 6144, 6145, 7168, 7169, 8192, 8193, 16384, 31744, 102400,
)


def _hex(value: bytes) -> str:
    return value.hex()


def graph_input(graph: Graph) -> dict:
    return {
        "vertices": [
            {"id": vertex.id, "rank": vertex.rank, "payload": _hex(vertex.payload), "vid": _hex(vertex.vid())}
            for vertex in graph.vertices
        ],
        "edges": [
            {
                "eid": _hex(edge.eid()),
                "label": edge.label,
                "proof": _hex(edge.proof),
                "src": [{"rank": ref.rank, "vid": _hex(ref.vid)} for ref in edge.src],
                "tgt": [{"rank": ref.rank, "vid": _hex(ref.vid)} for ref in edge.tgt],
            }
            for edge in graph.edges
        ],
    }


def blake3_vectors() -> dict:
    return {
        "format": "blake3-test-vectors",
        "input_pattern": "byte[i] = i mod 251",
        "vectors": [
            {"length": length, "digest": blake3(bytes(index % 251 for index in range(length))).hexdigest()}
            for length in BLAKE3_LENGTHS
        ],
    }


def _refusal(code: str, action) -> dict[str, str]:
    try:
        result = action()
    except Exception as error:
        actual = getattr(error, "code", None)
        if actual != code:
            raise AssertionError(f"expected {code}, got {actual!r}: {error}") from error
    else:
        actual = getattr(result, "code", result)
        if actual != code:
            raise AssertionError(f"expected refusal {code}, got {actual!r}")
    return {"code": code}


def git_vectors() -> dict:
    zero = bytes(32)
    vertices = [
        Vertex("alpha:1", 0, bytes.fromhex("00" * 32)),
        Vertex("beta:2", 1, bytes.fromhex("11" * 32)),
        Vertex("gamma:3", 2, bytes.fromhex("22" * 32)),
        Vertex("delta:4", 3, bytes.fromhex("33" * 32)),
        Vertex("epsilon:5", 4, bytes.fromhex("44" * 32)),
    ]
    refs = [Ref(vertex.vid(), vertex.rank) for vertex in vertices]
    edges = [
        GitEdge("links", (refs[0],), (refs[1],), zero),
        GitEdge("supports", (refs[1],), (refs[2],), bytes.fromhex("01" * 32)),
        GitEdge("supports", (refs[2],), (refs[3],), bytes.fromhex("02" * 32)),
        GitEdge("supports", (refs[3],), (refs[4],), bytes.fromhex("03" * 32)),
    ]
    full = Graph(tuple(vertices), tuple(edges))
    validate(full)

    previous = Graph(tuple(vertices[:2]), tuple(edges[:1]))
    delta = Graph(tuple(vertices[2:]), tuple(edges[1:]))
    joined = join_validated(previous, delta)
    step_bytes = step(previous, delta)

    law_deltas = [
        Graph((vertices[2],), ()),
        Graph((vertices[3],), ()),
        Graph((vertices[4],), ()),
    ]
    left_assoc = join(join(law_deltas[0], law_deltas[1]), law_deltas[2])
    right_assoc = join(law_deltas[0], join(law_deltas[1], law_deltas[2]))
    union_ab = join(law_deltas[0], law_deltas[1])
    union_ba = join(law_deltas[1], law_deltas[0])
    union_aa = join(law_deltas[0], law_deltas[0])

    def refusal_graph(code: str, graph: Graph, digest=git_b3) -> dict[str, str]:
        return _refusal(code, lambda: validate(graph, digest))

    source_refs = tuple(sorted(refs[:2], key=lambda ref: ref.vid))
    unsorted = tuple(reversed(source_refs))
    hidden_unsorted_edge = GitEdge(
        "same-eid", unsorted, (refs[2],), zero
    )
    sorted_duplicate_edge = GitEdge(
        "same-eid", source_refs, (refs[2],), zero
    )
    d1_vertices = (Vertex("rank:a", 1, bytes.fromhex("a1" * 32)), Vertex("rank:b", 1, bytes.fromhex("b1" * 32)))
    d1_refs = tuple(Ref(vertex.vid(), vertex.rank) for vertex in d1_vertices)
    collision_digest = lambda _data: bytes.fromhex("cc" * 32)
    edge_collision_digest = (
        lambda data: bytes.fromhex("ee" * 32) if data.startswith(b"git-e/1\0") else git_b3(data)
    )
    colliding_edge_a = GitEdge("supports", (refs[0],), (refs[1],), zero)
    colliding_edge_b = GitEdge("refutes", (refs[0],), (refs[1],), zero)

    refusal_vectors = [
        {
            "case": "D1_rank_violation",
            **refusal_graph(
                "rank_violation",
                Graph(
                    d1_vertices,
                    (GitEdge("equal", (d1_refs[0],), (d1_refs[1],), zero),),
                ),
            ),
        },
        {
            "case": "D2_empty_sources",
            **refusal_graph(
                "empty_sources",
                Graph((vertices[0],), (GitEdge("empty", (), (refs[0],), zero),)),
            ),
        },
        {
            "case": "D2_empty_targets",
            **refusal_graph(
                "empty_targets",
                Graph((vertices[0],), (GitEdge("empty", (refs[0],), (), zero),)),
            ),
        },
        {
            "case": "D3_unknown_vertex",
            **refusal_graph(
                "unknown_vertex",
                Graph(
                    (vertices[1],),
                    (GitEdge("unknown", (Ref(bytes.fromhex("77" * 32), 0),), (refs[1],), zero),),
                ),
            ),
        },
        {
            "case": "D4_unsorted_or_dup",
            **refusal_graph(
                "unsorted_or_dup",
                Graph(
                    tuple(vertices[:3]),
                    (GitEdge("unsorted", unsorted, (refs[2],), zero),),
                ),
            ),
        },
        {
            "case": "D4_unsorted_duplicate_before_join",
            "same_eid": hidden_unsorted_edge.eid() == sorted_duplicate_edge.eid(),
            "input_eids": [
                _hex(hidden_unsorted_edge.eid()),
                _hex(sorted_duplicate_edge.eid()),
            ],
            "invalid_src": [_hex(ref.vid) for ref in hidden_unsorted_edge.src],
            "valid_src": [_hex(ref.vid) for ref in sorted_duplicate_edge.src],
            **_refusal(
                "unsorted_or_dup",
                lambda: join_validated(
                    Graph(tuple(vertices[:3]), (hidden_unsorted_edge,)),
                    Graph(edges=(sorted_duplicate_edge,)),
                ),
            ),
        },
        {
            "case": "D5_rank_mismatch",
            **refusal_graph(
                "rank_mismatch",
                Graph(
                    tuple(vertices[:2]),
                    (GitEdge("wrong-rank", (refs[0],), (Ref(refs[1].vid, 7),), zero),),
                ),
            ),
        },
        {
            "case": "D6_collision",
            **refusal_graph(
                "collision",
                Graph((vertices[0], Vertex("collision:other", 9, bytes.fromhex("99" * 32))), ()),
                collision_digest,
            ),
        },
        {
            "case": "D6_edge_collision",
            **_refusal(
                "collision",
                lambda: join_validated(
                    Graph(tuple(vertices[:2]), (colliding_edge_a,)),
                    Graph((), (colliding_edge_b,)),
                    edge_collision_digest,
                ),
            ),
        },
    ]
    refusal_inputs = {
        "rank_violation": Graph(d1_vertices, (GitEdge("equal", (d1_refs[0],), (d1_refs[1],), zero),)),
        "empty_sources": Graph((vertices[0],), (GitEdge("empty", (), (refs[0],), zero),)),
        "empty_targets": Graph((vertices[0],), (GitEdge("empty", (refs[0],), (), zero),)),
        "unknown_vertex": Graph((vertices[1],), (GitEdge("unknown", (Ref(bytes.fromhex("77" * 32), 0),), (refs[1],), zero),)),
        "unsorted_or_dup": Graph(tuple(vertices[:3]), (GitEdge("unsorted", unsorted, (refs[2],), zero),)),
        "rank_mismatch": Graph(tuple(vertices[:2]), (GitEdge("wrong-rank", (refs[0],), (Ref(refs[1].vid, 7),), zero),)),
        "collision": Graph((vertices[0], Vertex("collision:other", 9, bytes.fromhex("99" * 32))), ()),
    }

    all_vids = [ref.vid for ref in refs]
    v_trie_root = trie(all_vids)
    sample_proof = prove(all_vids, refs[2].vid)
    assert sample_proof is not None and verify_proof(refs[2].vid, sample_proof, v_trie_root)

    return {
        "format": "git/1",
        "audit_inputs": {
            "full": graph_input(full),
            "previous": graph_input(previous),
            "delta": graph_input(delta),
            "refusals": {
                code: (
                    {"graph": graph_input(graph), "digest": "constant_cc"}
                    if code == "collision"
                    else {"graph": graph_input(graph)}
                )
                for code, graph in refusal_inputs.items()
            },
            "duplicate_before_join": {
                "left": graph_input(Graph(tuple(vertices[:3]), (hidden_unsorted_edge,))),
                "delta": graph_input(Graph(edges=(sorted_duplicate_edge,))),
            },
        },
        "vid": _hex(vertices[0].vid()),
        "eid": _hex(edges[0].eid()),
        "trie_roots": [
            {"key_count": count, "root": _hex(trie(ref.vid for ref in refs[:count]))}
            for count in (0, 1, 2, 5)
        ],
        "trie_proof": {
            "key": _hex(refs[2].vid),
            "root": _hex(v_trie_root),
            "steps": [{"side": side, "sibling": _hex(sibling)} for side, sibling in sample_proof],
        },
        "root": _hex(root(full)),
        "step": {
            "length": len(step_bytes),
            "hex": _hex(step_bytes),
            "previous_root": _hex(root(previous)),
            "delta_root": _hex(root(delta)),
            "next_root": _hex(root(joined)),
        },
        "join_laws": {
            "delta_roots": [_hex(root(delta_graph)) for delta_graph in law_deltas],
            "associative": left_assoc == right_assoc,
            "commutative": union_ab == union_ba,
            "idempotent": union_aa == law_deltas[0],
        },
        "delta_prev_reference": {
            "previous_vid": _hex(refs[1].vid),
            "delta_contains_previous_vertex": any(
                vertex.vid() == refs[1].vid for vertex in delta.vertices
            ),
            "joined_root": _hex(root(joined)),
        },
        "refusals": refusal_vectors,
    }


def bit_vectors() -> dict:
    payload = bytes.fromhex("0123456789abcdef" * 4)
    challenge = bytes.fromhex("f0" * 32)
    minted = [mint("edge.demo", payload, challenge, bits) for bits in (0, 8, 12)]
    works = [
        _hex(work(stamp["scope"], payload, challenge, stamp["counter"]))
        for stamp in minted
    ]
    ok = [
        verify(stamp, stamp["bits"], {challenge}, set()) is None
        for stamp in minted
    ]
    assert all(ok)

    weak_stamp = minted[1]
    mismatch_stamp = dict(minted[2])
    mismatch_stamp["counter"] += 1
    while leading_zero_bits(
        work("edge.demo", payload, challenge, mismatch_stamp["counter"])
    ) >= mismatch_stamp["bits"]:
        mismatch_stamp["counter"] += 1
    unknown_challenge = bytes.fromhex("ee" * 32)
    stale_stamp = dict(minted[0])
    stale_stamp["challenge"] = _hex(unknown_challenge)

    refusals = [
        {
            "case": "bad_stamp",
            "input": {"stamp": {"scope": "edge.demo"}, "minimum": 0, "known": [_hex(challenge)], "used": []},
            **_refusal(
                "bad_stamp",
                lambda: verify({"scope": "edge.demo"}, 0, {challenge}, set()),
            ),
        },
        {
            "case": "weak_stamp",
            "input": {"stamp": weak_stamp, "minimum": 9, "known": [_hex(challenge)], "used": []},
            **_refusal(
                "weak_stamp",
                lambda: verify(weak_stamp, 9, {challenge}, set()),
            ),
        },
        {
            "case": "stamp_mismatch",
            "input": {"stamp": mismatch_stamp, "minimum": 12, "known": [_hex(challenge)], "used": []},
            **_refusal(
                "stamp_mismatch",
                lambda: verify(mismatch_stamp, 12, {challenge}, set()),
            ),
        },
        {
            "case": "stale_challenge",
            "input": {"stamp": stale_stamp, "minimum": 0, "known": [_hex(challenge)], "used": []},
            **_refusal(
                "stale_challenge",
                lambda: verify(stale_stamp, 0, {challenge}, set()),
            ),
        },
        {
            "case": "stamp_mismatch_scope",
            "input": {
                "stamp": minted[0],
                "minimum": 0,
                "known": [_hex(challenge)],
                "used": [],
                "expected_scope": "edge.other",
            },
            **_refusal(
                "stamp_mismatch",
                lambda: verify(
                    minted[0], 0, {challenge}, set(), expected_scope="edge.other"
                ),
            ),
        },
        {
            "case": "stamp_mismatch_payload",
            "input": {
                "stamp": minted[0],
                "minimum": 0,
                "known": [_hex(challenge)],
                "used": [],
                "expected_payload": _hex(bytes(32)),
            },
            **_refusal(
                "stamp_mismatch",
                lambda: verify(
                    minted[0], 0, {challenge}, set(), expected_payload=bytes(32)
                ),
            ),
        },
    ]
    return {
        "format": "bit/1",
        "payload": _hex(payload),
        "challenge": _hex(challenge),
        "minted": [
            {"bits": stamp["bits"], "stamp": stamp, "work": works[index], "ok": ok[index]}
            for index, stamp in enumerate(minted)
        ],
        "refusals": refusals,
    }


def port_vectors() -> dict:
    pin_blob = web1.LUMA_WEB1
    iface = sha256(pin_blob)
    pin = {iface: pin_blob}
    # Two 2-pixel RGB rows per mode; Q30 exact_forward computes the 2-byte luma output.
    src_rows = {
        "cat": (bytes([10, 20, 30, 200, 150, 100]), bytes([250, 10, 40, 50, 220, 180])),
        "max": (bytes([10, 20, 30, 240, 220, 200]), bytes([240, 220, 200, 10, 20, 30])),
    }
    levels = {
        mode: tuple(web1.apply_stage(pin_blob, row) for row in rows)
        for mode, rows in src_rows.items()
    }
    cat_edges = [
        make_edge(bytes.fromhex("11" * 32), iface, COMBINE_CAT, row)
        for row in levels["cat"]
    ]
    max_edges = [
        make_edge(bytes.fromhex("21" * 32), iface, COMBINE_MAX, levels["max"][0]),
        make_edge(bytes.fromhex("22" * 32), iface, COMBINE_MAX, levels["max"][1]),
    ]
    cat_levels = {edge.id: row for edge, row in zip(cat_edges, levels["cat"], strict=True)}
    max_levels = {edge.id: row for edge, row in zip(max_edges, levels["max"], strict=True)}
    cat_src_levels = {edge.id: row for edge, row in zip(cat_edges, src_rows["cat"], strict=True)}
    max_src_levels = {edge.id: row for edge, row in zip(max_edges, src_rows["max"], strict=True)}
    max_src_levels_by_src = {edge.src: row for edge, row in zip(max_edges, src_rows["max"], strict=True)}
    cat_head, cat_joined_levels = replay_cut(
        cat_edges, cat_src_levels, pin, expected_combine=COMBINE_CAT
    )
    cat_head_with_matching_sender_blob, _ = replay_cut(
        cat_edges,
        cat_src_levels,
        pin,
        expected_combine=COMBINE_CAT,
        attached_weights={edge.id: pin_blob for edge in cat_edges},
    )
    max_cone = {edge.src for edge in max_edges}
    max_head, max_joined_levels = replay_cut(
        max_edges,
        max_src_levels,
        pin,
        expected_combine=COMBINE_MAX,
        trust_cone=max_cone,
    )
    max_head_by_src, _ = replay_cut(
        max_edges,
        max_src_levels_by_src,
        pin,
        expected_combine=COMBINE_MAX,
        trust_cone=max_cone,
    )

    def wire(edge: PortEdge) -> dict:
        return {
            "src": _hex(edge.src),
            "dst": _hex(edge.dst),
            "out": _hex(edge.out),
            "iface": _hex(edge.iface),
            "combine": edge.combine,
        }

    def raw_group(edges: list[PortEdge], rows: tuple[bytes, ...]) -> list[dict]:
        return [
            {"edge_id": _hex(edge.id), "levels_hex": _hex(row)}
            for edge, row in zip(edges, rows, strict=True)
        ]

    conflict_edges = [cat_edges[0], max_edges[0]]
    conflict_levels = {
        cat_edges[0].id: levels["cat"][0],
        max_edges[0].id: levels["max"][0],
    }
    opaque_blob = b"opaque non-web1 bytes"
    opaque_iface = sha256(opaque_blob)
    opaque_edge = make_edge(bytes.fromhex("55" * 32), opaque_iface, COMBINE_ID, b"\x01")
    untrusted_edge = make_edge(bytes.fromhex("ff" * 32), iface, COMBINE_MAX, levels["max"][0])
    colliding_port_id = lambda _edge: bytes.fromhex("dd" * 32)

    refusals = [
        {
            "case": "bad_weight_opaque_pin",
            **_refusal(
                "bad_weight",
                lambda: join_cut(
                    [opaque_edge],
                    {opaque_edge.id: b"\x01"},
                    {opaque_iface: opaque_blob},
                    expected_combine=COMBINE_ID,
                ),
            ),
        },
        {
            "case": "first_writer_combine_rejected",
            **_refusal(
                "combine_conflict",
                lambda: join_cut(
                    [cat_edges[0]],
                    cat_levels,
                    pin,
                    expected_combine=COMBINE_MAX,
                ),
            ),
        },
        {
            "case": "untrusted_max_cone",
            **_refusal(
                "unpinned",
                lambda: join_cut(
                    [max_edges[0], untrusted_edge],
                    {max_edges[0].id: levels["max"][0], untrusted_edge.id: levels["max"][0]},
                    pin,
                    expected_combine=COMBINE_MAX,
                    trust_cone=max_cone,
                ),
            ),
        },
        {
            "case": "max_without_trust_cone",
            **_refusal(
                "unpinned",
                lambda: join_cut(
                    max_edges,
                    max_levels,
                    pin,
                    expected_combine=COMBINE_MAX,
                    trust_cone=None,
                ),
            ),
        },
        {
            "case": "port_id_collision",
            **_refusal(
                "collision",
                lambda: join_cut(
                    cat_edges,
                    cat_levels,
                    pin,
                    expected_combine=COMBINE_CAT,
                    identify=colliding_port_id,
                ),
            ),
        },
        {
            "case": "combine_conflict",
            **_refusal(
                "combine_conflict",
                lambda: join_cut(conflict_edges, conflict_levels, pin),
            ),
        },
        {
            "case": "root_mismatch_sender_weight",
            **_refusal(
                "root_mismatch",
                lambda: join_cut(
                    [cat_edges[0]],
                    cat_levels,
                    pin,
                    {cat_edges[0].id: b"sender weights with wrong root"},
                    expected_combine=COMBINE_CAT,
                ),
            ),
        },
        {
            "case": "root_mismatch_receiver_pin",
            **_refusal(
                "root_mismatch",
                lambda: join_cut(
                    [cat_edges[0]],
                    cat_levels,
                    {iface: b"receiver pin with wrong root"},
                    expected_combine=COMBINE_CAT,
                ),
            ),
        },
    ]
    for combine, name in ((COMBINE_NONE, "none"), (COMBINE_ID, "id")):
        pair = [
            make_edge(bytes.fromhex(f"{0x31 + combine:02x}" * 32), iface, combine, b"\x01"),
            make_edge(bytes.fromhex(f"{0x41 + combine:02x}" * 32), iface, combine, b"\x02"),
        ]
        pair_levels = {edge.id: bytes((index + 1,)) for index, edge in enumerate(pair)}
        refusals.append(
            {
                "case": f"{name}_with_two_edges",
                **_refusal(
                    "no_head",
                    lambda pair=pair, pair_levels=pair_levels, combine=combine: join_cut(
                        pair, pair_levels, pin, expected_combine=combine
                    ),
                ),
            }
        )

    union_a = frozenset(edge.id for edge in cat_edges[:1])
    union_b = frozenset(edge.id for edge in cat_edges[1:])
    union_c = frozenset(edge.id for edge in max_edges[:1])
    return {
        "format": "port1",
        "pin_blob_hex": _hex(pin_blob),
        "iface": _hex(iface),
        "src_levels_raw": {
            "cat": raw_group(cat_edges, src_rows["cat"]),
            "max": raw_group(max_edges, src_rows["max"]),
        },
        "levels_raw": {
            "cat": raw_group(cat_edges, levels["cat"]),
            "max": raw_group(max_edges, levels["max"]),
        },
        "edges": {
            "cat": [wire(edge) for edge in cat_edges],
            "max": [wire(edge) for edge in max_edges],
        },
        "edge_bytes_hex": _hex(cat_edges[0].encode()),
        "edge_id": _hex(cat_edges[0].id),
        "dst": {
            "cat": [_hex(edge.dst) for edge in cat_edges],
            "max": [_hex(edge.dst) for edge in max_edges],
        },
        "heads": {
            "cat": {"head": _hex(cat_head), "levels_hex": _hex(cat_joined_levels)},
            "max": {"head": _hex(max_head), "levels_hex": _hex(max_joined_levels)},
        },
        "matching_sender_weights": {
            "head": _hex(cat_head_with_matching_sender_blob),
            "same_as_receiver_pin": cat_head_with_matching_sender_blob == cat_head,
        },
        "replay_by_src_head": {
            "head": _hex(max_head_by_src),
            "same_as_edge_id_lookup": max_head_by_src == max_head,
        },
        "union_laws": {
            "associative": join_edges(join_edges(union_a, union_b), union_c)
            == join_edges(union_a, join_edges(union_b, union_c)),
            "commutative": join_edges(union_a, union_b) == join_edges(union_b, union_a),
            "idempotent": join_edges(union_a, union_a) == union_a,
        },
        "refusals": refusals,
    }


def netmap_vectors() -> dict:
    doc = {
        "format": "netmap/1",
        "mirrors": [
            {"id": "origin-primary", "url": "https://getwetware.xyz/msg", "tier": "direct"},
            {"id": "peer-lab-a", "url": "https://lab-a.example/msg", "tier": "peer"},
            {"id": "blind-relay-1", "url": "https://relay-1.example/msg", "tier": "blind"},
        ],
        "relays": [
            {"id": "peer-lab-a", "url": "https://lab-a.example/msg", "tier": "peer"},
            {"id": "blind-relay-1", "url": "https://relay-1.example/msg", "tier": "blind"},
        ],
        "via_groups": {
            "primary": ["origin-primary"],
            "independent": ["peer-lab-a", "blind-relay-1"],
        },
        "candidate_pins": [_hex(sha256(web1.LUMA_WEB1))],
    }
    projected = netmap1.project_netmap(doc, {"peer-lab-a", "blind-relay-1"})
    a, b, c = {"want", "append"}, {"append", "port"}, {"append", "port", "reconcile"}
    mirror_urls = {m["id"]: m["url"] for m in doc["mirrors"]}
    same_host_urls = {
        "mirror-a": "https://same.example/a",
        "mirror-b": "https://same.example/b",
    }
    refusals = [
        {
            "case": "forbidden_oidc",
            **_refusal("forbidden_field", lambda: netmap1.validate_netmap({**doc, "oidc": "user@example.com"})),
        },
        {
            "case": "forbidden_deny",
            **_refusal("forbidden_field", lambda: netmap1.validate_netmap({**doc, "deny": ["append"]})),
        },
        {
            "case": "forbidden_nested_pq_proof",
            **_refusal(
                "forbidden_field",
                lambda: netmap1.validate_netmap(
                    {
                        **doc,
                        "mirrors": [{**doc["mirrors"][0], "pq_proof": "00" * 32}],
                    }
                ),
            ),
        },
        {
            "case": "forbidden_via_group_deny",
            **_refusal(
                "forbidden_field",
                lambda: netmap1.validate_netmap(
                    {
                        **doc,
                        "via_groups": {"deny": ["origin-primary"]},
                    }
                ),
            ),
        },
        {
            "case": "bad_netmap_http_url",
            **_refusal(
                "bad_netmap",
                lambda: netmap1.validate_netmap(
                    {
                        **doc,
                        "mirrors": [
                            {"id": "origin-primary", "url": "http://getwetware.xyz/msg", "tier": "direct"}
                        ],
                    }
                ),
            ),
        },
        {
            "case": "bad_netmap_duplicate_relay",
            **_refusal(
                "bad_netmap",
                lambda: netmap1.validate_netmap(
                    {
                        **doc,
                        "relays": [doc["relays"][0], doc["relays"][0]],
                    }
                ),
            ),
        },
        {
            "case": "empty_projection",
            **_refusal("empty_projection", lambda: netmap1.project_netmap(doc, set())),
        },
    ]
    return {
        "format": "netmap/1",
        "netmap": doc,
        "netmap_id": _hex(netmap1.netmap_id(doc)),
        "projected_offline": projected,
        "projected_offline_id": _hex(netmap1.netmap_id(projected)),
        "distributive_law": netmap1.grant_meet(netmap1.grant_join(a, b), c)
        == netmap1.grant_join(netmap1.grant_meet(a, c), netmap1.grant_meet(b, c)),
        "via_admits_both": netmap1.admits_via(doc["via_groups"], ["origin-primary", "peer-lab-a"]),
        "via_refuses_single": netmap1.admits_via(doc["via_groups"], ["origin-primary"]),
        "via_refuses_empty": netmap1.admits_via({}, ["origin-primary"]),
        "independent_origins_admits": netmap1.admits_independent_origins(
            mirror_urls, ["origin-primary", "peer-lab-a"], 2
        ),
        "independent_origins_refuses_same_host": netmap1.admits_independent_origins(
            same_host_urls, ["mirror-a", "mirror-b"], 2
        ),
        "refusals": refusals,
    }


def render_all() -> dict[Path, bytes]:
    datasets = {
        "blake3": blake3_vectors(),
        "git-1": git_vectors(),
        "bit-1": bit_vectors(),
        "port-1": port_vectors(),
        "netmap-1": netmap_vectors(),
    }
    output = {
        ROOT / "vectors" / name / "vectors.json": (
            json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        ).encode("utf-8")
        for name, data in datasets.items()
    }
    output.update(transcript1.render_fixtures(ROOT / "vectors" / "transcript-1"))
    return output


def write_all() -> None:
    for path, content in render_all().items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        print(path.relative_to(ROOT))


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    write_all()
