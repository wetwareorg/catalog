# `GIT-1` — BLAKE3 Merkle-CRDT DAH

`type: agent.system` · `spec: wetware.graph` · subordinate to `docs/follow-agent-contract.md`, which governs on any conflict.

Define the versioned BLAKE3 Merkle-CRDT DAH beside the unchanged `%og-dah/1` codec.

## Specification

```json { type: notebook.cell }
{
  "id": "systems/git-1.md",
  "type": "agent.system",
  "role": "identify, validate, join, and commit git/1 graph state",
  "reads": ["vectors/git-1/schema.json", "vectors/git-1/vectors.json"],
  "writes": [],
  "must": ["use the git/1 byte formats exactly", "validate joins against the union", "keep core joins free of edge stamps"],
  "check": ["D1-D6", "108-byte step", "Merkle trie roots"]
}
```

## Graph

- → [../lean/AUDIT.md](../lean/AUDIT.md)
- ← [dah-2.md](dah-2.md)

## Composition

```toml { type: notebook.cell }
input = "graph G and candidate delta Δ"
output = "validated graph and git1 step"
join = "vertex-map union and edge-set union"
hash = "BLAKE3-256"
vectors = "vectors/git-1/vectors.json"
```

## Indications

- Join graph deltas without copying vertices already present in the prior graph.
- Recompute history-independent roots and exchange missing keys with inclusion proofs.

## Contraindications

- Do not alter `%og-dah/1` or `vectors/dah-2`.
- Do not include rivalrous edge stamps in the graph core.
- Do not accept a graph join until every invariant is checked on the union.

## Algorithm

### Variables

```toml { type: notebook.cell }
objective = "canonical, monotone graph joins"

[independent]
graph = "vertices and edges"
delta = "vertices and edges, including references to prior vertices"

[dependent]
vid = "BLAKE3-256 vertex identity"
eid = "BLAKE3-256 edge identity"
root = "BLAKE3-256 commitment to vertex and edge tries"
step = "108-byte git1 transition"

[controlled]
encoding = "u32_be length prefixes and u64_be ranks"
trie = "compressed binary key trie, MSB first"
```

### Process

The vertex identifier is `b3("git-v/1\0" || lp(id_utf8) || u64_be(rank) || payload32)`. `id` is 1–128 ASCII characters in `[A-Za-z0-9_.:/-]`; `payload` is 32 bytes.

An edge reference is `(vid32, rank_u64)`. Source and target references are sorted by raw `vid`. The edge identifier is `b3("git-e/1\0" || lp(label_utf8) || refs(src) || refs(tgt) || proof32)`, where `refs(X) = u32_be(count) || concat(vid32 || u64_be(rank))`.

The join is vertex-map union and edge-set union. Validate the joined state, including references in Δ to vertices already in G:

| Check | Refusal |
|---|---|
| D1: every source rank is less than every target rank | `rank_violation` |
| D2: sources or targets are empty | `empty_sources`, `empty_targets` |
| D3: a cited vertex is absent | `unknown_vertex` |
| D4: references are not strictly sorted by `vid` | `unsorted_or_dup` |
| D5: cited rank differs from stored rank | `rank_mismatch` |
| D6: one `vid` identifies different vertex tuples, or one `eid` identifies different edge tuples | `collision` |

For a key set S, `T(∅)` is 32 zero bytes, `T({k}) = b3("git-leaf/1\0" || k)`, and otherwise `T(S) = b3("git-node/1\0" || T(S0) || T(S1))`. Split at the first differing key bit, traversing bits MSB first. The graph root is `b3("git-root/1\0" || T(vids) || T(eids))`.

`step(G, Δ) = "git1" || root(G) || root(Δ) || root(G ⊔ Δ) || u64_be(max_rank(G ⊔ Δ))`; it is exactly 108 bytes. `want(root)` requests a head; `have` carries sorted missing keys and sibling-path inclusion proofs.

## Citations

| Pin | Claim used here | Boundary |
|---|---|---|
| `vectors/git-1/schema.json` & `vectors/ref/git1.py` | git/1 canonical byte formats and refusal codes | Authority for this version |

## Falsification

| Mutation | Expected break |
|---|---|
| Omit a prior vertex from Δ while its edge cites it in G | Join succeeds without copying the prior vertex |
| Change one rank in a reference | D5 refuses with `rank_mismatch` |
| Change a source rank to equal a target rank | D1 refuses with `rank_violation` |
| Permute insertion order without changing keys | Root remains unchanged |

## Licence

MIT
