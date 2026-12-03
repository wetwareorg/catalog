# `DAH-2` — join-semilattice directed acyclic hypergraph & observer commitment

`type: agent.system` · `spec: wetware.graph` · subordinate to `docs/follow-agent-contract.md`, which governs on any conflict.

Freeze the canonical `join-semilattice::DAH` (`%og-dah/1`), the ordering-sensitive Observer World public commitment `O(x)` (`arXiv:2606.27139`), the `Galois Machine` traversal contract (`T(Galois…Shannon…Wolfram)`), and the `CRITIC_VKEY` registry for `helix: 2` and `Bases`.

`%og-dah/1` is unchanged; [`git/1`](git-1.md) is its versioned successor.

## Specification

```json { type: notebook.cell }
{
  "id": "systems/dah-2.md",
  "type": "agent.system",
  "role": "freeze the join-semilattice::DAH schema, %og-dah/1 commitment, O(x) codec, and CRITIC_VKEY registry",
  "reads": ["vectors/dah-2/vectors.json", "vectors/dah-2/vkeys.json", "systems/seal-og.md"],
  "writes": [],
  "must": [
    "enforce strict rank monotonicity on every hyperedge so acyclicity is closed under join",
    "serialize length-prefixed domain-separated preimages so commitments are never O_prof-saturated",
    "keep O_top witnesses off-chain and local to the Critic prover",
    "emit only the 112-byte O(x) public values and Groth16 proof to web3"
  ],
  "check": ["D1", "D2", "D3", "D4", "D5"]
}
```

## Graph

- → [git-1.md](git-1.md)
- ← [seal-og.md](seal-og.md)
- → [run-campaign.md](run-campaign.md)

## Composition

```toml { type: notebook.cell }
input = "DAH state G_before + candidate delta Δ (private witness O_top)"
output = "112-byte O(x) public values + BN254 Groth16 proof (SP1 RV32IM)"
shape = "join-semilattice::DAH"
algebra = ["Galois", "Shannon", "Wolfram"]
operator = "Galois Machine"
registry = "vectors/dah-2/vkeys.json"
vectors = "vectors/dah-2/vectors.json"
```

## Indications

- Commit and merge concurrent `helix: 2` graph updates via associative, commutative, idempotent join (`⊔`) without `stale_parent` serialization bottlenecks.
- Prove valid DAH transitions inside the local/CI SP1 RV32IM Critic guest over private `O_top` witnesses and verify the resulting 112-byte `O(x)` on EVM (`wetwareorg/bases/src/Bases.sol`).
- Recompute and verify all golden vectors in `vectors/dah-2/vectors.json` across Python, Rust `no_std`, TypeScript, and Solidity.

## Contraindications

- Never send `O_top` witnesses to an external prover network; Observer World (`W_O`) privacy requires local/CI proving only.
- Never bundle `sp1-sdk` or unverified WASM BN254 pairings into Cloudflare Workers; Workers validate schema and pinned `(vkey, O(x), proof-digest)` / on-chain anchors.
- Never hash permutation-invariant summaries (`O_prof`-saturated) as cryptographic commitments (`arXiv:2606.27139` Prop 4.7).
- Do not hardcode `CRITIC_VKEY` values while Generator workloads are `WAIT`; `vectors/dah-2/vkeys.json` remains empty until the compiled ELF is pinned.

## Definition

**DAH = directed acyclic hypergraph.** A DAH is `H = (V, E)` where every hyperedge is `e = (S_e → T_e, λ, π)` with tail set `S_e ⊆ V` and head set `T_e ⊆ V`, `|S_e| ≥ 1`, `|T_e| ≥ 1`. It is:

- **directed**: `S_e` and `T_e` are ordered roles; `S → T ≠ T → S`.
- **hyper**: one hyperedge joins sets, not pairs; a `2 → 2` hyperedge is one `eid`, never four binary edges (vector `hyperedge_many_to_many`).
- **acyclic**: no directed hyperpath `v₀ ∈ S_{e₁}, v₁ ∈ T_{e₁} ∩ S_{e₂}, …, v_k ∈ T_{e_k}` returns to `v₀`. Guaranteed by D1: `rank` strictly rises along every hyperedge, so any hyperpath strictly raises rank and cannot close.

A graph (`|S_e| = |T_e| = 1`) and a tree (`%og/1`) are special cases.

## Algorithm

### 0. Algebraic Environment (`T(Galois…Shannon…Wolfram)`)

- **Join-Semilattice `(S, ⊔, ⊥)`**: Bottom `⊥ = (∅, ∅)`. Merge `G₁ ⊔ G₂ = (V₁ ∪ V₂, E₁ ∪ E₂)` by content-addressed `vid` and `eid`.
- **Galois Connection `(α_O, γ_O)`**: Concrete state (`O_⊤`) maps to an agent's observer projection `O(x)` (`O_⊥ ≺ O_len, O_par ≺ O_prof ≺ O_⊤`). A `Galois Machine` traversal operator reads only through `O` and emits only monotone joins (`G ≤ G ⊔ Δ`).
- **Shannon Bound**: Hop propagation is bounded by topological entropy `h_top = log₂(d − 1)` (WET-153) and observational leakage `ε` (`W_O^ε`).
- **Agent Split**: `Generator*` (Gödel Machine, `%GPU-RSI`) proposes `Δ` with witness; `Critic` (von Neumann SP1 RV32IM zkVM, `%CPU-web3`) runs `execute()` locally (P6) before proving and commits only `O(x)` + Groth16 proof.

### 1. Length-Prefixed Binary Codec (`%og-dah/1`)

All hashes are `SHA-256` (32 bytes, lowercase 64-hex in JSON). All integers are big-endian unsigned (`u32_be`, `u64_be`).

- `lp(b) := u32_be(len(b)) || b`
- `lp_list32(xs) := u32_be(len(xs)) || xs[0] || ... || xs[n-1]` (each `xs[i]` is 32 bytes)

**Vertex** `v = (id: utf8, rank: u64, payload_hash: bytes32)`:
```text
vid(v) = SHA256("og-dah-v/1\0" || lp(utf8(id)) || u64_be(rank) || payload_hash)
```

**Directed Hyperedge** `e = (label: utf8, sources: list[bytes32], targets: list[bytes32], proof_hash: bytes32)`:
```text
eid(e) = SHA256("og-dah-e/1\0" || lp(utf8(label)) || lp_list32(sources) || lp_list32(targets) || proof_hash)
```

**Canonical DAH Root**:
Sort unique `vid`s ascending by raw 32-byte lexicographic order (`sv`), sort unique `eid`s ascending (`se`):
```text
dah_root(V, E) = SHA256("og-dah-root/1\0" || lp_list32(sv) || lp_list32(se))
```

### 2. Invariants & Refusal Codes

- **D1 (`rank_violation`)**: Every hyperedge `e` must satisfy `rank(s) < rank(t)` for all `s ∈ sources`, `t ∈ targets`. Because `rank` is hashed into `vid`, strict rank monotonicity makes acyclicity closed under `⊔`.
- **D2 (`empty_targets` / `empty_sources`)**: `sources` and `targets` must each be non-empty.
- **D3 (`unknown_vertex`)**: Every `s ∈ sources` and `t ∈ targets` must exist in `V`.
- **D4 (`unsorted_or_dup`)**: `sources` and `targets` must each be strictly ascending by raw 32-byte value (no duplicates).
- **D5 (`root_mismatch` / `bad_version` / `invalid_vkey` / `invalid_proof`)**: Version must be `2`; `prev_root`, `delta_root`, and `next_root` must match recomputed `dah_root`s; `vkey` must appear in the active allowlist.

### 3. Observer Projection `O(x)` (112 Bytes Fixed)

Public values committed by the SP1 Critic guest and sliced directly in Solidity (`Bases.sol`):

| Offset | Length | Field | Type | Meaning |
|---|---|---|---|---|
| 0 | 4 | `version` | `u32_be` | Protocol version (`2`) |
| 4 | 4 | `observer_tag` | `u32_be` | `1 = O_root`, `2 = O_frontier`, `3 = O_locus` |
| 8 | 32 | `prev_root` | `bytes32` | `dah_root(G_before)` (or `bottom_root`) |
| 40 | 32 | `delta_root` | `bytes32` | `dah_root(Δ)` |
| 72 | 32 | `next_root` | `bytes32` | `dah_root(G_before ⊔ Δ)` |
| 104 | 8 | `max_rank` | `u64_be` | `max({0} ∪ {v.rank : v ∈ V_next})` |

`O(x)` is 112 bytes total. SP1 commits `SHA256(O(x))` into the BN254 Groth16 public-values digest verified by `ISP1Verifier.verifyProof(vkey, publicValues, proofBytes)`.

### 4. Golden Witness Pins (`vectors/dah-2/vectors.json`)

- `bottom_root`: `d5f6fab4aca71bb31d7b24f08f7a97ae204acc8a9248b030a646af2a416d329f`
- `prev_root` (`{hgnc:3236, ensembl:ENSG00000146648}`, `{same-as}`): `18e3b9b712bd8d90c353a413a57827c09080f24ab880b1d153a8644da8598801`
- `delta_root` (`{hgnc:3236, ensembl:ENSG00000146648, uniprot:P00533}`, `{supports}`): `ceb1a9319466751727c3ec27a80a7c2f93f1d89c94c2097bc058640de5cd72f0`
- `next_root` (`G₁ ⊔ Δ = Δ ⊔ G₁`): `4a441742e099408526f30bc3ee9cd057996a066616b9936c72725db90f7720c2`
- `ox_sha256` (112-byte `O(x)`): `432fd071f70da21b6e2237843b2266da4a9abb5d4b0c0858898df0396622b236`
- `O_prof` non-saturation (`"ab"` vs `"ba"`, rank 0):
  - `ab_root`: `d87aa9e9b162d97e183db1dc4e556a5b1a9a886e929338659b70e03e64491f98`
  - `ba_root`: `11b0d687090ca742fe3e723db93c7237b02fe5657f9199d6f6606c78e364d0d7`

## Citations

| Pin | Claim used | Boundary |
|---|---|---|
| [Observer World, arXiv:2606.27139](https://arxiv.org/pdf/2606.27139) | Orthogonal observer axis `W_O`, Prop 4.7 non-`O_prof`-saturation for one-way commitments | Cryptographic boundary only |
| [Gödel Machines, arXiv:cs/0309048v5](https://arxiv.org/html/cs/0309048v5) | Self-referential generator gated by formal proof | Generator role only (`WAIT`) |
| [von Neumann EDVAC, IEEE 238389](https://ieeexplore.ieee.org/document/238389) | Deterministic stored-program Critic (SP1 RV32IM zkVM) | Verifier execution model |
| [FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4) | SHA-256 digest algorithm | Matches SP1 SHA-256 precompiles |

## Falsification

| Mutation | Expected break |
|---|---|
| Swap `G₁` and `Δ` in `G₁ ⊔ Δ` | `next_root` stays `4a441742e099408526f30bc3ee9cd057996a066616b9936c72725db90f7720c2` |
| Permute `"ab"` to `"ba"` at rank 0 | `ab_root != ba_root` (not `O_prof`-saturated) |
| Set `rank(source) >= rank(target)` | D1 refuses with `rank_violation` |
| Pass empty `targets` | D2 refuses with `empty_targets` |
| Add `b → a` beside `a → b` | D1 refuses the second hyperedge with `rank_violation` (cycle) |
| Split one `2 → 2` hyperedge into four binary edges | `root` changes from `a6b5198c…` to `859a5aaa…` |
| Drop length prefix or domain tag | `vid`/`eid`/`dah_root` diverge from `vectors/dah-2/vectors.json` |

## Licence

MIT
