# `PORT-1` — receiver-pinned shallow neural network primitive

`type: agent.system` · `spec: wetware.graph` · subordinate to `docs/follow-agent-contract.md`, which governs on any conflict.

Define the flat 129-byte edge and local `web1` Q30 replay for the Reactor Networking Protocol (`git/1` + `bit/1` + `port/1` under `P == NP` and HOTL — Human Out of the Loop).

## Specification

```json { type: notebook.cell }
{
  "id": "systems/port-1.md",
  "type": "agent.system",
  "role": "validate flat port edges by evaluating receiver-pinned web1 stages and combining replayed levels",
  "reads": ["vectors/port-1/schema.json", "vectors/port-1/vectors.json"],
  "writes": [],
  "must": [
    "keep edges to 129 bytes",
    "parse every receiver pin as canonical web1 (<= 65536 bytes)",
    "evaluate pinned web1 via Q30 exact_forward instead of trusting precomputed levels",
    "declare combine at the receiver before the bag exists",
    "join edge sets by union"
  ],
  "check": ["bad_weight", "combine_conflict", "root_mismatch", "unpinned", "no_head", "mismatch", "bad_head", "collision"]
}
```

## Graph

- ← [bit-1.md](bit-1.md)
- → [netmap-1.md](netmap-1.md)

## Composition

```toml { type: notebook.cell }
input = "flat 129-byte edges, receiver-held source levels, receiver-pinned web1 stages, receiver combine and trust cone"
output = "joined head or refusal"
edge_bytes = 129
hash = "SHA-256 (cache key; evaluation is the check)"
levels = "uint8 output of Q30 exact_forward on the receiver-pinned web1 stage"
vectors = "vectors/port-1/vectors.json"
```

## Indications

- Join independent port edges across Thinking Reactors by order-free set union.
- Check every cited cut locally by evaluating the receiver's pinned `web1` shallow network in Q30 integer arithmetic.
- Scope `max` combines to a receiver-enumerated trust cone (e.g. `kline1`-recalled heads) so one adversarial `0xFF` edge cannot dominate the cut.

## Contraindications

- Do not include `.web` weights, levels, or `pq_proof` / signature suites (`ML-KEM`, `ML-DSA`, `SLH-DSA`) in an edge. Under `P == NP`, key possession is not a boundary; local `web1` evaluation is.
- Do not apply sender-attached weights; refuse wrong roots as `root_mismatch` and ignore matching sender bytes.
- Do not accept an opaque non-`web1` byte blob as a pin (`bad_weight`).
- Do not let the first arriving edge choose `combine`, and never average incoming levels.
- Do not serialize discrete `msg/1` control words or local Steward `charter` / `amend` / `stop` commands as levels or port edges.

## Algorithm

### Variables

```toml { type: notebook.cell }
objective = "derive a new receiver head from a flat edge set by local web1 evaluation"

[independent]
src = "32-byte source head"
iface = "32-byte SHA-256 cache key of receiver-pinned web1 bytes"
combine = "u8: none=0, id=1, cat=2, max=3 (receiver-declared)"
src_levels = "receiver-held uint8 input levels at src"

[dependent]
levels = "uint8 output of web1.apply_stage(pin, src_levels)"
out = "SHA-256 of replayed levels"
dst = "SHA-256 port1 edge destination"
edge_id = "SHA-256 port1 edge identity"
head = "SHA-256 port1 joined head"

[controlled]
pin = "receiver map from iface digest to canonical web1 bytes (<= 65536 B)"
trust_cone = "receiver-enumerated source heads admissible into a max combine"
message = "want, have, same, or refuse; never .web weights, levels, or remote charters"
```

### Process

An edge is `src32 || dst32 || out32 || iface32 || combine_u8`, exactly 129 bytes. Its identity is `sha256("port1\0" || edge)`. Distinct edge tuples sharing an edge identity refuse as `collision`. For replayed uint8 levels `L`, `out = sha256(L)` and `dst = sha256("port1\0" || src || iface || combine_u8 || out)`. An edge never mutates its source head.

Before evaluating any stage, the receiver checks `port1` edge-ID collisions (`collision`), uniform receiver-declared `combine` (`combine_conflict`), uniform `iface` and sender-attached weight digests (`root_mismatch`), the receiver pin at `iface` (`unpinned` if absent, `root_mismatch` on digest mismatch, `bad_weight` if non-canonical `web1`), the `trust_cone` for `max` (failing closed as `unpinned` if no `trust_cone` is configured or any `src` lies outside it), and `none`/`id` cardinality (`no_head` for `>= 2` unique edges). Matching sender-attached weights are still never applied.

The receiver resolves input levels by `edge_id` (falling back to receiver-held levels indexed by `edge.src`), evaluates `L = web1.apply_stage_unpacked(unpacked_pin, src_levels)` using deterministic Q30 integer arithmetic (byte-identical to `wetwareorg/web` contract §3 and §20), checks `sha256(L) == out` (`mismatch` otherwise), and recomputes `dst` (`bad_head` otherwise).

For a cut `(receiver, iface)`, `cat` concatenates replayed levels in ascending raw edge-id order and `max` takes elementwise uint8 maximum strictly over edges in the receiver's enumerated `trust_cone`. The joined head is `sha256("port1-join\0" || combine_u8 || lp32(sorted edge ids) || sha256(joined_levels))`. Edge-set join is set union.

## Citations

| Pin | Claim used here | Boundary |
|---|---|---|
| `wetwareorg/web` `docs/follow-agent-contract.md` §2–§3, §16, §20 | Canonical `web1` bytes, Q30 `exact_forward`, and `apply_stage` replay | Shared normative evaluation contract |
| `vectors/port-1/schema.json` & `vectors/ref/port1.py` | 129-byte edge layout, refusal codes, and golden vectors | Authority for this version |

## Falsification

| Mutation | Expected break |
|---|---|
| Change any edge byte | Edge identity changes |
| Collide two distinct edges onto one `edge_id` | Refuse with `collision` |
| Pin an opaque non-`web1` byte string | Refuse with `bad_weight` |
| Supply sender weights not hashing to `iface` | Refuse with `root_mismatch` |
| Submit an edge whose `combine` disagrees with receiver policy | Refuse with `combine_conflict` |
| Run a `max` cut with no `trust_cone` or an untrusted `src` head | Refuse with `unpinned` |
| Combine two edges with `none` or `id` | Refuse with `no_head` |
| Permute set insertion order | Joined head remains unchanged |

## Licence

MIT
