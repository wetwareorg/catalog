# `PORT-1` — receiver-pinned shallow interface

`type: agent.system` · `spec: wetware.graph` · subordinate to `docs/follow-agent-contract.md`, which governs on any conflict.

Define a flat, immutable edge between deep heads whose interface is pinned by the receiver.

## Specification

```json { type: notebook.cell }
{
  "id": "systems/port-1.md",
  "type": "agent.system",
  "role": "validate flat port edges and combine receiver-side levels",
  "reads": ["vectors/port-1/schema.json", "vectors/port-1/vectors.json"],
  "writes": [],
  "must": ["keep edges to 129 bytes", "use receiver-pinned interfaces", "join edge sets by union"],
  "check": ["combine_conflict", "root_mismatch", "no_head", "head and digest checks"]
}
```

## Graph

- ← [bit-1.md](bit-1.md)
- → [../systems/run-campaign.md](run-campaign.md)

## Composition

```toml { type: notebook.cell }
input = "flat edges, raw levels, and receiver interface pins"
output = "joined head or refusal"
edge_bytes = 129
hash = "SHA-256"
levels = "raw bytes; no web decoding"
vectors = "vectors/port-1/vectors.json"
```

## Indications

- Join independent port edges by set union.
- Combine channel levels at the receiver under the agreed operator.

## Contraindications

- Do not include `.web` weights in an edge.
- Do not apply sender-attached weights; use the receiver's pinned blob.
- Do not serialize levels in the edge or message.

## Algorithm

### Variables

```toml { type: notebook.cell }
objective = "derive a new receiver head from a flat edge set"

[independent]
src = "32-byte source head"
iface = "32-byte receiver-pinned interface id"
combine = "u8: none=0, id=1, cat=2, max=3"
levels = "raw byte rows in channel order"

[dependent]
out = "SHA-256 of one raw levels byte string"
dst = "SHA-256 port1 edge destination"
edge_id = "SHA-256 port1 edge identity"
head = "SHA-256 port1 joined head"

[controlled]
pin = "receiver map from web root to opaque .web blob"
message = "want, have, same, or refuse; never .web levels"
```

### Process

An edge is `src32 || dst32 || out32 || iface32 || combine_u8`, exactly 129 bytes. Its identity is `sha256("port1\0" || edge)`. For raw levels `L`, `out = sha256(L)` and `dst = sha256("port1\0" || src || iface || combine_u8 || out)`. An edge never mutates its source head.

The receiver looks up the opaque blob pinned at `iface`; absence refuses as `unpinned`, and its hash must equal `iface`. Check `sha256(levels) == out`, then recompute `dst`. Sender-attached weights whose hash differs from `iface` refuse as `root_mismatch`; matching sender bytes are still not applied.

For a cut `(receiver, iface)`, every edge must agree on `combine`, or refuse as `combine_conflict`. `none` and `id` refuse with no head when the bag contains at least two distinct edges. `cat` concatenates levels in ascending raw edge-id order. `max` takes elementwise uint8 maximum. The joined head is `sha256("port1-join\0" || combine_u8 || lp32(sorted edge ids) || sha256(joined_levels))`. Edge-set join is set union.

## Citations

| Pin | Claim used here | Boundary |
|---|---|---|
| `~/work/wet171/DESIGN.md` | port1 edge, pin, combine, and joined-head formats | Authority for this version |

## Falsification

| Mutation | Expected break |
|---|---|
| Change any edge byte | Edge identity changes |
| Supply sender weights not hashing to iface | Refuse with `root_mismatch` |
| Combine two edges with `none` or `id` | Refuse with no head |
| Permute set insertion order | Joined head remains unchanged |

## Licence

MIT
