# `NETMAP-1` — key-free mirror, blind-relay, and grant lattice

`type: agent.system` · `spec: wetware.graph` · subordinate to `docs/follow-agent-contract.md`, which governs on any conflict.

Define the key-free `netmap/1` discovery/relay descriptor and the bounded distributive grant lattice (`∪` allow-only grants paired with P16 meet `∩`, zero `deny`) for the Reactor Networking Protocol (`P == NP`, HOTL — Human Out of the Loop).

## Specification

```json { type: notebook.cell }
{
  "id": "systems/netmap-1.md",
  "type": "agent.system",
  "role": "validate key-free netmap/1 projections, graded relay fallback, and bounded distributive grant compilation",
  "reads": ["vectors/netmap-1/schema.json", "vectors/netmap-1/vectors.json"],
  "writes": [],
  "must": [
    "keep netmap/1 closed and free of keys, OIDC identities, or expiry locks",
    "treat candidate_pins as discovery-only (never auto-enrolled into receiver port/1 pins)",
    "compose local grants by allow-only union (∪) with zero deny rules and attenuate delegation by P16 meet (∩)"
  ],
  "check": ["bad_netmap", "forbidden_field", "empty_projection", "distributivity", "via_groups"]
}
```

## Graph

- ← [port-1.md](port-1.md)
- → [../lean/AUDIT.md](../lean/AUDIT.md)

## Composition

```toml { type: notebook.cell }
input = "netmap/1 JSON descriptor, receiver mirror filter, and local allow-only grant sets"
output = "BLAKE3 netmap_id, projected local netmap, and attenuated capability set"
hash = "BLAKE3-256"
tiers = "direct < peer < blind"
vectors = "vectors/netmap-1/vectors.json"
```

## Indications

- Cache mirror and blind-relay maps locally so NAT-ed Thinking Reactors continue syncing when a primary origin is unreachable, converging by `git/1` join (`⊔`) on reconnect.
- Separate untrusted distribution (`candidate_pins` in `netmap/1`) from local reactor-pinned `web1` trust state (`port/1`).
- Compose local autonomous HOTL (Human Out of the Loop) reactor budgets and capabilities monotonically via `(∪, ∩, ∅)` with `via` multi-path verification.

## Contraindications

- Do not include OIDC identities, emails, node keys, key-expiry locks, `pq_proof`, or `deny` rules in `netmap/1` or grant policies (`forbidden_field`).
- Do not auto-enroll any `candidate_pins` entry into receiver `PORT_PINS` or `PORT_TRUST_CONE`.
- Do not trust a blind relay to attest validity; P17 verification (BLAKE3 trie proofs + local Q30 `web1` replay) always runs at the receiver.

## Algorithm

The canonical `netmap/1` object has exact fields `{format, mirrors, relays, via_groups, candidate_pins}` with `format == "netmap/1"`. Its content address is `b3("netmap/1\0" || canonical_json(doc))`. Subgraph projection `project_netmap(doc, allowed_mirrors)` restricts `mirrors` and `via_groups` to the receiver's reachable view (`empty_projection` if empty).

Local capability compilation pairs deny-by-default additive allow-only grants (`grantJoin = ∪`, bottom `∅`) with P16 delegation attenuation (`meet = ∩`). `lean/Catalog/Membrane.lean` proves `grant_assoc`, `grant_comm`, `grant_idem`, `grant_empty_left`, `meet_distributes_grant`, `grant_monotone`, `no_escalation`, and `via_requires_member` with zero `sorry` or `axiom`.

## Citations

| Pin | Claim used here | Boundary |
|---|---|---|
| `vectors/netmap-1/schema.json` & `vectors/ref/netmap1.py` | `netmap/1` schema, projection, and distributive grant checks | Authority for this version |
| `lean/Catalog/Membrane.lean` | Machine-checked Lean 4 proofs of `(∪, ∩, ∅)` and `via` | Zero `sorry` / `axiom` |

## Falsification

| Mutation | Expected break |
|---|---|
| Add `oidc`, `node_key`, `key_expiry`, `pq_proof`, or `deny` to a netmap | Refuse with `forbidden_field` |
| Project onto an empty mirror set | Refuse with `empty_projection` |
| Omit a required `via` witness mirror | `admits_via` returns `false` |
| Check `(a ∪ b) ∩ c` vs `(a ∩ c) ∪ (b ∩ c)` | Equal for all capability sets |

## Licence

MIT
