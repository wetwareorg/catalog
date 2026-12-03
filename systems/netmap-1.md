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
- → [run-campaign.md](run-campaign.md)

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

- Do not include OIDC identities, emails, node keys, key-expiry locks, `pq_proof`, or `deny` rules anywhere in `netmap/1` (top-level or nested, including `via_groups` keys) or grant policies (`forbidden_field`).
- Do not accept plaintext `http://`/`ws://`, embedded URL credentials, or duplicate mirror/relay IDs (`bad_netmap`).
- Do not auto-enroll any `candidate_pins` entry into receiver `PORT_PINS` or `PORT_TRUST_CONE`.
- Do not trust a blind relay to attest validity; P5 receiver verification (BLAKE3 trie proofs + local Q30 `web1` replay + independent-origin agreement) always runs at the receiver.

## Algorithm

### Variables

```toml { type: notebook.cell }
objective = "validate key-free mirror projections, distinct-origin via admission, and bounded distributive grants"

[independent]
doc = "netmap/1 JSON descriptor"
allowed_mirrors = "receiver-reachable mirror IDs"
grants = "local allow-only capability sets"

[dependent]
netmap_id = "BLAKE3-256 commitment to canonical netmap/1 JSON"
projected = "presheaf restriction pi_v(doc)"
attenuated = "meet-attenuated capability set"

[controlled]
max_candidates = 256
max_pin_bytes = 65536
min_independent_paths = 2
```

### Process

The canonical `netmap/1` object has exact fields `{format, mirrors, relays, via_groups, candidate_pins}` with `format == "netmap/1"`. Validation recursively scans the JSON tree (up to bounded depth) for banned fields (`oidc`, `email`, `scim`, `node_key`, `key_expiry`, `pq_proof`, `sig`, `deny`) and refuses any match as `forbidden_field`. Mirror and relay URLs must be `https://` with non-empty hostname and zero credentials; mirror IDs, relay IDs, `via_groups` member lists, and `candidate_pins` (bounded to 256) must be unique (`bad_netmap` otherwise). Its content address is `b3("netmap/1\0" || canonical_json(doc))`. Subgraph projection `project_netmap(doc, allowed_mirrors)` restricts `mirrors`, `relays`, and `via_groups` to the receiver's reachable view (`empty_projection` if empty).

`admits_via` fails closed on empty `via_groups` and requires at least one observed witness in every group; `admits_independent_origins` requires at least `min_independent_paths` (default `2`) distinct HTTPS origins. `LocalPinRegistry` separates untrusted `candidate_pins` (`advertise_candidate`, capped at `256` entries / `65,536` B, `too_large` on overflow) from locally admitted canonical `web1` pins (`admit_local_pin`).

Local capability compilation pairs deny-by-default additive allow-only grants (`grantJoin = ∪`, bottom `∅`) with P16 delegation attenuation (`meet = ∩`). `lean/Catalog/Membrane.lean` proves the bounded distributive lattice laws (`grant_assoc`, `grant_comm`, `grant_idem`, `grant_empty_left/right`, `meet_empty_right`, `grant_absorb_meet`, `meet_absorb_grant`, `meet_distributes_grant`, `grant_distributes_meet`, `grant_monotone`, `no_escalation`), fail-closed `admitsViaGroups`, and TKA-class `PinRegistry` isolation with zero `sorry` or `axiom`.

## Citations

| Pin | Claim used here | Boundary |
|---|---|---|
| `vectors/netmap-1/schema.json` & `vectors/ref/netmap1.py` | `netmap/1` schema, projection, and distributive grant checks | Authority for this version |
| `lean/Catalog/Membrane.lean` | Machine-checked Lean 4 proofs of `(∪, ∩, ∅)`, `admitsViaGroups`, and `PinRegistry` | Zero `sorry` / `axiom` |

## Falsification

| Mutation | Expected break |
|---|---|
| Add `oidc`, `node_key`, `key_expiry`, `pq_proof`, or `deny` (top-level, nested, or as `via_groups` key) | Refuse with `forbidden_field` |
| Supply `http://` URL, embedded URL credentials, or duplicate relay ID | Refuse with `bad_netmap` |
| Project onto an empty mirror set | Refuse with `empty_projection` |
| Pass empty `via_groups` or omit a required `via` witness mirror | `admits_via` returns `false` |
| Supply two mirrors sharing one HTTPS origin | `admits_independent_origins(..., 2)` returns `false` |
| Check `(a ∪ b) ∩ c` vs `(a ∩ c) ∪ (b ∩ c)` | Equal for all capability sets |

## Licence

MIT
