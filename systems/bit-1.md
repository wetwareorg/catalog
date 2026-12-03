# `BIT-1` — Hashcash edge stamp

`type: agent.system` · `spec: wetware.graph` · subordinate to `docs/follow-agent-contract.md`, which governs on any conflict.

Specify deterministic BLAKE3 Hashcash for rivalrous edge admission, outside the monotone graph core.

## Specification

```json { type: notebook.cell }
{
  "id": "systems/bit-1.md",
  "type": "agent.system",
  "role": "mint and verify receiver-challenged edge stamps",
  "reads": ["vectors/bit-1/schema.json", "vectors/bit-1/vectors.json"],
  "writes": [],
  "must": ["check the exact bit/1 work preimage", "enforce receiver scope minima", "keep stamps outside git/1"],
  "check": ["bad_stamp", "weak_stamp", "stamp_mismatch", "stale_challenge"]
}
```

## Graph

- ← [../docs/aeneas-spike.md](../docs/aeneas-spike.md)
- → [port-1.md](port-1.md)

## Composition

```toml { type: notebook.cell }
input = "stamp, receiver minimum, and single-use challenge registry"
output = "accept or refusal code"
hash = "BLAKE3-256"
scope = "[a-z0-9_.:/-]{1,64}"
vectors = "vectors/bit-1/vectors.json"
```

## Indications

- Admit rivalrous edge traffic with receiver-issued challenges and deterministic work.
- Replace or layer edge admission without changing git/1 bytes.

## Contraindications

- Do not put stamps, challenge state, or work costs in the git/1 core.
- Do not treat work as ownership, payment, or an authorship ceremony.

## Algorithm

### Variables

```toml { type: notebook.cell }
objective = "verify a single-use edge stamp"

[independent]
scope = "receiver-selected lower-case scope"
payload = "32-byte edge payload identifier"
challenge = "receiver-issued 32-byte nonce"
bits = "u8 difficulty"

[dependent]
counter = "smallest valid u64 from zero when minting"
work = "BLAKE3-256 digest"
result = "ok or one refusal code"

[controlled]
encoding = "lp(scope) and u64_be(counter)"
minimum = "receiver minimum difficulty for scope"
```

### Process

The closed stamp object is `{scope, payload, challenge, counter, bits}`. `payload` and `challenge` are lowercase 32-byte hex. The work preimage is `b3("bit/1\0" || lp(scope_utf8) || payload32 || challenge32 || u64_be(counter))`; it is valid when its leading zero-bit count is at least `bits`. Minting scans counters from zero and returns the first valid one.

Refuse malformed shape as `bad_stamp`, difficulty below the receiver minimum as `weak_stamp`, wrong expected `scope`/`payload` or insufficient work as `stamp_mismatch`, and an unknown or already-consumed challenge as `stale_challenge`. Consume a challenge only after successful verification.

Under strict `P == NP`, computational Hashcash is a classical anti-spam throttle rather than a cryptographic security boundary: only the receiver-issued single-use challenge slot and physical/capability channel physics survive, and `bit/1` sits outside `git/1` so it can be replaced without altering graph core bytes.

## Banned terms

The following ownership and payment primitives are banned from normative core contracts: `ERC-721`, `ERC721`, `ownerOf`, `Token-2022`, `x402`, `PAYMENT-`, `payTo`, `payer`.

## Citations

| Pin | Claim used here | Boundary |
|---|---|---|
| `vectors/bit-1/schema.json` & `vectors/ref/bit1.py` | bit/1 encoding, verification, and refusal codes | Authority for this version |

## Falsification

| Mutation | Expected break |
|---|---|
| Raise the receiver minimum above stamp bits | `weak_stamp` |
| Change the counter without finding new work | `stamp_mismatch` |
| Verify one challenge twice | second use is `stale_challenge` |
| Add a stamp to a git/1 graph encoding | No git/1 core bytes change |

## Licence

MIT
