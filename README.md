# catalog

**Normative primitives, Lean 4 proofs, and golden vectors for the wetware Reactor Networking Protocol (`P == NP`, HOTL — Human Out of the Loop).**

> Academic research material. Not a formulary, prescription, clinical recommendation, or proof of patient benefit. (Full text: [`DISCLAIMER`](DISCLAIMER).)

## Primitives

| Primitive | Spec | Role |
|---|---|---|
| **`git/1`** | [`systems/git-1.md`](systems/git-1.md) | Monotone BLAKE3 Merkle-CRDT DAH (`⊔`): coordination-free joins with explicit `(id, rank)` acyclicity (`D1`–`D6`) and 108-byte steps. |
| **`bit/1`** | [`systems/bit-1.md`](systems/bit-1.md) | Rivalrous edge admission (`∩`): anonymous single-use BLAKE3 Hashcash postage outside the graph core, swappable for channel physics under `P == NP`. |
| **`port/1`** | [`systems/port-1.md`](systems/port-1.md) | Flat 129-byte edge citing a receiver-pinned canonical `web1` shallow neural network (`<= 65,536` B), verified locally via Q30 `exact_forward` (`bad_weight` on opaque pins, receiver-declared `combine`, cone-scoped `max`, zero signature suites). |
| **`netmap/1`** | [`systems/netmap-1.md`](systems/netmap-1.md) | Key-free mirror/blind-relay projection and bounded distributive grant lattice (`∪` allow-only grants + P16 meet `∩`, zero `deny`, `via` path checks). |

## Verification

```sh
python -m pip install -r vectors/ref/requirements.txt
python -m unittest discover -s vectors/ref -v
python scripts/lint_ownership.py
(cd lean && lake build && lake exe crdt-audit ../vectors/git-1 && lake exe msg-audit ../vectors/git-1)
```

Normative contract: [`docs/follow-agent-contract.md`](docs/follow-agent-contract.md). Lean 4 (`v4.35.0`) proofs in [`lean/Catalog/`](lean/Catalog/) (`MerkleCrdt`, `Hashcash`, `Membrane`, `Msg`, `Edge`, `Audit`) contain zero `sorry` or `axiom`.

## Reactor Networking Stack

| Repository | Role |
|---|---|
| [`wetwareorg/catalog`](https://github.com/wetwareorg/catalog) | Normative primitives (`git/1`, `bit/1`, `port/1`, `netmap/1`), Lean 4 proofs, and golden vectors |
| [`wetwareorg/web`](https://github.com/wetwareorg/web) | Bounded `web1` shallow neural networks, Q30 `exact_forward`, `deep1`, `kline1`, `surface1`, `port1` |
| [`wetwareorg/helix`](https://github.com/wetwareorg/helix) | Open-web `msg/1` reactor networking protocol and live endpoint (`getwetware.xyz`) |
| [`wetwareorg/janeway`](https://github.com/wetwareorg/janeway) | Interactive falsification and sandboxed verification boundary |
| [`wetwareorg/popper`](https://github.com/wetwareorg/popper) | Autonomous HOTL (Human Out of the Loop) bounded charter and 1-bit verdict auto-research loop |
| [`wetwareorg/procedure`](https://github.com/wetwareorg/procedure) | Local cell-side Thinking Reactor loop (`.pro`, axiom 9 specification-only output) |
| [`wetwareorg/research`](https://github.com/wetwareorg/research) | Protocol doctrine, open problems, and executable falsification checks |
| [`wetwareorg/verifier`](https://github.com/wetwareorg/verifier) | Horizontal deterministic CPU verifier: pinned-law consistency and trace replay over artifact roots (`verified` / `refuted` / closed refusal receipts); pins `Catalog.Membrane` (`netmap/1`) |

## Licence

MIT, see [`LICENSE`](LICENSE).
