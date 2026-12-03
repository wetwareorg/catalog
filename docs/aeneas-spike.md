# Aeneas extraction spike

`type: evaluation.note` · non-normative. This note evaluates extraction candidates only and changes no upstream implementation.

The pure decision and formula layers are more suitable than runtime or I/O boundaries for a Rust-to-Lean extraction experiment.

## Specification

```json { type: notebook.cell }
{
  "id": "docs/aeneas-spike.md",
  "type": "evaluation.note",
  "role": "record extraction-spike candidates and limits",
  "reads": ["helix/critic/core", "janeway/src/rule.rs", "janeway/src/fol.rs"],
  "writes": [],
  "must": ["keep this evaluation-only", "make no extraction or correctness claim"],
  "check": ["pure-function boundary", "toolchain compatibility", "model-to-source correspondence"]
}
```

## Graph

- ← [../lean/AUDIT.md](../lean/AUDIT.md)
- → [../systems/bit-1.md](../systems/bit-1.md)

## Composition

```toml { type: notebook.cell }
candidate = ["helix/critic/core", "janeway/src/rule.rs", "janeway/src/fol.rs"]
method = ["Aeneas", "Charon"]
stage = "evaluation only"
result = "no extracted artifacts"
```

## Indications

- Assess whether pure Rust code has stable inputs, outputs, and types suited to extraction.
- Identify translation and version constraints before proposing a proof-bound implementation.

## Contraindications

- Do not infer successful extraction from this note.
- Do not include asynchronous, provider, filesystem, or network effects in a pure-core candidate.

## Algorithm

### Variables

```toml { type: notebook.cell }
objective = "select an evaluation candidate without changing source"

[independent]
rust_module = "helix critic core | janeway rule | janeway fol"
tool = "Aeneas | Charon"

[dependent]
finding = "candidate | boundary risk | toolchain blocker"

[controlled]
scope = "evaluation only"
claim = "no extraction has been run"
```

### Process

`helix/critic/core/src/lib.rs` is `no_std` with `alloc`; its rank checks, set joins, roots, and `O(x)` encoding are pure, while its hash API depends on `sha2` and its data uses `BTreeMap`, `BTreeSet`, `Vec`, and borrowed strings. The small `janeway/src/rule.rs` outcome/status functions are pure matches over a closed verdict enum. In `janeway/src/fol.rs`, parsing, canonicalization, signature checks, and assembly-index traversal are deterministic, but use `String`, ordered collections, recursive syntax trees, and `serde_json` string quoting. These are candidate boundaries, not proof of Aeneas/Charon support; toolchain compatibility and coverage remain untested. No source was changed and no extraction result is claimed.

```mermaid { type: notebook.cell }
stateDiagram-v2
    [*] --> IdentifyPureBoundary
    IdentifyPureBoundary --> EvaluateTooling
    EvaluateTooling --> Candidate
    EvaluateTooling --> Blocker
    Candidate --> [*]
    Blocker --> [*]
```

```mermaid { type: notebook.cell }
flowchart LR
    Rust[Pure Rust candidate] --> Tool[Aeneas or Charon evaluation]
    Tool --> Finding[Candidate or blocker]
```

```csv { type: notebook.cell }
operator,law
controls,make no source changes
design,compare pure functions and type boundaries
transport,record candidate findings only
stopping,stop before extraction
search,inspect the named Rust modules
filters,exclude runtime and I/O behavior
recovery,record toolchain gaps as unverified
```

Symbolic reasoning. `type: sandbox.playground`.

```tla { type: notebook.cell }
---- MODULE ExtractionScope ----
Candidate == "pure"
====
```

```lisp { type: notebook.cell }
(defun extraction-scope (candidate) candidate)
```

```lean { type: notebook.cell }
def Ti (pureBoundary : Bool) : Bool := pureBoundary
```

```bend { type: notebook.cell }
def breakpoint := 1
```

## Citations

| Pin | Claim used here | Boundary |
|---|---|---|
| `wetwareorg/helix/critic/core` | Candidate module named for evaluation | Source was not extracted |
| `wetwareorg/janeway/src/rule.rs` | Decision rule candidate | Source was not extracted |
| `wetwareorg/janeway/src/fol.rs` | Formula layer candidate | Source was not extracted |

## Falsification

The evaluation claim is contradicted if any named candidate requires runtime or I/O effects for the pure function under consideration.

## Licence

MIT
