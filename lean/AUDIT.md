# Lean vector auditors

`type: evaluation.note` · non-normative. The normative byte formats remain in the registered system specifications.

Three Lean executables recompute the generated git/1, bit/1, BLAKE3, and transcript vectors.

## Specification

```json { type: notebook.cell }
{
  "id": "lean/AUDIT.md",
  "type": "evaluation.note",
  "role": "describe the Lean vector auditors",
  "reads": ["../vectors/git-1/vectors.json", "../vectors/bit-1/vectors.json", "../vectors/blake3/vectors.json", "../vectors/transcript-1/"],
  "writes": [],
  "must": ["pin Lean v4.35.0", "recompute BLAKE3 roots, stamps, and transcript events"],
  "check": ["lake build", "crdt-audit", "msg-audit", "transcript-audit"]
}
```

## Graph

- → [../docs/aeneas-spike.md](../docs/aeneas-spike.md)
- ← [../systems/git-1.md](../systems/git-1.md)

## Composition

```toml { type: notebook.cell }
toolchain = "leanprover/lean4:v4.35.0"
executables = ["crdt-audit", "msg-audit", "transcript-audit"]
default_vectors = "../vectors/git-1"
checks = ["BLAKE3 vectors", "git/1 hashes and D1-D6 refusals", "bit/1 work and leading-zero bits", "git1-transcript/1 events"]
```

## Indications

- Run `cd lean && lake exe crdt-audit ../vectors/git-1`.
- Run `cd lean && lake exe msg-audit ../vectors/git-1`.
- Run `cd lean && lake exe transcript-audit ../vectors/transcript-1/valid.json`.

## Contraindications

- The auditors recompute the specified byte formats from the checked-in inputs.
- They do not replace the Python reference-vector tests.

## Algorithm

### Variables

```toml { type: notebook.cell }
objective = "recompute git/1, bit/1, and transcript vector semantics"

[independent]
directories = ["vectors/git-1", "vectors/bit-1", "vectors/blake3", "vectors/transcript-1"]
executables = ["crdt-audit", "msg-audit", "transcript-audit"]

[dependent]
result = "ok | error with catalog refusal code"
hashes = "recomputed by pure-Lean BLAKE3"

[controlled]
inputs = "generated JSON fixtures"
messages = "closed want/have/same/refuse constructors"
```

### Process

```mermaid { type: notebook.cell }
stateDiagram-v2
    [*] --> ReadVectors
    ReadVectors --> Refuse: invalid JSON, hash, stamp, or event
    ReadVectors --> CheckMessages: msg-audit
    ReadVectors --> Accept: hashes and semantics match
    CheckMessages --> Accept: closed constructors
    Accept --> [*]
    Refuse --> [*]
```

```mermaid { type: notebook.cell }
flowchart LR
    G[vectors/git-1] --> C[crdt-audit]
    G --> M[msg-audit]
    T[vectors/transcript-1] --> A[transcript-audit]
    C --> R[semantic result]
    M --> R
    A --> R
```

```csv { type: notebook.cell }
operator,law
controls,recompute each digest and check its derived structures
design,apply git/1 and bit/1 rules to supplied inputs
transport,read vectors/git-1 and vectors/transcript-1
stopping,return an error with the failing refusal code
search,read the caller-supplied git vector directory
filters,check BLAKE3 test inputs at the published lengths
recovery,report the failed semantic check
```

Symbolic reasoning. `type: sandbox.playground`.

```tla { type: notebook.cell }
---- MODULE AuditShape ----
VARIABLES root
Valid == Len(root) = 64
====
```

```lisp { type: notebook.cell }
(defun valid-root (root) (= (length root) 64))
```

```lean { type: notebook.cell }
def Ti (root : String) : Bool := root.length == 64
```

```bend { type: notebook.cell }
def breakpoint := 64
```

## Citations

| Pin | Claim used here | Boundary |
|---|---|---|
| `lean/Catalog/Blake3.lean` | Pure-Lean BLAKE3 implementation | Hashes are checked against the published vectors |
| `lean/Catalog/Audit.lean` | git/1 and bit/1 vector recomputation | Reads generated reference inputs |
| `lean/Catalog/Transcript.lean` | git1-transcript/1 event audit | Returns catalog refusal codes |

## Falsification

Changing a digest, stamp, transcript root, step, or refusal code makes the corresponding auditor reject the fixture.

## Licence

MIT
