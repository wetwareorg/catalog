# Lean vector auditors

`type: evaluation.note` · non-normative. The normative byte formats remain in the registered system specifications.

Two Lean executables read the generated git/1 vectors and check the shape of roots and transition bytes.

## Specification

```json { type: notebook.cell }
{
  "id": "lean/AUDIT.md",
  "type": "evaluation.note",
  "role": "describe the structure-only Lean vector auditors",
  "reads": ["../vectors/git-1/vectors.json", "Catalog/Audit.lean"],
  "writes": [],
  "must": ["pin Lean v4.35.0", "distinguish structural checks from hash recomputation"],
  "check": ["lake build", "crdt-audit", "msg-audit"]
}
```

## Graph

- → [../docs/aeneas-spike.md](../docs/aeneas-spike.md)
- ← [../systems/git-1.md](../systems/git-1.md)

## Composition

```toml { type: notebook.cell }
toolchain = "leanprover/lean4:v4.35.0"
executables = ["crdt-audit", "msg-audit"]
default_vectors = "../vectors/git-1"
checks = ["hex root shape", "108-byte step shape", "closed message refusal"]
```

## Indications

- Run `cd lean && lake exe crdt-audit ../vectors/git-1`.
- Run `cd lean && lake exe msg-audit ../vectors/git-1`.

## Contraindications

- The auditors check vector structure, not BLAKE3 outputs.
- They do not replace the Python reference-vector tests.

## Algorithm

### Variables

```toml { type: notebook.cell }
objective = "refuse malformed git/1 root vectors"

[independent]
directory = "vectors/git-1"
executable = "crdt-audit | msg-audit"

[dependent]
result = "ok | error"
shape = "lowercase roots and fixed step length"

[controlled]
hashes = "opaque to Lean"
messages = "closed want/have/same/refuse constructors"
```

### Process

```mermaid { type: notebook.cell }
stateDiagram-v2
    [*] --> ReadVectors
    ReadVectors --> Refuse: invalid JSON or shape
    ReadVectors --> CheckMessages: msg-audit
    ReadVectors --> Accept: crdt-audit
    CheckMessages --> Accept: closed constructors
    Accept --> [*]
    Refuse --> [*]
```

```mermaid { type: notebook.cell }
flowchart LR
    V[vectors/git-1] --> C[crdt-audit]
    V --> M[msg-audit]
    C --> R[shape result]
    M --> R
```

```csv { type: notebook.cell }
operator,law
controls,keep the hash functions uninterpreted
design,parse and check the vector envelope
transport,read vectors/git-1
stopping,return an error on malformed shape
search,read the caller-supplied vector directory
filters,do not claim cryptographic recomputation
recovery,report the failed structure check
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
| `lean/Catalog/Audit.lean` | Structure-only executable checks | Does not implement BLAKE3 |

## Falsification

Removing a root field or changing the step length makes `crdt-audit` reject the vector file.

## Licence

MIT
