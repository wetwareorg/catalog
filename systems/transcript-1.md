# git1-transcript/1

`git1-transcript/1` records and audits append and synchronization events for multiple `git/1` mirrors. Its canonical JSON is UTF-8, sorted by key, indented by two spaces, terminated by one LF, and uses lowercase hex. The closed wire schema is `vectors/transcript-1/schema.json`.

The top-level object fixes the format, the 40-hex catalog commit, a `bit/1` scope, a u8 minimum difficulty, at least two mirror final roots, and ordered events. Mirror state starts as the empty `git/1` graph.

An `append` contains the mirror, challenge and stamp, a `git/1` delta graph, previous/delta/new roots, and the 108-byte step. Validate the delta against the mirror state with the six rules and refusal codes in [git-1](git-1.md), allowing references to vertices already in that state. Recompute all roots and the step. The stamp must match the transcript scope, delta root, and event challenge; challenges are single-use across append and refuse events; stamp difficulty must meet the minimum and its BLAKE3 work must satisfy the declared bits.

A `sync` checks the destination's previous root, joins the source graph into the destination using `git/1`, and checks the resulting root. A `refuse` records a submitted append and a refusal code; the auditor recomputes the append checks and accepts the record only when the same code is warranted. Refusal does not change mirror state.

At end of input, each mirror's computed root must equal its declared final root and all mirrors must converge. Any failed event reports its zero-based index and the applicable `git/1` or `bit/1` refusal code. `bit/1` stamp semantics are defined in [bit-1](bit-1.md).
