import Catalog.Audit

def main (args : List String) : IO UInt32 := do
  let directory := System.FilePath.mk (args.headD "../vectors/git-1")
  match ← Catalog.Audit.auditMsg directory with
  | .ok () =>
      IO.println s!"ok {directory}: closed message and git/1 vector structure"
      return 0
  | .error message =>
      IO.eprintln s!"FAIL {directory}: {message}"
      return 1
