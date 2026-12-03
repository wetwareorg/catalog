import Catalog.Transcript

def main (args : List String) : IO UInt32 := do
  let path := System.FilePath.mk (args.headD "../vectors/transcript-1/valid.json")
  match ← Catalog.Transcript.auditFile path with
  | .ok () =>
      IO.println s!"ok {path}: git1-transcript/1"
      return 0
  | .error message =>
      IO.eprintln s!"FAIL {path}: {message}"
      return 1
