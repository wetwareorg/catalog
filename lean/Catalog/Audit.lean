import Lean
import Catalog.Msg

namespace Catalog.Audit

open Lean (Json)

def stringField (value : Json) (name : String) : String :=
  (value.getObjValD name).getStr?.toOption.getD ""

def natField (value : Json) (name : String) : Option Nat :=
  (value.getObjValD name).getNat?.toOption

def arrayField (value : Json) (name : String) : Array Json :=
  (value.getObjValD name).getArr?.toOption.getD #[]

def isHex (character : Char) : Bool :=
  decide ('0' ≤ character ∧ character ≤ '9')
    || decide ('a' ≤ character ∧ character ≤ 'f')

def lowerHex (value : String) (length : Nat) : Bool :=
  value.length == length && value.toList.all isHex

def checkGitRoots (value : Json) : Bool :=
  let step := value.getObjValD "step"
  let stepHex := stringField step "hex"
  let roots := arrayField value "trie_roots"
  let counts := roots.toList.map (natField · "key_count")
  stringField value "format" == "git/1"
    && lowerHex (stringField value "vid") 64
    && lowerHex (stringField value "eid") 64
    && lowerHex (stringField value "root") 64
    && natField step "length" == some 108
    && lowerHex stepHex 216
    && stepHex.toList.take 8 == "67697431".toList
    && lowerHex (stringField step "previous_root") 64
    && lowerHex (stringField step "delta_root") 64
    && lowerHex (stringField step "next_root") 64
    && roots.toList.all (fun root => lowerHex (stringField root "root") 64)
    && counts == [some 0, some 1, some 2, some 5]

def checkMessages : Bool :=
  Catalog.Msg.parseFields ["verb", "root", "unknown"] (.same []) ==
    .refuse "unknown_field"

def auditFile (path : System.FilePath) (check : Json → Bool) : IO (Except String Unit) := do
  let text ← IO.FS.readFile path
  match Json.parse text with
  | .error message => return .error message
  | .ok value =>
      if check value then return .ok ()
      else return .error "vector structure refused"

def auditGit (directory : System.FilePath) : IO (Except String Unit) :=
  auditFile (directory / "vectors.json") checkGitRoots

def auditMsg (directory : System.FilePath) : IO (Except String Unit) := do
  if !checkMessages then return .error "closed message check failed"
  auditFile (directory / "vectors.json") checkGitRoots

end Catalog.Audit
