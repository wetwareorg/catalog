import Lean
import Catalog.Audit

namespace Catalog.Transcript

open Lean (Json)
open Catalog.Audit

def topKeys := ["format", "catalog", "scope", "min_bits", "mirrors", "events"]
def appendKeys :=
  ["kind", "mirror", "challenge", "stamp", "delta", "previous_root",
    "delta_root", "root", "step"]
def refuseKeys := appendKeys ++ ["code"]
def syncKeys := ["kind", "from", "to", "previous_root", "root"]
def stampKeys := ["scope", "payload", "challenge", "counter", "bits"]

def indentation (depth : Nat) : String :=
  String.ofList (List.replicate (depth * 2) ' ')

def escapeCanonicalChar (acc : String) (character : Char) : String :=
  if character == '"' then acc ++ "\\\""
  else if character == '\\' then acc ++ "\\\\"
  else if character.toNat == 8 then acc ++ "\\b"
  else if character.toNat == 9 then acc ++ "\\t"
  else if character.toNat == 10 then acc ++ "\\n"
  else if character.toNat == 12 then acc ++ "\\f"
  else if character.toNat == 13 then acc ++ "\\r"
  else if character.toNat < 32 then
    let code := character.toNat
    let digits := List.range 4 |>.map fun index =>
      hexChars[(code / 16 ^ (3 - index)) % 16]!
    acc ++ "\\u" ++ String.ofList digits
  else acc.push character

def canonicalString (value : String) : String :=
  "\"" ++ value.toList.foldl escapeCanonicalChar "" ++ "\""

partial def canonicalJson (value : Json) (depth : Nat := 0) : String :=
  match value with
  | .arr values =>
      if values.isEmpty then "[]"
      else
        "[\n" ++ String.intercalate ",\n"
          (values.toList.map fun item =>
            indentation (depth + 1) ++ canonicalJson item (depth + 1))
          ++ "\n" ++ indentation depth ++ "]"
  | .obj object =>
      let properties := object.toList
      if properties.isEmpty then "{}"
      else
        "{\n" ++ String.intercalate ",\n"
          (properties.map fun (key, item) =>
            indentation (depth + 1) ++ canonicalString key ++ ": "
              ++ canonicalJson item (depth + 1))
          ++ "\n" ++ indentation depth ++ "}"
  | .str text => canonicalString text
  | _ => Json.compress value

def exactKeys (value : Json) (expected : List String) : Bool :=
  match value.getObj?.toOption with
  | none => false
  | some object =>
      let actual := object.toList.map Prod.fst
      actual.length == expected.length && expected.all (fun key => actual.contains key)

def getString? (value : Json) (name : String) : Option String :=
  (value.getObjValD name).getStr?.toOption

def requireSome {α : Type} (value : Option α) (message : String) : Except String α :=
  match value with
  | some item => .ok item
  | none => .error message

def validMirrorName (name : String) : Bool :=
  match name.toList with
  | [] => false
  | first :: rest =>
      1 ≤ name.length && name.length ≤ 64
        && 'A' ≤ first && first ≤ 'Z'
        && rest.all fun character =>
          ('A' ≤ character && character ≤ 'Z')
            || ('a' ≤ character && character ≤ 'z')
            || ('0' ≤ character && character ≤ '9')
            || character == '_' || character == '-'

def mirrors? (value : Json) : Option (List (String × Bytes)) := do
  let object ← (value.getObjValD "mirrors").getObj?.toOption
  object.toList.mapM fun (name, root) => do
    let text ← root.getStr?.toOption
    if !validMirrorName name || !lowerHex text 64 then none
    else do
      let bytes ← decodeHex text.toList
      if bytes.length == 32 then some (name, bytes) else none

def graphRootsEqual (claimed : Json) (name : String) (graph : GitGraph) : Bool :=
  getString? claimed name == some (bytesToHex (gitRoot graph))

def stateGraph (states : List (String × GitGraph)) (name : String) : Option GitGraph :=
  (states.find? (fun entry => entry.1 == name)).map Prod.snd

def updateState (states : List (String × GitGraph)) (name : String)
    (graph : GitGraph) : List (String × GitGraph) :=
  states.map fun entry => if entry.1 == name then (name, graph) else entry

def firstShapeCode (graph : GitGraph) : Option String :=
  graph.edges.foldl (fun result edge =>
    match result with
    | some code => some code
    | none => edgeShapeCode edge) none

def joinCode (left delta : GitGraph) : Option String :=
  match firstShapeCode left, firstShapeCode delta with
  | some code, _ => some code
  | none, some code => some code
  | none, none => validateGraph
      { vertices := left.vertices ++ delta.vertices
        edges := left.edges ++ delta.edges } false

def joinedGraph (left delta : GitGraph) : GitGraph :=
  { vertices := left.vertices ++ delta.vertices
    edges := left.edges ++ delta.edges }

def maxRank (graph : GitGraph) : Nat :=
  (graph.vertices.map GitVertex.rank).foldl Nat.max 0

def appendFailure (event : Json) (state : GitGraph) (scope : String)
    (minimum : Nat) (seen : List Bytes) : Option String :=
  match parseGitGraph (event.getObjValD "delta") with
  | none => some "bad_stamp"
  | some delta =>
      if !checkGraphHashes delta then some "bad_stamp"
      else
        match joinCode state delta with
        | some code => some code
        | none =>
            let joined := joinedGraph state delta
            let previousRoot := gitRoot state
            let deltaRoot := gitRoot delta
            let nextRoot := gitRoot joined
            if !graphRootsEqual event "previous_root" state
                || !graphRootsEqual event "delta_root" delta
                || !graphRootsEqual event "root" joined then
              some "root_mismatch"
            else
              let step :=
                "git1".toUTF8.data.toList ++ previousRoot ++ deltaRoot ++ nextRoot
                  ++ be64 (maxRank joined)
              if getString? event "step" != some (bytesToHex step) then
                some "bad_head"
              else
                match getString? event "challenge" with
                | none => some "bad_stamp"
                | some challengeText =>
                    if !lowerHex challengeText 64 then some "bad_stamp"
                    else
                      let challenge := (decodeHex challengeText.toList).getD []
                      let stamp := event.getObjValD "stamp"
                      if !exactKeys stamp stampKeys then some "bad_stamp"
                      else if getString? stamp "scope" != some scope
                          || getString? stamp "payload" != some (bytesToHex deltaRoot)
                          || getString? stamp "challenge" != some challengeText then
                        some "stamp_mismatch"
                      else
                        let known := [challenge]
                        let stampCode := checkBitStamp stamp minimum known seen
                        if stampCode == "ok" then none else some stampCode

def processEvents (events : List Json) (index : Nat) (scope : String)
    (minimum : Nat) (states : List (String × GitGraph)) (seen : List Bytes) :
    Except String (List (String × GitGraph)) := do
  match events with
  | [] => pure states
  | event :: rest =>
      let kind := stringField event "kind"
      if kind == "append" || kind == "refuse" then
        let expected := if kind == "append" then appendKeys else refuseKeys
        if !exactKeys event expected then throw s!"event {index}: bad_stamp"
        let mirror ← requireSome (getString? event "mirror") s!"event {index}: bad_stamp"
        let state ← requireSome (stateGraph states mirror) s!"event {index}: bad_stamp"
        let challengeText ← requireSome (getString? event "challenge") s!"event {index}: bad_stamp"
        let challenge ← requireSome (decodeHex challengeText.toList) s!"event {index}: bad_stamp"
        let failure := appendFailure event state scope minimum seen
        if kind == "append" then
          match failure with
          | some code => throw s!"event {index}: {code}"
          | none =>
              let delta := (parseGitGraph (event.getObjValD "delta")).getD default
              let updated := joinedGraph state delta
              processEvents rest (index + 1) scope minimum
                (updateState states mirror updated) (seen ++ [challenge])
        else
          let claimed := stringField event "code"
          if failure != some claimed then
            throw s!"event {index}: {(failure.getD "bad_stamp")}"
          processEvents rest (index + 1) scope minimum states (seen ++ [challenge])
      else if kind == "sync" then
        if !exactKeys event syncKeys then throw s!"event {index}: bad_stamp"
        let sourceName ← requireSome (getString? event "from") s!"event {index}: bad_stamp"
        let targetName ← requireSome (getString? event "to") s!"event {index}: bad_stamp"
        let source ← requireSome (stateGraph states sourceName) s!"event {index}: bad_stamp"
        let destination ← requireSome (stateGraph states targetName) s!"event {index}: bad_stamp"
        if !graphRootsEqual event "previous_root" destination then
          throw s!"event {index}: root_mismatch"
        match joinCode destination source with
        | some code => throw s!"event {index}: {code}"
        | none =>
            let joined := joinedGraph destination source
            if !graphRootsEqual event "root" joined then
              throw s!"event {index}: root_mismatch"
            processEvents rest (index + 1) scope minimum
              (updateState states targetName joined) seen
      else
        throw s!"event {index}: bad_stamp"

def auditValue (value : Json) : Except String Unit := do
  if !exactKeys value topKeys then throw "event -1: bad_stamp"
  if stringField value "format" != "git1-transcript/1" then throw "event -1: bad_stamp"
  let catalog ← requireSome (getString? value "catalog") "event -1: bad_stamp"
  if !lowerHex catalog 40 then throw "event -1: bad_stamp"
  let scope ← requireSome (getString? value "scope") "event -1: bad_stamp"
  if !validScope scope then throw "event -1: bad_stamp"
  let minimum ← requireSome (natField value "min_bits") "event -1: bad_stamp"
  if minimum > 255 then throw "event -1: bad_stamp"
  let mirrors ← requireSome (mirrors? value) "event -1: bad_stamp"
  if mirrors.length < 2 then throw "event -1: bad_stamp"
  let eventArray ← requireSome
    ((value.getObjValD "events").getArr?.toOption) "event -1: bad_stamp"
  let events := eventArray.toList
  let states := mirrors.map fun (name, _) => (name, { vertices := [], edges := [] })
  let finalStates ← processEvents events 0 scope minimum states []
  let declared := mirrors
  for (name, graph) in finalStates do
    let expected? := (declared.find? (fun pair => pair.1 == name)).map Prod.snd
    let expected ← requireSome expected? "event -1: bad_head"
    if gitRoot graph != expected then throw "event -1: bad_head"
  let roots := finalStates.map fun (_, graph) => gitRoot graph
  if !roots.all (fun root => root == roots.headD []) then
    throw s!"event {events.length}: mismatch"
  pure ()

def auditFile (path : System.FilePath) : IO (Except String Unit) := do
  let text ← IO.FS.readFile path
  match Json.parse text with
  | .error message => return .error message
  | .ok value =>
      if canonicalJson value ++ "\n" != text then
        return .error "event -1: noncanonical JSON"
      else
        return auditValue value

end Catalog.Transcript
