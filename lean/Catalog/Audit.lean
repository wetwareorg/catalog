import Lean
import Catalog.Msg
import Catalog.Blake3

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

def hexChars : Array Char := #['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f']

def bytesToHex (bytes : List UInt8) : String :=
  String.ofList (bytes.flatMap fun byte =>
    [hexChars[byte.toNat / 16]!, hexChars[byte.toNat % 16]!])

def blake3Mismatch : List Json → Option String
  | [] => none
  | row :: rest =>
      match natField row "length" with
      | none => some "missing vector length"
      | some length =>
          let input := (List.range length).map fun index => (index % 251).toUInt8
          let actual := bytesToHex (Catalog.Blake3.hash input)
          let expected := stringField row "digest"
          if actual == expected then blake3Mismatch rest
          else some s!"length {length}: expected {expected}, got {actual}"

abbrev Bytes := List UInt8

structure GitVertex where
  id : String
  rank : Nat
  payload : Bytes
  suppliedVid : Bytes
  deriving Inhabited, DecidableEq

structure GitRef where
  vid : Bytes
  rank : Nat
  deriving Inhabited, DecidableEq

structure GitEdge where
  label : String
  src : List GitRef
  tgt : List GitRef
  proof : Bytes
  suppliedEid : Bytes
  deriving Inhabited, DecidableEq

structure GitGraph where
  vertices : List GitVertex
  edges : List GitEdge
  deriving Inhabited, DecidableEq

def hexDigit (character : Char) : Option Nat :=
  if '0' ≤ character && character ≤ '9' then some (character.toNat - '0'.toNat)
  else if 'a' ≤ character && character ≤ 'f' then some (character.toNat - 'a'.toNat + 10)
  else none

def decodeHex : List Char → Option Bytes
  | [] => some []
  | high :: low :: rest => do
      let h ← hexDigit high
      let l ← hexDigit low
      let tail ← decodeHex rest
      pure ((h * 16 + l).toUInt8 :: tail)
  | _ => none

def bytesField (value : Json) (name : String) : Option Bytes :=
  (value.getObjValD name).getStr?.toOption.bind (fun text => decodeHex text.toList)

def exactJsonKeys (value : Json) (expected : List String) : Bool :=
  match value.getObj?.toOption with
  | none => false
  | some object =>
      let actual := object.toList.map Prod.fst
      actual.length == expected.length && expected.all actual.contains

def validGitId (value : String) : Bool :=
  1 ≤ value.length && value.length ≤ 128
    && value.toList.all fun character =>
      ('a' ≤ character && character ≤ 'z')
        || ('A' ≤ character && character ≤ 'Z')
        || ('0' ≤ character && character ≤ '9')
        || character == '_' || character == '.' || character == ':'
        || character == '/' || character == '-'

def parseGitVertex (value : Json) : Option GitVertex := do
  if !exactJsonKeys value ["id", "rank", "payload", "vid"] then none
  let id ← (value.getObjValD "id").getStr?.toOption
  if !validGitId id then none
  let rank ← natField value "rank"
  if rank > 18446744073709551615 then none
  let payload ← bytesField value "payload"
  if payload.length != 32 then none
  let suppliedVid ← bytesField value "vid"
  if suppliedVid.length != 32 then none
  pure ⟨id, rank, payload, suppliedVid⟩

def parseGitRef (value : Json) : Option GitRef := do
  if !exactJsonKeys value ["vid", "rank"] then none
  let vid ← bytesField value "vid"
  if vid.length != 32 then none
  let rank ← natField value "rank"
  if rank > 18446744073709551615 then none
  pure ⟨vid, rank⟩

def parseGitEdge (value : Json) : Option GitEdge := do
  if !exactJsonKeys value ["eid", "label", "proof", "src", "tgt"] then none
  let label ← (value.getObjValD "label").getStr?.toOption
  let srcArray ← (value.getObjValD "src").getArr?.toOption
  let tgtArray ← (value.getObjValD "tgt").getArr?.toOption
  let src ← srcArray.toList.mapM parseGitRef
  let tgt ← tgtArray.toList.mapM parseGitRef
  let proof ← bytesField value "proof"
  if proof.length != 32 then none
  let suppliedEid ← bytesField value "eid"
  if suppliedEid.length != 32 then none
  pure ⟨label, src, tgt, proof, suppliedEid⟩

def parseGitGraph (value : Json) : Option GitGraph := do
  if !exactJsonKeys value ["vertices", "edges"] then none
  let vertexArray ← (value.getObjValD "vertices").getArr?.toOption
  let edgeArray ← (value.getObjValD "edges").getArr?.toOption
  let vertices ← vertexArray.toList.mapM parseGitVertex
  let edges ← edgeArray.toList.mapM parseGitEdge
  pure ⟨vertices, edges⟩

def be32 (number : Nat) : Bytes :=
  [((number / 16777216) % 256).toUInt8, ((number / 65536) % 256).toUInt8,
   ((number / 256) % 256).toUInt8, (number % 256).toUInt8]

def be64 (number : Nat) : Bytes :=
  (List.range 8).map fun index => ((number / 2 ^ ((7 - index) * 8)) % 256).toUInt8

def lp (bytes : Bytes) : Bytes := be32 bytes.length ++ bytes

def gitVid (vertex : GitVertex) : Bytes :=
  Catalog.Blake3.hash
    ("git-v/1".toUTF8.data.toList ++ [0] ++ lp vertex.id.toUTF8.data.toList
      ++ be64 vertex.rank ++ vertex.payload)

def bytesLE : Bytes → Bytes → Bool
  | [], _ => true
  | _ :: _, [] => false
  | left :: lrest, right :: rrest =>
      if left == right then bytesLE lrest rrest else left < right

def sortRefs : List GitRef → List GitRef
  | [] => []
  | ref :: rest =>
      let sorted := sortRefs rest
      let rec insert : List GitRef → List GitRef
        | [] => [ref]
        | current :: tail =>
            if bytesLE ref.vid current.vid then ref :: current :: tail
            else current :: insert tail
      insert sorted

def refBytes (refs : List GitRef) : Bytes :=
  be32 refs.length ++ (sortRefs refs).flatMap fun ref => ref.vid ++ be64 ref.rank

def gitEid (edge : GitEdge) : Bytes :=
  Catalog.Blake3.hash
    ("git-e/1".toUTF8.data.toList ++ [0] ++ lp edge.label.toUTF8.data.toList
      ++ refBytes edge.src ++ refBytes edge.tgt ++ edge.proof)

def gitVertexIds (graph : GitGraph) : List Bytes := graph.vertices.map gitVid
def gitEdgeIds (graph : GitGraph) : List Bytes := graph.edges.map gitEid

partial def uniqueBytes : List Bytes → List Bytes
  | [] => []
  | key :: rest => key :: uniqueBytes (rest.filter (· != key))

def trieBit (key : Bytes) (depth : Nat) : UInt8 :=
  (((key[depth / 8]?.getD 0).toNat / 2 ^ (7 - depth % 8)) % 2).toUInt8

partial def trieTree (keys : List Bytes) (depth : Nat) : Bytes :=
  match uniqueBytes keys with
  | [] => List.replicate 32 0
  | [key] => Catalog.Blake3.hash ("git-leaf/1".toUTF8.data.toList ++ [0] ++ key)
  | values =>
      if depth >= 256 then List.replicate 32 0
      else
        let first := trieBit values.head! depth
        if values.all (fun key => trieBit key depth == first) then
          trieTree values (depth + 1)
        else
          let left := values.filter (fun key => trieBit key depth == 0)
          let right := values.filter (fun key => trieBit key depth == 1)
          Catalog.Blake3.hash
            ("git-node/1".toUTF8.data.toList ++ [0] ++ trieTree left (depth + 1)
              ++ trieTree right (depth + 1))

def trieRoot (keys : List Bytes) : Bytes := trieTree keys 0

def gitRoot (graph : GitGraph) : Bytes :=
  Catalog.Blake3.hash
    ("git-root/1".toUTF8.data.toList ++ [0]
      ++ trieRoot (gitVertexIds graph) ++ trieRoot (gitEdgeIds graph))

def checkGraphHashes (graph : GitGraph) : Bool :=
  graph.vertices.all (fun vertex => vertex.suppliedVid == gitVid vertex)
    && graph.edges.all (fun edge => edge.suppliedEid == gitEid edge)

def graphFromInput (value : Json) (name : String) : Option GitGraph :=
  parseGitGraph (value.getObjValD "audit_inputs" |>.getObjValD name)

def graphField (value : Json) (name : String) : Option GitGraph :=
  parseGitGraph (value.getObjValD name)

def refStrictlySorted : List GitRef → Bool
  | [] | [_] => true
  | first :: second :: rest =>
      bytesLE first.vid second.vid && first.vid != second.vid
        && refStrictlySorted (second :: rest)

def edgeShapeCode (edge : GitEdge) : Option String :=
  if edge.src.isEmpty then some "empty_sources"
  else if edge.tgt.isEmpty then some "empty_targets"
  else if !refStrictlySorted edge.src || !refStrictlySorted edge.tgt then
    some "unsorted_or_dup"
  else none

def tupleEqual (left right : GitVertex) : Bool :=
  left.id == right.id && left.rank == right.rank && left.payload == right.payload

def edgeTupleEqual (left right : GitEdge) : Bool :=
  left.label == right.label && left.src == right.src
    && left.tgt == right.tgt && left.proof == right.proof

def dedupVertices (vertices : List GitVertex) : List GitVertex :=
  vertices.foldl (fun acc v =>
    if acc.any (fun existing => tupleEqual existing v) then acc else acc ++ [v]) []

def dedupEdges (edges : List GitEdge) : List GitEdge :=
  edges.foldl (fun acc e =>
    if acc.any (fun existing => edgeTupleEqual existing e) then acc else acc ++ [e]) []

def keyFor (vertex : GitVertex) (constantCollision : Bool) : Bytes :=
  if constantCollision then List.replicate 32 204 else gitVid vertex

def edgeKeyFor (edge : GitEdge) (constantCollision : Bool) : Bytes :=
  if constantCollision then List.replicate 32 204 else gitEid edge

def sortEdgesByKey (edges : List GitEdge) (constantCollision : Bool) : List GitEdge :=
  edges.foldl (fun sorted edge =>
    let key := edgeKeyFor edge constantCollision
    let rec insert : List GitEdge → List GitEdge
      | [] => [edge]
      | current :: tail =>
          if bytesLE key (edgeKeyFor current constantCollision) then edge :: current :: tail
          else current :: insert tail
    insert sorted) []

def validateGraph (graph : GitGraph) (constantCollision : Bool) : Option String := Id.run do
  for vertex in graph.vertices do
    for other in graph.vertices do
      if keyFor vertex constantCollision == keyFor other constantCollision
          && !tupleEqual vertex other then
        return some "collision"
  for edge in graph.edges do
    if let some code := edgeShapeCode edge then return some code
  for edge in graph.edges do
    for other in graph.edges do
      if edgeKeyFor edge constantCollision == edgeKeyFor other constantCollision
          && !edgeTupleEqual edge other then
        return some "collision"
  for edge in sortEdgesByKey graph.edges constantCollision do
    for ref in edge.src ++ edge.tgt do
      let vertex := graph.vertices.find? (fun item =>
        keyFor item constantCollision == ref.vid)
      match vertex with
      | none => return some "unknown_vertex"
      | some found =>
          if found.rank != ref.rank then return some "rank_mismatch"
    for source in edge.src do
      for target in edge.tgt do
        if source.rank >= target.rank then return some "rank_violation"
  return none

def checkGitRefusals (value : Json) : Bool :=
  let rows := arrayField value "refusals"
  let inputs := (value.getObjValD "audit_inputs").getObjValD "refusals"
  let expected := rows.toList.all fun row =>
    let code := stringField row "code"
    let input := inputs.getObjValD code
    match graphField input "graph" with
    | none => false
    | some graph =>
        let collision := stringField input "digest" == "constant_cc"
        checkGraphHashes graph && validateGraph graph collision == some code
  let duplicate := (value.getObjValD "audit_inputs").getObjValD "duplicate_before_join"
  let duplicateLeft := graphField duplicate "left"
  let duplicateDelta := graphField duplicate "delta"
  let duplicateChecks :=
    match duplicateLeft, duplicateDelta with
    | some left, some delta =>
        checkGraphHashes left && checkGraphHashes delta
          && validateGraph left false == some "unsorted_or_dup"
          && delta.edges.head?.bind edgeShapeCode == none
          && (left.edges.head?.map gitEid) == (delta.edges.head?.map gitEid)
          && stringField
            ((rows.toList.find? (fun row =>
              stringField row "case" == "D4_unsorted_duplicate_before_join")).getD Json.null)
            "code" == "unsorted_or_dup"
    | _, _ => false
  expected && duplicateChecks

def checkGitRoots (value : Json) : Bool :=
  let step := value.getObjValD "step"
  let stepHex := stringField step "hex"
  let roots := arrayField value "trie_roots"
  let counts := roots.toList.map (natField · "key_count")
  let structural :=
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
  if !structural then false
  else
    match graphFromInput value "full", graphFromInput value "previous",
        graphFromInput value "delta" with
    | some full, some previous, some delta =>
        let joined : GitGraph :=
          { vertices := previous.vertices ++ delta.vertices
            edges := previous.edges ++ delta.edges }
        let previousRoot := gitRoot previous
        let deltaRoot := gitRoot delta
        let nextRoot := gitRoot joined
        let maximum := (joined.vertices.map GitVertex.rank).foldl Nat.max 0
        let expectedStep :=
          "git1".toUTF8.data.toList ++ previousRoot ++ deltaRoot ++ nextRoot ++ be64 maximum
        let hashInputsOk :=
          checkGraphHashes full && checkGraphHashes previous && checkGraphHashes delta
            && (stringField value "vid" == bytesToHex (gitVid full.vertices.head!))
            && (stringField value "eid" == bytesToHex (gitEid full.edges.head!))
            && (stringField value "root" == bytesToHex (gitRoot full))
            && (stringField step "previous_root" == bytesToHex previousRoot)
            && (stringField step "delta_root" == bytesToHex deltaRoot)
            && (stringField step "next_root" == bytesToHex nextRoot)
            && (stepHex == bytesToHex expectedStep)
        let trieInputsOk :=
          ([0, 1, 2, 5].zip roots.toList).all fun (count, row) =>
            stringField row "root" ==
              bytesToHex (trieRoot ((gitVertexIds full).take count))
        hashInputsOk && trieInputsOk && checkGitRefusals value
    | _, _, _ => false

def validScope (scope : String) : Bool :=
  1 ≤ scope.length && scope.length ≤ 64
    && scope.toList.all fun character =>
      ('a' ≤ character && character ≤ 'z')
        || ('0' ≤ character && character ≤ '9')
        || character == '_' || character == '.' || character == ':' || character == '/' || character == '-'

def bitWork (scope : String) (payload challenge : Bytes) (counter : Nat) : Bytes :=
  Catalog.Blake3.hash
    ("bit/1".toUTF8.data.toList ++ [0] ++ lp scope.toUTF8.data.toList
      ++ payload ++ challenge ++ be64 counter)

def checkBitStamp (stamp : Json) (minimum : Nat)
    (known used : List Bytes)
    (expectedScope : Option String := none)
    (expectedPayload : Option Bytes := none) : String :=
  let scope := stringField stamp "scope"
  let payload := bytesField stamp "payload"
  let challenge := bytesField stamp "challenge"
  let counter := natField stamp "counter"
  let bits := natField stamp "bits"
  match payload, challenge, counter, bits with
  | some payloadBytes, some challengeBytes, some counterValue, some bitsValue =>
      if !validScope scope || payloadBytes.length != 32 || challengeBytes.length != 32
          || counterValue > 18446744073709551615 || bitsValue > 255 then
        "bad_stamp"
      else if bitsValue < minimum then "weak_stamp"
      else if expectedScope.isSome && expectedScope != some scope then "stamp_mismatch"
      else if expectedPayload.isSome && expectedPayload != some payloadBytes then "stamp_mismatch"
      else if !known.contains challengeBytes || used.contains challengeBytes then "stale_challenge"
      else if Catalog.Blake3.leadingZeroBits (bitWork scope payloadBytes challengeBytes counterValue) < bitsValue then
        "stamp_mismatch"
      else "ok"
  | _, _, _, _ => "bad_stamp"

def byteArrayField (value : Json) (name : String) : Option (List Bytes) :=
  (arrayField value name).toList.mapM fun item =>
    (item.getStr?.toOption).bind (fun text => decodeHex text.toList)

def checkBitVectors (value : Json) : Bool :=
  let mintedOk := (arrayField value "minted").all fun item =>
    let stamp := item.getObjValD "stamp"
    let scope := stringField stamp "scope"
    let payload := bytesField stamp "payload"
    let challenge := bytesField stamp "challenge"
    let counter := natField stamp "counter"
    let bits := natField stamp "bits"
    match payload, challenge, counter, bits with
    | some payloadBytes, some challengeBytes, some counterValue, some bitsValue =>
        let work := bitWork scope payloadBytes challengeBytes counterValue
        stringField item "work" == bytesToHex work
          && bitsValue ≤ Catalog.Blake3.leadingZeroBits work
          && (item.getObjValD "ok").getBool?.toOption == some true
    | _, _, _, _ => false
  let refusalsOk := (arrayField value "refusals").all fun item =>
    let input := item.getObjValD "input"
    let minimum := natField input "minimum"
    let known := byteArrayField input "known"
    let used := byteArrayField input "used"
    let expectedScope := (input.getObjValD "expected_scope").getStr?.toOption
    let expectedPayload := bytesField input "expected_payload"
    match minimum, known, used with
    | some minimumValue, some knownValues, some usedValues =>
        checkBitStamp (input.getObjValD "stamp") minimumValue knownValues usedValues
          expectedScope expectedPayload
          == stringField item "code"
    | _, _, _ => false
  stringField value "format" == "bit/1" && mintedOk && refusalsOk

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

def auditGit (directory : System.FilePath) : IO (Except String Unit) := do
  match ← auditFile (directory / "vectors.json") checkGitRoots with
  | .error message => return .error s!"git/1: {message}"
  | .ok () =>
      let root := directory.parent.getD directory
      let blakePath := root / "blake3" / "vectors.json"
      if ← System.FilePath.pathExists blakePath then
        let text ← IO.FS.readFile blakePath
        match Json.parse text with
        | .error message => return .error s!"BLAKE3: {message}"
        | .ok value =>
            if stringField value "format" != "blake3-test-vectors" then
              return .error "BLAKE3: vector structure refused"
            match blake3Mismatch (arrayField value "vectors").toList with
            | some message => return .error s!"BLAKE3: {message}"
            | none => pure ()
      let bitPath := root / "bit-1" / "vectors.json"
      if ← System.FilePath.pathExists bitPath then
        match ← auditFile bitPath checkBitVectors with
        | .error message => return .error s!"bit/1: {message}"
        | .ok () => return .ok ()
      else
        return .ok ()

def auditMsg (directory : System.FilePath) : IO (Except String Unit) := do
  if !checkMessages then return .error "closed message check failed"
  auditGit directory

end Catalog.Audit
