import Std

namespace Catalog.Blake3

abbrev Words := Array UInt32
abbrev Bytes := List UInt8

def iv : Words :=
  #[0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]

def permutation : Array Nat :=
  #[2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

def chunkStart : UInt32 := 1
def chunkEnd : UInt32 := 2
def parent : UInt32 := 4
def rootFlag : UInt32 := 8

def rotateRight (word : UInt32) (amount : Nat) : UInt32 :=
  (word >>> UInt32.ofNat amount) ||| (word <<< UInt32.ofNat (32 - amount))

def wordAt (bytes : Bytes) (index : Nat) : UInt32 :=
  let byte (offset : Nat) := ((bytes[index * 4 + offset]?.getD 0).toNat)
  UInt32.ofNat
    (byte 0 + byte 1 * 256 + byte 2 * 65536 + byte 3 * 16777216)

def blockWords (bytes : Bytes) : Words :=
  ((List.range 16).map fun index => wordAt bytes index).toArray

def g (state message : Words) (a b c d mx my : Nat) : Words := Id.run do
  let mut s := state
  s := s.set! a (s[a]! + s[b]! + message[mx]!)
  s := s.set! d (rotateRight (s[d]! ^^^ s[a]!) 16)
  s := s.set! c (s[c]! + s[d]!)
  s := s.set! b (rotateRight (s[b]! ^^^ s[c]!) 12)
  s := s.set! a (s[a]! + s[b]! + message[my]!)
  s := s.set! d (rotateRight (s[d]! ^^^ s[a]!) 8)
  s := s.set! c (s[c]! + s[d]!)
  s := s.set! b (rotateRight (s[b]! ^^^ s[c]!) 7)
  return s

def round (state message : Words) : Words := Id.run do
  let mut s := state
  s := g s message 0 4 8 12 0 1
  s := g s message 1 5 9 13 2 3
  s := g s message 2 6 10 14 4 5
  s := g s message 3 7 11 15 6 7
  s := g s message 0 5 10 15 8 9
  s := g s message 1 6 11 12 10 11
  s := g s message 2 7 8 13 12 13
  s := g s message 3 4 9 14 14 15
  return s

def permute (message : Words) : Words :=
  permutation.map fun index => message[index]!

def rounds : Nat → Words → Words → Words
  | 0, state, _ => state
  | count + 1, state, message =>
      rounds count (round state message) (permute message)

def compress (cv message : Words) (counter blockLength : Nat) (flags : UInt32) : Words :=
  let lowCounter := UInt32.ofNat (counter % 4294967296)
  let highCounter := UInt32.ofNat (counter / 4294967296)
  let state :=
    cv ++ #[iv[0]!, iv[1]!, iv[2]!, iv[3]!, lowCounter, highCounter,
      UInt32.ofNat blockLength, flags]
  let finalState := rounds 7 state message
  ((List.range 16).map fun index =>
    if index < 8 then
      finalState[index]! ^^^ finalState[index + 8]!
    else
      finalState[index]! ^^^ cv[index - 8]!).toArray

structure Output where
  cv : Words
  block : Words
  counter : Nat
  blockLength : Nat
  flags : UInt32
  deriving Inhabited

def chainingValue (output : Output) : Words :=
  (compress output.cv output.block output.counter output.blockLength output.flags).extract 0 8

partial def splitBlocks : Bytes → List Bytes
  | [] => []
  | bytes => bytes.take 64 :: splitBlocks (bytes.drop 64)

def chunkOutput (blocks : List Bytes) (cv : Words) (counter : Nat) (index : Nat) : Output :=
  match blocks with
  | [] =>
      { cv := cv, block := blockWords [], counter := counter, blockLength := 0,
        flags := chunkStart ||| chunkEnd }
  | [last] =>
      { cv := cv, block := blockWords last, counter := counter,
        blockLength := last.length,
        flags := (if index == 0 then chunkStart else 0) ||| chunkEnd }
  | first :: rest =>
      let flags := if index == 0 then chunkStart else 0
      let nextCv :=
        (compress cv (blockWords first) counter 64 flags).extract 0 8
      chunkOutput rest nextCv counter (index + 1)

partial def splitChunks : Bytes → List Bytes
  | [] => []
  | bytes => bytes.take 1024 :: splitChunks (bytes.drop 1024)

partial def outputsFromChunks : List Bytes → Nat → List Output
  | [], _ => []
  | bytes :: rest, counter =>
      chunkOutput (splitBlocks bytes) iv counter 0 :: outputsFromChunks rest (counter + 1)

def chunkOutputs (input : Bytes) : List Output :=
  let chunks := splitChunks input
  if chunks.isEmpty then [chunkOutput [[]] iv 0 0] else outputsFromChunks chunks 0

def parentOutput (left right : Words) : Output :=
  { cv := iv, block := left ++ right, counter := 0, blockLength := 64, flags := parent }

partial def powerBelow (count power : Nat) : Nat :=
  if power * 2 < count then powerBelow count (power * 2) else power

def largestPowerOfTwoLessThan (count : Nat) : Nat :=
  powerBelow count 1

partial def subtreeOutput (outputs : Array Output) (start count : Nat) : Output :=
  if count == 1 then
    outputs[start]!
  else
    let leftCount := largestPowerOfTwoLessThan count
    let left := chainingValue (subtreeOutput outputs start leftCount)
    let right := chainingValue (subtreeOutput outputs (start + leftCount) (count - leftCount))
    parentOutput left right

def wordBytes (word : UInt32) : Bytes :=
  [word.toUInt8, (word >>> 8).toUInt8, (word >>> 16).toUInt8, (word >>> 24).toUInt8]

def rootBytes (output : Output) : Bytes :=
  let words := compress output.cv output.block 0 output.blockLength (output.flags ||| rootFlag)
  ((List.range 8).flatMap fun index => wordBytes words[index]!)

def hash (input : Bytes) : Bytes :=
  let outputs := (chunkOutputs input).toArray
  rootBytes (subtreeOutput outputs 0 outputs.size)

def leadingZeroBits (bytes : Bytes) : Nat :=
  match bytes with
  | [] => 0
  | byte :: rest =>
      if byte == 0 then 8 + leadingZeroBits rest
      else (8 - byte.toNat.log2 - 1)

end Catalog.Blake3
