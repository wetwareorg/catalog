import Catalog.MerkleCrdt

namespace Catalog.Hashcash

structure Stamp where
  scope : String
  payload : List UInt8
  challenge : List UInt8
  counter : UInt64
  bits : UInt8

def be32 (value : Nat) : List UInt8 :=
  [((value / 16777216) % 256).toUInt8,
   ((value / 65536) % 256).toUInt8,
   ((value / 256) % 256).toUInt8,
   (value % 256).toUInt8]

def be64 (value : UInt64) : List UInt8 :=
  (List.range 8).map fun index =>
    ((value.toNat / 2 ^ ((7 - index) * 8)) % 256).toUInt8

def lp (bytes : List UInt8) : List UInt8 := be32 bytes.length ++ bytes

def preimage (stamp : Stamp) : List UInt8 :=
  "bit/1".toUTF8.data.toList ++ [0]
    ++ lp stamp.scope.toUTF8.data.toList
    ++ stamp.payload
    ++ stamp.challenge
    ++ be64 stamp.counter

def workValid (digest : List UInt8 → List UInt8)
    (leadingZeroBits : List UInt8 → Nat) (stamp : Stamp) : Bool :=
  decide (stamp.bits.toNat ≤ leadingZeroBits (digest (preimage stamp)))

theorem workValid_spec (digest : List UInt8 → List UInt8)
    (leadingZeroBits : List UInt8 → Nat) (stamp : Stamp) :
    workValid digest leadingZeroBits stamp = true ↔
      stamp.bits.toNat ≤ leadingZeroBits (digest (preimage stamp)) := by
  simp [workValid]

inductive Refusal where
  | bad_stamp
  | weak_stamp
  | stamp_mismatch
  | stale_challenge
  deriving DecidableEq, Repr

def verify (digest : List UInt8 → List UInt8) (leadingZeroBits : List UInt8 → Nat)
    (scopeValid : Bool) (known used : List (List UInt8))
    (minimum : UInt8) (stamp : Stamp) : Option Refusal :=
  if !scopeValid || stamp.payload.length != 32 || stamp.challenge.length != 32 then
    some .bad_stamp
  else if decide (stamp.bits < minimum) then
    some .weak_stamp
  else if !known.contains stamp.challenge || used.contains stamp.challenge then
    some .stale_challenge
  else if workValid digest leadingZeroBits stamp then
    none
  else
    some .stamp_mismatch

structure StampedDelta (Vertex Edge : Type) [DecidableEq Vertex] [DecidableEq Edge] where
  graph : Catalog.MerkleCrdt.State Vertex Edge
  stamp : Stamp

def joinCore {Vertex Edge : Type} [DecidableEq Vertex] [DecidableEq Edge]
    (graph : Catalog.MerkleCrdt.State Vertex Edge)
    (delta : StampedDelta Vertex Edge) : Catalog.MerkleCrdt.State Vertex Edge :=
  Catalog.MerkleCrdt.join graph delta.graph

theorem core_join_ignores_stamp {Vertex Edge : Type}
    [DecidableEq Vertex] [DecidableEq Edge]
    (graph : Catalog.MerkleCrdt.State Vertex Edge)
    (delta : Catalog.MerkleCrdt.State Vertex Edge)
    (firstStamp secondStamp : Stamp) :
    joinCore graph ⟨delta, firstStamp⟩ = joinCore graph ⟨delta, secondStamp⟩ := rfl

end Catalog.Hashcash
