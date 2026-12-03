import Std

namespace Catalog.Edge

inductive Combine where
  | none
  | id
  | cat
  | max
  deriving DecidableEq, Repr

def SetEq (left right : List String) : Prop :=
  ∀ edge, edge ∈ left ↔ edge ∈ right

def joinEdges (left right : List String) : List String := left ++ right

theorem union_assoc (a b c : List String) :
    SetEq (joinEdges (joinEdges a b) c) (joinEdges a (joinEdges b c)) := by
  intro edge
  simp [joinEdges, List.mem_append]

theorem union_comm (a b : List String) : SetEq (joinEdges a b) (joinEdges b a) := by
  intro edge
  simp [joinEdges, List.mem_append, or_comm]

theorem union_idem (a : List String) : SetEq (joinEdges a a) a := by
  intro edge
  simp [joinEdges, List.mem_append]

def hasHead : Combine → Nat → Bool
  | .none, 0 => false
  | .id, 0 => false
  | .cat, 0 => false
  | .max, 0 => false
  | .none, count => decide (count < 2)
  | .id, count => decide (count < 2)
  | .cat, _ => true
  | .max, _ => true

theorem none_multi_refuses (count : Nat) (multiple : 2 ≤ count) :
    hasHead .none count = false := by
  cases count with
  | zero => omega
  | succ count =>
    have h : ¬ Nat.succ count < 2 := by omega
    simp [hasHead, h]

theorem id_multi_refuses (count : Nat) (multiple : 2 ≤ count) :
    hasHead .id count = false := by
  cases count with
  | zero => omega
  | succ count =>
    have h : ¬ Nat.succ count < 2 := by omega
    simp [hasHead, h]

structure Levels (size : Nat) where
  values : Fin size → Nat

def maxLevels {size : Nat} (left right : Levels size) : Levels size :=
  ⟨fun index => max (left.values index) (right.values index)⟩

theorem levels_ext {size : Nat} {left right : Levels size}
    (equal : ∀ index, left.values index = right.values index) : left = right := by
  cases left with
  | mk left =>
    cases right with
    | mk right =>
      have functions_equal : left = right := funext equal
      cases functions_equal
      rfl

theorem max_assoc {size : Nat} (a b c : Levels size) :
    maxLevels (maxLevels a b) c = maxLevels a (maxLevels b c) := by
  apply levels_ext
  intro index
  exact Nat.max_assoc _ _ _

theorem max_comm {size : Nat} (a b : Levels size) :
    maxLevels a b = maxLevels b a := by
  apply levels_ext
  intro index
  exact Nat.max_comm _ _

theorem max_idem {size : Nat} (a : Levels size) :
    maxLevels a a = a := by
  apply levels_ext
  intro index
  exact Nat.max_self _

def admitsCombine (receiverCombine edgeCombine : Combine) : Bool :=
  decide (receiverCombine = edgeCombine)

theorem receiver_combine_enforced (receiver edge : Combine) (neq : receiver ≠ edge) :
    admitsCombine receiver edge = false := by
  simp [admitsCombine, neq]

def coneFilter {Edge : Type} (inCone : Edge → Bool) (edges : List Edge) : List Edge :=
  edges.filter inCone

theorem cone_excludes_untrusted {Edge : Type} (inCone : Edge → Bool)
    (edges : List Edge) (e : Edge) (h : inCone e = false) :
    e ∉ coneFilter inCone edges := by
  simp [coneFilter, List.mem_filter, h]

end Catalog.Edge
