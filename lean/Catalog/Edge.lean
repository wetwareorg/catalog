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

inductive PortRefusal where
  | unpinned
  | collision
  deriving DecidableEq, Repr

/-- Fail-closed trust-cone admission: `max` with no cone refuses `unpinned`;
any edge whose source head lies outside a configured cone refuses `unpinned`. -/
def admitsTrustCone {Head : Type} [DecidableEq Head]
    (combine : Combine) (cone : Option (List Head)) (sources : List Head) :
    Option PortRefusal :=
  match cone with
  | none => if combine == .max then some .unpinned else none
  | some trusted =>
      if sources.all (fun src => decide (src ∈ trusted)) then none
      else some .unpinned

theorem max_without_cone_refuses {Head : Type} [DecidableEq Head] (sources : List Head) :
    admitsTrustCone .max none sources = some .unpinned := rfl

theorem max_outsider_refuses {Head : Type} [DecidableEq Head]
    (combine : Combine) (trusted sources : List Head) (outsider : Head)
    (h_in : outsider ∈ sources) (h_not : outsider ∉ trusted) :
    admitsTrustCone combine (some trusted) sources = some .unpinned := by
  have hall : sources.all (fun src => decide (src ∈ trusted)) = false := by
    rw [List.all_eq_false]
    exact ⟨outsider, h_in, by simp [h_not]⟩
  simp [admitsTrustCone, hall]

/-- Collision-checked port edge insertion: unequal edges sharing a portId refuse `collision`. -/
def insertPortEdge {PortId PortEdge : Type} [DecidableEq PortId] [DecidableEq PortEdge]
    (portId : PortEdge → PortId) (bag : List (PortId × PortEdge)) (edge : PortEdge) :
    Except PortRefusal (List (PortId × PortEdge)) :=
  let key := portId edge
  match bag.find? (fun entry => decide (entry.1 = key)) with
  | none => .ok ((key, edge) :: bag)
  | some (_, existing) =>
      if existing = edge then .ok bag else .error .collision

theorem port_collision_refuses {PortId PortEdge : Type} [DecidableEq PortId] [DecidableEq PortEdge]
    (portId : PortEdge → PortId) (e1 e2 : PortEdge)
    (same_id : portId e1 = portId e2) (diff : e1 ≠ e2) :
    insertPortEdge portId [(portId e1, e1)] e2 = .error .collision := by
  simp [insertPortEdge, same_id, diff]

end Catalog.Edge
