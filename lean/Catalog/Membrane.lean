import Std

namespace Catalog.Membrane

def SetEq {Element : Type} (left right : List Element) : Prop :=
  ∀ element, element ∈ left ↔ element ∈ right

def Subset {Element : Type} (left right : List Element) : Prop :=
  ∀ element, element ∈ left → element ∈ right

def meet {Capability : Type} [DecidableEq Capability]
    (left right : List Capability) : List Capability :=
  left.filter fun capability => decide (capability ∈ right)

def attenuate {Capability : Type} [DecidableEq Capability]
    (capabilities policy : List Capability) : List Capability :=
  meet capabilities policy

theorem meet_assoc {Capability : Type} [DecidableEq Capability]
    (a b c : List Capability) : SetEq (meet (meet a b) c) (meet a (meet b c)) := by
  intro capability
  simp [meet, List.mem_filter, and_comm]

theorem meet_comm {Capability : Type} [DecidableEq Capability]
    (a b : List Capability) : SetEq (meet a b) (meet b a) := by
  intro capability
  simp [meet, List.mem_filter, and_comm]

theorem meet_idem {Capability : Type} [DecidableEq Capability]
    (a : List Capability) : SetEq (meet a a) a := by
  intro capability
  simp [meet, List.mem_filter]

theorem attenuate_monotone {Capability : Type} [DecidableEq Capability]
    {smaller larger policy : List Capability}
    (subset : Subset smaller larger) :
    Subset (attenuate smaller policy) (attenuate larger policy) := by
  intro capability membership
  simp only [attenuate, meet, List.mem_filter, decide_eq_true_eq] at membership ⊢
  exact ⟨subset capability membership.1, membership.2⟩

theorem no_escalation {Capability : Type} [DecidableEq Capability]
    (capabilities policy : List Capability) :
    Subset (attenuate capabilities policy) capabilities := by
  intro capability membership
  simp only [attenuate, meet, List.mem_filter, decide_eq_true_eq] at membership
  exact membership.1

def grantEmpty {Capability : Type} : List Capability := []

def grantJoin {Capability : Type}
    (left right : List Capability) : List Capability :=
  left ++ right

theorem grant_assoc {Capability : Type} (a b c : List Capability) :
    SetEq (grantJoin (grantJoin a b) c) (grantJoin a (grantJoin b c)) := by
  intro capability
  simp [grantJoin, List.mem_append]

theorem grant_comm {Capability : Type} (a b : List Capability) :
    SetEq (grantJoin a b) (grantJoin b a) := by
  intro capability
  simp [grantJoin, List.mem_append, or_comm]

theorem grant_idem {Capability : Type} (a : List Capability) :
    SetEq (grantJoin a a) a := by
  intro capability
  simp [grantJoin, List.mem_append]

theorem grant_empty_left {Capability : Type} (a : List Capability) :
    SetEq (grantJoin grantEmpty a) a := by
  intro capability
  simp [grantJoin, grantEmpty]

theorem meet_distributes_grant {Capability : Type} [DecidableEq Capability]
    (a b c : List Capability) :
    SetEq (meet (grantJoin a b) c) (grantJoin (meet a c) (meet b c)) := by
  intro capability
  simp only [meet, grantJoin, List.mem_filter, List.mem_append, decide_eq_true_eq]
  constructor
  · rintro ⟨ha | hb, hc⟩
    · exact Or.inl ⟨ha, hc⟩
    · exact Or.inr ⟨hb, hc⟩
  · rintro (⟨ha, hc⟩ | ⟨hb, hc⟩)
    · exact ⟨Or.inl ha, hc⟩
    · exact ⟨Or.inr hb, hc⟩

theorem grant_monotone {Capability : Type}
    {smaller larger extra : List Capability}
    (subset : Subset smaller larger) :
    Subset (grantJoin smaller extra) (grantJoin larger extra) := by
  intro capability membership
  simp only [grantJoin, List.mem_append] at membership ⊢
  cases membership with
  | inl h => exact Or.inl (subset capability h)
  | inr h => exact Or.inr h

def admitsVia {Path : Type} [DecidableEq Path]
    (required observed : List Path) : Bool :=
  required.all fun witness => decide (witness ∈ observed)

theorem via_requires_member {Path : Type} [DecidableEq Path]
    (required observed : List Path) (witness : Path)
    (h_req : witness ∈ required) (h_miss : witness ∉ observed) :
    admitsVia required observed = false := by
  simp only [admitsVia, List.all_eq_false]
  exact ⟨witness, h_req, by simp [h_miss]⟩

end Catalog.Membrane
