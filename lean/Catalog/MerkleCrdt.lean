import Std

namespace Catalog.MerkleCrdt

def SetEq {Element : Type} (left right : List Element) : Prop :=
  ∀ element, element ∈ left ↔ element ∈ right

structure State (Vertex Edge : Type) where
  vertices : List Vertex
  edges : List Edge

def Equivalent {Vertex Edge : Type} (left right : State Vertex Edge) : Prop :=
  SetEq left.vertices right.vertices ∧ SetEq left.edges right.edges

def join {Vertex Edge : Type}
    (left right : State Vertex Edge) : State Vertex Edge :=
  ⟨left.vertices ++ right.vertices, left.edges ++ right.edges⟩

def bottom {Vertex Edge : Type} : State Vertex Edge := ⟨[], []⟩

theorem join_assoc {Vertex Edge : Type} (a b c : State Vertex Edge) :
    Equivalent (join (join a b) c) (join a (join b c)) := by
  constructor <;> intro element <;> simp [join, List.mem_append]

theorem join_comm {Vertex Edge : Type} (a b : State Vertex Edge) :
    Equivalent (join a b) (join b a) := by
  constructor <;> intro element <;> simp [join, List.mem_append, or_comm]

theorem join_idem {Vertex Edge : Type} (a : State Vertex Edge) :
    Equivalent (join a a) a := by
  constructor <;> intro element <;> simp [join, List.mem_append]

inductive Path {Vertex : Type} (rank : Vertex → Nat) : Vertex → Vertex → Prop
  | edge {source target} : rank source < rank target → Path rank source target
  | trans {source middle target} :
      Path rank source middle → Path rank middle target → Path rank source target

theorem path_increases {Vertex : Type} {rank : Vertex → Nat} {source target : Vertex}
    (path : Path rank source target) : rank source < rank target := by
  induction path with
  | edge h => exact h
  | trans first second first_lt second_lt => exact Nat.lt_trans first_lt second_lt

theorem no_path_returns {Vertex : Type} {rank : Vertex → Nat} {start : Vertex}
    (path : Path rank start start) : False := by
  exact Nat.lt_irrefl _ (path_increases path)

theorem join_bottom_left {Vertex Edge : Type} (a : State Vertex Edge) :
    Equivalent (join bottom a) a := by
  constructor <;> intro element <;> simp [join, bottom]

theorem join_bottom_right {Vertex Edge : Type} (a : State Vertex Edge) :
    Equivalent (join a bottom) a := by
  constructor <;> intro element <;> simp [join, bottom]

inductive Refusal where
  | collision
  deriving DecidableEq, Repr

/-- D6 collision-checked insertion into an ID-indexed association list. -/
def insertById {Id Value : Type} [DecidableEq Id] [DecidableEq Value]
    (identify : Value → Id) (table : List (Id × Value)) (item : Value) :
    Except Refusal (List (Id × Value)) :=
  let key := identify item
  match table.find? (fun entry => decide (entry.1 = key)) with
  | none => .ok ((key, item) :: table)
  | some (_, existing) =>
      if existing = item then .ok table else .error .collision

def insertAllById {Id Value : Type} [DecidableEq Id] [DecidableEq Value]
    (identify : Value → Id) (table : List (Id × Value)) :
    List Value → Except Refusal (List (Id × Value))
  | [] => .ok table
  | item :: rest => do
      let next ← insertById identify table item
      insertAllById identify next rest

/-- Join two states with D6 collision checks on BOTH vertex IDs and edge IDs. -/
def joinChecked {Vid Eid Vertex Edge : Type}
    [DecidableEq Vid] [DecidableEq Eid] [DecidableEq Vertex] [DecidableEq Edge]
    (vid : Vertex → Vid) (eid : Edge → Eid)
    (left right : State Vertex Edge) :
    Except Refusal (List (Vid × Vertex) × List (Eid × Edge)) := do
  let vertices ← insertAllById vid [] (left.vertices ++ right.vertices)
  let edges ← insertAllById eid [] (left.edges ++ right.edges)
  pure (vertices, edges)

theorem insertById_collision_refuses {Id Value : Type} [DecidableEq Id] [DecidableEq Value]
    (identify : Value → Id) (v1 v2 : Value)
    (same_id : identify v1 = identify v2) (diff : v1 ≠ v2) :
    insertById identify [(identify v1, v1)] v2 = .error .collision := by
  simp [insertById, same_id, diff]

theorem edge_collision_refuses {Vid Eid Vertex Edge : Type}
    [DecidableEq Vid] [DecidableEq Eid] [DecidableEq Vertex] [DecidableEq Edge]
    (vid : Vertex → Vid) (eid : Edge → Eid) (e1 e2 : Edge)
    (same_eid : eid e1 = eid e2) (diff : e1 ≠ e2) :
    joinChecked vid eid ⟨[], [e1]⟩ ⟨[], [e2]⟩ = .error .collision := by
  simp [joinChecked, insertAllById, insertById, same_eid, diff, Bind.bind, Except.bind]

theorem vertex_collision_refuses {Vid Eid Vertex Edge : Type}
    [DecidableEq Vid] [DecidableEq Eid] [DecidableEq Vertex] [DecidableEq Edge]
    (vid : Vertex → Vid) (eid : Edge → Eid) (v1 v2 : Vertex)
    (same_vid : vid v1 = vid v2) (diff : v1 ≠ v2) :
    joinChecked vid eid ⟨[v1], []⟩ ⟨[v2], []⟩ = .error .collision := by
  simp [joinChecked, insertAllById, insertById, same_vid, diff, Bind.bind, Except.bind]

end Catalog.MerkleCrdt
