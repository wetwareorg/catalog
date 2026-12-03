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

end Catalog.MerkleCrdt
