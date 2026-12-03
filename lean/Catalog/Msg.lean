import Std

namespace Catalog.Msg

inductive Message where
  | want (root : List UInt8)
  | have (keys : List (List UInt8))
  | same (root : List UInt8)
  | refuse (code : String)
  deriving DecidableEq, Repr

def fieldsFor : Message → List String
  | .want _ => ["verb", "root"]
  | .have _ => ["verb", "keys"]
  | .same _ => ["verb", "root"]
  | .refuse _ => ["verb", "code"]

def parseFields (fields : List String) (message : Message) : Message :=
  if fields.all (fun field => field ∈ fieldsFor message) then message
  else .refuse "unknown_field"

theorem unknown_fields_refuse (fields : List String) (message : Message)
    (unknown : String) (not_allowed : unknown ∉ fieldsFor message) :
    parseFields (unknown :: fields) message = .refuse "unknown_field" := by
  simp [parseFields, not_allowed]

/-- Closed-object field parser requiring exact field presence, zero unknown fields, and no duplicates. -/
def parseFieldsExact (fields : List String) (message : Message) : Message :=
  let allowed := fieldsFor message
  if !fields.all (fun field => decide (field ∈ allowed)) then
    .refuse "unknown_field"
  else if !allowed.all (fun req => decide (req ∈ fields)) then
    .refuse "missing_field"
  else if fields.length != allowed.length then
    .refuse "duplicate_field"
  else
    message

theorem exact_unknown_fields_refuse (fields : List String) (message : Message)
    (unknown : String) (not_allowed : unknown ∉ fieldsFor message) :
    parseFieldsExact (unknown :: fields) message = .refuse "unknown_field" := by
  simp [parseFieldsExact, not_allowed]

theorem missing_field_refuses (fields : List String) (message : Message)
    (required : String) (h_all : fields.all (fun f => decide (f ∈ fieldsFor message)) = true)
    (h_req : required ∈ fieldsFor message) (h_miss : required ∉ fields) :
    parseFieldsExact fields message = .refuse "missing_field" := by
  have hmiss : (fieldsFor message).all (fun r => decide (r ∈ fields)) = false := by
    rw [List.all_eq_false]
    exact ⟨required, h_req, by simp [h_miss]⟩
  simp [parseFieldsExact, h_all, hmiss]

end Catalog.Msg
