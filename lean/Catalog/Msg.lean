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

end Catalog.Msg
