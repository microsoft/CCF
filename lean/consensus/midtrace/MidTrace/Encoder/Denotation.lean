module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Encoder.PureAst

@[expose] public section

namespace Consensus.MidTrace.Gen

/-- Total functions, rather than finite dictionaries: an array may be read anywhere. -/
inductive Value where
  | int (x : Int)
  | bool (b : Bool)
  | arr (f : Int → Value)
deriving Inhabited

def Value.i : Value → Int
  | .int x => x
  | _ => 0

def Value.b : Value → Bool
  | .bool b => b
  | _ => false

def Value.neg : Value → Bool
  | .bool b => !b
  | _ => false

def Value.atIdx : Value → Int → Value
  | .arr f, k => f k
  | _, _ => .int 0

def Value.zero : Srt → Value
  | .int => .int 0
  | .bool => .bool false
  | .arr s => .arr fun _ => zero s

def Value.eqScalar : Value → Value → Bool
  | .int a, .int b => a == b
  | .bool a, .bool b => a == b
  | _, _ => false

abbrev Assignment := Nat → Value
abbrev Meaning := Assignment → Value

def assign (e : Assignment) (i : Nat) (v : Value) : Assignment :=
  fun j => if j = i then v else e j

def Tm.level : Tm → Nat
  | .app _ .bvar _ (.cons (.int n) _) => n.toNat
  | _ => 0

def Args.levels : Args → Nat × Nat
  | .cons x (.cons y _) => (x.level, y.level)
  | .cons x .nil => (x.level, 0)
  | .nil => (0, 0)

def foldValue (kind : FoldKind) (lo hi : Int) (cond : Int → Bool)
    (value : Int → Value) (d : Value)
    : Value :=
  let indices := (List.range (hi - lo + 1).toNat).map fun i : Nat => lo + (i : Int)
  match kind with
  | .any => .bool (indices.any cond)
  | .all => .bool (indices.all cond)
  | .first => ((indices.find? cond).map value).getD d
  | .last => ((indices.reverse.find? cond).map value).getD d
  | .sum => .int (indices.foldl (fun r k => if cond k then r + (value k).i else r) d.i)
  | .max => .int (indices.foldl (fun r k => if cond k then max r (value k).i else r) d.i)

/-- Scalar and array operations depend only on their children, lexical slots, and
the current bound-variable environment. Input names live in a separate namespace. -/
def interpret (op : Op) (s : Srt) (levels : Nat × Nat) (xs : List Meaning)
    (e : Assignment)
    : Value :=
  let arg (i : Nat) := xs[i]! e
  let a := fun _ : Unit => arg 0
  let b := fun _ : Unit => arg 1
  match op with
  | .var .. | .arrVar .. | .zero _ => Value.zero s
  | .bvar => e (a ()).i.toNat
  | .not => .bool (a ()).neg
  | .and => .bool (xs.all fun x => (x e).b)
  | .or => .bool (xs.any fun x => (x e).b)
  | .ite => if (a ()).b then b () else arg 2
  | .eq => .bool ((a ()).eqScalar (b ()))
  | .le => .bool ((a ()).i ≤ (b ()).i)
  | .add => .int ((a ()).i + (b ()).i)
  | .sub => .int ((a ()).i - (b ()).i)
  | .min => .int (min (a ()).i (b ()).i)
  | .max => .int (max (a ()).i (b ()).i)
  | .mul2 => .int (2 * (a ()).i)
  | .count => .int (xs.countP fun x => (x e).b)
  | .select => (a ()).atIdx (b ()).i
  | .store => .arr fun k => if k = (b ()).i then arg 2 else (a ()).atIdx k
  | .lam => .arr fun k => xs[1]! (assign e levels.1 (.int k))
  | .scan =>
      .arr
        fun k =>
          (List.range k.toNat).foldl
            (fun prev i =>
              xs[3]! (assign (assign e levels.1 (.int (i + 1 : Nat))) levels.2 prev))
            (arg 2)
  | .fold kind =>
      let atK (i : Nat) (k : Int) := xs[i]! (assign e levels.1 (.int k))
      foldValue kind (b ()).i (arg 2).i (fun k => (atK 3 k).b) (atK 4) (arg 5)

mutual
  def Tm.eval (inputs : Assignment) : Tm → Meaning
    | .int i => fun _ => .int i
    | .bool b => fun _ => .bool b
    | .ref id _ => fun _ => inputs id
    | .app _ op s args => interpret op s args.levels (args.eval inputs)

  def Args.eval (inputs : Assignment) : Args → List Meaning
    | .nil => []
    | .cons t ts => t.eval inputs :: ts.eval inputs
end

end Consensus.MidTrace.Gen
