module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Encoder.Syntax

@[expose] public section

namespace Consensus.MidTrace.Gen

mutual
  inductive Tm where
    | int (x : Int)
    | bool (x : Bool)
    | ref (id : Nat) (srt : Srt)
    | app (digest : UInt64) (op : Op) (srt : Srt) (args : Args)
  deriving DecidableEq, Inhabited, Repr

  inductive Args where
    | nil
    | cons (head : Tm) (tail : Args)
  deriving DecidableEq, Inhabited, Repr
end

instance : Hashable Tm where
  hash
    | .app h .. => h
    | .int x => hash (0, x)
    | .bool b => hash (1, b)
    | .ref id s => hash (2, id, s)

instance : BEq Tm where
  beq a b := withPtrEq a b (fun _ => decide (a = b)) (by rintro rfl; simp)

instance : LawfulBEq Tm where
  eq_of_beq := by intro a b; change withPtrEq _ _ _ _ = true → _; simp [withPtrEq]
  rfl := by intro a; change withPtrEq _ _ _ _ = true; simp [withPtrEq]

/-- Only perform constant-cost identity checks while building the possibly shared tree.
Full structural CSE runs after `shareCommon'` in the reifier. -/
def sameAtom (a b : Tm) : Bool :=
  match a, b with
  | .app .., _ | _, .app .. => false
  | _, _ => a == b

def Tm.sort : Tm → Srt
  | .int _ => .int
  | .bool _ => .bool
  | .ref _ s | .app _ _ s _ => s

def Tm.make (op : Op) (s : Srt) (args : Array Tm) : Tm :=
  .app (args.foldl (fun h a => mixHash h (hash a)) (hash (op, s))) op s
    (args.foldr Args.cons .nil)

/-- The only context for constructing terms is the lexical nesting level.
Independent siblings see the same level; no fresh-name supply is threaded between them. -/
abbrev GM := ReaderM Nat

def srtOf (a : Tm) : GM Srt := pure a.sort
def mk (op : Op) (args : Array Tm) (s : Srt) : GM Tm := pure (.make op s args)
def zeroArr (srt : Srt) : GM Tm := mk (.zero srt) #[] srt

def notT (a : Tm) : GM Tm := do
  match a with
  | .bool b => return .bool !b
  | .int _ => return .bool false
  | _ => mk .not #[a] .bool

def andL (items : List Tm) : GM Tm :=
  if items.contains (.bool false) then
    pure (.bool false)
  else
    match items.filter (· != .bool true) with
    | [] => pure (.bool true)
    | [a] => pure a
    | xs => mk .and xs.toArray .bool

def orL (items : List Tm) : GM Tm :=
  if items.contains (.bool true) then
    pure (.bool true)
  else
    match items.filter (· != .bool false) with
    | [] => pure (.bool false)
    | [a] => pure a
    | xs => mk .or xs.toArray .bool

def impliesT (a b : Tm) : GM Tm := do
  orL [← notT a, b]

def le (a b : Tm) : GM Tm := do
  if sameAtom a b then return .bool true
  match a, b with
  | .int x, .int y => return .bool (decide (x <= y))
  | _, _ => mk .le #[a, b] .bool

def lt (a b : Tm) : GM Tm := do
  notT (← le b a)

def eqT (a b : Tm) : GM Tm := do
  match a, b with
  | .bool x, .bool y => return .bool (x == y)
  | .int x, .int y => return .bool (x == y)
  | _, _ => mk .eq #[a, b] .bool

def eqK (a : Tm) (k : Int) : GM Tm := eqT a (.int k)

def iteT (c a b : Tm) : GM Tm := do
  match c with
  | .bool true => return a
  | .bool false | .int _ => return b
  | _ =>
      if sameAtom a b then return a
      mk .ite #[c, a, b] a.sort

def addK (a : Tm) (k : Int) : GM Tm := do
  if k == 0 then return a
  match a with
  | .int value => return .int (value + k)
  | _ => mk .add #[a, .int k] .int

def addT (a b : Tm) : GM Tm := do
  match a, b with
  | .int x, b => addK b x
  | a, .int y => addK a y
  | a, b => mk .add #[a, b] .int

def subT (a b : Tm) : GM Tm := do
  if sameAtom a b then return .int 0
  match a, b with
  | a, .int y => addK a (-y)
  | a, b => mk .sub #[a, b] .int

def maxT (a b : Tm) : GM Tm := do
  if sameAtom a b then return a
  match a, b with
  | .int x, .int y => return .int (max x y)
  | _, _ =>
      mk .max #[a, b] .int

def minT (a b : Tm) : GM Tm := do
  if sameAtom a b then return a
  match a, b with
  | .int x, .int y => return .int (min x y)
  | _, _ =>
      mk .min #[a, b] .int

def countT (bits : Array Tm) : GM Tm := do
  let mut known : Int := 0
  let mut parts := #[]
  for bit in bits do
    match bit with
    | .bool true => known := known + 1
    | .bool false => pure ()
    | t => parts := parts.push t
  if parts.isEmpty then return .int known
  addK (← mk .count parts .int) known

def doubleT (a : Tm) : GM Tm := do
  match a with
  | .int value => return .int (2 * value)
  | a => mk .mul2 #[a] .int

/-! ## Arrays and folds -/

def select (a i : Tm) : GM Tm := do
  mk .select #[a, i] (← srtOf a).elem

def store (a i v : Tm) : GM Tm := do
  mk .store #[a, i, v] (← srtOf a)

def boundVar (level : Nat) (srt : Srt) : Tm :=
  .make .bvar srt #[.int level, .bool (srt == .bool)]

def lam (elem : Srt) (body : Tm → GM Tm) : GM Tm :=
  fun level =>
    let k := boundVar level .int
    .make .lam (.arr elem) #[k, body k (level + 1)]

def scan (elem : Srt) (init : Tm) (step : Tm → Tm → GM Tm) : GM Tm :=
  fun level =>
    let k := boundVar level .int
    let acc := boundVar (level + 1) elem
    .make .scan (.arr elem) #[k, acc, init, step k acc (level + 2)]

def foldWith (kind : FoldKind) (lo hi : Tm) (cond value : Tm → GM Tm) (d : Tm) : GM Tm :=
  fun level =>
    let k := boundVar level .int
    let s := if kind == .any || kind == .all then .bool else d.sort
    .make (.fold kind) s #[k, lo, hi, cond k (level + 1), value k (level + 1), d]

/-- The value at the largest `k` in `[lo, hi]` satisfying `cond`, else `default`. -/
def foldLast (lo hi : Tm) (cond value : Tm → GM Tm) (default : Tm) : GM Tm :=
  foldWith .last lo hi cond value default

/-- The value at the smallest `k` in `[lo, hi]` satisfying `cond`, else `default`. -/
def foldFirst (lo hi : Tm) (cond value : Tm → GM Tm) (default : Tm) : GM Tm :=
  foldWith .first lo hi cond value default

def foldAny (lo hi : Tm) (cond : Tm → GM Tm) : GM Tm :=
  foldWith .any lo hi cond (fun _ => pure (.bool false)) (.bool false)

def foldAll (lo hi : Tm) (cond : Tm → GM Tm) : GM Tm :=
  foldWith .all lo hi cond (fun _ => pure (.bool true)) (.bool true)

/-- `default` plus the sum of `value k` over `k` in `[lo, hi]` satisfying `cond`. -/
def foldSum (lo hi : Tm) (cond value : Tm → GM Tm) (default : Tm := .int 0) : GM Tm :=
  foldWith .sum lo hi cond value default

/-- The largest of `default` and `value k` over `k` in `[lo, hi]` satisfying `cond`. -/
def foldMax (lo hi : Tm) (cond value : Tm → GM Tm) (default : Tm) : GM Tm :=
  foldWith .max lo hi cond value default

inductive Command where
  | instr (index : Nat)
  | require (condition : Tm) (description : String)

/-- Requirements and input declarations, not the contents of any symbolic expression. -/
structure Program where
  inputs : Array (Op × Srt) := #[]
  cmds : Array Command := #[]
  instruction : Nat := 0
  falsified : Option (Nat × String) := none

abbrev BuildM := StateT Program GM

def input (op : Op) (srt : Srt) : BuildM Tm :=
  modifyGet
    fun p => (.ref p.inputs.size srt, { p with inputs := p.inputs.push (op, srt) })

def declare (isBool : Bool) (lo hi : Option Int := none) : BuildM Tm :=
  if isBool then input (.var (some 0) (some 1)) .bool else input (.var lo hi) .int

def declareBool : BuildM Tm := declare true
def declareNat : BuildM Tm := declare false (some 0)

def declareArr (s : Srt) (lo hi : Option Int := none) : BuildM Tm :=
  input (.arrVar lo hi) s

def falsify (why : String) : BuildM Unit :=
  modify
    fun p =>
      if p.falsified.isSome then
        p
      else
        {
          p with
            falsified := some (p.instruction, why),
            cmds := p.cmds.push (.require (.bool false) why)
        }

def require (t : Tm) (why : String) : BuildM Unit := do
  if t == .bool true then return
  if t == .bool false then return ← falsify why
  modify fun p => { p with cmds := p.cmds.push (.require t why) }

def setInstruction (i : Nat) : BuildM Unit :=
  modify fun p => { p with instruction := i, cmds := p.cmds.push (.instr i) }

end Consensus.MidTrace.Gen
