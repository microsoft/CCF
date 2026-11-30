module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Model.SmtAst
public import Std.Data.HashMap
public import Std.Data.HashSet

@[expose] public section

/-!
# SMT terms

A term is an `SmtAst.Atom` (literal or variable reference `vN`). Definitions
are hash-consed on their structured `SmtAst.Expr`, so an unchanged value is
never re-encoded and no SMT-LIB2 strings are formatted during encoding.

Every definition carries an interval. Constructors fold literals and decide
comparisons from intervals. Hard assertions (actions' guards and
observations) narrow intervals globally and propagate the narrowing to the
operands of the asserted term (`narrow`), so a value pinned by an observation
becomes a literal and everything computed from it afterwards folds. This is
only a simplifier: every narrowing is implied by the hard assertions, and the
emitted script contains all of them.

Bounds and enabled initial invariants are hard constraints for each attempt.
Interval ends are `Option Int`, where `none` is unbounded.
-/

namespace Consensus.MidTrace.Smt

/-- `f` on two interval ends; unbounded if either is. -/
def both (f : Int → Int → Int) (a b : Option Int) : Option Int := do
  return f (← a) (← b)

/-- `a < b` for finite ends; `false` if either is unbounded. -/
def ltB : Option Int → Option Int → Bool
  | some a, some b => a < b
  | _, _ => false

/-- `a <= b` for finite ends; `false` if either is unbounded. -/
def leB : Option Int → Option Int → Bool
  | some a, some b => a <= b
  | _, _ => false

abbrev Tm := SmtAst.Atom

/-- Total order on atoms for canonicalizing commutative equalities. -/
def Tm.lt : Tm → Tm → Bool
  | .int a, .int b => a < b
  | .int _, _ => true
  | .bool _, .int _ => false
  | .bool a, .bool b => !a && b
  | .bool _, .ref _ => true
  | .ref _, .int _ => false
  | .ref _, .bool _ => false
  | .ref a, .ref b => a < b

/-- How a definition relates to other terms, for propagating narrowings. -/
inductive Shape where
  | none
  | not (x : Nat)
  /-- `x <= k` -/
  | le (x : Nat) (k : Int)
  /-- `k <= x` -/
  | ge (x : Nat) (k : Int)
  | eq (x : Nat) (k : Int)
  | eqv (x y : Nat)
  | and (parts : Array Nat)
  | or (parts : Array Nat)
  | add (x : Nat) (k : Int)
  /-- `x + y` -/
  | sum (x y : Nat)
  | ite (c : Nat) (a b : Tm)
deriving Inhabited

structure Info where
  isBool : Bool
  lo : Option Int
  hi : Option Int
  shape : Shape := .none
  /-- A simpler equal term, found after the definition was emitted. -/
  equal : Option Tm := none
  /-- Values strictly inside `[lo, hi]` that are excluded. -/
  holes : Array Int := #[]
deriving Inhabited

/-- The only value of `i`, if it has one. -/
def Info.value? (i : Info) : Option Int :=
  match i.lo, i.hi with
  | some lo, some hi => if lo == hi then some lo else none
  | _, _ => none

private def tightenEnd (advance : Int → Int) (canAdvance : Int → Bool)
    : Nat → Option Int → Option Int
  | 0, end_ => end_
  | fuel + 1, end_ =>
      if end_.any canAdvance then
        tightenEnd advance canAdvance fuel (end_.map advance)
      else
        end_

/-- Moves the bounds of `i` past excluded values; `none` if no value remains. -/
@[no_expose]
def Info.tighten (i : Info) : Option Info :=
  let lo :=
    tightenEnd (· + 1) (fun l => i.hi.all (l <= ·) && i.holes.contains l) i.holes.size
      i.lo
  let hi :=
    tightenEnd (· - 1) (fun h => lo.all (· <= h) && i.holes.contains h) i.holes.size i.hi
  if ltB hi lo then
    none
  else
    some
      { i with lo, hi, holes := i.holes.filter fun h => lo.all (· < h) && hi.all (h < ·) }

structure Enc where
  infos : Array Info := #[]
  cons : Std.HashMap SmtAst.Expr Nat := {}
  cmds : Array SmtAst.Cmd := #[]
  /-- The instruction being encoded, zero-based. -/
  instruction : Nat := 0
  /-- The first hard assertion found false while encoding. -/
  falsified : Option (Nat × String) := none
  /--
  The instruction at which, and why, the encoding cannot represent the trace; the verdict
  is then unknown.
  -/
  unsupported : Option (Nat × String) := none

abbrev M := StateM Enc

def emit (cmd : SmtAst.Cmd) : M Unit :=
  modify fun enc => { enc with cmds := enc.cmds.push cmd }

def info (id : Nat) : M Info := do
  return (← get).infos[id]!

def setInfo (id : Nat) (value : Info) : M Unit :=
  modify fun enc => { enc with infos := enc.infos.set! id value }

def literal (isBool : Bool) (value : Int) : Tm :=
  if isBool then .bool (value == 1) else .int value

def NORM_DEPTH : Nat := 4

private def normBounds (t : Tm) : M (Option Int × Option Int × Array Int) := do
  match t with
  | .int value => pure (some value, some value, #[])
  | .bool value => pure (if value then (some 1, some 1, #[]) else (some 0, some 0, #[]))
  | .ref other => do
      let o ← info other
      pure (o.lo, o.hi, o.holes)

private def normComparison (shape : Shape) (k : Int)
    (lo hi : Option Int) (holes : Array Int)
    : Option Tm :=
  match shape with
  | .le _ _ =>
      if hi.any (· <= k) then
        some (.bool true)
      else if lo.any (k < ·) then
        some (.bool false)
      else
        none
  | .ge _ _ =>
      if lo.any (k <= ·) then
        some (.bool true)
      else if hi.any (· < k) then
        some (.bool false)
      else
        none
  | _ =>
      if lo == some k && hi == some k then
        some (.bool true)
      else if lo.any (k < ·) || hi.any (· < k) || holes.contains k then
        some (.bool false)
      else
        none

private def normResolve (recur : Tm → M Tm) (shape : Shape) : M (Option Tm) := do
  match shape with
  | .ite c a b =>
      match ← recur (.ref c) with
      | .bool true => pure (some a)
      | .bool false => pure (some b)
      | _ => pure none
  | .not x =>
      match ← recur (.ref x) with
      | .bool value => pure (some (.bool !value))
      | _ => pure none
  | .add x k =>
      match ← recur (.ref x) with
      | .int value => pure (some (.int (value + k)))
      | _ => pure none
  | .le x k | .ge x k | .eq x k =>
      let (lo, hi, holes) ← normBounds (← recur (.ref x))
      pure (normComparison shape k lo hi holes)
  | _ => pure none

/--
The simplest known form of `t`. Definitions whose operands have since become
known are re-evaluated up to `depth` levels and aliased to the result.

Each nested call is on an older definition (an operand, a branch or an alias), so `fuel`
equal to the number of definitions never runs out. If it did, `t` would be returned as is.
-/
@[no_expose]
def normD (fuel depth : Nat) (t : Tm) : M Tm := do
  let .ref id := t | return t
  let fuel + 1 := fuel | return t
  let i ← info id
  if let some target := i.equal then
    let result ← normD fuel depth target
    unless result == target do
      setInfo id { i with equal := some result }
    return result
  if let some value := i.value? then return literal i.isBool value
  if depth == 0 then return t
  let resolved ← normResolve (normD fuel (depth - 1)) i.shape
  match resolved with
  | some target =>
      let result ← normD fuel depth target
      setInfo id { (← info id) with equal := some result }
      return result
  | none => return t
termination_by structural fuel

def norm (t : Tm) : M Tm := do
  normD (← get).infos.size NORM_DEPTH t

/-- `t` as `base + offset`, with `base` not itself an offset term. -/
def offsetOf (t : Tm) : M (Tm × Int) := do
  let t ← norm t
  let .ref id := t | return (t, 0)
  match (← info id).shape with
  | .add x k => return (← norm (.ref x), k)
  | _ => return (t, 0)

/-- The interval of `t`; `none` ends are unbounded. -/
def range (t : Tm) : M (Option Int × Option Int) := do
  match ← norm t with
  | .int value => return (some value, some value)
  | .bool value => return if value then (some 1, some 1) else (some 0, some 0)
  | .ref id =>
      let i ← info id
      return (i.lo, i.hi)

def isBoolTm (t : Tm) : M Bool := do
  match t with
  | .bool _ => return true
  | .int _ => return false
  | .ref id => return (← info id).isBool

def define (isBool : Bool) (expr : SmtAst.Expr) (lo hi : Option Int)
    (shape : Shape := .none)
    : M Tm := do
  if let (some l, some h) := (lo, hi) then
    if l == h then return literal isBool l
  let enc ← get
  if let some id := enc.cons[expr]? then return .ref id
  let id := enc.infos.size
  set
    {
      enc with
        infos := enc.infos.push { isBool, lo, hi, shape }
        cons := enc.cons.insert expr id
        cmds := enc.cmds.push (.define id isBool expr)
    }
  return .ref id

/-- A Boolean definition. -/
def defineBool (expr : SmtAst.Expr) (shape : Shape := .none) : M Tm :=
  define true expr (some 0) (some 1) shape

/-- A fresh constant; integers get their finite bounds asserted. -/
def declare (isBool : Bool) (lo hi : Option Int := none) : M Tm := do
  let enc ← get
  let id := enc.infos.size
  let lo := if isBool then some 0 else lo
  let hi := if isBool then some 1 else hi
  let mut cmds := enc.cmds.push (.declare id isBool)
  if !isBool then
    if let some lo := lo then cmds := cmds.push (.assert (.le (.int lo) (.ref id)))
    if let some hi := hi then cmds := cmds.push (.assert (.le (.ref id) (.int hi)))
  set { enc with infos := enc.infos.push { isBool, lo, hi }, cmds }
  return .ref id

def declareBool : M Tm := declare true

/-! ## Constructors -/

def notT (a : Tm) : M Tm := do
  match ← norm a with
  | .bool value => return .bool !value
  | .int _ => return .bool false
  | .ref id =>
      match (← info id).shape with
      | .not x => norm (.ref x)
      | _ => defineBool (.not (.ref id)) (.not id)

def refIds (parts : Array Tm) : Array Nat :=
  parts.filterMap
    fun part =>
      match part with
      | .ref id => some id
      | _ => none

private def collectLogic (identity : Bool) (parts : Array Tm) (seen : Std.HashSet Tm)
    : List Tm → M (Option (Array Tm))
  | [] => pure (some parts)
  | item :: items => do
      match ← norm item with
      | .bool value =>
          if value == identity then
            collectLogic identity parts seen items
          else
            return none
      | t =>
          if seen.contains t then
            collectLogic identity parts seen items
          else
            collectLogic identity (parts.push t) (seen.insert t) items

private def logicTail (identity : Bool) (parts : Array Tm) : M Tm :=
  match parts.size with
  | 0 => pure (.bool identity)
  | 1 => pure parts[0]!
  | _ =>
      if identity then
        defineBool (.and parts) (.and (refIds parts))
      else
        defineBool (.or parts) (.or (refIds parts))

private def logicL (identity : Bool) (items : List Tm) : M Tm := do
  let some parts ← collectLogic identity #[] {} items | return .bool !identity
  logicTail identity parts

@[no_expose] def andL (items : List Tm) : M Tm := logicL true items

@[no_expose] def orL (items : List Tm) : M Tm := logicL false items

def impliesT (a b : Tm) : M Tm := do
  orL [← notT a, b]

private def cmpArgs (isEq : Bool) (a b : Tm) : M (Tm × Tm) := do
  let ai ← offsetOf a
  let bj ← offsetOf b
  let (x, i) := ai
  let (y, j) := bj
  if x == y then return (.int i, .int j)
  let shifted :=
    match x, y with
    | .int k, .ref _ => some (.int (k + i - j), y)
    | .ref _, .int k => some (x, .int (k + j - i))
    | .int k, _ => if isEq then none else some (.int (k + i - j), y)
    | _, .int k => if isEq then none else some (x, .int (k + j - i))
    | _, _ => none
  if let some result := shifted then return result
  return (← norm a, ← norm b)

private def leShape (a b : Tm) : Shape :=
  match a, b with
  | .ref x, .int k => .le x k
  | .int k, .ref x => .ge x k
  | _, _ => .none

/-- `a <= b` -/
@[no_expose]
def le (a b : Tm) : M Tm := do
  let (a, b) ← cmpArgs false a b
  if a == b then return .bool true
  let (la, ha) ← range a
  let (lb, hb) ← range b
  if leB ha lb then return .bool true
  if ltB hb la then return .bool false
  defineBool (.le a b) (leShape a b)

private def eqShape (a b : Tm) : Shape :=
  match a, b with
  | .ref x, .int k | .int k, .ref x => .eq x k
  | .ref x, .ref y => .eqv x y
  | _, _ => .none

private def eqExcluded (a b : Tm) : M Bool := do
  match a, b with
  | .ref x, .int k | .int k, .ref x => pure ((← info x).holes.contains k)
  | _, _ => pure false

private def eqEmit (a b : Tm) : M Tm :=
  let (a, b) := if Tm.lt b a then (b, a) else (a, b)
  defineBool (.eq a b) (eqShape a b)

private def eqResidual (a b : Tm) : M Tm := do
  let (la, ha) ← range a
  let (lb, hb) ← range b
  if ltB ha lb || ltB hb la then return .bool false
  if ← eqExcluded a b then return .bool false
  eqEmit a b

private def eqTail (a b : Tm) : M Tm := do
  if a == b then return .bool true
  match a, b with
  | .bool x, .bool y => return .bool (x == y)
  | .int x, .int y => return .bool (x == y)
  | .bool true, t | t, .bool true => return t
  | .bool false, t | t, .bool false => notT t
  | _, _ => eqResidual a b

@[no_expose]
def eqT (a b : Tm) : M Tm := do
  let (a, b) ← cmpArgs true a b
  eqTail a b

def eqK (a : Tm) (k : Int) : M Tm := eqT a (.int k)

-- `ite c (ite c x _) (ite c _ y)` is `ite c x y`.
private def iteBranch (cid : Nat) (t : Tm) (then_ : Bool) : M Tm := do
  let t ← norm t
  let .ref id := t | return t
  match (← info id).shape with
  | .ite c' x y => if c' == cid then norm (if then_ then x else y) else return t
  | _ => return t

private def iteBoolTail (cid : Nat) (a b : Tm) : M Tm := do
  let c : Tm := .ref cid
  match a, b with
  | .bool true, .bool false => return c
  | .bool false, .bool true => notT c
  | .bool true, _ => orL [c, b]
  | .bool false, _ => andL [← notT c, b]
  | _, .bool true => orL [← notT c, a]
  | _, .bool false => andL [c, a]
  | _, _ => defineBool (.ite c a b) (.ite cid a b)

private def iteIntTail (cid : Nat) (a b : Tm) : M Tm := do
  let (la, ha) ← range a
  let (lb, hb) ← range b
  define false (.ite (.ref cid) a b) (both min la lb) (both max ha hb) (.ite cid a b)

@[no_expose]
def iteT (c a b : Tm) : M Tm := do
  match ← norm c with
  | .bool true => norm a
  | .bool false => norm b
  | .int _ => norm b
  | .ref cid =>
      let a ← iteBranch cid a true
      let b ← iteBranch cid b false
      if a == b then return a
      if ← isBoolTm a then iteBoolTail cid a b else iteIntTail cid a b

def addK (a : Tm) (k : Int) : M Tm := do
  let (a, k) ←
    match ← offsetOf a with
    | (.ref x, j) => pure ((.ref x : Tm), k + j)
    | _ => pure (← norm a, k)
  if k == 0 then return a
  match a with
  | .int value => return .int (value + k)
  | .ref id =>
      let (lo, hi) ← range a
      define false (.add a (.int k)) (lo.map (· + k)) (hi.map (· + k)) (.add id k)
  | _ => return a

def addT (a b : Tm) : M Tm := do
  match ← norm a, ← norm b with
  | .int x, b => addK b x
  | a, .int y => addK a y
  | a, b =>
      let (la, ha) ← range a
      let (lb, hb) ← range b
      let shape :=
        match a, b with
        | .ref x, .ref y => Shape.sum x y
        | _, _ => .none
      define false (.add a b) (both (· + ·) la lb) (both (· + ·) ha hb) shape

def subT (a b : Tm) : M Tm := do
  match ← norm a, ← norm b with
  | a, .int y => addK a (-y)
  | a, b =>
      if a == b then return .int 0
      let (la, ha) ← range a
      let (lb, hb) ← range b
      define false (.sub a b) (both (· - ·) la hb) (both (· - ·) ha lb)

def maxT (a b : Tm) : M Tm := do
  iteT (← le a b) b a

def minT (a b : Tm) : M Tm := do
  iteT (← le a b) a b

private def mulTail (k : Int) (a : Tm) : M Tm := do
  match a with
  | .int value => return .int (value * k)
  | a =>
      if k == 0 then return .int 0
      if k == 1 then return a
      let (lo, hi) ← range a
      let (lo, hi) := if k > 0 then (lo, hi) else (hi, lo)
      define false (.mulK k a) (lo.map (· * k)) (hi.map (· * k))

/-- `k * a` -/
@[no_expose]
def mulK (a : Tm) (k : Int) : M Tm := do
  mulTail k (← norm a)

private def collectCount (acc : Int × Array Tm) (bit : Tm) : M (Int × Array Tm) := do
  let (known, parts) := acc
  match ← norm bit with
  | .bool true => return (known + 1, parts)
  | .bool false => return (known, parts)
  | t => return (known, parts.push t)

/-- The number of true terms in `bits`. -/
@[no_expose]
def countT (bits : Array Tm) : M Tm := do
  let (known, parts) ← bits.foldlM collectCount (0, #[])
  if parts.isEmpty then return .int known
  define false (.count parts known) (some known) (some (known + parts.size))

def doubleT (a : Tm) : M Tm := mulK a 2

/-!
## Narrowing

A narrowing propagates from a definition to older ones only: its operands, and what the
branches of an `ite` normalize to. Each definition on such a chain takes at most three
nested calls (`narrow`, then `exclude` or `narrowIte`, then `narrowTm`), so `narrowFuel`
never runs out. If it did, propagation would stop there; narrowing less is always sound.
-/

/-- Enough fuel to narrow any term. -/
def narrowFuel : M Nat := do
  return 3 * (← get).infos.size + 1

private def propagate
    (narrow : Nat → Option Int → Option Int → M Bool) (exclude : Nat → Int → M Bool)
    (narrowIte : Nat → Tm → Tm → Option Int → Option Int → M Bool)
    (i n : Info)
    : M Bool := do
  let nlo := n.lo
  let nhi := n.hi
  if i.isBool then
    if nlo != nhi then return true
    let value := nlo == some 1
    let bit : Option Int := some (if value then 0 else 1)
    match i.shape with
    | .not x => narrow x bit bit
    | .and parts =>
        if value then
          parts.allM fun part => narrow part (some 1) (some 1)
        else
          return true
    | .or parts =>
        if value then
          return true
        else
          parts.allM fun part => narrow part (some 0) (some 0)
    | .le x k =>
        if value then narrow x none (some k) else narrow x (some (k + 1)) none
    | .ge x k =>
        if value then narrow x (some k) none else narrow x none (some (k - 1))
    | .eq x k =>
        if value then narrow x (some k) (some k) else exclude x k
    | .eqv x y =>
        if value then
          let ox ← info x
          let oy ← info y
          return (← narrow x oy.lo oy.hi) && (← narrow y ox.lo ox.hi)
        else
          return true
    | .ite c a b => narrowIte c a b nlo nhi
    | _ => return true
  else
    match i.shape with
    | .add x k => narrow x (nlo.map (· - k)) (nhi.map (· - k))
    | .ite c a b => narrowIte c a b nlo nhi
    | _ => return true

mutual
  /-- Narrows `t` to `[lo, hi]`; `false` if that is empty. -/
  @[no_expose]
  def narrowTm (fuel : Nat) (t : Tm) (lo hi : Option Int) : M Bool := do
    let fuel + 1 := fuel | return true
    match ← norm t with
    | .int value => return lo.all (· <= value) && hi.all (value <= ·)
    | .bool value =>
        let bit : Int := if value then 1 else 0
        return lo.all (· <= bit) && hi.all (bit <= ·)
    | .ref id => narrow fuel id lo hi
  termination_by structural fuel

  @[no_expose]
  def narrow (fuel : Nat) (id : Nat) (lo hi : Option Int) : M Bool := do
    let fuel + 1 := fuel | return true
    let i ← info id
    let some n :=
      ({ i with lo := lo.merge max i.lo, hi := hi.merge min i.hi } : Info).tighten
    | return false
    let nlo := n.lo
    let nhi := n.hi
    if nlo == i.lo && nhi == i.hi then return true
    setInfo id n
    propagate (narrow fuel) (exclude fuel) (narrowIte fuel) i n
  termination_by structural fuel

  /-- Excludes `k` from the values of `x`; `false` if none remain. -/
  @[no_expose]
  def exclude (fuel : Nat) (x : Nat) (k : Int) : M Bool := do
    let fuel + 1 := fuel | return true
    let o ← info x
    if o.lo.any (k < ·) || o.hi.any (· < k) || o.holes.contains k then return true
    if o.lo.all (· < k) && o.hi.all (k < ·) then
      setInfo x { o with holes := o.holes.push k }
      return true
    let some n := ({ o with holes := o.holes.push k } : Info).tighten | return false
    setInfo x { o with holes := n.holes }
    narrow fuel x n.lo n.hi
  termination_by structural fuel

  @[no_expose]
  def narrowIte (fuel : Nat) (c : Nat) (a b : Tm) (lo hi : Option Int) : M Bool := do
    let fuel + 1 := fuel | return true
    let (la, ha) ← range a
    let (lb, hb) ← range b
    if ltB ha lo || ltB hi la then
      return (← narrow fuel c (some 0) (some 0)) && (← narrowTm fuel b lo hi)
    else if ltB hb lo || ltB hi lb then
      return (← narrow fuel c (some 1) (some 1)) && (← narrowTm fuel a lo hi)
    else
      return true
  termination_by structural fuel
end

/-! ## Assertions -/

private def markFalsified (description : String) : M Unit :=
  modify
    fun enc =>
      if enc.falsified.isSome then
        enc
      else
        { enc with falsified := some (enc.instruction, description) }

/-- Record a contradiction not already represented by a hard assertion. -/
@[no_expose]
def falsify (description : String) : M Unit := do
  unless (← get).falsified.isSome do
    emit (.assert (.atom (.bool false)))
    markFalsified description

def unsupported (what : String) : M Unit :=
  modify
    fun enc =>
      if enc.unsupported.isSome then
        enc
      else
        { enc with unsupported := some (enc.instruction, what) }

/-- A hard assertion: an action's guard or an observation. -/
@[no_expose]
def require (t : Tm) (description : String) : M Unit := do
  let t ← norm t
  if t == .bool true then return
  emit (.assert (.atom t))
  if t == .bool false then
    markFalsified description
  else
    unless ← narrowTm (← narrowFuel) t (some 1) (some 1) do
      markFalsified description

end Consensus.MidTrace.Smt
