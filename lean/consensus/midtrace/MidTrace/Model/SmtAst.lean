module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

@[expose] public section

/-!
# Structured QF_LIA SMT-LIB2 AST and semantics

Small reviewable specification boundary between the proved encoder (`MidTrace.Encoder`)
and the trusted SMT-LIB2 pretty-printer and solver (`MidTrace.SmtSession`).
-/

namespace Consensus.MidTrace.SmtAst

/-- An atomic QF_LIA term: integer literal, Boolean literal, or variable `v{id}`. -/
inductive Atom where
  | int (value : Int)
  | bool (value : Bool)
  | ref (id : Nat)
deriving BEq, DecidableEq, Hashable, Inhabited, Repr

/-- A flat QF_LIA expression built from atoms. -/
inductive Expr where
  | atom (a : Atom)
  | not (a : Atom)
  | and (parts : Array Atom)
  | or (parts : Array Atom)
  | ite (c a b : Atom)
  | eq (a b : Atom)
  | le (a b : Atom)
  | add (a b : Atom)
  | sub (a b : Atom)
  | mulK (k : Int) (a : Atom)
  /-- `known` plus the number of true Boolean atoms in `bits`. -/
  | count (bits : Array Atom) (known : Int)
deriving BEq, Hashable, Inhabited, Repr

/-- A single QF_LIA script command. -/
inductive Cmd where
  | declare (id : Nat) (isBool : Bool)
  | define (id : Nat) (isBool : Bool) (expr : Expr)
  | assert (expr : Expr)
deriving BEq, Inhabited, Repr

/-- Runtime value assigned to a variable by a model. -/
inductive Val where
  | int (value : Int)
  | bool (value : Bool)
deriving BEq, DecidableEq, Inhabited, Repr

def Val.hasSort (isBool : Bool) : Val → Prop
  | .bool _ => isBool = true
  | .int _ => isBool = false

def Atom.eval (σ : Nat → Val) : Atom → Val
  | .int v => .int v
  | .bool v => .bool v
  | .ref id => σ id

def Expr.eval (σ : Nat → Val) : Expr → Option Val
  | .atom a => some (a.eval σ)
  | .not a =>
      match a.eval σ with
      | .bool b => some (.bool (!b))
      | _ => none
  | .and parts =>
      parts.toList.foldlM
        (fun acc (a : Atom) =>
          match Atom.eval σ a with
          | .bool b => some (acc && b)
          | _ => none)
        true
      |>.map Val.bool
  | .or parts =>
      parts.toList.foldlM
        (fun acc (a : Atom) =>
          match Atom.eval σ a with
          | .bool b => some (acc || b)
          | _ => none)
        false
      |>.map Val.bool
  | .ite c a b =>
      match c.eval σ with
      | .bool true => some (a.eval σ)
      | .bool false => some (b.eval σ)
      | _ => none
  | .eq a b =>
      match a.eval σ, b.eval σ with
      | .int x, .int y => some (.bool (decide (x = y)))
      | .bool x, .bool y => some (.bool (decide (x = y)))
      | _, _ => none
  | .le a b =>
      match a.eval σ, b.eval σ with
      | .int x, .int y => some (.bool (decide (x ≤ y)))
      | _, _ => none
  | .add a b =>
      match a.eval σ, b.eval σ with
      | .int x, .int y => some (.int (x + y))
      | _, _ => none
  | .sub a b =>
      match a.eval σ, b.eval σ with
      | .int x, .int y => some (.int (x - y))
      | _, _ => none
  | .mulK k a =>
      match a.eval σ with
      | .int x => some (.int (k * x))
      | _ => none
  | .count bits known =>
      bits.toList.foldlM
        (fun (acc : Int) (a : Atom) =>
          match Atom.eval σ a with
          | .bool b => some (if b then acc + 1 else acc)
          | _ => none)
        known
      |>.map Val.int

def Cmd.holds (σ : Nat → Val) : Cmd → Prop
  | .declare id isBool => (σ id).hasSort isBool
  | .define id isBool expr => (σ id).hasSort isBool ∧ expr.eval σ = some (σ id)
  | .assert expr => expr.eval σ = some (.bool true)

/-- A QF_LIA script is satisfiable when some valuation satisfies every command. -/
def Sat (cmds : Array Cmd) : Prop :=
  ∃ σ : Nat → Val, ∀ c ∈ cmds.toList, c.holds σ

end Consensus.MidTrace.SmtAst
