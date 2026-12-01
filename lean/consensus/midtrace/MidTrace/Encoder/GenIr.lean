module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Encoder.SmtCore
public import MidTrace.Encoder.Syntax

@[expose] public section

/-!
# A mechanical intermediate form

A read-only DAG over booleans, integers and arrays (`Int -> elem`, nested
arrays allowed). `Reify` constructs this index from pure expressions, before
interval refinement. Model operations never read or write this structure.

* Arrays: unknown base arrays (`arrVar`, with element bounds), `store`,
  `ite`, `lam` (an array defined pointwise by a body over a bound index),
  `scan` (a prefix recurrence: `s[0] = init`, `s[k] = step(k, s[k-1])`), and
  `zero` (every cell is `0`, `false` or `zero`).
* Folds over an index range `[lo, hi]` with a body over the bound index:
  `last`/`first` (the value at the largest/smallest index whose condition
  holds, else a default), `any`, `all`.
* Commands, in trace order: hard requirements (guards and observations)
  and instruction markers.

Lowering (`GenLower`) turns this into scalar SMT terms.
-/

namespace Consensus.MidTrace.Gen.Dag

open Consensus.MidTrace.Smt (Tm)

structure Node where
  op : Op
  args : Array Tm
  srt : Srt
  /-- Bound variables the node depends on, ascending. -/
  bvs : Array Nat
deriving Inhabited

inductive Cmd where
  /-- The start of an instruction. -/
  | instr (index : Nat)
  | require (t : Tm) (description : String)
deriving Inhabited

structure Ir where
  nodes : Array Node := #[]
  cmds : Array Cmd := #[]
  falsified : Option (Nat × String) := none
  unsupported : Option (Nat × String) := none

def bvsOf (ir : Ir) (t : Tm) : Array Nat :=
  match t with
  | .ref id => ir.nodes[id]!.bvs
  | _ => #[]

def unionBvs (a b : Array Nat) : Array Nat :=
  if b.isEmpty then
    a
  else if a.isEmpty then
    b
  else
    (b.foldl (fun acc x => if acc.contains x then acc else acc.push x) a).qsort (· < ·)

def bvarId (t : Tm) : Nat :=
  match t with
  | .ref id => id
  | _ => 0

end Consensus.MidTrace.Gen.Dag
