module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Encoder.GenIr

@[expose] public section

/-!
# Denotational semantics of `GenIr`

Pure functional semantics for `GenIr` nodes and commands under a valuation `assign` of
`.var`/`.arrVar` nodes and a bound-variable environment `benv`. Shared by `Proofs/GenLower`
(connecting `IrSem` to `SmtCore`/`SmtAst`) and `Proofs/GenModel`/`Proofs/InitInvariant`
(connecting `Consensus.Model` to `IrSem`).
-/

namespace Consensus.MidTrace.Proofs.IrSem

open Consensus.MidTrace.Gen
open Consensus.MidTrace.Smt (Tm)

/-- Denotational values for `GenIr` sorts. -/
inductive IrVal where
  | bool (b : Bool)
  | int (v : Int)
  | arr (f : Int → IrVal)

instance : Inhabited IrVal := ⟨.int 0⟩

/-- Default ("zero") value of a `GenIr` sort. -/
def IrVal.default : Srt → IrVal
  | .bool => .bool false
  | .int => .int 0
  | .arr elem => .arr fun _ => IrVal.default elem

/-- Sort typing predicate on `IrVal`. -/
def IrVal.hasSort : Srt → IrVal → Prop
  | .bool, .bool _ => True
  | .int, .int _ => True
  | .arr elem, .arr f => ∀ k : Int, (f k).hasSort elem
  | _, _ => False

/-- All scalar leaves of an `IrVal` lie within `[lo, hi]`. -/
def IrVal.inBounds (lo hi : Option Int) : IrVal → Prop
  | .bool b =>
      let v : Int := if b then 1 else 0
      lo.all (· ≤ v) = true ∧ hi.all (v ≤ ·) = true
  | .int v => lo.all (· ≤ v) = true ∧ hi.all (v ≤ ·) = true
  | .arr f => ∀ k : Int, (f k).inBounds lo hi

def IrVal.asBool : IrVal → Bool
  | .bool b => b
  | _ => false

def IrVal.asInt : IrVal → Int
  | .int v => v
  | _ => 0

def IrVal.apply : IrVal → Int → IrVal
  | .arr f, k => f k
  | _, _ => .int 0

/-- Scalar equality on `IrVal`, matching `GenIr.eqT` / `SmtAst.Expr.eq`. -/
def IrVal.eqScalar : IrVal → IrVal → Bool
  | .bool a, .bool b => a == b
  | .int a, .int b => a == b
  | _, _ => false

/-- Orders `Tm` so every DAG child has strictly smaller `tmAge` than its parent node. -/
def tmAge : Tm → Nat
  | .ref id => id + 1
  | _ => 0

/-- Evaluate a `scan` recurrence for `k : Int`: `init` for `k ≤ 0`, else iterate `step`. -/
def evalScan (init : IrVal) (step : Int → IrVal → IrVal) (k : Int) : IrVal :=
  if k ≤ 0 then
    init
  else
    let rec go (n : Nat) : IrVal :=
      match n with
      | 0 => init
      | m + 1 => step (Int.ofNat (m + 1)) (go m)
    go k.toNat

/-- Evaluate a `fold` over `k ∈ [lo, hi]` ascending (`lo + 0, ..., hi`). -/
def evalFold (kind : FoldKind) (lo hi : Int) (cond : Int → Bool) (val : Int → IrVal)
    (dflt : IrVal)
    : IrVal :=
  if hi < lo then
    match kind with
    | .any => .bool false
    | .all => .bool true
    | _ => dflt
  else
    let ks : List Int := (List.range (hi - lo + 1).toNat).map fun off => lo + Int.ofNat off
    match kind with
    | .any => .bool (ks.any cond)
    | .all => .bool (ks.all cond)
    | .first =>
        match ks.find? cond with
        | some k => val k
        | none => dflt
    | .last =>
        match ks.reverse.find? cond with
        | some k => val k
        | none => dflt
    | .sum =>
        .int
          (ks.foldl (fun acc k => if cond k then acc + (val k).asInt else acc) dflt.asInt)
    | .max =>
        .int
          (ks.foldl (fun acc k => if cond k then max acc (val k).asInt else acc) dflt.asInt)

/-- Evaluate one IR node given a recursive evaluator `evWith` for strictly older children. -/
def evalOp (assign : Nat → IrVal) (benv : Nat → IrVal) (id : Nat) (node : Node)
    (evWith : (Nat → IrVal) → Tm → IrVal)
    : IrVal :=
  let ev := evWith benv
  match node.op with
  | .var _ _ | .arrVar _ _ => assign id
  | .zero srt => IrVal.default srt
  | .bvar => benv id
  | .not => .bool (!(ev (node.args.getD 0 (.bool false))).asBool)
  | .and =>
      .bool
        ((List.range node.args.size).all fun i =>
          (ev (node.args.getD i (.bool true))).asBool)
  | .or =>
      .bool
        ((List.range node.args.size).any fun i =>
          (ev (node.args.getD i (.bool false))).asBool)
  | .ite =>
      if (ev (node.args.getD 0 (.bool false))).asBool then
        ev (node.args.getD 1 (.int 0))
      else
        ev (node.args.getD 2 (.int 0))
  | .eq =>
      .bool
        (IrVal.eqScalar (ev (node.args.getD 0 (.int 0)))
          (ev (node.args.getD 1 (.int 0))))
  | .le =>
      .bool
        (decide
          ((ev (node.args.getD 0 (.int 0))).asInt
            ≤ (ev (node.args.getD 1 (.int 0))).asInt))
  | .add =>
      .int
        ((ev (node.args.getD 0 (.int 0))).asInt
          + (ev (node.args.getD 1 (.int 0))).asInt)
  | .sub =>
      .int
        ((ev (node.args.getD 0 (.int 0))).asInt
          - (ev (node.args.getD 1 (.int 0))).asInt)
  | .mul2 => .int (2 * (ev (node.args.getD 0 (.int 0))).asInt)
  | .min =>
      .int
        (min (ev (node.args.getD 0 (.int 0))).asInt
          (ev (node.args.getD 1 (.int 0))).asInt)
  | .max =>
      .int
        (max (ev (node.args.getD 0 (.int 0))).asInt
          (ev (node.args.getD 1 (.int 0))).asInt)
  | .count =>
      .int
        ((List.range node.args.size).foldl
          (fun acc i =>
            if (ev (node.args.getD i (.bool false))).asBool then acc + 1 else acc)
          0)
  | .select =>
      (ev (node.args.getD 0 (.int 0))).apply (ev (node.args.getD 1 (.int 0))).asInt
  | .store =>
      let base := ev (node.args.getD 0 (.int 0))
      let idx := (ev (node.args.getD 1 (.int 0))).asInt
      let val := ev (node.args.getD 2 (.int 0))
      .arr fun k => if k == idx then val else base.apply k
  | .lam =>
      let kb := bvarId (node.args.getD 0 (.int 0))
      let body := node.args.getD 1 (.int 0)
      .arr fun k =>
        evWith (fun b => if b == kb then .int k else benv b) body
  | .scan =>
      let kb := bvarId (node.args.getD 0 (.int 0))
      let accb := bvarId (node.args.getD 1 (.int 0))
      let init := ev (node.args.getD 2 (.int 0))
      let stepArg := node.args.getD 3 (.int 0)
      .arr fun k =>
        evalScan init
          (fun i prev =>
            evWith
              (fun b =>
                if b == accb then prev else if b == kb then .int i else benv b)
              stepArg)
          k
  | .fold kind =>
      let kb := bvarId (node.args.getD 0 (.int 0))
      let lo := (ev (node.args.getD 1 (.int 0))).asInt
      let hi := (ev (node.args.getD 2 (.int 0))).asInt
      let condArg := node.args.getD 3 (.bool false)
      let valArg := node.args.getD 4 (.int 0)
      let dflt := ev (node.args.getD 5 (.int 0))
      evalFold kind lo hi
        (fun k =>
          (evWith (fun b => if b == kb then .int k else benv b) condArg).asBool)
        (fun k => evWith (fun b => if b == kb then .int k else benv b) valArg)
        dflt

/--
Total denotational evaluator for `GenIr` terms under `assign` (for `.var`/`.arrVar`)
and `benv` (for `.bvar`). Guarded on `tmAge arg ≤ id` so termination is structural on
`tmAge t` without carrying an `Ir.WF` proof inside the definition.
-/
def evalTm (ir : Ir) (assign : Nat → IrVal) (benv : Nat → IrVal) (t : Tm) : IrVal :=
  match t with
  | .bool b => .bool b
  | .int v => .int v
  | .ref id =>
      match ir.nodes[id]? with
      | none => .int 0
      | some node =>
          evalOp assign benv id node fun benv' arg =>
            if _ : tmAge arg ≤ id then evalTm ir assign benv' arg else .int 0
termination_by tmAge t
decreasing_by exact Nat.lt_succ_of_le ‹_›

/-- Closed evaluation (empty bound-variable environment). -/
abbrev evalClosed (ir : Ir) (assign : Nat → IrVal) (t : Tm) : IrVal :=
  evalTm ir assign (fun _ => .int 0) t

/-- Term `t` only references node IDs strictly below `bound`. -/
def TmBelow (bound : Nat) : Tm → Prop
  | .ref id => id < bound
  | _ => True

/-- Every node in `ir` is DAG-ordered (children strictly older) and `cons` matches `nodes`. -/
def IrWF (ir : Ir) : Prop :=
  (∀ (id : Nat) (h : id < ir.nodes.size),
      ∀ arg ∈ ir.nodes[id].args.toList, TmBelow id arg)
  ∧ (∀ (k : Op × Array Tm) (id : Nat),
      ir.cons[k]? = some id →
        ∃ h : id < ir.nodes.size, ir.nodes[id].op = k.1 ∧ ir.nodes[id].args = k.2)

/-- `ir2` extends `ir1` by appending nodes (and possibly commands). -/
def IrExtends (ir1 ir2 : Ir) : Prop :=
  ir1.nodes.size ≤ ir2.nodes.size
  ∧ ∀ id, id < ir1.nodes.size → ir2.nodes[id]? = ir1.nodes[id]?

/-- Valuation `assign` respects sorts and bounds of all `.var` and `.arrVar` nodes in `ir`. -/
def AssignOK (ir : Ir) (assign : Nat → IrVal) : Prop :=
  ∀ (id : Nat) (h : id < ir.nodes.size),
    match ir.nodes[id].op with
    | .var lo hi | .arrVar lo hi =>
        (assign id).hasSort ir.nodes[id].srt ∧ (assign id).inBounds lo hi
    | _ => True

/-- Valuation `assign` satisfies all `require` commands recorded in `ir`. -/
def IrModels (ir : Ir) (assign : Nat → IrVal) : Prop :=
  AssignOK ir assign
  ∧ ∀ cmd ∈ ir.cmds.toList,
      match cmd with
      | .instr _ => True
      | .require t _ => evalClosed ir assign t = .bool true

/-- Appending nodes to `ir` never changes the value of any already-existing term. -/
theorem evalTm_extends {ir1 ir2 : Ir} (ext : IrExtends ir1 ir2)
    (assign : Nat → IrVal) (benv : Nat → IrVal) (t : Tm) (hb : TmBelow ir1.nodes.size t)
    : evalTm ir2 assign benv t = evalTm ir1 assign benv t := by
  match t with
  | .bool b => simp [evalTm]
  | .int v => simp [evalTm]
  | .ref id =>
      have hid1 : id < ir1.nodes.size := hb
      have hnode : ir2.nodes[id]? = ir1.nodes[id]? := ext.2 id hid1
      rw [evalTm, evalTm, hnode]
      cases h : ir1.nodes[id]? with
      | none => rfl
      | some node =>
          dsimp only
          congr 1
          funext benv' arg
          by_cases hle : tmAge arg ≤ id
          · rw [dite_eq_left hle, dite_eq_left hle]
            have hbelow : TmBelow ir1.nodes.size arg := by
              cases arg with
              | int _ => trivial
              | bool _ => trivial
              | ref j => exact Nat.lt_trans (Nat.lt_of_succ_le hle) hid1
            exact evalTm_extends ext assign benv' arg hbelow
          · rw [dite_eq_right hle, dite_eq_right hle]
termination_by tmAge t
decreasing_by exact Nat.lt_succ_of_le ‹_›

end Consensus.MidTrace.Proofs.IrSem
