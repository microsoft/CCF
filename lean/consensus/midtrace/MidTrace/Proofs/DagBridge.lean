module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Proofs.GenLower
public import MidTrace.Proofs.Reify

import all MidTrace.Proofs.Reify

@[expose] public section

namespace Consensus.MidTrace.Proofs.DagBridge

open Gen IrSem

private def lowerValue : Value → IrVal
  | .int k => .int k
  | .bool b => .bool b
  | .arr f => .arr fun k => lowerValue (f k)

private def raiseValue : IrVal → Value
  | .int k => .int k
  | .bool b => .bool b
  | .arr f => .arr fun k => raiseValue (f k)

private theorem lower_raise (v : IrVal) : lowerValue (raiseValue v) = v := by
  induction v with
  | int | bool => rfl
  | arr f ih => exact congrArg IrVal.arr (funext ih)

private theorem sorted (v : Value) (s : Srt)
    : (lowerValue v).hasSort s ↔ v.hasSort s := by
  induction v generalizing s with
  | int | bool => cases s <;> rfl
  | arr f ih => cases s <;> first | rfl | exact forall_congr' fun k => ih k _

private theorem bounded (v : Value) (l h : Option Int)
    : (lowerValue v).inBounds l h ↔ v.inBounds l h := by
  induction v with
  | int | bool => rfl
  | arr f ih => exact forall_congr' ih

private theorem leaf (s : Srt) : s.leafSort = Reify.leafSort s := by
  induction s with
  | arr _ ih => exact ih
  | _ => rfl

theorem typed {ir : Dag.Ir} (h : Reify.DagIrTyped ir) : GenLower.IrTyped ir := by
  refine ⟨?_, h.bvar, h.captures, h.requires⟩
  intro i hi
  have hv := h.typed i hi
  have sorts : GenLower.tmSort ir = Reify.DagSpec.tmSort ir := by
    funext t; cases t <;> rfl
  have binders (s : Srt) : GenLower.IsBinder ir s = Reify.DagSpec.IsBinder ir s := by
    funext t; cases t <;> rfl
  unfold GenLower.NodeTyped Reify.DagSpec.NodeTyped at *
  cases he : ir.nodes[i].op <;> (try cases ‹FoldKind›) <;>
    simpa only [he, sorts, binders, GenLower.BoolBounds, Reify.BoolBounds, leaf] using hv

theorem nonempty {ir : Dag.Ir} (h : Reify.DagIrBoundsNonempty ir)
    : GenLower.IrBoundsNonempty ir := by
  intro i hi
  specialize h i hi
  split at h <;> rename_i eq <;> simp only [eq]
  all_goals first | trivial | obtain ⟨v, hs, hb⟩ := h; exact ⟨_, (sorted v _).2 hs, (bounded v _ _).2 hb⟩

private theorem scalarInt (v : Value) : (lowerValue v).asInt = v.i := by cases v <;> rfl
private theorem scalarBool (v : Value) : (lowerValue v).asBool = v.b := by cases v <;> rfl

private theorem cell (v : Value) (k : Int)
    : (lowerValue v).apply k = lowerValue (v.atIdx k) := by cases v <;> rfl

private theorem eqScalar (a b : Value)
    : IrVal.eqScalar (lowerValue a) (lowerValue b) = a.eqScalar b := by
  cases a <;> cases b <;> rfl

private theorem zero (s : Srt) : IrVal.default s = lowerValue (Value.zero s) := by
  induction s with
  | arr _ ih => exact congrArg IrVal.arr (funext fun _ => ih)
  | _ => rfl

private theorem scan (z : Value) (f : Int → Value → Value) (g : Int → IrVal → IrVal)
    (agree : ∀ k v, g k (lowerValue v) = lowerValue (f k v)) (k : Int)
    : evalScan (lowerValue z) g k = lowerValue (Reify.DagSpec.evalScan z f k) := by
  unfold evalScan Reify.DagSpec.evalScan
  split
  · rfl
  · induction k.toNat with
    | zero => rfl
    | succ m ih => exact (congrArg (g _) ih).trans (agree _ _)

private theorem fold (kind : FoldKind) (lo hi : Int) (c : Int → Bool)
    (f : Int → Value) (z : Value)
    : evalFold kind lo hi c (fun i => lowerValue (f i)) (lowerValue z)
      = lowerValue (Reify.DagSpec.evalFold kind lo hi c f z) := by
  unfold evalFold Reify.DagSpec.evalFold
  split <;> cases kind <;> simp only [scalarInt] <;>
    first | rfl | split <;> rename_i h <;> rw [h]

private theorem envSet (b : Assignment) (i : Nat) (v : Value)
    : (fun k => if k == i then lowerValue v else lowerValue (b k))
      = fun k => lowerValue (if k == i then v else b k) := by
  funext k; split <;> rfl

private theorem op (σ b : Assignment) (id : Nat) (n : Dag.Node)
    (ev : Assignment → Smt.Tm → Value) (ev' : (Nat → IrVal) → Smt.Tm → IrVal)
    (agree : ∀ e t, ev' (fun k => lowerValue (e k)) t = lowerValue (ev e t))
    : IrSem.evalOp (fun k => lowerValue (σ k)) (fun k => lowerValue (b k)) id n ev'
      = lowerValue (Reify.DagSpec.evalOp σ b id n ev) := by
  cases hop : n.op <;>
    simp only [IrSem.evalOp, Reify.DagSpec.evalOp, hop, agree, scalarBool, scalarInt,
      zero, eqScalar, cell] <;> first | rfl | skip
  case ite => split <;> rfl
  case store =>
    apply congrArg IrVal.arr; funext k; dsimp only; split <;> simp_all
  case lam =>
    apply congrArg IrVal.arr; funext k
    simpa only [← lowerValue.eq_1, envSet]
      using agree (fun j => if j == _ then .int k else b j) _
  case scan =>
    apply congrArg IrVal.arr; funext k
    apply scan
    intro i v
    rw [← agree]
    congr 1; funext j; split <;> first | rfl | split <;> rfl
  case fold kind =>
    simp only [← lowerValue.eq_1, envSet, agree, scalarBool, fold]

private theorem eval (ir : Dag.Ir) (σ b : Assignment) (t : Smt.Tm)
    : IrSem.evalTm ir (fun k => lowerValue (σ k)) (fun k => lowerValue (b k)) t
      = lowerValue (Reify.dagEvalTm ir σ b t) := by
  cases t with
  | bool | int => simp [IrSem.evalTm, Reify.dagEvalTm, lowerValue]
  | ref id =>
      rw [IrSem.evalTm, Reify.dagEvalTm]
      cases h : ir.nodes[id]? with
      | none => rfl
      | some node =>
          apply op
          intro e a
          have age : Reify.DagSpec.tmAge a = IrSem.tmAge a := by cases a <;> rfl
          simp only [age]; split
          · exact eval ir σ e a
          · rfl
termination_by IrSem.tmAge t
decreasing_by exact Nat.lt_succ_of_le ‹_›

private theorem models (ir : Dag.Ir) (σ : Assignment)
    : IrModels ir (fun k => lowerValue (σ k)) ↔ Reify.DagIrModels ir σ := by
  apply and_congr
  · apply forall_congr'; intro i
    apply forall_congr'; intro hi
    cases h : ir.nodes[i].op <;> simp only [sorted, bounded] <;> rfl
  · apply forall_congr'; intro c
    apply forall_congr'; intro hc
    cases c with
    | instr => rfl
    | require t _ =>
        change IrSem.evalTm ir _ (fun _ => lowerValue (.int 0)) t = .bool true ↔ _
        rw [eval]
        change lowerValue (Reify.dagEvalTm ir σ (fun _ => .int 0) t) = .bool true ↔
          Reify.dagEvalTm ir σ (fun _ => .int 0) t = .bool true
        cases Reify.dagEvalTm ir σ (fun _ => .int 0) t <;> simp [lowerValue]

theorem exists_models (ir : Dag.Ir)
    : (∃ σ, IrModels ir σ) ↔ ∃ σ, Reify.DagIrModels ir σ := by
  constructor
  · rintro ⟨σ, h⟩
    refine ⟨_, (models ir (fun k => raiseValue (σ k))).mp ?_⟩
    simpa only [lower_raise] using h
  · rintro ⟨σ, h⟩; exact ⟨_, (models ir σ).mpr h⟩

end Consensus.MidTrace.Proofs.DagBridge
