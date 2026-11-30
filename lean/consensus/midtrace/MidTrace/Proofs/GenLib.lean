module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Proofs.IrSem
public import MidTrace.Encoder.GenLib
public import CCF.Proofs.Finset
public import CCF.Capabilities

import all Init.Control.State

@[expose] public section

/-!
# Builder and symbolic-container semantics

`Builds` combines DAG preservation, prefix extension, and a postcondition on the result.
`Denotes` fixes one valuation and bound-variable environment; the reference must belong
to the resulting DAG, so extension preserves its value.

`IrWF` does not assert typing. In particular, a hash-cons hit does not check the
requested sort, so the structural typing claims for hash-consed nodes use `MemoSort`.
Boolean simplification also needs correctly typed operands, including the child of a
negation eliminated by the double-negation shortcut.
Container proofs make their shape requirements explicit: equal widths for zipped arrays
and nonnegative lengths and slice sizes for natural-number list operations.
-/

namespace Consensus.MidTrace.Proofs.IrSem

open Consensus.MidTrace.Gen
open Consensus.MidTrace.Smt (Tm)

theorem IrWF_empty : IrWF ({} : Ir) := by
  constructor
  · intro id h
    simp at h
  · intro k id h
    simp at h

theorem IrExtends.refl (ir : Ir) : IrExtends ir ir :=
  ⟨Nat.le_refl _, fun _ _ => rfl⟩

theorem IrExtends.trans {a b c : Ir} (ab : IrExtends a b) (bc : IrExtends b c)
    : IrExtends a c :=
  ⟨
    Nat.le_trans ab.1 bc.1,
    fun i h => (bc.2 i (Nat.lt_of_lt_of_le h ab.1)).trans (ab.2 i h)
  ⟩

def TmHasSort (ir : Ir) (s : Srt) : Tm → Prop
  | .bool _ => s = .bool
  | .int _ => s = .int
  | .ref id => ∃ h : id < ir.nodes.size, ir.nodes[id].srt = s

abbrev TmClosed (ir : Ir) (t : Tm) : Prop := TmBelow ir.nodes.size t

theorem TmHasSort.closed {ir : Ir} {s : Srt} {t : Tm} (h : TmHasSort ir s t)
    : TmClosed ir t := by
  cases t with
  | ref _ => exact h.1
  | _ => trivial

theorem IrExtends.node {a b : Ir} (ext : IrExtends a b) {i : Nat} (h : i < a.nodes.size)
    : b.nodes[i]'(Nat.lt_of_lt_of_le h ext.1) = a.nodes[i] := by
  have hb := Nat.lt_of_lt_of_le h ext.1
  simpa only [getElem?_pos, h, hb, Option.some.injEq] using ext.2 i h

theorem TmHasSort.extends {a b : Ir} (ext : IrExtends a b) {s : Srt} {t : Tm}
    (h : TmHasSort a s t)
    : TmHasSort b s t := by
  cases t with
  | ref i =>
      obtain ⟨hi, hs⟩ := h
      exact ⟨Nat.lt_of_lt_of_le hi ext.1, (congrArg Node.srt (ext.node hi)).trans hs⟩
  | _ => exact h

theorem TmBelow.mono {a b : Nat} (h : a ≤ b) {t : Tm} (ht : TmBelow a t)
    : TmBelow b t := by
  cases t with
  | ref _ => exact Nat.lt_of_lt_of_le ht h
  | _ => trivial

theorem tmAge_le_iff (id : Nat) (t : Tm) : tmAge t ≤ id ↔ TmBelow id t := by
  cases t <;> simp [tmAge, TmBelow, Nat.succ_le_iff]

theorem evalTm_ref_node {ir : Ir} (wf : IrWF ir) (assign benv : Nat → IrVal)
    {id : Nat} (h : id < ir.nodes.size)
    : evalTm ir assign benv (.ref id)
      = evalOp assign benv id ir.nodes[id] (evalTm ir assign) := by
  rw [evalTm, getElem?_pos ir.nodes id h]
  have guard : ∀ t ∈ ir.nodes[id].args.toList, tmAge t ≤ id :=
    fun t ht => (tmAge_le_iff id t).2 (wf.1 id h t ht)
  have arg (i : Nat) (d : Tm) (hd : tmAge d ≤ id) :
      tmAge (ir.nodes[id].args[i]?.getD d) ≤ id := by
    rw [Array.getD_getElem?]
    split
    · exact guard _ (Array.getElem_mem_toList _)
    · exact hd
  have argBool (i : Nat) (d : Bool) := arg i (.bool d) (Nat.zero_le id)
  have argInt (i : Nat) (d : Int) := arg i (.int d) (Nat.zero_le id)
  cases hop : ir.nodes[id].op <;> simp [evalOp, hop, argBool, argInt]

theorem evalTm_same_nodes {a b : Ir} (same : a.nodes = b.nodes)
    (assign benv : Nat → IrVal) (t : Tm)
    : evalTm a assign benv t = evalTm b assign benv t := by
  have ext : IrExtends b a := by
    rw [IrExtends, same]
    exact ⟨Nat.le_refl _, fun _ _ => rfl⟩
  cases t with
  | ref i =>
      by_cases h : i < b.nodes.size
      · exact evalTm_extends ext assign benv _ h
      · rw [evalTm, evalTm, same, getElem?_neg b.nodes i h]
  | _ => simp [evalTm]

end Consensus.MidTrace.Proofs.IrSem

namespace Consensus.MidTrace.Proofs.GenLib

open Consensus.MidTrace.Gen
open Consensus.MidTrace.Smt (Tm)
open IrSem

deriving instance ReflBEq, LawfulBEq for SmtAst.Atom, Srt, FoldKind, Op
deriving instance DecidableEq for SmtAst.Atom, Srt, FoldKind

theorem falsify_run (ir : Ir) (desc : String)
    : (falsify desc).run ir
      = (
        (),
        if ir.falsified.isSome then
          ir
        else
          {
            ir with
              falsified := some (ir.instruction, desc),
              cmds := ir.cmds.push (.require (.bool false) desc)
          }
      ) := by
  rfl

theorem require_run (ir : Ir) (t : Tm) (desc : String)
    : (require t desc).run ir
      = (
        (),
        if t = .bool true then
          ir
        else if t = .bool false then
          (falsify desc).run ir |>.2
        else
          { ir with cmds := ir.cmds.push (.require t desc) }
      ) := by
  unfold require
  by_cases ht : t = .bool true
  · subst t
    simp
    rfl
  by_cases hf : t = .bool false
  · subst t
    simp [falsify_run]
  · simp [ht, hf]
    rfl

theorem setInstruction_run (ir : Ir) (index : Nat)
    : (setInstruction index).run ir
      = ((), { ir with instruction := index, cmds := ir.cmds.push (.instr index) }) := by
  rfl

theorem falsify_preserves (ir : Ir) (desc : String) (wf : IrWF ir)
    : IrWF ((falsify desc).run ir).2 ∧ IrExtends ir ((falsify desc).run ir).2 := by
  rw [falsify_run]
  split <;> exact ⟨wf, IrExtends.refl ir⟩

theorem require_preserves (ir : Ir) (t : Tm) (desc : String) (wf : IrWF ir)
    : IrWF ((require t desc).run ir).2 ∧ IrExtends ir ((require t desc).run ir).2 := by
  rw [require_run]
  split
  · exact ⟨wf, IrExtends.refl ir⟩
  split
  · exact falsify_preserves ir desc wf
  · exact ⟨wf, IrExtends.refl ir⟩

theorem setInstruction_preserves (ir : Ir) (index : Nat) (wf : IrWF ir)
    : IrWF ((setInstruction index).run ir).2
      ∧ IrExtends ir ((setInstruction index).run ir).2 :=
  ⟨wf, IrExtends.refl ir⟩

/-- In generated states a recorded falsification has a corresponding false command. -/
def FalsificationRecorded (ir : Ir) : Prop :=
  ir.falsified.isSome → ∃ d, Cmd.require (.bool false) d ∈ ir.cmds.toList

theorem FalsificationRecorded.empty : FalsificationRecorded ({} : Ir) := by
  intro h
  simp at h

theorem FalsificationRecorded.falsify {ir : Ir} (h : FalsificationRecorded ir)
    (desc : String)
    : FalsificationRecorded ((falsify desc).run ir).2 := by
  rw [falsify_run]
  split
  · exact h
  · intro _
    exact ⟨desc, by simp⟩

theorem FalsificationRecorded.require {ir : Ir} (h : FalsificationRecorded ir)
    (t : Tm) (desc : String)
    : FalsificationRecorded ((require t desc).run ir).2 := by
  rw [require_run]
  split
  · exact h
  split
  · exact h.falsify desc
  · intro already
    obtain ⟨d, hd⟩ := h already
    exact ⟨d, by simp [hd]⟩

private theorem not_models_false {ir : Ir} {assign : Nat → IrVal} (d : String)
    (h : Cmd.require (.bool false) d ∈ ir.cmds.toList)
    : ¬IrModels ir assign := by
  intro hm
  have bad := hm.2 _ h
  simp [evalTm] at bad

theorem falsify_models {ir : Ir} (recorded : FalsificationRecorded ir)
    (assign : Nat → IrVal) (desc : String)
    : ¬IrModels ((falsify desc).run ir).2 assign := by
  rw [falsify_run]
  split
  · rename_i h
    obtain ⟨d, hd⟩ := recorded h
    exact not_models_false d hd
  · exact not_models_false desc (by simp)

theorem require_models {ir : Ir} (recorded : FalsificationRecorded ir)
    (assign : Nat → IrVal) (t : Tm) (desc : String)
    : IrModels ((require t desc).run ir).2 assign
      ↔ IrModels ir assign ∧ evalClosed ir assign t = .bool true := by
  rw [require_run]
  split
  · rename_i h
    subst t
    simp [evalTm]
  split
  · rename_i h
    subst t
    simp [falsify_models recorded, evalTm]
  · let ir' := { ir with cmds := ir.cmds.push (.require t desc) }
    have same := evalTm_same_nodes (a := ir') (b := ir) rfl assign (fun _ => .int 0)
    have cmdEval (cmd : Cmd) :
        (match cmd with
        | .instr _ => True
        | .require u _ => evalClosed ir' assign u = .bool true) ↔
        (match cmd with
        | .instr _ => True
        | .require u _ => evalClosed ir assign u = .bool true) := by
      cases cmd <;> simp [same]
    change IrModels ir' assign ↔ _
    simp only [IrModels, ir', Array.toList_push, List.mem_append, List.mem_singleton]
    constructor
    · intro h
      exact ⟨⟨h.1, fun cmd hc => (cmdEval cmd).1 (h.2 cmd (Or.inl hc))⟩,
        (cmdEval (.require t desc)).1 (h.2 _ (Or.inr rfl))⟩
    · rintro ⟨h, ht⟩
      refine ⟨h.1, ?_⟩
      rintro cmd (hc | rfl)
      · exact (cmdEval cmd).2 (h.2 cmd hc)
      · exact (cmdEval (.require t desc)).2 ht

theorem require_spec {ir1 ir2 : Ir} (wf : IrWF ir1) (recorded : FalsificationRecorded ir1)
    (assign : Nat → IrVal) (t : Tm) (desc : String)
    (run : ((), ir2) = (require t desc).run ir1)
    : IrWF ir2
      ∧ IrExtends ir1 ir2
      ∧ (IrModels ir2 assign
          ↔ IrModels ir1 assign ∧ evalClosed ir1 assign t = .bool true) := by
  have state : ir2 = ((require t desc).run ir1).2 := congrArg Prod.snd run
  rw [state]
  exact ⟨(require_preserves ir1 t desc wf).1, (require_preserves ir1 t desc wf).2,
    require_models recorded assign t desc⟩

theorem setInstruction_models (ir : Ir) (assign : Nat → IrVal) (index : Nat)
    : IrModels ((setInstruction index).run ir).2 assign ↔ IrModels ir assign := by
  rw [setInstruction_run]
  let ir' := { ir with instruction := index, cmds := ir.cmds.push (.instr index) }
  have same := evalTm_same_nodes (a := ir') (b := ir) rfl assign (fun _ => .int 0)
  have cmdEval (cmd : Cmd) :
      (match cmd with
      | .instr _ => True
      | .require u _ => evalClosed ir' assign u = .bool true) ↔
      (match cmd with
      | .instr _ => True
      | .require u _ => evalClosed ir assign u = .bool true) := by
    cases cmd <;> simp [same]
  change IrModels ir' assign ↔ _
  simp only [IrModels, ir', Array.toList_push, List.mem_append, List.mem_singleton]
  constructor
  · exact fun h => ⟨h.1, fun cmd hc => (cmdEval cmd).1 (h.2 cmd (Or.inl hc))⟩
  · intro h
    refine ⟨h.1, ?_⟩
    rintro cmd (hc | rfl)
    · exact (cmdEval cmd).2 (h.2 cmd hc)
    · trivial

/-- A builder appends only DAG-ordered nodes and realizes its output postcondition. -/
def Builds {α : Type} (ir : Ir) (m : GM α) (post : Ir → α → Prop) : Prop :=
  let (result, out) := m.run ir
  IrWF out ∧ IrExtends ir out ∧ post out result

private theorem run_bind {α β : Type} (m : GM α) (f : α → GM β) (ir : Ir)
    : (m >>= f).run ir = (f (m.run ir).1).run (m.run ir).2 :=
  rfl

private theorem bind_congr {α β : Type} {m n : GM α} {f g : α → GM β}
    (hm : m = n) (hf : f = g)
    : (m >>= f) = (n >>= g) := by
  cases hm
  cases hf
  rfl

private theorem run_get (ir : Ir) : (get : GM Ir).run ir = (ir, ir) := rfl

theorem Builds.pure {α : Type} {ir : Ir} {a : α} {post : Ir → α → Prop}
    (wf : IrWF ir) (ha : post ir a)
    : Builds ir (pure a) post :=
  ⟨wf, IrExtends.refl ir, ha⟩

theorem Builds.bind {α β : Type} {ir : Ir} {m : GM α} {f : α → GM β}
    {post : Ir → α → Prop} {post' : Ir → β → Prop}
    (hm : Builds ir m post)
    (hf : ∀ out a, IrWF out → IrExtends ir out → post out a → Builds out (f a) post')
    : Builds ir (m >>= f) post' := by
  change IrWF (m.run ir).2 ∧ IrExtends ir (m.run ir).2 ∧ post (m.run ir).2 (m.run ir).1 at hm
  change IrWF ((m >>= f).run ir).2 ∧ IrExtends ir ((m >>= f).run ir).2 ∧
    post' ((m >>= f).run ir).2 ((m >>= f).run ir).1
  rw [run_bind]
  generalize m.run ir = r at hm ⊢
  obtain ⟨a, out⟩ := r
  obtain ⟨hw, he, hp⟩ := hm
  obtain ⟨hw', he', hp'⟩ := hf out a hw he hp
  exact ⟨hw', he.trans he', hp'⟩

theorem Builds.mono {α : Type} {ir : Ir} {m : GM α} {post post' : Ir → α → Prop}
    (h : Builds ir m post)
    (imp : ∀ out a, IrWF out → IrExtends ir out → post out a → post' out a)
    : Builds ir m post' := by
  obtain ⟨hw, he, hp⟩ := h
  exact ⟨hw, he, imp _ _ hw he hp⟩

theorem Builds.congr {α : Type} {ir : Ir} {m m' : GM α} {post : Ir → α → Prop}
    (h : m.run ir = m'.run ir)
    : Builds ir m post ↔ Builds ir m' post := by
  unfold Builds
  rw [h]

private theorem Builds.forList {α β : Type} (xs : List α)
    (step : (a : α) → a ∈ xs → β → GM (ForInStep β))
    (inv : Nat → Ir → β → Prop) (n : Nat) (ir : Ir) (acc : β)
    (wf : IrWF ir) (ha : inv n ir acc)
    (hstep
      : ∀ a h i b m,
          IrWF m
          → inv i m b
          → Builds m (step a h b) fun out r => ∃ c, r = .yield c ∧ inv (i + 1) out c)
    : Builds ir (forIn' xs acc step) (inv (n + xs.length)) := by
  induction xs generalizing ir acc n with
  | nil => exact Builds.pure wf ha
  | cons a xs ih =>
      rw [List.forIn'_cons]
      apply (hstep a List.mem_cons_self n acc ir wf ha).bind
      rintro out r hw _ ⟨b, rfl, hb⟩
      simp only [List.length_cons]
      rw [show n + (xs.length + 1) = n + 1 + xs.length by omega]
      exact ih (fun a h => step a (List.mem_cons_of_mem _ h)) (n + 1) out b hw hb
        (fun a h => hstep a (List.mem_cons_of_mem _ h))

private theorem Builds.forRange {β : Type} (inv : Nat → Ir → β → Prop) (start count : Nat)
    (step : (i : Nat) → i ∈ List.range' start count → β → GM (ForInStep β)) (ir : Ir)
    (acc : β) (wf : IrWF ir) (ha : inv start ir acc)
    (hstep
      : ∀ i h b mid,
          IrWF mid
          → IrExtends ir mid
          → inv i mid b
          → Builds mid (step i h b) fun out r => ∃ c, r = .yield c ∧ inv (i + 1) out c)
    : Builds ir (forIn' (List.range' start count) acc step) (inv (start + count)) := by
  induction count generalizing ir acc start with
  | zero => exact Builds.pure wf ha
  | succ n ih =>
      revert step
      simp only [List.range'_succ]
      intro step hstep
      rw [List.forIn'_cons]
      apply (hstep start List.mem_cons_self acc ir wf (IrExtends.refl ir) ha).bind
      rintro out r wm ext ⟨mid, rfl, hm⟩
      rw [show start + (n + 1) = start + 1 + n by omega]
      exact ih start.succ (fun i hi => step i (List.mem_cons_of_mem _ hi)) out mid wm hm
        (fun i hi b st ws es hv =>
          hstep i (List.mem_cons_of_mem _ hi) b st ws (ext.trans es) hv)

private theorem push_extends (ir out : Ir) (node : Node)
    (hn : out.nodes = ir.nodes.push node)
    : IrExtends ir out := by
  simp only [IrExtends, hn, Array.size_push]
  exact ⟨Nat.le_succ _, fun i hi => by rw [Array.getElem?_push, ite_eq_right (Nat.ne_of_lt hi)]⟩

theorem Builds.mapArray {α β : Type} {ir : Ir} (wf : IrWF ir) (xs : Array α)
    (f : α → GM β) (rel : Ir → α → β → Prop)
    (stable : ∀ a b x y, IrExtends a b → rel a x y → rel b x y)
    (hstep : ∀ mid x, IrWF mid → IrExtends ir mid → x ∈ xs → Builds mid (f x) (rel · x))
    : Builds ir (xs.mapM f)
        fun out ys =>
          ∃ h : ys.size = xs.size,
            ∀ (i : Nat) (hi : i < ys.size), rel out (xs[i]'(h ▸ hi)) ys[i] := by
  have listMap (ls : List α) (start : Ir) (ws : IrWF start)
      (es : IrExtends ir start) (hm : ∀ x ∈ ls, x ∈ xs) :
      Builds start (ls.mapM f) fun out ys =>
        ∃ h : ys.length = ls.length,
          ∀ (i : Nat) (hi : i < ys.length), rel out (ls[i]'(h ▸ hi)) ys[i] := by
    induction ls generalizing start with
    | nil =>
        apply Builds.pure ws
        exact ⟨rfl, fun _ h => False.elim (Nat.not_lt_zero _ h)⟩
    | cons x ls ih =>
        rw [List.mapM_cons]
        apply (hstep start x ws es (hm x List.mem_cons_self)).bind
        intro mid y wm em hy
        apply (ih mid wm (es.trans em) (fun a h => hm a (List.mem_cons_of_mem _ h))).bind
        rintro out ys wo eo ⟨hl, hrs⟩
        apply Builds.pure wo
        refine ⟨by simp [hl], ?_⟩
        intro i hi
        cases i with
        | zero => exact stable mid out x y eo hy
        | succ i => exact hrs i (by simpa using hi)
  have runArray : (xs.mapM f).run ir = ((List.toArray <$> xs.toList.mapM f) : GM _).run ir := by
    rw [← List.mapM_toArray, Array.toArray_toList]
  rw [Builds.congr runArray]
  change Builds ir (xs.toList.mapM f >>= (fun ys => Pure.pure ys.toArray)) _
  apply (listMap xs.toList ir wf (IrExtends.refl ir) (fun x hx => by simpa using hx)).bind
  rintro out ys wo _ ⟨h, hr⟩
  apply Builds.pure wo
  refine ⟨by simpa using h, ?_⟩
  intro i hi
  exact hr i (by simpa using hi)

private theorem push_dag {ir out : Ir} {node : Node} (wf : IrWF ir)
    (hn : out.nodes = ir.nodes.push node)
    (ha : ∀ t ∈ node.args.toList, TmClosed ir t)
    : ∀ (i : Nat) (hi : i < out.nodes.size),
        ∀ t ∈ out.nodes[i].args.toList, TmBelow i t := by
  intro i hi t ht
  by_cases he : i = ir.nodes.size
  · subst i
    have hnode : out.nodes[ir.nodes.size] = node := by
      apply (Array.getElem?_eq_some_iff.mp ?_).2
      rw [hn, Array.getElem?_push]
      simp
    exact ha t (hnode ▸ ht)
  · have hi' : i < ir.nodes.size := by
      rw [hn, Array.size_push] at hi
      omega
    have same := (push_extends ir out node hn).node hi'
    exact wf.1 i hi' t (same ▸ ht)

private theorem forIn_yield_run {α β : Type} (xs : List α) (b : β) (f : β → α → β)
    (ir : Ir) (step : α → β → GM (ForInStep β))
    (hstep : ∀ a acc, (step a acc).run ir = (.yield (f acc a), ir))
    : (forIn xs b step).run ir = (xs.foldl f b, ir) := by
  induction xs generalizing b with
  | nil => rfl
  | cons a xs ih =>
      rw [List.forIn_cons, run_bind, hstep]
      exact ih (f b a)

private theorem bvsOf_run (ir : Ir) (t : Tm)
    : (bvsOf t).run ir
      = (
        (match t with
          | .ref id => ir.nodes[id]!.bvs
          | _ => #[]),
        ir
      ) := by
  cases t <;> rfl

private def mkNode (ir : Ir) (op : Op) (args : Array Tm) (srt : Srt) (bound : Array Nat)
    : Node :=
  ⟨
    op,
    args,
    srt,
    if op == .bvar then
      #[ir.nodes.size]
    else
      (args.toList.foldl (fun bvs arg => unionBvs bvs ((bvsOf arg).run ir).1) #[]).filter
        fun b => !bound.contains b,
    ir.instruction
  ⟩

private theorem mk_run (ir : Ir) (op : Op) (args : Array Tm) (srt : Srt)
    (bound : Array Nat)
    : (mk op args srt bound).run ir
      = match ir.cons[(op, args)]? with
        | some id => (.ref id, ir)
        | none =>
            (
              .ref ir.nodes.size,
              {
                ir with
                  nodes := ir.nodes.push (mkNode ir op args srt bound),
                  cons := ir.cons.insert (op, args) ir.nodes.size
              }
            ) := by
  unfold mk
  rw [run_bind, run_get]
  cases h : ir.cons[(op, args)]?
  · rw [run_bind, ← Array.forIn_toList]
    rw [forIn_yield_run (f := fun acc arg => unionBvs acc ((bvsOf arg).run ir).1)]
    · rfl
    · intro arg acc
      rw [run_bind, bvsOf_run]
      cases arg <;> rfl
  · rfl

/-- A previously memoized node at this key has the requested result sort. -/
def MemoSort (ir : Ir) (op : Op) (args : Array Tm) (srt : Srt) : Prop :=
  ∀ (id : Nat) (h : id < ir.nodes.size),
    ir.cons[(op, args)]? = some id → ir.nodes[id].srt = srt

theorem mk_builds {ir : Ir} (wf : IrWF ir) (op : Op) (args : Array Tm) (srt : Srt)
    (bound : Array Nat) (ha : ∀ t ∈ args.toList, TmClosed ir t)
    : Builds ir (mk op args srt bound)
        fun out t =>
          ∃ (id : Nat) (h : id < out.nodes.size),
            t = .ref id
            ∧ out.nodes[id].op = op
            ∧ out.nodes[id].args = args
            ∧ (MemoSort ir op args srt → out.nodes[id].srt = srt) := by
  unfold Builds
  rw [mk_run]
  cases he : ir.cons[(op, args)]? with
  | some id =>
      obtain ⟨hi, ho, hs⟩ := wf.2 _ _ he
      exact ⟨wf, IrExtends.refl ir, id, hi, rfl, ho, hs, fun h => h id hi he⟩
  | none =>
      let node := mkNode ir op args srt bound
      let out :=
        {
          ir with
            nodes := ir.nodes.push node, cons := ir.cons.insert (op, args) ir.nodes.size
        }
      have hn : out.nodes = ir.nodes.push node := rfl
      have ext := push_extends ir out node hn
      have hi : ir.nodes.size < out.nodes.size := by simp [hn]
      have hnode : out.nodes[ir.nodes.size] = node := by
        apply (Array.getElem?_eq_some_iff.mp ?_).2
        simp [hn]
      have wf' : IrWF out := by
        refine ⟨push_dag wf hn ha, ?_⟩
        intro k j hj
        change (ir.cons.insert (op, args) ir.nodes.size)[k]? = some j at hj
        rw [Std.HashMap.getElem?_insert] at hj
        split at hj
        · rename_i h
          cases hj
          have hk : (op, args) = k := eq_of_beq h
          subst k
          exact ⟨hi, congrArg Node.op hnode, congrArg Node.args hnode⟩
        · obtain ⟨hj, hop, hargs⟩ := wf.2 _ _ hj
          rw [← ext.node hj] at hop hargs
          exact ⟨Nat.lt_of_lt_of_le hj ext.1, hop, hargs⟩
      exact ⟨
        wf',
        ext,
        ir.nodes.size,
        hi,
        rfl,
        congrArg Node.op hnode,
        congrArg Node.args hnode,
        fun _ => congrArg Node.srt hnode
      ⟩

/-- Separates the evaluator's opcode semantics from hash-consing and DAG bookkeeping. -/
theorem mk_spec {ir : Ir} (wf : IrWF ir) (op : Op) (args : Array Tm) (srt : Srt)
    (bound : Array Nat) (ha : ∀ t ∈ args.toList, TmClosed ir t)
    (assign benv : Nat → IrVal)
    : Builds ir (mk op args srt bound)
        fun out t =>
          (MemoSort ir op args srt → TmHasSort out srt t)
          ∧ ∃ id,
              t = .ref id
              ∧ TmClosed out t
              ∧ evalTm out assign benv t
                = evalOp assign benv id ⟨op, args, srt, #[], 0⟩ (evalTm ir assign) := by
  apply (mk_builds wf op args srt bound ha).mono
  rintro out t wf' ext ⟨id, hi, rfl, hop, hargs, hsrt⟩
  refine ⟨fun h => ⟨hi, hsrt h⟩, id, rfl, hi, ?_⟩
  rw [evalTm_ref_node wf' assign benv hi]
  have val (env : Nat → IrVal) (i : Nat) (d : Tm) (hd : TmClosed ir d) :
      evalTm out assign env (args[i]?.getD d) = evalTm ir assign env (args[i]?.getD d) := by
    apply evalTm_extends ext
    rw [Array.getD_getElem?]
    split
    · exact ha _ (Array.getElem_mem_toList _)
    · exact hd
  have vb (env : Nat → IrVal) (i : Nat) (b : Bool) := val env i (.bool b) trivial
  have vi (env : Nat → IrVal) (i : Nat) (v : Int) := val env i (.int v) trivial
  cases op <;> simp [evalOp, hop, hargs, vb, vi]

theorem fresh_spec {ir : Ir} (wf : IrWF ir) (op : Op) (srt : Srt)
    (assign benv : Nat → IrVal)
    : Builds ir (fresh op srt)
        fun out t =>
          t = .ref ir.nodes.size
          ∧ TmHasSort out srt t
          ∧ evalTm out assign benv t
            = evalOp assign benv ir.nodes.size ⟨op, #[], srt, #[], ir.instruction⟩
                (evalTm out assign) := by
  let node : Node := ⟨op, #[], srt, #[], ir.instruction⟩
  let out := { ir with nodes := ir.nodes.push node }
  have hn : out.nodes = ir.nodes.push node := rfl
  have ext := push_extends ir out node hn
  have hi : ir.nodes.size < out.nodes.size := by simp [hn]
  have hnode : out.nodes[ir.nodes.size] = node := by
    apply (Array.getElem?_eq_some_iff.mp ?_).2
    simp [hn]
  have wf' : IrWF out := by
    refine ⟨push_dag wf hn (by simp [node]), ?_⟩
    intro k j hj
    obtain ⟨hj, hop, hargs⟩ := wf.2 _ _ hj
    rw [← ext.node hj] at hop hargs
    exact ⟨Nat.lt_of_lt_of_le hj ext.1, hop, hargs⟩
  exact ⟨
    wf',
    ext,
    rfl,
    ⟨hi, congrArg Node.srt hnode⟩,
    by
      rw [evalTm_ref_node wf' assign benv hi, hnode]
  ⟩

theorem declare_spec {ir : Ir} (wf : IrWF ir) (isBool : Bool) (lo hi : Option Int)
    (assign benv : Nat → IrVal)
    : Builds ir (declare isBool lo hi)
        fun out t =>
          t = .ref ir.nodes.size
          ∧ TmHasSort out (if isBool then .bool else .int) t
          ∧ evalTm out assign benv t = assign ir.nodes.size := by
  cases isBool
  · exact fresh_spec wf (.var lo hi) .int assign benv
  · exact fresh_spec wf (.var (some 0) (some 1)) .bool assign benv

theorem declareBool_spec {ir : Ir} (wf : IrWF ir) (assign benv : Nat → IrVal)
    : Builds ir declareBool
        fun out t =>
          t = .ref ir.nodes.size
          ∧ TmHasSort out .bool t
          ∧ evalTm out assign benv t = assign ir.nodes.size :=
  declare_spec wf true none none assign benv

theorem declareNat_spec {ir : Ir} (wf : IrWF ir) (assign benv : Nat → IrVal)
    : Builds ir declareNat
        fun out t =>
          t = .ref ir.nodes.size
          ∧ TmHasSort out .int t
          ∧ evalTm out assign benv t = assign ir.nodes.size :=
  declare_spec wf false (some 0) none assign benv

theorem declareArr_spec {ir : Ir} (wf : IrWF ir) (srt : Srt) (lo hi : Option Int)
    (assign benv : Nat → IrVal)
    : Builds ir (declareArr srt lo hi)
        fun out t =>
          t = .ref ir.nodes.size
          ∧ TmHasSort out srt t
          ∧ evalTm out assign benv t = assign ir.nodes.size :=
  fresh_spec wf (.arrVar lo hi) srt assign benv

theorem zeroArr_spec {ir : Ir} (wf : IrWF ir) (srt : Srt) (assign benv : Nat → IrVal)
    : Builds ir (zeroArr srt)
        fun out t =>
          (MemoSort ir (.zero srt) #[] srt → TmHasSort out srt t)
          ∧ evalTm out assign benv t = IrVal.default srt := by
  apply (mk_spec wf (.zero srt) #[] srt #[] (by simp) assign benv).mono
  rintro out t _ _ ⟨hs, _, _, _, he⟩
  exact ⟨hs, he⟩

def bindValue (env : Nat → IrVal) (key : Nat) (value : IrVal) : Nat → IrVal :=
  fun id => if id = key then value else env id

theorem binderNode_spec {ir : Ir} (wf : IrWF ir) (level : Nat) (srt : Srt)
    (assign benv : Nat → IrVal)
    : Builds ir (mk .bvar #[.int level, .bool (srt == .bool)] srt)
        fun out t =>
          (MemoSort ir .bvar #[.int level, .bool (srt == .bool)] srt
            → TmHasSort out srt t)
          ∧ ∃ id, t = .ref id ∧ TmClosed out t ∧ evalTm out assign benv t = benv id := by
  have h := mk_spec wf .bvar #[.int level, .bool (srt == .bool)] srt #[] (by simp [TmBelow])
    assign benv
  exact h

/-- The binders passed to a body refer to actual `bvar` nodes. -/
def BinderTerms (ir : Ir) (vs : Array Tm) : Prop :=
  ∀ t ∈ vs, ∃ (id : Nat) (h : id < ir.nodes.size), t = .ref id ∧ ir.nodes[id].op = .bvar

theorem BinderTerms.eval {ir : Ir} {vs : Array Tm} (wf : IrWF ir) (hb : BinderTerms ir vs)
    {t : Tm} (ht : t ∈ vs) (assign benv : Nat → IrVal)
    : ∃ id, t = .ref id ∧ TmClosed ir t ∧ evalTm ir assign benv t = benv id := by
  obtain ⟨id, hi, rfl, hop⟩ := hb t ht
  exact ⟨id, rfl, hi, by rw [evalTm_ref_node wf assign benv hi]; simp [evalOp, hop]⟩

theorem binders_spec {α : Type} {ir : Ir} (wf : IrWF ir) (srts : Array Srt)
    (body : Array Tm → GM α) (post : Ir → α → Prop)
    (hbody
      : ∀ mid vs,
          IrWF mid
          → IrExtends ir mid
          → BinderTerms mid vs
          → vs.size = srts.size
          → mid.depth = ir.depth + srts.size
          → Builds mid (body vs) (fun out a => post { out with depth := ir.depth } a))
    : Builds ir (binders srts body) (fun out a => out.depth = ir.depth ∧ post out a) := by
  have hg : Builds ir (get : GM Ir) (fun out a => out = ir ∧ a = ir) :=
    ⟨wf, IrExtends.refl ir, rfl, rfl⟩
  apply hg.bind
  rintro mid orig _ _ ⟨hm, horig⟩
  subst mid
  subst orig
  let r : Std.Legacy.Range := [:srts.size]
  let step (i : Nat) (hi : i ∈ r) (vs : Array Tm) : GM (ForInStep (Array Tm)) :=
    let s := srts[i]'hi.2.1
    do
      let t ← mk .bvar #[.int ((ir.depth : Int) + (i : Int)), .bool (s == .bool)] s
      pure (.yield (vs.push t))
  let inv (n : Nat) (out : Ir) (vs : Array Tm) := vs.size = n ∧ BinderTerms out vs
  have loop : Builds ir (forIn' r #[] step) (inv srts.size) := by
    rw [Std.Legacy.Range.forIn'_eq_forIn'_range']
    let xs := List.range' r.start r.size r.step
    have hlen : 0 + xs.length = srts.size := by simp [xs, r]
    have hl := Builds.forList xs
      (fun i hi => step i (Std.Legacy.Range.mem_of_mem_range' hi)) inv 0 ir #[] wf
      ⟨rfl, by simp [BinderTerms]⟩
    rw [hlen] at hl
    apply hl
    intro i hi n vs mid wm hm
    let hs : i ∈ r := Std.Legacy.Range.mem_of_mem_range' hi
    let s := srts[i]'hs.2.1
    apply (mk_builds wm .bvar #[.int ((ir.depth : Int) + (i : Int)), .bool (s == .bool)] s
      #[] (by simp [TmBelow])).bind
    rintro out t wo ext ⟨id, hid, rfl, hop, _, _⟩
    apply Builds.pure wo
    refine ⟨vs.push (.ref id), rfl, ?_⟩
    refine ⟨by simp [hm.1], ?_⟩
    intro t ht
    rw [Array.mem_push] at ht
    rcases ht with ht | rfl
    · obtain ⟨j, hj, ht, hvar⟩ := hm.2 t ht
      exact ⟨j, Nat.lt_of_lt_of_le hj ext.1, ht, (congrArg Node.op (ext.node hj)).trans hvar⟩
    · exact ⟨id, hid, rfl, hop⟩
  apply loop.bind
  intro mid vs wm ext hv
  have changeDepth : Builds mid
      (modify fun out => { out with depth := ir.depth + srts.size })
      (fun out _ => out = { mid with depth := ir.depth + srts.size }) :=
    ⟨wm, IrExtends.refl mid, rfl⟩
  apply changeDepth.bind
  rintro bound _ wb eb rfl
  apply (hbody _ vs wb (ext.trans eb) hv.2 hv.1 rfl).bind
  intro out a wo _ ha
  exact ⟨wo, IrExtends.refl out, rfl, ha⟩

abbrev Denotes (assign benv : Nat → IrVal) (v : IrVal) (ir : Ir) (t : Tm) : Prop :=
  TmClosed ir t ∧ evalTm ir assign benv t = v

theorem mk_denotes {ir : Ir} (wf : IrWF ir) (op : Op) (args : Array Tm) (srt : Srt)
    (bound : Array Nat) (ha : ∀ t ∈ args.toList, TmClosed ir t)
    (assign benv : Nat → IrVal) (v : IrVal)
    (hv : ∀ id, evalOp assign benv id ⟨op, args, srt, #[], 0⟩ (evalTm ir assign) = v)
    : Builds ir (mk op args srt bound) (Denotes assign benv v) := by
  apply (mk_spec wf op args srt bound ha assign benv).mono
  rintro out t _ _ ⟨_, id, rfl, ht, he⟩
  exact ⟨ht, he.trans (hv id)⟩

theorem mk_typed_denotes {ir : Ir} (wf : IrWF ir) (op : Op) (args : Array Tm) (srt : Srt)
    (bound : Array Nat) (ha : ∀ t ∈ args.toList, TmClosed ir t)
    (typing : MemoSort ir op args srt) (assign benv : Nat → IrVal) (v : IrVal)
    (hv : ∀ id, evalOp assign benv id ⟨op, args, srt, #[], 0⟩ (evalTm ir assign) = v)
    : Builds ir (mk op args srt bound)
        fun out t =>
          TmHasSort out srt t ∧ Denotes assign benv v out t := by
  apply (mk_spec wf op args srt bound ha assign benv).mono
  rintro out t _ _ ⟨hs, id, rfl, ht, he⟩
  exact ⟨hs typing, ht, he.trans (hv id)⟩

theorem Denotes.extends {a b : Ir} {assign benv : Nat → IrVal} {v : IrVal} {t : Tm}
    (ext : IrExtends a b) (h : Denotes assign benv v a t)
    : Denotes assign benv v b t :=
  ⟨h.1.mono ext.1, (evalTm_extends ext assign benv t h.1).trans h.2⟩

theorem Denotes.bool (ir : Ir) (assign benv : Nat → IrVal) (b : Bool)
    : Denotes assign benv (.bool b) ir (.bool b) :=
  ⟨trivial, by simp [evalTm]⟩

theorem Denotes.int (ir : Ir) (assign benv : Nat → IrVal) (v : Int)
    : Denotes assign benv (.int v) ir (.int v) :=
  ⟨trivial, by simp [evalTm]⟩

private theorem buildFields {ir : Ir} (wf : IrWF ir) (size : Nat)
    (gen : (i : Nat) → i ∈ ([:size] : Std.Legacy.Range) → GM Tm)
    (assign benv : Nat → IrVal) (value : Nat → IrVal)
    (step
      : ∀ i h mid,
          IrWF mid
          → IrExtends ir mid
          → Builds mid (gen i h) (Denotes assign benv (value i)))
    : Builds ir
        (forIn' ([:size] : Std.Legacy.Range) #[]
          fun i hi acc => do
            return .yield (acc.push (← gen i hi)))
        fun out ts =>
          ts.size = size
          ∧ ∀ (i : Nat) (hi : i < ts.size), Denotes assign benv (value i) out ts[i] := by
  let r : Std.Legacy.Range := [:size]
  let inv (n : Nat) (out : Ir) (ts : Array Tm) :=
    ts.size = n ∧ ∀ (i : Nat) (hi : i < ts.size), Denotes assign benv (value i) out ts[i]
  let calcStep (i : Nat) (hi : i ∈ r) (ts : Array Tm) : GM (ForInStep (Array Tm)) := do
    return .yield (ts.push (← gen i hi))
  change Builds ir (forIn' r #[] calcStep) (inv size)
  rw [Std.Legacy.Range.forIn'_eq_forIn'_range']
  have hr : r.size = size := by simp [r]
  let actualSize := r.size
  have h := Builds.forRange inv 0 actualSize
    (fun i hi => calcStep i (Std.Legacy.Range.mem_of_mem_range' (r := r) hi)) ir #[]
    wf ⟨rfl, by simp⟩
  rw [Nat.zero_add] at h
  have ih := h (by
    intro i hi ts mid wm ext hInv
    apply (step i _ mid wm ext).bind
    intro out v wo eo hv
    apply Builds.pure wo
    refine ⟨ts.push v, rfl, by simp [hInv.1], ?_⟩
    intro j hj
    by_cases hlt : j < ts.size
    · rw [Array.getElem_push_lt hlt]
      exact (hInv.2 j hlt).extends eo
    · have hlast : j = ts.size := by simp only [Array.size_push] at hj; omega
      subst j
      rw [Array.getElem_push_eq]
      simpa only [hInv.1] using hv)
  have lenEq : actualSize = size := hr
  exact ih.mono (by intro out ts _ _ h; simpa only [lenEq] using h)

theorem lam_spec {ir : Ir} (elem : Srt) (body : Tm → GM Tm) (assign benv : Nat → IrVal)
    (value : Int → IrVal)
    (hbody
      : Builds ir
          (binders #[.int] fun vs => do return (vs[0]!, ← body vs[0]!))
          (fun out (k, t) =>
            TmClosed out k
            ∧ TmClosed out t
            ∧ ∀ x : Int,
                evalTm out assign (bindValue benv (bvarId k) (.int x)) t = value x))
    : Builds ir (lam elem body) (Denotes assign benv (.arr value)) := by
  apply hbody.bind
  rintro out ⟨k, body⟩ wf _ ⟨hk, hb, hv⟩
  apply mk_denotes wf .lam #[k, body] (.arr elem) #[bvarId k] (by simp [hk, hb])
  intro id
  have hfn : (fun x => evalTm out assign
      (fun i => if i = bvarId k then .int x else benv i) body) = value := funext hv
  simpa [evalOp] using congrArg IrVal.arr hfn

theorem scan_spec {ir : Ir} (elem : Srt) (init : Tm) (step : Tm → Tm → GM Tm)
    (assign benv : Nat → IrVal) (value : Int → IrVal → IrVal) (hi : TmClosed ir init)
    (hbody
      : Builds ir
          (binders #[.int, elem]
            fun vs => do return (vs[0]!, vs[1]!, ← step vs[0]! vs[1]!))
          (fun out (k, acc, t) =>
            TmClosed out k
            ∧ TmClosed out acc
            ∧ TmClosed out t
            ∧ ∀ (x : Int) (v : IrVal),
                evalTm out assign
                  (bindValue (bindValue benv (bvarId k) (.int x)) (bvarId acc) v) t
                = value x v))
    : Builds ir (scan elem init step)
        (Denotes assign benv (.arr (evalScan (evalTm ir assign benv init) value))) := by
  apply hbody.bind
  rintro out ⟨k, acc, body⟩ wf ext ⟨hk, ha, hb, hv⟩
  apply mk_denotes wf .scan #[k, acc, init, body] (.arr elem) #[bvarId k, bvarId acc]
    (by simp [hk, ha, hb, hi.mono ext.1])
  intro id
  have hfn : (fun x prev => evalTm out assign
      (fun i => if i = bvarId acc then prev else if i = bvarId k then .int x else benv i)
      body) = value := funext fun x => funext (hv x)
  simp [evalOp, evalTm_extends ext assign benv init hi, hfn]

private theorem run_srtOf (ir : Ir) (t : Tm)
    : (srtOf t).run ir
      = (
        (match t with
          | .int _ => .int
          | .bool _ => .bool
          | .ref id => ir.nodes[id]!.srt),
        ir
      ) := by
  cases t <;> rfl

private theorem srtOf_eq {ir : Ir} {t : Tm} {s : Srt} (h : TmHasSort ir s t)
    : (srtOf t).run ir = (s, ir) := by
  cases t with
  | ref id =>
      obtain ⟨hi, hs⟩ := h
      rw [run_srtOf]
      simp [getElem!_pos, hi, hs]
  | int _ => cases h; rfl
  | bool _ => cases h; rfl

private theorem Builds.readSort {ir : Ir} {a : Tm} {s : Srt} {f : Srt → GM Tm}
    {post : Ir → Tm → Prop} (h : TmHasSort ir s a) (hf : Builds ir (f s) post)
    : Builds ir (srtOf a >>= f) post := by
  have hr : (srtOf a >>= f).run ir = (f s).run ir := by rw [run_bind, srtOf_eq h]
  exact (Builds.congr hr).2 hf

theorem foldWith_spec (kind : FoldKind) {ir : Ir} (lo hi : Tm) (cond value : Tm → GM Tm)
    (dflt : Tm) (s : Srt) (assign benv : Nat → IrVal) (p : Int → Bool) (v : Int → IrVal)
    (hl : TmClosed ir lo) (hh : TmClosed ir hi) (hd : TmHasSort ir s dflt)
    (hbody
      : Builds ir
          (binders #[.int] fun vs => do return (vs[0]!, ← cond vs[0]!, ← value vs[0]!))
          (fun out (k, c, t) =>
            TmClosed out k
            ∧ TmClosed out c
            ∧ TmClosed out t
            ∧ (∀ x : Int,
                (evalTm out assign (bindValue benv (bvarId k) (.int x)) c).asBool = p x)
            ∧ ∀ x : Int, evalTm out assign (bindValue benv (bvarId k) (.int x)) t = v x))
    : Builds ir (foldWith kind lo hi cond value dflt)
        (Denotes assign benv
          (evalFold kind (evalTm ir assign benv lo).asInt
            (evalTm ir assign benv hi).asInt p v (evalTm ir assign benv dflt))) := by
  apply hbody.bind
  rintro out ⟨k, c, body⟩ wf ext ⟨hk, hc, hb, hp, hv⟩
  let result := if kind == .any || kind == .all then Srt.bool else s
  let node (srt : Srt) := mk (.fold kind) #[k, lo, hi, c, body, dflt] srt #[bvarId k]
  have runNode :
      (if kind == .any || kind == .all then (pure Srt.bool >>= node)
        else (srtOf dflt >>= node)).run out = (node result).run out := by
    by_cases h : (kind == .any || kind == .all) = true
    · simp only [h, ite_true, result]
      rfl
    · simp only [h, Bool.false_eq_true, ite_false, result]
      rw [run_bind, srtOf_eq (hd.extends ext)]
  rw [Builds.congr runNode]
  apply mk_denotes wf (.fold kind) #[k, lo, hi, c, body, dflt] result #[bvarId k]
    (by simp [hk, hc, hb, hl.mono ext.1, hh.mono ext.1, hd.closed.mono ext.1])
  intro id
  have hpf : (fun x => (evalTm out assign
      (fun i => if i = bvarId k then .int x else benv i) c).asBool) = p := funext hp
  have hvf : (fun x => evalTm out assign
      (fun i => if i = bvarId k then .int x else benv i) body) = v := funext hv
  simp [evalOp, evalTm_extends ext assign benv lo hl, evalTm_extends ext assign benv hi hh,
    evalTm_extends ext assign benv dflt hd.closed, hpf, hvf]

abbrev foldLast_spec := @foldWith_spec .last
abbrev foldFirst_spec := @foldWith_spec .first
abbrev foldSum_spec := @foldWith_spec .sum
abbrev foldMax_spec := @foldWith_spec .max

def foldIndices (lo hi : Int) : List Int :=
  (List.range (hi - lo + 1).toNat).map fun i => lo + Int.ofNat i

theorem evalFold_any (lo hi : Int) (p : Int → Bool) (v : Int → IrVal) (d : IrVal)
    : evalFold .any lo hi p v d = .bool ((foldIndices lo hi).any p) := by
  by_cases h : hi < lo
  · have hn : (hi - lo + 1).toNat = 0 := by omega
    simp [evalFold, h, foldIndices, hn]
  · simp [evalFold, h, foldIndices]

theorem evalFold_all (lo hi : Int) (p : Int → Bool) (v : Int → IrVal) (d : IrVal)
    : evalFold .all lo hi p v d = .bool ((foldIndices lo hi).all p) := by
  by_cases h : hi < lo
  · have hn : (hi - lo + 1).toNat = 0 := by omega
    simp [evalFold, h, foldIndices, hn]
  · simp [evalFold, h, foldIndices]

theorem evalFold_first (lo hi : Int) (p : Int → Bool) (v : Int → IrVal) (d : IrVal)
    : evalFold .first lo hi p v d = (((foldIndices lo hi).find? p).map v).getD d := by
  by_cases h : hi < lo
  · have hn : (hi - lo + 1).toNat = 0 := by omega
    simp [evalFold, h, foldIndices, hn]
  · simp only [evalFold, h, ite_false, foldIndices]
    split <;> rename_i he <;> simp only [he, Option.map_some, Option.map_none,
      Option.getD_some, Option.getD_none]

private theorem findIdx_range (n : Nat) (p : Nat → Bool)
    : (List.range n).findIdx? p = (List.range n).find? p := by
  induction n with
  | zero => rfl
  | succ n ih =>
      rw [List.range_succ, List.findIdx?_append, List.find?_append, ih]
      cases h : p n <;> simp [h]

theorem evalFold_last (lo hi : Int) (p : Int → Bool) (v : Int → IrVal) (d : IrVal)
    : evalFold .last lo hi p v d
      = ((((foldIndices lo hi).filter p).getLast?).map v).getD d := by
  have hLast (indices : List Int) : (indices.filter p).getLast? = indices.reverse.find? p := by
    rw [← List.head?_reverse, ← List.filter_reverse, List.head?_filter]
  rw [hLast]
  by_cases h : hi < lo
  · have hn : (hi - lo + 1).toNat = 0 := by omega
    simp [evalFold, h, foldIndices, hn]
  · simp only [evalFold, h, ite_false, foldIndices]
    split <;> rename_i he <;> simp only [he, Option.map_some, Option.map_none,
      Option.getD_some, Option.getD_none]

theorem evalFold_max (lo hi : Int) (p : Int → Bool) (v : Int → IrVal) (d : Int)
    : evalFold .max lo hi p v (.int d)
      = .int (((foldIndices lo hi).filter p).foldl (fun m i => max m (v i).asInt) d) := by
  have hf (indices : List Int) (acc : Int) :
      (indices.filter p).foldl (fun m i => max m (v i).asInt) acc =
        indices.foldl (fun m i => if p i then max m (v i).asInt else m) acc := by
    induction indices generalizing acc with
    | nil => rfl
    | cons x xs ih => cases h : p x <;> simp [h, ih]
  rw [hf]
  by_cases h : hi < lo
  · have hn : (hi - lo + 1).toNat = 0 := by omega
    simp [evalFold, h, foldIndices, hn]
  · simp [evalFold, h, foldIndices, IrVal.asInt]

theorem foldAny_spec {ir : Ir} (lo hi : Tm) (cond : Tm → GM Tm)
    (assign benv : Nat → IrVal) (p : Int → Bool)
    (hl : TmClosed ir lo) (hh : TmClosed ir hi)
    (hbody
      : Builds ir
          (binders #[.int]
            fun vs => do return (vs[0]!, ← cond vs[0]!, SmtAst.Atom.bool false))
          (fun out (k, c, t) =>
            TmClosed out k
            ∧ TmClosed out c
            ∧ t = .bool false
            ∧ ∀ x : Int,
                (evalTm out assign (bindValue benv (bvarId k) (.int x)) c).asBool = p x))
    : Builds ir (foldAny lo hi cond)
        (Denotes assign benv
          (.bool
            ((foldIndices (evalTm ir assign benv lo).asInt
                (evalTm ir assign benv hi).asInt).any
              p))) := by
  have h := foldWith_spec .any lo hi cond (fun _ => pure (.bool false)) (.bool false)
    .bool assign benv p (fun _ => .bool false) hl hh rfl
  rw [← evalFold_any _ _ _ (fun _ => .bool false) (evalTm ir assign benv (.bool false))]
  apply h
  exact hbody.mono
    (by
      rintro out ⟨k, c, t⟩ _ _ ⟨hk, hc, rfl, hp⟩
      exact ⟨hk, hc, trivial, hp, fun _ => by simp [evalTm]⟩)

theorem foldAll_spec {ir : Ir} (lo hi : Tm) (cond : Tm → GM Tm)
    (assign benv : Nat → IrVal) (p : Int → Bool)
    (hl : TmClosed ir lo) (hh : TmClosed ir hi)
    (hbody
      : Builds ir
          (binders #[.int]
            fun vs => do return (vs[0]!, ← cond vs[0]!, SmtAst.Atom.bool true))
          (fun out (k, c, t) =>
            TmClosed out k
            ∧ TmClosed out c
            ∧ t = .bool true
            ∧ ∀ x : Int,
                (evalTm out assign (bindValue benv (bvarId k) (.int x)) c).asBool = p x))
    : Builds ir (foldAll lo hi cond)
        (Denotes assign benv
          (.bool
            ((foldIndices (evalTm ir assign benv lo).asInt
                (evalTm ir assign benv hi).asInt).all
              p))) := by
  have h := foldWith_spec .all lo hi cond (fun _ => pure (.bool true)) (.bool true)
    .bool assign benv p (fun _ => .bool true) hl hh rfl
  rw [← evalFold_all _ _ _ (fun _ => .bool true) (evalTm ir assign benv (.bool true))]
  apply h
  exact hbody.mono
    (by
      rintro out ⟨k, c, t⟩ _ _ ⟨hk, hc, rfl, hp⟩
      exact ⟨hk, hc, trivial, hp, fun _ => by simp [evalTm]⟩)

theorem select_spec {ir : Ir} (wf : IrWF ir) {a i : Tm} {s : Srt}
    (ha : TmHasSort ir (.arr s) a) (hi : TmClosed ir i) (assign benv : Nat → IrVal)
    : Builds ir (select a i)
        fun out t =>
          (MemoSort ir .select #[a, i] s → TmHasSort out s t)
          ∧ Denotes assign benv
              ((evalTm ir assign benv a).apply (evalTm ir assign benv i).asInt) out
              t := by
  have hr : (select a i).run ir = (mk .select #[a, i] s).run ir := by
    simp only [select, run_bind, srtOf_eq ha, Srt.elem]
  rw [Builds.congr hr]
  apply (mk_spec wf .select #[a, i] s #[] (by simp [ha.closed, hi]) assign benv).mono
  rintro out t _ _ ⟨hs, _, _, hc, he⟩
  exact ⟨hs, hc, by simpa [evalOp] using he⟩

theorem select_denotes {ir : Ir} (wf : IrWF ir) {a i : Tm} (ha : TmClosed ir a)
    (hi : TmClosed ir i) (assign benv : Nat → IrVal)
    : Builds ir (select a i)
        (Denotes assign benv
          ((evalTm ir assign benv a).apply (evalTm ir assign benv i).asInt)) := by
  let s := ((srtOf a).run ir).1.elem
  have hr : (select a i).run ir = (mk .select #[a, i] s).run ir := by
    change (srtOf a >>= fun sort => mk .select #[a, i] sort.elem).run ir = _
    rw [run_bind]
    have same : ((srtOf a).run ir).2 = ir := by rw [run_srtOf]
    rw [same]
  rw [Builds.congr hr]
  exact mk_denotes wf .select _ s #[] (by simp [ha, hi]) assign benv _
    (fun _ => by simp [evalOp])

theorem store_spec {ir : Ir} (wf : IrWF ir) {a i v : Tm} {s : Srt}
    (ha : TmHasSort ir (.arr s) a) (hi : TmClosed ir i) (hv : TmClosed ir v)
    (assign benv : Nat → IrVal)
    : Builds ir (store a i v)
        fun out t =>
          (MemoSort ir .store #[a, i, v] (.arr s) → TmHasSort out (.arr s) t)
          ∧ Denotes assign benv
              (.arr
                fun k =>
                  if k = (evalTm ir assign benv i).asInt then
                    evalTm ir assign benv v
                  else
                    (evalTm ir assign benv a).apply k) out t := by
  have hr : (store a i v).run ir = (mk .store #[a, i, v] (.arr s)).run ir := by
    simp only [store, run_bind, srtOf_eq ha]
  rw [Builds.congr hr]
  apply (mk_spec wf .store #[a, i, v] (.arr s) #[] (by simp [ha.closed, hi, hv]) assign
          benv).mono
  rintro out t _ _ ⟨hs, _, _, hc, he⟩
  exact ⟨hs, hc, by simpa [evalOp] using he⟩

theorem store_denotes {ir : Ir} (wf : IrWF ir) {a i v : Tm} (ha : TmClosed ir a)
    (hi : TmClosed ir i) (hv : TmClosed ir v) (assign benv : Nat → IrVal)
    : Builds ir (store a i v)
        (Denotes assign benv
          (.arr
            fun k =>
              if k = (evalTm ir assign benv i).asInt then
                evalTm ir assign benv v
              else
                (evalTm ir assign benv a).apply k)) := by
  let s := ((srtOf a).run ir).1
  have hr : (store a i v).run ir = (mk .store #[a, i, v] s).run ir := by
    change (srtOf a >>= fun sort => mk .store #[a, i, v] sort).run ir = _
    rw [run_bind]
    have same : ((srtOf a).run ir).2 = ir := by rw [run_srtOf]
    rw [same]
  rw [Builds.congr hr]
  exact mk_denotes wf .store _ s #[] (by simp [ha, hi, hv]) assign benv _
    (fun _ => by simp [evalOp])

theorem doubleT_spec {ir : Ir} (wf : IrWF ir) {a : Tm} (ha : TmClosed ir a)
    (assign benv : Nat → IrVal)
    : Builds ir (doubleT a)
        (Denotes assign benv (.int (2 * (evalTm ir assign benv a).asInt))) := by
  cases a with
  | int v =>
      apply Builds.pure wf
      change Denotes assign benv (.int (2 * (evalTm ir assign benv (.int v)).asInt)) ir _
      simpa only [evalTm, IrVal.asInt] using Denotes.int ir assign benv (2 * v)
  | bool b =>
      exact mk_denotes wf .mul2 #[.bool b] .int #[] (by simp [TmBelow]) assign benv _
        (fun _ => by simp [evalOp])
  | ref id =>
      exact mk_denotes wf .mul2 #[.ref id] .int #[] (by simp [ha]) assign benv _
        (fun _ => by simp [evalOp])

/-! ## Scalar simplification -/

theorem le_spec {ir : Ir} (wf : IrWF ir) {a b : Tm} (ha : TmClosed ir a)
    (hb : TmClosed ir b) (assign benv : Nat → IrVal)
    : Builds ir (le a b)
        (Denotes assign benv
          (.bool
            (decide
              ((evalTm ir assign benv a).asInt ≤ (evalTm ir assign benv b).asInt)))) := by
  by_cases hab : a = b
  · subst b
    simpa [le] using Builds.pure wf (Denotes.bool ir assign benv true)
  · have go : Builds ir (mk .le #[a, b] .bool)
        (Denotes assign benv (.bool (decide
          ((evalTm ir assign benv a).asInt ≤ (evalTm ir assign benv b).asInt)))) :=
      mk_denotes wf .le #[a, b] .bool #[] (by simp [ha, hb]) assign benv _
        (fun _ => by simp [evalOp])
    unfold le
    simp only [beq_iff_eq, hab, ite_false]
    cases a <;> cases b <;> first | exact go | skip
    rename_i i j
    apply Builds.pure wf
    simpa only [evalTm, IrVal.asInt] using Denotes.bool ir assign benv (decide (i ≤ j))

/-- The double-negation shortcut requires a Boolean child, not just DAG order. -/
def NotInput (ir : Ir) (assign benv : Nat → IrVal) : Tm → Prop
  | .ref i =>
      ∀ (hi : i < ir.nodes.size),
        ir.nodes[i].op = .not
        → ∃ (hj : 0 < ir.nodes[i].args.size) (b : Bool),
            evalTm ir assign benv ir.nodes[i].args[0] = .bool b
  | _ => True

theorem notT_spec {ir : Ir} (wf : IrWF ir) {a : Tm} {x : Bool} (assign benv : Nat → IrVal)
    (ha : Denotes assign benv (.bool x) ir a) (good : NotInput ir assign benv a)
    : Builds ir (notT a) (Denotes assign benv (.bool !x)) := by
  have mkNot : Builds ir (mk .not #[a] .bool) (Denotes assign benv (.bool !x)) :=
    mk_denotes wf .not #[a] .bool #[] (by simp [ha.1]) assign benv _
      (fun _ => by simp [evalOp, ha.2, IrVal.asBool])
  cases a with
  | int n =>
      have bad := ha.2
      simp [evalTm] at bad
  | bool b =>
      have h : b = x := by simpa [evalTm] using ha.2
      subst b
      exact Builds.pure wf (Denotes.bool ir assign benv !x)
  | ref i =>
      have hi : i < ir.nodes.size := ha.1
      have hr : (notT (.ref i)).run ir =
          (if ir.nodes[i].op == .not then pure ir.nodes[i].args[0]! else mk .not #[.ref i] .bool).run ir := by
        simp only [notT, run_bind, run_get, getElem!_pos ir.nodes i hi]
      rw [Builds.congr hr]
      by_cases hop : ir.nodes[i].op = .not
      · obtain ⟨hj, b, hb⟩ := good hi hop
        have hchild : TmClosed ir ir.nodes[i].args[0] :=
          (wf.1 i hi _ (Array.getElem_mem_toList hj)).mono (Nat.le_of_lt hi)
        have ev := evalTm_ref_node wf assign benv hi
        have get : ir.nodes[i].args[0]?.getD (.bool false) = ir.nodes[i].args[0] := by
          simp [hj]
        have hx := ha.2
        rw [ev] at hx
        simp only [evalOp, hop, Array.getD_eq_getD_getElem?, get, hb, IrVal.asBool,
          IrVal.bool.injEq] at hx
        subst x
        simpa [hop, getElem!_pos, hj]
          using Builds.pure wf
            (show Denotes assign benv (.bool b) ir ir.nodes[i].args[0] from ⟨hchild, hb⟩)
      · simpa [hop] using mkNot

theorem notT_preserves {ir : Ir} (wf : IrWF ir) {a : Tm} (ha : TmClosed ir a)
    : Builds ir (notT a) TmClosed := by
  cases a with
  | bool _ | int _ => exact Builds.pure wf trivial
  | ref i =>
      have hi : i < ir.nodes.size := ha
      have hr : (notT (.ref i)).run ir =
          (if ir.nodes[i].op == .not then pure ir.nodes[i].args[0]! else mk .not #[.ref i] .bool).run ir := by
        simp only [notT, run_bind, run_get, getElem!_pos ir.nodes i hi]
      rw [Builds.congr hr]
      split
      · apply Builds.pure wf
        by_cases hj : 0 < ir.nodes[i].args.size
        · rw [getElem!_pos ir.nodes[i].args 0 hj]
          exact (wf.1 i hi _ (Array.getElem_mem_toList hj)).mono (Nat.le_of_lt hi)
        · rw [getElem!_neg ir.nodes[i].args 0 hj]
          trivial
      · apply (mk_builds wf .not #[.ref i] .bool #[] (by simp [ha])).mono
        rintro _ _ _ _ ⟨id, h, rfl, _, _, _⟩
        exact h

abbrev BoolTerms (ir : Ir) (assign benv : Nat → IrVal) (xs : List Tm) : Prop :=
  ∀ t ∈ xs, TmClosed ir t ∧ ∃ b, evalTm ir assign benv t = .bool b

private def logic (unit : Bool) (p : Tm → Bool) (xs : List Tm) : Bool :=
  if unit then xs.all p else xs.any p

private def collectLogic (unit : Bool) (xs : List Tm) (ps : Array Tm)
    : Option Tm × Array Tm :=
  match xs with
  | [] => (none, ps)
  | t :: ts =>
      match t with
      | .bool b => if b = unit then collectLogic unit ts ps else (some (.bool b), ps)
      | t => collectLogic unit ts (if ps.contains t then ps else ps.push t)

private def logicStep (unit : Bool) (t : Tm) (prev : Option Tm × Array Tm)
    : GM (ForInStep (Option Tm × Array Tm)) :=
  match t with
  | .bool b =>
      if b = unit then
        pure (.yield (none, prev.2))
      else
        pure (.done (some (.bool b), prev.2))
  | t => pure (.yield (none, if prev.2.contains t then prev.2 else prev.2.push t))

private def andStep (item : Tm) (acc : Option Tm × Array Tm)
    : GM (ForInStep (Option Tm × Array Tm)) :=
  let parts := acc.2
  match item with
  | .bool true => pure (.yield (none, parts))
  | .bool false => pure (.done (some (.bool false), parts))
  | t =>
      if parts.contains t then
        pure (.yield (none, parts))
      else
        pure (.yield (none, parts.push t))

private def orStep (item : Tm) (acc : Option Tm × Array Tm)
    : GM (ForInStep (Option Tm × Array Tm)) :=
  let parts := acc.2
  match item with
  | .bool false => pure (.yield (none, parts))
  | .bool true => pure (.done (some (.bool true), parts))
  | t =>
      if parts.contains t then
        pure (.yield (none, parts))
      else
        pure (.yield (none, parts.push t))

private theorem collectLogic_run (unit : Bool) (xs : List Tm) (ps : Array Tm) (ir : Ir)
    : (forIn xs (none, ps) (logicStep unit)).run ir = (collectLogic unit xs ps, ir) := by
  induction xs generalizing ps with
  | nil => rfl
  | cons t ts ih =>
      rw [List.forIn_cons, run_bind]
      cases t with
      | bool b =>
          by_cases h : b = unit
          · simp only [logicStep, collectLogic, h, ite_true]
            exact ih ps
          · simp only [logicStep, collectLogic, h, ite_false]
            rfl
      | int _ | ref _ => exact ih _

private def LogicCollectOK (unit : Bool) (ir : Ir) (assign benv : Nat → IrVal)
    (xs : List Tm) (res : Option Tm × Array Tm)
    : Prop :=
  let ev := fun t => (evalTm ir assign benv t).asBool
  match res.1 with
  | some t => Denotes assign benv (.bool (logic unit ev xs)) ir t
  | none =>
      BoolTerms ir assign benv res.2.toList
      ∧ logic unit ev res.2.toList = logic unit ev xs

private theorem logic_congr {unit : Bool} {p : Tm → Bool} {xs ys : List Tm}
    (h : ∀ t, t ∈ xs ↔ t ∈ ys)
    : logic unit p xs = logic unit p ys := by
  apply Bool.eq_iff_iff.mpr
  cases unit <;> simp only [logic, Bool.false_eq_true, ite_false, ite_true,
    List.any_eq_true, List.all_eq_true] <;> grind

private theorem collectLogic_spec (unit : Bool) (ir : Ir) (assign benv : Nat → IrVal)
    (xs : List Tm) (ps : Array Tm) (ha : BoolTerms ir assign benv (ps.toList ++ xs))
    : LogicCollectOK unit ir assign benv (ps.toList ++ xs) (collectLogic unit xs ps) := by
  induction xs generalizing ps with
  | nil => exact ⟨by simpa [collectLogic] using ha, by simp [collectLogic]⟩
  | cons t ts ih =>
      let ev := fun t => (evalTm ir assign benv t).asBool
      have move {us : List Tm} {r : Option Tm × Array Tm}
          (h : logic unit ev us = logic unit ev (ps.toList ++ t :: ts))
          (hr : LogicCollectOK unit ir assign benv us r) :
          LogicCollectOK unit ir assign benv (ps.toList ++ t :: ts) r := by
        unfold LogicCollectOK at *
        dsimp only at hr ⊢
        exact h ▸ hr
      have keep :
          LogicCollectOK unit ir assign benv (ps.toList ++ t :: ts)
            (collectLogic unit ts (if ps.contains t then ps else ps.push t)) := by
        let out := if ps.contains t then ps else ps.push t
        have hmem (u : Tm) : u ∈ out.toList ++ ts ↔ u ∈ ps.toList ++ t :: ts := by
          by_cases hit : ps.contains t = true
          · have hm : t ∈ ps.toList := by simpa using Array.contains_iff_mem.mp hit
            simp only [out, hit, ite_true, List.mem_append, List.mem_cons]
            grind
          · simp only [out, ite_eq_right hit, Array.toList_push, List.mem_append,
              List.mem_cons]
            grind
        exact move (logic_congr hmem) (ih out (fun u hu => ha u ((hmem u).mp hu)))
      cases t with
      | int _ | ref _ => exact keep
      | bool b =>
          by_cases h : b = unit
          · subst b
            simp only [collectLogic, ite_true]
            apply move (us := ps.toList ++ ts)
            · cases unit <;> simp [logic, ev, List.all_append, List.any_append, evalTm, IrVal.asBool]
            · exact ih ps
                (fun u hu =>
                  ha u (by simp only [List.mem_append, List.mem_cons] at *; grind))
          · simp only [collectLogic, h, ite_false]
            have he : logic unit ev (ps.toList ++ .bool b :: ts) = b := by
              cases unit
              <;> cases b
              <;> simp_all [logic, ev, List.all_append, List.any_append, evalTm,
                    IrVal.asBool]
            change Denotes assign benv (.bool (logic unit ev (ps.toList ++ .bool b :: ts))) ir (.bool b)
            rw [he]
            exact Denotes.bool ir assign benv b

private def logicTail (unit : Bool) (ps : Array Tm) : GM Tm :=
  match ps.size with
  | 0 => pure (.bool unit)
  | 1 => pure ps[0]!
  | _ => mk (if unit then .and else .or) ps .bool

private theorem evalLogicNode (unit : Bool) (ps : Array Tm) (ir : Ir)
    (assign benv : Nat → IrVal) (id : Nat)
    : evalOp assign benv id ⟨if unit then .and else .or, ps, .bool, #[], 0⟩
        (evalTm ir assign)
      = .bool (logic unit (fun t => (evalTm ir assign benv t).asBool) ps.toList) := by
  have mapRange (d : Tm) : (List.range ps.size).map (fun i => ps[i]?.getD d) = ps.toList := by
    apply List.ext_getElem
    · simp
    · intro i hi hj
      have h : i < ps.size := by simpa using hj
      simp [h]
  cases unit
  · simp only [evalOp, logic, Bool.false_eq_true, ite_false, Array.getD_eq_getD_getElem?]
    rw [← mapRange (.bool false), List.any_map]
    rfl
  · simp only [evalOp, logic, ite_true, Array.getD_eq_getD_getElem?]
    rw [← mapRange (.bool true), List.all_map]
    rfl

private theorem logicTail_spec {ir : Ir} (wf : IrWF ir) (unit : Bool) (ps : Array Tm)
    (assign benv : Nat → IrVal) (hp : BoolTerms ir assign benv ps.toList)
    : Builds ir (logicTail unit ps)
        (Denotes assign benv
          (.bool
            (logic unit (fun t => (evalTm ir assign benv t).asBool) ps.toList))) := by
  unfold logicTail
  split
  · rename_i h
    have hnil : ps.toList = [] := List.eq_nil_of_length_eq_zero (by simpa using h)
    simpa [hnil, logic] using Builds.pure wf (Denotes.bool ir assign benv unit)
  · rename_i h
    have h0 : 0 < ps.size := by omega
    have hone : ps.toList = [ps[0]] := by
      apply List.ext_getElem
      · simpa using h
      · intro i hi hj
        have hi0 : i = 0 := by simp at hj; omega
        subst i
        simp
    obtain ⟨ht, b, hb⟩ := hp ps[0] (by simp [hone])
    apply Builds.pure wf
    simpa [getElem!_pos ps 0 h0, hone, logic, hb, IrVal.asBool]
      using (show Denotes assign benv (.bool b) ir ps[0] from ⟨ht, hb⟩)
  · exact mk_denotes wf _ ps .bool #[] (fun t ht => (hp t ht).1) assign benv _
      (evalLogicNode unit ps ir assign benv)

private def buildLogic (unit : Bool) (xs : List Tm) : GM Tm := do
  let (stop, ps) ← forIn xs (none, #[]) (logicStep unit)
  match stop with
  | some t => pure t
  | none => logicTail unit ps

private theorem buildLogic_spec {ir : Ir} (wf : IrWF ir) (unit : Bool) (xs : List Tm)
    (assign benv : Nat → IrVal) (hp : BoolTerms ir assign benv xs)
    : Builds ir (buildLogic unit xs)
        (Denotes assign benv
          (.bool (logic unit (fun t => (evalTm ir assign benv t).asBool) xs))) := by
  have h : LogicCollectOK unit ir assign benv xs (collectLogic unit xs #[]) := by
    simpa using collectLogic_spec unit ir assign benv xs #[] (by simpa using hp)
  have hrun : (buildLogic unit xs).run ir =
      (match (collectLogic unit xs #[]).1 with
      | some t => pure t
      | none => logicTail unit (collectLogic unit xs #[]).2 : GM Tm).run ir := by
    rw [buildLogic, run_bind, collectLogic_run]
  rw [Builds.congr hrun]
  generalize collectLogic unit xs #[] = r at h ⊢
  obtain ⟨opt, ps⟩ := r
  cases opt with
  | some t => exact Builds.pure wf h
  | none =>
      obtain ⟨hs, he⟩ := h
      rw [← he]
      exact logicTail_spec wf unit ps assign benv hs

theorem andL_spec {ir : Ir} (wf : IrWF ir) (xs : List Tm) (assign benv : Nat → IrVal)
    (hp : BoolTerms ir assign benv xs)
    : Builds ir (andL xs)
        (Denotes assign benv
          (.bool (xs.all fun t => (evalTm ir assign benv t).asBool))) := by
  have hr : (andL xs).run ir = (buildLogic true xs).run ir := by
    have hs : andStep = logicStep true := by
      funext t ps
      cases t with
      | bool b => cases b <;> rfl
      | _ => simp only [andStep, logicStep]; congr 1 <;> split <;> rfl
    unfold andL buildLogic logicTail
    apply congrArg (fun m : GM Tm => m.run ir)
    apply bind_congr
    · apply congrArg (fun f => forIn xs (none, #[]) f)
      rw [← hs]
      funext t ps
      cases t with
      | bool b => cases b <;> rfl
      | _ => rfl
    · funext r
      obtain ⟨o, ps⟩ := r
      cases o <;> rfl
  rw [Builds.congr hr]
  exact buildLogic_spec wf true xs assign benv hp

theorem orL_spec {ir : Ir} (wf : IrWF ir) (xs : List Tm) (assign benv : Nat → IrVal)
    (hp : BoolTerms ir assign benv xs)
    : Builds ir (orL xs)
        (Denotes assign benv
          (.bool (xs.any fun t => (evalTm ir assign benv t).asBool))) := by
  have hr : (orL xs).run ir = (buildLogic false xs).run ir := by
    have hs : orStep = logicStep false := by
      funext t ps
      cases t with
      | bool b => cases b <;> rfl
      | _ => simp only [orStep, logicStep]; congr 1 <;> split <;> rfl
    unfold orL buildLogic logicTail
    apply congrArg (fun m : GM Tm => m.run ir)
    apply bind_congr
    · apply congrArg (fun f => forIn xs (none, #[]) f)
      rw [← hs]
      funext t ps
      cases t with
      | bool b => cases b <;> rfl
      | _ => rfl
    · funext r
      obtain ⟨o, ps⟩ := r
      cases o <;> rfl
  rw [Builds.congr hr]
  exact buildLogic_spec wf false xs assign benv hp

theorem NotInput.extends {a b : Ir} {assign benv : Nat → IrVal} {t : Tm}
    (wf : IrWF a) (ext : IrExtends a b) (ht : TmClosed a t)
    (h : NotInput a assign benv t)
    : NotInput b assign benv t := by
  cases t with
  | ref i =>
      intro hi hop
      have ha : i < a.nodes.size := ht
      have hn := ext.node ha
      obtain ⟨hj, v, hv⟩ := h ha ((congrArg Node.op hn).symm.trans hop)
      have old : TmClosed a a.nodes[i].args[0] :=
        (wf.1 i ha _ (Array.getElem_mem_toList hj)).mono (Nat.le_of_lt ha)
      have args := congrArg Node.args hn
      have hj' : 0 < b.nodes[i].args.size := by simpa only [args] using hj
      refine ⟨hj', v, ?_⟩
      have term : b.nodes[i].args[0] = a.nodes[i].args[0] := by
        simpa only [getElem!_pos b.nodes[i].args 0 hj', getElem!_pos a.nodes[i].args 0 hj]
          using congrArg (fun a : Array Tm => a[0]!) args
      rw [term, evalTm_extends ext assign benv _ old, hv]
  | _ => trivial

theorem and2_spec {ir : Ir} (wf : IrWF ir) {a b : Tm} {x y : Bool}
    (assign benv : Nat → IrVal) (ha : Denotes assign benv (.bool x) ir a)
    (hb : Denotes assign benv (.bool y) ir b)
    : Builds ir (andL [a, b]) (Denotes assign benv (.bool (x && y))) := by
  have h := andL_spec wf [a, b] assign benv (by
    intro t ht
    simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
    rcases ht with rfl | rfl
    · exact ⟨ha.1, x, ha.2⟩
    · exact ⟨hb.1, y, hb.2⟩)
  simpa [ha.2, hb.2, IrVal.asBool] using h

theorem or2_spec {ir : Ir} (wf : IrWF ir) {a b : Tm} {x y : Bool}
    (assign benv : Nat → IrVal) (ha : Denotes assign benv (.bool x) ir a)
    (hb : Denotes assign benv (.bool y) ir b)
    : Builds ir (orL [a, b]) (Denotes assign benv (.bool (x || y))) := by
  have h := orL_spec wf [a, b] assign benv (by
    intro t ht
    simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
    rcases ht with rfl | rfl
    · exact ⟨ha.1, x, ha.2⟩
    · exact ⟨hb.1, y, hb.2⟩)
  simpa [ha.2, hb.2, IrVal.asBool] using h

theorem impliesT_spec {ir : Ir} (wf : IrWF ir) {a b : Tm} {x y : Bool}
    (assign benv : Nat → IrVal) (ha : Denotes assign benv (.bool x) ir a)
    (hb : Denotes assign benv (.bool y) ir b) (good : NotInput ir assign benv a)
    : Builds ir (impliesT a b) (Denotes assign benv (.bool (!x || y))) := by
  apply (notT_spec wf assign benv ha good).bind
  intro mid t wm em ht
  exact or2_spec wm assign benv ht (hb.extends em)

theorem eqT_bool_spec {ir : Ir} (wf : IrWF ir) (assign benv : Nat → IrVal) {a b : Tm}
    {x y : Bool} (ha : Denotes assign benv (.bool x) ir a)
    (hb : Denotes assign benv (.bool y) ir b) (ga : NotInput ir assign benv a)
    (gb : NotInput ir assign benv b)
    : Builds ir (eqT a b) (Denotes assign benv (.bool (x == y))) := by
  have forward := mk_denotes wf .eq #[a, b] .bool #[] (by simp [ha.1, hb.1])
    assign benv (.bool (x == y)) (fun _ => by simp [evalOp, ha.2, hb.2, IrVal.eqScalar])
  have backward := mk_denotes wf .eq #[b, a] .bool #[] (by simp [ha.1, hb.1])
    assign benv (.bool (x == y)) (fun _ => by simp [evalOp, ha.2, hb.2, IrVal.eqScalar, BEq.comm])
  by_cases same : a = b
  · subst b
    have hxy := IrVal.bool.inj (ha.2.symm.trans hb.2)
    subst y
    simpa [eqT] using Builds.pure wf (Denotes.bool ir assign benv true)
  unfold eqT
  simp only [beq_iff_eq, same, ite_false]
  cases a with
  | int n => have hx := ha.2; simp [evalTm] at hx
  | bool i =>
      have hx : i = x := by simpa [evalTm] using ha.2
      subst i
      cases b with
      | int n => have hy := hb.2; simp [evalTm] at hy
      | bool j =>
          have hy : j = y := by simpa [evalTm] using hb.2
          subst j
          exact Builds.pure wf (Denotes.bool ir assign benv _)
      | ref j =>
          cases x
          · simpa using notT_spec wf assign benv hb gb
          · simpa using Builds.pure wf hb
  | ref i =>
      cases b with
      | int n => have hy := hb.2; simp [evalTm] at hy
      | bool j =>
          have hy : j = y := by simpa [evalTm] using hb.2
          subst j
          cases y
          · simpa using notT_spec wf assign benv ha ga
          · simpa using Builds.pure wf ha
      | ref j =>
          by_cases h : Smt.Tm.lt (.ref j) (.ref i) = true
          · simpa only [h, ite_true] using backward
          · simpa [h] using forward

theorem eqT_int_spec {ir : Ir} (wf : IrWF ir) (assign benv : Nat → IrVal) {a b : Tm}
    {x y : Int} (ha : Denotes assign benv (.int x) ir a)
    (hb : Denotes assign benv (.int y) ir b)
    : Builds ir (eqT a b) (Denotes assign benv (.bool (x == y))) := by
  have forward := mk_denotes wf .eq #[a, b] .bool #[] (by simp [ha.1, hb.1])
    assign benv (.bool (x == y)) (fun _ => by simp [evalOp, ha.2, hb.2, IrVal.eqScalar])
  have backward := mk_denotes wf .eq #[b, a] .bool #[] (by simp [ha.1, hb.1])
    assign benv (.bool (x == y)) (fun _ => by simp [evalOp, ha.2, hb.2, IrVal.eqScalar, BEq.comm])
  by_cases same : a = b
  · subst b
    have hxy := IrVal.int.inj (ha.2.symm.trans hb.2)
    subst y
    simpa [eqT] using Builds.pure wf (Denotes.bool ir assign benv true)
  unfold eqT
  simp only [beq_iff_eq, same, ite_false]
  have residual : Builds ir
      (let (u, v) := if Smt.Tm.lt b a then (b, a) else (a, b)
       mk .eq #[u, v] .bool) (Denotes assign benv (.bool (x == y))) := by
    by_cases h : Smt.Tm.lt b a = true
    · simpa only [h, ite_true] using backward
    · simpa [h] using forward
  cases a with
  | bool _ => have h := ha.2; simp [evalTm] at h
  | int u =>
      cases b with
      | bool _ => have h := hb.2; simp [evalTm] at h
      | ref _ => exact residual
      | int v =>
          have hu : u = x := by simpa [evalTm] using ha.2
          have hv : v = y := by simpa [evalTm] using hb.2
          subst u
          subst v
          exact Builds.pure wf (Denotes.bool ir assign benv _)
  | ref _ =>
      cases b with
      | bool _ => have h := hb.2; simp [evalTm] at h
      | _ => exact residual

theorem neT_int_spec {ir : Ir} (wf : IrWF ir) (assign benv : Nat → IrVal) {a b : Tm}
    {x y : Int} (ha : Denotes assign benv (.int x) ir a)
    (hb : Denotes assign benv (.int y) ir b)
    (good : NotInput ((eqT a b).run ir).2 assign benv ((eqT a b).run ir).1)
    : Builds ir (neT a b) (Denotes assign benv (.bool (x != y))) := by
  obtain ⟨wm, em, hm⟩ := eqT_int_spec wf assign benv ha hb
  obtain ⟨wo, eo, hv⟩ := notT_spec wm assign benv hm good
  exact ⟨wo, em.trans eo, hv⟩

theorem neT_bool_spec {ir : Ir} (wf : IrWF ir) (assign benv : Nat → IrVal) {a b : Tm}
    {x y : Bool} (ha : Denotes assign benv (.bool x) ir a)
    (hb : Denotes assign benv (.bool y) ir b) (ga : NotInput ir assign benv a)
    (gb : NotInput ir assign benv b)
    (gout : NotInput ((eqT a b).run ir).2 assign benv ((eqT a b).run ir).1)
    : Builds ir (neT a b) (Denotes assign benv (.bool (x != y))) := by
  obtain ⟨wm, em, hm⟩ := eqT_bool_spec wf assign benv ha hb ga gb
  obtain ⟨wo, eo, hv⟩ := notT_spec wm assign benv hm gout
  exact ⟨wo, em.trans eo, hv⟩

theorem eqT_spec {ir : Ir} (wf : IrWF ir) (assign benv : Nat → IrVal) {a b : Tm}
    {x y : IrVal} (ha : Denotes assign benv x ir a) (hb : Denotes assign benv y ir b)
    (same : ∃ s, (s = .bool ∨ s = .int) ∧ x.hasSort s ∧ y.hasSort s)
    (ga : NotInput ir assign benv a) (gb : NotInput ir assign benv b)
    : Builds ir (eqT a b) (Denotes assign benv (.bool (x.eqScalar y))) := by
  obtain ⟨s, rfl | rfl, hx, hy⟩ := same
  · cases x <;> cases y <;> simp only [IrVal.hasSort] at hx hy <;> try contradiction
    exact eqT_bool_spec wf assign benv ha hb ga gb
  · cases x <;> cases y <;> simp only [IrVal.hasSort] at hx hy <;> try contradiction
    exact eqT_int_spec wf assign benv ha hb

theorem neT_spec {ir : Ir} (wf : IrWF ir) (assign benv : Nat → IrVal) {a b : Tm}
    {x y : IrVal} (ha : Denotes assign benv x ir a) (hb : Denotes assign benv y ir b)
    (same : ∃ s, (s = .bool ∨ s = .int) ∧ x.hasSort s ∧ y.hasSort s)
    (ga : NotInput ir assign benv a) (gb : NotInput ir assign benv b)
    (gout : NotInput ((eqT a b).run ir).2 assign benv ((eqT a b).run ir).1)
    : Builds ir (neT a b) (Denotes assign benv (.bool !(x.eqScalar y))) := by
  obtain ⟨wm, em, hm⟩ := eqT_spec wf assign benv ha hb same ga gb
  obtain ⟨wo, eo, hv⟩ := notT_spec wm assign benv hm gout
  exact ⟨wo, em.trans eo, hv⟩

theorem lt_spec {ir : Ir} (wf : IrWF ir) {a b : Tm}
    (ha : TmClosed ir a) (hb : TmClosed ir b) (assign benv : Nat → IrVal)
    (good : NotInput ((le b a).run ir).2 assign benv ((le b a).run ir).1)
    : Builds ir (lt a b)
        (Denotes assign benv
          (.bool
            (decide
              ((evalTm ir assign benv a).asInt < (evalTm ir assign benv b).asInt)))) := by
  have h := le_spec wf hb ha assign benv
  obtain ⟨wm, em, hm⟩ := h
  unfold lt Builds
  rw [run_bind]
  have hn := notT_spec wm assign benv hm good
  obtain ⟨wo, eo, ho⟩ := hn
  have hcmp : (!decide ((evalTm ir assign benv b).asInt ≤ (evalTm ir assign benv a).asInt)) =
      decide ((evalTm ir assign benv a).asInt < (evalTm ir assign benv b).asInt) := by
    rw [Bool.eq_iff_iff, not_decide_eq_true, decide_eq_true_eq, Int.not_le]
  exact ⟨wo, em.trans eo, ho.1, ho.2.trans (congrArg IrVal.bool hcmp)⟩

theorem addK_spec {ir : Ir} (wf : IrWF ir) {a : Tm} {x : Int}
    (assign benv : Nat → IrVal) (ha : Denotes assign benv (.int x) ir a) (k : Int)
    : Builds ir (addK a k) (Denotes assign benv (.int (x + k))) := by
  rcases ha with ⟨hc, he⟩
  by_cases h : k = 0
  · subst k
    simp only [addK, beq_self_eq_true, ite_true, Int.add_zero]
    exact Builds.pure wf ⟨hc, he⟩
  · unfold addK
    simp only [beq_iff_eq, h, ite_false]
    have go : Builds ir (mk .add #[a, .int k] .int) (Denotes assign benv (.int (x + k))) :=
      mk_denotes wf .add #[a, .int k] .int #[] (by simp [hc, TmBelow]) assign benv _
        (fun _ => by simp [evalOp, he, evalTm, IrVal.asInt])
    cases a with
    | bool _ => exact go
    | ref _ => exact go
    | int v =>
        have hv : v = x := by simpa [evalTm] using he
        subst v
        exact Builds.pure wf (Denotes.int ir assign benv _)

theorem addT_spec {ir : Ir} (wf : IrWF ir) {a b : Tm} {x y : Int}
    (assign benv : Nat → IrVal) (ha : Denotes assign benv (.int x) ir a)
    (hb : Denotes assign benv (.int y) ir b)
    : Builds ir (addT a b) (Denotes assign benv (.int (x + y))) := by
  have go : Builds ir (mk .add #[a, b] .int) (Denotes assign benv (.int (x + y))) :=
    mk_denotes wf .add #[a, b] .int #[] (by simp [ha.1, hb.1]) assign benv _
      (fun _ => by simp [evalOp, ha.2, hb.2, IrVal.asInt])
  cases a with
  | int n =>
      have hx : n = x := by simpa [evalTm] using ha.2
      subst n
      rw [Int.add_comm]
      exact addK_spec wf assign benv hb x
  | bool _ | ref _ =>
      cases b with
      | bool _ | ref _ => exact go
      | int n =>
          have hy : n = y := by simpa [evalTm] using hb.2
          subst n
          exact addK_spec wf assign benv ha y

theorem subT_spec {ir : Ir} (wf : IrWF ir) {a b : Tm} {x y : Int}
    (assign benv : Nat → IrVal) (ha : Denotes assign benv (.int x) ir a)
    (hb : Denotes assign benv (.int y) ir b)
    : Builds ir (subT a b) (Denotes assign benv (.int (x - y))) := by
  by_cases same : a = b
  · subst b
    have hxy := IrVal.int.inj (ha.2.symm.trans hb.2)
    subst y
    simpa only [subT, beq_self_eq_true, ite_true, Int.sub_self]
      using (Builds.pure (ir := ir) wf (Denotes.int ir assign benv 0))
  · unfold subT
    simp only [beq_iff_eq, same, ite_false]
    have go : Builds ir (mk .sub #[a, b] .int) (Denotes assign benv (.int (x - y))) :=
      mk_denotes wf .sub #[a, b] .int #[] (by simp [ha.1, hb.1]) assign benv _
        (fun _ => by simp [evalOp, ha.2, hb.2, IrVal.asInt])
    cases b with
    | bool _ | ref _ => exact go
    | int n =>
        have hy : n = y := by simpa [evalTm] using hb.2
        subst n
        simpa only [Int.sub_eq_add_neg] using addK_spec wf assign benv ha (-y)

private theorem extremum_spec {ir : Ir} (wf : IrWF ir) {a b : Tm} {x y : Int}
    (assign benv : Nat → IrVal)
    (ha : Denotes assign benv (.int x) ir a) (hb : Denotes assign benv (.int y) ir b)
    (op : Op) (f : Int → Int → Int)
    (comm : ∀ i j, f i j = f j i) (idem : ∀ i, f i i = i)
    (eval
      : ∀ (u v : Tm) (i j : Int),
          evalTm ir assign benv u = .int i
          → evalTm ir assign benv v = .int j
          → ∀ id,
              evalOp assign benv id ⟨op, #[u, v], .int, #[], 0⟩ (evalTm ir assign)
              = .int (f i j))
    : Builds ir
        (if a == b then
            pure a
          else
            match (generalizing := false) a, b with
            | .int i, .int j => pure (.int (f i j))
            | _, _ =>
                let (u, v) := if Smt.Tm.lt b a then (b, a) else (a, b)
                mk op #[u, v] .int)
        (Denotes assign benv (.int (f x y))) := by
  by_cases same : a = b
  · subst b
    have hxy := IrVal.int.inj (ha.2.symm.trans hb.2)
    subst y
    simp only [beq_self_eq_true, ite_true, idem]
    exact Builds.pure wf ha
  · simp only [beq_iff_eq, same, ite_false]
    have forward := mk_denotes wf op #[a, b] .int #[] (by simp [ha.1, hb.1]) assign benv _
      (eval a b x y ha.2 hb.2)
    have backward := mk_denotes wf op #[b, a] .int #[] (by simp [ha.1, hb.1]) assign benv _
      (eval b a y x hb.2 ha.2)
    rw [comm y x] at backward
    have go : Builds ir (let (u, v) := if Smt.Tm.lt b a then (b, a) else (a, b)
        mk op #[u, v] .int) (Denotes assign benv (.int (f x y))) := by
      by_cases h : Smt.Tm.lt b a = true
      · simpa only [h, ite_true] using backward
      · simpa [h] using forward
    cases a <;> cases b <;> first | exact go | skip
    rename_i i j
    have hi : i = x := by simpa [evalTm] using ha.2
    have hj : j = y := by simpa [evalTm] using hb.2
    subst i
    subst j
    exact Builds.pure wf (Denotes.int ir assign benv _)

theorem maxT_spec {ir : Ir} (wf : IrWF ir) {a b : Tm} {x y : Int}
    (assign benv : Nat → IrVal) (ha : Denotes assign benv (.int x) ir a)
    (hb : Denotes assign benv (.int y) ir b)
    : Builds ir (maxT a b) (Denotes assign benv (.int (max x y))) :=
  extremum_spec wf assign benv ha hb .max max Int.max_comm Int.max_self
    (fun u v i j hu hv id => by simp [evalOp, hu, hv, IrVal.asInt])

theorem minT_spec {ir : Ir} (wf : IrWF ir) {a b : Tm} {x y : Int}
    (assign benv : Nat → IrVal) (ha : Denotes assign benv (.int x) ir a)
    (hb : Denotes assign benv (.int y) ir b)
    : Builds ir (minT a b) (Denotes assign benv (.int (min x y))) :=
  extremum_spec wf assign benv ha hb .min min Int.min_comm Int.min_self
    (fun u v i j hu hv id => by simp [evalOp, hu, hv, IrVal.asInt])

theorem natSub_spec {ir : Ir} (wf : IrWF ir) {a b : Tm} (x y : Nat)
    (assign benv : Nat → IrVal) (ha : Denotes assign benv (.int x) ir a)
    (hb : Denotes assign benv (.int y) ir b)
    : Builds ir (natSub a b) (Denotes assign benv (.int (x - y : Nat))) := by
  apply (subT_spec wf assign benv ha hb).bind
  intro out t hw _ ht
  have hEq : max ((x : Int) - (y : Int)) 0 = ((x - y : Nat) : Int) := by
    simp only [Int.max_def]
    split <;> omega
  rw [← hEq]
  exact maxT_spec hw assign benv ht (Denotes.int out assign benv 0)

private theorem foldCount {α : Type} (p : α → Bool) (xs : List α) (z : Int)
    : xs.foldl (fun c t => if p t then c + 1 else c) z = z + (xs.countP p : Int) := by
  induction xs generalizing z with
  | nil => simp
  | cons x xs ih =>
      cases h : p x <;> simp [h, ih, Int.add_comm, Int.add_left_comm]

private def countStep (acc : Int × Array Tm) (t : Tm) : Int × Array Tm :=
  match t with
  | .bool true => (acc.1 + 1, acc.2)
  | .bool false => acc
  | t => (acc.1, acc.2.push t)

private theorem countStep_spec (ir : Ir) (assign benv : Nat → IrVal)
    (xs : List Tm) (acc : Int × Array Tm)
    (ha : ∀ t ∈ acc.2.toList ++ xs, TmClosed ir t)
    : let ev := fun t => (evalTm ir assign benv t).asBool
      let (known, parts) := xs.foldl countStep acc
      (∀ t ∈ parts.toList, TmClosed ir t)
      ∧ known + (parts.toList.countP ev : Int)
        = acc.1 + (acc.2.toList.countP ev : Int) + (xs.countP ev : Int) := by
  induction xs generalizing acc with
  | nil => obtain ⟨known, parts⟩ := acc; simpa using ha
  | cons t ts ih =>
      let ev := fun t => (evalTm ir assign benv t).asBool
      have hc : ∀ u ∈ (countStep acc t).2.toList ++ ts, TmClosed ir u := by
        intro u hu
        apply ha u
        cases t with
        | bool b =>
            cases b <;> simp only [countStep, List.mem_append, List.mem_cons] at hu ⊢ <;> grind
        | _ =>
            simp only [countStep, Array.toList_push, List.mem_append, List.mem_cons] at hu ⊢ <;> grind
      have step : (countStep acc t).1 + ((countStep acc t).2.toList.countP ev : Int) =
          acc.1 + (acc.2.toList.countP ev : Int) + (if ev t then 1 else 0) := by
        cases t with
        | bool b => cases b <;> simp [countStep, ev, evalTm, IrVal.asBool] <;> omega
        | _ =>
            simp only [countStep, Array.toList_push, List.countP_append, List.countP_cons,
              List.countP_nil, Int.natCast_add]
            split <;> omega
      have tail := ih (countStep acc t) hc
      simp only [List.foldl_cons]
      generalize ts.foldl countStep (countStep acc t) = result at tail ⊢
      obtain ⟨known, parts⟩ := result
      refine ⟨tail.1, tail.2.trans ?_⟩
      rw [step]
      simp only [List.countP_cons, ev]
      split <;> simp [*] <;> omega

theorem countT_spec {ir : Ir} (wf : IrWF ir) (bits : Array Tm) (assign benv : Nat → IrVal)
    (hb : ∀ t ∈ bits.toList, TmClosed ir t)
    : Builds ir (countT bits)
        (Denotes assign benv
          (.int (bits.toList.countP fun t => (evalTm ir assign benv t).asBool))) := by
  let ev := fun t => (evalTm ir assign benv t).asBool
  have hr : (countT bits).run ir =
      (do
        let (known, parts) := bits.toList.foldl countStep (0, #[])
        if parts.isEmpty then pure (.int known)
        else addK (← mk .count parts .int) known : GM Tm).run ir := by
    unfold countT
    rw [run_bind, ← Array.forIn_toList]
    rw [forIn_yield_run (f := countStep)]
    intro t acc
    cases t with
    | bool b => cases b <;> rfl
    | _ => rfl
  rw [Builds.congr hr]
  have h := countStep_spec ir assign benv bits.toList (0, #[]) (by simpa using hb)
  generalize bits.toList.foldl countStep (0, #[]) = result at h ⊢
  obtain ⟨known, parts⟩ := result
  have hclosed : ∀ t ∈ parts.toList, TmClosed ir t := h.1
  have count : known + (parts.toList.countP ev : Int) = (bits.toList.countP ev : Int) := by
    simpa [ev] using h.2
  change Builds ir (if parts.isEmpty then pure (.int known)
    else do addK (← mk .count parts .int) known) _
  by_cases hempty : parts.isEmpty = true
  · have hnil : parts.toList = [] := by simpa using hempty
    simp only [hempty, ite_true]
    rw [hnil] at count
    simp only [List.countP_nil, Int.natCast_zero, Int.add_zero] at count
    rw [← count]
    exact Builds.pure wf (Denotes.int ir assign benv _)
  · simp only [ite_eq_right hempty]
    have emit : Builds ir (mk .count parts .int)
        (Denotes assign benv (.int (parts.toList.countP ev))) := by
      apply mk_denotes wf .count parts .int #[] hclosed
      intro id
      have hmap : (List.range parts.size).map (fun i => parts[i]?.getD (.bool false)) =
          parts.toList := by
        apply List.ext_getElem
        · simp
        · intro i hi hj
          have h : i < parts.size := by simpa using hj
          simp [h]
      simp only [evalOp, Array.getD_eq_getD_getElem?]
      rw [foldCount, Int.zero_add, ← hmap, List.countP_map]
      rfl
    apply emit.bind
    intro out t wo _ ht
    rw [← count, Int.add_comm known]
    exact addK_spec wo assign benv ht known

/-! ## Finite sets -/

/-- Reifies the represented inhabitants of the finite universe `[0, n)`. -/
def evalSSet (ir : Ir) (assign : Nat → IrVal) (n : Nat) (s : SSet) : CCF.Finset Nat :=
  ⟨
    (List.range n).filter (fun i => (evalClosed ir assign s[i]!).asBool),
    (List.range_eq_range' (n := n) ▸ List.pairwise_lt_range' (s := 0)).filter _
  ⟩

@[simp]
theorem mem_evalSSet {ir : Ir} {assign : Nat → IrVal} {n i : Nat} {s : SSet}
    : i ∈ evalSSet ir assign n s ↔ i < n ∧ evalClosed ir assign s[i]! = .bool true := by
  change i ∈ (List.range n).filter _ ↔ _
  rw [List.mem_filter, List.mem_range]
  cases evalClosed ir assign s[i]! <;> simp [IrVal.asBool]

@[simp]
theorem evalSSet_empty (ir : Ir) (assign : Nat → IrVal) (n : Nat)
    : evalSSet ir assign n (SSet.empty n) = ∅ := by
  apply CCF.Finset.ext
  intro i
  simp only [mem_evalSSet, CCF.Finset.notMem_empty, iff_false]
  rintro ⟨hi, h⟩
  simp [SSet.empty, getElem!_pos, hi, evalTm] at h

private theorem evalSSet_update (ir : Ir) (assign : Nat → IrVal) (n : Nat)
    (s : SSet) (hs : s.size = n) (i j : Nat) (b : Bool)
    : j ∈ evalSSet ir assign n (s.set! i (.bool b))
      ↔ j < n
        ∧ (if i = j then b = true else evalClosed ir assign s[j]! = .bool true) := by
  rw [mem_evalSSet]
  by_cases hj : j < n
  · have hj' : j < s.size := hs ▸ hj
    have hnew : j < (s.setIfInBounds i (.bool b)).size := by simpa using hj'
    simp only [Array.set!_eq_setIfInBounds, hj, true_and,
      getElem!_pos (s.setIfInBounds i (.bool b)) j hnew,
      getElem!_pos s j hj']
    rw [Array.getElem_setIfInBounds hj']
    split <;> simp [evalTm]
  · simp [hj]

theorem evalSSet_insert (ir : Ir) (assign : Nat → IrVal) (n : Nat)
    (s : SSet) (hs : s.size = n) (i : Nat) (hi : i < n)
    : evalSSet ir assign n (SSet.insert s i) = insert i (evalSSet ir assign n s) := by
  apply CCF.Finset.ext
  intro j
  rw [SSet.insert, evalSSet_update ir assign n s hs, CCF.Finset.mem_insert, mem_evalSSet]
  split <;> grind

theorem evalSSet_erase (ir : Ir) (assign : Nat → IrVal) (n : Nat)
    (s : SSet) (hs : s.size = n) (i : Nat)
    : evalSSet ir assign n (SSet.erase s i) = (evalSSet ir assign n s).erase i := by
  apply CCF.Finset.ext
  intro j
  rw [SSet.erase, evalSSet_update ir assign n s hs, CCF.Finset.mem_erase, mem_evalSSet]
  split <;> grind

theorem evalSSet_single (ir : Ir) (assign : Nat → IrVal) (n i : Nat) (hi : i < n)
    : evalSSet ir assign n (SSet.single n i) = {i} := by
  change evalSSet ir assign n (SSet.insert (SSet.empty n) i) = _
  rw [evalSSet_insert ir assign n (SSet.empty n) (by simp [SSet.empty]) i hi, evalSSet_empty]
  apply CCF.Finset.ext
  simp

abbrev empty_spec := evalSSet_empty
abbrev single_spec := evalSSet_single
abbrev insert_spec := evalSSet_insert
abbrev erase_spec := evalSSet_erase

theorem SSet_mem_spec {ir : Ir} {assign : Nat → IrVal} {n i : Nat} {s : SSet} (hi : i < n)
    : i ∈ evalSSet ir assign n s ↔ (evalClosed ir assign s[i]!).asBool = true := by
  simp only [mem_evalSSet, hi, true_and]
  cases evalClosed ir assign s[i]! <;> simp [IrVal.asBool]

theorem SSet_nonempty_spec {ir : Ir} (wf : IrWF ir) {s : SSet} (assign : Nat → IrVal)
    (hs : BoolTerms ir assign (fun _ => .int 0) s.toList)
    : Builds ir s.nonempty
        (fun out t =>
          TmClosed out t
          ∧ (evalClosed out assign t = .bool true
              ↔ (evalSSet ir assign s.size s).Nonempty)) := by
  apply (orL_spec wf s.toList assign (fun _ => .int 0) hs).mono
  intro out t _ _ h
  refine ⟨h.1, ?_⟩
  simp only [h.2, IrVal.bool.injEq, List.any_eq_true, CCF.Finset.Nonempty]
  constructor
  · rintro ⟨v, hv, he⟩
    obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp hv
    have his : i < s.size := by simpa using hi
    exact ⟨i, (SSet_mem_spec his).2 (by simpa [getElem!_pos s i his] using he)⟩
  · rintro ⟨i, hi⟩
    have his := (mem_evalSSet.mp hi).1
    refine ⟨s[i], Array.getElem_mem_toList his, ?_⟩
    simpa [getElem!_pos s i his] using (SSet_mem_spec his).1 hi

private theorem SSet_zip_spec {ir : Ir} (wf : IrWF ir) {a b : SSet} (assign : Nat → IrVal)
    (hs : a.size = b.size) (gen : Tm × Tm → GM Tm) (f : Bool → Bool → Bool)
    (hgen
      : ∀ mid x,
          IrWF mid
          → IrExtends ir mid
          → x ∈ a.zip b
          → Builds mid (gen x)
              (Denotes assign (fun _ => .int 0)
                (.bool
                  (f (evalClosed ir assign x.1).asBool
                    (evalClosed ir assign x.2).asBool))))
    : Builds ir ((a.zip b).mapM gen)
        fun out s =>
          s.size = a.size
          ∧ ∀ i,
              i < a.size
              → (evalClosed out assign s[i]!).asBool
                = f (evalClosed ir assign a[i]!).asBool
                    (evalClosed ir assign b[i]!).asBool := by
  apply (Builds.mapArray wf (a.zip b) gen
          (fun out (x : Tm × Tm) t =>
            Denotes assign (fun _ => .int 0)
              (.bool
                (f (evalClosed ir assign x.1).asBool (evalClosed ir assign x.2).asBool))
              out t)
          (fun _ _ _ _ ext ht => ht.extends ext) hgen).mono
  rintro out s _ _ ⟨h, hr⟩
  have size : (a.zip b).size = a.size := by simp [← hs]
  refine ⟨h.trans size, ?_⟩
  intro i hi
  have hi' : i < s.size := by rwa [h, size]
  have hib : i < b.size := hs ▸ hi
  have rel := (hr i hi').2
  simp only [Array.getElem_zip] at rel
  simp only [getElem!_pos s i hi', getElem!_pos a i hi, getElem!_pos b i hib, rel,
    IrVal.asBool]

private theorem zippedBoolInputs {ir mid : Ir} {a b : SSet} {x : Tm × Tm}
    (assign : Nat → IrVal) (ext : IrExtends ir mid)
    (ha : BoolTerms ir assign (fun _ => .int 0) a.toList)
    (hb : BoolTerms ir assign (fun _ => .int 0) b.toList) (hm : x ∈ a.zip b)
    : Denotes assign (fun _ => .int 0) (.bool (evalClosed ir assign x.1).asBool) mid x.1
      ∧ Denotes assign (fun _ => .int 0) (.bool (evalClosed ir assign x.2).asBool) mid
          x.2 := by
  obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp hm
  simp only [Array.getElem_zip]
  have hi' : i < min a.size b.size := by simpa using hi
  obtain ⟨hca, u, hua⟩ := ha a[i] (Array.getElem_mem_toList (Nat.lt_of_lt_of_le hi' (Nat.min_le_left ..)))
  obtain ⟨hcb, v, hvb⟩ := hb b[i] (Array.getElem_mem_toList (Nat.lt_of_lt_of_le hi' (Nat.min_le_right ..)))
  unfold evalClosed
  rw [hua, hvb]
  exact ⟨Denotes.extends ext ⟨hca, hua⟩, Denotes.extends ext ⟨hcb, hvb⟩⟩

theorem SSet_union_spec {ir : Ir} (wf : IrWF ir) {a b : SSet} (assign : Nat → IrVal)
    (hs : a.size = b.size)
    (ha : BoolTerms ir assign (fun _ => .int 0) a.toList)
    (hb : BoolTerms ir assign (fun _ => .int 0) b.toList)
    : Builds ir (a.union b)
        fun out s =>
          s.size = a.size
          ∧ evalSSet out assign a.size s
            = evalSSet ir assign a.size a ∪ evalSSet ir assign a.size b := by
  apply (SSet_zip_spec wf assign hs (fun (x, y) => orL [x, y]) (· || ·)
          (by
            intro mid x wm ext h
            obtain ⟨hx, hy⟩ := zippedBoolInputs assign ext ha hb h
            exact or2_spec wm assign (fun _ => .int 0) hx hy)).mono
  rintro out s _ _ ⟨h, hr⟩
  refine ⟨h, CCF.Finset.ext fun i => ?_⟩
  by_cases hi : i < a.size
  · rw [CCF.Finset.mem_union, SSet_mem_spec hi, SSet_mem_spec hi, SSet_mem_spec hi, hr i hi]
    exact Iff.of_eq (Bool.or_eq_true _ _)
  · simp [mem_evalSSet, hi]

theorem SSet_inter_spec {ir : Ir} (wf : IrWF ir) {a b : SSet} (assign : Nat → IrVal)
    (hs : a.size = b.size)
    (ha : BoolTerms ir assign (fun _ => .int 0) a.toList)
    (hb : BoolTerms ir assign (fun _ => .int 0) b.toList)
    : Builds ir (a.inter b)
        fun out s =>
          s.size = a.size
          ∧ evalSSet out assign a.size s
            = evalSSet ir assign a.size a ∩ evalSSet ir assign a.size b := by
  apply (SSet_zip_spec wf assign hs (fun (x, y) => andL [x, y]) (· && ·)
          (by
            intro mid x wm ext h
            obtain ⟨hx, hy⟩ := zippedBoolInputs assign ext ha hb h
            exact and2_spec wm assign (fun _ => .int 0) hx hy)).mono
  rintro out s _ _ ⟨h, hr⟩
  refine ⟨h, CCF.Finset.ext fun i => ?_⟩
  by_cases hi : i < a.size
  · rw [CCF.Finset.mem_inter, SSet_mem_spec hi, SSet_mem_spec hi, SSet_mem_spec hi, hr i hi]
    exact Iff.of_eq (Bool.and_eq_true _ _)
  · simp [mem_evalSSet, hi]

theorem SSet_diff_spec {ir : Ir} (wf : IrWF ir) {a b : SSet} (assign : Nat → IrVal)
    (hs : a.size = b.size)
    (ha : BoolTerms ir assign (fun _ => .int 0) a.toList)
    (hb : BoolTerms ir assign (fun _ => .int 0) b.toList)
    (ng : ∀ t ∈ b, NotInput ir assign (fun _ => .int 0) t)
    : Builds ir (a.diff b)
        fun out s =>
          s.size = a.size
          ∧ evalSSet out assign a.size s
            = evalSSet ir assign a.size a \ evalSSet ir assign a.size b := by
  apply (SSet_zip_spec wf assign hs (fun (x, y) => do andL [x, ← notT y])
          (fun x y => x && !y)
          (by
            intro mid x wm ext h
            obtain ⟨hx, hy⟩ := zippedBoolInputs assign ext ha hb h
            have mem : x.2 ∈ b := by
              obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp h
              simp only [Array.getElem_zip]
              exact Array.getElem_mem _
            have good :=
              NotInput.extends wf ext (hb _ (Array.mem_toList_iff.mpr mem)).1 (ng _ mem)
            apply (notT_spec wm assign (fun _ => .int 0) hy good).bind
            intro out v wo eo hv
            exact and2_spec wo assign (fun _ => .int 0) (hx.extends eo) hv)).mono
  rintro out s _ _ ⟨h, hr⟩
  refine ⟨h, CCF.Finset.ext fun i => ?_⟩
  by_cases hi : i < a.size
  · rw [CCF.Finset.mem_sdiff, SSet_mem_spec hi, SSet_mem_spec hi, SSet_mem_spec hi, hr i hi]
    simp
  · simp [mem_evalSSet, hi]

theorem SSet_card_spec {ir : Ir} (wf : IrWF ir) (s : SSet) (assign : Nat → IrVal)
    (hs : ∀ t ∈ s.toList, TmClosed ir t)
    : Builds ir (countT s)
        (Denotes assign (fun _ => .int 0) (.int (evalSSet ir assign s.size s).card)) := by
  have mapRange : (List.range s.size).map (fun i => s[i]!) = s.toList := by
    apply List.ext_getElem
    · simp
    · intro i hi hj
      have h : i < s.size := by simpa using hj
      simp [getElem!_pos s i h]
  have card : (evalSSet ir assign s.size s).card =
      s.toList.countP (fun t => (evalClosed ir assign t).asBool) := by
    unfold evalSSet CCF.Finset.card
    rw [← List.countP_eq_length_filter, ← mapRange, List.countP_map]
    rfl
  rw [card]
  exact countT_spec wf s assign (fun _ => .int 0) hs

private theorem SSet_zipAll_spec {ir : Ir} (wf : IrWF ir) {a b : SSet}
    (assign : Nat → IrVal) (hs : a.size = b.size) (gen : Tm × Tm → GM Tm)
    (f : Bool → Bool → Bool)
    (hgen
      : ∀ mid x,
          IrWF mid
          → IrExtends ir mid
          → x ∈ a.zip b
          → Builds mid (gen x)
              (Denotes assign (fun _ => .int 0)
                (.bool
                  (f (evalClosed ir assign x.1).asBool
                    (evalClosed ir assign x.2).asBool))))
    : Builds ir
        (do
          andL (← (a.zip b).mapM gen).toList)
        fun out t =>
          TmClosed out t
          ∧ (evalClosed out assign t = .bool true
              ↔ ∀ i,
                  i < a.size
                  → f (evalClosed ir assign a[i]!).asBool
                      (evalClosed ir assign b[i]!).asBool
                    = true) := by
  apply (Builds.mapArray wf (a.zip b) gen
          (fun out (x : Tm × Tm) t =>
            Denotes assign (fun _ => .int 0)
              (.bool
                (f (evalClosed ir assign x.1).asBool (evalClosed ir assign x.2).asBool))
              out t)
          (fun _ _ _ _ ext ht => ht.extends ext) hgen).bind
  rintro mid bits wm _ ⟨hl, hr⟩
  have size : bits.size = a.size := hl.trans (by simp [← hs])
  have closed : BoolTerms mid assign (fun _ => .int 0) bits.toList := by
    intro t ht
    obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp ht
    have h := hr i (by simpa using hi)
    exact ⟨h.1, _, h.2⟩
  apply (andL_spec wm bits.toList assign (fun _ => .int 0) closed).mono
  intro out t _ _ ht
  refine ⟨ht.1, ?_⟩
  simp only [ht.2, IrVal.bool.injEq, List.all_eq_true]
  have bit (i : Nat) (hi : i < a.size) :
      (evalClosed mid assign (bits[i]'(size ▸ hi))).asBool =
        f (evalClosed ir assign a[i]!).asBool (evalClosed ir assign b[i]!).asBool := by
    have h := (hr i (size ▸ hi)).2
    have hib : i < b.size := hs ▸ hi
    simp only [Array.getElem_zip] at h
    simp only [h, getElem!_pos a i hi, getElem!_pos b i hib, IrVal.asBool]
  constructor
  · intro h i hi
    rw [← bit i hi]
    exact h bits[i] (Array.getElem_mem_toList (size ▸ hi))
  · intro h u hu
    obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp hu
    have his : i < a.size := by simpa [size] using hi
    exact (bit i his).trans (h i his)

theorem SSet_subset_spec {ir : Ir} (wf : IrWF ir) {a b : SSet} (assign : Nat → IrVal)
    (hs : a.size = b.size)
    (ha : BoolTerms ir assign (fun _ => .int 0) a.toList)
    (hb : BoolTerms ir assign (fun _ => .int 0) b.toList)
    (ng : ∀ t ∈ a, NotInput ir assign (fun _ => .int 0) t)
    : Builds ir (a.subset b)
        fun out t =>
          TmClosed out t
          ∧ (evalClosed out assign t = .bool true
              ↔ evalSSet ir assign a.size a ⊆ evalSSet ir assign a.size b) := by
  apply (SSet_zipAll_spec wf assign hs (fun (x, y) => impliesT x y) (fun u v => !u || v)
          (by
            intro mid x wm ext h
            obtain ⟨hx, hy⟩ := zippedBoolInputs assign ext ha hb h
            have mem : x.1 ∈ a := by
              obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp h
              simp only [Array.getElem_zip]
              exact Array.getElem_mem _
            have good :=
              NotInput.extends wf ext (ha _ (Array.mem_toList_iff.mpr mem)).1 (ng _ mem)
            exact impliesT_spec wm assign (fun _ => .int 0) hx hy good)).mono
  intro out t _ _ ht
  refine ⟨ht.1, ht.2.trans ?_⟩
  rw [CCF.Finset.subset_iff]
  constructor
  · intro h i hi
    have his := (mem_evalSSet.mp hi).1
    have H := h i his
    rw [(SSet_mem_spec his).mp hi] at H
    exact (SSet_mem_spec his).mpr H
  · intro h i hi
    cases hv : (evalClosed ir assign a[i]!).asBool
    · rfl
    · have h' := (SSet_mem_spec hi).mp (h ((SSet_mem_spec hi).mpr hv))
      simp [h']

theorem SSet_eqS_spec {ir : Ir} (wf : IrWF ir) {a b : SSet} (assign : Nat → IrVal)
    (hs : a.size = b.size)
    (ha : BoolTerms ir assign (fun _ => .int 0) a.toList)
    (hb : BoolTerms ir assign (fun _ => .int 0) b.toList)
    (na : ∀ t ∈ a, NotInput ir assign (fun _ => .int 0) t)
    (nb : ∀ t ∈ b, NotInput ir assign (fun _ => .int 0) t)
    : Builds ir (a.eqS b)
        fun out t =>
          TmClosed out t
          ∧ (evalClosed out assign t = .bool true
              ↔ evalSSet ir assign a.size a = evalSSet ir assign a.size b) := by
  apply (SSet_zipAll_spec wf assign hs (fun (x, y) => eqT x y) (· == ·)
          (by
            intro mid x wm ext h
            obtain ⟨hx, hy⟩ := zippedBoolInputs assign ext ha hb h
            have mem : x.1 ∈ a ∧ x.2 ∈ b := by
              obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp h
              simp only [Array.getElem_zip]
              exact ⟨Array.getElem_mem _, Array.getElem_mem _⟩
            exact eqT_bool_spec wm assign (fun _ => .int 0) hx hy
              (NotInput.extends wf ext (ha _ (Array.mem_toList_iff.mpr mem.1)).1
                (na _ mem.1))
              (NotInput.extends wf ext (hb _ (Array.mem_toList_iff.mpr mem.2)).1
                (nb _ mem.2)))).mono
  intro out t _ _ ht
  refine ⟨ht.1, ht.2.trans ?_⟩
  constructor
  · intro h
    apply CCF.Finset.ext
    intro i
    by_cases hi : i < a.size
    · rw [SSet_mem_spec hi, SSet_mem_spec hi, eq_of_beq (h i hi)]
    · simp [mem_evalSSet, hi]
  · intro h i hi
    have hmem : i ∈ evalSSet ir assign a.size a ↔ i ∈ evalSSet ir assign a.size b := by rw [h]
    rw [SSet_mem_spec hi, SSet_mem_spec hi] at hmem
    exact beq_iff_eq.mpr (Bool.eq_iff_iff.mpr hmem)

theorem SSet_disjoint_spec {ir : Ir} {assign : Nat → IrVal} {n : Nat} {a b : SSet}
    : (evalSSet ir assign n a).Disjoint (evalSSet ir assign n b)
      ↔ ∀ i,
          i < n
          → (evalClosed ir assign a[i]!).asBool = true
          → (evalClosed ir assign b[i]!).asBool = false := by
  rw [CCF.Finset.disjoint_left]
  constructor
  · intro h i hi ha
    have hn := h ((SSet_mem_spec hi).mpr ha)
    rw [SSet_mem_spec hi] at hn
    exact Bool.eq_false_iff.mpr hn
  · intro h i hi hj
    have b := (mem_evalSSet.mp hi).1
    have hc := h i b ((SSet_mem_spec b).mp hi)
    rw [(SSet_mem_spec b).mp hj] at hc
    contradiction

/-! ## Options and conditional values -/

def evalSOptWith {α β : Type} (ir : Ir) (assign : Nat → IrVal)
    (read : Ir → α → β) (o : SOpt α)
    : Option β :=
  if (evalClosed ir assign o.isSome).asBool then
    some (read ir o.val)
  else
    none

def evalSOpt (ir : Ir) (assign : Nat → IrVal) (o : SOpt Tm) : Option Int :=
  if (evalClosed ir assign o.isSome).asBool then
    some (evalClosed ir assign o.val).asInt
  else
    none

theorem eqK_spec {ir : Ir} (wf : IrWF ir) {a : Tm} {x : Int}
    (ha : TmHasSort ir .int a) (assign benv : Nat → IrVal)
    (he : evalTm ir assign benv a = .int x) (k : Int)
    : Builds ir (eqK a k) (Denotes assign benv (.bool (x == k))) := by
  have forward := mk_denotes wf .eq #[a, .int k] .bool #[] (by simp [ha.closed, TmBelow])
    assign benv (.bool (x == k)) (fun _ => by simp [evalOp, he, evalTm, IrVal.eqScalar])
  have backward := mk_denotes wf .eq #[.int k, a] .bool #[] (by simp [ha.closed, TmBelow])
    assign benv (.bool (x == k))
    (fun _ => by
      simp [evalOp, he, evalTm, IrVal.eqScalar, BEq.comm])
  unfold eqK eqT
  cases a with
  | bool _ => cases ha
  | int i =>
      have h : i = x := by simpa [evalTm] using he
      subst i
      by_cases h : x = k
      · subst k
        simpa using Builds.pure wf (Denotes.bool ir assign benv true)
      · simpa [h] using Builds.pure wf (Denotes.bool ir assign benv (x == k))
  | ref id =>
      have h : SmtAst.Atom.ref id ≠ SmtAst.Atom.int k := by simp
      simp only [beq_iff_eq, h, ite_false]
      by_cases hs : Smt.Tm.lt (.int k) (.ref id) = true
      · simpa only [hs, ite_true] using backward
      · simpa [hs] using forward

theorem iteT_nonBool_spec {ir : Ir} (wf : IrWF ir) {c a b : Tm} {s : Srt}
    (hs : s ≠ .bool) (hc : TmClosed ir c) (ha : TmHasSort ir s a) (hb : TmClosed ir b)
    (assign benv : Nat → IrVal)
    : Builds ir (iteT c a b)
        (Denotes assign benv
          (if (evalTm ir assign benv c).asBool then
              evalTm ir assign benv a
            else
              evalTm ir assign benv b)) := by
  cases c with
  | bool c =>
      cases c <;> simp only [iteT, evalTm, IrVal.asBool, Bool.false_eq_true, ite_false, ite_true] <;>
        exact Builds.pure wf ⟨by first | exact ha.closed | exact hb, rfl⟩
  | int _ =>
      apply Builds.pure wf
      simp only [evalTm, IrVal.asBool, Bool.false_eq_true, ite_false]
      exact ⟨hb, rfl⟩
  | ref _ =>
      by_cases h : a = b
      · subst b
        simp only [iteT, beq_self_eq_true, ite_true, ite_self]
        exact Builds.pure wf ⟨ha.closed, rfl⟩
      · have hr
            : (iteT (.ref ‹Nat›) a b).run ir
              = (mk .ite #[.ref ‹Nat›, a, b] s).run ir := by
          simp only [iteT, beq_iff_eq, h, ite_false, run_bind, srtOf_eq ha, hs]
        rw [Builds.congr hr]
        exact mk_denotes wf .ite _ s #[] (by simp [hc, ha.closed, hb]) assign benv _
          (fun _ => by simp [evalOp])

theorem iteT_bool_spec {ir : Ir} (wf : IrWF ir) {c a b : Tm} {z x y : Bool}
    (assign benv : Nat → IrVal) (hc : Denotes assign benv (.bool z) ir c)
    (ha : Denotes assign benv (.bool x) ir a) (hb : Denotes assign benv (.bool y) ir b)
    (hs : TmHasSort ir .bool a) (good : NotInput ir assign benv c)
    : Builds ir (iteT c a b) (Denotes assign benv (.bool (if z then x else y))) := by
  have emit : Builds ir (mk .ite #[c, a, b] .bool)
      (Denotes assign benv (.bool (if z then x else y))) :=
    mk_denotes wf .ite _ .bool #[] (by simp [hc.1, ha.1, hb.1]) assign benv _
      (fun _ => by cases z <;> simp [evalOp, hc.2, ha.2, hb.2, IrVal.asBool])
  have neg := notT_spec wf assign benv hc good
  have negOr : Builds ir (do orL [← notT c, a]) (Denotes assign benv (.bool (!z || x))) := by
    apply neg.bind
    intro mid t wm em ht
    exact or2_spec wm assign benv ht (ha.extends em)
  have negAnd : Builds ir (do andL [← notT c, b]) (Denotes assign benv (.bool (!z && y))) := by
    apply neg.bind
    intro mid t wm em ht
    exact and2_spec wm assign benv ht (hb.extends em)
  cases c with
  | int n => have hz := hc.2; simp [evalTm] at hz
  | bool k =>
      have hz : k = z := by simpa [evalTm] using hc.2
      subst k
      cases z
      · exact Builds.pure wf hb
      · exact Builds.pure wf ha
  | ref j =>
      by_cases same : a = b
      · subst b
        have hxy := IrVal.bool.inj (ha.2.symm.trans hb.2)
        subst y
        simpa only [iteT, beq_self_eq_true, ite_true, ite_self] using Builds.pure wf ha
      · unfold iteT
        simp only [beq_iff_eq, same, ite_false]
        apply Builds.readSort hs
        simp only [ite_true]
        cases a with
        | int n => have hx := ha.2; simp [evalTm] at hx
        | bool k =>
            have hx : k = x := by simpa [evalTm] using ha.2
            subst k
            cases b with
            | int n => have hy := hb.2; simp [evalTm] at hy
            | bool k =>
                have hy : k = y := by simpa [evalTm] using hb.2
                subst k
                cases x <;> cases y <;> simp_all
                · cases z <;> exact Builds.pure wf hc
            | ref k =>
                cases x
                · cases z <;> simpa using negAnd
                · have pos := or2_spec wf assign benv hc hb
                  cases z <;> simpa using pos
        | ref k =>
            cases b with
            | int n => have hy := hb.2; simp [evalTm] at hy
            | bool u =>
                have hy : u = y := by simpa [evalTm] using hb.2
                subst u
                cases y
                · have pos := and2_spec wf assign benv hc ha
                  cases z <;> simpa using pos
                · cases z <;> simpa using negOr
            | ref _ => exact emit

theorem iteT_spec {ir : Ir} (wf : IrWF ir) {c a b : Tm} {s : Srt}
    {z : Bool} {v w : IrVal} (assign benv : Nat → IrVal)
    (hc : Denotes assign benv (.bool z) ir c)
    (ha : Denotes assign benv v ir a) (hb : Denotes assign benv w ir b)
    (hs : TmHasSort ir s a) (hv : v.hasSort s) (hw : w.hasSort s)
    (good : NotInput ir assign benv c)
    : Builds ir (iteT c a b) (Denotes assign benv (if z then v else w)) := by
  by_cases h : s = .bool
  · subst s
    cases v <;> cases w <;> simp only [IrVal.hasSort] at hv hw <;> try contradiction
    apply (iteT_bool_spec wf assign benv hc ha hb hs good).mono
    intro out t _ _ ht
    cases z <;> exact ht
  · apply (iteT_nonBool_spec wf h hc.1 hs hb.1 assign benv).mono
    intro out t _ _ ht
    exact ⟨ht.1, by simpa only [hc.2, ha.2, hb.2, IrVal.asBool] using ht.2⟩

theorem boolInt_spec {ir : Ir} (wf : IrWF ir) {c : Tm} (hc : TmClosed ir c)
    (assign benv : Nat → IrVal)
    : Builds ir (boolInt c)
        (Denotes assign benv
          (.int (if (evalTm ir assign benv c).asBool then 1 else 0))) := by
  have h := iteT_nonBool_spec (s := .int) wf (by intro h; cases h) hc
    (show TmHasSort ir .int (.int 1) from rfl)
    (show TmClosed ir (.int 0) from trivial) assign benv
  refine h.mono ?_
  rintro out t _ _ ⟨ht, he⟩
  refine ⟨ht, he.trans ?_⟩
  split <;> simp [evalTm, *]

theorem mergeTm_nonBool_spec {ir : Ir} (wf : IrWF ir) {c a b : Tm} {s : Srt}
    (hs : s ≠ .bool) (hc : TmClosed ir c) (ha : TmHasSort ir s a) (hb : TmClosed ir b)
    (assign benv : Nat → IrVal)
    : Builds ir (Merge.merge c a b)
        (Denotes assign benv
          (if (evalTm ir assign benv c).asBool then
              evalTm ir assign benv a
            else
              evalTm ir assign benv b)) :=
  iteT_nonBool_spec wf hs hc ha hb assign benv

abbrev mergeTm_bool_spec := @iteT_bool_spec
abbrev mergeTm_spec := @iteT_spec

theorem mergeArray_spec {α β : Type} [Merge α] {ir : Ir} (wf : IrWF ir) (c : Tm)
    (a b : Array α) (ha : a.size = b.size) (chooseA : Bool)
    (denote : Ir → α → β) (valid : Ir → α → Prop)
    (stable
      : ∀ mid out x,
          IrExtends mid out → valid mid x → valid out x ∧ denote out x = denote mid x)
    (step
      : ∀ mid x,
          IrWF mid
          → IrExtends ir mid
          → x ∈ a.zip b
          → Builds mid (Merge.merge c x.1 x.2)
              (fun out t =>
                valid out t ∧ denote out t = denote ir (if chooseA then x.1 else x.2)))
    : Builds ir (Merge.merge c a b)
        fun out ts =>
          (∀ t ∈ ts, valid out t)
          ∧ ts.map (denote out)
            = if chooseA then a.map (denote ir) else b.map (denote ir) := by
  apply (Builds.mapArray wf (a.zip b) (fun (x, y) => Merge.merge c x y)
          (fun out (x : α × α) t =>
            valid out t ∧ denote out t = denote ir (if chooseA then x.1 else x.2))
          (fun _ _ _ t ext ht =>
            let h := stable _ _ t ext ht.1
            ⟨h.1, h.2.trans ht.2⟩) step).mono
  rintro out ts _ _ ⟨hl, hr⟩
  have size : ts.size = a.size := hl.trans (by simp [← ha])
  refine ⟨?_, ?_⟩
  · intro t ht
    obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp ht
    exact (hr i hi).1
  cases chooseA
  · apply Array.ext
    · simp [size, ha]
    · intro i hi hj
      have hit : i < ts.size := by simpa using hi
      have h := (hr i hit).2
      simp only [Bool.false_eq_true, ite_false, Array.getElem_zip] at h
      simpa only [Bool.false_eq_true, ite_false, Array.getElem_map] using h
  · apply Array.ext
    · simp [size]
    · intro i hi hj
      have hit : i < ts.size := by simpa using hi
      have h := (hr i hit).2
      simp only [ite_true, Array.getElem_zip] at h
      simpa only [ite_true, Array.getElem_map] using h

private theorem int_of_hasSort {v : IrVal} (h : v.hasSort .int) : v = .int v.asInt := by
  cases v <;> simp_all [IrVal.hasSort, IrVal.asInt]

theorem SOpt_getD_spec {ir : Ir} (wf : IrWF ir) {o : SOpt Tm} {d : Tm}
    (hc : TmClosed ir o.isSome) (ha : TmHasSort ir .int o.val) (hd : TmClosed ir d)
    (assign : Nat → IrVal) (vh : (evalClosed ir assign o.val).hasSort .int)
    (vd : (evalClosed ir assign d).hasSort .int)
    : Builds ir (o.getD d)
        (Denotes assign (fun _ => .int 0)
          (.int ((evalSOpt ir assign o).getD (evalClosed ir assign d).asInt))) := by
  apply (iteT_nonBool_spec wf (by intro h; cases h) hc ha hd assign
          (fun _ => .int 0)).mono
  intro out t _ _ ht
  refine ⟨ht.1, ht.2.trans ?_⟩
  unfold evalSOpt
  split
  · exact int_of_hasSort vh
  · exact int_of_hasSort vd

theorem SOpt_code_spec {ir : Ir} (wf : IrWF ir) {o : SOpt Tm}
    (hc : TmClosed ir o.isSome) (ha : TmHasSort ir .int o.val)
    (assign : Nat → IrVal) (vh : (evalClosed ir assign o.val).hasSort .int)
    : Builds ir o.code
        (Denotes assign (fun _ => .int 0) (.int ((evalSOpt ir assign o).getD (-1)))) := by
  simpa only [SOpt.code, evalTm, IrVal.asInt]
    using SOpt_getD_spec wf hc ha (d := .int (-1)) trivial assign vh
      (by simp [evalTm, IrVal.hasSort])

theorem SOpt_ofCode_spec {ir : Ir} (wf : IrWF ir) {t : Tm}
    (ht : TmClosed ir t) (assign : Nat → IrVal)
    : Builds ir (SOpt.ofCode t)
        fun out o =>
          evalSOpt out assign o
          = if 0 ≤ (evalClosed ir assign t).asInt then
              some (evalClosed ir assign t).asInt
            else
              none := by
  apply (le_spec wf (a := .int 0) trivial ht assign (fun _ => .int 0)).bind
  intro out present hw ext hp
  apply Builds.pure hw
  change evalSOpt out assign ⟨present, t⟩ = _
  unfold evalSOpt evalClosed
  simp only [hp.2, IrVal.asBool, evalTm.eq_2, IrVal.asInt, decide_eq_true_eq,
    evalTm_extends ext assign (fun _ => .int 0) t ht]
  split <;> rename_i h <;> simp only [h, ite_true, ite_false]

theorem mergeSOptWith_spec {α β : Type} [Merge α] {ir : Ir} (wf : IrWF ir)
    {c : Tm} {a b : SOpt α} (assign : Nat → IrVal) (choose ax bx : Bool)
    (hc : Denotes assign (fun _ => .int 0) (.bool choose) ir c)
    (ha : Denotes assign (fun _ => .int 0) (.bool ax) ir a.isSome)
    (hb : Denotes assign (fun _ => .int 0) (.bool bx) ir b.isSome)
    (hs : TmHasSort ir .bool a.isSome) (ng : NotInput ir assign (fun _ => .int 0) c)
    (read : Ir → α → β)
    (hMerge
      : ∀ mid,
          IrWF mid
          → IrExtends ir mid
          → Builds mid (Merge.merge c a.val b.val)
              (fun out t => read out t = if choose then read ir a.val else read ir b.val))
    : Builds ir (Merge.merge c a b)
        fun out o =>
          evalSOptWith out assign read o
          = if choose then
              evalSOptWith ir assign read a
            else
              evalSOptWith ir assign read b := by
  let benv : Nat → IrVal := fun _ => .int 0
  apply (iteT_bool_spec wf assign benv hc ha hb hs ng).bind
  intro mid present wm ext hp
  apply (hMerge mid wm ext).bind
  intro out t wo eo he
  apply Builds.pure wo
  have hp' : evalClosed out assign present = .bool (if choose then ax else bx) :=
    (hp.extends eo).2
  have ap : evalClosed ir assign a.isSome = .bool ax := ha.2
  have bp : evalClosed ir assign b.isSome = .bool bx := hb.2
  change evalSOptWith out assign read ⟨present, t⟩ = _
  simp only [evalSOptWith, hp', he, ap, bp, IrVal.asBool]
  cases choose <;> rfl

theorem mergeSOpt_spec {ir : Ir} (wf : IrWF ir) {c : Tm} {a b : SOpt Tm}
    (assign : Nat → IrVal) (choose ax bx : Bool)
    (hc : Denotes assign (fun _ => .int 0) (.bool choose) ir c)
    (ha : Denotes assign (fun _ => .int 0) (.bool ax) ir a.isSome)
    (hb : Denotes assign (fun _ => .int 0) (.bool bx) ir b.isSome)
    (hs : TmHasSort ir .bool a.isSome)
    (ht : TmHasSort ir .int a.val) (hv : TmClosed ir b.val)
    (ng : NotInput ir assign (fun _ => .int 0) c)
    : Builds ir (Merge.merge c a b)
        fun out opt =>
          evalSOpt out assign opt
          = if choose then evalSOpt ir assign a else evalSOpt ir assign b := by
  let benv : Nat → IrVal := fun _ => .int 0
  apply mergeSOptWith_spec wf assign choose ax bx hc ha hb hs ng
    (fun st t => (evalClosed st assign t).asInt)
  intro mid wm ext
  have h := iteT_nonBool_spec wm (by intro h; cases h) (hc.extends ext).1 (ht.extends ext)
    (hv.mono ext.1) assign benv
  apply h.mono
  intro out t _ _ he
  have cp : evalTm mid assign benv c = .bool choose := (hc.extends ext).2
  change (evalTm out assign benv t).asInt =
    if choose then (evalTm ir assign benv a.val).asInt else (evalTm ir assign benv b.val).asInt
  rw [he.2, cp, evalTm_extends ext assign benv _ ht.closed, evalTm_extends ext assign benv _ hv]
  cases choose <;> rfl

/-! ## Offset lists -/

def evalSList (ir : Ir) (assign : Nat → IrVal) (l : SList) : List (Array IrVal) :=
  (List.range (evalClosed ir assign l.len).asInt.toNat).map
    fun i =>
      l.arrs.map
        fun a =>
          (evalClosed ir assign a).apply
            ((evalClosed ir assign l.off).asInt + Int.ofNat i)

theorem evalSList_length (ir : Ir) (assign : Nat → IrVal) (l : SList)
    : (evalSList ir assign l).length = (evalClosed ir assign l.len).asInt.toNat := by
  simp [evalSList]

theorem evalSList_extends {a b : Ir} (ext : IrExtends a b) (assign : Nat → IrVal)
    (l : SList) (hl : TmClosed a l.len) (ho : TmClosed a l.off)
    (ha : ∀ t ∈ l.arrs, TmClosed a t)
    : evalSList b assign l = evalSList a assign l := by
  have hl' : evalClosed b assign l.len = evalClosed a assign l.len :=
    evalTm_extends ext assign (fun _ => .int 0) _ hl
  have ho' : evalClosed b assign l.off = evalClosed a assign l.off :=
    evalTm_extends ext assign (fun _ => .int 0) _ ho
  unfold evalSList
  rw [hl', ho']
  apply List.map_congr_left
  intro i _
  apply Array.map_congr_left
  intro t ht
  have h : evalClosed b assign t = evalClosed a assign t :=
    evalTm_extends ext assign (fun _ => .int 0) _ (ha t ht)
  rw [h]

theorem mergeSList_spec {ir : Ir} (wf : IrWF ir) {c : Tm} (a b : SList)
    (assign : Nat → IrVal) (choose : Bool)
    (hc : Denotes assign (fun _ => .int 0) (.bool choose) ir c)
    (ao : TmHasSort ir .int a.off) (al : TmHasSort ir .int a.len)
    (bo : TmClosed ir b.off) (bl : TmClosed ir b.len)
    (ha : ∀ t ∈ a.arrs, ∃ s, TmHasSort ir (.arr s) t)
    (hb : ∀ t ∈ b.arrs, TmClosed ir t) (width : a.arrs.size = b.arrs.size)
    : Builds ir (Merge.merge c a b)
        fun out s =>
          evalSList out assign s
          = if choose then evalSList ir assign a else evalSList ir assign b := by
  let benv : Nat → IrVal := fun _ => .int 0
  have mkArrays := mergeArray_spec wf c a.arrs b.arrs width choose
    (fun st t => evalClosed st assign t) TmClosed
    (fun mid out t ext ht => ⟨ht.mono ext.1, evalTm_extends ext assign benv t ht⟩)
  have arrays : Builds ir (Merge.merge c a.arrs b.arrs) fun out ts =>
      (∀ t ∈ ts, TmClosed out t) ∧
        ts.map (evalClosed out assign) = if choose then a.arrs.map (evalClosed ir assign)
          else b.arrs.map (evalClosed ir assign) := by
    apply mkArrays
    intro mid pair wm em hm
    have mem : pair.1 ∈ a.arrs ∧ pair.2 ∈ b.arrs := by
      obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp hm
      simp only [Array.getElem_zip]
      exact ⟨Array.getElem_mem _, Array.getElem_mem _⟩
    obtain ⟨s, hs⟩ := ha pair.1 mem.1
    have h := iteT_nonBool_spec wm (by intro h; cases h) (hc.extends em).1
      (hs.extends em) ((hb pair.2 mem.2).mono em.1) assign benv
    apply h.mono
    intro out y _ _ hy
    refine ⟨hy.1, ?_⟩
    change evalTm out assign benv y = _
    rw [hy.2, (hc.extends em).2, evalTm_extends em assign benv _ hs.closed,
      evalTm_extends em assign benv _ (hb pair.2 mem.2)]
    cases choose <;> rfl
  apply arrays.bind
  rintro mid arrs wm em ⟨hac, haev⟩
  apply (iteT_nonBool_spec wm (by intro h; cases h) (hc.extends em).1
          (ao.extends em) (bo.mono em.1) assign benv).bind
  intro out off wo eo hoff
  let midExt := em.trans eo
  apply (iteT_nonBool_spec wo (by intro h; cases h) (hc.extends midExt).1
          (al.extends midExt) (bl.mono midExt.1) assign benv).bind
  intro fin len wfin efin hlen
  apply Builds.pure wfin
  change evalSList fin assign ⟨arrs, off, len⟩ = _
  have offEval : evalClosed fin assign off =
      (if choose then evalClosed ir assign a.off else evalClosed ir assign b.off) := by
    change evalTm fin assign benv off = _
    rw [(hoff.extends efin).2, (hc.extends em).2,
      evalTm_extends em assign benv _ ao.closed, evalTm_extends em assign benv _ bo]
    rfl
  have lenEval : evalClosed fin assign len =
      (if choose then evalClosed ir assign a.len else evalClosed ir assign b.len) := by
    change evalTm fin assign benv len = _
    rw [hlen.2, (hc.extends midExt).2, evalTm_extends midExt assign benv _ al.closed,
      evalTm_extends midExt assign benv _ bl]
    rfl
  have arrEval : arrs.map (evalClosed fin assign) = arrs.map (evalClosed mid assign) :=
    Array.map_congr_left fun t ht => evalTm_extends (eo.trans efin) assign benv t (hac t ht)
  change List.map (fun i => arrs.map (fun t =>
    (evalClosed fin assign t).apply ((evalClosed fin assign off).asInt + Int.ofNat i))) _ = _
  rw [show (List.range (evalClosed fin assign len).asInt.toNat) =
    List.range (if choose then (evalClosed ir assign a.len).asInt.toNat
      else (evalClosed ir assign b.len).asInt.toNat) by cases choose <;> simp [lenEval]]
  simp only [offEval]
  cases choose
  · simp only [Bool.false_eq_true, ite_false, evalSList]
    apply List.map_congr_left
    intro i _
    let f := fun t : IrVal => t.apply ((evalClosed ir assign b.off).asInt + Int.ofNat i)
    change (arrs.map (f ∘ evalClosed fin assign)) = (b.arrs.map (f ∘ evalClosed ir assign))
    rw [← Array.map_map, ← Array.map_map, arrEval, haev]
    rfl
  · simp only [ite_true, evalSList]
    apply List.map_congr_left
    intro i _
    let f := fun t : IrVal => t.apply ((evalClosed ir assign a.off).asInt + Int.ofNat i)
    change (arrs.map (f ∘ evalClosed fin assign)) = (a.arrs.map (f ∘ evalClosed ir assign))
    rw [← Array.map_map, ← Array.map_map, arrEval, haev]
    rfl

theorem evalSList_getElem (ir : Ir) (assign : Nat → IrVal) (l : SList) (i : Nat)
    (hi : i < (evalSList ir assign l).length)
    : (evalSList ir assign l)[i]
      = l.arrs.map
          (fun a =>
            (evalClosed ir assign a).apply
              ((evalClosed ir assign l.off).asInt + Int.ofNat i)) := by
  simp [evalSList]

private theorem SList_get_full {ir : Ir} (wf : IrWF ir) {l : SList} {i : Tm}
    (off : Int) (idx : Nat) (assign : Nat → IrVal)
    (ho : Denotes assign (fun _ => .int 0) (.int off) ir l.off)
    (hi : Denotes assign (fun _ => .int 0) (.int idx) ir i)
    (ha : ∀ t ∈ l.arrs, ∃ s, TmHasSort ir (.arr s) t)
    (hlen : idx < (evalSList ir assign l).length)
    : Builds ir (l.get i)
        fun out ts =>
          ts.map (evalClosed out assign) = (evalSList ir assign l)[idx]
          ∧ ts.size = l.arrs.size
          ∧ ∀ t ∈ ts, TmClosed out t := by
  apply (addT_spec wf assign (fun _ => .int 0) ho hi).bind
  intro mid k wm em hk
  let rel (out : Ir) (t u : Tm) :=
    Denotes assign (fun _ => .int 0) ((evalClosed ir assign t).apply (off + idx)) out u
  have hg (out : Ir) (a : Tm) (wo : IrWF out) (eo : IrExtends mid out) (ma : a ∈ l.arrs) :
      Builds out (select a k) (rel · a) := by
    obtain ⟨s, hs⟩ := ha a ma
    have h := select_spec wo (hs.extends (em.trans eo)) (hk.extends eo).1 assign (fun _ => .int 0)
    apply h.mono
    intro fin u _ _ h
    unfold rel evalClosed
    simpa only [(hk.extends eo).2, evalTm_extends (em.trans eo) assign (fun _ => .int 0) a hs.closed,
      IrVal.asInt] using h.2
  apply (Builds.mapArray wm l.arrs (select · k) rel (fun _ _ _ _ ext ht => ht.extends ext)
          hg).mono
  rintro out ts _ _ ⟨hs, hp⟩
  refine ⟨?rows, hs, ?closed⟩
  case closed =>
    intro t ht
    obtain ⟨j, hj, rfl⟩ := Array.mem_iff_getElem.mp ht
    exact (hp j hj).1
  rw [evalSList_getElem _ _ _ _ hlen]
  apply Array.ext
  · simp [hs]
  · intro j hj hj'
    have rel := (hp j (by simpa using hj)).2
    have haveOff : (evalClosed ir assign l.off).asInt = off := congrArg IrVal.asInt ho.2
    rw [Array.getElem_map, Array.getElem_map]
    simpa only [haveOff, evalClosed, Int.ofNat_eq_natCast] using rel

theorem SList_get_spec {ir : Ir} (wf : IrWF ir) {l : SList} {i : Tm}
    (off : Int) (idx : Nat) (assign : Nat → IrVal)
    (ho : Denotes assign (fun _ => .int 0) (.int off) ir l.off)
    (hi : Denotes assign (fun _ => .int 0) (.int idx) ir i)
    (ha : ∀ t ∈ l.arrs, ∃ s, TmHasSort ir (.arr s) t)
    (hlen : idx < (evalSList ir assign l).length)
    : Builds ir (l.get i)
        fun out ts =>
          ts.map (evalClosed out assign) = (evalSList ir assign l)[idx] :=
  (SList_get_full wf off idx assign ho hi ha hlen).mono (fun _ _ _ _ h => h.1)

theorem SList_getF_spec {ir : Ir} (wf : IrWF ir) {l : SList} {i : Tm}
    (off : Int) (idx : Nat) (assign : Nat → IrVal) (f : Nat) (hf : f < l.arrs.size)
    (ho : Denotes assign (fun _ => .int 0) (.int off) ir l.off)
    (hi : Denotes assign (fun _ => .int 0) (.int idx) ir i)
    (ha : ∃ s, TmHasSort ir (.arr s) l.arrs[f])
    (hlen : idx < (evalSList ir assign l).length)
    : Builds ir (l.getF i f)
        (Denotes assign (fun _ => .int 0) ((evalSList ir assign l)[idx])[f]!) := by
  apply (addT_spec wf assign (fun _ => .int 0) ho hi).bind
  intro mid k wm em hk
  obtain ⟨s, hs⟩ := ha
  have step := select_spec wm (hs.extends em) hk.1 assign (fun _ => .int 0)
  have hprogram : (select l.arrs[f]! k).run mid = (select l.arrs[f] k).run mid := by
    rw [getElem!_pos l.arrs f hf]
  change Builds mid (select l.arrs[f]! k) _
  rw [Builds.congr hprogram]
  apply step.mono
  intro out t _ _ ht
  have offEq : (evalClosed ir assign l.off).asInt = off := congrArg IrVal.asInt ho.2
  rw [evalSList_getElem _ _ _ _ hlen]
  have hg (index : Int) :
      ((l.arrs.map fun a => (evalClosed ir assign a).apply index)[f]!) =
        (evalClosed ir assign l.arrs[f]).apply index := by
    rw [getElem!_pos (l.arrs.map fun a => (evalClosed ir assign a).apply index) f
      (by simpa using hf), Array.getElem_map]
  rw [hg, offEq]
  unfold evalClosed
  simpa only [hk.2, IrVal.asInt, Int.ofNat_eq_natCast,
    evalTm_extends em assign (fun _ => .int 0) l.arrs[f] hs.closed]
    using ht.2

theorem SList_take_spec {ir : Ir} (wf : IrWF ir) {l : SList} {n : Tm}
    (len amount : Nat) (assign : Nat → IrVal)
    (hl : Denotes assign (fun _ => .int 0) (.int len) ir l.len)
    (hn : Denotes assign (fun _ => .int 0) (.int amount) ir n)
    (ho : TmClosed ir l.off) (ha : ∀ t ∈ l.arrs, TmClosed ir t)
    : Builds ir (l.take n)
        (fun out s => evalSList out assign s = (evalSList ir assign l).take amount) := by
  apply (minT_spec wf assign (fun _ => .int 0) hn hl).bind
  intro out len' hw ext hlen
  apply Builds.pure hw
  change evalSList out assign { l with len := len' } = _
  have hmin : (min (amount : Int) (len : Int)).toNat = min amount len := by
    rw [Int.min_def, Nat.min_def]
    split <;> split <;> omega
  simp only [evalSList, hlen.2, hl.2, IrVal.asInt, Int.toNat_natCast, hmin, ← List.map_take,
    List.take_range, evalTm_extends ext assign (fun _ => .int 0) l.off ho]
  apply List.map_congr_left
  intro i _
  apply Array.map_congr_left
  intro t ht
  unfold evalClosed
  rw [evalTm_extends ext assign (fun _ => .int 0) t (ha t ht)]

theorem SList_drop_spec {ir : Ir} (wf : IrWF ir) {l : SList} {n : Tm}
    (len amount : Nat) (off : Int) (assign : Nat → IrVal)
    (hl : Denotes assign (fun _ => .int 0) (.int len) ir l.len)
    (hn : Denotes assign (fun _ => .int 0) (.int amount) ir n)
    (ho : Denotes assign (fun _ => .int 0) (.int off) ir l.off)
    (ha : ∀ t ∈ l.arrs, TmClosed ir t)
    : Builds ir (l.drop n)
        (fun out s => evalSList out assign s = (evalSList ir assign l).drop amount) := by
  apply (minT_spec wf assign (fun _ => .int 0) hn hl).bind
  intro mid m wfm exm hm
  apply (addT_spec wfm assign (fun _ => .int 0) (ho.extends exm) hm).bind
  intro out off' wfo exo hoff
  let midExt := exm.trans exo
  apply (subT_spec wfo assign (fun _ => .int 0) (hl.extends midExt) (hm.extends exo)).bind
  intro fin len' wff exf hlen
  let ext := midExt.trans exf
  apply Builds.pure wff
  change evalSList fin assign { l with off := off', len := len' } = _
  have hlen' : (evalClosed fin assign len').asInt.toNat = len - amount := by
    unfold evalClosed
    rw [hlen.2]
    simp only [IrVal.asInt, Int.min_def]
    split <;> omega
  have hoff' : (evalClosed fin assign off').asInt =
      off + min (amount : Int) (len : Int) := by
    unfold evalClosed
    rw [(hoff.extends exf).2]
    rfl
  apply List.ext_getElem
  · rw [evalSList_length, List.length_drop, evalSList_length]
    change (evalClosed fin assign len').asInt.toNat = (evalClosed ir assign l.len).asInt.toNat - amount
    rw [hlen']
    simp only [hl.2, IrVal.asInt, Int.toNat_natCast]
  · intro j hj hj'
    have hji : j < len - amount := by simpa [evalSList_length, hlen'] using hj
    rw [evalSList_getElem _ _ _ _ hj, List.getElem_drop, evalSList_getElem]
    simp only [hoff']
    have offOrig : (evalClosed ir assign l.off).asInt = off := by
      exact congrArg IrVal.asInt ho.2
    rw [offOrig]
    have idx : off + min (amount : Int) (len : Int) + Int.ofNat j =
        off + Int.ofNat (amount + j) := by
      change off + min (amount : Int) (len : Int) + (j : Int) = off + ((amount + j : Nat) : Int)
      rw [Int.min_def, ite_eq_left (by omega)]
      omega
    rw [idx]
    apply Array.map_congr_left
    intro t ht
    unfold evalClosed
    rw [evalTm_extends ext assign (fun _ => .int 0) t (ha t ht)]

theorem SList_isEmpty_spec {ir : Ir} (wf : IrWF ir) {l : SList} (len : Nat)
    (assign : Nat → IrVal) (hs : TmHasSort ir .int l.len)
    (he : evalClosed ir assign l.len = .int len)
    : Builds ir l.isEmpty
        (Denotes assign (fun _ => .int 0) (.bool (evalSList ir assign l).isEmpty)) := by
  apply (eqK_spec wf hs assign (fun _ => .int 0) he 0).mono
  intro out t _ _ ht
  have h : (evalSList ir assign l).isEmpty = ((len : Int) == 0) := by
    rw [Bool.eq_iff_iff, List.isEmpty_iff_length_eq_zero, evalSList_length]
    simp only [he, IrVal.asInt, Int.toNat_natCast, beq_iff_eq, Int.natCast_eq_zero]
  rwa [h]

private theorem SList_pushIf_full {ir : Ir} (wf : IrWF ir) {l : SList} {c : Tm}
    (r : Array Tm) (len : Nat) (off : Int) (choose : Bool) (assign : Nat → IrVal)
    (hl : Denotes assign (fun _ => .int 0) (.int len) ir l.len)
    (ho : Denotes assign (fun _ => .int 0) (.int off) ir l.off)
    (hc : Denotes assign (fun _ => .int 0) (.bool choose) ir c)
    (aes : ∀ t ∈ l.arrs, TmClosed ir t) (res : ∀ t ∈ r, TmClosed ir t)
    (width : l.arrs.size = r.size)
    : Builds ir (l.pushIf c r)
        (fun out s =>
          (evalSList out assign s
            = if choose then
                (evalSList ir assign l).concat (r.map (evalClosed ir assign))
              else
                evalSList ir assign l)
          ∧ Denotes assign (fun _ => .int 0)
              (.int (len + (if choose then 1 else 0) : Nat)) out s.len
          ∧ Denotes assign (fun _ => .int 0) (.int off) out s.off
          ∧ s.arrs.size = l.arrs.size
          ∧ ∀ t ∈ s.arrs, TmClosed out t) := by
  let ev (st : Ir) := evalClosed st assign
  let benv : Nat → IrVal := fun _ => .int 0
  let update (a v : Tm) (k : Int) :=
    if k = off + (len : Int) then ev ir v else (ev ir a).apply k
  apply (addT_spec wf assign benv ho hl).bind
  intro mid k wm em hk
  let rel (out : Ir) (x : Tm × Tm) (t : Tm) :=
    Denotes assign benv (.arr (update x.1 x.2)) out t
  have generated (st : Ir) (x : Tm × Tm) (ws : IrWF st) (es : IrExtends mid st)
      (hm : x ∈ l.arrs.zip r) : Builds st (store x.1 k x.2) (rel · x) := by
    obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp hm
    simp only [Array.getElem_zip]
    have hia : i < l.arrs.size := by simpa [← width] using hi
    have hir : i < r.size := width ▸ hia
    have ha := aes l.arrs[i] (Array.getElem_mem _)
    have hv := res r[i] (Array.getElem_mem _)
    let e := em.trans es
    have ht := hk.extends es
    have g := store_denotes ws (ha.mono e.1) ht.1 (hv.mono e.1) assign benv
    simpa only [rel, update, ev, ht.2, IrVal.asInt, evalClosed,
      evalTm_extends e assign benv _ ha, evalTm_extends e assign benv _ hv] using g
  apply (Builds.mapArray wm (l.arrs.zip r) (fun (a, v) => store a k v) rel
    (fun _ _ _ _ ext ht => ht.extends ext) generated).bind
  rintro st arrs ws es ⟨hs, hrel⟩
  have fromOrig := em.trans es
  apply (boolInt_spec ws (hc.extends fromOrig).1 assign benv).bind
  intro out bit wo eo hbit
  have hbit' : Denotes assign benv (.int (if choose then 1 else 0)) out bit := by
    have hcond : evalTm st assign benv c = .bool choose := (hc.extends fromOrig).2
    simpa only [hcond, IrVal.asBool] using hbit
  apply (addT_spec wo assign benv (hl.extends (fromOrig.trans eo)) hbit').bind
  intro fin newLen wf' ef hn
  apply Builds.pure wf'
  let s : SList := { l with arrs, len := newLen }
  have size : arrs.size = l.arrs.size := hs.trans (by simp [← width])
  have ofst := ho.extends (((fromOrig.trans eo).trans ef))
  refine ⟨?rows, ?length, ofst, size, ?closed⟩
  case length => cases choose <;> simpa [Int.natCast_succ] using hn
  case closed =>
    intro t ht
    obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp ht
    exact ((hrel i hi).extends (eo.trans ef)).1
  change evalSList fin assign s = _
  have lengthOrig : (evalSList ir assign l).length = len := by
    rw [evalSList_length]
    have h : ev ir l.len = .int len := hl.2
    simp only [h, ev, IrVal.asInt, Int.toNat_natCast]
  have lengthNew : (evalSList fin assign s).length = len + (if choose then 1 else 0) := by
    rw [evalSList_length]
    change (ev fin newLen).asInt.toNat = _
    have h : ev fin newLen = .int ((len : Int) + if choose then 1 else 0) := hn.2
    rw [h]
    cases choose <;> simp [IrVal.asInt] <;> omega
  have offNew : (evalClosed fin assign s.off).asInt = off :=
    congrArg IrVal.asInt (ho.extends (((fromOrig.trans eo).trans ef))).2
  have offOrig : (evalClosed ir assign l.off).asInt = off := congrArg IrVal.asInt ho.2
  have row (j : Nat) (hj : j < (evalSList fin assign s).length) :
      (evalSList fin assign s)[j] =
        if j = len then r.map (ev ir)
        else l.arrs.map (fun a => (ev ir a).apply (off + Int.ofNat j)) := by
    rw [evalSList_getElem _ _ _ _ hj]
    have hoff : off + Int.ofNat j = off + (len : Int) ↔ j = len := by
      change off + (j : Int) = off + (len : Int) ↔ j = len
      omega
    have values (i : Nat) (hi : i < arrs.size) :
        (ev fin arrs[i]).apply (off + Int.ofNat j) =
          if j = len then ev ir (r[i]'((size.trans width) ▸ hi))
          else (ev ir (l.arrs[i]'(size ▸ hi))).apply (off + Int.ofNat j) := by
      have h := (hrel i hi).extends (eo.trans ef)
      have he : ev fin arrs[i] = _ := h.2
      simp only [he, IrVal.apply, update, Array.getElem_zip, hoff]
    by_cases hjn : j = len
    · simp only [hjn, ite_true]
      apply Array.ext
      · simp [s, size, width]
      · intro i hi _
        rw [Array.getElem_map, Array.getElem_map]
        simpa only [offNew, hjn, ite_true, s, ev] using values i (by simpa [s] using hi)
    · simp only [ite_eq_right hjn]
      apply Array.ext
      · simp [s, size]
      · intro i hi _
        rw [Array.getElem_map, Array.getElem_map]
        simpa only [offNew, ite_eq_right hjn, s, ev] using values i (by simpa [s] using hi)
  have old (j : Nat) (hj : j < (evalSList ir assign l).length) :
      (evalSList ir assign l)[j] = l.arrs.map (fun a => (ev ir a).apply (off + Int.ofNat j)) := by
    rw [evalSList_getElem _ _ _ _ hj]
    simp only [ev, offOrig]
  cases choose
  · apply List.ext_getElem
    · simpa only [Bool.false_eq_true, ite_false, Nat.add_zero, lengthOrig] using lengthNew
    · intro j hj hj'
      simp only [Bool.false_eq_true, ite_false] at hj' ⊢
      rw [row j hj, old j hj', ite_eq_right (by rw [lengthOrig] at hj'; omega)]
  · simp only [ite_true, List.concat_eq_append]
    apply List.ext_getElem
    · simpa only [List.length_append, List.length_cons, List.length_nil, lengthOrig, ite_true] using lengthNew
    · intro j hj hj'
      by_cases hlt : j < len
      · have hb : j < (evalSList ir assign l).length := by simpa only [lengthOrig] using hlt
        rw [List.getElem_append_left hb, old j hb, row j hj, ite_eq_right (Nat.ne_of_lt hlt)]
      · have heq : j = len := by rw [lengthNew] at hj; simp at hj; omega
        subst j
        rw [row _ hj, ite_eq_left rfl, List.getElem_append_right (by rw [lengthOrig]; exact Nat.le_refl _)]
        simp only [lengthOrig, Nat.sub_self, List.getElem_cons_zero]
        rfl

theorem SList_pushIf_spec {ir : Ir} (wf : IrWF ir) {l : SList} {c : Tm} (r : Array Tm)
    (len : Nat) (off : Int) (choose : Bool) (assign : Nat → IrVal)
    (hl : Denotes assign (fun _ => .int 0) (.int len) ir l.len)
    (ho : Denotes assign (fun _ => .int 0) (.int off) ir l.off)
    (hc : Denotes assign (fun _ => .int 0) (.bool choose) ir c)
    (aes : ∀ t ∈ l.arrs, TmClosed ir t) (res : ∀ t ∈ r, TmClosed ir t)
    (width : l.arrs.size = r.size)
    : Builds ir (l.pushIf c r)
        (fun out s =>
          evalSList out assign s
          = if choose then
              (evalSList ir assign l).concat (r.map (evalClosed ir assign))
            else
              evalSList ir assign l) :=
  (SList_pushIf_full wf r len off choose assign hl ho hc aes res width).mono
    (fun _ _ _ _ h => h.1)

theorem SList_push_spec {ir : Ir} (wf : IrWF ir) {l : SList} (r : Array Tm)
    (len : Nat) (off : Int) (assign : Nat → IrVal)
    (hl : Denotes assign (fun _ => .int 0) (.int len) ir l.len)
    (ho : Denotes assign (fun _ => .int 0) (.int off) ir l.off)
    (aes : ∀ t ∈ l.arrs, TmClosed ir t) (res : ∀ t ∈ r, TmClosed ir t)
    (width : l.arrs.size = r.size)
    : Builds ir (l.push r)
        (fun out s =>
          evalSList out assign s
          = (evalSList ir assign l).concat (r.map (evalClosed ir assign))) :=
  SList_pushIf_spec wf r len off true assign hl ho (Denotes.bool ir assign _ true) aes res
    width

theorem SList_append_empty_spec {ir : Ir} (wf : IrWF ir) {a b : SList}
    (h : b.len = .int 0) (assign : Nat → IrVal)
    : Builds ir (a.append b)
        fun out s =>
          evalSList out assign s = evalSList ir assign a ++ evalSList ir assign b := by
  have hr : (a.append b).run ir = (pure a : GM SList).run ir := by simp [SList.append, h]
  rw [Builds.congr hr]
  apply Builds.pure wf
  simp [evalSList, h, evalTm, IrVal.asInt]

theorem SList_append_small_spec {ir : Ir} (wf : IrWF ir) {a b : SList}
    (assign : Nat → IrVal) (lenA lenB : Nat) (offA offB : Int)
    (small : 0 < lenB ∧ lenB ≤ 8) (literal : b.len = .int lenB)
    (na : Denotes assign (fun _ => .int 0) (.int lenA) ir a.len)
    (oa : Denotes assign (fun _ => .int 0) (.int offA) ir a.off)
    (ob : Denotes assign (fun _ => .int 0) (.int offB) ir b.off)
    (as : ∀ t ∈ a.arrs, TmClosed ir t)
    (bs : ∀ t ∈ b.arrs, ∃ s, TmHasSort ir (.arr s) t) (width : a.arrs.size = b.arrs.size)
    : Builds ir (a.append b)
        fun out s =>
          evalSList out assign s = evalSList ir assign a ++ evalSList ir assign b := by
  let benv : Nat → IrVal := fun _ => .int 0
  let x := evalSList ir assign a
  let y := evalSList ir assign b
  let body (i : Nat) (cur : SList) : GM (ForInStep SList) := do
    let row ← b.get (.int i)
    return .yield (← cur.push row)
  let inv (n : Nat) (mid : Ir) (cur : SList) :=
    evalSList mid assign cur = x ++ y.take n ∧
      Denotes assign benv (.int (lenA + n : Nat)) mid cur.len ∧
      Denotes assign benv (.int offA) mid cur.off ∧
      cur.arrs.size = a.arrs.size ∧ ∀ t ∈ cur.arrs, TmClosed mid t
  have hl : y.length = lenB := by
    change (evalSList ir assign b).length = _
    rw [evalSList_length, literal]
    simp [evalTm, IrVal.asInt]
  have bc : ∀ t ∈ b.arrs, TmClosed ir t := fun t ht => (bs t ht).choose_spec.closed
  have bn : TmClosed ir b.len := by rw [literal]; trivial
  have init : inv 0 ir a := by
    refine ⟨by simp [x], ?_, oa, rfl, as⟩
    simpa only [Nat.add_zero] using na
  have step (i : Nat) (h : i ∈ List.range' 0 lenB) (cur : SList) (mid : Ir)
      (wm : IrWF mid) (em : IrExtends ir mid) (hv : inv i mid cur) :
      Builds mid (body i cur) fun out r => ∃ c, r = .yield c ∧ inv (i + 1) out c := by
    have hi : i < y.length := by
      rw [hl]
      simpa only [← List.range_eq_range', List.mem_range] using h
    have ey := evalSList_extends em assign b bn ob.1 bc
    have bh : i < (evalSList mid assign b).length := by simpa only [ey] using hi
    apply (SList_get_full wm offB i assign (ob.extends em) (Denotes.int mid assign benv i)
      (fun t ht => let ⟨s, hs⟩ := bs t ht; ⟨s, hs.extends em⟩) bh).bind
    rintro out row wo eo ⟨rowEval, rowSize, rowClosed⟩
    obtain ⟨old, hlen, hoff, ha, hac⟩ := hv
    have curWidth : cur.arrs.size = row.size := ha.trans (width.trans rowSize.symm)
    apply (SList_pushIf_full wo row (lenA + i) offA true assign (hlen.extends eo)
            (hoff.extends eo) (Denotes.bool out assign benv true)
            (fun t ht => (hac t ht).mono eo.1) rowClosed curWidth).bind
    rintro fin result wfin _ ⟨ev, nl, of, cols, hc⟩
    apply Builds.pure wfin
    refine ⟨result, rfl, ?_, ?_, of, cols.trans ha, hc⟩
    · have orig := evalSList_extends eo assign cur hlen.1 hoff.1 hac
      have cells : row.map (evalClosed out assign) = y[i] := by
        simpa only [ey, y] using rowEval
      change evalSList fin assign result = _
      simp only [ite_true] at ev
      rw [ev, orig, old, cells, List.take_succ_eq_append_getElem hi, List.concat_eq_append,
        List.append_assoc]
    · simpa only [ite_true, Nat.add_assoc] using nl
  have loop := Builds.forRange inv 0 lenB (fun i _ => body i) ir a wf init step
  have buildRun : (a.append b).run ir =
      (forIn' (List.range' 0 lenB) a (fun i _ => body i)).run ir := by
    unfold SList.append
    rw [literal]
    split
    · rename_i h
      have bad := SmtAst.Atom.int.inj h
      omega
    · rename_i m nz h
      have hm := SmtAst.Atom.int.inj h
      subst m
      have bound : (lenB : Int) ≤ 8 := by omega
      simp [small.1, bound, Std.Legacy.Range.forIn_eq_forIn_range', body]
    · rename_i h
      exact False.elim (h lenB rfl)
  rw [Builds.congr buildRun]
  apply loop.mono
  intro out s _ _ ht
  change evalSList out assign s = x ++ y
  have h := ht.1
  have take : y.take lenB = y := by rw [← hl, List.take_length]
  simpa only [Nat.zero_add, take] using h

theorem SList_append_lambda_spec {ir : Ir} (wf : IrWF ir) {a b : SList}
    (assign : Nat → IrVal) (lenA lenB : Nat) (offA offB : Int)
    (usesLam : ∀ m, b.len = .int m → m ≠ 0 ∧ ¬(0 < m ∧ m ≤ 8))
    (na : Denotes assign (fun _ => .int 0) (.int lenA) ir a.len)
    (nb : Denotes assign (fun _ => .int 0) (.int lenB) ir b.len)
    (oa : Denotes assign (fun _ => .int 0) (.int offA) ir a.off)
    (ob : Denotes assign (fun _ => .int 0) (.int offB) ir b.off)
    (as : ∀ t ∈ a.arrs, ∃ s, TmHasSort ir (.arr s) t)
    (width : a.arrs.size = b.arrs.size)
    (hbody
      : ∀ (mid : Ir) (x y endA : Tm),
          IrWF mid
          → IrExtends ir mid
          → (x, y) ∈ a.arrs.zip b.arrs
          → Denotes assign (fun _ => .int 0) (.int (offA + lenA)) mid endA
          → Builds mid
              (binders #[.int]
                fun vs => do
                  let k := vs[0]!
                  let t ←
                    iteT (← lt k endA) (← select x k)
                      (← select y (← addT (← subT k endA) b.off))
                  return (k, t))
              (fun out (k, t) =>
                TmClosed out k
                ∧ TmClosed out t
                ∧ ∀ i : Int,
                    evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int i)) t
                    = if i < offA + lenA then
                        (evalClosed ir assign x).apply i
                      else
                        (evalClosed ir assign y).apply (i - (offA + lenA) + offB)))
    : Builds ir (a.append b)
        fun out s =>
          evalSList out assign s = evalSList ir assign a ++ evalSList ir assign b := by
  let benv : Nat → IrVal := fun _ => .int 0
  let cell (endA : Tm) (pair : Tm × Tm) : GM Tm := do
    let s ← srtOf pair.1
    lam s.elem fun k =>
      do iteT (← lt k endA) (← select pair.1 k) (← select pair.2 (← addT (← subT k endA) b.off))
  let program : GM SList := do
    let endA ← addT a.off a.len
    let arrs ← (a.arrs.zip b.arrs).mapM (cell endA)
    return { arrs, off := a.off, len := ← addT a.len b.len }
  have hr : (a.append b).run ir = program.run ir := by
    unfold SList.append
    split
    · rename_i h
      exact False.elim ((usesLam 0 h).1 rfl)
    · rename_i m nz h
      have hd := (usesLam m h).2
      simp only [Bool.and_eq_true, decide_eq_true_eq, ite_eq_right hd]
      rfl
    · rfl
  rw [Builds.congr hr]
  apply (addT_spec wf assign benv oa na).bind
  intro mid endA wm em he
  let v (pair : Tm × Tm) : Int → IrVal := fun i =>
    if i < offA + lenA then (evalClosed ir assign pair.1).apply i
    else (evalClosed ir assign pair.2).apply (i - (offA + lenA) + offB)
  let post (st : Ir) (pair : Tm × Tm) (t : Tm) := Denotes assign benv (.arr (v pair)) st t
  have lamStep (st : Ir) (pair : Tm × Tm) (ws : IrWF st) (es : IrExtends mid st)
      (hm : pair ∈ a.arrs.zip b.arrs) : Builds st (cell endA pair) (post · pair) := by
    have mem : pair.1 ∈ a.arrs := by
      obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp hm
      simp only [Array.getElem_zip]
      exact Array.getElem_mem _
    obtain ⟨s, hs⟩ := as pair.1 mem
    apply Builds.readSort (hs.extends (em.trans es))
    exact lam_spec s _ assign benv (v pair) (hbody st _ _ _ ws (em.trans es) hm (he.extends es))
  apply (Builds.mapArray wm (a.arrs.zip b.arrs) (cell endA) post
    (fun _ _ _ _ ext ht => ht.extends ext) lamStep).bind
  rintro out arrs wo eo ⟨size, hrow⟩
  let totalExt := em.trans eo
  apply (addT_spec wo assign benv (na.extends totalExt) (nb.extends totalExt)).bind
  intro fin newLen wfin efin hlen
  apply Builds.pure wfin
  let combined : SList := ⟨arrs, a.off, newLen⟩
  change evalSList fin assign combined = _
  have len1 : (evalSList ir assign a).length = lenA := by simp [evalSList_length, na.2, IrVal.asInt]
  have len2 : (evalSList ir assign b).length = lenB := by simp [evalSList_length, nb.2, IrVal.asInt]
  have len3 : (evalSList fin assign combined).length = lenA + lenB := by
    rw [evalSList_length]
    have h : evalClosed fin assign combined.len = .int ((lenA : Int) + (lenB : Int)) := hlen.2
    simp only [h, IrVal.asInt, ← Int.natCast_add, Int.toNat_natCast]
  have off : (evalClosed fin assign a.off).asInt = offA :=
    congrArg IrVal.asInt (oa.extends (totalExt.trans efin)).2
  have off1 : (evalClosed ir assign a.off).asInt = offA := congrArg IrVal.asInt oa.2
  have off2 : (evalClosed ir assign b.off).asInt = offB := congrArg IrVal.asInt ob.2
  have sizeA := size.trans (show (a.arrs.zip b.arrs).size = a.arrs.size by simp [← width])
  have cells (i : Nat) (hi : i < arrs.size) (j : Nat) :
      (evalClosed fin assign arrs[i]).apply (offA + Int.ofNat j) =
        v ((a.arrs.zip b.arrs)[i]'(size ▸ hi)) (offA + Int.ofNat j) := by
    exact congrArg (fun x => x.apply (offA + Int.ofNat j)) ((hrow i hi).extends efin).2
  apply List.ext_getElem
  · simp only [len3, List.length_append, len1, len2]
  · intro j hj hj'
    rw [evalSList_getElem _ _ _ _ hj]
    change (arrs.map fun t => (evalClosed fin assign t).apply
      ((evalClosed fin assign a.off).asInt + Int.ofNat j)) = _
    by_cases h : j < lenA
    · have hleft : j < (evalSList ir assign a).length := by simpa only [len1] using h
      rw [List.getElem_append_left hleft, evalSList_getElem]
      apply Array.ext
      · simp [sizeA]
      · intro i hi _
        rw [Array.getElem_map, Array.getElem_map]
        have hcell := cells i (by simpa using hi) j
        have hjlt : offA + Int.ofNat j < offA + (lenA : Int) := by
          change offA + (j : Int) < offA + (lenA : Int)
          omega
        simpa only [v, Array.getElem_zip, ite_eq_left hjlt, off, off1] using hcell
    · have hright : (evalSList ir assign a).length ≤ j := by rw [len1]; omega
      rw [List.getElem_append_right hright, evalSList_getElem]
      apply Array.ext
      · simp [sizeA, width]
      · intro i hi _
        rw [Array.getElem_map, Array.getElem_map]
        have hcell := cells i (by simpa using hi) j
        have hjlt : ¬offA + Int.ofNat j < offA + (lenA : Int) := by
          change ¬offA + (j : Int) < offA + (lenA : Int)
          omega
        have idx : offA + Int.ofNat j - (offA + (lenA : Int)) + offB =
            offB + Int.ofNat (j - lenA) := by
          change offA + (j : Int) - (offA + (lenA : Int)) + offB = offB + ((j - lenA : Nat) : Int)
          omega
        simpa only [v, Array.getElem_zip, ite_eq_right hjlt, idx, off, off2, len1] using hcell

theorem SList_append_spec {ir : Ir} (wf : IrWF ir) {a b : SList}
    (assign : Nat → IrVal) (lenA lenB : Nat) (offA offB : Int)
    (na : Denotes assign (fun _ => .int 0) (.int lenA) ir a.len)
    (nb : Denotes assign (fun _ => .int 0) (.int lenB) ir b.len)
    (oa : Denotes assign (fun _ => .int 0) (.int offA) ir a.off)
    (ob : Denotes assign (fun _ => .int 0) (.int offB) ir b.off)
    (as : ∀ t ∈ a.arrs, ∃ s, TmHasSort ir (.arr s) t)
    (bs : ∀ t ∈ b.arrs, ∃ s, TmHasSort ir (.arr s) t)
    (width : a.arrs.size = b.arrs.size)
    (hbody
      : ∀ (mid : Ir) (x y endA : Tm),
          IrWF mid
          → IrExtends ir mid
          → (x, y) ∈ a.arrs.zip b.arrs
          → Denotes assign (fun _ => .int 0) (.int (offA + lenA)) mid endA
          → Builds mid
              (binders #[.int]
                fun vs => do
                  let k := vs[0]!
                  let t ←
                    iteT (← lt k endA) (← select x k)
                      (← select y (← addT (← subT k endA) b.off))
                  return (k, t))
              (fun out (k, t) =>
                TmClosed out k
                ∧ TmClosed out t
                ∧ ∀ i : Int,
                    evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int i)) t
                    = if i < offA + lenA then
                        (evalClosed ir assign x).apply i
                      else
                        (evalClosed ir assign y).apply (i - (offA + lenA) + offB)))
    : Builds ir (a.append b)
        fun out s =>
          evalSList out assign s = evalSList ir assign a ++ evalSList ir assign b := by
  by_cases zero : b.len = .int 0
  · exact SList_append_empty_spec wf zero assign
  by_cases short : b.len = .int (lenB : Int) ∧ 0 < lenB ∧ lenB ≤ 8
  · exact SList_append_small_spec wf assign lenA lenB offA offB short.2 short.1 na oa ob
      (fun t ht => (as t ht).choose_spec.closed) bs width
  have usesLam (m : Int) (hm : b.len = .int m) : m ≠ 0 ∧ ¬(0 < m ∧ m ≤ 8) := by
    have same : m = (lenB : Int) := by
      have h := nb.2
      rw [hm, evalTm.eq_2] at h
      exact IrVal.int.inj h
    subst m
    constructor
    · intro h
      exact zero (hm.trans (congrArg SmtAst.Atom.int h))
    · intro ⟨hl, hh⟩
      exact short ⟨hm, by omega, by omega⟩
  exact SList_append_lambda_spec wf assign lenA lenB offA offB usesLam na nb oa ob as
    width hbody

private theorem foldIndices_len (off : Int) (n : Nat)
    : foldIndices off (off + (n : Int) - 1)
      = (List.range n).map (fun i => off + Int.ofNat i) := by
  unfold foldIndices
  have h : (off + (n : Int) - 1 - off + 1).toNat = n := by omega
  rw [h]

theorem SList_any_spec {ir : Ir} (wf : IrWF ir) (l : SList) (q : Array Tm → GM Tm)
    (p : Array IrVal → Bool) (assign : Nat → IrVal) (len : Nat)
    (hl : Denotes assign (fun _ => .int 0) (.int len) ir l.len)
    (hbody
      : ∀ mid,
          IrWF mid
          → IrExtends ir mid
          → Builds mid
              (binders #[.int]
                fun vs => do
                  let c ← q (← l.get vs[0]!)
                  return (vs[0]!, c, SmtAst.Atom.bool false))
              (fun out (k, c, t) =>
                TmClosed out k
                ∧ TmClosed out c
                ∧ t = .bool false
                ∧ ∀ x : Int,
                    (evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int x))
                      c).asBool
                    = p
                        (l.arrs.map
                          fun a =>
                            (evalClosed ir assign a).apply
                              ((evalClosed ir assign l.off).asInt + x))))
    : Builds ir (l.any q)
        (Denotes assign (fun _ => .int 0) (.bool ((evalSList ir assign l).any p))) := by
  apply (addK_spec wf assign (fun _ => .int 0) hl (-1)).bind
  intro mid hi wm em hh
  have h := foldAny_spec (.int 0) hi (fun i => do q (← l.get i)) assign (fun _ => .int 0)
    (fun x => p (l.arrs.map fun a => (evalClosed ir assign a).apply ((evalClosed ir assign l.off).asInt + x)))
    trivial hh.1 (hbody mid wm em)
  have range :
      foldIndices (evalTm mid assign (fun _ => .int 0) (.int 0)).asInt
        (evalTm mid assign (fun _ => .int 0) hi).asInt = (List.range len).map Int.ofNat := by
    rw [hh.2]
    simp only [evalTm.eq_2, IrVal.asInt]
    have h := foldIndices_len 0 len
    rw [← Int.sub_eq_add_neg]
    have h' : (List.range len).map (fun i => 0 + Int.ofNat i) = (List.range len).map Int.ofNat :=
      List.map_congr_left fun i _ => Int.zero_add _
    simpa only [Int.zero_add] using h.trans h'
  rw [range] at h
  simpa only [evalSList, hl.2, IrVal.asInt, Int.toNat_natCast, List.any_map,
    Function.comp_def]
    using h

theorem SList_all_spec {ir : Ir} (wf : IrWF ir) (l : SList) (q : Array Tm → GM Tm)
    (p : Array IrVal → Bool) (assign : Nat → IrVal) (len : Nat) (off : Int)
    (hl : Denotes assign (fun _ => .int 0) (.int len) ir l.len)
    (ho : Denotes assign (fun _ => .int 0) (.int off) ir l.off)
    (hbody
      : ∀ mid,
          IrWF mid
          → IrExtends ir mid
          → Builds mid
              (binders #[.int]
                fun vs => do
                  let c ← q (← l.arrs.mapM (select · vs[0]!))
                  return (vs[0]!, c, SmtAst.Atom.bool true))
              (fun out (k, c, t) =>
                TmClosed out k
                ∧ TmClosed out c
                ∧ t = .bool true
                ∧ ∀ x : Int,
                    (evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int x))
                      c).asBool
                    = p (l.arrs.map fun a => (evalClosed ir assign a).apply x)))
    : Builds ir (l.all q)
        (Denotes assign (fun _ => .int 0) (.bool ((evalSList ir assign l).all p))) := by
  apply (addT_spec wf assign (fun _ => .int 0) ho hl).bind
  intro mid bound wm em hb
  apply (addK_spec wm assign (fun _ => .int 0) hb (-1)).bind
  intro out hi wo eo hh
  have hf := ho.extends (em.trans eo)
  have h := foldAll_spec l.off hi (fun k => do q (← l.arrs.mapM (select · k))) assign (fun _ => .int 0)
    (fun x => p (l.arrs.map fun a => (evalClosed ir assign a).apply x))
    hf.1 hh.1 (hbody out wo (em.trans eo))
  rw [hf.2, hh.2] at h
  simp only [IrVal.asInt, ← Int.sub_eq_add_neg, foldIndices_len, List.all_map, Function.comp_def] at h
  simpa only [evalSList, hl.2, ho.2, IrVal.asInt, Int.toNat_natCast, List.all_map, Function.comp_def] using h

def evalSListRow (ir : Ir) (assign : Nat → IrVal) (l : SList) (i : Int) : Array IrVal :=
  l.arrs.map
    fun a => (evalClosed ir assign a).apply ((evalClosed ir assign l.off).asInt + i)

theorem SList_findIdx_spec {ir : Ir} (wf : IrWF ir) (l : SList) (base : Int)
    (q : Array Tm → Tm → GM Tm) (pred : Array IrVal → Int → Bool)
    (assign : Nat → IrVal) (len : Nat)
    (hl : Denotes assign (fun _ => .int 0) (.int len) ir l.len)
    (hFound
      : ∀ mid,
          IrWF mid
          → IrExtends ir mid
          → Builds mid
              (binders #[.int]
                fun vs => do
                  let c ← q (← l.get vs[0]!) (← addK vs[0]! base)
                  return (vs[0]!, c, SmtAst.Atom.bool false))
              (fun out (k, c, t) =>
                TmClosed out k
                ∧ TmClosed out c
                ∧ t = .bool false
                ∧ ∀ x : Int,
                    (evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int x))
                      c).asBool
                    = pred (evalSListRow ir assign l x) (x + base)))
    (hIndex
      : ∀ mid,
          IrWF mid
          → IrExtends ir mid
          → Builds mid
              (binders #[.int]
                fun vs => do
                  let c ← q (← l.get vs[0]!) (← addK vs[0]! base)
                  let v ← addK vs[0]! base
                  return (vs[0]!, c, v))
              (fun out (k, c, t) =>
                TmClosed out k
                ∧ TmClosed out c
                ∧ TmClosed out t
                ∧ (∀ x : Int,
                    (evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int x))
                      c).asBool
                    = pred (evalSListRow ir assign l x) (x + base))
                ∧ ∀ x : Int,
                    evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int x)) t
                    = .int (x + base)))
    : Builds ir (l.findIdx? base q)
        fun out o =>
          evalSOpt out assign o
          = (((evalSList ir assign l).zipIdx).findIdx?
              (fun (r, i) => pred r ((i : Int) + base))).map
              (fun i : Nat => (i : Int) + base) := by
  let benv : Nat → IrVal := fun _ => .int 0
  let predAt (x : Int) := pred (evalSListRow ir assign l x) (x + base)
  let cond (x : Tm) : GM Tm := do q (← l.get x) (← addK x base)
  let choices := (List.range len).map Int.ofNat
  let found := choices.find? predAt
  have compare : found =
      (((evalSList ir assign l).zipIdx).findIdx? (fun (r, i) => pred r ((i : Int) + base))).map Int.ofNat := by
    let rows := evalSList ir assign l
    have hlen : rows.length = len := by
      dsimp only [rows]
      rw [evalSList_length]
      have he : evalClosed ir assign l.len = .int len := hl.2
      simp only [he, IrVal.asInt, Int.toNat_natCast]
    have hzip : rows.zipIdx = (List.range len).map
        (fun i => (evalSListRow ir assign l (Int.ofNat i), i)) := by
      apply List.ext_getElem
      · simp [hlen]
      · intro i hi hj
        rw [List.getElem_zipIdx, List.getElem_map, List.getElem_range, Nat.zero_add]
        exact congrArg (·, i) (evalSList_getElem _ _ _ _ _)
    unfold found choices
    rw [hzip, List.findIdx?_map, findIdx_range, List.find?_map]
    rfl
  apply (addK_spec wf assign benv hl (-1)).bind
  intro mid hi wm em hm
  have hrange (st : Ir) (ext : IrExtends mid st) :
      foldIndices (evalTm st assign benv (.int 0)).asInt
        (evalTm st assign benv hi).asInt = choices := by
    have hhi : evalTm st assign benv hi = .int ((len : Int) + -1) := (hm.extends ext).2
    rw [hhi, evalTm.eq_2]
    change foldIndices 0 ((len : Int) + -1) = _
    rw [← Int.sub_eq_add_neg]
    simpa only [Int.zero_add] using (foldIndices_len 0 len).trans
      (List.map_congr_left fun _ _ => Int.zero_add _)
  have haveFound := foldAny_spec (.int 0) hi cond assign benv predAt trivial hm.1
    (hFound mid wm em)
  rw [hrange mid (IrExtends.refl mid)] at haveFound
  apply haveFound.bind
  intro out isSome wo eo hs
  have haveIdx := foldWith_spec .first (.int 0) hi cond (addK · base) (.int 0) .int
    assign benv predAt (fun x => .int (x + base)) trivial (hm.extends eo).1 rfl
    (hIndex out wo (em.trans eo))
  apply haveIdx.bind
  intro fin index wfin efin hv
  apply Builds.pure wfin
  have hidx : evalClosed fin assign index = (found.map (fun x => IrVal.int (x + base))).getD (.int 0) := by
    have he := hv.2
    rw [evalFold_first, hrange out eo, evalTm.eq_2] at he
    exact he
  have hs' : evalClosed fin assign isSome = .bool found.isSome := by
    rw [List.isSome_find?]
    exact (hs.extends efin).2
  change evalSOpt fin assign ⟨isSome, index⟩ = _
  simp only [evalSOpt, hs', hidx, IrVal.asBool]
  have target : found.map (· + base) =
      (((evalSList ir assign l).zipIdx).findIdx? (fun (r, i) => pred r ((i : Int) + base))).map
        (fun i : Nat => (i : Int) + base) := by
    rw [compare, Option.map_map]
    rfl
  rw [← target]
  cases found <;> rfl

/-! ## Masked lists -/

def evalMasked (ir : Ir) (assign : Nat → IrVal) (l : SFiltered) (p : Int) : Bool :=
  let (t, out) := (l.mask (.int p)).run ir
  (evalClosed out assign t).asBool

def evalFilteredElem (ir : Ir) (assign : Nat → IrVal) (l : SFiltered) (p : Int)
    : Array IrVal :=
  let (ts, out) := (l.elem (.int p)).run ir
  ts.map (evalClosed out assign)

def evalSFiltered (ir : Ir) (assign : Nat → IrVal) (l : SFiltered) : List (Array IrVal) :=
  (((foldIndices 0 (evalClosed ir assign l.hi).asInt).filter (evalMasked ir assign l)).map
    (evalFilteredElem ir assign l))

theorem SFiltered_filter_spec {ir : Ir} (l : SFiltered) (predicate : Array Tm → GM Tm)
    (assign : Nat → IrVal) (pred : Array IrVal → Bool)
    (mask
      : ∀ i : Int,
          Builds ir (l.mask (.int i))
            (Denotes assign (fun _ => .int 0) (.bool (evalMasked ir assign l i))))
    (elem
      : ∀ mid i,
          IrWF mid
          → IrExtends ir mid
          → Builds mid (l.elem (.int i))
              (fun out ts =>
                (∀ t ∈ ts, TmClosed out t)
                ∧ ts.map (evalClosed out assign) = evalFilteredElem ir assign l i))
    (hpred
      : ∀ mid ts,
          IrWF mid
          → IrExtends ir mid
          → (∀ t ∈ ts, TmClosed mid t)
          → Builds mid (predicate ts)
              (Denotes assign (fun _ => .int 0)
                (.bool (pred (ts.map (evalClosed mid assign))))))
    : evalSFiltered ir assign (l.filter predicate)
      = (evalSFiltered ir assign l).filter pred := by
  have hmask (i : Int) :
      evalMasked ir assign (l.filter predicate) i =
        (evalMasked ir assign l i && pred (evalFilteredElem ir assign l i)) := by
    have h : Builds ir ((l.filter predicate).mask (.int i))
        (Denotes assign (fun _ => .int 0)
          (.bool (evalMasked ir assign l i && pred (evalFilteredElem ir assign l i)))) := by
      apply (mask i).bind
      intro mid keep wm em hk
      apply (elem mid i wm em).bind
      rintro out ts wo eo ⟨ht, he⟩
      have h := hpred out ts wo (em.trans eo) ht
      rw [he] at h
      apply h.bind
      intro fin t wf ef hp
      exact and2_spec wf assign (fun _ => .int 0) (hk.extends (eo.trans ef)) hp
    obtain ⟨_, _, hd⟩ := h
    change (evalClosed (((l.filter predicate).mask (.int i)).run ir).2 assign
      (((l.filter predicate).mask (.int i)).run ir).1).asBool = _
    exact congrArg IrVal.asBool hd.2
  change (((foldIndices 0 (evalClosed ir assign l.hi).asInt).filter
    (evalMasked ir assign (l.filter predicate))).map (evalFilteredElem ir assign l)) = _
  rw [funext hmask]
  simp only [evalSFiltered, List.filter_map, List.filter_filter, Function.comp_def]
  congr 1
  apply List.filter_congr
  intro i _
  exact Bool.and_comm _ _

theorem SFiltered_any_spec {ir : Ir} (l : SFiltered) (predicate : Array Tm → GM Tm)
    (assign : Nat → IrVal) (pred : Array IrVal → Bool) (hh : TmClosed ir l.hi)
    (hbody
      : Builds ir
          (binders #[.int]
            fun vs => do
              return (vs[0]!, ← l.maskedElem vs[0]! predicate, SmtAst.Atom.bool false))
          (fun out (k, c, t) =>
            TmClosed out k
            ∧ TmClosed out c
            ∧ t = .bool false
            ∧ ∀ x : Int,
                (evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int x))
                  c).asBool
                = (evalMasked ir assign l x && pred (evalFilteredElem ir assign l x))))
    : Builds ir (l.any predicate)
        (Denotes assign (fun _ => .int 0)
          (.bool ((evalSFiltered ir assign l).any pred))) := by
  have h := foldAny_spec (.int 0) l.hi (l.maskedElem · predicate) assign (fun _ => .int 0)
    (fun x => evalMasked ir assign l x && pred (evalFilteredElem ir assign l x)) trivial hh hbody
  simpa only [SFiltered.any, evalSFiltered, evalClosed, evalTm.eq_2, IrVal.asInt, List.any_map, List.any_filter,
    Function.comp_def] using h

theorem SFiltered_all_spec {ir : Ir} (l : SFiltered) (predicate : Array Tm → GM Tm)
    (assign : Nat → IrVal) (pred : Array IrVal → Bool) (hh : TmClosed ir l.hi)
    (hbody
      : Builds ir
          (binders #[.int]
            fun vs => do
              return (
                vs[0]!,
                ← (do
                    impliesT (← l.mask vs[0]!) (← predicate (← l.elem vs[0]!))),
                SmtAst.Atom.bool true
              ))
          (fun out (k, c, t) =>
            TmClosed out k
            ∧ TmClosed out c
            ∧ t = .bool true
            ∧ ∀ x : Int,
                (evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int x))
                  c).asBool
                = (!evalMasked ir assign l x || pred (evalFilteredElem ir assign l x))))
    : Builds ir (l.all predicate)
        (Denotes assign (fun _ => .int 0)
          (.bool ((evalSFiltered ir assign l).all pred))) := by
  have h := foldAll_spec (.int 0) l.hi
    (fun p => do impliesT (← l.mask p) (← predicate (← l.elem p))) assign (fun _ => .int 0)
    (fun x => !evalMasked ir assign l x || pred (evalFilteredElem ir assign l x)) trivial hh hbody
  simpa only [SFiltered.all, evalSFiltered, evalClosed, evalTm.eq_2, IrVal.asInt, List.all_map, List.all_filter,
    Function.comp_def] using h

theorem SFiltered_length_spec {ir : Ir} (l : SFiltered) (assign : Nat → IrVal)
    (hh : TmClosed ir l.hi)
    (hbody
      : Builds ir
          (binders #[.int]
            fun vs => do
              return (vs[0]!, ← l.mask vs[0]!, SmtAst.Atom.int 1))
          (fun out (k, c, t) =>
            TmClosed out k
            ∧ TmClosed out c
            ∧ t = .int 1
            ∧ ∀ x : Int,
                (evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int x))
                  c).asBool
                = evalMasked ir assign l x))
    : Builds ir l.length
        (Denotes assign (fun _ => .int 0) (.int (evalSFiltered ir assign l).length)) := by
  have h := foldWith_spec .sum (.int 0) l.hi l.mask (fun _ => pure (.int 1)) (.int 0)
    .int assign (fun _ => .int 0) (evalMasked ir assign l) (fun _ => .int 1) trivial hh rfl
  apply (h
          (hbody.mono
            (by
              rintro out ⟨k, c, t⟩ _ _ ⟨hk, hc, rfl, hp⟩
              exact ⟨hk, hc, trivial, hp, fun _ => by simp [evalTm]⟩))).mono
  intro out t _ _ ht
  refine ⟨ht.1, ht.2.trans ?_⟩
  let hi := (evalClosed ir assign l.hi).asInt
  have hEval : evalTm ir assign (fun _ => .int 0) (.int 0) = .int 0 := by simp [evalTm]
  change evalFold .sum (evalTm ir assign (fun _ => .int 0) (.int 0)).asInt
    hi (evalMasked ir assign l) (fun _ => .int 1)
    (evalTm ir assign (fun _ => .int 0) (.int 0)) = _
  rw [hEval]
  change evalFold .sum 0 hi (evalMasked ir assign l) (fun _ => .int 1) (.int 0) =
    .int ((((foldIndices 0 hi).filter (evalMasked ir assign l)).map
      (evalFilteredElem ir assign l)).length)
  by_cases hhi : hi < 0
  · have hzero : (hi + 1).toNat = 0 := by omega
    simp [evalFold, hhi, foldIndices, hzero]
  · simp only [evalFold, hhi, ite_false, IrVal.asInt, List.length_map]
    change IrVal.int ((foldIndices 0 hi).foldl
      (fun acc i => if evalMasked ir assign l i then acc + 1 else acc) 0) = _
    rw [foldCount, Int.zero_add, List.countP_eq_length_filter]

/-- The number of selected positions strictly before `p`, starting at position zero. -/
def prefixRank (mask : Int → Bool) (p : Int) : Nat :=
  (List.range p.toNat).countP (fun n => mask (Int.ofNat n))

theorem evalScan_prefixRank (mask : Int → Bool) (p : Int)
    : evalScan (.int 0)
        (fun k acc =>
          .int (acc.asInt + if mask (k - 1) then 1 else 0))
        p
      = .int (prefixRank mask p) := by
  by_cases hp : p ≤ 0
  · have hn : p.toNat = 0 := by omega
    simp [evalScan, hp, hn, prefixRank]
  · rw [evalScan, ite_eq_right hp]
    unfold prefixRank
    generalize p.toNat = n
    induction n with
    | zero => rfl
    | succ n ih =>
        rw [evalScan.go.eq_2, ih, List.range_succ, List.countP_append]
        have h : Int.ofNat (n + 1) - 1 = Int.ofNat n := by
          change ((n + 1 : Nat) : Int) - 1 = (n : Int)
          omega
        rw [h]
        have hb (b : Bool) (hh : mask (Int.ofNat n) = b) : mask (n : Int) = b := hh
        cases hh : mask (Int.ofNat n) <;> simp [IrVal.asInt, hb _ hh]

theorem SFiltered_ranks_spec {ir : Ir} (l : SFiltered) (assign : Nat → IrVal)
    (hbody
      : Builds ir
          (binders #[.int, .int]
            fun vs => do
              let bit ← l.mask (← addK vs[0]! (-1))
              let body ← addT vs[1]! (← boolInt bit)
              return (vs[0]!, vs[1]!, body))
          (fun out (k, acc, t) =>
            TmClosed out k
            ∧ TmClosed out acc
            ∧ TmClosed out t
            ∧ ∀ (i : Int) (v : IrVal),
                evalTm out assign
                  (bindValue (bindValue (fun _ => .int 0) (bvarId k) (.int i))
                    (bvarId acc) v) t
                = .int (v.asInt + if evalMasked ir assign l (i - 1) then 1 else 0)))
    : Builds ir l.ranks
        (Denotes assign (fun _ => .int 0)
          (.arr fun p => .int (prefixRank (evalMasked ir assign l) p))) := by
  apply (scan_spec .int (.int 0)
    (fun k acc => do addT acc (← boolInt (← l.mask (← addK k (-1)))))
    assign (fun _ => .int 0)
    (fun i v => .int (v.asInt + if evalMasked ir assign l (i - 1) then 1 else 0))
    trivial hbody).mono
  intro out t _ _ ht
  refine ⟨ht.1, ht.2.trans ?_⟩
  rw [evalTm.eq_2]
  exact congrArg IrVal.arr (funext (evalScan_prefixRank (evalMasked ir assign l)))

theorem SFiltered_rankAt_spec {ir : Ir} (l : SFiltered) (assign : Nat → IrVal)
    {pos : Tm} {p : Int} {mask : Int → Bool}
    (hp : Denotes assign (fun _ => .int 0) (.int p) ir pos)
    (hranks
      : Builds ir l.ranks
          (Denotes assign (fun _ => .int 0) (.arr fun q => .int (prefixRank mask q))))
    : Builds ir (l.rankAt pos)
        (Denotes assign (fun _ => .int 0) (.int (prefixRank mask p))) := by
  apply hranks.bind
  intro mid arr wm em hm
  have hi := hp.extends em
  simpa only [hm.2, hi.2, IrVal.asInt, IrVal.apply]
    using select_denotes wm hm.1 hi.1 assign (fun _ => .int 0)

private theorem prefixRank_succ (mask : Int → Bool) (n : Nat)
    : prefixRank mask ((n + 1 : Nat) : Int)
      = prefixRank mask (n : Int) + if mask (n : Int) then 1 else 0 := by
  simp [prefixRank, List.range_succ, List.countP_append]

private theorem filter_fromRank (mask : Int → Bool) (amount : Nat) (start count : Nat)
    : (List.range' start count).filter
        (fun i : Nat => mask (i : Int) && decide (amount ≤ prefixRank mask (i : Int)))
      = ((List.range' start count).filter (fun i : Nat => mask (i : Int))).drop
          (amount - prefixRank mask (start : Int)) := by
  induction count generalizing start with
  | zero => simp
  | succ n ih =>
      rw [List.range'_succ]
      let rank := prefixRank mask (start : Int)
      have next : prefixRank mask ((start + 1 : Nat) : Int) =
          rank + if mask (start : Int) then 1 else 0 := prefixRank_succ mask start
      specialize ih (start + 1)
      by_cases keep : mask (start : Int) = true
      · have next' : prefixRank mask ((start + 1 : Nat) : Int) = rank + 1 := by
          simpa [keep] using next
        rw [next'] at ih
        by_cases good : amount ≤ rank
        · have d : amount - rank = 0 := by omega
          have d' : amount - (rank + 1) = 0 := by omega
          have good' : decide (amount ≤ prefixRank mask (start : Int)) = true :=
            decide_eq_true good
          have head : amount - prefixRank mask (start : Int) = 0 := d
          simp only [List.filter_cons, keep, Bool.true_and, good', ite_true, ih, head, d', List.drop_zero]
        · have d : amount - rank = (amount - (rank + 1)) + 1 := by omega
          have good' : decide (amount ≤ prefixRank mask (start : Int)) = false :=
            decide_eq_false good
          have head : amount - prefixRank mask (start : Int) = _ := d
          simp only [List.filter_cons, keep, Bool.true_and, good', Bool.false_eq_true, ite_false,
            ite_true, ih, head, List.drop_succ_cons]
      · have next' : prefixRank mask ((start + 1 : Nat) : Int) = rank := by
          simpa [keep] using next
        rw [next'] at ih
        have no : mask (start : Int) = false := Bool.eq_false_iff.mpr keep
        simp only [List.filter_cons, no, Bool.false_and, Bool.false_eq_true, ite_false, ih, rank]

set_option maxHeartbeats 600000 in
theorem SFiltered_drop_spec {ir : Ir} (l : SFiltered) (assign : Nat → IrVal)
    (n : Tm) (amount : Nat) (hn : Denotes assign (fun _ => .int 0) (.int amount) ir n)
    (hmask
      : ∀ i : Int,
          Builds ir (l.mask (.int i))
            (Denotes assign (fun _ => .int 0) (.bool (evalMasked ir assign l i))))
    (hranks
      : ∀ mid,
          IrWF mid
          → IrExtends ir mid
          → Builds mid l.ranks
              (Denotes assign (fun _ => .int 0)
                (.arr fun x => .int (prefixRank (evalMasked ir assign l) x))))
    : evalSFiltered ir assign (l.drop n) = (evalSFiltered ir assign l).drop amount := by
  let mask := evalMasked ir assign l
  let benv : Nat → IrVal := fun _ => .int 0
  have maskDrop (p : Int) :
      evalMasked ir assign (l.drop n) p = (mask p && decide (amount ≤ prefixRank mask p)) := by
    have h : Builds ir ((l.drop n).mask (.int p))
        (Denotes assign benv (.bool (mask p && decide (amount ≤ prefixRank mask p)))) := by
      apply (hmask p).bind
      intro mid keep wm em hk
      have rank := SFiltered_rankAt_spec l assign (Denotes.int mid assign benv p) (hranks mid wm em)
      apply rank.bind
      intro out r wo eo hr
      have hN := hn.extends (em.trans eo)
      have comp := le_spec wo hN.1 hr.1 assign benv
      have test : Builds out (le n r)
          (Denotes assign benv (.bool (decide (amount ≤ prefixRank mask p)))) := by
        have hNe : evalTm out assign benv n = .int amount := hN.2
        have hre : evalTm out assign benv r = .int (prefixRank mask p) := hr.2
        simpa [hNe, hre, IrVal.asInt] using comp
      apply test.bind
      intro fin b wf ef hb
      exact and2_spec wf assign benv (hk.extends (eo.trans ef)) hb
    change (let (t, out) := ((l.drop n).mask (.int p)).run ir
      (evalClosed out assign t).asBool) = _
    unfold Builds at h
    generalize ((l.drop n).mask (.int p)).run ir = result at h ⊢
    obtain ⟨t, out⟩ := result
    exact congrArg IrVal.asBool h.2.2.2
  let size := ((evalClosed ir assign l.hi).asInt + 1).toNat
  have indices : foldIndices 0 (evalClosed ir assign l.hi).asInt =
      (List.range' 0 size).map (fun i : Nat => (i : Int)) := by
    unfold foldIndices size
    simp only [Int.sub_zero, Int.zero_add, ← List.range_eq_range']
    rfl
  change (((foldIndices 0 (evalClosed ir assign l.hi).asInt).filter
    (evalMasked ir assign (l.drop n))).map (evalFilteredElem ir assign l)) = _
  rw [funext maskDrop]
  unfold evalSFiltered
  rw [indices]
  simp only [List.filter_map, Function.comp_def, List.map_map]
  have h := filter_fromRank mask amount 0 size
  have zero : prefixRank mask (0 : Nat) = 0 := by simp [prefixRank]
  rw [zero, Nat.sub_zero] at h
  rw [h, List.map_drop]

theorem SFiltered_maxD_spec {ir : Ir} (l : SFiltered) (q v : Array Tm → GM Tm)
    {d : Tm} (dflt : Int) (pred : Array IrVal → Bool) (value : Array IrVal → Int)
    (assign : Nat → IrVal) (hi : TmClosed ir l.hi) (ds : TmHasSort ir .int d)
    (de : evalClosed ir assign d = .int dflt)
    (hbody
      : Builds ir
          (binders #[.int]
            fun vs => do
              let c ← l.maskedElem vs[0]! q
              let t ← v (← l.elem vs[0]!)
              return (vs[0]!, c, t))
          (fun out (k, c, t) =>
            TmClosed out k
            ∧ TmClosed out c
            ∧ TmClosed out t
            ∧ (∀ x : Int,
                (evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int x))
                  c).asBool
                = (evalMasked ir assign l x && pred (evalFilteredElem ir assign l x)))
            ∧ ∀ x : Int,
                evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int x)) t
                = .int (value (evalFilteredElem ir assign l x))))
    : Builds ir (l.maxD q v d)
        (Denotes assign (fun _ => .int 0)
          (.int
            ((evalSFiltered ir assign l).foldl
              (fun m rec => if pred rec then max m (value rec) else m) dflt))) := by
  let e := evalFilteredElem ir assign l
  let mask := evalMasked ir assign l
  have h := foldWith_spec .max (.int 0) l.hi (l.maskedElem · q)
    (fun p => do v (← l.elem p)) d .int assign (fun _ => .int 0)
    (fun x => mask x && pred (e x)) (fun x => .int (value (e x))) trivial hi ds hbody
  apply h.mono
  intro out t _ _ ht
  refine ⟨ht.1, ht.2.trans ?_⟩
  change evalFold .max _ _ _ _ (evalClosed ir assign d) = _
  rw [de, evalFold_max, evalTm.eq_2]
  change IrVal.int (((foldIndices 0 (evalClosed ir assign l.hi).asInt).filter
    (fun x => mask x && pred (e x))).foldl (fun m i => max m (value (e i))) dflt) = _
  have key (xs : List Int) (z : Int) : (xs.filter (fun x => mask x && pred (e x))).foldl
      (fun m i => max m (value (e i))) z =
      ((xs.filter mask).map e).foldl (fun m rec => if pred rec then max m (value rec) else m) z := by
    induction xs generalizing z with
    | nil => rfl
    | cons x xs ih =>
        cases hm : mask x <;> cases hp : pred (e x) <;> simp [hm, hp, ih]
  rw [key]
  rfl

theorem SFiltered_findF_spec {ir : Ir} (l : SFiltered) (q : Array Tm → GM Tm) (f : Nat)
    (pred : Array IrVal → Bool) (assign : Nat → IrVal) (hh : TmClosed ir l.hi)
    (ds : TmHasSort ir .int l.dflt[f]!)
    (hFirst
      : Builds ir
          (binders #[.int]
            fun vs => do
              let c ← l.maskedElem vs[0]! q
              let ts ← l.elem vs[0]!
              return (vs[0]!, c, ts[f]!))
          (fun out (k, c, t) =>
            TmClosed out k
            ∧ TmClosed out c
            ∧ TmClosed out t
            ∧ (∀ x : Int,
                (evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int x))
                  c).asBool
                = (evalMasked ir assign l x && pred (evalFilteredElem ir assign l x)))
            ∧ ∀ x : Int,
                evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int x)) t
                = (evalFilteredElem ir assign l x)[f]!))
    (hAny
      : ∀ mid,
          IrWF mid
          → IrExtends ir mid
          → Builds mid (l.any q)
              (Denotes assign (fun _ => .int 0)
                (.bool ((evalSFiltered ir assign l).any pred))))
    : Builds ir (l.findF? q f)
        fun out o =>
          evalSOpt out assign o
          = ((evalSFiltered ir assign l).find? pred).map (fun r => r[f]!.asInt) := by
  let recs := evalSFiltered ir assign l
  let e := evalFilteredElem ir assign l
  let mask := evalMasked ir assign l
  have h := foldWith_spec .first (.int 0) l.hi (l.maskedElem · q)
    (fun p => do return (← l.elem p)[f]!) l.dflt[f]! .int assign (fun _ => .int 0)
    (fun x => mask x && pred (e x)) (fun x => (e x)[f]!) trivial hh ds hFirst
  apply h.bind
  intro mid val wm em hv
  apply (hAny mid wm em).bind
  intro out presence wo eo hp
  apply Builds.pure wo
  have sel : evalClosed out assign val =
      ((recs.find? pred).map (·[f]!)).getD (evalClosed ir assign l.dflt[f]!) := by
    have hval := (hv.extends eo).2
    rw [evalFold_first, evalTm.eq_2] at hval
    change _ = _ at hval
    unfold recs evalSFiltered
    rw [List.find?_map, List.find?_filter, Option.map_map]
    have cond : (fun x => decide (evalMasked ir assign l x = true ∧
        pred (evalFilteredElem ir assign l x) = true)) =
        (fun x => mask x && pred (e x)) := by
      funext x
      change decide (mask x = true ∧ pred (e x) = true) = _
      cases mask x <;> cases pred (e x) <;> rfl
    simp only [Function.comp_def, cond]
    simpa only [IrVal.asInt, evalClosed] using hval
  have any : recs.any pred = (recs.find? pred).isSome := by
    symm
    exact List.isSome_find?
  change evalSOpt out assign ⟨presence, val⟩ = _
  have he : evalClosed out assign presence = .bool (recs.any pred) := hp.2
  simp only [evalSOpt, he, IrVal.asBool, sel, ← show recs = evalSFiltered ir assign l from rfl, any]
  cases recs.find? pred <;> rfl

theorem SFiltered_lastD_spec {ir : Ir} (wf : IrWF ir) (l : SFiltered) (d : Array Tm)
    (assign : Nat → IrVal) (hi : TmClosed ir l.hi)
    (hd : ∀ i (h : i < d.size), ∃ s, TmHasSort ir s d[i])
    (width : ∀ r ∈ evalSFiltered ir assign l, r.size = d.size)
    (hbody
      : ∀ (mid : Ir) (i : Nat),
          IrWF mid
          → IrExtends ir mid
          → Builds mid
              (binders #[.int]
                fun vs => do
                  let c ← l.mask vs[0]!
                  let row ← l.elem vs[0]!
                  return (vs[0]!, c, row[i]!))
              (fun out (k, c, t) =>
                TmClosed out k
                ∧ TmClosed out c
                ∧ TmClosed out t
                ∧ (∀ x : Int,
                    (evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int x))
                      c).asBool
                    = evalMasked ir assign l x)
                ∧ ∀ x : Int,
                    evalTm out assign (bindValue (fun _ => .int 0) (bvarId k) (.int x)) t
                    = (evalFilteredElem ir assign l x)[i]!))
    : Builds ir (l.lastD d)
        fun out ts =>
          ts.map (evalClosed out assign)
          = (evalSFiltered ir assign l).getLast?.getD (d.map (evalClosed ir assign)) := by
  let benv : Nat → IrVal := fun _ => .int 0
  let expected := (evalSFiltered ir assign l).getLast?.getD (d.map (evalClosed ir assign))
  let gen (i : Nat) (h : i ∈ ([:d.size] : Std.Legacy.Range)) :=
    foldLast (.int 0) l.hi l.mask (fun p => do return (← l.elem p)[i]!) (d[i]'h.2.1)
  have size : expected.size = d.size := by
    unfold expected
    cases h : (evalSFiltered ir assign l).getLast?
    · simp
    · simpa only [Option.getD_some] using width _ (List.mem_of_getLast? h)
  have each (i : Nat) (h : i ∈ ([:d.size] : Std.Legacy.Range)) (mid : Ir)
      (wm : IrWF mid) (em : IrExtends ir mid) :
      Builds mid (gen i h) (Denotes assign benv expected[i]!) := by
    have hid : i < d.size := h.2.1
    obtain ⟨s, hs⟩ := hd i hid
    have r := foldWith_spec .last (.int 0) l.hi l.mask
      (fun p => do return (← l.elem p)[i]!) d[i] s assign benv
      (evalMasked ir assign l) (fun x => (evalFilteredElem ir assign l x)[i]!)
      trivial (hi.mono em.1) (hs.extends em) (hbody mid i wm em)
    apply r.mono
    intro out t _ _ ht
    refine ⟨ht.1, ht.2.trans ?_⟩
    rw [evalFold_last, evalTm.eq_2, evalTm_extends em assign benv _ hi,
      evalTm_extends em assign benv _ hs.closed]
    have hmap : ((evalSFiltered ir assign l).getLast?).map (fun r => r[i]!) =
        ((((foldIndices 0 (evalClosed ir assign l.hi).asInt).filter
          (evalMasked ir assign l)).getLast?).map (fun x => (evalFilteredElem ir assign l x)[i]!)) := by
      simp [evalSFiltered, List.getLast?_map, Option.map_map, Function.comp_def]
    change (Option.map (fun x => (evalFilteredElem ir assign l x)[i]!)
      (((foldIndices 0 (evalClosed ir assign l.hi).asInt).filter
        (evalMasked ir assign l)).getLast?)).getD (evalClosed ir assign d[i]) = expected[i]!
    rw [← hmap]
    unfold expected
    cases hlast : (evalSFiltered ir assign l).getLast?
    · have hget : (d.map (evalClosed ir assign))[i]! = evalClosed ir assign d[i] := by
        rw [getElem!_pos (d.map (evalClosed ir assign)) i (by simpa using hid), Array.getElem_map]
      simpa only [Option.map_none, Option.getD_none, evalClosed] using hget.symm
    · rfl
  apply (buildFields wf d.size gen assign benv (fun i => expected[i]!) each).mono
  rintro out ts _ _ ⟨hs, vals⟩
  change ts.map (evalClosed out assign) = expected
  apply Array.ext
  · simp [hs, size]
  · intro i hi hj
    rw [Array.getElem_map]
    have h := (vals i (by simpa using hi)).2
    simpa only [evalClosed, getElem!_pos expected i hj] using h

def fieldSet (row : Array IrVal) (start size : Nat) : CCF.Finset Nat :=
  CCF.Finset.ofList ((List.range size).filter fun i => row[start + i]!.asBool)

theorem SFiltered_unionAt_spec {ir : Ir} (wf : IrWF ir) (l : SFiltered)
    (assign : Nat → IrVal) (start size : Nat)
    (gen
      : ∀ mid i,
          IrWF mid
          → IrExtends ir mid
          → Builds mid
              (l.any fun row => pure row[start + i]!)
              (Denotes assign (fun _ => .int 0)
                (.bool
                  ((evalSFiltered ir assign l).any fun row => row[start + i]!.asBool))))
    : Builds ir (l.unionAt start size)
        fun out s =>
          s.size = size
          ∧ evalSSet out assign size s
            = (evalSFiltered ir assign l).foldr
                (fun row rest => fieldSet row start size ∪ rest) ∅ := by
  let rows := evalSFiltered ir assign l
  let bits (i : Nat) := rows.any fun row => row[start + i]!.asBool
  have h := buildFields wf size (fun i _ => l.any fun row => pure row[start + i]!)
    assign (fun _ => .int 0) (fun i => .bool (bits i)) (fun i _ mid wm em => gen mid i wm em)
  apply h.mono
  rintro out s _ _ ⟨hs, hp⟩
  refine ⟨hs, CCF.Finset.ext fun i => ?_⟩
  have hm (xs : List (Array IrVal)) :
      i ∈ xs.foldr (fun row rest => fieldSet row start size ∪ rest) ∅ ↔
        i < size ∧ (xs.any fun row => row[start + i]!.asBool) = true := by
    induction xs with
    | nil => simp
    | cons x xs ih =>
        rw [List.foldr_cons, CCF.Finset.mem_union, ih]
        simp only [fieldSet, CCF.Finset.mem_ofList,
          List.mem_filter, List.mem_range, List.any_cons, Bool.or_eq_true]
        grind
  rw [hm, mem_evalSSet]
  by_cases hi : i < size
  · have his : i < s.size := hs ▸ hi
    have hbit : evalClosed out assign s[i] = .bool (bits i) := (hp i his).2
    simp only [hi, true_and, getElem!_pos s i his, hbit, IrVal.bool.injEq, bits, rows]
  · simp only [hi, false_and]

def prefixPrev (mask : Int → Bool) (p : Int) : Option Nat :=
  ((List.range p.toNat).filter (fun n => mask (Int.ofNat n))).getLast?

private theorem prefixPrev_succ (mask : Int → Bool) (n : Nat)
    : prefixPrev mask ((n + 1 : Nat) : Int)
      = if mask (n : Int) then some n else prefixPrev mask (n : Int) := by
  simp only [prefixPrev, Int.toNat_natCast, List.range_succ, List.filter_append, List.getLast?_append,
    List.filter_cons, List.filter_nil]
  have h : mask (Int.ofNat n) = mask (n : Int) := rfl
  rw [h]
  split <;> rfl

private theorem prefixPrev_present (mask : Int → Bool) (p : Int)
    : (prefixPrev mask p).isSome = decide (1 ≤ prefixRank mask p) := by
  simp only [prefixPrev, prefixRank, List.countP_eq_length_filter]
  generalize (List.range p.toNat).filter (fun n => mask (Int.ofNat n)) = xs
  cases xs with
  | nil => rfl
  | cons n xs =>
      have h : (n :: xs).getLast? ≠ none := by simp
      cases he : (n :: xs).getLast? with
      | none => exact False.elim (h he)
      | some _ => simp

private theorem zipFromPrefix {α : Type}
    (mask : Int → Bool) (elem : Nat → α) (start count : Nat)
    : let rows :=
        ((List.range' start count).filter (fun i : Nat => mask (i : Int))).map elem
      let prev := (prefixPrev mask (start : Int)).map elem
      let kept :=
        (List.range' start count).filter
          fun i : Nat =>
            mask (i : Int) && decide (1 ≤ prefixRank mask (i : Int))
      kept.map (fun i : Nat => (elem ((prefixPrev mask (i : Int)).getD i), elem i))
      = match prev with
        | none => rows.zip rows.tail
        | some x => (x :: rows).zip rows := by
  induction count generalizing start with
  | zero =>
      simp only [List.range'_zero, List.filter_nil, List.map_nil]
      cases Option.map elem (prefixPrev mask (start : Int)) <;> rfl
  | succ n ih =>
      have next := prefixPrev_succ mask start
      specialize ih (start + 1)
      dsimp only at ih ⊢
      rw [next] at ih
      simp only [List.range'_succ]
      cases hk : mask (start : Int) with
      | false =>
          simp only [hk, Bool.false_eq_true, ite_false, List.filter_cons, Bool.false_and] at ih ⊢
          exact ih
      | true =>
          simp only [hk, ite_true, Option.map_some] at ih
          simp only [List.filter_cons, hk, Bool.true_and, ite_true]
          have h := (prefixPrev_present mask (start : Int)).symm
          rw [h]
          cases p : prefixPrev mask (start : Int) <;> simp [p, ih]

/-- The one scan per record field used by `zipTail`. -/
def zipTailScans (l : SFiltered) : GM (Array Tm) := do
  let mut prevs := #[]
  for h : f in [0:l.dflt.size] do
    let d := l.dflt[f]
    prevs :=
      prevs.push
        (← scan (← srtOf d) d
            fun k acc => do
              let p ← addK k (-1)
              iteT (← l.mask p) (← l.elem p)[f]! acc)
  return prevs

theorem evalScan_prefixPrev (mask : Int → Bool) (value : Int → IrVal) (default : IrVal)
    (p : Int)
    : evalScan default (fun k acc => if mask (k - 1) then value (k - 1) else acc) p
      = ((prefixPrev mask p).map (fun i : Nat => value (i : Int))).getD default := by
  by_cases hp : p ≤ 0
  · have hn : p.toNat = 0 := by omega
    simp [evalScan, hp, hn, prefixPrev]
  · rw [evalScan, ite_eq_right hp]
    unfold prefixPrev
    generalize p.toNat = n
    induction n with
    | zero => rfl
    | succ n ih =>
        rw [evalScan.go.eq_2, ih]
        have h : Int.ofNat (n + 1) - 1 = Int.ofNat n := by
          change ((n + 1 : Nat) : Int) - 1 = (n : Int)
          omega
        rw [h, List.range_succ, List.filter_append, List.getLast?_append]
        have hm (b : Bool) (h : mask (Int.ofNat n) = b) : mask (n : Int) = b := h
        cases hb : mask (Int.ofNat n) <;> simp [hm _ hb]

theorem zipTailScans_spec {ir : Ir} (wf : IrWF ir) (l : SFiltered) (assign : Nat → IrVal)
    (hs : ∀ (i : Nat) (h : i < l.dflt.size), ∃ s, TmHasSort ir s l.dflt[i])
    (hbody
      : ∀ (mid : Ir) (i : Nat) (h : i < l.dflt.size) s,
          IrWF mid
          → IrExtends ir mid
          → TmHasSort ir s l.dflt[i]
          → Builds mid
              (binders #[.int, s]
                fun vs => do
                  let k := vs[0]!
                  let acc := vs[1]!
                  let p ← addK k (-1)
                  let t ← iteT (← l.mask p) (← l.elem p)[i]! acc
                  return (k, acc, t))
              (fun out (k, acc, t) =>
                TmClosed out k
                ∧ TmClosed out acc
                ∧ TmClosed out t
                ∧ ∀ (p : Int) (v : IrVal),
                    evalTm out assign
                      (bindValue (bindValue (fun _ => .int 0) (bvarId k) (.int p))
                        (bvarId acc) v) t
                    = if evalMasked ir assign l (p - 1) then
                        (evalFilteredElem ir assign l (p - 1))[i]!
                      else
                        v))
    : Builds ir (zipTailScans l)
        fun out prevs =>
          prevs.size = l.dflt.size
          ∧ (∀ a ∈ prevs, TmClosed out a)
          ∧ ∀ (i : Nat) (h : i < prevs.size) (p : Int) (j : Nat),
              prefixPrev (evalMasked ir assign l) p = some j
              → (evalClosed out assign prevs[i]).apply p
                = (evalFilteredElem ir assign l (j : Int))[i]! := by
  let benv : Nat → IrVal := fun _ => .int 0
  let field (i : Nat) (h : i ∈ ([:l.dflt.size] : Std.Legacy.Range)) : GM Tm := do
    let d := l.dflt[i]'h.2.1
    let elem ← srtOf d
    scan elem d fun k acc => do
      let p ← addK k (-1)
      iteT (← l.mask p) (← l.elem p)[i]! acc
  let value (i : Nat) : IrVal := .arr fun p =>
    ((prefixPrev (evalMasked ir assign l) p).map
        (fun j : Nat => (evalFilteredElem ir assign l (j : Int))[i]!)).getD
      (evalClosed ir assign l.dflt[i]!)
  have generated (i : Nat) (hi : i ∈ ([:l.dflt.size] : Std.Legacy.Range)) (mid : Ir)
      (wm : IrWF mid) (em : IrExtends ir mid) :
      Builds mid (field i hi) (Denotes assign benv (value i)) := by
    have idx : i < l.dflt.size := hi.2.1
    obtain ⟨s, sh⟩ := hs i idx
    apply Builds.readSort (sh.extends em)
    apply (scan_spec s l.dflt[i] (fun k acc => do
      let p ← addK k (-1)
      iteT (← l.mask p) (← l.elem p)[i]! acc) assign benv (fun p v =>
        if evalMasked ir assign l (p - 1) then (evalFilteredElem ir assign l (p - 1))[i]! else v)
      (sh.closed.mono em.1) (hbody mid i idx s wm em sh)).mono
    intro out t _ _ ht
    refine ⟨ht.1, ht.2.trans ?_⟩
    unfold value
    rw [evalTm_extends em assign benv _ sh.closed, getElem!_pos l.dflt i idx]
    exact congrArg IrVal.arr (funext
      (evalScan_prefixPrev (evalMasked ir assign l) (fun p => (evalFilteredElem ir assign l p)[i]!)
        (evalClosed ir assign l.dflt[i])))
  apply (buildFields wf l.dflt.size field assign benv value generated).mono
  rintro out prevs _ _ ⟨hl, hv⟩
  refine ⟨hl, ?_, ?_⟩
  · intro a ha
    obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp ha
    exact (hv i hi).1
  · intro i hi p j hj
    have he : evalClosed out assign prevs[i] = value i := (hv i hi).2
    simp only [he, value, IrVal.apply, hj, Option.map_some, Option.getD_some]

set_option maxHeartbeats 1000000 in
theorem SFiltered_zipTail_spec {ir : Ir} (l : SFiltered) (assign : Nat → IrVal)
    (hi : TmClosed ir l.hi)
    (hmask
      : ∀ mid (p : Int),
          IrWF mid
          → IrExtends ir mid
          → Builds mid (l.mask (.int p))
              (Denotes assign (fun _ => .int 0) (.bool (evalMasked ir assign l p))))
    (hranks
      : ∀ mid,
          IrWF mid
          → IrExtends ir mid
          → Builds mid l.ranks
              (Denotes assign (fun _ => .int 0)
                (.arr fun x => .int (prefixRank (evalMasked ir assign l) x))))
    (helem
      : ∀ mid (p : Int),
          IrWF mid
          → IrExtends ir mid
          → Builds mid (l.elem (.int p))
              (fun out ts =>
                ts.map (evalClosed out assign) = evalFilteredElem ir assign l p))
    (width : ∀ i : Nat, (evalFilteredElem ir assign l (i : Int)).size = l.dflt.size)
    (hscans
      : Builds ir (zipTailScans l)
          fun out prevs =>
            prevs.size = l.dflt.size
            ∧ (∀ a ∈ prevs, TmClosed out a)
            ∧ ∀ (i : Nat) (h : i < prevs.size) (p : Int) (j : Nat),
                prefixPrev (evalMasked ir assign l) p = some j
                → (evalClosed out assign prevs[i]).apply p
                  = (evalFilteredElem ir assign l (j : Int))[i]!)
    : Builds ir l.zipTail
        fun out s =>
          evalSFiltered out assign s
          = ((evalSFiltered ir assign l).zip (evalSFiltered ir assign l).tail).map
              (fun (a, b) => a ++ b) := by
  let mask := evalMasked ir assign l
  let benv : Nat → IrVal := fun _ => .int 0
  apply hscans.bind
  rintro out prevs wo eo ⟨hl, hc, hp⟩
  let zipped : SFiltered := {
    hi := l.hi
    mask := fun p => do andL [← l.mask p, ← le (.int 1) (← l.rankAt p)]
    elem := fun p => do return (← prevs.mapM fun prev => select prev p) ++ (← l.elem p)
    dflt := l.dflt ++ l.dflt
  }
  apply Builds.pure wo
  change evalSFiltered out assign zipped = _
  have maskEval (p : Int) :
      evalMasked out assign zipped p = (mask p && decide (1 ≤ prefixRank mask p)) := by
    have hg : Builds out (zipped.mask (.int p))
        (Denotes assign benv (.bool (mask p && decide (1 ≤ prefixRank mask p)))) := by
      apply (hmask out p wo eo).bind
      intro mid keep wm em hm
      have hr := SFiltered_rankAt_spec l assign (Denotes.int mid assign benv p)
        (hranks mid wm (eo.trans em))
      apply hr.bind
      intro fin rt wf ef hf
      have test := le_spec wf (a := .int 1) trivial hf.1 assign benv
      have rank : evalTm fin assign benv rt = .int (prefixRank mask p) := hf.2
      have cmp : decide ((1 : Int) ≤ (prefixRank mask p : Int)) =
          decide (1 ≤ prefixRank mask p) := by
        rw [Bool.eq_iff_iff, decide_eq_true_eq, decide_eq_true_eq]
        omega
      have tb : Builds fin (le (.int 1) rt)
          (Denotes assign benv (.bool (decide (1 ≤ prefixRank mask p)))) := by
        simpa only [rank, evalTm.eq_2, IrVal.asInt, cmp] using test
      apply tb.bind
      intro last t wl el ht
      exact and2_spec wl assign benv (hm.extends (ef.trans el)) ht
    change (let (t, st) := (zipped.mask (.int p)).run out
      (evalClosed st assign t).asBool) = _
    unfold Builds at hg
    generalize (zipped.mask (.int p)).run out = result at hg ⊢
    obtain ⟨t, st⟩ := result
    exact congrArg IrVal.asBool hg.2.2.2
  have elemEval (p : Int) (j : Nat) (hj : prefixPrev mask p = some j) :
      evalFilteredElem out assign zipped p =
        evalFilteredElem ir assign l (j : Int) ++ evalFilteredElem ir assign l p := by
    let rel (st : Ir) (a t : Tm) :=
      Denotes assign benv ((evalClosed out assign a).apply p) st t
    have fields : Builds out (prevs.mapM fun a => select a (.int p))
        (fun st ts => ts.map (evalClosed st assign) = evalFilteredElem ir assign l (j : Int) ∧
          ∀ t ∈ ts, TmClosed st t) := by
      have h := Builds.mapArray wo prevs (fun a => select a (.int p)) rel
        (fun _ _ _ _ e h => h.extends e) (by
          intro st a ws es ha
          have h := select_denotes ws ((hc a ha).mono es.1) (show TmClosed st (.int p) from trivial)
            assign benv
          simpa only [rel, evalClosed, evalTm_extends es assign benv _ (hc a ha), evalTm.eq_2,
            IrVal.asInt] using h)
      apply h.mono
      rintro st ts _ _ ⟨size, vals⟩
      refine ⟨?_, ?_⟩
      · apply Array.ext
        · simp [size, hl, width]
        · intro i hti hwi
          have h : i < ts.size := by simpa using hti
          rw [Array.getElem_map]
          have val : evalClosed st assign ts[i] = (evalClosed out assign (prevs[i]'(size ▸ h))).apply p :=
            (vals i h).2
          rw [val, hp i (size ▸ h) p j hj, getElem!_pos _ i hwi]
      · intro t ht
        obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp ht
        exact (vals i hi).1
    have result : Builds out (zipped.elem (.int p)) fun st ts =>
        ts.map (evalClosed st assign) =
          evalFilteredElem ir assign l (j : Int) ++ evalFilteredElem ir assign l p := by
      apply fields.bind
      rintro mid before wm ext ⟨hb, hbc⟩
      apply (helem mid p wm (eo.trans ext)).bind
      intro fin cur wf ef hcur
      apply Builds.pure wf
      have first : before.map (evalClosed fin assign) = before.map (evalClosed mid assign) :=
        Array.map_congr_left fun t ht => evalTm_extends ef assign benv t (hbc t ht)
      rw [Array.map_append, hcur, first, hb]
    change (let (ts, st) := (zipped.elem (.int p)).run out
      ts.map (evalClosed st assign)) = _
    unfold Builds at result
    generalize (zipped.elem (.int p)).run out = r at result ⊢
    obtain ⟨ts, st⟩ := r
    exact result.2.2
  let n := ((evalClosed ir assign l.hi).asInt + 1).toNat
  have range :
      foldIndices 0 (evalClosed ir assign l.hi).asInt =
        (List.range' 0 n).map (fun i : Nat => (i : Int)) := by
    simp only [foldIndices, Int.sub_zero, Int.zero_add, ← List.range_eq_range', n]
    rfl
  have sameHi : evalClosed out assign zipped.hi = evalClosed ir assign l.hi :=
    evalTm_extends eo assign benv _ hi
  unfold evalSFiltered
  rw [sameHi, range, funext maskEval]
  simp only [List.filter_map, List.map_map, Function.comp_def]
  have eqRows
      : let kept :=
          (List.range' 0 n).filter
            (fun i : Nat => mask (i : Int) && decide (1 ≤ prefixRank mask (i : Int)))
        kept.map (fun i : Nat => evalFilteredElem out assign zipped (i : Int))
        = kept.map
            (fun i : Nat =>
              evalFilteredElem ir assign l (((prefixPrev mask (i : Int)).getD i) : Int)
              ++ evalFilteredElem ir assign l (i : Int)) := by
    apply List.map_congr_left
    intro i member
    have selected := (List.mem_filter.mp member).2
    have present : (prefixPrev mask (i : Int)).isSome = true := by
      rw [prefixPrev_present]
      exact (Iff.of_eq (Bool.and_eq_true _ _)).mp selected |>.2
    cases h : prefixPrev mask (i : Int) with
    | none => simp [h] at present
    | some j => simpa only [h, Option.getD_some] using elemEval (i : Int) j h
  rw [eqRows]
  have paired := zipFromPrefix mask (fun i : Nat => evalFilteredElem ir assign l (i : Int)) 0 n
  have first : prefixPrev mask (0 : Nat) = none := rfl
  simp only [first, Option.map_none] at paired
  change List.map ((fun (x : Array IrVal × Array IrVal) => x.1 ++ x.2) ∘
    (fun i : Nat => (evalFilteredElem ir assign l (((prefixPrev mask (i : Int)).getD i) : Int),
      evalFilteredElem ir assign l (i : Int)))) _ = _
  rw [← List.map_map, paired]

/-! ## Recording effects -/

def evalSends (ir : Ir) (assign : Nat → IrVal) (src : Nat)
    (sends : Array (Tm × Nat × Array Tm))
    : List (CCF.Envelope Nat (Array IrVal)) :=
  sends.toList.filterMap
    fun (pc, dest, msg) =>
      if (evalClosed ir assign pc).asBool then
        some ⟨src, dest, msg.map (evalClosed ir assign)⟩
      else
        none

abbrev ConcreteOutputs := CCF.Outputs Nat (Array IrVal) Unit

def evalOutputs (ir : Ir) (assign : Nat → IrVal) (src : Nat) (eff : Eff)
    : ConcreteOutputs :=
  { outgoing := evalSends ir assign src eff.sends }

def evalEff (ir : Ir) (assign : Nat → IrVal) (src : Nat) (eff : Eff)
    : Option ConcreteOutputs :=
  if (evalClosed ir assign eff.ok).asBool then
    some (evalOutputs ir assign src eff)
  else
    none

theorem sendE_run (ir : Ir) (eff : Eff) (msg : Array Tm) (dest : Nat)
    : ((sendE msg dest).run eff).run ir
      = (((), { eff with sends := eff.sends.push (eff.pc, dest, msg) }), ir) :=
  rfl

theorem sendE_spec (ir : Ir) (eff : Eff) (msg : Array Tm) (dest src : Nat)
    (assign : Nat → IrVal)
    : let ((_, out), outIr) := ((sendE msg dest).run eff).run ir
      evalEff outIr assign src out
      = (evalEff ir assign src eff).bind
          fun outputs =>
            if (evalClosed ir assign eff.pc).asBool then
              (((CCF.Capabilities.record (Notification := Unit) src).send
                  (msg.map (evalClosed ir assign)) dest).run
                outputs).map
                Prod.snd
            else
              some outputs := by
  rw [sendE_run]
  simp only [evalEff, evalOutputs, evalSends, Array.toList_push, List.filterMap_append]
  split
  · split <;> simp [*, CCF.Capabilities.record, StateT.run_modify]
  · rfl

theorem evalSends_extends {a b : Ir} (ext : IrExtends a b) (assign : Nat → IrVal)
    (src : Nat) (sends : Array (Tm × Nat × Array Tm))
    (h : ∀ x ∈ sends.toList, TmClosed a x.1 ∧ ∀ t ∈ x.2.2, TmClosed a t)
    : evalSends b assign src sends = evalSends a assign src sends := by
  unfold evalSends
  generalize sends.toList = xs at h ⊢
  induction xs with
  | nil => rfl
  | cons x xs ih =>
      have tail := ih (fun x hx => h _ (List.mem_cons_of_mem _ hx))
      obtain ⟨pc, dest, msg⟩ := x
      obtain ⟨hc, hm⟩ := h _ List.mem_cons_self
      simp only [List.filterMap_cons, tail]
      unfold evalClosed
      rw [evalTm_extends ext assign (fun _ => .int 0) pc hc]
      have he : msg.map (evalTm b assign (fun _ => .int 0)) =
          msg.map (evalTm a assign (fun _ => .int 0)) :=
        Array.map_congr_left fun t ht => evalTm_extends ext assign (fun _ => .int 0) t (hm t ht)
      rw [he]

theorem guardE_spec {ir : Ir} (wf : IrWF ir) (eff : Eff) (g : Tm) (assign : Nat → IrVal)
    (src : Nat) (pc ok pass : Bool)
    (hp : Denotes assign (fun _ => .int 0) (.bool pc) ir eff.pc)
    (ho : Denotes assign (fun _ => .int 0) (.bool ok) ir eff.ok)
    (hg : Denotes assign (fun _ => .int 0) (.bool pass) ir g)
    (good : NotInput ir assign (fun _ => .int 0) eff.pc)
    (hs : ∀ x ∈ eff.sends.toList, TmClosed ir x.1 ∧ ∀ t ∈ x.2.2, TmClosed ir t)
    : Builds ir ((guardE g).run eff)
        fun out (_, eff') =>
          eff'.pc = eff.pc
          ∧ eff'.sends = eff.sends
          ∧ evalEff out assign src eff'
            = (evalEff ir assign src eff).bind
                fun outputs =>
                  ((guard (!pc || pass = true)
                    : CCF.Effect Nat (Array IrVal) Unit Unit).run
                    outputs).map
                    Prod.snd := by
  have runGuard : ((guardE g).run eff).run ir =
      (do
        let cond ← impliesT eff.pc g
        let enabled ← andL [eff.ok, cond]
        pure ((), { eff with ok := enabled }) : GM (Unit × Eff)).run ir := rfl
  rw [Builds.congr runGuard]
  apply (impliesT_spec wf assign (fun _ => .int 0) hp hg good).bind
  intro mid cond wm em hc
  apply (and2_spec wm assign (fun _ => .int 0) (ho.extends em) hc).bind
  intro out enabled wo eo he
  apply Builds.pure wo
  refine ⟨rfl, rfl, ?_⟩
  have hsend := evalSends_extends (em.trans eo) assign src eff.sends hs
  cases pc <;> cases ok <;> cases pass <;>
    simp [evalEff, evalOutputs, hsend, he.2, ho.2, IrVal.asBool, guard] <;> rfl

def EffClosed (ir : Ir) (eff : Eff) : Prop :=
  TmClosed ir eff.ok
  ∧ ∀ x ∈ eff.sends.toList, TmClosed ir x.1 ∧ ∀ t ∈ x.2.2, TmClosed ir t

theorem EffClosed.extends {a b : Ir} (ext : IrExtends a b) {e : Eff} (h : EffClosed a e)
    : EffClosed b e :=
  ⟨
    h.1.mono ext.1,
    fun x hx =>
      let hk := h.2 x hx
      ⟨hk.1.mono ext.1, fun t ht => (hk.2 t ht).mono ext.1⟩
  ⟩

theorem evalEff_extends {a b : Ir} (ext : IrExtends a b) (assign : Nat → IrVal)
    (src : Nat) {e : Eff} (h : EffClosed a e)
    : evalEff b assign src e = evalEff a assign src e := by
  have ho : evalClosed b assign e.ok = evalClosed a assign e.ok :=
    evalTm_extends ext assign (fun _ => .int 0) _ h.1
  simp only [evalEff, evalOutputs, ho, evalSends_extends ext assign src e.sends h.2]

def runConcreteWhen {α : Type} (pc : Bool) (m : CCF.Effect Nat (Array IrVal) Unit α)
    (outputs : Option ConcreteOutputs)
    : Option ConcreteOutputs :=
  if pc then
    outputs.bind fun o => (m.run o).map Prod.snd
  else
    outputs

/-- A branch implements a concrete effect when its path is active and leaves the
    concrete outputs unchanged when its path is inactive. -/
def SimulatesEffect (ir : Ir) (assign : Nat → IrVal) (src : Nat) (m : EM Unit)
    (concrete : CCF.Effect Nat (Array IrVal) Unit Unit)
    : Prop :=
  ∀ mid eff,
    IrWF mid
    → IrExtends ir mid
    → TmClosed mid eff.pc
    → EffClosed mid eff
    → Builds mid (m.run eff)
        fun out (_, eff') =>
          EffClosed out eff'
          ∧ evalEff out assign src eff'
            = runConcreteWhen (evalClosed mid assign eff.pc).asBool concrete
                (evalEff mid assign src eff)

/-- Relates branch results only on paths that run and successfully commit. -/
def SimulatesBranch {α β : Type} (ir : Ir) (assign : Nat → IrVal) (src : Nat)
    (read : Ir → α → β) (valid : Ir → α → Prop)
    (m : EM α) (concrete : CCF.Effect Nat (Array IrVal) Unit β)
    : Prop :=
  ∀ mid eff,
    IrWF mid
    → IrExtends ir mid
    → TmClosed mid eff.pc
    → EffClosed mid eff
    → Builds mid (m.run eff)
        fun out (value, eff') =>
          EffClosed out eff'
          ∧ valid out value
          ∧ evalEff out assign src eff'
            = runConcreteWhen (evalClosed mid assign eff.pc).asBool concrete
                (evalEff mid assign src eff)
          ∧ ((evalClosed mid assign eff.pc).asBool = true
              → (evalEff mid assign src eff).bind (fun o => (concrete.run o).map Prod.fst)
                = (evalEff out assign src eff').map (fun _ => read out value))

set_option maxHeartbeats 600000 in
theorem sif_spec {α β : Type} [Merge α] {ir : Ir} (wf : IrWF ir)
    (assign : Nat → IrVal) (src : Nat) (eff : Eff) {c : Tm} {pc choose : Bool}
    (hp : Denotes assign (fun _ => .int 0) (.bool pc) ir eff.pc)
    (hc : Denotes assign (fun _ => .int 0) (.bool choose) ir c)
    (ng : NotInput ir assign (fun _ => .int 0) c) (closed : EffClosed ir eff)
    (read : Ir → α → β) (valid : Ir → α → Prop)
    (stable : ∀ a b x, IrExtends a b → valid a x → valid b x ∧ read b x = read a x)
    (t e : EM α) (t' e' : CCF.Effect Nat (Array IrVal) Unit β)
    (ht : SimulatesBranch ir assign src read valid t t')
    (he : SimulatesBranch ir assign src read valid e e')
    (merge
      : ∀ mid a b,
          IrWF mid
          → IrExtends ir mid
          → valid mid a
          → valid mid b
          → Builds mid (Merge.merge c a b)
              fun out x =>
                valid out x ∧ read out x = if choose then read mid a else read mid b)
    : Builds ir ((sif c t e).run eff)
        fun out (x, eff') =>
          EffClosed out eff'
          ∧ valid out x
          ∧ evalEff out assign src eff'
            = runConcreteWhen pc (if choose then t' else e') (evalEff ir assign src eff)
          ∧ (pc = true
              → (evalEff ir assign src eff).bind
                  (fun o => ((if choose then t' else e').run o).map Prod.fst)
                = (evalEff out assign src eff').map (fun _ => read out x)) := by
  let benv : Nat → IrVal := fun _ => .int 0
  have hpc : evalClosed ir assign eff.pc = .bool pc := hp.2
  cases c with
  | int n => have bad := hc.2; simp [evalTm] at bad
  | bool b =>
      have hb : b = choose := by simpa [evalTm] using hc.2
      subst b
      cases choose
      · simpa only [sif, Bool.false_eq_true, ite_false, hpc, IrVal.asBool]
          using he ir eff wf (IrExtends.refl ir) hp.1 closed
      · simpa only [sif, ite_true, hpc, IrVal.asBool]
          using ht ir eff wf (IrExtends.refl ir) hp.1 closed
  | ref id =>
      have hr : ((sif (.ref id) t e).run eff).run ir =
          (do
            let pt ← andL [eff.pc, .ref id]
            let (a, et) ← t.run { eff with pc := pt }
            let pe ← (notT (.ref id) >>= fun nt => andL [eff.pc, nt])
            let (b, ee) ← e.run { et with pc := pe }
            return (← Merge.merge (.ref id) a b, { ee with pc := eff.pc }) : GM (α × Eff)).run ir := rfl
      rw [Builds.congr hr]
      apply (and2_spec wf assign benv hp hc).bind
      intro tr pt wt tx ptEval
      let eft := { eff with pc := pt }
      have etClosed : EffClosed tr eft := closed.extends tx
      apply (ht tr eft wt tx ptEval.1 etClosed).bind
      rintro te ⟨a, et⟩ wte tExt ⟨etClosed', va, tEval, resultT⟩
      let origT := tx.trans tExt
      have otherPc : Builds te (do andL [eff.pc, ← notT (.ref id)])
          (Denotes assign benv (.bool (pc && !choose))) := by
        apply (notT_spec wte assign benv (hc.extends origT) (ng.extends wf origT hc.1)).bind
        intro mid nt wm enx ev
        exact and2_spec wm assign benv (hp.extends (origT.trans enx)) ev
      apply otherPc.bind
      intro er pe we eExt peEval
      let efe := { et with pc := pe }
      have eeClosed : EffClosed er efe := etClosed'.extends eExt
      apply (he er efe we (origT.trans eExt) peEval.1 eeClosed).bind
      rintro ee ⟨b, et'⟩ w' ep ⟨eeClosed', vb, eEval, resultE⟩
      have va' := stable te ee a (eExt.trans ep) va
      apply (merge ee a b w' (origT.trans (eExt.trans ep)) va'.1 vb).bind
      rintro fin x wfin ef ⟨vx, xeval⟩
      apply Builds.pure wfin
      have tInput : evalEff tr assign src eft = evalEff ir assign src eff :=
        evalEff_extends tx assign src closed
      have eInput : evalEff er assign src efe = evalEff te assign src et :=
        evalEff_extends eExt assign src etClosed'
      have ptVal : (evalClosed tr assign eft.pc).asBool = (pc && choose) :=
        congrArg IrVal.asBool ptEval.2
      have peVal : (evalClosed er assign efe.pc).asBool = (pc && !choose) :=
        congrArg IrVal.asBool peEval.2
      have finEval
          : evalEff fin assign src { et' with pc := eff.pc }
            = evalEff ee assign src et' :=
        evalEff_extends ef assign src eeClosed'
      rw [tInput, ptVal] at tEval
      rw [tInput, ptVal] at resultT
      rw [eInput, peVal] at eEval
      rw [eInput, peVal] at resultE
      refine ⟨eeClosed'.extends ef, vx, ?_, ?_⟩
      · rw [finEval, eEval, tEval]
        cases pc <;> cases choose <;> rfl
      · intro active
        subst pc
        rw [finEval, xeval, va'.2]
        cases choose
        · simp only [Bool.true_and, Bool.not_false, Bool.false_eq_true, ite_false,
            runConcreteWhen] at tEval resultE ⊢
          rw [tEval] at resultE
          exact resultE trivial
        · simp only [Bool.true_and, Bool.not_true, Bool.false_eq_true, ite_true,
            ite_false, runConcreteWhen]
            at eEval resultT ⊢
          rw [eEval]
          exact resultT trivial

theorem sif_unit_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal) (src : Nat)
    (eff : Eff) {c : Tm} {pc choose : Bool}
    (hp : Denotes assign (fun _ => .int 0) (.bool pc) ir eff.pc)
    (hc : Denotes assign (fun _ => .int 0) (.bool choose) ir c)
    (ng : NotInput ir assign (fun _ => .int 0) c) (closed : EffClosed ir eff)
    (t e : EM Unit) (t' e' : CCF.Effect Nat (Array IrVal) Unit Unit)
    (ht : SimulatesEffect ir assign src t t') (he : SimulatesEffect ir assign src e e')
    : Builds ir ((sif c t e).run eff)
        fun out (_, eff') =>
          EffClosed out eff'
          ∧ evalEff out assign src eff'
            = runConcreteWhen pc (if choose then t' else e')
                (evalEff ir assign src eff) := by
  have branch (m : EM Unit) (m' : CCF.Effect Nat (Array IrVal) Unit Unit)
      (hm : SimulatesEffect ir assign src m m') :
      SimulatesBranch ir assign src (fun _ _ => ()) (fun _ _ => True) m m' := by
    intro mid eff wm em pc ec
    apply (hm mid eff wm em pc ec).mono
    rintro out ⟨_, eff'⟩ _ _ ⟨hc, he⟩
    refine ⟨hc, trivial, he, ?_⟩
    intro active
    rw [he]
    simp only [runConcreteWhen, active, ite_true]
    cases h : evalEff mid assign src eff with
    | none => rfl
    | some o =>
        simp only [Option.bind_some]
        cases m'.run o with
        | none => rfl
        | some v => cases v.1; rfl
  apply (sif_spec wf assign src eff hp hc ng closed (fun _ _ => ()) (fun _ _ => True)
          (fun _ _ _ _ _ => ⟨trivial, rfl⟩) t e t' e' (branch t t' ht) (branch e e' he)
          (by
            intro mid a b wm _ _ _
            exact Builds.pure wm ⟨trivial, by split <;> rfl⟩)).mono
  rintro out ⟨_, eff'⟩ _ _ ⟨cl, _, he, _⟩
  exact ⟨cl, he⟩

theorem swhen_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal) (src : Nat) (eff : Eff)
    {c : Tm} {pc choose : Bool}
    (hp : Denotes assign (fun _ => .int 0) (.bool pc) ir eff.pc)
    (hc : Denotes assign (fun _ => .int 0) (.bool choose) ir c)
    (ng : NotInput ir assign (fun _ => .int 0) c) (closed : EffClosed ir eff)
    (t : EM Unit) (t' : CCF.Effect Nat (Array IrVal) Unit Unit)
    (ht : SimulatesEffect ir assign src t t')
    : Builds ir ((swhen c t).run eff)
        fun out (_, eff') =>
          EffClosed out eff'
          ∧ evalEff out assign src eff'
            = runConcreteWhen (pc && choose) t' (evalEff ir assign src eff) := by
  have pureSim : SimulatesEffect ir assign src (pure ()) (pure ()) := by
    intro mid eff wm _ _ closed
    apply Builds.pure wm
    refine ⟨closed, ?_⟩
    unfold runConcreteWhen
    split
    · cases evalEff mid assign src eff <;> rfl
    · rfl
  apply (sif_unit_spec wf assign src eff hp hc ng closed t (pure ()) t' (pure ()) ht
          pureSim).mono
  rintro out ⟨_, eff'⟩ _ _ ⟨hw, hh⟩
  refine ⟨hw, hh.trans ?_⟩
  cases pc <;> cases choose <;>
    cases evalEff ir assign src eff <;> rfl

end Consensus.MidTrace.Proofs.GenLib
