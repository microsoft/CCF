module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Encoder.GenLower
public import MidTrace.Proofs.IrSem
public import MidTrace.Proofs.SmtCore

import all MidTrace.Proofs.IrSem
import all MidTrace.Proofs.SmtCore

@[expose] public section

namespace Consensus.MidTrace.Gen

/-- The scalar sort reached by indexing through all array layers. -/
def Srt.leafSort : Srt → Srt
  | .arr elem => elem.leafSort
  | s => s

end Consensus.MidTrace.Gen

namespace Consensus.MidTrace.Proofs.GenLower

open Gen Gen.Dag IrSem
open Smt (Tm)

deriving instance ReflBEq, LawfulBEq for Srt, FoldKind, Op

private theorem tmAge_le_iff (id : Nat) (t : Tm) : tmAge t ≤ id ↔ TmBelow id t := by
  cases t <;> simp [tmAge, TmBelow, Nat.succ_le_iff]

private theorem evalTm_ref_node {ir : Ir} (wf : IrWF ir) (assign benv : Nat → IrVal)
    {id : Nat} (h : id < ir.nodes.size)
    : evalTm ir assign benv (.ref id)
      = evalOp assign benv id ir.nodes[id] (evalTm ir assign) := by
  rw [evalTm, getElem?_pos ir.nodes id h]
  have arg (i : Nat) (d : Tm) (hd : tmAge d ≤ id) :
      tmAge (ir.nodes[id].args[i]?.getD d) ≤ id := by
    rw [Array.getD_getElem?]
    split
    · exact (tmAge_le_iff _ _).2 (wf _ h _ (Array.getElem_mem_toList _))
    · exact hd
  have argBool (i : Nat) (d : Bool) := arg i (.bool d) (Nat.zero_le id)
  have argInt (i : Nat) (d : Int) := arg i (.int d) (Nat.zero_le id)
  cases hop : ir.nodes[id].op <;> simp [evalOp, hop, argBool, argInt]

def tmSort (ir : Ir) : Tm → Option Srt
  | .bool _ => some .bool
  | .int _ => some .int
  | .ref id => ir.nodes[id]?.map Node.srt

def tmBvs (ir : Ir) : Tm → Array Nat
  | .ref id => (ir.nodes[id]?.map Node.bvs).getD #[]
  | _ => #[]

def IsBinder (ir : Ir) (srt : Srt) : Tm → Prop
  | .ref id => ∃ h : id < ir.nodes.size, ir.nodes[id].op = .bvar ∧ ir.nodes[id].srt = srt
  | _ => False

/-- SMT Boolean declarations admit both truth values regardless of the IR interval. -/
def BoolBounds (s : Srt) (lo hi : Option Int) : Prop :=
  s.leafSort = .bool → lo.all (· ≤ 0) ∧ hi.all (1 ≤ ·)

theorem BoolBounds.nonnegative (s : Srt) : BoolBounds s (some 0) none := by
  intro _
  decide

theorem BoolBounds.boolean : BoolBounds .bool (some 0) (some 1) := by
  intro _
  decide

/--
Operand signatures and input invariants used by lowering. Scalar inputs are
binder-free so that the persistent memo gives each input a single declaration.
-/
def NodeTyped (ir : Ir) (node : Node) : Prop :=
  let sig := fun sorts : List Srt => node.args.toList.map (tmSort ir) = sorts.map some
  let args := node.args
  let s := node.srt
  match node.op with
  | .var lo hi =>
      (s = .bool ∨ s = .int) ∧ sig [] ∧ node.bvs = #[] ∧ BoolBounds s lo hi
  | .arrVar lo hi => (∃ e, s = .arr e) ∧ sig [] ∧ BoolBounds s lo hi
  | .zero r => s = r ∧ sig []
  | .bvar => ∃ level : Nat, args = #[.int level, .bool (s == .bool)]
  | .not => s = .bool ∧ sig [.bool]
  | .and | .or => s = .bool ∧ ∀ t ∈ args.toList, tmSort ir t = some .bool
  | .ite => sig [.bool, s, s]
  | .eq => s = .bool ∧ (sig [.bool, .bool] ∨ sig [.int, .int])
  | .le => s = .bool ∧ sig [.int, .int]
  | .add | .sub | .min | .max => s = .int ∧ sig [.int, .int]
  | .mul2 => s = .int ∧ sig [.int]
  | .count => s = .int ∧ ∀ t ∈ args.toList, tmSort ir t = some .bool
  | .select => sig [.arr s, .int]
  | .store => ∃ e, s = .arr e ∧ sig [.arr e, .int, e]
  | .lam => ∃ e, s = .arr e ∧ sig [.int, e] ∧ IsBinder ir .int args[0]!
  | .scan =>
      ∃ e,
        s = .arr e
        ∧ sig [.int, e, e, e]
        ∧ IsBinder ir .int args[0]!
        ∧ IsBinder ir e args[1]!
        ∧ args[0]! ≠ args[1]!
  | .fold kind =>
      IsBinder ir .int args[0]!
      ∧ match kind with
        | .first | .last => sig [.int, .int, .int, .bool, s, s]
        | .sum | .max => s = .int ∧ sig [.int, .int, .int, .bool, .int, .int]
        | .any | .all => s = .bool ∧ ∃ v d, sig [.int, .int, .int, .bool, v, d]

/-- Binder declarations are not evaluated; each binder scopes only its designated operands. -/
def operandScope (node : Node) (i : Nat) : Option (List Nat) :=
  match node.op with
  | .bvar => none
  | .lam =>
      if i = 0 then none else some [bvarId node.args[0]!]
  | .scan =>
      if i < 2 then
        none
      else if i = 3 then
        some [bvarId node.args[0]!, bvarId node.args[1]!]
      else
        some []
  | .fold _ =>
      if i = 0 then
        none
      else if i = 3 ∨ i = 4 then
        some [bvarId node.args[0]!]
      else
        some []
  | _ => some []

structure IrTyped (ir : Ir) : Prop where
  typed : ∀ id (h : id < ir.nodes.size), NodeTyped ir ir.nodes[id]
  bvar
    : ∀ id (h : id < ir.nodes.size),
        ir.nodes[id].op = .bvar → id ∈ ir.nodes[id].bvs.toList
  captures
    : ∀ id (h : id < ir.nodes.size) i (hi : i < ir.nodes[id].args.size) bound,
        operandScope ir.nodes[id] i = some bound
        → ∀ b ∈ (tmBvs ir ir.nodes[id].args[i]).toList,
            b ∉ bound → b ∈ ir.nodes[id].bvs.toList
  requires
    : ∀ t d,
        .require t d ∈ ir.cmds.toList
        → TmBelow ir.nodes.size t ∧ tmBvs ir t = #[] ∧ tmSort ir t = some .bool

/-- Every input has a suitable default for the cells that lowering never reads. -/
def IrBoundsNonempty (ir : Ir) : Prop :=
  ∀ id (h : id < ir.nodes.size),
    match ir.nodes[id].op with
    | .var lo hi | .arrVar lo hi =>
        ∃ v : IrVal, v.hasSort ir.nodes[id].srt ∧ v.inBounds lo hi
    | _ => True

def ofSmt : SmtAst.Val → IrVal
  | .bool b => .bool b
  | .int k => .int k

/-- In a nonempty interval, choose a scalar in bounds without consulting the SMT model. -/
def scalarDefault (lo hi : Option Int) : Srt → IrVal
  | .bool => .bool (!(lo.all (· ≤ 0) && hi.all (0 ≤ ·)))
  | _ => .int (lo.getD (hi.getD 0))

/-- Follow the indices of an outer path from left to right. -/
def atPath (v : IrVal) (path : Array Int) : IrVal :=
  path.foldl IrVal.apply v

@[simp]
theorem atPath_push (v : IrVal) (path : Array Int) (k : Int)
    : atPath v (path.push k) = (atPath v path).apply k := by
  simp [atPath]

def cellMatches (id : Nat) (path : Array Int) : Nat × Array Int × Int × Tm → Bool
  | (n, p, k, _) => n == id && p.push k == path

def assignCell (σ : Nat → SmtAst.Val) (ls : LState) (id : Nat)
    (lo hi : Option Int) (path : Array Int) (s : Srt)
    : IrVal :=
  match ls.baseCells.find? (cellMatches id path) with
  | some (_, _, _, t) => ofSmt (t.eval σ)
  | none => scalarDefault lo hi s

def assignArray (σ : Nat → SmtAst.Val) (ls : LState) (id : Nat) (lo hi : Option Int)
    (path : Array Int)
    : Srt → IrVal
  | .arr elem => .arr fun k => assignArray σ ls id lo hi (path.push k) elem
  | .bool => assignCell σ ls id lo hi path .bool
  | .int => assignCell σ ls id lo hi path .int

/-- Read the values of demanded inputs from the SMT model. -/
def assignOf (σ : Nat → SmtAst.Val) (ir : Ir) (ls : LState) (id : Nat) : IrVal :=
  match ir.nodes[id]? with
  | some node =>
      match node.op with
      | .var lo hi =>
          match ls.memo[id]? with
          | some (.s t) => ofSmt (t.eval σ)
          | _ => scalarDefault lo hi node.srt
      | .arrVar lo hi => assignArray σ ls id lo hi #[] node.srt
      | _ => .int 0
  | none => .int 0

private theorem scalarDefault_ok {s : Srt} {lo hi : Option Int}
    (hs : s = .bool ∨ s = .int) (hv : ∃ v : IrVal, v.hasSort s ∧ v.inBounds lo hi)
    : (scalarDefault lo hi s).hasSort s ∧ (scalarDefault lo hi s).inBounds lo hi := by
  obtain ⟨v, hsort, hbounds⟩ := hv
  rcases hs with rfl | rfl
  · cases v with
    | bool b =>
        refine ⟨trivial, ?_⟩
        by_cases h : lo.all (· ≤ 0) = true ∧ hi.all (0 ≤ ·) = true
        · simp [scalarDefault, IrVal.inBounds, h.1, h.2]
        · have hb : b = true := by
            cases b <;> simp_all [IrVal.inBounds]
          have hfalse : (lo.all (· ≤ 0) && hi.all (0 ≤ ·)) = false := by
            cases h₁ : lo.all (· ≤ 0) <;> cases h₂ : hi.all (0 ≤ ·) <;> simp_all
          simpa [scalarDefault, IrVal.inBounds, hfalse, hb] using hbounds
    | _ => simp [IrVal.hasSort] at hsort
  · cases v with
    | int k =>
        cases lo <;> cases hi <;> simp_all [scalarDefault, IrVal.hasSort, IrVal.inBounds]
        omega
    | _ => simp [IrVal.hasSort] at hsort

private theorem assignArray_ok (σ : Nat → SmtAst.Val) (ls : LState) (id : Nat)
    (lo hi : Option Int) (path : Array Int) (s : Srt)
    (defaultExists : ∃ v : IrVal, v.hasSort s ∧ v.inBounds lo hi)
    (cellsOK
      : ∀ p k t,
          (id, p, k, t) ∈ ls.baseCells.toList
          → path.size ≤ (p.push k).size
          → (ofSmt (t.eval σ)).hasSort (srtAfter s ((p.push k).size - path.size))
            ∧ (ofSmt (t.eval σ)).inBounds lo hi)
    : (assignArray σ ls id lo hi path s).hasSort s
      ∧ (assignArray σ ls id lo hi path s).inBounds lo hi := by
  cases s with
  | arr e =>
      have hv (k : Int) : ∃ v : IrVal, v.hasSort e ∧ v.inBounds lo hi := by
        obtain ⟨v, hs, hb⟩ := defaultExists
        cases v with
        | arr f => exact ⟨f k, hs k, hb k⟩
        | _ => simp [IrVal.hasSort] at hs
      have hk (k : Int) := assignArray_ok σ ls id lo hi (path.push k) e (hv k) (by
        intro p j t hm hsize
        have hpath : path.size ≤ (p.push j).size := by simp at hsize ⊢; omega
        have h := cellsOK p j t hm hpath
        have hi : (p.push j).size - path.size = (p.push j).size - (path.push k).size + 1 := by
          simp only [Array.size_push] at hsize ⊢
          omega
        rwa [hi, srtAfter] at h)
      exact ⟨fun k => (hk k).1, fun k => (hk k).2⟩
  | bool | int =>
      simp only [assignArray, assignCell]
      split
      next n p k t hf =>
        have he := Array.find?_some hf
        have ⟨hn, hp⟩ : n = id ∧ p.push k = path := by simpa [cellMatches] using he
        subst n
        have ⟨i, hi, hentry, _⟩ := (Array.find?_eq_some_iff_getElem.mp hf).2
        have hm : (id, p, k, t) ∈ ls.baseCells.toList :=
          hentry ▸ Array.getElem_mem_toList hi
        simpa [hp, srtAfter] using cellsOK p k t hm (hp.symm ▸ Nat.le_refl _)
      next =>
        exact scalarDefault_ok (by simp) defaultExists

theorem BoolBounds.inBounds {s : Srt} {lo hi : Option Int} (h : BoolBounds s lo hi)
    (hs : s.leafSort = .bool) (b : Bool)
    : (IrVal.bool b).inBounds lo hi := by
  obtain ⟨hl, hh⟩ := h hs
  cases lo <;> cases hi <;> cases b <;> simp_all [IrVal.inBounds] <;> omega

theorem assignOf_ok {σ : Nat → SmtAst.Val} {ir : Ir} {ls : LState}
    (typed : IrTyped ir) (nonempty : IrBoundsNonempty ir)
    (scalarOK
      : ∀ id (h : id < ir.nodes.size) lo hi t,
          ir.nodes[id].op = .var lo hi
          → ls.memo[id]? = some (.s t)
          → (ofSmt (t.eval σ)).hasSort ir.nodes[id].srt
            ∧ (ofSmt (t.eval σ)).inBounds lo hi)
    (arrayOK
      : ∀ id (h : id < ir.nodes.size) lo hi path k t,
          ir.nodes[id].op = .arrVar lo hi
          → (id, path, k, t) ∈ ls.baseCells.toList
          → (ofSmt (t.eval σ)).hasSort (srtAfter ir.nodes[id].srt (path.size + 1))
            ∧ (ofSmt (t.eval σ)).inBounds lo hi)
    : AssignOK ir (assignOf σ ir ls) := by
  intro id h
  have ht := typed.typed id h
  have hv := nonempty id h
  simp only [assignOf, getElem?_pos, h]
  cases hop : ir.nodes[id].op <;> simp only [NodeTyped, hop] at ht hv ⊢
  case var lo hi =>
    cases hm : ls.memo[id]? with
    | none => exact scalarDefault_ok ht.1 hv
    | some v =>
        cases v with
        | s t => exact scalarOK id h lo hi t hop hm
        | a _ => exact scalarDefault_ok ht.1 hv
  case arrVar lo hi =>
    apply assignArray_ok σ ls id lo hi #[] ir.nodes[id].srt hv
    intro p k t hm _
    simpa using arrayOK id h lo hi p k t hop hm
  all_goals trivial

/-- The result sort along a path that does not index past a scalar. -/
def pathSort (s : Srt) : List Int → Option Srt
  | [] => some s
  | _ :: ks =>
      match s with
      | .arr elem => pathSort elem ks
      | _ => none

private theorem atPath_assignArray (σ : Nat → SmtAst.Val) (ls : LState) (id : Nat)
    (lo hi : Option Int) (pre : Array Int) (ks : List Int) (s leaf : Srt)
    (h : pathSort s ks = some leaf)
    : atPath (assignArray σ ls id lo hi pre s) ks.toArray
      = assignArray σ ls id lo hi (pre ++ ks.toArray) leaf := by
  induction ks generalizing s pre with
  | nil =>
      have hs : s = leaf := by simpa [pathSort] using h
      subst leaf
      simp [atPath]
  | cons k ks ih =>
      cases s with
      | arr e =>
          have he := ih (pre.push k) e (by simpa [pathSort] using h)
          simp only [atPath, List.foldl_toArray, List.foldl_cons, assignArray, IrVal.apply] at he ⊢
          rw [he]
          congr 1
          apply Array.toList_inj.mp
          simp
      | _ => simp [pathSort] at h

/-- Every allocation of the same scalar cell must name the same SMT atom. -/
def CellsCoherent (ls : LState) : Prop :=
  ∀ id p k t p' k' t',
    (id, p, k, t) ∈ ls.baseCells.toList
    → (id, p', k', t') ∈ ls.baseCells.toList
    → p.push k = p'.push k'
    → t = t'

private theorem assignCell_found {σ : Nat → SmtAst.Val} {ls : LState}
    {id : Nat} {lo hi : Option Int} {s : Srt} {p : Array Int} {k : Int} {t : Tm}
    (coherent : CellsCoherent ls) (hm : (id, p, k, t) ∈ ls.baseCells.toList)
    : assignCell σ ls id lo hi (p.push k) s = ofSmt (t.eval σ) := by
  unfold assignCell
  split
  next n p' k' t' hf =>
    have ⟨hn, hp⟩ : n = id ∧ p'.push k' = p.push k := by
      simpa only [cellMatches, Bool.and_eq_true, beq_iff_eq] using Array.find?_some hf
    subst n
    obtain ⟨i, hi, hentry, _⟩ := (Array.find?_eq_some_iff_getElem.mp hf).2
    have hm' : (id, p', k', t') ∈ ls.baseCells.toList :=
      hentry ▸ Array.getElem_mem_toList hi
    rw [coherent id p' k' t' p k t hm' hm hp]
  next hf =>
    exact False.elim
      ((Array.find?_eq_none.mp hf) _ (by simpa using hm) (by simp [cellMatches]))

/-- The SMT valuation and the IR assignment agree at every declared input. -/
structure InputsFit (ir : Ir) (ls : LState) (σ : Nat → SmtAst.Val) (assign : Nat → IrVal)
    : Prop where
  scalar
    : ∀ id (h : id < ir.nodes.size) lo hi t,
        ir.nodes[id].op = .var lo hi
        → ls.memo[id]? = some (.s t)
        → assign id = ofSmt (t.eval σ)
  cell
    : ∀ id path k t,
        (id, path, k, t) ∈ ls.baseCells.toList
        → atPath (assign id) (path.push k) = ofSmt (t.eval σ)

theorem assignOf_fits {σ : Nat → SmtAst.Val} {ir : Ir} {ls : LState}
    (coherent : CellsCoherent ls)
    (cellTypes
      : ∀ id path k t,
          (id, path, k, t) ∈ ls.baseCells.toList
          → ∃ (h : id < ir.nodes.size) (lo hi : Option Int) (s : Srt),
              ir.nodes[id].op = .arrVar lo hi
              ∧ pathSort ir.nodes[id].srt (path.push k).toList = some s
              ∧ (s = .bool ∨ s = .int))
    : InputsFit ir ls σ (assignOf σ ir ls) := by
  constructor
  · intro id h lo hi t hop hm
    simp [assignOf, getElem?_pos, h, hop, hm]
  · intro id p k t hm
    obtain ⟨h, lo, hi, s, hop, hsort, hs⟩ := cellTypes id p k t hm
    have he := atPath_assignArray σ ls id lo hi #[] (p.push k).toList _ _ hsort
    simp only [assignOf, getElem?_pos ir.nodes id h, hop]
    rcases hs with rfl | rfl <;>
      simp only [Array.toArray_toList, Array.empty_append, assignArray] at he <;>
      exact he.trans (assignCell_found coherent hm)

private theorem pathSort_after {s leaf : Srt} {ks : List Int}
    (h : pathSort s ks = some leaf)
    : srtAfter s ks.length = leaf := by
  induction ks generalizing s with
  | nil => simpa [pathSort, srtAfter] using h
  | cons _ ks ih =>
      cases s with
      | arr e => exact ih h
      | _ => simp [pathSort] at h

private theorem atPath_ok {v : IrVal} {s leaf : Srt} {lo hi : Option Int} {ks : List Int}
    (hs : v.hasSort s) (hv : v.inBounds lo hi) (h : pathSort s ks = some leaf)
    : (atPath v ks.toArray).hasSort leaf ∧ (atPath v ks.toArray).inBounds lo hi := by
  induction ks generalizing s v with
  | nil =>
      have he : s = leaf := by simpa [pathSort] using h
      subst leaf
      exact ⟨hs, hv⟩
  | cons k ks ih =>
      cases s with
      | arr e =>
          cases v with
          | arr f => simpa [atPath, IrVal.apply] using ih (hs k) (hv k) (by exact h)
          | _ => simp [IrVal.hasSort] at hs
      | _ => simp [pathSort] at h

/-- Every model of the current script gives this declared input its required sort and bounds. -/
structure Declared (enc : Smt.Enc) (t : Tm) (s : Srt) (lo hi : Option Int) : Prop where
  atomSort : Smt.AtomSort enc (s == .bool) t
  valid
    : ∀ σ,
        Smt.Models σ enc.cmds
        → (ofSmt (t.eval σ)).hasSort s ∧ (ofSmt (t.eval σ)).inBounds lo hi

theorem Declared.scope {e : Smt.Enc} {t : Tm} {s : Srt} {lo hi : Option Int}
    (h : Declared e t s lo hi)
    : Smt.AtomScoped e.infos.size t :=
  h.atomSort.scoped

theorem Declared.mono {e f : Smt.Enc} {t : Tm} {s : Srt} {lo hi : Option Int}
    (h : Declared e t s lo hi) (ext : e.Extends f)
    : Declared f t s lo hi :=
  ⟨h.atomSort.mono ext, fun σ hm => h.valid σ (ext.models hm)⟩

theorem declare_declared {enc : Smt.Enc} (wf : enc.WF) {s : Srt} {lo hi : Option Int}
    (hs : s = .bool ∨ s = .int) (hb : BoolBounds s lo hi)
    : let r := (Smt.declare (s == .bool) lo hi).run enc
      Declared r.2 r.1 s lo hi := by
  have hr := Smt.declare_spec wf (s == .bool) lo hi
  refine ⟨hr.sort, ?_⟩
  intro σ hm
  rcases hs with rfl | rfl
  · have h := hr.sort.eval hr.wf hm
    cases he : ((Smt.declare true lo hi).run enc).1.eval σ with
    | bool b =>
        simp only [show (Srt.bool == Srt.bool) = true from rfl, he, ofSmt]
        exact ⟨trivial, hb.inBounds rfl b⟩
    | int k =>
        simp only [show (Srt.bool == Srt.bool) = true from rfl, he, SmtAst.Val.hasSort]
          at h
        contradiction
  · simp only [show (Srt.int == Srt.bool) = false from rfl, Smt.run_declare] at hm ⊢
    obtain ⟨_, hsort, hbound⟩ := Smt.declare_models.mp hm
    cases hv : σ enc.infos.size with
    | bool b => simp [hv, SmtAst.Val.hasSort] at hsort
    | int k =>
        simpa [hv, SmtAst.Atom.eval, Smt.intVal, Smt.declareInfo, Smt.InBounds, ofSmt,
          IrVal.hasSort, IrVal.inBounds] using hbound

/-- The typed input declarations that have been demanded so far. -/
structure InputState (ir : Ir) (ls : LState) (enc : Smt.Enc) : Prop where
  coherent : CellsCoherent ls
  scalar
    : ∀ id (h : id < ir.nodes.size) lo hi t,
        ir.nodes[id].op = .var lo hi
        → ls.memo[id]? = some (.s t)
        → Declared enc t ir.nodes[id].srt lo hi
  cell
    : ∀ id path k t,
        (id, path, k, t) ∈ ls.baseCells.toList
        → ∃ (h : id < ir.nodes.size) (lo hi : Option Int) (s : Srt),
            ir.nodes[id].op = .arrVar lo hi
            ∧ pathSort ir.nodes[id].srt (path.push k).toList = some s
            ∧ (s = .bool ∨ s = .int)
            ∧ Declared enc t s lo hi

theorem InputState.empty (ir : Ir) (enc : Smt.Enc) : InputState ir {} enc := by
  constructor
  · simp [CellsCoherent]
  · intro _ _ _ _ _ _ h
    simp at h
  · simp

theorem InputState.mono {ir : Ir} {ls : LState} {e f : Smt.Enc}
    (h : InputState ir ls e) (ext : e.Extends f)
    : InputState ir ls f :=
  ⟨
    h.coherent,
    fun _ _ _ _ _ hop hm => (h.scalar _ _ _ _ _ hop hm).mono ext,
    fun _ _ _ _ hm => by
      obtain ⟨hn, lo, hi, s, hop, ht, hs, hd⟩ := h.cell _ _ _ _ hm
      exact ⟨hn, lo, hi, s, hop, ht, hs, hd.mono ext⟩
  ⟩

theorem InputState.completion {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (h : InputState ir ls enc) (typed : IrTyped ir) (nonempty : IrBoundsNonempty ir)
    {σ : Nat → SmtAst.Val} (hm : Smt.Models σ enc.cmds)
    : AssignOK ir (assignOf σ ir ls) ∧ InputsFit ir ls σ (assignOf σ ir ls) := by
  constructor
  · apply assignOf_ok typed nonempty (fun _ _ _ _ _ hop ht => (h.scalar _ _ _ _ _ hop ht).valid σ hm)
    intro id hn lo hi p k t hop he
    obtain ⟨hn', lo', hi', s, hop', ht, _, hd⟩ := h.cell id p k t he
    have ⟨rfl, rfl⟩ := Op.arrVar.inj (hop.symm.trans hop')
    simpa [← pathSort_after ht] using hd.valid σ hm
  · apply assignOf_fits h.coherent
    intro id p k t hm
    obtain ⟨hn, lo, hi, s, hop, ht, hs, _⟩ := h.cell id p k t hm
    exact ⟨hn, lo, hi, s, hop, ht, hs⟩

private theorem eval_agree {e : Smt.Enc} {t : Tm} {σ τ : Nat → SmtAst.Val}
    (ht : Smt.AtomScoped e.infos.size t) (ha : Smt.agreeOn e.infos.size σ τ)
    : t.eval σ = t.eval τ := by
  cases t with
  | ref id => exact (ha id ht).symm
  | _ => rfl

theorem InputState.agree {ir : Ir} {ls : LState} {e : Smt.Enc}
    (h : InputState ir ls e) {σ τ : Nat → SmtAst.Val} (ha : Smt.agreeOn e.infos.size σ τ)
    {assign : Nat → IrVal} (fit : InputsFit ir ls σ assign)
    : InputsFit ir ls τ assign := by
  constructor
  · intro id hi lo up t hop hm
    rw [fit.scalar id hi lo up t hop hm, eval_agree (h.scalar id hi lo up t hop hm).scope ha]
  · intro id p k t hm
    obtain ⟨_, _, _, _, _, _, _, hd⟩ := h.cell id p k t hm
    rw [fit.cell id p k t hm, eval_agree hd.scope ha]

private def withBinder (env : Nat → IrVal) (id : Nat) (v : IrVal) (b : Nat) : IrVal :=
  if b == id then v else env b

private theorem bvarId_getD (args : Array Tm) (i : Nat)
    : bvarId (args[i]?.getD (.int 0)) = bvarId args[i]! := by
  by_cases h : i < args.size
  · simp [h, getElem!_pos]
  · simp [h, getElem!_neg, bvarId]
    rfl

/-- The capture set is sufficient to determine a term's value, including all of its cells. -/
theorem evalTm_congr_benv {ir : Ir} (wf : IrWF ir) (wt : IrTyped ir)
    (assign a b : Nat → IrVal) (t : Tm)
    (agree : ∀ i ∈ (tmBvs ir t).toList, a i = b i)
    : evalTm ir assign a t = evalTm ir assign b t := by
  cases t with
  | bool _ | int _ => simp [evalTm]
  | ref id =>
      by_cases h : id < ir.nodes.size
      · rw [evalTm_ref_node wf assign a h, evalTm_ref_node wf assign b h]
        let n := ir.nodes[id]
        change evalOp assign a id n _ = evalOp assign b id n _
        have hcap : ∀ i ∈ n.bvs.toList, a i = b i := by
          simpa [tmBvs, getElem?_pos, h, n] using agree
        have arg (i : Nat) (d : Tm) (hd : tmAge d = 0) (scope : List Nat)
            (hs : operandScope n i = some scope) (l r : Nat → IrVal)
            (hr : ∀ k, k ∈ scope ∨ k ∈ n.bvs.toList → l k = r k) :
            evalTm ir assign l (n.args[i]?.getD d) = evalTm ir assign r (n.args[i]?.getD d) := by
          by_cases hi : i < n.args.size
          · simp only [getElem?_pos n.args i hi, Option.getD_some]
            have hbelow := wf id h n.args[i] (Array.getElem_mem_toList hi)
            have hage : tmAge n.args[i] < tmAge (.ref id) :=
              Nat.lt_succ_of_le ((tmAge_le_iff id n.args[i]).2 hbelow)
            apply evalTm_congr_benv wf wt assign l r n.args[i]
            intro k hk
            by_cases hmem : k ∈ scope
            · exact hr _ (.inl hmem)
            · exact hr _ (.inr (wt.captures id h i hi scope hs k hk hmem))
          · rw [getElem?_neg n.args i hi]
            cases d <;> simp_all [tmAge, evalTm]
        have plain (i : Nat) (d : Tm) (hd : tmAge d = 0) (hs : operandScope n i = some [])
            : evalTm ir assign a (n.args[i]?.getD d)
              = evalTm ir assign b (n.args[i]?.getD d) :=
          arg i d hd [] hs a b (by simpa using hcap)
        have single (i : Nat) (d : Tm) (hd : tmAge d = 0) (v : IrVal)
            (hs : operandScope n i = some [bvarId n.args[0]!]) :
            evalTm ir assign (withBinder a (bvarId n.args[0]!) v) (n.args[i]?.getD d) =
              evalTm ir assign (withBinder b (bvarId n.args[0]!) v) (n.args[i]?.getD d) := by
          apply arg i d hd _ hs
          intro k hk
          rcases hk with hk | hk
          · simp at hk
            simp [hk, withBinder]
          · simp [withBinder, hcap k hk]
        cases hop : n.op
        case bvar =>
          simp only [evalOp, hop]
          exact hcap id (wt.bvar id h hop)
        case lam =>
          simp only [evalOp, hop, Array.getD_eq_getD_getElem?, bvarId_getD]
          congr 1
          funext k
          exact single 1 (.int 0) rfl (.int k) (by simp [operandScope, hop])
        case scan =>
          have hi := plain 2 (.int 0) rfl (by simp [operandScope, hop])
          have hs (k : Int) (prev : IrVal) :
              evalTm ir assign
                  (withBinder (withBinder a (bvarId n.args[0]!) (.int k)) (bvarId n.args[1]!) prev)
                  (n.args[3]?.getD (.int 0)) =
                evalTm ir assign
                  (withBinder (withBinder b (bvarId n.args[0]!) (.int k)) (bvarId n.args[1]!) prev)
                  (n.args[3]?.getD (.int 0)) := by
            apply arg 3 (.int 0) rfl [bvarId n.args[0]!, bvarId n.args[1]!]
              (by simp [operandScope, hop])
            intro x hx
            rcases hx with hx | hx
            · simp at hx
              rcases hx with rfl | rfl <;> simp [withBinder]
            · simp [withBinder, hcap x hx]
          have he : (fun k v =>
              evalTm ir assign
                (withBinder (withBinder a (bvarId n.args[0]!) (.int k)) (bvarId n.args[1]!) v)
                (n.args[3]?.getD (.int 0))) =
              (fun k v =>
              evalTm ir assign
                (withBinder (withBinder b (bvarId n.args[0]!) (.int k)) (bvarId n.args[1]!) v)
                (n.args[3]?.getD (.int 0))) := funext fun k => funext (hs k)
          simp only [evalOp, hop, Array.getD_eq_getD_getElem?, bvarId_getD, hi]
          exact congrArg (fun step => IrVal.arr (evalScan (evalTm ir assign b
            (n.args[2]?.getD (.int 0))) step)) he
        case fold kind =>
          have hlo := plain 1 (.int 0) rfl (by simp [operandScope, hop])
          have hhi := plain 2 (.int 0) rfl (by simp [operandScope, hop])
          have hd := plain 5 (.int 0) rfl (by simp [operandScope, hop])
          have hc := fun k : Int =>
            single 3 (.bool false) rfl (.int k) (by simp [operandScope, hop])
          have hv := fun k : Int =>
            single 4 (.int 0) rfl (.int k) (by simp [operandScope, hop])
          simp only [evalOp, hop, Array.getD_eq_getD_getElem?, bvarId_getD, hlo, hhi, hd]
          congr 1
          · exact funext fun k => congrArg IrVal.asBool (hc k)
          · exact funext hv
        all_goals
          have hB (i : Nat) (x : Bool) :=
            plain i (.bool x) rfl (by simp [operandScope, hop])
          have hI (i : Nat) (x : Int) :=
            plain i (.int x) rfl (by simp [operandScope, hop])
          simp [evalOp, hop, Array.getD_eq_getD_getElem?, hB, hI]
      · rw [evalTm, evalTm, getElem?_neg ir.nodes id h]
termination_by tmAge t

/-- Interpret the SMT atoms in a lowering environment as denotational variables. -/
def evalBEnv (σ : Nat → SmtAst.Val) (env : BEnv) (b : Nat) : IrVal :=
  ofSmt ((env.getD b (.int 0)).eval σ)

theorem evalBEnv_insert (σ : Nat → SmtAst.Val) (env : BEnv) (b : Nat) (t : Tm) (i : Nat)
    : evalBEnv σ (env.insert b t) i
      = if i == b then ofSmt (t.eval σ) else evalBEnv σ env i := by
  by_cases h : i = b
  · simp [evalBEnv, h]
  · simp [evalBEnv, h, Ne.symm h, Std.HashMap.getD_insert]

private theorem bindEnvFold_lookup (bs : List Nat) (env initial : BEnv) (i : Nat)
    : (bs.foldl (fun acc b => acc.insert b (env.getD b (.int 0))) initial).getD i (.int 0)
      = if i ∈ bs then env.getD i (.int 0) else initial.getD i (.int 0) := by
  induction bs generalizing initial with
  | nil => simp
  | cons b bs ih =>
      rw [List.foldl_cons, ih, Std.HashMap.getD_insert]
      by_cases h : b = i
      · subst b
        simp
      · by_cases he : i ∈ bs <;> simp [h, Ne.symm h, he]

private theorem insert_zip_self (bs : List Nat) (env initial : BEnv)
    : (bs.zip (bs.map (fun b => env.getD b (.int 0)))).foldl
        (fun acc (p : Nat × Tm) => acc.insert p.1 p.2) initial
      = bs.foldl (fun acc b => acc.insert b (env.getD b (.int 0))) initial := by
  induction bs generalizing initial with
  | nil => rfl
  | cons b bs ih => exact ih (initial.insert b (env.getD b (.int 0)))

theorem bindEnv_agrees (bs : Array Nat) (env : BEnv) {i : Nat} (h : i ∈ bs.toList)
    : (bindEnv bs (bs.map fun b => env.getD b (.int 0))).getD i (.int 0)
      = env.getD i (.int 0) := by
  change ((forIn (bs.zip (bs.map fun b => env.getD b (.int 0))) (∅ : BEnv) fun p e =>
    pure (.yield (e.insert p.1 p.2)) : Id BEnv).run).getD i (.int 0) = _
  rw [← Array.forIn_toList, Array.toList_zip, Array.toList_map]
  rw [List.forIn_pure_yield_eq_foldl]
  change ((bs.toList.zip (bs.toList.map (fun b => env.getD b (.int 0)))).foldl
      (fun acc (p : Nat × Tm) => acc.insert p.1 p.2) (∅ : BEnv)).getD i (.int 0) = _
  rw [insert_zip_self, bindEnvFold_lookup, ite_eq_left h]

theorem evalTm_restore_bindings {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    (assign : Nat → IrVal) (σ : Nat → SmtAst.Val) (env : BEnv) (t : Tm)
    : let bvs := tmBvs ir t
      let captured := bindEnv bvs (bvs.map fun b => env.getD b (.int 0))
      evalTm ir assign (evalBEnv σ captured) t = evalTm ir assign (evalBEnv σ env) t := by
  apply evalTm_congr_benv dag typed
  intro i hi
  simp only [evalBEnv, bindEnv_agrees (tmBvs ir t) env hi]

private theorem evalScan_nonpos (init : IrVal) (step : Int → IrVal → IrVal) {k : Int}
    (hk : k ≤ 0)
    : evalScan init step k = init := by
  simp [evalScan, hk]

private theorem evalScan_pos (init : IrVal) (step : Int → IrVal → IrVal) {k : Int}
    (hk : 0 < k)
    : evalScan init step k = step k (evalScan init step (k - 1)) := by
  have hp : ¬ k ≤ 0 := by omega
  have hn : k.toNat = (k - 1).toNat + 1 := by omega
  have he : ((k - 1).toNat + 1 : Nat) = k.toNat := hn.symm
  have hc : Int.ofNat ((k - 1).toNat + 1) = k := by
    rw [he]
    exact Int.toNat_of_nonneg (by omega)
  rw [evalScan, ite_eq_right hp]
  rw [hn, evalScan.go.eq_2, hc]
  congr 1
  by_cases h : k - 1 ≤ 0
  · rw [evalScan_nonpos init step h]
    have h0 : (k - 1).toNat = 0 := by omega
    rw [h0, evalScan.go.eq_1]
  · simp [evalScan, h]

private theorem find?_eq_filter_head {α : Type} (cond : α → Bool) (xs : List α)
    : xs.find? cond = (xs.filter cond).head? := by
  induction xs with
  | nil => rfl
  | cons a xs ih =>
      rw [List.find?_cons, List.filter_cons]
      cases cond a
      · simp only [Bool.false_eq_true, ↓reduceIte]
        exact ih
      · simp only [↓reduceIte, List.head?_cons]

private theorem sorted_max_eq_last (xs : List Int) (sorted : xs.Pairwise (· ≤ ·))
    : xs.max? = xs.getLast? := by
  cases he : xs.getLast? with
  | none =>
      have hx := List.getLast?_eq_none_iff.mp he
      subst xs
      rfl
  | some k =>
      obtain ⟨ys, rfl⟩ := List.getLast?_eq_some_iff.mp he
      have h := List.pairwise_append.mp sorted
      apply List.max?_eq_some_iff.mpr
      refine ⟨by simp, ?_⟩
      intro a ha
      simp only [List.mem_append, List.mem_singleton] at ha
      rcases ha with ha | rfl
      · exact h.2.2 _ ha k (by simp)
      · omega

/-- The `maxIndex` optimization computes the last matching index, retaining the default floor. -/
private theorem evalFold_maxIndex (lo hi default : Int) (cond : Int → Bool)
    : evalFold .max lo hi cond IrVal.int (.int default)
      = .int
          (max default (evalFold .last lo hi cond IrVal.int (.int default)).asInt) := by
  unfold evalFold
  by_cases h : hi < lo
  · simp [h, IrVal.asInt]
  · simp only [h, ↓reduceIte, IrVal.asInt]
    let xs := (List.range (hi - lo + 1).toNat).map fun off => lo + Int.ofNat off
    have hor : xs.Pairwise (· ≤ ·) := by
      apply List.pairwise_map.mpr
      refine List.pairwise_lt_range.imp ?_
      intro a b hab
      change lo + (a : Int) ≤ lo + (b : Int)
      omega
    have hf : xs.reverse.find? cond = (xs.filter cond).getLast? := by
      rw [find?_eq_filter_head, List.filter_reverse, List.head?_reverse]
    change .int (xs.foldl (fun acc k => if cond k then max acc k else acc) default) =
      IrVal.int (max default ((match xs.reverse.find? cond with
        | some k => IrVal.int k
        | none => .int default)).asInt)
    rw [← List.foldl_filter, List.foldl_max, sorted_max_eq_last _ (hor.filter cond), hf]
    cases (xs.filter cond).getLast? <;> rfl

private def interval (lo hi : Int) : List Int :=
  (List.range (hi - lo + 1).toNat).map fun off => lo + Int.ofNat off

private theorem mem_interval (lo hi k : Int) : k ∈ interval lo hi ↔ lo ≤ k ∧ k ≤ hi := by
  simp only [interval, List.mem_map, List.mem_range]
  change (∃ i : Nat, i < (hi - lo + 1).toNat ∧ lo + (i : Int) = k) ↔ _
  constructor
  · rintro ⟨i, hi, rfl⟩
    omega
  · intro ⟨hl, hh⟩
    exact ⟨(k - lo).toNat, by omega, by omega⟩

private theorem interval_order (lo hi : Int) : (interval lo hi).Pairwise (· < ·) := by
  apply List.pairwise_map.mpr
  refine List.pairwise_lt_range.imp ?_
  intro a b h
  change lo + (a : Int) < lo + (b : Int)
  omega

private def inInterval (lo hi k : Int) : Bool := decide (lo ≤ k ∧ k ≤ hi)

/-- Guard filtering over a conservative interval enumerates exactly the indices in the model. -/
private theorem interval_guard {first top lo hi : Int} (lower : first ≤ lo)
    (upper : hi ≤ top)
    : (interval first top).filter (inInterval lo hi) = interval lo hi := by
  have left := (interval_order first top).filter (inInterval lo hi)
  have right := interval_order lo hi
  have nodup {xs : List Int} (h : xs.Pairwise (· < ·)) : xs.Nodup :=
    h.imp (fun e => Int.ne_of_lt e)
  apply List.Perm.eq_of_pairwise (le := (· < ·))
    (fun a b _ _ h₁ h₂ => by omega) left right
  apply (List.perm_ext_iff_of_nodup (nodup left) (nodup right)).2
  intro k
  simp only [List.mem_filter, mem_interval, inInterval, decide_eq_true_eq]
  omega

private def foldList (kind : FoldKind) (ks : List Int) (cond : Int → Bool)
    (val : Int → IrVal) (default : IrVal)
    : IrVal :=
  match kind with
  | .any => .bool (ks.any cond)
  | .all => .bool (ks.all cond)
  | .first => ((ks.find? cond).map val).getD default
  | .last => ((ks.reverse.find? cond).map val).getD default
  | .sum =>
      .int
        (ks.foldl (fun acc k => if cond k then acc + (val k).asInt else acc)
          default.asInt)
  | .max =>
      .int
        (ks.foldl (fun acc k => if cond k then max acc (val k).asInt else acc)
          default.asInt)

private theorem all_filter_guard {α : Type} (guard check : α → Bool) (xs : List α)
    : (xs.filter guard).all check = xs.all (fun a => !guard a || check a) := by
  induction xs with
  | nil => rfl
  | cons a xs ih =>
      rw [List.filter_cons]
      cases h : guard a <;> simp [h, ih]

private theorem any_filter_guard {α : Type} (guard check : α → Bool) (xs : List α)
    : (xs.filter guard).any check = xs.any (fun a => guard a && check a) := by
  induction xs with
  | nil => rfl
  | cons a xs ih =>
      rw [List.filter_cons]
      cases h : guard a <;> simp [h, ih]

private theorem foldList_filter (kind : FoldKind) (ks : List Int)
    (guard cond : Int → Bool) (val : Int → IrVal) (default : IrVal)
    : foldList kind (ks.filter guard) cond val default
      = foldList kind ks
          (fun a => if kind == .all then !guard a || cond a else guard a && cond a) val
          default := by
  have find (xs : List Int) :
      (xs.filter guard).find? cond = xs.find? (fun a => guard a && cond a) := by
    simp
  cases kind
  · simp [foldList, ← List.filter_reverse, find]
  · simp [foldList, find]
  · simp [foldList]
  · simp [foldList]
  · simp only [foldList, List.foldl_filter, beq_iff_eq, reduceCtorEq, ↓reduceIte]
    congr 1
    apply congrArg (fun f => ks.foldl f default.asInt)
    funext a k
    cases guard k <;> cases cond k <;> rfl
  · simp only [foldList, List.foldl_filter, beq_iff_eq, reduceCtorEq, ↓reduceIte]
    congr 1
    apply congrArg (fun f => ks.foldl f default.asInt)
    funext a k
    cases guard k <;> cases cond k <;> rfl

private def foldTest (all : Bool) (lower upper : Int) (pred : Int → Bool) (k : Int)
    : Bool :=
  if all then !inInterval lower upper k || pred k else inInterval lower upper k && pred k

private theorem guard_false_test {all g c : Bool} (h : g = false)
    : (if all then !g || c else g && c) = all := by
  subst g
  cases all <;> rfl

private def winningPick (picks : List (Bool × IrVal)) (fallback : IrVal) : IrVal :=
  picks.foldr (fun (test, v) rest => if test then v else rest) fallback

private theorem winningPick_append (a b : List (Bool × IrVal)) (fallback : IrVal)
    : winningPick (a ++ b) fallback = winningPick a (winningPick b fallback) := by
  simp [winningPick]

private theorem winningPick_reverse (picks : List (Bool × IrVal)) (fallback : IrVal)
    : picks.reverse.foldl (fun rest (test, v) => if test then v else rest) fallback
      = winningPick picks fallback := by
  rw [← List.foldr_reverse]
  simp [winningPick]

private theorem winningPick_find (ks : List Int) (test : Int → Bool)
    (value : Int → IrVal) (default : IrVal)
    : winningPick (ks.map fun k => (test k, value k)) default
      = ((ks.find? test).map value).getD default := by
  induction ks with
  | nil => rfl
  | cons k ks ih =>
      unfold winningPick at ih ⊢
      rw [List.map_cons, List.foldr_cons, List.find?_cons]
      change (if test k then value k else _) = _
      cases test k
      · rw [ite_eq_right (by simp)]
        exact ih
      · rw [ite_eq_left (by simp)]
        rfl

private theorem evalFold_interval (kind : FoldKind) (lo hi : Int)
    (cond : Int → Bool) (val : Int → IrVal) (default : IrVal)
    (scalarDefault : kind = .sum ∨ kind = .max → ∃ d : Int, default = .int d)
    : evalFold kind lo hi cond val default
      = foldList kind (interval lo hi) cond val default := by
  by_cases h : hi < lo
  · have he : (hi - lo + 1).toNat = 0 := by omega
    cases kind
    case sum =>
      obtain ⟨_, rfl⟩ := scalarDefault (.inl rfl)
      simp [evalFold, h, foldList, interval, he, IrVal.asInt]
    case max =>
      obtain ⟨_, rfl⟩ := scalarDefault (.inr rfl)
      simp [evalFold, h, foldList, interval, he, IrVal.asInt]
    all_goals simp [evalFold, h, foldList, interval, he]
  · cases kind <;> simp only [evalFold, h, ↓reduceIte, foldList, interval]
    all_goals split <;> rename_i hh <;> rw [hh] <;> rfl

/-- The symbolic guards recover exactly the denotational fold from conservative endpoints. -/
private theorem evalFold_guarded (kind : FoldKind) {first top lo hi : Int}
    (lower : first ≤ lo) (upper : hi ≤ top) (cond : Int → Bool)
    (val : Int → IrVal) (default : IrVal)
    (scalarDefault : kind = .sum ∨ kind = .max → ∃ d : Int, default = .int d)
    : evalFold kind lo hi cond val default
      = foldList kind (interval first top)
          (fun k =>
            if kind == .all then
              !inInterval lo hi k || cond k
            else
              inInterval lo hi k && cond k) val default := by
  rw [evalFold_interval kind lo hi cond val default scalarDefault,
    ← interval_guard lower upper]
  exact foldList_filter kind (interval first top) (inInterval lo hi) cond val default

private def readCases (i hi : Int) (cell : Int → IrVal) : Nat → IrVal
  | 0 => cell hi
  | n + 1 =>
      if i = hi - (n + 1 : Nat) then cell (hi - (n + 1 : Nat)) else readCases i hi cell n

private theorem readCases_exact (i hi : Int) (cell : Int → IrVal) (n : Nat)
    (inRange : hi - (n : Int) ≤ i ∧ i ≤ hi)
    : readCases i hi cell n = cell i := by
  induction n with
  | zero =>
      have eq : i = hi := by omega
      simp [readCases, eq]
  | succ n ih =>
      rw [readCases]
      split
      · rename_i h
        rw [h]
      · exact ih (by omega)

/-- Interpret an interned array without reading or mutating the cell cache. -/
def evalAV (ir : Ir) (ls : LState) (σ : Nat → SmtAst.Val) (assign : Nat → IrVal) (i : Nat)
    : IrVal :=
  match ls.avs[i]? with
  | some (.base id path) => atPath (assign id) path
  | some (.zero s) => IrVal.default s
  | some (.node id ev) =>
      let bvs := tmBvs ir (.ref id)
      evalTm ir assign (evalBEnv σ (bindEnv bvs ev)) (.ref id)
  | some (.ite c a b) =>
      let j := if (ofSmt (c.eval σ)).asBool then a else b
      if _ : j < i then evalAV ir ls σ assign j else .int 0
  | none => .int 0
termination_by i

theorem evalAV_extends {ir : Ir} {ls ls' : LState} {σ : Nat → SmtAst.Val}
    {assign : Nat → IrVal} (h : ∀ i, i < ls.avs.size → ls'.avs[i]? = ls.avs[i]?)
    {i : Nat} (hi : i < ls.avs.size)
    : evalAV ir ls' σ assign i = evalAV ir ls σ assign i := by
  induction i using Nat.strongRecOn with
  | ind i ih =>
      rw [evalAV, evalAV, h i hi]
      split
      case h_4 _ c a b _ =>
        let j := if (ofSmt (c.eval σ)).asBool then a else b
        change (if _ : j < i then evalAV ir ls' σ assign j else .int 0) =
          if _ : j < i then evalAV ir ls σ assign j else .int 0
        by_cases hj : j < i
        · simp only [dite_eq_left hj]
          exact ih j hj (Nat.lt_trans hj hi)
        · simp [hj]
      all_goals rfl

/-- Representation of a value is independent of the memo and cell caches. -/
def evalVal (ir : Ir) (ls : LState) (σ : Nat → SmtAst.Val) (assign : Nat → IrVal)
    : Val → IrVal
  | .s t => ofSmt (t.eval σ)
  | .a i => evalAV ir ls σ assign i

/-- Agreement on the pre-existing descriptors after interning more arrays. -/
def AVPrefix (a b : LState) : Prop :=
  a.avs.size ≤ b.avs.size ∧ ∀ i, i < a.avs.size → b.avs[i]? = a.avs[i]?

theorem AVPrefix.refl (a : LState) : AVPrefix a a :=
  ⟨Nat.le_refl _, fun _ _ => rfl⟩

theorem AVPrefix.trans {a b c : LState} (ab : AVPrefix a b) (bc : AVPrefix b c)
    : AVPrefix a c :=
  ⟨
    Nat.le_trans ab.1 bc.1,
    fun i h => (bc.2 i (Nat.lt_of_lt_of_le h ab.1)).trans (ab.2 i h)
  ⟩

def ValScoped (ls : LState) (enc : Smt.Enc) : Val → Prop
  | .s t => Smt.AtomScoped enc.infos.size t
  | .a i => i < ls.avs.size

theorem ValScoped.mono {a b : LState} {e f : Smt.Enc} {v : Val}
    (h : ValScoped a e v) (ha : AVPrefix a b) (he : e.Extends f)
    : ValScoped b f v := by
  cases v with
  | a i => exact Nat.lt_of_lt_of_le h ha.1
  | s t =>
      cases t with
      | ref i => exact Nat.lt_of_lt_of_le h he.size
      | _ => trivial

theorem evalVal_extends {ir : Ir} {ls ls' : LState} {σ : Nat → SmtAst.Val} {enc : Smt.Enc}
    {assign : Nat → IrVal} {v : Val} (ha : AVPrefix ls ls') (hv : ValScoped ls enc v)
    : evalVal ir ls' σ assign v = evalVal ir ls σ assign v := by
  cases v with
  | a i => exact evalAV_extends ha.2 hv
  | s t => rfl

private def descriptorSort (ir : Ir) (ls : LState) (i : Nat) : Option Srt :=
  match ls.avs[i]? with
  | some (.base id p) => (ir.nodes[id]?).bind fun n => pathSort n.srt p.toList
  | some (.node id _) => (ir.nodes[id]?).map Node.srt
  | some (.zero s) => some s
  | some (.ite _ left _) =>
      if _ : left < i then descriptorSort ir ls left else none
  | none => none
termination_by i

private theorem descriptorSort_prefix {ir : Ir} {a b : LState} (h : AVPrefix a b)
    {i : Nat} (hi : i < a.avs.size)
    : descriptorSort ir a i = descriptorSort ir b i := by
  induction i using Nat.strongRecOn with
  | ind i ih =>
      rw [descriptorSort, descriptorSort, h.2 i hi]
      split
      case h_4 _ _ left _ _ =>
        by_cases hl : left < i
        · simp only [dite_eq_left hl]
          exact ih left hl (Nat.lt_trans hl hi)
        · simp only [dite_eq_right hl]
      all_goals rfl

private theorem descriptorSort_defined {ir : Ir} {ls : LState} {i : Nat} {s : Srt}
    (hs : descriptorSort ir ls i = some s)
    : i < ls.avs.size := by
  by_cases h : i < ls.avs.size
  · exact h
  · rw [descriptorSort, getElem?_neg ls.avs i h] at hs
    cases hs

private def ValueShape (ir : Ir) (ls : LState) (s : Srt) : Val → Prop
  | .a id => descriptorSort ir ls id = some s
  | .s _ => True

private theorem ValueShape.mono {ir : Ir} {a b : LState} {s : Srt} {v : Val}
    (h : ValueShape ir a s v) (prefix_ : AVPrefix a b)
    : ValueShape ir b s v := by
  cases v
  case s => trivial
  case a =>
    exact (descriptorSort_prefix prefix_ (descriptorSort_defined h)).symm.trans h

private def ValSort (ls : LState) (enc : Smt.Enc) : Srt → Val → Prop
  | .arr _, .a i => i < ls.avs.size
  | .bool, .s t => Smt.AtomSort enc true t
  | .int, .s t => Smt.AtomSort enc false t
  | _, _ => False

private theorem ValSort.mono {a b : LState} {e f : Smt.Enc} {s : Srt} {v : Val}
    (h : ValSort a e s v) (ha : AVPrefix a b) (he : e.Extends f)
    : ValSort b f s v := by
  cases s <;> cases v <;> first
    | exact h.elim
    | exact Smt.AtomSort.mono h he
    | exact Nat.lt_of_lt_of_le h ha.1

private def BindingTyping (ir : Ir) (state : LState × Smt.Enc) (env : BEnv) (t : Tm)
    : Prop :=
  ∀ id (h : id < ir.nodes.size),
    id ∈ (tmBvs ir t).toList
    → ir.nodes[id].op = .bvar
    → ValSort state.1 state.2 ir.nodes[id].srt (.s (env.getD id (.int 0)))

private theorem BindingTyping.extend {ir : Ir} {a b : LState × Smt.Enc} {env : BEnv}
    {t : Tm} (h : BindingTyping ir a env t) (ha : AVPrefix a.1 b.1) (he : a.2.Extends b.2)
    : BindingTyping ir b env t :=
  fun id hi occurs binder => (h id hi occurs binder).mono ha he

/-- Structural sorts for array descriptors and the values cached from their cells. -/
private structure ArrayTyping (ir : Ir) (state : LState × Smt.Enc) : Prop where
  descriptors
    : ∀ (i : Nat) (desc : AV),
        state.1.avs[i]? = some desc
        → match desc with
          | .zero s => ∃ elem, s = .arr elem
          | .base id path =>
              ∃ (hi : id < ir.nodes.size) (lo up : Option Int) (elem : Srt),
                ir.nodes[id].op = .arrVar lo up
                ∧ pathSort ir.nodes[id].srt path.toList = some (.arr elem)
          | .node id key =>
              ∃ (hi : id < ir.nodes.size) (elem : Srt),
                ir.nodes[id].srt = .arr elem
                ∧ ir.nodes[id].bvs.size = key.size
                ∧ (ir.nodes[id].op = .store
                    ∨ ir.nodes[id].op = .lam
                    ∨ ir.nodes[id].op = .scan)
          | .ite cond left right =>
              Smt.AtomSort state.2 true cond
              ∧ ∃ elem,
                  descriptorSort ir state.1 left = some (.arr elem)
                  ∧ descriptorSort ir state.1 right = some (.arr elem)
  cells
    : ∀ (i : Nat) (k : Int) (v : Val),
        state.1.cells[(i, k)]? = some v
        → ∃ elem,
            descriptorSort ir state.1 i = some (.arr elem)
            ∧ ValSort state.1 state.2 elem v
            ∧ match v with
              | .s _ => True
              | .a j => descriptorSort ir state.1 j = some elem
  captures
    : ∀ (av id : Nat) (key : Array Tm),
        state.1.avs[av]? = some (AV.node id key)
        → BindingTyping ir state (bindEnv (tmBvs ir (.ref id)) key) (.ref id)
  memoShape
    : ∀ (id : Nat) (h : id < ir.nodes.size) (v : Val),
        state.1.memo[id]? = some v → ValueShape ir state.1 ir.nodes[id].srt v
  boundShape
    : ∀ (id : Nat) (h : id < ir.nodes.size) (key : Array Tm) (v : Val),
        state.1.bound[(id, key)]? = some v → ValueShape ir state.1 ir.nodes[id].srt v

private theorem ArrayTyping.empty (ir : Ir) (enc : Smt.Enc)
    : ArrayTyping ir ({}, enc) := by
  constructor <;> simp

private theorem ArrayTyping.cached {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (typed : ArrayTyping ir (ls, enc)) {av : Nat} {s : Srt} {k : Int} {v : Val}
    (want : descriptorSort ir ls av = some (.arr s)) (found : ls.cells[(av, k)]? = some v)
    : ValSort ls enc s v := by
  obtain ⟨t, hs, hv, _⟩ := typed.cells av k v found
  have he := Srt.arr.inj (Option.some.inj (hs.symm.trans want))
  subst t
  exact hv

private theorem ArrayTyping.extendSmt {ir : Ir} {ls : LState} {e f : Smt.Enc}
    (h : ArrayTyping ir (ls, e)) (ext : e.Extends f)
    : ArrayTyping ir (ls, f) := by
  constructor
  · intro i av hv
    have ht := h.descriptors i av hv
    cases av
    · exact ht
    · exact ht
    · exact ht
    · exact ⟨ht.1.mono ext, ht.2⟩
  · intro i k v hv
    obtain ⟨s, hs, hval, hd⟩ := h.cells i k v hv
    refine ⟨s, hs, ?_, hd⟩
    cases s <;> cases v <;> first | exact hval.elim | exact Smt.AtomSort.mono hval ext | exact hval
  · intro av id key found
    exact (h.captures av id key found).extend (.refl _) ext
  · exact h.memoShape
  · exact h.boundShape

private theorem ArrayTyping.installCell {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (typed : ArrayTyping ir (ls, enc)) {av : Nat} {s : Srt} {k : Int} {v : Val}
    (avType : descriptorSort ir ls av = some (.arr s)) (vType : ValSort ls enc s v)
    (nested : ValueShape ir ls s v)
    {out : LState} (arrays : out.avs = ls.avs)
    (memo : out.memo = ls.memo) (bound : out.bound = ls.bound)
    (cache
      : ∀ i j,
          out.cells[(i, j)]? = if (av, k) = (i, j) then some v else ls.cells[(i, j)]?)
    : ArrayTyping ir (out, enc) := by
  have avs : AVPrefix ls out := ⟨by rw [arrays]; exact Nat.le_refl _, fun _ _ => by rw [arrays]⟩
  have sortSame (i : Nat) (s : Srt) (h : descriptorSort ir ls i = some s) :
      descriptorSort ir out i = some s :=
    (descriptorSort_prefix avs (descriptorSort_defined h)).symm.trans h
  constructor
  · intro i a ha
    change out.avs[i]? = some a at ha
    rw [arrays] at ha
    have ht := typed.descriptors i a ha
    cases a
    · exact ht
    · exact ht
    · exact ht
    · obtain ⟨h, elem, hl, hr⟩ := ht
      exact ⟨h, elem, sortSame _ _ hl, sortSame _ _ hr⟩
  · intro i j w hw
    change out.cells[(i, j)]? = some w at hw
    rw [cache] at hw
    split at hw
    · rename_i eq
      obtain ⟨rfl, rfl⟩ := Prod.mk.inj eq
      cases Option.some.inj hw
      refine ⟨s, sortSame _ _ avType, ?_, ?_⟩
      · cases s <;> cases v <;> try exact vType
        exact Nat.lt_of_lt_of_le vType avs.1
      · cases v
        · trivial
        · exact sortSame _ _ nested
    · obtain ⟨elem, hsort, hv, hn⟩ := typed.cells i j w hw
      refine ⟨elem, sortSame _ _ hsort, ?_, ?_⟩
      · cases elem <;> cases w <;> try exact hv
        exact Nat.lt_of_lt_of_le hv avs.1
      · cases w
        · trivial
        · exact sortSame _ _ hn
  · intro i id key found
    have old : ls.avs[i]? = some (.node id key) := arrays ▸ found
    exact (typed.captures i id key old).extend avs (.refl _)
  · intro id hi v found
    exact (typed.memoShape id hi v (memo ▸ found)).mono avs
  · intro id hi key v found
    exact (typed.boundShape id hi key v (bound ▸ found)).mono avs

private theorem ArrayTyping.installAV {ir : Ir} {ls out : LState} {enc : Smt.Enc}
    (typed : ArrayTyping ir (ls, enc)) (av : AV) (arrays : out.avs = ls.avs.push av)
    (cells : out.cells = ls.cells) (memo : out.memo = ls.memo)
    (bound : out.bound = ls.bound)
    (capture
      : ∀ id key,
          av = .node id key
          → BindingTyping ir (ls, enc) (bindEnv (tmBvs ir (.ref id)) key) (.ref id))
    (value
      : match av with
        | .zero s => ∃ elem, s = .arr elem
        | .base id path =>
            ∃ (hi : id < ir.nodes.size) (lo up : Option Int) (elem : Srt),
              ir.nodes[id].op = .arrVar lo up
              ∧ pathSort ir.nodes[id].srt path.toList = some (.arr elem)
        | .node id key =>
            ∃ (hi : id < ir.nodes.size) (elem : Srt),
              ir.nodes[id].srt = .arr elem
              ∧ ir.nodes[id].bvs.size = key.size
              ∧ (ir.nodes[id].op = .store
                  ∨ ir.nodes[id].op = .lam
                  ∨ ir.nodes[id].op = .scan)
        | .ite c a b =>
            Smt.AtomSort enc true c
            ∧ ∃ elem,
                descriptorSort ir ls a = some (.arr elem)
                ∧ descriptorSort ir ls b = some (.arr elem))
    : ArrayTyping ir (out, enc) := by
  have ha : AVPrefix ls out := ⟨by simp [arrays], fun _ h => by
    rw [arrays, Array.getElem?_push, ite_eq_right (Nat.ne_of_lt h)]⟩
  have sortSame (i : Nat) (s : Srt) (h : descriptorSort ir ls i = some s) :
      descriptorSort ir out i = some s :=
    (descriptorSort_prefix ha (descriptorSort_defined h)).symm.trans h
  constructor
  · intro i d hd
    change out.avs[i]? = some d at hd
    rw [arrays, Array.getElem?_push] at hd
    have ht : match d with
      | .zero s => ∃ elem, s = .arr elem
      | .base id path =>
        ∃ (hi : id < ir.nodes.size) (lo up : Option Int) (elem : Srt),
          ir.nodes[id].op = .arrVar lo up ∧ pathSort ir.nodes[id].srt path.toList = some (.arr elem)
      | .node id key =>
        ∃ (hi : id < ir.nodes.size) (elem : Srt),
          ir.nodes[id].srt = .arr elem ∧ ir.nodes[id].bvs.size = key.size ∧
            (ir.nodes[id].op = .store ∨ ir.nodes[id].op = .lam ∨ ir.nodes[id].op = .scan)
      | .ite c a b =>
        Smt.AtomSort enc true c ∧
          ∃ elem, descriptorSort ir ls a = some (.arr elem) ∧ descriptorSort ir ls b = some (.arr elem) := by
      split at hd
      · have he := Option.some.inj hd
        subst d
        cases av <;> exact value
      · cases d <;> exact typed.descriptors i _ hd
    cases d
    · exact ht
    · exact ht
    · exact ht
    · obtain ⟨h, elem, hl, hr⟩ := ht
      exact ⟨h, elem, sortSame _ _ hl, sortSame _ _ hr⟩
  · intro i k v hv
    change out.cells[(i, k)]? = some v at hv
    rw [cells] at hv
    obtain ⟨s, hs, hval, nested⟩ := typed.cells i k v hv
    refine ⟨s, sortSame _ _ hs, ?_, ?_⟩
    · cases s <;> cases v <;> try exact hval
      exact Nat.lt_of_lt_of_le hval ha.1
    · cases v
      · trivial
      · exact sortSame _ _ nested
  · intro i id key found
    change out.avs[i]? = some (.node id key) at found
    rw [arrays, Array.getElem?_push] at found
    split at found
    · exact (capture id key (Option.some.inj found)).extend ha (.refl _)
    · exact (typed.captures i id key found).extend ha (.refl _)
  · intro id hi v found
    exact (typed.memoShape id hi v (memo ▸ found)).mono ha
  · intro id hi key v found
    exact (typed.boundShape id hi key v (bound ▸ found)).mono ha

private theorem ValSort.scope {ls : LState} {enc : Smt.Enc} {s : Srt} {v : Val}
    (h : ValSort ls enc s v)
    : ValScoped ls enc v := by
  cases s <;> cases v <;> first | exact h.elim | exact h | exact Smt.AtomSort.scoped h

/-- An IR command as a predicate on the denotational input assignment. -/
def CmdHolds (ir : Ir) (assign : Nat → IrVal) : Cmd → Prop
  | .instr _ => True
  | .require t _ => evalClosed ir assign t = .bool true

/-- SMT models with an already chosen assignment to the IR inputs. -/
def FitsModel (ir : Ir) (ls : LState) (enc : Smt.Enc) (assign : Nat → IrVal) : Prop :=
  ∃ σ, Smt.Models σ enc.cmds ∧ InputsFit ir ls σ assign

/-- A prefix transition preserves the meaning of the old inputs, and extends compatible models. -/
structure LoweringExtension (ir : Ir) (a b : LState × Smt.Enc) : Prop where
  avs : AVPrefix a.1 b.1
  script : a.2.Extends b.2
  scans : ∀ i, a.1.scans.getD i 0 ≤ b.1.scans.getD i 0
  restrict : ∀ σ assign, InputsFit ir b.1 σ assign → InputsFit ir a.1 σ assign
  extend
    : ∀ σ assign,
        AssignOK ir assign
        → Smt.Models σ a.2.cmds
        → InputsFit ir a.1 σ assign
        → ∃ τ,
            Smt.agreeOn a.2.infos.size σ τ
            ∧ Smt.Models τ b.2.cmds
            ∧ InputsFit ir b.1 τ assign

theorem LoweringExtension.refl (ir : Ir) (a : LState × Smt.Enc)
    : LoweringExtension ir a a :=
  ⟨
    .refl _,
    .refl _,
    fun _ => Int.le_refl _,
    fun _ _ h => h,
    fun σ _ _ hm hf => ⟨σ, fun _ _ => rfl, hm, hf⟩
  ⟩

theorem LoweringExtension.trans {ir : Ir} {a b c : LState × Smt.Enc}
    (ab : LoweringExtension ir a b) (bc : LoweringExtension ir b c)
    : LoweringExtension ir a c := by
  refine ⟨ab.avs.trans bc.avs, ab.script.trans bc.script,
    fun i => Int.le_trans (ab.scans i) (bc.scans i),
    fun σ assign fit => ab.restrict σ assign (bc.restrict σ assign fit), ?_⟩
  intro σ assign hok hm hf
  obtain ⟨τ, hτ, hmτ, hfτ⟩ := ab.extend σ assign hok hm hf
  obtain ⟨υ, hυ, hmυ, hfυ⟩ := bc.extend τ assign hok hmτ hfτ
  exact ⟨υ, fun i hi => (hυ i (Nat.lt_of_lt_of_le hi ab.script.size)).trans (hτ i hi), hmυ, hfυ⟩

theorem LoweringExtension.models {ir : Ir} {a b : LState × Smt.Enc}
    (h : LoweringExtension ir a b) {assign : Nat → IrVal} (hok : AssignOK ir assign)
    : FitsModel ir b.1 b.2 assign ↔ FitsModel ir a.1 a.2 assign := by
  constructor
  · intro ⟨σ, hm, hf⟩
    exact ⟨σ, h.script.models hm, h.restrict σ assign hf⟩
  · intro ⟨σ, hm, hf⟩
    obtain ⟨τ, _, hmτ, hfτ⟩ := h.extend σ assign hok hm hf
    exact ⟨τ, hmτ, hfτ⟩

theorem LoweringExtension.ofSmt {ir : Ir} {ls : LState} {e f : Smt.Enc}
    (hi : InputState ir ls e) (hf : Smt.ConsExt e f)
    : LoweringExtension ir (ls, e) (ls, f) := by
  refine ⟨.refl _, hf.extension, fun _ => Int.le_refl _, fun _ _ h => h, ?_⟩
  intro σ assign _ hm fit
  obtain ⟨τ, hag, hmτ⟩ := hf.models σ hm
  exact ⟨τ, hag, hmτ, hi.agree hag fit⟩

/-- A scalar atom represents the given intermediate value in every paired model. -/
structure AtomRefines (ir : Ir) (state : LState × Smt.Enc) (s : Bool) (t : Tm)
    (value : (Nat → SmtAst.Val) → (Nat → IrVal) → IrVal)
    : Prop where
  sort : Smt.AtomSort state.2 s t
  value_eq
    : ∀ σ assign,
        AssignOK ir assign
        → Smt.Models σ state.2.cmds
        → InputsFit ir state.1 σ assign
        → ofSmt (t.eval σ) = value σ assign

theorem AtomRefines.mono {ir : Ir} {a b : LState × Smt.Enc} {s : Bool} {t : Tm} {value}
    (h : AtomRefines ir a s t value) (he : LoweringExtension ir a b)
    : AtomRefines ir b s t value :=
  ⟨
    h.sort.mono he.script,
    fun σ assign hok hm fit =>
      h.value_eq σ assign hok (he.script.models hm) (he.restrict σ assign fit)
  ⟩

theorem AtomRefines.congr {ir : Ir} {state : LState × Smt.Enc} {s : Bool} {t : Tm}
    {v w : (Nat → SmtAst.Val) → (Nat → IrVal) → IrVal}
    (h : AtomRefines ir state s t v)
    (he
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ state.2.cmds
          → InputsFit ir state.1 σ assign
          → v σ assign = w σ assign)
    : AtomRefines ir state s t w :=
  ⟨
    h.sort,
    fun σ assign hok hm fit =>
      (h.value_eq σ assign hok hm fit).trans (he σ assign hok hm fit)
  ⟩

private theorem ofSmt_boolVal (v : SmtAst.Val) : (ofSmt v).asBool = Smt.boolVal v := by
  cases v <;> rfl

private theorem ofSmt_intVal {v : SmtAst.Val} (h : v.hasSort false)
    : (ofSmt v).asInt = Smt.intVal v := by
  cases v
  · rfl
  · cases h

private theorem ofSmt_eqScalar {v w : SmtAst.Val} {s : Bool}
    (hv : v.hasSort s) (hw : w.hasSort s)
    : (ofSmt v).eqScalar (ofSmt w) = decide (v = w) := by
  cases s <;> cases v <;> cases w <;> simp_all [SmtAst.Val.hasSort, ofSmt, IrVal.eqScalar]
  all_goals exact Bool.eq_iff_iff.mpr (by simp)

private theorem AtomRefines.ofTermSpec {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {r : Tm × Smt.Enc} {formula : (Nat → SmtAst.Val) → SmtAst.Val} {s : Bool}
    (op : Smt.TermSpec enc r s formula)
    {value : (Nat → SmtAst.Val) → (Nat → IrVal) → IrVal}
    (he
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ enc.cmds
          → InputsFit ir ls σ assign
          → ofSmt (formula σ) = value σ assign)
    : AtomRefines ir (ls, r.2) s r.1 value :=
  ⟨
    op.sort,
    fun σ assign hok hm hf =>
      (congrArg ofSmt (op.eval σ hm)).trans
        (he σ assign hok (op.extension.extension.models hm) hf)
  ⟩

private theorem AtomRefines.bool {ir : Ir} {state : LState × Smt.Enc} (b : Bool)
    : AtomRefines ir state true (.bool b) (fun _ _ => .bool b) :=
  ⟨rfl, fun _ _ _ _ _ => rfl⟩

private theorem AtomRefines.int {ir : Ir} {state : LState × Smt.Enc} (i : Int)
    : AtomRefines ir state false (.int i) (fun _ _ => .int i) :=
  ⟨rfl, fun _ _ _ _ _ => rfl⟩

private theorem AtomRefines.not {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {a : Tm} {v} (wf : enc.WF) (h : AtomRefines ir (ls, enc) true a v)
    : let r := (Smt.notT a).run enc
      AtomRefines ir (ls, r.2) true r.1 fun σ assign => .bool (!(v σ assign).asBool) := by
  apply AtomRefines.ofTermSpec (Smt.notT_spec wf h.sort)
  intro σ assign hok hm hf
  rw [← h.value_eq σ assign hok hm hf, ofSmt_boolVal]
  rfl

private theorem AtomRefines.intVal_eq {ir : Ir} {state : LState × Smt.Enc} {t : Tm} {v}
    (h : AtomRefines ir state false t v) (wf : state.2.WF) {σ : Nat → SmtAst.Val}
    {assign : Nat → IrVal} (hok : AssignOK ir assign) (hm : Smt.Models σ state.2.cmds)
    (fit : InputsFit ir state.1 σ assign)
    : Smt.intVal (t.eval σ) = (v σ assign).asInt := by
  rw [← h.value_eq σ assign hok hm fit]
  exact (ofSmt_intVal (h.sort.eval wf hm)).symm

private theorem AtomRefines.int₂ {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {a b : Tm} {x y} {op : Tm × Smt.Enc} {s : Bool} (wf : enc.WF)
    (ha : AtomRefines ir (ls, enc) false a x) (hb : AtomRefines ir (ls, enc) false b y)
    (f : Int → Int → SmtAst.Val)
    (hs
      : Smt.TermSpec enc op s
          (fun σ => f (Smt.intVal (a.eval σ)) (Smt.intVal (b.eval σ))))
    : AtomRefines ir (ls, op.2) s op.1
        fun σ assign =>
          ofSmt (f (x σ assign).asInt (y σ assign).asInt) := by
  apply AtomRefines.ofTermSpec hs
  intro σ assign hok hm hf
  rw [ha.intVal_eq wf hok hm hf, hb.intVal_eq wf hok hm hf]

private theorem AtomRefines.double {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {a : Tm} {x} (wf : enc.WF) (ha : AtomRefines ir (ls, enc) false a x)
    : let op := (Smt.doubleT a).run enc
      AtomRefines ir (ls, op.2) false op.1
        fun σ assign => .int (2 * (x σ assign).asInt) := by
  apply AtomRefines.ofTermSpec (Smt.doubleT_spec wf ha.sort)
  intro σ assign hok hm hf
  rw [ha.intVal_eq wf hok hm hf]
  rfl

private theorem AtomRefines.eq {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {a b : Tm} {x y} {s : Bool} (wf : enc.WF)
    (ha : AtomRefines ir (ls, enc) s a x) (hb : AtomRefines ir (ls, enc) s b y)
    : let r := (Smt.eqT a b).run enc
      AtomRefines ir (ls, r.2) true r.1
        fun σ assign => .bool (IrVal.eqScalar (x σ assign) (y σ assign)) := by
  apply AtomRefines.ofTermSpec (Smt.eqT_spec wf ha.sort hb.sort)
  intro σ assign hok hm hf
  rw [← ha.value_eq σ assign hok hm hf, ← hb.value_eq σ assign hok hm hf,
    ofSmt_eqScalar (ha.sort.eval wf hm) (hb.sort.eval wf hm)]
  rfl

private theorem AtomRefines.ite {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {c a b : Tm} {x y z} {s : Bool} (wf : enc.WF)
    (hc : AtomRefines ir (ls, enc) true c x) (ha : AtomRefines ir (ls, enc) s a y)
    (hb : AtomRefines ir (ls, enc) s b z)
    : let r := (Smt.iteT c a b).run enc
      AtomRefines ir (ls, r.2) s r.1
        fun σ assign =>
          if (x σ assign).asBool then y σ assign else z σ assign := by
  apply AtomRefines.ofTermSpec (Smt.iteT_spec wf hc.sort ha.sort hb.sort)
  intro σ assign hok hm hf
  rw [← hc.value_eq σ assign hok hm hf, ← ha.value_eq σ assign hok hm hf,
    ← hb.value_eq σ assign hok hm hf, ofSmt_boolVal]
  split <;> rfl

private theorem AtomRefines.norm {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {t : Tm} {v} {s : Bool} (wf : enc.WF) (h : AtomRefines ir (ls, enc) s t v)
    : let r := (Smt.norm t).run enc
      AtomRefines ir (ls, r.2) s r.1 v := by
  have hn := Smt.norm_spec wf h.sort
  exact AtomRefines.ofTermSpec hn.asTerm (fun σ assign hok hm fit => h.value_eq σ assign hok hm fit)

private abbrev Denotation := (Nat → SmtAst.Val) → (Nat → IrVal) → IrVal

private structure ValRefines (ir : Ir) (state : LState × Smt.Enc) (s : Srt) (v : Val)
    (value : Denotation)
    : Prop where
  sort : ValSort state.1 state.2 s v
  value_eq
    : ∀ σ assign,
        AssignOK ir assign
        → Smt.Models σ state.2.cmds
        → InputsFit ir state.1 σ assign
        → evalVal ir state.1 σ assign v = value σ assign

private theorem ValRefines.mono {ir : Ir} {a b : LState × Smt.Enc} {s : Srt} {v : Val}
    {value} (h : ValRefines ir a s v value) (he : LoweringExtension ir a b)
    : ValRefines ir b s v value :=
  ⟨
    h.sort.mono he.avs he.script,
    fun σ assign hok hm fit =>
      (evalVal_extends he.avs h.sort.scope).trans
        (h.value_eq σ assign hok (he.script.models hm) (he.restrict σ assign fit))
  ⟩

private theorem ValRefines.restrict {ir : Ir} {a b : LState × Smt.Enc} {s : Srt} {v : Val}
    {denote : Denotation} (h : ValRefines ir a s v denote) (ha : AVPrefix a.1 b.1)
    (he : a.2.Extends b.2)
    (fit : ∀ σ assign, InputsFit ir b.1 σ assign → InputsFit ir a.1 σ assign)
    : ValRefines ir b s v denote :=
  ⟨
    h.sort.mono ha he,
    fun σ assign hok hm hf =>
      (evalVal_extends ha h.sort.scope).trans
        (h.value_eq σ assign hok (he.models hm) (fit σ assign hf))
  ⟩

private theorem ValRefines.congr {ir : Ir} {state : LState × Smt.Enc} {s : Srt} {v : Val}
    {x y : Denotation} (h : ValRefines ir state s v x)
    (he
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ state.2.cmds
          → InputsFit ir state.1 σ assign
          → x σ assign = y σ assign)
    : ValRefines ir state s v y :=
  ⟨
    h.sort,
    fun σ assign hok hm fit =>
      (h.value_eq σ assign hok hm fit).trans (he σ assign hok hm fit)
  ⟩

private theorem AtomRefines.ofBoolVal {ir : Ir} {state : LState × Smt.Enc} {t : Tm}
    {v : Denotation} (h : ValRefines ir state .bool (.s t) v)
    : AtomRefines ir state true t v :=
  ⟨h.sort, h.value_eq⟩

private theorem AtomRefines.ofIntVal {ir : Ir} {state : LState × Smt.Enc} {t : Tm}
    {v : Denotation} (h : ValRefines ir state .int (.s t) v)
    : AtomRefines ir state false t v :=
  ⟨h.sort, h.value_eq⟩

private def AtomsRefine (ir : Ir) (state : LState × Smt.Enc)
    : List Tm → List Denotation → Prop
  | [], [] => True
  | t :: ts, v :: vs => AtomRefines ir state true t v ∧ AtomsRefine ir state ts vs
  | _, _ => False

private theorem AtomsRefine.sort {ir : Ir} {state : LState × Smt.Enc}
    {ts : List Tm} {vs : List Denotation} (h : AtomsRefine ir state ts vs)
    : ∀ t ∈ ts, Smt.AtomSort state.2 true t := by
  induction ts generalizing vs with
  | nil => simp
  | cons t ts ih =>
      cases vs with
      | nil => exact False.elim h
      | cons v vs =>
          intro u hu
          rcases List.mem_cons.mp hu with rfl | hu
          · exact h.1.sort
          · exact ih h.2 u hu

private theorem AtomsRefine.mono {ir : Ir} {a b : LState × Smt.Enc}
    {ts : List Tm} {vs : List Denotation}
    (h : AtomsRefine ir a ts vs) (he : LoweringExtension ir a b)
    : AtomsRefine ir b ts vs := by
  induction ts generalizing vs with
  | nil => cases vs <;> exact h
  | cons t ts ih =>
      cases vs with
      | nil => exact h
      | cons v vs => exact ⟨h.1.mono he, ih h.2⟩

private theorem AtomsRefine.append {ir : Ir} {st : LState × Smt.Enc}
    {ts us : List Tm} {vs ws : List Denotation}
    (h : AtomsRefine ir st ts vs) (j : AtomsRefine ir st us ws)
    : AtomsRefine ir st (ts ++ us) (vs ++ ws) := by
  induction ts generalizing vs with
  | nil =>
      cases vs
      · exact j
      · exact False.elim h
  | cons t ts ih =>
      cases vs
      · exact False.elim h
      · exact ⟨h.1, ih h.2⟩

private theorem AtomsRefine.bools {ir : Ir} {state : LState × Smt.Enc}
    {ts : List Tm} {vs : List Denotation} (h : AtomsRefine ir state ts vs)
    {σ : Nat → SmtAst.Val} {assign : Nat → IrVal} (hok : AssignOK ir assign)
    (hm : Smt.Models σ state.2.cmds) (fit : InputsFit ir state.1 σ assign)
    : ts.map (fun t => Smt.boolVal (t.eval σ))
      = vs.map (fun v => (v σ assign).asBool) := by
  induction ts generalizing vs with
  | nil =>
      cases vs
      · rfl
      · exact False.elim h
  | cons t ts ih =>
      cases vs with
      | nil => exact False.elim h
      | cons v vs =>
          have he := congrArg IrVal.asBool (h.1.value_eq σ assign hok hm fit)
          rw [ofSmt_boolVal] at he
          simp only [List.map_cons, he, ih h.2]

private theorem AtomsRefine.and {ir : Ir} {ls : LState} {enc : Smt.Enc} {ts : List Tm}
    {vs : List Denotation} (wf : enc.WF) (h : AtomsRefine ir (ls, enc) ts vs)
    : let r := (Smt.andL ts).run enc
      AtomRefines ir (ls, r.2) true r.1
        fun σ assign =>
          .bool (vs.all fun v => (v σ assign).asBool) := by
  apply AtomRefines.ofTermSpec (Smt.andL_spec wf h.sort)
  intro σ assign hok hm hf
  have he := congrArg (fun bs : List Bool => bs.all id) (h.bools hok hm hf)
  simpa [ofSmt, List.all_map, Function.comp_def] using congrArg IrVal.bool he

private theorem AtomsRefine.or {ir : Ir} {ls : LState} {enc : Smt.Enc} {ts : List Tm}
    {vs : List Denotation} (wf : enc.WF) (h : AtomsRefine ir (ls, enc) ts vs)
    : let r := (Smt.orL ts).run enc
      AtomRefines ir (ls, r.2) true r.1
        fun σ assign =>
          .bool (vs.any fun v => (v σ assign).asBool) := by
  apply AtomRefines.ofTermSpec (Smt.orL_spec wf h.sort)
  intro σ assign hok hm hf
  have he := congrArg (fun bs : List Bool => bs.any id) (h.bools hok hm hf)
  simpa [ofSmt, List.any_map, Function.comp_def] using congrArg IrVal.bool he

private theorem AtomsRefine.count {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {ts : Array Tm} {vs : List Denotation} (wf : enc.WF)
    (h : AtomsRefine ir (ls, enc) ts.toList vs)
    : let r := (Smt.countT ts).run enc
      AtomRefines ir (ls, r.2) false r.1
        fun σ assign =>
          .int (vs.countP fun v => (v σ assign).asBool) := by
  apply AtomRefines.ofTermSpec (Smt.countT_spec wf h.sort)
  intro σ assign hok hm hf
  have he := congrArg (fun bs : List Bool => bs.countP id) (h.bools hok hm hf)
  simpa [ofSmt, List.countP_map, Function.comp_def]
    using congrArg (fun n : Nat => IrVal.int n) he

private def runLower {α : Type} (act : LM α) (ir : Ir) (ls : LState) (enc : Smt.Enc)
    : (α × LState) × Smt.Enc :=
  ((act.run ir).run ls).run enc

private theorem runLower_bind {α β : Type} (m : LM α) (f : α → LM β)
    (ir : Ir) (ls : LState) (enc : Smt.Enc)
    : runLower (m >>= f) ir ls enc
      = let r := runLower m ir ls enc
        runLower (f r.1.1) ir r.1.2 r.2 :=
  rfl

private theorem runLower_pure {α : Type} (a : α) (ir : Ir) (ls : LState) (enc : Smt.Enc)
    : runLower (pure a) ir ls enc = ((a, ls), enc) :=
  rfl

private theorem runLower_ite {α : Type} (p : Prop) [Decidable p] (m n : LM α)
    (ir : Ir) (ls : LState) (enc : Smt.Enc)
    : runLower (if p then m else n) ir ls enc
      = if p then runLower m ir ls enc else runLower n ir ls enc := by
  by_cases h : p <;> simp [h]

private theorem runLower_read (ir : Ir) (ls : LState) (enc : Smt.Enc)
    : runLower read ir ls enc = ((ir, ls), enc) :=
  rfl

private theorem runLower_get (ir : Ir) (ls : LState) (enc : Smt.Enc)
    : runLower get ir ls enc = ((ls, ls), enc) :=
  rfl

private theorem runLower_modify (f : LState → LState) (ir : Ir) (ls : LState)
    (enc : Smt.Enc)
    : runLower (modify f) ir ls enc = ((PUnit.unit, f ls), enc) :=
  rfl

private theorem runLower_lift {α : Type} (m : Smt.M α) (ir : Ir) (ls : LState)
    (enc : Smt.Enc)
    : runLower (liftM m) ir ls enc = (((m.run enc).1, ls), (m.run enc).2) :=
  rfl

private theorem runLower_map {α β : Type} (m : LM α) (f : α → β)
    (ir : Ir) (ls : LState) (enc : Smt.Enc)
    : runLower (f <$> m) ir ls enc
      = let r := runLower m ir ls enc
        ((f r.1.1, r.1.2), r.2) := by
  rw [← bind_pure_comp, runLower_bind, runLower_pure]

private def Refines {α : Type} (ir : Ir) (inv : LState × Smt.Enc → Prop)
    (act : LM α) (post : α → LState × Smt.Enc → Prop)
    : Prop :=
  ∀ ls enc,
    inv (ls, enc)
    → let r := runLower act ir ls enc
      r.2.unsupported = none
      → inv (r.1.2, r.2)
        ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
        ∧ post r.1.1 (r.1.2, r.2)

private theorem Refines.pure {α : Type} {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {post : α → LState × Smt.Enc → Prop} (x : α) (h : ∀ a, inv a → post x a)
    : Refines ir inv (pure x) post :=
  fun ls enc hi _ => ⟨hi, .refl ir (ls, enc), h _ hi⟩

private theorem Refines.mono {α : Type} {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {act : LM α} {post post' : α → LState × Smt.Enc → Prop}
    (h : Refines ir inv act post)
    (imp : ∀ a r, inv r → post a r → post' a r)
    : Refines ir inv act post' := by
  intro ls enc hi
  dsimp only
  intro hs
  obtain ⟨hinv, hext, hp⟩ := h ls enc hi hs
  exact ⟨hinv, hext, imp _ _ hinv hp⟩

private def KeepsFlag {α : Type} (m : Smt.M α) : Prop :=
  ∀ enc, (m.run enc).2.unsupported = enc.unsupported

private theorem KeepsFlag.pure {α : Type} (x : α) : KeepsFlag (pure x) := fun _ => rfl

private theorem KeepsFlag.bind {α β : Type} {m : Smt.M α} {f : α → Smt.M β}
    (hm : KeepsFlag m) (hf : ∀ x, KeepsFlag (f x))
    : KeepsFlag (m >>= f) :=
  fun enc => (hf (m.run enc).1 (m.run enc).2).trans (hm enc)

private theorem KeepsFlag.get : KeepsFlag (get : Smt.M Smt.Enc) := fun _ => rfl

private theorem KeepsFlag.setInfo (i : Nat) (v : Smt.Info)
    : KeepsFlag (Smt.setInfo i v) :=
  fun _ => rfl

private theorem KeepsFlag.info (i : Nat) : KeepsFlag (Smt.info i) := fun _ => rfl

private theorem KeepsFlag.declare (s : Bool) (lo hi : Option Int)
    : KeepsFlag (Smt.declare s lo hi) := by
  intro enc
  rw [Smt.run_declare]

private theorem KeepsFlag.declareBool : KeepsFlag Smt.declareBool :=
  KeepsFlag.declare true _ _

private theorem KeepsFlag.define (s : Bool) (expr : SmtAst.Expr) (lo hi : Option Int)
    (shape : Smt.Shape)
    : KeepsFlag (Smt.define s expr lo hi shape) := by
  intro enc
  cases lo <;> cases hi <;> simp only [Smt.define, Smt.run_bind, Smt.run_get]
  case some.some l h =>
    by_cases he : (l == h) = true
    · rw [ite_eq_left he]
      rfl
    · rw [ite_eq_right he, Smt.run_bind, Smt.run_get]
      cases enc.cons[expr]? <;> rfl
  all_goals cases enc.cons[expr]? <;> rfl

private theorem KeepsFlag.defineBool (expr : SmtAst.Expr) (shape : Smt.Shape)
    : KeepsFlag (Smt.defineBool expr shape) :=
  KeepsFlag.define _ _ _ _ _

local macro "flag_step" : tactic =>
  `(tactic| first
    | assumption
    | apply KeepsFlag.pure
    | apply KeepsFlag.get
    | apply KeepsFlag.info
    | apply KeepsFlag.setInfo
    | apply KeepsFlag.define
    | apply KeepsFlag.defineBool
    | refine KeepsFlag.bind ?_ (fun x => ?_)
    | split)

private theorem KeepsFlag.normBounds (t : Tm) : KeepsFlag (Smt.normBounds t) := by
  cases t <;> unfold Smt.normBounds <;> repeat' flag_step

private theorem KeepsFlag.normResolve {r : Tm → Smt.M Tm} (hr : ∀ t, KeepsFlag (r t))
    (sh : Smt.Shape)
    : KeepsFlag (Smt.normResolve r sh) := by
  cases sh <;> unfold Smt.normResolve
  all_goals
    repeat' first
      | apply hr
      | apply KeepsFlag.normBounds
      | flag_step

private theorem KeepsFlag.normD (fuel depth : Nat) (t : Tm)
    : KeepsFlag (Smt.normD fuel depth t) := by
  induction fuel generalizing depth t with
  | zero =>
      rw [Smt.normD.eq_def]
      cases t <;> apply KeepsFlag.pure
  | succ f ih =>
      rw [Smt.normD.eq_def]
      cases t with
      | bool _ | int _ => apply KeepsFlag.pure
      | ref i =>
          dsimp only
          repeat' first
            | apply ih
            | apply KeepsFlag.normResolve (fun t => ih _ t)
            | flag_step

private theorem KeepsFlag.norm (t : Tm) : KeepsFlag (Smt.norm t) :=
  KeepsFlag.bind KeepsFlag.get fun e => KeepsFlag.normD e.infos.size _ t

local macro "normalized_flag_step" : tactic =>
  `(tactic| first | apply KeepsFlag.norm | flag_step)

private theorem KeepsFlag.offsetOf (t : Tm) : KeepsFlag (Smt.offsetOf t) := by
  unfold Smt.offsetOf
  repeat' normalized_flag_step

private theorem KeepsFlag.range (t : Tm) : KeepsFlag (Smt.range t) := by
  unfold Smt.range
  repeat' normalized_flag_step

private theorem KeepsFlag.notT (t : Tm) : KeepsFlag (Smt.notT t) := by
  unfold Smt.notT
  repeat' normalized_flag_step

private theorem KeepsFlag.collectLogic (b : Bool) (ts : List Tm) (a : Array Tm)
    (seen : Std.HashSet Tm)
    : KeepsFlag (Smt.collectLogic b a seen ts) := by
  induction ts generalizing a seen with
  | nil => exact KeepsFlag.pure _
  | cons t ts ih =>
      rw [Smt.collectLogic]
      repeat' first | apply ih | normalized_flag_step

private theorem KeepsFlag.logic (b : Bool) (ts : List Tm)
    : KeepsFlag (Smt.logicL b ts) := by
  unfold Smt.logicL Smt.logicTail
  repeat' first | apply KeepsFlag.collectLogic | normalized_flag_step

private theorem KeepsFlag.andL (ts : List Tm) : KeepsFlag (Smt.andL ts) :=
  KeepsFlag.logic true ts

private theorem KeepsFlag.orL (ts : List Tm) : KeepsFlag (Smt.orL ts) :=
  KeepsFlag.logic false ts

private theorem KeepsFlag.impliesT (a b : Tm) : KeepsFlag (Smt.impliesT a b) :=
  KeepsFlag.bind (KeepsFlag.notT a) fun n => KeepsFlag.orL [n, b]

private theorem KeepsFlag.cmpArgs (eq : Bool) (a b : Tm)
    : KeepsFlag (Smt.cmpArgs eq a b) := by
  unfold Smt.cmpArgs
  repeat' first | apply KeepsFlag.offsetOf | normalized_flag_step

private theorem KeepsFlag.le (a b : Tm) : KeepsFlag (Smt.le a b) := by
  unfold Smt.le
  repeat' first | apply KeepsFlag.cmpArgs | apply KeepsFlag.range | normalized_flag_step

private theorem KeepsFlag.eqT (a b : Tm) : KeepsFlag (Smt.eqT a b) := by
  unfold Smt.eqT Smt.eqTail Smt.eqResidual Smt.eqExcluded Smt.eqEmit
  repeat' first
    | apply KeepsFlag.cmpArgs
    | apply KeepsFlag.range
    | apply KeepsFlag.notT
    | normalized_flag_step

private theorem KeepsFlag.eqK (a : Tm) (k : Int) : KeepsFlag (Smt.eqK a k) :=
  KeepsFlag.eqT a (.int k)

private theorem KeepsFlag.iteT (c a b : Tm) : KeepsFlag (Smt.iteT c a b) := by
  unfold Smt.iteT Smt.iteBranch Smt.iteBoolTail Smt.iteIntTail Smt.isBoolTm
  repeat' first
    | apply KeepsFlag.range
    | apply KeepsFlag.notT
    | apply KeepsFlag.andL
    | apply KeepsFlag.orL
    | normalized_flag_step

private theorem KeepsFlag.addK (a : Tm) (k : Int) : KeepsFlag (Smt.addK a k) := by
  unfold Smt.addK
  repeat' first | apply KeepsFlag.range | apply KeepsFlag.offsetOf | normalized_flag_step
  all_goals
    rename_i p
    cases p
    dsimp only
    repeat' first | apply KeepsFlag.range | normalized_flag_step

private theorem KeepsFlag.addT (a b : Tm) : KeepsFlag (Smt.addT a b) := by
  unfold Smt.addT
  repeat' first | apply KeepsFlag.range | apply KeepsFlag.addK | normalized_flag_step

private theorem KeepsFlag.subT (a b : Tm) : KeepsFlag (Smt.subT a b) := by
  unfold Smt.subT
  repeat' first | apply KeepsFlag.range | apply KeepsFlag.addK | normalized_flag_step

private theorem KeepsFlag.maxT (a b : Tm) : KeepsFlag (Smt.maxT a b) :=
  KeepsFlag.bind (KeepsFlag.le a b) fun c => KeepsFlag.iteT c b a

private theorem KeepsFlag.minT (a b : Tm) : KeepsFlag (Smt.minT a b) :=
  KeepsFlag.bind (KeepsFlag.le a b) fun c => KeepsFlag.iteT c a b

private theorem KeepsFlag.doubleT (a : Tm) : KeepsFlag (Smt.doubleT a) := by
  unfold Smt.doubleT Smt.mulK Smt.mulTail
  repeat' first | apply KeepsFlag.range | normalized_flag_step

private theorem KeepsFlag.foldlM {α β : Type} (xs : List α) (init : β)
    (f : β → α → Smt.M β) (hf : ∀ a b, KeepsFlag (f b a))
    : KeepsFlag (xs.foldlM f init) := by
  induction xs generalizing init with
  | nil => exact KeepsFlag.pure _
  | cons a xs ih => exact KeepsFlag.bind (hf a init) ih

private theorem KeepsFlag.countT (ts : Array Tm) : KeepsFlag (Smt.countT ts) := by
  unfold Smt.countT
  rw [← Array.foldlM_toList]
  refine KeepsFlag.bind (KeepsFlag.foldlM _ _ _ (fun a b => ?_)) (fun acc => ?_)
  · unfold Smt.collectCount
    repeat' normalized_flag_step
  · repeat' normalized_flag_step

private theorem KeepsFlag.allM {α : Type} (xs : Array α) (f : α → Smt.M Bool)
    (hf : ∀ a, KeepsFlag (f a))
    : KeepsFlag (xs.allM f) := by
  rw [← Array.allM_toList]
  induction xs.toList with
  | nil => rw [List.allM_nil]; exact KeepsFlag.pure _
  | cons a xs ih =>
      rw [List.allM_cons]
      refine KeepsFlag.bind (hf a) fun r => ?_
      split
      · exact ih
      · exact KeepsFlag.pure _

private theorem KeepsFlag.propagate
    {narrow : Nat → Option Int → Option Int → Smt.M Bool}
    {exclude : Nat → Int → Smt.M Bool}
    {narrowIte : Nat → Tm → Tm → Option Int → Option Int → Smt.M Bool}
    (hn : ∀ x l u, KeepsFlag (narrow x l u)) (he : ∀ x k, KeepsFlag (exclude x k))
    (hi : ∀ c a b l u, KeepsFlag (narrowIte c a b l u)) (i n : Smt.Info)
    : KeepsFlag (Smt.propagate narrow exclude narrowIte i n) := by
  unfold Smt.propagate
  repeat' first
    | with_reducible apply hn
    | with_reducible apply he
    | with_reducible apply hi
    | with_reducible refine KeepsFlag.allM _ _ (fun x => ?_)
    | normalized_flag_step
    | dsimp only

private structure NarrowFlags (fuel : Nat) : Prop where
  tm : ∀ t lo hi, KeepsFlag (Smt.narrowTm fuel t lo hi)
  ref : ∀ i lo hi, KeepsFlag (Smt.narrow fuel i lo hi)
  exclude : ∀ i k, KeepsFlag (Smt.exclude fuel i k)
  conditional : ∀ c a b lo hi, KeepsFlag (Smt.narrowIte fuel c a b lo hi)

private theorem narrowFlags (fuel : Nat) : NarrowFlags fuel := by
  induction fuel with
  | zero =>
      exact ⟨fun _ _ _ => KeepsFlag.pure _, fun _ _ _ => KeepsFlag.pure _,
        fun _ _ => KeepsFlag.pure _, fun _ _ _ _ _ => KeepsFlag.pure _⟩
  | succ f ih =>
      constructor
      case' tm => intros; unfold Smt.narrowTm
      case' ref => intros; unfold Smt.narrow
      case' exclude => intros; unfold Smt.exclude
      case' conditional => intros; unfold Smt.narrowIte
      all_goals
        repeat' first
          | with_reducible apply ih.tm
          | with_reducible apply ih.ref
          | with_reducible apply KeepsFlag.propagate ih.ref ih.exclude ih.conditional
          | with_reducible apply KeepsFlag.range
          | normalized_flag_step
          | dsimp only

private theorem KeepsFlag.mark (d : String) : KeepsFlag (Smt.markFalsified d) := by
  intro enc
  change (if enc.falsified.isSome then enc
    else {enc with falsified := some (enc.instruction, d)}).unsupported = enc.unsupported
  split <;> rfl

private theorem KeepsFlag.require (t : Tm) (d : String)
    : KeepsFlag (Smt.require t d) := by
  have emit (cmd : SmtAst.Cmd) : KeepsFlag (Smt.emit cmd) := fun _ => rfl
  unfold Smt.require Smt.narrowFuel
  repeat' first
    | with_reducible apply (narrowFlags _).tm
    | with_reducible apply KeepsFlag.mark
    | with_reducible apply emit
    | normalized_flag_step

deriving instance ReflBEq, LawfulBEq for AV

/-- Array descriptors and their hash-cons keys agree in both directions. -/
structure Interned (ls : LState) : Prop where
  find : ∀ (av : AV) (i : Nat), ls.avCons[av]? = some i ↔ ls.avs[i]? = some av

theorem Interned.empty : Interned {} := by
  constructor
  simp

private theorem runLower_intern (ir : Ir) (ls : LState) (enc : Smt.Enc) (av : AV)
    : runLower (intern av) ir ls enc
      = match ls.avCons[av]? with
        | some i => ((i, ls), enc)
        | none =>
            (
              (
                ls.avs.size,
                {ls with avs := ls.avs.push av, avCons := ls.avCons.insert av ls.avs.size}
              ),
              enc
            ) := by
  simp only [intern, runLower_bind, runLower_get]
  cases ls.avCons[av]? <;> rfl

/-- Interning preserves all former descriptors and returns the canonical ID. -/
private theorem intern_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (h : Interned ls) (av : AV)
    : let out := runLower (intern av) ir ls enc
      Interned out.1.2
      ∧ out.2 = enc
      ∧ out.1.2.avs[out.1.1]? = some av
      ∧ ls.avs.size ≤ out.1.2.avs.size
      ∧ ∀ j, j < ls.avs.size → out.1.2.avs[j]? = ls.avs[j]? := by
  dsimp only
  rw [runLower_intern]
  cases hf : ls.avCons[av]? with
  | some i => exact ⟨h, rfl, (h.find av i).mp hf, Nat.le_refl _, fun _ _ => rfl⟩
  | none =>
      refine ⟨⟨?_⟩, rfl, ?_, ?_, ?_⟩
      · intro a i
        simp only [Std.HashMap.getElem?_insert, beq_iff_eq, Array.getElem?_push]
        by_cases haj : av = a
        · subst a
          by_cases hi : i = ls.avs.size
          · simp [hi]
          · rw [ite_eq_right hi, ← h.find av i, hf]
            simp [Ne.symm hi]
        · have hb : (av == a) = false := beq_eq_false_iff_ne.mpr haj
          simp only [hb, Bool.false_eq_true, ↓reduceIte]
          by_cases hi : i = ls.avs.size
          · have hs : ls.avs[i]? = none := getElem?_neg ls.avs i (by omega)
            rw [h.find a i, hs]
            simp [hi, haj]
          · rw [ite_eq_right hi, h.find a i]
      · simp
      · simp
      · intro j hj
        simp only [Array.getElem?_push, ite_eq_right (Nat.ne_of_lt hj)]

/-- Conditionals may refer only to descriptors that were interned earlier. -/
def OrderedAVs (ls : LState) : Prop :=
  ∀ (i : Nat) (c : Tm) (a b : Nat), ls.avs[i]? = some (.ite c a b) → a < i ∧ b < i

theorem OrderedAVs.empty : OrderedAVs {} := by
  intro i c a b h
  simp at h

private theorem OrderedAVs.intern {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (old : OrderedAVs ls) (av : AV)
    (new : ∀ c a b, av = .ite c a b → a < ls.avs.size ∧ b < ls.avs.size)
    : OrderedAVs (runLower (Dag.intern av) ir ls enc).1.2 := by
  rw [runLower_intern]
  cases ls.avCons[av]? with
  | some _ => exact old
  | none =>
      intro i c a b h
      change (ls.avs.push av)[i]? = some (.ite c a b) at h
      rw [Array.getElem?_push] at h
      split at h
      · rename_i hi
        exact hi ▸ new c a b (Option.some.inj h)
      · exact old i c a b h

private theorem LoweringExtension.intern {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (h : Interned ls) (av : AV)
    : let r := runLower (Dag.intern av) ir ls enc
      LoweringExtension ir (ls, enc) (r.1.2, r.2) := by
  have hl := intern_refines (ir := ir) (enc := enc) h av
  rw [runLower_intern] at hl ⊢
  dsimp only at hl ⊢
  generalize he : ls.avCons[av]? = v at hl ⊢
  cases v with
  | some _ => exact .refl ir (ls, enc)
  | none =>
      refine ⟨⟨hl.2.2.2.1, hl.2.2.2.2⟩, .refl enc, fun _ => Int.le_refl _, ?_, ?_⟩
      · intro _ _ hf
        exact ⟨hf.scalar, hf.cell⟩
      · intro σ _ _ hm hf
        exact ⟨σ, fun _ _ => rfl, hm, hf.scalar, hf.cell⟩

private theorem evalAV_ite {ir : Ir} {ls : LState} {σ : Nat → SmtAst.Val}
    {assign : Nat → IrVal} {i a b : Nat} {c : Tm} (order : OrderedAVs ls)
    (h : ls.avs[i]? = some (.ite c a b))
    : evalAV ir ls σ assign i
      = if (ofSmt (c.eval σ)).asBool then
          evalAV ir ls σ assign a
        else
          evalAV ir ls σ assign b := by
  obtain ⟨ha, hb⟩ := order i c a b h
  rw [evalAV, h]
  change (if _ : (if (ofSmt (c.eval σ)).asBool then a else b) < i then
    evalAV ir ls σ assign (if (ofSmt (c.eval σ)).asBool then a else b) else .int 0) = _
  by_cases hc : (ofSmt (c.eval σ)).asBool = true
  · simp [hc, ha]
  · simp [hc, hb]

private theorem baseCell_array_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (interned : Interned ls) {id : Nat} (p : Array Int) (k : Int)
    (h : id < ir.nodes.size) {lo hi : Option Int} (hop : ir.nodes[id].op = .arrVar lo hi)
    (s : Srt) (path : pathSort ir.nodes[id].srt (p.push k).toList = some (.arr s))
    : let out := runLower (baseCell id p k) ir ls enc
      Interned out.1.2
      ∧ out.2 = enc
      ∧ LoweringExtension ir (ls, enc) (out.1.2, out.2)
      ∧ ValRefines ir (out.1.2, out.2) (.arr s) out.1.1
          (fun _ assign => atPath (assign id) (p.push k)) := by
  have hr : srtAfter ir.nodes[id].srt (p.size + 1) = .arr s := by
    simpa using pathSort_after path
  let r := runLower (intern (.base id (p.push k))) ir ls enc
  have he : runLower (baseCell id p k) ir ls enc = ((.a r.1.1, r.1.2), r.2) := by
    simp only [baseCell, runLower_bind, runLower_read, getElem!_pos ir.nodes id h, hop, hr,
      runLower_pure, r]
  have hh := intern_refines (ir := ir) (enc := enc) interned (.base id (p.push k))
  have hs : r.1.1 < r.1.2.avs.size := (Array.getElem?_eq_some_iff.mp hh.2.2.1).1
  dsimp only
  rw [he]
  refine ⟨hh.1, hh.2.1, LoweringExtension.intern interned _, ⟨hs, ?_⟩⟩
  intro σ assign _ _ _
  change evalAV ir r.1.2 σ assign r.1.1 = _
  rw [evalAV, hh.2.2.1]

/-- A successful result implies the input did not already report an unsupported operation. -/
private def FlagMonotone {α : Type} (m : LM α) : Prop :=
  ∀ ir ls enc, (runLower m ir ls enc).2.unsupported = none → enc.unsupported = none

private theorem FlagMonotone.bind {α β : Type} {m : LM α} {f : α → LM β}
    (hm : FlagMonotone m) (hf : ∀ a, FlagMonotone (f a))
    : FlagMonotone (m >>= f) := by
  intro ir ls enc h
  rw [runLower_bind] at h
  let r := runLower m ir ls enc
  exact hm ir ls enc (hf r.1.1 ir r.1.2 r.2 h)

private theorem FlagMonotone.pure {α : Type} (a : α) : FlagMonotone (pure a) :=
  fun _ _ _ h => h

private theorem FlagMonotone.ite {α : Type} (p : Prop) [Decidable p] (m n : LM α)
    (hm : FlagMonotone m) (hn : FlagMonotone n)
    : FlagMonotone (if p then m else n) := by
  split <;> assumption

private theorem FlagMonotone.read : FlagMonotone (read : LM Ir) := fun _ _ _ h => h

private theorem FlagMonotone.get : FlagMonotone (get : LM LState) := fun _ _ _ h => h

private theorem FlagMonotone.modify (f : LState → LState) : FlagMonotone (modify f) :=
  fun _ _ _ h => h

private theorem FlagMonotone.lift {α : Type} {m : Smt.M α} (hm : KeepsFlag m)
    : FlagMonotone (liftM m) := by
  intro ir ls enc
  rw [runLower_lift, hm enc]
  exact id

private theorem unsupported_ne_none (text : String) (enc : Smt.Enc)
    : ((Smt.unsupported text).run enc).2.unsupported ≠ none := by
  change (if enc.unsupported.isSome then enc
    else {enc with unsupported := some (enc.instruction, text)}).unsupported ≠ none
  cases he : enc.unsupported <;> simp [he]

private theorem FlagMonotone.unsupported (text : String)
    : FlagMonotone (liftM (Smt.unsupported text)) := by
  intro ir ls enc h
  exact (unsupported_ne_none text enc h).elim

private theorem exhausted_ne_none {α : Type} (fallback : α) (ir : Ir) (ls : LState)
    (enc : Smt.Enc)
    : (runLower (exhausted fallback) ir ls enc).2.unsupported ≠ none :=
  unsupported_ne_none _ enc

private theorem FlagMonotone.exhausted {α : Type} (fallback : α)
    : FlagMonotone (exhausted fallback) :=
  fun _ _ _ h => (exhausted_ne_none _ _ _ _ h).elim

private theorem FlagMonotone.intern (av : AV) : FlagMonotone (intern av) := by
  intro ir ls enc
  rw [runLower_intern]
  cases ls.avCons[av]? <;> exact id

private theorem FlagMonotone.avOf (av : Nat) : FlagMonotone (avOf av) := fun _ _ _ h => h

private theorem FlagMonotone.setTop (av : Nat) (k : Int) : FlagMonotone (setTop av k) :=
  fun _ _ _ h => h

private theorem FlagMonotone.forList {α β : Type} (xs : List α) (init : β)
    (f : α → β → LM (ForInStep β)) (hf : ∀ a b, FlagMonotone (f a b))
    : FlagMonotone (forIn xs init f) := by
  induction xs generalizing init with
  | nil => exact FlagMonotone.pure _
  | cons a xs ih =>
      rw [List.forIn_cons]
      apply FlagMonotone.bind (hf a init)
      intro step
      cases step
      · exact FlagMonotone.pure _
      · apply ih

private theorem FlagMonotone.forArray {α β : Type} (xs : Array α) (init : β)
    (f : α → β → LM (ForInStep β)) (hf : ∀ a b, FlagMonotone (f a b))
    : FlagMonotone (forIn xs init f) := by
  rw [← Array.forIn_toList]
  exact FlagMonotone.forList _ _ f hf

private theorem FlagMonotone.forRange {β : Type} (r : Std.Legacy.Range) (init : β)
    (f : Nat → β → LM (ForInStep β)) (hf : ∀ a b, FlagMonotone (f a b))
    : FlagMonotone (forIn r init f) := by
  rw [Std.Legacy.Range.forIn_eq_forIn_range']
  exact FlagMonotone.forList _ _ f hf

private theorem FlagMonotone.map {α β : Type} {m : LM α} (hm : FlagMonotone m) (f : α → β)
    : FlagMonotone (f <$> m) := by
  rw [← bind_pure_comp]
  exact FlagMonotone.bind hm fun _ => FlagMonotone.pure _

private theorem FlagMonotone.mapArray {α β : Type} (xs : Array α) (f : α → LM β)
    (hf : ∀ a, FlagMonotone (f a))
    : FlagMonotone (xs.mapM f) := by
  rw [Array.mapM_eq_mapM_toList]
  apply FlagMonotone.map
  induction xs.toList with
  | nil => exact FlagMonotone.pure _
  | cons a xs ih =>
      rw [List.mapM_cons]
      exact FlagMonotone.bind (hf a) fun _ => FlagMonotone.bind ih fun _ => FlagMonotone.pure _

private theorem FlagMonotone.mapList {α β : Type} (xs : List α) (f : α → LM β)
    (hf : ∀ a, FlagMonotone (f a))
    : FlagMonotone (xs.mapM f) := by
  induction xs with
  | nil => exact FlagMonotone.pure _
  | cons a xs ih =>
      rw [List.mapM_cons]
      exact FlagMonotone.bind (hf a) fun _ => FlagMonotone.bind ih fun _ => FlagMonotone.pure _

private theorem Refines.bind {α β : Type} {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {post : α → LState × Smt.Enc → Prop} {post' : β → LState × Smt.Enc → Prop}
    {m : LM α} {f : α → LM β} (hm : Refines ir inv m post) (hf : ∀ a, FlagMonotone (f a))
    (step
      : ∀ a ls enc,
          inv (ls, enc)
          → post a (ls, enc)
          → let r := runLower (f a) ir ls enc
            r.2.unsupported = none
            → inv (r.1.2, r.2)
              ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
              ∧ post' r.1.1 (r.1.2, r.2))
    : Refines ir inv (m >>= f) post' := by
  intro ls enc hi
  dsimp only
  intro hs
  simp only [runLower_bind] at hs ⊢
  let r := runLower m ir ls enc
  have hr := hf r.1.1 ir r.1.2 r.2 hs
  obtain ⟨mid, em, hp⟩ := hm ls enc hi hr
  obtain ⟨hout, he, hv⟩ := step r.1.1 r.1.2 r.2 mid hp hs
  exact ⟨hout, em.trans he, hv⟩

private theorem Refines.lift {α : Type} {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {m : Smt.M α} {post : α → LState × Smt.Enc → Prop}
    (inputs : ∀ ls enc, inv (ls, enc) → InputState ir ls enc)
    (mono : ∀ ls e f, inv (ls, e) → Smt.ConsExt e f → inv (ls, f))
    (step
      : ∀ ls enc,
          inv (ls, enc)
          → let r := m.run enc
            Smt.ConsExt enc r.2 ∧ post r.1 (ls, r.2))
    : Refines ir inv (liftM m) post := by
  intro ls enc hi
  dsimp only
  intro _
  obtain ⟨he, hp⟩ := step ls enc hi
  exact ⟨mono ls enc _ hi he, LoweringExtension.ofSmt (inputs ls enc hi) he, hp⟩

/-- Carry an indexed invariant through a lowering loop, including normal early exits. -/
private theorem refineLoop {α β : Type} {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {body : α → β → LM (ForInStep β)} {acc : List α → β → LState × Smt.Enc → Prop}
    {finish : β → LState × Smt.Enc → Prop}
    (done : ∀ b st, acc [] b st → finish b st)
    (flag : ∀ a b, FlagMonotone (body a b))
    (step
      : ∀ a xs b ls enc,
          inv (ls, enc)
          → acc (a :: xs) b (ls, enc)
          → let r := runLower (body a b) ir ls enc
            r.2.unsupported = none
            → inv (r.1.2, r.2)
              ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
              ∧ match r.1.1 with
                | .yield b' => acc xs b' (r.1.2, r.2)
                | .done b' => finish b' (r.1.2, r.2))
    (xs : List α) (init : β) (ls : LState) (enc : Smt.Enc) (hi : inv (ls, enc))
    (ha : acc xs init (ls, enc))
    : let r := runLower (forIn xs init body) ir ls enc
      r.2.unsupported = none
      → inv (r.1.2, r.2)
        ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
        ∧ finish r.1.1 (r.1.2, r.2) := by
  induction xs generalizing init ls enc with
  | nil =>
      dsimp only
      rw [List.forIn_nil, runLower_pure]
      exact fun _ => ⟨hi, .refl _ _, done _ _ ha⟩
  | cons a xs ih =>
      dsimp only
      rw [List.forIn_cons, runLower_bind]
      let r := runLower (body a init) ir ls enc
      change (let t := runLower (match r.1.1 with
        | .done b => pure b
        | .yield b => forIn xs b body) ir r.1.2 r.2
        t.2.unsupported = none →
          inv (t.1.2, t.2) ∧ LoweringExtension ir (ls, enc) (t.1.2, t.2) ∧ finish t.1.1 (t.1.2, t.2))
      dsimp only
      have hs := step a xs init ls enc hi ha
      dsimp only at hs
      generalize h : r.1.1 = ret at hs ⊢
      cases ret with
      | done b =>
          simp only [runLower_pure]
          exact hs
      | yield b =>
          intro supported
          have hmid := FlagMonotone.forList xs b body flag ir r.1.2 r.2 supported
          obtain ⟨mid, step', tail⟩ := hs hmid
          obtain ⟨out, ext, result⟩ := ih b r.1.2 r.2 mid tail supported
          exact ⟨out, step'.trans ext, result⟩

private structure SmtFrame (ir : Ir) (inv : LState × Smt.Enc → Prop) : Prop where
  wf : ∀ ls enc, inv (ls, enc) → enc.WF
  inputs : ∀ ls enc, inv (ls, enc) → InputState ir ls enc
  mono : ∀ ls e f, inv (ls, e) → Smt.ConsExt e f → inv (ls, f)

private def captureKey (n : Node) (env : BEnv) : Array Tm :=
  n.bvs.map fun b => env.getD b (.int 0)

private structure LoweringInvariant (ir : Ir) (state : LState × Smt.Enc) : Prop where
  wf : state.2.WF
  input : InputState ir state.1 state.2
  interned : Interned state.1
  ordered : OrderedAVs state.1
  memo
    : ∀ (id : Nat) (v : Val),
        state.1.memo[id]? = some v
        → ∃ (h : id < ir.nodes.size),
            ir.nodes[id].bvs = #[]
            ∧ ValRefines ir state ir.nodes[id].srt v
                (fun _ assign => evalClosed ir assign (.ref id))
  bound
    : ∀ (id : Nat) (key : Array Tm) (v : Val),
        state.1.bound[(id, key)]? = some v
        → ∃ (h : id < ir.nodes.size),
            ir.nodes[id].bvs.size = key.size
            ∧ ValRefines ir state ir.nodes[id].srt v
                (fun σ assign =>
                  evalTm ir assign (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) (.ref id))
  cells
    : ∀ (av : Nat) (k : Int) (v : Val),
        state.1.cells[(av, k)]? = some v
        → av < state.1.avs.size
          ∧ ∃ sort : Srt,
              ValRefines ir state sort v
                (fun σ assign => (evalAV ir state.1 σ assign av).apply k)
  scans
    : ∀ (av : Nat) (top : Int),
        state.1.scans[av]? = some top
        → 0 ≤ top ∧ ∀ k : Int, 0 < k → k ≤ top → ∃ v, state.1.cells[(av, k)]? = some v
  baseCache
    : ∀ id p k t,
        (id, p, k, t) ∈ state.1.baseCells.toList
        → ∃ (av : Nat),
            state.1.avs[av]? = some (.base id p) ∧ state.1.cells[(av, k)]? = some (.s t)

private theorem LoweringInvariant.empty (ir : Ir) : LoweringInvariant ir ({}, {}) := by
  refine ⟨Smt.Enc.WF_empty, InputState.empty ir _, Interned.empty, OrderedAVs.empty, ?_, ?_, ?_,
    ?_, ?_⟩ <;> simp

private theorem LoweringInvariant.smtFrame (ir : Ir)
    : SmtFrame ir (LoweringInvariant ir) := by
  refine ⟨fun _ _ h => h.wf, fun _ _ h => h.input, ?_⟩
  intro ls enc out h he
  have hl := LoweringExtension.ofSmt h.input he
  refine ⟨he.wf, h.input.mono he.extension, h.interned, h.ordered, ?_, ?_, ?_, h.scans, h.baseCache⟩
  · intro id v hv
    obtain ⟨hi, hclosed, hval⟩ := h.memo id v hv
    exact ⟨hi, hclosed, hval.mono hl⟩
  · intro id key v hv
    obtain ⟨hi, hs, hval⟩ := h.bound id key v hv
    exact ⟨hi, hs, hval.mono hl⟩
  · intro av k v hv
    obtain ⟨ha, s, hval⟩ := h.cells av k v hv
    exact ⟨ha, s, hval.mono hl⟩

private theorem LoweringInvariant.extendSmt {ir : Ir} {ls : LState} {enc out : Smt.Enc}
    (h : LoweringInvariant ir (ls, enc)) (wf : out.WF) (extend : enc.Extends out)
    : LoweringInvariant ir (ls, out) := by
  have mono {s v value} (old : ValRefines ir (ls, enc) s v value) :
      ValRefines ir (ls, out) s v value :=
    ⟨old.sort.mono (.refl _) extend,
      fun σ assign hok hm fit => old.value_eq σ assign hok (extend.models hm) fit⟩
  refine ⟨wf, h.input.mono extend, h.interned, h.ordered, ?_, ?_, ?_, h.scans,
    h.baseCache⟩
  · intro id v hv
    obtain ⟨hi, hclosed, hval⟩ := h.memo id v hv
    exact ⟨hi, hclosed, mono hval⟩
  · intro id key v hv
    obtain ⟨hi, hs, hval⟩ := h.bound id key v hv
    exact ⟨hi, hs, mono hval⟩
  · intro av k v hv
    obtain ⟨ha, s, hval⟩ := h.cells av k v hv
    exact ⟨ha, s, mono hval⟩

private theorem LoweringInvariant.narrow {ir : Ir} {ls : LState} {enc out : Smt.Enc}
    {t : Tm} (h : LoweringInvariant ir (ls, enc)) (spec : Smt.RequireSpec enc out t)
    : LoweringInvariant ir (ls, out) :=
  h.extendSmt spec.wf spec.extension

private theorem LoweringInvariant.freshBaseCell {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (h : LoweringInvariant ir (ls, enc)) {av id : Nat} {p : Array Int} {k : Int}
    (hav : ls.avs[av]? = some (.base id p)) (missing : ls.cells[(av, k)]? = none)
    : ∀ q j x, (id, q, j, x) ∈ ls.baseCells.toList → q.push j ≠ p.push k := by
  intro q j x member he
  have hl := congrArg Array.toList he
  simp only [Array.toList_push, ← List.concat_eq_append, List.concat_inj, Array.toList_inj] at hl
  obtain ⟨hq, hj⟩ := hl
  subst q
  subst j
  obtain ⟨av', ha, hc⟩ := h.baseCache id p k x member
  have e := (h.interned.find (.base id p) av).mpr hav
  rw [(h.interned.find (.base id p) av').mpr ha] at e
  have eq := Option.some.inj e
  subst av'
  rw [missing] at hc
  cases hc

private theorem ValRefines.clearBound {ir : Ir} {ls : LState} {enc : Smt.Enc} {s : Srt}
    {v : Val} {x : Denotation} (h : ValRefines ir (ls, enc) s v x)
    : ValRefines ir ({ls with bound := {}}, enc) s v x := by
  have ha : AVPrefix ls {ls with bound := {}} := ⟨Nat.le_refl _, fun _ _ => rfl⟩
  refine ⟨h.sort.mono ha (.refl _), ?_⟩
  intro σ assign hok hm fit
  exact (evalVal_extends ha h.sort.scope).trans (h.value_eq σ assign hok hm ⟨fit.scalar, fit.cell⟩)

private theorem LoweringInvariant.clearBound {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (h : LoweringInvariant ir (ls, enc))
    : LoweringInvariant ir ({ls with bound := {}}, enc) := by
  refine ⟨h.wf, ⟨h.input.coherent, h.input.scalar, h.input.cell⟩, ⟨h.interned.find⟩,
    fun _ _ _ _ => h.ordered _ _ _ _, ?_, ?_, ?_, h.scans, h.baseCache⟩
  · intro id v hv
    obtain ⟨hi, hclosed, hval⟩ := h.memo id v hv
    exact ⟨hi, hclosed, hval.clearBound⟩
  · intro _ _ _ none
    simp at none
  · intro av k v hv
    obtain ⟨ha, s, hval⟩ := h.cells av k v hv
    refine ⟨ha, s, hval.clearBound.congr ?_⟩
    intro σ assign _ _ _
    have he := evalAV_extends (ls := ls) (ls' := {ls with bound := {}})
      (ir := ir) (σ := σ) (assign := assign) (fun _ _ => rfl) ha
    rw [he]

private theorem LoweringExtension.localState {ir : Ir} {a b : LState} {enc : Smt.Enc}
    (avs : AVPrefix a b)
    (inputs : ∀ σ assign, InputsFit ir a σ assign ↔ InputsFit ir b σ assign)
    (scans : ∀ i, a.scans.getD i 0 ≤ b.scans.getD i 0 := by intro; exact Int.le_refl _)
    : LoweringExtension ir (a, enc) (b, enc) :=
  ⟨
    avs,
    .refl enc,
    scans,
    fun σ assign fit => (inputs σ assign).mpr fit,
    fun σ assign _ hm fit => ⟨σ, fun _ _ => rfl, hm, (inputs σ assign).mp fit⟩
  ⟩

private theorem inputs_eq {ir : Ir} {a b : LState}
    (hm : a.memo = b.memo) (hc : a.baseCells = b.baseCells)
    (σ : Nat → SmtAst.Val) (assign : Nat → IrVal)
    : InputsFit ir a σ assign ↔ InputsFit ir b σ assign := by
  constructor
  · intro h
    exact ⟨fun _ _ _ _ _ hop ht => h.scalar _ _ _ _ _ hop (hm ▸ ht),
      fun _ _ _ _ hcell => h.cell _ _ _ _ (hc ▸ hcell)⟩
  · intro h
    exact ⟨fun _ _ _ _ _ hop ht => h.scalar _ _ _ _ _ hop (hm ▸ ht),
      fun _ _ _ _ hcell => h.cell _ _ _ _ (hc ▸ hcell)⟩

private theorem LoweringInvariant.intern {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (st : LoweringInvariant ir (ls, enc)) (av : AV)
    (args : ∀ c a b, av = .ite c a b → a < ls.avs.size ∧ b < ls.avs.size)
    : let r := runLower (Dag.intern av) ir ls enc
      LoweringInvariant ir (r.1.2, r.2) := by
  have hr := intern_refines (ir := ir) (enc := enc) st.interned av
  have ho := st.ordered.intern (ir := ir) (enc := enc) av args
  have he := LoweringExtension.intern (ir := ir) (enc := enc) st.interned av
  rw [runLower_intern] at hr ho he ⊢
  dsimp only at hr he ⊢
  generalize hs : ls.avCons[av]? = out at hr ho he ⊢
  cases out with
  | some _ => exact st
  | none =>
      refine ⟨st.wf, ⟨st.input.coherent, st.input.scalar, st.input.cell⟩, hr.1, ho, ?_, ?_, ?_,
        st.scans, ?_⟩
      · intro id v hv
        obtain ⟨hi, hclosed, hval⟩ := st.memo id v hv
        exact ⟨hi, hclosed, hval.mono he⟩
      · intro id key v hv
        obtain ⟨hi, hs, hval⟩ := st.bound id key v hv
        exact ⟨hi, hs, hval.mono he⟩
      · intro i k v hv
        obtain ⟨ha, s, hval⟩ := st.cells i k v hv
        refine ⟨Nat.lt_of_lt_of_le ha he.avs.1, s, (hval.mono he).congr ?_⟩
        intro σ assign _ _ _
        rw [evalAV_extends he.avs.2 ha]
      · intro id p k t hm
        obtain ⟨i, ha, hc⟩ := st.baseCache id p k t hm
        exact ⟨i, (he.avs.2 i (Array.getElem?_eq_some_iff.mp ha).1).trans ha, hc⟩

private theorem LoweringInvariant.insertBound {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (st : LoweringInvariant ir (ls, enc)) {id : Nat} (h : id < ir.nodes.size)
    {key : Array Tm} (length : ir.nodes[id].bvs.size = key.size) {v : Val}
    (value
      : ValRefines ir (ls, enc) ir.nodes[id].srt v
          (fun σ assign =>
            evalTm ir assign (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) (.ref id)))
    : let out := {ls with bound := ls.bound.insert (id, key) v}
      LoweringInvariant ir (out, enc) ∧ LoweringExtension ir (ls, enc) (out, enc) := by
  let out := {ls with bound := ls.bound.insert (id, key) v}
  have he : LoweringExtension ir (ls, enc) (out, enc) :=
    LoweringExtension.localState ⟨Nat.le_refl _, fun _ _ => rfl⟩ (inputs_eq rfl rfl)
  refine ⟨⟨st.wf, ⟨st.input.coherent, st.input.scalar, st.input.cell⟩,
    ⟨st.interned.find⟩, fun _ _ _ _ => st.ordered _ _ _ _, ?_, ?_, ?_, st.scans, st.baseCache⟩, he⟩
  · intro i w hw
    obtain ⟨hi, hc, hv⟩ := st.memo i w hw
    exact ⟨hi, hc, hv.mono he⟩
  · intro i ks w hw
    change (ls.bound.insert (id, key) v)[(i, ks)]? = some w at hw
    simp only [Std.HashMap.getElem?_insert, beq_iff_eq] at hw
    split at hw
    · rename_i eq
      obtain ⟨rfl, rfl⟩ := Prod.mk.inj eq
      cases Option.some.inj hw
      exact ⟨h, length, value.mono he⟩
    · obtain ⟨hi, hk, hv⟩ := st.bound i ks w hw
      exact ⟨hi, hk, hv.mono he⟩
  · intro i k w hw
    obtain ⟨hi, s, hv⟩ := st.cells i k w hw
    refine ⟨hi, s, (hv.mono he).congr ?_⟩
    intro σ assign _ _ _
    rw [evalAV_extends he.avs.2 hi]

private def insertMemo (ls : LState) (id : Nat) (v : Val) : LState :=
  {ls with memo := ls.memo.insert id v}

private theorem insertMemo_lookup (ls : LState) (id i : Nat) (v : Val)
    : (insertMemo ls id v).memo[i]? = if id = i then some v else ls.memo[i]? := by
  simp [insertMemo, Std.HashMap.getElem?_insert]

private theorem ArrayTyping.recache {ir : Ir} {ls out : LState} {enc : Smt.Enc}
    (st : ArrayTyping ir (ls, enc)) (avs : out.avs = ls.avs)
    (cells : out.cells = ls.cells)
    (memo
      : ∀ (id : Nat) (hi : id < ir.nodes.size) v,
          out.memo[id]? = some v → ValueShape ir ls ir.nodes[id].srt v)
    (bound
      : ∀ (id : Nat) (hi : id < ir.nodes.size) (key : Array Tm) (v : Val),
          out.bound[(id, key)]? = some v → ValueShape ir ls ir.nodes[id].srt v)
    : ArrayTyping ir (out, enc) := by
  have pre : AVPrefix ls out := ⟨by rw [avs]; exact Nat.le_refl _, fun _ _ => by rw [avs]⟩
  have same (av : Nat) (s : Srt) (hs : descriptorSort ir ls av = some s) :
      descriptorSort ir out av = some s :=
    (descriptorSort_prefix pre (descriptorSort_defined hs)).symm.trans hs
  constructor
  · intro i d found
    have hd := st.descriptors i d (avs ▸ found)
    cases d with
    | zero s => exact hd
    | base id path => exact hd
    | node id key => exact hd
    | ite c l r =>
        obtain ⟨hc, s, hl, hr⟩ := hd
        exact ⟨hc, s, same l _ hl, same r _ hr⟩
  · intro i k v found
    obtain ⟨s, shape, val, child⟩ := st.cells i k v (cells ▸ found)
    refine ⟨s, same i _ shape, val.mono pre (.refl _), ?_⟩
    cases v with
    | s a => trivial
    | a id => exact same id _ child
  · intro av id key found
    exact (st.captures av id key (avs ▸ found)).extend pre (.refl _)
  · intro id hi v found
    exact (memo id hi v found).mono pre
  · intro id hi key v found
    exact (bound id hi key v found).mono pre

private theorem ArrayTyping.insertMemo {ir : Ir} {ls : LState} {enc : Smt.Enc} {id : Nat}
    {v : Val} (st : ArrayTyping ir (ls, enc)) (hi : id < ir.nodes.size)
    (shape : ValueShape ir ls ir.nodes[id].srt v)
    : ArrayTyping ir (GenLower.insertMemo ls id v, enc) := by
  apply st.recache (out := GenLower.insertMemo ls id v) rfl rfl ?_ st.boundShape
  intro i h w found
  rw [insertMemo_lookup] at found
  split at found
  · rename_i eq
    subst i
    cases Option.some.inj found
    exact shape
  · exact st.memoShape i h w found

private theorem ArrayTyping.insertBound {ir : Ir} {ls : LState} {enc : Smt.Enc} {id : Nat}
    {key : Array Tm} {v : Val} (st : ArrayTyping ir (ls, enc)) (hi : id < ir.nodes.size)
    (shape : ValueShape ir ls ir.nodes[id].srt v)
    : ArrayTyping ir ({ls with bound := ls.bound.insert (id, key) v}, enc) := by
  apply st.recache (out := {ls with bound := ls.bound.insert (id, key) v}) rfl rfl st.memoShape
  intro i h ks w found
  change (ls.bound.insert (id, key) v)[(i, ks)]? = some w at found
  simp only [Std.HashMap.getElem?_insert, beq_iff_eq] at found
  split at found
  · rename_i eq
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj eq
    cases Option.some.inj found
    exact shape
  · exact st.boundShape i h ks w found

private theorem LoweringInvariant.insertMemo {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (st : LoweringInvariant ir (ls, enc)) {id : Nat} (h : id < ir.nodes.size)
    (closed : ir.nodes[id].bvs = #[]) {v : Val}
    (newInput
      : ∀ lo hi t,
          ir.nodes[id].op = .var lo hi → v = .s t → Declared enc t ir.nodes[id].srt lo hi)
    (value
      : ValRefines ir (insertMemo ls id v, enc) ir.nodes[id].srt v
          (fun _ assign => evalClosed ir assign (.ref id)))
    (fit
      : ∀ σ assign, InputsFit ir (insertMemo ls id v) σ assign → InputsFit ir ls σ assign)
    : LoweringInvariant ir (insertMemo ls id v, enc) := by
  have ha : AVPrefix ls (GenLower.insertMemo ls id v) := ⟨Nat.le_refl _, fun _ _ => rfl⟩
  have lift {s w denote} (hv : ValRefines ir (ls, enc) s w denote) :
      ValRefines ir (GenLower.insertMemo ls id v, enc) s w denote := hv.restrict ha (.refl _) fit
  refine ⟨st.wf, ⟨st.input.coherent, ?_, st.input.cell⟩,
    ⟨st.interned.find⟩, fun _ _ _ _ => st.ordered _ _ _ _, ?_, ?_, ?_, st.scans, st.baseCache⟩
  · intro i hi lo up t hop ht
    rw [insertMemo_lookup] at ht
    split at ht
    · rename_i eq
      subst i
      exact newInput lo up t hop (Option.some.inj ht)
    · exact st.input.scalar i hi lo up t hop ht
  · intro i w hw
    rw [insertMemo_lookup] at hw
    split at hw
    · rename_i eq
      subst i
      cases Option.some.inj hw
      exact ⟨h, closed, value⟩
    · obtain ⟨hi, hc, hv⟩ := st.memo i w hw
      exact ⟨hi, hc, lift hv⟩
  · intro i ks w hw
    obtain ⟨hi, hs, hv⟩ := st.bound i ks w hw
    exact ⟨hi, hs, lift hv⟩
  · intro i k w hw
    obtain ⟨hi, s, hv⟩ := st.cells i k w hw
    refine ⟨hi, s, (lift hv).congr ?_⟩
    intro σ assign _ _ _
    rw [evalAV_extends ha.2 hi]

private theorem insertMemo_extension {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {id : Nat} {v : Val}
    (same : ∀ (h : id < ir.nodes.size) lo hi, ir.nodes[id].op ≠ .var lo hi)
    : LoweringExtension ir (ls, enc) (insertMemo ls id v, enc) := by
  refine LoweringExtension.localState (a := ls) (b := insertMemo ls id v)
    ⟨Nat.le_refl _, fun _ _ => rfl⟩ ?_
  intro σ assign
  constructor
  · intro fit
    refine ⟨?_, fit.cell⟩
    intro i hi lo up t hop hm
    rw [insertMemo_lookup] at hm
    split at hm
    · rename_i eq
      subst i
      exact (same hi lo up hop).elim
    · exact fit.scalar i hi lo up t hop hm
  · intro fit
    refine ⟨?_, fit.cell⟩
    intro i hi lo up t hop hm
    apply fit.scalar i hi lo up t hop
    rw [insertMemo_lookup, ite_eq_right]
    · exact hm
    · intro he
      subst i
      exact same hi lo up hop

private def insertCell (ls : LState) (av : Nat) (k : Int) (v : Val) : LState :=
  {ls with cells := ls.cells.insert (av, k) v}

private theorem insertCell_lookup (ls : LState) (av i : Nat) (k j : Int) (v : Val)
    : (insertCell ls av k v).cells[(i, j)]?
      = if (av, k) = (i, j) then some v else ls.cells[(i, j)]? := by
  simp only [insertCell, Std.HashMap.getElem?_insert, beq_iff_eq]

private theorem LoweringInvariant.insertCell {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (st : LoweringInvariant ir (ls, enc)) {av : Nat} (ha : av < ls.avs.size)
    {k : Int} {v : Val} {elem : Srt}
    (value
      : ValRefines ir (ls, enc) elem v
          (fun σ assign => (evalAV ir ls σ assign av).apply k))
    (base
      : ∀ id p t,
          ls.avs[av]? = some (.base id p)
          → (id, p, k, t) ∈ ls.baseCells.toList
          → v = .s t)
    : LoweringInvariant ir (insertCell ls av k v, enc)
      ∧ LoweringExtension ir (ls, enc) (insertCell ls av k v, enc) := by
  let out := GenLower.insertCell ls av k v
  have he : LoweringExtension ir (ls, enc) (out, enc) :=
    LoweringExtension.localState ⟨Nat.le_refl _, fun _ _ => rfl⟩ (inputs_eq rfl rfl)
  refine ⟨⟨st.wf, ⟨st.input.coherent, st.input.scalar, st.input.cell⟩,
    ⟨st.interned.find⟩, fun _ _ _ _ => st.ordered _ _ _ _, ?_, ?_, ?_, ?_, ?_⟩, he⟩
  · intro i w hw
    obtain ⟨hi, hc, hv⟩ := st.memo i w hw
    exact ⟨hi, hc, hv.mono he⟩
  · intro i ks w hw
    obtain ⟨hi, hs, hv⟩ := st.bound i ks w hw
    exact ⟨hi, hs, hv.mono he⟩
  · intro i j w hw
    rw [insertCell_lookup] at hw
    split at hw
    · rename_i eq
      obtain ⟨rfl, rfl⟩ := Prod.mk.inj eq
      cases Option.some.inj hw
      refine ⟨ha, elem, (value.mono he).congr ?_⟩
      intro σ assign _ _ _
      rw [evalAV_extends he.avs.2 ha]
    · obtain ⟨hi, s, hv⟩ := st.cells i j w hw
      refine ⟨hi, s, (hv.mono he).congr ?_⟩
      intro σ assign _ _ _
      rw [evalAV_extends he.avs.2 hi]
  · intro i top ht
    obtain ⟨hn, hs⟩ := st.scans i top ht
    refine ⟨hn, ?_⟩
    intro j hj htop
    obtain ⟨w, hw⟩ := hs j hj htop
    rw [insertCell_lookup]
    split
    · exact ⟨v, rfl⟩
    · exact ⟨w, hw⟩
  · intro id p j t hm
    obtain ⟨i, hi, ht⟩ := st.baseCache id p j t hm
    refine ⟨i, hi, ?_⟩
    rw [insertCell_lookup]
    split
    · rename_i eq
      obtain ⟨rfl, rfl⟩ := Prod.mk.inj eq
      rw [base id p t hi hm]
    · exact ht

private def updateTop (ls : LState) (av : Nat) (k : Int) : LState :=
  {ls with scans := ls.scans.insert av (max (ls.scans.getD av 0) k)}

private theorem runLower_setTop (ir : Ir) (ls : LState) (enc : Smt.Enc) (av : Nat)
    (k : Int)
    : runLower (setTop av k) ir ls enc = (((), updateTop ls av k), enc) :=
  rfl

private theorem LoweringInvariant.scanPrefix {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (st : LoweringInvariant ir (ls, enc)) (av : Nat)
    : let top := ls.scans.getD av 0
      0 ≤ top ∧ ∀ j : Int, 0 < j → j ≤ top → ∃ w, ls.cells[(av, j)]? = some w := by
  rw [Std.HashMap.getD_eq_getD_getElem?]
  cases he : ls.scans[av]? with
  | none => exact ⟨Int.le_refl _, fun _ hj h => (Int.not_lt_of_ge h hj).elim⟩
  | some _ => exact st.scans av _ he

private theorem LoweringInvariant.updateTop {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (st : LoweringInvariant ir (ls, enc)) (av : Nat) (k : Int)
    (covered
      : ∀ j : Int, ls.scans.getD av 0 < j → j ≤ k → ∃ w, ls.cells[(av, j)]? = some w)
    : LoweringInvariant ir (updateTop ls av k, enc)
      ∧ LoweringExtension ir (ls, enc) (updateTop ls av k, enc) := by
  let out := GenLower.updateTop ls av k
  have he : LoweringExtension ir (ls, enc) (out, enc) := by
    refine LoweringExtension.localState ⟨Nat.le_refl _, fun _ _ => rfl⟩ (inputs_eq rfl rfl) ?_
    intro i
    change ls.scans.getD i 0 ≤ (ls.scans.insert av (max (ls.scans.getD av 0) k)).getD i 0
    rw [Std.HashMap.getD_insert]
    split
    · rename_i h
      have he : av = i := beq_iff_eq.mp h
      subst i
      omega
    · exact Int.le_refl _
  refine ⟨
    ⟨
      st.wf,
      ⟨st.input.coherent, st.input.scalar, st.input.cell⟩,
      ⟨st.interned.find⟩,
      fun _ _ _ _ => st.ordered _ _ _ _,
      ?_,
      ?_,
      ?_,
      ?_,
      st.baseCache
    ⟩,
    he
  ⟩
  · intro i w hw
    obtain ⟨hi, hc, hv⟩ := st.memo i w hw
    exact ⟨hi, hc, hv.mono he⟩
  · intro i ks w hw
    obtain ⟨hi, hs, hv⟩ := st.bound i ks w hw
    exact ⟨hi, hs, hv.mono he⟩
  · intro i j w hw
    obtain ⟨hi, s, hv⟩ := st.cells i j w hw
    refine ⟨hi, s, (hv.mono he).congr ?_⟩
    intro σ assign _ _ _
    rw [evalAV_extends he.avs.2 hi]
  · intro i top h
    change (ls.scans.insert av (max (ls.scans.getD av 0) k))[i]? = some top at h
    simp only [Std.HashMap.getElem?_insert, beq_iff_eq] at h
    split at h
    · rename_i eq
      subst i
      cases Option.some.inj h
      have ⟨hn, hs⟩ := st.scanPrefix av
      refine ⟨by omega, ?_⟩
      intro j hj htop
      by_cases hjt : j ≤ ls.scans.getD av 0
      · exact hs j hj hjt
      · exact covered j (by omega) (by omega)
    · exact st.scans i top h

private theorem Refines.map {α β : Type} {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {post : α → LState × Smt.Enc → Prop} {post' : β → LState × Smt.Enc → Prop}
    {m : LM α} (h : Refines ir inv m post) (f : α → β)
    (result : ∀ x st, post x st → post' (f x) st)
    : Refines ir inv (f <$> m) post' := by
  rw [← bind_pure_comp]
  apply h.bind (fun _ => FlagMonotone.pure _)
  intro x ls enc hi hp
  exact fun _ => ⟨hi, .refl ir (ls, enc), result x _ hp⟩

private def ScalarRefines (ir : Ir) (inv : LState × Smt.Enc → Prop) (s : Bool)
    (m : LM Tm) (v : Denotation)
    : Prop :=
  Refines ir inv m fun t st => AtomRefines ir st s t v

private def ScalarValRefines (ir : Ir) (inv : LState × Smt.Enc → Prop) (s : Bool)
    (m : LM Val) (v : Denotation)
    : Prop :=
  Refines ir inv m fun a st => ∃ t, a = .s t ∧ AtomRefines ir st s t v

private def ValueRefines (ir : Ir) (inv : LState × Smt.Enc → Prop) (s : Srt)
    (m : LM Val) (v : Denotation)
    : Prop :=
  Refines ir inv m fun a st => ValRefines ir st s a v

private theorem BindingTyping.mono {ir : Ir} {a b : LState × Smt.Enc} {env : BEnv}
    {t : Tm} (h : BindingTyping ir a env t) (ext : LoweringExtension ir a b)
    : BindingTyping ir b env t :=
  h.extend ext.avs ext.script

private theorem BindingTyping.capture {ir : Ir} {state : LState × Smt.Enc} {env : BEnv}
    {t : Tm} (h : BindingTyping ir state env t)
    : BindingTyping ir state
        (bindEnv (tmBvs ir t) ((tmBvs ir t).map fun b => env.getD b (.int 0))) t := by
  intro id hi occurs op
  rw [bindEnv_agrees (tmBvs ir t) env occurs]
  exact h id hi occurs op

private theorem BindingTyping.operand {ir : Ir} (typed : IrTyped ir)
    {state : LState × Smt.Enc} {env newEnv : BEnv} {id : Nat} (hi : id < ir.nodes.size)
    {i : Nat} (ha : i < ir.nodes[id].args.size) {bound : List Nat}
    (scope : operandScope ir.nodes[id] i = some bound)
    (parent : BindingTyping ir state env (.ref id))
    (agree : ∀ b, b ∉ bound → newEnv.getD b (.int 0) = env.getD b (.int 0))
    (locals
      : ∀ b (hb : b < ir.nodes.size),
          b ∈ bound
          → ir.nodes[b].op = .bvar
          → ValSort state.1 state.2 ir.nodes[b].srt (.s (newEnv.getD b (.int 0))))
    : BindingTyping ir state newEnv ir.nodes[id].args[i] := by
  intro b hb occurs op
  by_cases mem : b ∈ bound
  · exact locals b hb mem op
  · rw [agree b mem]
    have hc := typed.captures id hi i ha bound scope b occurs mem
    exact parent b hb (by simpa only [tmBvs, getElem?_pos ir.nodes id hi, Option.map_some,
      Option.getD_some] using hc) op

private theorem BindingTyping.operand_unbound {ir : Ir} (typed : IrTyped ir)
    {state : LState × Smt.Enc} {env : BEnv} {id : Nat} (hi : id < ir.nodes.size)
    {i : Nat} (ha : i < ir.nodes[id].args.size)
    (scope : operandScope ir.nodes[id] i = some [])
    (parent : BindingTyping ir state env (.ref id))
    : BindingTyping ir state env ir.nodes[id].args[i] :=
  parent.operand typed hi ha scope (fun _ _ => rfl)
    (fun _ _ h => (List.not_mem_nil h).elim)

private theorem BindingTyping.insert_operand {ir : Ir} (typed : IrTyped ir)
    {state : LState × Smt.Enc} {env : BEnv} {id : Nat} (hi : id < ir.nodes.size)
    {i : Nat} (ha : i < ir.nodes[id].args.size) {binder : Tm} {s : Srt} {atom : Tm}
    (scope : operandScope ir.nodes[id] i = some [bvarId binder])
    (parent : BindingTyping ir state env (.ref id))
    (binderSort : IsBinder ir s binder) (valueSort : ValSort state.1 state.2 s (.s atom))
    : BindingTyping ir state (env.insert (bvarId binder) atom) ir.nodes[id].args[i] := by
  cases binder with
  | bool _ | int _ => exact binderSort.elim
  | ref b =>
      obtain ⟨hb, _, hsort⟩ := binderSort
      change operandScope ir.nodes[id] i = some [b] at scope
      apply parent.operand typed hi ha scope
      · intro other hout
        have ne : b ≠ other := by
          intro he
          apply hout
          simp [he]
        simp [bvarId, Std.HashMap.getD_insert, ne]
      · intro other hother member _
        have e : other = b := by simpa using member
        subst other
        simpa [bvarId, hsort] using valueSort

private theorem BindingTyping.insert_scan_operand {ir : Ir} (typed : IrTyped ir)
    {state : LState × Smt.Enc} {env : BEnv} {id : Nat} (hi : id < ir.nodes.size) {i : Nat}
    (ha : i < ir.nodes[id].args.size) {kb accb : Tm} {s : Srt} {k : Int} {prev : Tm}
    (scope : operandScope ir.nodes[id] i = some [bvarId kb, bvarId accb])
    (parent : BindingTyping ir state env (.ref id)) (distinct : kb ≠ accb)
    (indexSort : IsBinder ir .int kb) (accSort : IsBinder ir s accb)
    (valueSort : ValSort state.1 state.2 s (.s prev))
    : BindingTyping ir state ((env.insert (bvarId kb) (.int k)).insert (bvarId accb) prev)
        ir.nodes[id].args[i] := by
  cases kb with
  | bool _ | int _ => exact indexSort.elim
  | ref b =>
      obtain ⟨hb, _, hsort⟩ := indexSort
      cases accb with
      | bool _ | int _ => exact accSort.elim
      | ref a =>
          obtain ⟨ha', _, asort⟩ := accSort
          have ne : b ≠ a := fun e => distinct (congrArg SmtAst.Atom.ref e)
          change operandScope ir.nodes[id] i = some [b, a] at scope
          apply parent.operand typed hi ha scope
          · intro other hout
            have nb : b ≠ other := fun he => hout (by simp [he])
            have na : a ≠ other := fun he => hout (by simp [he])
            simp [bvarId, Std.HashMap.getD_insert, na, nb]
          · intro other hother member _
            have eq : other = b ∨ other = a := by simpa using member
            rcases eq with rfl | rfl
            · simp [bvarId, Std.HashMap.getD_insert, Ne.symm ne, hsort, ValSort,
                Smt.AtomSort]
            · simpa [bvarId, asort] using valueSort

private structure FuelSemantics (ir : Ir) (fuel : Nat) : Prop where
  lowerV
    : ∀ env t s,
        tmSort ir t = some s
        → ∀ ls enc,
            LoweringInvariant ir (ls, enc)
            → ArrayTyping ir (ls, enc)
            → BindingTyping ir (ls, enc) env t
            → let r := runLower (Fuel.lowerV fuel env t) ir ls enc
              r.2.unsupported = none
              → LoweringInvariant ir (r.1.2, r.2)
                ∧ ArrayTyping ir (r.1.2, r.2)
                ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
                ∧ ValueShape ir r.1.2 s r.1.1
                ∧ ValRefines ir (r.1.2, r.2) s r.1.1
                    (fun σ assign => evalTm ir assign (evalBEnv σ env) t)
  cell
    : ∀ av k s ls enc,
        LoweringInvariant ir (ls, enc)
        → ArrayTyping ir (ls, enc)
        → descriptorSort ir ls av = some (.arr s)
        → let r := runLower (Fuel.cell fuel av k) ir ls enc
          r.2.unsupported = none
          → LoweringInvariant ir (r.1.2, r.2)
            ∧ ArrayTyping ir (r.1.2, r.2)
            ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
            ∧ ValueShape ir r.1.2 s r.1.1
            ∧ ValRefines ir (r.1.2, r.2) s r.1.1
                (fun σ assign => (evalAV ir ls σ assign av).apply k)

private theorem fuelSemantics_zero (ir : Ir) : FuelSemantics ir 0 := by
  constructor
  · intro env t _ _ ls enc _ _ _
    dsimp only
    intro ok
    unfold Fuel.lowerV at ok
    exact (exhausted_ne_none _ _ _ _ ok).elim
  · intro av k _ ls enc _ _ _
    dsimp only
    intro ok
    unfold Fuel.cell at ok
    exact (exhausted_ne_none _ _ _ _ ok).elim

private theorem FuelSemantics.cached {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av f : Nat} {s : Srt} {k : Int} {v : Val}
    (st : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (sort : descriptorSort ir ls av = some (.arr s)) (cache : ls.cells[(av, k)]? = some v)
    : let r := runLower (Fuel.cell (f + 1) av k) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 s r.1.1
      ∧ ValRefines ir (r.1.2, r.2) s r.1.1
          (fun σ assign => (evalAV ir ls σ assign av).apply k) := by
  have hr : runLower (Fuel.cell (f + 1) av k) ir ls enc = ((v, ls), enc) := by
    unfold Fuel.cell
    simp only [runLower_bind, runLower_get, cache, runLower_pure]
  obtain ⟨elem, hsort, hv, shape⟩ := types.cells av k v cache
  have he := Srt.arr.inj (Option.some.inj (hsort.symm.trans sort))
  subst elem
  obtain ⟨_, _, val⟩ := st.cells av k v cache
  dsimp only
  rw [hr]
  have shaped : ValueShape ir ls s v := by
    cases v
    · trivial
    · exact shape
  exact ⟨st, types, .refl _ _, shaped, ⟨hv, val.value_eq⟩⟩

section

attribute [local irreducible] runLower

private theorem FuelSemantics.lowerS {ir : Ir} {f : Nat} (ih : FuelSemantics ir f)
    {ls : LState} {enc : Smt.Enc} {env : BEnv} {t : Tm} (b : Bool)
    (sort : tmSort ir t = some (if b then .bool else .int))
    (st : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (bv : BindingTyping ir (ls, enc) env t)
    (ok : (runLower (Fuel.lowerS (f + 1) env t) ir ls enc).2.unsupported = none)
    : let r := runLower (Fuel.lowerS (f + 1) env t) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ AtomRefines ir (r.1.2, r.2) b r.1.1
          (fun σ assign => evalTm ir assign (evalBEnv σ env) t) := by
  let mid := runLower (Fuel.lowerV f env t) ir ls enc
  dsimp only
  rw [Fuel.lowerS.eq_1, runLower_bind] at ok ⊢
  change (runLower (match mid.1.1 with
    | .s a => pure a
    | .a _ => do
      Smt.unsupported "an array where a scalar was expected"
      return .int 0) ir mid.1.2 mid.2).2.unsupported = none at ok
  cases v : mid.1.1 with
  | a av =>
      rw [v, runLower_bind, runLower_lift, runLower_pure] at ok
      exact (unsupported_ne_none _ mid.2 ok).elim
  | s a =>
      rw [v, runLower_pure] at ok
      obtain ⟨midInv, midTypes, ext, _, value⟩ :=
        ih.lowerV env t _ sort ls enc st types bv ok
      change ValRefines ir (mid.1.2, mid.2) (if b then .bool else .int) mid.1.1 _ at value
      rw [v] at value
      have result : AtomRefines ir (mid.1.2, mid.2) b a
          (fun σ assign => evalTm ir assign (evalBEnv σ env) t) := by
        cases b <;> exact ⟨value.sort, value.value_eq⟩
      change (runLower (Fuel.lowerV f env t) ir ls enc).1.1 = .s a at v
      simpa only [v, runLower_pure]
        using And.intro midInv (And.intro midTypes (And.intro ext result))

private theorem FuelSemantics.lowerA {ir : Ir} {f : Nat} (ih : FuelSemantics ir f)
    {ls : LState} {enc : Smt.Enc} {env : BEnv} {t : Tm} {s : Srt}
    (sort : tmSort ir t = some (.arr s)) (st : LoweringInvariant ir (ls, enc))
    (types : ArrayTyping ir (ls, enc)) (bv : BindingTyping ir (ls, enc) env t)
    (ok : (runLower (Fuel.lowerA (f + 1) env t) ir ls enc).2.unsupported = none)
    : let r := runLower (Fuel.lowerA (f + 1) env t) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ descriptorSort ir r.1.2 r.1.1 = some (.arr s)
      ∧ ValRefines ir (r.1.2, r.2) (.arr s) (.a r.1.1)
          (fun σ assign => evalTm ir assign (evalBEnv σ env) t) := by
  let mid := runLower (Fuel.lowerV f env t) ir ls enc
  dsimp only
  rw [Fuel.lowerA.eq_1, runLower_bind] at ok ⊢
  change (runLower (match mid.1.1 with
    | .a a => pure a
    | .s _ => do
      Smt.unsupported "a scalar where an array was expected"
      intern (.zero (.arr .int))) ir mid.1.2 mid.2).2.unsupported = none at ok
  cases v : mid.1.1 with
  | s a =>
      rw [v, runLower_bind, runLower_lift] at ok
      have bad
          : ((Smt.unsupported "a scalar where an array was expected").run
              mid.2).2.unsupported
            = none :=
        FlagMonotone.intern (.zero (.arr .int)) ir mid.1.2 _ ok
      exact (unsupported_ne_none _ mid.2 bad).elim
  | a a =>
      rw [v, runLower_pure] at ok
      obtain ⟨midInv, midTypes, ext, shape, value⟩ :=
        ih.lowerV env t _ sort ls enc st types bv ok
      change ValueShape ir mid.1.2 (.arr s) mid.1.1 at shape
      change ValRefines ir (mid.1.2, mid.2) (.arr s) mid.1.1 _ at value
      rw [v] at shape value
      change (runLower (Fuel.lowerV f env t) ir ls enc).1.1 = .a a at v
      simpa only [v, runLower_pure]
        using And.intro midInv
          (And.intro midTypes
            (And.intro ext
              (And.intro (show descriptorSort ir mid.1.2 a = some (.arr s) from shape)
                value)))

private def NodeRefinement (ir : Ir) (fuel : Nat) : Prop :=
  ∀ env id (hi : id < ir.nodes.size) ls enc,
    LoweringInvariant ir (ls, enc)
    → ArrayTyping ir (ls, enc)
    → BindingTyping ir (ls, enc) env (.ref id)
    → let r := runLower (Fuel.lowerNode fuel env id) ir ls enc
      r.2.unsupported = none
      → LoweringInvariant ir (r.1.2, r.2)
        ∧ ArrayTyping ir (r.1.2, r.2)
        ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
        ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
        ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
            (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id))

private theorem lowerV_succ {ir : Ir} {f : Nat} (nodes : NodeRefinement ir f)
    : ∀ env t s,
        tmSort ir t = some s
        → ∀ ls enc,
            LoweringInvariant ir (ls, enc)
            → ArrayTyping ir (ls, enc)
            → BindingTyping ir (ls, enc) env t
            → let r := runLower (Fuel.lowerV (f + 1) env t) ir ls enc
              r.2.unsupported = none
              → LoweringInvariant ir (r.1.2, r.2)
                ∧ ArrayTyping ir (r.1.2, r.2)
                ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
                ∧ ValueShape ir r.1.2 s r.1.1
                ∧ ValRefines ir (r.1.2, r.2) s r.1.1
                    (fun σ assign => evalTm ir assign (evalBEnv σ env) t) := by
  intro env t s h ls enc st types bv
  cases t with
  | ref id =>
      have ⟨node, read⟩ : ∃ n, ir.nodes[id]? = some n := by
        cases r : ir.nodes[id]? with
        | none => simp [tmSort, r] at h
        | some n => exact ⟨n, rfl⟩
      have ⟨hi, eq⟩ := Array.getElem?_eq_some_iff.mp read
      have hs : ir.nodes[id].srt = s := by simpa [tmSort, read, eq] using h
      subst s
      simpa only [Fuel.lowerV.eq_1] using nodes env id hi ls enc st types bv
  | int n =>
      have hs : s = .int := (Option.some.inj h).symm
      subst s
      dsimp only
      rw [show Fuel.lowerV (f + 1) env (.int n) = pure (.s (.int n)) from rfl, runLower_pure]
      exact fun _ => ⟨st, types, .refl _ _, trivial, rfl, fun _ _ _ _ _ => by
        simp only [evalVal, SmtAst.Atom.eval, ofSmt, evalTm.eq_2]⟩
  | bool b =>
      have hs : s = .bool := (Option.some.inj h).symm
      subst s
      dsimp only
      rw [show Fuel.lowerV (f + 1) env (.bool b) = pure (.s (.bool b)) from rfl, runLower_pure]
      exact fun _ => ⟨st, types, .refl _ _, trivial, rfl, fun _ _ _ _ _ => by
        simp only [evalVal, SmtAst.Atom.eval, ofSmt, evalTm.eq_1]⟩

private theorem nodeRefinement_zero (ir : Ir) : NodeRefinement ir 0 := by
  intro env id hi ls enc inv types binds
  dsimp only
  intro ok
  change (runLower (exhausted (Val.s (.int 0))) ir ls enc).2.unsupported = none at ok
  exact (exhausted_ne_none _ _ _ _ ok).elim

end

private theorem valueRefines_lowerA {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {fuel : Nat} {env : BEnv} {t : Tm} {x : Denotation} {s : Srt}
    (h : ValueRefines ir inv (.arr s) (Fuel.lowerV fuel env t) x)
    : Refines ir inv (Fuel.lowerA (fuel + 1) env t)
        fun a st => ValRefines ir st (.arr s) (.a a) x := by
  unfold Fuel.lowerA
  apply Refines.bind h
  · intro a
    cases a
    · exact FlagMonotone.bind (FlagMonotone.unsupported _) fun _ => FlagMonotone.intern _
    · apply FlagMonotone.pure
  · intro a ls enc hi hv
    cases a with
    | s u => exact hv.sort.elim
    | a i => exact fun _ => ⟨hi, .refl _ _, hv⟩

private theorem valueRefines_lowerV_ref {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {fuel id : Nat} {env : BEnv} {s : Srt} {x : Denotation}
    (h : ValueRefines ir inv s (Fuel.lowerNode fuel env id) x)
    : ValueRefines ir inv s (Fuel.lowerV (fuel + 1) env (.ref id)) x := by
  unfold Fuel.lowerV
  exact h

private theorem lowerNode_hit_closed {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls : LState} {enc : Smt.Enc} (st : LoweringInvariant ir (ls, enc))
    {f id : Nat} {env : BEnv} (h : id < ir.nodes.size)
    (notBinder : ir.nodes[id].op ≠ .bvar) (closed : ir.nodes[id].bvs = #[])
    {v : Val} (cache : ls.memo[id]? = some v)
    : runLower (Fuel.lowerNode (f + 1) env id) ir ls enc = ((v, ls), enc)
      ∧ ValRefines ir (ls, enc) ir.nodes[id].srt v
          (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  have hop : (ir.nodes[id].op == .bvar) = false := beq_eq_false_iff_ne.mpr notBinder
  have he : ir.nodes[id].bvs.isEmpty = true := by simp [closed]
  obtain ⟨_, _, hv⟩ := st.memo id v cache
  constructor
  · unfold Fuel.lowerNode
    simp only [runLower_bind, runLower_read, runLower_get, runLower_pure,
      getElem!_pos ir.nodes id h, hop, he, cache, Bool.false_eq_true, ↓reduceIte]
  · apply hv.congr
    intro σ assign _ _ _
    apply evalTm_congr_benv dag typed
    simp [tmBvs, getElem?_pos, h, closed]

private theorem lowerNode_hit_bound {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls : LState} {enc : Smt.Enc} (st : LoweringInvariant ir (ls, enc))
    {f id : Nat} {env : BEnv} (h : id < ir.nodes.size)
    (notBinder : ir.nodes[id].op ≠ .bvar) (open_ : ir.nodes[id].bvs.isEmpty = false)
    {v : Val} (cache : ls.bound[(id, captureKey ir.nodes[id] env)]? = some v)
    : runLower (Fuel.lowerNode (f + 1) env id) ir ls enc = ((v, ls), enc)
      ∧ ValRefines ir (ls, enc) ir.nodes[id].srt v
          (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  have hop : (ir.nodes[id].op == .bvar) = false := beq_eq_false_iff_ne.mpr notBinder
  obtain ⟨_, _, hv⟩ := st.bound id (captureKey ir.nodes[id] env) v cache
  constructor
  · unfold Fuel.lowerNode
    unfold captureKey at cache
    simp only [runLower_bind, runLower_read, runLower_get, runLower_pure,
      getElem!_pos ir.nodes id h, hop, open_, cache, Bool.false_eq_true, ↓reduceIte]
  · apply hv.congr
    intro σ assign _ _ _
    simpa [tmBvs, getElem?_pos, h, captureKey]
      using evalTm_restore_bindings dag typed assign σ env (.ref id)

private theorem lowerNode_missing_bound {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {f id : Nat} {env : BEnv} (hi : id < ir.nodes.size)
    (notBinder : ir.nodes[id].op ≠ .bvar) (opened : ir.nodes[id].bvs.isEmpty = false)
    (cache : ls.bound[(id, captureKey ir.nodes[id] env)]? = none)
    : let r := runLower (Fuel.compute f env id ir.nodes[id]) ir ls enc
      runLower (Fuel.lowerNode (f + 1) env id) ir ls enc
      = (
        (
          r.1.1,
          {r.1.2 with bound := r.1.2.bound.insert (id, captureKey ir.nodes[id] env) r.1.1}
        ),
        r.2
      ) := by
  have hop : (ir.nodes[id].op == .bvar) = false := beq_eq_false_iff_ne.mpr notBinder
  unfold Fuel.lowerNode
  unfold captureKey at cache ⊢
  simp only [runLower_bind, runLower_read, runLower_get, runLower_modify, runLower_pure,
    getElem!_pos ir.nodes id hi, hop, opened, cache, Bool.false_eq_true, ↓reduceIte]

private theorem lowerNode_missing_memo {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {f id : Nat} {env : BEnv} (hi : id < ir.nodes.size)
    (notBinder : ir.nodes[id].op ≠ .bvar) (closed : ir.nodes[id].bvs = #[])
    (cache : ls.memo[id]? = none)
    : let r := runLower (Fuel.compute f env id ir.nodes[id]) ir ls enc
      runLower (Fuel.lowerNode (f + 1) env id) ir ls enc
      = ((r.1.1, insertMemo r.1.2 id r.1.1), r.2) := by
  have hop : (ir.nodes[id].op == .bvar) = false := beq_eq_false_iff_ne.mpr notBinder
  have he : ir.nodes[id].bvs.isEmpty = true := by simp [closed]
  unfold Fuel.lowerNode
  simp only [runLower_bind, runLower_read, runLower_get, runLower_modify, runLower_pure,
    getElem!_pos ir.nodes id hi, hop, he, cache, Bool.false_eq_true, ↓reduceIte, insertMemo]

section

attribute [local irreducible] runLower

private theorem lowerNode_nonvar_typed {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls : LState} {enc : Smt.Enc} {f id : Nat} {env : BEnv} (hi : id < ir.nodes.size)
    (notBinder : ir.nodes[id].op ≠ .bvar)
    (notInput : ∀ lo up, ir.nodes[id].op ≠ .var lo up)
    (st : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (compute
      : let r := runLower (Fuel.compute f env id ir.nodes[id]) ir ls enc
        r.2.unsupported = none
        → LoweringInvariant ir (r.1.2, r.2)
          ∧ ArrayTyping ir (r.1.2, r.2)
          ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
          ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
          ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
              (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)))
    (ok : (runLower (Fuel.lowerNode (f + 1) env id) ir ls enc).2.unsupported = none)
    : let r := runLower (Fuel.lowerNode (f + 1) env id) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
      ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
          (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  dsimp only
  cases he : ir.nodes[id].bvs.isEmpty with
  | false =>
      let key := captureKey ir.nodes[id] env
      cases hm : ls.bound[(id, key)]? with
      | some v =>
          obtain ⟨eq, value⟩ :=
            lowerNode_hit_bound dag typed st (f := f) hi notBinder he hm
          rw [eq]
          exact ⟨st, types, .refl _ _, types.boundShape id hi key v hm, value⟩
      | none =>
          rw [lowerNode_missing_bound hi notBinder he hm] at ok ⊢
          obtain ⟨mid, tm, step, shape, value⟩ := compute ok
          have length : ir.nodes[id].bvs.size = key.size := by simp [key, captureKey]
          have v :=
            value.congr
              (y :=
                fun σ assign =>
                  evalTm ir assign (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) (.ref id))
              (fun σ assign _ _ _ => by
                symm
                simpa [tmBvs, getElem?_pos, hi, key, captureKey]
                  using evalTm_restore_bindings dag typed assign σ env (.ref id))
          obtain ⟨out, bridge⟩ := mid.insertBound hi length v
          exact ⟨out, tm.insertBound (key := key) hi shape, step.trans bridge,
            shape.mono bridge.avs, value.mono bridge⟩
  | true =>
      have closed : ir.nodes[id].bvs = #[] := Array.isEmpty_iff.mp he
      cases hm : ls.memo[id]? with
      | some v =>
          obtain ⟨eq, value⟩ :=
            lowerNode_hit_closed dag typed st (f := f) hi notBinder closed hm
          rw [eq]
          exact ⟨st, types, .refl _ _, types.memoShape id hi v hm, value⟩
      | none =>
          rw [lowerNode_missing_memo hi notBinder closed hm] at ok ⊢
          obtain ⟨mid, tm, step, shape, value⟩ := compute ok
          let r := runLower (Fuel.compute f env id ir.nodes[id]) ir ls enc
          have bridge := insertMemo_extension (ir := ir) (ls := r.1.2) (enc := r.2)
            (v := r.1.1) (fun _ lo up => notInput lo up)
          have val := value.mono bridge
          have closedVal :=
            val.congr (y := fun _ assign => evalClosed ir assign (.ref id))
              (fun σ assign _ _ _ => by
                apply evalTm_congr_benv dag typed
                simp [tmBvs, getElem?_pos, hi, closed])
          have out := mid.insertMemo hi closed
            (fun lo up _ hu _ => (notInput lo up hu).elim) closedVal bridge.restrict
          exact ⟨
            out,
            tm.insertMemo hi shape,
            step.trans bridge,
            shape.mono bridge.avs,
            val
          ⟩

end

private theorem runLower_avOf {ir : Ir} {ls : LState} {enc : Smt.Enc} {i : Nat} {av : AV}
    (h : ls.avs[i]? = some av)
    : runLower (avOf i) ir ls enc = ((av, ls), enc) := by
  have ⟨hi, ha⟩ := Array.getElem?_eq_some_iff.mp h
  have he : ls.avs[i]! = av := (getElem!_pos ls.avs i hi).trans ha
  change ((ls.avs[i]!, ls), enc) = _
  rw [he]

private def notStore (ir : Ir) : AV → Prop
  | .node id _ => ir.nodes[id]!.op ≠ .store
  | _ => True

private theorem skipStores_nonstore {ir : Ir} {ls : LState} {enc : Smt.Enc} {av : Nat}
    {desc : AV} (h : ls.avs[av]? = some desc) (kind : notStore ir desc) (fuel : Nat)
    (k : Int)
    : runLower (Fuel.skipStores (fuel + 1) av k) ir ls enc = ((av, ls), enc) := by
  unfold Fuel.skipStores
  simp only [runLower_bind, runLower_read]
  rw [Std.Legacy.Range.forIn_eq_forIn_range']
  generalize List.range' ([:ir.nodes.size] : Std.Legacy.Range).start
    ([:ir.nodes.size] : Std.Legacy.Range).size ([:ir.nodes.size] : Std.Legacy.Range).step = points
  cases points with
  | nil => simp only [List.forIn_nil, runLower_pure]
  | cons p ps =>
      rw [List.forIn_cons]
      simp only [runLower_bind, runLower_get, bne_self_eq_false, Bool.false_and, Bool.false_eq_true,
        ↓reduceIte, runLower_avOf h]
      cases desc with
      | base _ _ | zero _ | ite _ _ _ => rfl
      | node id ev =>
          have hop : (ir.nodes[id]!.op == .store) = false := beq_eq_false_iff_ne.mpr kind
          simp [hop, runLower_pure]

private theorem cell_cached {ir : Ir} {ls : LState} {enc : Smt.Enc} {av fuel : Nat}
    {k : Int} {v : Val} (cache : ls.cells[(av, k)]? = some v)
    : runLower (Fuel.cell (fuel + 1) av k) ir ls enc = ((v, ls), enc) := by
  unfold Fuel.cell
  simp only [runLower_bind, runLower_get, cache, runLower_pure]

private theorem cell_missing {ir : Ir} {ls : LState} {enc : Smt.Enc} {av fuel : Nat}
    {k : Int} (cache : ls.cells[(av, k)]? = none)
    : let r := runLower (Fuel.cellRaw fuel av k) ir ls enc
      runLower (Fuel.cell (fuel + 1) av k) ir ls enc
      = ((r.1.1, insertCell r.1.2 av k r.1.1), r.2) := by
  unfold Fuel.cell
  simp only [runLower_bind, runLower_get, cache, runLower_modify, runLower_pure, insertCell]

private theorem cell_cached_value {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (st : LoweringInvariant ir (ls, enc)) (typed : ArrayTyping ir (ls, enc))
    {av f : Nat} {s : Srt} {k : Int} {v : Val}
    (sort : descriptorSort ir ls av = some (.arr s)) (cache : ls.cells[(av, k)]? = some v)
    : let r := runLower (Fuel.cell (f + 1) av k) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValRefines ir (r.1.2, r.2) s r.1.1
          (fun σ assign => (evalAV ir ls σ assign av).apply k) := by
  dsimp only
  rw [cell_cached cache]
  obtain ⟨_, _, old⟩ := st.cells av k v cache
  exact ⟨st, .refl _ _, ⟨typed.cached sort cache, old.value_eq⟩⟩

private theorem defaultVal_refines {ir : Ir} (s : Srt)
    : ValueRefines ir (LoweringInvariant ir) s (defaultVal s)
        (fun _ _ => IrVal.default s) := by
  cases s with
  | bool | int =>
      apply Refines.pure
      intro _ _
      exact ⟨rfl, fun _ _ _ _ _ => rfl⟩
  | arr elem =>
      intro ls enc st
      dsimp only
      intro _
      have h := intern_refines (ir := ir) (enc := enc) st.interned (.zero (.arr elem))
      have hi := st.intern (.zero (.arr elem)) (by intro _ _ _ he; cases he)
      have he :=
        LoweringExtension.intern (ir := ir) (enc := enc) st.interned (.zero (.arr elem))
      simp only [defaultVal, runLower_bind, runLower_pure]
      refine ⟨hi, he, ⟨(Array.getElem?_eq_some_iff.mp h.2.2.1).1, ?_⟩⟩
      intro σ assign _ _ _
      change evalAV ir (runLower (intern (.zero (.arr elem))) ir ls enc).1.2 σ assign
        (runLower (intern (.zero (.arr elem))) ir ls enc).1.1 = _
      rw [evalAV, h.2.2.1]

private theorem cellRaw_zero {ir : Ir} {ls : LState} {enc : Smt.Enc} {av : Nat}
    {elem : Srt} (h : ls.avs[av]? = some (.zero (.arr elem))) (fuel : Nat) (k : Int)
    : runLower (Fuel.cellRaw (fuel + 2) av k) ir ls enc
      = runLower (defaultVal elem) ir ls enc := by
  unfold Fuel.cellRaw
  simp only [runLower_bind, skipStores_nonstore h trivial fuel k, bne_self_eq_false,
    Bool.false_eq_true, ↓reduceIte, runLower_avOf h, Srt.elem]

private theorem cellRaw_base {ir : Ir} {ls : LState} {enc : Smt.Enc} {av id : Nat}
    {path : Array Int} (h : ls.avs[av]? = some (.base id path)) (fuel : Nat) (k : Int)
    : runLower (Fuel.cellRaw (fuel + 2) av k) ir ls enc
      = runLower (baseCell id path k) ir ls enc := by
  unfold Fuel.cellRaw
  simp only [runLower_bind, skipStores_nonstore h trivial fuel k, bne_self_eq_false,
    Bool.false_eq_true, ↓reduceIte, runLower_avOf h]

private theorem evalAV_base {ir : Ir} {ls : LState} {av id : Nat} {p : Array Int}
    (h : ls.avs[av]? = some (.base id p)) (σ : Nat → SmtAst.Val) (assign : Nat → IrVal)
    : evalAV ir ls σ assign av = atPath (assign id) p := by
  rw [evalAV, h]

private theorem evalAV_zero {ir : Ir} {ls : LState} {av : Nat} {s : Srt}
    (h : ls.avs[av]? = some (.zero s)) (σ : Nat → SmtAst.Val) (assign : Nat → IrVal)
    : evalAV ir ls σ assign av = IrVal.default s := by
  rw [evalAV, h]

private def CellResult (ir : Ir) (av : Nat) (k : Int) (s : Srt)
    (state : LState × Smt.Enc) (r : (Val × LState) × Smt.Enc)
    : Prop :=
  LoweringInvariant ir (r.1.2, r.2)
  ∧ LoweringExtension ir state (r.1.2, r.2)
  ∧ ValRefines ir (r.1.2, r.2) s r.1.1
      (fun σ assign => (evalAV ir state.1 σ assign av).apply k)

private theorem CellResult.cache {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av : Nat} {k : Int} {s : Srt} {r : (Val × LState) × Smt.Enc}
    (old : av < ls.avs.size) (h : CellResult ir av k s (ls, enc) r)
    (same
      : ∀ id p t,
          r.1.2.avs[av]? = some (.base id p)
          → (id, p, k, t) ∈ r.1.2.baseCells.toList
          → r.1.1 = .s t)
    : CellResult ir av k s (ls, enc) ((r.1.1, insertCell r.1.2 av k r.1.1), r.2) := by
  obtain ⟨mid, step, value⟩ := h
  have hr : av < r.1.2.avs.size := Nat.lt_of_lt_of_le old step.avs.1
  have hv := value.congr (fun σ assign _ _ _ =>
    congrArg (·.apply k) (evalAV_extends step.avs.2 old (ir := ir) (σ := σ) (assign := assign)).symm)
  have ⟨out, bridge⟩ := mid.insertCell hr hv same
  exact ⟨out, step.trans bridge, value.mono bridge⟩

section

attribute [local irreducible] runLower

private theorem defaultVal_shape {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc)) (s : Srt)
    : let r := runLower (defaultVal s) ir ls enc
      ArrayTyping ir (r.1.2, r.2) ∧ ValueShape ir r.1.2 s r.1.1 := by
  dsimp only
  cases s with
  | bool => simp only [defaultVal, runLower_pure]; exact ⟨types, trivial⟩
  | int => simp only [defaultVal, runLower_pure]; exact ⟨types, trivial⟩
  | arr elem =>
      let a := AV.zero (.arr elem)
      let r := runLower (intern a) ir ls enc
      have h := (intern_refines (ir := ir) (enc := enc) inv.interned a).2.2.1
      change r.1.2.avs[r.1.1]? = some a at h
      have shape : descriptorSort ir r.1.2 r.1.1 = some (.arr elem) := by
        rw [descriptorSort, h]
      have typed : ArrayTyping ir (r.1.2, r.2) := by
        dsimp only [r]
        rw [runLower_intern]
        cases ls.avCons[a]? with
        | some _ => exact types
        | none =>
            exact ArrayTyping.installAV types a rfl rfl rfl rfl (fun _ _ h => AV.noConfusion h) ⟨elem, rfl⟩
      simp only [defaultVal, runLower_bind, runLower_pure]
      exact ⟨typed, shape⟩

private theorem CellResult.cacheTyped {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av : Nat} {s : Srt} {k : Int} {r : (Val × LState) × Smt.Enc}
    (sort : descriptorSort ir ls av = some (.arr s))
    (h : CellResult ir av k s (ls, enc) r)
    (types : ArrayTyping ir (r.1.2, r.2)) (shape : ValueShape ir r.1.2 s r.1.1)
    (same
      : ∀ id p t,
          r.1.2.avs[av]? = some (.base id p)
          → (id, p, k, t) ∈ r.1.2.baseCells.toList
          → r.1.1 = .s t)
    : let l := insertCell r.1.2 av k r.1.1
      LoweringInvariant ir (l, r.2)
      ∧ ArrayTyping ir (l, r.2)
      ∧ LoweringExtension ir (ls, enc) (l, r.2)
      ∧ ValueShape ir l s r.1.1
      ∧ ValRefines ir (l, r.2) s r.1.1
          (fun σ assign => (evalAV ir ls σ assign av).apply k) := by
  have old := descriptorSort_defined sort
  have ⟨out, step, val⟩ := h.cache old same
  have hd := (descriptorSort_prefix h.2.1.avs old).symm.trans sort
  have hp : AVPrefix r.1.2 (insertCell r.1.2 av k r.1.1) :=
    ⟨Nat.le_refl _, fun _ _ => rfl⟩
  have patched : ArrayTyping ir (insertCell r.1.2 av k r.1.1, r.2) :=
    ArrayTyping.installCell types hd h.2.2.sort shape rfl rfl rfl (fun _ _ => insertCell_lookup _ _ _ _ _ _)
  exact ⟨out, patched, step, shape.mono hp, val⟩

private theorem cell_zero_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av : Nat} {s : Srt} {k : Int} (f : Nat)
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (d : ls.avs[av]? = some (.zero (.arr s))) (missing : ls.cells[(av, k)]? = none)
    (ok : (runLower (Fuel.cell (f + 3) av k) ir ls enc).2.unsupported = none)
    : let r := runLower (Fuel.cell (f + 3) av k) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 s r.1.1
      ∧ ValRefines ir (r.1.2, r.2) s r.1.1
          (fun σ assign => (evalAV ir ls σ assign av).apply k) := by
  dsimp only
  rw [cell_missing missing, cellRaw_zero d] at ok ⊢
  obtain ⟨mid, step, value⟩ := defaultVal_refines (ir := ir) s ls enc inv ok
  obtain ⟨ty, sh⟩ := defaultVal_shape inv types s
  have hs : descriptorSort ir ls av = some (.arr s) := by rw [descriptorSort, d]
  have val := value.congr (y := fun σ assign => (evalAV ir ls σ assign av).apply k)
    (fun σ assign _ _ _ => by rw [evalAV_zero d]; rfl)
  apply CellResult.cacheTyped hs ⟨mid, step, val⟩ ty sh
  intro id p t he _
  rw [(step.avs.2 av (descriptorSort_defined hs)).trans d] at he
  cases he

end

private theorem selectAt_literal {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {out : Smt.Enc} {av fuel : Nat} {i : Tm} {k : Int}
    (norm : (Smt.norm i).run enc = (.int k, out))
    : runLower (Fuel.selectAt (fuel + 1) av i) ir ls enc
      = runLower (Fuel.cell fuel av k) ir ls out := by
  unfold Fuel.selectAt
  simp only [runLower_bind, runLower_lift, norm]

private theorem evalAV_node {ir : Ir} {ls : LState} {av id : Nat} {ev : Array Tm}
    (h : ls.avs[av]? = some (.node id ev)) (hi : id < ir.nodes.size)
    (σ : Nat → SmtAst.Val) (assign : Nat → IrVal)
    : evalAV ir ls σ assign av
      = evalTm ir assign (evalBEnv σ (bindEnv ir.nodes[id].bvs ev)) (.ref id) := by
  rw [evalAV, h]
  simp [tmBvs, getElem?_pos, hi]

private theorem lamCell_denotes {ir : Ir} (dag : IrWF ir) {ls : LState} {av id : Nat}
    {key : Array Tm} (desc : ls.avs[av]? = some (.node id key)) (hi : id < ir.nodes.size)
    (hop : ir.nodes[id].op = .lam) (body : 1 < ir.nodes[id].args.size)
    (k : Int) (σ : Nat → SmtAst.Val) (assign : Nat → IrVal)
    : (evalAV ir ls σ assign av).apply k
      = evalTm ir assign
          (evalBEnv σ
            ((bindEnv ir.nodes[id].bvs key).insert (bvarId ir.nodes[id].args[0]!)
              (.int k)))
          ir.nodes[id].args[1]! := by
  rw [evalAV_node desc hi, evalTm_ref_node dag _ _ hi]
  simp only [evalOp, hop, IrVal.apply, Array.getD_eq_getD_getElem?, bvarId_getD]
  rw [getElem?_pos ir.nodes[id].args 1 body, Option.getD_some, getElem!_pos ir.nodes[id].args 1 body]
  congr 1
  funext b
  rw [evalBEnv_insert]
  rfl

private theorem cellRaw_lam_of_lookup {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av id : Nat} {key : Array Tm} (desc : ls.avs[av]? = some (.node id key))
    {node : Node} (he : ir.nodes[id]! = node) (hop : node.op = .lam) (fuel : Nat)
    (k : Int)
    : runLower (Fuel.cellRaw (fuel + 2) av k) ir ls enc
      = runLower
          (Fuel.lowerV (fuel + 1)
            ((bindEnv node.bvs key).insert (bvarId node.args[0]!) (.int k))
            node.args[1]!)
          ir ls enc := by
  have kind : notStore ir (.node id key) := by simp [notStore, he, hop]
  rw [Fuel.cellRaw.eq_1, runLower_bind, skipStores_nonstore desc kind fuel k]
  simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
  rw [runLower_bind, runLower_avOf desc]
  dsimp only
  rw [runLower_bind, runLower_read]
  dsimp only
  rw [he]
  cases node with
  | mk op args srt bvs =>
      change op = .lam at hop
      subst op
      rfl

private theorem scanCell_init_denotes {ir : Ir} (dag : IrWF ir) {ls : LState}
    {av id : Nat} {key : Array Tm} (desc : ls.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (hop : ir.nodes[id].op = .scan)
    (init : 2 < ir.nodes[id].args.size) {k : Int} (hk : k ≤ 0) (σ : Nat → SmtAst.Val)
    (assign : Nat → IrVal)
    : (evalAV ir ls σ assign av).apply k
      = evalTm ir assign (evalBEnv σ (bindEnv ir.nodes[id].bvs key))
          ir.nodes[id].args[2]! := by
  rw [evalAV_node desc hi, evalTm_ref_node dag _ _ hi]
  simp only [evalOp, hop, IrVal.apply, evalScan_nonpos _ _ hk,
    Array.getD_eq_getD_getElem?, getElem?_pos ir.nodes[id].args 2 init, Option.getD_some,
    getElem!_pos ir.nodes[id].args 2 init]

private theorem cellRaw_scan_init_of_lookup {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av id : Nat} {key : Array Tm} (desc : ls.avs[av]? = some (.node id key))
    {node : Node} (he : ir.nodes[id]! = node) (hop : node.op = .scan) (fuel : Nat)
    {k : Int} (hk : k ≤ 0)
    : runLower (Fuel.cellRaw (fuel + 2) av k) ir ls enc
      = runLower (Fuel.lowerV (fuel + 1) (bindEnv node.bvs key) node.args[2]!) ir ls
          enc := by
  have kind : notStore ir (.node id key) := by simp [notStore, he, hop]
  rw [Fuel.cellRaw.eq_1, runLower_bind, skipStores_nonstore desc kind fuel k]
  simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
  rw [runLower_bind, runLower_avOf desc]
  dsimp only
  rw [runLower_bind, runLower_read]
  dsimp only
  rw [he]
  cases node with
  | mk op args srt bvs =>
      change op = .scan at hop
      subst op
      apply congrArg (fun m => runLower m ir ls enc) (ite_eq_left hk)

private theorem scanCell_step_denotes {ir : Ir} (dag : IrWF ir) {ls : LState}
    {av id : Nat} {key : Array Tm} (desc : ls.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (hop : ir.nodes[id].op = .scan)
    (step : 3 < ir.nodes[id].args.size) {k : Int} (hk : 0 < k) (σ : Nat → SmtAst.Val)
    (assign : Nat → IrVal)
    : (evalAV ir ls σ assign av).apply k
      = evalTm ir assign
          (withBinder
            (withBinder (evalBEnv σ (bindEnv ir.nodes[id].bvs key))
              (bvarId ir.nodes[id].args[0]!) (.int k))
            (bvarId ir.nodes[id].args[1]!) ((evalAV ir ls σ assign av).apply (k - 1)))
          ir.nodes[id].args[3]! := by
  have he := evalAV_node desc hi σ assign
  rw [evalTm_ref_node dag _ _ hi] at he
  rw [he]
  simp only [evalOp, hop, IrVal.apply, Array.getD_eq_getD_getElem?, bvarId_getD,
    getElem?_pos ir.nodes[id].args 3 step, Option.getD_some, getElem!_pos ir.nodes[id].args 3 step]
  rw [evalScan_pos _ _ hk]
  rfl

private theorem scanStep_run {ir : Ir} {ls : LState} {enc : Smt.Enc} {f : Nat} {n : Node}
    {env : BEnv} {k prev : Tm}
    : runLower (Fuel.scanStep (f + 1) env n k prev) ir ls enc
      = runLower
          (Fuel.lowerV f
            ((env.insert (bvarId n.args[0]!) k).insert (bvarId n.args[1]!) prev)
            n.args[3]!)
          ir ls enc := by
  unfold Fuel.scanStep
  rfl

private theorem evalScanStep_env {σ : Nat → SmtAst.Val} {env : BEnv} {n : Node}
    {k : Int} {prev : Tm}
    : evalBEnv σ
        ((env.insert (bvarId n.args[0]!) (.int k)).insert (bvarId n.args[1]!) prev)
      = withBinder (withBinder (evalBEnv σ env) (bvarId n.args[0]!) (.int k))
          (bvarId n.args[1]!) (ofSmt (prev.eval σ)) := by
  funext b
  simp only [evalBEnv_insert, withBinder, SmtAst.Atom.eval, ofSmt]

private theorem scanValue_cached {ir : Ir} {ls : LState} {enc : Smt.Enc} {av fuel : Nat}
    {env : BEnv} {node : Node} {k : Int} (hk : 0 < k) {t : Tm}
    (found : ls.cells[(av, k)]? = some (.s t))
    : runLower (Fuel.scanValue (fuel + 2) av env node k) ir ls enc = ((t, ls), enc) := by
  have hn : ¬ k ≤ 0 := by omega
  unfold Fuel.scanValue
  simp only [runLower_bind, hn, ↓reduceIte, cell_cached found, runLower_pure]

private theorem scan_missing_above_top {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (st : LoweringInvariant ir (ls, enc)) {av : Nat} {k : Int} (hk : 0 < k)
    (missing : ls.cells[(av, k)]? = none)
    : ls.scans.getD av 0 < k := by
  by_cases h : k ≤ ls.scans.getD av 0
  · obtain ⟨v, hv⟩ := (st.scanPrefix av).2 k hk h
    rw [missing] at hv
    cases hv
  · omega

private theorem installScanSuccessor {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (st : LoweringInvariant ir (ls, enc)) {av id : Nat} {key : Array Tm}
    (desc : ls.avs[av]? = some (.node id key)) {k : Int}
    (next : k ≤ ls.scans.getD av 0 + 1) {s : Srt} {v : Val}
    (result
      : ValRefines ir (ls, enc) s v (fun σ assign => (evalAV ir ls σ assign av).apply k))
    : let mid := insertCell ls av k v
      let out := updateTop mid av k
      LoweringInvariant ir (out, enc) ∧ LoweringExtension ir (ls, enc) (out, enc) := by
  have older := (Array.getElem?_eq_some_iff.mp desc).1
  have ⟨mid, step⟩ := st.insertCell older result (by
    intro bid path _ h _
    rw [desc] at h
    cases h)
  have ⟨out, step'⟩ := mid.updateTop av k (by
    intro j h hj
    change ls.scans.getD av 0 < j at h
    have eq : j = k := by omega
    subst j
    exact ⟨v, by simp only [insertCell_lookup, ↓reduceIte]⟩)
  exact ⟨out, step.trans step'⟩

private theorem scanStep_refines {ir : Ir} (dag : IrWF ir) {ls : LState} {enc : Smt.Enc}
    (st : LoweringInvariant ir (ls, enc)) {av id f : Nat} {key : Array Tm}
    (desc : ls.avs[av]? = some (.node id key)) (hi : id < ir.nodes.size)
    (hop : ir.nodes[id].op = .scan) (arity : 3 < ir.nodes[id].args.size)
    {k : Int} (hk : 0 < k) {prev : Tm} {scalar : Bool} {s : Srt}
    (value
      : AtomRefines ir (ls, enc) scalar prev
          (fun σ assign => (evalAV ir ls σ assign av).apply (k - 1)))
    (step
      : let node := ir.nodes[id]
        let env := (bindEnv node.bvs key).insert (bvarId node.args[0]!) (.int k)
        let env := env.insert (bvarId node.args[1]!) prev
        ValueRefines ir (LoweringInvariant ir) s (Fuel.lowerV f env node.args[3]!)
          (fun σ assign => evalTm ir assign (evalBEnv σ env) node.args[3]!))
    (ok
      : (runLower
          (Fuel.scanStep (f + 1) (bindEnv ir.nodes[id].bvs key)
            ir.nodes[id] (.int k) prev)
          ir ls enc).2.unsupported
        = none)
    : CellResult ir av k s (ls, enc)
        (runLower
          (Fuel.scanStep (f + 1)
            (bindEnv ir.nodes[id].bvs key) ir.nodes[id] (.int k) prev)
          ir ls enc) := by
  rw [scanStep_run] at ok ⊢
  obtain ⟨mid, ext, result⟩ := step ls enc st ok
  refine ⟨mid, ext, result.congr ?_⟩
  intro σ assign hok hm fit
  have he := (value.mono ext).value_eq σ assign hok hm fit
  dsimp only
  rw [evalScanStep_env, he, scanCell_step_denotes dag desc hi hop arity hk]

private theorem ScalarRefines.toVal {ir : Ir} {inv : LState × Smt.Enc → Prop} {s : Bool}
    {m : LM Tm} {v : Denotation} (h : ScalarRefines ir inv s m v)
    : ScalarValRefines ir inv s (Val.s <$> m) v :=
  Refines.map h Val.s fun t _ hp => ⟨t, rfl, hp⟩

private theorem ScalarRefines.smt {ir : Ir} {inv : LState × Smt.Enc → Prop} {s : Bool}
    {m : Smt.M Tm} {v : Denotation} (frame : SmtFrame ir inv)
    (step
      : ∀ ls enc,
          inv (ls, enc)
          → let r := m.run enc
            Smt.ConsExt enc r.2 ∧ AtomRefines ir (ls, r.2) s r.1 v)
    : ScalarRefines ir inv s (liftM m) v :=
  Refines.lift frame.inputs frame.mono step

private theorem ScalarRefines.unary {ir : Ir} {inv : LState × Smt.Enc → Prop} {s u : Bool}
    {m : LM Tm} {x y : Denotation} {op : Tm → Smt.M Tm} (frame : SmtFrame ir inv)
    (ha : ScalarRefines ir inv s m x) (flag : ∀ a, KeepsFlag (op a))
    (spec
      : ∀ ls enc a,
          enc.WF
          → AtomRefines ir (ls, enc) s a x
          → let r := (op a).run enc
            Smt.ConsExt enc r.2 ∧ AtomRefines ir (ls, r.2) u r.1 y)
    : ScalarRefines ir inv u (m >>= fun a => liftM (op a)) y := by
  apply Refines.bind ha (fun a => FlagMonotone.lift (flag a))
  intro a ls enc hi hv
  obtain ⟨he, ho⟩ := spec ls enc a (frame.wf ls enc hi) hv
  exact fun _ => ⟨frame.mono ls enc _ hi he, LoweringExtension.ofSmt (frame.inputs ls enc hi) he, ho⟩

private theorem ScalarRefines.binary {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {s t u : Bool} {m n : LM Tm} {x y z : Denotation} {op : Tm → Tm → Smt.M Tm}
    (frame : SmtFrame ir inv) (ha : ScalarRefines ir inv s m x)
    (hb : ScalarRefines ir inv t n y) (flagN : FlagMonotone n)
    (flag : ∀ a b, KeepsFlag (op a b))
    (spec
      : ∀ ls enc a b,
          enc.WF
          → AtomRefines ir (ls, enc) s a x
          → AtomRefines ir (ls, enc) t b y
          → let r := (op a b).run enc
            Smt.ConsExt enc r.2 ∧ AtomRefines ir (ls, r.2) u r.1 z)
    : ScalarRefines ir inv u (m >>= fun a => n >>= fun b => liftM (op a b)) z := by
  apply Refines.bind ha (fun a => FlagMonotone.bind flagN (fun b => FlagMonotone.lift (flag a b)))
  intro a ls enc hi hv
  dsimp only
  intro hsu
  simp only [runLower_bind, runLower_lift] at hsu ⊢
  let r := runLower n ir ls enc
  have hr : r.2.unsupported = none := (flag a r.1.1 r.2) ▸ hsu
  obtain ⟨hm, he, ht⟩ := hb ls enc hi hr
  obtain ⟨htf, hvf⟩ := spec r.1.2 r.2 a r.1.1 (frame.wf r.1.2 r.2 hm) (hv.mono he) ht
  exact ⟨frame.mono r.1.2 r.2 _ hm htf,
    he.trans (LoweringExtension.ofSmt (frame.inputs r.1.2 r.2 hm) htf), hvf⟩

private def normScalar (act : LM Tm) : LM Tm := do
  Smt.norm (← act)

private theorem normScalar_refines {ir : Ir} {act : LM Tm} {s : Bool} {v : Denotation}
    (h : ScalarRefines ir (LoweringInvariant ir) s act v)
    : ScalarRefines ir (LoweringInvariant ir) s (normScalar act) v := by
  apply ScalarRefines.unary (LoweringInvariant.smtFrame ir) h KeepsFlag.norm
  intro ls enc t wf ht
  exact ⟨(Smt.norm_spec wf ht.sort).stable.conservative, AtomRefines.norm wf ht⟩

private theorem normScalar_flag {act : LM Tm} (h : FlagMonotone act)
    : FlagMonotone (normScalar act) :=
  FlagMonotone.bind h fun t => FlagMonotone.lift (KeepsFlag.norm t)

private theorem scalarValRefines_lowerS {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {fuel : Nat} {env : BEnv} {t : Tm} {x : Denotation} {s : Bool}
    (h : ScalarValRefines ir inv s (Fuel.lowerV fuel env t) x)
    : ScalarRefines ir inv s (Fuel.lowerS (fuel + 1) env t) x := by
  unfold ScalarRefines Fuel.lowerS
  refine Refines.bind h (fun a => ?_) ?_
  · cases a
    · apply FlagMonotone.pure
    · exact FlagMonotone.bind (FlagMonotone.unsupported _) fun _ => FlagMonotone.pure _
  · intro a ls enc hi ha
    obtain ⟨u, rfl, hv⟩ := ha
    exact fun _ => ⟨hi, .refl ir (ls, enc), hv⟩

private theorem ScalarValRefines.fromBind {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {s : Bool} {m : LM Tm} {v : Denotation} (h : ScalarRefines ir inv s m v)
    : ScalarValRefines ir inv s (m >>= fun t => pure (.s t)) v := by
  rw [bind_pure_comp]
  exact h.toVal

private theorem ScalarValRefines.computeNot {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {fuel id : Nat} {env : BEnv} {node : Node} {x : Denotation}
    (frame : SmtFrame ir inv) (hop : node.op = .not)
    (h : ScalarRefines ir inv true (Fuel.lowerS fuel env node.args[0]!) x)
    : ScalarValRefines ir inv true (Fuel.compute (fuel + 1) env id node)
        fun σ assign => .bool (!(x σ assign).asBool) := by
  unfold Fuel.compute
  dsimp only
  simp only [hop]
  simp only [← bind_assoc]
  apply ScalarValRefines.fromBind
  apply ScalarRefines.unary frame h KeepsFlag.notT
  intro ls enc a wf ha
  exact ⟨(Smt.notT_spec wf ha.sort).extension, AtomRefines.not wf ha⟩

private theorem ScalarValRefines.computeDouble {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {fuel id : Nat} {env : BEnv} {node : Node} {x : Denotation}
    (frame : SmtFrame ir inv) (hop : node.op = .mul2)
    (h : ScalarRefines ir inv false (Fuel.lowerS fuel env node.args[0]!) x)
    : ScalarValRefines ir inv false (Fuel.compute (fuel + 1) env id node)
        fun σ assign => .int (2 * (x σ assign).asInt) := by
  unfold Fuel.compute
  dsimp only
  simp only [hop]
  simp only [← bind_assoc]
  apply ScalarValRefines.fromBind
  apply ScalarRefines.unary frame h KeepsFlag.doubleT
  intro ls enc a wf ha
  exact ⟨(Smt.doubleT_spec wf ha.sort).extension, AtomRefines.double wf ha⟩

private theorem ScalarValRefines.computeEq {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {fuel id : Nat} {env : BEnv} {node : Node} {x y : Denotation} {s : Bool}
    (frame : SmtFrame ir inv) (hop : node.op = .eq)
    (h₁ : ScalarRefines ir inv s (Fuel.lowerS fuel env node.args[0]!) x)
    (h₂ : ScalarRefines ir inv s (Fuel.lowerS fuel env node.args[1]!) y)
    (flag : FlagMonotone (Fuel.lowerS fuel env node.args[1]!))
    : ScalarValRefines ir inv true (Fuel.compute (fuel + 1) env id node)
        fun σ assign => .bool ((x σ assign).eqScalar (y σ assign)) := by
  unfold Fuel.compute
  dsimp only
  simp only [hop]
  simp only [← bind_assoc]
  apply ScalarValRefines.fromBind
  apply ScalarRefines.binary frame h₁ h₂ flag KeepsFlag.eqT
  intro ls enc a b wf ha hb
  exact ⟨(Smt.eqT_spec wf ha.sort hb.sort).extension, AtomRefines.eq wf ha hb⟩

private inductive IntBin where
  | le
  | add
  | sub
  | min
  | max

private def IntBin.op : IntBin → Op
  | .le => .le
  | .add => .add
  | .sub => .sub
  | .min => .min
  | .max => .max

private def IntBin.smt : IntBin → Tm → Tm → Smt.M Tm
  | .le => Smt.le
  | .add => Smt.addT
  | .sub => Smt.subT
  | .min => Smt.minT
  | .max => Smt.maxT

private def IntBin.formula : IntBin → Int → Int → SmtAst.Val
  | .le => fun a b => .bool (decide (a ≤ b))
  | .add => fun a b => .int (a + b)
  | .sub => fun a b => .int (a - b)
  | .min => fun a b => .int (Min.min a b)
  | .max => fun a b => .int (Max.max a b)

private def IntBin.isBool : IntBin → Bool
  | .le => true
  | _ => false

private theorem IntBin.flag (k : IntBin) (a b : Tm) : KeepsFlag (k.smt a b) := by
  cases k with
  | le => exact KeepsFlag.le a b
  | add => exact KeepsFlag.addT a b
  | sub => exact KeepsFlag.subT a b
  | min => exact KeepsFlag.minT a b
  | max => exact KeepsFlag.maxT a b

private theorem IntBin.spec (k : IntBin) {enc : Smt.Enc} {a b : Tm}
    (wf : enc.WF) (ha : Smt.AtomSort enc false a) (hb : Smt.AtomSort enc false b)
    : Smt.TermSpec enc ((k.smt a b).run enc) k.isBool
        (fun σ => k.formula (Smt.intVal (a.eval σ)) (Smt.intVal (b.eval σ))) := by
  cases k with
  | le => exact Smt.le_spec wf ha hb
  | add => exact Smt.addT_spec wf ha hb
  | sub => exact Smt.subT_spec wf ha hb
  | min => exact Smt.minT_spec wf ha hb
  | max => exact Smt.maxT_spec wf ha hb

private theorem IntBin.compute {fuel id : Nat} {env : BEnv} {node : Node} (k : IntBin)
    (hop : node.op = k.op)
    : Fuel.compute (fuel + 1) env id node
      = (Fuel.lowerS fuel env node.args[0]!
          >>= fun a =>
                Fuel.lowerS fuel env node.args[1]!
                >>= fun b =>
                      liftM (k.smt a b))
        >>= fun t => pure (.s t) := by
  unfold Fuel.compute
  dsimp only
  rw [hop]
  cases k <;> simp [IntBin.op, IntBin.smt]

private theorem ScalarValRefines.computeIntBin {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {fuel id : Nat} {env : BEnv} {node : Node} {x y : Denotation} (k : IntBin)
    (frame : SmtFrame ir inv) (hop : node.op = k.op)
    (h₁ : ScalarRefines ir inv false (Fuel.lowerS fuel env node.args[0]!) x)
    (h₂ : ScalarRefines ir inv false (Fuel.lowerS fuel env node.args[1]!) y)
    (flag : FlagMonotone (Fuel.lowerS fuel env node.args[1]!))
    : ScalarValRefines ir inv k.isBool (Fuel.compute (fuel + 1) env id node)
        fun σ assign => ofSmt (k.formula (x σ assign).asInt (y σ assign).asInt) := by
  rw [k.compute hop]
  apply ScalarValRefines.fromBind
  apply ScalarRefines.binary frame h₁ h₂ flag k.flag
  intro ls enc a b wf ha hb
  have h := k.spec wf ha.sort hb.sort
  exact ⟨h.extension, AtomRefines.int₂ wf ha hb k.formula h⟩

private theorem scalar_mapList {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {lower : Tm → LM Tm} {value : Tm → Denotation} (xs : List Tm)
    (flags : ∀ t, FlagMonotone (lower t))
    (each : ∀ t ∈ xs, ScalarRefines ir inv true (lower t) (value t))
    : Refines ir inv (xs.mapM lower)
        fun ts st => AtomsRefine ir st ts (xs.map value) := by
  induction xs with
  | nil => exact Refines.pure _ (fun _ _ => trivial)
  | cons a xs ih =>
      rw [List.mapM_cons]
      have tail := ih (fun t ht => each t (List.mem_cons_of_mem _ ht))
      have flag := FlagMonotone.mapList xs lower flags
      apply Refines.bind (each a List.mem_cons_self)
        (fun _ => FlagMonotone.bind flag fun _ => FlagMonotone.pure _)
      intro t ls enc hi ht
      dsimp only
      intro hsu
      simp only [runLower_bind, runLower_pure] at hsu ⊢
      obtain ⟨hout, he, htail⟩ := tail ls enc hi hsu
      exact ⟨hout, he, ht.mono he, htail⟩

private theorem scalar_mapArray {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {lower : Tm → LM Tm} {value : Tm → Denotation} (xs : Array Tm)
    (flags : ∀ t, FlagMonotone (lower t))
    (each : ∀ t ∈ xs.toList, ScalarRefines ir inv true (lower t) (value t))
    : Refines ir inv (xs.mapM lower)
        fun ts st => AtomsRefine ir st ts.toList (xs.toList.map value) := by
  rw [Array.mapM_eq_mapM_toList]
  exact Refines.map (scalar_mapList xs.toList flags each) List.toArray fun _ _ ht => by simpa using ht

private theorem ScalarValRefines.computeCount {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {fuel id : Nat} {env : BEnv} {node : Node} {eval : Tm → Denotation}
    (frame : SmtFrame ir inv) (hop : node.op = .count)
    (flags : ∀ t, FlagMonotone (Fuel.lowerS fuel env t))
    (h
      : ∀ t ∈ node.args.toList,
          ScalarRefines ir inv true (Fuel.lowerS fuel env t) (eval t))
    : ScalarValRefines ir inv false (Fuel.compute (fuel + 1) env id node)
        fun σ assign =>
          .int (node.args.toList.countP fun t => (eval t σ assign).asBool) := by
  unfold Fuel.compute
  dsimp only
  simp only [hop, ← bind_assoc]
  apply ScalarValRefines.fromBind
  apply Refines.bind (scalar_mapArray node.args flags h)
    (fun ts => FlagMonotone.lift (KeepsFlag.countT ts))
  intro ts ls enc hi ht
  have hw := frame.wf ls enc hi
  have spec := Smt.countT_spec hw ht.sort
  have ev := AtomsRefine.count hw ht
  simp only [List.countP_map, Function.comp_def] at ev
  exact fun _ => ⟨frame.mono ls enc _ hi spec.extension,
    LoweringExtension.ofSmt (frame.inputs ls enc hi) spec.extension, ev⟩

private def shortLogic (all : Bool) (value : Tm → Denotation) (xs : List Tm)
    (σ : Nat → SmtAst.Val) (assign : Nat → IrVal)
    : Bool :=
  if all then
    xs.all (fun t => (value t σ assign).asBool)
  else
    xs.any (fun t => (value t σ assign).asBool)

private def shortLogicStep (all : Bool) (lower : Tm → LM Tm) (arg : Tm)
    (acc : Option Val × Array Tm)
    : LM (ForInStep (Option Val × Array Tm)) := do
  let v ← Smt.norm (← lower arg)
  if v == .bool (!all) then return .done (some (.s v), acc.2)
  return .yield (none, acc.2.push v)

private theorem shortLogicStep_flag (all : Bool) {lower : Tm → LM Tm}
    (flags : ∀ t, FlagMonotone (lower t)) (arg : Tm) (acc : Option Val × Array Tm)
    : FlagMonotone (shortLogicStep all lower arg acc) := by
  unfold shortLogicStep
  refine FlagMonotone.bind (flags arg) fun t =>
    FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.norm t)) fun v => ?_
  apply FlagMonotone.ite <;> apply FlagMonotone.pure

private theorem shortLogicStep_run (all : Bool) {lower : Tm → LM Tm} (arg : Tm)
    (acc : Option Val × Array Tm) (ir : Ir) (ls : LState) (enc : Smt.Enc)
    : let mid := runLower (lower arg) ir ls enc
      let norm := (Smt.norm mid.1.1).run mid.2
      runLower (shortLogicStep all lower arg acc) ir ls enc
      = (
        (
          if norm.1 == .bool (!all) then
            .done (some (.s norm.1), acc.2)
          else
            .yield (none, acc.2.push norm.1),
          mid.1.2
        ),
        norm.2
      ) := by
  dsimp only
  unfold shortLogicStep
  simp only [runLower_bind, runLower_lift]
  split <;> rename_i h <;> simp [h, runLower_pure]

private theorem shortLogic_loop {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {lower : Tm → LM Tm} {value : Tm → Denotation} (all : Bool) (xs : List Tm)
    (frame : SmtFrame ir inv) (flags : ∀ t, FlagMonotone (lower t))
    (each : ∀ t ∈ xs, ScalarRefines ir inv true (lower t) (value t))
    (ls : LState) (enc : Smt.Enc) (hi : inv (ls, enc))
    (parts : Array Tm) (pre : List Tm)
    (acc : AtomsRefine ir (ls, enc) parts.toList (pre.map value))
    : let r := runLower (forIn xs (none, parts) (shortLogicStep all lower)) ir ls enc
      r.2.unsupported = none
      → inv (r.1.2, r.2)
        ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
        ∧ if r.1.1.1.isSome then
            r.1.1.1 = some (.s (.bool (!all)))
            ∧ ∀ σ assign,
                AssignOK ir assign
                → Smt.Models σ r.2.cmds
                → InputsFit ir r.1.2 σ assign
                → shortLogic all value (pre ++ xs) σ assign = !all
          else
            AtomsRefine ir (r.1.2, r.2) r.1.1.2.toList ((pre ++ xs).map value) := by
  induction xs generalizing ls enc parts pre with
  | nil =>
      dsimp only
      rw [List.forIn_nil, runLower_pure]
      exact fun _ => ⟨hi, .refl _ _, by simpa using acc⟩
  | cons arg xs ih =>
      dsimp only
      rw [List.forIn_cons, runLower_bind, shortLogicStep_run]
      let mid := runLower (lower arg) ir ls enc
      let norm := (Smt.norm mid.1.1).run mid.2
      have hfold := FlagMonotone.forList xs (none, parts.push norm.1)
        (shortLogicStep all lower) (shortLogicStep_flag all flags)
      by_cases lit : (norm.1 == .bool (!all)) = true
      · have ht : norm.1 = .bool (!all) := beq_iff_eq.mp lit
        dsimp only [norm, mid] at lit
        simp only [lit, ↓reduceIte, runLower_pure, Option.isSome_some]
        intro hfinal
        have hmid : mid.2.unsupported = none := (KeepsFlag.norm mid.1.1 mid.2) ▸ hfinal
        obtain ⟨im, em, vm⟩ := each arg List.mem_cons_self ls enc hi hmid
        have hn := Smt.norm_spec (frame.wf mid.1.2 mid.2 im) vm.sort
        have en := LoweringExtension.ofSmt (frame.inputs mid.1.2 mid.2 im) hn.stable.conservative
        have vn := AtomRefines.norm (frame.wf mid.1.2 mid.2 im) vm
        refine ⟨frame.mono mid.1.2 mid.2 _ im hn.stable.conservative, em.trans en, ?_⟩
        refine ⟨congrArg (fun t => some (Val.s t)) ht, ?_⟩
        intro σ assign hok hm fit
        have hv : (value arg σ assign).asBool = !all := by
          have he := vn.value_eq σ assign hok hm fit
          change ofSmt (norm.1.eval σ) = value arg σ assign at he
          rw [ht] at he
          exact congrArg IrVal.asBool he.symm
        cases all <;> simp [shortLogic, List.all_append, List.any_append, hv]
      · have hb : (norm.1 == .bool (!all)) = false := Bool.eq_false_iff.mpr lit
        dsimp only [norm, mid] at hb
        simp only [hb, Bool.false_eq_true, ↓reduceIte]
        intro hfinal
        have hnorm := hfold ir mid.1.2 norm.2 hfinal
        have hmid : mid.2.unsupported = none := (KeepsFlag.norm mid.1.1 mid.2) ▸ hnorm
        obtain ⟨im, em, vm⟩ := each arg List.mem_cons_self ls enc hi hmid
        have hn := Smt.norm_spec (frame.wf mid.1.2 mid.2 im) vm.sort
        have en := LoweringExtension.ofSmt (frame.inputs mid.1.2 mid.2 im) hn.stable.conservative
        have vn := AtomRefines.norm (frame.wf mid.1.2 mid.2 im) vm
        have inorm := frame.mono mid.1.2 mid.2 _ im hn.stable.conservative
        have acc' : AtomsRefine ir (mid.1.2, norm.2) (parts.push norm.1).toList
            ((pre ++ [arg]).map value) := by
          simpa using (acc.mono (em.trans en)).append
            (show AtomsRefine ir (mid.1.2, norm.2) [norm.1] [value arg] from ⟨vn, trivial⟩)
        have ⟨out, ex, post⟩ := ih (fun t ht => each t (List.mem_cons_of_mem _ ht))
          mid.1.2 norm.2 inorm (parts.push norm.1) (pre ++ [arg]) acc' hfinal
        refine ⟨out, (em.trans en).trans ex, ?_⟩
        simpa [List.append_assoc] using post

private def shortLogicFinish (all : Bool) (out : Option Val × Array Tm) : LM Val := do
  if let some v := out.1 then return v
  return .s (← if all then Smt.andL out.2.toList else Smt.orL out.2.toList)

private theorem shortLogicFinish_flag (all : Bool) (out : Option Val × Array Tm)
    : FlagMonotone (shortLogicFinish all out) := by
  unfold shortLogicFinish
  cases out.1 <;> dsimp only
  · cases all
    · exact FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.orL _)) fun _ => FlagMonotone.pure _
    · exact FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.andL _)) fun _ => FlagMonotone.pure _
  · exact FlagMonotone.pure _

private theorem shortLogic_refines {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {lower : Tm → LM Tm} {value : Tm → Denotation} (all : Bool) (xs : Array Tm)
    (frame : SmtFrame ir inv) (flags : ∀ t, FlagMonotone (lower t))
    (each : ∀ t ∈ xs.toList, ScalarRefines ir inv true (lower t) (value t))
    : ScalarValRefines ir inv true
        (forIn xs (none, #[]) (shortLogicStep all lower) >>= shortLogicFinish all)
        fun σ assign => .bool (shortLogic all value xs.toList σ assign) := by
  rw [← Array.forIn_toList]
  apply Refines.bind (m := forIn xs.toList (none, #[]) (shortLogicStep all lower))
    (post :=
      fun p st =>
        if p.1.isSome then
          p.1 = some (.s (.bool (!all)))
          ∧ ∀ σ assign,
              AssignOK ir assign
              → Smt.Models σ st.2.cmds
              → InputsFit ir st.1 σ assign
              → shortLogic all value xs.toList σ assign = !all
        else
          AtomsRefine ir st p.2.toList (xs.toList.map value))
    (hf := shortLogicFinish_flag all)
  · intro ls enc hi
    dsimp only
    intro hs
    simpa using shortLogic_loop all xs.toList frame flags each ls enc hi #[] [] trivial hs
  · intro r ls enc hi hp
    dsimp only
    intro hs
    cases hr : r.1 with
    | some a =>
        simp only [hr, Option.isSome_some, ↓reduceIte] at hp
        have hv : a = .s (.bool (!all)) := Option.some.inj hp.1
        subst a
        simp only [shortLogicFinish, hr, runLower_pure]
        refine ⟨hi, .refl _ _, _, rfl, (AtomRefines.bool (!all)).congr ?_⟩
        intro σ assign hok hm fit
        exact congrArg IrVal.bool ((hp.2 σ assign hok hm fit).symm)
    | none =>
        have hv : AtomsRefine ir (ls, enc) r.2.toList (xs.toList.map value) := by
          simpa [hr] using hp
        have hw := frame.wf ls enc hi
        cases all
        · simp only [shortLogicFinish, hr, Bool.false_eq_true, ↓reduceIte,
            runLower_bind, runLower_lift, runLower_pure]
          have spec := Smt.orL_spec hw hv.sort
          have value := AtomsRefine.or hw hv
          refine ⟨frame.mono ls enc _ hi spec.extension,
            LoweringExtension.ofSmt (frame.inputs ls enc hi) spec.extension, _, rfl, ?_⟩
          simpa [shortLogic, List.any_map, Function.comp_def] using value
        · simp only [shortLogicFinish, hr, ↓reduceIte, runLower_bind, runLower_lift, runLower_pure]
          have spec := Smt.andL_spec hw hv.sort
          have value := AtomsRefine.and hw hv
          refine ⟨frame.mono ls enc _ hi spec.extension,
            LoweringExtension.ofSmt (frame.inputs ls enc hi) spec.extension, _, rfl, ?_⟩
          simpa [shortLogic, List.all_map, Function.comp_def] using value

private theorem ScalarValRefines.computeLogic {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {fuel id : Nat} {env : BEnv} {node : Node} {value : Tm → Denotation} (all : Bool)
    (frame : SmtFrame ir inv) (hop : node.op = if all then .and else .or)
    (flags : ∀ t, FlagMonotone (Fuel.lowerS fuel env t))
    (each
      : ∀ t ∈ node.args.toList,
          ScalarRefines ir inv true (Fuel.lowerS fuel env t) (value t))
    : ScalarValRefines ir inv true (Fuel.compute (fuel + 1) env id node)
        fun σ assign => .bool (shortLogic all value node.args.toList σ assign) := by
  have he : Fuel.compute (fuel + 1) env id node =
      (forIn node.args (none, #[]) (shortLogicStep all (Fuel.lowerS fuel env)) >>= shortLogicFinish all) := by
    unfold Fuel.compute
    dsimp only
    unfold shortLogicStep shortLogicFinish
    cases all <;> simp [hop]
    all_goals
      congr 1
      funext acc
      cases acc.1 <;> rfl
  rw [he]
  exact shortLogic_refines all node.args frame flags each

local macro "smt_term_flag_step" : tactic =>
  `(tactic| first
    | apply KeepsFlag.norm
    | apply KeepsFlag.offsetOf
    | apply KeepsFlag.range
    | apply KeepsFlag.notT
    | apply KeepsFlag.andL
    | apply KeepsFlag.orL
    | apply KeepsFlag.impliesT
    | apply KeepsFlag.eqT
    | apply KeepsFlag.eqK
    | apply KeepsFlag.le
    | apply KeepsFlag.iteT
    | apply KeepsFlag.addT
    | apply KeepsFlag.subT
    | apply KeepsFlag.doubleT
    | apply KeepsFlag.minT
    | apply KeepsFlag.maxT
    | apply KeepsFlag.countT
    | apply KeepsFlag.declareBool
    | apply KeepsFlag.declare)

local macro "lower_flag_step" : tactic =>
  `(tactic| first
    | assumption
    | with_reducible apply FlagMonotone.pure
    | with_reducible apply FlagMonotone.read
    | with_reducible apply FlagMonotone.get
    | with_reducible apply FlagMonotone.modify
    | with_reducible apply FlagMonotone.avOf
    | with_reducible apply FlagMonotone.intern
    | with_reducible apply FlagMonotone.setTop
    | with_reducible apply FlagMonotone.unsupported
    | with_reducible apply FlagMonotone.exhausted
    | (with_reducible apply FlagMonotone.lift; smt_term_flag_step)
    | with_reducible refine FlagMonotone.bind ?_ (fun a => ?_)
    | with_reducible refine FlagMonotone.forArray _ _ _ (fun a b => ?_)
    | with_reducible refine FlagMonotone.forRange _ _ _ (fun a b => ?_)
    | with_reducible refine FlagMonotone.forList _ _ _ (fun a b => ?_)
    | with_reducible refine FlagMonotone.mapArray _ _ (fun a => ?_)
    | with_reducible refine FlagMonotone.map ?_ _
    | split
    | dsimp only)

private theorem FlagMonotone.defaultVal (s : Srt) : FlagMonotone (defaultVal s) := by
  cases s <;> unfold Dag.defaultVal <;> repeat' lower_flag_step

private theorem FlagMonotone.iteVal (c : Tm) (a b : Val)
    : FlagMonotone (iteVal c a b) := by
  unfold Dag.iteVal
  repeat' lower_flag_step

private theorem scalar_iteVal_refines {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {c a b : Tm} {x y z : Denotation} {s : Bool}
    (frame : SmtFrame ir inv) {ls : LState} {enc : Smt.Enc} (hi : inv (ls, enc))
    (hc : AtomRefines ir (ls, enc) true c x) (ha : AtomRefines ir (ls, enc) s a y)
    (hb : AtomRefines ir (ls, enc) s b z)
    : let r := runLower (iteVal c (.s a) (.s b)) ir ls enc
      inv (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ∃ t,
          r.1.1 = .s t
          ∧ AtomRefines ir (r.1.2, r.2) s t
              (fun σ assign =>
                if (x σ assign).asBool then y σ assign else z σ assign) := by
  let mid := (Smt.norm c).run enc
  have hn := Smt.norm_spec (frame.wf ls enc hi) hc.sort
  have ext := LoweringExtension.ofSmt (frame.inputs ls enc hi) hn.stable.conservative
  have imid := frame.mono ls enc mid.2 hi hn.stable.conservative
  have cmid := AtomRefines.norm (frame.wf ls enc hi) hc
  have am := ha.mono ext
  have bm := hb.mono ext
  have he : runLower (iteVal c (.s a) (.s b)) ir ls enc =
      match mid.1 with
      | .bool true => ((.s a, ls), mid.2)
      | .bool false | .int _ => ((.s b, ls), mid.2)
      | .ref i =>
        let out := (Smt.iteT (.ref i) a b).run mid.2
        ((.s out.1, ls), out.2) := by
    simp only [Dag.iteVal, runLower_bind, runLower_lift, mid]
    generalize (Smt.norm c).run enc = r
    cases r.1 <;> try rfl
    rename_i bc
    cases bc <;> rfl
  dsimp only
  rw [he]
  cases hm : mid.1 with
  | int i =>
      have ht := cmid.sort
      change Smt.AtomSort mid.2 true mid.1 at ht
      rw [hm] at ht
      cases ht
  | bool bit =>
      have hv (σ : Nat → SmtAst.Val) (assign : Nat → IrVal) (hok : AssignOK ir assign)
          (hσ : Smt.Models σ mid.2.cmds) (fit : InputsFit ir ls σ assign) :
          (x σ assign).asBool = bit := by
        have h := cmid.value_eq σ assign hok hσ fit
        change ofSmt (mid.1.eval σ) = x σ assign at h
        rw [hm] at h
        exact congrArg IrVal.asBool h.symm
      cases bit
      · exact ⟨imid, ext, b, rfl, bm.congr (by
          intro σ assign hok hσ fit
          rw [hv σ assign hok hσ fit]
          rfl)⟩
      · exact ⟨imid, ext, a, rfl, am.congr (by
          intro σ assign hok hσ fit
          rw [hv σ assign hok hσ fit]
          rfl)⟩
  | ref i =>
      have hc' : AtomRefines ir (ls, mid.2) true (.ref i) x := by
        change AtomRefines ir (ls, mid.2) true mid.1 x at cmid
        rwa [hm] at cmid
      have hit := AtomRefines.ite (frame.wf ls mid.2 imid) hc' am bm
      have eit :=
        (Smt.iteT_spec (frame.wf ls mid.2 imid) hc'.sort am.sort bm.sort).extension
      exact ⟨frame.mono ls mid.2 _ imid eit,
        ext.trans (LoweringExtension.ofSmt (frame.inputs ls mid.2 imid) eit), _, rfl, hit⟩

private theorem scalar_iteTail_refines {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {left right : LM Val} {x y z : Denotation} {s : Bool} (frame : SmtFrame ir inv)
    (hl : ScalarValRefines ir inv s left y) (hr : ScalarValRefines ir inv s right z)
    (fr : FlagMonotone right)
    {ls : LState} {enc : Smt.Enc} (hi : inv (ls, enc)) {c : Tm}
    (hc : AtomRefines ir (ls, enc) true c x)
    : let tail :=
        match c with
        | .bool true => left
        | .bool false | .int _ => right
        | a => left >>= fun u => right >>= fun v => iteVal a u v
      let r := runLower tail ir ls enc
      r.2.unsupported = none
      → inv (r.1.2, r.2)
        ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
        ∧ ∃ t,
            r.1.1 = .s t
            ∧ AtomRefines ir (r.1.2, r.2) s t
                (fun σ assign =>
                  if (x σ assign).asBool then y σ assign else z σ assign) := by
  dsimp only
  cases c with
  | int _ => exact Bool.noConfusion hc.sort
  | bool bit =>
      have finish (op : LM Val)
          (h : ScalarValRefines ir inv s op (if bit then y else z))
          (hs : (runLower op ir ls enc).2.unsupported = none) :
          let r := runLower op ir ls enc
          inv (r.1.2, r.2) ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2) ∧
            ∃ t, r.1.1 = .s t ∧ AtomRefines ir (r.1.2, r.2) s t
              (fun σ assign => if (x σ assign).asBool then y σ assign else z σ assign) := by
        obtain ⟨im, em, t, ht, hm⟩ := h ls enc hi hs
        refine ⟨im, em, t, ht, hm.congr ?_⟩
        intro σ assign hok hσ fit
        have hv := (hc.mono em).value_eq σ assign hok hσ fit
        have hb : (x σ assign).asBool = bit := congrArg IrVal.asBool hv.symm
        rw [hb]
        cases bit <;> rfl
      cases bit
      · exact finish right hr
      · exact finish left hl
  | ref i =>
      intro hs
      simp only [runLower_bind] at hs ⊢
      let a := runLower left ir ls enc
      let b := runLower right ir a.1.2 a.2
      have hb := FlagMonotone.iteVal (.ref i) a.1.1 b.1.1 ir b.1.2 b.2 hs
      have ha := fr ir a.1.2 a.2 hb
      obtain ⟨ia, ea, u, hu, vr⟩ := hl ls enc hi ha
      obtain ⟨ib, eb, v, hv, vz⟩ := hr a.1.2 a.2 ia hb
      change (runLower (iteVal (.ref i) a.1.1 b.1.1) ir b.1.2 b.2).2.unsupported = none at hs
      have out := scalar_iteVal_refines frame ib (hc.mono (ea.trans eb)) (vr.mono eb) vz
      dsimp only at out
      rw [← hu, ← hv] at out
      obtain ⟨io, eo, t, ht, vt⟩ := out
      exact ⟨io, (ea.trans eb).trans eo, t, ht, vt⟩

private theorem ScalarValRefines.computeIte {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {fuel id : Nat} {env : BEnv} {node : Node} {x y z : Denotation} {s : Bool}
    (frame : SmtFrame ir inv) (hop : node.op = .ite)
    (hc : ScalarRefines ir inv true (Fuel.lowerS fuel env node.args[0]!) x)
    (ha : ScalarValRefines ir inv s (Fuel.lowerV fuel env node.args[1]!) y)
    (hb : ScalarValRefines ir inv s (Fuel.lowerV fuel env node.args[2]!) z)
    (fa : FlagMonotone (Fuel.lowerV fuel env node.args[1]!))
    (fb : FlagMonotone (Fuel.lowerV fuel env node.args[2]!))
    : ScalarValRefines ir inv s (Fuel.compute (fuel + 1) env id node)
        fun σ assign => if (x σ assign).asBool then y σ assign else z σ assign := by
  have normalized : ScalarRefines ir inv true
      (Fuel.lowerS fuel env node.args[0]! >>= fun t => liftM (Smt.norm t)) x := by
    apply ScalarRefines.unary frame hc KeepsFlag.norm
    intro ls enc t wf hv
    exact ⟨(Smt.norm_spec wf hv.sort).stable.conservative, AtomRefines.norm wf hv⟩
  unfold Fuel.compute
  dsimp only
  simp only [hop, ← bind_assoc]
  apply Refines.bind normalized
  · intro c
    cases c with
    | int _ => exact fb
    | bool b => cases b <;> assumption
    | ref i => exact FlagMonotone.bind fa fun u =>
        FlagMonotone.bind fb fun v => FlagMonotone.iteVal (.ref i) u v
  · intro c ls enc hi hv
    exact scalar_iteTail_refines frame ha hb fb hi hv

private theorem array_iteVal_refines {ir : Ir} {ls : LState} {enc : Smt.Enc} {c : Tm}
    {a b : Nat} {s : Srt} {x y z : Denotation} (state : LoweringInvariant ir (ls, enc))
    (hc : AtomRefines ir (ls, enc) true c x)
    (ha : ValRefines ir (ls, enc) (.arr s) (.a a) y)
    (hb : ValRefines ir (ls, enc) (.arr s) (.a b) z)
    : let r := runLower (iteVal c (.a a) (.a b)) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValRefines ir (r.1.2, r.2) (.arr s) r.1.1
          (fun σ assign => if (x σ assign).asBool then y σ assign else z σ assign) := by
  let mid := (Smt.norm c).run enc
  have wf := state.wf
  have hn := Smt.norm_spec wf hc.sort
  have ext := LoweringExtension.ofSmt state.input hn.stable.conservative
  have midState := state.extendSmt hn.stable.wf hn.stable.extension
  have cm := AtomRefines.norm wf hc
  have am := ha.mono ext
  have bm := hb.mono ext
  have he : runLower (iteVal c (.a a) (.a b)) ir ls enc =
      match mid.1 with
      | .bool true => ((.a a, ls), mid.2)
      | .bool false | .int _ => ((.a b, ls), mid.2)
      | .ref i =>
        if a == b then ((.a a, ls), mid.2) else
          let out := runLower (intern (.ite (.ref i) a b)) ir ls mid.2
          ((.a out.1.1, out.1.2), out.2) := by
    simp only [Dag.iteVal, runLower_bind, runLower_lift, mid]
    generalize (Smt.norm c).run enc = r
    cases r.1 with
    | bool bc => cases bc <;> rfl
    | int _ => rfl
    | ref i =>
        by_cases h : (a == b) = true
        · simp [h, runLower_pure]
        · simp [h, runLower_map]
  dsimp only
  rw [he]
  cases hm : mid.1 with
  | int i =>
      have ht := cm.sort
      change Smt.AtomSort mid.2 true mid.1 at ht
      rw [hm] at ht
      cases ht
  | bool bit =>
      have hv (σ : Nat → SmtAst.Val) (assign : Nat → IrVal) (hok : AssignOK ir assign)
          (hσ : Smt.Models σ mid.2.cmds) (fit : InputsFit ir ls σ assign) :
          (x σ assign).asBool = bit := by
        have h := cm.value_eq σ assign hok hσ fit
        change ofSmt (mid.1.eval σ) = x σ assign at h
        rw [hm] at h
        exact congrArg IrVal.asBool h.symm
      cases bit
      · exact ⟨midState, ext, bm.congr (by
          intro σ assign hok hσ fit
          rw [hv σ assign hok hσ fit]
          rfl)⟩
      · exact ⟨midState, ext, am.congr (by
          intro σ assign hok hσ fit
          rw [hv σ assign hok hσ fit]
          rfl)⟩
  | ref i =>
      by_cases hab : a = b
      · subst b
        simp only [beq_self_eq_true, ↓reduceIte]
        refine ⟨midState, ext, am.congr ?_⟩
        intro σ assign hok hσ fit
        have h :=
          (am.value_eq σ assign hok hσ fit).symm.trans (bm.value_eq σ assign hok hσ fit)
        rw [← h]
        simp
      · have hba : (a == b) = false := by simp [hab]
        simp only [hba, Bool.false_eq_true, ↓reduceIte]
        let out := runLower (intern (.ite (.ref i) a b)) ir ls mid.2
        have hg := intern_refines (ir := ir) (enc := mid.2) midState.interned (.ite (.ref i) a b)
        have hl :=
          LoweringExtension.intern (ir := ir) (enc := mid.2) midState.interned (.ite (.ref i) a b)
        have ho : LoweringInvariant ir (out.1.2, out.2) := midState.intern _ (by
          intro t u v h
          cases h
          exact ⟨ha.sort, hb.sort⟩)
        refine ⟨ho, ext.trans hl, ⟨?_, ?_⟩⟩
        · exact (Array.getElem?_eq_some_iff.mp hg.2.2.1).1
        · intro σ assign hok hσ fit
          have hc' :=
            cm.value_eq σ assign hok (hl.script.models hσ) (hl.restrict σ assign fit)
          change ofSmt (mid.1.eval σ) = x σ assign at hc'
          rw [hm] at hc'
          change evalAV ir out.1.2 σ assign out.1.1 = _
          rw [evalAV_ite ho.ordered hg.2.2.1, hc']
          have hay := (am.mono hl).value_eq σ assign hok hσ fit
          have hbz := (bm.mono hl).value_eq σ assign hok hσ fit
          split <;> assumption

private theorem value_iteVal_refines {ir : Ir} {ls : LState} {enc : Smt.Enc} {c : Tm}
    {a b : Val} {s : Srt} {x y z : Denotation} (st : LoweringInvariant ir (ls, enc))
    (hc : AtomRefines ir (ls, enc) true c x)
    (ha : ValRefines ir (ls, enc) s a y) (hb : ValRefines ir (ls, enc) s b z)
    : let r := runLower (iteVal c a b) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValRefines ir (r.1.2, r.2) s r.1.1
          (fun σ assign => if (x σ assign).asBool then y σ assign else z σ assign) := by
  have ho {s : Srt} (scalar : s = .bool ∨ s = .int)
      (ha : ValRefines ir (ls, enc) s a y) (hb : ValRefines ir (ls, enc) s b z) :
      let r := runLower (iteVal c a b) ir ls enc
      LoweringInvariant ir (r.1.2, r.2) ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2) ∧
        ValRefines ir (r.1.2, r.2) s r.1.1
          (fun σ assign => if (x σ assign).asBool then y σ assign else z σ assign) := by
    rcases scalar with rfl | rfl
    · cases a with
      | a i => exact ha.sort.elim
      | s a =>
          cases b with
          | a i => exact hb.sort.elim
          | s b =>
              obtain ⟨mid, step, t, ht, val⟩ :=
                scalar_iteVal_refines (LoweringInvariant.smtFrame ir) st hc
                  (AtomRefines.ofBoolVal ha) (AtomRefines.ofBoolVal hb)
              exact ⟨mid, step, ht.symm ▸ ⟨val.sort, val.value_eq⟩⟩
    · cases a with
      | a i => exact ha.sort.elim
      | s a =>
          cases b with
          | a i => exact hb.sort.elim
          | s b =>
              obtain ⟨mid, step, t, ht, val⟩ :=
                scalar_iteVal_refines (LoweringInvariant.smtFrame ir) st hc
                  (AtomRefines.ofIntVal ha) (AtomRefines.ofIntVal hb)
              exact ⟨mid, step, ht.symm ▸ ⟨val.sort, val.value_eq⟩⟩
  cases s with
  | bool => exact ho (.inl rfl) ha hb
  | int => exact ho (.inr rfl) ha hb
  | arr elem =>
      cases a with
      | s a => exact ha.sort.elim
      | a a =>
          cases b with
          | s b => exact hb.sort.elim
          | a b => exact array_iteVal_refines st hc ha hb

private theorem cellRaw_ite {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av a b : Nat} {c : Tm} (desc : ls.avs[av]? = some (.ite c a b))
    (fuel : Nat) (k : Int)
    : runLower (Fuel.cellRaw (fuel + 2) av k) ir ls enc
      = let r := runLower (Fuel.cell (fuel + 1) a k) ir ls enc
        let s := runLower (Fuel.cell (fuel + 1) b k) ir r.1.2 r.2
        runLower (iteVal c r.1.1 s.1.1) ir s.1.2 s.2 := by
  unfold Fuel.cellRaw
  simp only [runLower_bind, skipStores_nonstore desc trivial fuel k, bne_self_eq_false, Bool.false_eq_true,
    ↓reduceIte, runLower_avOf desc]

private theorem FlagMonotone.baseCell (id : Nat) (path : Array Int) (k : Int)
    : FlagMonotone (baseCell id path k) := by
  unfold Dag.baseCell
  repeat' lower_flag_step
  intro _ _ _ h
  exact h

private theorem offset_difference {enc : Smt.Enc} {a b : Tm}
    (wf : enc.WF) (ha : Smt.AtomSort enc false a) (hb : Smt.AtomSort enc false b)
    {σ : Nat → SmtAst.Val} (hm : Smt.Models σ enc.cmds)
    (same
      : ((Smt.offsetOf a).run enc).1.1
        = ((Smt.offsetOf b).run ((Smt.offsetOf a).run enc).2).1.1)
    : (a.eval σ = b.eval σ)
      ↔ ((Smt.offsetOf a).run enc).1.2
        = ((Smt.offsetOf b).run ((Smt.offsetOf a).run enc).2).1.2 := by
  have ho := Smt.offsetOf_spec wf ha
  have hr := Smt.offsetOf_spec ho.stable.wf (hb.mono ho.stable.extension)
  obtain ⟨_, hx, ea⟩ := ho.eval_int hm
  obtain ⟨_, hy, eb⟩ := hr.eval_int (ho.stable.cmds.symm ▸ hm)
  have he := congrArg (SmtAst.Atom.eval σ) same
  rw [hx, hy] at he
  have e := SmtAst.Val.int.inj he
  rw [ea, eb]
  simp only [SmtAst.Val.int.injEq]
  omega

private theorem range_excludes {enc : Smt.Enc} {i : Tm} (wf : enc.WF)
    (hi : Smt.AtomSort enc false i) {σ : Nat → SmtAst.Val} (hm : Smt.Models σ enc.cmds)
    (k : Int)
    (outside
      : (((Smt.range i).run enc).1.1.any (k < ·)
          || ((Smt.range i).run enc).1.2.any (· < k))
        = true)
    : i.eval σ ≠ .int k := by
  intro he
  have hb := (Smt.range_spec wf hi).bounds σ hm
  rw [he] at hb
  change ((Smt.range i).run enc).1.1.all (· ≤ k) = true ∧
    ((Smt.range i).run enc).1.2.all (k ≤ ·) = true at hb
  generalize ((Smt.range i).run enc).1 = limits at hb outside
  rcases limits with ⟨lo, up⟩
  cases lo <;> cases up <;> simp_all <;> omega

private theorem storeCell_denotes {ir : Ir} (dag : IrWF ir) {ls : LState}
    {av id : Nat} {key : Array Tm} (desc : ls.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (hop : ir.nodes[id].op = .store)
    (arity : 2 < ir.nodes[id].args.size) (k : Int)
    (σ : Nat → SmtAst.Val) (assign : Nat → IrVal)
    : let node := ir.nodes[id]
      let den := evalTm ir assign (evalBEnv σ (bindEnv node.bvs key))
      (evalAV ir ls σ assign av).apply k
      = if k = (den node.args[1]!).asInt then
          den node.args[2]!
        else
          (den node.args[0]!).apply k := by
  have ha (i : Nat) (lt : i < ir.nodes[id].args.size) :
      (ir.nodes[id].args[i]?).getD (.int 0) = ir.nodes[id].args[i]! := by
    rw [getElem?_pos ir.nodes[id].args i lt, Option.getD_some, getElem!_pos ir.nodes[id].args i lt]
  have h0 := ha 0 (by omega)
  have h1 := ha 1 (by omega)
  have h2 := ha 2 arity
  dsimp only
  rw [evalAV_node desc hi, evalTm_ref_node dag _ _ hi]
  simp only [evalOp, hop, IrVal.apply, Array.getD_eq_getD_getElem?, h0, h1, h2, beq_iff_eq]

private theorem shadowed_store {base value : IrVal} {j k : Int} (h : j ≠ k)
    : (IrVal.arr fun i => if i = j then value else base.apply i).apply k
      = base.apply k := by
  simp [IrVal.apply, Ne.symm h]

private theorem FlagMonotone.avSrt (id : Nat) : FlagMonotone (avSrt id) := by
  induction id using Nat.strongRecOn with
  | ind id ih =>
      rw [Dag.avSrt.eq_def]
      repeat' first | (apply ih; assumption) | lower_flag_step

private structure FuelFlags (fuel : Nat) : Prop where
  lowerV : ∀ env t, FlagMonotone (Fuel.lowerV fuel env t)
  lowerS : ∀ env t, FlagMonotone (Fuel.lowerS fuel env t)
  lowerA : ∀ env t, FlagMonotone (Fuel.lowerA fuel env t)
  lowerNode : ∀ env id, FlagMonotone (Fuel.lowerNode fuel env id)
  compute : ∀ env id node, FlagMonotone (Fuel.compute fuel env id node)
  storeAt : ∀ av, FlagMonotone (Fuel.storeAt fuel av)
  selectAt : ∀ av t, FlagMonotone (Fuel.selectAt fuel av t)
  cell : ∀ av k, FlagMonotone (Fuel.cell fuel av k)
  skipStores : ∀ av k, FlagMonotone (Fuel.skipStores fuel av k)
  cellRaw : ∀ av k, FlagMonotone (Fuel.cellRaw fuel av k)
  scanStep : ∀ env node k prev, FlagMonotone (Fuel.scanStep fuel env node k prev)
  scanValue : ∀ av env node k, FlagMonotone (Fuel.scanValue fuel av env node k)
  advanceScan : ∀ av env node k, FlagMonotone (Fuel.advanceScan fuel av env node k)
  lowerFold : ∀ env node kind, FlagMonotone (Fuel.lowerFold fuel env node kind)

set_option maxHeartbeats 450000 in
private theorem lowerFold_flags (f : Nat) (ih : FuelFlags f) (env : BEnv) (node : Node)
    (kind : FoldKind)
    : FlagMonotone (Fuel.lowerFold (f + 1) env node kind) := by
  unfold Fuel.lowerFold
  dsimp only
  refine FlagMonotone.bind (ih.lowerS _ _) fun loRaw => ?_
  refine FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.norm loRaw)) fun lo => ?_
  refine FlagMonotone.bind (ih.lowerS _ _) fun hiRaw => ?_
  refine FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.norm hiRaw)) fun hi => ?_
  refine FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.range lo)) fun rlo => ?_
  rcases rlo with ⟨loB, _⟩
  cases loB with
  | none =>
      exact FlagMonotone.bind (FlagMonotone.unsupported _) fun _ => FlagMonotone.defaultVal _
  | some l =>
      refine FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.range hi)) fun rhi => ?_
      rcases rhi with ⟨_, hiB⟩
      cases hiB with
      | none =>
          exact FlagMonotone.bind (FlagMonotone.unsupported _) fun _ => FlagMonotone.defaultVal _
      | some h =>
          refine FlagMonotone.ite _ _ _
            (FlagMonotone.bind (FlagMonotone.unsupported _)
              fun _ =>
                FlagMonotone.defaultVal _)
            ?_
          generalize (kind == .max && node.args[4]! == node.args[0]!) = indexMax
          generalize (if indexMax = true then FoldKind.last else kind) = mode
          cases mode <;> simp only [beq_iff_eq, reduceCtorEq, ↓reduceIte]
          all_goals repeat' first
            | with_reducible apply ih.lowerS
            | with_reducible apply ih.lowerV
            | with_reducible apply FlagMonotone.defaultVal
            | with_reducible apply FlagMonotone.iteVal
            | with_reducible apply FlagMonotone.ite
            | lower_flag_step

local macro "open_fuel_fields" : tactic =>
  `(tactic|
    (constructor
     case' lowerV => intro env t; unfold Fuel.lowerV
     case' lowerS => intro env t; unfold Fuel.lowerS
     case' lowerA => intro env t; unfold Fuel.lowerA
     case' lowerNode => intro env id; unfold Fuel.lowerNode
     case' compute => intro env id node; unfold Fuel.compute
     case' storeAt => intro av; unfold Fuel.storeAt
     case' selectAt => intro av t; unfold Fuel.selectAt
     case' cell => intro av k; unfold Fuel.cell
     case' skipStores => intro av k; unfold Fuel.skipStores
     case' cellRaw => intro av k; unfold Fuel.cellRaw
     case' scanStep => intro env node k prev; unfold Fuel.scanStep
     case' scanValue => intro av env node k; unfold Fuel.scanValue
     case' advanceScan => intro av env node k; unfold Fuel.advanceScan))

set_option maxHeartbeats 350000 in
private theorem fuelFlags (fuel : Nat) : FuelFlags fuel := by
  induction fuel with
  | zero =>
      open_fuel_fields
      case lowerFold =>
        intro env node kind
        unfold Fuel.lowerFold
        exact FlagMonotone.exhausted _
      all_goals repeat' lower_flag_step
  | succ f ih =>
      open_fuel_fields
      case lowerFold => exact lowerFold_flags f ih
      all_goals
        repeat' first
          | with_reducible apply ih.lowerV
          | with_reducible apply ih.lowerS
          | with_reducible apply ih.lowerA
          | with_reducible apply ih.lowerNode
          | with_reducible apply ih.compute
          | with_reducible apply ih.storeAt
          | with_reducible apply ih.selectAt
          | with_reducible apply ih.cell
          | with_reducible apply ih.skipStores
          | with_reducible apply ih.cellRaw
          | with_reducible apply ih.scanStep
          | with_reducible apply ih.scanValue
          | with_reducible apply ih.advanceScan
          | with_reducible apply ih.lowerFold
          | with_reducible apply FlagMonotone.avSrt
          | with_reducible apply FlagMonotone.defaultVal
          | with_reducible apply FlagMonotone.iteVal
          | with_reducible apply FlagMonotone.baseCell
          | lower_flag_step

private def foldGate (lo hi : Tm) (k : Int) : LM Tm := do
  Smt.norm (← Smt.andL [← Smt.le lo (.int k), ← Smt.le (.int k) hi])

private def foldGateDenotes (lower upper : Denotation) (k : Int) : Denotation :=
  fun σ assign => .bool (inInterval (lower σ assign).asInt (upper σ assign).asInt k)

/-- Recursive operands can use bindings from `origin` at every later state of a loop. -/
private def TypedFrame (ir : Ir) (origin state : LState × Smt.Enc) : Prop :=
  LoweringInvariant ir state
  ∧ ArrayTyping ir state
  ∧ AVPrefix origin.1 state.1
  ∧ origin.2.Extends state.2

private theorem TypedFrame.start {ir : Ir} {st : LState × Smt.Enc}
    (inv : LoweringInvariant ir st) (types : ArrayTyping ir st)
    : TypedFrame ir st st :=
  ⟨inv, types, .refl _, .refl _⟩

private theorem TypedFrame.smtFrame (ir : Ir) (origin : LState × Smt.Enc)
    : SmtFrame ir (TypedFrame ir origin) := by
  refine ⟨fun _ _ h => h.1.wf, fun _ _ h => h.1.input, ?_⟩
  intro ls e f h ext
  exact ⟨h.1.extendSmt ext.wf ext.extension, h.2.1.extendSmt ext.extension,
    h.2.2.1, h.2.2.2.trans ext.extension⟩

private theorem LoweringInvariant.addPoint {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (old : LoweringInvariant ir (ls, enc))
    : let mid := {ls with points := ls.points + 1}
      LoweringInvariant ir (mid, enc) ∧ LoweringExtension ir (ls, enc) (mid, enc) := by
  let mid := {ls with points := ls.points + 1}
  have step : LoweringExtension ir (ls, enc) (mid, enc) :=
    LoweringExtension.localState ⟨Nat.le_refl _, fun _ _ => rfl⟩ (inputs_eq rfl rfl)
  refine ⟨⟨old.wf, ⟨old.input.coherent, old.input.scalar, old.input.cell⟩, ⟨old.interned.find⟩,
    fun _ _ _ _ => old.ordered _ _ _ _, ?_, ?_, ?_, old.scans, old.baseCache⟩, step⟩
  · intro id v hv
    obtain ⟨h, closed, value⟩ := old.memo id v hv
    exact ⟨h, closed, value.mono step⟩
  · intro id key v hv
    obtain ⟨h, size, value⟩ := old.bound id key v hv
    exact ⟨h, size, value.mono step⟩
  · intro av k v hv
    obtain ⟨h, s, value⟩ := old.cells av k v hv
    refine ⟨h, s, (value.mono step).congr ?_⟩
    intro σ assign _ _ _
    rw [evalAV_extends step.avs.2 h]

section

attribute [local irreducible] runLower

private theorem intern_shape {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (types : ArrayTyping ir (ls, enc)) (av : AV)
    (capture
      : ∀ id key,
          av = .node id key
          → BindingTyping ir (ls, enc) (bindEnv (tmBvs ir (.ref id)) key) (.ref id))
    (typed
      : match av with
        | .zero s => ∃ elem, s = .arr elem
        | .base id path =>
            ∃ (hi : id < ir.nodes.size) (lo up : Option Int) (elem : Srt),
              ir.nodes[id].op = .arrVar lo up
              ∧ pathSort ir.nodes[id].srt path.toList = some (.arr elem)
        | .node id key =>
            ∃ (hi : id < ir.nodes.size) (elem : Srt),
              ir.nodes[id].srt = .arr elem
              ∧ ir.nodes[id].bvs.size = key.size
              ∧ (ir.nodes[id].op = .store
                  ∨ ir.nodes[id].op = .lam
                  ∨ ir.nodes[id].op = .scan)
        | .ite c a b =>
            Smt.AtomSort enc true c
            ∧ ∃ elem,
                descriptorSort ir ls a = some (.arr elem)
                ∧ descriptorSort ir ls b = some (.arr elem))
    : let r := runLower (intern av) ir ls enc
      ArrayTyping ir (r.1.2, r.2) := by
  dsimp only
  rw [runLower_intern]
  cases ls.avCons[av]? with
  | some _ => exact types
  | none =>
      refine ArrayTyping.installAV types av rfl rfl rfl rfl capture ?_
      cases av <;> exact typed

private theorem array_ite_shape {ir : Ir} {ls : LState} {enc : Smt.Enc} {a b : Nat}
    {s : Srt} {c : Tm} (inv : LoweringInvariant ir (ls, enc))
    (types : ArrayTyping ir (ls, enc)) (cSort : Smt.AtomSort enc true c)
    (sa : descriptorSort ir ls a = some (.arr s))
    (sb : descriptorSort ir ls b = some (.arr s))
    : let r := runLower (iteVal c (.a a) (.a b)) ir ls enc
      ArrayTyping ir (r.1.2, r.2) ∧ ValueShape ir r.1.2 (.arr s) r.1.1 := by
  have hn := Smt.norm_spec inv.wf cSort
  have ty := types.extendSmt hn.stable.extension
  have hmid := inv.extendSmt hn.stable.wf hn.stable.extension
  dsimp only
  simp only [Dag.iteVal, runLower_bind, runLower_lift]
  generalize he : (Smt.norm c).run enc = result at hn ty hmid ⊢
  rcases result with ⟨t, dest⟩
  cases t with
  | int _ => simp only [runLower_pure]; exact ⟨ty, sb⟩
  | bool bit =>
      cases bit <;> simp only [runLower_pure] <;> first | exact ⟨ty, sa⟩ | exact ⟨ty, sb⟩
  | ref i =>
      by_cases same : (a == b) = true
      · simp only [same, ↓reduceIte, runLower_pure]; exact ⟨ty, sa⟩
      · dsimp only
        rw [ite_eq_right same]
        simp only [runLower_bind, runLower_pure]
        let r := runLower (intern (.ite (.ref i) a b)) ir ls dest
        have ht := intern_shape ty (.ite (.ref i) a b) (fun _ _ h => AV.noConfusion h)
          ⟨hn.sort, s, sa, sb⟩
        have hd :=
          (intern_refines (ir := ir) (enc := dest) hmid.interned
            (.ite (.ref i) a b)).2.2.1
        change r.1.2.avs[r.1.1]? = some (.ite (.ref i) a b) at hd
        have ord :=
          hmid.ordered.intern (ir := ir) (enc := dest) (.ite (.ref i) a b)
            (by
              intro c' a' b' h; cases h; exact ⟨descriptorSort_defined sa, descriptorSort_defined sb⟩)
        obtain ⟨before, _⟩ := ord r.1.1 (.ref i) a b hd
        have pre := (LoweringExtension.intern (ir := ir) (enc := dest) hmid.interned
          (.ite (.ref i) a b)).avs
        refine ⟨ht, ?_⟩
        change descriptorSort ir r.1.2 r.1.1 = some (.arr s)
        rw [descriptorSort, hd]
        dsimp only
        rw [dite_eq_left before, ← descriptorSort_prefix pre (descriptorSort_defined sa)]
        exact sa

private theorem value_iteVal_typed {ir : Ir} {ls : LState} {enc : Smt.Enc} {c : Tm}
    {a b : Val} {s : Srt} {x y z : Denotation}
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (hc : AtomRefines ir (ls, enc) true c x)
    (ha : ValRefines ir (ls, enc) s a y) (hb : ValRefines ir (ls, enc) s b z)
    (sa : ValueShape ir ls s a) (sb : ValueShape ir ls s b)
    : let r := runLower (iteVal c a b) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 s r.1.1
      ∧ ValRefines ir (r.1.2, r.2) s r.1.1
          (fun σ assign => if (x σ assign).asBool then y σ assign else z σ assign) := by
  have scalar (k : Bool) {a b : Tm}
      (ha : AtomRefines ir (ls, enc) k a y) (hb : AtomRefines ir (ls, enc) k b z) :
      let r := runLower (iteVal c (.s a) (.s b)) ir ls enc
      LoweringInvariant ir (r.1.2, r.2) ∧ ArrayTyping ir (r.1.2, r.2) ∧
        LoweringExtension ir (ls, enc) (r.1.2, r.2) ∧
        ValueShape ir r.1.2 (if k then .bool else .int) r.1.1 ∧
        ValRefines ir (r.1.2, r.2) (if k then .bool else .int) r.1.1
          (fun σ assign => if (x σ assign).asBool then y σ assign else z σ assign) := by
    have ⟨mid, step, t, ht, val⟩ :=
      scalar_iteVal_refines (TypedFrame.smtFrame ir (ls, enc)) (TypedFrame.start inv types) hc ha hb
    dsimp only
    refine ⟨mid.1, mid.2.1, step, ?_, ?_⟩
    · rw [ht]
      trivial
    · rw [ht]
      cases k <;> exact ⟨val.sort, val.value_eq⟩
  cases s with
  | arr elem =>
      cases a with
      | s a => exact ha.sort.elim
      | a a =>
          cases b with
          | s b => exact hb.sort.elim
          | a b =>
              obtain ⟨mid, ext, value⟩ := array_iteVal_refines inv hc ha hb
              obtain ⟨type, shape⟩ := array_ite_shape inv types hc.sort sa sb
              exact ⟨mid, type, ext, shape, value⟩
  | bool =>
      cases a with
      | a _ => exact ha.sort.elim
      | s a =>
          cases b with
          | a _ => exact hb.sort.elim
          | s b => exact scalar true (AtomRefines.ofBoolVal ha) (AtomRefines.ofBoolVal hb)
  | int =>
      cases a with
      | a _ => exact ha.sort.elim
      | s a =>
          cases b with
          | a _ => exact hb.sort.elim
          | s b => exact scalar false (AtomRefines.ofIntVal ha) (AtomRefines.ofIntVal hb)

end

private theorem TypedFrame.wf {ir : Ir} {origin state : LState × Smt.Enc}
    (h : TypedFrame ir origin state)
    : state.2.WF :=
  h.1.wf

private theorem TypedFrame.input {ir : Ir} {origin state : LState × Smt.Enc}
    (h : TypedFrame ir origin state)
    : InputState ir state.1 state.2 :=
  h.1.input

private theorem TypedFrame.extendSmt {ir : Ir} {origin : LState × Smt.Enc}
    {l : LState} {e f : Smt.Enc} (h : TypedFrame ir origin (l, e))
    (wf : f.WF) (ext : e.Extends f)
    : TypedFrame ir origin (l, f) :=
  ⟨h.1.extendSmt wf ext, h.2.1.extendSmt ext, h.2.2.1, h.2.2.2.trans ext⟩

private theorem TypedFrame.addPoint {ir : Ir} {origin : LState × Smt.Enc}
    {l : LState} {e : Smt.Enc} (h : TypedFrame ir origin (l, e))
    : let out := {l with points := l.points + 1}
      TypedFrame ir origin (out, e) ∧ LoweringExtension ir (l, e) (out, e) := by
  obtain ⟨inv, ext⟩ := h.1.addPoint
  have ty := h.2.1.recache (out := {l with points := l.points + 1}) rfl rfl
    h.2.1.memoShape h.2.1.boundShape
  exact ⟨⟨inv, ty, h.2.2.1.trans ext.avs, h.2.2.2⟩, ext⟩

private theorem normScalar_typed {ir : Ir} {origin : LState × Smt.Enc} {act : LM Tm}
    {s : Bool} {v : Denotation} (h : ScalarRefines ir (TypedFrame ir origin) s act v)
    : ScalarRefines ir (TypedFrame ir origin) s (normScalar act) v := by
  apply ScalarRefines.unary (TypedFrame.smtFrame ir origin) h KeepsFlag.norm
  intro ls enc t wf ht
  exact ⟨(Smt.norm_spec wf ht.sort).stable.conservative, AtomRefines.norm wf ht⟩

private structure ShapedValue (ir : Ir) (st : LState × Smt.Enc) (s : Srt) (v : Val)
    (d : Denotation)
    : Prop where
  shape : ValueShape ir st.1 s v
  val : ValRefines ir st s v d

private theorem ShapedValue.mono {ir : Ir} {a b : LState × Smt.Enc} {s : Srt} {v : Val}
    {d : Denotation} (h : ShapedValue ir a s v d) (ext : LoweringExtension ir a b)
    : ShapedValue ir b s v d :=
  ⟨h.shape.mono ext.avs, h.val.mono ext⟩

private theorem ShapedValue.congr {ir : Ir} {a : LState × Smt.Enc} {s : Srt} {v : Val}
    {x y : Denotation} (h : ShapedValue ir a s v x)
    (he
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ a.2.cmds
          → InputsFit ir a.1 σ assign
          → x σ assign = y σ assign)
    : ShapedValue ir a s v y :=
  ⟨h.shape, h.val.congr he⟩

private def ShapedAction (ir : Ir) (origin : LState × Smt.Enc) (s : Srt) (act : LM Val)
    (d : Denotation) :=
  Refines ir (TypedFrame ir origin) act fun v st => ShapedValue ir st s v d

private theorem iteVal_framed {ir : Ir} {origin : LState × Smt.Enc} {l : LState}
    {e : Smt.Enc} {s : Srt} {c : Tm} {a b : Val} {x y z : Denotation}
    (st : TypedFrame ir origin (l, e)) (hc : AtomRefines ir (l, e) true c x)
    (ha : ShapedValue ir (l, e) s a y) (hb : ShapedValue ir (l, e) s b z)
    : let r := runLower (iteVal c a b) ir l e
      TypedFrame ir origin (r.1.2, r.2)
      ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
      ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
          (fun σ assign => if (x σ assign).asBool then y σ assign else z σ assign) := by
  obtain ⟨mid, tm, ext, shape, val⟩ := value_iteVal_typed st.1 st.2.1 hc ha.val hb.val ha.shape hb.shape
  exact ⟨⟨mid, tm, st.2.2.1.trans ext.avs, st.2.2.2.trans ext.script⟩, ext, shape, val⟩

section

variable {frameStart : LState × Smt.Enc}

private theorem foldGuard_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (st : TypedFrame ir frameStart (ls, enc)) {lo hi : Tm} {x y : Denotation}
    (lower : AtomRefines ir (ls, enc) false lo x)
    (upper : AtomRefines ir (ls, enc) false hi y) (k : Int)
    : let r := runLower (foldGate lo hi k) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ AtomRefines ir (r.1.2, r.2) true r.1.1 (foldGateDenotes x y k) := by
  let l := (Smt.le lo (.int k)).run enc
  let u := (Smt.le (.int k) hi).run l.2
  let m := (Smt.andL [l.1, u.1]).run u.2
  let n := (Smt.norm m.1).run m.2
  have lt : Smt.AtomSort enc false (.int k) := rfl
  have s₁ := Smt.le_spec st.wf lower.sort lt
  have v₁ := AtomRefines.int₂ st.wf lower (AtomRefines.int k)
    (fun a b => .bool (decide (a ≤ b))) s₁
  have m₁ := st.extendSmt s₁.extension.wf s₁.extension.extension
  have e₁ := LoweringExtension.ofSmt st.input s₁.extension
  have ht := upper.mono e₁
  have s₂ := Smt.le_spec m₁.wf (a := .int k) rfl ht.sort
  have v₂ := AtomRefines.int₂ m₁.wf (AtomRefines.int k) ht
    (fun a b => .bool (decide (a ≤ b))) s₂
  have m₂ := m₁.extendSmt s₂.extension.wf s₂.extension.extension
  have e₂ := LoweringExtension.ofSmt m₁.input s₂.extension
  have v₁ := v₁.mono e₂
  have vs : AtomsRefine ir (ls, u.2) [l.1, u.1]
      [fun σ assign => .bool (decide ((x σ assign).asInt ≤ k)),
        fun σ assign => .bool (decide (k ≤ (y σ assign).asInt))] := ⟨v₁, v₂, trivial⟩
  have sm := Smt.andL_spec m₂.wf vs.sort
  have vm := AtomsRefine.and m₂.wf vs
  have mm := m₂.extendSmt sm.extension.wf sm.extension.extension
  have em := LoweringExtension.ofSmt m₂.input sm.extension
  have sn := Smt.norm_spec mm.wf vm.sort
  have en := LoweringExtension.ofSmt mm.input sn.stable.conservative
  have mn := mm.extendSmt sn.stable.wf sn.stable.extension
  have vn := AtomRefines.norm mm.wf vm
  dsimp only
  simp only [foldGate, runLower_bind, runLower_lift]
  refine ⟨mn, e₁.trans (e₂.trans (em.trans en)), vn.congr ?_⟩
  intro σ assign _ _ _
  simp [foldGateDenotes, inInterval, IrVal.asBool]

private theorem foldCond_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (st : TypedFrame ir frameStart (ls, enc)) {g c : Tm} {x y : Denotation}
    (hg : AtomRefines ir (ls, enc) true g x) (hc : AtomRefines ir (ls, enc) true c y)
    (all : Bool)
    : let act : LM Tm :=
        if all then do
          Smt.norm (← Smt.impliesT g c)
        else do
          Smt.norm (← Smt.andL [g, c])
      let r := runLower act ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ AtomRefines ir (r.1.2, r.2) true r.1.1
          (fun σ assign =>
            .bool
              (if all then
                  !(x σ assign).asBool || (y σ assign).asBool
                else
                  (x σ assign).asBool && (y σ assign).asBool)) := by
  let op := if all then Smt.impliesT g c else Smt.andL [g, c]
  let r := op.run enc
  let f : (Nat → SmtAst.Val) → SmtAst.Val := fun σ =>
    .bool (if all then !Smt.boolVal (g.eval σ) || Smt.boolVal (c.eval σ)
    else Smt.boolVal (g.eval σ) && Smt.boolVal (c.eval σ))
  have ho : Smt.TermSpec enc r true f := by
    cases all
    · have h : ∀ t ∈ [g, c], Smt.AtomSort enc true t := by
        intro t ht
        simp at ht
        rcases ht with rfl | rfl
        · exact hg.sort
        · exact hc.sort
      simpa [r, op, f] using Smt.andL_spec st.wf h
    · exact Smt.impliesT_spec st.wf hg.sort hc.sort
  have v := AtomRefines.ofTermSpec ho (value := fun σ assign =>
    .bool (if all then !(x σ assign).asBool || (y σ assign).asBool
      else (x σ assign).asBool && (y σ assign).asBool)) (by
    intro σ assign hok hm fit
    rw [← hg.value_eq σ assign hok hm fit, ← hc.value_eq σ assign hok hm fit]
    rw [ofSmt_boolVal, ofSmt_boolVal]
    rfl)
  have hm := st.extendSmt ho.extension.wf ho.extension.extension
  have he := LoweringExtension.ofSmt st.input ho.extension
  have hn := Smt.norm_spec hm.wf v.sort
  have ht := LoweringExtension.ofSmt hm.input hn.stable.conservative
  have out := hm.extendSmt hn.stable.wf hn.stable.extension
  have val := AtomRefines.norm hm.wf v
  dsimp only
  have run : runLower (if all then
        (do Smt.norm (← Smt.impliesT g c) : LM Tm)
      else do Smt.norm (← Smt.andL [g, c])) ir ls enc =
      ((((Smt.norm r.1).run r.2).1, ls), ((Smt.norm r.1).run r.2).2) := by
    cases all <;> rfl
  rw [run]
  exact ⟨out, he.trans ht, val⟩

private def foldCondition (all : Bool) (g : Tm) (cond : LM Tm) : LM Tm := do
  let c ← cond
  modify fun s => {s with points := s.points + 1}
  if all then Smt.norm (← Smt.impliesT g c) else Smt.norm (← Smt.andL [g, c])

private theorem foldCondition_flag (all : Bool) {g : Tm} {cond : LM Tm}
    (flag : FlagMonotone cond)
    : FlagMonotone (foldCondition all g cond) := by
  unfold foldCondition
  repeat' lower_flag_step

private theorem foldCondition_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {g : Tm} {cond : LM Tm} {x y : Denotation} (all : Bool)
    (inv : TypedFrame ir frameStart (ls, enc)) (hg : AtomRefines ir (ls, enc) true g x)
    (hc : ScalarRefines ir (TypedFrame ir frameStart) true cond y)
    (ok : (runLower (foldCondition all g cond) ir ls enc).2.unsupported = none)
    : let r := runLower (foldCondition all g cond) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ AtomRefines ir (r.1.2, r.2) true r.1.1
          (fun σ assign =>
            .bool
              (if all then
                  !(x σ assign).asBool || (y σ assign).asBool
                else
                  (x σ assign).asBool && (y σ assign).asBool)) := by
  let mid := runLower cond ir ls enc
  have h (c : Tm) : FlagMonotone (if all then
      (do Smt.norm (← Smt.impliesT g c) : LM Tm) else do Smt.norm (← Smt.andL [g, c])) := by
    cases all
    · exact FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.andL _)) fun _ =>
        FlagMonotone.lift (KeepsFlag.norm _)
    · exact FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.impliesT _ _)) fun _ =>
        FlagMonotone.lift (KeepsFlag.norm _)
  dsimp only
  simp only [foldCondition, runLower_bind, runLower_modify] at ok ⊢
  have hm := h mid.1.1 ir {mid.1.2 with points := mid.1.2.points + 1} mid.2 ok
  obtain ⟨new, ext, value⟩ := hc ls enc inv hm
  have ⟨mp, ep⟩ := new.addPoint
  have ⟨out, step, atom⟩ := foldCond_refines mp ((hg.mono ext).mono ep) (value.mono ep) all
  exact ⟨out, ext.trans (ep.trans step), atom⟩

private theorem foldGate_flag (lo hi : Tm) (k : Int)
    : FlagMonotone (foldGate lo hi k) := by
  unfold foldGate
  repeat' lower_flag_step

private def foldLogicStep (all : Bool) (lo hi : Tm) (cond : Int → LM Tm)
    (k : Int) (acc : Option Val × Array Tm)
    : LM (ForInStep (Option Val × Array Tm)) := do
  let g ← foldGate lo hi k
  if g == .bool false then return .yield acc
  let gc ← foldCondition all g (cond k)
  if gc == .bool (!all) then return .done (some (.s gc), acc.2)
  return .yield (acc.1, acc.2.push gc)

private theorem foldLogicStep_flag (all : Bool) (lo hi : Tm) {cond : Int → LM Tm}
    (hc : ∀ k, FlagMonotone (cond k)) (k : Int) (p : Option Val × Array Tm)
    : FlagMonotone (foldLogicStep all lo hi cond k p) := by
  unfold foldLogicStep
  repeat' first
    | with_reducible apply foldGate_flag
    | with_reducible apply foldCondition_flag all (hc k)
    | lower_flag_step

private def logicResult (all : Bool) (qs : List Denotation) (σ : Nat → SmtAst.Val)
    (assign : Nat → IrVal)
    : Bool :=
  if all then
    qs.all (fun test => (test σ assign).asBool)
  else
    qs.any (fun test => (test σ assign).asBool)

private theorem logicResult_neutral (all : Bool) (pre post : List Denotation)
    {q : Denotation} {σ : Nat → SmtAst.Val} {assign : Nat → IrVal}
    (h : (q σ assign).asBool = all)
    : logicResult all (pre ++ (q :: post)) σ assign
      = logicResult all (pre ++ post) σ assign := by
  cases all <;> simp [logicResult, List.all_append, List.any_append, h]

private theorem logicResult_append (all : Bool) (pre post : List Denotation)
    (σ : Nat → SmtAst.Val) (assign : Nat → IrVal)
    : logicResult all (pre ++ post) σ assign
      = if all then
          logicResult all pre σ assign && logicResult all post σ assign
        else
          logicResult all pre σ assign || logicResult all post σ assign := by
  cases all <;> simp [logicResult, List.all_append, List.any_append]

private theorem logicResult_hit (all : Bool) (pre post : List Denotation) {q : Denotation}
    {σ : Nat → SmtAst.Val} {assign : Nat → IrVal} (hit : (q σ assign).asBool = !all)
    : logicResult all (pre ++ (q :: post)) σ assign = !all := by
  cases all <;> simp [logicResult, List.all_append, List.any_append, hit]

private def foldTestDenotes (all : Bool) (lo hi : Denotation) (c : Int → Denotation)
    (k : Int)
    : Denotation :=
  fun σ assign =>
    .bool
      (foldTest all (lo σ assign).asInt (hi σ assign).asInt
        (fun j => (c j σ assign).asBool) k)

private def foldTestAction (all : Bool) (lo hi : Tm) (cond : Int → LM Tm) (k : Int)
    : LM Tm := do
  let g ← foldGate lo hi k
  if g == .bool false then return .bool all
  foldCondition all g (cond k)

private theorem foldTestAction_flag (all : Bool) (lo hi : Tm) {cond : Int → LM Tm}
    (hc : ∀ k, FlagMonotone (cond k)) (k : Int)
    : FlagMonotone (foldTestAction all lo hi cond k) := by
  unfold foldTestAction
  repeat' first
    | with_reducible apply foldGate_flag
    | with_reducible apply foldCondition_flag all (hc k)
    | lower_flag_step

private theorem foldTestAction_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {all : Bool} {lo hi : Tm} {x y : Denotation} {cond : Int → LM Tm}
    {tests : Int → Denotation} (k : Int) (inv : TypedFrame ir frameStart (ls, enc))
    (lower : AtomRefines ir (ls, enc) false lo x)
    (upper : AtomRefines ir (ls, enc) false hi y)
    (pred : ScalarRefines ir (TypedFrame ir frameStart) true (cond k) (tests k))
    (ok : (runLower (foldTestAction all lo hi cond k) ir ls enc).2.unsupported = none)
    : let r := runLower (foldTestAction all lo hi cond k) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ AtomRefines ir (r.1.2, r.2) true r.1.1 (foldTestDenotes all x y tests k) := by
  have hg := foldGuard_refines (ir := ir) (ls := ls) (enc := enc)
    (lo := lo) (hi := hi) (x := x) (y := y) inv lower upper k
  dsimp only at hg
  generalize he : runLower (foldGate lo hi k) ir ls enc = r at hg
  obtain ⟨mid, step, guard⟩ := hg
  have hr : runLower (foldTestAction all lo hi cond k) ir ls enc =
      if r.1.1 == .bool false then ((.bool all, r.1.2), r.2)
      else runLower (foldCondition all r.1.1 (cond k)) ir r.1.2 r.2 := by
    unfold foldTestAction
    simp only [runLower_bind, he, runLower_ite, runLower_pure]
  dsimp only
  rw [hr] at ok ⊢
  by_cases zero : (r.1.1 == .bool false) = true
  · rw [ite_eq_left zero]
    refine ⟨mid, step, ⟨rfl, ?_⟩⟩
    intro σ assign hok hm fit
    have he := guard.value_eq σ assign hok hm fit
    change ofSmt (r.1.1.eval σ) = foldGateDenotes x y k σ assign at he
    rw [beq_iff_eq.mp zero] at he
    have h := guard_false_test (all := all) (c := (tests k σ assign).asBool)
      (congrArg IrVal.asBool he.symm)
    exact congrArg IrVal.bool h.symm
  · rw [ite_eq_right zero] at ok ⊢
    obtain ⟨out, step', value⟩ := foldCondition_refines all mid guard pred ok
    exact ⟨out, step.trans step', value⟩

private def atomLogic (all : Bool) (ps : List Tm) (σ : Nat → SmtAst.Val) : Bool :=
  if all then
    ps.all (fun a => Smt.boolVal (a.eval σ))
  else
    ps.any (fun a => Smt.boolVal (a.eval σ))

private theorem atomLogic_append (all : Bool) (ps qs : List Tm) (σ : Nat → SmtAst.Val)
    : atomLogic all (ps ++ qs) σ
      = if all then
          atomLogic all ps σ && atomLogic all qs σ
        else
          atomLogic all ps σ || atomLogic all qs σ := by
  cases all <;> simp [atomLogic, List.all_append, List.any_append]

private structure LogicPrefix (ir : Ir) (st : LState × Smt.Enc) (all : Bool)
    (parts : Array Tm) (tests : List Denotation)
    : Prop where
  sort : ∀ t ∈ parts.toList, Smt.AtomSort st.2 true t
  eq
    : ∀ σ assign,
        AssignOK ir assign
        → Smt.Models σ st.2.cmds
        → InputsFit ir st.1 σ assign
        → atomLogic all parts.toList σ = logicResult all tests σ assign

private theorem LogicPrefix.mono {ir : Ir} {a b : LState × Smt.Enc} {all : Bool}
    {parts : Array Tm} {tests : List Denotation}
    (h : LogicPrefix ir a all parts tests) (step : LoweringExtension ir a b)
    : LogicPrefix ir b all parts tests :=
  ⟨
    fun _ ht => (h.sort _ ht).mono step.script,
    fun σ assign hok hm fit =>
      h.eq σ assign hok (step.script.models hm) (step.restrict σ assign fit)
  ⟩

private theorem LogicPrefix.push {ir : Ir} {st : LState × Smt.Enc} {all : Bool}
    {parts : Array Tm} {tests : List Denotation} {t : Tm} {test : Denotation}
    (h : LogicPrefix ir st all parts tests) (hnew : AtomRefines ir st true t test)
    : LogicPrefix ir st all (parts.push t) (tests ++ [test]) := by
  constructor
  · intro j hj
    rw [Array.toList_push, List.mem_append] at hj
    rcases hj with hj | hj
    · exact h.sort j hj
    · have he : j = t := by simpa using hj
      exact he ▸ hnew.sort
  · intro σ assign hok hm fit
    have he := congrArg IrVal.asBool (hnew.value_eq σ assign hok hm fit)
    rw [ofSmt_boolVal] at he
    rw [Array.toList_push, atomLogic_append, logicResult_append, h.eq σ assign hok hm fit]
    cases all <;> simp [atomLogic, logicResult, he]

private def FoldLogicAcc (ir : Ir) (st : LState × Smt.Enc) (all : Bool)
    (p : Option Val × Array Tm) (before rest : List Denotation)
    : Prop :=
  match p.1 with
  | none => LogicPrefix ir st all p.2 before
  | some v =>
      v = .s (.bool (!all))
      ∧ ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ st.2.cmds
          → InputsFit ir st.1 σ assign
          → logicResult all (before ++ rest) σ assign = !all

private theorem LogicPrefix.skip {ir : Ir} {st : LState × Smt.Enc} {all : Bool}
    {parts : Array Tm} {tests : List Denotation} {test : Denotation}
    (h : LogicPrefix ir st all parts tests)
    (neutral
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ st.2.cmds
          → InputsFit ir st.1 σ assign
          → (test σ assign).asBool = all)
    : LogicPrefix ir st all parts (tests ++ [test]) := by
  refine ⟨h.sort, ?_⟩
  intro σ assign hok hm fit
  rw [h.eq σ assign hok hm fit, logicResult_append]
  have he := neutral σ assign hok hm fit
  cases all <;> simp [logicResult, he]

private theorem FoldLogicAcc.result {ir : Ir} {ls : LState} {enc : Smt.Enc} {all : Bool}
    {p : Option Val × Array Tm} {tests : List Denotation}
    (st : TypedFrame ir frameStart (ls, enc))
    (valid : FoldLogicAcc ir (ls, enc) all p tests [])
    : let act : LM Val :=
        match p.1 with
        | some v => pure v
        | none => do return .s (← if all then Smt.andL p.2.toList else Smt.orL p.2.toList)
      let r := runLower act ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValRefines ir (r.1.2, r.2) .bool r.1.1
          (fun σ assign => .bool (logicResult all tests σ assign)) := by
  rcases p with ⟨done, parts⟩
  cases done with
  | some v =>
      have ⟨eq, h⟩ := valid
      subst v
      refine ⟨st, .refl _ _, ⟨rfl, ?_⟩⟩
      intro σ assign hok hm fit
      exact congrArg IrVal.bool (by simpa using (h σ assign hok hm fit).symm)
  | none =>
      have hp : LogicPrefix ir (ls, enc) all parts tests := valid
      have spec (all : Bool) (op : Smt.M Tm)
          (h
            : Smt.TermSpec enc (op.run enc) true
                (fun σ => .bool (atomLogic all parts.toList σ)))
          (hp : LogicPrefix ir (ls, enc) all parts tests)
          : let r := op.run enc
            TypedFrame ir frameStart (ls, r.2)
            ∧ LoweringExtension ir (ls, enc) (ls, r.2)
            ∧ ValRefines ir (ls, r.2) .bool (.s r.1)
                (fun σ assign => .bool (logicResult all tests σ assign)) := by
        refine ⟨st.extendSmt h.extension.wf h.extension.extension,
          LoweringExtension.ofSmt st.input h.extension, ⟨h.sort, ?_⟩⟩
        intro σ assign hok hm fit
        change ofSmt ((op.run enc).1.eval σ) = _
        rw [h.eval σ hm]
        exact congrArg IrVal.bool
          (hp.eq σ assign hok (h.extension.extension.models hm) fit)
      cases all
      · exact spec false (Smt.orL parts.toList) (Smt.orL_spec st.wf hp.sort) hp
      · exact spec true (Smt.andL parts.toList) (Smt.andL_spec st.wf hp.sort) hp

private theorem foldLogicStep_refines {ir : Ir} {ls : LState} {enc : Smt.Enc} {all : Bool}
    {lo hi : Tm} {x y : Denotation} {cond : Int → LM Tm} {tests : Int → Denotation}
    {k : Int} {parts : Array Tm} {before after : List Denotation}
    (inv : TypedFrame ir frameStart (ls, enc))
    (lower : AtomRefines ir (ls, enc) false lo x)
    (upper : AtomRefines ir (ls, enc) false hi y)
    (pred : ScalarRefines ir (TypedFrame ir frameStart) true (cond k) (tests k))
    (acc : LogicPrefix ir (ls, enc) all parts before)
    (ok
      : (runLower (foldLogicStep all lo hi cond k (none, parts)) ir ls enc).2.unsupported
        = none)
    : let test := foldTestDenotes all x y tests k
      let r := runLower (foldLogicStep all lo hi cond k (none, parts)) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ match r.1.1 with
        | .yield q =>
            q.1 = none ∧ FoldLogicAcc ir (r.1.2, r.2) all q (before ++ [test]) after
        | .done q => FoldLogicAcc ir (r.1.2, r.2) all q (before ++ test :: after) [] := by
  have hg := foldGuard_refines (ir := ir) (ls := ls) (enc := enc)
    (lo := lo) (hi := hi) (x := x) (y := y) inv lower upper k
  dsimp only at hg
  generalize he : runLower (foldGate lo hi k) ir ls enc = g at hg
  let c := runLower (foldCondition all g.1.1 (cond k)) ir g.1.2 g.2
  let test := foldTestDenotes all x y tests k
  obtain ⟨mid, step, guard⟩ := hg
  have run : runLower (foldLogicStep all lo hi cond k (none, parts)) ir ls enc =
      if g.1.1 == .bool false then ((.yield (none, parts), g.1.2), g.2)
      else if c.1.1 == .bool (!all) then ((.done (some (.s c.1.1), parts), c.1.2), c.2)
      else ((.yield (none, parts.push c.1.1), c.1.2), c.2) := by
    unfold foldLogicStep
    simp only [runLower_bind, he, runLower_ite, runLower_pure, c]
  dsimp only
  rw [run] at ok ⊢
  by_cases zero : (g.1.1 == .bool false) = true
  · rw [ite_eq_left zero]
    refine ⟨mid, step, rfl, (acc.mono step).skip ?_⟩
    intro σ assign hok hm fit
    have he := guard.value_eq σ assign hok hm fit
    change ofSmt (g.1.1.eval σ) = foldGateDenotes x y k σ assign at he
    rw [beq_iff_eq.mp zero] at he
    have hh := congrArg IrVal.asBool he.symm
    exact guard_false_test hh
  · rw [ite_eq_right zero] at ok ⊢
    have hs : c.2.unsupported = none := by
      by_cases lit : (c.1.1 == .bool (!all)) = true
      · rwa [ite_eq_left lit] at ok
      · rwa [ite_eq_right lit] at ok
    have ⟨out, ext, chosen⟩ := foldCondition_refines all mid guard pred hs
    have result : AtomRefines ir (c.1.2, c.2) true c.1.1 test := chosen
    have total := step.trans ext
    by_cases hit : (c.1.1 == .bool (!all)) = true
    · rw [ite_eq_left hit]
      refine ⟨out, total, congrArg Val.s (beq_iff_eq.mp hit), ?_⟩
      intro σ assign hok hm fit
      have he := result.value_eq σ assign hok hm fit
      rw [beq_iff_eq.mp hit] at he
      have h := logicResult_hit all before after (congrArg IrVal.asBool he.symm)
      simpa only [List.append_nil] using h
    · rw [ite_eq_right hit]
      exact ⟨out, total, rfl, (acc.mono total).push result⟩

private def foldLogicExec (all : Bool) (lo hi : Tm) (cond : Int → LM Tm)
    (indices : List Int)
    : LM Val := do
  let r ← forIn indices (none, #[]) (foldLogicStep all lo hi cond)
  match r.1 with
  | some v => pure v
  | none => return .s (← if all then Smt.andL r.2.toList else Smt.orL r.2.toList)

private theorem foldLogicExec_refines_of_loop {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {all : Bool} {lo hi : Tm} {x y : Denotation} {cond : Int → LM Tm}
    {tests : Int → Denotation} (indices : List Int)
    (loop
      : let r :=
          runLower (forIn indices (none, #[]) (foldLogicStep all lo hi cond)) ir ls enc
        r.2.unsupported = none
        → TypedFrame ir frameStart (r.1.2, r.2)
          ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
          ∧ FoldLogicAcc ir (r.1.2, r.2) all r.1.1
              (indices.map (foldTestDenotes all x y tests)) [])
    (ok
      : (runLower (foldLogicExec all lo hi cond indices) ir ls enc).2.unsupported = none)
    : let r := runLower (foldLogicExec all lo hi cond indices) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValRefines ir (r.1.2, r.2) .bool r.1.1
          (fun σ assign =>
            .bool
              (logicResult all (indices.map (foldTestDenotes all x y tests)) σ
                assign)) := by
  let mid := runLower (forIn indices (none, #[]) (foldLogicStep all lo hi cond)) ir ls enc
  let endIt (p : Option Val × Array Tm) : LM Val := match p.1 with
    | some v => pure v
    | none => do return .s (← if all then Smt.andL p.2.toList else Smt.orL p.2.toList)
  have flag (p : Option Val × Array Tm) : FlagMonotone (endIt p) := by
    unfold endIt
    rcases p with ⟨pick, parts⟩
    cases pick
    · cases all
      · exact FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.orL _)) fun _ => FlagMonotone.pure _
      · exact FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.andL _)) fun _ => FlagMonotone.pure _
    · exact FlagMonotone.pure _
  have pass : mid.2.unsupported = none := flag mid.1.1 ir mid.1.2 mid.2 ok
  obtain ⟨st, ext, found⟩ := loop pass
  obtain ⟨out, step, value⟩ := FoldLogicAcc.result st found
  exact ⟨out, ext.trans step, value⟩

section

attribute [local irreducible] runLower

private def LogicPending (ir : Ir) (all : Bool) (test : Int → Denotation)
    (expected : List Denotation) (remaining : List Int) (p : Option Val × Array Tm)
    (st : LState × Smt.Enc)
    : Prop :=
  p.1 = none
  ∧ ∃ before, expected = before ++ remaining.map test ∧ LogicPrefix ir st all p.2 before

private theorem logicPending_done {ir : Ir} {all : Bool} {test : Int → Denotation}
    {expected : List Denotation} {p : Option Val × Array Tm} {st : LState × Smt.Enc}
    (h : LogicPending ir all test expected [] p st)
    : FoldLogicAcc ir st all p expected [] := by
  obtain ⟨pick, before, eq, value⟩ := h
  have e : expected = before := by simpa only [List.map_nil, List.append_nil] using eq
  unfold FoldLogicAcc
  rw [pick, e]
  exact value

private theorem foldLogicLoop_step {ir : Ir} {origin : LState × Smt.Enc} {all : Bool}
    {lo hi : Tm} {x y : Denotation} {cond : Int → LM Tm} {tests : Int → Denotation}
    {expected : List Denotation} {k : Int} {ks : List Int} {p : Option Val × Array Tm}
    {ls : LState} {enc : Smt.Enc} (lower : AtomRefines ir origin false lo x)
    (upper : AtomRefines ir origin false hi y)
    (pred : ScalarRefines ir (TypedFrame ir frameStart) true (cond k) (tests k))
    (inv : TypedFrame ir frameStart (ls, enc))
    (ext : LoweringExtension ir origin (ls, enc))
    (pending
      : LogicPending ir all (foldTestDenotes all x y tests) expected (k :: ks) p
          (ls, enc))
    (ok : (runLower (foldLogicStep all lo hi cond k p) ir ls enc).2.unsupported = none)
    : let r := runLower (foldLogicStep all lo hi cond k p) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ match r.1.1 with
        | .yield q =>
            LoweringExtension ir origin (r.1.2, r.2)
            ∧ LogicPending ir all (foldTestDenotes all x y tests) expected ks q
                (r.1.2, r.2)
        | .done q => FoldLogicAcc ir (r.1.2, r.2) all q expected [] := by
  rcases p with ⟨pick, parts⟩
  obtain ⟨nonePick, before, eq, prefixOk⟩ := pending
  change pick = none at nonePick
  subst pick
  let test := foldTestDenotes all x y tests
  let r := runLower (foldLogicStep all lo hi cond k (none, parts)) ir ls enc
  obtain ⟨out, step, result⟩ := foldLogicStep_refines (all := all) (cond := cond) (k := k)
    (tests := tests) (parts := parts) (before := before) (after := ks.map test)
    inv (lower.mono ext) (upper.mono ext) pred prefixOk ok
  change TypedFrame ir frameStart (r.1.2, r.2) ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2) ∧ _
  change (match r.1.1 with
    | .yield q => q.1 = none ∧ FoldLogicAcc ir (r.1.2, r.2) all q (before ++ [test k]) (ks.map test)
    | .done q => FoldLogicAcc ir (r.1.2, r.2) all q (before ++ test k :: ks.map test) []) at result
  refine ⟨out, step, ?_⟩
  generalize r.1.1 = ret at result ⊢
  cases ret with
  | done q =>
      change expected = before ++ test k :: ks.map test at eq
      exact eq ▸ result
  | yield q =>
      obtain ⟨notDone, value⟩ := result
      unfold FoldLogicAcc at value
      rw [notDone] at value
      refine ⟨ext.trans step, notDone, before ++ [test k], ?_, value⟩
      simpa only [List.append_assoc, List.singleton_append, List.map_cons] using eq

private theorem foldLogicLoop_refines {ir : Ir} {ls : LState} {enc : Smt.Enc} {all : Bool}
    {lo hi : Tm} {x y : Denotation} {cond : Int → LM Tm} {tests : Int → Denotation}
    (indices : List Int) (inv : TypedFrame ir frameStart (ls, enc))
    (lower : AtomRefines ir (ls, enc) false lo x)
    (upper : AtomRefines ir (ls, enc) false hi y) (condFlag : ∀ k, FlagMonotone (cond k))
    (pred : ∀ k, ScalarRefines ir (TypedFrame ir frameStart) true (cond k) (tests k))
    : let r :=
        runLower (forIn indices (none, #[]) (foldLogicStep all lo hi cond)) ir ls enc
      r.2.unsupported = none
      → TypedFrame ir frameStart (r.1.2, r.2)
        ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
        ∧ FoldLogicAcc ir (r.1.2, r.2) all r.1.1
            (indices.map (foldTestDenotes all x y tests)) [] := by
  let test := foldTestDenotes all x y tests
  let expected := indices.map test
  have start : LogicPending ir all test expected indices (none, #[]) (ls, enc) := by
    refine ⟨rfl, [], rfl, ?_⟩
    exact ⟨by simp, fun _ _ _ _ _ => rfl⟩
  exact refineLoop
    (acc := fun ks p st =>
      LoweringExtension ir (ls, enc) st ∧ LogicPending ir all test expected ks p st)
    (finish := fun p st => FoldLogicAcc ir st all p expected [])
    (fun _ _ h => logicPending_done h.2) (foldLogicStep_flag all lo hi condFlag)
    (fun k ks p l e i h ok => by
      have result := foldLogicLoop_step (cond := cond) (tests := tests) (ks := ks) (p := p)
        lower upper (pred k) i h.1 h.2 ok
      dsimp only at result ⊢
      cases he : (runLower (foldLogicStep all lo hi cond k p) ir l e).1.1 <;>
        simpa only [he] using result)
    indices (none, #[]) ls enc inv ⟨.refl _ _, start⟩

end

private theorem foldLogic_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {test : Int → Denotation} (all : Bool)
    {indices : List Int} {parts : Array Tm} (inv : TypedFrame ir frameStart (ls, enc))
    (hs : AtomsRefine ir (ls, enc) parts.toList (indices.map test))
    : let m : LM Val := do
        return .s (← if all then Smt.andL parts.toList else Smt.orL parts.toList)
      let r := runLower m ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValRefines ir (r.1.2, r.2) .bool r.1.1
          (fun σ assign =>
            .bool
              (if all then
                  indices.all (fun k => (test k σ assign).asBool)
                else
                  indices.any (fun k => (test k σ assign).asBool))) := by
  dsimp only
  cases all
  · have spec := Smt.orL_spec inv.wf hs.sort
    have v := AtomsRefine.or inv.wf hs
    simp only [Bool.false_eq_true, ↓reduceIte, runLower_bind, runLower_lift, runLower_pure]
    exact ⟨inv.extendSmt spec.extension.wf spec.extension.extension,
      LoweringExtension.ofSmt inv.input spec.extension,
      ⟨v.sort, fun σ assign hok hm fit => by
        simpa [evalVal, List.any_map, Function.comp_def] using v.value_eq σ assign hok hm fit⟩⟩
  · have spec := Smt.andL_spec inv.wf hs.sort
    have v := AtomsRefine.and inv.wf hs
    simp only [↓reduceIte, runLower_bind, runLower_lift, runLower_pure]
    exact ⟨inv.extendSmt spec.extension.wf spec.extension.extension,
      LoweringExtension.ofSmt inv.input spec.extension,
      ⟨v.sort, fun σ assign hok hm fit => by
        simpa [evalVal, List.all_map, Function.comp_def] using v.value_eq σ assign hok hm fit⟩⟩

private theorem foldedLogic_shortCircuit (all : Bool) (test : Int → Bool)
    {a : Int} {ks : List Int} (h : a ∈ ks) (value : test a = !all)
    : (if all then ks.all test else ks.any test) = !all := by
  cases all
  · simp only [Bool.false_eq_true, ↓reduceIte, Bool.not_false]
    exact List.any_eq_true.mpr ⟨a, h, value⟩
  · simp only [↓reduceIte, Bool.not_true]
    by_cases v : ks.all test = true
    · have h' := (List.all_eq_true.mp v) a h
      rw [value] at h'
      contradiction
    · exact Bool.eq_false_iff.mpr v

private theorem foldNumericUpdate {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (st : TypedFrame ir frameStart (ls, enc)) {gc acc v : Tm} {test old val : Denotation}
    (hg : AtomRefines ir (ls, enc) true gc test)
    (ha : AtomRefines ir (ls, enc) false acc old)
    (hv : AtomRefines ir (ls, enc) false v val) (isMax : Bool)
    : let act : LM Tm :=
        if isMax then do
          Smt.iteT gc (← Smt.maxT acc v) acc
        else do
          Smt.addT acc (← Smt.iteT gc v (.int 0))
      let r := runLower act ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ AtomRefines ir (r.1.2, r.2) false r.1.1
          (fun σ assign =>
            .int
              (if (test σ assign).asBool then
                  if isMax then
                    max (old σ assign).asInt (val σ assign).asInt
                  else
                    (old σ assign).asInt + (val σ assign).asInt
                else
                  (old σ assign).asInt)) := by
  dsimp only
  cases isMax with
  | true =>
      let r := (Smt.maxT acc v).run enc
      let q := (Smt.iteT gc r.1 acc).run r.2
      have spec := Smt.maxT_spec st.wf ha.sort hv.sort
      have m := st.extendSmt spec.extension.wf spec.extension.extension
      have e := LoweringExtension.ofSmt st.input spec.extension
      have val := AtomRefines.int₂ st.wf ha hv (fun a b => .int (max a b)) spec
      have hgc := hg.mono e
      have hacc := ha.mono e
      have spec' := Smt.iteT_spec m.wf hgc.sort val.sort hacc.sort
      have e' := LoweringExtension.ofSmt m.input spec'.extension
      have v' := AtomRefines.ite m.wf hgc val hacc
      change TypedFrame ir frameStart (ls, q.2) ∧ LoweringExtension ir (ls, enc) (ls, q.2) ∧ _
      refine ⟨
        m.extendSmt spec'.extension.wf spec'.extension.extension,
        e.trans e',
        v'.congr ?_
      ⟩
      intro σ assign hok hm fit
      have accOf : ∃ n : Int, old σ assign = .int n := by
        have h := (ha.mono (e.trans e')).value_eq σ assign hok hm fit
        have hsort := (ha.sort.mono (e.trans e').script).eval
          spec'.extension.wf hm
        cases he : acc.eval σ with
        | bool b => rw [he] at hsort; cases hsort
        | int n => rw [he] at h; exact ⟨n, h.symm⟩
      obtain ⟨n, hn⟩ := accOf
      rw [hn]
      split <;> rfl
  | false =>
      let r := (Smt.iteT gc v (.int 0)).run enc
      let q := (Smt.addT acc r.1).run r.2
      have z : AtomRefines ir (ls, enc) false (.int 0) (fun _ _ => .int 0) :=
        AtomRefines.int 0
      have spec := Smt.iteT_spec st.wf hg.sort hv.sort z.sort
      have m := st.extendSmt spec.extension.wf spec.extension.extension
      have e := LoweringExtension.ofSmt st.input spec.extension
      have v' := AtomRefines.ite st.wf hg hv z
      have a' := ha.mono e
      have spec' := Smt.addT_spec m.wf a'.sort v'.sort
      have e' := LoweringExtension.ofSmt m.input spec'.extension
      have value := AtomRefines.int₂ m.wf a' v' (fun a b => .int (a + b)) spec'
      change TypedFrame ir frameStart (ls, q.2) ∧ LoweringExtension ir (ls, enc) (ls, q.2) ∧ _
      refine ⟨m.extendSmt spec'.extension.wf spec'.extension.extension, e.trans e', value.congr ?_⟩
      intro σ assign _ _ _
      split <;> simp [IrVal.asInt, ofSmt]

private theorem foldLowerBound {ir : Ir} {ls : LState} {enc : Smt.Enc} {t : Tm}
    {x : Denotation} (inv : TypedFrame ir frameStart (ls, enc))
    (value : AtomRefines ir (ls, enc) false t x) {first : Int}
    (endpoint : ((Smt.range t).run enc).1.1 = some first)
    : ∀ σ assign,
        AssignOK ir assign
        → Smt.Models σ enc.cmds
        → InputsFit ir ls σ assign
        → first ≤ (x σ assign).asInt := by
  intro σ assign hok hm fit
  have h := (Smt.range_spec inv.wf value.sort).bounds σ hm
  rw [value.intVal_eq inv.wf hok hm fit] at h
  change (((Smt.range t).run enc).1.1.all (· ≤ (x σ assign).asInt)) = true ∧ _ at h
  simpa [endpoint] using h.1

private theorem foldUpperBound {ir : Ir} {ls : LState} {enc : Smt.Enc} {t : Tm}
    {x : Denotation} (inv : TypedFrame ir frameStart (ls, enc))
    (value : AtomRefines ir (ls, enc) false t x) {top : Int}
    (endpoint : ((Smt.range t).run enc).1.2 = some top)
    : ∀ σ assign,
        AssignOK ir assign
        → Smt.Models σ enc.cmds
        → InputsFit ir ls σ assign
        → (x σ assign).asInt ≤ top := by
  intro σ assign hok hm fit
  have h := (Smt.range_spec inv.wf value.sort).bounds σ hm
  rw [value.intVal_eq inv.wf hok hm fit] at h
  change _ ∧ (((Smt.range t).run enc).1.2.all ((x σ assign).asInt ≤ ·)) = true at h
  simpa [endpoint] using h.2

private theorem foldValue_of_guarded {ir : Ir} {ls : LState} {enc : Smt.Enc} {s : Srt}
    {v : Val} {lo hi default : Denotation} {cond : Int → Denotation}
    {item : Int → Denotation} {first top : Int} (kind : FoldKind)
    (val
      : ValRefines ir (ls, enc) s v
          (fun σ assign =>
            foldList kind (interval first top)
              (fun k =>
                foldTest (kind == .all) (lo σ assign).asInt (hi σ assign).asInt
                  (fun k => (cond k σ assign).asBool) k)
              (fun k => item k σ assign) (default σ assign)))
    (lower
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ enc.cmds
          → InputsFit ir ls σ assign
          → first ≤ (lo σ assign).asInt)
    (upper
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ enc.cmds
          → InputsFit ir ls σ assign
          → (hi σ assign).asInt ≤ top)
    (scalarDefault
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ enc.cmds
          → InputsFit ir ls σ assign
          → kind = .sum ∨ kind = .max
          → ∃ d : Int, default σ assign = .int d)
    : ValRefines ir (ls, enc) s v
        (fun σ assign =>
          evalFold kind (lo σ assign).asInt (hi σ assign).asInt
            (fun k => (cond k σ assign).asBool) (fun k => item k σ assign)
            (default σ assign)) := by
  apply val.congr
  intro σ assign hok hm fit
  exact (evalFold_guarded kind (lower σ assign hok hm fit) (upper σ assign hok hm fit)
      (fun k => (cond k σ assign).asBool) (fun k => item k σ assign) (default σ assign)
      (scalarDefault σ assign hok hm fit)).symm

private def PickRefines (ir : Ir) (st : LState × Smt.Enc) (s : Srt)
    : List (Tm × Val) → List (Denotation × Denotation) → Prop
  | [], [] => True
  | (c, a) :: ps, (x, y) :: ds =>
      AtomRefines ir st true c x ∧ ShapedValue ir st s a y ∧ PickRefines ir st s ps ds
  | _, _ => False

private theorem PickRefines.mono {ir : Ir} {st out : LState × Smt.Enc} {s : Srt}
    {ps : List (Tm × Val)} {ds : List (Denotation × Denotation)}
    (h : PickRefines ir st s ps ds) (he : LoweringExtension ir st out)
    : PickRefines ir out s ps ds := by
  induction ps generalizing ds with
  | nil => cases ds <;> exact h
  | cons p ps ih =>
      cases ds with
      | nil => cases p; exact h
      | cons d ds =>
          rcases p with ⟨_, _⟩
          rcases d with ⟨_, _⟩
          exact ⟨h.1.mono he, h.2.1.mono he, ih h.2.2⟩

private theorem PickRefines.append {ir : Ir} {st : LState × Smt.Enc} {s : Srt}
    {ps qs : List (Tm × Val)} {ds es : List (Denotation × Denotation)}
    (hp : PickRefines ir st s ps ds) (hq : PickRefines ir st s qs es)
    : PickRefines ir st s (ps ++ qs) (ds ++ es) := by
  induction ps generalizing ds with
  | nil =>
      cases ds
      · exact hq
      · exact hp.elim
  | cons p ps ih =>
      rcases p with ⟨c, v⟩
      cases ds with
      | nil => exact hp.elim
      | cons d ds =>
          rcases d with ⟨x, y⟩
          exact ⟨hp.1, hp.2.1, ih hp.2.2⟩

private theorem PickRefines.reverse {ir : Ir} {st : LState × Smt.Enc} {s : Srt}
    {ps : List (Tm × Val)} {ds : List (Denotation × Denotation)}
    (h : PickRefines ir st s ps ds)
    : PickRefines ir st s ps.reverse ds.reverse := by
  induction ps generalizing ds with
  | nil =>
      cases ds
      · trivial
      · exact h.elim
  | cons p ps ih =>
      rcases p with ⟨c, v⟩
      cases ds with
      | nil => exact h.elim
      | cons d ds =>
          rcases d with ⟨x, y⟩
          rw [List.reverse_cons, List.reverse_cons]
          exact (ih h.2.2).append ⟨h.1, h.2.1, trivial⟩

private def pickStep (p : Tm × Val) (tail : Val) : LM (ForInStep Val) :=
  ForInStep.yield <$> iteVal p.1 p.2 tail

private theorem applyPicks_loop {ir : Ir} {ls : LState} {enc : Smt.Enc} {s : Srt}
    (inv : TypedFrame ir frameStart (ls, enc)) {fallback : Val} {val : Denotation}
    (base : ShapedValue ir (ls, enc) s fallback val)
    {picks : List (Tm × Val)} {data : List (Denotation × Denotation)}
    (h : PickRefines ir (ls, enc) s picks data)
    : let r := runLower (forIn picks fallback pickStep) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
          (fun σ assign =>
            data.foldl
              (fun v (test, rhs) =>
                if (test σ assign).asBool then rhs σ assign else v) (val σ assign)) := by
  induction picks generalizing ls enc fallback val data with
  | nil =>
      cases data
      · simp only [List.forIn_nil, runLower_pure, List.foldl_nil]
        exact ⟨inv, .refl _ _, base⟩
      · exact h.elim
  | cons p picks ih =>
      rcases p with ⟨cond, rhs⟩
      cases data with
      | nil => exact h.elim
      | cons d data =>
          rcases d with ⟨test, value⟩
          let r := runLower (iteVal cond rhs fallback) ir ls enc
          obtain ⟨out, step, first⟩ := iteVal_framed inv h.1 h.2.1 base
          have more := ih out first (h.2.2.mono step)
          simp only [List.forIn_cons, pickStep, runLower_bind, runLower_map, List.foldl_cons]
          exact ⟨more.1, step.trans more.2.1, more.2.2⟩

private theorem applyPicks_refines {ir : Ir} {ls : LState} {enc : Smt.Enc} {s : Srt}
    (inv : TypedFrame ir frameStart (ls, enc)) {fallback : Val} {val : Denotation}
    (base : ShapedValue ir (ls, enc) s fallback val)
    {picks : Array (Tm × Val)} {data : List (Denotation × Denotation)}
    (h : PickRefines ir (ls, enc) s picks.toList data)
    : let r := runLower (forIn picks.reverse fallback pickStep) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
          (fun σ assign =>
            winningPick
              (data.map fun (test, rhs) => ((test σ assign).asBool, rhs σ assign))
              (val σ assign)) := by
  rw [← Array.forIn_toList, Array.toList_reverse]
  obtain ⟨out, step, value⟩ := applyPicks_loop inv base h.reverse
  refine ⟨out, step, value.congr ?_⟩
  intro σ assign _ _ _
  rw [← winningPick_reverse, ← List.map_reverse, List.foldl_map]

private def numericFold (isMax : Bool) (x v : Int) : Int :=
  if isMax then max x v else x + v

private def numericStep (isMax : Bool) (guard : Int → LM Tm) (value : Int → LM Val)
    (k : Int) (acc : Tm)
    : LM Tm := do
  let g ← guard k
  if g == .bool false then return acc
  let .s v ← value k | return acc
  if isMax then
    Smt.iteT g (← Smt.maxT acc v) acc
  else
    Smt.addT acc (← Smt.iteT g v (.int 0))

private theorem numericStep_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {guard : Int → LM Tm} {value : Int → LM Val}
    {test old val : Denotation} {acc : Tm} {k : Int}
    (ha : AtomRefines ir (ls, enc) false acc old)
    (hg
      : let r := runLower (guard k) ir ls enc
        r.2.unsupported = none
        → TypedFrame ir frameStart (r.1.2, r.2)
          ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
          ∧ AtomRefines ir (r.1.2, r.2) true r.1.1 test)
    (hv : ScalarValRefines ir (TypedFrame ir frameStart) false (value k) val)
    (flagV : FlagMonotone (value k)) (isMax : Bool)
    (ok : (runLower (numericStep isMax guard value k acc) ir ls enc).2.unsupported = none)
    : let r := runLower (numericStep isMax guard value k acc) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ AtomRefines ir (r.1.2, r.2) false r.1.1
          (fun σ assign =>
            .int
              (if (test σ assign).asBool then
                  numericFold isMax (old σ assign).asInt (val σ assign).asInt
                else
                  (old σ assign).asInt)) := by
  let g := runLower (guard k) ir ls enc
  let v := runLower (value k) ir g.1.2 g.2
  let fin : Tm → Tm → LM Tm := fun c a => if isMax then
    do Smt.iteT c (← Smt.maxT acc a) acc
    else do Smt.addT acc (← Smt.iteT c a (.int 0))
  have flagF (c a : Tm) : FlagMonotone (fin c a) := by
    cases isMax
    · exact FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.iteT _ _ _)) fun _ =>
        FlagMonotone.lift (KeepsFlag.addT _ _)
    · exact FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.maxT _ _)) fun _ =>
        FlagMonotone.lift (KeepsFlag.iteT _ _ _)
  have eq : runLower (numericStep isMax guard value k acc) ir ls enc =
      if g.1.1 == .bool false then ((acc, g.1.2), g.2)
      else match v.1.1 with
        | .s a => runLower (fin g.1.1 a) ir v.1.2 v.2
        | .a _ => ((acc, v.1.2), v.2) := by
    unfold numericStep
    rw [runLower_bind]
    change runLower (if g.1.1 == .bool false then (pure acc : LM Tm)
      else do
        let .s t ← value k | return acc
        if isMax then Smt.iteT g.1.1 (← Smt.maxT acc t) acc
        else Smt.addT acc (← Smt.iteT g.1.1 t (.int 0))) ir g.1.2 g.2 = _
    rw [runLower_ite]
    apply ite_congr rfl
    · intro _
      rfl
    · intro _
      rw [runLower_bind]
      change runLower (match v.1.1 with
        | .s a => fin g.1.1 a
        | _ => pure acc) ir v.1.2 v.2 = _
      cases v.1.1 <;> rfl
  dsimp only
  rw [eq] at ok ⊢
  by_cases zero : (g.1.1 == .bool false) = true
  · have lit := beq_iff_eq.mp zero
    rw [ite_eq_left zero] at ok ⊢
    obtain ⟨mid, step, testRef⟩ := hg ok
    have a := ha.mono step
    refine ⟨mid, step, a.congr ?_⟩
    intro σ assign hok hm fit
    have ht := testRef.value_eq σ assign hok hm fit
    change ofSmt (g.1.1.eval σ) = test σ assign at ht
    rw [lit] at ht
    rw [← ht]
    have sort := a.sort.eval_int mid.wf hm
    have h := a.value_eq σ assign hok hm fit
    rw [sort] at h
    rw [← h]
    rfl
  · rw [ite_eq_right zero] at ok ⊢
    have hval : v.2.unsupported = none := by
      cases eqv : v.1.1 with
      | a _ => simpa [eqv] using ok
      | s a => exact flagF _ _ ir v.1.2 v.2 (by simpa [eqv] using ok)
    have htest := flagV ir g.1.2 g.2 hval
    obtain ⟨mid, e₁, gt⟩ := hg htest
    obtain ⟨known, e₂, t, vt, elem⟩ := hv g.1.2 g.2 mid hval
    have vv : v.1.1 = .s t := vt
    rw [vv]
    have ⟨out, e₃, result⟩ := foldNumericUpdate known (gt.mono e₂) (ha.mono (e₁.trans e₂)) elem isMax
    exact ⟨out, e₁.trans (e₂.trans e₃), result⟩

private theorem numericStep_flag {guard : Int → LM Tm} {value : Int → LM Val}
    (hg : ∀ k, FlagMonotone (guard k)) (hv : ∀ k, FlagMonotone (value k))
    (isMax : Bool) (k : Int) (acc : Tm)
    : FlagMonotone (numericStep isMax guard value k acc) := by
  unfold numericStep
  repeat' first
    | with_reducible apply hg
    | with_reducible apply hv
    | lower_flag_step

private theorem numericLoop_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {guard : Int → LM Tm} {value : Int → LM Val} {test val : Int → Denotation} {acc : Tm}
    {old : Denotation} (guardFlag : ∀ k, FlagMonotone (guard k))
    (valueFlag : ∀ k, FlagMonotone (value k)) (isMax : Bool) (indices : List Int)
    (guards
      : ∀ k ∈ indices,
          ScalarRefines ir (TypedFrame ir frameStart) true (guard k) (test k))
    (values
      : ∀ k ∈ indices,
          ScalarValRefines ir (TypedFrame ir frameStart) false (value k) (val k))
    (inv : TypedFrame ir frameStart (ls, enc))
    (base : AtomRefines ir (ls, enc) false acc old)
    (ok
      : (runLower (indices.foldlM (fun acc k => numericStep isMax guard value k acc) acc)
          ir ls enc).2.unsupported
        = none)
    : let r :=
        runLower (indices.foldlM (fun acc k => numericStep isMax guard value k acc) acc)
          ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ AtomRefines ir (r.1.2, r.2) false r.1.1
          (fun σ assign =>
            .int
              (indices.foldl
                (fun a k =>
                  if (test k σ assign).asBool then
                    numericFold isMax a (val k σ assign).asInt
                  else
                    a)
                (old σ assign).asInt)) := by
  have flag (ks : List Int) (a : Tm) :
      FlagMonotone (ks.foldlM (fun acc k => numericStep isMax guard value k acc) a) := by
    induction ks generalizing a with
    | nil => exact FlagMonotone.pure _
    | cons k ks ih =>
        exact FlagMonotone.bind (numericStep_flag guardFlag valueFlag isMax k a) ih
  induction indices generalizing ls enc acc old with
  | nil =>
      dsimp only [List.foldlM_nil]
      refine ⟨inv, .refl _ _, base.congr ?_⟩
      intro σ assign hok hm fit
      have h := base.value_eq σ assign hok hm fit
      have hs := base.sort.eval_int inv.wf hm
      rw [hs] at h
      change old σ assign = .int (old σ assign).asInt
      rw [← h]
      rfl
  | cons k ks ih =>
      dsimp only
      rw [List.foldlM_cons, runLower_bind] at ok ⊢
      let mid := runLower (numericStep isMax guard value k acc) ir ls enc
      have hm := flag ks mid.1.1 ir mid.1.2 mid.2 ok
      obtain ⟨st, step, atom⟩ := numericStep_refines base
        (guards k List.mem_cons_self ls enc inv) (values k List.mem_cons_self) (valueFlag k) isMax hm
      obtain ⟨out, rest, val⟩ := ih (fun j hj => guards j (List.mem_cons_of_mem _ hj))
        (fun j hj => values j (List.mem_cons_of_mem _ hj)) st atom ok
      exact ⟨out, step.trans rest, val⟩

private def advanceStep (f av : Nat) (env : BEnv) (node : Node) (top : Int) (offset : Nat)
    (_ : Unit)
    : LM (ForInStep Unit) := do
  let k := top + 1 + offset
  let v ← Fuel.scanStep f env node (.int k) (← Fuel.scanValue f av env node (k - 1))
  modify fun s => insertCell s av k v
  setTop av k
  return .yield ()

private theorem advanceStep_flag (f av : Nat) (env : BEnv) (node : Node) (top : Int)
    (offset : Nat) (u : Unit)
    : FlagMonotone (advanceStep f av env node top offset u) := by
  unfold advanceStep
  repeat' first
    | with_reducible apply (fuelFlags f).scanValue
    | with_reducible apply (fuelFlags f).scanStep
    | lower_flag_step

private theorem advanceStep_run {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (f av : Nat) (env : BEnv) (node : Node) (top : Int) (offset : Nat) (u : Unit)
    : let k := top + 1 + (offset : Int)
      let a := runLower (Fuel.scanValue f av env node (k - 1)) ir ls enc
      let b := runLower (Fuel.scanStep f env node (.int k) a.1.1) ir a.1.2 a.2
      runLower (advanceStep f av env node top offset u) ir ls enc
      = ((.yield (), updateTop (insertCell b.1.2 av k b.1.1) av k), b.2) := by
  simp only [advanceStep, runLower_bind, runLower_modify, runLower_setTop, runLower_pure]

private theorem advanceStep_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {f av id : Nat} {key : Array Tm}
    (desc : ls.avs[av]? = some (.node id key)) (start : Int) (offset : Nat) (u : Unit)
    (havePrev
      : let k := start + 1 + (offset : Int)
        let a :=
          runLower
            (Fuel.scanValue f av (bindEnv ir.nodes[id]!.bvs key) ir.nodes[id]! (k - 1)) ir
            ls enc
        a.2.unsupported = none
        → LoweringInvariant ir (a.1.2, a.2) ∧ LoweringExtension ir (ls, enc) (a.1.2, a.2))
    (haveStep
      : let k := start + 1 + (offset : Int)
        let a :=
          runLower
            (Fuel.scanValue f av (bindEnv ir.nodes[id]!.bvs key) ir.nodes[id]! (k - 1)) ir
            ls enc
        let b :=
          runLower
            (Fuel.scanStep f (bindEnv ir.nodes[id]!.bvs key) ir.nodes[id]! (.int k) a.1.1)
            ir a.1.2 a.2
        LoweringInvariant ir (a.1.2, a.2)
        → b.2.unsupported = none
        → ∃ s, CellResult ir av k s (a.1.2, a.2) b)
    (covered : start + (offset : Int) ≤ ls.scans.getD av 0)
    (supported
      : (runLower
          (advanceStep f av (bindEnv ir.nodes[id]!.bvs key) ir.nodes[id]! start offset u)
          ir ls enc).2.unsupported
        = none)
    : let out :=
        runLower
          (advanceStep f av (bindEnv ir.nodes[id]!.bvs key) ir.nodes[id]! start offset u)
          ir ls enc
      LoweringInvariant ir (out.1.2, out.2)
      ∧ LoweringExtension ir (ls, enc) (out.1.2, out.2)
      ∧ start + 1 + (offset : Int) ≤ out.1.2.scans.getD av 0 := by
  let k := start + 1 + (offset : Int)
  let a := runLower (Fuel.scanValue f av (bindEnv ir.nodes[id]!.bvs key)
    ir.nodes[id]! (k - 1)) ir ls enc
  let b := runLower (Fuel.scanStep f (bindEnv ir.nodes[id]!.bvs key) ir.nodes[id]!
    (.int k) a.1.1) ir a.1.2 a.2
  have ok : b.2.unsupported = none := by
    rw [advanceStep_run] at supported
    exact supported
  have ap := (fuelFlags f).scanStep (bindEnv ir.nodes[id]!.bvs key) ir.nodes[id]!
    (.int k) a.1.1 ir a.1.2 a.2 ok
  obtain ⟨mid, step⟩ := havePrev ap
  obtain ⟨s, both, more, value⟩ := haveStep mid ok
  have progress := (step.trans more).scans av
  have next : k ≤ b.1.2.scans.getD av 0 + 1 := by
    change ls.scans.getD av 0 ≤ b.1.2.scans.getD av 0 at progress
    dsimp only [k]
    omega
  have old := (Array.getElem?_eq_some_iff.mp desc).1
  have hl := step.avs.2 av old
  have ha := Nat.lt_of_lt_of_le old step.avs.1
  have hb := (more.avs.2 av ha).trans (hl.trans desc)
  have vv := value.congr (y := fun σ assign => (evalAV ir b.1.2 σ assign av).apply k)
    (fun σ assign _ _ _ =>
      congrArg (·.apply k) (evalAV_extends more.avs.2 ha (ir := ir) (σ := σ) (assign := assign)).symm)
  have ⟨final, ext⟩ := installScanSuccessor both hb next vv
  dsimp only
  rw [advanceStep_run]
  refine ⟨final, step.trans (more.trans ext), ?_⟩
  change k ≤ (updateTop (insertCell b.1.2 av k b.1.1) av k).scans.getD av 0
  simp only [updateTop, Std.HashMap.getD_insert, beq_self_eq_true, ↓reduceIte]
  omega

private theorem rangePoints (n : Nat)
    : List.range' ([:n] : Std.Legacy.Range).start ([:n] : Std.Legacy.Range).size
        ([:n] : Std.Legacy.Range).step
      = List.range n := by
  simp [Std.Legacy.Range.size, List.range_eq_range']

private def foldBoundedLogic (all : Bool) (lo hi : Tm) (cond : Int → LM Tm)
    (first top : Int) (s : Srt)
    : LM Val := do
  let count := if top < first then 0 else top - first + 1
  if count > SPLIT_LIMIT then
    Smt.unsupported s!"a fold over [{first}, {top}]"
    defaultVal s
  else
    foldLogicExec all lo hi cond (interval first top)

private def mapForStep {α β : Type} (f : α → β) : ForInStep α → ForInStep β
  | .done a => .done (f a)
  | .yield a => .yield (f a)

private theorem forIn_project {α β γ δ : Type} (xs : List α) (init : β) (project : β → γ)
    (wide : α → β → LM (ForInStep β)) (small : α → γ → LM (ForInStep γ))
    (step : ∀ i st, mapForStep project <$> wide i st = small i (project st))
    (finish : γ → LM δ)
    : (forIn xs init wide >>= fun b => finish (project b))
      = forIn xs (project init) small >>= finish := by
  induction xs generalizing init with
  | nil => simp
  | cons a xs ih =>
      rw [List.forIn_cons, List.forIn_cons, bind_assoc, bind_assoc, ← step, ← bind_pure_comp, bind_assoc]
      congr 1
      funext r
      rw [pure_bind]
      cases r with
      | done b => simp [mapForStep]
      | yield b => exact ih b

private abbrev FoldLoopState := Tm × Array Tm × Array (Tm × Val) × Option Val × Option Val

private def logicProjection (s : FoldLoopState) : Option Val × Array Tm :=
  (s.2.2.2.2, s.2.1)

private def foldLogicWide (all : Bool) (lo hi : Tm) (cond : Int → LM Tm)
    (k : Int) (s : FoldLoopState)
    : LM (ForInStep FoldLoopState) := do
  let g ← foldGate lo hi k
  if g == .bool false then return .yield s
  let gc ← foldCondition all g (cond k)
  if gc == .bool (!all) then return .done (s.1, s.2.1, s.2.2.1, s.2.2.2.1, some (.s gc))
  return .yield (s.1, s.2.1.push gc, s.2.2.1, s.2.2.2.1, s.2.2.2.2)

private theorem foldLogicWide_project (all : Bool) (lo hi : Tm) (cond : Int → LM Tm)
    (k : Int) (s : FoldLoopState)
    : mapForStep logicProjection <$> foldLogicWide all lo hi cond k s
      = foldLogicStep all lo hi cond k (logicProjection s) := by
  unfold foldLogicWide foldLogicStep
  rw [map_bind]
  congr 1
  funext g
  by_cases zero : (g == .bool false) = true
  · simp [zero, mapForStep]
  · rw [ite_eq_right zero, ite_eq_right zero, map_bind]
    congr 1
    funext c
    by_cases hit : (c == .bool (!all)) = true
    · rw [ite_eq_left hit, ite_eq_left hit]; rfl
    · rw [ite_eq_right hit, ite_eq_right hit]; rfl

private theorem foldBoundedLogic_flag (all : Bool) (lo hi : Tm) {cond : Int → LM Tm}
    (hc : ∀ k, FlagMonotone (cond k)) (first top : Int) (s : Srt)
    : FlagMonotone (foldBoundedLogic all lo hi cond first top s) := by
  unfold foldBoundedLogic foldLogicExec
  repeat' first
    | with_reducible apply FlagMonotone.defaultVal
    | with_reducible apply foldLogicStep_flag all lo hi hc
    | lower_flag_step

section

attribute [local irreducible] runLower

private def finishLogic (all : Bool) (p : Option Val × Array Tm) : LM Val :=
  match p.1 with
  | some v => pure v
  | none => do return .s (← if all then Smt.andL p.2.toList else Smt.orL p.2.toList)

private theorem foldLogicWide_exec (all : Bool) (lo hi : Tm) (cond : Int → LM Tm)
    (first top : Int)
    : (do
        let n := if top < first then 0 else top - first + 1
        let w : FoldLoopState ←
          forIn [:n.toNat] (.int 0, #[], #[], none, none)
            (fun off s => foldLogicWide all lo hi cond (first + Int.ofNat off) s)
        finishLogic all (logicProjection w))
      = foldLogicExec all lo hi cond (interval first top) := by
  have size : (if top < first then 0 else top - first + 1).toNat = (top - first + 1).toNat := by
    split <;> omega
  dsimp only
  rw [size, Std.Legacy.Range.forIn_eq_forIn_range', rangePoints]
  unfold foldLogicExec interval
  rw [List.forIn_map]
  have h := forIn_project ((List.range (top - first + 1).toNat).map fun (off : Nat) => first + (off : Int))
    ((.int 0, #[], #[], none, none) : FoldLoopState)
    logicProjection (foldLogicWide all lo hi cond) (foldLogicStep all lo hi cond)
    (foldLogicWide_project all lo hi cond) (finishLogic all)
  rw [List.forIn_map, List.forIn_map] at h
  exact h

private def boolFoldRanges (all : Bool) (lo hi : Tm) (cond : Int → LM Tm) (s : Srt)
    : LM Val := do
  let (some first, _) ← Smt.range lo
  | do
    Smt.unsupported "a fold with an unbounded lower bound"
    defaultVal s
  let (_, some top) ← Smt.range hi
  | do
    Smt.unsupported "a fold with an unbounded upper bound"
    defaultVal s
  foldBoundedLogic all lo hi cond first top s

private def boolFoldPrelude (f : Nat) (env : BEnv) (node : Node) (all : Bool)
    : LM Val := do
  let lo ← normScalar (Fuel.lowerS f env node.args[1]!)
  let hi ← normScalar (Fuel.lowerS f env node.args[2]!)
  let cond :=
    fun k =>
      normScalar
        (Fuel.lowerS f (env.insert (bvarId node.args[0]!) (.int k)) node.args[3]!)
  boolFoldRanges all lo hi cond node.srt

private theorem bindLM_congr {α β : Type} (m : LM α) {f g : α → LM β} (h : ∀ a, f a = g a)
    : m >>= f = m >>= g :=
  congrArg (fun k => m >>= k) (funext h)

set_option maxHeartbeats 600000 in
private theorem lowerFold_bool_exec (f : Nat) (env : BEnv) (node : Node) (all : Bool)
    : Fuel.lowerFold (f + 1) env node (if all then .all else .any)
      = boolFoldPrelude f env node all := by
  let tail (lo hi : Tm) (first top : Int) : LM Val := do
    let cond := fun k => normScalar (Fuel.lowerS f (env.insert (bvarId node.args[0]!) (.int k)) node.args[3]!)
    let count := if top < first then 0 else top - first + 1
    if count > SPLIT_LIMIT then
      Smt.unsupported s!"a fold over [{first}, {top}]"
      defaultVal node.srt
    else
      let wide : FoldLoopState ← forIn [:count.toNat] (.int 0, #[], #[], none, none)
        (fun off s => foldLogicWide all lo hi cond (first + Int.ofNat off) s)
      finishLogic all (logicProjection wide)
  have tail_eq (lo hi : Tm) (first top : Int) :
      tail lo hi first top =
        foldBoundedLogic all lo hi
          (fun k => normScalar (Fuel.lowerS f (env.insert (bvarId node.args[0]!) (.int k)) node.args[3]!))
          first top node.srt := by
    unfold tail foldBoundedLogic
    dsimp only
    by_cases large : (if top < first then 0 else top - first + 1) > SPLIT_LIMIT
    · rw [ite_eq_left large, ite_eq_left large]
    · rw [ite_eq_right large, ite_eq_right large]
      exact foldLogicWide_exec _ _ _ _ _ _
  let pre : LM Val := do
    let lo ← normScalar (Fuel.lowerS f env node.args[1]!)
    let hi ← normScalar (Fuel.lowerS f env node.args[2]!)
    let (some first, _) ← Smt.range lo
      | do
        Smt.unsupported "a fold with an unbounded lower bound"
        defaultVal node.srt
    let (_, some top) ← Smt.range hi
      | do
        Smt.unsupported "a fold with an unbounded upper bound"
        defaultVal node.srt
    tail lo hi first top
  have result : pre = boolFoldPrelude f env node all := by
    simp only [pre, boolFoldPrelude, boolFoldRanges, tail_eq]
  rw [← result]
  have anyMax : (FoldKind.any == .max) = false := rfl
  have anySum : (FoldKind.any == .sum) = false := rfl
  have anyLast : (FoldKind.any == .last) = false := rfl
  have anyAll : (FoldKind.any == .all) = false := rfl
  have allMax : (FoldKind.all == .max) = false := rfl
  have allSum : (FoldKind.all == .sum) = false := rfl
  have allLast : (FoldKind.all == .last) = false := rfl
  cases all <;>
    simp only [Bool.false_eq_true, ↓reduceIte, Fuel.lowerFold.eq_1, anyMax, anySum, anyLast,
      anyAll, allMax, allSum, allLast, Bool.false_and, Bool.false_or, beq_self_eq_true,
      pre, normScalar, bind_assoc, pure_bind, tail, foldLogicWide, foldGate, foldCondition,
      finishLogic, logicProjection, Bool.not_false, Bool.not_true]
  all_goals
    refine bindLM_congr (Fuel.lowerS f env node.args[1]!) ?_
    intro a
    refine bindLM_congr (liftM (Smt.norm a)) ?_
    intro l
    refine bindLM_congr (Fuel.lowerS f env node.args[2]!) ?_
    intro b
    refine bindLM_congr (liftM (Smt.norm b)) ?_
    intro h
    refine bindLM_congr (liftM (Smt.range l)) ?_
    intro p
    rcases p with ⟨lo, u⟩
    cases lo
    · rfl
    · refine bindLM_congr (liftM (Smt.range h)) ?_
      intro q
      rcases q with ⟨l, hi⟩
      cases hi
      · rfl
      · apply ite_congr rfl (fun _ => rfl)
        intro _
        congr 1
        funext p
        cases p.2.2.2.2 <;> rfl

private theorem foldBoundedLogic_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {all : Bool} {lo hi : Tm} {x y : Denotation} {cond : Int → LM Tm}
    {tests : Int → Denotation} (first top : Int) (s : Srt)
    (inv : TypedFrame ir frameStart (ls, enc))
    (lower : AtomRefines ir (ls, enc) false lo x)
    (upper : AtomRefines ir (ls, enc) false hi y)
    (lhs
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ enc.cmds
          → InputsFit ir ls σ assign
          → first ≤ (x σ assign).asInt)
    (rhs
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ enc.cmds
          → InputsFit ir ls σ assign
          → (y σ assign).asInt ≤ top)
    (condFlag : ∀ k, FlagMonotone (cond k))
    (pred : ∀ k, ScalarRefines ir (TypedFrame ir frameStart) true (cond k) (tests k))
    (ok
      : (runLower (foldBoundedLogic all lo hi cond first top s) ir ls enc).2.unsupported
        = none)
    : let r := runLower (foldBoundedLogic all lo hi cond first top s) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValRefines ir (r.1.2, r.2) .bool r.1.1
          (fun σ assign =>
            evalFold (if all then .all else .any) (x σ assign).asInt (y σ assign).asInt
              (fun k => (tests k σ assign).asBool) (fun _ => .int 0) (.int 0)) := by
  let indices := interval first top
  dsimp only
  unfold foldBoundedLogic at ok ⊢
  dsimp only at ok ⊢
  by_cases large : (if top < first then 0 else top - first + 1) > SPLIT_LIMIT
  · rw [ite_eq_left large, runLower_bind, runLower_lift] at ok
    exact (unsupported_ne_none _ enc ((FlagMonotone.defaultVal s) ir ls _ ok)).elim
  · rw [ite_eq_right large] at ok ⊢
    obtain ⟨step, ext, value⟩ := foldLogicExec_refines_of_loop
      (x := x) (y := y) (tests := tests) indices
      (foldLogicLoop_refines (all := all) indices inv lower upper condFlag pred) ok
    refine ⟨step, ext, value.congr ?_⟩
    intro σ assign hok hm fit
    have a := lhs σ assign hok (ext.script.models hm) (ext.restrict σ assign fit)
    have b := rhs σ assign hok (ext.script.models hm) (ext.restrict σ assign fit)
    have h := evalFold_guarded (if all then .all else .any)
      a b (fun k => (tests k σ assign).asBool) (fun _ => .int 0) (.int 0) (fun _ => ⟨0, rfl⟩)
    rw [h]
    cases all <;> simp [logicResult, foldList, foldTestDenotes, foldTest, IrVal.asBool,
      List.all_map, List.any_map, Function.comp_def, indices]

private theorem boolFoldRanges_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {all : Bool} {lo hi : Tm} {x y : Denotation} {cond : Int → LM Tm}
    {tests : Int → Denotation} (s : Srt) (inv : TypedFrame ir frameStart (ls, enc))
    (lower : AtomRefines ir (ls, enc) false lo x)
    (upper : AtomRefines ir (ls, enc) false hi y) (condFlag : ∀ k, FlagMonotone (cond k))
    (pred : ∀ k, ScalarRefines ir (TypedFrame ir frameStart) true (cond k) (tests k))
    (ok : (runLower (boolFoldRanges all lo hi cond s) ir ls enc).2.unsupported = none)
    : let r := runLower (boolFoldRanges all lo hi cond s) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValRefines ir (r.1.2, r.2) .bool r.1.1
          (fun σ assign =>
            evalFold (if all then .all else .any) (x σ assign).asInt (y σ assign).asInt
              (fun k => (tests k σ assign).asBool) (fun _ => .int 0) (.int 0)) := by
  dsimp only
  unfold boolFoldRanges at ok ⊢
  simp only [runLower_bind, runLower_lift] at ok ⊢
  have hlo := Smt.range_spec inv.wf lower.sort
  generalize he : (Smt.range lo).run enc = loR at hlo ok ⊢
  rcases loR with ⟨⟨first, _⟩, encLo⟩
  cases first with
  | none =>
      simp only [runLower_bind, runLower_lift] at ok
      exact (unsupported_ne_none _ encLo ((FlagMonotone.defaultVal s) ir ls _ ok)).elim
  | some l =>
      simp only [runLower_bind, runLower_lift] at ok ⊢
      have mid := inv.extendSmt hlo.stable.wf hlo.stable.extension
      have elo := LoweringExtension.ofSmt inv.input hlo.stable.conservative
      have hi' := upper.mono elo
      have hhi := Smt.range_spec mid.wf hi'.sort
      generalize he' : (Smt.range hi).run encLo = hiR at hhi ok ⊢
      rcases hiR with ⟨⟨_, top⟩, encHi⟩
      cases top with
      | none =>
          simp only [runLower_bind, runLower_lift] at ok
          exact (unsupported_ne_none _ encHi ((FlagMonotone.defaultVal s) ir ls _ ok)).elim
      | some h =>
          have ehi := LoweringExtension.ofSmt mid.input hhi.stable.conservative
          have pre := elo.trans ehi
          have after := mid.extendSmt hhi.stable.wf hhi.stable.extension
          have lb := foldLowerBound inv lower (first := l) (by rw [he])
          have ub := foldUpperBound mid hi' (top := h) (by rw [he'])
          obtain ⟨out, step, value⟩ := foldBoundedLogic_refines (all := all) l h s after
            (lower.mono pre) (upper.mono pre)
            (fun σ assign hok hm fit => lb σ assign hok (pre.script.models hm) (pre.restrict σ assign fit))
            (fun σ assign hok hm fit => ub σ assign hok (ehi.script.models hm) (ehi.restrict σ assign fit))
            condFlag pred ok
          exact ⟨out, pre.trans step, value⟩

private theorem boolFoldRanges_flag (all : Bool) (lo hi : Tm) (cond : Int → LM Tm)
    (condFlag : ∀ k, FlagMonotone (cond k)) (s : Srt)
    : FlagMonotone (boolFoldRanges all lo hi cond s) := by
  unfold boolFoldRanges
  refine FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.range lo)) fun rlo => ?_
  rcases rlo with ⟨loB, _⟩
  cases loB with
  | none =>
      exact FlagMonotone.bind (FlagMonotone.unsupported _) fun _ => FlagMonotone.defaultVal _
  | some l =>
      refine FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.range hi)) fun rhi => ?_
      rcases rhi with ⟨_, hiB⟩
      cases hiB with
      | none =>
          exact FlagMonotone.bind (FlagMonotone.unsupported _) fun _ => FlagMonotone.defaultVal _
      | some h => exact foldBoundedLogic_flag all lo hi condFlag l h s

private theorem lowerFold_bool_refines {ir : Ir} {f : Nat} {env : BEnv} {node : Node}
    {x y : Denotation} {tests : Int → Denotation} (all : Bool)
    (lower
      : ScalarRefines ir (TypedFrame ir frameStart) false
          (Fuel.lowerS f env node.args[1]!) x)
    (upper
      : ScalarRefines ir (TypedFrame ir frameStart) false
          (Fuel.lowerS f env node.args[2]!) y)
    (pred
      : ∀ k,
          ScalarRefines ir (TypedFrame ir frameStart) true
            (Fuel.lowerS f (env.insert (bvarId node.args[0]!) (.int k))
              node.args[3]!) (tests k))
    : ValueRefines ir (TypedFrame ir frameStart) .bool
        (Fuel.lowerFold (f + 1) env node (if all then .all else .any))
        (fun σ assign =>
          evalFold (if all then .all else .any) (x σ assign).asInt (y σ assign).asInt
            (fun k => (tests k σ assign).asBool) (fun _ => .int 0) (.int 0)) := by
  rw [lowerFold_bool_exec]
  intro ls enc inv
  let lo := runLower (normScalar (Fuel.lowerS f env node.args[1]!)) ir ls enc
  let hi := runLower (normScalar (Fuel.lowerS f env node.args[2]!)) ir lo.1.2 lo.2
  let cond := fun k => normScalar
    (Fuel.lowerS f (env.insert (bvarId node.args[0]!) (.int k)) node.args[3]!)
  let r := runLower (boolFoldRanges all lo.1.1 hi.1.1 cond node.srt) ir hi.1.2 hi.2
  have hr : runLower (boolFoldPrelude f env node all) ir ls enc = r := by
    simp only [boolFoldPrelude, runLower_bind, r, hi, lo, cond]
  dsimp only
  rw [hr]
  intro ok
  have cf (k : Int) : FlagMonotone (cond k) := normScalar_flag ((fuelFlags f).lowerS _ _)
  have hu := boolFoldRanges_flag all lo.1.1 hi.1.1 cond cf node.srt ir hi.1.2 hi.2 ok
  have hl := normScalar_flag ((fuelFlags f).lowerS env node.args[2]!) ir lo.1.2 lo.2 hu
  obtain ⟨mid, step, va⟩ := normScalar_typed lower ls enc inv hl
  obtain ⟨after, ext, vb⟩ := normScalar_typed upper lo.1.2 lo.2 mid hu
  obtain ⟨out, rest, value⟩ := boolFoldRanges_refines (all := all) node.srt after
    (va.mono ext) vb cf (fun k => normScalar_typed (pred k)) ok
  exact ⟨out, step.trans (ext.trans rest), value⟩

end

section

attribute [local irreducible] runLower

private def numericWideStep (isMax : Bool) (guard : Int → LM Tm) (value : Int → LM Val)
    (srt : Srt) (k : Int) (s : FoldLoopState)
    : LM (ForInStep FoldLoopState) := do
  let g ← guard k
  if g == .bool false then return .yield s
  match ← value k with
  | .a _ => return .done (s.1, s.2.1, s.2.2.1, s.2.2.2.1, some (← defaultVal srt))
  | .s v =>
      let a ←
        if isMax then
          Smt.iteT g (← Smt.maxT s.1 v) s.1
        else
          Smt.addT s.1 (← Smt.iteT g v (.int 0))
      return .yield (a, s.2)

private def GuardRefinesAt (frameStart : LState × Smt.Enc) (ir : Ir)
    (state : LState × Smt.Enc) (m : LM Tm) (test : Denotation)
    : Prop :=
  let r := runLower m ir state.1 state.2
  r.2.unsupported = none
  → TypedFrame ir frameStart (r.1.2, r.2)
    ∧ LoweringExtension ir state (r.1.2, r.2)
    ∧ AtomRefines ir (r.1.2, r.2) true r.1.1 test

private theorem runLower_numericWideStep {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {isMax : Bool} {guard : Int → LM Tm} {value : Int → LM Val} {test val : Denotation}
    {srt : Srt} {k : Int} {s : FoldLoopState}
    (hg : GuardRefinesAt frameStart ir (ls, enc) (guard k) test)
    (hv : ScalarValRefines ir (TypedFrame ir frameStart) false (value k) val)
    (hvflag : FlagMonotone (value k))
    (ok
      : (runLower (numericWideStep isMax guard value srt k s) ir ls enc).2.unsupported
        = none)
    : let r := runLower (numericStep isMax guard value k s.1) ir ls enc
      runLower (numericWideStep isMax guard value srt k s) ir ls enc
      = ((.yield (r.1.1, s.2), r.1.2), r.2) := by
  let g := runLower (guard k) ir ls enc
  let v := runLower (value k) ir g.1.2 g.2
  let fin (a : Tm) : LM Tm := if isMax then
      do Smt.iteT g.1.1 (← Smt.maxT s.1 a) s.1
    else do Smt.addT s.1 (← Smt.iteT g.1.1 a (.int 0))
  have flagF (a : Tm) : FlagMonotone (fin a) := by
    cases isMax
    · exact FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.iteT _ _ _)) fun _ =>
        FlagMonotone.lift (KeepsFlag.addT _ _)
    · exact FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.maxT _ _)) fun _ =>
        FlagMonotone.lift (KeepsFlag.iteT _ _ _)
  let wide : LM (ForInStep FoldLoopState) :=
    if g.1.1 == .bool false then pure (.yield s) else do
      match ← value k with
      | .a _ => return .done (s.1, s.2.1, s.2.2.1, s.2.2.2.1, some (← defaultVal srt))
      | .s a => return .yield (← fin a, s.2)
  have hw : runLower (numericWideStep isMax guard value srt k s) ir ls enc =
      runLower wide ir g.1.2 g.2 := by
    cases isMax <;> simp only [numericWideStep, wide, g, fin, runLower_bind, Bool.false_eq_true, ↓reduceIte, bind_assoc]
  let narrow : LM Tm := if g.1.1 == .bool false then pure s.1 else do
    let .s a ← value k | return s.1
    fin a
  have hn : runLower (numericStep isMax guard value k s.1) ir ls enc =
      runLower narrow ir g.1.2 g.2 := by
    simp only [numericStep, narrow, g, fin, runLower_bind]
  dsimp only
  rw [hw] at ok ⊢
  rw [hn]
  by_cases zero : (g.1.1 == .bool false) = true
  · simp only [wide, narrow, zero, ↓reduceIte, runLower_pure]
  · simp only [wide, ite_eq_right zero, runLower_bind] at ok ⊢
    simp only [narrow, ite_eq_right zero, runLower_bind]
    have flag (u : Val) : FlagMonotone (match u with
      | .a _ => do return .done (s.1, s.2.1, s.2.2.1, s.2.2.2.1, some (← defaultVal srt))
      | .s a => do return .yield (← fin a, s.2) : LM (ForInStep FoldLoopState)) := by
      cases u
      · exact FlagMonotone.bind (flagF _) fun _ => FlagMonotone.pure _
      · exact FlagMonotone.bind (FlagMonotone.defaultVal srt) fun _ => FlagMonotone.pure _
    have hvok : v.2.unsupported = none := flag v.1.1 ir v.1.2 v.2 ok
    have hgok : g.2.unsupported = none := hvflag ir g.1.2 g.2 hvok
    obtain ⟨mid, _, _⟩ := hg hgok
    obtain ⟨_, _, a, eq, _⟩ := hv g.1.2 g.2 mid hvok
    simp only [eq, runLower_bind, runLower_pure]

private theorem numericWideStep_flag (isMax : Bool) {guard : Int → LM Tm}
    {value : Int → LM Val} (hg : ∀ k, FlagMonotone (guard k))
    (hv : ∀ k, FlagMonotone (value k)) (srt : Srt) (k : Int) (s : FoldLoopState)
    : FlagMonotone (numericWideStep isMax guard value srt k s) := by
  unfold numericWideStep
  apply FlagMonotone.bind (hg k)
  intro g
  apply FlagMonotone.ite _ _ _ (FlagMonotone.pure _)
  refine FlagMonotone.bind (hv k) fun a => ?_
  cases a with
  | a _ =>
      exact FlagMonotone.bind (FlagMonotone.defaultVal srt) fun _ => FlagMonotone.pure _
  | s v =>
      cases isMax
      · exact FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.iteT _ _ _)) fun _ =>
          FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.addT _ _)) fun _ => FlagMonotone.pure _
      · exact FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.maxT _ _)) fun _ =>
          FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.iteT _ _ _)) fun _ => FlagMonotone.pure _

private theorem numericWideLoop_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {origin : LState × Smt.Enc} {guard : Int → LM Tm} {value : Int → LM Val}
    {test val : Int → Denotation} {s : FoldLoopState} {old : Denotation} (isMax : Bool)
    (srt : Srt) (indices : List Int) (guardFlag : ∀ k, FlagMonotone (guard k))
    (valueFlag : ∀ k, FlagMonotone (value k))
    (guards
      : ∀ k ∈ indices,
          ∀ st,
            TypedFrame ir frameStart st
            → LoweringExtension ir origin st
            → GuardRefinesAt frameStart ir st (guard k) (test k))
    (values
      : ∀ k ∈ indices,
          ScalarValRefines ir (TypedFrame ir frameStart) false (value k) (val k))
    (inv : TypedFrame ir frameStart (ls, enc))
    (start : LoweringExtension ir origin (ls, enc))
    (base : AtomRefines ir (ls, enc) false s.1 old)
    (ok
      : (runLower (forIn indices s (numericWideStep isMax guard value srt)) ir ls
          enc).2.unsupported
        = none)
    : let r :=
        runLower (forIn indices s (numericWideStep isMax guard value srt)) ir ls enc
      r.1.1.2 = s.2
      ∧ TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ AtomRefines ir (r.1.2, r.2) false r.1.1.1
          (fun σ assign =>
            .int
              (indices.foldl
                (fun a k =>
                  if (test k σ assign).asBool then
                    numericFold isMax a (val k σ assign).asInt
                  else
                    a)
                (old σ assign).asInt)) := by
  induction indices generalizing ls enc s old with
  | nil =>
      dsimp only
      simp only [List.forIn_nil, runLower_pure, List.foldl_nil]
      refine ⟨trivial, inv, .refl _ _, base.congr ?_⟩
      intro σ assign hok hm fit
      have h := base.value_eq σ assign hok hm fit
      have hs := base.sort.eval_int inv.wf hm
      rw [hs] at h
      change old σ assign = .int (old σ assign).asInt
      rw [← h]
      rfl
  | cons k ks ih =>
      dsimp only
      rw [List.forIn_cons, runLower_bind] at ok ⊢
      dsimp only at ok ⊢
      let m := runLower (numericWideStep isMax guard value srt k s) ir ls enc
      let n := runLower (numericStep isMax guard value k s.1) ir ls enc
      have mid : m.2.unsupported = none := by
        cases hr : m.1.1 with
        | done p =>
            change (runLower (numericWideStep isMax guard value srt k s) ir ls enc).1.1 = .done p at hr
            rwa [hr, runLower_pure] at ok
        | yield p =>
            change (runLower (numericWideStep isMax guard value srt k s) ir ls enc).1.1 = .yield p at hr
            rw [hr] at ok
            exact FlagMonotone.forList ks p _
              (numericWideStep_flag isMax guardFlag valueFlag srt) ir m.1.2 m.2 ok
      have g := guards k List.mem_cons_self (ls, enc) inv start
      have v := values k List.mem_cons_self
      have he : m = ((.yield (n.1.1, s.2), n.1.2), n.2) :=
        runLower_numericWideStep g v (valueFlag k) mid
      have hn : n.2.unsupported = none := by rwa [he] at mid
      obtain ⟨st, step, acc⟩ := numericStep_refines base g v (valueFlag k) isMax hn
      change runLower (numericWideStep isMax guard value srt k s) ir ls enc = _ at he
      rw [he] at ok ⊢
      obtain ⟨same, out, endStep, term⟩ := ih
        (fun j hj => guards j (List.mem_cons_of_mem k hj))
        (fun j hj => values j (List.mem_cons_of_mem k hj)) st (start.trans step) acc ok
      exact ⟨same, out, step.trans endStep, term⟩

private def numericFoldBody (isMax : Bool) (lo hi : Tm) (cond : Int → LM Tm)
    (value : Int → LM Val) (default : LM Tm) (srt : Srt) (first top : Int)
    : LM Val := do
  let count := if top < first then 0 else top - first + 1
  if count > SPLIT_LIMIT then
    Smt.unsupported s!"a fold over [{first}, {top}]"
    defaultVal srt
  else
    let a ← default
    let r : FoldLoopState ←
      forIn (interval first top) (a, #[], #[], none, none)
        (numericWideStep isMax (foldTestAction false lo hi cond) value srt)
    return r.2.2.2.2.getD (.s r.1)

private theorem numericFoldBody_flag (isMax : Bool) (lo hi : Tm) (cond : Int → LM Tm)
    (value : Int → LM Val) (default : LM Tm) (srt : Srt) (first top : Int)
    (hc : ∀ k, FlagMonotone (cond k)) (hv : ∀ k, FlagMonotone (value k))
    (hd : FlagMonotone default)
    : FlagMonotone (numericFoldBody isMax lo hi cond value default srt first top) := by
  unfold numericFoldBody
  refine FlagMonotone.ite _ _ _ ?_ ?_
  · exact FlagMonotone.bind (FlagMonotone.unsupported _) fun _ => FlagMonotone.defaultVal _
  · refine FlagMonotone.bind hd fun a => FlagMonotone.bind ?_ fun _ => FlagMonotone.pure _
    exact FlagMonotone.forList _ (a, #[], #[], none, none) _
      (numericWideStep_flag isMax (foldTestAction_flag false lo hi hc) hv srt)

private theorem numericFoldBody_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {isMax : Bool} {lo hi : Tm} {x y d : Denotation} {cond : Int → LM Tm}
    {tests : Int → Denotation} {value : Int → LM Val} {val : Int → Denotation}
    {default : LM Tm} {srt : Srt} (first top : Int)
    (inv : TypedFrame ir frameStart (ls, enc))
    (lower : AtomRefines ir (ls, enc) false lo x)
    (upper : AtomRefines ir (ls, enc) false hi y)
    (lhs
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ enc.cmds
          → InputsFit ir ls σ assign
          → first ≤ (x σ assign).asInt)
    (rhs
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ enc.cmds
          → InputsFit ir ls σ assign
          → (y σ assign).asInt ≤ top)
    (cf : ∀ k, FlagMonotone (cond k)) (vf : ∀ k, FlagMonotone (value k))
    (pred : ∀ k, ScalarRefines ir (TypedFrame ir frameStart) true (cond k) (tests k))
    (values : ∀ k, ScalarValRefines ir (TypedFrame ir frameStart) false (value k) (val k))
    (df : ScalarRefines ir (TypedFrame ir frameStart) false default d)
    (ok
      : (runLower (numericFoldBody isMax lo hi cond value default srt first top) ir ls
          enc).2.unsupported
        = none)
    : let r :=
        runLower (numericFoldBody isMax lo hi cond value default srt first top) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValRefines ir (r.1.2, r.2) .int r.1.1
          (fun σ assign =>
            evalFold (if isMax then .max else .sum) (x σ assign).asInt (y σ assign).asInt
              (fun k => (tests k σ assign).asBool) (fun k => val k σ assign)
              (d σ assign)) := by
  dsimp only
  unfold numericFoldBody at ok ⊢
  dsimp only at ok ⊢
  by_cases large : (if top < first then 0 else top - first + 1) > SPLIT_LIMIT
  · rw [ite_eq_left large, runLower_bind, runLower_lift] at ok
    exact (unsupported_ne_none _ enc ((FlagMonotone.defaultVal srt) ir ls _ ok)).elim
  · rw [ite_eq_right large] at ok ⊢
    simp only [runLower_bind, runLower_pure] at ok ⊢
    let m := runLower default ir ls enc
    let q : FoldLoopState := (m.1.1, #[], #[], none, none)
    let g := foldTestAction false lo hi cond
    let go := numericWideStep isMax g value srt
    let r := runLower (forIn (interval first top) q go) ir m.1.2 m.2
    have hr : r.2.unsupported = none := ok
    have gf := foldTestAction_flag false lo hi cf
    have hm := FlagMonotone.forList (interval first top) q go
      (numericWideStep_flag isMax gf vf srt) ir m.1.2 m.2 hr
    obtain ⟨mid, step, init⟩ := df ls enc inv hm
    have guards (k : Int) (st : LState × Smt.Enc) (h : TypedFrame ir frameStart st)
        (pre : LoweringExtension ir (ls, enc) st) :
        GuardRefinesAt frameStart ir st (g k) (foldTestDenotes false x y tests k) := by
      obtain ⟨l, e⟩ := st
      show GuardRefinesAt frameStart ir (l, e) (g k) (foldTestDenotes false x y tests k)
      unfold GuardRefinesAt
      dsimp only
      intro hok
      exact foldTestAction_refines k h (lower.mono pre) (upper.mono pre) (pred k) hok
    obtain ⟨ret, out, ext, term⟩ := numericWideLoop_refines (s := q) (origin := (ls, enc))
      isMax srt (interval first top) gf vf (fun k _ => guards k) (fun k _ => values k) mid step init hr
    have final := step.trans ext
    have he : r.1.1.2.2.2.2 = none := by
      change r.1.1.2.2.2.2 = q.2.2.2.2
      exact congrArg (fun w : Array Tm × Array (Tm × Val) × Option Val × Option Val => w.2.2.2) ret
    change TypedFrame ir frameStart (r.1.2, r.2) ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2) ∧
      ValRefines ir (r.1.2, r.2) .int (r.1.1.2.2.2.2.getD (.s r.1.1.1)) _
    rw [he]
    refine ⟨out, final, ⟨term.sort, ?_⟩⟩
    intro σ assign hok hmodel fit
    have a := lhs σ assign hok (final.script.models hmodel) (final.restrict σ assign fit)
    have b := rhs σ assign hok (final.script.models hmodel) (final.restrict σ assign fit)
    have hdef := init.value_eq σ assign hok (ext.script.models hmodel) (ext.restrict σ assign fit)
    have hs := init.sort.eval_int mid.wf (ext.script.models hmodel)
    rw [hs] at hdef
    have sd : ∃ n : Int, d σ assign = .int n := ⟨_, hdef.symm⟩
    change ofSmt (r.1.1.1.eval σ) = _
    rw [term.value_eq σ assign hok hmodel fit,
      evalFold_guarded _ a b _ _ _ (fun _ => sd)]
    cases isMax <;> simp [foldList, numericFold, foldTestDenotes, foldTest, IrVal.asBool]

private def numericFoldTail (isMax : Bool) (f : Nat) (env : BEnv) (node : Node)
    (lo hi : Tm)
    : LM Val := do
  let (some first, _) ← Smt.range lo
  | do
    Smt.unsupported "a fold with an unbounded lower bound"
    defaultVal node.srt
  let (_, some top) ← Smt.range hi
  | do
    Smt.unsupported "a fold with an unbounded upper bound"
    defaultVal node.srt
  let envAt := fun k => env.insert (bvarId node.args[0]!) (.int k)
  let cond := fun k => normScalar (Fuel.lowerS f (envAt k) node.args[3]!)
  let value := fun k => Fuel.lowerV f (envAt k) node.args[4]!
  numericFoldBody isMax lo hi cond value (Fuel.lowerS f env node.args[5]!) node.srt first
    top

private def numericFoldPrelude (isMax : Bool) (f : Nat) (env : BEnv) (node : Node)
    : LM Val := do
  let lo ← normScalar (Fuel.lowerS f env node.args[1]!)
  let hi ← normScalar (Fuel.lowerS f env node.args[2]!)
  numericFoldTail isMax f env node lo hi

private theorem numericGuard_split (isMax : Bool) (lo hi : Tm) (cond : Int → LM Tm)
    (value : Int → LM Val) (srt : Srt) (k : Int) (s : FoldLoopState)
    : numericWideStep isMax (foldTestAction false lo hi cond) value srt k s
      = (do
          let g ← foldGate lo hi k
          if g == .bool false then return .yield s
          let gc ← foldCondition false g (cond k)
          if gc == .bool false then return .yield s
          match ← value k with
          | .a _ => return .done (s.1, s.2.1, s.2.2.1, s.2.2.2.1, some (← defaultVal srt))
          | .s v =>
              let a ←
                if isMax then
                  Smt.iteT gc (← Smt.maxT s.1 v) s.1
                else
                  Smt.addT s.1 (← Smt.iteT gc v (.int 0))
              return .yield (a, s.2)) := by
  unfold numericWideStep foldTestAction
  rw [bind_assoc]
  apply bindLM_congr
  intro g
  by_cases z : (g == .bool false) = true
  · simp only [z, ↓reduceIte, pure_bind, beq_self_eq_true]
  · simp only [ite_eq_right z]

private theorem numericFoldBody_range (isMax : Bool) (lo hi : Tm) (cond : Int → LM Tm)
    (value : Int → LM Val) (default : LM Tm) (srt : Srt) (first top : Int)
    : numericFoldBody isMax lo hi cond value default srt first top
      = (do
          let count := if top < first then 0 else top - first + 1
          if count > SPLIT_LIMIT then
            Smt.unsupported s!"a fold over [{first}, {top}]"
            defaultVal srt
          else
            let a ← default
            let r : FoldLoopState ←
              forIn [:count.toNat] (a, #[], #[], none, none)
                (fun off s =>
                  numericWideStep isMax (foldTestAction false lo hi cond) value srt
                    (first + Int.ofNat off) s)
            return r.2.2.2.2.getD (.s r.1)) := by
  have size : (if top < first then 0 else top - first + 1).toNat = (top - first + 1).toNat := by
    split <;> omega
  unfold numericFoldBody interval
  simp only [List.forIn_map, size, Std.Legacy.Range.forIn_eq_forIn_range']
  have hp := rangePoints (top - first + 1).toNat
  dsimp only at hp
  rw [hp]

private theorem numericLoopCongr (range : Std.Legacy.Range) (init : FoldLoopState)
    {a b : Nat → FoldLoopState → LM (ForInStep FoldLoopState)}
    {fin endIt : FoldLoopState → LM Val} (step : ∀ i st, a i st = b i st)
    (finish : ∀ st, fin st = endIt st)
    : (forIn range init a >>= fin) = (forIn range init b >>= endIt) := by
  have he : a = b := funext fun i => funext (step i)
  exact he ▸ bindLM_congr _ finish

set_option maxHeartbeats 650000 in
private theorem lowerFold_numeric_exec (f : Nat) (env : BEnv) (node : Node) (isMax : Bool)
    (notIndex : isMax = true → node.args[4]! ≠ node.args[0]!)
    : Fuel.lowerFold (f + 1) env node (if isMax then .max else .sum)
      = numericFoldPrelude isMax f env node := by
  have maxSum : (FoldKind.max == .sum) = false := rfl
  have sumMax : (FoldKind.sum == .max) = false := rfl
  have sumAll : (FoldKind.sum == .all) = false := rfl
  have maxAll : (FoldKind.max == .all) = false := rfl
  have sumLast : (FoldKind.sum == .last) = false := rfl
  have maxLast : (FoldKind.max == .last) = false := rfl
  have index : (isMax && node.args[4]! == node.args[0]!) = false := by
    cases hc : isMax
    · rfl
    · simpa only [Bool.true_and] using beq_eq_false_iff_ne.mpr (notIndex hc)
  cases isMax <;>
    simp only [Bool.false_eq_true, ↓reduceIte, Fuel.lowerFold.eq_1, maxSum, sumMax, sumAll, maxAll,
      sumLast, maxLast, Bool.true_or, Bool.or_true, beq_self_eq_true, index, numericFoldPrelude,
      numericFoldTail, numericFoldBody_range, normScalar, bind_assoc, numericGuard_split, foldGate, foldCondition]
  all_goals
    refine bindLM_congr (Fuel.lowerS f env node.args[1]!) ?_
    intro a
    refine bindLM_congr (liftM (Smt.norm a)) ?_
    intro l
    refine bindLM_congr (Fuel.lowerS f env node.args[2]!) ?_
    intro b
    refine bindLM_congr (liftM (Smt.norm b)) ?_
    intro h
    refine bindLM_congr (liftM (Smt.range l)) ?_
    intro p
    rcases p with ⟨lo, u⟩
    cases lo with
    | none => rfl
    | some first =>
      refine bindLM_congr (liftM (Smt.range h)) ?_
      intro q
      rcases q with ⟨_, hi⟩
      cases hi with
      | none => rfl
      | some top =>
        apply ite_congr rfl (fun _ => rfl)
        intro _
        refine bindLM_congr (Fuel.lowerS f env node.args[5]!) ?_
        intro a
        apply numericLoopCongr
        · intro off st
          let k := first + (off : Int)
          refine bindLM_congr (liftM (Smt.le l (.int k))) ?_
          intro p
          refine bindLM_congr (liftM (Smt.le (.int k) h)) ?_
          intro q
          refine bindLM_congr (liftM (Smt.andL [p, q])) ?_
          intro c
          refine bindLM_congr (liftM (Smt.norm c)) ?_
          intro g
          apply ite_congr rfl (fun _ => rfl)
          intro _
          refine bindLM_congr (Fuel.lowerS f (env.insert (bvarId node.args[0]!) (.int k)) node.args[3]!) ?_
          intro raw
          refine bindLM_congr (liftM (Smt.norm raw)) ?_
          intro c
          refine bindLM_congr (modify fun (s : LState) => {s with points := s.points + 1}) ?_
          intro _
          refine bindLM_congr (liftM (Smt.andL [g, c])) ?_
          intro gc
          refine bindLM_congr (liftM (Smt.norm gc)) ?_
          intro norm
          apply ite_congr rfl (fun _ => rfl)
          intro _
          refine bindLM_congr (Fuel.lowerV f (env.insert (bvarId node.args[0]!) (.int k)) node.args[4]!) ?_
          intro value
          cases value <;> rfl
        · intro p
          cases p.2.2.2.2 <;> rfl

private theorem numericFoldTail_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {isMax : Bool} {f : Nat} {env : BEnv} {node : Node} {lo hi : Tm} {x y d : Denotation}
    {tests val : Int → Denotation} (inv : TypedFrame ir frameStart (ls, enc))
    (lower : AtomRefines ir (ls, enc) false lo x)
    (upper : AtomRefines ir (ls, enc) false hi y)
    (pred
      : ∀ k,
          ScalarRefines ir (TypedFrame ir frameStart) true
            (Fuel.lowerS f (env.insert (bvarId node.args[0]!) (.int k))
              node.args[3]!) (tests k))
    (vals
      : ∀ k,
          ScalarValRefines ir (TypedFrame ir frameStart) false
            (Fuel.lowerV f (env.insert (bvarId node.args[0]!) (.int k))
              node.args[4]!) (val k))
    (deflt
      : ScalarRefines ir (TypedFrame ir frameStart) false
          (Fuel.lowerS f env node.args[5]!) d)
    (ok
      : (runLower (numericFoldTail isMax f env node lo hi) ir ls enc).2.unsupported
        = none)
    : let r := runLower (numericFoldTail isMax f env node lo hi) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValRefines ir (r.1.2, r.2) .int r.1.1
          (fun σ assign =>
            evalFold (if isMax then .max else .sum) (x σ assign).asInt (y σ assign).asInt
              (fun k => (tests k σ assign).asBool) (fun k => val k σ assign)
              (d σ assign)) := by
  dsimp only
  unfold numericFoldTail at ok ⊢
  simp only [runLower_bind, runLower_lift] at ok ⊢
  have hlo := Smt.range_spec inv.wf lower.sort
  generalize he : (Smt.range lo).run enc = loR at hlo ok ⊢
  rcases loR with ⟨⟨first, _⟩, encLo⟩
  cases first with
  | none =>
      simp only [runLower_bind, runLower_lift] at ok
      exact (unsupported_ne_none _ encLo ((FlagMonotone.defaultVal _) ir ls _ ok)).elim
  | some l =>
      simp only [runLower_bind, runLower_lift] at ok ⊢
      have mid := inv.extendSmt hlo.stable.wf hlo.stable.extension
      have elo := LoweringExtension.ofSmt inv.input hlo.stable.conservative
      have hi' := upper.mono elo
      have hhi := Smt.range_spec mid.wf hi'.sort
      generalize he' : (Smt.range hi).run encLo = hiR at hhi ok ⊢
      rcases hiR with ⟨⟨_, top⟩, encHi⟩
      cases top with
      | none =>
          simp only [runLower_bind, runLower_lift] at ok
          exact (unsupported_ne_none _ encHi ((FlagMonotone.defaultVal _) ir ls _ ok)).elim
      | some h =>
          have ehi := LoweringExtension.ofSmt mid.input hhi.stable.conservative
          have pre := elo.trans ehi
          have after := mid.extendSmt hhi.stable.wf hhi.stable.extension
          have lb := foldLowerBound inv lower (first := l) (by rw [he])
          have ub := foldUpperBound mid hi' (top := h) (by rw [he'])
          obtain ⟨out, step, value⟩ := numericFoldBody_refines (isMax := isMax) l h after
            (lower.mono pre) (upper.mono pre)
            (fun σ assign hok hm fit => lb σ assign hok (pre.script.models hm) (pre.restrict σ assign fit))
            (fun σ assign hok hm fit => ub σ assign hok (ehi.script.models hm) (ehi.restrict σ assign fit))
            (fun _ => normScalar_flag ((fuelFlags f).lowerS _ _)) (fun _ => (fuelFlags f).lowerV _ _)
            (fun k => normScalar_typed (pred k)) vals deflt ok
          exact ⟨out, pre.trans step, value⟩

private theorem numericFoldTail_flag (isMax : Bool) (f : Nat) (env : BEnv) (node : Node)
    (lo hi : Tm)
    : FlagMonotone (numericFoldTail isMax f env node lo hi) := by
  unfold numericFoldTail
  refine FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.range lo)) fun rlo => ?_
  rcases rlo with ⟨loB, _⟩
  cases loB with
  | none =>
      exact FlagMonotone.bind (FlagMonotone.unsupported _) fun _ => FlagMonotone.defaultVal _
  | some l =>
      refine FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.range hi)) fun rhi => ?_
      rcases rhi with ⟨_, hiB⟩
      cases hiB with
      | none =>
          exact FlagMonotone.bind (FlagMonotone.unsupported _) fun _ => FlagMonotone.defaultVal _
      | some h =>
          exact numericFoldBody_flag isMax lo hi _ _ _ node.srt l h
            (fun _ => normScalar_flag ((fuelFlags f).lowerS _ _)) (fun _ => (fuelFlags f).lowerV _ _)
            ((fuelFlags f).lowerS _ _)

private theorem lowerFold_numeric_refines {ir : Ir} {f : Nat} {env : BEnv} {node : Node}
    {x y d : Denotation} {tests val : Int → Denotation} (isMax : Bool)
    (notIndex : isMax = true → node.args[4]! ≠ node.args[0]!)
    (lower
      : ScalarRefines ir (TypedFrame ir frameStart) false
          (Fuel.lowerS f env node.args[1]!) x)
    (upper
      : ScalarRefines ir (TypedFrame ir frameStart) false
          (Fuel.lowerS f env node.args[2]!) y)
    (pred
      : ∀ k,
          ScalarRefines ir (TypedFrame ir frameStart) true
            (Fuel.lowerS f (env.insert (bvarId node.args[0]!) (.int k))
              node.args[3]!) (tests k))
    (vals
      : ∀ k,
          ScalarValRefines ir (TypedFrame ir frameStart) false
            (Fuel.lowerV f (env.insert (bvarId node.args[0]!) (.int k))
              node.args[4]!) (val k))
    (deflt
      : ScalarRefines ir (TypedFrame ir frameStart) false
          (Fuel.lowerS f env node.args[5]!) d)
    : ValueRefines ir (TypedFrame ir frameStart) .int
        (Fuel.lowerFold (f + 1) env node (if isMax then .max else .sum))
        (fun σ assign =>
          evalFold (if isMax then .max else .sum) (x σ assign).asInt (y σ assign).asInt
            (fun k => (tests k σ assign).asBool) (fun k => val k σ assign)
            (d σ assign)) := by
  rw [lowerFold_numeric_exec _ _ _ _ notIndex]
  intro ls enc inv
  let lo := runLower (normScalar (Fuel.lowerS f env node.args[1]!)) ir ls enc
  let hi := runLower (normScalar (Fuel.lowerS f env node.args[2]!)) ir lo.1.2 lo.2
  let r := runLower (numericFoldTail isMax f env node lo.1.1 hi.1.1) ir hi.1.2 hi.2
  have hr : runLower (numericFoldPrelude isMax f env node) ir ls enc = r := by
    simp only [numericFoldPrelude, runLower_bind, r, hi, lo]
  dsimp only
  rw [hr]
  intro ok
  have hu := numericFoldTail_flag isMax f env node lo.1.1 hi.1.1 ir hi.1.2 hi.2 ok
  have hl := normScalar_flag ((fuelFlags f).lowerS env node.args[2]!) ir lo.1.2 lo.2 hu
  obtain ⟨mid, step, va⟩ := normScalar_typed lower ls enc inv hl
  obtain ⟨after, ext, vb⟩ := normScalar_typed upper lo.1.2 lo.2 mid hu
  obtain ⟨out, rest, value⟩ := numericFoldTail_refines (isMax := isMax) after
    (va.mono ext) vb pred vals deflt ok
  exact ⟨out, step.trans (ext.trans rest), value⟩

end

private theorem interval_reverse_offsets (lo hi : Int)
    : (interval lo hi).reverse
      = (List.range (hi - lo + 1).toNat).map (fun off => hi - Int.ofNat off) := by
  let xs := (interval lo hi).reverse
  let ys := (List.range (hi - lo + 1).toNat).map (fun off => hi - Int.ofNat off)
  have hl : xs.Pairwise (· > ·) := by
    change (interval lo hi).reverse.Pairwise (· > ·)
    rw [List.pairwise_reverse]
    exact interval_order lo hi
  have hr : ys.Pairwise (· > ·) := by
    apply List.pairwise_map.mpr
    refine List.pairwise_lt_range.imp ?_
    intro a b hb
    change hi - (a : Int) > hi - (b : Int)
    omega
  have dn {l : List Int} (h : l.Pairwise (· > ·)) : l.Nodup :=
    h.imp (fun e => Ne.symm (Int.ne_of_lt e))
  change xs = ys
  apply List.Perm.eq_of_pairwise (le := (· > ·)) (fun a b _ _ h₁ h₂ => by omega) hl hr
  apply (List.perm_ext_iff_of_nodup (dn hl) (dn hr)).2
  intro k
  change k ∈ (interval lo hi).reverse ↔ k ∈ ys
  rw [List.mem_reverse, mem_interval]
  simp only [ys, List.mem_map, List.mem_range]
  change (lo ≤ k ∧ k ≤ hi) ↔ ∃ n : Nat, n < (hi - lo + 1).toNat ∧ hi - (n : Int) = k
  constructor
  · intro ⟨hl, hh⟩
    exact ⟨(hi - k).toNat, by omega, by omega⟩
  · rintro ⟨n, hn, rfl⟩
    omega

private abbrev PickState := Array (Tm × Val) × Option Val
private abbrev PickData := List (Denotation × Denotation)

private def evalPicks (ps : PickData) (σ : Nat → SmtAst.Val) (assign : Nat → IrVal)
    : List (Bool × IrVal) :=
  ps.map fun (c, v) => ((c σ assign).asBool, v σ assign)

private def pickDenotes (ps : PickData) (σ : Nat → SmtAst.Val) (assign : Nat → IrVal)
    (fallback : IrVal)
    : IrVal :=
  winningPick (evalPicks ps σ assign) fallback

private theorem pickDenotes_append (a b : PickData) (σ : Nat → SmtAst.Val)
    (assign : Nat → IrVal) (fallback : IrVal)
    : pickDenotes (a ++ b) σ assign fallback
      = pickDenotes a σ assign (pickDenotes b σ assign fallback) := by
  simp only [pickDenotes, evalPicks, List.map_append, winningPick_append]

private theorem pickDenotes_cons_eq (q : Denotation × Denotation) (rest : PickData)
    (σ : Nat → SmtAst.Val) (assign : Nat → IrVal) (fallback : IrVal)
    : pickDenotes (q :: rest) σ assign fallback
      = if (q.1 σ assign).asBool then
          q.2 σ assign
        else
          pickDenotes rest σ assign fallback :=
  rfl

private def pickCollectStep (guard : Int → LM Tm) (value : Int → LM Val) (k : Int)
    (s : PickState)
    : LM (ForInStep PickState) := do
  let g ← guard k
  if g == .bool false then return .yield s
  if g == .bool true then return .done (s.1, some (← value k))
  return .yield (s.1.push (g, ← value k), s.2)

private theorem pickCollectStep_flag {guard : Int → LM Tm} {value : Int → LM Val}
    (guardFlag : ∀ k, FlagMonotone (guard k)) (valueFlag : ∀ k, FlagMonotone (value k))
    (k : Int) (s : PickState)
    : FlagMonotone (pickCollectStep guard value k s) := by
  unfold pickCollectStep
  refine FlagMonotone.bind (guardFlag k) fun a =>
    FlagMonotone.ite _ _ _ (FlagMonotone.pure _) ?_
  exact FlagMonotone.ite _ _ _
    (FlagMonotone.bind (valueFlag k) fun _ => FlagMonotone.pure _)
    (FlagMonotone.bind (valueFlag k) fun _ => FlagMonotone.pure _)

private structure PickPending (ir : Ir) (state : LState × Smt.Enc) (s : Srt)
    (pick : PickState) (expect rest : PickData)
    : Prop where
  none : pick.2 = none
  witness
    : ∃ used,
        PickRefines ir state s pick.1.toList used
        ∧ ∀ σ assign,
            AssignOK ir assign
            → Smt.Models σ state.2.cmds
            → InputsFit ir state.1 σ assign
            → ∀ fallback,
                pickDenotes (used ++ rest) σ assign fallback
                = pickDenotes expect σ assign fallback

private def PickDone (ir : Ir) (state : LState × Smt.Enc) (s : Srt)
    (pick : PickState) (expect : PickData)
    : Prop :=
  ∃ used,
    PickRefines ir state s pick.1.toList used
    ∧ match pick.2 with
      | none =>
          ∀ σ assign,
            AssignOK ir assign
            → Smt.Models σ state.2.cmds
            → InputsFit ir state.1 σ assign
            → ∀ fallback,
                pickDenotes used σ assign fallback = pickDenotes expect σ assign fallback
      | some v =>
          ∃ val,
            ShapedValue ir state s v val
            ∧ ∀ σ assign,
                AssignOK ir assign
                → Smt.Models σ state.2.cmds
                → InputsFit ir state.1 σ assign
                → ∀ fallback,
                    pickDenotes used σ assign (val σ assign)
                    = pickDenotes expect σ assign fallback

private theorem PickPending.finish {ir : Ir} {state : LState × Smt.Enc} {s : Srt}
    {pick : PickState} {expect : PickData} (h : PickPending ir state s pick expect [])
    : PickDone ir state s pick expect := by
  obtain ⟨used, ok, he⟩ := h.witness
  exact ⟨used, ok, by simpa only [h.none, List.append_nil] using he⟩

private theorem PickPending.mono {ir : Ir} {a b : LState × Smt.Enc} {s : Srt}
    {p : PickState} {expect rest : PickData} (h : PickPending ir a s p expect rest)
    (ext : LoweringExtension ir a b)
    : PickPending ir b s p expect rest := by
  obtain ⟨used, hp, sem⟩ := h.witness
  exact ⟨h.none, used, hp.mono ext, fun σ assign hok hm fit =>
    sem σ assign hok (ext.script.models hm) (ext.restrict σ assign fit)⟩

private theorem PickPending.skip {ir : Ir} {st : LState × Smt.Enc} {s : Srt}
    {p : PickState} {expect rest : PickData} {test val : Denotation}
    (h : PickPending ir st s p expect ((test, val) :: rest))
    (falseTest
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ st.2.cmds
          → InputsFit ir st.1 σ assign
          → (test σ assign).asBool = false)
    : PickPending ir st s p expect rest := by
  obtain ⟨used, hp, sem⟩ := h.witness
  refine ⟨h.none, used, hp, ?_⟩
  intro σ assign hok hm fit fallback
  have hr := sem σ assign hok hm fit fallback
  rw [pickDenotes_append, pickDenotes_cons_eq] at hr
  simpa only [falseTest σ assign hok hm fit, Bool.false_eq_true, ↓reduceIte, ← pickDenotes_append] using hr

private theorem PickPending.push {ir : Ir} {st : LState × Smt.Enc} {s : Srt}
    {p : PickState} {expect rest : PickData} {test val : Denotation} {c : Tm} {v : Val}
    (h : PickPending ir st s p expect ((test, val) :: rest))
    (hc : AtomRefines ir st true c test) (hv : ShapedValue ir st s v val)
    : PickPending ir st s (p.1.push (c, v), p.2) expect rest := by
  obtain ⟨used, hp, sem⟩ := h.witness
  refine ⟨h.none, used ++ [(test, val)], ?_, ?_⟩
  · rw [Array.toList_push]
    exact hp.append ⟨hc, hv, trivial⟩
  · simpa only [List.append_assoc, List.singleton_append] using sem

private theorem PickPending.hit {ir : Ir} {st : LState × Smt.Enc} {s : Srt}
    {p : PickState} {expect rest : PickData} {test val : Denotation} {v : Val}
    (h : PickPending ir st s p expect ((test, val) :: rest))
    (trueTest
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ st.2.cmds
          → InputsFit ir st.1 σ assign
          → (test σ assign).asBool = true)
    (hv : ShapedValue ir st s v val)
    : PickDone ir st s (p.1, some v) expect := by
  obtain ⟨used, hp, sem⟩ := h.witness
  refine ⟨used, hp, val, hv, ?_⟩
  intro σ assign hok hm fit fallback
  have hr := sem σ assign hok hm fit fallback
  rw [pickDenotes_append, pickDenotes_cons_eq, ite_eq_left (trueTest σ assign hok hm fit)] at hr
  exact hr

section

attribute [local irreducible] runLower

private theorem pickCollectStep_refines {ir : Ir} {ls : LState} {enc : Smt.Enc} {s : Srt}
    {guard : Int → LM Tm} {value : Int → LM Val} {test val : Denotation} {k : Int}
    {p : PickState} {expect rest : PickData}
    (guardOk
      : let g := runLower (guard k) ir ls enc
        g.2.unsupported = none
        → TypedFrame ir frameStart (g.1.2, g.2)
          ∧ LoweringExtension ir (ls, enc) (g.1.2, g.2)
          ∧ AtomRefines ir (g.1.2, g.2) true g.1.1 test)
    (valueOk : ShapedAction ir frameStart s (value k) val)
    (valueFlag : FlagMonotone (value k))
    (h : PickPending ir (ls, enc) s p expect ((test, val) :: rest))
    (ok : (runLower (pickCollectStep guard value k p) ir ls enc).2.unsupported = none)
    : let r := runLower (pickCollectStep guard value k p) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ match r.1.1 with
        | .yield q => PickPending ir (r.1.2, r.2) s q expect rest
        | .done q => PickDone ir (r.1.2, r.2) s q expect := by
  let g := runLower (guard k) ir ls enc
  let v := runLower (value k) ir g.1.2 g.2
  have hr : runLower (pickCollectStep guard value k p) ir ls enc =
      if g.1.1 == .bool false then ((.yield p, g.1.2), g.2)
      else if g.1.1 == .bool true then ((.done (p.1, some v.1.1), v.1.2), v.2)
      else ((.yield (p.1.push (g.1.1, v.1.1), p.2), v.1.2), v.2) := by
    simp only [pickCollectStep, g, v, runLower_bind, runLower_ite, runLower_pure]
  dsimp only
  rw [hr] at ok ⊢
  by_cases zero : (g.1.1 == .bool false) = true
  · rw [ite_eq_left zero] at ok ⊢
    obtain ⟨mid, step, atom⟩ := guardOk ok
    refine ⟨mid, step, (h.mono step).skip ?_⟩
    intro σ assign hok hm fit
    have he := atom.value_eq σ assign hok hm fit
    change ofSmt (g.1.1.eval σ) = test σ assign at he
    rw [beq_iff_eq.mp zero] at he
    exact congrArg IrVal.asBool he.symm
  · rw [ite_eq_right zero] at ok ⊢
    have hv : v.2.unsupported = none := by
      by_cases lit : (g.1.1 == .bool true) = true
      · rwa [ite_eq_left lit] at ok
      · rwa [ite_eq_right lit] at ok
    obtain ⟨mid, step, atom⟩ := guardOk (valueFlag ir g.1.2 g.2 hv)
    obtain ⟨out, ext, result⟩ := valueOk g.1.2 g.2 mid hv
    have full := step.trans ext
    have testAt := atom.mono ext
    by_cases hit : (g.1.1 == .bool true) = true
    · rw [ite_eq_left hit]
      refine ⟨out, full, (h.mono full).hit ?_ result⟩
      intro σ assign hok hm fit
      have he := testAt.value_eq σ assign hok hm fit
      change ofSmt (g.1.1.eval σ) = test σ assign at he
      rw [beq_iff_eq.mp hit] at he
      exact congrArg IrVal.asBool he.symm
    · rw [ite_eq_right hit]
      exact ⟨out, full, (h.mono full).push testAt result⟩

private theorem pickCollectLoop_refines {ir : Ir} {ls : LState} {enc : Smt.Enc} {s : Srt}
    {guard : Int → LM Tm} {value : Int → LM Val} {tests vals : Int → Denotation}
    (indices : List Int) (inv : TypedFrame ir frameStart (ls, enc))
    (guardFlag : ∀ k, FlagMonotone (guard k)) (valueFlag : ∀ k, FlagMonotone (value k))
    (guards
      : ∀ k l e,
          TypedFrame ir frameStart (l, e)
          → LoweringExtension ir (ls, enc) (l, e)
          → let r := runLower (guard k) ir l e
            r.2.unsupported = none
            → TypedFrame ir frameStart (r.1.2, r.2)
              ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
              ∧ AtomRefines ir (r.1.2, r.2) true r.1.1 (tests k))
    (values : ∀ k, ShapedAction ir frameStart s (value k) (vals k))
    : let r :=
        runLower (forIn indices (#[], none) (pickCollectStep guard value)) ir ls enc
      r.2.unsupported = none
      → TypedFrame ir frameStart (r.1.2, r.2)
        ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
        ∧ PickDone ir (r.1.2, r.2) s r.1.1 (indices.map fun k => (tests k, vals k)) := by
  let test (k : Int) := (tests k, vals k)
  let expected := indices.map test
  have start : PickPending ir (ls, enc) s (#[], none) expected expected := by
    exact ⟨rfl, [], trivial, fun _ _ _ _ _ _ => rfl⟩
  refine refineLoop
    (acc := fun ks p st =>
      LoweringExtension ir (ls, enc) st ∧ PickPending ir st s p expected (ks.map test))
    (finish := fun p st => PickDone ir st s p expected)
    (fun _ _ h => h.2.finish) (pickCollectStep_flag guardFlag valueFlag) ?_
    indices (#[], none) ls enc inv ⟨.refl _ _, start⟩
  intro k ks p l e i h
  dsimp only
  intro ok
  have ⟨out, ext, result⟩ :=
    pickCollectStep_refines (k := k) (rest := ks.map test) (guards k l e i h.1)
      (values k) (valueFlag k) h.2 ok
  refine ⟨out, ext, ?_⟩
  let r := runLower (pickCollectStep guard value k p) ir l e
  change (match r.1.1 with
    | .yield q => PickPending ir (r.1.2, r.2) s q expected (ks.map test)
    | .done q => PickDone ir (r.1.2, r.2) s q expected) at result
  generalize r.1.1 = ret at result ⊢
  cases ret
  · exact result
  · exact ⟨h.1.trans ext, result⟩

private def finishPicks (p : PickState) (fallback : LM Val) : LM Val :=
  (match p.2 with
    | some v => pure v
    | none => fallback)
  >>= fun base =>
        forIn p.1.reverse base pickStep

private theorem pickStep_flag (p : Tm × Val) (result : Val)
    : FlagMonotone (pickStep p result) := by
  unfold pickStep
  rw [← bind_pure_comp]
  exact FlagMonotone.bind (FlagMonotone.iteVal _ _ _) fun _ => FlagMonotone.pure _

private theorem finishPicks_flag (p : PickState) {fallback : LM Val}
    (hf : FlagMonotone fallback)
    : FlagMonotone (finishPicks p fallback) := by
  unfold finishPicks
  apply FlagMonotone.bind
  · cases p.2
    · exact hf
    · exact FlagMonotone.pure _
  · intro v
    rw [← Array.forIn_toList]
    exact FlagMonotone.forList _ _ _ pickStep_flag

private theorem finishPicks_refines {ir : Ir} {ls : LState} {enc : Smt.Enc} {s : Srt}
    {p : PickState} {fallback : LM Val} {val : Denotation} {expected : PickData}
    (inv : TypedFrame ir frameStart (ls, enc))
    (done : PickDone ir (ls, enc) s p expected)
    (base : ShapedAction ir frameStart s fallback val)
    (ok : (runLower (finishPicks p fallback) ir ls enc).2.unsupported = none)
    : let r := runLower (finishPicks p fallback) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
          (fun σ assign => pickDenotes expected σ assign (val σ assign)) := by
  obtain ⟨parts, cached, sem⟩ := done
  dsimp only
  unfold finishPicks
  rw [runLower_bind]
  cases tail : p.2 with
  | some v =>
      rw [runLower_pure]
      rw [tail] at sem
      obtain ⟨den, refined, sound⟩ := sem
      obtain ⟨out, step, value⟩ := applyPicks_refines inv refined cached
      refine ⟨out, step, value.congr ?_⟩
      intro σ assign hok hm fit
      exact sound σ assign hok (step.script.models hm) (step.restrict σ assign fit) _
  | none =>
      rw [tail] at sem
      let mid := runLower fallback ir ls enc
      have hflag : FlagMonotone (forIn p.1.reverse mid.1.1 pickStep) := by
        rw [← Array.forIn_toList]
        exact FlagMonotone.forList _ _ _ pickStep_flag
      have hr
          : (runLower (forIn p.1.reverse mid.1.1 pickStep) ir mid.1.2 mid.2).2.unsupported
            = none := by
        simpa only [finishPicks, runLower_bind, tail] using ok
      obtain ⟨st, ext, refined⟩ := base ls enc inv (hflag ir mid.1.2 mid.2 hr)
      obtain ⟨out, step, value⟩ := applyPicks_refines st refined (cached.mono ext)
      have full := ext.trans step
      refine ⟨out, full, value.congr ?_⟩
      intro σ assign hok hm fit
      exact sem σ assign hok (full.script.models hm) (full.restrict σ assign fit) _

private def pickFoldExec (guard : Int → LM Tm) (value : Int → LM Val)
    (fallback : LM Val) (indices : List Int)
    : LM Val := do
  let p ← forIn indices (#[], none) (pickCollectStep guard value)
  finishPicks p fallback

private theorem pickFoldExec_refines {ir : Ir} {ls : LState} {enc : Smt.Enc} {s : Srt}
    {guard : Int → LM Tm} {value : Int → LM Val} {tests vals : Int → Denotation}
    {fallback : LM Val} {val : Denotation} (indices : List Int)
    (inv : TypedFrame ir frameStart (ls, enc)) (guardFlag : ∀ k, FlagMonotone (guard k))
    (valueFlag : ∀ k, FlagMonotone (value k))
    (guards
      : ∀ k l e,
          TypedFrame ir frameStart (l, e)
          → LoweringExtension ir (ls, enc) (l, e)
          → let r := runLower (guard k) ir l e
            r.2.unsupported = none
            → TypedFrame ir frameStart (r.1.2, r.2)
              ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
              ∧ AtomRefines ir (r.1.2, r.2) true r.1.1 (tests k))
    (values : ∀ k, ShapedAction ir frameStart s (value k) (vals k))
    (baseFlag : FlagMonotone fallback)
    (base : ShapedAction ir frameStart s fallback val)
    (ok
      : (runLower (pickFoldExec guard value fallback indices) ir ls enc).2.unsupported
        = none)
    : let r := runLower (pickFoldExec guard value fallback indices) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
          (fun σ assign =>
            ((indices.find? (fun k => (tests k σ assign).asBool)).map
              (fun k => vals k σ assign)).getD
              (val σ assign)) := by
  let p := runLower (forIn indices (#[], none) (pickCollectStep guard value)) ir ls enc
  dsimp only
  simp only [pickFoldExec, runLower_bind] at ok ⊢
  have hp := finishPicks_flag p.1.1 baseFlag ir p.1.2 p.2 ok
  obtain ⟨mid, step, done⟩ := pickCollectLoop_refines (tests := tests) indices inv
    guardFlag valueFlag guards values hp
  obtain ⟨out, ext, valRef⟩ := finishPicks_refines mid done base ok
  refine ⟨out, step.trans ext, valRef.congr ?_⟩
  intro σ assign _ _ _
  simpa only [pickDenotes, evalPicks, List.map_map, Function.comp_def]
    using winningPick_find indices (fun k => (tests k σ assign).asBool)
      (fun k => vals k σ assign) (val σ assign)

private def pickProjection (p : FoldLoopState) : PickState := (p.2.2.1, p.2.2.2.1)

private def pickWide (lo hi : Tm) (cond : Int → LM Tm) (value : Int → LM Val) (k : Int)
    (s : FoldLoopState)
    : LM (ForInStep FoldLoopState) := do
  let g ← foldGate lo hi k
  if g == .bool false then return .yield s
  let gc ← foldCondition false g (cond k)
  if gc == .bool false then return .yield s
  if gc == .bool true then
    return .done (s.1, s.2.1, s.2.2.1, some (← value k), s.2.2.2.2)
  return .yield (s.1, s.2.1, s.2.2.1.push (gc, ← value k), s.2.2.2.1, s.2.2.2.2)

private theorem pickWide_project (lo hi : Tm) (cond : Int → LM Tm) (value : Int → LM Val)
    (k : Int) (s : FoldLoopState)
    : mapForStep pickProjection <$> pickWide lo hi cond value k s
      = pickCollectStep (foldTestAction false lo hi cond) value k (pickProjection s) := by
  unfold pickWide pickCollectStep foldTestAction
  rw [map_bind, bind_assoc]
  apply bindLM_congr
  intro g
  by_cases zero : (g == .bool false) = true
  · simp only [zero, ↓reduceIte, pure_bind, beq_self_eq_true, map_pure, mapForStep]
  · rw [ite_eq_right zero, ite_eq_right zero, map_bind]
    apply bindLM_congr
    intro gc
    by_cases zero : (gc == .bool false) = true
    · simp only [zero, ↓reduceIte, map_pure, mapForStep]
    · rw [ite_eq_right zero, ite_eq_right zero]
      by_cases lit : (gc == .bool true) = true
      · rw [ite_eq_left lit, ite_eq_left lit, map_bind]
        apply bindLM_congr
        intro v
        rfl
      · rw [ite_eq_right lit, ite_eq_right lit, map_bind]
        apply bindLM_congr
        intro v
        rfl

private theorem pickWide_exec (last : Bool) (lo hi : Tm) (cond : Int → LM Tm)
    (value : Int → LM Val) (fallback : LM Val) (first top : Int)
    : (do
        let n := if top < first then 0 else top - first + 1
        let w : FoldLoopState ←
          forIn [:n.toNat] (.int 0, #[], #[], none, none)
            (fun off s =>
              pickWide lo hi cond value
                (if last then top - Int.ofNat off else first + Int.ofNat off) s)
        finishPicks (pickProjection w) fallback)
      = pickFoldExec (foldTestAction false lo hi cond) value fallback
          (if last then (interval first top).reverse else interval first top) := by
  have size : (if top < first then 0 else top - first + 1).toNat = (top - first + 1).toNat := by
    split <;> omega
  dsimp only
  rw [size, Std.Legacy.Range.forIn_eq_forIn_range', rangePoints]
  let ks := (List.range (top - first + 1).toNat).map
    (fun (off : Nat) => if last then top - (off : Int) else first + (off : Int))
  have listEq : (if last then (interval first top).reverse else interval first top) = ks := by
    cases last
    · rfl
    · exact interval_reverse_offsets first top
  rw [listEq]
  unfold pickFoldExec
  have h := forIn_project ks ((.int 0, #[], #[], none, none) : FoldLoopState)
    pickProjection (pickWide lo hi cond value) (pickCollectStep (foldTestAction false lo hi cond) value)
    (pickWide_project lo hi cond value) (fun p => finishPicks p fallback)
  change ((forIn (_ : List Int) ((.int 0, #[], #[], none, none) : FoldLoopState)
    (pickWide lo hi cond value)) >>= _) = _ at h
  have hl : forIn ks ((.int 0, #[], #[], none, none) : FoldLoopState) (pickWide lo hi cond value) =
      forIn (List.range (top - first + 1).toNat) (.int 0, #[], #[], none, none)
        (fun off s => pickWide lo hi cond value
          (if last then top - Int.ofNat off else first + Int.ofNat off) s) := by
    exact List.forIn_map
  rw [hl] at h
  exact h

private theorem runLower_forIn_inv {α β : Type} {ir : Ir}
    (body : α → β → LM (ForInStep β)) (p : β → Prop) (xs : List α) (init : β)
    (ls : LState) (enc : Smt.Enc)
    (step
      : ∀ a b l e,
          p b
          → match (runLower (body a b) ir l e).1.1 with
            | .done b' | .yield b' => p b')
    (start : p init)
    : p (runLower (forIn xs init body) ir ls enc).1.1 := by
  induction xs generalizing init ls enc with
  | nil => simpa only [List.forIn_nil, runLower_pure] using start
  | cons a xs ih =>
      rw [List.forIn_cons, runLower_bind]
      dsimp only
      have hs := step a init ls enc start
      generalize (runLower (body a init) ir ls enc).1.1 = ret at hs ⊢
      cases ret with
      | done b => simpa only [runLower_pure] using hs
      | yield b => exact ih b _ _ hs

private theorem pickWide_early {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (lo hi : Tm) (cond : Int → LM Tm) (value : Int → LM Val) (k : Int) (s : FoldLoopState)
    (h : s.2.2.2.2 = none)
    : match (runLower (pickWide lo hi cond value k s) ir ls enc).1.1 with
      | .done q | .yield q => q.2.2.2.2 = none := by
  unfold pickWide
  rw [runLower_bind]
  dsimp only
  by_cases ga : ((runLower (foldGate lo hi k) ir ls enc).1.1 == .bool false) = true
  · rw [ite_eq_left ga, runLower_pure]
    exact h
  · rw [ite_eq_right ga, runLower_bind]
    let g := runLower (foldGate lo hi k) ir ls enc
    let gc := runLower (foldCondition false g.1.1 (cond k)) ir g.1.2 g.2
    dsimp only
    by_cases zero : (gc.1.1 == .bool false) = true
    · rw [ite_eq_left zero, runLower_pure]
      exact h
    · rw [ite_eq_right zero]
      by_cases lit : (gc.1.1 == .bool true) = true
      · rw [ite_eq_left lit, runLower_bind, runLower_pure]; exact h
      · rw [ite_eq_right lit, runLower_bind, runLower_pure]; exact h

private theorem pickWide_noEarly {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (last : Bool) (lo hi : Tm) (cond : Int → LM Tm) (value : Int → LM Val)
    (first top : Int) (fallback : LM Val)
    : let n := if top < first then 0 else top - first + 1
      let loop : LM FoldLoopState :=
        forIn [:n.toNat] (.int 0, #[], #[], none, none)
          (fun off s =>
            pickWide lo hi cond value
              (if last then top - Int.ofNat off else first + Int.ofNat off) s)
      runLower
        (do
          let r ← loop
          if let some v := r.2.2.2.2 then return v
          finishPicks (pickProjection r) fallback)
        ir ls enc
      = runLower
          (pickFoldExec (foldTestAction false lo hi cond) value fallback
            (if last then (interval first top).reverse else interval first top))
          ir ls enc := by
  dsimp only
  rw [← pickWide_exec, runLower_bind, runLower_bind]
  dsimp only
  have hr : (runLower (forIn [:((if top < first then 0 else top - first + 1) : Int).toNat]
      ((.int 0, #[], #[], none, none) : FoldLoopState) (fun off s => pickWide lo hi cond value
        (if last then top - Int.ofNat off else first + Int.ofNat off) s)) ir ls enc).1.1.2.2.2.2 = none := by
    rw [Std.Legacy.Range.forIn_eq_forIn_range', rangePoints]
    exact runLower_forIn_inv _ (fun s : FoldLoopState => s.2.2.2.2 = none) _ _ _ _
      (fun off s l e h => by
        have hs := pickWide_early (ir := ir) (ls := l) (enc := e) lo hi cond value
          (if last then top - Int.ofNat off else first + Int.ofNat off) s h
        cases he : (runLower (pickWide lo hi cond value
          (if last then top - Int.ofNat off else first + Int.ofNat off) s) ir l e).1.1 <;>
          simpa only [he] using hs) rfl
  rw [hr]

private def pickFoldBody (last : Bool) (lo hi : Tm) (cond : Int → LM Tm)
    (value : Int → LM Val) (fallback : LM Val) (srt : Srt) (first top : Int)
    : LM Val := do
  let count := if top < first then 0 else top - first + 1
  if count > SPLIT_LIMIT then
    Smt.unsupported s!"a fold over [{first}, {top}]"
    defaultVal srt
  else
    pickFoldExec (foldTestAction false lo hi cond) value fallback
      (if last then (interval first top).reverse else interval first top)

private theorem pickFoldBody_refines {ir : Ir} {ls : LState} {enc : Smt.Enc} {last : Bool}
    {lo hi : Tm} {x y d : Denotation} {cond : Int → LM Tm} {tests : Int → Denotation}
    {value : Int → LM Val} {val : Int → Denotation} {default : LM Val} {s : Srt}
    (first top : Int) (inv : TypedFrame ir frameStart (ls, enc))
    (lower : AtomRefines ir (ls, enc) false lo x)
    (upper : AtomRefines ir (ls, enc) false hi y)
    (lhs
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ enc.cmds
          → InputsFit ir ls σ assign
          → first ≤ (x σ assign).asInt)
    (rhs
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ enc.cmds
          → InputsFit ir ls σ assign
          → (y σ assign).asInt ≤ top)
    (cf : ∀ k, FlagMonotone (cond k)) (vf : ∀ k, FlagMonotone (value k))
    (pred : ∀ k, ScalarRefines ir (TypedFrame ir frameStart) true (cond k) (tests k))
    (values : ∀ k, ShapedAction ir frameStart s (value k) (val k))
    (dflag : FlagMonotone default)
    (df : ShapedAction ir frameStart s default d)
    (ok
      : (runLower (pickFoldBody last lo hi cond value default s first top) ir ls
          enc).2.unsupported
        = none)
    : let r := runLower (pickFoldBody last lo hi cond value default s first top) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
          (fun σ assign =>
            evalFold (if last then .last else .first) (x σ assign).asInt
              (y σ assign).asInt (fun k => (tests k σ assign).asBool)
              (fun k => val k σ assign) (d σ assign)) := by
  dsimp only
  unfold pickFoldBody at ok ⊢
  dsimp only at ok ⊢
  by_cases large : (if top < first then 0 else top - first + 1) > SPLIT_LIMIT
  · rw [ite_eq_left large, runLower_bind, runLower_lift] at ok
    exact (unsupported_ne_none _ enc ((FlagMonotone.defaultVal s) ir ls _ ok)).elim
  · rw [ite_eq_right large] at ok ⊢
    let indices := if last then (interval first top).reverse else interval first top
    obtain ⟨mid, step, value⟩ := pickFoldExec_refines (tests := foldTestDenotes false x y tests)
      indices inv (foldTestAction_flag false lo hi cf) vf
      (fun k _ _ st pre => foldTestAction_refines k st (lower.mono pre) (upper.mono pre) (pred k))
      values dflag df ok
    refine ⟨mid, step, value.congr ?_⟩
    intro σ assign hok hm fit
    have a := lhs σ assign hok (step.script.models hm) (step.restrict σ assign fit)
    have b := rhs σ assign hok (step.script.models hm) (step.restrict σ assign fit)
    have sd : (if last then FoldKind.last else FoldKind.first) = .sum ∨
        (if last then FoldKind.last else FoldKind.first) = .max → ∃ n : Int, d σ assign = .int n := by
      cases last <;> simp
    rw [evalFold_guarded _ a b _ _ _ sd]
    cases last <;> simp [indices, foldList, foldTestDenotes, foldTest, IrVal.asBool]

private def pickFoldWideBody (last : Bool) (lo hi : Tm) (cond : Int → LM Tm)
    (value : Int → LM Val) (fallback : LM Val) (srt : Srt) (first top : Int)
    : LM Val := do
  let count := if top < first then 0 else top - first + 1
  if count > SPLIT_LIMIT then
    Smt.unsupported s!"a fold over [{first}, {top}]"
    defaultVal srt
  else
    let r : FoldLoopState ←
      forIn [:count.toNat] (.int 0, #[], #[], none, none)
        (fun off s =>
          pickWide lo hi cond value
            (if last then top - Int.ofNat off else first + Int.ofNat off) s)
    if let some v := r.2.2.2.2 then return v
    finishPicks (pickProjection r) fallback

private theorem pickFoldWideBody_run (ir : Ir) (ls : LState) (enc : Smt.Enc)
    (last : Bool) (lo hi : Tm) (cond : Int → LM Tm) (value : Int → LM Val)
    (fallback : LM Val) (srt : Srt) (first top : Int)
    : runLower (pickFoldWideBody last lo hi cond value fallback srt first top) ir ls enc
      = runLower (pickFoldBody last lo hi cond value fallback srt first top) ir ls
          enc := by
  unfold pickFoldWideBody pickFoldBody
  dsimp only
  by_cases large : (if top < first then 0 else top - first + 1) > SPLIT_LIMIT
  · rw [ite_eq_left large, ite_eq_left large]
  · rw [ite_eq_right large, ite_eq_right large]
    exact pickWide_noEarly last lo hi cond value first top fallback

private def pickFoldTail (last : Bool) (f : Nat) (env : BEnv) (node : Node) (lo hi : Tm)
    : LM Val := do
  let (some first, _) ← Smt.range lo
  | do
    Smt.unsupported "a fold with an unbounded lower bound"
    defaultVal node.srt
  let (_, some top) ← Smt.range hi
  | do
    Smt.unsupported "a fold with an unbounded upper bound"
    defaultVal node.srt
  let envAt := fun k => env.insert (bvarId node.args[0]!) (.int k)
  let cond := fun k => normScalar (Fuel.lowerS f (envAt k) node.args[3]!)
  let value := fun k => Fuel.lowerV f (envAt k) node.args[4]!
  pickFoldWideBody last lo hi cond value (Fuel.lowerV f env node.args[5]!) node.srt first
    top

private def pickFoldPrelude (last : Bool) (f : Nat) (env : BEnv) (node : Node)
    : LM Val := do
  let lo ← normScalar (Fuel.lowerS f env node.args[1]!)
  let hi ← normScalar (Fuel.lowerS f env node.args[2]!)
  pickFoldTail last f env node lo hi

private theorem pickFinish_eq (s : FoldLoopState) (fallback : LM Val)
    : (do
        if let some v := s.2.2.2.2 then return v
        let out ←
          match s.2.2.2.1 with
          | some v => pure v
          | none => fallback
        forIn s.2.2.1.reverse out (fun p a => do return .yield (← iteVal p.1 p.2 a)))
      = (do
          if let some v := s.2.2.2.2 then return v
          finishPicks (pickProjection s) fallback) := by
  cases s.2.2.2.2
  · simp only [finishPicks, pickProjection]
    cases s.2.2.2.1
    all_goals
      apply bindLM_congr
      intro a
      rfl
  · rfl

set_option maxHeartbeats 650000 in
private theorem lowerFold_pick_exec (f : Nat) (env : BEnv) (node : Node) (last : Bool)
    : Fuel.lowerFold (f + 1) env node (if last then .last else .first)
      = pickFoldPrelude last f env node := by
  have firstMax : (FoldKind.first == .max) = false := rfl
  have firstAll : (FoldKind.first == .all) = false := rfl
  have firstSum : (FoldKind.first == .sum) = false := rfl
  have firstLast : (FoldKind.first == .last) = false := rfl
  have lastMax : (FoldKind.last == .max) = false := rfl
  have lastAll : (FoldKind.last == .all) = false := rfl
  have lastSum : (FoldKind.last == .sum) = false := rfl
  cases last <;>
    simp only [Bool.false_eq_true, ↓reduceIte, Fuel.lowerFold.eq_1, firstMax, firstAll, firstSum,
      firstLast, lastMax, lastAll, lastSum, Bool.false_and, Bool.false_or,
      beq_self_eq_true, pickFoldPrelude, pickFoldTail, pickFoldWideBody, pickWide, normScalar,
      foldGate, foldCondition, bind_assoc, pure_bind]
  all_goals
    refine bindLM_congr (Fuel.lowerS f env node.args[1]!) ?_
    intro a
    refine bindLM_congr (liftM (Smt.norm a)) ?_
    intro l
    refine bindLM_congr (Fuel.lowerS f env node.args[2]!) ?_
    intro b
    refine bindLM_congr (liftM (Smt.norm b)) ?_
    intro h
    refine bindLM_congr (liftM (Smt.range l)) ?_
    intro p
    rcases p with ⟨lo, u⟩
    cases lo with
    | none => rfl
    | some first =>
      refine bindLM_congr (liftM (Smt.range h)) ?_
      intro q
      rcases q with ⟨_, hi⟩
      cases hi with
      | none => rfl
      | some top =>
        apply ite_congr rfl (fun _ => rfl)
        intro _
        apply numericLoopCongr
        · intro off st
          rfl
        · intro p
          cases he : p.2.2.2.2
          · have hf := pickFinish_eq p (Fuel.lowerV f env node.args[5]!)
            rw [he] at hf
            exact hf
          · rfl

private theorem pickFoldTail_refines {ir : Ir} {ls : LState} {enc : Smt.Enc} {last : Bool}
    {f : Nat} {env : BEnv} {node : Node} {lo hi : Tm} {x y d : Denotation}
    {tests val : Int → Denotation} {s : Srt} (sort : node.srt = s)
    (inv : TypedFrame ir frameStart (ls, enc))
    (lower : AtomRefines ir (ls, enc) false lo x)
    (upper : AtomRefines ir (ls, enc) false hi y)
    (pred
      : ∀ k,
          ScalarRefines ir (TypedFrame ir frameStart) true
            (Fuel.lowerS f (env.insert (bvarId node.args[0]!) (.int k))
              node.args[3]!) (tests k))
    (vals
      : ∀ k,
          ShapedAction ir frameStart s
            (Fuel.lowerV f (env.insert (bvarId node.args[0]!) (.int k))
              node.args[4]!) (val k))
    (deflt : ShapedAction ir frameStart s (Fuel.lowerV f env node.args[5]!) d)
    (ok : (runLower (pickFoldTail last f env node lo hi) ir ls enc).2.unsupported = none)
    : let r := runLower (pickFoldTail last f env node lo hi) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
          (fun σ assign =>
            evalFold (if last then .last else .first) (x σ assign).asInt
              (y σ assign).asInt (fun k => (tests k σ assign).asBool)
              (fun k => val k σ assign) (d σ assign)) := by
  dsimp only
  unfold pickFoldTail at ok ⊢
  simp only [runLower_bind, runLower_lift] at ok ⊢
  have hlo := Smt.range_spec inv.wf lower.sort
  generalize he : (Smt.range lo).run enc = loR at hlo ok ⊢
  rcases loR with ⟨⟨first, _⟩, encLo⟩
  cases first with
  | none =>
      simp only [runLower_bind, runLower_lift] at ok
      exact (unsupported_ne_none _ encLo ((FlagMonotone.defaultVal _) ir ls _ ok)).elim
  | some l =>
      simp only [runLower_bind, runLower_lift] at ok ⊢
      have mid := inv.extendSmt hlo.stable.wf hlo.stable.extension
      have elo := LoweringExtension.ofSmt inv.input hlo.stable.conservative
      have hi' := upper.mono elo
      have hhi := Smt.range_spec mid.wf hi'.sort
      generalize he' : (Smt.range hi).run encLo = hiR at hhi ok ⊢
      rcases hiR with ⟨⟨_, top⟩, encHi⟩
      cases top with
      | none =>
          simp only [runLower_bind, runLower_lift] at ok
          exact (unsupported_ne_none _ encHi ((FlagMonotone.defaultVal _) ir ls _ ok)).elim
      | some h =>
          rw [pickFoldWideBody_run, sort] at ok ⊢
          have ehi := LoweringExtension.ofSmt mid.input hhi.stable.conservative
          have pre := elo.trans ehi
          have after := mid.extendSmt hhi.stable.wf hhi.stable.extension
          have lb := foldLowerBound inv lower (first := l) (by rw [he])
          have ub := foldUpperBound mid hi' (top := h) (by rw [he'])
          obtain ⟨out, step, value⟩ :=
            pickFoldBody_refines (last := last) l h after (lower.mono pre)
              (upper.mono pre)
              (fun σ assign hok hm fit =>
                lb σ assign hok (pre.script.models hm) (pre.restrict σ assign fit))
              (fun σ assign hok hm fit =>
                ub σ assign hok (ehi.script.models hm) (ehi.restrict σ assign fit))
              (fun _ => normScalar_flag ((fuelFlags f).lowerS _ _))
              (fun _ => (fuelFlags f).lowerV _ _) (fun k => normScalar_typed (pred k))
              vals ((fuelFlags f).lowerV _ _) deflt ok
          exact ⟨out, pre.trans step, value⟩

private theorem pickFoldPrelude_run (last : Bool) (f : Nat) (env : BEnv) (node : Node)
    (ir : Ir) (ls : LState) (enc : Smt.Enc)
    : let lo := runLower (normScalar (Fuel.lowerS f env node.args[1]!)) ir ls enc
      let hi := runLower (normScalar (Fuel.lowerS f env node.args[2]!)) ir lo.1.2 lo.2
      runLower (pickFoldPrelude last f env node) ir ls enc
      = runLower (pickFoldTail last f env node lo.1.1 hi.1.1) ir hi.1.2 hi.2 := by
  simp only [pickFoldPrelude, runLower_bind]

private theorem pickFoldTail_flag (last : Bool) (f : Nat) (env : BEnv) (node : Node)
    (lo hi : Tm)
    : FlagMonotone (pickFoldTail last f env node lo hi) := by
  unfold pickFoldTail
  refine FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.range lo)) fun rlo => ?_
  rcases rlo with ⟨loB, _⟩
  cases loB with
  | none =>
      exact FlagMonotone.bind (FlagMonotone.unsupported _) fun _ => FlagMonotone.defaultVal _
  | some l =>
      refine FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.range hi)) fun rhi => ?_
      rcases rhi with ⟨_, hiB⟩
      cases hiB with
      | none =>
          exact FlagMonotone.bind (FlagMonotone.unsupported _) fun _ => FlagMonotone.defaultVal _
      | some h =>
          intro ir ls enc hs
          rw [pickFoldWideBody_run] at hs
          let cond :=
            fun k =>
              normScalar
                (Fuel.lowerS f (env.insert (bvarId node.args[0]!) (.int k)) node.args[3]!)
          let value :=
            fun k =>
              Fuel.lowerV f (env.insert (bvarId node.args[0]!) (.int k)) node.args[4]!
          let d := Fuel.lowerV f env node.args[5]!
          have flag
              : FlagMonotone (pickFoldBody last lo hi cond value d node.srt l h) := by
            unfold pickFoldBody pickFoldExec
            refine FlagMonotone.ite _ _ _ ?_ ?_
            · exact FlagMonotone.bind (FlagMonotone.unsupported _)
                fun _ => FlagMonotone.defaultVal _
            · refine FlagMonotone.bind (FlagMonotone.forList _ _ _
                (pickCollectStep_flag (foldTestAction_flag false lo hi
                  (fun _ => normScalar_flag ((fuelFlags f).lowerS _ _))) (fun _ => (fuelFlags f).lowerV _ _))) ?_
              exact fun p => finishPicks_flag p ((fuelFlags f).lowerV _ _)
          exact flag ir ls enc hs

private theorem lowerFold_pick_refines {ir : Ir} {f : Nat} {env : BEnv} {node : Node}
    {x y d : Denotation} {tests val : Int → Denotation} (last : Bool)
    (lower
      : ScalarRefines ir (TypedFrame ir frameStart) false
          (Fuel.lowerS f env node.args[1]!) x)
    (upper
      : ScalarRefines ir (TypedFrame ir frameStart) false
          (Fuel.lowerS f env node.args[2]!) y)
    (pred
      : ∀ k,
          ScalarRefines ir (TypedFrame ir frameStart) true
            (Fuel.lowerS f (env.insert (bvarId node.args[0]!) (.int k))
              node.args[3]!) (tests k))
    (vals
      : ∀ k,
          ShapedAction ir frameStart node.srt
            (Fuel.lowerV f (env.insert (bvarId node.args[0]!) (.int k))
              node.args[4]!) (val k))
    (deflt : ShapedAction ir frameStart node.srt (Fuel.lowerV f env node.args[5]!) d)
    : ShapedAction ir frameStart node.srt
        (Fuel.lowerFold (f + 1) env node (if last then .last else .first))
        (fun σ assign =>
          evalFold (if last then .last else .first) (x σ assign).asInt (y σ assign).asInt
            (fun k => (tests k σ assign).asBool) (fun k => val k σ assign)
            (d σ assign)) := by
  rw [lowerFold_pick_exec]
  intro ls enc inv
  let lo := runLower (normScalar (Fuel.lowerS f env node.args[1]!)) ir ls enc
  let hi := runLower (normScalar (Fuel.lowerS f env node.args[2]!)) ir lo.1.2 lo.2
  dsimp only
  rw [pickFoldPrelude_run]
  intro ok
  have hu := pickFoldTail_flag last f env node lo.1.1 hi.1.1 ir hi.1.2 hi.2 ok
  have hl := normScalar_flag ((fuelFlags f).lowerS env node.args[2]!) ir lo.1.2 lo.2 hu
  obtain ⟨mid, step, va⟩ := normScalar_typed lower ls enc inv hl
  obtain ⟨after, ext, vb⟩ := normScalar_typed upper lo.1.2 lo.2 mid hu
  obtain ⟨out, rest, value⟩ := pickFoldTail_refines (last := last) rfl after
    (va.mono ext) vb pred vals deflt ok
  exact ⟨out, step.trans (ext.trans rest), value⟩

end

section

attribute [local irreducible] runLower

private def applyMaxIndex (default : LM Tm) (v : Val) : LM Val := do
  let .s last := v | return v
  return .s (← Smt.maxT (← default) last)

private theorem applyMaxIndex_flag (d : LM Tm) (h : FlagMonotone d) (v : Val)
    : FlagMonotone (applyMaxIndex d v) := by
  cases v
  · unfold applyMaxIndex
    exact FlagMonotone.bind h fun a =>
      FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.maxT a _)) fun _ => FlagMonotone.pure _
  · exact FlagMonotone.pure _

private theorem applyMaxIndex_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {default : LM Tm} {v : Val} {x y d : Denotation} {tests : Int → Denotation}
    (inv : TypedFrame ir frameStart (ls, enc))
    (last
      : ValRefines ir (ls, enc) .int v
          (fun σ assign =>
            evalFold .last (x σ assign).asInt (y σ assign).asInt
              (fun k => (tests k σ assign).asBool) IrVal.int (d σ assign)))
    (df : ScalarRefines ir (TypedFrame ir frameStart) false default d)
    (ok : (runLower (applyMaxIndex default v) ir ls enc).2.unsupported = none)
    : let r := runLower (applyMaxIndex default v) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValRefines ir (r.1.2, r.2) .int r.1.1
          (fun σ assign =>
            evalFold .max (x σ assign).asInt (y σ assign).asInt
              (fun k => (tests k σ assign).asBool) IrVal.int (d σ assign)) := by
  cases v with
  | a av => exact last.sort.elim
  | s t =>
      let m := runLower default ir ls enc
      let r := (Smt.maxT m.1.1 t).run m.2
      have hr
          : runLower (applyMaxIndex default (.s t)) ir ls enc
            = ((.s r.1, m.1.2), r.2) := by
        simp only [applyMaxIndex, runLower_bind, runLower_lift, runLower_pure, m, r]
      rw [hr] at ok
      dsimp only
      rw [hr]
      have hm : m.2.unsupported = none := KeepsFlag.maxT m.1.1 t m.2 ▸ ok
      obtain ⟨mid, step, dv⟩ := df ls enc inv hm
      let lastAt := (AtomRefines.ofIntVal last).mono step
      have spec := Smt.maxT_spec mid.wf dv.sort lastAt.sort
      have term := AtomRefines.int₂ mid.wf dv lastAt (fun a b => .int (max a b)) spec
      have out := mid.extendSmt spec.extension.wf spec.extension.extension
      have ext := LoweringExtension.ofSmt mid.input spec.extension
      refine ⟨out, step.trans ext, ⟨term.sort, ?_⟩⟩
      intro σ assign hok hmodel fit
      change ofSmt (r.1.eval σ) = _
      have dd :=
        dv.value_eq σ assign hok (ext.script.models hmodel) (ext.restrict σ assign fit)
      have j := dv.sort.eval_int mid.wf (ext.script.models hmodel)
      rw [j] at dd
      obtain ⟨k, hk⟩ : ∃ k : Int, d σ assign = .int k := ⟨_, dd.symm⟩
      rw [term.value_eq σ assign hok hmodel fit, hk, evalFold_maxIndex]
      rfl

private def maxWideBody (lo hi : Tm) (cond : Int → LM Tm) (value : Int → LM Val)
    (fallback : LM Val) (default : LM Tm) (srt : Srt) (first top : Int)
    : LM Val := do
  let count := if top < first then 0 else top - first + 1
  if count > SPLIT_LIMIT then
    Smt.unsupported s!"a fold over [{first}, {top}]"
    defaultVal srt
  else
    let r : FoldLoopState ←
      forIn [:count.toNat] (.int 0, #[], #[], none, none)
        (fun off s => pickWide lo hi cond value (top - Int.ofNat off) s)
    if let some v := r.2.2.2.2 then return v
    let selected ← finishPicks (pickProjection r) fallback
    applyMaxIndex default selected

private theorem maxWideBody_run {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (lo hi : Tm) (cond : Int → LM Tm) (value : Int → LM Val)
    (fallback : LM Val) (default : LM Tm) (srt : Srt) (first top : Int)
    (ok
      : (runLower (maxWideBody lo hi cond value fallback default srt first top) ir ls
          enc).2.unsupported
        = none)
    : runLower (maxWideBody lo hi cond value fallback default srt first top) ir ls enc
      = runLower
          (pickFoldBody true lo hi cond value fallback srt first top
            >>= applyMaxIndex default)
          ir ls enc := by
  let count := if top < first then 0 else top - first + 1
  by_cases large : count > SPLIT_LIMIT
  · unfold maxWideBody at ok
    dsimp only at ok
    rw [ite_eq_left large, runLower_bind, runLower_lift] at ok
    exact (unsupported_ne_none _ enc ((FlagMonotone.defaultVal srt) ir ls _ ok)).elim
  · unfold maxWideBody
    dsimp only
    rw [ite_eq_right large]
    have he : (runLower (forIn [:count.toNat] ((.int 0, #[], #[], none, none) : FoldLoopState)
        (fun off s => pickWide lo hi cond value (top - Int.ofNat off) s)) ir ls enc).1.1.2.2.2.2 = none := by
      rw [Std.Legacy.Range.forIn_eq_forIn_range', rangePoints]
      exact runLower_forIn_inv _ (fun s : FoldLoopState => s.2.2.2.2 = none) _ _ _ _
        (fun off s l e h => by
          have hs := pickWide_early (ir := ir) (ls := l) (enc := e) lo hi cond value
            (top - Int.ofNat off) s h
          cases he : (runLower (pickWide lo hi cond value (top - Int.ofNat off) s) ir l e).1.1 <;>
            simpa only [he] using hs) rfl
    have firstRun := pickFoldWideBody_run ir ls enc true lo hi cond value fallback srt first top
    unfold pickFoldWideBody at firstRun
    simp only [↓reduceIte] at firstRun
    dsimp only [count] at he
    rw [ite_eq_right large, runLower_bind] at firstRun
    dsimp only at firstRun
    rw [he] at firstRun
    rw [runLower_bind]
    dsimp only
    rw [he, runLower_bind, firstRun]
    rw [runLower_bind]

private def maxIndexTail (f : Nat) (env : BEnv) (node : Node) (lo hi : Tm) : LM Val := do
  let (some first, _) ← Smt.range lo
  | do
    Smt.unsupported "a fold with an unbounded lower bound"
    defaultVal node.srt
  let (_, some top) ← Smt.range hi
  | do
    Smt.unsupported "a fold with an unbounded upper bound"
    defaultVal node.srt
  let envAt := fun k => env.insert (bvarId node.args[0]!) (.int k)
  let cond := fun k => normScalar (Fuel.lowerS f (envAt k) node.args[3]!)
  let value := fun k => Fuel.lowerV f (envAt k) node.args[4]!
  maxWideBody lo hi cond value (Fuel.lowerV f env node.args[5]!)
    (Fuel.lowerS f env node.args[5]!) node.srt first top

private def maxIndexPrelude (f : Nat) (env : BEnv) (node : Node) : LM Val := do
  let lo ← normScalar (Fuel.lowerS f env node.args[1]!)
  let hi ← normScalar (Fuel.lowerS f env node.args[2]!)
  maxIndexTail f env node lo hi

set_option maxHeartbeats 650000 in
private theorem lowerFold_maxIndex_exec (f : Nat) (env : BEnv) (node : Node)
    (index : node.args[4]! = node.args[0]!)
    : Fuel.lowerFold (f + 1) env node .max = maxIndexPrelude f env node := by
  have lastMax : (FoldKind.last == .max) = false := rfl
  have lastAll : (FoldKind.last == .all) = false := rfl
  have lastSum : (FoldKind.last == .sum) = false := rfl
  simp only [Bool.false_eq_true, ↓reduceIte, Fuel.lowerFold.eq_1, index, lastMax, lastAll,
    lastSum, Bool.false_or, Bool.true_and, beq_self_eq_true, maxIndexPrelude, maxIndexTail,
    maxWideBody, pickWide, normScalar, foldGate, foldCondition, bind_assoc, pure_bind]
  refine bindLM_congr (Fuel.lowerS f env node.args[1]!) ?_
  intro a
  refine bindLM_congr (liftM (Smt.norm a)) ?_
  intro l
  refine bindLM_congr (Fuel.lowerS f env node.args[2]!) ?_
  intro b
  refine bindLM_congr (liftM (Smt.norm b)) ?_
  intro h
  refine bindLM_congr (liftM (Smt.range l)) ?_
  intro p
  rcases p with ⟨lo, u⟩
  cases lo with
  | none => rfl
  | some first =>
      refine bindLM_congr (liftM (Smt.range h)) ?_
      intro q
      rcases q with ⟨_, hi⟩
      cases hi with
      | none => rfl
      | some top =>
          apply ite_congr rfl (fun _ => rfl)
          intro _
          apply numericLoopCongr
          · intro off st
            rfl
          · intro p
            cases p.2.2.2.2
            · unfold finishPicks pickProjection
              cases p.2.2.2.1 with
              | none =>
                  rw [bind_assoc]
                  apply bindLM_congr
                  intro a
                  apply bindLM_congr
                  intro v
                  cases v <;> rfl
              | some a =>
                  rw [bind_assoc, pure_bind]
                  apply bindLM_congr
                  intro v
                  cases v <;> rfl
            · rfl

private theorem maxWideBody_refines {ir : Ir} {ls : LState} {enc : Smt.Enc} {lo hi : Tm}
    {x y d : Denotation} {cond : Int → LM Tm} {tests : Int → Denotation}
    {value : Int → LM Val} {fallback : LM Val} {default : LM Tm} (first top : Int)
    (inv : TypedFrame ir frameStart (ls, enc))
    (lower : AtomRefines ir (ls, enc) false lo x)
    (upper : AtomRefines ir (ls, enc) false hi y)
    (lhs
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ enc.cmds
          → InputsFit ir ls σ assign
          → first ≤ (x σ assign).asInt)
    (rhs
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ enc.cmds
          → InputsFit ir ls σ assign
          → (y σ assign).asInt ≤ top)
    (cf : ∀ k, FlagMonotone (cond k)) (vf : ∀ k, FlagMonotone (value k))
    (pred : ∀ k, ScalarRefines ir (TypedFrame ir frameStart) true (cond k) (tests k))
    (values : ∀ k, ShapedAction ir frameStart .int (value k) (fun _ _ => .int k))
    (fbFlag : FlagMonotone fallback) (fb : ShapedAction ir frameStart .int fallback d)
    (dfFlag : FlagMonotone default)
    (df : ScalarRefines ir (TypedFrame ir frameStart) false default d)
    (ok
      : (runLower (maxWideBody lo hi cond value fallback default .int first top) ir ls
          enc).2.unsupported
        = none)
    : let r :=
        runLower (maxWideBody lo hi cond value fallback default .int first top) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValRefines ir (r.1.2, r.2) .int r.1.1
          (fun σ assign =>
            evalFold .max (x σ assign).asInt (y σ assign).asInt
              (fun k => (tests k σ assign).asBool) IrVal.int (d σ assign)) := by
  have hr := maxWideBody_run lo hi cond value fallback default .int first top ok
  dsimp only
  rw [hr, runLower_bind] at ok ⊢
  let mid := runLower (pickFoldBody true lo hi cond value fallback .int first top) ir ls enc
  have hm := applyMaxIndex_flag default dfFlag mid.1.1 ir mid.1.2 mid.2 ok
  obtain ⟨step, ext, last⟩ := pickFoldBody_refines (last := true) first top inv lower upper lhs rhs
    cf vf pred values fbFlag fb hm
  obtain ⟨out, rest, val⟩ := applyMaxIndex_refines step last.val df ok
  exact ⟨out, ext.trans rest, val⟩

private theorem maxWideBody_flag (lo hi : Tm) (cond : Int → LM Tm) (value : Int → LM Val)
    (fallback : LM Val) (default : LM Tm) (srt : Srt) (first top : Int)
    (cf : ∀ k, FlagMonotone (cond k)) (vf : ∀ k, FlagMonotone (value k))
    (fb : FlagMonotone fallback) (df : FlagMonotone default)
    : FlagMonotone (maxWideBody lo hi cond value fallback default srt first top) := by
  intro ir ls enc ok
  have hr := maxWideBody_run lo hi cond value fallback default srt first top ok
  rw [hr] at ok
  have h : FlagMonotone (pickFoldBody true lo hi cond value fallback srt first top) := by
    unfold pickFoldBody pickFoldExec
    refine FlagMonotone.ite _ _ _ ?_ ?_
    · exact FlagMonotone.bind (FlagMonotone.unsupported _) fun _ => FlagMonotone.defaultVal _
    · refine FlagMonotone.bind (FlagMonotone.forList _ _ _
        (pickCollectStep_flag (foldTestAction_flag false lo hi cf) vf)) ?_
      exact fun p => finishPicks_flag p fb
  exact (h.bind (applyMaxIndex_flag default df)) ir ls enc ok

private theorem maxIndexTail_refines {ir : Ir} {ls : LState} {enc : Smt.Enc} {f : Nat}
    {env : BEnv} {node : Node} {lo hi : Tm} {x y d : Denotation}
    {tests : Int → Denotation} (sort : node.srt = .int)
    (inv : TypedFrame ir frameStart (ls, enc))
    (lower : AtomRefines ir (ls, enc) false lo x)
    (upper : AtomRefines ir (ls, enc) false hi y)
    (pred
      : ∀ k,
          ScalarRefines ir (TypedFrame ir frameStart) true
            (Fuel.lowerS f (env.insert (bvarId node.args[0]!) (.int k))
              node.args[3]!) (tests k))
    (vals
      : ∀ k,
          ShapedAction ir frameStart .int
            (Fuel.lowerV f (env.insert (bvarId node.args[0]!) (.int k))
              node.args[4]!) (fun _ _ => .int k))
    (fallback : ShapedAction ir frameStart .int (Fuel.lowerV f env node.args[5]!) d)
    (deflt
      : ScalarRefines ir (TypedFrame ir frameStart) false
          (Fuel.lowerS f env node.args[5]!) d)
    (ok : (runLower (maxIndexTail f env node lo hi) ir ls enc).2.unsupported = none)
    : let r := runLower (maxIndexTail f env node lo hi) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValRefines ir (r.1.2, r.2) .int r.1.1
          (fun σ assign =>
            evalFold .max (x σ assign).asInt (y σ assign).asInt
              (fun k => (tests k σ assign).asBool) IrVal.int (d σ assign)) := by
  dsimp only
  unfold maxIndexTail at ok ⊢
  simp only [runLower_bind, runLower_lift] at ok ⊢
  have hlo := Smt.range_spec inv.wf lower.sort
  generalize he : (Smt.range lo).run enc = loR at hlo ok ⊢
  rcases loR with ⟨⟨first, _⟩, encLo⟩
  cases first with
  | none =>
      simp only [runLower_bind, runLower_lift] at ok
      exact (unsupported_ne_none _ encLo ((FlagMonotone.defaultVal _) ir ls _ ok)).elim
  | some l =>
      simp only [runLower_bind, runLower_lift] at ok ⊢
      have mid := inv.extendSmt hlo.stable.wf hlo.stable.extension
      have elo := LoweringExtension.ofSmt inv.input hlo.stable.conservative
      have hi' := upper.mono elo
      have hhi := Smt.range_spec mid.wf hi'.sort
      generalize he' : (Smt.range hi).run encLo = hiR at hhi ok ⊢
      rcases hiR with ⟨⟨_, top⟩, encHi⟩
      cases top with
      | none =>
          simp only [runLower_bind, runLower_lift] at ok
          exact (unsupported_ne_none _ encHi ((FlagMonotone.defaultVal _) ir ls _ ok)).elim
      | some h =>
          rw [sort] at ok ⊢
          have ehi := LoweringExtension.ofSmt mid.input hhi.stable.conservative
          have pre := elo.trans ehi
          have after := mid.extendSmt hhi.stable.wf hhi.stable.extension
          have lb := foldLowerBound inv lower (first := l) (by rw [he])
          have ub := foldUpperBound mid hi' (top := h) (by rw [he'])
          obtain ⟨out, step, value⟩ :=
            maxWideBody_refines l h after (lower.mono pre) (upper.mono pre)
              (fun σ assign hok hm fit =>
                lb σ assign hok (pre.script.models hm) (pre.restrict σ assign fit))
              (fun σ assign hok hm fit =>
                ub σ assign hok (ehi.script.models hm) (ehi.restrict σ assign fit))
              (fun _ => normScalar_flag ((fuelFlags f).lowerS _ _))
              (fun _ => (fuelFlags f).lowerV _ _) (fun k => normScalar_typed (pred k))
              vals ((fuelFlags f).lowerV _ _) fallback ((fuelFlags f).lowerS _ _) deflt ok
          exact ⟨out, pre.trans step, value⟩

private theorem maxIndexTail_flag (f : Nat) (env : BEnv) (node : Node) (lo hi : Tm)
    : FlagMonotone (maxIndexTail f env node lo hi) := by
  unfold maxIndexTail
  refine FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.range lo)) fun rlo => ?_
  rcases rlo with ⟨loB, _⟩
  cases loB with
  | none =>
      exact FlagMonotone.bind (FlagMonotone.unsupported _) fun _ => FlagMonotone.defaultVal _
  | some l =>
      refine FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.range hi)) fun rhi => ?_
      rcases rhi with ⟨_, hiB⟩
      cases hiB with
      | none =>
          exact FlagMonotone.bind (FlagMonotone.unsupported _) fun _ => FlagMonotone.defaultVal _
      | some h =>
          exact maxWideBody_flag lo hi _ _ _ _ node.srt l h
            (fun _ => normScalar_flag ((fuelFlags f).lowerS _ _)) (fun _ => (fuelFlags f).lowerV _ _)
            ((fuelFlags f).lowerV _ _) ((fuelFlags f).lowerS _ _)

private theorem lowerFold_maxIndex_refines {ir : Ir} {f : Nat} {env : BEnv} {node : Node}
    {x y d : Denotation} {tests : Int → Denotation}
    (sort : node.srt = .int) (index : node.args[4]! = node.args[0]!)
    (lower
      : ScalarRefines ir (TypedFrame ir frameStart) false
          (Fuel.lowerS f env node.args[1]!) x)
    (upper
      : ScalarRefines ir (TypedFrame ir frameStart) false
          (Fuel.lowerS f env node.args[2]!) y)
    (pred
      : ∀ k,
          ScalarRefines ir (TypedFrame ir frameStart) true
            (Fuel.lowerS f (env.insert (bvarId node.args[0]!) (.int k))
              node.args[3]!) (tests k))
    (vals
      : ∀ k,
          ShapedAction ir frameStart .int
            (Fuel.lowerV f (env.insert (bvarId node.args[0]!) (.int k))
              node.args[4]!) (fun _ _ => .int k))
    (fallback : ShapedAction ir frameStart .int (Fuel.lowerV f env node.args[5]!) d)
    (deflt
      : ScalarRefines ir (TypedFrame ir frameStart) false
          (Fuel.lowerS f env node.args[5]!) d)
    : ValueRefines ir (TypedFrame ir frameStart) .int
        (Fuel.lowerFold (f + 1) env node .max)
        (fun σ assign =>
          evalFold .max (x σ assign).asInt (y σ assign).asInt
            (fun k => (tests k σ assign).asBool) IrVal.int (d σ assign)) := by
  rw [lowerFold_maxIndex_exec _ _ _ index]
  intro ls enc inv
  let lo := runLower (normScalar (Fuel.lowerS f env node.args[1]!)) ir ls enc
  let hi := runLower (normScalar (Fuel.lowerS f env node.args[2]!)) ir lo.1.2 lo.2
  let r := runLower (maxIndexTail f env node lo.1.1 hi.1.1) ir hi.1.2 hi.2
  have hr : runLower (maxIndexPrelude f env node) ir ls enc = r := by
    simp only [maxIndexPrelude, runLower_bind, r, hi, lo]
  dsimp only
  rw [hr]
  intro ok
  have hu := maxIndexTail_flag f env node lo.1.1 hi.1.1 ir hi.1.2 hi.2 ok
  have hl := normScalar_flag ((fuelFlags f).lowerS env node.args[2]!) ir lo.1.2 lo.2 hu
  obtain ⟨mid, step, va⟩ := normScalar_typed lower ls enc inv hl
  obtain ⟨after, ext, vb⟩ := normScalar_typed upper lo.1.2 lo.2 mid hu
  obtain ⟨out, rest, value⟩ := maxIndexTail_refines sort after
    (va.mono ext) vb pred vals fallback deflt ok
  exact ⟨out, step.trans (ext.trans rest), value⟩

end

end

private theorem advanceScan_run {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av f : Nat} {env : BEnv} {node : Node} {k : Int}
    (need : ls.scans.getD av 0 < k) (small : k - ls.scans.getD av 0 ≤ SPLIT_LIMIT)
    : let top := ls.scans.getD av 0
      runLower (Fuel.advanceScan (f + 1) av env node k) ir ls enc
      = runLower (forIn (List.range (k - top).toNat) () (advanceStep f av env node top))
          ir ls enc := by
  let top := ls.scans.getD av 0
  have h₁ : ¬ k ≤ ls.scans.getD av 0 := by omega
  have h₂ : ¬ k - ls.scans.getD av 0 > SPLIT_LIMIT := by omega
  unfold Fuel.advanceScan
  rw [runLower_bind, runLower_get]
  dsimp only
  rw [ite_eq_right h₁, ite_eq_right h₂]
  rw [Std.Legacy.Range.forIn_eq_forIn_range', rangePoints]
  rfl

private theorem advanceScan_loop {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {f av : Nat} {env : BEnv} {node : Node} {k : Int}
    {inv : LState × Smt.Enc → Prop}
    (st : inv (ls, enc)) (need : ls.scans.getD av 0 < k)
    (small : k - ls.scans.getD av 0 ≤ SPLIT_LIMIT)
    (step
      : ∀ (offset : Nat) l e,
          inv (l, e)
          → LoweringExtension ir (ls, enc) (l, e)
          → ls.scans.getD av 0 + (offset : Int) ≤ l.scans.getD av 0
          → let r :=
              runLower (advanceStep f av env node (ls.scans.getD av 0) offset ()) ir l e
            r.2.unsupported = none
            → inv (r.1.2, r.2)
              ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
              ∧ ls.scans.getD av 0 + 1 + (offset : Int) ≤ r.1.2.scans.getD av 0)
    (ok
      : (runLower (Fuel.advanceScan (f + 1) av env node k) ir ls enc).2.unsupported
        = none)
    : let r := runLower (Fuel.advanceScan (f + 1) av env node k) ir ls enc
      inv (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ k ≤ r.1.2.scans.getD av 0 := by
  let top := ls.scans.getD av 0
  let count := (k - top).toNat
  have hk : top + (count : Int) = k := by
    dsimp only [count]
    rw [Int.toNat_of_nonneg (by omega)]
    omega
  have run := advanceScan_run (ir := ir) (enc := enc) (f := f) (av := av)
    (env := env) (node := node) need small
  dsimp only at run ⊢
  rw [run] at ok ⊢
  have loop (start len : Nat) (l : LState) (e : Smt.Enc)
      (hi : inv (l, e)) (pre : LoweringExtension ir (ls, enc) (l, e))
      (hs : top + (start : Int) ≤ l.scans.getD av 0) :
      let r := runLower (forIn (List.range' start len) () (advanceStep f av env node top)) ir l e
      r.2.unsupported = none →
        inv (r.1.2, r.2) ∧ LoweringExtension ir (l, e) (r.1.2, r.2) ∧
          top + (start : Int) + (len : Int) ≤ r.1.2.scans.getD av 0 := by
    induction len generalizing start l e with
    | zero =>
        simp only [List.range'_zero, List.forIn_nil, runLower_pure]
        exact fun _ => ⟨hi, .refl _ _, by omega⟩
    | succ len ih =>
        dsimp only
        rw [List.range'_succ, List.forIn_cons, runLower_bind]
        have he :=
          advanceStep_run (ir := ir) (ls := l) (enc := e) f av env node top start ()
        dsimp only at he
        let mid := runLower (advanceStep f av env node top start ()) ir l e
        have ret : mid.1.1 = .yield () := by dsimp only [mid]; rw [he]
        change (runLower (match mid.1.1 with
          | .yield u => forIn (List.range' (start + 1) len) u (advanceStep f av env node top)
          | .done u => pure u) ir mid.1.2 mid.2).2.unsupported = none → _
        simp only [ret]
        intro final
        have flag := FlagMonotone.forList (List.range' (start + 1) len) ()
          (advanceStep f av env node top) (advanceStep_flag f av env node top)
        have ⟨hm, em, prog⟩ := step start l e hi pre hs (flag ir mid.1.2 mid.2 final)
        change top + 1 + (start : Int) ≤ mid.1.2.scans.getD av 0 at prog
        have ⟨hout, hext, bound⟩ := ih (start + 1) mid.1.2 mid.2 hm (pre.trans em) (by omega) final
        refine ⟨hout, em.trans hext, ?_⟩
        exact Int.le_trans
          (by omega
            : top + (start : Int) + ((len + 1 : Nat) : Int)
              ≤ top + ((start + 1 : Nat) : Int) + (len : Int))
          bound
  rw [List.range_eq_range'] at ok ⊢
  have ⟨out, ext, cover⟩ := loop 0 count ls enc st (.refl _ _) (by omega) ok
  refine ⟨out, ext, ?_⟩
  change k ≤ (runLower (forIn (List.range' 0 count) () (advanceStep f av env node top))
    ir ls enc).1.2.scans.getD av 0
  rw [← hk]
  have zero : ((0 : Nat) : Int) = 0 := rfl
  simpa only [zero, Int.add_zero] using cover

private theorem advanceScan_limit {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {f av : Nat} {env : BEnv} {node : Node} {k : Int}
    (need : ls.scans.getD av 0 < k)
    (ok
      : (runLower (Fuel.advanceScan (f + 1) av env node k) ir ls enc).2.unsupported
        = none)
    : k - ls.scans.getD av 0 ≤ SPLIT_LIMIT := by
  have h₁ : ¬ k ≤ ls.scans.getD av 0 := by omega
  by_cases large : k - ls.scans.getD av 0 > SPLIT_LIMIT
  · unfold Fuel.advanceScan at ok
    rw [runLower_bind, runLower_get] at ok
    dsimp only at ok
    rw [ite_eq_right h₁, ite_eq_left large, runLower_bind, runLower_lift, runLower_pure] at ok
    exact (unsupported_ne_none _ enc ok).elim
  · omega

private theorem advanceScan_refines {ir : Ir} (dag : IrWF ir)
    {ls : LState} {enc : Smt.Enc} (st : LoweringInvariant ir (ls, enc))
    {f av id : Nat} {key : Array Tm} {s : Srt} {scalar : Bool} {k : Int}
    (desc : ls.avs[av]? = some (.node id key)) (hi : id < ir.nodes.size)
    (hop : ir.nodes[id].op = .scan) (arity : 3 < ir.nodes[id].args.size)
    (need : ls.scans.getD av 0 < k)
    (previous
      : ∀ l e j,
          LoweringInvariant ir (l, e)
          → l.avs[av]? = some (.node id key)
          → 0 ≤ j
          → j ≤ l.scans.getD av 0
          → let n := ir.nodes[id]
            let r := runLower (Fuel.scanValue (f + 1) av (bindEnv n.bvs key) n j) ir l e
            r.2.unsupported = none
            → LoweringInvariant ir (r.1.2, r.2)
              ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
              ∧ AtomRefines ir (r.1.2, r.2) scalar r.1.1
                  (fun σ assign => (evalAV ir l σ assign av).apply j))
    (next
      : ∀ (j : Int) (prev : Tm),
          0 < j
          → let n := ir.nodes[id]
            let env :=
              ((bindEnv n.bvs key).insert (bvarId n.args[0]!) (.int j)).insert
                (bvarId n.args[1]!) prev
            ValueRefines ir (LoweringInvariant ir) s (Fuel.lowerV f env n.args[3]!)
              (fun σ assign => evalTm ir assign (evalBEnv σ env) n.args[3]!))
    (ok
      : (runLower
          (Fuel.advanceScan (f + 2) av (bindEnv ir.nodes[id].bvs key) ir.nodes[id] k) ir
          ls enc).2.unsupported
        = none)
    : let r :=
        runLower
          (Fuel.advanceScan (f + 2) av (bindEnv ir.nodes[id].bvs key) ir.nodes[id] k) ir
          ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ k ≤ r.1.2.scans.getD av 0 := by
  have small := advanceScan_limit need ok
  refine advanceScan_loop st need small ?_ ok
  intro off l e inv pre covered
  let start := ls.scans.getD av 0
  let j := start + 1 + (off : Int)
  let n := ir.nodes[id]
  let env := bindEnv n.bvs key
  let a := runLower (Fuel.scanValue (f + 1) av env n (j - 1)) ir l e
  let b := runLower (Fuel.scanStep (f + 1) env n (.int j) a.1.1) ir a.1.2 a.2
  have base := (st.scanPrefix av).1
  have hj : 0 < j := by dsimp only [j, start]; omega
  have old := (Array.getElem?_eq_some_iff.mp desc).1
  have hd := (pre.avs.2 av old).trans desc
  have hav := Nat.lt_of_lt_of_le old pre.avs.1
  have earlier := previous l e (j - 1) inv hd (by omega) (by omega)
  have hard : ir.nodes[id]! = n := getElem!_pos ir.nodes id hi
  dsimp only
  intro final
  have final' : (runLower (advanceStep (f + 1) av
      (bindEnv ir.nodes[id]!.bvs key) ir.nodes[id]! start off ()) ir l e).2.unsupported = none := by
    rw [hard]
    exact final
  have pass := advanceStep_refines (f := f + 1) hd start off () (by
    rw [hard]
    dsimp only
    intro hs
    exact ⟨(earlier hs).1, (earlier hs).2.1⟩) (by
    rw [hard]
    dsimp only
    intro _ hs
    have hb : b.2.unsupported = none := hs
    have ha := (fuelFlags (f + 1)).scanStep env n (.int j) a.1.1 ir a.1.2 a.2 hb
    obtain ⟨first, ext, prev⟩ := earlier ha
    have ad := (ext.avs.2 av hav).trans hd
    have prev := prev.congr (fun σ assign _ _ _ =>
      congrArg (·.apply (j - 1)) (evalAV_extends ext.avs.2 hav (ir := ir)
        (σ := σ) (assign := assign)).symm)
    exact ⟨s, scanStep_refines dag first ad hi hop arity hj prev (next j a.1.1 hj) hb⟩)
    covered final'
  rw [hard] at pass
  exact pass

private def scanFinish {α : Type} (av : Nat) (k : Int) (s : Srt)
    (r : (α × LState) × Smt.Enc) (ir : Ir)
    : (Val × LState) × Smt.Enc :=
  match r.1.2.cells[(av, k)]? with
  | some v => ((v, r.1.2), r.2)
  | none =>
      runLower
        (do
          Smt.unsupported "a scan cell"; defaultVal s)
        ir r.1.2 r.2

private theorem cellRaw_scan_positive {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av id f : Nat} {key : Array Tm} {node : Node}
    (desc : ls.avs[av]? = some (.node id key)) (lookup : ir.nodes[id]! = node)
    (hop : node.op = .scan) {k : Int} (hk : 0 < k)
    : runLower (Fuel.cellRaw (f + 2) av k) ir ls enc
      = scanFinish av k node.srt.elem
          (runLower (Fuel.advanceScan (f + 1) av (bindEnv node.bvs key) node k) ir ls enc)
          ir := by
  have kind : notStore ir (.node id key) := by simp [notStore, lookup, hop]
  have hn : ¬ k ≤ 0 := by omega
  rw [Fuel.cellRaw.eq_1, runLower_bind, skipStores_nonstore desc kind f k]
  simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
  rw [runLower_bind, runLower_avOf desc]
  dsimp only
  rw [runLower_bind, runLower_read]
  dsimp only
  rw [lookup]
  cases node with
  | mk op args srt bvs =>
      change op = .scan at hop
      subst op
      simp only [hn, ↓reduceIte, runLower_bind, runLower_get, scanFinish]
      generalize h : (runLower (Fuel.advanceScan (f + 1) av (bindEnv bvs key)
        ⟨.scan, args, srt, bvs⟩ k) ir ls enc).1.2.cells[(av, k)]? = r
      cases r <;> rfl

private theorem cell_scan_positive_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av id f : Nat} {key : Array Tm} {s : Srt} {k : Int}
    (desc : ls.avs[av]? = some (.node id key)) (hi : id < ir.nodes.size)
    (hop : ir.nodes[id].op = .scan) (hk : 0 < k) (missing : ls.cells[(av, k)]? = none)
    (advance
      : let n := ir.nodes[id]
        let r := runLower (Fuel.advanceScan (f + 1) av (bindEnv n.bvs key) n k) ir ls enc
        r.2.unsupported = none
        → LoweringInvariant ir (r.1.2, r.2)
          ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
          ∧ k ≤ r.1.2.scans.getD av 0)
    (typed
      : let n := ir.nodes[id]
        let r := runLower (Fuel.advanceScan (f + 1) av (bindEnv n.bvs key) n k) ir ls enc
        r.2.unsupported = none
        → ∀ v, r.1.2.cells[(av, k)]? = some v → ValSort r.1.2 r.2 s v)
    (ok : (runLower (Fuel.cell (f + 3) av k) ir ls enc).2.unsupported = none)
    : CellResult ir av k s (ls, enc) (runLower (Fuel.cell (f + 3) av k) ir ls enc) := by
  let node := ir.nodes[id]
  let mid := runLower (Fuel.advanceScan (f + 1) av (bindEnv node.bvs key) node k) ir ls enc
  rw [cell_missing missing, cellRaw_scan_positive desc (getElem!_pos ir.nodes id hi) hop hk]
    at ok ⊢
  cases hm : mid.1.2.cells[(av, k)]? with
  | none =>
      dsimp only [mid, node] at hm
      simp only [scanFinish, hm, runLower_bind, runLower_lift] at ok
      exact (unsupported_ne_none _ mid.2 (FlagMonotone.defaultVal _ ir mid.1.2 _ ok)).elim
  | some v =>
      have eq : scanFinish av k node.srt.elem mid ir = ((v, mid.1.2), mid.2) := by
        simp only [scanFinish, hm]
      change (scanFinish av k node.srt.elem mid ir).2.unsupported = none at ok
      rw [eq] at ok
      obtain ⟨out, step, _⟩ := advance ok
      obtain ⟨_, _, cached⟩ := out.cells av k v hm
      have old := (Array.getElem?_eq_some_iff.mp desc).1
      have value : ValRefines ir (mid.1.2, mid.2) s v
          (fun σ assign => (evalAV ir ls σ assign av).apply k) := by
        refine ⟨typed ok v hm, ?_⟩
        intro σ assign hok hσ fit
        rw [← evalAV_extends step.avs.2 old]
        exact cached.value_eq σ assign hok hσ fit
      change CellResult ir av k s (ls, enc) (((scanFinish av k node.srt.elem mid ir).1.1,
        insertCell (scanFinish av k node.srt.elem mid ir).1.2 av k
          (scanFinish av k node.srt.elem mid ir).1.1), (scanFinish av k node.srt.elem mid ir).2)
      rw [eq]
      apply CellResult.cache old ⟨out, step, value⟩
      intro bid path atom h _
      have hd := (step.avs.2 av old).trans desc
      rw [hd] at h
      cases h

private theorem scanValue_cached_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av f : Nat} {env : BEnv} {node : Node} {k : Int} {scalar : Bool}
    (st : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (asrt : descriptorSort ir ls av = some (.arr (if scalar then .bool else .int)))
    (hk : 0 < k) (computed : k ≤ ls.scans.getD av 0)
    : let r := runLower (Fuel.scanValue (f + 2) av env node k) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ AtomRefines ir (r.1.2, r.2) scalar r.1.1
          (fun σ assign => (evalAV ir ls σ assign av).apply k) := by
  obtain ⟨v, h⟩ := (st.scanPrefix av).2 k hk computed
  have hs := types.cached asrt h
  obtain ⟨_, _, val⟩ := st.cells av k v h
  have term : ∃ t, v = .s t ∧ Smt.AtomSort enc scalar t := by
    cases scalar <;> cases v
    · exact ⟨_, rfl, hs⟩
    · exact hs.elim
    · exact ⟨_, rfl, hs⟩
    · exact hs.elim
  obtain ⟨t, rfl, ht⟩ := term
  dsimp only
  rw [scanValue_cached hk h]
  exact ⟨st, .refl _ _, ⟨ht, val.value_eq⟩⟩

private theorem scanValue_init_refines {ir : Ir} (dag : IrWF ir) {ls : LState}
    {enc : Smt.Enc} {av id f : Nat} {key : Array Tm} {scalar : Bool} {k : Int}
    (st : LoweringInvariant ir (ls, enc)) (desc : ls.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (hop : ir.nodes[id].op = .scan)
    (arity : 2 < ir.nodes[id].args.size) (hk : k ≤ 0)
    (init
      : let node := ir.nodes[id]
        let env := bindEnv node.bvs key
        ScalarValRefines ir (LoweringInvariant ir) scalar
          (Fuel.lowerV f env node.args[2]!)
          (fun σ assign => evalTm ir assign (evalBEnv σ env) node.args[2]!))
    (ok
      : (runLower
          (Fuel.scanValue (f + 1) av (bindEnv ir.nodes[id].bvs key) ir.nodes[id] k) ir ls
          enc).2.unsupported
        = none)
    : let r :=
        runLower (Fuel.scanValue (f + 1) av (bindEnv ir.nodes[id].bvs key) ir.nodes[id] k)
          ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ AtomRefines ir (r.1.2, r.2) scalar r.1.1
          (fun σ assign => (evalAV ir ls σ assign av).apply k) := by
  let node := ir.nodes[id]
  let env := bindEnv node.bvs key
  let mid := runLower (Fuel.lowerV f env node.args[2]!) ir ls enc
  have eq : runLower (Fuel.scanValue (f + 1) av env node k) ir ls enc =
      match mid.1.1 with
      | .s t => ((t, mid.1.2), mid.2)
      | .a _ => ((.int 0, mid.1.2), ((Smt.unsupported "a scan over arrays").run mid.2).2) := by
    unfold Fuel.scanValue
    simp only [hk, ↓reduceIte, runLower_bind, mid]
    generalize (runLower (Fuel.lowerV f env node.args[2]!) ir ls enc) = r
    cases r.1.1 <;> rfl
  dsimp only
  change (runLower (Fuel.scanValue (f + 1) av env node k) ir ls enc).2.unsupported = none at ok
  rw [eq] at ok ⊢
  revert ok
  generalize he : mid.1.1 = result
  cases result with
  | a _ =>
      exact fun ok => (unsupported_ne_none "a scan over arrays" mid.2 ok).elim
  | s t =>
      intro ok
      obtain ⟨out, step, atom, et, hval⟩ := init ls enc st ok
      have equality : atom = t := Val.s.inj (et.symm.trans he)
      subst atom
      exact ⟨out, step, hval.congr fun σ assign _ _ _ =>
        (scanCell_init_denotes dag desc hi hop arity hk σ assign).symm⟩

private theorem lowerNode_insufficient_var {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {env : BEnv} {id : Nat} (hi : id < ir.nodes.size) {lo up : Option Int}
    (hop : ir.nodes[id].op = .var lo up) (closed : ir.nodes[id].bvs = #[])
    (missing : ls.memo[id]? = none)
    : (runLower (Fuel.lowerNode 1 env id) ir ls enc).2.unsupported ≠ none := by
  have next : (runLower (Fuel.compute 0 env id ir.nodes[id]) ir ls enc).2.unsupported ≠ none := by
    unfold Fuel.compute
    exact exhausted_ne_none _ _ _ _
  have neq : ir.nodes[id].op ≠ .bvar := by simp [hop]
  rw [lowerNode_missing_memo hi neq closed missing]
  exact next

private theorem compute_arrVar_refines {ir : Ir} (dag : IrWF ir) {env : BEnv} {id f : Nat}
    (hi : id < ir.nodes.size) {lo up : Option Int} (hop : ir.nodes[id].op = .arrVar lo up)
    (elem : Srt)
    : ValueRefines ir (LoweringInvariant ir) (.arr elem)
        (Fuel.compute (f + 1) env id ir.nodes[id])
        (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  intro ls enc st
  dsimp only
  intro _
  let r := runLower (intern (.base id #[])) ir ls enc
  have hr : runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc =
      ((.a r.1.1, r.1.2), r.2) := by
    unfold Fuel.compute
    simp only [hop, runLower_bind, runLower_pure, r]
  rw [hr]
  have h := intern_refines (ir := ir) (enc := enc) st.interned (.base id #[])
  have new := st.intern (.base id #[]) (by intro _ _ _ a; cases a)
  have step := LoweringExtension.intern (ir := ir) (enc := enc) st.interned (.base id #[])
  refine ⟨new, step, ⟨(Array.getElem?_eq_some_iff.mp h.2.2.1).1, ?_⟩⟩
  intro σ assign _ _ _
  change evalAV ir r.1.2 σ assign r.1.1 = evalTm ir assign (evalBEnv σ env) (.ref id)
  rw [evalAV_base h.2.2.1, evalTm_ref_node dag assign (evalBEnv σ env) hi]
  simp [evalOp, hop, atPath]

private theorem compute_array_node_refines {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {env : BEnv} {id f : Nat} (hi : id < ir.nodes.size)
    (hop : ir.nodes[id].op = .store ∨ ir.nodes[id].op = .lam ∨ ir.nodes[id].op = .scan)
    (elem : Srt)
    : ValueRefines ir (LoweringInvariant ir) (.arr elem)
        (Fuel.compute (f + 1) env id ir.nodes[id])
        (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  intro ls enc st
  dsimp only
  intro _
  let key := captureKey ir.nodes[id] env
  let r := runLower (intern (.node id key)) ir ls enc
  have hr : runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc =
      ((.a r.1.1, r.1.2), r.2) := by
    unfold Fuel.compute
    rcases hop with hop | hop | hop <;> simp only [hop, runLower_bind, runLower_pure, r, key, captureKey]
  rw [hr]
  have h := intern_refines (ir := ir) (enc := enc) st.interned (.node id key)
  have new := st.intern (.node id key) (by intro _ _ _ a; cases a)
  have ext := LoweringExtension.intern (ir := ir) (enc := enc) st.interned (.node id key)
  refine ⟨new, ext, ⟨(Array.getElem?_eq_some_iff.mp h.2.2.1).1, ?_⟩⟩
  intro σ assign _ _ _
  change evalAV ir r.1.2 σ assign r.1.1 = evalTm ir assign (evalBEnv σ env) (.ref id)
  rw [evalAV_node h.2.2.1 hi]
  simpa [tmBvs, getElem?_pos, hi, key, captureKey]
    using evalTm_restore_bindings dag typed assign σ env (.ref id)

private theorem valueRefines_scalar {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {s : Bool} {op : LM Val} {x : Denotation}
    (h : ValueRefines ir inv (if s then .bool else .int) op x)
    : ScalarValRefines ir inv s op x := by
  apply Refines.mono h
  intro v st _ hv
  cases s <;> cases v
  · exact ⟨_, rfl, AtomRefines.ofIntVal hv⟩
  · exact hv.sort.elim
  · exact ⟨_, rfl, AtomRefines.ofBoolVal hv⟩
  · exact hv.sort.elim

private theorem valueRefines_lowerS {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {f : Nat} {env : BEnv} {t : Tm} {x : Denotation} {s : Bool}
    (h : ValueRefines ir inv (if s then .bool else .int) (Fuel.lowerV f env t) x)
    : ScalarRefines ir inv s (Fuel.lowerS (f + 1) env t) x :=
  scalarValRefines_lowerS (valueRefines_scalar h)

private theorem valueRefines_lowerV_lit {ir : Ir} {inv : LState × Smt.Enc → Prop}
    {f : Nat} {env : BEnv} {t : Tm} {s : Srt}
    (lit
      : match t with
        | .int _ => s = .int
        | .bool _ => s = .bool
        | .ref _ => False)
    : ValueRefines ir inv s (Fuel.lowerV (f + 1) env t)
        (fun σ assign => evalTm ir assign (evalBEnv σ env) t) := by
  cases t with
  | ref _ => exact lit.elim
  | bool b =>
      change s = .bool at lit
      subst s
      unfold Fuel.lowerV
      apply Refines.pure
      intro _ _
      exact ⟨rfl, fun _ _ _ _ _ => by rw [evalTm]; rfl⟩
  | int i =>
      change s = .int at lit
      subst s
      unfold Fuel.lowerV
      apply Refines.pure
      intro _ _
      exact ⟨rfl, fun _ _ _ _ _ => by rw [evalTm]; rfl⟩

private def FramedCell (ir : Ir) (origin : LState × Smt.Enc) (av : Nat) (k : Int)
    (s : Srt) (st : LState × Smt.Enc) (r : (Val × LState) × Smt.Enc) :=
  TypedFrame ir origin (r.1.2, r.2)
  ∧ LoweringExtension ir st (r.1.2, r.2)
  ∧ ShapedValue ir (r.1.2, r.2) s r.1.1 (fun σ a => (evalAV ir st.1 σ a av).apply k)

private theorem FramedCell.cache {ir : Ir} {origin : LState × Smt.Enc} {l : LState}
    {e : Smt.Enc} {av : Nat} {s : Srt} {k : Int} {r : (Val × LState) × Smt.Enc}
    (sort : descriptorSort ir l av = some (.arr s))
    (h : FramedCell ir origin av k s (l,e) r)
    (same
      : ∀ id p t,
          r.1.2.avs[av]? = some (.base id p)
          → (id, p, k, t) ∈ r.1.2.baseCells.toList
          → r.1.1 = .s t)
    : FramedCell ir origin av k s (l,e) ((r.1.1, insertCell r.1.2 av k r.1.1), r.2) := by
  obtain ⟨mid, ext, val⟩ := h
  obtain ⟨out, ty, step, sh, res⟩ := CellResult.cacheTyped (r := r) sort ⟨mid.1, ext, val.val⟩ mid.2.1 val.shape same
  exact ⟨⟨out, ty, mid.2.2.1, mid.2.2.2⟩, step, sh, res⟩

private theorem defaultVal_framed {ir : Ir} {origin : LState × Smt.Enc} {l : LState}
    {e : Smt.Enc} (s : Srt) (h : TypedFrame ir origin (l, e))
    (ok : (runLower (defaultVal s) ir l e).2.unsupported = none)
    : let r := runLower (defaultVal s) ir l e
      TypedFrame ir origin (r.1.2, r.2)
      ∧ LoweringExtension ir (l,e) (r.1.2,r.2)
      ∧ ShapedValue ir (r.1.2,r.2) s r.1.1 (fun _ _ => IrVal.default s) := by
  obtain ⟨mid, ext, val⟩ := defaultVal_refines s l e h.1 ok
  obtain ⟨ty, sh⟩ := defaultVal_shape h.1 h.2.1 s
  exact ⟨⟨mid, ty, h.2.2.1.trans ext.avs, h.2.2.2.trans ext.script⟩, ext, sh, val⟩

section

variable {frameStart : LState × Smt.Enc}

private theorem selectAt_literal_refines {ir : Ir} {ls : LState} {enc out : Smt.Enc}
    (st : TypedFrame ir frameStart (ls, enc)) {av fuel : Nat} {s : Srt}
    {i : Tm} {k : Int} {denote : Denotation}
    (input : AtomRefines ir (ls, enc) false i denote)
    (norm : (Smt.norm i).run enc = (.int k, out))
    (read
      : TypedFrame ir frameStart (ls, out)
        → (runLower (Fuel.cell fuel av k) ir ls out).2.unsupported = none
        → FramedCell ir frameStart av k s (ls, out)
            (runLower (Fuel.cell fuel av k) ir ls out))
    (ok : (runLower (Fuel.selectAt (fuel + 1) av i) ir ls enc).2.unsupported = none)
    : let r := runLower (Fuel.selectAt (fuel + 1) av i) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
          (fun σ assign => (evalAV ir ls σ assign av).apply (denote σ assign).asInt) := by
  have hn := Smt.norm_spec st.wf input.sort
  have ht := AtomRefines.norm st.wf input
  dsimp only at ht ⊢
  rw [norm] at hn ht
  have hmid := (TypedFrame.smtFrame ir frameStart).mono ls enc out st hn.stable.conservative
  have step := LoweringExtension.ofSmt st.input hn.stable.conservative
  rw [selectAt_literal norm] at ok ⊢
  obtain ⟨mid, step', value⟩ := read hmid ok
  refine ⟨mid, step.trans step', value.congr ?_⟩
  intro σ assign hok hm fit
  have eq := (ht.mono step').value_eq σ assign hok hm fit
  change IrVal.int k = denote σ assign at eq
  rw [← eq]
  rfl

private theorem eqK_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (st : TypedFrame ir frameStart (ls, enc)) {t : Tm} {x : Denotation}
    (hi : AtomRefines ir (ls, enc) false t x) (k : Int)
    : let r := (Smt.eqK t k).run enc
      TypedFrame ir frameStart (ls, r.2)
      ∧ LoweringExtension ir (ls, enc) (ls, r.2)
      ∧ AtomRefines ir (ls, r.2) true r.1
          (fun σ assign => .bool (decide ((x σ assign).asInt = k))) := by
  have he := Smt.eqK_spec st.wf hi.sort k
  refine ⟨st.extendSmt he.extension.wf he.extension.extension,
    LoweringExtension.ofSmt st.input he.extension, AtomRefines.ofTermSpec he ?_⟩
  intro σ assign hok hm fit
  have he := hi.intVal_eq st.wf hok hm fit
  have ht := (hi.sort.eval_int st.wf hm).trans (congrArg SmtAst.Val.int he)
  rw [ht]
  simp [ofSmt]

private def selectPoint (f av : Nat) (i : Tm) (hi : Int) (offset : Nat) (acc : Option Val)
    : LM (ForInStep (Option Val)) := do
  let k := hi - offset
  let v ← Fuel.cell f av k
  let result ←
    match acc with
    | none => pure (some v)
    | some rest => some <$> iteVal (← Smt.eqK i k) v rest
  return .yield result

private theorem selectPoint_flag (f av : Nat) (i : Tm) (hi : Int) (offset : Nat)
    (acc : Option Val)
    : FlagMonotone (selectPoint f av i hi offset acc) := by
  unfold selectPoint
  cases acc <;> repeat' first
    | with_reducible apply (fuelFlags f).cell
    | with_reducible apply FlagMonotone.iteVal
    | lower_flag_step

private def SelectAcc (ir : Ir) (av : Nat) (s : Srt) (hi : Int) (x : Denotation)
    (n : Nat) (result : Option Val) (st : LState × Smt.Enc)
    : Prop :=
  match n with
  | 0 => result = none
  | m + 1 =>
      ∃ v,
        result = some v
        ∧ ShapedValue ir st s v
            (fun σ assign =>
              readCases (x σ assign).asInt hi (evalAV ir st.1 σ assign av).apply m)

private theorem selectPoint_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av f n : Nat} {s : Srt} {i : Tm} {hi : Int} {x : Denotation} {acc : Option Val}
    (old : av < ls.avs.size)
    (idx : AtomRefines ir (ls, enc) false i x)
    (prev : SelectAcc ir av s hi x n acc (ls, enc))
    (read
      : let k := hi - (n : Int)
        let r := runLower (Fuel.cell f av k) ir ls enc
        r.2.unsupported = none → FramedCell ir frameStart av k s (ls, enc) r)
    (ok : (runLower (selectPoint f av i hi n acc) ir ls enc).2.unsupported = none)
    : let r := runLower (selectPoint f av i hi n acc) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ∃ v,
          r.1.1 = .yield (some v)
          ∧ SelectAcc ir av s hi x (n + 1) (some v) (r.1.2, r.2) := by
  cases n with
  | zero =>
      change acc = none at prev
      subst acc
      simp only [selectPoint, runLower_bind, runLower_pure] at ok ⊢
      obtain ⟨h, ext, value⟩ := read ok
      refine ⟨h, ext, _, rfl, _, rfl, value.congr ?_⟩
      intro σ assign _ _ _
      rw [evalAV_extends ext.avs.2 old]
      change (evalAV ir ls σ assign av).apply (hi - 0) = (evalAV ir ls σ assign av).apply hi
      rw [Int.sub_zero]
  | succ n =>
      obtain ⟨v, rfl, pre⟩ := prev
      let k := hi - ((n + 1 : Nat) : Int)
      let first := runLower (Fuel.cell f av k) ir ls enc
      let cmp := (Smt.eqK i k).run first.2
      let r := runLower (iteVal cmp.1 first.1.1 v) ir first.1.2 cmp.2
      have hr : runLower (selectPoint f av i hi (n + 1) (some v)) ir ls enc =
          ((.yield (some r.1.1), r.1.2), r.2) := by
        simp only [selectPoint, runLower_bind, runLower_lift, runLower_map, runLower_pure, r, cmp, first, k]
      rw [hr] at ok ⊢
      have hc := FlagMonotone.iteVal cmp.1 first.1.1 v ir first.1.2 cmp.2 ok
      have hfirst : first.2.unsupported = none := (KeepsFlag.eqK i k first.2) ▸ hc
      obtain ⟨one, e₁, hv⟩ := read hfirst
      have ⟨test, e₂, c⟩ := eqK_refines one (idx.mono e₁) k
      have e := e₁.trans e₂
      have ⟨out, e₃, value⟩ := iteVal_framed test c (hv.mono e₂) (pre.mono e)
      have ext := e.trans e₃
      refine ⟨out, ext, _, rfl, _, rfl, value.congr ?_⟩
      intro σ assign _ _ _
      rw [evalAV_extends ext.avs.2 old]
      change (if decide ((x σ assign).asInt = k) then (evalAV ir ls σ assign av).apply k else
        readCases (x σ assign).asInt hi (evalAV ir ls σ assign av).apply n) = _
      simp [readCases, k]

private def continueLoop {α β : Type} (body : α → β → LM (ForInStep β)) (xs : List α)
    : ForInStep β → LM β
  | .done b => pure b
  | .yield b => forIn xs b body

private theorem runLower_forCons {α β : Type} (body : α → β → LM (ForInStep β)) (a : α)
    (xs : List α) (init : β) (ir : Ir) (ls : LState) (enc : Smt.Enc)
    : runLower (forIn (a :: xs) init body) ir ls enc
      = let r := runLower (body a init) ir ls enc
        runLower (continueLoop body xs r.1.1) ir r.1.2 r.2 := by
  rw [List.forIn_cons, runLower_bind]
  rfl

private theorem selectLoop_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av f : Nat} {s : Srt} {i : Tm} {x : Denotation} (hi : Int) (n : Nat)
    (inv : TypedFrame ir frameStart (ls, enc)) (old : av < ls.avs.size)
    (idx : AtomRefines ir (ls, enc) false i x)
    (reads
      : ∀ l e k,
          TypedFrame ir frameStart (l, e)
          → AVPrefix ls l
          → let r := runLower (Fuel.cell f av k) ir l e
            r.2.unsupported = none → FramedCell ir frameStart av k s (l, e) r)
    (ok
      : (runLower (forIn (List.range (n + 1)) none (selectPoint f av i hi)) ir ls
          enc).2.unsupported
        = none)
    : let r :=
        runLower (forIn (List.range (n + 1)) none (selectPoint f av i hi)) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ∃ v,
          r.1.1 = some v
          ∧ ShapedValue ir (r.1.2, r.2) s v
              (fun σ assign =>
                readCases (x σ assign).asInt hi (evalAV ir ls σ assign av).apply n) := by
  have go (offset len : Nat) (l : LState) (e : Smt.Enc) (init : Option Val)
      (hl : TypedFrame ir frameStart (l, e)) (pre : LoweringExtension ir (ls, enc) (l, e))
      (acc : SelectAcc ir av s hi x offset init (l, e)) :
      let r := runLower (forIn (List.range' offset len) init (selectPoint f av i hi)) ir l e
      r.2.unsupported = none →
      TypedFrame ir frameStart (r.1.2, r.2) ∧ LoweringExtension ir (l, e) (r.1.2, r.2) ∧
        SelectAcc ir av s hi x (offset + len) r.1.1 (r.1.2, r.2) := by
    induction len generalizing offset l e init with
    | zero =>
        simp only [List.range'_zero, List.forIn_nil, runLower_pure, Nat.add_zero]
        exact fun _ => ⟨hl, .refl _ _, acc⟩
    | succ len ih =>
        dsimp only
        rw [List.range'_succ, runLower_forCons]
        dsimp only
        let mid := runLower (selectPoint f av i hi offset init) ir l e
        have hnext (p : ForInStep (Option Val)) :
            FlagMonotone (continueLoop (selectPoint f av i hi) (List.range' (offset + 1) len) p) := by
          cases p
          · exact FlagMonotone.pure _
          · exact FlagMonotone.forList _ _ _ (selectPoint_flag _ _ _ _)
        intro final
        have hm := hnext mid.1.1 ir mid.1.2 mid.2 final
        have hb := Nat.lt_of_lt_of_le old pre.avs.1
        have r (ok) := reads l e (hi - (offset : Int)) hl pre.avs ok
        obtain ⟨next, step, v, eq, refineNext⟩ :=
          selectPoint_refines hb (idx.mono pre) acc r hm
        change mid.1.1 = .yield (some v) at eq
        have eq' : (runLower (selectPoint f av i hi offset init) ir l e).1.1 =
          .yield (some v) := eq
        simp only [eq', continueLoop] at final ⊢
        obtain ⟨outInv, he, result⟩ :=
          ih (offset + 1) mid.1.2 mid.2 (some v) next (pre.trans step) refineNext final
        rw [show offset + (len + 1) = offset + 1 + len by omega]
        exact ⟨outInv, step.trans he, result⟩
  rw [List.range_eq_range'] at ok ⊢
  obtain ⟨out, ext, result⟩ := go 0 (n + 1) ls enc none inv (.refl _ _) rfl ok
  change ∃ v, _ at result
  obtain ⟨v, eq, value⟩ := result
  refine ⟨out, ext, v, eq, value.congr ?_⟩
  intro σ assign _ _ _
  rw [evalAV_extends ext.avs.2 old]
  exact congrArg (readCases (x σ assign).asInt hi (evalAV ir ls σ assign av).apply)
    (Nat.zero_add n)

private theorem selectBounded_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av f : Nat} {s : Srt} {i : Tm} {x : Denotation} {lo hi : Int}
    (inv : TypedFrame ir frameStart (ls, enc)) (old : av < ls.avs.size) (width : lo ≤ hi)
    (idx : AtomRefines ir (ls, enc) false i x)
    (range
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ enc.cmds
          → InputsFit ir ls σ assign
          → lo ≤ (x σ assign).asInt ∧ (x σ assign).asInt ≤ hi)
    (reads
      : ∀ l e k,
          TypedFrame ir frameStart (l, e)
          → AVPrefix ls l
          → let r := runLower (Fuel.cell f av k) ir l e
            r.2.unsupported = none → FramedCell ir frameStart av k s (l, e) r)
    (ok
      : (runLower (forIn (List.range (hi - lo + 1).toNat) none (selectPoint f av i hi))
          ir ls enc).2.unsupported
        = none)
    : let r :=
        runLower (forIn (List.range (hi - lo + 1).toNat) none (selectPoint f av i hi)) ir
          ls enc
      ∃ v,
        r.1.1 = some v
        ∧ TypedFrame ir frameStart (r.1.2, r.2)
        ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
        ∧ ShapedValue ir (r.1.2, r.2) s v
            (fun σ assign => (evalAV ir ls σ assign av).apply (x σ assign).asInt) := by
  have size : (hi - lo + 1).toNat = (hi - lo).toNat + 1 := by omega
  dsimp only
  rw [size] at ok ⊢
  obtain ⟨mid, step, v, eq, value⟩ :=
    selectLoop_refines hi (hi - lo).toNat inv old idx reads ok
  refine ⟨v, eq, mid, step, value.congr ?_⟩
  intro σ assign hok hm fit
  have w := range σ assign hok (step.script.models hm) (step.restrict σ assign fit)
  apply readCases_exact
  rw [Int.toNat_of_nonneg (by omega : 0 ≤ hi - lo)]
  exact ⟨by omega, w.2⟩

private theorem avSrt_run {ir : Ir} {ls : LState} {enc : Smt.Enc} {av : Nat} {s : Srt}
    (sort : descriptorSort ir ls av = some s)
    : runLower (avSrt av) ir ls enc = ((s, ls), enc) := by
  induction av using Nat.strongRecOn generalizing s with
  | ind av ih =>
      have h := descriptorSort_defined sort
      let d := ls.avs[av]
      have hd : ls.avs[av]? = some d := getElem?_pos ls.avs av h
      have run := Dag.avSrt.eq_def av
      rw [run, runLower_bind, runLower_avOf hd]
      rw [descriptorSort, hd] at sort
      generalize d = desc at sort ⊢
      cases desc with
      | zero z =>
          have he : z = s := Option.some.inj sort
          subst z
          rfl
      | node id ev =>
          by_cases hi : id < ir.nodes.size
          · simp only [getElem?_pos ir.nodes id hi, Option.map_some, Option.some.injEq] at sort
            simp only [runLower_bind, runLower_read, getElem!_pos ir.nodes id hi, sort, runLower_pure]
          · simp [getElem?_neg ir.nodes id hi] at sort
      | base id path =>
          by_cases hi : id < ir.nodes.size
          · simp only [getElem?_pos ir.nodes id hi, Option.bind_some] at sort
            have he : srtAfter ir.nodes[id].srt path.size = s := by
              simpa using pathSort_after sort
            simp only [runLower_bind, runLower_read, getElem!_pos ir.nodes id hi, he, runLower_pure]
          · simp [getElem?_neg ir.nodes id hi] at sort
      | ite c a b =>
          dsimp only at sort ⊢
          by_cases ha : a < av
          · simp only [dite_eq_left ha] at sort
            rw [ite_eq_left ha]
            exact ih a ha sort
          · simp [ha] at sort

private def selectTail (f av : Nat) (i : Tm) : LM Val := do
  let (some lo, some hi) ← Smt.range i
  | do
    Smt.unsupported "a read over an unbounded index"
    defaultVal (← avSrt av).elem
  if hi < lo then return ← defaultVal (← avSrt av).elem
  if hi - lo + 1 > SPLIT_LIMIT then
    Smt.unsupported s!"a read over [{lo}, {hi}]"
    return ← defaultVal (← avSrt av).elem
  let out ← forIn [0:(hi - lo + 1).toNat] none (selectPoint f av i hi)
  match out with
  | some v => return v
  | none => defaultVal (← avSrt av).elem

private theorem selectTail_refines {ir : Ir} {ls : LState} {enc : Smt.Enc} {av f : Nat}
    {s : Srt} {i : Tm} {x : Denotation} (inv : TypedFrame ir frameStart (ls, enc))
    (asrt : descriptorSort ir ls av = some (.arr s))
    (idx : AtomRefines ir (ls, enc) false i x)
    (reads
      : ∀ l e k,
          TypedFrame ir frameStart (l, e)
          → AVPrefix ls l
          → let r := runLower (Fuel.cell f av k) ir l e
            r.2.unsupported = none → FramedCell ir frameStart av k s (l, e) r)
    (ok : (runLower (selectTail f av i) ir ls enc).2.unsupported = none)
    : let r := runLower (selectTail f av i) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
          (fun σ assign => (evalAV ir ls σ assign av).apply (x σ assign).asInt) := by
  have old := descriptorSort_defined asrt
  let range := (Smt.range i).run enc
  have hb := Smt.range_spec inv.wf idx.sort
  have shaped := inv.extendSmt hb.stable.wf hb.stable.extension
  have eRange := LoweringExtension.ofSmt inv.input hb.stable.conservative
  have rangeProved (σ : Nat → SmtAst.Val) (assign : Nat → IrVal) (hok : AssignOK ir assign)
      (hm : Smt.Models σ range.2.cmds) (fit : InputsFit ir ls σ assign) :
      Smt.InBounds range.1.1 range.1.2 (x σ assign).asInt := by
    have hmod := eRange.script.models hm
    rw [← idx.intVal_eq inv.wf hok hmod fit]
    exact hb.bounds σ hmod
  dsimp only
  unfold selectTail at ok ⊢
  simp only [runLower_bind, runLower_lift] at ok ⊢
  generalize he : (Smt.range i).run enc = result at ok ⊢
  rcases result with ⟨⟨lo, hi⟩, e⟩
  have hmid : TypedFrame ir frameStart (ls, e) := by
    dsimp only [range] at shaped
    rw [he] at shaped
    exact shaped
  have pre : LoweringExtension ir (ls, enc) (ls, e) := by
    dsimp only [range] at eRange
    rw [he] at eRange
    exact eRange
  have bound (σ assign) (hok : AssignOK ir assign) (hm : Smt.Models σ e.cmds) (fit : InputsFit ir ls σ assign) :
      Smt.InBounds lo hi (x σ assign).asInt := by
    have hr := rangeProved σ assign hok
    dsimp only [range] at hr
    rw [he] at hr
    exact hr hm fit
  cases lo with
  | none =>
      simp only [runLower_bind, runLower_lift, avSrt_run asrt, Srt.elem] at ok
      exact (unsupported_ne_none _ e ((FlagMonotone.defaultVal s) ir ls _ ok)).elim
  | some lo =>
      cases hi with
      | none =>
          simp only [runLower_bind, runLower_lift, avSrt_run asrt, Srt.elem] at ok
          exact (unsupported_ne_none _ e ((FlagMonotone.defaultVal s) ir ls _ ok)).elim
      | some hi =>
          by_cases empty : hi < lo
          · simp only [empty, ↓reduceIte, runLower_bind, avSrt_run asrt, Srt.elem] at ok ⊢
            obtain ⟨out, step, value⟩ := defaultVal_framed (ir := ir) s hmid ok
            refine ⟨out, pre.trans step, value.congr ?_⟩
            intro σ assign hok hm fit
            have impossible :=
              bound σ assign hok (step.script.models hm) (step.restrict σ assign fit)
            simp [Smt.InBounds] at impossible
            omega
          · by_cases large : hi - lo + 1 > SPLIT_LIMIT
            · simp only [empty, large, ↓reduceIte, runLower_bind, runLower_lift, avSrt_run asrt, Srt.elem] at ok
              exact (unsupported_ne_none _ e ((FlagMonotone.defaultVal s) ir ls _ ok)).elim
            · simp only [empty, large, ↓reduceIte,
                Std.Legacy.Range.forIn_eq_forIn_range', runLower_bind] at ok ⊢
              have points := rangePoints (hi - lo + 1).toNat
              dsimp only at points
              rw [points] at ok ⊢
              let mid :=
                runLower
                  (forIn (List.range (hi - lo + 1).toNat) none (selectPoint f av i hi)) ir
                  ls e
              have last (r : Option Val)
                  : FlagMonotone
                      (match r with
                        | some v => pure v
                        | none => do defaultVal (← avSrt av).elem) := by
                cases r
                · exact FlagMonotone.bind (FlagMonotone.avSrt av)
                    fun _ => FlagMonotone.defaultVal _
                · exact FlagMonotone.pure _
              have hm := last mid.1.1 ir mid.1.2 mid.2 ok
              obtain ⟨v, eq, done, step, val⟩ := selectBounded_refines hmid old (by omega)
                (idx.mono pre) (by intro σ assign hok hm fit; simpa [Smt.InBounds] using bound σ assign hok hm fit)
                reads hm
              simp only [eq, runLower_pure]
              exact ⟨done, pre.trans step, val⟩

private theorem storeAt_nonstore {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {f av : Nat} {d : AV} (desc : ls.avs[av]? = some d) (ns : notStore ir d)
    : runLower (Fuel.storeAt (f + 1) av) ir ls enc = ((none, ls), enc) := by
  unfold Fuel.storeAt
  rw [runLower_bind, runLower_avOf desc]
  cases d
  · rename_i id key
    have neq : (ir.nodes[id]!.op == .store) = false := beq_eq_false_iff_ne.mpr ns
    simp only [runLower_bind, runLower_read, neq, Bool.false_eq_true, ↓reduceIte, runLower_pure]
  all_goals rfl

private theorem storeAt_loaded {ir : Ir} {ls : LState} {enc : Smt.Enc} {f av id : Nat}
    {key : Array Tm} {node : Node} (desc : ls.avs[av]? = some (.node id key))
    (lookup : ir.nodes[id]! = node) (hop : node.op = .store)
    : let env := bindEnv node.bvs key
      let m := runLower (Fuel.lowerS f env node.args[1]!) ir ls enc
      let r := (Smt.norm m.1.1).run m.2
      runLower (Fuel.storeAt (f + 1) av) ir ls enc
      = ((some (r.1, env, node), m.1.2), r.2) := by
  unfold Fuel.storeAt
  rw [runLower_bind, runLower_avOf desc]
  dsimp only
  rw [runLower_bind, runLower_read]
  dsimp only
  rw [lookup]
  simp only [hop, beq_self_eq_true, ↓reduceIte, runLower_bind, runLower_lift, runLower_pure]

private theorem storeAt_refines {ir : Ir} {ls : LState} {enc : Smt.Enc} {f av id : Nat}
    {key : Array Tm} (desc : ls.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (hop : ir.nodes[id].op = .store)
    (inv : TypedFrame ir frameStart (ls, enc))
    (index
      : let n := ir.nodes[id]
        let env := bindEnv n.bvs key
        ScalarRefines ir (TypedFrame ir frameStart) false (Fuel.lowerS f env n.args[1]!)
          (fun σ assign => evalTm ir assign (evalBEnv σ env) n.args[1]!))
    (ok : (runLower (Fuel.storeAt (f + 1) av) ir ls enc).2.unsupported = none)
    : let r := runLower (Fuel.storeAt (f + 1) av) ir ls enc
      let n := ir.nodes[id]
      let env := bindEnv n.bvs key
      ∃ j,
        r.1.1 = some (j, env, n)
        ∧ TypedFrame ir frameStart (r.1.2, r.2)
        ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
        ∧ AtomRefines ir (r.1.2, r.2) false j
            (fun σ assign => evalTm ir assign (evalBEnv σ env) n.args[1]!) := by
  have run := storeAt_loaded (ir := ir) (enc := enc) (f := f) desc (getElem!_pos ir.nodes id hi) hop
  dsimp only at run ⊢
  rw [run] at ok ⊢
  let node := ir.nodes[id]
  let a := runLower (Fuel.lowerS f (bindEnv node.bvs key) node.args[1]!) ir ls enc
  have ha : a.2.unsupported = none := (KeepsFlag.norm a.1.1 a.2) ▸ ok
  obtain ⟨mid, step, t⟩ := index ls enc inv ha
  have norm := Smt.norm_spec mid.wf t.sort
  exact ⟨_, rfl, mid.extendSmt norm.stable.wf norm.stable.extension,
    step.trans (LoweringExtension.ofSmt mid.input norm.stable.conservative),
    AtomRefines.norm mid.wf t⟩

private def selectWalkStep (f : Nat) (base : Tm) (offset : Int) (_ : Nat)
    (acc : Option Val × Nat)
    : LM (ForInStep (Option Val × Nat)) := do
  let av := acc.2
  let some (j, env, n) ← Fuel.storeAt f av | return .done (none, av)
  let (bj, oj) ← Smt.offsetOf j
  if base != bj then return .done (none, av)
  if offset == oj then return .done (some (← Fuel.lowerV f env n.args[2]!), av)
  return .yield (none, ← Fuel.lowerA f env n.args[0]!)

private def selectWalk (f av : Nat) (i : Tm) : LM Val := do
  let (base, offset) ← Smt.offsetOf i
  let count := (← read).nodes.size
  let out ← forIn [:count] (none, av) (selectWalkStep f base offset)
  match out.1 with
  | some v => return v
  | none => selectTail f out.2 i

private theorem selectAt_as_walk (f av : Nat) (i : Tm)
    : Fuel.selectAt (f + 1) av i
      = (do
          match ← Smt.norm i with
          | .int k => Fuel.cell f av k
          | t => selectWalk f av t
          : LM Val) := by
  rw [Fuel.selectAt.eq_1]
  congr 1
  funext t
  cases t with
  | int _ => rfl
  | bool _ | ref _ =>
      unfold selectWalk selectTail selectWalkStep selectPoint
      simp only [pure_bind]
      congr 1
      funext offset
      congr 1
      funext ir
      congr 1
      funext acc
      cases acc.1 <;> congr 1

private theorem selectWalk_nonstore_run {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av f : Nat} {d : AV} {t : Tm} (lookup : ls.avs[av]? = some d) (ns : notStore ir d)
    : let mid := (Smt.offsetOf t).run enc
      runLower (selectWalk (f + 1) av t) ir ls enc
      = runLower (selectTail (f + 1) av t) ir ls mid.2 := by
  let mid := (Smt.offsetOf t).run enc
  dsimp only
  unfold selectWalk
  simp only [runLower_bind, runLower_lift, runLower_read]
  have h : runLower (Fuel.storeAt (f + 1) av) ir ls mid.2 = ((none, ls), mid.2) :=
    storeAt_nonstore lookup ns
  dsimp only [mid] at h
  generalize he : (Smt.offsetOf t).run enc = r at h ⊢
  rcases r with ⟨⟨base, offset⟩, e⟩
  dsimp only
  rw [Std.Legacy.Range.forIn_eq_forIn_range', rangePoints]
  generalize List.range ir.nodes.size = xs
  cases xs with
  | nil => simp only [List.forIn_nil, runLower_pure]
  | cons x xs =>
      rw [runLower_forCons]
      simp only [selectWalkStep, runLower_bind, h, runLower_pure, continueLoop]

private theorem selectWalkStep_flag (f : Nat) (base : Tm) (offset : Int) (n : Nat)
    (acc : Option Val × Nat)
    : FlagMonotone (selectWalkStep f base offset n acc) := by
  unfold selectWalkStep
  repeat' first
    | with_reducible apply (fuelFlags f).storeAt
    | with_reducible apply (fuelFlags f).lowerA
    | with_reducible apply (fuelFlags f).lowerV
    | lower_flag_step

private theorem selectTail_flag (f av : Nat) (i : Tm)
    : FlagMonotone (selectTail f av i) := by
  unfold selectTail
  repeat' first
    | with_reducible apply FlagMonotone.avSrt
    | with_reducible apply FlagMonotone.defaultVal
    | with_reducible apply selectPoint_flag
    | lower_flag_step

private def PreservesRead (ir : Ir) (st : LState × Smt.Enc) (origin : LState) (av : Nat)
    (index : Denotation) (s : Srt) (acc : Option Val × Nat)
    : Prop :=
  let den := fun σ assign => (evalAV ir origin σ assign av).apply (index σ assign).asInt
  match acc.1 with
  | some v => ShapedValue ir st s v den
  | none =>
      descriptorSort ir st.1 acc.2 = some (.arr s)
      ∧ ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ st.2.cmds
          → InputsFit ir st.1 σ assign
          → (evalAV ir st.1 σ assign acc.2).apply (index σ assign).asInt = den σ assign

private theorem offset_pair {ir : Ir} {ls : LState} {enc : Smt.Enc} {i j base : Tm}
    {a b : Int} {x y : Denotation} (st : TypedFrame ir frameStart (ls, enc))
    (idx : AtomRefines ir (ls, enc) false i x) (ix : AtomRefines ir (ls, enc) false j y)
    (left
      : ∀ σ, Smt.Models σ enc.cmds → Smt.intVal (i.eval σ) = Smt.intVal (base.eval σ) + a)
    (right : ((Smt.offsetOf j).run enc).1 = (base, b))
    (σ : Nat → SmtAst.Val) (assign : Nat → IrVal) (hok : AssignOK ir assign)
    (hm : Smt.Models σ enc.cmds) (fit : InputsFit ir ls σ assign)
    : ((x σ assign).asInt = (y σ assign).asInt) ↔ a = b := by
  have hr := (Smt.offsetOf_spec st.wf ix.sort).eval σ hm
  rw [right] at hr
  have hj := congrArg Smt.intVal hr
  change Smt.intVal (j.eval σ) = Smt.intVal (base.eval σ) + b at hj
  rw [← idx.intVal_eq st.wf hok hm fit, ← ix.intVal_eq st.wf hok hm fit, left σ hm, hj]
  omega

private theorem store_offset_select {ir : Ir} (dag : IrWF ir) {ls : LState}
    {enc : Smt.Enc} {i j base : Tm} {a b : Int} {x : Denotation} {av id : Nat}
    {key : Array Tm} (st : TypedFrame ir frameStart (ls, enc))
    (idx : AtomRefines ir (ls, enc) false i x) (desc : ls.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (hop : ir.nodes[id].op = .store)
    (arity : 2 < ir.nodes[id].args.size)
    (ix
      : AtomRefines ir (ls, enc) false j
          (fun σ assign =>
            evalTm ir assign
              (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) ir.nodes[id].args[1]!))
    (left
      : ∀ σ, Smt.Models σ enc.cmds → Smt.intVal (i.eval σ) = Smt.intVal (base.eval σ) + a)
    (right : ((Smt.offsetOf j).run enc).1 = (base, b)) (σ : Nat → SmtAst.Val)
    (assign : Nat → IrVal) (hok : AssignOK ir assign) (hm : Smt.Models σ enc.cmds)
    (fit : InputsFit ir ls σ assign)
    : let node := ir.nodes[id]
      let eval := evalTm ir assign (evalBEnv σ (bindEnv node.bvs key))
      (evalAV ir ls σ assign av).apply (x σ assign).asInt
      = if a = b then
          eval node.args[2]!
        else
          (eval node.args[0]!).apply (x σ assign).asInt := by
  have h := offset_pair st idx ix left right σ assign hok hm fit
  dsimp only
  rw [storeCell_denotes dag desc hi hop arity]
  exact ite_congr (propext h) (fun _ => rfl) (fun _ => rfl)

private theorem PreservesRead.mono {ir : Ir} {a b : LState × Smt.Enc} {orig : LState}
    {av : Nat} {index : Denotation} {s : Srt} {p : Option Val × Nat}
    (h : PreservesRead ir a orig av index s p) (e : LoweringExtension ir a b)
    : PreservesRead ir b orig av index s p := by
  unfold PreservesRead at h ⊢
  rcases p with ⟨pick, cur⟩
  cases pick
  · have old := descriptorSort_defined h.1
    refine ⟨(descriptorSort_prefix e.avs old).symm.trans h.1, ?_⟩
    intro σ assign hok hm fit
    rw [evalAV_extends e.avs.2 old]
    exact h.2 σ assign hok (e.script.models hm) (e.restrict σ assign fit)
  · exact h.mono e

private theorem selectWalkStep_readEq {ir : Ir} (dag : IrWF ir) {ls orig : LState}
    {enc : Smt.Enc} {cur root id : Nat} {key : Array Tm} {i j base : Tm} {a b : Int}
    {x : Denotation} {s : Srt} (inv : TypedFrame ir frameStart (ls, enc))
    (current : PreservesRead ir (ls, enc) orig root x s (none, cur))
    (idx : AtomRefines ir (ls, enc) false i x) (desc : ls.avs[cur]? = some (.node id key))
    (hi : id < ir.nodes.size) (hop : ir.nodes[id].op = .store)
    (arity : 2 < ir.nodes[id].args.size)
    (index
      : AtomRefines ir (ls, enc) false j
          (fun σ assign =>
            evalTm ir assign
              (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) ir.nodes[id].args[1]!))
    (offset
      : ∀ σ, Smt.Models σ enc.cmds → Smt.intVal (i.eval σ) = Smt.intVal (base.eval σ) + a)
    (matchBase : ((Smt.offsetOf j).run enc).1 = (base, b)) {out : LState × Smt.Enc}
    (ext : LoweringExtension ir (ls, enc) out)
    : (a = b
        → ∀ v,
            ShapedValue ir out s v
              (fun σ assign =>
                evalTm ir assign
                  (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) ir.nodes[id].args[2]!)
            → PreservesRead ir out orig root x s (some v, cur))
      ∧ (a ≠ b
          → ∀ av,
              descriptorSort ir out.1 av = some (.arr s)
              → ValRefines ir out (.arr s) (.a av)
                  (fun σ assign =>
                    evalTm ir assign
                      (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) ir.nodes[id].args[0]!)
              → PreservesRead ir out orig root x s (none, av)) := by
  have hr (σ : Nat → SmtAst.Val) (assign : Nat → IrVal) (hok : AssignOK ir assign)
      (hm : Smt.Models σ out.2.cmds) (fit : InputsFit ir out.1 σ assign) :=
    store_offset_select dag inv idx desc hi hop arity index offset matchBase σ assign hok
      (ext.script.models hm) (ext.restrict σ assign fit)
  constructor
  · intro eq v value
    apply value.congr
    intro σ assign hok hm fit
    have same := hr σ assign hok hm fit
    dsimp only at same
    rw [ite_eq_left eq] at same
    exact same.symm.trans (current.2 σ assign hok (ext.script.models hm) (ext.restrict σ assign fit))
  · intro neq av sort value
    refine ⟨sort, ?_⟩
    intro σ assign hok hm fit
    have same := hr σ assign hok hm fit
    dsimp only at same
    rw [ite_eq_right neq] at same
    have he := congrArg (·.apply (x σ assign).asInt) (value.value_eq σ assign hok hm fit)
    exact he.trans (same.symm.trans
      (current.2 σ assign hok (ext.script.models hm) (ext.restrict σ assign fit)))

private theorem selectWalkStep_store_run {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {f n cur : Nat} {base j : Tm} {a : Int} {env : BEnv} {node : Node}
    {mid : (Option (Tm × BEnv × Node) × LState) × Smt.Enc}
    (run : runLower (Fuel.storeAt f cur) ir ls enc = mid)
    (found : mid.1.1 = some (j, env, node))
    : let r := (Smt.offsetOf j).run mid.2
      runLower (selectWalkStep f base a n (none, cur)) ir ls enc
      = if base != r.1.1 then
          ((.done (none, cur), mid.1.2), r.2)
        else if a == r.1.2 then
          let out := runLower (Fuel.lowerV f env node.args[2]!) ir mid.1.2 r.2
          ((.done (some out.1.1, cur), out.1.2), out.2)
        else
          let out := runLower (Fuel.lowerA f env node.args[0]!) ir mid.1.2 r.2
          ((.yield (none, out.1.1), out.1.2), out.2) := by
  dsimp only
  unfold selectWalkStep
  simp only [runLower_bind, run, found, runLower_lift]
  let r := (Smt.offsetOf j).run mid.2
  change runLower (if base != r.1.1 then (pure (ForInStep.done (none, cur)) : LM (ForInStep (Option Val × Nat)))
    else if a == r.1.2 then do
      let out ← Fuel.lowerV f env node.args[2]!
      pure (ForInStep.done (some out, cur))
    else do
      let out ← Fuel.lowerA f env node.args[0]!
      pure (ForInStep.yield (none, out))) ir mid.1.2 r.2 = _
  rw [runLower_ite]
  apply ite_congr rfl
  · intro _
    rfl
  · intro _
    rw [runLower_ite]
    exact ite_congr rfl (fun _ => rfl) (fun _ => rfl)

private theorem selectWalkStep_afterStore {ir : Ir} (dag : IrWF ir)
    {ls mid orig : LState} {enc e : Smt.Enc} {cur root id f n : Nat} {key : Array Tm}
    {i j base : Tm} {a : Int} {x : Denotation} {s : Srt}
    (inv : TypedFrame ir frameStart (mid, e))
    (current : PreservesRead ir (mid, e) orig root x s (none, cur))
    (idx : AtomRefines ir (mid, e) false i x)
    (desc : mid.avs[cur]? = some (.node id key)) (hi : id < ir.nodes.size)
    (hop : ir.nodes[id].op = .store) (arity : 2 < ir.nodes[id].args.size)
    (index
      : AtomRefines ir (mid, e) false j
          (fun σ assign =>
            evalTm ir assign
              (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) ir.nodes[id].args[1]!))
    (offset
      : ∀ σ, Smt.Models σ e.cmds → Smt.intVal (i.eval σ) = Smt.intVal (base.eval σ) + a)
    (initial : LoweringExtension ir (ls, enc) (mid, e))
    (run
      : runLower (Fuel.storeAt f cur) ir ls enc
        = ((some (j, bindEnv ir.nodes[id].bvs key, ir.nodes[id]), mid), e))
    (rhs
      : ShapedAction ir frameStart s
          (Fuel.lowerV f (bindEnv ir.nodes[id].bvs key) ir.nodes[id].args[2]!)
          (fun σ assign =>
            evalTm ir assign (evalBEnv σ (bindEnv ir.nodes[id].bvs key))
              ir.nodes[id].args[2]!))
    (rest
      : ∀ l e,
          TypedFrame ir frameStart (l, e)
          → let r :=
              runLower
                (Fuel.lowerA f (bindEnv ir.nodes[id].bvs key) ir.nodes[id].args[0]!) ir l
                e
            r.2.unsupported = none
            → TypedFrame ir frameStart (r.1.2, r.2)
              ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
              ∧ descriptorSort ir r.1.2 r.1.1 = some (.arr s)
              ∧ ValRefines ir (r.1.2, r.2) (.arr s) (.a r.1.1)
                  (fun σ assign =>
                    evalTm ir assign
                      (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) ir.nodes[id].args[0]!))
    (ok
      : (runLower (selectWalkStep f base a n (none, cur)) ir ls enc).2.unsupported = none)
    : let r := runLower (selectWalkStep f base a n (none, cur)) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ match r.1.1 with
        | .yield q | .done q => PreservesRead ir (r.1.2, r.2) orig root x s q := by
  let r := (Smt.offsetOf j).run e
  have ho := Smt.offsetOf_spec inv.wf index.sort
  have st := inv.extendSmt ho.stable.wf ho.stable.extension
  have ext := LoweringExtension.ofSmt inv.input ho.stable.conservative
  have eq := selectWalkStep_store_run (base := base) (a := a) (n := n) run rfl
  dsimp only at eq ⊢
  let node := ir.nodes[id]
  let env := bindEnv node.bvs key
  let v := runLower (Fuel.lowerV f env node.args[2]!) ir mid r.2
  let b := runLower (Fuel.lowerA f env node.args[0]!) ir mid r.2
  change runLower (selectWalkStep f base a n (none, cur)) ir ls enc =
    (if base != r.1.1 then ((ForInStep.done (none, cur), mid), r.2)
      else if a == r.1.2 then ((ForInStep.done (some v.1.1, cur), v.1.2), v.2)
      else ((ForInStep.yield (none, b.1.1), b.1.2), b.2)) at eq
  rw [eq] at ok ⊢
  by_cases same : base = r.1.1
  · have hb : (base != r.1.1) = false := by simp [same]
    simp only [hb, Bool.false_eq_true, ↓reduceIte] at ok ⊢
    have key : r.1 = (base, r.1.2) := Prod.ext same.symm rfl
    by_cases hs : a = r.1.2
    · have h : (a == r.1.2) = true := beq_iff_eq.mpr hs
      simp only [h, ↓reduceIte] at ok ⊢
      obtain ⟨out, step, value⟩ := rhs mid r.2 st ok
      exact ⟨out, initial.trans (ext.trans step),
        (selectWalkStep_readEq dag inv current idx desc hi hop arity index offset key
          (ext.trans step)).1 hs _ value⟩
    · have h : (a == r.1.2) = false := beq_eq_false_iff_ne.mpr hs
      simp only [h, Bool.false_eq_true, ↓reduceIte] at ok ⊢
      obtain ⟨out, step, sort, value⟩ := rest mid r.2 st ok
      exact ⟨out, initial.trans (ext.trans step),
        (selectWalkStep_readEq dag inv current idx desc hi hop arity index offset key
          (ext.trans step)).2 hs _ sort value⟩
  · have hb : (base != r.1.1) = true := by simp [same]
    simp only [hb, ↓reduceIte]
    exact ⟨st, initial.trans ext, current.mono ext⟩

private theorem selectWalkStep_refines {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls orig : LState} {enc : Smt.Enc} {f root cur : Nat} {s : Srt}
    {i base : Tm} {a : Int} {x : Denotation}
    (inv : TypedFrame ir frameStart (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (current : PreservesRead ir (ls, enc) orig root x s (none, cur))
    (idx : AtomRefines ir (ls, enc) false i x)
    (offset
      : ∀ σ, Smt.Models σ enc.cmds → Smt.intVal (i.eval σ) = Smt.intVal (base.eval σ) + a)
    (n : Nat)
    (store
      : ∀ (id : Nat) (hi : id < ir.nodes.size) key,
          ls.avs[cur]? = some (.node id key)
          → ir.nodes[id].op = .store
          → let node := ir.nodes[id]
            let env := bindEnv node.bvs key
            ScalarRefines ir (TypedFrame ir frameStart) false
              (Fuel.lowerS f env node.args[1]!)
              (fun σ assign => evalTm ir assign (evalBEnv σ env) node.args[1]!)
            ∧ ShapedAction ir frameStart s
                (Fuel.lowerV (f + 1) env node.args[2]!)
                (fun σ assign => evalTm ir assign (evalBEnv σ env) node.args[2]!)
            ∧ ∀ l e,
                TypedFrame ir frameStart (l, e)
                → let r := runLower (Fuel.lowerA (f + 1) env node.args[0]!) ir l e
                  r.2.unsupported = none
                  → TypedFrame ir frameStart (r.1.2, r.2)
                    ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
                    ∧ descriptorSort ir r.1.2 r.1.1 = some (.arr s)
                    ∧ ValRefines ir (r.1.2, r.2) (.arr s) (.a r.1.1)
                        (fun σ assign => evalTm ir assign (evalBEnv σ env) node.args[0]!))
    (ok
      : (runLower (selectWalkStep (f + 1) base a n (none, cur)) ir ls enc).2.unsupported
        = none)
    : let r := runLower (selectWalkStep (f + 1) base a n (none, cur)) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ match r.1.1 with
        | .yield q | .done q => PreservesRead ir (r.1.2, r.2) orig root x s q := by
  have old := descriptorSort_defined current.1
  let mid := runLower (Fuel.storeAt (f + 1) cur) ir ls enc
  let ret (r : Option (Tm × BEnv × Node)) : LM (ForInStep (Option Val × Nat)) :=
    match r with
    | some (j, env, node) => do
      let (bj, oj) ← Smt.offsetOf j
      if base != bj then return .done (none, cur)
      if a == oj then return .done (some (← Fuel.lowerV (f + 1) env node.args[2]!), cur)
      return .yield (none, ← Fuel.lowerA (f + 1) env node.args[0]!)
    | _ => pure (.done (none, cur))
  have flag (r : Option (Tm × BEnv × Node)) : FlagMonotone (ret r) := by
    cases r
    · exact FlagMonotone.pure _
    · rename_i p
      rcases p with ⟨j, env, node⟩
      unfold ret
      repeat' first
        | with_reducible apply (fuelFlags (f + 1)).lowerV
        | with_reducible apply (fuelFlags (f + 1)).lowerA
        | lower_flag_step
  have yes : mid.2.unsupported = none :=
    flag mid.1.1 ir mid.1.2 mid.2 (by simpa only [selectWalkStep, runLower_bind, ret, mid] using ok)
  let d := ls.avs[cur]
  have desc : ls.avs[cur]? = some d := getElem?_pos ls.avs cur old
  have nonstore (ns : notStore ir d) : runLower (selectWalkStep (f + 1) base a n (none, cur))
      ir ls enc = ((.done (none, cur), ls), enc) := by
    unfold selectWalkStep
    rw [runLower_bind, storeAt_nonstore desc ns]
    rfl
  dsimp only
  generalize he : d = avDesc at desc
  cases avDesc with
  | node id key =>
      obtain ⟨hi, _, _, _, _⟩ := types.descriptors cur (.node id key) desc
      by_cases hop : ir.nodes[id].op = .store
      · obtain ⟨index, rhs, rest⟩ := store id hi key desc hop
        obtain ⟨j, hr, st, ext, jval⟩ := storeAt_refines desc hi hop inv index yes
        have h := typed.typed id hi
        simp only [NodeTyped, hop] at h
        obtain ⟨_, _, sorts⟩ := h
        have arity : 2 < ir.nodes[id].args.size := by
          have hlen := congrArg List.length sorts
          simp at hlen
          omega
        have run : runLower (Fuel.storeAt (f + 1) cur) ir ls enc =
            ((some (j, bindEnv ir.nodes[id].bvs key, ir.nodes[id]), mid.1.2), mid.2) :=
          Prod.ext (Prod.ext hr rfl) rfl
        have md := (ext.avs.2 cur old).trans desc
        exact selectWalkStep_afterStore dag st (current.mono ext) (idx.mono ext) md hi hop
          arity jval (fun σ hm => offset σ (ext.script.models hm)) ext run rhs rest ok
      · rw [nonstore (by rw [he]; simp [notStore, getElem!_pos ir.nodes id hi, hop])]
        exact ⟨inv, .refl _ _, current⟩
  | base _ _ | zero _ | ite _ _ _ =>
      rw [nonstore (by rw [he]; trivial)]
      exact ⟨inv, .refl _ _, current⟩

private theorem selectWalkStep_yield_only {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {f n : Nat} {base : Tm} {a : Int} {p q : Option Val × Nat}
    (h : (runLower (selectWalkStep f base a n p) ir ls enc).1.1 = .yield q)
    : q.1 = none := by
  let mid := runLower (Fuel.storeAt f p.2) ir ls enc
  have h : (runLower (selectWalkStep f base a n (none, p.2)) ir ls enc).1.1 = .yield q := h
  cases he : mid.1.1 with
  | none =>
      have eq : runLower (Fuel.storeAt f p.2) ir ls enc = ((none, mid.1.2), mid.2) :=
        Prod.ext (Prod.ext he rfl) rfl
      simp only [selectWalkStep, runLower_bind, eq, runLower_pure] at h
      cases h
  | some d =>
      rcases d with ⟨j, env, node⟩
      have eq
          : runLower (Fuel.storeAt f p.2) ir ls enc
            = ((some (j, env, node), mid.1.2), mid.2) :=
        Prod.ext (Prod.ext he rfl) rfl
      rw [selectWalkStep_store_run eq rfl] at h
      split at h
      · cases h
      · split at h
        · cases h
        · exact (congrArg Prod.fst (ForInStep.yield.inj h)).symm

private theorem selectWalk_refines_of_step {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {f av : Nat} {s : Srt} {i : Tm} {x : Denotation}
    (inv : TypedFrame ir frameStart (ls, enc))
    (asrt : descriptorSort ir ls av = some (.arr s))
    (idx : AtomRefines ir (ls, enc) false i x)
    (body
      : ∀ l e j (p : Option Val × Nat),
          TypedFrame ir frameStart (l, e)
          → LoweringExtension ir (ls, enc) (l, e)
          → p.1 = none
          → PreservesRead ir (l, e) ls av x s p
          → let r :=
              runLower
                (selectWalkStep f ((Smt.offsetOf i).run enc).1.1
                  ((Smt.offsetOf i).run enc).1.2 j p)
                ir l e
            r.2.unsupported = none
            → TypedFrame ir frameStart (r.1.2, r.2)
              ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
              ∧ match r.1.1 with
                | .yield q | .done q => PreservesRead ir (r.1.2, r.2) ls av x s q)
    (reads
      : ∀ l e cur,
          TypedFrame ir frameStart (l, e)
          → descriptorSort ir l cur = some (.arr s)
          → ∀ m n k,
              TypedFrame ir frameStart (m, n)
              → AVPrefix l m
              → let r := runLower (Fuel.cell f cur k) ir m n
                r.2.unsupported = none → FramedCell ir frameStart cur k s (m, n) r)
    (ok : (runLower (selectWalk f av i) ir ls enc).2.unsupported = none)
    : let r := runLower (selectWalk f av i) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
          (fun σ assign => (evalAV ir ls σ assign av).apply (x σ assign).asInt) := by
  let offset := (Smt.offsetOf i).run enc
  let points := List.range ir.nodes.size
  let step := selectWalkStep f offset.1.1 offset.1.2
  let mid := runLower (forIn points (none, av) step) ir ls offset.2
  let endIt (p : Option Val × Nat) : LM Val := match p.1 with
    | some v => pure v
    | none => selectTail f p.2 i
  have flag (p : Option Val × Nat) : FlagMonotone (endIt p) := by
    unfold endIt
    cases p.1
    · exact selectTail_flag _ _ _
    · exact FlagMonotone.pure _
  have execution : runLower (selectWalk f av i) ir ls enc =
      runLower (endIt mid.1.1) ir mid.1.2 mid.2 := by
    unfold selectWalk
    simp only [runLower_bind, runLower_lift, runLower_read]
    dsimp only [mid, step, offset, points, endIt]
    generalize (Smt.offsetOf i).run enc = r
    rcases r with ⟨⟨base, δ⟩, e⟩
    rw [Std.Legacy.Range.forIn_eq_forIn_range', rangePoints]
  have hm := flag mid.1.1 ir mid.1.2 mid.2 (execution ▸ ok)
  have spec := Smt.offsetOf_spec inv.wf idx.sort
  have a := inv.extendSmt spec.stable.wf spec.stable.extension
  have ea := LoweringExtension.ofSmt inv.input spec.stable.conservative
  have loop := refineLoop (body := step) (acc := fun _ p st =>
    LoweringExtension ir (ls, enc) st ∧ p.1 = none ∧ PreservesRead ir st ls av x s p)
    (finish := fun p st => PreservesRead ir st ls av x s p) (fun _ _ h => h.2.2)
    (selectWalkStep_flag f offset.1.1 offset.1.2) (fun off _ p l e hi hp => by
      dsimp only
      intro supported
      have ⟨out, ext, value⟩ := body l e off p hi hp.1 hp.2.1 hp.2.2 supported
      refine ⟨out, ext, ?_⟩
      generalize retEq : (runLower (step off p) ir l e).1.1 = ret at value ⊢
      cases ret
      · exact value
      · exact ⟨hp.1.trans ext, selectWalkStep_yield_only retEq, value⟩)
    points (none, av) ls offset.2 a ⟨ea, rfl, asrt, fun _ _ _ _ _ => rfl⟩ hm
  obtain ⟨m, em, result⟩ := loop
  dsimp only
  rw [execution] at ok ⊢
  cases he : mid.1.1.1 with
  | some v =>
      have val : ShapedValue ir (mid.1.2, mid.2) s v
          (fun σ assign => (evalAV ir ls σ assign av).apply (x σ assign).asInt) := by
        change PreservesRead ir (mid.1.2, mid.2) ls av x s mid.1.1 at result
        simpa only [PreservesRead, he] using result
      simp only [endIt, he, runLower_pure]
      exact ⟨m, ea.trans em, val⟩
  | none =>
      change PreservesRead ir (mid.1.2, mid.2) ls av x s mid.1.1 at result
      simp only [PreservesRead, he] at result
      simp only [endIt, he] at ok ⊢
      have ⟨out, ext, value⟩ := selectTail_refines m result.1
        (idx.mono (ea.trans em)) (reads _ _ _ m result.1) ok
      exact ⟨out, ea.trans (em.trans ext), value.congr fun σ assign hok hσ fit =>
        result.2 σ assign hok (ext.script.models hσ) (ext.restrict σ assign fit)⟩

private theorem selectAt_refines_of_walk {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av f : Nat} {s : Srt} {i : Tm} {x : Denotation}
    (inv : TypedFrame ir frameStart (ls, enc)) (idx : AtomRefines ir (ls, enc) false i x)
    (cell
      : ∀ l e k,
          TypedFrame ir frameStart (l, e)
          → AVPrefix ls l
          → let r := runLower (Fuel.cell f av k) ir l e
            r.2.unsupported = none → FramedCell ir frameStart av k s (l, e) r)
    (walk
      : ∀ (j : Nat) e,
          TypedFrame ir frameStart (ls, e)
          → AtomRefines ir (ls, e) false (.ref j) x
          → let r := runLower (selectWalk f av (.ref j)) ir ls e
            r.2.unsupported = none
            → TypedFrame ir frameStart (r.1.2, r.2)
              ∧ LoweringExtension ir (ls, e) (r.1.2, r.2)
              ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
                  (fun σ assign => (evalAV ir ls σ assign av).apply (x σ assign).asInt))
    (ok : (runLower (Fuel.selectAt (f + 1) av i) ir ls enc).2.unsupported = none)
    : let r := runLower (Fuel.selectAt (f + 1) av i) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
          (fun σ assign => (evalAV ir ls σ assign av).apply (x σ assign).asInt) := by
  let mid := (Smt.norm i).run enc
  have h := Smt.norm_spec inv.wf idx.sort
  have st := inv.extendSmt h.stable.wf h.stable.extension
  have ext := LoweringExtension.ofSmt inv.input h.stable.conservative
  have v := AtomRefines.norm inv.wf idx
  cases he : mid.1 with
  | bool b =>
      have hs := v.sort
      change Smt.AtomSort mid.2 false mid.1 at hs
      rw [he] at hs
      cases hs
  | int k =>
      have hr : (Smt.norm i).run enc = (.int k, mid.2) := Prod.ext he rfl
      exact selectAt_literal_refines inv idx hr (fun h => cell ls mid.2 k h (.refl _)) ok
  | ref j =>
      have hv : AtomRefines ir (ls, mid.2) false (.ref j) x := by
        change AtomRefines ir (ls, mid.2) false mid.1 x at v
        rwa [he] at v
      dsimp only
      rw [selectAt_as_walk, runLower_bind, runLower_lift] at ok ⊢
      have he' : ((Smt.norm i).run enc).1 = .ref j := he
      simp only [he'] at ok ⊢
      obtain ⟨out, final, value⟩ := walk j mid.2 st hv ok
      exact ⟨out, ext.trans final, value⟩

private theorem storeSkip_denotes {ir : Ir} (dag : IrWF ir) {ls : LState} {enc : Smt.Enc}
    {av id : Nat} {key : Array Tm} (desc : ls.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (hop : ir.nodes[id].op = .store)
    (arity : 2 < ir.nodes[id].args.size) {t : Tm}
    (index
      : AtomRefines ir (ls, enc) false t
          (fun σ assign =>
            evalTm ir assign (evalBEnv σ (bindEnv ir.nodes[id].bvs key))
              ir.nodes[id].args[1]!))
    (wf : enc.WF) (k : Int)
    (outside
      : (((Smt.range t).run enc).1.1.any (k < ·)
          || ((Smt.range t).run enc).1.2.any (· < k))
        = true)
    (σ : Nat → SmtAst.Val) (assign : Nat → IrVal) (hok : AssignOK ir assign)
    (hm : Smt.Models σ enc.cmds) (fit : InputsFit ir ls σ assign)
    : (evalAV ir ls σ assign av).apply k
      = (evalTm ir assign (evalBEnv σ (bindEnv ir.nodes[id].bvs key))
          ir.nodes[id].args[0]!).apply
          k := by
  have ho := range_excludes wf index.sort hm k outside
  have hs : Smt.intVal (t.eval σ) ≠ k := by
    intro eq
    apply ho
    exact (index.sort.eval_int wf hm).trans (congrArg SmtAst.Val.int eq)
  have ht := index.intVal_eq wf hok hm fit
  rw [ht] at hs
  rw [storeCell_denotes dag desc hi hop arity]
  exact ite_eq_right (Ne.symm hs)

private theorem storeSkip_advance {ir : Ir} (dag : IrWF ir)
    {ls mid endState : LState} {enc m e : Smt.Enc}
    {av id : Nat} {key : Array Tm} (desc : ls.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (hop : ir.nodes[id].op = .store)
    (arity : 2 < ir.nodes[id].args.size) {t : Tm}
    (index
      : AtomRefines ir (ls, enc) false t
          (fun σ assign =>
            evalTm ir assign (evalBEnv σ (bindEnv ir.nodes[id].bvs key))
              ir.nodes[id].args[1]!))
    (wf : enc.WF) (k : Int)
    (outside
      : (((Smt.range t).run enc).1.1.any (k < ·)
          || ((Smt.range t).run enc).1.2.any (· < k))
        = true)
    (before : LoweringExtension ir (ls, enc) (mid, m))
    (after : LoweringExtension ir (mid, m) (endState, e)) {base : Nat} {elem : Srt}
    (value
      : ValRefines ir (endState, e) (.arr elem) (.a base)
          (fun σ assign =>
            evalTm ir assign (evalBEnv σ (bindEnv ir.nodes[id].bvs key))
              ir.nodes[id].args[0]!))
    : ∀ σ assign,
        AssignOK ir assign
        → Smt.Models σ e.cmds
        → InputsFit ir endState σ assign
        → (evalAV ir endState σ assign base).apply k
          = (evalAV ir ls σ assign av).apply k := by
  intro σ assign hok hm fit
  have extend := before.trans after
  have he := value.value_eq σ assign hok hm fit
  exact (congrArg (·.apply k) he).trans
    (storeSkip_denotes dag desc hi hop arity index wf k outside σ assign hok
      (extend.script.models hm) (extend.restrict σ assign fit)).symm

private def skipStep (f av : Nat) (nodes : Array Node) (k : Int) (_ : Nat) (cur : Nat)
    : LM (ForInStep Nat) := do
  if cur != av && (← get).cells.contains (cur, k) then return .done cur
  let .node id ev ← avOf cur | return .done cur
  let node := nodes[id]!
  unless node.op == .store do
    return .done cur
  let env := bindEnv node.bvs ev
  let (lo, hi) ← Smt.range (← Fuel.lowerS f env node.args[1]!)
  unless lo.any (k < ·) || hi.any (· < k) do
    return .done cur
  return .yield (← Fuel.lowerA f env node.args[0]!)

private theorem skipStep_flag (f av : Nat) (nodes : Array Node) (k : Int)
    (offset cur : Nat)
    : FlagMonotone (skipStep f av nodes k offset cur) := by
  unfold skipStep
  repeat' first
    | with_reducible apply (fuelFlags f).lowerS
    | with_reducible apply (fuelFlags f).lowerA
    | lower_flag_step

private theorem skipStores_as_loop {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (f av : Nat) (k : Int)
    : runLower (Fuel.skipStores (f + 1) av k) ir ls enc
      = runLower (forIn (List.range ir.nodes.size) av (skipStep f av ir.nodes k)) ir ls
          enc := by
  unfold Fuel.skipStores
  simp only [runLower_bind, runLower_read]
  rw [Std.Legacy.Range.forIn_eq_forIn_range', rangePoints]
  unfold skipStep
  simp only [runLower_pure]
  rfl

private def PreservesCell (ir : Ir) (st : LState × Smt.Enc) (original : LState)
    (av cur : Nat) (k : Int) (s : Srt)
    : Prop :=
  descriptorSort ir st.1 cur = some (.arr s)
  ∧ ∀ σ assign,
      AssignOK ir assign
      → Smt.Models σ st.2.cmds
      → InputsFit ir st.1 σ assign
      → (evalAV ir st.1 σ assign cur).apply k = (evalAV ir original σ assign av).apply k

private theorem PreservesCell.mono {ir : Ir} {a b : LState × Smt.Enc} {orig : LState}
    {av cur : Nat} {k : Int} {s : Srt}
    (h : PreservesCell ir a orig av cur k s) (step : LoweringExtension ir a b)
    : PreservesCell ir b orig av cur k s := by
  have old := descriptorSort_defined h.1
  refine ⟨(descriptorSort_prefix step.avs old).symm.trans h.1, ?_⟩
  intro σ assign hok hm fit
  rw [evalAV_extends step.avs.2 old]
  exact h.2 σ assign hok (step.script.models hm) (step.restrict σ assign fit)

private theorem skipStores_refines_of_step {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {f av : Nat} {k : Int} {s : Srt} (inv : TypedFrame ir frameStart (ls, enc))
    (asrt : descriptorSort ir ls av = some (.arr s))
    (step
      : ∀ l e offset cur,
          TypedFrame ir frameStart (l, e)
          → PreservesCell ir (l, e) ls av cur k s
          → let r := runLower (skipStep f av ir.nodes k offset cur) ir l e
            r.2.unsupported = none
            → TypedFrame ir frameStart (r.1.2, r.2)
              ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
              ∧ match r.1.1 with
                | .yield j | .done j => PreservesCell ir (r.1.2, r.2) ls av j k s)
    (ok : (runLower (Fuel.skipStores (f + 1) av k) ir ls enc).2.unsupported = none)
    : let r := runLower (Fuel.skipStores (f + 1) av k) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ PreservesCell ir (r.1.2, r.2) ls av r.1.1 k s := by
  dsimp only
  rw [skipStores_as_loop] at ok ⊢
  refine refineLoop (acc := fun _ j st => PreservesCell ir st ls av j k s)
    (fun _ _ h => h) (skipStep_flag f av ir.nodes k) ?_ _ _ _ _ inv ⟨asrt, fun _ _ _ _ _ => rfl⟩ ok
  intro off _ j l e h mem
  dsimp only
  intro supported
  have ⟨out, ext, result⟩ := step l e off j h mem supported
  refine ⟨out, ext, ?_⟩
  generalize (runLower (skipStep f av ir.nodes k off j) ir l e).1.1 = ret at result ⊢
  cases ret <;> exact result

private theorem skipStep_store_run {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {f root cur : Nat} {k : Int} {n : Nat} {key : Array Tm} {node : Node}
    (uncached : (cur != root && ls.cells.contains (cur, k)) = false)
    (desc : ls.avs[cur]? = some (.node n key)) (lookup : ir.nodes[n]! = node)
    (hop : node.op = .store) (offset : Nat)
    : let env := bindEnv node.bvs key
      let mid := runLower (Fuel.lowerS f env node.args[1]!) ir ls enc
      let r := (Smt.range mid.1.1).run mid.2
      runLower (skipStep f root ir.nodes k offset cur) ir ls enc
      = if r.1.1.any (k < ·) || r.1.2.any (· < k) then
          let out := runLower (Fuel.lowerA f env node.args[0]!) ir mid.1.2 r.2
          ((.yield out.1.1, out.1.2), out.2)
        else
          ((.done cur, mid.1.2), r.2) := by
  dsimp only
  unfold skipStep
  simp only [runLower_bind, runLower_get, uncached, Bool.false_eq_true, ↓reduceIte,
    runLower_avOf desc]
  simp only [lookup]
  simp only [hop, beq_self_eq_true, ↓reduceIte, runLower_bind, runLower_lift]
  let mid := runLower (Fuel.lowerS f (bindEnv node.bvs key) node.args[1]!) ir ls enc
  let r := (Smt.range mid.1.1).run mid.2
  change runLower (if r.1.1.any (k < ·) || r.1.2.any (· < k) then
    (Fuel.lowerA f (bindEnv node.bvs key) node.args[0]! >>= fun a => pure (ForInStep.yield a))
    else pure (ForInStep.done cur)) ir mid.1.2 r.2 = _
  rw [runLower_ite]
  apply ite_congr rfl <;> intro _ <;> rfl

private theorem skipStep_store_refines {ir : Ir} (dag : IrWF ir) {ls original : LState}
    {enc : Smt.Enc} {f root cur : Nat} {k : Int} {n : Nat} {key : Array Tm} {s : Srt}
    (inv : TypedFrame ir frameStart (ls, enc))
    (current : PreservesCell ir (ls, enc) original root cur k s)
    (uncached : (cur != root && ls.cells.contains (cur, k)) = false)
    (desc : ls.avs[cur]? = some (.node n key)) (hn : n < ir.nodes.size)
    (hop : ir.nodes[n].op = .store) (arity : 2 < ir.nodes[n].args.size) (offset : Nat)
    (index
      : let node := ir.nodes[n]
        let env := bindEnv node.bvs key
        ScalarRefines ir (TypedFrame ir frameStart) false
          (Fuel.lowerS f env node.args[1]!)
          (fun σ assign => evalTm ir assign (evalBEnv σ env) node.args[1]!))
    (base
      : let node := ir.nodes[n]
        let env := bindEnv node.bvs key
        ∀ l e,
          TypedFrame ir frameStart (l, e)
          → let r := runLower (Fuel.lowerA f env node.args[0]!) ir l e
            r.2.unsupported = none
            → TypedFrame ir frameStart (r.1.2, r.2)
              ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
              ∧ descriptorSort ir r.1.2 r.1.1 = some (.arr s)
              ∧ ValRefines ir (r.1.2, r.2) (.arr s) (.a r.1.1)
                  (fun σ assign => evalTm ir assign (evalBEnv σ env) node.args[0]!))
    (ok
      : (runLower (skipStep f root ir.nodes k offset cur) ir ls enc).2.unsupported = none)
    : let r := runLower (skipStep f root ir.nodes k offset cur) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ match r.1.1 with
        | .yield j | .done j => PreservesCell ir (r.1.2, r.2) original root j k s := by
  let node := ir.nodes[n]
  let env := bindEnv node.bvs key
  let mid := runLower (Fuel.lowerS f env node.args[1]!) ir ls enc
  let r := (Smt.range mid.1.1).run mid.2
  let out := runLower (Fuel.lowerA f env node.args[0]!) ir mid.1.2 r.2
  let skip := r.1.1.any (k < ·) || r.1.2.any (· < k)
  have eq := skipStep_store_run (enc := enc) (f := f) uncached desc
    (getElem!_pos ir.nodes n hn) hop offset
  dsimp only at eq ⊢
  rw [eq] at ok ⊢
  have flag : r.2.unsupported = none := by
    by_cases h : skip = true
    · have h' : out.2.unsupported = none := by
        change (if skip then ((ForInStep.yield out.1.1, out.1.2), out.2)
          else ((ForInStep.done cur, mid.1.2), r.2)).2.unsupported = none at ok
        simpa [h] using ok
      exact (fuelFlags f).lowerA env node.args[0]! ir mid.1.2 r.2 h'
    · change (if skip then ((ForInStep.yield out.1.1, out.1.2), out.2)
        else ((ForInStep.done cur, mid.1.2), r.2)).2.unsupported = none at ok
      simpa [h] using ok
  have hmid : mid.2.unsupported = none := (KeepsFlag.range mid.1.1 mid.2) ▸ flag
  obtain ⟨st, ext, valid⟩ := index ls enc inv hmid
  have range := Smt.range_spec st.wf valid.sort
  have en := LoweringExtension.ofSmt st.input range.stable.conservative
  have mi := st.extendSmt range.stable.wf range.stable.extension
  have first := ext.trans en
  have ptr := descriptorSort_defined current.1
  have midDesc := (ext.avs.2 cur ptr).trans desc
  by_cases h : skip = true
  · have h' : out.2.unsupported = none := by
      change (if skip then ((ForInStep.yield out.1.1, out.1.2), out.2)
        else ((ForInStep.done cur, mid.1.2), r.2)).2.unsupported = none at ok
      simpa [h] using ok
    obtain ⟨last, more, sort, value⟩ := base mid.1.2 r.2 mi h'
    have hh := storeSkip_advance dag midDesc hn hop arity valid st.wf k h en more value
    have pre := (current.mono ext).mono (en.trans more)
    have ha := Nat.lt_of_lt_of_le ptr ext.avs.1
    have kept (σ : Nat → SmtAst.Val) (assign : Nat → IrVal) (hok : AssignOK ir assign)
        (hm : Smt.Models σ out.2.cmds) (fit : InputsFit ir out.1.2 σ assign) :
        (evalAV ir out.1.2 σ assign out.1.1).apply k =
          (evalAV ir original σ assign root).apply k :=
      (hh σ assign hok hm fit).trans
        (by rw [← evalAV_extends (en.trans more).avs.2 ha]; exact pre.2 σ assign hok hm fit)
    have yes : (r.1.1.any (k < ·) || r.1.2.any (· < k)) = true := h
    dsimp only [r, mid, env, node] at yes
    simp only [yes, ↓reduceIte]
    exact ⟨last, first.trans more, sort, kept⟩
  · have no : ¬ (r.1.1.any (k < ·) || r.1.2.any (· < k)) = true := h
    dsimp only [r, mid, env, node] at no
    simp only [no]
    exact ⟨mi, first, current.mono first⟩

private theorem skipStep_refines {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls original : LState} {enc : Smt.Enc} {f root cur : Nat} {k : Int} {s : Srt}
    (inv : TypedFrame ir frameStart (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (current : PreservesCell ir (ls, enc) original root cur k s) (offset : Nat)
    (step
      : ∀ (id : Nat) (hi : id < ir.nodes.size) key,
          ls.avs[cur]? = some (.node id key)
          → ir.nodes[id].op = .store
          → let n := ir.nodes[id]
            let env := bindEnv n.bvs key
            ScalarRefines ir (TypedFrame ir frameStart) false
              (Fuel.lowerS f env n.args[1]!)
              (fun σ assign => evalTm ir assign (evalBEnv σ env) n.args[1]!)
            ∧ ∀ l e,
                TypedFrame ir frameStart (l, e)
                → let r := runLower (Fuel.lowerA f env n.args[0]!) ir l e
                  r.2.unsupported = none
                  → TypedFrame ir frameStart (r.1.2, r.2)
                    ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
                    ∧ descriptorSort ir r.1.2 r.1.1 = some (.arr s)
                    ∧ ValRefines ir (r.1.2, r.2) (.arr s) (.a r.1.1)
                        (fun σ assign => evalTm ir assign (evalBEnv σ env) n.args[0]!))
    (ok
      : (runLower (skipStep f root ir.nodes k offset cur) ir ls enc).2.unsupported = none)
    : let r := runLower (skipStep f root ir.nodes k offset cur) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ match r.1.1 with
        | .yield j | .done j => PreservesCell ir (r.1.2, r.2) original root j k s := by
  have ptr := descriptorSort_defined current.1
  let r := runLower (skipStep f root ir.nodes k offset cur) ir ls enc
  let conclusion := TypedFrame ir frameStart (r.1.2, r.2) ∧
    LoweringExtension ir (ls, enc) (r.1.2, r.2) ∧
    match r.1.1 with
    | .yield j | .done j => PreservesCell ir (r.1.2, r.2) original root j k s
  have stop (eq : r = ((.done cur, ls), enc)) : conclusion := by
    unfold conclusion
    rw [eq]
    exact ⟨inv, .refl _ _, current⟩
  by_cases cached : (cur != root && ls.cells.contains (cur, k)) = true
  · apply stop
    dsimp only [r]
    unfold skipStep
    simp only [runLower_bind, runLower_get, cached, ↓reduceIte, runLower_pure]
  · have uncached : (cur != root && ls.cells.contains (cur, k)) = false := Bool.eq_false_iff.mpr cached
    obtain ⟨d, desc⟩ : ∃ d : AV, ls.avs[cur]? = some d := ⟨ls.avs[cur], getElem?_pos ls.avs cur ptr⟩
    have nonstore (ns : notStore ir d) : conclusion := by
      apply stop
      dsimp only [r]
      unfold skipStep
      simp only [runLower_bind, runLower_get, uncached, Bool.false_eq_true, ↓reduceIte, runLower_avOf desc]
      cases d
      case node n key =>
        have h : (ir.nodes[n]!.op == .store) = false := beq_eq_false_iff_ne.mpr ns
        simp only [h, Bool.false_eq_true, ↓reduceIte, runLower_pure]
      all_goals rfl
    cases d with
    | zero _ | base _ _ | ite _ _ _ => exact nonstore trivial
    | node id key =>
        have valid := types.descriptors cur (.node id key) desc
        obtain ⟨hi, _, _, _, _⟩ := valid
        by_cases hop : ir.nodes[id].op = .store
        · have ht := typed.typed id hi
          simp only [NodeTyped, hop] at ht
          obtain ⟨_, _, hs⟩ := ht
          have arity : 2 < ir.nodes[id].args.size := by
            have len := congrArg List.length hs
            simp at len
            omega
          obtain ⟨idx, base⟩ := step id hi key desc hop
          exact skipStep_store_refines dag inv current uncached desc hi hop arity offset
            idx base ok
        · exact nonstore (by simp [notStore, getElem!_pos ir.nodes id hi, hop])

private theorem cellRaw_skipped {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av f : Nat} {k : Int}
    (different : (runLower (Fuel.skipStores (f + 1) av k) ir ls enc).1.1 ≠ av)
    : let mid := runLower (Fuel.skipStores (f + 1) av k) ir ls enc
      runLower (Fuel.cellRaw (f + 2) av k) ir ls enc
      = runLower (Fuel.cell (f + 1) mid.1.1 k) ir mid.1.2 mid.2 := by
  have h : ((runLower (Fuel.skipStores (f + 1) av k) ir ls enc).1.1 != av) = true := by
    simp [different]
  rw [Fuel.cellRaw.eq_1, runLower_bind]
  dsimp only
  rw [ite_eq_left h]

private theorem cell_skipped_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av f : Nat} {s : Srt} {k : Int}
    (sort : descriptorSort ir ls av = some (.arr s)) (miss : ls.cells[(av, k)]? = none)
    (different : (runLower (Fuel.skipStores (f + 1) av k) ir ls enc).1.1 ≠ av)
    (skip
      : let mid := runLower (Fuel.skipStores (f + 1) av k) ir ls enc
        mid.2.unsupported = none
        → TypedFrame ir frameStart (mid.1.2, mid.2)
          ∧ LoweringExtension ir (ls, enc) (mid.1.2, mid.2)
          ∧ PreservesCell ir (mid.1.2, mid.2) ls av mid.1.1 k s)
    (read
      : let mid := runLower (Fuel.skipStores (f + 1) av k) ir ls enc
        let r := runLower (Fuel.cell (f + 1) mid.1.1 k) ir mid.1.2 mid.2
        TypedFrame ir frameStart (mid.1.2, mid.2)
        → descriptorSort ir mid.1.2 mid.1.1 = some (.arr s)
        → r.2.unsupported = none
        → FramedCell ir frameStart mid.1.1 k s (mid.1.2, mid.2) r)
    (notBase : ∀ id path, ls.avs[av]? ≠ some (.base id path))
    (ok : (runLower (Fuel.cell (f + 3) av k) ir ls enc).2.unsupported = none)
    : FramedCell ir frameStart av k s (ls, enc)
        (runLower (Fuel.cell (f + 3) av k) ir ls enc) := by
  have old := descriptorSort_defined sort
  let mid := runLower (Fuel.skipStores (f + 1) av k) ir ls enc
  let r := runLower (Fuel.cell (f + 1) mid.1.1 k) ir mid.1.2 mid.2
  have hr := cellRaw_skipped different
  dsimp only at hr
  rw [cell_missing miss, hr] at ok ⊢
  have hs := (fuelFlags (f + 1)).cell mid.1.1 k ir mid.1.2 mid.2 ok
  obtain ⟨midInv, pre, result⟩ := skip hs
  obtain ⟨out, step, value⟩ := read midInv result.1 ok
  have val : ShapedValue ir (r.1.2, r.2) s r.1.1
      (fun σ assign => (evalAV ir ls σ assign av).apply k) :=
    value.congr fun σ assign hok hm fit =>
      result.2 σ assign hok (step.script.models hm) (step.restrict σ assign fit)
  have ext := pre.trans step
  apply FramedCell.cache sort ⟨out, ext, val⟩
  intro id path atom he _
  exact (notBase id path ((ext.avs.2 av old).symm.trans he)).elim

private theorem shadowed_store_read {ir : Ir} (dag : IrWF ir) {ls : LState}
    {enc : Smt.Enc} {av id : Nat} {key : Array Tm} {j : Tm} {q : Denotation}
    (inv : TypedFrame ir frameStart (ls, enc)) (desc : ls.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (hop : ir.nodes[id].op = .store)
    (arity : 2 < ir.nodes[id].args.size) (jval : AtomRefines ir (ls, enc) false j q)
    (same
      : AtomRefines ir (ls, enc) false j
          (fun σ assign =>
            evalTm ir assign
              (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) ir.nodes[id].args[1]!))
    (k : Int)
    : ∀ σ assign,
        AssignOK ir assign
        → Smt.Models σ enc.cmds
        → InputsFit ir ls σ assign
        → (q σ assign).asInt ≠ k
        → (evalAV ir ls σ assign av).apply k
          = (evalTm ir assign (evalBEnv σ (bindEnv ir.nodes[id].bvs key))
              ir.nodes[id].args[0]!).apply
              k := by
  intro σ assign hok hm fit ne
  have h := same.intVal_eq inv.wf hok hm fit
  rw [jval.intVal_eq inv.wf hok hm fit] at h
  rw [storeCell_denotes dag desc hi hop arity, ← h]
  exact ite_eq_right (Ne.symm ne)

private def shadowStep (fuel : Nat) (j : Tm) (_ : Nat) (rest : Nat)
    : LM (ForInStep Nat) := do
  let some (j', env, node) ← Fuel.storeAt fuel rest | return .done rest
  if j' != j then return .done rest
  return .yield (← Fuel.lowerA fuel env node.args[0]!)

private theorem shadowStep_flag (f : Nat) (j : Tm) (offset rest : Nat)
    : FlagMonotone (shadowStep f j offset rest) := by
  unfold shadowStep
  repeat' first
    | with_reducible apply (fuelFlags f).storeAt
    | with_reducible apply (fuelFlags f).lowerA
    | lower_flag_step

private theorem shadowStep_none {ir : Ir} {ls mid : LState} {enc e : Smt.Enc}
    {f rest off : Nat} {j : Tm}
    (he : runLower (Fuel.storeAt f rest) ir ls enc = ((none, mid), e))
    : runLower (shadowStep f j off rest) ir ls enc = ((.done rest, mid), e) := by
  unfold shadowStep
  rw [runLower_bind, he]
  rfl

private theorem shadowStep_some {ir : Ir} {ls mid : LState} {enc e : Smt.Enc}
    {f rest off : Nat} {j j' : Tm} {env : BEnv} {node : Node}
    (he : runLower (Fuel.storeAt f rest) ir ls enc = ((some (j', env, node), mid), e))
    : runLower (shadowStep f j off rest) ir ls enc
      = if j' != j then
          ((.done rest, mid), e)
        else
          let out := runLower (Fuel.lowerA f env node.args[0]!) ir mid e
          ((.yield out.1.1, out.1.2), out.2) := by
  unfold shadowStep
  rw [runLower_bind, he]
  dsimp only
  rw [runLower_ite]
  exact ite_congr rfl (fun _ => rfl) (fun _ => rfl)

private def ShadowRead (ir : Ir) (state : LState × Smt.Enc) (origin : LState)
    (initial cur : Nat) (k : Int) (s : Srt) (j : Denotation)
    : Prop :=
  descriptorSort ir state.1 cur = some (.arr s)
  ∧ ∀ σ assign,
      AssignOK ir assign
      → Smt.Models σ state.2.cmds
      → InputsFit ir state.1 σ assign
      → (j σ assign).asInt ≠ k
      → (evalAV ir state.1 σ assign cur).apply k
        = (evalAV ir origin σ assign initial).apply k

private theorem ShadowRead.mono {ir : Ir} {a b : LState × Smt.Enc} {orig : LState}
    {initial cur : Nat} {k : Int} {s : Srt} {j : Denotation}
    (h : ShadowRead ir a orig initial cur k s j) (e : LoweringExtension ir a b)
    : ShadowRead ir b orig initial cur k s j := by
  have old := descriptorSort_defined h.1
  refine ⟨(descriptorSort_prefix e.avs old).symm.trans h.1, ?_⟩
  intro σ assign hok hm fit ne
  rw [evalAV_extends e.avs.2 old]
  exact h.2 σ assign hok (e.script.models hm) (e.restrict σ assign fit) ne

private theorem shadowStep_store_refines {ir : Ir} (dag : IrWF ir) {ls mid orig : LState}
    {enc e : Smt.Enc} {f initial cur id off : Nat} {key : Array Tm} {j j' : Tm} {k : Int}
    {s : Srt} {x : Denotation} (inv : TypedFrame ir frameStart (mid, e))
    (current : ShadowRead ir (mid, e) orig initial cur k s x)
    (jval : AtomRefines ir (mid, e) false j x)
    (desc : mid.avs[cur]? = some (.node id key)) (hi : id < ir.nodes.size)
    (hop : ir.nodes[id].op = .store) (arity : 2 < ir.nodes[id].args.size)
    (ix
      : AtomRefines ir (mid, e) false j'
          (fun σ assign =>
            evalTm ir assign
              (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) ir.nodes[id].args[1]!))
    (ext : LoweringExtension ir (ls, enc) (mid, e))
    (run
      : runLower (Fuel.storeAt f cur) ir ls enc
        = ((some (j', bindEnv ir.nodes[id].bvs key, ir.nodes[id]), mid), e))
    (base
      : let n := ir.nodes[id]
        let env := bindEnv n.bvs key
        let r := runLower (Fuel.lowerA f env n.args[0]!) ir mid e
        r.2.unsupported = none
        → TypedFrame ir frameStart (r.1.2, r.2)
          ∧ LoweringExtension ir (mid, e) (r.1.2, r.2)
          ∧ descriptorSort ir r.1.2 r.1.1 = some (.arr s)
          ∧ ValRefines ir (r.1.2, r.2) (.arr s) (.a r.1.1)
              (fun σ assign => evalTm ir assign (evalBEnv σ env) n.args[0]!))
    (ok : (runLower (shadowStep f j off cur) ir ls enc).2.unsupported = none)
    : let r := runLower (shadowStep f j off cur) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ match r.1.1 with
        | .yield av | .done av => ShadowRead ir (r.1.2, r.2) orig initial av k s x := by
  dsimp only
  rw [shadowStep_some run] at ok ⊢
  by_cases same : j' = j
  · subst j'
    simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte] at ok ⊢
    obtain ⟨out, step, sort, value⟩ := base ok
    refine ⟨out, ext.trans step, sort, ?_⟩
    intro σ assign hok hm fit ne
    have hs := step.script.models hm
    have fi := step.restrict σ assign fit
    have he := shadowed_store_read dag inv desc hi hop arity jval ix k σ assign hok hs fi ne
    exact (congrArg (·.apply k) (value.value_eq σ assign hok hm fit)).trans
      (he.symm.trans (current.2 σ assign hok hs fi ne))
  · have hb : (j' != j) = true := by simp [same]
    simp only [hb, ↓reduceIte]
    exact ⟨inv, ext, current⟩

private theorem shadowStep_refines {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls orig : LState} {enc : Smt.Enc} {f initial cur off : Nat} {s : Srt}
    {j : Tm} {x : Denotation} {k : Int}
    (inv : TypedFrame ir frameStart (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (current : ShadowRead ir (ls, enc) orig initial cur k s x)
    (idx : AtomRefines ir (ls, enc) false j x)
    (store
      : ∀ (id : Nat) (hi : id < ir.nodes.size) key,
          ls.avs[cur]? = some (.node id key)
          → ir.nodes[id].op = .store
          → let n := ir.nodes[id]
            let env := bindEnv n.bvs key
            ScalarRefines ir (TypedFrame ir frameStart) false
              (Fuel.lowerS f env n.args[1]!)
              (fun σ assign => evalTm ir assign (evalBEnv σ env) n.args[1]!)
            ∧ ∀ l e,
                TypedFrame ir frameStart (l, e)
                → let r := runLower (Fuel.lowerA (f + 1) env n.args[0]!) ir l e
                  r.2.unsupported = none
                  → TypedFrame ir frameStart (r.1.2, r.2)
                    ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
                    ∧ descriptorSort ir r.1.2 r.1.1 = some (.arr s)
                    ∧ ValRefines ir (r.1.2, r.2) (.arr s) (.a r.1.1)
                        (fun σ assign => evalTm ir assign (evalBEnv σ env) n.args[0]!))
    (ok : (runLower (shadowStep (f + 1) j off cur) ir ls enc).2.unsupported = none)
    : let r := runLower (shadowStep (f + 1) j off cur) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ match r.1.1 with
        | .yield av | .done av => ShadowRead ir (r.1.2, r.2) orig initial av k s x := by
  have old := descriptorSort_defined current.1
  let mid := runLower (Fuel.storeAt (f + 1) cur) ir ls enc
  let ret (r : Option (Tm × BEnv × Node)) : LM (ForInStep Nat) :=
    match r with
    | some (t, env, n) => do
      if t != j then return .done cur
      return .yield (← Fuel.lowerA (f + 1) env n.args[0]!)
    | _ => pure (.done cur)
  have flag (r : Option (Tm × BEnv × Node)) : FlagMonotone (ret r) := by
    cases r
    · exact FlagMonotone.pure _
    · rename_i p
      rcases p with ⟨t, env, node⟩
      unfold ret
      repeat' first
        | with_reducible apply (fuelFlags (f + 1)).lowerA
        | lower_flag_step
  have yes : mid.2.unsupported = none :=
    flag mid.1.1 ir mid.1.2 mid.2 (by simpa only [shadowStep, runLower_bind, ret, mid] using ok)
  let d := ls.avs[cur]
  have desc : ls.avs[cur]? = some d := getElem?_pos ls.avs cur old
  dsimp only
  generalize he : d = avDesc at desc
  cases avDesc with
  | node id key =>
      obtain ⟨hi, _, _, _, _⟩ := types.descriptors cur (.node id key) desc
      by_cases hop : ir.nodes[id].op = .store
      · obtain ⟨iv, base⟩ := store id hi key desc hop
        obtain ⟨j', hr, st, ext, jval⟩ := storeAt_refines desc hi hop inv iv yes
        have h := typed.typed id hi
        simp only [NodeTyped, hop] at h
        obtain ⟨_, _, sorts⟩ := h
        have arity : 2 < ir.nodes[id].args.size := by
          have hlen := congrArg List.length sorts
          simp at hlen
          omega
        have run : runLower (Fuel.storeAt (f + 1) cur) ir ls enc =
            ((some (j', bindEnv ir.nodes[id].bvs key, ir.nodes[id]), mid.1.2), mid.2) :=
          Prod.ext (Prod.ext hr rfl) rfl
        have md := (ext.avs.2 cur old).trans desc
        exact shadowStep_store_refines dag st (current.mono ext) (idx.mono ext) md hi hop
          arity jval ext run (base _ _ st) ok
      · have ns : notStore ir (.node id key) := by
          simp [notStore, getElem!_pos ir.nodes id hi, hop]
        rw [shadowStep_none (storeAt_nonstore desc ns)]
        exact ⟨inv, .refl _ _, current⟩
  | base _ _ | zero _ | ite _ _ _ =>
      rw [shadowStep_none (storeAt_nonstore desc trivial)]
      exact ⟨inv, .refl _ _, current⟩

private theorem shadowLoop_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {f initial : Nat} {j : Tm} {k : Int} {s : Srt} {x : Denotation}
    (st : TypedFrame ir frameStart (ls, enc))
    (sort : descriptorSort ir ls initial = some (.arr s))
    (step
      : ∀ off cur l e,
          TypedFrame ir frameStart (l, e)
          → LoweringExtension ir (ls, enc) (l, e)
          → ShadowRead ir (l, e) ls initial cur k s x
          → let r := runLower (shadowStep f j off cur) ir l e
            r.2.unsupported = none
            → TypedFrame ir frameStart (r.1.2, r.2)
              ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
              ∧ match r.1.1 with
                | .yield av | .done av => ShadowRead ir (r.1.2, r.2) ls initial av k s x)
    (ok
      : (runLower (forIn [:ir.nodes.size] initial (shadowStep f j)) ir ls
          enc).2.unsupported
        = none)
    : let r := runLower (forIn [:ir.nodes.size] initial (shadowStep f j)) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ShadowRead ir (r.1.2, r.2) ls initial r.1.1 k s x := by
  dsimp only
  rw [Std.Legacy.Range.forIn_eq_forIn_range', rangePoints] at ok ⊢
  refine refineLoop (acc := fun _ av st =>
    LoweringExtension ir (ls, enc) st ∧ ShadowRead ir st ls initial av k s x)
    (finish := fun av st => ShadowRead ir st ls initial av k s x)
    (fun _ _ h => h.2) (shadowStep_flag f j) ?_ _ _ _ _ st
    ⟨.refl _ _, sort, fun _ _ _ _ _ _ => rfl⟩ ok
  intro off _ cur l e inv h
  dsimp only
  intro supported
  have ⟨out, ext, value⟩ := step off cur l e inv h.1 h.2 supported
  refine ⟨out, ext, ?_⟩
  generalize (runLower (shadowStep f j off cur) ir l e).1.1 = ret at value ⊢
  cases ret
  · exact value
  · exact ⟨h.1.trans ext, value⟩

private def storeBodyTail (f : Nat) (k : Int) (env : BEnv) (node : Node) (i : Tm)
    (written : Val)
    : LM Val := do
  let rest ← Fuel.lowerA f env node.args[0]!
  let count := (← read).nodes.size
  let rest ← forIn [:count] rest (shadowStep f i)
  iteVal (← Smt.eqK i k) written (← Fuel.cell f rest k)

private def storeBody (f : Nat) (k : Int) (env : BEnv) (node : Node) : LM Val := do
  let j ← normScalar (Fuel.lowerS f env node.args[1]!)
  let v ← Fuel.lowerV f env node.args[2]!
  if j == .int k then return v
  storeBodyTail f k env node j v

set_option maxHeartbeats 600000 in
private theorem storeCaseSplit_refines {ir : Ir} (dag : IrWF ir) {ls orig : LState}
    {enc : Smt.Enc} {av id f : Nat} {key : Array Tm} {j : Tm} {x : Denotation}
    {written : Val} {k : Int} {s : Srt} {initial : Nat}
    (_inv : TypedFrame ir frameStart (ls, enc))
    (desc : orig.avs[av]? = some (.node id key)) (hi : id < ir.nodes.size)
    (hop : ir.nodes[id].op = .store) (arity : 2 < ir.nodes[id].args.size)
    (idx : AtomRefines ir (ls, enc) false j x)
    (index
      : ∀ σ assign,
          AssignOK ir assign
          → Smt.Models σ enc.cmds
          → InputsFit ir ls σ assign
          → (x σ assign).asInt
            = (evalTm ir assign (evalBEnv σ (bindEnv ir.nodes[id].bvs key))
                ir.nodes[id].args[1]!).asInt)
    (rhs
      : ShapedValue ir (ls, enc) s written
          (fun σ assign =>
            evalTm ir assign
              (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) ir.nodes[id].args[2]!))
    (base
      : ValRefines ir (ls, enc) (.arr s) (.a initial)
          (fun σ assign =>
            evalTm ir assign
              (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) ir.nodes[id].args[0]!))
    (shadows
      : let r := runLower (forIn [:ir.nodes.size] initial (shadowStep f j)) ir ls enc
        r.2.unsupported = none
        → TypedFrame ir frameStart (r.1.2, r.2)
          ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
          ∧ ShadowRead ir (r.1.2, r.2) ls initial r.1.1 k s x)
    (read
      : let mid := runLower (forIn [:ir.nodes.size] initial (shadowStep f j)) ir ls enc
        ∀ e,
          TypedFrame ir frameStart (mid.1.2, e)
          → descriptorSort ir mid.1.2 mid.1.1 = some (.arr s)
          → let r := runLower (Fuel.cell f mid.1.1 k) ir mid.1.2 e
            r.2.unsupported = none → FramedCell ir frameStart mid.1.1 k s (mid.1.2, e) r)
    (ok
      : (runLower
          (do
            let rest ← forIn [:ir.nodes.size] initial (shadowStep f j)
            iteVal (← Smt.eqK j k) written (← Fuel.cell f rest k))
          ir ls enc).2.unsupported
        = none)
    : let act : LM Val := do
        let rest ← forIn [:ir.nodes.size] initial (shadowStep f j)
        iteVal (← Smt.eqK j k) written (← Fuel.cell f rest k)
      let r := runLower act ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
          (fun σ assign => (evalAV ir orig σ assign av).apply k) := by
  let mid := runLower (forIn [:ir.nodes.size] initial (shadowStep f j)) ir ls enc
  let cmp := (Smt.eqK j k).run mid.2
  let r := runLower (Fuel.cell f mid.1.1 k) ir mid.1.2 cmp.2
  let out := runLower (iteVal cmp.1 written r.1.1) ir r.1.2 r.2
  dsimp only
  simp only [runLower_bind, runLower_lift] at ok ⊢
  have hr := FlagMonotone.iteVal cmp.1 written r.1.1 ir r.1.2 r.2 ok
  have hc := (fuelFlags f).cell mid.1.1 k ir mid.1.2 cmp.2 hr
  have hm : mid.2.unsupported = none := (KeepsFlag.eqK j k mid.2) ▸ hc
  obtain ⟨midInv, e₁, sh⟩ := shadows hm
  obtain ⟨cmpInv, e₂, atom⟩ := eqK_refines midInv (idx.mono e₁) k
  obtain ⟨fin, e₃, prev⟩ := read cmp.2 cmpInv sh.1 hr
  have e := e₁.trans (e₂.trans e₃)
  have ⟨ou, e₄, v⟩ := iteVal_framed fin (atom.mono e₃) (rhs.mono e) prev
  have all := e.trans e₄
  refine ⟨ou, all, v.congr ?_⟩
  intro σ assign hok hm fit
  have hx := index σ assign hok (all.script.models hm) (all.restrict σ assign fit)
  rw [storeCell_denotes dag desc hi hop arity, ← hx]
  change (if decide ((x σ assign).asInt = k) then evalTm ir assign
    (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) ir.nodes[id].args[2]! else
    (evalAV ir mid.1.2 σ assign mid.1.1).apply k) = _
  by_cases same : (x σ assign).asInt = k
  · rw [ite_eq_left (decide_eq_true same), ite_eq_left same.symm]
  · rw [ite_eq_right (by simp [same]), ite_eq_right (Ne.symm same)]
    have later := e₂.trans (e₃.trans e₄)
    have he := sh.2 σ assign hok (later.script.models hm) (later.restrict σ assign fit) same
    exact he.trans (congrArg (·.apply k) (base.value_eq σ assign hok
      (all.script.models hm) (all.restrict σ assign fit)))

private theorem cellRaw_store_run {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av id f : Nat} {k : Int} {key : Array Tm} {node : Node}
    (lookup : ir.nodes[id]! = node) (hop : node.op = .store)
    (same : (runLower (Fuel.skipStores f av k) ir ls enc).1.1 = av)
    (desc
      : (runLower (Fuel.skipStores f av k) ir ls enc).1.2.avs[av]? = some (.node id key))
    : let mid := runLower (Fuel.skipStores f av k) ir ls enc
      runLower (Fuel.cellRaw (f + 1) av k) ir ls enc
      = runLower (storeBody f k (bindEnv node.bvs key) node) ir mid.1.2 mid.2 := by
  dsimp only
  rw [Fuel.cellRaw.eq_1, runLower_bind]
  simp only [same, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
  rw [runLower_bind, runLower_avOf desc]
  dsimp only
  rw [runLower_bind, runLower_read]
  dsimp only
  rw [lookup]
  cases node with
  | mk op args srt bvs =>
      change op = .store at hop
      subst op
      unfold storeBody storeBodyTail normScalar shadowStep
      rfl

private theorem cell_store_refines_of_body {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av id f : Nat} {s : Srt} {k : Int} {key : Array Tm}
    (desc : ls.avs[av]? = some (.node id key)) (hi : id < ir.nodes.size)
    (hop : ir.nodes[id].op = .store) (sort : descriptorSort ir ls av = some (.arr s))
    (same : (runLower (Fuel.skipStores f av k) ir ls enc).1.1 = av)
    (hd
      : (runLower (Fuel.skipStores f av k) ir ls enc).1.2.avs[av]? = some (.node id key))
    (missing : ls.cells[(av, k)]? = none)
    (skip
      : let mid := runLower (Fuel.skipStores f av k) ir ls enc
        mid.2.unsupported = none
        → TypedFrame ir frameStart (mid.1.2, mid.2)
          ∧ LoweringExtension ir (ls, enc) (mid.1.2, mid.2))
    (body
      : let mid := runLower (Fuel.skipStores f av k) ir ls enc
        let n := ir.nodes[id]
        let r := runLower (storeBody f k (bindEnv n.bvs key) n) ir mid.1.2 mid.2
        TypedFrame ir frameStart (mid.1.2, mid.2)
        → r.2.unsupported = none
        → TypedFrame ir frameStart (r.1.2, r.2)
          ∧ LoweringExtension ir (mid.1.2, mid.2) (r.1.2, r.2)
          ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
              (fun σ assign => (evalAV ir ls σ assign av).apply k))
    (ok : (runLower (Fuel.cell (f + 2) av k) ir ls enc).2.unsupported = none)
    : FramedCell ir frameStart av k s (ls, enc)
        (runLower (Fuel.cell (f + 2) av k) ir ls enc) := by
  let mid := runLower (Fuel.skipStores f av k) ir ls enc
  have flag : FlagMonotone (storeBody f k (bindEnv ir.nodes[id].bvs key) ir.nodes[id]) := by
    unfold storeBody storeBodyTail normScalar
    repeat' first
      | with_reducible apply (fuelFlags f).lowerS
      | with_reducible apply (fuelFlags f).lowerV
      | with_reducible apply (fuelFlags f).lowerA
      | with_reducible apply (fuelFlags f).cell
      | with_reducible apply shadowStep_flag
      | with_reducible apply FlagMonotone.iteVal
      | lower_flag_step
  rw [cell_missing missing, cellRaw_store_run (getElem!_pos ir.nodes id hi) hop same hd] at ok ⊢
  obtain ⟨midInv, pre⟩ := skip (flag ir mid.1.2 mid.2 ok)
  obtain ⟨out, step, val⟩ := body midInv ok
  have ext := pre.trans step
  have old := (Array.getElem?_eq_some_iff.mp desc).1
  apply FramedCell.cache sort ⟨out, ext, val⟩
  intro bid path atom h _
  rw [(ext.avs.2 av old).trans desc] at h
  cases h

private theorem storeBodyTail_flag (f : Nat) (k : Int) (env : BEnv) (node : Node) (i : Tm)
    (written : Val)
    : FlagMonotone (storeBodyTail f k env node i written) := by
  unfold storeBodyTail
  repeat' first
    | with_reducible apply (fuelFlags f).lowerA
    | with_reducible apply (fuelFlags f).cell
    | with_reducible apply shadowStep_flag
    | with_reducible apply FlagMonotone.iteVal
    | lower_flag_step

section

attribute [local irreducible] runLower

private theorem storeBodyTail_refines {ir : Ir} (dag : IrWF ir) {ls orig : LState}
    {enc : Smt.Enc} {av id f : Nat} {key : Array Tm} {j : Tm} {written : Val} {k : Int}
    {s : Srt} (desc : orig.avs[av]? = some (.node id key)) (hi : id < ir.nodes.size)
    (hop : ir.nodes[id].op = .store) (arity : 2 < ir.nodes[id].args.size)
    (idx
      : AtomRefines ir (ls, enc) false j
          (fun σ assign =>
            evalTm ir assign
              (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) ir.nodes[id].args[1]!))
    (rhs
      : ShapedValue ir (ls, enc) s written
          (fun σ assign =>
            evalTm ir assign
              (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) ir.nodes[id].args[2]!))
    (base
      : let n := ir.nodes[id]
        let r := runLower (Fuel.lowerA f (bindEnv n.bvs key) n.args[0]!) ir ls enc
        r.2.unsupported = none
        → TypedFrame ir frameStart (r.1.2, r.2)
          ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
          ∧ descriptorSort ir r.1.2 r.1.1 = some (.arr s)
          ∧ ValRefines ir (r.1.2, r.2) (.arr s) (.a r.1.1)
              (fun σ assign =>
                evalTm ir assign (evalBEnv σ (bindEnv n.bvs key)) n.args[0]!))
    (shadow
      : ∀ root l e,
          TypedFrame ir frameStart (l, e)
          → descriptorSort ir l root = some (.arr s)
          → LoweringExtension ir (ls, enc) (l, e)
          → let r := runLower (forIn [:ir.nodes.size] root (shadowStep f j)) ir l e
            r.2.unsupported = none
            → TypedFrame ir frameStart (r.1.2, r.2)
              ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
              ∧ ShadowRead ir (r.1.2, r.2) l root r.1.1 k s
                  (fun σ assign =>
                    evalTm ir assign (evalBEnv σ (bindEnv ir.nodes[id].bvs key))
                      ir.nodes[id].args[1]!))
    (read
      : ∀ root l e,
          TypedFrame ir frameStart (l, e)
          → descriptorSort ir l root = some (.arr s)
          → let r := runLower (Fuel.cell f root k) ir l e
            r.2.unsupported = none → FramedCell ir frameStart root k s (l, e) r)
    (ok
      : (runLower
          (storeBodyTail f k (bindEnv ir.nodes[id].bvs key) ir.nodes[id] j written) ir ls
          enc).2.unsupported
        = none)
    : let r :=
        runLower (storeBodyTail f k (bindEnv ir.nodes[id].bvs key) ir.nodes[id] j written)
          ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
          (fun σ assign => (evalAV ir orig σ assign av).apply k) := by
  let node := ir.nodes[id]
  let start := runLower (Fuel.lowerA f (bindEnv node.bvs key) node.args[0]!) ir ls enc
  let next (root : Nat) : LM Val := do
    let rest ← forIn [:ir.nodes.size] root (shadowStep f j)
    iteVal (← Smt.eqK j k) written (← Fuel.cell f rest k)
  let r := runLower (next start.1.1) ir start.1.2 start.2
  have run : runLower (storeBodyTail f k (bindEnv node.bvs key) node j written) ir ls enc = r := by
    unfold storeBodyTail
    simp only [runLower_bind, runLower_read, r, next, start]
  dsimp only
  rw [run] at ok ⊢
  have flag : FlagMonotone (next start.1.1) :=
    FlagMonotone.bind
      (FlagMonotone.forRange _ _ _ (shadowStep_flag f j))
      (fun root => FlagMonotone.bind (FlagMonotone.lift (KeepsFlag.eqK j k)) fun eq =>
        FlagMonotone.bind ((fuelFlags f).cell root k) fun v => FlagMonotone.iteVal eq written v)
  have hs : start.2.unsupported = none := flag ir start.1.2 start.2 ok
  obtain ⟨mid, step, sort, value⟩ := base hs
  have conclusion : TypedFrame ir frameStart (r.1.2, r.2) ∧
      LoweringExtension ir (start.1.2, start.2) (r.1.2, r.2) ∧
        ShapedValue ir (r.1.2, r.2) s r.1.1 (fun σ assign => (evalAV ir orig σ assign av).apply k) :=
    storeCaseSplit_refines (f := f) (j := j) (initial := start.1.1) dag mid desc hi hop arity
      (idx.mono step) (fun _ _ _ _ _ => rfl) (rhs.mono step) value
      (shadow _ _ _ mid sort step) (fun e st hs => read _ _ e st hs) ok
  exact ⟨conclusion.1, step.trans conclusion.2.1, conclusion.2.2⟩

set_option maxHeartbeats 600000 in
private theorem storeBody_refines {ir : Ir} (dag : IrWF ir) {ls orig : LState}
    {enc : Smt.Enc} {av id f : Nat} {key : Array Tm} {k : Int} {s : Srt}
    (inv : TypedFrame ir frameStart (ls, enc))
    (desc : orig.avs[av]? = some (.node id key)) (hi : id < ir.nodes.size)
    (hop : ir.nodes[id].op = .store) (arity : 2 < ir.nodes[id].args.size)
    (index
      : let n := ir.nodes[id]
        let env := bindEnv n.bvs key
        ScalarRefines ir (TypedFrame ir frameStart) false (Fuel.lowerS f env n.args[1]!)
          (fun σ assign => evalTm ir assign (evalBEnv σ env) n.args[1]!))
    (rhs
      : let n := ir.nodes[id]
        let env := bindEnv n.bvs key
        ShapedAction ir frameStart s (Fuel.lowerV f env n.args[2]!)
          (fun σ assign => evalTm ir assign (evalBEnv σ env) n.args[2]!))
    (base
      : ∀ l e,
          TypedFrame ir frameStart (l, e)
          → let n := ir.nodes[id]
            let r := runLower (Fuel.lowerA f (bindEnv n.bvs key) n.args[0]!) ir l e
            r.2.unsupported = none
            → TypedFrame ir frameStart (r.1.2, r.2)
              ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
              ∧ descriptorSort ir r.1.2 r.1.1 = some (.arr s)
              ∧ ValRefines ir (r.1.2, r.2) (.arr s) (.a r.1.1)
                  (fun σ assign =>
                    evalTm ir assign (evalBEnv σ (bindEnv n.bvs key)) n.args[0]!))
    (shadow
      : ∀ root l e j,
          TypedFrame ir frameStart (l, e)
          → descriptorSort ir l root = some (.arr s)
          → AtomRefines ir (l, e) false j
              (fun σ assign =>
                evalTm ir assign
                  (evalBEnv σ (bindEnv ir.nodes[id].bvs key)) ir.nodes[id].args[1]!)
          → let r := runLower (forIn [:ir.nodes.size] root (shadowStep f j)) ir l e
            r.2.unsupported = none
            → TypedFrame ir frameStart (r.1.2, r.2)
              ∧ LoweringExtension ir (l, e) (r.1.2, r.2)
              ∧ ShadowRead ir (r.1.2, r.2) l root r.1.1 k s
                  (fun σ assign =>
                    evalTm ir assign (evalBEnv σ (bindEnv ir.nodes[id].bvs key))
                      ir.nodes[id].args[1]!))
    (read
      : ∀ root l e,
          TypedFrame ir frameStart (l, e)
          → descriptorSort ir l root = some (.arr s)
          → let r := runLower (Fuel.cell f root k) ir l e
            r.2.unsupported = none → FramedCell ir frameStart root k s (l, e) r)
    (ok
      : (runLower (storeBody f k (bindEnv ir.nodes[id].bvs key) ir.nodes[id])
          ir ls enc).2.unsupported
        = none)
    : let r :=
        runLower (storeBody f k (bindEnv ir.nodes[id].bvs key) ir.nodes[id]) ir ls enc
      TypedFrame ir frameStart (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ShapedValue ir (r.1.2, r.2) s r.1.1
          (fun σ assign => (evalAV ir orig σ assign av).apply k) := by
  let node := ir.nodes[id]
  let env := bindEnv node.bvs key
  let start := runLower (normScalar (Fuel.lowerS f env node.args[1]!)) ir ls enc
  let w := runLower (Fuel.lowerV f env node.args[2]!) ir start.1.2 start.2
  let follow (i : Tm) (v : Val) : LM Val :=
    if i == .int k then pure v else storeBodyTail f k env node i v
  have flag (i : Tm) (v : Val) : FlagMonotone (follow i v) :=
    FlagMonotone.ite _ _ _ (FlagMonotone.pure _) (storeBodyTail_flag _ _ _ _ _ _)
  have run : runLower (storeBody f k env node) ir ls enc = runLower (follow start.1.1 w.1.1) ir w.1.2 w.2 := by
    unfold storeBody follow
    simp only [start, w, runLower_bind]
  dsimp only
  rw [run] at ok ⊢
  have hw := flag start.1.1 w.1.1 ir w.1.2 w.2 ok
  have hs := (fuelFlags f).lowerV env node.args[2]! ir start.1.2 start.2 hw
  obtain ⟨first, ext, j⟩ := normScalar_typed index ls enc inv hs
  obtain ⟨mid, step, value⟩ := rhs start.1.2 start.2 first hw
  have known := j.mono step
  by_cases h : start.1.1 = .int k
  · have yes : (start.1.1 == .int k) = true := beq_iff_eq.mpr h
    simp only [follow, yes, ↓reduceIte, runLower_pure]
    refine ⟨mid, ext.trans step, value.congr ?_⟩
    intro σ assign hok hm fit
    have eq := known.value_eq σ assign hok hm fit
    change ofSmt (start.1.1.eval σ) = _ at eq
    rw [h] at eq
    have key := congrArg IrVal.asInt eq
    change k = _ at key
    rw [storeCell_denotes dag desc hi hop arity]
    exact (ite_eq_left key).symm
  · have no : (start.1.1 == .int k) = false := beq_eq_false_iff_ne.mpr h
    change (runLower (if start.1.1 == .int k then pure w.1.1
      else storeBodyTail f k env node start.1.1 w.1.1) ir w.1.2 w.2).2.unsupported = none at ok
    have neq : ¬ (start.1.1 == .int k) = true := by rw [no]; decide
    rw [ite_eq_right neq] at ok
    obtain ⟨out, final, res⟩ := storeBodyTail_refines (f := f) dag desc hi hop arity
      known value (base w.1.2 w.2 mid)
      (fun root l e st sort step => shadow root l e start.1.1 st sort (known.mono step)) read ok
    simpa only [follow, no, Bool.false_eq_true, ↓reduceIte]
      using And.intro out (And.intro (ext.trans (step.trans final)) res)

end

end

def runTerm (ir : Ir) (state : LState × Smt.Enc) (t : Tm) : (Tm × LState) × Smt.Enc :=
  (((Gen.Dag.lowerS {} t).run ir).run state.1).run state.2

/-- Setting the instruction marker changes neither the declarations nor the constraints. -/
theorem instruction_wf {enc : Smt.Enc} (h : enc.WF) (i : Nat)
    : ({enc with instruction := i} : Smt.Enc).WF :=
  ⟨h.infoScoped, h.cons, h.holds, h.notSat, h.cmdScoped, h.distinct⟩

private theorem runInstr (ir : Ir) (ls : LState) (enc : Smt.Enc) (i : Nat)
    : runLM ir (lowerCmd (.instr i)) ls enc
      = ({ls with bound := {}}, {enc with instruction := i}) :=
  rfl

private theorem runRequire (ir : Ir) (state : LState × Smt.Enc) (t : Tm) (desc : String)
    : let mid := runTerm ir state t
      runLM ir (lowerCmd (.require t desc)) state.1 state.2
      = ({mid.1.2 with bound := {}}, ((Smt.require mid.1.1 desc).run mid.2).2) := by
  have hr : ∃ t' ls enc, runTerm ir state t = ((t', ls), enc) := by
    rcases runTerm ir state t with ⟨⟨t', ls⟩, enc⟩
    exact ⟨t', ls, enc, rfl⟩
  obtain ⟨t', ls, enc, h⟩ := hr
  simp only [runTerm] at h
  change (let ((_, l), e) := (((lowerCmd (.require t desc)).run ir).run state.1).run state.2
    (l, e)) = _
  simp only [lowerCmd, runTerm, ReaderT.run] at h ⊢
  rfl

/-- At the assertion boundary, SMT `require` filters models and never changes inputs. -/
theorem require_filters {ir : Ir} {ls : LState} {enc : Smt.Enc} {t : Tm}
    (wf : enc.WF) (hs : Smt.AtomSort enc true t) (desc : String) (assign : Nat → IrVal)
    {v : IrVal}
    (denotes
      : ∀ σ, Smt.Models σ enc.cmds → InputsFit ir ls σ assign → ofSmt (t.eval σ) = v)
    : let out := ((Smt.require t desc).run enc).2
      FitsModel ir {ls with bound := {}} out assign
      ↔ FitsModel ir ls enc assign ∧ v = .bool true := by
  have h := Smt.require_spec wf hs desc
  constructor
  · intro ⟨σ, hm, fit⟩
    obtain ⟨old, ht⟩ := (h.models σ).mp hm
    have fit' : InputsFit ir ls σ assign := ⟨fit.scalar, fit.cell⟩
    exact ⟨⟨σ, old, fit'⟩, (denotes σ old fit').symm.trans (congrArg ofSmt ht)⟩
  · rintro ⟨⟨σ, hm, fit⟩, hv⟩
    have ht : t.eval σ = .bool true := by
      have he := (denotes σ hm fit).trans hv
      cases hb : t.eval σ <;> simp_all [ofSmt]
    exact ⟨σ, h.complete hm ht, ⟨fit.scalar, fit.cell⟩⟩

/-- The result of lowering a closed Boolean term before its assertion is emitted. -/
structure BooleanTermRefines (ir : Ir) (state : LState × Smt.Enc) (t : Tm) : Prop where
  wf : (runTerm ir state t).2.WF
  sort : Smt.AtomSort (runTerm ir state t).2 true (runTerm ir state t).1.1
  models
    : ∀ assign,
        AssignOK ir assign
        → (FitsModel ir (runTerm ir state t).1.2 (runTerm ir state t).2 assign
            ↔ FitsModel ir state.1 state.2 assign)
  value
    : ∀ assign σ,
        AssignOK ir assign
        → Smt.Models σ (runTerm ir state t).2.cmds
        → InputsFit ir (runTerm ir state t).1.2 σ assign
        → ofSmt ((runTerm ir state t).1.1.eval σ) = evalClosed ir assign t

theorem BooleanTermRefines.require {ir : Ir} {state : LState × Smt.Enc} {t : Tm}
    (h : BooleanTermRefines ir state t) (desc : String) (assign : Nat → IrVal)
    (hok : AssignOK ir assign)
    : let out := runLM ir (lowerCmd (.require t desc)) state.1 state.2
      FitsModel ir out.1 out.2 assign
      ↔ FitsModel ir state.1 state.2 assign ∧ CmdHolds ir assign (.require t desc) := by
  simp only [runRequire, CmdHolds]
  have hf := require_filters h.wf h.sort desc assign (h.value assign · hok)
  dsimp only at hf
  rw [hf, h.models assign hok]

private theorem FuelSemantics.closedBool {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {t : Tm} (dag : IrWF ir) (typed : IrTyped ir) (h : FuelSemantics ir (LOWER_FUEL - 1))
    (sort : tmSort ir t = some .bool) (closed : tmBvs ir t = #[])
    (state : LoweringInvariant ir (ls, enc)) (array : ArrayTyping ir (ls, enc))
    (ok : (runTerm ir (ls, enc) t).2.unsupported = none)
    : BooleanTermRefines ir (ls, enc) t
      ∧ LoweringInvariant ir ((runTerm ir (ls, enc) t).1.2, (runTerm ir (ls, enc) t).2)
      ∧ ArrayTyping ir ((runTerm ir (ls, enc) t).1.2, (runTerm ir (ls, enc) t).2) := by
  have hr : runLower (Fuel.lowerS ((LOWER_FUEL - 1) + 1) {} t) ir ls enc = runTerm ir (ls, enc) t := by
    rw [show (LOWER_FUEL - 1) + 1 = LOWER_FUEL from rfl, runLower]
    rfl
  have hc : BindingTyping ir (ls, enc) {} t := by simp [BindingTyping, closed]
  obtain ⟨mid, types, ext, value⟩ := h.lowerS true sort state array hc (hr ▸ ok)
  rw [hr] at mid types ext value
  refine ⟨⟨mid.wf, value.sort, fun _ hs => ext.models hs, ?_⟩, mid, types⟩
  intro assign σ hok hm fit
  exact (value.value_eq σ assign hok hm fit).trans
    (evalTm_congr_benv dag typed assign _ _ t (by simp [closed]))

private theorem runTerm_bool (ir : Ir) (state : LState × Smt.Enc) (b : Bool)
    : runTerm ir state (.bool b) = ((.bool b, state.1), state.2) := by
  unfold runTerm Gen.Dag.lowerS
  rw [show LOWER_FUEL = (LOWER_FUEL - 2).succ.succ from rfl, Fuel.lowerS.eq_1,
    Fuel.lowerV.eq_2]
  · rfl
  · intro _ h
    cases h

private def recordScalar (ls : LState) (id : Nat) (t : Tm) : LState :=
  {ls with memo := ls.memo.insert id (.s t)}

private theorem recordScalar_lookup (ls : LState) (id i : Nat) (t : Tm)
    : (recordScalar ls id t).memo[i]? = if id = i then some (.s t) else ls.memo[i]? := by
  simp [recordScalar, Std.HashMap.getElem?_insert]

private theorem InputState.recordScalar {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (state : InputState ir ls enc) {id : Nat} (h : id < ir.nodes.size)
    {lo hi : Option Int} (hop : ir.nodes[id].op = .var lo hi) {t : Tm}
    (ht : Declared enc t ir.nodes[id].srt lo hi)
    : InputState ir (recordScalar ls id t) enc := by
  refine ⟨state.coherent, ?_, state.cell⟩
  intro i hi lo' hi' t' hop' hm
  rw [recordScalar_lookup] at hm
  by_cases he : id = i
  · subst i
    have ⟨rfl, rfl⟩ := Op.var.inj (hop.symm.trans hop')
    simpa using (show t = t' by simpa using hm) ▸ ht
  · exact state.scalar i hi lo' hi' t' hop' (by simpa [he] using hm)

private theorem recordScalar_fits {ir : Ir} {ls : LState} {σ : Nat → SmtAst.Val}
    {assign : Nat → IrVal} {id : Nat} (h : id < ir.nodes.size) {lo hi : Option Int}
    (hop : ir.nodes[id].op = .var lo hi) {t : Tm} (hm : ls.memo[id]? = none)
    : InputsFit ir (recordScalar ls id t) σ assign
      ↔ InputsFit ir ls σ assign ∧ assign id = ofSmt (t.eval σ) := by
  constructor
  · intro fit
    refine ⟨⟨?_, fit.cell⟩, fit.scalar id h lo hi t hop (by simp [recordScalar_lookup])⟩
    intro i hi lo' hi' t' hop' hh
    by_cases he : id = i
    · subst i
      simp [hm] at hh
    · exact fit.scalar i hi lo' hi' t' hop' (by simp [recordScalar_lookup, he, hh])
  · rintro ⟨fit, hv⟩
    refine ⟨?_, fit.cell⟩
    intro i hi lo' hi' t' hop' hh
    rw [recordScalar_lookup] at hh
    by_cases he : id = i
    · subst i
      have he : t = t' := by simpa using hh
      simpa only [he] using hv
    · exact fit.scalar i hi lo' hi' t' hop' (by simpa [he] using hh)

private theorem scalar_toSmt {s : Srt} {x : IrVal} {lo hi : Option Int}
    (hs : s = .bool ∨ s = .int) (ht : x.hasSort s) (hb : x.inBounds lo hi)
    : ∃ v : SmtAst.Val,
        ofSmt v = x
        ∧ v.hasSort (s == .bool)
        ∧ ((s == .bool) = false → Smt.InBounds lo hi (Smt.intVal v)) := by
  rcases hs with rfl | rfl <;> cases x <;> simp [IrVal.hasSort] at ht
  · exact ⟨.bool _, rfl, rfl, by simp⟩
  · exact ⟨.int _, rfl, rfl, fun _ => hb⟩

/-- Fresh scalar declarations extend, but do not constrain, the paired input model. -/
private theorem recordScalar_extension {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (wf : enc.WF) (state : InputState ir ls enc) {id : Nat} (h : id < ir.nodes.size)
    {lo hi : Option Int} (hop : ir.nodes[id].op = .var lo hi) (hm : ls.memo[id]? = none)
    (hs : ir.nodes[id].srt = .bool ∨ ir.nodes[id].srt = .int)
    : let r := (Smt.declare (ir.nodes[id].srt == .bool) lo hi).run enc
      LoweringExtension ir (ls, enc) (recordScalar ls id r.1, r.2) := by
  let r := (Smt.declare (ir.nodes[id].srt == .bool) lo hi).run enc
  have hr := Smt.declare_spec wf (ir.nodes[id].srt == .bool) lo hi
  refine ⟨
    .refl ls,
    hr.extension,
    fun _ => Int.le_refl _,
    fun _ _ fit => ((recordScalar_fits h hop hm).mp fit).1,
    ?_
  ⟩
  intro σ assign hok hσ hfit
  have hva : (assign id).hasSort ir.nodes[id].srt ∧ (assign id).inBounds lo hi := by
    simpa only [hop] using hok id h
  obtain ⟨v, hval, hsort, hbound⟩ := scalar_toSmt hs hva.1 hva.2
  obtain ⟨τ, hag, ht, he⟩ := hr.models σ hσ v hsort hbound
  exact ⟨τ, hag, ht, (recordScalar_fits h hop hm).mpr
    ⟨state.agree hag hfit, hval.symm.trans (congrArg ofSmt he.symm)⟩⟩

private def recordCell (ls : LState) (id : Nat) (path : Array Int) (k : Int) (t : Tm)
    : LState :=
  {ls with baseCells := ls.baseCells.push (id, path, k, t)}

private theorem recordCell_fits {ir : Ir} {ls : LState} {σ : Nat → SmtAst.Val}
    {assign : Nat → IrVal} (id : Nat) (p : Array Int) (k : Int) (t : Tm)
    : InputsFit ir (recordCell ls id p k t) σ assign
      ↔ InputsFit ir ls σ assign ∧ atPath (assign id) (p.push k) = ofSmt (t.eval σ) := by
  constructor
  · intro hm
    exact ⟨⟨hm.scalar, fun _ _ _ _ h => hm.cell _ _ _ _ (by simp [recordCell, h])⟩,
      hm.cell _ _ _ _ (by simp [recordCell])⟩
  · rintro ⟨hm, v⟩
    refine ⟨hm.scalar, ?_⟩
    intro i p' k' t' h
    simp only [recordCell, Array.toList_push, List.mem_append, List.mem_singleton] at h
    rcases h with h | h
    · exact hm.cell i p' k' t' h
    · obtain ⟨rfl, rfl, rfl, rfl⟩ : i = id ∧ p' = p ∧ k' = k ∧ t' = t := by simpa using h
      exact v

private theorem InputState.pushCell {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (state : InputState ir ls enc) {id : Nat} (h : id < ir.nodes.size)
    {lo hi : Option Int} (hop : ir.nodes[id].op = .arrVar lo hi) {p : Array Int} {k : Int}
    {t : Tm} {s : Srt} (path : pathSort ir.nodes[id].srt (p.push k).toList = some s)
    (hs : s = .bool ∨ s = .int) (decl : Declared enc t s lo hi)
    (fresh : ∀ q j x, (id, q, j, x) ∈ ls.baseCells.toList → q.push j ≠ p.push k)
    : InputState ir (recordCell ls id p k t) enc := by
  refine ⟨?_, state.scalar, ?_⟩
  · intro i p₁ k₁ t₁ p₂ k₂ t₂ h₁ h₂ he
    simp only [recordCell, Array.toList_push, List.mem_append, List.mem_singleton] at h₁ h₂
    rcases h₁ with h₁ | h₁ <;> rcases h₂ with h₂ | h₂
    · exact state.coherent i p₁ k₁ t₁ p₂ k₂ t₂ h₁ h₂ he
    · obtain ⟨rfl, rfl, rfl, rfl⟩ : i = id ∧ p₂ = p ∧ k₂ = k ∧ t₂ = t := by simpa using h₂
      exact (fresh p₁ k₁ t₁ h₁ he).elim
    · obtain ⟨rfl, rfl, rfl, rfl⟩ : i = id ∧ p₁ = p ∧ k₁ = k ∧ t₁ = t := by simpa using h₁
      exact (fresh p₂ k₂ t₂ h₂ he.symm).elim
    · have h₁' : t₁ = t := by exact (by simpa using h₁ : i = id ∧ p₁ = p ∧ k₁ = k ∧ t₁ = t).2.2.2
      have h₂' : t₂ = t := by exact (by simpa using h₂ : i = id ∧ p₂ = p ∧ k₂ = k ∧ t₂ = t).2.2.2
      exact h₁'.trans h₂'.symm
  · intro i p' k' t' h'
    simp only [recordCell, Array.toList_push, List.mem_append, List.mem_singleton] at h'
    rcases h' with h' | h'
    · exact state.cell _ _ _ _ h'
    · obtain ⟨rfl, rfl, rfl, rfl⟩ : i = id ∧ p' = p ∧ k' = k ∧ t' = t := by simpa using h'
      exact ⟨h, lo, hi, s, hop, path, hs, decl⟩

private theorem pathSort_leaf {s leaf : Srt} {ks : List Int}
    (h : pathSort s ks = some leaf)
    : Srt.leafSort s = Srt.leafSort leaf := by
  induction ks generalizing s with
  | nil =>
      have he : s = leaf := by simpa [pathSort] using h
      rw [he]
  | cons _ ks ih =>
      cases s with
      | arr e => exact ih (s := e) h
      | _ => simp [pathSort] at h

private theorem baseCell_scalar_run (ir : Ir) (ls : LState) (enc : Smt.Enc)
    (id : Nat) (p : Array Int) (k : Int) (h : id < ir.nodes.size) (lo hi : Option Int)
    (hop : ir.nodes[id].op = .arrVar lo hi) (s : Srt) (hs : s = .bool ∨ s = .int)
    (path : pathSort ir.nodes[id].srt (p.push k).toList = some s)
    : let r := (Smt.declare (s == .bool) lo hi).run enc
      runLower (baseCell id p k) ir ls enc
      = ((.s r.1, recordCell ls id p k r.1), r.2) := by
  have hr : srtAfter ir.nodes[id].srt (p.size + 1) = s := by
    simpa using pathSort_after path
  simp only [baseCell, runLower_bind, runLower_read, getElem!_pos ir.nodes id h, hop, hr]
  rcases hs with rfl | rfl <;> rfl

/-- On its first demand, a base array cell is lowered as a fresh scalar with the right bounds. -/
private theorem baseCell_scalar_refines {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (typed : IrTyped ir) (wf : enc.WF) (st : InputState ir ls enc)
    {id : Nat} (p : Array Int) (k : Int) (h : id < ir.nodes.size) {lo hi : Option Int}
    (hop : ir.nodes[id].op = .arrVar lo hi) {s : Srt} (hs : s = .bool ∨ s = .int)
    (path : pathSort ir.nodes[id].srt (p.push k).toList = some s)
    (fresh : ∀ q j x, (id, q, j, x) ∈ ls.baseCells.toList → q.push j ≠ p.push k)
    : let out := runLower (baseCell id p k) ir ls enc
      out.2.WF
      ∧ InputState ir out.1.2 out.2
      ∧ LoweringExtension ir (ls, enc) (out.1.2, out.2)
      ∧ ∃ t,
          out.1.1 = .s t
          ∧ Smt.AtomSort out.2 (s == .bool) t
          ∧ ∀ σ assign,
              InputsFit ir out.1.2 σ assign
              → atPath (assign id) (p.push k) = ofSmt (t.eval σ) := by
  let r := (Smt.declare (s == .bool) lo hi).run enc
  change let out := runLower (baseCell id p k) ir ls enc; _
  dsimp only
  rw [baseCell_scalar_run ir ls enc id p k h lo hi hop s hs path]
  have hd := Smt.declare_spec wf (s == .bool) lo hi
  have hty := typed.typed id h
  simp only [NodeTyped, hop] at hty
  have hb : BoolBounds s lo hi := fun he => hty.2.2 ((pathSort_leaf path).trans he)
  have hs' := (st.mono hd.extension).pushCell h hop path hs (declare_declared wf hs hb) fresh
  refine ⟨hd.wf, hs', ?_, r.1, rfl, hd.sort, ?_⟩
  · refine ⟨
      .refl ls,
      hd.extension,
      fun _ => Int.le_refl _,
      fun _ _ fit => ((recordCell_fits _ _ _ _).mp fit).1,
      ?_
    ⟩
    intro σ assign hok hm fit
    have hinput : (assign id).hasSort ir.nodes[id].srt ∧ (assign id).inBounds lo hi := by
      simpa only [AssignOK, hop] using hok id h
    have hp := atPath_ok hinput.1 hinput.2 path
    rw [Array.toArray_toList] at hp
    obtain ⟨v, hval, sv, bv⟩ := scalar_toSmt hs hp.1 hp.2
    obtain ⟨τ, agree, hm', eval⟩ := hd.models σ hm v sv bv
    exact ⟨τ, agree, hm', (recordCell_fits _ _ _ _).mpr
      ⟨st.agree agree fit, hval.symm.trans (congrArg ofSmt eval.symm)⟩⟩
  · intro σ assign fit
    exact ((recordCell_fits id p k r.1).mp fit).2

private theorem cell_base_scalar_refines {ir : Ir} (typed : IrTyped ir) {ls : LState}
    {enc : Smt.Enc} (st : LoweringInvariant ir (ls, enc)) {av id : Nat} {p : Array Int}
    {s : Srt} {k : Int} (fuel : Nat) (desc : ls.avs[av]? = some (.base id p))
    (hi : id < ir.nodes.size) {lo up : Option Int} (hop : ir.nodes[id].op = .arrVar lo up)
    (hs : s = .bool ∨ s = .int)
    (path : pathSort ir.nodes[id].srt (p.push k).toList = some s)
    (missing : ls.cells[(av, k)]? = none)
    : CellResult ir av k s (ls, enc)
        (runLower (Fuel.cell (fuel + 3) av k) ir ls enc) := by
  have fresh := st.freshBaseCell desc missing
  obtain ⟨wf, input, step, t, ht, hsort, denotes⟩ :=
    baseCell_scalar_refines typed st.wf st.input p k hi hop hs path fresh
  let r := (Smt.declare (s == .bool) lo up).run enc
  have run := baseCell_scalar_run ir ls enc id p k hi lo up hop s hs path
  dsimp only at run
  rw [run] at wf input step ht hsort denotes
  cases Val.s.inj ht
  let pre := recordCell ls id p k r.1
  let out := insertCell pre av k (.s r.1)
  have bridge : LoweringExtension ir (pre, r.2) (out, r.2) :=
    LoweringExtension.localState ⟨Nat.le_refl _, fun _ _ => rfl⟩ (inputs_eq rfl rfl)
  have he := step.trans bridge
  have old := (Array.getElem?_eq_some_iff.mp desc).1
  have value : ValRefines ir (out, r.2) s (.s r.1)
      (fun σ assign => (evalAV ir ls σ assign av).apply k) := by
    constructor
    · rcases hs with rfl | rfl <;> exact hsort
    · intro σ assign _ _ fit
      rw [evalAV_base desc, ← atPath_push]
      exact (denotes σ assign (bridge.restrict σ assign fit)).symm
  have hinv : LoweringInvariant ir (out, r.2) := by
    refine ⟨wf, ⟨input.coherent, input.scalar, input.cell⟩, ⟨st.interned.find⟩,
      (fun _ _ _ _ => st.ordered _ _ _ _), ?_, ?_, ?_, ?_, ?_⟩
    · intro i v hv
      obtain ⟨h, hc, hval⟩ := st.memo i v hv
      exact ⟨h, hc, hval.mono he⟩
    · intro i key v hv
      obtain ⟨h, hsize, hval⟩ := st.bound i key v hv
      exact ⟨h, hsize, hval.mono he⟩
    · intro i j v hv
      change (insertCell pre av k (.s r.1)).cells[(i, j)]? = some v at hv
      rw [insertCell_lookup] at hv
      split at hv
      · rename_i eq
        obtain ⟨rfl, rfl⟩ := Prod.mk.inj eq
        cases Option.some.inj hv
        exact ⟨old, s, value.congr fun σ assign _ _ _ => by rw [evalAV_extends he.avs.2 old]⟩
      · obtain ⟨hh, elem, val⟩ := st.cells i j v hv
        exact ⟨hh, elem, (val.mono he).congr fun σ assign _ _ _ =>
          by rw [evalAV_extends he.avs.2 hh]⟩
    · intro i top htop
      obtain ⟨hn, hw⟩ := st.scans i top htop
      refine ⟨hn, ?_⟩
      intro j hj hu
      obtain ⟨w, hw⟩ := hw j hj hu
      change ∃ w, (insertCell pre av k (.s r.1)).cells[(i, j)]? = some w
      rw [insertCell_lookup]
      split
      · exact ⟨_, rfl⟩
      · exact ⟨w, hw⟩
    · intro i pp j atom member
      change (i, pp, j, atom) ∈ (ls.baseCells.push (id, p, k, r.1)).toList at member
      simp only [Array.toList_push, List.mem_append, List.mem_singleton] at member
      rcases member with oldMember | newMember
      · obtain ⟨a, ha, hc⟩ := st.baseCache i pp j atom oldMember
        refine ⟨a, ha, ?_⟩
        change (insertCell pre av k (.s r.1)).cells[(a, j)]? = some (.s atom)
        rw [insertCell_lookup]
        split
        · rename_i eq
          obtain ⟨rfl, rfl⟩ := Prod.mk.inj eq
          rw [missing] at hc
          cases hc
        · exact hc
      · obtain ⟨ei, ep, ej, et⟩ : i = id ∧ pp = p ∧ j = k ∧ atom = r.1 := by
          simpa using newMember
        subst i
        subst pp
        subst j
        subst atom
        refine ⟨av, desc, ?_⟩
        change (insertCell pre av k (Val.s r.1)).cells[(av, k)]? = some (Val.s r.1)
        simp only [insertCell_lookup, ↓reduceIte]
  rw [cell_missing missing, cellRaw_base desc, run]
  exact ⟨hinv, he, value⟩

section

attribute [local irreducible] runLower

private theorem lowerNode_binder_typed {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls : LState} {enc : Smt.Enc} {f id : Nat} {env : BEnv} (hi : id < ir.nodes.size)
    (op : ir.nodes[id].op = .bvar)
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (binds : BindingTyping ir (ls, enc) env (.ref id))
    : let r := runLower (Fuel.lowerNode (f + 1) env id) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
      ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
          (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  have hr : runLower (Fuel.lowerNode (f + 1) env id) ir ls enc =
      ((.s (env.getD id (.int 0)), ls), enc) := by
    rw [Fuel.lowerNode.eq_1]
    simp only [runLower_bind, runLower_read, getElem!_pos ir.nodes id hi, op,
      beq_self_eq_true, ↓reduceIte, runLower_pure]
  have capture : id ∈ (tmBvs ir (.ref id)).toList := by
    simpa only [tmBvs, getElem?_pos ir.nodes id hi, Option.map_some, Option.getD_some]
      using typed.bvar id hi op
  dsimp only
  rw [hr]
  refine ⟨inv, types, .refl _ _, trivial, binds id hi capture op, ?_⟩
  intro σ assign _ _ _
  simp only [evalTm_ref_node dag assign (evalBEnv σ env) hi, evalOp, op, evalBEnv, evalVal]

private theorem lowerNode_input_typed {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls : LState} {enc : Smt.Enc} {f id : Nat} {env : BEnv} (hi : id < ir.nodes.size)
    {lo up : Option Int} (op : ir.nodes[id].op = .var lo up)
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    : let r := runLower (Fuel.lowerNode (f + 2) env id) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
      ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
          (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  have h := typed.typed id hi
  simp only [NodeTyped, op] at h
  have notBinder : ir.nodes[id].op ≠ .bvar := by simp [op]
  cases he : ls.memo[id]? with
  | some v =>
      have hr := (lowerNode_hit_closed (f := f + 1) (env := env) dag typed inv hi notBinder h.2.2.1 he).1
      obtain ⟨_, value⟩ := lowerNode_hit_closed (f := f + 1) (env := env) dag typed inv hi notBinder h.2.2.1 he
      dsimp only
      rw [hr]
      exact ⟨inv, types, .refl _ _, types.memoShape id hi v he, value⟩
  | none =>
      let a := (Smt.declare (ir.nodes[id].srt == .bool) lo up).run enc
      have hc : runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc = ((.s a.1, ls), a.2) := by
        rw [Fuel.compute.eq_1]
        simp only [op, runLower_bind, runLower_lift, runLower_pure, a]
      dsimp only
      rw [lowerNode_missing_memo hi notBinder h.2.2.1 he, hc]
      have decl := Smt.declare_spec inv.wf (ir.nodes[id].srt == .bool) lo up
      have ty := (types.extendSmt decl.extension).insertMemo hi (v := .s a.1) trivial
      have ext := recordScalar_extension (ir := ir) inv.wf inv.input hi op he h.1
      have atom := declare_declared inv.wf h.1 h.2.2.2
      have sorted : ValSort (GenLower.insertMemo ls id (.s a.1)) a.2 ir.nodes[id].srt (.s a.1) := by
        have ib : (Srt.int == Srt.bool) = false := rfl
        rcases h.1 with h | h <;> simpa [h, a, ValSort, ib] using atom.atomSort
      have val (benv : Nat → IrVal) : ValRefines ir (GenLower.insertMemo ls id (.s a.1), a.2)
          ir.nodes[id].srt (.s a.1) (fun _ assign => evalTm ir assign benv (.ref id)) := by
        refine ⟨sorted, ?_⟩
        intro σ assign _ _ fit
        rw [evalTm_ref_node dag assign benv hi]
        simp only [evalOp, op, evalVal]
        exact (fit.scalar id hi lo up a.1 op (by simp [insertMemo_lookup])).symm
      have out := (inv.extendSmt decl.wf decl.extension).insertMemo hi h.2.2.1
        (v := .s a.1) (by
          intro l u t hop ht
          obtain ⟨rfl, rfl⟩ := Op.var.inj (op.symm.trans hop)
          have eq := Val.s.inj ht
          subst t
          exact atom)
        (val (fun _ => .int 0)) ext.restrict
      refine ⟨out, ty, ext, trivial, sorted, ?_⟩
      intro σ assign hok hm fit
      exact (val (evalBEnv σ env)).value_eq σ assign hok hm fit

private def ComputeRefinement (ir : Ir) (fuel : Nat) : Prop :=
  ∀ env id (hi : id < ir.nodes.size) ls enc,
    ir.nodes[id].op ≠ .bvar
    → (∀ lo up, ir.nodes[id].op ≠ .var lo up)
    → LoweringInvariant ir (ls, enc)
    → ArrayTyping ir (ls, enc)
    → BindingTyping ir (ls, enc) env (.ref id)
    → let r := runLower (Fuel.compute fuel env id ir.nodes[id]) ir ls enc
      r.2.unsupported = none
      → LoweringInvariant ir (r.1.2, r.2)
        ∧ ArrayTyping ir (r.1.2, r.2)
        ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
        ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
        ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
            (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id))

private theorem computeRefinement_zero (ir : Ir) : ComputeRefinement ir 0 := by
  intro env id hi ls enc nb nv inv types binds
  dsimp only
  intro ok
  change (runLower (exhausted (Val.s (.int 0))) ir ls enc).2.unsupported = none at ok
  exact (exhausted_ne_none _ _ _ _ ok).elim

private theorem lowerNode_succ {ir : Ir} {f : Nat} (dag : IrWF ir) (typed : IrTyped ir)
    (compute : ComputeRefinement ir f)
    : NodeRefinement ir (f + 1) := by
  intro env id hi ls enc inv types binds
  dsimp only
  intro ok
  by_cases b : ir.nodes[id].op = .bvar
  · exact lowerNode_binder_typed dag typed hi b inv types binds
  · by_cases input : ∃ lo hi', ir.nodes[id].op = .var lo hi'
    · obtain ⟨lo, up, op⟩ := input
      cases f with
      | succ f => exact lowerNode_input_typed (f := f) dag typed hi op inv types
      | zero =>
          have h := typed.typed id hi
          simp only [NodeTyped, op] at h
          cases he : ls.memo[id]? with
          | some v =>
              obtain ⟨hr, value⟩ :=
                lowerNode_hit_closed (f := 0) (env := env) dag typed inv hi b h.2.2.1 he
              rw [hr]
              exact ⟨inv, types, .refl _ _, types.memoShape id hi v he, value⟩
          | none =>
              exact (lowerNode_insufficient_var (env := env) hi op h.2.2.1 he ok).elim
    · have nv (lo up : Option Int) : ir.nodes[id].op ≠ .var lo up := fun h => input ⟨lo, up, h⟩
      exact lowerNode_nonvar_typed dag typed hi b nv inv types
        (compute env id hi ls enc b nv inv types binds) ok

private theorem compute_zero_typed {ir : Ir} (dag : IrWF ir)
    {ls : LState} {enc : Smt.Enc} {f id : Nat} {env : BEnv} (hi : id < ir.nodes.size)
    {s : Srt} (op : ir.nodes[id].op = .zero s) (sort : ir.nodes[id].srt = s)
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (ok
      : (runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc).2.unsupported
        = none)
    : let r := runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
      ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
          (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  have hr : Fuel.compute (f + 1) env id ir.nodes[id] = defaultVal s := by
    rw [Fuel.compute.eq_1, op]
  dsimp only
  rw [hr] at ok ⊢
  rw [sort]
  obtain ⟨mid, step, value⟩ := defaultVal_refines s ls enc inv ok
  obtain ⟨shape, result⟩ := defaultVal_shape inv types s
  refine ⟨mid, shape, step, result, value.congr ?_⟩
  intro σ assign _ _ _
  rw [evalTm_ref_node dag assign (evalBEnv σ env) hi]
  simp only [evalOp, op]

private theorem compute_arrVar_typed {ir : Ir} (dag : IrWF ir)
    {ls : LState} {enc : Smt.Enc} {f id : Nat} {env : BEnv} (hi : id < ir.nodes.size)
    {lo up : Option Int} (op : ir.nodes[id].op = .arrVar lo up)
    {elem : Srt} (sort : ir.nodes[id].srt = .arr elem)
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (ok
      : (runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc).2.unsupported
        = none)
    : let r := runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
      ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
          (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  let a := AV.base id #[]
  let r := runLower (intern a) ir ls enc
  have hr : runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc = ((.a r.1.1, r.1.2), r.2) := by
    rw [Fuel.compute.eq_1]
    simp only [op, runLower_bind, runLower_pure, a, r]
  obtain ⟨mid, step, value⟩ := compute_arrVar_refines (f := f) (env := env) dag hi op elem ls enc inv ok
  have h := (intern_refines (ir := ir) (enc := enc) inv.interned a).2.2.1
  dsimp only
  rw [hr, sort]
  rw [hr] at mid step value
  have new : ArrayTyping ir (r.1.2, r.2) :=
    intern_shape types a (fun _ _ h => AV.noConfusion h) ⟨hi, lo, up, elem, op, by simpa [pathSort] using sort⟩
  have shape : descriptorSort ir r.1.2 r.1.1 = some (.arr elem) := by
    rw [descriptorSort, h]
    simp [a, pathSort, getElem?_pos, hi, sort]
  exact ⟨mid, new, step, shape, value⟩

private theorem compute_array_node_typed {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls : LState} {enc : Smt.Enc} {f id : Nat} {env : BEnv} (hi : id < ir.nodes.size)
    (op : ir.nodes[id].op = .store ∨ ir.nodes[id].op = .lam ∨ ir.nodes[id].op = .scan)
    {elem : Srt} (sort : ir.nodes[id].srt = .arr elem)
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (binds : BindingTyping ir (ls, enc) env (.ref id))
    (ok
      : (runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc).2.unsupported
        = none)
    : let r := runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
      ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
          (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  let key := captureKey ir.nodes[id] env
  let a := AV.node id key
  let r := runLower (intern a) ir ls enc
  have hr : runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc = ((.a r.1.1, r.1.2), r.2) := by
    rw [Fuel.compute.eq_1]
    rcases op with op | op | op <;> simp only [op, runLower_bind, runLower_pure, a, r, key, captureKey]
  obtain ⟨mid, step, value⟩ :=
    compute_array_node_refines (f := f) (env := env) dag typed hi op elem ls enc inv ok
  have h := (intern_refines (ir := ir) (enc := enc) inv.interned a).2.2.1
  dsimp only
  rw [hr, sort]
  rw [hr] at mid step value
  have new : ArrayTyping ir (r.1.2, r.2) := by
    apply intern_shape types a ?_ ⟨hi, elem, sort, by simp [key, captureKey], op⟩
    intro i k he
    obtain ⟨rfl, rfl⟩ := AV.node.inj he
    simpa [tmBvs, getElem?_pos, hi, key, captureKey] using binds.capture
  have shape : descriptorSort ir r.1.2 r.1.1 = some (.arr elem) := by
    rw [descriptorSort, h]
    simp [a, getElem?_pos, hi, sort]
  exact ⟨mid, new, step, shape, value⟩

end

private theorem FuelSemantics.scalarRefines {ir : Ir} {f : Nat} (ih : FuelSemantics ir f)
    {origin : LState × Smt.Enc} {env : BEnv} {t : Tm} (b : Bool)
    (sort : tmSort ir t = some (if b then .bool else .int))
    (binding : BindingTyping ir origin env t)
    : ScalarRefines ir (TypedFrame ir origin) b (Fuel.lowerS (f + 1) env t)
        (fun σ assign => evalTm ir assign (evalBEnv σ env) t) := by
  intro l e h
  dsimp only
  intro ok
  obtain ⟨mid, tm, ext, value⟩ :=
    ih.lowerS b sort h.1 h.2.1 (binding.extend h.2.2.1 h.2.2.2) ok
  exact ⟨⟨mid, tm, h.2.2.1.trans ext.avs, h.2.2.2.trans ext.script⟩, ext, value⟩

private theorem FuelSemantics.valueRefines {ir : Ir} {f : Nat} (ih : FuelSemantics ir f)
    {origin : LState × Smt.Enc} {env : BEnv} {t : Tm} {s : Srt}
    (sort : tmSort ir t = some s) (binding : BindingTyping ir origin env t)
    : ValueRefines ir (TypedFrame ir origin) s (Fuel.lowerV f env t)
        (fun σ assign => evalTm ir assign (evalBEnv σ env) t) := by
  intro l e h
  dsimp only
  intro ok
  obtain ⟨mid, tm, ext, _, value⟩ :=
    ih.lowerV env t s sort l e h.1 h.2.1 (binding.extend h.2.2.1 h.2.2.2) ok
  exact ⟨⟨mid, tm, h.2.2.1.trans ext.avs, h.2.2.2.trans ext.script⟩, ext, value⟩

private theorem operand_get {ir : Ir} {node : Node} {ss : List Srt} {i : Nat}
    (hi : i < ss.length) (types : node.args.toList.map (tmSort ir) = ss.map some)
    : ∃ (inArgs : i < node.args.size), tmSort ir node.args[i] = some ss[i] := by
  have size := congrArg List.length types
  simp only [List.length_map, Array.length_toList] at size
  have h : i < node.args.size := by omega
  have eq := congrArg (fun (ts : List (Option Srt)) => ts[i]?) types
  simp only [List.getElem?_map, List.getElem?_eq_getElem (by simpa using h :
    i < node.args.toList.length), List.getElem?_eq_getElem hi, Option.map_some, Array.getElem_toList,
    Option.some.injEq] at eq
  exact ⟨h, eq⟩

private def ScalarSemantics (ir : Ir) (f : Nat) : Prop :=
  ∀ {origin : LState × Smt.Enc} {env : BEnv} {t : Tm} (b : Bool),
    tmSort ir t = some (if b then .bool else .int)
    → BindingTyping ir origin env t
    → ScalarRefines ir (TypedFrame ir origin) b (Fuel.lowerS f env t)
        (fun σ assign => evalTm ir assign (evalBEnv σ env) t)

private theorem scalarSemantics_of_prev {ir : Ir} {f : Nat}
    (ih : FuelSemantics ir (f - 1))
    : ScalarSemantics ir f := by
  cases f with
  | zero =>
      intro origin env t b _ _ l e _
      dsimp only
      intro ok
      exact (exhausted_ne_none _ _ _ _ ok).elim
  | succ f => exact fun b h bind => ih.scalarRefines b h bind

private theorem ScalarSemantics.operandScalar {ir : Ir} {f : Nat}
    (ih : ScalarSemantics ir f) {origin : LState × Smt.Enc} {env : BEnv} {id : Nat}
    (hi : id < ir.nodes.size) {i : Nat} {ss : List Srt} (h : i < ss.length) (b : Bool)
    (signatures : ir.nodes[id].args.toList.map (tmSort ir) = ss.map some)
    (expected : ss[i] = if b then .bool else .int) (typed : IrTyped ir)
    (scope : operandScope ir.nodes[id] i = some [])
    (binding : BindingTyping ir origin env (.ref id))
    : ScalarRefines ir (TypedFrame ir origin) b
        (Fuel.lowerS f env ir.nodes[id].args[i]!)
        (fun σ assign => evalTm ir assign (evalBEnv σ env) ir.nodes[id].args[i]!) := by
  obtain ⟨ha, he⟩ := operand_get h signatures
  rw [getElem!_pos ir.nodes[id].args i ha]
  exact ih b (he.trans (congrArg some expected))
    (binding.operand_unbound typed hi ha scope)

private theorem ScalarValRefines.typedResult {ir : Ir} {st : LState × Smt.Enc}
    {m : LM Val} {b : Bool} {v : Denotation}
    (refined : ScalarValRefines ir (TypedFrame ir st) b m v)
    (inv : LoweringInvariant ir st) (types : ArrayTyping ir st)
    (ok : (runLower m ir st.1 st.2).2.unsupported = none)
    : let r := runLower m ir st.1 st.2
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir st (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 (if b then .bool else .int) r.1.1
      ∧ ValRefines ir (r.1.2, r.2) (if b then .bool else .int) r.1.1 v := by
  rcases st with ⟨l, e⟩
  obtain ⟨next, ext, atom, va, den⟩ := refined l e (TypedFrame.start inv types) ok
  dsimp only
  rw [va]
  exact ⟨next.1, next.2.1, ext, trivial, by cases b <;> exact ⟨den.sort, den.value_eq⟩⟩

private theorem scalarResult_denotes {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {m : LM Val} {b : Bool} {v w : Denotation} {s : Srt}
    (sort : s = if b then .bool else .int)
    (refined : ScalarValRefines ir (TypedFrame ir (ls, enc)) b m v)
    (agree : ∀ σ assign, v σ assign = w σ assign)
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (ok : (runLower m ir ls enc).2.unsupported = none)
    : let r := runLower m ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 s r.1.1
      ∧ ValRefines ir (r.1.2, r.2) s r.1.1 w := by
  obtain ⟨mid, tm, ext, shape, val⟩ := refined.typedResult inv types ok
  subst s
  exact ⟨mid, tm, ext, shape, val.congr (fun σ assign _ _ _ => agree σ assign)⟩

private theorem operand_default {node : Node} {ss : List Srt} {ir : Ir}
    (types : node.args.toList.map (tmSort ir) = ss.map some) {i : Nat}
    (hi : i < ss.length) (d : Tm)
    : node.args.getD i d = node.args[i]! := by
  obtain ⟨h, _⟩ := operand_get hi types
  rw [Array.getD_eq_getD_getElem?, getElem?_pos node.args i h, getElem!_pos node.args i h]
  rfl

private theorem compute_intBin_typed {ir : Ir} {f id : Nat} (dag : IrWF ir)
    (typed : IrTyped ir) (ih : ScalarSemantics ir f) {ls : LState} {enc : Smt.Enc}
    {env : BEnv} (hi : id < ir.nodes.size) (kind : IntBin)
    (op : ir.nodes[id].op = kind.op) (inv : LoweringInvariant ir (ls, enc))
    (types : ArrayTyping ir (ls, enc)) (binds : BindingTyping ir (ls, enc) env (.ref id))
    (ok
      : (runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc).2.unsupported
        = none)
    : let r := runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
      ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
          (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  have nodeTy := typed.typed id hi
  have ht : ir.nodes[id].srt = (if kind.isBool then .bool else .int) ∧
      ir.nodes[id].args.toList.map (tmSort ir) = [.int, .int].map some := by
    cases kind <;> simpa only [NodeTyped, op, IntBin.op, IntBin.isBool, Bool.false_eq_true, ↓reduceIte] using nodeTy
  have scope (i : Nat) : operandScope ir.nodes[id] i = some [] := by
    cases kind <;> simp only [operandScope, op, IntBin.op]
  have first := ih.operandScalar (env := env) hi (i := 0) (by decide : 0 < [Srt.int, .int].length)
    false ht.2 rfl typed (scope 0) binds
  have second := ih.operandScalar (env := env) hi (i := 1) (by decide : 1 < [Srt.int, .int].length)
    false ht.2 rfl typed (scope 1) binds
  have step := ScalarValRefines.computeIntBin (fuel := f) (id := id) kind
    (TypedFrame.smtFrame ir (ls, enc)) op first second ((fuelFlags f).lowerS _ _)
  apply scalarResult_denotes ht.1 step ?_ inv types ok
  intro σ assign
  rw [evalTm_ref_node dag assign (evalBEnv σ env) hi]
  have a := operand_default ht.2 (i := 0) (by decide) (.int 0)
  have b := operand_default ht.2 (i := 1) (by decide) (.int 0)
  cases kind <;> simp only [evalOp, op, IntBin.op, IntBin.formula, ofSmt, a, b]

private theorem compute_not_typed {ir : Ir} {f id : Nat} (dag : IrWF ir)
    (typed : IrTyped ir) (ih : ScalarSemantics ir f) {ls : LState} {enc : Smt.Enc}
    {env : BEnv} (hi : id < ir.nodes.size) (op : ir.nodes[id].op = .not)
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (binds : BindingTyping ir (ls, enc) env (.ref id))
    (ok
      : (runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc).2.unsupported
        = none)
    : let r := runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
      ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
          (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  have nodeTy := typed.typed id hi
  simp only [NodeTyped, op] at nodeTy
  have scope : operandScope ir.nodes[id] 0 = some [] := by simp only [operandScope, op]
  have first := ih.operandScalar (env := env) hi (i := 0) (by decide : 0 < [Srt.bool].length)
    true nodeTy.2 rfl typed scope binds
  have step := ScalarValRefines.computeNot (fuel := f) (id := id)
    (TypedFrame.smtFrame ir (ls, enc)) op first
  apply scalarResult_denotes nodeTy.1 step ?_ inv types ok
  intro σ assign
  rw [evalTm_ref_node dag assign (evalBEnv σ env) hi]
  have a := operand_default nodeTy.2 (i := 0) (by decide) (.bool false)
  simp only [evalOp, op, a]

private theorem compute_double_typed {ir : Ir} {f id : Nat} (dag : IrWF ir)
    (typed : IrTyped ir) (ih : ScalarSemantics ir f) {ls : LState} {enc : Smt.Enc}
    {env : BEnv} (hi : id < ir.nodes.size) (op : ir.nodes[id].op = .mul2)
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (binds : BindingTyping ir (ls, enc) env (.ref id))
    (ok
      : (runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc).2.unsupported
        = none)
    : let r := runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
      ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
          (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  have nodeTy := typed.typed id hi
  simp only [NodeTyped, op] at nodeTy
  have scope : operandScope ir.nodes[id] 0 = some [] := by simp only [operandScope, op]
  have first := ih.operandScalar (env := env) hi (i := 0) (by decide : 0 < [Srt.int].length)
    false nodeTy.2 rfl typed scope binds
  have step := ScalarValRefines.computeDouble (fuel := f) (id := id)
    (TypedFrame.smtFrame ir (ls, enc)) op first
  apply scalarResult_denotes nodeTy.1 step ?_ inv types ok
  intro σ assign
  rw [evalTm_ref_node dag assign (evalBEnv σ env) hi]
  have a := operand_default nodeTy.2 (i := 0) (by decide) (.int 0)
  simp only [evalOp, op, a]

private theorem compute_eq_typed {ir : Ir} {f id : Nat} (dag : IrWF ir)
    (typed : IrTyped ir) (ih : ScalarSemantics ir f) {ls : LState} {enc : Smt.Enc}
    {env : BEnv} (hi : id < ir.nodes.size) (op : ir.nodes[id].op = .eq)
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (binds : BindingTyping ir (ls, enc) env (.ref id))
    (ok
      : (runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc).2.unsupported
        = none)
    : let r := runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
      ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
          (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  have nodeTy := typed.typed id hi
  simp only [NodeTyped, op] at nodeTy
  have scope (i : Nat) : operandScope ir.nodes[id] i = some [] := by simp only [operandScope, op]
  let sr (b : Bool) := if b then Srt.bool else Srt.int
  have sig : ∃ b : Bool, ir.nodes[id].args.toList.map (tmSort ir) = [sr b, sr b].map some := by
    rcases nodeTy.2 with h | h
    · exact ⟨true, h⟩
    · exact ⟨false, h⟩
  obtain ⟨b, sig⟩ := sig
  have first := ih.operandScalar (env := env) hi (i := 0) (by simp : 0 < [sr b, sr b].length)
    b sig rfl typed (scope 0) binds
  have second := ih.operandScalar (env := env) hi (i := 1) (by simp : 1 < [sr b, sr b].length)
    b sig rfl typed (scope 1) binds
  have step := ScalarValRefines.computeEq (fuel := f) (id := id)
    (TypedFrame.smtFrame ir (ls, enc)) op first second ((fuelFlags f).lowerS _ _)
  apply scalarResult_denotes nodeTy.1 step ?_ inv types ok
  intro σ assign
  rw [evalTm_ref_node dag assign (evalBEnv σ env) hi]
  have a := operand_default sig (i := 0) (by simp) (.int 0)
  have b := operand_default sig (i := 1) (by simp) (.int 0)
  simp only [evalOp, op, a, b]

private theorem array_toList_getD (args : Array Tm) (default : Tm)
    : (List.range args.size).map (fun i => args.getD i default) = args.toList := by
  apply List.ext_getElem?
  intro i
  have size : (List.range args.size).length = args.size := List.length_range
  by_cases hi : i < args.size
  · rw [List.getElem?_map, List.getElem?_range hi, Option.map_some, List.getElem?_eq_getElem
      (by simpa using hi : i < args.toList.length), Array.getElem_toList]
    rw [Array.getD_eq_getD_getElem?, getElem?_pos args i hi]
    rfl
  · have h₁ : ¬ i < (List.range args.size).length := by simpa [size] using hi
    have h₂ : ¬ i < args.toList.length := by simpa using hi
    rw [List.getElem?_map, List.getElem?_eq_none (Nat.le_of_not_gt h₁),
      List.getElem?_eq_none (Nat.le_of_not_gt h₂)]
    rfl

private theorem countFold (xs : List Tm) (p : Tm → Bool) (start : Int)
    : xs.foldl (fun (n : Int) t => if p t then n + 1 else n) start
      = start + (xs.countP p : Int) := by
  induction xs generalizing start with
  | nil => simp
  | cons a xs ih =>
      simp only [List.foldl_cons, ih, List.countP_cons]
      cases p a <;> simp <;> omega

private theorem ScalarSemantics.eachBool {ir : Ir} {f : Nat} (ih : ScalarSemantics ir f)
    {state : LState × Smt.Enc} {env : BEnv} {id : Nat} (hi : id < ir.nodes.size)
    (typed : IrTyped ir) (scope : ∀ i, operandScope ir.nodes[id] i = some [])
    (binding : BindingTyping ir state env (.ref id))
    (sort : ∀ t ∈ ir.nodes[id].args.toList, tmSort ir t = some .bool)
    : ∀ t ∈ ir.nodes[id].args.toList,
        ScalarRefines ir (TypedFrame ir state) true (Fuel.lowerS f env t)
          (fun σ assign => evalTm ir assign (evalBEnv σ env) t) := by
  intro t ht
  have ⟨i, h, eq⟩ := List.getElem_of_mem ht
  have ha : i < ir.nodes[id].args.size := by simpa using h
  have he : ir.nodes[id].args[i] = t := by simpa only [Array.getElem_toList] using eq
  have hb := binding.operand_unbound typed hi ha (scope i)
  rw [he] at hb
  exact ih true (sort t ht) hb

private theorem compute_logic_typed {ir : Ir} {f id : Nat} (dag : IrWF ir)
    (typed : IrTyped ir) (ih : ScalarSemantics ir f) {ls : LState} {enc : Smt.Enc}
    {env : BEnv} (hi : id < ir.nodes.size) (all : Bool)
    (op : ir.nodes[id].op = if all then .and else .or)
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (binds : BindingTyping ir (ls, enc) env (.ref id))
    (ok
      : (runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc).2.unsupported
        = none)
    : let r := runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
      ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
          (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  have h := typed.typed id hi
  have ht : ir.nodes[id].srt = .bool ∧ ∀ t ∈ ir.nodes[id].args.toList, tmSort ir t = some .bool := by
    cases all <;> simpa only [NodeTyped, op, Bool.false_eq_true, ↓reduceIte] using h
  have scope (i : Nat) : operandScope ir.nodes[id] i = some [] := by
    cases all <;> simp only [operandScope, op, Bool.false_eq_true, ↓reduceIte]
  have children := ih.eachBool (env := env) hi typed scope binds ht.2
  have step := ScalarValRefines.computeLogic (fuel := f) (id := id) all
    (TypedFrame.smtFrame ir (ls, enc)) op ((fuelFlags f).lowerS _) children
  apply scalarResult_denotes ht.1 step ?_ inv types ok
  intro σ assign
  rw [evalTm_ref_node dag assign (evalBEnv σ env) hi]
  cases all
  · rw [← array_toList_getD ir.nodes[id].args (.bool false)]
    simp only [evalOp, op, Bool.false_eq_true, ↓reduceIte, shortLogic, List.any_map, Function.comp_def]
  · rw [← array_toList_getD ir.nodes[id].args (.bool true)]
    simp only [evalOp, op, ↓reduceIte, shortLogic, List.all_map, Function.comp_def]

private theorem compute_count_typed {ir : Ir} {f id : Nat} (dag : IrWF ir)
    (typed : IrTyped ir) (ih : ScalarSemantics ir f) {ls : LState} {enc : Smt.Enc}
    {env : BEnv} (hi : id < ir.nodes.size) (op : ir.nodes[id].op = .count)
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (binds : BindingTyping ir (ls, enc) env (.ref id))
    (ok
      : (runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc).2.unsupported
        = none)
    : let r := runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
      ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
          (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  have ht := typed.typed id hi
  simp only [NodeTyped, op] at ht
  have scope (i : Nat) : operandScope ir.nodes[id] i = some [] := by simp only [operandScope, op]
  have children := ih.eachBool (env := env) hi typed scope binds ht.2
  have step := ScalarValRefines.computeCount (fuel := f) (id := id)
    (TypedFrame.smtFrame ir (ls, enc)) op ((fuelFlags f).lowerS _) children
  apply scalarResult_denotes ht.1 step ?_ inv types ok
  intro σ assign
  rw [evalTm_ref_node dag assign (evalBEnv σ env) hi]
  let p := fun t => (evalTm ir assign (evalBEnv σ env) t).asBool
  have he := countFold ir.nodes[id].args.toList p 0
  rw [← array_toList_getD ir.nodes[id].args (.bool false), List.foldl_map] at he
  rw [array_toList_getD ir.nodes[id].args (.bool false)] at he
  simp only [evalOp, op]
  exact congrArg IrVal.int (by simpa only [Int.zero_add] using he.symm)

section

attribute [local irreducible] runLower

private theorem cell_ite_typed {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {av a b : Nat} {c : Tm} {s : Srt} {k : Int} {f : Nat} (ih : FuelSemantics ir (f + 1))
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (desc : ls.avs[av]? = some (.ite c a b))
    (sort : descriptorSort ir ls av = some (.arr s)) (missing : ls.cells[(av, k)]? = none)
    (ok : (runLower (Fuel.cell (f + 3) av k) ir ls enc).2.unsupported = none)
    : let r := runLower (Fuel.cell (f + 3) av k) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 s r.1.1
      ∧ ValRefines ir (r.1.2, r.2) s r.1.1
          (fun σ assign => (evalAV ir ls σ assign av).apply k) := by
  have old := (Array.getElem?_eq_some_iff.mp desc).1
  obtain ⟨hl, hr⟩ := inv.ordered av c a b desc
  have branch : descriptorSort ir ls a = some (.arr s) := by
    rw [descriptorSort, desc] at sort
    dsimp only at sort
    rwa [dite_eq_left hl] at sort
  obtain ⟨guard, elem, aSort, bSort⟩ := types.descriptors av (.ite c a b) desc
  have eq := Srt.arr.inj (Option.some.inj (aSort.symm.trans branch))
  subst elem
  let r := runLower (Fuel.cell (f + 1) a k) ir ls enc
  let q := runLower (Fuel.cell (f + 1) b k) ir r.1.2 r.2
  let out := runLower (iteVal c r.1.1 q.1.1) ir q.1.2 q.2
  have run := cellRaw_ite (ir := ir) (enc := enc) desc f k
  dsimp only at run ⊢
  rw [cell_missing missing, run] at ok ⊢
  have hs := FlagMonotone.iteVal c r.1.1 q.1.1 ir q.1.2 q.2 ok
  have hmid := (fuelFlags (f + 1)).cell b k ir r.1.2 r.2 hs
  obtain ⟨mid, tm, step, leftShape, left⟩ := ih.cell a k s ls enc inv types branch hmid
  have rightSort := (descriptorSort_prefix step.avs (descriptorSort_defined bSort)).symm.trans bSort
  obtain ⟨both, typed, more, rightShape, right⟩ := ih.cell b k s r.1.2 r.2 mid tm rightSort hs
  have cond : AtomRefines ir (ls, enc) true c (fun σ _ => ofSmt (c.eval σ)) :=
    ⟨guard, fun _ _ _ _ _ => rfl⟩
  have ⟨done, final, total, shape, val⟩ :=
    value_iteVal_typed both typed (cond.mono (step.trans more)) (left.mono more) right
      (leftShape.mono more.avs) rightShape
  have den : ValRefines ir (out.1.2, out.2) s out.1.1
      (fun σ assign => (evalAV ir ls σ assign av).apply k) := by
    apply val.congr
    intro σ assign _ _ _
    change (if (ofSmt (c.eval σ)).asBool then (evalAV ir ls σ assign a).apply k
      else (evalAV ir r.1.2 σ assign b).apply k) = _
    rw [evalAV_ite inv.ordered desc, evalAV_extends step.avs.2 (Nat.lt_trans hr old)]
    split <;> rfl
  have extend := step.trans (more.trans total)
  apply CellResult.cacheTyped sort ⟨done, extend, den⟩ final shape
  intro id path atom he _
  rw [(extend.avs.2 av old).trans desc] at he
  cases he

private def TypedValueRefines (ir : Ir) (origin : LState × Smt.Enc) (s : Srt)
    (m : LM Val) (d : Denotation)
    : Prop :=
  Refines ir (TypedFrame ir origin) m
    fun a st => ValueShape ir st.1 s a ∧ ValRefines ir st s a d

private theorem FuelSemantics.operandTypedValue {ir : Ir} {f : Nat}
    (ih : FuelSemantics ir f) {origin : LState × Smt.Enc} {env : BEnv} {id : Nat}
    (hi : id < ir.nodes.size) {i : Nat} {ss : List Srt} (h : i < ss.length) {s : Srt}
    (signatures : ir.nodes[id].args.toList.map (tmSort ir) = ss.map some)
    (expected : ss[i] = s) (typed : IrTyped ir)
    (scope : operandScope ir.nodes[id] i = some [])
    (binding : BindingTyping ir origin env (.ref id))
    : TypedValueRefines ir origin s (Fuel.lowerV f env ir.nodes[id].args[i]!)
        (fun σ assign => evalTm ir assign (evalBEnv σ env) ir.nodes[id].args[i]!) := by
  obtain ⟨ha, he⟩ := operand_get h signatures
  rw [getElem!_pos ir.nodes[id].args i ha]
  have binds := binding.operand_unbound typed hi ha scope
  intro l e introInv
  dsimp only
  intro ok
  obtain ⟨mid, tm, ext, shape, value⟩ := ih.lowerV env _ s (he.trans (congrArg some expected)) l e
    introInv.1 introInv.2.1 (binds.extend introInv.2.2.1 introInv.2.2.2) ok
  exact ⟨⟨mid, tm, introInv.2.2.1.trans ext.avs, introInv.2.2.2.trans ext.script⟩, ext, shape, value⟩

private theorem typed_iteTail_refines {ir : Ir} {origin : LState × Smt.Enc}
    {left right : LM Val} {x y z : Denotation} {s : Srt}
    (hl : TypedValueRefines ir origin s left y)
    (hr : TypedValueRefines ir origin s right z) (fr : FlagMonotone right) {ls : LState}
    {enc : Smt.Enc} (hi : TypedFrame ir origin (ls, enc)) {c : Tm}
    (hc : AtomRefines ir (ls, enc) true c x)
    : let tail :=
        (fun c : Tm =>
          match c with
          | .bool true => left
          | .bool false | .int _ => right
          | a => left >>= fun u => right >>= fun v => iteVal a u v)
          c
      let r := runLower tail ir ls enc
      r.2.unsupported = none
      → TypedFrame ir origin (r.1.2, r.2)
        ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
        ∧ ValueShape ir r.1.2 s r.1.1
        ∧ ValRefines ir (r.1.2, r.2) s r.1.1
            (fun σ assign => if (x σ assign).asBool then y σ assign else z σ assign) := by
  dsimp only
  cases c with
  | int _ => exact Bool.noConfusion hc.sort
  | bool bit =>
      have finish (op : LM Val)
          (h : TypedValueRefines ir origin s op (if bit then y else z))
          (hs : (runLower op ir ls enc).2.unsupported = none)
          : let r := runLower op ir ls enc
            TypedFrame ir origin (r.1.2, r.2)
            ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
            ∧ ValueShape ir r.1.2 s r.1.1
            ∧ ValRefines ir (r.1.2, r.2) s r.1.1
                (fun σ assign =>
                  if (x σ assign).asBool then y σ assign else z σ assign) := by
        obtain ⟨im, em, shape, hm⟩ := h ls enc hi hs
        refine ⟨im, em, shape, hm.congr ?_⟩
        intro σ assign hok hσ fit
        have hv := (hc.mono em).value_eq σ assign hok hσ fit
        have hb : (x σ assign).asBool = bit := congrArg IrVal.asBool hv.symm
        rw [hb]
        cases bit <;> rfl
      cases bit
      · exact finish right hr
      · exact finish left hl
  | ref i =>
      intro hs
      simp only [runLower_bind] at hs ⊢
      let a := runLower left ir ls enc
      let b := runLower right ir a.1.2 a.2
      have hb := FlagMonotone.iteVal (.ref i) a.1.1 b.1.1 ir b.1.2 b.2 hs
      have ha := fr ir a.1.2 a.2 hb
      obtain ⟨ia, ea, ashape, vr⟩ := hl ls enc hi ha
      obtain ⟨ib, eb, bshape, vz⟩ := hr a.1.2 a.2 ia hb
      obtain ⟨out, ty, step, shape, val⟩ :=
        value_iteVal_typed ib.1 ib.2.1 (hc.mono (ea.trans eb))
          (vr.mono eb) vz (ashape.mono eb.avs) bshape
      exact ⟨⟨out, ty, ib.2.2.1.trans step.avs, ib.2.2.2.trans step.script⟩,
        ea.trans (eb.trans step), shape, val⟩

private theorem compute_ite_typed {ir : Ir} {f id : Nat} (dag : IrWF ir)
    (typed : IrTyped ir) (scalar : ScalarSemantics ir f) (value : FuelSemantics ir f)
    {ls : LState} {enc : Smt.Enc} {env : BEnv} (hi : id < ir.nodes.size)
    (op : ir.nodes[id].op = .ite) (inv : LoweringInvariant ir (ls, enc))
    (types : ArrayTyping ir (ls, enc)) (binds : BindingTyping ir (ls, enc) env (.ref id))
    (ok
      : (runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc).2.unsupported
        = none)
    : let r := runLower (Fuel.compute (f + 1) env id ir.nodes[id]) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 ir.nodes[id].srt r.1.1
      ∧ ValRefines ir (r.1.2, r.2) ir.nodes[id].srt r.1.1
          (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id)) := by
  have ht := typed.typed id hi
  simp only [NodeTyped, op] at ht
  have scope (i : Nat) : operandScope ir.nodes[id] i = some [] := by simp only [operandScope, op]
  let node := ir.nodes[id]
  let s := node.srt
  let act := Fuel.lowerS f env node.args[0]!
  let left := Fuel.lowerV f env node.args[1]!
  let right := Fuel.lowerV f env node.args[2]!
  let tail (a : Tm) : LM Val := match a with
    | .bool true => left
    | .bool false | .int _ => right
    | a => left >>= fun u => right >>= fun v => iteVal a u v
  let m := runLower (normScalar act) ir ls enc
  let r := runLower (tail m.1.1) ir m.1.2 m.2
  have run : runLower (Fuel.compute (f + 1) env id node) ir ls enc = r := by
    rw [Fuel.compute.eq_1]
    simp only [node, op, m, r, normScalar, tail, act, left, right, runLower_bind]
    generalize (runLower (liftM (Smt.norm (runLower (Fuel.lowerS f env ir.nodes[id].args[0]!)
      ir ls enc).1.1)) ir (runLower (Fuel.lowerS f env ir.nodes[id].args[0]!) ir ls enc).1.2
        (runLower (Fuel.lowerS f env ir.nodes[id].args[0]!) ir ls enc).2).1.1 = t
    cases t with
    | bool b => cases b <;> rfl
    | int _ | ref _ => rfl
  have flag (a : Tm) : FlagMonotone (tail a) := by
    cases a with
    | ref i =>
        exact FlagMonotone.bind ((fuelFlags f).lowerV _ _) fun u =>
          FlagMonotone.bind ((fuelFlags f).lowerV _ _) fun v => FlagMonotone.iteVal (.ref i) u v
    | int k => exact (fuelFlags f).lowerV _ _
    | bool b => cases b <;> exact (fuelFlags f).lowerV _ _
  dsimp only
  rw [run] at ok ⊢
  have hm := flag m.1.1 ir m.1.2 m.2 ok
  have first := scalar.operandScalar (env := env) hi (i := 0) (by simp : 0 < [Srt.bool, s, s].length)
    true ht rfl typed (scope 0) binds
  have second := value.operandTypedValue (env := env) hi (i := 1) (by simp : 1 < [Srt.bool, s, s].length)
    ht (rfl : _ = s) typed (scope 1) binds
  have third := value.operandTypedValue (env := env) hi (i := 2) (by simp : 2 < [Srt.bool, s, s].length)
    ht (rfl : _ = s) typed (scope 2) binds
  have normalized : ScalarRefines ir (TypedFrame ir (ls, enc)) true (normScalar act)
      (fun σ assign => evalTm ir assign (evalBEnv σ env) node.args[0]!) := by
    unfold normScalar
    apply ScalarRefines.unary (TypedFrame.smtFrame ir (ls, enc)) first KeepsFlag.norm
    intro l e t wf hv
    exact ⟨(Smt.norm_spec wf hv.sort).stable.conservative, AtomRefines.norm wf hv⟩
  obtain ⟨mid, ext, guard⟩ := normalized ls enc (TypedFrame.start inv types) hm
  obtain ⟨out, step, shape, val⟩ :=
    typed_iteTail_refines second third ((fuelFlags f).lowerV _ _) mid guard ok
  refine ⟨out.1, out.2.1, ext.trans step, shape, val.congr ?_⟩
  intro σ assign _ _ _
  rw [evalTm_ref_node dag assign (evalBEnv σ env) hi]
  have a := operand_default ht (i := 0) (by simp) (.bool false)
  have b := operand_default ht (i := 1) (by simp) (.int 0)
  have c := operand_default ht (i := 2) (by simp) (.int 0)
  simp only [evalOp, op, node, a, b, c]

end

section

attribute [local irreducible] runLower

private theorem cell_lam_typed {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls : LState} {enc : Smt.Enc} {f av id : Nat} {s : Srt} {key : Array Tm} {k : Int}
    (ih : FuelSemantics ir (f + 1)) (inv : LoweringInvariant ir (ls, enc))
    (types : ArrayTyping ir (ls, enc)) (desc : ls.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (op : ir.nodes[id].op = .lam)
    (sort : descriptorSort ir ls av = some (.arr s)) (missing : ls.cells[(av, k)]? = none)
    (ok : (runLower (Fuel.cell (f + 3) av k) ir ls enc).2.unsupported = none)
    : let r := runLower (Fuel.cell (f + 3) av k) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 s r.1.1
      ∧ ValRefines ir (r.1.2, r.2) s r.1.1
          (fun σ assign => (evalAV ir ls σ assign av).apply k) := by
  have nodeSort : ir.nodes[id].srt = .arr s := by
    rw [descriptorSort, desc] at sort
    simpa only [getElem?_pos ir.nodes id hi, Option.map_some, Option.some.injEq] using sort
  have h := typed.typed id hi
  simp only [NodeTyped, op] at h
  obtain ⟨elem, sign, sig, binder⟩ := h
  have eq := Srt.arr.inj (sign.symm.trans nodeSort)
  subst elem
  have ⟨inArgs, bodySort⟩ := operand_get (i := 1) (by simp : 1 < [Srt.int, s].length) sig
  have saved := types.captures av id key desc
  simp only [tmBvs, getElem?_pos ir.nodes id hi, Option.map_some, Option.getD_some] at saved
  have binds := saved.insert_operand typed hi inArgs
    (binder := ir.nodes[id].args[0]!) (atom := .int k)
    (by simp only [operandScope, op, Nat.one_ne_zero, ↓reduceIte]) binder (by rfl)
  dsimp only
  rw [cell_missing missing, cellRaw_lam_of_lookup desc (getElem!_pos ir.nodes id hi) op] at ok ⊢
  simp only [getElem!_pos ir.nodes[id].args 1 inArgs] at ok ⊢
  obtain ⟨mid, tm, ext, shape, val⟩ := ih.lowerV _ _ s bodySort ls enc inv types binds ok
  have den :=
    val.congr (y := fun σ assign => (evalAV ir ls σ assign av).apply k)
      (fun σ assign _ _ _ => by
        simpa only [getElem!_pos ir.nodes[id].args 1 inArgs]
          using (lamCell_denotes dag desc hi op inArgs k σ assign).symm)
  apply CellResult.cacheTyped sort ⟨mid, ext, den⟩ tm shape
  intro i p t he _
  rw [(ext.avs.2 av (descriptorSort_defined sort)).trans desc] at he
  cases he

private theorem cell_scan_initial_typed {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls : LState} {enc : Smt.Enc} {f av id : Nat} {s : Srt} {key : Array Tm} {k : Int}
    (ih : FuelSemantics ir (f + 1)) (inv : LoweringInvariant ir (ls, enc))
    (types : ArrayTyping ir (ls, enc)) (desc : ls.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (op : ir.nodes[id].op = .scan) (nonpos : k ≤ 0)
    (sort : descriptorSort ir ls av = some (.arr s)) (missing : ls.cells[(av, k)]? = none)
    (ok : (runLower (Fuel.cell (f + 3) av k) ir ls enc).2.unsupported = none)
    : let r := runLower (Fuel.cell (f + 3) av k) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 s r.1.1
      ∧ ValRefines ir (r.1.2, r.2) s r.1.1
          (fun σ assign => (evalAV ir ls σ assign av).apply k) := by
  have nodeSort : ir.nodes[id].srt = .arr s := by
    rw [descriptorSort, desc] at sort
    simpa only [getElem?_pos ir.nodes id hi, Option.map_some, Option.some.injEq] using sort
  have h := typed.typed id hi
  simp only [NodeTyped, op] at h
  obtain ⟨elem, sign, sig, _⟩ := h
  have eq := Srt.arr.inj (sign.symm.trans nodeSort)
  subst elem
  have ⟨inArgs, initSort⟩ := operand_get (i := 2) (by simp : 2 < [Srt.int, s, s, s].length) sig
  have saved := types.captures av id key desc
  simp only [tmBvs, getElem?_pos ir.nodes id hi, Option.map_some, Option.getD_some] at saved
  have binds := saved.operand_unbound typed hi inArgs (by simp [operandScope, op])
  dsimp only
  rw [cell_missing missing, cellRaw_scan_init_of_lookup desc (getElem!_pos ir.nodes id hi) op _ nonpos] at ok ⊢
  simp only [getElem!_pos ir.nodes[id].args 2 inArgs] at ok ⊢
  obtain ⟨mid, tm, ext, shape, val⟩ := ih.lowerV _ _ s initSort ls enc inv types binds ok
  have den :=
    val.congr (y := fun σ assign => (evalAV ir ls σ assign av).apply k)
      (fun σ assign _ _ _ => by
        simpa only [getElem!_pos ir.nodes[id].args 2 inArgs]
          using (scanCell_init_denotes dag desc hi op inArgs nonpos σ assign).symm)
  apply CellResult.cacheTyped sort ⟨mid, ext, den⟩ tm shape
  intro i p t he _
  rw [(ext.avs.2 av (descriptorSort_defined sort)).trans desc] at he
  cases he

private theorem pathSort_next {s leaf : Srt} {p : List Int}
    (h : pathSort s p = some (.arr leaf)) (k : Int)
    : pathSort s (p ++ [k]) = some leaf := by
  induction p generalizing s with
  | nil =>
      have hs : s = .arr leaf := by simpa [pathSort] using h
      subst s
      simp [pathSort]
  | cons a p ih =>
      cases s with
      | bool | int => cases h
      | arr s => exact ih h

private theorem cell_base_typed {ir : Ir} (typed : IrTyped ir) {ls : LState}
    {enc : Smt.Enc} {f av id : Nat} {s : Srt} {p : Array Int} {k : Int}
    (inv : LoweringInvariant ir (ls, enc)) (types : ArrayTyping ir (ls, enc))
    (desc : ls.avs[av]? = some (.base id p))
    (sort : descriptorSort ir ls av = some (.arr s)) (missing : ls.cells[(av, k)]? = none)
    : let r := runLower (Fuel.cell (f + 3) av k) ir ls enc
      LoweringInvariant ir (r.1.2, r.2)
      ∧ ArrayTyping ir (r.1.2, r.2)
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ ValueShape ir r.1.2 s r.1.1
      ∧ ValRefines ir (r.1.2, r.2) s r.1.1
          (fun σ assign => (evalAV ir ls σ assign av).apply k) := by
  obtain ⟨hi, lo, up, e, op, _⟩ := types.descriptors av (.base id p) desc
  have parent : pathSort ir.nodes[id].srt p.toList = some (.arr s) := by
    rw [descriptorSort, desc] at sort
    simpa only [getElem?_pos ir.nodes id hi, Option.bind_some] using sort
  have path : pathSort ir.nodes[id].srt (p.push k).toList = some s := by
    rw [Array.toList_push]
    exact pathSort_next parent k
  have scalar (scalar : s = .bool ∨ s = .int) :
      let r := runLower (Fuel.cell (f + 3) av k) ir ls enc
      LoweringInvariant ir (r.1.2, r.2) ∧ ArrayTyping ir (r.1.2, r.2) ∧
        LoweringExtension ir (ls, enc) (r.1.2, r.2) ∧ ValueShape ir r.1.2 s r.1.1 ∧
        ValRefines ir (r.1.2, r.2) s r.1.1 (fun σ assign => (evalAV ir ls σ assign av).apply k) := by
    have ⟨out, step, val⟩ := cell_base_scalar_refines typed inv f desc hi op scalar path missing
    let a := (Smt.declare (s == .bool) lo up).run enc
    let pre := recordCell ls id p k a.1
    let final := insertCell pre av k (.s a.1)
    have hr : runLower (Fuel.cell (f + 3) av k) ir ls enc = ((.s a.1, final), a.2) := by
      rw [cell_missing missing, cellRaw_base desc, baseCell_scalar_run ir ls enc id p k hi lo up op s scalar path]
    dsimp only
    rw [hr] at out step val ⊢
    have hpre : ArrayTyping ir (pre, a.2) :=
      (types.extendSmt (Smt.declare_spec inv.wf (s == .bool) lo up).extension).recache
        (out := pre) rfl rfl types.memoShape types.boundShape
    have preExt : AVPrefix ls pre := ⟨Nat.le_refl _, fun _ _ => rfl⟩
    have hpar : descriptorSort ir pre av = some (.arr s) :=
      (descriptorSort_prefix preExt (descriptorSort_defined sort)).symm.trans sort
    have vs : ValSort pre a.2 s (.s a.1) := by
      rcases scalar with rfl | rfl <;> exact val.sort
    have hfinal : ArrayTyping ir (final, a.2) :=
      ArrayTyping.installCell hpre hpar vs trivial rfl rfl rfl (fun _ _ => insertCell_lookup _ _ _ _ _ _)
    exact ⟨out, hfinal, step, trivial, val⟩
  cases s with
  | bool => exact scalar (.inl rfl)
  | int => exact scalar (.inr rfl)
  | arr elem =>
      let d := AV.base id (p.push k)
      let r := runLower (intern d) ir ls enc
      have resultSort : srtAfter ir.nodes[id].srt (p.size + 1) = .arr elem := by
        simpa using pathSort_after path
      have hrun : runLower (baseCell id p k) ir ls enc = ((.a r.1.1, r.1.2), r.2) := by
        simp only [baseCell, runLower_bind, runLower_read, getElem!_pos ir.nodes id hi,
          op, resultSort, runLower_pure, r, d]
      obtain ⟨_, _, step, value⟩ := baseCell_array_refines (ir := ir) (enc := enc)
        inv.interned p k hi op elem path
      rw [hrun] at step value
      have mid := inv.intern d (fun _ _ _ h => AV.noConfusion h)
      have type :=
        intern_shape types d (fun _ _ h => AV.noConfusion h) ⟨hi, lo, up, elem, op, path⟩
      have hdesc := (intern_refines (ir := ir) (enc := enc) inv.interned d).2.2.1
      have shape : ValueShape ir r.1.2 (.arr elem) (.a r.1.1) := by
        change descriptorSort ir r.1.2 r.1.1 = some (.arr elem)
        rw [descriptorSort, hdesc]
        simpa only [d, getElem?_pos ir.nodes id hi, Option.bind_some] using path
      dsimp only
      rw [cell_missing missing, cellRaw_base desc, hrun]
      have val := value.congr (y := fun σ assign => (evalAV ir ls σ assign av).apply k)
        (fun σ assign _ _ _ => by rw [evalAV_base desc, atPath_push])
      apply CellResult.cacheTyped sort ⟨mid, step, val⟩ type shape
      intro i path atom h member
      have eq := (step.avs.2 av (descriptorSort_defined sort)).trans desc
      rw [eq] at h
      have he := AV.base.inj (Option.some.inj h)
      obtain ⟨rfl, rfl⟩ := he
      have oldMember : (id, p, k, atom) ∈ ls.baseCells.toList := by
        dsimp only [r, d] at member
        rw [runLower_intern] at member
        cases ht : ls.avCons[AV.base id (p.push k)]? <;> simpa only [ht] using member
      exact (inv.freshBaseCell desc missing p k atom oldMember rfl).elim

end

private abbrev TypedResult (ir : Ir) (start : LState × Smt.Enc) (s : Srt)
    (den : Denotation) (r : (Val × LState) × Smt.Enc) :=
  LoweringInvariant ir (r.1.2, r.2)
  ∧ ArrayTyping ir (r.1.2, r.2)
  ∧ LoweringExtension ir start (r.1.2, r.2)
  ∧ ValueShape ir r.1.2 s r.1.1
  ∧ ValRefines ir (r.1.2, r.2) s r.1.1 den

private theorem ShapedAction.forget {ir : Ir} {st : LState × Smt.Enc} {s : Srt}
    {m : LM Val} {d : Denotation} (h : ShapedAction ir st s m d)
    : ValueRefines ir (TypedFrame ir st) s m d := by
  intro l e inv
  dsimp only
  intro ok
  obtain ⟨mid, step, val⟩ := h l e inv ok
  exact ⟨mid, step, val.val⟩

private theorem shapedScalar {ir : Ir} {st : LState × Smt.Enc} {s : Srt}
    {m : LM Val} {d : Denotation} (hs : s = .int ∨ s = .bool)
    (h : ValueRefines ir (TypedFrame ir st) s m d)
    : ShapedAction ir st s m d := by
  intro l e inv
  dsimp only
  intro ok
  obtain ⟨mid, step, val⟩ := h l e inv ok
  refine ⟨mid, step, ?_, val⟩
  generalize he : (runLower m ir l e).1.1 = v at val ⊢
  cases v
  · trivial
  · rcases hs with rfl | rfl <;> exact val.sort.elim

private theorem FuelSemantics.shaped {ir : Ir} {f : Nat} (ih : FuelSemantics ir f)
    {origin : LState × Smt.Enc} {env : BEnv} {t : Tm} {s : Srt}
    (sort : tmSort ir t = some s) (binding : BindingTyping ir origin env t)
    : ShapedAction ir origin s (Fuel.lowerV f env t)
        (fun σ assign => evalTm ir assign (evalBEnv σ env) t) := by
  intro l e h
  dsimp only
  intro ok
  obtain ⟨mid, tm, ext, shape, val⟩ :=
    ih.lowerV env t s sort l e h.1 h.2.1 (binding.extend h.2.2.1 h.2.2.2) ok
  exact ⟨⟨mid, tm, h.2.2.1.trans ext.avs, h.2.2.2.trans ext.script⟩, ext, shape, val⟩

section

attribute [local irreducible] runLower

private theorem fold_typed {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir) {f id : Nat}
    (scalar : ScalarSemantics ir f) (ih : FuelSemantics ir f)
    {ls : LState} {enc : Smt.Enc} {env : BEnv} (hi : id < ir.nodes.size) {kind : FoldKind}
    (op : ir.nodes[id].op = .fold kind) (inv : LoweringInvariant ir (ls, enc))
    (types : ArrayTyping ir (ls, enc)) (binds : BindingTyping ir (ls, enc) env (.ref id))
    (ok
      : (runLower (Fuel.lowerFold (f + 1) env ir.nodes[id] kind) ir ls enc).2.unsupported
        = none)
    : TypedResult ir (ls, enc) ir.nodes[id].srt
        (fun σ assign => evalTm ir assign (evalBEnv σ env) (.ref id))
        (runLower (Fuel.lowerFold (f + 1) env ir.nodes[id] kind) ir ls enc) := by
  let n := ir.nodes[id]
  let st := (ls, enc)
  let envK (k : Int) := env.insert (bvarId n.args[0]!) (.int k)
  let plain (i : Nat) : Denotation := fun σ assign => evalTm ir assign (evalBEnv σ env) n.args[i]!
  let bound (i : Nat) (k : Int) : Denotation :=
    fun σ assign => evalTm ir assign (evalBEnv σ (envK k)) n.args[i]!
  have ht := typed.typed id hi
  simp only [NodeTyped, op] at ht
  obtain ⟨binder, ht⟩ := ht
  obtain ⟨v, d, sig, result⟩ : ∃ v d, n.args.toList.map (tmSort ir) =
      [Srt.int, .int, .int, .bool, v, d].map some ∧
      match kind with
      | .any | .all => n.srt = .bool
      | .sum | .max => n.srt = .int ∧ v = .int ∧ d = .int
      | .first | .last => v = n.srt ∧ d = n.srt := by
    cases kind <;> first | exact ⟨_, _, ht, rfl, rfl⟩
                         | exact ⟨_, _, ht.2, ht.1, rfl, rfl⟩
                         | obtain ⟨hs, v, d, sig⟩ := ht; exact ⟨v, d, sig, hs⟩
  let ss := [Srt.int, .int, .int, .bool, v, d]
  have arg {i : Nat} (h : i < ss.length) := operand_get h sig
  have plainArg {i : Nat} (h : i < ss.length) (scope : operandScope n i = some []) :
      tmSort ir n.args[i]! = some ss[i] ∧ BindingTyping ir st env n.args[i]! := by
    obtain ⟨ha, he⟩ := arg h
    rw [getElem!_pos n.args i ha]
    exact ⟨he, binds.operand_unbound typed hi ha scope⟩
  have boundArg {i : Nat} (h : i < ss.length) (scope : operandScope n i = some [bvarId n.args[0]!])
      (k : Int) : tmSort ir n.args[i]! = some ss[i] ∧ BindingTyping ir st (envK k) n.args[i]! := by
    obtain ⟨ha, he⟩ := arg h
    rw [getElem!_pos n.args i ha]
    exact ⟨he, binds.insert_operand typed hi ha scope binder (by rfl : ValSort ls enc .int (.s (.int k)))⟩
  have lo := plainArg (i := 1) (by simp [ss]) (by simp [operandScope, n, op])
  have up := plainArg (i := 2) (by simp [ss]) (by simp [operandScope, n, op])
  have df := plainArg (i := 5) (by simp [ss]) (by simp [operandScope, n, op])
  have cd (k : Int) := boundArg (i := 3) (by simp [ss]) (by simp [operandScope, n, op]) k
  have vl (k : Int) := boundArg (i := 4) (by simp [ss]) (by simp [operandScope, n, op]) k
  have lower := scalar false lo.1 lo.2
  have upper := scalar false up.1 up.2
  have test (k : Int) := scalar true (cd k).1 (cd k).2
  have vals (k : Int) := ih.shaped (s := v) (vl k).1 (vl k).2
  have fallback := ih.shaped (s := d) df.1 df.2
  let outcome (kind : FoldKind) : Denotation := fun σ a => evalFold kind
    (plain 1 σ a).asInt (plain 2 σ a).asInt (fun k => (bound 3 k σ a).asBool)
    (fun k => bound 4 k σ a) (plain 5 σ a)
  have he (σ : Nat → SmtAst.Val) (a : Nat → IrVal) : outcome kind σ a =
      evalTm ir a (evalBEnv σ env) (.ref id) := by
    rw [evalTm_ref_node dag a _ hi]
    have argD (i : Nat) (h : i < ss.length) (t : Tm) := operand_default sig h t
    have ek (k : Int) : evalBEnv σ (envK k) =
        fun b => if b == bvarId n.args[0]! then .int k else evalBEnv σ env b := by
      funext b
      simp [envK, evalBEnv_insert, ofSmt, SmtAst.Atom.eval]
    simp only [outcome, plain, bound, n, evalOp, op, argD 0 (by simp [ss]), argD 1 (by simp [ss]),
      argD 2 (by simp [ss]), argD 3 (by simp [ss]), argD 4 (by simp [ss]), argD 5 (by simp [ss]), ek]
  suffices action : ShapedAction ir st n.srt (Fuel.lowerFold (f + 1) env n kind) (outcome kind) by
    obtain ⟨mid, ext, val⟩ := action ls enc (TypedFrame.start inv types) ok
    exact ⟨mid.1, mid.2.1, ext, val.shape, val.val.congr (fun σ a _ _ _ => he σ a)⟩
  have logic (all : Bool) (hs : n.srt = .bool) : ShapedAction ir st n.srt
      (Fuel.lowerFold (f + 1) env n (if all then .all else .any)) (outcome (if all then .all else .any)) := by
    rw [hs]
    apply shapedScalar (.inr rfl)
    intro l e h
    dsimp only
    intro ok
    obtain ⟨mid, ext, val⟩ := lowerFold_bool_refines (node := n) all lower upper test l e h ok
    refine ⟨mid, ext, val.congr ?_⟩
    intro σ a _ _ _
    cases all <;> simp only [outcome, evalFold] <;> split <;> rfl
  have pick (last : Bool) (hv : v = n.srt) (hd : d = n.srt) : ShapedAction ir st n.srt
      (Fuel.lowerFold (f + 1) env n (if last then .last else .first)) (outcome (if last then .last else .first)) := by
    subst v; subst d
    exact lowerFold_pick_refines (node := n) last lower upper test vals fallback
  cases kind with
  | any => exact logic false result
  | all => exact logic true result
  | first => exact pick false result.1 result.2
  | last => exact pick true result.1 result.2
  | sum =>
      obtain ⟨hs, rfl, rfl⟩ := result
      rw [hs]
      exact shapedScalar (.inl rfl)
        (lowerFold_numeric_refines (node := n) false (by simp) lower upper test
          (fun k => valueRefines_scalar (s := false) (vals k).forget)
          (scalar false df.1 df.2))
  | max =>
      obtain ⟨hs, rfl, rfl⟩ := result
      have default := scalar false df.1 df.2
      have values (k : Int) := valueRefines_scalar (s := false) (vals k).forget
      rw [hs]
      apply shapedScalar (.inl rfl)
      by_cases idx : n.args[4]! = n.args[0]!
      · have eq (k : Int) (σ : Nat → SmtAst.Val) (a : Nat → IrVal)
            : bound 4 k σ a = .int k := by
          change evalTm ir a (evalBEnv σ (envK k)) n.args[4]! = _
          rw [idx]
          generalize hb : n.args[0]! = b at binder ⊢
          cases b with
          | bool _ | int _ => exact binder.elim
          | ref i =>
              obtain ⟨hb', hop, _⟩ := binder
              rw [evalTm_ref_node dag a _ hb']
              simp [evalOp, hop, envK, hb, bvarId, evalBEnv_insert, ofSmt,
                SmtAst.Atom.eval]
        have index (k : Int)
            : ShapedAction ir st .int (Fuel.lowerV f (envK k) n.args[4]!)
                (fun _ _ => .int k) := by
          intro l e h
          dsimp only
          intro ok
          obtain ⟨mid, ext, val⟩ := vals k l e h ok
          exact ⟨mid, ext, val.congr (fun σ a _ _ _ => eq k σ a)⟩
        intro l e h
        dsimp only
        intro ok
        obtain ⟨mid, ext, val⟩ :=
          lowerFold_maxIndex_refines hs idx lower upper test index fallback default l e h
            ok
        refine ⟨mid, ext, val.congr ?_⟩
        intro σ a _ _ _
        change evalFold .max _ _ _ IrVal.int _ = outcome .max σ a
        unfold outcome
        rw [show (fun k => bound 4 k σ a) = IrVal.int from funext fun k => eq k σ a]
      · exact lowerFold_numeric_refines true (fun _ => idx) lower upper test values
          default

private theorem scanValue_typed {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls : LState} {enc : Smt.Enc} {f av id : Nat} {s : Srt} {key : Array Tm} {k : Int}
    (ih : FuelSemantics ir f) (inv : LoweringInvariant ir (ls, enc))
    (types : ArrayTyping ir (ls, enc)) (desc : ls.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (op : ir.nodes[id].op = .scan)
    (sort : descriptorSort ir ls av = some (.arr s))
    (ok
      : (runLower
          (Fuel.scanValue (f + 1) av (bindEnv ir.nodes[id].bvs key) ir.nodes[id] k) ir ls
          enc).2.unsupported
        = none)
    : let r :=
        runLower (Fuel.scanValue (f + 1) av (bindEnv ir.nodes[id].bvs key) ir.nodes[id] k)
          ir ls enc
      TypedResult ir (ls, enc) s (fun σ assign => (evalAV ir ls σ assign av).apply k)
        ((.s r.1.1, r.1.2), r.2) := by
  let n := ir.nodes[id]
  let env := bindEnv n.bvs key
  let action := if k ≤ 0 then Fuel.lowerV f env n.args[2]! else Fuel.cell f av k
  let mid := runLower action ir ls enc
  have hr : runLower (Fuel.scanValue (f + 1) av env n k) ir ls enc =
      match mid.1.1 with
      | .s t => ((t, mid.1.2), mid.2)
      | .a _ => ((.int 0, mid.1.2), ((Smt.unsupported "a scan over arrays").run mid.2).2) := by
    by_cases h : k ≤ 0 <;> simp only [Fuel.scanValue.eq_1, mid, action, h,
      ↓reduceIte, runLower_bind]
    · generalize runLower (Fuel.lowerV f env n.args[2]!) ir ls enc = r
      cases r.1.1 <;> simp only [runLower_bind, runLower_lift, runLower_pure]
    · generalize runLower (Fuel.cell f av k) ir ls enc = r
      cases r.1.1 <;> simp only [runLower_bind, runLower_lift, runLower_pure]
  dsimp only
  rw [hr] at ok ⊢
  cases he : mid.1.1 with
  | a _ => rw [he] at ok; exact (unsupported_ne_none _ mid.2 ok).elim
  | s t =>
      rw [he] at ok
      have result
          : TypedResult ir (ls, enc) s
              (fun σ assign => (evalAV ir ls σ assign av).apply k) mid := by
        by_cases hk : k ≤ 0
        · have ns : n.srt = .arr s := by
            rw [descriptorSort, desc] at sort
            simpa [n, hi] using sort
          have h := typed.typed id hi
          simp only [NodeTyped, op] at h
          obtain ⟨e, hs, sig, _⟩ := h
          cases Srt.arr.inj (hs.symm.trans ns)
          obtain ⟨ha, ht⟩ :=
            operand_get (i := 2) (by simp : 2 < [Srt.int, s, s, s].length) sig
          have saved := types.captures av id key desc
          simp only [tmBvs, getElem?_pos ir.nodes id hi, Option.map_some, Option.getD_some] at saved
          have binds := saved.operand_unbound typed hi ha (by simp [operandScope, op])
          simp only [mid, action, hk, ↓reduceIte, env, n, getElem!_pos ir.nodes[id].args 2 ha] at ok ⊢
          obtain ⟨st, ty, ext, shape, val⟩ := ih.lowerV _ _ _ ht ls enc inv types binds ok
          refine ⟨st, ty, ext, shape, val.congr ?_⟩
          intro σ assign _ _ _
          simpa only [getElem!_pos ir.nodes[id].args 2 ha]
            using (scanCell_init_denotes dag desc hi op ha hk σ assign).symm
        · simp only [mid, action, hk, ↓reduceIte] at ok ⊢
          exact ih.cell av k s ls enc inv types sort ok
      obtain ⟨st, ty, ext, shape, val⟩ := result
      rw [he] at shape val
      exact ⟨st, ty, ext, shape, val⟩

private theorem scanStep_typed {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls : LState} {enc : Smt.Enc} {f av id : Nat} {s : Srt} {key : Array Tm} {k : Int}
    {prev : Tm} (ih : FuelSemantics ir f) (inv : LoweringInvariant ir (ls, enc))
    (types : ArrayTyping ir (ls, enc)) (desc : ls.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (op : ir.nodes[id].op = .scan)
    (sort : descriptorSort ir ls av = some (.arr s)) (pos : 0 < k)
    (previous
      : ValRefines ir (ls, enc) s (.s prev)
          (fun σ assign => (evalAV ir ls σ assign av).apply (k - 1)))
    (ok
      : (runLower
          (Fuel.scanStep (f + 1) (bindEnv ir.nodes[id].bvs key)
            ir.nodes[id] (.int k) prev)
          ir ls enc).2.unsupported
        = none)
    : TypedResult ir (ls, enc) s (fun σ assign => (evalAV ir ls σ assign av).apply k)
        (runLower
          (Fuel.scanStep (f + 1) (bindEnv ir.nodes[id].bvs key)
            ir.nodes[id] (.int k) prev)
          ir ls enc) := by
  have ns : ir.nodes[id].srt = .arr s := by
    rw [descriptorSort, desc] at sort
    simpa [hi] using sort
  have h := typed.typed id hi
  simp only [NodeTyped, op] at h
  obtain ⟨e, hs, sig, kb, acc, ne⟩ := h
  cases Srt.arr.inj (hs.symm.trans ns)
  obtain ⟨ha, ht⟩ := operand_get (i := 3) (by simp : 3 < [Srt.int, s, s, s].length) sig
  have saved := types.captures av id key desc
  simp only [tmBvs, getElem?_pos ir.nodes id hi, Option.map_some, Option.getD_some] at saved
  have binds := saved.insert_scan_operand (k := k) typed hi ha
    (by simp [operandScope, op]) ne kb acc previous.sort
  rw [scanStep_run] at ok ⊢
  rw [getElem!_pos ir.nodes[id].args 3 ha] at ok ⊢
  obtain ⟨mid, tm, ext, shape, val⟩ := ih.lowerV _ _ s ht ls enc inv types binds ok
  refine ⟨mid, tm, ext, shape, val.congr ?_⟩
  intro σ assign hok hm fit
  have eq := (previous.mono ext).value_eq σ assign hok hm fit
  change ofSmt (prev.eval σ) = _ at eq
  rw [evalScanStep_env, eq, scanCell_step_denotes dag desc hi op ha pos,
    getElem!_pos ir.nodes[id].args 3 ha]

private theorem advanceScan_typed {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls : LState} {enc : Smt.Enc} {f av id : Nat} {s : Srt} {key : Array Tm} {k : Int}
    (ih : FuelSemantics ir f) (inv : LoweringInvariant ir (ls, enc))
    (types : ArrayTyping ir (ls, enc)) (desc : ls.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (op : ir.nodes[id].op = .scan)
    (sort : descriptorSort ir ls av = some (.arr s)) (need : ls.scans.getD av 0 < k)
    (ok
      : (runLower
          (Fuel.advanceScan (f + 2) av (bindEnv ir.nodes[id].bvs key) ir.nodes[id] k) ir
          ls enc).2.unsupported
        = none)
    : let r :=
        runLower
          (Fuel.advanceScan (f + 2) av (bindEnv ir.nodes[id].bvs key) ir.nodes[id] k) ir
          ls enc
      (LoweringInvariant ir (r.1.2, r.2) ∧ ArrayTyping ir (r.1.2, r.2))
      ∧ LoweringExtension ir (ls, enc) (r.1.2, r.2)
      ∧ k ≤ r.1.2.scans.getD av 0 := by
  apply advanceScan_loop (inv := fun st => LoweringInvariant ir st ∧ ArrayTyping ir st)
    ⟨inv, types⟩ need (advanceScan_limit need ok) _ ok
  intro off l e ⟨st, ty⟩ pre covered
  let j := ls.scans.getD av 0 + 1 + (off : Int)
  let n := ir.nodes[id]
  let env := bindEnv n.bvs key
  let a := runLower (Fuel.scanValue (f + 1) av env n (j - 1)) ir l e
  let b := runLower (Fuel.scanStep (f + 1) env n (.int j) a.1.1) ir a.1.2 a.2
  have old := descriptorSort_defined sort
  have hd := (pre.avs.2 av old).trans desc
  have hs := (descriptorSort_prefix pre.avs old).symm.trans sort
  have hl := descriptorSort_defined hs
  have pos : 0 < j := by have := (inv.scanPrefix av).1; dsimp [j]; omega
  dsimp only
  rw [advanceStep_run]
  intro ok
  have hb : b.2.unsupported = none := ok
  have ha := (fuelFlags (f + 1)).scanStep env n (.int j) a.1.1 ir a.1.2 a.2 hb
  obtain ⟨mid, tm, ea, _, prev⟩ := scanValue_typed dag typed ih st ty hd hi op hs ha
  have ad := (ea.avs.2 av hl).trans hd
  have asrt := (descriptorSort_prefix ea.avs hl).symm.trans hs
  have previous := prev.congr (y := fun σ assign => (evalAV ir a.1.2 σ assign av).apply (j - 1))
    (fun σ assign _ _ _ => congrArg (·.apply (j - 1)) (evalAV_extends ea.avs.2 hl).symm)
  obtain ⟨both, tb, eb, shape, value⟩ :=
    scanStep_typed dag typed ih mid tm ad hi op asrt pos previous hb
  have ha' := descriptorSort_defined asrt
  have bd := (eb.avs.2 av ha').trans ad
  have bsrt := (descriptorSort_prefix eb.avs ha').symm.trans asrt
  have ext := ea.trans eb
  have advance : j ≤ b.1.2.scans.getD av 0 + 1 := by
    have := ext.scans av
    change l.scans.getD av 0 ≤ b.1.2.scans.getD av 0 at this
    dsimp [j]; omega
  have val := value.congr (y := fun σ assign => (evalAV ir b.1.2 σ assign av).apply j)
    (fun σ assign _ _ _ => congrArg (·.apply j) (evalAV_extends eb.avs.2 ha').symm)
  have ⟨out, step⟩ := installScanSuccessor both bd advance val
  let dest := updateTop (insertCell b.1.2 av j b.1.1) av j
  have final : ArrayTyping ir (dest, b.2) :=
    ArrayTyping.installCell tb bsrt val.sort shape rfl rfl rfl
      (fun _ _ => insertCell_lookup _ _ _ _ _ _)
  refine ⟨⟨out, final⟩, ext.trans step, ?_⟩
  change j ≤ dest.scans.getD av 0
  simp only [dest, updateTop, Std.HashMap.getD_insert, beq_self_eq_true, ↓reduceIte]
  omega

private theorem cell_scan_positive_typed {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls : LState} {enc : Smt.Enc} {f av id : Nat} {s : Srt} {key : Array Tm} {k : Int}
    (ih : FuelSemantics ir (f - 1)) (inv : LoweringInvariant ir (ls, enc))
    (types : ArrayTyping ir (ls, enc)) (desc : ls.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (op : ir.nodes[id].op = .scan) (pos : 0 < k)
    (sort : descriptorSort ir ls av = some (.arr s)) (missing : ls.cells[(av, k)]? = none)
    (ok : (runLower (Fuel.cell (f + 3) av k) ir ls enc).2.unsupported = none)
    : TypedResult ir (ls, enc) s (fun σ assign => (evalAV ir ls σ assign av).apply k)
        (runLower (Fuel.cell (f + 3) av k) ir ls enc) := by
  let node := ir.nodes[id]
  let mid := runLower (Fuel.advanceScan (f + 1) av (bindEnv node.bvs key) node k) ir ls enc
  have need := scan_missing_above_top inv pos missing
  rw [cell_missing missing, cellRaw_scan_positive desc (getElem!_pos ir.nodes id hi) op pos] at ok ⊢
  cases found : mid.1.2.cells[(av, k)]? with
  | none =>
      dsimp only [mid, node] at found
      simp only [scanFinish, found, runLower_bind, runLower_lift] at ok
      exact (unsupported_ne_none _ mid.2 (FlagMonotone.defaultVal _ ir mid.1.2 _ ok)).elim
  | some v =>
      have eq : scanFinish av k node.srt.elem mid ir = ((v, mid.1.2), mid.2) := by
        simp only [scanFinish, found]
      rw [eq] at ok ⊢
      have advanced
          : (LoweringInvariant ir (mid.1.2, mid.2) ∧ ArrayTyping ir (mid.1.2, mid.2))
            ∧ LoweringExtension ir (ls, enc) (mid.1.2, mid.2)
            ∧ k ≤ mid.1.2.scans.getD av 0 := by
        cases f with
        | succ f => exact advanceScan_typed dag typed ih inv types desc hi op sort need ok
        | zero =>
            apply advanceScan_loop
              (inv := fun st => LoweringInvariant ir st ∧ ArrayTyping ir st) ⟨inv, types⟩
              need (advanceScan_limit need ok) _ ok
            intro off l e _ _ _
            dsimp only
            rw [advanceStep_run]
            intro impossible
            exact (exhausted_ne_none _ _ _ _ impossible).elim
      obtain ⟨⟨out, ty⟩, ext, _⟩ := advanced
      obtain ⟨elem, hsort, vtype, shape⟩ := ty.cells av k v found
      have old := descriptorSort_defined sort
      have eqSort := (descriptorSort_prefix ext.avs old).symm.trans sort
      cases Srt.arr.inj (Option.some.inj (hsort.symm.trans eqSort))
      obtain ⟨_, _, cached⟩ := out.cells av k v found
      have val : ValRefines ir (mid.1.2, mid.2) s v
          (fun σ assign => (evalAV ir ls σ assign av).apply k) :=
        ⟨vtype, fun σ assign hok hm fit => (cached.value_eq σ assign hok hm fit).trans
          (congrArg (·.apply k) (evalAV_extends ext.avs.2 old))⟩
      have sh : ValueShape ir mid.1.2 s v := by cases v <;> exact shape
      apply CellResult.cacheTyped (r := ((v, mid.1.2), mid.2)) sort ⟨out, ext, val⟩ ty sh
      intro bid path t h _
      rw [(ext.avs.2 av old).trans desc] at h
      cases h

end

private theorem TypedFrame.advance {ir : Ir} {origin a b : LState × Smt.Enc}
    (h : TypedFrame ir origin a) (inv : LoweringInvariant ir b) (ty : ArrayTyping ir b)
    (ext : LoweringExtension ir a b)
    : TypedFrame ir origin b :=
  ⟨inv, ty, h.2.2.1.trans ext.avs, h.2.2.2.trans ext.script⟩

private theorem FuelSemantics.readCell {ir : Ir} {f : Nat} (ih : FuelSemantics ir f)
    {st : LState × Smt.Enc} {l : LState} {e : Smt.Enc} {av : Nat} {s : Srt} {k : Int}
    (h : TypedFrame ir st (l, e)) (hs : descriptorSort ir l av = some (.arr s))
    (ok : (runLower (Fuel.cell f av k) ir l e).2.unsupported = none)
    : FramedCell ir st av k s (l, e) (runLower (Fuel.cell f av k) ir l e) := by
  obtain ⟨mid, tm, ext, shape, val⟩ := ih.cell av k s l e h.1 h.2.1 hs ok
  exact ⟨h.advance mid tm ext, ext, shape, val⟩

private def ArrayAction (ir : Ir) (st : LState × Smt.Enc) (s : Srt) (act : LM Nat)
    (d : Denotation) :=
  Refines ir (TypedFrame ir st) act
    fun av r =>
      descriptorSort ir r.1 av = some (.arr s) ∧ ValRefines ir r (.arr s) (.a av) d

private theorem arrayAction {ir : Ir} {f : Nat} (ih : FuelSemantics ir (f - 1))
    {st : LState × Smt.Enc} {env : BEnv} {t : Tm} {s : Srt}
    (sort : tmSort ir t = some (.arr s)) (binds : BindingTyping ir st env t)
    : ArrayAction ir st s (Fuel.lowerA f env t)
        (fun σ a => evalTm ir a (evalBEnv σ env) t) := by
  intro l e h
  dsimp only
  intro ok
  cases f with
  | zero =>
      unfold Fuel.lowerA at ok
      rw [runLower_bind] at ok
      exact (exhausted_ne_none _ _ _ _ ok).elim
  | succ f =>
      obtain ⟨mid, ty, ext, sort, value⟩ :=
        ih.lowerA sort h.1 h.2.1 (binds.extend h.2.2.1 h.2.2.2) ok
      exact ⟨h.advance mid ty ext, ext, sort, value⟩

private theorem storeOperands {ir : Ir} (typed : IrTyped ir) {l : LState} {e : Smt.Enc}
    {av id fi fv fa : Nat} {key : Array Tm} {s : Srt} (index : ScalarSemantics ir fi)
    (value : FuelSemantics ir fv) (array : FuelSemantics ir (fa - 1))
    (ty : ArrayTyping ir (l,e)) (sort : descriptorSort ir l av = some (.arr s))
    (hi : id < ir.nodes.size) (desc : l.avs[av]? = some (.node id key))
    (op : ir.nodes[id].op = .store)
    : let n := ir.nodes[id]
      let env := bindEnv n.bvs key
      let den := fun i σ a => evalTm ir a (evalBEnv σ env) n.args[i]!
      ScalarRefines ir (TypedFrame ir (l,e)) false (Fuel.lowerS fi env n.args[1]!) (den 1)
      ∧ ShapedAction ir (l,e) s (Fuel.lowerV fv env n.args[2]!) (den 2)
      ∧ ArrayAction ir (l,e) s (Fuel.lowerA fa env n.args[0]!) (den 0) := by
  have nodeSort : ir.nodes[id].srt = .arr s := by
    rw [descriptorSort, desc] at sort
    simpa [hi] using sort
  have ht := typed.typed id hi
  simp only [NodeTyped, op] at ht
  obtain ⟨elem, hs, sig⟩ := ht
  cases Srt.arr.inj (hs.symm.trans nodeSort)
  have saved := ty.captures av id key desc
  simp only [tmBvs, getElem?_pos ir.nodes id hi, Option.map_some, Option.getD_some] at saved
  have arg (i : Nat) (h : i < [Srt.arr s, .int, s].length) :
      tmSort ir ir.nodes[id].args[i]! = some [Srt.arr s, .int, s][i] ∧
      BindingTyping ir (l,e) (bindEnv ir.nodes[id].bvs key) ir.nodes[id].args[i]! := by
    obtain ⟨ha, he⟩ := operand_get h sig
    rw [getElem!_pos ir.nodes[id].args i ha]
    exact ⟨he, saved.operand_unbound typed hi ha (by simp [operandScope, op])⟩
  exact ⟨
    index false (arg 1 (by simp)).1 (arg 1 (by simp)).2,
    value.shaped (arg 2 (by simp)).1 (arg 2 (by simp)).2,
    arrayAction array (arg 0 (by simp)).1 (arg 0 (by simp)).2
  ⟩

private theorem select_typed {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir) {f av : Nat}
    (values : FuelSemantics ir f) (arrays : FuelSemantics ir (f - 1))
    (indices : ScalarSemantics ir (f - 1))
    {l : LState} {e : Smt.Enc} {i : Tm} {s : Srt} {x : Denotation}
    (inv : LoweringInvariant ir (l,e)) (ty : ArrayTyping ir (l,e))
    (sort : descriptorSort ir l av = some (.arr s)) (idx : AtomRefines ir (l,e) false i x)
    (ok : (runLower (Fuel.selectAt (f + 1) av i) ir l e).2.unsupported = none)
    : TypedResult ir (l,e) s (fun σ a => (evalAV ir l σ a av).apply (x σ a).asInt)
        (runLower (Fuel.selectAt (f + 1) av i) ir l e) := by
  have result := selectAt_refines_of_walk (f := f) (TypedFrame.start inv ty) idx (s := s)
    (fun _ _ _ h pre => values.readCell h ((descriptorSort_prefix pre (descriptorSort_defined sort)).symm.trans sort))
  apply (fun ⟨mid, ext, val⟩ => ⟨mid.1, mid.2.1, ext, val.shape, val.val⟩) (result ?_ ok)
  intro j e' st hv
  dsimp only
  intro supported
  apply selectWalk_refines_of_step st sort hv ?_ ?_ supported
  · intro l' e'' off p h pre live cur
    rcases p with ⟨pick, current⟩
    change pick = none at live
    subst pick
    dsimp only
    intro pass
    cases f with
    | zero =>
        simp only [selectWalkStep, Fuel.storeAt.eq_2, exhausted, runLower_bind, runLower_lift, runLower_pure] at pass
        exact (unsupported_ne_none _ _ pass).elim
    | succ f =>
        have offset σ (hm : Smt.Models σ e''.cmds) : Smt.intVal ((.ref j : Tm).eval σ) =
            Smt.intVal (((Smt.offsetOf (.ref j)).run e').1.1.eval σ) + ((Smt.offsetOf (.ref j)).run e').1.2 :=
          congrArg Smt.intVal ((Smt.offsetOf_spec st.wf hv.sort).eval σ (pre.script.models hm))
        obtain ⟨mid, ext, res⟩ :=
          selectWalkStep_refines dag typed (TypedFrame.start h.1 h.2.1) h.2.1 cur
            (hv.mono pre) offset off
            (fun id hi k desc op =>
              storeOperands typed indices values arrays h.2.1 cur.1 hi desc op)
            pass
        exact ⟨h.advance mid.1 mid.2.1 ext, ext, res⟩
  · intro ls enc cur _ sort l' e'' k h pre
    exact values.readCell h ((descriptorSort_prefix pre (descriptorSort_defined sort)).symm.trans sort)

private theorem supported_left {α β : Type} {ir : Ir} {ls : LState} {enc : Smt.Enc}
    {m : LM α} {g : α → LM β} (ok : (runLower (m >>= g) ir ls enc).2.unsupported = none)
    (hg : ∀ a, FlagMonotone (g a))
    : (runLower m ir ls enc).2.unsupported = none := by
  rw [runLower_bind] at ok
  exact hg _ ir _ _ ok

set_option maxHeartbeats 600000 in
private theorem cell_skip_ok {ir : Ir} {ls : LState} {enc : Smt.Enc} {f av : Nat}
    {k : Int} (miss : ls.cells[(av,k)]? = none)
    (ok : (runLower (Fuel.cell (f + 2) av k) ir ls enc).2.unsupported = none)
    : (runLower (Fuel.skipStores f av k) ir ls enc).2.unsupported = none := by
  rw [cell_missing miss] at ok
  change (runLower (Fuel.cellRaw (f+1) av k) ir ls enc).2.unsupported = none at ok
  rw [Fuel.cellRaw.eq_1] at ok
  apply supported_left ok
  intro a
  repeat' first
    | with_reducible apply (fuelFlags f).lowerS
    | with_reducible apply (fuelFlags f).lowerV
    | with_reducible apply (fuelFlags f).lowerA
    | with_reducible apply (fuelFlags f).cell
    | with_reducible apply (fuelFlags f).storeAt
    | with_reducible apply (fuelFlags f).advanceScan
    | with_reducible apply FlagMonotone.baseCell
    | with_reducible apply FlagMonotone.defaultVal
    | with_reducible apply FlagMonotone.iteVal
    | lower_flag_step

private theorem cell_store_typed {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {l : LState} {e : Smt.Enc} {av id f : Nat} {key : Array Tm} {s : Srt} {k : Int}
    (small : FuelSemantics ir (f - 1)) (next : FuelSemantics ir f)
    (values : FuelSemantics ir (f + 1)) (inv : LoweringInvariant ir (l,e))
    (ty : ArrayTyping ir (l,e)) (desc : l.avs[av]? = some (.node id key))
    (hi : id < ir.nodes.size) (op : ir.nodes[id].op = .store)
    (sort : descriptorSort ir l av = some (.arr s)) (miss : l.cells[(av,k)]? = none)
    (ok : (runLower (Fuel.cell (f + 3) av k) ir l e).2.unsupported = none)
    : TypedResult ir (l,e) s (fun σ a => (evalAV ir l σ a av).apply k)
        (runLower (Fuel.cell (f + 3) av k) ir l e) := by
  let mid := runLower (Fuel.skipStores (f+1) av k) ir l e
  have skipOK := cell_skip_ok miss ok
  have skip := skipStores_refines_of_step (f := f) (TypedFrame.start inv ty) sort (k := k) (fun l' e' off cur st keep => by
    dsimp only
    intro pass
    obtain ⟨mid, ext, result⟩ := skipStep_refines dag typed (TypedFrame.start st.1 st.2.1) st.2.1 keep off
      (fun id hi key desc op => by
        have h := storeOperands (fa := f) typed (scalarSemantics_of_prev small) next small st.2.1 keep.1 hi desc op
        exact ⟨h.1, h.2.2⟩) pass
    exact ⟨st.advance mid.1 mid.2.1 ext, ext, result⟩) skipOK
  obtain ⟨after, pre, keep⟩ := skip
  suffices done : FramedCell ir (l,e) av k s (l,e) (runLower (Fuel.cell (f+3) av k) ir l e) by
    exact ⟨done.1.1, done.1.2.1, done.2.1, done.2.2.shape, done.2.2.val⟩
  by_cases same : mid.1.1 = av
  · have old := descriptorSort_defined sort
    have md := (pre.avs.2 av old).trans desc
    have ms := (descriptorSort_prefix pre.avs old).symm.trans sort
    apply cell_store_refines_of_body desc hi op sort same md miss (fun _ => ⟨after, pre⟩) _ ok
    dsimp only
    intro _ pass
    obtain ⟨idx, val, base⟩ := storeOperands (fa := f + 1) typed (scalarSemantics_of_prev (f := f+1) next)
      values next after.2.1 ms hi md op
    have arity : 2 < ir.nodes[id].args.size := by
      have h := typed.typed id hi
      simp only [NodeTyped, op] at h
      obtain ⟨_, _, sig⟩ := h
      exact (operand_get (i := 2) (by simp) sig).1
    obtain ⟨out, ext, res⟩ := storeBody_refines (f := f+1) (k := k) dag (TypedFrame.start after.1 after.2.1) desc hi op arity
      idx val base (fun root l' e' j st hs hj => by
        dsimp only
        intro supported
        apply shadowLoop_refines st hs _ supported
        intro off cur l'' e'' h le current
        dsimp only
        intro hk
        obtain ⟨out, step, res⟩ := shadowStep_refines dag typed (TypedFrame.start h.1 h.2.1) h.2.1 current (hj.mono le)
          (fun id hi key desc op => by
            have so := storeOperands (fa := f+1) typed (scalarSemantics_of_prev small) next next h.2.1 current.1 hi desc op
            exact ⟨so.1, so.2.2⟩) hk
        exact ⟨h.advance out.1 out.2.1 step, step, res⟩)
      (fun _ _ _ h hs => values.readCell h hs) pass
    exact ⟨after.advance out.1 out.2.1 ext, ext, res⟩
  · exact cell_skipped_refines sort miss same (fun _ => ⟨after, pre, keep⟩)
      (fun st sort => values.readCell st sort) (fun _ _ h => by rw [desc] at h; cases h) ok

private theorem compute_select_typed {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {f id : Nat} (ih : FuelSemantics ir f) (small : FuelSemantics ir (f - 1))
    (indices : ScalarSemantics ir (f - 1)) {l : LState} {e : Smt.Enc} {env : BEnv}
    (hi : id < ir.nodes.size) (op : ir.nodes[id].op = .select)
    (inv : LoweringInvariant ir (l,e)) (ty : ArrayTyping ir (l,e))
    (binds : BindingTyping ir (l,e) env (.ref id))
    (ok
      : (runLower (Fuel.compute (f + 2) env id ir.nodes[id]) ir l e).2.unsupported = none)
    : TypedResult ir (l,e) ir.nodes[id].srt
        (fun σ a => evalTm ir a (evalBEnv σ env) (.ref id))
        (runLower (Fuel.compute (f + 2) env id ir.nodes[id]) ir l e) := by
  let n := ir.nodes[id]
  have sig := typed.typed id hi
  simp only [NodeTyped, op] at sig
  have arg (i : Nat) (h : i < [Srt.arr n.srt, .int].length) :
      tmSort ir n.args[i]! = some [Srt.arr n.srt, .int][i] ∧ BindingTyping ir (l,e) env n.args[i]! := by
    obtain ⟨ha, he⟩ := operand_get h sig
    rw [getElem!_pos n.args i ha]
    exact ⟨he, binds.operand_unbound typed hi ha (by simp [operandScope, op])⟩
  let a := runLower (Fuel.lowerA (f+1) env n.args[0]!) ir l e
  let b := runLower (Fuel.lowerS (f+1) env n.args[1]!) ir a.1.2 a.2
  dsimp only [TypedResult]
  rw [Fuel.compute.eq_1, op, runLower_bind, runLower_bind] at ok ⊢
  have hb := (fuelFlags (f+1)).selectAt a.1.1 b.1.1 ir b.1.2 b.2 ok
  have ha := (fuelFlags (f+1)).lowerS env n.args[1]! ir a.1.2 a.2 hb
  obtain ⟨ma, ta, ea, sort, va⟩ := ih.lowerA (arg 0 (by simp)).1 inv ty (arg 0 (by simp)).2 ha
  obtain ⟨mb, tb, eb, idx⟩ := ih.lowerS false (arg 1 (by simp)).1 ma ta ((arg 1 (by simp)).2.mono ea) hb
  have hs := (descriptorSort_prefix eb.avs (descriptorSort_defined sort)).symm.trans sort
  obtain ⟨out, ty, step, sh, res⟩ := select_typed dag typed ih small indices mb tb hs idx ok
  refine ⟨out, ty, ea.trans (eb.trans step), sh, res.congr ?_⟩
  intro σ assign hok hm fit
  have base := (va.mono eb).value_eq σ assign hok (step.script.models hm) (step.restrict σ assign fit)
  change evalAV ir b.1.2 σ assign a.1.1 = _ at base
  rw [evalTm_ref_node dag assign _ hi]
  simp only [evalOp, op, operand_default sig (i := 0) (by simp), operand_default sig (i := 1) (by simp)]
  exact congrArg
    (fun v : IrVal => v.apply (evalTm ir assign (evalBEnv σ env) n.args[1]!).asInt) base

section

attribute [local irreducible] runLower

private theorem compute_succ {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir) (f : Nat)
    (sem : ∀ i ≤ f, FuelSemantics ir i)
    : ComputeRefinement ir (f + 1) := by
  intro env id hi l e nb nv inv ty binds
  dsimp only
  intro ok
  have scalar : ScalarSemantics ir f := scalarSemantics_of_prev (f := f) (sem _ (by omega))
  have wt := typed.typed id hi
  cases op : ir.nodes[id].op with
  | var lo up => exact (nv lo up op).elim
  | bvar => exact (nb op).elim
  | zero s =>
      simp only [NodeTyped, op] at wt
      exact compute_zero_typed dag hi op wt.1 inv ty ok
  | arrVar lo up =>
      simp only [NodeTyped, op] at wt
      obtain ⟨s, hs⟩ := wt.1
      exact compute_arrVar_typed dag hi op hs inv ty ok
  | store | lam | scan =>
      simp only [NodeTyped, op] at wt
      obtain ⟨_, hs, _⟩ := wt
      exact compute_array_node_typed dag typed hi (by simp [op]) hs inv ty binds ok
  | not => exact compute_not_typed dag typed scalar hi op inv ty binds ok
  | mul2 => exact compute_double_typed dag typed scalar hi op inv ty binds ok
  | eq => exact compute_eq_typed dag typed scalar hi op inv ty binds ok
  | count => exact compute_count_typed dag typed scalar hi op inv ty binds ok
  | and => exact compute_logic_typed dag typed scalar hi true op inv ty binds ok
  | or => exact compute_logic_typed dag typed scalar hi false op inv ty binds ok
  | ite =>
      exact compute_ite_typed dag typed scalar (sem f (by omega)) hi op inv ty binds ok
  | add => exact compute_intBin_typed dag typed scalar hi .add op inv ty binds ok
  | sub => exact compute_intBin_typed dag typed scalar hi .sub op inv ty binds ok
  | le => exact compute_intBin_typed dag typed scalar hi .le op inv ty binds ok
  | min => exact compute_intBin_typed dag typed scalar hi .min op inv ty binds ok
  | max => exact compute_intBin_typed dag typed scalar hi .max op inv ty binds ok
  | fold kind =>
      rw [Fuel.compute.eq_1, op] at ok ⊢
      cases f with
      | zero => exact (exhausted_ne_none _ _ _ _ ok).elim
      | succ f =>
          exact fold_typed dag typed (scalarSemantics_of_prev (sem _ (by omega)))
            (sem f (by omega)) hi op inv ty binds ok
  | select =>
      cases f with
      | zero =>
          rw [Fuel.compute.eq_1, op, runLower_bind, runLower_bind] at ok
          exact (exhausted_ne_none _ _ _ _ ok).elim
      | succ f =>
          exact compute_select_typed dag typed (sem f (by omega)) (sem _ (by omega))
            (scalarSemantics_of_prev (sem _ (by omega))) hi op inv ty binds ok

/-- Prove term, cell, node and operator refinement together, following the lowerer's fuel. -/
private theorem allFuel {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir) (f : Nat)
    : FuelSemantics ir f ∧ NodeRefinement ir f ∧ ComputeRefinement ir f := by
  induction f using Nat.strongRecOn with
  | ind f ih =>
      cases f with
      | zero =>
          exact ⟨fuelSemantics_zero ir, nodeRefinement_zero ir, computeRefinement_zero ir⟩
      | succ f =>
          have sem (i : Nat) (h : i ≤ f) := (ih i (by omega)).1
          refine ⟨
            ⟨lowerV_succ (ih f (by omega)).2.1, ?_⟩,
            lowerNode_succ dag typed (ih f (by omega)).2.2,
            compute_succ dag typed f sem
          ⟩
          intro av k s l e inv ty sort
          dsimp only
          intro ok
          cases found : l.cells[(av,k)]? with
          | some v => exact FuelSemantics.cached inv ty sort found
          | none =>
              cases f with
              | zero =>
                  rw [cell_missing found] at ok
                  exact (exhausted_ne_none _ _ _ _ ok).elim
              | succ f =>
                  cases f with
                  | zero => exact (exhausted_ne_none _ _ _ _ (cell_skip_ok found ok)).elim
                  | succ f =>
                      have old := descriptorSort_defined sort
                      generalize hd : l.avs[av] = d
                      have desc := (getElem?_pos l.avs av old).trans (congrArg some hd)
                      cases d with
                      | zero r =>
                          obtain rfl : r = .arr s := by simpa only [descriptorSort, desc, Option.some.injEq] using sort
                          exact cell_zero_refines f inv ty desc found ok
                      | base id p => exact cell_base_typed typed inv ty desc sort found
                      | ite c a b =>
                          exact cell_ite_typed (sem (f + 1) (by omega)) inv ty desc sort
                            found ok
                      | node id key =>
                          obtain ⟨hi, _, _, _, h⟩ := ty.descriptors av (.node id key) desc
                          rcases h with store | lam | scan
                          · exact cell_store_typed dag typed (sem _ (by omega))
                              (sem f (by omega)) (sem (f + 1) (by omega)) inv ty desc hi
                              store sort found ok
                          · exact cell_lam_typed dag typed (sem (f + 1) (by omega)) inv ty
                              desc hi lam sort found ok
                          · by_cases hk : k ≤ 0
                            · exact cell_scan_initial_typed dag typed
                                (sem (f + 1) (by omega)) inv ty desc hi scan hk sort found
                                ok
                            · exact cell_scan_positive_typed dag typed (sem _ (by omega))
                                inv ty desc hi scan (by omega) sort found ok

end

private theorem runTerm_var (ir : Ir) (ls : LState) (enc : Smt.Enc) (id : Nat)
    (h : id < ir.nodes.size) (lo hi : Option Int) (hop : ir.nodes[id].op = .var lo hi)
    (hb : ir.nodes[id].bvs = #[])
    : runTerm ir (ls, enc) (.ref id)
      = match ls.memo[id]? with
        | some (.s t) => ((t, ls), enc)
        | some (.a _) =>
            (
              (.int 0, ls),
              ((Smt.unsupported "an array where a scalar was expected").run enc).2
            )
        | none =>
            let r := (Smt.declare (ir.nodes[id].srt == .bool) lo hi).run enc
            ((r.1, recordScalar ls id r.1), r.2) := by
  change runLower (Fuel.lowerS LOWER_FUEL {} (.ref id)) ir ls enc = _
  rw [show LOWER_FUEL = (LOWER_FUEL - 4).succ.succ.succ.succ from rfl, Fuel.lowerS.eq_1,
    Fuel.lowerV.eq_1, Fuel.lowerNode.eq_1]
  have hlo : (ir.nodes[id].op == .bvar) = false := by simp [hop]
  have he : ir.nodes[id].bvs.isEmpty = true := by simp [hb]
  simp only [runLower_bind, runLower_read, getElem!_pos ir.nodes id h, hlo, he,
    Bool.false_eq_true, ↓reduceIte, runLower_get]
  cases ls.memo[id]? with
  | none =>
      simp only [Fuel.compute.eq_1, hop, runLower_bind, runLower_lift, runLower_pure,
        runLower_modify, recordScalar]
  | some v =>
      cases v <;> simp only [runLower_pure, runLower_bind, runLower_lift]

theorem BooleanTermRefines.literal (ir : Ir) (state : LState × Smt.Enc) (wf : state.2.WF)
    (b : Bool)
    : BooleanTermRefines ir state (.bool b) := by
  constructor
  · simpa only [runTerm_bool] using wf
  · simp [runTerm_bool, Smt.AtomSort]
  · simp [runTerm_bool]
  · simp [runTerm_bool, ofSmt, SmtAst.Atom.eval, evalTm]

private def ScalarMemo (ls : LState) : Prop :=
  ∀ id av : Nat, ls.memo[id]? ≠ some (Val.a av)

private theorem scalarMemo_recordScalar {ls : LState} (hm : ScalarMemo ls) (id : Nat)
    (t : Tm)
    : ScalarMemo (recordScalar ls id t) := by
  intro i av
  rw [recordScalar_lookup]
  by_cases h : id = i
  · simp [h]
  · simpa [h] using hm i av

private theorem booleanVar_refines {ir : Ir} (dag : IrWF ir) (typed : IrTyped ir)
    {ls : LState} {enc : Smt.Enc} (wf : enc.WF) (st : InputState ir ls enc)
    (hm : ScalarMemo ls) {id : Nat} (h : id < ir.nodes.size) {lo hi : Option Int}
    (hop : ir.nodes[id].op = .var lo hi) (hs : ir.nodes[id].srt = .bool)
    : BooleanTermRefines ir (ls, enc) (.ref id)
      ∧ InputState ir (runTerm ir (ls, enc) (.ref id)).1.2
          (runTerm ir (ls, enc) (.ref id)).2
      ∧ ScalarMemo (runTerm ir (ls, enc) (.ref id)).1.2 := by
  have hty := typed.typed id h
  simp only [NodeTyped, hop] at hty
  have he := runTerm_var ir ls enc id h lo hi hop hty.2.2.1
  have hval (assign : Nat → IrVal) : evalClosed ir assign (.ref id) = assign id := by
    simp only [evalTm_ref_node dag assign _ h, evalOp, hop]
  cases hlookup : ls.memo[id]? with
  | some v =>
      cases v with
      | a av => exact (hm id av hlookup).elim
      | s t =>
          have hd := st.scalar id h lo hi t hop hlookup
          have he' : runTerm ir (ls, enc) (.ref id) = ((t, ls), enc) := by
            simpa [hlookup] using he
          refine ⟨⟨?_, ?_, ?_, ?_⟩, ?_⟩
          · simpa only [he'] using wf
          · simpa [he', hs] using hd.atomSort
          · simp [he']
          · intro assign σ _ _ fit
            rw [he'] at fit ⊢
            exact (fit.scalar id h lo hi t hop hlookup).symm.trans (hval assign).symm
          · simpa only [he'] using And.intro st hm
  | none =>
      let r := (Smt.declare (ir.nodes[id].srt == .bool) lo hi).run enc
      have he' : runTerm ir (ls, enc) (.ref id) = ((r.1, recordScalar ls id r.1), r.2) := by
        simpa only [hlookup] using he
      have hr := Smt.declare_spec wf (ir.nodes[id].srt == .bool) lo hi
      have hd := declare_declared wf hty.1 hty.2.2.2
      refine ⟨⟨?_, ?_, ?_, ?_⟩, ?_⟩
      · simpa only [he'] using hr.wf
      · simpa [he', r, hs] using hr.sort
      · intro assign hok
        rw [he']
        exact (recordScalar_extension wf st h hop hlookup hty.1).models hok
      · intro assign σ _ _ hfit
        rw [he'] at hfit ⊢
        exact (((recordScalar_fits h hop hlookup).mp hfit).2).symm.trans
          (hval assign).symm
      · rw [he']
        exact ⟨(st.mono hr.extension).recordScalar h hop hd, scalarMemo_recordScalar hm id r.1⟩

private def lowerCmds (ir : Ir) (state : LState × Smt.Enc) : List Cmd → LState × Smt.Enc
  | [] => state
  | cmd :: cmds =>
      if state.2.falsified.isSome || state.2.unsupported.isSome then
        state
      else
        lowerCmds ir (runLM ir (lowerCmd cmd) state.1 state.2) cmds

private theorem lowerCmds_eq (ir : Ir) (state : LState × Smt.Enc) (cmds : List Cmd)
    : lowerCmds ir state cmds
      = (forIn cmds state
            fun cmd (st : LState × Smt.Enc) =>
              if st.2.falsified.isSome || st.2.unsupported.isSome then
                pure (ForInStep.done st)
              else
                pure (ForInStep.yield (runLM ir (lowerCmd cmd) st.1 st.2))
          : Id _).run := by
  induction cmds generalizing state with
  | nil => simp [lowerCmds]
  | cons cmd cmds ih =>
      rw [List.forIn_cons]
      by_cases h : (state.2.falsified.isSome || state.2.unsupported.isSome) = true
      · simp [lowerCmds, h]
      · simpa [lowerCmds, h] using ih (runLM ir (lowerCmd cmd) state.1 state.2)

private theorem lower_eq_lowerCmds (ir : Ir) (supported : ir.unsupported = none)
    : Gen.Dag.lower ir {} = lowerCmds ir ({}, {}) ir.cmds.toList := by
  rw [lowerCmds_eq]
  simp only [Gen.Dag.lower, ← Array.forIn_toList, supported]
  rfl

private theorem lowerCmds_unsup (ir : Ir) (state : LState × Smt.Enc) (cmds : List Cmd)
    (h : (lowerCmds ir state cmds).2.unsupported = none)
    : state.2.unsupported = none := by
  cases he : state.2.unsupported with
  | none => rfl
  | some _ =>
      cases cmds <;> simp [lowerCmds, he] at h

/--
Composition of the per-command refinement. A stopped falsified prefix is handled
without requiring a specification of commands that lowering never visits.
-/
private theorem lowerCmds_refines (ir : Ir) (inv : LState × Smt.Enc → Prop)
    (wf : ∀ state, inv state → state.2.WF)
    (step
      : ∀ state cmd,
          inv state
          → cmd ∈ ir.cmds.toList
          → let out := runLM ir (lowerCmd cmd) state.1 state.2
            out.2.unsupported = none
            → inv out
              ∧ ∀ assign,
                  AssignOK ir assign
                  → (FitsModel ir out.1 out.2 assign
                      ↔ FitsModel ir state.1 state.2 assign ∧ CmdHolds ir assign cmd))
    (state : LState × Smt.Enc) (cmds : List Cmd)
    (hinv : inv state) (hcmd : ∀ cmd ∈ cmds, cmd ∈ ir.cmds.toList)
    (hs : (lowerCmds ir state cmds).2.unsupported = none)
    : let out := lowerCmds ir state cmds
      inv out
      ∧ ∀ assign,
          AssignOK ir assign
          → (FitsModel ir out.1 out.2 assign
              ↔ FitsModel ir state.1 state.2 assign
                ∧ ∀ cmd ∈ cmds, CmdHolds ir assign cmd) := by
  induction cmds generalizing state with
  | nil => simp [lowerCmds, hinv]
  | cons cmd cmds ih =>
      have hsu := lowerCmds_unsup ir state (cmd :: cmds) hs
      cases hf : state.2.falsified with
      | some _ =>
          simp only [lowerCmds, hf, Option.isSome_some, Bool.true_or, ↓reduceIte]
          refine ⟨hinv, fun assign _ => ⟨?_, And.left⟩⟩
          intro ⟨σ, hm, _⟩
          exact ((wf state hinv).notSat (by simp [hf]) ⟨σ, hm⟩).elim
      | none =>
          simp only [lowerCmds, hf, hsu, Option.isSome_none, Bool.or_self,
            Bool.false_eq_true, ↓reduceIte]
            at hs ⊢
          let mid := runLM ir (lowerCmd cmd) state.1 state.2
          have hsm : mid.2.unsupported = none := lowerCmds_unsup ir mid cmds hs
          obtain ⟨hmid, hstep⟩ := step state cmd hinv (hcmd cmd (by simp)) hsm
          obtain ⟨hout, he⟩ :=
            ih mid hmid (fun c hc => hcmd c (List.mem_cons_of_mem _ hc)) hs
          refine ⟨hout, fun assign hok => ?_⟩
          rw [he assign hok, hstep assign hok]
          simp only [List.mem_cons]
          constructor
          · rintro ⟨⟨hm, hc⟩, htail⟩
            exact ⟨hm, fun c h => h.elim (fun h => h ▸ hc) (htail c)⟩
          · rintro ⟨hm, hall⟩
            exact ⟨⟨hm, hall cmd (.inl rfl)⟩, fun c hc => hall c (.inr hc)⟩

/--
Lift a model relation for each lowered command to the whole script.
The state invariant must permit completing every SMT model to an in-bounds input
assignment that preserves the values of the declarations lowering emitted.
-/
theorem lower_exact_of_steps (ir : Ir) (inv : LState × Smt.Enc → Prop)
    (init : inv ({}, {}))
    (wf : ∀ state, inv state → state.2.WF)
    (completion
      : ∀ state,
          inv state
          → ∀ σ,
              Smt.Models σ state.2.cmds
              → ∃ assign, AssignOK ir assign ∧ InputsFit ir state.1 σ assign)
    (step
      : ∀ state cmd,
          inv state
          → cmd ∈ ir.cmds.toList
          → let out := runLM ir (lowerCmd cmd) state.1 state.2
            out.2.unsupported = none
            → inv out
              ∧ ∀ assign,
                  AssignOK ir assign
                  → (FitsModel ir out.1 out.2 assign
                      ↔ FitsModel ir state.1 state.2 assign ∧ CmdHolds ir assign cmd))
    (hir : ir.unsupported = none) (henc : (Gen.Dag.lower ir {}).2.unsupported = none)
    : (Gen.Dag.lower ir {}).2.WF
      ∧ (SmtAst.Sat (Gen.Dag.lower ir {}).2.cmds ↔ ∃ assign, IrModels ir assign) := by
  rw [lower_eq_lowerCmds ir hir] at henc ⊢
  let out := lowerCmds ir ({}, {}) ir.cmds.toList
  have ⟨hout, hm⟩ := lowerCmds_refines ir inv wf step ({}, {}) ir.cmds.toList init (fun _ h => h) henc
  refine ⟨wf out hout, ?_⟩
  constructor
  · intro ⟨σ, hσ⟩
    obtain ⟨assign, hok, hfit⟩ := completion out hout σ hσ
    exact ⟨assign, hok, ((hm assign hok).mp ⟨σ, hσ, hfit⟩).2⟩
  · intro ⟨assign, hok, hcmd⟩
    have empty : FitsModel ir {} {} assign := by
      refine ⟨fun _ => .int 0, by simp [Smt.Models], ⟨?_, ?_⟩⟩
      · intro _ _ _ _ _ _ h
        simp at h
      · intro _ _ _ _ h
        simp at h
    obtain ⟨σ, hσ, _⟩ := (hm assign hok).mpr ⟨empty, hcmd⟩
    exact ⟨σ, hσ⟩

private theorem ArrayTyping.clearBound {ir : Ir} {ls : LState} {enc : Smt.Enc}
    (h : ArrayTyping ir (ls, enc))
    : ArrayTyping ir ({ls with bound := {}}, enc) := by
  apply h.recache (out := {ls with bound := {}}) rfl rfl h.memoShape
  intro _ _ _ _ found
  simp at found

private theorem lower_exact_of_fuel (ir : Ir) (dag : IrWF ir)
    (typed : IrTyped ir) (nonempty : IrBoundsNonempty ir)
    (sem : FuelSemantics ir (LOWER_FUEL - 1))
    (hir : ir.unsupported = none) (henc : (Gen.Dag.lower ir {}).2.unsupported = none)
    : (Gen.Dag.lower ir {}).2.WF
      ∧ (SmtAst.Sat (Gen.Dag.lower ir {}).2.cmds ↔ ∃ assign, IrModels ir assign) := by
  apply lower_exact_of_steps ir (fun st => LoweringInvariant ir st ∧ ArrayTyping ir st)
  · exact ⟨LoweringInvariant.empty ir, ArrayTyping.empty ir _⟩
  · exact fun _ h => h.1.wf
  · intro state h σ hm
    exact ⟨_, h.1.input.completion typed nonempty hm⟩
  · intro state hcmd hinv hc
    dsimp only
    intro supported
    rcases state with ⟨ls, enc⟩
    obtain ⟨st, arrays⟩ := hinv
    cases hcmd with
    | instr i =>
        simp only [runInstr, and_true, CmdHolds]
        let out := {enc with instruction := i}
        have he : enc.Extends out := ⟨Nat.le_refl _, fun _ _ => rfl, fun _ h => h⟩
        refine ⟨⟨(st.extendSmt (instruction_wf st.wf i) he).clearBound,
          (arrays.extendSmt he).clearBound⟩, ?_⟩
        exact fun _ _ => ⟨fun ⟨σ, hm, fit⟩ => ⟨σ, hm, fit.scalar, fit.cell⟩,
          fun ⟨σ, hm, fit⟩ => ⟨σ, hm, fit.scalar, fit.cell⟩⟩
    | require t desc =>
        have ⟨_, closed, sort⟩ := typed.requires t desc hc
        have hsu : (runTerm ir (ls, enc) t).2.unsupported = none := by
          rw [runRequire] at supported
          let r := runTerm ir (ls, enc) t
          change ((Smt.require r.1.1 desc).run r.2).2.unsupported = none at supported
          exact (KeepsFlag.require r.1.1 desc r.2) ▸ supported
        obtain ⟨hr, hm, ht⟩ := sem.closedBool dag typed sort closed st arrays hsu
        refine ⟨?_, fun _ hok => hr.require desc _ hok⟩
        rw [runRequire]
        have spec := Smt.require_spec hr.wf hr.sort desc
        exact ⟨(hm.narrow spec).clearBound, (ht.extendSmt spec.extension).clearBound⟩
  · exact hir
  · exact henc

/-- Successful lowering of a well-typed DAG with inhabited input domains is equisatisfiable. -/
theorem lower_exact (ir : Ir) (dag : IrWF ir) (typed : IrTyped ir)
    (nonempty : IrBoundsNonempty ir) (hir : ir.unsupported = none)
    (henc : (Gen.Dag.lower ir {}).2.unsupported = none)
    : SmtAst.Sat (Gen.Dag.lower ir {}).2.cmds ↔ ∃ assign, IrModels ir assign :=
  (lower_exact_of_fuel ir dag typed nonempty (allFuel dag typed _).1 hir henc).2

/-- Lowering records a contradiction only if its commands already exclude every model. -/
theorem lower_falsified (ir : Ir) (dag : IrWF ir) (typed : IrTyped ir)
    (nonempty : IrBoundsNonempty ir) (hir : ir.unsupported = none)
    (henc : (Dag.lower ir {}).2.unsupported = none)
    : (Dag.lower ir {}).2.falsified.isSome → ¬ SmtAst.Sat (Dag.lower ir {}).2.cmds :=
  (lower_exact_of_fuel ir dag typed nonempty (allFuel dag typed _).1 hir henc).1.notSat

/-- Every satisfiable lowered script has a satisfying IR assignment. -/
theorem lower_sound (ir : Ir) (dag : IrWF ir) (typed : IrTyped ir)
    (nonempty : IrBoundsNonempty ir) (hir : ir.unsupported = none)
    (henc : (Gen.Dag.lower ir {}).2.unsupported = none)
    : SmtAst.Sat (Gen.Dag.lower ir {}).2.cmds → ∃ assign, IrModels ir assign :=
  (lower_exact ir dag typed nonempty hir henc).mp

/-- Every satisfiable IR admits a model of its successfully lowered script. -/
theorem lower_complete (ir : Ir) (dag : IrWF ir) (typed : IrTyped ir)
    (nonempty : IrBoundsNonempty ir) (hir : ir.unsupported = none)
    (henc : (Gen.Dag.lower ir {}).2.unsupported = none)
    : (∃ assign, IrModels ir assign) → SmtAst.Sat (Gen.Dag.lower ir {}).2.cmds :=
  (lower_exact ir dag typed nonempty hir henc).mpr

/-- A Boolean literal or an input, as opposed to a computed term. -/
def DirectBoolean (ir : Ir) : Tm → Prop
  | .bool _ => True
  | .int _ => False
  | .ref id =>
      ∃ (h : id < ir.nodes.size) (lo hi : Option Int),
        ir.nodes[id].op = .var lo hi ∧ ir.nodes[id].srt = .bool

/-- Exactness for scripts whose requirements are literals or direct Boolean inputs. -/
theorem lower_exact_direct (ir : Ir) (dag : IrWF ir) (typed : IrTyped ir)
    (nonempty : IrBoundsNonempty ir)
    (direct : ∀ t d, .require t d ∈ ir.cmds.toList → DirectBoolean ir t)
    (hir : ir.unsupported = none) (henc : (Gen.Dag.lower ir {}).2.unsupported = none)
    : SmtAst.Sat (Gen.Dag.lower ir {}).2.cmds ↔ ∃ assign, IrModels ir assign := by
  apply And.right (a := (Dag.lower ir {}).2.WF)
  apply lower_exact_of_steps ir
    (fun (ls, enc) => enc.WF ∧ InputState ir ls enc ∧ ScalarMemo ls)
  · exact ⟨Smt.Enc.WF_empty, InputState.empty ir {}, by simp [ScalarMemo]⟩
  · exact fun _ h => h.1
  · intro state h σ hm
    exact ⟨_, h.2.1.completion typed nonempty hm⟩
  · intro state cmd hinv hc
    dsimp only
    intro _
    rcases state with ⟨ls, enc⟩
    cases cmd with
    | instr i =>
        simp only [runInstr, and_true, CmdHolds]
        refine ⟨⟨instruction_wf hinv.1 i, ?_, fun id av => hinv.2.2 id av⟩,
          fun assign _ => ⟨?_, ?_⟩⟩
        · refine ⟨hinv.2.1.coherent, ?_, ?_⟩
          · intro id hi lo up t hop hm
            have h := hinv.2.1.scalar id hi lo up t hop hm
            exact ⟨h.atomSort, h.valid⟩
          · intro id p k t hm
            obtain ⟨hi, lo, up, s, hop, ht, hs, hd⟩ := hinv.2.1.cell id p k t hm
            exact ⟨hi, lo, up, s, hop, ht, hs, hd.atomSort, hd.valid⟩
        · rintro ⟨σ, hm, fit⟩
          exact ⟨σ, hm, fit.scalar, fit.cell⟩
        · rintro ⟨σ, hm, fit⟩
          exact ⟨σ, hm, fit.scalar, fit.cell⟩
    | require t desc =>
        have hd := direct t desc hc
        have middle : BooleanTermRefines ir (ls, enc) t ∧
            InputState ir (runTerm ir (ls, enc) t).1.2 (runTerm ir (ls, enc) t).2 ∧
            ScalarMemo (runTerm ir (ls, enc) t).1.2 := by
          cases t with
          | bool b =>
              exact ⟨
                BooleanTermRefines.literal ir (ls, enc) hinv.1 b,
                by simpa only [runTerm_bool] using hinv.2
              ⟩
          | int _ => exact hd.elim
          | ref id =>
              obtain ⟨hi, lo, up, hop, hs⟩ := hd
              exact booleanVar_refines dag typed hinv.1 hinv.2.1 hinv.2.2 hi hop hs
        obtain ⟨h, state, memo⟩ := middle
        refine ⟨?_, fun assign hok => h.require desc assign hok⟩
        rw [runRequire]
        have ha := Smt.require_spec h.wf h.sort desc
        have hi := state.mono ha.extension
        exact ⟨ha.wf, ⟨hi.coherent, hi.scalar, hi.cell⟩, fun id av => memo id av⟩
  · exact hir
  · exact henc

end Consensus.MidTrace.Proofs.GenLower
