module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Encoder.SmtCore

import all MidTrace.Encoder.SmtCore
import Std.Data.HashMap.Lemmas
import Std.Data.HashSet.Lemmas

namespace Consensus.MidTrace.Smt

open SmtAst (Atom Expr Val Cmd)

deriving instance ReflBEq, LawfulBEq for SmtAst.Atom
deriving instance ReflBEq, LawfulBEq for SmtAst.Expr

@[expose] public section

/-- Every command in the script holds under this valuation. -/
def Models (σ : Nat → Val) (cmds : Array Cmd) : Prop :=
  ∀ c ∈ cmds.toList, c.holds σ

def agreeOn (n : Nat) (σ τ : Nat → Val) : Prop :=
  ∀ id < n, τ id = σ id

def intVal : Val → Int
  | .int x => x
  | .bool b => if b then 1 else 0

def boolVal : Val → Bool
  | .bool b => b
  | .int _ => false

def InBounds (lo hi : Option Int) (v : Int) : Prop :=
  lo.all (· ≤ v) ∧ hi.all (v ≤ ·)

def AtomSort (enc : Enc) (isBool : Bool) : Atom → Prop
  | .int _ => isBool = false
  | .bool _ => isBool = true
  | .ref id => ∃ h : id < enc.infos.size, enc.infos[id].isBool = isBool

def AtomScoped (n : Nat) : Atom → Prop
  | .ref id => id < n
  | _ => True

def Expr.atoms : Expr → List Atom
  | .atom a | .not a | .mulK _ a => [a]
  | .and as | .or as | .count as _ => as.toList
  | .ite c a b => [c, a, b]
  | .eq a b | .le a b | .add a b | .sub a b => [a, b]

def ExprScoped (n : Nat) (expr : Expr) : Prop :=
  ∀ a ∈ Expr.atoms expr, AtomScoped n a

def ExprSort (enc : Enc) (isBool : Bool) : Expr → Prop
  | .atom a => AtomSort enc isBool a
  | .not a => isBool = true ∧ AtomSort enc true a
  | .and as | .or as => isBool = true ∧ ∀ a ∈ as.toList, AtomSort enc true a
  | .ite c a b => AtomSort enc true c ∧ AtomSort enc isBool a ∧ AtomSort enc isBool b
  | .eq a b => isBool = true ∧ ∃ s, AtomSort enc s a ∧ AtomSort enc s b
  | .le a b => isBool = true ∧ AtomSort enc false a ∧ AtomSort enc false b
  | .add a b | .sub a b => isBool = false ∧ AtomSort enc false a ∧ AtomSort enc false b
  | .mulK _ a => isBool = false ∧ AtomSort enc false a
  | .count as _ => isBool = false ∧ ∀ a ∈ as.toList, AtomSort enc true a

def Cmd.binding : Cmd → Option Nat
  | .declare id _ | .define id _ _ => some id
  | .assert _ => none

def CmdScoped (enc : Enc) : Cmd → Prop
  | .declare id _ => id < enc.infos.size
  | .define id _ expr => id < enc.infos.size ∧ ExprScoped id expr
  | .assert expr => ExprScoped enc.infos.size expr

/-- Interpret metadata using the same operations as the emitted SMT script. -/
def Shape.expr : Shape → Option Expr
  | .none => Option.none
  | .not x => some (.not (.ref x))
  | .le x k => some (.le (.ref x) (.int k))
  | .ge x k => some (.le (.int k) (.ref x))
  | .eq x k => some (.eq (.ref x) (.int k))
  | .eqv x y => some (.eq (.ref x) (.ref y))
  | .and xs => some (.and (xs.map Atom.ref))
  | .or xs => some (.or (xs.map Atom.ref))
  | .add x k => some (.add (.ref x) (.int k))
  | .sum x y => some (.add (.ref x) (.ref y))
  | .ite c a b => some (.ite (.ref c) a b)

def Shape.holds (σ : Nat → Val) (id : Nat) (_isBool : Bool) (shape : Shape) : Prop :=
  ∀ expr, shape.expr = some expr → expr.eval σ = some (σ id)

def Info.holds (σ : Nat → Val) (id : Nat) (i : Info) : Prop :=
  let v := intVal (σ id)
  (σ id).hasSort i.isBool
  ∧ InBounds i.lo i.hi v
  ∧ (∀ h ∈ i.holes.toList, v ≠ h)
  ∧ (∀ t, i.equal = some t → t.eval σ = σ id)
  ∧ i.shape.holds σ id i.isBool

/-- Metadata may mention only older bindings, even after normalization caches an alias. -/
def Info.Scoped (enc : Enc) (id : Nat) (i : Info) : Prop :=
  (∀ t, i.equal = some t → AtomScoped id t ∧ AtomSort enc i.isBool t)
  ∧ (∀ expr, i.shape.expr = some expr → ExprScoped id expr ∧ ExprSort enc i.isBool expr)

/-- The command array justifies the optimizer's metadata, cache and contradiction flag. -/
structure Enc.WF (enc : Enc) : Prop where
  infoScoped : ∀ id (h : id < enc.infos.size), Info.Scoped enc id enc.infos[id]
  cons
    : ∀ expr id,
        enc.cons[expr]? = some id
        → ∃ h : id < enc.infos.size,
            ExprSort enc enc.infos[id].isBool expr
            ∧ ∀ σ, Models σ enc.cmds → expr.eval σ = some (σ id)
  holds
    : ∀ σ, Models σ enc.cmds → ∀ id (h : id < enc.infos.size), enc.infos[id].holds σ id
  notSat : enc.falsified.isSome → ¬ SmtAst.Sat enc.cmds
  cmdScoped : ∀ cmd ∈ enc.cmds.toList, CmdScoped enc cmd
  distinct : (enc.cmds.toList.filterMap Cmd.binding).Nodup

structure Enc.Extends (e₁ e₂ : Enc) : Prop where
  size : e₁.infos.size ≤ e₂.infos.size
  sort
    : ∀ id (h : id < e₁.infos.size),
        (e₂.infos[id]'(Nat.lt_of_lt_of_le h size)).isBool = e₁.infos[id].isBool
  cmds : ∀ c ∈ e₁.cmds.toList, c ∈ e₂.cmds.toList

/-- Successful pure term construction never rules out an old model. -/
structure ConsExt (e₁ e₂ : Enc) : Prop where
  wf : e₂.WF
  extension : e₁.Extends e₂
  models : ∀ σ, Models σ e₁.cmds → ∃ τ, agreeOn e₁.infos.size σ τ ∧ Models τ e₂.cmds

/-- A pure operation specifies the result in every model of its output script. -/
structure TermSpec (e : Enc) (r : Atom × Enc) (s : Bool) (value : (Nat → Val) → Val)
    : Prop where
  extension : ConsExt e r.2
  sort : AtomSort r.2 s r.1
  eval : ∀ σ, Models σ r.2.cmds → r.1.eval σ = value σ

theorem Enc.Extends.refl (e : Enc) : e.Extends e :=
  ⟨Nat.le_refl _, fun _ _ => rfl, fun _ h => h⟩

theorem Enc.Extends.trans {e₁ e₂ e₃ : Enc} (a : e₁.Extends e₂) (b : e₂.Extends e₃)
    : e₁.Extends e₃ :=
  ⟨
    Nat.le_trans a.size b.size,
    fun id h => (b.sort id _).trans (a.sort id h),
    fun c h => b.cmds c (a.cmds c h)
  ⟩

theorem Enc.Extends.models {e₁ e₂ : Enc} (h : e₁.Extends e₂) {σ : Nat → Val}
    (hm : Models σ e₂.cmds)
    : Models σ e₁.cmds :=
  fun c hc => hm c (h.cmds c hc)

theorem ConsExt.refl {e : Enc} (h : e.WF) : ConsExt e e :=
  ⟨h, .refl e, fun σ hs => ⟨σ, fun _ _ => rfl, hs⟩⟩

theorem ConsExt.trans {e₁ e₂ e₃ : Enc} (a : ConsExt e₁ e₂) (b : ConsExt e₂ e₃)
    : ConsExt e₁ e₃ := by
  refine ⟨b.wf, a.extension.trans b.extension, ?_⟩
  intro σ h
  obtain ⟨τ, hτ, hmτ⟩ := a.models σ h
  obtain ⟨υ, hυ, hmυ⟩ := b.models τ hmτ
  exact ⟨υ, fun id hi => (hυ id (Nat.lt_of_lt_of_le hi a.extension.size)).trans (hτ id hi), hmυ⟩

theorem Enc.WF_empty : ({} : Enc).WF := by
  constructor <;> simp [Models]

theorem AtomSort.mono {e₁ e₂ : Enc} {s : Bool} {a : Atom} (h : AtomSort e₁ s a)
    (hExt : e₁.Extends e₂)
    : AtomSort e₂ s a := by
  cases a with
  | ref id =>
      obtain ⟨hi, hs⟩ := h
      exact ⟨Nat.lt_of_lt_of_le hi hExt.size, (hExt.sort id hi).trans hs⟩
  | _ => exact h

theorem AtomSort.scoped {e : Enc} {s : Bool} {a : Atom} (h : AtomSort e s a)
    : AtomScoped e.infos.size a := by
  cases a with
  | ref _ => exact h.1
  | _ => trivial

theorem AtomSort.eval {e : Enc} {s : Bool} {a : Atom} {σ : Nat → Val}
    (ha : AtomSort e s a) (hw : e.WF) (hm : Models σ e.cmds)
    : (a.eval σ).hasSort s := by
  cases a with
  | ref id =>
      obtain ⟨hi, hs⟩ := ha
      rw [← hs]
      exact (hw.holds σ hm id hi).1
  | _ => exact ha

theorem AtomSort.eval_int {e : Enc} {a : Atom} {σ : Nat → Val}
    (ha : AtomSort e false a) (hw : e.WF) (hm : Models σ e.cmds)
    : a.eval σ = .int (intVal (a.eval σ)) := by
  have h := ha.eval hw hm
  cases he : a.eval σ <;> simp_all [Val.hasSort, intVal]

theorem AtomSort.eval_bool {e : Enc} {a : Atom} {σ : Nat → Val}
    (ha : AtomSort e true a) (hw : e.WF) (hm : Models σ e.cmds)
    : a.eval σ = .bool (boolVal (a.eval σ)) := by
  have h := ha.eval hw hm
  cases he : a.eval σ <;> simp_all [Val.hasSort, boolVal]

end

private theorem run_pure {α : Type} (x : α) (e : Enc) : (pure x : M α).run e = (x, e) :=
  rfl

private theorem run_bind {α β : Type} (m : M α) (f : α → M β) (e : Enc)
    : (m >>= f).run e = (f (m.run e).1).run (m.run e).2 :=
  rfl

private theorem run_get (e : Enc) : (get : M Enc).run e = (e, e) := rfl

private theorem run_info (e : Enc) {id : Nat} (h : id < e.infos.size)
    : (info id).run e = (e.infos[id], e) := by
  change (e.infos[id]!, e) = _
  rw [getElem!_pos e.infos id h]

private theorem ExprSort.mono {e f : Enc} {s : Bool} {expr : Expr}
    (h : ExprSort e s expr) (he : e.Extends f)
    : ExprSort f s expr := by
  cases expr <;> simp only [ExprSort] at h ⊢
  all_goals first
    | (obtain ⟨hb, s, ha, hc⟩ := h; exact ⟨hb, s, ha.mono he, hc.mono he⟩)
    | grind only [AtomSort.mono]

private theorem AtomSort.unique {e : Enc} {s t : Bool} {a : Atom}
    (h : AtomSort e s a) (g : AtomSort e t a)
    : s = t := by
  cases a <;> simp only [AtomSort] at * <;> grind

private theorem ExprSort.unique {e : Enc} {s t : Bool} {expr : Expr}
    (h : ExprSort e s expr) (g : ExprSort e t expr)
    : s = t := by
  cases expr <;> simp only [ExprSort] at * <;> grind only [AtomSort.unique]

private theorem ExprSort.scoped {e : Enc} {s : Bool} {expr : Expr} (h : ExprSort e s expr)
    : ExprScoped e.infos.size expr := by
  cases expr <;> simp only [ExprSort, ExprScoped, Expr.atoms] at *
  all_goals grind [AtomSort.scoped]

private theorem AtomScoped.mono {m n : Nat} {t : Atom} (h : AtomScoped m t) (hn : m ≤ n)
    : AtomScoped n t := by
  cases t <;> simp [AtomScoped] at * <;> omega

private theorem ExprScoped.mono {m n : Nat} {expr : Expr}
    (h : ExprScoped m expr) (hn : m ≤ n)
    : ExprScoped n expr :=
  fun a ha => (h a ha).mono hn

private theorem Info.Scoped.mono {e f : Enc} {id : Nat} {i : Info}
    (h : Info.Scoped e id i) (he : e.Extends f)
    : Info.Scoped f id i :=
  ⟨
    fun t ht => ⟨(h.1 t ht).1, (h.1 t ht).2.mono he⟩,
    fun expr hx => ⟨(h.2 expr hx).1, (h.2 expr hx).2.mono he⟩
  ⟩

private theorem CmdScoped.mono {e f : Enc} {cmd : Cmd} (h : CmdScoped e cmd)
    (he : e.Extends f)
    : CmdScoped f cmd := by
  cases cmd with
  | declare _ _ => exact Nat.lt_of_lt_of_le h he.size
  | define _ _ _ => exact ⟨Nat.lt_of_lt_of_le h.1 he.size, h.2⟩
  | assert _ => exact ExprScoped.mono h he.size

public theorem AtomScoped.eval_eq {n : Nat} {a : Atom} {σ τ : Nat → Val}
    (h : AtomScoped n a) (ha : agreeOn n σ τ)
    : a.eval τ = a.eval σ := by
  cases a with
  | ref id => exact ha id h
  | _ => rfl

private theorem foldlM_congr {α β : Type} {xs : List α} {f g : β → α → Option β}
    (h : ∀ a ∈ xs, ∀ b, f b a = g b a) (b : β)
    : xs.foldlM f b = xs.foldlM g b := by
  induction xs generalizing b with
  | nil => rfl
  | cons a xs ih =>
      simp only [List.foldlM_cons, h a (by simp)]
      congr 1
      funext c
      exact ih (fun a ha => h a (by simp [ha])) c

public theorem ExprScoped.eval_eq {n : Nat} {expr : Expr} {σ τ : Nat → Val}
    (h : ExprScoped n expr) (ha : agreeOn n σ τ)
    : expr.eval τ = expr.eval σ := by
  have h' : ∀ a ∈ Expr.atoms expr, a.eval τ = a.eval σ := fun a hm => (h a hm).eval_eq ha
  cases expr <;> simp only [Expr.atoms, Expr.eval] at h' ⊢
  all_goals first
    | (congr 1; apply foldlM_congr; intro a hm b; rw [h' a hm])
    | simp only [List.mem_cons, List.not_mem_nil, or_false] at h'; grind

private theorem CmdScoped.holds_eq {e : Enc} {cmd : Cmd} {σ τ : Nat → Val}
    (h : CmdScoped e cmd) (ha : agreeOn e.infos.size σ τ)
    : cmd.holds τ ↔ cmd.holds σ := by
  cases cmd with
  | declare id _ => simp only [Cmd.holds, ha id h]
  | define id _ _ =>
      simp only [Cmd.holds, ha id h.1, (h.2.mono (Nat.le_of_lt h.1)).eval_eq ha]
  | assert _ => simp only [Cmd.holds, h.eval_eq ha]

private theorem Models.agree {e : Enc} {σ τ : Nat → Val}
    (hm : Models σ e.cmds) (hw : e.WF) (ha : agreeOn e.infos.size σ τ)
    : Models τ e.cmds :=
  fun c hc => (CmdScoped.holds_eq (hw.cmdScoped c hc) ha).2 (hm c hc)

private theorem bool_bounds (b : Bool)
    : InBounds (some 0) (some 1) (intVal (.bool b)) := by
  cases b <;> simp [InBounds, intVal] <;> decide

private theorem bounds_literal {s : Bool} {v : Val} {k : Int} (hs : v.hasSort s)
    (hb : InBounds (some k) (some k) (intVal v))
    : (literal s k).eval (fun _ => v) = v := by
  have hk : intVal v = k := by
    simp [InBounds] at hb
    omega
  subst k
  cases v <;> simp [Val.hasSort] at hs <;> subst s
  · simp [literal, Atom.eval, intVal]
  · rename_i b
    cases b <;> decide

private def writeVal (σ : Nat → Val) (id : Nat) (v : Val) : Nat → Val :=
  fun k => if k = id then v else σ k

private theorem writeVal.agrees {σ : Nat → Val} {id : Nat} {v : Val}
    : agreeOn id σ (writeVal σ id v) := by
  intro k hk
  simp [writeVal, Nat.ne_of_lt hk]

private theorem writeVal.self (σ : Nat → Val) (id : Nat) (v : Val)
    : writeVal σ id v id = v := by simp [writeVal]

private theorem Models.push {σ : Nat → Val} {xs : Array Cmd} {c : Cmd}
    : Models σ (xs.push c) ↔ Models σ xs ∧ c.holds σ := by
  simp only [Models, Array.toList_push, List.mem_append, List.mem_singleton]
  grind

private theorem fresh_ext {e f : Enc} {i : Info} (hi : f.infos = e.infos.push i)
    (hc : ∀ c ∈ e.cmds.toList, c ∈ f.cmds.toList)
    : e.Extends f := by
  refine ⟨by simp [hi], ?_, hc⟩
  intro id h
  simp [hi, Array.getElem_push_lt, h]

private theorem distinct_fresh {e f : Enc} (hw : e.WF)
    (hc
      : f.cmds.toList.filterMap Cmd.binding
        = e.cmds.toList.filterMap Cmd.binding ++ [e.infos.size])
    : (f.cmds.toList.filterMap Cmd.binding).Nodup := by
  rw [hc, List.nodup_append]
  refine ⟨hw.distinct, by simp, ?_⟩
  intro id hid j hj
  simp only [List.mem_singleton] at hj
  subst j
  obtain ⟨cmd, hm, hb⟩ := List.mem_filterMap.mp hid
  have h := hw.cmdScoped cmd hm
  cases cmd <;> simp [Cmd.binding, CmdScoped] at hb h <;> omega

private theorem notSat_mono {e f : Enc} (hw : e.WF) (he : e.Extends f)
    (hf : f.falsified = e.falsified)
    : f.falsified.isSome → ¬ SmtAst.Sat f.cmds := by
  rw [hf]
  intro hf ⟨σ, hm⟩
  exact hw.notSat hf ⟨σ, he.models hm⟩

private theorem fresh_wf {e f : Enc} {i : Info} (hw : e.WF) (he : e.Extends f)
    (hi : f.infos = e.infos.push i) (hs : Info.Scoped e e.infos.size i)
    (hm : ∀ σ, Models σ f.cmds → i.holds σ e.infos.size)
    (hcons
      : ∀ expr id,
          f.cons[expr]? = some id
          → ∃ h : id < f.infos.size,
              ExprSort f f.infos[id].isBool expr
              ∧ ∀ σ, Models σ f.cmds → expr.eval σ = some (σ id))
    (hf : f.falsified = e.falsified)
    (hc : ∀ cmd ∈ f.cmds.toList, cmd ∈ e.cmds.toList ∨ CmdScoped f cmd)
    (hd
      : f.cmds.toList.filterMap Cmd.binding
        = e.cmds.toList.filterMap Cmd.binding ++ [e.infos.size])
    : f.WF := by
  have hsize : f.infos.size = e.infos.size + 1 := by simp [hi]
  refine ⟨?_, hcons, ?_, notSat_mono hw he hf, ?_, distinct_fresh hw hd⟩
  · intro j hj
    by_cases hj' : j < e.infos.size
    · simpa [hi, Array.getElem_push_lt, hj'] using (hw.infoScoped j hj').mono he
    · have h : j = e.infos.size := by omega
      subst j
      simpa [hi] using hs.mono he
  · intro σ hσ j hj
    by_cases hj' : j < e.infos.size
    · simpa [hi, Array.getElem_push_lt, hj'] using hw.holds σ (he.models hσ) j hj'
    · have h : j = e.infos.size := by omega
      subst j
      simpa [hi] using hm σ hσ
  · intro cmd hcmd
    rcases hc cmd hcmd with h | h
    · exact (hw.cmdScoped cmd h).mono he
    · exact h

private theorem old_cons {e f : Enc} {expr : Expr} {id : Nat} (hw : e.WF)
    (he : e.Extends f) (h : e.cons[expr]? = some id)
    : ∃ h : id < f.infos.size,
        ExprSort f f.infos[id].isBool expr
        ∧ ∀ σ, Models σ f.cmds → expr.eval σ = some (σ id) := by
  obtain ⟨hi, hs, hv⟩ := hw.cons expr id h
  refine ⟨Nat.lt_of_lt_of_le hi he.size, ?_, fun σ hm => hv σ (he.models hm)⟩
  rw [he.sort id hi]
  exact hs.mono he

private theorem literal_sort (e : Enc) (s : Bool) (v : Int)
    : AtomSort e s (literal s v) := by
  cases s <;> rfl

private theorem Info.value?_bounds {i : Info} {k : Int} (hk : i.value? = some k)
    : i.lo = some k ∧ i.hi = some k := by
  cases h₁ : i.lo <;> cases h₂ : i.hi <;> simp [Info.value?, h₁, h₂] at hk
  grind

private def defineFresh (e : Enc) (i : Info) (expr : Expr) : Enc :=
  {
    e with
      infos := e.infos.push i
      cons := e.cons.insert expr e.infos.size
      cmds := e.cmds.push (.define e.infos.size i.isBool expr)
  }

private theorem run_define (e : Enc) (s : Bool) (expr : Expr) (lo hi : Option Int)
    (shape : Shape)
    : let i : Info := { isBool := s, lo, hi, shape }
      (define s expr lo hi shape).run e
      = match i.value? with
        | some k => (literal s k, e)
        | none =>
            match e.cons[expr]? with
            | some id => (.ref id, e)
            | none => (.ref e.infos.size, defineFresh e i expr) := by
  cases h : e.cons[expr]? <;> cases lo <;> cases hi
  all_goals first
    | (simp only [define, Info.value?, run_bind, run_get, h]; rfl)
    | (simp only [define, Info.value?]; split <;>
        simp_all only [run_bind, run_get] <;> rfl)

/-- The local obligations for a definition, including any interval and propagation metadata. -/
public structure DefSem (e : Enc) (i : Info) (expr : Expr) (value : (Nat → Val) → Val)
    : Prop where
  syntaxSort : ExprSort e i.isBool expr
  metadata : Info.Scoped e e.infos.size i
  eval : ∀ σ, Models σ e.cmds → expr.eval σ = some (value σ)
  valueSort : ∀ σ, Models σ e.cmds → (value σ).hasSort i.isBool
  bounds : ∀ σ, Models σ e.cmds → InBounds i.lo i.hi (intVal (value σ))
  shape : ∀ σ, Models σ e.cmds → ∀ sh, i.shape.expr = some sh → sh.eval σ = some (value σ)

public theorem define_spec {e : Enc} (hw : e.WF) {s : Bool} {expr : Expr}
    {lo hi : Option Int} {shape : Shape} {value : (Nat → Val) → Val}
    (h : DefSem e { isBool := s, lo, hi, shape } expr value)
    : TermSpec e ((define s expr lo hi shape).run e) s value := by
  rw [run_define]
  let i : Info := { isBool := s, lo, hi, shape }
  change DefSem e i expr value at h
  change TermSpec e (match i.value? with
    | some k => (literal s k, e)
    | none => match e.cons[expr]? with
      | some id => (.ref id, e)
      | none => (.ref e.infos.size, defineFresh e i expr)) s value
  split
  · rename_i k hk
    refine ⟨.refl hw, literal_sort e s k, ?_⟩
    intro σ hm
    obtain ⟨hl, hh⟩ := Info.value?_bounds hk
    have hb := h.bounds σ hm
    rw [hl, hh] at hb
    have he := bounds_literal (h.valueSort σ hm) hb
    cases s <;> exact he
  · split
    · rename_i id hit
      obtain ⟨hi, hs, hv⟩ := hw.cons expr id hit
      refine ⟨.refl hw, ⟨hi, hs.unique h.syntaxSort⟩, ?_⟩
      intro σ hm
      exact Option.some.inj ((hv σ hm).symm.trans (h.eval σ hm))
    · let f := defineFresh e i expr
      change TermSpec e (.ref e.infos.size, f) s value
      have he : e.Extends f := fresh_ext rfl (fun c hc => by
        simp only [f, defineFresh, Array.toList_push, List.mem_append]
        exact Or.inl hc)
      have hsc := h.syntaxSort.scoped
      have hnew : ∀ σ, Models σ f.cmds → (σ e.infos.size).hasSort s ∧ value σ = σ e.infos.size := by
        intro σ hm
        obtain ⟨_, hs, hv⟩ := Models.push.mp hm
        exact ⟨hs, Option.some.inj ((h.eval σ (he.models hm)).symm.trans hv)⟩
      refine ⟨⟨?_, he, ?_⟩, ⟨by simp [f, defineFresh], by simp [f, defineFresh, i]⟩, ?_⟩
      · refine fresh_wf hw he rfl h.metadata ?_ ?_ rfl ?_ ?_
        · intro σ hm
          obtain ⟨hs, hv⟩ := hnew σ hm
          have hm' := he.models hm
          refine ⟨hs, hv ▸ h.bounds σ hm', by simp [i], by simp [i], ?_⟩
          intro sh hsh
          exact (h.shape σ hm' sh hsh).trans (congrArg some hv)
        · intro x id hx
          change (e.cons.insert expr e.infos.size)[x]? = _ at hx
          rw [Std.HashMap.getElem?_insert] at hx
          split at hx
          · rename_i hkey
            have hk : expr = x := eq_of_beq hkey
            subst x
            have hid : e.infos.size = id := Option.some.inj hx
            subst id
            exact ⟨by simp [f, defineFresh], by simpa [f, defineFresh] using h.syntaxSort.mono he,
              fun σ hm => (Models.push.mp hm).2.2⟩
          · exact old_cons hw he hx
        · intro cmd hc
          simp only [f, defineFresh, Array.toList_push, List.mem_append, List.mem_singleton] at hc
          rcases hc with hc | rfl
          · exact Or.inl hc
          · exact Or.inr ⟨by simp [f, defineFresh], hsc⟩
        · simp [f, defineFresh, Cmd.binding]
      · intro σ hm
        let τ := writeVal σ e.infos.size (value σ)
        have hag : agreeOn e.infos.size σ τ := writeVal.agrees
        have hτ := hm.agree hw hag
        refine ⟨τ, hag, Models.push.mpr ⟨hτ, ?_⟩⟩
        change (τ e.infos.size).hasSort s ∧ expr.eval τ = some (τ e.infos.size)
        rw [show τ e.infos.size = value σ from writeVal.self .., hsc.eval_eq hag]
        exact ⟨h.valueSort σ hm, h.eval σ hm⟩
      · intro σ hm
        exact (hnew σ hm).2.symm

public theorem defineBool_spec {e : Enc} (hw : e.WF) {expr : Expr} {shape : Shape}
    {value : (Nat → Val) → Bool}
    (hs : ExprSort e true expr)
    (hm : ∀ sh, shape.expr = some sh → ExprScoped e.infos.size sh ∧ ExprSort e true sh)
    (hv : ∀ σ, Models σ e.cmds → expr.eval σ = some (.bool (value σ)))
    (hsh
      : ∀ σ,
          Models σ e.cmds
          → ∀ sh, shape.expr = some sh → sh.eval σ = some (.bool (value σ)))
    : TermSpec e ((defineBool expr shape).run e) true (fun σ => .bool (value σ)) :=
  define_spec hw
    ⟨hs, ⟨by simp, hm⟩, hv, fun _ _ => rfl, fun σ _ => bool_bounds (value σ), hsh⟩

private def declareCmds (cmds : Array Cmd) (id : Nat) (s : Bool) (lo hi : Option Int)
    : Array Cmd :=
  let cmds := cmds.push (.declare id s)
  if s then
    cmds
  else
    let cmds := lo.elim cmds (fun k => cmds.push (.assert (.le (.int k) (.ref id))))
    hi.elim cmds (fun k => cmds.push (.assert (.le (.ref id) (.int k))))

private def declareInfo (s : Bool) (lo hi : Option Int) : Info :=
  { isBool := s, lo := if s then some 0 else lo, hi := if s then some 1 else hi }

private theorem run_declare (e : Enc) (s : Bool) (lo hi : Option Int)
    : (declare s lo hi).run e
      = (
        .ref e.infos.size,
        {
          e with
            infos := e.infos.push (declareInfo s lo hi)
            cmds := declareCmds e.cmds e.infos.size s lo hi
        }
      ) := by
  cases s <;> cases lo <;> cases hi <;> rfl

private theorem declare_models {σ : Nat → Val} {xs : Array Cmd} {id : Nat} {s : Bool}
    {lo hi : Option Int}
    : Models σ (declareCmds xs id s lo hi)
      ↔ Models σ xs
        ∧ (σ id).hasSort s
        ∧ InBounds (declareInfo s lo hi).lo (declareInfo s lo hi).hi (intVal (σ id)) := by
  cases hs : σ id with
  | int x =>
      cases s <;> cases lo <;> cases hi <;>
        simp [declareCmds, declareInfo, Models.push, InBounds, Cmd.holds, Expr.eval, Atom.eval,
          hs, intVal, Val.hasSort] <;> grind
  | bool b =>
      have hb := bool_bounds b
      cases s <;> cases lo <;> cases hi <;>
        simp [declareCmds, declareInfo, Models.push, Cmd.holds, hs, Val.hasSort, hb]

/-- A declaration accepts any chosen value of its sort within the stated integer bounds. -/
public structure DeclareSpec (e : Enc) (r : Atom × Enc) (s : Bool) (lo hi : Option Int)
    : Prop where
  wf : r.2.WF
  extension : e.Extends r.2
  sort : AtomSort r.2 s r.1
  models
    : ∀ σ,
        Models σ e.cmds
        → ∀ v : Val,
            v.hasSort s
            → (s = false → InBounds lo hi (intVal v))
            → ∃ τ, agreeOn e.infos.size σ τ ∧ Models τ r.2.cmds ∧ r.1.eval τ = v

public theorem declare_spec {e : Enc} (hw : e.WF) (s : Bool) (lo hi : Option Int)
    : DeclareSpec e ((declare s lo hi).run e) s lo hi := by
  rw [run_declare]
  let i := declareInfo s lo hi
  let f := { e with infos := e.infos.push i, cmds := declareCmds e.cmds e.infos.size s lo hi }
  change DeclareSpec e (.ref e.infos.size, f) s lo hi
  have hc : ∀ cmd ∈ f.cmds.toList, cmd ∈ e.cmds.toList ∨ CmdScoped f cmd := by
    intro cmd hcmd
    have hid : e.infos.size < f.infos.size := by simp [f]
    cases s <;> cases lo <;> cases hi <;>
      simp [f, declareCmds, Array.toList_push, List.mem_append] at hcmd
    all_goals rcases hcmd with h | rfl | rfl | rfl
    all_goals first
      | exact Or.inl (by simpa using h)
      | exact Or.inr hid
      | exact Or.inr (by solve | simp [CmdScoped, ExprScoped, Expr.atoms, AtomScoped, hid])
  have he : e.Extends f := fresh_ext rfl (by
    intro cmd hm
    cases s <;> cases lo <;> cases hi <;>
      simp [f, declareCmds, Array.toList_push, List.mem_append, hm])
  refine ⟨?_, he, ⟨by simp [f], by simp [f, i, declareInfo]⟩, ?_⟩
  · refine fresh_wf hw he rfl ?_ ?_ (fun _ _ h => old_cons hw he h) rfl hc ?_
    · simp [i, declareInfo, Info.Scoped, Shape.expr]
    · intro σ hm
      obtain ⟨_, hs, hb⟩ := declare_models.mp hm
      exact ⟨hs, hb, by simp [i, declareInfo], by simp [i, declareInfo],
        by simp [i, declareInfo, Shape.holds, Shape.expr]⟩
    · cases s <;> cases lo <;> cases hi <;> simp [f, declareCmds, Cmd.binding]
  · intro σ hm v hs hb
    let τ := writeVal σ e.infos.size v
    have hag : agreeOn e.infos.size σ τ := writeVal.agrees
    have heq : τ e.infos.size = v := writeVal.self ..
    refine ⟨τ, hag, declare_models.mpr ⟨hm.agree hw hag, ?_⟩, heq⟩
    rw [heq]
    refine ⟨hs, ?_⟩
    cases s with
    | false => exact hb rfl
    | true =>
        cases v with
        | int _ => cases hs
        | bool b => exact bool_bounds b

public theorem declareBool_spec {e : Enc} (hw : e.WF)
    : DeclareSpec e (declareBool.run e) true none none :=
  declare_spec hw true none none

public theorem DeclareSpec.conservative {e : Enc} {r : Atom × Enc} {s : Bool}
    {lo hi : Option Int} (h : DeclareSpec e r s lo hi)
    (v : Val) (hs : v.hasSort s) (hb : s = false → InBounds lo hi (intVal v))
    : ConsExt e r.2 := by
  refine ⟨h.wf, h.extension, ?_⟩
  intro σ hm
  obtain ⟨τ, hagrees, hmodels, _⟩ := h.models σ hm v hs hb
  exact ⟨τ, hagrees, hmodels⟩

/-! ## Metadata-only updates and normalization -/

public structure Stable (e f : Enc) : Prop where
  wf : f.WF
  extension : e.Extends f
  cmds : f.cmds = e.cmds

public theorem Stable.refl {e : Enc} (hw : e.WF) : Stable e e :=
  ⟨hw, .refl e, rfl⟩

public theorem Stable.trans {e f g : Enc} (h : Stable e f) (j : Stable f g)
    : Stable e g :=
  ⟨j.wf, h.extension.trans j.extension, j.cmds.trans h.cmds⟩

public theorem Stable.conservative {e f : Enc} (h : Stable e f) : ConsExt e f :=
  ⟨h.wf, h.extension, fun σ hm => ⟨σ, fun _ _ => rfl, h.cmds.symm ▸ hm⟩⟩

private theorem run_setInfo (e : Enc) (id : Nat) (i : Info)
    : (setInfo id i).run e = ((), { e with infos := e.infos.set! id i }) :=
  rfl

private theorem setInfo_spec {e : Enc} {id : Nat} {i : Info} (hw : e.WF)
    (hi : id < e.infos.size) (hs : i.isBool = e.infos[id].isBool)
    (hsc : Info.Scoped e id i) (hm : ∀ σ, Models σ e.cmds → i.holds σ id)
    : Stable e ((setInfo id i).run e).2 := by
  rw [run_setInfo]
  let f := { e with infos := e.infos.set! id i }
  change Stable e f
  have size : f.infos.size = e.infos.size := by simp [f]
  have self : f.infos[id]'(size.symm ▸ hi) = i := by simp [f]
  have other : ∀ j (hj : j < f.infos.size), j ≠ id → f.infos[j] = e.infos[j]'(size ▸ hj) := by
    intro j hj hn
    exact Array.getElem_setIfInBounds_ne (size ▸ hj) (Ne.symm hn)
  have he : e.Extends f := by
    refine ⟨by simp [size], ?_, fun _ h => h⟩
    intro j hj
    by_cases h : j = id
    · subst j
      rw [self, hs]
    · rw [other j _ h]
  refine ⟨⟨?_, fun _ _ h => old_cons hw he h, ?_, hw.notSat, ?_, hw.distinct⟩, he, rfl⟩
  · intro j hj
    by_cases h : j = id
    · subst j
      rw [self]
      exact hsc.mono he
    · rw [other j hj h]
      exact (hw.infoScoped j _).mono he
  · intro σ hσ j hj
    by_cases h : j = id
    · subst j
      rw [self]
      exact hm σ hσ
    · rw [other j hj h]
      exact hw.holds σ hσ j _
  · exact fun cmd hc => (hw.cmdScoped cmd hc).mono he

private theorem setAlias_spec {e : Enc} {id : Nat} {i : Info} {t : Tm} (hw : e.WF)
    (hi : id < e.infos.size) (hs : i.isBool = e.infos[id].isBool)
    (hsc : Info.Scoped e id i) (hm : ∀ σ, Models σ e.cmds → i.holds σ id)
    (ht : AtomSort e i.isBool t) (ht' : AtomScoped id t)
    (hv : ∀ σ, Models σ e.cmds → t.eval σ = σ id)
    : Stable e ((setInfo id { i with equal := some t }).run e).2 := by
  apply setInfo_spec (i := { i with equal := some t }) hw hi hs
  · refine ⟨?_, hsc.2⟩
    intro a ha
    simp only [Option.some.injEq] at ha
    subst a
    exact ⟨ht', ht⟩
  · intro σ h
    obtain ⟨hs, hb, hh, _, hshape⟩ := hm σ h
    refine ⟨hs, hb, hh, ?_, hshape⟩
    intro a ha
    simp only [Option.some.injEq] at ha
    subst a
    exact hv σ h

public structure NormSpec (e : Enc) (r : Atom × Enc) (t : Atom) (s : Bool) : Prop where
  stable : Stable e r.2
  sort : AtomSort r.2 s r.1
  eval : ∀ σ, Models σ e.cmds → r.1.eval σ = t.eval σ

private theorem NormSpec.refl {e : Enc} {a : Atom} {s : Bool} (hw : e.WF)
    (ha : AtomSort e s a)
    : NormSpec e (a, e) a s :=
  ⟨.refl hw, ha, fun _ _ => rfl⟩

private theorem NormSpec.asTerm {e : Enc} {r : Atom × Enc} {t : Atom} {s : Bool}
    (h : NormSpec e r t s)
    : TermSpec e r s t.eval :=
  ⟨h.stable.conservative, h.sort, fun σ hm => h.eval σ (h.stable.extension.models hm)⟩

private theorem info_shape {e : Enc} {id : Nat} {expr : Expr} (hw : e.WF)
    (hi : id < e.infos.size) (h : e.infos[id].shape.expr = some expr)
    : ExprSort e e.infos[id].isBool expr
      ∧ ∀ σ, Models σ e.cmds → expr.eval σ = some (σ id) :=
  ⟨
    (hw.infoScoped id hi).2 expr h |>.2,
    fun σ hm =>
      (hw.holds σ hm id hi).2.2.2.2 expr h
  ⟩

private theorem run_normBounds {e : Enc} {a : Tm} (ha : AtomScoped e.infos.size a)
    : ((normBounds a).run e).2 = e := by
  cases a with
  | ref id => simp only [normBounds, run_bind, run_info e ha]; rfl
  | _ => rfl

private theorem normBounds_sound {e : Enc} {a : Tm} {σ : Nat → Val}
    (hw : e.WF) (hm : Models σ e.cmds) (ha : AtomScoped e.infos.size a)
    : let (lo, hi, holes) := ((normBounds a).run e).1
      InBounds lo hi (intVal (a.eval σ)) ∧ ∀ k ∈ holes.toList, intVal (a.eval σ) ≠ k := by
  cases a with
  | int x =>
      change InBounds (some x) (some x) x ∧ ∀ k ∈ (#[] : Array Int).toList, x ≠ k
      simp [InBounds]
  | bool b =>
      cases b <;> change InBounds (some _) (some _) _ ∧ ∀ k ∈ (#[] : Array Int).toList, _ ≠ k <;>
        simp [InBounds, intVal, Atom.eval]
  | ref id =>
      simp only [normBounds, run_bind, run_info e ha, run_pure]
      exact ⟨(hw.holds σ hm id ha).2.1, (hw.holds σ hm id ha).2.2.1⟩

private def cmpValue (sh : Shape) (k v : Int) : Bool :=
  match sh with
  | .le _ _ => decide (v ≤ k)
  | .ge _ _ => decide (k ≤ v)
  | _ => decide (v = k)

private theorem normComparison_sound {sh : Shape} {k x : Int} {lo hi : Option Int}
    {holes : Array Int} {t : Tm} (h : normComparison sh k lo hi holes = some t)
    (hb : InBounds lo hi x) (hh : ∀ i ∈ holes.toList, x ≠ i)
    : t = .bool (cmpValue sh k x) := by
  have hn : k ∈ holes → x ≠ k := fun h => hh k (by simpa using h)
  cases sh <;> cases lo <;> cases hi <;>
    simp [normComparison, cmpValue, InBounds] at h hb ⊢
  all_goals (repeat' split at h) <;> simp_all
  all_goals by_cases he : x = k <;> (try simp_all) <;> grind

private structure NormBelow (e : Enc) (r : Atom × Enc) (t : Atom) (s : Bool) (bound : Nat)
    : Prop where
  spec : NormSpec e r t s
  scope : AtomScoped bound r.1

private theorem NormBelow.refl {e : Enc} {t : Atom} {s : Bool} {bound : Nat} (hw : e.WF)
    (hs : AtomSort e s t) (h : AtomScoped bound t)
    : NormBelow e (t, e) t s bound :=
  ⟨.refl hw hs, h⟩

private def Normalizer (m : Tm → M Tm) : Prop :=
  ∀ e s n t, e.WF → AtomSort e s t → AtomScoped n t → NormBelow e ((m t).run e) t s n

private structure Resolved (e : Enc) (r : Option Tm × Enc) (id : Nat) (s : Bool)
    : Prop where
  stable : Stable e r.2
  target
    : ∀ t,
        r.1 = some t
        → AtomSort r.2 s t ∧ AtomScoped id t ∧ ∀ σ, Models σ e.cmds → t.eval σ = σ id

private theorem normResolve_cmp {recur : Tm → M Tm} (hr : Normalizer recur)
    {e : Enc} (hw : e.WF) {id x : Nat} {sh : Shape} {k : Int}
    (hx : AtomSort e false (.ref x)) (hxi : x < id)
    (hval : ∀ σ, Models σ e.cmds → σ id = .bool (cmpValue sh k (intVal (σ x))))
    : Resolved e
        ((do
          let (lo, hi, holes) ← normBounds (← recur (.ref x))
          pure (normComparison sh k lo hi holes)).run
          e)
        id true := by
  have h := (hr e false id (.ref x) hw hx hxi).spec
  let r := (recur (.ref x)).run e
  let b := (normBounds r.1).run r.2
  have hb : b.2 = r.2 := run_normBounds h.sort.scoped
  change Resolved e (normComparison sh k b.1.1 b.1.2.1 b.1.2.2, b.2) id true
  rw [hb]
  refine ⟨h.stable, ?_⟩
  intro t ht
  have hcmp : ∀ σ, Models σ e.cmds → t = .bool (cmpValue sh k (intVal (σ x))) := by
    intro σ hm
    have he := h.eval σ hm
    have hbounds := normBounds_sound h.stable.wf (h.stable.cmds.symm ▸ hm) h.sort.scoped
    rw [show r.1.eval σ = σ x from he] at hbounds
    exact normComparison_sound ht hbounds.1 hbounds.2
  have hsort : ∀ v, t = .bool v → AtomSort r.2 true t ∧ AtomScoped id t := by
    rintro v rfl
    exact ⟨rfl, trivial⟩
  have hbool : ∃ v, t = .bool v := by
    change normComparison sh k b.1.1 b.1.2.1 b.1.2.2 = some t at ht
    cases sh <;> simp only [normComparison] at ht
    all_goals (repeat' split at ht) <;> cases ht <;> exact ⟨_, rfl⟩
  obtain ⟨v, hv⟩ := hbool
  exact ⟨
    (hsort v hv).1,
    (hsort v hv).2,
    fun σ hm => by rw [hcmp σ hm, Atom.eval, ← hval σ hm]
  ⟩

private theorem Resolved.none {e : Enc} {id : Nat} {s : Bool} (hw : e.WF)
    : Resolved e (none, e) id s :=
  ⟨.refl hw, fun _ h => nomatch h⟩

private theorem normResolve_spec {recur : Tm → M Tm} (hr : Normalizer recur)
    {e : Enc} (hw : e.WF) {id : Nat} (hi : id < e.infos.size)
    : Resolved e ((normResolve recur e.infos[id].shape).run e) id e.infos[id].isBool := by
  have hshape {expr : Expr} (h : e.infos[id].shape.expr = some expr) :=
    info_shape hw hi h
  have hscope {expr : Expr} (h : e.infos[id].shape.expr = some expr) :=
    ((hw.infoScoped id hi).2 expr h).1
  cases hs : e.infos[id].shape with
  | le x k =>
      have hh : e.infos[id].shape.expr = some (.le (.ref x) (.int k)) := by rw [hs]; rfl
      have h := hshape hh
      rw [h.1.1]
      refine normResolve_cmp hr hw h.1.2.1 (hscope hh (.ref x) (by simp [Expr.atoms])) ?_
      intro σ hm
      have hv := h.2 σ hm
      rw [Expr.eval, h.1.2.1.eval_int hw hm] at hv
      exact (Option.some.inj hv).symm
  | ge x k =>
      have hh : e.infos[id].shape.expr = some (.le (.int k) (.ref x)) := by rw [hs]; rfl
      have h := hshape hh
      rw [h.1.1]
      refine normResolve_cmp hr hw h.1.2.2 (hscope hh (.ref x) (by simp [Expr.atoms])) ?_
      intro σ hm
      have hv := h.2 σ hm
      rw [Expr.eval, h.1.2.2.eval_int hw hm] at hv
      exact (Option.some.inj hv).symm
  | eq x k =>
      have hh : e.infos[id].shape.expr = some (.eq (.ref x) (.int k)) := by rw [hs]; rfl
      have h := hshape hh
      rw [h.1.1]
      obtain ⟨s, hx, hk⟩ := h.1.2
      change s = false at hk
      subst s
      refine normResolve_cmp hr hw hx (hscope hh (.ref x) (by simp [Expr.atoms])) ?_
      intro σ hm
      have hv := h.2 σ hm
      rw [Expr.eval, hx.eval_int hw hm] at hv
      exact (Option.some.inj hv).symm
  | not x =>
      have hh : e.infos[id].shape.expr = some (.not (.ref x)) := by rw [hs]; rfl
      have h := hshape hh
      have hrec := (hr e true id (.ref x) hw h.1.2
        (hscope hh _ (by simp [Expr.atoms]))).spec
      simp only [normResolve, run_bind]
      split
      · rename_i b hb
        refine ⟨hrec.stable, ?_⟩
        rintro t ht
        change some (.bool (!b)) = some t at ht
        cases ht
        refine ⟨h.1.1, trivial, fun σ hm => ?_⟩
        have he := hrec.eval σ hm
        simp only [hb, Atom.eval] at he
        have hv := h.2 σ hm
        simpa [Expr.eval, Atom.eval, ← he] using hv
      · exact ⟨hrec.stable, fun _ h => nomatch h⟩
  | add x k =>
      have hh : e.infos[id].shape.expr = some (.add (.ref x) (.int k)) := by rw [hs]; rfl
      have h := hshape hh
      have hrec := (hr e false id (.ref x) hw h.1.2.1
        (hscope hh _ (by simp [Expr.atoms]))).spec
      simp only [normResolve, run_bind]
      split
      · rename_i b hb
        refine ⟨hrec.stable, ?_⟩
        rintro t ht
        change some (.int (b + k)) = some t at ht
        cases ht
        refine ⟨h.1.1, trivial, fun σ hm => ?_⟩
        have he := hrec.eval σ hm
        simp only [hb, Atom.eval] at he
        have hv := h.2 σ hm
        simpa [Expr.eval, Atom.eval, ← he] using hv
      · exact ⟨hrec.stable, fun _ h => nomatch h⟩
  | ite c a b =>
      have hh : e.infos[id].shape.expr = some (.ite (.ref c) a b) := by rw [hs]; rfl
      have h := hshape hh
      have hsc := hscope hh
      have hrec := (hr e true id (.ref c) hw h.1.1 (hsc _ (by simp [Expr.atoms]))).spec
      simp only [normResolve, run_bind]
      split
      · rename_i hcond
        refine ⟨hrec.stable, ?_⟩
        rintro t ht
        change some a = some t at ht
        cases ht
        refine ⟨h.1.2.1.mono hrec.stable.extension, hsc a (by simp [Expr.atoms]), fun σ hm => ?_⟩
        have he := hrec.eval σ hm
        simp only [hcond, Atom.eval] at he
        have hv := h.2 σ hm
        simpa [Expr.eval, Atom.eval, ← he] using hv
      · rename_i hcond
        refine ⟨hrec.stable, ?_⟩
        rintro t ht
        change some b = some t at ht
        cases ht
        refine ⟨h.1.2.2.mono hrec.stable.extension, hsc b (by simp [Expr.atoms]), fun σ hm => ?_⟩
        have he := hrec.eval σ hm
        simp only [hcond, Atom.eval] at he
        have hv := h.2 σ hm
        simpa [Expr.eval, Atom.eval, ← he] using hv
      · exact ⟨hrec.stable, fun _ h => nomatch h⟩
  | _ => exact .none hw

private theorem run_normD_ref (e : Enc) (fuel depth : Nat) (id : Nat)
    (hi : id < e.infos.size)
    : (normD (fuel + 1) depth (.ref id)).run e
      = (do
          let i := e.infos[id]
          if let some target := i.equal then
            let result ← normD fuel depth target
            unless result == target do
              setInfo id { i with equal := some result }
            return result
          if let some value := i.value? then return literal i.isBool value
          if depth == 0 then return .ref id
          match ← normResolve (normD fuel (depth - 1)) i.shape with
          | some target =>
              let result ← normD fuel depth target
              setInfo id { (← info id) with equal := some result }
              return result
          | none => return .ref id
          : M Tm).run
          e := by
  rw [normD]
  simp only [run_bind, run_info e hi]
  cases e.infos[id].equal <;> cases e.infos[id].value? <;> rfl

private theorem normD_below (fuel depth : Nat) : Normalizer (normD fuel depth) := by
  induction fuel generalizing depth with
  | zero =>
      intro e s n t hw hs hsc
      cases t <;> exact .refl hw hs hsc
  | succ fuel ih =>
      intro e s n t hw hs hsc
      cases t with
      | int _ => exact .refl hw hs hsc
      | bool _ => exact .refl hw hs hsc
      | ref id =>
          obtain ⟨hi, hsort⟩ := hs
          subst s
          rw [run_normD_ref e fuel depth id hi]
          cases he : e.infos[id].equal with
          | some alias =>
              obtain ⟨ha', ha⟩ := (hw.infoScoped id hi).1 alias he
              have hrec := ih depth e e.infos[id].isBool id alias hw ha ha'
              let r := (normD fuel depth alias).run e
              have hv : ∀ σ, Models σ e.cmds → r.1.eval σ = σ id := fun σ hm =>
                (hrec.spec.eval σ hm).trans ((hw.holds σ hm id hi).2.2.2.1 alias he)
              have hscope := hrec.scope.mono (Nat.le_of_lt hsc)
              simp only [he, run_bind]
              change NormBelow e ((if (r.1 == alias) = true then pure r.1
                else setInfo id { e.infos[id] with equal := some r.1 } >>= fun _ => pure r.1 :
                  M Tm).run r.2) (.ref id) e.infos[id].isBool n
              by_cases hsame : (r.1 == alias) = true
              · simp only [hsame, ↓reduceIte, run_pure]
                exact ⟨⟨hrec.spec.stable, hrec.spec.sort, hv⟩, hscope⟩
              · have hs := hrec.spec.stable
                have hset := setAlias_spec hs.wf (Nat.lt_of_lt_of_le hi hs.extension.size)
                  (hs.extension.sort id hi).symm ((hw.infoScoped id hi).mono hs.extension)
                  (fun σ hm => hw.holds σ (hs.extension.models hm) id hi)
                  hrec.spec.sort hrec.scope (fun σ hm => hv σ (hs.extension.models hm))
                simp only [hsame]
                exact ⟨⟨hs.trans hset, hrec.spec.sort.mono hset.extension, hv⟩, hscope⟩
          | none =>
              cases hv : e.infos[id].value? with
              | some k =>
                  simp only [he, hv, run_pure]
                  refine ⟨⟨.refl hw, literal_sort _ _ _, ?_⟩, ?_⟩
                  · intro σ hm
                    obtain ⟨hl, hh⟩ := Info.value?_bounds hv
                    have h := hw.holds σ hm id hi
                    have hb := h.2.1
                    rw [hl, hh] at hb
                    have hval := bounds_literal h.1 hb
                    generalize e.infos[id].isBool = s at *
                    cases s <;> exact hval
                  · generalize e.infos[id].isBool = s
                    cases s <;> trivial
              | none =>
                  simp only [he, hv]
                  by_cases hd : depth = 0
                  · simp only [hd, beq_self_eq_true, ↓reduceIte, run_pure]
                    exact .refl hw ⟨hi, rfl⟩ hsc
                  · have hd' : (depth == 0) = false := by simp [hd]
                    simp only [hd', Bool.false_eq_true, ↓reduceIte, run_bind]
                    let r :=
                      (normResolve (normD fuel (depth - 1)) e.infos[id].shape).run e
                    have hr := normResolve_spec (ih (depth - 1)) hw hi
                    let cont : Option Tm → M Tm := fun
                      | some target => do
                          let result ← normD fuel depth target
                          setInfo id { (← info id) with equal := some result }
                          return result
                      | none => pure (.ref id)
                    change NormBelow e ((cont r.1).run r.2) (.ref id) e.infos[id].isBool n
                    cases ht : r.1 with
                    | none =>
                        exact ⟨⟨hr.stable, AtomSort.mono ⟨hi, rfl⟩ hr.stable.extension, fun _ _ => rfl⟩, hsc⟩
                    | some alias =>
                        obtain ⟨hs, hc, heval⟩ := hr.target alias ht
                        have hrec :=
                          ih depth r.2 e.infos[id].isBool id alias hr.stable.wf hs hc
                        let q := (normD fuel depth alias).run r.2
                        have stable := hr.stable.trans hrec.spec.stable
                        have hit := Nat.lt_of_lt_of_le hi stable.extension.size
                        have hv : ∀ σ, Models σ e.cmds → q.1.eval σ = σ id := fun σ hm =>
                          (hrec.spec.eval σ (hr.stable.cmds.symm ▸ hm)).trans (heval σ hm)
                        have hsort := stable.extension.sort id hi
                        have hset :=
                          setAlias_spec stable.wf hit rfl (stable.wf.infoScoped id hit)
                            (fun σ hm => stable.wf.holds σ hm id hit)
                            (hsort.symm ▸ hrec.spec.sort) hrec.scope
                            (fun σ hm => hv σ (stable.extension.models hm))
                        simp only [cont, run_bind]
                        change NormBelow e ((do
                          setInfo id { (← info id) with equal := some q.1 }
                          return q.1 : M Tm).run q.2) (.ref id) e.infos[id].isBool n
                        simp only [run_bind, run_info q.2 hit, run_pure]
                        exact ⟨
                          ⟨stable.trans hset, hrec.spec.sort.mono hset.extension, hv⟩,
                          hrec.scope.mono (Nat.le_of_lt hsc)
                        ⟩

public theorem normD_spec {e : Enc} {t : Tm} {s : Bool} (hw : e.WF) (ht : AtomSort e s t)
    (fuel depth : Nat)
    : NormSpec e ((normD fuel depth t).run e) t s :=
  (normD_below fuel depth e s e.infos.size t hw ht ht.scoped).spec

public theorem norm_spec {e : Enc} {t : Tm} {s : Bool} (hw : e.WF) (ht : AtomSort e s t)
    : NormSpec e ((norm t).run e) t s :=
  normD_spec hw ht e.infos.size NORM_DEPTH

public structure OffsetSpec (e : Enc) (r : (Atom × Int) × Enc) (t : Atom) (s : Bool)
    : Prop where
  stable : Stable e r.2
  sort : AtomSort r.2 s r.1.1
  boolOffset : s = true → r.1.2 = 0
  eval
    : ∀ σ,
        Models σ e.cmds
        → t.eval σ = if s then r.1.1.eval σ else .int (intVal (r.1.1.eval σ) + r.1.2)

public theorem OffsetSpec.eval_int {e : Enc} {r : (Atom × Int) × Enc} {t : Atom}
    (h : OffsetSpec e r t false) {σ : Nat → Val} (hm : Models σ e.cmds)
    : ∃ x, r.1.1.eval σ = .int x ∧ t.eval σ = .int (x + r.1.2) :=
  ⟨
    intVal (r.1.1.eval σ),
    h.sort.eval_int h.stable.wf (h.stable.cmds.symm ▸ hm),
    h.eval σ hm
  ⟩

private theorem offset_pure {e : Enc} {t : Atom} {s : Bool} (r : Atom × Enc)
    (h : NormSpec e r t s)
    : OffsetSpec e ((r.1, 0), r.2) t s := by
  refine ⟨h.stable, h.sort, fun _ => rfl, ?_⟩
  intro σ hm
  rw [← h.eval σ hm]
  cases s
  · simp only [Bool.false_eq_true, ↓reduceIte, Int.add_zero]
    exact h.sort.eval_int h.stable.wf (h.stable.cmds.symm ▸ hm)
  · rfl

public theorem offsetOf_spec {e : Enc} {t : Tm} {s : Bool} (hw : e.WF)
    (ht : AtomSort e s t)
    : OffsetSpec e ((offsetOf t).run e) t s := by
  let r := (norm t).run e
  have h : NormSpec e r t s := norm_spec hw ht
  simp only [offsetOf, run_bind]
  change OffsetSpec e ((match r.1 with
    | .ref id => do
      match (← info id).shape with
      | .add x k => return (← norm (.ref x), k)
      | _ => return (r.1, 0)
    | _ => pure (r.1, 0) : M (Tm × Int)).run r.2) t s
  cases ha : r.1 with
  | ref id =>
      have hs := h.sort
      rw [ha] at hs
      obtain ⟨hi, hsort⟩ := hs
      simp only [run_bind, run_info r.2 hi]
      split
      · rename_i x k hk
        have hh : r.2.infos[id].shape.expr = some (.add (.ref x) (.int k)) := by
          rw [hk]; rfl
        have hshape := info_shape h.stable.wf hi hh
        have hfalse : s = false := hsort.symm.trans hshape.1.1
        rw [hfalse]
        simp only [run_bind, run_pure]
        have hx := norm_spec h.stable.wf hshape.1.2.1
        refine ⟨h.stable.trans hx.stable, hx.sort, by simp, ?_⟩
        intro σ hm
        have hm' := h.stable.cmds.symm ▸ hm
        have hv := hshape.2 σ hm'
        rw [Expr.eval, hshape.1.2.1.eval_int h.stable.wf hm'] at hv
        have he := h.eval σ hm
        rw [ha] at he
        change t.eval σ = .int (intVal (((norm (.ref x)).run r.2).1.eval σ) + k)
        rw [← he, hx.eval σ hm']
        exact (Option.some.inj hv).symm
      · have h' : NormSpec e (.ref id, r.2) t s :=
          ⟨h.stable, ha ▸ h.sort, fun σ hm => ha ▸ h.eval σ hm⟩
        exact offset_pure (.ref id, r.2) h'
  | int x =>
      have h' : NormSpec e (.int x, r.2) t s :=
        ⟨h.stable, ha ▸ h.sort, fun σ hm => ha ▸ h.eval σ hm⟩
      exact offset_pure (.int x, r.2) h'
  | bool b =>
      have h' : NormSpec e (.bool b, r.2) t s :=
        ⟨h.stable, ha ▸ h.sort, fun σ hm => ha ▸ h.eval σ hm⟩
      exact offset_pure (.bool b, r.2) h'

public structure RangeSpec (e : Enc) (r : (Option Int × Option Int) × Enc) (t : Tm)
    : Prop where
  stable : Stable e r.2
  bounds : ∀ σ, Models σ e.cmds → InBounds r.1.1 r.1.2 (intVal (t.eval σ))

public theorem range_spec {e : Enc} {t : Tm} {s : Bool} (hw : e.WF) (ht : AtomSort e s t)
    : RangeSpec e ((range t).run e) t := by
  let r := (norm t).run e
  have h : NormSpec e r t s := norm_spec hw ht
  simp only [range, run_bind]
  change RangeSpec e ((match r.1 with
    | .int v => pure (some v, some v)
    | .bool b => pure (if b then (some 1, some 1) else (some 0, some 0))
    | .ref id => do let i ← info id; return (i.lo, i.hi) :
      M (Option Int × Option Int)).run r.2) t
  cases hr : r.1 with
  | ref id =>
      have hs := h.sort.scoped
      rw [hr] at hs
      have hi : id < r.2.infos.size := hs
      simp only [run_bind, run_info r.2 hi, run_pure]
      refine ⟨h.stable, fun σ hm => ?_⟩
      rw [← h.eval σ hm, hr]
      exact (h.stable.wf.holds σ (h.stable.cmds.symm ▸ hm) id hi).2.1
  | int x =>
      refine ⟨h.stable, fun σ hm => ?_⟩
      rw [← h.eval σ hm, hr]
      change InBounds (some x) (some x) x
      simp [InBounds]
  | bool b =>
      refine ⟨h.stable, fun σ hm => ?_⟩
      rw [← h.eval σ hm, hr]
      cases b <;> change InBounds (some _) (some _) _ <;> simp [InBounds, intVal, Atom.eval]

public theorem isBoolTm_spec {e : Enc} {t : Tm} {s : Bool} (ht : AtomSort e s t)
    : (isBoolTm t).run e = (s, e) := by
  cases t with
  | ref id =>
      obtain ⟨hi, hs⟩ := ht
      simp only [isBoolTm, run_bind, run_info e hi, run_pure, hs]
  | int _ => cases ht; rfl
  | bool _ => cases ht; rfl

/-! ## Pure constructors -/

public theorem TermSpec.before {e f : Enc} {r : Atom × Enc} {s : Bool}
    {v : (Nat → Val) → Val} (h : TermSpec f r s v) (p : ConsExt e f)
    : TermSpec e r s v :=
  ⟨p.trans h.extension, h.sort, h.eval⟩

public theorem TermSpec.mapEval {e : Enc} {r : Atom × Enc} {s : Bool}
    {v w : (Nat → Val) → Val} (h : TermSpec e r s v)
    (hv : ∀ σ, Models σ r.2.cmds → v σ = w σ)
    : TermSpec e r s w :=
  ⟨h.extension, h.sort, fun σ hm => (h.eval σ hm).trans (hv σ hm)⟩

private theorem TermSpec.pure {e : Enc} {t : Atom} {s : Bool} (hw : e.WF)
    (ht : AtomSort e s t)
    : TermSpec e (t, e) s t.eval :=
  ⟨.refl hw, ht, fun _ _ => rfl⟩

private theorem def_shape {e : Enc} {s : Bool} {expr : Expr} {sh : Shape}
    (hs : ExprSort e s expr) (h : sh.expr = none ∨ sh.expr = some expr)
    : ∀ x, sh.expr = some x → ExprScoped e.infos.size x ∧ ExprSort e s x := by
  intro x hx
  rcases h with h | h <;> rw [hx] at h
  · cases h
  · cases h
    exact ⟨hs.scoped, hs⟩

private theorem def_shape_eval {sh : Shape} {expr : Expr} {σ : Nat → Val} {val : Val}
    (h : sh.expr = none ∨ sh.expr = some expr) (hv : expr.eval σ = some val)
    : ∀ x, sh.expr = some x → x.eval σ = some val := by
  intro x hx
  rcases h with h | h <;> rw [hx] at h
  · cases h
  · cases h
    exact hv

private theorem define_same {e : Enc} (hw : e.WF) {s : Bool} {expr : Expr}
    {lo hi : Option Int} {sh : Shape} {v : (Nat → Val) → Val} (hs : ExprSort e s expr)
    (hsh : sh.expr = none ∨ sh.expr = some expr)
    (hev : ∀ σ, Models σ e.cmds → expr.eval σ = some (v σ))
    (hvs : ∀ σ, Models σ e.cmds → (v σ).hasSort s)
    (hvb : ∀ σ, Models σ e.cmds → InBounds lo hi (intVal (v σ)))
    : TermSpec e ((define s expr lo hi sh).run e) s v :=
  define_spec hw
    ⟨
      hs,
      ⟨by simp, def_shape hs hsh⟩,
      hev,
      hvs,
      hvb,
      fun σ hm => def_shape_eval hsh (hev σ hm)
    ⟩

private theorem define_bool_same {e : Enc} (hw : e.WF) {expr : Expr} {sh : Shape}
    {v : (Nat → Val) → Bool}
    (hs : ExprSort e true expr) (hsh : sh.expr = none ∨ sh.expr = some expr)
    (hev : ∀ σ, Models σ e.cmds → expr.eval σ = some (.bool (v σ)))
    : TermSpec e ((defineBool expr sh).run e) true (fun σ => .bool (v σ)) :=
  defineBool_spec hw hs (def_shape hs hsh) hev (fun σ hm => def_shape_eval hsh (hev σ hm))

public theorem notT_spec {e : Enc} {a : Tm} (hw : e.WF) (ha : AtomSort e true a)
    : TermSpec e ((notT a).run e) true (fun σ => .bool (!(boolVal (a.eval σ)))) := by
  have hn := norm_spec hw ha
  generalize he : (norm a).run e = r at hn
  obtain ⟨t, f⟩ := r
  simp only [notT, run_bind, he]
  cases t with
  | int _ => cases hn.sort
  | bool b =>
      refine ((TermSpec.pure hn.stable.wf (t := .bool !b) rfl).before
                hn.stable.conservative).mapEval
        ?_
      intro σ hm
      have hv : Atom.eval σ (.bool b) = a.eval σ :=
        hn.eval σ (hn.stable.extension.models hm)
      rw [← hv]
      rfl
  | ref id =>
      obtain ⟨hi, _⟩ := hn.sort
      simp only [run_bind, run_info f hi]
      split
      · rename_i x hs
        have hh : f.infos[id].shape.expr = some (.not (.ref x)) := by rw [hs]; rfl
        have hshape := info_shape hn.stable.wf hi hh
        have hx := norm_spec hn.stable.wf hshape.1.2
        refine (hx.asTerm.before hn.stable.conservative).mapEval ?_
        intro σ hm
        have hf := hx.stable.extension.models hm
        have hv := hshape.2 σ hf
        have hb := hshape.1.2.eval_bool hn.stable.wf hf
        rw [Expr.eval, hb] at hv
        have h : Val.bool (!(boolVal (Atom.eval σ (.ref x)))) = a.eval σ :=
          (Option.some.inj hv).trans (hn.eval σ (hn.stable.extension.models hf))
        rw [← h]
        conv => lhs; rw [hb]
        cases boolVal (Atom.eval σ (.ref x)) <;> rfl
      · have hnot :=
          define_bool_same hn.stable.wf (v := fun σ => !(boolVal (Atom.eval σ (.ref id))))
            (expr := .not (.ref id)) (sh := .not id) ⟨rfl, hn.sort⟩ (Or.inr rfl)
            (fun σ hm => by
              rw [Expr.eval, hn.sort.eval_bool hn.stable.wf hm]
              rfl)
        refine (hnot.before hn.stable.conservative).mapEval ?_
        intro σ hm
        rw [hn.eval σ (hn.stable.extension.models (hnot.extension.extension.models hm))]

private theorem bounds_map {lo hi : Option Int} {x : Int} {f : Int → Int}
    (h : InBounds lo hi x) (hf : ∀ a b, a ≤ b → f a ≤ f b)
    : InBounds (lo.map f) (hi.map f) (f x) := by
  obtain ⟨hl, hh⟩ := h
  constructor
  · cases lo <;> simp_all <;> exact hf _ _ hl
  · cases hi <;> simp_all <;> exact hf _ _ hh

private theorem bounds_map_flip {lo hi : Option Int} {x : Int} {f : Int → Int}
    (h : InBounds lo hi x) (hf : ∀ a b, a ≤ b → f b ≤ f a)
    : InBounds (hi.map f) (lo.map f) (f x) := by
  obtain ⟨hl, hh⟩ := h
  constructor
  · cases hi <;> simp_all <;> exact hf _ _ hh
  · cases lo <;> simp_all <;> exact hf _ _ hl

private theorem bounds_combine {lo hi la ha lb hb : Option Int} {x y : Int}
    {f : Int → Int → Int} (hx : InBounds la ha x) (hy : InBounds lb hb y)
    (hl : lo = both f la lb) (hh : hi = both f ha hb)
    (hf : ∀ a b c d, a ≤ c → b ≤ d → f a b ≤ f c d)
    : InBounds lo hi (f x y) := by
  subst lo hi
  obtain ⟨hxl, hxh⟩ := hx
  obtain ⟨hyl, hyh⟩ := hy
  constructor
  · cases la <;> cases lb <;> simp_all [both, bind, pure] <;> exact hf _ _ _ _ hxl hyl
  · cases ha <;> cases hb <;> simp_all [both, bind, pure] <;> exact hf _ _ _ _ hxh hyh

private theorem addK_tail {e : Enc} {a : Tm} (hw : e.WF) (ha : AtomSort e false a)
    (k : Int)
    : TermSpec e
        ((do
          if k == 0 then return a
          match a with
          | .int value => return .int (value + k)
          | .ref id =>
              let (lo, hi) ← range a
              define false (.add a (.int k)) (lo.map (· + k)) (hi.map (· + k)) (.add id k)
          | _ => return a
          : M Tm).run
          e)
        false (fun σ => .int (intVal (a.eval σ) + k)) := by
  by_cases hk : k = 0
  · subst k
    refine (TermSpec.pure hw ha).mapEval ?_
    intro σ hm
    simpa only [Int.add_zero] using ha.eval_int hw hm
  · have hk' : (k == 0) = false := by simp [hk]
    simp only [hk', Bool.false_eq_true, ↓reduceIte]
    cases a with
    | bool _ => cases ha
    | int _ => exact TermSpec.pure hw rfl
    | ref id =>
        have hr := range_spec hw ha
        generalize h : (range (.ref id)).run e = r at hr
        obtain ⟨⟨lo, hi⟩, f⟩ := r
        simp only [run_bind, h]
        have hf := ha.mono hr.stable.extension
        apply TermSpec.before _ hr.stable.conservative
        refine define_same hr.stable.wf ⟨rfl, hf, rfl⟩ (Or.inr rfl) ?_ (fun _ _ => rfl) ?_
        · intro σ hm
          rw [Expr.eval, hf.eval_int hr.stable.wf hm]
          rfl
        · intro σ hm
          exact bounds_map (hr.bounds σ (hr.stable.extension.models hm))
            (fun _ _ _ => by omega)

public theorem addK_spec {e : Enc} {a : Tm} (hw : e.WF) (ha : AtomSort e false a)
    (k : Int)
    : TermSpec e ((addK a k).run e) false (fun σ => .int (intVal (a.eval σ) + k)) := by
  have ho := offsetOf_spec hw ha
  generalize h : (offsetOf a).run e = r at ho
  obtain ⟨⟨b, j⟩, f⟩ := r
  simp only [addK, run_bind, h]
  cases b with
  | ref id =>
      have hs := addK_tail ho.stable.wf ho.sort (k + j)
      refine (hs.before ho.stable.conservative).mapEval ?_
      intro σ hm
      rw [ho.eval σ (ho.stable.extension.models (hs.extension.extension.models hm))]
      simp only [Bool.false_eq_true, ↓reduceIte, intVal]
      congr 1
      omega
  | int _ | bool _ =>
      all_goals
        have hn := norm_spec ho.stable.wf (ha.mono ho.stable.extension)
        have ht := addK_tail hn.stable.wf hn.sort k
        refine ((ht.before hn.stable.conservative).before ho.stable.conservative).mapEval
          ?_
        intro σ hm
        rw [hn.eval σ (hn.stable.extension.models (ht.extension.extension.models hm))]

private theorem add_range {e : Enc} {a b : Tm} (hw : e.WF)
    (ha : AtomSort e false a) (hb : AtomSort e false b)
    : TermSpec e
        ((do
          let (la, ha) ← range a
          let (lb, hb) ← range b
          let sh :=
            match a, b with
            | .ref x, .ref y => Shape.sum x y
            | _, _ => .none
          define false (.add a b) (both (· + ·) la lb) (both (· + ·) ha hb) sh
          : M Tm).run
          e)
        false (fun σ => .int (intVal (a.eval σ) + intVal (b.eval σ))) := by
  have h₁ := range_spec hw ha
  generalize hr₁ : (range a).run e = r at h₁
  obtain ⟨⟨la, ua⟩, f⟩ := r
  have h₂ := range_spec h₁.stable.wf (hb.mono h₁.stable.extension)
  generalize hr₂ : (range b).run f = r at h₂
  obtain ⟨⟨lb, ub⟩, g⟩ := r
  simp only [run_bind, hr₁, hr₂]
  have p := h₁.stable.trans h₂.stable
  have ha' := ha.mono p.extension
  have hb' := hb.mono p.extension
  apply TermSpec.before _ p.conservative
  refine define_same p.wf ⟨rfl, ha', hb'⟩ ?_ ?_ (fun _ _ => rfl) ?_
  · cases a <;> cases b <;> first | exact Or.inl rfl | exact Or.inr rfl
  · intro σ hm
    rw [Expr.eval, ha'.eval_int p.wf hm, hb'.eval_int p.wf hm]
    rfl
  · intro σ hm
    exact bounds_combine (h₁.bounds σ (p.extension.models hm))
      (h₂.bounds σ (h₂.stable.extension.models hm)) rfl rfl (fun _ _ _ _ _ _ => by omega)

public theorem addT_spec {e : Enc} {a b : Tm} (hw : e.WF)
    (ha : AtomSort e false a) (hb : AtomSort e false b)
    : TermSpec e ((addT a b).run e) false
        (fun σ => .int (intVal (a.eval σ) + intVal (b.eval σ))) := by
  have h₁ := norm_spec hw ha
  generalize hr₁ : (norm a).run e = r at h₁
  obtain ⟨x, f⟩ := r
  have h₂ := norm_spec h₁.stable.wf (hb.mono h₁.stable.extension)
  generalize hr₂ : (norm b).run f = r at h₂
  obtain ⟨y, g⟩ := r
  simp only [addT, run_bind, hr₁, hr₂]
  have p := h₁.stable.trans h₂.stable
  have hx := h₁.sort.mono h₂.stable.extension
  have hy := h₂.sort
  have hv : ∀ σ, Models σ g.cmds → x.eval σ = a.eval σ ∧ y.eval σ = b.eval σ := fun σ hm =>
    ⟨h₁.eval σ (p.extension.models hm), h₂.eval σ (h₂.stable.extension.models hm)⟩
  suffices hh : TermSpec g ((match x, y with
    | .int n, y => addK y n
    | x, .int n => addK x n
    | x, y => do
      let (la, ha) ← range x
      let (lb, hb) ← range y
      let shape := match x, y with
        | .ref i, .ref j => Shape.sum i j
        | _, _ => .none
      define false (.add x y) (both (· + ·) la lb) (both (· + ·) ha hb) shape).run g) false
      (fun σ => .int (intVal (x.eval σ) + intVal (y.eval σ))) by
    refine (hh.before p.conservative).mapEval ?_
    intro σ hm
    obtain ⟨h₁, h₂⟩ := hv σ (hh.extension.extension.models hm)
    rw [h₁, h₂]
  cases x with
  | bool _ => cases hx
  | int n =>
      refine (addK_spec p.wf hy n).mapEval ?_
      intro σ _
      simp [Atom.eval, intVal, Int.add_comm]
  | ref i =>
      cases y with
      | bool _ => cases hy
      | int n => exact addK_spec p.wf hx n
      | ref j => exact add_range p.wf hx hy

private theorem sub_range {e : Enc} {a b : Tm} (hw : e.WF)
    (ha : AtomSort e false a) (hb : AtomSort e false b)
    : TermSpec e
        ((do
          let (la, ha) ← range a
          let (lb, hb) ← range b
          define false (.sub a b) (both (· - ·) la hb) (both (· - ·) ha lb)
          : M Tm).run
          e)
        false (fun σ => .int (intVal (a.eval σ) - intVal (b.eval σ))) := by
  have h₁ := range_spec hw ha
  generalize hr₁ : (range a).run e = r at h₁
  obtain ⟨⟨la, ua⟩, f⟩ := r
  have h₂ := range_spec h₁.stable.wf (hb.mono h₁.stable.extension)
  generalize hr₂ : (range b).run f = r at h₂
  obtain ⟨⟨lb, ub⟩, g⟩ := r
  simp only [run_bind, hr₁, hr₂]
  have p := h₁.stable.trans h₂.stable
  have ha' := ha.mono p.extension
  have hb' := hb.mono p.extension
  apply TermSpec.before _ p.conservative
  refine define_same p.wf ⟨rfl, ha', hb'⟩ (Or.inl rfl) ?_ (fun _ _ => rfl) ?_
  · intro σ hm
    rw [Expr.eval, ha'.eval_int p.wf hm, hb'.eval_int p.wf hm]
    rfl
  · intro σ hm
    have ha : InBounds la ua (intVal (a.eval σ)) := h₁.bounds σ (p.extension.models hm)
    have hb : InBounds lb ub (intVal (b.eval σ)) := h₂.bounds σ (h₂.stable.extension.models hm)
    obtain ⟨hl₁, hh₁⟩ := ha
    obtain ⟨hl₂, hh₂⟩ := hb
    change InBounds (both (· - ·) la ub) (both (· - ·) ua lb)
      (intVal (a.eval σ) - intVal (b.eval σ))
    constructor
    · cases la <;> cases ub <;> simp [both, bind, pure] at * <;> omega
    · cases ua <;> cases lb <;> simp [both, bind, pure] at * <;> omega

public theorem subT_spec {e : Enc} {a b : Tm} (hw : e.WF)
    (ha : AtomSort e false a) (hb : AtomSort e false b)
    : TermSpec e ((subT a b).run e) false
        (fun σ => .int (intVal (a.eval σ) - intVal (b.eval σ))) := by
  have h₁ := norm_spec hw ha
  generalize hr₁ : (norm a).run e = r at h₁
  obtain ⟨x, f⟩ := r
  have h₂ := norm_spec h₁.stable.wf (hb.mono h₁.stable.extension)
  generalize hr₂ : (norm b).run f = r at h₂
  obtain ⟨y, g⟩ := r
  simp only [subT, run_bind, hr₁, hr₂]
  have p := h₁.stable.trans h₂.stable
  have hx := h₁.sort.mono h₂.stable.extension
  have hy := h₂.sort
  have hv : ∀ σ, Models σ g.cmds → x.eval σ = a.eval σ ∧ y.eval σ = b.eval σ := fun σ hm =>
    ⟨h₁.eval σ (p.extension.models hm), h₂.eval σ (h₂.stable.extension.models hm)⟩
  suffices hh : TermSpec g ((match x, y with
    | x, .int n => addK x (-n)
    | x, y => do
      if x == y then return .int 0
      let a ← range x
      let b ← range y
      define false (.sub x y) (both (· - ·) a.1 b.2) (both (· - ·) a.2 b.1)).run g) false
      (fun σ => .int (intVal (x.eval σ) - intVal (y.eval σ))) by
    refine (hh.before p.conservative).mapEval ?_
    intro σ hm
    obtain ⟨h₁, h₂⟩ := hv σ (hh.extension.extension.models hm)
    rw [h₁, h₂]
  cases y with
  | bool _ => cases hy
  | int n =>
      refine (addK_spec p.wf hx (-n)).mapEval ?_
      intro σ _
      simp [Atom.eval, intVal, Int.sub_eq_add_neg]
  | ref j =>
      by_cases h : x = .ref j
      · subst x
        simp only [beq_self_eq_true, ↓reduceIte, run_pure, Int.sub_self]
        exact TermSpec.pure p.wf rfl
      · have hh : (x == .ref j) = false := by simp [h]
        simp only [hh, Bool.false_eq_true, ↓reduceIte]
        exact sub_range p.wf hx hy

private def compareVal (isEq : Bool) (x y : Val) : Bool :=
  if isEq then decide (x = y) else decide (intVal x ≤ intVal y)

private structure CmpArgsSpec (e : Enc) (r : (Tm × Tm) × Enc) (a b : Tm) (isEq : Bool)
    : Prop where
  stable : Stable e r.2
  sort : ∃ s, (isEq = false → s = false) ∧ AtomSort r.2 s r.1.1 ∧ AtomSort r.2 s r.1.2
  eval
    : ∀ σ,
        Models σ e.cmds
        → compareVal isEq (r.1.1.eval σ) (r.1.2.eval σ)
          = compareVal isEq (a.eval σ) (b.eval σ)

private theorem compareVal_int (b : Bool) (x y : Int)
    : compareVal b (.int x) (.int y) = if b then decide (x = y) else decide (x ≤ y) := by
  cases b <;> simp [compareVal, intVal] <;> rfl

private theorem decide_congr_iff {p q : Prop} [Decidable p] [Decidable q] (h : p ↔ q)
    : decide p = decide q := by
  by_cases hp : p
  · simp [hp, h.mp hp]
  · have hq : ¬q := fun hq => hp (h.mpr hq)
    simp [hp, hq]

private theorem compare_shift_left (b : Bool) (x y i j : Int)
    : compareVal b (.int (x + i - j)) (.int y)
      = compareVal b (.int (x + i)) (.int (y + j)) := by
  cases b <;> simp only [compareVal_int, Bool.false_eq_true, ↓reduceIte] <;>
    apply decide_congr_iff <;> omega

private theorem compare_shift_right (b : Bool) (x y i j : Int)
    : compareVal b (.int x) (.int (y + j - i))
      = compareVal b (.int (x + i)) (.int (y + j)) := by
  cases b <;> simp only [compareVal_int, Bool.false_eq_true, ↓reduceIte] <;>
    apply decide_congr_iff <;> omega

private theorem compare_shift_same (isEq : Bool) (x i j : Int)
    : compareVal isEq (.int i) (.int j)
      = compareVal isEq (.int (x + i)) (.int (x + j)) := by
  cases isEq <;> simp only [compareVal_int, Bool.false_eq_true, ↓reduceIte] <;>
    apply decide_congr_iff <;> omega

private theorem cmpArgs_spec {e : Enc} {a b : Tm} {s : Bool} (hw : e.WF)
    (ha : AtomSort e s a) (hb : AtomSort e s b) (isEq : Bool)
    (hs : isEq = false → s = false)
    : CmpArgsSpec e ((cmpArgs isEq a b).run e) a b isEq := by
  have h₁ := offsetOf_spec hw ha
  generalize he₁ : (offsetOf a).run e = r at h₁
  obtain ⟨⟨x, i⟩, f⟩ := r
  have h₂ := offsetOf_spec h₁.stable.wf (hb.mono h₁.stable.extension)
  generalize he₂ : (offsetOf b).run f = r at h₂
  obtain ⟨⟨y, j⟩, g⟩ := r
  simp only [cmpArgs, run_bind, he₁, he₂]
  have st := h₁.stable.trans h₂.stable
  have hx : AtomSort g s x := h₁.sort.mono h₂.stable.extension
  have hy : AtomSort g s y := h₂.sort
  have hm₁ {σ : Nat → Val} (hm : Models σ e.cmds) : Models σ f.cmds := h₁.stable.cmds.symm ▸ hm
  have hxi (h : s = false) {σ : Nat → Val} (hm : Models σ e.cmds) :
      a.eval σ = .int (intVal (x.eval σ) + i) := by
    simpa only [h, Bool.false_eq_true, ↓reduceIte] using h₁.eval σ hm
  have hyi (h : s = false) {σ : Nat → Val} (hm : Models σ e.cmds) :
      b.eval σ = .int (intVal (y.eval σ) + j) := by
    simpa only [h, Bool.false_eq_true, ↓reduceIte] using h₂.eval σ (hm₁ hm)
  have left_shift (k : Int) (h : x = .int k) :
      CmpArgsSpec e ((.int (k + i - j), y), g) a b isEq := by
    have hs' : s = false := by rw [h] at hx; exact hx
    refine ⟨st, ⟨false, fun _ => rfl, rfl, hs' ▸ hy⟩, ?_⟩
    intro σ hm
    have hmy : Models σ g.cmds := st.cmds.symm ▸ hm
    have hy' := (hs' ▸ hy : AtomSort g false y).eval_int st.wf hmy
    change compareVal isEq (.int (k + i - j)) (y.eval σ) = _
    rw [hxi hs' hm, hyi hs' hm, h]
    conv => lhs; rw [hy']
    exact compare_shift_left isEq k (intVal (y.eval σ)) i j
  have right_shift (k : Int) (h : y = .int k) :
      CmpArgsSpec e ((x, .int (k + j - i)), g) a b isEq := by
    have hs' : s = false := by rw [h] at hy; exact hy
    refine ⟨st, ⟨false, fun _ => rfl, hs' ▸ hx, rfl⟩, ?_⟩
    intro σ hm
    have hmx : Models σ g.cmds := st.cmds.symm ▸ hm
    have hx' := (hs' ▸ hx : AtomSort g false x).eval_int st.wf hmx
    change compareVal isEq (x.eval σ) (.int (k + j - i)) = _
    rw [hxi hs' hm, hyi hs' hm, h]
    conv => lhs; rw [hx']
    exact compare_shift_right isEq (intVal (x.eval σ)) k i j
  have fallback : CmpArgsSpec e ((do
      let a' ← norm a
      let b' ← norm b
      return (a', b') : M (Tm × Tm)).run g) a b isEq := by
    have ha' := norm_spec st.wf (ha.mono st.extension)
    have hb' := norm_spec ha'.stable.wf (hb.mono (st.extension.trans ha'.stable.extension))
    let p := (norm a).run g
    let q := (norm b).run p.2
    change CmpArgsSpec e ((p.1, q.1), q.2) a b isEq
    refine ⟨st.trans (ha'.stable.trans hb'.stable),
      ⟨s, hs, ha'.sort.mono hb'.stable.extension, hb'.sort⟩, ?_⟩
    intro σ hm
    change compareVal isEq (p.1.eval σ) (q.1.eval σ) = _
    rw [ha'.eval σ (st.cmds.symm ▸ hm), hb'.eval σ ((st.trans ha'.stable).cmds.symm ▸ hm)]
  by_cases h : x = y
  · subst y
    simp only [beq_self_eq_true, ↓reduceIte, run_pure]
    refine ⟨st, ⟨false, fun _ => rfl, rfl, rfl⟩, ?_⟩
    intro σ hm
    change compareVal isEq (.int i) (.int j) = _
    cases s with
    | false =>
        rw [hxi rfl hm, hyi rfl hm]
        exact compare_shift_same isEq _ i j
    | true =>
        have he : isEq = true := by cases isEq <;> simp_all
        have hi : i = 0 := h₁.boolOffset rfl
        have hj : j = 0 := h₂.boolOffset rfl
        have ha : a.eval σ = x.eval σ := h₁.eval σ hm
        have hb : b.eval σ = x.eval σ := h₂.eval σ (hm₁ hm)
        simp [hi, hj, he, compareVal, ha, hb]
  · have hb : (x == y) = false := by simp [h]
    simp only [hb, Bool.false_eq_true, ↓reduceIte]
    cases x <;> cases y <;> cases isEq <;> first
      | exact left_shift _ rfl
      | exact right_shift _ rfl
      | exact fallback

private theorem ltB_sep {u l : Option Int} {x y : Int}
    (h : ltB u l = true) (hx : u.all (x ≤ ·)) (hy : l.all (· ≤ y))
    : x < y := by
  cases u <;> cases l <;> simp [ltB] at * <;> omega

private theorem leB_sep {u l : Option Int} {x y : Int}
    (h : leB u l = true) (hx : u.all (x ≤ ·)) (hy : l.all (· ≤ y))
    : x ≤ y := by
  cases u <;> cases l <;> simp [leB] at * <;> omega

public theorem le_spec {e : Enc} {a b : Tm} (hw : e.WF)
    (ha : AtomSort e false a) (hb : AtomSort e false b)
    : TermSpec e ((le a b).run e) true
        (fun σ => .bool (decide (intVal (a.eval σ) ≤ intVal (b.eval σ)))) := by
  have h := cmpArgs_spec hw ha hb false (fun _ => rfl)
  generalize hr : (cmpArgs false a b).run e = r at h
  obtain ⟨⟨x, y⟩, f⟩ := r
  obtain ⟨s, hs, hx, hy⟩ := h.sort
  have hfalse := hs rfl
  subst s
  simp only [le, run_bind, hr]
  suffices hh : TermSpec f ((do
    if x == y then return .bool true
    let l ← range x
    let r ← range y
    if leB l.2 r.1 then return .bool true
    if ltB r.2 l.1 then return .bool false
    defineBool (.le x y) (leShape x y) : M Tm).run f) true
    (fun σ => .bool (decide (intVal (x.eval σ) ≤ intVal (y.eval σ)))) by
    refine (hh.before h.stable.conservative).mapEval ?_
    intro σ hm
    have hv := h.eval σ (h.stable.extension.models (hh.extension.extension.models hm))
    exact congrArg Val.bool hv
  by_cases eq : x = y
  · subst y
    simp only [beq_self_eq_true, ↓reduceIte, run_pure, Int.le_refl, decide_true]
    exact TermSpec.pure h.stable.wf rfl
  · have heq : (x == y) = false := by simp [eq]
    simp only [heq, Bool.false_eq_true, ↓reduceIte]
    have h₁ := range_spec h.stable.wf hx
    generalize hr₁ : (range x).run f = r at h₁
    obtain ⟨⟨lx, ux⟩, g⟩ := r
    have h₂ := range_spec h₁.stable.wf (hy.mono h₁.stable.extension)
    generalize hr₂ : (range y).run g = r at h₂
    obtain ⟨⟨ly, uy⟩, k⟩ := r
    simp only [run_bind, hr₁, hr₂]
    have p := h₁.stable.trans h₂.stable
    apply TermSpec.before _ p.conservative
    split
    · rename_i hle
      refine (TermSpec.pure p.wf (t := .bool true) rfl).mapEval ?_
      intro σ hm
      have h := leB_sep hle (h₁.bounds σ (p.extension.models hm)).2
        (h₂.bounds σ (h₂.stable.extension.models hm)).1
      change intVal (x.eval σ) ≤ intVal (y.eval σ) at h
      change Val.bool true = .bool (decide (intVal (x.eval σ) ≤ intVal (y.eval σ)))
      simp [h]
    · split
      · rename_i hlt
        refine (TermSpec.pure p.wf (t := .bool false) rfl).mapEval ?_
        intro σ hm
        have h := ltB_sep hlt (h₂.bounds σ (h₂.stable.extension.models hm)).2
          (h₁.bounds σ (p.extension.models hm)).1
        change intVal (y.eval σ) < intVal (x.eval σ) at h
        change Val.bool false = .bool (decide (intVal (x.eval σ) ≤ intVal (y.eval σ)))
        simp [Int.not_le.mpr h]
      · have hx := hx.mono p.extension
        have hy := hy.mono p.extension
        refine define_bool_same p.wf ⟨rfl, hx, hy⟩ ?_ ?_
        · cases x <;> cases y <;> first | exact Or.inl rfl | exact Or.inr rfl
        · intro σ hm
          rw [Expr.eval, hx.eval_int p.wf hm, hy.eval_int p.wf hm]
          rfl

public theorem mulK_spec {e : Enc} {a : Tm} (hw : e.WF) (ha : AtomSort e false a)
    (k : Int)
    : TermSpec e ((mulK a k).run e) false (fun σ => .int (k * intVal (a.eval σ))) := by
  have h := norm_spec hw ha
  generalize he : (norm a).run e = r at h
  obtain ⟨x, f⟩ := r
  simp only [mulK, run_bind, he]
  suffices hh : TermSpec f ((mulTail k x).run f)
    false (fun σ => .int (k * intVal (x.eval σ))) by
    refine (hh.before h.stable.conservative).mapEval ?_
    intro σ hm
    have hv : x.eval σ = a.eval σ :=
      h.eval σ (h.stable.extension.models (hh.extension.extension.models hm))
    rw [hv]
  simp only [mulTail]
  cases x with
  | bool _ => cases h.sort
  | int n =>
      refine (TermSpec.pure h.stable.wf (t := .int (n * k)) rfl).mapEval ?_
      intro _ _
      exact congrArg Val.int (Int.mul_comm n k)
  | ref id =>
      by_cases hz : k = 0
      · subst k
        simp only [beq_self_eq_true, ↓reduceIte, run_pure, Int.zero_mul]
        exact TermSpec.pure h.stable.wf rfl
      · have hzf : (k == 0) = false := by simp [hz]
        simp only [hzf, Bool.false_eq_true, ↓reduceIte]
        by_cases ho : k = 1
        · subst k
          simp only [beq_self_eq_true, ↓reduceIte, run_pure, Int.one_mul]
          exact (TermSpec.pure h.stable.wf h.sort).mapEval (fun _ hm => h.sort.eval_int h.stable.wf hm)
        · have hof : (k == 1) = false := by simp [ho]
          simp only [hof, Bool.false_eq_true, ↓reduceIte]
          have hr := range_spec h.stable.wf h.sort
          generalize hrun : (range (.ref id)).run f = r at hr
          obtain ⟨⟨lo, hi⟩, g⟩ := r
          simp only [run_bind, hrun]
          have hx := h.sort.mono hr.stable.extension
          apply TermSpec.before _ hr.stable.conservative
          refine define_same hr.stable.wf ⟨rfl, hx⟩ (Or.inl rfl) ?_ (fun _ _ => rfl) ?_
          · intro σ hm
            rw [Expr.eval, hx.eval_int hr.stable.wf hm]
            rfl
          · intro σ hm
            have hb : InBounds lo hi (intVal (Atom.eval σ (.ref id))) :=
              hr.bounds σ (hr.stable.extension.models hm)
            change InBounds _ _ (k * intVal (Atom.eval σ (.ref id)))
            rw [Int.mul_comm]
            split
            · rename_i hpos
              exact bounds_map hb
                (fun _ _ hle => Int.mul_le_mul_of_nonneg_right hle (by omega))
            · rename_i hneg
              exact bounds_map_flip hb
                (fun _ _ hle => Int.mul_le_mul_of_nonpos_right hle (by omega))

public theorem doubleT_spec {e : Enc} {a : Tm} (hw : e.WF) (ha : AtomSort e false a)
    : TermSpec e ((doubleT a).run e) false (fun σ => .int (2 * intVal (a.eval σ))) :=
  mulK_spec hw ha 2

private def IsRef : Tm → Prop
  | .ref _ => True
  | _ => False

private def boolAt (σ : Nat → Val) (a : Tm) : Bool := boolVal (a.eval σ)

private def BoolList (e : Enc) (xs : List Tm) : Prop :=
  ∀ a ∈ xs, AtomSort e true a

private theorem BoolList.mono {e f : Enc} {xs : List Tm} (h : BoolList e xs)
    (p : e.Extends f)
    : BoolList f xs :=
  fun a hm => (h a hm).mono p

private def logic (id a b : Bool) : Bool := if id then a && b else a || b

private def logicValue (id : Bool) (σ : Nat → Val) (xs : List Tm) : Bool :=
  if id then xs.all (boolAt σ) else xs.any (boolAt σ)

private theorem logicValue_cons (id : Bool) (σ : Nat → Val) (a : Tm) (xs : List Tm)
    : logicValue id σ (a :: xs) = logic id (boolAt σ a) (logicValue id σ xs) := by
  cases id <;> rfl

private theorem logicValue_append (id : Bool) (σ : Nat → Val) (xs ys : List Tm)
    : logicValue id σ (xs ++ ys)
      = logic id (logicValue id σ xs) (logicValue id σ ys) := by
  cases id <;> simp [logicValue, logic]

private theorem logicValue_singleton (id : Bool) (σ : Nat → Val) (a : Tm)
    : logicValue id σ [a] = boolAt σ a := by
  cases id <;> simp [logicValue]

private theorem logicValue_empty (id : Bool) (σ : Nat → Val)
    : logicValue id σ [] = id := by
  cases id <;> rfl

private theorem logic_assoc (id a b c : Bool)
    : logic id (logic id a b) c = logic id a (logic id b c) := by
  cases id <;> cases a <;> cases b <;> cases c <;> rfl

private theorem logic_neutral (id a : Bool) : logic id id a = a := by
  cases id <;> rfl

private theorem logic_absorb (id a : Bool) : logic id (!id) a = !id := by
  cases id <;> rfl

private theorem logic_absorb_right (id a : Bool) : logic id a (!id) = !id := by
  cases id <;> cases a <;> rfl

private theorem logic_duplicate {id : Bool} {σ : Nat → Val} {xs : List Tm} {a : Tm}
    (h : a ∈ xs)
    : logic id (logicValue id σ xs) (boolAt σ a) = logicValue id σ xs := by
  cases id
  · by_cases h' : xs.any (boolAt σ) = false
    · have ha := List.any_eq_false.mp h' a h
      simp [logic, logicValue, h', ha]
    · have h' : xs.any (boolAt σ) = true := by simpa using h'
      simp [logic, logicValue, h']
  · by_cases h' : xs.all (boolAt σ) = true
    · have ha := List.all_eq_true.mp h' a h
      simp [logic, logicValue, h', ha]
    · have h' : xs.all (boolAt σ) = false := by simpa using h'
      simp [logic, logicValue, h']

private structure LogicCollectSpec (e : Enc) (r : Option (Array Tm) × Enc) (id : Bool)
    (parts : Array Tm) (items : List Tm)
    : Prop where
  stable : Stable e r.2
  refs : ∀ ps, r.1 = some ps → ∀ a ∈ ps.toList, IsRef a
  sorts : ∀ ps, r.1 = some ps → BoolList r.2 ps.toList
  eval
    : ∀ σ,
        Models σ e.cmds
        → (r.1.elim (!id) (fun ps => logicValue id σ ps.toList))
          = logic id (logicValue id σ parts.toList) (logicValue id σ items)

private theorem collectLogic_spec (id : Bool) (items : List Tm) {e : Enc} (hw : e.WF)
    {parts : Array Tm} {seen : Std.HashSet Tm}
    (hp : BoolList e parts.toList) (hi : BoolList e items)
    (her : ∀ a ∈ parts.toList, IsRef a)
    (hseen : ∀ a, seen.contains a = true ↔ a ∈ parts.toList)
    : LogicCollectSpec e ((collectLogic id parts seen items).run e) id parts items := by
  induction items generalizing e parts seen with
  | nil =>
      refine ⟨.refl hw, ?_, ?_, ?_⟩
      · intro ps h
        cases h
        exact her
      · intro ps h
        cases h
        exact hp
      · intro σ _
        change logicValue id σ parts.toList = logic id (logicValue id σ parts.toList) (logicValue id σ [])
        rw [logicValue_empty]
        cases id <;> simp [logic]
  | cons item items ih =>
      have hn := norm_spec hw (hi item (by simp))
      generalize he : (norm item).run e = r at hn
      obtain ⟨t, f⟩ := r
      simp only [collectLogic, run_bind, he]
      have hp' : BoolList f parts.toList := hp.mono hn.stable.extension
      have hi' : BoolList f items :=
        fun a ha => (hi a (List.mem_cons_of_mem item ha)).mono hn.stable.extension
      have hv (σ : Nat → Val) (hm : Models σ e.cmds) : boolAt σ t = boolAt σ item :=
        congrArg boolVal (hn.eval σ hm)
      have step {ps : Array Tm} {r : Option (Array Tm) × Enc}
          (h : LogicCollectSpec f r id ps items)
          (he
            : ∀ σ,
                Models σ e.cmds
                → logicValue id σ ps.toList
                  = logic id (logicValue id σ parts.toList) (boolAt σ item))
          : LogicCollectSpec e r id parts (item :: items) := by
        refine ⟨hn.stable.trans h.stable, h.refs, h.sorts, ?_⟩
        intro σ hm
        rw [h.eval σ (hn.stable.cmds.symm ▸ hm), he σ hm, logicValue_cons, logic_assoc]
      cases t with
      | int _ => cases hn.sort
      | bool b =>
          by_cases hb : b = id
          · subst b
            simp only [beq_self_eq_true, ↓reduceIte]
            apply step (ih hn.stable.wf hp' hi' her hseen)
            intro σ hm
            rw [← hv σ hm]
            cases id <;> simp [logic, boolAt, Atom.eval, boolVal]
          · have hb' : (b == id) = false := by simp [hb]
            simp only [hb', Bool.false_eq_true, ↓reduceIte, run_pure]
            refine ⟨hn.stable, ?_, ?_, ?_⟩
            · intro _ h
              cases h
            · intro _ h
              cases h
            intro σ hm
            change (!id) = logic id (logicValue id σ parts.toList) (logicValue id σ (item :: items))
            rw [logicValue_cons, ← hv σ hm]
            have h : b = !id := by cases b <;> cases id <;> simp_all
            change (!id) = logic id (logicValue id σ parts.toList) (logic id b (logicValue id σ items))
            rw [h, logic_absorb, logic_absorb_right]
      | ref idx =>
          by_cases h : seen.contains (.ref idx) = true
          · simp only [h]
            apply step (ih hn.stable.wf hp' hi' her hseen)
            intro σ hm
            rw [← hv σ hm, logic_duplicate ((hseen _).mp h)]
          · simp only [h]
            refine step (ih hn.stable.wf (parts := parts.push (.ref idx))
              (seen := seen.insert (.ref idx)) ?_ hi' ?_ ?_) ?_
            · intro a ha
              simp only [Array.toList_push, List.mem_append, List.mem_singleton] at ha
              rcases ha with ha | rfl
              · exact hp' a ha
              · exact hn.sort
            · intro a ha
              simp only [Array.toList_push, List.mem_append, List.mem_singleton] at ha
              rcases ha with ha | rfl
              · exact her a ha
              · trivial
            · intro a
              simp only [Std.HashSet.contains_insert, Bool.or_eq_true, beq_iff_eq,
                Array.toList_push, List.mem_append, List.mem_singleton, hseen]
              grind
            · intro σ hm
              rw [Array.toList_push, logicValue_append, logicValue_singleton, hv σ hm]

private theorem refIds_roundtrip (parts : Array Tm) (h : ∀ a ∈ parts.toList, IsRef a)
    : (refIds parts).map Atom.ref = parts := by
  apply Array.toList_inj.mp
  simp only [refIds, Array.toList_map, Array.toList_filterMap]
  generalize he : parts.toList = xs at h ⊢
  clear he parts
  induction xs with
  | nil => rfl
  | cons a xs ih =>
      have ha := h a (by simp)
      cases a with
      | int _ => cases ha
      | bool _ => cases ha
      | ref i =>
          change Atom.ref i :: _ = Atom.ref i :: xs
          exact congrArg (List.cons (.ref i))
            (ih (fun a ha => h a (List.mem_cons_of_mem _ ha)))

private theorem foldLogic_eval {e : Enc} {σ : Nat → Val} {xs : List Tm} (hw : e.WF)
    (hm : Models σ e.cmds) (hs : BoolList e xs) (id acc : Bool)
    : xs.foldlM
        (fun acc a =>
          match a.eval σ with
          | .bool b => some (logic id acc b)
          | _ => none)
        acc
      = some (logic id acc (logicValue id σ xs)) := by
  induction xs generalizing acc with
  | nil =>
      rw [logicValue_empty]
      cases id <;> simp [logic]
  | cons a xs ih =>
      rw [List.foldlM_cons, (hs a (by simp)).eval_bool hw hm]
      change xs.foldlM _ (logic id acc (boolAt σ a)) = _
      rw [ih (fun a ha => hs a (List.mem_cons_of_mem _ ha)), logicValue_cons, logic_assoc]

private theorem eval_and {e : Enc} {parts : Array Tm} (hw : e.WF)
    (hs : BoolList e parts.toList) {σ : Nat → Val} (hm : Models σ e.cmds)
    : (Expr.and parts).eval σ = some (.bool (parts.toList.all (boolAt σ))) := by
  simp only [Expr.eval]
  have h := foldLogic_eval hw hm hs true true
  rw [logic_neutral] at h
  exact congrArg (Option.map Val.bool) h

private theorem eval_or {e : Enc} {parts : Array Tm} (hw : e.WF)
    (hs : BoolList e parts.toList) {σ : Nat → Val} (hm : Models σ e.cmds)
    : (Expr.or parts).eval σ = some (.bool (parts.toList.any (boolAt σ))) := by
  simp only [Expr.eval]
  have h := foldLogic_eval hw hm hs false false
  rw [logic_neutral] at h
  exact congrArg (Option.map Val.bool) h

private theorem logic_tail {e : Enc} (hw : e.WF) (id : Bool) (parts : Array Tm)
    (hs : BoolList e parts.toList) (hr : ∀ a ∈ parts.toList, IsRef a)
    : TermSpec e ((logicTail id parts).run e) true
        (fun σ => .bool (logicValue id σ parts.toList)) := by
  unfold logicTail
  split
  · rename_i hsize
    have hnil : parts.toList = [] := List.eq_nil_of_length_eq_zero (by simpa using hsize)
    simp only [run_pure, hnil, logicValue_empty]
    exact TermSpec.pure hw rfl
  · rename_i hsize
    have hlen : parts.toList.length = 1 := by simpa using hsize
    obtain ⟨a, ha⟩ := List.length_eq_one_iff.mp hlen
    have hidx : 0 < parts.size := by omega
    have he : parts[0]! = a := by
      rw [getElem!_pos parts 0 hidx, ← Array.getElem_toList]
      exact List.getElem_of_eq ha _
    have ha' := hs a (by simp [ha])
    simp only [run_pure, he, ha, logicValue_singleton]
    exact (TermSpec.pure hw ha').mapEval (fun _ hm => ha'.eval_bool hw hm)
  · have he := refIds_roundtrip parts hr
    cases id
    · refine defineBool_spec hw ⟨rfl, hs⟩ ?_ (fun _ hm => eval_or hw hs hm) ?_
      · intro sh h
        change some (.or ((refIds parts).map Atom.ref)) = some sh at h
        rw [he] at h
        cases h
        exact ⟨ExprSort.scoped (s := true) (e := e) ⟨rfl, hs⟩, rfl, hs⟩
      · intro σ hm sh h
        change some (.or ((refIds parts).map Atom.ref)) = some sh at h
        rw [he] at h
        cases h
        exact eval_or hw hs hm
    · refine defineBool_spec hw ⟨rfl, hs⟩ ?_ (fun _ hm => eval_and hw hs hm) ?_
      · intro sh h
        change some (.and ((refIds parts).map Atom.ref)) = some sh at h
        rw [he] at h
        cases h
        exact ⟨ExprSort.scoped (s := true) (e := e) ⟨rfl, hs⟩, rfl, hs⟩
      · intro σ hm sh h
        change some (.and ((refIds parts).map Atom.ref)) = some sh at h
        rw [he] at h
        cases h
        exact eval_and hw hs hm

private theorem logic_spec {e : Enc} {items : List Tm} (hw : e.WF) (hi : BoolList e items)
    (id : Bool)
    : TermSpec e ((logicL id items).run e) true
        (fun σ => .bool (logicValue id σ items)) := by
  have h := collectLogic_spec id items hw (parts := #[]) (seen := {})
    (by intro a ha; simp at ha) hi (by simp) (by simp)
  generalize he : (collectLogic id #[] {} items).run e = r at h
  obtain ⟨ps, f⟩ := r
  have hv : ∀ σ, Models σ f.cmds →
      ps.elim (!id) (fun ps => logicValue id σ ps.toList) = logicValue id σ items := by
    intro σ hm
    have hh := h.eval σ (h.stable.extension.models hm)
    rw [show (#[] : Array Tm).toList = [] from rfl, logicValue_empty, logic_neutral] at hh
    exact hh
  cases ps with
  | none =>
      simp only [logicL, run_bind, he, run_pure]
      exact ⟨h.stable.conservative, rfl, fun σ hm => congrArg Val.bool (hv σ hm)⟩
  | some parts =>
      have hs := logic_tail h.stable.wf id parts (h.sorts parts rfl) (h.refs parts rfl)
      simp only [logicL, run_bind, he]
      exact (hs.before h.stable.conservative).mapEval
        (fun σ hm => congrArg Val.bool (hv σ (hs.extension.extension.models hm)))

public theorem andL_spec {e : Enc} {items : List Tm} (hw : e.WF)
    (hs : ∀ a ∈ items, AtomSort e true a)
    : TermSpec e ((andL items).run e) true
        (fun σ => .bool (items.all fun a => boolVal (a.eval σ))) :=
  logic_spec hw hs true

public theorem orL_spec {e : Enc} {items : List Tm} (hw : e.WF)
    (hs : ∀ a ∈ items, AtomSort e true a)
    : TermSpec e ((orL items).run e) true
        (fun σ => .bool (items.any fun a => boolVal (a.eval σ))) :=
  logic_spec hw hs false

public theorem impliesT_spec {e : Enc} {a b : Tm} (hw : e.WF)
    (ha : AtomSort e true a) (hb : AtomSort e true b)
    : TermSpec e ((impliesT a b).run e) true
        (fun σ => .bool (!boolVal (a.eval σ) || boolVal (b.eval σ))) := by
  have hn := notT_spec hw ha
  let r := (notT a).run e
  have hor := orL_spec (items := [r.1, b]) hn.extension.wf (by
    intro t ht
    simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
    rcases ht with rfl | rfl
    · exact hn.sort
    · exact hb.mono hn.extension.extension)
  refine (hor.before hn.extension).mapEval ?_
  intro σ hm
  have h := hn.eval σ (hor.extension.extension.models hm)
  rw [List.any_cons, h]
  simp [boolVal]

private theorem eval_eq_of_sort {e : Enc} (hw : e.WF) {s : Bool} {a b : Atom}
    (ha : AtomSort e s a) (hb : AtomSort e s b) {σ : Nat → Val} (hm : Models σ e.cmds)
    : (Expr.eq a b).eval σ = some (.bool (decide (a.eval σ = b.eval σ))) := by
  cases s
  · rw [Expr.eval, ha.eval_int hw hm, hb.eval_int hw hm]
    simp
  · rw [Expr.eval, ha.eval_bool hw hm, hb.eval_bool hw hm]
    simp

private theorem eqEmit_spec {e : Enc} {s : Bool} {a b : Tm} (hw : e.WF)
    (ha : AtomSort e s a) (hb : AtomSort e s b)
    : TermSpec e ((eqEmit a b).run e) true
        (fun σ => .bool (decide (a.eval σ = b.eval σ))) := by
  have emit {x y : Tm} (hx : AtomSort e s x) (hy : AtomSort e s y) :
      TermSpec e ((defineBool (.eq x y) (eqShape x y)).run e) true
        (fun σ => .bool (decide (x.eval σ = y.eval σ))) := by
    have hs : ExprSort e true (.eq x y) := ⟨rfl, s, hx, hy⟩
    have hswap : ExprSort e true (.eq y x) := ⟨rfl, s, hy, hx⟩
    refine defineBool_spec hw hs ?_ (fun _ hm => eval_eq_of_sort hw hx hy hm) ?_
    · intro sh h
      cases x <;> cases y <;> simp only [eqShape, Shape.expr, Option.some.injEq] at h <;>
        cases h <;> first | exact ⟨hs.scoped, hs⟩ | exact ⟨hswap.scoped, hswap⟩
    · intro σ hm sh h
      have ha := eval_eq_of_sort hw hx hy hm
      have hb := eval_eq_of_sort hw hy hx hm
      rw [decide_congr_iff (eq_comm (a := y.eval σ) (b := x.eval σ))] at hb
      cases x <;> cases y <;> simp only [eqShape, Shape.expr, Option.some.injEq] at h <;>
        cases h <;> first | exact ha | exact hb
  by_cases h : Tm.lt b a = true
  · simp only [eqEmit, h, ↓reduceIte]
    exact (emit hb ha).mapEval (fun σ _ => congrArg Val.bool (decide_congr_iff eq_comm))
  · simp only [eqEmit, h]
    exact emit ha hb

private theorem eqExcluded_spec {e : Enc} {s : Bool} {a b : Tm} (hw : e.WF)
    (ha : AtomSort e s a) (hb : AtomSort e s b)
    : ((eqExcluded a b).run e).2 = e
      ∧ (((eqExcluded a b).run e).1 = true
          → ∀ σ, Models σ e.cmds → a.eval σ ≠ b.eval σ) := by
  have excluded {id : Nat} {k : Int} (hi : id < e.infos.size)
      (hc : e.infos[id].holes.contains k = true) {σ : Nat → Val} (hm : Models σ e.cmds) :
      σ id ≠ .int k := by
    intro he
    have hh := (hw.holds σ hm id hi).2.2.1 k (by simpa using Array.contains_iff_mem.mp hc)
    rw [he] at hh
    exact hh rfl
  cases a <;> cases b
  case ref.int id k =>
    obtain ⟨hi, _⟩ := ha
    rw [eqExcluded, run_bind, run_info e hi, run_pure]
    exact ⟨rfl, fun h _ hm => excluded hi h hm⟩
  case int.ref k id =>
    obtain ⟨hi, _⟩ := hb
    rw [eqExcluded, run_bind, run_info e hi, run_pure]
    exact ⟨rfl, fun h _ hm => Ne.symm (excluded hi h hm)⟩
  all_goals exact ⟨rfl, fun h => Bool.noConfusion h⟩

private theorem eqResidual_spec {e : Enc} {s : Bool} {a b : Tm} (hw : e.WF)
    (ha : AtomSort e s a) (hb : AtomSort e s b)
    : TermSpec e ((eqResidual a b).run e) true
        (fun σ => .bool (decide (a.eval σ = b.eval σ))) := by
  have hl := range_spec hw ha
  generalize he₁ : (range a).run e = r at hl
  obtain ⟨⟨la, ua⟩, f⟩ := r
  have hr := range_spec hl.stable.wf (hb.mono hl.stable.extension)
  generalize he₂ : (range b).run f = r at hr
  obtain ⟨⟨lb, ub⟩, g⟩ := r
  have p := hl.stable.trans hr.stable
  have ha' := ha.mono p.extension
  have hb' := hb.mono p.extension
  simp only [eqResidual, run_bind, he₁, he₂]
  apply TermSpec.before _ p.conservative
  split
  · rename_i hsep
    refine (TermSpec.pure p.wf (t := .bool false) rfl).mapEval ?_
    intro σ hm
    have h₁ : InBounds la ua (intVal (a.eval σ)) := hl.bounds σ (p.extension.models hm)
    have h₂ : InBounds lb ub (intVal (b.eval σ)) := hr.bounds σ (hr.stable.extension.models hm)
    have hn : a.eval σ ≠ b.eval σ := by
      intro he
      rw [he] at h₁
      rcases (Bool.or_eq_true _ _).mp hsep with h | h
      · exact Int.lt_irrefl _ (ltB_sep h h₁.2 h₂.1)
      · exact Int.lt_irrefl _ (ltB_sep h h₂.2 h₁.1)
    change Val.bool false = Val.bool (decide (a.eval σ = b.eval σ))
    simp [hn]
  · have h := eqExcluded_spec p.wf ha' hb'
    generalize he : (eqExcluded a b).run g = r at h
    obtain ⟨ex, g'⟩ := r
    simp only [run_bind, he]
    obtain ⟨hstate, h⟩ := h
    change g' = g at hstate
    subst g'
    cases ex
    · exact eqEmit_spec p.wf ha' hb'
    · refine (TermSpec.pure p.wf (t := .bool false) rfl).mapEval ?_
      intro σ hm
      change Val.bool false = Val.bool (decide (a.eval σ = b.eval σ))
      simp [h rfl σ hm]

private theorem eqTail_lit {e : Enc} {a : Tm} (hw : e.WF) (ha : AtomSort e true a)
    (b : Bool)
    : TermSpec e (((if b then pure a else notT a) : M Tm).run e) true
        (fun σ => .bool (decide (Val.bool b = a.eval σ))) := by
  cases b
  · have h := notT_spec hw ha
    refine h.mapEval ?_
    intro σ hm
    have hv := ha.eval_bool hw (h.extension.extension.models hm)
    rw [hv]
    cases boolVal (a.eval σ) <;> rfl
  · refine (TermSpec.pure hw ha).mapEval ?_
    intro σ hm
    rw [ha.eval_bool hw hm]
    cases boolVal (a.eval σ) <;> rfl

private theorem eqTail_spec {e : Enc} {s : Bool} {a b : Tm} (hw : e.WF)
    (ha : AtomSort e s a) (hb : AtomSort e s b)
    : TermSpec e ((eqTail a b).run e) true
        (fun σ => .bool (decide (a.eval σ = b.eval σ))) := by
  unfold eqTail
  by_cases h : a = b
  · subst b
    simp only [beq_self_eq_true, ↓reduceIte, run_pure, decide_true]
    exact TermSpec.pure hw rfl
  · have he : (a == b) = false := by simp [h]
    simp only [he, Bool.false_eq_true, ↓reduceIte]
    have left (x : Bool) (hx : a = .bool x) :
        TermSpec e (((if x then pure b else notT b) : M Tm).run e) true
          (fun σ => .bool (decide (a.eval σ = b.eval σ))) := by
      have hs : s = true := by rw [hx] at ha; exact ha
      rw [hx]
      exact eqTail_lit hw (hs ▸ hb) x
    have right (x : Bool) (hx : b = .bool x) :
        TermSpec e (((if x then pure a else notT a) : M Tm).run e) true
          (fun σ => .bool (decide (a.eval σ = b.eval σ))) := by
      have hs : s = true := by rw [hx] at hb; exact hb
      rw [hx]
      exact (eqTail_lit hw (hs ▸ ha) x).mapEval
        (fun _ _ => congrArg Val.bool (decide_congr_iff eq_comm))
    cases a with
    | int x =>
        cases b with
        | int y =>
            refine (TermSpec.pure hw (t := .bool (x == y)) rfl).mapEval ?_
            intro σ _
            by_cases h : x = y <;> simp [Atom.eval, h]
        | bool y => cases y <;> exact right _ rfl
        | ref j => exact eqResidual_spec hw ha hb
    | bool x =>
        cases b with
        | bool y =>
            refine (TermSpec.pure hw (t := .bool (x == y)) rfl).mapEval ?_
            intro σ _
            cases x <;> cases y <;> rfl
        | _ => cases x <;> exact left _ rfl
    | ref i =>
        cases b with
        | bool y => cases y <;> exact right _ rfl
        | _ => exact eqResidual_spec hw ha hb

public theorem eqT_spec {e : Enc} {s : Bool} {a b : Tm} (hw : e.WF)
    (ha : AtomSort e s a) (hb : AtomSort e s b)
    : TermSpec e ((eqT a b).run e) true
        (fun σ => .bool (decide (a.eval σ = b.eval σ))) := by
  have hp := cmpArgs_spec hw ha hb true (by simp)
  obtain ⟨_, _, ha', hb'⟩ := hp.sort
  have ht := eqTail_spec hp.stable.wf ha' hb'
  refine (ht.before hp.stable.conservative).mapEval ?_
  intro σ hm
  exact congrArg Val.bool
    (hp.eval σ (hp.stable.extension.models (ht.extension.extension.models hm)))

public theorem eqK_spec {e : Enc} {a : Tm} (hw : e.WF) (ha : AtomSort e false a) (k : Int)
    : TermSpec e ((eqK a k).run e) true (fun σ => .bool (decide (a.eval σ = .int k))) :=
  eqT_spec hw ha rfl

private def countVal (σ : Nat → Val) (xs : List Tm) : Int := xs.countP (boolAt σ)

private theorem foldCount_eval {e : Enc} {σ : Nat → Val} {xs : List Tm} (hw : e.WF)
    (hm : Models σ e.cmds) (hs : BoolList e xs) (k : Int)
    : xs.foldlM
        (fun acc a =>
          match a.eval σ with
          | .bool b => some (if b then acc + 1 else acc)
          | _ => none)
        k
      = some (k + countVal σ xs) := by
  induction xs generalizing k with
  | nil => simp [countVal]
  | cons a xs ih =>
      rw [List.foldlM_cons, (hs a (by simp)).eval_bool hw hm]
      change xs.foldlM _ (if boolAt σ a then k + 1 else k) = _
      rw [ih (fun a ha => hs a (List.mem_cons_of_mem _ ha))]
      simp only [countVal, List.countP_cons, Option.some.injEq, Int.natCast_add]
      split <;> simp <;> omega

private structure CountCollectSpec (e : Enc) (r : (Int × Array Tm) × Enc) (known : Int)
    (parts : Array Tm) (items : List Tm)
    : Prop where
  stable : Stable e r.2
  sorts : BoolList r.2 r.1.2.toList
  eval
    : ∀ σ,
        Models σ e.cmds
        → r.1.1 + countVal σ r.1.2.toList
          = known + countVal σ parts.toList + countVal σ items

private theorem collectCount_spec (items : List Tm) {e : Enc} (hw : e.WF) (known : Int)
    (parts : Array Tm) (hp : BoolList e parts.toList) (hi : BoolList e items)
    : CountCollectSpec e ((items.foldlM collectCount (known, parts)).run e) known parts
        items := by
  induction items generalizing e known parts with
  | nil =>
      refine ⟨.refl hw, hp, fun σ _ => ?_⟩
      change known + countVal σ parts.toList = known + countVal σ parts.toList + 0
      omega
  | cons bit bits ih =>
      have hn := norm_spec hw (hi bit (by simp))
      generalize h : (norm bit).run e = r at hn
      obtain ⟨t, f⟩ := r
      simp only [List.foldlM_cons, collectCount, run_bind, h]
      have hp' : BoolList f parts.toList := hp.mono hn.stable.extension
      have hi' : BoolList f bits :=
        fun a ha => (hi a (List.mem_cons_of_mem _ ha)).mono hn.stable.extension
      have step {k : Int} {ps : Array Tm} {r : (Int × Array Tm) × Enc}
          (h : CountCollectSpec f r k ps bits)
          (he
            : ∀ σ,
                Models σ e.cmds
                → k + countVal σ ps.toList
                  = known + countVal σ parts.toList + (if boolAt σ bit then 1 else 0))
          : CountCollectSpec e r known parts (bit :: bits) := by
        refine ⟨hn.stable.trans h.stable, h.sorts, ?_⟩
        intro σ hm
        rw [h.eval σ (hn.stable.cmds.symm ▸ hm), he σ hm]
        simp only [countVal, List.countP_cons, Int.natCast_add]
        split <;> simp <;> omega
      have hv (σ : Nat → Val) (hm : Models σ e.cmds) : boolAt σ t = boolAt σ bit :=
        congrArg boolVal (hn.eval σ hm)
      cases t with
      | int _ => cases hn.sort
      | bool b =>
          cases b
          · apply step (ih hn.stable.wf known parts hp' hi')
            intro σ hm
            rw [← hv σ hm]
            change known + countVal σ parts.toList = known + countVal σ parts.toList + 0
            omega
          · apply step (ih hn.stable.wf (known + 1) parts hp' hi')
            intro σ hm
            rw [← hv σ hm]
            change known + 1 + _ = known + _ + 1
            omega
      | ref id =>
          refine step (ih hn.stable.wf known (parts.push (.ref id)) ?_ hi') ?_
          · intro a ha
            simp only [Array.toList_push, List.mem_append, List.mem_singleton] at ha
            rcases ha with ha | rfl
            · exact hp' a ha
            · exact hn.sort
          · intro σ hm
            rw [← hv σ hm]
            simp only [countVal, Array.toList_push, List.countP_append, List.countP_cons, List.countP_nil,
              Nat.zero_add, Int.natCast_add]
            split <;> simp <;> omega

public theorem countT_spec {e : Enc} {bits : Array Tm} (hw : e.WF)
    (hs : ∀ a ∈ bits.toList, AtomSort e true a)
    : TermSpec e ((countT bits).run e) false
        (fun σ => .int (bits.toList.countP fun a => boolVal (a.eval σ))) := by
  have h := collectCount_spec bits.toList hw 0 #[] (by intro a ha; simp at ha) hs
  generalize he : (bits.toList.foldlM collectCount (0, #[])).run e = r at h
  obtain ⟨⟨k, ps⟩, f⟩ := r
  simp only [countT, ← Array.foldlM_toList, run_bind, he]
  have hv (σ : Nat → Val) (hm : Models σ f.cmds) :
      k + countVal σ ps.toList = countVal σ bits.toList := by
    have hh := h.eval σ (h.stable.extension.models hm)
    simpa [countVal] using hh
  split
  · rename_i hnil
    have hlist : ps.toList = [] := by simpa using hnil
    refine ((TermSpec.pure h.stable.wf (t := .int k) rfl).before h.stable.conservative).mapEval ?_
    intro σ hm
    have h := hv σ hm
    rw [hlist] at h
    change Val.int k = .int (countVal σ bits.toList)
    exact congrArg Val.int (by simpa [countVal] using h)
  · have hs : TermSpec f ((define false (.count ps k) (some k) (some (k + ps.size))).run f)
        false (fun σ => .int (k + countVal σ ps.toList)) := by
      refine define_same h.stable.wf ⟨rfl, h.sorts⟩ (Or.inl rfl) ?_ (fun _ _ => rfl) ?_
      · intro σ hm
        exact congrArg (Option.map Val.int) (foldCount_eval h.stable.wf hm h.sorts k)
      · intro σ _
        have hb := List.countP_le_length (p := boolAt σ) (l := ps.toList)
        simp only [Array.length_toList] at hb
        change (decide (k ≤ k + countVal σ ps.toList) = true) ∧
          (decide (k + countVal σ ps.toList ≤ k + (ps.size : Int)) = true)
        exact ⟨decide_eq_true (by unfold countVal; omega), decide_eq_true (by unfold countVal; omega)⟩
    refine (hs.before h.stable.conservative).mapEval ?_
    intro σ hm
    exact congrArg Val.int (hv σ (hs.extension.extension.models hm))

private def iteVal (σ : Nat → Val) (c a b : Tm) : Val :=
  if boolAt σ c then a.eval σ else b.eval σ

private theorem eval_ite_of_sort {e : Enc} (hw : e.WF) {c a b : Tm}
    (hc : AtomSort e true c) {σ : Nat → Val} (hm : Models σ e.cmds)
    : (Expr.ite c a b).eval σ = some (iteVal σ c a b) := by
  have h : c.eval σ = .bool (boolAt σ c) := hc.eval_bool hw hm
  rw [Expr.eval, h, iteVal]
  cases boolAt σ c <;> rfl

private structure BranchSpec (e : Enc) (r : Tm × Enc) (c : Nat) (t : Tm) (arm s : Bool)
    : Prop where
  stable : Stable e r.2
  sort : AtomSort r.2 s r.1
  eval : ∀ σ, Models σ e.cmds → σ c = .bool arm → r.1.eval σ = t.eval σ

private theorem iteBranch_spec {e : Enc} {t : Tm} {s : Bool} (hw : e.WF)
    (ht : AtomSort e s t) (c : Nat) (arm : Bool)
    : BranchSpec e ((iteBranch c t arm).run e) c t arm s := by
  have h := norm_spec hw ht
  generalize he : (norm t).run e = r at h
  obtain ⟨x, f⟩ := r
  simp only [iteBranch, run_bind, he]
  have hr : BranchSpec e (x, f) c t arm s := ⟨h.stable, h.sort, fun σ hm _ => h.eval σ hm⟩
  cases x with
  | ref id =>
      obtain ⟨hi, hsort⟩ := h.sort
      simp only [run_info f hi, run_bind]
      split
      · rename_i c' a b hh
        by_cases hc : c' = c
        · subst c'
          simp only [beq_self_eq_true, ↓reduceIte]
          have he : f.infos[id].shape.expr = some (.ite (.ref c) a b) := by rw [hh]; rfl
          have hp := info_shape h.stable.wf hi he
          have hs : AtomSort f s (if arm then a else b) := by
            rw [← hsort]
            cases arm
            · exact hp.1.2.2
            · exact hp.1.2.1
          have hn := norm_spec h.stable.wf hs
          refine ⟨h.stable.trans hn.stable, hn.sort, ?_⟩
          intro σ hm hc
          have hm' := h.stable.cmds.symm ▸ hm
          have hv := hp.2 σ hm'
          rw [Expr.eval] at hv
          change (match σ c with
            | .bool true => some (a.eval σ)
            | .bool false => some (b.eval σ)
            | _ => none) = some (σ id) at hv
          rw [hc] at hv
          calc
            _ = (if arm then a else b).eval σ := hn.eval σ hm'
            _ = σ id := by cases arm <;> exact Option.some.inj hv
            _ = _ := h.eval σ hm
        · have hb : (c' == c) = false := by simp [hc]
          simp only [hb, Bool.false_eq_true, ↓reduceIte, run_pure]
          exact hr
      · exact hr
  | _ => exact hr

private theorem logic_pair {e : Enc} {a b : Tm} (hw : e.WF) (ha : AtomSort e true a)
    (hb : AtomSort e true b) (id : Bool)
    : TermSpec e ((logicL id [a, b]).run e) true
        (fun σ => .bool (logic id (boolAt σ a) (boolAt σ b))) := by
  have hs : BoolList e [a, b] := by
    intro t ht
    simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
    rcases ht with rfl | rfl <;> assumption
  refine (logic_spec hw hs id).mapEval ?_
  intro σ _
  rw [logicValue_cons, logicValue_singleton]

private theorem logic_pair_not {e : Enc} {c b : Tm} (hw : e.WF) (hc : AtomSort e true c)
    (hb : AtomSort e true b) (id : Bool)
    : TermSpec e
        ((do
          let x ← notT c
          logicL id [x, b]).run
          e)
        true (fun σ => .bool (logic id (!boolAt σ c) (boolAt σ b))) := by
  have hn := notT_spec hw hc
  have hl := logic_pair hn.extension.wf hn.sort (hb.mono hn.extension.extension) id
  refine (hl.before hn.extension).mapEval ?_
  intro σ hm
  have h := hn.eval σ (hl.extension.extension.models hm)
  simp only [boolAt, h, boolVal]

private theorem iteBoolTail_spec {e : Enc} {a b : Tm} {c : Nat} (hw : e.WF)
    (hc : AtomSort e true (.ref c)) (ha : AtomSort e true a) (hb : AtomSort e true b)
    : TermSpec e ((iteBoolTail c a b).run e) true (fun σ => iteVal σ (.ref c) a b) := by
  have convert (op : M Tm) (v : (Nat → Val) → Bool)
      (hm : TermSpec e (op.run e) true (fun σ => .bool (v σ)))
      (hv : ∀ σ, v σ = if boolAt σ (.ref c) then boolAt σ a else boolAt σ b) :
      TermSpec e (op.run e) true (fun σ => iteVal σ (.ref c) a b) := by
    refine hm.mapEval ?_
    intro σ hh
    have hh := hm.extension.extension.models hh
    rw [hv, iteVal]
    split
    · exact (ha.eval_bool hw hh).symm
    · exact (hb.eval_bool hw hh).symm
  have cond : TermSpec e (.ref c, e) true (fun σ => .bool (boolAt σ (.ref c))) :=
    (TermSpec.pure hw hc).mapEval (fun _ hm => hc.eval_bool hw hm)
  have neg := notT_spec hw hc
  have orLeft := logic_pair hw hc hb false
  have andLeft := logic_pair_not hw hc hb true
  have orRight := logic_pair_not hw hc ha false
  have andRight := logic_pair hw hc ha true
  have deflt : TermSpec e ((defineBool (.ite (.ref c) a b) (.ite c a b)).run e) true
      (fun σ => .bool (if boolAt σ (.ref c) then boolAt σ a else boolAt σ b)) := by
    refine define_bool_same hw ⟨hc, ha, hb⟩ (Or.inr rfl) ?_
    intro σ hm
    rw [eval_ite_of_sort hw hc hm, iteVal]
    split
    · exact congrArg some (ha.eval_bool hw hm)
    · exact congrArg some (hb.eval_bool hw hm)
  have lit (σ : Nat → Val) (x : Bool) : boolAt σ (.bool x) = x := rfl
  cases a with
  | int _ => cases ha
  | bool x =>
      cases b with
      | int _ => cases hb
      | bool y =>
          cases x <;> cases y
          · refine convert _ _ andLeft ?_
            intro σ
            simp only [lit]
            cases boolAt σ (.ref c) <;> rfl
          · refine convert _ (fun σ => !boolAt σ (.ref c)) neg ?_
            intro σ
            simp only [lit]
            cases boolAt σ (.ref c) <;> rfl
          · refine convert _ _ cond ?_
            intro σ
            simp only [lit]
            cases boolAt σ (.ref c) <;> rfl
          · refine convert _ _ orLeft ?_
            intro σ
            simp only [lit]
            cases boolAt σ (.ref c) <;> rfl
      | ref _ =>
          cases x
          · refine convert _ _ andLeft ?_
            intro σ
            simp only [lit]
            cases boolAt σ (.ref c) <;> rfl
          · refine convert _ _ orLeft ?_
            intro σ
            simp only [lit]
            cases boolAt σ (.ref c) <;> rfl
  | ref i =>
      cases b with
      | int _ => cases hb
      | ref j => exact convert _ _ deflt (fun _ => rfl)
      | bool y =>
          cases y
          · refine convert _ _ andRight ?_
            intro σ
            simp only [lit]
            cases boolAt σ (.ref c) <;> rfl
          · refine convert _ _ orRight ?_
            intro σ
            simp only [lit]
            cases boolAt σ (.ref c) <;> rfl

private theorem ite_bounds {la ua lb ub : Option Int} {x y : Int} (c : Bool)
    (ha : InBounds la ua x) (hb : InBounds lb ub y)
    : InBounds (both min la lb) (both max ua ub) (if c then x else y) := by
  obtain ⟨hal, hau⟩ := ha
  obtain ⟨hbl, hbu⟩ := hb
  constructor
  · cases la <;> cases lb <;> cases c <;> simp [both, bind, pure] at * <;> omega
  · cases ua <;> cases ub <;> cases c <;> simp [both, bind, pure] at * <;> omega

private theorem iteIntTail_spec {e : Enc} {a b : Tm} {c : Nat} (hw : e.WF)
    (hc : AtomSort e true (.ref c)) (ha : AtomSort e false a) (hb : AtomSort e false b)
    : TermSpec e ((iteIntTail c a b).run e) false (fun σ => iteVal σ (.ref c) a b) := by
  have h₁ := range_spec hw ha
  generalize hr₁ : (range a).run e = r at h₁
  obtain ⟨⟨la, ua⟩, f⟩ := r
  have h₂ := range_spec h₁.stable.wf (hb.mono h₁.stable.extension)
  generalize hr₂ : (range b).run f = r at h₂
  obtain ⟨⟨lb, ub⟩, g⟩ := r
  simp only [iteIntTail, run_bind, hr₁, hr₂]
  have p := h₁.stable.trans h₂.stable
  have hc' := hc.mono p.extension
  have ha' := ha.mono p.extension
  have hb' := hb.mono p.extension
  apply TermSpec.before _ p.conservative
  refine define_same p.wf ⟨hc', ha', hb'⟩ (Or.inr rfl)
    (fun _ hm => eval_ite_of_sort p.wf hc' hm) ?_ ?_
  · intro σ hm
    unfold iteVal
    split
    · exact ha'.eval p.wf hm
    · exact hb'.eval p.wf hm
  · intro σ hm
    have h₁ := h₁.bounds σ (p.extension.models hm)
    have h₂ := h₂.bounds σ (h₂.stable.extension.models hm)
    have hh := ite_bounds (boolAt σ (.ref c)) h₁ h₂
    unfold iteVal
    cases hcond : boolAt σ (.ref c) <;> simpa only [hcond, Bool.false_eq_true, ↓reduceIte] using hh

public theorem iteT_spec {e : Enc} {c a b : Tm} {s : Bool} (hw : e.WF)
    (hc : AtomSort e true c) (ha : AtomSort e s a) (hb : AtomSort e s b)
    : TermSpec e ((iteT c a b).run e) s
        (fun σ => if boolVal (c.eval σ) then a.eval σ else b.eval σ) := by
  have h := norm_spec hw hc
  generalize he : (norm c).run e = r at h
  obtain ⟨t, f⟩ := r
  simp only [iteT, run_bind, he]
  have ht (x : Tm) (hs : AtomSort e s x) (v : Bool) (hv : t = .bool v)
      (hx : x = if v then a else b) :
      TermSpec e ((norm x).run f) s (fun σ => iteVal σ c a b) := by
    have hn := norm_spec h.stable.wf (hs.mono h.stable.extension)
    refine (hn.asTerm.before h.stable.conservative).mapEval ?_
    intro σ hm
    have he : t.eval σ = c.eval σ :=
      h.eval σ (h.stable.extension.models (hn.stable.extension.models hm))
    rw [hv] at he
    rw [iteVal, boolAt, ← he, hx]
    cases v <;> rfl
  cases t with
  | int _ => cases h.sort
  | bool v =>
      cases v
      · exact ht b hb false rfl rfl
      · exact ht a ha true rfl rfl
  | ref cid =>
      have h₁ := iteBranch_spec h.stable.wf (ha.mono h.stable.extension) cid true
      generalize hrun₁ : (iteBranch cid a true).run f = r at h₁
      obtain ⟨x, g⟩ := r
      have h₂ :=
        iteBranch_spec h₁.stable.wf
          (hb.mono (h.stable.extension.trans h₁.stable.extension)) cid false
      generalize hrun₂ : (iteBranch cid b false).run g = r at h₂
      obtain ⟨y, k⟩ := r
      simp only [run_bind, hrun₁, hrun₂]
      have st := h.stable.trans (h₁.stable.trans h₂.stable)
      have hc' := h.sort.mono (h₁.stable.extension.trans h₂.stable.extension)
      have hx := h₁.sort.mono h₂.stable.extension
      have hy := h₂.sort
      have eval (σ : Nat → Val) (hm : Models σ k.cmds)
          : iteVal σ (.ref cid) x y = iteVal σ c a b := by
        have hce : σ cid = c.eval σ := h.eval σ (st.extension.models hm)
        have hcb : σ cid = .bool (boolAt σ (.ref cid)) := hc'.eval_bool st.wf hm
        unfold iteVal
        have he : boolAt σ c = boolAt σ (.ref cid) := congrArg boolVal hce.symm
        rw [he]
        split
        · rename_i ht
          exact h₁.eval σ ((h₁.stable.extension.trans h₂.stable.extension).models hm)
            (ht ▸ hcb)
        · rename_i hf
          have hf : boolAt σ (.ref cid) = false := by simpa using hf
          exact h₂.eval σ (h₂.stable.extension.models hm) (hf ▸ hcb)
      by_cases hsame : x = y
      · subst y
        simp only [beq_self_eq_true, ↓reduceIte, run_pure]
        refine ((TermSpec.pure st.wf hx).before st.conservative).mapEval ?_
        intro σ hm
        change x.eval σ = iteVal σ c a b
        rw [← eval σ hm]
        simp [iteVal]
      · have hnot : (x == y) = false := by simp [hsame]
        simp only [hnot, Bool.false_eq_true, ↓reduceIte, run_bind, isBoolTm_spec hx]
        cases s
        · have p := iteIntTail_spec st.wf hc' hx hy
          exact (p.before st.conservative).mapEval (fun σ hm => eval σ (p.extension.extension.models hm))
        · have p := iteBoolTail_spec st.wf hc' hx hy
          exact (p.before st.conservative).mapEval (fun σ hm => eval σ (p.extension.extension.models hm))

public theorem maxT_spec {e : Enc} {a b : Tm} (hw : e.WF)
    (ha : AtomSort e false a) (hb : AtomSort e false b)
    : TermSpec e ((maxT a b).run e) false
        (fun σ => .int (max (intVal (a.eval σ)) (intVal (b.eval σ)))) := by
  have hl := le_spec hw ha hb
  have hit := iteT_spec hl.extension.wf hl.sort (hb.mono hl.extension.extension)
    (ha.mono hl.extension.extension)
  refine (hit.before hl.extension).mapEval ?_
  intro σ hm
  have h := hit.extension.extension.models hm
  have hm := hl.extension.extension.models h
  have hc := hl.eval σ h
  rw [hc]
  conv => lhs; rw [ha.eval_int hw hm, hb.eval_int hw hm]
  change (if decide (intVal (a.eval σ) ≤ intVal (b.eval σ)) then
    Val.int (intVal (b.eval σ)) else Val.int (intVal (a.eval σ))) = _
  by_cases h : intVal (a.eval σ) ≤ intVal (b.eval σ)
  · simp [h, Int.max_eq_right h]
  · simp [h, Int.max_eq_left (by omega : intVal (b.eval σ) ≤ intVal (a.eval σ))]

public theorem minT_spec {e : Enc} {a b : Tm} (hw : e.WF)
    (ha : AtomSort e false a) (hb : AtomSort e false b)
    : TermSpec e ((minT a b).run e) false
        (fun σ => .int (min (intVal (a.eval σ)) (intVal (b.eval σ)))) := by
  have hl := le_spec hw ha hb
  have hit := iteT_spec hl.extension.wf hl.sort (ha.mono hl.extension.extension)
    (hb.mono hl.extension.extension)
  refine (hit.before hl.extension).mapEval ?_
  intro σ hm
  have h := hit.extension.extension.models hm
  have hm := hl.extension.extension.models h
  have hc := hl.eval σ h
  rw [hc]
  conv => lhs; rw [ha.eval_int hw hm, hb.eval_int hw hm]
  change (if decide (intVal (a.eval σ) ≤ intVal (b.eval σ)) then
    Val.int (intVal (a.eval σ)) else Val.int (intVal (b.eval σ))) = _
  by_cases h : intVal (a.eval σ) ≤ intVal (b.eval σ)
  · simp [h, Int.min_eq_left h]
  · simp [h, Int.min_eq_right (by omega : intVal (b.eval σ) ≤ intVal (a.eval σ))]

/-! ## Hard assertions and narrowing -/

private theorem tightenEnd_sound {advance : Int → Int} {canAdvance test : Int → Bool}
    (hstep : ∀ x, canAdvance x → test x → test (advance x)) (fuel : Nat)
    (bound : Option Int) (h : bound.all test)
    : (tightenEnd advance canAdvance fuel bound).all test := by
  induction fuel generalizing bound with
  | zero => exact h
  | succ fuel ih =>
      unfold tightenEnd
      split
      · rename_i hcan
        apply ih
        cases bound with
        | none => cases hcan
        | some x => exact hstep x hcan h
      · exact h

private theorem tighten_sound {i : Info} {v : Int} (hb : InBounds i.lo i.hi v)
    (hh : ∀ k ∈ i.holes.toList, v ≠ k)
    : ∃ n, i.tighten = some n ∧ InBounds n.lo n.hi v ∧ ∀ k ∈ n.holes.toList, v ≠ k := by
  let l := tightenEnd (· + 1) (fun l => i.hi.all (l <= ·) && i.holes.contains l) i.holes.size i.lo
  let u := tightenEnd (· - 1) (fun h => l.all (· <= h) && i.holes.contains h) i.holes.size i.hi
  have hl : l.all (· ≤ v) := by
    refine tightenEnd_sound ?_ _ _ hb.1
    intro x h hx
    have hn := hh x (by simpa using Array.contains_iff_mem.mp (Eq.mp (Bool.and_eq_true _ _) h).2)
    exact decide_eq_true (by have := of_decide_eq_true hx; omega)
  have hu : u.all (v ≤ ·) := by
    refine tightenEnd_sound ?_ _ _ hb.2
    intro x h hx
    have hn := hh x (by simpa using Array.contains_iff_mem.mp (Eq.mp (Bool.and_eq_true _ _) h).2)
    exact decide_eq_true (by have := of_decide_eq_true hx; omega)
  have hn : ¬ltB u l = true := fun h => Int.lt_irrefl _ (ltB_sep h hu hl)
  change ∃ n, (if ltB u l then none else
    some { i with lo := l, hi := u, holes := i.holes.filter fun h => l.all (· < h) && u.all (h < ·) }) =
      some n ∧ InBounds n.lo n.hi v ∧ ∀ k ∈ n.holes.toList, v ≠ k
  rw [ite_eq_right hn]
  refine ⟨_, rfl, ⟨hl, hu⟩, ?_⟩
  intro k hk
  exact hh k (List.mem_filter.mp (by simpa only [Array.toList_filter] using hk)).1

private theorem tighten_fields {i n : Info} (h : i.tighten = some n)
    : n.isBool = i.isBool
      ∧ n.shape = i.shape
      ∧ n.equal = i.equal
      ∧ ∀ k ∈ n.holes.toList, k ∈ i.holes.toList := by
  simp only [Info.tighten] at h
  split at h
  · contradiction
  · cases h
    exact ⟨rfl, rfl, rfl, fun k h => (List.mem_filter.mp (by simpa only [Array.toList_filter] using h)).1⟩

private theorem bounds_merge {l₁ u₁ l₂ u₂ : Option Int} {v : Int}
    (h₁ : InBounds l₁ u₁ v) (h₂ : InBounds l₂ u₂ v)
    : InBounds (l₁.merge max l₂) (u₁.merge min u₂) v := by
  obtain ⟨hl₁, hu₁⟩ := h₁
  obtain ⟨hl₂, hu₂⟩ := h₂
  constructor
  · cases l₁ <;> cases l₂ <;> simp [Option.merge] at * <;> omega
  · cases u₁ <;> cases u₂ <;> simp [Option.merge] at * <;> omega

private theorem tighten_metadata {e : Enc} {id : Nat} {n : Info} (hw : e.WF)
    (hi : id < e.infos.size) {lo h : Option Int}
    (hs : ∀ σ, Models σ e.cmds → InBounds lo h (intVal (σ id)))
    (hn
      : ({
              e.infos[id] with
                lo := lo.merge max e.infos[id].lo
                hi := h.merge min e.infos[id].hi
            }
          : Info).tighten
        = some n)
    : Stable e ((setInfo id n).run e).2 := by
  obtain ⟨hbool, hsh, heq, _⟩ := tighten_fields hn
  refine setInfo_spec hw hi hbool ?_ ?_
  · have hh := hw.infoScoped id hi
    simpa only [Info.Scoped, hbool, hsh, heq] using hh
  · intro σ hm
    have ⟨hso, hbo, hho, he, hshape⟩ := hw.holds σ hm id hi
    let merged := { e.infos[id] with lo := lo.merge max e.infos[id].lo, hi := h.merge min e.infos[id].hi }
    obtain ⟨n', hn', hb, hh⟩ := tighten_sound (i := merged) (bounds_merge (hs σ hm) hbo) hho
    rw [hn] at hn'
    cases hn'
    exact ⟨hbool.symm ▸ hso, hb, hh, heq.symm ▸ he, by simpa only [hsh, hbool] using hshape⟩

public structure NarrowSpec (e : Enc) (r : Bool × Enc) : Prop where
  stable : Stable e r.2
  success : ∀ σ, Models σ e.cmds → r.1 = true

private theorem NarrowSpec.pure {e : Enc} (hw : e.WF) (b : Bool)
    (h : ∀ σ, Models σ e.cmds → b = true)
    : NarrowSpec e (b, e) :=
  ⟨.refl hw, h⟩

private theorem NarrowSpec.before {e f : Enc} {r : Bool × Enc}
    (h : NarrowSpec f r) (s : Stable e f)
    : NarrowSpec e r :=
  ⟨s.trans h.stable, fun σ hm => h.success σ (s.cmds.symm ▸ hm)⟩

private theorem NarrowSpec.vacuous {e : Enc} (hw : e.WF) (h : ¬SmtAst.Sat e.cmds)
    : NarrowSpec e (false, e) :=
  .pure hw false (fun σ hm => (h ⟨σ, hm⟩).elim)

private theorem narrowBind {e : Enc} {m : M Bool} {next : M Bool}
    (h : NarrowSpec e (m.run e)) (hs : NarrowSpec (m.run e).2 (next.run (m.run e).2))
    : NarrowSpec e
        ((do
          return (← m) && (← next)
          : M Bool).run
          e) := by
  refine ⟨h.stable.trans hs.stable, ?_⟩
  intro σ hm
  change ((m.run e).1 && (next.run (m.run e).2).1) = true
  rw [h.success σ hm, hs.success σ (h.stable.cmds.symm ▸ hm)]
  rfl

private theorem narrowAll {e : Enc} {xs : List Nat} {m : Nat → M Bool} (hw : e.WF)
    (hs : ∀ i ∈ xs, ∀ f, Stable e f → NarrowSpec f ((m i).run f))
    : NarrowSpec e ((xs.allM m).run e) := by
  induction xs generalizing e with
  | nil =>
      rw [List.allM_nil]
      exact .pure hw true (fun _ _ => rfl)
  | cons i xs ih =>
      have h := hs i List.mem_cons_self e (.refl hw)
      simp only [List.allM_cons, run_bind]
      split
      · rename_i htrue
        exact (ih h.stable.wf (fun j hj f hf => hs j (List.mem_cons_of_mem _ hj) f (h.stable.trans hf))).before h.stable
      · rename_i hfalse
        exact ⟨h.stable, fun σ hm => (hfalse (h.success σ hm)).elim⟩

private def NarrowAtom (m : Tm → Option Int → Option Int → M Bool) : Prop :=
  ∀ e s t lo hi,
    e.WF
    → AtomSort e s t
    → (∀ σ, Models σ e.cmds → InBounds lo hi (intVal (t.eval σ)))
    → NarrowSpec e ((m t lo hi).run e)

private def NarrowRef (m : Nat → Option Int → Option Int → M Bool) : Prop :=
  ∀ e id lo hi,
    e.WF
    → id < e.infos.size
    → (∀ σ, Models σ e.cmds → InBounds lo hi (intVal (σ id)))
    → NarrowSpec e ((m id lo hi).run e)

private def ExcludeRef (m : Nat → Int → M Bool) : Prop :=
  ∀ e id k,
    e.WF
    → id < e.infos.size
    → (∀ σ, Models σ e.cmds → intVal (σ id) ≠ k)
    → NarrowSpec e ((m id k).run e)

private def NarrowBranch (m : Nat → Tm → Tm → Option Int → Option Int → M Bool) : Prop :=
  ∀ e s c a b lo hi,
    e.WF
    → AtomSort e true (.ref c)
    → AtomSort e s a
    → AtomSort e s b
    → (∀ σ, Models σ e.cmds → InBounds lo hi (intVal (iteVal σ (.ref c) a b)))
    → NarrowSpec e ((m c a b lo hi).run e)

private theorem narrowTm_step (fuel : Nat) (hs : NarrowRef (narrow fuel))
    : NarrowAtom (narrowTm (fuel + 1)) := by
  intro e s t lo hi hw ht hb
  have h := norm_spec hw ht
  generalize he : (norm t).run e = r at h
  obtain ⟨a, f⟩ := r
  rw [narrowTm]
  simp only [run_bind, he]
  have bounds (σ : Nat → Val) (hm : Models σ f.cmds) :
      InBounds lo hi (intVal (a.eval σ)) := by
    have hm := h.stable.extension.models hm
    have he : a.eval σ = t.eval σ := h.eval σ hm
    rw [he]
    exact hb σ hm
  cases a with
  | ref id => exact (hs f id lo hi h.stable.wf h.sort.1 bounds).before h.stable
  | int x =>
      exact (NarrowSpec.pure h.stable.wf _ (fun σ hm =>
        (Bool.and_eq_true (lo.all (· ≤ x)) (hi.all (x ≤ ·))).mpr (bounds σ hm))).before h.stable
  | bool b =>
      let x := intVal (.bool b)
      exact (NarrowSpec.pure h.stable.wf _ (fun σ hm =>
        (Bool.and_eq_true (lo.all (· ≤ x)) (hi.all (x ≤ ·))).mpr (bounds σ hm))).before h.stable

private theorem exclude_step (fuel : Nat) (hs : NarrowRef (narrow fuel))
    : ExcludeRef (exclude (fuel + 1)) := by
  intro e x k hw hx hb
  rw [exclude]
  simp only [run_bind, run_info e hx]
  let old := e.infos[x]
  let inserted : Info := { old with holes := old.holes.push k }
  have excluded (σ : Nat → Val) (hm : Models σ e.cmds) :
      ∀ a ∈ inserted.holes.toList, intVal (σ x) ≠ a := by
    intro a ha
    simp only [inserted, Array.toList_push, List.mem_append, List.mem_singleton] at ha
    rcases ha with ha | rfl
    · exact (hw.holds σ hm x hx).2.2.1 a ha
    · exact hb σ hm
  split
  · exact .pure hw true (fun _ _ => rfl)
  · split
    · have hset := setInfo_spec (i := inserted) hw hx rfl (hw.infoScoped x hx) (by
        intro σ hm
        have h := hw.holds σ hm x hx
        exact ⟨h.1, h.2.1, excluded σ hm, h.2.2.2⟩)
      exact ⟨hset, fun _ _ => rfl⟩
    · change NarrowSpec e ((match inserted.tighten with
        | some n => do
          setInfo x { old with holes := n.holes }
          narrow fuel x n.lo n.hi
        | _ => pure false : M Bool).run e)
      cases hn : inserted.tighten with
      | none =>
          apply NarrowSpec.vacuous hw
          intro ⟨σ, hm⟩
          obtain ⟨n, h, _⟩ :=
            tighten_sound (i := inserted) (hw.holds σ hm x hx).2.1 (excluded σ hm)
          change inserted.tighten = some n at h
          rw [hn] at h
          cases h
      | some n =>
          let next := { old with holes := n.holes }
          have hset := setInfo_spec (i := next) hw hx rfl (hw.infoScoped x hx) (by
            intro σ hm
            have h := hw.holds σ hm x hx
            exact ⟨h.1, h.2.1, fun a ha => excluded σ hm a ((tighten_fields hn).2.2.2 a ha), h.2.2.2⟩)
          exact (hs _ x n.lo n.hi hset.wf (Nat.lt_of_lt_of_le hx hset.extension.size)
                  (by
                    intro σ hm
                    have hm := hset.extension.models hm
                    obtain ⟨n', hh, hbo, _⟩ :=
                      tighten_sound (i := inserted) (hw.holds σ hm x hx).2.1
                        (excluded σ hm)
                    change inserted.tighten = some n' at hh
                    rw [hn] at hh
                    cases hh
                    exact hbo)).before
            hset

private theorem narrowIte_step (fuel : Nat) (hn : NarrowRef (narrow fuel))
    (ht : NarrowAtom (narrowTm fuel))
    : NarrowBranch (narrowIte (fuel + 1)) := by
  intro e s c a b lo hi hw hc ha hb hbnd
  have hl := range_spec hw ha
  generalize he₁ : (range a).run e = r at hl
  obtain ⟨⟨la, ua⟩, f⟩ := r
  have hr := range_spec hl.stable.wf (hb.mono hl.stable.extension)
  generalize he₂ : (range b).run f = r at hr
  obtain ⟨⟨lb, ub⟩, g⟩ := r
  rw [narrowIte]
  simp only [run_bind, he₁, he₂]
  have st := hl.stable.trans hr.stable
  have hc' := hc.mono st.extension
  have ha' := ha.mono st.extension
  have hb' := hb.mono st.extension
  have arm (σ : Nat → Val) (hm : Models σ g.cmds) :
      InBounds la ua (intVal (a.eval σ)) ∧ InBounds lb ub (intVal (b.eval σ)) ∧
      InBounds lo hi (intVal (iteVal σ (.ref c) a b)) :=
    ⟨hl.bounds σ (st.extension.models hm), hr.bounds σ (hr.stable.extension.models hm),
      hbnd σ (st.extension.models hm)⟩
  have disjoint {l u : Option Int} {v : Int} (h : (ltB u lo || ltB hi l) = true)
      (ha : InBounds l u v) (hb : InBounds lo hi v) : False := by
    rcases (Bool.or_eq_true _ _).mp h with h | h
    · exact Int.lt_irrefl _ (ltB_sep h ha.2 hb.1)
    · exact Int.lt_irrefl _ (ltB_sep h hb.2 ha.1)
  apply NarrowSpec.before _ st
  split
  · rename_i hbad
    have chosen (σ : Nat → Val) (hm : Models σ g.cmds) : σ c = .bool false ∧
        InBounds lo hi (intVal (b.eval σ)) := by
      obtain ⟨ha, _, hb⟩ := arm σ hm
      have h := hc'.eval_bool st.wf hm
      unfold iteVal at hb
      split at hb
      · exact (disjoint hbad ha hb).elim
      · rename_i ht
        have hf : boolAt σ (.ref c) = false := by simpa using ht
        exact ⟨hf ▸ h, hb⟩
    have h₁ := hn g c (some 0) (some 0) st.wf hc'.1 (by
      intro σ hm
      rw [(chosen σ hm).1]
      exact ⟨rfl, rfl⟩)
    have h₂ := ht _ s b lo hi h₁.stable.wf (hb'.mono h₁.stable.extension)
      (fun σ hm => (chosen σ (h₁.stable.extension.models hm)).2)
    exact narrowBind h₁ h₂
  · split
    · rename_i hbad
      have chosen (σ : Nat → Val) (hm : Models σ g.cmds) : σ c = .bool true ∧
          InBounds lo hi (intVal (a.eval σ)) := by
        obtain ⟨_, hb, ha⟩ := arm σ hm
        have h := hc'.eval_bool st.wf hm
        unfold iteVal at ha
        split at ha
        · rename_i ht
          have hf : boolAt σ (.ref c) = true := ht
          exact ⟨hf ▸ h, ha⟩
        · exact (disjoint hbad hb ha).elim
      have h₁ := hn g c (some 1) (some 1) st.wf hc'.1 (by
        intro σ hm
        rw [(chosen σ hm).1]
        exact ⟨rfl, rfl⟩)
      have h₂ := ht _ s a lo hi h₁.stable.wf (ha'.mono h₁.stable.extension)
        (fun σ hm => (chosen σ (h₁.stable.extension.models hm)).2)
      exact narrowBind h₁ h₂
    · exact .pure st.wf true (fun _ _ => rfl)

private theorem point_bounds (x : Int) : InBounds (some x) (some x) x :=
  ⟨decide_eq_true (Int.le_refl x), decide_eq_true (Int.le_refl x)⟩

private theorem narrow_same_bound {i n : Info} {lo hi : Option Int}
    (h
      : ({ i with lo := lo.merge max i.lo, hi := hi.merge min i.hi } : Info).tighten
        = some n)
    (hl : n.lo = none) (hu : n.hi = none)
    : n.lo = i.lo ∧ n.hi = i.hi := by
  have no_end {f : Int → Int} {p : Int → Bool} (k : Nat) (x : Int) :
      (tightenEnd f p k (some x)).isSome = true := by
    induction k generalizing x with
    | zero => rfl
    | succ k ih =>
        simp only [tightenEnd, Option.any_some, Option.map_some]
        split
        · exact ih _
        · rfl
  have original {f : Int → Int} {p : Int → Bool} {k : Nat} {b : Option Int}
      (h : tightenEnd f p k b = none) : b = none := by
    cases b with
    | none => rfl
    | some x =>
        have hs := no_end (f := f) (p := p) k x
        rw [h] at hs
        cases hs
  simp only [Info.tighten] at h
  split at h
  · contradiction
  · cases h
    have h₁ := original hl
    have h₂ := original hu
    rw [hl, hu]
    constructor
    · cases h : i.lo <;> cases lo <;> simp [h, Option.merge] at h₁ ⊢
    · cases h : i.hi <;> cases hi <;> simp [h, Option.merge] at h₂ ⊢

private theorem propagate_spec {nr : Nat → Option Int → Option Int → M Bool}
    {ex : Nat → Int → M Bool} {ni : Nat → Tm → Tm → Option Int → Option Int → M Bool}
    (hn : NarrowRef nr) (he : ExcludeRef ex) (hi : NarrowBranch ni)
    {e : Enc} {id : Nat} {i n : Info} (hw : e.WF) (hs : Info.Scoped e id i)
    (hm : ∀ σ, Models σ e.cmds → i.holds σ id)
    (hb : ∀ σ, Models σ e.cmds → InBounds n.lo n.hi (intVal (σ id)))
    (hends : n.lo = none → n.hi ≠ none)
    : NarrowSpec e ((propagate nr ex ni i n).run e) := by
  have hshape {expr : Expr} (hx : i.shape.expr = some expr) :
      ExprSort e i.isBool expr ∧ ∀ σ, Models σ e.cmds → expr.eval σ = some (σ id) :=
    ⟨(hs.2 expr hx).2, fun σ h => (hm σ h).2.2.2.2 expr hx⟩
  have ite_case {c : Nat} {a b : Tm} (h : i.shape.expr = some (.ite (.ref c) a b)) :
      NarrowSpec e ((ni c a b n.lo n.hi).run e) := by
    obtain ⟨⟨hc, ha, hb'⟩, hv⟩ := hshape h
    apply hi e i.isBool c a b n.lo n.hi hw hc ha hb'
    intro σ hh
    have hv := (eval_ite_of_sort hw hc hh).symm.trans (hv σ hh)
    rw [Option.some.inj hv]
    exact hb σ hh
  by_cases hBool : i.isBool = true
  · simp only [propagate, hBool, ↓reduceIte]
    by_cases hsame : n.lo = n.hi
    · have hnot : (n.lo != n.hi) = false := by simp [hsame]
      simp only [hnot, Bool.false_eq_true, ↓reduceIte]
      obtain ⟨k, hlo⟩ : ∃ k, n.lo = some k := by
        cases h : n.lo with
        | some k => exact ⟨k, rfl⟩
        | none => exact (hends h (hsame.symm.trans h)).elim
      have hhi := hsame.symm.trans hlo
      let bit := n.lo == some 1
      have pin (σ : Nat → Val) (hσ : Models σ e.cmds) : σ id = .bool bit := by
        have hsb := (hm σ hσ).1
        rw [hBool] at hsb
        have hb := hb σ hσ
        rw [hlo, hhi] at hb
        have h := bounds_literal hsb hb
        change .bool (k == 1) = σ id at h
        have he : (k == 1) = bit := by simp [bit, hlo]
        exact h.symm.trans (congrArg Val.bool he)
      cases h : i.shape with
      | not x =>
          have hs := hshape (expr := .not (.ref x)) (by rw [h]; rfl)
          apply hn e x _ _ hw hs.1.2.1
          intro σ hσ
          have hev := hs.2 σ hσ
          have hval := hs.1.2.eval_bool hw hσ
          rw [Expr.eval, hval, pin σ hσ] at hev
          have hbit := Val.bool.inj (Option.some.inj hev)
          change (!boolAt σ (.ref x)) = bit at hbit
          have hf : boolAt σ (.ref x) = !bit := by
            have h := congrArg Bool.not hbit
            simpa using h
          change σ x = .bool (boolAt σ (.ref x)) at hval
          rw [hval, hf]
          change InBounds (some (if bit then 0 else 1)) (some (if bit then 0 else 1)) (intVal (.bool !bit))
          cases bit <;> exact ⟨rfl, rfl⟩
      | and parts =>
          have hs := hshape (expr := .and (parts.map Atom.ref)) (by rw [h]; rfl)
          by_cases hbit : bit = true
          · have hb' : (n.lo == some 1) = true := hbit
            simp only [hb', ↓reduceIte]
            rw [← Array.allM_toList]
            apply narrowAll hw
            intro x hx f hf
            have hx' : Atom.ref x ∈ (parts.map Atom.ref).toList := by
              rw [Array.toList_map]
              exact List.mem_map_of_mem hx
            have hs' : AtomSort e true (.ref x) := hs.1.2 _ hx'
            apply hn f x _ _ hf.wf (hs'.mono hf.extension).1
            intro σ hσ
            have hσ := hf.extension.models hσ
            have h := hs.2 σ hσ
            rw [eval_and hw hs.1.2 hσ, pin σ hσ, hbit] at h
            have hall := List.all_eq_true.mp (Val.bool.inj (Option.some.inj h))
            have hv : boolAt σ (.ref x) = true := hall _ hx'
            have he : σ x = .bool (boolAt σ (.ref x)) := hs'.eval_bool hw hσ
            rw [he, hv]
            exact ⟨rfl, rfl⟩
          · change ¬(n.lo == some 1) = true at hbit
            simp only [hbit]
            exact .pure hw true (fun _ _ => rfl)
      | or parts =>
          have hs := hshape (expr := .or (parts.map Atom.ref)) (by rw [h]; rfl)
          by_cases hbit : bit = true
          · change (n.lo == some 1) = true at hbit
            simp only [hbit, ↓reduceIte]
            exact .pure hw true (fun _ _ => rfl)
          · have hb' : ¬(n.lo == some 1) = true := hbit
            simp only [hb']
            rw [← Array.allM_toList]
            apply narrowAll hw
            intro x hx f hf
            have hx' : Atom.ref x ∈ (parts.map Atom.ref).toList := by
              rw [Array.toList_map]
              exact List.mem_map_of_mem hx
            have hs' : AtomSort e true (.ref x) := hs.1.2 _ hx'
            apply hn f x _ _ hf.wf (hs'.mono hf.extension).1
            intro σ hσ
            have hσ := hf.extension.models hσ
            have h := hs.2 σ hσ
            have hf : bit = false := by simpa using hbit
            rw [eval_or hw hs.1.2 hσ, pin σ hσ, hf] at h
            have hany := List.any_eq_false.mp (Val.bool.inj (Option.some.inj h))
            have hv : boolAt σ (.ref x) = false := by simpa using hany _ hx'
            have he : σ x = .bool (boolAt σ (.ref x)) := hs'.eval_bool hw hσ
            rw [he, hv]
            exact ⟨rfl, rfl⟩
      | le x k =>
          have hs := hshape (expr := .le (.ref x) (.int k)) (by rw [h]; rfl)
          have hx := hs.1.2.1
          have rel (σ : Nat → Val) (hσ : Models σ e.cmds) :
              decide (intVal (σ x) ≤ k) = bit := by
            have h := hs.2 σ hσ
            rw [Expr.eval, hx.eval_int hw hσ, pin σ hσ] at h
            exact Val.bool.inj (Option.some.inj h)
          by_cases ht : bit = true
          · have h' : (n.lo == some 1) = true := ht
            simp only [h', ↓reduceIte]
            apply hn e x _ _ hw hx.1
            intro σ hσ
            exact ⟨rfl, (rel σ hσ).trans ht⟩
          · have h' : ¬(n.lo == some 1) = true := ht
            simp only [h']
            apply hn e x _ _ hw hx.1
            intro σ hσ
            have h : ¬intVal (σ x) ≤ k :=
              fun hle => ht ((rel σ hσ).symm.trans (decide_eq_true hle))
            exact ⟨decide_eq_true (by omega), rfl⟩
      | ge x k =>
          have hs := hshape (expr := .le (.int k) (.ref x)) (by rw [h]; rfl)
          have hx := hs.1.2.2
          have rel (σ : Nat → Val) (hσ : Models σ e.cmds) :
              decide (k ≤ intVal (σ x)) = bit := by
            have h := hs.2 σ hσ
            rw [Expr.eval, hx.eval_int hw hσ, pin σ hσ] at h
            exact Val.bool.inj (Option.some.inj h)
          by_cases ht : bit = true
          · have h' : (n.lo == some 1) = true := ht
            simp only [h', ↓reduceIte]
            apply hn e x _ _ hw hx.1
            intro σ hσ
            exact ⟨(rel σ hσ).trans ht, rfl⟩
          · have h' : ¬(n.lo == some 1) = true := ht
            simp only [h']
            apply hn e x _ _ hw hx.1
            intro σ hσ
            have h : ¬k ≤ intVal (σ x) :=
              fun hle => ht ((rel σ hσ).symm.trans (decide_eq_true hle))
            exact ⟨rfl, decide_eq_true (by omega)⟩
      | eq x k =>
          have hs := hshape (expr := .eq (.ref x) (.int k)) (by rw [h]; rfl)
          obtain ⟨s, hx, hk⟩ := hs.1.2
          change s = false at hk
          subst s
          have rel (σ : Nat → Val) (hσ : Models σ e.cmds) :
              decide (intVal (σ x) = k) = bit := by
            have h := hs.2 σ hσ
            rw [Expr.eval, hx.eval_int hw hσ, pin σ hσ] at h
            exact Val.bool.inj (Option.some.inj h)
          by_cases ht : bit = true
          · have h' : (n.lo == some 1) = true := ht
            simp only [h', ↓reduceIte]
            apply hn e x _ _ hw hx.1
            intro σ hσ
            rw [of_decide_eq_true ((rel σ hσ).trans ht)]
            exact point_bounds _
          · have h' : ¬(n.lo == some 1) = true := ht
            simp only [h']
            exact he e x k hw hx.1 (fun σ hσ hx =>
              ht ((rel σ hσ).symm.trans (decide_eq_true hx)))
      | eqv x y =>
          have hs := hshape (expr := .eq (.ref x) (.ref y)) (by rw [h]; rfl)
          obtain ⟨s, hx, hy⟩ := hs.1.2
          by_cases ht : bit = true
          · have h' : (n.lo == some 1) = true := ht
            simp only [h', ↓reduceIte]
            simp only [run_bind, run_info e hx.1, run_info e hy.1]
            have rel (σ : Nat → Val) (hσ : Models σ e.cmds) : σ x = σ y := by
              have h := hs.2 σ hσ
              rw [eval_eq_of_sort hw hx hy hσ, pin σ hσ, ht] at h
              exact of_decide_eq_true (Val.bool.inj (Option.some.inj h))
            let ix := e.infos[x]'hx.1
            let iy := e.infos[y]'hy.1
            have h₁ := hn e x iy.lo iy.hi hw hx.1 (by
              intro σ hσ
              rw [rel σ hσ]
              exact (hw.holds σ hσ y hy.1).2.1)
            have h₂ := hn _ y ix.lo ix.hi h₁.stable.wf (hy.mono h₁.stable.extension).1 (by
              intro σ hσ
              have hσ := h₁.stable.extension.models hσ
              rw [← rel σ hσ]
              exact (hw.holds σ hσ x hx.1).2.1)
            exact narrowBind h₁ h₂
          · have h' : ¬(n.lo == some 1) = true := ht
            simp only [h']
            exact .pure hw true (fun _ _ => rfl)
      | ite c a b =>
          exact ite_case (c := c) (a := a) (b := b) (by rw [h]; rfl)
      | _ => exact .pure hw true (fun _ _ => rfl)
    · have hyes : (n.lo != n.hi) = true := by simp [hsame]
      simp only [hyes, ↓reduceIte]
      exact .pure hw true (fun _ _ => rfl)
  · simp only [propagate, hBool]
    cases h : i.shape with
    | add x k =>
        have hs := hshape (expr := .add (.ref x) (.int k)) (by rw [h]; rfl)
        have hx := hs.1.2.1
        apply hn e x _ _ hw hx.1
        intro σ hσ
        have h := hs.2 σ hσ
        rw [Expr.eval, hx.eval_int hw hσ] at h
        have hv : σ id = .int (intVal (σ x) + k) := (Option.some.inj h).symm
        have hh := hb σ hσ
        rw [hv] at hh
        have ht := bounds_map hh (f := (· - k)) (fun _ _ _ => by omega)
        simpa only [intVal, Int.add_sub_cancel] using ht
    | ite c a b => exact ite_case (c := c) (a := a) (b := b) (by rw [h]; rfl)
    | _ => exact .pure hw true (fun _ _ => rfl)

private theorem narrow_step (fuel : Nat) (hn : NarrowRef (narrow fuel))
    (he : ExcludeRef (exclude fuel)) (hi : NarrowBranch (narrowIte fuel))
    : NarrowRef (narrow (fuel + 1)) := by
  intro e id lo hi' hw hidx hb
  let i := e.infos[id]
  let merged := { i with lo := lo.merge max i.lo, hi := hi'.merge min i.hi }
  rw [narrow]
  simp only [run_bind, run_info e hidx]
  have tightened (σ : Nat → Val) (hm : Models σ e.cmds) :
      ∃ n, merged.tighten = some n ∧ InBounds n.lo n.hi (intVal (σ id)) ∧
        ∀ k ∈ n.holes.toList, intVal (σ id) ≠ k :=
    tighten_sound (i := merged) (bounds_merge (hb σ hm) (hw.holds σ hm id hidx).2.1)
      (hw.holds σ hm id hidx).2.2.1
  change NarrowSpec e ((match merged.tighten with
    | some n => do
      if n.lo == i.lo && n.hi == i.hi then return true
      setInfo id n
      propagate (narrow fuel) (exclude fuel) (narrowIte fuel) i n
    | _ => pure false : M Bool).run e)
  cases h : merged.tighten with
  | none =>
      apply NarrowSpec.vacuous hw
      intro ⟨σ, hm⟩
      obtain ⟨n, hn, _⟩ := tightened σ hm
      rw [h] at hn
      cases hn
  | some n =>
      by_cases hdiff : (n.lo == i.lo && n.hi == i.hi) = true
      · simp only [hdiff, ↓reduceIte]
        exact .pure hw true (fun _ _ => rfl)
      · simp only [hdiff]
        have ends (hl : n.lo = none) (hu : n.hi = none) : False := by
          obtain ⟨h₁, h₂⟩ := narrow_same_bound (i := i) h hl hu
          exact hdiff (by simp [h₁, h₂])
        have hset := tighten_metadata hw hidx hb h
        have hnew :=
          propagate_spec hn he hi hset.wf ((hw.infoScoped id hidx).mono hset.extension)
            (fun σ hm => hw.holds σ (hset.extension.models hm) id hidx)
            (by
              intro σ hm
              obtain ⟨n', h', hb, _⟩ := tightened σ (hset.extension.models hm)
              rw [h] at h'
              cases h'
              exact hb) ends
        exact hnew.before hset

private theorem narrowing (fuel : Nat)
    : NarrowAtom (narrowTm fuel)
      ∧ NarrowRef (narrow fuel)
      ∧ ExcludeRef (exclude fuel)
      ∧ NarrowBranch (narrowIte fuel) := by
  induction fuel with
  | zero =>
      refine ⟨?_, ?_, ?_, ?_⟩
      · intro e s t lo hi hw _ _
        exact .pure hw true (fun _ _ => rfl)
      · intro e id lo hi hw _ _
        exact .pure hw true (fun _ _ => rfl)
      · intro e id k hw _ _
        exact .pure hw true (fun _ _ => rfl)
      · intro e s c a b lo hi hw _ _ _ _
        exact .pure hw true (fun _ _ => rfl)
  | succ fuel ih =>
      exact ⟨narrowTm_step fuel ih.2.1, narrow_step fuel ih.2.1 ih.2.2.1 ih.2.2.2,
        exclude_step fuel ih.2.1, narrowIte_step fuel ih.2.1 ih.1⟩

/-- Narrowing is justified by the existing commands, not a new solver constraint. -/
public theorem narrowTm_spec {e : Enc} {t : Tm} {s : Bool} (fuel : Nat)
    (hw : e.WF) (ht : AtomSort e s t) (lo hi : Option Int)
    (hb : ∀ σ, Models σ e.cmds → InBounds lo hi (intVal (t.eval σ)))
    : NarrowSpec e ((narrowTm fuel t lo hi).run e) :=
  (narrowing fuel).1 e s t lo hi hw ht hb

public theorem narrow_spec {e : Enc} {id : Nat} (fuel : Nat) (hw : e.WF)
    (hi : id < e.infos.size) (lo up : Option Int)
    (hb : ∀ σ, Models σ e.cmds → InBounds lo up (intVal (σ id)))
    : NarrowSpec e ((narrow fuel id lo up).run e) :=
  (narrowing fuel).2.1 e id lo up hw hi hb

public theorem exclude_spec {e : Enc} {id : Nat} (fuel : Nat) (hw : e.WF)
    (hi : id < e.infos.size) (k : Int)
    (hb : ∀ σ, Models σ e.cmds → intVal (σ id) ≠ k)
    : NarrowSpec e ((exclude fuel id k).run e) :=
  (narrowing fuel).2.2.1 e id k hw hi hb

public theorem narrowIte_spec {e : Enc} {s : Bool} {c : Nat} {a b : Tm} (fuel : Nat)
    (hw : e.WF) (hc : AtomSort e true (.ref c)) (ha : AtomSort e s a)
    (hb : AtomSort e s b) (lo hi : Option Int)
    (hv
      : ∀ σ,
          Models σ e.cmds
          → InBounds lo hi (intVal (if boolVal (σ c) then a.eval σ else b.eval σ)))
    : NarrowSpec e ((narrowIte fuel c a b lo hi).run e) :=
  (narrowing fuel).2.2.2 e s c a b lo hi hw hc ha hb hv

private theorem emit_assert_spec {e : Enc} {expr : Expr} (hw : e.WF)
    (hs : ExprScoped e.infos.size expr)
    : let f := ((emit (.assert expr)).run e).2
      f.WF
      ∧ e.Extends f
      ∧ ∀ σ, Models σ f.cmds ↔ Models σ e.cmds ∧ expr.eval σ = some (.bool true) := by
  let f := { e with cmds := e.cmds.push (.assert expr) }
  change f.WF ∧ e.Extends f ∧ _
  have he : e.Extends f := ⟨Nat.le_refl _, fun _ _ => rfl, by
    intro cmd h
    simp only [f, Array.toList_push, List.mem_append]
    exact Or.inl h⟩
  refine ⟨
    ⟨hw.infoScoped, fun _ _ h => old_cons hw he h, ?_, notSat_mono hw he rfl, ?_, ?_⟩,
    he,
    fun _ => Models.push
  ⟩
  · intro σ hm id h
    exact hw.holds σ (he.models hm) id h
  · intro cmd h
    simp only [f, Array.toList_push, List.mem_append, List.mem_singleton] at h
    rcases h with h | rfl
    · exact (hw.cmdScoped cmd h).mono he
    · exact hs
  · simpa [f, List.filterMap_cons, Cmd.binding] using hw.distinct

private theorem markFalsified_spec {e : Enc} (hw : e.WF) (h : ¬SmtAst.Sat e.cmds)
    (desc : String)
    : Stable e ((markFalsified desc).run e).2
      ∧ ((markFalsified desc).run e).2.falsified.isSome := by
  change let f := if e.falsified.isSome then e else { e with falsified := some (e.instruction, desc) }
    Stable e f ∧ f.falsified.isSome
  by_cases hh : e.falsified.isSome = true
  · simpa only [hh, ↓reduceIte] using And.intro (Stable.refl hw) hh
  · simp only [hh]
    exact ⟨⟨⟨hw.infoScoped, hw.cons, hw.holds, fun _ => h, hw.cmdScoped, hw.distinct⟩,
      ⟨Nat.le_refl _, fun _ _ => rfl, fun _ h => h⟩, rfl⟩, rfl⟩

public theorem falsify_spec {e : Enc} (hw : e.WF) (desc : String)
    : let f := ((falsify desc).run e).2
      f.WF ∧ e.Extends f ∧ f.falsified.isSome ∧ ¬SmtAst.Sat f.cmds := by
  simp only [falsify, run_bind, run_get]
  by_cases hh : e.falsified.isSome = true
  · simp only [hh, ↓reduceIte, run_pure]
    exact ⟨hw, .refl e, trivial, hw.notSat hh⟩
  · simp only [hh]
    have hp := emit_assert_spec (expr := .atom (.bool false)) hw (by
      simp [ExprScoped, Expr.atoms, AtomScoped])
    have hn : ¬SmtAst.Sat ((emit (.assert (.atom (.bool false)))).run e).2.cmds := by
      intro ⟨σ, hm⟩
      have h := (hp.2.2 σ).mp hm |>.2
      cases h
    have hf := markFalsified_spec hp.1 hn desc
    exact ⟨hf.1.wf, hp.2.1.trans hf.1.extension, hf.2, hf.1.wf.notSat hf.2⟩

public theorem unsupported_spec {e : Enc} (hw : e.WF) (desc : String)
    : Stable e ((unsupported desc).run e).2 := by
  change Stable e (if e.unsupported.isSome then e else { e with unsupported := some (e.instruction, desc) })
  split
  · exact .refl hw
  · exact ⟨⟨hw.infoScoped, hw.cons, hw.holds, hw.notSat, hw.cmdScoped, hw.distinct⟩,
      ⟨Nat.le_refl _, fun _ _ => rfl, fun _ h => h⟩, rfl⟩

public structure RequireSpec (e f : Enc) (t : Tm) : Prop where
  wf : f.WF
  extension : e.Extends f
  models : ∀ σ, Models σ f.cmds ↔ Models σ e.cmds ∧ t.eval σ = .bool true

public theorem RequireSpec.sound {e f : Enc} {t : Tm} (h : RequireSpec e f t)
    {σ : Nat → Val} (hm : Models σ f.cmds)
    : t.eval σ = .bool true :=
  ((h.models σ).mp hm).2

public theorem RequireSpec.complete {e f : Enc} {t : Tm} (h : RequireSpec e f t)
    {σ : Nat → Val} (hm : Models σ e.cmds) (ht : t.eval σ = .bool true)
    : Models σ f.cmds :=
  (h.models σ).mpr ⟨hm, ht⟩

public theorem RequireSpec.notSat {e f : Enc} {t : Tm} (h : RequireSpec e f t)
    (hf : f.falsified.isSome)
    : ¬SmtAst.Sat f.cmds :=
  h.wf.notSat hf

/-- An assertion filters exactly the old models; its metadata propagation emits no commands. -/
public theorem require_spec {e : Enc} {t : Tm} (hw : e.WF) (ht : AtomSort e true t)
    (desc : String)
    : RequireSpec e ((require t desc).run e).2 t := by
  have hn := norm_spec hw ht
  generalize he : (norm t).run e = r at hn
  obtain ⟨a, f⟩ := r
  simp only [require, run_bind, he]
  by_cases ha : a = .bool true
  · have hb : (a == .bool true) = true := by simp [ha]
    simp only [hb, ↓reduceIte, run_pure]
    refine ⟨hn.stable.wf, hn.stable.extension, fun σ => ?_⟩
    constructor
    · intro hm
      have hm' := hn.stable.extension.models hm
      exact ⟨hm', (hn.eval σ hm').symm.trans (congrArg (Atom.eval σ) ha)⟩
    · exact fun h => hn.stable.cmds.symm ▸ h.1
  · have hb : (a == .bool true) = false := by simp [ha]
    simp only [hb, Bool.false_eq_true, ↓reduceIte, run_bind]
    let g := ((emit (.assert (.atom a))).run f).2
    have hs : ExprScoped f.infos.size (.atom a) := ExprSort.scoped (s := true) hn.sort
    have ⟨hwg, heg, hmg⟩ := emit_assert_spec hn.stable.wf hs
    have result (σ : Nat → Val) : Models σ g.cmds ↔ Models σ e.cmds ∧ t.eval σ = .bool true := by
      change Models σ g.cmds ↔ _
      rw [hmg σ, hn.stable.cmds]
      change (Models σ e.cmds ∧ some (a.eval σ) = some (.bool true)) ↔ _
      constructor
      · rintro ⟨hm, ha⟩
        exact ⟨hm, (hn.eval σ hm).symm.trans (Option.some.inj ha)⟩
      · rintro ⟨hm, ht⟩
        exact ⟨hm, congrArg some ((hn.eval σ hm).trans ht)⟩
    have finish {p : Enc} (h : Stable g p) : RequireSpec e p t :=
      ⟨h.wf, hn.stable.extension.trans (heg.trans h.extension), fun σ => h.cmds ▸ result σ⟩
    by_cases hfalse : a = .bool false
    · have hbf : (a == .bool false) = true := by simp [hfalse]
      simp only [hbf, ↓reduceIte]
      have hus : ¬SmtAst.Sat g.cmds := by
        intro ⟨σ, hm⟩
        have h := (hmg σ).mp hm |>.2
        rw [hfalse] at h
        cases h
      exact finish (markFalsified_spec hwg hus desc).1
    · have hbf : (a == .bool false) = false := by simp [hfalse]
      simp only [hbf, Bool.false_eq_true, ↓reduceIte, narrowFuel, run_bind, run_get, run_pure]
      let n := 3 * g.infos.size + 1
      have h := narrowTm_spec n hwg (hn.sort.mono heg) (some 1) (some 1) (by
        intro σ hm
        have h := Option.some.inj ((hmg σ).mp hm).2
        change a.eval σ = .bool true at h
        rw [h]
        exact point_bounds 1)
      let r := (narrowTm n a (some 1) (some 1)).run g
      change RequireSpec e ((if r.1 then pure () else markFalsified desc : M Unit).run r.2).2 t
      by_cases hh : r.1 = true
      · simp only [hh, ↓reduceIte, run_pure]
        exact finish h.stable
      · simp only [hh]
        have hus : ¬SmtAst.Sat r.2.cmds := by
          intro ⟨σ, hm⟩
          exact hh (h.success σ (h.stable.extension.models hm))
        exact finish (h.stable.trans (markFalsified_spec h.stable.wf hus desc).1)

end Consensus.MidTrace.Smt
