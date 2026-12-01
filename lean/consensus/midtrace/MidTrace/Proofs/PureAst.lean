module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Proofs.Reify
public import MidTrace.Encoder.GenModel

@[expose] public section

namespace Consensus.MidTrace.Proofs.PureAst

open Gen

variable (σ e : Assignment) (d : Nat)

@[simp] theorem pure_apply {α : Type} (x : α) : (pure x : GM α) d = x := rfl
@[simp] theorem int_i (x : Int) : (Value.int x).i = x := rfl
@[simp] theorem bool_i (b : Bool) : (Value.bool b).i = 0 := rfl

@[simp] theorem eval_int (i : Int) : (Tm.int i).eval σ e = .int i := rfl
@[simp] theorem eval_bool (b : Bool) : (Tm.bool b).eval σ e = .bool b := rfl
@[simp] theorem eval_ref (i : Nat) (s : Srt) : (Tm.ref i s).eval σ e = σ i := rfl

@[simp]
theorem eval_boundVar (s : Srt) : (boundVar d s).eval σ e = e d := by
  change e (Int.ofNat d).toNat = e d
  simp

@[simp]
theorem eval_select (a k : Tm)
    : ((select a k d).eval σ e) = (a.eval σ e).atIdx (k.eval σ e).i :=
  rfl

@[simp]
theorem eval_store (a k v : Tm) (j : Int)
    : ((store a k v d).eval σ e).atIdx j
      = (if j = (k.eval σ e).i then v.eval σ e else (a.eval σ e).atIdx j) :=
  rfl

@[simp]
theorem eval_lam (s : Srt) (f : Tm → GM Tm) (i : Int)
    : ((lam s f d).eval σ e).atIdx i
      = (f (boundVar d .int) (d + 1)).eval σ (assign e d (.int i)) :=
  rfl

theorem eval_scan (s : Srt) (init : Tm) (step : Tm → Tm → GM Tm) (i : Int)
    : ((scan s init step d).eval σ e).atIdx i
      = (List.range i.toNat).foldl
          (fun prev k =>
            (step (boundVar d .int) (boundVar (d + 1) s) (d + 2)).eval σ
              (assign (assign e d (.int (k + 1 : Nat))) (d + 1) prev))
          (init.eval σ e) :=
  rfl

theorem eval_foldWith (kind : FoldKind) (lo hi : Tm) (cond value : Tm → GM Tm)
    (fallback : Tm)
    : (foldWith kind lo hi cond value fallback d).eval σ e
      = foldValue kind (lo.eval σ e).i (hi.eval σ e).i
          (fun i => ((cond (boundVar d .int) (d + 1)).eval σ (assign e d (.int i))).b)
          (fun i => (value (boundVar d .int) (d + 1)).eval σ (assign e d (.int i)))
          (fallback.eval σ e) :=
  rfl

theorem eval_foldAll (lo hi : Tm) (cond : Tm → GM Tm)
    : (foldAll lo hi cond d).eval σ e
      = .bool
          (((List.range ((hi.eval σ e).i - (lo.eval σ e).i + 1).toNat).map
              (fun k : Nat => (lo.eval σ e).i + (k : Int))).all
            fun k =>
              ((cond (boundVar d .int) (d + 1)).eval σ (assign e d (.int k))).b) :=
  rfl

theorem sameAtom_eq {a b : Tm} (h : sameAtom a b = true) : a = b := by
  cases a <;> cases b <;> simp_all [sameAtom, BEq.beq, withPtrEq]

@[simp]
theorem eval_mkAdd (a b : Tm)
    : (mk .add #[a, b] .int d).eval σ e = .int ((a.eval σ e).i + (b.eval σ e).i) :=
  rfl

@[simp]
theorem eval_mkSub (a b : Tm)
    : (mk .sub #[a, b] .int d).eval σ e = .int ((a.eval σ e).i - (b.eval σ e).i) :=
  rfl

@[simp]
theorem eval_addK (a : Tm) (k : Int)
    : ((addK a k d).eval σ e).i = (a.eval σ e).i + k := by
  by_cases hk : k = 0
  · simp [hk, addK]
  · cases a <;> simp [addK, hk] <;> rfl

@[simp]
theorem eval_add (a b : Tm)
    : ((addT a b d).eval σ e).i = (a.eval σ e).i + (b.eval σ e).i := by
  cases a <;> cases b <;> first | rfl | simp [addT, Int.add_comm]

@[simp]
theorem eval_sub (a b : Tm)
    : ((subT a b d).eval σ e).i = (a.eval σ e).i - (b.eval σ e).i := by
  by_cases h : sameAtom a b = true
  · have := sameAtom_eq h
    subst b
    simp [subT, h]
  · cases b <;> simp [subT, h, Int.sub_eq_add_neg] <;> rfl

@[simp]
theorem eval_min (a b : Tm)
    : ((minT a b d).eval σ e).i = min (a.eval σ e).i (b.eval σ e).i := by
  by_cases h : sameAtom a b = true
  · have := sameAtom_eq h
    subst b
    simp [minT, h]
  · cases a <;> cases b <;> simp [minT, h] <;> rfl

@[simp]
theorem eval_max (a b : Tm)
    : ((maxT a b d).eval σ e).i = max (a.eval σ e).i (b.eval σ e).i := by
  by_cases h : sameAtom a b = true
  · have := sameAtom_eq h
    subst b
    simp [maxT, h]
  · cases a <;> cases b <;> simp [maxT, h] <;> rfl

@[simp]
theorem eval_le (a b : Tm)
    : (le a b d).eval σ e = .bool ((a.eval σ e).i ≤ (b.eval σ e).i) := by
  by_cases h : sameAtom a b = true
  · have := sameAtom_eq h
    subst b
    simp [le, h]
  · cases a <;> cases b <;> simp [le, h] <;> rfl

@[simp]
theorem eval_not (a : Tm) : (notT a d).eval σ e = .bool (a.eval σ e).neg := by
  cases a <;> rfl

@[simp]
theorem eval_eq (a b : Tm)
    : (eqT a b d).eval σ e = .bool ((a.eval σ e).eqScalar (b.eval σ e)) := by
  cases a <;> cases b <;> rfl

@[simp]
theorem eval_ite (c a b : Tm)
    : (iteT c a b d).eval σ e = (if (c.eval σ e).b then a.eval σ e else b.eval σ e) := by
  have both (c : Bool) (x : Value) : x = (if c then x else x) := by cases c <;> rfl
  cases c with
  | int => rfl
  | bool c => cases c <;> rfl
  | ref | app =>
      by_cases h : sameAtom a b = true
      · have := sameAtom_eq h
        subst b
        simp [iteT, h] <;> apply both
      · simp [iteT, h]; rfl

theorem eval_spine (xs : List Tm)
    : (xs.foldr Args.cons .nil).eval σ = xs.map (Tm.eval σ) := by
  induction xs with
  | nil => rfl
  | cons x xs ih => simp [Args.eval, ih]

@[simp]
theorem eval_mkAnd (xs : List Tm)
    : (mk .and xs.toArray .bool d).eval σ e = .bool (xs.all fun t => (t.eval σ e).b) := by
  change Value.bool (((xs.toArray.foldr Args.cons .nil).eval σ).all _) = _
  simp [eval_spine, List.all_map, Function.comp_def]

@[simp]
theorem eval_mkOr (xs : List Tm)
    : (mk .or xs.toArray .bool d).eval σ e = .bool (xs.any fun t => (t.eval σ e).b) := by
  change Value.bool (((xs.toArray.foldr Args.cons .nil).eval σ).any _) = _
  simp [eval_spine, List.any_map, Function.comp_def]

@[simp]
theorem eval_and (xs : List Tm)
    : ((andL xs d).eval σ e).b = xs.all fun t => (t.eval σ e).b := by
  let f (t : Tm) := (t.eval σ e).b
  have filtered : (xs.filter (· != .bool true)).all f = xs.all f := by
    induction xs with
    | nil => rfl
    | cons t ts ih =>
        by_cases h : t = .bool true
        · subst t
          simp only [List.filter_cons, bne_self_eq_false, Bool.false_eq_true, ite_false, List.all_cons, ih]
          rfl
        · simp only [List.filter_cons, bne_iff_ne.mpr h, ite_true, List.all_cons, ih]
  unfold andL
  split
  · rename_i h
    have mem : Tm.bool false ∈ xs := by simpa using h
    change false = xs.all f
    cases he : xs.all f with
    | false => rfl
    | true => exact nomatch List.all_eq_true.mp he (.bool false) mem
  · change _ = xs.all f
    rw [← filtered]
    generalize xs.filter (· != Tm.bool true) = ys
    cases ys with
    | nil => rfl
    | cons a rest =>
        cases rest with
        | nil => simp [f]
        | cons b rest => rw [eval_mkAnd]; rfl

@[simp]
theorem eval_or (xs : List Tm)
    : ((orL xs d).eval σ e).b = xs.any fun t => (t.eval σ e).b := by
  let f (t : Tm) := (t.eval σ e).b
  have filtered : (xs.filter (· != .bool false)).any f = xs.any f := by
    induction xs with
    | nil => rfl
    | cons t ts ih =>
        by_cases h : t = .bool false
        · subst t
          simp only [List.filter_cons, bne_self_eq_false, Bool.false_eq_true, ite_false, List.any_cons, ih]
          rfl
        · simp only [List.filter_cons, bne_iff_ne.mpr h, ite_true, List.any_cons, ih]
  unfold orL
  split
  · rename_i h
    have mem : Tm.bool true ∈ xs := by simpa using h
    change true = xs.any f
    exact (List.any_eq_true.mpr ⟨_, mem, rfl⟩).symm
  · change _ = xs.any f
    rw [← filtered]
    generalize xs.filter (· != Tm.bool false) = ys
    cases ys with
    | nil => rfl
    | cons a rest =>
        cases rest with
        | nil => simp [f]
        | cons b rest => rw [eval_mkOr]; rfl

attribute [simp] eval_scan eval_foldWith eval_foldAll

@[simp]
theorem eval_zeroArr (s : Srt) : (zeroArr s d).eval σ e = Value.zero s := rfl

@[simp]
theorem eval_double (a : Tm) : (doubleT a d).eval σ e = .int (2 * (a.eval σ e).i) := by
  cases a <;> rfl

@[simp]
theorem eval_eqK (a : Tm) (k : Int)
    : (eqK a k d).eval σ e = .bool ((a.eval σ e).eqScalar (.int k)) :=
  eval_eq σ e d a (.int k)

@[simp]
theorem eval_ne (a b : Tm)
    : (neT a b d).eval σ e = .bool (!(a.eval σ e).eqScalar (b.eval σ e)) := by
  change (notT (eqT a b d) d).eval σ e = _
  simp [Value.neg]

@[simp]
theorem eval_implies (a b : Tm)
    : ((impliesT a b d).eval σ e).b = ((a.eval σ e).neg || (b.eval σ e).b) := by
  change ((orL [notT a d, b] d).eval σ e).b = _
  rw [eval_or]
  simp [Value.b]

@[simp]
theorem eval_lt (a b : Tm)
    : (lt a b d).eval σ e = .bool ((a.eval σ e).i < (b.eval σ e).i) := by
  change (notT (le b a d) d).eval σ e = _
  rw [eval_not, eval_le]
  congr 1
  by_cases h : (a.eval σ e).i < (b.eval σ e).i
  · simp [Value.neg, h, show ¬ (b.eval σ e).i ≤ (a.eval σ e).i by omega]
  · simp [Value.neg, h, show (b.eval σ e).i ≤ (a.eval σ e).i by omega]

@[simp]
theorem eval_foldAny (lo hi : Tm) (cond : Tm → GM Tm)
    : (foldAny lo hi cond d).eval σ e
      = .bool
          (((List.range ((hi.eval σ e).i - (lo.eval σ e).i + 1).toNat).map
              (fun k : Nat => (lo.eval σ e).i + (k : Int))).any
            fun k =>
              ((cond (boundVar d .int) (d + 1)).eval σ (assign e d (.int k))).b) :=
  rfl

@[simp]
theorem eval_foldFirst (lo hi : Tm) (cond value : Tm → GM Tm) (fallback : Tm)
    : (foldFirst lo hi cond value fallback d).eval σ e
      = (foldWith .first lo hi cond value fallback d).eval σ e :=
  rfl

@[simp]
theorem eval_foldLast (lo hi : Tm) (cond value : Tm → GM Tm) (fallback : Tm)
    : (foldLast lo hi cond value fallback d).eval σ e
      = (foldWith .last lo hi cond value fallback d).eval σ e :=
  rfl

@[simp]
theorem eval_foldSum (lo hi : Tm) (cond value : Tm → GM Tm) (fallback : Tm)
    : (foldSum lo hi cond value fallback d).eval σ e
      = (foldWith .sum lo hi cond value fallback d).eval σ e :=
  rfl

@[simp]
theorem eval_foldMax (lo hi : Tm) (cond value : Tm → GM Tm) (fallback : Tm)
    : (foldMax lo hi cond value fallback d).eval σ e
      = (foldWith .max lo hi cond value fallback d).eval σ e :=
  rfl

/-! ## Sorts and lexical slots -/

abbrev SortEnv := Nat → Option Srt

def bind (b : SortEnv) (level : Nat) (s : Srt) : SortEnv :=
  fun l => if l = level then some s else b l

@[simp]
theorem bind_here (b : SortEnv) (l : Nat) (s : Srt) : bind b l s l = some s := by
  simp [bind]

@[simp]
theorem bind_other (b : SortEnv) (s : Srt) {l k : Nat} (h : k ≠ l)
    : bind b l s k = b k := by simp [bind, h]

inductive BinarySort : Op → Srt → Srt → Prop where
  | le : BinarySort .le .int .bool
  | add : BinarySort .add .int .int
  | sub : BinarySort .sub .int .int
  | min : BinarySort .min .int .int
  | max : BinarySort .max .int .int
  | eqInt : BinarySort .eq .int .bool
  | eqBool : BinarySort .eq .bool .bool

inductive NarySort : Op → Srt → Prop where
  | and : NarySort .and .bool
  | or : NarySort .or .bool
  | count : NarySort .count .int

/-- Boolean folds do not inspect their value or default; all other folds return their sort. -/
inductive FoldSort : FoldKind → Srt → Srt → Srt → Prop where
  | first {s} : FoldSort .first s s s
  | last {s} : FoldSort .last s s s
  | any {v d} : FoldSort .any v d .bool
  | all {v d} : FoldSort .all v d .bool
  | sum : FoldSort .sum .int .int .int
  | max : FoldSort .max .int .int .int

/-- Input references and lexical slots have separate namespaces. Binder declarations are
canonical markers, not reads. An already-constructed subterm can retain its original
lexical context under a new binder, provided all its live outer slots agree. -/
inductive TmWF (inputs : SortEnv) : SortEnv → Nat → Tm → Srt → Prop where
  | int {b d x} : TmWF inputs b d (.int x) .int
  | bool {b d x} : TmWF inputs b d (.bool x) .bool
  | ref {b d i s} : inputs i = some s → TmWF inputs b d (.ref i s) s
  | zero {b d s} : TmWF inputs b d (.make (.zero s) s #[]) s
  | bound {b d l s} : l < d → b l = some s → TmWF inputs b d (boundVar l s) s
  | not {b d x} : TmWF inputs b d x .bool → TmWF inputs b d (.make .not .bool #[x]) .bool
  | binary {b d op x y s r}
    : BinarySort op s r → TmWF inputs b d x s → TmWF inputs b d y s
      → TmWF inputs b d (.make op r #[x, y]) r
  | nary {b d op r} {xs : List Tm}
    : NarySort op r → (∀ x ∈ xs, TmWF inputs b d x .bool)
      → TmWF inputs b d (.make op r xs.toArray) r
  | ite {b d c x y s}
    : TmWF inputs b d c .bool → TmWF inputs b d x s → TmWF inputs b d y s
      → TmWF inputs b d (.make .ite s #[c, x, y]) s
  | double {b d x} : TmWF inputs b d x .int → TmWF inputs b d (.make .mul2 .int #[x]) .int
  | select {b d a k s}
    : TmWF inputs b d a (.arr s) → TmWF inputs b d k .int
      → TmWF inputs b d (.make .select s #[a, k]) s
  | store {b d a k v s}
    : TmWF inputs b d a (.arr s) → TmWF inputs b d k .int → TmWF inputs b d v s
      → TmWF inputs b d (.make .store (.arr s) #[a, k, v]) (.arr s)
  | lam {b d body s}
    : TmWF inputs (bind b d .int) (d + 1) body s
      → TmWF inputs b d (.make .lam (.arr s) #[boundVar d .int, body]) (.arr s)
  | scan {b d init step s}
    : TmWF inputs b d init s → TmWF inputs (bind (bind b d .int) (d + 1) s) (d + 2) step s
      → TmWF inputs b d
          (.make .scan (.arr s) #[boundVar d .int, boundVar (d + 1) s, init, step])
          (.arr s)
  | fold {b d kind lo hi cond val fallback v f s}
    : FoldSort kind v f s → TmWF inputs b d lo .int → TmWF inputs b d hi .int
      → TmWF inputs (bind b d .int) (d + 1) cond .bool
      → TmWF inputs (bind b d .int) (d + 1) val v → TmWF inputs b d fallback f
      → TmWF inputs b d
          (.make (.fold kind) s #[boundVar d .int, lo, hi, cond, val, fallback]) s
  | weaken {b b' d d' t s}
    : TmWF inputs b d t s → d ≤ d' → (∀ l r, l < d → b l = some r → b' l = some r)
      → TmWF inputs b' d' t s

variable {inputs b : SortEnv} {depth : Nat}

theorem TmWF.sort_eq {t s} (h : TmWF inputs b depth t s) : t.sort = s := by
  induction h <;> first | rfl | assumption

theorem TmWF.monoInputs {t s} {inputs' : SortEnv} (h : TmWF inputs b depth t s)
    (ext : ∀ i r, inputs i = some r → inputs' i = some r)
    : TmWF inputs' b depth t s := by
  induction h with
  | ref h => exact .ref (ext _ _ h)
  | int => apply TmWF.int <;> assumption
  | bool => apply TmWF.bool <;> assumption
  | zero => apply TmWF.zero <;> assumption
  | bound => apply TmWF.bound <;> assumption
  | not => apply TmWF.not <;> assumption
  | binary => apply TmWF.binary <;> assumption
  | nary => apply TmWF.nary <;> assumption
  | ite => apply TmWF.ite <;> assumption
  | double => apply TmWF.double <;> assumption
  | select => apply TmWF.select <;> assumption
  | store => apply TmWF.store <;> assumption
  | lam => apply TmWF.lam <;> assumption
  | scan => apply TmWF.scan <;> assumption
  | fold => apply TmWF.fold <;> assumption
  | weaken => apply TmWF.weaken <;> assumption

theorem TmWF.mono {t s} {inputs' b' : SortEnv} {d' : Nat} (h : TmWF inputs b depth t s)
    (hi : ∀ i r, inputs i = some r → inputs' i = some r)
    (hb : ∀ l r, l < depth → b l = some r → b' l = some r) (hd : depth ≤ d')
    : TmWF inputs' b' d' t s :=
  (h.monoInputs hi).weaken hd hb

theorem TmWF.underBinder {t s} (h : TmWF inputs b depth t s) (r : Srt)
    : TmWF inputs (bind b depth r) (depth + 1) t s :=
  h.weaken
    (by omega)
    (by intro l r hl hr; simpa [bind, show l ≠ depth by omega])

theorem wf_boundVar {l s} (hl : l < depth) (hs : b l = some s)
    : TmWF inputs b depth (boundVar l s) s :=
  .bound hl hs

theorem wf_fresh (s : Srt)
    : TmWF inputs (bind b depth s) (depth + 1) (boundVar depth s) s :=
  wf_boundVar (by omega) (bind_here ..)

theorem wf_zeroArr (s : Srt) : TmWF inputs b depth (zeroArr s depth) s := .zero

theorem wf_not {a} (ha : TmWF inputs b depth a .bool)
    : TmWF inputs b depth (notT a depth) .bool := by
  cases a <;> first | exact .bool | exact .not ha

private theorem wf_mk_nary {xs : List Tm} {op r} (ho : NarySort op r)
    (h : ∀ a ∈ xs, TmWF inputs b depth a .bool)
    : TmWF inputs b depth (mk op xs.toArray r depth) r :=
  .nary ho h

private theorem wf_logic {xs : List Tm} (want : Bool)
    (h : ∀ a ∈ xs, TmWF inputs b depth a .bool)
    : TmWF inputs b depth ((if want then andL xs else orL xs) depth) .bool := by
  have go (stop : Bool) (op : Op) (ho : NarySort op .bool)
      : TmWF inputs b depth
          ((if xs.contains (.bool stop) then pure (Tm.bool stop)
            else match xs.filter (· != Tm.bool (!stop)) with
              | [] => pure (Tm.bool (!stop))
              | [a] => pure a
              | ys => mk op ys.toArray .bool) depth) .bool := by
    split
    · exact .bool
    · have h' : ∀ a ∈ xs.filter (· != .bool (!stop)), TmWF inputs b depth a .bool :=
        fun a ha => h a (List.mem_filter.mp ha).1
      generalize xs.filter (· != Tm.bool (!stop)) = ys at h' ⊢
      cases ys with
      | nil => exact .bool
      | cons a ys =>
          cases ys with
          | nil => exact h' a (by simp)
          | cons z zs => exact wf_mk_nary ho h'
  cases want
  · exact go true .or .or
  · exact go false .and .and

theorem wf_andL {xs} (h : ∀ a ∈ xs, TmWF inputs b depth a .bool)
    : TmWF inputs b depth (andL xs depth) .bool :=
  wf_logic true h

theorem wf_orL {xs} (h : ∀ a ∈ xs, TmWF inputs b depth a .bool)
    : TmWF inputs b depth (orL xs depth) .bool :=
  wf_logic false h

theorem wf_implies {a c} (ha : TmWF inputs b depth a .bool)
    (hc : TmWF inputs b depth c .bool)
    : TmWF inputs b depth (impliesT a c depth) .bool := by
  apply wf_orL
  intro x hx
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
  rcases hx with rfl | rfl
  · exact wf_not ha
  · exact hc

theorem wf_le {a c} (ha : TmWF inputs b depth a .int) (hc : TmWF inputs b depth c .int)
    : TmWF inputs b depth (le a c depth) .bool := by
  unfold le
  split
  · exact .bool
  · cases a <;> cases c <;> first | exact .bool | exact .binary (s := .int) (by constructor) ha hc

theorem wf_lt {a c} (ha : TmWF inputs b depth a .int) (hc : TmWF inputs b depth c .int)
    : TmWF inputs b depth (lt a c depth) .bool :=
  wf_not (wf_le hc ha)

theorem wf_eq {a c s} (hs : s = .int ∨ s = .bool)
    (ha : TmWF inputs b depth a s) (hc : TmWF inputs b depth c s)
    : TmWF inputs b depth (eqT a c depth) .bool := by
  have hb : BinarySort .eq s .bool := by rcases hs with rfl | rfl <;> constructor
  cases a <;> cases c <;> first | exact .bool | exact .binary hb ha hc

theorem wf_eqK {a} (ha : TmWF inputs b depth a .int) (k : Int)
    : TmWF inputs b depth (eqK a k depth) .bool :=
  wf_eq (.inl rfl) ha .int

theorem wf_ne {a c s} (hs : s = .int ∨ s = .bool)
    (ha : TmWF inputs b depth a s) (hc : TmWF inputs b depth c s)
    : TmWF inputs b depth (neT a c depth) .bool :=
  wf_not (wf_eq hs ha hc)

theorem wf_ite {c a x s} (hc : TmWF inputs b depth c .bool)
    (ha : TmWF inputs b depth a s) (hx : TmWF inputs b depth x s)
    : TmWF inputs b depth (iteT c a x depth) s := by
  cases c with
  | int => exact hx
  | bool c => cases c <;> assumption
  | ref | app =>
      have hs := ha.sort_eq
      unfold iteT
      split
      · exact ha
      · rw [hs]
        exact .ite hc ha hx

theorem wf_addK {a} (ha : TmWF inputs b depth a .int) (k : Int)
    : TmWF inputs b depth (addK a k depth) .int := by
  unfold addK
  split
  · exact ha
  · cases a <;> first | exact .int | exact .binary (s := .int) (by constructor) ha .int

theorem wf_add {a c} (ha : TmWF inputs b depth a .int) (hc : TmWF inputs b depth c .int)
    : TmWF inputs b depth (addT a c depth) .int := by
  cases a <;> cases c <;> first | exact wf_addK ha _ | exact wf_addK hc _ |
    exact .binary (s := .int) (by constructor) ha hc

theorem wf_sub {a c} (ha : TmWF inputs b depth a .int) (hc : TmWF inputs b depth c .int)
    : TmWF inputs b depth (subT a c depth) .int := by
  unfold subT
  split
  · exact .int
  · cases a <;> cases c <;> first | exact wf_addK ha _ | exact .binary (s := .int) (by constructor) ha hc

theorem wf_min {a c} (ha : TmWF inputs b depth a .int) (hc : TmWF inputs b depth c .int)
    : TmWF inputs b depth (minT a c depth) .int := by
  unfold minT
  split
  · exact ha
  · cases a <;> cases c <;> first | exact .int | exact .binary (s := .int) (by constructor) ha hc

theorem wf_max {a c} (ha : TmWF inputs b depth a .int) (hc : TmWF inputs b depth c .int)
    : TmWF inputs b depth (maxT a c depth) .int := by
  unfold maxT
  split
  · exact ha
  · cases a <;> cases c <;> first | exact .int | exact .binary (s := .int) (by constructor) ha hc

theorem wf_double {a} (ha : TmWF inputs b depth a .int)
    : TmWF inputs b depth (doubleT a depth) .int := by
  cases a <;> first | exact .int | exact .double ha

theorem wf_select {a k s} (ha : TmWF inputs b depth a (.arr s))
    (hk : TmWF inputs b depth k .int)
    : TmWF inputs b depth (select a k depth) s := by
  change TmWF inputs b depth (Tm.make .select a.sort.elem #[a, k]) s
  rw [ha.sort_eq]
  exact .select ha hk

theorem wf_store {a k v s} (ha : TmWF inputs b depth a (.arr s))
    (hk : TmWF inputs b depth k .int) (hv : TmWF inputs b depth v s)
    : TmWF inputs b depth (store a k v depth) (.arr s) := by
  change TmWF inputs b depth (Tm.make .store a.sort #[a, k, v]) (.arr s)
  rw [ha.sort_eq]
  exact .store ha hk hv

theorem wf_lam {body : Tm → GM Tm} {s}
    (h
      : TmWF inputs (bind b depth .int) (depth + 1)
          (body (boundVar depth .int) (depth + 1)) s)
    : TmWF inputs b depth (lam s body depth) (.arr s) :=
  .lam h

theorem wf_scan {init step s} (hi : TmWF inputs b depth init s)
    (hs
      : TmWF inputs (bind (bind b depth .int) (depth + 1) s) (depth + 2)
          (step (boundVar depth .int) (boundVar (depth + 1) s) (depth + 2)) s)
    : TmWF inputs b depth (scan s init step depth) (.arr s) :=
  .scan hi hs

theorem wf_foldWith {kind lo hi cond val fallback v f s} (hk : FoldSort kind v f s)
    (hl : TmWF inputs b depth lo .int) (hh : TmWF inputs b depth hi .int)
    (hc
      : TmWF inputs (bind b depth .int) (depth + 1)
          (cond (boundVar depth .int) (depth + 1)) .bool)
    (hv
      : TmWF inputs (bind b depth .int) (depth + 1)
          (val (boundVar depth .int) (depth + 1)) v)
    (hf : TmWF inputs b depth fallback f)
    : TmWF inputs b depth (foldWith kind lo hi cond val fallback depth) s := by
  have hr : (if kind == .any || kind == .all then Srt.bool else fallback.sort) = s := by
    rw [hf.sort_eq]
    cases hk <;> rfl
  unfold foldWith
  rw [hr]
  exact .fold hk hl hh hc hv hf

theorem wf_foldAny {lo hi cond} (hl : TmWF inputs b depth lo .int)
    (hh : TmWF inputs b depth hi .int)
    (hc
      : TmWF inputs (bind b depth .int) (depth + 1)
          (cond (boundVar depth .int) (depth + 1)) .bool)
    : TmWF inputs b depth (foldAny lo hi cond depth) .bool :=
  wf_foldWith .any hl hh hc .bool .bool

theorem wf_foldAll {lo hi cond} (hl : TmWF inputs b depth lo .int)
    (hh : TmWF inputs b depth hi .int)
    (hc
      : TmWF inputs (bind b depth .int) (depth + 1)
          (cond (boundVar depth .int) (depth + 1)) .bool)
    : TmWF inputs b depth (foldAll lo hi cond depth) .bool :=
  wf_foldWith .all hl hh hc .bool .bool

theorem wf_foldFirst {lo hi cond val fallback s}
    (hl : TmWF inputs b depth lo .int) (hh : TmWF inputs b depth hi .int)
    (hc
      : TmWF inputs (bind b depth .int) (depth + 1)
          (cond (boundVar depth .int) (depth + 1)) .bool)
    (hv
      : TmWF inputs (bind b depth .int) (depth + 1)
          (val (boundVar depth .int) (depth + 1)) s)
    (hf : TmWF inputs b depth fallback s)
    : TmWF inputs b depth (foldFirst lo hi cond val fallback depth) s :=
  wf_foldWith .first hl hh hc hv hf

theorem wf_foldLast {lo hi cond val fallback s}
    (hl : TmWF inputs b depth lo .int) (hh : TmWF inputs b depth hi .int)
    (hc
      : TmWF inputs (bind b depth .int) (depth + 1)
          (cond (boundVar depth .int) (depth + 1)) .bool)
    (hv
      : TmWF inputs (bind b depth .int) (depth + 1)
          (val (boundVar depth .int) (depth + 1)) s)
    (hf : TmWF inputs b depth fallback s)
    : TmWF inputs b depth (foldLast lo hi cond val fallback depth) s :=
  wf_foldWith .last hl hh hc hv hf

theorem wf_foldSum {lo hi cond val fallback}
    (hl : TmWF inputs b depth lo .int) (hh : TmWF inputs b depth hi .int)
    (hc
      : TmWF inputs (bind b depth .int) (depth + 1)
          (cond (boundVar depth .int) (depth + 1)) .bool)
    (hv
      : TmWF inputs (bind b depth .int) (depth + 1)
          (val (boundVar depth .int) (depth + 1)) .int)
    (hf : TmWF inputs b depth fallback .int)
    : TmWF inputs b depth (foldSum lo hi cond val fallback depth) .int :=
  wf_foldWith .sum hl hh hc hv hf

theorem wf_foldMax {lo hi cond val fallback}
    (hl : TmWF inputs b depth lo .int) (hh : TmWF inputs b depth hi .int)
    (hc
      : TmWF inputs (bind b depth .int) (depth + 1)
          (cond (boundVar depth .int) (depth + 1)) .bool)
    (hv
      : TmWF inputs (bind b depth .int) (depth + 1)
          (val (boundVar depth .int) (depth + 1)) .int)
    (hf : TmWF inputs b depth fallback .int)
    : TmWF inputs b depth (foldMax lo hi cond val fallback depth) .int :=
  wf_foldWith .max hl hh hc hv hf

@[simp] theorem hasSort_int (i : Int) : (Value.int i).hasSort .int := trivial
@[simp] theorem hasSort_bool (x : Bool) : (Value.bool x).hasSort .bool := trivial

theorem hasSort_atIdx {v s} (h : Value.hasSort (.arr s) v) (i : Int)
    : (v.atIdx i).hasSort s := by
  cases v <;> first | exact h i | contradiction

theorem hasSort_zero (s : Srt) : (Value.zero s).hasSort s := by
  induction s with
  | bool | int => trivial
  | arr _ ih => exact fun _ => ih

theorem bool_neg_of_hasSort {v} (h : Value.hasSort .bool v) : v.neg = !v.b := by
  cases v <;> first | rfl | contradiction

abbrev HasSorts (e : Assignment) (b : SortEnv) (d : Nat) : Prop :=
  ∀ l s, l < d → b l = some s → (e l).hasSort s

abbrev Agree (e e' : Assignment) (b : SortEnv) (d : Nat) : Prop :=
  ∀ l s, l < d → b l = some s → e l = e' l

@[simp]
theorem assign_here (e : Assignment) (l : Nat) (v : Value) : assign e l v l = v := by
  simp [assign]

@[simp]
theorem assign_other (e : Assignment) (v : Value) {l k : Nat} (h : k ≠ l)
    : assign e l v k = e k := by simp [assign, h]

theorem HasSorts.bind {e : Assignment} {v r} (h : HasSorts e b depth)
    (hv : Value.hasSort r v)
    : HasSorts (assign e depth v) (bind b depth r) (depth + 1) := by
  intro l s hl hs
  by_cases he : l = depth
  · subst l
    simp only [bind_here, Option.some.injEq] at hs
    simpa [← hs]
  · simp only [bind_other _ _ he] at hs
    simpa [he] using h l s (by omega) hs

theorem Agree.bind {e e' : Assignment} (h : Agree e e' b depth) (r : Srt) (v : Value)
    : Agree (assign e depth v) (assign e' depth v) (bind b depth r) (depth + 1) := by
  intro l s hl hs
  by_cases he : l = depth
  · simp [he]
  · simp only [assign_other _ _ he]
    exact h l s (by omega) (by simpa [he] using hs)

private theorem foldValue_hasSort {kind s vs ds lo hi p f v} (hk : FoldSort kind vs ds s)
    (hf : ∀ i, Value.hasSort vs (f i)) (hv : Value.hasSort ds v)
    : (foldValue kind lo hi p f v).hasSort s := by
  have found (k : Option Int) (h : ds = vs) : ((k.map f).getD v).hasSort vs := by
    subst ds
    cases k <;> first | exact hf _ | exact hv
  cases hk <;> first | trivial | exact found _ rfl

private theorem scan_hasSort {f : Value → Nat → Value} {v s} {xs : List Nat}
    (hi : Value.hasSort s v) (hs : ∀ a i, Value.hasSort s a → Value.hasSort s (f a i))
    : (xs.foldl f v).hasSort s := by
  induction xs generalizing v with
  | nil => exact hi
  | cons x xs ih => exact ih (hs v x hi)

private theorem level_boundVar (l : Nat) (s : Srt) : (boundVar l s).level = l := by
  change (Int.ofNat l).toNat = l
  simp

theorem TmWF.eval_hasSort {t s} (h : TmWF inputs b depth t s)
    (hi : ∀ i s', inputs i = some s' → (σ i).hasSort s')
    (he : HasSorts e b depth)
    : (t.eval σ e).hasSort s := by
  induction h generalizing e with
  | int | bool | not | double => trivial
  | ref hr => exact hi _ _ hr
  | zero => exact hasSort_zero _
  | bound hl hs => rw [eval_boundVar]; exact he _ _ hl hs
  | binary hs _ _ _ _ => cases hs <;> trivial
  | nary hs _ _ => cases hs <;> trivial
  | ite _ _ _ _ h₁ h₂ =>
      change (if (Tm.eval _ _ _).b then Tm.eval _ _ _ else Tm.eval _ _ _).hasSort _
      split
      · exact h₁ _ he
      · exact h₂ _ he
  | select _ _ ha _ => exact hasSort_atIdx (ha _ he) _
  | store _ _ _ ha _ hv =>
      intro k
      change (if k = (Tm.eval _ _ _).i then Tm.eval _ _ _ else (Tm.eval _ _ _).atIdx k).hasSort _
      split
      · exact hv _ he
      · exact hasSort_atIdx (ha _ he) _
  | lam hb ih =>
      intro k
      dsimp only [Tm.make, Array.foldr, Tm.eval, interpret, Args.levels, Args.eval, level_boundVar]
      exact ih _ (he.bind (hasSort_int k))
  | scan _ _ h₁ h₂ =>
      intro k
      dsimp only [Tm.make, Array.foldr, Tm.eval, interpret, Args.levels, Args.eval, level_boundVar]
      apply scan_hasSort (h₁ _ he)
      intro a i ha
      exact h₂ _ ((he.bind (hasSort_int _)).bind ha)
  | fold hk _ _ _ _ _ _ _ _ hv hf =>
      dsimp only [Tm.make, Array.foldr, Tm.eval, interpret, Args.levels, Args.eval, level_boundVar]
      exact foldValue_hasSort hk (fun i => hv _ (he.bind (hasSort_int i))) (hf _ he)
  | weaken _ hd hb ih =>
      exact ih _ (fun l r hl hr => he l r (by omega) (hb l r hl hr))

theorem eval_type_sound {t s} (h : TmWF inputs b depth t s)
    (hi : ∀ i s', inputs i = some s' → (σ i).hasSort s')
    (he : ∀ l s', b l = some s' → (e l).hasSort s')
    : (t.eval σ e).hasSort s :=
  h.eval_hasSort σ e hi (fun l r _ => he l r)

theorem eval_congr_benv {t s} (h : TmWF inputs b depth t s) {e e' : Assignment}
    (he : Agree e e' b depth)
    : t.eval σ e = t.eval σ e' := by
  induction h generalizing e e' with
  | int | bool | ref | zero => rfl
  | bound hl hs => simpa only [eval_boundVar] using he _ _ hl hs
  | not _ ih => exact congrArg (fun v : Value => Value.bool v.neg) (ih he)
  | double _ ih => exact congrArg (fun v : Value => Value.int (2 * v.i)) (ih he)
  | @binary b d op x y s r hs _ _ hx hy =>
      cases hs <;> simp [Tm.make, Tm.eval, Args.eval, interpret, hx he, hy he]
  | @nary b d op r xs hs _ ih =>
      have hm : xs.map (fun x => x.eval σ e) = xs.map (fun x => x.eval σ e') :=
        List.map_congr_left (fun x hx => ih x hx he)
      cases hs <;> simp only [Tm.make, Tm.eval, List.foldr_toArray, eval_spine, interpret,
        List.all_map, List.any_map, List.countP_map, Function.comp_def]
      · simpa only [List.all_map, Function.comp_def] using congrArg (fun vs : List Value => Value.bool (vs.all Value.b)) hm
      · simpa only [List.any_map, Function.comp_def] using congrArg (fun vs : List Value => Value.bool (vs.any Value.b)) hm
      · simpa only [List.countP_map, Function.comp_def] using congrArg (fun vs : List Value => Value.int (vs.countP Value.b)) hm
  | @ite b d c x y s _ _ _ hc ha hb =>
      change (if (c.eval σ e).b then x.eval σ e else y.eval σ e) = _
      rw [hc he, ha he, hb he]; rfl
  | @store b d a k v s _ _ _ ha hk hv =>
      apply congrArg Value.arr; funext i
      change (if i = (k.eval σ e).i then v.eval σ e else (a.eval σ e).atIdx i) = _
      rw [ha he, hk he, hv he]; rfl
  | @select b d a k s _ _ ha hk =>
      change (a.eval σ e).atIdx (k.eval σ e).i = _
      rw [ha he, hk he]; rfl
  | lam _ ih =>
      apply congrArg Value.arr; funext k
      exact ih (he.bind .int (.int k))
  | @scan b d init step s _ _ hi hs =>
      apply congrArg Value.arr; funext k
      let next (env : Assignment) (a : Value) (i : Nat) :=
        step.eval σ (assign (assign env d (.int (i + 1 : Nat))) (d + 1) a)
      have hn : next e = next e' := funext fun a => funext fun i =>
        hs ((he.bind .int (.int (i + 1 : Nat))).bind _ a)
      change (List.range k.toNat).foldl (next e) (init.eval σ e) = _
      rw [hn, hi he]; rfl
  | @fold b d kind lo hi cond val fallback v f s hk _ _ _ _ _ hlo hhi hc hv hf =>
      let pred (env : Assignment) (i : Int) := (cond.eval σ (assign env d (.int i))).b
      let values (env : Assignment) (i : Int) := val.eval σ (assign env d (.int i))
      have hp : pred e = pred e' := funext fun i => congrArg Value.b (hc (he.bind .int (.int i)))
      have hval : values e = values e' := funext fun i => hv (he.bind .int (.int i))
      change foldValue kind (lo.eval σ e).i (hi.eval σ e).i (pred e) (values e) (fallback.eval σ e) = _
      rw [hlo he, hhi he, hf he, hp, hval]; rfl
  | weaken _ hd hb ih =>
      exact ih (fun l r hl hr => he l r (by omega) (hb l r hl hr))

theorem eval_assign_unused {t s} (h : TmWF inputs b depth t s) {l : Nat} (hl : depth ≤ l)
    (v : Value)
    : t.eval σ (assign e l v) = t.eval σ e :=
  eval_congr_benv σ h (fun k _ hk _ => assign_other _ _ (by omega))

/-! The count builder partitions constants from residual terms in one pass. -/

private def countStep (acc : Int × Array Tm) : Tm → Int × Array Tm
  | .bool true => (acc.1 + 1, acc.2)
  | .bool false => acc
  | t => (acc.1, acc.2.push t)

private theorem count_normal (bits : Array Tm)
    : countT bits d
      = let (n, ts) := bits.toList.foldl countStep (0, #[])
        if ts.isEmpty then .int n else addK (Tm.make .count .int ts) n d := by
  unfold countT
  let step (t : Tm) (a : Int × Array Tm) : GM (ForInStep (Int × Array Tm)) :=
    match t with
    | .bool true => pure (.yield (a.1 + 1, a.2))
    | .bool false => pure (.yield a)
    | t => pure (.yield (a.1, a.2.push t))
  have hs : step = fun t a => pure (.yield (countStep a t)) := by
    funext t a; cases t <;> first | rfl | rename_i b; cases b <;> rfl
  have loop : (forIn bits (0, #[]) step : GM _) = pure (bits.toList.foldl countStep (0, #[])) := by
    rw [hs, ← Array.forIn_toList]; exact List.forIn_pure_yield_eq_foldl _ _
  change ((forIn bits (0, #[]) step >>= _) d) = _
  rw [loop]
  generalize bits.toList.foldl countStep (0, #[]) = a
  rcases a with ⟨n, ts⟩
  by_cases h : ts.isEmpty <;> simp [h, mk, ReaderT.bind, Bind.bind, Pure.pure, ReaderT.pure]

private theorem count_invariant (xs : List Tm) (a : Int × Array Tm)
    : let result := xs.foldl countStep a
      result.1 + (result.2.toList.countP (fun t => (t.eval σ e).b) : Nat)
      = a.1
        + (a.2.toList.countP (fun t => (t.eval σ e).b) : Nat)
        + (xs.countP (fun t => (t.eval σ e).b) : Nat) := by
  induction xs generalizing a with
  | nil => simp
  | cons x xs ih =>
      simp only [List.foldl_cons] at *
      rw [ih]
      cases x <;> simp [countStep, List.countP_cons, Value.b] <;> first | omega | split <;> simp_all <;> omega

@[simp]
theorem eval_count (bits : Array Tm)
    : ((countT bits d).eval σ e).i = bits.toList.countP (fun t => (t.eval σ e).b) := by
  have h := count_invariant σ e bits.toList (0, #[])
  rw [count_normal]
  generalize bits.toList.foldl countStep (0, #[]) = a at h ⊢
  rcases a with ⟨n, ts⟩
  simp only [List.countP_nil, Int.natCast_zero, Int.add_zero, Int.zero_add] at h
  by_cases ht : ts.isEmpty
  · have := Array.isEmpty_iff.mp ht; subst ts; simpa using h
  · simp only [ht, Bool.false_eq_true, ite_false, eval_addK]
    change ((ts.foldr Args.cons .nil).eval σ).countP _ + n = _
    rw [← Array.foldr_toList, eval_spine, List.countP_map]
    exact (Int.add_comm ..).trans h

private theorem count_members (xs : List Tm) (a : Int × Array Tm) {p : Tm → Prop}
    (ha : ∀ t ∈ a.2, p t) (hx : ∀ t ∈ xs, p t)
    : ∀ t ∈ (xs.foldl countStep a).2, p t := by
  induction xs generalizing a with
  | nil => exact ha
  | cons t xs ih =>
      apply ih <;> simp only [List.mem_cons] at hx
      · cases t <;> first | rename_i b; cases b <;> exact ha | simp [countStep, Array.mem_push]; grind
      · exact fun t ht => hx t (.inr ht)

theorem wf_count {bits : Array Tm} (h : ∀ t ∈ bits, TmWF inputs b depth t .bool)
    : TmWF inputs b depth (countT bits depth) .int := by
  have hm := count_members bits.toList (0, #[]) (p := fun t => TmWF inputs b depth t .bool)
    (by simp) (by simpa using h)
  rw [count_normal]
  generalize bits.toList.foldl countStep (0, #[]) = a at hm ⊢
  rcases a with ⟨n, ts⟩
  dsimp only
  split
  · exact .int
  · apply wf_addK
    simpa only [Array.toArray_toList] using (TmWF.nary (xs := ts.toList) .count (by simpa using hm))

@[simp]
theorem eval_make (op : Op) (s : Srt) (ts : Array Tm)
    : (Tm.make op s ts).eval σ e
      = interpret op s (ts.foldr Args.cons .nil).levels (ts.toList.map (Tm.eval σ))
          e := by
  change interpret op s _ ((ts.foldr Args.cons .nil).eval σ) e = _
  rw [← Array.foldr_toList, eval_spine]

theorem eval_addK_int {t : Tm} {x : Int} (ht : t.eval σ e = .int x) (k : Int)
    : (addK t k d).eval σ e = .int (x + k) := by
  by_cases hk : k = 0
  · simp [addK, hk, ht]
  · cases t with
    | int v => have hv : v = x := Value.int.inj ht; simp [addK, hk, hv]
    | bool => contradiction
    | ref | app =>
        simp only [addK, beq_iff_eq, hk, ite_false, eval_mkAdd, ht, eval_int, int_i]

theorem eval_add_int {a b : Tm} {x y : Int} (ha : a.eval σ e = .int x)
    (hb : b.eval σ e = .int y)
    : (addT a b d).eval σ e = .int (x + y) := by
  cases a with
  | int n =>
      have hn : n = x := Value.int.inj ha
      simp only [addT, eval_addK_int σ e d hb, hn, Int.add_comm y x]
  | bool => contradiction
  | ref | app =>
      cases b with
      | int n =>
          have hn : n = y := Value.int.inj hb; simp only [addT, eval_addK_int σ e d ha, hn]
      | bool => contradiction
      | ref | app => simp only [addT, eval_mkAdd, ha, hb, int_i]

/-- Constant folding may return a singleton operand unchanged. If all operands are
Boolean values, the full result (not merely its projection) is Boolean as well. -/
theorem eval_and_bool (xs : List Tm) (hs : ∀ t ∈ xs, (t.eval σ e).hasSort .bool)
    : (andL xs d).eval σ e = .bool (xs.all fun t => (t.eval σ e).b) := by
  rw [← eval_and σ e d]
  have sorted : ((andL xs d).eval σ e).hasSort .bool := by
    unfold andL; split
    · trivial
    · generalize hf : xs.filter (· != Tm.bool true) = ys
      cases ys with
      | nil => trivial
      | cons a rest =>
          cases rest with
          | nil => exact hs a ((List.mem_filter.mp (by rw [hf]; simp)).1)
          | cons b rest => rw [eval_mkAnd]; trivial
  cases h : (andL xs d).eval σ e <;> first | rfl | simp [h, Value.hasSort] at sorted

theorem eval_or_bool (xs : List Tm) (hs : ∀ t ∈ xs, (t.eval σ e).hasSort .bool)
    : (orL xs d).eval σ e = .bool (xs.any fun t => (t.eval σ e).b) := by
  rw [← eval_or σ e d]
  have sorted : ((orL xs d).eval σ e).hasSort .bool := by
    unfold orL; split
    · trivial
    · generalize hf : xs.filter (· != Tm.bool false) = ys
      cases ys with
      | nil => trivial
      | cons a rest =>
          cases rest with
          | nil => exact hs a ((List.mem_filter.mp (by rw [hf]; simp)).1)
          | cons b rest => rw [eval_mkOr]; trivial
  cases h : (orL xs d).eval σ e <;> first | rfl | simp [h, Value.hasSort] at sorted

/-! ## Canonical memo keys and program input declarations -/

def CanonicalRoot : Tm → Prop
  | .app h op s args => h = Reify.calcDigest op s args
  | _ => True

private theorem canonical_make (op : Op) (s : Srt) (ts : Array Tm)
    : CanonicalRoot (.make op s ts) := by
  rw [Reify.make_canonical]; rfl

theorem TmWF.canonical {t s} (h : TmWF inputs b depth t s) : CanonicalRoot t := by
  induction h <;> first | apply canonical_make | assumption | trivial

theorem TmWF.digest {key op s args r} (h : TmWF inputs b depth (.app key op s args) r)
    : key = Reify.calcDigest op s args :=
  h.canonical

/-- Weakening does not rename a previously constructed binder. Its marker is always
canonical at its construction level; each free reference must still be live here. -/
theorem TmWF.bvar_live {key s args r} (h : TmWF inputs b depth (.app key .bvar s args) r)
    : ∃ k < depth, b k = some s ∧ Tm.app key .bvar s args = boundVar k s := by
  suffices raw : ∀ {t s}, TmWF inputs b depth t s → ∀ {key args}, t = .app key .bvar s args →
      ∃ k < depth, b k = some s ∧ t = boundVar k s by
    have hs : s = r := h.sort_eq; subst r; exact raw h rfl
  clear h; intro t s ht; induction ht with
  | int | bool | ref | zero | not | ite | double | select | store | lam | scan | fold =>
      intro _ _ he; simp [Tm.make] at he
  | bound hl hs => intros; exact ⟨_, hl, hs, rfl⟩
  | binary hs | nary hs => cases hs <;> intro _ _ he <;> simp [Tm.make] at he
  | weaken _ hd hb ih =>
      intro key args eq; obtain ⟨k, hk, hs, ht⟩ := ih eq
      exact ⟨k, Nat.lt_of_lt_of_le hk hd, hb _ _ hk hs, ht⟩

@[simp]
theorem eval_mk (op : Op) (s : Srt) (ts : Array Tm)
    : (mk op ts s d).eval σ e
      = interpret op s (ts.foldr Args.cons .nil).levels (ts.toList.map (Tm.eval σ)) e :=
  eval_make ..

@[simp] theorem srtOf_eq (t : Tm) : srtOf t d = t.sort := rfl

def inputSorts (p : Program) (i : Nat) : Option Srt := p.inputs[i]?.map Prod.snd

@[simp]
theorem input_run (p : Program) (op : Op) (s : Srt)
    : input op s p d = (.ref p.inputs.size s, {p with inputs := p.inputs.push (op,s)}) :=
  rfl

@[simp]
theorem eval_input (p : Program) (op : Op) (s : Srt)
    : ((input op s p d).1).eval σ e = σ p.inputs.size :=
  rfl

theorem wf_input (p : Program) (op : Op) (s : Srt)
    : TmWF (inputSorts (input op s p d).2) b depth (input op s p d).1 s := by
  apply TmWF.ref; simp [inputSorts]

theorem wf_input_extends (p : Program) (op : Op) (s : Srt) {t r}
    (h : TmWF (inputSorts p) b depth t r)
    : TmWF (inputSorts (input op s p d).2) b depth t r := by
  apply h.monoInputs; intro i r hr
  cases he : p.inputs[i]? with
  | none => simp [inputSorts, he] at hr
  | some v =>
      have hi : i < p.inputs.size := by
        by_cases h : i < p.inputs.size; exact h; simp [getElem?_neg p.inputs i h] at he
      simpa [inputSorts, Array.getElem?_push, hi, Nat.ne_of_lt hi] using hr

theorem wf_declare (p : Program) (flag : Bool) (lo hi : Option Int)
    : TmWF (inputSorts (declare flag lo hi p d).2) b depth (declare flag lo hi p d).1
        (if flag then .bool else .int) := by
  cases flag <;> apply wf_input

theorem wf_declareBool (p : Program)
    : TmWF (inputSorts (declareBool p d).2) b depth (declareBool p d).1 .bool :=
  wf_input ..

theorem wf_declareNat (p : Program)
    : TmWF (inputSorts (declareNat p d).2) b depth (declareNat p d).1 .int :=
  wf_input ..

theorem wf_declareArr (p : Program) (s : Srt) (lo hi : Option Int)
    : TmWF (inputSorts (declareArr s lo hi p d).2) b depth (declareArr s lo hi p d).1 s :=
  wf_input ..

def CmdWF (ins : SortEnv) : Command → Prop
  | .instr _ => True
  | .require t _ => TmWF ins (fun _ => none) 0 t .bool

def ProgramWF (p : Program) := ∀ cmd ∈ p.cmds, CmdWF (inputSorts p) cmd

theorem wf_setInstruction {p : Program} (hp : ProgramWF p) (i : Nat)
    : ProgramWF (setInstruction i p d).2 := by
  intro cmd hc; rcases Array.mem_push.mp hc with hm | rfl; exact hp _ hm; trivial

theorem wf_falsify {p : Program} (hp : ProgramWF p) (why : String)
    : ProgramWF (falsify why p d).2 := by
  change ProgramWF (if p.falsified.isSome then p else _)
  split; exact hp; intro cmd hc; rcases Array.mem_push.mp hc with hm | rfl; exact hp _ hm; exact TmWF.bool

theorem wf_require {p : Program} (hp : ProgramWF p) {t : Tm}
    (ht : TmWF (inputSorts p) (fun _ => none) 0 t .bool) (why : String)
    : ProgramWF (require t why p d).2 := by
  unfold require; split; exact hp; split; exact wf_falsify d hp why
  intro cmd hc; rcases Array.mem_push.mp hc with hm | rfl; exact hp _ hm; exact ht

/-- The unchecked raw builder is safe for ordinary operators precisely with the
lowerer's scalar/array signature. Binder operators have the separate rules above. -/
theorem wf_mk {op s} (ts : Array Tm) (sig : Reify.Signature op s (ts.toList.map Tm.sort))
    (children : ∀ t ∈ ts, TmWF inputs b depth t t.sort)
    : TmWF inputs b depth (mk op ts s depth) s := by
  rcases ts with ⟨xs⟩
  have args {t} (ht : t ∈ xs) {r} (hs : t.sort = r) : TmWF inputs b depth t r := hs ▸ children t (by simpa using ht)
  have one {s₁} (h : xs.map Tm.sort = [s₁]) : ∃ t, xs = [t] ∧ TmWF inputs b depth t s₁ := by
    obtain ⟨t, ht, hs⟩ := List.map_eq_singleton_iff.mp h
    exact ⟨t,ht,args (by simp [ht]) hs⟩
  have two {s₁ s₂} (h : xs.map Tm.sort = [s₁,s₂]) : ∃ t u, xs = [t,u] ∧ TmWF inputs b depth t s₁ ∧ TmWF inputs b depth u s₂ := by
    obtain ⟨t,rest, ht,hs,h⟩ := List.map_eq_cons_iff.mp h
    obtain ⟨u,hr,hu⟩ := List.map_eq_singleton_iff.mp h
    exact ⟨t,u,by simp [ht,hr],args (by simp [ht,hr]) hs,args (by simp [ht,hr]) hu⟩
  have three {s₁ s₂ s₃} (h : xs.map Tm.sort = [s₁,s₂,s₃]) : ∃ t u v, xs = [t,u,v] ∧ TmWF inputs b depth t s₁ ∧ TmWF inputs b depth u s₂ ∧ TmWF inputs b depth v s₃ := by
    obtain ⟨t,rest,ht,hs,h⟩ := List.map_eq_cons_iff.mp h
    obtain ⟨u,tail,hu,hs',h⟩ := List.map_eq_cons_iff.mp h
    obtain ⟨v,hv,hs''⟩ := List.map_eq_singleton_iff.mp h
    exact ⟨t,u,v,by simp [ht,hu,hv],args (by simp [ht,hu,hv]) hs,args (by simp [ht,hu,hv]) hs',args (by simp [ht,hu,hv]) hs''⟩
  cases op with
  | var | arrVar | bvar | lam | scan | fold => contradiction
  | zero r => obtain ⟨rfl,h⟩ := sig; obtain rfl := List.map_eq_nil_iff.mp h; exact .zero
  | not | mul2 =>
      obtain ⟨rfl,h⟩ := sig; obtain ⟨_,rfl,ht⟩ := one h; first | exact .not ht | exact .double ht
  | ite => obtain ⟨_,_,_,rfl,h₁,h₂,h₃⟩ := three sig; exact .ite h₁ h₂ h₃
  | store =>
      obtain ⟨_,rfl,h⟩ := sig; obtain ⟨_,_,_,rfl,h₁,h₂,h₃⟩ := three h; exact .store h₁ h₂ h₃
  | select => obtain ⟨_,_,rfl,h₁,h₂⟩ := two sig; exact .select h₁ h₂
  | eq =>
      obtain ⟨rfl,h | h⟩ := sig <;> obtain ⟨_,_,rfl,h₁,h₂⟩ := two h <;> exact .binary (by constructor) h₁ h₂
  | le | add | sub | min | max =>
      obtain ⟨rfl,h⟩ := sig; obtain ⟨_,_,rfl,h₁,h₂⟩ := two h; exact .binary
        (by constructor) h₁ h₂
  | and | or | count =>
      obtain ⟨rfl,h⟩ := sig; exact .nary (by constructor)
        (fun t ht => args ht (h _ (List.mem_map_of_mem ht)))

end Consensus.MidTrace.Proofs.PureAst
