module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

import all Init.Control.State
import all Consensus.Proofs.Direct

public import MidTrace.Proofs.PureLists

import all MidTrace.Proofs.PureLists

@[expose] public section

namespace Consensus.MidTrace.Proofs.PureNode

open Gen PureAst PureLists

/-- Every field, including the two peer maps and both vote sets. -/
theorem becomeAware_correct (σ e : Assignment) (d : Nat)
    (n : Nat) (s : SNode) (term : Tm) (old new : Nat)
    (hs : s.ct.eval σ e = .int old) (ht : term.eval σ e = .int new)
    : decodeNode σ e n (Gen.becomeAwareOfNewTerm s term d)
      = Model.Node.becomeAwareOfNewTerm (decodeNode σ e n s) new := by
  have vf : (iteT (eqT s.ct term d) s.vf (.int (-1)) d).eval σ e =
      (if old = new then s.vf.eval σ e else .int (-1)) := by
    rw [eval_ite, eval_eq, hs, ht]
    simp [Value.eqScalar, Value.b]
    by_cases h : old = new
    · simp [h]
    · have h' : (old : Int) ≠ new := by omega
      simp [h, h']
  change decodeNode σ e n
    { s with role := .int ROLE_FOLLOWER, ct := term, nf := .bool true,
             vf := iteT (eqT s.ct term d) s.vf (.int (-1)) d, pk := .bool false,
             votes := SSet.empty s.votes.size, pv := SSet.empty s.pv.size } = _
  by_cases h : old = new <;>
    simp [decodeNode, num, Model.Node.becomeAwareOfNewTerm, decode_empty, vf, hs, ht, h, Value.b,
      decodeOpt, ROLE_FOLLOWER, decodeRole]

variable {I B : SortEnv} {d n : Nat} {σ e : Assignment}

private theorem value_int {v : Value} (h : v.hasSort .int) : v = .int v.i := by
  cases v <;> first | rfl | contradiction

theorem decodeLog_length (l : SList)
    : (decodeLog σ e n l).length = (num σ e l.len).toNat := by simp [decodeLog]

private theorem width_term (n : Nat) : E_TERM < (Ctx.entrySrts ⟨n⟩).size := by
  simp [E_TERM, Ctx.entrySrts]; omega

private theorem width_sig (n : Nat) : E_SIG < (Ctx.entrySrts ⟨n⟩).size := by
  simp [E_SIG, Ctx.entrySrts]; omega

private theorem sort_term (n : Nat) : (Ctx.entrySrts ⟨n⟩)[E_TERM]! = .int := by
  rw [getElem!_pos (Ctx.entrySrts ⟨n⟩) E_TERM (width_term n)]
  simp [Ctx.entrySrts, E_TERM]

private theorem sort_sig (n : Nat) : (Ctx.entrySrts ⟨n⟩)[E_SIG]! = .bool := by
  rw [getElem!_pos (Ctx.entrySrts ⟨n⟩) E_SIG (width_sig n)]
  simp [Ctx.entrySrts, E_SIG]

private theorem wf_inLog {l : SList} {k : Tm} (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    (hk : TmWF I B d k .int)
    : TmWF I B d (andL [le (.int 1) k d, le k l.len d] d) .bool := by
  apply wf_andL
  intro t ht
  rcases List.mem_cons.mp ht with rfl | ht
  · exact wf_le .int hk
  · simp only [List.mem_singleton] at ht; subst t; exact wf_le hk hl.len

theorem wf_termAt {l : SList} {k : Tm} (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    (hk : TmWF I B d k .int)
    : TmWF I B d (Gen.termAt l k d) .int := by
  apply wf_ite (wf_inLog hl hk) _ .int
  simpa only [sort_term] using wf_getF hl (wf_addK hk (-1)) (width_term n)

theorem wf_isSignatureAt {l : SList} {k : Tm} (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    (hk : TmWF I B d k .int)
    : TmWF I B d (Gen.isSignatureAt l k d) .bool := by
  apply wf_andL
  intro t ht
  simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
  rcases ht with rfl | rfl | rfl
  · exact wf_le .int hk
  · exact wf_le hk hl.len
  · simpa only [sort_sig] using wf_getF hl (wf_addK hk (-1)) (width_sig n)

private theorem get_ofFn {α : Type} [Inhabited α] {m j : Nat} {f : Fin m → α} (h : j < m)
    : (Array.ofFn f)[j]! = f ⟨j,h⟩ := by simp [getElem!_pos, h]

private theorem field_term (x : Model.Node.Entry) (n : Nat)
    : (entryFields n x)[E_TERM]! = .int x.term := by
  simp (disch := omega) [entryFields, E_TERM, E_RC_START, E_CFG_START, get_ofFn]

private theorem field_sig (x : Model.Node.Entry) (n : Nat)
    : (entryFields n x)[E_SIG]! = .bool x.content.isSignature := by
  simp (disch := omega) [entryFields, E_TERM, E_SIG, E_RC_START, E_CFG_START, get_ofFn]

private theorem cell_at {l : SList} (h : LogEnc I B d σ e n l) {i f : Nat}
    (hi : i < (decodeLog σ e n l).length) (hf : f < (Ctx.entrySrts ⟨n⟩).size)
    : cell σ e l f i = (entryFields n (decodeLog σ e n l)[i])[f]! := by
  rw [← rowAt_field σ e l _ (h.wf.width ▸ hf)]
  have hm := h.masked i (by simpa [decodeLog_length] using hi)
  simpa [decodeLog] using congrArg (fun r : Array Value => r[f]!) hm

theorem termAt_spec {l : SList} {k : Tm} {i : Nat} (hl : LogEnc I B d σ e n l)
    (hi : num σ e k = i)
    : (Gen.termAt l k d).eval σ e = .int (Model.Node.termAt (decodeLog σ e n l) i) := by
  have len : num σ e l.len = (decodeLog σ e n l).length := by
    simp [decodeLog_length, Int.toNat_of_nonneg hl.length.2]
  change (iteT (andL [le (.int 1) k d, le k l.len d] d)
    (l.getF (addK k (-1) d) E_TERM d) (.int 0) d).eval σ e = _
  rw [eval_ite, eval_and]
  simp only [List.all_cons, List.all_nil, Bool.and_true, eval_le,
    eval_int, int_i, Value.b, eval_getF, num, eval_addK]
  change (if decide (1 ≤ num σ e k) && decide (num σ e k ≤ num σ e l.len) then
    cell σ e l E_TERM (num σ e k + -1) else .int 0) = _
  rw [hi, len]
  cases i with
  | zero => simp [Model.Node.termAt, Model.Node.entryAt?]
  | succ i =>
      by_cases h : i < (decodeLog σ e n l).length
      · have h' : (i : Int) + 1 ≤ (decodeLog σ e n l).length := by omega
        simp [h', show (1 : Int) ≤ (i : Int) + 1 by omega, List.getElem?_eq_getElem h,
          show (i : Int) + 1 + -1 = i by omega, cell_at hl h (width_term n), field_term, Model.Node.termAt,
          Model.Node.entryAt?]
      · have h' : ¬ (i : Int) + 1 ≤ (decodeLog σ e n l).length := by omega
        simp [h', List.getElem?_eq_none (by omega : (decodeLog σ e n l).length ≤ i),
          Model.Node.termAt, Model.Node.entryAt?]

theorem isSignatureAt_spec {l : SList} {k : Tm} {i : Nat} (hl : LogEnc I B d σ e n l)
    (hi : num σ e k = i)
    : ((Gen.isSignatureAt l k d).eval σ e).b
      = Model.Node.isSignatureAt (decodeLog σ e n l) i := by
  rw [signature_at, hi]
  have len : num σ e l.len = (decodeLog σ e n l).length := by
    simp [decodeLog_length, Int.toNat_of_nonneg hl.length.2]
  rw [len]
  cases i with
  | zero => simp [Model.Node.isSignatureAt, Model.Node.entryAt?]
  | succ i =>
      by_cases h : i < (decodeLog σ e n l).length
      · have h' : (i : Int) + 1 ≤ (decodeLog σ e n l).length := by omega
        simp [h', show (1 : Int) ≤ (i : Int) + 1 by omega, List.getElem?_eq_getElem h,
          cell_at hl h (width_sig n), field_sig, Model.Node.isSignatureAt,
          Model.Node.entryAt?, Value.b]
      · have h' : ¬ (i : Int) + 1 ≤ (decodeLog σ e n l).length := by omega
        simp [h', List.getElem?_eq_none (by omega : (decodeLog σ e n l).length ≤ i),
          Model.Node.isSignatureAt, Model.Node.entryAt?]

private theorem snoc_induction {α : Type} {P : List α → Prop} (nil : P [])
    (snoc : ∀ xs x, P xs → P (xs ++ [x])) (xs : List α)
    : P xs := by
  rw [← List.reverse_reverse xs]
  generalize xs.reverse = ys
  induction ys with
  | nil => exact nil
  | cons y ys ih => simpa using snoc ys.reverse y ih

theorem wf_entryRecord {t : Tm} (ht : TmWF I B d t .int)
    (content : Model.Node.EntryContent)
    : FieldsWF I B d (Ctx.entrySrts ⟨n⟩) (entryRecord ⟨n⟩ t content) := by
  have bits (set : CCF.Finset Nat) :
      FieldsWF I B d (Array.replicate n .bool) (Ctx.bitsOf ⟨n⟩ set) := by
    constructor
    · simp [Ctx.bitsOf, Ctx.nodes]
    · intro i hi; have h : i < n := by simpa using hi
      simp [Ctx.bitsOf, Ctx.nodes, getElem!_pos, h]; exact .bool
  have base (x y : Bool) (z : Int) :
      FieldsWF I B d #[.int,.bool,.int,.bool] #[t,.bool x,.int z,.bool y] := by
    refine ⟨rfl, fun i hi => ?_⟩
    change i < 4 at hi
    have : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by omega
    rcases this with rfl | rfl | rfl | rfl <;> first | exact ht | exact .bool | exact .int
  have sorts : Ctx.entrySrts ⟨n⟩ = (#[.int,.bool,.int,.bool] ++ Array.replicate n .bool) ++ Array.replicate n .bool := by
    apply Array.toList_inj.mp
    simp [Ctx.entrySrts]; omega
  rw [sorts]
  exact ((base ..).append (bits _)).append (bits _)

private theorem literal_snoc (xs : List Model.Node.Entry) (x : Model.Node.Entry)
    : literalLog ⟨n⟩ (xs ++ [x]) d
      = (literalLog ⟨n⟩ xs d).push (entryRecord ⟨n⟩ (.int x.term) x.content) d := by
  simp [literalLog]

private theorem literal_offset (xs : List Model.Node.Entry)
    : (literalLog ⟨n⟩ xs d).off = .int 0 := by
  induction xs using snoc_induction with
  | nil => rfl
  | snoc xs x ih => rw [literal_snoc]; exact ih

theorem wf_literalLog (xs : List Model.Node.Entry)
    : ListWF I B d (Ctx.entrySrts ⟨n⟩) (literalLog ⟨n⟩ xs d) := by
  induction xs using snoc_induction with
  | nil =>
      simpa [literalLog, zeroEntries] using (wf_emptyList (I := I) (B := B) (D := d) (Ctx.entrySrts ⟨n⟩))
  | snoc xs x ih => rw [literal_snoc]; exact wf_push ih (wf_entryRecord .int _)

private theorem literal_columns (xs : List Model.Node.Entry) {f : Nat}
    (hf : f < (Ctx.entrySrts ⟨n⟩).size)
    : Represents σ e (literalLog ⟨n⟩ xs d) f (xs.map fun x => (entryFields n x)[f]!) := by
  induction xs using snoc_induction with
  | nil => exact ⟨rfl, by simp⟩
  | snoc xs x ih =>
      rw [literal_snoc]
      have hw :=
        (wf_literalLog (I := fun _ => none) (B := fun _ => none) (d := d) (n := n)
          xs).width
      have hr :=
        (wf_entryRecord (I := fun _ => none) (B := fun _ => none) (d := d) (n := n)
          (.int (x := (x.term : Int))) x.content).width
      have col := pushIf_represents σ e d ih (.bool true) _ (hw ▸ hf) (hr ▸ hf)
      have read :=
        congrArg (fun r : Array Value => r[f]!)
          (eval_entryRecord σ e n x (.int x.term) rfl)
      simpa [SList.push, Value.b, ← read] using col

theorem literalLog_spec (xs : List Model.Node.Entry) (bounded : ∀ x ∈ xs, EntryWithin n x)
    : let l := literalLog ⟨n⟩ xs d
      decodeLog σ e n l = xs
      ∧ LogEnc I B d σ e n l
      ∧ ListWF I B d (Ctx.entrySrts ⟨n⟩) l := by
  let l := literalLog ⟨n⟩ xs d
  have wf := wf_literalLog (I := I) (B := B) (d := d) (n := n) xs
  have closed := wf_literalLog (I := fun _ => none) (B := fun _ => none) (d := d) (n := n) xs
  have sorted {t s} (w : TmWF (fun _ => none) (fun _ => none) d t s) :=
    w.eval_hasSort σ e (by simp) (by intro i s hi hs; contradiction)
  have len : num σ e l.len = xs.length := by simpa [l] using (literal_columns (σ := σ) (e := e) (d := d) xs (width_term n)).1
  have off : l.off = .int 0 := literal_offset xs
  have row (i : Nat) (hi : i < xs.length) : rowAt σ e l i = entryFields n xs[i] := by
    apply Array.ext
    · simp [l, wf.width, entryFields, Ctx.entrySrts, E_RC_START, E_CFG_START]; omega
    · intro f ha hb
      have hf : f < (Ctx.entrySrts ⟨n⟩).size := by simpa [l, wf.width] using ha
      rw [← getElem!_pos _ f ha, rowAt_field σ e _ _ (wf.width ▸ hf)]
      have col := (literal_columns (σ := σ) (e := e) (d := d) xs hf).2 i (by simpa using hi)
      rw [List.getElem_map] at col
      simpa [getElem!_pos, hb] using col
  change decodeLog σ e n l = xs ∧ LogEnc I B d σ e n l ∧ _
  refine ⟨
    ?_,
    ⟨
      wf,
      ⟨sorted closed.off, by simp [off, num]⟩,
      ⟨sorted closed.len, by rw [len]; omega⟩,
      fun f hf => sorted (closed.array hf),
      ?_
    ⟩,
    wf
  ⟩
  · apply List.ext_getElem
    · simp [decodeLog_length, len]
    · intro i _ hi
      simp [decodeLog, row i hi, decodeEntry_entryFields n _ (bounded _ (List.getElem_mem ..))]
  · intro i hi
    have h : i < xs.length := by simpa [len] using hi
    rw [row i h]
    exact entryFields_masked (bounded _ (List.getElem_mem ..))

private theorem enc_int (v : Int) : TermEnc I B d σ e .int (.int v) := ⟨.int,trivial⟩

private theorem enc_bool (v : Bool) : TermEnc I B d σ e .bool (.bool v) := ⟨.bool,trivial⟩

private theorem enc_ite {c a x : Tm} {s : Srt} (hc : TmWF I B d c .bool)
    (ha : TermEnc I B d σ e s a) (hx : TermEnc I B d σ e s x)
    : TermEnc I B d σ e s (iteT c a x d) := by
  refine ⟨wf_ite hc ha.wf hx.wf, ?_⟩
  rw [eval_ite]; split <;> first | exact ha.sorted | exact hx.sorted

theorem becomeAware_enc {s : SNode} {term : Tm} {limit : Nat}
    (hs : NodeEnc I B d σ e n limit s) (ht : TermEnc I B d σ e .int term)
    (hn : 0 ≤ num σ e term)
    : NodeEnc I B d σ e n limit (Gen.becomeAwareOfNewTerm s term d) := by
  let c := eqT s.ct term d
  have hc : TmWF I B d c .bool := wf_eq (.inl rfl) (hs.integers _ (by simp)).wf ht.wf
  let vf := iteT c s.vf (.int (-1)) d
  have hv : TermEnc I B d σ e .int vf := enc_ite hc (hs.integers _ (by simp)) (enc_int _)
  have empty (xs : SSet) (hm : xs ∈ [s.votes,s.pv]) :
      VecEnc I B d σ e n .bool (SSet.empty xs.size) := by
    have w := (hs.votes _ hm).1
    refine ⟨by simp [SSet.empty, w], ?_⟩
    intro t h
    have eq : t = .bool false := (Array.mem_replicate.mp h).2
    subst t; exact enc_bool _
  change NodeEnc I B d σ e n limit
    { s with role := .int ROLE_FOLLOWER, ct := term, nf := .bool true, vf := vf, pk := .bool false,
             votes := SSet.empty s.votes.size, pv := SSet.empty s.pv.size }
  refine ⟨
    hs.log,
    ?_,
    ?_,
    hs.peers,
    ?_,
    by change (0 : Int) ≤ 1 ∧ 1 ≤ 4; decide,
    ⟨hn,hs.naturals.2⟩,
    ?_,
    hs.retired,
    hs.indices,
    hs.sentBound,
    hs.matchBound
  ⟩
  · intro t h
    simp only [List.mem_cons, List.not_mem_nil, or_false] at h
    rcases h with rfl | rfl | rfl | rfl | rfl <;> first | exact enc_int _ | exact ht | exact hv | exact hs.integers _ (by simp)
  · intro t h
    simp only [List.mem_cons, List.not_mem_nil, or_false] at h
    rcases h with rfl | rfl <;> exact enc_bool _
  · intro xs h
    simp only [List.mem_cons, List.not_mem_nil, or_false] at h
    rcases h with rfl | rfl <;> exact empty _ (by simp)
  · change -1 ≤ num σ e vf ∧ num σ e vf < n
    simp only [vf, num, eval_ite]
    split
    · exact hs.votedFor
    · simp; omega

abbrev MsgWF (I B : SortEnv) (d n : Nat) (m : SMsg) :=
  FieldsWF I B d (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) m

/-- Failure disables the step and discards its outputs, as in the recording host.
    The output bound can exceed the input bound when a step appends to the log. -/
structure StepSimulates (I B : SortEnv) (d : Nat) (σ e : Assignment) (n limit : Nat)
    (symbolic : EM SNode) (concrete : Model.Node.NodeEffect Model.Node.NodeState)
    : Prop where
  guardExact : (((symbolic {} d).2.ok.eval σ e).b) = (concrete {}).isSome
  success
    : ∀ s out,
        concrete {} = some (s,out)
        → NodeStateEqOn n (decodeNode σ e n (symbolic {} d).1) s
          ∧ decodeSends σ e n (symbolic {} d).2.sends
            = out.outgoing.map (fun env => (env.target,env.payload))
  stateEnc : NodeEnc I B d σ e n limit (symbolic {} d).1
  effectsWF
    : EffWF I B d (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) (symbolic {} d).2
  messages : ∀ pc dst m, (pc,dst,m) ∈ (symbolic {} d).2.sends → MsgEnc I B d σ e n limit m

private theorem replaceLog_enc {s : SNode} {l : SList} {limit bound : Nat}
    (hs : NodeEnc I B d σ e n limit s) (hl : LogEnc I B d σ e n l)
    (h₁ : limit ≤ bound) (h₂ : num σ e l.len ≤ bound)
    : NodeEnc I B d σ e n bound {s with log := l, ci := l.len} := by
  refine ⟨
    hl,
    ?_,
    hs.flags,
    hs.peers,
    hs.votes,
    hs.role,
    ⟨hs.naturals.1,hl.length.2⟩,
    hs.votedFor,
    ⟨hs.retired.1, Int.le_trans hs.retired.2 (by omega)⟩,
    ⟨h₂,h₂⟩,
    ?_,
    ?_
  ⟩
  · intro t h; simp only [List.mem_cons, List.not_mem_nil, or_false] at h
    rcases h with rfl | rfl | rfl | rfl | rfl <;> first | exact ⟨hl.wf.len,hl.length.1⟩ | exact hs.integers _ (by simp)
  · intro t ht; have := hs.sentBound t ht; omega
  · intro t ht; have := hs.matchBound t ht; omega

private def backupGuard (s : SNode) (l : SList) : GM Tm := do
  andL
    [
      ← eqK s.role ROLE_NONE,
      ← eqK s.ct 0,
      ← eqK s.log.len 0,
      ← eqK s.ci 0,
      ← orL [← eqK l.len 0, ← Gen.isSignatureAt l l.len]
    ]

private theorem backup_guard_wf {s : SNode} {l : SList} (hs : NodeWF I B d n s)
    (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    : TmWF I B d (backupGuard s l d) .bool := by
  apply wf_andL
  intro t h
  simp only [List.mem_cons, List.not_mem_nil, or_false] at h
  rcases h with rfl | rfl | rfl | rfl | rfl
  · exact wf_eqK (hs.ints _ (by simp)) _
  · exact wf_eqK (hs.ints _ (by simp)) _
  · exact wf_eqK hs.log.len _
  · exact wf_eqK (hs.ints _ (by simp)) _
  · apply wf_orL
    intro t ht
    rcases List.mem_cons.mp ht with rfl | ht
    · exact wf_eqK hl.len _
    · simp only [List.mem_singleton] at ht; subst t; exact wf_isSignatureAt hl hl.len

private theorem role_none {i : Int} (h : 0 ≤ i ∧ i ≤ ROLE_PRIMARY)
    : decodeRole i = .none ↔ i = ROLE_NONE := by
  unfold ROLE_PRIMARY at h
  have : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
  rcases this with rfl | rfl | rfl | rfl | rfl <;> decide

private theorem backup_guard_eval {s : SNode} {l : SList} {limit : Nat}
    (hs : NodeEnc I B d σ e n limit s) (hl : LogEnc I B d σ e n l)
    : ((backupGuard s l d).eval σ e).b
      = decide
          ((decodeNode σ e n s).isFresh
            ∧ (decodeLog σ e n l = []
                ∨ Model.Node.isSignatureAt (decodeLog σ e n l) (decodeLog σ e n l).length
                  = true)) := by
  have eq (t : Tm) (ht : (t.eval σ e).hasSort .int) (k : Int) :
      ((eqK t k d).eval σ e).b = decide (num σ e t = k) := by
    rw [eval_eqK, value_int ht]; rfl
  have len {a : SList} (ha : LogEnc I B d σ e n a) : num σ e a.len = (decodeLog σ e n a).length := by
    simp [decodeLog_length, Int.toNat_of_nonneg ha.length.2]
  have emp {a : SList} (ha : LogEnc I B d σ e n a) : num σ e a.len = 0 ↔ decodeLog σ e n a = [] := by
    rw [len ha]; simp
  simp only [backupGuard, reader_bind, eval_and, List.all_cons, List.all_nil, Bool.and_true,
    eval_or, List.any_cons, List.any_nil, Bool.or_false, eq _ (hs.integers s.role (by simp)).sorted,
    eq _ (hs.integers s.ct (by simp)).sorted, eq _ hs.log.length.1, eq _ (hs.integers s.ci (by simp)).sorted,
    eq _ hl.length.1, isSignatureAt_spec hl (len hl)]
  apply Bool.eq_iff_iff.mpr
  simp only [Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq, Model.Node.NodeState.isFresh, decodeNode,
    role_none hs.role, emp hl, emp hs.log]
  have zero {i : Int} (hi : 0 ≤ i) : i.toNat = 0 ↔ i = 0 := by omega
  simp only [zero hs.naturals.1, zero hs.naturals.2, and_assoc]

theorem initAsBackup_spec {s : SNode} {l : SList} {limit bound : Nat}
    (hs : NodeEnc I B d σ e n limit s) (hl : LogEnc I B d σ e n l)
    (h₁ : limit ≤ bound) (h₂ : num σ e l.len ≤ bound)
    : StepSimulates I B d σ e n bound (Gen.initAsBackup s l)
        (Model.Node.initAsBackup (decodeNode σ e n s) (decodeLog σ e n l)) := by
  let g := backupGuard s l d
  let old := decodeNode σ e n s
  let entries := decodeLog σ e n l
  let term := Gen.termAt l l.len d
  let pre := {s with log := l, ci := l.len}
  let next := Gen.becomeAwareOfNewTerm pre term d
  have run : Gen.initAsBackup s l {} d = (next, (guardE g {} d).2) := rfl
  have len : num σ e l.len = entries.length := by simp [entries, decodeLog_length, Int.toNat_of_nonneg hl.length.2]
  have val := termAt_spec hl len
  have newEnc : NodeEnc I B d σ e n bound next :=
    becomeAware_enc (replaceLog_enc hs hl h₁ h₂) ⟨wf_termAt hl.wf hl.wf.len, by rw [val]; trivial⟩ (by simp [term, num, val])
  have oldVal : s.ct.eval σ e = .int old.currentTerm := by
    rw [value_int (hs.integers s.ct (by simp)).sorted]
    congr 1; exact (Int.toNat_of_nonneg hs.naturals.1).symm
  have st := becomeAware_correct σ e d n pre term old.currentTerm _ oldVal val
  have hpre : decodeNode σ e n pre = {old with log := entries, commitIndex := entries.length} := by
    simp [pre, old, decodeNode, len, entries]
  rw [hpre] at st
  have enable := backup_guard_eval hs hl
  have wf := backup_guard_wf hs.wf hl.wf
  have ok : (((guardE g {} d).2.ok).eval σ e).b = (g.eval σ e).b := by
    change ((andL [.bool true, impliesT (.bool true) g d] d).eval σ e).b = _
    rw [eval_and]
    simp only [List.all_cons, List.all_nil, Bool.and_true, eval_implies, eval_bool]; rfl
  have concrete :
      (Model.Node.initAsBackup old entries {}) =
      if old.isFresh ∧ (entries = [] ∨ Model.Node.isSignatureAt entries entries.length = true) then
        some (Model.Node.becomeAwareOfNewTerm {old with log := entries, commitIndex := entries.length}
          (Model.Node.termAt entries entries.length),{}) else none := by
    unfold Model.Node.initAsBackup guard
    by_cases h : old.isFresh ∧ (entries = [] ∨ Model.Node.isSignatureAt entries entries.length = true)
    · simp only [ite_eq_left h]; rfl
    · simp only [ite_eq_right h]; rfl
  constructor
  · rw [run, ok, enable]; change _ = (Model.Node.initAsBackup old entries {}).isSome
    change decide (old.isFresh ∧ (entries = [] ∨ Model.Node.isSignatureAt entries entries.length = true)) = _
    rw [concrete]; split
    · exact decide_eq_true ‹_›
    · exact decide_eq_false ‹_›
  · intro state out hr
    change Model.Node.initAsBackup old entries {} = _ at hr
    rw [concrete] at hr; split at hr
    · cases hr
      exact ⟨st ▸ NodeStateEqOn.refl .., rfl⟩
    · contradiction
  · exact newEnc
  · exact (wf_guardE wf {} ⟨.bool,.bool, by simp⟩).2
  · intro pc dst m h
    change (pc,dst,m) ∈ #[] at h
    simp at h

private theorem enc_min {a b : Tm} (ha : TermEnc I B d σ e .int a)
    (hb : TermEnc I B d σ e .int b)
    : TermEnc I B d σ e .int (minT a b d) := by
  refine ⟨wf_min ha.wf hb.wf, ?_⟩
  unfold minT; split
  · exact ha.sorted
  · cases a <;> cases b <;> trivial

private theorem enc_max {a b : Tm} (ha : TermEnc I B d σ e .int a)
    (hb : TermEnc I B d σ e .int b)
    : TermEnc I B d σ e .int (maxT a b d) := by
  refine ⟨wf_max ha.wf hb.wf, ?_⟩
  unfold maxT; split
  · exact ha.sorted
  · cases a <;> cases b <;> trivial

private theorem enc_sub {a b : Tm} (ha : TermEnc I B d σ e .int a)
    (hb : TermEnc I B d σ e .int b)
    : TermEnc I B d σ e .int (subT a b d) := by
  refine ⟨wf_sub ha.wf hb.wf, ?_⟩
  unfold subT; split
  · trivial
  · cases b with
    | int k =>
        change ((addK a (-k) d).eval σ e).hasSort .int
        rw [eval_addK_int σ e d (value_int ha.sorted)]; trivial
    | _ => trivial

private theorem enc_add {a b : Tm} (ha : TermEnc I B d σ e .int a)
    (hb : TermEnc I B d σ e .int b)
    : TermEnc I B d σ e .int (addT a b d) := by
  refine ⟨wf_add ha.wf hb.wf, ?_⟩
  rw [eval_add_int σ e d (value_int ha.sorted) (value_int hb.sorted)]; trivial

private theorem log_length {l : SList} (h : LogEnc I B d σ e n l)
    : num σ e l.len = (decodeLog σ e n l).length := by
  simp [decodeLog_length, Int.toNat_of_nonneg h.length.2]

theorem take_spec {l : SList} {k : Tm} {i : Nat} (hl : LogEnc I B d σ e n l)
    (hk : TermEnc I B d σ e .int k) (hi : num σ e k = i)
    : LogEnc I B d σ e n (l.take k d)
      ∧ decodeLog σ e n (l.take k d) = (decodeLog σ e n l).take i := by
  have len := log_length hl
  have newlen : num σ e (l.take k d).len = ((decodeLog σ e n l).take i).length := by
    rw [take_len, hi, len, List.length_take]; omega
  have he := enc_min hk ⟨hl.wf.len,hl.length.1⟩
  refine ⟨
    ⟨wf_take hl.wf hk.wf, hl.offset, ⟨he.sorted,by rw [newlen]; omega⟩, hl.sorted, ?_⟩,
    ?_
  ⟩
  · intro j hj
    rw [newlen] at hj
    apply hl.masked
    rw [len]
    simp at hj ⊢
    omega
  · apply List.ext_getElem
    · rw [decodeLog_length, newlen]; simp
    · intro j _ _
      rw [List.getElem_take]; simp [decodeLog]; rfl

private theorem drop_row (l : SList) (k : Tm) (j : Int)
    : rowAt σ e (l.drop k d) j = rowAt σ e l (min (num σ e k) (num σ e l.len) + j) := by
  simp [rowAt, SList.drop, num, Int.add_assoc]

theorem drop_spec {l : SList} {k : Tm} {i : Nat} (hl : LogEnc I B d σ e n l)
    (hk : TermEnc I B d σ e .int k) (hi : num σ e k = i)
    : LogEnc I B d σ e n (l.drop k d)
      ∧ decodeLog σ e n (l.drop k d) = (decodeLog σ e n l).drop i := by
  have len := log_length hl
  have newlen : num σ e (l.drop k d).len = ((decodeLog σ e n l).drop i).length := by
    rw [drop_len, hi, len, List.length_drop]; omega
  have he := enc_min hk ⟨hl.wf.len,hl.length.1⟩
  refine ⟨
    ⟨
      wf_drop hl.wf hk.wf,
      ⟨(enc_add ⟨hl.wf.off,hl.offset.1⟩ he).sorted,?_⟩,
      ⟨(enc_sub ⟨hl.wf.len,hl.length.1⟩ he).sorted,by rw [newlen]; omega⟩,
      hl.sorted,
      ?_
    ⟩,
    ?_
  ⟩
  · change 0 ≤ ((addT l.off (minT k l.len d) d).eval σ e).i
    rw [eval_add, eval_min]; change 0 ≤ num σ e l.off + min (num σ e k) (num σ e l.len)
    rw [hi,len]; have := hl.offset.2; omega
  · intro j hj
    rw [newlen] at hj
    simp only [Int.toNat_natCast, List.length_drop] at hj
    rw [drop_row, hi, len, Int.min_eq_left (by omega), ← Int.natCast_add]
    apply hl.masked
    rw [len]; omega
  · apply List.ext_getElem
    · rw [decodeLog_length, newlen]; simp
    · intro j _ h
      simp only [List.length_drop] at h
      rw [List.getElem_drop]
      have key : min (num σ e k) (num σ e l.len) = (i : Int) := by rw [hi,len]; omega
      simp [decodeLog, drop_row, key]

theorem messageEntries_spec {l : SList} {prev last : Tm} {p q : Nat}
    (hl : LogEnc I B d σ e n l) (hp : TermEnc I B d σ e .int prev)
    (hq : TermEnc I B d σ e .int last) (ep : num σ e prev = p) (eq : num σ e last = q)
    : let m := messageEntries l prev last d
      decodeLog σ e n m = Model.Node.messageEntries (decodeLog σ e n l) p q
      ∧ LogEnc I B d σ e n m := by
  have ⟨ha, hd⟩ := drop_spec hl hp ep
  have count : num σ e (natSub last prev d) = (q - p : Nat) := by rw [eval_natSub, eq, ep]; omega
  have ⟨hb, ht⟩ := take_spec ha (enc_max (enc_sub hq hp) (enc_int 0)) count
  exact ⟨ht.trans (congrArg (List.take (q-p)) hd),hb⟩

theorem lift_listWF {B' d' ss l} (hl : ListWF I B d ss l) (h : Extends B d B' d')
    : ListWF I B' d' ss l :=
  ⟨hl.off.weaken h.depth h.slot,hl.len.weaken h.depth h.slot,hl.arrays.lift h⟩

theorem under_log {l : SList} {B' d' e'} (hl : LogEnc I B d σ e n l)
    (hb : Extends B d B' d') (he : Under d e d' e')
    : LogEnc I B' d' σ e' n l ∧ decodeLog σ e' n l = decodeLog σ e n l := by
  have ho := he.eval σ hl.wf.off
  have hn := he.eval σ hl.wf.len
  have row (i : Int) : rowAt σ e' l i = rowAt σ e l i := by
    rw [rowAt, rowAt, hl.wf.arrays.eval_under σ e d he, num, ho]
  refine ⟨
    ⟨
      lift_listWF hl.wf hb,
      by simpa [num, ho] using hl.offset,
      by simpa [num, hn] using hl.length,
      fun f hf => by rw [he.eval σ (hl.wf.array hf)]; exact hl.sorted f hf,
      fun i hi => by rw [row]; apply hl.masked; simpa [num,hn] using hi
    ⟩,
    ?_
  ⟩
  simp [decodeLog, num, hn, row]

private theorem fold_max_indices (hi : Tm) (bound : Nat) (p : Tm → GM Tm)
    (pred : Nat → Bool) (hh : num σ e hi = bound)
    (hp : ∀ i : Nat, (atBound σ e d p i).b = pred i)
    : (foldMax (.int 0) hi p pure (.int 0) d).eval σ e
      = .int
          (((List.range (bound + 1)).foldl
              (fun best i => if pred i then max best i else best) 0)
            : Nat) := by
  unfold foldMax
  rw [eval_foldWith]
  simp only [foldValue, eval_int, int_i, Int.sub_zero, Int.zero_add]
  change Value.int (((List.range (num σ e hi + 1).toNat).map (fun i : Nat => (i : Int))).foldl
    (fun best i => if (atBound σ e d p i).b then max best ((boundVar d .int).eval σ (assign e d (.int i))).i else best) 0) = _
  simp only [hh, List.foldl_map, eval_boundVar, assign_here, int_i, hp]
  have fold (is : List Nat) (best : Nat) :
      is.foldl (fun (a : Int) (i : Nat) => if pred i then max a i else a) best =
      (is.foldl (fun a i => if pred i then max a i else a) best : Nat) := by
    induction is generalizing best with
    | nil => rfl
    | cons i is ih =>
        simp only [List.foldl_cons]
        cases hb : pred i <;> simp only [Bool.false_eq_true, ite_false, ite_true]
        · exact ih _
        · simpa only [show ((max best i : Nat) : Int) = max (best : Int) i by omega] using ih (max best i)
  congr 1
  simpa using fold (List.range (bound+1)) 0

theorem maxCommittableIndex_spec {l : SList} (hl : LogEnc I B d σ e n l)
    : (Gen.maxCommittableIndex l d).eval σ e
        = .int (Model.Node.maxCommittableIndex (decodeLog σ e n l))
      ∧ TmWF I B d (Gen.maxCommittableIndex l d) .int := by
  constructor
  · apply fold_max_indices _ _ _ _ (log_length hl)
    intro i
    have ⟨hc,he⟩ := under_log hl (.one .int) ((Under.refl e d).child (.int i))
    rw [← he]
    exact isSignatureAt_spec hc (by simp [num])
  · exact wf_foldMax .int hl.wf.len (wf_isSignatureAt (lift_listWF hl.wf (.one .int)) (wf_fresh .int)) (wf_fresh .int) .int

theorem maxCommittableTerm_spec {l : SList} (hl : LogEnc I B d σ e n l)
    : (Gen.maxCommittableTerm l d).eval σ e
        = .int (Model.Node.maxCommittableTerm (decodeLog σ e n l))
      ∧ TmWF I B d (Gen.maxCommittableTerm l d) .int :=
  ⟨
    termAt_spec hl (congrArg Value.i (maxCommittableIndex_spec hl).1),
    wf_termAt hl.wf (maxCommittableIndex_spec hl).2
  ⟩

theorem maxCommittableIndexUpTo_spec {l : SList} {k : Tm} {i : Nat}
    (hl : LogEnc I B d σ e n l) (hk : TermEnc I B d σ e .int k) (hi : num σ e k = i)
    : (Gen.maxCommittableIndexUpTo l k d).eval σ e
        = .int (Model.Node.maxCommittableIndexUpTo (decodeLog σ e n l) i)
      ∧ TmWF I B d (Gen.maxCommittableIndexUpTo l k d) .int := by
  have ⟨a,b⟩ := take_spec hl hk hi
  simpa only [Gen.maxCommittableIndexUpTo, reader_bind, Model.Node.maxCommittableIndexUpTo, ← b] using maxCommittableIndex_spec a

theorem voteLogUpToDate_spec {s : SNode} {m : SMsg}
    {request : Model.Node.RequestVoteRequest} (hl : LogEnc I B d σ e n s.log)
    (ht : m[M_LC_TERM]!.eval σ e = .int request.lastCommittableTerm)
    (hi : m[M_LC_INDEX]!.eval σ e = .int request.lastCommittableIndex)
    (wt : TmWF I B d m[M_LC_TERM]! .int) (wi : TmWF I B d m[M_LC_INDEX]! .int)
    : (Gen.voteLogUpToDate s m d).eval σ e
        = .bool (decide (Model.Node.voteLogUpToDate (decodeNode σ e n s) request))
      ∧ TmWF I B d (Gen.voteLogUpToDate s m d) .bool := by
  obtain ⟨et,ft⟩ := maxCommittableTerm_spec hl
  obtain ⟨ei,fi⟩ := maxCommittableIndex_spec hl
  simp only [Gen.voteLogUpToDate, reader_bind]
  constructor
  · rw [eval_or_bool]
    · rw [List.any_cons, List.any_cons, List.any_nil, eval_and]
      simp [ht,hi,et,ei,Value.eqScalar,Value.b,Model.Node.voteLogUpToDate,CCF.TxID.le,decodeNode]
      apply Bool.eq_iff_iff.mpr
      simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq,
        Int.natCast_inj]; grind
    · intro t h; simp only [List.mem_cons, List.not_mem_nil, or_false] at h
      rcases h with rfl | rfl
      · rw [eval_lt]; trivial
      · rw [eval_and_bool]; trivial
        intro t h; simp only [List.mem_cons, List.not_mem_nil, or_false] at h
        rcases h with rfl | rfl <;> simp
  · apply wf_orL
    intro t h; simp only [List.mem_cons, List.not_mem_nil, or_false] at h
    rcases h with rfl | rfl
    · exact wf_lt ft wt
    · apply wf_andL
      intro t h; simp only [List.mem_cons, List.not_mem_nil, or_false] at h
      rcases h with rfl | rfl
      · exact wf_eq (.inl rfl) wt ft
      · exact wf_le fi wi

/-! The message builder changes only named header fields; the tail is the backing log.
    In particular, changing the backing offset does not change `prevLogIndex`. -/

def headerBase (tag : Int) (term : Tm) : Array Tm :=
  #[
    .int tag,
    term,
    .int 0,
    .int 0,
    .int 0,
    .bool false,
    .int 0,
    .int 0,
    .int 0,
    .bool false,
    .int 0,
    .int 0
  ]

def headerFields (tag : Int) (term : Tm) (fields : List (Nat × Tm)) :=
  fields.foldl (fun (h : Array Tm) p => h.set! p.1 p.2) (headerBase tag term)

def headerMessage (σ e : Assignment) (h : Array Tm) (entries : List Model.Node.Entry)
    : Model.Node.Message :=
  let atN (j : Nat) := (num σ e h[j]!).toNat
  let bit (j : Nat) := (h[j]!.eval σ e).b
  match num σ e h[M_TAG]! with
  | 0 =>
      .appendEntriesRequest
        ⟨atN M_TERM, atN M_PREV, atN M_PREV_TERM, entries, atN M_PRIMARY_COMMIT⟩
  | 1 => .appendEntriesResponse ⟨atN M_TERM, bit M_SUCCESS, atN M_LAST_LOG⟩
  | 2 => .requestVoteRequest ⟨atN M_TERM, atN M_LC_TERM, atN M_LC_INDEX⟩
  | 3 => .requestVoteResponse ⟨atN M_TERM, bit M_GRANTED⟩
  | 4 => .requestPreVoteRequest ⟨atN M_TERM, atN M_LC_TERM, atN M_LC_INDEX⟩
  | 5 => .requestPreVoteResponse ⟨atN M_TERM, bit M_GRANTED⟩
  | _ => .proposeRequestVoteRequest (atN M_TERM)

private theorem run_header (fields : List (Nat × Tm)) (h : Array Tm)
    : (forIn fields h (fun (f,v) m => pure (.yield (m.set! f v))) : GM (Array Tm)) d
      = fields.foldl (fun m p => m.set! p.1 p.2) h := by
  induction fields generalizing h with
  | nil => rfl
  | cons p tail ih => rcases p with ⟨i,t⟩; simp

private theorem setField_at (h : Array Tm) {j : Nat} (hj : j < h.size) (i : Nat) (v : Tm)
    : (h.set! i v)[j]! = if i = j then v else h[j]! := by
  simp [Array.set!_eq_setIfInBounds, getElem!_pos, hj, Array.getElem_setIfInBounds]

private theorem append_at {α : Type} [Inhabited α] (a b : Array α) {j : Nat}
    (hj : j < a.size)
    : (a ++ b)[j]! = a[j]! := by
  simp [getElem!_pos, hj, Array.getElem_append_left, show j < a.size + b.size by omega]

abbrev MsgIndex (i : Nat) : Prop :=
  i ∈ [M_PREV,M_PRIMARY_COMMIT,M_LAST_LOG,M_LC_INDEX,M_ENT_LEN]

structure HeaderField (I B : SortEnv) (d : Nat) (σ e : Assignment) (limit j : Nat)
    (t : Tm)
    : Prop where
  term : TermEnc I B d σ e msgHeaderSorts[j]! t
  nat : msgHeaderSorts[j]! = .int → 0 ≤ num σ e t
  bound : MsgIndex j → num σ e t ≤ limit

private theorem header_base_good {term : Tm} {tag : Int} {limit : Nat}
    (ht : TermEnc I B d σ e .int term) (hn : 0 ≤ num σ e term) (hg : 0 ≤ tag) (i : Nat)
    (hi : i < M_ENTS)
    : HeaderField I B d σ e limit i (headerBase tag term)[i]! := by
  have zero {j : Nat} (s : msgHeaderSorts[j]! = .int) : HeaderField I B d σ e limit j (.int 0) :=
    ⟨s ▸ enc_int _,by simp [num],by simp [num]⟩
  have flag {j : Nat} (s : msgHeaderSorts[j]! = .bool) : HeaderField I B d σ e limit j (.bool false) :=
    ⟨s ▸ enc_bool _,by simp [s],by simp [num]⟩
  have cases12 : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨ i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 := by unfold M_ENTS at hi; omega
  rcases cases12 with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals
    first
    | exact zero rfl
    | exact flag rfl
    | exact ⟨enc_int _,fun _ => hg,fun h => False.elim ((by decide : ¬ MsgIndex 0) h)⟩
    | exact ⟨ht,fun _ => hn,fun h => False.elim ((by decide : ¬ MsgIndex 1) h)⟩

private theorem header_fold {h : Array Tm} {limit : Nat} (w : h.size = M_ENTS)
    (base : ∀ j < M_ENTS, HeaderField I B d σ e limit j h[j]!) (fields : List (Nat × Tm))
    (args
      : ∀ p ∈ fields,
          M_TERM < p.1 ∧ p.1 < M_ENT_OFF ∧ HeaderField I B d σ e limit p.1 p.2)
    : let a := fields.foldl (fun (a : Array Tm) p => a.set! p.1 p.2) h
      a.size = M_ENTS
      ∧ (∀ j < M_ENTS, HeaderField I B d σ e limit j a[j]!)
      ∧ ∀ j < M_ENTS, (j ≤ M_TERM ∨ M_ENT_OFF ≤ j) → a[j]! = h[j]! := by
  induction fields generalizing h with
  | nil => exact ⟨w,base,by intros; rfl⟩
  | cons p ps ih =>
      obtain ⟨lo,hi,hp⟩ := args p (by simp)
      have key (j : Nat) (hj : j < M_ENTS) := setField_at h (w ▸ hj) p.1 p.2
      have ⟨sw,good,frame⟩ := ih (h := h.set! p.1 p.2) (by simp [Array.set!_eq_setIfInBounds,w]) (by
        intro j hj; rw [key j hj]; split
        · rename_i eq; exact eq ▸ hp
        · exact base j hj) (by intro q hq; exact args q (List.mem_cons_of_mem _ hq))
      exact ⟨
        sw,
        good,
        fun j hj hfree =>
          (frame j hj hfree).trans (by rw [key j hj,ite_eq_right (by omega)])
      ⟩

theorem mkMsg_spec {term : Tm} {tag : Int} {limit : Nat} (fields : List (Nat × Tm))
    (entries : Option SList) (ht : TermEnc I B d σ e .int term) (hn : 0 ≤ num σ e term)
    (hg : 0 ≤ tag ∧ tag ≤ TAG_PROPOSE)
    (args
      : ∀ p ∈ fields,
          M_TERM < p.1 ∧ p.1 < M_ENT_OFF ∧ HeaderField I B d σ e limit p.1 p.2)
    (logs : ∀ l, entries = some l → LogEnc I B d σ e n l ∧ num σ e l.len ≤ limit)
    : let m := mkMsg ⟨n⟩ tag term fields entries d
      decodeMessage σ e n m
        = headerMessage σ e (headerFields tag term fields)
            ((entries.map (decodeLog σ e n)).getD [])
      ∧ MsgEnc I B d σ e n limit m
      ∧ MsgWF I B d n m := by
  let h := headerFields tag term fields
  obtain ⟨w,good,frame⟩ := header_fold (h := headerBase tag term) rfl (header_base_good ht hn hg.1) fields args
  change h.size = M_ENTS at w
  change ∀ j < M_ENTS, HeaderField I B d σ e limit j h[j]! at good
  have protectedField (j : Nat) (hj : j < M_ENTS) (s : j ≤ M_TERM ∨ M_ENT_OFF ≤ j) :
      h[j]! = (headerBase tag term)[j]! := frame j hj s
  let empty := literalLog ⟨n⟩ [] d
  let l := entries.getD empty
  have ⟨hl,hlen⟩ : LogEnc I B d σ e n l ∧ num σ e l.len ≤ limit := by
    cases entries with
    | none => exact ⟨(literalLog_spec [] (by simp)).2.1, Int.natCast_nonneg _⟩
    | some l => exact logs l rfl
  let header := (h.set! M_ENT_OFF l.off).set! M_ENT_LEN l.len
  have headerSize : header.size = M_ENTS := by simp [header, Array.set!_eq_setIfInBounds,w]
  have getHeader (j : Nat) (hj : j < M_ENTS) :
      header[j]! = if M_ENT_LEN = j then l.len else if M_ENT_OFF = j then l.off else h[j]! := by
    dsimp only [header]
    rw [setField_at (h.set! M_ENT_OFF l.off) (by simpa [Array.set!_eq_setIfInBounds,w] using hj), setField_at h (w ▸ hj)]
  have headerEq (j : Nat) (hj : j < M_ENT_OFF) : header[j]! = h[j]! := by
    rw [getHeader j (by unfold M_ENT_OFF M_ENTS at *; omega)]
    simp only [ite_eq_right (by unfold M_ENT_LEN M_ENT_OFF at *; omega : M_ENT_LEN ≠ j),
      ite_eq_right (by omega : M_ENT_OFF ≠ j)]
  have headerGood (j : Nat) (hj : j < M_ENTS) : HeaderField I B d σ e limit j header[j]! := by
    rw [getHeader j hj]; split
    · rename_i eq; subst j; exact ⟨⟨hl.wf.len,hl.length.1⟩,fun _ => hl.length.2,fun _ => hlen⟩
    · split
      · rename_i eq; subst j; exact ⟨⟨hl.wf.off,hl.offset.1⟩,fun _ => hl.offset.2,fun h => False.elim ((by decide : ¬ MsgIndex M_ENT_OFF) h)⟩
      · exact good j hj
  have run : mkMsg ⟨n⟩ tag term fields entries d = header ++ l.arrs := by
    simp only [mkMsg, reader_bind, run_header]
    change (match entries with
      | some x => (pure (((h.set! M_ENT_OFF x.off).set! M_ENT_LEN x.len) ++ x.arrs) : GM SMsg)
      | none => do return h ++ (← zeroEntries ⟨n⟩)) d = _
    cases entries with
    | some x => rfl
    | none =>
        have ho : h[M_ENT_OFF]! = .int 0 :=
          protectedField _ (by decide) (.inr (by decide))
        have he : h[M_ENT_LEN]! = .int 0 :=
          protectedField _ (by decide) (.inr (by decide))
        change h ++ _ = ((h.set! M_ENT_OFF (.int 0)).set! M_ENT_LEN (.int 0)) ++ _
        congr 1
        apply Array.ext
        · simp [Array.set!_eq_setIfInBounds]
        · intro j hj hj'
          rw [← getElem!_pos _ j hj, ← getElem!_pos _ j hj', setField_at _ (by simpa [Array.set!_eq_setIfInBounds] using hj),setField_at h hj]
          split <;> first | subst j; assumption | split <;> first | subst j; assumption | rfl
  have prefixGet (j : Nat) (hj : j < M_ENTS) : (header ++ l.arrs)[j]! = header[j]! := append_at _ _ (headerSize ▸ hj)
  have tail : msgEntries (header ++ l.arrs) = l := by
    unfold msgEntries
    rw [prefixGet _ (by decide),prefixGet _ (by decide),getHeader _ (by decide),getHeader _ (by decide)]
    simp only [Array.size_append, ← headerSize, Array.extract_append_right, Array.extract_size]
    rfl
  have wh : FieldsWF I B d msgHeaderSorts header := ⟨headerSize, fun j hj => (headerGood j hj).term.wf⟩
  have wm := wh.append hl.wf.arrays
  simp only [run]
  refine ⟨
    ?_,
    ⟨
      wm,
      by rw [tail]; exact hl,
      fun j hj => by rw [prefixGet j hj]; exact (headerGood j hj).term.sorted,
      fun j hj eq => by rw [prefixGet j hj]; exact (headerGood j hj).nat eq,
      ?_,
      fun j hj => ?_
    ⟩,
    wm
  ⟩
  · have read (j : Nat) (hj : j < M_ENT_OFF) := (prefixGet j (by unfold M_ENT_OFF M_ENTS at *; omega)).trans (headerEq j hj)
    have log : decodeLog σ e n l = (entries.map (decodeLog σ e n)).getD [] := by cases entries <;> rfl
    simp (disch := decide) only [decodeMessage,headerMessage,read,tail,log]; rfl
  · rw [prefixGet _ (by decide),headerEq _ (by decide),protectedField _ (by decide) (.inl (by decide))]
    exact hg.2
  · have hj' : j < M_ENTS := by simp only [List.mem_cons,List.not_mem_nil,or_false] at hj; rcases hj with rfl | rfl | rfl | rfl | rfl <;> decide
    rw [prefixGet j hj']; exact (headerGood j hj').bound hj

def cfgSorts (n : Nat) : Array Srt := #[.int] ++ Array.replicate n .bool

def cfgValues (n : Nat) (c : Model.Node.Configuration) : Array Value :=
  #[.int c.index] ++ Array.ofFn (n := n) (fun i => .bool (decide (i.val ∈ c.nodes)))

/-- Exact contents of a masked list at all binder depths, plus its concrete list order. -/
structure FilteredRep (I B : SortEnv) (d : Nat) (σ e : Assignment) (ss : Array Srt)
    (l : SFiltered) (xs : List (Array Value))
    : Prop where
  wf : FilteredWF I B d ss l
  model
    : ∃ mask rows,
        MaskModel σ d e l mask
        ∧ RowsModel σ d e l rows
        ∧ ((positions σ e l).filter mask).map rows = xs

private theorem wf_one {t : Tm} {s : Srt} (h : TmWF I B d t s)
    : FieldsWF I B d #[s] #[t] := by
  refine ⟨rfl,fun i hi => ?_⟩
  have : i = 0 := by change i < 1 at hi; omega
  subst i; exact h

private theorem wf_cfgBits {ss : Array Srt} {row : Array Tm} (hr : FieldsWF I B d ss row)
    {start : Nat} (hs : ∀ i < n, start + i < ss.size ∧ ss[start + i]! = .bool)
    (w : start + n ≤ ss.size)
    : FieldsWF I B d (Array.replicate n .bool) (row.extract start (start + n)) := by
  refine ⟨by simp [hr.width]; omega, fun j hj => ?_⟩
  have h : j < n := by simpa using hj
  have k := hs j h
  have hrow : j < (row.extract start (start+n)).size := by simp [hr.width]; omega
  rw [getElem!_pos (row.extract start (start+n)) j hrow,Array.getElem_extract]
  simpa [getElem!_pos, h, show start+j < row.size from hr.width ▸ k.1]
    using ((k.2) ▸ hr.field (start + j) k.1 : TmWF I B d row[start + j]! .bool)

theorem wf_configurationHistory {l : SList} (h : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    : FilteredWF I B d (cfgSorts n) (configurationHistory ⟨n⟩ l) := by
  have facts (j : Nat) (hj : j < n) :
      E_CFG_START+j < (Ctx.entrySrts ⟨n⟩).size ∧ (Ctx.entrySrts ⟨n⟩)[E_CFG_START+j]! = .bool := by
    have w : E_CFG_START+j < (Ctx.entrySrts ⟨n⟩).size := by simp [Ctx.entrySrts,E_CFG_START]; omega
    refine ⟨w,?_⟩; rw [getElem!_pos (Ctx.entrySrts ⟨n⟩) _ w]
    simp [Ctx.entrySrts, E_CFG_START]
  have ch : E_HAS_CFG < (Ctx.entrySrts ⟨n⟩).size := by simp [Ctx.entrySrts,E_HAS_CFG]; omega
  have cs : (Ctx.entrySrts ⟨n⟩)[E_HAS_CFG]! = .bool := by
    rw [getElem!_pos (Ctx.entrySrts ⟨n⟩) _ ch]; simp [Ctx.entrySrts,E_HAS_CFG]
  refine ⟨h.len, (wf_one (.int (x := 0))).append ?_, ?_, ?_⟩
  · refine ⟨by simp,fun i hi => ?_⟩
    have : i < n := by simpa using hi
    simp [getElem!_pos,this]; exact .bool
  · intro B' d' k ext hk
    let h' := lift_listWF h ext
    apply wf_andL
    intro t ht; simp only [List.mem_cons,List.not_mem_nil,or_false] at ht
    rcases ht with rfl | rfl
    · exact wf_lt hk h'.len
    · simpa only [cs] using wf_getF h' hk ch
  · intro B' d' k ext hk
    exact (wf_one (wf_addK hk 1)).append (wf_cfgBits (wf_get (lift_listWF h ext) hk) facts (by simp [Ctx.entrySrts,E_CFG_START]; omega))

private theorem historyRows {l : SList} (hl : LogEnc I B d σ e n l)
    : RowsModel σ d e (configurationHistory ⟨n⟩ l)
        (fun i =>
          #[.int (i + 1)] ++ (rowAt σ e l i).extract E_CFG_START (E_RC_START n)) := by
  intro d' e' k i ext hk
  have row : rowAt σ e' l i = rowAt σ e l i := by
    rw [rowAt,rowAt,hl.wf.arrays.eval_under σ e d ext,num,ext.eval σ hl.wf.off]
  simp only [configurationHistory,reader_bind,pure_apply]
  change evalFields σ e' ((#[addK k 1 d'] : Array Tm) ++ (l.get k d').extract _ _) = _
  have extGet (a : Array Tm) (start stop : Nat) :
      evalFields σ e' (a.extract start stop) = (evalFields σ e' a).extract start stop := by simp [evalFields,Array.map_extract]
  rw [show ∀ a b : Array Tm, evalFields σ e' (a++b) = evalFields σ e' a ++ evalFields σ e' b from by intros; simp [evalFields],
    extGet,eval_get]
  simp [evalFields,num,hk,row,eval_addK_int σ e' d' hk]

private def historyMask (σ e : Assignment) (l : SList) (i : Int) :=
  decide (i < num σ e l.len) && (cell σ e l E_HAS_CFG i).b

private theorem history_mask {l : SList} (hl : LogEnc I B d σ e n l)
    : MaskModel σ d e (configurationHistory ⟨n⟩ l) (historyMask σ e l) := by
  intro d' e' k i ext hk
  have width : E_HAS_CFG < (Ctx.entrySrts ⟨n⟩).size := by simp [Ctx.entrySrts,E_HAS_CFG]; omega
  have sort : (Ctx.entrySrts ⟨n⟩)[E_HAS_CFG]! = .bool := by rw [getElem!_pos (Ctx.entrySrts ⟨n⟩) _ width]; simp [Ctx.entrySrts,E_HAS_CFG]
  have cellEq : cell σ e' l E_HAS_CFG i = cell σ e l E_HAS_CFG i := by
    simp only [cell,num,ext.eval σ (hl.wf.array width),ext.eval σ hl.wf.off]
  have sorted : (cell σ e l E_HAS_CFG i).hasSort .bool := by simpa only [sort] using hasSort_atIdx (hl.sorted _ width) (num σ e l.off + i)
  change (andL [lt k l.len d',l.getF k E_HAS_CFG d'] d').eval σ e' = _
  rw [eval_and_bool]
  · simp [historyMask,num,hk,ext.eval σ hl.wf.len,cellEq,Value.b]
  · intro t h; simp only [List.mem_cons,List.not_mem_nil,or_false] at h
    rcases h with rfl | rfl
    · rw [eval_lt]; trivial
    · simpa [num,hk,cellEq] using sorted

private theorem cfg_fields (x : Model.Node.Entry) (j : Nat) (nodes : CCF.Finset Nat)
    (present : x.content.metadata.configuration = some nodes)
    : #[Value.int (j + 1 : Nat)] ++ (entryFields n x).extract E_CFG_START (E_RC_START n)
      = cfgValues n ⟨j + 1,nodes⟩ := by
  congr 1
  apply Array.ext
  · simp [entryFields,E_CFG_START,E_RC_START]
  · intro i _ hi
    have h : i < n := by simpa using hi
    simp [entryFields,Array.getElem_extract,E_CFG_START,E_RC_START,E_TERM,E_SIG,E_REQ,E_HAS_CFG,present,h] <;> grind

private theorem filtered_map_eq {α β : Type} (xs : List α) (mask : α → Bool) (row : α → β)
    (f : α → Option β) (h : ∀ x ∈ xs, (if mask x then some (row x) else none) = f x)
    : (xs.filter mask).map row = xs.filterMap f := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
      have tail := ih (fun y hy => h y (by simp [hy]))
      cases hx : mask x <;> simp [hx, ← h x (by simp),tail]

theorem configurations_spec {l : SList} (hl : LogEnc I B d σ e n l)
    : FilteredRep I B d σ e (cfgSorts n) (configurationHistory ⟨n⟩ l)
        ((Model.Node.configurationHistory (decodeLog σ e n l)).map (cfgValues n)) := by
  let xs := decodeLog σ e n l
  let rows := fun i : Int => #[Value.int (i+1)] ++ (rowAt σ e l i).extract E_CFG_START (E_RC_START n)
  let mask := historyMask σ e l
  refine ⟨wf_configurationHistory hl.wf,mask,rows,history_mask hl,historyRows hl,?_⟩
  have len : num σ e l.len = xs.length := log_length hl
  have positionsEq : positions σ e (configurationHistory ⟨n⟩ l) = (List.range (xs.length+1)).map (fun i : Nat => (i : Int)) := by
    change (List.range (num σ e l.len+1).toNat).map _ = _
    rw [len]; simp
  have maskEnd : mask xs.length = false := by simp [mask, historyMask, len]
  rw [positionsEq,List.range_succ,List.map_append,List.filter_append,List.map_append]
  simp only [List.map_cons,List.map_nil,List.filter_cons,maskEnd,Bool.false_eq_true,ite_false,List.filter_nil,List.append_nil]
  letI : Inhabited Model.Node.Entry := ⟨⟨0,.signature⟩⟩
  have zipped : xs.zipIdx 1 = (List.range xs.length).map (fun j => (xs[j]!,j+1)) := by
    apply List.ext_getElem
    · simp
    · intro i h _; have hi : i < xs.length := by simpa using h
      simp [hi,Nat.add_comm]
  change _ = (Model.Node.configurationHistory xs).map (cfgValues n)
  rw [Model.Node.configurationHistory,zipped,List.filterMap_map,List.map_filterMap]
  rw [List.filter_map,List.map_map]
  apply filtered_map_eq
  intro j hj
  have h : j < xs.length := List.mem_range.mp hj
  let x := xs[j]
  have row : rowAt σ e l j = entryFields n x := by simpa [EntryMasked,x,xs,decodeLog] using hl.masked j (by simpa [xs,decodeLog_length] using h)
  have hw : E_HAS_CFG < l.arrs.size := by rw [hl.wf.width]; simp [Ctx.entrySrts,E_HAS_CFG]; omega
  have has : mask j = x.content.metadata.configuration.isSome := by
    dsimp only [mask,historyMask]
    rw [← rowAt_field σ e l _ hw,row,len]
    simp (disch := omega) [h,entryFields,E_HAS_CFG,E_RC_START,E_CFG_START,E_TERM,E_SIG,E_REQ,get_ofFn,Value.b]
  simp only [Function.comp_apply,has,getElem!_pos xs j h]
  change (if x.content.metadata.configuration.isSome then some (rows j) else none) =
    (x.content.metadata.configuration.map (fun set => Model.Node.Configuration.mk (j+1) set)).map (cfgValues n)
  cases eq : x.content.metadata.configuration with
  | none => rfl
  | some set =>
      have cfg := cfg_fields (n := n) x j set eq
      change some (rows j) = some (cfgValues n ⟨j+1,set⟩)
      simpa [rows,row] using congrArg some cfg

theorem FilteredRep.filter {ss l xs q p} (h : FilteredRep I B d σ e ss l xs)
    (hw : RowFnWF I B d ss .bool q) (he : RowModel σ d e q (fun row => .bool (p row)))
    : FilteredRep I B d σ e ss (l.filter q) (xs.filter p) := by
  obtain ⟨mask,rows,hm,hr,hxs⟩ := h.model
  refine ⟨wf_filteredFilter h.wf hw,_,rows,maskModel_filter σ e d hm hr he,hr,?_⟩
  rw [← hxs,List.filter_map,List.filter_filter]
  simp only [positions,SFiltered.filter,Function.comp_def,Bool.and_comm]

theorem FilteredRep.length {ss l xs} (h : FilteredRep I B d σ e ss l xs)
    : (l.length d).eval σ e = .int xs.length ∧ TmWF I B d (l.length d) .int := by
  obtain ⟨mask,rows,hm,_,rfl⟩ := h.model
  exact ⟨by simpa using eval_length σ e d hm,wf_length h.wf⟩

private theorem drop_positions (mask : Int → Bool) (k m : Nat)
    : ((List.range m).map Int.ofNat).filter
        (fun i =>
          mask i && decide (k ≤ (List.range i.toNat).countP (fun j : Nat => mask j)))
      = (((List.range m).map Int.ofNat).filter mask).drop k := by
  induction m with
  | zero => simp
  | succ m ih =>
      rw [List.range_succ,List.map_append,List.filter_append,List.filter_append,ih,List.drop_append]
      congr 1
      rw [← List.countP_eq_length_filter,List.countP_map]
      have count
          : (List.range m).countP (mask ∘ Int.ofNat)
            = (List.range m).countP (fun i : Nat => mask i) :=
        rfl
      rw [count]
      by_cases h : k ≤ (List.range m).countP (fun i : Nat => mask i)
      · cases hb : mask m <;> simp [h,hb,Nat.sub_eq_zero_of_le h]
      · have hp : 1 ≤ k - (List.range m).countP (fun i : Nat => mask i) := by omega
        cases hb : mask m <;> simp [h,hb,hp]

theorem FilteredRep.drop {ss l xs k i} (h : FilteredRep I B d σ e ss l xs)
    (hk : TmWF I B d k .int) (ht : num σ e k = (i : Nat))
    : FilteredRep I B d σ e ss (l.drop k) (xs.drop i) := by
  obtain ⟨mask,rows,hm,hr,hxs⟩ := h.model
  refine ⟨wf_filteredDrop h.wf hk,_,rows,maskModel_drop σ e d hm hk,hr,?_⟩
  rw [← hxs,← List.map_drop]
  unfold positions
  simp only [SFiltered.drop,ht,Int.ofNat_le]
  exact congrArg (List.map rows) (drop_positions mask i _)

private theorem cfg_sort_index (n : Nat)
    : C_INDEX < (cfgSorts n).size ∧ (cfgSorts n)[C_INDEX]! = .int := by
  have h : C_INDEX < (cfgSorts n).size := by simp [C_INDEX,cfgSorts]; omega
  exact ⟨h,by rw [getElem!_pos (cfgSorts n) _ h]; simp [cfgSorts,C_INDEX]⟩

private theorem cfg_index (c : Model.Node.Configuration)
    : (cfgValues n c)[C_INDEX]! = .int c.index :=
  append_at _ _ (by change 0 < 1; decide)

theorem cfgsBefore_spec {l k} {xs : List Model.Node.Configuration} {i : Nat}
    (h : FilteredRep I B d σ e (cfgSorts n) l (xs.map (cfgValues n)))
    (hk : TmWF I B d k .int) (hi : num σ e k = i)
    : FilteredRep I B d σ e (cfgSorts n) (l.filter (fun r => le r[C_INDEX]! k))
        ((xs.filter (fun x => decide (x.index ≤ i))).map (cfgValues n)) := by
  let p := fun r : Array Value => decide (r[C_INDEX]!.i ≤ (i : Int))
  have hw : RowFnWF I B d (cfgSorts n) .bool (fun r => le r[C_INDEX]! k) := by
    intro B' d' row ext hr
    exact wf_le ((cfg_sort_index n).2 ▸ hr.field C_INDEX (cfg_sort_index n).1) (hk.weaken ext.depth ext.slot)
  have he : RowModel σ d e (fun r => le r[C_INDEX]! k) (fun r => .bool (p r)) := by
    intro d' e' r ext
    simp only [eval_le,p,evalFields_getBang,ext.eval σ hk,← hi]
  have eq : p ∘ cfgValues n = fun x => decide (x.index ≤ i) := by funext x; simp [p,cfg_index]
  simpa only [List.filter_map,eq] using h.filter hw he

theorem activeConfigurations_spec {l : SList} {ci : Tm} {i : Nat}
    (hl : LogEnc I B d σ e n l) (hc : TmWF I B d ci .int) (hi : num σ e ci = i)
    : FilteredRep I B d σ e (cfgSorts n) (Gen.activeConfigurations ⟨n⟩ l ci d)
        ((Model.Node.activeConfigurations (decodeLog σ e n l) i).map (cfgValues n)) := by
  let history := configurationHistory ⟨n⟩ l
  let committed := history.filter (fun r => le r[C_INDEX]! ci)
  have hist := configurations_spec hl
  have ⟨val,wf⟩ := (cfgsBefore_spec hist hc hi).length
  have count : num σ e (natSub (committed.length d) (.int 1) d) =
      (((Model.Node.configurationHistory (decodeLog σ e n l)).filter (fun x => decide (x.index ≤ i))).length - 1 : Nat) := by
    rw [eval_natSub]
    change max ((Tm.eval σ _ e).i - 1) 0 = _
    rw [val]; simp; omega
  simpa only [Gen.activeConfigurations, reader_bind, pure_apply,
    Model.Node.activeConfigurations, ← List.map_drop]
    using hist.drop (wf_natSub wf .int) count

private theorem adjacent_snoc {α β : Type} (f : α → α → β) (xs : List α) (x : α)
    : (xs ++ [x]).zipWith f (xs ++ [x]).tail
      = xs.zipWith f xs.tail ++ xs.getLast?.toList.map (fun y => f y x) := by
  induction xs with
  | nil => rfl
  | cons a xs ih =>
      cases xs with
      | nil => rfl
      | cons b ys => simpa [List.zipWith] using congrArg (List.cons (f a b)) ih

private theorem zip_selected {α β : Type} (mask : Nat → Bool) (row : Nat → α)
    (pair : Nat → β) (f : α → α → β) (m : Nat)
    (hp
      : ∀ j < m,
          ∀ prev,
            ((List.range j).filter mask).getLast? = some prev
            → pair j = f (row prev) (row j))
    : (((List.range m).filter
          (fun j => mask j && decide (1 ≤ (List.range j).countP mask))).map
        pair)
      = (((List.range m).filter mask).map row).zipWith f
          (((List.range m).filter mask).map row).tail := by
  induction m with
  | zero => rfl
  | succ m ih =>
      have old := ih (fun j hj => hp j (by omega))
      rw [List.range_succ,List.filter_append,List.map_append,List.filter_append,List.map_append,old]
      cases flag : mask m
      · simp [flag]
      · simp only [List.filter_cons,flag,Bool.true_and,ite_true,List.filter_nil,List.map_cons,List.map_nil]
        rw [adjacent_snoc]; congr 1
        generalize he : (List.range m).filter mask = sel
        have count : (List.range m).countP mask = sel.length := by
          rw [List.countP_eq_length_filter,he]
        rw [count]
        cases eq : sel.getLast? with
        | none =>
            have : sel = [] := by simpa using eq
            rw [this]; rfl
        | some prev =>
            have pos : 1 ≤ sel.length := by cases sel <;> simp_all
            simp [pos,List.getLast?_map,eq,hp m (by omega) prev (he ▸ eq)]

private theorem zip_rows {ss l rows} (w : FilteredWF I B d ss l)
    (hr : RowsModel σ d e l rows)
    : RowsModel σ d e (l.zipTail d)
        (fun i =>
          (evalFields σ e (previousColumns l d)).map (fun v => v.atIdx i) ++ rows i) := by
  intro d' e' k i ext hk
  rw [zipTail_eq]
  simp only [reader_bind,pure_apply,reader_arrayMap]
  have prev := (wf_previousColumns w).eval_under σ e d ext
  have splitRows (a b : Array Tm) : evalFields σ e' (a++b) = evalFields σ e' a ++ evalFields σ e' b := by simp [evalFields]
  rw [splitRows,hr ext hk,← prev]
  simp [evalFields,hk,Array.map_map,Function.comp_def]

theorem FilteredRep.zipTail {ss l xs} (h : FilteredRep I B d σ e ss l xs)
    (hw : ∀ x ∈ xs, x.size = ss.size)
    : FilteredRep I B d σ e (ss ++ ss) (l.zipTail d) (xs.zipWith (· ++ ·) xs.tail) := by
  obtain ⟨mask,rows,hm,hr,hxs⟩ := h.model
  let prior (i : Int) := (evalFields σ e (previousColumns l d)).map (fun v => v.atIdx i)
  let pair (i : Int) := prior i ++ rows i
  let mask' (i : Int) := mask i && decide (1 ≤ (List.range i.toNat).countP (fun j : Nat => mask j))
  have hm' : MaskModel σ d e (l.zipTail d) mask' := by
    intro d' e' k i ext hk
    rw [zipTail_eq]
    apply eval_two_and σ e' d' (hm ext hk)
    simp only [eval_le,eval_int,int_i,eval_rankAt σ e' d' (hm.lift σ ext),num,hk]
    congr 2; apply propext; omega
  refine ⟨wf_zipTail h.wf,mask',pair,hm',zip_rows h.wf hr,?_⟩
  let m := (num σ e l.hi + 1).toNat
  have selected : (((List.range m).filter (fun j : Nat => mask j)).map (fun j : Nat => rows j)) = xs := by
    simpa [positions,List.filter_map,List.map_map,Function.comp_def,m] using hxs
  have allpairs := zip_selected (fun j : Nat => mask j) (fun j : Nat => rows j) (fun j : Nat => pair j) (· ++ ·) m
  rw [← selected]
  have hi : (l.zipTail d).hi = l.hi := by rw [zipTail_eq]
  simp only [positions,hi,List.filter_map,List.map_map,Function.comp_def]
  apply allpairs
  intro j hj prev old
  have selmem : prev ∈ (List.range j).filter (fun z : Nat => mask z) := by
    obtain ⟨ys,he⟩ := List.getLast?_eq_some_iff.mp old
    rw [he]; simp
  obtain ⟨pr,ms⟩ := List.mem_filter.mp selmem
  have pr' := List.mem_range.mp pr
  have width : (rows prev).size = ss.size := hw _ (by rw [← selected]; exact List.mem_map.mpr ⟨prev,List.mem_filter.mpr ⟨List.mem_range.mpr (by omega),ms⟩,rfl⟩)
  have prev' : previousIndex mask j = some prev := by simpa [previousIndex,List.getLast?_filter] using old
  apply congrArg (· ++ rows j)
  change (evalFields σ e (previousColumns l d)).map (fun v => v.atIdx j) = rows prev
  apply Array.ext
  · simp [evalFields,previousColumns,h.wf.dflt.width,width]
  · intro f _ hf
    have hf' : f < l.dflt.size := by rw [h.wf.dflt.width,← width]; exact hf
    simpa [evalFields,previousColumns,prev',getElem!_pos, hf] using eval_previousColumn σ e d hm hr (j : Int) f

/-! Search predicates need only preserve truth on rows, not sort arbitrary ill-typed
    records supplied outside the filtered sequence. -/

theorem FilteredRep.findField {ss l xs} {q : Array Tm → GM Tm}
    (h : FilteredRep I B d σ e ss l xs) (pred : Array Value → Bool)
    (hq
      : ∀ {d' e' r}, Under d e d' e' → ((q r d').eval σ e').b = pred (evalFields σ e' r))
    (f : Nat)
    : optionValue σ e (l.findF? q f d) = (xs.find? pred).map (fun row => row[f]!) := by
  obtain ⟨mask,rows,hm,hr,hxs⟩ := h.model
  let p := fun i => mask i && pred (rows i)
  have read (i : Int) : (atBound σ e d (fun k => l.maskedElem k q) i).b = p i := by
    have ext := (Under.refl e d).child (.int i)
    have idx : (boundVar d .int).eval σ (assign e d (.int i)) = .int i := by simp
    simp only [atBound,eval_maskedElem,hm ext idx,hq ext,hr ext idx,p]; rfl
  have present : ((l.any q d).eval σ e).b = (positions σ e l).any p := by
    change ((foldAny (.int 0) l.hi (fun k => l.maskedElem k q) d).eval σ e).b = _
    rw [eval_foldAny]
    change (slots 0 _).any (fun i => (atBound σ e d (fun k => l.maskedElem k q) i).b) = _
    simp [read,positions,slots,num]
  have found : xs.find? pred = ((positions σ e l).find? p).map rows := by
    simp [← hxs,List.find?_map,List.find?_filter,p,Function.comp_def]
  change (if ((l.any q d).eval σ e).b then some ((foldFirst (.int 0) l.hi (fun k => l.maskedElem k q) (fun k => do return (← l.elem k)[f]!) l.dflt[f]! d).eval σ e) else none) = _
  rw [present,eval_foldFirst,eval_foldWith,found]
  simp only [foldValue,eval_int,int_i,Int.sub_zero,Int.zero_add]
  change (if (positions σ e l).any p then some ((((positions σ e l).find? (fun i => (atBound σ e d (fun k => l.maskedElem k q) i).b)).map
    (atBound σ e d (fun k => do return (← l.elem k)[f]!))).getD _) else none) = _
  simp only [read,← List.isSome_find?]
  cases (positions σ e l).find? p <;> simp
  exact at_rowField σ e d hr _ f

private theorem suffix_at {α : Type} [Inhabited α] (a b : Array α) {j : Nat}
    (hj : j < b.size)
    : (a ++ b)[a.size + j]! = b[j]! := by
  have h : a.size+j < (a++b).size := by simp; omega
  rw [getElem!_pos (a++b) _ h,Array.getElem_append_right (by omega : a.size ≤ a.size+j)]
  simp [getElem!_pos,hj]

private theorem cfg_sort_bit {id : Nat} (h : id < n)
    : C_NODES + id < (cfgSorts n).size ∧ (cfgSorts n)[C_NODES + id]! = .bool := by
  constructor
  · simp [C_NODES,cfgSorts,h]
  · simp [cfgSorts,C_NODES,getElem!_pos,h]

private theorem cfg_bit (c : Model.Node.Configuration) {id : Nat} (h : id < n)
    : (cfgValues n c)[C_NODES + id]! = .bool (decide (id ∈ c.nodes)) := by
  unfold cfgValues
  rw [show C_NODES = (#[Value.int c.index]).size from rfl, suffix_at _ _ (by simpa using h)]
  simp [get_ofFn h]

theorem retirementIndex_spec {l : SList} (hl : LogEnc I B d σ e n l) {id : Nat}
    (hid : id < n)
    : let o := retirementIndexInLog ⟨n⟩ id l d
      optionValue σ e o
        = (Model.Node.retirementIndexInLog id (decodeLog σ e n l)).map
            (fun i : Nat => Value.int i)
      ∧ OptWF I B d .int o := by
  let hist := configurationHistory ⟨n⟩ l
  let cs := Model.Node.configurationHistory (decodeLog σ e n l)
  let ss := cfgSorts n
  let w := ss.size
  let j := C_NODES+id
  let f := w + C_INDEX
  let test (r : Array Tm) : GM Tm := do andL [r[j]!, ← notT r[w+j]!]
  let pred (r : Array Value) := r[j]!.b && r[w+j]!.neg
  let row (p : Model.Node.Configuration × Model.Node.Configuration) := cfgValues n p.1 ++ cfgValues n p.2
  have histW : hist.dflt.size = w := (wf_configurationHistory hl.wf).dflt.width
  have rwid (c : Model.Node.Configuration) : (cfgValues n c).size = w := by simp [cfgValues,w,ss,cfgSorts]
  have hw (r : Array Value) (hr : r ∈ cs.map (cfgValues n)) : r.size = w := by
    obtain ⟨c,_,rfl⟩ := List.mem_map.mp hr; exact rwid c
  have pairs := (configurations_spec hl).zipTail hw
  have model : FilteredRep I B d σ e (ss++ss) (hist.zipTail d) ((cs.zip cs.tail).map row) := by
    simpa only [← List.map_tail,List.zipWith_map,List.zip_eq_zipWith,List.map_zipWith,row]
      using pairs
  obtain ⟨hj,sortJ⟩ := cfg_sort_bit hid
  obtain ⟨h0,sort0⟩ := cfg_sort_index n
  have hj' : j < w := hj
  have h0' : C_INDEX < w := h0
  have firstSort : (ss++ss)[j]! = .bool := (append_at ss ss hj).trans sortJ
  have nextSort : (ss++ss)[w+j]! = .bool := (suffix_at ss ss hj).trans sortJ
  have idxSort : (ss++ss)[f]! = .int := (suffix_at ss ss h0).trans sort0
  have wf : RowFnWF I B d (ss++ss) .bool test := by
    intro B' d' r _ hr
    apply wf_andL
    intro t ht; simp only [List.mem_cons,List.not_mem_nil,or_false] at ht
    rcases ht with rfl | rfl
    · exact firstSort ▸ hr.field j (by simp; change j < w+w; omega)
    · exact wf_not (nextSort ▸ hr.field (w+j) (by simp only [Array.size_append]; change w+j < w+w; omega))
  have de : ∀ {d' e' r}, Under d e d' e' → ((test r d').eval σ e').b = pred (evalFields σ e' r) := by
    intros; simp only [test,pred,reader_bind,eval_and,List.all_cons,List.all_nil,Bool.and_true,eval_not,evalFields_getBang]; rfl
  have left (c c' : Model.Node.Configuration) : (row (c,c'))[j]! = .bool (decide (id ∈ c.nodes)) :=
    (append_at _ _ (rwid c ▸ hj')).trans (cfg_bit c hid)
  have right (c c' : Model.Node.Configuration) {k : Nat} (hk : k < w) :
      (row (c,c'))[w+k]! = (cfgValues n c')[k]! := by
    simpa only [row,rwid] using suffix_at (cfgValues n c) (cfgValues n c') (rwid c' ▸ hk)
  have testEq : pred ∘ row = fun p => decide (id ∈ p.1.nodes ∧ id ∉ p.2.nodes) := by
    funext ⟨c,c'⟩; simp [pred,left,right c c' hj',cfg_bit c' hid,j,Value.b,Value.neg]
  have ew := model.findField (q := test) pred de f
  have run : retirementIndexInLog ⟨n⟩ id l d = (hist.zipTail d).findF? test f d := by
    simp only [retirementIndexInLog,reader_bind,test,f,j,← histW,hist,Nat.add_assoc]
  dsimp only []
  rw [run]
  constructor
  · rw [show optionValue σ e ((hist.zipTail d).findF? test f d) = _ from ew]
    rw [List.find?_map,testEq]
    unfold Model.Node.retirementIndexInLog
    rw [Option.map_map,Option.map_map]
    apply Option.map_congr
    rintro ⟨c,c'⟩ _; exact (right c c' h0').trans (cfg_index c')
  · exact idxSort ▸ wf_findF model.wf wf (by simp only [Array.size_append]; change w+C_INDEX < w+w; omega)

private theorem find_congr {α : Type} (xs : List α) {p q : α → Bool}
    (h : ∀ x ∈ xs, p x = q x)
    : xs.find? p = xs.find? q := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
      simp only [List.find?_cons,h x (by simp),ih (fun y hy => h y (by simp [hy]))]

private theorem wf_firstLogField {l k f} (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    (hk : TmWF I B d k .int) (hf : f < (Ctx.entrySrts ⟨n⟩).size)
    (hs : (Ctx.entrySrts ⟨n⟩)[f]! = .bool)
    : OptWF I B d .int (firstLogIndexAfter l k (fun r => pure r[f]!) d) := by
  apply wf_findIdx hl
  intro B' d' row idx ext hr hi
  apply wf_andL
  intro t ht; simp only [List.mem_cons,List.not_mem_nil,or_false] at ht
  rcases ht with rfl | rfl
  · exact wf_lt (hk.weaken ext.depth ext.slot) hi
  · exact hs ▸ hr.field f hf

theorem firstLogField_spec {l k} {f after : Nat} (hl : LogEnc I B d σ e n l)
    (hk : TmWF I B d k .int) (ha : num σ e k = after)
    (pred : Model.Node.EntryContent → Bool)
    (hf : ∀ x, (entryFields n x)[f]!.b = pred x.content)
    : optionValue σ e (firstLogIndexAfter l k (fun r => pure r[f]!) d)
      = (Model.Node.firstLogIndexAfter (decodeLog σ e n l) after pred).map
          (fun i : Nat => Value.int i) := by
  let xs := decodeLog σ e n l
  letI : Inhabited Model.Node.Entry := ⟨⟨0,.signature⟩⟩
  have zipped : xs.zipIdx 1 = (List.range xs.length).map (fun j => (xs[j]!,j+1)) := by
    apply List.ext_getElem
    · simp
    · intro i h _; have hi : i < xs.length := by simpa using h
      simp [hi,Nat.add_comm]
  let body (t : Tm) : GM Tm := do
    let r ← l.get t
    let idx ← addK t 1
    andL [← lt k idx,r[f]!]
  have probe (j : Nat) (hj : j < xs.length) :
      (atBound σ e d body j).b = (decide (after < j+1) && pred xs[j]!.content) := by
    let env := assign e d (.int j)
    let t := boundVar d .int
    have key : t.eval σ env = .int j := by simp [t,env]
    have ext := (Under.refl e d).child (.int j)
    have row : rowAt σ e l j = entryFields n xs[j] := by
      simpa [xs,decodeLog,EntryMasked]
        using hl.masked j (by simpa [xs,decodeLog_length] using hj)
    let r : Array Tm := l.get t (d+1)
    have test : (r[f]!.eval σ env).b = pred xs[j]!.content := by
      dsimp only [r]
      rw [← evalFields_getBang,show evalFields σ env (l.get t (d+1)) = rowAt σ e l j from at_getRow σ e d hl.wf _,row,hf,getElem!_pos xs j hj]
    change ((andL [lt k (addK t 1 (d+1)) (d+1),r[f]!] (d+1)).eval σ env).b = _
    rw [eval_and]
    have same : k.eval σ env = k.eval σ e := ext.eval σ hk
    simp only [List.all_cons,List.all_nil,Bool.and_true,test,eval_lt,eval_addK,key,int_i,same]
    change (decide (num σ e k < (j:Int)+1) && pred xs[j]!.content) = _
    simp only [ha,show ((after:Int) < (j:Int)+1) ↔ (after < j+1) by omega]
  change optionValue σ e (l.findIdx? 1 _ d) = _
  rw [eval_findIdx]
  change ((slots 0 (num σ e l.len).toNat).find? (fun i => (atBound σ e d body i).b)).map _ = _
  change _ = (Model.Node.firstLogIndexAfter xs after pred).map (fun i : Nat => Value.int i)
  rw [Model.Node.firstLogIndexAfter,zipped,List.find?_map]
  simp only [slots,Int.zero_add,← decodeLog_length (n := n),List.find?_map,Option.map_map]
  have eq := find_congr (List.range xs.length) (p := fun j : Nat => (atBound σ e d body j).b)
    (q := fun j => decide (after < j+1) && pred xs[j]!.content) (fun j hj => probe j (List.mem_range.mp hj))
  simp only [Function.comp_def]
  rw [eq]
  apply Option.map_congr
  intro j _; simp

def phaseCode : Model.Node.MembershipState → Int
  | .noRetirementObserved => PHASE_ACTIVE
  | .retirementOrdered => PHASE_ORDERED
  | .retirementSigned => PHASE_SIGNED
  | .retirementCompleted => PHASE_COMPLETED
  | .retiredCommitted => PHASE_RETIRED_COMMITTED

private def classify (idx signed : Option Nat) (s : Model.Node.NodeState)
    : Model.Node.MembershipState :=
  match idx with
  | none => .noRetirementObserved
  | some k =>
      if s.retiredCommittedIndex.isSome then
        .retiredCommitted
      else if k ≤ s.commitIndex then
        .retirementCompleted
      else if signed.isSome then
        .retirementSigned
      else
        .retirementOrdered

structure RetirementSpec (I B : SortEnv) (d : Nat) (σ e : Assignment) (r : SRetirement)
    (info : Model.Node.RetirementInfo)
    : Prop where
  index : optionValue σ e r.index = info.index.map (fun i : Nat => Value.int i)
  committable
    : optionValue σ e r.committableIndex
      = info.committableIndex.map (fun i : Nat => Value.int i)
  phase : r.phase.eval σ e = .int (phaseCode info.phase)
  wfIdx : OptWF I B d .int r.index
  wfCommit : OptWF I B d .int r.committableIndex
  wfPhase : TmWF I B d r.phase .int

theorem retirement_spec {s : SNode} {limit id : Nat} (hs : NodeEnc I B d σ e n limit s)
    (hid : id < n)
    : RetirementSpec I B d σ e (s.retirement ⟨n⟩ id d)
        ((decodeNode σ e n s).retirement id) := by
  let l := s.log
  let state := decodeNode σ e n s
  let idx := retirementIndexInLog ⟨n⟩ id l d
  let sig (r : Array Tm) : GM Tm := pure r[E_SIG]!
  let after := firstLogIndexAfter l idx.val sig d
  let cm := andL [idx.isSome,after.isSome] d
  obtain ⟨idxEval,idxW⟩ := retirementIndex_spec hs.log hid
  have wAfter : OptWF I B d .int after := wf_firstLogField hs.log.wf idxW.val (width_sig n) (sort_sig n)
  have wcm : TmWF I B d cm .bool := wf_two_and idxW.flag wAfter.flag
  let concrete := Model.Node.retirementIndexInLog id state.log
  have ix : optionValue σ e idx = concrete.map (fun i : Nat => Value.int i) := idxEval
  have ixSome : (idx.isSome.eval σ e).b = concrete.isSome := by rw [← option_isSome,ix,Option.isSome_map]
  have afterEq {k : Nat} (has : concrete = some k) :
      optionValue σ e after = (Model.Node.firstLogIndexAfter state.log k Model.Node.EntryContent.isSignature).map (fun i : Nat => Value.int i) := by
    have hx : (idx.isSome.eval σ e).b = true := by rw [ixSome,has]; rfl
    have val := ix
    simp only [optionValue,hx,ite_true,has,Option.map_some,Option.some.injEq] at val
    exact firstLogField_spec hs.log idxW.val (congrArg Value.i val) _ (fun x => by rw [field_sig]; rfl)
  let info := state.retirement id
  have com : optionValue σ e ⟨cm,after.val⟩ = info.committableIndex.map (fun i : Nat => Value.int i) := by
    change _ = (concrete.bind (fun k => Model.Node.firstLogIndexAfter state.log k Model.Node.EntryContent.isSignature)).map (fun i : Nat => Value.int i)
    cases h : concrete with
    | none =>
        have no : (idx.isSome.eval σ e).b = false := by rw [ixSome,h]; rfl
        simp only [optionValue,cm,eval_and,List.all_cons,List.all_nil,no,Bool.false_and]; rfl
    | some k =>
        have yes : (idx.isSome.eval σ e).b = true := by rw [ixSome,h]; rfl
        simpa only [optionValue,cm,eval_and,List.all_cons,List.all_nil,yes,Bool.true_and,
          Bool.and_true,Option.bind_some]
          using afterEq h
  have cSome : (cm.eval σ e).b = info.committableIndex.isSome := by
    simpa only [option_isSome,Option.isSome_map] using congrArg Option.isSome com
  let rci := le (.int 0) s.rci d
  let leCi := le idx.val s.ci d
  have rciEq : (rci.eval σ e).b = state.retiredCommittedIndex.isSome := by
    simp only [rci,eval_le,eval_int,int_i,Value.b]
    change decide (0 ≤ num σ e s.rci) = (decodeOpt (num σ e s.rci)).isSome
    by_cases h : num σ e s.rci < 0 <;> simp [decodeOpt,h] <;> omega
  have phase (k : Nat) (h : concrete = some k) : (leCi.eval σ e).b = decide (k ≤ state.commitIndex) := by
    have yes : (idx.isSome.eval σ e).b = true := by rw [ixSome,h]; rfl
    have v := ix
    simp only [optionValue,yes,ite_true,h,Option.map_some,Option.some.injEq] at v
    have ci : num σ e s.ci = state.commitIndex := (Int.toNat_of_nonneg hs.naturals.2).symm
    simp only [leCi,eval_le,v,int_i,Value.b]
    change decide ((k : Int) ≤ num σ e s.ci) = _
    rw [ci]; simp
  refine ⟨ix,com,?_,idxW,⟨wcm,wAfter.val⟩,?_⟩
  · change (iteT idx.isSome (iteT rci (.int _) (iteT leCi (.int _) (iteT cm (.int _) (.int _) d) d) d) (.int _) d).eval σ e = _
    change _ = Value.int (phaseCode (classify concrete info.committableIndex state))
    cases h : concrete with
    | none => simp [eval_ite,ixSome,h,phaseCode,classify]
    | some k =>
        simp only [eval_ite,ixSome,h,Option.isSome_some,ite_true,rciEq,phase k h,cSome,decide_eq_true_eq,eval_int,classify]
        split <;> first | rfl | split <;> first | rfl | split <;> rfl
  · exact wf_ite idxW.flag (wf_ite (wf_le .int (hs.wf.ints _ (by simp))) .int
      (wf_ite (wf_le idxW.val (hs.wf.ints _ (by simp))) .int (wf_ite wcm .int .int))) .int

def valueBits (r : Array Value) := decodeBits r.size (fun i => r[i]!.b)

private theorem valueBits_eval (r : Array Tm)
    : valueBits (evalFields σ e r) = decodeSet σ e r := by
  simp [valueBits,decodeSet,evalFields_getBang,show (evalFields σ e r).size = r.size by simp [evalFields]]

private theorem inter_anyWidth (a b : SSet)
    : decodeSet σ e (SSet.inter a b d) = decodeSet σ e a ∩ decodeSet σ e b := by
  ext i; by_cases ha : i < a.size <;> by_cases hb : i < b.size
  all_goals simp [SSet.inter, ha, hb, getElem!_pos, Nat.lt_min, CCF.Finset.mem_inter]

def ConfigWithin (n : Nat) (c : Model.Node.Configuration) := ∀ j ∈ c.nodes, j < n

private theorem cfg_nodes (c : Model.Node.Configuration) (h : ConfigWithin n c)
    : valueBits ((cfgValues n c).extract C_NODES (C_NODES + n)) = c.nodes := by
  ext j
  have size : ((cfgValues n c).extract C_NODES (C_NODES+n)).size = n := by simp [cfgValues,C_NODES]
  simp only [valueBits,mem_decodeBits,size]
  by_cases hj : j < n
  · rw [getElem!_pos ((cfgValues n c).extract _ _) j (by rw [size]; exact hj),Array.getElem_extract]
    have h' : C_NODES+j < (cfgValues n c).size := by simp [C_NODES,cfgValues,hj]
    rw [← getElem!_pos (cfgValues n c) _ h',cfg_bit c hj]; simp [hj,Value.b]
  · simp [hj,show j ∉ c.nodes from fun mem => hj (h _ mem)]

private theorem bits_under {support : SSet} (hw : BitsWF I B d support) {e' d'}
    (ext : Under d e d' e')
    : decodeSet σ e' support = decodeSet σ e support := by
  ext j; by_cases h : j < support.size
  · simp [h,getElem!_pos,ext.eval σ (hw support[j] (Array.getElem_mem ..))]
  · simp [h]

private def rawMajority (n : Nat) (support : CCF.Finset Nat) (r : Array Value) : Bool :=
  let members := valueBits (r.extract C_NODES (C_NODES + n))
  decide (members.card < (support ∩ members).card * 2)

private theorem row_majority {support : SSet} (hw : BitsWF I B d support)
    : RowModel σ d e (hasConfigurationMajority ⟨n⟩ support)
        (fun r => .bool (rawMajority n (decodeSet σ e support) r)) := by
  intro d' e' r ext
  let a := r.extract C_NODES (C_NODES+n)
  have nodes : valueBits ((evalFields σ e' r).extract C_NODES (C_NODES+n)) = decodeSet σ e' a := by
    rw [← valueBits_eval]; simp [evalFields,a,Array.map_extract]
  change (lt (countT a d') (doubleT (countT (SSet.inter support a d') d') d') d').eval σ e' = _
  simp only [rawMajority,nodes,eval_lt,eval_double,int_i,decode_card,inter_anyWidth,bits_under hw ext]
  congr 2; apply propext; omega

private theorem wf_majority {support : SSet} (hw : BitsWF I B d support)
    : RowFnWF I B d (cfgSorts n) .bool (hasConfigurationMajority ⟨n⟩ support) := by
  intro B' d' r ext hr
  let a := r.extract C_NODES (C_NODES+n)
  have wa : FieldsWF I B' d' (Array.replicate n .bool) a :=
    wf_cfgBits hr (fun j hj => cfg_sort_bit hj) (by simp [cfgSorts,C_NODES])
  have bits : BitsWF I B' d' a := by
    intro t ht; obtain ⟨j,hj,rfl⟩ := Array.mem_iff_getElem.mp ht
    have h : j < n := by simpa [wa.width] using hj
    simpa [getElem!_pos,hj,h] using wa.field j (by simpa using h)
  exact wf_lt (wf_count bits)
    (wf_double
      (wf_count (wf_inter (fun t ht => (hw t ht).weaken ext.depth ext.slot) bits)))

theorem quorum_spec {l : SFiltered} {cs : List Model.Node.Configuration} {support : SSet}
    (h : FilteredRep I B d σ e (cfgSorts n) l (cs.map (cfgValues n)))
    (hc : ∀ c ∈ cs, ConfigWithin n c) (hw : BitsWF I B d support)
    : (hasQuorum ⟨n⟩ l support d).eval σ e
        = .bool (decide (Model.Node.hasQuorum cs (decodeSet σ e support)))
      ∧ TmWF I B d (hasQuorum ⟨n⟩ l support d) .bool := by
  obtain ⟨mask,rows,hm,hr,he⟩ := h.model
  let all := l.all (hasConfigurationMajority ⟨n⟩ support) d
  let any := l.any (fun _ => pure (.bool true)) d
  let p := rawMajority n (decodeSet σ e support)
  have pa : any.eval σ e = .bool (!cs.isEmpty) := by
    have ev := eval_filteredAny σ e d hm hr (q := fun _ => pure (.bool true)) (pred := fun _ => true) (fun _ => rfl)
    have eq := congrArg List.isEmpty he
    simp only [List.isEmpty_map] at eq
    have allTrue (xs : List Int) : (xs.any fun _ => true) = !xs.isEmpty := by cases xs <;> rfl
    exact congrArg Value.bool (ev.trans ((allTrue _).trans (congrArg (!·) eq)))
  have qa : (all.eval σ e).b = cs.all (fun c => decide (Model.Node.hasConfigurationMajority (decodeSet σ e support) c)) := by
    have ev := eval_filteredAll σ e d hm hr (row_majority (n := n) hw)
    change (all.eval σ e).b = ((positions σ e l).filter mask).all (fun i => p (rows i)) at ev
    rw [ev]
    have eq := congrArg (fun rs : List (Array Value) => rs.all p) he
    simp only [List.all_map,Function.comp_def] at eq
    rw [eq]
    apply Bool.eq_iff_iff.mpr
    simp only [List.all_eq_true]
    have same (x : Model.Node.Configuration) (hx : x ∈ cs) : p (cfgValues n x) = decide (Model.Node.hasConfigurationMajority (decodeSet σ e support) x) := by
      simp [p,rawMajority,cfg_nodes x (hc x hx),Model.Node.hasConfigurationMajority]
    grind
  have qall : all.eval σ e = .bool ((all.eval σ e).b) := rfl
  change (andL [any,all] d).eval σ e = _ ∧ _
  constructor
  · rw [eval_two_and σ e d pa (qall.trans (congrArg Value.bool qa))]
    congr 1; apply Bool.eq_iff_iff.mpr; cases cs <;> simp [Model.Node.hasQuorum]
  · exact wf_two_and (wf_filteredAny h.wf (fun _ _ => TmWF.bool)) (wf_filteredAll h.wf (wf_majority hw))

def NodeWithin (n : Nat) (s : Model.Node.NodeState) : Prop :=
  (∀ x ∈ s.log, EntryWithin n x)
  ∧ (∀ j, s.votedFor = some j → j < n)
  ∧ (∀ j ∈ s.votesGranted, j < n)
  ∧ (∀ j ∈ s.preVotesGranted, j < n)

def InputWithin (n : Nat) : Model.Node.Input → Prop
  | .initAsBackup xs => ∀ x ∈ xs, EntryWithin n x
  | .append xs => ∀ x ∈ xs, EntryWithin n ⟨0,x.content⟩ ∧ ∀ p ∈ x.flushes, p.1 < n
  | .sendEntries dst _ => dst < n
  | .timeout _ | .nominateSuccessor => True

def MessageWithin (n : Nat) : Model.Node.Message → Prop
  | .appendEntriesRequest r => ∀ x ∈ r.entries, EntryWithin n x
  | _ => True

theorem StepSimulates.congr {bound m m' c c'} (h : StepSimulates I B d σ e n bound m c)
    (hm : m' {} d = m {} d) (hc : c' {} = c {})
    : StepSimulates I B d σ e n bound m' c' := by
  constructor
  · rw [hm,hc]; exact h.guardExact
  · rw [hm,hc]; exact h.success
  · rw [hm]; exact h.stateEnc
  · rw [hm]; exact h.effectsWF
  · rw [hm]; exact h.messages

theorem act_initAsBackup_spec {s : SNode} {limit bound self : Nat}
    (hs : NodeEnc I B d σ e n limit s) (xs : List Model.Node.Entry)
    (hx : InputWithin n (.initAsBackup xs)) (ho : limit ≤ bound) (he : xs.length ≤ bound)
    : StepSimulates I B d σ e n bound (Gen.act ⟨n⟩ self s (.initAsBackup xs))
        (Model.Node.step (.record self) self (decodeNode σ e n s)
          (.internal (.initAsBackup xs))) := by
  have ⟨de,hl,_⟩ := literalLog_spec (I := I) (B := B) (σ := σ) (e := e) (d := d) xs hx
  have len := log_length hl
  rw [de] at len
  exact (initAsBackup_spec hs hl ho (by rw [len]; omega)).congr rfl (by rw [de]; rfl)

theorem decodeLog_within (l : SList) : ∀ x ∈ decodeLog σ e n l, EntryWithin n x := by
  intro x hx; obtain ⟨_,_,rfl⟩ := List.mem_map.mp hx; exact decodeEntry_within _ _

theorem decodeNode_within {s : SNode} {limit : Nat} (hs : NodeEnc I B d σ e n limit s)
    : NodeWithin n (decodeNode σ e n s) := by
  constructor
  · exact decodeLog_within _
  refine ⟨?_,?_,?_⟩
  · intro j hj
    change decodeOpt (num σ e s.vf) = some j at hj
    unfold decodeOpt at hj; split at hj
    · contradiction
    · rw [← Option.some.inj hj]
      apply Int.ofNat_lt.mp
      rw [Int.toNat_of_nonneg (by omega)]
      exact hs.votedFor.2
  · intro j hj; have w := (hs.votes s.votes (by simp)).1
    rw [← w]; exact ((mem_decodeSet σ e).mp hj).1
  · intro j hj; have w := (hs.votes s.pv (by simp)).1
    rw [← w]; exact ((mem_decodeSet σ e).mp hj).1

theorem history_within {xs : List Model.Node.Entry} (h : ∀ x ∈ xs, EntryWithin n x)
    : ∀ c ∈ Model.Node.configurationHistory xs, ConfigWithin n c := by
  intro c hc
  obtain ⟨⟨x,i⟩,hx,he⟩ := List.mem_filterMap.mp hc
  have mx : x ∈ xs := by rw [← List.zipIdx_map_fst 1 xs]; exact List.mem_map.mpr ⟨(x,i),hx,rfl⟩
  simp only [Option.map_eq_some_iff] at he
  obtain ⟨nodes,present,rfl⟩ := he
  intro j hj; apply h x mx; apply CCF.Finset.mem_union.mpr
  exact .inl (by simpa [present] using hj)

theorem active_within {xs : List Model.Node.Entry} (h : ∀ x ∈ xs, EntryWithin n x)
    (ci : Nat)
    : ∀ c ∈ Model.Node.activeConfigurations xs ci, ConfigWithin n c :=
  fun c hc => history_within h c (List.mem_of_mem_drop hc)

theorem mem_configMembers (cs : List Model.Node.Configuration) (j : Nat)
    : j ∈ Model.Node.configurationMembers cs ↔ ∃ c ∈ cs, j ∈ c.nodes := by
  have aux (acc : CCF.Finset Nat)
      : j ∈ cs.foldl (fun (s : CCF.Finset Nat) c => s ∪ c.nodes) acc
        ↔ j ∈ acc ∨ ∃ c ∈ cs, j ∈ c.nodes := by
    induction cs generalizing acc with
    | nil => simp
    | cons c cs ih => simp [ih,CCF.Finset.mem_union]; grind
  simpa [Model.Node.configurationMembers] using aux ∅

structure SetRep (I B : SortEnv) (d : Nat) (σ e : Assignment) (n : Nat) (bits : SSet)
    (set : CCF.Finset Nat)
    : Prop where
  width : bits.size = n
  wf : BitsWF I B d bits
  sorted : ∀ t ∈ bits, (t.eval σ e).hasSort .bool
  value : decodeSet σ e bits = set

theorem configurationMembers_spec {l : SFiltered} {cs : List Model.Node.Configuration}
    (h : FilteredRep I B d σ e (cfgSorts n) l (cs.map (cfgValues n)))
    (hc : ∀ c ∈ cs, ConfigWithin n c)
    : SetRep I B d σ e n (configurationMembers ⟨n⟩ l d)
        (Model.Node.configurationMembers cs) := by
  obtain ⟨mask,rows,hm,hr,he⟩ := h.model
  change SetRep _ _ _ _ _ _ (l.unionAt C_NODES n d) _
  refine ⟨
    by simp [unionAt_fields],
    wf_unionAt h.wf _ _ (fun j hj => cfg_sort_bit hj),?_,?_
  ⟩
  · intro t ht; rw [unionAt_fields] at ht
    simp at ht; obtain ⟨_,_,rfl⟩ := ht; trivial
  · rw [eval_unionAt σ e d hm hr]
    ext j; rw [mem_decodeBits,mem_configMembers]
    have eq := congrArg (fun rs : List (Array Value) => rs.any (fun r => r[C_NODES+j]!.b)) he
    simp only [List.any_map,Function.comp_def] at eq
    rw [eq]
    by_cases hj : j < n
    · simp [hj,cfg_bit _ hj,Value.b]
    · simp [hj]; intro c h' mem; exact hj (hc c h' j mem)

theorem activeMembers_spec {s : SNode} {limit : Nat} (hs : NodeEnc I B d σ e n limit s)
    : SetRep I B d σ e n (s.activeMembers ⟨n⟩ d) (decodeNode σ e n s).activeMembers := by
  apply configurationMembers_spec
  · exact activeConfigurations_spec hs.log (hs.wf.ints _ (by simp)) (Int.toNat_of_nonneg hs.naturals.2).symm
  · exact active_within (decodeLog_within _) _

private def commitTrial (n self : Nat) (s : SNode) (members : SSet) (index ci : Tm)
    : GM Tm := do
  let cfg := (← activeConfigurations ⟨n⟩ s.log ci).filter (fun r => le r[C_INDEX]! index)
  let voters ←
    SSet.filter members (fun j => do orL [.bool (j == self), ← le index s.mi[j]!])
  let ok ←
    andL
      [
        ← lt ci index,
        ← isSignatureAt s.log index,
        ← eqT (← termAt s.log index) s.ct,
        ← hasQuorum ⟨n⟩ cfg voters
      ]
  iteT ok index ci

private def concreteTrial (self : Nat) (s : Model.Node.NodeState) (ci index : Nat)
    : Nat :=
  let voters := s.activeMembers.filter (fun j => j = self ∨ s.matchIndex j ≥ index)
  let cfg := (Model.Node.activeConfigurations s.log ci).filter (fun x => x.index ≤ index)
  if ci < index
      ∧ Model.Node.isSignatureAt s.log index = true
      ∧ Model.Node.termAt s.log index = s.currentTerm
      ∧ Model.Node.hasQuorum cfg voters then
    index
  else
    ci

private theorem peer_at {a : Array Tm} {id : Nat} (h : id < a.size)
    : decodePeer (evalFields σ e a) id = (num σ e a[id]!).toNat := by
  simp [decodePeer,evalFields,num,getElem!_pos,h]

private theorem commit_trial {s : SNode} {limit self : Nat}
    (hs : NodeEnc I B d σ e n limit s) {B' e' d' index ci} (hb : Extends B d B' d')
    (he : Under d e d' e') (wi : TmWF I B' d' index .int) (wc : TmWF I B' d' ci .int)
    {i c : Nat} (hi : index.eval σ e' = .int i) (hc : ci.eval σ e' = .int c)
    : let t := commitTrial n self s (s.activeMembers ⟨n⟩ d) index ci d'
      t.eval σ e' = .int (concreteTrial self (decodeNode σ e n s) c i)
      ∧ TmWF I B' d' t .int := by
  let state := decodeNode σ e n s
  let mem := s.activeMembers ⟨n⟩ d
  let pred (j : Nat) : GM Tm := do orL [.bool (j == self), ← le index s.mi[j]!]
  let voters := SSet.filter mem pred d'
  let rep := state.activeMembers.filter (fun j => j = self ∨ state.matchIndex j ≥ i)
  let cfg := (activeConfigurations ⟨n⟩ s.log ci d').filter (fun r => le r[C_INDEX]! index)
  let cs := (Model.Node.activeConfigurations state.log c).filter (fun x => x.index ≤ i)
  obtain ⟨hl,lg⟩ := under_log hs.log hb he
  have conf : FilteredRep I B' d' σ e' (cfgSorts n) cfg (cs.map (cfgValues n)) := by
    simpa only [cfg,cs,state,decodeNode,lg]
      using cfgsBefore_spec (activeConfigurations_spec hl wc (congrArg Value.i hc)) wi
        (congrArg Value.i hi)
  have hm := activeMembers_spec hs
  have memW : BitsWF I B' d' mem := fun t ht => (hm.wf _ ht).weaken hb.depth hb.slot
  have memD : decodeSet σ e' mem = state.activeMembers := (bits_under hm.wf he).trans hm.value
  obtain ⟨⟨size,vals⟩,nonneg⟩ := hs.peers s.mi (by simp)
  have peer {j : Nat} (hj : j < n) :
      (s.mi[j]!).eval σ e' = .int (state.matchIndex j) ∧ TmWF I B' d' s.mi[j]! .int := by
    have h : j < s.mi.size := size ▸ hj
    have inM : s.mi[j]! ∈ s.mi := by simp [getElem!_pos,h]
    have enc := vals _ inM
    refine ⟨?_,enc.wf.weaken hb.depth hb.slot⟩
    rw [he.eval σ enc.wf,value_int enc.sorted]
    change Value.int (num σ e s.mi[j]!) = Value.int (decodePeer (evalFields σ e s.mi) j)
    rw [peer_at h,Int.toNat_of_nonneg (nonneg _ inM)]
  have wv : BitsWF I B' d' voters := wf_filter memW (fun j hj => wf_two_or TmWF.bool (wf_le wi (peer (hm.width ▸ hj)).2))
  have ev : decodeSet σ e' voters = rep := by
    rw [show decodeSet σ e' voters = _ from decode_filter σ e' d' mem pred,memD]
    ext j
    simp only [rep,CCF.Finset.mem_filter]
    constructor <;> rintro ⟨hmj,hp⟩ <;> refine ⟨hmj,?_⟩
    all_goals
      have key := peer (hm.width ▸ ((mem_decodeSet σ e').mp (memD ▸ hmj)).1)
      have pe : ((pred j d').eval σ e').b = decide (j = self ∨ state.matchIndex j ≥ i) := by
        change ((orL [_,_] d').eval σ e').b = _
        rw [eval_or]; simp [hi,key.1,Value.b]
        apply Bool.eq_iff_iff.mpr; simp
      simpa only [pe,decide_eq_true_eq] using hp
  have bounded : ∀ x ∈ cs, ConfigWithin n x := fun x hx => active_within (decodeLog_within _) c x (List.mem_filter.mp hx).1
  have ⟨qu,qw⟩ := quorum_spec conf bounded wv
  rw [ev] at qu
  have termE := termAt_spec hl (congrArg Value.i hi)
  have sigE := isSignatureAt_spec hl (congrArg Value.i hi)
  rw [lg] at termE sigE
  change (Gen.termAt s.log index d').eval σ e' = .int (Model.Node.termAt state.log i) at termE
  change ((Gen.isSignatureAt s.log index d').eval σ e').b = Model.Node.isSignatureAt state.log i at sigE
  have ct := hs.integers s.ct (by simp)
  have ctE : s.ct.eval σ e' = .int state.currentTerm := by
    rw [he.eval σ ct.wf,value_int ct.sorted]
    exact congrArg Value.int (Int.toNat_of_nonneg hs.naturals.1).symm
  let ok := andL [lt ci index d',isSignatureAt s.log index d',eqT (termAt s.log index d') s.ct d',hasQuorum ⟨n⟩ cfg voters d'] d'
  change (iteT ok index ci d').eval σ e' = _ ∧ TmWF I B' d' (iteT ok index ci d') .int
  constructor
  · rw [eval_ite,hi,hc]
    have chk : (ok.eval σ e').b = decide (c<i ∧ Model.Node.isSignatureAt state.log i = true ∧ Model.Node.termAt state.log i = state.currentTerm ∧ Model.Node.hasQuorum cs rep) := by
      dsimp only [ok]; rw [eval_and]
      apply Bool.eq_iff_iff.mpr
      simp only [List.all_cons,List.all_nil,Bool.and_true,sigE,eval_lt,eval_eq,ctE,termE,qu,hc,hi]
      simp [Value.b,Value.eqScalar]; intros; exact Int.natCast_inj
    rw [chk]
    let enabled := c<i ∧ Model.Node.isSignatureAt state.log i = true ∧ Model.Node.termAt state.log i = state.currentTerm ∧ Model.Node.hasQuorum cs rep
    change (if decide enabled then Value.int i else Value.int c) = .int ((if enabled then i else c) : Nat)
    by_cases h : enabled <;> simp only [h,decide_true,decide_false,ite_true,ite_false,Bool.false_eq_true]
  · apply wf_ite _ wi wc
    apply wf_andL; intro t ht; simp only [List.mem_cons,List.not_mem_nil,or_false] at ht
    rcases ht with rfl | rfl | rfl | rfl
    · exact wf_lt wc wi
    · exact wf_isSignatureAt hl.wf wi
    · exact wf_eq (.inl rfl) (wf_termAt hl.wf wi) (ct.wf.weaken hb.depth hb.slot)
    · exact qw

theorem highestCommittableIndex_spec {s : SNode} {limit : Nat}
    (hs : NodeEnc I B d σ e n limit s) (self : Nat)
    : (Gen.highestCommittableIndex ⟨n⟩ s self d).eval σ e
        = .int (Model.Node.highestCommittableIndex (decodeNode σ e n s) self)
      ∧ TmWF I B d (Gen.highestCommittableIndex ⟨n⟩ s self d) .int := by
  let state := decodeNode σ e n s
  let body := commitTrial n self s (s.activeMembers ⟨n⟩ d)
  let trial := concreteTrial self state
  let step (v : Value) (j : Nat) := (body (boundVar d .int) (boundVar (d+1) .int) (d+2)).eval σ
    (assign (assign e d (.int (j+1 : Nat))) (d+1) v)
  have hb := (Extends.one (B := B) (D := d) .int).trans (.one .int)
  have htrial (j c : Nat) :
      step (.int c) j = .int (trial c (j+1)) ∧ TmWF I _ _ (body (boundVar d .int) (boundVar (d+1) .int) (d+2)) .int :=
    commit_trial hs hb (((Under.refl e d).child (.int (j+1 : Nat))).child (.int c))
      ((wf_fresh .int).underBinder .int) (wf_fresh .int) (by simp [assign]) (by simp)
  have fold (js : List Nat) (c : Nat) :
      js.foldl step (.int c) = .int (js.foldl (fun c j => trial c (j+1)) c : Nat) := by
    induction js generalizing c with
    | nil => rfl
    | cons j js ih => rw [List.foldl_cons,(htrial j c).1]; exact ih _
  have ci := hs.integers s.ci (by simp)
  have ciEq : s.ci.eval σ e = .int state.commitIndex :=
    (value_int ci.sorted).trans (congrArg Value.int (Int.toNat_of_nonneg hs.naturals.2).symm)
  change (select (scan .int s.ci body d) s.log.len d).eval σ e = _ ∧ TmWF I B d (select (scan .int s.ci body d) s.log.len d) .int
  refine ⟨?_,wf_select (wf_scan ci.wf (htrial 0 0).2) hs.log.wf.len⟩
  rw [eval_select,eval_scan,ciEq]
  change (List.range (num σ e s.log.len).toNat).foldl step (.int state.commitIndex) = _
  rw [fold,← decodeLog_length (n := n)]
  change Value.int ((List.range state.log.length).foldl (fun c j => trial c (j+1)) state.commitIndex : Nat) =
    Value.int ((List.range (state.log.length+1)).foldl trial state.commitIndex : Nat)
  rw [List.range_succ_eq_map,List.foldl_cons,List.foldl_map]
  have zero : trial state.commitIndex 0 = state.commitIndex := by simp [trial,concreteTrial]
  rw [zero]

theorem acceptedAppend_commit_le_length (s : Model.Node.NodeState)
    (r : Model.Node.AppendEntriesRequest)
    (matchLog : Model.Node.appendEntryMatchesLog s r)
    (notBehind : ¬r.prevLogIndex < s.commitIndex)
    : s.commitIndex ≤ s.log.length :=
  Nat.le_trans (Nat.le_of_not_gt notBehind) matchLog.1

theorem SetRep.bit {a set} (h : SetRep I B d σ e n a set) {j : Nat} (hj : j < n)
    : a[j]!.eval σ e = .bool (decide (j ∈ set)) := by
  have hw : j < a.size := h.width ▸ hj
  have sort := h.sorted a[j]! (by simp [getElem!_pos,hw])
  have bit : (a[j]!.eval σ e).b = decide (j ∈ set) := by
    apply Bool.eq_iff_iff.mpr; simp only [decide_eq_true_eq,← h.value,mem_decodeSet,hw,true_and]
  cases he : a[j]!.eval σ e <;> first | exact congrArg Value.bool (by simpa only [he,Value.b] using bit) | simp [he,Value.hasSort] at sort

theorem SetRep.erase {a set} (h : SetRep I B d σ e n a set) {j : Nat} (hj : j < n)
    : SetRep I B d σ e n (a.erase j) (set.erase j) := by
  refine ⟨by simp [SSet.erase,Array.set!_eq_setIfInBounds,h.width],wf_erase h.wf _,?_,?_⟩
  · intro t ht
    obtain ⟨i,hi,rfl⟩ := Array.mem_iff_getElem.mp ht
    have key : i < a.size := by simpa [SSet.erase,Array.set!_eq_setIfInBounds] using hi
    simp only [SSet.erase,Array.set!_eq_setIfInBounds,Array.getElem_setIfInBounds key]
    split <;> first | trivial | exact h.sorted _ (Array.getElem_mem ..)
  · rw [decode_erase σ e (h.width ▸ hj),h.value]

private theorem value_bool {v : Value} (h : v.hasSort .bool) : v = .bool v.b := by
  cases v <;> first | rfl | contradiction

theorem SetRep.diff {a b sa sb} (ha : SetRep I B d σ e n a sa)
    (hb : SetRep I B d σ e n b sb)
    : SetRep I B d σ e n (SSet.diff a b d) (sa \ sb) := by
  refine ⟨by simp [SSet.diff,ha.width,hb.width],wf_diff ha.wf hb.wf,?_,?_⟩
  · intro t ht; simp only [SSet.diff,reader_arrayMap,Array.mem_map] at ht
    obtain ⟨⟨x,y⟩,h,rfl⟩ := ht
    have ⟨mx,my⟩ := Array.of_mem_zip h
    change ((andL [x,notT y d] d).eval σ e).hasSort .bool
    rw [eval_two_and σ e d (value_bool (ha.sorted _ mx)) (b := notT y d) (y := !((y.eval σ e).b)) (by simp [bool_neg_of_hasSort (hb.sorted _ my)])]
    trivial
  · rw [decode_diff σ e d (ha.width.trans hb.width.symm) hb.sorted,ha.value,hb.value]

theorem SetRep.union {a b sa sb} (ha : SetRep I B d σ e n a sa)
    (hb : SetRep I B d σ e n b sb)
    : SetRep I B d σ e n (SSet.union a b d) (sa ∪ sb) := by
  refine ⟨by simp [SSet.union,ha.width,hb.width],wf_union ha.wf hb.wf,?_,?_⟩
  · intro t ht; simp only [SSet.union,reader_arrayMap,Array.mem_map] at ht
    obtain ⟨⟨x,y⟩,h,rfl⟩ := ht
    have ⟨mx,my⟩ := Array.of_mem_zip h
    rw [eval_two_or σ e d (value_bool (ha.sorted _ mx)) (value_bool (hb.sorted _ my))]
    trivial
  · rw [decode_union σ e d (ha.width.trans hb.width.symm),ha.value,hb.value]

theorem checkQuorum_spec {s : SNode} {limit self : Nat} (hs : NodeEnc I B d σ e n limit s)
    (hid : self < n)
    : StepSimulates I B d σ e n limit (Gen.checkQuorum ⟨n⟩ s self)
        (Model.Node.checkQuorum (decodeNode σ e n s) self) := by
  let state := decodeNode σ e n s
  let set := (s.activeMembers ⟨n⟩ d).erase self
  let g := andL [eqK s.role ROLE_PRIMARY d,SSet.nonempty set d] d
  let next := {s with role := .int ROLE_FOLLOWER, pk := .bool false}
  have run : Gen.checkQuorum ⟨n⟩ s self {} d = (next, (guardE g {} d).2) := rfl
  have rep := (activeMembers_spec hs).erase hid
  have wf : TmWF I B d g .bool := wf_two_and (wf_eqK (hs.wf.ints _ (by simp)) _) (wf_nonempty rep.wf)
  have role : decodeRole (num σ e s.role) = .primary ↔ num σ e s.role = ROLE_PRIMARY := by
    have h := hs.role
    generalize num σ e s.role = i at h ⊢
    unfold ROLE_PRIMARY at *
    have : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
    rcases this with rfl | rfl | rfl | rfl | rfl <;> decide
  let enable := state.role = .primary ∧ (state.activeMembers.erase self).Nonempty
  have ge : (g.eval σ e).b = decide enable := by
    dsimp only [g]; rw [eval_and]
    simp only [List.all_cons,List.all_nil,Bool.and_true,decode_nonempty]
    change ((_ && decide (decodeSet σ e ((s.activeMembers ⟨n⟩ d).erase self)).Nonempty)) = _
    rw [rep.value,eval_eqK,value_int (hs.integers s.role (by simp)).sorted]
    apply Bool.eq_iff_iff.mpr
    change ((_ == ROLE_PRIMARY && decide (state.activeMembers.erase self).Nonempty) = true) ↔ decide enable = true
    simp only [Bool.and_eq_true,beq_iff_eq,decide_eq_true_eq,enable]
    exact and_congr_left (fun _ => role.symm)
  have ok : ((guardE g {} d).2.ok.eval σ e).b = decide enable := by
    change ((andL [.bool true,impliesT (.bool true) g d] d).eval σ e).b = _
    rw [eval_and]; simp only [List.all_cons,List.all_nil,Bool.and_true,eval_implies,eval_bool]; exact ge
  have wfnext : NodeEnc I B d σ e n limit next := by
    refine ⟨hs.log,?_,?_,hs.peers,hs.votes,by change (0:Int) ≤ 1 ∧ 1 ≤ 4; decide,hs.naturals,hs.votedFor,hs.retired,hs.indices,hs.sentBound,hs.matchBound⟩
    · intro t ht; simp only [List.mem_cons,List.not_mem_nil,or_false] at ht
      rcases ht with rfl | rfl | rfl | rfl | rfl <;> first | exact enc_int _ | exact hs.integers _ (by simp [next])
    · intro t ht; simp only [List.mem_cons,List.not_mem_nil,or_false] at ht
      rcases ht with rfl | rfl <;> first | exact enc_bool _ | exact hs.flags _ (by simp [next])
  have concrete : Model.Node.checkQuorum state self {} =
      if enable then some ({state with role := .follower, primaryKnown := false},{}) else none := by
    unfold Model.Node.checkQuorum guard
    dsimp only [enable]
    by_cases h : state.role = .primary ∧ (state.activeMembers.erase self).Nonempty
    · simp only [ite_eq_left h]; rfl
    · simp only [ite_eq_right h]; rfl
  constructor
  · rw [run,ok,concrete]; split <;> first | exact decide_eq_true ‹_› | exact decide_eq_false ‹_›
  · intro st out h; rw [concrete] at h; split at h
    · cases h; exact ⟨NodeStateEqOn.refl ..,rfl⟩
    · contradiction
  · exact wfnext
  · exact (wf_guardE wf {} ⟨.bool,.bool,by simp⟩).2
  · intro pc dst m h; change (pc,dst,m) ∈ #[] at h; simp at h

private theorem set_of_bits {a set} (w : Array.size a = n) (wf : BitsWF I B d a)
    (within : ∀ j ∈ set, j < n)
    (read : ∀ j < n, a[j]!.eval σ e = .bool (decide (j ∈ set)))
    : SetRep I B d σ e n a set := by
  refine ⟨w,wf,?_,?_⟩
  · intro t ht; obtain ⟨j,hj,rfl⟩ := Array.mem_iff_getElem.mp ht
    rw [← getElem!_pos a j hj,read j (w ▸ hj)]; trivial
  · ext j; by_cases h : j < n
    · rw [mem_decodeSet,w,read _ h]; simp [h,Value.b]
    · simp [w,h,show j ∉ set from fun m => h (within _ m)]

theorem latestConfigurationMembers_spec {l : SList} (hl : LogEnc I B d σ e n l)
    : let cs := Model.Node.configurationHistory (decodeLog σ e n l)
      SetRep I B d σ e n (latestConfigurationMembers ⟨n⟩ (configurationHistory ⟨n⟩ l) d)
        (Model.Node.latestConfigurationMembers cs) := by
  let hist := configurationHistory ⟨n⟩ l
  let cs := Model.Node.configurationHistory (decodeLog σ e n l)
  let last : Array Tm := hist.lastD hist.dflt d
  let bits := last.extract C_NODES (C_NODES+n)
  have hr := configurations_spec hl
  obtain ⟨mask,rows,hm,model,he⟩ := hr.model
  have lastW := wf_lastD hr.wf hr.wf.dflt
  have bw : FieldsWF I B d (Array.replicate n .bool) bits := wf_cfgBits lastW (fun _ hj => cfg_sort_bit hj) (by simp [cfgSorts,C_NODES])
  have width : bits.size = n := by simpa using bw.width
  have within : ∀ j ∈ Model.Node.latestConfigurationMembers cs, j < n := by
    unfold Model.Node.latestConfigurationMembers
    cases h : cs.getLast? with
    | none => simp
    | some c =>
        have mem : c ∈ cs := by
          obtain ⟨xs,he⟩ := List.getLast?_eq_some_iff.mp h; rw [he]; simp
        exact history_within (decodeLog_within _) c mem
  change SetRep I B d σ e n bits (Model.Node.latestConfigurationMembers cs)
  refine set_of_bits width ?_ within ?_
  · intro t ht; obtain ⟨j,hj,rfl⟩ := Array.mem_iff_getElem.mp ht
    have key := width ▸ hj
    simpa [getElem!_pos,hj,key] using bw.field j (by simpa using key)
  · intro j hj
    have key := cfg_sort_bit hj
    have ll : C_NODES+j < last.size := lastW.width ▸ key.1
    have bit : bits[j]! = last[C_NODES+j]! := by rw [getElem!_pos bits j (width ▸ hj),getElem!_pos last _ ll]; exact Array.getElem_extract ..
    have ev := eval_lastD σ e d hm model hist.dflt (f := C_NODES+j) (hr.wf.dflt.width ▸ key.1)
    have hx := congrArg List.getLast? he
    simp only [List.getLast?_map,List.getLast?_filter] at hx
    have read := congrArg (Option.map (fun r : Array Value => r[C_NODES+j]!)) hx
    simp only [Option.map_map,Function.comp_def] at read
    have deflt : hist.dflt[C_NODES+j]!.eval σ e = .bool false := by simp [hist,configurationHistory,C_NODES,getElem!_pos,hj]
    rw [bit,← evalFields_getBang]
    change (evalFields σ e last)[C_NODES+j]! = _
    rw [show (evalFields σ e last)[C_NODES+j]! = _ from ev,read,deflt]
    unfold Model.Node.latestConfigurationMembers; change _ = Value.bool (decide (j ∈ (cs.getLast?.map Model.Node.Configuration.nodes).getD ∅))
    cases cs.getLast? <;> simp [cfg_bit _ hj]

private theorem rc_sort {j : Nat} (hj : j < n)
    : E_RC_START n + j < (Ctx.entrySrts ⟨n⟩).size
      ∧ (Ctx.entrySrts ⟨n⟩)[E_RC_START n + j]! = .bool := by
  have w : E_RC_START n+j < (Ctx.entrySrts ⟨n⟩).size := by simp [Ctx.entrySrts,E_RC_START,E_CFG_START]; omega
  refine ⟨w,?_⟩
  rw [getElem!_pos (Ctx.entrySrts ⟨n⟩) _ w]; simp [Ctx.entrySrts,E_RC_START,E_CFG_START,Array.getElem_append] <;> omega

private theorem rc_field (x : Model.Node.Entry) {j : Nat} (hj : j < n)
    : (entryFields n x)[E_RC_START n + j]!
      = .bool (decide (j ∈ x.content.metadata.retirementConfirmations)) := by
  simp (disch := omega) [entryFields,E_TERM,E_SIG,E_REQ,E_HAS_CFG,E_CFG_START,E_RC_START,get_ofFn] <;> grind

theorem retiredCommittedNodes_spec {l : SList} (hl : LogEnc I B d σ e n l)
    : SetRep I B d σ e n (retiredCommittedNodes ⟨n⟩ l d)
        (Model.Node.retiredCommittedNodes (decodeLog σ e n l)) := by
  let xs := decodeLog σ e n l
  let set := Model.Node.retiredCommittedNodes xs
  let bits : SSet := retiredCommittedNodes ⟨n⟩ l d
  have mem (j : Nat)
      : j ∈ set ↔ ∃ x ∈ xs, j ∈ x.content.metadata.retirementConfirmations := by
    have aux (ys : List Model.Node.Entry) (acc : CCF.Finset Nat) :
        j ∈ ys.foldl (fun (s : CCF.Finset Nat) x => s ∪ x.content.metadata.retirementConfirmations) acc ↔
          j ∈ acc ∨ ∃ x ∈ ys, j ∈ x.content.metadata.retirementConfirmations := by
      induction ys generalizing acc with
      | nil => simp
      | cons x ys ih => simp [ih,CCF.Finset.mem_union]; grind
    simpa [set,Model.Node.retiredCommittedNodes] using aux xs ∅
  have width : bits.size = n := by simp [bits,retiredCommittedNodes,Ctx.nodes]
  have bit (j : Nat) (hj : j < n) : bits[j]! = l.any (fun r => pure r[E_RC_START n+j]!) d := by
    simp [bits,retiredCommittedNodes,Ctx.nodes,getElem!_pos,hj]
  change SetRep I B d σ e n bits set
  refine set_of_bits width ?_ ?_ ?_
  · intro t ht; obtain ⟨j,hj,rfl⟩ := Array.mem_iff_getElem.mp ht
    have h := width ▸ hj
    rw [← getElem!_pos bits j hj,bit j h]
    exact wf_listAny hl.wf (fun _ hr => (rc_sort h).2 ▸ hr.field _ (rc_sort h).1)
  · intro j hj; obtain ⟨x,hx,mem⟩ := (mem j).mp hj
    exact decodeLog_within l x hx j (CCF.Finset.mem_union.mpr (.inr mem))
  · intro j hj
    rw [bit j hj]
    change (foldAny (.int 0) (addK l.len (-1) d) (fun k => do return (← l.get k)[E_RC_START n+j]!) d).eval σ e = _
    rw [eval_foldAny]; congr 1
    apply Bool.eq_iff_iff.mpr
    have len : num σ e l.len = xs.length := log_length hl
    simp only [eval_addK,eval_int,int_i,Int.sub_zero,Int.zero_add,List.any_map,List.any_eq_true,decide_eq_true_eq,mem]
    have count : (num σ e l.len + -1 + 1).toNat = xs.length := by rw [len]; omega
    let r : Array Tm := l.get (boundVar d .int) (d+1)
    change (∃ i : Nat, i ∈ List.range (num σ e l.len + -1 + 1).toNat ∧ (r[E_RC_START n+j]!.eval σ (assign e d (.int i))).b) ↔ _
    rw [count]
    have field (i : Nat) (hi : i < xs.length) :
        (r[E_RC_START n+j]!.eval σ (assign e d (.int i))).b =
          decide (j ∈ xs[i].content.metadata.retirementConfirmations) := by
      dsimp only [r]; rw [← evalFields_getBang,at_getRow σ e d hl.wf, rowAt_field σ e _ _ (hl.wf.width ▸ (rc_sort hj).1),cell_at hl hi (rc_sort hj).1,rc_field _ hj]; rfl
    constructor
    · rintro ⟨i,hi,flag⟩; have pos := List.mem_range.mp hi
      exact ⟨xs[i], List.getElem_mem .., of_decide_eq_true ((field i pos) ▸ flag)⟩
    · rintro ⟨x,hx,flag⟩; obtain ⟨i,hi,rfl⟩ := List.mem_iff_getElem.mp hx
      exact ⟨i,List.mem_range.mpr hi,(field i hi).trans (decide_eq_true flag)⟩

theorem removedNodes_spec {l : SList} (hl : LogEnc I B d σ e n l)
    : SetRep I B d σ e n (removedNodes ⟨n⟩ l d)
        (Model.Node.removedNodes (decodeLog σ e n l)) :=
  (configurationMembers_spec (configurations_spec hl)
    (history_within (decodeLog_within l))).diff
    (latestConfigurationMembers_spec hl)

theorem eligiblePeers_spec {s : SNode} {limit self : Nat}
    (hs : NodeEnc I B d σ e n limit s) (hid : self < n)
    : SetRep I B d σ e n (eligiblePeers ⟨n⟩ s self d)
        (Model.Node.eligiblePeers (decodeNode σ e n s) self) := by
  let state := decodeNode σ e n s
  have ⟨hl,lg⟩ := take_spec hs.log (hs.integers s.ci (by simp)) (show num σ e s.ci = state.commitIndex from (Int.toNat_of_nonneg hs.naturals.2).symm)
  have completed := (removedNodes_spec hl).diff (retiredCommittedNodes_spec hl)
  rw [lg] at completed
  exact ((activeMembers_spec hs).union completed).erase hid

theorem latestMembershipIndex_spec {l : SFiltered} {cs : List Model.Node.Configuration}
    (h : FilteredRep I B d σ e (cfgSorts n) l (cs.map (cfgValues n))) {id : Nat}
    (hid : id < n)
    : (latestMembershipIndex l id d).eval σ e
        = .int (Model.Node.latestMembershipIndex cs id)
      ∧ TmWF I B d (latestMembershipIndex l id d) .int := by
  let j := C_NODES+id
  obtain ⟨mask,rows,hm,hr,he⟩ := h.model
  let step (acc : Int) (r : Array Value) := if r[j]!.b then max acc r[C_INDEX]!.i else acc
  have val (p : Int) := at_rowField σ e d hr p C_INDEX
  have chk (p : Int) : (atBound σ e d (fun k => l.maskedElem k (fun r => pure r[j]!)) p).b = (mask p && (rows p)[j]!.b) := by
    have ext := (Under.refl e d).child (.int p)
    have hk : (boundVar d .int).eval σ (assign e d (.int p)) = .int p := by simp
    simp only [atBound,eval_maskedElem,hm ext hk,pure_apply]; rw [← evalFields_getBang,hr ext hk]; rfl
  have eq := congrArg (List.foldl step (0 : Int)) he
  simp only [List.foldl_map,List.foldl_filter] at eq
  have fold (ys : List Model.Node.Configuration) (best : Nat) :
      ys.foldl (fun acc c => step acc (cfgValues n c)) (best : Int) =
        (ys.foldl (fun acc c => if id ∈ c.nodes then max acc c.index else acc) best : Nat) := by
    induction ys generalizing best with
    | nil => rfl
    | cons c ys ih =>
        have key (acc : Int)
            : step acc (cfgValues n c)
              = if id ∈ c.nodes then max acc c.index else acc := by
          simp [step,j,cfg_bit c hid,cfg_index,Value.b]
        simp only [List.foldl_cons,key]
        by_cases mc : id ∈ c.nodes
        · simp only [mc,ite_true]; simpa only [show ((max best c.index : Nat):Int) = max (best:Int) c.index by omega] using ih (max best c.index)
        · simp only [mc,ite_false]; exact ih best
  constructor
  · unfold latestMembershipIndex SFiltered.maxD
    rw [eval_foldMax,eval_foldWith]
    simp only [foldValue, eval_int,int_i,Int.sub_zero,Int.zero_add]
    change Value.int ((positions σ e l).foldl (fun acc i => if (atBound σ e d (fun k => l.maskedElem k (fun r => pure r[j]!)) i).b then max acc (atBound σ e d (fun k => do return (← l.elem k)[C_INDEX]!) i).i else acc) 0) = _
    simp only [chk,val]
    have key (acc : Int) (i : Int) : (if mask i && (rows i)[j]!.b then max acc (rows i)[C_INDEX]!.i else acc) =
        (if mask i then step acc (rows i) else acc) := by cases mask i <;> simp [step]
    simp only [key]
    exact congrArg Value.int (eq.trans (fold cs 0))
  · apply wf_maxD h.wf _ _ .int
    · exact fun _ hr => (cfg_sort_bit hid).2 ▸ hr.field _ (cfg_sort_bit hid).1
    · exact fun _ hr => (cfg_sort_index n).2 ▸ hr.field _ (cfg_sort_index n).1

private def chooseBest (mi latest eligible : Array Tm) (best : SOpt Tm) (j : Nat)
    : GM (SOpt Tm) := do
  let m ← pick mi best.val
  let l ← pick latest best.val
  let better ← orL [← lt m mi[j]!, ← andL [← eqT m mi[j]!, ← le l latest[j]!]]
  let replace ← andL [eligible[j]!, ← orL [← notT best.isSome,better]]
  Merge.merge replace (⟨.bool true,.int j⟩ : SOpt Tm) best

private def chooseRank (rep recent : Nat → Nat) (best : Option Nat) (j : Nat)
    : Option Nat :=
  match best with
  | none => some j
  | some i =>
      if Model.Node.rankBelow (rep i,recent i,i) (rep j,recent j,j) then some j else best

private def bestRep (σ e : Assignment) (n : Nat) (best : SOpt Tm) (x : Option Nat) :=
  best.isSome.eval σ e = .bool x.isSome
  ∧ (∀ i, x = some i → best.val.eval σ e = .int i ∧ i < n)

private theorem chooseBest_wf {mi latest eligible : Array Tm} {best : SOpt Tm} {j : Nat}
    (a : ∀ t ∈ mi, TmWF I B d t .int) (b : ∀ t ∈ latest, TmWF I B d t .int)
    (hb : OptWF I B d .int best) (hj : j < mi.size) (hl : j < latest.size)
    (hg : TmWF I B d eligible[j]! .bool)
    : OptWF I B d .int (chooseBest mi latest eligible best j d) := by
  have wm := wf_pick hb.val a
  have wl := wf_pick hb.val b
  have mj := a mi[j]! (by simp [getElem!_pos,hj])
  have lj := b latest[j]! (by simp [getElem!_pos,hl])
  exact wf_mergeOpt
    (wf_two_and hg
      (wf_two_or (wf_not hb.flag)
        (wf_two_or (wf_lt wm mj) (wf_two_and (wf_eq (.inl rfl) wm mj) (wf_le wl lj)))))
    ⟨.bool,.int⟩ hb

private theorem chooseBest_exact {mi latest eligible : Array Tm} {sel : CCF.Finset Nat}
    {rep recent : Nat → Nat} {j : Nat} (hj : j < n) (hm : mi.size = n)
    (hl : latest.size = n)
    (mem : ∀ k < n, eligible[k]!.eval σ e = .bool (decide (k ∈ sel)))
    (mv : ∀ k < n, mi[k]!.eval σ e = .int (rep k))
    (lv : ∀ k < n, latest[k]!.eval σ e = .int (recent k)) {best : SOpt Tm}
    {x : Option Nat} (h : bestRep σ e n best x) (early : ∀ k, x = some k → k < j)
    : bestRep σ e n (chooseBest mi latest eligible best j d)
        (if j ∈ sel then chooseRank rep recent x j else x) := by
  let m := pick mi best.val d
  let l := pick latest best.val d
  let better := orL [lt m mi[j]! d,andL [eqT m mi[j]! d,le l latest[j]! d] d] d
  let replace := andL [eligible[j]!,orL [notT best.isSome d,better] d] d
  have chosen : chooseBest mi latest eligible best j d = Merge.merge replace (⟨.bool true,.int j⟩ : SOpt Tm) best d := rfl
  rw [chosen]
  have merge (test : Tm) (hb : (test.eval σ e).b = true) : bestRep σ e n (Merge.merge test (⟨.bool true,.int j⟩ : SOpt Tm) best d) (some j) := by
    change (iteT test _ _ d).eval σ e = _ ∧ ∀ i, _ → (iteT test _ _ d).eval σ e = _ ∧ i<n
    rw [eval_ite,hb]; refine ⟨rfl,?_⟩; intro i eq; cases eq; exact ⟨by rw [eval_ite,hb]; rfl,hj⟩
  have keep (test : Tm) (hb : (test.eval σ e).b = false) : bestRep σ e n (Merge.merge test (⟨.bool true,.int j⟩ : SOpt Tm) best d) x := by
    change (iteT test _ _ d).eval σ e = _ ∧ ∀ i, _ → (iteT test _ _ d).eval σ e = _ ∧ i<n
    simp only [eval_ite,hb,Bool.false_eq_true,ite_false]; exact h
  by_cases inSel : j ∈ sel
  · rw [ite_eq_left inSel]
    cases hx : x with
    | none =>
        apply merge; dsimp only [replace]; rw [eval_and]
        simp only [List.all_cons,List.all_nil,Bool.and_true,mem j hj,eval_or,List.any_cons,List.any_nil,Bool.or_false,eval_not,h.1,hx]
        simp [inSel,Value.b,Value.neg]
    | some i =>
        obtain ⟨hv,inside⟩ := h.2 i hx
        have me : m.eval σ e = .int (rep i) :=
          (eval_pick σ e d mi _ i (hm ▸ inside) hv).trans (mv i inside)
        have le' : l.eval σ e = .int (recent i) :=
          (eval_pick σ e d latest _ i (hl ▸ inside) hv).trans (lv i inside)
        let r := Model.Node.rankBelow (rep i,recent i,i) (rep j,recent j,j)
        have ev : (replace.eval σ e).b = r := by
          dsimp only [replace]; rw [eval_and]
          simp only [List.all_cons,List.all_nil,Bool.and_true,mem j hj,eval_or,List.any_cons,List.any_nil,Bool.or_false,eval_not,h.1,hx]
          change (decide (j ∈ sel) && (false || (better.eval σ e).b)) = _
          simp only [inSel,decide_true,Bool.true_and,Bool.false_or,better,eval_or,List.any_cons,List.any_nil,Bool.or_false,eval_and,List.all_cons,List.all_nil,Bool.and_true,
            eval_lt,eval_le,eval_eq,me,le',mv j hj,lv j hj,int_i]
          apply Bool.eq_iff_iff.mpr
          simp [Value.b,Value.eqScalar,r,Model.Node.rankBelow,Prod.lexLt,early i hx]; omega
        change bestRep _ _ _ _ (if r then some j else some i)
        cases hb : r
        · exact hx ▸ keep replace (ev.trans hb)
        · exact merge replace (ev.trans hb)
  · rw [ite_eq_right inSel]
    apply keep
    dsimp only [replace]; rw [eval_and]
    simp only [List.all_cons,mem j hj, inSel, decide_false, Value.b, Bool.false_and]

private theorem run_choices (mi latest eligible : Array Tm) (js : List Nat)
    (best : SOpt Tm)
    : (forIn js best
          (fun j best => do return .yield (← chooseBest mi latest eligible best j))
        : GM (SOpt Tm))
        d
      = js.foldl (fun acc j => chooseBest mi latest eligible acc j d) best := by
  induction js generalizing best with
  | nil => rfl
  | cons j js ih =>
      simp only [List.forIn_cons,reader_bind,pure_apply,List.foldl_cons]; exact ih _

private theorem sort_bounded (s : CCF.Finset Nat) (h : ∀ j ∈ s, j < n)
    : s.sort = (List.range n).filter (fun j => decide (j ∈ s)) := by
  let set : CCF.Finset Nat := ⟨_,(List.pairwise_lt_range (n := n)).filter (fun j => decide (j ∈ s))⟩
  have eq : set = s := by
    ext j; change j ∈ (List.range n).filter _ ↔ _
    simp; exact fun h' => h j h'
  exact congrArg CCF.Finset.val eq.symm

private theorem findSuccessor_rep {s : SNode} {limit self : Nat} {excluded : SSet}
    {exclude : CCF.Finset Nat} (hs : NodeEnc I B d σ e n limit s) (hid : self < n)
    (hx : SetRep I B d σ e n excluded exclude)
    : let best := findSuccessor ⟨n⟩ s self excluded d
      bestRep σ e n best (Model.Node.findSuccessor (decodeNode σ e n s) self exclude)
      ∧ OptWF I B d .int best := by
  let state := decodeNode σ e n s
  let cfg := s.activeConfigurations ⟨n⟩ d
  let eligible : SSet := SSet.diff (eligiblePeers ⟨n⟩ s self d) excluded d
  let sel := Model.Node.eligiblePeers state self \ exclude
  let recent := Model.Node.latestMembershipIndex state.activeConfigurations
  let latest : Array Tm := (List.range n).toArray.map (fun j => latestMembershipIndex cfg j d)
  let init : SOpt Tm := ⟨.bool false,.int 0⟩
  let fold (m : Nat) := (List.range m).foldl (fun best j => chooseBest s.mi latest eligible best j d) init
  let concrete (m : Nat) := ((List.range m).filter (fun j => decide (j ∈ sel))).foldl (chooseRank state.matchIndex recent) none
  have valid := (eligiblePeers_spec hs hid).diff hx
  have cfgH : FilteredRep I B d σ e (cfgSorts n) cfg (state.activeConfigurations.map (cfgValues n)) :=
    activeConfigurations_spec hs.log (hs.wf.ints _ (by simp)) (Int.toNat_of_nonneg hs.naturals.2).symm
  have latestW : latest.size = n := by simp [latest]
  have latestV (j : Nat) (hj : j < n) : latest[j]!.eval σ e = .int (recent j) ∧ TmWF I B d latest[j]! .int := by
    simpa [latest,getElem!_pos,hj] using latestMembershipIndex_spec cfgH hj
  obtain ⟨⟨mw,mv⟩,nonneg⟩ := hs.peers s.mi (by simp)
  have mi (j : Nat) (hj : j < n) : s.mi[j]!.eval σ e = .int (state.matchIndex j) := by
    have h := mw ▸ hj
    have ht : s.mi[j]! ∈ s.mi := by simp [getElem!_pos,h]
    rw [value_int (mv _ ht).sorted]
    change Value.int (num σ e s.mi[j]!) = Value.int (decodePeer (evalFields σ e s.mi) j)
    rw [peer_at h,Int.toNat_of_nonneg (nonneg _ ht)]
  have loop (m : Nat) (hm : m ≤ n) : bestRep σ e n (fold m) (concrete m) ∧ OptWF I B d .int (fold m) ∧ ∀ k, concrete m = some k → k < m := by
    induction m with
    | zero => exact ⟨⟨rfl,by simp [concrete]⟩,⟨.bool,.int⟩,by simp [concrete]⟩
    | succ m ih =>
        have hj : m < n := by omega
        obtain ⟨br,bw,early⟩ := ih (by omega)
        have step : fold (m + 1) = chooseBest s.mi latest eligible (fold m) m d := by
          simp [fold,List.range_succ,List.foldl_append]
        have next
            : concrete (m + 1)
              = if m ∈ sel then
                  chooseRank state.matchIndex recent (concrete m) m
                else
                  concrete m := by
          simp [concrete,List.range_succ,List.filter_cons,List.foldl_append]; split <;> simp [*]
        rw [step,next]
        have ew : eligible.size = n := valid.width
        have eg : TmWF I B d eligible[m]! .bool :=
          valid.wf _ (by change eligible[m]! ∈ eligible; simp [getElem!_pos,ew ▸ hj])
        refine ⟨
          chooseBest_exact hj mw latestW (fun _ h => valid.bit h) mi
            (fun j hj => (latestV j hj).1) br early,
          chooseBest_wf (fun t ht => (mv t ht).wf) ?_ bw (mw ▸ hj) (latestW ▸ hj) eg,?_
        ⟩
        · intro t ht; obtain ⟨j,hj,rfl⟩ := Array.mem_iff_getElem.mp ht
          simpa [getElem!_pos,hj] using (latestV j (latestW ▸ hj)).2
        · intro k he
          split at he
          · cases eq : concrete m with
            | none => simp [eq,chooseRank] at he; omega
            | some i =>
                have bound := early i eq
                simp only [eq,chooseRank] at he; split at he <;> simp only [Option.some.injEq] at he <;> omega
          · have := early _ he; omega
  have run : findSuccessor ⟨n⟩ s self excluded d = fold n := by
    unfold findSuccessor
    simp only [reader_bind,reader_arrayMap,pure_apply,Ctx.nodes]
    exact run_choices s.mi latest eligible _ init
  have hsel : ∀ j ∈ sel, j < n := by
    intro j h; have mem : j ∈ decodeSet σ e eligible := valid.value ▸ h
    exact valid.width ▸ ((mem_decodeSet σ e).mp mem).1
  have result : Model.Node.findSuccessor state self exclude = concrete n := by
    unfold Model.Node.findSuccessor
    rw [sort_bounded sel hsel]; rfl
  obtain ⟨br,bw,_⟩ := loop n (Nat.le_refl _)
  dsimp only []; rw [run,result]
  exact ⟨br,bw⟩

theorem findSuccessor_spec {s : SNode} {limit self : Nat} {excluded : SSet}
    {exclude : CCF.Finset Nat} (hs : NodeEnc I B d σ e n limit s) (hid : self < n)
    (hx : SetRep I B d σ e n excluded exclude)
    : let best := findSuccessor ⟨n⟩ s self excluded d
      optionValue σ e best
        = (Model.Node.findSuccessor (decodeNode σ e n s) self exclude).map
            (fun i : Nat => Value.int i)
      ∧ OptWF I B d .int best := by
  obtain ⟨br,bw⟩ := findSuccessor_rep hs hid hx
  refine ⟨?_,bw⟩; rw [optionValue,br.1]
  cases he : Model.Node.findSuccessor (decodeNode σ e n s) self exclude with
  | none => rfl
  | some i => exact congrArg some (br.2 i he).1

namespace Concrete

open Model.Node

private def frame (s : NodeState) :=
  {s with sentIndex := fun _ => 0, matchIndex := fun _ => 0}

private abbrev LogWithin (n : Nat) (s : NodeState) := ∀ x ∈ s.log, EntryWithin n x

private structure Related (n : Nat) (a b : NodeState) : Prop where
  core : frame a = frame b
  sent : ∀ i < n, a.sentIndex i = b.sentIndex i
  matchIdx : ∀ i < n, a.matchIndex i = b.matchIndex i
  logWithin : LogWithin n a

private theorem related_of_eqOn {a b : NodeState} (eq : NodeStateEqOn n a b)
    (hw : LogWithin n a)
    : Related n a b := by
  let restrict (s : NodeState) := {s with
    sentIndex := fun i => if i < n then s.sentIndex i else 0
    matchIndex := fun i => if i < n then s.matchIndex i else 0}
  change restrict a = restrict b at eq
  have core := congrArg frame eq
  refine ⟨core,fun i hi => ?_,fun i hi => ?_,hw⟩
  · simpa only [restrict,hi,ite_true] using congrArg (fun s : NodeState => s.sentIndex i) eq
  · simpa only [restrict,hi,ite_true] using congrArg (fun s : NodeState => s.matchIndex i) eq

private theorem Related.eqOn {a b : NodeState} (h : Related n a b)
    : NodeStateEqOn n a b := by
  let sm (s : NodeState) := fun i => if i<n then s.sentIndex i else 0
  let mm (s : NodeState) := fun i => if i<n then s.matchIndex i else 0
  have he : sm a = sm b := by funext i; by_cases hi : i<n <;> simp [sm,hi,h.sent]
  have hm : mm a = mm b := by funext i; by_cases hi : i<n <;> simp [mm,hi,h.matchIdx]
  change {(frame a) with sentIndex := sm a, matchIndex := mm a} = {(frame b) with sentIndex := sm b, matchIndex := mm b}
  rw [h.core,he,hm]

private theorem Related.observable {a b : NodeState} (h : Related n a b) {α : Sort _}
    (f : NodeState → α) (a' : f (frame a) = f a := by rfl)
    (b' : f (frame b) = f b := by rfl)
    : f a = f b :=
  a'.symm.trans ((congrArg f h.core).trans b')

private theorem mem_retired (xs : List Entry) (j : Nat)
    : j ∈ Model.Node.retiredCommittedNodes xs
      ↔ ∃ x ∈ xs, j ∈ x.content.metadata.retirementConfirmations := by
  have aux (acc : CCF.Finset Nat) : j ∈ xs.foldl (fun (s : CCF.Finset Nat) x => s ∪ x.content.metadata.retirementConfirmations) acc ↔
      j ∈ acc ∨ ∃ x ∈ xs, j ∈ x.content.metadata.retirementConfirmations := by
    induction xs generalizing acc with
    | nil => simp
    | cons x xs ih => simp [ih,CCF.Finset.mem_union]; grind
  simpa [Model.Node.retiredCommittedNodes] using aux ∅

private theorem eligible_bound {s : NodeState} (h : LogWithin n s) (self : Nat)
    : ∀ j ∈ Model.Node.eligiblePeers s self, j < n := by
  intro j hj
  have hj' := (CCF.Finset.mem_erase.mp hj).2
  rcases CCF.Finset.mem_union.mp hj' with active | retired
  · obtain ⟨c,hc,m⟩ := (mem_configMembers _ j).mp active
    exact active_within h _ c hc j m
  · have hm := (CCF.Finset.mem_sdiff.mp ((CCF.Finset.mem_sdiff.mp retired).1)).1
    obtain ⟨c,hc,m⟩ := (mem_configMembers _ j).mp hm
    apply history_within (xs := s.committedLog) _ c hc j m
    exact fun x hx => h _ (List.mem_of_mem_take hx)

private theorem foldl_congr {α β : Type} (xs : List α) {f g : β → α → β} (init : β)
    (hf : ∀ b x, x ∈ xs → f b x = g b x)
    : xs.foldl f init = xs.foldl g init := by
  induction xs generalizing init with
  | nil => rfl
  | cons x xs ih =>
      simp only [List.foldl_cons,hf init x List.mem_cons_self]; exact ih _ (by grind)

private theorem successor_congr {a b : NodeState} (h : Related n a b) (self : Nat)
    (except : CCF.Finset Nat)
    : Model.Node.findSuccessor a self except
      = Model.Node.findSuccessor b self except := by
  let peers := Model.Node.eligiblePeers a self \ except
  let rank (s : NodeState) (j : Nat) := (s.matchIndex j, Model.Node.latestMembershipIndex s.activeConfigurations j,j)
  let choose (s : NodeState) (best : Option Nat) (j : Nat) := match best with
    | none => some j
    | some i => if rankBelow (rank s i) (rank s j) then some j else best
  have bound : ∀ j ∈ peers.sort, j < n := fun j hj => eligible_bound h.logWithin self j (CCF.Finset.mem_sdiff.mp hj).1
  have rankEq {j : Nat} (hj : j < n) : rank a j = rank b j := by
    simp only [rank,h.matchIdx j hj,h.observable NodeState.activeConfigurations]
  have fold (js : List Nat) (initial : Option Nat) (hp : ∀ j ∈ js, j < n) (hi : ∀ i, initial = some i → i < n) :
      js.foldl (choose a) initial = js.foldl (choose b) initial := by
    induction js generalizing initial with
    | nil => rfl
    | cons j js ih =>
        have hj := hp _ List.mem_cons_self
        have eq : choose a initial j = choose b initial j := by
          cases hx : initial with
          | none => rfl
          | some i => simp only [choose,rankEq hj,rankEq (hi i hx)]
        rw [List.foldl_cons,List.foldl_cons,eq]; apply ih _ (by grind)
        intro i sel
        cases hx : initial with
        | none => simp only [choose,hx,Option.some.injEq] at sel; omega
        | some k =>
            have hk := hi _ hx
            simp only [choose,hx] at sel; split at sel <;> simp only [Option.some.injEq] at sel <;> omega
  unfold Model.Node.findSuccessor
  rw [← h.observable (fun s => Model.Node.eligiblePeers s self)]
  exact fold peers.sort none bound (by simp)

private theorem highest_congr {a b : NodeState} (h : Related n a b) (self : Nat)
    : Model.Node.highestCommittableIndex a self
      = Model.Node.highestCommittableIndex b self := by
  have members := h.observable NodeState.activeMembers
  have setEq (i : Nat) : a.activeMembers.filter (fun j => j = self ∨ a.matchIndex j ≥ i) =
      b.activeMembers.filter (fun j => j = self ∨ b.matchIndex j ≥ i) := by
    ext j; simp only [CCF.Finset.mem_filter,← members]
    constructor <;> rintro ⟨m,hm⟩ <;> refine ⟨m,?_⟩
    all_goals
      obtain ⟨c,hc,hj⟩ := (mem_configMembers _ j).mp m
      have eq := h.matchIdx j (active_within h.logWithin a.commitIndex c hc j hj)
      simpa only [eq] using hm
  simp only [Model.Node.highestCommittableIndex,setEq,h.observable NodeState.log,h.observable NodeState.commitIndex,h.observable NodeState.currentTerm]

/-- Successful runs must produce exactly the same recorded outputs.
    A disabled run is related only to another disabled run. -/
def EffectsAgree {α : Type} (R : α → α → Prop) (left right : NodeEffect α) : Prop :=
  ∀ out,
    match left out, right out with
    | none, none => True
    | some (a,oa), some (b,ob) => R a b ∧ oa = ob
    | _,_ => False

private theorem agree_pure {α : Type} {R : α → α → Prop} {a b} (r : R a b)
    : EffectsAgree R (pure a) (pure b) :=
  fun _ => ⟨r,rfl⟩

private theorem agree_same {α : Type} (m : NodeEffect α) : EffectsAgree Eq m m := by
  intro o; cases m o <;> simp

private theorem agree_bind {α β : Type} {P : α → α → Prop} {R : β → β → Prop}
    {a b : NodeEffect α} {f g : α → NodeEffect β} (hm : EffectsAgree P a b)
    (hk : ∀ x y, P x y → EffectsAgree R (f x) (g y))
    : EffectsAgree R (a >>= f) (b >>= g) := by
  intro out; specialize hm out
  change (match ((a out).bind fun ⟨x,o⟩ => f x o),((b out).bind fun ⟨y,o⟩ => g y o) with
    | none,none => True | some (x,oa),some (y,ob) => R x y ∧ oa=ob | _,_ => False)
  cases ea : a out with
  | none => cases eb : b out <;> simp_all
  | some pa =>
      rcases pa with ⟨x,oa⟩; cases eb : b out with
      | none => simp_all
      | some pb =>
          rcases pb with ⟨y,ob⟩
          simp only [ea,eb] at hm
          obtain ⟨r,rfl⟩ := hm; exact hk x y r oa

private theorem agree_then {α β : Type} {R : β → β → Prop} {a b : NodeEffect α}
    {f g : α → NodeEffect β} (eq : a = b) (hk : ∀ x, EffectsAgree R (f x) (g x))
    : EffectsAgree R (a >>= f) (b >>= g) := by
  subst b; exact agree_bind (agree_same a) (fun x _ h => h ▸ hk x)

private theorem agree_fold {α β : Type} {R : β → β → Prop} (xs : List α)
    {a b : β} (r : R a b) {f g : β → α → NodeEffect β}
    (h : ∀ x ∈ xs, ∀ a b, R a b → EffectsAgree R (f a x) (g b x))
    : EffectsAgree R (xs.foldlM f a) (xs.foldlM g b) := by
  induction xs generalizing a b with
  | nil => exact agree_pure r
  | cons x xs ih =>
      simp only [List.foldlM_cons]
      exact agree_bind (h _ List.mem_cons_self _ _ r) (fun _ _ hr => ih hr (by grind))

private theorem Related.edit {a b : NodeState} (h : Related n a b)
    (f : NodeState → NodeState) (ha : frame (f (frame a)) = frame (f a) := by rfl)
    (hb : frame (f (frame b)) = frame (f b) := by rfl)
    (sent : ∀ i < n, (f a).sentIndex i = (f b).sentIndex i := by exact h.sent)
    (mi : ∀ i < n, (f a).matchIndex i = (f b).matchIndex i := by exact h.matchIdx)
    (bound : LogWithin n (f a) := by exact h.logWithin)
    : Related n (f a) (f b) :=
  ⟨ha.symm.trans ((congrArg (fun s => frame (f s)) h.core).trans hb),sent,mi,bound⟩

private theorem record_congr {a b : NodeState} (h : Related n a b) (self ci : Nat)
    : Related n (a.recordCommit self ci) (b.recordCommit self ci) := by
  let update (s : NodeState) := {s with
    commitIndex := ci
    retiredCommittedIndex := s.retiredCommittedIndex.orElse (fun _ => Model.Node.firstLogIndexAfter (s.log.take ci) 0 (fun x => decide (self ∈ x.metadata.retirementConfirmations)))}
  have hr := h.edit update
  let clear (s : NodeState) := {s with role := .none, primaryKnown := false}
  let yes (s : NodeState) := !s.retiredCommittedIndex.isSome = true ∧ (update s).isRetiredCommitted self
  have eq : yes a = yes b := h.observable yes
  change Related n (if yes a then clear (update a) else update a)
    (if yes b then clear (update b) else update b)
  simp only [eq]
  split
  · exact hr.edit (fun s => {s with role := .none, primaryKnown := false})
  · exact hr

private theorem nominate_congr {a b : NodeState} (h : Related n a b) (caps : Caps)
    (self : Nat) (exc : CCF.Finset Nat)
    : EffectsAgree (Related n) (Model.Node.nominateSuccessor caps a self exc)
        (Model.Node.nominateSuccessor caps b self exc) := by
  unfold Model.Node.nominateSuccessor
  rw [h.observable NodeState.role,successor_congr h self exc,h.observable NodeState.currentTerm]
  apply agree_then rfl; intro _
  dsimp only
  cases Model.Node.findSuccessor b self exc with
  | none => exact agree_pure h
  | some dst => exact agree_then rfl (fun _ => agree_pure h)

private theorem advance_congr {a b : NodeState} (h : Related n a b) (caps : Caps)
    (self : Nat)
    : EffectsAgree (Related n) (Model.Node.advanceCommit caps a self)
        (Model.Node.advanceCommit caps b self) := by
  unfold Model.Node.advanceCommit
  dsimp only
  rw [highest_congr h self,h.observable NodeState.commitIndex]
  split
  · exact agree_pure h
  have hr := record_congr h self (Model.Node.highestCommittableIndex b self)
  simp only [hr.observable (fun s => s.isRetiredCommitted self)]
  split
  · rw [h.observable NodeState.role]; split
    · rw [hr.observable NodeState.log,hr.observable NodeState.retiredCommittedIndex]
      exact agree_bind (nominate_congr h caps self _) (fun _ _ _ => agree_pure hr)
    · exact agree_pure hr
  · exact agree_pure hr

private theorem ae_congr {a b : NodeState} (h : Related n a b) {j : Nat} (hj : j < n)
    (stop : Nat)
    : Model.Node.makeAppendEntriesRequest a j stop
      = Model.Node.makeAppendEntriesRequest b j stop := by
  simp only [Model.Node.makeAppendEntriesRequest,h.sent j hj,h.observable NodeState.currentTerm,h.observable NodeState.log,h.observable NodeState.commitIndex]

private theorem send_congr {a b : NodeState} (h : Related n a b) (caps : Caps)
    (self dst stop : Nat) (hd : dst < n)
    : EffectsAgree (Related n) (Model.Node.sendEntries caps self a dst stop)
        (Model.Node.sendEntries caps self b dst stop) := by
  unfold Model.Node.sendEntries
  apply agree_then
  · simp only [h.observable NodeState.role,h.observable (fun s => Model.Node.eligiblePeers s self),h.sent dst hd,
      h.observable NodeState.log,h.observable (fun s => s.isRetiredCommitted self)]
  intro _
  apply agree_then
  · rw [ae_congr h hd]
  intro _; apply agree_pure
  exact h.edit (fun s => {s with sentIndex := CCF.Function.update s.sentIndex dst stop})
    (sent := fun i hi => by simp [CCF.Function.update,h.sent i hi])

private theorem broadcastAE_congr {a b : NodeState} (h : Related n a b) (caps : Caps)
    {js : List Nat} (hj : ∀ j ∈ js, j < n)
    : (forIn js ()
          (fun j _ => do
            caps.send
              (.appendEntriesRequest
                (Model.Node.makeAppendEntriesRequest a j a.log.length))
              j;
            pure (.yield ()))
        : NodeEffect Unit)
      = (forIn js ()
            (fun j _ => do
              caps.send
                (.appendEntriesRequest
                  (Model.Node.makeAppendEntriesRequest b j b.log.length))
                j;
              pure (.yield ()))
          : NodeEffect Unit) := by
  rw [h.observable NodeState.log]
  induction js with
  | nil => rfl
  | cons j js ih =>
      simp only [List.forIn_cons,ae_congr h (hj j List.mem_cons_self)]
      congr 1; funext step; cases step <;> first | rfl | exact ih (by grind)

private theorem appendOne_congr {a b : NodeState} (h : Related n a b) (caps : Caps)
    (self : Nat) (x : EntryContent) (hx : EntryWithin n ⟨0,x⟩)
    : EffectsAgree (Related n) (Model.Node.appendEntry caps self a x)
        (Model.Node.appendEntry caps self b x) := by
  let push (s : NodeState) : NodeState := {s with log := s.log ++ [({term := s.currentTerm,content := x} : Entry)]}
  have pushed {s t : NodeState} (hr : Related n s t) : Related n (push s) (push t) :=
    hr.edit push (sent := hr.sent) (mi := hr.matchIdx) (bound := by
      intro e he; rcases List.mem_append.mp he with h₁ | h₂
      · exact hr.logWithin _ h₁
      · simp only [List.mem_singleton] at h₂; subst e; exact hx)
  let hook (s : NodeState) : NodeEffect NodeState := do
    match x.metadata.configuration with
    | none => pure (push s)
    | some nodes =>
      guard (nodes.Nonempty ∧ nodes ≠ Model.Node.latestConfigurationMembers (Model.Node.configurationHistory s.log) ∧ nodes.Disjoint (Model.Node.removedNodes s.log))
      let added := (nodes \ Model.Node.eligiblePeers s self).erase self
      let s := {s with sentIndex := fun j => if j ∈ added then s.log.length else s.sentIndex j}
      for j in added.sort do caps.send (.appendEntriesRequest (Model.Node.makeAppendEntriesRequest s j s.log.length)) j
      pure (push s)
  have act : EffectsAgree (Related n) (hook a) (hook b) := by
    unfold hook; cases opt : x.metadata.configuration with
    | none => exact agree_pure (pushed h)
    | some nodes =>
        dsimp only
        apply agree_then
        · rw [h.observable NodeState.log]
        intro _
        have peers : Model.Node.eligiblePeers a self = Model.Node.eligiblePeers b self :=
          h.observable (fun s => Model.Node.eligiblePeers s self)
        rw [peers]
        let added := (nodes \ Model.Node.eligiblePeers b self).erase self
        let update (s : NodeState) :=
          {s with sentIndex := fun j => if j ∈ added then s.log.length else s.sentIndex j}
        have hu :=
          h.edit update
            (sent :=
              fun i hi => by simp only [update,h.observable NodeState.log,h.sent i hi])
        apply agree_then
        · apply broadcastAE_congr hu
          intro j hj
          have mem : j ∈ nodes :=
            (CCF.Finset.mem_sdiff.mp ((CCF.Finset.mem_erase.mp hj).2)).1
          exact hx j
            (CCF.Finset.mem_union.mpr
              (.inl (by change j ∈ x.metadata.configuration.getD ∅; rw [opt]; exact mem)))
        intro _; exact agree_pure (pushed hu)
  unfold Model.Node.appendEntry; dsimp only
  by_cases sig : x.isSignature = true <;> simp only [sig,Bool.false_eq_true,ite_true,ite_false]
  all_goals try (apply agree_then (by rw [h.observable NodeState.log]); intro _)
  all_goals
    by_cases conf : x.metadata.retirementConfirmations.Nonempty <;> simp only [conf,ite_true,ite_false]
  all_goals try (apply agree_then (by rw [h.observable NodeState.retirementCompletedNodes,h.observable NodeState.log]); intro _)
  all_goals cases opt : x.metadata.configuration <;> simpa only [hook,opt,pure_bind] using act

private theorem appendBatch_congr {a b : NodeState} (h : Related n a b) (caps : Caps)
    (self : Nat) (xs : List AppendEntryInput) (hx : InputWithin n (.append xs))
    : EffectsAgree (Related n) (Model.Node.appendBatch caps self a xs)
        (Model.Node.appendBatch caps self b xs) := by
  unfold Model.Node.appendBatch
  apply agree_then
  · simp only [h.observable NodeState.role,h.observable (fun s => s.isRetiredCommitted self)]
  intro _
  apply agree_bind (P := Related n)
  · apply agree_fold xs h
    intro x hmem s t hr; specialize hx x hmem
    apply agree_bind (appendOne_congr hr caps self _ hx.1)
    intro _ _ hr
    apply agree_fold _ hr
    intro p hp a b h'
    exact send_congr h' caps self p.1 p.2 (hx.2 p hp)
  · exact fun _ _ hr => advance_congr hr caps self

private theorem aware_congr {a b : NodeState} (h : Related n a b) (term : Nat)
    : Related n (Model.Node.becomeAwareOfNewTerm a term)
        (Model.Node.becomeAwareOfNewTerm b term) :=
  h.edit (Model.Node.becomeAwareOfNewTerm · term)

private theorem init_congr {a b : NodeState} (h : Related n a b) (xs : List Entry)
    (hx : ∀ x ∈ xs, EntryWithin n x)
    : EffectsAgree (Related n) (Model.Node.initAsBackup a xs)
        (Model.Node.initAsBackup b xs) := by
  unfold Model.Node.initAsBackup
  apply agree_then
  · simp only [h.observable NodeState.isFresh]
  intro _; exact agree_pure (aware_congr (h.edit (fun s => {s with log := xs,commitIndex := xs.length}) (bound := hx)) _)

private theorem primary_congr {a b : NodeState} (h : Related n a b)
    : Related n (Model.Node.primaryState a) (Model.Node.primaryState b) := by
  refine h.edit Model.Node.primaryState (sent := fun i _ => h.observable (fun s => (Model.Node.primaryState s).sentIndex i)) (mi := fun _ _ => rfl) (bound := ?_)
  intro x hx; simp only [Model.Node.primaryState] at hx
  split at hx
  · exact h.logWithin x (List.mem_of_mem_take hx)
  · exact h.logWithin x hx

private theorem becomePrimary_congr {a b : NodeState} (h : Related n a b) (caps : Caps)
    (self : Nat)
    : EffectsAgree (Related n) (Model.Node.becomePrimary caps self a)
        (Model.Node.becomePrimary caps self b) := by
  unfold Model.Node.becomePrimary
  apply agree_bind (advance_congr (primary_congr h) caps self)
  intro s t hr
  rw [← hr.observable (fun s => Model.Node.eligiblePeers s self)]
  exact agree_then (broadcastAE_congr hr caps (eligible_bound hr.logWithin self)) (fun _ => agree_pure hr)

private theorem agree_ite {α : Type} {R : α → α → Prop} {p q : Prop} [Decidable p]
    [Decidable q] {x y u v : NodeEffect α} (e : p = q) (yes : EffectsAgree R x y)
    (no : EffectsAgree R u v)
    : EffectsAgree R (if p then x else u) (if q then y else v) := by
  by_cases hp : p <;> simp only [← e,hp,ite_true,ite_false] <;> assumption

private theorem elect_congr {a b : NodeState} (h : Related n a b) (caps : Caps)
    (self : Nat)
    : EffectsAgree (Related n) (Model.Node.electIfQuorum caps self a)
        (Model.Node.electIfQuorum caps self b) :=
  agree_ite
    (h.observable
      (fun s =>
        s.role = .candidate
        ∧ Model.Node.hasQuorum s.activeConfigurations s.votesGranted
        ∧ ¬ s.isRetiredCommitted self))
    (becomePrimary_congr h caps self) (agree_pure h)

private theorem candidate_congr {a b : NodeState} (h : Related n a b) (caps : Caps)
    (self : Nat)
    : EffectsAgree (Related n) (Model.Node.becomeCandidate caps a self)
        (Model.Node.becomeCandidate caps b self) := by
  let campaign (s : NodeState) := {s with role := .candidate, currentTerm := s.currentTerm+1, votedFor := some self,
                                          primaryKnown := false, votesGranted := {self}, preVotesGranted := ∅}
  have hr := h.edit campaign
  unfold Model.Node.becomeCandidate
  apply agree_bind (elect_congr hr caps self)
  intro s t hs; apply agree_then
  · exact hr.observable (fun x => Model.Node.broadcastToOthers caps self x (.requestVoteRequest (Model.Node.makeRequestVoteRequest x)))
  intro _; exact agree_pure hs

private theorem preCandidate_congr {a b : NodeState} (h : Related n a b) (caps : Caps)
    (self : Nat)
    : EffectsAgree (Related n) (Model.Node.becomePreVoteCandidate caps a self)
        (Model.Node.becomePreVoteCandidate caps b self) := by
  let campaign (s : NodeState) := {s with role := .preVoteCandidate, primaryKnown := false, preVotesGranted := {self}}
  have hr := h.edit campaign
  unfold Model.Node.becomePreVoteCandidate
  apply agree_ite (hr.observable (fun s => Model.Node.hasQuorum s.activeConfigurations s.preVotesGranted)) (candidate_congr hr caps self)
  apply agree_then
  · exact hr.observable (fun x => Model.Node.broadcastToOthers caps self x (.requestPreVoteRequest (Model.Node.makeRequestVoteRequest x)))
  intro _; exact agree_pure hr

private theorem act_congr {a b : NodeState} (h : Related n a b) (caps : Caps) (self : Nat)
    (i : Input) (hi : InputWithin n i)
    : EffectsAgree (Related n) (Model.Node.act caps self a i)
        (Model.Node.act caps self b i) := by
  cases i with
  | append xs => exact appendBatch_congr h caps self xs hi
  | sendEntries dst k => exact send_congr h caps self dst k hi
  | nominateSuccessor => exact nominate_congr h caps self ∅
  | initAsBackup xs => exact init_congr h xs hi
  | timeout kind =>
      cases kind with
      | election =>
          apply agree_then
            (h.observable
              (fun s => (guard (Model.Node.canStartElection s self) : NodeEffect Unit)))
          intro _; exact preCandidate_congr h caps self
      | checkQuorum =>
          apply agree_then
            (h.observable
              (fun s =>
                (guard (s.role = .primary ∧ (s.activeMembers.erase self).Nonempty)
                  : NodeEffect Unit)))
          intro _; exact agree_pure
            (h.edit (fun s => {s with role := .follower, primaryKnown := false}))

private theorem updateTerm_congr {a b : NodeState} (h : Related n a b) (term : Nat)
    : Related n (Model.Node.updateTerm a term) (Model.Node.updateTerm b term) := by
  unfold Model.Node.updateTerm; rw [h.observable NodeState.currentTerm]
  split <;> first | exact h | exact aware_congr h term

private theorem observe_congr {a b : NodeState} (h : Related n a b) (m : Message)
    : Related n (Model.Node.observeTerm a m) (Model.Node.observeTerm b m) := by
  cases m <;> first | exact h | exact updateTerm_congr h _ | skip
  simp only [Model.Node.observeTerm,h.observable NodeState.role]
  by_cases hb : b.role = .primary <;> simp only [hb,ite_true,ite_false] <;> first | exact h | exact updateTerm_congr h _

private theorem aeReply_congr {a b : NodeState} (h : Related n a b) (caps : Caps)
    (self src : Nat) (srcN : src < n) (r : AppendEntriesResponse)
    : EffectsAgree (Related n) (Model.Node.handleAppendEntriesResponse caps self a src r)
        (Model.Node.handleAppendEntriesResponse caps self b src r) := by
  unfold Model.Node.handleAppendEntriesResponse
  apply agree_ite (h.observable (fun s => (s.role != .primary) = true)) (agree_pure h)
  by_cases success : r.success = true <;> simp only [success,ite_true,ite_false,Bool.false_eq_true]
  case pos =>
    apply agree_ite (h.observable (fun s => r.term = s.currentTerm)) _ (agree_pure h)
    apply advance_congr
    exact h.edit (fun s => {s with matchIndex := CCF.Function.update s.matchIndex src (max (s.matchIndex src) r.lastLogIndex)})
      (mi := fun i hi => by simp [CCF.Function.update,h.matchIdx src srcN,h.matchIdx i hi])
  case neg =>
    apply agree_pure
    exact h.edit (fun s => {s with sentIndex := CCF.Function.update s.sentIndex src (max (min (Model.Node.findHighestPossibleMatch s.log r.lastLogIndex r.term) (s.sentIndex src)) (s.matchIndex src))})
      (sent := fun i hi => by simp [CCF.Function.update,h.observable NodeState.log,h.sent src srcN,h.matchIdx src srcN,h.sent i hi])

private theorem vote_congr {a b : NodeState} (h : Related n a b) (caps : Caps) (src : Nat)
    (r : RequestVoteRequest)
    : EffectsAgree (Related n) (Model.Node.handleRequestVoteRequest caps a src r)
        (Model.Node.handleRequestVoteRequest caps b src r) := by
  let bit (s : NodeState) := decide (r.term = s.currentTerm ∧ Model.Node.voteLogUpToDate s r ∧ !s.primaryKnown ∧ (s.votedFor = none ∨ s.votedFor = some src))
  have e := h.observable bit
  unfold Model.Node.handleRequestVoteRequest; dsimp only
  apply agree_then
  · change caps.send (.requestVoteResponse ⟨a.currentTerm,bit a⟩) src = caps.send (.requestVoteResponse ⟨b.currentTerm,bit b⟩) src
    rw [e,h.observable NodeState.currentTerm]
  intro _; apply agree_pure
  change Related n (if bit a then _ else a) (if bit b then _ else b)
  rw [e]; split <;> first | exact h | exact h.edit (fun s => {s with votedFor := some src})

private theorem voteReply_congr {a b : NodeState} (h : Related n a b) (caps : Caps)
    (self src : Nat) (r : RequestVoteResponse)
    : EffectsAgree (Related n) (Model.Node.handleRequestVoteResponse caps self a src r)
        (Model.Node.handleRequestVoteResponse caps self b src r) := by
  apply agree_ite (h.observable (fun s => s.role = .candidate ∧ r.term = s.currentTerm ∧ r.voteGranted))
  · exact elect_congr (h.edit (fun s => {s with votesGranted := insert src s.votesGranted})) caps self
  · exact agree_pure h

private theorem preVoteReply_congr {a b : NodeState} (h : Related n a b) (caps : Caps)
    (self src : Nat) (r : RequestVoteResponse)
    : EffectsAgree (Related n) (Model.Node.handleRequestPreVoteResponse caps self a src r)
        (Model.Node.handleRequestPreVoteResponse caps self b src r) := by
  apply agree_ite (h.observable (fun s => s.role = .preVoteCandidate ∧ r.term = s.currentTerm ∧ r.voteGranted))
  · have hr := h.edit (fun s => {s with preVotesGranted := insert src s.preVotesGranted})
    exact agree_ite (hr.observable (fun s => Model.Node.hasQuorum s.activeConfigurations s.preVotesGranted)) (candidate_congr hr caps self) (agree_pure hr)
  · exact agree_pure h

private theorem fromPrimary_congr {a b : NodeState} (h : Related n a b) (self : Nat)
    (r : AppendEntriesRequest) (hw : ∀ x ∈ r.entries, EntryWithin n x)
    : Related n (Model.Node.handleAppendEntiresFromPrimary self a r).1
        (Model.Node.handleAppendEntiresFromPrimary self b r).1
      ∧ (Model.Node.handleAppendEntiresFromPrimary self a r).2
        = (Model.Node.handleAppendEntiresFromPrimary self b r).2 := by
  let commit (s : NodeState) := s.recordCommit self (max s.commitIndex (Model.Node.maxCommittableIndexUpTo s.log (min r.primaryCommit (r.prevLogIndex+r.entries.length))))
  have commitH {x y} (hr : Related n x y) : Related n (commit x) (commit y) := by
    unfold commit; rw [hr.observable NodeState.commitIndex,hr.observable NodeState.log]; exact record_congr hr _ _
  let push (s : NodeState) (x : Entry) := {s with log := s.log ++ [x]}
  let trial (s : NodeState) (x : Entry) := if x.content.isSignature then commit (push s x) else push s x
  have fold (xs : List Entry) {s t : NodeState} (hr : Related n s t) (hxs : ∀ x ∈ xs, EntryWithin n x) :
      Related n (xs.foldl trial s) (xs.foldl trial t) := by
    induction xs generalizing s t with
    | nil => exact hr
    | cons x xs ih =>
        have hu := hr.edit (push · x) (sent := hr.sent) (mi := hr.matchIdx) (bound := by
          intro e he; rcases List.mem_append.mp he with he | he
          · exact hr.logWithin _ he
          · simp only [List.mem_singleton] at he; subst e; exact hxs _ List.mem_cons_self)
        simp only [List.foldl_cons]; apply ih _ (by grind)
        unfold trial; split <;> first | exact commitH hu | exact hu
  let suffix := r.entries.drop (a.log.length-r.prevLogIndex)
  let final (s : NodeState) := commit (suffix.foldl trial s)
  have hr : Related n (final a) (final b) := commitH (fold suffix h (fun x hx => hw _ (List.mem_of_mem_drop hx)))
  unfold Model.Node.handleAppendEntiresFromPrimary
  dsimp only
  have eq : r.entries.drop (b.log.length-r.prevLogIndex) = suffix := by rw [← h.observable NodeState.log]
  rw [eq]
  exact ⟨
    hr,
    congrArg
      (fun term => AppendEntriesResponse.mk term true (r.prevLogIndex + r.entries.length))
      (hr.observable NodeState.currentTerm)
  ⟩

private theorem aeRequest_congr {a b : NodeState} (h : Related n a b) (caps : Caps)
    (self src : Nat) (r : AppendEntriesRequest) (hw : ∀ x ∈ r.entries, EntryWithin n x)
    : EffectsAgree (Related n) (Model.Node.handleAppendEntriesRequest caps self src a r)
        (Model.Node.handleAppendEntriesRequest caps self src b r) := by
  let prepare (s : NodeState) := if r.term = s.currentTerm ∧ (s.role = .candidate ∨ s.role = .preVoteCandidate) then Model.Node.becomeAwareOfNewTerm s r.term else s
  have hp : Related n (prepare a) (prepare b) := by
    unfold prepare; rw [h.observable NodeState.role,h.observable NodeState.currentTerm]
    split <;> first | exact h | exact aware_congr h _
  let accept (s : NodeState) := {s with primaryKnown := true}
  have ha := hp.edit accept (sent := hp.sent) (mi := hp.matchIdx) (bound := hp.logWithin)
  let conflict (s : NodeState) := Model.Node.firstTermConflictIndex s r
  let trim (s : NodeState) := match conflict s with
    | none => s
    | some i => {s with log := s.log.take (i-1), isNewFollower := false}
  have trimmed {s t : NodeState} (hr : Related n s t) : Related n (trim s) (trim t) := by
    unfold trim; rw [hr.observable conflict]; cases conflict t with
    | none => exact hr
    | some i =>
        exact hr.edit (fun s => {s with log := s.log.take (i - 1),isNewFollower := false})
          (sent := hr.sent) (mi := hr.matchIdx)
          (bound := fun x hx => hr.logWithin _ (List.mem_of_mem_take hx))
  let deliver (s : NodeState) : NodeEffect NodeState := do
    let (next,response) := Model.Node.handleAppendEntiresFromPrimary self (trim s) r
    caps.send (.appendEntriesResponse response) src
    pure next
  have deliverH {s t : NodeState} (hr : Related n s t) : EffectsAgree (Related n) (deliver s) (deliver t) := by
    obtain ⟨st,resp⟩ := fromPrimary_congr (trimmed hr) self r hw
    unfold deliver
    cases hx : Model.Node.handleAppendEntiresFromPrimary self (trim s) r with
    | mk x rx =>
        cases hy : Model.Node.handleAppendEntiresFromPrimary self (trim t) r with
        | mk y ry =>
            simp only [hx,hy] at st resp; subst ry; exact agree_then rfl (fun _ => agree_pure st)
  unfold Model.Node.handleAppendEntriesRequest
  apply agree_ite
    (hp.observable
      (fun s => r.term < s.currentTerm ∨ ¬ Model.Node.appendEntryMatchesLog s r))
  · apply agree_ite (hp.observable (fun s => r.term < s.currentTerm ∨ Model.Node.termAt s.log r.prevLogIndex = 0))
    · apply agree_then (hp.observable (fun s => caps.send (.appendEntriesResponse ⟨s.currentTerm,false,s.log.length⟩) src))
      intro _; exact agree_pure hp
    · apply agree_then (hp.observable (fun s => let i := Model.Node.findHighestPossibleMatch s.log r.prevLogIndex r.prevLogTerm; caps.send (.appendEntriesResponse ⟨Model.Node.termAt s.log i,false,i⟩) src))
      intro _; exact agree_pure hp
  · apply agree_ite (ha.observable (fun s => r.prevLogIndex < s.commitIndex ∨ ((conflict s).isSome ∧ !s.isNewFollower))) (agree_pure ha)
    exact deliverH ha

private theorem receive_congr {a b : NodeState} (h : Related n a b) (caps : Caps)
    (self src : Nat) (m : Message) (srcN : src < n) (within : MessageWithin n m)
    : EffectsAgree (Related n) (Model.Node.receive caps self src a m)
        (Model.Node.receive caps self src b m) := by
  let needs := match m with
    | .appendEntriesResponse _ | .requestVoteResponse _ | .requestPreVoteResponse _ => true
    | _ => false
  have hr := observe_congr h m
  unfold Model.Node.receive
  apply agree_ite (h.observable (fun s => needs ∧ src ∉ Model.Node.eligiblePeers s self))
    (agree_pure h)
  cases m with
  | appendEntriesRequest r => exact aeRequest_congr hr caps self src r within
  | appendEntriesResponse r => exact aeReply_congr hr caps self src srcN r
  | requestVoteRequest r => exact vote_congr hr caps src r
  | requestVoteResponse r => exact voteReply_congr hr caps self src r
  | requestPreVoteResponse r => exact preVoteReply_congr hr caps self src r
  | proposeRequestVoteRequest term =>
      exact agree_ite
        (hr.observable
          (fun s => term = s.currentTerm ∧ Model.Node.canStartElection s self))
        (candidate_congr hr caps self) (agree_pure hr)
  | requestPreVoteRequest r =>
      apply agree_then
        (hr.observable
          (fun s =>
            caps.send
              (.requestPreVoteResponse
                ⟨
                  s.currentTerm,
                  decide (r.term = s.currentTerm ∧ Model.Node.voteLogUpToDate s r)
                ⟩)
              src))
      intro _; exact agree_pure hr

end Concrete

theorem _root_.Consensus.MidTrace.Proofs.PureLists.NodeStateEqOn.step_congr
    {a b : Model.Node.NodeState} (h : NodeStateEqOn n a b) (within : NodeWithin n a)
    (caps : Model.Node.Caps) (self : Nat) (event : Model.Node.Event)
    (eventWithin
      : match event with
        | .internal i => InputWithin n i
        | .receive src m => src < n ∧ MessageWithin n m)
    : Concrete.EffectsAgree (NodeStateEqOn n) (Model.Node.step caps self a event)
        (Model.Node.step caps self b event) := by
  have rel := Concrete.related_of_eqOn h within.1
  have paired
      : Concrete.EffectsAgree (Concrete.Related n) (Model.Node.step caps self a event)
          (Model.Node.step caps self b event) := by
    cases event with
    | internal i => exact Concrete.act_congr rel caps self i eventWithin
    | receive src m =>
        exact Concrete.receive_congr rel caps self src m eventWithin.1 eventWithin.2
  intro out; specialize paired out
  cases ha : Model.Node.step caps self a event out with
  | none => cases hb : Model.Node.step caps self b event out <;> simp_all
  | some pa =>
      rcases pa with ⟨a',oa⟩; cases hb : Model.Node.step caps self b event out with
      | none => simp_all
      | some pb =>
          rcases pb with ⟨b',ob⟩; simp only [ha,hb] at paired
          exact ⟨paired.1.eqOn,paired.2⟩

private theorem recordCommit_log (s : Model.Node.NodeState) (self ci : Nat)
    : (s.recordCommit self ci).log = s.log := by
  unfold Model.Node.NodeState.recordCommit; dsimp only; split <;> rfl

theorem fromPrimary_log (s : Model.Node.NodeState) (self : Nat)
    (r : Model.Node.AppendEntriesRequest)
    : (Model.Node.handleAppendEntiresFromPrimary self s r).1.log
      = s.log ++ r.entries.drop (s.log.length - r.prevLogIndex) := by
  let commit (s : Model.Node.NodeState) := s.recordCommit self
    (max s.commitIndex (Model.Node.maxCommittableIndexUpTo s.log (min r.primaryCommit (r.prevLogIndex+r.entries.length))))
  let push (s : Model.Node.NodeState) (x : Model.Node.Entry) := {s with log := s.log ++ [x]}
  let add (s : Model.Node.NodeState) (x : Model.Node.Entry) := if x.content.isSignature then commit (push s x) else push s x
  have append (s : Model.Node.NodeState) (x : Model.Node.Entry) : (add s x).log = s.log ++ [x] := by
    unfold add; split
    · exact recordCommit_log _ _ _
    · rfl
  have fold (xs : List Model.Node.Entry) (s : Model.Node.NodeState)
      : (xs.foldl add s).log = s.log ++ xs := by
    induction xs generalizing s with
    | nil => simp
    | cons x xs ih =>
        simp only [List.foldl_cons,ih,append,List.append_assoc,List.singleton_append]
  change (commit ((r.entries.drop (s.log.length-r.prevLogIndex)).foldl add s)).log = _
  exact (recordCommit_log _ _ _).trans (fold _ _)

/-- In both models the entire output log is exact, even with unmatched prefixes or
    a commit index outside the visible log. The roles, latch, and sends are separate
    obligations: recording a commit never edits log entries. -/
theorem handleAppendEntiresFromPrimary_log_spec {s : SNode} {m : SMsg}
    {limit msgLimit : Nat} (hs : NodeEnc I B d σ e n limit s)
    (hm : MsgEnc I B d σ e n msgLimit m) (self : Nat)
    (r : Model.Node.AppendEntriesRequest) (prev : num σ e m[M_PREV]! = r.prevLogIndex)
    (ent : decodeLog σ e n (msgEntries m) = r.entries)
    : decodeLog σ e n (Gen.handleAppendEntiresFromPrimary ⟨n⟩ self s m d).1.log
      = (Model.Node.handleAppendEntiresFromPrimary self (decodeNode σ e n s)
          r).1.log := by
  let start := natSub s.log.len m[M_PREV]! d
  let incoming := (msgEntries m).drop start d
  have p := hm.wf.field M_PREV (by simp [msgHeaderSorts,M_PREV]; omega)
  have ps : (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr)[M_PREV]! = .int := append_at _ _ (by decide)
  have hp : TermEnc I B d σ e .int m[M_PREV]! := ⟨ps ▸ p,hm.header M_PREV (by decide)⟩
  have startE : num σ e start = ((decodeLog σ e n s.log).length - r.prevLogIndex : Nat) := by
    rw [show num σ e start = _ from eval_natSub σ e d s.log.len m[M_PREV]!,log_length hs.log,prev]; omega
  have ⟨win,entries⟩ := drop_spec hm.entries (enc_max (enc_sub ⟨hs.log.wf.len,hs.log.length.1⟩ hp) (enc_int 0)) startE
  have log := decodeLog_append σ e hs.log win
  change decodeLog σ e n (s.log.append incoming d) = _
  rw [fromPrimary_log,show decodeLog σ e n (s.log.append incoming d) = _ from log]
  change _ = (decodeLog σ e n s.log) ++ r.entries.drop ((decodeLog σ e n s.log).length - r.prevLogIndex)
  rw [entries,ent]

/-! ## Outgoing AppendEntries

The backing-array offset and the Raft prefix index are different coordinates.
The offset equals the prefix index on nonempty sends from a zero-origin log. -/

theorem mkMsg_some_fields (tag : Int) (term : Tm) (fields : List (Nat × Tm)) (l : SList)
    : let m : SMsg := mkMsg ⟨n⟩ tag term fields (some l) d
      msgEntries m = l ∧ ∀ j < M_ENT_OFF, m[j]! = (headerFields tag term fields)[j]! := by
  let h := headerFields tag term fields
  let h' := (h.set! M_ENT_OFF l.off).set! M_ENT_LEN l.len
  have size (xs : List (Nat × Tm)) (a : Array Tm) :
      (xs.foldl (fun (t : Array Tm) p => t.set! p.1 p.2) a).size = a.size := by
    induction xs generalizing a with
    | nil => rfl
    | cons x xs ih => rw [List.foldl_cons,ih]; simp [Array.set!_eq_setIfInBounds]
  have w : h.size = M_ENTS := size fields (headerBase tag term)
  have w' : h'.size = M_ENTS := by simp [h',Array.set!_eq_setIfInBounds,w]
  have run : mkMsg ⟨n⟩ tag term fields (some l) d = h' ++ l.arrs := by simp only [mkMsg,reader_bind,run_header,pure_apply]; rfl
  have field (j : Nat) (hj : j < M_ENTS) : (h' ++ l.arrs)[j]! =
      if M_ENT_LEN = j then l.len else if M_ENT_OFF = j then l.off else h[j]! := by
    rw [append_at h' l.arrs (w' ▸ hj)]
    dsimp only [h']
    rw [setField_at (h.set! M_ENT_OFF l.off) (by simpa [Array.set!_eq_setIfInBounds,w] using hj),setField_at h (w ▸ hj)]
  dsimp only []; rw [run]
  constructor
  · unfold msgEntries
    rw [field _ (by decide),field _ (by decide)]
    simp only [Array.size_append,← w',Array.extract_append_right,Array.extract_size]; rfl
  · intro j hj
    have key : j < M_ENTS := by unfold M_ENT_OFF M_ENTS at *; omega
    rw [field j key,ite_eq_right (by unfold M_ENT_LEN M_ENT_OFF at *; omega),ite_eq_right (by omega)]

theorem makeAppendEntriesRequest_fields (s : SNode) (dst : Nat) (k : Tm)
    : let m : SMsg := makeAppendEntriesRequest ⟨n⟩ s dst k d
      msgEntries m = messageEntries s.log s.sent[dst]! k d
      ∧ m[M_PREV]! = s.sent[dst]! := by
  let p := s.sent[dst]!
  let fields := [(M_PREV,p),(M_PREV_TERM,termAt s.log p d),(M_PRIMARY_COMMIT,s.ci)]
  let l := messageEntries s.log p k d
  have ⟨es,h⟩ := mkMsg_some_fields (n := n) (d := d) TAG_AE s.ct fields l
  exact ⟨es,(h M_PREV (by decide)).trans rfl⟩

theorem messageEntries_nonempty_offset (l : SList) (prev last : Tm) (d : Nat)
    (hn : 0 < num σ e (messageEntries l prev last d).len)
    : num σ e (messageEntries l prev last d).off = num σ e l.off + num σ e prev := by
  change 0 < num σ e (((l.drop prev d).take (natSub last prev d) d).len) at hn
  rw [take_len,drop_len] at hn
  change ((addT l.off (minT prev l.len d) d).eval σ e).i = _
  rw [eval_add,eval_min]
  change num σ e l.off + min (num σ e prev) (num σ e l.len) = _
  omega

theorem makeAppendEntriesRequest_offset_iff (s : SNode) (dst : Nat) (k : Tm)
    : let m : SMsg := makeAppendEntriesRequest ⟨n⟩ s dst k d
      0 < num σ e (msgEntries m).len
      → (num σ e (msgEntries m).off = num σ e m[M_PREV]! ↔ num σ e s.log.off = 0) := by
  obtain ⟨entries,prev⟩ := makeAppendEntriesRequest_fields (n := n) (d := d) s dst k
  dsimp only []; rw [entries,prev]
  intro hn; rw [messageEntries_nonempty_offset _ _ _ _ hn]; omega

private theorem sendFrontier {s : SNode} {L dst : Nat} (hs : NodeEnc I B d σ e n L s)
    (hd : dst < n)
    : TermEnc I B d σ e .int s.sent[dst]!
      ∧ num σ e s.sent[dst]! = (decodeNode σ e n s).sentIndex dst
      ∧ num σ e s.sent[dst]! ≤ (L : Int) + 1 := by
  obtain ⟨⟨w,enc⟩,nonneg⟩ := hs.peers s.sent (by simp)
  have h := w ▸ hd
  have mem : s.sent[dst]! ∈ s.sent := by simp [getElem!_pos,h]
  refine ⟨enc _ mem,?_,hs.sentBound _ mem⟩
  change _ = (decodePeer (evalFields σ e s.sent) dst : Int)
  rw [peer_at h,Int.toNat_of_nonneg (nonneg _ mem)]

theorem makeAppendEntriesRequest_spec {s : SNode} {L dst stop : Nat} {last : Tm}
    (hs : NodeEnc I B d σ e n L s) (hd : dst < n) (hk : TermEnc I B d σ e .int last)
    (ek : num σ e last = stop)
    : let m := makeAppendEntriesRequest ⟨n⟩ s dst last d
      decodeMessage σ e n m
        = .appendEntriesRequest
            (Model.Node.makeAppendEntriesRequest (decodeNode σ e n s) dst stop)
      ∧ MsgEnc I B d σ e n (L + 1) m := by
  let st := decodeNode σ e n s
  let p := s.sent[dst]!
  obtain ⟨ht,hp,bound⟩ := sendFrontier hs hd
  let log := messageEntries s.log p last d
  obtain ⟨de,hl⟩ := messageEntries_spec hs.log ht hk hp ek
  have term := termAt_spec hs.log hp
  have len := log_length hl
  rw [de] at len
  have cap : num σ e log.len ≤ L+1 := by
    have top := hs.indices.1
    rw [log_length hs.log] at top
    change num σ e (messageEntries s.log s.sent[dst]! last d).len ≤ _
    rw [len]; simp only [Model.Node.messageEntries,List.length_take,List.length_drop]; omega
  let fields : List (Nat × Tm) := [(M_PREV,p),(M_PREV_TERM,termAt s.log p d),(M_PRIMARY_COMMIT,s.ci)]
  have args : ∀ t ∈ fields, M_TERM < t.1 ∧ t.1 < M_ENT_OFF ∧ HeaderField I B d σ e (L+1) t.1 t.2 := by
    intro t h; simp only [fields,List.mem_cons,List.not_mem_nil,or_false] at h
    rcases h with rfl | rfl | rfl
    · exact ⟨by decide_cbv,by decide_cbv,ht,fun _ => by rw [show num σ e p = _ from hp]; omega,fun _ => bound⟩
    · exact ⟨by decide_cbv,by decide_cbv,⟨wf_termAt hs.log.wf ht.wf,by rw [term]; trivial⟩,fun _ => by simp [num,p,term],
        fun h => False.elim ((by decide : ¬ MsgIndex M_PREV_TERM) h)⟩
    · exact ⟨by decide_cbv,by decide_cbv,hs.integers _ (by simp),fun _ => hs.naturals.2,fun _ => Int.le_trans hs.indices.2 (by omega)⟩
  obtain ⟨decoded,enc,_⟩ := mkMsg_spec (n := n) fields (some log) (hs.integers s.ct (by simp)) hs.naturals.1
    (by change (0:Int) ≤ 0 ∧ 0 ≤ 6; decide : 0 ≤ TAG_AE ∧ TAG_AE ≤ TAG_PROPOSE) args (by intro l h; cases h; exact ⟨hl,cap⟩)
  refine ⟨decoded.trans ?_,enc⟩
  change Model.Node.Message.appendEntriesRequest ⟨st.currentTerm,(num σ e p).toNat,(num σ e (termAt s.log p d)).toNat,
    decodeLog σ e n log,st.commitIndex⟩ = _
  rw [show num σ e p = _ from hp,show decodeLog σ e n log = _ from de]
  simp only [p,num,term,int_i,Int.toNat_natCast]; rfl

theorem NodeEnc.widen {s : SNode} {L K : Nat} (h : NodeEnc I B d σ e n L s) (hk : L ≤ K)
    : NodeEnc I B d σ e n K s := by
  have le : (L : Int) ≤ K := by omega
  exact {
    h with
      retired := ⟨h.retired.1,Int.le_trans h.retired.2 le⟩
      indices := ⟨Int.le_trans h.indices.1 le,Int.le_trans h.indices.2 le⟩
      sentBound := fun t ht => Int.le_trans (h.sentBound t ht) (by omega)
      matchBound := fun t ht => Int.le_trans (h.matchBound t ht) le
  }

theorem MsgEnc.widen {m : SMsg} {L K : Nat} (h : MsgEnc I B d σ e n L m) (hk : L ≤ K)
    : MsgEnc I B d σ e n K m :=
  {h with indices := fun j hj => Int.le_trans (h.indices j hj) (by omega)}

private theorem all_terms {l : SList} (hl : LogEnc I B d σ e n l) {term : Tm} {t : Nat}
    (wt : TmWF I B d term .int) (ht : term.eval σ e = .int t)
    : let g := l.all (fun r => eqT r[E_TERM]! term) d
      g.eval σ e = .bool ((decodeLog σ e n l).all (fun x => x.term == t))
      ∧ TmWF I B d g .bool := by
  let p := fun r : Array Value => r[E_TERM]!.eqScalar (.int t)
  have page : RowModel σ d e (fun r => eqT r[E_TERM]! term) (fun r => .bool (p r)) := by
    intro d' e' r ext; simp only [p,eval_eq,evalFields_getBang,ext.eval σ wt,ht]
  have val := eval_listAll_rows σ e d hl.wf page
  have dlog : decodeLog σ e n l = (rowsOf σ e l).map (decodeEntry n) := by simp [decodeLog,rowsOf,List.map_map,Function.comp_def]
  have read (r : Array Value) (hr : r ∈ rowsOf σ e l) : p r = ((decodeEntry n r).term == t) := by
    obtain ⟨j,hj,rfl⟩ := List.mem_map.mp hr
    have masked := hl.masked j (List.mem_range.mp hj)
    change (rowAt σ e l j)[E_TERM]!.eqScalar _ = _
    rw [show (rowAt σ e l j)[E_TERM]! = _ from congrArg (fun r : Array Value => r[E_TERM]!) masked,field_term]
    apply Bool.eq_iff_iff.mpr; simp [Value.eqScalar]; exact Int.natCast_inj
  have allEq : (rowsOf σ e l).all p = (decodeLog σ e n l).all (fun x => x.term == t) := by
    rw [dlog,List.all_map]; apply Bool.eq_iff_iff.mpr
    simp only [List.all_eq_true,Function.comp_apply]; grind
  refine ⟨congrArg Value.bool (val.trans allEq),wf_listAll hl.wf ?_⟩
  intro B' d' r ext hr
  exact wf_eq (.inl rfl) ((sort_term n) ▸ hr.field _ (width_term n))
    (wt.weaken ext.depth ext.slot)

private theorem primary_test {s : SNode} {L : Nat} (hs : NodeEnc I B d σ e n L s)
    : (eqK s.role ROLE_PRIMARY d).eval σ e
      = .bool (decide ((decodeNode σ e n s).role = .primary)) := by
  rw [eval_eqK,value_int (hs.integers s.role (by simp)).sorted]
  change Value.bool (num σ e s.role == ROLE_PRIMARY) = .bool (decide (decodeRole (num σ e s.role) = .primary))
  have h := hs.role
  generalize num σ e s.role = i at h ⊢
  unfold ROLE_PRIMARY at *
  have all : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by omega
  rcases all with rfl | rfl | rfl | rfl | rfl <;> rfl

theorem isRetiredCommitted_spec {s : SNode} {L self : Nat} (hs : NodeEnc I B d σ e n L s)
    (hi : self < n)
    : let g := s.isRetiredCommitted ⟨n⟩ self d
      g.eval σ e = .bool (decide ((decodeNode σ e n s).isRetiredCommitted self))
      ∧ TmWF I B d g .bool := by
  have r := retirement_spec hs hi
  refine ⟨?_,wf_eqK r.wfPhase _⟩
  simp only [SNode.isRetiredCommitted,reader_bind,eval_eqK,r.phase,Model.Node.NodeState.isRetiredCommitted]
  cases ((decodeNode σ e n s).retirement self).phase <;> rfl

private theorem set_all {xs : Array Tm} {P : Tm → Prop} (h : ∀ t ∈ xs, P t) {v : Tm}
    (hv : P v) (j : Nat)
    : ∀ t ∈ xs.set! j v, P t := by
  intro t ht; obtain ⟨i,hi,rfl⟩ := Array.mem_iff_getElem.mp ht
  have key : i < xs.size := by simpa [Array.set!_eq_setIfInBounds] using hi
  simp only [Array.set!_eq_setIfInBounds,Array.getElem_setIfInBounds key]; split <;> first | exact hv | exact h _ (Array.getElem_mem ..)

private theorem set_sent {s : SNode} {L j stop : Nat} {last : Tm}
    (hs : NodeEnc I B d σ e n L s) (hd : j < n) (ht : TermEnc I B d σ e .int last)
    (hv : num σ e last = stop) (bound : stop ≤ L + 1)
    : let next := {s with sent := s.sent.set! j last}
      NodeEnc I B d σ e n L next
      ∧ decodeNode σ e n next
        = {
          (decodeNode σ e n s) with
            sentIndex := CCF.Function.update (decodeNode σ e n s).sentIndex j stop
        } := by
  obtain ⟨⟨w,enc⟩,nonneg⟩ := hs.peers s.sent (by simp)
  have width : (s.sent.set! j last).size = n := by simp [Array.set!_eq_setIfInBounds,w]
  refine ⟨{hs with peers := ?_, sentBound := ?_},?_⟩
  · intro xs hx; simp only [List.mem_cons,List.not_mem_nil,or_false] at hx
    rcases hx with rfl | rfl
    · exact ⟨⟨width,set_all enc ht j⟩,set_all nonneg (by rw [hv]; omega) j⟩
    · exact hs.peers s.mi (by simp)
  · exact set_all hs.sentBound (by rw [hv]; omega) j
  · simp only [decodeNode,Model.Node.NodeState.mk.injEq,and_true,true_and]
    funext i; by_cases hi : i < n
    · rw [peer_at (width ▸ hi),CCF.Function.update,peer_at (w ▸ hi),setField_at s.sent (w ▸ hi) j last]
      by_cases eq : j=i
      · subst i; simp [hv]
      · simp [eq,Ne.symm eq]
    · have h : ¬ i < s.sent.size := by rwa [w]
      simp [CCF.Function.update,show i ≠ j by omega,decodePeer,evalFields,h]

private def sendGuard (n self dst : Nat) (s : SNode) (last : Tm) : GM Tm := do
  let prev := s.sent[dst]!
  let term ← termAt s.log last
  andL
    [
      ← eqK s.role ROLE_PRIMARY,(← eligiblePeers ⟨n⟩ s self)[dst]!,
      ← le prev last,
      ← le last s.log.len,
      ← (← messageEntries s.log prev last).all (fun r => eqT r[E_TERM]! term),
      ← orL [← notT (← s.isRetiredCommitted ⟨n⟩ self),← lt prev last]
    ]

private abbrev sendEnabled (self dst stop : Nat) (st : Model.Node.NodeState) :=
  st.role = .primary
  ∧ dst ∈ Model.Node.eligiblePeers st self
  ∧ st.sentIndex dst ≤ stop
  ∧ stop ≤ st.log.length
  ∧ (Model.Node.messageEntries st.log (st.sentIndex dst) stop).all
      (fun x => x.term == Model.Node.termAt st.log stop)
    = true
  ∧ (¬ st.isRetiredCommitted self ∨ st.sentIndex dst < stop)

private theorem sendGuard_spec {s : SNode} {L self dst stop : Nat} {last : Tm}
    (hs : NodeEnc I B d σ e n L s) (selfN : self < n) (hd : dst < n)
    (hk : TermEnc I B d σ e .int last) (ek : num σ e last = stop)
    : let g := sendGuard n self dst s last d
      (g.eval σ e).b = decide (sendEnabled self dst stop (decodeNode σ e n s))
      ∧ TmWF I B d g .bool := by
  let st := decodeNode σ e n s
  obtain ⟨ht,hp,_⟩ := sendFrontier hs hd
  have eligible := eligiblePeers_spec hs selfN
  obtain ⟨de,hl⟩ := messageEntries_spec hs.log ht hk hp ek
  obtain ⟨av,aw⟩ := all_terms hl (wf_termAt hs.log.wf hk.wf) (termAt_spec hs.log ek)
  rw [de] at av
  obtain ⟨rv,rw'⟩ := isRetiredCommitted_spec hs selfN
  let peers : SSet := eligiblePeers ⟨n⟩ s self d
  have eb : peers[dst]!.eval σ e = .bool (decide (dst ∈ Model.Node.eligiblePeers st self)) := eligible.bit hd
  have ew : TmWF I B d peers[dst]! .bool := eligible.wf _ (by change peers[dst]! ∈ peers; have h : dst < peers.size := eligible.width ▸ hd; simp [getElem!_pos,h])
  have logLen : num σ e s.log.len = st.log.length := log_length hs.log
  have prevE : num σ e s.sent[dst]! = st.sentIndex dst := hp
  unfold sendGuard; simp only [reader_bind]
  constructor
  · rw [eval_and]
    simp only [List.all_cons,List.all_nil,Bool.and_true,primary_test hs,av,eval_le,eval_or,
      List.any_cons,List.any_nil,Bool.or_false,eval_lt,eval_not,rv]
    dsimp only [peers] at eb
    rw [eb]
    change (decide (st.role = .primary) && (decide (dst ∈ Model.Node.eligiblePeers st self) &&
      (decide (num σ e s.sent[dst]! ≤ num σ e last) && (decide (num σ e last ≤ num σ e s.log.len) &&
      ((Model.Node.messageEntries st.log (st.sentIndex dst) stop).all (fun x => x.term == Model.Node.termAt st.log stop) &&
      (!decide (st.isRetiredCommitted self) || decide (num σ e s.sent[dst]! < num σ e last))))))) = _
    rw [prevE,ek,logLen]; apply Bool.eq_iff_iff.mpr
    simp [sendEnabled,st,Model.Node.NodeState.isRetiredCommitted]
  · apply wf_andL
    intro t ht'; simp only [List.mem_cons,List.not_mem_nil,or_false] at ht'
    rcases ht' with rfl | rfl | rfl | rfl | rfl | rfl
    · exact wf_eqK (hs.wf.ints _ (by simp)) _
    · exact ew
    · exact wf_le ht.wf hk.wf
    · exact wf_le hk.wf hs.log.wf.len
    · exact aw
    · exact wf_two_or (wf_not rw') (wf_lt ht.wf hk.wf)

theorem sendEntries_spec {s : SNode} {L self dst stop : Nat} {last : Tm}
    (hs : NodeEnc I B d σ e n L s) (selfN : self < n) (hd : dst < n)
    (hk : TermEnc I B d σ e .int last) (ek : num σ e last = stop)
    : StepSimulates I B d σ e n (max (L + 1) stop) (Gen.sendEntries ⟨n⟩ self s dst last)
        (Model.Node.sendEntries (.record self) self (decodeNode σ e n s) dst stop) := by
  let st := decodeNode σ e n s
  let next := {s with sent := s.sent.set! dst last}
  let cnext := {st with sentIndex := CCF.Function.update st.sentIndex dst stop}
  let msg := makeAppendEntriesRequest ⟨n⟩ s dst last d
  let packet := Model.Node.Message.appendEntriesRequest (Model.Node.makeAppendEntriesRequest st dst stop)
  let g := sendGuard n self dst s last d
  let eff := (sendE msg dst (guardE g {} d).2 d).2
  let bound := max (L+1) stop
  have run : Gen.sendEntries ⟨n⟩ self s dst last {} d = (next,eff) := by
    simp only [Gen.sendEntries,show ¬ dst ≥ n by omega,ite_false]; rfl
  have ⟨guardVal,gw⟩ := sendGuard_spec hs selfN hd hk ek
  have ⟨msgVal,me⟩ := makeAppendEntriesRequest_spec hs hd hk ek
  have ⟨ne,nv⟩ := set_sent (NodeEnc.widen hs (show L ≤ bound by dsimp [bound]; omega)) hd hk ek (by dsimp [bound]; omega)
  let outs : CCF.Outputs Nat Model.Node.Message Model.Node.Notification := {outgoing := [⟨self,dst,packet⟩]}
  have concrete : Model.Node.sendEntries (.record self) self st dst stop {} =
      if sendEnabled self dst stop st then some (cnext,outs) else none := by
    unfold Model.Node.sendEntries guard
    by_cases h : sendEnabled self dst stop st
    · rw [ite_eq_left h,ite_eq_left h]; rfl
    · rw [ite_eq_right h,ite_eq_right h]; rfl
  have ok : (eff.ok.eval σ e).b = decide (sendEnabled self dst stop st) := by
    change ((andL [.bool true,impliesT (.bool true) g d] d).eval σ e).b = _
    rw [eval_and]; simp only [List.all_cons,List.all_nil,Bool.and_true,eval_implies,eval_bool]; exact guardVal
  constructor
  · rw [run,ok,concrete]; split <;> first | exact decide_eq_true ‹_› | exact decide_eq_false ‹_›
  · intro node out he; rw [concrete] at he; split at he
    · cases he; rw [run]; refine ⟨nv ▸ NodeStateEqOn.refl ..,?_⟩
      change [(dst,decodeMessage σ e n msg)] = [(dst,packet)]
      rw [show decodeMessage σ e n msg = packet from msgVal]
    · contradiction
  · rw [run]; exact ne
  · rw [run]; exact (wf_sendE me.wf dst _ (wf_guardE gw {} ⟨.bool,.bool,by simp⟩).2).2
  · intro pc j m mem; rw [run] at mem
    change (pc,j,m) ∈ #[(Tm.bool true,dst,msg)] at mem
    simp only [List.mem_toArray,List.mem_singleton,Prod.mk.injEq] at mem
    obtain ⟨_,_,rfl⟩ := mem; exact MsgEnc.widen me (Nat.le_max_left ..)

theorem act_sendEntries_spec {s : SNode} {L self dst stop : Nat}
    (hs : NodeEnc I B d σ e n L s) (selfN : self < n) (hd : dst < n)
    : ∃ bound,
        StepSimulates I B d σ e n bound (Gen.act ⟨n⟩ self s (.sendEntries dst stop))
          (Model.Node.act (.record self) self (decodeNode σ e n s)
            (.sendEntries dst stop)) :=
  ⟨_,sendEntries_spec hs selfN hd (enc_int _) rfl⟩

/-! ## Coordinate preservation across branches and ordered send loops -/

def PayloadAt (σ e : Assignment) (origin : Int) (m : SMsg) : Prop :=
  num σ e m[M_TAG]! = TAG_AE
  → 0 < num σ e (msgEntries m).len
  → num σ e (msgEntries m).off = origin + num σ e m[M_PREV]!

namespace Coordinates

private abbrev AllSends (Q : SMsg → Prop) (st : Eff) :=
  ∀ pc dst m, (pc,dst,m) ∈ st.sends → Q m

private def Post {α : Type} (d : Nat) (Q : SMsg → Prop) (P : α → Prop) (a : EM α) :=
  ∀ st, AllSends Q st → P (a st d).1 ∧ AllSends Q (a st d).2

private theorem Post.pure {α : Type} {Q P} {x : α} (h : P x) : Post d Q P (pure x) :=
  fun _ hs => ⟨h,hs⟩

private theorem Post.bind {α β : Type} {Q P R} {a : EM α} {k : α → EM β}
    (ha : Post d Q P a) (hk : ∀ x, P x → Post d Q R (k x))
    : Post d Q R (a >>= k) := by
  intro st hs; rw [em_bind]; have ⟨hx,hst⟩ := ha st hs; exact hk _ hx _ hst

private theorem Post.mapResult {α : Type} {Q P R} {a : EM α}
    (ha : Post d Q P a) (hk : ∀ x, P x → R x)
    : Post d Q R a :=
  fun st hs =>
    let ⟨hx,hy⟩ := ha st hs;
    ⟨hk _ hx,hy⟩

private theorem post_lift {α β : Type} (a : GM α) (k : α → EM β) (Q R)
    : Post d Q R ((liftM a : EM α) >>= k) = Post d Q R (k (a d)) :=
  rfl

private theorem post_lift_only {α : Type} (a : GM α) {Q P} (h : P (a d))
    : Post d Q P (liftM a : EM α) :=
  fun _ hs => ⟨h,hs⟩

private theorem Post.anyRead {α β : Type} {a : GM α} {k : α → EM β} {Q P}
    (h : ∀ x, Post d Q P (k x))
    : Post d Q P ((liftM a : EM α) >>= k) :=
  h (a d)

local macro "read_any" : tactic => `(tactic| (apply Post.anyRead; intro _))

private theorem post_guard (g : Tm) (Q : SMsg → Prop)
    : Post d Q (fun _ => True) (guardE g) :=
  fun _ hs => ⟨trivial,hs⟩

private theorem post_guard_bind {α : Type} (g : Tm) (k : Unit → EM α) {Q R}
    (h : Post d Q R (k ()))
    : Post d Q R (guardE g >>= k) :=
  (post_guard g Q).bind (fun _ _ => h)

private theorem post_send {Q} {m : SMsg} (h : Q m) (dst : Nat)
    : Post d Q (fun _ => True) (sendE m dst) := by
  intro st hs; refine ⟨trivial,?_⟩; intro p j v hv
  rcases Array.mem_push.mp hv with hold | he
  · exact hs _ _ _ hold
  · cases he; exact h

private theorem post_sendAt {Q} {m : SMsg} (h : Q m) (dst : Tm) (n : Nat)
    : Post d Q (fun _ => True) (sendAtE m dst n) := by
  intro st hs; rw [sendAt_normal]; refine ⟨trivial,?_⟩
  induction n with
  | zero => exact hs
  | succ n ih =>
      rw [List.range_succ,List.foldl_append]; simp only [List.foldl_cons,List.foldl_nil,sendStep]
      split
      · intro p j msg hm; rcases Array.mem_push.mp hm with old | he
        · exact ih _ _ _ old
        · cases he; exact h
      · exact ih

private theorem post_sif {α : Type} [Merge α] {c : Tm} {Q P} {yes no : EM α}
    (hy : Post d Q P yes) (hn : Post d Q P no)
    (merge : ∀ x y, P x → P y → P (Merge.merge c x y d))
    : Post d Q P (sif c yes no) := by
  intro st hs; rw [sif_cases]; split
  · exact hy _ hs
  · exact hn _ hs
  · let mid := yes {st with pc := andL [st.pc,c] d} d
    obtain ⟨ha,hmid⟩ := hy {st with pc := andL [st.pc,c] d} hs
    obtain ⟨hb,hend⟩ := hn {mid.2 with pc := andL [st.pc,notT c d] d} hmid
    exact ⟨merge _ _ ha hb,hend⟩

private theorem post_when {c : Tm} {Q} {yes : EM Unit} (h : Post d Q (fun _ => True) yes)
    : Post d Q (fun _ => True) (swhen c yes) :=
  post_sif h (.pure trivial) (by intros; trivial)

private theorem post_for {α β : Type} {Q P} (xs : List α) (b : β) (hb : P b)
    (f : α → β → EM (ForInStep β))
    (step
      : ∀ x ∈ xs,
          ∀ b,
            P b
            → Post d Q
                (fun r =>
                  match r with
                  | .yield v | .done v => P v)
                (f x b))
    : Post d Q P (forIn xs b f) := by
  induction xs generalizing b with
  | nil => exact .pure hb
  | cons x xs ih =>
      rw [List.forIn_cons]; apply (step x List.mem_cons_self b hb).bind
      intro r ok; cases r with
      | done v => exact .pure ok
      | yield v => exact ih v ok (fun y hy => step y (List.mem_cons_of_mem _ hy))

private abbrev AtOrigin (σ e : Assignment) (k : Int) (s : SNode) := num σ e s.log.off = k

private theorem noPayload {tag : Int} {term : Tm} {fields : List (Nat × Tm)} {k : Int}
    (head : (headerFields tag term fields)[M_ENT_LEN]! = .int 0)
    : PayloadAt σ e k (mkMsg ⟨n⟩ tag term fields none d) := by
  let h := headerFields tag term fields
  have size (a : Array Tm) (xs : List (Nat × Tm))
      : (xs.foldl (fun (t : Array Tm) p => t.set! p.1 p.2) a).size = a.size := by
    induction xs generalizing a with
    | nil => rfl
    | cons x xs ih => rw [List.foldl_cons,ih]; simp [Array.set!_eq_setIfInBounds]
  have w : h.size = M_ENTS := size _ _
  intro _ hn
  let m : SMsg := mkMsg ⟨n⟩ tag term fields none d
  change 0 < num σ e m[M_ENT_LEN]! at hn
  dsimp only [m] at hn
  simp only [mkMsg,reader_bind,run_header,pure_apply] at hn
  let zeros : Array Tm := zeroEntries ⟨n⟩ d
  change 0 < num σ e (h ++ zeros)[M_ENT_LEN]! at hn
  rw [append_at h _ (show M_ENT_LEN < h.size by rw [w]; decide),show h[M_ENT_LEN]! = .int 0 from head] at hn
  exact False.elim ((Int.lt_irrefl 0) hn)

private theorem aePayload {st : SNode} {k : Int} (h : AtOrigin σ e k st) (j : Nat)
    (last : Tm)
    : PayloadAt σ e k (makeAppendEntriesRequest ⟨n⟩ st j last d) := by
  intro _ nonempty
  obtain ⟨l,p⟩ := makeAppendEntriesRequest_fields (n := n) (d := d) st j last
  rw [l] at nonempty
  rw [l,p,messageEntries_nonempty_offset _ _ _ _ nonempty,h]

private theorem post_conditionalSendAt {Q} (st : SNode) (check : GM Tm)
    (dest : GM (SOpt Tm)) (packet : GM SMsg) (valid : Q (packet d))
    : Post d Q (· = st)
        (do
          guardE (← check)
          let succ ← liftM dest
          swhen succ.isSome
            (do
              sendAtE (← packet) succ.val n)
          return st) := by
  intro eff he
  let after := (guardE (check d) eff d).2
  have body : Post d Q (fun _ => True) (do sendAtE (← packet) (dest d).val n) := by
    rw [post_lift]; exact post_sendAt valid _ _
  have ok := (post_when (c := (dest d).isSome) body) after he
  simp only [em_bind]
  exact ⟨rfl,ok.2⟩

private theorem post_nominate (st : SNode) (self : Nat) (exclude : SSet) (k : Int)
    : Post d (PayloadAt σ e k) (· = st) (nominateSuccessor ⟨n⟩ st self exclude) :=
  post_conditionalSendAt st (eqK st.role ROLE_PRIMARY) (findSuccessor ⟨n⟩ st self exclude)
    (mkMsg ⟨n⟩ TAG_PROPOSE st.ct []) (noPayload rfl)

private def sendShape (σ e : Assignment) (s : SNode) :=
  (num σ e s.log.off, num σ e s.log.len, evalFields σ e s.sent)

private theorem mergeShape {x y st : SNode} (c : Tm)
    (hx : sendShape σ e x = sendShape σ e st) (hy : sendShape σ e y = sendShape σ e st)
    : sendShape σ e (Merge.merge c x y d) = sendShape σ e st := by
  have ⟨xo,xl,xs⟩ : num σ e x.log.off = num σ e st.log.off ∧ num σ e x.log.len = num σ e st.log.len ∧ evalFields σ e x.sent = evalFields σ e st.sent := by simpa [sendShape] using hx
  have ⟨yo,yl,ys⟩ : num σ e y.log.off = num σ e st.log.off ∧ num σ e y.log.len = num σ e st.log.len ∧ evalFields σ e y.sent = evalFields σ e st.sent := by simpa [sendShape] using hy
  have width : x.sent.size = y.sent.size := by simpa [evalFields] using congrArg Array.size (xs.trans ys.symm)
  change (((iteT c x.log.off y.log.off d).eval σ e).i,((iteT c x.log.len y.log.len d).eval σ e).i,evalFields σ e (Merge.merge c x.sent y.sent d)) = _
  simp only [eval_ite,eval_mergeArray σ e d c x.sent y.sent width]
  cases h : (c.eval σ e).b <;> simp only [ite_true,ite_false,Bool.false_eq_true] <;> first | exact hx | exact hy

private theorem post_tryCommit {Q : SMsg → Prop} {P : SNode → Prop} (st : SNode)
    (ci : GM Tm) (skip : Tm → GM Tm) (commit : Tm → GM SNode) (retired : SNode → GM Tm)
    (primary : GM Tm) (after : Tm → SNode → EM Unit) (orig : P st)
    (upd : ∀ i, P (commit i d)) (follow : ∀ i s, Post d Q (fun _ => True) (after i s))
    (merge : ∀ c a b, P a → P b → P (Merge.merge c a b d))
    : Post d Q P
        (do
          let i ← liftM ci
          sif (← skip i) (pure st) do
            let s ← liftM (commit i)
            swhen (← andL [← retired s, ← primary]) (after i s)
            pure s) := by
  simp only [post_lift]; apply post_sif (.pure orig) _ (merge _); simp only [post_lift]
  intro eff he; simp only [em_bind]; exact ⟨upd _,((post_when (c := _) (follow _ _)) eff he).2⟩

private theorem post_advance (st : SNode) (self : Nat) (k : Int)
    : Post d (PayloadAt σ e k) (fun s => sendShape σ e s = sendShape σ e st)
        (advanceCommit ⟨n⟩ st self) := by
  unfold advanceCommit
  apply post_tryCommit (P := fun s => sendShape σ e s = sendShape σ e st) st (highestCommittableIndex ⟨n⟩ st self)
    (fun ci => le ci st.ci) (st.recordCommit ⟨n⟩ self) (fun s => s.isRetiredCommitted ⟨n⟩ self) (eqK st.role ROLE_PRIMARY)
    (orig := rfl) (upd := fun _ => rfl) (merge := fun c _ _ => mergeShape c)
  intro i s; simp only [post_lift]
  intro eff he; exact ⟨trivial,((post_nominate _ _ _ _) eff he).2⟩

private theorem post_sendEntries {st : SNode} {k : Int} (h : AtOrigin σ e k st)
    (self dst : Nat) (stop : Tm)
    : Post d (PayloadAt σ e k) (AtOrigin σ e k) (sendEntries ⟨n⟩ self st dst stop) := by
  unfold sendEntries; split
  · apply post_guard_bind; exact .pure h
  · simp only [post_lift]; apply post_guard_bind; simp only [post_lift]
    exact (post_send (aePayload h dst stop) dst).bind (fun _ _ => .pure h)

private theorem heartbeat {st : SNode} {j : Nat} (k : Int)
    (same : num σ e st.sent[j]! = num σ e st.log.len)
    : PayloadAt σ e k (makeAppendEntriesRequest ⟨n⟩ st j st.log.len d) := by
  intro _ pos
  rw [(makeAppendEntriesRequest_fields (n := n) (d := d) st j st.log.len).1] at pos
  change 0 < num σ e (((st.log.drop st.sent[j]! d).take (natSub st.log.len st.sent[j]! d) d).len) at pos
  rw [take_len,eval_natSub,same] at pos; omega

private theorem post_loopUnit {Q} {α : Type} (xs : List α) (f : α → EM Unit)
    (h : ∀ x ∈ xs, Post d Q (fun _ => True) (f x))
    : Post d Q (fun _ => True) (forIn xs () (fun x _ => do f x; pure (.yield ()))) :=
  post_for xs () trivial _ (fun x hx _ _ => (h x hx).bind (fun _ _ => .pure trivial))

private theorem post_ignore {α : Type} {Q P} {a : EM α} (ha : Post d Q P a)
    : Post d Q (fun _ => True) a :=
  ha.mapResult (fun _ _ => trivial)

private theorem post_branchAny {α : Type} [Merge α] {c : Tm} {Q} {a b : EM α}
    (ha : Post d Q (fun _ => True) a) (hb : Post d Q (fun _ => True) b)
    : Post d Q (fun _ => True) (sif c a b) :=
  post_sif ha hb (by intros; trivial)

private theorem post_fanoutAfter {Q P} (base : GM SNode) (advance : SNode → EM SNode)
    (peers : SNode → GM SSet) (js : List Nat) (packet : SNode → Nat → GM SMsg)
    (work : Post d Q P (advance (base d))) (h : ∀ x, P x → ∀ j ∈ js, Q (packet x j d))
    : Post d Q (fun _ => True)
        (do
          let x ← advance (← base)
          let others ← liftM (peers x)
          for j in js do
            swhen others[j]!
              (do
                sendE (← packet x j) j)
          pure x) := by
  simp only [post_lift]; apply work.bind; intro x hx; simp only [post_lift]
  apply Post.bind (P := fun _ => True)
  · apply post_loopUnit; intro j hj; apply post_when; simp only [post_lift]; exact post_send (h x hx j hj) j
  intro _ _; exact .pure trivial

private theorem post_primary (st : SNode) (self : Nat) (k : Int)
    : Post d (PayloadAt σ e k) (fun _ => True) (becomePrimary ⟨n⟩ self st) := by
  let base := primaryState ⟨n⟩ st d
  have emit {x : SNode} (eq : sendShape σ e x = sendShape σ e base) {j : Nat} (hj : j < n) :
      PayloadAt σ e k (makeAppendEntriesRequest ⟨n⟩ x j x.log.len d) := by
    have ⟨_,len,sent⟩ : num σ e x.log.off = num σ e base.log.off ∧ num σ e x.log.len = num σ e base.log.len ∧ evalFields σ e x.sent = evalFields σ e base.sent := by simpa [sendShape] using eq
    apply heartbeat
    rw [len]
    have vals := congrArg (fun a : Array Value => a[j]!) sent
    simp only [evalFields_getBang] at vals
    have arr : base.sent = Array.replicate n base.log.len := rfl
    simp [arr,getElem!_pos,hj] at vals; exact congrArg Value.i vals
  exact post_fanoutAfter (primaryState ⟨n⟩ st) (advanceCommit ⟨n⟩ · self)
    (eligiblePeers ⟨n⟩ · self) (List.range n)
    (fun x j => makeAppendEntriesRequest ⟨n⟩ x j x.log.len) (post_advance base self k)
    (fun _ hx _ hj => emit hx (List.mem_range.mp hj))

private theorem post_elect (st : SNode) (self : Nat) (k : Int)
    : Post d (PayloadAt σ e k) (fun _ => True) (electIfQuorum ⟨n⟩ self st) := by
  unfold electIfQuorum; simp only [post_lift]; exact post_branchAny (post_primary _ _ _) (.pure trivial)

private theorem post_fanout (members : GM SSet) (js : List Nat) (self : Nat) {m : SMsg}
    {Q} (hm : Q m)
    : Post d Q (fun _ => True)
        (do
          let bits ← liftM members
          let others := bits.erase self
          for j in js do
            swhen others[j]! (sendE m j)) := by
  simp only [post_lift]; apply Post.bind (P := fun _ => True)
  · apply post_loopUnit; intro j _; exact post_when (post_send hm j)
  · intro _ _; exact .pure trivial

private theorem post_broadcast (st : SNode) (self : Nat) {m : SMsg} {Q} (hm : Q m)
    : Post d Q (fun _ => True) (broadcastToOthers ⟨n⟩ self st m) :=
  post_fanout (st.activeMembers ⟨n⟩) (List.range n) self hm

private theorem votePacket (tag : Int) (st : SNode) (k : Int)
    : PayloadAt σ e k (makeRequestVoteRequest ⟨n⟩ tag st d) :=
  noPayload (tag := tag) (term := st.ct)
    (fields :=
      [(M_LC_TERM,lastCommittableTerm st d),(M_LC_INDEX,lastCommittableIndex st d)])
    rfl

private theorem afterCampaign {Q} (term : GM Tm) (candidate : Tm → SNode)
    (elect : SNode → EM SNode) (packet : SNode → GM SMsg)
    (broadcast : SNode → SMsg → EM Unit)
    (elected : ∀ s, Post d Q (fun _ => True) (elect s))
    (sent : ∀ s, Post d Q (fun _ => True) (broadcast s (packet s d)))
    : Post d Q (fun _ => True)
        (do
          let t ← liftM term
          let c := candidate t
          let next ← elect c
          broadcast c (← packet c)
          pure next) := by
  simp only [post_lift]; apply (elected _).bind; intro next _; simp only [post_lift]
  exact (sent _).bind (fun _ _ => .pure trivial)

private theorem post_candidate (st : SNode) (self : Nat) (k : Int)
    : Post d (PayloadAt σ e k) (fun _ => True) (becomeCandidate ⟨n⟩ st self) := by
  let campaign (ct : Tm) := {st with role := .int ROLE_CANDIDATE, ct, vf := .int self, pk := .bool false,
                                     votes := SSet.single n self, pv := SSet.empty n}
  exact afterCampaign (addK st.ct 1) campaign (electIfQuorum ⟨n⟩ self) (makeRequestVoteRequest ⟨n⟩ TAG_RV)
    (broadcastToOthers ⟨n⟩ self) (fun s => post_elect s self k) (fun s => post_broadcast s self (votePacket TAG_RV s k))

private theorem post_preCandidate (st : SNode) (self : Nat) (k : Int)
    : Post d (PayloadAt σ e k) (fun _ => True) (becomePreVoteCandidate ⟨n⟩ st self) := by
  have campaign (p : SNode) (hist : GM SFiltered) (test : SFiltered → GM Tm) (start : EM SNode)
      (packet : GM SMsg) (emit : SMsg → EM Unit)
      (left : Post d (PayloadAt σ e k) (fun _ => True) start)
      (right : Post d (PayloadAt σ e k) (fun _ => True) (emit (packet d))) :
      Post d (PayloadAt σ e k) (fun _ => True) (do
        let l ← liftM hist
        sif (← test l) start (do emit (← packet); pure p)) := by
    rw [post_lift,post_lift]
    apply post_branchAny left; rw [post_lift]
    exact right.bind (fun _ _ => .pure trivial)
  let pre := {st with role := .int ROLE_PREVOTE, pk := .bool false, pv := SSet.single n self}
  exact campaign pre (pre.activeConfigurations ⟨n⟩) (fun l => hasQuorum ⟨n⟩ l pre.pv)
    (becomeCandidate ⟨n⟩ pre self) (makeRequestVoteRequest ⟨n⟩ TAG_RPV pre)
    (broadcastToOthers ⟨n⟩ self pre) (post_candidate pre self k)
    (post_broadcast pre self (votePacket TAG_RPV pre k))

private theorem fromPrimaryPayload (s : SNode) (self : Nat) (r : SMsg) (k : Int)
    : PayloadAt σ e k (handleAppendEntiresFromPrimary ⟨n⟩ self s r d).2 := by
  let next := (handleAppendEntiresFromPrimary ⟨n⟩ self s r d).1
  let last := addT r[M_PREV]! (msgEntries r).len d
  exact noPayload (tag := TAG_AER) (term := next.ct) (fields := [(M_SUCCESS,.bool true),(M_LAST_LOG,last)]) rfl

private theorem sendPair {Q} (pair : SNode × SMsg) (h : Q pair.2) (dst : Nat)
    : Post d Q (fun _ => True)
        (match pair with
          | (next,m) => do sendE m dst; pure next) := by
  cases pair; exact (post_send h dst).bind (fun _ _ => .pure trivial)

private theorem post_aeRequest (st : SNode) (self src : Nat) (r : SMsg) (k : Int)
    : Post d (PayloadAt σ e k) (fun _ => True)
        (handleAppendEntriesRequest ⟨n⟩ self src st r) := by
  unfold handleAppendEntriesRequest; iterate 11 read_any
  apply post_branchAny
  · iterate 4 read_any
    apply (post_lift_only _ (show PayloadAt σ e k _ from noPayload (by rfl))).bind
    intro msg good
    apply Post.bind (P := fun _ => True)
    · apply post_branchAny
      · exact post_send good _
      · (iterate 2 read_any); rw [post_lift]; exact post_send (d := d) (noPayload (by rfl)) src
    intro _ _; exact .pure trivial
  · dsimp only; iterate 5 read_any
    apply post_branchAny (.pure trivial); (iterate 3 read_any); rw [post_lift]
    exact sendPair _ (fromPrimaryPayload _ _ _ _) _

private theorem post_aeReply (st : SNode) (self src : Nat) (r : SMsg) (k : Int)
    : Post d (PayloadAt σ e k) (fun _ => True)
        (handleAppendEntriesResponse ⟨n⟩ self st src r) := by
  have inner (c₁ c₂ : GM Tm) (adv : Tm → EM SNode) (good : ∀ t, Post d (PayloadAt σ e k) (fun _ => True) (adv t)) :
      Post d (PayloadAt σ e k) (fun _ => True) (do
        let c ← liftM c₁
        let val ← liftM c₂
        sif c (adv val) (pure st)) := by
    rw [post_lift,post_lift]; exact post_branchAny (good _) (.pure trivial)
  unfold handleAppendEntriesResponse; iterate 2 read_any
  apply post_branchAny (.pure trivial); apply post_branchAny
  · exact inner _ _ _ (fun _ => post_ignore (post_advance _ self k))
  · (iterate 3 read_any); exact .pure trivial

private theorem post_receive (st : SNode) (self src : Nat) (r : SMsg) (k : Int)
    : Post d (PayloadAt σ e k) (fun _ => True) (receive ⟨n⟩ self src st r) := by
  unfold receive; iterate 7 read_any
  apply post_branchAny (.pure trivial); iterate 7 read_any
  apply post_branchAny
    (post_aeRequest _ _ _ _ _); apply post_branchAny (post_aeReply _ _ _ _ _)
  apply post_branchAny
  · unfold handleRequestVoteRequest; (iterate 7 read_any); rw [post_lift]
    apply (post_send (noPayload (by rfl)) _).bind; intro _ _; simp only [post_lift]; exact .pure trivial
  apply post_branchAny
  · unfold handleRequestVoteResponse; (iterate 3 read_any); exact post_branchAny (post_elect _ _ _) (.pure trivial)
  apply post_branchAny
  · unfold handleRequestPreVoteRequest; (iterate 3 read_any); rw [post_lift]
    exact (post_send (noPayload (by rfl)) _).bind (fun _ _ => .pure trivial)
  apply post_branchAny
  · unfold handleRequestPreVoteResponse; (iterate 3 read_any); apply post_branchAny _ (.pure trivial)
    (iterate 2 read_any); exact post_branchAny (post_candidate _ _ _) (.pure trivial)
  · unfold handleProposeRequestVoteRequest; (iterate 3 read_any); exact post_branchAny (post_candidate _ _ _) (.pure trivial)

private theorem post_appendOne {st : SNode} {k : Int} (h : AtOrigin σ e k st) (self : Nat)
    (x : Model.Node.EntryContent)
    : Post d (PayloadAt σ e k) (AtOrigin σ e k) (appendEntry ⟨n⟩ self st x) := by
  have tabulate (xs : List Nat) (f : Nat → GM Tm) :
      Post d (PayloadAt σ e k) (fun _ => True) (xs.toArray.mapM (fun j => (liftM (f j) : EM Tm))) := by
    have list (ys : List Nat) : Post d (PayloadAt σ e k) (fun _ => True) (ys.mapM (fun j => (liftM (f j) : EM Tm))) := by
      induction ys with
      | nil => exact .pure trivial
      | cons j ys ih =>
          rw [List.mapM_cons]
          simp only [post_lift]; apply ih.bind; intro _ _; exact .pure trivial
    rw [List.mapM_toArray,← bind_pure_comp]; exact (list xs).bind
      (fun _ _ => .pure trivial)
  unfold appendEntry; dsimp only
  by_cases sig : x.isSignature = true <;> simp only [sig,Bool.false_eq_true,ite_true,ite_false]
  all_goals try (read_any; apply post_guard_bind)
  all_goals by_cases retired : x.metadata.retirementConfirmations.Nonempty <;> simp only [retired,ite_true,ite_false]
  all_goals try ((iterate 4 read_any); apply post_guard_bind)
  all_goals cases cfg : x.metadata.configuration
  all_goals first
    | rw [post_lift]; exact .pure h
    | (iterate 8 read_any); apply post_guard_bind; (iterate 2 read_any)
      apply (tabulate _ _).bind; intro ys _
      apply Post.bind (P := fun _ => True)
      · apply post_loopUnit; intro j _; apply post_when; simp only [post_lift]
        exact post_send (aePayload (st := {st with sent := ys}) h j st.log.len) _
      · intro _ _; rw [post_lift]; exact .pure h

private theorem post_appendBatch {st : SNode} {k : Int} (h : AtOrigin σ e k st)
    (self : Nat) (xs : List Model.Node.AppendEntryInput)
    : Post d (PayloadAt σ e k) (fun _ => True) (appendBatch ⟨n⟩ self st xs) := by
  unfold appendBatch; (iterate 4 read_any); apply post_guard_bind
  apply Post.bind (P := AtOrigin σ e k)
  · apply post_for xs st h; intro x _ cur hc
    apply (post_appendOne hc self x.content).bind; intro mid hm
    apply Post.bind (P := AtOrigin σ e k)
    · apply post_for x.flushes mid hm
      rintro ⟨peer,i⟩ _ s hs; apply (post_sendEntries hs self peer (.int i)).bind
      intro final hf; exact .pure hf
    · intro final hf; exact .pure hf
  · intro s _; exact post_ignore (post_advance _ _ _)

private theorem post_act (st : SNode) (self : Nat) (i : Model.Node.Input)
    : Post d (PayloadAt σ e (num σ e st.log.off)) (fun _ => True)
        (act ⟨n⟩ self st i) := by
  cases i with
  | append xs => exact post_appendBatch (st := st) rfl self xs
  | sendEntries dst last =>
      exact post_ignore (post_sendEntries (st := st) rfl self dst (.int last))
  | nominateSuccessor => exact post_ignore (post_nominate _ _ _ _)
  | initAsBackup xs =>
      simp only [act,post_lift,initAsBackup]
      apply post_guard_bind; exact post_lift_only _ trivial
  | timeout kind =>
      cases kind with
      | election =>
          unfold act startElection; read_any; exact post_guard_bind _ _ (post_preCandidate _ _ _)
      | checkQuorum =>
          unfold act checkQuorum; (iterate 4 read_any); apply post_guard_bind; exact .pure trivial

end Coordinates

/-- Every append request emitted by a receive is a heartbeat, including on an
    unselected branch. The receiver never sends a nonempty append payload. -/
theorem receive_appendEntries_heartbeat (c : Ctx) (st : SNode) (self src : Nat) (r : SMsg)
    {pc dst m} (sent : (pc,dst,m) ∈ (Gen.receive c self src st r {} d).2.sends)
    (tag : num σ e m[M_TAG]! = TAG_AE)
    : num σ e (msgEntries m).len ≤ 0 := by
  have every (k : Int) := ((Coordinates.post_receive (σ := σ) (e := e) (d := d) (n := c.n) st self src r k) {} (by simp [Coordinates.AllSends])).2 pc dst m sent
  apply Int.le_of_not_gt; intro h
  have a := every 0 tag h
  have b := every 1 tag h
  omega

theorem act_payloadAt (c : Ctx) (st : SNode) (self : Nat) (i : Model.Node.Input)
    {pc dst m} (sent : (pc,dst,m) ∈ (Gen.act c self st i {} d).2.sends)
    : PayloadAt σ e (num σ e st.log.off) m :=
  ((Coordinates.post_act (σ := σ) (e := e) (d := d) (n := c.n) st self i) {}
    (by simp [Coordinates.AllSends])).2
    pc dst m sent

theorem act_nonempty_append_offset (c : Ctx) (st : SNode) (self : Nat)
    (i : Model.Node.Input) (zeroOrigin : num σ e st.log.off = 0) {pc dst m}
    (sent : (pc,dst,m) ∈ (Gen.act c self st i {} d).2.sends)
    (tag : num σ e m[M_TAG]! = TAG_AE) (nonempty : 0 < num σ e (msgEntries m).len)
    : num σ e (msgEntries m).off = num σ e m[M_PREV]! := by
  simpa only [zeroOrigin,Int.zero_add] using act_payloadAt c st self i sent tag nonempty

/-- `NodeEnc` permits a shifted visible log. This is an enabled local step and
    a live, well-typed outgoing AppendEntries, not a send in an untaken branch. -/
theorem enabled_shifted_send (I B : SortEnv) (d : Nat) (σ e : Assignment)
    : ∃ (st : SNode) (m : SMsg),
        NodeEnc I B d σ e 2 1 st
        ∧ let eff := (Gen.act ⟨2⟩ 0 st (.sendEntries 1 1) {} d).2
          (eff.ok.eval σ e).b
          ∧ (Tm.bool true,1,m) ∈ eff.sends
          ∧ MsgEnc I B d σ e 2 2 m
          ∧ num σ e m[M_TAG]! = TAG_AE
          ∧ num σ e (msgEntries m).len = 1
          ∧ num σ e (msgEntries m).off = 1
          ∧ num σ e m[M_PREV]! = 0 := by
  let cfg : Model.Node.Entry := ⟨3,.transaction 0 {configuration := some {1}}⟩
  let xs : List Model.Node.Entry := [⟨7,.signature⟩,cfg]
  let backing := literalLog ⟨2⟩ xs d
  let l := backing.drop (.int 1) d
  have ⟨dl,enc,_⟩ := literalLog_spec (I := I) (B := B) (d := d) (σ := σ) (e := e) (n := 2) xs (by
    intro x hx; simp only [xs,List.mem_cons,List.not_mem_nil,or_false] at hx
    rcases hx with rfl | rfl <;> intro i <;> simp [cfg,Model.Node.EntryContent.metadata,CCF.Finset.mem_union,CCF.Finset.mem_singleton] <;> grind)
  have ⟨hl,lg⟩ := drop_spec enc (enc_int 1) (show num σ e (.int 1) = ((1 : Nat):Int) from rfl)
  have list : decodeLog σ e 2 l = [cfg] := lg.trans ((congrArg (List.drop 1) dl).trans rfl)
  have len : num σ e l.len = 1 := (log_length hl).trans (congrArg (fun xs : List Model.Node.Entry => (xs.length : Int)) list)
  have orig : num σ e l.off = 1 := by
    change ((addT backing.off (minT (.int 1) backing.len d) d).eval σ e).i = 1
    rw [eval_add,eval_min,eval_int,int_i]
    have size : num σ e backing.len = 2 := (log_length enc).trans (congrArg (fun ys : List Model.Node.Entry => (ys.length : Int)) dl)
    change num σ e backing.off + min 1 (num σ e backing.len) = 1
    rw [show backing.off = .int 0 from literal_offset xs,size]; rfl
  let st : SNode := {
    role := .int ROLE_PRIMARY, log := l, ct := .int 3, ci := .int 0
    sent := Array.replicate 2 (.int 0), mi := Array.replicate 2 (.int 0), nf := .bool false, vf := .int (-1)
    pk := .bool true, votes := SSet.empty 2, pv := SSet.empty 2, rci := .int (-1) }
  have stateEnc : NodeEnc I B d σ e 2 1 st := by
    constructor
    · exact hl
    · intro t h; simp [st] at h; rcases h with rfl | rfl | rfl | rfl <;> exact enc_int _
    · intro t h; simp [st] at h; rcases h with rfl | rfl <;> exact enc_bool _
    · intro bits h; simp [st] at h; subst bits; refine ⟨⟨rfl,?_⟩,?_⟩
      · intro t ht; simp at ht; subst t; exact enc_int _
      · intro t ht; simp at ht; subst t; exact Int.le_refl _
    · intro bits h; simp [st] at h; subst bits; refine ⟨rfl,?_⟩; intro t ht; simp [SSet.empty] at ht; subst t; exact enc_bool _
    · change (0:Int) ≤ 4 ∧ 4 ≤ 4; decide
    · change (0:Int) ≤ 3 ∧ 0 ≤ 0; decide
    · change (-1:Int) ≤ -1 ∧ -1 < 2; decide
    · change (-1:Int) ≤ -1 ∧ -1 ≤ 1; decide
    · exact ⟨Int.le_of_eq len,by change (0:Int) ≤ 1; decide⟩
    · intro t ht; simp [st] at ht; subst t; change (0:Int) ≤ 1+1; decide
    · intro t ht; simp [st] at ht; subst t; change (0:Int) ≤ 1; decide
  let m : SMsg := makeAppendEntriesRequest ⟨2⟩ st 1 (.int 1) d
  have ⟨_,me⟩ := makeAppendEntriesRequest_spec (dst := 1) (stop := 1) stateEnc (by decide) (enc_int 1) rfl
  let state := decodeNode σ e 2 st
  have mem : 1 ∈ Model.Node.eligiblePeers state 0 := by
    apply CCF.Finset.mem_erase.mpr; refine ⟨by decide,CCF.Finset.mem_union.mpr (.inl ?_)⟩
    change 1 ∈ Model.Node.configurationMembers (Model.Node.activeConfigurations (decodeLog σ e 2 l) 0)
    rw [list]; dsimp only [cfg]; decide
  have zero : st.sent[1]! = .int 0 := by simp [st,getElem!_pos]
  have sz : state.sentIndex 1 = 0 := by
    change decodePeer (evalFields σ e st.sent) 1 = _
    rw [peer_at (by change 1 < (Array.replicate 2 (Tm.int 0)).size; decide),zero]; rfl
  have ready : sendEnabled 0 1 1 state := by
    refine ⟨rfl,mem,by rw [sz]; decide,?_,?_,.inr (by rw [sz]; decide)⟩
    · change 1 ≤ (decodeLog σ e 2 l).length; rw [list]; decide
    · rw [sz]; change ((Model.Node.messageEntries (decodeLog σ e 2 l) 0 1).all (fun x => x.term == Model.Node.termAt (decodeLog σ e 2 l) 1)) = true
      rw [list]; rfl
  have hguard := (sendGuard_spec (self := 0) (dst := 1) (stop := 1) stateEnc (by decide) (by decide) (enc_int 1) rfl).1
  have fields := makeAppendEntriesRequest_fields (n := 2) (d := d) st 1 (.int 1)
  obtain ⟨de,_⟩ := messageEntries_spec stateEnc.log (sendFrontier stateEnc (dst := 1) (by decide)).1 (enc_int 1)
    (show num σ e st.sent[1]! = ((0:Nat):Int) from rfl) (show num σ e (.int 1) = ((1:Nat):Int) from rfl)
  have mlen : num σ e (msgEntries m).len = 1 := by
    rw [show msgEntries m = _ from fields.1]
    have eq := congrArg List.length de
    change _ = (Model.Node.messageEntries (decodeLog σ e 2 l) 0 1).length at eq
    rw [list] at eq
    change num σ e (messageEntries st.log st.sent[1]! (.int 1) d).len = _
    have logEnc := (messageEntries_spec stateEnc.log (sendFrontier stateEnc (dst := 1) (by decide)).1 (enc_int 1) (rfl : num σ e st.sent[1]! = ((0:Nat):Int)) (rfl : num σ e (.int 1) = ((1:Nat):Int))).2
    exact (log_length logEnc).trans (congrArg Int.ofNat eq)
  have actual : (Gen.act ⟨2⟩ 0 st (.sendEntries 1 1) {} d).2 = (sendE m 1 (guardE (sendGuard 2 0 1 st (.int 1) d) {} d).2 d).2 := rfl
  have prevZero : num σ e m[M_PREV]! = 0 := by rw [show m[M_PREV]! = _ from fields.2,zero]; rfl
  have tag : m[M_TAG]! = .int TAG_AE :=
    ((mkMsg_some_fields (n := 2) (d := d) TAG_AE st.ct
      [(M_PREV,st.sent[1]!),(M_PREV_TERM,termAt st.log st.sent[1]! d),(M_PRIMARY_COMMIT,st.ci)]
      (messageEntries st.log st.sent[1]! (.int 1) d)).2 M_TAG (by decide)).trans rfl
  refine ⟨st,m,stateEnc,?_,?_,me,by rw [tag]; rfl,mlen,?_,prevZero⟩
  · rw [actual]
    change ((andL [.bool true,impliesT (.bool true) (sendGuard 2 0 1 st (.int 1) d) d] d).eval σ e).b = true
    rw [eval_and]; simp only [List.all_cons,List.all_nil,Bool.and_true,eval_implies,eval_bool]
    exact hguard.trans (decide_eq_true ready)
  · rw [actual]; change (Tm.bool true,1,m) ∈ #[(Tm.bool true,1,m)]; simp
  · have positive : 0 < num σ e (msgEntries m).len := by rw [mlen]; decide
    rw [show msgEntries m = _ from fields.1] at positive ⊢
    rw [messageEntries_nonempty_offset st.log st.sent[1]! (.int 1) d positive,zero]
    change num σ e l.off + 0 = 1; rw [orig]; rfl

theorem mkMsg_nonempty_append_offset_iff (tag : Int) (term : Tm)
    (fields : List (Nat × Tm)) (l : SList)
    : let m : SMsg := mkMsg ⟨n⟩ tag term fields (some l) d
      (0 < num σ e (msgEntries m).len → num σ e (msgEntries m).off = num σ e m[M_PREV]!)
      ↔ (0 < num σ e l.len
          → num σ e l.off = num σ e (headerFields tag term fields)[M_PREV]!) := by
  have ⟨es,hdr⟩ := mkMsg_some_fields (n := n) (d := d) tag term fields l
  dsimp only []; rw [es,hdr M_PREV (by decide)]

theorem receive_nonempty_append_offset (c : Ctx) (st : SNode) (self src : Nat) (r : SMsg)
    {pc dst m} (sent : (pc,dst,m) ∈ (Gen.receive c self src st r {} d).2.sends)
    (tag : num σ e m[M_TAG]! = TAG_AE) (nonempty : 0 < num σ e (msgEntries m).len)
    : num σ e (msgEntries m).off = num σ e m[M_PREV]! :=
  False.elim
    ((Int.not_lt_of_ge (receive_appendEntries_heartbeat c st self src r sent tag))
      nonempty)

private def optNatCode (v : Option Nat) : Int :=
  (v.map (fun x : Nat => (x : Int))).getD (-1)

private theorem optNat_decode (v : Option Nat) : decodeOpt (optNatCode v) = v := by
  cases v with
  | none => rfl
  | some i => simp [optNatCode,decodeOpt,show ¬ (i : Int) < 0 by omega]

private theorem optNat_encode {i : Int} (h : -1 ≤ i) : optNatCode (decodeOpt i) = i := by
  unfold decodeOpt; split
  · change -1 = i; omega
  · exact Int.toNat_of_nonneg (by omega)

/-- Recording a commit is exact even if the supplied index exceeds the log.
    In particular the retirement latch records the first confirmation in the visible
    prefix; clearing the role depends on whether the latch was already present. -/
theorem recordCommit_spec {s : SNode} {L self idx : Nat} {ci : Tm}
    (hs : NodeEnc I B d σ e n L s) (hid : self < n)
    (hi : TermEnc I B d σ e .int ci) (val : num σ e ci = idx)
    : let after := s.recordCommit ⟨n⟩ self ci d
      decodeNode σ e n after = (decodeNode σ e n s).recordCommit self idx
      ∧ ∃ bound, NodeEnc I B d σ e n bound after := by
  let state := decodeNode σ e n s
  let committedLog := s.log.take ci d
  let f := E_RC_START n+self
  let marker := firstLogIndexAfter committedLog (.int 0) (fun r => pure r[f]!) d
  let found := Model.Node.firstLogIndexAfter (state.log.take idx) 0 (fun x => decide (self ∈ x.metadata.retirementConfirmations))
  let result := state.retiredCommittedIndex.orElse (fun _ => found)
  let confirmed := le (.int 0) s.rci d
  let latch := iteT confirmed s.rci (marker.code d) d
  let pre := {s with ci, rci := latch}
  let concrete := {state with commitIndex := idx, retiredCommittedIndex := result}
  let clear := andL [notT confirmed d,pre.isRetiredCommitted ⟨n⟩ self d] d
  let next := {pre with role := iteT clear (.int ROLE_NONE) s.role d, pk := iteT clear (.bool false) s.pk d}
  have run : s.recordCommit ⟨n⟩ self ci d = next := rfl
  have ⟨hl,lg⟩ := take_spec hs.log hi val
  have opt : optionValue σ e marker = found.map (fun i : Nat => Value.int i) := by
    have h := firstLogField_spec (f := E_RC_START n+self) hl (TmWF.int (x := 0)) (after := 0) rfl
      (fun x => decide (self ∈ x.metadata.retirementConfirmations)) (fun x => by rw [rc_field x hid]; rfl)
    simpa only [lg,marker,f,committedLog,found,state,decodeNode] using h
  have mw : OptWF I B d .int marker := wf_firstLogField hl.wf TmWF.int (rc_sort hid).1 (rc_sort hid).2
  have code : (marker.code d).eval σ e = .int (optNatCode found) := by rw [eval_code,opt]; cases found <;> rfl
  have prior : confirmed.eval σ e = .bool state.retiredCommittedIndex.isSome := by
    dsimp only [confirmed]; rw [eval_le]
    change Value.bool (decide (0 ≤ num σ e s.rci)) = .bool (decodeOpt (num σ e s.rci)).isSome
    unfold decodeOpt; split <;> congr 1 <;> simp_all <;> omega
  have old : s.rci.eval σ e = .int (optNatCode state.retiredCommittedIndex) := by
    rw [value_int (hs.integers s.rci (by simp)).sorted]; exact congrArg Value.int (optNat_encode hs.retired.1).symm
  have lv : latch.eval σ e = .int (optNatCode result) := by
    dsimp only [latch]; rw [eval_ite,prior,old,code]; unfold result; cases state.retiredCommittedIndex <;> rfl
  have lv' := congrArg Value.i lv
  have lw : TmWF I B d latch .int := wf_ite (wf_le TmWF.int (hs.integers s.rci (by simp)).wf) (hs.integers s.rci (by simp)).wf (wf_code mw)
  let bound := max L (max idx (optNatCode result).toNat)
  have base := NodeEnc.widen hs (show L ≤ bound from Nat.le_max_left ..)
  have pe : NodeEnc I B d σ e n bound pre := by
    refine ⟨base.log,?_,base.flags,base.peers,base.votes,base.role,⟨hs.naturals.1,by change 0 ≤ num σ e ci; rw [val]; omega⟩,
      base.votedFor,?_,⟨base.indices.1,?_⟩,base.sentBound,base.matchBound⟩
    · intro t h; simp only [pre,List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl | rfl | rfl | rfl | rfl <;> first | exact hi | exact ⟨lw,by rw [lv]; trivial⟩ | exact hs.integers _ (by simp)
    · change -1 ≤ num σ e latch ∧ num σ e latch ≤ bound
      rw [show num σ e latch = optNatCode result from lv']; unfold bound
      cases result <;> simp [optNatCode] <;> omega
    · change num σ e ci ≤ bound; rw [val]; unfold bound; omega
  have preDec : decodeNode σ e n pre = concrete := by
    simp only [pre,concrete,state,decodeNode,val,Int.toNat_natCast,show num σ e latch = optNatCode result from lv',optNat_decode]
  obtain ⟨ret,retW⟩ := isRetiredCommitted_spec pe hid
  rw [preDec] at ret
  have ce : clear.eval σ e = .bool ((!state.retiredCommittedIndex.isSome) && decide (concrete.isRetiredCommitted self)) :=
    eval_two_and σ e d (by simp [prior,Value.neg]) ret
  have cw : TmWF I B d clear .bool := wf_two_and (wf_not (wf_le TmWF.int (hs.wf.ints _ (by simp)))) retW
  have role := enc_ite cw (enc_int ROLE_NONE) (hs.integers s.role (by simp))
  have known := enc_ite cw (enc_bool false) (hs.flags s.pk (by simp))
  have ne : NodeEnc I B d σ e n bound next := by
    refine ⟨pe.log,?_,?_,pe.peers,pe.votes,?_,pe.naturals,pe.votedFor,pe.retired,pe.indices,pe.sentBound,pe.matchBound⟩
    · intro t h; simp only [next,List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl | rfl | rfl | rfl | rfl <;> first | exact role | exact pe.integers _ (by simp [pre])
    · intro t h; simp only [next,List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl | rfl <;> first | exact known | exact pe.flags _ (by simp)
    · change 0 ≤ num σ e (iteT clear (.int ROLE_NONE) s.role d) ∧ num σ e (iteT clear (.int ROLE_NONE) s.role d) ≤ ROLE_PRIMARY
      simp only [num,eval_ite]; split
      · change (0:Int) ≤ 0 ∧ 0 ≤ 4; decide
      · exact hs.role
  dsimp only []; rw [run]; refine ⟨?_,bound,ne⟩
  change _ = (if !state.retiredCommittedIndex.isSome ∧ concrete.isRetiredCommitted self then {concrete with role := .none, primaryKnown := false} else concrete)
  by_cases chosen :
    (!state.retiredCommittedIndex.isSome) = true ∧ concrete.isRetiredCommitted self
  · rw [ite_eq_left chosen,← preDec]
    have yes : (clear.eval σ e).b = true := by rw [ce]; exact Bool.and_eq_true_iff.mpr ⟨chosen.1,decide_eq_true chosen.2⟩
    simp only [next,decodeNode,num,eval_ite,yes,ite_true]; rfl
  · rw [ite_eq_right chosen,← preDec]
    have no : (clear.eval σ e).b = false := by
      rw [ce]; apply Bool.eq_false_iff.mpr; intro flag
      obtain ⟨a,b⟩ := Bool.and_eq_true_iff.mp flag; exact chosen ⟨a,of_decide_eq_true b⟩
    simp only [next,decodeNode,num,eval_ite,no,Bool.false_eq_true,ite_false]; rfl

private theorem sendAt_disabled {eff : Eff} (m : SMsg) (dst : Tm) (size : Nat)
    (pc : eff.pc.eval σ e = .bool false)
    : decodeSends σ e n (sendAtE m dst size eff d).2.sends
      = decodeSends σ e n eff.sends := by
  rw [sendAt_normal]
  have loop (xs : List Nat) (st : Eff) (off : st.pc.eval σ e = .bool false) :
      decodeSends σ e n (xs.foldl (sendStep m dst d) st).sends = decodeSends σ e n st.sends := by
    induction xs generalizing st with
    | nil => rfl
    | cons j xs ih =>
        rw [List.foldl_cons,ih _ (by rw [step_pc]; exact off)]
        have no : ((andL [st.pc,eqK dst j d] d).eval σ e).b = false := by
          rw [eval_and]; simp [off,Value.b]
        dsimp only [sendStep]; split
        · simp [decodeSends,no]
        · rfl
  exact loop _ _ pc

private theorem sendAt_ok (m : SMsg) (dst : Tm) (size : Nat) (eff : Eff)
    : (sendAtE m dst size eff d).2.ok = eff.ok := by
  rw [sendAt_normal]
  induction size with
  | zero => rfl
  | succ k ih => rw [List.range_succ,List.foldl_append]; exact (step_ok ..).trans ih

private theorem optionalSend {m : SMsg} {o : SOpt Tm} {x : Option Nat}
    (best : bestRep σ e n o x)
    : EffectSpec σ e d n id (swhen o.isSome (sendAtE m o.val n)) () true
        (x.toList.map (fun j => (j,decodeMessage σ e n m))) := by
  cases he : x with
  | some i =>
      have yes : o.isSome.eval σ e = .bool true := best.1.trans (by rw [he]; rfl)
      obtain ⟨key,hi⟩ := best.2 i he
      simpa only [ite_true,Option.toList_some,List.map_cons,List.map_nil]
        using eval_swhen σ e d yes (eval_sendAtE σ e d key n hi)
  | none =>
      have no : o.isSome.eval σ e = .bool false := best.1.trans (by rw [he]; rfl)
      intro eff pc ok hpc hok
      have noSends (st : Eff) (hs : st.pc.eval σ e = .bool false) :=
        sendAt_disabled (d := d) (n := n) m o.val n hs
      unfold swhen; rw [sif_cases]
      split
      · rename_i h; simp [h] at no
      · refine ⟨fun _ => rfl,hpc,?_,by simp; rfl⟩
        change eff.ok.eval σ e = _; simpa using hok
      · change _ ∧ eff.pc.eval σ e = _ ∧ (sendAtE _ _ _ _ d).2.ok.eval σ e = _ ∧ _
        refine ⟨fun _ => rfl,hpc,by rw [sendAt_ok]; simpa using hok,?_⟩
        have nc := eval_two_and σ e d hpc no
        have unchanged :=
          noSends {eff with pc := andL [eff.pc,o.isSome] d} (by simpa using nc)
        change decodeSends σ e n (sendAtE m o.val n {eff with pc := andL [eff.pc,o.isSome] d} d).2.sends = _
        rw [unchanged]; simp

private theorem run_nominate {st : SNode} (role : GM Tm) (succ : GM (SOpt Tm))
    (packet : GM SMsg) (eff : Eff)
    : ((do
        guardE (← role);
        let o ← liftM succ;
        swhen o.isSome
          (do
            sendAtE (← packet) o.val n);
        pure st)
        : EM SNode)
        eff d
      = (
        st,(swhen (succ d).isSome (sendAtE (packet d) (succ d).val n)
              (guardE (role d) eff d).2 d).2
      ) := by
  let init := (guardE (role d) eff d).2
  let o := succ d
  let act : EM Unit := do sendAtE (← packet) o.val n
  change (st,(swhen o.isSome act init d).2) = (st,(swhen o.isSome (sendAtE (packet d) o.val n) init d).2)
  unfold swhen; rw [sif_cases,sif_cases]
  cases h : o.isSome with
  | bool flag => cases flag <;> rfl
  | _ => rfl

private theorem simulateNomination {s : SNode} {L self : Nat}
    (hs : NodeEnc I B d σ e n L s) (role : GM Tm) (succ : GM (SOpt Tm)) (packet : GM SMsg)
    (p : Prop) [Decidable p] (chosen : Option Nat) (msg : Model.Node.Message)
    (model : Model.Node.NodeEffect Model.Node.NodeState)
    (hv : (role d).eval σ e = .bool (decide p)) (hw : TmWF I B d (role d) .bool)
    (bestR : bestRep σ e n (succ d) chosen) (bestW : OptWF I B d .int (succ d))
    (dec : decodeMessage σ e n (packet d) = msg) (me : MsgEnc I B d σ e n L (packet d))
    (concrete
      : model {}
        = if p then
            some
              (decodeNode σ e n s,{outgoing := chosen.toList.map (fun j => ⟨self,j,msg⟩)})
          else
            none)
    : StepSimulates I B d σ e n L
        (do
          guardE (← role);
          let o ← liftM succ;
          swhen o.isSome
            (do
              sendAtE (← packet) o.val n);
          pure s)
        model := by
  let init := (guardE (role d) {} d).2
  let o := succ d
  let m := packet d
  let run := run_nominate (st := s) (n := n) (d := d) role succ packet {}
  have origin : EffectSpec σ e d n id (swhen o.isSome (sendAtE m o.val n)) () true (chosen.toList.map (fun j => (j,msg))) := by
    simpa only [m,o,dec] using optionalSend (m := packet d) bestR
  have ok : init.ok.eval σ e = .bool (decide p) := (eval_guardE σ e d n hv {} true true rfl rfl).2.2.1
  have post := origin init true (decide p) rfl ok
  have initial : EffWF I B d (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) init :=
    (wf_guardE hw {} ⟨.bool,.bool,by simp⟩).2
  constructor
  · rw [run,concrete]
    change ((swhen o.isSome (sendAtE m o.val n) init d).2.ok.eval σ e).b = _
    rw [post.2.2.1]; split <;> rename_i h <;> simp only [h,decide_true,decide_false] <;> rfl
  · intro t out ht; rw [concrete] at ht; split at ht
    · cases ht; rw [run]; refine ⟨NodeStateEqOn.refl ..,?_⟩
      change decodeSends σ e n (swhen o.isSome (sendAtE m o.val n) init d).2.sends = _
      rw [post.2.2.2]
      have empty : decodeSends σ e n init.sends = [] := rfl
      simp [empty,List.map_map,Function.comp_def]
    · contradiction
  · rw [run]; exact hs
  · rw [run]; exact (wf_swhen bestW.flag (wf_sendAtE me.wf bestW.val n) init initial).2
  · intro pc dst m' hm
    exact ((Coordinates.post_conditionalSendAt (Q := MsgEnc I B d σ e n L) (n := n) s role succ packet me) {} (by simp [Coordinates.AllSends])).2 pc dst m' hm

theorem nominateSuccessor_spec {s : SNode} {L self : Nat} {xs : SSet}
    {except : CCF.Finset Nat} (hs : NodeEnc I B d σ e n L s) (hid : self < n)
    (hx : SetRep I B d σ e n xs except)
    : StepSimulates I B d σ e n L (Gen.nominateSuccessor ⟨n⟩ s self xs)
        (Model.Node.nominateSuccessor (.record self) (decodeNode σ e n s) self
          except) := by
  let st := decodeNode σ e n s
  obtain ⟨best,wf⟩ := findSuccessor_rep hs hid hx
  obtain ⟨mv,me,_⟩ := mkMsg_spec (n := n) (limit := L) [] none (hs.integers s.ct (by simp)) hs.naturals.1
    (by change (0:Int) ≤ 6 ∧ 6 ≤ 6; decide : 0 ≤ TAG_PROPOSE ∧ TAG_PROPOSE ≤ TAG_PROPOSE) (by simp) (by simp)
  apply simulateNomination hs (eqK s.role ROLE_PRIMARY) (findSuccessor ⟨n⟩ s self xs)
    (mkMsg ⟨n⟩ TAG_PROPOSE s.ct []) (st.role = .primary)
    (Model.Node.findSuccessor st self except) (.proposeRequestVoteRequest st.currentTerm)
    _ (primary_test hs) (wf_eqK (hs.wf.ints _ (by simp)) _) best wf (mv.trans rfl) me
  unfold Model.Node.nominateSuccessor guard
  by_cases h : st.role = .primary
  · rw [ite_eq_left h,ite_eq_left h]; cases Model.Node.findSuccessor st self except <;> rfl
  · rw [ite_eq_right h,ite_eq_right h]; rfl

theorem mergeLog_enc {c : Tm} {a b : SList} (wc : TmWF I B d c .bool)
    (ha : LogEnc I B d σ e n a) (hb : LogEnc I B d σ e n b)
    : LogEnc I B d σ e n (Merge.merge c a b d) := by
  let l := Merge.merge c a b d
  have wf := wf_mergeList wc ha.wf hb.wf
  have transport (other : SList) (enc : LogEnc I B d σ e n other) (same : listValues σ e l = listValues σ e other) :
      LogEnc I B d σ e n l := by
    obtain ⟨arrays,off,len⟩ : evalFields σ e l.arrs = evalFields σ e other.arrs ∧ l.off.eval σ e = other.off.eval σ e ∧ l.len.eval σ e = other.len.eval σ e := by simpa [listValues] using same
    refine ⟨wf,by simpa only [num,off] using enc.offset,by simpa only [num,len] using enc.length,?_,?_⟩
    · intro f hf; rw [← evalFields_getBang,arrays,evalFields_getBang]; exact enc.sorted _ hf
    · intro i hi
      simp only [rowAt,arrays,num,off]
      exact enc.masked i (by simpa only [num,len] using hi)
  have val := eval_mergeList σ e d c a b (ha.wf.width.trans hb.wf.width.symm)
  cases h : (c.eval σ e).b with
  | false =>
      exact transport b hb (by simpa only [h,Bool.false_eq_true,ite_false] using val)
  | true => exact transport a ha (by simpa only [h,ite_true] using val)

private theorem vec_merge {s : Srt} {c : Tm} {a b : Array Tm} (wc : TmWF I B d c .bool)
    (ha : VecEnc I B d σ e n s a) (hb : VecEnc I B d σ e n s b)
    : VecEnc I B d σ e n s (Merge.merge c a b d) := by
  refine ⟨by simp [ha.1,hb.1],?_⟩
  intro t ht; rw [merge_array] at ht
  obtain ⟨⟨x,y⟩,hp,rfl⟩ := Array.mem_map.mp ht
  have ⟨mx,my⟩ := Array.of_mem_zip hp
  exact enc_ite wc (ha.2 _ mx) (hb.2 _ my)

private theorem merge_vec_range {P : Int → Prop} {a b : Array Tm} {c : Tm}
    (ha : ∀ t ∈ a, P (num σ e t)) (hb : ∀ t ∈ b, P (num σ e t))
    : ∀ t ∈ (show Array Tm from Merge.merge c a b d), P (num σ e t) := by
  intro t ht; rw [merge_array] at ht
  obtain ⟨⟨x,y⟩,hp,rfl⟩ := Array.mem_map.mp ht
  have ⟨mx,my⟩ := Array.of_mem_zip hp
  simp only [num,eval_mergeTm]; split <;> first | exact ha _ mx | exact hb _ my

theorem mergeNode_enc {s t : SNode} {L : Nat} {c : Tm} (wc : TmWF I B d c .bool)
    (hs : NodeEnc I B d σ e n L s) (ht : NodeEnc I B d σ e n L t)
    : NodeEnc I B d σ e n L (Merge.merge c s t d) := by
  rw [mergeNode_fields]
  have scalar {a b : Tm} {P : Int → Prop} (x : P (num σ e a)) (y : P (num σ e b)) : P (num σ e (iteT c a b d)) := by
    simp only [num,eval_ite]; split <;> assumption
  refine ⟨mergeLog_enc wc hs.log ht.log,?_,?_,?_,?_,?_,?_,?_,?_,?_,?_,?_⟩
  · intro a h; simp only [List.mem_cons,List.not_mem_nil,or_false] at h
    rcases h with rfl | rfl | rfl | rfl | rfl <;> exact enc_ite wc (hs.integers _ (by simp)) (ht.integers _ (by simp))
  · intro a h; simp only [List.mem_cons,List.not_mem_nil,or_false] at h
    rcases h with rfl | rfl <;> exact enc_ite wc (hs.flags _ (by simp)) (ht.flags _ (by simp))
  · intro xs hx; simp only [List.mem_cons,List.not_mem_nil,or_false] at hx
    rcases hx with rfl | rfl <;> exact ⟨vec_merge wc (hs.peers _ (by simp)).1 (ht.peers _ (by simp)).1,merge_vec_range (P := fun i => 0 ≤ i) (hs.peers _ (by simp)).2 (ht.peers _ (by simp)).2⟩
  · intro xs hx; simp only [List.mem_cons,List.not_mem_nil,or_false] at hx
    rcases hx with rfl | rfl <;> exact vec_merge wc (hs.votes _ (by simp)) (ht.votes _ (by simp))
  · exact scalar (P := fun i => 0 ≤ i ∧ i ≤ ROLE_PRIMARY) hs.role ht.role
  · exact ⟨scalar (P := fun i => 0 ≤ i) hs.naturals.1 ht.naturals.1,scalar (P := fun i => 0 ≤ i) hs.naturals.2 ht.naturals.2⟩
  · exact scalar (P := fun i => -1 ≤ i ∧ i < n) hs.votedFor ht.votedFor
  · exact scalar (P := fun i => -1 ≤ i ∧ i ≤ L) hs.retired ht.retired
  · exact ⟨scalar (P := fun i => i ≤ L) hs.indices.1 ht.indices.1,scalar (P := fun i => i ≤ L) hs.indices.2 ht.indices.2⟩
  · exact merge_vec_range (P := fun i => i ≤ (L:Int)+1) hs.sentBound ht.sentBound
  · exact merge_vec_range (P := fun i => i ≤ L) hs.matchBound ht.matchBound

private theorem actual_nat {t : Tm} (ht : (t.eval σ e).hasSort .int) (lo : 0 ≤ num σ e t)
    : t.eval σ e = .int (num σ e t).toNat :=
  (value_int ht).trans (congrArg Value.int (Int.toNat_of_nonneg lo).symm)

private theorem headerInt {m : SMsg} {L j : Nat} (hm : MsgEnc I B d σ e n L m)
    (hj : j < msgHeaderSorts.size) (sort : msgHeaderSorts[j]! = .int)
    : TermEnc I B d σ e .int m[j]! ∧ 0 ≤ num σ e m[j]! := by
  have wf := hm.wf.field j (show j < (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr).size by simp; omega)
  rw [append_at _ _ hj,sort] at wf
  exact ⟨⟨wf,sort ▸ hm.header j hj⟩,hm.naturals j hj sort⟩

theorem updateTerm_spec {s : SNode} {L k : Nat} {t : Tm} (hs : NodeEnc I B d σ e n L s)
    (wt : TmWF I B d t .int) (tv : t.eval σ e = .int k)
    : decodeNode σ e n (updateTerm s t d) = Model.Node.updateTerm (decodeNode σ e n s) k
      ∧ NodeEnc I B d σ e n L (updateTerm s t d) := by
  let state := decodeNode σ e n s
  have ht := hs.integers s.ct (by simp)
  have ct : s.ct.eval σ e = .int state.currentTerm := actual_nat ht.sorted hs.naturals.1
  have c := wf_lt ht.wf wt
  have aw := becomeAware_enc hs (term := t) ⟨wt,by rw [tv]; trivial⟩ (by simp [num,tv])
  refine ⟨?_,mergeNode_enc c aw hs⟩
  change decodeNode σ e n (Merge.merge (lt s.ct t d) (Gen.becomeAwareOfNewTerm s t d) s d) = _
  rw [decode_mergeNode σ e d n _ _ _ (NodeEnc.widths σ e aw hs),becomeAware_correct σ e d n s t state.currentTerm k ct tv,eval_lt,ct,tv]
  simp [int_i,Value.b,Model.Node.updateTerm,state]

theorem observeTerm_spec {s : SNode} {m : SMsg} {L : Nat} (hs : NodeEnc I B d σ e n L s)
    (hm : MsgEnc I B d σ e n L m)
    : decodeNode σ e n (observeTerm s m d)
        = Model.Node.observeTerm (decodeNode σ e n s) (decodeMessage σ e n m)
      ∧ NodeEnc I B d σ e n L (observeTerm s m d) := by
  let st := decodeNode σ e n s
  let tag := m[M_TAG]!
  let term := m[M_TERM]!
  let update : SNode := updateTerm s term d
  let leader := eqK s.role ROLE_PRIMARY d
  let aer := eqK tag TAG_AER d
  let propose := eqK tag TAG_PROPOSE d
  let resp : SNode := Merge.merge leader update s d
  let rest : SNode := Merge.merge aer resp update d
  have tagData := headerInt hm (j := M_TAG) (by decide) rfl
  have termData := headerInt hm (j := M_TERM) (by decide) rfl
  have tagVal := value_int tagData.1.sorted
  have ⟨uv,uw⟩ := updateTerm_spec hs termData.1.wf (actual_nat termData.1.sorted termData.2)
  have rw' := mergeNode_enc (wf_eqK (hs.wf.ints s.role (by simp)) ROLE_PRIMARY) uw hs
  have restW := mergeNode_enc (wf_eqK tagData.1.wf TAG_AER) rw' uw
  refine ⟨?_,mergeNode_enc (wf_eqK tagData.1.wf TAG_PROPOSE) hs restW⟩
  change decodeNode σ e n (Merge.merge propose s rest d) = _
  rw [decode_mergeNode σ e d n propose s rest (NodeEnc.widths σ e hs restW),
    show decodeNode σ e n rest = _ from decode_mergeNode σ e d n aer resp update (NodeEnc.widths σ e rw' uw),
    show decodeNode σ e n resp = _ from decode_mergeNode σ e d n leader update s (NodeEnc.widths σ e uw hs),
    show decodeNode σ e n update = _ from uv,show leader.eval σ e = _ from primary_test hs]
  dsimp only [propose,aer,tag]
  rw [eval_eqK,eval_eqK,tagVal]
  unfold decodeMessage
  change (if (Value.bool ((Value.int (num σ e tag)).eqScalar (.int TAG_PROPOSE))).b then st else
    if (Value.bool ((Value.int (num σ e tag)).eqScalar (.int TAG_AER))).b then
      (if decide (st.role = .primary) then Model.Node.updateTerm st (num σ e term).toNat else st)
    else Model.Node.updateTerm st (num σ e term).toNat) = _
  have lo : 0 ≤ num σ e tag := tagData.2
  have hi : num σ e tag ≤ 6 := hm.tag
  have tags : num σ e m[M_TAG]! = 0 ∨ num σ e m[M_TAG]! = 1 ∨ num σ e m[M_TAG]! = 2 ∨ num σ e m[M_TAG]! = 3 ∨ num σ e m[M_TAG]! = 4 ∨ num σ e m[M_TAG]! = 5 ∨ num σ e m[M_TAG]! = 6 := by change num σ e tag = 0 ∨ _; dsimp only [tag] at *; omega
  dsimp only [tag,term,st]
  rcases tags with h|h|h|h|h|h|h <;> rw [h] <;> first | rfl | simp [TAG_PROPOSE,TAG_AER,Value.eqScalar,Value.b,Model.Node.observeTerm]

private theorem optionalActionSem {s : SNode} (role : GM Tm) (succ : GM (SOpt Tm))
    (packet : GM SMsg) {bit : Bool} {chosen : Option Nat}
    (hv : (role d).eval σ e = .bool bit) (br : bestRep σ e n (succ d) chosen)
    : EffectSpec σ e d n id
        (do
          guardE (← role);
          let o ← liftM succ;
          swhen o.isSome
            (do
              sendAtE (← packet) o.val n);
          pure s)
        s bit (chosen.toList.map (fun j => (j,decodeMessage σ e n (packet d)))) := by
  intro eff pc ok hpc hok; rw [run_nominate]
  obtain ⟨_,pc',ok',out⟩ := eval_guardE σ e d n hv eff pc ok hpc hok
  obtain ⟨_,pc'',ok'',sends⟩ := optionalSend (m := packet d) br _ _ _ pc' ok'
  exact ⟨
    fun _ => rfl,
    pc'',
    by simpa using ok'',
    by simpa only [out,List.append_nil,ite_self] using sends
  ⟩

private theorem readOnlySpec {α : Type} (x : α)
    : EffectSpec σ e d n id (pure x) x true [] := by
  intro st pc ok hpc hok
  exact ⟨fun _ => rfl,hpc,by change st.ok.eval σ e = _; simpa using hok,by simp; rfl⟩

private theorem thenReturn {α β : Type} (a : EM α) (x : β) {y g out}
    (h : EffectSpec σ e d n id a y g out)
    : EffectSpec σ e d n id (a >>= fun _ => pure x) x g out := by
  intro st pc ok hp ho; rw [em_bind]; have result := h st pc ok hp ho
  exact ⟨fun _ => rfl,result.2⟩

private theorem discardSpec {α : Type} {a : EM α} {x g out}
    (h : EffectSpec σ e d n id a x g out)
    : EffectSpec σ e d n id (discard a) () g out := by
  intro st pc ok hp ho; have result := h st pc ok hp ho
  exact ⟨fun _ => rfl,result.2⟩

private theorem unify_read {α β γ : Type} {read : α → β} {m : EM α} {v g out}
    (h : EffectSpec σ e d n read m v g out) (f : β → γ)
    : EffectSpec σ e d n (fun x => f (read x)) m (f v) g out := by
  intro st pc ok hp ho
  have result := h st pc ok hp ho
  exact ⟨fun hpc => congrArg f (result.1 hpc),result.2⟩

private theorem nominateSem {s : SNode} {L self : Nat} {xs : SSet}
    {except : CCF.Finset Nat} (hs : NodeEnc I B d σ e n L s) (hid : self < n)
    (hx : SetRep I B d σ e n xs except)
    : let st := decodeNode σ e n s
      EffectSpec σ e d n id (nominateSuccessor ⟨n⟩ s self xs) s
        (decide (st.role = .primary))
        ((Model.Node.findSuccessor st self except).toList.map
          (fun j => (j,.proposeRequestVoteRequest st.currentTerm))) := by
  obtain ⟨br,_⟩ := findSuccessor_rep hs hid hx
  obtain ⟨mv,_,_⟩ := mkMsg_spec (n := n) (limit := L) [] none (hs.integers s.ct (by simp)) hs.naturals.1
    (by change (0:Int) ≤ 6 ∧ 6 ≤ 6; decide : 0 ≤ TAG_PROPOSE ∧ TAG_PROPOSE ≤ TAG_PROPOSE) (by simp) (by simp)
  have msg : decodeMessage σ e n (mkMsg ⟨n⟩ TAG_PROPOSE s.ct [] none d) =
    .proposeRequestVoteRequest (decodeNode σ e n s).currentTerm := mv.trans rfl
  simpa only [msg,Gen.nominateSuccessor]
    using optionalActionSem (s := s) (eqK s.role ROLE_PRIMARY)
      (findSuccessor ⟨n⟩ s self xs) (mkMsg ⟨n⟩ TAG_PROPOSE s.ct []) (primary_test hs) br

private theorem eval_retirementFrontier {s : SNode} {L : Nat}
    (hs : NodeEnc I B d σ e n L s) {fallback : Tm} {v : Nat}
    (hv : fallback.eval σ e = .int v)
    : ((SOpt.ofCode s.rci d).getD fallback d).eval σ e
      = .int ((decodeNode σ e n s).retiredCommittedIndex.getD v) := by
  have old := value_int (hs.integers s.rci (by simp)).sorted
  simp only [SOpt.ofCode,SOpt.getD,reader_bind,pure_apply,eval_ite,eval_le,eval_int,int_i,Value.b,hv]
  change (if decide (0 ≤ num σ e s.rci) then s.rci.eval σ e else .int v) = Value.int ((decodeOpt (num σ e s.rci)).getD v)
  simp only [decide_eq_true_eq]
  unfold decodeOpt; split <;> rename_i sign
  · rw [ite_eq_right (by omega)]; exact old.trans (congrArg Value.int (Int.toNat_of_nonneg sign).symm)
  · rw [ite_eq_left (by omega)]; rfl

theorem act_nominateSuccessor_spec {s : SNode} {L self : Nat}
    (hs : NodeEnc I B d σ e n L s) (hid : self < n)
    : ∃ bound,
        StepSimulates I B d σ e n bound (Gen.act ⟨n⟩ self s .nominateSuccessor)
          (Model.Node.act (.record self) self (decodeNode σ e n s)
            .nominateSuccessor) := by
  have emp : SetRep I B d σ e n (SSet.empty n) ∅ := by
    refine ⟨by simp [SSet.empty],wf_empty _,?_,decode_empty σ e n⟩
    intro t ht; obtain ⟨_,rfl⟩ := Array.mem_replicate.mp ht; trivial
  exact ⟨L,nominateSuccessor_spec hs hid emp⟩

theorem act_checkQuorum_spec {s : SNode} {L self : Nat} (hs : NodeEnc I B d σ e n L s)
    (hid : self < n)
    : ∃ bound,
        StepSimulates I B d σ e n bound (Gen.act ⟨n⟩ self s (.timeout .checkQuorum))
          (Model.Node.act (.record self) self (decodeNode σ e n s)
            (.timeout .checkQuorum)) :=
  ⟨L,checkQuorum_spec hs hid⟩

theorem act_snapshot_spec {s : SNode} {L self : Nat} (hs : NodeEnc I B d σ e n L s)
    (xs : List Model.Node.Entry) (hw : InputWithin n (.initAsBackup xs))
    : ∃ bound,
        StepSimulates I B d σ e n bound (Gen.act ⟨n⟩ self s (.initAsBackup xs))
          (Model.Node.act (.record self) self (decodeNode σ e n s) (.initAsBackup xs)) :=
  ⟨
    max L xs.length,
    act_initAsBackup_spec hs xs hw (Nat.le_max_left ..) (Nat.le_max_right ..)
  ⟩

private abbrev RunAt {α : Type} (d : Nat) (a b : EM α) := ∀ st, a st d = b st d

private theorem runAt_bind {α β : Type} {a b : EM α} {f g : α → EM β} (hab : RunAt d a b)
    (hfg : ∀ x, RunAt d (f x) (g x))
    : RunAt d (a >>= f) (b >>= g) := by
  intro st; simp only [em_bind,hab,hfg]

private theorem runAt_read {α β : Type} (a : GM α) (f : α → EM β)
    : RunAt d ((liftM a : EM α) >>= f) (f (a d)) := by intro st; rw [em_bind]; rfl

private theorem runAt_sif {α : Type} [Merge α] (c : Tm) {x y x' y' : EM α}
    (hx : RunAt d x x') (hy : RunAt d y y')
    : RunAt d (sif c x y) (sif c x' y') := by
  intro st; rw [sif_cases,sif_cases]; split
  · exact hx _
  · exact hy _
  · simp only [bothBranches,hx,hy]

private def advanceStatic (st after : SNode) (skip trigger : Tm) (nom : EM SNode)
    : EM SNode :=
  sif skip (pure st)
    (do
      swhen trigger (discard nom); pure after)

private def excludedAt (n : Nat) (st committed : SNode) (ci : Tm) : GM SSet := do
  let frontier ← (← SOpt.ofCode committed.rci).getD ci
  retiredCommittedNodes ⟨n⟩ (← st.log.take frontier)

private theorem advance_run (st : SNode) (self n d : Nat)
    : let c : Ctx := ⟨n⟩
      let ci := highestCommittableIndex c st self d
      let committed := st.recordCommit c self ci d
      let trigger :=
        andL [committed.isRetiredCommitted c self d,eqK st.role ROLE_PRIMARY d] d
      RunAt d (advanceCommit c st self)
        (advanceStatic st committed (le ci st.ci d) trigger
          (nominateSuccessor c st self (excludedAt n st committed ci d))) := by
  dsimp only []; unfold advanceCommit advanceStatic; intro eff
  rw [runAt_read,runAt_read]
  apply runAt_sif _ (fun _ => rfl) _ eff
  intro init
  rw [runAt_read,runAt_read,runAt_read,runAt_read]
  apply runAt_bind _ (fun _ _ => rfl) init
  apply runAt_sif _ _ (fun _ => rfl)
  intro last; rw [runAt_read,runAt_read,runAt_read,runAt_read]; rfl

private theorem advanceStatic_spec {s after : SNode} {skip trig : Tm} {nom : EM SNode}
    {bound : Nat} (hs : NodeEnc I B d σ e n bound s)
    (ha : NodeEnc I B d σ e n bound after) {stay trigger guard : Bool}
    (sv : skip.eval σ e = .bool stay) (tv : trig.eval σ e = .bool trigger)
    (sw : TmWF I B d skip .bool) (tw : TmWF I B d trig .bool)
    {sends : List (Nat × Model.Node.Message)}
    (ns : EffectSpec σ e d n id nom s guard sends) (safe : trigger = true → guard = true)
    (nw
      : EffectWF I B d (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) (fun _ => True)
          nom)
    (np : Coordinates.Post d (MsgEnc I B d σ e n bound) (fun _ => True) nom)
    (model : Model.Node.NodeEffect Model.Node.NodeState)
    (concrete
      : ∃ out,
          model {}
            = some (if stay then decodeNode σ e n s else decodeNode σ e n after,out)
          ∧ out.outgoing.map (fun env => (env.target,env.payload))
            = (if !stay && trigger then sends else []))
    : StepSimulates I B d σ e n bound (advanceStatic s after skip trig nom) model := by
  let act : EM SNode := do swhen trig (discard nom); pure after
  have ds := discardSpec ns
  have ac := thenReturn (swhen trig (discard nom)) after (eval_swhen σ e d tv ds)
  have noGuard : (if trigger then guard else true) = true := by cases h : trigger <;> first | rfl | exact safe h
  rw [noGuard] at ac
  have aSem := unify_read ac (decodeNode σ e n)
  have sSem := unify_read (readOnlySpec (σ := σ) (e := e) (d := d) (n := n) s) (decodeNode σ e n)
  have sim := eval_sif_on σ e d sv sSem aSem (fun st₁ st₂ => by
    change decodeNode σ e n (Merge.merge skip s after d) = _
    rw [decode_mergeNode σ e d n skip s after (NodeEnc.widths σ e hs ha),sv]; rfl)
  have fact := sim {} true true rfl rfl
  have encY : EffectWF I B d (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) (NodeEnc I B d σ e n bound) (pure s : EM SNode) := fun _ h => ⟨hs,h⟩
  have encN : EffectWF I B d (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) (NodeEnc I B d σ e n bound) act := by
    have wd : EffectWF I B d _ (fun _ => True) (discard nom) := fun st h => ⟨trivial,(nw st h).2⟩
    intro st h; exact ⟨ha,(wf_swhen tw wd st h).2⟩
  have wf := wf_sif sw encY encN (fun _ _ x y => mergeNode_enc sw x y) {} ⟨.bool,.bool,by simp⟩
  obtain ⟨outputs,run,out⟩ := concrete
  constructor
  · rw [run]; change (((sif skip (pure s) act {}) d).2.ok.eval σ e).b = _
    rw [show ((sif skip (pure s) act {}) d).2.ok.eval σ e = _ from fact.2.2.1]; cases stay <;> rfl
  · intro state o res; rw [run] at res; cases res
    refine ⟨(fact.1 rfl) ▸ NodeStateEqOn.refl ..,?_⟩
    change decodeSends σ e n ((sif skip (pure s) act {}) d).2.sends = _
    rw [show decodeSends σ e n ((sif skip (pure s) act {}) d).2.sends = _ from fact.2.2.2,out]
    cases stay <;> cases trigger <;> rfl
  · exact wf.1
  · exact wf.2
  · have pd : Coordinates.Post d (MsgEnc I B d σ e n bound) (fun _ => True) (discard nom) := fun st h => ⟨trivial,(np st h).2⟩
    have ne : Coordinates.Post d (MsgEnc I B d σ e n bound) (fun _ => True) act :=
      (Coordinates.post_when (c := trig) pd).bind (fun _ _ => .pure trivial)
    exact ((Coordinates.post_branchAny (c := skip) (Coordinates.Post.pure trivial) ne) {} (by simp [Coordinates.AllSends])).2

theorem advanceCommit_spec {s : SNode} {L self : Nat} (hs : NodeEnc I B d σ e n L s)
    (hid : self < n)
    : ∃ bound,
        StepSimulates I B d σ e n bound (advanceCommit ⟨n⟩ s self)
          (Model.Node.advanceCommit (.record self) (decodeNode σ e n s) self) := by
  let state := decodeNode σ e n s
  let i := Model.Node.highestCommittableIndex state self
  let ci := highestCommittableIndex ⟨n⟩ s self d
  let after := s.recordCommit ⟨n⟩ self ci d
  let next := state.recordCommit self i
  let exc := Model.Node.retiredCommittedNodes (state.log.take (next.retiredCommittedIndex.getD i))
  let xs := excludedAt n s after ci d
  let nom := nominateSuccessor ⟨n⟩ s self xs
  let best := Model.Node.findSuccessor state self exc
  let msg := Model.Node.Message.proposeRequestVoteRequest state.currentTerm
  let sends := best.toList.map (fun j => (j,msg))
  let skip := le ci s.ci d
  let trig := andL [after.isRetiredCommitted ⟨n⟩ self d,eqK s.role ROLE_PRIMARY d] d
  have ⟨iv,iw⟩ := highestCommittableIndex_spec hs self
  have ⟨av,K,he⟩ := recordCommit_spec hs hid (ci := ci) ⟨iw,by rw [show ci.eval σ e = _ from iv]; trivial⟩ (congrArg Value.i iv)
  let bound := max L K
  have se := NodeEnc.widen hs (Nat.le_max_left L K)
  have ae : NodeEnc I B d σ e n bound after := NodeEnc.widen he (Nat.le_max_right L K)
  have lg : next.log = state.log := recordCommit_log state self i
  have ea : decodeNode σ e n after = next := av
  let front := (SOpt.ofCode after.rci d).getD ci d
  have fv : front.eval σ e = .int (next.retiredCommittedIndex.getD i) := by
    rw [← ea]; exact eval_retirementFrontier ae iv
  have fw : TmWF I B d front .int := wf_getD (wf_ofCode (ae.wf.ints _ (by simp))) iw
  obtain ⟨hl,dl⟩ := take_spec hs.log ⟨fw,by rw [fv]; trivial⟩ (congrArg Value.i fv)
  have ex : SetRep I B d σ e n xs exc := by
    have rr := retiredCommittedNodes_spec hl
    rw [dl] at rr; exact rr
  have r := isRetiredCommitted_spec ae hid
  have tv : trig.eval σ e = .bool (decide (next.isRetiredCommitted self) && decide (state.role = .primary)) := by
    apply eval_two_and σ e d _ (primary_test hs)
    rw [← ea]; exact r.1
  have sw : TmWF I B d skip .bool := wf_le iw (hs.wf.ints _ (by simp))
  have tw : TmWF I B d trig .bool := wf_two_and r.2 (wf_eqK (hs.wf.ints _ (by simp)) _)
  have sc := actual_nat (hs.integers s.ci (by simp)).sorted hs.naturals.2
  have sv : skip.eval σ e = .bool (decide (i ≤ state.commitIndex)) := by
    dsimp only [skip]; rw [eval_le,show ci.eval σ e = _ from iv,sc]
    simp only [int_i,Int.ofNat_le]; rfl
  have on : decide (next.isRetiredCommitted self) && decide (state.role = .primary) = true → decide (state.role = .primary) = true :=
    fun h => (Bool.and_eq_true_iff.mp h).2
  have sem : EffectSpec σ e d n id nom s (decide (state.role = .primary)) sends := nominateSem hs hid ex
  obtain ⟨_,me,_⟩ := mkMsg_spec (n := n) (limit := bound) [] none (se.integers s.ct (by simp)) se.naturals.1
    (by change (0:Int) ≤ 6 ∧ 6 ≤ 6; decide : 0 ≤ TAG_PROPOSE ∧ TAG_PROPOSE ≤ TAG_PROPOSE) (by simp) (by simp)
  have wp := (findSuccessor_rep hs hid ex).2
  have wf : EffectWF I B d (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) (fun _ => True) nom := by
    intro eff base
    rw [show nom eff d = _ from run_nominate (st := s) (eqK s.role ROLE_PRIMARY) (findSuccessor ⟨n⟩ s self xs) (mkMsg ⟨n⟩ TAG_PROPOSE s.ct []) eff]
    exact ⟨trivial,(wf_swhen wp.flag (wf_sendAtE me.wf wp.val n) _ (wf_guardE (wf_eqK (se.wf.ints s.role (by simp)) _) eff base).2).2⟩
  have em : Coordinates.Post d (MsgEnc I B d σ e n bound) (fun _ => True) nom := Coordinates.post_ignore
    (Coordinates.post_conditionalSendAt (Q := MsgEnc I B d σ e n bound) (n := n) s (eqK s.role ROLE_PRIMARY)
      (findSuccessor ⟨n⟩ s self xs) (mkMsg ⟨n⟩ TAG_PROPOSE s.ct []) me)
  refine ⟨
    bound,((advanceStatic_spec se ae sv tv sw tw sem on wf em _ ?_).congr
            (advance_run s self n d {}) rfl)
  ⟩
  change ∃ out, Model.Node.advanceCommit (.record self) state self {} =
    some ((if decide (i ≤ state.commitIndex) then state else decodeNode σ e n after),out) ∧ _
  rw [ea]
  by_cases no : i ≤ state.commitIndex
  · refine ⟨{},?_,?_⟩
    · unfold Model.Node.advanceCommit; simp only [show Model.Node.highestCommittableIndex state self = i by rfl,no,ite_true,decide_true]; rfl
    · simp [no]
  · by_cases rr : next.isRetiredCommitted self
    · by_cases primary : state.role = .primary
      · let out : CCF.Outputs Nat Model.Node.Message Model.Node.Notification := {outgoing := best.toList.map (fun j => ⟨self,j,msg⟩)}
        refine ⟨out,?_,?_⟩
        · unfold Model.Node.advanceCommit
          dsimp only
          simp only [show Model.Node.highestCommittableIndex state self = i by rfl,no,ite_false,decide_false,Bool.false_eq_true,
            show state.recordCommit self i = next by rfl,ite_true,primary,lg]
          rw [ite_eq_left rr]
          unfold Model.Node.nominateSuccessor guard
          rw [ite_eq_left primary]
          change ((do
            let _ ← (do let _ ← (pure () : Model.Node.NodeEffect Unit)
                        if let some j := best then (CCF.Capabilities.record self : Model.Node.Caps).send msg j
                        pure state)
            pure next : Model.Node.NodeEffect Model.Node.NodeState) {}) = some (next,out)
          dsimp only [out]; cases best <;> rfl
        · simp [out,no,primary,rr,sends,List.map_map,Function.comp_def]
      · refine ⟨{},?_,?_⟩
        · unfold Model.Node.advanceCommit; dsimp only
          simp only [show Model.Node.highestCommittableIndex state self = i by rfl,no,ite_false,decide_false,Bool.false_eq_true,
            show state.recordCommit self i = next by rfl,primary,ite_self]; rfl
        · simp [no,primary]
    · refine ⟨{},?_,?_⟩
      · unfold Model.Node.advanceCommit; dsimp only
        simp only [show Model.Node.highestCommittableIndex state self = i by rfl,no,ite_false,decide_false,Bool.false_eq_true,
          show state.recordCommit self i = next by rfl,rr]; rfl
      · simp [no,rr]

def voteRequestView (m : SMsg) : Model.Node.RequestVoteRequest :=
  ⟨
    (num σ e m[M_TERM]!).toNat,(num σ e m[M_LC_TERM]!).toNat,(num σ e
                                                                m[M_LC_INDEX]!).toNat
  ⟩

private theorem voteFresh {s : SNode} {m : SMsg} {L : Nat} (hs : NodeEnc I B d σ e n L s)
    (hm : MsgEnc I B d σ e n L m)
    : (voteLogUpToDate s m d).eval σ e
        = .bool
            (decide
              (Model.Node.voteLogUpToDate (decodeNode σ e n s)
                (voteRequestView (σ := σ) (e := e) m)))
      ∧ TmWF I B d (voteLogUpToDate s m d) .bool := by
  have t := headerInt hm (j := M_LC_TERM) (by decide) rfl
  have i := headerInt hm (j := M_LC_INDEX) (by decide) rfl
  exact voteLogUpToDate_spec hs.log (actual_nat t.1.sorted t.2)
    (actual_nat i.1.sorted i.2) t.1.wf i.1.wf

private theorem oneSend {a : EM SNode}
    {model : Model.Node.NodeEffect Model.Node.NodeState} (next : SNode) (dst self : Nat)
    (msg : SMsg) (state : Model.Node.NodeState) (packet : Model.Node.Message) {L : Nat}
    (ne : NodeEnc I B d σ e n L next) (me : MsgEnc I B d σ e n L msg)
    (de : decodeNode σ e n next = state) (dm : decodeMessage σ e n msg = packet)
    (run : a {} d = (next,{sends := #[(.bool true,dst,msg)]}))
    (concrete : model {} = some (state,{outgoing := [⟨self,dst,packet⟩]}))
    : StepSimulates I B d σ e n L a model := by
  constructor
  · rw [run,concrete]; rfl
  · intro s o h; rw [concrete] at h; cases h; rw [run]
    refine ⟨de ▸ NodeStateEqOn.refl ..,?_⟩
    change [(dst,decodeMessage σ e n msg)] = [(dst,packet)]; rw [dm]
  · rw [run]; exact ne
  · rw [run]; refine ⟨.bool,.bool,?_⟩
    intro pc j v hv; simp only [List.mem_toArray,List.mem_singleton,Prod.mk.injEq] at hv
    obtain ⟨rfl,rfl,rfl⟩ := hv; exact ⟨.bool,me.wf⟩
  · rw [run]; intro pc j v hv; simp only [List.mem_toArray,List.mem_singleton,Prod.mk.injEq] at hv
    obtain ⟨_,_,rfl⟩ := hv; exact me

private theorem mkVoteResponse {s : SNode} {L : Nat} (hs : NodeEnc I B d σ e n L s)
    (pre : Bool) {flag : Tm} {vote : Bool} (wf : TmWF I B d flag .bool)
    (hv : flag.eval σ e = .bool vote)
    : let m :=
        mkMsg ⟨n⟩ (if pre then TAG_RPVR else TAG_RVR) s.ct [(M_GRANTED,flag)] none d
      let reply : Model.Node.RequestVoteResponse :=
        ⟨(decodeNode σ e n s).currentTerm,vote⟩
      decodeMessage σ e n m
        = (if pre then .requestPreVoteResponse reply else .requestVoteResponse reply)
      ∧ MsgEnc I B d σ e n L m := by
  have field : HeaderField I B d σ e L M_GRANTED flag := ⟨⟨wf,by rw [hv]; trivial⟩,
    fun h => False.elim ((by decide : msgHeaderSorts[M_GRANTED]! ≠ .int) h),fun h => False.elim ((by decide : ¬ MsgIndex M_GRANTED) h)⟩
  obtain ⟨de,me,_⟩ := mkMsg_spec (n := n) [(M_GRANTED,flag)] none (hs.integers s.ct (by simp)) hs.naturals.1
    (tag := if pre then TAG_RPVR else TAG_RVR) (by cases pre <;> decide)
    (by intro p hp; simp only [List.mem_singleton] at hp; subst p; exact ⟨by decide_cbv,by decide_cbv,field⟩) (by simp)
  refine ⟨de.trans ?_,me⟩
  cases pre <;> first
  | exact congrArg Model.Node.Message.requestVoteResponse (congrArg (Model.Node.RequestVoteResponse.mk (decodeNode σ e n s).currentTerm) (congrArg Value.b hv))
  | exact congrArg Model.Node.Message.requestPreVoteResponse (congrArg (Model.Node.RequestVoteResponse.mk (decodeNode σ e n s).currentTerm) (congrArg Value.b hv))

theorem requestPreVote_spec {s : SNode} {L self src : Nat} {m : SMsg}
    (hs : NodeEnc I B d σ e n L s) (hm : MsgEnc I B d σ e n L m)
    : StepSimulates I B d σ e n L (Gen.handleRequestPreVoteRequest ⟨n⟩ s src m)
        (Model.Node.handleRequestPreVoteRequest (.record self) (decodeNode σ e n s) src
          (voteRequestView (σ := σ) (e := e) m)) := by
  let state := decodeNode σ e n s
  let r := voteRequestView (σ := σ) (e := e) m
  let flag := andL [eqT m[M_TERM]! s.ct d,voteLogUpToDate s m d] d
  let vote := decide (r.term = state.currentTerm ∧ Model.Node.voteLogUpToDate state r)
  have wt := headerInt hm (j := M_TERM) (by decide) rfl
  have ct := hs.integers s.ct (by simp)
  have term : (eqT m[M_TERM]! s.ct d).eval σ e = .bool (decide (r.term = state.currentTerm)) := by
    rw [eval_eq,actual_nat wt.1.sorted wt.2,actual_nat ct.sorted hs.naturals.1]
    change Value.bool ((Int.ofNat r.term) == Int.ofNat state.currentTerm) = _
    congr 1; apply Bool.eq_iff_iff.mpr; simp only [beq_iff_eq,decide_eq_true_eq]; exact Int.natCast_inj
  obtain ⟨fresh,fw⟩ := voteFresh hs hm
  have ev : flag.eval σ e = .bool vote := by rw [show flag.eval σ e = _ from eval_two_and σ e d term fresh]; simp [vote,r,state]
  have wf := wf_two_and (wf_eq (.inl rfl) wt.1.wf ct.wf) fw
  obtain ⟨dm,me⟩ := mkVoteResponse hs true wf ev
  exact oneSend s src self _ _ _ hs me rfl dm rfl rfl

private theorem votedFor_iff {vf : Int} (lo : -1 ≤ vf) (j : Nat)
    : (vf = -1 ∨ vf = (j : Int)) ↔ decodeOpt vf = none ∨ decodeOpt vf = some j := by
  unfold decodeOpt; split <;> simp <;> omega

theorem requestVote_spec {s : SNode} {L self src : Nat} {m : SMsg}
    (hs : NodeEnc I B d σ e n L s) (hm : MsgEnc I B d σ e n L m) (srcN : src < n)
    : StepSimulates I B d σ e n L (Gen.handleRequestVoteRequest ⟨n⟩ s src m)
        (Model.Node.handleRequestVoteRequest (.record self) (decodeNode σ e n s) src
          (voteRequestView (σ := σ) (e := e) m)) := by
  let state := decodeNode σ e n s
  let r := voteRequestView (σ := σ) (e := e) m
  let elig := orL [eqK s.vf (-1) d,eqK s.vf src d] d
  let flag := andL [eqT m[M_TERM]! s.ct d,voteLogUpToDate s m d,notT s.pk d,elig] d
  let vote := decide (r.term = state.currentTerm ∧ Model.Node.voteLogUpToDate state r ∧ !state.primaryKnown ∧ (state.votedFor = none ∨ state.votedFor = some src))
  have wt := headerInt hm (j := M_TERM) (by decide) rfl
  have ct := hs.integers s.ct (by simp)
  have vf := hs.integers s.vf (by simp)
  have pk := hs.flags s.pk (by simp)
  have mt : m[M_TERM]!.eval σ e = .int r.term := actual_nat wt.1.sorted wt.2
  have cv : s.ct.eval σ e = .int state.currentTerm := actual_nat ct.sorted hs.naturals.1
  have pval : s.pk.eval σ e = .bool state.primaryKnown := value_bool pk.sorted
  obtain ⟨fresh,fw⟩ := voteFresh hs hm
  have ee : elig.eval σ e = .bool (decide (state.votedFor = none ∨ state.votedFor = some src)) := by
    dsimp only [elig]; rw [eval_or_bool]
    · simp only [List.any_cons,List.any_nil,Bool.or_false,eval_eqK]; rw [value_int vf.sorted]; congr 1
      apply Bool.eq_iff_iff.mpr
      simp only [Value.eqScalar,Value.b,Bool.or_eq_true,beq_iff_eq,decide_eq_true_eq]; exact votedFor_iff hs.votedFor.1 src
    · intro t h; simp only [List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl | rfl <;> rw [eval_eqK] <;> trivial
  have ev : flag.eval σ e = .bool vote := by
    dsimp only [flag]; rw [eval_and_bool]
    · simp only [List.all_cons,List.all_nil,Bool.and_true,eval_eq,mt,cv,fresh,eval_not,pval,ee,Value.b,Value.neg,Value.eqScalar]
      congr 1; apply Bool.eq_iff_iff.mpr; simp [vote,state,r]; intros; exact Int.natCast_inj
    · intro t h; simp only [List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl|rfl|rfl|rfl <;> first | rw [eval_eq]; trivial | rw [fresh]; trivial | rw [eval_not]; trivial | rw [ee]; trivial
  have wf : TmWF I B d flag .bool := by
    apply wf_andL; intro t h; simp only [List.mem_cons,List.not_mem_nil,or_false] at h
    rcases h with rfl|rfl|rfl|rfl
    · exact wf_eq (.inl rfl) wt.1.wf ct.wf
    · exact fw
    · exact wf_not pk.wf
    · exact wf_two_or (wf_eqK vf.wf _) (wf_eqK vf.wf _)
  obtain ⟨dm,me⟩ := mkVoteResponse hs false wf ev
  let term := iteT flag (.int src) s.vf d
  let next := {s with vf := term}
  have enc : NodeEnc I B d σ e n L next := by
    refine {hs with integers := ?_,votedFor := ?_}
    · intro t h; simp only [next,List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl|rfl|rfl|rfl|rfl <;> first | exact enc_ite wf (enc_int _) vf | exact hs.integers _ (by simp)
    · change -1 ≤ num σ e term ∧ num σ e term < n; simp only [term,num,eval_ite]; split
      · simp; omega
      · exact hs.votedFor
  have dec : decodeNode σ e n next = (if vote then {state with votedFor := some src} else state) := by
    cases h : vote <;> simp [next,term,state,decodeNode,num,ev,h,Value.b,decodeOpt]
  exact oneSend next src self _ _ _ enc me dec dm rfl rfl

private theorem vote_dispatch (s : SNode) (self src : Nat) (m : SMsg) (pre : Bool)
    (tag : m[M_TAG]! = .int (if pre then TAG_RPV else TAG_RV))
    : RunAt d (Gen.receive ⟨n⟩ self src s m)
        ((if pre then Gen.handleRequestPreVoteRequest else Gen.handleRequestVoteRequest)
          ⟨n⟩ (observeTerm s m d) src m) := by
  have skip (x : Tm) : andL [.bool false,x] d = .bool false := rfl
  have sy (a b : EM SNode) (st : Eff) : sif (.bool true) a b st d = a st d := rfl
  have sn (a b : EM SNode) (st : Eff) : sif (.bool false) a b st d = b st d := rfl
  intro st; unfold Gen.receive
  cases pre <;> simp only [tag,runAt_read,ite_true,ite_false,Bool.false_eq_true]
  all_goals
    change (sif (andL [.bool false,_] d) (pure s) _ st d) = _
    rw [skip,sn]
    simp only [runAt_read]
  · change sif (.bool false) _ (sif (.bool false) _ (sif (.bool true) _ _)) st d = _; rw [sn,sn,sy]
  · change sif (.bool false) _ (sif (.bool false) _ (sif (.bool false) _ (sif (.bool false) _ (sif (.bool true) _ _)))) st d = _; rw [sn,sn,sn,sn,sy]

/-- A request with a literal vote tag (as produced by `mkMsg`) first applies
    the ordinary message-specific term rule; it does not require a known peer. -/
theorem receive_vote_spec {s : SNode} {m : SMsg} {L self src : Nat} (pre : Bool)
    (hs : NodeEnc I B d σ e n L s) (hm : MsgEnc I B d σ e n L m) (srcN : src < n)
    (tag : m[M_TAG]! = .int (if pre then TAG_RPV else TAG_RV))
    : ∃ bound,
        StepSimulates I B d σ e n bound (Gen.receive ⟨n⟩ self src s m)
          (Model.Node.receive (.record self) self src (decodeNode σ e n s)
            (decodeMessage σ e n m)) := by
  let state := decodeNode σ e n s
  let msg := decodeMessage σ e n m
  let observed := observeTerm s m d
  have ⟨model,enc⟩ := observeTerm_spec hs hm
  have run := vote_dispatch (n := n) (d := d) s self src m pre tag {}
  refine ⟨L,?_⟩
  cases pre with
  | false =>
      have de : msg = .requestVoteRequest (voteRequestView (σ := σ) (e := e) m) := by
        unfold msg decodeMessage; rw [tag]; rfl
      apply (requestVote_spec (self := self) enc hm srcN).congr run
      rw [model,show decodeMessage σ e n m = _ from de]; rfl
  | true =>
      have de : msg = .requestPreVoteRequest (voteRequestView (σ := σ) (e := e) m) := by
        unfold msg decodeMessage; rw [tag]; rfl
      apply (requestPreVote_spec (self := self) (src := src) enc hm).congr run
      rw [model,show decodeMessage σ e n m = _ from de]; rfl

theorem lastCommittableIndex_spec {s : SNode} {L : Nat} (hs : NodeEnc I B d σ e n L s)
    : let m := lastCommittableIndex s d
      m.eval σ e = .int (Model.Node.lastCommittableIndex (decodeNode σ e n s))
      ∧ TmWF I B d m .int := by
  have ⟨index,wf⟩ := maxCommittableIndex_spec hs.log
  have cap := enc_max (hs.integers s.ci (by simp)) (b := maxCommittableIndex s.log d) ⟨wf,by rw [index]; trivial⟩
  refine ⟨?_,cap.wf⟩
  change (maxT s.ci (maxCommittableIndex s.log d) d).eval σ e = _
  rw [value_int cap.sorted,eval_max,index,actual_nat (hs.integers s.ci (by simp)).sorted hs.naturals.2]
  change Value.int (max ((decodeNode σ e n s).commitIndex : Int) (Model.Node.maxCommittableIndex (decodeLog σ e n s.log))) =
    Value.int (max (decodeNode σ e n s).commitIndex (Model.Node.maxCommittableIndex (decodeLog σ e n s.log)) : Nat)
  congr 1; omega

theorem primaryState_spec {s : SNode} {L : Nat} (hs : NodeEnc I B d σ e n L s)
    : let next := primaryState ⟨n⟩ s d
      NodeStateEqOn n (decodeNode σ e n next)
        (Model.Node.primaryState (decodeNode σ e n s))
      ∧ NodeEnc I B d σ e n L next := by
  let state := decodeNode σ e n s
  let k := lastCommittableIndex s d
  let c := lt (.int 0) s.ci d
  let l : SList := Merge.merge c (s.log.take k d) s.log d
  have ⟨kv,kw⟩ := lastCommittableIndex_spec hs
  have ⟨cut,list⟩ := take_spec hs.log ⟨kw,by rw [kv]; trivial⟩ (congrArg Value.i kv)
  have cw : TmWF I B d c .bool := wf_lt TmWF.int (hs.wf.ints _ (by simp))
  have ci : s.ci.eval σ e = .int state.commitIndex := actual_nat (hs.integers s.ci (by simp)).sorted hs.naturals.2
  have cv : c.eval σ e = .bool (decide (0 < state.commitIndex)) := by simp [c,ci]
  have log : LogEnc I B d σ e n l := mergeLog_enc cw cut hs.log
  have de : decodeLog σ e n l = (Model.Node.primaryState state).log := by
    rw [show decodeLog σ e n l = _ from decode_mergeLog σ e d n c _ _ (cut.wf.width.trans hs.log.wf.width.symm),cv,list]
    simp only [Value.b,decide_eq_true_eq,Model.Node.primaryState,state,decodeNode]
  have bound : num σ e l.len ≤ L := by
    rw [log_length log,de]
    have old := hs.indices.1; rw [log_length hs.log] at old
    simp only [Model.Node.primaryState]; split <;> first | exact old | simp [state,decodeNode]; omega
  have zeroVec : VecEnc I B d σ e n .int (Array.replicate n (.int 0)) := by
    refine ⟨by simp,?_⟩; intro t ht; obtain ⟨_,rfl⟩ := Array.mem_replicate.mp ht; exact enc_int _
  have lenVec : VecEnc I B d σ e n .int (Array.replicate n l.len) := by
    refine ⟨by simp,?_⟩; intro t ht; obtain ⟨_,rfl⟩ := Array.mem_replicate.mp ht; exact ⟨log.wf.len,log.length.1⟩
  let result := {s with role := .int ROLE_PRIMARY, log := l, pk := .bool true, sent := Array.replicate n l.len, mi := Array.replicate n (.int 0)}
  have run : primaryState ⟨n⟩ s d = result := rfl
  dsimp only []; rw [run]; constructor
  · unfold NodeStateEqOn
    change {state with
      role := .primary, log := decodeLog σ e n l, primaryKnown := true
      sentIndex := fun j => if j<n then decodePeer (evalFields σ e (Array.replicate n l.len)) j else 0
      matchIndex := fun j => if j<n then decodePeer (evalFields σ e (Array.replicate n (.int 0))) j else 0} =
      {state with
        role := .primary, log := (Model.Node.primaryState state).log, primaryKnown := true
        sentIndex := fun j => if j<n then (Model.Node.primaryState state).log.length else 0
        matchIndex := fun j => if j<n then 0 else 0}
    rw [← de]; congr 1 <;> funext j <;> by_cases hj : j<n <;> simp [hj,decodePeer,evalFields,decodeLog_length,num]
  · refine ⟨log,?_,?_,?_,hs.votes,by change (0:Int) ≤ 4 ∧ 4 ≤ 4; decide,hs.naturals,hs.votedFor,hs.retired,⟨bound,hs.indices.2⟩,?_,?_⟩
    · intro t h; simp only [result,List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl|rfl|rfl|rfl|rfl <;> first | exact enc_int _ | exact hs.integers _ (by simp)
    · intro t h; simp only [result,List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl|rfl <;> first | exact enc_bool _ | exact hs.flags _ (by simp)
    · intro ts h; simp only [result,List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl|rfl
      · exact ⟨lenVec,fun t ht => (Array.mem_replicate.mp ht).2 ▸ log.length.2⟩
      · exact ⟨zeroVec,fun t ht => (Array.mem_replicate.mp ht).2 ▸ Int.le_refl _⟩
    · intro t ht; obtain ⟨_,rfl⟩ := Array.mem_replicate.mp ht; omega
    · intro t ht; obtain ⟨_,rfl⟩ := Array.mem_replicate.mp ht; exact Int.natCast_nonneg _

/-! ## Origin of the next node log -/

namespace Origin

private abbrev At (σ e : Assignment) (k : Int) (s : SNode) := num σ e s.log.off = k

private structure Returns {α : Type} (d : Nat) (P : α → Prop) (m : EM α) : Prop where
  run : ∀ st, P (m st d).1

private theorem Returns.pure {α : Type} {P x} (h : P x) : Returns (α := α) d P (pure x) :=
  ⟨fun _ => h⟩

private theorem Returns.bind {α β : Type} {P Q} {m : EM α} {f : α → EM β}
    (hm : Returns d P m) (hk : ∀ x, P x → Returns d Q (f x))
    : Returns d Q (m >>= f) := by
  constructor; intro st; rw [em_bind]; exact (hk _ (hm.run st)).run _

private theorem ignoreResult {α β : Type} {Q} {m : EM α} {f : α → EM β}
    (h : ∀ x, Returns d Q (f x))
    : Returns d Q (m >>= f) := by
  constructor; intro st; rw [em_bind]; exact (h _).run _

private theorem liftResult {α β : Type} {P} {a : GM α} {f : α → EM β}
    (h : Returns d P (f (a d)))
    : Returns d P ((liftM a : EM α) >>= f) :=
  ⟨h.run⟩

private theorem mergeAt {k : Int} {a b : SNode} (c : Tm) (ha : At σ e k a)
    (hb : At σ e k b)
    : At σ e k (Merge.merge c a b d) := by
  change ((iteT c a.log.off b.log.off d).eval σ e).i = k; rw [eval_ite]; split <;> assumption

private theorem branch {k : Int} {a b : EM SNode} {c : Tm}
    (ha : Returns d (At σ e k) a) (hb : Returns d (At σ e k) b)
    : Returns d (At σ e k) (sif c a b) := by
  constructor; intro eff; rw [sif_cases]; split
  · exact ha.run _
  · exact hb.run _
  · exact mergeAt c (ha.run _) (hb.run _)

private theorem appendOff (a b : SList) : (a.append b d).off = a.off := by
  have small (m : Nat) : (appendSmall a b m d).off = a.off := by
    induction m with
    | zero => rfl
    | succ k ih =>
        simp only [appendSmall,List.range_succ,List.foldl_append,List.foldl_cons,List.foldl_nil]; exact ih
  rw [append_cases]; split <;> first | rfl | split <;> first | rfl | exact small _

private theorem primaryStart {s : SNode} {k} (h : At σ e k s)
    : At σ e k (primaryState ⟨n⟩ s d) := by
  change ((iteT _ (s.log.take _ d).off s.log.off d).eval σ e).i = k
  rw [eval_ite]; split <;> exact h

private theorem updateOrigin {s : SNode} {k} (h : At σ e k s) (t : Tm)
    : At σ e k (updateTerm s t d) :=
  mergeAt _ (a := becomeAwareOfNewTerm s t d) h h

private theorem observeOrigin {s : SNode} {k} (h : At σ e k s) (m : SMsg)
    : At σ e k (observeTerm s m d) := by
  have u := updateOrigin (d := d) h m[M_TERM]!
  exact mergeAt _ h (mergeAt _ (mergeAt _ u h) u)

private theorem fromPrimary {s : SNode} {k} (h : At σ e k s) (self : Nat) (m : SMsg)
    : At σ e k (handleAppendEntiresFromPrimary ⟨n⟩ self s m d).1 := by
  change num σ e (s.log.append _ d).off = k; rw [appendOff]; exact h

private theorem forList {α β : Type} {P : β → Prop} (xs : List α) (init : β) (hp : P init)
    (f : α → β → EM (ForInStep β))
    (step
      : ∀ j ∈ xs,
          ∀ b,
            P b
            → Returns d
                (fun x =>
                  match x with
                  | .yield v | .done v => P v)
                (f j b))
    : Returns d P (forIn xs init f) := by
  induction xs generalizing init with
  | nil => exact .pure hp
  | cons x xs ih =>
      rw [List.forIn_cons]; apply (step x List.mem_cons_self init hp).bind
      intro r ok; cases r with
      | done => exact .pure ok
      | yield v => exact ih v ok (fun j hj => step j (List.mem_cons_of_mem _ hj))

private theorem advance {s : SNode} {k} (h : At σ e k s) (self : Nat)
    : Returns d (At σ e k) (advanceCommit ⟨n⟩ s self) := by
  constructor; intro st; rw [advance_run s self n d]; unfold advanceStatic
  apply Returns.run (m := sif _ _ _) _ st
  apply branch (.pure h); exact ignoreResult (fun _ => Returns.pure h)

private theorem primary {s : SNode} {k} (h : At σ e k s) (self : Nat)
    : Returns d (At σ e k) (becomePrimary ⟨n⟩ self s) := by
  unfold becomePrimary; apply liftResult
  apply (advance (primaryStart h) self).bind; intro next hn
  apply ignoreResult; intro _; apply ignoreResult; intro _; exact .pure hn

local macro "skip_read" : tactic => `(tactic| (apply ignoreResult; intro _))

private theorem elect {s : SNode} {k} (h : At σ e k s) (self : Nat)
    : Returns d (At σ e k) (electIfQuorum ⟨n⟩ self s) := by
  unfold electIfQuorum
  (iterate 6 skip_read); exact branch (primary h self) (.pure h)

private theorem candidate {s : SNode} {k} (h : At σ e k s) (self : Nat)
    : Returns d (At σ e k) (becomeCandidate ⟨n⟩ s self) := by
  unfold becomeCandidate; skip_read
  apply Returns.bind (P := At σ e k)
  · apply elect; exact h
  intro next hn; (iterate 2 skip_read); exact .pure hn

private theorem preCandidate {s : SNode} {k} (h : At σ e k s) (self : Nat)
    : Returns d (At σ e k) (becomePreVoteCandidate ⟨n⟩ s self) := by
  unfold becomePreVoteCandidate; (iterate 2 skip_read); apply branch (candidate (s := {s with role := _,pk := _,pv := _}) h self)
  (iterate 2 skip_read); exact .pure h

private theorem appendOne {s : SNode} {k} (h : At σ e k s) (self : Nat)
    (x : Model.Node.EntryContent)
    : Returns d (At σ e k) (appendEntry ⟨n⟩ self s x) := by
  unfold appendEntry; dsimp only
  by_cases sig : x.isSignature = true <;> simp only [sig,Bool.false_eq_true,ite_true,ite_false]
  all_goals try (iterate 2 skip_read)
  all_goals by_cases retired : x.metadata.retirementConfirmations.Nonempty <;> simp only [retired,ite_true,ite_false]
  all_goals try (iterate 5 skip_read)
  all_goals cases cfg : x.metadata.configuration
  all_goals first
    | apply liftResult; exact .pure h
    | (iterate 13 skip_read); apply liftResult; exact .pure h

private theorem sendEntriesOrigin {s : SNode} {k} (h : At σ e k s) (self dst : Nat)
    (last : Tm)
    : Returns d (At σ e k) (sendEntries ⟨n⟩ self s dst last) := by
  unfold sendEntries; split
  · skip_read; exact .pure h
  · repeat' first | exact Returns.pure h | skip_read

private theorem batch {s : SNode} {k} (h : At σ e k s) (self : Nat)
    (xs : List Model.Node.AppendEntryInput)
    : Returns d (At σ e k) (appendBatch ⟨n⟩ self s xs) := by
  unfold appendBatch; (iterate 5 skip_read)
  apply Returns.bind (P := At σ e k)
  · apply forList xs s h; intro x _ v hv
    apply (appendOne hv self x.content).bind; intro mid hm
    apply Returns.bind (P := At σ e k)
    · apply forList x.flushes mid hm; rintro ⟨dst,last⟩ _ v hv
      apply (sendEntriesOrigin hv self dst (.int last)).bind; intro next hn; exact .pure hn
    · intro next hn; exact .pure hn
  · intro next hn; exact advance hn self

private theorem aeRequest {s : SNode} {k} (h : At σ e k s) (self src : Nat) (m : SMsg)
    : Returns d (At σ e k) (handleAppendEntriesRequest ⟨n⟩ self src s m) := by
  unfold handleAppendEntriesRequest; (iterate 5 skip_read); apply liftResult; apply liftResult
  have core (c : Tm) : At σ e k (Merge.merge c (becomeAwareOfNewTerm s m[M_TERM]! d : SNode) s d) :=
    mergeAt c (a := becomeAwareOfNewTerm s m[M_TERM]! d) h h
  (iterate 4 skip_read); apply branch
  · (iterate 6 skip_read); exact .pure (core _)
  · dsimp only; (iterate 5 skip_read); apply branch
    · apply Returns.pure; exact core _
    skip_read; apply liftResult; apply liftResult; apply liftResult
    apply ignoreResult; intro _; apply Returns.pure
    apply fromPrimary
    apply mergeAt _ <;> exact core _

private theorem aeReply {s : SNode} {k} (h : At σ e k s) (self src : Nat) (m : SMsg)
    : Returns d (At σ e k) (handleAppendEntriesResponse ⟨n⟩ self s src m) := by
  unfold handleAppendEntriesResponse; (iterate 2 skip_read); apply branch (.pure h); apply branch
  · (iterate 2 skip_read); apply branch _ (.pure h); apply advance; exact h
  · (iterate 3 skip_read); exact .pure h

private theorem rx (s : SNode) (self src : Nat) (m : SMsg)
    : Returns d (At σ e (num σ e s.log.off)) (receive ⟨n⟩ self src s m) := by
  unfold receive; (iterate 7 skip_read); apply branch (.pure rfl); apply liftResult
  have seen := observeOrigin (σ := σ) (e := e) (d := d) (s := s) rfl m
  (iterate 6 skip_read)
  apply branch (aeRequest seen self src m); apply branch (aeReply seen self src m)
  apply branch
  · unfold handleRequestVoteRequest; (iterate 10 skip_read); exact .pure seen
  apply branch
  · unfold handleRequestVoteResponse; (iterate 3 skip_read); apply branch _ (.pure seen); apply elect; exact seen
  apply branch
  · unfold handleRequestPreVoteRequest; (iterate 5 skip_read); exact .pure seen
  apply branch
  · unfold handleRequestPreVoteResponse; (iterate 3 skip_read); apply branch _ (.pure seen)
    (iterate 2 skip_read); apply branch
    · apply candidate; exact seen
    · apply Returns.pure; exact seen
  · unfold handleProposeRequestVoteRequest; (iterate 3 skip_read); exact branch (candidate seen self) (.pure seen)

end Origin

theorem receive_log_origin (c : Ctx) (st : SNode) (self src : Nat) (m : SMsg) (eff : Eff)
    : num σ e (Gen.receive c self src st m eff d).1.log.off = num σ e st.log.off :=
  (Origin.rx (n := c.n) st self src m).run eff

theorem act_log_origin (c : Ctx) (st : SNode) (self : Nat) (i : Model.Node.Input)
    (eff : Eff) (hz : num σ e st.log.off = 0)
    : num σ e (Gen.act c self st i eff d).1.log.off = 0 := by
  cases i with
  | append xs => exact (Origin.batch (n := c.n) hz self xs).run eff
  | sendEntries dst last =>
      exact (Origin.sendEntriesOrigin (n := c.n) hz self dst (.int last)).run eff
  | nominateSuccessor =>
      rw [show Gen.act c self st .nominateSuccessor eff d = _ from run_nominate (st := st) (n := c.n) _ _ _ eff]; exact hz
  | initAsBackup xs =>
      change num σ e (literalLog c xs d).off = 0; rw [literal_offset]; rfl
  | timeout kind =>
      cases kind with
      | checkQuorum => exact hz
      | election =>
          have h : Origin.Returns d (Origin.At σ e 0) (startElection c st self) := by
            unfold startElection; apply Origin.ignoreResult; intro _; apply Origin.ignoreResult; intro _; exact Origin.preCandidate hz self
          exact h.run eff

/-! ## Composing the guard, send trace, and result simulations -/

namespace Simulation

private abbrev Outputs := CCF.Outputs Nat Model.Node.Message Model.Node.Notification
private abbrev MsgSorts (n : Nat) := msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr

private abbrev WellNode (I B : SortEnv) (d : Nat) (σ e : Assignment) (n : Nat)
    (s : SNode) :=
  ∃ L, NodeEnc I B d σ e n L s

private abbrev WellMsg (I B : SortEnv) (d : Nat) (σ e : Assignment) (n : Nat)
    (m : SMsg) :=
  ∃ L, MsgEnc I B d σ e n L m

private structure WellEff (I B : SortEnv) (d : Nat) (σ e : Assignment) (n : Nat)
    (st : Eff)
    : Prop where
  wf : EffWF I B d (MsgSorts n) st
  packets : Coordinates.AllSends (WellMsg I B d σ e n) st
  pcBool : (st.pc.eval σ e).hasSort .bool
  okBool : (st.ok.eval σ e).hasSort .bool

private abbrev delivery (out : Outputs) :=
  out.outgoing.map (fun env => (env.target,env.payload))

private abbrev trace (σ e : Assignment) (n : Nat) (eff : Eff) :=
  decodeSends σ e n eff.sends

private abbrev Same (σ e : Assignment) (n : Nat) (s : SNode)
    (state : Model.Node.NodeState) :=
  NodeStateEqOn n (decodeNode σ e n s) state

private def Agrees {α β : Type} (σ e : Assignment) (n : Nat) (a : α) (st : Eff)
    (r : α → β → Prop)
    : Option (β × Outputs) → Prop
  | none => (st.ok.eval σ e).b = false
  | some (b,out) => (st.ok.eval σ e).b = true ∧ r a b ∧ trace σ e n st = delivery out

/-- Inactive paths cannot enable a step or emit a visible packet. Safety does
    not depend on path selection, so continuations also typecheck after failure. -/
private structure Sim {α β : Type} (I B : SortEnv) (d : Nat) (σ e : Assignment) (n : Nat)
    (P : α → Prop) (R : α → β → Prop) (a : EM α) (m : Model.Node.NodeEffect β)
    : Prop where
  safe : ∀ st, WellEff I B d σ e n st → P (a st d).1 ∧ WellEff I B d σ e n (a st d).2
  pc
    : ∀ st (p : Bool),
        WellEff I B d σ e n st
        → st.pc.eval σ e = .bool p
        → (a st d).2.pc.eval σ e = .bool p
  off
    : ∀ st,
        WellEff I B d σ e n st
        → st.pc.eval σ e = .bool false
        → ((a st d).2.ok.eval σ e).b = (st.ok.eval σ e).b
          ∧ trace σ e n (a st d).2 = trace σ e n st
  failed
    : ∀ st,
        WellEff I B d σ e n st
        → (st.ok.eval σ e).b = false
        → ((a st d).2.ok.eval σ e).b = false
  live
    : ∀ st out,
        WellEff I B d σ e n st
        → st.pc.eval σ e = .bool true
        → (st.ok.eval σ e).b = true
        → trace σ e n st = delivery out
        → Agrees σ e n (a st d).1 (a st d).2 R (m out)

private abbrev NodeSim (I B : SortEnv) (d : Nat) (σ e : Assignment) (n : Nat) :=
  Sim I B d σ e n (WellNode I B d σ e n) (Same σ e n)

private theorem Sim.ret {α β : Type} {P R} {x : α} {y : β} (p : P x) (r : R x y)
    : Sim I B d σ e n P R (pure x) (pure y) :=
  ⟨
    fun _ h => ⟨p,h⟩,
    fun _ _ _ h => h,
    fun _ _ _ => ⟨rfl,rfl⟩,
    fun _ _ h => h,
    fun _ _ _ _ h t => ⟨h,r,t⟩
  ⟩

private theorem Sim.bind {α β γ δ : Type} {P Q R T} {a : EM α}
    {m : Model.Node.NodeEffect β} {f : α → EM γ} {g : β → Model.Node.NodeEffect δ}
    (ha : Sim I B d σ e n P R a m) (total : ∀ x, P x → ∃ y, R x y)
    (step : ∀ x y, R x y → P x → Sim I B d σ e n Q T (f x) (g y))
    : Sim I B d σ e n Q T (a >>= f) (m >>= g) := by
  constructor
  · intro st h; rw [em_bind]; have ⟨p,safe⟩ := ha.safe st h
    obtain ⟨y,r⟩ := total _ p; exact (step _ y r p).safe _ safe
  · intro st flag h hp; rw [em_bind]; have ⟨p,safe⟩ := ha.safe st h; obtain ⟨y,r⟩ := total _ p
    exact (step _ y r p).pc _ flag safe (ha.pc _ _ h hp)
  · intro st h hp; rw [em_bind]; have ⟨p,safe⟩ := ha.safe st h; obtain ⟨y,r⟩ := total _ p
    have ⟨o,t⟩ := ha.off st h hp
    have ⟨o',t'⟩ := (step _ y r p).off _ safe (ha.pc _ _ h hp); exact ⟨o'.trans o,t'.trans t⟩
  · intro st h ht; rw [em_bind]; have ⟨p,safe⟩ := ha.safe st h; obtain ⟨y,r⟩ := total _ p
    exact (step _ y r p).failed _ safe (ha.failed _ h ht)
  · intro st out h hp ho tr; rw [em_bind]
    obtain ⟨p,safe⟩ := ha.safe st h
    have hit := ha.live st out h hp ho tr
    change Agrees _ _ _ _ _ _ ((m out).bind (fun ⟨y,out'⟩ => g y out'))
    cases hm : m out with
    | none =>
        rw [hm] at hit; obtain ⟨y,r⟩ := total _ p; exact (step _ y r p).failed _ safe hit
    | some res =>
        rcases res with ⟨y,out'⟩
        rw [hm] at hit; obtain ⟨ok,r,t⟩ := hit
        exact (step _ y r p).live _ out' safe (ha.pc _ _ h hp) ok t

private theorem WellEff.withPC {st : Eff} {pc : Tm} (h : WellEff I B d σ e n st)
    (c : TermEnc I B d σ e .bool pc)
    : WellEff I B d σ e n {st with pc} :=
  ⟨h.wf.setPC c.wf,h.packets,c.sorted,h.okBool⟩

private theorem branchSim {α β : Type} [Merge α] {P R} {a b : EM α}
    {x y : Model.Node.NodeEffect β} (ha : Sim I B d σ e n P R a x)
    (hb : Sim I B d σ e n P R b y) {c : Tm} {bit : Bool} (cw : TmWF I B d c .bool)
    (cv : c.eval σ e = .bool bit) (merge : ∀ u v, P u → P v → P (Merge.merge c u v d))
    (sel
      : ∀ u v,
          P u → P v → ∀ t, (if bit then R u t else R v t) → R (Merge.merge c u v d) t)
    : Sim I B d σ e n P R (sif c a b) (if bit then x else y) := by
  let tPC (st : Eff) := {st with pc := andL [st.pc,c] d}
  let yRun (st : Eff) := a (tPC st) d
  let fPC (st : Eff) := {(yRun st).2 with pc := andL [st.pc,notT c d] d}
  let nRun (st : Eff) := b (fPC st) d
  have yc (st : Eff) (p : Bool) (hp : st.pc.eval σ e = .bool p) :
      (tPC st).pc.eval σ e = .bool (p && bit) := eval_two_and σ e d hp cv
  have nc (st : Eff) (p : Bool) (hp : st.pc.eval σ e = .bool p) :
      (fPC st).pc.eval σ e = .bool (p && !bit) := eval_two_and σ e d hp (by simp [cv,Value.neg])
  have sy (st : Eff) (h : WellEff I B d σ e n st) : WellEff I B d σ e n (tPC st) := by
    apply h.withPC; exact ⟨wf_two_and h.wf.pc cw,by rw [show (andL _ d).eval σ e = _ from yc st _ (value_bool h.pcBool)]; trivial⟩
  have sn (st : Eff) (h : WellEff I B d σ e n st) : WellEff I B d σ e n (fPC st) := by
    apply (ha.safe _ (sy st h)).2.withPC
    exact ⟨wf_two_and h.wf.pc (wf_not cw),by rw [show (andL _ d).eval σ e = _ from nc st _ (value_bool h.pcBool)]; trivial⟩
  have wc (st : Eff) (h : WellEff I B d σ e n st) : WellEff I B d σ e n {(nRun st).2 with pc := st.pc} :=
    (hb.safe _ (sn st h)).2.withPC ⟨h.wf.pc,h.pcBool⟩
  have core (st : Eff) : bothBranches c a b st d =
    (Merge.merge c (yRun st).1 (nRun st).1 d,{(nRun st).2 with pc := st.pc}) := rfl
  have yes (h : c = .bool true) : bit = true := Value.bool.inj ((cv.symm.trans (h ▸ rfl)))
  have no (h : c = .bool false) : bit = false := Value.bool.inj ((cv.symm.trans (h ▸ rfl)))
  constructor
  · intro st h; rw [sif_cases]; split
    · exact ha.safe _ h
    · exact hb.safe _ h
    · rw [core]; exact ⟨merge _ _ (ha.safe _ (sy st h)).1 (hb.safe _ (sn st h)).1,wc st h⟩
  · intro st p h hp; rw [sif_cases]; split
    · exact ha.pc _ _ h hp
    · exact hb.pc _ _ h hp
    · exact hp
  · intro st h hp; rw [sif_cases]; split
    · exact ha.off _ h hp
    · exact hb.off _ h hp
    · have ⟨h₁,v₁⟩ := ha.off _ (sy st h) (yc st false hp)
      have ⟨h₂,v₂⟩ := hb.off _ (sn st h) (nc st false hp)
      exact ⟨h₂.trans h₁,v₂.trans v₁⟩
  · intro st h hx; rw [sif_cases]; split
    · exact ha.failed _ h hx
    · exact hb.failed _ h hx
    · exact hb.failed _ (sn st h) (ha.failed _ (sy st h) hx)
  · intro st out h hp ho tr; rw [sif_cases]; split
    · rw [yes rfl]; exact ha.live _ _ h hp ho tr
    · rw [no rfl]; exact hb.live _ _ h hp ho tr
    · rw [core]
      have pu := (ha.safe _ (sy st h)).1
      have pv := (hb.safe _ (sn st h)).1
      cases ht : bit with
      | true =>
          have yr := ha.live _ out (sy st h) (by simpa [ht] using yc st true hp) ho tr
          have ⟨nr,nt⟩ := hb.off _ (sn st h) (by simpa [ht] using nc st true hp)
          change Agrees _ _ _ _ _ _ (x out)
          cases run : x out with
          | none => rw [run] at yr; exact nr.trans yr
          | some res =>
              rcases res with ⟨v,out'⟩; rw [run] at yr
              exact ⟨
                nr.trans yr.1,
                sel _ _ pu pv _ (by simpa only [ht,ite_true] using yr.2.1),
                nt.trans yr.2.2
              ⟩
      | false =>
          have ⟨yr,yt⟩ := ha.off _ (sy st h) (by simpa [ht] using yc st true hp)
          have nr :=
            hb.live _ out (sn st h) (by simpa [ht] using nc st true hp) (yr.trans ho)
              (yt.trans tr)
          change Agrees _ _ _ _ _ _ (y out)
          cases run : y out with
          | none => rw [run] at nr; exact nr
          | some res =>
              rcases res with ⟨v,out'⟩; rw [run] at nr
              exact ⟨
                nr.1,
                sel _ _ pu pv _
                  (by simpa only [ht,Bool.false_eq_true,ite_false] using nr.2.1),
                nr.2.2
              ⟩

private theorem nodeBranch {a b : EM SNode}
    {x y : Model.Node.NodeEffect Model.Node.NodeState} (hx : NodeSim I B d σ e n a x)
    (hy : NodeSim I B d σ e n b y) {c : Tm} {p : Bool} (wc : TmWF I B d c .bool)
    (val : c.eval σ e = .bool p)
    : NodeSim I B d σ e n (sif c a b) (if p then x else y) := by
  apply branchSim hx hy wc val
  · rintro a b ⟨ka,ha⟩ ⟨kb,hb⟩
    exact ⟨max ka kb,mergeNode_enc wc (NodeEnc.widen ha (Nat.le_max_left ..)) (NodeEnc.widen hb (Nat.le_max_right ..))⟩
  · rintro a b ⟨_,ha⟩ ⟨_,hb⟩ st h
    unfold Same; rw [decode_mergeNode σ e d n _ _ _ (NodeEnc.widths σ e ha hb),val]; cases p <;> exact h

private theorem Sim.congr {α β : Type} {P R} {a a' : EM α}
    {b b' : Model.Node.NodeEffect β} (h : Sim I B d σ e n P R a b) (sy : RunAt d a' a)
    (co : b' = b)
    : Sim I B d σ e n P R a' b' := by
  subst b'; constructor
  · intro st hw; rw [sy]; exact h.safe _ hw
  · intro st p hw hp; rw [sy]; exact h.pc _ _ hw hp
  · intro st hw hp; rw [sy]; exact h.off _ hw hp
  · intro st hw hp; rw [sy]; exact h.failed _ hw hp
  · intro st out hw hp ho ht; rw [sy]; exact h.live _ _ hw hp ho ht

private theorem NodeSim.finish {a b} (h : NodeSim I B d σ e n a b)
    : ∃ bound, StepSimulates I B d σ e n bound a b := by
  have init : WellEff I B d σ e n {} := ⟨⟨.bool,.bool,by simp⟩,by simp [Coordinates.AllSends],trivial,trivial⟩
  have ⟨⟨k,hn⟩,he⟩ := h.safe {} init
  have all (xs : List (Tm × Nat × SMsg)) (ok : ∀ p ∈ xs, WellMsg I B d σ e n p.2.2) :
      ∃ bound ≥ k, ∀ p ∈ xs, MsgEnc I B d σ e n bound p.2.2 := by
    induction xs with
    | nil => exact ⟨k,Nat.le_refl _,by simp⟩
    | cons x xs ih =>
        obtain ⟨v,hv⟩ := ok x List.mem_cons_self
        obtain ⟨w,hk,hw⟩ := ih (fun p hp => ok p (List.mem_cons_of_mem _ hp))
        refine ⟨max v w,Nat.le_trans hk (Nat.le_max_right ..),?_⟩
        intro p hp; rcases List.mem_cons.mp hp with rfl | p'; exact MsgEnc.widen hv (Nat.le_max_left ..); exact MsgEnc.widen (hw _ p') (Nat.le_max_right ..)
  obtain ⟨bound,hk,msgs⟩ := all (a {} d).2.sends.toList (by rintro ⟨pc,j,m⟩ hm; exact he.packets pc j m (Array.mem_toList_iff.mp hm))
  have live := h.live {} {} init rfl rfl rfl
  refine ⟨
    bound,
    ⟨
      ?_,?_,
      NodeEnc.widen hn hk,
      he.wf,
      fun pc j m hm => msgs (pc,j,m) (Array.mem_toList_iff.mpr hm)
    ⟩
  ⟩
  · cases hr : b {} with
    | none => rw [hr] at live; exact live
    | some res => rcases res with ⟨s,o⟩; rw [hr] at live; exact live.1
  · intro s o hr; rw [hr] at live; exact live.2

private abbrev UnitSim (I B : SortEnv) (d : Nat) (σ e : Assignment) (n : Nat) :=
  Sim (α := Unit) (β := Unit) I B d σ e n (fun _ => True) Eq

private theorem guardSim {c : Tm} (p : Prop) [Decidable p] (wc : TmWF I B d c .bool)
    (cv : c.eval σ e = .bool (decide p))
    : UnitSim I B d σ e n (guardE c) (guard p) := by
  have flag (st : Eff) (h : WellEff I B d σ e n st) := (eval_guardE σ e d n cv st _ _ (value_bool h.pcBool) (value_bool h.okBool)).2.2.1
  constructor
  · intro st h; refine ⟨trivial,(wf_guardE wc st h.wf).2,h.packets,h.pcBool,?_⟩
    rw [flag st h]; trivial
  · intro st p _ hp; exact hp
  · intro st h hp; rw [flag st h,hp]; exact ⟨by simp [Value.b],rfl⟩
  · intro st h ho; rw [flag st h,ho]; rfl
  · intro st out h hp ho tr; unfold guard
    by_cases ok : p
    · rw [ite_eq_left ok]; refine ⟨?_,rfl,tr⟩; rw [flag st h,hp,ho]; simp [ok,Value.b]
    · rw [ite_eq_right ok]; change ((guardE c st d).2.ok.eval σ e).b = false; rw [flag st h,hp,ho]; simp [ok,Value.b]

private theorem sendSim {m : SMsg} {L : Nat} (hm : MsgEnc I B d σ e n L m)
    (self dst : Nat) {msg} (he : decodeMessage σ e n m = msg)
    : UnitSim I B d σ e n (sendE m dst)
        ((CCF.Capabilities.record self : Model.Node.Caps).send msg dst) := by
  constructor
  · intro st h; refine ⟨trivial,(wf_sendE hm.wf dst st h.wf).2,(Coordinates.post_send (Q := WellMsg I B d σ e n) ⟨L,hm⟩ dst st h.packets).2,h.pcBool,h.okBool⟩
  · intro st p _ hp; exact hp
  · intro st h hp; refine ⟨rfl,?_⟩
    have t := (eval_sendE σ e d n m dst st false _ hp (value_bool h.okBool)).2.2.2; simpa using t
  · intro st _ ho; exact ho
  · intro st out h hp ho tr; refine ⟨ho,rfl,?_⟩
    have t := (eval_sendE σ e d n m dst st true _ hp (value_bool h.okBool)).2.2.2
    change trace σ e n (sendE m dst st d).2 = delivery {out with outgoing := out.outgoing ++ [⟨self,dst,msg⟩]}
    simp only [trace] at tr ⊢
    simp only [t,he,tr,delivery,List.map_append,List.map_cons,List.map_nil,ite_true]

private theorem unitSeq {α β : Type} {P R} {a : EM Unit} {m : Model.Node.NodeEffect Unit}
    {f : Unit → EM α} {g : Unit → Model.Node.NodeEffect β} (ha : UnitSim I B d σ e n a m)
    (hb : Sim I B d σ e n P R (f ()) (g ()))
    : Sim I B d σ e n P R (a >>= f) (m >>= g) :=
  ha.bind (fun x _ => ⟨x,rfl⟩) (fun _ _ _ _ => hb)

private theorem nodeReturn {s : SNode} {L : Nat} (hs : NodeEnc I B d σ e n L s)
    {t : Model.Node.NodeState} (eq : Same σ e n s t)
    : NodeSim I B d σ e n (pure s) (pure t) :=
  Sim.ret ⟨L,hs⟩ eq

private theorem nodeRelated {a b b'} (h : NodeSim I B d σ e n a b)
    (eq : Concrete.EffectsAgree (NodeStateEqOn n) b b')
    : NodeSim I B d σ e n a b' := by
  refine { h with live := ?_ }
  intro st out hw hp ho ht
  have r := h.live st out hw hp ho ht
  have same := eq out
  cases l : b out with
  | none => rw [l] at r same; cases rb : b' out <;> first | exact r | simp [rb] at same
  | some v =>
      rcases v with ⟨x,ox⟩; rw [l] at r same
      cases rb : b' out with
      | none => simp [rb] at same
      | some v =>
          rcases v with ⟨y,oy⟩; rw [rb] at same
          exact ⟨r.1,NodeStateEqOn.trans r.2.1 same.1,same.2 ▸ r.2.2⟩

private theorem congrOfRelated {a b} (h : Same σ e n a b)
    : Concrete.Related n (decodeNode σ e n a) b :=
  Concrete.related_of_eqOn h (decodeLog_within _)

private theorem agreeWeak {x y : Model.Node.NodeEffect Model.Node.NodeState}
    (h : Concrete.EffectsAgree (Concrete.Related n) x y)
    : Concrete.EffectsAgree (NodeStateEqOn n) x y := by
  intro out; specialize h out
  cases ha : x out <;> cases hb : y out <;> simp only [ha,hb] at h ⊢ <;> try exact h
  exact ⟨h.1.eqOn,h.2⟩

private theorem nodeSeq {a m} {f : SNode → EM SNode}
    {g : Model.Node.NodeState → Model.Node.NodeEffect Model.Node.NodeState}
    (h : NodeSim I B d σ e n a m)
    (step
      : ∀ s L,
          NodeEnc I B d σ e n L s → NodeSim I B d σ e n (f s) (g (decodeNode σ e n s)))
    (related
      : ∀ s t,
          Concrete.Related n s t → Concrete.EffectsAgree (Concrete.Related n) (g s) (g t))
    : NodeSim I B d σ e n (a >>= f) (m >>= g) := by
  apply h.bind (fun s _ => ⟨decodeNode σ e n s,NodeStateEqOn.refl ..⟩)
  rintro s t eq ⟨L,hs⟩; apply nodeRelated (step s L hs)
  have h := related _ _ (congrOfRelated eq)
  intro out; specialize h out
  cases a' : g (decodeNode σ e n s) out <;> cases b' : g t out <;> simp only [a',b'] at h ⊢ <;> try exact h
  exact ⟨h.1.eqOn,h.2⟩

private theorem pointwise {α β : Type} {P R} {a : EM α} {m : Model.Node.NodeEffect β}
    (wf : EffectWF I B d (MsgSorts n) P a)
    (msgs : Coordinates.Post d (WellMsg I B d σ e n) (fun _ => True) a)
    {v : α} {good : Bool} {sends : List (Nat × Model.Node.Message)}
    (sem : EffectSpec σ e d n id a v good sends)
    (co
      : ∀ out,
          match m out with
          | none => good = false
          | some (t,o) => good = true ∧ R v t ∧ delivery o = delivery out ++ sends)
    : Sim I B d σ e n P R a m := by
  have norm (st : Eff) (h : WellEff I B d σ e n st) := sem st _ _ (value_bool h.pcBool) (value_bool h.okBool)
  constructor
  · intro st h; have p := norm st h; refine ⟨(wf st h.wf).1,(wf st h.wf).2,(msgs st h.packets).2,?_,?_⟩
    · rw [p.2.1]; trivial
    · rw [p.2.2.1]; trivial
  · intro st p h hp; exact (sem st p _ hp (value_bool h.okBool)).2.1
  · intro st h hp; have ⟨_,_,ok,s⟩ := sem st false _ hp (value_bool h.okBool); simp only [trace,ok,s]; simp [Value.b]
  · intro st h ho; rw [(norm st h).2.2.1,ho]; rfl
  · intro st out h hp ho tr; obtain ⟨x,_,ok,s⟩ := sem st true true hp (by rw [value_bool h.okBool,ho])
    have c := co out
    cases run : m out with
    | none => rw [run] at c; change ((a st d).2.ok.eval σ e).b = false; rw [ok,c]; rfl
    | some res =>
        rcases res with ⟨y,o⟩; rw [run] at c
        refine ⟨by rw [ok,c.1]; rfl,?_,?_⟩
        · rw [show (a st d).1 = v from x rfl]; exact c.2.1
        · change decodeSends σ e n (a st d).2.sends = _
          rw [s,c.2.2]; exact congrArg (· ++ sends) tr

private def appendOut (a b : Outputs) : Outputs :=
  ⟨a.outgoing ++ b.outgoing,a.notifications ++ b.notifications⟩

private def Framed {α : Type} (m : Model.Node.NodeEffect α) :=
  ∀ out, m out = (m {}).map (fun (v,next) => (v,appendOut out next))

private theorem Framed.pure {α : Type} (x : α) : Framed (pure x) := by
  intro out; change some (x,out) = some (x,appendOut out {}); simp [appendOut]

private theorem Framed.send (id dst : Nat) (m : Model.Node.Message)
    : Framed ((CCF.Capabilities.record id : Model.Node.Caps).send m dst) := by
  intro out; change some ((),{out with outgoing := out.outgoing ++ [⟨id,dst,m⟩]}) =
    some ((),appendOut out {outgoing := [⟨id,dst,m⟩]}); simp [appendOut]

private theorem Framed.guardF (p : Prop) [Decidable p]
    : Framed (guard p : Model.Node.NodeEffect Unit) := by
  unfold guard; split
  · exact .pure ()
  · intro _; rfl

private theorem Framed.bind {α β : Type} {m : Model.Node.NodeEffect α}
    {f : α → Model.Node.NodeEffect β} (hm : Framed m) (hf : ∀ x, Framed (f x))
    : Framed (m >>= f) := by
  intro out
  change ((m out).bind (fun (x,o) => f x o)) = (((m {}).bind (fun (x,o) => f x o)).map _)
  rw [hm out]; cases m {} with
  | none => rfl
  | some pa =>
      rcases pa with ⟨x,mid⟩
      change f x (appendOut out mid) = (f x mid).map _
      rw [hf x (appendOut out mid),hf x mid]; cases f x {} with
      | none => rfl
      | some res => rcases res with ⟨v,o⟩; simp [appendOut,List.append_assoc]

private theorem framedNominate (self : Nat) (st : Model.Node.NodeState)
    (exc : CCF.Finset Nat)
    : Framed (Model.Node.nominateSuccessor (.record self) st self exc) := by
  unfold Model.Node.nominateSuccessor; apply (Framed.guardF _).bind; intro _
  cases Model.Node.findSuccessor st self exc with
  | none => exact .pure st
  | some j => exact (Framed.send self j _).bind (fun _ => .pure st)

private theorem framedAdvance (self : Nat) (st : Model.Node.NodeState)
    : Framed (Model.Node.advanceCommit (.record self) st self) := by
  unfold Model.Node.advanceCommit; dsimp only; split
  · exact .pure _
  · split
    · split
      · exact (framedNominate self _ _).bind (fun _ => .pure _)
      · exact .pure _
    · exact .pure _

private theorem ofCanonical {a : EM SNode}
    {b : Model.Node.NodeEffect Model.Node.NodeState} {L}
    (h : StepSimulates I B d σ e n L a b) (frame : Framed b) {bit : Bool}
    {sent : List (Nat × Model.Node.Message)}
    (sem : EffectSpec σ e d n id a (a {} d).1 bit sent)
    (wf : EffectWF I B d (MsgSorts n) (WellNode I B d σ e n) a)
    (msgs : Coordinates.Post d (WellMsg I B d σ e n) (fun _ => True) a)
    : NodeSim I B d σ e n a b := by
  apply pointwise wf msgs sem
  have init := sem {} true true rfl rfl
  have bv : (b {}).isSome = bit := by rw [← h.guardExact,init.2.2.1]; rfl
  have tv : trace σ e n (a {} d).2 = sent := init.2.2.2
  intro out; rw [frame out]
  cases hr : b {} with
  | none => rw [hr] at bv; exact bv.symm
  | some pa =>
      rcases pa with ⟨st,o⟩; obtain ⟨state,trace'⟩ := h.success st o hr
      rw [hr] at bv
      exact ⟨
        bv.symm,
        state,
        by
          change delivery (appendOut out o) = _; simp only [delivery,appendOut,List.map_append]; rw [← tv]; exact congrArg (delivery out ++ ·) trace'.symm
      ⟩

private theorem nominate (self : Nat) {s : SNode} {xs : SSet} {except : CCF.Finset Nat}
    {L} (hs : NodeEnc I B d σ e n L s) (hid : self < n)
    (hx : SetRep I B d σ e n xs except)
    : NodeSim I B d σ e n (nominateSuccessor ⟨n⟩ s self xs)
        (Model.Node.nominateSuccessor (.record self) (decodeNode σ e n s) self
          except) := by
  let nom := nominateSuccessor ⟨n⟩ s self xs
  have run (eff : Eff) := run_nominate (st := s) (n := n) (d := d) (eqK s.role ROLE_PRIMARY)
    (findSuccessor ⟨n⟩ s self xs) (mkMsg ⟨n⟩ TAG_PROPOSE s.ct []) eff
  obtain ⟨_,me,_⟩ := mkMsg_spec (n := n) (limit := L) [] none (hs.integers s.ct (by simp)) hs.naturals.1
    (by change (0:Int) ≤ 6 ∧ 6 ≤ 6; decide : 0 ≤ TAG_PROPOSE ∧ TAG_PROPOSE ≤ TAG_PROPOSE) (by simp) (by simp)
  have bestW := (findSuccessor_rep hs hid hx).2
  apply ofCanonical (nominateSuccessor_spec hs hid hx) (framedNominate self _ except)
    (nominateSem hs hid hx)
  · intro st hw; rw [show nominateSuccessor ⟨n⟩ s self xs st d = _ from run st]
    exact ⟨⟨L,hs⟩,(wf_swhen bestW.flag (wf_sendAtE me.wf bestW.val n) _ (wf_guardE (wf_eqK (hs.wf.ints s.role (by simp)) _) st hw).2).2⟩
  · exact Coordinates.post_ignore (Coordinates.post_conditionalSendAt (Q := WellMsg I B d σ e n) (n := n) s (eqK s.role ROLE_PRIMARY)
      (findSuccessor ⟨n⟩ s self xs) (mkMsg ⟨n⟩ TAG_PROPOSE s.ct []) ⟨L,me⟩)

private theorem updateModel {α β : Type} {P R} {a : EM α} {b b' : Model.Node.NodeEffect β}
    (h : Sim I B d σ e n P R a b) (eq : ∀ o, b' o = b o)
    : Sim I B d σ e n P R a b' :=
  h.congr (fun _ => rfl) (funext eq)

private theorem modelIf {α β : Type} {P R} {x : EM α} {a b : Model.Node.NodeEffect β}
    (p : Prop) [Decidable p] (ha : p → Sim I B d σ e n P R x a)
    (hb : ¬p → Sim I B d σ e n P R x b)
    : Sim I B d σ e n P R x (if p then a else b) := by
  by_cases h : p
  · rw [ite_eq_left h]; exact ha h
  · rw [ite_eq_right h]; exact hb h

private theorem nodeLift {s : SNode} {st : Model.Node.NodeState}
    (hs : WellNode I B d σ e n s) (r : Same σ e n s st)
    : NodeSim I B d σ e n (pure s) (pure st) :=
  .ret hs r

private theorem discardSim {α β : Type} {P R} {a : EM α} {b : Model.Node.NodeEffect β}
    (h : Sim I B d σ e n P R a b)
    : UnitSim I B d σ e n (discard a) (discard b) := by
  -- The continuation has no input-dependent obligations, even if a guard failed.
  constructor
  · intro st hw; exact ⟨trivial,(h.safe st hw).2⟩
  · intro st p hw hp; exact h.pc st p hw hp
  · intro st hw hp; exact h.off st hw hp
  · intro st hw ho; exact h.failed st hw ho
  · intro st out hw hp ho tr; have res := h.live st out hw hp ho tr
    have co : discard b out = (b out).map (fun (_,o) => ((),o)) := by
      change ((fun _ => ()) <$> b).run out = _
      rw [StateT.run_map]; rfl
    rw [co]
    cases hb : b out with
    | none => rw [hb] at res; exact res
    | some res' => rcases res' with ⟨v,o⟩; rw [hb] at res; exact ⟨res.1,rfl,res.2.2⟩

private theorem whenSim {c : Tm} {v : Bool} (cw : TmWF I B d c .bool)
    (cv : c.eval σ e = .bool v) {a b} (h : UnitSim I B d σ e n a b)
    : UnitSim I B d σ e n (swhen c a) (if v then b else pure ()) :=
  branchSim h
    (Sim.ret trivial rfl)
    cw cv
    (by intros; trivial)
    (by intros; rfl)

private theorem advanceModel (st : Model.Node.NodeState) (self : Nat)
    : let ci := Model.Node.highestCommittableIndex st self
      let next := st.recordCommit self ci
      let exc :=
        Model.Node.retiredCommittedNodes
          (st.log.take (next.retiredCommittedIndex.getD ci))
      Model.Node.advanceCommit (.record self) st self
      = if decide (ci ≤ st.commitIndex) then
          pure st
        else
          (do
            if (decide (next.isRetiredCommitted self) && decide (st.role = .primary)) then
              discard (Model.Node.nominateSuccessor (.record self) st self exc)
            pure next) := by
  dsimp only; unfold Model.Node.advanceCommit; dsimp only
  by_cases skip : Model.Node.highestCommittableIndex st self ≤ st.commitIndex
  · simp only [skip,decide_true,ite_true]
  · simp only [skip,decide_false,Bool.false_eq_true,ite_false]
    rw [recordCommit_log]
    split <;> rename_i r
    · rw [decide_eq_true r]; split <;> rename_i lead
      · simp only [lead,decide_true,Bool.true_and,ite_true,Functor.discard,map_const,Function.comp_apply,bind_map_left]
      · simp only [lead,decide_false,Bool.true_and,Bool.false_eq_true,ite_false]
    · simp [r]

private theorem advance {s : SNode} {L self : Nat} (hs : NodeEnc I B d σ e n L s)
    (hid : self < n)
    : NodeSim I B d σ e n (advanceCommit ⟨n⟩ s self)
        (Model.Node.advanceCommit (.record self) (decodeNode σ e n s) self) := by
  let state := decodeNode σ e n s
  let i := Model.Node.highestCommittableIndex state self
  let ci := highestCommittableIndex ⟨n⟩ s self d
  let after := s.recordCommit ⟨n⟩ self ci d
  let next := state.recordCommit self i
  let exc := Model.Node.retiredCommittedNodes (state.log.take (next.retiredCommittedIndex.getD i))
  let xs := excludedAt n s after ci d
  have ⟨iv,iw⟩ := highestCommittableIndex_spec hs self
  have ⟨av,K,he⟩ := recordCommit_spec hs hid (ci := ci) ⟨iw,by rw [show ci.eval σ e = _ from iv]; trivial⟩ (congrArg Value.i iv)
  have ea : decodeNode σ e n after = next := av
  let front := (SOpt.ofCode after.rci d).getD ci d
  have fv : front.eval σ e = .int (next.retiredCommittedIndex.getD i) := by rw [← ea]; exact eval_retirementFrontier he iv
  have fw : TmWF I B d front .int := wf_getD (wf_ofCode (he.wf.ints _ (by simp [after]))) iw
  obtain ⟨hl,dl⟩ := take_spec hs.log ⟨fw,by rw [fv]; trivial⟩ (congrArg Value.i fv)
  have ex : SetRep I B d σ e n xs exc := by have rr := retiredCommittedNodes_spec hl; rw [dl] at rr; exact rr
  have r := isRetiredCommitted_spec he hid
  let trig := andL [after.isRetiredCommitted ⟨n⟩ self d,eqK s.role ROLE_PRIMARY d] d
  have tv : trig.eval σ e = .bool (decide (next.isRetiredCommitted self) && decide (state.role = .primary)) := by
    apply eval_two_and σ e d _ (primary_test hs); rw [← ea]; exact r.1
  have tw : TmWF I B d trig .bool := wf_two_and r.2 (wf_eqK (hs.wf.ints _ (by simp)) _)
  have sv : (le ci s.ci d).eval σ e = .bool (decide (i ≤ state.commitIndex)) := by
    rw [eval_le,show ci.eval σ e = _ from iv,actual_nat (hs.integers s.ci (by simp)).sorted hs.naturals.2]; simp only [int_i,Int.ofNat_le]; rfl
  apply Sim.congr _ (advance_run s self n d) (advanceModel state self)
  apply nodeBranch (nodeReturn hs (NodeStateEqOn.refl ..)) _
    (wf_le iw (hs.wf.ints _ (by simp))) sv
  have forward := unitSeq (f := fun _ => pure after) (g := fun _ => pure next) (whenSim tw tv (discardSim (nominate self hs hid ex))) (nodeReturn he (show NodeStateEqOn n (decodeNode σ e n after) next by rw [ea]; rfl))
  apply forward.congr (fun _ => rfl)
  let trigger := decide (next.isRetiredCommitted self) && decide (state.role = .primary)
  change (if trigger then (discard (Model.Node.nominateSuccessor (.record self) state self exc) >>= fun _ => pure next) else pure next) =
    ((if trigger then discard (Model.Node.nominateSuccessor (.record self) state self exc) else pure ()) >>= fun _ => pure next)
  cases trigger <;> simp

private theorem sendEntries {s : SNode} {L self dst stop : Nat} {last : Tm}
    (hs : NodeEnc I B d σ e n L s) (hid : self < n) (hd : dst < n)
    (wk : TermEnc I B d σ e .int last) (hv : num σ e last = stop)
    : NodeSim I B d σ e n (Gen.sendEntries ⟨n⟩ self s dst last)
        (Model.Node.sendEntries (.record self) self (decodeNode σ e n s) dst stop) := by
  let state := decodeNode σ e n s
  let c := sendGuard n self dst s last d
  let next := {s with sent := s.sent.set! dst last}
  let other := {state with sentIndex := CCF.Function.update state.sentIndex dst stop}
  let m := makeAppendEntriesRequest ⟨n⟩ s dst last d
  let packet := Model.Node.Message.appendEntriesRequest (Model.Node.makeAppendEntriesRequest state dst stop)
  let program : EM SNode := do guardE c; sendE m dst; pure next
  let model : Model.Node.NodeEffect Model.Node.NodeState := do guard (sendEnabled self dst stop state); (CCF.Capabilities.record self : Model.Node.Caps).send packet dst; pure other
  have ⟨ev,cw⟩ := sendGuard_spec hs hid hd wk hv
  have ⟨dm,me⟩ := makeAppendEntriesRequest_spec hs hd wk hv
  have ⟨we,de⟩ := set_sent (NodeEnc.widen hs (show L ≤ max (L+1) stop by omega)) hd wk hv (by omega)
  have ⟨prev,read,_⟩ := sendFrontier hs hd
  obtain ⟨_,entries⟩ := messageEntries_spec hs.log prev wk read hv
  obtain ⟨av,_⟩ := all_terms entries (wf_termAt hs.log.wf wk.wf) (termAt_spec hs.log hv)
  have eligible := eligiblePeers_spec hs hid
  have cv : c.eval σ e = .bool (decide (sendEnabled self dst stop state)) := by
    rw [← ev]; apply value_bool
    dsimp only [c,sendGuard,reader_bind]; rw [eval_and_bool]; trivial
    intro t ht; simp only [List.mem_cons,List.not_mem_nil,or_false] at ht
    rcases ht with rfl|rfl|rfl|rfl|rfl|rfl
    · rw [eval_eqK]; trivial
    · rw [eligible.bit hd]; trivial
    · rw [eval_le]; trivial
    · rw [eval_le]; trivial
    · rw [av]; trivial
    · rw [eval_or_bool]; trivial
      intro t ht; rcases List.mem_cons.mp ht with rfl|ht
      · rw [eval_not]; trivial
      · simp only [List.mem_singleton] at ht; subst t; rw [eval_lt]; trivial
  have h : NodeSim I B d σ e n program model := by
    apply unitSeq (guardSim _ cw cv)
    apply unitSeq (sendSim me self dst dm); exact nodeReturn we (show NodeStateEqOn n (decodeNode σ e n next) other by rw [show decodeNode σ e n next = other from de]; rfl)
  apply h.congr _ rfl
  intro st; simp only [Gen.sendEntries,show ¬ dst ≥ n by omega,ite_false]; rfl

private theorem ifUnit {c : Tm} {test : Prop} [Decidable test] {a b}
    (wc : TmWF I B d c .bool) (hv : c.eval σ e = .bool (decide test))
    (h : UnitSim I B d σ e n a b)
    : UnitSim I B d σ e n (swhen c a) (if test then b else pure ()) := by
  apply (whenSim wc hv h).congr (fun _ => rfl); by_cases e : test <;> simp [e]

private theorem emitLoop {α : Type} (js : List α) (test : α → Bool) (x : α → EM Unit)
    (y : α → Model.Node.NodeEffect Unit)
    (rel : ∀ j ∈ js, UnitSim I B d σ e n (x j) (if test j then y j else pure ()))
    : UnitSim I B d σ e n (forIn js () (fun j _ => do x j; pure (.yield ())))
        (forIn (js.filter test) () (fun j _ => do y j; pure (.yield ()))) := by
  induction js with
  | nil => exact .ret trivial rfl
  | cons j js ih =>
      let tail := (forIn js () (fun j _ => do x j; pure (.yield ())) : EM Unit)
      let rest :=
        (forIn (js.filter test) () (fun j _ => do y j; pure (.yield ()))
          : Model.Node.NodeEffect Unit)
      have h
          : UnitSim I B d σ e n (x j >>= fun _ => tail)
              ((if test j then y j else pure ()) >>= fun _ => rest) :=
        unitSeq (f := fun _ => tail) (g := fun _ => rest) (rel j List.mem_cons_self)
          (ih (by grind))
      apply h.congr
      · intro st; simp only [List.forIn_cons,em_bind]; rfl
      · cases hj : test j <;> simp [hj,rest]

private theorem fanout {bits : SSet} {targets : CCF.Finset Nat}
    (hb : SetRep I B d σ e n bits targets) (packet : Nat → GM SMsg)
    (msg : Nat → Model.Node.Message) (self : Nat)
    (h
      : ∀ j < n,
          WellMsg I B d σ e n (packet j d) ∧ decodeMessage σ e n (packet j d) = msg j)
    : UnitSim I B d σ e n
        (forIn (List.range n) ()
          (fun j _ => do
            swhen bits[j]!
              (do
                sendE (← packet j) j);
            pure (.yield ())))
        (forIn targets.sort ()
          (fun j _ => do
            (CCF.Capabilities.record self : Model.Node.Caps).send (msg j) j;
            pure (.yield ()))) := by
  have bounded : ∀ j ∈ targets, j < n := by intro j hj; have hm := (mem_decodeSet σ e).mp (hb.value ▸ hj); exact hb.width ▸ hm.1
  rw [sort_bounded targets bounded]
  apply emitLoop
  intro j hj; have hj := List.mem_range.mp hj
  obtain ⟨⟨L,enc⟩,eq⟩ := h j hj
  have gate : TmWF I B d bits[j]! .bool := hb.wf _ (by simp [getElem!_pos,hb.width ▸ hj])
  have sent := (sendSim enc self j eq).congr (runAt_read (packet j) (fun m => sendE m j)) rfl
  exact whenSim gate (hb.bit hj) sent

private theorem primary {s : SNode} {L self : Nat} (hs : NodeEnc I B d σ e n L s)
    (hid : self < n)
    : NodeSim I B d σ e n (becomePrimary ⟨n⟩ self s)
        (Model.Node.becomePrimary (.record self) self (decodeNode σ e n s)) := by
  let base : SNode := primaryState ⟨n⟩ s d
  let state := Model.Node.primaryState (decodeNode σ e n s)
  let next (x : SNode) : EM SNode := do
    let peers ← liftM (eligiblePeers ⟨n⟩ x self)
    for j in (Ctx.mk n).nodes do swhen peers[j]! (do sendE (← makeAppendEntriesRequest ⟨n⟩ x j x.log.len) j)
    pure x
  let cn (x : Model.Node.NodeState) : Model.Node.NodeEffect Model.Node.NodeState := do
    for j in (Model.Node.eligiblePeers x self).sort do
      (CCF.Capabilities.record self : Model.Node.Caps).send (.appendEntriesRequest (Model.Node.makeAppendEntriesRequest x j x.log.length)) j
    pure x
  have ⟨eq,pe⟩ := primaryState_spec hs
  have run := advance pe hid
  have a : NodeSim I B d σ e n (advanceCommit ⟨n⟩ base self) (Model.Node.advanceCommit (.record self) state self) :=
    nodeRelated run (agreeWeak (Concrete.advance_congr (congrOfRelated eq) (.record self) self))
  apply Sim.congr (a := advanceCommit ⟨n⟩ base self >>= next)
    (b := Model.Node.advanceCommit (.record self) state self >>= cn) _
    (runAt_read (primaryState ⟨n⟩ s) _) rfl
  apply nodeSeq a
  · intro x l we
    let msg (j : Nat) := Model.Node.Message.appendEntriesRequest (Model.Node.makeAppendEntriesRequest (decodeNode σ e n x) j (decodeNode σ e n x).log.length)
    have peers := eligiblePeers_spec we hid
    have loop := fanout peers (fun j => makeAppendEntriesRequest ⟨n⟩ x j x.log.len) msg self (by
      intro j hj; obtain ⟨v,w⟩ := makeAppendEntriesRequest_spec we hj ⟨we.log.wf.len,we.log.length.1⟩ (log_length we.log)
      exact ⟨⟨_,w⟩,v⟩)
    exact (unitSeq (f := fun _ => pure x) (g := fun _ => pure (decodeNode σ e n x)) loop (nodeReturn we (NodeStateEqOn.refl ..))).congr (runAt_read (eligiblePeers ⟨n⟩ x self) _) rfl
  · intro x y hr
    have same := hr.observable (fun s => Model.Node.eligiblePeers s self)
    unfold cn; rw [← same]
    apply Concrete.agree_then
    · apply Concrete.broadcastAE_congr hr; exact Concrete.eligible_bound hr.logWithin self
    intro _; exact Concrete.agree_pure hr

private abbrev Bit (I B : SortEnv) (d : Nat) (σ e : Assignment) (t : Tm) (v : Bool) :=
  TmWF I B d t .bool ∧ t.eval σ e = .bool v

private theorem Bit.and2 {a b x y} (ha : Bit I B d σ e a x) (hb : Bit I B d σ e b y)
    : Bit I B d σ e (andL [a,b] d) (x && y) :=
  ⟨wf_two_and ha.1 hb.1,eval_two_and σ e d ha.2 hb.2⟩

private theorem Bit.or2 {a b x y} (ha : Bit I B d σ e a x) (hb : Bit I B d σ e b y)
    : Bit I B d σ e (orL [a,b] d) (x || y) :=
  ⟨wf_two_or ha.1 hb.1,eval_two_or σ e d ha.2 hb.2⟩

private theorem Bit.neg {a x} (h : Bit I B d σ e a x) : Bit I B d σ e (notT a d) (!x) :=
  ⟨wf_not h.1,by simp [h.2,Value.neg]⟩

private theorem Bit.three {a b c x y z} (ha : Bit I B d σ e a x) (hb : Bit I B d σ e b y)
    (hc : Bit I B d σ e c z) (all : Bool)
    : Bit I B d σ e ((if all then andL else orL) [a,b,c] d)
        (if all then x && (y && z) else x || (y || z)) := by
  have w : ∀ t ∈ [a,b,c], TmWF I B d t .bool := by intro t h; simp only [List.mem_cons,List.not_mem_nil,or_false] at h; rcases h with rfl|rfl|rfl <;> first | exact ha.1 | exact hb.1 | exact hc.1
  have v : ∀ t ∈ [a,b,c], (t.eval σ e).hasSort .bool := by intro t h; simp only [List.mem_cons,List.not_mem_nil,or_false] at h; rcases h with rfl|rfl|rfl <;> first | rw [ha.2]; trivial | rw [hb.2]; trivial | rw [hc.2]; trivial
  cases all <;> simp only [Bool.false_eq_true,ite_true,ite_false]
  · exact ⟨wf_orL w,by rw [eval_or_bool σ e d _ v]; simp [ha.2,hb.2,hc.2,Value.b]⟩
  · exact ⟨wf_andL w,by rw [eval_and_bool σ e d _ v]; simp [ha.2,hb.2,hc.2,Value.b]⟩

private def roleCode : Model.Node.Role → Int
  | .none => ROLE_NONE
  | .follower => ROLE_FOLLOWER
  | .preVoteCandidate => ROLE_PREVOTE
  | .candidate => ROLE_CANDIDATE
  | .primary => ROLE_PRIMARY

private theorem roleBit {s : SNode} {L} (hs : NodeEnc I B d σ e n L s)
    (r : Model.Node.Role)
    : Bit I B d σ e (eqK s.role (roleCode r) d)
        (decide ((decodeNode σ e n s).role = r)) := by
  refine ⟨wf_eqK (hs.wf.ints _ (by simp)) _,?_⟩
  rw [eval_eqK,value_int (hs.integers s.role (by simp)).sorted]
  change Value.bool ((num σ e s.role) == roleCode r) = .bool (decide (decodeRole (num σ e s.role) = r))
  have h := hs.role; generalize num σ e s.role = i at h ⊢
  unfold ROLE_PRIMARY at h
  have choices : i=0 ∨ i=1 ∨ i=2 ∨ i=3 ∨ i=4 := by omega
  rcases choices with rfl|rfl|rfl|rfl|rfl <;> cases r <;> rfl

private theorem active {s : SNode} {L} (hs : NodeEnc I B d σ e n L s)
    : FilteredRep I B d σ e (cfgSorts n) (s.activeConfigurations ⟨n⟩ d)
        ((decodeNode σ e n s).activeConfigurations.map (cfgValues n)) :=
  activeConfigurations_spec hs.log (hs.wf.ints _ (by simp))
    (Int.toNat_of_nonneg hs.naturals.2).symm

private theorem activeQuorum {s : SNode} {L} (hs : NodeEnc I B d σ e n L s) (bits : SSet)
    (hm : bits ∈ [s.votes,s.pv])
    : Bit I B d σ e (hasQuorum ⟨n⟩ (s.activeConfigurations ⟨n⟩ d) bits d)
        (decide
          (Model.Node.hasQuorum (decodeNode σ e n s).activeConfigurations
            (decodeSet σ e bits))) := by
  have v := quorum_spec (active hs) (active_within (decodeLog_within _) _) (fun t ht => ((hs.votes bits hm).2 t ht).wf)
  exact ⟨v.2,v.1⟩

private theorem retiredSet {s : SNode} {L} (hs : NodeEnc I B d σ e n L s)
    : SetRep I B d σ e n (s.retirementCompletedNodes ⟨n⟩ d)
        (decodeNode σ e n s).retirementCompletedNodes := by
  obtain ⟨hl,lg⟩ := take_spec hs.log (hs.integers s.ci (by simp)) (show num σ e s.ci = (decodeNode σ e n s).commitIndex from (Int.toNat_of_nonneg hs.naturals.2).symm)
  have h := (removedNodes_spec hl).diff (retiredCommittedNodes_spec hl)
  rw [lg] at h; exact h

private theorem setBit {a set} (h : SetRep I B d σ e n a set) {i : Nat} (hi : i < n)
    : Bit I B d σ e a[i]! (decide (i ∈ set)) :=
  ⟨h.wf _ (by simp [getElem!_pos,h.width ▸ hi]),h.bit hi⟩

private theorem canStart {s : SNode} {L self} (hs : NodeEnc I B d σ e n L s)
    (hid : self < n)
    : Bit I B d σ e (canStartElection ⟨n⟩ s self d)
        (decide (Model.Node.canStartElection (decodeNode σ e n s) self)) := by
  let state := decodeNode σ e n s
  obtain ⟨sv,sw⟩ := maxCommittableIndex_spec hs.log
  have conf := cfgsBefore_spec (active hs) sw (congrArg Value.i sv)
  have signed : SetRep I B d σ e n (configurationMembers ⟨n⟩ (s.signedActiveConfigurations ⟨n⟩ d) d)
      (Model.Node.configurationMembers state.signedActiveConfigurations) :=
    configurationMembers_spec conf (fun x hx => active_within (decodeLog_within _) _ x (List.mem_filter.mp hx).1)
  have rr := isRetiredCommitted_spec hs hid
  have notRetired := Bit.neg (I := I) (B := B) (d := d) (σ := σ) (e := e) ⟨rr.2,rr.1⟩
  have roles := Bit.three (roleBit hs .follower) (roleBit hs .preVoteCandidate) (roleBit hs .candidate) false
  have members := Bit.or2 (setBit signed hid) (setBit (retiredSet hs) hid)
  have r := Bit.three roles members notRetired true
  simpa only [canStartElection,reader_bind,Model.Node.canStartElection,Bool.decide_and,Bool.decide_or,decide_not,
    roleCode,ite_true,ite_false,Bool.false_eq_true,state] using r

private theorem elect {s : SNode} {L self : Nat} (hs : NodeEnc I B d σ e n L s)
    (hid : self < n)
    : NodeSim I B d σ e n (electIfQuorum ⟨n⟩ self s)
        (Model.Node.electIfQuorum (.record self) self (decodeNode σ e n s)) := by
  have rr := isRetiredCommitted_spec hs hid
  have b := Bit.three (roleBit hs .candidate) (activeQuorum hs s.votes (by simp)) (Bit.neg (I := I) (B := B) (d := d) (σ := σ) (e := e) ⟨rr.2,rr.1⟩) true
  apply (nodeBranch (primary hs hid) (nodeReturn hs (NodeStateEqOn.refl ..)) b.1
          b.2).congr
  · intro st; unfold electIfQuorum; repeat rw [runAt_read]; rfl
  · unfold Model.Node.electIfQuorum
    simp only [ite_true,Bool.and_eq_true,decide_eq_true_eq,Bool.not_eq_true',decide_eq_false_iff_not]
    rfl

private theorem votePacket_spec {s : SNode} {L : Nat} (pre : Bool)
    (hs : NodeEnc I B d σ e n L s)
    : let m := makeRequestVoteRequest ⟨n⟩ (if pre then TAG_RPV else TAG_RV) s d
      let req := Model.Node.makeRequestVoteRequest (decodeNode σ e n s)
      WellMsg I B d σ e n m
      ∧ decodeMessage σ e n m
        = (if pre then .requestPreVoteRequest req else .requestVoteRequest req) := by
  let state := decodeNode σ e n s
  let i := Model.Node.lastCommittableIndex state
  let term := Model.Node.lastCommittableTerm state
  obtain ⟨ev,wi⟩ := lastCommittableIndex_spec hs
  have tv : (lastCommittableTerm s d).eval σ e = .int term := termAt_spec hs.log (congrArg Value.i ev)
  have tw : TmWF I B d (lastCommittableTerm s d) .int := wf_termAt hs.log.wf wi
  let fields := [(M_LC_TERM,lastCommittableTerm s d),(M_LC_INDEX,lastCommittableIndex s d)]
  have args : ∀ p ∈ fields, M_TERM < p.1 ∧ p.1 < M_ENT_OFF ∧ HeaderField I B d σ e i p.1 p.2 := by
    intro p hp; simp only [fields,List.mem_cons,List.not_mem_nil,or_false] at hp
    rcases hp with rfl|rfl
    · refine ⟨by decide_cbv,by decide_cbv,⟨tw,by rw [tv]; trivial⟩,fun _ => ?_,fun h => False.elim ((by decide : ¬ MsgIndex M_LC_TERM) h)⟩
      simp [num,tv]
    · exact ⟨by decide_cbv,by decide_cbv,⟨wi,by rw [ev]; trivial⟩,fun _ => by simp [num,ev],fun _ => Int.le_of_eq (congrArg Value.i ev)⟩
  obtain ⟨de,me,_⟩ := mkMsg_spec (n := n) fields none (hs.integers s.ct (by simp)) hs.naturals.1
    (tag := if pre then TAG_RPV else TAG_RV) (by cases pre <;> decide) args (by simp)
  refine ⟨⟨i,me⟩,de.trans ?_⟩
  have req : Model.Node.RequestVoteRequest.mk state.currentTerm (num σ e (lastCommittableTerm s d)).toNat (num σ e (lastCommittableIndex s d)).toNat =
      Model.Node.makeRequestVoteRequest state := by
    unfold Model.Node.makeRequestVoteRequest; rw [Model.Node.RequestVoteRequest.mk.injEq]
    exact ⟨rfl,congrArg (fun v : Value => v.i.toNat) tv,congrArg (fun v : Value => v.i.toNat) ev⟩
  cases pre <;> first | exact congrArg Model.Node.Message.requestVoteRequest req | exact congrArg Model.Node.Message.requestPreVoteRequest req

private theorem broadcast {s : SNode} {L self : Nat} {m : SMsg} {msg : Model.Node.Message}
    (hs : NodeEnc I B d σ e n L s) (hid : self < n) (w : WellMsg I B d σ e n m)
    (val : decodeMessage σ e n m = msg)
    : UnitSim I B d σ e n (broadcastToOthers ⟨n⟩ self s m)
        (Model.Node.broadcastToOthers (.record self) self (decodeNode σ e n s) msg) := by
  let targets := ((activeMembers_spec hs).erase hid)
  have loop := fanout targets (fun _ => pure m) (fun _ => msg) self (fun _ _ => ⟨w,val⟩)
  unfold broadcastToOthers Model.Node.broadcastToOthers
  apply Sim.congr _ (runAt_read _ _) rfl
  exact unitSeq loop (.ret trivial rfl)

private theorem emptyBits {n : Nat} : VecEnc I B d σ e n .bool (SSet.empty n) := by
  refine ⟨
    by simp [SSet.empty],?_
  ⟩; intro t ht; obtain ⟨_,rfl⟩ := Array.mem_replicate.mp ht; exact enc_bool _

private theorem singleBits (i : Nat) : VecEnc I B d σ e n .bool (SSet.single n i) := by
  refine ⟨by simp [SSet.single,SSet.empty,Array.set!_eq_setIfInBounds],?_⟩
  exact set_all (emptyBits (n := n)).2 (enc_bool true) i

private def campaign (s : SNode) (self n : Nat) (ct : Tm) : SNode :=
  {
    s with
      role := .int ROLE_CANDIDATE,
      ct,
      vf := .int self,
      pk := .bool false,
      votes := SSet.single n self,
      pv := SSet.empty n
  }

private def campaignModel (s : Model.Node.NodeState) (self : Nat)
    : Model.Node.NodeState :=
  {
    s with
      role := .candidate,
      currentTerm := s.currentTerm + 1,
      votedFor := some self,
      primaryKnown := false,
      votesGranted := {self},
      preVotesGranted := ∅
  }

private theorem campaignOK {s : SNode} {L self} (hs : NodeEnc I B d σ e n L s)
    (hid : self < n)
    : let c := campaign s self n (addK s.ct 1 d)
      NodeEnc I B d σ e n L c
      ∧ decodeNode σ e n c = campaignModel (decodeNode σ e n s) self := by
  let state := decodeNode σ e n s
  have cv := actual_nat (hs.integers s.ct (by simp)).sorted hs.naturals.1
  have next : (addK s.ct 1 d).eval σ e = .int (state.currentTerm+1 : Nat) := eval_addK_int σ e d cv 1
  dsimp only []; constructor
  · refine ⟨hs.log,?_,?_,hs.peers,?_,by change (0:Int) ≤ 3 ∧ 3 ≤ 4; decide,⟨?_,hs.naturals.2⟩,?_,hs.retired,hs.indices,hs.sentBound,hs.matchBound⟩
    · intro t h; simp only [campaign,List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl|rfl|rfl|rfl|rfl <;> first | exact enc_int _ | exact ⟨wf_addK (hs.wf.ints _ (by simp)) _,by rw [next]; trivial⟩ | exact hs.integers _ (by simp)
    · intro t h; simp only [campaign,List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl|rfl <;> first | exact enc_bool _ | exact hs.flags _ (by simp)
    · intro bits h; simp only [campaign,List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl|rfl <;> first | exact singleBits self | exact emptyBits
    · change 0 ≤ num σ e (addK s.ct 1 d); simp [num,next]; omega
    · change (-1 : Int) ≤ self ∧ (self : Int) < n; omega
  · have term : (num σ e (addK s.ct 1 d)).toNat = state.currentTerm+1 := congrArg (fun v : Value => v.i.toNat) next
    simp only [campaign,campaignModel,decodeNode,decode_single σ e hid,decode_empty,Model.Node.NodeState.mk.injEq,term]
    simp [num,decodeRole,ROLE_CANDIDATE,decodeOpt,show ¬ (self:Int)<0 by omega,Value.b,state]; rfl

private def preCampaign (s : SNode) (self n : Nat) :=
  {s with role := .int ROLE_PREVOTE,pk := .bool false,pv := SSet.single n self}

private def preModel (s : Model.Node.NodeState) (self : Nat) :=
  {s with role := .preVoteCandidate,primaryKnown := false,preVotesGranted := {self}}

private theorem preOK {s : SNode} {L self} (hs : NodeEnc I B d σ e n L s) (hid : self < n)
    : NodeEnc I B d σ e n L (preCampaign s self n)
      ∧ decodeNode σ e n (preCampaign s self n) = preModel (decodeNode σ e n s) self := by
  constructor
  · refine {hs with integers := ?_,flags := ?_,votes := ?_,role := by change (0:Int) ≤ 2 ∧ 2 ≤ 4; decide}
    · intro t h; simp only [preCampaign,List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl|rfl|rfl|rfl|rfl <;> first | exact enc_int _ | exact hs.integers _ (by simp)
    · intro t h; simp only [preCampaign,List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl|rfl <;> first | exact enc_bool _ | exact hs.flags _ (by simp)
    · intro bits h; simp only [preCampaign,List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl|rfl <;> first | exact singleBits self | exact hs.votes _ (by simp)
  · simp [preCampaign,preModel,decodeNode,decode_single σ e hid,decodeRole,ROLE_PREVOTE,num,Value.b]

private theorem candidate {s : SNode} {L self} (hs : NodeEnc I B d σ e n L s)
    (hid : self < n)
    : NodeSim I B d σ e n (becomeCandidate ⟨n⟩ s self)
        (Model.Node.becomeCandidate (.record self) (decodeNode σ e n s) self) := by
  let c := campaign s self n (addK s.ct 1 d)
  let st := campaignModel (decodeNode σ e n s) self
  have ⟨enc,eq⟩ := campaignOK hs hid
  obtain ⟨wm,dm⟩ := votePacket_spec false enc
  have voted := elect enc hid
  let broadcast := broadcast (m := makeRequestVoteRequest ⟨n⟩ TAG_RV c d) enc hid wm dm
  unfold becomeCandidate Model.Node.becomeCandidate
  apply Sim.congr _ (runAt_read (addK s.ct 1) _) rfl
  apply Sim.bind (P := WellNode I B d σ e n) (R := Same σ e n)
    (a := electIfQuorum ⟨n⟩ self c) (m := Model.Node.electIfQuorum (.record self) self st)
  · exact voted.congr (fun _ => rfl) (by rw [show decodeNode σ e n c = st from eq])
  · exact fun x _ => ⟨_,NodeStateEqOn.refl ..⟩
  · intro sy co rel safe
    apply Sim.congr _ (runAt_read (makeRequestVoteRequest ⟨n⟩ TAG_RV c) _) rfl
    apply unitSeq _ (nodeLift safe rel)
    exact broadcast.congr (fun _ => rfl) (by rw [show decodeNode σ e n c = st from eq]; rfl)

private theorem preCandidate {s : SNode} {L self} (hs : NodeEnc I B d σ e n L s)
    (hid : self < n)
    : NodeSim I B d σ e n (becomePreVoteCandidate ⟨n⟩ s self)
        (Model.Node.becomePreVoteCandidate (.record self) (decodeNode σ e n s) self) := by
  let c := preCampaign s self n
  let st := preModel (decodeNode σ e n s) self
  have ⟨enc,eq⟩ := preOK hs hid
  obtain ⟨wm,dm⟩ := votePacket_spec true enc
  have packet := broadcast (m := makeRequestVoteRequest ⟨n⟩ TAG_RPV c d) enc hid wm dm
  have b := activeQuorum enc c.pv (by simp [c])
  have sent := unitSeq (f := fun _ => pure c) (g := fun _ => pure (decodeNode σ e n c)) packet (nodeReturn enc (NodeStateEqOn.refl ..))
  let no : EM SNode := do broadcastToOthers ⟨n⟩ self c (← makeRequestVoteRequest ⟨n⟩ TAG_RPV c); pure c
  have other := sent.congr (a' := no) (runAt_read (makeRequestVoteRequest ⟨n⟩ TAG_RPV c) _) rfl
  apply (nodeBranch (candidate enc hid) other b.1 b.2).congr
  · unfold becomePreVoteCandidate; intro eff; repeat rw [runAt_read]; rfl
  · change (if Model.Node.hasQuorum st.activeConfigurations st.preVotesGranted then Model.Node.becomeCandidate (.record self) st self else _) = _
    change _ = (if decide (Model.Node.hasQuorum (decodeNode σ e n c).activeConfigurations (decodeNode σ e n c).preVotesGranted) then _ else _)
    rw [show decodeNode σ e n c = st from eq]; simp only [decide_eq_true_eq]; rfl

private theorem election {s : SNode} {L self} (hs : NodeEnc I B d σ e n L s)
    (hid : self < n)
    : NodeSim I B d σ e n (startElection ⟨n⟩ s self)
        (Model.Node.startElection (.record self) (decodeNode σ e n s) self) := by
  have b := canStart hs hid
  apply Sim.congr _ (runAt_read (canStartElection ⟨n⟩ s self) _) rfl
  apply unitSeq (guardSim _ b.1 b.2)
  exact preCandidate hs hid

end Simulation

theorem act_election_spec {s : SNode} {L self} (hs : NodeEnc I B d σ e n L s)
    (hid : self < n)
    : ∃ bound,
        StepSimulates I B d σ e n bound (Gen.act ⟨n⟩ self s (.timeout .election))
          (Model.Node.act (.record self) self (decodeNode σ e n s)
            (.timeout .election)) :=
  (Simulation.election hs hid).finish

private theorem pushRow {l : SList} {r : Array Tm} (hl : LogEnc I B d σ e n l)
    (hr : FieldsWF I B d (Ctx.entrySrts ⟨n⟩) r)
    (sorted
      : ∀ f < (Ctx.entrySrts ⟨n⟩).size, (r[f]!.eval σ e).hasSort (Ctx.entrySrts ⟨n⟩)[f]!)
    (mask : EntryMasked n (evalFields σ e r))
    : LogEnc I B d σ e n (l.push r d)
      ∧ decodeLog σ e n (l.push r d)
        = decodeLog σ e n l ++ [decodeEntry n (evalFields σ e r)] := by
  have wf := wf_push hl.wf hr
  have len := log_length hl
  let k := (decodeLog σ e n l).length
  have nl : num σ e (l.push r d).len = ((k+1 : Nat):Int) := by
    change num σ e (l.pushIf (.bool true) r d).len = _
    rw [push_len,len]; rfl
  have row (j : Nat) : rowAt σ e (l.push r d) j = if j=k then evalFields σ e r else rowAt σ e l j := by
    apply Array.ext
    · split <;> simp [evalFields,wf.width,hr.width,hl.wf.width]
    · intro f ha hb
      have key : f < (Ctx.entrySrts ⟨n⟩).size := by simpa [wf.width] using ha
      rw [← getElem!_pos _ f ha,rowAt_field σ e _ _ (wf.width ▸ key),← getElem!_pos _ f hb]
      change cell σ e (l.pushIf (.bool true) r d) f j = _
      rw [push_cell σ e d l (.bool true) r (hl.wf.width ▸ key) (hr.width ▸ key) _,show num σ e l.len = k from len]
      by_cases test : j = k <;> simp [test,Int.natCast_inj,rowAt_field σ e l _ (hl.wf.width ▸ key)]
  refine ⟨⟨wf,hl.offset,⟨?_,by rw [nl]; omega⟩,?_,?_⟩,?_⟩
  · have enc := enc_add (a := l.len) (b := boolInt (.bool true) d) ⟨hl.wf.len,hl.length.1⟩ (I := I) (B := B) (σ := σ) (e := e) (enc_int 1)
    exact enc.sorted
  · intro f hf; have af := hl.wf.width ▸ hf; have rf := hr.width ▸ hf
    simp only [SList.push,SList.pushIf,reader_bind,reader_arrayMap,pure_apply,zipAt _ af rf]
    change ∀ j, (if j = _ then r[f].eval σ e else (l.arrs[f].eval σ e).atIdx j).hasSort _
    intro j; split
    · simpa only [getElem!_pos r f rf] using sorted f hf
    · simpa only [getElem!_pos l.arrs f af] using hasSort_atIdx (hl.sorted f hf) j
  · intro j hj; rw [nl] at hj; rw [row]; split
    · exact mask
    · apply hl.masked; rw [len]; change j < k; omega
  · unfold decodeLog
    rw [nl,Int.toNat_natCast,List.range_succ,List.map_append]
    congr 1
    · rw [show (num σ e l.len).toNat = k from congrArg Int.toNat len]
      apply List.map_congr_left; intro j hj; rw [row,ite_eq_right (Nat.ne_of_lt (List.mem_range.mp hj))]
    · simp [row]

private theorem pushEntry {s : SNode} {L} (hs : NodeEnc I B d σ e n L s)
    (x : Model.Node.EntryContent) (hx : EntryWithin n ⟨0,x⟩)
    : let node := decodeNode σ e n s
      let next := {s with log := s.log.push (entryRecord ⟨n⟩ s.ct x) d}
      NodeEnc I B d σ e n (L + 1) next
      ∧ decodeNode σ e n next
        = {node with log := node.log ++ [⟨node.currentTerm,x⟩]} := by
  let state := decodeNode σ e n s
  let entry : Model.Node.Entry := ⟨state.currentTerm,x⟩
  let r := entryRecord ⟨n⟩ s.ct x
  have cv : s.ct.eval σ e = .int entry.term := actual_nat (hs.integers s.ct (by simp)).sorted hs.naturals.1
  have hr := wf_entryRecord (n := n) (hs.wf.ints s.ct (by simp)) x
  have eval := eval_entryRecord σ e n entry s.ct cv
  have hentry : EntryWithin n entry := hx
  have sorted (f : Nat) (hf : f < (Ctx.entrySrts ⟨n⟩).size) : (r[f]!.eval σ e).hasSort (Ctx.entrySrts ⟨n⟩)[f]! := by
    let lit := entryRecord ⟨n⟩ (.int entry.term) x
    have closed := wf_entryRecord (n := n) (I := fun _ => none) (B := fun _ => none) (d := d) (.int (x := (entry.term : Int))) x
    have same := (eval_entryRecord σ e n entry (.int entry.term) rfl).trans eval.symm
    have field := congrArg (fun r : Array Value => r[f]!) same
    simp only [evalFields_getBang] at field
    change ((entryRecord ⟨n⟩ s.ct entry.content)[f]!.eval σ e).hasSort _
    rw [← field]; exact (closed.field f hf).eval_hasSort σ e (by simp) (by intro i s hi hs; contradiction)
  have ⟨log,next⟩ := pushRow hs.log hr sorted (by rw [show evalFields σ e r = _ from eval]; exact entryFields_masked hentry)
  let base := NodeEnc.widen hs (Nat.le_succ L)
  constructor
  · refine {base with log := log,indices := ⟨?_,base.indices.2⟩}
    change num σ e (s.log.pushIf (.bool true) r d).len ≤ _
    rw [push_len]; change num σ e s.log.len + 1 ≤ (↑(L+1) : Int); have := hs.indices.1; omega
  · have row : evalFields σ e (entryRecord ⟨n⟩ s.ct x) = entryFields n entry := eval
    simp only [decodeNode,next,row,decodeEntry_entryFields n entry hentry]; rfl

namespace Simulation

private theorem literalBits (set : CCF.Finset Nat) (bound : ∀ j ∈ set, j < n)
    : SetRep I B d σ e n ((Ctx.mk n).bitsOf set) set := by
  refine set_of_bits (by simp [Ctx.bitsOf,Ctx.nodes]) ?_ bound ?_
  · intro t h; simp [Ctx.bitsOf] at h; obtain ⟨_,_,rfl⟩ := h; exact .bool
  · intro j hj; simp [Ctx.bitsOf,Ctx.nodes,getElem!_pos,hj]

private theorem applyAnd {xs : List Tm} (h : ∀ t ∈ xs, (t.eval σ e).hasSort .bool)
    : ((andL xs d).eval σ e).hasSort .bool := by rw [eval_and_bool σ e d xs h]; trivial

private theorem sameSet {a b sa sb} (ha : SetRep I B d σ e n a sa)
    (hb : SetRep I B d σ e n b sb)
    : Bit I B d σ e (SSet.eqS a b d) (decide (sa = sb)) := by
  refine ⟨wf_eqS ha.wf hb.wf,?_⟩
  have val := decode_eqS σ e d (ha.width.trans hb.width.symm) ha.sorted hb.sorted
  rw [ha.value,hb.value] at val
  apply (value_bool ?_).trans (congrArg Value.bool val)
  unfold SSet.eqS; simp only [reader_arrayMap,reader_bind]; apply applyAnd
  intro t ht; obtain ⟨⟨x,y⟩,_,rfl⟩ := Array.mem_map.mp (Array.mem_toList_iff.mp ht); rw [eval_eq]; trivial

private theorem subset {a b sa sb} (ha : SetRep I B d σ e n a sa)
    (hb : SetRep I B d σ e n b sb)
    : Bit I B d σ e (SSet.subset a b d) (decide (sa ⊆ sb)) := by
  refine ⟨wf_subset ha.wf hb.wf,?_⟩
  have val := decode_subset σ e d (ha.width.trans hb.width.symm) ha.sorted; rw [ha.value,hb.value] at val
  apply (value_bool ?_).trans (congrArg Value.bool val)
  unfold SSet.subset; simp only [reader_arrayMap,reader_bind]; apply applyAnd
  intro t ht; obtain ⟨⟨x,y⟩,mem,rfl⟩ := Array.mem_map.mp (Array.mem_toList_iff.mp ht)
  have ⟨hx,hy⟩ := Array.of_mem_zip mem
  change ((orL [notT x d,y] d).eval σ e).hasSort .bool
  rw [eval_two_or σ e d (a := notT x d) (x := !(x.eval σ e).b) (by simp [bool_neg_of_hasSort (ha.sorted _ hx)]) (value_bool (hb.sorted _ hy))]; trivial

private theorem disjoint {a b sa sb} (ha : SetRep I B d σ e n a sa)
    (hb : SetRep I B d σ e n b sb)
    : Bit I B d σ e (notT ((SSet.inter a b d).nonempty d) d)
        (decide (CCF.Finset.Disjoint sa sb)) := by
  refine ⟨wf_not (wf_nonempty (wf_inter ha.wf hb.wf)),?_⟩
  have dec := decode_nonempty σ e d (SSet.inter a b d)
  rw [decode_inter σ e d (ha.width.trans hb.width.symm),ha.value,hb.value] at dec
  have sorted : (((SSet.inter a b d).nonempty d).eval σ e).hasSort .bool := by
    change ((orL _ d).eval σ e).hasSort .bool
    rw [eval_or_bool]; trivial
    intro t ht; simp only [Array.mem_toList_iff,SSet.inter,reader_arrayMap] at ht
    obtain ⟨⟨x,y⟩,mem,rfl⟩ := Array.mem_map.mp ht
    have ⟨hx,hy⟩ := Array.of_mem_zip mem
    rw [eval_two_and σ e d (value_bool (ha.sorted _ hx)) (value_bool (hb.sorted _ hy))]; trivial
  rw [eval_not,bool_neg_of_hasSort sorted,dec]
  congr 1; apply Bool.eq_iff_iff.mpr
  simp only [Bool.not_eq_true',decide_eq_false_iff_not,decide_eq_true_eq]
  unfold CCF.Finset.Nonempty CCF.Finset.Disjoint; simp [CCF.Finset.mem_inter]

private def hookSent (n : Nat) (s : SNode) (added : SSet) (d : Nat) : Array Tm :=
  (List.range n).toArray.map (fun j => iteT added[j]! s.log.len s.sent[j]! d)

private theorem hookSent_spec {s : SNode} {L} (hs : NodeEnc I B d σ e n L s)
    {bits set} (hb : SetRep I B d σ e n bits set)
    : let node := decodeNode σ e n s
      let next := {s with sent := hookSent n s bits d}
      NodeEnc I B d σ e n L next
      ∧ decodeNode σ e n next
        = {
          node with
            sentIndex := fun j => if j ∈ set then node.log.length else node.sentIndex j
        } := by
  let a := hookSent n s bits d
  have key (j : Nat) (hj : j < n) : a[j]! = iteT bits[j]! s.log.len s.sent[j]! d := by simp [a,hookSent,getElem!_pos,hj]
  have w : a.size = n := by simp [a,hookSent]
  have inSet : ∀ j ∈ set,j < n := by intro j h; have mem := (mem_decodeSet σ e).mp (hb.value ▸ h); exact hb.width ▸ mem.1
  have ws := (hs.peers s.sent (by simp)).1.1
  have vals {j} (hj : j < n) : num σ e a[j]! = (if j ∈ set then num σ e s.log.len else num σ e s.sent[j]!) := by
    rw [key _ hj]; simp only [num,eval_ite,hb.bit hj,Value.b,decide_eq_true_eq]; split <;> rfl
  have wk : VecEnc I B d σ e n .int a ∧ ∀ t ∈ a, 0 ≤ num σ e t := by
    refine ⟨⟨w,?_⟩,?_⟩
    · intro t ht; obtain ⟨j,hj,rfl⟩ := Array.mem_iff_getElem.mp ht
      rw [← getElem!_pos a j hj,key _ (w ▸ hj)]
      exact enc_ite (setBit hb (w ▸ hj)).1 ⟨hs.log.wf.len,hs.log.length.1⟩ (sendFrontier hs (w ▸ hj)).1
    · intro t ht; obtain ⟨j,hj,rfl⟩ := Array.mem_iff_getElem.mp ht
      rw [← getElem!_pos a j hj,vals (w ▸ hj)]; split
      · exact hs.log.length.2
      · rw [(sendFrontier hs (w ▸ hj)).2.1]; omega
  constructor
  · refine {hs with peers := ?_,sentBound := ?_}
    · intro v h; simp only [List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl|rfl; exact wk; exact hs.peers _ (by simp)
    · intro t ht; change t ∈ a at ht; obtain ⟨j,hj,rfl⟩ := Array.mem_iff_getElem.mp ht
      rw [← getElem!_pos a j hj,vals (w ▸ hj)]; split
      · have := hs.indices.1; omega
      · exact (sendFrontier hs (w ▸ hj)).2.2
  · simp only [decodeNode,Model.Node.NodeState.mk.injEq,true_and,and_true]; funext j
    by_cases hj : j<n
    · change decodePeer (evalFields σ e a) j = _
      rw [peer_at (a := a) (by rw [w]; exact hj),vals hj,peer_at (a := s.sent) (by rw [ws]; exact hj),log_length hs.log]; split <;> simp
    · have h' : j ∉ set := fun hm => hj (inSet _ hm)
      simp [decodePeer,evalFields,hookSent,hj,h',ws]

private theorem mapLift (xs : List Nat) (f : Nat → GM Tm) (st : Eff)
    : (xs.toArray.mapM (fun j => liftM (f j) : Nat → EM Tm) st d)
      = (xs.toArray.map (fun j => f j d),st) := by
  have list (ys : List Nat) (st : Eff) :
      (ys.mapM (fun j => liftM (f j) : Nat → EM Tm) st d) = (ys.map (fun j => f j d),st) := by
    induction ys generalizing st with
    | nil => rfl
    | cons j ys ih =>
        rw [List.mapM_cons,em_bind]; change (ys.mapM (fun j => liftM (f j) : Nat → EM Tm) >>= fun a => pure (f j d :: a)) st d = _
        rw [em_bind,ih]; rfl
  rw [List.mapM_toArray,← bind_pure_comp,em_bind,list]; change ((xs.map _).toArray,st) = _; simp

private def pushAction (n : Nat) (s : SNode) (x : Model.Node.EntryContent)
    : EM SNode := do
  let l ← liftM (s.log.push (entryRecord ⟨n⟩ s.ct x))
  pure {s with log := l}

private def pushed (s : Model.Node.NodeState) (x : Model.Node.EntryContent)
    : Model.Node.NodeState :=
  {s with log := s.log ++ [⟨s.currentTerm,x⟩]}

private theorem pushSim {s : SNode} {L} (hs : NodeEnc I B d σ e n L s)
    {x : Model.Node.EntryContent} (hw : EntryWithin n ⟨0,x⟩)
    : NodeSim I B d σ e n (pushAction n s x) (pure (pushed (decodeNode σ e n s) x)) := by
  obtain ⟨enc,eq⟩ := pushEntry hs x hw
  apply Sim.congr _ (runAt_read _ _) rfl
  apply nodeReturn enc
  unfold Same; rw [eq]; rfl

private def hookGate (c : Ctx) (st : SNode) (nodes : CCF.Finset Nat) : GM Tm := do
  let bits := c.bitsOf nodes
  andL
    [
      .bool (decide nodes.Nonempty),
      ← notT
          (← SSet.eqS bits
              (← latestConfigurationMembers c (configurationHistory c st.log))),
      ← notT (← SSet.nonempty (← SSet.inter bits (← removedNodes c st.log)))
    ]

private def hookAllowed (st : Model.Node.NodeState) (nodes : CCF.Finset Nat) : Prop :=
  nodes.Nonempty
  ∧ nodes ≠ Model.Node.latestConfigurationMembers (Model.Node.configurationHistory st.log)
  ∧ nodes.Disjoint (Model.Node.removedNodes st.log)

private instance (st : Model.Node.NodeState) (nodes : CCF.Finset Nat)
    : Decidable (hookAllowed st nodes) := by unfold hookAllowed; infer_instance

private theorem hookGate_spec {s : SNode} {L} (hs : NodeEnc I B d σ e n L s)
    {nodes} (bound : ∀ i ∈ nodes, i < n)
    : Bit I B d σ e (hookGate ⟨n⟩ s nodes d)
        (decide (hookAllowed (decodeNode σ e n s) nodes)) := by
  have bits := literalBits (I := I) (B := B) (d := d) (σ := σ) (e := e) nodes bound
  have ok := Bit.three (a := Tm.bool (decide nodes.Nonempty)) (x := decide nodes.Nonempty) ⟨TmWF.bool,rfl⟩
    (Bit.neg (sameSet bits (latestConfigurationMembers_spec hs.log))) (disjoint bits (removedNodes_spec hs.log)) true
  refine ⟨ok.1,ok.2.trans ?_⟩
  congr 1

private def hookBits (c : Ctx) (s : SNode) (self : Nat) (nodes : CCF.Finset Nat)
    : GM SSet := do
  return (← SSet.diff (c.bitsOf nodes) (← eligiblePeers c s self)).erase self

private def hook (n self : Nat) (s : SNode) (nodes : CCF.Finset Nat)
    (x : Model.Node.EntryContent)
    : EM SNode := do
  guardE (← hookGate ⟨n⟩ s nodes)
  let added ← liftM (hookBits ⟨n⟩ s self nodes)
  let sent ←
    (List.range n).toArray.mapM (fun j => liftM (iteT added[j]! s.log.len s.sent[j]!))
  let st := {s with sent}
  for j in List.range n do
    swhen added[j]!
      (do
        sendE (← makeAppendEntriesRequest ⟨n⟩ st j st.log.len) j)
  pushAction n st x

private def hookModel (self : Nat) (s : Model.Node.NodeState) (nodes : CCF.Finset Nat)
    (x : Model.Node.EntryContent)
    : Model.Node.NodeEffect Model.Node.NodeState := do
  guard (hookAllowed s nodes)
  let added := (nodes \ Model.Node.eligiblePeers s self).erase self
  let st :=
    {s with sentIndex := fun j => if j ∈ added then s.log.length else s.sentIndex j}
  for j in added.sort do
    (CCF.Capabilities.record self : Model.Node.Caps).send
      (.appendEntriesRequest (Model.Node.makeAppendEntriesRequest st j st.log.length)) j
  pure (pushed st x)

private theorem hookSim {s : SNode} {L self} (hs : NodeEnc I B d σ e n L s)
    (hid : self < n) (nodes : CCF.Finset Nat) (bounded : ∀ j ∈ nodes,j < n)
    (x : Model.Node.EntryContent) (hx : EntryWithin n ⟨0,x⟩)
    : NodeSim I B d σ e n (hook n self s nodes x)
        (hookModel self (decodeNode σ e n s) nodes x) := by
  let state := decodeNode σ e n s
  let gate := hookGate ⟨n⟩ s nodes d
  let bits : SSet := hookBits ⟨n⟩ s self nodes d
  let added := (nodes \ Model.Node.eligiblePeers state self).erase self
  let st := {s with sent := hookSent n s bits d}
  let co := {state with sentIndex := fun j => if j ∈ added then state.log.length else state.sentIndex j}
  let loop (z : SNode) : EM Unit := forIn (List.range n) () (fun j _ => do
    swhen bits[j]! (do sendE (← makeAppendEntriesRequest ⟨n⟩ z j z.log.len) j); pure (.yield ()))
  have peers := eligiblePeers_spec hs hid
  have hbits : SetRep I B d σ e n bits added := ((literalBits nodes bounded).diff peers).erase hid
  have ⟨enc,eq⟩ := hookSent_spec hs hbits
  have gates := hookGate_spec hs bounded
  have loopSim := fanout hbits (fun j => makeAppendEntriesRequest ⟨n⟩ st j st.log.len)
    (fun j => Model.Node.Message.appendEntriesRequest (Model.Node.makeAppendEntriesRequest co j co.log.length)) self (by
      intro j hj; obtain ⟨dm,me⟩ := makeAppendEntriesRequest_spec (s := st) enc hj ⟨enc.log.wf.len,enc.log.length.1⟩ (log_length enc.log)
      refine ⟨⟨_,me⟩,?_⟩; rw [dm,show decodeNode σ e n st = co from eq]; rfl)
  have packet := unitSeq (f := fun _ => pushAction n st x) (g := fun _ => pure (pushed co x)) loopSim
    ((pushSim (s := st) enc hx).congr (fun _ => rfl) (by rw [show decodeNode σ e n st = co from eq]))
  apply Sim.congr (a := guardE gate >>= fun _ => loop st >>= fun _ => pushAction n st x) _
    _ rfl
  · exact unitSeq (guardSim _ gates.1 gates.2) packet
  · intro eff; unfold hook; rw [runAt_read,em_bind,runAt_read,em_bind,mapLift]; rfl

private theorem readSim {α β γ : Type} {P R} (k : GM α) (f : α → EM β)
    {m : Model.Node.NodeEffect γ} (h : Sim I B d σ e n P R (f (k d)) m)
    : Sim I B d σ e n P R (liftM k >>= f) m :=
  h.congr (runAt_read k f) rfl

private theorem appendOne {s : SNode} {L self} (hs : NodeEnc I B d σ e n L s)
    (hid : self < n) {x : Model.Node.EntryContent} (hx : EntryWithin n ⟨0,x⟩)
    : NodeSim I B d σ e n (appendEntry ⟨n⟩ self s x)
        (Model.Node.appendEntry (.record self) self (decodeNode σ e n s) x) := by
  have sig : Bit I B d σ e (lt (.int 0) s.log.len d) (decide ((decodeNode σ e n s).log ≠ [])) := by
    refine ⟨wf_lt .int hs.log.wf.len,?_⟩
    rw [eval_lt]; congr 1; apply Bool.eq_iff_iff.mpr
    simp only [decide_eq_true_eq]; rw [show (s.log.len.eval σ e).i = (decodeNode σ e n s).log.length from log_length hs.log]
    simp; exact List.length_pos_iff
  have retired := subset (literalBits x.metadata.retirementConfirmations (fun j hj => hx j (CCF.Finset.mem_union.mpr (.inr hj))))
    ((retiredSet hs).diff (retiredCommittedNodes_spec hs.log))
  unfold appendEntry Model.Node.appendEntry; dsimp only
  by_cases h : x.isSignature = true <;> simp only [h,Bool.false_eq_true,ite_true,ite_false]
  all_goals try (apply readSim; apply unitSeq (guardSim _ sig.1 sig.2))
  all_goals by_cases hr : x.metadata.retirementConfirmations.Nonempty <;> simp only [hr,ite_true,ite_false]
  all_goals try ((iterate 4 apply readSim); apply unitSeq (guardSim _ retired.1 retired.2))
  all_goals cases cfg : x.metadata.configuration with
  | none => apply (pushSim hs hx).congr (fun _ => rfl); simp only [pure_bind]; rfl
  | some nodes =>
      have bd : ∀ j ∈ nodes,j<n := fun j hj => hx j (CCF.Finset.mem_union.mpr (.inl (by
        change j ∈ x.metadata.configuration.getD ∅; rw [cfg]; exact hj)))
      apply (hookSim hs hid nodes bd x hx).congr
      · intro eff; simp only [hook,hookGate,hookBits,em_bind]; rfl
      · simp only [hookModel,pure_bind]; rfl

private theorem yields {α : Type} (f : SNode → α → EM SNode) (xs : List α) (s : SNode)
    : forIn xs s (fun a z => f z a >>= fun z => pure (.yield z)) = xs.foldlM f s := by
  induction xs generalizing s with
  | nil => rfl
  | cons a xs ih => simp only [List.forIn_cons,List.foldlM_cons,bind_assoc,pure_bind,ih]

private theorem foldSteps {α : Type} (xs : List α) (f : SNode → α → EM SNode)
    (g : Model.Node.NodeState → α → Model.Node.NodeEffect Model.Node.NodeState)
    (step
      : ∀ a ∈ xs,
          ∀ s L,
            NodeEnc I B d σ e n L s
            → NodeSim I B d σ e n (f s a) (g (decodeNode σ e n s) a))
    (cong
      : ∀ a ∈ xs,
          ∀ x y,
            Concrete.Related n x y
            → Concrete.EffectsAgree (Concrete.Related n) (g x a) (g y a))
    {s : SNode} {L} (hs : NodeEnc I B d σ e n L s)
    : NodeSim I B d σ e n (xs.foldlM f s) (xs.foldlM g (decodeNode σ e n s)) := by
  induction xs generalizing s L with
  | nil => exact nodeReturn hs (NodeStateEqOn.refl ..)
  | cons a xs ih =>
      simp only [List.foldlM_cons]; apply nodeSeq (step a List.mem_cons_self s L hs)
      · intro s l h; exact ih (fun a ha => step a (List.mem_cons_of_mem _ ha)) (fun a ha => cong a (List.mem_cons_of_mem _ ha)) h
      · intro s t hr; apply Concrete.agree_fold xs hr; exact fun j hj => cong j (List.mem_cons_of_mem _ hj)

private theorem batch {s : SNode} {L self} (hs : NodeEnc I B d σ e n L s) (hid : self < n)
    (xs : List Model.Node.AppendEntryInput) (within : InputWithin n (.append xs))
    : NodeSim I B d σ e n (appendBatch ⟨n⟩ self s xs)
        (Model.Node.appendBatch (.record self) self (decodeNode σ e n s) xs) := by
  let state := decodeNode σ e n s
  let f (z : SNode) (p : Nat × Nat) := Gen.sendEntries ⟨n⟩ self z p.1 (.int p.2)
  let g (z : Model.Node.NodeState) (p : Nat × Nat) := Model.Node.sendEntries (.record self) self z p.1 p.2
  let F (z : SNode) (a : Model.Node.AppendEntryInput) := appendEntry ⟨n⟩ self z a.content >>= a.flushes.foldlM f
  let G (z : Model.Node.NodeState) (a : Model.Node.AppendEntryInput) := Model.Node.appendEntry (.record self) self z a.content >>= a.flushes.foldlM g
  have fold := foldSteps (I := I) (B := B) (d := d) (σ := σ) (e := e) xs F G (by
    intro a ha z l hz
    apply nodeSeq (appendOne hz hid (within a ha).1)
    · intro z k hk
      apply foldSteps a.flushes f g _ _ hk
      · intro p hp z k he; exact sendEntries he hid ((within a ha).2 _ hp) ⟨TmWF.int,trivial⟩ rfl
      · intro p hp z t hr; exact Concrete.send_congr hr (.record self) self _ _ ((within a ha).2 _ hp)
    · intro z t ht; exact Concrete.agree_fold a.flushes ht (fun p hp _ _ hr => Concrete.send_congr hr (.record self) self _ _ ((within a ha).2 _ hp))) (by
    intro a ha z t hr
    apply Concrete.agree_bind (Concrete.appendOne_congr hr (.record self) self _ (within a ha).1)
    intro _ _ he; apply Concrete.agree_fold a.flushes he
    exact fun p hp _ _ hr => Concrete.send_congr hr (.record self) self _ _ ((within a ha).2 _ hp)) hs
  have run := nodeSeq (f := fun z => advanceCommit ⟨n⟩ z self) (g := fun z => Model.Node.advanceCommit (.record self) z self)
    fold (fun _ _ h => advance h hid) (fun _ _ h => Concrete.advance_congr h (.record self) self)
  have ret := isRetiredCommitted_spec hs hid
  have gate := Bit.three (roleBit hs .primary) (Bit.neg ⟨ret.2,ret.1⟩) (a := _) (c := Tm.bool !xs.isEmpty) (z := !xs.isEmpty) ⟨TmWF.bool,rfl⟩ true
  have eq : (decide (state.role = .primary) && (!decide (state.isRetiredCommitted self) && !xs.isEmpty)) =
      decide (state.role = .primary ∧ ¬ state.isRetiredCommitted self ∧ xs ≠ []) := by cases xs <;> simp
  unfold appendBatch Model.Node.appendBatch
  (iterate 4 apply readSim); apply unitSeq
    (guardSim _ gate.1 (gate.2.trans (congrArg Value.bool eq)))
  apply run.congr _ rfl
  intro eff
  have inner (a : Model.Node.AppendEntryInput) (z : SNode) :
      forIn a.flushes z (fun p acc => match p with | (peer,k) => do let out ← Gen.sendEntries ⟨n⟩ self acc peer (.int k); pure (.yield out)) =
      a.flushes.foldlM f z := by apply yields
  simp only [inner,← bind_assoc]; rw [yields]

end Simulation

theorem act_spec {s : SNode} {L self} (hs : NodeEnc I B d σ e n L s) (hid : self < n)
    (input : Model.Node.Input) (hw : InputWithin n input)
    : ∃ bound,
        StepSimulates I B d σ e n bound (Gen.act ⟨n⟩ self s input)
          (Model.Node.act (.record self) self (decodeNode σ e n s) input) := by
  cases input with
  | initAsBackup xs => exact act_snapshot_spec hs xs hw
  | sendEntries dst stop => exact act_sendEntries_spec hs hid hw
  | append xs => exact (Simulation.batch hs hid xs hw).finish
  | nominateSuccessor => exact act_nominateSuccessor_spec hs hid
  | timeout t =>
      cases t with
      | election => exact act_election_spec hs hid
      | checkQuorum => exact act_checkQuorum_spec hs hid

namespace Receivers

open Simulation

private theorem singleReply {s : SNode} {m : SMsg} {L self src : Nat}
    {t : Model.Node.NodeState} {r : Model.Node.Message} {a : EM SNode}
    {b : Model.Node.NodeEffect Model.Node.NodeState}
    (spec : StepSimulates I B d σ e n L a b)
    (sy : RunAt d a (sendE m src >>= fun _ => pure s))
    (co
      : b
        = ((CCF.Capabilities.record self : Model.Node.Caps).send r src
            >>= fun _ => pure t))
    : NodeSim I B d σ e n a b := by
  have node := spec.stateEnc; rw [sy] at node
  have msg := spec.messages (.bool true) src m (by rw [sy]; change _ ∈ #[(Tm.bool true,src,m)]; simp)
  have h := spec.success t {outgoing := [⟨self,src,r⟩]} (by rw [co]; rfl)
  rw [sy] at h; change NodeStateEqOn n (decodeNode σ e n s) t ∧ [(src,decodeMessage σ e n m)] = [(src,r)] at h
  have packet := congrArg Prod.snd (List.cons.inj h.2).1
  exact (unitSeq (f := fun _ => pure s) (g := fun _ => pure t)
          (sendSim msg self src packet) (nodeReturn node h.1)).congr
    sy co

private theorem requestVotes {s : SNode} {m : SMsg} {L self src} (pre : Bool)
    (hs : NodeEnc I B d σ e n L s) (hm : MsgEnc I B d σ e n L m) (srcN : src < n)
    : NodeSim I B d σ e n
        ((if pre then Gen.handleRequestPreVoteRequest else Gen.handleRequestVoteRequest)
          ⟨n⟩ s src m)
        ((if pre then
            Model.Node.handleRequestPreVoteRequest
          else
            Model.Node.handleRequestVoteRequest)
          (.record self) (decodeNode σ e n s) src
          (voteRequestView (σ := σ) (e := e) m)) := by
  cases pre
  · apply singleReply (self := self) (src := src) (requestVote_spec hs hm srcN) (fun _ => rfl) rfl
  · apply singleReply (self := self) (src := src) (requestPreVote_spec hs hm) (fun _ => rfl) rfl

private theorem termTest {s : SNode} {m : SMsg} {L} (hs : NodeEnc I B d σ e n L s)
    (hm : MsgEnc I B d σ e n L m)
    : Bit I B d σ e (eqT m[M_TERM]! s.ct d)
        (decide ((num σ e m[M_TERM]!).toNat = (decodeNode σ e n s).currentTerm)) := by
  have t := headerInt hm (j := M_TERM) (by decide) rfl
  have ct := hs.integers s.ct (by simp)
  refine ⟨
    wf_eq (.inl rfl) t.1.wf ct.wf,?_
  ⟩; rw [eval_eq,actual_nat t.1.sorted t.2,actual_nat ct.sorted hs.naturals.1]
  change Value.bool ((Int.ofNat (num σ e m[M_TERM]!).toNat) == Int.ofNat (decodeNode σ e n s).currentTerm) = _
  congr 1; apply Bool.eq_iff_iff.mpr; simp only [beq_iff_eq,decide_eq_true_eq]; exact Int.natCast_inj

private theorem propose {s : SNode} {m : SMsg} {L self} (hs : NodeEnc I B d σ e n L s)
    (hm : MsgEnc I B d σ e n L m) (hid : self < n)
    : NodeSim I B d σ e n (Gen.handleProposeRequestVoteRequest ⟨n⟩ s self m[M_TERM]!)
        (Model.Node.handleProposeRequestVoteRequest (.record self) (decodeNode σ e n s)
          self (num σ e m[M_TERM]!).toNat) := by
  have gate := Bit.and2 (termTest hs hm) (canStart hs hid)
  apply (nodeBranch (candidate hs hid) (nodeReturn hs (NodeStateEqOn.refl ..)) gate.1 gate.2).congr
  · intro st; unfold Gen.handleProposeRequestVoteRequest; repeat rw [runAt_read]; rfl
  · unfold Model.Node.handleProposeRequestVoteRequest; simp only [Bool.and_eq_true,decide_eq_true_eq]

private theorem headerBit {m : SMsg} {L j} (hm : MsgEnc I B d σ e n L m)
    (hj : j < msgHeaderSorts.size) (sort : msgHeaderSorts[j]! = .bool)
    : Bit I B d σ e m[j]! (m[j]!.eval σ e).b := by
  have w := hm.wf.field j (show j < (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr).size by simp; omega)
  rw [append_at _ _ hj,sort] at w
  exact ⟨w,value_bool (sort ▸ hm.header j hj)⟩

private def recordVote (pre : Bool) (s : SNode) (src : Nat) : SNode :=
  if pre then {s with pv := s.pv.insert src} else {s with votes := s.votes.insert src}

private def counted (pre : Bool) (s : Model.Node.NodeState) (src : Nat)
    : Model.Node.NodeState :=
  if pre then
    {s with preVotesGranted := insert src s.preVotesGranted}
  else
    {s with votesGranted := insert src s.votesGranted}

private theorem recordVote_spec {s : SNode} {L src} (hs : NodeEnc I B d σ e n L s)
    (srcN : src < n) (pre : Bool)
    : NodeEnc I B d σ e n L (recordVote pre s src)
      ∧ decodeNode σ e n (recordVote pre s src)
        = counted pre (decodeNode σ e n s) src := by
  have ins (v : SSet) (hv : v ∈ [s.votes,s.pv]) : VecEnc I B d σ e n .bool (v.insert src) := by
    have a := hs.votes v hv
    exact ⟨by simpa [SSet.insert,Array.set!_eq_setIfInBounds] using a.1,set_all a.2 (enc_bool true) _⟩
  cases pre
  all_goals
    constructor
    · refine {hs with votes := ?_}
      intro v hv; simp only [recordVote,Bool.false_eq_true,ite_true,ite_false,List.mem_cons,List.not_mem_nil,or_false] at hv
      rcases hv with rfl|rfl <;> first | exact ins _ (by simp) | exact hs.votes _ (by simp)
    · simp [recordVote,counted,decodeNode,decode_insert σ e (show src < s.votes.size by rw [(hs.votes _ (by simp : s.votes ∈ [s.votes,s.pv])).1]; exact srcN),
        decode_insert σ e (show src < s.pv.size by rw [(hs.votes _ (by simp : s.pv ∈ [s.votes,s.pv])).1]; exact srcN)]

private def responseView (σ e : Assignment) (m : SMsg) : Model.Node.RequestVoteResponse :=
  ⟨(num σ e m[M_TERM]!).toNat,(m[M_GRANTED]!.eval σ e).b⟩

private theorem voteReply {s : SNode} {m : SMsg} {L self src} (pre : Bool)
    (hs : NodeEnc I B d σ e n L s) (hm : MsgEnc I B d σ e n L m) (hid : self < n)
    (srcN : src < n)
    : NodeSim I B d σ e n
        ((if pre then Gen.handleRequestPreVoteResponse else Gen.handleRequestVoteResponse)
          ⟨n⟩ self s src m)
        ((if pre then
            Model.Node.handleRequestPreVoteResponse
          else
            Model.Node.handleRequestVoteResponse)
          (.record self) self (decodeNode σ e n s) src (responseView σ e m)) := by
  have gate (r : Model.Node.Role) := Bit.three (roleBit hs r) (termTest hs hm) (headerBit hm (j := M_GRANTED) (by decide) rfl) true
  obtain ⟨enc,eq⟩ := recordVote_spec hs srcN pre
  cases pre
  · have yes := elect enc hid
    apply (nodeBranch yes (nodeReturn hs (NodeStateEqOn.refl ..)) (gate .candidate).1 (gate .candidate).2).congr
    · intro st; simp only [Bool.false_eq_true,ite_false,Gen.handleRequestVoteResponse]; repeat rw [runAt_read]; rfl
    · unfold Model.Node.handleRequestVoteResponse; simp only [eq,Bool.and_eq_true,decide_eq_true_eq,ite_true]; rfl
  · let z := recordVote true s src
    have qu := activeQuorum enc z.pv (by simp [z])
    have yes := nodeBranch (candidate enc hid) (nodeReturn enc (NodeStateEqOn.refl ..)) qu.1 qu.2
    apply (nodeBranch (a := do let cfg ← liftM (z.activeConfigurations ⟨n⟩); sif (← hasQuorum ⟨n⟩ cfg z.pv) (becomeCandidate ⟨n⟩ z self) (pure z))
      (yes.congr (by intro st; repeat rw [runAt_read]; rfl) rfl) (nodeReturn hs (NodeStateEqOn.refl ..)) (gate .preVoteCandidate).1 (gate .preVoteCandidate).2).congr
    · intro st; simp only [ite_true,Gen.handleRequestPreVoteResponse]; repeat rw [runAt_read]; rfl
    · unfold Model.Node.handleRequestPreVoteResponse; simp only [eq,Bool.and_eq_true,decide_eq_true_eq,ite_true]
      change (if _ then _ else _) = (if _ then _ else _); congr 1
      dsimp only [z]; rw [show decodeSet σ e (recordVote true s src).pv = (counted true (decodeNode σ e n s) src).preVotesGranted from congrArg Model.Node.NodeState.preVotesGranted eq]
      rfl

private theorem numMin (a b : Tm) : num σ e (minT a b d) = min (num σ e a) (num σ e b) :=
  eval_min ..

private theorem numMax (a b : Tm) : num σ e (maxT a b d) = max (num σ e a) (num σ e b) :=
  eval_max ..

theorem findHighestPossibleMatch_spec {l : SList} {index term : Tm} {i t : Nat}
    (hl : LogEnc I B d σ e n l) (wi : TmWF I B d index .int) (wt : TmWF I B d term .int)
    (ei : num σ e index = i) (et : num σ e term = t)
    : let k := Gen.findHighestPossibleMatch l index term d
      k.eval σ e = .int (Model.Node.findHighestPossibleMatch (decodeLog σ e n l) i t)
      ∧ TmWF I B d k .int := by
  let bound := min i (decodeLog σ e n l).length
  let pre (j : Tm) := do andL [← lt (.int 0) j, ← le (← termAt l j) term]
  have val := fold_max_indices (σ := σ) (e := e) (d := d) (minT index l.len d) bound pre
    (fun j => decide (j>0 ∧ Model.Node.termAt (decodeLog σ e n l) j ≤ t))
    (by rw [numMin,ei,log_length hl]; omega) (by
      intro j
      have h := (Under.refl e d).child (.int j)
      obtain ⟨hl',el⟩ := under_log hl (.one .int) h
      have termv := termAt_spec hl' (i := j) (k := boundVar d .int) (by simp [num])
      let env := assign e d (.int j)
      have ev₁ : (lt (.int 0) (boundVar d .int) (d+1)).eval σ env = .bool (decide (0<j)) := by simp [env]
      have ev₂ : (le (termAt l (boundVar d .int) (d+1)) term (d+1)).eval σ env = .bool (decide (Model.Node.termAt (decodeLog σ e n l) j ≤ t)) := by
        rw [eval_le,termv,el,h.eval σ wt]; change Value.bool (decide ((_ : Int) ≤ num σ e term)) = _; rw [et]; simp
      have ev := eval_two_and σ env (d+1) ev₁ ev₂
      exact (congrArg Value.b ev).trans (Bool.decide_and ..).symm)
  refine ⟨?_,?_⟩
  · unfold Model.Node.findHighestPossibleMatch
    simpa only [decide_eq_true_eq,bound,Gen.findHighestPossibleMatch,reader_bind,pre] using val
  · let ext := Extends.one (B := B) (D := d) .int
    change TmWF I B d (foldMax (.int 0) (minT index l.len d) pre pure (.int 0) d) .int
    exact wf_foldMax .int (wf_min wi hl.wf.len) (wf_two_and (wf_lt .int (wf_fresh .int)) (wf_le (wf_termAt (lift_listWF hl.wf ext) (wf_fresh .int)) (wt.weaken ext.depth ext.slot))) (wf_fresh .int) .int

private theorem setMatch {s : SNode} {L j stop : Nat} {last : Tm}
    (hs : NodeEnc I B d σ e n L s) (hd : j < n) (ht : TermEnc I B d σ e .int last)
    (hv : num σ e last = stop) (bound : stop ≤ L)
    : let next := {s with mi := s.mi.set! j last}
      NodeEnc I B d σ e n L next
      ∧ decodeNode σ e n next
        = {
          (decodeNode σ e n s) with
            matchIndex := CCF.Function.update (decodeNode σ e n s).matchIndex j stop
        } := by
  obtain ⟨⟨w,enc⟩,nonneg⟩ := hs.peers s.mi (by simp)
  have width : (s.mi.set! j last).size = n := by simp [Array.set!_eq_setIfInBounds,w]
  refine ⟨{hs with peers := ?_,matchBound := ?_},?_⟩
  · intro xs hx; simp only [List.mem_cons,List.not_mem_nil,or_false] at hx
    rcases hx with rfl | rfl
    · exact hs.peers s.sent (by simp)
    · exact ⟨⟨width,set_all enc ht j⟩,set_all nonneg (by rw [hv]; omega) j⟩
  · exact set_all hs.matchBound (by rw [hv]; omega) j
  · simp only [decodeNode,Model.Node.NodeState.mk.injEq,and_true,true_and]; funext i; by_cases hi : i < n
    · rw [peer_at (width ▸ hi),CCF.Function.update,peer_at (w ▸ hi),setField_at s.mi (w ▸ hi) j last]
      by_cases eq : j=i
      · subst i; simp [hv]
      · simp [eq,Ne.symm eq]
    · have h : ¬ i < s.mi.size := by rwa [w]
      simp [CCF.Function.update,show i ≠ j by omega,decodePeer,evalFields,h]

private def appendResponse (σ e : Assignment) (m : SMsg)
    : Model.Node.AppendEntriesResponse :=
  {
    term := (num σ e m[M_TERM]!).toNat,
    success := (m[M_SUCCESS]!.eval σ e).b,
    lastLogIndex := (num σ e m[M_LAST_LOG]!).toNat
  }

private theorem appendReply {s : SNode} {m : SMsg} {L self src}
    (hs : NodeEnc I B d σ e n L s) (hm : MsgEnc I B d σ e n L m) (hid : self < n)
    (srcN : src < n)
    : NodeSim I B d σ e n (Gen.handleAppendEntriesResponse ⟨n⟩ self s src m)
        (Model.Node.handleAppendEntriesResponse (.record self) self (decodeNode σ e n s)
          src (appendResponse σ e m)) := by
  let state := decodeNode σ e n s
  let resp := appendResponse σ e m
  have i := headerInt hm (j := M_LAST_LOG) (by decide) rfl
  have t := headerInt hm (j := M_TERM) (by decide) rfl
  have last : num σ e m[M_LAST_LOG]! = resp.lastLogIndex := (Int.toNat_of_nonneg i.2).symm
  have term : num σ e m[M_TERM]! = resp.term := (Int.toNat_of_nonneg t.2).symm
  have ⟨se,sval,_⟩ := sendFrontier hs srcN
  have ⟨⟨mw,mf⟩,mn⟩ := hs.peers s.mi (by simp)
  have mem : s.mi[src]! ∈ s.mi := by simp [getElem!_pos,Array.getElem_mem,mw ▸ srcN]
  have matched : num σ e s.mi[src]! = state.matchIndex src := by
    change _ = (decodePeer (evalFields σ e s.mi) src : Int); rw [peer_at (mw ▸ srcN)]; exact (Int.toNat_of_nonneg (mn _ mem)).symm
  let v := maxT s.mi[src]! m[M_LAST_LOG]! d
  let acknowledged := max (state.matchIndex src) resp.lastLogIndex
  have vv : num σ e v = acknowledged := by change num σ e (maxT _ _ d) = _; rw [numMax,matched,last]; omega
  have cap := hm.indices M_LAST_LOG (by simp)
  obtain ⟨ae,av⟩ := setMatch hs srcN (enc_max (mf _ mem) i.1) vv (by have := hs.matchBound _ mem; omega)
  have retry := findHighestPossibleMatch_spec hs.log i.1.wf t.1.wf last term
  let k := Gen.findHighestPossibleMatch s.log m[M_LAST_LOG]! m[M_TERM]! d
  let ix := Model.Node.findHighestPossibleMatch state.log resp.lastLogIndex resp.term
  let stop := max (min ix (state.sentIndex src)) (state.matchIndex src)
  let value := maxT (minT k s.sent[src]! d) s.mi[src]! d
  have kval : num σ e k = ix := congrArg Value.i retry.1
  have fval : num σ e s.sent[src]! = state.sentIndex src := sval
  have vval : num σ e value = stop := by change num σ e (maxT _ _ d) = _; rw [numMax,numMin,kval,fval,matched]; dsimp only [stop]; omega
  obtain ⟨fe,fv⟩ := set_sent hs srcN (enc_max (enc_min ⟨retry.2,by rw [retry.1]; trivial⟩ se) (mf _ mem)) vval
    (by have h := (sendFrontier hs srcN).2.2; rw [fval] at h; have j := hs.matchBound _ mem; rw [matched] at j; exact Nat.max_le.mpr ⟨Nat.le_trans (Nat.min_le_right ..) (by omega),by omega⟩)
  have skip := nodeReturn hs (NodeStateEqOn.refl ..)
  let step (li : Tm) := advanceCommit ⟨n⟩ {s with mi := s.mi.set! src li} self
  let ack (c : Tm) := liftM (maxT s.mi[src]! m[M_LAST_LOG]!) >>= fun k => sif c (step k) (pure s)
  have yes := nodeBranch (advance ae hid) skip (termTest hs hm).1 (termTest hs hm).2
  have no := (nodeReturn fe (t := {state with sentIndex := CCF.Function.update state.sentIndex src stop}) (by unfold Same; rw [fv]; rfl)).congr (a' := do let k ← liftM (Gen.findHighestPossibleMatch s.log m[M_LAST_LOG]! m[M_TERM]!); let i ← liftM (minT k s.sent[src]!); let q ← liftM (maxT i s.mi[src]!); pure {s with sent := s.sent.set! src q}) (fun _ => rfl) rfl
  have out := nodeBranch (readSim (eqT m[M_TERM]! s.ct) ack (readSim (maxT s.mi[src]! m[M_LAST_LOG]!) (fun k => sif (eqT m[M_TERM]! s.ct d) (step k) (pure s)) yes)) no (headerBit hm (j := M_SUCCESS) (by decide) rfl).1 (headerBit hm (j := M_SUCCESS) (by decide) rfl).2
  have gate := Bit.neg (roleBit hs .primary)
  apply (nodeBranch skip out gate.1 gate.2).congr
  · intro st; unfold Gen.handleAppendEntriesResponse; repeat rw [runAt_read]; rfl
  · unfold Model.Node.handleAppendEntriesResponse; simp only [av,Bool.not_eq_true',decide_eq_false_iff_not,decide_eq_true_eq]
    simp only [bne_iff_ne]; rfl

def appendRequest (σ e : Assignment) (n : Nat) (m : SMsg)
    : Model.Node.AppendEntriesRequest :=
  ⟨
    (num σ e m[M_TERM]!).toNat,(num σ e m[M_PREV]!).toNat,(num σ e m[M_PREV_TERM]!).toNat,
    decodeLog σ e n (msgEntries m),(num σ e m[M_PRIMARY_COMMIT]!).toNat
  ⟩

private theorem cellSort {l : SList} (h : LogEnc I B d σ e n l) {f}
    (hf : f < (Ctx.entrySrts ⟨n⟩).size) (i : Int)
    : (cell σ e l f i).hasSort (Ctx.entrySrts ⟨n⟩)[f]! :=
  hasSort_atIdx (h.sorted f hf) _

private theorem spliceEnc {a b : SList} (ha : LogEnc I B d σ e n a)
    (hb : LogEnc I B d σ e n b)
    : LogEnc I B d σ e n (splice a b d) := by
  have hw := wf_splice ha.wf hb.wf
  have len : num σ e (splice a b d).len = num σ e a.len + num σ e b.len := eval_add ..
  refine ⟨
    hw,
    ha.offset,
    ⟨
      (enc_add (a := a.len) (b := b.len) (I := I) (B := B) (d := d)
        ⟨ha.wf.len,ha.length.1⟩ ⟨hb.wf.len,hb.length.1⟩).sorted,
      by rw [len]; have := ha.length.2; have := hb.length.2; omega
    ⟩,?_,?_
  ⟩
  · intro f hf; have af := ha.wf.width ▸ hf; have bf := hb.wf.width ▸ hf
    change ((splice a b d).arrs[f]!.eval σ e).hasSort _
    have arr : ∃ g, ((splice a b d).arrs[f]!.eval σ e) = Value.arr g := by
      simp only [splice,zipAt _ af bf]; exact ⟨_,rfl⟩
    obtain ⟨g,eg⟩ := arr; rw [eg]; intro k
    let j := k - num σ e a.off
    have key : g k = cell σ e (splice a b d) f j := by
      unfold cell; rw [eg]; change g k = g (num σ e a.off+j); congr 1; dsimp only [j]; omega
    rw [key,splice_cell σ e ha.wf hb.wf hf]; split <;> first | exact cellSort ha hf _ | exact cellSort hb hf _
  · intro j hj
    let row := fun (l : SList) (i : Int) => rowAt σ e l i
    have rowEq : rowAt σ e (splice a b d) j = if (j:Int) < num σ e a.len then row a j else row b (j - num σ e a.len) := by
      apply Array.ext
      · split <;> simp [row,hw.width,ha.wf.width,hb.wf.width]
      · intro f hf wf; have key : f < (Ctx.entrySrts ⟨n⟩).size := by simpa [hw.width] using hf
        rw [← getElem!_pos _ f hf,rowAt_field σ e _ _ (hw.width ▸ key),splice_cell σ e ha.wf hb.wf key,← getElem!_pos _ f wf]
        split <;> simp only [row,rowAt_field σ e a _ (ha.wf.width ▸ key),rowAt_field σ e b _ (hb.wf.width ▸ key)]
    rw [rowEq]; split
    · apply ha.masked; omega
    · have h : j-num σ e a.len = (((j-(num σ e a.len).toNat : Nat) : Int)) := by have := ha.length.2; omega
      rw [h]; apply hb.masked; rw [len] at hj; have := ha.length.2; omega

theorem appendLog_spec {a b : SList} (ha : LogEnc I B d σ e n a)
    (hb : LogEnc I B d σ e n b)
    : LogEnc I B d σ e n (a.append b d)
      ∧ decodeLog σ e n (a.append b d) = decodeLog σ e n a ++ decodeLog σ e n b := by
  refine ⟨?_,decodeLog_append σ e ha hb⟩
  have small (k : Nat) (hk : k ≤ (num σ e b.len).toNat) : LogEnc I B d σ e n (appendSmall a b k d) := by
    induction k with
    | zero => exact ha
    | succ k ih =>
        have hr := wf_get (i := .int k) hb.wf TmWF.int
        have ev : evalFields σ e (b.get (.int k) d) = rowAt σ e b k := eval_get ..
        have h := pushRow (ih (by omega)) hr (by
          intro f hf; rw [← evalFields_getBang,ev,rowAt_field σ e b _ (hb.wf.width ▸ hf)]; exact cellSort hb hf _) (by rw [ev]; exact hb.masked k (by omega))
        simpa only [appendSmall,List.range_succ,List.foldl_append,List.foldl_cons,
          List.foldl_nil,snocAt]
          using h.1
  rw [append_cases]; split
  · exact ha
  · rename_i k _ hk; split
    · apply small; simp [num,hk]
    · exact spliceEnc ha hb
  · exact spliceEnc ha hb

private theorem foldFirstNat (lo hi fallback : Tm) (pred term : Tm → GM Tm)
    (start count : Nat) (p : Nat → Bool) (v : Nat → Nat) (defval : Nat)
    (lower : num σ e lo = start) (span : (num σ e hi - num σ e lo + 1).toNat = count)
    (fp : ∀ j < count, (atBound σ e d pred (start + j : Nat)).b = p j)
    (fv : ∀ j < count, atBound σ e d term (start + j : Nat) = .int (v j))
    (ff : fallback.eval σ e = .int defval)
    : (foldFirst lo hi pred term fallback d).eval σ e
      = .int ((((List.range count).find? p).map v).getD defval) := by
  rw [eval_foldFirst,eval_foldWith]
  change (((((List.range ((num σ e hi - num σ e lo + 1).toNat)).map (fun i : Nat => num σ e lo + (i:Int))).find? (fun i => (atBound σ e d pred i).b)).map (atBound σ e d term)).getD (fallback.eval σ e)) = _
  rw [span,lower,List.find?_map,Option.map_map,ff]
  let g (j : Nat) := (start:Int)+j
  have f := find_congr (List.range count) (p := fun j => (atBound σ e d pred (g j)).b) (q := p)
    (fun j hj => fp j (List.mem_range.mp hj))
  change (((List.range count).find? (fun j => (atBound σ e d pred (g j)).b)).map (fun j => atBound σ e d term (g j))).getD _ = _
  rw [f]
  cases h : (List.range count).find? p with
  | none => rfl
  | some j => exact fv j (List.mem_range.mp (List.mem_of_find?_eq_some h))

private theorem conflictChoice (xs ys : List Model.Node.Entry) (prev : Nat)
    : let pairs := xs.zip ys
      letI : Inhabited Model.Node.Entry := ⟨⟨0,.signature⟩⟩
      ((pairs.zipIdx (prev + 1)).find? (fun ((a,b),_) => a.term != b.term)).map Prod.snd
      = (((List.range (min xs.length ys.length)).find?
            (fun i => xs[i]!.term != ys[i]!.term)).map
          (fun i => prev + i + 1)) := by
  dsimp only
  letI : Inhabited Model.Node.Entry := ⟨⟨0,.signature⟩⟩
  have eq : (xs.zip ys).zipIdx (prev+1) = (List.range (min xs.length ys.length)).map (fun i => ((xs[i]!,ys[i]!),prev+i+1)) := by
    apply List.ext_getElem
    · simp
    · intro i hi _
      have key : i < min xs.length ys.length := by simpa using hi
      simp [Nat.lt_of_lt_of_le key (Nat.min_le_left ..),Nat.lt_of_lt_of_le key (Nat.min_le_right ..)]; omega
  rw [eq,List.find?_map,Option.map_map]; rfl

theorem firstTermConflictIndex_spec {s : SNode} {m : SMsg} {L}
    (hs : NodeEnc I B d σ e n L s) (hm : MsgEnc I B d σ e n L m)
    : let opt := Gen.firstTermConflictIndex s m d
      let concrete :=
        Model.Node.firstTermConflictIndex (decodeNode σ e n s) (appendRequest σ e n m)
      optionValue σ e opt = concrete.map (fun i : Nat => Value.int i)
      ∧ OptWF I B d .int opt
      ∧ opt.val.eval σ e = .int (concrete.getD 0) := by
  let prev := m[M_PREV]!
  let k := (num σ e prev).toNat
  have idx := headerInt hm (j := M_PREV) (by decide) rfl
  have iv : num σ e prev = k := (Int.toNat_of_nonneg idx.2).symm
  let tl := s.log.drop prev d
  let inc := msgEntries m
  obtain ⟨ht,dt⟩ := drop_spec hs.log idx.1 iv
  let xs := decodeLog σ e n tl
  let ys := decodeLog σ e n inc
  let count := min xs.length ys.length
  let hi := addK (minT tl.len inc.len d) (-1) d
  let pred (j : Tm) := do neT (← tl.getF j E_TERM) (← inc.getF j E_TERM)
  let val (j : Tm) := do addK (← addT prev j) 1
  let find := foldFirst (.int 0) hi pred val (.int 0) d
  letI : Inhabited Model.Node.Entry := ⟨⟨0,.signature⟩⟩
  let p (i : Nat) := xs[i]!.term != ys[i]!.term
  let found := ((List.range count).find? p).map (fun j => k+j+1)
  have key : num σ e (minT tl.len inc.len d) = count := by rw [numMin,show num σ e tl.len = xs.length from log_length ht,show num σ e inc.len = ys.length from log_length hm.entries]; dsimp only [count]; omega
  have span : (num σ e hi - num σ e (.int 0) + 1).toNat = count := by
    change (((addK _ (-1) d).eval σ e).i-0+1).toNat = _; rw [eval_addK]; change (num σ e (minT tl.len inc.len d)+ -1 - 0 + 1).toNat = _; rw [key]; omega
  have ft : find.eval σ e = .int (found.getD 0) := by
    apply foldFirstNat (.int 0) hi (.int 0) pred val 0 count p (fun j => k+j+1) 0 rfl span _ _ rfl
    · intro j hj; rw [Nat.zero_add]
      have env := (Under.refl e d).child (.int j)
      have field {l : SList} (hl : LogEnc I B d σ e n l) (hj : j < (decodeLog σ e n l).length) :
          atBound σ e d (fun i => l.getF i E_TERM) j = .int (decodeLog σ e n l)[j]!.term := by
        have ⟨hl',el⟩ := under_log hl (.one .int) env
        unfold atBound; rw [eval_getF]; simp only [num,eval_boundVar,assign_here,int_i]
        rw [cell_at hl' (el ▸ hj) (width_term n),field_term]; simp [el,getElem!_pos,hj]
      have lx := field ht (Nat.lt_of_lt_of_le hj (Nat.min_le_left ..))
      have ly := field hm.entries (Nat.lt_of_lt_of_le hj (Nat.min_le_right ..))
      unfold atBound pred; simp only [reader_bind,neT,eval_not,eval_eq]
      rw [show (tl.getF (boundVar d .int) E_TERM (d+1)).eval σ _ = _ from lx,show (inc.getF (boundVar d .int) E_TERM (d+1)).eval σ _ = _ from ly]
      change (!((Int.ofNat xs[j]!.term) == Int.ofNat ys[j]!.term)) = (xs[j]!.term != ys[j]!.term)
      unfold bne; congr 1; apply Bool.eq_iff_iff.mpr; simp only [beq_iff_eq]; exact Int.natCast_inj
    · intro j _; rw [Nat.zero_add]; unfold atBound; dsimp only [val,reader_bind]
      have ev : (addT prev (boundVar d .int) (d+1)).eval σ (assign e d (.int j)) = .int ((k:Int)+j) := by
        have pv : prev.eval σ e = .int k := actual_nat idx.1.sorted idx.2
        have under := (Under.refl e d).child (.int j)
        exact eval_add_int σ _ _ ((under.eval σ idx.1.wf).trans pv) (by simp)
      exact eval_addK_int σ _ _ ev 1
  have concrete : Model.Node.firstTermConflictIndex (decodeNode σ e n s) (appendRequest σ e n m) = found := by
    unfold Model.Node.firstTermConflictIndex; change (((((decodeNode σ e n s).log.drop k).zip ys).zipIdx (k+1)).find? _).map _ = _
    rw [← show xs = (decodeNode σ e n s).log.drop k from dt]; exact conflictChoice xs ys k
  have w : TmWF I B d find .int := by
    apply wf_foldFirst (lo := .int 0) (hi := hi) (cond := pred) (val := val) (fallback := .int 0) .int (wf_addK (wf_min ht.wf.len hm.entries.wf.len) _) _ _ .int
    · exact wf_not (wf_eq (.inl rfl) (sort_term n ▸ wf_getF (lift_listWF ht.wf (.one .int)) (wf_fresh .int) (width_term n)) (sort_term n ▸ wf_getF (lift_listWF hm.entries.wf (.one .int)) (wf_fresh .int) (width_term n)))
    · exact wf_addK (wf_add (idx.1.wf.underBinder .int) (wf_fresh .int)) 1
  refine ⟨?_,⟨wf_lt TmWF.int w,w⟩,?_⟩
  rotate_left
  · rw [concrete]; exact ft
  change (if ((lt (.int 0) find d).eval σ e).b then some (find.eval σ e) else none) = _
  rw [concrete,eval_lt,ft]
  have opt (a : Option Nat) : let r := a.map (fun j => k+j+1); (if decide (0 < (r.getD 0 : Int)) then some (Value.int (r.getD 0)) else none) = r.map (fun i : Nat => Value.int i) := by
    cases a <;> simp <;> omega
  change (if decide (0 < (found.getD 0 : Int)) = true then some (Value.int (found.getD 0)) else none) = _
  exact opt _

private theorem tagBit {m : SMsg} {L} (hm : MsgEnc I B d σ e n L m) (k : Int)
    : Bit I B d σ e (eqK m[M_TAG]! k d) (num σ e m[M_TAG]! == k) := by
  have t := headerInt hm (j := M_TAG) (by decide) rfl
  exact ⟨wf_eqK t.1.wf _,by rw [eval_eqK,value_int t.1.sorted]; rfl⟩

/-- Dispatch after observing the term. For symbolic tags every constructed arm
    preserves encodings, while only the selected arm contributes visible sends. -/
private theorem dispatch {s : SNode} {m : SMsg} {L self src}
    (hs : NodeEnc I B d σ e n L s) (hm : MsgEnc I B d σ e n L m) (hid : self < n)
    (srcN : src < n)
    (ae
      : NodeSim I B d σ e n
          (Gen.handleAppendEntriesRequest ⟨n⟩ self src (Gen.observeTerm s m d) m)
          (Model.Node.handleAppendEntriesRequest (.record self) self src
            (decodeNode σ e n (Gen.observeTerm s m d)) (appendRequest σ e n m)))
    : NodeSim I B d σ e n (Gen.receive ⟨n⟩ self src s m)
        (Model.Node.receive (.record self) self src (decodeNode σ e n s)
          (decodeMessage σ e n m)) := by
  let state := decodeNode σ e n s
  let z : SNode := Gen.observeTerm s m d
  have ⟨observed,enc⟩ := observeTerm_spec hs hm
  have h := propose (s := z) enc hm hid
  have h := nodeBranch (voteReply (s := z) (src := src) true enc hm hid srcN) h (tagBit hm TAG_RPVR).1 (tagBit hm TAG_RPVR).2
  have h := nodeBranch (requestVotes (s := z) (self := self) true enc hm srcN) h (tagBit hm TAG_RPV).1 (tagBit hm TAG_RPV).2
  have h := nodeBranch (voteReply false enc hm hid srcN) h (tagBit hm TAG_RVR).1 (tagBit hm TAG_RVR).2
  have h := nodeBranch (requestVotes (self := self) false enc hm srcN) h (tagBit hm TAG_RV).1 (tagBit hm TAG_RV).2
  have h := nodeBranch (appendReply enc hm hid srcN) h (tagBit hm TAG_AER).1 (tagBit hm TAG_AER).2
  have h := nodeBranch ae h (tagBit hm TAG_AE).1 (tagBit hm TAG_AE).2
  have known := Bit.three (tagBit hm TAG_AER) (tagBit hm TAG_RVR) (tagBit hm TAG_RPVR) false
  have gate := Bit.and2 known (Bit.neg (setBit (eligiblePeers_spec hs hid) srcN))
  let inner : EM SNode := do
    let node ← liftM (observeTerm s m)
    let a ← liftM (eqK m[M_TAG]! TAG_AE); let b ← liftM (eqK m[M_TAG]! TAG_AER)
    let c ← liftM (eqK m[M_TAG]! TAG_RV); let f ← liftM (eqK m[M_TAG]! TAG_RVR)
    let j ← liftM (eqK m[M_TAG]! TAG_RPV); let k ← liftM (eqK m[M_TAG]! TAG_RPVR)
    sif a (handleAppendEntriesRequest ⟨n⟩ self src node m) <| sif b (handleAppendEntriesResponse ⟨n⟩ self node src m)
      <| sif c (handleRequestVoteRequest ⟨n⟩ node src m) <| sif f (handleRequestVoteResponse ⟨n⟩ self node src m)
      <| sif j (handleRequestPreVoteRequest ⟨n⟩ node src m) <| sif k (handleRequestPreVoteResponse ⟨n⟩ self node src m)
      <| handleProposeRequestVoteRequest ⟨n⟩ node self m[M_TERM]!
  have body := h.congr (a' := inner) (by intro eff; unfold inner; repeat rw [runAt_read]; rfl) rfl
  apply (nodeBranch (nodeReturn hs (NodeStateEqOn.refl ..)) body gate.1 gate.2).congr
  · intro eff; unfold Gen.receive; repeat rw [runAt_read]; rfl
  · have bg : decodeNode σ e n z = Model.Node.observeTerm state (decodeMessage σ e n m) := observed
    simp only [show decodeNode σ e n (Gen.observeTerm s m d) = _ from observed,bg]
    have lo := (headerInt hm (j := M_TAG) (by decide) rfl).2
    have hi : num σ e m[M_TAG]! ≤ 6 := hm.tag
    have cases : num σ e m[M_TAG]! = 0 ∨ num σ e m[M_TAG]! = 1 ∨ num σ e m[M_TAG]! = 2 ∨ num σ e m[M_TAG]! = 3 ∨ num σ e m[M_TAG]! = 4 ∨ num σ e m[M_TAG]! = 5 ∨ num σ e m[M_TAG]! = 6 := by omega
    unfold decodeMessage
    rcases cases with t|t|t|t|t|t|t <;> rw [t] <;> simp only [TAG_AE,TAG_AER,TAG_RV,TAG_RVR,TAG_RPV,TAG_RPVR,
      Model.Node.receive,Bool.and_eq_true,Bool.not_eq_true',decide_eq_false_iff_not,Bool.false_eq_true,ite_false,ite_true] <;> first | rfl | simp [state,appendResponse,responseView]

end Receivers

namespace Follower

open Model.Node

private def marker (self : Nat) (l : List Entry) :=
  Model.Node.firstLogIndexAfter l 0
    (fun x => decide (self ∈ x.metadata.retirementConfirmations))

private def search (p : Entry → Bool) (start : Nat) : List Entry → Option Nat
  | [] => none
  | x :: xs => if p x then some start else search p (start + 1) xs

private theorem search_ge {p : Entry → Bool} {start j : Nat} {xs : List Entry}
    (h : search p start xs = some j)
    : start ≤ j := by
  induction xs generalizing start with
  | nil => contradiction
  | cons x xs ih =>
      unfold search at h; split at h
      · cases h; exact Nat.le_refl _
      · exact Nat.le_trans (Nat.le_succ _) (ih h)

private theorem marker_search (self : Nat) (xs : List Entry)
    : marker self xs
      = search (fun x => decide (self ∈ x.content.metadata.retirementConfirmations)) 1
          xs := by
  let p (x : Entry) := decide (self ∈ x.content.metadata.retirementConfirmations)
  have general (ys : List Entry) (i : Nat) (hi : 0 < i) :
      ((ys.zipIdx i).find? (fun (x,j) => decide (0 < j) && p x)).map Prod.snd = search p i ys := by
    induction ys generalizing i with
    | nil => rfl
    | cons x ys ih =>
        cases px : p x <;> simp [List.zipIdx_cons,hi,px,search,ih _ (show 0<i+1 by omega)]
  exact general xs 1 (by decide)

private theorem marker_take (self : Nat) (xs : List Entry) (k : Nat)
    : marker self (xs.take k) = (marker self xs).filter (fun j => decide (j ≤ k)) := by
  rw [marker_search,marker_search]
  let p (x : Entry) := decide (self ∈ x.content.metadata.retirementConfirmations)
  have general (ys : List Entry) (i k : Nat) :
      search p i (ys.take k) = (search p i ys).filter (fun j => decide (j < i+k)) := by
    induction ys generalizing i k with
    | nil => simp [search]
    | cons x ys ih =>
        cases k with
        | zero =>
            cases he : search p i (x :: ys) with
            | none => rfl
            | some a =>
                have ha := search_ge he; simp [search,Option.filter,show ¬ a < i by omega]
        | succ k =>
            by_cases hit : p x = true
            · simp [List.take_succ_cons,search,hit,Option.filter,
                show i < i+(k+1) by omega]
            · simpa only [List.take_succ_cons,search,hit,Bool.false_eq_true,ite_false,show i+(k+1)=i+1+k by omega] using ih (i+1) k
  have compare : (fun j : Nat => decide (j<1+k)) = (fun j => decide (j≤k)) := by
    funext j; have h : (j<1+k) ↔ j≤k := by omega
    apply Bool.eq_iff_iff.mpr; simpa only [decide_eq_true_eq] using h
  simpa only [compare] using general xs 1 k

private def commit (self : Nat) (log : List Entry) (front : Nat → Nat) (k : Nat)
    (s : NodeState) :=
  ({s with log := log.take k} : NodeState).recordCommit self (front k)

private def frame (s : NodeState) := {s with log := [],commitIndex := 0}

private def hit (self : Nat) (log : List Entry) (front : Nat → Nat) (k : Nat) :=
  (marker self ((log.take k).take (front k))).isSome

private theorem commit_frame (self k : Nat) (log : List Entry) (front : Nat → Nat)
    (s : NodeState)
    : commit self log front k (frame s) = commit self log front k s := by rfl

private theorem commit_quiet (self k : Nat) (log : List Entry) (front : Nat → Nat)
    (s : NodeState) (h : s.retiredCommittedIndex.isSome ∨ hit self log front k = false)
    : commit self log front k s = {s with log := log.take k,commitIndex := front k} := by
  let l := log.take k
  let f := marker self (l.take (front k))
  change s.retiredCommittedIndex.isSome = true ∨ f.isSome = false at h
  have noneNotRetired (l : List Entry) (s : NodeState) (idx : Nat)
      : ¬ ({s with log := l,commitIndex := idx,retiredCommittedIndex := none}
            : NodeState).isRetiredCommitted
            self := by
    unfold NodeState.isRetiredCommitted NodeState.retirement; dsimp only
    cases retirementIndexInLog self l with
    | none => simp
    | some i =>
        simp only [Option.isSome_none,Bool.false_eq_true,ite_false]; split <;> simp; split <;> decide
  let next := {s with log := l,commitIndex := front k,retiredCommittedIndex := s.retiredCommittedIndex.orElse (fun _ => f)}
  change (if !s.retiredCommittedIndex.isSome ∧ next.isRetiredCommitted self then {next with role := .none,primaryKnown := false} else next) = _
  cases he : s.retiredCommittedIndex with
  | some i => simp [next,he,l]
  | none =>
      have hf : f = none := by cases z : f <;> simp_all
      simp [next,he,hf,noneNotRetired,l]

private theorem commit_latch (self k : Nat) (log : List Entry) (front : Nat → Nat)
    (s : NodeState) (h : hit self log front k = true)
    : (commit self log front k s).retiredCommittedIndex.isSome := by
  unfold commit NodeState.recordCommit; dsimp only; split <;>
    change (s.retiredCommittedIndex.orElse (fun _ => marker self ((log.take k).take (front k)))).isSome = true <;>
    cases s.retiredCommittedIndex <;> first | exact h | rfl

private theorem commit_idem (self k : Nat) (log : List Entry) (front : Nat → Nat)
    (s : NodeState)
    : commit self log front k (commit self log front k s)
      = commit self log front k s := by
  by_cases h : hit self log front k
  · rw [commit_quiet _ _ _ _ _ (.inl (commit_latch _ _ _ _ _ h))]
    unfold commit NodeState.recordCommit; dsimp only; split <;> rfl
  · rw [commit_quiet _ _ _ _ s (.inr (Bool.eq_false_iff.mpr h))]
    rw [commit_quiet _ _ _ _ _ (.inr (Bool.eq_false_iff.mpr h))]

/-- Every signature may advance the commit frontier, but only the first commit that
    sees a confirmation can change a field that survives the final commit. -/
private theorem compress (self : Nat) (log : List Entry) (front : Nat → Nat)
    (enabled : Nat → Bool) (ks : List Nat) (s : NodeState)
    : let c := commit self log front
      let endAt := log.length
      c endAt (ks.foldl (fun s j => if enabled j then c j s else s) s)
      = c endAt
          (c ((ks.find? (fun j => enabled j && hit self log front j)).getD endAt) s) := by
  let c := commit self log front
  let go (s : NodeState) (j : Nat) := if enabled j then c j s else s
  let walk (ks : List Nat) (s : NodeState) := c log.length (ks.foldl go s)
  have ce (j : Nat) {a b : NodeState} (eq : frame a = frame b) : c j a = c j b := by
    dsimp only [c]
    rw [← commit_frame self j log front a,← commit_frame self j log front b,eq]
  have same (ks : List Nat) {a b : NodeState} (h : frame a = frame b) : walk ks a = walk ks b := by
    induction ks generalizing a b with
    | nil => exact ce _ h
    | cons k ks ih =>
        apply ih (a := go a k) (b := go b k); unfold go; split
        · rw [ce _ h]
        · exact h
  have latched (ks : List Nat) (s : NodeState) (hs : s.retiredCommittedIndex.isSome) : walk ks s = c log.length s := by
    induction ks with
    | nil => rfl
    | cons k ks ih =>
        change walk ks (go s k) = _
        suffices h : frame (go s k) = frame s from (same ks h).trans ih
        unfold go; split
        · rw [show c k s = _ from commit_quiet self k log front s (.inl hs)]; rfl
        · rfl
  change walk ks s = _; induction ks with
  | nil => exact (commit_idem ..).symm
  | cons k ks ih =>
      change walk ks (go s k) = _; simp only [List.find?_cons]
      cases test : enabled k <;> cases hitK : hit self log front k <;> simp only [Bool.false_and,Bool.true_and,Option.getD_some]
      · simpa only [go,test,Bool.false_eq_true,ite_false] using ih
      · simpa only [go,test,Bool.false_eq_true,ite_false] using ih
      · apply Eq.trans (same ks (b := s) ?_) ih
        simp only [go,test,ite_true,c,commit_quiet self k log front s (.inr hitK)]; rfl
      · simpa only [go,test,ite_true]
          using latched ks (c k s) (commit_latch _ _ _ _ _ hitK)

private def frontier (log : List Entry) (base limit k : Nat) :=
  max base (Model.Node.maxCommittableIndexUpTo (log.take k) limit)

private theorem front_eq (log : List Entry) (base limit k : Nat)
    : frontier log base limit k
      = max base (Model.Node.maxCommittableIndexUpTo log (min k limit)) := by
  simp [frontier,Model.Node.maxCommittableIndexUpTo,List.take_take,Nat.min_comm]

private theorem front_mono {log : List Entry} {base limit i j : Nat} (h : i ≤ j)
    : frontier log base limit i ≤ frontier log base limit j := by
  have m := Consensus.Proofs.Ledger.maxCommittableIndexUpTo_mono (List.take_prefix_take_left (l := log) h) limit
  unfold frontier; omega

private theorem commit_fields (self k : Nat) (log : List Entry) (front : Nat → Nat)
    (s : NodeState)
    : let z := commit self log front k s
      z.log = log.take k ∧ z.commitIndex = front k ∧ z.currentTerm = s.currentTerm := by
  unfold commit NodeState.recordCommit; dsimp only; split <;> exact ⟨rfl,rfl,rfl⟩

private def nextCut (self : Nat) (log : List Entry) (front : Nat → Nat)
    (start count : Nat) :=
  ((List.range' start count).find?
    fun k => Model.Node.isSignatureAt log k && hit self log front k).getD
    log.length

/-- Normalize every concrete append to a step over the corresponding prefix of the
    final log before collapsing the intermediate commits. -/
private theorem concrete (self : Nat) (s : NodeState)
    (r : Model.Node.AppendEntriesRequest)
    : let tail := r.entries.drop (s.log.length - r.prevLogIndex)
      let log := s.log ++ tail
      let last := r.prevLogIndex + r.entries.length
      let atK := frontier log s.commitIndex (min r.primaryCommit last)
      let first := nextCut self log atK (s.log.length + 1) tail.length
      let z := commit self log atK log.length (commit self log atK first s)
      Model.Node.handleAppendEntiresFromPrimary self s r
      = (z,⟨z.currentTerm,true,last⟩) := by
  let tail := r.entries.drop (s.log.length-r.prevLogIndex)
  let log := s.log ++ tail
  let last := r.prevLogIndex+r.entries.length
  let limit := min r.primaryCommit last
  let atK := frontier log s.commitIndex limit
  let c := commit self log atK
  let finish (a : NodeState) := a.recordCommit self (max a.commitIndex (Model.Node.maxCommittableIndexUpTo a.log limit))
  let step (a : NodeState) (x : Entry) := let z := {a with log := a.log ++ [x]}; if x.content.isSignature then finish z else z
  let tick (a : NodeState) (k : Nat) := if Model.Node.isSignatureAt log k then c k a else a
  have ce (k : Nat) {a b : NodeState} (h : frame a = frame b) : c k a = c k b :=
    (commit_frame self k log atK a).symm.trans ((congrArg (c k) h).trans (commit_frame ..))
  have fin (k : Nat) (a : NodeState) (lg : a.log = log.take k) (lb : s.commitIndex ≤ a.commitIndex) (ub : a.commitIndex ≤ atK k) : finish a = c k a := by
    have eq : max a.commitIndex (Model.Node.maxCommittableIndexUpTo a.log limit) = atK k := by
      rw [lg]; dsimp only [atK,frontier] at ub ⊢; omega
    have ez : ({a with log := log.take k} : NodeState) = a := by rw [← lg]
    unfold finish c commit; rw [ez,eq]
  have walk (ys seen : List Entry) (whole : log = seen ++ ys) (a b : NodeState) (lg : a.log = seen)
      (eq : frame a = frame b) (lb : s.commitIndex ≤ a.commitIndex) (ub : a.commitIndex ≤ atK seen.length) :
      finish (ys.foldl step a) = c log.length ((List.range' (seen.length+1) ys.length).foldl tick b) := by
    induction ys generalizing seen a b with
    | nil =>
        simp only [List.append_nil] at whole; simp only [List.foldl_nil,List.length_nil,List.range'_zero]
        exact (fin _ a
                (by simp [whole,lg])
                lb
                (by rw [whole]; exact ub)).trans
          (ce _ eq)
    | cons x ys ih =>
        let j := seen.length+1
        let z := {a with log := seen ++ [x]}
        have full : log = (seen ++ [x]) ++ ys := by simpa [List.append_assoc] using whole
        have before : j = (seen ++ [x]).length := by simp [j]
        have plen : log.take j = seen ++ [x] := by rw [before,full]; exact List.take_left
        have sig : Model.Node.isSignatureAt log j = x.content.isSignature := by
          simp [j,Model.Node.isSignatureAt,Model.Node.entryAt?,whole]
        have upper : a.commitIndex ≤ atK j := Nat.le_trans ub (front_mono (Nat.le_succ _))
        have fz : finish z = c j z := fin j z plen.symm lb upper
        have base : frame z = frame b := eq
        simp only [List.foldl_cons,List.length_cons,List.range'_succ]
        change finish (ys.foldl step (step a x)) = c log.length ((List.range' (j+1) ys.length).foldl tick (tick b j))
        rw [before]; apply ih (seen ++ [x]) full
        all_goals simp only [← before,step,tick,sig,lg]
        all_goals cases flag : x.content.isSignature
        <;> simp only [Bool.false_eq_true,ite_true,ite_false]
        · exact (congrArg NodeState.log fz).trans ((commit_fields ..).1.trans plen)
        · exact base
        · change frame (finish z) = frame (c j b); rw [fz,ce j base]
        · exact lb
        · change _ ≤ (finish z).commitIndex; rw [fz,show (c j z).commitIndex = _ from (commit_fields ..).2.1]; exact Nat.le_max_left ..
        · exact upper
        · change (finish z).commitIndex ≤ _; rw [fz,show (c j z).commitIndex = _ from (commit_fields ..).2.1]; exact Nat.le_refl _
  have model := walk tail s.log rfl s s rfl rfl (Nat.le_refl _) (Nat.le_max_left ..)
  have compressed := compress self log atK (Model.Node.isSignatureAt log) (List.range' (s.log.length+1) tail.length) s
  have result := model.trans compressed
  change (finish (tail.foldl step s),(⟨(finish (tail.foldl step s)).currentTerm,true,last⟩ : Model.Node.AppendEntriesResponse)) = _
  rw [result]; rfl

private def atTerm (log : SList) (ci lim k : Tm) : GM Tm := do
  maxT ci (← Gen.maxCommittableIndexUpTo log (← minT k lim))

private theorem atTerm_spec {log : SList} {ci lim k : Tm} {a b j : Nat}
    (hl : LogEnc I B d σ e n log) (hc : TermEnc I B d σ e .int ci)
    (hm : TermEnc I B d σ e .int lim) (hk : TermEnc I B d σ e .int k)
    (vc : num σ e ci = a) (vm : num σ e lim = b) (vk : num σ e k = j)
    : let t := atTerm log ci lim k d
      TermEnc I B d σ e .int t ∧ num σ e t = frontier (decodeLog σ e n log) a b j := by
  have val : num σ e (minT k lim d) = (min j b : Nat) := by rw [Receivers.numMin,vk,vm]; omega
  have q := maxCommittableIndexUpTo_spec hl (enc_min hk hm) val
  refine ⟨enc_max hc ⟨q.2,by rw [q.1]; trivial⟩,?_⟩
  have v : num σ e (Gen.maxCommittableIndexUpTo log (minT k lim d) d) = Model.Node.maxCommittableIndexUpTo (decodeLog σ e n log) (min j b) := congrArg Value.i q.1
  dsimp only [atTerm,reader_bind]; rw [Receivers.numMax,vc,front_eq,v]; omega

private def firstCut (log : SList) (old ci lim : Tm) (o : SOpt Tm) : GM Tm := do
  foldFirst (← addK old 1) log.len
    (fun j => do
      andL
        [
          ← Gen.isSignatureAt log j,
          o.isSome,
          ← le o.val (← minT j (← atTerm log ci lim j))
        ])
    pure log.len

private theorem hit_spec (self k : Nat) (log : List Entry) (atK : Nat → Nat) (o : SOpt Tm)
    (ov : optionValue σ e o = (marker self log).map (fun i : Nat => Value.int i))
    : ((o.isSome.eval σ e).b && decide (num σ e o.val ≤ (min k (atK k) : Nat)))
      = hit self log atK k := by
  unfold hit; rw [List.take_take,marker_take]; unfold optionValue at ov
  cases mk : marker self log with
  | none => rw [mk] at ov; cases bit : (o.isSome.eval σ e).b <;> simp_all
  | some i =>
      rw [mk] at ov; cases bit : (o.isSome.eval σ e).b <;> simp_all
      unfold num; rw [ov]; change (i:Int) ≤ (min k (atK k) : Nat) ↔ _; omega

private theorem firstCut_spec {log : SList} {old ci lim : Tm} {q : SOpt Tm}
    {self a b start count : Nat} (hl : LogEnc I B d σ e n log)
    (wo : TermEnc I B d σ e .int old) (wc : TermEnc I B d σ e .int ci)
    (wm : TermEnc I B d σ e .int lim) (wq : OptWF I B d .int q) (vc : num σ e ci = a)
    (vm : num σ e lim = b) (vo : num σ e old = start)
    (span : (decodeLog σ e n log).length = start + count)
    (qv
      : optionValue σ e q
        = (marker self (decodeLog σ e n log)).map (fun i : Nat => Value.int i))
    : let t := firstCut log old ci lim q d
      let xs := decodeLog σ e n log
      let cut := nextCut self xs (frontier xs a b) (start + 1) count
      t.eval σ e = .int cut ∧ TmWF I B d t .int := by
  let xs := decodeLog σ e n log
  let atK := frontier xs a b
  let c (j : Tm) := do andL [← Gen.isSignatureAt log j,q.isSome,← le q.val (← minT j (← atTerm log ci lim j))]
  let cutP (j : Nat) := Model.Node.isSignatureAt xs j && hit self xs atK j
  let bound := start+1
  have lo : num σ e (addK old 1 d) = bound := by unfold num; rw [eval_addK]; change num σ e old+1 = _; rw [vo]; rfl
  have norm (i : Nat) :
      let env := assign e d (.int i)
      let k := boundVar d .int
      let f := atTerm log ci lim k (d+1)
      (atBound σ e d c i).b = cutP i ∧ TmWF I (PureAst.bind B d .int) (d+1) (c k (d+1)) .bool := by
    let env := assign e d (.int i)
    let k := boundVar d .int
    have under := (Under.refl e d).child (.int i)
    have ext := Extends.one (B := B) (D := d) .int
    have ⟨hl',el⟩ := under_log hl ext under
    have lift {t : Tm} (w : TermEnc I B d σ e .int t) : TermEnc I (PureAst.bind B d .int) (d+1) σ env .int t :=
      ⟨w.wf.underBinder _,by rw [under.eval σ w.wf]; exact w.sorted⟩
    have kval : k.eval σ env = .int i := by simp [k,env]
    have fr := atTerm_spec hl' (lift wc) (lift wm) (k := k) ⟨wf_fresh .int,by rw [kval]; trivial⟩
      ((congrArg Value.i (under.eval σ wc.wf)).trans vc) ((congrArg Value.i (under.eval σ wm.wf)).trans vm) (congrArg Value.i kval)
    have numF : num σ env (atTerm log ci lim k (d+1)) = atK i := by rw [fr.2,el]
    have v : ((Gen.isSignatureAt log k (d+1)).eval σ env).b = Model.Node.isSignatureAt xs i := (isSignatureAt_spec hl' (congrArg Value.i kval)).trans (congrArg (Model.Node.isSignatureAt · i) el)
    have h := hit_spec (σ := σ) (e := e) self i xs atK q qv
    constructor
    · change ((andL [_ ,q.isSome,_] (d+1)).eval σ env).b = _
      rw [eval_and]; simp only [List.all_cons,List.all_nil,Bool.and_true,eval_le,eval_min]
      change (((Gen.isSignatureAt log k (d+1)).eval σ env).b && ((q.isSome.eval σ env).b && decide ((q.val.eval σ env).i ≤ min (k.eval σ env).i (num σ env (atTerm log ci lim k (d+1)))))) = _
      rw [v,show q.isSome.eval σ env = _ from under.eval σ wq.flag,show q.val.eval σ env = _ from under.eval σ wq.val,kval,numF]
      change (_ && ((q.isSome.eval σ e).b && decide (num σ e q.val ≤ min (i:Int) (atK i : Int)))) = _
      rw [show min (i:Int) (atK i : Int) = (min i (atK i) : Nat) by omega,h]
    · apply wf_andL; intro t ht; simp only [List.mem_cons,List.not_mem_nil,or_false] at ht
      rcases ht with rfl|rfl|rfl
      · exact wf_isSignatureAt hl'.wf (wf_fresh .int)
      · exact wq.flag.underBinder _
      · exact wf_le (wq.val.underBinder _) (wf_min (wf_fresh .int) fr.1.wf)
  have value := Receivers.foldFirstNat (σ := σ) (e := e) (d := d) (addK old 1 d) log.len log.len c pure bound count (fun j => cutP (bound+j)) (fun j => bound+j) xs.length lo
    (by rw [log_length hl,lo,span]; dsimp only [bound]; omega) (fun j _ => (norm _).1) (fun j _ => by simp [atBound,pure_apply]) (by rw [value_int hl.length.1]; exact congrArg Value.int (log_length hl))
  refine ⟨
    ?_,
    wf_foldFirst (lo := addK old 1 d) (hi := log.len) (cond := c) (val := pure)
      (fallback := log.len) (wf_addK wo.wf 1) hl.wf.len (norm 0).2 (wf_fresh .int)
      hl.wf.len
  ⟩
  simpa only [firstCut,reader_bind,nextCut,List.range'_eq_map_range,List.find?_map,cutP,
    Function.comp_def,bound]
    using value

private theorem setLog {s : SNode} {l : SList} {L} (hs : NodeEnc I B d σ e n L s)
    (hl : LogEnc I B d σ e n l)
    : Simulation.WellNode I B d σ e n {s with log := l} := by
  let lim := max L (decodeLog σ e n l).length
  have h := NodeEnc.widen hs (show L ≤ lim from Nat.le_max_left ..)
  exact ⟨
    lim,
    {
      h with
        log := hl,
        indices :=
          ⟨
            by change num σ e l.len ≤ _; rw [log_length hl]; dsimp only [lim]; omega,
            h.indices.2
          ⟩
    }
  ⟩

private theorem reply {term pos : Tm} {t i : Nat} (ok : Bool)
    (wt : TermEnc I B d σ e .int term) (wi : TermEnc I B d σ e .int pos)
    (tv : num σ e term = t) (iv : num σ e pos = i)
    : let m := mkMsg ⟨n⟩ TAG_AER term [(M_SUCCESS,.bool ok),(M_LAST_LOG,pos)] none d
      decodeMessage σ e n m = .appendEntriesResponse ⟨t,ok,i⟩
      ∧ MsgEnc I B d σ e n i m := by
  have b : HeaderField I B d σ e i M_SUCCESS (.bool ok) := ⟨enc_bool _,fun h => False.elim ((by decide : msgHeaderSorts[M_SUCCESS]! ≠ .int) h),by intro h; exact False.elim ((by decide : ¬ MsgIndex M_SUCCESS) h)⟩
  have x : HeaderField I B d σ e i M_LAST_LOG pos := ⟨wi,by intro _; rw [iv]; omega,fun _ => Int.le_of_eq iv⟩
  obtain ⟨de,me,_⟩ := mkMsg_spec (n := n) (tag := TAG_AER) [(M_SUCCESS,Tm.bool ok),(M_LAST_LOG,pos)] none wt (by rw [tv]; omega) (by decide)
    (by intro p hp; simp only [List.mem_cons,List.not_mem_nil,or_false] at hp; rcases hp with rfl|rfl <;> first | exact ⟨by decide_cbv,by decide_cbv,b⟩ | exact ⟨by decide_cbv,by decide_cbv,x⟩) (by simp)
  refine ⟨de.trans ?_,me⟩
  change Model.Node.Message.appendEntriesResponse ⟨(num σ e term).toNat,ok,(num σ e pos).toNat⟩ = _; rw [tv,iv]; rfl

/-- Exact optimized follower append, including its response, latch, role and known-primary
    flag. No relation between the prior commit index and the log length is required. -/
theorem fromPrimary_spec {s : SNode} {m : SMsg} {L self} (hs : NodeEnc I B d σ e n L s)
    (hm : MsgEnc I B d σ e n L m) (hid : self < n)
    : let symbolic := Gen.handleAppendEntiresFromPrimary ⟨n⟩ self s m d
      let actual :=
        Model.Node.handleAppendEntiresFromPrimary self (decodeNode σ e n s)
          (Receivers.appendRequest σ e n m)
      decodeNode σ e n symbolic.1 = actual.1
      ∧ decodeMessage σ e n symbolic.2 = .appendEntriesResponse actual.2
      ∧ (∃ limit, NodeEnc I B d σ e n limit symbolic.1)
      ∧ (∃ limit, MsgEnc I B d σ e n limit symbolic.2) := by
  let state := decodeNode σ e n s
  let req := Receivers.appendRequest σ e n m
  let tail := req.entries.drop (state.log.length-req.prevLogIndex)
  let xs := state.log ++ tail
  let last := req.prevLogIndex+req.entries.length
  let limit := min req.primaryCommit last
  let front := frontier xs state.commitIndex limit
  let first := nextCut self xs front (state.log.length+1) tail.length
  let expected := commit self xs front xs.length (commit self xs front first state)
  let es := msgEntries m
  let prev := m[M_PREV]!
  let tailLog := es.drop (natSub s.log.len prev d) d
  let log := s.log.append tailLog d
  let stop := addT prev es.len d
  let lim := minT m[M_PRIMARY_COMMIT]! stop d
  let flag := firstLogIndexAfter log (.int 0) (fun x => pure x[E_RC_START n+self]!) d
  let cut := firstCut log s.log.len s.ci lim flag d
  let atI (k : Tm) := atTerm log s.ci lim k d
  have p := headerInt hm (j := M_PREV) (by decide) rfl
  have c := headerInt hm (j := M_PRIMARY_COMMIT) (by decide) rfl
  have pv : num σ e prev = req.prevLogIndex := (Int.toNat_of_nonneg p.2).symm
  have cv : num σ e m[M_PRIMARY_COMMIT]! = req.primaryCommit := (Int.toNat_of_nonneg c.2).symm
  have ov : num σ e s.log.len = state.log.length := log_length hs.log
  have iv : num σ e s.ci = state.commitIndex := (Int.toNat_of_nonneg hs.naturals.2).symm
  have ev : num σ e es.len = req.entries.length := log_length hm.entries
  have sub : num σ e (natSub s.log.len prev d) = (state.log.length-req.prevLogIndex : Nat) := by rw [show num σ e _ = _ from eval_natSub σ e d s.log.len prev,ov,pv]; omega
  have ⟨ht,dt⟩ := drop_spec hm.entries (enc_max (enc_sub ⟨hs.log.wf.len,hs.log.length.1⟩ p.1) (enc_int 0)) sub
  have ⟨hw,lg⟩ := Receivers.appendLog_spec hs.log ht
  have sx : decodeLog σ e n log = xs := lg.trans (congrArg (state.log ++ ·) dt)
  have sl : num σ e log.len = xs.length := (log_length hw).trans (congrArg (fun l : List Entry => (l.length : Int)) sx)
  have sv : num σ e stop = last := by change ((addT prev es.len d).eval σ e).i = _; rw [eval_add]; change num σ e prev + num σ e es.len = _; rw [pv,ev]; rfl
  have sw := enc_add p.1 (b := es.len) ⟨hm.entries.wf.len,hm.entries.length.1⟩
  have lv : num σ e lim = limit := by change num σ e (minT _ _ d) = _; rw [Receivers.numMin,cv,sv]; dsimp only [limit]; omega
  have lw := enc_min c.1 sw
  have fv : optionValue σ e flag = (marker self (decodeLog σ e n log)).map (fun i : Nat => Value.int i) :=
    firstLogField_spec hw TmWF.int (after := 0) rfl _ (fun x => by rw [rc_field x hid]; rfl)
  have fw := wf_firstLogField (k := .int 0) hw.wf TmWF.int (rc_sort hid).1 (rc_sort hid).2
  have ⟨kv,kw⟩ := firstCut_spec (log := log) (start := state.log.length) (count := tail.length) hw ⟨hs.log.wf.len,hs.log.length.1⟩ (hs.integers s.ci (by simp)) lw fw iv lv ov (by rw [sx]; exact List.length_append) fv
  have kv : cut.eval σ e = .int first := kv.trans (congrArg (fun l => Value.int (nextCut self l (frontier l state.commitIndex limit) (state.log.length+1) tail.length)) sx)
  have ke : TermEnc I B d σ e .int cut := ⟨kw,by rw [kv]; trivial⟩
  have atV (k : Tm) (j : Nat) (wk : TermEnc I B d σ e .int k) (v : num σ e k = j) :
      TermEnc I B d σ e .int (atI k) ∧ num σ e (atI k) = front j := by
    have h := atTerm_spec hw (hs.integers s.ci (by simp)) lw wk iv lv v; exact ⟨h.1,h.2.trans (congrArg (fun l => (frontier l state.commitIndex limit j : Int)) sx)⟩
  let mid := {s with log := log.take cut d}
  have ⟨prefixW,prefixV⟩ := take_spec hw ke (congrArg Value.i kv)
  obtain ⟨_,me⟩ := setLog hs prefixW
  have firstAt := atV cut first ke (congrArg Value.i kv)
  have ⟨midV,_,midW⟩ := recordCommit_spec (s := mid) me hid firstAt.1 firstAt.2
  let saved := mid.recordCommit ⟨n⟩ self (atI cut) d
  have middle : decodeNode σ e n saved = commit self xs front first state := by
    rw [show decodeNode σ e n saved = _ from midV]
    have lg' : decodeLog σ e n (log.take cut d) = xs.take first := prefixV.trans (congrArg (List.take first) sx)
    have base : decodeNode σ e n mid = {state with log := xs.take first} := by simp only [mid,decodeNode,lg',state]
    rw [base]; rfl
  let endNode := {saved with log}
  obtain ⟨_,ee⟩ := setLog midW hw
  have finalAt := atV log.len xs.length ⟨hw.wf.len,hw.length.1⟩ sl
  have ⟨endV,_,endW⟩ := recordCommit_spec (s := endNode) ee hid finalAt.1 finalAt.2
  let next := endNode.recordCommit ⟨n⟩ self (atI log.len) d
  have final : decodeNode σ e n next = expected := by
    rw [show decodeNode σ e n next = _ from endV]
    have b : decodeNode σ e n endNode = {(decodeNode σ e n saved) with log := xs} := by simp only [endNode,decodeNode,sx]
    rw [b,middle]; unfold expected commit; simp only [List.take_length]
  have tv : num σ e next.ct = expected.currentTerm := ((Int.toNat_of_nonneg endW.naturals.1).symm).trans (congrArg (fun a : NodeState => (a.currentTerm : Int)) final)
  have ⟨dm,wm⟩ := reply (n := n) true (endW.integers next.ct (by simp [next])) sw tv sv
  have ref : Model.Node.handleAppendEntiresFromPrimary self state req = (expected,⟨expected.currentTerm,true,last⟩) := concrete self state req
  rw [ref]; exact ⟨final,dm,⟨_,endW⟩,⟨_,wm⟩⟩

end Follower

namespace Receivers

open Simulation

private theorem ltN {x y : Tm} {a b : Nat} (wx : TmWF I B d x .int)
    (wy : TmWF I B d y .int) (ex : num σ e x = a) (ey : num σ e y = b)
    : Bit I B d σ e (lt x y d) (decide (a < b)) := by
  refine ⟨wf_lt wx wy,?_⟩; rw [eval_lt]; change Value.bool (decide (num σ e x < num σ e y)) = _; rw [ex,ey]; simp

private theorem leN {x y : Tm} {a b : Nat} (wx : TmWF I B d x .int)
    (wy : TmWF I B d y .int) (ex : num σ e x = a) (ey : num σ e y = b)
    : Bit I B d σ e (le x y d) (decide (a ≤ b)) := by
  refine ⟨wf_le wx wy,?_⟩; rw [eval_le]; change Value.bool (decide (num σ e x ≤ num σ e y)) = _; rw [ex,ey]; simp

private theorem eqN {x y : Tm} {a b : Nat} (wx : TermEnc I B d σ e .int x)
    (wy : TermEnc I B d σ e .int y) (ex : num σ e x = a) (ey : num σ e y = b)
    : Bit I B d σ e (eqT x y d) (decide (a = b)) := by
  refine ⟨wf_eq (.inl rfl) wx.wf wy.wf,?_⟩; rw [eval_eq,value_int wx.sorted,value_int wy.sorted]
  change Value.bool ((Value.int (num σ e x)).eqScalar (.int (num σ e y))) = _; rw [ex,ey]
  change Value.bool ((Int.ofNat a) == Int.ofNat b) = _; congr 1; apply Bool.eq_iff_iff.mpr; simp only [beq_iff_eq,decide_eq_true_eq]; exact Int.natCast_inj

private theorem foundBit {o : SOpt Tm} {a : Option Nat} (w : OptWF I B d .int o)
    (sorted : (o.isSome.eval σ e).hasSort .bool)
    (h : optionValue σ e o = a.map (fun j : Nat => Value.int j))
    : Bit I B d σ e o.isSome a.isSome := by
  refine ⟨w.flag,(value_bool sorted).trans (congrArg Value.bool ?_)⟩
  unfold optionValue at h; cases b : (o.isSome.eval σ e).b <;> cases a <;> simp_all

private theorem completed {s : SNode} {m : SMsg} {L self src}
    (hs : NodeEnc I B d σ e n L s) (hm : MsgEnc I B d σ e n L m) (hid : self < n)
    : NodeSim I B d σ e n
        (do
          let (z,r) ← liftM (Gen.handleAppendEntiresFromPrimary ⟨n⟩ self s m);
          sendE r src;
          pure z)
        (do
          let (z,r) :=
            Model.Node.handleAppendEntiresFromPrimary self (decodeNode σ e n s)
              (appendRequest σ e n m)
          (CCF.Capabilities.record self : Model.Node.Caps).send (.appendEntriesResponse r)
            src;
          pure z) := by
  let actual := Model.Node.handleAppendEntiresFromPrimary self (decodeNode σ e n s) (appendRequest σ e n m)
  let sym := Gen.handleAppendEntiresFromPrimary ⟨n⟩ self s m d
  have ⟨node,msg,⟨_,ne⟩,⟨_,me⟩⟩ := Follower.fromPrimary_spec hs hm hid
  have res := unitSeq (f := fun _ => pure sym.1) (g := fun _ => pure actual.1) (sendSim me self src msg)
    (nodeReturn ne (by unfold Same; rw [node]; rfl))
  apply res.congr _ _
  · intro st; rw [runAt_read]; cases h
                                      : Gen.handleAppendEntiresFromPrimary ⟨n⟩ self s m
                                          d with
    | mk a b => simp only [sym,h]
  · dsimp only [actual]

private def retained (s : Model.Node.NodeState) (idx : Option Nat) :=
  match idx with
  | none => s
  | some i => {s with log := s.log.take (i - 1), isNewFollower := false}

private def trimConflict (s : SNode) (o : SOpt Tm) : GM SNode := do
  Merge.merge o.isSome
    {s with log := ← s.log.take (← natSub o.val (.int 1)), nf := .bool false} s

private theorem trim_spec {s : SNode} {L} {o : SOpt Tm} {idx : Option Nat}
    (hs : NodeEnc I B d σ e n L s) (wf : OptWF I B d .int o)
    (flag : Bit I B d σ e o.isSome idx.isSome) (val : o.val.eval σ e = .int (idx.getD 0))
    : NodeEnc I B d σ e n L (trimConflict s o d)
      ∧ decodeNode σ e n (trimConflict s o d) = retained (decodeNode σ e n s) idx := by
  let k := natSub o.val (.int 1) d
  have wk := enc_max (enc_sub (show TermEnc I B d σ e .int o.val from ⟨wf.val,by rw [val]; trivial⟩) (enc_int 1)) (enc_int 0)
  have vk : num σ e k = (idx.getD 0-1 : Nat) := by dsimp only [k]; rw [show num σ e _ = _ from eval_natSub σ e d o.val (.int 1),show num σ e o.val = (idx.getD 0 : Int) from congrArg Value.i val]; change max ((idx.getD 0:Int)-1) 0 = _; omega
  have ⟨lw,lv⟩ := take_spec hs.log wk vk
  let trimmed := {s with log := s.log.take k d,nf := .bool false}
  have hw : NodeEnc I B d σ e n L trimmed := by
    refine {hs with log := lw,flags := ?_,indices := ⟨?_,hs.indices.2⟩}
    · intro t h; simp only [trimmed,List.mem_cons,List.not_mem_nil,or_false] at h; rcases h with rfl|rfl; exact enc_bool _; exact hs.flags _ (by simp)
    · change num σ e (s.log.take k d).len ≤ _; rw [take_len]; exact Int.le_trans (Int.min_le_right ..) hs.indices.1
  refine ⟨mergeNode_enc flag.1 hw hs,?_⟩
  change decodeNode σ e n (Merge.merge o.isSome trimmed s d) = _
  rw [decode_mergeNode σ e d n _ _ _ (NodeEnc.widths σ e hw hs),flag.2]; cases h
                                                                                : idx with
  | none => rfl
  | some i =>
      have x
          : decodeLog σ e n (s.log.take k d) = (decodeLog σ e n s.log).take (i - 1) := by
        simpa only [h,Option.getD_some,k,natSub,reader_bind] using lv
      simp [retained,trimmed,decodeNode,x,Value.b]

private def accept (n self src : Nat) (s : SNode) (m : SMsg) : EM SNode := do
  let s := {s with pk := .bool true}
  let o ← liftM (Gen.firstTermConflictIndex s m)
  sif (← orL [← lt m[M_PREV]! s.ci,← andL [o.isSome,← notT s.nf]]) (pure s) do
    let z ←
      Merge.merge o.isSome
        {s with log := ← s.log.take (← natSub o.val (.int 1)), nf := .bool false} s
    let (z,r) ← liftM (Gen.handleAppendEntiresFromPrimary ⟨n⟩ self z m)
    sendE r src;
    pure z

private def accepted (self src : Nat) (state : Model.Node.NodeState)
    (r : Model.Node.AppendEntriesRequest)
    : Model.Node.NodeEffect Model.Node.NodeState := do
  let state := {state with primaryKnown := true}
  let idx := Model.Node.firstTermConflictIndex state r
  if r.prevLogIndex < state.commitIndex ∨ (idx.isSome ∧ !state.isNewFollower) then
    return state
  let (z,p) := Model.Node.handleAppendEntiresFromPrimary self (retained state idx) r
  (CCF.Capabilities.record self : Model.Node.Caps).send (.appendEntriesResponse p) src;
  pure z

private theorem accept_spec {s : SNode} {m : SMsg} {L self src}
    (hs : NodeEnc I B d σ e n L s) (hm : MsgEnc I B d σ e n L m) (hid : self < n)
    : NodeSim I B d σ e n (accept n self src s m)
        (accepted self src (decodeNode σ e n s) (appendRequest σ e n m)) := by
  let z := {s with pk := .bool true}
  let state := decodeNode σ e n z
  let r := appendRequest σ e n m
  let o := Gen.firstTermConflictIndex z m d
  let idx := Model.Node.firstTermConflictIndex state r
  have enc : NodeEnc I B d σ e n L z := by
    refine {hs with flags := ?_}; intro t h; simp only [z,List.mem_cons,List.not_mem_nil,or_false] at h
    rcases h with rfl|rfl; exact hs.flags _ (by simp); exact enc_bool _
  have ⟨ov,ow,v⟩ := firstTermConflictIndex_spec enc hm
  have ev : (o.isSome.eval σ e).hasSort .bool := by change ((lt (.int 0) _ d).eval σ e).hasSort .bool; rw [eval_lt]; trivial
  have b := foundBit (o := o) (a := idx) ow ev ov
  have p := headerInt hm (j := M_PREV) (by decide) rfl
  have pv : num σ e m[M_PREV]! = r.prevLogIndex := (Int.toNat_of_nonneg p.2).symm
  have iv : num σ e z.ci = state.commitIndex := (Int.toNat_of_nonneg enc.naturals.2).symm
  have gate := Bit.or2 (ltN p.1.wf (enc.integers z.ci (by simp)).wf pv iv) (Bit.and2 b (Bit.neg (show Bit I B d σ e z.nf state.isNewFollower from ⟨(enc.flags z.nf (by simp)).wf,value_bool (enc.flags z.nf (by simp)).sorted⟩)))
  have ⟨te,tv⟩ := trim_spec enc ow b v
  have h := completed (src := src) te hm hid
  have inner := h.congr (a' := do let next ← Merge.merge o.isSome {z with log := ← z.log.take (← natSub o.val (.int 1)), nf := .bool false} z; let (a,b) ← liftM (Gen.handleAppendEntiresFromPrimary ⟨n⟩ self next m); sendE b src; pure a) (by intro eff; (iterate 3 rw [runAt_read]); rfl) rfl
  apply (nodeBranch (nodeReturn enc (NodeStateEqOn.refl ..)) inner gate.1 gate.2).congr
  · intro eff; unfold accept; repeat rw [runAt_read]; rfl
  · unfold accepted; rw [tv]; simp only [Bool.or_eq_true,Bool.and_eq_true,decide_eq_true_eq,Bool.not_eq_true']; rfl

private def deny (n src : Nat) (s : SNode) (m : SMsg) : EM SNode := do
  let t := m[M_TERM]!
  let p := m[M_PREV]!
  sif (← orL [← lt t s.ct,← eqK (← termAt s.log p) 0])
    (sendE (← mkMsg ⟨n⟩ TAG_AER s.ct [(M_SUCCESS,.bool false),(M_LAST_LOG,s.log.len)])
      src)
    (do
      let k ← Gen.findHighestPossibleMatch s.log p m[M_PREV_TERM]!
      sendE
        (← mkMsg ⟨n⟩ TAG_AER (← termAt s.log k) [(M_SUCCESS,.bool false),(M_LAST_LOG,k)])
        src)
  pure s

private def denied (self src : Nat) (s : Model.Node.NodeState)
    (r : Model.Node.AppendEntriesRequest)
    : Model.Node.NodeEffect Model.Node.NodeState := do
  let caps : Model.Node.Caps := .record self
  let short := caps.send (.appendEntriesResponse ⟨s.currentTerm,false,s.log.length⟩) src
  let k := Model.Node.findHighestPossibleMatch s.log r.prevLogIndex r.prevLogTerm
  let hint := caps.send (.appendEntriesResponse ⟨Model.Node.termAt s.log k,false,k⟩) src
  (if r.term < s.currentTerm ∨ Model.Node.termAt s.log r.prevLogIndex = 0 then
      short
    else
      hint)
  pure s

private theorem older {s : SNode} {m : SMsg} {L} (hs : NodeEnc I B d σ e n L s)
    (hm : MsgEnc I B d σ e n L m)
    : Bit I B d σ e (lt m[M_TERM]! s.ct d)
        (decide ((appendRequest σ e n m).term < (decodeNode σ e n s).currentTerm)) := by
  have mt := headerInt hm (j := M_TERM) (by decide) rfl
  exact ltN mt.1.wf (hs.integers s.ct (by simp)).wf (Int.toNat_of_nonneg mt.2).symm
    (Int.toNat_of_nonneg hs.naturals.1).symm

private theorem deny_spec {s : SNode} {m : SMsg} {L self src}
    (hs : NodeEnc I B d σ e n L s) (hm : MsgEnc I B d σ e n L m)
    : NodeSim I B d σ e n (deny n src s m)
        (denied self src (decodeNode σ e n s) (appendRequest σ e n m)) := by
  let st := decodeNode σ e n s
  let r := appendRequest σ e n m
  let k := Gen.findHighestPossibleMatch s.log m[M_PREV]! m[M_PREV_TERM]! d
  let i := Model.Node.findHighestPossibleMatch st.log r.prevLogIndex r.prevLogTerm
  have dp := headerInt hm (j := M_PREV) (by decide) rfl
  have dt := headerInt hm (j := M_PREV_TERM) (by decide) rfl
  have pv : num σ e m[M_PREV]! = r.prevLogIndex := (Int.toNat_of_nonneg dp.2).symm
  have tv : num σ e m[M_PREV_TERM]! = r.prevLogTerm := (Int.toNat_of_nonneg dt.2).symm
  have cv : num σ e s.ct = st.currentTerm := (Int.toNat_of_nonneg hs.naturals.1).symm
  have logv := termAt_spec hs.log pv
  have wk := findHighestPossibleMatch_spec hs.log dp.1.wf dt.1.wf pv tv
  have vi : num σ e k = i := congrArg Value.i wk.1
  have hintV := termAt_spec hs.log vi
  have ⟨d₁,w₁⟩ := Follower.reply (n := n) false (hs.integers s.ct (by simp)) ⟨hs.log.wf.len,hs.log.length.1⟩ cv (log_length hs.log)
  have ⟨d₂,w₂⟩ := Follower.reply (n := n) false ⟨wf_termAt hs.log.wf wk.2,by rw [hintV]; trivial⟩ ⟨wk.2,by rw [wk.1]; trivial⟩ (congrArg Value.i hintV) vi
  let hint : EM Unit := do let k ← liftM (Gen.findHighestPossibleMatch s.log m[M_PREV]! m[M_PREV_TERM]!); sendE (← mkMsg ⟨n⟩ TAG_AER (← termAt s.log k) [(M_SUCCESS,.bool false),(M_LAST_LOG,k)]) src
  have branch := (sendSim w₂ self src d₂).congr (a' := hint) (by intro eff; unfold hint; repeat rw [runAt_read]; rfl) rfl
  have zero := eqN (show TermEnc I B d σ e .int (termAt s.log m[M_PREV]! d) from ⟨wf_termAt hs.log.wf dp.1.wf,by rw [logv]; trivial⟩) (enc_int 0) (congrArg Value.i logv) (show num σ e (.int 0) = (0:Nat) from rfl)
  have gate := Bit.or2 (older hs hm) zero
  have skip := nodeReturn hs (NodeStateEqOn.refl ..)
  have h := branchSim (sendSim w₁ self src d₁) branch gate.1 gate.2 (by intros; trivial) (by intros; rfl)
  apply (unitSeq (f := fun _ => pure s) (g := fun _ => pure st) h skip).congr
  · intro eff; unfold deny; repeat rw [runAt_read]; rfl
  · unfold denied; simp only [Bool.or_eq_true,decide_eq_true_eq]; rfl

private def settle (s : SNode) (m : SMsg) : GM SNode := do
  Merge.merge
    (← andL
        [
          ← eqT m[M_TERM]! s.ct,
          ← orL [← eqK s.role ROLE_CANDIDATE,← eqK s.role ROLE_PREVOTE]
        ])
    (← Gen.becomeAwareOfNewTerm s m[M_TERM]!) s

private def settled (s : Model.Node.NodeState) (r : Model.Node.AppendEntriesRequest) :=
  if r.term = s.currentTerm ∧ (s.role = .candidate ∨ s.role = .preVoteCandidate) then
    Model.Node.becomeAwareOfNewTerm s r.term
  else
    s

private theorem settle_spec {s : SNode} {m : SMsg} {L} (hs : NodeEnc I B d σ e n L s)
    (hm : MsgEnc I B d σ e n L m)
    : NodeEnc I B d σ e n L (settle s m d)
      ∧ decodeNode σ e n (settle s m d)
        = settled (decodeNode σ e n s) (appendRequest σ e n m) := by
  let r := appendRequest σ e n m
  let st := decodeNode σ e n s
  have mt := headerInt hm (j := M_TERM) (by decide) rfl
  have vt : m[M_TERM]!.eval σ e = .int r.term := actual_nat mt.1.sorted mt.2
  have ct : s.ct.eval σ e = .int st.currentTerm := actual_nat (hs.integers s.ct (by simp)).sorted hs.naturals.1
  have ready := Bit.and2 (termTest hs hm) (Bit.or2 (roleBit hs .candidate) (roleBit hs .preVoteCandidate))
  have aware := becomeAware_enc hs mt.1 mt.2
  exact ⟨
    mergeNode_enc ready.1 aware hs,
    by
      unfold settle; simp only [reader_bind]; rw [decode_mergeNode σ e d n _ _ _ (NodeEnc.widths σ e aware hs),show (andL [eqT m[M_TERM]! s.ct d,orL [eqK s.role ROLE_CANDIDATE d,eqK s.role ROLE_PREVOTE d] d] d).eval σ e = _ from ready.2,becomeAware_correct σ e d n s m[M_TERM]! st.currentTerm r.term ct vt]
      simp only [Value.b,Bool.and_eq_true,Bool.or_eq_true,decide_eq_true_eq]; rfl
  ⟩

private theorem matchesLog {s : SNode} {m : SMsg} {L} (hs : NodeEnc I B d σ e n L s)
    (hm : MsgEnc I B d σ e n L m)
    : Bit I B d σ e (Gen.appendEntryMatchesLog s m d)
        (decide
          (Model.Node.appendEntryMatchesLog (decodeNode σ e n s)
            (appendRequest σ e n m))) := by
  let r := appendRequest σ e n m
  have dp := headerInt hm (j := M_PREV) (by decide) rfl
  have dt := headerInt hm (j := M_PREV_TERM) (by decide) rfl
  have pv : num σ e m[M_PREV]! = r.prevLogIndex := (Int.toNat_of_nonneg dp.2).symm
  have tv : num σ e m[M_PREV_TERM]! = r.prevLogTerm := (Int.toNat_of_nonneg dt.2).symm
  have v := termAt_spec hs.log pv
  have b := Bit.and2 (leN dp.1.wf hs.log.wf.len pv (log_length hs.log)) (eqN ⟨wf_termAt hs.log.wf dp.1.wf,by rw [v]; trivial⟩ dt.1 (congrArg Value.i v) tv)
  exact ⟨
    b.1,
    by rw [show (Gen.appendEntryMatchesLog s m d).eval σ e = _ from b.2]; congr 1
  ⟩

private theorem append_request {s : SNode} {m : SMsg} {L self src}
    (hs : NodeEnc I B d σ e n L s) (hm : MsgEnc I B d σ e n L m) (hid : self < n)
    : NodeSim I B d σ e n (Gen.handleAppendEntriesRequest ⟨n⟩ self src s m)
        (Model.Node.handleAppendEntriesRequest (.record self) self src
          (decodeNode σ e n s) (appendRequest σ e n m)) := by
  let z : SNode := settle s m d
  let r := appendRequest σ e n m
  let st := settled (decodeNode σ e n s) r
  have ⟨enc,eq⟩ := settle_spec hs hm
  have gate := Bit.or2 (older (s := z) enc hm) (Bit.neg (matchesLog enc hm))
  apply (nodeBranch (deny_spec (self := self) (src := src) enc hm) (accept_spec enc hm hid) gate.1 gate.2).congr
  · intro eff; unfold Gen.handleAppendEntriesRequest; repeat rw [runAt_read]
    refine runAt_sif (orL [lt m[M_TERM]! z.ct d,notT (Gen.appendEntryMatchesLog z m d) d] d) ?_ ?_ eff
    · intro st; rfl
    · intro st; rfl
  · rw [eq]; simp only [Bool.or_eq_true,Bool.not_eq_true',decide_eq_false_iff_not,decide_eq_true_eq]
    unfold Model.Node.handleAppendEntriesRequest
    change (if _ then _ else _) = (if _ then _ else _); congr 1
    · unfold denied
      by_cases short : r.term < st.currentTerm ∨ Model.Node.termAt st.log r.prevLogIndex = 0
      · change (if r.term < st.currentTerm ∨ Model.Node.termAt st.log r.prevLogIndex = 0 then _ else _) = _
        simp only [short,ite_true]; dsimp only [r,st] at short; rw [ite_eq_left short]; rfl
      · change (if r.term < st.currentTerm ∨ Model.Node.termAt st.log r.prevLogIndex = 0 then _ else _) = _
        simp only [short,ite_false]; dsimp only [r,st] at short; rw [ite_eq_right short]; rfl

end Receivers

theorem receive_spec {s : SNode} {m : SMsg} {L self src} (hs : NodeEnc I B d σ e n L s)
    (hm : MsgEnc I B d σ e n L m) (hid : self < n) (srcN : src < n)
    : ∃ bound,
        StepSimulates I B d σ e n bound (Gen.receive ⟨n⟩ self src s m)
          (Model.Node.receive (.record self) self src (decodeNode σ e n s)
            (decodeMessage σ e n m)) :=
  (Receivers.dispatch hs hm hid srcN
    (Receivers.append_request (observeTerm_spec hs hm).2 hm hid)).finish

/-! Formation is independent of the existence of an assignment satisfying the trace. -/

namespace Formation

private abbrev Vec (I B : SortEnv) (d n : Nat) (k : Srt) (v : Array Tm) :=
  FieldsWF I B d (Array.replicate n k) v

private theorem vecGet {n k v} (h : Vec I B d n k v) {j : Nat} (hj : j < n)
    : TmWF I B d v[j]! k := by simpa [hj] using h.field j (by simpa using hj)

private theorem vecAll {n k v} (h : Vec I B d n k v) : ∀ t ∈ v, TmWF I B d t k := by
  intro t ht; obtain ⟨j,hj,rfl⟩ := Array.mem_iff_getElem.mp ht
  rw [← getElem!_pos _ j hj]; exact vecGet h (by simpa [h.width] using hj)

private theorem vecOf {n k v} (width : v.size = n) (h : ∀ t ∈ v, TmWF I B d t k)
    : Vec I B d n k v := by
  refine ⟨by simpa using width,?_⟩; intro i hi; have key : i < n := by simpa using hi
  simpa [key] using h v[i]! (by simp [getElem!_pos,width ▸ key])

private theorem vecConst {k t} (w : TmWF I B d t k)
    : Vec I B d n k (Array.replicate n t) :=
  vecOf
    (by simp)
    (by intro a h; obtain ⟨_,rfl⟩ := Array.mem_replicate.mp h; exact w)

private theorem vecSet {k v t} (h : Vec I B d n k v) (w : TmWF I B d t k) (j : Nat)
    : Vec I B d n k (v.set! j t) :=
  vecOf (by simp [Array.set!_eq_setIfInBounds,h.width]) (set_all (vecAll h) w j)

private theorem node {st : SNode} (log : ListWF I B d (Ctx.entrySrts ⟨n⟩) st.log)
    (role : TmWF I B d st.role .int) (ct : TmWF I B d st.ct .int)
    (ci : TmWF I B d st.ci .int) (vf : TmWF I B d st.vf .int)
    (rci : TmWF I B d st.rci .int) (nf : TmWF I B d st.nf .bool)
    (pk : TmWF I B d st.pk .bool) (sent : Vec I B d n .int st.sent)
    (mi : Vec I B d n .int st.mi) (votes : Vec I B d n .bool st.votes)
    (pv : Vec I B d n .bool st.pv)
    : NodeWF I B d n st := by
  refine ⟨log,?_,?_,?_,?_⟩
  all_goals intro t h; simp only [List.mem_cons,List.not_mem_nil,or_false] at h; repeat' first | assumption | obtain rfl|h := h
  all_goals subst t; assumption

local macro "unpack " h:term : tactic =>
  `(tactic| (
    have := ($h).log
    have := ($h).ints _ (List.mem_cons_self (a := _) (l := _))
    have := ($h).ints _ (by exact List.mem_cons_of_mem _ List.mem_cons_self)
    have := ($h).ints _ (by exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ List.mem_cons_self))
    have := ($h).ints _ (by exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ List.mem_cons_self)))
    have := ($h).ints _ (by exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ (List.mem_cons_of_mem _ List.mem_cons_self))))
    have := ($h).flags _ List.mem_cons_self
    have := ($h).flags _ (List.mem_cons_of_mem _ List.mem_cons_self)
    have := ($h).peers _ List.mem_cons_self
    have := ($h).peers _ (List.mem_cons_of_mem _ List.mem_cons_self)
    have := ($h).votes _ List.mem_cons_self
    have := ($h).votes _ (List.mem_cons_of_mem _ List.mem_cons_self)))

private theorem retirementIndex {l : SList} {id : Nat}
    (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l) (hid : id < n)
    : OptWF I B d .int (retirementIndexInLog ⟨n⟩ id l d) := by
  let ss := cfgSorts n
  let hist := configurationHistory ⟨n⟩ l
  let w := ss.size
  let j := C_NODES+id
  have hh := wf_configurationHistory hl
  have size : hist.dflt.size = w := hh.dflt.width
  have ⟨hj,sj⟩ := cfg_sort_bit hid
  have ⟨hi,si⟩ := cfg_sort_index n
  have hj' : j < w := hj
  have hi' : C_INDEX < w := hi
  have h : RowFnWF I B d (ss++ss) .bool (fun r => do andL [r[j]!,← notT r[w+j]!]) := by
    intro B' d' r _ hr
    apply wf_two_and
    · exact (append_at ss ss hj).trans sj ▸ hr.field _ (by simp; change j < w+w; omega)
    · exact wf_not ((suffix_at ss ss hj).trans sj ▸ hr.field _ (by simp; change w+j < w+w; omega))
  have idx := (suffix_at ss ss hi).trans si
  have wf := idx ▸ wf_findF (wf_zipTail hh) h (f := w+C_INDEX) (by simp; change w+C_INDEX < w+w; omega)
  simpa only [retirementIndexInLog,reader_bind,← size,hist,j,Nat.add_assoc] using wf

private theorem retirement {s : SNode} {self} (hs : NodeWF I B d n s) (hid : self < n)
    : let r := s.retirement ⟨n⟩ self d
      OptWF I B d .int r.index
      ∧ OptWF I B d .int r.committableIndex
      ∧ TmWF I B d r.phase .int := by
  have i := retirementIndex hs.log hid
  have a := wf_firstLogField hs.log i.val (width_sig n) (sort_sig n)
  have c := wf_two_and i.flag a.flag
  exact ⟨
    i,
    ⟨c,a.val⟩,
    wf_ite i.flag
      (wf_ite (wf_le .int (hs.ints _ (by simp))) .int
        (wf_ite (wf_le i.val (hs.ints _ (by simp))) .int (wf_ite c .int .int)))
      .int
  ⟩

private theorem aware {s : SNode} {t : Tm} (hs : NodeWF I B d n s)
    (wt : TmWF I B d t .int)
    : NodeWF I B d n (Gen.becomeAwareOfNewTerm s t d) := by
  unpack hs
  have va := hs.votes s.votes (by simp)
  have pa := hs.votes s.pv (by simp)
  apply node <;> dsimp only [Gen.becomeAwareOfNewTerm,reader_bind,pure_apply]
  all_goals first
    | assumption
    | exact TmWF.int
    | exact TmWF.bool
    | exact wf_ite (wf_eq (.inl rfl) (hs.ints s.ct (by simp)) wt) (hs.ints s.vf (by simp)) .int
    | simp only [SSet.empty,va.width,pa.width,Array.size_replicate]; exact vecConst TmWF.bool

private abbrev Good (I B : SortEnv) (d n : Nat) (a : EM SNode) :=
  EffectWF I B d (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) (NodeWF I B d n) a

private theorem backup {s : SNode} {l : SList} (hs : NodeWF I B d n s)
    (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    : Good I B d n (Gen.initAsBackup s l) := by
  have w : NodeWF I B d n {s with log := l,ci := l.len} := by unpack hs; apply node <;> first | assumption | exact hl.len
  intro st he
  exact ⟨aware w (wf_termAt hl hl.len),(wf_guardE (backup_guard_wf hs hl) st he).2⟩

private theorem finish {a : EM SNode} (h : Good I B d n a)
    : let out := a {} d
      NodeWF I B d n out.1
      ∧ TmWF I B d out.2.ok .bool
      ∧ ∀ p ∈ out.2.sends, TmWF I B d p.1 .bool ∧ MsgWF I B d n p.2.2 := by
  have ⟨node,effects⟩ := h {} ⟨.bool,.bool,by simp⟩
  exact ⟨node,effects.ok,fun p hp => effects.send p.1 p.2.1 p.2.2 hp⟩

private theorem boundedCfg {l ci} (hl : FilteredWF I B d (cfgSorts n) l)
    (hc : TmWF I B d ci .int)
    : FilteredWF I B d (cfgSorts n) (l.filter (fun r => le r[C_INDEX]! ci)) :=
  wf_filteredFilter hl
    (fun ext hr =>
      wf_le ((cfg_sort_index n).2 ▸ hr.field _ (cfg_sort_index n).1)
        (hc.weaken ext.depth ext.slot))

private theorem active {l ci} (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    (hc : TmWF I B d ci .int)
    : FilteredWF I B d (cfgSorts n) (Gen.activeConfigurations ⟨n⟩ l ci d) :=
  let hist := wf_configurationHistory hl
  wf_filteredDrop hist (wf_natSub (wf_length (boundedCfg hist hc)) .int)

private theorem members {l} (hl : FilteredWF I B d (cfgSorts n) l)
    : Vec I B d n .bool (configurationMembers ⟨n⟩ l d) :=
  vecOf (by simp [configurationMembers,unionAt_fields])
    (wf_unionAt hl C_NODES n (fun _ h => cfg_sort_bit h))

private theorem latest {l} (hl : FilteredWF I B d (cfgSorts n) l)
    : Vec I B d n .bool (latestConfigurationMembers ⟨n⟩ l d) :=
  wf_cfgBits (wf_lastD hl hl.dflt) (fun _ h => cfg_sort_bit h)
    (by simp [cfgSorts,C_NODES])

private theorem diff {a b} (ha : Vec I B d n .bool a) (hb : Vec I B d n .bool b)
    : Vec I B d n .bool (SSet.diff a b d) :=
  vecOf (by simp [SSet.diff,ha.width,hb.width]) (wf_diff (vecAll ha) (vecAll hb))

private theorem union {a b} (ha : Vec I B d n .bool a) (hb : Vec I B d n .bool b)
    : Vec I B d n .bool (SSet.union a b d) :=
  vecOf (by simp [SSet.union,ha.width,hb.width]) (wf_union (vecAll ha) (vecAll hb))

private theorem removed {l} (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    : Vec I B d n .bool (removedNodes ⟨n⟩ l d) :=
  diff (members (wf_configurationHistory hl)) (latest (wf_configurationHistory hl))

private theorem retired {l} (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    : Vec I B d n .bool (retiredCommittedNodes ⟨n⟩ l d) := by
  apply vecOf (by simp [retiredCommittedNodes,Ctx.nodes]); intro t ht
  simp [retiredCommittedNodes,Ctx.nodes] at ht
  obtain ⟨j,hj,rfl⟩ := ht
  exact wf_listAny hl (fun _ hr => (rc_sort hj).2 ▸ hr.field _ (rc_sort hj).1)

private theorem nodeCfg {s} (hs : NodeWF I B d n s)
    : FilteredWF I B d (cfgSorts n) (s.activeConfigurations ⟨n⟩ d) :=
  active hs.log (hs.ints _ (by simp))

private theorem nodeMembers {s} (hs : NodeWF I B d n s)
    : Vec I B d n .bool (s.activeMembers ⟨n⟩ d) :=
  members (nodeCfg hs)

private theorem completed {s} (hs : NodeWF I B d n s)
    : Vec I B d n .bool (s.retirementCompletedNodes ⟨n⟩ d) :=
  let l := wf_take hs.log (hs.ints s.ci (by simp));
  diff (removed l) (retired l)

private theorem eligible {s} (hs : NodeWF I B d n s) (self : Nat)
    : Vec I B d n .bool (eligiblePeers ⟨n⟩ s self d) :=
  vecSet (union (nodeMembers hs) (completed hs)) TmWF.bool self

private theorem maxIndex {l} (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    : TmWF I B d (Gen.maxCommittableIndex l d) .int :=
  wf_foldMax .int hl.len (wf_isSignatureAt (lift_listWF hl (.one .int)) (wf_fresh .int))
    (wf_fresh .int) .int

private theorem quorum {l bits} (hl : FilteredWF I B d (cfgSorts n) l)
    (hw : BitsWF I B d bits)
    : TmWF I B d (hasQuorum ⟨n⟩ l bits d) .bool :=
  wf_two_and (wf_filteredAny hl (fun _ _ => TmWF.bool))
    (wf_filteredAll hl (wf_majority hw))

private theorem highest {s} (hs : NodeWF I B d n s) (self : Nat)
    : TmWF I B d (highestCommittableIndex ⟨n⟩ s self d) .int := by
  let body := commitTrial n self s (s.activeMembers ⟨n⟩ d)
  let ext := (Extends.one (B := B) (D := d) .int).trans (.one .int)
  let i := boundVar d .int
  let ci := boundVar (d+1) .int
  have wi := (wf_fresh (inputs := I) (b := B) (depth := d) .int).underBinder .int
  have wc := wf_fresh (inputs := I) (b := PureAst.bind B d .int) (depth := d+1) .int
  have l := lift_listWF hs.log ext
  have mem := nodeMembers hs
  have mw : (s.activeMembers ⟨n⟩ d).size = n := by simpa using mem.width
  have voters := wf_filter (vecAll (mem.lift ext)) (p := fun j => do orL [.bool (j == self),← le i s.mi[j]!]) (by
    intro j hj; exact wf_two_or TmWF.bool (wf_le wi ((vecGet (hs.peers s.mi (by simp)) (mw ▸ hj)).weaken ext.depth ext.slot)))
  have q := quorum (boundedCfg (active l wc) wi) voters
  change TmWF I B d (select (scan .int s.ci body d) s.log.len d) .int
  apply wf_select (wf_scan (hs.ints _ (by simp)) _) hs.log.len
  dsimp only [body,commitTrial,reader_bind]
  apply wf_ite _ wi wc; apply wf_andL; intro t ht
  simp only [List.mem_cons,List.not_mem_nil,or_false] at ht
  rcases ht with rfl|rfl|rfl|rfl
  · exact wf_lt wc wi
  · exact wf_isSignatureAt l wi
  · exact wf_eq (.inl rfl) (wf_termAt l wi) ((hs.ints s.ct (by simp)).weaken ext.depth ext.slot)
  · exact q

private theorem successor {s ex} (hs : NodeWF I B d n s) (hx : Vec I B d n .bool ex)
    (self : Nat)
    : OptWF I B d .int (findSuccessor ⟨n⟩ s self ex d) := by
  let cfg := s.activeConfigurations ⟨n⟩ d
  let elig := SSet.diff (eligiblePeers ⟨n⟩ s self d) ex d
  let lat := (List.range n).toArray.map (fun j => latestMembershipIndex cfg j d)
  let init : SOpt Tm := ⟨.bool false,.int 0⟩
  let fold (m : Nat) := (List.range m).foldl (fun best j => chooseBest s.mi lat elig best j d) init
  have it : Vec I B d n .int lat := by
    apply vecOf (by simp [lat]); intro t ht; simp [lat] at ht
    obtain ⟨j,hj,rfl⟩ := ht
    apply wf_maxD (nodeCfg hs) _ _ TmWF.int
    · exact fun _ hr => (cfg_sort_bit hj).2 ▸ hr.field _ (cfg_sort_bit hj).1
    · exact fun _ hr => (cfg_sort_index n).2 ▸ hr.field _ (cfg_sort_index n).1
  have mi := hs.peers s.mi (by simp)
  have w (m : Nat) (hm : m ≤ n) : OptWF I B d .int (fold m) := by
    induction m with
    | zero => exact ⟨.bool,.int⟩
    | succ k ih =>
        have hk : k < n := by omega
        have e :=
          chooseBest_wf (vecAll mi) (vecAll it) (ih (by omega)) (by simp [mi.width,hk])
            (by simp [lat,hk]) (vecGet (diff (eligible hs self) hx) hk)
        simpa only [fold,List.range_succ,List.foldl_append,List.foldl_cons,List.foldl_nil]
          using e
  have run : findSuccessor ⟨n⟩ s self ex d = fold n := by
    unfold findSuccessor; simp only [reader_bind,reader_arrayMap,pure_apply,Ctx.nodes]; exact run_choices s.mi lat elig _ init
  rw [run]; exact w n (Nat.le_refl _)

private theorem header {m} (hm : MsgWF I B d n m) {j : Nat} (hj : j < msgHeaderSorts.size)
    : TmWF I B d m[j]! msgHeaderSorts[j]! :=
  (append_at _ _ hj) ▸ hm.field j (by simp; omega)

private theorem entries {m} (hm : MsgWF I B d n m)
    : ListWF I B d (Ctx.entrySrts ⟨n⟩) (msgEntries m) := by
  have w := hm.width
  refine ⟨
    header hm (j := M_ENT_OFF) (by decide),
    header hm (j := M_ENT_LEN) (by decide),
    ⟨?_,?_⟩
  ⟩
  · simp [msgEntries,w,M_ENTS,msgHeaderSorts]
  · intro j hj; let ss := (Ctx.entrySrts ⟨n⟩).map Srt.arr
    have key : M_ENTS+j < (msgHeaderSorts ++ ss).size := by change j < ss.size at hj; simp only [Array.size_append]; change 12+j < 12+ss.size; omega
    have eq : (m.extract M_ENTS m.size)[j]! = m[M_ENTS+j]! := by
      have h : M_ENTS+j < m.size := w ▸ key
      have h' : j < (m.extract M_ENTS m.size).size := by simp; omega
      rw [getElem!_pos (m.extract M_ENTS m.size) j h',getElem!_pos m (M_ENTS+j) h,Array.getElem_extract]
    change TmWF I B d (m.extract M_ENTS m.size)[j]! _
    rw [eq]
    exact (suffix_at msgHeaderSorts ss hj) ▸ hm.field _ key

private theorem setField {ss a j v} (h : FieldsWF I B d ss a) (hw : TmWF I B d v ss[j]!)
    : FieldsWF I B d ss (a.set! j v) := by
  refine ⟨by simp [Array.set!_eq_setIfInBounds,h.width],?_⟩
  intro i hi; rw [setField_at a (h.width ▸ hi)]; split
  · rename_i eq; exact eq ▸ hw
  · exact h.field _ hi

private theorem packet {t} (tag : Int) (xs : List (Nat × Tm)) (es : Option SList)
    (wt : TmWF I B d t .int) (fields : ∀ p ∈ xs, TmWF I B d p.2 msgHeaderSorts[p.1]!)
    (logs : ∀ l, es = some l → ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    : MsgWF I B d n (mkMsg ⟨n⟩ tag t xs es d) := by
  have base : FieldsWF I B d msgHeaderSorts (headerBase tag t) := by
    refine ⟨rfl,?_⟩; intro j hj; change j < 12 at hj
    have opts : j=0 ∨ j=1 ∨ j=2 ∨ j=3 ∨ j=4 ∨ j=5 ∨ j=6 ∨ j=7 ∨ j=8 ∨ j=9 ∨ j=10 ∨ j=11 := by omega
    rcases opts with rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl <;> first | exact wt | exact TmWF.int | exact TmWF.bool
  have loop (ys : List (Nat × Tm)) (a : Array Tm) (ha : FieldsWF I B d msgHeaderSorts a) (h : ∀ p ∈ ys,TmWF I B d p.2 msgHeaderSorts[p.1]!) :
      FieldsWF I B d msgHeaderSorts (ys.foldl (fun v p => v.set! p.1 p.2) a) := by
    induction ys generalizing a with
    | nil => exact ha
    | cons p ys ih =>
        exact ih _ (setField ha (h _ List.mem_cons_self)) (fun q hq => h q (List.mem_cons_of_mem _ hq))
  have wh := loop xs _ base fields
  unfold mkMsg; simp only [reader_bind,run_header]
  cases es with
  | none => exact wh.append (wf_literalLog (I := I) (B := B) (d := d) (n := n) []).arrays
  | some l =>
      have wl := logs l rfl; exact (setField (j := M_ENT_LEN) (setField (j := M_ENT_OFF) wh wl.off) wl.len).append wl.arrays

private theorem litBits (xs : CCF.Finset Nat)
    : Vec I B d n .bool ((Ctx.mk n).bitsOf xs) :=
  vecOf
    (by simp [Ctx.bitsOf,Ctx.nodes])
    (by intro t h; simp [Ctx.bitsOf] at h; obtain ⟨_,_,rfl⟩ := h; exact .bool)

private theorem notRetired {s self} (hs : NodeWF I B d n s) (hid : self < n)
    : TmWF I B d (s.isRetiredCommitted ⟨n⟩ self d) .bool :=
  wf_eqK (retirement hs hid).2.2 _

private theorem maxUpTo {l k} (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    (hk : TmWF I B d k .int)
    : TmWF I B d (Gen.maxCommittableIndexUpTo l k d) .int :=
  maxIndex (wf_take hl hk)

private theorem lastIndex {s} (hs : NodeWF I B d n s)
    : TmWF I B d (lastCommittableIndex s d) .int :=
  wf_max (hs.ints s.ci (by simp)) (maxIndex hs.log)

private theorem msgWindow {l p k} (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    (hp : TmWF I B d p .int) (hk : TmWF I B d k .int)
    : ListWF I B d (Ctx.entrySrts ⟨n⟩) (messageEntries l p k d) :=
  wf_take (wf_drop hl hp) (wf_natSub hk hp)

private theorem eqInt {x y} (hx : TmWF I B d x .int) (hy : TmWF I B d y .int)
    : TmWF I B d (eqT x y d) .bool :=
  wf_eq (.inl rfl) hx hy

local macro "list_formation" : tactic =>
  `(tactic| (
    intro t ht; simp only [List.mem_cons,List.not_mem_nil,or_false] at ht
    repeat' first | contradiction | obtain rfl|ht := ht
    all_goals try subst t))

private theorem emptyVec : Vec I B d n .bool (SSet.empty n) := vecConst TmWF.bool

private theorem singletonVec (j : Nat) : Vec I B d n .bool (SSet.single n j) :=
  vecSet emptyVec TmWF.bool j

/-- Formation rules are syntax directed; do not unfold arbitrary terms while selecting
    a rule (some represent entire scans). -/
local macro "form" : tactic =>
  `(tactic| repeat' first
    | assumption
    | with_reducible exact TmWF.int
    | with_reducible exact TmWF.bool
    | with_reducible apply wf_ite
    | with_reducible apply wf_not
    | with_reducible apply wf_lt
    | with_reducible apply wf_le
    | with_reducible apply wf_eqK
    | with_reducible apply eqInt
    | with_reducible apply wf_max
    | with_reducible apply wf_min
    | with_reducible apply wf_addK
    | with_reducible apply wf_add
    | with_reducible apply wf_natSub
    | with_reducible apply wf_andL; list_formation
    | with_reducible apply wf_orL; list_formation
    | with_reducible apply wf_termAt
    | with_reducible apply wf_isSignatureAt
    | with_reducible apply lastIndex
    | with_reducible apply maxIndex
    | with_reducible apply maxUpTo
    | with_reducible apply wf_take
    | with_reducible apply wf_drop
    | with_reducible apply wf_mergeList
    | with_reducible apply wf_mergeNode
    | with_reducible apply wf_append
    | with_reducible apply wf_push
    | with_reducible apply wf_entryRecord
    | with_reducible apply msgWindow
    | with_reducible apply nodeMembers
    | with_reducible apply nodeCfg
    | with_reducible apply litBits
    | with_reducible apply emptyVec
    | with_reducible apply singletonVec
    | with_reducible apply eligible
    | with_reducible apply notRetired
    | with_reducible apply wf_code
    | with_reducible apply wf_ofCode
    | with_reducible apply wf_getD
    | with_reducible apply highest
    | with_reducible apply completed
    | with_reducible apply retired
    | with_reducible apply quorum
    | with_reducible apply wf_nonempty
    | with_reducible apply vecGet
    | with_reducible apply vecSet
    | with_reducible apply vecConst
    | with_reducible apply entries
    | with_reducible apply ListWF.len
    | with_reducible apply OptWF.flag
    | with_reducible apply OptWF.val)

private theorem record {s self ci} (hs : NodeWF I B d n s) (hid : self < n)
    (hc : TmWF I B d ci .int)
    : NodeWF I B d n (s.recordCommit ⟨n⟩ self ci d) := by
  unpack hs
  let marker := firstLogIndexAfter (s.log.take ci d) (.int 0) (fun e => pure e[E_RC_START n+self]!) d
  have mark : OptWF I B d .int marker := wf_firstLogField (wf_take hs.log hc) .int (rc_sort hid).1 (rc_sort hid).2
  let confirmed := le (.int 0) s.rci d
  let next := {s with ci,rci := iteT confirmed s.rci (marker.code d) d}
  have conf : TmWF I B d confirmed .bool := wf_le .int (hs.ints _ (by simp))
  have nW : NodeWF I B d n next := by apply node <;> dsimp only [next] <;> form
  have r := notRetired nW hid
  let clear := andL [notT confirmed d,next.isRetiredCommitted ⟨n⟩ self d] d
  have clearW : TmWF I B d clear .bool := wf_two_and (wf_not conf) r
  change NodeWF I B d n {next with role := iteT clear (.int ROLE_NONE) s.role d,pk := iteT clear (.bool false) s.pk d}
  unpack nW; apply node <;> dsimp only <;> form

local macro "headers " h:term : tactic =>
  `(tactic| (
    have := header $h (j := M_TAG) (by decide)
    have := header $h (j := M_TERM) (by decide)
    have := header $h (j := M_PREV) (by decide)
    have := header $h (j := M_PREV_TERM) (by decide)
    have := header $h (j := M_PRIMARY_COMMIT) (by decide)
    have := header $h (j := M_LAST_LOG) (by decide)
    have := header $h (j := M_SUCCESS) (by decide)
    have := header $h (j := M_GRANTED) (by decide)
    have := header $h (j := M_LC_TERM) (by decide)
    have := header $h (j := M_LC_INDEX) (by decide)))

private theorem ordinaryPacket {tag t xs} (wt : TmWF I B d t .int)
    (h : ∀ p ∈ xs,TmWF I B d p.2 msgHeaderSorts[p.1]!)
    : MsgWF I B d n (mkMsg ⟨n⟩ tag t xs none d) :=
  packet _ _ _ wt h (by simp)

private theorem aePacket {s dst k} (hs : NodeWF I B d n s) (hd : dst < n)
    (wk : TmWF I B d k .int)
    : MsgWF I B d n (makeAppendEntriesRequest ⟨n⟩ s dst k d) := by
  have p := vecGet (hs.peers s.sent (by simp)) hd
  dsimp only [makeAppendEntriesRequest,reader_bind]
  apply packet _ _ _ (hs.ints s.ct (by simp))
  · list_formation
    · exact p
    · exact wf_termAt hs.log p
    · exact hs.ints s.ci (by simp)
  · intro l h; cases h; exact msgWindow hs.log p wk

private theorem votePacket {s} (hs : NodeWF I B d n s) (tag : Int)
    : MsgWF I B d n (makeRequestVoteRequest ⟨n⟩ tag s d) := by
  dsimp only [makeRequestVoteRequest,reader_bind]; apply ordinaryPacket
    (hs.ints s.ct (by simp))
  list_formation
  · exact wf_termAt hs.log (lastIndex hs)
  · exact lastIndex hs

private theorem retry {l i t} (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    (wi : TmWF I B d i .int) (wt : TmWF I B d t .int)
    : TmWF I B d (Gen.findHighestPossibleMatch l i t d) .int := by
  unfold Gen.findHighestPossibleMatch; simp only [reader_bind]
  apply wf_foldMax TmWF.int (wf_min wi hl.len) _ (wf_fresh .int) TmWF.int
  exact wf_two_and (wf_lt .int (wf_fresh _)) (wf_le (wf_termAt (lift_listWF hl (.one .int)) (wf_fresh _)) (wt.underBinder _))

private theorem findConflict {s m} (hs : NodeWF I B d n s) (hm : MsgWF I B d n m)
    : OptWF I B d .int (Gen.firstTermConflictIndex s m d) := by
  let p := m[M_PREV]!
  have wp : TmWF I B d p .int := header hm (j := M_PREV) (by decide)
  have lt := wf_drop hs.log wp
  have inc := entries hm
  let field {l : SList} (h : ListWF I B d (Ctx.entrySrts ⟨n⟩) l) :=
    (show TmWF I (PureAst.bind B d .int) (d+1) (l.getF (boundVar d .int) E_TERM (d+1)) .int from
      sort_term n ▸ wf_getF (lift_listWF h (.one .int)) (wf_fresh _) (width_term n))
  unfold Gen.firstTermConflictIndex; simp only [reader_bind,pure_apply]
  suffices w : TmWF I B d (foldFirst _ _ _ _ _ d) .int from ⟨wf_lt .int w,w⟩
  exact wf_foldFirst .int (wf_addK (wf_min lt.len inc.len) _)
    (wf_not (eqInt (field lt) (field inc)))
    (wf_addK (wf_add (wp.underBinder _) (wf_fresh _)) 1) .int

private abbrev E {α : Type} (I B : SortEnv) (d n : Nat) (P : α → Prop) (a : EM α) :=
  EffectWF I B d (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) P a

private abbrev U := fun (I B : SortEnv) (d n : Nat) => E I B d n (fun _ : Unit => True)

private theorem ret {α : Type} {P : α → Prop} {x} (hx : P x) : E I B d n P (pure x) :=
  fun _ h => ⟨hx,h⟩

private theorem seq {α β : Type} {x : EM α} {f : α → EM β} {P Q}
    (h : E I B d n P x) (next : ∀ a, P a → E I B d n Q (f a))
    : E I B d n Q (x >>= f) := by
  intro st he; rw [em_bind]; have ⟨r,h'⟩ := h st he; exact next _ r _ h'

private theorem read {α β : Type} {x : GM α} {f : α → EM β} {P}
    (next : E I B d n P (f (x d)))
    : E I B d n P (liftM x >>= f) := by
  intro eff he; rw [runAt_read]; exact next _ he

private theorem afterUnit {β : Type} {x : EM Unit} {f : Unit → EM β} {P}
    (h : U I B d n x) (next : E I B d n P (f ()))
    : E I B d n P (x >>= f) :=
  seq h (fun _ _ => next)

private theorem branch {g a b} (wg : TmWF I B d g .bool) (wa : Good I B d n a)
    (wb : Good I B d n b)
    : Good I B d n (sif g a b) :=
  wf_sif wg wa wb (fun _ _ => wf_mergeNode wg)

private theorem branchU {g a b} (wg : TmWF I B d g .bool) (wa : U I B d n a)
    (wb : U I B d n b)
    : U I B d n (sif g a b) :=
  wf_sif (P := fun _ : Unit => True) wg wa wb (fun _ _ _ _ => trivial)

private theorem loop {α β : Type} {xs : List α} {x : β} {P : β → Prop}
    {f : α → β → EM (ForInStep β)} (hx : P x)
    (hf
      : ∀ a ∈ xs,
          ∀ b,
            P b
            → E I B d n
                (fun step =>
                  match step with
                  | .yield y | .done y => P y)
                (f a b))
    : E I B d n P (forIn xs x f) := by
  induction xs generalizing x with
  | nil => exact ret hx
  | cons a xs ih =>
      rw [List.forIn_cons]; apply seq (hf a List.mem_cons_self _ hx)
      intro step h; cases step with
      | done => exact ret h
      | yield => exact ih h (fun j hj => hf j (List.mem_cons_of_mem _ hj))

private theorem mapNodes {f : Nat → GM Tm} {k} (hf : ∀ j<n,TmWF I B d (f j d) k)
    : E I B d n (Vec I B d n k) ((List.range n).toArray.mapM (fun j => liftM (f j))) := by
  intro eff he; rw [Simulation.mapLift]
  exact ⟨
    vecOf
      (by simp)
      (by intro t h; simp at h; obtain ⟨j,hj,rfl⟩ := h; exact hf j hj),
    he
  ⟩

private theorem canStart {s self} (hs : NodeWF I B d n s) (hid : self < n)
    : TmWF I B d (canStartElection ⟨n⟩ s self d) .bool := by
  have signed := members (boundedCfg (nodeCfg hs) (maxIndex hs.log))
  have known := vecGet signed hid
  have comp := vecGet (completed hs) hid
  have ret := notRetired hs hid
  unpack hs; dsimp only [canStartElection,SNode.signedActiveConfigurations,reader_bind,pure_apply]; form

private theorem readyVote {s m} (hs : NodeWF I B d n s) (hm : MsgWF I B d n m)
    : TmWF I B d (voteLogUpToDate s m d) .bool := by
  headers hm; unpack hs; dsimp only [voteLogUpToDate,Gen.maxCommittableTerm,reader_bind]; form

private theorem nomination {s x} (hs : NodeWF I B d n s) (hx : Vec I B d n .bool x)
    (self : Nat)
    : Good I B d n (nominateSuccessor ⟨n⟩ s self x) := by
  have best := successor hs hx self
  have msg := ordinaryPacket (n := n) (tag := TAG_PROPOSE) (hs.ints s.ct (by simp)) (xs := []) (by simp)
  unfold nominateSuccessor; apply read; apply afterUnit
    (wf_guardE (wf_eqK (hs.ints s.role (by simp)) _))
  apply read; apply afterUnit (f := fun _ => pure s) _
    (ret hs); apply wf_swhen best.flag; apply read; exact wf_sendAtE msg best.val _

private theorem advance {s self} (hs : NodeWF I B d n s) (hid : self < n)
    : Good I B d n (advanceCommit ⟨n⟩ s self) := by
  let ci := highestCommittableIndex ⟨n⟩ s self d
  have wc : TmWF I B d ci .int := highest hs self
  let after := s.recordCommit ⟨n⟩ self ci d
  have wa : NodeWF I B d n after := record hs hid wc
  have rc := wa.ints after.rci (by simp)
  have fr := wf_getD (wf_ofCode rc) wc
  have exc := retired (wf_take hs.log fr)
  have nom := nomination hs exc self
  unfold advanceCommit; apply read; apply read; apply branch
    (wf_le wc (hs.ints s.ci (by simp))) (ret hs)
  repeat' apply read
  apply afterUnit (f := fun _ => pure after) _ (ret wa); apply wf_swhen
    (wf_two_and (notRetired wa hid) (wf_eqK (hs.ints s.role (by simp)) _))
  repeat' apply read
  exact seq nom (fun _ _ => ret trivial)

private theorem sendEntries {s self dst k} (hs : NodeWF I B d n s) (hid : self < n)
    (wk : TmWF I B d k .int)
    : Good I B d n (Gen.sendEntries ⟨n⟩ self s dst k) := by
  unfold Gen.sendEntries; split
  · exact afterUnit (wf_guardE TmWF.bool) (ret hs)
  · rename_i h; have hd : dst < n := Nat.lt_of_not_ge h
    have p := vecGet (hs.peers s.sent (by simp)) hd
    have el := vecGet (eligible hs self) hd
    have msg := aePacket hs hd wk
    have rs := notRetired hs hid
    have term := wf_termAt hs.log wk
    have all := wf_listAll (msgWindow hs.log p wk) (p := fun r => eqT r[E_TERM]! (termAt s.log k d)) (by
      intro B' d' row ext hr; exact eqInt (sort_term n ▸ hr.field E_TERM (width_term n)) (term.weaken ext.depth ext.slot))
    unpack hs
    repeat' apply read
    apply afterUnit (wf_guardE ?_) _
    · form
    · apply read; apply afterUnit (wf_sendE msg dst); apply ret; apply node <;> dsimp only <;> form

private theorem primaryState {s} (hs : NodeWF I B d n s)
    : NodeWF I B d n (Gen.primaryState ⟨n⟩ s d) := by
  unpack hs
  dsimp only [Gen.primaryState,reader_bind,pure_apply]; apply node <;> dsimp only <;> form

private theorem fanout {bits : SSet} {mk : Nat → GM SMsg} (hb : Vec I B d n .bool bits)
    (hm : ∀ j<n,MsgWF I B d n (mk j d))
    : U I B d n
        (forIn (List.range n) ()
          (fun j _ => do
            swhen bits[j]!
              (do
                sendE (← mk j) j);
            pure (.yield ()))) := by
  apply loop trivial; intro j hj _ _; have id := List.mem_range.mp hj
  apply afterUnit (wf_swhen (vecGet hb id) (read (wf_sendE (hm j id) j))); exact ret trivial

private theorem promote {s self} (hs : NodeWF I B d n s) (hid : self < n)
    : Good I B d n (becomePrimary ⟨n⟩ self s) := by
  unfold becomePrimary; apply read; apply seq (advance (primaryState hs) hid); intro z hz; apply read
  apply afterUnit (f := fun _ => pure z) _ (ret hz); apply fanout (eligible hz self); intro j hj; exact aePacket hz hj hz.log.len

private theorem elect {s self} (hs : NodeWF I B d n s) (hid : self < n)
    : Good I B d n (electIfQuorum ⟨n⟩ self s) := by
  have q := quorum (nodeCfg hs) (vecAll (hs.votes s.votes (by simp)))
  unpack hs; unfold electIfQuorum; iterate 6 apply read
  apply branch _ (promote hs hid) (ret hs); form

private theorem broadcast {s m} (hs : NodeWF I B d n s) (hm : MsgWF I B d n m)
    (self : Nat)
    : U I B d n (broadcastToOthers ⟨n⟩ self s m) := by
  unfold broadcastToOthers; apply read; apply loop trivial
  intro j hj _ _; apply afterUnit (wf_swhen (vecGet (vecSet (nodeMembers hs) TmWF.bool self) (List.mem_range.mp hj)) (wf_sendE hm j)); exact ret trivial

private theorem candidacy {s self} (hs : NodeWF I B d n s) (hid : self < n)
    : Good I B d n (becomeCandidate ⟨n⟩ s self) := by
  let z := Simulation.campaign s self n (addK s.ct 1 d)
  have hz : NodeWF I B d n z := by unpack hs; apply node <;> dsimp only [z,Simulation.campaign] <;> form
  unfold becomeCandidate; apply read; apply seq (elect hz hid); intro next hn; apply read
  exact afterUnit (broadcast hz (votePacket hz TAG_RV) self) (ret hn)

private theorem preCandidate {s self} (hs : NodeWF I B d n s) (hid : self < n)
    : Good I B d n (becomePreVoteCandidate ⟨n⟩ s self) := by
  let z := {s with role := .int ROLE_PREVOTE,pk := .bool false,pv := SSet.single n self}
  have hz : NodeWF I B d n z := by unpack hs; apply node <;> dsimp only [z] <;> form
  unfold becomePreVoteCandidate; apply read; apply read
  apply branch (quorum (nodeCfg hz) (vecAll (hz.votes z.pv (by simp)))) (candidacy hz hid)
  apply read; exact afterUnit (broadcast hz (votePacket hz TAG_RPV) self) (ret hz)

private theorem runEq {α : Type} {a b : EM α} {P} (h : E I B d n P a) (eq : RunAt d b a)
    : E I B d n P b :=
  fun st he => by rw [eq]; exact h st he

private theorem push {s} (hs : NodeWF I B d n s) (x : Model.Node.EntryContent)
    : Good I B d n (Simulation.pushAction n s x) := by
  unfold Simulation.pushAction; apply read; apply ret
  unpack hs; apply node <;> dsimp only <;> form

private theorem hook {s} (hs : NodeWF I B d n s) (self : Nat) (nodes : CCF.Finset Nat)
    (x : Model.Node.EntryContent)
    : Good I B d n (Simulation.hook n self s nodes x) := by
  have bits := litBits (I := I) (B := B) (d := d) (n := n) nodes
  have old := latest (wf_configurationHistory hs.log)
  have gone := removed hs.log
  have gate : TmWF I B d (Simulation.hookGate ⟨n⟩ s nodes d) .bool := by
    apply wf_andL; list_formation
    · exact .bool
    · exact wf_not (wf_eqS (vecAll bits) (vecAll old))
    · exact wf_not (wf_nonempty (wf_inter (vecAll bits) (vecAll gone)))
  let added : SSet := Simulation.hookBits ⟨n⟩ s self nodes d
  have wa : Vec I B d n .bool added := vecSet (diff bits (eligible hs self)) TmWF.bool self
  unfold Simulation.hook; apply read; apply afterUnit (wf_guardE gate); apply read
  apply seq
    (mapNodes (f := fun j => iteT added[j]! s.log.len s.sent[j]!)
      (fun j hj =>
        wf_ite (vecGet wa hj) hs.log.len (vecGet (hs.peers s.sent (by simp)) hj)))
  intro v hv; let z := {s with sent := v}
  have hz : NodeWF I B d n z := by unpack hs; apply node <;> assumption
  exact afterUnit (f := fun _ => Simulation.pushAction n z x)
    (fanout wa (fun j hj => aePacket hz hj hz.log.len)) (push hz x)

private theorem appendOne {s} (hs : NodeWF I B d n s) (self : Nat)
    (x : Model.Node.EntryContent)
    : Good I B d n (appendEntry ⟨n⟩ self s x) := by
  have sig := wf_lt TmWF.int hs.log.len (a := .int 0)
  have rc := litBits (I := I) (B := B) (d := d) (n := n) x.metadata.retirementConfirmations
  have gate := wf_subset (vecAll rc) (wf_diff (vecAll (completed hs)) (vecAll (retired hs.log)))
  unfold appendEntry; dsimp only
  by_cases test : x.isSignature = true <;> simp only [test,Bool.false_eq_true,ite_true,ite_false]
  all_goals try (apply read; apply afterUnit (wf_guardE sig))
  all_goals by_cases has : x.metadata.retirementConfirmations.Nonempty <;> simp only [has,ite_true,ite_false]
  all_goals try ((iterate 4 apply read); apply afterUnit (wf_guardE gate))
  all_goals cases cfg : x.metadata.configuration with
  | none => exact push hs x
  | some nodes =>
      apply runEq (hook hs self nodes x); intro eff; simp only [Simulation.hook,Simulation.hookGate,Simulation.hookBits,em_bind]; rfl

private theorem batch {s self} (hs : NodeWF I B d n s) (hid : self < n)
    (xs : List Model.Node.AppendEntryInput)
    : Good I B d n (appendBatch ⟨n⟩ self s xs) := by
  unfold appendBatch; (iterate 4 apply read); refine afterUnit (wf_guardE ?_) ?_
  · unpack hs; form
  · apply seq (P := NodeWF I B d n)
    · apply loop hs; intro x _ a ha
      apply seq (appendOne ha self x.content); intro b hb
      apply seq (P := NodeWF I B d n)
      · apply loop hb; rintro ⟨dst,k⟩ _ z hz
        exact seq (sendEntries hz hid (dst := dst) (k := .int k) TmWF.int) (fun _ hw => ret hw)
      · intro _ hw; exact ret hw
    · intro _ hw; exact advance hw hid

private theorem action {s self} (hs : NodeWF I B d n s) (hid : self < n)
    (i : Model.Node.Input)
    : Good I B d n (Gen.act ⟨n⟩ self s i) := by
  cases i with
  | append xs => exact batch hs hid xs
  | sendEntries dst last =>
      exact sendEntries hs hid (dst := dst) (k := .int last) TmWF.int
  | initAsBackup xs => apply read; exact backup hs (wf_literalLog xs)
  | nominateSuccessor => exact nomination hs emptyVec self
  | timeout t =>
      cases t with
      | election =>
          unfold Gen.act startElection; apply read; exact afterUnit (wf_guardE (canStart hs hid)) (preCandidate hs hid)
      | checkQuorum =>
          unfold Gen.act checkQuorum; (iterate 4 apply read)
          apply afterUnit
            (wf_guardE
              (wf_two_and (wf_eqK (hs.ints s.role (by simp)) _)
                (wf_nonempty (wf_erase (vecAll (nodeMembers hs)) self))))
          apply ret; unpack hs; apply node <;> dsimp only <;> form

private theorem withLog {s l} (hs : NodeWF I B d n s)
    (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    : NodeWF I B d n {s with log := l} := by
  unpack hs; apply node <;> assumption

private theorem follower {s m self} (hs : NodeWF I B d n s) (hm : MsgWF I B d n m)
    (hid : self < n)
    : let pair := Gen.handleAppendEntiresFromPrimary ⟨n⟩ self s m d
      NodeWF I B d n pair.1 ∧ MsgWF I B d n pair.2 := by
  let inc := msgEntries m
  let prev := m[M_PREV]!
  let l := s.log.append (inc.drop (natSub s.log.len prev d) d) d
  let last := addT prev inc.len d
  let lim := minT m[M_PRIMARY_COMMIT]! last d
  let atK (k : Tm) := Follower.atTerm l s.ci lim k d
  let mark := firstLogIndexAfter l (.int 0) (fun r => pure r[E_RC_START n+self]!) d
  let first := Follower.firstCut l s.log.len s.ci lim mark d
  have wp : TmWF I B d prev .int := header hm (j := M_PREV) (by decide)
  have wl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l := wf_append hs.log (wf_drop (entries hm) (wf_natSub hs.log.len wp))
  have lastW : TmWF I B d last .int := wf_add wp (entries hm).len
  have limW : TmWF I B d lim .int := wf_min (header hm (j := M_PRIMARY_COMMIT) (by decide)) lastW
  have wc := hs.ints s.ci (by simp)
  have wm : OptWF I B d .int mark := wf_firstLogField wl .int (rc_sort hid).1 (rc_sort hid).2
  have atW {B' d' k} (ext : Extends B d B' d') (w : TmWF I B' d' k .int) : TmWF I B' d' (Follower.atTerm l s.ci lim k d') .int :=
    wf_max (wc.weaken ext.depth ext.slot) (maxUpTo (lift_listWF wl ext) (wf_min w (limW.weaken ext.depth ext.slot)))
  have cutW : TmWF I B d first .int := by
    dsimp only [first,Follower.firstCut,reader_bind]
    apply wf_foldFirst (wf_addK hs.log.len _) wl.len _ (wf_fresh .int) wl.len
    simp only [reader_bind]; apply wf_andL; list_formation
    · exact wf_isSignatureAt (lift_listWF wl (.one .int)) (wf_fresh _)
    · exact wm.flag.underBinder _
    · exact wf_le (wm.val.underBinder _) (wf_min (wf_fresh _) (atW (.one .int) (wf_fresh _)))
  have mid := record (withLog hs (wf_take wl cutW)) hid (atW Extends.refl cutW)
  have next := record (withLog mid wl) hid (atW Extends.refl wl.len)
  refine ⟨
    next,
    ordinaryPacket (next.ints _ (by exact List.mem_cons_of_mem _ List.mem_cons_self)) ?_
  ⟩
  list_formation
  · exact .bool
  · exact lastW

private theorem pairSend (v : SNode × SMsg) (h : NodeWF I B d n v.1 ∧ MsgWF I B d n v.2)
    (src : Nat)
    : Good I B d n
        (match v with
          | (z,m) => do sendE m src; pure z) := by
  cases v; exact afterUnit (wf_sendE h.2 src) (ret h.1)

private theorem aeReplyPacket {t k} (wt : TmWF I B d t .int) (wk : TmWF I B d k .int)
    : MsgWF I B d n
        (mkMsg ⟨n⟩ TAG_AER t [(M_SUCCESS,.bool false),(M_LAST_LOG,k)] none d) := by
  apply ordinaryPacket wt; list_formation; exact .bool; exact wk

private theorem rejectAppend {s m} (hs : NodeWF I B d n s) (hm : MsgWF I B d n m)
    (src : Nat)
    : Good I B d n (Receivers.deny n src s m) := by
  have wp : TmWF I B d m[M_PREV]! .int := header hm (j := M_PREV) (by decide)
  have hint := retry hs.log wp (header hm (j := M_PREV_TERM) (by decide))
  have cur := aeReplyPacket (n := n) (hs.ints s.ct (by simp)) hs.log.len
  have back := aeReplyPacket (n := n) (wf_termAt hs.log hint) hint
  headers hm; unpack hs
  unfold Receivers.deny; (iterate 5 apply read)
  apply afterUnit (f := fun _ => pure s) _
    (ret hs); refine branchU ?_ (wf_sendE cur src) ?_
  · form
  · (iterate 3 apply read); exact wf_sendE back src

private theorem acceptAppend {s m self} (hs : NodeWF I B d n s) (hm : MsgWF I B d n m)
    (hid : self < n) (src : Nat)
    : Good I B d n (Receivers.accept n self src s m) := by
  let z := {s with pk := .bool true}
  have hz : NodeWF I B d n z := by unpack hs; apply node <;> dsimp only [z] <;> form
  let o := Gen.firstTermConflictIndex z m d
  have ho : OptWF I B d .int o := findConflict hz hm
  let trimmed := {z with log := z.log.take (natSub o.val (.int 1) d) d,nf := .bool false}
  have ht : NodeWF I B d n trimmed := by
    unpack hz; apply node <;> dsimp only [trimmed] <;> form
  let resolved : SNode := Merge.merge o.isSome trimmed z d
  have resolvedW : NodeWF I B d n resolved := wf_mergeNode ho.flag ht hz
  have gate := wf_two_or (wf_lt (header hm (j := M_PREV) (by decide)) (hz.ints z.ci (by simp))) (wf_two_and ho.flag (wf_not (hz.flags z.nf (by simp))))
  unfold Receivers.accept; (iterate 5 apply read); apply branch gate
    (ret hz); (iterate 4 apply read)
  exact pairSend _ (follower resolvedW hm hid) src

private theorem aeRequest {s m self} (hs : NodeWF I B d n s) (hm : MsgWF I B d n m)
    (hid : self < n) (src : Nat)
    : Good I B d n (handleAppendEntriesRequest ⟨n⟩ self src s m) := by
  let z : SNode := Receivers.settle s m d
  have wt : TmWF I B d m[M_TERM]! .int := header hm (j := M_TERM) (by decide)
  have hz : NodeWF I B d n z := by
    have a := aware hs wt; unpack hs
    dsimp only [z,Receivers.settle,reader_bind]; apply wf_mergeNode _ a hs; form
  have matchW : TmWF I B d (Gen.appendEntryMatchesLog z m d) .bool := by
    headers hm; unpack hz; dsimp only [Gen.appendEntryMatchesLog,reader_bind]; form
  have gate := wf_two_or (wf_lt wt (hz.ints z.ct (by simp))) (wf_not matchW)
  unfold handleAppendEntriesRequest; (iterate 11 apply read)
  exact branch gate (rejectAppend hz hm src) (acceptAppend hz hm hid src)

private theorem aeReply {s m self src} (hs : NodeWF I B d n s) (hm : MsgWF I B d n m)
    (hid : self < n) (hsr : src < n)
    : Good I B d n (handleAppendEntriesResponse ⟨n⟩ self s src m) := by
  have w := retry hs.log (header hm (j := M_LAST_LOG) (by decide)) (header hm (j := M_TERM) (by decide))
  have mi := vecGet (hs.peers s.mi (by simp)) hsr
  have sent := vecGet (hs.peers s.sent (by simp)) hsr
  headers hm; unpack hs
  unfold handleAppendEntriesResponse; (iterate 2 apply read); refine branch ?_ (ret hs) ?_
  · form
  · refine branch ?_ ?_ ?_
    · assumption
    · (iterate 2 apply read); refine branch ?_ ?_ (ret hs)
      · form
      · apply advance _ hid; apply node <;> dsimp only <;> form
    · (iterate 3 apply read); apply ret; apply node <;> dsimp only <;> form

private theorem voteReplyPacket {t g tag} (ht : TmWF I B d t .int)
    (hg : TmWF I B d g .bool)
    : MsgWF I B d n (mkMsg ⟨n⟩ tag t [(M_GRANTED,g)] none d) := by
  apply ordinaryPacket ht; list_formation; exact hg

private theorem voter {s m} (hs : NodeWF I B d n s) (hm : MsgWF I B d n m) (src : Nat)
    : Good I B d n (handleRequestVoteRequest ⟨n⟩ s src m)
      ∧ Good I B d n (handleRequestPreVoteRequest ⟨n⟩ s src m) := by
  have fresh := readyVote hs hm; headers hm; unpack hs
  constructor
  · unfold handleRequestVoteRequest; (iterate 8 apply read)
    refine afterUnit (wf_sendE (voteReplyPacket (hs.ints s.ct (by simp)) ?_) src) ?_
    · form
    · apply read; apply ret; apply node <;> dsimp only <;> form
  · unfold handleRequestPreVoteRequest; (iterate 4 apply read)
    apply afterUnit (f := fun _ => pure s) (wf_sendE (voteReplyPacket (hs.ints s.ct (by simp)) ?_) src) (ret hs); form

private theorem countVotes {s m self} (hs : NodeWF I B d n s) (hm : MsgWF I B d n m)
    (hid : self < n) (src : Nat)
    : Good I B d n (handleRequestVoteResponse ⟨n⟩ self s src m)
      ∧ Good I B d n (handleRequestPreVoteResponse ⟨n⟩ self s src m) := by
  headers hm; unpack hs
  constructor
  · unfold handleRequestVoteResponse; (iterate 3 apply read); refine branch ?_ ?_ (ret hs)
    · form
    · apply elect _ hid; apply node <;> dsimp only [SSet.insert] <;> form
  · let z := {s with pv := s.pv.insert src}
    have hz : NodeWF I B d n z := by apply node <;> dsimp only [z,SSet.insert] <;> form
    unfold handleRequestPreVoteResponse; (iterate 3 apply read); refine branch ?_ ?_ (ret hs)
    · form
    · (iterate 2 apply read); exact branch (quorum (nodeCfg hz) (vecAll (hz.votes z.pv (by simp)))) (candidacy hz hid) (ret hz)

private theorem observe {s m} (hs : NodeWF I B d n s) (hm : MsgWF I B d n m)
    : NodeWF I B d n (Gen.observeTerm s m d) := by
  have w := aware hs (header hm (j := M_TERM) (by decide))
  unpack hs; headers hm; dsimp only [Gen.observeTerm,Gen.updateTerm,reader_bind]; form

private theorem receiver {s m self src} (hs : NodeWF I B d n s) (hm : MsgWF I B d n m)
    (hid : self < n) (hsr : src < n)
    : Good I B d n (Gen.receive ⟨n⟩ self src s m) := by
  let z : SNode := Gen.observeTerm s m d
  have hz : NodeWF I B d n z := observe hs hm
  have known := vecGet (eligible hs self) hsr
  have start := canStart hz hid
  have v := voter hz hm src
  have c := countVotes hz hm hid src
  headers hm; unpack hz; unfold Gen.receive
  (iterate 7 apply read); refine branch ?_ (ret hs) ?_
  · form
  · (iterate 7 apply read)
    refine branch ?_ (aeRequest hz hm hid src) ?_; · form
    refine branch ?_ (aeReply hz hm hid hsr) ?_; · form
    refine branch ?_ v.1 ?_; · form
    refine branch ?_ c.1 ?_; · form
    refine branch ?_ v.2 ?_; · form
    refine branch ?_ c.2 ?_; · form
    unfold handleProposeRequestVoteRequest; (iterate 3 apply read)
    refine branch ?_ (candidacy hz hid) (ret hz); form

end Formation

theorem literalLog_wf (xs : List Model.Node.Entry)
    : ListWF I B d (Ctx.entrySrts ⟨n⟩) (Gen.literalLog ⟨n⟩ xs d) :=
  wf_literalLog xs

theorem retirement_wf {s : SNode} {self} (hs : NodeWF I B d n s) (hid : self < n)
    : let r := s.retirement ⟨n⟩ self d
      OptWF I B d .int r.index
      ∧ OptWF I B d .int r.committableIndex
      ∧ TmWF I B d r.phase .int :=
  Formation.retirement hs hid

theorem initAsBackup_wf {s : SNode} {l : SList} (hs : NodeWF I B d n s)
    (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    : let out := Gen.initAsBackup s l {} d
      NodeWF I B d n out.1
      ∧ TmWF I B d out.2.ok .bool
      ∧ ∀ p ∈ out.2.sends, TmWF I B d p.1 .bool ∧ MsgWF I B d n p.2.2 :=
  Formation.finish (Formation.backup hs hl)

theorem act_wf {self s} (i : Model.Node.Input) (hid : self < n) (hs : NodeWF I B d n s)
    : let out := Gen.act ⟨n⟩ self s i {} d
      NodeWF I B d n out.1
      ∧ TmWF I B d out.2.ok .bool
      ∧ ∀ p ∈ out.2.sends, TmWF I B d p.1 .bool ∧ MsgWF I B d n p.2.2 :=
  Formation.finish (Formation.action hs hid i)

theorem receive_wf {self src s m} (hid : self < n) (hsr : src < n) (hs : NodeWF I B d n s)
    (hm : MsgWF I B d n m)
    : let out := Gen.receive ⟨n⟩ self src s m {} d
      NodeWF I B d n out.1
      ∧ TmWF I B d out.2.ok .bool
      ∧ ∀ p ∈ out.2.sends, TmWF I B d p.1 .bool ∧ MsgWF I B d n p.2.2 :=
  Formation.finish (Formation.receiver hs hm hid hsr)

end Consensus.MidTrace.Proofs.PureNode
