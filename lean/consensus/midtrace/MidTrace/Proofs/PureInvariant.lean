module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Proofs.PureLists
public import MidTrace.Encoder.InitInvariant

import all MidTrace.Model.InitInvariant

@[expose] public section

namespace Consensus.MidTrace.Proofs.PureInvariant

open Gen PureAst PureLists

variable (σ e : Assignment) (d : Nat)

def Signatures (log : SList) (xs : List Model.Node.Entry) : Prop :=
  Represents σ e log E_SIG (xs.map fun x => Value.bool x.content.isSignature)

theorem signature_correct (log : SList) (xs : List Model.Node.Entry)
    (h : Signatures σ e log xs) (i : Tm) (k : Nat) (hi : num σ e i = k)
    : ((Gen.isSignatureAt log i d).eval σ e).b = Model.Node.isSignatureAt xs k := by
  obtain ⟨hl, hc⟩ := h
  simp only [List.length_map] at hl hc
  rw [signature_at, hi, hl]
  cases k with
  | zero => simp [Model.Node.isSignatureAt, Model.Node.entryAt?]
  | succ k =>
      by_cases hk : k < xs.length
      · have w := hc k hk
        simp only [List.getElem_map] at w
        simp [w, Model.Node.isSignatureAt, Model.Node.entryAt?, hk, Value.b]
        omega
      · simp [Model.Node.isSignatureAt, Model.Node.entryAt?, getElem?_neg xs k hk]
        omega

/-- Equivalence, not just necessity: this is the commit-frontier clause of the
reviewable concrete cut checker on every log and every possible commit index. -/
theorem commitFrontier_correct (s : SNode) (xs : List Model.Node.Entry)
    (h : Signatures σ e s.log xs) (ci : Nat) (hc : s.ci.eval σ e = .int ci)
    : ((InitInvariant.commitFrontier s d).eval σ e).b
      = (decide (ci ≤ xs.length) && (ci == 0 || Model.Node.isSignatureAt xs ci)) := by
  have hl := h.1
  simp only [List.length_map] at hl
  have hci : num σ e s.ci = ci := by simp [num, hc]
  change ((andL [le s.ci s.log.len d, orL [eqK s.ci 0 d, Gen.isSignatureAt s.log s.ci d] d] d).eval σ e).b = _
  rw [eval_and]
  simp only [List.all_cons, List.all_nil, Bool.and_true, eval_le, eval_or, List.any_cons,
    List.any_nil, Bool.or_false, eqK, eval_eq, eval_int]
  rw [signature_correct σ e d s.log xs h s.ci ci hci, hc]
  change (decide ((ci : Int) ≤ num σ e s.log.len) && ((ci : Int) == 0 || _)) = _
  have zero : ((ci : Int) == 0) = (ci == 0) := by
    apply Bool.eq_iff_iff.mpr
    simp
  simp [hl, zero]

open InitInvariant

/-- Public handles for the private checks called by `InitInvariant.check`. -/
@[no_expose]
def nodeCheck := InitInvariant.checkNode

@[no_expose] def messageCheck := InitInvariant.checkMessage

private theorem bind_ok {α β : Type} {x : Except String α} {f : α → Except String β}
    {v : β}
    : (x >>= f) = .ok v ↔ ∃ a, x = .ok a ∧ f a = .ok v := by
  cases x <;> simp [Bind.bind, Except.bind]

private theorem seq_ok {x : Except String Unit} {y : Except String Unit}
    : (x >>= fun _ => y) = .ok () ↔ x = .ok () ∧ y = .ok () := by
  cases x <;> simp [Except.bind, Bind.bind]

private theorem ensure_ok {b : Bool} {msg : String} : ensure b msg = .ok () ↔ b := by
  cases b <;> simp [ensure, Pure.pure, Except.pure, throw, throwThe, MonadExceptOf.throw]

private theorem forM_ok {α : Type} (xs : List α) (f : α → Except String Unit)
    : xs.forM f = .ok () ↔ ∀ x ∈ xs, f x = .ok () := by
  induction xs with
  | nil => exact iff_of_true rfl (by simp)
  | cons x xs ih =>
      change (f x >>= fun _ => xs.forM f) = .ok () ↔ _
      rw [seq_ok, ih]
      simp

/-- In the concrete checker, packet checks do not change the result of the node loop. -/
theorem check_decompose (bootstrap : CCF.Finset Nat)
    (nodes : List (Nat × Model.Node.NodeState)) (network : List Model.Envelope)
    : check bootstrap {nodes, network} = .ok ()
      ↔ check bootstrap {nodes, network := []} = .ok ()
        ∧ ∀ env ∈ network, messageCheck {nodes, network} env = .ok () := by
  unfold messageCheck
  simp only [check, bind_ok, forM_ok, List.not_mem_nil, false_implies, implies_true, and_true]
  grind

variable {I B : SortEnv} {D n limit : Nat}

private abbrev ES (n : Nat) := (Ctx.mk n).entrySrts

private theorem es_size : (ES n).size = 4 + 2 * n := by simp [ES, Ctx.entrySrts]

private theorem es_field {i : Nat} (hi : i < (ES n).size)
    : (ES n)[i]! = if i = 0 ∨ i = 2 then .int else .bool := by
  rw [getElem!_pos (ES n) i hi]
  simp only [ES, Ctx.entrySrts, Array.getElem_append]
  split
  · rename_i h; change i < 4 at h
    rcases (show i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 by omega) with h|h|h|h <;> subst i <;> rfl
  · rename_i h; change ¬i < 4 at h
    simp [show i ≠ 0 by omega, show i ≠ 2 by omega]

private theorem row_term {r : Array Tm} (hr : FieldsWF I B D (ES n) r)
    : TmWF I B D r[E_TERM]! .int := by
  have lt : E_TERM < (ES n).size := by simp [es_size,E_TERM]; omega
  exact (es_field lt).trans
          (by decide : (if E_TERM = 0 ∨ E_TERM = 2 then Srt.int else .bool) = .int)
  ▸ hr.field _ lt

private theorem get_term {l k} (hl : ListWF I B D (ES n) l) (hk : TmWF I B D k .int)
    : TmWF I B D (l.getF k E_TERM D) .int := by
  have lt : E_TERM < (ES n).size := by simp [es_size,E_TERM]; omega
  exact (es_field lt).trans
          (by decide : (if E_TERM = 0 ∨ E_TERM = 2 then Srt.int else .bool) = .int)
  ▸ wf_getF hl hk lt

private theorem underList {ss l} (hl : ListWF I B D ss l)
    : ListWF I (bind B D .int) (D + 1) ss l :=
  ⟨
    hl.off.underBinder _,
    hl.len.underBinder _,
    ⟨hl.arrays.width, fun i h => (hl.arrays.field i h).underBinder _⟩
  ⟩

private theorem termLift {t s B' D'} (ht : TmWF I B D t s) (h : Extends B D B' D')
    : TmWF I B' D' t s :=
  ht.weaken h.depth h.slot

private theorem extract_bits {r : Array Tm} (hr : FieldsWF I B D (ES n) r)
    {a b : Nat} (ha : 4 ≤ a)
    : BitsWF I B D (r.extract a b) := by
  intro t ht
  obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem ht
  have h : a+i < (ES n).size := by simp only [Array.size_extract] at hi; have := hr.width; omega
  simp only [Array.getElem_extract]
  have lt : a+i < r.size := hr.width ▸ h
  simpa [getElem!_pos, lt, es_field h, show a ≠ 0 by omega, show a+i ≠ 2 by omega]
    using hr.field _ h

/-- Every generated constraint satisfies `P`; diagnostic labels are not part of its meaning. -/
def Clauses (P : Tm → Prop) (xs : Array (Tm × String)) :=
  ∀ p ∈ xs, P p.1

private theorem clauses_push {P xs t why}
    : Clauses P (xs.push (t,why)) ↔ Clauses P xs ∧ P t := by
  simp only [Clauses, Array.mem_push, or_imp, forall_and, forall_eq]

private theorem clauses_nil {P} : Clauses P #[] := by simp [Clauses]

private abbrev W (I B : SortEnv) (D : Nat) (t : Tm) := TmWF I B D t .bool

private theorem all2 {a b} (ha : W I B D a) (hb : W I B D b) : W I B D (andL [a,b] D) :=
  wf_andL (by simp [forall_eq_or_imp, ha, hb])

private theorem all3 {a b c} (ha : W I B D a) (hb : W I B D b) (hc : W I B D c)
    : W I B D (andL [a,b,c] D) :=
  wf_andL (by simp [forall_eq_or_imp, ha, hb, hc])

private theorem all4 {a b c f} (ha : W I B D a) (hb : W I B D b) (hc : W I B D c)
    (hf : W I B D f)
    : W I B D (andL [a,b,c,f] D) :=
  wf_andL (by simp [forall_eq_or_imp, ha, hb, hc, hf])

private theorem all5 {a b c f g} (ha : W I B D a) (hb : W I B D b) (hc : W I B D c)
    (hf : W I B D f) (hg : W I B D g)
    : W I B D (andL [a,b,c,f,g] D) :=
  wf_andL (by simp [forall_eq_or_imp, ha, hb, hc, hf, hg])

private theorem any2 {a b} (ha : W I B D a) (hb : W I B D b) : W I B D (orL [a,b] D) :=
  wf_orL (by simp [forall_eq_or_imp, ha, hb])

private theorem any3 {a b c} (ha : W I B D a) (hb : W I B D b) (hc : W I B D c)
    : W I B D (orL [a,b,c] D) :=
  wf_orL (by simp [forall_eq_or_imp, ha, hb, hc])

local macro "parts" : tactic =>
  `(tactic| with_reducible
    first | assumption | exact TmWF.int | exact TmWF.bool
          | apply all2 | apply all3 | apply all4 | apply all5 | apply any2 | apply any3
          | apply And.intro | apply wf_implies | apply wf_not
          | apply wf_eqK | apply wf_le | apply wf_lt)

theorem constrainNode_wf {s : SNode} {self : Nat} (h : NodeWF I B D n s) (hs : self < n)
    (bootstrap : CCF.Finset Nat)
    : Clauses (fun t => TmWF I B D t .bool) (constrainNode ⟨n⟩ bootstrap self s D) := by
  have ct := h.ints s.ct (by simp)
  have role := h.ints s.role (by simp)
  have vf := h.ints s.vf (by simp)
  have ci := h.ints s.ci (by simp)
  have len := h.log.len
  have pk := h.flags s.pk (by simp)
  have vote := (h.votes s.votes (by simp)).field self (by simpa using hs)
  simp [getElem!_pos, hs] at vote
  have root := wf_get h.log (i := .int 0) TmWF.int
  have rfield (j : Nat) (hj : j < (ES n).size) : TmWF I B D (s.log.get (.int 0) D).run[j]! (if j=0 ∨ j=2 then .int else .bool) := (es_field hj) ▸ root.field j hj
  have rs := rfield E_SIG (by simp [E_SIG, es_size]; omega)
  have rh := rfield E_HAS_CFG (by simp [E_HAS_CFG, es_size]; omega)
  have rq := rfield E_REQ (by simp [E_REQ, es_size]; omega)
  dsimp only [Id.run] at rs rh rq
  change TmWF I B D _ .bool at rs rh
  change TmWF I B D _ .int at rq
  have rt := row_term root
  have sig : TmWF I B D (s.log.getF (addK s.ci (-1) D) E_SIG D) .bool := by
    have lt : E_SIG < (ES n).size := by simp [E_SIG, es_size]; omega
    exact (es_field lt).trans (by decide : (if E_SIG = 0 ∨ E_SIG = 2 then Srt.int else .bool) = .bool) ▸ wf_getF h.log (wf_addK ci _) lt
  have rc := wf_nonempty (extract_bits (b := (s.log.get (.int 0) D).size) root (a := E_RC_START n) (by simp [E_RC_START,E_CFG_START]))
  have cfg := wf_eqS (extract_bits (b := E_RC_START n) root (a := E_CFG_START) (by decide))
    (b := (Ctx.mk n).bitsOf bootstrap) (by simp [BitsWF, Ctx.bitsOf]; intro i _; exact .bool)
  have bounded := wf_listAll h.log (p := fun r => le r[E_TERM]! s.ct)
    (fun ext hr => wf_le (row_term hr) (termLift ct ext))
  have strict := wf_listAll h.log (p := fun r => lt r[E_TERM]! s.ct)
    (fun ext hr => wf_lt (row_term hr) (termLift ct ext))
  have sorted := wf_foldAll (lo := .int 1) TmWF.int (wf_addK len (-1))
    (cond := fun k => do le (← s.log.getF (← addK k (-1)) E_TERM) (← s.log.getF k E_TERM))
    (wf_le (get_term (underList h.log) (wf_addK (wf_fresh _) _))
      (get_term (underList h.log) (wf_fresh _)))
  have empty := wf_isEmpty h.log
  change Clauses (fun t => TmWF I B D t .bool) (constrainNode ⟨n⟩ bootstrap self s D)
  dsimp only [constrainNode, commitFrontier, Gen.isSignatureAt, reader_bind, pure_apply]
  split <;> dsimp only [reader_bind, pure_apply] <;>
    repeat' first | exact clauses_nil | apply (clauses_push (P := fun t => TmWF I B D t .bool)).mpr; constructor
  all_goals repeat' parts

/-- The two views of a packet used by the checker: header fields and entry columns. -/
structure MsgWF (I B : SortEnv) (D n : Nat) (m : SMsg) : Prop where
  header : ∀ j < msgHeaderSorts.size, TmWF I B D m[j]! msgHeaderSorts[j]!
  entries : ListWF I B D (Ctx.entrySrts ⟨n⟩) (msgEntries m)

theorem msgEnc_wf {m} (h : MsgEnc I B D σ e n limit m) : MsgWF I B D n m := by
  refine ⟨?_, h.entries.wf⟩
  intro j hj
  have lt : j < (msgHeaderSorts ++ (ES n).map Srt.arr).size := by simp; omega
  have hdr := h.wf.field j lt
  rw [getElem!_pos (msgHeaderSorts ++ _) j lt, Array.getElem_append_left hj] at hdr
  simpa [getElem!_pos,hj] using hdr

theorem constrainMessage_wf {m : SMsg} {src dst : Nat} {nodes : Nat → SNode}
    {present : Tm} (hs : src < n) (ht : dst < n) (hn : ∀ i < n, NodeWF I B D n (nodes i))
    (hp : TmWF I B D present .bool) (hm : MsgWF I B D n m)
    : Clauses (fun t => TmWF I B D t .bool)
        (constrainMessage src dst nodes present m D) := by
  have tag := hm.header M_TAG (by decide)
  have term := hm.header M_TERM (by decide)
  have prev := hm.header M_PREV (by decide)
  have prevT := hm.header M_PREV_TERM (by decide)
  have lc := hm.header M_LC_TERM (by decide)
  have succ := hm.header M_SUCCESS (by decide)
  have grant := hm.header M_GRANTED (by decide)
  change TmWF I B D _ .int at tag term prev prevT lc
  change TmWF I B D _ .bool at succ grant
  have srcT := (hn src hs).ints (nodes src).ct (by simp)
  have dstT := (hn dst ht).ints (nodes dst).ct (by simp)
  have firstT := get_term hm.entries (k := .int 0) .int
  have ae := wf_listAll hm.entries (p := fun r => do
      andL [← le m[M_PREV_TERM]! r[E_TERM]!, ← le r[E_TERM]! m[M_TERM]!,
        ← eqT r[E_TERM]! ((msgEntries m).getF (.int 0) E_TERM D)])
    (by
      intro B' D' r ext hr
      have a := termLift prevT ext
      have b := termLift term ext
      have c := row_term hr
      have eq := wf_eq (.inl rfl) c (termLift firstT ext)
      simp only [reader_bind]
      repeat' parts)
  change Clauses (fun t => TmWF I B D t .bool) (constrainMessage src dst nodes present m D)
  dsimp only [constrainMessage, reader_bind, pure_apply]
  repeat' first | exact clauses_nil | apply (clauses_push (P := fun t => TmWF I B D t .bool)).mpr; constructor
  all_goals repeat' parts

private def election (a b : SNode) : GM Tm := do
  notT (← andL [← eqK a.role ROLE_PRIMARY, ← eqK b.role ROLE_PRIMARY, ← eqT a.ct b.ct])

private def comparable (a b : SNode) : GM Tm := do
  foldAll (.int 0) (← addK (← minT a.ci b.ci) (-1))
    fun k => do
      SSet.eqS (← a.log.get k) (← b.log.get k)

private theorem accumulating {α β} (xs : List α) (init : β) (f : α → β → GM (ForInStep β))
    (P : β → Prop) (Q : α → Prop)
    (step : ∀ i ∈ xs, ∀ b, ∃ c, f i b D = .yield c ∧ (P c ↔ P b ∧ Q i))
    : P (forIn xs init f D) ↔ P init ∧ ∀ i ∈ xs, Q i := by
  induction xs generalizing init with
  | nil => simp
  | cons i xs ih =>
      obtain ⟨c,hc,pc⟩ := step i (by simp) init
      simp only [List.forIn_cons, reader_bind, hc]
      rw [ih c (fun j hj => step j (by simp [hj])), pc]
      simp [and_assoc]

private theorem clauses_append {P a b}
    : Clauses P (a ++ b) ↔ Clauses P a ∧ Clauses P b := by
  simp only [Clauses, Array.mem_append, or_imp, forall_and]

private theorem constrain_parts (P : Tm → Prop) (nodes : Array SNode)
    (bootstrap : CCF.Finset Nat) (shared : Bool)
    : Clauses P (constrain ⟨n⟩ bootstrap nodes shared D)
      ↔ ∀ i < n,
          Clauses P (constrainNode ⟨n⟩ bootstrap i nodes[i]! D)
          ∧ ∀ j,
              i < j
              → j < n
              → P (election nodes[i]! nodes[j]! D)
                ∧ (shared = false → P (comparable nodes[i]! nodes[j]! D)) := by
  let pair (i j : Nat) := P (election nodes[i]! nodes[j]! D) ∧
    (shared = false → P (comparable nodes[i]! nodes[j]! D))
  let localP (i : Nat) := Clauses P (constrainNode ⟨n⟩ bootstrap i nodes[i]! D) ∧
    ∀ j, i < j → j < n → pair i j
  dsimp only [constrain, reader_bind, pure_apply, Ctx.nodes]
  rw [accumulating (P := Clauses P) (Q := localP)]
  · simp [clauses_nil,localP,pair]
  intro i _ acc
  refine ⟨_, rfl, ?_⟩
  rw [Std.Legacy.Range.forIn_eq_forIn_range', accumulating (P := Clauses P) (Q := pair i)]
  · simp [clauses_append, localP, Std.Legacy.Range.size, List.mem_range'_1]
    grind
  intro j _ acc'
  cases shared <;> refine ⟨_, rfl, ?_⟩ <;>
    simp only [pair, election, comparable, reader_bind, clauses_push,
      Bool.true_eq_false, false_implies, and_true, true_implies, and_assoc]

private theorem row_eq_wf {a b : Array Tm} (ha : FieldsWF I B D (ES n) a)
    (hb : FieldsWF I B D (ES n) b)
    : TmWF I B D (SSet.eqS a b D) .bool := by
  apply wf_andL
  intro t ht
  obtain ⟨j,hj,rfl⟩ := Array.getElem_of_mem (Array.mem_toList_iff.mp ht)
  simp only [reader_arrayMap, Array.getElem_map, Array.getElem_zip]
  have lt : j < (ES n).size := by simpa [reader_arrayMap, ha.width, hb.width] using hj
  have sa := ha.field j lt
  have sb := hb.field j lt
  have ja : j < a.size := ha.width ▸ lt
  have jb : j < b.size := hb.width ▸ lt
  rw [getElem!_pos a j ja] at sa
  rw [getElem!_pos b j jb] at sb
  exact wf_eq (by rw [es_field lt]; split <;> simp) sa sb

theorem constrain_wf {nodes : Array SNode} (hn : ∀ i < n, NodeWF I B D n nodes[i]!)
    (bootstrap : CCF.Finset Nat) (shared : Bool)
    : Clauses (fun t => TmWF I B D t .bool) (constrain ⟨n⟩ bootstrap nodes shared D) := by
  apply (constrain_parts (fun t => TmWF I B D t .bool) nodes bootstrap shared).2
  intro i hi
  refine ⟨constrainNode_wf (hn i hi) hi bootstrap, ?_⟩
  intro j _ hj
  have a := hn i hi
  have b := hn j hj
  constructor
  · have ar := a.ints nodes[i]!.role (by simp)
    have br := b.ints nodes[j]!.role (by simp)
    have terms := wf_eq (.inl rfl) (a.ints nodes[i]!.ct (by simp)) (b.ints nodes[j]!.ct (by simp))
    dsimp only [election, reader_bind]
    repeat' parts
  · intro _
    dsimp only [comparable,reader_bind]
    apply wf_foldAll TmWF.int (wf_addK (wf_min (a.ints nodes[i]!.ci (by simp)) (b.ints nodes[j]!.ci (by simp))) _)
    exact row_eq_wf (wf_get (underList a.log) (wf_fresh _)) (wf_get (underList b.log) (wf_fresh _))

private theorem value_nat {v : Value} (hv : v.hasSort .int) (hn : 0 ≤ v.i)
    : ∃ k : Nat, v = .int k := by
  cases v with
  | int k => exact ⟨k.toNat, by congr; change 0 ≤ k at hn; omega⟩
  | _ => contradiction

private theorem row_value_term {r : Array Value} (h : EntryMasked n r)
    : r[E_TERM]! = .int (decodeEntry n r).term := by
  calc
    _ = (entryFields n (decodeEntry n r))[E_TERM]! := congrArg (·[E_TERM]!) h
    _ = _ := by
      simp (disch := simp <;> omega) [entryFields,E_TERM,E_RC_START,E_CFG_START,getElem!_pos]

private theorem row_value_sig {r : Array Value} (h : EntryMasked n r)
    : r[E_SIG]! = .bool (decodeEntry n r).content.isSignature := by
  calc
    _ = (entryFields n (decodeEntry n r))[E_SIG]! := congrArg (·[E_SIG]!) h
    _ = _ := by
      simp (disch := simp <;> omega) [entryFields,E_TERM,E_SIG,E_RC_START,E_CFG_START,getElem!_pos]

private theorem row_mem_masked {l : SList} (h : LogEnc I B D σ e n l) {r}
    (hr : r ∈ rowsOf σ e l)
    : EntryMasked n r := by
  simp only [rowsOf, List.mem_map, List.mem_range] at hr
  obtain ⟨i,hi,rfl⟩ := hr
  exact h.masked i hi

private theorem eval_head_term {l : SList} (h : LogEnc I B D σ e n l)
    {r rs} (hr : rowsOf σ e l = r :: rs)
    : ((l.getF (.int 0) E_TERM D).eval σ e) = .int (decodeEntry n r).term := by
  have lt : E_TERM < l.arrs.size := by rw [h.wf.width, es_size]; simp [E_TERM]; omega
  have len := congrArg List.length hr
  simp only [rowsOf_length,List.length_cons] at len
  have rat : rowAt σ e l 0 = r := by
    have head := congrArg (·[0]!) hr
    simpa [rowsOf,getElem!_pos, show 0 < (num σ e l.len).toNat by omega] using head
  rw [eval_getF]
  change cell σ e l E_TERM 0 = _
  rw [← rowAt_field σ e l 0 lt, rat]
  exact row_value_term (row_mem_masked σ e h (by simp [hr]))

private theorem batch_terms {l : SList} (h : LogEnc I B D σ e n l)
    {prev term : Tm} (hp : TmWF I B D prev .int) (ht : TmWF I B D term .int)
    {p t : Nat} (ep : prev.eval σ e = .int p) (et : term.eval σ e = .int t)
    : ((l.all
          (fun r => do
            andL
              [
                ← le prev r[E_TERM]!,
                ← le r[E_TERM]! term,
                ← eqT r[E_TERM]! (l.getF (.int 0) E_TERM D)
              ])
          D).eval
        σ e).b
      = (decodeLog σ e n l).all
          (fun x =>
            decide (p ≤ x.term)
            && decide (x.term ≤ t)
            && (decodeLog σ e n l).head?.all (·.term == x.term)) := by
  let first := (l.getF (.int 0) E_TERM D).eval σ e
  let pred (r : Array Value) := decide ((p : Int) ≤ r[E_TERM]!.i) &&
    (decide (r[E_TERM]!.i ≤ (t : Int)) && r[E_TERM]!.eqScalar first)
  have model : RowModel σ D e (fun r => do
      andL [← le prev r[E_TERM]!, ← le r[E_TERM]! term, ← eqT r[E_TERM]! (l.getF (.int 0) E_TERM D)])
      (fun r => .bool (pred r)) := by
    intro d' e' r ext
    dsimp only [reader_bind]
    rw [eval_and_bool]
    · simp [pred,first,ext.eval σ hp,ext.eval σ ht,ext.eval σ (get_term h.wf (k := .int 0) .int),ep,et,Value.b]
    · simp [forall_eq_or_imp]
  rw [eval_listAll_rows σ e D h.wf model]
  have logRows : decodeLog σ e n l = (rowsOf σ e l).map (decodeEntry n) := by
    simp [decodeLog,rowsOf,Function.comp_def]
  rw [logRows]
  generalize he : rowsOf σ e l = rows
  cases rows with
  | nil => rfl
  | cons r rs =>
      have ef := eval_head_term σ e h he
      change first = _ at ef
      rw [List.all_map]
      apply Bool.eq_iff_iff.mpr
      rw [List.all_eq_true,List.all_eq_true]
      apply forall_congr'; intro x
      apply imp_congr_right; intro hx
      have ex := row_value_term (row_mem_masked σ e h (he.symm ▸ hx))
      dsimp only [pred,Function.comp_apply,List.map_cons,List.head?_cons, Option.all_some]
      rw [ex,ef]
      simp [Value.eqScalar,Bool.and_assoc]
      grind

def cutNodes (n : Nat) (nodes : Nat → SNode) :=
  (List.range n).map fun i => (i, decodeNode σ e n (nodes i))

private theorem lookup_cut {nodes : Nat → SNode} {i : Nat} (hi : i < n)
    : (cutNodes σ e n nodes).lookup i = some (decodeNode σ e n (nodes i)) := by
  have lookup {α : Type} (f : Nat → α) (ids : List Nat) (i : Nat) (hi : i ∈ ids) :
      (ids.map (fun j => (j,f j))).lookup i = some (f i) := by
    induction ids with
    | nil => simp at hi
    | cons j ids ih =>
        by_cases h : i = j <;> simp_all [List.lookup_cons, beq_eq_false_iff_ne.mpr]
  exact lookup _ _ _ (List.mem_range.mpr hi)

private theorem seven {P : Tm → Prop} (x₁ x₂ x₃ x₄ x₅ x₆ x₇ : Tm × String)
    : Clauses P (((((((#[].push x₁).push x₂).push x₃).push x₄).push x₅).push x₆).push x₇)
      ↔ P x₁.1 ∧ P x₂.1 ∧ P x₃.1 ∧ P x₄.1 ∧ P x₅.1 ∧ P x₆.1 ∧ P x₇.1 := by
  obtain ⟨_,_⟩ := x₁; obtain ⟨_,_⟩ := x₂; obtain ⟨_,_⟩ := x₃; obtain ⟨_,_⟩ := x₄
  obtain ⟨_,_⟩ := x₅; obtain ⟨_,_⟩ := x₆; obtain ⟨_,_⟩ := x₇
  simp only [clauses_push, clauses_nil, true_and, and_assoc]

private theorem neg_two {a b : Tm} (ha : (a.eval σ e).hasSort .bool)
    (hb : (b.eval σ e).hasSort .bool)
    : ((andL [a,b] D).eval σ e).neg = !((a.eval σ e).b && (b.eval σ e).b) := by
  rw [eval_and_bool _ _ _ _ (by simp [forall_eq_or_imp, ha, hb])]
  simp [Value.neg]

private theorem bool_b (b : Bool) : (Value.bool b).b = b := rfl
private theorem bool_neg (b : Bool) : (Value.bool b).neg = !b := rfl

theorem constrainMessage_iff {m : SMsg} {src dst : Nat} {nodes : Nat → SNode}
    {present : Tm} (hs : src < n) (ht : dst < n)
    (hn : ∀ i < n, NodeEnc I B D σ e n limit (nodes i)) (hm : MsgEnc I B D σ e n limit m)
    (hp : (present.eval σ e).hasSort .bool) (state : Model.State)
    (hsn : state.nodes = cutNodes σ e n nodes)
    : Clauses (fun x => (x.eval σ e).b = true)
        (constrainMessage src dst nodes present m D)
      ↔ ((present.eval σ e).b = true
          → messageCheck state ⟨src,dst,decodeMessage σ e n m⟩ = .ok ()) := by
  have header (j : Nat) (hj : j < msgHeaderSorts.size) (h : msgHeaderSorts[j]! = .int) :=
    value_nat (h ▸ hm.header j hj) (hm.naturals j hj h)
  obtain ⟨term, et⟩ := header M_TERM (by decide) rfl
  obtain ⟨tag, eg⟩ := header M_TAG (by decide) rfl
  obtain ⟨prev, ep⟩ := header M_PREV (by decide) rfl
  obtain ⟨pt, ept⟩ := header M_PREV_TERM (by decide) rfl
  obtain ⟨lc, elc⟩ := header M_LC_TERM (by decide) rfl
  have ct (i : Nat) (hi : i < n) := value_nat ((hn i hi).integers (nodes i).ct (by simp)).sorted (hn i hi).naturals.1
  obtain ⟨sender, es⟩ := ct src hs
  obtain ⟨target, ed⟩ := ct dst ht
  have wf := msgEnc_wf σ e hm
  have batch := batch_terms σ e hm.entries (wf.header M_PREV_TERM (by decide)) (wf.header M_TERM (by decide)) ept et
  have upper := hm.tag
  simp only [num, eg, int_i, TAG_PROPOSE] at upper
  have g : tag = 0 ∨ tag = 1 ∨ tag = 2 ∨ tag = 3 ∨ tag = 4 ∨ tag = 5 ∨ tag = 6 := by omega
  have na := neg_two σ e (D := D) (a := eqK m[M_TAG]! TAG_AER D) (by simp) (hm.header M_SUCCESS (by decide))
  have nv := neg_two σ e (D := D) (a := eqK m[M_TAG]! TAG_RVR D) (by simp) (hm.header M_GRANTED (by decide))
  change Clauses (fun x => (x.eval σ e).b = true) (constrainMessage src dst nodes present m D) ↔ _
  dsimp only [constrainMessage,reader_bind,pure_apply]
  rw [seven]
  dsimp only
  simp only [eval_implies, na, nv, batch, eval_and, List.all_cons, List.all_nil, Bool.and_true,
    eval_le, eval_lt, eval_eqK, eval_bool, eval_int, et,eg,ep,ept,elc,es,ed,
    bool_b,int_i,bool_neg,Value.eqScalar,bool_neg_of_hasSort hp]
  unfold messageCheck InitInvariant.checkMessage
  simp only [hsn,lookup_cut σ e hs,lookup_cut σ e ht,decodeMessage,num,et,eg,ep,ept,elc,int_i,Int.toNat_natCast]
  have two : (2 : Int) ≤ term ↔ 2 ≤ term := by omega
  have three : (3 : Int) ≤ term ↔ 3 ≤ term := by omega
  rcases g with h|h|h|h|h|h|h <;> subst tag <;>
    simp [Model.Node.Message.term,seq_ok,ensure_ok,decodeNode,num,es,ed,
      TAG_AE,TAG_AER,TAG_RV,TAG_RVR,TAG_RPV,TAG_PROPOSE, Value.i, Pure.pure, Except.pure,two,three] <;>
    cases (present.eval σ e).b <;> simp [and_assoc] <;> grind only

private theorem checking {α : Type} (xs : List α)
    (f : α → Unit → Except String (ForInStep Unit)) (Q : α → Prop)
    (hf : ∀ i ∈ xs, ∀ v, f i () = .ok v ↔ Q i ∧ v = .yield ())
    : forIn xs () f = .ok () ↔ ∀ i ∈ xs, Q i := by
  induction xs with
  | nil => exact iff_of_true rfl (by simp)
  | cons i xs ih =>
      rw [List.forIn_cons, bind_ok]
      simp only [hf i (by simp), List.forall_mem_cons]
      grind

private def elected (a b : Model.Node.NodeState) :=
  ¬ (a.role = .primary ∧ b.role = .primary ∧ a.currentTerm = b.currentTerm)

private def prefixes (a b : Model.Node.NodeState) :=
  let k := min a.commitIndex b.commitIndex
  a.log.take k = b.log.take k

private theorem unit_exists (P : Unit → Prop) : (∃ x, P x) ↔ P () := by grind

private theorem check_nodes (bootstrap : CCF.Finset Nat)
    (nodes : List (Nat × Model.Node.NodeState))
    : check bootstrap {nodes,network := []} = .ok ()
      ↔ ∀ p ∈ nodes,
          nodeCheck bootstrap p.1 p.2 = .ok ()
          ∧ ∀ q ∈ nodes, p.1 < q.1 → elected p.2 q.2 ∧ prefixes p.2 q.2 := by
  let pair (p q : Nat × Model.Node.NodeState) := p.1 < q.1 → elected p.2 q.2 ∧ prefixes p.2 q.2
  let localP (p : Nat × Model.Node.NodeState) := nodeCheck bootstrap p.1 p.2 = .ok () ∧ ∀ q ∈ nodes, pair p q
  change _ ↔ ∀ p ∈ nodes, localP p
  unfold check
  rw [bind_ok]
  change (∃ u : Unit, _ = (Except.ok u : Except String Unit) ∧ (.ok () : Except String Unit) = .ok ()) ↔ _
  rw [unit_exists]
  simp only [and_true]
  apply checking _ _ localP
  rintro ⟨i,a⟩ _ v
  dsimp only [localP,nodeCheck]
  simp only [bind_ok,unit_exists]
  rw [checking (Q := fun q => pair (i,a) q)]
  · simp [Pure.pure,Except.pure,eq_comm,and_assoc]
  rintro ⟨j,b⟩ _ v'
  by_cases le : i < j <;> simp [le,pair,elected,prefixes,bind_ok,unit_exists,ensure_ok,Pure.pure,Except.pure] <;> grind

private theorem scalar_eq {v w : Value} {s : Srt} (hs : s = .int ∨ s = .bool)
    (hv : v.hasSort s) (hw : w.hasSort s)
    : v.eqScalar w = true ↔ v = w := by
  rcases hs with rfl|rfl <;> cases v <;> cases w <;> simp_all [Value.hasSort,Value.eqScalar]

private theorem eq_rows {a b : Array Tm} (hw : a.size = b.size)
    (hs
      : ∀ i (hi : i < a.size),
          ∃ s,
            (s = Srt.int ∨ s = .bool)
            ∧ (a[i].eval σ e).hasSort s
            ∧ ((b[i]'(hw ▸ hi)).eval σ e).hasSort s)
    : ((SSet.eqS a b D).eval σ e).b = true ↔ evalFields σ e a = evalFields σ e b := by
  simp only [SSet.eqS,reader_bind,reader_arrayMap,eval_and,List.all_eq_true,Array.mem_toList_iff]
  constructor
  · intro h
    apply Array.ext (by simp [evalFields,hw])
    intro i hi _
    have ha : i < a.size := by simpa [evalFields] using hi
    have hb : i < b.size := hw ▸ ha
    obtain ⟨s,h₁,h₂,h₃⟩ := hs i ha
    simp only [evalFields,Array.getElem_map]
    apply (scalar_eq h₁ h₂ h₃).mp
    have hz : i < (a.zip b).size := by simp [Nat.lt_min,ha,hb]
    have v := h _ (Array.mem_map.mpr ⟨(a.zip b)[i],Array.getElem_mem ..,rfl⟩)
    simpa [Value.b] using v
  · intro h t ht
    obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem ht
    simp only [Array.getElem_map, Array.getElem_zip, eval_eq]
    have ha : i < a.size := by simp at hi; omega
    have hb : i < b.size := hw ▸ ha
    obtain ⟨_,h₁,h₂,h₃⟩ := hs i ha
    apply (scalar_eq h₁ h₂ h₃).2
    have := congrArg (·[i]!) h
    simpa [evalFields_getBang,getElem!_pos,ha,hb] using this

private theorem row_at_binder {l} (h : ListWF I B D (ES n) l) (k : Int)
    : evalFields σ (assign e D (.int k)) (l.get (boundVar D .int) (D + 1))
      = rowAt σ e l k := by
  have ext := (Under.refl e D).child (.int k)
  simp only [eval_get,rowAt,h.arrays.eval_under σ e D ext,num,ext.eval σ h.off,
    eval_boundVar,assign_here,int_i]

private theorem log_length {l} (h : LogEnc I B D σ e n l)
    : num σ e l.len = (decodeLog σ e n l).length := by
  simp [decodeLog]; have := h.length.2; omega

private theorem log_at {l} (i : Nat) (hi : i < (decodeLog σ e n l).length)
    : (decodeLog σ e n l)[i] = decodeEntry n (rowAt σ e l i) := by simp [decodeLog]

private theorem eq_binder {a b : SList} (ha : LogEnc I B D σ e n a)
    (hb : LogEnc I B D σ e n b) (k : Int)
    : let env := assign e D (.int k)
      let x := a.get (boundVar D .int) (D + 1)
      let y := b.get (boundVar D .int) (D + 1)
      ((SSet.eqS x y (D + 1)).eval σ env).b = true ↔ rowAt σ e a k = rowAt σ e b k := by
  dsimp only
  rw [← row_at_binder σ e ha.wf k, ← row_at_binder σ e hb.wf k]
  have wa := wf_get (underList ha.wf) (wf_fresh .int)
  have wb := wf_get (underList hb.wf) (wf_fresh .int)
  apply eq_rows σ _ (wa.width.trans wb.width.symm)
  intro i hi
  have bound := wa.width ▸ hi
  refine ⟨(ES n)[i]!, by rw [es_field bound]; split <;> simp, ?_, ?_⟩
  all_goals
    rw [← getElem!_pos, ← evalFields_getBang, row_at_binder σ e (by first | exact ha.wf | exact hb.wf) k, rowAt_field]
    · apply hasSort_atIdx
      first | exact ha.sorted _ bound | exact hb.sorted _ bound
    · first | exact ha.wf.width ▸ bound | exact hb.wf.width ▸ bound

private theorem comparable_iff {a b : SNode} (ha : NodeEnc I B D σ e n limit a)
    (hb : NodeEnc I B D σ e n limit b)
    (ca : (decodeNode σ e n a).commitIndex ≤ (decodeNode σ e n a).log.length)
    (cb : (decodeNode σ e n b).commitIndex ≤ (decodeNode σ e n b).log.length)
    : ((comparable a b D).eval σ e).b = true
      ↔ prefixes (decodeNode σ e n a) (decodeNode σ e n b) := by
  let k := min (num σ e a.ci).toNat (num σ e b.ci).toNat
  change (num σ e a.ci).toNat ≤ (decodeLog σ e n a.log).length at ca
  change (num σ e b.ci).toNat ≤ (decodeLog σ e n b.log).length at cb
  have ka : k ≤ (decodeLog σ e n a.log).length := Nat.le_trans (Nat.min_le_left ..) ca
  have kb : k ≤ (decodeLog σ e n b.log).length := Nat.le_trans (Nat.min_le_right ..) cb
  have cnt : (min (num σ e a.ci) (num σ e b.ci) + -1 - 0 + 1).toNat = k := by dsimp [k]; omega
  change _ ↔ (decodeLog σ e n a.log).take k = (decodeLog σ e n b.log).take k
  simp only [comparable,reader_bind,eval_foldAll,eval_addK,eval_min,eval_int,int_i,
    Value.b, List.all_eq_true,List.mem_map,List.mem_range]
  change (∀ z, (∃ i : Nat, i < _ ∧ 0 + (i : Int) = z) → _) ↔ _
  rw [cnt]
  have atIdx (i : Nat) (hi : i < k) : rowAt σ e a.log i = rowAt σ e b.log i ↔
      (decodeLog σ e n a.log)[i]'(by omega) = (decodeLog σ e n b.log)[i]'(by omega) := by
    rw [log_at σ e,log_at σ e]
    constructor
    · intro he; rw [he]
    · intro he
      have ma := ha.log.masked i (by rw [log_length σ e ha.log]; simp; omega)
      have mb := hb.log.masked i (by rw [log_length σ e hb.log]; simp; omega)
      exact ma.trans ((congrArg (entryFields n) he).trans mb.symm)
  constructor
  · intro h
    apply List.ext_getElem (by simp [Nat.min_eq_left ka,Nat.min_eq_left kb])
    intro i hi _
    have lt : i < k := by simp [Nat.min_eq_left ka] at hi; exact hi
    simpa only [List.getElem_take] using (atIdx i lt).mp ((eq_binder σ e ha.log hb.log i).mp (h _ ⟨i,lt,Int.zero_add _⟩))
  · rintro he _ ⟨i,hi,rfl⟩
    rw [Int.zero_add]
    apply (eq_binder σ e ha.log hb.log i).mpr
    apply (atIdx i hi).mpr
    have eq := congrArg (·[i]?) he
    simpa [List.getElem?_take,hi,getElem?_pos,show i < (decodeLog σ e n a.log).length by omega,
      show i < (decodeLog σ e n b.log).length by omega] using eq

private theorem all_idx {α : Type} {p : α → Bool} (xs : List α)
    : xs.all p = true ↔ ∀ i (hi : i < xs.length), p xs[i] := by
  rw [List.all_eq_true]
  constructor
  · intro h i _; exact h _ (List.getElem_mem ..)
  · intro h x hx; obtain ⟨i,hi,rfl⟩ := List.getElem_of_mem hx; exact h i hi

private theorem term_bounds {l t} (hl : LogEnc I B D σ e n l) (ht : TmWF I B D t .int)
    {k : Nat} (et : t.eval σ e = .int k)
    : ((l.all (fun r => le r[E_TERM]! t) D).eval σ e).b
        = (decodeLog σ e n l).all (·.term ≤ k)
      ∧ ((l.all (fun r => lt r[E_TERM]! t) D).eval σ e).b
        = (decodeLog σ e n l).all (·.term < k) := by
  have logRows : decodeLog σ e n l = (rowsOf σ e l).map (decodeEntry n) := by
    simp [decodeLog,rowsOf,Function.comp_def]
  constructor
  · rw [eval_listAll_rows σ e D hl.wf (pred := fun r => decide (r[E_TERM]!.i ≤ (k:Int))) (by
       intro d' e' r ext; simp [ext.eval σ ht,et]),logRows,List.all_map]
    apply Bool.eq_iff_iff.mpr
    simp only [List.all_eq_true]
    apply forall_congr'; intro r; apply imp_congr_right; intro hr
    simp [row_value_term (row_mem_masked σ e hl hr)]
  · rw [eval_listAll_rows σ e D hl.wf (pred := fun r => decide (r[E_TERM]!.i < (k:Int))) (by
       intro d' e' r ext; simp [ext.eval σ ht,et]),logRows,List.all_map]
    apply Bool.eq_iff_iff.mpr
    simp only [List.all_eq_true]
    apply forall_congr'; intro r; apply imp_congr_right; intro hr
    simp [row_value_term (row_mem_masked σ e hl hr)]

private theorem eval_get_offset {l : SList} (h : LogEnc I B D σ e n l) (k : Int)
    (t : Tm) {i : Nat} (ht : num σ (assign e D (.int k)) t = i)
    (hi : i < (decodeLog σ e n l).length)
    : ((l.getF t E_TERM (D + 1)).eval σ (assign e D (.int k)))
      = .int (decodeLog σ e n l)[i].term := by
  have bound : E_TERM < (ES n).size := by rw [es_size]; unfold E_TERM; omega
  have ext := (Under.refl e D).child (.int k)
  have ha := ext.eval σ (h.wf.array bound)
  have ho := ext.eval σ h.wf.off
  rw [eval_getF,ht]
  change _ = Value.int (decodeLog σ e n l)[i].term
  simp only [cell,num,ha,ho,log_at σ e]
  change cell σ e l E_TERM i = _
  rw [← rowAt_field σ e l i (h.wf.width ▸ bound)]
  exact row_value_term (h.masked i (by simpa [decodeLog] using hi))

private theorem sorted_terms {l : SList} (h : LogEnc I B D σ e n l)
    : ((foldAll (.int 1) (addK l.len (-1) D)
          (fun k => do
            le (← l.getF (← addK k (-1)) E_TERM) (← l.getF k E_TERM))
          D).eval
          σ e).b
        = true
      ↔ (((decodeLog σ e n l).zip (decodeLog σ e n l).tail).all
          fun (a,b) => a.term ≤ b.term)
        = true := by
  let xs := decodeLog σ e n l
  have len := log_length σ e h
  change num σ e l.len = xs.length at len
  rw [eval_foldAll,all_idx]
  simp only [eval_addK,eval_int,int_i, bool_b,List.all_eq_true,List.mem_map,List.mem_range]
  change (∀ z, (∃ i : Nat, i < (num σ e l.len + -1 - 1 + 1).toNat ∧ 1 + (i : Int) = z) → _) ↔ _
  have cnt : (num σ e l.len + -1 - 1 + 1).toNat = (xs.zip xs.tail).length := by simp [len]; omega
  rw [cnt]
  have probe (i : Nat) (hi : i < (xs.zip xs.tail).length) :
      let k := 1 + (i : Int)
      let env := assign e D (.int k)
      let a := l.getF (addK (boundVar D .int) (-1) (D+1)) E_TERM (D+1)
      let b := l.getF (boundVar D .int) E_TERM (D+1)
      ((le a b (D+1)).eval σ env).b = decide ((xs.zip xs.tail)[i].1.term ≤ (xs.zip xs.tail)[i].2.term) := by
    have lt : i + 1 < xs.length := by simp at hi; omega
    have ea := eval_get_offset σ e h (1+(i:Int)) _ (i := i)
      (show num σ (assign e D (.int (1+(i:Int)))) (addK (boundVar D .int) (-1) (D+1)) = _ by simp [num]; omega) (by exact Nat.lt_of_succ_lt lt)
    have eb := eval_get_offset σ e h (1+(i:Int)) _ (i := i+1)
      (show num σ (assign e D (.int (1+(i:Int)))) (boundVar D .int) = _ by simp [num]; omega) lt
    simp [eval_le,ea,eb,List.getElem_zip,List.getElem_tail,xs,bool_b]
  constructor
  · intro hh i hi
    exact (probe i hi) ▸ hh _ ⟨i,hi,rfl⟩
  · rintro hh _ ⟨i,hi,rfl⟩
    exact (probe i hi).symm ▸ hh i hi

private def Rooted (bootstrap : CCF.Finset Nat) (x : Model.Node.Entry) : Prop :=
  match x.content with
  | .signature => False
  | .transaction req m =>
      x.term = Model.BOOTSTRAP_TERM
      ∧ m.configuration.isSome
      ∧ m.retirementConfirmations = ∅
      ∧ (bootstrap.Nonempty → req = 0 ∧ m.configuration = some bootstrap)

private theorem cond_ok {p : Prop} [Decidable p] (x y : Except String Unit)
    : (if p then x >>= fun _ => y else y) = .ok () ↔ (p → x = .ok ()) ∧ y = .ok () := by
  by_cases h : p <;> simp [h,seq_ok]

private theorem node_parts (boot : CCF.Finset Nat) (i : Nat) (s : Model.Node.NodeState)
    : nodeCheck boot i s = .ok ()
      ↔ (decide (s.commitIndex ≤ s.log.length)
          && (s.commitIndex == 0 || Model.Node.isSignatureAt s.log s.commitIndex))
        ∧ s.log.all (·.term ≤ s.currentTerm)
        ∧ (s.log.zip s.log.tail).all (fun (a,b) => a.term ≤ b.term)
        ∧ (s.role = .none
            ∨ (s.role = .follower ∧ s.currentTerm = 0 ∧ s.log = [])
            ∨ Model.BOOTSTRAP_TERM ≤ s.currentTerm)
        ∧ (s.role = .candidate
            → 3 ≤ s.currentTerm
              ∧ s.votedFor = some i
              ∧ i ∈ s.votesGranted
              ∧ s.log.all (·.term < s.currentTerm))
        ∧ (s.role = .primary → s.log ≠ [] ∧ s.primaryKnown)
        ∧ (∀ r, s.log.head? = some r → Rooted boot r) := by
  have root : (do
    if let x :: _ := s.log then
      let .transaction req m := x.content | throw s!"node {i}: rooted_logs"
      ensure (x.term == Model.BOOTSTRAP_TERM && m.configuration.isSome && m.retirementConfirmations == ∅ &&
        (!decide boot.Nonempty || req == 0 && m.configuration == some boot)) s!"node {i}: {"rooted_logs"}"
    : Except String Unit) = .ok () ↔ ∀ r, s.log.head? = some r → Rooted boot r := by
    cases s.log with
    | nil => simp [Pure.pure,Except.pure]
    | cons x xs =>
        simp only [List.head?_cons,Option.some.injEq,forall_eq']
        cases hx : x.content <;> simp [Rooted,hx,ensure_ok,throw,throwThe,and_assoc,Decidable.imp_iff_not_or]
  unfold nodeCheck InitInvariant.checkNode
  simp only [seq_ok,cond_ok,ensure_ok]
  simp [and_assoc] <;> grind

private theorem set_repr {bits : SSet} {s : CCF.Finset Nat}
    (hs : ∀ i ∈ s, i < bits.size)
    (hf : ∀ i < bits.size, bits[i]!.eval σ e = .bool (decide (i ∈ s)))
    : decodeSet σ e bits = s ∧ ∀ t ∈ bits, (t.eval σ e).hasSort .bool := by
  constructor
  · ext i
    rw [mem_decodeSet]
    by_cases h : i < bits.size
    · rw [hf i h,bool_b]; simp [h]
    · exact iff_of_false (fun p => h p.1) (fun p => h (hs i p))
  · intro t ht; obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem ht
    simpa [getElem!_pos,hi] using (hf i hi ▸ hasSort_bool (decide (i ∈ s)) : (bits[i]!.eval σ e).hasSort .bool)

private def known (n : Nat) (boot : CCF.Finset Nat) (r : Array Tm) (D : Nat) : Tm :=
  if boot.Nonempty then
    andL
      [
        eqK r[E_REQ]! 0 D,
        SSet.eqS (r.extract E_CFG_START (E_RC_START n)) ((Ctx.mk n).bitsOf boot) D
      ]
      D
  else
    .bool true

private def rootTerm (n : Nat) (boot : CCF.Finset Nat) (r : Array Tm) (D : Nat) : Tm :=
  andL
    [
      eqK r[E_TERM]! Model.BOOTSTRAP_TERM D,
      notT r[E_SIG]! D,
      r[E_HAS_CFG]!,
      notT (SSet.nonempty (r.extract (E_RC_START n) r.size) D) D,
      known n boot r D
    ]
    D

private theorem root_iff {boot : CCF.Finset Nat} (bh : ∀ i ∈ boot, i < n)
    (r : Array Tm) (x : Model.Node.Entry) (within : EntryWithin n x)
    (hr : evalFields σ e r = entryFields n x)
    : ((rootTerm n boot r D).eval σ e).b = true ↔ Rooted boot x := by
  have w : r.size = E_RC_START n + n := by
    simpa [evalFields,entryFields] using congrArg Array.size hr
  have field (i : Nat) : r[i]!.eval σ e = (entryFields n x)[i]! := by rw [← evalFields_getBang,hr]
  let cfg := x.content.metadata.configuration.getD ∅
  let rc := x.content.metadata.retirementConfirmations
  have cfgW : ∀ i ∈ cfg, i < n := fun i hi => within i (CCF.Finset.mem_union.mpr (.inl hi))
  have rcW : ∀ i ∈ rc, i < n := fun i hi => within i (CCF.Finset.mem_union.mpr (.inr hi))
  have slice {a b} {s : CCF.Finset Nat} (width : (r.extract a b).size = n)
      (bound : ∀ i ∈ s, i < n) (read : ∀ i < n, (entryFields n x)[a+i]! = .bool (decide (i ∈ s))) :=
    set_repr σ e (bits := r.extract a b) (s := s) (by simpa [width] using bound) (by
      intro i hi
      have ir : a+i < r.size := by simp only [Array.size_extract] at hi; omega
      rw [getElem!_pos (r.extract a b) i hi,Array.getElem_extract, ← getElem!_pos r (a+i) ir, field, read i (width ▸ hi)])
  have cw : (r.extract E_CFG_START (E_RC_START n)).size = n := by simp [E_RC_START,Array.size_extract,w]
  have rwid : (r.extract (E_RC_START n) r.size).size = n := by simp [Array.size_extract,w]
  have config := slice cw cfgW (by
    intro i hi; simp (disch := simp <;> omega) [cfg,entryFields,E_TERM,E_SIG,E_REQ,E_HAS_CFG,E_CFG_START,E_RC_START,getElem!_pos,
      show 4+i ≠ 1 by omega, show 4+i ≠ 2 by omega, show 4+i ≠ 3 by omega,hi])
  have retired := slice rwid rcW (by
    intro i hi; simp (disch := simp <;> omega) [rc,entryFields,E_TERM,E_SIG,E_REQ,E_HAS_CFG,E_CFG_START,E_RC_START,getElem!_pos]; grind)
  have bw : ((Ctx.mk n).bitsOf boot).size = n := by simp [Ctx.bitsOf,Ctx.nodes]
  have bb := set_repr σ e (bits := (Ctx.mk n).bitsOf boot) (s := boot) (by simpa [bw] using bh) (by
    intro i hi; have h := bw ▸ hi
    simp [Ctx.bitsOf,Ctx.nodes,getElem!_pos,h])
  have eq := decode_eqS σ e D (cw.trans bw.symm) config.2 bb.2
  rw [config.1,bb.1] at eq
  have re : ((SSet.nonempty (r.extract (E_RC_START n) r.size) D).eval σ e).neg = !(decide rc.Nonempty) := by
    have sort : ((SSet.nonempty (r.extract (E_RC_START n) r.size) D).eval σ e).hasSort .bool := by
      unfold SSet.nonempty; rw [eval_or_bool]; trivial; exact fun t ht => retired.2 t (Array.mem_toList_iff.mp ht)
    rw [bool_neg_of_hasSort sort, decode_nonempty, retired.1]
  have term : r[E_TERM]!.eval σ e = .int x.term := by
    rw [field]; simp (disch := simp <;> omega) [entryFields,E_TERM,E_RC_START,E_CFG_START,getElem!_pos]
  have sig : r[E_SIG]!.eval σ e = .bool x.content.isSignature := by
    rw [field]; simp (disch := simp <;> omega) [entryFields,E_SIG,E_TERM,E_RC_START,E_CFG_START,getElem!_pos]
  have has : r[E_HAS_CFG]!.eval σ e = .bool x.content.metadata.configuration.isSome := by
    rw [field]; simp (disch := simp <;> omega) [entryFields,E_SIG,E_TERM,E_REQ,E_HAS_CFG,E_RC_START,E_CFG_START,getElem!_pos]
  have empty : ¬ rc.Nonempty ↔ rc = ∅ := by
    constructor
    · intro h; ext i; simp [CCF.Finset.Nonempty] at h; simp [h]
    · rintro h; simp [h,CCF.Finset.Nonempty]
  dsimp only [rootTerm]
  rw [eval_and]
  simp only [List.all_cons,List.all_nil,Bool.and_true,eval_eqK,eval_not, bool_b,re,term,sig,has, Value.eqScalar]
  cases hx : x.content with
  | signature =>
      simp [Rooted,hx,Model.Node.EntryContent.isSignature,Value.neg]
  | transaction id m =>
      have req : r[E_REQ]!.eval σ e = .int id := by
        rw [field]; simp (disch := simp <;> omega) [entryFields,E_SIG,E_TERM,E_REQ,E_RC_START,E_CFG_START,getElem!_pos,hx]
      have empty'
          : ¬ m.retirementConfirmations.Nonempty ↔ m.retirementConfirmations = ∅ := by
        simpa [rc,hx,Model.Node.EntryContent.metadata] using empty
      by_cases hb : boot.Nonempty <;>
        simp [Rooted,hx,known,hb,eval_and,eq,empty',req,Model.Node.EntryContent.isSignature,Model.Node.EntryContent.metadata,
          cfg,rc,Value.neg,Value.eqScalar,bool_b] <;> cases m.configuration <;> simp <;> omega

private theorem sig_log {l} (h : LogEnc I B D σ e n l)
    : Signatures σ e l (decodeLog σ e n l) := by
  refine ⟨by simpa using log_length σ e h, ?_⟩
  intro i hi
  simp only [List.length_map] at hi
  simp only [List.getElem_map,log_at σ e]
  have lt : E_SIG < (ES n).size := by simp [E_SIG,es_size]; omega
  rw [← rowAt_field σ e l i (h.wf.width ▸ lt)]
  exact row_value_sig (h.masked i (by simpa [decodeLog] using hi))

private theorem log_root {l} (h : LogEnc I B D σ e n l) {boot : CCF.Finset Nat}
    (bh : ∀ i ∈ boot, i < n)
    : ((impliesT (lt (.int 0) l.len D) (rootTerm n boot (l.get (.int 0) D) D) D).eval σ
          e).b
        = true
      ↔ ∀ r, (decodeLog σ e n l).head? = some r → Rooted boot r := by
  have ll := log_length σ e h
  rw [eval_implies,eval_lt]
  change (!(decide (0 < num σ e l.len)) || _) = true ↔ _
  rw [ll]
  cases he : decodeLog σ e n l with
  | nil => simp
  | cons x xs =>
      have pos : 0 < (decodeLog σ e n l).length := by simp [he]
      have dec : decodeEntry n (rowAt σ e l 0) = x := by
        have at0 := log_at σ e (n := n) (l := l) 0 pos
        change (decodeLog σ e n l)[0] = decodeEntry n (rowAt σ e l 0) at at0
        rw [← at0]; simp [he]
      have em := h.masked 0 (by simpa [decodeLog] using pos)
      rw [show (∀ r, (x::xs).head? = some r → Rooted boot r) ↔ Rooted boot x by simp]
      simp only [List.length_cons, show (0:Int) < (↑(xs.length + 1) : Int) by omega,decide_true,Bool.not_true,Bool.false_or]
      apply root_iff σ e bh _ x (dec ▸ decodeEntry_within n _)
      rw [eval_get]
      exact em.trans (congrArg (entryFields n) dec)

private theorem eval_int_self {v : Value} (h : v.hasSort .int) : v = .int v.i := by
  cases v <;> first | rfl | contradiction

private theorem opt_self (v : Int) (self : Nat)
    : (v == (self : Int)) = decide (decodeOpt v = some self) := by
  apply Bool.eq_iff_iff.mpr
  by_cases hv : v < 0 <;> simp [decodeOpt,hv] <;> omega

private theorem roles {v : Int} (h : 0 ≤ v ∧ v ≤ ROLE_PRIMARY)
    : (v == ROLE_NONE) = decide (decodeRole v = .none)
      ∧ (v == ROLE_FOLLOWER) = decide (decodeRole v = .follower)
      ∧ (v == ROLE_CANDIDATE) = decide (decodeRole v = .candidate)
      ∧ (v == ROLE_PRIMARY) = decide (decodeRole v = .primary) := by
  change 0 ≤ v ∧ v ≤ 4 at h
  rcases (show v=0 ∨ v=1 ∨ v=2 ∨ v=3 ∨ v=4 by omega) with h|h|h|h|h <;> subst v <;> decide

theorem constrainNode_iff {s : SNode} {self : Nat} {boot : CCF.Finset Nat}
    (h : NodeEnc I B D σ e n limit s) (hs : self < n) (bh : ∀ i ∈ boot, i < n)
    : Clauses (fun x => (x.eval σ e).b = true) (constrainNode ⟨n⟩ boot self s D)
      ↔ nodeCheck boot self (decodeNode σ e n s) = .ok () := by
  let a := decodeNode σ e n s
  obtain ⟨ct,et⟩ := value_nat (h.integers s.ct (by simp)).sorted h.naturals.1
  obtain ⟨ci,ei⟩ := value_nat (h.integers s.ci (by simp)).sorted h.naturals.2
  have ctA : a.currentTerm = ct := by simp [a,decodeNode,num,et]
  have ciA : a.commitIndex = ci := by simp [a,decodeNode,num,ei]
  have frontier := commitFrontier_correct σ e D s _ (sig_log σ e h.log) ci ei
  have bound := term_bounds σ e h.log (h.integers s.ct (by simp)).wf et
  have sort := sorted_terms σ e h.log
  have root := log_root σ e h.log bh
  obtain ⟨noneR,followR,candR,leadR⟩ := roles h.role
  have erole (v : Int) : (eqK s.role v D).eval σ e = .bool (num σ e s.role == v) := by
    rw [eval_eqK]; exact congrArg (fun q : Value => Value.bool (q.eqScalar (.int v))) (eval_int_self (h.integers s.role (by simp)).sorted)
  have voted : (eqK s.vf self D).eval σ e = .bool (decide (a.votedFor = some self)) := by
    change _ = Value.bool (decide (decodeOpt (num σ e s.vf) = some self))
    rw [eval_eqK,← opt_self (num σ e s.vf) self]
    exact congrArg (fun q : Value => Value.bool (q.eqScalar (.int self))) (eval_int_self (h.integers s.vf (by simp)).sorted)
  have width := (h.votes s.votes (by simp)).1
  have vote : (s.votes[self]!.eval σ e).b = decide (self ∈ a.votesGranted) := by
    apply Bool.eq_iff_iff.mpr
    change _ ↔ decide (self ∈ decodeSet σ e s.votes) = true
    rw [decide_eq_true_eq,mem_decodeSet]
    simp [width,hs]
  have emp := eval_isEmpty σ e D s.log _ (sig_log σ e h.log) h.log.length.1
  have len := log_length σ e h.log
  have leader : ((lt (.int 0) s.log.len D).eval σ e) = .bool (!a.log.isEmpty) := by
    rw [eval_lt]; change Value.bool (decide (0 < num σ e s.log.len)) = _
    rw [len]
    change Value.bool (decide ((0:Int) < a.log.length)) = _
    cases a.log <;> simp <;> omega
  rw [node_parts]
  change _ ↔ (_ ∧ _ ∧ _ ∧ (_ ∨ _ ∨ _) ∧ _ ∧ _ ∧ _)
  dsimp only [constrainNode,reader_bind,pure_apply]
  split <;> rename_i b <;> dsimp only [reader_bind,pure_apply] <;> rw [seven] <;> dsimp only
  all_goals
    have rr := root
    dsimp only [rootTerm,known] at rr
    simp only [b,ite_true,ite_false] at rr
    rw [rr,frontier,bound.1,sort]
    simp only [eval_implies,eval_or, List.any_cons,List.any_nil,Bool.or_false,eval_and,List.all_cons,List.all_nil,Bool.and_true,
      erole,noneR,followR,candR,leadR,voted, vote,emp,List.isEmpty_map,leader,bound.2,eval_eqK,
      eval_le,et,eval_int,int_i,bool_b,bool_neg,Value.eqScalar]
    change _ ↔ (decide (a.commitIndex ≤ a.log.length) && _) = true ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _
    rw [ctA,ciA]
    simp only [show (decodeRole (num σ e s.role)) = a.role from rfl,
      show decodeLog σ e n s.log = a.log from rfl,
      show (s.pk.eval σ e).b = a.primaryKnown from rfl]
    simp [and_assoc, Decidable.imp_iff_not_or, show (3:Int) ≤ ct ↔ 3 ≤ ct by omega]
    exact Or.inr Iff.rfl

private theorem election_iff {a b : SNode} (ha : NodeEnc I B D σ e n limit a)
    (hb : NodeEnc I B D σ e n limit b)
    : ((election a b D).eval σ e).b = true
      ↔ elected (decodeNode σ e n a) (decodeNode σ e n b) := by
  have role (s : SNode) (h : NodeEnc I B D σ e n limit s) :
      (eqK s.role ROLE_PRIMARY D).eval σ e = .bool (decide ((decodeNode σ e n s).role = .primary)) := by
    rw [eval_eqK,show decide ((decodeNode σ e n s).role = .primary) = _ from (roles h.role).2.2.2.symm]
    exact congrArg (fun q : Value => Value.bool (q.eqScalar (.int ROLE_PRIMARY))) (eval_int_self (h.integers s.role (by simp)).sorted)
  obtain ⟨ta,ea⟩ := value_nat (ha.integers a.ct (by simp)).sorted ha.naturals.1
  obtain ⟨tb,eb⟩ := value_nat (hb.integers b.ct (by simp)).sorted hb.naturals.1
  dsimp only [election,reader_bind]
  rw [eval_not,eval_and_bool _ _ _ _ (by simp)]
  simp [role a ha,role b hb,eval_eq,ea,eb,Value.b,Value.neg,Value.eqScalar,elected,decodeNode,num]
  grind only

/-- Every visible committed cell is read from the same row, regardless of its node. -/
def SharedPrefix (n : Nat) (states : Nat → Model.Node.NodeState)
    (canon : Nat → Model.Node.Entry) :=
  ∀ i < n,
    ∀ k,
      k < (states i).commitIndex
      → ∀ hk : k < (states i).log.length, (states i).log[k] = canon k

private theorem shared_comparable {states canon} (h : SharedPrefix n states canon)
    {i j} (hi : i < n) (hj : j < n)
    (ci : (states i).commitIndex ≤ (states i).log.length)
    (cj : (states j).commitIndex ≤ (states j).log.length)
    : prefixes (states i) (states j) := by
  let k := min (states i).commitIndex (states j).commitIndex
  have ka : k ≤ (states i).log.length := Nat.le_trans (Nat.min_le_left ..) ci
  have kb : k ≤ (states j).log.length := Nat.le_trans (Nat.min_le_right ..) cj
  change (states i).log.take k = (states j).log.take k
  apply List.ext_getElem (by simp [Nat.min_eq_left ka,Nat.min_eq_left kb])
  intro z hz _
  simp [Nat.min_eq_left ka] at hz
  have bound : z < min (states i).commitIndex (states j).commitIndex := hz
  simp only [List.getElem_take]
  exact (h i hi z (by omega) _).trans (h j hj z (by omega) _).symm

private theorem common_prefix {states : Nat → Model.Node.NodeState}
    (h : ∀ i < n, ∀ j, i < j → j < n → prefixes (states i) (states j))
    : ∃ canon, SharedPrefix n states canon := by
  classical
  let live (i k : Nat) := i < n ∧ k < (states i).commitIndex ∧ k < (states i).log.length
  let canon (k : Nat) : Model.Node.Entry :=
    if w : ∃ i, live i k then (states w.choose).log[k]'w.choose_spec.2.2 else ⟨0,.signature⟩
  refine ⟨canon,?_⟩
  intro i hi k hc hk
  have w : ∃ j, live j k := ⟨i,hi,hc,hk⟩
  dsimp only [canon]; rw [dite_eq_left w]
  have equal {a b : Model.Node.NodeState} (eq : prefixes a b)
      (ha : k < a.commitIndex) (hb : k < b.commitIndex) (al : k < a.log.length)
      (bl : k < b.log.length) : a.log[k] = b.log[k] := by
    have := congrArg (·[k]?) eq
    simpa [List.getElem?_take,show k < min a.commitIndex b.commitIndex by omega,getElem?_pos,al,bl] using this
  have hj := w.choose_spec
  rcases Nat.lt_trichotomy i w.choose with lt|eq|gt
  · exact equal (h _ hi _ lt hj.1) hc hj.2.1 hk hj.2.2
  · simp [eq]
  · exact (equal (h _ hj.1 _ gt hi) hj.2.1 hc hj.2.2 hk).symm

private theorem checked_frontier {boot i s} (h : nodeCheck boot i s = .ok ())
    : s.commitIndex ≤ s.log.length := by
  have := (node_parts boot i s).1 h
  exact of_decide_eq_true (Bool.and_eq_true_iff.mp this.1).1

/-- With independent logs the encoder tests every prefix. With shared logs,
the omitted comparisons are exactly the obligation witnessed by the canonical columns. -/
theorem constrain_iff {nodes : Array SNode} {boot : CCF.Finset Nat}
    (hn : ∀ i < n, NodeEnc I B D σ e n limit nodes[i]!) (bh : ∀ i ∈ boot, i < n)
    (shared : Bool)
    : (Clauses (fun x => (x.eval σ e).b = true) (constrain ⟨n⟩ boot nodes shared D)
        ∧ (shared = true
            → ∃ canon, SharedPrefix n (fun i => decodeNode σ e n nodes[i]!) canon))
      ↔ check boot {nodes := cutNodes σ e n (fun i => nodes[i]!), network := []}
        = .ok () := by
  let st (i : Nat) := decodeNode σ e n nodes[i]!
  rw [constrain_parts,check_nodes]
  simp only [cutNodes,List.forall_mem_map,List.mem_range]
  change ((∀ i < n, _ ∧ ∀ j, i < j → j < n → _ ∧ _) ∧ _) ↔
    ∀ i < n, nodeCheck boot i (st i) = .ok () ∧
      ∀ j < n, i < j → elected (st i) (st j) ∧ prefixes (st i) (st j)
  constructor
  · rintro ⟨h,canon⟩
    have localOk (i : Nat) (hi : i < n) := (constrainNode_iff σ e (hn i hi) hi bh).mp (h i hi).1
    intro i hi
    refine ⟨localOk i hi,?_⟩
    intro j hj ij
    obtain ⟨el,p⟩ := (h i hi).2 j ij hj
    refine ⟨(election_iff σ e (hn i hi) (hn j hj)).mp el,?_⟩
    have ci := checked_frontier (localOk i hi)
    have cj := checked_frontier (localOk j hj)
    cases shared with
    | false => exact (comparable_iff σ e (hn i hi) (hn j hj) ci cj).mp (p rfl)
    | true => obtain ⟨_,hc⟩ := canon rfl; exact shared_comparable hc hi hj ci cj
  · intro h
    constructor
    · intro i hi
      refine ⟨(constrainNode_iff σ e (hn i hi) hi bh).mpr (h i hi).1,?_⟩
      intro j ij hj
      obtain ⟨el,p⟩ := (h i hi).2 j hj ij
      exact ⟨(election_iff σ e (hn i hi) (hn j hj)).mpr el, fun _ =>
        (comparable_iff σ e (hn i hi) (hn j hj) (checked_frontier (h i hi).1)
          (checked_frontier (h j hj).1)).mpr p⟩
    · exact fun _ => common_prefix (fun i hi j ij hj => ((h i hi).2 j hj ij).2)

theorem constrain_unshared_iff {nodes : Array SNode} {boot : CCF.Finset Nat}
    (hn : ∀ i < n, NodeEnc I B D σ e n limit nodes[i]!) (bh : ∀ i ∈ boot, i < n)
    : Clauses (fun x => (x.eval σ e).b = true) (constrain ⟨n⟩ boot nodes false D)
      ↔ check boot {nodes := cutNodes σ e n (fun i => nodes[i]!), network := []}
        = .ok () := by
  simpa using constrain_iff σ e hn bh false

theorem constrain_shared_iff {nodes : Array SNode} {boot : CCF.Finset Nat}
    (hn : ∀ i < n, NodeEnc I B D σ e n limit nodes[i]!) (bh : ∀ i ∈ boot, i < n)
    {canon} (hc : SharedPrefix n (fun i => decodeNode σ e n nodes[i]!) canon)
    : Clauses (fun x => (x.eval σ e).b = true) (constrain ⟨n⟩ boot nodes true D)
      ↔ check boot {nodes := cutNodes σ e n (fun i => nodes[i]!), network := []}
        = .ok () := by
  simpa [
    show ∃ canon, SharedPrefix n (fun i => decodeNode σ e n nodes[i]!) canon from ⟨_,hc⟩]
    using constrain_iff σ e hn bh true

/-- Frame rule: a term cannot observe any input outside its typing environment.
This includes observations made under lambdas, scans and folds. -/
private theorem input_frame {σ' : Assignment} (agree : ∀ i r, I i = some r → σ i = σ' i)
    {t r} (h : TmWF I B D t r)
    : t.eval σ = t.eval σ' := by
  have app (op : Op) (s : Srt) (ts : Array Tm)
      (hc : ∀ t ∈ ts, t.eval σ = t.eval σ') :
      (Tm.make op s ts).eval σ = (Tm.make op s ts).eval σ' := by
    funext env; rw [eval_make,eval_make]
    rw [List.map_congr_left (f := Tm.eval σ) (g := Tm.eval σ') (l := ts.toList)
      (fun x hx => hc x (Array.mem_toList_iff.mp hx))]
  have bound (i : Nat) (r : Srt) : (boundVar i r).eval σ = (boundVar i r).eval σ' := by
    funext env; simp
  induction h with
  | int | bool | zero => rfl
  | ref hr => funext env; exact agree _ _ hr
  | bound => apply bound
  | weaken _ _ _ ih => exact ih
  | nary _ _ ih => apply app; simpa using ih
  | _ =>
      apply app; simp only [List.mem_toArray, List.mem_cons, List.not_mem_nil, or_false,
      forall_eq_or_imp, forall_eq]; repeat' first | assumption | apply And.intro | apply bound

/-- A physical common backing provides the shared-prefix premise directly.
Only rows below the commit index are required; all offsets and tails may differ. -/
theorem sharedPrefix_of_rows {nodes : Nat → SNode} (canon : Nat → Array Value)
    (backed
      : ∀ i < n,
          ∀ k : Nat,
            k < (decodeNode σ e n (nodes i)).commitIndex
            → k < (decodeLog σ e n (nodes i).log).length
            → rowAt σ e (nodes i).log k = canon k)
    : SharedPrefix n (fun i => decodeNode σ e n (nodes i))
        (fun k => decodeEntry n (canon k)) := by
  intro i hi k hc hk
  exact (log_at σ e k (l := (nodes i).log) (n := n) hk).trans (congrArg (decodeEntry n) (backed i hi k hc hk))

/-- The lambda used by `Encode.freshNode`, evaluated at an arbitrary cell. -/
theorem freshColumn_eval {priv shared ci : Tm} {r : Srt} (hp : TmWF I B D priv (.arr r))
    (hs : TmWF I B D shared (.arr r)) (hc : TmWF I B D ci .int) (k : Int)
    : (((lam priv.sort.elem
          (fun j => do iteT (← lt j ci) (← select shared j) (← select priv j)) D).eval
          σ e).atIdx
        k)
      = if k < num σ e ci then
          (shared.eval σ e).atIdx k
        else
          (priv.eval σ e).atIdx k := by
  have ext := (Under.refl e D).child (.int k)
  simp [ext.eval σ hp,ext.eval σ hs,ext.eval σ hc, num, bool_b]

/-- For the physical representation, the common-prefix premise is a consequence
of the per-column lambda, not a second assertion about concrete log entries. -/
theorem sharedPrefix_of_freshColumns {nodes : Nat → SNode} {priv : Nat → Array Tm}
    {canon : Array Tm} (cw : FieldsWF I B D ((Ctx.mk n).entrySrts.map Srt.arr) canon)
    (pw : ∀ i < n, FieldsWF I B D ((Ctx.mk n).entrySrts.map Srt.arr) (priv i))
    (hn : ∀ i < n, NodeWF I B D n (nodes i))
    (off : ∀ i < n, num σ e (nodes i).log.off = 0)
    (columns
      : ∀ i < n,
        ∀ f < (Ctx.mk n).entrySrts.size,
          (nodes i).log.arrs[f]!
          = lam (priv i)[f]!.sort.elem
              (fun j => do
                iteT (← lt j (nodes i).ci) (← select canon[f]! j)
                  (← select (priv i)[f]! j))
              D)
    : SharedPrefix n (fun i => decodeNode σ e n (nodes i))
        (fun k => decodeEntry n ((evalFields σ e canon).map (fun v => v.atIdx k))) := by
  apply sharedPrefix_of_rows σ e
  intro i hi k hk _
  have node := hn i hi
  have width : canon.size = (ES n).size := by simpa using cw.width
  apply Array.ext (by simp [rowAt_width,node.log.width,evalFields,width])
  intro f hf _
  have bound : f < (ES n).size := by simpa [node.log.width] using hf
  have ca := cw.field f (by simpa using bound)
  have pr := (pw i hi).field f (by simpa using bound)
  have ci := node.ints (nodes i).ci (by simp)
  simp only [getElem!_pos,Array.size_map,bound,Array.getElem_map] at ca pr
  have lt : (k : Int) < num σ e (nodes i).ci := by
    change k < (num σ e (nodes i).ci).toNat at hk; omega
  rw [← getElem!_pos, rowAt_field σ e _ _ (node.log.width ▸ bound)]
  simp only [cell, off i hi, Int.zero_add, columns i hi f bound, freshColumn_eval σ e pr ca ci, ite_eq_left lt]
  simp [evalFields,width,getElem!_pos,bound]

/-- Install the common canonical column arrays in their fresh contiguous input
block. All other inputs are preserved pointwise. -/
def installCanonical (base n : Nat) (canon : Nat → Model.Node.Entry) : Assignment :=
  fun j =>
    if base ≤ j ∧ j < base + (Ctx.mk n).entrySrts.size then
      .arr (fun k => (entryFields n (canon k.toNat))[j - base]!)
    else
      σ j

/-- Completeness with an actual input assignment, rather than only an
existential list. `fresh` means independent node expressions were typed
without the reserved canonical block. Canonical and private columns then agree
at every committed cell, so selecting either backing there has the same value. -/
theorem canonical_assignment {nodes : Array SNode} {boot : CCF.Finset Nat} (base : Nat)
    (fresh : ∀ f < (Ctx.mk n).entrySrts.size, I (base + f) = none)
    (hn : ∀ i < n, NodeEnc I B D σ e n limit nodes[i]!) (bh : ∀ i ∈ boot, i < n)
    (hc
      : check boot {nodes := cutNodes σ e n (fun i => nodes[i]!), network := []} = .ok ())
    : ∃ σ' : Assignment,
        (∀ j, j < base ∨ base + (Ctx.mk n).entrySrts.size ≤ j → σ' j = σ j)
        ∧ (∀ i < n,
            ∀ k : Nat,
              k < (decodeNode σ e n nodes[i]!).commitIndex
              → ∀ f < (Ctx.mk n).entrySrts.size,
                  (σ' (base + f)).atIdx k = cell σ e nodes[i]!.log f k)
        ∧ Clauses (fun x => (x.eval σ' e).b = true)
            (constrain ⟨n⟩ boot nodes true D) := by
  obtain ⟨sat,hcan⟩ := (constrain_iff σ e hn bh true).mpr hc
  obtain ⟨canon,can⟩ := hcan rfl
  let σ' := installCanonical σ base n canon
  have frame (i : Nat) (r : Srt) (hi : I i = some r) : σ i = σ' i := by
    dsimp [σ',installCanonical]
    split
    · rename_i h; have hf := fresh (i-base) (by omega)
      rw [show base + (i-base) = i by omega,hi] at hf; contradiction
    · rfl
  refine ⟨σ',?_,?_,?_⟩
  · intro j hj; simp [σ',installCanonical,show ¬(base ≤ j ∧ j < base+(Ctx.mk n).entrySrts.size) by omega]
  · intro i hi k hk f hf
    have ok := (check_nodes boot _).mp hc (i,decodeNode σ e n nodes[i]!) (by
      exact List.mem_map.mpr ⟨i,List.mem_range.mpr hi,rfl⟩)
    have len := checked_frontier ok.1
    have pos : k < (decodeNode σ e n nodes[i]!).log.length := Nat.lt_of_lt_of_le hk len
    have h := (hn i hi).log
    have eq := (log_at σ e k (l := nodes[i]!.log) (n := n) pos).symm.trans (can i hi k hk pos)
    have mask := h.masked k (by simpa [decodeNode,decodeLog] using pos)
    rw [← rowAt_field σ e _ _ (h.wf.width ▸ hf)]
    have row : rowAt σ e nodes[i]!.log k = entryFields n (canon k) :=
      mask.trans (congrArg (entryFields n) eq)
    simp [σ',installCanonical,hf,Value.atIdx,row]
  · intro p hp
    rw [← input_frame σ frame (constrain_wf (fun i hi => (hn i hi).wf σ e) boot true p hp)]
    exact sat p hp

end Consensus.MidTrace.Proofs.PureInvariant
