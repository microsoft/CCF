module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Proofs.PureAst
public import CCF.Proofs.Finset

@[expose] public section

namespace Consensus.MidTrace.Proofs.PureLists

open Gen PureAst

variable (σ e : Assignment) (d : Nat)

abbrev num (t : Tm) := (t.eval σ e).i

abbrev cell (l : SList) (f : Nat) (i : Int) :=
  (l.arrs[f]!.eval σ e).atIdx (num σ e l.off + i)

@[simp]
theorem eval_getF (l : SList) (f : Nat) (k : Tm)
    : (l.getF k f d).eval σ e = cell σ e l f (num σ e k) := by
  change (select _ (addT _ _ d) d).eval σ e = _
  simp [cell, num]

@[simp]
theorem take_len (l : SList) (n : Tm)
    : num σ e (l.take n d).len = min (num σ e n) (num σ e l.len) :=
  eval_min σ e d n l.len

@[simp]
theorem take_cell (l : SList) (n : Tm) (f : Nat) (i : Int)
    : cell σ e (l.take n d) f i = cell σ e l f i :=
  rfl

@[simp]
theorem drop_len (l : SList) (n : Tm)
    : num σ e (l.drop n d).len = num σ e l.len - min (num σ e n) (num σ e l.len) := by
  change ((subT _ (minT _ _ d) d).eval σ e).i = _
  simp

@[simp]
theorem drop_cell (l : SList) (n : Tm) (f : Nat) (i : Int)
    : cell σ e (l.drop n d) f i = cell σ e l f (min (num σ e n) (num σ e l.len) + i) := by
  change (l.arrs[f]!.eval σ e).atIdx (((addT _ (minT _ _ d) d).eval σ e).i + i) = _
  simp [cell, num, Int.add_assoc]

/-- Relates one column of a struct-of-arrays log to an ordinary concrete list. -/
def Represents (l : SList) (f : Nat) (xs : List Value) : Prop :=
  num σ e l.len = xs.length ∧ ∀ (i : Nat) (hi : i < xs.length), cell σ e l f i = xs[i]

theorem take_represents {l : SList} {f : Nat} {xs : List Value}
    (h : Represents σ e l f xs) (n : Tm) (k : Nat) (hk : num σ e n = k)
    : Represents σ e (l.take n d) f (xs.take k) := by
  obtain ⟨hl, hc⟩ := h
  refine ⟨?_, ?_⟩
  · simp [take_len, hk, hl]; omega
  · intro i hi
    rw [take_cell, List.getElem_take]
    apply hc

theorem drop_represents {l : SList} {f : Nat} {xs : List Value}
    (h : Represents σ e l f xs) (n : Tm) (k : Nat) (hk : num σ e n = k)
    : Represents σ e (l.drop n d) f (xs.drop k) := by
  obtain ⟨hl, hc⟩ := h
  refine ⟨?_, ?_⟩
  · simp only [drop_len, hk, hl, List.length_drop]
    omega
  · intro i hi
    simp only [List.length_drop] at hi
    have hlen : (k : Int) ≤ xs.length := by omega
    rw [drop_cell, hk, hl, Int.min_eq_left hlen, List.getElem_drop]
    exact hc (k + i) (by omega)

/-- The symbolic model sends exactly the concrete slice `(previous, endIndex]`,
including reversed or truncated bounds. No symbolic-generator state is quantified. -/
theorem messageEntries_represents {l : SList} {f : Nat} {xs : List Value}
    (h : Represents σ e l f xs) (prev last : Tm) (p q : Nat)
    (hp : num σ e prev = p) (hq : num σ e last = q)
    : Represents σ e (messageEntries l prev last d) f ((xs.drop p).take (q - p)) := by
  apply take_represents σ e d (drop_represents σ e d h prev p hp)
  change ((maxT (subT last prev d) (.int 0) d).eval σ e).i = _
  simp only [eval_max, eval_sub, eval_int, int_i]
  change max (num σ e last - num σ e prev) 0 = _
  rw [hp, hq]
  omega

theorem signature_at (l : SList) (k : Tm)
    : ((isSignatureAt l k d).eval σ e).b
      = (decide (1 ≤ num σ e k)
          && decide (num σ e k ≤ num σ e l.len)
          && (cell σ e l E_SIG (num σ e k - 1)).b) := by
  change ((andL [le _ _ d, le _ _ d, l.getF (addK k (-1) d) E_SIG d] d).eval σ e).b = _
  rw [eval_and]
  simp [num, Value.b, Bool.and_assoc, Int.sub_eq_add_neg]
  rfl

/-! ## Shared model interpretation -/

def decodeRole : Int → Model.Node.Role
  | 1 => .follower
  | 2 => .preVoteCandidate
  | 3 => .candidate
  | 4 => .primary
  | _ => .none

def decodeOpt (i : Int) : Option Nat := if i < 0 then none else some i.toNat

def decodeBits (n : Nat) (bit : Nat → Bool) : CCF.Finset Nat :=
  CCF.Finset.ofList ((List.range n).filter bit)

@[simp]
theorem mem_decodeBits {n i : Nat} {bit : Nat → Bool}
    : i ∈ decodeBits n bit ↔ i < n ∧ bit i := by simp [decodeBits, CCF.Finset.mem_ofList]

def decodeSet (s : SSet) : CCF.Finset Nat :=
  decodeBits s.size (fun i => (s[i]!.eval σ e).b)

@[simp]
theorem mem_decodeSet {s : SSet} {i : Nat}
    : i ∈ decodeSet σ e s ↔ i < s.size ∧ (s[i]!.eval σ e).b :=
  mem_decodeBits

def decodeEntry (n : Nat) (fields : Array Value) : Model.Node.Entry :=
  let bits (start : Nat) := decodeBits n fun i => fields[start + i]!.b
  ⟨
    fields[E_TERM]!.i.toNat,
    if fields[E_SIG]!.b then
      .signature
    else
      .transaction fields[E_REQ]!.i.toNat
        ⟨
          if fields[E_HAS_CFG]!.b then some (bits E_CFG_START) else none,
          bits (E_RC_START n)
        ⟩
  ⟩

/-- Canonical row, including zeros in every unused variant field. -/
def entryFields (n : Nat) (entry : Model.Node.Entry) : Array Value :=
  let m := entry.content.metadata
  Array.ofFn (n := E_RC_START n + n)
    fun i =>
      if i.val = E_TERM then
        .int entry.term
      else if i.val = E_SIG then
        .bool entry.content.isSignature
      else if i.val = E_REQ then
        .int
          (match entry.content with
            | .transaction id _ => id
            | .signature => 0)
      else if i.val = E_HAS_CFG then
        .bool m.configuration.isSome
      else if i.val < E_RC_START n then
        .bool (i.val - E_CFG_START ∈ m.configuration.getD ∅)
      else
        .bool (i.val - E_RC_START n ∈ m.retirementConfirmations)

def EntryWithin (n : Nat) (entry : Model.Node.Entry) : Prop :=
  ∀ i,
    i
      ∈ entry.content.metadata.configuration.getD ∅
        ∪ entry.content.metadata.retirementConfirmations
    → i < n

theorem decodeEntry_within (n : Nat) (fields : Array Value)
    : EntryWithin n (decodeEntry n fields) := by
  intro i
  unfold decodeEntry
  split <;> simp only [Model.Node.EntryContent.metadata, CCF.Finset.mem_union, mem_decodeBits]
  · simp
  · split <;> simp [mem_decodeBits] <;> grind

private theorem bits_roundTrip {n start : Nat} {row : Array Value} {set : CCF.Finset Nat}
    (bound : ∀ i ∈ set, i < n) (read : ∀ i < n, row[start + i]!.b = decide (i ∈ set))
    : decodeBits n (fun i => row[start + i]!.b) = set := by
  ext i
  rw [mem_decodeBits]
  by_cases h : i < n <;> simp [h, read, show ¬ i < n → i ∉ set from fun hn hm => hn (bound _ hm)]

private theorem getBang_ofFn {α : Type} [Inhabited α] {n i : Nat} {f : Fin n → α}
    (h : i < n)
    : (Array.ofFn f)[i]! = f ⟨i, h⟩ := by simp [getElem!_pos, h]

theorem decodeEntry_entryFields (n : Nat) (entry : Model.Node.Entry)
    (h : EntryWithin n entry)
    : decodeEntry n (entryFields n entry) = entry := by
  have cfg := bits_roundTrip (row := entryFields n entry) (start := E_CFG_START)
    (set := entry.content.metadata.configuration.getD ∅) (fun i hi => h i (CCF.Finset.mem_union.mpr (.inl hi)))
  have rc := bits_roundTrip (row := entryFields n entry) (start := E_RC_START n)
    (set := entry.content.metadata.retirementConfirmations) (fun i hi => h i (CCF.Finset.mem_union.mpr (.inr hi)))
  have getCfg := cfg (by
    intro i hi
    simp (disch := omega) [entryFields, E_CFG_START, E_RC_START, E_TERM, E_SIG, E_REQ, E_HAS_CFG,
      getBang_ofFn, Value.b] <;> grind)
  have getRc := rc (by
    intro i hi
    simp (disch := omega) [entryFields, E_CFG_START, E_RC_START, E_TERM, E_SIG, E_REQ, E_HAS_CFG,
      getBang_ofFn, Value.b] <;> grind)
  unfold decodeEntry
  simp only [getCfg, getRc]
  rcases entry with ⟨term, ⟨id, ⟨opt, retired⟩⟩ | _⟩
  all_goals try cases opt
  all_goals simp (disch := omega) [entryFields, E_TERM, E_SIG, E_REQ, E_HAS_CFG, E_RC_START, E_CFG_START,
    Model.Node.EntryContent.metadata, Model.Node.EntryContent.isSignature, getBang_ofFn, Value.b, Value.i]

def evalFields (row : Array Tm) : Array Value := row.map fun t => t.eval σ e

def rowAt (l : SList) (i : Int) : Array Value :=
  (evalFields σ e l.arrs).map (fun v => v.atIdx (num σ e l.off + i))

def decodeLog (n : Nat) (l : SList) : List Model.Node.Entry :=
  (List.range (num σ e l.len).toNat).map fun i : Nat => decodeEntry n (rowAt σ e l i)

def decodePeer (xs : Array Value) (j : Nat) : Nat :=
  (xs[j]?.map (fun v => v.i.toNat)).getD 0

def decodeNode (n : Nat) (s : SNode) : Model.Node.NodeState :=
  {
    role := decodeRole (num σ e s.role),
    currentTerm := (num σ e s.ct).toNat,
    log := decodeLog σ e n s.log,
    commitIndex := (num σ e s.ci).toNat,
    sentIndex := decodePeer (evalFields σ e s.sent),
    matchIndex := decodePeer (evalFields σ e s.mi),
    isNewFollower := (s.nf.eval σ e).b,
    votedFor := decodeOpt (num σ e s.vf),
    primaryKnown := (s.pk.eval σ e).b,
    votesGranted := decodeSet σ e s.votes,
    preVotesGranted := decodeSet σ e s.pv,
    retiredCommittedIndex := decodeOpt (num σ e s.rci)
  }

def decodeMessage (n : Nat) (m : SMsg) : Model.Node.Message :=
  let nat (i : Nat) := (num σ e m[i]!).toNat
  let flag (i : Nat) := (m[i]!.eval σ e).b
  let term := nat M_TERM
  match num σ e m[M_TAG]! with
  | 0 =>
      .appendEntriesRequest
        ⟨
          term,
          nat M_PREV,
          nat M_PREV_TERM,
          decodeLog σ e n (msgEntries m),
          nat M_PRIMARY_COMMIT
        ⟩
  | 1 => .appendEntriesResponse ⟨term, flag M_SUCCESS, nat M_LAST_LOG⟩
  | 2 => .requestVoteRequest ⟨term, nat M_LC_TERM, nat M_LC_INDEX⟩
  | 3 => .requestVoteResponse ⟨term, flag M_GRANTED⟩
  | 4 => .requestPreVoteRequest ⟨term, nat M_LC_TERM, nat M_LC_INDEX⟩
  | 5 => .requestPreVoteResponse ⟨term, flag M_GRANTED⟩
  | _ => .proposeRequestVoteRequest term

def decodeSends (n : Nat) (sends : Array (Tm × Nat × SMsg))
    : List (Nat × Model.Node.Message) :=
  sends.toList.filterMap
    fun (pc, dst, m) =>
      if (pc.eval σ e).b then some (dst, decodeMessage σ e n m) else none

/-- Ignore precisely the two unobservable map tails outside the declared peer universe. -/
def NodeStateEqOn (n : Nat) (a b : Model.Node.NodeState) : Prop :=
  let restrict (s : Model.Node.NodeState) :=
    {
      s with
        sentIndex := fun i => if i < n then s.sentIndex i else 0
        matchIndex := fun i => if i < n then s.matchIndex i else 0
    }
  restrict a = restrict b

theorem NodeStateEqOn.refl (n : Nat) (a : Model.Node.NodeState) : NodeStateEqOn n a a :=
  rfl

theorem NodeStateEqOn.symm {n a b} (h : NodeStateEqOn n a b) : NodeStateEqOn n b a :=
  Eq.symm h

theorem NodeStateEqOn.trans {n a b c} (hab : NodeStateEqOn n a b)
    (hbc : NodeStateEqOn n b c)
    : NodeStateEqOn n a c :=
  Eq.trans hab hbc

/-! ## Typed rows and encoding predicates -/

variable {I B : SortEnv} {D : Nat}

structure FieldsWF (I B : SortEnv) (D : Nat) (sorts : Array Srt) (ts : Array Tm)
    : Prop where
  width : ts.size = sorts.size
  field : ∀ i < sorts.size, TmWF I B D ts[i]! sorts[i]!

structure ListWF (I B : SortEnv) (D : Nat) (sorts : Array Srt) (l : SList) : Prop where
  off : TmWF I B D l.off .int
  len : TmWF I B D l.len .int
  arrays : FieldsWF I B D (sorts.map Srt.arr) l.arrs

structure TermEnc (I B : SortEnv) (D : Nat) (σ e : Assignment) (s : Srt) (t : Tm)
    : Prop where
  wf : TmWF I B D t s
  sorted : (t.eval σ e).hasSort s

/-- Canonical entry rows have the declared width and sorts, no negative naturals, and
no data in signature payloads or absent configurations. -/
def EntryMasked (n : Nat) (row : Array Value) : Prop :=
  row = entryFields n (decodeEntry n row)

structure LogEnc (I B : SortEnv) (D : Nat) (σ e : Assignment) (n : Nat) (l : SList)
    : Prop where
  wf : ListWF I B D (Ctx.entrySrts ⟨n⟩) l
  offset : (l.off.eval σ e).hasSort .int ∧ 0 ≤ num σ e l.off
  length : (l.len.eval σ e).hasSort .int ∧ 0 ≤ num σ e l.len
  sorted
    : ∀ f < (Ctx.entrySrts ⟨n⟩).size,
        (l.arrs[f]!.eval σ e).hasSort (.arr (Ctx.entrySrts ⟨n⟩)[f]!)
  masked : ∀ i : Nat, i < (num σ e l.len).toNat → EntryMasked n (rowAt σ e l i)

abbrev BitsWF (I B : SortEnv) (D : Nat) (ts : Array Tm) : Prop :=
  ∀ t ∈ ts, TmWF I B D t .bool

def VecEnc (I B : SortEnv) (D : Nat) (σ e : Assignment) (n : Nat) (s : Srt)
    (xs : Array Tm)
    : Prop :=
  xs.size = n ∧ ∀ t ∈ xs, TermEnc I B D σ e s t

structure NodeEnc (I B : SortEnv) (D : Nat) (σ e : Assignment) (n limit : Nat) (s : SNode)
    : Prop where
  log : LogEnc I B D σ e n s.log
  integers : ∀ t ∈ [s.role, s.ct, s.ci, s.vf, s.rci], TermEnc I B D σ e .int t
  flags : ∀ t ∈ [s.nf, s.pk], TermEnc I B D σ e .bool t
  peers : ∀ xs ∈ [s.sent, s.mi], VecEnc I B D σ e n .int xs ∧ ∀ t ∈ xs, 0 ≤ num σ e t
  votes : ∀ xs ∈ [s.votes, s.pv], VecEnc I B D σ e n .bool xs
  role : 0 ≤ num σ e s.role ∧ num σ e s.role ≤ ROLE_PRIMARY
  naturals : 0 ≤ num σ e s.ct ∧ 0 ≤ num σ e s.ci
  votedFor : -1 ≤ num σ e s.vf ∧ num σ e s.vf < n
  retired : -1 ≤ num σ e s.rci ∧ num σ e s.rci ≤ limit
  indices : num σ e s.log.len ≤ limit ∧ num σ e s.ci ≤ limit
  sentBound : ∀ t ∈ s.sent, num σ e t ≤ (limit : Int) + 1
  matchBound : ∀ t ∈ s.mi, num σ e t ≤ limit

def msgHeaderSorts : Array Srt :=
  #[.int, .int, .int, .int, .int, .bool, .int, .int, .int, .bool, .int, .int]

structure MsgEnc (I B : SortEnv) (D : Nat) (σ e : Assignment) (n limit : Nat) (m : SMsg)
    : Prop where
  wf : FieldsWF I B D (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) m
  entries : LogEnc I B D σ e n (msgEntries m)
  header : ∀ j < msgHeaderSorts.size, (m[j]!.eval σ e).hasSort msgHeaderSorts[j]!
  naturals : ∀ j < msgHeaderSorts.size, msgHeaderSorts[j]! = .int → 0 ≤ num σ e m[j]!
  tag : num σ e m[M_TAG]! ≤ TAG_PROPOSE
  indices
    : ∀ j ∈ [M_PREV, M_PRIMARY_COMMIT, M_LAST_LOG, M_LC_INDEX, M_ENT_LEN],
        num σ e m[j]! ≤ limit

/-! Lift a pointwise proof through the actual zip/map used by symbolic records. -/

@[simp]
theorem reader_bind {α β : Type} (x : GM α) (f : α → GM β) : (x >>= f) d = f (x d) d :=
  rfl

@[simp]
theorem reader_map {α β : Type} (x : GM α) (f : α → β) : (f <$> x) d = f (x d) := rfl

@[simp]
theorem reader_listMap {α β : Type} (xs : List α) (f : α → GM β)
    : xs.mapM f d = xs.map (fun x => f x d) := by
  induction xs with
  | nil => rfl
  | cons _ xs ih => simp [List.mapM_cons, ih]

@[simp]
theorem reader_arrayMap {α β : Type} (xs : Array α) (f : α → GM β)
    : xs.mapM f d = xs.map (fun x => f x d) := by
  rcases xs with ⟨xs⟩
  rw [List.mapM_toArray]
  change (xs.mapM f d).toArray = _
  simp

@[simp]
theorem eval_mergeTm (c a b : Tm)
    : (Merge.merge c a b d).eval σ e
      = if (c.eval σ e).b then a.eval σ e else b.eval σ e :=
  eval_ite ..

theorem wf_mergeTm {c a b s} (hc : TmWF I B D c .bool) (ha : TmWF I B D a s)
    (hb : TmWF I B D b s)
    : TmWF I B D (Merge.merge c a b D) s :=
  wf_ite hc ha hb

@[simp]
theorem merge_array {α : Type} [Merge α] (c : Tm) (a b : Array α)
    : Merge.merge c a b d = (a.zip b).map (fun (x,y) => Merge.merge c x y d) :=
  reader_arrayMap ..

theorem eval_mergeArray (c : Tm) (a b : Array Tm) (hw : a.size = b.size)
    : evalFields σ e (Merge.merge c a b d)
      = if (c.eval σ e).b then evalFields σ e a else evalFields σ e b := by
  cases h : (c.eval σ e).b <;> simp only [Bool.false_eq_true, ite_false, ite_true, merge_array, evalFields]
  all_goals apply Array.ext <;> simp [hw, h]

theorem wf_mergeArray {c : Tm} {a b : Array Tm} {ss} (hc : TmWF I B D c .bool)
    (ha : FieldsWF I B D ss a) (hb : FieldsWF I B D ss b)
    : FieldsWF I B D ss (Merge.merge c a b D) := by
  rw [merge_array]
  refine ⟨by simp [ha.width, hb.width], ?_⟩
  intro j hj
  have ja : j < a.size := ha.width ▸ hj
  have jb : j < b.size := hb.width ▸ hj
  rw [getElem!_pos _ _ (by simp [Nat.lt_min, ja, jb])]
  simpa (disch := simp_all) [getElem!_pos, ja, jb]
    using wf_mergeTm hc (ha.field j hj) (hb.field j hj)

@[simp]
theorem eval_natSub (a b : Tm)
    : num σ e (natSub a b d) = max (num σ e a - num σ e b) 0 := by
  change ((maxT (subT a b d) (.int 0) d).eval σ e).i = _; simp

theorem wf_natSub {a b} (ha : TmWF I B D a .int) (hb : TmWF I B D b .int)
    : TmWF I B D (natSub a b D) .int :=
  wf_max (wf_sub ha hb) .int

@[simp]
theorem eval_boolInt (c : Tm)
    : (boolInt c d).eval σ e = .int (if (c.eval σ e).b then 1 else 0) := by
  simp [boolInt]; split <;> rfl

theorem wf_boolInt {c} (hc : TmWF I B D c .bool) : TmWF I B D (boolInt c D) .int :=
  wf_ite hc .int .int

def optionValue (o : SOpt Tm) : Option Value :=
  if (o.isSome.eval σ e).b then some (o.val.eval σ e) else none

structure OptWF (I B : SortEnv) (D : Nat) (s : Srt) (o : SOpt Tm) : Prop where
  flag : TmWF I B D o.isSome .bool
  val : TmWF I B D o.val s

@[simp]
theorem eval_getD (o : SOpt Tm) (fallback : Tm)
    : (o.getD fallback d).eval σ e = (optionValue σ e o).getD (fallback.eval σ e) := by
  simp [SOpt.getD, optionValue]; split <;> rfl

@[simp]
theorem eval_code (o : SOpt Tm)
    : (o.code d).eval σ e = (optionValue σ e o).getD (.int (-1)) :=
  eval_getD ..

@[simp]
theorem eval_ofCode (t : Tm)
    : ((optionValue σ e (SOpt.ofCode t d)).map (fun v => v.i.toNat))
      = decodeOpt (num σ e t) := by
  change (if ((le _ _ d).eval σ e).b then some (t.eval σ e) else none).map _ = _
  by_cases h : (t.eval σ e).i < 0 <;> simp [decodeOpt, num, Value.b, h, show (0 ≤ (t.eval σ e).i) ↔ ¬ (t.eval σ e).i < 0 by omega]

theorem wf_getD {s o fallback} (ho : OptWF I B D s o) (hf : TmWF I B D fallback s)
    : TmWF I B D (o.getD fallback D) s :=
  wf_ite ho.flag ho.val hf

theorem wf_code {o} (ho : OptWF I B D .int o) : TmWF I B D (o.code D) .int :=
  wf_getD ho .int

theorem wf_ofCode {t} (ht : TmWF I B D t .int) : OptWF I B D .int (SOpt.ofCode t D) :=
  ⟨wf_le .int ht, ht⟩

@[simp]
theorem eval_mergeOpt (c : Tm) (a b : SOpt Tm)
    : optionValue σ e (Merge.merge c a b d)
      = if (c.eval σ e).b then optionValue σ e a else optionValue σ e b := by
  change (if ((iteT c a.isSome b.isSome d).eval σ e).b then some ((iteT c a.val b.val d).eval σ e) else none) = _
  cases h : (c.eval σ e).b <;> simp [optionValue, h]

theorem wf_mergeOpt {c s a b} (hc : TmWF I B D c .bool) (ha : OptWF I B D s a)
    (hb : OptWF I B D s b)
    : OptWF I B D s (Merge.merge c a b D) :=
  ⟨wf_ite hc ha.flag hb.flag, wf_ite hc ha.val hb.val⟩

/-! ## Fixed-universe finite sets -/

theorem decode_empty (n : Nat) : decodeSet σ e (SSet.empty n) = ∅ := by
  ext i
  by_cases h : i < n <;> simp [SSet.empty, getElem!_pos, h, Value.b]

theorem wf_empty (n : Nat) : BitsWF I B D (SSet.empty n) := by
  intro t ht; simp [SSet.empty] at ht; exact ht.2 ▸ TmWF.bool

private theorem mem_setBit {s : SSet} {i j : Nat} {b : Bool} (hi : i < s.size)
    : j ∈ decodeSet σ e (s.set! i (.bool b))
      ↔ if j = i then b = true else j ∈ decodeSet σ e s := by
  by_cases he : j = i
  · subst j; simp [Array.set!_eq_setIfInBounds, getElem!_pos, hi, Value.b]
  · have ne := Ne.symm he
    by_cases hj : j < s.size <;> simp [Array.set!_eq_setIfInBounds, getElem!_pos, hj, he, ne]

private theorem wf_setBit {s : SSet} (h : BitsWF I B D s) (i : Nat) (b : Bool)
    : BitsWF I B D (s.set! i (.bool b)) := by
  intro t ht
  obtain ⟨j, hj, rfl⟩ := Array.getElem_of_mem ht
  have hj' : j < s.size := by simpa [Array.set!_eq_setIfInBounds] using hj
  simp only [Array.set!_eq_setIfInBounds, Array.getElem_setIfInBounds hj']
  split <;> first | exact .bool | exact h _ (by simp)

theorem decode_insert {s : SSet} {i : Nat} (hi : i < s.size)
    : decodeSet σ e (SSet.insert s i) = insert i (decodeSet σ e s) := by
  ext j; rw [SSet.insert, mem_setBit σ e hi, CCF.Finset.mem_insert]; split <;> simp_all

theorem decode_erase {s : SSet} {i : Nat} (hi : i < s.size)
    : decodeSet σ e (SSet.erase s i) = (decodeSet σ e s).erase i := by
  ext j; rw [SSet.erase, mem_setBit σ e hi, CCF.Finset.mem_erase]; split <;> simp_all

theorem decode_single {n i : Nat} (hi : i < n)
    : decodeSet σ e (SSet.single n i) = {i} := by
  change decodeSet σ e (SSet.insert (SSet.empty n) i) = _
  rw [decode_insert σ e (by simpa [SSet.empty] using hi), decode_empty]; ext; simp

theorem wf_insert {s : SSet} (h : BitsWF I B D s) (i : Nat)
    : BitsWF I B D (SSet.insert s i) :=
  wf_setBit h i true

theorem wf_erase {s : SSet} (h : BitsWF I B D s) (i : Nat)
    : BitsWF I B D (SSet.erase s i) :=
  wf_setBit h i false

theorem wf_single (n i : Nat) : BitsWF I B D (SSet.single n i) :=
  wf_setBit (wf_empty n) i true

private theorem wf_two_and {a b : Tm} (ha : TmWF I B D a .bool) (hb : TmWF I B D b .bool)
    : TmWF I B D (andL [a,b] D) .bool :=
  wf_andL (by grind)

private theorem wf_two_or {a b : Tm} (ha : TmWF I B D a .bool) (hb : TmWF I B D b .bool)
    : TmWF I B D (orL [a,b] D) .bool :=
  wf_orL (by grind)

private theorem wf_zipBits {a b : SSet} {f : Tm × Tm → GM Tm} (ha : BitsWF I B D a)
    (hb : BitsWF I B D b)
    (hf : ∀ x y, TmWF I B D x .bool → TmWF I B D y .bool → TmWF I B D (f (x,y) D) .bool)
    : BitsWF I B D ((a.zip b).mapM f D) := by
  rw [reader_arrayMap]; intro t ht
  obtain ⟨i, hi, rfl⟩ := Array.getElem_of_mem ht
  simp only [Array.getElem_map, Array.getElem_zip]
  exact hf _ _ (ha _ (by simp)) (hb _ (by simp))

theorem wf_union {a b} (ha : BitsWF I B D a) (hb : BitsWF I B D b)
    : BitsWF I B D (SSet.union a b D) :=
  wf_zipBits ha hb fun _ _ => wf_two_or

theorem wf_inter {a b} (ha : BitsWF I B D a) (hb : BitsWF I B D b)
    : BitsWF I B D (SSet.inter a b D) :=
  wf_zipBits ha hb fun _ _ => wf_two_and

theorem wf_diff {a b} (ha : BitsWF I B D a) (hb : BitsWF I B D b)
    : BitsWF I B D (SSet.diff a b D) :=
  wf_zipBits ha hb fun _ _ hx hy => wf_two_and hx (wf_not hy)

theorem wf_subset {a b} (ha : BitsWF I B D a) (hb : BitsWF I B D b)
    : TmWF I B D (SSet.subset a b D) .bool :=
  wf_andL
    (fun t ht =>
      wf_zipBits (f := fun (x,y) => impliesT x y) ha hb (fun _ _ => wf_implies) t
        (Array.mem_toList_iff.mp ht))

theorem wf_eqS {a b} (ha : BitsWF I B D a) (hb : BitsWF I B D b)
    : TmWF I B D (SSet.eqS a b D) .bool :=
  wf_andL
    (fun t ht =>
      wf_zipBits (f := fun (x,y) => eqT x y) ha hb (fun _ _ => wf_eq (.inr rfl)) t
        (Array.mem_toList_iff.mp ht))

theorem wf_nonempty {a} (ha : BitsWF I B D a) : TmWF I B D (SSet.nonempty a D) .bool :=
  wf_orL (by simpa using ha)

private theorem zipAt {α β γ : Type} [Inhabited γ] {a : Array α} {b : Array β}
    (f : α × β → γ) {i : Nat} (ha : i < a.size) (hb : i < b.size)
    : ((a.zip b).map f)[i]! = f (a[i], b[i]) := by
  rw [getElem!_pos _ _ (by simp [Nat.lt_min, ha, hb])]; simp

theorem decode_union {a b : SSet} (hw : a.size = b.size)
    : decodeSet σ e (SSet.union a b d) = decodeSet σ e a ∪ decodeSet σ e b := by
  ext i; by_cases ha : i < a.size
  · have hb : i < b.size := hw ▸ ha
    simp [SSet.union, hw, hb, getElem!_pos]
  · simp [SSet.union, hw, hw ▸ ha]

theorem decode_inter {a b : SSet} (hw : a.size = b.size)
    : decodeSet σ e (SSet.inter a b d) = decodeSet σ e a ∩ decodeSet σ e b := by
  ext i; by_cases ha : i < a.size
  · have hb : i < b.size := hw ▸ ha
    simp [SSet.inter, hw, hb, getElem!_pos]
  · simp [SSet.inter, hw, hw ▸ ha]

theorem decode_diff {a b : SSet} (hw : a.size = b.size)
    (bools : ∀ t ∈ b, (t.eval σ e).hasSort .bool)
    : decodeSet σ e (SSet.diff a b d) = decodeSet σ e a \ decodeSet σ e b := by
  ext i; by_cases ha : i < a.size
  · have hb : i < b.size := hw ▸ ha
    simp [SSet.diff, hw, hb, getElem!_pos]
    intro _; exact bool_neg_of_hasSort (bools b[i] (by simp))
  · simp [SSet.diff, hw, hw ▸ ha]

theorem decode_nonempty (a : SSet)
    : ((SSet.nonempty a d).eval σ e).b = decide (decodeSet σ e a).Nonempty := by
  apply Bool.eq_iff_iff.mpr
  simp only [SSet.nonempty, eval_or, List.any_eq_true, decide_eq_true_eq, CCF.Finset.Nonempty, mem_decodeSet]
  constructor
  · rintro ⟨t, h, ht⟩; obtain ⟨i, hi, rfl⟩ := Array.getElem_of_mem (by simpa using h : t ∈ a)
    exact ⟨i, hi, by simpa [getElem!_pos, hi] using ht⟩
  · rintro ⟨i,hi,h⟩; exact ⟨a[i], by simp, by simpa [getElem!_pos, hi] using h⟩

/-! ## Offset lists: row access, conditional push, and concatenation -/

theorem ListWF.array {ss l} (h : ListWF I B D ss l) {i : Nat} (hi : i < ss.size)
    : TmWF I B D l.arrs[i]! (.arr ss[i]!) := by
  simpa [getElem!_pos, hi] using h.arrays.field i (by simpa using hi)

theorem ListWF.width {ss l} (h : ListWF I B D ss l) : l.arrs.size = ss.size := by
  simpa using h.arrays.width

@[simp]
theorem eval_get (l : SList) (k : Tm)
    : evalFields σ e (l.get k d) = rowAt σ e l (num σ e k) := by
  simp [SList.get, evalFields, rowAt, Array.map_map, Function.comp_def, num]

theorem wf_getF {ss l i} (h : ListWF I B D ss l) (hi : TmWF I B D i .int) {f}
    (hf : f < ss.size)
    : TmWF I B D (l.getF i f D) ss[f]! :=
  wf_select (h.array hf) (wf_add h.off hi)

theorem wf_get {ss l i} (h : ListWF I B D ss l) (hi : TmWF I B D i .int)
    : FieldsWF I B D ss (l.get i D) := by
  simp only [SList.get, reader_bind, reader_arrayMap]
  refine ⟨by simpa using h.width, ?_⟩
  intro j hj
  have hw : j < l.arrs.size := h.width ▸ hj
  simpa [getElem!_pos, hw] using wf_select (h.array hj) (wf_add h.off hi)

theorem wf_take {ss l k} (h : ListWF I B D ss l) (hk : TmWF I B D k .int)
    : ListWF I B D ss (l.take k D) :=
  ⟨h.off, wf_min hk h.len, h.arrays⟩

theorem wf_drop {ss l k} (h : ListWF I B D ss l) (hk : TmWF I B D k .int)
    : ListWF I B D ss (l.drop k D) :=
  ⟨wf_add h.off (wf_min hk h.len), wf_sub h.len (wf_min hk h.len), h.arrays⟩

theorem wf_isEmpty {ss l} (h : ListWF I B D ss l) : TmWF I B D (l.isEmpty D) .bool :=
  wf_eqK h.len 0

@[simp]
theorem eval_isEmpty (l : SList) (xs : List Value) {f} (h : Represents σ e l f xs)
    (hl : (l.len.eval σ e).hasSort .int)
    : (l.isEmpty d).eval σ e = .bool xs.isEmpty := by
  have hn := h.1
  cases hh : l.len.eval σ e <;> simp [hh, Value.hasSort] at hl
  simp [num, hh] at hn
  simp [SList.isEmpty, hh, Value.eqScalar, hn]; cases xs <;> simp <;> omega

private theorem push_width (l : SList) (c : Tm) (r : Array Tm)
    : (l.pushIf c r d).arrs.size = min l.arrs.size r.size := by simp [SList.pushIf]

@[simp]
theorem push_len (l : SList) (c : Tm) (r : Array Tm)
    : num σ e (l.pushIf c r d).len
      = num σ e l.len + (if (c.eval σ e).b then 1 else 0) := by
  change ((addT l.len (boolInt c d) d).eval σ e).i = _; simp

theorem push_cell (l : SList) (c : Tm) (r : Array Tm) {f : Nat} (ha : f < l.arrs.size)
    (hr : f < r.size) (i : Int)
    : cell σ e (l.pushIf c r d) f i
      = if i = num σ e l.len then r[f]!.eval σ e else cell σ e l f i := by
  simp only [cell, SList.pushIf, reader_bind, reader_arrayMap, pure_apply, zipAt _ ha hr]
  simp [num, getElem!_pos, ha, hr]

theorem pushIf_represents {l f xs} (h : Represents σ e l f xs) (c : Tm) (r : Array Tm)
    (ha : f < l.arrs.size) (hr : f < r.size)
    : Represents σ e (l.pushIf c r d) f
        (if (c.eval σ e).b then xs ++ [r[f]!.eval σ e] else xs) := by
  obtain ⟨hl, hc⟩ := h
  cases hb : (c.eval σ e).b <;> simp only [Bool.false_eq_true, ite_false, ite_true]
  all_goals refine ⟨by simp [push_len, hb, hl], fun i hi => ?_⟩; rw [push_cell σ e d _ _ _ ha hr, hl]
  · simp [show (i : Int) ≠ xs.length by omega, hc i hi]
  · by_cases hi' : i < xs.length
    · simp [show (i : Int) ≠ xs.length by omega, List.getElem_append_left hi', hc i hi']
    · have eq : i = xs.length := by simp at hi; omega
      subst i; simp

theorem wf_pushIf {ss l c r} (h : ListWF I B D ss l) (hc : TmWF I B D c .bool)
    (hr : FieldsWF I B D ss r)
    : ListWF I B D ss (l.pushIf c r D) := by
  refine ⟨h.off, wf_add h.len (wf_boolInt hc), ⟨?_, ?_⟩⟩
  · simp [push_width, h.width, hr.width]
  · intro j hj
    have hi : j < ss.size := by simpa using hj
    have ha : j < l.arrs.size := h.width ▸ hi
    have hv : j < r.size := hr.width ▸ hi
    simp only [SList.pushIf, reader_arrayMap, reader_bind, pure_apply, zipAt _ ha hv]
    simpa [getElem!_pos, ha, hv, hi] using wf_store (h.array hi) (wf_add h.off h.len) (hr.field j hi)

theorem wf_push {ss l r} (h : ListWF I B D ss l) (hr : FieldsWF I B D ss r)
    : ListWF I B D ss (l.push r D) :=
  wf_pushIf h .bool hr

private def spliceColumn (a b : SList) (xy : Tm × Tm) : GM Tm :=
  fun d =>
    let stop := addT a.off a.len d
    lam xy.1.sort.elem
      (fun k => do
        iteT (← lt k stop) (← select xy.1 k)
          (← select xy.2 (← addT (← subT k stop) b.off)))
      d

private def splice (a b : SList) (d : Nat) : SList :=
  ⟨(a.arrs.zip b.arrs).map (fun xy => spliceColumn a b xy d), a.off, addT a.len b.len d⟩

private def snocAt (b : SList) (d : Nat) (cur : SList) (i : Nat) :=
  cur.push (b.get (.int i) d) d

private def appendSmall (a b : SList) (m d : Nat) := (List.range m).foldl (snocAt b d) a

@[simp]
theorem reader_foldlM {α β : Type} (xs : List α) (init : β) (f : β → α → GM β)
    : xs.foldlM f init d = xs.foldl (fun cur i => f cur i d) init := by
  induction xs generalizing init with
  | nil => rfl
  | cons i xs ih => simp [List.foldlM_cons, ih]

private theorem reader_range {β : Type} (n : Nat) (init : β) (f : Nat → β → GM β)
    : (forIn [:n] init (fun i cur => do return .yield (← f i cur)) : GM β) d
      = (List.range n).foldl (fun cur i => f i cur d) init := by
  simp [Std.Legacy.Range.forIn_eq_forIn_range', Std.Legacy.Range.size, ← List.range_eq_range']

private theorem append_cases (a b : SList)
    : a.append b d
      = match b.len with
        | .int 0 => a
        | .int m => if 0 < m && m ≤ 8 then appendSmall a b m.toNat d else splice a b d
        | _ => splice a b d := by
  have small (m : Nat) : (forIn [:m] a (fun (i : Nat) cur => do return .yield (← cur.push (← b.get (.int i)))) : GM SList) d = appendSmall a b m d :=
    reader_range d m a (fun i cur => do cur.push (← b.get (.int i)))
  cases ht : b.len with
  | int m =>
      cases m with
      | ofNat m =>
          cases m with
          | zero => simp [SList.append, ht]
          | succ k =>
              simp only [SList.append, ht]
              split
              · exact small _
              · simp [splice, spliceColumn, srtOf, ht]
      | negSucc m => simp [SList.append, ht, splice, spliceColumn, srtOf]
  | bool | ref | app => simp [SList.append, ht, splice, spliceColumn, srtOf]

private theorem wf_small {ss a b} (ha : ListWF I B D ss a) (hb : ListWF I B D ss b)
    (m : Nat)
    : ListWF I B D ss (appendSmall a b m D) := by
  induction m with
  | zero => exact ha
  | succ k ih =>
      simpa [appendSmall, List.range_succ, snocAt] using wf_push ih (wf_get (i := .int k) hb .int)

private theorem wf_spliceColumn {ss a b x y s} (ha : ListWF I B D ss a)
    (hb : ListWF I B D ss b) (hx : TmWF I B D x (.arr s)) (hy : TmWF I B D y (.arr s))
    : TmWF I B D (spliceColumn a b (x,y) D) (.arr s) := by
  simp only [spliceColumn, hx.sort_eq, Srt.elem]
  apply wf_lam
  have stop := (wf_add ha.off ha.len).underBinder .int
  have k := wf_fresh (b := B) (inputs := I) (depth := D) .int
  exact wf_ite (wf_lt k stop) (wf_select (hx.underBinder _) k)
    (wf_select (hy.underBinder _) (wf_add (wf_sub k stop) (hb.off.underBinder _)))

private theorem wf_splice {ss a b} (ha : ListWF I B D ss a) (hb : ListWF I B D ss b)
    : ListWF I B D ss (splice a b D) := by
  refine ⟨ha.off, wf_add ha.len hb.len, ⟨by simp [splice, ha.width, hb.width], ?_⟩⟩
  intro j hj
  have hi : j < ss.size := by simpa using hj
  have ja : j < a.arrs.size := ha.width ▸ hi
  have jb : j < b.arrs.size := hb.width ▸ hi
  simp only [splice, zipAt _ ja jb]
  simpa [getElem!_pos, hi, ja, jb] using wf_spliceColumn ha hb (ha.array hi) (hb.array hi)

theorem wf_append {ss a b} (ha : ListWF I B D ss a) (hb : ListWF I B D ss b)
    : ListWF I B D ss (a.append b D) := by
  rw [append_cases]
  split
  · exact ha
  · split <;> first | exact wf_small ha hb _ | exact wf_splice ha hb
  · exact wf_splice ha hb

private theorem splice_cell {ss a b f} (ha : ListWF I B D ss a) (hb : ListWF I B D ss b)
    (hf : f < ss.size) (i : Int)
    : cell σ e (splice a b D) f i
      = if i < num σ e a.len then
          cell σ e a f i
        else
          cell σ e b f (i - num σ e a.len) := by
  have ja : f < a.arrs.size := ha.width ▸ hf
  have jb : f < b.arrs.size := hb.width ▸ hf
  simp only [cell, splice, zipAt _ ja jb, spliceColumn, eval_lam, reader_bind, eval_ite, eval_lt, eval_select,
    eval_add, eval_sub, eval_boundVar, assign_here, int_i]
  have xa := ha.array hf
  have yb := hb.array hf
  rw [getElem!_pos a.arrs f ja] at xa
  rw [getElem!_pos b.arrs f jb] at yb
  simp only [eval_assign_unused σ e ha.off (Nat.le_refl D), eval_assign_unused σ e ha.len (Nat.le_refl D),
    eval_assign_unused σ e xa (Nat.le_refl D), eval_assign_unused σ e yb (Nat.le_refl D),
    eval_assign_unused σ e hb.off (Nat.le_refl D), Value.b, num, getElem!_pos a.arrs f ja, getElem!_pos b.arrs f jb, decide_eq_true_eq]
  split <;> split <;> first | rfl | omega | congr 1 <;> omega

private theorem splice_represents {ss a b f xs ys} (ha : ListWF I B D ss a)
    (hb : ListWF I B D ss b) (hf : f < ss.size) (hx : Represents σ e a f xs)
    (hy : Represents σ e b f ys)
    : Represents σ e (splice a b D) f (xs ++ ys) := by
  refine ⟨?_, fun i hi => ?_⟩
  · change ((addT a.len b.len D).eval σ e).i = _
    rw [eval_add]; change num σ e a.len + num σ e b.len = _; simp [hx.1, hy.1]
  · rw [splice_cell σ e ha hb hf, hx.1]
    by_cases h : i < xs.length
    · simp [h, hx.2 i h, List.getElem_append_left h]
    · have h' : xs.length ≤ i := by omega
      have hyi : i - xs.length < ys.length := by simp at hi; omega
      simp [h, List.getElem_append_right h', ← Int.ofNat_sub h', hy.2 _ hyi]

private theorem small_represents {ss a b f xs ys} (ha : ListWF I B D ss a)
    (hb : ListWF I B D ss b) (hf : f < ss.size) (hx : Represents σ e a f xs)
    (hy : Represents σ e b f ys) (m : Nat) (hm : m ≤ ys.length)
    : Represents σ e (appendSmall a b m D) f (xs ++ ys.take m) := by
  induction m with
  | zero => simpa [appendSmall] using hx
  | succ m ih =>
      have hm' : m < ys.length := by omega
      have wa := wf_small ha hb m
      have wr := wf_get (i := .int m) hb .int
      have ja : f < (appendSmall a b m D).arrs.size := wa.width ▸ hf
      have jr : f < (b.get (.int m) D).size := wr.width ▸ hf
      have jb : f < b.arrs.size := hb.width ▸ hf
      let r : Array Tm := b.get (.int m) D
      have cellEq : r[f]!.eval σ e = ys[m] := by
        simpa [r, SList.get, cell, getElem!_pos, jb, num] using hy.2 m hm'
      have hp := pushIf_represents σ e D (ih (by omega)) (.bool true) r ja jr
      rw [List.take_succ_eq_append_getElem hm', ← List.append_assoc]
      change Represents σ e ((List.range (m+1)).foldl (snocAt b D) a) f _
      rw [List.range_succ, List.foldl_append]
      change Represents σ e ((appendSmall a b m D).pushIf (.bool true) r D) f _
      simpa only [eval_bool, Value.b, ite_true, cellEq] using hp

theorem append_represents {ss a b f xs ys} (ha : ListWF I B D ss a)
    (hb : ListWF I B D ss b) (hf : f < ss.size) (hx : Represents σ e a f xs)
    (hy : Represents σ e b f ys)
    : Represents σ e (a.append b D) f (xs ++ ys) := by
  rw [append_cases]; split
  · rename_i h; have hl := hy.1
    have hn : ys.length = 0 := by simp [num, h] at hl; omega
    simpa [List.length_eq_zero_iff.mp hn] using hx
  · rename_i m nz h; split
    · have hm : m = ys.length := by simpa [num, h] using hy.1
      subst m; simpa using small_represents σ e ha hb hf hx hy ys.length (Nat.le_refl _)
    · exact splice_represents σ e ha hb hf hx hy
  · exact splice_represents σ e ha hb hf hx hy

/-! Merge agrees on the entire backing representation, not just its visible prefix. -/

def listValues (l : SList) : Array Value × Value × Value :=
  (evalFields σ e l.arrs, l.off.eval σ e, l.len.eval σ e)

private theorem decodeLog_congr {a b : SList} (h : listValues σ e a = listValues σ e b)
    (n : Nat)
    : decodeLog σ e n a = decodeLog σ e n b := by
  obtain ⟨arrays, off, len⟩ := (by simpa [listValues] using h :
    evalFields σ e a.arrs = evalFields σ e b.arrs ∧ a.off.eval σ e = b.off.eval σ e ∧ a.len.eval σ e = b.len.eval σ e)
  simp only [decodeLog, num, rowAt, arrays, off, len]

theorem eval_mergeList (c : Tm) (a b : SList) (hw : a.arrs.size = b.arrs.size)
    : listValues σ e (Merge.merge c a b d)
      = if (c.eval σ e).b then listValues σ e a else listValues σ e b := by
  change (evalFields σ e (Merge.merge c a.arrs b.arrs d), (iteT c a.off b.off d).eval σ e, (iteT c a.len b.len d).eval σ e) = _
  rw [eval_mergeArray σ e d _ _ _ hw]; cases h : (c.eval σ e).b <;> simp [h, listValues]

theorem decode_mergeLog (n : Nat) (c : Tm) (a b : SList) (hw : a.arrs.size = b.arrs.size)
    : decodeLog σ e n (Merge.merge c a b d)
      = if (c.eval σ e).b then decodeLog σ e n a else decodeLog σ e n b := by
  have h := eval_mergeList σ e d c a b hw
  split at h <;> simp_all only [ite_true, ite_false, Bool.false_eq_true] <;> exact decodeLog_congr σ e h n

theorem wf_mergeList {ss a b c} (hc : TmWF I B D c .bool) (ha : ListWF I B D ss a)
    (hb : ListWF I B D ss b)
    : ListWF I B D ss (Merge.merge c a b D) :=
  ⟨wf_ite hc ha.off hb.off, wf_ite hc ha.len hb.len, wf_mergeArray hc ha.arrays hb.arrays⟩

@[simp]
theorem evalFields_getBang (ts : Array Tm) (i : Nat)
    : (evalFields σ e ts)[i]! = ts[i]!.eval σ e := by
  by_cases h : i < ts.size
  · simp [evalFields, getElem!_pos, h]
  · simp [evalFields, getElem!_neg, h]; rfl

private theorem set_of_fields (s : SSet)
    : decodeSet σ e s
      = decodeBits (evalFields σ e s).size (fun i => (evalFields σ e s)[i]!.b) := by
  simp [decodeSet, evalFields_getBang, show (evalFields σ e s).size = s.size by simp [evalFields]]

theorem decode_mergeSet (c : Tm) (a b : SSet) (hw : a.size = b.size)
    : decodeSet σ e (Merge.merge c a b d)
      = if (c.eval σ e).b then decodeSet σ e a else decodeSet σ e b := by
  simp only [set_of_fields, eval_mergeArray σ e d c a b hw]; split <;> rfl

structure NodeWidths (a b : SNode) : Prop where
  log : a.log.arrs.size = b.log.arrs.size
  sent : a.sent.size = b.sent.size
  mi : a.mi.size = b.mi.size
  votes : a.votes.size = b.votes.size
  pv : a.pv.size = b.pv.size

private theorem mergeNode_fields (c : Tm) (a b : SNode)
    : Merge.merge c a b d
      = {
        role := iteT c a.role b.role d,
        ct := iteT c a.ct b.ct d,
        log := Merge.merge c a.log b.log d,
        ci := iteT c a.ci b.ci d,
        sent := Merge.merge c a.sent b.sent d,
        mi := Merge.merge c a.mi b.mi d,
        nf := iteT c a.nf b.nf d,
        vf := iteT c a.vf b.vf d,
        pk := iteT c a.pk b.pk d,
        votes := Merge.merge c a.votes b.votes d,
        pv := Merge.merge c a.pv b.pv d,
        rci := iteT c a.rci b.rci d
      } :=
  rfl

theorem decode_mergeNode (n : Nat) (c : Tm) (a b : SNode) (w : NodeWidths a b)
    : decodeNode σ e n (Merge.merge c a b d)
      = if (c.eval σ e).b then decodeNode σ e n a else decodeNode σ e n b := by
  cases h : (c.eval σ e).b <;> simp only [mergeNode_fields, decodeNode, num, eval_ite, decode_mergeLog σ e d n c _ _ w.log,
    eval_mergeArray σ e d c _ _ w.sent, eval_mergeArray σ e d c _ _ w.mi, decode_mergeSet σ e d c _ _ w.votes,
    decode_mergeSet σ e d c _ _ w.pv, h, Bool.false_eq_true, ite_false, ite_true]

structure NodeWF (I B : SortEnv) (D n : Nat) (s : SNode) : Prop where
  log : ListWF I B D (Ctx.entrySrts ⟨n⟩) s.log
  ints : ∀ t ∈ [s.role, s.ct, s.ci, s.vf, s.rci], TmWF I B D t .int
  flags : ∀ t ∈ [s.nf, s.pk], TmWF I B D t .bool
  peers : ∀ ts ∈ [s.sent, s.mi], FieldsWF I B D (Array.replicate n .int) ts
  votes : ∀ ts ∈ [s.votes, s.pv], FieldsWF I B D (Array.replicate n .bool) ts

theorem wf_mergeNode {c a b n} (hc : TmWF I B D c .bool) (ha : NodeWF I B D n a)
    (hb : NodeWF I B D n b)
    : NodeWF I B D n (Merge.merge c a b D) := by
  rw [mergeNode_fields]
  constructor
  · exact wf_mergeList hc ha.log hb.log
  all_goals intro t ht; simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
  case ints =>
    rcases ht with rfl | rfl | rfl | rfl | rfl <;> exact wf_ite hc (ha.ints _ (by simp)) (hb.ints _ (by simp))
  case flags =>
    rcases ht with rfl | rfl <;> exact wf_ite hc (ha.flags _ (by simp)) (hb.flags _ (by simp))
  case peers =>
    rcases ht with rfl | rfl <;> exact wf_mergeArray hc (ha.peers _ (by simp)) (hb.peers _ (by simp))
  case votes =>
    rcases ht with rfl | rfl <;> exact wf_mergeArray hc (ha.votes _ (by simp)) (hb.votes _ (by simp))

private theorem msgEntries_fields (m : SMsg)
    : listValues σ e (msgEntries m)
      = (
        (evalFields σ e m).extract M_ENTS m.size,
        (evalFields σ e m)[M_ENT_OFF]!,
        (evalFields σ e m)[M_ENT_LEN]!
      ) := by
  simp only [listValues, msgEntries, evalFields_getBang]; simp [evalFields, Array.map_extract]

private theorem decodeMessage_congr {m m' : SMsg}
    (h : evalFields σ e m = evalFields σ e m') (n : Nat)
    : decodeMessage σ e n m = decodeMessage σ e n m' := by
  have hw : m.size = m'.size := by simpa [evalFields] using congrArg Array.size h
  have hr (j : Nat) : m[j]!.eval σ e = m'[j]!.eval σ e := by rw [← evalFields_getBang, ← evalFields_getBang, h]
  have he := decodeLog_congr σ e (a := msgEntries m) (b := msgEntries m') (by rw [msgEntries_fields, msgEntries_fields, h, hw]) n
  simp only [decodeMessage, num, hr, he]

theorem decode_mergeMessage (n : Nat) (c : Tm) (a b : SMsg) (hw : a.size = b.size)
    : decodeMessage σ e n (Merge.merge c a b d)
      = if (c.eval σ e).b then decodeMessage σ e n a else decodeMessage σ e n b := by
  have h := eval_mergeArray σ e d c a b hw
  split at h <;> simp_all only [ite_true, ite_false, Bool.false_eq_true] <;> exact decodeMessage_congr σ e h n

theorem wf_mergeMessage {c a b n limit} (hc : TmWF I B D c .bool)
    (ha : MsgEnc I B D σ e n limit a) (hb : MsgEnc I B D σ e n limit b)
    : FieldsWF I B D (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr)
        (Merge.merge c a b D) :=
  wf_mergeArray hc ha.wf hb.wf

private theorem all_zip {a b : Array Tm} (g : Tm × Tm → GM Tm) (hw : a.size = b.size)
    : (((a.zip b).mapM g d).toList.all fun t => (t.eval σ e).b) = true
      ↔ ∀ i (ha : i < a.size), ((g (a[i], b[i]'(hw ▸ ha)) d).eval σ e).b := by
  rw [reader_arrayMap, List.all_eq_true]
  constructor
  · intro h i hi
    have hb : i < b.size := hw ▸ hi
    have hz : i < (a.zip b).size := by simp [Nat.lt_min, hi, hb]
    exact h _ (by simp only [Array.mem_toList_iff, Array.mem_map]; exact ⟨(a.zip b)[i], Array.getElem_mem .., by simp⟩)
  · intro h t ht
    obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem (Array.mem_toList_iff.mp ht)
    simp only [Array.getElem_map, Array.getElem_zip]; apply h

theorem decode_subset {a b : SSet} (hw : a.size = b.size)
    (bools : ∀ t ∈ a, (t.eval σ e).hasSort .bool)
    : ((SSet.subset a b d).eval σ e).b = decide (decodeSet σ e a ⊆ decodeSet σ e b) := by
  apply Bool.eq_iff_iff.mpr
  simp only [SSet.subset, reader_bind, eval_and, all_zip σ e d _ hw, decide_eq_true_eq, CCF.Finset.subset_iff]
  constructor
  · intro h i hi
    obtain ⟨ha,bit⟩ := (mem_decodeSet σ e).mp hi
    have hb := hw ▸ ha
    have flag : (a[i].eval σ e).b = true := by simpa [getElem!_pos, ha] using bit
    apply (mem_decodeSet σ e).mpr; refine ⟨hb, ?_⟩
    simpa [getElem!_pos, hb, bool_neg_of_hasSort (bools a[i] (Array.getElem_mem ..)), flag] using h i ha
  · intro h i hi
    rw [eval_implies, bool_neg_of_hasSort (bools _ (Array.getElem_mem ..))]
    cases ha : (a[i].eval σ e).b <;> simp
    have mem : i ∈ decodeSet σ e a := (mem_decodeSet σ e).mpr ⟨hi, by simp [getElem!_pos, hi, ha]⟩
    simpa [getElem!_pos, hw ▸ hi] using ((mem_decodeSet σ e).mp (h mem)).2

private theorem eqScalar_bool {x y : Value} (hx : x.hasSort .bool) (hy : y.hasSort .bool)
    : x.eqScalar y = (x.b == y.b) := by
  cases x <;> cases y <;> first | rfl | contradiction

theorem decode_eqS {a b : SSet} (hw : a.size = b.size)
    (ba : ∀ t ∈ a, (t.eval σ e).hasSort .bool) (bb : ∀ t ∈ b, (t.eval σ e).hasSort .bool)
    : ((SSet.eqS a b d).eval σ e).b = decide (decodeSet σ e a = decodeSet σ e b) := by
  apply Bool.eq_iff_iff.mpr
  simp only [SSet.eqS, reader_bind, eval_and, all_zip σ e d _ hw, decide_eq_true_eq]
  have bit (i : Nat) (hi : i < a.size) := eqScalar_bool (ba a[i] (by simp)) (bb (b[i]'(hw ▸ hi)) (by simp))
  have proj (p : Bool) : (Value.bool p).b = p := rfl
  simp only [eval_eq, proj, bit, beq_iff_eq]
  constructor
  · intro h; ext i; by_cases ha : i < a.size
    · have hb := hw ▸ ha; simp [ha, hb, getElem!_pos, h i ha]
    · simp [hw, hw ▸ ha]
  · intro he i hi; apply Bool.eq_iff_iff.mpr
    have hm : i ∈ decodeSet σ e a ↔ i ∈ decodeSet σ e b := by rw [he]
    simpa [getElem!_pos, hi, hw ▸ hi] using hm

theorem decode_card (s : SSet) : ((countT s d).eval σ e).i = (decodeSet σ e s).card := by
  rw [eval_count]; congr 1
  rw [decodeSet, decodeBits, CCF.Finset.card_ofList_of_nodup (List.Pairwise.filter _ List.nodup_range), ← List.countP_eq_length_filter]
  have h : (List.range s.size).map (fun i => s[i]!) = s.toList := by
    apply List.ext_getElem <;> simp; exact fun i h _ => getElem!_pos s i h
  rw [← h, List.countP_map]; rfl

/-! Tabulating symbolic fields uses the reader depth unchanged at every iteration. -/

private theorem collect_range {α : Type} (n : Nat) (f : Nat → GM α)
    (step : (i : Nat) → i ∈ [:n] → Array α → GM (ForInStep (Array α)))
    (eq : ∀ i h acc, step i h acc d = .yield (acc.push (f i d)))
    : (forIn' [:n] #[] step : GM (Array α)) d
      = ((List.range n).map (fun i => f i d)).toArray := by
  let simple (i : Nat) (acc : Array α) : GM (ForInStep (Array α)) := do return .yield (acc.push (← f i))
  rw [Std.Legacy.Range.forIn'_eq_forIn'_range']
  have eraseProof {xs : List Nat} (g : (i : Nat) → i ∈ xs → Array α → GM (ForInStep (Array α)))
      (hg : ∀ i h acc, g i h acc d = simple i acc d) (init : Array α) :
      forIn' xs init g d = forIn xs init simple d := by
    induction xs generalizing init with
    | nil => rfl
    | cons i xs ih =>
        simp only [List.forIn'_cons, List.forIn_cons, reader_bind, hg, simple, pure_apply]
        apply ih; exact fun _ _ _ => hg ..
  rw [eraseProof _ (fun i h acc => eq i _ acc)]
  simp [simple, Std.Legacy.Range.size, ← List.range_eq_range']
  change List.foldl (fun (acc : Array α) i => acc.push (f i d)) #[] (List.range n) = _
  simpa only [Array.empty_append]
    using (List.foldl_push_eq_append (β := α) (l := List.range n) (xs := #[])
            (f := fun i => f i d))

private theorem filter_fields (s : SSet) (p : Nat → GM Tm)
    : SSet.filter s p d
      = ((List.range s.size).map (fun i => andL [s[i]!, p i d] d)).toArray := by
  unfold SSet.filter
  simp only [reader_bind, pure_apply]
  apply collect_range d _ (fun i => do andL [s[i]!, ← p i])
  intro i h acc; simp [getElem!_pos, h.upper]

theorem decode_filter (s : SSet) (p : Nat → GM Tm)
    : decodeSet σ e (SSet.filter s p d)
      = (decodeSet σ e s).filter (fun i => (p i d |>.eval σ e).b = true) := by
  ext i; rw [filter_fields]; by_cases hi : i < s.size <;> simp [hi, getElem!_pos]

theorem wf_filter {s p} (hs : BitsWF I B D s)
    (hp : ∀ i < s.size, TmWF I B D (p i D) .bool)
    : BitsWF I B D (SSet.filter s p D) := by
  rw [filter_fields]; intro x hx
  simp at hx; obtain ⟨i,hi,rfl⟩ := hx
  exact wf_two_and (hs _ (by simp [getElem!_pos, hi])) (hp i hi)

/-- Lookups select the indexed field in range, or the last field for an unmatched index. -/
private theorem pick_loop (values : Array Tm) (x init : Tm) (ids : List Nat)
    : (forIn ids init
          (fun (i : Nat) acc => do return .yield (← iteT (← eqK x i) values[i]! acc))
        : GM Tm)
        d
      = ids.foldl (fun acc (i : Nat) => iteT (eqK x i d) values[i]! acc d) init := by
  induction ids generalizing init with
  | nil => rfl
  | cons i ids ih =>
      simp only [List.forIn_cons, reader_bind, pure_apply, List.foldl_cons]; exact ih _

private theorem pick_normal (values : Array Tm) (x : Tm)
    : pick values x d
      = match values.back? with
        | none => .int 0
        | some last =>
            (List.range (values.size - 1)).foldr
              (fun (i : Nat) acc => iteT (eqK x i d) values[i]! acc d) last := by
  unfold pick; cases h : values.back? <;> simp only [reader_bind, pure_apply]; rw [pick_loop, List.foldl_reverse]

theorem eval_pick (values : Array Tm) (x : Tm) (j : Nat) (hj : j < values.size)
    (hx : x.eval σ e = .int j)
    : (pick values x d).eval σ e = values[j]!.eval σ e := by
  rw [pick_normal, Array.back?_eq_getElem?]; simp [getElem?_pos, show values.size - 1 < values.size by omega]
  have fold (is : List Nat) (fallback : Tm) :
      (is.foldr (fun (i : Nat) acc => iteT (eqK x i d) values[i]! acc d) fallback).eval σ e =
        if j ∈ is then values[j]!.eval σ e else fallback.eval σ e := by
    induction is with
    | nil => simp
    | cons i is ih => by_cases h : j = i <;> simp_all [Value.eqScalar, Value.b] <;> omega
  rw [fold]; by_cases h : j < values.size-1
  · simp [h]
  · have eq : j = values.size-1 := by omega
    simp [eq, getElem!_pos, show values.size-1 < values.size by omega]

/-- `pick` is homogeneous at any sort for a nonempty vector; the empty fallback is integer zero. -/
theorem wf_pick_sorted {values : Array Tm} {x s} (hx : TmWF I B D x .int)
    (ht : ∀ t ∈ values, TmWF I B D t s) (empty : values.back? = none → s = .int)
    : TmWF I B D (pick values x D) s := by
  rw [pick_normal]; split
  · rename_i h; rw [empty h]; exact .int
  · rename_i last h
    have hl := ht last (Array.mem_of_getElem? (by simpa only [Array.back?_eq_getElem?] using h))
    have loop (is : List Nat) (bound : ∀ i ∈ is, i < values.size) :
        TmWF I B D (is.foldr (fun (i : Nat) acc => iteT (eqK x i D) values[i]! acc D) last) s := by
      induction is with
      | nil => exact hl
      | cons i is ih =>
          have hi := bound i (by simp)
          exact wf_ite (wf_eqK hx _) (ht _ (by simp [getElem!_pos, hi])) (ih (by grind))
    exact loop _ (fun i hi => by have := List.mem_range.mp hi; omega)

theorem wf_pick {values : Array Tm} {x} (hx : TmWF I B D x .int)
    (ht : ∀ t ∈ values, TmWF I B D t .int)
    : TmWF I B D (pick values x D) .int :=
  wf_pick_sorted hx ht (fun _ => rfl)

/-! ## Higher-order list operations

The callback sees a symbolic row. Its correctness obligation is pointwise, at the index
and in the actual extended lexical environment in which the fold evaluates it. -/

def atBound (body : Tm → GM Tm) (i : Int) : Value :=
  (body (boundVar d .int) (d + 1)).eval σ (assign e d (.int i))

def slots (lo : Int) (count : Nat) :=
  (List.range count).map (fun i : Nat => lo + (i : Int))

@[simp]
theorem eval_listAny (l : SList) (p : Array Tm → GM Tm)
    : ((l.any p d).eval σ e).b
      = (slots 0 (num σ e l.len).toNat).any
          (fun i => (atBound σ e d (fun k => do p (← l.get k)) i).b) := by
  simp [SList.any, slots, num, Value.b, atBound, Int.add_assoc]

@[simp]
theorem eval_listAll (l : SList) (p : Array Tm → GM Tm)
    : ((l.all p d).eval σ e).b
      = (slots (num σ e l.off) (num σ e l.len).toNat).all
          (fun i =>
            (atBound σ e d (fun k => do p (← l.arrs.mapM (select · k))) i).b) := by
  simp only [SList.all, reader_bind, eval_foldAll]
  change ((List.range _).map _).all _ = _
  simp only [eval_addK, eval_add]; simp [slots, num, atBound, Int.add_assoc]; congr 3 <;> omega

@[simp]
theorem eval_findIdx (l : SList) (base : Int) (p : Array Tm → Tm → GM Tm)
    : optionValue σ e (l.findIdx? base p d)
      = ((slots 0 (num σ e l.len).toNat).find?
          (fun i => (atBound σ e d (fun k => do p (← l.get k) (← addK k base)) i).b)).map
          (fun i => .int (i + base)) := by
  let cond (k : Tm) : GM Tm := do p (← l.get k) (← addK k base)
  let pred (i : Int) := (atBound σ e d cond i).b
  have val (i : Int) : atBound σ e d (fun k => addK k base) i = .int (i+base) := by
    by_cases h : base = 0
    · simp [atBound, h, addK]
    · simp [atBound, addK, h, boundVar, Tm.make, mk, Tm.eval, interpret, Args.eval, assign, Value.i]
  let hi := addK l.len (-1) d
  change (if ((foldAny (.int 0) hi cond d).eval σ e).b then some ((foldFirst (.int 0) hi cond (fun i => addK i base) (.int 0) d).eval σ e) else none) = _
  rw [eval_foldAny, eval_foldFirst, eval_foldWith]
  let is := slots 0 (num σ e l.len).toNat
  have norm : (hi.eval σ e).i - 0 + 1 = num σ e l.len := by simp [hi, num, Int.add_assoc]
  simp only [eval_int, int_i, foldValue, norm]
  change (if is.any pred then some (((is.find? pred).map (atBound σ e d (fun k => addK k base))).getD _) else none) = (is.find? pred).map _
  rw [← List.isSome_find?]; cases h : is.find? pred <;> simp [val]

private theorem ListWF.underBinder {ss l} (hl : ListWF I B D ss l) (s : Srt)
    : ListWF I (bind B D s) (D + 1) ss l :=
  ⟨
    hl.off.underBinder s,
    hl.len.underBinder s,
    hl.arrays.width,
    fun i hi => (hl.arrays.field i hi).underBinder s
  ⟩

private theorem wf_project {ss l k} (h : ListWF I B D ss l) (hk : TmWF I B D k .int)
    : FieldsWF I B D ss (l.arrs.mapM (select · k) D) := by
  rw [reader_arrayMap]; refine ⟨by simpa using h.width, ?_⟩
  intro j hj; have ha := h.width ▸ hj
  simpa [getElem!_pos, ha] using wf_select (h.array hj) hk

structure Extends (B : SortEnv) (D : Nat) (B' : SortEnv) (D' : Nat) : Prop where
  depth : D ≤ D'
  slot : ∀ l s, l < D → B l = some s → B' l = some s

theorem Extends.refl : Extends B D B D := ⟨Nat.le_refl _, fun _ _ _ => id⟩

theorem Extends.trans {B' D' B'' D''} (h : Extends B D B' D') (h' : Extends B' D' B'' D'')
    : Extends B D B'' D'' :=
  ⟨
    Nat.le_trans h.depth h'.depth,
    fun i s hi hs => h'.slot i s (Nat.lt_of_lt_of_le hi h.depth) (h.slot i s hi hs)
  ⟩

theorem Extends.one (r : Srt) : Extends B D (bind B D r) (D + 1) :=
  ⟨by omega, fun i _ hi hs => by simpa [bind_other _ _ (Nat.ne_of_lt hi)] using hs⟩

def RowFnWF (I B : SortEnv) (D : Nat) (ss : Array Srt) (s : Srt) (p : Array Tm → GM Tm)
    : Prop :=
  ∀ {B' D' row}, Extends B D B' D' → FieldsWF I B' D' ss row → TmWF I B' D' (p row D') s

theorem RowFnWF.lift {B' D' ss s p} (h : RowFnWF I B D ss s p) (ext : Extends B D B' D')
    : RowFnWF I B' D' ss s p :=
  fun ext' => h (ext.trans ext')

theorem wf_listAny {ss l p} (h : ListWF I B D ss l) (hp : RowFnWF I B D ss .bool p)
    : TmWF I B D (l.any p D) .bool := by
  simp only [SList.any, reader_bind]; apply wf_foldAny TmWF.int (wf_addK h.len _)
  apply hp (.one _); exact wf_get (h.underBinder _) (wf_fresh _)

theorem wf_listAll {ss l p} (h : ListWF I B D ss l) (hp : RowFnWF I B D ss .bool p)
    : TmWF I B D (l.all p D) .bool := by
  simp only [SList.all, reader_bind]; apply wf_foldAll h.off (wf_addK (wf_add h.off h.len) _)
  apply hp (.one _); exact wf_project (h.underBinder _) (wf_fresh _)

theorem wf_findIdx {ss l} (h : ListWF I B D ss l) (base : Int) (p : Array Tm → Tm → GM Tm)
    (hp
      : ∀ {B' D' row idx},
          Extends B D B' D'
          → FieldsWF I B' D' ss row
          → TmWF I B' D' idx .int
          → TmWF I B' D' (p row idx D') .bool)
    : OptWF I B D .int (l.findIdx? base p D) := by
  have k := wf_fresh (b := B) (depth := D) (inputs := I) .int
  have hc := hp (.one _) (wf_get (h.underBinder _) k) (wf_addK k base)
  let cond (i : Tm) : GM Tm := do p (← l.get i) (← addK i base)
  exact ⟨wf_foldAny (cond := cond) (lo := .int 0) .int (wf_addK h.len (-1)) hc,
    wf_foldFirst (lo := .int 0) (cond := cond) (val := fun i => addK i base) (fallback := .int 0)
      .int (wf_addK h.len (-1)) hc (wf_addK k base) .int⟩

/-! ## Masked lists

Callbacks may close over outer terms. Check each callback under any extension of its
construction scope, rather than assuming it is closed. -/

structure FilteredWF (I B : SortEnv) (D : Nat) (ss : Array Srt) (l : SFiltered)
    : Prop where
  hi : TmWF I B D l.hi .int
  dflt : FieldsWF I B D ss l.dflt
  mask
    : ∀ {B' D' k},
        Extends B D B' D' → TmWF I B' D' k .int → TmWF I B' D' (l.mask k D') .bool
  elem
    : ∀ {B' D' k},
        Extends B D B' D' → TmWF I B' D' k .int → FieldsWF I B' D' ss (l.elem k D')

theorem FieldsWF.lift {B' D' ss a} (h : FieldsWF I B D ss a) (ext : Extends B D B' D')
    : FieldsWF I B' D' ss a :=
  ⟨h.width, fun i hi => (h.field i hi).weaken ext.depth ext.slot⟩

theorem FilteredWF.lift {B' D' ss l} (h : FilteredWF I B D ss l) (ext : Extends B D B' D')
    : FilteredWF I B' D' ss l :=
  ⟨
    h.hi.weaken ext.depth ext.slot,
    h.dflt.lift ext,
    fun ext' => h.mask (ext.trans ext'),
    fun ext' => h.elem (ext.trans ext')
  ⟩

theorem wf_maskedElem {ss l k q} (h : FilteredWF I B D ss l) (hk : TmWF I B D k .int)
    (hq : RowFnWF I B D ss .bool q)
    : TmWF I B D (l.maskedElem k q D) .bool :=
  wf_two_and (h.mask .refl hk) (hq .refl (h.elem .refl hk))

theorem wf_filteredFilter {ss l q} (h : FilteredWF I B D ss l)
    (hq : RowFnWF I B D ss .bool q)
    : FilteredWF I B D ss (l.filter q) :=
  { h with mask := fun ext hk => wf_maskedElem (h.lift ext) hk (hq.lift ext) }

theorem wf_length {ss l} (h : FilteredWF I B D ss l) : TmWF I B D (l.length D) .int := by
  unfold SFiltered.length; apply wf_foldSum .int h.hi _ _ .int
  · exact h.mask (.one _) (wf_fresh _)
  · exact .int

theorem wf_ranks {ss l} (h : FilteredWF I B D ss l)
    : TmWF I B D (l.ranks D) (.arr .int) := by
  unfold SFiltered.ranks; apply wf_scan TmWF.int
  have ext := (Extends.one (B := B) (D := D) .int).trans (.one .int)
  have k := (wf_fresh (inputs := I) (b := B) (depth := D) .int).underBinder .int
  exact wf_add (wf_fresh _) (wf_boolInt (h.mask ext (wf_addK k (-1))))

theorem wf_rankAt {ss l k} (h : FilteredWF I B D ss l) (hk : TmWF I B D k .int)
    : TmWF I B D (l.rankAt k D) .int :=
  wf_select (wf_ranks h) hk

theorem wf_filteredDrop {ss l n} (h : FilteredWF I B D ss l) (hn : TmWF I B D n .int)
    : FilteredWF I B D ss (l.drop n) := by
  refine { h with mask := fun ext hk => ?_ }
  exact wf_two_and (h.mask ext hk) (wf_le (hn.weaken ext.depth ext.slot) (wf_rankAt (h.lift ext) hk))

theorem wf_filteredAny {ss l q} (h : FilteredWF I B D ss l)
    (hq : RowFnWF I B D ss .bool q)
    : TmWF I B D (l.any q D) .bool := by
  unfold SFiltered.any; apply wf_foldAny .int h.hi; exact wf_maskedElem (h.lift (.one _)) (wf_fresh _) (hq.lift (.one _))

theorem wf_filteredAll {ss l q} (h : FilteredWF I B D ss l)
    (hq : RowFnWF I B D ss .bool q)
    : TmWF I B D (l.all q D) .bool := by
  unfold SFiltered.all; apply wf_foldAll .int h.hi
  exact wf_implies (h.mask (.one _) (wf_fresh _)) (hq (.one _) (h.elem (.one _) (wf_fresh _)))

theorem wf_findF {ss l q} (h : FilteredWF I B D ss l) (hq : RowFnWF I B D ss .bool q) {f}
    (hf : f < ss.size)
    : OptWF I B D ss[f]! (l.findF? q f D) := by
  refine ⟨wf_filteredAny h hq, ?_⟩
  change TmWF I B D (foldFirst _ _ (fun k => l.maskedElem k q) (fun k => do return (← l.elem k)[f]!) l.dflt[f]! D) _
  apply wf_foldFirst .int h.hi _ _ (h.dflt.field f hf)
  · exact wf_maskedElem (h.lift (.one _)) (wf_fresh _) (hq.lift (.one _))
  · exact (h.elem (.one _) (wf_fresh _)).field f hf

theorem wf_maxD {ss l q v z} (h : FilteredWF I B D ss l) (hq : RowFnWF I B D ss .bool q)
    (hv : RowFnWF I B D ss .int v) (hz : TmWF I B D z .int)
    : TmWF I B D (l.maxD q v z D) .int := by
  unfold SFiltered.maxD; apply wf_foldMax .int h.hi _ _ hz
  · exact wf_maskedElem (h.lift (.one _)) (wf_fresh _) (hq.lift (.one _))
  · exact hv (.one _) (h.elem (.one _) (wf_fresh _))

private theorem lastD_fields (l : SFiltered) (z : Array Tm)
    : l.lastD z d
      = ((List.range z.size).map
          (fun f =>
            foldLast (.int 0) l.hi l.mask (fun k => do return (← l.elem k)[f]!) z[f]!
              d)).toArray := by
  unfold SFiltered.lastD; simp only [reader_bind, pure_apply]
  apply collect_range d _ (fun f => foldLast (.int 0) l.hi l.mask (fun k => do return (← l.elem k)[f]!) z[f]!)
  intro i h acc; simp [getElem!_pos, h.upper]

theorem wf_lastD {ss l z} (h : FilteredWF I B D ss l) (hz : FieldsWF I B D ss z)
    : FieldsWF I B D ss (l.lastD z D) := by
  rw [lastD_fields]; refine ⟨by simp [hz.width], ?_⟩; intro i hi
  have hzi := hz.width ▸ hi
  simp [getElem!_pos, hzi]; apply wf_foldLast .int h.hi _ _
    (by simpa [getElem!_pos, hzi] using hz.field i hi)
  · exact h.mask (.one _) (wf_fresh _)
  · exact (h.elem (.one _) (wf_fresh _)).field i hi

private theorem unionAt_fields (l : SFiltered) (start n : Nat)
    : l.unionAt start n d
      = ((List.range n).map
          (fun i => l.any (fun row => pure row[start + i]!) d)).toArray := by
  unfold SFiltered.unionAt
  simp [Std.Legacy.Range.forIn_eq_forIn_range', Std.Legacy.Range.size, ← List.range_eq_range']

theorem wf_unionAt {ss l} (h : FilteredWF I B D ss l) (start n : Nat)
    (hs : ∀ i < n, start + i < ss.size ∧ ss[start + i]! = .bool)
    : BitsWF I B D (l.unionAt start n D) := by
  rw [unionAt_fields]; intro x hx; simp at hx; obtain ⟨i,hi,rfl⟩ := hx
  apply wf_filteredAny h; intro _ _ row _ hr; rw [← (hs i hi).2]; exact hr.field _ (hs i hi).1

/-- An evaluation inside a binder may overwrite fresh slots, never an outer slot. -/
structure Under (d : Nat) (e : Assignment) (d' : Nat) (e' : Assignment) : Prop where
  depth : d ≤ d'
  agree : ∀ i < d, e' i = e i

theorem Under.refl : Under d e d e := ⟨Nat.le_refl _, fun _ _ => rfl⟩

theorem Under.child {d d' e e'} (h : Under d e d' e') (v : Value)
    : Under d e (d' + 1) (assign e' d' v) :=
  ⟨
    by have := h.depth; omega,
    fun i hi => (assign_other _ _ (by have := h.depth; omega)).trans (h.agree i hi)
  ⟩

theorem Under.eval {d d' e e' t s} (h : Under d e d' e') (ht : TmWF I B d t s)
    : t.eval σ e' = t.eval σ e :=
  eval_congr_benv σ ht (fun i _ hi _ => h.agree i hi)

abbrev ModelsIndex (d : Nat) (e : Assignment) (body : Tm → GM Tm) (model : Int → Value)
    : Prop :=
  ∀ {d' e' k i}, Under d e d' e' → k.eval σ e' = .int i → (body k d').eval σ e' = model i

abbrev MaskModel (d : Nat) (e : Assignment) (l : SFiltered) (mask : Int → Bool) :=
  ModelsIndex σ d e l.mask (fun i => .bool (mask i))

abbrev RowsModel (d : Nat) (e : Assignment) (l : SFiltered) (rows : Int → Array Value)
    : Prop :=
  ∀ {d' e' k i},
    Under d e d' e' → k.eval σ e' = .int i → evalFields σ e' (l.elem k d') = rows i

abbrev RowModel (d : Nat) (e : Assignment) (q : Array Tm → GM Tm)
    (pred : Array Value → Value)
    : Prop :=
  ∀ {d' e' r}, Under d e d' e' → (q r d').eval σ e' = pred (evalFields σ e' r)

def positions (l : SFiltered) :=
  (List.range (num σ e l.hi + 1).toNat).map (fun i : Nat => (i : Int))

private theorem at_index {f : Tm → GM Tm} {v} (h : ModelsIndex σ d e f v) (i : Int)
    : atBound σ e d f i = v i :=
  h ((Under.refl e d).child _) (by simp)

@[simp]
theorem eval_maskedElem (l : SFiltered) (k : Tm) (q : Array Tm → GM Tm)
    : ((l.maskedElem k q d).eval σ e).b
      = (((l.mask k d).eval σ e).b && ((q (l.elem k d) d).eval σ e).b) := by
  simp [SFiltered.maskedElem]

private theorem at_masked {l q mask rows} {pred : Array Value → Bool}
    (hm : MaskModel σ d e l mask) (hr : RowsModel σ d e l rows)
    (hp : RowModel σ d e q (fun row => .bool (pred row))) (i : Int)
    : (atBound σ e d (fun k => l.maskedElem k q) i).b = (mask i && pred (rows i)) := by
  have ext := (Under.refl e d).child (.int i)
  have k : (boundVar d .int).eval σ (assign e d (.int i)) = .int i := by simp
  simp only [atBound, eval_maskedElem, hm ext k, hp ext, hr ext k]; rfl

theorem eval_filteredFilter {l q mask rows} {pred : Array Value → Bool}
    (hm : MaskModel σ d e l mask) (hr : RowsModel σ d e l rows)
    (hp : RowModel σ d e q (fun row => .bool (pred row))) {k i} (hk : k.eval σ e = .int i)
    : (((l.filter q).mask k d).eval σ e).b = (mask i && pred (rows i)) := by
  simp only [SFiltered.filter, eval_maskedElem, hm (Under.refl e d) hk, hp (Under.refl e d), hr (Under.refl e d) hk]; rfl

theorem eval_filteredAny {l q mask rows} {pred : Array Value → Bool}
    (hm : MaskModel σ d e l mask) (hr : RowsModel σ d e l rows)
    (hp : RowModel σ d e q (fun row => .bool (pred row)))
    : ((l.any q d).eval σ e).b
      = ((positions σ e l).filter mask).any (fun i => pred (rows i)) := by
  change ((foldAny (.int 0) l.hi (fun k => l.maskedElem k q) d).eval σ e).b = _
  rw [eval_foldAny]; change ((slots 0 _).any (fun i => (atBound σ e d (fun k => l.maskedElem k q) i).b)) = _
  simp [at_masked σ e d hm hr hp, positions, slots, num, List.any_filter]

theorem eval_filteredAll {l q mask rows} {pred : Array Value → Bool}
    (hm : MaskModel σ d e l mask) (hr : RowsModel σ d e l rows)
    (hp : RowModel σ d e q (fun row => .bool (pred row)))
    : ((l.all q d).eval σ e).b
      = ((positions σ e l).filter mask).all (fun i => pred (rows i)) := by
  let cond (k : Tm) : GM Tm := do impliesT (← l.mask k) (← q (← l.elem k))
  have truth (i : Int) : (atBound σ e d cond i).b = (!mask i || pred (rows i)) := by
    have ext := (Under.refl e d).child (.int i)
    have k : (boundVar d .int).eval σ (assign e d (.int i)) = .int i := by simp
    simp only [atBound, cond, reader_bind, eval_implies, hm ext k, hp ext, hr ext k]; rfl
  change ((foldAll (.int 0) l.hi cond d).eval σ e).b = _
  rw [eval_foldAll]; change ((slots 0 _).all (fun i => (atBound σ e d cond i).b)) = _
  simp [truth, positions, slots, num, List.all_filter]

private theorem fold_count (is : List Int) (mask : Int → Bool) (start : Int)
    : is.foldl (fun acc i => if mask i then acc + 1 else acc) start
      = start + (is.countP mask : Nat) := by
  induction is generalizing start with
  | nil => simp
  | cons i is ih => cases h : mask i <;> simp [h, ih] <;> omega

theorem eval_length {l mask} (hm : MaskModel σ d e l mask)
    : (l.length d).eval σ e = .int (((positions σ e l).filter mask).length) := by
  unfold SFiltered.length; rw [eval_foldSum, eval_foldWith]
  change Value.int ((slots 0 _).foldl (fun acc i => if (atBound σ e d l.mask i).b then acc+1 else acc) 0) = _
  simp [at_index σ e d hm, Value.b, fold_count, positions, slots, num, List.countP_eq_length_filter]

/-- Ranks count positions strictly before the index, including zero and negative reads. -/
theorem eval_ranks {l mask} (hm : MaskModel σ d e l mask) (i : Int)
    : ((l.ranks d).eval σ e).atIdx i
      = .int ((List.range i.toNat).countP (fun k : Nat => mask k)) := by
  unfold SFiltered.ranks; rw [eval_scan]
  generalize i.toNat = m
  induction m with
  | zero => rfl
  | succ m ih =>
      rw [List.range_succ, List.foldl_append]; simp only [List.foldl_cons, List.foldl_nil, ih]
      let v := Value.int ((List.range m).countP (fun k : Nat => mask k))
      let env := assign (assign e d (.int (m+1 : Nat))) (d+1) v
      have ext : Under d e (d+2) env := ((Under.refl e d).child _).child _
      have k : (boundVar d .int).eval σ env = .int (m+1 : Nat) := by simp [env, assign]
      have acc : (boundVar (d+1) .int).eval σ env = v := by simp [env]
      have key := eval_addK_int σ env (d+2) k (-1)
      have key' : (addK (boundVar d .int) (-1) (d + 2)).eval σ env = .int m := by
        simpa [Int.add_assoc] using key
      have bit :=
        eval_boolInt σ env (d + 2) (l.mask (addK (boundVar d .int) (-1) (d + 2)) (d + 2))
      rw [hm ext key'] at bit
      rw [List.countP_append]
      exact (eval_add_int σ env (d + 2) acc bit).trans
        (by cases h : mask m <;> simp [Value.b, h])

theorem eval_rankAt {l mask} (hm : MaskModel σ d e l mask) (k : Tm)
    : (l.rankAt k d).eval σ e
      = .int ((List.range (num σ e k).toNat).countP (fun i : Nat => mask i)) :=
  eval_ranks σ e d hm _

theorem eval_filteredDrop {l mask} (hm : MaskModel σ d e l mask) (n k : Tm) {i : Int}
    (hk : k.eval σ e = .int i)
    : (((l.drop n).mask k d).eval σ e).b
      = (mask i
          && decide
              (num σ e n ≤ (List.range i.toNat).countP (fun j : Nat => mask j))) := by
  have proj (p : Bool) : (Value.bool p).b = p := rfl
  simp only [SFiltered.drop, reader_bind, eval_and, List.all_cons, List.all_nil, Bool.and_true,
    hm (Under.refl e d) hk, eval_le, eval_rankAt σ e d hm, num, hk, int_i, proj]

private theorem at_rowField {l rows} (hr : RowsModel σ d e l rows) (i : Int) (f : Nat)
    : atBound σ e d (fun k => do return (← l.elem k)[f]!) i = (rows i)[f]! := by
  have ext := (Under.refl e d).child (.int i)
  have k : (boundVar d .int).eval σ (assign e d (.int i)) = .int i := by simp
  simp only [atBound, reader_bind, pure_apply]; rw [← evalFields_getBang, hr ext k]

theorem eval_findF {l q mask rows} {pred : Array Value → Bool}
    (hm : MaskModel σ d e l mask) (hr : RowsModel σ d e l rows)
    (hp : RowModel σ d e q (fun row => .bool (pred row))) (f : Nat)
    : optionValue σ e (l.findF? q f d)
      = ((positions σ e l).find? fun i => mask i && pred (rows i)).map
          (fun i => (rows i)[f]!) := by
  let p := fun i => mask i && pred (rows i)
  have present : ((l.any q d).eval σ e).b = (positions σ e l).any p := by
    rw [eval_filteredAny σ e d hm hr hp]; simp [p]
  change (if ((l.any q d).eval σ e).b then some ((foldFirst (.int 0) l.hi (fun k => l.maskedElem k q) (fun k => do return (← l.elem k)[f]!) l.dflt[f]! d).eval σ e) else none) = _
  rw [present, eval_foldFirst, eval_foldWith]; simp only [eval_int, int_i, foldValue, Int.sub_zero, Int.zero_add]
  change (if (positions σ e l).any p then some ((((positions σ e l).find? (fun i => (atBound σ e d (fun k => l.maskedElem k q) i).b)).map (atBound σ e d (fun k => do return (← l.elem k)[f]!))).getD _) else none) = _
  simp only [at_masked σ e d hm hr hp, ← List.isSome_find?]
  change (if ((positions σ e l).find? p).isSome then some ((((positions σ e l).find? p).map _).getD _) else none) = ((positions σ e l).find? p).map _
  cases (positions σ e l).find? p <;> simp; exact at_rowField σ e d hr _ f

theorem eval_lastD {l mask rows} (hm : MaskModel σ d e l mask)
    (hr : RowsModel σ d e l rows) (z : Array Tm) {f : Nat} (hf : f < z.size)
    : (evalFields σ e (l.lastD z d))[f]!
      = (((positions σ e l).reverse.find? mask).map (fun i => (rows i)[f]!)).getD
          (z[f]!.eval σ e) := by
  rw [evalFields_getBang, lastD_fields]
  rw [getElem!_pos _ _ (by simpa using hf)]
  simp only [List.getElem_toArray, List.getElem_map, List.getElem_range,
    eval_foldLast, eval_foldWith, foldValue, eval_int, int_i, Int.sub_zero, Int.zero_add]
  change ((((positions σ e l).reverse.find? (fun i => (atBound σ e d l.mask i).b)).map (atBound σ e d (fun k => do return (← l.elem k)[f]!))).getD _) = _
  rw [show atBound σ e d (fun k => do return (← l.elem k)[f]!) = (fun i => (rows i)[f]!) from funext (fun i => at_rowField σ e d hr i f)]
  simp [at_index σ e d hm, Value.b]

theorem eval_maxD {l mask rows q v} {pred : Array Value → Bool} {val : Array Value → Int}
    (hm : MaskModel σ d e l mask) (hr : RowsModel σ d e l rows)
    (hp : RowModel σ d e q (fun row => .bool (pred row)))
    (hv : RowModel σ d e v (fun row => .int (val row))) (z : Tm)
    : (l.maxD q v z d).eval σ e
      = .int
          ((positions σ e l).foldl
            (fun r i => if mask i && pred (rows i) then max r (val (rows i)) else r)
            (num σ e z)) := by
  have read (i : Int) : atBound σ e d (fun k => do v (← l.elem k)) i = .int (val (rows i)) := by
    have ext := (Under.refl e d).child (.int i)
    have k : (boundVar d .int).eval σ (assign e d (.int i)) = .int i := by simp
    simp only [atBound, reader_bind, hv ext, hr ext k]
  unfold SFiltered.maxD; rw [eval_foldMax, eval_foldWith]; simp only [foldValue, eval_int, int_i, Int.sub_zero, Int.zero_add]
  change Value.int ((positions σ e l).foldl (fun r i => if (atBound σ e d (fun k => l.maskedElem k q) i).b then max r (atBound σ e d (fun k => do v (← l.elem k)) i).i else r) _) = _
  simp only [at_masked σ e d hm hr hp, read, int_i]

theorem eval_unionAt {l mask rows} (hm : MaskModel σ d e l mask)
    (hr : RowsModel σ d e l rows) (start n : Nat)
    : decodeSet σ e (l.unionAt start n d)
      = decodeBits n
          (fun i =>
            ((positions σ e l).filter mask).any (fun j => (rows j)[start + i]!.b)) := by
  ext i; rw [unionAt_fields]; by_cases hi : i < n
  · let q : Array Tm → GM Tm := fun r => pure r[start+i]!
    have truth (j : Int) : (atBound σ e d (fun k => l.maskedElem k q) j).b = (mask j && (rows j)[start+i]!.b) := by
      have ext := (Under.refl e d).child (.int j)
      have k : (boundVar d .int).eval σ (assign e d (.int j)) = .int j := by simp
      simp only [atBound, eval_maskedElem, hm ext k, q, pure_apply]; rw [← evalFields_getBang, hr ext k]; rfl
    simp only [mem_decodeSet, List.size_toArray, List.length_map, List.length_range, hi, mem_decodeBits, true_and]
    rw [getElem!_pos _ _ (by simpa using hi)]
    simp only [List.getElem_toArray, List.getElem_map, List.getElem_range]
    change ((foldAny (.int 0) l.hi (fun k => l.maskedElem k q) d).eval σ e).b = true ↔ _
    rw [eval_foldAny]; change ((slots 0 _).any (fun j => (atBound σ e d (fun k => l.maskedElem k q) j).b)) = true ↔ _
    simp [truth, positions, slots, num]
  · simp [hi]

private def previousColumn (l : SFiltered) (f : Nat) : GM Tm :=
  scan l.dflt[f]!.sort l.dflt[f]!
    (fun k acc => do
      let p ← addK k (-1); iteT (← l.mask p) (← l.elem p)[f]! acc)

private def previousColumns (l : SFiltered) (d : Nat) :=
  ((List.range l.dflt.size).map (fun f => previousColumn l f d)).toArray

private theorem zipTail_eq (l : SFiltered)
    : l.zipTail d
      = {
        hi := l.hi,
        mask := fun p => do andL [← l.mask p, ← le (.int 1) (← l.rankAt p)],
        elem :=
          fun p => do return (← (previousColumns l d).mapM (select · p)) ++ (← l.elem p),
        dflt := l.dflt ++ l.dflt
      } := by
  unfold SFiltered.zipTail
  simp only [reader_bind, pure_apply]
  congr 1; funext p depth
  have loop := collect_range d l.dflt.size (previousColumn l)
  simp only [reader_bind, pure_apply]
  apply congrArg (fun (ts : Array Tm) => Array.append (ts.mapM (select · p) depth) (l.elem p depth))
  apply loop; intro i h acc; simp [previousColumn, getElem!_pos, h.upper, srtOf]

theorem FieldsWF.append {ss ts a b} (ha : FieldsWF I B D ss a) (hb : FieldsWF I B D ts b)
    : FieldsWF I B D (ss ++ ts) (a ++ b) := by
  refine ⟨by simp [ha.width, hb.width], ?_⟩
  intro j hj; have jw : j < (a++b).size := by simpa [ha.width, hb.width] using hj
  rw [getElem!_pos (a++b) j jw, getElem!_pos (ss++ts) j hj]
  by_cases h : j < ss.size
  · have h' := ha.width ▸ h; simpa [Array.getElem_append_left, h, h', getElem!_pos] using ha.field j h
  · have h' : a.size ≤ j := by rw [ha.width]; omega
    have hs : ss.size ≤ j := by omega
    have hk : j - ss.size < ts.size := by simp at hj; omega
    have hb' : j - ss.size < b.size := hb.width ▸ hk
    simp only [Array.getElem_append_right h', Array.getElem_append_right hs, ha.width]
    simpa [getElem!_pos, hk, hb'] using hb.field (j - ss.size) hk

private theorem wf_previousColumns {ss l} (h : FilteredWF I B D ss l)
    : FieldsWF I B D (ss.map Srt.arr) (previousColumns l D) := by
  refine ⟨by simp [previousColumns, h.dflt.width], ?_⟩; intro i hi
  have hz : i < ss.size := by simpa using hi
  have hf := h.dflt.width ▸ hz
  rw [getElem!_pos (previousColumns l D) i (by simpa [previousColumns] using hf)]
  simp only [previousColumns, List.getElem_toArray, List.getElem_map, List.getElem_range]
  have t := h.dflt.field i hz
  simp only [previousColumn, t.sort_eq, getElem!_pos (ss.map Srt.arr) i hi, Array.getElem_map]
  rw [← getElem!_pos ss i hz]; apply wf_scan t
  let r := ss[i]!
  have ext := (Extends.one (B := B) (D := D) .int).trans (.one r)
  have key := wf_addK ((wf_fresh (b := B) (inputs := I) (depth := D) .int).underBinder r) (-1)
  exact wf_ite (h.mask ext key) ((h.elem ext key).field i hz) (wf_fresh _)

theorem wf_zipTail {ss l} (h : FilteredWF I B D ss l)
    : FilteredWF I B D (ss ++ ss) (l.zipTail D) := by
  rw [zipTail_eq]
  refine ⟨h.hi, h.dflt.append h.dflt, fun ext hk => ?_, fun ext hk => ?_⟩
  · exact wf_two_and (h.mask ext hk) (wf_le .int (wf_rankAt (h.lift ext) hk))
  · have prev := (wf_previousColumns h).lift ext
    exact (wf_project (l := ⟨previousColumns l D, .int 0, .int 0⟩) ⟨.int,.int,prev⟩ hk).append (h.elem ext hk)

def previousIndex (mask : Int → Bool) (i : Nat) :=
  (List.range i).reverse.find? (fun j : Nat => mask j)

private theorem eval_previousColumn {l mask rows} (hm : MaskModel σ d e l mask)
    (hr : RowsModel σ d e l rows) (i : Int) (f : Nat)
    : ((previousColumn l f d).eval σ e).atIdx i
      = ((previousIndex mask i.toNat).map (fun j : Nat => (rows j)[f]!)).getD
          (l.dflt[f]!.eval σ e) := by
  unfold previousColumn; rw [eval_scan]; generalize i.toNat = m
  induction m with
  | zero => rfl
  | succ m ih =>
      rw [List.range_succ, List.foldl_append]; simp only [List.foldl_cons, List.foldl_nil, ih]
      let prev :=
        ((previousIndex mask m).map (fun j : Nat => (rows j)[f]!)).getD
          (l.dflt[f]!.eval σ e)
      let env := assign (assign e d (.int (m+1 : Nat))) (d+1) prev
      have ext : Under d e (d+2) env := ((Under.refl e d).child _).child _
      have k : (boundVar d .int).eval σ env = .int (m+1 : Nat) := by simp [env, assign]
      let key := addK (boundVar d .int) (-1) (d+2)
      have idx : key.eval σ env = .int m := by
        simpa [key, Int.add_assoc] using eval_addK_int σ env (d + 2) k (-1)
      let row : Array Tm := l.elem key (d+2)
      change (iteT (l.mask key (d+2)) row[f]! (boundVar (d+1) _) (d+2)).eval σ env = _
      rw [eval_ite, hm ext idx, ← evalFields_getBang, show evalFields σ env row = rows m from hr ext idx, eval_boundVar]
      cases flag : mask m <;> simp [previousIndex, List.range_succ, flag, Value.b, prev, env]

@[simp]
theorem eval_zipTail_mask {l mask} (hm : MaskModel σ d e l mask) (k : Tm) {i : Int}
    (hk : k.eval σ e = .int i)
    : (((l.zipTail d).mask k d).eval σ e).b
      = (mask i && decide (1 ≤ (List.range i.toNat).countP (fun j : Nat => mask j))) := by
  rw [zipTail_eq]; simp only [reader_bind, eval_and, List.all_cons, List.all_nil, Bool.and_true,
    hm (Under.refl e d) hk, eval_le, eval_rankAt σ e d hm, num, hk, eval_int, int_i]
  generalize (List.range i.toNat).countP (fun j : Nat => mask j) = n
  cases n <;> simp [Value.b] <;> omega

/-- The preceding half uses the most recent earlier selected row, defaulting per field.
The current half is returned unchanged. -/
theorem eval_zipTail_elem {l mask rows} (hm : MaskModel σ d e l mask)
    (hr : RowsModel σ d e l rows) (k : Tm) {i : Int} (hk : k.eval σ e = .int i)
    : evalFields σ e ((l.zipTail d).elem k d)
      = ((List.range l.dflt.size).map
          (fun f =>
            ((previousIndex mask i.toNat).map (fun j : Nat => (rows j)[f]!)).getD
              (l.dflt[f]!.eval σ e))).toArray
        ++ rows i := by
  rw [zipTail_eq]; simp only [reader_bind, pure_apply, reader_arrayMap]
  have append (a b : Array Tm) : evalFields σ e (a++b) = evalFields σ e a ++ evalFields σ e b := by simp [evalFields]
  rw [append, hr (Under.refl e d) hk]
  simp [evalFields, previousColumns, List.map_map, Function.comp_def, hk, eval_previousColumn σ e d hm hr]

/-! ## Effects: path conditions, accumulated guards, and ordered sends -/

structure EffWF (I B : SortEnv) (D : Nat) (ss : Array Srt) (st : Eff) : Prop where
  pc : TmWF I B D st.pc .bool
  ok : TmWF I B D st.ok .bool
  send : ∀ pc dst m, (pc,dst,m) ∈ st.sends → TmWF I B D pc .bool ∧ FieldsWF I B D ss m

theorem EffWF.setPC {ss st t} (h : EffWF I B D ss st) (ht : TmWF I B D t .bool)
    : EffWF I B D ss {st with pc := t} :=
  ⟨ht, h.ok, h.send⟩

private theorem EffWF.push {ss st pc m} (h : EffWF I B D ss st) (hc : TmWF I B D pc .bool)
    (hm : FieldsWF I B D ss m) (dst : Nat)
    : EffWF I B D ss {st with sends := st.sends.push (pc,dst,m)} := by
  refine ⟨h.pc, h.ok, fun p j msg mem => ?_⟩
  rcases Array.mem_push.mp mem with old | he
  · exact h.send _ _ _ old
  · cases he; exact ⟨hc,hm⟩

abbrev EffectWF {α : Type} (I B : SortEnv) (D : Nat) (ss : Array Srt) (P : α → Prop)
    (m : EM α)
    : Prop :=
  ∀ st, EffWF I B D ss st → P (m st D).1 ∧ EffWF I B D ss (m st D).2

theorem wf_guardE {ss g} (hg : TmWF I B D g .bool)
    : EffectWF I B D ss (fun _ => True) (guardE g) :=
  fun _ h => ⟨trivial, h.pc, wf_two_and h.ok (wf_implies h.pc hg), h.send⟩

theorem wf_sendE {ss m} (hm : FieldsWF I B D ss m) (dst : Nat)
    : EffectWF I B D ss (fun _ => True) (sendE m dst) :=
  fun _ h => ⟨trivial, h.push h.pc hm dst⟩

private def sendStep (m : SMsg) (dst : Tm) (d : Nat) (st : Eff) (j : Nat) : Eff :=
  let pc : Tm := andL [st.pc, eqK dst j d] d
  if pc != .bool false then {st with sends := st.sends.push (pc,j,m)} else st

private theorem em_bind {α β : Type} (x : EM α) (f : α → EM β) (st : Eff)
    : (x >>= f) st d = f (x st d).1 (x st d).2 d := by
  change (match x st d with | (a,s) => f a s d) = _; cases x st d; rfl

private def emitAt (m : SMsg) (dst : Tm) (j : Nat) (_ : Unit) : EM (ForInStep Unit) := do
  let st ← get
  let pc ← andL [st.pc, ← eqK dst j]
  if pc != .bool false then
    set { st with sends := st.sends.push (pc,j,m) }; return .yield ()
  else
    return .yield ()

private theorem emitAt_run (m : SMsg) (dst : Tm) (j : Nat) (st : Eff)
    : emitAt m dst j () st d = (.yield (), sendStep m dst d st j) := by
  let pc : Tm := andL [st.pc, eqK dst j d] d
  change ((if pc != Tm.bool false then _ else _ : EM (ForInStep Unit)) st d) = _
  by_cases h : pc = Tm.bool false <;> simp [h, sendStep, ← show pc = andL [st.pc, eqK dst j d] d from rfl] <;> rfl

private theorem sendAt_normal (m : SMsg) (dst : Tm) (n : Nat) (st : Eff)
    : sendAtE m dst n st d = ((), (List.range n).foldl (sendStep m dst d) st) := by
  have loop (xs : List Nat) (init : Eff) : (forIn xs () (emitAt m dst) : EM Unit) init d =
      ((), xs.foldl (sendStep m dst d) init) := by
    induction xs generalizing init with
    | nil => rfl
    | cons j xs ih =>
        rw [List.forIn_cons, em_bind, emitAt_run]; exact ih _
  unfold sendAtE; rw [Std.Legacy.Range.forIn_eq_forIn_range']
  simp only [Std.Legacy.Range.size, Nat.sub_zero, Nat.add_one_sub_one, Nat.div_one, ← List.range_eq_range']
  change ((), ((forIn (List.range n) () (emitAt m dst) : EM Unit) st d).2) = _
  rw [loop]

theorem wf_sendAtE {ss m dst} (hm : FieldsWF I B D ss m) (hd : TmWF I B D dst .int)
    (n : Nat)
    : EffectWF I B D ss (fun _ => True) (sendAtE m dst n) := by
  intro st h; rw [sendAt_normal]; refine ⟨trivial, ?_⟩
  induction n with
  | zero => exact h
  | succ n ih =>
      rw [List.range_succ, List.foldl_append]; simp only [List.foldl_cons, List.foldl_nil, sendStep]
      split <;> first | exact ih.push (wf_two_and ih.pc (wf_eqK hd _)) hm _ | exact ih

/-- Observable effect transformer, including what happens if execution takes place
under a false outer path. Existing messages are an arbitrary ordered prefix. -/
abbrev EffectSpec {α β : Type} (n : Nat) (read : α → β) (m : EM α) (result : β)
    (guard : Bool) (out : List (Nat × Model.Node.Message))
    : Prop :=
  ∀ st pc ok,
    st.pc.eval σ e = .bool pc
    → st.ok.eval σ e = .bool ok
    → let a := (m st d).1;
      let st' := (m st d).2
      (pc = true → read a = result)
      ∧ st'.pc.eval σ e = .bool pc
      ∧ st'.ok.eval σ e = .bool (ok && (!pc || guard))
      ∧ decodeSends σ e n st'.sends
        = decodeSends σ e n st.sends ++ (if pc then out else [])

private theorem eval_two_and {a b : Tm} {x y : Bool} (ha : a.eval σ e = .bool x)
    (hb : b.eval σ e = .bool y)
    : (andL [a,b] d).eval σ e = .bool (x && y) := by
  rw [eval_and_bool]; simp [ha, hb, Value.b]; intro t ht; simp at ht; rcases ht with rfl | rfl <;> simp [*]

private theorem eval_two_or {a b : Tm} {x y : Bool} (ha : a.eval σ e = .bool x)
    (hb : b.eval σ e = .bool y)
    : (orL [a,b] d).eval σ e = .bool (x || y) := by
  rw [eval_or_bool]; simp [ha, hb, Value.b]; intro t ht; simp at ht; rcases ht with rfl | rfl <;> simp [*]

theorem eval_guardE (n : Nat) {g : Tm} {bit : Bool} (hg : g.eval σ e = .bool bit)
    : EffectSpec σ e d n id (guardE g) () bit [] := by
  intro st pc ok hpc hok
  have hn : (notT st.pc d).eval σ e = .bool (!pc) := by simp [hpc, Value.neg]
  have hImp := eval_two_or σ e d hn hg
  exact ⟨fun _ => rfl, hpc, eval_two_and σ e d hok hImp, by simp; rfl⟩

theorem eval_sendE (n : Nat) (m : SMsg) (dst : Nat)
    : EffectSpec σ e d n id (sendE m dst) () true [(dst,decodeMessage σ e n m)] := by
  intro st pc ok hpc hok
  refine ⟨
    fun _ => rfl,
    hpc,
    by
      simpa only [Bool.or_true, Bool.and_true]
        using (show (sendE m dst st d).2.ok.eval σ e = _ from hok),
    ?_
  ⟩
  change decodeSends σ e n (st.sends.push _) = _; cases pc <;> simp [decodeSends, hpc, Value.b]

private theorem step_pc (m : SMsg) (dst : Tm) (st : Eff) (j : Nat)
    : (sendStep m dst d st j).pc = st.pc := by dsimp only [sendStep]; split <;> rfl

private theorem step_ok (m : SMsg) (dst : Tm) (st : Eff) (j : Nat)
    : (sendStep m dst d st j).ok = st.ok := by dsimp only [sendStep]; split <;> rfl

private theorem step_sends {st : Eff} {pc : Bool} (hpc : st.pc.eval σ e = .bool pc)
    (m : SMsg) (n : Nat) {dst : Tm} {i : Nat} (hd : dst.eval σ e = .int i) (j : Nat)
    : decodeSends σ e n (sendStep m dst d st j).sends
      = decodeSends σ e n st.sends
        ++ (if pc && decide (i = j) then [(j,decodeMessage σ e n m)] else []) := by
  have eq : (eqK dst j d).eval σ e = .bool (decide (i = j)) := by by_cases h : i = j <;> simp [hd, Value.eqScalar, h] <;> omega
  have flag := eval_two_and σ e d hpc eq
  dsimp only [sendStep]; split
  · cases pc <;> by_cases he : i = j <;> simp [decodeSends, flag, he, Value.b]
  · rename_i h; have hf : andL [st.pc, eqK dst j d] d = .bool false := by simpa using h
    rw [hf, eval_bool, Value.bool.injEq] at flag; simp [← flag]

theorem eval_sendAtE {m : SMsg} {dst : Tm} {i : Nat} (hd : dst.eval σ e = .int i)
    (n : Nat) (hi : i < n)
    : EffectSpec σ e d n id (sendAtE m dst n) () true [(i,decodeMessage σ e n m)] := by
  intro st pc ok hpc hok; rw [sendAt_normal]; simp only
  have loop (k : Nat) : let r := (List.range k).foldl (sendStep m dst d) st
      r.pc = st.pc ∧ r.ok = st.ok ∧ decodeSends σ e n r.sends = decodeSends σ e n st.sends ++
        (if pc && decide (i < k) then [(i,decodeMessage σ e n m)] else []) := by
    induction k with
    | zero => simp
    | succ k ih =>
        simp only [List.range_succ, List.foldl_append, List.foldl_cons, List.foldl_nil, step_pc, step_ok]
        obtain ⟨h₁,h₂,h₃⟩ := ih; refine ⟨h₁,h₂,?_⟩
        rw [step_sends σ e d (h₁ ▸ hpc) m n hd, h₃]; cases pc <;> by_cases he : i = k
        all_goals by_cases hl : i < k <;> by_cases hs : i < k+1 <;> simp_all <;> first | omega | split <;> split <;> first | rfl | omega
  obtain ⟨h₁,h₂,h₃⟩ := loop n; exact ⟨
    fun _ => trivial,
    h₁ ▸ hpc,
    by simpa [h₂] using hok,
    by simpa [hi] using h₃
  ⟩

@[simp] theorem merge_unit (c : Tm) (a b : Unit) : Merge.merge c a b d = () := rfl

@[simp]
theorem merge_pair {α β : Type} [Merge α] [Merge β] (c : Tm) (a b : α × β)
    : Merge.merge c a b d = (Merge.merge c a.1 b.1 d, Merge.merge c a.2 b.2 d) :=
  rfl

private def bothBranches {α : Type} [Merge α] (c : Tm) (yes no : EM α) (st : Eff)
    (d : Nat)
    : α × Eff :=
  let (a, s) := yes {st with pc := andL [st.pc,c] d} d
  let (b, s') := no {s with pc := andL [st.pc, notT c d] d} d
  (Merge.merge c a b d, {s' with pc := st.pc})

private theorem sif_cases {α : Type} [Merge α] (c : Tm) (yes no : EM α) (st : Eff)
    : sif c yes no st d
      = match c with
        | .bool true => yes st d
        | .bool false => no st d
        | _ => bothBranches c yes no st d := by
  cases c <;> first | rfl | rename_i b; cases b <;> rfl

theorem wf_sif {α : Type} [Merge α] {ss c} {P : α → Prop} {yes no : EM α}
    (hc : TmWF I B D c .bool) (hy : EffectWF I B D ss P yes) (hn : EffectWF I B D ss P no)
    (merge : ∀ a b, P a → P b → P (Merge.merge c a b D))
    : EffectWF I B D ss P (sif c yes no) := by
  intro st h; rw [sif_cases]; split
  · exact hy st h
  · exact hn st h
  · obtain ⟨ha,hs⟩ := hy _ (h.setPC (wf_two_and h.pc hc))
    obtain ⟨hb,hs'⟩ := hn _ (hs.setPC (wf_two_and h.pc (wf_not hc)))
    exact ⟨merge _ _ ha hb, hs'.setPC h.pc⟩

/-- The nonliteral branch executes both symbolic actions, but only the selected
branch contributes a concrete guard or any concrete sends. -/
theorem eval_sif_on {α β : Type} [Merge α] {n} {read : α → β} {c : Tm} {bit : Bool}
    {yes no : EM α} {a b ga gb sa sb} (hc : c.eval σ e = .bool bit)
    (hy : EffectSpec σ e d n read yes a ga sa) (hn : EffectSpec σ e d n read no b gb sb)
    (merge
      : ∀ st₁ st₂,
          let x := (yes st₁ d).1;
          let y := (no st₂ d).1
          read (Merge.merge c x y d) = if bit then read x else read y)
    : EffectSpec σ e d n read (sif c yes no) (if bit then a else b)
        (if bit then ga else gb) (if bit then sa else sb) := by
  intro st pc ok hpc hok; dsimp only; rw [sif_cases]; split
  · have bit' : bit = true := Value.bool.inj hc.symm
    simpa [bit'] using hy st pc ok hpc hok
  · have bit' : bit = false := Value.bool.inj hc.symm
    simpa [bit'] using hn st pc ok hpc hok
  · let yesPC := andL [st.pc,c] d
    let noPC := andL [st.pc, notT c d] d
    let r := yes {st with pc := yesPC} d
    let s := no {r.2 with pc := noPC} d
    have py : yesPC.eval σ e = .bool (pc && bit) := eval_two_and σ e d hpc hc
    have pn : noPC.eval σ e = .bool (pc && !bit) := eval_two_and σ e d hpc (by simp [hc, Value.neg])
    obtain ⟨ay,_,oy,sy⟩ := hy {st with pc := yesPC} _ _ py hok
    obtain ⟨an,_,on,sn⟩ := hn {r.2 with pc := noPC} _ _ pn oy
    change (pc = true → read (Merge.merge c r.1 s.1 d) = _) ∧ _
    refine ⟨?_, hpc, ?_, ?_⟩
    · intro enabled; rw [show read (Merge.merge c r.1 s.1 d) = _ from merge _ _]; cases bit <;> simp_all [r]
    · change s.2.ok.eval σ e = _; rw [on]; cases pc <;> cases bit <;> simp
    · change decodeSends σ e n s.2.sends = _; rw [sn]; change decodeSends σ e n r.2.sends ++ _ = _
      rw [sy]; cases pc <;> cases bit <;> simp

theorem eval_sif {α β : Type} [Merge α] {n} {read : α → β} {c : Tm} {bit : Bool}
    {yes no : EM α} {a b ga gb sa sb} (hc : c.eval σ e = .bool bit)
    (hy : EffectSpec σ e d n read yes a ga sa) (hn : EffectSpec σ e d n read no b gb sb)
    (merge : ∀ x y, read (Merge.merge c x y d) = if bit then read x else read y)
    : EffectSpec σ e d n read (sif c yes no) (if bit then a else b)
        (if bit then ga else gb) (if bit then sa else sb) :=
  eval_sif_on σ e d hc hy hn (fun _ _ => merge _ _)

theorem wf_swhen {ss c} {yes : EM Unit} (hc : TmWF I B D c .bool)
    (hy : EffectWF I B D ss (fun _ => True) yes)
    : EffectWF I B D ss (fun _ => True) (swhen c yes) :=
  wf_sif hc hy (fun _ h => ⟨trivial,h⟩) (by simp)

theorem eval_swhen {n c bit} {yes : EM Unit} {g out} (hc : c.eval σ e = .bool bit)
    (hy : EffectSpec σ e d n id yes () g out)
    : EffectSpec σ e d n id (swhen c yes) () (if bit then g else true)
        (if bit then out else []) := by
  have no : EffectSpec σ e d n id (pure () : EM Unit) () true [] := by
    intro st pc ok hpc hok; refine ⟨fun _ => rfl,hpc,?_,?_⟩
    · change st.ok.eval σ e = _; simpa using hok
    · simp; rfl
  simpa [swhen] using eval_sif σ e d hc hy no (fun _ _ => Subsingleton.elim ..)

/-! GenLib uses raw option constructors, indexed bits, column stores and slices rather
than extra named operators for these cases. The laws below apply to those terms directly. -/

theorem wf_mergeUnit {c : Tm} (a b : Unit) : Merge.merge c a b D = () := rfl

theorem wf_mergePair {α β : Type} [Merge α] [Merge β] {P : α → Prop} {Q : β → Prop}
    {c : Tm} {a b : α × β} (hp : P (Merge.merge c a.1 b.1 D))
    (hq : Q (Merge.merge c a.2 b.2 D))
    : P (Merge.merge c a b D).1 ∧ Q (Merge.merge c a b D).2 :=
  ⟨hp,hq⟩

@[simp]
theorem eval_none (unused : Tm) : optionValue σ e ⟨.bool false, unused⟩ = none := rfl

@[simp]
theorem eval_some (t : Tm) : optionValue σ e ⟨.bool true,t⟩ = some (t.eval σ e) := rfl

theorem wf_option {t s} (flag : Bool) (ht : TmWF I B D t s)
    : OptWF I B D s ⟨.bool flag,t⟩ :=
  ⟨.bool,ht⟩

theorem option_isSome (o : SOpt Tm)
    : (optionValue σ e o).isSome = (o.isSome.eval σ e).b := by
  unfold optionValue; cases (o.isSome.eval σ e).b <;> rfl

theorem option_map (o : SOpt Tm) (f : Tm → GM Tm) (g : Value → Value)
    (h : (f o.val d).eval σ e = g (o.val.eval σ e))
    : optionValue σ e ⟨o.isSome,f o.val d⟩ = (optionValue σ e o).map g := by
  unfold optionValue; cases (o.isSome.eval σ e).b <;> simp [h]

theorem wf_optionMap {o s r} (h : OptWF I B D s o) (f : Tm → GM Tm)
    (hf : ∀ t, TmWF I B D t s → TmWF I B D (f t D) r)
    : OptWF I B D r ⟨o.isSome,f o.val D⟩ :=
  ⟨h.flag,hf _ h.val⟩

theorem option_code_nat (o : SOpt Tm) (k : Nat) (h : o.val.eval σ e = .int k)
    : decodeOpt (num σ e (o.code d)) = (optionValue σ e o).map (fun v => v.i.toNat) := by
  cases hp : (o.isSome.eval σ e).b <;> simp [num, optionValue, decodeOpt, hp, h, Value.i]

theorem wf_mem {s} (hs : BitsWF I B D s) {i : Nat} (hi : i < s.size)
    : TmWF I B D s[i]! .bool :=
  hs _ (by simp [getElem!_pos, hi])

theorem wf_card {s} (hs : BitsWF I B D s) : TmWF I B D (countT s D) .int := wf_count hs

theorem wf_setIsEmpty {s} (hs : BitsWF I B D s)
    : TmWF I B D (notT (SSet.nonempty s D) D) .bool :=
  wf_not (wf_nonempty hs)

theorem decode_setIsEmpty (s : SSet) (hs : ∀ t ∈ s, (t.eval σ e).hasSort .bool)
    : (notT (SSet.nonempty s d) d).eval σ e = .bool (decide (decodeSet σ e s = ∅)) := by
  have p := decode_nonempty σ e d s
  have hz : (decodeSet σ e s = ∅) ↔ ¬ (decodeSet σ e s).Nonempty := by
    constructor
    · rintro he ⟨i,hi⟩; simp [he] at hi
    · intro he; ext i; simp only [CCF.Finset.notMem_empty, iff_false]; exact fun hi => he ⟨i,hi⟩
  change (notT (orL s.toList d) d).eval σ e = _
  rw [eval_not, eval_or_bool σ e d _ (by simpa using hs)]
  change Value.bool (!(s.toList.any fun t => (t.eval σ e).b)) = _
  change ((orL s.toList d).eval σ e).b = _ at p; rw [eval_or] at p
  simp [p, hz]

@[simp]
theorem represents_empty (arrays : Array Tm) (off : Tm) (f : Nat)
    : Represents σ e ⟨arrays,off,.int 0⟩ f [] :=
  ⟨rfl, by simp⟩

theorem wf_emptyList (ss : Array Srt)
    : ListWF I B D ss ⟨ss.map (fun s => zeroArr (.arr s) D),.int 0,.int 0⟩ := by
  refine ⟨.int,.int,⟨by simp,?_⟩⟩; intro i hi; have h : i < ss.size := by simpa using hi
  simp [getElem!_pos, h]; apply wf_zeroArr

theorem head_represents {l f x xs} (h : Represents σ e l f (x :: xs))
    : (l.getF (.int 0) f d).eval σ e = x := by
  rw [eval_getF]; exact h.2 0 (by simp)

theorem last_represents {l f x xs} (h : Represents σ e l f (xs ++ [x]))
    : (l.getF (addK l.len (-1) d) f d).eval σ e = x := by
  have hl := h.1; simp at hl
  rw [eval_getF]; change cell σ e l f ((addK l.len (-1) d).eval σ e).i = x
  rw [eval_addK]; change cell σ e l f (num σ e l.len + (-1)) = x
  rw [hl]; simpa [Int.add_assoc] using h.2 xs.length (by simp)

/-- Updating one field uses `store` at the backing offset, without changing any other index. -/
theorem store_represents {l f xs} (h : Represents σ e l f xs) (i : Nat) (v : Tm)
    (hf : f < l.arrs.size)
    : let t := store l.arrs[f]! (addT l.off (.int i) d) v d
      Represents σ e {l with arrs := l.arrs.set! f t} f (xs.set i (v.eval σ e)) := by
  refine ⟨by simpa using h.1, ?_⟩; intro j hj
  have hj' : j < xs.length := by simpa using hj
  simp [cell, Array.set!_eq_setIfInBounds, getElem!_pos, hf, num, List.getElem_set]
  by_cases eq : i = j
  · subst i; simp
  · simp [eq, show (j : Int) ≠ i by omega]; simpa [cell, getElem!_pos, hf, num] using h.2 j hj'

theorem slice_represents {l f xs} (h : Represents σ e l f xs) (start count : Nat)
    : Represents σ e ((l.drop (.int start) d).take (.int count) d) f
        ((xs.drop start).take count) :=
  take_represents σ e d (drop_represents σ e d h (.int start) start rfl) (.int count)
    count rfl

/-- All rows in the visible slice, in logical (not backing-array) order. -/
def rowsOf (l : SList) : List (Array Value) :=
  (List.range (num σ e l.len).toNat).map (fun i : Nat => rowAt σ e l i)

@[simp]
theorem rowsOf_length (l : SList) : (rowsOf σ e l).length = (num σ e l.len).toNat := by
  simp [rowsOf]

@[simp]
theorem rowAt_width (l : SList) (i : Int) : (rowAt σ e l i).size = l.arrs.size := by
  simp [rowAt, evalFields]

theorem rowAt_field (l : SList) (i : Int) {f : Nat} (hf : f < l.arrs.size)
    : (rowAt σ e l i)[f]! = cell σ e l f i := by
  simp [rowAt, evalFields, cell, hf, getElem!_pos]

theorem represents_rowsOf (l : SList) {f : Nat} (hf : f < l.arrs.size)
    (hn : 0 ≤ num σ e l.len)
    : Represents σ e l f ((rowsOf σ e l).map fun row => row[f]!) := by
  refine ⟨by simp; omega, fun i hi => ?_⟩
  simp [rowsOf, rowAt_field σ e _ _ hf]

theorem rowsOf_append {ss a b} (ha : ListWF I B D ss a) (hb : ListWF I B D ss b)
    (nonzero : 0 < ss.size) (na : 0 ≤ num σ e a.len) (nb : 0 ≤ num σ e b.len)
    : rowsOf σ e (a.append b D) = rowsOf σ e a ++ rowsOf σ e b := by
  let rs := rowsOf σ e a ++ rowsOf σ e b
  have hw := (wf_append ha hb).width
  have cols (f : Nat) (hf : f < ss.size) : Represents σ e (a.append b D) f (rs.map fun row => row[f]!) := by
    simpa [rs]
      using append_represents σ e ha hb hf (represents_rowsOf σ e a (ha.width ▸ hf) na)
        (represents_rowsOf σ e b (hb.width ▸ hf) nb)
  have hl := (cols 0 nonzero).1; simp only [List.length_map] at hl
  change rowsOf σ e (a.append b D) = rs
  apply List.ext_getElem
  · simp [hl]
  · intro j hj hj'; have row : (rowsOf σ e (a.append b D))[j] = rowAt σ e (a.append b D) j := by simp [rowsOf]
    rw [row]; apply Array.ext
    · have hsize (l : SList) (v : Array Value) (hv : v ∈ rowsOf σ e l) : v.size = l.arrs.size := by
        simp [rowsOf] at hv; obtain ⟨_,_,rfl⟩ := hv; simp
      have hm : rs[j] ∈ rs := List.getElem_mem ..
      rcases List.mem_append.mp hm with hm | hm <;> simp only [rowAt_width, hw]
      · rw [hsize a _ hm, ha.width]
      · rw [hsize b _ hm, hb.width]
    · intro f h₁ h₂
      have hf : f < ss.size := by simpa [hw] using h₁
      have w := (cols f hf).2 j (by simpa using hj')
      rw [← getElem!_pos _ f h₁, rowAt_field σ e _ _ (hw ▸ hf)]
      simpa [getElem!_pos, h₂] using w

theorem decodeLog_append {n a b} (ha : LogEnc I B D σ e n a) (hb : LogEnc I B D σ e n b)
    : decodeLog σ e n (a.append b D) = decodeLog σ e n a ++ decodeLog σ e n b := by
  have dec (l : SList) : decodeLog σ e n l = (rowsOf σ e l).map (decodeEntry n) := by simp [decodeLog, rowsOf, List.map_map, Function.comp_def]
  simp only [dec, rowsOf_append σ e ha.wf hb.wf (by simp [Ctx.entrySrts]; omega) ha.length.2 hb.length.2, List.map_append]

theorem wf_storeField {ss l f v} (h : ListWF I B D ss l) (hf : f < ss.size)
    (hv : TmWF I B D v ss[f]!) (i : Nat)
    : let t := store l.arrs[f]! (addT l.off (.int i) D) v D
      ListWF I B D ss {l with arrs := l.arrs.set! f t} := by
  refine ⟨h.off, h.len, ⟨by simp [Array.set!_eq_setIfInBounds, h.width], ?_⟩⟩; intro j hj
  have hj' : j < ss.size := by simpa using hj
  have ja := h.width ▸ hj'
  simp [Array.set!_eq_setIfInBounds, getElem!_pos, ja, hj', Array.getElem_setIfInBounds]
  split
  · rename_i he; subst j; simpa [getElem!_pos, hf, ja] using wf_store (h.array hf) (wf_add h.off (.int (x := i))) hv
  · simpa [getElem!_pos, ja, hj'] using h.array hj'

theorem wf_slice {ss l} (h : ListWF I B D ss l) (start count : Nat)
    : ListWF I B D ss ((l.drop (.int start) D).take (.int count) D) :=
  wf_take (wf_drop h .int) .int

/-- The shared row decoder uses exactly the encoder's `entryRecord` layout. -/
theorem eval_entryRecord (n : Nat) (entry : Model.Node.Entry) (t : Tm)
    (ht : t.eval σ e = .int entry.term)
    : evalFields σ e (entryRecord ⟨n⟩ t entry.content) = entryFields n entry := by
  apply Array.ext
  · simp [evalFields, entryRecord, entryFields, Ctx.bitsOf, Ctx.nodes, E_RC_START, E_CFG_START]; omega
  · intro j h₁ h₂
    have bound : j < 4+n+n := by simpa [entryFields, E_CFG_START, E_RC_START] using h₂
    have four : ∀ (i : Nat), i < 4 → i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by omega
    by_cases small : j < 4
    · rcases four j small with rfl | rfl | rfl | rfl
      all_goals simp (disch := omega) [evalFields, entryRecord, Ctx.bitsOf, Ctx.nodes, entryFields,
        E_TERM, E_SIG, E_REQ, E_HAS_CFG, E_RC_START, E_CFG_START, ht] <;> cases entry.content <;> rfl
    · have h0 : j ≠ 0 := by omega
      have h1 : j ≠ 1 := by omega
      have h2 : j ≠ 2 := by omega
      have h3 : j ≠ 3 := by omega
      by_cases cfg : j < 4+n
      all_goals simp [evalFields, entryRecord, Ctx.bitsOf, Ctx.nodes, entryFields, Array.getElem_append,
        E_TERM, E_SIG, E_REQ, E_HAS_CFG, E_RC_START, E_CFG_START, h0,h1,h2,h3,small,cfg, Nat.sub_sub, show j - 4 < n ↔ j < 4+n by omega] <;> rfl

theorem entryFields_masked {n entry} (h : EntryWithin n entry)
    : EntryMasked n (entryFields n entry) := by
  simp [EntryMasked, decodeEntry_entryFields n entry h]

theorem NodeEnc.wf {n limit s} (h : NodeEnc I B D σ e n limit s) : NodeWF I B D n s := by
  have tab {xs : Array Tm} {r : Srt} (hv : VecEnc I B D σ e n r xs) : FieldsWF I B D (Array.replicate n r) xs := by
    obtain ⟨w,hx⟩ := hv; refine ⟨by simpa using w, ?_⟩; intro i hi
    have hn : i < n := by simpa using hi
    have hw := w ▸ hn
    simpa [getElem!_pos, hn, hw] using (hx xs[i] (Array.getElem_mem ..)).wf
  exact ⟨h.log.wf, fun t ht => (h.integers t ht).wf, fun t ht => (h.flags t ht).wf,
    fun xs hx => tab (h.peers xs hx).1, fun xs hx => tab (h.votes xs hx)⟩

theorem NodeEnc.widths {n l l' a b} (ha : NodeEnc I B D σ e n l a)
    (hb : NodeEnc I B D σ e n l' b)
    : NodeWidths a b := by
  exact ⟨
    ha.log.wf.width.trans hb.log.wf.width.symm,
    ((ha.peers _ (by simp)).1.1).trans ((hb.peers _ (by simp)).1.1).symm,
    ((ha.peers _ (by simp)).1.1).trans ((hb.peers _ (by simp)).1.1).symm,
    (ha.votes _ (by simp)).1.trans (hb.votes _ (by simp)).1.symm,
    (ha.votes _ (by simp)).1.trans (hb.votes _ (by simp)).1.symm
  ⟩

/-! Extensional versions of the list iterators: model callbacks consume ordinary rows. -/

theorem FieldsWF.eval_under {ss ts d' e'} (h : FieldsWF I B d ss ts)
    (ext : Under d e d' e')
    : evalFields σ e' ts = evalFields σ e ts := by
  apply Array.ext; simp [evalFields]; intro i hi _
  have ht : i < ts.size := by simpa [evalFields] using hi
  have hw := h.field i (h.width ▸ ht)
  simpa [evalFields, getElem!_pos, ht] using ext.eval σ hw

private theorem at_getRow {ss l} (h : ListWF I B d ss l) (i : Int)
    : let env := assign e d (.int i)
      evalFields σ env (l.get (boundVar d .int) (d + 1)) = rowAt σ e l i := by
  have ext := (Under.refl e d).child (.int i)
  simp only [eval_get, rowAt, h.arrays.eval_under σ e d ext, num, ext.eval σ h.off, eval_boundVar, assign_here, int_i]

theorem eval_listAny_rows {ss l q} {pred : Array Value → Bool} (h : ListWF I B d ss l)
    (hp : RowModel σ d e q (fun row => .bool (pred row)))
    : ((l.any q d).eval σ e).b = (rowsOf σ e l).any pred := by
  rw [eval_listAny]
  have probe (i : Int) : (atBound σ e d (fun k => do q (← l.get k)) i).b = pred (rowAt σ e l i) := by
    simp only [atBound, reader_bind, hp ((Under.refl e d).child _), at_getRow σ e d h]; rfl
  simp [probe, slots, rowsOf, Function.comp_def]

theorem eval_listAll_rows {ss l q} {pred : Array Value → Bool} (h : ListWF I B d ss l)
    (hp : RowModel σ d e q (fun row => .bool (pred row)))
    : ((l.all q d).eval σ e).b = (rowsOf σ e l).all pred := by
  rw [eval_listAll]
  have probe (i : Int) : (atBound σ e d (fun k => do q (← l.arrs.mapM (select · k))) i).b =
      pred ((evalFields σ e l.arrs).map (fun v => v.atIdx i)) := by
    have ext := (Under.refl e d).child (.int i)
    simp only [atBound, reader_bind, hp ext, reader_arrayMap]
    have he := h.arrays.eval_under σ e d ext
    change pred _ = pred _; apply congrArg pred
    rw [← he]; simp [evalFields, Array.map_map, Function.comp_def]
  simp [probe, slots, rowsOf, rowAt, Function.comp_def]

theorem eval_findIdx_rows {ss l p} {pred : Array Value → Int → Bool}
    (h : ListWF I B d ss l) (base : Int)
    (hp
      : ∀ {d' e' r t i},
          Under d e d' e'
          → t.eval σ e' = .int i
          → (p r t d').eval σ e' = .bool (pred (evalFields σ e' r) i))
    : optionValue σ e (l.findIdx? base p d)
      = ((List.range (rowsOf σ e l).length).find?
          fun j : Nat =>
            pred (rowAt σ e l j) (j + base)).map
          (fun j : Nat => .int (j + base)) := by
  rw [eval_findIdx]; have probe (i : Int) : (atBound σ e d (fun k => do p (← l.get k) (← addK k base)) i).b =
      pred (rowAt σ e l i) (i+base) := by
    have ext := (Under.refl e d).child (.int i)
    have hk : (boundVar d .int).eval σ (assign e d (.int i)) = .int i := by simp
    simp only [atBound, reader_bind, hp ext (eval_addK_int σ _ _ hk base), at_getRow σ e d h]; rfl
  simp [probe, slots, List.find?_map, Function.comp_def]

/-! Compositional callback contracts, including captures under a surrounding binder. -/

theorem Under.trans {d₀ d₁ d₂ e₀ e₁ e₂} (h : Under d₀ e₀ d₁ e₁) (h' : Under d₁ e₁ d₂ e₂)
    : Under d₀ e₀ d₂ e₂ :=
  ⟨
    Nat.le_trans h.depth h'.depth,
    fun i hi => (h'.agree i (Nat.lt_of_lt_of_le hi h.depth)).trans (h.agree i hi)
  ⟩

theorem MaskModel.lift {d d' e e' l mask} (h : MaskModel σ d e l mask)
    (ext : Under d e d' e')
    : MaskModel σ d' e' l mask :=
  fun ext' => h (ext.trans ext')

theorem RowsModel.lift {d d' e e' l rows} (h : RowsModel σ d e l rows)
    (ext : Under d e d' e')
    : RowsModel σ d' e' l rows :=
  fun ext' => h (ext.trans ext')

theorem maskModel_filter {l q mask rows} {pred : Array Value → Bool}
    (hm : MaskModel σ d e l mask) (hr : RowsModel σ d e l rows)
    (hp : RowModel σ d e q (fun row => .bool (pred row)))
    : MaskModel σ d e (l.filter q) (fun i => mask i && pred (rows i)) := by
  intro d' e' k i ext hk
  exact eval_two_and σ e' d' (hm ext hk) ((hp ext).trans (congrArg (fun r => Value.bool (pred r)) (hr ext hk)))

theorem maskModel_drop {l mask} (hm : MaskModel σ d e l mask) {n : Tm}
    (hn : TmWF I B d n .int)
    : MaskModel σ d e (l.drop n)
        (fun i =>
          mask i
          && decide
              (num σ e n ≤ (List.range i.toNat).countP (fun j : Nat => mask j))) := by
  intro d' e' k i ext hk
  apply eval_two_and σ e' d' (hm ext hk)
  simp [eval_rankAt σ e' d' (hm.lift σ ext), num, ext.eval σ hn, hk]

theorem rowsModel_filter {l rows} (hr : RowsModel σ d e l rows) (q : Array Tm → GM Tm)
    : RowsModel σ d e (l.filter q) rows :=
  hr

theorem rowsModel_drop {l rows} (hr : RowsModel σ d e l rows) (n : Tm)
    : RowsModel σ d e (l.drop n) rows :=
  hr

end Consensus.MidTrace.Proofs.PureLists
