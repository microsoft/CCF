module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Encoder.GenModel
public import MidTrace.Proofs.GenLib

import all MidTrace.Proofs.GenLib

public section

/-!
# Semantics of the symbolic node model

Peer frontiers are finite arrays in the IR but total functions in the concrete
model. The decoder uses zero outside the universe, as does witness decoding.
Transitions compare those functions only on represented IDs.

The semantic checks distinguish DAG ordering, memo result sorts, and
binder scope. In particular, a valid closed reference need not be independent
of a binder environment unless that scope property is established separately.
-/

namespace Consensus.MidTrace.Proofs.GenModel

open Gen GenLib IrSem
open Model.Node (Entry Input Message NodeState RequestVoteRequest RequestVoteResponse Role
  )

private def decodeSet (n : Nat) (bit : Nat → Bool) : CCF.Finset Nat :=
  CCF.Finset.ofList ((List.range n).filter bit)

def decodeEntry (n : Nat) (fields : Array IrVal) : Entry :=
  {
    term := fields[E_TERM]!.asInt.toNat
    content :=
      if fields[E_SIG]!.asBool then
        .signature
      else
        .transaction fields[E_REQ]!.asInt.toNat
          {
            configuration :=
              if fields[E_HAS_CFG]!.asBool then
                some (decodeSet n fun i => fields[E_CFG_START + i]!.asBool)
              else
                none
            retirementConfirmations :=
              decodeSet n fun i => fields[E_RC_START n + i]!.asBool
          }
  }

def EntryWithin (n : Nat) (e : Entry) : Prop :=
  (∀ i ∈ e.content.metadata.configuration.getD ∅, i < n)
  ∧ ∀ i ∈ e.content.metadata.retirementConfirmations, i < n

def InputWithin (n : Nat) : Input → Prop
  | .append entries =>
      ∀ batch ∈ entries,
        EntryWithin n ⟨0, batch.content⟩ ∧ ∀ peer ∈ batch.flushes, peer.1 < n
  | .sendEntries peer _ => peer < n
  | .initAsBackup entries => ∀ e ∈ entries, EntryWithin n e
  | .timeout _ | .nominateSuccessor => True

theorem decodeEntry_within (n : Nat) (fields : Array IrVal)
    : EntryWithin n (decodeEntry n fields) := by
  have memBelow (bit : Nat → Bool) (i : Nat) (h : i ∈ decodeSet n bit) : i < n := by
    exact List.mem_range.mp (List.mem_filter.mp (CCF.Finset.mem_ofList.mp h)).1
  unfold EntryWithin decodeEntry
  split
  · simp [Model.Node.EntryContent.metadata]
  · constructor
    · intro i hi
      simp only [Model.Node.EntryContent.metadata] at hi
      split at hi
      · exact memBelow _ _ hi
      · simp at hi
    · exact memBelow _

def entryFields (n : Nat) (e : Entry) : Array IrVal :=
  let metadata := e.content.metadata
  let request : Int :=
    match e.content with
    | .signature => 0
    | .transaction id _ => id
  #[
    .int e.term,
    .bool e.content.isSignature,
    .int request,
    .bool metadata.configuration.isSome
  ]
  ++ (Array.range n).map (fun i => .bool (decide (i ∈ metadata.configuration.getD ∅)))
  ++ (Array.range n).map (fun i => .bool (decide (i ∈ metadata.retirementConfirmations)))

private theorem decodeSet_of_within {n : Nat} {s : CCF.Finset Nat} (h : ∀ i ∈ s, i < n)
    : decodeSet n (fun i => decide (i ∈ s)) = s := by
  apply CCF.Finset.ext
  intro i
  simp only [decodeSet, CCF.Finset.mem_ofList, List.mem_filter, List.mem_range, decide_eq_true_eq]
  exact ⟨And.right, fun hi => ⟨h i hi, hi⟩⟩

private theorem entryFields_header (n : Nat) (e : Entry) {i : Nat} (hi : i < 4)
    : (entryFields n e)[i]!
      = (#[
            .int e.term,
            .bool e.content.isSignature,
            .int
              (match e.content with
                | .signature => 0
                | .transaction id _ => id),
            .bool e.content.metadata.configuration.isSome
          ]
          : Array IrVal)[i]! := by
  rw [getElem!_pos, getElem!_pos]
  · simp [entryFields, hi]
  · simpa using hi
  · simp [entryFields]
    omega

private theorem entryFields_config (n : Nat) (e : Entry) {i : Nat} (hi : i < n)
    : (entryFields n e)[E_CFG_START + i]!
      = .bool (decide (i ∈ e.content.metadata.configuration.getD ∅)) := by
  rw [getElem!_pos]
  · simp [entryFields, E_CFG_START, hi]
  · simp [entryFields, E_CFG_START]
    omega

private theorem entryFields_retirement (n : Nat) (e : Entry) {i : Nat} (hi : i < n)
    : (entryFields n e)[E_RC_START n + i]!
      = .bool (decide (i ∈ e.content.metadata.retirementConfirmations)) := by
  rw [getElem!_pos]
  · simp [entryFields, E_RC_START, E_CFG_START, Array.getElem_append,
      show ¬4 + n + i < 4 by omega, show 4 + n + i - 4 = n + i by omega]
  · simp [entryFields, E_RC_START, E_CFG_START]
    omega

theorem decodeEntry_entryFields {n : Nat} {e : Entry} (h : EntryWithin n e)
    : decodeEntry n (entryFields n e) = e := by
  obtain ⟨term, content⟩ := e
  have header (i : Nat) (hi : i < 4) := entryFields_header n (⟨term, content⟩ : Entry) hi
  unfold decodeEntry
  rw [header E_TERM (by decide), header E_SIG (by decide),
    header E_REQ (by decide), header E_HAS_CFG (by decide)]
  cases content with
  | signature =>
      simp [E_TERM, E_SIG, Model.Node.EntryContent.isSignature, IrVal.asInt, IrVal.asBool]
  | transaction id metadata =>
      have config :
          decodeSet n
            (fun i =>
              ((entryFields n ⟨term, .transaction id metadata⟩)[E_CFG_START + i]!).asBool) =
            metadata.configuration.getD ∅ := by
        rw [← decodeSet_of_within (show ∀ i ∈ metadata.configuration.getD ∅, i < n from h.1)]
        apply CCF.Finset.ext
        intro i
        simp only [decodeSet, CCF.Finset.mem_ofList, List.mem_filter, List.mem_range]
        by_cases hi : i < n
        · simp [hi, entryFields_config n ⟨term, .transaction id metadata⟩ hi,
            Model.Node.EntryContent.metadata, IrVal.asBool, decide_eq_true_eq]
          exact Iff.of_eq decide_eq_true_eq
        · simp [hi]
      have retirement :
          decodeSet n
            (fun i =>
              ((entryFields n ⟨term, .transaction id metadata⟩)[E_RC_START n + i]!).asBool) =
            metadata.retirementConfirmations := by
        rw [← decodeSet_of_within (show ∀ i ∈ metadata.retirementConfirmations, i < n from h.2)]
        apply CCF.Finset.ext
        intro i
        simp only [decodeSet, CCF.Finset.mem_ofList, List.mem_filter, List.mem_range]
        by_cases hi : i < n
        · simp [hi, entryFields_retirement n ⟨term, .transaction id metadata⟩ hi,
            Model.Node.EntryContent.metadata, IrVal.asBool, decide_eq_true_eq]
          exact Iff.of_eq decide_eq_true_eq
        · simp [hi]
      cases metadata with
      | mk cfg ret =>
          cases cfg
          · simp [E_TERM, E_REQ, E_SIG, E_HAS_CFG, Model.Node.EntryContent.isSignature,
              Model.Node.EntryContent.metadata, IrVal.asInt, IrVal.asBool]
            exact retirement
          · simp [E_TERM, E_REQ, E_SIG, E_HAS_CFG, Model.Node.EntryContent.isSignature,
              Model.Node.EntryContent.metadata, IrVal.asInt, IrVal.asBool]
            exact ⟨config, retirement⟩

private theorem entryRecord_fields_of_eval (ir : Ir) (assign : Nat → IrVal) (c : Ctx)
    (e : Entry) (t : Tm) (hv : evalClosed ir assign t = .int e.term)
    : (entryRecord c t e.content).map (evalClosed ir assign) = entryFields c.n e := by
  obtain ⟨term, content⟩ := e
  unfold entryRecord entryFields Ctx.bitsOf Ctx.nodes
  rw [List.toArray_range]
  simp only [Array.map_append, Array.map_map, Function.comp_def]
  cases content <;>
    simp [evalClosed, evalTm.eq_1, evalTm.eq_2, show evalTm ir assign (fun _ => .int 0) t = .int term from hv]

private theorem entryRecord_fields (ir : Ir) (assign : Nat → IrVal) (c : Ctx) (e : Entry)
    : (entryRecord c (.int e.term) e.content).map (evalClosed ir assign)
      = entryFields c.n e :=
  entryRecord_fields_of_eval ir assign c e (.int e.term)
    (by simp [evalClosed, evalTm.eq_2])

/-- Every field has its canonical sort and value, including unused variant fields. -/
def EntryMasked (n : Nat) (fields : Array IrVal) : Prop :=
  entryFields n (decodeEntry n fields) = fields

theorem entryMasked_eq_iff {n : Nat} {a b : Array IrVal} (ha : EntryMasked n a)
    (hb : EntryMasked n b)
    : a = b ↔ decodeEntry n a = decodeEntry n b :=
  ⟨congrArg _, fun h => ha.symm.trans ((congrArg (entryFields n) h).trans hb)⟩

private theorem mem_decodeSet {n i : Nat} {bit : Nat → Bool}
    : i ∈ decodeSet n bit ↔ i < n ∧ bit i = true := by
  simp only [decodeSet, CCF.Finset.mem_ofList, List.mem_filter, List.mem_range]

private theorem entrySrts_size (c : Ctx) : c.entrySrts.size = E_RC_START c.n + c.n := by
  simp [Ctx.entrySrts, E_RC_START, E_CFG_START]
  omega

private theorem entryFields_size (n : Nat) (e : Entry)
    : (entryFields n e).size = E_RC_START n + n := by
  simp [entryFields, E_RC_START, E_CFG_START, Nat.add_assoc]

private theorem entrySrts_at (c : Ctx) {i : Nat} (hi : i < c.entrySrts.size)
    : c.entrySrts[i]! = if i = E_TERM ∨ i = E_REQ then .int else .bool := by
  unfold Ctx.entrySrts at *
  rw [getElem!_pos _ i hi, Array.getElem_append]
  by_cases h : i < 4
  · have cases : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by omega
    rcases cases with rfl | rfl | rfl | rfl <;> rfl
  · have nz : i ≠ E_TERM ∧ i ≠ E_REQ := by simp [E_TERM, E_REQ]; omega
    simp [h, nz.1, nz.2]

private def maskField (n i : Nat) (row : Array IrVal) : IrVal :=
  if i = E_TERM ∨ i = E_SIG then
    row[i]!
  else if !row[E_SIG]!.asBool
          && (if E_CFG_START ≤ i ∧ i < E_RC_START n then
                row[E_HAS_CFG]!.asBool
              else
                true) then
    row[i]!
  else if i = E_REQ then
    .int 0
  else
    .bool false

private def RawEntry (c : Ctx) (row : Array IrVal) : Prop :=
  row.size = c.entrySrts.size
  ∧ ∀ i < c.entrySrts.size,
      (row[i]!).hasSort c.entrySrts[i]! ∧ (row[i]!).inBounds (some 0) none

private theorem RawEntry.boolEq {c : Ctx} {row : Array IrVal} {i : Nat}
    (h : RawEntry c row) (hidx : i < c.entrySrts.size)
    (hi : i ≠ E_TERM ∧ i ≠ E_REQ)
    : row[i]! = .bool row[i]!.asBool := by
  have hs := (h.2 i hidx).1
  rw [entrySrts_at c hidx, ite_eq_right (by simp [hi.1, hi.2])] at hs
  generalize row[i]! = v at hs ⊢
  cases v with
  | bool _ => rfl
  | int _ | arr _ => exact False.elim hs

private theorem RawEntry.intEq {c : Ctx} {row : Array IrVal} {i : Nat}
    (h : RawEntry c row) (hidx : i < c.entrySrts.size)
    (hi : i = E_TERM ∨ i = E_REQ)
    : row[i]! = .int row[i]!.asInt.toNat := by
  obtain ⟨hs, hb⟩ := h.2 i hidx
  rw [entrySrts_at c hidx, ite_eq_left hi] at hs
  generalize row[i]! = v at hs hb ⊢
  cases v with
  | int x =>
      have hn : 0 ≤ x := by simpa [IrVal.inBounds] using hb.1
      exact congrArg IrVal.int (Int.toNat_of_nonneg hn).symm
  | bool _ | arr _ => exact False.elim hs

private theorem maskField_eq_entryFields {c : Ctx} {row : Array IrVal}
    (h : RawEntry c row) (i : Nat) (hi : i < c.entrySrts.size)
    : maskField c.n i row = (entryFields c.n (decodeEntry c.n row))[i]! := by
  let e := decodeEntry c.n row
  let sg := row[E_SIG]!.asBool
  let cfg := row[E_HAS_CFG]!.asBool
  let cfgSet := decodeSet c.n fun j => row[E_CFG_START + j]!.asBool
  let retSet := decodeSet c.n fun j => row[E_RC_START c.n + j]!.asBool
  have content : e.content =
      if sg then .signature
      else .transaction row[E_REQ]!.asInt.toNat
        ⟨if cfg then some cfgSet else none, retSet⟩ := rfl
  have sigEq : e.content.isSignature = sg := by rw [content]; cases sg <;> rfl
  have cfgEq : e.content.metadata.configuration.getD ∅ = if !sg && cfg then cfgSet else ∅ := by
    rw [content]
    cases sg <;> cases cfg <;> rfl
  have markerEq : e.content.metadata.configuration.isSome = (!sg && cfg) := by
    rw [content]
    cases sg <;> cases cfg <;> rfl
  have reqEq : (match e.content with | .signature => 0 | .transaction id _ => (id : Int)) =
      if sg then 0 else (row[E_REQ]!.asInt.toNat : Int) := by
    rw [content]
    cases sg <;> rfl
  have retEq : e.content.metadata.retirementConfirmations = if sg then ∅ else retSet := by
    rw [content]
    cases sg <;> rfl
  have hiTerm : E_TERM < c.entrySrts.size := by rw [entrySrts_size]; simp [E_TERM, E_RC_START, E_CFG_START]; omega
  have hiSig : E_SIG < c.entrySrts.size := by rw [entrySrts_size]; simp [E_SIG, E_RC_START, E_CFG_START]; omega
  have hiReq : E_REQ < c.entrySrts.size := by rw [entrySrts_size]; simp [E_REQ, E_RC_START, E_CFG_START]; omega
  have hiCfg : E_HAS_CFG < c.entrySrts.size := by rw [entrySrts_size]; simp [E_HAS_CFG, E_RC_START, E_CFG_START]; omega
  have hterm := h.intEq hiTerm (Or.inl rfl)
  have hsig := h.boolEq hiSig (by decide)
  have hreq := h.intEq hiReq (Or.inr rfl)
  have hcfg := h.boolEq hiCfg (by decide)
  change maskField c.n i row = (entryFields c.n e)[i]!
  by_cases hh : i < E_CFG_START
  · have splitHeader : i = E_TERM ∨ i = E_SIG ∨ i = E_REQ ∨ i = E_HAS_CFG := by
      simp [E_TERM, E_SIG, E_REQ, E_HAS_CFG, E_CFG_START] at *
      omega
    rw [entryFields_header c.n e (show i < 4 from hh)]
    rcases splitHeader with rfl | rfl | rfl | rfl
    · rw [show maskField c.n E_TERM row = row[E_TERM]! by simp [maskField]]
      exact hterm
    · rw [show maskField c.n E_SIG row = row[E_SIG]! by simp [maskField]]
      change row[E_SIG]! = .bool e.content.isSignature
      rw [sigEq]
      exact hsig
    · change _ = IrVal.int (match e.content with | .signature => 0 | .transaction id _ => (id : Int))
      rw [reqEq]
      have hm : maskField c.n E_REQ row = (if !sg then row[E_REQ]! else .int 0) := by
        simp [maskField, E_TERM, E_SIG, E_REQ, E_CFG_START, sg]
      rw [hm, hreq]
      cases sg <;> rfl
    · change _ = IrVal.bool e.content.metadata.configuration.isSome
      rw [markerEq]
      have hm : maskField c.n E_HAS_CFG row = (if !sg then row[E_HAS_CFG]! else .bool false) := by
        simp [maskField, E_TERM, E_SIG, E_REQ, E_CFG_START, E_HAS_CFG, sg]
      rw [hm, hcfg]
      change (if !sg then IrVal.bool cfg else .bool false) = .bool (!sg && cfg)
      cases sg <;> rfl
  · by_cases hc : i < E_RC_START c.n
    · obtain ⟨j, rfl⟩ := Nat.exists_eq_add_of_le (Nat.le_of_not_gt hh)
      have hj : j < c.n := by unfold E_RC_START at hc; omega
      have hv := h.boolEq hi (by simp [E_TERM, E_REQ, E_CFG_START]; omega)
      rw [entryFields_config c.n e hj]
      have hmask : E_CFG_START ≤ E_CFG_START + j ∧ E_CFG_START + j < E_RC_START c.n :=
        ⟨Nat.le_add_right _ _, hc⟩
      have hheader : ¬ (E_CFG_START + j = E_TERM ∨ E_CFG_START + j = E_SIG) := by
        simp [E_CFG_START, E_TERM, E_SIG]
        omega
      have nr : E_CFG_START + j ≠ E_REQ := by simp [E_CFG_START, E_REQ]; omega
      unfold maskField
      rw [ite_eq_right hheader, ite_eq_left hmask, ite_eq_right nr, cfgEq]
      change (if !sg && cfg then row[E_CFG_START + j]! else .bool false) = _
      cases flag : !sg && cfg with
      | false => simp
      | true =>
          change row[E_CFG_START + j]! = .bool (decide (j ∈ cfgSet))
          have mem : (decide (j ∈ cfgSet)) = row[E_CFG_START + j]!.asBool := by
            rw [Bool.eq_iff_iff, decide_eq_true_eq]
            simp only [cfgSet, mem_decodeSet, hj, true_and]
          rw [mem]
          exact hv
    · obtain ⟨j, rfl⟩ := Nat.exists_eq_add_of_le (Nat.le_of_not_gt hc)
      rw [entrySrts_size] at hi
      have hj : j < c.n := by omega
      have hb : E_RC_START c.n + j < c.entrySrts.size := by rwa [entrySrts_size]
      have hv := h.boolEq hb (by simp [E_TERM, E_REQ, E_RC_START, E_CFG_START]; omega)
      have hout : ¬ E_RC_START c.n + j < E_RC_START c.n := by omega
      have hmask : ¬ (E_CFG_START ≤ E_RC_START c.n + j ∧ E_RC_START c.n + j < E_RC_START c.n) :=
        fun h => hout h.2
      rw [entryFields_retirement c.n e hj]
      have hheader : ¬ (E_RC_START c.n + j = E_TERM ∨ E_RC_START c.n + j = E_SIG) := by
        simp [E_RC_START, E_CFG_START, E_TERM, E_SIG]
        omega
      have nr : E_RC_START c.n + j ≠ E_REQ := by
        simp [E_RC_START, E_CFG_START, E_REQ]
        omega
      unfold maskField
      rw [ite_eq_right hheader, ite_eq_right hmask, ite_eq_right nr, retEq]
      change (if !sg && true then row[E_RC_START c.n + j]! else .bool false) = _
      cases sg with
      | true => simp
      | false =>
          change row[E_RC_START c.n + j]! = .bool (decide (j ∈ retSet))
          have mem : (decide (j ∈ retSet)) = row[E_RC_START c.n + j]!.asBool := by
            rw [Bool.eq_iff_iff, decide_eq_true_eq]
            simp only [retSet, mem_decodeSet, hj, true_and]
          rw [mem]
          exact hv

private theorem entryFields_typed (c : Ctx) (e : Entry) (i : Nat)
    (hi : i < c.entrySrts.size)
    : ((entryFields c.n e)[i]!).hasSort c.entrySrts[i]! := by
  have j := hi
  rw [entrySrts_size] at j
  rw [entrySrts_at c hi]
  by_cases header : i < E_CFG_START
  · rw [entryFields_header c.n e (show i < 4 from header)]
    have cases : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by
      simp [E_CFG_START] at header
      omega
    rcases cases with rfl | rfl | rfl | rfl <;> trivial
  · by_cases cfg : i < E_RC_START c.n
    · obtain ⟨k, rfl⟩ := Nat.exists_eq_add_of_le (Nat.le_of_not_gt header)
      have hk : k < c.n := by unfold E_RC_START at cfg; omega
      rw [entryFields_config c.n e hk]
      have no : ¬ (E_CFG_START + k = E_TERM ∨ E_CFG_START + k = E_REQ) := by
        simp [E_CFG_START, E_TERM, E_REQ]
        omega
      rw [ite_eq_right no]
      trivial
    · obtain ⟨k, rfl⟩ := Nat.exists_eq_add_of_le (Nat.le_of_not_gt cfg)
      have hk : k < c.n := by omega
      rw [entryFields_retirement c.n e hk]
      have no : ¬ (E_RC_START c.n + k = E_TERM ∨ E_RC_START c.n + k = E_REQ) := by
        simp [E_RC_START, E_CFG_START, E_TERM, E_REQ]
        omega
      rw [ite_eq_right no]
      trivial

def decodeLog (ir : Ir) (assign : Nat → IrVal) (n : Nat) (l : SList) : List Entry :=
  (evalSList ir assign l).map (decodeEntry n)

theorem decodeLog_length (ir : Ir) (assign : Nat → IrVal) (n : Nat) (l : SList)
    : (decodeLog ir assign n l).length = (evalClosed ir assign l.len).asInt.toNat := by
  simp [decodeLog, evalSList_length]

private def decodeRole : Int → Role
  | 1 => .follower
  | 2 => .preVoteCandidate
  | 3 => .candidate
  | 4 => .primary
  | _ => .none

def decodeNode (ir : Ir) (assign : Nat → IrVal) (n : Nat) (s : SNode) : NodeState :=
  let ev := evalClosed ir assign
  let nat t := (ev t).asInt.toNat
  let opt t := if (ev t).asInt < 0 then none else some (nat t)
  let peer (xs : Array Tm) (i : Nat) := (xs[i]?.map nat).getD 0
  {
    role := decodeRole (ev s.role).asInt
    currentTerm := nat s.ct
    log := decodeLog ir assign n s.log
    commitIndex := nat s.ci
    sentIndex := peer s.sent
    matchIndex := peer s.mi
    isNewFollower := (ev s.nf).asBool
    votedFor := opt s.vf
    primaryKnown := (ev s.pk).asBool
    votesGranted := evalSSet ir assign n s.votes
    preVotesGranted := evalSSet ir assign n s.pv
    retiredCommittedIndex := opt s.rci
  }

/-- Equality of states restricted to the declared peer universe. -/
structure NodeStateEqOn (n : Nat) (a b : NodeState) : Prop where
  nonPeerFields : { a with sentIndex := b.sentIndex, matchIndex := b.matchIndex } = b
  peers : ∀ p < n, a.sentIndex p = b.sentIndex p ∧ a.matchIndex p = b.matchIndex p

theorem NodeStateEqOn.refl (n : Nat) (a : NodeState) : NodeStateEqOn n a a :=
  ⟨rfl, fun _ _ => ⟨rfl, rfl⟩⟩

private def restrictPeer (n : Nat) (f : Nat → Nat) (p : Nat) : Nat :=
  if p < n then f p else 0

def restrictNode (n : Nat) (s : NodeState) : NodeState :=
  {
    s with
      sentIndex := restrictPeer n s.sentIndex, matchIndex := restrictPeer n s.matchIndex
  }

theorem nodeStateEqOn_iff_restrict (n : Nat) (a b : NodeState)
    : NodeStateEqOn n a b ↔ restrictNode n a = restrictNode n b := by
  constructor
  · intro h
    have hs : restrictPeer n a.sentIndex = restrictPeer n b.sentIndex := by
      funext p
      by_cases hp : p < n
      · simpa [restrictPeer, hp] using (h.peers p hp).1
      · simp [restrictPeer, hp]
    have hm : restrictPeer n a.matchIndex = restrictPeer n b.matchIndex := by
      funext p
      by_cases hp : p < n
      · simpa [restrictPeer, hp] using (h.peers p hp).2
      · simp [restrictPeer, hp]
    unfold restrictNode
    rw [hs, hm]
    exact congrArg (restrictNode n) h.nonPeerFields
  · intro h
    refine ⟨congrArg (fun s : NodeState =>
      { s with sentIndex := b.sentIndex, matchIndex := b.matchIndex }) h, ?_⟩
    intro p hp
    exact ⟨by simpa [restrictNode, restrictPeer, hp] using
      congrArg (fun s : NodeState => s.sentIndex p) h,
      by simpa [restrictNode, restrictPeer, hp] using
        congrArg (fun s : NodeState => s.matchIndex p) h⟩

theorem NodeStateEqOn.symm {n : Nat} {a b : NodeState} (h : NodeStateEqOn n a b)
    : NodeStateEqOn n b a :=
  (nodeStateEqOn_iff_restrict n b a).mpr ((nodeStateEqOn_iff_restrict n a b).mp h).symm

theorem NodeStateEqOn.trans {n : Nat} {a b c : NodeState}
    (ab : NodeStateEqOn n a b) (bc : NodeStateEqOn n b c)
    : NodeStateEqOn n a c :=
  (nodeStateEqOn_iff_restrict n a c).mpr
    (((nodeStateEqOn_iff_restrict n a b).mp ab).trans
      ((nodeStateEqOn_iff_restrict n b c).mp bc))

def LogWithin (n : Nat) (log : List Entry) : Prop :=
  ∀ e ∈ log, EntryWithin n e

def MessageWithin (n : Nat) : Message → Prop
  | .appendEntriesRequest a => LogWithin n a.entries
  | _ => True

def EventWithin (n : Nat) : Model.Node.Event → Prop
  | .internal input => InputWithin n input
  | .receive src msg => src < n ∧ MessageWithin n msg

theorem decodeLog_within (ir : Ir) (assign : Nat → IrVal) (n : Nat) (log : SList)
    : LogWithin n (decodeLog ir assign n log) := by
  intro entry he
  obtain ⟨row, _, rfl⟩ := List.mem_map.mp he
  exact decodeEntry_within n row

private theorem configurationHistory_within {n : Nat} {log : List Entry}
    (h : LogWithin n log) {cfg : Model.Node.Configuration}
    (hc : cfg ∈ Model.Node.configurationHistory log)
    : ∀ i ∈ cfg.nodes, i < n := by
  unfold Model.Node.configurationHistory at hc
  obtain ⟨⟨entry, index⟩, inZip, eq⟩ := List.mem_filterMap.mp hc
  have he := (h entry (List.fst_mem_of_mem_zipIdx inZip)).1
  cases same : entry.content.metadata.configuration with
  | none => simp [same] at eq
  | some set =>
      simp only [same, Option.map_some, Option.some.injEq] at eq
      subst cfg
      simpa [same] using he

private theorem configurationMembers_within {n : Nat}
    {cfgs : List Model.Node.Configuration} (h : ∀ cfg ∈ cfgs, ∀ i ∈ cfg.nodes, i < n)
    : ∀ i ∈ Model.Node.configurationMembers cfgs, i < n := by
  unfold Model.Node.configurationMembers
  have fold (base : CCF.Finset Nat) (hb : ∀ i ∈ base, i < n) :
      ∀ i ∈ cfgs.foldl (fun acc cfg => acc ∪ cfg.nodes) base, i < n := by
    induction cfgs generalizing base with
    | nil => exact hb
    | cons cfg rest ih =>
        apply ih (fun c hc => h c (List.mem_cons_of_mem _ hc))
        intro i hi
        rcases CCF.Finset.mem_union.mp hi with hi | hi
        · exact hb i hi
        · exact h cfg List.mem_cons_self i hi
  exact fold ∅ (by simp)

theorem concrete_activeMembers_within {n : Nat} {st : NodeState} (h : LogWithin n st.log)
    : ∀ i ∈ st.activeMembers, i < n := by
  apply configurationMembers_within
  intro cfg hc
  apply configurationHistory_within h
  exact List.mem_of_mem_drop hc

theorem concrete_eligiblePeers_within {n self : Nat} {st : NodeState}
    (h : LogWithin n st.log)
    : ∀ i ∈ Model.Node.eligiblePeers st self, i < n := by
  intro i hi
  unfold Model.Node.eligiblePeers at hi
  rcases CCF.Finset.mem_union.mp (CCF.Finset.mem_erase.mp hi).2 with hm | hm
  · exact concrete_activeMembers_within h i hm
  · have hmembers := (CCF.Finset.mem_sdiff.mp (CCF.Finset.mem_sdiff.mp hm).1).1
    exact configurationMembers_within
      (fun cfg mem => configurationHistory_within
        (fun e he => h e (List.mem_of_mem_take he)) mem) i hmembers

theorem NodeStateEqOn.highestCommittableIndex {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (within : LogWithin n a.log) (self : Nat)
    : Model.Node.highestCommittableIndex a self
      = Model.Node.highestCommittableIndex b self := by
  let patched := { a with sentIndex := b.sentIndex, matchIndex := b.matchIndex }
  have e : patched = b := h.nonPeerFields
  rw [← e]
  have members (index : Nat) :
      a.activeMembers.filter (fun node => node = self ∨ a.matchIndex node ≥ index) =
        patched.activeMembers.filter (fun node => node = self ∨ patched.matchIndex node ≥ index) := by
    apply CCF.Finset.ext
    intro p
    rw [CCF.Finset.mem_filter, CCF.Finset.mem_filter]
    change (p ∈ a.activeMembers ∧ (p = self ∨ a.matchIndex p ≥ index)) ↔
      (p ∈ a.activeMembers ∧ (p = self ∨ b.matchIndex p ≥ index))
    by_cases hp : p ∈ a.activeMembers
    · rw [(h.peers p (concrete_activeMembers_within within p hp)).2]
    · simp [hp]
  unfold Model.Node.highestCommittableIndex
  have sameLog : patched.log = a.log := rfl
  have sameTerm : patched.currentTerm = a.currentTerm := rfl
  have sameCommit : patched.commitIndex = a.commitIndex := rfl
  simp only [sameLog, sameTerm, sameCommit, ← members]

private def chooseSuccessor (rank : Nat → Nat × Nat × Nat) (best : Option Nat) (i : Nat)
    : Option Nat :=
  match best with
  | none => some i
  | some j => if Model.Node.rankBelow (rank j) (rank i) then some i else best

private theorem foldl_congr_selected (xs : List Nat) (rankA rankB : Nat → Nat × Nat × Nat)
    (h : ∀ i ∈ xs, rankA i = rankB i) (init : Option Nat)
    (hi : ∀ i, init = some i → rankA i = rankB i)
    : xs.foldl (chooseSuccessor rankA) init = xs.foldl (chooseSuccessor rankB) init := by
  induction xs generalizing init with
  | nil => rfl
  | cons i xs ih =>
      have same := h i List.mem_cons_self
      have remain := fun j hj => h j (List.mem_cons_of_mem _ hj)
      cases init with
      | none =>
          simp only [List.foldl_cons, chooseSuccessor]
          exact ih remain (some i) (fun j hj => Option.some.inj hj ▸ same)
      | some j =>
          simp only [List.foldl_cons, chooseSuccessor, same, hi j rfl]
          split
          · exact ih remain (some i) (fun k hk => Option.some.inj hk ▸ same)
          · exact ih remain (some j) hi

theorem NodeStateEqOn.findSuccessor {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (within : LogWithin n a.log) (self : Nat)
    (excluded : CCF.Finset Nat)
    : Model.Node.findSuccessor a self excluded
      = Model.Node.findSuccessor b self excluded := by
  let patched := { a with sentIndex := b.sentIndex, matchIndex := b.matchIndex }
  have e : patched = b := h.nonPeerFields
  rw [← e]
  unfold Model.Node.findSuccessor
  apply foldl_congr_selected
  · intro j hj
    have he := (CCF.Finset.mem_sdiff.mp (CCF.Finset.mem_sort.mp hj)).1
    exact congrArg (fun m => (m, Model.Node.latestMembershipIndex a.activeConfigurations j, j))
      (h.peers j (concrete_eligiblePeers_within within j he)).2
  · intro i he
    cases he

theorem NodeStateEqOn.makeAppendEntriesRequest {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (dest endIndex : Nat) (hd : dest < n)
    : Model.Node.makeAppendEntriesRequest a dest endIndex
      = Model.Node.makeAppendEntriesRequest b dest endIndex := by
  let patched := { a with sentIndex := b.sentIndex, matchIndex := b.matchIndex }
  have e : patched = b := h.nonPeerFields
  rw [← e]
  unfold Model.Node.makeAppendEntriesRequest
  dsimp only [patched]
  rw [(h.peers dest hd).1]

def decodeMessage (ir : Ir) (assign : Nat → IrVal) (n : Nat) (m : SMsg) : Message :=
  let ev i := evalClosed ir assign m[i]!
  let nat i := (ev i).asInt.toNat
  let term := nat M_TERM
  let vote : RequestVoteRequest := ⟨term, nat M_LC_TERM, nat M_LC_INDEX⟩
  let response : RequestVoteResponse := ⟨term, (ev M_GRANTED).asBool⟩
  match (ev M_TAG).asInt with
  | 0 =>
      .appendEntriesRequest
        {
          term
          prevLogIndex := nat M_PREV
          prevLogTerm := nat M_PREV_TERM
          primaryCommit := nat M_PRIMARY_COMMIT
          entries := decodeLog ir assign n (Gen.msgEntries m)
        }
  | 1 => .appendEntriesResponse ⟨term, (ev M_SUCCESS).asBool, nat M_LAST_LOG⟩
  | 2 => .requestVoteRequest vote
  | 3 => .requestVoteResponse response
  | 4 => .requestPreVoteRequest vote
  | 5 => .requestPreVoteResponse response
  | _ => .proposeRequestVoteRequest term

theorem decodeMessage_within (ir : Ir) (assign : Nat → IrVal) (n : Nat) (m : SMsg)
    : MessageWithin n (decodeMessage ir assign n m) := by
  unfold decodeMessage
  dsimp only
  split <;> first | trivial | exact decodeLog_within _ _ _ _

def decodeSends (ir : Ir) (assign : Nat → IrVal) (n src : Nat) (eff : Eff)
    : List (CCF.Envelope Nat Message) :=
  eff.sends.toList.filterMap
    fun (pc, dst, msg) =>
      if (evalClosed ir assign pc).asBool then
        some ⟨src, dst, decodeMessage ir assign n msg⟩
      else
        none

private def termSort? (ir : Ir) : Tm → Option Srt
  | .int _ => some .int
  | .bool _ => some .bool
  | .ref id => ir.nodes[id]?.map Node.srt

/-- The result sort at a memo key. Model binders range over scalar sorts. -/
def memoResultSort (ir : Ir) (op : Op) (args : Array Tm) : Option Srt :=
  let sortAt i := args[i]?.bind (termSort? ir)
  match op with
  | .var .. | .arrVar .. => none
  | .zero sort => some sort
  | .bvar =>
      match (args[1]? : Option Tm) with
      | some (SmtAst.Atom.bool b) => some (if b then .bool else .int)
      | _ => none
  | .not | .and | .or | .eq | .le | .fold .any | .fold .all => some .bool
  | .add | .sub | .mul2 | .min | .max | .count => some .int
  | .ite => sortAt 1
  | .select => (sortAt 0).map Srt.elem
  | .store => sortAt 0
  | .lam => (sortAt 1).map Srt.arr
  | .scan => (sortAt 2).map Srt.arr
  | .fold _ => sortAt 5

def ConsSortWF (ir : Ir) : Prop :=
  ∀ (op : Op) (args : Array Tm) (id : Nat) (hi : id < ir.nodes.size),
    ir.cons[(op, args)]? = some id → memoResultSort ir op args = some ir.nodes[id].srt

theorem ConsSortWF.empty : ConsSortWF ({} : Ir) := by
  intro _ _ _ hi
  simp at hi

theorem ConsSortWF.memoSort {ir : Ir} (h : ConsSortWF ir) {op : Op} {args : Array Tm}
    {s : Srt} (hs : memoResultSort ir op args = some s)
    : MemoSort ir op args s := by
  intro id hi hit
  exact Option.some.inj ((h op args id hi hit).symm.trans hs)

private theorem memoResultSort_extends {a b : Ir} (ext : IrExtends a b) (op : Op)
    (args : Array Tm) (h : ∀ t ∈ args.toList, TmClosed a t)
    : memoResultSort b op args = memoResultSort a op args := by
  have nodeSort (i : Nat) :
      args[i]?.bind (termSort? b) = args[i]?.bind (termSort? a) := by
    by_cases hi : i < args.size
    · rw [getElem?_pos args i hi]
      have closed := h args[i] (Array.getElem_mem_toList hi)
      cases ht : args[i] with
      | bool _ | int _ => rfl
      | ref j =>
          rw [ht] at closed
          change b.nodes[j]?.map Node.srt = a.nodes[j]?.map Node.srt
          rw [ext.2 j closed]
    · rw [getElem?_neg args i hi]
      rfl
  cases op <;> try rfl
  case ite => exact nodeSort 1
  case select => exact congrArg (·.map Srt.elem) (nodeSort 0)
  case store => exact nodeSort 0
  case lam => exact congrArg (·.map Srt.arr) (nodeSort 1)
  case scan => exact congrArg (·.map Srt.arr) (nodeSort 2)
  case fold kind => cases kind <;> first | rfl | exact nodeSort 5

/-- A builder requesting the opcode's result sort preserves sorted memo hits. -/
theorem ConsSortWF.mk {ir : Ir} (dag : IrWF ir) (wf : ConsSortWF ir)
    (op : Op) (args : Array Tm) (srt : Srt) (bound : Array Nat)
    (hargs : ∀ t ∈ args.toList, TmClosed ir t)
    (hs : memoResultSort ir op args = some srt)
    : ConsSortWF ((Gen.mk op args srt bound).run ir).2 := by
  rw [mk_run]
  split
  · exact wf
  · let out : Ir :=
      {
        ir with
        nodes := ir.nodes.push (mkNode ir op args srt bound)
        cons := ir.cons.insert (op, args) ir.nodes.size
      }
    change ConsSortWF out
    have ext := push_extends ir out (mkNode ir op args srt bound) rfl
    intro o as id hi hit
    change (ir.cons.insert (op, args) ir.nodes.size)[(o, as)]? = some id at hit
    rw [Std.HashMap.getElem?_insert] at hit
    split at hit
    · rename_i hkey
      have key : (op, args) = (o, as) := eq_of_beq hkey
      obtain ⟨rfl, rfl⟩ := Prod.ext_iff.mp key
      have hid : id = ir.nodes.size := (Option.some.inj hit).symm
      subst id
      rw [memoResultSort_extends ext op args hargs, hs]
      have hnode : out.nodes[ir.nodes.size] = mkNode ir op args srt bound := by
        simp [out]
      rw [hnode]
      rfl
    · obtain ⟨hold, _, has⟩ := dag.2 _ _ hit
      change ir.nodes[id].args = as at has
      have closed : ∀ t ∈ as.toList, TmClosed ir t := by
        intro t ht
        rw [← has] at ht
        exact (dag.1 id hold t ht).mono (Nat.le_of_lt hold)
      rw [memoResultSort_extends ext o as closed, wf o as id hold hit, ext.node hold]

theorem ConsSortWF.fresh {ir : Ir} (dag : IrWF ir) (wf : ConsSortWF ir)
    (op : Op) (srt : Srt)
    : ConsSortWF ((Gen.fresh op srt).run ir).2 := by
  let node : Node := ⟨op, #[], srt, #[], ir.instruction⟩
  let out : Ir := { ir with nodes := ir.nodes.push node }
  change ConsSortWF out
  have ext := push_extends ir out node rfl
  intro o args id hi hit
  change ir.cons[(o, args)]? = some id at hit
  obtain ⟨hold, _, hargs⟩ := dag.2 _ _ hit
  change ir.nodes[id].args = args at hargs
  have hclosed : ∀ t ∈ args.toList, TmClosed ir t := by
    intro t ht
    rw [← hargs] at ht
    exact (dag.1 id hold t ht).mono (Nat.le_of_lt hold)
  rw [memoResultSort_extends ext o args hclosed, wf o args id hold hit, ext.node hold]

/-- An input wire cannot be captured even if a nested builder reuses a memoized binder. -/
def BinderFree (ir : Ir) (t : Tm) : Prop :=
  TmClosed ir t ∧ ∀ assign env, evalTm ir assign env t = evalClosed ir assign t

theorem BinderFree.extends {a b : Ir} (ext : IrExtends a b) {t : Tm} (h : BinderFree a t)
    : BinderFree b t := by
  refine ⟨h.1.mono ext.1, fun assign env => ?_⟩
  exact (evalTm_extends ext assign env t h.1).trans
    ((h.2 assign env).trans (evalTm_extends ext assign _ t h.1).symm)

theorem BinderFree.bool (ir : Ir) (b : Bool) : BinderFree ir (.bool b) :=
  ⟨trivial, by intro assign env; simp only [evalClosed, evalTm.eq_1]⟩

theorem BinderFree.int (ir : Ir) (i : Int) : BinderFree ir (.int i) :=
  ⟨trivial, by intro assign env; simp only [evalClosed, evalTm.eq_2]⟩

def CmdsScoped (ir : Ir) : Prop :=
  ∀ t desc, Cmd.require t desc ∈ ir.cmds.toList → BinderFree ir t

/-- In addition to typing the output of a negation, its child must be Boolean.
The simplifier may return that child directly. -/
def NegationsWF (ir : Ir) (assign : Nat → IrVal) : Prop :=
  ∀ id (hi : id < ir.nodes.size),
    ir.nodes[id].op = .not
    → TmHasSort ir .bool ir.nodes[id].args[0]!
      ∧ ∃ bound : 0 < ir.nodes[id].args.size,
        ∃ bit, evalClosed ir assign (ir.nodes[id].args[0]'bound) = .bool bit

theorem NegationsWF.empty (assign : Nat → IrVal) : NegationsWF ({} : Ir) assign := by
  intro id hi
  simp at hi

theorem CmdsScoped.empty : CmdsScoped ({} : Ir) := by
  simp [CmdsScoped]

theorem CmdsScoped.extends {a b : Ir} (ext : IrExtends a b) (cmds : b.cmds = a.cmds)
    (h : CmdsScoped a)
    : CmdsScoped b := by
  intro t desc ht
  rw [cmds] at ht
  exact (h t desc ht).extends ext

theorem CmdsScoped.mk {ir : Ir} (dag : IrWF ir) (h : CmdsScoped ir)
    (op : Op) (args : Array Tm) (srt : Srt) (bound : Array Nat)
    (closed : ∀ t ∈ args.toList, TmClosed ir t)
    : CmdsScoped ((Gen.mk op args srt bound).run ir).2 := by
  have ext := (mk_builds dag op args srt bound closed).2.1
  have same : ((Gen.mk op args srt bound).run ir).2.cmds = ir.cmds := by
    rw [mk_run]
    split <;> rfl
  exact CmdsScoped.extends ext same h

/-- Rebinding a memoized variable at an unused level leaves the input wire unchanged. -/
def DepthFresh (ir : Ir) (t : Tm) : Prop :=
  ∀ (level : Nat) (isBool : Bool) (id : Nat),
    ir.depth ≤ level
    → ir.cons[(Op.bvar, #[SmtAst.Atom.int level, SmtAst.Atom.bool isBool])]? = some id
    → ∀ assign env value,
        evalTm ir assign (bindValue env id value) t = evalTm ir assign env t

theorem BinderFree.depthFresh {ir : Ir} {t : Tm} (h : BinderFree ir t)
    : DepthFresh ir t := by
  intro _ _ _ _ _ assign env _
  rw [h.2 assign (bindValue env _ _), h.2 assign env]

/-! ## Sort- and command-preserving IR builders -/

private def Checked {α : Type} (ir : Ir) (m : GM α) (post : Ir → α → Prop) : Prop :=
  Builds ir m (fun out a => ConsSortWF out ∧ out.cmds = ir.cmds ∧ post out a)

private theorem Checked.pure {α : Type} {ir : Ir} {a : α} {P : Ir → α → Prop}
    (wf : IrWF ir) (sort : ConsSortWF ir) (ha : P ir a)
    : Checked ir (pure a) P :=
  Builds.pure wf ⟨sort, rfl, ha⟩

private theorem Checked.bind {α β : Type} {ir : Ir} {m : GM α} {f : α → GM β}
    {P : Ir → α → Prop} {Q : Ir → β → Prop} (h : Checked ir m P)
    (step
      : ∀ mid a,
          IrWF mid → IrExtends ir mid → ConsSortWF mid → P mid a → Checked mid (f a) Q)
    : Checked ir (m >>= f) Q := by
  apply Builds.bind h
  rintro mid a wm em ⟨sort, same, ha⟩
  exact (step mid a wm em sort ha).mono
    (fun _ _ _ _ ⟨s, c, hb⟩ => ⟨s, c.trans same, hb⟩)

private theorem Checked.mono {α : Type} {ir : Ir} {m : GM α} {P Q : Ir → α → Prop}
    (h : Checked ir m P)
    (hp : ∀ out a, IrWF out → IrExtends ir out → ConsSortWF out → P out a → Q out a)
    : Checked ir m Q :=
  Builds.mono h
    (fun out a wf ext ⟨sort, same, ha⟩ => ⟨sort, same, hp out a wf ext sort ha⟩)

private theorem Checked.congr {α : Type} {ir : Ir} {m m' : GM α} {P : Ir → α → Prop}
    (he : m.run ir = m'.run ir)
    : Checked ir m P ↔ Checked ir m' P :=
  Builds.congr he

private theorem Checked.mapIdxM {α β : Type} {ir : Ir} (wf : IrWF ir)
    (sort : ConsSortWF ir) (xs : Array α) (f : Nat → α → GM β) (P : Ir → Nat → β → Prop)
    (stable : ∀ a b i x, IrExtends a b → P a i x → P b i x)
    (step
      : ∀ i (hi : i < xs.size) mid,
          IrWF mid → ConsSortWF mid → IrExtends ir mid → Checked mid (f i xs[i]) (P · i))
    : Checked ir (xs.mapIdxM f)
        (fun out ys =>
          ys.size = xs.size ∧ ∀ (i : Nat) (hi : i < ys.size), P out i ys[i]) := by
  let inv (j : Nat) (out : Ir) (ys : Array β) :=
    ys.size = j ∧ ∀ (i : Nat) (hi : i < ys.size), P out i ys[i]
  have loop (left j : Nat) (hj : left + j = xs.size) (ys : Array β) (mid : Ir)
      (wm : IrWF mid) (sm : ConsSortWF mid) (em : IrExtends ir mid) (hy : inv j mid ys) :
      Checked mid (Array.mapFinIdxM.map xs (fun i a _ => f i a) left j hj ys)
        (inv xs.size) := by
    induction left generalizing mid j ys with
    | zero =>
        have hsize : j = xs.size := by simpa using hj
        subst j
        exact Checked.pure wm sm hy
    | succ k ih =>
        have hlt : j < xs.size := by omega
        simp only [Array.mapFinIdxM.map]
        apply (step j hlt mid wm sm em).bind
        intro next v wn en sn hv
        apply ih _ _ _ _ wn sn (em.trans en)
        refine ⟨by simp [hy.1], ?_⟩
        intro i hi
        by_cases h : i < ys.size
        · rw [Array.getElem_push_lt h]
          exact stable mid next i ys[i] en (hy.2 i h)
        · have heq : i = ys.size := by simp only [Array.size_push] at hi; omega
          subst i
          rw [Array.getElem_push_eq]
          simpa only [hy.1] using hv
  unfold Array.mapIdxM Array.mapFinIdxM
  exact loop xs.size 0 (Nat.add_zero _) _ ir wf sort (IrExtends.refl ir)
    ⟨by simp, by simp⟩

private def Emits (op : Op) (args : Array Tm) (s : Srt) (ir : Ir) (t : Tm) : Prop :=
  ∃ (id : Nat) (hi : id < ir.nodes.size),
    t = .ref id ∧ ir.nodes[id].op = op ∧ ir.nodes[id].args = args ∧ ir.nodes[id].srt = s

private theorem Emits.sorted {op : Op} {args : Array Tm} {s : Srt} {ir : Ir} {t : Tm}
    (h : Emits op args s ir t)
    : TmHasSort ir s t := by
  obtain ⟨id, hi, rfl, _, _, hs⟩ := h
  exact ⟨hi, hs⟩

private theorem Emits.extends {op : Op} {args : Array Tm} {s : Srt} {a b : Ir} {t : Tm}
    (h : Emits op args s a t) (ext : IrExtends a b)
    : Emits op args s b t := by
  obtain ⟨id, hi, rfl, hop, ha, hs⟩ := h
  refine ⟨id, Nat.lt_of_lt_of_le hi ext.1, rfl, ?_⟩
  rw [ext.node hi]
  exact ⟨hop, ha, hs⟩

private theorem Emits.distinct {o p : Op} {a b : Array Tm} {s t : Srt} {ir : Ir}
    {x y : Tm} (hx : Emits o a s ir x) (hy : Emits p b t ir y) (hne : o ≠ p)
    : x ≠ y := by
  rintro rfl
  obtain ⟨id, hi, rfl, hop, _, _⟩ := hx
  obtain ⟨j, hj, hj', hp, _, _⟩ := hy
  cases hj'
  exact hne (hop.symm.trans hp)

private theorem Checked.mk {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (op : Op) (args : Array Tm) (srt : Srt) (bound : Array Nat)
    (ha : ∀ t ∈ args.toList, TmClosed ir t) (hs : memoResultSort ir op args = some srt)
    : Checked ir (Gen.mk op args srt bound) (Emits op args srt) := by
  have h := mk_builds wf op args srt bound ha
  have same : ((Gen.mk op args srt bound).run ir).2.cmds = ir.cmds := by
    rw [mk_run]
    split <;> rfl
  obtain ⟨id, hi, eq, hop, hargs, hsort⟩ := h.2.2
  exact ⟨h.1, h.2.1, ws.mk wf op args srt bound ha hs, same,
    id, hi, eq, hop, hargs, hsort (ws.memoSort hs)⟩

private theorem Checked.withSemantics {α : Type} {ir : Ir} {m : GM α}
    {P Q : Ir → α → Prop} (h : Checked ir m P) (hs : Builds ir m Q)
    : Checked ir m (fun out value => P out value ∧ Q out value) :=
  ⟨h.1, h.2.1, h.2.2.1, h.2.2.2.1, h.2.2.2.2, hs.2.2⟩

private theorem Checked.addK {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {a : Tm} (ha : TmHasSort ir .int a) (k : Int)
    : Checked ir (Gen.addK a k) (fun out t => TmHasSort out .int t) := by
  have emit := (Checked.mk wf ws .add #[a, .int k] .int #[]
    (by simp [ha.closed, TmBelow]) rfl).mono (fun _ _ _ _ _ h => h.sorted)
  unfold Gen.addK
  by_cases hk : k = 0
  · simp only [beq_iff_eq, hk, ite_true]
    exact Checked.pure wf ws ha
  · simp only [beq_iff_eq, hk, ite_false]
    cases a with
    | int _ => exact Checked.pure wf ws rfl
    | bool _ | ref _ => exact emit

private theorem Checked.add {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {a b : Tm} (ha : TmHasSort ir .int a) (hb : TmHasSort ir .int b)
    : Checked ir (Gen.addT a b) (fun out t => TmHasSort out .int t) := by
  have emit := (Checked.mk wf ws .add #[a, b] .int #[]
    (by simp [ha.closed, hb.closed]) rfl).mono (fun _ _ _ _ _ h => h.sorted)
  cases a <;> cases b <;>
    first | exact Checked.addK wf ws ha _ | exact Checked.addK wf ws hb _ | exact emit

def NotChildSorted (ir : Ir) : Tm → Prop
  | .ref id =>
      ∀ hi : id < ir.nodes.size,
        ir.nodes[id].op = .not → TmHasSort ir .bool ir.nodes[id].args[0]!
  | _ => True

theorem NegationsWF.wire {ir : Ir} {assign : Nat → IrVal} (h : NegationsWF ir assign)
    (t : Tm)
    : NotChildSorted ir t ∧ NotInput ir assign (fun _ => .int 0) t := by
  cases t with
  | ref id => exact ⟨fun hi ho => (h id hi ho).1, fun hi ho => (h id hi ho).2⟩
  | _ => exact ⟨trivial, trivial⟩

private theorem Emits.notChildSorted {ir : Ir} {op : Op} {args : Array Tm} {sort : Srt}
    {t : Tm} (h : Emits op args sort ir t) (hn : op ≠ .not)
    : NotChildSorted ir t := by
  obtain ⟨id, hi, rfl, hop, _, _⟩ := h
  intro _ he
  exact False.elim (hn (hop.symm.trans he))

private theorem Checked.le {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {a b : Tm} (ha : TmClosed ir a) (hb : TmClosed ir b)
    : Checked ir (Gen.le a b)
        (fun out t => TmHasSort out .bool t ∧ NotChildSorted out t) := by
  have emit : Checked ir (Gen.mk .le #[a, b] .bool)
      (fun out t => TmHasSort out .bool t ∧ NotChildSorted out t) :=
    (Checked.mk wf ws .le #[a, b] .bool #[] (by simp [ha, hb]) rfl).mono
    (fun _ _ _ _ _ h => ⟨h.sorted, h.notChildSorted (by intro he; cases he)⟩)
  unfold Gen.le
  by_cases same : a = b
  · simp only [beq_iff_eq, same, ite_true]
    exact Checked.pure wf ws ⟨rfl, trivial⟩
  · simp only [beq_iff_eq, same, ite_false]
    cases a <;> cases b <;> first | exact emit | exact Checked.pure wf ws ⟨rfl, trivial⟩

private theorem Checked.not {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {a : Tm} (ha : TmClosed ir a) (hn : NotChildSorted ir a)
    : Checked ir (Gen.notT a) (fun out t => TmHasSort out .bool t) := by
  cases a with
  | bool _ | int _ => exact Checked.pure wf ws rfl
  | ref id =>
      have hi : id < ir.nodes.size := ha
      have hr : (Gen.notT (.ref id)).run ir =
          (if ir.nodes[id].op == .not then Pure.pure ir.nodes[id].args[0]!
            else Gen.mk .not #[.ref id] .bool : GM Tm).run ir := by
        simp only [Gen.notT, run_bind, run_get, getElem!_pos ir.nodes id hi]
      rw [Checked.congr hr]
      by_cases h : (ir.nodes[id].op == .not) = true
      · rw [ite_eq_left h]
        exact Checked.pure wf ws (hn hi (eq_of_beq h))
      · rw [ite_eq_right h]
        exact (Checked.mk wf ws .not _ .bool #[] (by simp [ha]) rfl).mono
          (fun _ _ _ _ _ rel => rel.sorted)

private theorem Checked.lt {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {a b : Tm} (ha : TmClosed ir a) (hb : TmClosed ir b)
    : Checked ir (Gen.lt a b) (fun out t => TmHasSort out .bool t) := by
  unfold Gen.lt
  apply (Checked.le wf ws hb ha).bind
  rintro out t wo _ so ⟨ht, hn⟩
  exact Checked.not wo so ht.closed hn

private theorem Checked.eqInt {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {a b : Tm} (ha : TmHasSort ir .int a) (hb : TmHasSort ir .int b)
    : Checked ir (Gen.eqT a b) (fun out t => TmHasSort out .bool t) := by
  have emit (x y : Tm) (hx : TmClosed ir x) (hy : TmClosed ir y) :
      Checked ir (Gen.mk .eq #[x, y] .bool) (fun out t => TmHasSort out .bool t) :=
    (Checked.mk wf ws .eq _ .bool #[] (by simp [hx, hy]) rfl).mono
      (fun _ _ _ _ _ h => h.sorted)
  unfold Gen.eqT
  by_cases same : a = b
  · simp only [beq_iff_eq, same, ite_true]
    exact Checked.pure wf ws rfl
  · simp only [beq_iff_eq, same, ite_false]
    cases a <;> cases b <;> try solve | cases ha | cases hb
    · exact Checked.pure wf ws rfl
    all_goals
      simp only
      split
      · exact emit _ _ hb.closed ha.closed
      · exact emit _ _ ha.closed hb.closed

private theorem run_logic (unit : Bool) (xs : List Tm) (ir : Ir)
    : ((if unit then andL xs else orL xs).run ir) = (buildLogic unit xs).run ir := by
  cases unit with
  | true =>
      have hs : andStep = logicStep true := by
        funext t ps
        cases t with
        | bool b => cases b <;> rfl
        | _ => simp only [andStep, logicStep]; congr 1 <;> split <;> rfl
      simp only [ite_true, andL, buildLogic, logicTail]
      apply congrArg (fun m : GM Tm => m.run ir)
      apply GenLib.bind_congr
      · apply congrArg (fun f => forIn xs (none, #[]) f)
        rw [← hs]
        funext t ps
        cases t with
        | bool b => cases b <;> rfl
        | _ => rfl
      · funext r
        obtain ⟨o, ps⟩ := r
        cases o <;> rfl
  | false =>
      have hs : orStep = logicStep false := by
        funext t ps
        cases t with
        | bool b => cases b <;> rfl
        | _ => simp only [orStep, logicStep]; congr 1 <;> split <;> rfl
      simp only [Bool.false_eq_true, ite_false, orL, buildLogic, logicTail]
      apply congrArg (fun m : GM Tm => m.run ir)
      apply GenLib.bind_congr
      · apply congrArg (fun f => forIn xs (none, #[]) f)
        rw [← hs]
        funext t ps
        cases t with
        | bool b => cases b <;> rfl
        | _ => rfl
      · funext r
        obtain ⟨o, ps⟩ := r
        cases o <;> rfl

private theorem collectLogic_typed (ir : Ir) (unit : Bool) (xs : List Tm) (pre : Array Tm)
    (hs : ∀ t ∈ xs, TmHasSort ir .bool t) (hp : ∀ t ∈ pre, TmHasSort ir .bool t)
    : let result := collectLogic unit xs pre
      (∀ t, result.1 = some t → TmHasSort ir .bool t)
      ∧ ∀ t ∈ result.2, TmHasSort ir .bool t := by
  induction xs generalizing pre with
  | nil => exact ⟨by simp [collectLogic], hp⟩
  | cons x xs ih =>
      have tail : ∀ t ∈ xs, TmHasSort ir .bool t :=
        fun t ht => hs t (List.mem_cons_of_mem _ ht)
      have head := hs x List.mem_cons_self
      cases x with
      | bool b =>
          by_cases yes : b = unit
          · simpa only [collectLogic, yes, ite_true] using ih pre tail hp
          · simp only [collectLogic, yes, ite_false]
            refine ⟨?_, hp⟩
            intro _ ht
            cases ht
            rfl
      | int _ => cases head
      | ref i =>
          unfold collectLogic
          apply ih _ tail
          intro t ht
          split at ht
          · exact hp t ht
          · rw [Array.mem_push] at ht
            rcases ht with ht | rfl
            · exact hp t ht
            · exact head

private theorem Checked.logic {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (unit : Bool) (xs : List Tm) (ht : ∀ t ∈ xs, TmHasSort ir .bool t)
    : Checked ir (if unit then andL xs else orL xs)
        (fun out t => TmHasSort out .bool t) := by
  rw [Checked.congr (run_logic unit xs ir)]
  have hr : (buildLogic unit xs).run ir =
      (match (collectLogic unit xs #[]).1 with
        | some t => Pure.pure t
        | none => logicTail unit (collectLogic unit xs #[]).2 : GM Tm).run ir := by
    rw [buildLogic, run_bind, collectLogic_run]
    cases collectLogic unit xs #[] <;> rfl
  rw [Checked.congr hr]
  have h := collectLogic_typed ir unit xs #[] ht (by simp)
  generalize collectLogic unit xs #[] = r at h ⊢
  obtain ⟨opt, terms⟩ := r
  cases opt with
  | some t => exact Checked.pure wf ws (h.1 t rfl)
  | none =>
      change Checked ir (logicTail unit terms) (fun out t => TmHasSort out .bool t)
      unfold logicTail
      split
      · exact Checked.pure wf ws rfl
      · rename_i hsize
        have i : 0 < terms.size := by omega
        apply Checked.pure wf ws
        rw [getElem!_pos terms 0 i]
        exact h.2 _ (Array.getElem_mem i)
      · have hargs : ∀ t ∈ terms.toList, TmClosed ir t :=
          fun t ht => (h.2 t (Array.mem_toList_iff.mp ht)).closed
        apply (Checked.mk wf ws _ terms .bool #[] hargs (by cases unit <;> rfl)).mono
        exact fun _ _ _ _ _ hs => hs.sorted

private theorem termSort_of {ir : Ir} {s : Srt} {t : Tm} (h : TmHasSort ir s t)
    : termSort? ir t = some s := by
  cases t with
  | bool _ | int _ => cases h; rfl
  | ref id =>
      obtain ⟨hi, hs⟩ := h
      simp [termSort?, getElem?_pos ir.nodes id hi, hs]

private theorem Checked.iteNonBool {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {c a b : Tm} {s : Srt} (hs : s ≠ .bool) (hc : TmClosed ir c)
    (ha : TmHasSort ir s a) (hb : TmHasSort ir s b)
    : Checked ir (Gen.iteT c a b) (fun out t => TmHasSort out s t) := by
  have emit := (Checked.mk wf ws .ite #[c, a, b] s #[]
    (by simp [hc, ha.closed, hb.closed]) (by simp [memoResultSort, termSort_of ha])).mono
    (fun _ _ _ _ _ h => h.sorted)
  cases c with
  | bool bit =>
      cases bit
      · exact Checked.pure wf ws hb
      · exact Checked.pure wf ws ha
  | int _ => exact Checked.pure wf ws hb
  | ref id =>
      by_cases same : a = b
      · subst b
        simp only [Gen.iteT, beq_self_eq_true, ite_true]
        exact Checked.pure wf ws ha
      · have hrun : (Gen.iteT (.ref id) a b).run ir =
            (Gen.mk .ite #[.ref id, a, b] s).run ir := by
          simp only [Gen.iteT, beq_iff_eq, same, ite_false, run_bind, srtOf_eq ha, hs]
        exact (Checked.congr hrun).mpr emit

private theorem emitSelect {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir) {a k : Tm}
    {s : Srt} (ha : TmHasSort ir (.arr s) a) (hk : TmClosed ir k)
    : Checked ir (select a k) (Emits .select #[a, k] s) := by
  have run : (select a k).run ir = (Gen.mk .select #[a, k] s).run ir := by
    simp only [select, run_bind, srtOf_eq ha, Srt.elem]
  rw [Checked.congr run]
  apply Checked.mk wf ws .select _ s #[] (by simp [ha.closed, hk])
  simp [memoResultSort, termSort_of ha, Srt.elem]

private theorem Checked.storeWire {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {a i v : Tm} {s : Srt} (ha : TmHasSort ir (.arr s) a)
    (hi : TmClosed ir i) (hv : TmClosed ir v)
    : Checked ir (Gen.store a i v) (Emits .store #[a,i,v] (.arr s)) := by
  have hr : (Gen.store a i v).run ir = (Gen.mk .store #[a,i,v] (.arr s)).run ir := by
    rw [Gen.store, run_bind, srtOf_eq ha]
  rw [Checked.congr hr]
  apply Checked.mk wf ws .store _ (.arr s) #[] (by simp [ha.closed, hi, hv])
  simp [memoResultSort, termSort_of ha]

private theorem Emits.evalStore {ir : Ir} (wf : IrWF ir) {a i v t : Tm} {s : Srt}
    (h : Emits .store #[a,i,v] (.arr s) ir t) (assign env : Nat → IrVal)
    : evalTm ir assign env t
      = .arr
          (fun k =>
            if k = (evalTm ir assign env i).asInt then
              evalTm ir assign env v
            else
              (evalTm ir assign env a).apply k) := by
  obtain ⟨id, hi, rfl, hop, args, _⟩ := h
  rw [evalTm_ref_node wf assign env hi]
  simp [evalOp, hop, args, beq_iff_eq]

private theorem Checked.minIntSort {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {a b : Tm} (ha : TmHasSort ir .int a) (hb : TmHasSort ir .int b)
    : Checked ir (minT a b) (fun out t => TmHasSort out .int t) := by
  by_cases same : a = b
  · subst b
    rw [Checked.congr (show (minT a a).run ir = (Pure.pure a : GM Tm).run ir by simp [minT])]
    exact Checked.pure wf ws ha
  have emit (x y : Tm) (hx : TmClosed ir x) (hy : TmClosed ir y) :
      Checked ir (Gen.mk .min #[x,y] .int) (fun out t => TmHasSort out .int t) :=
    (Checked.mk wf ws .min _ .int #[] (by simp [hx,hy]) rfl).mono
      (fun _ _ _ _ _ ht => ht.sorted)
  unfold minT
  simp only [beq_iff_eq, same, ite_false]
  cases a <;> cases b <;> try solve | cases ha | cases hb
  · exact Checked.pure wf ws rfl
  all_goals
    simp only
    split
    · exact emit _ _ hb.closed ha.closed
    · exact emit _ _ ha.closed hb.closed

private theorem Checked.maxIntSort {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {a b : Tm} (ha : TmHasSort ir .int a) (hb : TmHasSort ir .int b)
    : Checked ir (maxT a b) (fun out t => TmHasSort out .int t) := by
  by_cases same : a = b
  · subst b
    rw [Checked.congr (show (maxT a a).run ir = (Pure.pure a : GM Tm).run ir by simp [maxT])]
    exact Checked.pure wf ws ha
  have emit (x y : Tm) (hx : TmClosed ir x) (hy : TmClosed ir y) :
      Checked ir (Gen.mk .max #[x,y] .int) (fun out t => TmHasSort out .int t) :=
    (Checked.mk wf ws .max _ .int #[] (by simp [hx,hy]) rfl).mono
      (fun _ _ _ _ _ ht => ht.sorted)
  unfold maxT
  simp only [beq_iff_eq, same, ite_false]
  cases a <;> cases b <;> try solve | cases ha | cases hb
  · exact Checked.pure wf ws rfl
  all_goals
    simp only
    split
    · exact emit _ _ hb.closed ha.closed
    · exact emit _ _ ha.closed hb.closed

private theorem Checked.getF {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (log : SList) {i : Tm} {f : Nat} {s : Srt} (off : TmHasSort ir .int log.off)
    (hi : TmHasSort ir .int i) (col : TmHasSort ir (.arr s) log.arrs[f]!)
    : Checked ir (log.getF i f) (fun out t => TmHasSort out s t) := by
  unfold SList.getF
  apply (Checked.add wf ws off hi).bind
  intro out key wo ext so hk
  exact (emitSelect wo so (col.extends ext) hk.closed).mono (fun _ _ _ _ _ ht => ht.sorted)

private theorem Emits.evalSelect {ir : Ir} (wf : IrWF ir) {a k t : Tm} {s : Srt}
    (h : Emits .select #[a, k] s ir t) (assign env : Nat → IrVal)
    : evalTm ir assign env t
      = (evalTm ir assign env a).apply (evalTm ir assign env k).asInt := by
  obtain ⟨id, hi, rfl, hop, ha, _⟩ := h
  rw [evalTm_ref_node wf assign env hi]
  simp [evalOp, hop, ha]

private theorem emitNotSelect {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir) {t : Tm}
    {args : Array Tm} {s : Srt} (h : Emits .select args s ir t)
    : Checked ir (notT t) (Emits .not #[t] .bool) := by
  obtain ⟨id, hi, rfl, hop, _, _⟩ := h
  have run : (notT (.ref id)).run ir = (Gen.mk .not #[.ref id] .bool).run ir := by
    simp [notT, getElem!_pos ir.nodes id hi, hop]
  rw [Checked.congr run]
  exact Checked.mk wf ws .not _ .bool #[] (by simp [show TmClosed ir (.ref id) from hi])
    rfl

private theorem Emits.evalNot {ir : Ir} (wf : IrWF ir) {a t : Tm}
    (h : Emits .not #[a] .bool ir t) (assign env : Nat → IrVal)
    : evalTm ir assign env t = .bool (!(evalTm ir assign env a).asBool) := by
  obtain ⟨id, hi, rfl, hop, ha, _⟩ := h
  rw [evalTm_ref_node wf assign env hi]
  simp [evalOp, hop, ha]

private theorem emitAnd {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {i j : Nat} (hi : TmClosed ir (.ref i)) (hj : TmClosed ir (.ref j)) (ne : i ≠ j)
    : Checked ir (andL [.ref i, .ref j]) (Emits .and #[.ref i, .ref j] .bool) := by
  have run : (andL [.ref i, .ref j]).run ir = (Gen.mk .and #[.ref i, .ref j] .bool).run ir := by
    simp [andL, ne.symm]
  rw [Checked.congr run]
  exact Checked.mk wf ws .and _ .bool #[] (by simp [hi, hj]) rfl

private theorem Emits.evalAnd {ir : Ir} (wf : IrWF ir) {a b t : Tm}
    (h : Emits .and #[a,b] .bool ir t) (assign env : Nat → IrVal)
    : evalTm ir assign env t
      = .bool ((evalTm ir assign env a).asBool && (evalTm ir assign env b).asBool) := by
  obtain ⟨id, hi, rfl, hop, ha, _⟩ := h
  rw [evalTm_ref_node wf assign env hi]
  simp [evalOp, hop, ha, List.range_succ]

private theorem emitIteInt {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {i j : Nat} (hi : TmClosed ir (.ref i)) (hj : TmHasSort ir .int (.ref j))
    : Checked ir (iteT (.ref i) (.ref j) (.int 0))
        (Emits .ite #[.ref i, .ref j, .int 0] .int) := by
  have run : (iteT (.ref i) (.ref j) (.int 0)).run ir =
      (Gen.mk .ite #[.ref i, .ref j, .int 0] .int).run ir := by
    have neq : SmtAst.Atom.ref j ≠ .int 0 := by intro h; cases h
    simp only [iteT, beq_iff_eq, neq, ite_false, run_bind, srtOf_eq hj, reduceCtorEq]
  rw [Checked.congr run]
  apply Checked.mk wf ws .ite _ .int #[] (by simp [hi, hj.closed, TmBelow])
  simp [memoResultSort, termSort_of hj]

private theorem Emits.evalIteInt {ir : Ir} (wf : IrWF ir) {a b t : Tm}
    (h : Emits .ite #[a,b,.int 0] .int ir t) (assign env : Nat → IrVal)
    : evalTm ir assign env t
      = if (evalTm ir assign env a).asBool then evalTm ir assign env b else .int 0 := by
  obtain ⟨id, hi, rfl, hop, ha, _⟩ := h
  rw [evalTm_ref_node wf assign env hi]
  simp [evalOp, hop, ha, evalTm.eq_2]

private theorem emitIteBoolFalse {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir) {i j : Nat}
    (hi : TmClosed ir (.ref i)) (hj : TmHasSort ir .bool (.ref j)) (ne : i ≠ j)
    : Checked ir (iteT (.ref i) (.ref j) (.bool false))
        (Emits .and #[.ref i, .ref j] .bool) := by
  have run : (iteT (.ref i) (.ref j) (.bool false)).run ir =
      (andL [.ref i, .ref j]).run ir := by
    have neq : SmtAst.Atom.ref j ≠ .bool false := by intro h; cases h
    simp only [iteT, beq_iff_eq, neq, ite_false, run_bind, srtOf_eq hj, ite_true]
  exact (Checked.congr run).mpr (emitAnd wf ws hi hj.closed ne)

private def cellAt (ir : Ir) (a k : Tm) (assign env : Nat → IrVal) : IrVal :=
  (evalTm ir assign env a).apply (evalTm ir assign env k).asInt

private def presentCell (cfg : Bool) (sig config k : Tm) : GM Tm := do
  let tx ← notT (← select sig k)
  if cfg then andL [tx, ← select config k] else pure tx

private def presentValue (cfg : Bool) (ir : Ir) (sig config k : Tm)
    (assign env : Nat → IrVal)
    : Bool :=
  !(cellAt ir sig k assign env).asBool && (!cfg || (cellAt ir config k assign env).asBool)

private theorem presentCell_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (cfg : Bool) {sig config k : Tm} (hs : TmHasSort ir (.arr .bool) sig)
    (hc : TmHasSort ir (.arr .bool) config) (hk : TmClosed ir k)
    : Checked ir (presentCell cfg sig config k)
        (fun out t =>
          (∃ o args, o ≠ Op.select ∧ Emits o args .bool out t)
          ∧ ∀ assign env,
              evalTm out assign env t
              = .bool (presentValue cfg ir sig config k assign env)) := by
  unfold presentCell
  apply (emitSelect wf ws hs hk).bind
  intro mid signature wm em sm hsig
  apply (emitNotSelect wm sm hsig).bind
  intro mid' tx wm' em' sm' htx
  let ext := em.trans em'
  have readValue {out : Ir} (e : IrExtends ir out) {a : Tm} (ha : TmClosed ir a)
      (assign env : Nat → IrVal) :
      cellAt out a k assign env = cellAt ir a k assign env := by
    unfold cellAt
    rw [evalTm_extends e assign env _ ha, evalTm_extends e assign env _ hk]
  cases cfg with
  | false =>
      apply Checked.pure wm' sm'
      refine ⟨⟨.not, _, (by intro h; cases h), htx⟩, ?_⟩
      intro assign env
      rw [htx.evalNot wm', (hsig.extends em').evalSelect wm']
      change IrVal.bool (!(cellAt mid' sig k assign env).asBool) = _
      rw [readValue ext hs.closed]
      simp [presentValue]
  | true =>
      apply (emitSelect wm' sm' (hc.extends ext) (hk.mono ext.1)).bind
      intro out cfg wo eo so hcfg
      have neg := htx.extends eo
      have distinct := neg.distinct hcfg (by intro h; cases h)
      obtain ⟨p, hp, rfl, o, args, sort⟩ := neg
      obtain ⟨q, hq, rfl, op, car, srt⟩ := hcfg
      have ne : p ≠ q := by intro h; subst q; exact distinct rfl
      apply (emitAnd wo so hp hq ne).mono
      intro fin v wfin ef _ hand
      have ht := htx.extends (eo.trans ef)
      have hcfg : Emits .select #[config,k] .bool fin (.ref q) :=
        (show Emits .select #[config,k] .bool out (.ref q) from ⟨q,hq,rfl,op,car,srt⟩).extends ef
      have he := ext.trans (eo.trans ef)
      refine ⟨⟨.and, _, (by intro h; cases h), hand⟩, ?_⟩
      intro assign env
      rw [hand.evalAnd wfin, ht.evalNot wfin, (hsig.extends (em'.trans (eo.trans ef))).evalSelect wfin,
        hcfg.evalSelect wfin]
      change IrVal.bool (!(cellAt fin sig k assign env).asBool && (cellAt fin config k assign env).asBool) = _
      rw [readValue he hs.closed, readValue he hc.closed]
      simp [presentValue]

private def maskCell (intField cfg : Bool) (sig config base k : Tm) : GM Tm := do
  let present ← presentCell cfg sig config k
  let value ← select base k
  iteT present value (if intField then .int 0 else .bool false)

private def maskedValue (intField cfg : Bool) (ir : Ir) (sig config base k : Tm)
    (assign env : Nat → IrVal)
    : IrVal :=
  let present := presentValue cfg ir sig config k assign env
  let value := cellAt ir base k assign env
  if intField then
    (if present then value else .int 0)
  else
    .bool (present && value.asBool)

private theorem maskCell_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (intField cfg : Bool) {sig config base k : Tm} (hs : TmHasSort ir (.arr .bool) sig)
    (hc : TmHasSort ir (.arr .bool) config)
    (ha : TmHasSort ir (.arr (if intField then .int else .bool)) base)
    (hk : TmClosed ir k)
    : Checked ir (maskCell intField cfg sig config base k)
        (fun out t =>
          TmHasSort out (if intField then .int else .bool) t
          ∧ ∀ assign env,
              evalTm out assign env t
              = maskedValue intField cfg ir sig config base k assign env) := by
  unfold maskCell
  apply (presentCell_spec wf ws cfg hs hc hk).bind
  rintro mid present wm em sm ⟨⟨op, args, neq, hp⟩, hv⟩
  apply (emitSelect wm sm (ha.extends em) (hk.mono em.1)).bind
  intro out value wo eo so hvalue
  have presentInfo := hp.extends eo
  have ne := presentInfo.distinct hvalue neq
  obtain ⟨j, hj, rfl, hop, hargs, hsort⟩ := presentInfo
  obtain ⟨i, hi, rfl, o, a, s⟩ := hvalue
  have vinfo : Emits .select #[base,k] (if intField then .int else .bool) out (.ref i) :=
    ⟨i, hi, rfl, o,a,s⟩
  have readValue {fin : Ir} (ext : IrExtends out fin) (assign env : Nat → IrVal) :
      cellAt fin base k assign env = cellAt ir base k assign env := by
    have e := em.trans (eo.trans ext)
    unfold cellAt
    rw [evalTm_extends e assign env _ ha.closed, evalTm_extends e assign env _ hk]
  cases intField with
  | false =>
      have hne : j ≠ i := by intro eq; subst i; exact ne rfl
      apply (emitIteBoolFalse wo so hj vinfo.sorted hne).mono
      intro fin t wfin ef _ ht
      refine ⟨ht.sorted, ?_⟩
      intro assign env
      rw [ht.evalAnd wfin, evalTm_extends (eo.trans ef) assign env _ hp.sorted.closed,
        hv, (vinfo.extends ef).evalSelect wfin]
      change IrVal.bool (presentValue cfg ir sig config k assign env && (cellAt fin base k assign env).asBool) = _
      rw [readValue ef]
      rfl
  | true =>
      apply (emitIteInt wo so hj vinfo.sorted).mono
      intro fin t wfin ef _ ht
      refine ⟨ht.sorted, ?_⟩
      intro assign env
      rw [ht.evalIteInt wfin, evalTm_extends (eo.trans ef) assign env _ hp.sorted.closed,
        hv, (vinfo.extends ef).evalSelect wfin]
      change (if presentValue cfg ir sig config k assign env then cellAt fin base k assign env else .int 0) = _
      rw [readValue ef]
      rfl

private theorem run_lambda (ir : Ir) (s : Srt) (body : Tm → GM Tm)
    : (lam s body).run ir
      = ((do
          let k ← Gen.mk .bvar #[.int ir.depth, .bool false] .int
          modify fun w => { w with depth := ir.depth + 1 }
          let t ← body k
          modify fun w => { w with depth := ir.depth }
          Gen.mk .lam #[k,t] (.arr s) #[bvarId k])
          : GM Tm).run
          ir := by
  unfold lam binders
  rw [run_bind, run_bind, run_get]
  simp [List.range'_succ, show (Srt.int == Srt.bool) = false from rfl]
  generalize (Gen.mk .bvar #[.int ir.depth, .bool false] .int).run ir = bvar
  obtain ⟨k, mid⟩ := bvar
  generalize (body k).run { mid with depth := ir.depth + 1 } = result
  cases result
  rfl

private theorem Checked.depth {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir) (d : Nat)
    : Checked ir (modify fun w => { w with depth := d })
        (fun out _ => out = { ir with depth := d }) :=
  ⟨wf, IrExtends.refl ir, ws, rfl, rfl⟩

private theorem run_oneBinder {α : Type} (ir : Ir) (body : Array Tm → GM α)
    : (binders #[.int] body).run ir
      = ((do
          let k ← Gen.mk .bvar #[.int ir.depth, .bool false] .int
          modify fun w => { w with depth := ir.depth + 1 }
          let a ← body #[k]
          modify fun w => { w with depth := ir.depth }
          return a)
          : GM α).run
          ir := by
  unfold binders
  rw [run_bind, run_get]
  simp [List.range'_succ, show (Srt.int == Srt.bool) = false from rfl]

private theorem Checked.oneBinder {α : Type} {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (body : Array Tm → GM α) (P : Ir → α → Prop)
    (stable : ∀ a b x, IrExtends a b → P a x → P b x)
    (step
      : ∀ mid k,
          IrWF mid
          → ConsSortWF mid
          → IrExtends ir mid
          → TmHasSort mid .int k
          → Checked mid (body #[k]) P)
    : Checked ir (binders #[.int] body) P := by
  rw [Checked.congr (run_oneBinder ir body)]
  apply (Checked.mk wf ws .bvar #[.int ir.depth, .bool false] .int #[] (by simp [TmBelow])
          rfl).bind
  intro mid k wm em sm hk
  apply (Checked.depth wm sm (ir.depth+1)).bind
  rintro bound _ wb eb sb rfl
  apply (step _ k wb sb (em.trans eb) (hk.sorted.extends eb)).bind
  intro out a wo _ so ha
  apply (Checked.depth wo so ir.depth).bind
  intro fin _ wf' ext sf _
  exact Checked.pure wf' sf (stable out fin a ext ha)

private theorem Checked.maxFoldZero {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (hi : Tm) (hc : TmClosed ir hi) (test : Tm → GM Tm)
    (step
      : ∀ mid k,
          IrWF mid
          → ConsSortWF mid
          → IrExtends ir mid
          → TmHasSort mid .int k
          → Checked mid (test k) (fun out t => TmHasSort out .bool t))
    : Checked ir (foldMax (.int 0) hi test Pure.pure (.int 0))
        (fun out t => TmHasSort out .int t) := by
  let post (out : Ir) (r : Tm × Tm × Tm) :=
    TmClosed out r.1 ∧ TmClosed out r.2.1 ∧ TmClosed out r.2.2
  let body (vs : Array Tm) : GM (Tm × Tm × Tm) := do
    let c ← test vs[0]!
    return (vs[0]!, c, vs[0]!)
  have built : Checked ir (binders #[.int] body) post := by
    apply Checked.oneBinder wf ws body post
    · rintro a b ⟨k,c,t⟩ ext ⟨hk, hcond, ht⟩
      exact ⟨hk.mono ext.1,hcond.mono ext.1,ht.mono ext.1⟩
    · intro mid k wm sm em typed
      have step' := step mid k wm sm em typed
      have same : (body #[k]).run mid = ((do let c ← test k; return (k,c,k)) : GM _).run mid := by
        simp only [body, show (#[k] : Array Tm)[0]! = k by simp]
      rw [Checked.congr same]
      apply step'.bind
      intro out cond wo eo so hcond
      exact Checked.pure wo so ⟨typed.closed.mono eo.1,hcond.closed,typed.closed.mono eo.1⟩
  unfold foldMax foldWith
  simp only [pure_bind]
  have same : ((.max : FoldKind) == .any || (.max : FoldKind) == .all) = false := rfl
  simp only [same, Bool.false_eq_true, ite_false]
  apply built.bind
  rintro out ⟨k,c,t⟩ wo ext so ⟨hk,hcond,ht⟩
  have hr : ((srtOf (.int 0) >>= fun srt =>
        Gen.mk (.fold .max) #[k, .int 0, hi, c, t, .int 0] srt #[bvarId k]) : GM Tm).run out =
      (Gen.mk (.fold .max) #[k, .int 0, hi, c, t, .int 0] .int #[bvarId k]).run out := by
    rw [run_bind, run_srtOf]
  rw [Checked.congr hr]
  apply (Checked.mk wo so (.fold .max) _ .int _
          (by simp [hk,hcond,ht,hc.mono ext.1,TmBelow]) rfl).mono
  exact fun _ _ _ _ _ h => h.sorted

private theorem Emits.evalBinder {ir : Ir} (wf : IrWF ir) {args : Array Tm} {k : Tm}
    (h : Emits .bvar args .int ir k) (assign env : Nat → IrVal) (j : Int)
    : evalTm ir assign (bindValue env (bvarId k) (.int j)) k = .int j := by
  obtain ⟨id, hi, rfl, hop, _, _⟩ := h
  rw [evalTm_ref_node wf assign _ hi]
  simp [evalOp, hop, bindValue, bvarId]

private theorem Emits.evalLambda {ir : Ir} (wf : IrWF ir) {k body t : Tm} {s : Srt}
    (h : Emits .lam #[k,body] (.arr s) ir t) (assign env : Nat → IrVal)
    : evalTm ir assign env t
      = .arr (fun j => evalTm ir assign (bindValue env (bvarId k) (.int j)) body) := by
  obtain ⟨id, hi, rfl, hop, ha, _⟩ := h
  rw [evalTm_ref_node wf assign env hi]
  simp [evalOp, hop, ha]
  rfl

private theorem Checked.lambda {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (s : Srt) (body : Tm → GM Tm) (value : (Nat → IrVal) → (Nat → IrVal) → Int → IrVal)
    (hbody
      : ∀ mid k,
          IrWF mid
          → ConsSortWF mid
          → IrExtends ir mid
          → Emits .bvar #[.int ir.depth, .bool false] .int mid k
          → Checked mid (body k)
              (fun out t =>
                TmHasSort out s t
                ∧ ∀ assign env j,
                    evalTm out assign (bindValue env (bvarId k) (.int j)) t
                    = value assign env j))
    : Checked ir (lam s body)
        (fun out t =>
          TmHasSort out (.arr s) t
          ∧ ∀ assign env, evalTm out assign env t = .arr (value assign env)) := by
  rw [Checked.congr (run_lambda ir s body)]
  apply (Checked.mk wf ws .bvar #[.int ir.depth, .bool false] .int #[] (by simp [TmBelow])
          rfl).bind
  intro mid k wm em sm hk
  apply (Checked.depth wm sm (ir.depth+1)).bind
  rintro bound _ wb eb sb rfl
  apply (hbody _ k wb sb (em.trans eb) (hk.extends eb)).bind
  rintro out t wo eo so ⟨ht, hv⟩
  apply (Checked.depth wo so ir.depth).bind
  rintro ready _ wr er sr rfl
  have kl := (hk.extends (eb.trans (eo.trans er))).sorted.closed
  have tl := ht.extends er
  apply (Checked.mk wr sr .lam #[k,t] (.arr s) #[bvarId k]
          (by simp [kl,tl.closed]) (by simp [memoResultSort, termSort_of tl])).mono
  intro fin result wfin ef _ hout
  refine ⟨hout.sorted, ?_⟩
  intro assign env
  rw [hout.evalLambda wfin]
  apply congrArg IrVal.arr
  funext j
  exact (evalTm_extends (er.trans ef) assign _ t ht.closed).trans (hv assign env j)

private theorem Checked.freshArray {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir) (s : Srt)
    : Checked ir (declareArr (.arr s) (some 0))
        (Emits (.arrVar (some 0) none) #[] (.arr s)) := by
  have built := fresh_spec wf (.arrVar (some 0) none) (.arr s) (fun _ => .int 0) (fun _ => .int 0)
  let node : Node := ⟨.arrVar (some 0) none, #[], .arr s, #[], ir.instruction⟩
  let out : Ir := { ir with nodes := ir.nodes.push node }
  have hn : ir.nodes.size < out.nodes.size := by simp [out]
  have hnode : out.nodes[ir.nodes.size] = node := by simp [out]
  refine ⟨built.1, built.2.1, ws.fresh wf _ _, rfl, ir.nodes.size, hn, rfl, ?_⟩
  change out.nodes[ir.nodes.size].op = _ ∧ out.nodes[ir.nodes.size].args = _ ∧
    out.nodes[ir.nodes.size].srt = _
  rw [hnode]
  exact ⟨rfl,rfl,rfl⟩

private theorem Checked.mapArray {α β : Type} {ir : Ir} (wf : IrWF ir)
    (ws : ConsSortWF ir) (xs : Array α) (f : α → GM β) (P : Ir → α → β → Prop)
    (stable : ∀ a b x y, IrExtends a b → P a x y → P b x y)
    (step : ∀ x mid, IrWF mid → ConsSortWF mid → Checked mid (f x) (P · x))
    : Checked ir (xs.mapM f)
        (fun out ys =>
          ∃ h : ys.size = xs.size,
            ∀ (i : Nat) (hi : i < ys.size), P out (xs[i]'(h ▸ hi)) ys[i]) := by
  have loop (ls : List α) (mid : Ir) (wm : IrWF mid) (sm : ConsSortWF mid) :
      Checked mid (ls.mapM f) (fun out ys => ∃ h : ys.length = ls.length,
        ∀ (i : Nat) (hi : i < ys.length), P out (ls[i]'(h ▸ hi)) ys[i]) := by
    induction ls generalizing mid with
    | nil =>
        apply Checked.pure wm sm
        exact ⟨rfl, fun _ h => False.elim (Nat.not_lt_zero _ h)⟩
    | cons x ls ih =>
        rw [List.mapM_cons]
        apply (step x mid wm sm).bind
        intro next v wn _ sn hv
        apply (ih next wn sn).bind
        rintro out ys wo eo so ⟨he, hall⟩
        apply Checked.pure wo so
        refine ⟨by simp [he], ?_⟩
        intro i hi
        cases i with
        | zero => exact stable next out x v eo hv
        | succ i => exact hall i (by simpa using hi)
  have run : (xs.mapM f).run ir = ((List.toArray <$> xs.toList.mapM f) : GM _).run ir := by
    rw [← List.mapM_toArray, Array.toArray_toList]
  rw [Checked.congr run]
  change Checked ir (xs.toList.mapM f >>= fun ys => Pure.pure ys.toArray) _
  apply (loop xs.toList ir wf ws).bind
  rintro out ys wo _ so ⟨he, hall⟩
  apply Checked.pure wo so
  refine ⟨by simpa using he, ?_⟩
  intro i hi
  exact hall i (by simpa using hi)

def TermEnc (ir : Ir) (assign : Nat → IrVal) (s : Srt) (t : Tm) : Prop :=
  TmHasSort ir s t ∧ (evalClosed ir assign t).hasSort s

def IntEnc (ir : Ir) (assign : Nat → IrVal) (lo : Int) (t : Tm) : Prop :=
  TermEnc ir assign .int t ∧ lo ≤ (evalClosed ir assign t).asInt

def FieldsEnc (ir : Ir) (assign : Nat → IrVal) (srts : Array Srt) (ts : Array Tm)
    : Prop :=
  ts.size = srts.size ∧ ∀ i < srts.size, TermEnc ir assign srts[i]! ts[i]!

structure LogEnc (ir : Ir) (assign : Nat → IrVal) (n : Nat) (l : SList) : Prop where
  off : IntEnc ir assign 0 l.off
  len : IntEnc ir assign 0 l.len
  columns : FieldsEnc ir assign ((Ctx.entrySrts ⟨n⟩).map Srt.arr) l.arrs
  masked : ∀ row ∈ evalSList ir assign l, EntryMasked n row

structure NodeEnc (ir : Ir) (assign : Nat → IrVal) (n : Nat) (s : SNode) : Prop where
  role : IntEnc ir assign 0 s.role
  roleBound : (evalClosed ir assign s.role).asInt ≤ 4
  ct : IntEnc ir assign 0 s.ct
  log : LogEnc ir assign n s.log
  ci : IntEnc ir assign 0 s.ci
  sentSize : s.sent.size = n
  sent : ∀ t ∈ s.sent, IntEnc ir assign 0 t
  miSize : s.mi.size = n
  mi : ∀ t ∈ s.mi, IntEnc ir assign 0 t
  nf : TermEnc ir assign .bool s.nf
  vf : IntEnc ir assign (-1) s.vf
  vfBound : (evalClosed ir assign s.vf).asInt < (n : Int)
  pk : TermEnc ir assign .bool s.pk
  votesSize : s.votes.size = n
  votes : ∀ t ∈ s.votes, TermEnc ir assign .bool t
  pvSize : s.pv.size = n
  pv : ∀ t ∈ s.pv, TermEnc ir assign .bool t
  rci : IntEnc ir assign (-1) s.rci

structure MsgEnc (ir : Ir) (assign : Nat → IrVal) (n : Nat) (m : SMsg) : Prop where
  header
    : FieldsEnc ir assign
        #[.int, .int, .int, .int, .int, .bool, .int, .int, .int, .bool, .int, .int]
        (m.extract 0 M_ENTS)
  tag : IntEnc ir assign 0 m[M_TAG]!
  tagBound : (evalClosed ir assign m[M_TAG]!).asInt ≤ 6
  naturals
    : ∀ i ∈
        [
          M_TERM,
          M_PREV,
          M_PREV_TERM,
          M_PRIMARY_COMMIT,
          M_LAST_LOG,
          M_LC_TERM,
          M_LC_INDEX
        ],
        IntEnc ir assign 0 m[i]!
  entries : LogEnc ir assign n (Gen.msgEntries m)

theorem TermEnc.eval_extends {a b : Ir} (ext : IrExtends a b) {assign : Nat → IrVal}
    {s : Srt} {t : Tm} (h : TermEnc a assign s t)
    : evalClosed b assign t = evalClosed a assign t :=
  evalTm_extends ext assign _ t h.1.closed

theorem TermEnc.extends {a b : Ir} (ext : IrExtends a b) {assign : Nat → IrVal}
    {s : Srt} {t : Tm} (h : TermEnc a assign s t)
    : TermEnc b assign s t :=
  ⟨h.1.extends ext, h.eval_extends ext ▸ h.2⟩

private theorem Checked.iteEncoded {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {assign : Nat → IrVal} {c a b : Tm} {s : Srt} {choose : Bool}
    (hs : s ≠ .bool) (hc : Denotes assign (fun _ => .int 0) (.bool choose) ir c)
    (ha : TermEnc ir assign s a) (hb : TermEnc ir assign s b)
    : Checked ir (iteT c a b)
        (fun out t =>
          TermEnc out assign s t
          ∧ evalClosed out assign t
            = if choose then evalClosed ir assign a else evalClosed ir assign b) := by
  have sem := iteT_nonBool_spec wf hs hc.1 ha.1 hb.1.closed assign (fun _ => .int 0)
  apply ((Checked.iteNonBool wf ws hs hc.1 ha.1 hb.1).withSemantics sem).mono
  rintro out t _ _ _ ⟨typed,value⟩
  have eval : evalClosed out assign t = if choose then evalClosed ir assign a else evalClosed ir assign b := by
    simpa only [hc.2, IrVal.asBool] using value.2
  refine ⟨⟨typed, ?_⟩, eval⟩
  rw [eval]
  cases choose
  · exact hb.2
  · exact ha.2

theorem IntEnc.extends {a b : Ir} (ext : IrExtends a b) {assign : Nat → IrVal}
    {lo : Int} {t : Tm} (h : IntEnc a assign lo t)
    : IntEnc b assign lo t :=
  ⟨h.1.extends ext, h.1.eval_extends ext ▸ h.2⟩

theorem FieldsEnc.extends {a b : Ir} (ext : IrExtends a b) {assign : Nat → IrVal}
    {srts : Array Srt} {ts : Array Tm} (h : FieldsEnc a assign srts ts)
    : FieldsEnc b assign srts ts :=
  ⟨h.1, fun i hi => (h.2 i hi).extends ext⟩

private theorem FieldsEnc.closed {ir : Ir} {assign : Nat → IrVal}
    {srts : Array Srt} {ts : Array Tm} (h : FieldsEnc ir assign srts ts)
    : ∀ t ∈ ts, TmClosed ir t := by
  intro t ht
  obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp ht
  have hb := h.2 i (h.1 ▸ hi)
  rw [getElem!_pos ts i hi] at hb
  exact hb.1.closed

theorem LogEnc.extends {a b : Ir} (ext : IrExtends a b) {assign : Nat → IrVal}
    {n : Nat} {l : SList} (h : LogEnc a assign n l)
    : LogEnc b assign n l := by
  refine ⟨h.off.extends ext, h.len.extends ext, h.columns.extends ext, ?_⟩
  rw [evalSList_extends ext assign l h.len.1.1.closed h.off.1.1.closed h.columns.closed]
  exact h.masked

theorem MsgEnc.extends {a b : Ir} (ext : IrExtends a b) {assign : Nat → IrVal}
    {n : Nat} {m : SMsg} (h : MsgEnc a assign n m)
    : MsgEnc b assign n m :=
  ⟨
    h.header.extends ext,
    h.tag.extends ext,
    h.tag.1.eval_extends ext ▸ h.tagBound,
    fun i hi => (h.naturals i hi).extends ext,
    h.entries.extends ext
  ⟩

private theorem TermEnc.denotesBool {ir : Ir} {assign : Nat → IrVal} {t : Tm}
    (h : TermEnc ir assign .bool t)
    : Denotes assign (fun _ => .int 0) (.bool (evalClosed ir assign t).asBool) ir t := by
  refine ⟨h.1.closed, ?_⟩
  change evalClosed ir assign t = .bool (evalClosed ir assign t).asBool
  have hs := h.2
  generalize evalClosed ir assign t = v at hs ⊢
  cases v with
  | bool _ => rfl
  | int _ | arr _ => exact False.elim hs

theorem NodeEnc.extends {a b : Ir} (ext : IrExtends a b) {assign : Nat → IrVal}
    {n : Nat} {st : SNode} (h : NodeEnc a assign n st)
    : NodeEnc b assign n st :=
  ⟨
    h.role.extends ext,
    h.role.1.eval_extends ext ▸ h.roleBound,
    h.ct.extends ext,
    h.log.extends ext,
    h.ci.extends ext,
    h.sentSize,
    fun t ht => (h.sent t ht).extends ext,
    h.miSize,
    fun t ht => (h.mi t ht).extends ext,
    h.nf.extends ext,
    h.vf.extends ext,
    h.vf.1.eval_extends ext ▸ h.vfBound,
    h.pk.extends ext,
    h.votesSize,
    fun t ht => (h.votes t ht).extends ext,
    h.pvSize,
    fun t ht => (h.pv t ht).extends ext,
    h.rci.extends ext
  ⟩

theorem decodeLog_extends {a b : Ir} (ext : IrExtends a b) (assign : Nat → IrVal)
    {n : Nat} {l : SList} (h : LogEnc a assign n l)
    : decodeLog b assign n l = decodeLog a assign n l := by
  unfold decodeLog
  rw [evalSList_extends ext assign l h.len.1.1.closed h.off.1.1.closed]
  exact h.columns.closed

private theorem MsgEnc.headerClosed {ir : Ir} {assign : Nat → IrVal} {n : Nat} {m : SMsg}
    (h : MsgEnc ir assign n m) {i : Nat} (hi : i < M_ENTS)
    : TmClosed ir m[i]! := by
  have size := h.header.1
  have hm : M_ENTS ≤ m.size := by
    rw [Array.size_extract] at size
    change min M_ENTS m.size - 0 = 12 at size
    unfold M_ENTS at *
    omega
  have hit : i < (m.extract 0 M_ENTS).size := by
    rw [size]
    exact hi
  have he : (m.extract 0 M_ENTS)[i] = m[i]! := by
    rw [Array.getElem_extract, getElem!_pos m i (by omega)]
    simp
  rw [← he]
  exact h.header.closed _ (Array.getElem_mem hit)

theorem decodeMessage_extends {a b : Ir} (ext : IrExtends a b) (assign : Nat → IrVal)
    {n : Nat} {m : SMsg} (h : MsgEnc a assign n m)
    : decodeMessage b assign n m = decodeMessage a assign n m := by
  have fields (i : Nat) (hi : i < M_ENTS) :
      evalClosed b assign m[i]! = evalClosed a assign m[i]! :=
    evalTm_extends ext assign _ _ (h.headerClosed hi)
  unfold decodeMessage
  dsimp only
  rw [fields M_TAG (by decide), fields M_TERM (by decide), fields M_PREV (by decide),
    fields M_PREV_TERM (by decide), fields M_PRIMARY_COMMIT (by decide),
    fields M_SUCCESS (by decide), fields M_LAST_LOG (by decide), fields M_LC_TERM (by decide),
    fields M_LC_INDEX (by decide), fields M_GRANTED (by decide), decodeLog_extends ext assign h.entries]

theorem decodeNode_extends {a b : Ir} (ext : IrExtends a b) (assign : Nat → IrVal)
    {n : Nat} {st : SNode} (h : NodeEnc a assign n st)
    : decodeNode b assign n st = decodeNode a assign n st := by
  have peer (xs : Array Tm) (hc : ∀ t ∈ xs, TmClosed a t) (i : Nat) :
      (xs[i]?.map (fun t => (evalClosed b assign t).asInt.toNat)).getD 0 =
        (xs[i]?.map (fun t => (evalClosed a assign t).asInt.toNat)).getD 0 := by
    cases he : xs[i]? with
    | none => rfl
    | some t =>
        have ht : t ∈ xs := by
          obtain ⟨hi, rfl⟩ := Array.getElem?_eq_some_iff.mp he
          exact Array.getElem_mem hi
        simp [evalTm_extends ext assign (fun _ => .int 0) t (hc t ht)]
  have votes (xs : SSet) (hs : xs.size = n) (hc : ∀ t ∈ xs, TmClosed a t) :
      evalSSet b assign n xs = evalSSet a assign n xs := by
    apply CCF.Finset.ext
    intro i
    by_cases hi : i < n
    · have hix : i < xs.size := hs.symm ▸ hi
      have hv := hc xs[i] (Array.getElem_mem hix)
      simp only [mem_evalSSet, hi, true_and, getElem!_pos xs i hix,
        evalTm_extends ext assign (fun _ => .int 0) xs[i] hv]
    · simp [hi]
  unfold decodeNode
  dsimp only
  rw [h.role.1.eval_extends ext, h.ct.1.eval_extends ext, decodeLog_extends ext assign h.log,
    h.ci.1.eval_extends ext, h.nf.eval_extends ext, h.vf.1.eval_extends ext,
    h.pk.eval_extends ext, h.rci.1.eval_extends ext,
    votes st.votes h.votesSize (fun t ht => (h.votes t ht).1.closed),
    votes st.pv h.pvSize (fun t ht => (h.pv t ht).1.closed)]
  congr 1
  · funext i
    exact peer st.sent (fun t ht => (h.sent t ht).1.1.closed) i
  · funext i
    exact peer st.mi (fun t ht => (h.mi t ht).1.1.closed) i

private theorem IntEnc.denotesNat {ir : Ir} {assign : Nat → IrVal} {t : Tm}
    (h : IntEnc ir assign 0 t)
    : Denotes assign (fun _ => .int 0) (.int (evalClosed ir assign t).asInt.toNat) ir
        t := by
  refine ⟨h.1.1.closed, ?_⟩
  change evalClosed ir assign t = .int (evalClosed ir assign t).asInt.toNat
  have hs := h.1.2
  have hn := h.2
  generalize evalClosed ir assign t = v at hs hn ⊢
  cases v with
  | bool _ => exact False.elim hs
  | arr _ => exact False.elim hs
  | int _ => exact congrArg IrVal.int (Int.toNat_of_nonneg hn).symm

private theorem arrayMap_getElem! {α β : Type} [Inhabited α] [Inhabited β]
    (xs : Array α) (f : α → β) {i : Nat} (hi : i < xs.size)
    : (xs.map f)[i]! = f xs[i]! := by
  rw [getElem!_pos (xs.map f) i (by simpa using hi), Array.getElem_map,
    getElem!_pos xs i hi]

/-! ## Declared logs and their witness bases -/

private theorem AssignOK.restrict {a b : Ir} {assign : Nat → IrVal}
    (h : AssignOK b assign) (ext : IrExtends a b)
    : AssignOK a assign := by
  intro i hi
  have ho := h i (Nat.lt_of_lt_of_le hi ext.1)
  rw [ext.node hi] at ho
  exact ho

private def BaseColumns (c : Ctx) (ir : Ir) (bases : Array Tm) : Prop :=
  bases.size = c.entrySrts.size
  ∧ ∀ i < bases.size,
      Emits (.arrVar (some 0) none) #[] (.arr c.entrySrts[i]!) ir bases[i]!

private theorem BaseColumns.extends {c : Ctx} {a b : Ir} {bases : Array Tm}
    (h : BaseColumns c a bases) (ext : IrExtends a b)
    : BaseColumns c b bases :=
  ⟨h.1, fun i hi => (h.2 i hi).extends ext⟩

private theorem BaseColumns.eval {c : Ctx} {ir : Ir} {bases : Array Tm}
    (wf : IrWF ir) (h : BaseColumns c ir bases) {i : Nat} (hi : i < bases.size)
    (assign : Nat → IrVal)
    : ∃ (id : Nat) (hj : id < ir.nodes.size),
        ir.nodes[id].op = .arrVar (some 0) none
        ∧ ir.nodes[id].srt = .arr c.entrySrts[i]!
        ∧ ∀ env, evalTm ir assign env bases[i]! = assign id := by
  obtain ⟨id, hj, eq, hop, _, hs⟩ := h.2 i hi
  refine ⟨id, hj, hop, hs, fun env => ?_⟩
  rw [eq, evalTm_ref_node wf assign env hj]
  simp [evalOp, hop]

private def rawRow (ir : Ir) (assign : Nat → IrVal) (bases : Array Tm) (j : Int)
    : Array IrVal :=
  bases.map fun t => (evalClosed ir assign t).apply j

private theorem baseRow_wellTyped {c : Ctx} {ir : Ir} {bases : Array Tm}
    (wf : IrWF ir) (h : BaseColumns c ir bases) (assign : Nat → IrVal)
    (ok : AssignOK ir assign) (j : Int)
    : RawEntry c (rawRow ir assign bases j) := by
  have size : (rawRow ir assign bases j).size = c.entrySrts.size := by
    change (bases.map (fun t => (evalClosed ir assign t).apply j)).size = _
    rw [Array.size_map, h.1]
  refine ⟨size, ?_⟩
  intro i hi
  have hib : i < bases.size := h.1.symm ▸ hi
  obtain ⟨id, hid, hop, hsort, he⟩ := BaseColumns.eval wf h hib assign
  have valid := ok id hid
  rw [hop, hsort] at valid
  unfold rawRow
  rw [arrayMap_getElem! _ _ hib]
  change ((evalClosed ir assign bases[i]!).apply j).hasSort _ ∧
      ((evalClosed ir assign bases[i]!).apply j).inBounds _ _
  rw [show evalClosed ir assign bases[i]! = assign id from he (fun _ => .int 0)]
  have typed : (assign id).hasSort (.arr c.entrySrts[i]!) ∧ (assign id).inBounds (some 0) none :=
    valid
  generalize assign id = v at typed ⊢
  cases v with
  | arr _ => exact ⟨typed.1 j, typed.2 j⟩
  | int _ | bool _ => exact False.elim typed.1

private theorem declareBases_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir) (c : Ctx)
    : Checked ir (c.entrySrts.mapM fun s => declareArr (.arr s) (some 0))
        (BaseColumns c) := by
  apply (Checked.mapArray wf ws c.entrySrts (fun s => declareArr (.arr s) (some 0))
    (fun out s t => Emits (.arrVar (some 0) none) #[] (.arr s) out t)
    (fun _ _ _ _ ext ht => ht.extends ext) (fun s mid wm sm => Checked.freshArray wm sm s)).mono
  rintro out bases _ _ _ ⟨sz, h⟩
  refine ⟨sz, ?_⟩
  intro i hi
  have hi' : i < c.entrySrts.size := sz ▸ hi
  simpa only [getElem!_pos bases i hi, getElem!_pos c.entrySrts i hi'] using h i hi

private def maskColumn (c : Ctx) (bases : Array Tm) (i : Nat) (a : Tm) : GM Tm :=
  if i == E_TERM || i == E_SIG then
    pure a
  else
    lam c.entrySrts[i]!
      (maskCell (i == E_REQ) (E_CFG_START ≤ i && i < E_RC_START c.n) bases[E_SIG]!
        bases[E_HAS_CFG]! a)

private def maskedDatum (c : Ctx) (i : Nat) (row : Array IrVal) : IrVal :=
  let allowed :=
    !row[E_SIG]!.asBool
    && (!(E_CFG_START ≤ i && i < E_RC_START c.n) || row[E_HAS_CFG]!.asBool)
  if i == E_REQ then
    (if allowed then row[i]! else .int 0)
  else
    .bool (allowed && row[i]!.asBool)

private theorem maskedDatum_eq_maskField {c : Ctx} {row : Array IrVal} {i : Nat}
    (raw : RawEntry c row) (hi : i < c.entrySrts.size)
    (skip : ¬ (i = E_TERM ∨ i = E_SIG))
    : maskedDatum c i row = maskField c.n i row := by
  have test : (!(E_CFG_START ≤ i && i < E_RC_START c.n) || row[E_HAS_CFG]!.asBool) =
      (if E_CFG_START ≤ i ∧ i < E_RC_START c.n then row[E_HAS_CFG]!.asBool else true) := by
    by_cases h : E_CFG_START ≤ i ∧ i < E_RC_START c.n
    · simp [h.1, h.2]
    · have h' : (E_CFG_START ≤ i && i < E_RC_START c.n) = false := by
        apply Bool.eq_false_iff.mpr
        simpa [Bool.and_eq_true] using h
      simp [h, h']
  unfold maskedDatum maskField
  rw [test, ite_eq_right skip]
  by_cases req : i = E_REQ
  · simp [req]
  · have hb := raw.boolEq hi ⟨fun h => skip (Or.inl h), req⟩
    simp only [beq_iff_eq, req, ite_false]
    generalize (!row[E_SIG]!.asBool &&
        (if E_CFG_START ≤ i ∧ i < E_RC_START c.n then row[E_HAS_CFG]!.asBool else true)) = b
    cases b
    · rfl
    · exact hb.symm

private def ColumnEncoded (c : Ctx) (base : Ir) (bases : Array Tm)
    (out : Ir) (i : Nat) (t : Tm)
    : Prop :=
  TmHasSort out (.arr c.entrySrts[i]!) t
  ∧ (∀ assign env,
      AssignOK out assign
      → evalTm out assign env t
        = .arr (fun j => maskField c.n i (rawRow base assign bases j)))
  ∧ BinderFree out t

private theorem ColumnEncoded.extends {c : Ctx} {base out fin : Ir} {bases : Array Tm}
    {i : Nat} {t : Tm} (h : ColumnEncoded c base bases out i t) (ext : IrExtends out fin)
    : ColumnEncoded c base bases fin i t := by
  refine ⟨h.1.extends ext, (fun assign env ok => ?_), h.2.2.extends ext⟩
  rw [evalTm_extends ext assign env _ h.1.closed]
  exact h.2.1 assign env (AssignOK.restrict ok ext)

private theorem maskColumn_spec {c : Ctx} {base ir : Ir} (wb : IrWF base) (wf : IrWF ir)
    (ws : ConsSortWF ir) (ext : IrExtends base ir) {bases : Array Tm}
    (h : BaseColumns c base bases) (i : Nat) (hi : i < bases.size)
    : Checked ir (maskColumn c bases i bases[i]) (ColumnEncoded c base bases · i) := by
  have hi' : i < c.entrySrts.size := h.1 ▸ hi
  have ha0 := (h.2 i hi).sorted
  rw [getElem!_pos bases i hi] at ha0
  have colSort := ha0.extends ext
  have hs : E_SIG < bases.size := by
    rw [h.1, entrySrts_size]
    simp [E_SIG, E_CFG_START, E_RC_START]
    omega
  have hc : E_HAS_CFG < bases.size := by
    rw [h.1, entrySrts_size]
    simp [E_HAS_CFG, E_CFG_START, E_RC_START]
    omega
  unfold maskColumn
  by_cases skip : i = E_TERM ∨ i = E_SIG
  · simp only [Bool.or_eq_true, beq_iff_eq, skip, ite_true]
    have free : BinderFree ir bases[i] := by
      refine ⟨colSort.closed, fun assign env => ?_⟩
      obtain ⟨_, _, _, _, he⟩ := BaseColumns.eval wb h hi assign
      rw [getElem!_pos bases i hi] at he
      exact (evalTm_extends ext assign env _ ha0.closed).trans
        ((he env).trans ((he _).symm.trans (evalTm_extends ext assign _ _ ha0.closed).symm))
    refine Checked.pure wf ws ⟨colSort, (fun assign env ok => ?_), free⟩
    obtain ⟨id, hid, hop, sort, he⟩ := BaseColumns.eval wb h hi assign
    have hval := (AssignOK.restrict ok ext) id hid
    rw [hop, sort] at hval
    have hsort : (assign id).hasSort (.arr c.entrySrts[i]!) := hval.1
    rw [getElem!_pos bases i hi] at he
    rw [evalTm_extends ext assign env _ ha0.closed, he env]
    have each (j : Int) : maskField c.n i (rawRow base assign bases j) = (assign id).apply j := by
      rw [maskField, ite_eq_left skip, rawRow, arrayMap_getElem! _ _ hi,
        getElem!_pos bases i hi]
      unfold evalClosed
      rw [he]
    have eqFun := funext each
    rw [eqFun]
    generalize assign id = v at hsort ⊢
    cases v with
    | arr _ => rfl
    | int _ | bool _ => exact False.elim hsort
  · simp only [Bool.or_eq_true, beq_iff_eq, skip, ite_false]
    have term : i ≠ E_TERM := fun eq => skip (Or.inl eq)
    have sortEq : c.entrySrts[i]! = if i == E_REQ then .int else .bool := by
      rw [entrySrts_at c hi']
      simp [term, beq_iff_eq]
    have sigSort := (h.2 E_SIG hs).sorted
    have cfgSort := (h.2 E_HAS_CFG hc).sorted
    rw [entrySrts_at c (h.1 ▸ hs)] at sigSort
    rw [entrySrts_at c (h.1 ▸ hc)] at cfgSort
    have sigSort' : TmHasSort base (.arr .bool) bases[E_SIG]! := by
      simpa [E_SIG, E_TERM, E_REQ] using sigSort
    have cfgSort' : TmHasSort base (.arr .bool) bases[E_HAS_CFG]! := by
      simpa [E_HAS_CFG, E_TERM, E_REQ] using cfgSort
    rw [sortEq] at colSort
    apply (Checked.lambda wf ws _ _
            (fun assign _ j => maskedDatum c i (rawRow base assign bases j)) ?_).mono
    · intro out t _ eo _ ht
      refine ⟨ht.1, (fun assign env ok => ?_), ⟨ht.1.closed, fun assign env =>
        (ht.2 assign env).trans (ht.2 assign (fun _ => .int 0)).symm⟩⟩
      rw [ht.2]
      apply congrArg IrVal.arr
      funext j
      exact maskedDatum_eq_maskField (baseRow_wellTyped wb h assign (AssignOK.restrict ok (ext.trans eo)) j) hi' skip
    · intro mid k wm sm em hk
      let all := ext.trans em
      have result := maskCell_spec wm sm (i == E_REQ) (E_CFG_START ≤ i && i < E_RC_START c.n)
        (sigSort'.extends all) (cfgSort'.extends all) (colSort.extends em) hk.sorted.closed
      apply result.mono
      intro out t _ _ _ ht
      refine ⟨sortEq.symm ▸ ht.1, ?_⟩
      intro assign env j
      let bound := bindValue env (bvarId k) (.int j)
      have key : evalTm mid assign bound k = .int j := hk.evalBinder wm assign env j
      have raw (idx : Nat) (hb : idx < bases.size) :
          cellAt mid bases[idx]! k assign bound = (rawRow base assign bases j)[idx]! := by
        obtain ⟨id, _, _, _, he⟩ := BaseColumns.eval wb h hb assign
        unfold cellAt rawRow
        rw [key, arrayMap_getElem! _ _ hb,
          evalTm_extends all assign bound _ (h.2 idx hb).sorted.closed, he bound]
        change (assign id).apply j = _
        rw [show evalClosed base assign bases[idx]! = assign id from he (fun _ => .int 0)]
      have he := ht.2 assign bound
      have rawThis := raw i hi
      rw [getElem!_pos bases i hi] at rawThis
      simpa only [maskedValue, presentValue, maskedDatum, raw E_SIG hs, raw E_HAS_CFG hc,
        rawThis]
        using he

private theorem run_declareLogWithBases (ir : Ir) (c : Ctx) (len : Tm)
    : (Gen.declareLogWithBases c len).run ir
      = ((do
          let bases ← c.entrySrts.mapM fun s => declareArr (.arr s) (some 0)
          let arrs ← bases.mapIdxM (maskColumn c bases)
          return ({ off := .int 0, len, arrs }, bases))
          : GM (SList × Array Tm)).run
          ir := by
  unfold Gen.declareLogWithBases maskColumn maskCell presentCell
  apply congrArg (fun m : GM (SList × Array Tm) => m.run ir)
  apply congrArg (fun g : Array Tm → GM (SList × Array Tm) =>
    (c.entrySrts.mapM fun s => declareArr (.arr s) (some 0)) >>= g)
  funext bases
  dsimp only
  congr 1
  apply congrArg (fun g : Nat → Tm → GM Tm => bases.mapIdxM g)
  funext i a
  split
  · rfl
  · apply congrArg (lam c.entrySrts[i]!)
    funext k
    by_cases h : (E_CFG_START ≤ i && i < E_RC_START c.n) = true
    · simp only [h, ite_true, bind_assoc]
    · simp only [h, Bool.false_eq_true, ite_false, bind_assoc, pure_bind]

/-- Every row of a declared log is canonical, and decodes to the same entry as
the corresponding unmasked row of its witness bases. -/
theorem declareLogWithBases_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (scope : CmdsScoped ir) (c : Ctx) (len : Tm) (assign : Nat → IrVal)
    (hlen : IntEnc ir assign 0 len)
    : Builds ir (Gen.declareLogWithBases c len)
        (fun out (log, bases) =>
          ConsSortWF out
          ∧ CmdsScoped out
          ∧ log.len = len
          ∧ log.off = .int 0
          ∧ bases.size = c.entrySrts.size
          ∧ (∀ a ∈ log.arrs, BinderFree out a)
          ∧ (AssignOK out assign
              → LogEnc out assign c.n log
                ∧ decodeLog out assign c.n log
                  = decodeLog out assign c.n ⟨bases, .int 0, len⟩)) := by
  rw [Builds.congr (run_declareLogWithBases ir c len)]
  have built : Checked ir (do
      let bases ← c.entrySrts.mapM fun s => declareArr (.arr s) (some 0)
      let arrs ← bases.mapIdxM (maskColumn c bases)
      return ({ off := .int 0, len, arrs }, bases))
      (fun out ((log : SList), bases) =>
        log.len = len ∧ log.off = .int 0 ∧ BaseColumns c out bases ∧
        log.arrs.size = bases.size ∧
        ∀ i (hi : i < log.arrs.size), ColumnEncoded c out bases out i log.arrs[i]) := by
    apply (declareBases_spec wf ws c).bind
    intro mid bases wm _ sm hb
    apply (Checked.mapIdxM wm sm bases (maskColumn c bases) (ColumnEncoded c mid bases)
      (fun _ _ _ _ ext ht => ht.extends ext)
      (fun i hi fin wfin sfin ext => maskColumn_spec wm wfin sfin ext hb i hi)).bind
    rintro out arrs wo eo so ⟨size, each⟩
    apply Checked.pure wo so
    refine ⟨rfl, rfl, BaseColumns.extends hb eo, size, ?_⟩
    intro i hi
    refine ⟨(each i hi).1, (fun ρ env ok => ?_), (each i hi).2.2⟩
    rw [(each i hi).2.1 ρ env ok]
    apply congrArg IrVal.arr
    funext j
    have same : rawRow mid ρ bases j = rawRow out ρ bases j := by
      unfold rawRow
      apply Array.map_congr_left
      intro t ht
      obtain ⟨k, hk, rfl⟩ := Array.mem_iff_getElem.mp ht
      have closed := (hb.2 k hk).sorted.closed
      rw [getElem!_pos bases k hk] at closed
      unfold evalClosed
      rw [evalTm_extends eo ρ (fun _ => .int 0) _ closed]
    rw [same]
  apply Builds.mono built
  rintro out ⟨log, bases⟩ wo ext ⟨so, cmds, eqLen, eqOff, hb, width, cols⟩
  refine ⟨so, CmdsScoped.extends ext cmds scope, eqLen, eqOff, hb.1, ?_, ?_⟩
  · intro a ha
    obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp ha
    exact (cols i hi).2.2
  · intro ok
    let row (j : Int) := rawRow out assign bases j
    have logWidth : log.arrs.size = c.entrySrts.size := width.trans hb.1
    have colEval (i : Nat) (hi : i < log.arrs.size) :
        evalClosed out assign log.arrs[i]! =
          .arr (fun j => (entryFields c.n (decodeEntry c.n (row j)))[i]!) := by
      rw [getElem!_pos log.arrs i hi]
      unfold evalClosed
      rw [(cols i hi).2.1 assign (fun _ => .int 0) ok]
      apply congrArg IrVal.arr
      funext j
      exact maskField_eq_entryFields (baseRow_wellTyped wo hb assign ok j) i (logWidth ▸ hi)
    have rowEval (j : Int) :
        rawRow out assign log.arrs j = entryFields c.n (decodeEntry c.n (row j)) := by
      apply Array.ext
      · change (log.arrs.map (fun t => (evalClosed out assign t).apply j)).size = _
        rw [Array.size_map, logWidth, entrySrts_size, entryFields_size]
      · intro i hi hi'
        have hia : i < log.arrs.size := by
          change i < (log.arrs.map (fun t => (evalClosed out assign t).apply j)).size at hi
          simpa only [Array.size_map] using hi
        have same : (rawRow out assign log.arrs j)[i]! =
            (entryFields c.n (decodeEntry c.n (row j)))[i]! := by
          unfold rawRow
          rw [arrayMap_getElem! _ _ hia, colEval i hia]
          rfl
        rwa [getElem!_pos (rawRow out assign log.arrs j) i hi,
          getElem!_pos _ i hi'] at same
    have zeroEval : evalClosed out assign (.int 0) = .int 0 :=
      (Denotes.int out assign (fun _ => .int 0) 0).2
    have offEval : evalClosed out assign log.off = .int 0 := by
      rwa [eqOff]
    have eqRaw :
        evalSList out assign log =
          (evalSList out assign ⟨bases, .int 0, len⟩).map (fun r => entryFields c.n (decodeEntry c.n r)) := by
      unfold evalSList
      rw [List.map_map, eqLen, offEval]
      apply List.map_congr_left
      intro i _
      simp only [Function.comp_def, zeroEval]
      change rawRow out assign log.arrs (0 + (i : Int)) =
        entryFields c.n (decodeEntry c.n (row (0 + (i : Int))))
      exact rowEval _
    constructor
    · refine ⟨?_, ?_, ⟨by simpa using logWidth, ?_⟩, ?_⟩
      · rw [eqOff]
        exact ⟨⟨rfl, by rw [zeroEval]; trivial⟩, by rw [zeroEval]; decide⟩
      · rw [eqLen]
        exact hlen.extends ext
      · intro i hi
        have hi' : i < c.entrySrts.size := by simpa using hi
        have hia : i < log.arrs.size := logWidth.symm ▸ hi'
        rw [arrayMap_getElem! _ _ hi']
        exact ⟨by rw [getElem!_pos log.arrs i hia]; exact (cols i hia).1,
          by rw [colEval i hia]; exact fun j => entryFields_typed c _ i hi'⟩
      · rw [eqRaw]
        intro r hr
        obtain ⟨r, _, rfl⟩ := List.mem_map.mp hr
        unfold EntryMasked
        rw [decodeEntry_entryFields (decodeEntry_within _ _)]
    · unfold decodeLog
      rw [eqRaw, List.map_map]
      apply List.map_congr_left
      intro r _
      exact decodeEntry_entryFields (decodeEntry_within _ _)

/-- Declaring a log without retaining witness bases has the same encoding guarantees. -/
theorem declareLog_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (scope : CmdsScoped ir) (c : Ctx) (len : Tm) (assign : Nat → IrVal)
    (hlen : IntEnc ir assign 0 len)
    : Builds ir (Gen.declareLog c len)
        (fun out log =>
          ConsSortWF out
          ∧ CmdsScoped out
          ∧ log.len = len
          ∧ log.off = .int 0
          ∧ (∀ a ∈ log.arrs, BinderFree out a)
          ∧ (AssignOK out assign → LogEnc out assign c.n log)) := by
  unfold Gen.declareLog
  change Builds ir (Gen.declareLogWithBases c len >>= fun pair => pure pair.1) _
  apply (declareLogWithBases_spec wf ws scope c len assign hlen).bind
  rintro out ⟨log, bases⟩ wo _ ⟨sort, scope', eqLen, eqOff, _, free, enc⟩
  exact Builds.pure wo ⟨sort, scope', eqLen, eqOff, free, fun ok => (enc ok).1⟩

/-! ## Log and configuration queries -/

private theorem LogEnc.field {ir : Ir} {assign : Nat → IrVal} {n : Nat} {l : SList}
    (hl : LogEnc ir assign n l) {i : Nat} {s : Srt} (hi : i < (Ctx.entrySrts ⟨n⟩).size)
    (hs : (Ctx.entrySrts ⟨n⟩)[i]! = s)
    : i < l.arrs.size ∧ TermEnc ir assign (.arr s) l.arrs[i]! := by
  have hr := hl.columns.2 i (by simpa using hi)
  rw [arrayMap_getElem! _ _ hi, hs] at hr
  exact ⟨by simpa [hl.columns.1] using hi, hr⟩

private theorem getF_denotes {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    (log : SList) {i : Tm} (f : Nat) (off idx : Int)
    (hoff : Denotes assign env (.int off) ir log.off)
    (hi : Denotes assign env (.int idx) ir i)
    (hf : TmClosed ir log.arrs[f]!)
    : Builds ir (log.getF i f)
        (fun out t =>
          Denotes assign env ((evalTm ir assign env log.arrs[f]!).apply (off + idx)) out t
          ∧ ∃ id, t = .ref id) := by
  unfold SList.getF
  apply (addT_spec wf assign env hoff hi).bind
  intro mid k wm ext hk
  have step := select_denotes wm (hf.mono ext.1) hk.1 assign env
  have ref : Builds mid (select log.arrs[f]! k) (fun _ t => ∃ id, t = .ref id) := by
    unfold select
    rw [Builds.congr (show
      ((srtOf log.arrs[f]! >>= fun s => mk .select #[log.arrs[f]!, k] s.elem) : GM Tm).run mid =
        (mk .select #[log.arrs[f]!, k] ((srtOf log.arrs[f]!).run mid).1.elem).run mid by
          rw [run_bind, run_srtOf])]
    apply (mk_builds wm .select _ _ #[] (by simp [hf.mono ext.1, hk.1])).mono
    rintro _ _ _ _ ⟨id, _, eq, _, _, _⟩
    exact ⟨id, eq⟩
  have den : Builds mid (select log.arrs[f]! k)
      (Denotes assign env ((evalTm ir assign env log.arrs[f]!).apply (off + idx))) := by
    simpa only [hk.2, IrVal.asInt, evalTm_extends ext assign env _ hf] using step
  exact ⟨den.1, den.2.1, den.2.2, ref.2.2⟩

private theorem IntEnc.denotesInt {ir : Ir} {assign : Nat → IrVal} {t : Tm} {lo : Int}
    (h : IntEnc ir assign lo t)
    : Denotes assign (fun _ => .int 0) (.int (evalClosed ir assign t).asInt) ir t := by
  refine ⟨h.1.1.closed, ?_⟩
  change evalClosed ir assign t = .int (evalClosed ir assign t).asInt
  have hs := h.1.2
  generalize evalClosed ir assign t = v at hs ⊢
  cases v with
  | bool _ | arr _ => exact False.elim hs
  | int _ => rfl

private theorem intEnc_fromDenotes {ir : Ir} {assign : Nat → IrVal} {t : Tm} {v lo : Int}
    (hs : TmHasSort ir .int t) (hd : Denotes assign (fun _ => .int 0) (.int v) ir t)
    (hl : lo ≤ v)
    : IntEnc ir assign lo t := by
  have ev : evalClosed ir assign t = .int v := hd.2
  exact ⟨⟨hs, by rw [ev]; trivial⟩, by rw [ev]; exact hl⟩

private theorem boolEnc_fromDenotes {ir : Ir} {assign : Nat → IrVal} {t : Tm} {v : Bool}
    (hs : TmHasSort ir .bool t) (hd : Denotes assign (fun _ => .int 0) (.bool v) ir t)
    : TermEnc ir assign .bool t := by
  have ev : evalClosed ir assign t = .bool v := hd.2
  exact ⟨hs, by rw [ev]; trivial⟩

private theorem intEnc_literal (ir : Ir) (assign : Nat → IrVal) {lo x : Int} (hx : lo ≤ x)
    : IntEnc ir assign lo (.int x) :=
  intEnc_fromDenotes rfl (Denotes.int ir assign _ x) hx

private theorem boolEnc_literal (ir : Ir) (assign : Nat → IrVal) (b : Bool)
    : TermEnc ir assign .bool (.bool b) :=
  boolEnc_fromDenotes rfl (Denotes.bool ir assign _ b)

theorem becomeAwareOfNewTerm_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {st : SNode} {term : Tm} {k : Nat}
    (h : NodeEnc ir assign n st)
    (ht : Denotes assign (fun _ => .int 0) (.int k) ir term)
    : Builds ir (Gen.becomeAwareOfNewTerm st term)
        (fun out next =>
          decodeNode out assign n next
          = Model.Node.becomeAwareOfNewTerm (decodeNode ir assign n st) k) := by
  let env : Nat → IrVal := fun _ => .int 0
  let old := (evalClosed ir assign st.ct).asInt.toNat
  have hct : Denotes assign env (.int old) ir st.ct := h.ct.denotesNat
  have ht' : Denotes assign env (.int k) ir term := ht
  unfold Gen.becomeAwareOfNewTerm
  apply (eqT_int_spec wf assign env hct ht').bind
  intro mid eq wm em heq
  have choice := iteT_nonBool_spec (s := .int) wm (by decide)
    heq.1 (h.vf.1.1.extends em) (b := .int (-1)) trivial assign env
  apply choice.bind
  intro out vf wo eo hvf
  apply Builds.pure wo
  let ext := em.trans eo
  rw [← decodeNode_extends ext assign h]
  have hnew := (ht.extends ext).2
  have hn := (hct.extends ext).2
  have he : evalTm mid assign env eq = .bool ((old : Int) == (k : Int)) := heq.2
  have hsame : ((old : Int) == (k : Int)) = decide (old = k) := by
    rw [Bool.eq_iff_iff, beq_iff_eq, decide_eq_true_eq]
    omega
  have hv : evalClosed out assign vf =
      if old = k then evalClosed out assign st.vf else .int (-1) := by
    change evalClosed out assign vf = _
    have hvEval := hvf.2
    rw [he, hsame, evalTm_extends em assign env st.vf h.vf.1.1.closed,
      ← evalTm_extends ext assign env st.vf h.vf.1.1.closed] at hvEval
    simpa only [evalTm.eq_2, IrVal.asBool, decide_eq_true_eq] using hvEval
  unfold decodeNode Model.Node.becomeAwareOfNewTerm
  dsimp only
  simp only [show evalClosed out assign st.ct = .int old from hn, hnew, hv,
    h.votesSize, h.pvSize, evalSSet_empty, ROLE_FOLLOWER,
    evalTm.eq_1, evalTm.eq_2, IrVal.asInt, IrVal.asBool, decodeRole, Int.toNat_natCast]
  by_cases same : old = k
  · simp [same] <;> rfl
  · simp [same]

private theorem voteResetEncoding {a b : Ir} (ext : IrExtends a b) {assign : Nat → IrVal}
    {n : Nat} {st : SNode} (enc : NodeEnc a assign n st) (term : Tm) (k : Nat)
    {vf : Tm} (typed : TmHasSort b .int vf)
    (den : Denotes assign (fun _ => .int 0) (.int k) b term)
    (termSort : TmHasSort b .int term)
    (ev
      : evalClosed b assign vf
        = if k = (evalClosed a assign st.ct).asInt.toNat then
            evalClosed b assign st.vf
          else
            .int (-1))
    : NodeEnc b assign n
        {
          st with
            role := .int ROLE_FOLLOWER
            ct := term
            nf := .bool true
            vf
            pk := .bool false
            votes := SSet.empty st.votes.size
            pv := SSet.empty st.pv.size
        } := by
  have h := enc.extends ext
  refine {
    h with
    role := ?_
    roleBound := ?_
    ct := ?_
    nf := ?_
    vf := ?_
    vfBound := ?_
    pk := ?_
    votesSize := ?_
    votes := ?_
    pvSize := ?_
    pv := ?_
  }
  · exact intEnc_fromDenotes rfl (Denotes.int b assign _ ROLE_FOLLOWER) (by decide)
  · change (evalClosed b assign (.int ROLE_FOLLOWER)).asInt ≤ 4
    have ht : evalClosed b assign (.int ROLE_FOLLOWER) = .int ROLE_FOLLOWER :=
      (Denotes.int b assign _ _).2
    rw [ht]
    decide
  · exact intEnc_fromDenotes termSort den (by omega)
  · exact boolEnc_literal b assign true
  · refine ⟨⟨typed, ?_⟩, ?_⟩
    · rw [ev]
      split
      · exact h.vf.1.2
      · trivial
    · rw [ev]
      split
      · exact h.vf.2
      · change (-1 : Int) ≤ -1
        omega
  · rw [ev]
    split
    · exact h.vfBound
    · change (-1 : Int) < (n : Int)
      omega
  · exact boolEnc_literal b assign false
  · simpa [SSet.empty] using h.votesSize
  · intro t ht
    have eq : t = .bool false := (Array.mem_replicate.mp ht).2
    rw [eq]
    exact boolEnc_literal b assign false
  · simpa [SSet.empty] using h.pvSize
  · intro t ht
    have eq : t = .bool false := (Array.mem_replicate.mp ht).2
    rw [eq]
    exact boolEnc_literal b assign false

theorem becomeAwareOfNewTerm_encoded {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (st : SNode) (h : NodeEnc ir assign n st)
    {term : Tm} {k : Nat} (hte : TmHasSort ir .int term)
    (ht : Denotes assign (fun _ => .int 0) (.int k) ir term)
    : Builds ir (Gen.becomeAwareOfNewTerm st term)
        (fun out t =>
          ConsSortWF out
          ∧ out.cmds = ir.cmds
          ∧ NodeEnc out assign n t
          ∧ decodeNode out assign n t
            = Model.Node.becomeAwareOfNewTerm (decodeNode ir assign n st) k) := by
  let env : Nat → IrVal := fun _ => .int 0
  let old := (evalClosed ir assign st.ct).asInt.toNat
  have hct : Denotes assign env (.int old) ir st.ct := h.ct.denotesNat
  have hterm : Denotes assign env (.int k) ir term := ht
  have pureChecked : Checked ir (Gen.becomeAwareOfNewTerm st term) (fun out t => NodeEnc out assign n t) := by
    unfold Gen.becomeAwareOfNewTerm
    have cmp := (Checked.eqInt wf ws h.ct.1.1 hte).withSemantics (eqT_int_spec wf assign env hct hterm)
    apply cmp.bind
    rintro mid same wm em sm ⟨typed, hs⟩
    have enc := h.vf.1.1.extends em
    have choice := Checked.iteNonBool wm sm (s := .int) (by decide) typed.closed enc (b := .int (-1)) rfl
    have sem := iteT_nonBool_spec wm (s := .int) (by decide) typed.closed enc
      (b := .int (-1)) trivial assign env
    apply (choice.withSemantics sem).bind
    rintro out vf wo eo so ⟨vfSort,vfEval⟩
    apply Checked.pure wo so
    let ext := em.trans eo
    apply voteResetEncoding ext h _ k vfSort (ht.extends ext) (hte.extends ext)
    have same : ((old : Int) == (k : Int)) = decide (k = old) := by
      rw [Bool.eq_iff_iff, beq_iff_eq, decide_eq_true_eq]
      omega
    have ev := vfEval.2
    rw [hs.2, same, evalTm.eq_2, ← evalTm_extends eo assign env st.vf enc.closed] at ev
    simpa only [IrVal.asBool, decide_eq_true_eq] using ev
  exact pureChecked.withSemantics (becomeAwareOfNewTerm_spec wf assign h ht)

private theorem decodeEntry_signature (n : Nat) (row : Array IrVal)
    : (decodeEntry n row).content.isSignature = row[E_SIG]!.asBool := by
  unfold decodeEntry
  cases row[E_SIG]!.asBool <;> simp [Model.Node.EntryContent.isSignature]

private theorem signatureAt_formula (ir : Ir) (assign : Nat → IrVal) (n : Nat)
    (log : SList) (i : Nat) (hi : E_SIG < log.arrs.size)
    : Model.Node.isSignatureAt (decodeLog ir assign n log) i
      = (decide (1 ≤ i)
          && decide (i ≤ (evalClosed ir assign log.len).asInt.toNat)
          && ((evalClosed ir assign log.arrs[E_SIG]!).apply
                ((evalClosed ir assign log.off).asInt + ((i : Int) - 1))).asBool) := by
  let rows := evalSList ir assign log
  have hlen : rows.length = (evalClosed ir assign log.len).asInt.toNat :=
    evalSList_length ir assign log
  cases i with
  | zero => rfl
  | succ i =>
      unfold Model.Node.isSignatureAt Model.Node.entryAt?
      simp only [Nat.succ_ne_zero, ite_false, Nat.add_sub_cancel, Nat.one_le_of_lt (Nat.zero_lt_succ i),
        decide_true, Bool.true_and]
      by_cases h : i < rows.length
      · have h' : i < (decodeLog ir assign n log).length := by
          simpa [decodeLog, rows] using h
        rw [getElem?_pos (decodeLog ir assign n log) i h']
        have hrow := evalSList_getElem ir assign log i h
        have hk : ((i + 1 : Nat) : Int) - 1 = i := by omega
        have hn : i + 1 ≤ (evalClosed ir assign log.len).asInt.toNat := by omega
        simp only [decodeLog, List.getElem_map, decodeEntry_signature, hrow,
          arrayMap_getElem! log.arrs _ hi, hk, hn, decide_true, Bool.true_and]
        rfl
      · have h' : ¬ i < (decodeLog ir assign n log).length := by
          simpa [decodeLog, rows] using h
        rw [getElem?_neg (decodeLog ir assign n log) i h']
        have hn : ¬ i + 1 ≤ (evalClosed ir assign log.len).asInt.toNat := by omega
        simp [hn]

private theorem isSignatureAt_wire {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    {log : SList} {index : Tm} {i k off : Int} {flag : Bool}
    (hi : Denotes assign env (.int i) ir index)
    (hl : Denotes assign env (.int k) ir log.len)
    (ho : Denotes assign env (.int off) ir log.off)
    (col : TmClosed ir log.arrs[E_SIG]!)
    (read : (evalTm ir assign env log.arrs[E_SIG]!).apply (off + (i + (-1))) = .bool flag)
    : Builds ir (Gen.isSignatureAt log index)
        (Denotes assign env (.bool (decide (1 ≤ i) && decide (i ≤ k) && flag))) := by
  unfold Gen.isSignatureAt
  have lhs := le_spec wf (a := .int 1) trivial hi.1 assign env
  apply lhs.bind
  intro mid nonzero wm em hnz
  have rhs := le_spec wm (hi.extends em).1 (hl.extends em).1 assign env
  apply rhs.bind
  intro mid' inside wm' em' hin
  let e1 := em.trans em'
  apply (addK_spec wm' assign env (hi.extends e1) (-1)).bind
  intro mid'' pos wm'' em'' hpos
  let e2 := e1.trans em''
  have access := (getF_denotes wm'' assign env log E_SIG off (i + (-1))
    (ho.extends e2) hpos (col.mono e2.1)).mono (fun _ _ _ _ h => h.1)
  have readFlag : Builds mid'' (log.getF pos E_SIG) (Denotes assign env (.bool flag)) := by
    rwa [evalTm_extends e2 assign env _ col, read] at access
  apply readFlag.bind
  intro out sig wo eo hsig
  have v0 : Denotes assign env (.bool (decide (1 ≤ i))) out nonzero := by
    simpa only [evalTm.eq_2, IrVal.asInt, hi.2]
      using hnz.extends (em'.trans (em''.trans eo))
  have v1 : Denotes assign env (.bool (decide (i ≤ k))) out inside := by
    simpa only [IrVal.asInt, (hi.extends em).2, (hl.extends em).2]
      using hin.extends (em''.trans eo)
  have terms : BoolTerms out assign env [nonzero, inside, sig] := by
    intro t ht
    simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
    rcases ht with rfl | rfl | rfl
    · exact ⟨v0.1, _, v0.2⟩
    · exact ⟨v1.1, _, v1.2⟩
    · exact ⟨hsig.1, _, hsig.2⟩
  simpa only [List.all_cons, List.all_nil, v0.2, v1.2, hsig.2, IrVal.asBool,
    Bool.and_true, Bool.and_assoc]
    using andL_spec wo _ assign env terms

private theorem signatureColumn {ir : Ir} {assign : Nat → IrVal} {n : Nat} {log : SList}
    (hl : LogEnc ir assign n log)
    : E_SIG < log.arrs.size ∧ TermEnc ir assign (.arr .bool) log.arrs[E_SIG]! := by
  have hidx : E_SIG < (Ctx.entrySrts ⟨n⟩).size := by simp [Ctx.entrySrts, E_SIG]; omega
  exact hl.field (i := E_SIG) (s := .bool) hidx
    (by rw [getElem!_pos _ E_SIG hidx]; simp [Ctx.entrySrts, E_SIG])

private theorem signatureAt_eval {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    {n : Nat} {log : SList} {index : Tm} {i : Int}
    (hl : LogEnc ir assign n log) (hi : Denotes assign env (.int i) ir index)
    (hl' : evalTm ir assign env log.len = evalClosed ir assign log.len)
    (ho' : evalTm ir assign env log.off = evalClosed ir assign log.off)
    (hc' : evalTm ir assign env log.arrs[E_SIG]! = evalClosed ir assign log.arrs[E_SIG]!)
    : Builds ir (Gen.isSignatureAt log index)
        (Denotes assign env
          (.bool (Model.Node.isSignatureAt (decodeLog ir assign n log) i.toNat))) := by
  let k := (evalClosed ir assign log.len).asInt.toNat
  let off := (evalClosed ir assign log.off).asInt
  obtain ⟨hf, col⟩ := signatureColumn hl
  let raw := (evalClosed ir assign log.arrs[E_SIG]!).apply (off + (i + (-1)))
  have typed : raw.hasSort .bool := by
    have hc := col.2
    unfold raw
    generalize evalClosed ir assign log.arrs[E_SIG]! = v at hc ⊢
    cases v with
    | arr f => exact hc _
    | int _ | bool _ => exact False.elim hc
  obtain ⟨flag, hflag⟩ : ∃ b, raw = .bool b := by
    generalize raw = v at typed ⊢
    cases v with
    | bool b => exact ⟨b, rfl⟩
    | int _ | arr _ => exact False.elim typed
  have hlen : Denotes assign env (.int k) ir log.len :=
    ⟨hl.len.1.1.closed, hl'.trans hl.len.denotesNat.2⟩
  have hoff : Denotes assign env (.int off) ir log.off :=
    ⟨hl.off.1.1.closed, ho'.trans hl.off.denotesInt.2⟩
  have hr : (evalTm ir assign env log.arrs[E_SIG]!).apply (off + (i + (-1))) = .bool flag := by
    rw [hc']
    exact hflag
  have built := isSignatureAt_wire wf assign env hi hlen hoff col.1.closed hr
  have eq : (decide (1 ≤ i) && decide (i ≤ (k : Int)) && flag) =
      Model.Node.isSignatureAt (decodeLog ir assign n log) i.toNat := by
    rw [signatureAt_formula ir assign n log i.toNat hf]
    by_cases nonneg : 0 ≤ i
    · have hcast : ((i.toNat : Nat) : Int) = i := Int.toNat_of_nonneg nonneg
      have h0 : decide (1 ≤ i.toNat) = decide ((1 : Int) ≤ i) := by
        rw [Bool.eq_iff_iff, decide_eq_true_eq, decide_eq_true_eq]; omega
      have h1 : decide (i.toNat ≤ k) = decide (i ≤ (k : Int)) := by
        rw [Bool.eq_iff_iff, decide_eq_true_eq, decide_eq_true_eq]; omega
      change _ = (decide (1 ≤ i.toNat) && decide (i.toNat ≤ k) &&
        ((evalClosed ir assign log.arrs[E_SIG]!).apply (off + ((i.toNat : Int) - 1))).asBool)
      rw [h0, h1, hcast, Int.sub_eq_add_neg]
      have hb := congrArg IrVal.asBool hflag
      change ((evalClosed ir assign log.arrs[E_SIG]!).apply (off + (i + -1))).asBool = flag at hb
      rw [hb]
    · have zero : i.toNat = 0 := by omega
      simp [zero, show ¬1 ≤ i by omega]
  rwa [eq] at built

theorem isSignatureAt_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {log : SList} {index : Tm} {i : Nat}
    (hl : LogEnc ir assign n log)
    (hi : Denotes assign (fun _ => .int 0) (.int i) ir index)
    : Builds ir (Gen.isSignatureAt log index)
        (Denotes assign (fun _ => .int 0)
          (.bool (Model.Node.isSignatureAt (decodeLog ir assign n log) i))) := by
  simpa only [Int.toNat_natCast]
    using signatureAt_eval wf assign (fun _ => .int 0) hl hi rfl rfl rfl

def LogScoped (ir : Ir) (log : SList) : Prop :=
  BinderFree ir log.off ∧ BinderFree ir log.len ∧ ∀ t ∈ log.arrs, BinderFree ir t

theorem LogScoped.extends {a b : Ir} (ext : IrExtends a b) {l : SList} (h : LogScoped a l)
    : LogScoped b l :=
  ⟨h.1.extends ext, h.2.1.extends ext, fun t ht => (h.2.2 t ht).extends ext⟩

private theorem run_exists {α : Type} {ir : Ir} {m : GM α} {inv : Ir → α → Prop}
    (h : Builds ir m inv)
    : ∃ out a, m.run ir = (a, out) ∧ IrWF out ∧ IrExtends ir out ∧ inv out a := by
  unfold Builds at h
  generalize m.run ir = pair at h ⊢
  obtain ⟨a, out⟩ := pair
  exact ⟨out, a, rfl, h⟩

private theorem Builds.all {α β : Type} {ir : Ir} {m : GM α}
    (p : β → Ir → α → Prop) (h : ∀ b, Builds ir m (p b)) (b₀ : β)
    : Builds ir m (fun out a => ∀ b, p b out a) := by
  obtain ⟨out, a, eq, wf, ext, _⟩ := run_exists (h b₀)
  unfold Builds
  rw [eq]
  refine ⟨wf, ext, fun b => ?_⟩
  have pair := h b
  unfold Builds at pair
  rw [eq] at pair
  exact pair.2.2

private theorem fold_zero_indices (n : Nat)
    : foldIndices 0 (n : Int) = (List.range (n + 1)).map (fun i : Nat => (i : Int)) := by
  unfold foldIndices
  simp

private theorem fold_cast_max (xs : List Nat) (p : Nat → Bool) (start : Nat)
    : ((xs.map (fun x : Nat => (x : Int))).filter (fun i => p i.toNat)).foldl max
        (start : Int)
      = (↑(((xs.filter p).foldl max start)) : Int) := by
  induction xs generalizing start with
  | nil => rfl
  | cons x xs ih =>
      have maxCast : max (start : Int) x = (max start x : Nat) := by
        rw [Int.max_def, Nat.max_def]
        split <;> split <;> omega
      cases h : p x <;> simp [h, ih, maxCast]

private theorem fold_filter_max (xs : List Nat) (p : Nat → Bool) (init : Nat)
    : (xs.filter p).foldl max init
      = xs.foldl (fun best i => if p i then max best i else best) init := by
  induction xs generalizing init with
  | nil => rfl
  | cons x xs ih => cases h : p x <;> simp [h, ih]

theorem maxCommittableIndex_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {log : SList} (hl : LogEnc ir assign n log) (sc : LogScoped ir log)
    : Builds ir (Gen.maxCommittableIndex log)
        (Denotes assign (fun _ => .int 0)
          (.int (Model.Node.maxCommittableIndex (decodeLog ir assign n log)))) := by
  let env : Nat → IrVal := fun _ => .int 0
  let p (x : Int) := Model.Node.isSignatureAt (decodeLog ir assign n log) x.toNat
  let len := (evalClosed ir assign log.len).asInt.toNat
  have hlen : Denotes assign env (.int len) ir log.len := hl.len.denotesNat
  let body (vs : Array Tm) : GM (Tm × Tm × Tm) := do
    let c ← Gen.isSignatureAt log vs[0]!
    return (vs[0]!, c, vs[0]!)
  let post : Ir → Tm × Tm × Tm → Prop := fun out (k,c,t) =>
      TmClosed out k ∧ TmClosed out c ∧ TmClosed out t ∧
      (∀ x, (evalTm out assign (bindValue env (bvarId k) (.int x)) c).asBool = p x) ∧
      ∀ x, evalTm out assign (bindValue env (bvarId k) (.int x)) t = .int x
  have binder : Builds ir (binders #[.int] body) post := by
    apply (binders_spec wf #[.int] body post ?_).mono
    · rintro out ⟨k,c,t⟩ _ _ ⟨_, h⟩
      exact h
    · intro mid vs wm em hb width _
      have hidx : 0 < vs.size := by simp [width]
      let k := vs[0]!
      have hm : k ∈ vs := by
        change vs[0]! ∈ vs
        rw [getElem!_pos vs 0 hidx]
        exact Array.getElem_mem hidx
      obtain ⟨id, eq, kClosed, _⟩ := hb.eval wm hm assign env
      have kVal (x : Int) : evalTm mid assign (bindValue env (bvarId k) (.int x)) k = .int x := by
        have he := hb.eval wm hm assign (bindValue env (bvarId k) (.int x))
        obtain ⟨j, kj, _, hval⟩ := he
        have e : j = id := SmtAst.Atom.ref.inj (kj.symm.trans eq)
        simpa [eq, e, bindValue, bvarId] using hval
      have scm := sc.extends em
      have logm := hl.extends em
      have wfSig (x : Int) : Builds mid (Gen.isSignatureAt log k)
          (Denotes assign (bindValue env (bvarId k) (.int x)) (.bool (p x))) := by
        have indexed : Denotes assign (bindValue env (bvarId k) (.int x)) (.int x) mid k :=
          ⟨kClosed, kVal x⟩
        have free := scm.2.2 log.arrs[E_SIG]! (by
          have h := (signatureColumn logm).1
          rw [getElem!_pos log.arrs E_SIG h]
          exact Array.getElem_mem h)
        have step := signatureAt_eval wm assign _ logm indexed
          (scm.2.1.2 assign _) (scm.1.2 assign _) (free.2 assign _)
        rwa [decodeLog_extends em assign hl] at step
      apply (Builds.all _ wfSig 0).bind
      intro out cond wo eo hcond
      apply Builds.pure wo
      change TmClosed out k ∧ TmClosed out cond ∧ TmClosed out k ∧ _ ∧ _
      have nodes : ({ out with depth := ir.depth } : Ir).nodes = out.nodes := rfl
      refine ⟨kClosed.mono eo.1, (hcond 0).1, kClosed.mono eo.1, ?_, ?_⟩
      · intro x
        rw [evalTm_same_nodes nodes, (hcond x).2]
        rfl
      · intro x
        rw [evalTm_same_nodes nodes, evalTm_extends eo assign _ k kClosed, kVal x]
  have built := foldMax_spec (.int 0) log.len (Gen.isSignatureAt log) pure (.int 0) .int
    assign env p IrVal.int trivial hlen.1 rfl (by simpa only [body, post, pure_bind] using binder)
  unfold Gen.maxCommittableIndex
  apply built.mono
  intro out t _ _ ht
  refine ⟨ht.1, ht.2.trans ?_⟩
  rw [hlen.2, evalTm.eq_2, IrVal.asInt, IrVal.asInt, evalFold_max, fold_zero_indices]
  change IrVal.int (((List.range (len + 1)).map (fun i : Nat => (i : Int))).filter p |>.foldl max 0) = _
  rw [show (0 : Int) = ((0 : Nat) : Int) from rfl, fold_cast_max, fold_filter_max]
  unfold Model.Node.maxCommittableIndex
  rw [decodeLog_length]

private theorem Checked.minInt {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {a b : Tm} (ha : TmHasSort ir .int a) (hb : TmHasSort ir .int b)
    (fa : BinderFree ir a) (fb : BinderFree ir b)
    : Checked ir (minT a b) (fun out t => TmHasSort out .int t ∧ BinderFree out t) := by
  by_cases same : a = b
  · subst b
    rw [Checked.congr (show (minT a a).run ir = (Pure.pure a : GM Tm).run ir by
      simp [minT])]
    exact Checked.pure wf ws ⟨ha, fa⟩
  have emit (x y : Tm) (hx : BinderFree ir x) (hy : BinderFree ir y) :
      Checked ir (Gen.mk .min #[x,y] .int) (fun out t => TmHasSort out .int t ∧ BinderFree out t) := by
    apply (Checked.mk wf ws .min _ .int #[] (by simp [hx.1, hy.1]) rfl).mono
    rintro out t wo ext _ h
    refine ⟨h.sorted, h.sorted.closed, fun assign env => ?_⟩
    obtain ⟨id, hi, rfl, hop, args, _⟩ := h
    unfold evalClosed
    rw [evalTm_ref_node wo assign env hi, evalTm_ref_node wo assign (fun _ => .int 0) hi]
    have xfree := (hx.extends ext).2 assign env
    have yfree := (hy.extends ext).2 assign env
    have pair : (evalTm out assign env x, evalTm out assign env y) =
        (evalClosed out assign x, evalClosed out assign y) := Prod.ext xfree yfree
    have same := congrArg (fun (p : IrVal × IrVal) => IrVal.int (min p.1.asInt p.2.asInt)) pair
    simpa [evalOp, hop, args] using same
  unfold minT
  simp only [beq_iff_eq, same, ite_false]
  cases a <;> cases b <;> try solve | cases ha | cases hb
  · exact Checked.pure wf ws ⟨rfl, BinderFree.int _ _⟩
  all_goals
    simp only
    split
    · exact emit _ _ fb fa
    · exact emit _ _ fa fb

theorem takeLog_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (scope : CmdsScoped ir) (assign : Nat → IrVal) {n : Nat} {log : SList}
    {limit : Tm} (hl : LogEnc ir assign n log) (sc : LogScoped ir log)
    (ht : IntEnc ir assign 0 limit) (free : BinderFree ir limit)
    : Builds ir (log.take limit)
        (fun out l =>
          ConsSortWF out
          ∧ CmdsScoped out
          ∧ LogEnc out assign n l
          ∧ LogScoped out l
          ∧ decodeLog out assign n l
            = (decodeLog ir assign n log).take
                (evalClosed ir assign limit).asInt.toNat) := by
  let k := (evalClosed ir assign limit).asInt.toNat
  let len := (evalClosed ir assign log.len).asInt.toNat
  have ht' : Denotes assign (fun _ => .int 0) (.int k) ir limit := ht.denotesNat
  have hl' : Denotes assign (fun _ => .int 0) (.int len) ir log.len := hl.len.denotesNat
  have hs := SList_take_spec wf len k assign hl' ht' hl.off.1.1.closed hl.columns.closed
  have shape : Checked ir (log.take limit) (fun out l =>
      IntEnc out assign 0 l.off ∧ IntEnc out assign 0 l.len ∧
      FieldsEnc out assign ((Ctx.entrySrts ⟨n⟩).map Srt.arr) l.arrs ∧ LogScoped out l) := by
    unfold SList.take
    have checked := Checked.minInt wf ws ht.1.1 hl.len.1.1 free sc.2.1
    have den := minT_spec wf assign (fun _ => .int 0) ht' hl'
    have both : Checked ir (minT limit log.len) (fun out m =>
        (TmHasSort out .int m ∧ BinderFree out m) ∧
        Denotes assign (fun _ => .int 0) (.int (min (k : Int) (len : Int))) out m) :=
      ⟨checked.1, checked.2.1, checked.2.2.1, checked.2.2.2.1, checked.2.2.2.2, den.2.2⟩
    apply both.bind
    rintro out m wo ext so ⟨⟨typed, fm⟩, hm⟩
    apply Checked.pure wo so
    refine ⟨hl.off.extends ext, ?_, hl.columns.extends ext,
      ⟨sc.1.extends ext, fm, fun t h => (sc.2.2 t h).extends ext⟩⟩
    refine ⟨⟨typed, ?_⟩, ?_⟩
    · change (evalClosed out assign m).hasSort .int
      rw [show evalClosed out assign m = _ from hm.2]
      trivial
    · rw [show evalClosed out assign m = _ from hm.2]
      change 0 ≤ min (↑k : Int) ↑len
      rw [Int.min_def]; split <;> omega
  have both : Builds ir (log.take limit) (fun out l =>
      (ConsSortWF out ∧ out.cmds = ir.cmds ∧
        IntEnc out assign 0 l.off ∧ IntEnc out assign 0 l.len ∧
        FieldsEnc out assign ((Ctx.entrySrts ⟨n⟩).map Srt.arr) l.arrs ∧ LogScoped out l) ∧
        evalSList out assign l = (evalSList ir assign log).take k) :=
    ⟨shape.1, shape.2.1, shape.2.2, hs.2.2⟩
  apply both.mono
  rintro out l _ ext ⟨⟨so, cmds, off, hlen, fields, ls⟩, rows⟩
  have enc : LogEnc out assign n l := by
    refine ⟨off, hlen, fields, ?_⟩
    rw [rows]
    intro row hr
    exact hl.masked row (List.mem_of_mem_take hr)
  refine ⟨so, CmdsScoped.extends ext cmds scope, enc, ls, ?_⟩
  simp only [decodeLog, rows, List.map_take, k]

theorem maxCommittableIndexUpTo_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (scope : CmdsScoped ir) (assign : Nat → IrVal) {n : Nat} {log : SList}
    {limit : Tm} (hl : LogEnc ir assign n log) (sc : LogScoped ir log)
    (ht : IntEnc ir assign 0 limit) (free : BinderFree ir limit)
    : Builds ir (Gen.maxCommittableIndexUpTo log limit)
        (Denotes assign (fun _ => .int 0)
          (.int
            (Model.Node.maxCommittableIndexUpTo (decodeLog ir assign n log)
              (evalClosed ir assign limit).asInt.toNat))) := by
  unfold Gen.maxCommittableIndexUpTo
  apply (takeLog_spec wf ws scope assign hl sc ht free).bind
  rintro out l wo _ ⟨_, _, henc, hs, hd⟩
  unfold Model.Node.maxCommittableIndexUpTo
  rw [← hd]
  exact maxCommittableIndex_spec wo assign henc hs

private theorem Checked.takeEncoded {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (l : SList) (enc : LogEnc ir assign n l)
    {k : Tm} (hk : IntEnc ir assign 0 k)
    : Checked ir (l.take k)
        (fun out next =>
          LogEnc out assign n next
          ∧ decodeLog out assign n next
            = (decodeLog ir assign n l).take (evalClosed ir assign k).asInt.toNat
          ∧ next.arrs = l.arrs) := by
  let amount := (evalClosed ir assign k).asInt.toNat
  let len := (evalClosed ir assign l.len).asInt.toNat
  have sem := SList_take_spec wf len amount assign enc.len.denotesNat hk.denotesNat
    enc.off.1.1.closed enc.columns.closed
  have sorted : Checked ir (l.take k) (fun out next => IntEnc out assign 0 next.off ∧
      IntEnc out assign 0 next.len ∧
      FieldsEnc out assign ((Ctx.entrySrts ⟨n⟩).map Srt.arr) next.arrs ∧ next.arrs = l.arrs) := by
    unfold SList.take
    apply ((Checked.minIntSort wf ws hk.1.1 enc.len.1.1).withSemantics
      (minT_spec wf assign (fun _ => .int 0) hk.denotesNat enc.len.denotesNat)).bind
    rintro out t wo ext so ⟨typed,value⟩
    apply Checked.pure wo so
    refine ⟨enc.off.extends ext, intEnc_fromDenotes typed value ?_, enc.columns.extends ext, rfl⟩
    change 0 ≤ min (↑amount : Int) ↑len
    omega
  apply (sorted.withSemantics sem).mono
  rintro out shape _ _ _ ⟨⟨hoff,hlen,fields,arrs⟩,rows⟩
  refine ⟨⟨hoff,hlen,fields,?_⟩, ?_, arrs⟩
  · intro r hr
    rw [rows] at hr
    exact enc.masked r (List.mem_of_mem_take hr)
  · simp only [decodeLog, rows, List.map_take, amount]

private theorem iteRefZero {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    {cond : Tm} {id : Nat} {b : Bool} {v : IrVal}
    (hc : Denotes assign env (.bool b) ir cond) (hv : Denotes assign env v ir (.ref id))
    : Builds ir (iteT cond (.ref id) (.int 0))
        (Denotes assign env (if b then v else .int 0)) := by
  cases cond with
  | bool bit =>
      have eq : bit = b := by simpa [evalTm.eq_1] using hc.2
      subst b
      cases bit
      · exact Builds.pure wf (Denotes.int ir assign env 0)
      · exact Builds.pure wf hv
  | int _ =>
      have bad := hc.2
      rw [evalTm.eq_2] at bad
      cases bad
  | ref c =>
      let s := ((srtOf (.ref id)).run ir).1
      have run : (iteT (.ref c) (.ref id) (.int 0)).run ir =
          (mk .ite #[.ref c, .ref id, .int 0] s).run ir := by
        unfold iteT
        have ne : (SmtAst.Atom.ref id) ≠ .int 0 := by intro h; cases h
        simp only [beq_iff_eq, ne, ite_false, run_bind, run_srtOf, s]
        split
        · rename_i h
          rw [h]
        · rfl
      rw [Builds.congr run]
      apply mk_denotes wf .ite _ s #[] (by simp [hc.1, hv.1, TmBelow]) assign env
      intro _
      simp [evalOp, hc.2, hv.2, IrVal.asBool, evalTm.eq_2]

private theorem termAt_formula (ir : Ir) (assign : Nat → IrVal) (n : Nat) (log : SList)
    (i : Nat) (hl : LogEnc ir assign n log) (hf : E_TERM < log.arrs.size)
    : .int (Model.Node.termAt (decodeLog ir assign n log) i : Int)
      = if decide (1 ≤ i) && decide (i ≤ (evalClosed ir assign log.len).asInt.toNat) then
          (evalClosed ir assign log.arrs[E_TERM]!).apply
            ((evalClosed ir assign log.off).asInt + ((i : Int) + (-1)))
        else
          .int 0 := by
  let rows := evalSList ir assign log
  have hlen : rows.length = (evalClosed ir assign log.len).asInt.toNat :=
    evalSList_length ir assign log
  cases i with
  | zero => rfl
  | succ i =>
      unfold Model.Node.termAt Model.Node.entryAt?
      simp only [Nat.succ_ne_zero, ite_false, Nat.add_sub_cancel, Nat.one_le_of_lt (Nat.zero_lt_succ i),
        decide_true, Bool.true_and]
      by_cases h : i < rows.length
      · have h' : i < (decodeLog ir assign n log).length := by
          simpa [decodeLog, rows] using h
        rw [getElem?_pos (decodeLog ir assign n log) i h']
        have hrow := evalSList_getElem ir assign log i h
        have hk : ((i + 1 : Nat) : Int) + (-1) = i := by omega
        have hn : i + 1 ≤ (evalClosed ir assign log.len).asInt.toNat := by omega
        have hm := hl.masked rows[i] (List.getElem_mem h)
        have ht := entryFields_header n (decodeEntry n rows[i]) (i := E_TERM) (by decide)
        rw [hm] at ht
        have he : rows[i][E_TERM]! = .int (decodeEntry n rows[i]).term := ht
        simp only [decodeLog, List.getElem_map, Option.map_some, Option.getD_some, hn, decide_true,
          ite_true, hk]
        rw [← he, hrow, arrayMap_getElem! log.arrs _ hf]
        rfl
      · have h' : ¬ i < (decodeLog ir assign n log).length := by
          simpa [decodeLog, rows] using h
        rw [getElem?_neg (decodeLog ir assign n log) i h']
        have hn : ¬ i + 1 ≤ (evalClosed ir assign log.len).asInt.toNat := by omega
        simp [hn]

theorem termAt_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {log : SList} {index : Tm} {i : Nat}
    (hl : LogEnc ir assign n log)
    (hi : Denotes assign (fun _ => .int 0) (.int i) ir index)
    : Builds ir (Gen.termAt log index)
        (Denotes assign (fun _ => .int 0)
          (.int (Model.Node.termAt (decodeLog ir assign n log) i))) := by
  let env : Nat → IrVal := fun _ => .int 0
  let k := (evalClosed ir assign log.len).asInt.toNat
  let off := (evalClosed ir assign log.off).asInt
  have hindex : Denotes assign env (.int (i : Int)) ir index := hi
  have hidx : E_TERM < (Ctx.entrySrts ⟨n⟩).size := by
    simp [Ctx.entrySrts, E_TERM]
    omega
  have ⟨hf, col⟩ := hl.field (i := E_TERM) (s := .int) hidx
    (by rw [getElem!_pos _ E_TERM hidx]; simp [Ctx.entrySrts, E_TERM])
  let raw := (evalClosed ir assign log.arrs[E_TERM]!).apply (off + ((i : Int) + (-1)))
  unfold Gen.termAt
  apply (le_spec wf (a := .int 1) trivial hi.1 assign env).bind
  intro mid lo wm em hlo
  apply (le_spec wm (hi.extends em).1 (hl.len.denotesNat.extends em).1 assign env).bind
  intro mid' high wm' em' hhigh
  have hlo' : Denotes assign env (.bool (decide (1 ≤ i))) mid' lo := by
    have he : decide ((1 : Int) ≤ i) = decide (1 ≤ i) := by
      rw [Bool.eq_iff_iff, decide_eq_true_eq, decide_eq_true_eq]
      omega
    simpa only [evalTm.eq_2, IrVal.asInt, hindex.2, he] using hlo.extends em'
  have hhigh' : Denotes assign env (.bool (decide (i ≤ k))) mid' high := by
    have he : decide ((i : Int) ≤ k) = decide (i ≤ k) := by simp
    have hk : evalTm mid assign env log.len = .int k := (hl.len.denotesNat.extends em).2
    simpa only [IrVal.asInt, (hindex.extends em).2, hk, he] using hhigh
  apply (and2_spec wm' assign env hlo' hhigh').bind
  intro mid'' present wm'' em'' hpres
  let e1 := em.trans (em'.trans em'')
  apply (addK_spec wm'' assign env (hi.extends e1) (-1)).bind
  intro out pos wo eo hpos
  let e2 := e1.trans eo
  have read := getF_denotes wo assign env log E_TERM off ((i : Int) + (-1))
    (hl.off.denotesInt.extends e2) hpos (col.1.closed.mono e2.1)
  rw [evalTm_extends e2 assign env _ col.1.closed] at read
  change Builds out (log.getF pos E_TERM) (fun fin t => Denotes assign env raw fin t ∧
    ∃ id, t = .ref id) at read
  apply read.bind
  rintro fin t wfin efin ⟨ht, id, rfl⟩
  rw [termAt_formula ir assign n log i hl hf]
  exact iteRefZero wfin assign env (hpres.extends (eo.trans efin)) ht

private theorem Checked.isSignatureAt {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (l : SList) (enc : LogEnc ir assign n l)
    {i : Tm} (hi : TmHasSort ir .int i)
    : Checked ir (Gen.isSignatureAt l i) (fun out t => TmHasSort out .bool t) := by
  have col := (signatureColumn enc).2.1
  unfold Gen.isSignatureAt
  apply (Checked.le wf ws (a := .int 1) trivial hi.closed).bind
  rintro mid nonzero wm em sm ⟨hnz, _⟩
  apply (Checked.le wm sm (hi.closed.mono em.1) (enc.len.1.1.closed.mono em.1)).bind
  rintro mid' inside wm' em' sm' ⟨hin, _⟩
  let e1 := em.trans em'
  apply (Checked.addK wm' sm' (hi.extends e1) (-1)).bind
  intro mid'' pos wm'' em'' sm'' hpos
  let e2 := e1.trans em''
  apply (Checked.getF wm'' sm'' l (enc.off.1.1.extends e2) hpos (col.extends e2)).bind
  intro out sig wo eo so hsig
  apply Checked.logic wo so true
  intro t ht
  simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
  rcases ht with rfl | rfl | rfl
  · exact hnz.extends (em'.trans (em''.trans eo))
  · exact hin.extends (em''.trans eo)
  · exact hsig

private theorem Checked.maxCommittableIndex {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (l : SList) (enc : LogEnc ir assign n l)
    : Checked ir (Gen.maxCommittableIndex l) (fun out t => TmHasSort out .int t) :=
  Checked.maxFoldZero wf ws l.len enc.len.1.1.closed (Gen.isSignatureAt l)
    (fun _ _ wm sm em hk => Checked.isSignatureAt wm sm l (enc.extends em) hk)

private theorem Checked.termAt {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (l : SList) (enc : LogEnc ir assign n l)
    {i : Tm} (hi : TmHasSort ir .int i)
    : Checked ir (Gen.termAt l i) (fun out t => TmHasSort out .int t) := by
  have hidx : E_TERM < (Ctx.entrySrts ⟨n⟩).size := by simp [Ctx.entrySrts, E_TERM]; omega
  have col := (enc.field (i := E_TERM) (s := .int) hidx
    (by rw [getElem!_pos _ E_TERM hidx]; simp [Ctx.entrySrts, E_TERM])).2.1
  unfold Gen.termAt
  apply (Checked.le wf ws (a := .int 1) trivial hi.closed).bind
  rintro mid nonzero wm em sm ⟨hnz, _⟩
  apply (Checked.le wm sm (hi.closed.mono em.1) (enc.len.1.1.closed.mono em.1)).bind
  rintro mid' inside wm' em' sm' ⟨hin, _⟩
  have conjunction : Checked mid' (andL [nonzero, inside]) (fun out t => TmHasSort out .bool t) := by
    apply Checked.logic wm' sm' true
    intro t ht
    simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
    rcases ht with rfl | rfl
    · exact hnz.extends em'
    · exact hin
  apply conjunction.bind
  intro mid'' present wm'' em'' sm'' hpres
  let e1 := em.trans (em'.trans em'')
  apply (Checked.addK wm'' sm'' (hi.extends e1) (-1)).bind
  intro mid''' pos wm''' em''' sm''' hpos
  let e2 := e1.trans em'''
  apply (Checked.getF wm''' sm''' l (enc.off.1.1.extends e2) hpos (col.extends e2)).bind
  intro out value wo eo so hval
  exact Checked.iteNonBool wo so (by decide) (hpres.closed.mono (em'''.trans eo).1)
    hval (b := .int 0) rfl

private theorem checked_index_then_termAt {ir : Ir} {n : Nat} {assign : Nat → IrVal}
    (l : SList) (enc : LogEnc ir assign n l) (index : GM Tm)
    (h : Checked ir index (fun out t => TmHasSort out .int t))
    : Checked ir (index >>= fun i => Gen.termAt l i)
        (fun out t => TmHasSort out .int t) := by
  apply h.bind
  intro mid i wm em sm hi
  exact Checked.termAt wm sm l (enc.extends em) hi

private theorem termAt_after {ir : Ir} (assign : Nat → IrVal) {n : Nat} {log : SList}
    (h : LogEnc ir assign n log) (index : GM Tm) (i : Nat)
    (build : Builds ir index (Denotes assign (fun _ => .int 0) (.int i)))
    : Builds ir (index >>= fun t => Gen.termAt log t)
        (Denotes assign (fun _ => .int 0)
          (.int (Model.Node.termAt (decodeLog ir assign n log) i))) := by
  apply build.bind
  intro mid t wm em ht
  rw [← decodeLog_extends em assign h]
  exact termAt_spec wm assign (h.extends em) ht

attribute [local irreducible] Gen.maxCommittableIndex Gen.termAt

private theorem Checked.maxCommittableTerm {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (l : SList) (enc : LogEnc ir assign n l)
    : Checked ir (Gen.maxCommittableTerm l) (fun out t => TmHasSort out .int t) := by
  exact checked_index_then_termAt l enc (Gen.maxCommittableIndex l) (Checked.maxCommittableIndex wf ws l enc)

theorem maxCommittableTerm_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {log : SList} (h : LogEnc ir assign n log) (scope : LogScoped ir log)
    : Builds ir (Gen.maxCommittableTerm log)
        (Denotes assign (fun _ => .int 0)
          (.int (Model.Node.maxCommittableTerm (decodeLog ir assign n log)))) := by
  let i := Model.Node.maxCommittableIndex (decodeLog ir assign n log)
  have build : Builds ir (Gen.maxCommittableIndex log) (Denotes assign (fun _ => .int 0) (.int i)) :=
    maxCommittableIndex_spec wf assign h scope
  have checked := termAt_after (ir := ir) (n := n) (log := log) assign h
    (Gen.maxCommittableIndex log) i build
  exact checked

theorem lastCommittableIndex_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {st : SNode} (h : NodeEnc ir assign n st) (scope : LogScoped ir st.log)
    : Builds ir (Gen.lastCommittableIndex st)
        (Denotes assign (fun _ => .int 0)
          (.int (Model.Node.lastCommittableIndex (decodeNode ir assign n st)))) := by
  unfold Gen.lastCommittableIndex
  apply (maxCommittableIndex_spec wf assign h.log scope).bind
  intro out index wo ext hidx
  have mx := maxT_spec wo assign (fun _ => .int 0) (h.ci.denotesNat.extends ext) hidx
  apply mx.mono
  intro fin t _ _ ht
  refine ⟨ht.1, ht.2.trans ?_⟩
  apply congrArg IrVal.int
  change max (↑((decodeNode ir assign n st).commitIndex) : Int)
      (↑(Model.Node.maxCommittableIndex (decodeNode ir assign n st).log) : Int) = _
  unfold Model.Node.lastCommittableIndex
  rw [Int.max_def, Nat.max_def]
  split <;> split <;> omega

private theorem Checked.lastIndex {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (st : SNode) (h : NodeEnc ir assign n st)
    : Checked ir (Gen.lastCommittableIndex st) (fun out t => TmHasSort out .int t) := by
  unfold Gen.lastCommittableIndex
  apply (Checked.maxCommittableIndex wf ws st.log h.log).bind
  intro mid k wm em sm hk
  exact Checked.maxIntSort wm sm (h.ci.1.1.extends em) hk

attribute [local irreducible] Gen.lastCommittableIndex

theorem lastCommittableTerm_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {st : SNode} (h : NodeEnc ir assign n st) (scope : LogScoped ir st.log)
    : Builds ir (Gen.lastCommittableTerm st)
        (Denotes assign (fun _ => .int 0)
          (.int (Model.Node.lastCommittableTerm (decodeNode ir assign n st)))) := by
  let i := Model.Node.lastCommittableIndex (decodeNode ir assign n st)
  have build : Builds ir (Gen.lastCommittableIndex st) (Denotes assign (fun _ => .int 0) (.int i)) :=
    lastCommittableIndex_spec wf assign h scope
  have checked := termAt_after (ir := ir) (n := n) (log := st.log) assign h.log
    (Gen.lastCommittableIndex st) i build
  exact checked

attribute [local semireducible] Gen.maxCommittableIndex Gen.termAt
  Gen.lastCommittableIndex

theorem messageEntries_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {l : SList} {prev stop : Tm} {a b : Nat}
    (hl : LogEnc ir assign n l)
    (hp : Denotes assign (fun _ => .int 0) (.int a) ir prev)
    (hs : Denotes assign (fun _ => .int 0) (.int b) ir stop)
    : Builds ir (Gen.messageEntries l prev stop)
        fun out entries =>
          decodeLog out assign n entries
          = Model.Node.messageEntries (decodeLog ir assign n l) a b := by
  have columns : ∀ t ∈ l.arrs, TmClosed ir t := by
    intro t ht
    obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp ht
    have hc := hl.columns.2 i (hl.columns.1 ▸ hi)
    rw [getElem!_pos l.arrs i hi] at hc
    exact hc.1.closed
  let off := (evalClosed ir assign l.off).asInt
  have hoff : Denotes assign (fun _ => .int 0) (.int off) ir l.off := by
    refine ⟨hl.off.1.1.closed, ?_⟩
    have h := hl.off.1.2
    change evalClosed ir assign l.off = .int (evalClosed ir assign l.off).asInt
    generalize evalClosed ir assign l.off = v at h ⊢
    cases v with
    | bool _ => exact False.elim h
    | arr _ => exact False.elim h
    | int _ => rfl
  let len := (evalClosed ir assign l.len).asInt.toNat
  have hdrop := SList_drop_spec wf len a off assign hl.len.denotesNat hp hoff columns
  have hshape : Builds ir (l.drop prev) (fun out s =>
      s.arrs = l.arrs ∧ TmClosed out s.off ∧
      Denotes assign (fun _ => .int 0) (.int (len - a : Nat)) out s.len) := by
    unfold SList.drop
    apply (minT_spec wf assign (fun _ => .int 0) hp hl.len.denotesNat).bind
    intro mid amount wm em ham
    apply (addT_spec wm assign (fun _ => .int 0) (hoff.extends em) ham).bind
    intro mid' off' wm' em' ho'
    apply (subT_spec wm' assign (fun _ => .int 0)
      (hl.len.denotesNat.extends (em.trans em')) (ham.extends em')).bind
    intro tail len' wt et ht
    apply Builds.pure wt
    refine ⟨rfl, (ho'.extends et).1, ht.1, ht.2.trans ?_⟩
    apply congrArg IrVal.int
    change (len : Int) - min (a : Int) (len : Int) = ((len - a : Nat) : Int)
    rw [Int.min_def]
    split <;> omega
  unfold Gen.messageEntries
  have hboth : Builds ir (l.drop prev) (fun out s =>
      (s.arrs = l.arrs ∧ TmClosed out s.off ∧
        Denotes assign (fun _ => .int 0) (.int (len - a : Nat)) out s.len) ∧
      evalSList out assign s = (evalSList ir assign l).drop a) :=
    ⟨hshape.1, hshape.2.1, hshape.2.2, hdrop.2.2⟩
  apply hboth.bind
  rintro tail dropped wt ext ⟨⟨ha, ho, hlen⟩, htail⟩
  apply (natSub_spec wt b a assign (fun _ => .int 0) (hs.extends ext)
          (hp.extends ext)).bind
  intro out count wo eo hn
  have hc : ∀ t ∈ dropped.arrs, TmClosed tail t := fun t h => (columns t (ha ▸ h)).mono ext.1
  apply (SList_take_spec (l := dropped) wo (len - a) (b - a) assign
    (hlen.extends eo) hn (ho.mono eo.1)
    (fun t h => (hc t h).mono eo.1)).mono
  intro fin entries _ _ he
  rw [decodeLog, he, evalSList_extends eo assign dropped hlen.1 ho hc, htail]
  simp [Model.Node.messageEntries, decodeLog, List.map_take, List.map_drop]

private theorem MsgEnc.natTerm {ir : Ir} {assign : Nat → IrVal} {n : Nat} {m : SMsg}
    (h : MsgEnc ir assign n m) {i : Nat}
    (hi
      : i
        ∈ [
          M_TERM,
          M_PREV,
          M_PREV_TERM,
          M_PRIMARY_COMMIT,
          M_LAST_LOG,
          M_LC_TERM,
          M_LC_INDEX
        ])
    : Denotes assign (fun _ => .int 0) (.int (evalClosed ir assign m[i]!).asInt.toNat) ir
        m[i]! :=
  (h.naturals i hi).denotesNat

set_option maxHeartbeats 600000 in
theorem appendEntryMatchesLog_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {st : SNode} {msg : SMsg} (h : NodeEnc ir assign n st)
    (hm : MsgEnc ir assign n msg) (request : Model.Node.AppendEntriesRequest)
    (decoded : decodeMessage ir assign n msg = .appendEntriesRequest request)
    : Builds ir (Gen.appendEntryMatchesLog st msg)
        (Denotes assign (fun _ => .int 0)
          (.bool
            (decide
              (Model.Node.appendEntryMatchesLog (decodeNode ir assign n st)
                request)))) := by
  let env : Nat → IrVal := fun _ => .int 0
  let len := (evalClosed ir assign st.log.len).asInt.toNat
  have hp0 := hm.natTerm (i := M_PREV) (by simp)
  have ht0 := hm.natTerm (i := M_PREV_TERM) (by simp)
  have fields : request.prevLogIndex = (evalClosed ir assign msg[M_PREV]!).asInt.toNat ∧
      request.prevLogTerm = (evalClosed ir assign msg[M_PREV_TERM]!).asInt.toNat := by
    unfold decodeMessage at decoded
    dsimp only at decoded
    split at decoded <;> try cases decoded
    exact ⟨rfl,rfl⟩
  have hp : Denotes assign env (.int request.prevLogIndex) ir msg[M_PREV]! := by
    rw [fields.1]
    exact hp0
  have ht : Denotes assign env (.int request.prevLogTerm) ir msg[M_PREV_TERM]! := by
    rw [fields.2]
    exact ht0
  have hlen : Denotes assign env (.int len) ir st.log.len := h.log.len.denotesNat
  unfold Gen.appendEntryMatchesLog
  apply (le_spec wf hp.1 hlen.1 assign env).bind
  intro mid inside wm em hins
  have term := termAt_spec wm assign (h.log.extends em) (hp.extends em)
  rw [decodeLog_extends em assign h.log] at term
  apply term.bind
  intro mid' value wm' em' hvalue
  apply (eqT_int_spec wm' assign env hvalue (ht.extends (em.trans em'))).bind
  intro out bitEq wo eo hmatches
  have lhs : Denotes assign env (.bool (decide (request.prevLogIndex ≤ len))) out inside := by
    simpa only [hp.2, hlen.2, IrVal.asInt, Int.ofNat_le] using hins.extends (em'.trans eo)
  have rhs : Denotes assign env (.bool
      (decide (Model.Node.termAt (decodeLog ir assign n st.log) request.prevLogIndex = request.prevLogTerm))) out bitEq := by
    have same : (((Model.Node.termAt (decodeLog ir assign n st.log) request.prevLogIndex : Nat) : Int)
        == (request.prevLogTerm : Int)) =
        decide (Model.Node.termAt (decodeLog ir assign n st.log) request.prevLogIndex = request.prevLogTerm) := by
      rw [Bool.eq_iff_iff, beq_iff_eq, decide_eq_true_eq]
      omega
    simpa only [same] using hmatches
  apply (and2_spec wo assign env lhs rhs).mono
  intro fin bit _ _ hb
  refine ⟨hb.1, hb.2.trans ?_⟩
  apply congrArg IrVal.bool
  rw [Bool.eq_iff_iff, Bool.and_eq_true, decide_eq_true_eq, decide_eq_true_eq, decide_eq_true_eq]
  unfold Model.Node.appendEntryMatchesLog
  change _ ↔ request.prevLogIndex ≤ (decodeLog ir assign n st.log).length ∧ _
  rw [decodeLog_length]
  rfl

private theorem lt_notInput {ir : Ir} (wf : IrWF ir) {a b : Tm}
    (ha : TmClosed ir a) (hb : TmClosed ir b) (assign env : Nat → IrVal)
    : NotInput ((le a b).run ir).2 assign env ((le a b).run ir).1 := by
  have emit : Builds ir (Gen.mk .le #[a,b] .bool)
      (fun out t => NotInput out assign env t) := by
    apply (mk_builds wf .le _ .bool #[] (by simp [ha,hb])).mono
    rintro out t _ _ ⟨id, hi, rfl, hop, _, _⟩
    intro _ h
    rw [hop] at h
    cases h
  have built : Builds ir (le a b) (fun out t => NotInput out assign env t) := by
    unfold le
    by_cases same : a = b
    · simp only [beq_iff_eq, same, ite_true]
      exact Builds.pure wf trivial
    · simp only [beq_iff_eq, same, ite_false]
      cases a <;> cases b <;> first | exact emit | exact Builds.pure wf trivial
  exact built.2.2

private theorem lt_denotes {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    {a b : Tm} {x y : Int} (ha : Denotes assign env (.int x) ir a)
    (hb : Denotes assign env (.int y) ir b)
    : Builds ir (lt a b) (Denotes assign env (.bool (decide (x < y)))) := by
  simpa only [ha.2, hb.2, IrVal.asInt]
    using lt_spec wf ha.1 hb.1 assign env (lt_notInput wf hb.1 ha.1 assign env)

section
attribute [local irreducible] Gen.maxCommittableTerm Gen.maxCommittableIndex

theorem voteLogUpToDate_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal) {n : Nat}
    {st : SNode} {msg : SMsg} (h : NodeEnc ir assign n st) (scope : LogScoped ir st.log)
    (request : RequestVoteRequest)
    (term
      : Denotes assign (fun _ => .int 0) (.int request.lastCommittableTerm) ir
          msg[M_LC_TERM]!)
    (index
      : Denotes assign (fun _ => .int 0) (.int request.lastCommittableIndex) ir
          msg[M_LC_INDEX]!)
    : Builds ir (Gen.voteLogUpToDate st msg)
        (Denotes assign (fun _ => .int 0)
          (.bool
            (decide
              (Model.Node.voteLogUpToDate (decodeNode ir assign n st) request)))) := by
  let env : Nat → IrVal := fun _ => .int 0
  let oldLog := decodeLog ir assign n st.log
  let oldTerm := Model.Node.maxCommittableTerm oldLog
  let oldIndex := Model.Node.maxCommittableIndex oldLog
  unfold Gen.voteLogUpToDate
  have build : Builds ir (Gen.maxCommittableTerm st.log) (Denotes assign env (.int oldTerm)) :=
    maxCommittableTerm_spec (log := st.log) wf assign h.log scope
  apply build.bind
  intro mid localTerm wm em hm
  apply (lt_denotes wm assign env hm (term.extends em)).bind
  intro mid' newer wm' em' hnew
  let ext := em.trans em'
  apply (eqT_int_spec wm' assign env (term.extends ext) (hm.extends em')).bind
  intro mid'' same wm'' em'' hsame
  let ext' := ext.trans em''
  have idx : Builds mid'' (Gen.maxCommittableIndex st.log) (Denotes assign env (.int oldIndex)) := by
    have b := maxCommittableIndex_spec wm'' assign (h.log.extends ext') (scope.extends ext')
    rw [decodeLog_extends ext' assign h.log] at b
    exact b
  apply idx.bind
  intro mid''' localIndex wm''' em''' hi
  have hidx : Denotes assign env (.int request.lastCommittableIndex) mid''' msg[M_LC_INDEX]! :=
    index.extends (ext'.trans em''')
  apply (le_spec wm''' hi.1 hidx.1 assign env).bind
  intro out later wo eo hLater
  have he : ((request.lastCommittableTerm : Int) == (oldTerm : Int)) =
      decide (oldTerm = request.lastCommittableTerm) := by
    rw [Bool.eq_iff_iff, beq_iff_eq, decide_eq_true_eq]
    omega
  have sameDen : Denotes assign env (.bool (decide (oldTerm = request.lastCommittableTerm))) out same := by
    simpa only [he] using hsame.extends (em'''.trans eo)
  have laterDen : Denotes assign env (.bool (decide (oldIndex ≤ request.lastCommittableIndex))) out later := by
    simpa only [hi.2, hidx.2, IrVal.asInt, Int.ofNat_le] using hLater
  apply (and2_spec wo assign env sameDen laterDen).bind
  intro final equalAndLater wf' ef hand
  apply (or2_spec wf' assign env (hnew.extends (em''.trans (em'''.trans (eo.trans ef))))
          hand).mono
  intro fin bit _ _ hb
  refine ⟨hb.1, hb.2.trans ?_⟩
  apply congrArg IrVal.bool
  have compare : decide ((oldTerm : Int) < (request.lastCommittableTerm : Int)) =
      decide (oldTerm < request.lastCommittableTerm) := by simp
  rw [compare, Bool.eq_iff_iff, Bool.or_eq_true, Bool.and_eq_true,
    decide_eq_true_eq, decide_eq_true_eq, decide_eq_true_eq, decide_eq_true_eq]
  rfl

private theorem Checked.andTwo {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {a b : Tm} (ha : TmHasSort ir .bool a) (hb : TmHasSort ir .bool b)
    : Checked ir (andL [a,b]) (fun out t => TmHasSort out .bool t) := by
  apply Checked.logic wf ws true
  intro t ht
  simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
  rcases ht with rfl | rfl
  · exact ha
  · exact hb

private theorem Checked.orTwo {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {a b : Tm} (ha : TmHasSort ir .bool a) (hb : TmHasSort ir .bool b)
    : Checked ir (orL [a,b]) (fun out t => TmHasSort out .bool t) := by
  apply Checked.logic wf ws false
  intro t ht
  simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
  rcases ht with rfl | rfl
  · exact ha
  · exact hb

private theorem Checked.voteLogUpToDate {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (st : SNode) (msg : SMsg)
    (enc : NodeEnc ir assign n st) (term : TmHasSort ir .int msg[M_LC_TERM]!)
    (idx : TmHasSort ir .int msg[M_LC_INDEX]!)
    : Checked ir (Gen.voteLogUpToDate st msg) (fun out t => TmHasSort out .bool t) := by
  unfold Gen.voteLogUpToDate
  apply (Checked.maxCommittableTerm wf ws st.log enc.log).bind
  intro mid localTerm wm em sm hlocal
  apply (Checked.lt wm sm hlocal.closed (term.extends em).closed).bind
  intro mid' newer wm' em' sm' hnew
  let ext := em.trans em'
  apply (Checked.eqInt wm' sm' (term.extends ext) (hlocal.extends em')).bind
  intro mid'' same wm'' em'' sm'' hsame
  let ext' := ext.trans em''
  apply (Checked.maxCommittableIndex wm'' sm'' st.log (enc.log.extends ext')).bind
  intro mid''' localIndex wm''' em''' sm''' hi
  apply (Checked.le wm''' sm''' hi.closed (idx.extends (ext'.trans em''')).closed).bind
  rintro out later wo eo so ⟨hl, _⟩
  apply (Checked.andTwo wo so (hsame.extends (em'''.trans eo)) hl).bind
  intro fin sameAndLater wf' ef sf hand
  exact Checked.orTwo wf' sf (hnew.extends (em''.trans (em'''.trans (eo.trans ef)))) hand

end

private theorem evalSSet_extends {a b : Ir} (ext : IrExtends a b) (assign : Nat → IrVal)
    {n : Nat} {xs : SSet} (size : xs.size = n) (closed : ∀ t ∈ xs, TmClosed a t)
    : evalSSet b assign n xs = evalSSet a assign n xs := by
  apply CCF.Finset.ext
  intro i
  by_cases hi : i < n
  · have hix : i < xs.size := size.symm ▸ hi
    have hv := closed xs[i] (Array.getElem_mem hix)
    simp only [mem_evalSSet, hi, true_and, getElem!_pos xs i hix,
      evalClosed, evalTm_extends ext assign (fun _ => .int 0) xs[i] hv]
  · simp [hi]

private theorem boolTerms_extends {a b : Ir} (ext : IrExtends a b) (assign : Nat → IrVal)
    {xs : List Tm} (types : BoolTerms a assign (fun _ => .int 0) xs)
    : BoolTerms b assign (fun _ => .int 0) xs := by
  intro t ht
  obtain ⟨cl, bit, eq⟩ := types t ht
  have den : Denotes assign (fun _ => .int 0) (.bool bit) a t := ⟨cl,eq⟩
  exact ⟨(den.extends ext).1, bit, (den.extends ext).2⟩

private theorem inter_closed {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {a b : SSet} (ha : BoolTerms ir assign (fun _ => .int 0) a.toList)
    (hb : BoolTerms ir assign (fun _ => .int 0) b.toList)
    : Builds ir (SSet.inter a b) (fun out s => ∀ t ∈ s.toList, TmClosed out t) := by
  let env : Nat → IrVal := fun _ => .int 0
  let P (out : Ir) (x : Tm × Tm) (y : Tm) :=
    Denotes assign env (.bool ((evalClosed ir assign x.1).asBool && (evalClosed ir assign x.2).asBool)) out y
  have each (mid : Ir) (x : Tm × Tm) (wm : IrWF mid) (ext : IrExtends ir mid)
      (hm : x ∈ a.zip b) : Builds mid (andL [x.1,x.2]) (P · x) := by
    obtain ⟨hx,hy⟩ := zippedBoolInputs assign ext ha hb hm
    exact and2_spec wm assign env hx hy
  unfold SSet.inter
  apply (Builds.mapArray wf (a.zip b) (fun (x,y) => andL [x,y]) P
    (fun _ _ _ _ ext ht => ht.extends ext) each).mono
  rintro out s _ _ ⟨size, all⟩
  intro t ht
  obtain ⟨i,hi,rfl⟩ := Array.mem_iff_getElem.mp (Array.mem_toList_iff.mp ht)
  exact (all i hi).1

theorem hasConfigurationMajority_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    (c : Ctx) (support : SSet) (record : Array Tm)
    (width : support.size = c.n)
    (cfgWidth : (record.extract C_NODES (C_NODES + c.n)).size = c.n)
    (voters : BoolTerms ir assign (fun _ => .int 0) support.toList)
    (members
      : BoolTerms ir assign (fun _ => .int 0)
          (record.extract C_NODES (C_NODES + c.n)).toList)
    : Builds ir (Gen.hasConfigurationMajority c support record)
        (Denotes assign (fun _ => .int 0)
          (.bool
            (decide
              (Model.Node.hasConfigurationMajority (evalSSet ir assign c.n support)
                ⟨
                  0,
                  evalSSet ir assign c.n (record.extract C_NODES (C_NODES + c.n))
                ⟩)))) := by
  let nodes := record.extract C_NODES (C_NODES+c.n)
  let all := (evalSSet ir assign c.n nodes).card
  let env : Nat → IrVal := fun _ => .int 0
  have hcount : Builds ir (countT nodes) (Denotes assign env (.int all)) := by
    have count := SSet_card_spec wf nodes assign (fun t ht => (members t ht).1)
    rw [show nodes.size = c.n from cfgWidth] at count
    exact count
  unfold Gen.hasConfigurationMajority
  apply hcount.bind
  intro mid count wm em hca
  have voters' := boolTerms_extends em assign voters
  have members' := boolTerms_extends em assign members
  have inter := SSet_inter_spec wm assign (width.trans cfgWidth.symm) voters' members'
  have interCl := inter_closed wm assign voters' members'
  let supplied := evalSSet ir assign c.n support ∩ evalSSet ir assign c.n nodes
  have intersection : Builds mid (SSet.inter support nodes) (fun out s =>
      s.size = c.n ∧ evalSSet out assign c.n s = supplied ∧ ∀ t ∈ s.toList, TmClosed out t) := by
    have packed : Builds mid (SSet.inter support nodes) (fun out s =>
        (s.size = support.size ∧ evalSSet out assign support.size s =
          evalSSet mid assign support.size support ∩ evalSSet mid assign support.size nodes) ∧
        ∀ t ∈ s.toList, TmClosed out t) :=
      ⟨inter.1, inter.2.1, inter.2.2, interCl.2.2⟩
    apply packed.mono
    rintro out s _ _ ⟨⟨size,eq⟩, closed⟩
    rw [width] at size eq
    rw [evalSSet_extends em assign width (fun t ht => (voters t (Array.mem_toList_iff.mpr ht)).1),
      evalSSet_extends em assign cfgWidth (fun t ht => (members t (Array.mem_toList_iff.mpr ht)).1)] at eq
    exact ⟨size,eq,closed⟩
  apply intersection.bind
  rintro out both wo eo ⟨size,eq,closed⟩
  have supported := SSet_card_spec wo both assign closed
  rw [size,eq] at supported
  apply supported.bind
  intro fin card wf' ef hcard
  have twice := doubleT_spec wf' hcard.1 assign env
  rw [hcard.2, IrVal.asInt] at twice
  apply twice.bind
  intro done twice wd ed ht
  have bound := hca.extends (eo.trans (ef.trans ed))
  apply (lt_denotes wd assign env bound ht).mono
  intro result res _ _ hr
  refine ⟨hr.1,hr.2.trans ?_⟩
  apply congrArg IrVal.bool
  rw [Bool.eq_iff_iff, decide_eq_true_eq, decide_eq_true_eq]
  unfold Model.Node.hasConfigurationMajority
  change ((all : Int) < 2 * (supplied.card : Int)) ↔ all < supplied.card * 2
  omega

private theorem configFlagColumn {ir : Ir} {assign : Nat → IrVal} {n : Nat} {log : SList}
    (hl : LogEnc ir assign n log)
    : E_HAS_CFG < log.arrs.size
      ∧ TermEnc ir assign (.arr .bool) log.arrs[E_HAS_CFG]! := by
  have hi : E_HAS_CFG < (Ctx.entrySrts ⟨n⟩).size := by
    rw [entrySrts_size]
    simp [E_HAS_CFG, E_RC_START, E_CFG_START]
    omega
  exact hl.field (i := E_HAS_CFG) (s := .bool) hi (by rw [entrySrts_at ⟨n⟩ hi]; decide)

private theorem rawConfigFlag (n : Nat) (r : Array IrVal) (h : EntryMasked n r)
    : r[E_HAS_CFG]!.asBool = (decodeEntry n r).content.metadata.configuration.isSome := by
  have hf := entryFields_header n (decodeEntry n r) (i := E_HAS_CFG) (by decide)
  rw [h] at hf
  exact congrArg IrVal.asBool hf

def decodeConfiguration (n : Nat) (row : Array IrVal) : Model.Node.Configuration :=
  ⟨row[C_INDEX]!.asInt.toNat, decodeSet n fun i => row[C_NODES + i]!.asBool⟩

private def configRow (n i : Nat) (row : Array IrVal) : Array IrVal :=
  #[.int i] ++ row.extract E_CFG_START (E_RC_START n)

private theorem declaration_configRow (n i : Nat) (row : Array IrVal)
    (hm : EntryMasked n row) (present : row[E_HAS_CFG]!.asBool = true)
    : (decodeEntry n row).content.metadata.configuration
      = some (decodeConfiguration n (configRow n i row)).nodes := by
  have sz : row.size = E_RC_START n + n := by
    rw [← hm, entryFields_size]
  have sig : row[E_SIG]!.asBool = false := by
    cases h : row[E_SIG]!.asBool
    · rfl
    · have eq := rawConfigFlag n row hm
      rw [present] at eq
      simp [decodeEntry, h, Model.Node.EntryContent.metadata] at eq
  unfold decodeEntry decodeConfiguration
  simp only [sig, present, ite_true, Bool.false_eq_true, ite_false, Model.Node.EntryContent.metadata]
  apply congrArg some
  apply CCF.Finset.ext
  intro j
  simp only [mem_decodeSet]
  by_cases hj : j < n
  · have hrow : E_CFG_START+j < row.size := by rw [sz]; unfold E_RC_START; omega
    have hcfg : C_NODES + j < (configRow n i row).size := by
      simp [configRow, C_NODES, sz, E_RC_START, E_CFG_START]; omega
    rw [getElem!_pos (configRow n i row) (C_NODES+j) hcfg,
      getElem!_pos row (E_CFG_START+j) hrow]
    have he : (configRow n i row)[C_NODES+j] = row[E_CFG_START+j] := by
      simp [configRow, C_NODES]
    rw [he]
  · simp [hj]

private theorem declaration_configIndex (n i : Nat) (row : Array IrVal)
    : (decodeConfiguration n (configRow n i row)).index = i := by
  unfold decodeConfiguration configRow C_INDEX
  rw [getElem!_pos _ 0 (by simp; omega)]
  simp [IrVal.asInt]

private theorem configurationMask_wire {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    {log : SList} {p : Tm} {x len off : Int} {flag : Bool}
    (hp : Denotes assign env (.int x) ir p)
    (hl : Denotes assign env (.int len) ir log.len)
    (ho : Denotes assign env (.int off) ir log.off)
    (hc : TmClosed ir log.arrs[E_HAS_CFG]!)
    (hv : (evalTm ir assign env log.arrs[E_HAS_CFG]!).apply (off + x) = .bool flag)
    : Builds ir ((Gen.configurationHistory ⟨0⟩ log).mask p)
        (Denotes assign env (.bool (decide (x < len) && flag))) := by
  change Builds ir (do andL [← lt p log.len, ← log.getF p E_HAS_CFG]) _
  apply (lt_denotes wf assign env hp hl).bind
  intro mid cond wm em hcond
  have field := (getF_denotes wm assign env log E_HAS_CFG off x (ho.extends em) (hp.extends em)
    (hc.mono em.1)).mono (fun _ _ _ _ h => h.1)
  rw [evalTm_extends em assign env _ hc, hv] at field
  apply field.bind
  intro out cfg wo eo hcfg
  exact and2_spec wo assign env (hcond.extends eo) hcfg

private theorem configurationMask_spec {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    {n : Nat} {log : SList} {p : Tm} {x : Int}
    (hl : LogEnc ir assign n log) (sc : LogScoped ir log)
    (hp : Denotes assign env (.int x) ir p)
    : Builds ir ((Gen.configurationHistory ⟨n⟩ log).mask p)
        (Denotes assign env
          (.bool
            (decide (x < (evalClosed ir assign log.len).asInt)
              && ((rawRow ir assign log.arrs ((evalClosed ir assign log.off).asInt + x))[
                    E_HAS_CFG]!).asBool))) := by
  let len := (evalClosed ir assign log.len).asInt
  let off := (evalClosed ir assign log.off).asInt
  obtain ⟨hi, hcol⟩ := configFlagColumn hl
  have free := sc.2.2 log.arrs[E_HAS_CFG]! (by
    rw [getElem!_pos log.arrs E_HAS_CFG hi]; exact Array.getElem_mem hi)
  let raw := (evalClosed ir assign log.arrs[E_HAS_CFG]!).apply (off + x)
  have typed : raw.hasSort .bool := by
    have h := hcol.2
    unfold raw
    generalize evalClosed ir assign log.arrs[E_HAS_CFG]! = v at h ⊢
    cases v with
    | arr f => exact h _
    | int _ | bool _ => exact False.elim h
  obtain ⟨flag, hf⟩ : ∃ bit, raw = .bool bit := by
    generalize raw = v at typed ⊢
    cases v with
    | bool b => exact ⟨b, rfl⟩
    | int _ | arr _ => exact False.elim typed
  have hn : Denotes assign env (.int len) ir log.len :=
    ⟨hl.len.1.1.closed, (sc.2.1.2 assign env).trans hl.len.denotesInt.2⟩
  have ho : Denotes assign env (.int off) ir log.off :=
    ⟨hl.off.1.1.closed, (sc.1.2 assign env).trans hl.off.denotesInt.2⟩
  have read : (evalTm ir assign env log.arrs[E_HAS_CFG]!).apply (off+x) = .bool flag := by
    rw [free.2 assign env]
    exact hf
  have built := configurationMask_wire wf assign env hp hn ho hcol.1.closed read
  unfold rawRow
  rw [arrayMap_getElem! _ _ hi]
  change Builds ir ((Gen.configurationHistory ⟨0⟩ log).mask p)
    (Denotes assign env (.bool (decide (x < len) && raw.asBool)))
  rw [hf]
  exact built

private theorem selectRow_wire {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    {arrs : Array Tm} {idx : Tm} {i : Int}
    (hi : Denotes assign env (.int i) ir idx) (cols : ∀ t ∈ arrs, TmClosed ir t)
    : Builds ir (arrs.mapM (select · idx))
        (fun out row =>
          row.size = arrs.size
          ∧ (∀ t ∈ row, TmClosed out t)
          ∧ row.map (evalTm out assign env)
            = arrs.map (fun t => (evalTm ir assign env t).apply i)) := by
  let P (out : Ir) (x y : Tm) := Denotes assign env ((evalTm ir assign env x).apply i) out y
  have each (out : Ir) (t : Tm) (wo : IrWF out) (eo : IrExtends ir out) (ht : t ∈ arrs) :
      Builds out (select t idx) (P · t) := by
    have closed := cols t ht
    have read := select_denotes wo (closed.mono eo.1) (hi.extends eo).1 assign env
    simpa only [P, evalTm_extends eo assign env _ closed, (hi.extends eo).2, IrVal.asInt] using read
  apply (Builds.mapArray wf arrs (select · idx) P
    (fun _ _ _ _ ext ht => ht.extends ext) each).mono
  rintro out row _ _ ⟨hs, hrow⟩
  refine ⟨hs, ?_, ?_⟩
  · intro t ht
    obtain ⟨j,hj,rfl⟩ := Array.mem_iff_getElem.mp ht
    exact (hrow j hj).1
  · apply Array.ext
    · simp [hs]
    · intro j hj hja
      have hb : j < row.size := by simpa using hj
      have step := (hrow j hb).2
      simp only [Array.getElem_map]
      exact step

private theorem getRow_wire {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    {log : SList} {idx : Tm} {off i : Int}
    (ho : Denotes assign env (.int off) ir log.off)
    (hi : Denotes assign env (.int i) ir idx) (cols : ∀ t ∈ log.arrs, TmClosed ir t)
    : Builds ir (log.get idx)
        (fun out row =>
          row.size = log.arrs.size
          ∧ (∀ t ∈ row, TmClosed out t)
          ∧ row.map (evalTm out assign env)
            = log.arrs.map (fun t => (evalTm ir assign env t).apply (off + i))) := by
  unfold SList.get
  apply (addT_spec wf assign env ho hi).bind
  intro mid key wm em hk
  apply (selectRow_wire wm assign env hk (fun t ht => (cols t ht).mono em.1)).mono
  rintro out row _ _ ⟨len,closed,values⟩
  refine ⟨len,closed,values.trans ?_⟩
  exact Array.map_congr_left fun t ht => by rw [evalTm_extends em assign env t (cols t ht)]

private theorem configurationElem_spec {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    {n : Nat} {log : SList} {p : Tm} {x : Int}
    (hl : LogEnc ir assign n log) (sc : LogScoped ir log)
    (hp : Denotes assign env (.int x) ir p)
    : Builds ir ((Gen.configurationHistory ⟨n⟩ log).elem p)
        (fun out t =>
          (∀ v ∈ t, TmClosed out v)
          ∧ t.map (evalTm out assign env)
            = #[.int (x + 1)]
              ++ (rawRow ir assign log.arrs
                    ((evalClosed ir assign log.off).asInt + x)).extract
                  E_CFG_START (E_RC_START n)) := by
  have ho : Denotes assign env (.int (evalClosed ir assign log.off).asInt) ir log.off :=
    ⟨hl.off.1.1.closed, (sc.1.2 assign env).trans hl.off.denotesInt.2⟩
  let k := (evalClosed ir assign log.off).asInt + x
  have read := (getRow_wire wf assign env ho hp hl.columns.closed).mono
    (fun out row _ _ ⟨_size, closed, eval⟩ => show (∀ v ∈ row, TmClosed out v) ∧
      row.map (evalTm out assign env) = rawRow ir assign log.arrs k from by
        refine ⟨closed, eval.trans ?_⟩
        unfold rawRow
        apply Array.map_congr_left
        intro t ht
        rw [(sc.2.2 t ht).2 assign env])
  change Builds ir (do
    let e ← log.get p
    return #[← addK p 1] ++ e.extract E_CFG_START (E_RC_START n)) _
  apply read.bind
  rintro mid row wm em ⟨closed, same⟩
  apply (addK_spec wm assign env (hp.extends em) 1).bind
  intro out index wo eo hidx
  apply Builds.pure wo
  have hmap : row.map (evalTm out assign env) = row.map (evalTm mid assign env) := by
    apply Array.map_congr_left
    intro t ht
    exact evalTm_extends eo assign env t (closed t ht)
  refine ⟨?_, ?_⟩
  · intro t h
    rw [Array.mem_append] at h
    rcases h with indexMem | rowMem
    · have eq : t = index := by simpa using indexMem
      rw [eq]
      exact hidx.1
    · obtain ⟨j, hj, rfl⟩ := Array.mem_extract_iff_getElem.mp rowMem
      exact (closed _ (Array.getElem_mem (by omega))).mono eo.1
  · simp only [Array.map_append, Array.map_singleton, Array.map_extract, hidx.2, hmap, same, k]

private theorem filterMap_congrOn {α β : Type} {xs : List α} {f g : α → Option β}
    (h : ∀ a ∈ xs, f a = g a)
    : xs.filterMap f = xs.filterMap g := by
  induction xs with
  | nil => rfl
  | cons a xs ih =>
      simp only [List.filterMap_cons, h a List.mem_cons_self,
        ih (fun x hx => h x (List.mem_cons_of_mem _ hx))]

private theorem map_filter_eq_filterMap {α β : Type} (xs : List α) (p : α → Bool)
    (f : α → β)
    : (xs.filter p).map f = xs.filterMap (fun x => if p x then some (f x) else none) := by
  induction xs with
  | nil => rfl
  | cons a xs ih => cases h : p a <;> simp [h, ih]

private theorem zipIdx_range (len start : Nat)
    : (List.range len).zipIdx start = (List.range len).map (fun i => (i, start + i)) := by
  apply List.ext_getElem
  · simp
  · intro j hj hj'
    rw [List.getElem_zipIdx, List.getElem_map]
    simp

private theorem configurationHistory_levels {ir : Ir} (wf : IrWF ir)
    (assign : Nat → IrVal) {n : Nat} {log : SList} (hl : LogEnc ir assign n log)
    (sc : LogScoped ir log)
    : evalSFiltered ir assign (Gen.configurationHistory ⟨n⟩ log)
      = ((evalSList ir assign log).zipIdx 1).filterMap
          (fun (r,i) =>
            if r[E_HAS_CFG]!.asBool then some (configRow n i r) else none) := by
  let env : Nat → IrVal := fun _ => .int 0
  let len := (evalClosed ir assign log.len).asInt.toNat
  let off := (evalClosed ir assign log.off).asInt
  let cfg := Gen.configurationHistory ⟨n⟩ log
  let row (i : Nat) := rawRow ir assign log.arrs (off + (i : Int))
  have lenEq : evalClosed ir assign log.len = .int len := hl.len.denotesNat.2
  have mask (i : Nat) : evalMasked ir assign cfg i = (decide (i < len) && (row i)[E_HAS_CFG]!.asBool) := by
    have h := configurationMask_spec wf assign env hl sc (Denotes.int ir assign env i)
    obtain ⟨out, t, hr, _, _, ht⟩ := run_exists (m := cfg.mask (.int i)) h
    unfold evalMasked
    rw [hr]
    have eq : evalTm out assign env t =
        .bool (decide ((i : Int) < (evalClosed ir assign log.len).asInt) && (row i)[E_HAS_CFG]!.asBool) :=
      ht.2
    change (evalTm out assign env t).asBool = _
    rw [eq, lenEq]
    simp [IrVal.asInt, IrVal.asBool]
  have elem (i : Nat) : evalFilteredElem ir assign cfg i = configRow n (i+1) (row i) := by
    have h := configurationElem_spec wf assign env hl sc (Denotes.int ir assign env i)
    obtain ⟨out, ts, hRun, _, _, ht⟩ := run_exists (m := cfg.elem (.int i)) h
    unfold evalFilteredElem configRow
    rw [hRun]
    exact ht.2
  unfold evalSFiltered
  have hi : evalClosed ir assign cfg.hi = .int len := lenEq
  rw [hi]
  simp only [IrVal.asInt, fold_zero_indices, List.filter_map, List.map_map, Function.comp_def]
  have filtered : (List.range (len+1)).filter (fun i : Nat => evalMasked ir assign cfg i) =
      (List.range len).filter (fun i => (row i)[E_HAS_CFG]!.asBool) := by
    rw [funext mask, List.range_succ, List.filter_append]
    simp only [Nat.lt_irrefl, decide_false, Bool.false_and, List.filter_cons, Bool.false_eq_true,
      ite_false, List.filter_nil, List.append_nil]
    apply List.filter_congr
    intro i hi
    simp [List.mem_range.mp hi]
  rw [filtered, map_filter_eq_filterMap]
  have rows : evalSList ir assign log = (List.range len).map row := by
    unfold evalSList
    rw [lenEq]
    simp only [IrVal.asInt, Int.toNat_natCast]
    rfl
  rw [rows, List.zipIdx_map, zipIdx_range]
  simp only [List.filterMap_map, Function.comp_def, Prod.map_fst, Prod.map_snd, id_eq]
  apply filterMap_congrOn
  intro i hi
  change (if (row i)[E_HAS_CFG]!.asBool then some (evalFilteredElem ir assign cfg (i : Int)) else none) =
    (if (row i)[E_HAS_CFG]!.asBool then some (configRow n (1+i) (row i)) else none)
  rw [elem, Nat.add_comm i 1]

/-- Every selected history row has the corresponding concrete configuration and
its one-based log index, in log order. -/
theorem configurationHistory_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {log : SList} (hl : LogEnc ir assign n log) (sc : LogScoped ir log)
    : (evalSFiltered ir assign (Gen.configurationHistory ⟨n⟩ log)).map
        (decodeConfiguration n)
      = Model.Node.configurationHistory (decodeLog ir assign n log) := by
  rw [configurationHistory_levels wf assign hl sc]
  unfold Model.Node.configurationHistory decodeLog
  rw [List.zipIdx_map, List.map_filterMap, List.filterMap_map]
  apply filterMap_congrOn
  rintro ⟨r,i⟩ hmem
  have hr : r ∈ evalSList ir assign log := List.fst_mem_of_mem_zipIdx hmem
  have hm := hl.masked r hr
  dsimp only [Function.comp_def, Prod.map_fst, Prod.map_snd, id_eq]
  cases flag : r[E_HAS_CFG]!.asBool with
  | false =>
      have none : (decodeEntry n r).content.metadata.configuration = none := by
        have h := rawConfigFlag n r hm
        rw [flag] at h
        cases eq : (decodeEntry n r).content.metadata.configuration
        · rfl
        · simp [eq] at h
      simp [none]
  | true =>
      rw [declaration_configRow n i r hm flag]
      simp only [ite_true, Option.map_some, Option.some.injEq]
      have same := declaration_configIndex n i r
      cases h : decodeConfiguration n (configRow n i r) with
      | mk index nodes =>
          rw [h] at same
          change index = i at same
          subst index
          rfl

theorem configurationHistory_extends {a b : Ir} (wa : IrWF a) (wb : IrWF b)
    (ext : IrExtends a b) (assign : Nat → IrVal) {n : Nat} {log : SList}
    (h : LogEnc a assign n log) (scope : LogScoped a log)
    : evalSFiltered b assign (Gen.configurationHistory ⟨n⟩ log)
      = evalSFiltered a assign (Gen.configurationHistory ⟨n⟩ log) := by
  rw [configurationHistory_levels wb assign (h.extends ext) (scope.extends ext),
    configurationHistory_levels wa assign h scope,
    evalSList_extends ext assign log h.len.1.1.closed h.off.1.1.closed h.columns.closed]

private theorem configurationMembers_mem (p : Nat) (cs : List Model.Node.Configuration)
    : p ∈ Model.Node.configurationMembers cs ↔ ∃ cfg ∈ cs, p ∈ cfg.nodes := by
  have fold (base : CCF.Finset Nat) :
      p ∈ cs.foldl (fun acc cfg => acc ∪ cfg.nodes) base ↔
        p ∈ base ∨ ∃ cfg ∈ cs, p ∈ cfg.nodes := by
    induction cs generalizing base with
    | nil => simp
    | cons hd tail ih =>
        simp only [List.foldl_cons, ih, CCF.Finset.mem_union, List.mem_cons]
        constructor
        · rintro ((hb | hhd) | ⟨cfg,hc,hmem⟩)
          · exact Or.inl hb
          · exact Or.inr ⟨hd,Or.inl rfl,hhd⟩
          · exact Or.inr ⟨cfg,Or.inr hc,hmem⟩
        · rintro (hb | ⟨cfg, rfl | hc, hmem⟩)
          · exact Or.inl (Or.inl hb)
          · exact Or.inl (Or.inr hmem)
          · exact Or.inr ⟨cfg,hc,hmem⟩
  simpa [Model.Node.configurationMembers] using fold ∅

/-- The symbolic union uses one existential search per peer.
`gen` supplies that search for the specific filtered-list representation. -/
theorem configurationMembers_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    (c : Ctx) (l : SFiltered)
    (gen
      : ∀ mid i,
          i < c.n
          → IrWF mid
          → IrExtends ir mid
          → Builds mid (l.any fun row => pure row[C_NODES + i]!)
              (Denotes assign (fun _ => .int 0)
                (.bool
                  ((evalSFiltered ir assign l).any fun row => row[C_NODES + i]!.asBool))))
    : Builds ir (Gen.configurationMembers c l)
        (fun out s =>
          s.size = c.n
          ∧ evalSSet out assign c.n s
            = Model.Node.configurationMembers
                ((evalSFiltered ir assign l).map (decodeConfiguration c.n))) := by
  let rows := evalSFiltered ir assign l
  let bits (i : Nat) := rows.any (fun row => row[C_NODES+i]!.asBool)
  let make (i : Nat) (_ : i ∈ ([:c.n] : Std.Legacy.Range)) :=
    l.any fun row => pure row[C_NODES+i]!
  unfold Gen.configurationMembers SFiltered.unionAt
  have built := buildFields wf c.n make assign (fun _ => .int 0) (fun i => .bool (bits i))
    (fun i hi mid wm em => gen mid i hi.2.1 wm em)
  apply built.mono
  rintro out s _ _ ⟨size,values⟩
  refine ⟨size, CCF.Finset.ext fun i => ?_⟩
  rw [mem_evalSSet,configurationMembers_mem]
  have members (row : Array IrVal) : i ∈ (decodeConfiguration c.n row).nodes ↔
      i < c.n ∧ row[C_NODES+i]!.asBool = true := by
    change i ∈ fieldSet row C_NODES c.n ↔ _
    simp [fieldSet,CCF.Finset.mem_ofList]
  by_cases hi : i < c.n
  · have hs : i < s.size := size ▸ hi
    have v : evalClosed out assign s[i] = .bool (bits i) := (values i hs).2
    rw [getElem!_pos s i hs,v]
    simp only [hi,true_and,IrVal.bool.injEq,bits,List.any_eq_true]
    constructor
    · rintro ⟨row,hr,hb⟩
      exact ⟨_,List.mem_map_of_mem hr,(members row).mpr ⟨hi,hb⟩⟩
    · rintro ⟨cfg,hc,hmem⟩
      obtain ⟨row,hr,rfl⟩ := List.mem_map.mp hc
      exact ⟨row,hr,((members row).mp hmem).2⟩
  · simp only [hi,false_and,false_iff]
    rintro ⟨cfg,hc,hmem⟩
    obtain ⟨row,_,rfl⟩ := List.mem_map.mp hc
    exact hi ((members row).mp hmem).1

section
attribute [local irreducible] SFiltered.any SFiltered.all Gen.hasConfigurationMajority

/-- A quorum combines the nonempty-history condition and every selected majority. -/
theorem hasQuorum_spec {ir : Ir} (assign : Nat → IrVal) (c : Ctx) (l : SFiltered)
    (voters : SSet)
    (any
      : Builds ir (l.any fun _ => pure (.bool true))
          (Denotes assign (fun _ => .int 0)
            (.bool ((evalSFiltered ir assign l).any fun _ => true))))
    (all
      : ∀ mid,
          IrWF mid
          → IrExtends ir mid
          → Builds mid
              (l.all (Gen.hasConfigurationMajority c voters))
              (Denotes assign (fun _ => .int 0)
                (.bool
                  ((evalSFiltered ir assign l).all
                    fun row =>
                      decide
                        (Model.Node.hasConfigurationMajority
                          (evalSSet ir assign c.n voters)
                          (decodeConfiguration c.n row))))))
    : Builds ir (Gen.hasQuorum c l voters)
        (Denotes assign (fun _ => .int 0)
          (.bool
            (decide
              (Model.Node.hasQuorum
                ((evalSFiltered ir assign l).map (decodeConfiguration c.n))
                (evalSSet ir assign c.n voters))))) := by
  unfold Gen.hasQuorum
  apply any.bind
  intro mid present wm em hp
  apply (all mid wm em).bind
  intro out majority wo eo hm
  apply (and2_spec wo assign (fun _ => .int 0) (hp.extends eo) hm).mono
  intro fin bit _ _ hb
  refine ⟨hb.1, hb.2.trans ?_⟩
  apply congrArg IrVal.bool
  rw [Bool.eq_iff_iff, Bool.and_eq_true, decide_eq_true_eq]
  unfold Model.Node.hasQuorum
  rw [List.all_map]
  generalize evalSFiltered ir assign l = rows
  cases rows <;> simp [Function.comp_def]

end

set_option maxHeartbeats 600000 in
private theorem configurationCount_wire {ir : Ir} (wf : IrWF ir)
    (assign env : Nat → IrVal) {n : Nat} {log : SList} {p ci : Tm} {x commit : Int}
    (hl : LogEnc ir assign n log) (sc : LogScoped ir log)
    (hp : Denotes assign env (.int x) ir p) (hc : Denotes assign env (.int commit) ir ci)
    : Builds ir
        (((Gen.configurationHistory ⟨n⟩ log).filter (fun cfg => le cfg[C_INDEX]! ci)).mask
          p)
        (Denotes assign env
          (.bool
            (decide (x < (evalClosed ir assign log.len).asInt)
              && ((rawRow ir assign log.arrs ((evalClosed ir assign log.off).asInt + x))[
                    E_HAS_CFG]!).asBool
              && decide (x + 1 ≤ commit)))) := by
  have mask := configurationMask_spec wf assign env hl sc hp
  unfold SFiltered.filter SFiltered.maskedElem
  dsimp only
  apply mask.bind
  intro mid cond wm em hm
  apply (configurationElem_spec wm assign env (hl.extends em) (sc.extends em)
          (hp.extends em)).bind
  rintro out cfg wo eo ⟨closed, eval⟩
  have hi : 0 < cfg.size := by
    have sizes := congrArg Array.size eval
    simp only [Array.size_map, Array.size_append, Array.size_singleton] at sizes
    omega
  have hidx : Denotes assign env (.int (x+1)) out cfg[C_INDEX]! := by
    have h := congrArg (fun ts : Array IrVal => ts[C_INDEX]!) eval
    have hi' : C_INDEX < cfg.size := hi
    rw [arrayMap_getElem! _ _ hi'] at h
    refine ⟨?_, ?_⟩
    · rw [getElem!_pos cfg C_INDEX hi']
      exact closed _ (Array.getElem_mem hi')
    · change _ = IrVal.int (x+1)
      apply h.trans
      let bs := (rawRow mid assign log.arrs ((evalClosed mid assign log.off).asInt + x)).extract
        E_CFG_START (E_RC_START n)
      change (#[IrVal.int (x+1)] ++ bs)[0]! = _
      rw [getElem!_pos _ 0 (by simp; omega)]
      simp
  have bound := hc.extends (em.trans eo)
  have test := le_spec wo hidx.1 bound.1 assign env
  have cond : Builds out (le cfg[C_INDEX]! ci) (Denotes assign env (.bool (decide (x+1 ≤ commit)))) := by
    simpa only [hidx.2, bound.2, IrVal.asInt] using test
  apply cond.bind
  intro fin bit wfin ef hbit
  exact and2_spec wfin assign env (hm.extends (eo.trans ef)) hbit

private theorem zeroEntries_closed {ir : Ir} (wf : IrWF ir) (c : Ctx)
    (assign : Nat → IrVal)
    : Builds ir (zeroEntries c)
        (fun out xs => xs.size = 4 + 2 * c.n ∧ ∀ t ∈ xs, TmClosed out t) := by
  unfold zeroEntries
  let rel (out : Ir) (_ : Srt) (t : Tm) := TmClosed out t
  have gen (mid : Ir) (sort : Srt) (wm : IrWF mid) (_ : IrExtends ir mid)
      (_ : sort ∈ c.entrySrts) : Builds mid (zeroArr (.arr sort)) (rel · sort) := by
    unfold zeroArr
    apply (mk_spec wm (.zero (.arr sort)) #[] (.arr sort) #[] (by simp) assign
      (fun _ => .int 0)).mono
    rintro _ _ _ _ ⟨_, _, _, closed, _⟩
    exact closed
  apply (Builds.mapArray wf c.entrySrts (fun s => zeroArr (.arr s)) rel
    (fun _ _ _ _ ext ht => ht.mono ext.1) gen).mono
  rintro out xs _ _ ⟨hsize, hall⟩
  refine ⟨by simpa [Ctx.entrySrts] using hsize, ?_⟩
  intro t ht
  obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp ht
  exact hall i hi

private theorem default_hasSort (s : Srt) : (IrVal.default s).hasSort s := by
  induction s with
  | bool | int => trivial
  | arr _ ih => exact fun _ => ih

private theorem value_apply_hasSort {v : IrVal} {s : Srt} (h : v.hasSort (.arr s))
    (k : Int)
    : (v.apply k).hasSort s := by
  cases v with
  | arr _ => exact h k
  | bool _ | int _ => exact False.elim h

private theorem zeroEntries_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (c : Ctx) (assign : Nat → IrVal)
    : Checked ir (zeroEntries c)
        (fun out arrs => FieldsEnc out assign (c.entrySrts.map Srt.arr) arrs) := by
  let P (out : Ir) (s : Srt) (t : Tm) := TermEnc out assign (.arr s) t
  have each (s : Srt) (mid : Ir) (wm : IrWF mid) (sm : ConsSortWF mid) :
      Checked mid (zeroArr (.arr s)) (P · s) := by
    unfold zeroArr
    have shape := (Checked.mk wm sm (.zero (.arr s)) #[] (.arr s) #[] (by simp) rfl).mono
      (fun _ _ _ _ _ h => h.sorted)
    have eq := zeroArr_spec wm (.arr s) assign (fun _ => .int 0)
    apply (shape.withSemantics eq).mono
    intro out t _ _ _ h
    refine ⟨h.1, ?_⟩
    change (evalTm out assign (fun _ => .int 0) t).hasSort (.arr s)
    rw [h.2.2]
    exact default_hasSort _
  unfold zeroEntries
  apply (Checked.mapArray wf ws c.entrySrts (fun s => zeroArr (.arr s)) P
    (fun _ _ _ _ ext ht => ht.extends ext) each).mono
  rintro out arrs _ _ _ ⟨size, all⟩
  refine ⟨by simpa using size, ?_⟩
  intro i hi
  have hidx : i < c.entrySrts.size := by simpa using hi
  have hout : i < arrs.size := size.symm ▸ hidx
  rw [arrayMap_getElem! _ _ hidx, getElem!_pos c.entrySrts i hidx,
    getElem!_pos arrs i hout]
  exact all i hout

private theorem decodeLog_zeroLength (ir : Ir) (assign : Nat → IrVal) (n : Nat)
    (l : SList) (h : l.len = .int 0)
    : decodeLog ir assign n l = [] := by
  apply List.length_eq_zero_iff.mp
  rw [decodeLog_length, h]
  simp [evalClosed, evalTm.eq_2, IrVal.asInt]

private def voteReplyHead (tag : Int) (term granted : Tm) : Array Tm :=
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
    granted,
    .int 0,
    .int 0
  ]

private theorem run_mkVoteReply (ir : Ir) (c : Ctx) (tag : Int) (term granted : Tm)
    : (mkMsg c tag term [(M_GRANTED, granted)]).run ir
      = ((do
          let arrs ← zeroEntries c
          return voteReplyHead tag term granted ++ arrs)
          : GM SMsg).run
          ir := by
  unfold mkMsg voteReplyHead M_GRANTED
  rfl

private theorem voteReply_fields (head : Array Tm) (arrs : Array Tm)
    (h : head.size = M_ENTS)
    : (head ++ arrs).extract 0 M_ENTS = head
      ∧ (head ++ arrs).extract M_ENTS (head ++ arrs).size = arrs := by
  rw [← h]
  constructor
  · simp
  · simp

def voteReplyMessage (pre : Bool) (term : Nat) (granted : Bool) : Message :=
  if pre then
    .requestPreVoteResponse ⟨term, granted⟩
  else
    .requestVoteResponse ⟨term, granted⟩

def voteReplyTag (pre : Bool) : Int := if pre then TAG_RPVR else TAG_RVR

theorem mkVoteReply_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir) (c : Ctx)
    (assign : Nat → IrVal) (pre : Bool) {term granted : Tm} {v : Nat} {b : Bool}
    (ht : TmHasSort ir .int term) (hg : TmHasSort ir .bool granted)
    (tv : Denotes assign (fun _ => .int 0) (.int v) ir term)
    (bv : Denotes assign (fun _ => .int 0) (.bool b) ir granted)
    : Builds ir (mkMsg c (voteReplyTag pre) term [(M_GRANTED, granted)])
        (fun out msg =>
          ConsSortWF out
          ∧ out.cmds = ir.cmds
          ∧ MsgEnc out assign c.n msg
          ∧ decodeMessage out assign c.n msg = voteReplyMessage pre v b) := by
  rw [Builds.congr (run_mkVoteReply ir c (voteReplyTag pre) term granted)]
  apply Builds.bind (zeroEntries_spec wf ws c assign)
  rintro out arrs wo ext ⟨so, cmds, fields⟩
  have t : evalClosed out assign term = .int v := (tv.extends ext).2
  have g : evalClosed out assign granted = .bool b := (bv.extends ext).2
  let tag := voteReplyTag pre
  let header := voteReplyHead tag term granted
  let msg := header ++ arrs
  have hwidth : header.size = M_ENTS := rfl
  have extract := voteReply_fields header arrs hwidth
  have elem (i : Nat) (hi : i < 12) : msg[i]! = header[i]! := by
    have h1 : i < header.size := hi
    have h2 : i < msg.size := by simp [msg, hwidth, M_ENTS]; omega
    rw [getElem!_pos msg i h2, getElem!_pos header i h1]
    simp [msg, h1]
  have noEntries : Gen.msgEntries msg = ⟨arrs, .int 0, .int 0⟩ := by
    unfold Gen.msgEntries
    rw [extract.2, elem M_ENT_OFF (by decide), elem M_ENT_LEN (by decide)]
    rfl
  have len : evalClosed out assign (.int 0) = .int 0 := (Denotes.int out assign _ 0).2
  have hlog : LogEnc out assign c.n (Gen.msgEntries msg) := by
    rw [noEntries]
    refine ⟨intEnc_literal out assign (Int.le_refl _), intEnc_literal out assign (Int.le_refl _),
      fields, ?_⟩
    intro row hr
    have empty : evalSList out assign ⟨arrs, .int 0, .int 0⟩ = [] := by
      simp [evalSList, len, IrVal.asInt]
    rw [empty] at hr
    exact False.elim (List.not_mem_nil hr)
  have termEnc := intEnc_fromDenotes (ht.extends ext) (tv.extends ext) (by omega : (0 : Int) ≤ v)
  have grantEnc := boolEnc_fromDenotes (hg.extends ext) (bv.extends ext)
  have hx : MsgEnc out assign c.n msg := by
    refine ⟨?_, ?_, ?_, ?_, hlog⟩
    · rw [extract.1]
      refine ⟨rfl, ?_⟩
      intro i hi
      have cases : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨
          i = 6 ∨ i = 7 ∨ i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 := by
        have : i < 12 := hi
        omega
      rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
      all_goals first
        | exact termEnc.1
        | exact grantEnc
        | exact (intEnc_literal out assign (Int.le_refl 0)).1
        | exact boolEnc_literal out assign false
        | exact (intEnc_literal out assign (Int.le_refl tag)).1
    · rw [elem M_TAG (by decide)]
      exact intEnc_literal out assign (show 0 ≤ tag from by cases pre <;> decide)
    · rw [elem M_TAG (by decide)]
      change (evalClosed out assign (.int tag)).asInt ≤ 6
      rw [show evalClosed out assign (.int tag) = .int tag from (Denotes.int out assign _ tag).2]
      cases pre <;> decide
    · intro i hi
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hi
      rcases hi with rfl | rfl | rfl | rfl | rfl | rfl | rfl
      all_goals rw [elem _ (by decide)]
      all_goals first | exact termEnc | exact intEnc_literal out assign (Int.le_refl 0)
  have hd : decodeMessage out assign c.n msg = voteReplyMessage pre v b := by
    unfold decodeMessage
    dsimp only
    rw [elem M_TAG (by decide), elem M_TERM (by decide), elem M_GRANTED (by decide)]
    change (match (evalClosed out assign (.int tag)).asInt with
      | 0 => _
      | 1 => _
      | 2 => _
      | 3 => Message.requestVoteResponse ⟨(evalClosed out assign term).asInt.toNat,
          (evalClosed out assign granted).asBool⟩
      | 4 => _
      | 5 => Message.requestPreVoteResponse ⟨(evalClosed out assign term).asInt.toNat,
          (evalClosed out assign granted).asBool⟩
      | _ => _) = _
    have tagEval : evalClosed out assign (.int tag) = .int tag := (Denotes.int out assign _ tag).2
    rw [tagEval]
    cases pre <;> simp only [tag, voteReplyTag, Bool.false_eq_true, ite_false, ite_true,
      TAG_RVR, TAG_RPVR, voteReplyMessage, t, g, IrVal.asInt, IrVal.asBool, Int.toNat_natCast]
  exact Builds.pure wo ⟨so, cmds, hx, hd⟩

private theorem entryRecord_closed (ir : Ir) (c : Ctx) (e : Entry)
    : ∀ t ∈ entryRecord c (.int e.term) e.content, TmClosed ir t := by
  intro t ht
  simp only [entryRecord, Array.mem_append, Ctx.bitsOf, Array.mem_map] at ht
  rcases ht with (ht | ⟨i, _, rfl⟩) | ⟨i, _, rfl⟩
  · simp only [Array.mem_def, List.mem_cons, List.not_mem_nil, or_false] at ht
    rcases ht with rfl | rfl | rfl | rfl <;> trivial
  · trivial
  · trivial

private theorem entryRecord_width_of_term (c : Ctx) (e : Entry) (t : Tm)
    : (entryRecord c t e.content).size = 4 + 2 * c.n := by
  simp [entryRecord, Ctx.bitsOf, Ctx.nodes]
  omega

private theorem entryRecord_width (c : Ctx) (e : Entry)
    : (entryRecord c (.int e.term) e.content).size = 4 + 2 * c.n :=
  entryRecord_width_of_term c e _

private structure LiteralRows (ir : Ir) (assign : Nat → IrVal) (c : Ctx)
    (entries : List Entry) (l : SList)
    : Prop where
  off : Denotes assign (fun _ => .int 0) (.int 0) ir l.off
  len : Denotes assign (fun _ => .int 0) (.int entries.length) ir l.len
  width : l.arrs.size = 4 + 2 * c.n
  closed : ∀ t ∈ l.arrs, TmClosed ir t
  rows : evalSList ir assign l = entries.map (entryFields c.n)

private theorem literalLog_fold {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal) (c : Ctx)
    (entries pre : List Entry) (l : SList) (h : LiteralRows ir assign c pre l)
    : Builds ir
        (entries.foldlM (fun acc e => acc.push (entryRecord c (.int e.term) e.content)) l)
        (LiteralRows · assign c (pre ++ entries)) := by
  induction entries generalizing ir l pre with
  | nil =>
      simpa only [List.append_nil, List.foldlM_nil] using Builds.pure wf h
  | cons e entries ih =>
      rw [List.foldlM_cons]
      let r := entryRecord c (.int e.term) e.content
      have push := SList_pushIf_full (l := l) wf r pre.length 0 true assign h.len h.off
        (Denotes.bool ir assign _ true) h.closed (entryRecord_closed ir c e)
        (h.width.trans (entryRecord_width c e).symm)
      apply push.bind
      rintro out next wo _ ⟨hrows, hlen, hoff, width, hc⟩
      have hnext : LiteralRows out assign c (pre ++ [e]) next := by
        refine ⟨hoff, ?_, width.trans h.width, hc, ?_⟩
        · simpa only [List.length_append, List.length_cons, List.length_nil, Nat.zero_add,
            ite_true] using hlen
        · rw [hrows, ite_eq_left rfl, h.rows, entryRecord_fields]
          simp [List.concat_eq_append]
      simpa only [List.append_assoc, List.singleton_append]
        using ih wo (pre ++ [e]) next hnext

/-- Every literal entry within the declared universe survives symbolic encoding. -/
theorem literalLog_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal) (c : Ctx)
    (entries : List Entry) (within : ∀ e ∈ entries, EntryWithin c.n e)
    : Builds ir (Gen.literalLog c entries)
        (fun out l =>
          decodeLog out assign c.n l = entries
          ∧ ∀ row ∈ evalSList out assign l, EntryMasked c.n row) := by
  unfold Gen.literalLog
  apply (zeroEntries_closed wf c assign).bind
  rintro mid arrs wm _ ⟨width, closed⟩
  let empty : SList := ⟨arrs, .int 0, .int 0⟩
  have hempty : LiteralRows mid assign c [] empty := by
    exact ⟨Denotes.int mid assign _ 0, Denotes.int mid assign _ 0, width, closed,
      by simp [empty, evalSList, evalTm.eq_2, IrVal.asInt]⟩
  apply (literalLog_fold wm assign c entries [] empty hempty).mono
  intro out l _ _ h
  refine ⟨?_, ?_⟩
  · rw [decodeLog, h.rows, List.nil_append, List.map_map]
    exact (List.map_congr_left (fun e he => decodeEntry_entryFields (within e he))).trans
      (List.map_id entries)
  · rw [h.rows, List.nil_append]
    intro row hr
    obtain ⟨e, he, rfl⟩ := List.mem_map.mp hr
    unfold EntryMasked
    rw [decodeEntry_entryFields (within e he)]

private theorem entryRecord_fieldsEnc (ir : Ir) (assign : Nat → IrVal) (c : Ctx)
    (e : Entry) {t : Tm} (hr : TmHasSort ir .int t)
    (hv : evalClosed ir assign t = .int e.term)
    : FieldsEnc ir assign c.entrySrts (entryRecord c t e.content) := by
  have size := entryRecord_width_of_term c e t
  have srts : c.entrySrts.size = 4 + 2*c.n := by simp [Ctx.entrySrts]
  refine ⟨size.trans srts.symm, ?_⟩
  intro i hi
  have inRecord : i < (entryRecord c t e.content).size := by rwa [size, ← srts]
  have eval := congrArg (fun r : Array IrVal => r[i]!) (entryRecord_fields_of_eval ir assign c e t hv)
  rw [arrayMap_getElem! _ _ inRecord] at eval
  refine ⟨?_, ?_⟩
  · rw [entrySrts_at c hi]
    let m := e.content.metadata
    let head : Array Tm := #[t, .bool e.content.isSignature,
      .int (match e.content with | .transaction id _ => id | .signature => 0),
      .bool m.configuration.isSome]
    let cfg := c.bitsOf (m.configuration.getD ∅)
    let ret := c.bitsOf m.retirementConfirmations
    have width : head.size = E_CFG_START := rfl
    have hi' : i < (head ++ cfg ++ ret).size := inRecord
    change TmHasSort ir _ ((head ++ cfg ++ ret)[i]!)
    rw [getElem!_pos (head ++ cfg ++ ret) i hi']
    by_cases header : i < E_CFG_START
    · have inHead : i < head.size := width ▸ header
      rw [Array.getElem_append_left (by simp; omega), Array.getElem_append_left inHead]
      have hcases : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by
        unfold E_CFG_START at header
        omega
      rcases hcases with rfl | rfl | rfl | rfl <;> first | exact hr | rfl
    · have notHeader : ¬ (i = E_TERM ∨ i = E_REQ) := by
        unfold E_CFG_START E_TERM E_REQ at *
        omega
      rw [ite_eq_right notHeader]
      have tooFar : head.size ≤ i := width.symm ▸ (Nat.le_of_not_gt header)
      by_cases inside : i < (head ++ cfg).size
      · rw [Array.getElem_append_left inside, Array.getElem_append_right tooFar]
        unfold cfg Ctx.bitsOf
        simp only [Array.getElem_map]
        rfl
      · rw [Array.getElem_append_right (Nat.le_of_not_gt inside)]
        unfold ret Ctx.bitsOf
        simp only [Array.getElem_map]
        rfl
  · rw [eval]
    exact entryFields_typed c e i hi

private theorem literalRecord_fieldsEnc (ir : Ir) (assign : Nat → IrVal) (c : Ctx)
    (e : Entry)
    : FieldsEnc ir assign c.entrySrts (entryRecord c (.int e.term) e.content) :=
  entryRecord_fieldsEnc ir assign c e rfl (Denotes.int ir assign _ _).2

private theorem indexedMap_ignore {α β : Type} (xs : Array α) (f : α → GM β)
    : xs.mapIdxM (fun _ x => f x) = xs.mapM f := by
  have align : xs.toList.mapIdxM (fun _ x => f x) = xs.toList.mapM f := by
    have aux (rest : List α) (pre : Array β) :
        List.mapIdxM.go (fun _ x => f x) rest pre =
          (do let out ← rest.mapM f; return pre.toList ++ out) := by
      induction rest generalizing pre with
      | nil => simp [List.mapIdxM.go]
      | cons a rest ih =>
          simp only [List.mapIdxM.go, List.mapM_cons, bind_assoc]
          apply GenLib.bind_congr (hm := rfl)
          funext x
          rw [ih]
          simp [List.append_assoc]
    simpa [List.mapIdxM] using aux xs.toList #[]
  obtain ⟨xs⟩ := xs
  rw [List.mapIdxM_toArray, List.mapM_toArray, align]

private theorem Checked.pushFields {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir) {n : Nat}
    {assign : Nat → IrVal} (l : SList) (r : Array Tm) (k : Tm) (hk : TmClosed ir k)
    (hc : FieldsEnc ir assign ((Ctx.entrySrts ⟨n⟩).map Srt.arr) l.arrs)
    (hr : FieldsEnc ir assign (Ctx.entrySrts ⟨n⟩) r)
    : Checked ir ((l.arrs.zip r).mapM fun (a,v) => store a k v)
        (fun out arrs =>
          FieldsEnc out assign ((Ctx.entrySrts ⟨n⟩).map Srt.arr) arrs) := by
  let srts := Ctx.entrySrts ⟨n⟩
  let tuple := l.arrs.zip r
  let applyColumn (_ : Nat) (p : Tm × Tm) := store p.1 k p.2
  have width : tuple.size = srts.size := by
    unfold tuple
    simp [hc.1, hr.1, srts]
  -- The field index, rather than the term identity, determines the declared sort.
  let P (out : Ir) (i : Nat) (t : Tm) := TermEnc out assign (.arr srts[i]!) t
  have align : tuple.mapIdxM applyColumn = tuple.mapM (fun (a,v) => store a k v) := by
    exact indexedMap_ignore tuple (fun (a,v) => store a k v)
  rw [← align]
  apply (Checked.mapIdxM wf ws tuple applyColumn P
    (fun _ _ _ _ ext ht => ht.extends ext) ?_).mono
  · rintro out arrs _ _ _ ⟨size, all⟩
    refine ⟨(size.trans width).trans (by simp [srts]), ?_⟩
    intro i hi
    have his : i < srts.size := by simpa [srts] using hi
    have ha : i < arrs.size := (size.trans width).symm ▸ his
    rw [arrayMap_getElem! _ _ his, getElem!_pos arrs i ha]
    exact all i ha
  · intro i hi mid wm sm ext
    have hi' : i < srts.size := width ▸ hi
    have ha := hc.2 i (by simpa [srts] using hi')
    have hv := hr.2 i hi'
    have hia : i < l.arrs.size := by rw [hc.1]; simpa [srts] using hi'
    have hiv : i < r.size := hr.1.symm ▸ hi'
    rw [arrayMap_getElem! _ _ hi', getElem!_pos l.arrs i hia] at ha
    rw [getElem!_pos r i hiv] at hv
    unfold applyColumn tuple
    simp only [Array.getElem_zip]
    have shape := Checked.storeWire wm sm (ha.1.extends ext) (hk.mono ext.1)
      (hv.1.closed.mono ext.1)
    apply shape.mono
    intro out v wo eo _ h
    refine ⟨h.sorted, ?_⟩
    rw [show evalClosed out assign v = _ from h.evalStore wo assign (fun _ => .int 0)]
    change ∀ j, (if j = (evalClosed out assign k).asInt then evalClosed out assign r[i]
      else (evalClosed out assign l.arrs[i]).apply j).hasSort srts[i]!
    intro j
    let e := ext.trans eo
    by_cases key : j = (evalClosed out assign k).asInt
    · rw [ite_eq_left key]
      exact (hv.extends e).2
    · rw [ite_eq_right key]
      exact value_apply_hasSort (ha.extends e).2 j

private theorem run_push (ir : Ir) (l : SList) (r : Array Tm)
    : (l.push r).run ir
      = ((do
          let k ← addT l.off l.len
          let arrs ← (l.arrs.zip r).mapM fun (a,v) => store a k v
          let len ← addT l.len (.int 1)
          return { l with arrs, len })
          : GM SList).run
          ir := by
  have flag : boolInt (.bool true) = (Pure.pure (.int 1) : GM Tm) := rfl
  unfold SList.push SList.pushIf
  simp only [flag, pure_bind]

private theorem Checked.push {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (l : SList) (r : Array Tm)
    (hl : LogEnc ir assign n l) (hr : FieldsEnc ir assign (Ctx.entrySrts ⟨n⟩) r)
    (masked : EntryMasked n (r.map (evalClosed ir assign)))
    : Checked ir (l.push r) (fun out next => LogEnc out assign n next) := by
  let env : Nat → IrVal := fun _ => .int 0
  let len := (evalClosed ir assign l.len).asInt.toNat
  let off := (evalClosed ir assign l.off).asInt
  have hlen : Denotes assign env (.int len) ir l.len := hl.len.denotesNat
  have hoff : Denotes assign env (.int off) ir l.off := hl.off.denotesInt
  have width : l.arrs.size = r.size := by rw [hl.columns.1, hr.1, Array.size_map]
  have sem := SList_push_spec wf r len off assign hlen hoff hl.columns.closed hr.closed width
  have structureOnly : Checked ir (l.push r) (fun out next =>
      IntEnc out assign 0 next.off ∧ IntEnc out assign 0 next.len ∧
      FieldsEnc out assign ((Ctx.entrySrts ⟨n⟩).map Srt.arr) next.arrs) := by
    rw [Checked.congr (run_push ir l r)]
    apply (Checked.add wf ws hl.off.1.1 hl.len.1.1).bind
    intro mid k wm em sm hk
    apply (Checked.pushFields wm sm l r k hk.closed (hl.columns.extends em) (hr.extends em)).bind
    intro out arrs wo eo so ha
    let ext := em.trans eo
    let nextLen := (Checked.add wo so (hl.len.1.1.extends ext) (b := .int 1) rfl).withSemantics
      (addT_spec wo assign env (hlen.extends ext) (Denotes.int out assign env 1))
    apply nextLen.bind
    rintro fin t wfin ef sfin ⟨hSort,hval⟩
    apply Checked.pure wfin sfin
    refine ⟨hl.off.extends (ext.trans ef), intEnc_fromDenotes hSort hval (by omega), ha.extends ef⟩
  apply (structureOnly.withSemantics sem).mono
  rintro out next _ _ _ ⟨⟨hoff',hlen',fields⟩,rows⟩
  refine ⟨hoff',hlen',fields, ?_⟩
  intro row h
  rw [rows, List.concat_eq_append, List.mem_append, List.mem_singleton] at h
  exact h.elim (hl.masked row) (fun he => he.symm ▸ masked)

private theorem Checked.literalFold {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (assign : Nat → IrVal) (c : Ctx) (entries : List Entry)
    (within : LogWithin c.n entries) (l : SList) (hl : LogEnc ir assign c.n l)
    : Checked ir
        (entries.foldlM (fun acc e => acc.push (entryRecord c (.int e.term) e.content)) l)
        (fun out next => LogEnc out assign c.n next) := by
  induction entries generalizing ir l with
  | nil => exact Checked.pure wf ws hl
  | cons e entries ih =>
      rw [List.foldlM_cons]
      have h := literalRecord_fieldsEnc ir assign c e
      have masked
          : EntryMasked c.n
              ((entryRecord c (.int e.term) e.content).map (evalClosed ir assign)) := by
        rw [entryRecord_fields]
        unfold EntryMasked
        rw [decodeEntry_entryFields (within e List.mem_cons_self)]
      apply (Checked.push wf ws l _ hl h masked).bind
      intro out next wo _ so hnext
      exact ih wo so (fun e he => within e (List.mem_cons_of_mem _ he)) next hnext

theorem literalLog_encoded {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (sc : CmdsScoped ir) (assign : Nat → IrVal) (c : Ctx) (entries : List Entry)
    (within : LogWithin c.n entries)
    : Builds ir (Gen.literalLog c entries)
        (fun out log =>
          ConsSortWF out
          ∧ CmdsScoped out
          ∧ LogEnc out assign c.n log
          ∧ decodeLog out assign c.n log = entries) := by
  have sem := literalLog_spec wf assign c entries within
  have enc : Checked ir (Gen.literalLog c entries) (fun out log => LogEnc out assign c.n log) := by
    unfold Gen.literalLog
    apply (zeroEntries_spec wf ws c assign).bind
    intro out arrs wo _ so fields
    let empty : SList := ⟨arrs, .int 0, .int 0⟩
    have h : LogEnc out assign c.n empty := by
      refine ⟨intEnc_literal out assign (Int.le_refl 0), intEnc_literal out assign (Int.le_refl 0),
        fields, ?_⟩
      intro r hr
      have hzero : evalClosed out assign (.int 0) = .int 0 := (Denotes.int out assign _ 0).2
      simp [empty, evalSList, hzero, IrVal.asInt] at hr
    exact Checked.literalFold wo so assign c entries within empty h
  apply Builds.mono (enc.withSemantics sem)
  rintro out log _ ext ⟨sort, same, enc, equal, _⟩
  exact ⟨sort, CmdsScoped.extends ext same sc, enc, equal⟩

private theorem Checked.mergeColumns {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (a b : Array Tm) {c : Tm} {z : Bool}
    (hc : Denotes assign (fun _ => .int 0) (.bool z) ir c)
    (ha : FieldsEnc ir assign ((Ctx.entrySrts ⟨n⟩).map Srt.arr) a)
    (hb : FieldsEnc ir assign ((Ctx.entrySrts ⟨n⟩).map Srt.arr) b)
    : Checked ir (Merge.merge c a b)
        (fun out arrs =>
          FieldsEnc out assign ((Ctx.entrySrts ⟨n⟩).map Srt.arr) arrs) := by
  let srts := (Ctx.entrySrts ⟨n⟩).map Srt.arr
  let tuple := a.zip b
  let f (p : Tm × Tm) := iteT c p.1 p.2
  have count : tuple.size = srts.size := by unfold tuple; simp [ha.1,hb.1,srts]
  let P (out : Ir) (i : Nat) (t : Tm) := TermEnc out assign srts[i]! t
  change Checked ir (tuple.mapM f) _
  rw [← indexedMap_ignore tuple f]
  apply (Checked.mapIdxM wf ws tuple (fun _ => f) P
    (fun _ _ _ _ e h => h.extends e) ?_).mono
  · rintro out arrs _ _ _ ⟨width,each⟩
    refine ⟨width.trans count, ?_⟩
    intro i hi
    have h : i < arrs.size := (width.trans count).symm ▸ hi
    rw [getElem!_pos arrs i h]
    exact each i h
  · intro j hj mid wm sm em
    have hi : j < srts.size := count ▸ hj
    have h1 : j < a.size := ha.1.symm ▸ hi
    have h2 : j < b.size := hb.1.symm ▸ hi
    have A := (ha.2 j hi).extends em
    have B := (hb.2 j hi).extends em
    rw [getElem!_pos a j h1] at A
    rw [getElem!_pos b j h2] at B
    have nonbool : srts[j]! ≠ .bool := by
      have i : j < (Ctx.entrySrts ⟨n⟩).size := by simpa [srts] using hi
      unfold srts
      rw [arrayMap_getElem! _ _ i]
      intro eq
      cases eq
    unfold f tuple
    simp only [Array.getElem_zip]
    apply (Checked.iteEncoded wm sm nonbool (hc.extends em) A B).mono
    exact fun _ _ _ _ _ h => h.1

private theorem Checked.iteBoundedInt {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {assign : Nat → IrVal} {c a b : Tm} {bound : Int} {z : Bool}
    (hc : Denotes assign (fun _ => .int 0) (.bool z) ir c)
    (ha : IntEnc ir assign bound a) (hb : IntEnc ir assign bound b)
    : Checked ir (Gen.iteT c a b) (fun out t => IntEnc out assign bound t) := by
  apply (Checked.iteEncoded wf ws (by decide) hc ha.1 hb.1).mono
  rintro out t _ _ _ ⟨typed,value⟩
  refine ⟨typed, ?_⟩
  rw [value]
  cases z
  · exact hb.2
  · exact ha.2

private theorem Checked.mergeLogs {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (a b : SList) {c : Tm} {z : Bool}
    (hc : Denotes assign (fun _ => .int 0) (.bool z) ir c)
    (ha : LogEnc ir assign n a) (hb : LogEnc ir assign n b)
    : Checked ir (Merge.merge c a b)
        (fun out l =>
          LogEnc out assign n l
          ∧ decodeLog out assign n l
            = if z then decodeLog ir assign n a else decodeLog ir assign n b) := by
  have each (t : Tm) (ht : t ∈ a.arrs) : ∃ s, TmHasSort ir (.arr s) t := by
    obtain ⟨i,hi,rfl⟩ := Array.mem_iff_getElem.mp ht
    have hi' : i < (Ctx.entrySrts ⟨n⟩).size := by simpa [ha.columns.1] using hi
    have h := ha.columns.2 i (by simpa using hi')
    rw [arrayMap_getElem! _ _ hi', getElem!_pos a.arrs i hi] at h
    exact ⟨_,h.1⟩
  have sem := mergeSList_spec wf a b assign z hc ha.off.1.1 ha.len.1.1
    hb.off.1.1.closed hb.len.1.1.closed each hb.columns.closed (ha.columns.1.trans hb.columns.1.symm)
  have shape : Checked ir (Merge.merge c a b) (fun out l => IntEnc out assign 0 l.off ∧
      IntEnc out assign 0 l.len ∧ FieldsEnc out assign ((Ctx.entrySrts ⟨n⟩).map Srt.arr) l.arrs) := by
    change Checked ir (do
        let arrs ← Merge.merge c a.arrs b.arrs
        let off ← Gen.iteT c a.off b.off
        let len ← Gen.iteT c a.len b.len
        return ({ arrs, off, len } : SList)) _
    apply (Checked.mergeColumns wf ws a.arrs b.arrs hc ha.columns hb.columns).bind
    intro mid arrs wm em sm hfields
    apply (Checked.iteBoundedInt wm sm (hc.extends em) (ha.off.extends em) (hb.off.extends em)).bind
    intro out off wo eo so hoff
    let e := em.trans eo
    apply (Checked.iteBoundedInt wo so (hc.extends e) (ha.len.extends e) (hb.len.extends e)).bind
    intro fin len wfin ef sfin hlen
    exact Checked.pure wfin sfin ⟨hoff.extends ef,hlen,hfields.extends (eo.trans ef)⟩
  apply (shape.withSemantics sem).mono
  rintro out log _ _ _ ⟨⟨hoff,hlen,fields⟩,rows⟩
  refine ⟨⟨hoff,hlen,fields,?_⟩,?_⟩
  · intro r hr
    rw [rows] at hr
    cases z
    · exact hb.masked r hr
    · exact ha.masked r hr
  · unfold decodeLog
    rw [rows]
    cases z <;> rfl

section
attribute [local irreducible] Gen.lastCommittableIndex

theorem primaryState_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (sc : CmdsScoped ir) (c : Ctx) (assign : Nat → IrVal) {st : SNode}
    (h : NodeEnc ir assign c.n st) (scope : LogScoped ir st.log)
    (bounded
      : (decodeNode ir assign c.n st).commitIndex
        ≤ (decodeNode ir assign c.n st).log.length)
    : Builds ir (Gen.primaryState c st)
        (fun out next =>
          ConsSortWF out
          ∧ CmdsScoped out
          ∧ NodeEnc out assign c.n next
          ∧ NodeStateEqOn c.n (decodeNode out assign c.n next)
              (Model.Node.primaryState (decodeNode ir assign c.n st))
          ∧ (decodeNode out assign c.n next).commitIndex
            ≤ (decodeNode out assign c.n next).log.length) := by
  let state := decodeNode ir assign c.n st
  let env : Nat → IrVal := fun _ => .int 0
  let yes := decide (0 < state.commitIndex)
  let keep := Model.Node.lastCommittableIndex state
  have ci : Denotes assign env (.int state.commitIndex) ir st.ci := h.ci.denotesNat
  have cond : Checked ir (lt (.int 0) st.ci) (Denotes assign env (.bool yes)) := by
    have sem := lt_denotes wf assign env (Denotes.int ir assign env 0) ci
    apply ((Checked.lt wf ws (a := .int 0) trivial ci.1).withSemantics sem).mono
    rintro out t _ _ _ ⟨_,he⟩
    simpa only [yes, ← Int.natCast_zero, Int.ofNat_lt] using he
  unfold Gen.primaryState
  apply Builds.bind cond
  rintro mid guard wm em ⟨sm, cmds, hguard⟩
  have idx : Builds mid (Gen.lastCommittableIndex st) (Denotes assign env (.int keep)) := by
    have b := lastCommittableIndex_spec wm assign (h.extends em) (scope.extends em)
    rw [decodeNode_extends em assign h] at b
    exact b
  have middle := (Checked.lastIndex wm sm st (h.extends em)).withSemantics idx
  apply Builds.bind middle
  rintro mid' k wm' em' ⟨sm', cmds', kSort, kEval⟩
  let pref := em.trans em'
  have kEnc := intEnc_fromDenotes kSort kEval (by omega : (0 : Int) ≤ keep)
  have take := Checked.takeEncoded wm' sm' st.log (h.log.extends pref) kEnc
  apply Builds.bind take
  rintro out taken wo eo ⟨so, cmds'', hTaken, dTaken, _⟩
  let ext := pref.trans eo
  have merge := Checked.mergeLogs wo so taken st.log (hguard.extends (em'.trans eo))
    hTaken (h.log.extends ext)
  apply Builds.bind merge
  rintro fin log wf' ef ⟨sf, cmds''', enc, decoded⟩
  apply Builds.pure wf'
  let e := ext.trans ef
  let next : SNode :=
    {
      st with
      role := .int ROLE_PRIMARY
      log
      pk := .bool true
      sent := Array.replicate c.n log.len
      mi := Array.replicate c.n (.int 0)
    }
  have old := h.extends e
  have newState : NodeEnc fin assign c.n next := by
    refine {
      old with
      role := intEnc_literal fin assign (by decide : (0 : Int) ≤ ROLE_PRIMARY)
      roleBound := ?_
      log := enc
      pk := boolEnc_literal fin assign true
      sentSize := by simp [next]
      miSize := by simp [next]
      sent := ?_
      mi := ?_
    }
    · have role : evalClosed fin assign (.int ROLE_PRIMARY) = .int ROLE_PRIMARY :=
        (Denotes.int fin assign env _).2
      change (evalClosed fin assign (.int ROLE_PRIMARY)).asInt ≤ 4
      rw [role]
      decide
    · intro t ht
      have eq := (Array.mem_replicate.mp ht).2
      rw [eq]
      exact enc.len
    · intro t ht
      have eq := (Array.mem_replicate.mp ht).2
      rw [eq]
      exact intEnc_literal fin assign (Int.le_refl 0)
  have hk : (evalClosed mid' assign k).asInt.toNat = keep := by
    rw [show evalClosed mid' assign k = .int keep from kEval.2]
    exact Int.toNat_natCast _
  rw [hk, decodeLog_extends pref assign h.log] at dTaken
  rw [dTaken, decodeLog_extends ext assign h.log] at decoded
  have dlog : decodeLog fin assign c.n log = (Model.Node.primaryState state).log := by
    unfold Model.Node.primaryState
    simp only [yes, decide_eq_true_eq] at decoded
    exact decoded
  have eq : NodeStateEqOn c.n (decodeNode fin assign c.n next) (Model.Node.primaryState state) := by
    let concrete := decodeNode fin assign c.n st
    have oldState : concrete = state := decodeNode_extends e assign h
    let finals := Model.Node.primaryState state
    have shape : finals = {
        state with
        role := .primary
        log := finals.log
        primaryKnown := true
        sentIndex := fun _ => finals.log.length
        matchIndex := fun _ => 0
      } := by
      unfold finals Model.Node.primaryState
      rfl
    have fields : {
        (decodeNode fin assign c.n next) with
        sentIndex := finals.sentIndex
        matchIndex := finals.matchIndex
      } = {
        concrete with
        role := .primary
        log := decodeLog fin assign c.n log
        primaryKnown := true
        sentIndex := finals.sentIndex
        matchIndex := finals.matchIndex
      } := by
      unfold next concrete decodeNode
      simp [evalClosed, evalTm.eq_1, evalTm.eq_2, IrVal.asInt, IrVal.asBool, decodeRole, ROLE_PRIMARY]
    refine ⟨?_, ?_⟩
    · change _ = finals
      rw [fields, oldState, dlog, shape]
    · intro p hp
      have plen : (evalClosed fin assign log.len).asInt.toNat = finals.log.length :=
        (decodeLog_length fin assign c.n log).symm.trans (congrArg List.length dlog)
      change ((Array.replicate c.n log.len)[p]?.map (fun t => (evalClosed fin assign t).asInt.toNat)).getD 0 =
          finals.sentIndex p ∧
        ((Array.replicate c.n (.int 0 : Tm))[p]?.map (fun t => (evalClosed fin assign t).asInt.toNat)).getD 0 =
          finals.matchIndex p
      rw [show finals.sentIndex p = finals.log.length from rfl, show finals.matchIndex p = 0 from rfl]
      have sen := getElem?_pos (Array.replicate c.n log.len) p (by simpa using hp)
      have mi := getElem?_pos (Array.replicate c.n (.int 0 : Tm)) p (by simpa using hp)
      rw [sen, mi, Array.getElem_replicate, Array.getElem_replicate]
      exact ⟨plen, by simp [evalClosed, evalTm.eq_2, IrVal.asInt]⟩
  refine ⟨
    sf,
    CmdsScoped.extends e (cmds'''.trans (cmds''.trans (cmds'.trans cmds))) sc,
    newState,
    eq,
    ?_
  ⟩
  have ciEq
      : (decodeNode fin assign c.n next).commitIndex
        = (Model.Node.primaryState state).commitIndex := by
    have h := congrArg NodeState.commitIndex eq.nonPeerFields; exact h
  have logEq
      : (decodeNode fin assign c.n next).log = (Model.Node.primaryState state).log := by
    have h := congrArg NodeState.log eq.nonPeerFields; exact h
  rw [ciEq, logEq]
  unfold Model.Node.primaryState
  dsimp only
  split
  · rw [List.length_take]
    unfold Model.Node.lastCommittableIndex
    exact Nat.le_min.mpr ⟨Nat.le_max_left _ _, bounded⟩
  · exact bounded

end

def candidateState (c : Ctx) (st : SNode) (self : Nat) : GM SNode := do
  let term ← addK st.ct 1
  return {
    st with
      role := .int ROLE_CANDIDATE
      ct := term
      vf := .int self
      pk := .bool false
      votes := SSet.single c.n self
      pv := SSet.empty c.n
  }

theorem becomeCandidate_decompose (c : Ctx) (st : SNode) (self : Nat)
    : Gen.becomeCandidate c st self
      = (do
          let candidate ← candidateState c st self
          let next ← Gen.electIfQuorum c self candidate
          Gen.broadcastToOthers c self candidate
            (← Gen.makeRequestVoteRequest c TAG_RV candidate)
          return next
          : EM SNode) := by
  funext eff
  change ((Gen.becomeCandidate c st self).run eff) = ((do
    let candidate ← candidateState c st self
    let next ← Gen.electIfQuorum c self candidate
    Gen.broadcastToOthers c self candidate (← Gen.makeRequestVoteRequest c TAG_RV candidate)
    return next : EM SNode).run eff)
  have hlift {α : Type} (m : GM α) (e : Eff) :
      ((liftM m : EM α).run e) = (m >>= fun a => Pure.pure (a,e)) := rfl
  simp only [Gen.becomeCandidate, candidateState, StateT.run_bind, StateT.run_pure,
    hlift, bind_assoc, pure_bind]

private theorem single_size (n i : Nat) : (SSet.single n i).size = n := by
  unfold SSet.single SSet.empty
  simp

private theorem single_term (n i : Nat) (t : Tm) (ht : t ∈ SSet.single n i)
    : t = .bool true ∨ t = .bool false := by
  unfold SSet.single SSet.empty at ht
  obtain ⟨j, hj, rfl⟩ := Array.mem_iff_getElem.mp ht
  have elem := getElem!_pos ((Array.replicate n (.bool false : Tm)).set! i (.bool true)) j hj
  rw [← elem]
  by_cases same : i = j
  · subst j
    rw [Array.size_set!] at hj
    exact Or.inl (Array.getElem!_set!_self _ i _ hj)
  · right
    rw [Array.getElem!_set!_ne _ i j _ same]
    rw [Array.size_set!] at hj
    rw [getElem!_pos _ j hj]
    simp

theorem candidateState_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (sc : CmdsScoped ir) (c : Ctx) (assign : Nat → IrVal) (st : SNode) (self : Nat)
    (hs : self < c.n) (h : NodeEnc ir assign c.n st)
    : Builds ir (candidateState c st self)
        (fun out next =>
          ConsSortWF out
          ∧ CmdsScoped out
          ∧ NodeEnc out assign c.n next
          ∧ decodeNode out assign c.n next
            = {
              (decodeNode ir assign c.n st) with
                role := .candidate
                currentTerm := (decodeNode ir assign c.n st).currentTerm + 1
                votedFor := some self
                primaryKnown := false
                votesGranted := {self}
                preVotesGranted := ∅
            }) := by
  let env : Nat → IrVal := fun _ => .int 0
  let ct := (decodeNode ir assign c.n st).currentTerm
  have value : Denotes assign env (.int ct) ir st.ct := h.ct.denotesNat
  have term := (Checked.addK wf ws h.ct.1.1 1).withSemantics (addK_spec wf assign env value 1)
  unfold candidateState
  apply Builds.bind term
  rintro out t wo ext ⟨so, cmds, typed, denotes⟩
  apply Builds.pure wo
  refine ⟨so, CmdsScoped.extends ext cmds sc, ?_, ?_⟩
  have enc := h.extends ext
  · refine { enc with
      role := intEnc_literal out assign (by decide : (0 : Int) ≤ ROLE_CANDIDATE)
      roleBound := ?_
      ct := intEnc_fromDenotes typed denotes (by omega)
      vf := intEnc_literal out assign (by omega : (-1 : Int) ≤ ↑self)
      vfBound := ?_
      pk := boolEnc_literal out assign false
      votesSize := single_size c.n self
      votes := ?_
      pvSize := by simp [SSet.empty]
      pv := ?_
    }
    · have he : evalClosed out assign (.int ROLE_CANDIDATE) = .int ROLE_CANDIDATE :=
        (Denotes.int out assign env _).2
      change (evalClosed out assign (.int ROLE_CANDIDATE)).asInt ≤ 4
      rw [he]
      decide
    · have he : evalClosed out assign (.int self) = .int self := (Denotes.int out assign env _).2
      change (evalClosed out assign (.int self)).asInt < (c.n : Int)
      rw [he]
      change (self : Int) < (c.n : Int)
      omega
    · intro a ha
      rcases single_term c.n self a ha with rfl | rfl
      · exact boolEnc_literal out assign true
      · exact boolEnc_literal out assign false
    · intro a ha
      have he := (Array.mem_replicate.mp ha).2
      rw [he]
      exact boolEnc_literal out assign false
  · have he : evalClosed out assign t = .int ((ct : Int) + 1) := denotes.2
    have same := decodeNode_extends ext assign h
    rw [← same]
    have oldTerm : (evalClosed out assign st.ct).asInt.toNat = ct := by
      exact congrArg NodeState.currentTerm same
    have sum : ((ct : Int) + 1).toNat = ct + 1 := by omega
    have bound : ¬(self : Int) < 0 := by omega
    unfold decodeNode
    dsimp only
    rw [oldTerm]
    simp only [he, evalClosed, evalTm.eq_1, evalTm.eq_2, ROLE_CANDIDATE, IrVal.asInt,
      decodeRole, sum, bound, ite_false, Int.toNat_natCast, IrVal.asBool,
      evalSSet_single out assign c.n self hs, evalSSet_empty]

private def initCheck (st : SNode) (entries : SList) : GM Tm := do
  andL
    [
      ← eqK st.role ROLE_NONE,
      ← eqK st.ct 0,
      ← eqK st.log.len 0,
      ← eqK st.ci 0,
      ← orL [← eqK entries.len 0, ← Gen.isSignatureAt entries entries.len]
    ]

private abbrev initAllowed (st : NodeState) (entries : List Entry) : Prop :=
  st.isFresh ∧ (entries = [] ∨ Model.Node.isSignatureAt entries entries.length = true)

set_option maxHeartbeats 1000000 in
private theorem initCheck_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {st : SNode} {entries : SList} (h : NodeEnc ir assign n st)
    (hl : LogEnc ir assign n entries)
    : Builds ir (initCheck st entries)
        (Denotes assign (fun _ => .int 0)
          (.bool
            (decide
              (initAllowed (decodeNode ir assign n st)
                (decodeLog ir assign n entries))))) := by
  let env : Nat → IrVal := fun _ => .int 0
  let r := (evalClosed ir assign st.role).asInt
  let t := (evalClosed ir assign st.ct).asInt.toNat
  let l := (evalClosed ir assign st.log.len).asInt.toNat
  let ci := (evalClosed ir assign st.ci).asInt.toNat
  let len := (evalClosed ir assign entries.len).asInt.toNat
  let signed := Model.Node.isSignatureAt (decodeLog ir assign n entries) len
  have hr : Denotes assign env (.int r) ir st.role := h.role.denotesInt
  have ht : Denotes assign env (.int t) ir st.ct := h.ct.denotesNat
  have hs : Denotes assign env (.int l) ir st.log.len := h.log.len.denotesNat
  have hc : Denotes assign env (.int ci) ir st.ci := h.ci.denotesNat
  have he : Denotes assign env (.int len) ir entries.len := hl.len.denotesNat
  unfold initCheck
  apply (eqK_spec wf h.role.1.1 assign env hr.2 ROLE_NONE).bind
  intro i1 a w1 e1 ha
  apply (eqK_spec w1 (h.ct.1.1.extends e1) assign env (ht.extends e1).2 0).bind
  intro i2 b w2 e2 hb
  let p2 := e1.trans e2
  apply (eqK_spec w2 (h.log.len.1.1.extends p2) assign env (hs.extends p2).2 0).bind
  intro i3 c w3 e3 hc'
  let p3 := p2.trans e3
  apply (eqK_spec w3 (h.ci.1.1.extends p3) assign env (hc.extends p3).2 0).bind
  intro i4 d w4 e4 hd
  let p4 := p3.trans e4
  apply (eqK_spec w4 (hl.len.1.1.extends p4) assign env (he.extends p4).2 0).bind
  intro i5 e w5 e5 he'
  let p5 := p4.trans e5
  apply ((isSignatureAt_spec w5 assign (hl.extends p5) (he.extends p5)).mono
          (fun mid flag _ _ den =>
            show Denotes assign env (.bool signed) mid flag by
              rw [decodeLog_extends p5 assign hl] at den
              exact den)).bind
  intro i6 f w6 e6 hf
  apply (or2_spec w6 assign env (he'.extends e6) hf).bind
  intro mid g wm em hg
  let fa := ha.extends (e2.trans (e3.trans (e4.trans (e5.trans (e6.trans em)))))
  let fb := hb.extends (e3.trans (e4.trans (e5.trans (e6.trans em))))
  let fc := hc'.extends (e4.trans (e5.trans (e6.trans em)))
  let fd := hd.extends (e5.trans (e6.trans em))
  have terms : BoolTerms mid assign env [a,b,c,d,g] := by
    intro x hx
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
    rcases hx with rfl | rfl | rfl | rfl | rfl
    · exact ⟨fa.1, _, fa.2⟩
    · exact ⟨fb.1, _, fb.2⟩
    · exact ⟨fc.1, _, fc.2⟩
    · exact ⟨fd.1, _, fd.2⟩
    · exact ⟨hg.1, _, hg.2⟩
  have hguard :
      ((r == ROLE_NONE) && ((t : Int) == 0) && ((l : Int) == 0) &&
        ((ci : Int) == 0) && (((len : Int) == 0) || signed)) =
        decide (initAllowed (decodeNode ir assign n st) (decodeLog ir assign n entries)) := by
    have hrole : decodeRole r = .none ↔ r = 0 := by
      have hge : 0 ≤ r := h.role.2
      have hle : r ≤ 4 := h.roleBound
      obtain hr | hr | hr | hr | hr : r = 0 ∨ r = 1 ∨ r = 2 ∨ r = 3 ∨ r = 4 := by omega
      all_goals rw [hr] <;> decide
    rw [Bool.eq_iff_iff]
    simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, Int.natCast_eq_zero,
      decide_eq_true_eq, initAllowed, Model.Node.NodeState.isFresh, decodeNode, ROLE_NONE,
      ← List.length_eq_zero_iff, decodeLog_length, and_assoc]
    change (r = 0 ∧ t = 0 ∧ l = 0 ∧ ci = 0 ∧ (len = 0 ∨ signed = true)) ↔
      (decodeRole r = .none ∧ t = 0 ∧ l = 0 ∧ ci = 0 ∧ (len = 0 ∨ signed = true))
    rw [hrole]
  rw [← hguard]
  simpa only [List.all_cons, List.all_nil, fa.2, fb.2, fc.2, fd.2, hg.2, IrVal.asBool,
    Bool.and_true, Bool.and_assoc]
    using andL_spec wm [a,b,c,d,g] assign env terms

private theorem initialGuard_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {g : Tm} {pass : Bool} (hg : Denotes assign (fun _ => .int 0) (.bool pass) ir g)
    : Builds ir ((guardE g).run {})
        (fun out (_, eff) =>
          eff.sends = #[]
          ∧ Denotes assign (fun _ => .int 0) (.bool pass) out eff.ok) := by
  let env : Nat → IrVal := fun _ => .int 0
  have runGuard : ((guardE g).run {}).run ir =
      (do
        let cond ← impliesT (.bool true) g
        let enabled ← andL [.bool true, cond]
        pure ((), ({ ok := enabled } : Eff)) : GM (Unit × Eff)).run ir := rfl
  rw [Builds.congr runGuard]
  apply (impliesT_spec wf assign env (Denotes.bool ir assign env true) hg trivial).bind
  intro mid cond wm _ hc
  apply (and2_spec wm assign env (Denotes.bool mid assign env true) hc).bind
  intro out enabled wo _ he
  exact Builds.pure wo ⟨rfl, by simpa using he⟩

private theorem run_initAsBackup (state : NodeState) (entries : List Entry)
    : (Model.Node.initAsBackup state entries).run {}
      = if initAllowed state entries then
          some
            (
              Model.Node.becomeAwareOfNewTerm
                { state with log := entries, commitIndex := entries.length }
                (Model.Node.termAt entries entries.length),
              {}
            )
        else
          none := by
  unfold Model.Node.initAsBackup
  rw [StateT.run_bind, guard]
  by_cases allowed : initAllowed state entries
  · rw [ite_eq_left allowed, ite_eq_left allowed]
    rfl
  · rw [ite_eq_right allowed, ite_eq_right allowed]
    rfl

/-! ## Concrete transition congruence -/

abbrev StepOutcome :=
  Option (NodeState × CCF.Outputs Nat Message Model.Node.Notification)

def restrictOutcome (n : Nat) (result : StepOutcome) : StepOutcome :=
  result.map fun (st, effects) => (restrictNode n st, effects)

def EffectsAgree {α β : Type} (R : α → β → Prop)
    (a : Model.Node.NodeEffect α) (b : Model.Node.NodeEffect β)
    : Prop :=
  ∀ outputs,
    match a.run outputs, b.run outputs with
    | none, none => True
    | some (x, o), some (y, o') => R x y ∧ o = o'
    | _, _ => False

private theorem EffectsAgree.pure {α β : Type} {R : α → β → Prop}
    {a : α} {b : β} (h : R a b)
    : EffectsAgree R (pure a) (pure b) :=
  fun _ => ⟨h, rfl⟩

private theorem EffectsAgree.bind {α β γ δ : Type} {R : α → β → Prop}
    {Q : γ → δ → Prop} {a : Model.Node.NodeEffect α} {b : Model.Node.NodeEffect β}
    {f : α → Model.Node.NodeEffect γ} {g : β → Model.Node.NodeEffect δ}
    (h : EffectsAgree R a b) (k : ∀ x y, R x y → EffectsAgree Q (f x) (g y))
    : EffectsAgree Q (a >>= f) (b >>= g) := by
  intro outputs
  have ho := h outputs
  simp only [StateT.run_bind]
  cases ea : a.run outputs with
  | none =>
      cases eb : b.run outputs
      · trivial
      · simp [ea, eb] at ho
  | some xa =>
      cases eb : b.run outputs with
      | none => simp [ea, eb] at ho
      | some xb =>
          obtain ⟨x, e⟩ := xa
          obtain ⟨y, e'⟩ := xb
          simp only [ea, eb] at ho
          obtain ⟨same, rfl⟩ := ho
          exact (k x y same) e

private theorem EffectsAgree.same {α : Type} (m : Model.Node.NodeEffect α)
    : EffectsAgree Eq m m := by
  intro outputs
  cases m.run outputs with
  | none => trivial
  | some a => cases a; exact ⟨rfl, rfl⟩

private theorem EffectsAgree.restrict {n : Nat} {a b : Model.Node.NodeEffect NodeState}
    (h : EffectsAgree (NodeStateEqOn n) a b)
    : restrictOutcome n (a.run {}) = restrictOutcome n (b.run {}) := by
  have ho := h {}
  cases ea : a.run {} with
  | none =>
      cases eb : b.run {}
      · rfl
      · simp [ea, eb] at ho
  | some va =>
      cases eb : b.run {} with
      | none => simp [ea, eb] at ho
      | some vb =>
          obtain ⟨x, ox⟩ := va
          obtain ⟨y, oy⟩ := vb
          simp only [ea, eb] at ho
          obtain ⟨rel, rfl⟩ := ho
          simp only [restrictOutcome, Option.map_some, Option.some.injEq, Prod.mk.injEq, and_true]
          exact (nodeStateEqOn_iff_restrict n x y).mp rel

private def withPeerMaps (a : NodeState) (sent matched : Nat → Nat) : NodeState :=
  { a with sentIndex := sent, matchIndex := matched }

private theorem NodeStateEqOn.applyPeerIndependent {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (f : NodeState → NodeState)
    (nonpeer
      : f (withPeerMaps a b.sentIndex b.matchIndex)
        = withPeerMaps (f a) (f b).sentIndex (f b).matchIndex)
    (sent : (f a).sentIndex = a.sentIndex) (sent' : (f b).sentIndex = b.sentIndex)
    (matched : (f a).matchIndex = a.matchIndex)
    (matched' : (f b).matchIndex = b.matchIndex)
    : NodeStateEqOn n (f a) (f b) := by
  refine ⟨?_, ?_⟩
  · have patched : withPeerMaps a b.sentIndex b.matchIndex = b := h.nonPeerFields
    rw [patched] at nonpeer
    exact nonpeer.symm
  · intro p hp
    rw [sent, sent', matched, matched']
    exact h.peers p hp

private theorem NodeStateEqOn.nonPeer_congr {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) {α : Type} (f : NodeState → α)
    (hf : f (withPeerMaps a b.sentIndex b.matchIndex) = f a)
    : f a = f b :=
  hf.symm.trans (congrArg f h.nonPeerFields)

private theorem NodeStateEqOn.nonPeer_prop {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (p : NodeState → Prop)
    (hp : p (withPeerMaps a b.sentIndex b.matchIndex) = p a)
    : p a ↔ p b :=
  Iff.of_eq (hp.symm.trans (congrArg p h.nonPeerFields))

private theorem EffectsAgree.guardThen {α β : Type} {R : α → β → Prop}
    {p q : Prop} [Decidable p] [Decidable q]
    {a : Model.Node.NodeEffect α} {b : Model.Node.NodeEffect β}
    (same : p ↔ q) (h : p → EffectsAgree R a b)
    : EffectsAgree R ((guard p : Model.Node.NodeEffect Unit) >>= fun _ => a)
        ((guard q : Model.Node.NodeEffect Unit) >>= fun _ => b) := by
  intro outputs
  simp only [StateT.run_bind, guard]
  by_cases hp : p
  · have hq := same.mp hp
    rw [ite_eq_left hp, ite_eq_left hq]
    exact h hp outputs
  · have hq := fun h => hp (same.mpr h)
    rw [ite_eq_right hp, ite_eq_right hq]
    trivial

private theorem update_eqOn {n i value : Nat} {a b : Nat → Nat}
    (h : ∀ p < n, a p = b p) (p : Nat) (hp : p < n)
    : CCF.Function.update a i value p = CCF.Function.update b i value p := by
  unfold CCF.Function.update
  split
  · rfl
  · exact h p hp

private theorem concrete_sendEntries_frame {n : Nat} {a b : NodeState}
    (eq : NodeStateEqOn n a b) (caps : Model.Node.Caps) (self dest endIndex : Nat)
    (hd : dest < n) (R : NodeState → NodeState → Prop)
    (post : ∀ x y, NodeStateEqOn n x y → x.log = a.log → R x y)
    : EffectsAgree R (Model.Node.sendEntries caps self a dest endIndex)
        (Model.Node.sendEntries caps self b dest endIndex) := by
  let allowed (state : NodeState) (previous : Nat) :=
    state.role = .primary ∧ dest ∈ Model.Node.eligiblePeers state self ∧ previous ≤ endIndex ∧
      endIndex ≤ state.log.length ∧
      ((Model.Node.messageEntries state.log previous endIndex).all
        (fun entry => entry.term == Model.Node.termAt state.log endIndex)) = true ∧
      (¬state.isRetiredCommitted self ∨ previous < endIndex)
  let sentState (state : NodeState) : NodeState :=
    { state with sentIndex := CCF.Function.update state.sentIndex dest endIndex }
  have prev := (eq.peers dest hd).1
  have allowedEq : allowed a (a.sentIndex dest) ↔ allowed b (b.sentIndex dest) := by
    rw [prev]
    exact eq.nonPeer_prop (fun state => allowed state (b.sentIndex dest)) rfl
  have next : NodeStateEqOn n (sentState a) (sentState b) := by
    refine ⟨?_, fun p hp => ⟨?_, (eq.peers p hp).2⟩⟩
    · have h := congrArg sentState eq.nonPeerFields
      exact h
    · exact update_eqOn (fun p hp => (eq.peers p hp).1) p hp
  have sent := eq.makeAppendEntriesRequest dest endIndex hd
  change EffectsAgree R (do
    guard (allowed a (a.sentIndex dest))
    caps.send (.appendEntriesRequest (Model.Node.makeAppendEntriesRequest a dest endIndex)) dest
    return sentState a) (do
    guard (allowed b (b.sentIndex dest))
    caps.send (.appendEntriesRequest (Model.Node.makeAppendEntriesRequest b dest endIndex)) dest
    return sentState b)
  apply EffectsAgree.guardThen allowedEq
  intro _
  rw [sent]
  exact (EffectsAgree.same _).bind (fun _ _ _ => EffectsAgree.pure (post _ _ next rfl))

theorem concrete_sendEntries_congr {n : Nat} {a b : NodeState} (eq : NodeStateEqOn n a b)
    (caps : Model.Node.Caps) (self dest endIndex : Nat) (hd : dest < n)
    : EffectsAgree (NodeStateEqOn n) (Model.Node.sendEntries caps self a dest endIndex)
        (Model.Node.sendEntries caps self b dest endIndex) :=
  concrete_sendEntries_frame eq caps self dest endIndex hd _ (fun _ _ he _ => he)

theorem NodeStateEqOn.log_eq {n : Nat} {a b : NodeState} (h : NodeStateEqOn n a b)
    : a.log = b.log :=
  h.nonPeer_congr (·.log) rfl

theorem NodeStateEqOn.role_eq {n : Nat} {a b : NodeState} (h : NodeStateEqOn n a b)
    : a.role = b.role :=
  h.nonPeer_congr (·.role) rfl

theorem NodeStateEqOn.term_eq {n : Nat} {a b : NodeState} (h : NodeStateEqOn n a b)
    : a.currentTerm = b.currentTerm :=
  h.nonPeer_congr (·.currentTerm) rfl

theorem NodeStateEqOn.commit_eq {n : Nat} {a b : NodeState} (h : NodeStateEqOn n a b)
    : a.commitIndex = b.commitIndex :=
  h.nonPeer_congr (·.commitIndex) rfl

theorem NodeStateEqOn.concreteObserveTerm {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (msg : Message)
    : NodeStateEqOn n (Model.Node.observeTerm a msg) (Model.Node.observeTerm b msg) := by
  have aware {x : Nat} (h : NodeStateEqOn n a b) :
      NodeStateEqOn n (Model.Node.becomeAwareOfNewTerm a x) (Model.Node.becomeAwareOfNewTerm b x) :=
    h.applyPeerIndependent (Model.Node.becomeAwareOfNewTerm · x) rfl rfl rfl rfl rfl
  have updated (x : Nat) : NodeStateEqOn n (Model.Node.updateTerm a x) (Model.Node.updateTerm b x) := by
    unfold Model.Node.updateTerm
    rw [h.term_eq]
    split
    · exact aware h
    · exact h
  cases msg <;> try exact updated _
  · simp only [Model.Node.observeTerm]
    rw [h.role_eq]
    split
    · exact updated _
    · exact h
  · exact h

theorem concrete_nominateSuccessor_congr {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (within : LogWithin n a.log)
    (caps : Model.Node.Caps) (self : Nat) (excluded : CCF.Finset Nat)
    : EffectsAgree (NodeStateEqOn n) (Model.Node.nominateSuccessor caps a self excluded)
        (Model.Node.nominateSuccessor caps b self excluded) := by
  have hr : a.role = .primary ↔ b.role = .primary := by rw [h.role_eq]
  unfold Model.Node.nominateSuccessor
  apply EffectsAgree.guardThen hr
  intro _
  rw [h.findSuccessor within self excluded]
  cases Model.Node.findSuccessor b self excluded with
  | none => exact (EffectsAgree.same (pure ())).bind (fun _ _ _ => EffectsAgree.pure h)
  | some peer =>
      rw [h.term_eq]
      exact (EffectsAgree.same _).bind (fun _ _ _ => EffectsAgree.pure h)

theorem NodeStateEqOn.concreteRecordCommit {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (self ci : Nat)
    : NodeStateEqOn n (a.recordCommit self ci) (b.recordCommit self ci) := by
  let f (s : NodeState) := s.recordCommit self ci
  have commute (s : NodeState) (sent matched : Nat → Nat) :
      f (withPeerMaps s sent matched) = withPeerMaps (f s) sent matched := by
    let update (st : NodeState) :=
      { st with commitIndex := ci, retiredCommittedIndex :=
        st.retiredCommittedIndex.orElse (fun _ =>
          Model.Node.firstLogIndexAfter (st.log.take ci) 0
            (fun content => decide (self ∈ content.metadata.retirementConfirmations))) }
    let clear (st : NodeState) :=
      (!st.retiredCommittedIndex.isSome) = true ∧ (update st).isRetiredCommitted self
    let finish (st : NodeState) :=
      if clear st then { update st with role := .none, primaryKnown := false } else update st
    have same : clear (withPeerMaps s sent matched) = clear s := rfl
    change finish (withPeerMaps s sent matched) = withPeerMaps (finish s) sent matched
    unfold finish
    by_cases hc : clear s
    · rw [ite_eq_left (same.symm ▸ hc), ite_eq_left hc]
      rfl
    · rw [ite_eq_right (same.symm ▸ hc), ite_eq_right hc]
      rfl
  have sent (s : NodeState) : (f s).sentIndex = s.sentIndex := by
    unfold f Model.Node.NodeState.recordCommit
    dsimp only
    split <;> rfl
  have matched (s : NodeState) : (f s).matchIndex = s.matchIndex := by
    unfold f Model.Node.NodeState.recordCommit
    dsimp only
    split <;> rfl
  apply h.applyPeerIndependent f _ (sent a) (sent b) (matched a) (matched b)
  rw [commute, sent, matched]

private theorem concrete_advanceCommit_frame {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (within : LogWithin n a.log) (caps : Model.Node.Caps)
    (self : Nat) (relation : NodeState → NodeState → Prop) (start : relation a b)
    (commit : ∀ ci, relation (a.recordCommit self ci) (b.recordCommit self ci))
    : EffectsAgree relation (Model.Node.advanceCommit caps a self)
        (Model.Node.advanceCommit caps b self) := by
  let ci := Model.Node.highestCommittableIndex a self
  have hi : Model.Node.highestCommittableIndex b self = ci :=
    (h.highestCommittableIndex within self).symm
  have hci : b.commitIndex = a.commitIndex := h.commit_eq.symm
  have hrole : b.role = a.role := h.role_eq.symm
  have hn := h.concreteRecordCommit self ci
  have hr := hn.nonPeer_prop (fun st => st.isRetiredCommitted self) rfl
  have logs := hn.log_eq
  have rci := hn.nonPeer_congr (·.retiredCommittedIndex) rfl
  unfold Model.Node.advanceCommit
  simp only [hi, hci, hrole]
  by_cases advanced : ci ≤ a.commitIndex
  · simp only [ci] at advanced
    rw [ite_eq_left advanced, ite_eq_left advanced]
    exact EffectsAgree.pure start
  · simp only [ci] at advanced
    rw [ite_eq_right advanced, ite_eq_right advanced]
    by_cases retired : (a.recordCommit self ci).isRetiredCommitted self
    · have also := hr.mp retired
      rw [ite_eq_left retired, ite_eq_left also]
      by_cases primary : a.role = .primary
      · rw [ite_eq_left primary, ite_eq_left primary]
        have same :
            Model.Node.retiredCommittedNodes ((a.recordCommit self ci).log.take
              ((a.recordCommit self ci).retiredCommittedIndex.getD ci)) =
            Model.Node.retiredCommittedNodes ((b.recordCommit self ci).log.take
              ((b.recordCommit self ci).retiredCommittedIndex.getD ci)) := by rw [logs, rci]
        rw [same]
        exact (concrete_nominateSuccessor_congr h within caps self _).bind
          (fun _ _ _ => EffectsAgree.pure (commit ci))
      · rw [ite_eq_right primary, ite_eq_right primary]
        exact EffectsAgree.pure (commit ci)
    · have neither := fun hx => retired (hr.mpr hx)
      rw [ite_eq_right retired, ite_eq_right neither]
      exact EffectsAgree.pure (commit ci)

theorem concrete_advanceCommit_congr {n : Nat} {a b : NodeState} (h : NodeStateEqOn n a b)
    (within : LogWithin n a.log) (caps : Model.Node.Caps) (self : Nat)
    : EffectsAgree (NodeStateEqOn n) (Model.Node.advanceCommit caps a self)
        (Model.Node.advanceCommit caps b self) :=
  concrete_advanceCommit_frame h within caps self _ h (h.concreteRecordCommit self)

private theorem recordCommit_log (s : NodeState) (self ci : Nat)
    : (s.recordCommit self ci).log = s.log := by
  unfold Model.Node.NodeState.recordCommit
  dsimp only
  split <;> rfl

theorem NodeStateEqOn.concretePrimaryState {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b)
    : Model.Node.primaryState a = Model.Node.primaryState b := by
  exact h.nonPeer_congr Model.Node.primaryState rfl

private theorem concrete_primaryLogWithin {n : Nat} {s : NodeState}
    (h : LogWithin n s.log)
    : LogWithin n (Model.Node.primaryState s).log := by
  unfold Model.Node.primaryState
  split
  · intro e he
    exact h e (List.mem_of_mem_take he)
  · exact h

private def heartbeatPeers (caps : Model.Node.Caps) (st : NodeState) (peers : List Nat)
    : Model.Node.NodeEffect PUnit :=
  forIn peers PUnit.unit
    fun peer _ => do
      caps.send
        (.appendEntriesRequest
          (Model.Node.makeAppendEntriesRequest st peer st.log.length))
        peer
      return .yield ()

private theorem heartbeatPeers_congr {n : Nat} {a b : NodeState} (h : NodeStateEqOn n a b)
    (caps : Model.Node.Caps) (peers : List Nat) (within : ∀ p ∈ peers, p < n)
    : heartbeatPeers caps a peers = heartbeatPeers caps b peers := by
  unfold heartbeatPeers
  have size := congrArg List.length h.log_eq
  rw [size]
  induction peers with
  | nil => rfl
  | cons hd tail ih =>
      rw [List.forIn_cons, List.forIn_cons,
        h.makeAppendEntriesRequest hd b.log.length (within hd List.mem_cons_self)]
      congr 1
      funext x
      cases x with
      | done x => rfl
      | yield x =>
          cases x
          exact ih (fun p hp => within p (List.mem_cons_of_mem _ hp))

theorem concrete_becomePrimary_congr {n : Nat} {a b : NodeState} (h : NodeStateEqOn n a b)
    (within : LogWithin n a.log) (caps : Model.Node.Caps) (self : Nat)
    : EffectsAgree (NodeStateEqOn n) (Model.Node.becomePrimary caps self a)
        (Model.Node.becomePrimary caps self b) := by
  let pa := Model.Node.primaryState a
  let pb := Model.Node.primaryState b
  have shape := h.concretePrimaryState
  have start : NodeStateEqOn n pa pb := by
    change pa = pb at shape
    rw [shape]
    exact NodeStateEqOn.refl n pb
  have logs : LogWithin n pa.log := concrete_primaryLogWithin within
  have commit := concrete_advanceCommit_frame start logs caps self
    (fun x y => NodeStateEqOn n x y ∧ LogWithin n x.log) ⟨start,logs⟩
    (fun ci => ⟨start.concreteRecordCommit self ci, (recordCommit_log pa self ci).symm ▸ logs⟩)
  change EffectsAgree (NodeStateEqOn n) (do
    let st ← Model.Node.advanceCommit caps pa self
    heartbeatPeers caps st (Model.Node.eligiblePeers st self).sort
    return st) (do
    let st ← Model.Node.advanceCommit caps pb self
    heartbeatPeers caps st (Model.Node.eligiblePeers st self).sort
    return st)
  apply commit.bind
  rintro x y ⟨eq, hx⟩
  have peers := eq.nonPeer_congr (fun st => Model.Node.eligiblePeers st self) rfl
  have size (i : Nat) (hi : i ∈ (Model.Node.eligiblePeers x self).sort) : i < n :=
    concrete_eligiblePeers_within hx i (CCF.Finset.mem_sort.mp hi)
  rw [heartbeatPeers_congr eq caps _ size, peers]
  exact (EffectsAgree.same _).bind (fun _ _ _ => EffectsAgree.pure eq)

theorem concrete_electIfQuorum_congr {n : Nat} {a b : NodeState} (h : NodeStateEqOn n a b)
    (within : LogWithin n a.log) (caps : Model.Node.Caps) (self : Nat)
    : EffectsAgree (NodeStateEqOn n) (Model.Node.electIfQuorum caps self a)
        (Model.Node.electIfQuorum caps self b) := by
  let allowed (st : NodeState) := st.role = .candidate ∧
    Model.Node.hasQuorum st.activeConfigurations st.votesGranted ∧ ¬st.isRetiredCommitted self
  have same := h.nonPeer_prop allowed rfl
  change EffectsAgree (NodeStateEqOn n)
    (if allowed a then Model.Node.becomePrimary caps self a else pure a)
    (if allowed b then Model.Node.becomePrimary caps self b else pure b)
  by_cases ha : allowed a
  · rw [ite_eq_left ha, ite_eq_left (same.mp ha)]
    exact concrete_becomePrimary_congr h within caps self
  · rw [ite_eq_right ha, ite_eq_right (fun hb => ha (same.mpr hb))]
    exact EffectsAgree.pure h

theorem concrete_becomeCandidate_congr {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (within : LogWithin n a.log) (caps : Model.Node.Caps)
    (self : Nat)
    : EffectsAgree (NodeStateEqOn n) (Model.Node.becomeCandidate caps a self)
        (Model.Node.becomeCandidate caps b self) := by
  let candidate (s : NodeState) : NodeState :=
    {
      s with
      role := .candidate
      currentTerm := s.currentTerm + 1
      votedFor := some self
      primaryKnown := false
      votesGranted := {self}
      preVotesGranted := ∅
    }
  let send (s : NodeState) := Model.Node.broadcastToOthers caps self s
    (.requestVoteRequest (Model.Node.makeRequestVoteRequest s))
  have candidateEq := h.applyPeerIndependent candidate rfl rfl rfl rfl rfl
  have sends := candidateEq.nonPeer_congr send rfl
  change EffectsAgree (NodeStateEqOn n) (do
    let st ← Model.Node.electIfQuorum caps self (candidate a)
    send (candidate a)
    return st) (do
    let st ← Model.Node.electIfQuorum caps self (candidate b)
    send (candidate b)
    return st)
  apply (concrete_electIfQuorum_congr candidateEq within caps self).bind
  intro x y he
  rw [sends]
  exact (EffectsAgree.same _).bind (fun _ _ _ => EffectsAgree.pure he)

theorem concrete_becomePreVoteCandidate_congr {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (within : LogWithin n a.log) (caps : Model.Node.Caps)
    (self : Nat)
    : EffectsAgree (NodeStateEqOn n) (Model.Node.becomePreVoteCandidate caps a self)
        (Model.Node.becomePreVoteCandidate caps b self) := by
  let candidate (s : NodeState) : NodeState :=
    { s with role := .preVoteCandidate, primaryKnown := false, preVotesGranted := {self} }
  let quorum (s : NodeState) := Model.Node.hasQuorum s.activeConfigurations s.preVotesGranted
  let send (s : NodeState) := Model.Node.broadcastToOthers caps self s
    (.requestPreVoteRequest (Model.Node.makeRequestVoteRequest s))
  have eq := h.applyPeerIndependent candidate rfl rfl rfl rfl rfl
  have same := eq.nonPeer_prop quorum rfl
  have sends := eq.nonPeer_congr send rfl
  change EffectsAgree (NodeStateEqOn n)
    (if quorum (candidate a) then Model.Node.becomeCandidate caps (candidate a) self
      else send (candidate a) >>= fun _ => pure (candidate a))
    (if quorum (candidate b) then Model.Node.becomeCandidate caps (candidate b) self
      else send (candidate b) >>= fun _ => pure (candidate b))
  by_cases ha : quorum (candidate a)
  · rw [ite_eq_left ha, ite_eq_left (same.mp ha)]
    exact concrete_becomeCandidate_congr eq within caps self
  · rw [ite_eq_right ha, ite_eq_right (fun hb => ha (same.mpr hb)), sends]
    exact (EffectsAgree.same _).bind (fun _ _ _ => EffectsAgree.pure eq)

theorem concrete_startElection_congr {n : Nat} {a b : NodeState} (h : NodeStateEqOn n a b)
    (within : LogWithin n a.log) (caps : Model.Node.Caps) (self : Nat)
    : EffectsAgree (NodeStateEqOn n) (Model.Node.startElection caps a self)
        (Model.Node.startElection caps b self) := by
  unfold Model.Node.startElection
  apply EffectsAgree.guardThen (h.nonPeer_prop (Model.Node.canStartElection · self) rfl)
  intro _
  exact concrete_becomePreVoteCandidate_congr h within caps self

theorem concrete_checkQuorum_congr {n : Nat} {a b : NodeState} (h : NodeStateEqOn n a b)
    (self : Nat)
    : EffectsAgree (NodeStateEqOn n) (Model.Node.checkQuorum a self)
        (Model.Node.checkQuorum b self) := by
  unfold Model.Node.checkQuorum
  apply EffectsAgree.guardThen (h.nonPeer_prop
    (fun s => s.role = .primary ∧ (s.activeMembers.erase self).Nonempty) rfl)
  intro _
  exact EffectsAgree.pure (h.applyPeerIndependent
    (fun s => { s with role := .follower, primaryKnown := false }) rfl rfl rfl rfl rfl)

private def BoundedPair (n : Nat) (a b : NodeState) : Prop :=
  NodeStateEqOn n a b ∧ LogWithin n a.log

private theorem EffectsAgree.foldlM {α β : Type} {R : α → α → Prop}
    (f g : α → β → Model.Node.NodeEffect α) (xs : List β)
    (step : ∀ x y item, item ∈ xs → R x y → EffectsAgree R (f x item) (g y item))
    {a b : α} (eq : R a b)
    : EffectsAgree R (xs.foldlM f a) (xs.foldlM g b) := by
  induction xs generalizing a b with
  | nil => exact EffectsAgree.pure eq
  | cons item rest ih =>
      simp only [List.foldlM_cons]
      exact (step a b item List.mem_cons_self eq).bind
        (fun x y h => ih (fun x y z hz => step x y z (List.mem_cons_of_mem _ hz)) h)

private def appendConfig (caps : Model.Node.Caps) (self : Nat) (a : NodeState)
    (nodes : Option (CCF.Finset Nat))
    : Model.Node.NodeEffect NodeState :=
  match nodes with
  | none => pure a
  | some ns => do
      guard
        (ns.Nonempty
          ∧ ¬ ns
              = Model.Node.latestConfigurationMembers
                  (Model.Node.configurationHistory a.log)
          ∧ CCF.Finset.Disjoint ns (Model.Node.removedNodes a.log))
      let added := (ns \ Model.Node.eligiblePeers a self).erase self
      let st :=
        { a with sentIndex := fun p => if p ∈ added then a.log.length else a.sentIndex p }
      heartbeatPeers caps st added.sort
      pure st

private theorem appendConfig_congr {n : Nat} {a b : NodeState} (eq : NodeStateEqOn n a b)
    (caps : Model.Node.Caps) (self : Nat) (nodes : Option (CCF.Finset Nat))
    (within : ∀ p ∈ nodes.getD ∅, p < n)
    : EffectsAgree (fun x y => NodeStateEqOn n x y ∧ x.log = a.log)
        (appendConfig caps self a nodes) (appendConfig caps self b nodes) := by
  unfold appendConfig
  cases nodes with
  | none => exact EffectsAgree.pure ⟨eq,rfl⟩
  | some ns =>
      let added := (ns \ Model.Node.eligiblePeers a self).erase self
      let next (st : NodeState) : NodeState :=
        { st with sentIndex := fun p => if p ∈ added then st.log.length else st.sentIndex p }
      have peersEq : Model.Node.eligiblePeers b self = Model.Node.eligiblePeers a self :=
        (eq.nonPeer_congr (fun st => Model.Node.eligiblePeers st self) rfl).symm
      simp only [peersEq]
      have guards :
          (ns.Nonempty ∧ ¬ ns = Model.Node.latestConfigurationMembers (Model.Node.configurationHistory a.log) ∧
            CCF.Finset.Disjoint ns (Model.Node.removedNodes a.log)) ↔
          (ns.Nonempty ∧ ¬ ns = Model.Node.latestConfigurationMembers (Model.Node.configurationHistory b.log) ∧
            CCF.Finset.Disjoint ns (Model.Node.removedNodes b.log)) := by rw [eq.log_eq]
      apply EffectsAgree.guardThen guards
      intro _
      have nextEq : NodeStateEqOn n (next a) (next b) := by
        refine ⟨?_, fun p hp => ⟨?_, (eq.peers p hp).2⟩⟩
        · change withPeerMaps (next a) (next b).sentIndex (next b).matchIndex = next b
          rw [← congrArg next eq.nonPeerFields]
          rfl
        · change (if p ∈ added then a.log.length else a.sentIndex p) =
            (if p ∈ added then b.log.length else b.sentIndex p)
          rw [eq.log_eq, (eq.peers p hp).1]
      have peerWithin (p : Nat) (hp : p ∈ added.sort) : p < n :=
        within p ((CCF.Finset.mem_sdiff.mp (CCF.Finset.mem_erase.mp (CCF.Finset.mem_sort.mp hp)).2).1)
      have send := heartbeatPeers_congr nextEq caps added.sort peerWithin
      change EffectsAgree _ (heartbeatPeers caps (next a) added.sort >>= fun _ => pure (next a))
        (heartbeatPeers caps (next b) added.sort >>= fun _ => pure (next b))
      rw [send]
      exact (EffectsAgree.same _).bind (fun _ _ _ => EffectsAgree.pure ⟨nextEq,rfl⟩)

private def appendGuards (st : NodeState) (content : Model.Node.EntryContent)
    : Model.Node.NodeEffect Unit := do
  if content.isSignature then guard (st.log ≠ [])
  if content.metadata.retirementConfirmations.Nonempty then
    guard
      (content.metadata.retirementConfirmations
        ⊆ st.retirementCompletedNodes \ Model.Node.retiredCommittedNodes st.log)

private theorem appendEntry_eq (caps : Model.Node.Caps) (self : Nat) (st : NodeState)
    (content : Model.Node.EntryContent)
    : Model.Node.appendEntry caps self st content
      = (do
          appendGuards st content
          let next ← appendConfig caps self st content.metadata.configuration
          return { next with log := next.log ++ [⟨next.currentTerm,content⟩] }) := by
  unfold Model.Node.appendEntry appendGuards appendConfig heartbeatPeers
  by_cases sig : content.isSignature = true <;>
    by_cases rc : content.metadata.retirementConfirmations.Nonempty <;>
    cases hp : content.metadata.configuration <;>
    simp [sig, rc, hp, bind_assoc]

private theorem concrete_appendEntry_within {n : Nat} {a b : NodeState}
    (rel : BoundedPair n a b) (caps : Model.Node.Caps) (self : Nat)
    (content : Model.Node.EntryContent) (within : EntryWithin n ⟨0,content⟩)
    : EffectsAgree (BoundedPair n) (Model.Node.appendEntry caps self a content)
        (Model.Node.appendEntry caps self b content) := by
  have same := rel.1.nonPeer_congr (appendGuards · content) rfl
  have cfg := appendConfig_congr rel.1 caps self content.metadata.configuration within.1
  rw [appendEntry_eq, appendEntry_eq, same]
  have last : ∀ x y, NodeStateEqOn n x y ∧ x.log = a.log →
      BoundedPair n { x with log := x.log ++ [⟨x.currentTerm,content⟩] }
        { y with log := y.log ++ [⟨y.currentTerm,content⟩] } := by
    rintro x y ⟨eq, logs⟩
    refine ⟨eq.applyPeerIndependent
      (fun st => { st with log := st.log ++ [⟨st.currentTerm,content⟩] }) rfl rfl rfl rfl rfl, ?_⟩
    intro e he
    rw [List.mem_append, List.mem_singleton] at he
    rcases he with he | rfl
    · exact rel.2 e (logs ▸ he)
    · exact within
  have runCfg := cfg.bind (fun x y h => EffectsAgree.pure (last x y h))
  exact (EffectsAgree.same _).bind (fun _ _ _ => runCfg)

theorem concrete_appendBatch_congr {n : Nat} {a b : NodeState} (eq : NodeStateEqOn n a b)
    (logs : LogWithin n a.log) (caps : Model.Node.Caps) (self : Nat)
    (entries : List Model.Node.AppendEntryInput)
    (within : InputWithin n (.append entries))
    : EffectsAgree (NodeStateEqOn n) (Model.Node.appendBatch caps self a entries)
        (Model.Node.appendBatch caps self b entries) := by
  let allowed (st : NodeState) := st.role = .primary ∧ ¬st.isRetiredCommitted self ∧ entries ≠ []
  unfold Model.Node.appendBatch
  apply EffectsAgree.guardThen (eq.nonPeer_prop allowed rfl)
  intro _
  let batch (st : NodeState) (entry : Model.Node.AppendEntryInput) : Model.Node.NodeEffect NodeState := do
    let updated ← Model.Node.appendEntry caps self st entry.content
    entry.flushes.foldlM (fun st (dst, endIndex) => Model.Node.sendEntries caps self st dst endIndex) updated
  have step (x y : NodeState) (item : Model.Node.AppendEntryInput) (hi : item ∈ entries)
      (rel : BoundedPair n x y) : EffectsAgree (BoundedPair n) (batch x item) (batch y item) := by
    unfold batch
    obtain ⟨entryWithin, flushWithin⟩ := within item hi
    apply (concrete_appendEntry_within rel caps self item.content entryWithin).bind
    intro x' y' eq'
    apply EffectsAgree.foldlM _ _ item.flushes _ eq'
    rintro u v ⟨dst, endIndex⟩ hm ⟨h, logs⟩
    exact concrete_sendEntries_frame h caps self dst endIndex (flushWithin _ hm) _
      (fun p q related logSame => ⟨related, logSame.symm ▸ logs⟩)
  have batches := EffectsAgree.foldlM batch batch entries step (show BoundedPair n a b from ⟨eq,logs⟩)
  exact batches.bind (fun x y h => concrete_advanceCommit_congr h.1 h.2 caps self)

private theorem EffectsAgree.ite {α β : Type} {R : α → β → Prop}
    {p q : Prop} [Decidable p] [Decidable q]
    {a c : Model.Node.NodeEffect α} {b d : Model.Node.NodeEffect β}
    (same : p ↔ q) (yes : p → EffectsAgree R a b) (no : ¬p → EffectsAgree R c d)
    : EffectsAgree R (if p then a else c) (if q then b else d) := by
  by_cases hp : p
  · rw [ite_eq_left hp, ite_eq_left (same.mp hp)]
    exact yes hp
  · rw [ite_eq_right hp, ite_eq_right (fun h => hp (same.mpr h))]
    exact no hp

theorem concrete_handleRequestVoteRequest_congr {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (caps : Model.Node.Caps) (source : Nat)
    (request : RequestVoteRequest)
    : EffectsAgree (NodeStateEqOn n)
        (Model.Node.handleRequestVoteRequest caps a source request)
        (Model.Node.handleRequestVoteRequest caps b source request) := by
  let grant (st : NodeState) := decide (request.term = st.currentTerm ∧
      Model.Node.voteLogUpToDate st request ∧ !st.primaryKnown ∧
      (st.votedFor = none ∨ st.votedFor = some source))
  let update (st : NodeState) := if grant st then { st with votedFor := some source } else st
  let reply (st : NodeState) := caps.send (.requestVoteResponse ⟨st.currentTerm,grant st⟩) source
  have same := h.nonPeer_congr reply rfl
  have next : NodeStateEqOn n (update a) (update b) := by
    have ge := h.nonPeer_congr grant rfl
    unfold update
    rw [ge]
    split
    · exact h.applyPeerIndependent (fun st => { st with votedFor := some source }) rfl rfl rfl rfl rfl
    · exact h
  change EffectsAgree (NodeStateEqOn n) (reply a >>= fun _ => pure (update a))
    (reply b >>= fun _ => pure (update b))
  rw [same]
  exact (EffectsAgree.same _).bind (fun _ _ _ => EffectsAgree.pure next)

theorem concrete_handleRequestPreVoteRequest_congr {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (caps : Model.Node.Caps) (source : Nat)
    (request : RequestVoteRequest)
    : EffectsAgree (NodeStateEqOn n)
        (Model.Node.handleRequestPreVoteRequest caps a source request)
        (Model.Node.handleRequestPreVoteRequest caps b source request) := by
  let reply (st : NodeState) := caps.send
    (.requestPreVoteResponse ⟨st.currentTerm, decide (request.term = st.currentTerm ∧
      Model.Node.voteLogUpToDate st request)⟩) source
  have same := h.nonPeer_congr reply rfl
  change EffectsAgree (NodeStateEqOn n) (reply a >>= fun _ => pure a)
    (reply b >>= fun _ => pure b)
  rw [same]
  exact (EffectsAgree.same _).bind (fun _ _ _ => EffectsAgree.pure h)

theorem concrete_handleRequestVoteResponse_congr {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (within : LogWithin n a.log) (caps : Model.Node.Caps)
    (self source : Nat) (response : RequestVoteResponse)
    : EffectsAgree (NodeStateEqOn n)
        (Model.Node.handleRequestVoteResponse caps self a source response)
        (Model.Node.handleRequestVoteResponse caps self b source response) := by
  unfold Model.Node.handleRequestVoteResponse
  apply EffectsAgree.ite (h.nonPeer_prop
    (fun s => s.role = .candidate ∧ response.term = s.currentTerm ∧ response.voteGranted) rfl)
  · intro _
    exact concrete_electIfQuorum_congr
      (h.applyPeerIndependent (fun st => { st with votesGranted := insert source st.votesGranted })
        rfl rfl rfl rfl rfl) within caps self
  · intro _
    exact EffectsAgree.pure h

theorem concrete_handleRequestPreVoteResponse_congr {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (within : LogWithin n a.log) (caps : Model.Node.Caps)
    (self source : Nat) (response : RequestVoteResponse)
    : EffectsAgree (NodeStateEqOn n)
        (Model.Node.handleRequestPreVoteResponse caps self a source response)
        (Model.Node.handleRequestPreVoteResponse caps self b source response) := by
  unfold Model.Node.handleRequestPreVoteResponse
  apply EffectsAgree.ite (h.nonPeer_prop
    (fun s => s.role = .preVoteCandidate ∧ response.term = s.currentTerm ∧ response.voteGranted) rfl)
  · intro _
    let update (st : NodeState) := { st with preVotesGranted := insert source st.preVotesGranted }
    have he := h.applyPeerIndependent update rfl rfl rfl rfl rfl
    dsimp only
    apply EffectsAgree.ite (he.nonPeer_prop
      (fun st => Model.Node.hasQuorum st.activeConfigurations st.preVotesGranted) rfl)
    · intro _
      exact concrete_becomeCandidate_congr he within caps self
    · intro _
      exact EffectsAgree.pure he
  · intro _
    exact EffectsAgree.pure h

theorem concrete_handleProposeRequestVoteRequest_congr {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (within : LogWithin n a.log) (caps : Model.Node.Caps)
    (self term : Nat)
    : EffectsAgree (NodeStateEqOn n)
        (Model.Node.handleProposeRequestVoteRequest caps a self term)
        (Model.Node.handleProposeRequestVoteRequest caps b self term) := by
  unfold Model.Node.handleProposeRequestVoteRequest
  apply EffectsAgree.ite (h.nonPeer_prop
    (fun st => term = st.currentTerm ∧ Model.Node.canStartElection st self) rfl)
  · intro _
    exact concrete_becomeCandidate_congr h within caps self
  · intro _
    exact EffectsAgree.pure h

theorem concrete_handleAppendEntriesResponse_congr {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (within : LogWithin n a.log) (caps : Model.Node.Caps)
    (self src : Nat) (hs : src < n) (response : Model.Node.AppendEntriesResponse)
    : EffectsAgree (NodeStateEqOn n)
        (Model.Node.handleAppendEntriesResponse caps self a src response)
        (Model.Node.handleAppendEntriesResponse caps self b src response) := by
  have role := h.nonPeer_prop (fun st => st.role != .primary) rfl
  unfold Model.Node.handleAppendEntriesResponse
  apply EffectsAgree.ite role
  · intro _
    exact EffectsAgree.pure h
  · intro _
    by_cases ok : response.success = true
    · rw [ite_eq_left ok, ite_eq_left ok]
      apply EffectsAgree.ite (h.nonPeer_prop (fun st => response.term = st.currentTerm) rfl)
      · intro _
        let value := max (a.matchIndex src) response.lastLogIndex
        let update (st : NodeState) :=
          { st with matchIndex := CCF.Function.update st.matchIndex src value }
        have same : max (b.matchIndex src) response.lastLogIndex = value := by
          unfold value
          rw [(h.peers src hs).2]
        rw [same]
        have eq : NodeStateEqOn n (update a) (update b) :=
          ⟨congrArg update h.nonPeerFields,
            fun p hp => ⟨(h.peers p hp).1, update_eqOn (fun p hp => (h.peers p hp).2) p hp⟩⟩
        exact concrete_advanceCommit_congr eq within caps self
      · intro _
        exact EffectsAgree.pure h
    · rw [ite_eq_right ok, ite_eq_right ok]
      let retry := Model.Node.findHighestPossibleMatch a.log response.lastLogIndex response.term
      let value := max (min retry (a.sentIndex src)) (a.matchIndex src)
      let update (st : NodeState) :=
        { st with sentIndex := CCF.Function.update st.sentIndex src value }
      have same : max (min (Model.Node.findHighestPossibleMatch b.log response.lastLogIndex response.term)
          (b.sentIndex src)) (b.matchIndex src) = value := by
        unfold value retry
        rw [← h.log_eq, ← (h.peers src hs).1, ← (h.peers src hs).2]
      dsimp only
      rw [same]
      have eq : NodeStateEqOn n (update a) (update b) :=
        ⟨congrArg update h.nonPeerFields,
          fun p hp => ⟨update_eqOn (fun p hp => (h.peers p hp).1) p hp, (h.peers p hp).2⟩⟩
      exact EffectsAgree.pure eq

theorem NodeStateEqOn.concreteHandleAppendEntiresFromPrimary {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (self : Nat) (req : Model.Node.AppendEntriesRequest)
    : let a' := Model.Node.handleAppendEntiresFromPrimary self a req
      let b' := Model.Node.handleAppendEntiresFromPrimary self b req
      NodeStateEqOn n a'.1 b'.1 ∧ a'.2 = b'.2 := by
  let lim := min req.primaryCommit (req.prevLogIndex + req.entries.length)
  let tryCommit (s : NodeState) := s.recordCommit self
    (max s.commitIndex (Model.Node.maxCommittableIndexUpTo s.log lim))
  have try_congr {x y : NodeState} (eq : NodeStateEqOn n x y) :
      NodeStateEqOn n (tryCommit x) (tryCommit y) := by
    unfold tryCommit
    rw [eq.commit_eq, eq.log_eq]
    exact eq.concreteRecordCommit self _
  let add (st : NodeState) (entry : Entry) := { st with log := st.log ++ [entry] }
  let step (st : NodeState) (entry : Entry) :=
    if entry.content.isSignature then tryCommit (add st entry) else add st entry
  have step_congr {x y : NodeState} (eq : NodeStateEqOn n x y) (e : Entry) :
      NodeStateEqOn n (step x e) (step y e) := by
    have same := eq.applyPeerIndependent (add · e) rfl rfl rfl rfl rfl
    unfold step
    split
    · exact try_congr same
    · exact same
  have fold_congr (xs : List Entry) {x y : NodeState} (eq : NodeStateEqOn n x y) :
      NodeStateEqOn n (xs.foldl step x) (xs.foldl step y) := by
    induction xs generalizing x y with
    | nil => exact eq
    | cons e es ih => exact ih (step_congr eq e)
  let xs := req.entries.drop (a.log.length - req.prevLogIndex)
  have eq := try_congr (fold_congr xs h)
  have terms := eq.term_eq
  unfold Model.Node.handleAppendEntiresFromPrimary
  have logs : b.log.length = a.log.length := congrArg List.length h.log_eq.symm
  simp only [logs]
  refine ⟨eq, ?_⟩
  change Model.Node.AppendEntriesResponse.mk (tryCommit (xs.foldl step a)).currentTerm true _ =
    Model.Node.AppendEntriesResponse.mk (tryCommit (xs.foldl step b)).currentTerm true _
  rw [terms]

private def appendEntriesObserved (caps : Model.Node.Caps) (self source : Nat)
    (req : Model.Node.AppendEntriesRequest) (st : NodeState)
    : Model.Node.NodeEffect NodeState :=
  if req.term < st.currentTerm ∨ ¬Model.Node.appendEntryMatchesLog st req then do
    if req.term < st.currentTerm ∨ Model.Node.termAt st.log req.prevLogIndex = 0 then
      caps.send (.appendEntriesResponse ⟨st.currentTerm, false, st.log.length⟩) source
    else
      let last :=
        Model.Node.findHighestPossibleMatch st.log req.prevLogIndex req.prevLogTerm
      caps.send (.appendEntriesResponse ⟨Model.Node.termAt st.log last, false, last⟩)
        source
    return st
  else do
    let st := { st with primaryKnown := true }
    let conflict := Model.Node.firstTermConflictIndex st req
    if req.prevLogIndex < st.commitIndex ∨ (conflict.isSome ∧ !st.isNewFollower) then
      return st
    else
      let st :=
        match conflict with
        | none => st
        | some i => { st with log := st.log.take (i - 1), isNewFollower := false }
      let (st, response) := Model.Node.handleAppendEntiresFromPrimary self st req
      caps.send (.appendEntriesResponse response) source
      return st

private theorem concrete_appendEntries_observed_congr {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (caps : Model.Node.Caps) (self source : Nat)
    (req : Model.Node.AppendEntriesRequest)
    : EffectsAgree (NodeStateEqOn n) (appendEntriesObserved caps self source req a)
        (appendEntriesObserved caps self source req b) := by
  unfold appendEntriesObserved
  apply EffectsAgree.ite (h.nonPeer_prop
    (fun st => req.term < st.currentTerm ∨ ¬Model.Node.appendEntryMatchesLog st req) rfl)
  · intro _
    apply EffectsAgree.ite (h.nonPeer_prop
      (fun st => req.term < st.currentTerm ∨ Model.Node.termAt st.log req.prevLogIndex = 0) rfl)
    · intro _
      rw [h.term_eq, h.log_eq]
      exact (EffectsAgree.same _).bind (fun _ _ _ => EffectsAgree.pure h)
    · intro _
      rw [h.log_eq]
      exact (EffectsAgree.same _).bind (fun _ _ _ => EffectsAgree.pure h)
  · intro _
    let update (st : NodeState) := { st with primaryKnown := true }
    have eq := h.applyPeerIndependent update rfl rfl rfl rfl rfl
    have check := eq.nonPeer_prop (fun st => req.prevLogIndex < st.commitIndex ∨
      ((Model.Node.firstTermConflictIndex st req).isSome ∧ !st.isNewFollower)) rfl
    dsimp only
    apply EffectsAgree.ite check
    · intro _
      exact EffectsAgree.pure eq
    · intro _
      have conflict : Model.Node.firstTermConflictIndex (update a) req =
          Model.Node.firstTermConflictIndex (update b) req :=
        eq.nonPeer_congr (Model.Node.firstTermConflictIndex · req) rfl
      let cut (cond : Option Nat) (st : NodeState) :=
        match cond with
        | none => st
        | some i => { st with log := st.log.take (i-1), isNewFollower := false }
      let ca := cut (Model.Node.firstTermConflictIndex (update b) req) (update a)
      let cb := cut (Model.Node.firstTermConflictIndex (update b) req) (update b)
      have cutEq (opt : Option Nat)
          : NodeStateEqOn n (cut opt (update a)) (cut opt (update b)) := by
        cases opt with
        | none => exact eq
        | some i => exact eq.applyPeerIndependent (cut (some i)) rfl rfl rfl rfl rfl
      have relation := (cutEq (Model.Node.firstTermConflictIndex (update b) req)).concreteHandleAppendEntiresFromPrimary self req
      dsimp only at relation
      change EffectsAgree (NodeStateEqOn n)
        ((fun (st, response) => caps.send (.appendEntriesResponse response) source >>= fun _ => pure st)
          (Model.Node.handleAppendEntiresFromPrimary self
            (cut (Model.Node.firstTermConflictIndex (update a) req) (update a)) req))
        ((fun (st, response) => caps.send (.appendEntriesResponse response) source >>= fun _ => pure st)
          (Model.Node.handleAppendEntiresFromPrimary self cb req))
      rw [conflict]
      change EffectsAgree _ (caps.send (.appendEntriesResponse
        (Model.Node.handleAppendEntiresFromPrimary self ca req).2) source >>= fun _ =>
          pure (Model.Node.handleAppendEntiresFromPrimary self ca req).1)
        (caps.send (.appendEntriesResponse
        (Model.Node.handleAppendEntiresFromPrimary self cb req).2) source >>= fun _ =>
          pure (Model.Node.handleAppendEntiresFromPrimary self cb req).1)
      rw [relation.2]
      exact (EffectsAgree.same _).bind (fun _ _ _ => EffectsAgree.pure relation.1)

theorem concrete_handleAppendEntriesRequest_congr {n : Nat} {a b : NodeState}
    (h : NodeStateEqOn n a b) (caps : Model.Node.Caps) (self source : Nat)
    (req : Model.Node.AppendEntriesRequest)
    : EffectsAgree (NodeStateEqOn n)
        (Model.Node.handleAppendEntriesRequest caps self source a req)
        (Model.Node.handleAppendEntriesRequest caps self source b req) := by
  unfold Model.Node.handleAppendEntriesRequest
  let observed (st : NodeState) :=
    if req.term = st.currentTerm ∧ (st.role = .candidate ∨ st.role = .preVoteCandidate)
      then Model.Node.becomeAwareOfNewTerm st req.term else st
  have same := h.nonPeer_prop
    (fun st => req.term = st.currentTerm ∧ (st.role = .candidate ∨ st.role = .preVoteCandidate)) rfl
  have eq : NodeStateEqOn n (observed a) (observed b) := by
    unfold observed
    split
    · rename_i pass
      rw [ite_eq_left (same.mp pass)]
      exact h.applyPeerIndependent (Model.Node.becomeAwareOfNewTerm · req.term) rfl rfl rfl rfl rfl
    · rename_i fail
      rw [ite_eq_right (fun p => fail (same.mpr p))]
      exact h
  exact concrete_appendEntries_observed_congr eq caps self source req

private theorem observeTerm_log (st : NodeState) (msg : Message)
    : (Model.Node.observeTerm st msg).log = st.log := by
  have update (term : Nat) : (Model.Node.updateTerm st term).log = st.log := by
    unfold Model.Node.updateTerm
    split <;> rfl
  cases msg <;> try exact update _
  · simp only [Model.Node.observeTerm]
    split
    · exact update _
    · rfl
  · rfl

theorem concrete_receive_congr {n : Nat} {a b : NodeState} (eq : NodeStateEqOn n a b)
    (logs : LogWithin n a.log) (caps : Model.Node.Caps) (self source : Nat)
    (hs : source < n) (msg : Message)
    : restrictOutcome n ((Model.Node.receive caps self source a msg).run {})
      = restrictOutcome n ((Model.Node.receive caps self source b msg).run {}) := by
  apply EffectsAgree.restrict
  let observed := eq.concreteObserveTerm msg
  have logs' : LogWithin n (Model.Node.observeTerm a msg).log :=
    (observeTerm_log a msg).symm ▸ logs
  have known := eq.nonPeer_prop (fun s => source ∉ Model.Node.eligiblePeers s self) rfl
  cases msg with
  | appendEntriesRequest req =>
      simpa only [Model.Node.receive, Bool.false_eq_true, false_and, ite_false]
        using concrete_handleAppendEntriesRequest_congr observed caps self source req
  | appendEntriesResponse response =>
      simp only [Model.Node.receive, true_and]
      exact EffectsAgree.ite known (fun _ => EffectsAgree.pure eq)
        (fun _ => concrete_handleAppendEntriesResponse_congr observed logs' caps self source hs response)
  | requestVoteRequest req =>
      simpa only [Model.Node.receive, Bool.false_eq_true, false_and, ite_false]
        using concrete_handleRequestVoteRequest_congr observed caps source req
  | requestVoteResponse response =>
      simp only [Model.Node.receive, true_and]
      exact EffectsAgree.ite known (fun _ => EffectsAgree.pure eq)
        (fun _ => concrete_handleRequestVoteResponse_congr observed logs' caps self source response)
  | requestPreVoteRequest req =>
      simpa only [Model.Node.receive, Bool.false_eq_true, false_and, ite_false]
        using concrete_handleRequestPreVoteRequest_congr observed caps source req
  | requestPreVoteResponse response =>
      simp only [Model.Node.receive, true_and]
      exact EffectsAgree.ite known (fun _ => EffectsAgree.pure eq)
        (fun _ => concrete_handleRequestPreVoteResponse_congr observed logs' caps self source response)
  | proposeRequestVoteRequest term =>
      simpa only [Model.Node.receive, Bool.false_eq_true, false_and, ite_false]
        using concrete_handleProposeRequestVoteRequest_congr observed logs' caps self term

def StepSimulates (assign : Nat → IrVal) (n src : Nat) (concrete : StepOutcome)
    (ir : Ir) (result : SNode × Eff)
    : Prop :=
  let (next, eff) := result
  match concrete with
  | none => evalClosed ir assign eff.ok = .bool false
  | some (state, outputs) =>
      evalClosed ir assign eff.ok = .bool true
      ∧ NodeStateEqOn n (decodeNode ir assign n next) state
      ∧ decodeSends ir assign n src eff = outputs.outgoing

def CommitInLog (state : NodeState) : Prop :=
  state.commitIndex ≤ state.log.length

theorem concrete_highestCommittableIndex_le (state : NodeState) (self : Nat)
    (h : CommitInLog state)
    : Model.Node.highestCommittableIndex state self ≤ state.log.length := by
  let step (current i : Nat) :=
    if i > current ∧ Model.Node.isSignatureAt state.log i = true ∧
      Model.Node.termAt state.log i = state.currentTerm ∧
      Model.Node.hasQuorum
        ((Model.Node.activeConfigurations state.log current).filter (fun cfg => cfg.index ≤ i))
        (state.activeMembers.filter (fun peer => peer = self ∨ state.matchIndex peer ≥ i)) then
      i
    else current
  have fold (indices : List Nat) (within : ∀ i ∈ indices, i ≤ state.log.length) (ci : Nat)
      (hc : ci ≤ state.log.length) : indices.foldl step ci ≤ state.log.length := by
    induction indices generalizing ci with
    | nil => exact hc
    | cons i tail ih =>
        apply ih (fun j hj => within j (List.mem_cons_of_mem _ hj))
        unfold step
        split
        · exact within i List.mem_cons_self
        · exact hc
  change (List.range (state.log.length + 1)).foldl step state.commitIndex ≤ state.log.length
  exact fold _ (fun i hi => Nat.le_of_lt_succ (List.mem_range.mp hi)) _ h

theorem concrete_maxCommittableIndex_le (log : List Entry)
    : Model.Node.maxCommittableIndex log ≤ log.length := by
  let step (acc i : Nat) := if Model.Node.isSignatureAt log i then max acc i else acc
  have fold (indices : List Nat) (within : ∀ i ∈ indices, i ≤ log.length) (acc : Nat)
      (ha : acc ≤ log.length) : indices.foldl step acc ≤ log.length := by
    induction indices generalizing acc with
    | nil => exact ha
    | cons i tail ih =>
        apply ih (fun j hj => within j (List.mem_cons_of_mem _ hj))
        unfold step
        split
        · exact Nat.max_le.mpr ⟨ha, within i List.mem_cons_self⟩
        · exact ha
  change (List.range (log.length+1)).foldl step 0 ≤ log.length
  exact fold _ (fun i hi => Nat.le_of_lt_succ (List.mem_range.mp hi)) _ (Nat.zero_le _)

theorem concrete_recordCommit_frontier (state : NodeState) (self ci : Nat)
    (h : ci ≤ state.log.length)
    : CommitInLog (state.recordCommit self ci) := by
  unfold CommitInLog Model.Node.NodeState.recordCommit
  dsimp only
  split <;> exact h

theorem concrete_handleAppendEntiresFromPrimary_frontier (self : Nat) (state : NodeState)
    (req : Model.Node.AppendEntriesRequest) (h : CommitInLog state)
    : CommitInLog (Model.Node.handleAppendEntiresFromPrimary self state req).1 := by
  let lim := min req.primaryCommit (req.prevLogIndex + req.entries.length)
  let commit (st : NodeState) :=
    st.recordCommit self (max st.commitIndex (Model.Node.maxCommittableIndexUpTo st.log lim))
  have kept (st : NodeState) (h : CommitInLog st) : CommitInLog (commit st) := by
    apply concrete_recordCommit_frontier
    apply Nat.max_le.mpr
    refine ⟨h, ?_⟩
    apply Nat.le_trans (concrete_maxCommittableIndex_le (st.log.take lim))
    rw [List.length_take]
    exact Nat.min_le_right _ _
  let add (st : NodeState) (e : Entry) := { st with log := st.log ++ [e] }
  let step (st : NodeState) (e : Entry) :=
    if e.content.isSignature then commit (add st e) else add st e
  have append (st : NodeState) (h : CommitInLog st) (e : Entry) : CommitInLog (add st e) := by
    unfold CommitInLog at h ⊢
    simp [add]
    omega
  have all (entries : List Entry) (st : NodeState) (h : CommitInLog st) :
      CommitInLog (entries.foldl step st) := by
    induction entries generalizing st with
    | nil => exact h
    | cons hd tail ih =>
        apply ih
        unfold step
        split
        · exact kept _ (append st h hd)
        · exact append st h hd
  change CommitInLog (commit ((req.entries.drop (state.log.length - req.prevLogIndex)).foldl step state))
  exact kept _ (all _ state h)

def SendsEnc (ir : Ir) (assign : Nat → IrVal) (n : Nat) (eff : Eff) : Prop :=
  ∀ send ∈ eff.sends,
    TermEnc ir assign .bool send.1 ∧ send.2.1 < n ∧ MsgEnc ir assign n send.2.2

def EncodedStep (assign : Nat → IrVal) (n src : Nat) (concrete : StepOutcome)
    (ir : Ir) (result : SNode × Eff)
    : Prop :=
  ConsSortWF ir
  ∧ CmdsScoped ir
  ∧ NodeEnc ir assign n result.1
  ∧ SendsEnc ir assign n result.2
  ∧ CommitInLog (decodeNode ir assign n result.1)
  ∧ StepSimulates assign n src concrete ir result

theorem SendsEnc.extends {a b : Ir} {assign : Nat → IrVal} {n : Nat} {eff : Eff}
    (h : SendsEnc a assign n eff) (ext : IrExtends a b)
    : SendsEnc b assign n eff :=
  fun send hs => ⟨(h send hs).1.extends ext, (h send hs).2.1, (h send hs).2.2.extends ext⟩

theorem guardE_encoded {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} (assign : Nat → IrVal) (eff : Eff) {g : Tm}
    (pc : TermEnc ir assign .bool eff.pc) (ok : TermEnc ir assign .bool eff.ok)
    (tested : TermEnc ir assign .bool g) (hs : SendsEnc ir assign n eff)
    (hn : NotChildSorted ir eff.pc) (hv : NotInput ir assign (fun _ => .int 0) eff.pc)
    : Builds ir ((guardE g).run eff)
        (fun out (_, next) =>
          ConsSortWF out
          ∧ out.cmds = ir.cmds
          ∧ next.pc = eff.pc
          ∧ next.sends = eff.sends
          ∧ SendsEnc out assign n next
          ∧ TermEnc out assign .bool next.ok
          ∧ evalClosed out assign next.ok
            = .bool
                ((evalClosed ir assign eff.ok).asBool
                  && (!(evalClosed ir assign eff.pc).asBool
                      || (evalClosed ir assign g).asBool))) := by
  let env : Nat → IrVal := fun _ => .int 0
  have hr : ((guardE g).run eff).run ir =
      ((do
        let absent ← notT eff.pc
        let allowed ← orL [absent,g]
        let passed ← andL [eff.ok,allowed]
        return ((), { eff with ok := passed })) : GM (Unit × Eff)).run ir := rfl
  rw [Builds.congr hr]
  have notPC := (Checked.not wf ws pc.1.closed hn).withSemantics
    (notT_spec wf assign env pc.denotesBool hv)
  apply Builds.bind notPC
  rintro mid absent wm em ⟨sm, cmds, typed, value⟩
  have allowed := (Checked.orTwo wm sm typed (tested.1.extends em)).withSemantics
    (or2_spec wm assign env value (tested.denotesBool.extends em))
  apply Builds.bind allowed
  rintro out allowed' wo eo ⟨so, cmds', boolSort, allowedDen⟩
  let ext := em.trans eo
  have passed := (Checked.andTwo wo so (ok.1.extends ext) boolSort).withSemantics
    (and2_spec wo assign env (ok.denotesBool.extends ext) allowedDen)
  apply Builds.bind passed
  rintro fin pass wfin ef ⟨sf, cmds'', hSort, hDen⟩
  apply Builds.pure wfin
  exact ⟨sf, cmds''.trans (cmds'.trans cmds), rfl, rfl, hs.extends (ext.trans ef),
    boolEnc_fromDenotes hSort hDen, hDen.2⟩

theorem SendsEnc.empty (ir : Ir) (assign : Nat → IrVal) (n : Nat)
    : SendsEnc ir assign n {} := by
  intro send hs
  exact False.elim (Array.not_mem_empty send hs)

theorem sendE_preserves (ir : Ir) (assign : Nat → IrVal) (n source dest : Nat)
    {msg : SMsg} {eff : Eff} (hm : MsgEnc ir assign n msg) (hd : dest < n)
    (pc : TermEnc ir assign .bool eff.pc) (hs : SendsEnc ir assign n eff)
    : let ((_, out), _) := ((sendE msg dest).run eff).run ir
      SendsEnc ir assign n out
      ∧ decodeSends ir assign n source out
        = decodeSends ir assign n source eff
          ++ if (evalClosed ir assign eff.pc).asBool then
                [⟨source, dest, decodeMessage ir assign n msg⟩]
              else
                [] := by
  rw [sendE_run]
  constructor
  · intro send h
    change send ∈ eff.sends.push (eff.pc, dest, msg) at h
    rcases Array.mem_push.mp h with h | rfl
    · exact hs send h
    · exact ⟨pc, hd, hm⟩
  · unfold decodeSends
    simp only [Array.toList_push, List.filterMap_append, List.filterMap_cons, List.filterMap_nil]
    by_cases active : (evalClosed ir assign eff.pc).asBool = true <;>
      simp [active]

theorem decodeSends_extends {a b : Ir} (ext : IrExtends a b) (assign : Nat → IrVal)
    {n : Nat} (src : Nat) {eff : Eff} (h : SendsEnc a assign n eff)
    : decodeSends b assign n src eff = decodeSends a assign n src eff := by
  unfold decodeSends
  apply filterMap_congrOn
  intro send hs
  obtain ⟨pc, dest, msg⟩ := send
  have hr := h (pc, dest, msg) (Array.mem_toList_iff.mp hs)
  dsimp only at hr
  dsimp only
  rw [hr.1.eval_extends ext, decodeMessage_extends ext assign hr.2.2]

theorem concrete_initAsBackup_congr {n : Nat} {a b : NodeState} (eq : NodeStateEqOn n a b)
    (entries : List Entry)
    : restrictOutcome n ((Model.Node.initAsBackup a entries).run {})
      = restrictOutcome n ((Model.Node.initAsBackup b entries).run {}) := by
  have normalized := (nodeStateEqOn_iff_restrict n a b).mp eq
  let init (s : NodeState) := Model.Node.becomeAwareOfNewTerm
    { s with log := entries, commitIndex := entries.length }
    (Model.Node.termAt entries entries.length)
  have commutes (s : NodeState) : restrictNode n (init s) = init (restrictNode n s) := rfl
  have allowed : initAllowed a entries ↔ initAllowed b entries := by
    have same := congrArg (fun s : NodeState => initAllowed s entries) eq.nonPeerFields
    exact Iff.of_eq same
  rw [run_initAsBackup, run_initAsBackup]
  by_cases ha : initAllowed a entries
  · rw [ite_eq_left ha, ite_eq_left (allowed.mp ha)]
    change some (restrictNode n (init a), _) = some (restrictNode n (init b), _)
    rw [commutes, commutes, normalized]
  · have hb := fun h => ha (allowed.mpr h)
    rw [ite_eq_right ha, ite_eq_right hb]

private theorem voteRequestFields {ir : Ir} {assign : Nat → IrVal} {n : Nat} {msg : SMsg}
    {request : RequestVoteRequest} {pre : Bool}
    (decoded
      : decodeMessage ir assign n msg
        = if pre then .requestPreVoteRequest request else .requestVoteRequest request)
    : request.term = (evalClosed ir assign msg[M_TERM]!).asInt.toNat
      ∧ request.lastCommittableTerm = (evalClosed ir assign msg[M_LC_TERM]!).asInt.toNat
      ∧ request.lastCommittableIndex
        = (evalClosed ir assign msg[M_LC_INDEX]!).asInt.toNat := by
  cases pre <;> unfold decodeMessage at decoded <;> dsimp only at decoded <;>
    split at decoded <;> try cases decoded <;> exact ⟨rfl,rfl,rfl⟩

private theorem voteCode_none {ir : Ir} {assign : Nat → IrVal} {n : Nat} {st : SNode}
    (h : NodeEnc ir assign n st)
    : (decodeNode ir assign n st).votedFor = none
      ↔ (evalClosed ir assign st.vf).asInt = -1 := by
  let code := (evalClosed ir assign st.vf).asInt
  have hlo : -1 ≤ code := h.vf.2
  change (if code < 0 then none else some code.toNat) = none ↔ code = -1
  by_cases neg : code < 0
  · have eq : code = -1 := by omega
    rw [ite_eq_left neg, eq]
    simp
  · rw [ite_eq_right neg]
    have ne : code ≠ -1 := by omega
    simp [ne]

private theorem voteCode_some {ir : Ir} {assign : Nat → IrVal} {n : Nat} {st : SNode}
    (source : Nat)
    : (decodeNode ir assign n st).votedFor = some source
      ↔ (evalClosed ir assign st.vf).asInt = source := by
  let code := (evalClosed ir assign st.vf).asInt
  change (if code < 0 then none else some code.toNat) = some source ↔ code = source
  by_cases neg : code < 0
  · rw [ite_eq_left neg]
    have ne : code ≠ source := by omega
    simp [ne]
  · rw [ite_eq_right neg, Option.some.injEq]
    omega

abbrev grantsPreVote (st : NodeState) (req : RequestVoteRequest) : Prop :=
  req.term = st.currentTerm ∧ Model.Node.voteLogUpToDate st req

abbrev grantsVote (st : NodeState) (src : Nat) (req : RequestVoteRequest) : Prop :=
  req.term = st.currentTerm
  ∧ Model.Node.voteLogUpToDate st req
  ∧ !st.primaryKnown
  ∧ (st.votedFor = none ∨ st.votedFor = some src)

private def preVoteTest (st : SNode) (msg : SMsg) : GM Tm := do
  andL [← eqT msg[M_TERM]! st.ct, ← Gen.voteLogUpToDate st msg]

private def voteTest (st : SNode) (src : Nat) (msg : SMsg) : GM Tm := do
  andL
    [
      ← eqT msg[M_TERM]! st.ct,
      ← Gen.voteLogUpToDate st msg,
      ← notT st.pk,
      ← orL [← eqK st.vf (-1), ← eqK st.vf src]
    ]

section
attribute [local irreducible] Gen.voteLogUpToDate

private theorem voteTerm_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {assign : Nat → IrVal} {n : Nat} {st : SNode} {msg : SMsg}
    {request : RequestVoteRequest} (h : NodeEnc ir assign n st)
    (hm : MsgEnc ir assign n msg)
    (term : request.term = (evalClosed ir assign msg[M_TERM]!).asInt.toNat)
    : Checked ir (eqT msg[M_TERM]! st.ct)
        (fun out t =>
          TmHasSort out .bool t
          ∧ Denotes assign (fun _ => .int 0)
              (.bool (decide (request.term = (decodeNode ir assign n st).currentTerm)))
              out t) := by
  have hterm := hm.natTerm (i := M_TERM) (by simp)
  rw [← term] at hterm
  have shape := Checked.eqInt wf ws (hm.naturals M_TERM (by simp)).1.1 h.ct.1.1
  apply (shape.withSemantics
          (eqT_int_spec wf assign (fun _ => .int 0) hterm h.ct.denotesNat)).mono
  rintro out t _ _ _ ⟨typed, ev⟩
  refine ⟨typed, ev.1, ev.2.trans ?_⟩
  apply congrArg IrVal.bool
  rw [Bool.eq_iff_iff, beq_iff_eq, decide_eq_true_eq]
  change ((request.term : Int) = ((decodeNode ir assign n st).currentTerm : Int)) ↔ _
  omega

private theorem candidateLog_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {assign : Nat → IrVal} {n : Nat} {st : SNode} {msg : SMsg}
    {request : RequestVoteRequest} (h : NodeEnc ir assign n st)
    (hm : MsgEnc ir assign n msg) (scope : LogScoped ir st.log)
    (term
      : request.lastCommittableTerm = (evalClosed ir assign msg[M_LC_TERM]!).asInt.toNat)
    (idx
      : request.lastCommittableIndex
        = (evalClosed ir assign msg[M_LC_INDEX]!).asInt.toNat)
    : Checked ir (Gen.voteLogUpToDate st msg)
        (fun out t =>
          TmHasSort out .bool t
          ∧ Denotes assign (fun _ => .int 0)
              (.bool
                (decide (Model.Node.voteLogUpToDate (decodeNode ir assign n st) request)))
              out t) := by
  have hterm := hm.natTerm (i := M_LC_TERM) (by simp)
  have hidx := hm.natTerm (i := M_LC_INDEX) (by simp)
  rw [← term] at hterm
  rw [← idx] at hidx
  have shape := Checked.voteLogUpToDate wf ws st msg h
    (hm.naturals M_LC_TERM (by simp)).1.1 (hm.naturals M_LC_INDEX (by simp)).1.1
  have sem := voteLogUpToDate_spec wf assign h scope request hterm hidx
  exact shape.withSemantics sem

private theorem preVoteTest_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {assign : Nat → IrVal} {n : Nat} {st : SNode} {msg : SMsg} {req : RequestVoteRequest}
    (h : NodeEnc ir assign n st) (hm : MsgEnc ir assign n msg)
    (scope : LogScoped ir st.log)
    (decoded : decodeMessage ir assign n msg = .requestPreVoteRequest req)
    : Checked ir (preVoteTest st msg)
        (fun out t =>
          TmHasSort out .bool t
          ∧ Denotes assign (fun _ => .int 0)
              (.bool (decide (grantsPreVote (decodeNode ir assign n st) req))) out
              t) := by
  obtain ⟨term, lastTerm, lastIndex⟩ := voteRequestFields (pre := true) decoded
  unfold preVoteTest
  apply (voteTerm_spec wf ws h hm term).bind
  rintro mid same wm em sm ⟨styped, sval⟩
  have ext (i : Nat) (hi : i < M_ENTS) : evalClosed mid assign msg[i]! = evalClosed ir assign msg[i]! :=
    evalTm_extends em assign _ _ (hm.headerClosed hi)
  have lastTerm' := lastTerm.trans (congrArg (fun v => v.asInt.toNat) (ext M_LC_TERM (by decide))).symm
  have lastIndex' := lastIndex.trans (congrArg (fun v => v.asInt.toNat) (ext M_LC_INDEX (by decide))).symm
  have body := candidateLog_spec wm sm (h.extends em) (hm.extends em) (scope.extends em) lastTerm' lastIndex'
  rw [decodeNode_extends em assign h] at body
  apply body.bind
  rintro out fresh wo eo so ⟨ftyped, fval⟩
  let env : Nat → IrVal := fun _ => .int 0
  have done := (Checked.andTwo wo so (styped.extends eo) ftyped).withSemantics
    (and2_spec wo assign env (sval.extends eo) fval)
  apply done.mono
  rintro fin t _ _ _ ⟨hs, he⟩
  refine ⟨hs, he.1, he.2.trans ?_⟩
  apply congrArg IrVal.bool
  rw [Bool.eq_iff_iff, Bool.and_eq_true, decide_eq_true_eq, decide_eq_true_eq, decide_eq_true_eq]

private theorem voteEligibility_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} {st : SNode} (enc : NodeEnc ir assign n st)
    (src : Nat)
    : Checked ir
        (do
          orL [← eqK st.vf (-1), ← eqK st.vf src])
        (fun out t =>
          TmHasSort out .bool t
          ∧ Denotes assign (fun _ => .int 0)
              (.bool
                (decide
                  ((decodeNode ir assign n st).votedFor = none
                    ∨ (decodeNode ir assign n st).votedFor = some src)))
              out t) := by
  let env : Nat → IrVal := fun _ => .int 0
  let code := (evalClosed ir assign st.vf).asInt
  have val : Denotes assign env (.int code) ir st.vf := enc.vf.denotesInt
  have none := (Checked.eqInt wf ws enc.vf.1.1 (b := .int (-1)) rfl).withSemantics
    (eqT_int_spec wf assign env val (Denotes.int ir assign env (-1)))
  apply none.bind
  rintro mid noVote wm em sm ⟨hs, he⟩
  have srcCheck := (Checked.eqInt wm sm (enc.vf.1.1.extends em) (b := .int src) rfl).withSemantics
    (eqT_int_spec wm assign env (val.extends em) (Denotes.int mid assign env src))
  apply srcCheck.bind
  rintro out same wo eo so ⟨hsame, hval⟩
  have done := (Checked.orTwo wo so (hs.extends eo) hsame).withSemantics
    (or2_spec wo assign env (he.extends eo) hval)
  apply done.mono
  rintro fin t _ _ _ ⟨ht,hv⟩
  refine ⟨ht,hv.1,hv.2.trans ?_⟩
  apply congrArg IrVal.bool
  rw [Bool.eq_iff_iff, Bool.or_eq_true, beq_iff_eq, beq_iff_eq, decide_eq_true_eq,
    voteCode_none enc, voteCode_some src]

private theorem voteTest_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {assign : Nat → IrVal} {n : Nat} {st : SNode} {msg : SMsg} {req : RequestVoteRequest}
    (h : NodeEnc ir assign n st) (hm : MsgEnc ir assign n msg)
    (scope : LogScoped ir st.log)
    (decoded : decodeMessage ir assign n msg = .requestVoteRequest req) (src : Nat)
    (typed : NotChildSorted ir st.pk) (valid : NotInput ir assign (fun _ => .int 0) st.pk)
    : Checked ir (voteTest st src msg)
        (fun out t =>
          TmHasSort out .bool t
          ∧ Denotes assign (fun _ => .int 0)
              (.bool (decide (grantsVote (decodeNode ir assign n st) src req))) out
              t) := by
  obtain ⟨term, lastTerm, lastIndex⟩ := voteRequestFields (pre := false) decoded
  unfold voteTest
  apply (voteTerm_spec wf ws h hm term).bind
  rintro mid same wm em sm ⟨styped, sval⟩
  have ext (i : Nat) (hi : i < M_ENTS) : evalClosed mid assign msg[i]! = evalClosed ir assign msg[i]! :=
    evalTm_extends em assign _ _ (hm.headerClosed hi)
  have lastTerm' := lastTerm.trans (congrArg (fun v => v.asInt.toNat) (ext M_LC_TERM (by decide))).symm
  have lastIndex' := lastIndex.trans (congrArg (fun v => v.asInt.toNat) (ext M_LC_INDEX (by decide))).symm
  have body := candidateLog_spec wm sm (h.extends em) (hm.extends em) (scope.extends em) lastTerm' lastIndex'
  rw [decodeNode_extends em assign h] at body
  apply body.bind
  rintro out fresh wo eo so ⟨ftyped, fval⟩
  let env : Nat → IrVal := fun _ => .int 0
  let ex := em.trans eo
  have hpk := h.pk.denotesBool
  have sorted : NotChildSorted out st.pk := by
    cases ht : st.pk with
    | bool _ | int _ => trivial
    | ref id =>
        have closed := hpk.1
        rw [ht] at closed
        have old : id < ir.nodes.size := closed
        intro hi op
        have node := ex.node old
        have sorted : ∀ j : id < ir.nodes.size, ir.nodes[id].op = .not →
            TmHasSort ir .bool ir.nodes[id].args[0]! := by
          have origin := typed
          rw [ht] at origin
          exact origin
        have hf := (sorted old ((congrArg Node.op node).symm.trans op)).extends ex
        rw [node]
        exact hf
  have neg := (Checked.not wo so (hpk.extends ex).1 sorted).withSemantics
    (notT_spec wo assign env (hpk.extends ex) (valid.extends wf ex hpk.1))
  apply neg.bind
  rintro fin unknown wf' ef sf ⟨utyped,uval⟩
  have pref := ex.trans ef
  have vote := voteEligibility_spec wf' sf (h.extends pref) src
  rw [decodeNode_extends pref assign h] at vote
  change Checked fin ((do orL [← eqK st.vf (-1), ← eqK st.vf src]) >>= fun eligible =>
    andL [same, fresh, unknown, eligible]) _
  apply vote.bind
  rintro next eligible wn en sn ⟨etyped,eval⟩
  let t1 := styped.extends (eo.trans (ef.trans en))
  let t2 := ftyped.extends (ef.trans en)
  let t3 := utyped.extends en
  have d1 : Denotes assign env (.bool
      (decide (req.term = (decodeNode ir assign n st).currentTerm))) next same :=
    sval.extends (eo.trans (ef.trans en))
  have d2 : Denotes assign env (.bool
      (decide (Model.Node.voteLogUpToDate (decodeNode ir assign n st) req))) next fresh :=
    fval.extends (ef.trans en)
  let d3 := uval.extends en
  have d4 : Denotes assign env (.bool (decide ((decodeNode ir assign n st).votedFor = none ∨
      (decodeNode ir assign n st).votedFor = some src))) next eligible := eval
  let terms := [same, fresh, unknown, eligible]
  have allTyped : ∀ t ∈ terms, TmHasSort next .bool t := by
    intro t ht
    simp only [terms, List.mem_cons, List.not_mem_nil, or_false] at ht
    rcases ht with rfl | rfl | rfl | rfl
    · exact t1
    · exact t2
    · exact t3
    · exact etyped
  have allDenotes : BoolTerms next assign env terms := by
    intro t ht
    simp only [terms, List.mem_cons, List.not_mem_nil, or_false] at ht
    rcases ht with rfl | rfl | rfl | rfl
    · exact ⟨d1.1,_,d1.2⟩
    · exact ⟨d2.1,_,d2.2⟩
    · exact ⟨d3.1,_,d3.2⟩
    · exact ⟨eval.1,_,eval.2⟩
  apply ((Checked.logic wn sn true terms allTyped).withSemantics
    (andL_spec wn terms assign env allDenotes)).mono
  rintro last t _ _ _ ⟨ht, hv⟩
  refine ⟨ht,hv.1,hv.2.trans ?_⟩
  simp only [terms, List.all_cons, List.all_nil, d1.2,d2.2,d3.2,d4.2, IrVal.asBool, Bool.and_true]
  apply congrArg IrVal.bool
  rw [Bool.eq_iff_iff, Bool.and_eq_true, Bool.and_eq_true, Bool.and_eq_true, decide_eq_true_eq,
    decide_eq_true_eq, decide_eq_true_eq, decide_eq_true_eq]
  rfl

end

theorem concrete_act_congr {n : Nat} {a b : NodeState} (eq : NodeStateEqOn n a b)
    (logs : LogWithin n a.log) (caps : Model.Node.Caps) (self : Nat)
    (input : Input) (within : InputWithin n input)
    : restrictOutcome n ((Model.Node.act caps self a input).run {})
      = restrictOutcome n ((Model.Node.act caps self b input).run {}) := by
  cases input with
  | append entries =>
      exact (concrete_appendBatch_congr eq logs caps self entries within).restrict
  | sendEntries dst last =>
      exact (concrete_sendEntries_congr eq caps self dst last within).restrict
  | timeout kind =>
      cases kind
      · exact (concrete_startElection_congr eq logs caps self).restrict
      · exact (concrete_checkQuorum_congr eq self).restrict
  | nominateSuccessor =>
      exact (concrete_nominateSuccessor_congr eq logs caps self ∅).restrict
  | initAsBackup entries => exact concrete_initAsBackup_congr eq entries

/-- A concrete step cannot distinguish refinements of the undeclared peer frontiers. -/
theorem NodeStateEqOn.step_congr {n : Nat} {a b : NodeState} (eq : NodeStateEqOn n a b)
    (logs : LogWithin n a.log) (caps : Model.Node.Caps) (self : Nat)
    (event : Model.Node.Event) (within : EventWithin n event)
    : restrictOutcome n ((Model.Node.step caps self a event).run {})
      = restrictOutcome n ((Model.Node.step caps self b event).run {}) := by
  cases event with
  | internal input => exact concrete_act_congr eq logs caps self input within
  | receive source msg =>
      exact concrete_receive_congr eq logs caps self source within.1 msg

private def initBody (st : SNode) (entries : SList) : GM SNode := do
  let term ← Gen.termAt entries entries.len
  Gen.becomeAwareOfNewTerm { st with log := entries, ci := entries.len } term

private theorem voteUpdate_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (st : SNode) (src : Nat) (hs : src < n)
    (h : NodeEnc ir assign n st) {decision : Tm} {granted : Bool}
    (hv : Denotes assign (fun _ => .int 0) (.bool granted) ir decision)
    : Checked ir (Gen.iteT decision (.int src) st.vf)
        (fun out t =>
          NodeEnc out assign n { st with vf := t }
          ∧ decodeNode out assign n { st with vf := t }
            = if granted then
                { (decodeNode ir assign n st) with votedFor := some src }
              else
                decodeNode ir assign n st) := by
  have shape := Checked.iteNonBool wf ws (s := .int) (by decide)
    hv.1 (a := .int src) rfl h.vf.1.1
  have sem := iteT_nonBool_spec wf (s := .int) (by decide) hv.1
    (a := .int src) rfl h.vf.1.1.closed assign (fun _ => .int 0)
  apply (shape.withSemantics sem).mono
  rintro out t _ ext _ ⟨typed, ev⟩
  have hval : evalClosed out assign t =
      if granted then .int src else evalClosed out assign st.vf := by
    have h' := ev.2
    rw [hv.2, evalTm.eq_2] at h'
    have stable := evalTm_extends ext assign (fun _ => .int 0) st.vf h.vf.1.1.closed
    rw [← stable] at h'
    cases granted <;> exact h'
  have enc := h.extends ext
  constructor
  · refine { enc with vf := ?_, vfBound := ?_ }
    · refine ⟨⟨typed, ?_⟩, ?_⟩
      · rw [hval]
        cases granted
        · exact enc.vf.1.2
        · trivial
      · rw [hval]
        cases granted
        · exact enc.vf.2
        · change (-1 : Int) ≤ ↑src
          omega
    · rw [hval]
      cases granted
      · exact enc.vfBound
      · change (src : Int) < (n : Int)
        omega
  · rw [← decodeNode_extends ext assign h]
    unfold decodeNode
    dsimp only
    simp only [hval]
    cases granted
    · rfl
    · have hge : ¬(src : Int) < 0 := by omega
      simp [IrVal.asInt, hge]

private def initTail (st : SNode) (entries : SList) (g : Tm) : GM (SNode × Eff) := do
  let guarded ← (guardE g).run {}
  let next ← initBody st entries
  return (next, guarded.2)

private def initBuild (st : SNode) (entries : SList) : GM (SNode × Eff) :=
  initCheck st entries >>= initTail st entries

private theorem run_lift {α : Type} (m : GM α) (eff : Eff)
    : ((liftM m : EM α).run eff) = (m >>= fun a => pure (a, eff)) :=
  rfl

private def preVoteBuild (c : Ctx) (st : SNode) (src : Nat) (msg : SMsg)
    : GM (SNode × Eff) := do
  let grant ← preVoteTest st msg
  let reply ← mkMsg c TAG_RPVR st.ct [(M_GRANTED, grant)]
  let sent ← (sendE reply src).run {}
  return (st, sent.2)

private def voteBuild (c : Ctx) (st : SNode) (src : Nat) (msg : SMsg)
    : GM (SNode × Eff) := do
  let grant ← voteTest st src msg
  let reply ← mkMsg c TAG_RVR st.ct [(M_GRANTED, grant)]
  let sent ← (sendE reply src).run {}
  let vf ← iteT grant (.int src) st.vf
  return ({ st with vf }, sent.2)

private theorem run_preVoteBuild (ir : Ir) (c : Ctx) (st : SNode) (src : Nat) (msg : SMsg)
    : ((Gen.handleRequestPreVoteRequest c st src msg).run {}).run ir
      = (preVoteBuild c st src msg).run ir := by
  apply congrArg (fun m : GM (SNode × Eff) => m.run ir)
  simp only [Gen.handleRequestPreVoteRequest, preVoteBuild, preVoteTest, StateT.run_bind,
    StateT.run_pure, run_lift, bind_assoc, pure_bind]

private theorem run_voteBuild (ir : Ir) (c : Ctx) (st : SNode) (src : Nat) (msg : SMsg)
    : ((Gen.handleRequestVoteRequest c st src msg).run {}).run ir
      = (voteBuild c st src msg).run ir := by
  apply congrArg (fun m : GM (SNode × Eff) => m.run ir)
  simp only [Gen.handleRequestVoteRequest, voteBuild, voteTest, StateT.run_bind,
    StateT.run_pure, run_lift, bind_assoc, pure_bind]

private theorem sendOnce {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (self src : Nat) (hs : src < n) {msg : SMsg}
    (hm : MsgEnc ir assign n msg)
    : Checked ir ((sendE msg src).run {})
        (fun out result =>
          Denotes assign (fun _ => .int 0) (.bool true) out result.2.ok
          ∧ SendsEnc out assign n result.2
          ∧ decodeSends out assign n self result.2
            = [⟨self, src, decodeMessage ir assign n msg⟩]) := by
  have h := sendE_preserves ir assign n self src hm hs (boolEnc_literal ir assign true)
    (SendsEnc.empty ir assign n)
  rw [sendE_run] at h
  unfold Checked Builds
  rw [sendE_run]
  refine ⟨wf, IrExtends.refl ir, ws, rfl, ?_, h.1, ?_⟩
  · exact Denotes.bool ir assign _ true
  · simpa only [decodeSends, evalClosed, evalTm.eq_1, IrVal.asBool, ite_true, Array.toList_empty,
        List.filterMap_nil, List.nil_append] using h.2

section
attribute [local irreducible] preVoteTest voteTest Gen.voteLogUpToDate mkMsg

theorem handleRequestPreVoteRequest_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (sc : CmdsScoped ir) (c : Ctx) (assign : Nat → IrVal) (self src : Nat)
    (hs : src < c.n) {st : SNode} {msg : SMsg} {req : RequestVoteRequest}
    (h : NodeEnc ir assign c.n st) (hm : MsgEnc ir assign c.n msg)
    (scope : LogScoped ir st.log) (hc : CommitInLog (decodeNode ir assign c.n st))
    (decoded : decodeMessage ir assign c.n msg = .requestPreVoteRequest req)
    : Builds ir ((Gen.handleRequestPreVoteRequest c st src msg).run {})
        (EncodedStep assign c.n self
          ((Model.Node.handleRequestPreVoteRequest (CCF.Capabilities.record self)
              (decodeNode ir assign c.n st) src req).run
            {})) := by
  rw [Builds.congr (run_preVoteBuild ir c st src msg)]
  unfold preVoteBuild
  apply Builds.bind (preVoteTest_spec wf ws h hm scope decoded)
  rintro mid grant wm em ⟨sm, cmds, typed, hg⟩
  have reply := mkVoteReply_spec wm sm c assign true (h.ct.1.1.extends em) typed
    (h.ct.denotesNat.extends em) hg
  apply reply.bind
  rintro out msg' wo eo ⟨so, cmds', encMsg, dmsg⟩
  apply Builds.bind (sendOnce wo so self src hs encMsg)
  rintro fin result wfin ef ⟨sf, cmds'', ok, sends, ds⟩
  apply Builds.pure wfin
  let ext := em.trans (eo.trans ef)
  have stEq := decodeNode_extends ext assign h
  have scope' := CmdsScoped.extends ext (cmds''.trans (cmds'.trans cmds)) sc
  refine ⟨sf, scope', h.extends ext, sends, stEq.symm ▸ hc, ?_⟩
  unfold StepSimulates Model.Node.handleRequestPreVoteRequest
  change _ ∧ _ ∧ _
  refine ⟨ok.2, ?_, ?_⟩
  · rw [stEq]
    exact NodeStateEqOn.refl c.n _
  · rw [ds, dmsg]
    rfl

theorem handleRequestVoteRequest_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (sc : CmdsScoped ir) (c : Ctx) (assign : Nat → IrVal) (self src : Nat)
    (hs : src < c.n) {st : SNode} {msg : SMsg} {req : RequestVoteRequest}
    (h : NodeEnc ir assign c.n st) (hm : MsgEnc ir assign c.n msg)
    (scope : LogScoped ir st.log) (hc : CommitInLog (decodeNode ir assign c.n st))
    (decoded : decodeMessage ir assign c.n msg = .requestVoteRequest req)
    (typed : NotChildSorted ir st.pk) (valid : NotInput ir assign (fun _ => .int 0) st.pk)
    : Builds ir ((Gen.handleRequestVoteRequest c st src msg).run {})
        (EncodedStep assign c.n self
          ((Model.Node.handleRequestVoteRequest (CCF.Capabilities.record self)
              (decodeNode ir assign c.n st) src req).run
            {})) := by
  rw [Builds.congr (run_voteBuild ir c st src msg)]
  unfold voteBuild
  let st0 := decodeNode ir assign c.n st
  let granted := decide (grantsVote st0 src req)
  apply Builds.bind (voteTest_spec wf ws h hm scope decoded src typed valid)
  rintro mid grant wm em ⟨sm, cmds, gtyped, hg⟩
  have reply := mkVoteReply_spec wm sm c assign false (h.ct.1.1.extends em) gtyped
    (h.ct.denotesNat.extends em) hg
  apply reply.bind
  rintro out msg' wo eo ⟨so, cmds', encMsg, dmsg⟩
  apply Builds.bind (sendOnce wo so self src hs encMsg)
  rintro fin result wfin ef ⟨sf, cmds'', ok, sends, ds⟩
  let ext := em.trans (eo.trans ef)
  have vote := voteUpdate_spec wfin sf st src hs (h.extends ext) (hg.extends (eo.trans ef))
  apply Builds.bind vote
  rintro next vf wn en ⟨sn, cmds''', enc, decodedNext⟩
  apply Builds.pure wn
  have stEq := decodeNode_extends ext assign h
  rw [stEq] at decodedNext
  have hl : CommitInLog (decodeNode next assign c.n { st with vf := vf }) := by
    rw [decodedNext]
    change CommitInLog (if granted then { st0 with votedFor := some src } else st0)
    by_cases grant : granted = true
    · rw [ite_eq_left grant]
      exact hc
    · rw [ite_eq_right grant]
      exact hc
  have scope' := CmdsScoped.extends (ext.trans en) (cmds'''.trans (cmds''.trans (cmds'.trans cmds))) sc
  refine ⟨sn, scope', enc, sends.extends en, hl, ?_⟩
  unfold StepSimulates Model.Node.handleRequestVoteRequest
  change _ ∧ _ ∧ _
  refine ⟨?_, ?_, ?_⟩
  · exact (ok.extends en).2
  · rw [decodedNext]
    exact NodeStateEqOn.refl c.n _
  · rw [decodeSends_extends en assign self sends, ds, dmsg]
    rfl

end

private theorem run_initBuild (ir : Ir) (st : SNode) (entries : SList)
    : ((Gen.initAsBackup st entries).run {}).run ir = (initBuild st entries).run ir := by
  apply congrArg (fun m : GM (SNode × Eff) => m.run ir)
  simp only [Gen.initAsBackup, initBuild, initCheck, StateT.run_bind, run_lift,
    bind_assoc, pure_bind]
  unfold initTail initBody
  simp only [bind_assoc]

private theorem initBody_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {st : SNode} {entries : SList} (h : NodeEnc ir assign n st)
    (hl : LogEnc ir assign n entries)
    : Builds ir (initBody st entries)
        (fun out next =>
          let concrete := decodeLog ir assign n entries
          decodeNode out assign n next
          = Model.Node.becomeAwareOfNewTerm
              {
                (decodeNode ir assign n st) with
                  log := concrete, commitIndex := concrete.length
              }
              (Model.Node.termAt concrete concrete.length)) := by
  let patched : SNode := { st with log := entries, ci := entries.len }
  have hp : NodeEnc ir assign n patched := { h with log := hl, ci := hl.len }
  let concrete := decodeLog ir assign n entries
  let len := concrete.length
  have hlen : Denotes assign (fun _ => .int 0) (.int len) ir entries.len := by
    unfold len concrete
    rw [decodeLog_length]
    exact hl.len.denotesNat
  unfold initBody
  apply (termAt_spec wf assign hl hlen).bind
  intro mid term wm em hterm
  apply (becomeAwareOfNewTerm_spec wm assign (hp.extends em) hterm).mono
  intro out next wo eo hnext
  dsimp only
  rw [hnext, decodeNode_extends em assign hp]
  congr 1
  unfold decodeNode
  dsimp only [patched]
  rw [← decodeLog_length ir assign n entries]

set_option maxHeartbeats 800000 in
/-- Exact initialization effects and decoded state, with a valid commit frontier. -/
theorem initAsBackup_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {st : SNode} {entries : SList} (h : NodeEnc ir assign n st)
    (hl : LogEnc ir assign n entries) (src : Nat)
    : Builds ir ((Gen.initAsBackup st entries).run {})
        (fun out result =>
          CommitInLog (decodeNode out assign n result.1)
          ∧ StepSimulates assign n src
              ((Model.Node.initAsBackup (decodeNode ir assign n st)
                  (decodeLog ir assign n entries)).run
                {})
              out result) := by
  rw [Builds.congr (run_initBuild ir st entries)]
  unfold initBuild
  have check := initCheck_spec wf assign h hl
  unfold Builds at check ⊢
  rw [run_bind]
  generalize (initCheck st entries).run ir = checked at check ⊢
  obtain ⟨g, mid⟩ := checked
  obtain ⟨wm, em, hg⟩ := check
  have guards := initialGuard_spec wm assign hg
  unfold Builds at guards
  unfold initTail
  rw [run_bind]
  generalize ((guardE g).run {}).run mid = guarded at guards ⊢
  obtain ⟨⟨_, eff⟩, mid'⟩ := guarded
  obtain ⟨wm', em', sends, good⟩ := guards
  let ex := em.trans em'
  have body := initBody_spec wm' assign (h.extends ex) (hl.extends ex)
  unfold Builds at body
  rw [run_bind]
  generalize (initBody st entries).run mid' = built at body ⊢
  obtain ⟨next, out⟩ := built
  obtain ⟨wo, eo, result⟩ := body
  have result' := result
  dsimp only at result'
  rw [decodeNode_extends ex assign h, decodeLog_extends ex assign hl] at result'
  refine ⟨wo, ex.trans eo, ?_⟩
  unfold StepSimulates CommitInLog
  dsimp only
  rw [run_initAsBackup, result']
  have hok := (good.extends eo).2
  refine ⟨Nat.le_refl _, ?_⟩
  by_cases allowed : initAllowed (decodeNode ir assign n st) (decodeLog ir assign n entries)
  · rw [ite_eq_left allowed]
    dsimp only
    refine ⟨?_, NodeStateEqOn.refl _ _, ?_⟩
    · simpa only [decide_eq_true allowed] using hok
    · simp [decodeSends, sends]
  · rw [ite_eq_right allowed]
    dsimp only
    simpa only [decide_eq_false allowed] using hok

section
attribute [local irreducible] Gen.isSignatureAt Gen.termAt Gen.becomeAwareOfNewTerm

private theorem Checked.initCheckSorted {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (st : SNode) (entries : SList)
    (h : NodeEnc ir assign n st) (hl : LogEnc ir assign n entries)
    : Checked ir (initCheck st entries) (fun out t => TmHasSort out .bool t) := by
  unfold initCheck
  apply (Checked.eqInt wf ws h.role.1.1 (b := .int ROLE_NONE) rfl).bind
  intro i1 a w1 e1 s1 ha
  apply (Checked.eqInt w1 s1 (h.ct.1.1.extends e1) (b := .int 0) rfl).bind
  intro i2 b w2 e2 s2 hb
  let p2 := e1.trans e2
  apply (Checked.eqInt w2 s2 (h.log.len.1.1.extends p2) (b := .int 0) rfl).bind
  intro i3 c w3 e3 s3 hc
  let p3 := p2.trans e3
  apply (Checked.eqInt w3 s3 (h.ci.1.1.extends p3) (b := .int 0) rfl).bind
  intro i4 d w4 e4 s4 hd
  let p4 := p3.trans e4
  apply (Checked.eqInt w4 s4 (hl.len.1.1.extends p4) (b := .int 0) rfl).bind
  intro i5 e w5 e5 s5 he
  let p5 := p4.trans e5
  apply (Checked.isSignatureAt w5 s5 entries (hl.extends p5) (hl.len.1.1.extends p5)).bind
  intro i6 f w6 e6 s6 hf
  apply (Checked.orTwo w6 s6 (he.extends e6) hf).bind
  intro mid g wm em sm hg
  apply Checked.logic wm sm true
  intro x hx
  simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
  rcases hx with rfl | rfl | rfl | rfl | rfl
  · exact ha.extends (e2.trans (e3.trans (e4.trans (e5.trans (e6.trans em)))))
  · exact hb.extends (e3.trans (e4.trans (e5.trans (e6.trans em))))
  · exact hc.extends (e4.trans (e5.trans (e6.trans em)))
  · exact hd.extends (e5.trans (e6.trans em))
  · exact hg

private theorem Checked.initialGuard {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {g : Tm} (hg : TmHasSort ir .bool g)
    : Checked ir ((guardE g).run {}) (fun _ _ => True) := by
  have hr : ((guardE g).run {}).run ir =
      ((do
        let cond ← orL [.bool false, g]
        let enabled ← andL [.bool true, cond]
        return ((), { ok := enabled })) : GM (Unit × Eff)).run ir := rfl
  rw [Checked.congr hr]
  apply (Checked.orTwo wf ws (a := .bool false) rfl hg).bind
  intro out cond wo _ so hcond
  apply (Checked.andTwo wo so (a := .bool true) rfl hcond).bind
  intro fin bit wfin _ sfin _
  exact Checked.pure wfin sfin trivial

private theorem Checked.initBodyEncoded {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (st : SNode) (entries : SList)
    (h : NodeEnc ir assign n st) (hl : LogEnc ir assign n entries)
    : Checked ir (initBody st entries) (fun out t => NodeEnc out assign n t) := by
  let patched := { st with log := entries, ci := entries.len }
  have enc : NodeEnc ir assign n patched := { h with log := hl, ci := hl.len }
  unfold initBody
  have term := (Checked.termAt wf ws entries hl hl.len.1.1).withSemantics
    (termAt_spec wf assign hl hl.len.denotesNat)
  apply term.bind
  rintro out t wo ext so ⟨typed,value⟩
  apply (becomeAwareOfNewTerm_encoded wo so patched (enc.extends ext) typed value).mono
  rintro fin result _ _ ⟨sort, same, enc, _⟩
  exact ⟨sort, same, enc⟩

attribute [local irreducible] initCheck initBody initBuild Gen.literalLog Gen.initAsBackup

set_option maxHeartbeats 800000 in
theorem initAsBackup_encoded {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (sc : CmdsScoped ir) (assign : Nat → IrVal) {n : Nat} {st : SNode} {entries : SList}
    (h : NodeEnc ir assign n st) (hl : LogEnc ir assign n entries) (src : Nat)
    : Builds ir ((Gen.initAsBackup st entries).run {})
        (EncodedStep assign n src
          ((Model.Node.initAsBackup (decodeNode ir assign n st)
              (decodeLog ir assign n entries)).run
            {})) := by
  have structureOnly : Checked ir (initBuild st entries) (fun out p =>
      NodeEnc out assign n p.1 ∧ p.2.sends = #[]) := by
    unfold initBuild
    have shape := Checked.initCheckSorted wf ws st entries h hl
    have semantics := initCheck_spec wf assign h hl
    have check := shape.withSemantics semantics
    refine check.bind (f := initTail st entries) ?_
    rintro mid g wm em sm ⟨hg, hv⟩
    unfold initTail
    have guard := (Checked.initialGuard wm sm hg).withSemantics (initialGuard_spec wm assign hv)
    apply guard.bind
    rintro out result wo eo so ⟨_, sends, _⟩
    let ext := em.trans eo
    apply (Checked.initBodyEncoded wo so st entries (h.extends ext) (hl.extends ext)).bind
    intro fin next wfin _ sfin enc
    exact Checked.pure wfin sfin ⟨enc, sends⟩
  have semantics := @initAsBackup_spec ir wf assign n st entries h hl src
  have run := run_initBuild ir st entries
  rw [Builds.congr run] at semantics ⊢
  unfold Checked Builds at structureOnly
  unfold Builds at semantics ⊢
  generalize (initBuild st entries).run ir = built at structureOnly semantics ⊢
  obtain ⟨result, out⟩ := built
  obtain ⟨wo, ext, so, cmds, enc, empty⟩ := structureOnly
  obtain ⟨_, _, bounded, sim⟩ := semantics
  refine ⟨wo, ext, so, CmdsScoped.extends ext cmds sc, enc, ?_, bounded, sim⟩
  intro send hs
  rw [empty] at hs
  exact False.elim (Array.not_mem_empty send hs)

private theorem run_act_init (ir : Ir) (c : Ctx) (self : Nat) (st : SNode)
    (entries : List Entry)
    : ((Gen.act c self st (.initAsBackup entries)).run {}).run ir
      = ((Gen.literalLog c entries >>= fun e => (Gen.initAsBackup st e).run {})
          : GM (SNode × Eff)).run
          ir := by
  apply congrArg (fun m : GM (SNode × Eff) => m.run ir)
  simp only [Gen.act, StateT.run_bind, run_lift, bind_assoc, pure_bind]

set_option maxHeartbeats 800000 in
theorem act_initAsBackup_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (sc : CmdsScoped ir) (c : Ctx) (self : Nat) (assign : Nat → IrVal) {st : SNode}
    (h : NodeEnc ir assign c.n st) (entries : List Entry) (within : LogWithin c.n entries)
    : Builds ir ((Gen.act c self st (.initAsBackup entries)).run {})
        (EncodedStep assign c.n self
          ((Model.Node.act (CCF.Capabilities.record self) self
              (decodeNode ir assign c.n st) (.initAsBackup entries)).run
            {})) := by
  rw [Builds.congr (run_act_init ir c self st entries)]
  have build := @literalLog_encoded ir wf ws sc assign c entries within
  unfold Builds at build ⊢
  rw [run_bind]
  generalize (Gen.literalLog c entries).run ir = literal at build ⊢
  obtain ⟨log, out⟩ := literal
  obtain ⟨wo, ext, so, scope, enc, decoded⟩ := build
  have init := initAsBackup_encoded (ir := out) (st := st) (entries := log)
    wo so scope assign (h.extends ext) enc self
  rw [decodeNode_extends ext assign h, decoded] at init
  unfold Builds at init
  change (let (result, fin) := ((Gen.initAsBackup st log).run {}).run out
    IrWF fin ∧ IrExtends ir fin ∧ EncodedStep assign c.n self
      ((Model.Node.initAsBackup (decodeNode ir assign c.n st) entries).run {}) fin result)
  generalize ((Gen.initAsBackup st log).run {}).run out = result at init ⊢
  obtain ⟨r, fin⟩ := result
  exact ⟨init.1, ext.trans init.2.1, init.2.2⟩

end

/-- An undeclared destination is rejected by both models. No log or peer-index
wire is accessed by the encoder in this case. -/
theorem sendEntries_outside_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (sc : CmdsScoped ir) (c : Ctx) (self dest stop : Nat) (assign : Nat → IrVal)
    {st : SNode} (enc : NodeEnc ir assign c.n st) (outside : c.n ≤ dest)
    (frontier : CommitInLog (decodeNode ir assign c.n st))
    : Builds ir ((Gen.sendEntries c self st dest (.int stop)).run {})
        (EncodedStep assign c.n self
          ((Model.Node.sendEntries (CCF.Capabilities.record self) self
              (decodeNode ir assign c.n st) dest stop).run
            {})) := by
  have hr : ((Gen.sendEntries c self st dest (.int stop)).run {}).run ir =
      ((st, { ok := .bool false }), ir) := by
    unfold Gen.sendEntries
    rw [ite_eq_left outside]
    rfl
  have peers := concrete_eligiblePeers_within
    (decodeLog_within ir assign c.n st.log) (self := self)
    (st := decodeNode ir assign c.n st)
  have notPeer : dest ∉ Model.Node.eligiblePeers (decodeNode ir assign c.n st) self :=
    fun hm => (Nat.not_lt_of_ge outside) (peers dest hm)
  have failed :
      ((Model.Node.sendEntries (CCF.Capabilities.record self) self (decodeNode ir assign c.n st)
        dest stop).run {}) = none := by
    let d := decodeNode ir assign c.n st
    let previous := d.sentIndex dest
    let allowed := d.role = .primary ∧ dest ∈ Model.Node.eligiblePeers d self ∧
      previous ≤ stop ∧ stop ≤ d.log.length ∧
      ((Model.Node.messageEntries d.log previous stop).all fun entry =>
        entry.term == Model.Node.termAt d.log stop) = true ∧
      (¬d.isRetiredCommitted self ∨ previous < stop)
    have forbidden : ¬allowed := fun h => notPeer h.2.1
    unfold Model.Node.sendEntries
    rw [StateT.run_bind, guard]
    rw [ite_eq_right forbidden]
    rfl
  unfold Builds
  rw [hr, failed]
  exact ⟨wf, IrExtends.refl ir, ws, sc, enc, SendsEnc.empty ir assign c.n, frontier,
    (Denotes.bool ir assign _ false).2⟩

theorem act_sendEntries_outside_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (sc : CmdsScoped ir) (c : Ctx) (self dest stop : Nat) (assign : Nat → IrVal)
    {st : SNode} (enc : NodeEnc ir assign c.n st) (outside : c.n ≤ dest)
    (frontier : CommitInLog (decodeNode ir assign c.n st))
    : Builds ir ((Gen.act c self st (.sendEntries dest stop)).run {})
        (EncodedStep assign c.n self
          ((Model.Node.act (CCF.Capabilities.record self) self
              (decodeNode ir assign c.n st) (.sendEntries dest stop)).run
            {})) :=
  sendEntries_outside_spec wf ws sc c self dest stop assign enc outside frontier

private theorem peerSet_decode (ir : Ir) (assign : Nat → IrVal) (xs : Array Tm)
    (i : Nat) (hi : i < xs.size) (t : Tm)
    : (fun p =>
        (((xs.set! i t)[p]?).map (fun v => (evalClosed ir assign v).asInt.toNat)).getD 0)
      = CCF.Function.update
          (fun p => (xs[p]?.map (fun v => (evalClosed ir assign v).asInt.toNat)).getD 0)
          i (evalClosed ir assign t).asInt.toNat := by
  funext p
  unfold CCF.Function.update
  by_cases same : p = i
  · subst p
    rw [Array.set!_eq_setIfInBounds, Array.getElem?_setIfInBounds_self_of_lt hi]
    simp
  · rw [Array.set!_eq_setIfInBounds, Array.getElem?_setIfInBounds_ne (Ne.symm same), ite_eq_right same]

private theorem peerSet_enc (ir : Ir) (assign : Nat → IrVal) (xs : Array Tm)
    (i : Nat) (t : Tm) (ht : IntEnc ir assign 0 t)
    (h : ∀ a ∈ xs, IntEnc ir assign 0 a)
    : ∀ a ∈ xs.set! i t, IntEnc ir assign 0 a := by
  intro a ha
  rw [Array.set!_eq_setIfInBounds] at ha
  rcases Array.mem_or_eq_of_mem_setIfInBounds ha with hmem | eq
  · exact h a hmem
  · subst a
    exact ht

theorem setSentIndex_spec {ir : Ir} {assign : Nat → IrVal} {n i : Nat} {st : SNode}
    (h : NodeEnc ir assign n st) (hi : i < n) {t : Tm} (ht : IntEnc ir assign 0 t)
    : let updated := { st with sent := st.sent.set! i t }
      let concrete := decodeNode ir assign n st
      NodeEnc ir assign n updated
      ∧ decodeNode ir assign n updated
        = {
          concrete with
            sentIndex :=
              CCF.Function.update concrete.sentIndex i
                (evalClosed ir assign t).asInt.toNat
        } := by
  refine ⟨{
    h with
    sentSize := (Array.size_set! _ _ _).trans h.sentSize
    sent := peerSet_enc ir assign st.sent i t ht h.sent
  }, ?_⟩
  have size := h.sentSize
  unfold decodeNode
  dsimp only
  rw [peerSet_decode ir assign st.sent i (size.symm ▸ hi) t]

theorem setMatchIndex_spec {ir : Ir} {assign : Nat → IrVal} {n i : Nat} {st : SNode}
    (h : NodeEnc ir assign n st) (hi : i < n) {t : Tm} (ht : IntEnc ir assign 0 t)
    : let updated := { st with mi := st.mi.set! i t }
      let concrete := decodeNode ir assign n st
      NodeEnc ir assign n updated
      ∧ decodeNode ir assign n updated
        = {
          concrete with
            matchIndex :=
              CCF.Function.update concrete.matchIndex i
                (evalClosed ir assign t).asInt.toNat
        } := by
  refine ⟨{
    h with
    miSize := (Array.size_set! _ _ _).trans h.miSize
    mi := peerSet_enc ir assign st.mi i t ht h.mi
  }, ?_⟩
  have size := h.miSize
  unfold decodeNode
  dsimp only
  rw [peerSet_decode ir assign st.mi i (size.symm ▸ hi) t]

def sendEntriesCheck (c : Ctx) (self dst : Nat) (st : SNode) (stop : Tm) : GM Tm := do
  let prev := st.sent[dst]!
  let term ← Gen.termAt st.log stop
  andL
    [
      ← eqK st.role ROLE_PRIMARY,
      (← Gen.eligiblePeers c st self)[dst]!,
      ← le prev stop,
      ← le stop st.log.len,
      ← (← Gen.messageEntries st.log prev stop).all fun e => eqT e[E_TERM]! term,
      ← orL [← notT (← st.isRetiredCommitted c self), ← lt prev stop]
    ]

abbrev sendEntriesAllowed (self dst stop : Nat) (st : NodeState) : Prop :=
  let prev := st.sentIndex dst
  st.role = .primary
  ∧ dst ∈ Model.Node.eligiblePeers st self
  ∧ prev ≤ stop
  ∧ stop ≤ st.log.length
  ∧ ((Model.Node.messageEntries st.log prev stop).all
      fun e => e.term == Model.Node.termAt st.log stop)
    = true
  ∧ (¬st.isRetiredCommitted self ∨ prev < stop)

private def sendEntriesBuild (c : Ctx) (self dst : Nat) (st : SNode) (stop : Tm)
    : GM (SNode × Eff) := do
  let condition ← sendEntriesCheck c self dst st stop
  let guarded ← (guardE condition).run {}
  let request ← Gen.makeAppendEntriesRequest c st dst stop
  let sent ← (sendE request dst).run guarded.2
  return ({ st with sent := st.sent.set! dst stop }, sent.2)

private theorem run_sendEntriesBuild (ir : Ir) (c : Ctx) (self dst : Nat) (st : SNode)
    (stop : Tm) (hi : dst < c.n)
    : ((Gen.sendEntries c self st dst stop).run {}).run ir
      = (sendEntriesBuild c self dst st stop).run ir := by
  apply congrArg (fun m : GM (SNode × Eff) => m.run ir)
  have h : ¬dst ≥ c.n := Nat.not_le_of_lt hi
  simp only [Gen.sendEntries, sendEntriesBuild, sendEntriesCheck, h, ite_false,
    StateT.run_bind, run_lift, StateT.run_pure, bind_assoc, pure_bind]

private theorem run_concrete_sendEntries (self dst stop : Nat) (st : NodeState)
    : ((Model.Node.sendEntries (CCF.Capabilities.record self) self st dst stop).run {})
      = if sendEntriesAllowed self dst stop st then
          some
            (
              { st with sentIndex := CCF.Function.update st.sentIndex dst stop },
              {
                outgoing :=
                  [⟨
                    self,
                    dst,
                    .appendEntriesRequest
                      (Model.Node.makeAppendEntriesRequest st dst stop)
                  ⟩]
              }
            )
        else
          none := by
  unfold Model.Node.sendEntries
  rw [StateT.run_bind, guard]
  by_cases pass : sendEntriesAllowed self dst stop st
  · rw [ite_eq_left pass, ite_eq_left pass]
    rfl
  · rw [ite_eq_right pass, ite_eq_right pass]
    rfl

section
attribute [local irreducible] sendEntriesCheck Gen.makeAppendEntriesRequest

/-- The effect and state-update part of an in-universe send, given the guard and
message-builder specifications. The symbolic send is retained even on a failed
guard, but the concrete step and `StepSimulates` both discard it in that case. -/
theorem sendEntries_of_checks_spec {ir : Ir}
    (sc : CmdsScoped ir) (c : Ctx) (self dst stop : Nat) (assign : Nat → IrVal)
    {st : SNode} {endIndex : Tm} (enc : NodeEnc ir assign c.n st) (inside : dst < c.n)
    (frontier : CommitInLog (decodeNode ir assign c.n st))
    (endSort : TmHasSort ir .int endIndex)
    (endValue : Denotes assign (fun _ => .int 0) (.int stop) ir endIndex)
    (check
      : Builds ir (sendEntriesCheck c self dst st endIndex)
          (fun out t =>
            ConsSortWF out
            ∧ out.cmds = ir.cmds
            ∧ TmHasSort out .bool t
            ∧ Denotes assign (fun _ => .int 0)
                (.bool
                  (decide
                    (sendEntriesAllowed self dst stop (decodeNode ir assign c.n st))))
                out t))
    (request
      : ∀ mid,
          IrWF mid
          → IrExtends ir mid
          → ConsSortWF mid
          → Builds mid (Gen.makeAppendEntriesRequest c st dst endIndex)
              (fun out m =>
                ConsSortWF out
                ∧ out.cmds = mid.cmds
                ∧ MsgEnc out assign c.n m
                ∧ decodeMessage out assign c.n m
                  = .appendEntriesRequest
                      (Model.Node.makeAppendEntriesRequest (decodeNode ir assign c.n st)
                        dst stop)))
    : Builds ir ((Gen.sendEntries c self st dst endIndex).run {})
        (EncodedStep assign c.n self
          ((Model.Node.sendEntries (CCF.Capabilities.record self) self
              (decodeNode ir assign c.n st) dst stop).run
            {})) := by
  rw [Builds.congr (run_sendEntriesBuild ir c self dst st endIndex inside)]
  unfold sendEntriesBuild
  apply check.bind
  rintro mid g wm em ⟨sm, cmds, t, e⟩
  have go := guardE_encoded wm sm assign {} (boolEnc_literal mid assign true)
    (boolEnc_literal mid assign true) (boolEnc_fromDenotes t e) (SendsEnc.empty mid assign c.n) trivial trivial
  apply go.bind
  rintro guarded r wg eg ⟨sg, cmds', pc, unchanged, sends, ok, ev⟩
  let ext := em.trans eg
  apply (request guarded wg ext sg).bind
  rintro out msg wo eo ⟨so, cmds'', hmsg, decoded⟩
  unfold Builds
  rw [run_bind, sendE_run]
  let newEff : Eff := { r.2 with sends := r.2.sends.push (r.2.pc, dst, msg) }
  have pcEnc : TermEnc out assign .bool r.2.pc := by
    rw [pc]
    exact boolEnc_literal out assign true
  have send := sendE_preserves out assign c.n self dst hmsg inside pcEnc (sends.extends eo)
  rw [sendE_run] at send
  let total := ext.trans eo
  have hEnd := intEnc_fromDenotes (endSort.extends total) (endValue.extends total) (by omega : (0 : Int) ≤ stop)
  obtain ⟨encNext, decNext⟩ := setSentIndex_spec (enc.extends total) inside hEnd
  let state := decodeNode ir assign c.n st
  have endEq : (evalClosed out assign endIndex).asInt.toNat = stop := by
    rw [show evalClosed out assign endIndex = .int stop from (endValue.extends total).2]
    exact Int.toNat_natCast _
  have hnext : decodeNode out assign c.n { st with sent := st.sent.set! dst endIndex } =
      { state with sentIndex := CCF.Function.update state.sentIndex dst stop } := by
    rw [decNext, endEq, decodeNode_extends total assign enc]
  have allowed : evalClosed out assign newEff.ok =
      .bool (decide (sendEntriesAllowed self dst stop state)) := by
    have extension := ok.eval_extends eo
    have lit : evalClosed mid assign (.bool true) = .bool true := (Denotes.bool mid assign _ true).2
    change evalClosed out assign r.2.ok = _
    rw [extension, ev, lit, show evalClosed mid assign g = _ from e.2]
    rfl
  have previousEmpty : decodeSends out assign c.n self r.2 = [] := by
    change r.2.sends = #[] at unchanged
    simp [decodeSends, unchanged]
  refine ⟨
    wo,
    IrExtends.refl out,
    so,
    CmdsScoped.extends total (cmds''.trans (cmds'.trans cmds)) sc,
    encNext,
    send.1,
    ?_,
    ?_
  ⟩
  · rw [hnext]
    exact frontier
  · unfold StepSimulates
    rw [run_concrete_sendEntries]
    by_cases pass : sendEntriesAllowed self dst stop state
    · rw [ite_eq_left pass]
      refine ⟨by simpa only [decide_eq_true pass] using allowed, ?_, ?_⟩
      · rw [hnext]
        exact NodeStateEqOn.refl c.n _
      · rw [send.2, previousEmpty, pc, decoded]
        simp [evalClosed, evalTm.eq_1, IrVal.asBool]
    · rw [ite_eq_right pass]
      simpa only [decide_eq_false pass] using allowed

end

/-! ## AppendEntries request construction -/

private theorem Checked.sub {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {a b : Tm} (ha : TmHasSort ir .int a) (hb : TmHasSort ir .int b)
    : Checked ir (subT a b) (fun out t => TmHasSort out .int t) := by
  have emit := (Checked.mk wf ws .sub #[a,b] .int #[] (by simp [ha.closed,hb.closed]) rfl).mono
    (fun _ _ _ _ _ h => h.sorted)
  unfold subT
  by_cases eq : a = b
  · simp only [beq_iff_eq, eq, ite_true]
    exact Checked.pure wf ws rfl
  · simp only [beq_iff_eq, eq, ite_false]
    cases b with
    | int _ => exact Checked.addK wf ws ha _
    | bool _ | ref _ => exact emit

private theorem Checked.natSub {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {a b : Tm} (ha : TmHasSort ir .int a) (hb : TmHasSort ir .int b)
    : Checked ir (Gen.natSub a b) (fun out t => TmHasSort out .int t) := by
  unfold Gen.natSub
  apply (Checked.sub wf ws ha hb).bind
  intro mid d wm _ sm hd
  exact Checked.maxIntSort wm sm hd (b := .int 0) rfl

private theorem Checked.dropEncoded {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (l : SList) (enc : LogEnc ir assign n l)
    {k : Tm} (hk : IntEnc ir assign 0 k)
    : Checked ir (l.drop k)
        (fun out next =>
          LogEnc out assign n next
          ∧ decodeLog out assign n next
            = (decodeLog ir assign n l).drop (evalClosed ir assign k).asInt.toNat
          ∧ next.arrs = l.arrs) := by
  let amount := (evalClosed ir assign k).asInt.toNat
  let len := (evalClosed ir assign l.len).asInt.toNat
  let off := (evalClosed ir assign l.off).asInt
  let env : Nat → IrVal := fun _ => .int 0
  have ha : Denotes assign env (.int amount) ir k := hk.denotesNat
  have hn : Denotes assign env (.int len) ir l.len := enc.len.denotesNat
  have ho : Denotes assign env (.int off) ir l.off := enc.off.denotesInt
  have sem := SList_drop_spec wf len amount off assign hn ha ho enc.columns.closed
  have shape : Checked ir (l.drop k) (fun out next => IntEnc out assign 0 next.off ∧
      IntEnc out assign 0 next.len ∧
      FieldsEnc out assign ((Ctx.entrySrts ⟨n⟩).map Srt.arr) next.arrs ∧ next.arrs = l.arrs) := by
    unfold SList.drop
    apply ((Checked.minIntSort wf ws hk.1.1 enc.len.1.1).withSemantics
      (minT_spec wf assign env ha hn)).bind
    rintro mid m wm em sm ⟨ms, mv⟩
    apply ((Checked.add wm sm (enc.off.1.1.extends em) ms).withSemantics
      (addT_spec wm assign env (ho.extends em) mv)).bind
    rintro out offset wo eo so ⟨os, ov⟩
    let e := em.trans eo
    apply ((Checked.sub wo so (enc.len.1.1.extends e) (ms.extends eo)).withSemantics
      (subT_spec wo assign env (hn.extends e) (mv.extends eo))).bind
    rintro fin size wf' ef sf ⟨ds, dv⟩
    apply Checked.pure wf' sf
    have nonneg : 0 ≤ off := enc.off.2
    refine ⟨intEnc_fromDenotes (os.extends ef) (ov.extends ef) (by omega),
      intEnc_fromDenotes ds dv (by omega), enc.columns.extends (e.trans ef), rfl⟩
  apply (shape.withSemantics sem).mono
  rintro out next _ _ _ ⟨⟨hoff,hlen,fields,arrs⟩,rows⟩
  refine ⟨⟨hoff,hlen,fields,?_⟩,?_,arrs⟩
  · intro r hr
    rw [rows] at hr
    exact enc.masked r (List.mem_of_mem_drop hr)
  · simp only [decodeLog, rows, List.map_drop, amount]

private theorem Checked.messageEntriesEncoded {ir : Ir} (wf : IrWF ir)
    (ws : ConsSortWF ir) {n : Nat} {assign : Nat → IrVal} (l : SList)
    (enc : LogEnc ir assign n l) {p k : Tm} (hp : IntEnc ir assign 0 p)
    (hk : IntEnc ir assign 0 k)
    : Checked ir (Gen.messageEntries l p k)
        (fun out next =>
          LogEnc out assign n next
          ∧ decodeLog out assign n next
            = Model.Node.messageEntries (decodeLog ir assign n l)
                (evalClosed ir assign p).asInt.toNat
                (evalClosed ir assign k).asInt.toNat
          ∧ next.arrs = l.arrs) := by
  let prev := (evalClosed ir assign p).asInt.toNat
  let stop := (evalClosed ir assign k).asInt.toNat
  unfold Gen.messageEntries
  apply (Checked.dropEncoded wf ws l enc hp).bind
  rintro mid tail wm em sm ⟨hTail, rows, arrs⟩
  have sub := (Checked.natSub wm sm (hk.1.1.extends em) (hp.1.1.extends em)).withSemantics
    (natSub_spec wm stop prev assign (fun _ => .int 0) (hk.denotesNat.extends em)
      (hp.denotesNat.extends em))
  apply sub.bind
  rintro out width wo eo so ⟨sort, value⟩
  have den := Checked.takeEncoded wo so tail (hTail.extends eo)
    (intEnc_fromDenotes sort value (by omega))
  apply den.mono
  rintro fin result _ _ _ ⟨valid, relation, same⟩
  refine ⟨valid, ?_, same.trans arrs⟩
  have amt : (evalClosed out assign width).asInt.toNat = stop - prev := by
    rw [show evalClosed out assign width = .int (stop - prev : Nat) from value.2]
    exact Int.toNat_natCast _
  rw [relation, amt, decodeLog_extends eo assign hTail, rows]
  rfl

private def appendRequestHead (term prev prevTerm committed : Tm) (l : SList)
    : Array Tm :=
  #[
    .int TAG_AE,
    term,
    prev,
    prevTerm,
    committed,
    .bool false,
    .int 0,
    .int 0,
    .int 0,
    .bool false,
    l.off,
    l.len
  ]

private theorem run_mkAppendRequest (ir : Ir) (c : Ctx)
    (term prev prevTerm committed : Tm) (l : SList)
    : (Gen.mkMsg c TAG_AE term
        [(M_PREV, prev), (M_PREV_TERM, prevTerm), (M_PRIMARY_COMMIT, committed)]
        (some l)).run
        ir
      = ((appendRequestHead term prev prevTerm committed l ++ l.arrs), ir) := by
  unfold Gen.mkMsg appendRequestHead M_PREV M_PREV_TERM M_PRIMARY_COMMIT M_ENT_OFF M_ENT_LEN
  rfl

theorem mkAppendEntriesRequest_spec {ir : Ir} (wf : IrWF ir) (c : Ctx)
    (assign : Nat → IrVal) (term prev prevTerm committed : Tm) (l : SList)
    (ht : IntEnc ir assign 0 term) (hp : IntEnc ir assign 0 prev)
    (hpv : IntEnc ir assign 0 prevTerm) (hci : IntEnc ir assign 0 committed)
    (hl : LogEnc ir assign c.n l)
    : Builds ir
        (Gen.mkMsg c TAG_AE term
          [(M_PREV, prev), (M_PREV_TERM, prevTerm), (M_PRIMARY_COMMIT, committed)]
          (some l))
        (fun out msg =>
          out = ir
          ∧ MsgEnc out assign c.n msg
          ∧ decodeMessage out assign c.n msg
            = .appendEntriesRequest
                {
                  term := (evalClosed ir assign term).asInt.toNat
                  prevLogIndex := (evalClosed ir assign prev).asInt.toNat
                  prevLogTerm := (evalClosed ir assign prevTerm).asInt.toNat
                  primaryCommit := (evalClosed ir assign committed).asInt.toNat
                  entries := decodeLog ir assign c.n l
                }) := by
  rw [Builds.congr (run_mkAppendRequest ir c term prev prevTerm committed l)]
  let head := appendRequestHead term prev prevTerm committed l
  let msg := head ++ l.arrs
  have size : head.size = M_ENTS := rfl
  have fields := voteReply_fields head l.arrs size
  have slot (i : Nat) (hi : i < M_ENTS) : msg[i]! = head[i]! := by
    have h1 : i < head.size := size ▸ hi
    have h2 : i < msg.size := by simp [msg]; omega
    rw [getElem!_pos msg i h2, getElem!_pos head i h1]
    simp [msg, h1]
  have body : Gen.msgEntries msg = l := by
    unfold Gen.msgEntries
    rw [fields.2, slot M_ENT_OFF (by decide), slot M_ENT_LEN (by decide)]
    cases l
    rfl
  apply Builds.pure wf
  refine ⟨rfl, ?_, ?_⟩
  · refine ⟨?_, ?_, ?_, ?_, body.symm ▸ hl⟩
    · rw [fields.1]
      refine ⟨rfl, ?_⟩
      intro i hi
      have cases : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨
          i = 6 ∨ i = 7 ∨ i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 := by
        have : i < 12 := hi
        omega
      rcases cases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
      all_goals first
        | exact ht.1
        | exact hp.1
        | exact hpv.1
        | exact hci.1
        | exact hl.off.1
        | exact hl.len.1
        | exact (intEnc_literal ir assign (Int.le_refl 0)).1
        | exact boolEnc_literal ir assign false
    · rw [slot M_TAG (by decide)]
      exact intEnc_literal ir assign (Int.le_refl 0)
    · rw [slot M_TAG (by decide)]
      change (evalClosed ir assign (.int TAG_AE)).asInt ≤ 6
      rw [show evalClosed ir assign (.int TAG_AE) = .int TAG_AE from (Denotes.int ir assign _ _).2]
      decide
    · intro i hi
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hi
      rcases hi with rfl | rfl | rfl | rfl | rfl | rfl | rfl
      all_goals rw [slot _ (by decide)]
      all_goals first | exact ht | exact hp | exact hpv | exact hci | exact intEnc_literal ir assign (Int.le_refl 0)
  · unfold decodeMessage
    dsimp only
    rw [slot M_TAG (by decide), slot M_TERM (by decide), slot M_PREV (by decide),
      slot M_PREV_TERM (by decide), slot M_PRIMARY_COMMIT (by decide), body]
    have tag : evalClosed ir assign head[M_TAG]! = .int TAG_AE := (Denotes.int ir assign _ _).2
    rw [tag]
    rfl

private theorem peerNat (ir : Ir) (assign : Nat → IrVal) (xs : Array Tm)
    {i : Nat} (hi : i < xs.size)
    : (xs[i]?.map (fun v => (evalClosed ir assign v).asInt.toNat)).getD 0
      = (evalClosed ir assign xs[i]!).asInt.toNat := by
  rw [getElem?_pos xs i hi, getElem!_pos xs i hi]
  rfl

section
attribute [local irreducible] Gen.termAt Gen.messageEntries Gen.mkMsg

theorem makeAppendEntriesRequest_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (c : Ctx) (assign : Nat → IrVal) {st : SNode} (enc : NodeEnc ir assign c.n st)
    (dst : Nat) (hd : dst < c.n) {limit : Tm} (ht : IntEnc ir assign 0 limit)
    : Builds ir (Gen.makeAppendEntriesRequest c st dst limit)
        (fun out msg =>
          ConsSortWF out
          ∧ out.cmds = ir.cmds
          ∧ MsgEnc out assign c.n msg
          ∧ decodeMessage out assign c.n msg
            = .appendEntriesRequest
                (Model.Node.makeAppendEntriesRequest (decodeNode ir assign c.n st) dst
                  (evalClosed ir assign limit).asInt.toNat)) := by
  let p := st.sent[dst]!
  let state := decodeNode ir assign c.n st
  let stop := (evalClosed ir assign limit).asInt.toNat
  let prev := state.sentIndex dst
  have within : dst < st.sent.size := enc.sentSize.symm ▸ hd
  have hp : IntEnc ir assign 0 p := by
    unfold p
    rw [getElem!_pos st.sent dst within]
    exact enc.sent _ (Array.getElem_mem within)
  have hpv : (evalClosed ir assign p).asInt.toNat = prev := (peerNat ir assign st.sent within).symm
  have den : Denotes assign (fun _ => .int 0) (.int prev) ir p := by
    rw [← hpv]
    exact hp.denotesNat
  unfold Gen.makeAppendEntriesRequest
  have previousTerm := (Checked.termAt wf ws st.log enc.log hp.1.1).withSemantics
    (termAt_spec wf assign enc.log den)
  apply Builds.bind previousTerm
  rintro mid pt wm em ⟨sm, cmds, typed, value⟩
  have entries := Checked.messageEntriesEncoded wm sm st.log (enc.log.extends em) (hp.extends em) (ht.extends em)
  apply Builds.bind entries
  rintro out batch wo eo ⟨so, cmds', batchEnc, batchVal, _⟩
  let ext := em.trans eo
  have pv := intEnc_fromDenotes (typed.extends eo) (value.extends eo)
    (show (0 : Int) ≤ ↑(Model.Node.termAt (decodeLog ir assign c.n st.log) prev) by omega)
  have reply := mkAppendEntriesRequest_spec wo c assign st.ct p pt st.ci batch
    (enc.ct.extends ext) (hp.extends ext) pv (enc.ci.extends ext) batchEnc
  apply reply.mono
  intro fin m _ _ h
  obtain ⟨sameIr, hmsg, hdec⟩ := h
  subst fin
  refine ⟨so,cmds'.trans cmds,hmsg,?_⟩
  have same := decodeNode_extends ext assign enc
  have localTerm : (evalClosed out assign st.ct).asInt.toNat = state.currentTerm :=
    congrArg NodeState.currentTerm same
  have commit : (evalClosed out assign st.ci).asInt.toNat = state.commitIndex :=
    congrArg NodeState.commitIndex same
  have localPrev : (evalClosed out assign p).asInt.toNat = prev := by
    unfold evalClosed
    rw [evalTm_extends ext assign (fun _ => .int 0) p hp.1.1.closed]
    exact hpv
  have term : (evalClosed out assign pt).asInt.toNat = Model.Node.termAt state.log prev := by
    rw [show evalClosed out assign pt = _ from (value.extends eo).2]
    exact Int.toNat_natCast _
  have log : decodeLog out assign c.n batch = Model.Node.messageEntries state.log prev stop := by
    unfold evalClosed at batchVal
    rw [evalTm_extends em assign (fun _ => .int 0) p hp.1.1.closed,
      evalTm_extends em assign (fun _ => .int 0) limit ht.1.1.closed,
      decodeLog_extends em assign enc.log] at batchVal
    change decodeLog out assign c.n batch =
      Model.Node.messageEntries state.log (evalClosed ir assign p).asInt.toNat stop at batchVal
    rwa [hpv] at batchVal
  rw [hdec, localTerm, commit, localPrev, term, log]
  rfl

end

private theorem Builds.closedMask {ir : Ir} {assign : Nat → IrVal} (l : SFiltered)
    (x : Int) (b : Bool)
    (h : Builds ir (l.mask (.int x)) (Denotes assign (fun _ => .int 0) (.bool b)))
    : evalMasked ir assign l x = b := by
  unfold Builds at h
  unfold evalMasked
  generalize (l.mask (.int x)).run ir = built at h ⊢
  obtain ⟨t,out⟩ := built
  exact congrArg IrVal.asBool h.2.2.2

private theorem rawRow_extends {a b : Ir} (ext : IrExtends a b) (assign : Nat → IrVal)
    (arrs : Array Tm) (hc : ∀ t ∈ arrs, TmClosed a t) (x : Int)
    : rawRow b assign arrs x = rawRow a assign arrs x := by
  unfold rawRow
  apply Array.map_congr_left
  intro t ht
  unfold evalClosed
  rw [evalTm_extends ext assign _ t (hc t ht)]

private def historyMaskValue (ir : Ir) (assign : Nat → IrVal) (log : SList) (x : Int)
    : Bool :=
  decide (x < (evalClosed ir assign log.len).asInt)
  && ((rawRow ir assign log.arrs ((evalClosed ir assign log.off).asInt + x))[E_HAS_CFG
        ]!).asBool

private theorem historyMask_extends {a b : Ir} (ext : IrExtends a b)
    (assign : Nat → IrVal) {n : Nat} {log : SList} (h : LogEnc a assign n log) (x : Int)
    : historyMaskValue b assign log x = historyMaskValue a assign log x := by
  unfold historyMaskValue
  rw [h.len.1.eval_extends ext, h.off.1.eval_extends ext,
    rawRow_extends ext assign _ h.columns.closed]

private theorem historyMask_den {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {l : SList} (hl : LogEnc ir assign n l) (scope : LogScoped ir l) (x : Int)
    : evalMasked ir assign (Gen.configurationHistory ⟨n⟩ l) x
      = historyMaskValue ir assign l x := by
  apply Builds.closedMask
  exact configurationMask_spec wf assign _ hl scope (Denotes.int ir assign _ x)

section
attribute [local irreducible] Gen.configurationHistory SFiltered.filter

private theorem filteredHistoryMask_den {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {l : SList} (hl : LogEnc ir assign n l) (scope : LogScoped ir l) {ci : Tm}
    {commit : Int} (hc : Denotes assign (fun _ => .int 0) (.int commit) ir ci) (x : Int)
    : evalMasked ir assign
        ((Gen.configurationHistory ⟨n⟩ l).filter (fun cfg => le cfg[C_INDEX]! ci)) x
      = (historyMaskValue ir assign l x && decide (x + 1 ≤ commit)) := by
  let env : Nat → IrVal := fun _ => .int 0
  let f := (Gen.configurationHistory ⟨n⟩ l).filter (fun cfg => le cfg[C_INDEX]! ci)
  let bit := historyMaskValue ir assign l x && decide (x+1 ≤ commit)
  have h : Builds ir (f.mask (.int x)) (Denotes assign env (.bool bit)) :=
    configurationCount_wire wf assign env hl scope (Denotes.int ir assign env x) hc
  exact Builds.closedMask (ir := ir) (assign := assign) f x bit h

end

private theorem binder_eval_at {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    {vs : Array Tm} (hb : BinderTerms ir vs) {k : Tm} (hk : k ∈ vs) (x : Int)
    : Denotes assign (bindValue env (bvarId k) (.int x)) (.int x) ir k := by
  obtain ⟨id, eq, closed, value⟩ :=
    hb.eval wf hk assign (bindValue env (bvarId k) (.int x))
  exact ⟨closed, by simpa [eq, bindValue, bvarId] using value⟩

private theorem Builds.bindMask {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    (m : Tm → GM Tm) (value : Int → Bool) (payload : Tm)
    (step
      : ∀ mid k x,
          IrWF mid
          → IrExtends ir mid
          → Denotes assign (bindValue env (bvarId k) (.int x)) (.int x) mid k
          → Builds mid (m k)
              (Denotes assign (bindValue env (bvarId k) (.int x)) (.bool (value x))))
    : Builds ir (binders #[.int] fun vs => do return (vs[0]!, ← m vs[0]!, payload))
        (fun out (k,c,t) =>
          TmClosed out k
          ∧ TmClosed out c
          ∧ t = payload
          ∧ ∀ x,
              (evalTm out assign (bindValue env (bvarId k) (.int x)) c).asBool
              = value x) := by
  let post (out : Ir) (r : Tm × Tm × Tm) := TmClosed out r.1 ∧ TmClosed out r.2.1 ∧ r.2.2 = payload ∧
    ∀ x, (evalTm out assign (bindValue env (bvarId r.1) (.int x)) r.2.1).asBool = value x
  have h := binders_spec wf #[.int] (fun vs => do return (vs[0]!, ← m vs[0]!, payload)) post
  apply Builds.mono (h ?_)
  · intro out values _ _ h
    exact h.2
  · intro mid vs wm em hb width _
    let k := vs[0]!
    have hidx : 0 < vs.size := by simp [width]
    have mem : k ∈ vs := by
      change vs[0]! ∈ vs
      rw [getElem!_pos vs 0 hidx]
      exact Array.getElem_mem hidx
    have hw (x : Int) : Builds mid (m k)
        (Denotes assign (bindValue env (bvarId k) (.int x)) (.bool (value x))) :=
      step mid k x wm em (binder_eval_at wm assign env hb mem x)
    apply (Builds.all _ hw 0).bind
    intro out bit wo eo hbit
    apply Builds.pure wo
    refine ⟨(binder_eval_at wm assign env hb mem 0).1.mono eo.1, (hbit 0).1, rfl, ?_⟩
    intro x
    change (evalTm { out with depth := ir.depth } assign (bindValue env (bvarId k) (.int x)) bit).asBool = _
    rw [evalTm_same_nodes (show ({ out with depth := ir.depth } : Ir).nodes = out.nodes from rfl),
      (hbit x).2]
    rfl

private theorem Builds.bindIndex {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    (m : Tm → GM Tm) (pred : Int → Bool)
    (step
      : ∀ mid k x,
          IrWF mid
          → IrExtends ir mid
          → Denotes assign (bindValue env (bvarId k) (.int x)) (.int x) mid k
          → Builds mid (m k)
              (Denotes assign (bindValue env (bvarId k) (.int x)) (.bool (pred x))))
    : Builds ir (binders #[.int] fun vs => do return (vs[0]!, ← m vs[0]!, vs[0]!))
        (fun out (k,c,t) =>
          TmClosed out k
          ∧ TmClosed out c
          ∧ TmClosed out t
          ∧ (∀ x,
              (evalTm out assign (bindValue env (bvarId k) (.int x)) c).asBool = pred x)
          ∧ ∀ x, evalTm out assign (bindValue env (bvarId k) (.int x)) t = .int x) := by
  let post (out : Ir) (r : Tm × Tm × Tm) :=
    TmClosed out r.1 ∧ TmClosed out r.2.1 ∧ TmClosed out r.2.2 ∧
      (∀ x, (evalTm out assign (bindValue env (bvarId r.1) (.int x)) r.2.1).asBool = pred x) ∧
      ∀ x, evalTm out assign (bindValue env (bvarId r.1) (.int x)) r.2.2 = .int x
  have built := binders_spec wf #[.int] (fun vs => do return (vs[0]!, ← m vs[0]!, vs[0]!)) post
  apply (built ?_).mono
  · intro out vals _ _ hv
    exact hv.2
  · intro mid vs wm em hb width _
    let k := vs[0]!
    have hidx : 0 < vs.size := by simp [width]
    have mem : k ∈ vs := by
      change vs[0]! ∈ vs
      rw [getElem!_pos vs 0 hidx]
      exact Array.getElem_mem hidx
    let idx (x : Int) := binder_eval_at wm assign env hb mem x
    have each (x : Int) : Builds mid (m k)
        (Denotes assign (bindValue env (bvarId k) (.int x)) (.bool (pred x))) :=
      step mid k x wm em (idx x)
    apply (Builds.all _ each 0).bind
    intro out bit wo eo hbit
    apply Builds.pure wo
    have eq : ({ out with depth := ir.depth } : Ir).nodes = out.nodes := rfl
    refine ⟨(idx 0).1.mono eo.1,(hbit 0).1,(idx 0).1.mono eo.1,?_,?_⟩
    · intro x
      change (evalTm { out with depth := ir.depth } assign (bindValue env (bvarId k) (.int x)) bit).asBool = _
      rw [evalTm_same_nodes eq, (hbit x).2]
      rfl
    · intro x
      change evalTm { out with depth := ir.depth } assign (bindValue env (bvarId k) (.int x)) k = _
      rw [evalTm_same_nodes eq]
      exact ((idx x).extends eo).2

section
attribute [local irreducible] Gen.configurationHistory SFiltered.filter

private theorem committedHistoryCount_den {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {l : SList} (hl : LogEnc ir assign n l) (scope : LogScoped ir l)
    {ci : Tm} {commit : Nat} (hc : Denotes assign (fun _ => .int 0) (.int commit) ir ci)
    (free : BinderFree ir ci)
    (hf
      : TmClosed ir
          ((Gen.configurationHistory ⟨n⟩ l).filter (fun cfg => le cfg[C_INDEX]! ci)).hi)
    : Builds ir
        (((Gen.configurationHistory ⟨n⟩ l).filter
            (fun cfg => le cfg[C_INDEX]! ci)).length)
        (Denotes assign (fun _ => .int 0)
          (.int
            (evalSFiltered ir assign
              ((Gen.configurationHistory ⟨n⟩ l).filter
                (fun cfg => le cfg[C_INDEX]! ci))).length)) := by
  let env : Nat → IrVal := fun _ => .int 0
  let hist := Gen.configurationHistory ⟨n⟩ l
  let f := hist.filter fun cfg => le cfg[C_INDEX]! ci
  let val (x : Int) := historyMaskValue ir assign l x && decide (x + 1 ≤ (commit : Int))
  have body : Builds ir (binders #[.int] fun vs => do return (vs[0]!, ← f.mask vs[0]!, SmtAst.Atom.int 1))
      (fun out (k,c,t) => TmClosed out k ∧ TmClosed out c ∧ t = .int 1 ∧
        ∀ x, (evalTm out assign (bindValue env (bvarId k) (.int x)) c).asBool = val x) := by
    apply Builds.bindMask wf assign env (fun k => f.mask k) val _
    intro mid k x wm ext hv
    let bent := bindValue env (bvarId k) (.int x)
    have hcv : Denotes assign bent (.int commit) mid ci :=
      ⟨(hc.extends ext).1, ((free.extends ext).2 assign bent).trans (hc.extends ext).2⟩
    have h := configurationCount_wire wm assign bent (hl.extends ext) (scope.extends ext) hv hcv
    change Builds mid (f.mask k)
      (Denotes assign bent (.bool (historyMaskValue mid assign l x && decide (x+1 ≤ (commit : Int))))) at h
    rw [historyMask_extends ext assign hl x] at h
    exact h
  have eval (x : Int) : evalMasked ir assign f x = val x :=
    filteredHistoryMask_den wf assign hl scope hc x
  apply SFiltered_length_spec f assign hf
  apply body.mono
  rintro out ⟨k,c,t⟩ _ _ ⟨h1,h2,h3,h4⟩
  exact ⟨h1,h2,h3,fun x => (h4 x).trans (eval x).symm⟩

end

private theorem configurationElem_den {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {l : SList} (hl : LogEnc ir assign n l) (scope : LogScoped ir l) (x : Int)
    : evalFilteredElem ir assign (Gen.configurationHistory ⟨n⟩ l) x
      = #[.int (x + 1)]
        ++ (rawRow ir assign l.arrs ((evalClosed ir assign l.off).asInt + x)).extract
            E_CFG_START (E_RC_START n) := by
  have h := configurationElem_spec wf assign (fun _ => .int 0) hl scope
    (Denotes.int ir assign (fun _ => .int 0) x)
  unfold Builds at h
  unfold evalFilteredElem
  generalize ((Gen.configurationHistory ⟨n⟩ l).elem (.int x)).run ir = built at h ⊢
  obtain ⟨ts,out⟩ := built
  exact h.2.2.2

theorem committedConfigurations_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {log : SList} {ci : Tm} {commit : Nat}
    (hl : LogEnc ir assign n log) (sc : LogScoped ir log)
    (hc : Denotes assign (fun _ => .int 0) (.int commit) ir ci)
    : (evalSFiltered ir assign
        ((Gen.configurationHistory ⟨n⟩ log).filter (fun cfg => le cfg[C_INDEX]! ci))).map
        (decodeConfiguration n)
      = (Model.Node.configurationHistory (decodeLog ir assign n log)).filter
          (fun cfg => cfg.index ≤ commit) := by
  let cfg := Gen.configurationHistory ⟨n⟩ log
  let f := cfg.filter fun r => le r[C_INDEX]! ci
  have shape :
      evalSFiltered ir assign f =
      (evalSFiltered ir assign cfg).filter (fun row => (decodeConfiguration n row).index ≤ commit) := by
    unfold evalSFiltered
    have same : evalClosed ir assign f.hi = evalClosed ir assign cfg.hi := rfl
    rw [same]
    have len : evalClosed ir assign cfg.hi = .int (evalClosed ir assign log.len).asInt.toNat :=
      hl.len.denotesNat.2
    rw [len]
    simp only [IrVal.asInt, fold_zero_indices, List.filter_map, List.map_map,
      List.filter_filter, Function.comp_def]
    congr 1
    apply List.filter_congr
    intro i hi
    have a : evalMasked ir assign f (i : Int) =
        (historyMaskValue ir assign log i && decide ((i : Int)+1 ≤ (commit : Int))) :=
      filteredHistoryMask_den wf assign hl sc hc i
    have b : evalMasked ir assign cfg (i : Int) = historyMaskValue ir assign log i :=
      historyMask_den wf assign hl sc i
    have row : evalFilteredElem ir assign cfg (i : Int) =
        configRow n (i+1) (rawRow ir assign log.arrs ((evalClosed ir assign log.off).asInt + i)) :=
      configurationElem_den wf assign hl sc i
    rw [a,b,row,declaration_configIndex, Bool.and_comm]
    have compare : decide ((i : Int)+1 ≤ (commit : Int)) = decide (i+1 ≤ commit) := by
      rw [Bool.eq_iff_iff, decide_eq_true_eq, decide_eq_true_eq]
      omega
    rw [compare]
  change (evalSFiltered ir assign f).map _ = _
  rw [shape, ← configurationHistory_spec wf assign hl sc, List.filter_map]
  rfl

private theorem pairBinder_eval {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    {vs : Array Tm} (hb : BinderTerms ir vs) {k a : Tm}
    (hk : k ∈ vs) (ha : a ∈ vs) (dist : k ≠ a) (x : Int) (v : IrVal)
    : let b := bindValue (bindValue env (bvarId k) (.int x)) (bvarId a) v
      Denotes assign b (.int x) ir k ∧ Denotes assign b v ir a := by
  let e := bindValue (bindValue env (bvarId k) (.int x)) (bvarId a) v
  obtain ⟨i, hi, hClosed, hValue⟩ := hb.eval wf hk assign e
  obtain ⟨j, hj, aClosed, aValue⟩ := hb.eval wf ha assign e
  have different : i ≠ j := by
    intro eq
    apply dist
    rw [hi, hj, eq]
  refine ⟨⟨hClosed, ?_⟩, ⟨aClosed, ?_⟩⟩
  · rw [hValue]
    simp [e, hi, hj, bvarId, bindValue, different]
  · rw [aValue]
    simp [e, hj, bvarId, bindValue]

private theorem Builds.twoBinders {α : Type} {ir : Ir} (wf : IrWF ir)
    (body : Array Tm → GM α) (post : Ir → α → Prop)
    (after
      : ∀ mid vs,
          IrWF mid
          → IrExtends ir mid
          → BinderTerms mid vs
          → vs.size = 2
          → vs[0]! ≠ vs[1]!
          → Builds mid (body vs) (fun out a => post { out with depth := ir.depth } a))
    : Builds ir (binders #[.int,.int] body) post := by
  have normalize : (binders #[.int,.int] body).run ir = ((do
      let a ← Gen.mk .bvar #[.int ir.depth, .bool false] .int
      let b ← Gen.mk .bvar #[.int ((ir.depth : Int)+1), .bool false] .int
      modify fun w => { w with depth := ir.depth + 2 }
      let r ← body #[a,b]
      modify fun w => { w with depth := ir.depth }
      return r) : GM α).run ir := by
    unfold binders
    rw [run_bind, run_get]
    simp [List.range'_succ, show (Srt.int == Srt.bool) = false from rfl]
  rw [Builds.congr normalize]
  let argsA : Array Tm := #[.int ir.depth, .bool false]
  let argsB : Array Tm := #[.int ((ir.depth : Int)+1), .bool false]
  apply (mk_builds wf .bvar argsA .int #[] (by simp [argsA,TmBelow])).bind
  rintro mid a wm em ⟨i, hi, rfl, hop, ha, _⟩
  apply (mk_builds wm .bvar argsB .int #[] (by simp [argsB,TmBelow])).bind
  rintro mid' b wm' em' ⟨j, hj, rfl, op, args, _⟩
  have i' := Nat.lt_of_lt_of_le hi em'.1
  have ni := em'.node hi
  have different : (.ref i : Tm) ≠ .ref j := by
    intro contra
    have same := SmtAst.Atom.ref.inj contra
    subst j
    rw [ni, ha] at args
    have v := congrArg (fun ts : Array Tm => ts[0]!) args
    have val := SmtAst.Atom.int.inj (show (.int (ir.depth : Int) : Tm) =
      .int ((ir.depth : Int)+1) from v)
    omega
  let target : Ir := { mid' with depth := ir.depth + 2 }
  have changeDepth : Builds mid' (modify fun w => { w with depth := ir.depth + 2 })
      (fun out _ => out = target) :=
    ⟨wm', IrExtends.refl mid', rfl⟩
  apply changeDepth.bind
  rintro ft _ wt et rfl
  have terms : BinderTerms target #[.ref i,.ref j] := by
    intro t ht
    simp only [Array.mem_def, List.mem_cons, List.not_mem_nil, or_false] at ht
    rcases ht with rfl | rfl
    · exact ⟨i, i', rfl, (congrArg Node.op ni).trans hop⟩
    · exact ⟨j, hj, rfl, op⟩
  apply (after target _ wt (em.trans (em'.trans et)) terms rfl (by exact different)).bind
  intro out r wo _ result
  exact ⟨wo, IrExtends.refl out, result⟩

private theorem evalScan_congrInt (f g : Int → IrVal → IrVal) (init : Int) (pos : Int)
    (h : ∀ i v : Int, f i (.int v) = g i (.int v))
    (hg : ∀ i v : Int, ∃ z, g i (.int v) = .int z)
    : evalScan (.int init) f pos = evalScan (.int init) g pos := by
  unfold evalScan
  split
  · rfl
  · generalize pos.toNat = n
    have all (n : Nat) : evalScan.go (.int init) f n = evalScan.go (.int init) g n ∧
        ∃ v, evalScan.go (.int init) g n = .int v := by
      induction n with
      | zero => exact ⟨rfl,init,rfl⟩
      | succ n ih =>
          obtain ⟨same,v,hv⟩ := ih
          rw [evalScan.go.eq_2, evalScan.go.eq_2, same, hv, h]
          exact ⟨rfl, hg _ _⟩
    exact (all n).1

private theorem intScan_den {ir : Ir} (assign env : Nat → IrVal)
    (step : Tm → Tm → GM Tm) (f : Int → Int → Int)
    (hbody
      : Builds ir
          (binders #[.int,.int]
            fun vs => do return (vs[0]!, vs[1]!, ← step vs[0]! vs[1]!))
          (fun out (k,a,t) =>
            TmClosed out k
            ∧ TmClosed out a
            ∧ TmClosed out t
            ∧ ∀ (i v : Int),
                evalTm out assign
                  (bindValue (bindValue env (bvarId k) (.int i)) (bvarId a) (.int v)) t
                = .int (f i v)))
    : Builds ir (scan .int (.int 0) step)
        (Denotes assign env
          (.arr (evalScan (.int 0) fun i v => .int (f i v.asInt)))) := by
  unfold scan
  apply hbody.bind
  rintro out ⟨k,a,t⟩ wo ext ⟨hk,ha,ht,eq⟩
  apply mk_denotes wo .scan #[k,a,.int 0,t] (.arr .int) #[bvarId k,bvarId a]
    (by simp [hk,ha,ht,TmBelow])
  intro id
  simp [evalOp, evalTm.eq_2]
  funext p
  apply evalScan_congrInt _ _ 0 p
  · intro i v
    change evalTm out assign
      (bindValue (bindValue env (bvarId k) (.int i)) (bvarId a) (.int v)) t = .int (f i v)
    exact eq i v
  · intro i v
    exact ⟨_,rfl⟩

private theorem configurationRanks_den {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    {n : Nat} {l : SList} (hl : LogEnc ir assign n l) (scope : LogScoped ir l)
    : Builds ir (Gen.configurationHistory ⟨n⟩ l).ranks
        (Denotes assign env
          (.arr
            fun x =>
              .int
                (prefixRank (evalMasked ir assign (Gen.configurationHistory ⟨n⟩ l))
                  x))) := by
  let hist := Gen.configurationHistory ⟨n⟩ l
  let compute (k acc : Tm) : GM Tm := do
    let bit ← hist.mask (← addK k (-1))
    addT acc (← boolInt bit)
  let post (out : Ir) (r : Tm × Tm × Tm) :=
    TmClosed out r.1 ∧ TmClosed out r.2.1 ∧ TmClosed out r.2.2 ∧
      ∀ (i v : Int), evalTm out assign
        (bindValue (bindValue env (bvarId r.1) (.int i)) (bvarId r.2.1) (.int v)) r.2.2 =
        .int (v + if evalMasked ir assign hist (i-1) then 1 else 0)
  have step (mid : Ir) (k acc : Tm) (wm : IrWF mid) (em : IrExtends ir mid)
      (i v : Int)
      (hk : Denotes assign (bindValue (bindValue env (bvarId k) (.int i)) (bvarId acc) (.int v))
        (.int i) mid k)
      (ha : Denotes assign (bindValue (bindValue env (bvarId k) (.int i)) (bvarId acc) (.int v)) (.int v) mid acc) :
      Builds mid (compute k acc) (Denotes assign
        (bindValue (bindValue env (bvarId k) (.int i)) (bvarId acc) (.int v))
        (.int (v + if evalMasked ir assign hist (i-1) then 1 else 0))) := by
    let bound := bindValue (bindValue env (bvarId k) (.int i)) (bvarId acc) (.int v)
    have cmp : evalMasked ir assign hist (i-1) = historyMaskValue ir assign l (i+(-1)) := by
      exact historyMask_den wf assign hl scope (i-1)
    unfold compute
    apply (addK_spec wm assign bound hk (-1)).bind
    intro next pos wn en hp
    let ex := em.trans en
    have mask := configurationMask_spec wn assign bound (hl.extends ex) (scope.extends ex) hp
    change Builds next (hist.mask pos) (Denotes assign bound
      (.bool (historyMaskValue next assign l (i+(-1))))) at mask
    rw [historyMask_extends ex assign hl, ← cmp] at mask
    apply mask.bind
    intro mid' test wm' em' ht
    have val := boolInt_spec wm' ht.1 assign bound
    rw [ht.2, IrVal.asBool] at val
    apply val.bind
    intro out bit wo eo hbit
    exact addT_spec wo assign bound (ha.extends (en.trans (em'.trans eo))) hbit
  have body : Builds ir
      (binders #[.int,.int] fun vs => do
        let bit ← hist.mask (← addK vs[0]! (-1))
        let t ← addT vs[1]! (← boolInt bit)
        return (vs[0]!, vs[1]!, t)) post := by
    apply Builds.twoBinders wf _ post
    intro mid vs wm em hb width neq
    let k := vs[0]!
    let a := vs[1]!
    have hk : k ∈ vs := by
      change vs[0]! ∈ vs
      rw [getElem!_pos vs 0 (by omega)]
      exact Array.getElem_mem (by omega)
    have ha : a ∈ vs := by
      change vs[1]! ∈ vs
      rw [getElem!_pos vs 1 (by omega)]
      exact Array.getElem_mem (by omega)
    have runs (x : Int × Int) : Builds mid (compute k a) (Denotes assign
        (bindValue (bindValue env (bvarId k) (.int x.1)) (bvarId a) (.int x.2))
        (.int (x.2 + if evalMasked ir assign hist (x.1-1) then 1 else 0))) := by
      obtain ⟨idx, acc⟩ := pairBinder_eval wm assign env hb hk ha neq x.1 (.int x.2)
      exact step mid k a wm em x.1 x.2 idx acc
    have normalize : ((do
        let bit ← hist.mask (← addK vs[0]! (-1))
        let t ← addT vs[1]! (← boolInt bit)
        return (vs[0]!, vs[1]!, t)) : GM (Tm × Tm × Tm)).run mid =
      ((do let t ← compute k a; return (k,a,t)) : GM (Tm × Tm × Tm)).run mid := by
      simp only [compute, bind_assoc, k,a]
    rw [Builds.congr normalize]
    apply (Builds.all _ runs (0,0)).bind
    intro out t wo eo den
    have ⟨kx, ax⟩ := pairBinder_eval wm assign env hb hk ha neq 0 (.int 0)
    apply Builds.pure wo
    refine ⟨kx.1.mono eo.1,ax.1.mono eo.1,(den (0,0)).1,?_⟩
    intro i v
    change evalTm { out with depth := ir.depth } assign
      (bindValue (bindValue env (bvarId k) (.int i)) (bvarId a) (.int v)) t = _
    rw [evalTm_same_nodes (show ({ out with depth := ir.depth } : Ir).nodes = out.nodes from rfl)]
    exact (den (i,v)).2
  have built := intScan_den assign env compute
    (fun i v => v + if evalMasked ir assign hist (i-1) then 1 else 0)
    (by simpa only [compute, bind_assoc, post] using body)
  unfold SFiltered.ranks
  apply built.mono
  intro out t _ _ ht
  refine ⟨ht.1,ht.2.trans ?_⟩
  exact congrArg IrVal.arr (funext (evalScan_prefixRank (evalMasked ir assign hist)))

private theorem configurationRanks_frame {a b : Ir} (wa : IrWF a) (wb : IrWF b)
    (ext : IrExtends a b) (assign env : Nat → IrVal) {n : Nat} {log : SList}
    (hl : LogEnc a assign n log) (scope : LogScoped a log)
    : Builds b (Gen.configurationHistory ⟨n⟩ log).ranks
        (Denotes assign env
          (.arr
            fun x =>
              .int
                (prefixRank (evalMasked a assign (Gen.configurationHistory ⟨n⟩ log))
                  x))) := by
  have mask : evalMasked b assign (Gen.configurationHistory ⟨n⟩ log) =
      evalMasked a assign (Gen.configurationHistory ⟨n⟩ log) := by
    funext x
    rw [historyMask_den wb assign (hl.extends ext) (scope.extends ext),
      historyMask_den wa assign hl scope, historyMask_extends ext assign hl]
  have h := configurationRanks_den wb assign env (hl.extends ext) (scope.extends ext)
  rwa [mask] at h

section
attribute [local irreducible] SFiltered.ranks SFiltered.length

theorem activeConfigurations_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {log : SList} (hl : LogEnc ir assign n log) (scope : LogScoped ir log)
    {ci : Tm} {commit : Nat} (hc : Denotes assign (fun _ => .int 0) (.int commit) ir ci)
    (free : BinderFree ir ci)
    : Builds ir (Gen.activeConfigurations ⟨n⟩ log ci)
        (fun out f =>
          (evalSFiltered out assign f).map (decodeConfiguration n)
          = Model.Node.activeConfigurations (decodeLog ir assign n log) commit) := by
  let hist := Gen.configurationHistory ⟨n⟩ log
  let f := hist.filter fun cfg => le cfg[C_INDEX]! ci
  let committed := ((Model.Node.configurationHistory (decodeLog ir assign n log)).filter
    (fun cfg => cfg.index ≤ commit)).length
  have count : (evalSFiltered ir assign f).length = committed := by
    have h := congrArg List.length (committedConfigurations_spec wf assign hl scope hc)
    rw [List.length_map] at h
    exact h
  have hlen : Builds ir f.length (Denotes assign (fun _ => .int 0) (.int committed)) := by
    have h := committedHistoryCount_den wf assign hl scope hc free
      (show TmClosed ir f.hi from hl.len.1.1.closed)
    rwa [count] at h
  unfold Gen.activeConfigurations
  apply hlen.bind
  intro mid k wm em hk
  apply (natSub_spec wm committed 1 assign (fun _ => .int 0) hk
          (Denotes.int mid assign _ 1)).bind
  intro out drop wo eo hdrop
  apply Builds.pure wo
  let ext := em.trans eo
  have masks (x : Int) : Builds out (hist.mask (.int x))
      (Denotes assign (fun _ => .int 0) (.bool (evalMasked out assign hist x))) := by
    rw [historyMask_den wo assign (hl.extends ext) (scope.extends ext)]
    exact configurationMask_spec wo assign _ (hl.extends ext) (scope.extends ext) (Denotes.int out assign _ x)
  have ranks (mid : Ir) (wm : IrWF mid) (em : IrExtends out mid) :
      Builds mid hist.ranks (Denotes assign (fun _ => .int 0)
        (.arr fun x => .int (prefixRank (evalMasked out assign hist) x))) :=
    configurationRanks_frame wo wm em assign (fun _ => .int 0) (hl.extends ext) (scope.extends ext)
  rw [SFiltered_drop_spec hist assign drop (committed-1) hdrop masks ranks]
  rw [List.map_drop, configurationHistory_extends wf wo ext assign hl scope,
    configurationHistory_spec wf assign hl scope]
  rfl

end

section
attribute [local irreducible] sendEntriesCheck Gen.makeAppendEntriesRequest

/-- In-universe sends, once the guard is verified. Request construction is
proved by `makeAppendEntriesRequest_spec`, not assumed. -/
theorem sendEntries_of_guard_spec {ir : Ir}
    (sc : CmdsScoped ir) (c : Ctx) (self dst stop : Nat) (assign : Nat → IrVal)
    {st : SNode} {endIndex : Tm} (enc : NodeEnc ir assign c.n st) (inside : dst < c.n)
    (frontier : CommitInLog (decodeNode ir assign c.n st))
    (endSort : TmHasSort ir .int endIndex)
    (endValue : Denotes assign (fun _ => .int 0) (.int stop) ir endIndex)
    (check
      : Builds ir (sendEntriesCheck c self dst st endIndex)
          (fun out t =>
            ConsSortWF out
            ∧ out.cmds = ir.cmds
            ∧ TmHasSort out .bool t
            ∧ Denotes assign (fun _ => .int 0)
                (.bool
                  (decide
                    (sendEntriesAllowed self dst stop (decodeNode ir assign c.n st))))
                out t))
    : Builds ir ((Gen.sendEntries c self st dst endIndex).run {})
        (EncodedStep assign c.n self
          ((Model.Node.sendEntries (CCF.Capabilities.record self) self
              (decodeNode ir assign c.n st) dst stop).run
            {})) := by
  apply sendEntries_of_checks_spec sc c self dst stop assign enc inside frontier endSort
    endValue check
  intro mid wf ext ws
  have val := endValue.extends ext
  have natural := intEnc_fromDenotes (endSort.extends ext) val (by omega : (0 : Int) ≤ stop)
  have h := makeAppendEntriesRequest_spec wf ws c assign (enc.extends ext) dst inside natural
  have k : (evalClosed mid assign endIndex).asInt.toNat = stop := by
    rw [show evalClosed mid assign endIndex = .int stop from val.2]
    exact Int.toNat_natCast _
  rw [k, decodeNode_extends ext assign enc] at h
  exact h

end

private theorem Checked.foldConst {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (kind : FoldKind) (lo hi : Tm) (hl : TmClosed ir lo) (hh : TmClosed ir hi)
    (c : Tm → GM Tm) (value dflt : Tm) (s : Srt)
    (hv : TmClosed ir value) (hd : TmHasSort ir s dflt)
    (step
      : ∀ mid k,
          IrWF mid
          → ConsSortWF mid
          → IrExtends ir mid
          → TmHasSort mid .int k
          → Checked mid (c k) (fun out t => TmHasSort out .bool t))
    : Checked ir (foldWith kind lo hi c (fun _ => Pure.pure value) dflt)
        (fun out t =>
          TmHasSort out (if kind == .any || kind == .all then Srt.bool else s) t) := by
  let post (out : Ir) (r : Tm × Tm × Tm) :=
    TmClosed out r.1 ∧ TmClosed out r.2.1 ∧ r.2.2 = value
  let body (vs : Array Tm) : GM (Tm × Tm × Tm) := do
    let b ← c vs[0]!
    return (vs[0]!, b, value)
  have built : Checked ir (binders #[.int] body) post := by
    apply Checked.oneBinder wf ws body post
    · rintro a b ⟨k,t,v⟩ ext ⟨hk, ht, eq⟩
      exact ⟨hk.mono ext.1,ht.mono ext.1,eq⟩
    · intro mid k wm sm em hk
      unfold body
      simp only [show (#[k] : Array Tm)[0]! = k by simp]
      apply (step mid k wm sm em hk).bind
      intro out t wo eo so ht
      exact Checked.pure wo so ⟨hk.closed.mono eo.1,ht.closed,rfl⟩
  unfold foldWith
  simp only [pure_bind]
  apply built.bind
  rintro out ⟨k,cond,v⟩ wo ext so ⟨hk,hcond,hv'⟩
  change v = value at hv'
  subst v
  let args := #[k,lo,hi,cond,value,dflt]
  let sort := if kind == .any || kind == .all then Srt.bool else s
  have synt : memoResultSort out (.fold kind) args = some sort := by
    have last := termSort_of (hd.extends ext)
    cases kind <;> first | rfl | exact last
  let node (srt : Srt) := Gen.mk (.fold kind) args srt #[bvarId k]
  have run : (if kind == .any || kind == .all then node .bool
      else (srtOf dflt >>= node)).run out = (node sort).run out := by
    by_cases h : (kind == .any || kind == .all) = true
    · simp only [h, ite_true, sort]
    · simp only [h, Bool.false_eq_true, ite_false, sort]
      rw [run_bind, srtOf_eq (hd.extends ext)]
  rw [Checked.congr run]
  apply (Checked.mk wo so (.fold kind) args sort _
          (by simp [args,hk,hcond,hl.mono ext.1,
            hh.mono ext.1,hv.mono ext.1,(hd.extends ext).closed])
          synt).mono
  exact fun _ _ _ _ _ h => h.sorted

private theorem Checked.selectRow {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (xs : Array Tm)
    (enc : FieldsEnc ir assign ((Ctx.entrySrts ⟨n⟩).map Srt.arr) xs)
    {k : Tm} (hk : TmHasSort ir .int k)
    : Checked ir (xs.mapM (select · k))
        (fun out row =>
          row.size = (Ctx.entrySrts ⟨n⟩).size
          ∧ ∀ i < (Ctx.entrySrts ⟨n⟩).size,
              TmHasSort out (Ctx.entrySrts ⟨n⟩)[i]! row[i]!) := by
  let srts := Ctx.entrySrts ⟨n⟩
  have size : xs.size = srts.size := by simpa [srts] using enc.1
  let f (t : Tm) := select t k
  let P (out : Ir) (j : Nat) (t : Tm) := TmHasSort out srts[j]! t
  change Checked ir (xs.mapM f) _
  rw [← indexedMap_ignore xs f]
  apply (Checked.mapIdxM wf ws xs (fun _ => f) P
    (fun _ _ _ _ ext ht => ht.extends ext) ?_).mono
  · rintro out row _ _ _ ⟨width,vals⟩
    refine ⟨width.trans size,?_⟩
    intro j hj
    have h : j < row.size := (width.trans size).symm ▸ hj
    rw [getElem!_pos row j h]
    exact vals j h
  · intro j hj out wo so eo
    have h : j < srts.size := size ▸ hj
    have field := enc.2 j (by simpa [srts] using h)
    rw [arrayMap_getElem! _ _ h,getElem!_pos xs j hj] at field
    apply (emitSelect wo so (field.1.extends eo) (hk.closed.mono eo.1)).mono
    exact fun _ _ _ _ _ h => h.sorted

private theorem Checked.getRowEncoded {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (l : SList) (enc : LogEnc ir assign n l)
    {k : Tm} (hk : TmHasSort ir .int k)
    : Checked ir (l.get k)
        (fun out row =>
          row.size = (Ctx.entrySrts ⟨n⟩).size
          ∧ ∀ i < (Ctx.entrySrts ⟨n⟩).size,
              TmHasSort out (Ctx.entrySrts ⟨n⟩)[i]! row[i]!) := by
  unfold SList.get
  apply (Checked.add wf ws enc.off.1.1 hk).bind
  intro mid i wm em sm hi
  exact Checked.selectRow (n := n) wm sm l.arrs (enc.columns.extends em) hi

private theorem Checked.historyMask {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (l : SList) (enc : LogEnc ir assign n l)
    {k : Tm} (hk : TmHasSort ir .int k)
    : Checked ir ((Gen.configurationHistory ⟨n⟩ l).mask k)
        (fun out t => TmHasSort out .bool t) := by
  have flag := (configFlagColumn enc).2.1
  change Checked ir (do andL [← Gen.lt k l.len, ← l.getF k E_HAS_CFG]) _
  apply (Checked.lt wf ws (a := k) (b := l.len) hk.closed enc.len.1.1.closed).bind
  intro mid inside wm em sm hInside
  apply (Checked.getF wm sm l (f := E_HAS_CFG) (enc.off.1.1.extends em)
    (hk.extends em) (flag.extends em)).bind
  intro out present wo eo so hPresent
  exact Checked.andTwo wo so (hInside.extends eo) hPresent

private theorem Checked.historyElement {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (l : SList) (enc : LogEnc ir assign n l)
    {k : Tm} (hk : TmHasSort ir .int k)
    : Checked ir ((Gen.configurationHistory ⟨n⟩ l).elem k)
        (fun out row =>
          row.size = 1 + n
          ∧ TmHasSort out .int row[C_INDEX]!
          ∧ ∀ j < n, TmHasSort out .bool row[C_NODES + j]!) := by
  change Checked ir (do
    let e ← l.get k
    return #[← Gen.addK k 1] ++ e.extract E_CFG_START (E_RC_START n)) _
  apply (Checked.getRowEncoded wf ws l enc hk).bind
  rintro mid e wm em sm ⟨size,cols⟩
  apply (Checked.addK wm sm (a := k) (hk.extends em) 1).bind
  intro out index wo eo so hidx
  apply Checked.pure wo so
  have sz : e.size = E_RC_START n + n := size.trans (entrySrts_size ⟨n⟩)
  have length : (e.extract E_CFG_START (E_RC_START n)).size = n := by
    rw [Array.size_extract, sz]
    unfold E_RC_START
    omega
  refine ⟨by simp [length], ?_, ?_⟩
  · have eq : (#[index] ++ e.extract E_CFG_START (E_RC_START n))[C_INDEX]! = index := by
      rw [getElem!_pos _ C_INDEX (by simp [C_INDEX,length]; omega)]
      simp [C_INDEX]
    rw [eq]
    exact hidx
  · intro j hj
    have hb : C_NODES+j < (#[index] ++ e.extract E_CFG_START (E_RC_START n)).size := by
      simp [C_NODES,length]; omega
    have he : E_CFG_START+j < e.size := by rw [sz]; unfold E_RC_START; omega
    rw [getElem!_pos (#[index] ++ e.extract E_CFG_START (E_RC_START n)) (C_NODES+j) hb]
    have eq : (#[index] ++ e.extract E_CFG_START (E_RC_START n))[C_NODES+j]'hb =
        e[E_CFG_START+j]'he := by
      simp [C_NODES]
    rw [eq, ← getElem!_pos e _ he]
    have hi : E_CFG_START+j < (Ctx.entrySrts ⟨n⟩).size := size ▸ he
    have h := (cols _ hi).extends eo
    have typ : (Ctx.entrySrts ⟨n⟩)[E_CFG_START+j]! = .bool := by
      rw [entrySrts_at _ hi]
      have no : ¬ (E_CFG_START+j = E_TERM ∨ E_CFG_START+j = E_REQ) := by
        unfold E_CFG_START E_TERM E_REQ
        omega
      rw [ite_eq_right no]
    rw [typ] at h
    exact h

section
attribute [local irreducible] Gen.configurationHistory

private theorem Checked.filteredHistoryMask {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (l : SList) (enc : LogEnc ir assign n l)
    {ci : Tm} (hc : TmClosed ir ci) {k : Tm} (hk : TmHasSort ir .int k)
    : Checked ir
        (((Gen.configurationHistory ⟨n⟩ l).filter
            (fun cfg => Gen.le cfg[C_INDEX]! ci)).mask
          k)
        (fun out t => TmHasSort out .bool t) := by
  let hist := Gen.configurationHistory ⟨n⟩ l
  change Checked ir (hist.mask k >>= fun keep =>
    hist.elem k >>= fun row => Gen.le row[C_INDEX]! ci >>= fun committed => andL [keep, committed]) _
  apply (Checked.historyMask wf ws l enc hk).bind
  intro mid keep wm em sm hKeep
  apply (Checked.historyElement wm sm l (enc.extends em) (hk.extends em)).bind
  rintro out row wo eo so ⟨_,idx,_⟩
  apply (Checked.le wo so (a := row[C_INDEX]!) (b := ci) idx.closed (hc.mono (em.trans eo).1)).bind
  rintro fin committed wf' ef sf ⟨typed,_⟩
  exact Checked.andTwo wf' sf (hKeep.extends (eo.trans ef)) typed

end

private theorem configurationHistoryHi (c : Ctx) (l : SList)
    : (Gen.configurationHistory c l).hi = l.len :=
  rfl

section
attribute [local irreducible] Gen.configurationHistory

private theorem Checked.committedLength {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (l : SList) (enc : LogEnc ir assign n l)
    {ci : Tm} (hc : TmClosed ir ci)
    : Checked ir
        (((Gen.configurationHistory ⟨n⟩ l).filter
            (fun cfg => Gen.le cfg[C_INDEX]! ci)).length)
        (fun out t => TmHasSort out .int t) := by
  let f := (Gen.configurationHistory ⟨n⟩ l).filter (fun cfg => Gen.le cfg[C_INDEX]! ci)
  have hi : f.hi = l.len := configurationHistoryHi ⟨n⟩ l
  change Checked ir (foldWith .sum (.int 0) f.hi f.mask (fun _ => Pure.pure (.int 1)) (.int 0)) _
  rw [hi]
  refine Checked.foldConst wf ws .sum (.int 0) l.len
    (show TmClosed ir (.int 0) from trivial) enc.len.1.1.closed f.mask (.int 1) (.int 0) .int
    (show TmClosed ir (.int 1) from trivial) (show TmHasSort ir .int (.int 0) from rfl) ?_
  intro mid k wm sm em hk
  exact @Checked.filteredHistoryMask mid wm sm n assign l (enc.extends em) ci (hc.mono em.1) k hk

attribute [local irreducible] SFiltered.length

private theorem Checked.activeConfigurations {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (l : SList) (enc : LogEnc ir assign n l)
    {ci : Tm} (hc : TmClosed ir ci)
    : Checked ir (Gen.activeConfigurations ⟨n⟩ l ci)
        (fun out f => f.hi = l.len ∧ TmHasSort out .int f.hi) := by
  unfold Gen.activeConfigurations
  apply (Checked.committedLength wf ws l enc hc).bind
  intro mid count wm em sm hcount
  apply (Checked.natSub wm sm hcount (b := .int 1) rfl).bind
  intro out drop wo eo so _
  have eq : ((Gen.configurationHistory ⟨n⟩ l).drop drop).hi = l.len :=
    configurationHistoryHi ⟨n⟩ l
  exact Checked.pure wo so ⟨eq, eq.symm ▸ enc.len.1.1.extends (em.trans eo)⟩

attribute [local irreducible] Gen.activeConfigurations

theorem activeConfigurations_encoded {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (assign : Nat → IrVal) {n : Nat} {log : SList} (hl : LogEnc ir assign n log)
    (scope : LogScoped ir log) {ci : Tm} {commit : Nat}
    (hc : Denotes assign (fun _ => .int 0) (.int commit) ir ci)
    (free : BinderFree ir ci)
    : Builds ir (Gen.activeConfigurations ⟨n⟩ log ci)
        (fun out f =>
          ConsSortWF out
          ∧ out.cmds = ir.cmds
          ∧ f.hi = log.len
          ∧ TmHasSort out .int f.hi
          ∧ (evalSFiltered out assign f).map (decodeConfiguration n)
            = Model.Node.activeConfigurations (decodeLog ir assign n log) commit) := by
  apply ((Checked.activeConfigurations wf ws log hl free.1).withSemantics
    (activeConfigurations_spec wf assign hl scope hc free)).mono
  rintro out f _ _ _ ⟨⟨same, sorted⟩, exactness⟩
  exact ⟨same, sorted, exactness⟩

end

private theorem logAnyField_den {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {log : SList} (enc : LogEnc ir assign n log) (scope : LogScoped ir log)
    (f : Nat) (hf : f < log.arrs.size) (hs : (Ctx.entrySrts ⟨n⟩)[f]! = .bool)
    : Builds ir (log.any fun row => pure row[f]!)
        (Denotes assign (fun _ => .int 0)
          (.bool ((evalSList ir assign log).any fun row => row[f]!.asBool))) := by
  let env : Nat → IrVal := fun _ => .int 0
  let off := (evalClosed ir assign log.off).asInt
  let p (x : Int) := (rawRow ir assign log.arrs (off+x))[f]!.asBool
  apply SList_any_spec wf log (fun row => pure row[f]!) (fun row => row[f]!.asBool)
    assign _ enc.len.denotesNat
  intro mid wm em
  have body := Builds.bindMask wm assign env
    (fun k => do return (← log.get k)[f]!) p (.bool false) ?_
  · simpa only [bind_assoc, pure_bind, p, rawRow, off] using body
  · intro out k x wo eo hk
    let ext := em.trans eo
    let bound := bindValue env (bvarId k) (.int x)
    have hoff : Denotes assign bound (.int off) out log.off := by
      refine ⟨enc.off.1.1.closed.mono ext.1, ?_⟩
      rw [evalTm_extends ext assign bound _ enc.off.1.1.closed, scope.1.2]
      exact enc.off.denotesInt.2
    apply (getRow_wire wo assign bound hoff hk (fun t ht =>
      (enc.columns.closed t ht).mono ext.1)).bind
    rintro fin row wfin _ ⟨size,closed,vals⟩
    have hr : f < row.size := size.symm ▸ hf
    have eval : (row.map (evalTm fin assign bound))[f]! = (rawRow ir assign log.arrs (off+x))[f]! := by
      rw [vals]
      unfold rawRow
      congr 1
      apply Array.map_congr_left
      intro t ht
      rw [evalTm_extends ext assign bound t (enc.columns.closed t ht), (scope.2.2 t ht).2]
    apply Builds.pure wfin
    refine ⟨closed row[f]! ?_, ?_⟩
    · rw [getElem!_pos row f hr]
      exact Array.getElem_mem hr
    · change evalTm fin assign bound row[f]! = .bool (p x)
      rw [arrayMap_getElem! row _ hr] at eval
      rw [eval]
      have raw := (enc.columns.2 f (by simpa [enc.columns.1] using hf)).2
      have hw : f < (Ctx.entrySrts ⟨n⟩).size := by simpa [enc.columns.1] using hf
      rw [arrayMap_getElem! _ _ hw] at raw
      have value : ((rawRow ir assign log.arrs (off+x))[f]!).hasSort
          (Ctx.entrySrts ⟨n⟩)[f]! := by
        unfold rawRow
        rw [arrayMap_getElem! _ _ hf]
        generalize evalClosed ir assign log.arrs[f]! = v at raw ⊢
        cases v with
        | arr a => exact raw _
        | int _ | bool _ => exact False.elim raw
      rw [hs] at value
      unfold p
      generalize (rawRow ir assign log.arrs (off+x))[f]! = v at value ⊢
      cases v with
      | bool b => rfl
      | int _ | arr _ => exact False.elim value

private theorem retiredCommittedNodes_mem (xs : List Entry) (p : Nat)
    : p ∈ Model.Node.retiredCommittedNodes xs
      ↔ ∃ e ∈ xs, p ∈ e.content.metadata.retirementConfirmations := by
  have fold (base : CCF.Finset Nat) :
      p ∈ xs.foldl (fun retired e => retired ∪ e.content.metadata.retirementConfirmations) base ↔
        p ∈ base ∨ ∃ e ∈ xs, p ∈ e.content.metadata.retirementConfirmations := by
    induction xs generalizing base with
    | nil => simp
    | cons hd tail ih =>
        simp only [List.foldl_cons, ih, CCF.Finset.mem_union, List.mem_cons]
        constructor
        · rintro ((hb | hhd) | ⟨e,he,hmem⟩)
          · exact Or.inl hb
          · exact Or.inr ⟨hd,Or.inl rfl,hhd⟩
          · exact Or.inr ⟨e,Or.inr he,hmem⟩
        · rintro (hb | ⟨e,rfl | he,hmem⟩)
          · exact Or.inl (Or.inl hb)
          · exact Or.inl (Or.inr hmem)
          · exact Or.inr ⟨e,he,hmem⟩
  simpa [Model.Node.retiredCommittedNodes] using fold ∅

theorem retiredCommittedNodes_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {log : SList} (enc : LogEnc ir assign n log) (scope : LogScoped ir log)
    : Builds ir (Gen.retiredCommittedNodes ⟨n⟩ log)
        (fun out s =>
          s.size = n
          ∧ evalSSet out assign n s
            = Model.Node.retiredCommittedNodes (decodeLog ir assign n log)) := by
  let c : Ctx := ⟨n⟩
  let ret (p : Nat) := (evalSList ir assign log).any
    (fun row => row[E_RC_START n+p]!.asBool)
  let P (out : Ir) (p : Nat) (wire : Tm) := Denotes assign (fun _ => .int 0) (.bool (ret p)) out wire
  have size : log.arrs.size = E_RC_START n + n := by
    rw [enc.columns.1, Array.size_map, entrySrts_size]
  have width : c.nodes.toArray.size = n := by simp [c, Ctx.nodes]
  have each (mid : Ir) (p : Nat) (wm : IrWF mid) (em : IrExtends ir mid)
      (hp : p ∈ c.nodes.toArray) :
      Builds mid (log.any fun row => pure row[E_RC_START n+p]!) (P · p) := by
    have h : p < n := by simpa [c, Ctx.nodes] using hp
    have hs : E_RC_START n+p < (Ctx.entrySrts ⟨n⟩).size := by
      rw [entrySrts_size]
      exact Nat.add_lt_add_left h _
    have hb : (Ctx.entrySrts ⟨n⟩)[E_RC_START n+p]! = .bool := by
      rw [entrySrts_at _ hs]
      have no : ¬ (E_RC_START n+p = E_TERM ∨ E_RC_START n+p = E_REQ) := by
        unfold E_RC_START E_CFG_START E_TERM E_REQ
        omega
      rw [ite_eq_right no]
    have build := logAnyField_den wm assign (enc.extends em) (scope.extends em)
      (E_RC_START n+p) (by omega) hb
    rw [evalSList_extends em assign log enc.len.1.1.closed enc.off.1.1.closed enc.columns.closed]
      at build
    exact build
  unfold Gen.retiredCommittedNodes
  apply (Builds.mapArray wf c.nodes.toArray
    (fun p => log.any fun row => pure row[E_RC_START n+p]!) P
    (fun _ _ _ _ ext hd => hd.extends ext) each).mono
  rintro out s _ _ ⟨len,coords⟩
  refine ⟨len.trans width,?_⟩
  apply CCF.Finset.ext
  intro p
  rw [mem_evalSSet, retiredCommittedNodes_mem]
  by_cases hp : p < n
  · have mem : ret p = true ↔ ∃ e ∈ decodeLog ir assign n log,
        p ∈ e.content.metadata.retirementConfirmations := by
      unfold ret decodeLog
      rw [List.any_eq_true]
      constructor
      · rintro ⟨row,hr,bit⟩
        have field := entryFields_retirement n (decodeEntry n row) hp
        rw [enc.masked row hr] at field
        rw [field, IrVal.asBool, decide_eq_true_eq] at bit
        exact ⟨_,List.mem_map_of_mem hr,bit⟩
      · rintro ⟨e,he,hp'⟩
        obtain ⟨row,hr,rfl⟩ := List.mem_map.mp he
        have field := entryFields_retirement n (decodeEntry n row) hp
        rw [enc.masked row hr] at field
        exact ⟨row,hr,by rw [field,IrVal.asBool,decide_eq_true_eq]; exact hp'⟩
    rw [← mem]
    have hi : p < s.size := (len.trans width).symm ▸ hp
    have value := coords p hi
    have same : c.nodes.toArray[p]'(len ▸ hi) = p := by simp [c, Ctx.nodes]
    rw [same] at value
    rw [getElem!_pos s p hi, show evalClosed out assign s[p] = .bool (ret p) from value.2]
    simp [hp]
  · simp only [hp, false_and, false_iff]
    rintro ⟨e,he,hm⟩
    obtain ⟨row,_,rfl⟩ := List.mem_map.mp he
    exact hp ((decodeEntry_within n row).2 _ hm)

private theorem Checked.logAnyField {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (l : SList) (enc : LogEnc ir assign n l)
    (f : Nat) (hf : f < (Ctx.entrySrts ⟨n⟩).size) (hs : (Ctx.entrySrts ⟨n⟩)[f]! = .bool)
    : Checked ir (l.any fun row => Pure.pure row[f]!)
        (fun out t => TmHasSort out .bool t) := by
  unfold SList.any
  apply (Checked.addK wf ws enc.len.1.1 (-1)).bind
  intro mid hi wm em sm hhi
  unfold foldAny
  apply Checked.foldConst wm sm .any (.int 0) hi trivial hhi.closed
    (fun k => do return (← l.get k)[f]!) (.bool false) (.bool false) .bool trivial rfl
  intro out k wo so eo hk
  apply (Checked.getRowEncoded wo so l (enc.extends (em.trans eo)) hk).bind
  rintro fin row wf' _ sf ⟨_,vals⟩
  exact Checked.pure wf' sf (hs ▸ vals f hf)

theorem concrete_advanceCommit_frontier (caps : Model.Node.Caps) (st : NodeState)
    (self : Nat) (h : CommitInLog st)
    {effects nextEffects : CCF.Outputs Nat Message Model.Node.Notification}
    {next : NodeState}
    (ran : (Model.Node.advanceCommit caps st self).run effects = some (next,nextEffects))
    : CommitInLog next := by
  let ci := Model.Node.highestCommittableIndex st self
  let committed := st.recordCommit self ci
  have kept : CommitInLog committed :=
    concrete_recordCommit_frontier st self ci (concrete_highestCommittableIndex_le st self h)
  have pureCase (s : NodeState) (hs : CommitInLog s)
      (hm : (pure s : Model.Node.NodeEffect NodeState).run effects = some (next,nextEffects)) :
      CommitInLog next := by
    change some (s,effects) = some (next,nextEffects) at hm
    rw [Option.some.injEq, Prod.mk.injEq] at hm
    exact hm.1 ▸ hs
  unfold Model.Node.advanceCommit at ran
  by_cases advance : ci ≤ st.commitIndex
  all_goals dsimp only [ci] at advance
  · rw [ite_eq_left advance] at ran
    exact pureCase st h ran
  · rw [ite_eq_right advance] at ran
    by_cases retired : committed.isRetiredCommitted self
    · rw [ite_eq_left retired] at ran
      by_cases wasPrimary : st.role = .primary
      · rw [ite_eq_left wasPrimary, StateT.run_bind] at ran
        generalize (Model.Node.nominateSuccessor caps st self
          (Model.Node.retiredCommittedNodes
            (committed.log.take (committed.retiredCommittedIndex.getD ci)))).run effects = result at ran
        cases result with
        | none => contradiction
        | some res =>
            have eq : committed = next := congrArg Prod.fst (Option.some.inj ran)
            exact eq ▸ kept
      · rw [ite_eq_right wasPrimary] at ran
        exact pureCase committed kept ran
    · rw [ite_eq_right retired] at ran
      exact pureCase committed kept ran

private theorem termField_sort (n : Nat)
    : E_TERM < (Ctx.entrySrts ⟨n⟩).size ∧ (Ctx.entrySrts ⟨n⟩)[E_TERM]! = .int := by
  have h : E_TERM < (Ctx.entrySrts ⟨n⟩).size := by simp [Ctx.entrySrts, E_TERM]; omega
  exact ⟨h, by rw [entrySrts_at _ h]; simp⟩

private theorem termField_den {ir : Ir} (assign : Nat → IrVal) {n : Nat}
    {l : SList} (enc : LogEnc ir assign n l) (x : Int)
    : let v := (rawRow ir assign l.arrs x)[E_TERM]!
      v = .int v.asInt := by
  obtain ⟨hi,hs⟩ := termField_sort n
  obtain ⟨size, typed⟩ := enc.field hi hs
  have val := typed.2
  dsimp only
  unfold rawRow
  rw [arrayMap_getElem! _ _ size]
  generalize evalClosed ir assign l.arrs[E_TERM]! = a at val ⊢
  cases a with
  | arr f =>
      have h := val x
      change f x = .int (f x).asInt
      generalize f x = t at h ⊢
      cases t <;> first | rfl | exact False.elim h
  | int _ | bool _ => exact False.elim val

private theorem logAllTerm_den {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {l : SList} (enc : LogEnc ir assign n l)
    (sc : ∀ t ∈ l.arrs, BinderFree ir t)
    {term : Tm} {v : Nat} (value : ∀ env, Denotes assign env (.int v) ir term)
    : Builds ir (l.all fun row => eqT row[E_TERM]! term)
        (Denotes assign (fun _ => .int 0)
          (.bool ((decodeLog ir assign n l).all fun e => e.term == v))) := by
  let env : Nat → IrVal := fun _ => .int 0
  let pred (row : Array IrVal) := row[E_TERM]!.asInt == (v : Int)
  let atIdx (x : Int) := pred (rawRow ir assign l.arrs x)
  have viaRows := SList_all_spec wf l (fun row => eqT row[E_TERM]! term) pred assign _ _
    enc.len.denotesNat enc.off.denotesInt
  apply (viaRows ?_).mono
  · intro out t _ _ h
    have all : (evalSList ir assign l).all pred =
        (decodeLog ir assign n l).all (fun e => e.term == v) := by
      rw [decodeLog,List.all_map,Bool.eq_iff_iff,List.all_eq_true,List.all_eq_true]
      have bit (row : Array IrVal) (ht : row ∈ evalSList ir assign l) :
          pred row = ((decodeEntry n row).term == v) := by
        have h := entryFields_header n (decodeEntry n row) (i := E_TERM) (by decide)
        rw [enc.masked row ht] at h
        change row[E_TERM]! = .int (decodeEntry n row).term at h
        rw [show pred row = ((↑(decodeEntry n row).term : Int) == (v : Int)) by
          simp only [pred,h,IrVal.asInt]]
        rw [Bool.eq_iff_iff,beq_iff_eq,beq_iff_eq]
        omega
      simp only [Function.comp_def]
      exact ⟨fun h row hr => (bit row hr).symm.trans (h row hr),
        fun h row hr => (bit row hr).trans (h row hr)⟩
    rwa [all] at h
  · intro mid wm em
    have body := Builds.bindMask wm assign env
      (fun k => do eqT (← l.arrs.mapM (select · k))[E_TERM]! term) atIdx (.bool true) ?_
    · simpa only [bind_assoc,atIdx,rawRow] using body
    · intro out k x wo eo hk
      let ext := em.trans eo
      let bound := bindValue env (bvarId k) (.int x)
      apply (selectRow_wire wo assign bound hk (fun t ht =>
        (enc.columns.closed t ht).mono ext.1)).bind
      rintro fin row wf' ef ⟨size,cl,vals⟩
      have same : row.map (evalTm fin assign bound) = rawRow ir assign l.arrs x := by
        rw [vals]
        apply Array.map_congr_left
        intro t ht
        rw [evalTm_extends ext assign bound t (enc.columns.closed t ht), (sc t ht).2]
      have hidx : E_TERM < row.size := by
        rw [size,enc.columns.1,Array.size_map]
        exact (termField_sort n).1
      have slot := congrArg (fun r : Array IrVal => r[E_TERM]!) same
      rw [arrayMap_getElem! _ _ hidx,termField_den assign enc x] at slot
      have left : Denotes assign bound (.int ((rawRow ir assign l.arrs x)[E_TERM]!).asInt)
          fin row[E_TERM]! := by
        refine ⟨cl _ ?_,slot⟩
        rw [getElem!_pos row E_TERM hidx]
        exact Array.getElem_mem hidx
      let allExt := ext.trans ef
      exact eqT_int_spec wf' assign bound left ((value bound).extends allExt)

private theorem Checked.logAllTerm {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (l : SList) (enc : LogEnc ir assign n l)
    {term : Tm} (ht : TmHasSort ir .int term)
    : Checked ir (l.all fun row => eqT row[E_TERM]! term)
        (fun out t => TmHasSort out .bool t) := by
  unfold SList.all
  apply (Checked.add wf ws enc.off.1.1 enc.len.1.1).bind
  intro mid bound wm em sm hb
  apply (Checked.addK wm sm hb (-1)).bind
  intro out hi wo eo so hhi
  let ext := em.trans eo
  unfold foldAll
  apply Checked.foldConst wo so .all l.off hi (enc.off.1.1.closed.mono ext.1) hhi.closed
    (fun k => do eqT (← l.arrs.mapM (select · k))[E_TERM]! term)
    (.bool true) (.bool true) .bool trivial rfl
  intro fin k wf' sf ef hk
  apply (Checked.selectRow (n := n) wf' sf l.arrs (enc.columns.extends (ext.trans ef)) hk).bind
  rintro last row wl el sl ⟨_,typed⟩
  obtain ⟨h,s⟩ := termField_sort n
  exact Checked.eqInt wl sl (s ▸ typed E_TERM h) (ht.extends (ext.trans (ef.trans el)))

theorem logAllTerm_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (assign : Nat → IrVal) {n : Nat} {l : SList} (enc : LogEnc ir assign n l)
    (sc : ∀ t ∈ l.arrs, BinderFree ir t) {term : Tm} {v : Nat}
    (ht : TmHasSort ir .int term) (value : ∀ env, Denotes assign env (.int v) ir term)
    : Builds ir (l.all fun row => eqT row[E_TERM]! term)
        (fun out t =>
          ConsSortWF out
          ∧ out.cmds = ir.cmds
          ∧ TmHasSort out .bool t
          ∧ Denotes assign (fun _ => .int 0)
              (.bool ((decodeLog ir assign n l).all fun e => e.term == v)) out t) :=
  (Checked.logAllTerm wf ws l enc ht).withSemantics
    (logAllTerm_den wf assign enc sc value)

private theorem BinderFree.denoteIn {ir : Ir} {assign : Nat → IrVal}
    {t : Tm} {v : IrVal} (h : BinderFree ir t)
    (den : Denotes assign (fun _ => .int 0) v ir t) (env : Nat → IrVal)
    : Denotes assign env v ir t :=
  ⟨h.1, (h.2 assign env).trans den.2⟩

private theorem termAt_wire_inEnv {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    {l : SList} {index : Tm} {i len off : Int}
    (hi : Denotes assign env (.int i) ir index)
    (hlen : Denotes assign env (.int len) ir l.len)
    (hoff : Denotes assign env (.int off) ir l.off)
    (col : TmClosed ir l.arrs[E_TERM]!)
    : Builds ir (Gen.termAt l index)
        (Denotes assign env
          (if decide (1 ≤ i) && decide (i ≤ len) then
              (evalTm ir assign env l.arrs[E_TERM]!).apply (off + (i + (-1)))
            else
              .int 0)) := by
  unfold Gen.termAt
  apply (le_spec wf (a := .int 1) trivial hi.1 assign env).bind
  intro mid lo wm em hlo
  apply (le_spec wm (hi.extends em).1 (hlen.extends em).1 assign env).bind
  intro top high wt et hhigh
  have hlo' : Denotes assign env (.bool (decide (1 ≤ i))) top lo := by
    simpa only [evalTm.eq_2, IrVal.asInt, hi.2] using hlo.extends et
  have hhigh' : Denotes assign env (.bool (decide (i ≤ len))) top high := by
    simpa only [IrVal.asInt, (hi.extends em).2, (hlen.extends em).2] using hhigh
  apply (and2_spec wt assign env hlo' hhigh').bind
  intro mid' present wm' em' hp
  apply (addK_spec wm' assign env (hi.extends (em.trans (et.trans em'))) (-1)).bind
  intro out pos wo eo hpos
  let ext := em.trans (et.trans (em'.trans eo))
  have read := getF_denotes wo assign env l E_TERM off (i + (-1))
    (hoff.extends ext) hpos (col.mono ext.1)
  rw [evalTm_extends ext assign env _ col] at read
  apply read.bind
  rintro fin t wf' ef ⟨ht, id, rfl⟩
  exact iteRefZero wf' assign env (hp.extends (eo.trans ef)) ht

private theorem termAt_atInt {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    {n : Nat} {l : SList} {index : Tm} {i : Int} (enc : LogEnc ir assign n l)
    (sc : LogScoped ir l) (hi : Denotes assign env (.int i) ir index)
    : Builds ir (Gen.termAt l index)
        (Denotes assign env
          (.int (Model.Node.termAt (decodeLog ir assign n l) i.toNat))) := by
  obtain ⟨h,s⟩ := termField_sort n
  obtain ⟨size,_⟩ := enc.field h s
  have f := sc.2.2 l.arrs[E_TERM]! (by
    rw [getElem!_pos l.arrs E_TERM size]
    exact Array.getElem_mem size)
  have w := termAt_wire_inEnv wf assign env hi (sc.2.1.denoteIn enc.len.denotesNat env)
    (sc.1.denoteIn enc.off.denotesInt env) f.1
  rw [f.2] at w
  by_cases hn : 0 ≤ i
  · have eq : ((i.toNat : Nat) : Int) = i := Int.toNat_of_nonneg hn
    rw [termAt_formula ir assign n l i.toNat enc size, eq]
    have bounds : (decide (1 ≤ i) && decide (i ≤ (evalClosed ir assign l.len).asInt.toNat)) =
        (decide (1 ≤ i.toNat) && decide (i.toNat ≤ (evalClosed ir assign l.len).asInt.toNat)) := by
      rw [Bool.eq_iff_iff]
      simp only [Bool.and_eq_true, decide_eq_true_eq]
      omega
    rwa [bounds] at w
  · have notPresent : ¬ 1 ≤ i := by omega
    have zero : i.toNat = 0 := by omega
    rw [zero]
    change Builds ir (Gen.termAt l index) (Denotes assign env (.int 0))
    simpa only [notPresent, decide_false, Bool.false_and, Bool.false_eq_true, ite_false] using w

private theorem termAt_allEnvs {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {l : SList} {index : Tm} {i : Nat} (enc : LogEnc ir assign n l)
    (sc : LogScoped ir l) (hi : ∀ env, Denotes assign env (.int i) ir index)
    : Builds ir (Gen.termAt l index)
        (fun out t =>
          ∀ env,
            Denotes assign env (.int (Model.Node.termAt (decodeLog ir assign n l) i)) out
              t) := by
  apply Builds.all _ ?_ (fun _ => .int 0)
  intro env
  simpa only [Int.toNat_natCast] using termAt_atInt wf assign env enc sc (hi env)

section
attribute [local irreducible] Gen.termAt Gen.messageEntries SList.all

theorem sendEntries_batch_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (assign : Nat → IrVal) {n : Nat} {l : SList} (enc : LogEnc ir assign n l)
    (scope : LogScoped ir l) {prev stop : Tm} (hp : IntEnc ir assign 0 prev)
    (hs : IntEnc ir assign 0 stop) (freeStop : BinderFree ir stop)
    : Builds ir
        (do
          let endTerm ← Gen.termAt l stop
          (← Gen.messageEntries l prev stop).all fun row => eqT row[E_TERM]! endTerm)
        (fun out t =>
          ConsSortWF out
          ∧ out.cmds = ir.cmds
          ∧ TmHasSort out .bool t
          ∧ let log := decodeLog ir assign n l
            let p := (evalClosed ir assign prev).asInt.toNat
            let s := (evalClosed ir assign stop).asInt.toNat
            Denotes assign (fun _ => .int 0)
              (.bool
                ((Model.Node.messageEntries log p s).all
                  fun e => e.term == Model.Node.termAt log s))
              out t) := by
  have term := (Checked.termAt wf ws l enc hs.1.1).withSemantics
    (termAt_allEnvs wf assign enc scope (fun env => freeStop.denoteIn hs.denotesNat env))
  apply term.bind
  rintro mid endTerm wm em sm ⟨typed,value⟩
  apply (Checked.messageEntriesEncoded wm sm l (enc.extends em) (hp.extends em)
          (hs.extends em)).bind
  rintro out batch wo eo so ⟨valid,relation,columns⟩
  have colFree : ∀ t ∈ batch.arrs, BinderFree out t := by
    rw [columns]
    exact (scope.extends (em.trans eo)).2.2
  rw [decodeLog_extends em assign enc, hp.1.eval_extends em, hs.1.eval_extends em] at relation
  have h := logAllTerm_spec wo so assign valid colFree (typed.extends eo)
    (fun env => (value env).extends eo)
  rw [relation] at h
  exact h

end

theorem pushEntry_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (c : Ctx) (assign : Nat → IrVal) {st : SNode} (enc : NodeEnc ir assign c.n st)
    (content : Model.Node.EntryContent) (within : EntryWithin c.n ⟨0,content⟩)
    : Builds ir (st.log.push (entryRecord c st.ct content))
        (fun out next =>
          ConsSortWF out
          ∧ out.cmds = ir.cmds
          ∧ LogEnc out assign c.n next
          ∧ decodeLog out assign c.n next
            = (decodeNode ir assign c.n st).log
              ++ [⟨(decodeNode ir assign c.n st).currentTerm,content⟩]) := by
  let e : Entry := ⟨(decodeNode ir assign c.n st).currentTerm,content⟩
  let r := entryRecord c st.ct content
  have val : evalClosed ir assign st.ct = .int e.term := enc.ct.denotesNat.2
  have fields := entryRecord_fieldsEnc ir assign c e enc.ct.1.1 val
  have row : r.map (evalClosed ir assign) = entryFields c.n e :=
    entryRecord_fields_of_eval ir assign c e st.ct val
  have decoded := decodeEntry_entryFields (show EntryWithin c.n e from within)
  have masked : EntryMasked c.n (r.map (evalClosed ir assign)) := by
    rw [row, EntryMasked, decoded]
  have width : st.log.arrs.size = r.size := by
    rw [enc.log.columns.1, fields.1, Array.size_map]
  have pushed := SList_push_spec wf r _ _ assign enc.log.len.denotesNat enc.log.off.denotesInt
    enc.log.columns.closed fields.closed width
  apply ((Checked.push wf ws st.log r enc.log fields masked).withSemantics pushed).mono
  rintro out next _ _ _ ⟨hn,rows⟩
  refine ⟨hn,?_⟩
  change (evalSList out assign next).map (decodeEntry c.n) =
    (evalSList ir assign st.log).map (decodeEntry c.n) ++ [e]
  rw [rows,List.concat_eq_append,List.map_append,List.map_singleton,row,decoded]

section
attribute [local irreducible] Gen.termAt foldMax

theorem findHighestPossibleMatch_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (assign : Nat → IrVal) {n : Nat} {l : SList} (enc : LogEnc ir assign n l)
    (scope : LogScoped ir l) {index term : Tm} {i t : Nat}
    (hiSort : TmHasSort ir .int index)
    (hi : Denotes assign (fun _ => .int 0) (.int i) ir index)
    (ht : IntEnc ir assign 0 term) (free : BinderFree ir term)
    (termVal : Denotes assign (fun _ => .int 0) (.int t) ir term)
    : Builds ir (Gen.findHighestPossibleMatch l index term)
        (fun out wire =>
          ConsSortWF out
          ∧ out.cmds = ir.cmds
          ∧ TmHasSort out .int wire
          ∧ Denotes assign (fun _ => .int 0)
              (.int (Model.Node.findHighestPossibleMatch (decodeLog ir assign n l) i t))
              out wire) := by
  let env : Nat → IrVal := fun _ => .int 0
  let log := decodeLog ir assign n l
  let pred (k : Int) := decide (0 < k ∧ Model.Node.termAt log k.toNat ≤ t)
  let test (k : Tm) : GM Tm := do
    andL [← Gen.lt (.int 0) k, ← le (← Gen.termAt l k) term]
  let top := min i log.length
  have len : Denotes assign env (.int log.length) ir l.len := by
    rw [show log.length = _ from decodeLog_length ir assign n l]
    exact enc.len.denotesNat
  have limit := minT_spec wf assign env hi len
  have limit' : Builds ir (minT index l.len) (Denotes assign env (.int top)) := by
    have cast : min (i : Int) (log.length : Int) = (top : Int) := by
      unfold top
      rw [Int.min_def,Nat.min_def]
      split <;> split <;> omega
    rwa [cast] at limit
  have sem : Builds ir (Gen.findHighestPossibleMatch l index term)
      (Denotes assign env (.int (Model.Node.findHighestPossibleMatch log i t))) := by
    unfold Gen.findHighestPossibleMatch
    apply limit'.bind
    intro mid upper wm em hu
    have body := Builds.bindIndex wm assign env test pred ?_
    · unfold foldMax
      have h := foldMax_spec (ir := mid) (.int 0) upper test pure (.int 0) .int
        assign env pred IrVal.int trivial hu.1 rfl (by simpa only [pure_bind] using body)
      apply h.mono
      intro out wire _ _ hw
      refine ⟨hw.1,hw.2.trans ?_⟩
      rw [hu.2,evalTm.eq_2,IrVal.asInt,IrVal.asInt,evalFold_max,fold_zero_indices]
      have eq : pred = fun k => decide (k.toNat > 0 ∧ Model.Node.termAt log k.toNat ≤ t) := by
        funext k
        rw [Bool.eq_iff_iff]
        simp only [pred, decide_eq_true_eq]
        omega
      rw [eq]
      change IrVal.int ((((List.range (top + 1)).map (fun k : Nat => (k : Int))).filter
        (fun k => decide (k.toNat > 0 ∧ Model.Node.termAt log k.toNat ≤ t))).foldl max (↑(0 : Nat))) = _
      let flag (j : Nat) := decide (j > 0 ∧ Model.Node.termAt log j ≤ t)
      have cast := fold_cast_max (List.range (top + 1)) flag 0
      rw [fold_filter_max (List.range (top + 1)) flag 0] at cast
      simpa only [flag, decide_eq_true_eq, Model.Node.findHighestPossibleMatch, top]
        using congrArg IrVal.int cast
    · intro out k x wo eo hk
      let ext := em.trans eo
      let bound := bindValue env (bvarId k) (.int x)
      unfold test
      apply (lt_denotes wo assign bound (Denotes.int out assign bound 0) hk).bind
      intro fin nz wf' ef hnz
      have e := ext.trans ef
      have all := termAt_atInt wf' assign bound (enc.extends e) (scope.extends e) (hk.extends ef)
      rw [decodeLog_extends e assign enc] at all
      apply all.bind
      intro ir' found wf'' e' hf
      have v := (free.extends (e.trans e')).denoteIn (termVal.extends (e.trans e')) bound
      have compare := le_spec wf'' hf.1 v.1 assign bound
      simp only [hf.2,v.2,IrVal.asInt,Int.ofNat_le] at compare
      apply compare.bind
      intro next bit wn en hb
      have both := and2_spec wn assign bound (hnz.extends (e'.trans en)) hb
      have eq : (decide (0 < x) && decide (Model.Node.termAt log x.toNat ≤ t)) = pred x := by
        rw [Bool.eq_iff_iff]
        simp only [Bool.and_eq_true, pred, decide_eq_true_eq]
      rwa [eq] at both
  have shape : Checked ir (Gen.findHighestPossibleMatch l index term)
      (fun out wire => TmHasSort out .int wire) := by
    unfold Gen.findHighestPossibleMatch
    apply (Checked.minIntSort wf ws hiSort enc.len.1.1).bind
    intro mid hi wm em sm hhi
    apply Checked.maxFoldZero wm sm hi hhi.closed test
    intro out k wo so eo hk
    unfold test
    apply (Checked.lt wo so (a := .int 0) (b := k) trivial hk.closed).bind
    intro next pos wn ep sn hn
    let e := em.trans (eo.trans ep)
    apply (Checked.termAt wn sn l (enc.extends e) (hk.extends ep)).bind
    intro fin v wf' ef sf hv
    apply (Checked.le wf' sf hv.closed ((ht.extends (e.trans ef)).1.1.closed)).bind
    rintro last bit wl el sl ⟨hb,_⟩
    exact Checked.andTwo wl sl (hn.extends (ef.trans el)) hb
  exact shape.withSemantics sem

end

section
attribute [local irreducible] Gen.configurationHistory

private theorem configurationElem_member {ir : Ir} (wf : IrWF ir)
    (assign env : Nat → IrVal) {n : Nat} {log : SList} (enc : LogEnc ir assign n log)
    (sc : LogScoped ir log) {k : Tm} {x : Int} (hk : Denotes assign env (.int x) ir k)
    {p : Nat} (hp : p < n)
    : Builds ir ((Gen.configurationHistory ⟨n⟩ log).elem k)
        (fun out row =>
          Denotes assign env
            (.bool
              ((evalFilteredElem ir assign (Gen.configurationHistory ⟨n⟩ log) x)[C_NODES
                                                                                  + p]!.asBool))
            out row[C_NODES + p]!) := by
  let r := rawRow ir assign log.arrs ((evalClosed ir assign log.off).asInt + x)
  let expected := #[IrVal.int (x+1)] ++ r.extract E_CFG_START (E_RC_START n)
  have val := configurationElem_den wf assign enc sc x
  rw [val]
  apply (configurationElem_spec wf assign env enc sc hk).mono
  rintro out row _ _ ⟨cl,ev⟩
  have endIdx : E_CFG_START+p < (Ctx.entrySrts ⟨n⟩).size := by
    rw [entrySrts_size]
    change E_CFG_START+p < (E_CFG_START+n)+n
    omega
  have sort : (Ctx.entrySrts ⟨n⟩)[E_CFG_START+p]! = .bool := by
    rw [entrySrts_at _ endIdx]
    rw [ite_eq_right (by unfold E_CFG_START E_TERM E_REQ; omega)]
  obtain ⟨rh,typed⟩ := enc.field endIdx sort
  have hrw : E_CFG_START+p < r.size := by simpa [r,rawRow] using rh
  have extract : C_NODES+p < expected.size := by
    have a : E_CFG_START+p < E_RC_START n := by unfold E_RC_START; omega
    simp [expected,Array.size_extract,C_NODES]
    omega
  have width : row.size = expected.size := by
    have h := congrArg Array.size ev
    simpa [expected,r] using h
  have hrow : C_NODES+p < row.size := width.symm ▸ extract
  have slot : evalTm out assign env row[C_NODES+p]! = expected[C_NODES+p]! := by
    have h := congrArg (fun ts : Array IrVal => ts[C_NODES+p]!) ev
    rw [arrayMap_getElem! row _ hrow] at h
    exact h
  change Denotes assign env (.bool expected[C_NODES+p]!.asBool) out row[C_NODES+p]!
  refine ⟨cl _ ?_,slot.trans ?_⟩
  · rw [getElem!_pos row (C_NODES+p) hrow]
    exact Array.getElem_mem hrow
  · have eq : expected[C_NODES+p]! = r[E_CFG_START+p]! := by
      rw [getElem!_pos expected (C_NODES+p) extract, getElem!_pos r (E_CFG_START+p) hrw]
      simp [expected,C_NODES]
    rw [eq]
    unfold r rawRow
    rw [arrayMap_getElem! _ _ rh]
    have hs := typed.2
    generalize evalClosed ir assign log.arrs[E_CFG_START+p]! = arr at hs ⊢
    cases arr with
    | int _ | bool _ => exact False.elim hs
    | arr a =>
        let key := (evalClosed ir assign log.off).asInt + x
        have hv := hs key
        change a key = .bool (a key).asBool
        generalize a key = y at hv ⊢
        cases y <;> first | rfl | exact False.elim hv

private theorem configurationElem_frame {a b : Ir} (wa : IrWF a) (wb : IrWF b)
    (ext : IrExtends a b) (assign : Nat → IrVal) {n : Nat} {l : SList}
    (enc : LogEnc a assign n l) (sc : LogScoped a l) (x : Int)
    : evalFilteredElem a assign (Gen.configurationHistory ⟨n⟩ l) x
      = evalFilteredElem b assign (Gen.configurationHistory ⟨n⟩ l) x := by
  rw [configurationElem_den wa assign enc sc, configurationElem_den wb assign (enc.extends ext)
    (sc.extends ext), enc.off.1.eval_extends ext,
    rawRow_extends ext assign _ enc.columns.closed]

private theorem historyAnyMember_den {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {log : SList} (enc : LogEnc ir assign n log) (scope : LogScoped ir log)
    (start : Ir) (ws : IrWF start) (ex : IrExtends ir start)
    {p : Nat} (hp : p < n)
    : Builds start
        ((Gen.configurationHistory ⟨n⟩ log).any (fun row => pure row[C_NODES + p]!))
        (Denotes assign (fun _ => .int 0)
          (.bool
            ((evalSFiltered ir assign (Gen.configurationHistory ⟨n⟩ log)).any
              (fun row => row[C_NODES + p]!.asBool)))) := by
  let env : Nat → IrVal := fun _ => .int 0
  let f := Gen.configurationHistory ⟨n⟩ log
  let pred (r : Array IrVal) := r[C_NODES+p]!.asBool
  let m (k : Tm) := f.maskedElem k (fun row => pure row[C_NODES+p]!)
  have hi : TmClosed start f.hi := by
    change TmClosed start (Gen.configurationHistory ⟨n⟩ log).hi
    rw [configurationHistoryHi]
    exact enc.len.1.1.closed.mono ex.1
  have same := configurationHistory_extends wf ws ex assign enc scope
  rw [← same]
  apply SFiltered_any_spec f _ assign pred hi
  apply Builds.bindMask ws assign env m _ _
  intro mid k x wm em hk
  let ext := ex.trans em
  let bound := bindValue env (bvarId k) (.int x)
  have mask := configurationMask_spec wm assign bound (enc.extends ext) (scope.extends ext) hk
  change Builds mid (f.mask k)
    (Denotes assign bound (.bool (historyMaskValue mid assign log x))) at mask
  rw [historyMask_extends em assign (enc.extends ex),
    ← historyMask_den ws assign (enc.extends ex) (scope.extends ex)] at mask
  unfold m SFiltered.maskedElem
  apply mask.bind
  intro out keep wo eo hKeep
  have elem := configurationElem_member wo assign bound (enc.extends (ext.trans eo))
    (scope.extends (ext.trans eo)) (hk.extends eo) hp
  rw [← configurationElem_frame ws wo (em.trans eo) assign (enc.extends ex) (scope.extends ex)] at elem
  apply elem.bind
  intro fin row wf' ef hrow
  exact and2_spec wf' assign bound (hKeep.extends ef) hrow

theorem historyMembers_spec {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {log : SList} (enc : LogEnc ir assign n log) (scope : LogScoped ir log)
    : Builds ir (Gen.configurationMembers ⟨n⟩ (Gen.configurationHistory ⟨n⟩ log))
        (fun out bits =>
          bits.size = n
          ∧ evalSSet out assign n bits
            = Model.Node.configurationMembers
                (Model.Node.configurationHistory (decodeLog ir assign n log))) := by
  rw [← configurationHistory_spec wf assign enc scope]
  apply configurationMembers_spec wf assign
  intro mid p hp wm em
  exact historyAnyMember_den wf assign enc scope mid wm em hp

end

private def BitCheck (assign : Nat → IrVal) (b : Bool) (out : Ir) (t : Tm) : Prop :=
  TmHasSort out .bool t ∧ Denotes assign (fun _ => .int 0) (.bool b) out t

private theorem BitCheck.extends {a b : Ir} {assign : Nat → IrVal} {v : Bool} {t : Tm}
    (h : BitCheck assign v a t) (ext : IrExtends a b)
    : BitCheck assign v b t :=
  ⟨h.1.extends ext,h.2.extends ext⟩

private inductive BitChecks (assign : Nat → IrVal) (ir : Ir) : List Tm → List Bool → Prop
  | nil : BitChecks assign ir [] []
  | cons {t v ts vs}
    : BitCheck assign v ir t → BitChecks assign ir ts vs
      → BitChecks assign ir (t :: ts) (v :: vs)

private theorem Checked.andBits {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {assign : Nat → IrVal} {wires : List Tm} {values : List Bool}
    (h : BitChecks assign ir wires values)
    : Checked ir (andL wires) (BitCheck assign (values.all id)) := by
  have eval : wires.all (fun t => (evalClosed ir assign t).asBool) = values.all id := by
    induction h with
    | nil => rfl
    | cons hd _ ih =>
        rw [List.all_cons,List.all_cons,show evalClosed ir assign _ = _ from hd.2.2,ih]
        rfl
  have inputs : ∀ t ∈ wires, ∃ v, BitCheck assign v ir t := by
    clear eval
    induction h with
    | nil => simp
    | cons h _ ih =>
        simp only [List.mem_cons]
        rintro t (rfl | hm)
        · exact ⟨_,h⟩
        · exact ih t hm
  have typed := Checked.logic wf ws true wires (fun t ht => (inputs t ht).choose_spec.1)
  have sem := andL_spec wf wires assign (fun _ => .int 0)
    (fun t ht => let ⟨v,hv⟩ := inputs t ht; ⟨hv.2.1,v,hv.2.2⟩)
  rw [← eval]
  exact typed.withSemantics sem

private theorem Checked.leNat {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {assign : Nat → IrVal} {a b : Tm} {x y : Nat}
    (hx : Denotes assign (fun _ => .int 0) (.int x) ir a)
    (hy : Denotes assign (fun _ => .int 0) (.int y) ir b)
    : Checked ir (Gen.le a b) (BitCheck assign (decide (x ≤ y))) := by
  have h := le_spec wf hx.1 hy.1 assign (fun _ => .int 0)
  simp only [hx.2,hy.2,IrVal.asInt,Int.ofNat_le] at h
  exact ((Checked.le wf ws hx.1 hy.1).mono (fun _ _ _ _ _ h => h.1)).withSemantics h

private theorem Checked.primaryBit {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {assign : Nat → IrVal} {n : Nat} {st : SNode} (enc : NodeEnc ir assign n st)
    : Checked ir (eqK st.role ROLE_PRIMARY)
        (BitCheck assign (decide ((decodeNode ir assign n st).role = .primary))) := by
  let r := (evalClosed ir assign st.role).asInt
  have h := eqT_int_spec wf assign (fun _ => .int 0) enc.role.denotesInt
    (Denotes.int ir assign _ ROLE_PRIMARY)
  have equiv : (r == ROLE_PRIMARY) = decide (decodeRole r = .primary) := by
    rw [Bool.eq_iff_iff,beq_iff_eq,decide_eq_true_eq]
    have lower : 0 ≤ r := enc.role.2
    have upper : r ≤ 4 := enc.roleBound
    have range : r = 0 ∨ r = 1 ∨ r = 2 ∨ r = 3 ∨ r = 4 := by omega
    rcases range with a | a | a | a | a <;> rw [a] <;> decide
  change Builds ir (eqK st.role ROLE_PRIMARY) (Denotes assign (fun _ => .int 0) (.bool (r == ROLE_PRIMARY))) at h
  rw [equiv] at h
  exact (Checked.eqInt wf ws enc.role.1.1 (b := .int ROLE_PRIMARY) rfl).withSemantics h

section
attribute [local irreducible] Gen.termAt Gen.messageEntries SList.all Gen.eligiblePeers
  Gen.SNode.isRetiredCommitted

private theorem sendEntriesCheck_of_membership_spec {ir : Ir} (wf : IrWF ir)
    (ws : ConsSortWF ir) (c : Ctx) (self dst stop : Nat) (assign : Nat → IrVal)
    {st : SNode} {endIndex : Tm} (enc : NodeEnc ir assign c.n st)
    (scope : LogScoped ir st.log) (inside : dst < c.n)
    (endSort : TmHasSort ir .int endIndex)
    (endValue : Denotes assign (fun _ => .int 0) (.int stop) ir endIndex)
    (endFree : BinderFree ir endIndex)
    (eligible
      : ∀ mid,
          IrWF mid
          → IrExtends ir mid
          → ConsSortWF mid
          → Checked mid (Gen.eligiblePeers c st self)
              (fun out bits =>
                BitCheck assign
                  (decide
                    (dst ∈ Model.Node.eligiblePeers (decodeNode ir assign c.n st) self))
                  out bits[dst]!))
    (retired
      : ∀ mid,
          IrWF mid
          → IrExtends ir mid
          → ConsSortWF mid
          → Checked mid (st.isRetiredCommitted c self)
              (fun out t =>
                BitCheck assign
                  (decide ((decodeNode ir assign c.n st).isRetiredCommitted self)) out t
                ∧ NotChildSorted out t
                ∧ NotInput out assign (fun _ => .int 0) t))
    : Checked ir (sendEntriesCheck c self dst st endIndex)
        (BitCheck assign
          (decide (sendEntriesAllowed self dst stop (decodeNode ir assign c.n st)))) := by
  let state := decodeNode ir assign c.n st
  let env : Nat → IrVal := fun _ => .int 0
  let p := st.sent[dst]!
  let prev := state.sentIndex dst
  have idx : dst < st.sent.size := enc.sentSize.symm ▸ inside
  have hp : IntEnc ir assign 0 p := by
    unfold p
    rw [getElem!_pos st.sent dst idx]
    exact enc.sent _ (Array.getElem_mem idx)
  have prevEq : (evalClosed ir assign p).asInt.toNat = prev := (peerNat ir assign st.sent idx).symm
  have prevVal : Denotes assign env (.int prev) ir p := by
    rw [← prevEq]
    exact hp.denotesNat
  have hs := intEnc_fromDenotes endSort endValue (show (0 : Int) ≤ stop by omega)
  have len : Denotes assign env (.int state.log.length) ir st.log.len := by
    rw [show state.log.length = _ from decodeLog_length ir assign c.n st.log]
    exact enc.log.len.denotesNat
  unfold sendEntriesCheck
  apply ((Checked.termAt wf ws st.log enc.log endSort).withSemantics
          (termAt_allEnvs wf assign enc.log scope
            (fun env => endFree.denoteIn endValue env))).bind
  rintro mid term wm em sm ⟨termTy,termVal⟩
  have primary := Checked.primaryBit wm sm (enc.extends em)
  rw [decodeNode_extends em assign enc] at primary
  apply primary.bind
  intro m1 primary w1 e1 s1 h1
  let ext1 := em.trans e1
  apply (eligible m1 w1 ext1 s1).bind
  intro m2 peers w2 e2 s2 h2
  let ext2 := ext1.trans e2
  apply (Checked.leNat w2 s2 (prevVal.extends ext2) (endValue.extends ext2)).bind
  intro m3 before w3 e3 s3 h3
  let ext3 := ext2.trans e3
  apply (Checked.leNat w3 s3 (endValue.extends ext3) (len.extends ext3)).bind
  intro m4 within w4 e4 s4 h4
  let ext4 := ext3.trans e4
  apply (Checked.messageEntriesEncoded w4 s4 st.log (enc.log.extends ext4)
    (hp.extends ext4) (hs.extends ext4)).bind
  rintro m5 batch w5 e5 s5 ⟨batchEnc,batchEq,columns⟩
  have colFree : ∀ t ∈ batch.arrs, BinderFree m5 t := by
    rw [columns]
    exact (scope.extends (ext4.trans e5)).2.2
  have uniform := logAllTerm_spec w5 s5 assign batchEnc colFree
    (termTy.extends (e1.trans (e2.trans (e3.trans (e4.trans e5)))))
    (fun env => (termVal env).extends (e1.trans (e2.trans (e3.trans (e4.trans e5)))))
  rw [decodeLog_extends ext4 assign enc.log,hp.1.eval_extends ext4,hs.1.eval_extends ext4,
    prevEq,show evalClosed ir assign endIndex = _ from endValue.2,IrVal.asInt,Int.toNat_natCast] at batchEq
  rw [batchEq] at uniform
  have checkedUniform : Checked m5 (batch.all fun row => eqT row[E_TERM]! term)
      (BitCheck assign ((Model.Node.messageEntries state.log prev stop).all
        (fun e => e.term == Model.Node.termAt state.log stop))) := uniform
  apply checkedUniform.bind
  intro m6 uniform w6 e6 s6 h6
  let ext6 := ext4.trans (e5.trans e6)
  apply (retired m6 w6 ext6 s6).bind
  rintro m7 r w7 e7 s7 ⟨hr,hrSort,hrSem⟩
  apply ((Checked.not w7 s7 hr.1.closed hrSort).withSemantics
    (notT_spec w7 assign env hr.2 hrSem)).bind
  rintro m8 notRet w8 e8 s8 ⟨hnSort,hn⟩
  let ext8 := ext6.trans (e7.trans e8)
  have nonempty := (Checked.lt w8 s8 (prevVal.extends ext8).1 (endValue.extends ext8).1).withSemantics
    (lt_denotes w8 assign env (prevVal.extends ext8) (endValue.extends ext8))
  apply nonempty.bind
  rintro m9 advances w9 e9 s9 ⟨haSort,ha⟩
  apply ((Checked.orTwo w9 s9 (hnSort.extends e9) haSort).withSemantics
    (or2_spec w9 assign env (hn.extends e9) ha)).bind
  rintro out allowed wo eo so ⟨hlSort,hl⟩
  let b1 := h1.extends (e2.trans (e3.trans (e4.trans (e5.trans (e6.trans (e7.trans (e8.trans (e9.trans eo))))))))
  let b2 := h2.extends (e3.trans (e4.trans (e5.trans (e6.trans (e7.trans (e8.trans (e9.trans eo)))))))
  let b3 := h3.extends (e4.trans (e5.trans (e6.trans (e7.trans (e8.trans (e9.trans eo))))))
  let b4 := h4.extends (e5.trans (e6.trans (e7.trans (e8.trans (e9.trans eo)))))
  let b6 := h6.extends (e7.trans (e8.trans (e9.trans eo)))
  have done := Checked.andBits wo so (.cons b1 (.cons b2 (.cons b3 (.cons b4 (.cons b6
    (.cons (show BitCheck assign _ out allowed from ⟨hlSort,hl⟩) .nil))))))
  apply done.mono
  intro fin bit _ _ _ ⟨sort,den⟩
  refine ⟨sort,den.1,den.2.trans ?_⟩
  apply congrArg IrVal.bool
  rw [Bool.eq_iff_iff]
  simp only [List.all_cons,List.all_nil,id_eq,Bool.and_true,Bool.and_eq_true,Bool.or_eq_true,
    Bool.not_eq_true',decide_eq_false_iff_not,decide_eq_true_eq,Int.ofNat_lt, sendEntriesAllowed]
  rfl

theorem sendEntries_of_membership_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (sc : CmdsScoped ir) (c : Ctx) (self dst stop : Nat) (assign : Nat → IrVal)
    {st : SNode} {endIndex : Tm} (enc : NodeEnc ir assign c.n st)
    (scope : LogScoped ir st.log) (inside : dst < c.n)
    (frontier : CommitInLog (decodeNode ir assign c.n st))
    (endSort : TmHasSort ir .int endIndex)
    (endValue : Denotes assign (fun _ => .int 0) (.int stop) ir endIndex)
    (endFree : BinderFree ir endIndex)
    (eligible
      : ∀ mid,
          IrWF mid
          → IrExtends ir mid
          → ConsSortWF mid
          → Builds mid (Gen.eligiblePeers c st self)
              (fun out bits =>
                ConsSortWF out
                ∧ out.cmds = mid.cmds
                ∧ TmHasSort out .bool bits[dst]!
                ∧ Denotes assign (fun _ => .int 0)
                    (.bool
                      (decide
                        (dst
                          ∈ Model.Node.eligiblePeers (decodeNode ir assign c.n st) self)))
                    out bits[dst]!))
    (retired
      : ∀ mid,
          IrWF mid
          → IrExtends ir mid
          → ConsSortWF mid
          → Builds mid (st.isRetiredCommitted c self)
              (fun out t =>
                ConsSortWF out
                ∧ out.cmds = mid.cmds
                ∧ (TmHasSort out .bool t
                    ∧ Denotes assign (fun _ => .int 0)
                        (.bool
                          (decide
                            ((decodeNode ir assign c.n st).isRetiredCommitted self)))
                        out t)
                ∧ NotChildSorted out t
                ∧ NotInput out assign (fun _ => .int 0) t))
    : Builds ir ((Gen.sendEntries c self st dst endIndex).run {})
        (EncodedStep assign c.n self
          ((Model.Node.sendEntries (CCF.Capabilities.record self) self
              (decodeNode ir assign c.n st) dst stop).run
            {})) := by
  have check := sendEntriesCheck_of_membership_spec wf ws c self dst stop assign enc scope inside
    endSort endValue endFree eligible retired
  exact sendEntries_of_guard_spec sc c self dst stop assign enc inside frontier endSort endValue check

end

section
attribute [local irreducible] SList.push

private theorem appendEntry_noConfig_run (ir : Ir) (c : Ctx) (self : Nat) (st : SNode)
    (content : Model.Node.EntryContent) (hc : content.metadata.configuration = none)
    (hr : ¬content.metadata.retirementConfirmations.Nonempty)
    : ((Gen.appendEntry c self st content).run {}).run ir =
      ((do
        let add ← (if content.isSignature then
          (do let test ← lt (.int 0) st.log.len; (guardE test).run {})
          else Pure.pure ((), {}))
        let log ← st.log.push (entryRecord c st.ct content)
        return ({ st with log }, add.2)) : GM (SNode × Eff)).run ir := by
  have normalized : Gen.appendEntry c self st content = (do
    if content.isSignature then guardE (← lt (.int 0) st.log.len)
    return { st with log := ← st.log.push (entryRecord c st.ct content) }) := by
    simp [Gen.appendEntry, hc, hr]
  rw [normalized]
  cases content.isSignature <;>
    simp only [Bool.false_eq_true, ite_false, ite_true, StateT.run_bind, run_lift,
      bind_assoc, pure_bind, StateT.run_pure]

private theorem appendEntry_noConfig_concrete (caps : Model.Node.Caps) (self : Nat)
    (s : NodeState) (content : Model.Node.EntryContent)
    (hc : content.metadata.configuration = none)
    (hr : ¬content.metadata.retirementConfirmations.Nonempty)
    : (Model.Node.appendEntry caps self s content).run {} =
      if content.isSignature = true ∧ s.log = [] then none
      else some ({ s with log := s.log ++ [⟨s.currentTerm, content⟩] }, {}) := by
  rw [appendEntry_eq]
  unfold appendGuards appendConfig
  by_cases sig : content.isSignature = true <;>
    by_cases empty : s.log = [] <;>
    simp [sig, empty, hr, hc, guard, StateT.run_pure, Option.pure_def]
  rfl

/-- The append hook for entries which change neither membership nor retirement. -/
theorem appendEntry_noConfig_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (sc : CmdsScoped ir) (c : Ctx) (self : Nat) (assign : Nat → IrVal)
    {st : SNode} (enc : NodeEnc ir assign c.n st)
    (frontier : CommitInLog (decodeNode ir assign c.n st))
    (content : Model.Node.EntryContent)
    (hc : content.metadata.configuration = none)
    (hr : ¬content.metadata.retirementConfirmations.Nonempty)
    : Builds ir ((Gen.appendEntry c self st content).run {})
        (EncodedStep assign c.n self
          ((Model.Node.appendEntry (CCF.Capabilities.record self) self
            (decodeNode ir assign c.n st) content).run {})) := by
  let state := decodeNode ir assign c.n st
  let pass := !(content.isSignature && state.log.isEmpty)
  let env : Nat → IrVal := fun _ => .int 0
  have both : Checked ir (if content.isSignature then
      (do let test ← lt (.int 0) st.log.len; (guardE test).run {})
      else Pure.pure ((), {})) (fun out r =>
        r.2.sends = #[] ∧ Denotes assign env (.bool pass) out r.2.ok) := by
    cases h : content.isSignature
    · exact Checked.pure wf ws ⟨rfl, by simpa [pass,h] using Denotes.bool ir assign env true⟩
    · simp only [ite_true]
      have len : Denotes assign env (.int state.log.length) ir st.log.len := by
        rw [show state.log.length = _ from decodeLog_length ir assign c.n st.log]
        exact enc.log.len.denotesNat
      have checked := (Checked.lt wf ws (a := .int 0) (b := st.log.len) trivial len.1).withSemantics
        (lt_denotes wf assign env (Denotes.int ir assign env 0) len)
      apply checked.bind
      rintro mid g wm _ sm ⟨typed,value⟩
      have eq : decide ((0 : Int) < (state.log.length : Int)) = pass := by
        unfold pass
        rw [h]
        cases state.log <;> simp
      rw [eq] at value
      exact (Checked.initialGuard wm sm typed).withSemantics (initialGuard_spec wm assign value)
        |>.mono (fun _ _ _ _ _ h => h.2)
  have within : EntryWithin c.n ⟨0,content⟩ := by
    refine ⟨?_, ?_⟩
    · simp [hc]
    · intro i hi
      exact False.elim (hr ⟨i,hi⟩)
  rw [Builds.congr (appendEntry_noConfig_run ir c self st content hc hr),
    appendEntry_noConfig_concrete _ self state content hc hr]
  apply Builds.bind both
  rintro mid ⟨_,eff⟩ wm em ⟨sm,cmds1,empty,hpass⟩
  have push := pushEntry_spec wm sm c assign (enc.extends em) content within
  rw [decodeNode_extends em assign enc] at push
  apply push.bind
  rintro out log wo eo ⟨so,cmds,encLog,decLog⟩
  apply Builds.pure wo
  let next := { st with log }
  let ext := em.trans eo
  have nextEnc : NodeEnc out assign c.n next := { enc.extends ext with log := encLog }
  have nextEq : decodeNode out assign c.n next =
      { state with log := state.log ++ [⟨state.currentTerm,content⟩] } := by
    have h := decodeNode_extends ext assign enc
    have e : decodeNode out assign c.n next = { decodeNode out assign c.n st with
        log := decodeLog out assign c.n log } := rfl
    rw [e,h,decLog]
  have pcmd : ((if content.isSignature = true ∧ state.log = [] then none
      else some ({ state with log := state.log ++ [⟨state.currentTerm, content⟩] }, {})) =
      (if pass then some ({ state with log := state.log ++ [⟨state.currentTerm, content⟩] }, {})
      else none : StepOutcome)) := by
    unfold pass
    cases content.isSignature <;> cases state.log <;> rfl
  rw [pcmd]
  change eff.sends = #[] at empty
  change EncodedStep assign c.n self _ out (next,eff)
  refine ⟨so,CmdsScoped.extends ext (cmds.trans cmds1) sc,nextEnc,?_,?_,?_⟩
  · simp [empty,SendsEnc]
  · rw [nextEq]
    change CommitInLog state at frontier
    unfold CommitInLog at *
    change state.commitIndex ≤ (state.log ++ [Model.Node.Entry.mk state.currentTerm content]).length
    rw [List.length_append,List.length_singleton]
    omega
  · have ok : evalClosed out assign eff.ok = .bool pass := (hpass.extends eo).2
    cases h : pass
    · simpa only [h, Bool.false_eq_true, ite_false, StepSimulates] using ok
    · simp [StepSimulates,h,ok,decodeSends,empty,nextEq,NodeStateEqOn.refl]

end

private def BitsSorted (n : Nat) (ir : Ir) (xs : SSet) : Prop :=
  xs.size = n ∧ ∀ t ∈ xs, TmHasSort ir .bool t

private theorem Checked.buildBits {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (n : Nat) (f : Nat → GM Tm)
    (step : ∀ i < n, ∀ mid, IrWF mid → IrExtends ir mid → ConsSortWF mid →
      Checked mid (f i) (fun out t => TmHasSort out .bool t)) :
    Checked ir (forIn' ([:n] : Std.Legacy.Range) #[] fun i _ bits => do
      return .yield (bits.push (← f i))) (BitsSorted n) := by
  let r : Std.Legacy.Range := [:n]
  let inv (k : Nat) (mid : Ir) (bits : SSet) :=
    ConsSortWF mid ∧ mid.cmds = ir.cmds ∧ BitsSorted k mid bits
  change Builds ir (forIn' r #[] _) (inv n)
  rw [Std.Legacy.Range.forIn'_eq_forIn'_range']
  have hr : r.size = n := by simp [r]
  have h := Builds.forRange inv 0 r.size
    (fun i _ bits => do return .yield (bits.push (← f i))) ir #[] wf
    ⟨ws,rfl,rfl,by simp⟩
  rw [Nat.zero_add] at h
  apply (h ?_).mono
  · intro out bits _ _ hb
    exact hr ▸ hb
  · rintro i hi bits mid wm em ⟨sm,cmds,size,types⟩
    have inside : i < n := by
      have h := Std.Legacy.Range.mem_of_mem_range' (r := r) hi
      exact h.2.1
    apply Builds.bind (step i inside mid wm em sm)
    rintro out bit wo eo ⟨so,cmds',typed⟩
    apply Builds.pure wo
    refine ⟨bits.push bit,rfl,so,?_,by simp [size],?_⟩
    · exact cmds'.trans cmds
    · intro t ht
      rw [Array.mem_push] at ht
      rcases ht with ht | rfl
      · exact (types t ht).extends eo
      · exact typed

section
attribute [local irreducible] Gen.configurationHistory

private theorem Checked.historyAnyMember {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (log : SList) (enc : LogEnc ir assign n log)
    {p : Nat} (hp : p < n) :
    Checked ir ((Gen.configurationHistory ⟨n⟩ log).any (fun row => Pure.pure row[C_NODES+p]!))
      (fun out t => TmHasSort out .bool t) := by
  let h := Gen.configurationHistory ⟨n⟩ log
  have hi : TmClosed ir h.hi := by
    rw [show h.hi = log.len from configurationHistoryHi ⟨n⟩ log]
    exact enc.len.1.1.closed
  unfold SFiltered.any foldAny
  refine Checked.foldConst wf ws .any (.int 0) h.hi trivial hi
    (fun k => h.maskedElem k (fun row => Pure.pure row[C_NODES+p]!))
    (.bool false) (.bool false) .bool trivial rfl ?_
  intro mid k wm sm em hk
  unfold SFiltered.maskedElem
  apply (Checked.historyMask wm sm log (enc.extends em) hk).bind
  intro out keep wo eo so hKeep
  apply (Checked.historyElement wo so log (enc.extends (em.trans eo)) (hk.extends eo)).bind
  rintro fin row wf' ef sf ⟨_,_,typed⟩
  exact Checked.andTwo wf' sf (hKeep.extends ef) (typed p hp)

theorem historyMembers_encoded {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (assign : Nat → IrVal) {n : Nat} {log : SList} (enc : LogEnc ir assign n log)
    (scope : LogScoped ir log) :
    Builds ir (Gen.configurationMembers ⟨n⟩ (Gen.configurationHistory ⟨n⟩ log))
      (fun out bits => ConsSortWF out ∧ out.cmds = ir.cmds ∧ bits.size = n ∧
        (∀ t ∈ bits, TmHasSort out .bool t) ∧ evalSSet out assign n bits =
        Model.Node.configurationMembers (Model.Node.configurationHistory (decodeLog ir assign n log))) := by
  have shape : Checked ir (Gen.configurationMembers ⟨n⟩ (Gen.configurationHistory ⟨n⟩ log))
      (BitsSorted n) := by
    unfold Gen.configurationMembers SFiltered.unionAt
    apply Checked.buildBits wf ws n
    intro i hi mid wm em sm
    exact Checked.historyAnyMember wm sm log (enc.extends em) hi
  apply (shape.withSemantics (historyMembers_spec wf assign enc scope)).mono
  rintro out bits _ _ _ ⟨⟨size,typed⟩,_,eq⟩
  exact ⟨size,typed,eq⟩

end

private theorem run_twoIntBinders {α : Type} (ir : Ir) (body : Array Tm → GM α) :
    (binders #[.int,.int] body).run ir = ((do
      let a ← Gen.mk .bvar #[.int ir.depth, .bool false] .int
      let b ← Gen.mk .bvar #[.int ((ir.depth : Int)+1), .bool false] .int
      modify fun w => { w with depth := ir.depth + 2 }
      let r ← body #[a,b]
      modify fun w => { w with depth := ir.depth }
      return r) : GM α).run ir := by
  unfold binders
  rw [run_bind, run_get]
  simp [List.range'_succ, show (Srt.int == Srt.bool) = false from rfl]

private theorem Checked.twoIntBinders {α : Type} {ir : Ir} (wf : IrWF ir)
    (ws : ConsSortWF ir) (body : Array Tm → GM α) (P : Ir → α → Prop)
    (stable : ∀ a b x, IrExtends a b → P a x → P b x)
    (step : ∀ mid k acc, IrWF mid → ConsSortWF mid → IrExtends ir mid →
      TmHasSort mid .int k → TmHasSort mid .int acc → Checked mid (body #[k,acc]) P) :
    Checked ir (binders #[.int,.int] body) P := by
  rw [Checked.congr (run_twoIntBinders ir body)]
  apply (Checked.mk wf ws .bvar #[.int ir.depth, .bool false] .int #[] (by simp [TmBelow]) rfl).bind
  intro mid k wm em sm hk
  apply (Checked.mk wm sm .bvar #[.int ((ir.depth : Int)+1), .bool false] .int #[]
    (by simp [TmBelow]) rfl).bind
  intro out a wo eo so ha
  apply (Checked.depth wo so (ir.depth+2)).bind
  rintro bound _ wb eb sb rfl
  apply (step _ k a wb sb (em.trans (eo.trans eb))
    (hk.sorted.extends (eo.trans eb)) (ha.sorted.extends eb)).bind
  intro fin result wf' _ sf hv
  apply (Checked.depth wf' sf ir.depth).bind
  intro last _ wl el sl _
  exact Checked.pure wl sl (stable fin last result el hv)

section
attribute [local irreducible] Gen.configurationHistory

private theorem Checked.historyRanks {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (log : SList) (enc : LogEnc ir assign n log) :
    Checked ir (Gen.configurationHistory ⟨n⟩ log).ranks (fun out t => TmHasSort out (.arr .int) t) := by
  let hist := Gen.configurationHistory ⟨n⟩ log
  let step (k acc : Tm) : GM Tm := do
    let bit ← hist.mask (← Gen.addK k (-1))
    Gen.addT acc (← boolInt bit)
  let body (vs : Array Tm) : GM (Tm × Tm × Tm) := do
    return (vs[0]!, vs[1]!, ← step vs[0]! vs[1]!)
  let P (out : Ir) (r : Tm × Tm × Tm) :=
    TmClosed out r.1 ∧ TmClosed out r.2.1 ∧ TmClosed out r.2.2
  have built : Checked ir (binders #[.int,.int] body) P := by
    apply Checked.twoIntBinders wf ws body P
    · rintro a b ⟨k,acc,val⟩ ext ⟨hk,ha,hv⟩
      exact ⟨hk.mono ext.1,ha.mono ext.1,hv.mono ext.1⟩
    · intro mid k acc wm sm em hk ha
      change Checked mid (step k acc >>= fun t => Pure.pure (k,acc,t)) P
      have h : Checked mid (step k acc) (fun out t => TmHasSort out .int t) := by
        unfold step
        apply (Checked.addK wm sm hk (-1)).bind
        intro top k' wt et st ht
        apply (Checked.historyMask wt st log (enc.extends (em.trans et)) ht).bind
        intro out b wo eo so hb
        have cast := Checked.iteNonBool wo so (c := b) (a := .int 1) (b := .int 0)
          (s := .int) (by decide) hb.closed rfl rfl
        apply cast.bind
        intro fin cnt wf' ef sf hn
        exact Checked.add wf' sf (ha.extends (et.trans (eo.trans ef))) hn
      apply h.bind
      intro out val wo eo so hv
      exact Checked.pure wo so ⟨hk.closed.mono eo.1,ha.closed.mono eo.1,hv.closed⟩
  unfold SFiltered.ranks scan
  apply built.bind
  rintro out ⟨k,a,t⟩ wo _ so ⟨hk,ha,ht⟩
  apply (Checked.mk wo so .scan #[k,a,.int 0,t] (.arr .int) #[bvarId k,bvarId a]
    (by simp [hk,ha,ht,TmBelow]) rfl).mono
  exact fun _ _ _ _ _ h => h.sorted

private theorem committedHistoryCount_env {ir : Ir} (wf : IrWF ir) (assign env : Nat → IrVal)
    {n : Nat} {log : SList} (enc : LogEnc ir assign n log) (scope : LogScoped ir log)
    {ci : Tm} {commit : Nat} (hc : Denotes assign (fun _ => .int 0) (.int commit) ir ci)
    (free : BinderFree ir ci) :
    Builds ir (((Gen.configurationHistory ⟨n⟩ log).filter (fun cfg => le cfg[C_INDEX]! ci)).length)
      (Denotes assign env (.int
        (((Model.Node.configurationHistory (decodeLog ir assign n log)).filter
          (fun cfg => cfg.index ≤ commit)).length))) := by
  let hist := Gen.configurationHistory ⟨n⟩ log
  let f := hist.filter fun cfg => le cfg[C_INDEX]! ci
  let pred (x : Int) := evalMasked ir assign f x
  have hhi : f.hi = log.len := configurationHistoryHi ⟨n⟩ log
  have len : Denotes assign env (.int (evalClosed ir assign log.len).asInt.toNat) ir f.hi := by
    rw [hhi]
    exact scope.2.1.denoteIn enc.len.denotesNat env
  have count := congrArg List.length (committedConfigurations_spec wf assign enc scope hc)
  rw [List.length_map] at count
  have body := Builds.bindMask wf assign env (fun k => f.mask k) pred (.int 1) ?_
  · have folded := foldSum_spec (.int 0) f.hi f.mask (fun _ => pure (.int 1)) (.int 0) .int
      assign env pred (fun _ => .int 1) trivial len.1 rfl (body.mono (by
        rintro out ⟨k,c,t⟩ _ _ ⟨hk,ht,eq,pred⟩
        change t = .int 1 at eq
        subst t
        exact ⟨hk,ht,trivial,pred,fun _ => (Denotes.int out assign _ 1).2⟩))
    change Builds ir (foldWith .sum (.int 0) f.hi f.mask (fun _ => pure (.int 1)) (.int 0)) _
    apply folded.mono
    intro out wire _ _ h
    refine ⟨h.1,h.2.trans ?_⟩
    rw [len.2,evalTm.eq_2]
    let m := (evalClosed ir assign log.len).asInt.toNat
    have nonneg : ¬ (m : Int) < 0 := by omega
    change evalFold .sum 0 (m : Int) pred (fun _ => .int 1) (.int 0) = _
    rw [← count]
    change evalFold .sum 0 (m : Int) pred (fun _ => .int 1) (.int 0) =
      .int (evalSFiltered ir assign f).length
    have hiSem : (evalClosed ir assign f.hi).asInt = m := by
      rw [hhi,(show evalClosed ir assign log.len = .int m from enc.len.denotesNat.2)]
      rfl
    unfold evalSFiltered
    rw [hiSem,List.length_map]
    simp only [evalFold,show ¬(m : Int) < 0 from nonneg,ite_false,IrVal.asInt]
    change IrVal.int ((foldIndices 0 (m : Int)).foldl
      (fun a x => if pred x then a + 1 else a) 0) = _
    rw [foldCount,Int.zero_add,List.countP_eq_length_filter]
  · intro mid k x wm em hk
    let bound := bindValue env (bvarId k) (.int x)
    have c := (free.extends em).denoteIn (hc.extends em) bound
    have mask := configurationCount_wire wm assign bound (enc.extends em) (scope.extends em) hk c
    change Builds mid (f.mask k)
      (Denotes assign bound (.bool (historyMaskValue mid assign log x && decide (x+1 ≤ (commit : Int))))) at mask
    rw [historyMask_extends em assign enc]
      at mask
    unfold pred
    rw [filteredHistoryMask_den wf assign enc scope hc]
    exact mask

private theorem activeConfigurations_dropWire {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    {n : Nat} {log : SList} (enc : LogEnc ir assign n log) (scope : LogScoped ir log)
    {ci : Tm} {commit : Nat} (hc : Denotes assign (fun _ => .int 0) (.int commit) ir ci)
    (free : BinderFree ir ci) :
    Builds ir (Gen.activeConfigurations ⟨n⟩ log ci) (fun out f =>
      ∃ drop, f = (Gen.configurationHistory ⟨n⟩ log).drop drop ∧ ∀ env,
        Denotes assign env (.int ((
          (Model.Node.configurationHistory (decodeLog ir assign n log)).filter
            (fun cfg => cfg.index ≤ commit)).length - 1 : Nat)) out drop) := by
  let history := Gen.configurationHistory ⟨n⟩ log
  let committed := ((Model.Node.configurationHistory (decodeLog ir assign n log)).filter
    (fun cfg => cfg.index ≤ commit)).length
  have length := Builds.all _ (fun env => committedHistoryCount_env wf assign env enc scope hc free)
    (fun _ => .int 0)
  unfold Gen.activeConfigurations
  apply length.bind
  intro mid k wm _ hk
  have drop := Builds.all _ (fun env => natSub_spec wm committed 1 assign env (hk env)
    (Denotes.int mid assign env 1)) (fun _ => .int 0)
  apply drop.bind
  intro out d wo _ hd
  apply Builds.pure wo
  exact ⟨d,rfl,hd⟩

attribute [local irreducible] SFiltered.ranks

set_option maxHeartbeats 650000 in
private theorem Checked.historyDropMask {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (log : SList) (enc : LogEnc ir assign n log)
    {drop k : Tm} (hd : TmClosed ir drop) (hk : TmHasSort ir .int k) :
    Checked ir (((Gen.configurationHistory ⟨n⟩ log).drop drop).mask k)
      (fun out t => TmHasSort out .bool t) := by
  let hist := Gen.configurationHistory ⟨n⟩ log
  change Checked ir (hist.mask k >>= fun keep =>
    hist.rankAt k >>= fun rank => Gen.le drop rank >>= fun take => andL [keep,take]) _
  apply (Checked.historyMask wf ws log enc hk).bind
  intro mid keep wm em sm hKeep
  simp only [SFiltered.rankAt,bind_assoc]
  apply (Checked.historyRanks wm sm log (enc.extends em)).bind
  intro out ranks wo eo so hr
  apply (emitSelect wo so hr (hk.closed.mono (em.trans eo).1)).bind
  intro fin r wf' ef sf rf
  apply (Checked.le wf' sf (a := drop) (b := r)
    (hd.mono (em.trans (eo.trans ef)).1) rf.sorted.closed).bind
  rintro next take wn en sn ⟨hTake,_⟩
  exact Checked.andTwo wn sn (hKeep.extends (eo.trans (ef.trans en))) hTake

set_option maxHeartbeats 650000 in
private theorem historyDropMask_den {a mid : Ir} (wa : IrWF a) (wm : IrWF mid)
    (ext : IrExtends a mid) (assign env : Nat → IrVal)
    {n : Nat} {log : SList} (enc : LogEnc a assign n log) (scope : LogScoped a log)
    {drop k : Tm} {x : Int} {amount : Nat} (hd : ∀ env, Denotes assign env (.int amount) a drop)
    (hk : Denotes assign env (.int x) mid k) :
    Builds mid (((Gen.configurationHistory ⟨n⟩ log).drop drop).mask k)
      (Denotes assign env (.bool
        (evalMasked a assign (Gen.configurationHistory ⟨n⟩ log) x &&
          decide (amount ≤ prefixRank (evalMasked a assign (Gen.configurationHistory ⟨n⟩ log)) x)))) := by
  let hist := Gen.configurationHistory ⟨n⟩ log
  change Builds mid (hist.mask k >>= fun keep =>
    hist.rankAt k >>= fun rank => le drop rank >>= fun take => andL [keep,take]) _
  have mask := configurationMask_spec wm assign env (enc.extends ext) (scope.extends ext) hk
  change Builds mid (hist.mask k) (Denotes assign env (.bool (historyMaskValue mid assign log x))) at mask
  rw [historyMask_extends ext assign enc, ← historyMask_den wa assign enc scope] at mask
  apply mask.bind
  intro out keep wo eo hKeep
  simp only [SFiltered.rankAt,bind_assoc]
  apply (configurationRanks_frame wa wo (ext.trans eo) assign env enc scope).bind
  intro fin ranks wf' ef hr
  have idx := hk.extends (eo.trans ef)
  have selectRank := select_denotes wf' hr.1 idx.1 assign env
  simp only [hr.2,idx.2,IrVal.apply,IrVal.asInt] at selectRank
  apply selectRank.bind
  intro next index wn en hi
  have d := (hd env).extends (ext.trans (eo.trans (ef.trans en)))
  have keeps := le_spec wn d.1 hi.1 assign env
  simp only [d.2,hi.2,IrVal.asInt,Int.ofNat_le] at keeps
  apply keeps.bind
  intro last take wl el ht
  exact and2_spec wl assign env (hKeep.extends (ef.trans (en.trans el))) ht

private theorem Checked.historyDropMembers {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} (log : SList) (enc : LogEnc ir assign n log)
    {drop : Tm} (hd : TmClosed ir drop) :
    Checked ir (Gen.configurationMembers ⟨n⟩ ((Gen.configurationHistory ⟨n⟩ log).drop drop))
      (BitsSorted n) := by
  let hist := Gen.configurationHistory ⟨n⟩ log
  let f := hist.drop drop
  have hi : TmClosed ir f.hi := by
    rw [show f.hi = log.len from configurationHistoryHi ⟨n⟩ log]
    exact enc.len.1.1.closed
  unfold Gen.configurationMembers SFiltered.unionAt
  apply Checked.buildBits wf ws n
  intro p hp mid wm em sm
  let pred (row : Array Tm) : GM Tm := Pure.pure row[C_NODES+p]!
  change Checked mid (foldWith .any (.int 0) f.hi (f.maskedElem · pred)
    (fun _ => Pure.pure (.bool false)) (.bool false)) _
  refine Checked.foldConst wm sm .any (.int 0) f.hi trivial (hi.mono em.1)
    (f.maskedElem · pred) (.bool false) (.bool false) .bool trivial rfl ?_
  intro top k wt st et hk
  let ext := em.trans et
  unfold SFiltered.maskedElem
  apply (Checked.historyDropMask wt st log (enc.extends ext) (drop := drop) (hd.mono ext.1) hk).bind
  intro out keep wo eo so hKeep
  apply (Checked.historyElement wo so log (enc.extends (ext.trans eo)) (hk.extends eo)).bind
  rintro fin row wf' ef sf ⟨_,_,typed⟩
  exact Checked.andTwo wf' sf (hKeep.extends ef) (typed p hp)

private theorem historyDropAnyMember_den {a mid : Ir} (wa : IrWF a) (wm : IrWF mid)
    (ext : IrExtends a mid) (assign : Nat → IrVal) {n : Nat} {log : SList}
    (enc : LogEnc a assign n log) (scope : LogScoped a log)
    {drop : Tm} {amount p : Nat} (hd : ∀ env, Denotes assign env (.int amount) a drop)
    (hp : p < n) :
    Builds mid (((Gen.configurationHistory ⟨n⟩ log).drop drop).any (fun row => pure row[C_NODES+p]!))
      (Denotes assign (fun _ => .int 0) (.bool
        ((evalSFiltered a assign ((Gen.configurationHistory ⟨n⟩ log).drop drop)).any
          (fun row => row[C_NODES+p]!.asBool)))) := by
  let env : Nat → IrVal := fun _ => .int 0
  let hist := Gen.configurationHistory ⟨n⟩ log
  let f := hist.drop drop
  let pred (row : Array IrVal) := row[C_NODES+p]!.asBool
  let mask (x : Int) := evalMasked a assign hist x &&
    decide (amount ≤ prefixRank (evalMasked a assign hist) x)
  have maskEval (s : Ir) (ws : IrWF s) (es : IrExtends a s) (x : Int) :
      evalMasked s assign f x = mask x := by
    apply Builds.closedMask
    exact historyDropMask_den wa ws es assign env enc scope hd (Denotes.int s assign env x)
  have same : evalSFiltered a assign f = evalSFiltered mid assign f := by
    have eqLen : evalClosed a assign f.hi = evalClosed mid assign f.hi := by
      rw [show f.hi = log.len from configurationHistoryHi ⟨n⟩ log, enc.len.1.eval_extends ext]
    have eqMask : evalMasked a assign f = evalMasked mid assign f :=
      funext fun x => (maskEval a wa (IrExtends.refl a) x).trans (maskEval mid wm ext x).symm
    have eqElem : evalFilteredElem a assign f = evalFilteredElem mid assign f :=
      funext fun x => configurationElem_frame wa wm ext assign enc scope x
    unfold evalSFiltered
    rw [eqLen,eqMask,eqElem]
  have hi : TmClosed mid f.hi := by
    rw [show f.hi = log.len from configurationHistoryHi ⟨n⟩ log]
    exact enc.len.1.1.closed.mono ext.1
  rw [same]
  apply SFiltered_any_spec f _ assign pred hi
  apply Builds.bindMask wm assign env (f.maskedElem · (fun row => pure row[C_NODES+p]!)) _ _
  intro out k x wo eo hk
  let bound := bindValue env (bvarId k) (.int x)
  have hm : Builds out (f.mask k) (Denotes assign bound (.bool (mask x))) :=
    historyDropMask_den wa wo (ext.trans eo) assign bound enc scope hd hk
  rw [← maskEval mid wm ext x] at hm
  unfold SFiltered.maskedElem
  apply hm.bind
  intro fin keep wf' ef hkeep
  have e := eo.trans ef
  have hrow := configurationElem_member wf' assign bound (enc.extends (ext.trans e))
    (scope.extends (ext.trans e)) (hk.extends ef) hp
  rw [← configurationElem_frame wm wf' e assign (enc.extends ext) (scope.extends ext)] at hrow
  apply hrow.bind
  intro next row wn en hr
  exact and2_spec wn assign bound (hkeep.extends en) hr

private theorem Builds.and {α : Type} {ir : Ir} {m : GM α} {P Q : Ir → α → Prop}
    (h : Builds ir m P) (k : Builds ir m Q) :
    Builds ir m (fun out t => P out t ∧ Q out t) :=
  ⟨h.1,h.2.1,h.2.2,k.2.2⟩

private theorem configurationMembers_bool {ir : Ir} (wf : IrWF ir) (assign : Nat → IrVal)
    (c : Ctx) (f : SFiltered)
    (gen : ∀ mid p, p < c.n → IrWF mid → IrExtends ir mid →
      Builds mid (f.any fun row => pure row[C_NODES+p]!)
        (Denotes assign (fun _ => .int 0) (.bool
          ((evalSFiltered ir assign f).any fun row => row[C_NODES+p]!.asBool)))) :
    Builds ir (Gen.configurationMembers c f) (fun out bits =>
      ∀ t ∈ bits, (evalClosed out assign t).hasSort .bool) := by
  let value (p : Nat) := IrVal.bool ((evalSFiltered ir assign f).any fun row => row[C_NODES+p]!.asBool)
  let make (p : Nat) (_ : p ∈ ([:c.n] : Std.Legacy.Range)) :=
    f.any fun row => pure row[C_NODES+p]!
  unfold Gen.configurationMembers SFiltered.unionAt
  apply (buildFields wf c.n make assign (fun _ => .int 0) value
    (fun p hp mid wm em => gen mid p hp.2.1 wm em)).mono
  rintro out bits _ _ ⟨_,vals⟩ t ht
  obtain ⟨i,hi,rfl⟩ := Array.mem_iff_getElem.mp ht
  rw [show evalClosed out assign bits[i] = value i from (vals i hi).2]
  trivial

attribute [local irreducible] Gen.activeConfigurations Gen.configurationMembers in
theorem activeMembers_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    (assign : Nat → IrVal) {n : Nat} {st : SNode} (enc : NodeEnc ir assign n st)
    (scope : LogScoped ir st.log) (commitFree : BinderFree ir st.ci) :
    Builds ir (st.activeMembers ⟨n⟩) (fun out bits =>
      ConsSortWF out ∧ out.cmds = ir.cmds ∧ bits.size = n ∧
      (∀ t ∈ bits, TermEnc out assign .bool t) ∧
      evalSSet out assign n bits = (decodeNode ir assign n st).activeMembers) := by
  let commit := (decodeNode ir assign n st).commitIndex
  have hci : Denotes assign (fun _ => .int 0) (.int commit) ir st.ci := enc.ci.denotesNat
  have initial := Builds.and (activeConfigurations_encoded wf ws assign enc.log scope hci commitFree)
    (activeConfigurations_dropWire wf assign enc.log scope hci commitFree)
  unfold Gen.SNode.activeMembers Gen.SNode.activeConfigurations
  apply initial.bind
  rintro mid f wm em ⟨⟨sm,cmds,_,_,cfg⟩,drop,eqF,hd⟩
  subst f
  let d := (Gen.configurationHistory ⟨n⟩ st.log).drop drop
  have shape := Checked.historyDropMembers wm sm st.log (enc.log.extends em) (hd (fun _ => .int 0)).1
  have gen (start : Ir) (p : Nat) (hp : p < n) (ws : IrWF start) (es : IrExtends mid start) :
      Builds start (d.any fun row => pure row[C_NODES+p]!)
        (Denotes assign (fun _ => .int 0) (.bool
          ((evalSFiltered mid assign d).any fun row => row[C_NODES+p]!.asBool))) :=
    historyDropAnyMember_den wm ws es assign (enc.log.extends em) (scope.extends em) hd hp
  have sem := configurationMembers_spec wm assign ⟨n⟩ d gen
  have values := configurationMembers_bool wm assign ⟨n⟩ d gen
  apply Builds.mono (shape.withSemantics (Builds.and sem values))
  rintro out bits _ _ ⟨so,cmds',⟨size,typed⟩,⟨_,eq⟩,val⟩
  refine ⟨so,cmds'.trans cmds,size,fun t ht => ⟨typed t ht,val t ht⟩,?_⟩
  rw [eq,cfg]
  rfl

end

private theorem Checked.bitsNonempty {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {assign : Nat → IrVal} {bits : SSet} {n : Nat} (size : bits.size = n)
    (typed : ∀ t ∈ bits, TermEnc ir assign .bool t) :
    Checked ir bits.nonempty (BitCheck assign (decide (evalSSet ir assign n bits).Nonempty)) := by
  let env : Nat → IrVal := fun _ => .int 0
  have vals : BoolTerms ir assign env bits.toList := fun t ht =>
    let h := (typed t (Array.mem_toList_iff.mp ht)).denotesBool
    ⟨h.1,_,h.2⟩
  have shape := (Checked.logic wf ws false bits.toList
    (fun t ht => (typed t (Array.mem_toList_iff.mp ht)).1)).withSemantics
    (orL_spec wf bits.toList assign env vals)
  have together := Builds.and shape (SSet_nonempty_spec wf assign vals)
  apply Builds.mono together
  rintro out t _ _ ⟨⟨so,cmds,sort,h⟩,_,rel⟩
  refine ⟨so,cmds,sort,h.1,h.2.trans ?_⟩
  apply congrArg IrVal.bool
  rw [Bool.eq_iff_iff,decide_eq_true_eq]
  rw [size,show evalClosed out assign t = _ from h.2,IrVal.bool.injEq] at rel
  exact rel

section
attribute [local irreducible] Gen.SNode.activeMembers SSet.nonempty

private theorem checkQuorumTest_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir)
    {n : Nat} {assign : Nat → IrVal} {st : SNode} (enc : NodeEnc ir assign n st)
    (scope : LogScoped ir st.log) (commitFree : BinderFree ir st.ci) (self : Nat) :
    Checked ir (do
      andL [← eqK st.role ROLE_PRIMARY, ← SSet.nonempty ((← st.activeMembers ⟨n⟩).erase self)])
      (BitCheck assign (decide ((decodeNode ir assign n st).role = .primary ∧
        ((decodeNode ir assign n st).activeMembers.erase self).Nonempty))) := by
  apply (Checked.primaryBit wf ws enc).bind
  intro mid p wm em sm hp
  have act := activeMembers_spec wm sm assign (enc.extends em) (scope.extends em) (commitFree.extends em)
  rw [decodeNode_extends em assign enc] at act
  have h : Checked mid (st.activeMembers ⟨n⟩) (fun out bits => bits.size = n ∧
      (∀ t ∈ bits, TermEnc out assign .bool t) ∧
      evalSSet out assign n bits = (decodeNode ir assign n st).activeMembers) := act
  apply h.bind
  rintro out bits wo eo so ⟨size,typed,eval⟩
  have erased : ∀ t ∈ bits.erase self, TermEnc out assign .bool t := by
    intro t ht
    have mem := Array.mem_iff_getElem.mp ht
    obtain ⟨i,hi,rfl⟩ := mem
    have hi' : i < bits.size := by simpa [SSet.erase,Array.size_set!] using hi
    have read : (bits.erase self)[i]! = if i = self then .bool false else bits[i]! := by
      have e : bits.erase self = bits.setIfInBounds self (.bool false) := by
        unfold SSet.erase
        rw [Array.set!_eq_setIfInBounds]
      have hset : i < (bits.setIfInBounds self (.bool false)).size := e ▸ hi
      rw [e,getElem!_pos _ i hset,getElem!_pos bits i hi',Array.getElem_setIfInBounds hi',
        eq_comm (a := self)]
    rw [getElem!_pos (bits.erase self) i hi,getElem!_pos bits i hi'] at read
    rw [read]
    split
    · exact boolEnc_literal out assign false
    · exact typed _ (Array.getElem_mem hi')
  have nonempty := Checked.bitsNonempty wo so (by simpa [SSet.erase,Array.size_set!] using size) erased
  rw [evalSSet_erase _ _ _ _ size,eval] at nonempty
  apply nonempty.bind
  intro fin bit wf' ef sf hb
  have first := hp.extends (eo.trans ef)
  have tested := (Checked.andTwo wf' sf first.1 hb.1).withSemantics
    (and2_spec wf' assign (fun _ => .int 0) first.2 hb.2)
  apply tested.mono
  rintro last t _ _ _ ⟨sort,cond⟩
  refine ⟨sort,cond.1,cond.2.trans ?_⟩
  apply congrArg IrVal.bool
  rw [Bool.eq_iff_iff]
  simp only [Bool.and_eq_true,decide_eq_true_eq]

theorem checkQuorum_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir) (sc : CmdsScoped ir)
    (assign : Nat → IrVal) {n : Nat} {st : SNode} (enc : NodeEnc ir assign n st)
    (scope : LogScoped ir st.log) (commitFree : BinderFree ir st.ci)
    (frontier : CommitInLog (decodeNode ir assign n st)) (self : Nat) :
    Builds ir ((Gen.checkQuorum ⟨n⟩ st self).run {})
      (EncodedStep assign n self ((Model.Node.checkQuorum (decodeNode ir assign n st) self).run {})) := by
  let state := decodeNode ir assign n st
  let allowed := state.role = .primary ∧ (state.activeMembers.erase self).Nonempty
  let next := { st with role := .int ROLE_FOLLOWER, pk := .bool false }
  let result := { state with role := .follower, primaryKnown := false }
  let test : GM Tm := do
    andL [← eqK st.role ROLE_PRIMARY, ← SSet.nonempty ((← st.activeMembers ⟨n⟩).erase self)]
  have run : ((Gen.checkQuorum ⟨n⟩ st self).run {}).run ir =
      ((do
        let g ← test
        let guarded ← (guardE g).run {}
        return (next,guarded.2)) : GM (SNode × Eff)).run ir := by
    simp only [Gen.checkQuorum,test,next,StateT.run_bind,run_lift,bind_assoc,pure_bind,StateT.run_pure]
  have concrete : (Model.Node.checkQuorum state self).run {} =
      (if allowed then some (result,{}) else none : StepOutcome) := by
    unfold Model.Node.checkQuorum
    by_cases h : allowed <;>
      simp [allowed,result,h,guard,StateT.run_pure,Option.pure_def]
    rfl
  rw [Builds.congr run,concrete]
  apply Builds.bind (checkQuorumTest_spec wf ws enc scope commitFree self)
  rintro mid g wm em ⟨sm,cmds,bit⟩
  apply Builds.bind ((Checked.initialGuard wm sm bit.1).withSemantics (initialGuard_spec wm assign bit.2))
  rintro out ⟨_,eff⟩ wo eo ⟨so,cmds',_,empty,ok⟩
  apply Builds.pure wo
  let ext := em.trans eo
  have nextEnc : NodeEnc out assign n next := {
    enc.extends ext with
    role := intEnc_literal out assign (by decide)
    roleBound := by
      change (evalClosed out assign (.int ROLE_FOLLOWER)).asInt ≤ 4
      simp [evalClosed,evalTm.eq_2,IrVal.asInt,ROLE_FOLLOWER]
    pk := boolEnc_literal out assign false
  }
  have ev : decodeNode out assign n next = result := by
    have step : decodeNode out assign n next =
      { decodeNode out assign n st with role := .follower, primaryKnown := false } := by
      simp [next,decodeNode,decodeRole,evalClosed,evalTm.eq_1,evalTm.eq_2,IrVal.asInt,IrVal.asBool,ROLE_FOLLOWER]
    rw [step,decodeNode_extends ext assign enc]
  change eff.sends = #[] at empty
  refine ⟨so,CmdsScoped.extends ext (cmds'.trans cmds) sc,nextEnc,?_,?_,?_⟩
  · simp [SendsEnc,empty]
  · rw [ev]
    exact frontier
  · have enabled : evalClosed out assign eff.ok = .bool (decide allowed) := ok.2
    change StepSimulates assign n self (if allowed then some (result,{}) else none) out (next,eff)
    by_cases h : allowed
    · rw [ite_eq_left h]
      simp [StepSimulates,enabled,h,decodeSends,empty,ev,NodeStateEqOn.refl]
    · rw [ite_eq_right h]
      simp [StepSimulates,enabled,h]

theorem act_checkQuorum_spec {ir : Ir} (wf : IrWF ir) (ws : ConsSortWF ir) (sc : CmdsScoped ir)
    (assign : Nat → IrVal) {n : Nat} {st : SNode} (enc : NodeEnc ir assign n st)
    (scope : LogScoped ir st.log) (commitFree : BinderFree ir st.ci)
    (frontier : CommitInLog (decodeNode ir assign n st)) (self : Nat) :
    Builds ir ((Gen.act ⟨n⟩ self st (.timeout .checkQuorum)).run {})
      (EncodedStep assign n self
        ((Model.Node.act (CCF.Capabilities.record self) self (decodeNode ir assign n st)
          (.timeout .checkQuorum)).run {})) :=
  checkQuorum_spec wf ws sc assign enc scope commitFree frontier self

end

end Consensus.MidTrace.Proofs.GenModel
