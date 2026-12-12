module

public import Consensus.Model
public import Consensus.Properties.Bootstrap

import all Consensus.Proofs.SafetyInvariant
import all Consensus.Proofs.Deadlock
import all Consensus.Proofs.Liveness.Invariants
import all Consensus.Proofs.Liveness.RetireConfirm
import CCF.Proofs.Finset
import CCF.Proofs.Function
import all Init.Control.State

/-!
Existence of a viable leader in every reachable bootstrapped state whose logged
configurations only name nodes in `state.nodes`:
- `CampaignLogHasSelf`: any campaigning/leading node appears in a configuration at or
  before `max 1 (maxCommittableIndex log)`.
- `leader_mono_at_max_led`: once the unique leader `w` of the maximum led term `tMax`
  leads `tMax`, its log grows monotonically by term-`tMax` entries and only advances
  `commitIndex` via a term-`tMax` signature.
- `ViableLeader`: a non-retired node (primary or able to start an election) with a
  quorum `V ⊆ signedActiveMembers` in `state.nodes` whose logs are all at most as
  up-to-date as `leader`.
- `viable_leader_of_bootstrapped`: proves `ViableLeader state` unconditionally from
  `Reachable`, `Bootstrapped`, and `AllConfigsInNodes`.
-/

namespace Consensus.Proofs.Liveness

open CCF CCF.MultiNodeTransitionSystem
open Model.Node
open Consensus.Proofs.Concrete (mem_replaceNode mem_of_nodeState)
open Consensus.Proofs.Direct (Keeps CommitFrontier)

/-! ## Section 1: CampaignLogHasSelf invariant -/

private theorem mem_of_suffix {α : Type} {xs ys : List α} {x : α}
    (hs : xs <:+ ys) (hx : x ∈ xs)
    : x ∈ ys := by
  obtain ⟨pre, rfl⟩ := hs
  exact List.mem_append_right pre hx

/-- Any campaigning or leading node appears in a configuration at or before
`max 1 (maxCommittableIndex state.log)` and is not confirmed retired in `state.committedLog`. -/
private def CampaignLogHasSelf (self : NodeID) (state : NodeState) : Prop :=
  (state.role = .preVoteCandidate \/ state.role = .candidate \/ state.role = .primary)
  -> (exists c,
        c ∈ configurationHistory state.log
        /\ c.index <= max 1 (maxCommittableIndex state.log)
        /\ self ∈ c.nodes)
      /\ self ∉ retiredCommittedNodes state.committedLog

private theorem retiredCommittedNodes_mono {xs ys : List Entry} (hpre : xs <+: ys)
    {n : NodeID} (hn : n ∈ retiredCommittedNodes xs)
    : n ∈ retiredCommittedNodes ys := by
  obtain ⟨e, he, hnE⟩ := Deadlock.mem_retiredCommittedNodes.mp hn
  exact Deadlock.mem_retiredCommittedNodes.mpr ⟨e, hpre.subset he, hnE⟩

private theorem not_retired_of_not_confirmed {self : NodeID} {state : NodeState}
    (loc : Deadlock.Local.Loc self state)
    (notConf : self ∉ retiredCommittedNodes state.committedLog)
    : state.retiredCommittedIndex = none /\ Not (state.isRetiredCommitted self) := by
  have hnone : state.retiredCommittedIndex = none := by
    cases h : state.retiredCommittedIndex with
    | none => rfl
    | some idx =>
        exfalso
        exact notConf (loc.1 (by simp [h]))
  refine ⟨hnone, fun hret => ?_⟩
  have hs := Deadlock.Local.latch_of_retired hret
  simp [hnone] at hs

private theorem not_retConf_of_canStartElection {self : NodeID} {state : NodeState}
    (logOk : Deadlock.Logs.LogOK state.log)
    (retOk : LogRetireOK state.log state.commitIndex)
    (can : canStartElection state self)
    : self ∉ retiredCommittedNodes state.committedLog := by
  rcases can.2.1 with inSigned | inRetComp
  · intro hconf
    have hconfLog : self ∈ retiredCommittedNodes state.log :=
      retiredCommittedNodes_mono (List.take_prefix _ _) hconf
    have hnotAct := not_in_activeMembers_of_retireConfirm logOk retOk hconfLog
    obtain ⟨c, hcS, hselfC⟩ := mem_configurationMembers_iff.mp inSigned
    exact hnotAct (mem_configurationMembers_iff.mpr ⟨c, (List.mem_filter.mp hcS).1, hselfC⟩)
  · exact (Finset.mem_sdiff.mp inRetComp).2

private theorem mem_history_of_canStartElection {self : NodeID} {state : NodeState}
    (frontier : CommitFrontier state)
    (logOk : Deadlock.Logs.LogOK state.log)
    (retOk : LogRetireOK state.log state.commitIndex)
    (can : canStartElection state self)
    : (exists c,
        c ∈ configurationHistory state.log
        /\ c.index <= max 1 (maxCommittableIndex state.log)
        /\ self ∈ c.nodes)
      /\ self ∉ retiredCommittedNodes state.committedLog := by
  refine ⟨?_, not_retConf_of_canStartElection logOk retOk can⟩
  rcases can.2.1 with inSigned | inRetComp
  · obtain ⟨c, hcMem, hcSelf⟩ := mem_configurationMembers_iff.mp inSigned
    have ⟨hcAct, hcLe⟩ := List.mem_filter.mp hcMem
    refine ⟨c, (Safety.activeConfigurations_sublist _ _).mem hcAct, ?_, hcSelf⟩
    have hcLe' : c.index <= maxCommittableIndex state.log := of_decide_eq_true hcLe
    grind
  · have hInComm : self ∈ configurationMembers (configurationHistory state.committedLog) :=
      (Finset.mem_sdiff.mp (Finset.mem_sdiff.mp inRetComp).1).1
    obtain ⟨c, hcMem, hcSelf⟩ := mem_configurationMembers_iff.mp hInComm
    have hcHist := Deadlock.Configs.history_of_prefix (List.take_prefix _ _) hcMem
    have hcBound : c.index <= state.committedLog.length := (Deadlock.Configs.index_bounds hcMem).2
    have hcommLe : state.committedLog.length <= state.commitIndex := List.length_take_le _ _
    have hciLe : state.commitIndex <= maxCommittableIndex state.log :=
      commitIndex_le_maxCommittable frontier
    exact ⟨c, hcHist, by grind, hcSelf⟩

private theorem retirementIndex_some_of_removed {self : NodeID} {log : List Entry}
    (hrem : self ∈ removedNodes log)
    : (retirementIndexInLog self log).isSome = true := by
  unfold retirementIndexInLog
  have hmem : self ∈ configurationMembers (configurationHistory log) := (Finset.mem_sdiff.mp hrem).1
  have hnotLast : self ∉ latestConfigurationMembers (configurationHistory log) := (Finset.mem_sdiff.mp hrem).2
  have hne : configurationHistory log ≠ [] := by
    intro hemp; simp [hemp, configurationMembers] at hmem
  -- In a nonempty list of configs where `self` is in some element and not in the last,
  -- some adjacent pair `(a, b)` has `self ∈ a.nodes /\ self ∉ b.nodes`!
  have hfind : forall (xs : List Configuration) (hne' : xs ≠ []),
      (exists c, c ∈ xs /\ self ∈ c.nodes) -> self ∉ (xs.getLast hne').nodes
      -> ((xs.zip xs.tail).find? fun (a, b) => decide (self ∈ a.nodes /\ self ∉ b.nodes)).isSome = true := by
    intro xs
    induction xs with
    | nil => intro hne'; exact absurd rfl hne'
    | cons hd tl ih =>
        intro _ ⟨c, hcM, hcSelf⟩ hnotL
        cases tl with
        | nil =>
            simp only [List.mem_singleton] at hcM; subst hcM
            simp only [List.getLast_singleton] at hnotL
            exact absurd hcSelf hnotL
        | cons hd2 tl2 =>
            simp only [List.tail_cons, List.zip_cons_cons, List.find?_cons]
            by_cases hpair : self ∈ hd.nodes /\ self ∉ hd2.nodes
            · simp [hpair]
            · have hdec : decide (self ∈ hd.nodes /\ self ∉ hd2.nodes) = false := by
                simpa using hpair
              rw [hdec]
              apply ih (List.cons_ne_nil hd2 tl2)
              · rcases List.mem_cons.mp hcM with rfl | htl
                · have hin2 : self ∈ hd2.nodes := by
                    by_cases h2 : self ∈ hd2.nodes
                    · exact h2
                    · exact absurd ⟨hcSelf, h2⟩ hpair
                  exact ⟨hd2, List.mem_cons_self, hin2⟩
                · exact ⟨c, htl, hcSelf⟩
              · simpa using hnotL
  have hres := hfind (configurationHistory log) hne (mem_configurationMembers_iff.mp hmem)
    (by rwa [Deadlock.Configs.latest_eq hne] at hnotLast)
  cases hf
        : ((configurationHistory log).zip (configurationHistory log).tail).find?
            (fun (a, b) => decide (self ∈ a.nodes /\ self ∉ b.nodes)) with
  | none => rw [hf] at hres; simp at hres
  | some p => dsimp only; rw [hf]; rfl

private theorem firstLogIndexAfter_some_of_mem_ret {self : NodeID} {log : List Entry}
    (hmem : self ∈ retiredCommittedNodes log)
    : (firstLogIndexAfter log 0
        fun content => decide (self ∈ content.metadata.retirementConfirmations)).isSome
      = true := by
  obtain ⟨entry, heMem, hselfE⟩ := Deadlock.mem_retiredCommittedNodes.mp hmem
  obtain ⟨k, hk, rfl⟩ := List.getElem_of_mem heMem
  unfold firstLogIndexAfter
  have hex : exists p, p ∈ log.zipIdx 1
      /\ (decide (0 < p.2) && decide (self ∈ p.1.content.metadata.retirementConfirmations)) = true := by
    refine ⟨(log[k], k + 1), ?_, ?_⟩
    · have hget : (log.zipIdx 1)[k]'(by simp [hk]) = (log[k], k + 1) := by
        simp [List.getElem_zipIdx, Nat.add_comm]
      rw [← hget]; exact List.getElem_mem _
    · simp [hselfE]
  cases hf
        : (log.zipIdx 1).find?
            (fun (entry, index) =>
              decide (0 < index)
              && decide (self ∈ entry.content.metadata.retirementConfirmations)) with
  | none =>
      exfalso
      obtain ⟨p, hpMem, hpPred⟩ := hex
      have hbad := List.find?_eq_none.mp hf p hpMem
      exact hbad hpPred
  | some p => simp

private theorem CampaignLogHasSelf.recordCommit {self : NodeID} {state : NodeState}
    {ci : Nat} (loc : Deadlock.Local.Loc self state)
    (logOk : Deadlock.Logs.LogOK state.log)
    (retOk : LogRetireOK state.log state.commitIndex) (h : CampaignLogHasSelf self state)
    : CampaignLogHasSelf self (state.recordCommit self ci) := by
  intro hrole
  unfold NodeState.recordCommit at hrole ⊢; dsimp only at hrole ⊢
  split at hrole
  · rcases hrole with h1 | h1 | h1 <;> cases h1
  · rename_i hcond
    simp only [hcond, ite_false]
    obtain ⟨has, hnotConf⟩ := h hrole
    refine ⟨has, fun hconfCi => ?_⟩
    have hprevNone : state.retiredCommittedIndex = none := (not_retired_of_not_confirmed loc hnotConf).1
    have hfirstSome : (firstLogIndexAfter (state.log.take ci) 0
        fun content => decide (self ∈ content.metadata.retirementConfirmations)).isSome = true :=
      firstLogIndexAfter_some_of_mem_ret hconfCi
    have hretIdxSome : (retirementIndexInLog self state.log).isSome = true := by
      have hconfLog : self ∈ retiredCommittedNodes state.log :=
        retiredCommittedNodes_mono (List.take_prefix _ _) hconfCi
      obtain ⟨entry, heMem, hselfE⟩ := Deadlock.mem_retiredCommittedNodes.mp hconfLog
      obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem heMem
      obtain ⟨r, _, _, _, hremR⟩ := retOk i hi self hselfE
      exact retirementIndex_some_of_removed (Deadlock.Logs.removedNodes_prefix logOk (List.take_prefix _ _) hremR)
    apply hcond
    refine ⟨by simp [hprevNone], ?_⟩
    unfold NodeState.isRetiredCommitted NodeState.retirement; dsimp only
    cases hidx : retirementIndexInLog self state.log with
    | none => simp [hidx] at hretIdxSome
    | some idx =>
        simp [hprevNone, hfirstSome]

private theorem CampaignLogHasSelf.advanceCommit {caps : Caps} {self : NodeID}
    {state : NodeState} (loc : Deadlock.Local.Loc self state)
    (logOk : Deadlock.Logs.LogOK state.log)
    (retOk : LogRetireOK state.log state.commitIndex) (h : CampaignLogHasSelf self state)
    : Keeps (CampaignLogHasSelf self) (Model.Node.advanceCommit caps state self) := by
  unfold Model.Node.advanceCommit
  refine Direct.Keeps.ite' (fun _ => Direct.Keeps.pure' h) fun _ => ?_
  refine Direct.Keeps.ite' (fun _ => ?_) (fun _ => Direct.Keeps.pure' (CampaignLogHasSelf.recordCommit loc logOk retOk h))
  refine Direct.Keeps.ite' (fun _ => ?_) (fun _ => Direct.Keeps.pure' (CampaignLogHasSelf.recordCommit loc logOk retOk h))
  exact Direct.Keeps.seq' fun _ => Direct.Keeps.pure' (CampaignLogHasSelf.recordCommit loc logOk retOk h)

private theorem CampaignLogHasSelf.appendEntry {caps : Caps} {self : NodeID}
    {state : NodeState} {content : EntryContent}
    (frontier : CommitFrontier state) (h : CampaignLogHasSelf self state)
    : Keeps (CampaignLogHasSelf self)
        (Model.Node.appendEntry caps self state content) := by
  have ext (s' : NodeState) (hrole : s'.role = state.role)
      (hlog : s'.log = state.log ++ [{ term := state.currentTerm, content }])
      (hci : s'.commitIndex = state.commitIndex)
      : CampaignLogHasSelf self s' := by
    intro hr
    obtain ⟨⟨c, hcHist, hcLe, hcSelf⟩, hnotConf⟩ := h (hrole ▸ hr)
    refine ⟨⟨c, hlog ▸ Deadlock.Configs.history_of_prefix (List.prefix_append _ _) hcHist, ?_, hcSelf⟩, ?_⟩
    · rw [hlog]
      have hm := maxCommittableIndex_prefix (List.prefix_append state.log [{ term := state.currentTerm, content }])
      grind
    · unfold NodeState.committedLog
      rw [hlog, hci, List.take_append_of_le_length frontier.1]
      exact hnotConf
  unfold Model.Node.appendEntry
  simp only [pure_bind]
  refine Direct.Keeps.ite' (fun _ => Direct.Keeps.seq' fun _ => ?_) (fun _ => ?_) <;>
    (refine Direct.Keeps.ite' (fun _ => Direct.Keeps.seq' fun _ => ?_) (fun _ => ?_) <;>
      (cases content.metadata.configuration with
      | none => exact Direct.Keeps.pure' (ext _ rfl rfl rfl)
      | some nodes =>
          refine keeps_guardBind fun _ => ?_
          exact Direct.Keeps.seq' fun _ => Direct.Keeps.pure' (ext _ rfl rfl rfl)))

private theorem CampaignLogHasSelf.becomePrimary {caps : Caps} {self : NodeID}
    {state : NodeState}
    (frontier : CommitFrontier state)
    (loc : Deadlock.Local.Loc self state)
    (logOk : Deadlock.Logs.LogOK state.log)
    (retOk : LogRetireOK state.log state.commitIndex)
    (has
      : (exists c,
          c ∈ configurationHistory state.log
          /\ c.index <= max 1 (maxCommittableIndex state.log)
          /\ self ∈ c.nodes)
        /\ self ∉ retiredCommittedNodes state.committedLog)
    : Keeps (CampaignLogHasSelf self) (Model.Node.becomePrimary caps self state) := by
  unfold Model.Node.becomePrimary
  have hpLogSub : (primaryState state).log <+: state.log := by
    unfold primaryState; dsimp only; split
    · exact List.take_prefix _ _
    · exact List.prefix_refl _
  have hpComm : (primaryState state).committedLog = state.committedLog := by
    unfold primaryState NodeState.committedLog lastCommittableIndex; dsimp only; split
    · rw [List.take_take, Nat.min_eq_left (Nat.le_max_left _ _)]
    · rfl
  have hpLoc : Deadlock.Local.Loc self (primaryState state) := by
    refine ⟨fun hs => hpComm ▸ loc.1 hs, fun hnone => by unfold primaryState at hnone; cases hnone⟩
  have hpLogOk : Deadlock.Logs.LogOK (primaryState state).log := logOk.prefix hpLogSub
  have hpRetOk : LogRetireOK (primaryState state).log (primaryState state).commitIndex := by
    unfold primaryState; dsimp only; split
    · exact retOk.take (Nat.le_max_left _ _)
    · exact retOk
  have hp : CampaignLogHasSelf self (primaryState state) := by
    intro _
    obtain ⟨⟨c, hcHist, hcLe, hcSelf⟩, hnotConf⟩ := has
    refine ⟨?_, hpComm ▸ hnotConf⟩
    unfold primaryState; dsimp only
    split
    · rename_i hpos
      have hciSig := frontier.2 hpos
      have hmPos : 1 <= maxCommittableIndex state.log :=
        Nat.le_trans hpos (Ledger.signatureIndex_le_maxCommittableIndex hciSig)
      have hlci : lastCommittableIndex state = maxCommittableIndex state.log :=
        lastCommittableIndex_eq frontier
      have hcLe' : c.index <= maxCommittableIndex state.log := by grind
      have htakeHist := Deadlock.Configs.history_to_prefix (List.take_prefix (lastCommittableIndex state) state.log)
        hcHist (by rw [List.length_take, hlci, Nat.min_eq_left (Ledger.maxCommittableIndexBounded _)]; exact hcLe')
      have hsigTake : isSignatureAt (state.log.take (lastCommittableIndex state)) (maxCommittableIndex state.log) = true := by
        rw [hlci]
        exact Ledger.isSignatureAt_take_of_le (Nat.le_refl _) (Ledger.maxCommittableIndexPositiveIsSignature hmPos)
      have hmTake : maxCommittableIndex state.log <= maxCommittableIndex (state.log.take (lastCommittableIndex state)) :=
        Ledger.signatureIndex_le_maxCommittableIndex hsigTake
      exact ⟨c, htakeHist, by grind, hcSelf⟩
    · exact ⟨c, hcHist, hcLe, hcSelf⟩
  refine Direct.Keeps.bind' (CampaignLogHasSelf.advanceCommit hpLoc hpLogOk hpRetOk hp)
    fun st hst => ?_
  exact Direct.Keeps.seq' fun _ => Direct.Keeps.pure' hst

private theorem CampaignLogHasSelf.becomeCandidate {caps : Caps} {self : NodeID}
    {state : NodeState}
    (frontier : CommitFrontier state)
    (loc : Deadlock.Local.Loc self state)
    (logOk : Deadlock.Logs.LogOK state.log)
    (retOk : LogRetireOK state.log state.commitIndex)
    (has
      : (exists c,
          c ∈ configurationHistory state.log
          /\ c.index <= max 1 (maxCommittableIndex state.log)
          /\ self ∈ c.nodes)
        /\ self ∉ retiredCommittedNodes state.committedLog)
    : Keeps (CampaignLogHasSelf self) (Model.Node.becomeCandidate caps state self) := by
  unfold Model.Node.becomeCandidate
  let cs : NodeState :=
    { state with
        role := .candidate, currentTerm := state.currentTerm + 1, votedFor := some self,
        primaryKnown := false, votesGranted := {self}, preVotesGranted := ∅ }
  have hcs : CampaignLogHasSelf self cs := fun _ => has
  have hlocCs : Deadlock.Local.Loc self cs := ⟨loc.1, fun h => by cases h⟩
  have hel : Keeps (CampaignLogHasSelf self) (Model.Node.electIfQuorum caps self cs) := by
    unfold Model.Node.electIfQuorum
    exact Direct.Keeps.ite' (fun _ => CampaignLogHasSelf.becomePrimary frontier hlocCs logOk retOk has)
      (fun _ => Direct.Keeps.pure' hcs)
  refine Direct.Keeps.bind' hel
    fun st hst => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' hst

private theorem CampaignLogHasSelf.observeTerm {self : NodeID} {state : NodeState}
    {msg : Message} (h : CampaignLogHasSelf self state)
    : CampaignLogHasSelf self (Model.Node.observeTerm state msg) := by
  have upd : forall t, CampaignLogHasSelf self (updateTerm state t) := by
    intro t hr; unfold updateTerm becomeAwareOfNewTerm at hr ⊢
    split at hr
    · rcases hr with h1 | h1 | h1 <;> cases h1
    · rename_i hn; simp only [hn, ite_false]; exact h hr
  cases msg with
  | proposeRequestVoteRequest _ => exact h
  | appendEntriesResponse resp =>
      simp only [Model.Node.observeTerm]; split
      · exact upd resp.term
      · exact h
  | _ => exact upd _

private theorem CampaignLogHasSelf.handleAERequest {caps : Caps} {self source : NodeID}
    {state : NodeState} {req : AppendEntriesRequest}
    (h : CampaignLogHasSelf self state)
    (notPrim : Not (req.term < state.currentTerm) -> state.role ≠ .primary)
    (hgeTerm : req.term <= state.currentTerm)
    : Keeps (CampaignLogHasSelf self)
        (handleAppendEntriesRequest caps self source state req) := by
  unfold handleAppendEntriesRequest; dsimp only
  let st0 :=
    if req.term = state.currentTerm
        /\ (state.role = .candidate \/ state.role = .preVoteCandidate) then
      becomeAwareOfNewTerm state req.term
    else state
  have hst0 : CampaignLogHasSelf self st0 := by
    dsimp only [st0]; split
    · intro hr; simp only [becomeAwareOfNewTerm] at hr; rcases hr with h1 | h1 | h1 <;> cases h1
    · exact h
  have st0NotCamp : Not (req.term < st0.currentTerm) ->
      st0.role ≠ .preVoteCandidate /\ st0.role ≠ .candidate /\ st0.role ≠ .primary := by
    intro hge
    have heqTerm : req.term = state.currentTerm := by
      have hst0T : st0.currentTerm = state.currentTerm := by
        dsimp only [st0]; split
        · rename_i hi; simp [becomeAwareOfNewTerm, hi.1]
        · rfl
      rw [hst0T] at hge; omega
    dsimp only [st0]; split
    · simp [becomeAwareOfNewTerm]
    · rename_i hnc
      exact ⟨fun hpv => hnc ⟨heqTerm, Or.inr hpv⟩,
        fun hcand => hnc ⟨heqTerm, Or.inl hcand⟩,
        notPrim (by omega)⟩
  refine Direct.Keeps.ite'
    (fun _ => Direct.Keeps.ite'
      (fun _ => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' hst0)
      (fun _ => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' hst0))
    fun hmatch => Direct.Keeps.ite' (fun _ => Direct.Keeps.pure' hst0)
      (fun _ => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' fun hr => ?_)
  exfalso
  have hnc := st0NotCamp (fun hlt => hmatch (Or.inl hlt))
  have hfl := fromLeader_role self
    (match firstTermConflictIndex { st0 with primaryKnown := true } req with
      | none => { st0 with primaryKnown := true }
      | some index =>
          { st0 with
              primaryKnown := true,
              log := st0.log.take (index - 1),
              isNewFollower := false }) req
    (by cases firstTermConflictIndex { st0 with primaryKnown := true } req <;> exact hnc)
  rcases hr with h1 | h1 | h1
  · exact hfl.1 h1
  · exact hfl.2.1 h1
  · exact hfl.2.2 h1

private theorem logOK_of_exec [Config.InitialConfiguration] {nodes : List NodeID}
    {history : Safety.History} (exec : Safety.Exec nodes history)
    {state : Model.State} {rest : Safety.History} (hsuf : state :: rest <:+ history)
    {node : NodeID} {local_ : NodeState} (hmem : (node, local_) ∈ state.nodes)
    : Deadlock.Logs.LogOK local_.log := by
  rcases Nat.eq_zero_or_pos local_.log.length with h0 | hpos
  · rw [List.length_eq_zero_iff.mp h0]; exact Deadlock.Logs.LogOK.nil
  · have invS := (Safety.good_of_exec exec) _ hsuf (List.cons_ne_nil _ _)
    obtain ⟨canonLog, hcan, hlen, htake⟩ := invS.anchor node local_ local_.log.length hmem hpos (Nat.le_refl _)
    obtain ⟨earlier, hsufE, l, ls, hcn, rfl⟩ := hcan
    have hneE : earlier ≠ [] := by
      cases earlier with
      | nil => exact False.elim (by cases hcn.1)
      | cons _ _ => exact List.cons_ne_nil _ _
    have hok := Deadlock.Logs.leader_logs_of_exec exec earlier (hsufE.trans hsuf) hneE l ls _ hcn
    have hpre : local_.log <+: ls.log := by
      rw [← List.take_length (l := local_.log), htake]
      exact List.take_prefix _ _
    exact hok.prefix hpre

private theorem campaignLogHasSelf_of_exec [Config.InitialConfiguration]
    {nodes : List NodeID} {history : Safety.History} (exec : Safety.Exec nodes history)
    : forall state node local_,
        state ∈ history
        -> (node, local_) ∈ state.nodes
        -> CampaignLogHasSelf node local_ := by
  have good := Safety.good_of_exec exec
  have retAll := (retireStateOK_of_exec exec).1
  induction exec with
  | initial h =>
      intro state node local_ hmem hnode hr
      simp only [List.mem_singleton] at hmem; subst hmem
      have hinit := h.2.2.2.2 (node, local_) hnode
      simp only [Model.protocol, Model.initialNodeState] at hinit; subst hinit
      simp only at hr ⊢
      split at hr
      · rename_i hmin
        have hmemC : node ∈ Config.INITIAL_CONFIGURATION := mem_of_min?_eq_some hmin
        refine ⟨⟨{ index := 1, nodes := Config.INITIAL_CONFIGURATION }, ?_, Nat.le_max_left _ _, hmemC⟩, ?_⟩
        · simp [hmin, configurationHistory, EntryContent.metadata]
        · simp [NodeState.committedLog, retiredCommittedNodes]
      · split at hr <;> rcases hr with h1 | h1 | h1 <;> cases h1
  | @step before after rest action prior stepped ih =>
      have invB : Safety.Inv (before :: rest) :=
        good _ (List.suffix_cons _ _) (List.cons_ne_nil _ _)
      have ihPrev := ih (fun h hs hn => good h (hs.trans (List.suffix_cons _ _)) hn)
        (fun s n l hm hn => retAll s n l (List.mem_cons_of_mem _ hm) hn)
      obtain ⟨tr⟩ := Safety.LocalTransition.ofStep stepped
      intro state node local_ hmem hnode
      rcases List.mem_cons.mp hmem with rfl | hold
      · rw [tr.nodesEq] at hnode
        rcases mem_replaceNode hnode with ⟨rfl, rfl⟩ | ⟨_, old⟩
        · have h := ihPrev before tr.actor tr.pre List.mem_cons_self (mem_of_nodeState tr.found)
          have frontier : CommitFrontier tr.pre :=
            Safety.Seen.frontier prior ⟨before, List.mem_cons_self, mem_of_nodeState tr.found⟩
          have preLoc : Deadlock.Local.Loc tr.actor tr.pre :=
            Direct.NodeInvariant.reachable Deadlock.Local.loc_invariant prior.reachable
              tr.actor tr.pre (mem_of_nodeState tr.found)
          have preLogOk : Deadlock.Logs.LogOK tr.pre.log :=
            logOK_of_exec prior (List.suffix_refl _) (mem_of_nodeState tr.found)
          have preRetOk : LogRetireOK tr.pre.log tr.pre.commitIndex :=
            retAll before tr.actor tr.pre (List.mem_cons_of_mem _ List.mem_cons_self) (mem_of_nodeState tr.found)
          have ran := tr.ran
          rcases tr.source with ⟨input, hev, _⟩ | ⟨env, hqueued, htarget, hev, _⟩
          · rw [hev] at ran
            cases input with
            | append entries =>
                simp only [Model.Node.step, Model.Node.act, appendBatch] at ran
                have hfold : forall (es : List AppendEntryInput) (st : NodeState),
                    CommitFrontier st -> Deadlock.Local.Loc tr.actor st
                    -> Deadlock.Logs.LogOK st.log -> LogRetireOK st.log st.commitIndex
                    -> CampaignLogHasSelf tr.actor st ->
                    Keeps (fun st' => CommitFrontier st' /\ Deadlock.Local.Loc tr.actor st'
                        /\ Deadlock.Logs.LogOK st'.log /\ LogRetireOK st'.log st'.commitIndex
                        /\ CampaignLogHasSelf tr.actor st')
                      (es.foldlM
                        (fun st entry => do
                          let st <- Model.Node.appendEntry (Capabilities.record tr.actor) tr.actor st entry.content
                          entry.flushes.foldlM
                            (fun st (dest, endIdx) =>
                              Model.Node.sendEntries (Capabilities.record tr.actor) tr.actor st dest endIdx)
                            st)
                        st) := by
                  intro es; induction es with
                  | nil => intro st f l ok r c; exact Direct.Keeps.pure' ⟨f, l, ok, r, c⟩
                  | cons hd tl ihe =>
                      intro st f l ok r c; simp only [List.foldlM_cons, bind_assoc]
                      have happ : Keeps (fun st' => CommitFrontier st' /\ Deadlock.Local.Loc tr.actor st'
                          /\ Deadlock.Logs.LogOK st'.log /\ LogRetireOK st'.log st'.commitIndex
                          /\ CampaignLogHasSelf tr.actor st')
                          (Model.Node.appendEntry (Capabilities.record tr.actor) tr.actor st hd.content) := by
                        intro outs res aft hrun
                        have hf1 := Direct.CommitFrontier.appendEntry (Capabilities.record tr.actor) tr.actor f hd.content outs res aft hrun
                        have hl1 := l.of_rel (Deadlock.Local.Rel.appendEntry (Capabilities.record tr.actor) tr.actor st hd.content outs res aft hrun)
                        have hok1 := Deadlock.Logs.appendEntry_ok (Capabilities.record tr.actor) tr.actor st hd.content ok outs res aft hrun
                        obtain ⟨_, _, hr1, _⟩ := logRetireOK_of_appendEntry f r outs res aft hrun
                        have hc1 := CampaignLogHasSelf.appendEntry f c outs res aft hrun
                        exact ⟨hf1, hl1, hok1, hr1, hc1⟩
                      refine Direct.Keeps.bind' happ fun st1 ⟨f1, l1, ok1, r1, c1⟩ => ?_
                      have hfl : forall (fs : List (NodeID × Nat)) (st : NodeState),
                          CommitFrontier st -> Deadlock.Local.Loc tr.actor st
                          -> Deadlock.Logs.LogOK st.log -> LogRetireOK st.log st.commitIndex
                          -> CampaignLogHasSelf tr.actor st ->
                          Keeps (fun st' => CommitFrontier st' /\ Deadlock.Local.Loc tr.actor st'
                              /\ Deadlock.Logs.LogOK st'.log /\ LogRetireOK st'.log st'.commitIndex
                              /\ CampaignLogHasSelf tr.actor st')
                            (fs.foldlM (fun st (dest, endIdx) =>
                              Model.Node.sendEntries (Capabilities.record tr.actor) tr.actor st dest endIdx) st) := by
                        intro fs; induction fs with
                        | nil =>
                            intro s f0 l0 ok0 r0 c0; exact Direct.Keeps.pure' ⟨f0, l0, ok0, r0, c0⟩
                        | cons fl fls ihf =>
                            intro s f0 l0 ok0 r0 c0; simp only [List.foldlM_cons]
                            have hsend : Keeps (fun st' => CommitFrontier st' /\ Deadlock.Local.Loc tr.actor st'
                                /\ Deadlock.Logs.LogOK st'.log /\ LogRetireOK st'.log st'.commitIndex
                                /\ CampaignLogHasSelf tr.actor st')
                                (Model.Node.sendEntries (Capabilities.record tr.actor) tr.actor s fl.1 fl.2) := by
                              unfold Model.Node.sendEntries; dsimp only
                              exact keeps_guardBind fun _ => Direct.Keeps.seq' fun _ =>
                                Direct.Keeps.pure' ⟨f0, l0, ok0, r0, c0⟩
                            exact Direct.Keeps.bind' hsend
                              fun s2 ⟨f2, l2, ok2, r2, c2⟩ => ihf s2 f2 l2 ok2 r2 c2
                      exact Direct.Keeps.bind' (hfl hd.flushes st1 f1 l1 ok1 r1 c1)
                        fun st2 ⟨f2, l2, ok2, r2, c2⟩ => ihe st2 f2 l2 ok2 r2 c2
                exact keeps_guardBind
                  (fun _ =>
                    Direct.Keeps.bind'
                      (hfold entries tr.pre frontier preLoc preLogOk preRetOk h)
                      fun st ⟨_, l1, ok1, r1, c1⟩ =>
                        CampaignLogHasSelf.advanceCommit l1 ok1 r1 c1)
                  {} tr.post tr.outputs ran
            | sendEntries dest endIdx =>
                have hsend : Keeps (CampaignLogHasSelf tr.actor)
                    (Model.Node.sendEntries (Capabilities.record tr.actor) tr.actor tr.pre dest endIdx) := by
                  unfold Model.Node.sendEntries; dsimp only
                  exact keeps_guardBind fun _ => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' h
                exact hsend {} tr.post tr.outputs ran
            | timeout kind =>
                cases kind with
                | election =>
                    unfold Model.Node.step Model.Node.act startElection becomePreVoteCandidate at ran
                    refine keeps_guardBind (fun hcan => ?_) {} tr.post tr.outputs ran
                    have has := mem_history_of_canStartElection frontier preLogOk preRetOk hcan
                    have locPV : Deadlock.Local.Loc tr.actor
                        { tr.pre with role := .preVoteCandidate, primaryKnown := false, preVotesGranted := {tr.actor} } :=
                      ⟨preLoc.1, fun hn => by cases hn⟩
                    exact Direct.Keeps.ite'
                      (fun _ => CampaignLogHasSelf.becomeCandidate frontier locPV preLogOk preRetOk has)
                      (fun _ => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' (fun _ => has))
                | checkQuorum =>
                    unfold Model.Node.step Model.Node.act checkQuorum at ran
                    exact keeps_guardBind
                      (fun _ => Direct.Keeps.pure' fun hr => by rcases hr with h1 | h1 | h1 <;> cases h1)
                      {} tr.post tr.outputs ran
            | nominateSuccessor =>
                unfold Model.Node.step Model.Node.act nominateSuccessor at ran
                refine keeps_guardBind (fun _ => ?_) {} tr.post tr.outputs ran
                split
                · exact Direct.Keeps.seq' fun _ => Direct.Keeps.pure' h
                · exact Direct.Keeps.pure' h
            | initAsBackup entries =>
                unfold Model.Node.step Model.Node.act initAsBackup at ran
                exact keeps_guardBind
                  (fun _ => Direct.Keeps.pure' fun hr => by
                    simp only [becomeAwareOfNewTerm] at hr
                    rcases hr with h1 | h1 | h1 <;> cases h1) {} tr.post tr.outputs ran
          · rw [hev] at ran
            have mok := invB.messages env hqueued
            have hObs := CampaignLogHasSelf.observeTerm (msg := env.payload) h
            have fObs : CommitFrontier (observeTerm tr.pre env.payload) :=
              ⟨by rw [Concrete.observeTerm_log, Concrete.observeTerm_commitIndex]; exact frontier.1,
               by rw [Concrete.observeTerm_log, Concrete.observeTerm_commitIndex]; exact frontier.2⟩
            have logOkObs : Deadlock.Logs.LogOK (observeTerm tr.pre env.payload).log := by
              rw [Concrete.observeTerm_log]; exact preLogOk
            have retOkObs : LogRetireOK (observeTerm tr.pre env.payload).log (observeTerm tr.pre env.payload).commitIndex := by
              rw [Concrete.observeTerm_log, Concrete.observeTerm_commitIndex]; exact preRetOk
            have locObs : Deadlock.Local.Loc tr.actor (observeTerm tr.pre env.payload) := by
              have hsame : Deadlock.Local.Loc tr.actor tr.pre := preLoc
              have hupdL : forall t, Deadlock.Local.Loc tr.actor (updateTerm tr.pre t) := fun t => by
                unfold updateTerm
                by_cases hlt : tr.pre.currentTerm < t
                · simp only [hlt, ite_true]
                  exact ⟨fun hs => preLoc.1 hs, fun hn => by simp [becomeAwareOfNewTerm] at hn⟩
                · simp only [hlt, ite_false]; exact hsame
              cases env.payload with
              | proposeRequestVoteRequest _ => exact hsame
              | appendEntriesResponse resp =>
                  unfold observeTerm; dsimp only
                  by_cases hp : tr.pre.role = .primary
                  · simp only [hp, ite_true]; exact hupdL resp.term
                  · simp only [hp, ite_false]; exact hsame
              | appendEntriesRequest req => exact hupdL req.term
              | requestVoteRequest req => exact hupdL req.term
              | requestVoteResponse resp => exact hupdL resp.term
              | requestPreVoteRequest req => exact hupdL req.term
              | requestPreVoteResponse resp => exact hupdL resp.term
            cases hp : env.payload with
            | appendEntriesRequest req =>
                unfold Safety.MessageOK at mok
                rw [hp] at ran mok hObs
                simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                  ite_false] at ran
                obtain ⟨earlier, hsuf, sender, ⟨_, _, _, hled⟩, hae⟩ := mok
                refine CampaignLogHasSelf.handleAERequest hObs ?_ ?_ {} tr.post tr.outputs
                  ran
                · intro hge hprim
                  have hprePrim : tr.pre.role = .primary /\ tr.pre.currentTerm = req.term := by
                    simp only [observeTerm, updateTerm, becomeAwareOfNewTerm, Message.term] at hge hprim
                    by_cases hlt : tr.pre.currentTerm < req.term
                    · simp [hlt] at hprim
                    · simp [hlt] at hge hprim; exact ⟨hprim, by omega⟩
                  have hledActor :=
                    invB.leader_led tr.actor tr.pre (mem_of_nodeState tr.found) hprePrim.1
                  have heqNode :=
                    invB.election_safety env.source tr.actor req.term
                      (hled.mono hsuf) (hprePrim.2 ▸ hledActor)
                  exact hae.1 (htarget.trans heqNode.symm)
                · simp only [observeTerm, updateTerm, becomeAwareOfNewTerm, Message.term]
                  by_cases hlt : tr.pre.currentTerm < req.term <;> simp [hlt] <;> omega
            | appendEntriesResponse resp =>
                rw [hp] at ran hObs locObs logOkObs retOkObs
                simp only [Model.Node.step, Model.Node.receive, true_and] at ran
                split at ran
                · exact Direct.Keeps.pure' h {} tr.post tr.outputs ran
                · unfold handleAppendEntriesResponse at ran
                  refine (Direct.Keeps.ite' (fun _ => Direct.Keeps.pure' hObs) fun _ =>
                    Direct.Keeps.ite'
                      (fun _ => Direct.Keeps.ite'
                        (fun _ => CampaignLogHasSelf.advanceCommit (state :=
                          { observeTerm tr.pre (.appendEntriesResponse resp) with
                              matchIndex := CCF.Function.update
                                (observeTerm tr.pre (.appendEntriesResponse resp)).matchIndex env.source
                                (max ((observeTerm tr.pre (.appendEntriesResponse resp)).matchIndex env.source)
                                  resp.lastLogIndex) }) locObs logOkObs retOkObs hObs)
                        (fun _ => Direct.Keeps.pure' hObs))
                      (fun _ => Direct.Keeps.pure' (value :=
                        { observeTerm tr.pre (.appendEntriesResponse resp) with
                            sentIndex := CCF.Function.update
                              (observeTerm tr.pre (.appendEntriesResponse resp)).sentIndex env.source
                              (max (min (findHighestPossibleMatch (observeTerm tr.pre (.appendEntriesResponse resp)).log
                                  resp.lastLogIndex resp.term)
                                ((observeTerm tr.pre (.appendEntriesResponse resp)).sentIndex env.source))
                                ((observeTerm tr.pre (.appendEntriesResponse resp)).matchIndex env.source)) }) hObs))
                    {} tr.post tr.outputs ran
            | requestVoteRequest req =>
                rw [hp] at ran hObs
                simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                  ite_false, handleRequestVoteRequest] at ran
                exact Direct.Keeps.seq'
                  (fun _ => Direct.Keeps.pure' (by split <;> exact hObs)) {} tr.post
                  tr.outputs ran
            | requestVoteResponse resp =>
                rw [hp] at ran hObs fObs locObs logOkObs retOkObs
                simp only [Model.Node.step, Model.Node.receive, true_and] at ran
                split at ran
                · exact Direct.Keeps.pure' h {} tr.post tr.outputs ran
                · unfold handleRequestVoteResponse at ran
                  refine (Direct.Keeps.ite' (fun hwin => ?_) (fun _ => Direct.Keeps.pure' hObs))
                    {} tr.post tr.outputs ran
                  have has := hObs (Or.inr (Or.inl hwin.1))
                  let st1 : NodeState :=
                    { observeTerm tr.pre (.requestVoteResponse resp) with
                        votesGranted := insert env.source
                          (observeTerm tr.pre (.requestVoteResponse resp)).votesGranted }
                  unfold electIfQuorum
                  exact Direct.Keeps.ite'
                    (fun _ => CampaignLogHasSelf.becomePrimary (state := st1) fObs locObs logOkObs retOkObs has)
                    (fun _ => Direct.Keeps.pure' (value := st1) hObs)
            | requestPreVoteRequest req =>
                rw [hp] at ran hObs
                simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                  ite_false, handleRequestPreVoteRequest] at ran
                exact Direct.Keeps.seq' (fun _ => Direct.Keeps.pure' hObs) {} tr.post tr.outputs ran
            | requestPreVoteResponse resp =>
                rw [hp] at ran hObs fObs locObs logOkObs retOkObs
                simp only [Model.Node.step, Model.Node.receive, true_and] at ran
                split at ran
                · exact Direct.Keeps.pure' h {} tr.post tr.outputs ran
                · unfold handleRequestPreVoteResponse at ran
                  refine (Direct.Keeps.ite' (fun hwin => ?_) (fun _ => Direct.Keeps.pure' hObs))
                    {} tr.post tr.outputs ran
                  have has := hObs (Or.inl hwin.1)
                  let st1 : NodeState :=
                    { observeTerm tr.pre (.requestPreVoteResponse resp) with
                        preVotesGranted := insert env.source
                          (observeTerm tr.pre (.requestPreVoteResponse resp)).preVotesGranted }
                  exact Direct.Keeps.ite'
                    (fun _ => CampaignLogHasSelf.becomeCandidate (state := st1) fObs locObs logOkObs retOkObs has)
                    (fun _ => Direct.Keeps.pure' (value := st1) hObs)
            | proposeRequestVoteRequest term =>
                rw [hp] at ran hObs fObs locObs logOkObs retOkObs
                simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                  ite_false, handleProposeRequestVoteRequest] at ran
                exact Direct.Keeps.ite'
                  (fun hwin => CampaignLogHasSelf.becomeCandidate fObs locObs logOkObs retOkObs
                    (mem_history_of_canStartElection fObs logOkObs retOkObs hwin.2))
                  (fun _ => Direct.Keeps.pure' hObs)
                  {} tr.post tr.outputs ran
        · exact ihPrev before node local_ List.mem_cons_self old
      · exact ihPrev state node local_ hold hnode

/-! ## Section 2: Config, TxID, and Eligibility Helpers -/

private theorem signedActive_or_retComp_of_history
    {self : NodeID} {state : NodeState}
    (frontier : CommitFrontier state)
    (notConf : self ∉ retiredCommittedNodes state.committedLog)
    (has
      : exists c,
          c ∈ configurationHistory state.log
          /\ c.index <= maxCommittableIndex state.log
          /\ self ∈ c.nodes)
    : self ∈ state.signedActiveMembers \/ self ∈ state.retirementCompletedNodes := by
  obtain ⟨c, hcHist, hcLe, hcSelf⟩ := has
  by_cases hact : c ∈ state.activeConfigurations
  · left
    exact mem_configurationMembers_iff.mpr ⟨c, List.mem_filter.mpr ⟨hact, by simpa using hcLe⟩, hcSelf⟩
  · have hfilt : c.index <= state.commitIndex := by
      by_cases hle : c.index <= state.commitIndex
      · exact hle
      · exfalso; apply hact
        unfold NodeState.activeConfigurations activeConfigurations; dsimp only
        have hgen : forall (xs : List Configuration) (n : Nat),
            xs.Pairwise (fun a b => a.index < b.index) -> c ∈ xs -> Not (c.index <= n)
            -> c ∈ xs.drop ((xs.filter fun x => decide (x.index <= n)).length - 1) := by
          intro xs n hpw hmem hgt
          induction xs with
          | nil => cases hmem
          | cons hd tl ih =>
              have ⟨hrel, htl⟩ := List.pairwise_cons.mp hpw
              rcases List.mem_cons.mp hmem with rfl | hmemT
              · have hfl : ((c :: tl).filter fun x => decide (x.index <= n)) = [] :=
                  List.filter_eq_nil_iff.mpr fun x hx => by
                    rcases List.mem_cons.mp hx with rfl | hxT
                    · simpa using hgt
                    · have := hrel x hxT; simp; omega
                simp [hfl]
              · by_cases hhd : hd.index <= n
                · simp only [List.filter_cons, decide_eq_true hhd, ite_true, List.length_cons]
                  cases hlen : (tl.filter fun x => decide (x.index <= n)).length with
                  | zero => simp [hmemT]
                  | succ m =>
                      simp only [Nat.add_sub_cancel, List.drop_succ_cons]
                      have hih := ih htl hmemT
                      rw [hlen, Nat.succ_sub_one] at hih
                      exact hih
                · have hfl : ((hd :: tl).filter fun x => decide (x.index <= n)) = [] :=
                    List.filter_eq_nil_iff.mpr fun x hx => by
                      rcases List.mem_cons.mp hx with rfl | hxT
                      · simpa using hhd
                      · have := hrel x hxT; simp; omega
                  simp [hfl, hmemT]
        exact hgen _ _ (Deadlock.Configs.history_sorted state.log) hcHist hle
    have hcomm : c ∈ configurationHistory state.committedLog :=
      Deadlock.Configs.history_to_prefix (List.take_prefix _ _) hcHist
        (by rw [List.length_take]
            exact Nat.le_min.mpr ⟨hfilt, (Deadlock.Configs.index_bounds hcHist).2⟩)
    have hcommNe : configurationHistory state.committedLog ≠ [] := List.ne_nil_of_mem hcomm
    let lastC := (configurationHistory state.committedLog).getLast hcommNe
    by_cases hInLast : self ∈ lastC.nodes
    · left
      have hlastAct : lastC ∈ state.activeConfigurations := by
        let _ : Config.InitialConfiguration := ⟨∅⟩
        exact Deadlock.Witness.active_of_latest (List.take_prefix _ _) hcommNe
          (by rw [List.length_take, Nat.min_eq_left frontier.1]; exact Nat.le_refl _)
      have hlastLe : lastC.index <= maxCommittableIndex state.log :=
        Nat.le_trans
          (Nat.le_trans (Deadlock.Configs.index_bounds (List.getLast_mem hcommNe)).2
            (List.length_take_le _ _))
          (commitIndex_le_maxCommittable frontier)
      exact mem_configurationMembers_iff.mpr
        ⟨lastC, List.mem_filter.mpr ⟨hlastAct, by simpa using hlastLe⟩, hInLast⟩
    · right
      unfold NodeState.retirementCompletedNodes
      refine Finset.mem_sdiff.mpr ⟨Finset.mem_sdiff.mpr ⟨?_, ?_⟩, notConf⟩
      · exact mem_configurationMembers_iff.mpr ⟨c, hcomm, hcSelf⟩
      · rw [Deadlock.Configs.latest_eq hcommNe]; exact hInLast

private theorem txid_le_of_prefix {small large : List Entry}
    (sub : small <+: large)
    (sorted : large.Pairwise fun a b => a.term <= b.term)
    : CCF.TxID.le
        { view := maxCommittableTerm small, seqno := maxCommittableIndex small }
        { view := maxCommittableTerm large, seqno := maxCommittableIndex large } := by
  let _ : Config.InitialConfiguration := ⟨∅⟩
  have hleIdx : maxCommittableIndex small <= maxCommittableIndex large :=
    maxCommittableIndex_prefix sub
  have htermSmall : maxCommittableTerm small = termAt large (maxCommittableIndex small) := by
    unfold maxCommittableTerm
    exact (Safety.termAt_of_prefix sub (Ledger.maxCommittableIndexBounded small)).symm
  have htermLe : maxCommittableTerm small <= maxCommittableTerm large := by
    rw [htermSmall]
    exact Safety.termAt_mono sorted hleIdx (Ledger.maxCommittableIndexBounded large)
  rcases Nat.lt_or_eq_of_le htermLe with hlt | heq
  · exact Or.inl hlt
  · exact Or.inr ⟨heq, hleIdx⟩

private theorem txid_le_trans {a b c : CCF.TxID}
    (hab : CCF.TxID.le a b) (hbc : CCF.TxID.le b c)
    : CCF.TxID.le a c := by
  unfold CCF.TxID.le at hab hbc ⊢; grind

private theorem maxCommittable_append_no_sig {log extra : List Entry}
    (hno : forall e, e ∈ extra -> e.content.isSignature = false)
    : maxCommittableIndex (log ++ extra) = maxCommittableIndex log
      /\ maxCommittableTerm (log ++ extra) = maxCommittableTerm log := by
  have hge : maxCommittableIndex log <= maxCommittableIndex (log ++ extra) :=
    maxCommittableIndex_prefix (List.prefix_append _ _)
  have hle : maxCommittableIndex (log ++ extra) <= maxCommittableIndex log := by
    rcases Nat.eq_zero_or_pos (maxCommittableIndex (log ++ extra)) with h0 | hpos
    · omega
    · have hsig := Ledger.maxCommittableIndexPositiveIsSignature hpos
      have hbound := Ledger.maxCommittableIndexBounded (log ++ extra)
      have hltLog : maxCommittableIndex (log ++ extra) <= log.length := by
        by_cases hleL : maxCommittableIndex (log ++ extra) <= log.length
        · exact hleL
        · exfalso
          unfold isSignatureAt entryAt? at hsig
          have hne : maxCommittableIndex (log ++ extra) ≠ 0 := by omega
          simp only [hne, ite_false] at hsig
          have hltAll : maxCommittableIndex (log ++ extra) - 1 < (log ++ extra).length := by omega
          rw [List.getElem?_eq_getElem hltAll] at hsig
          have hmemE : (log ++ extra)[maxCommittableIndex (log ++ extra) - 1] ∈ extra := by
            rw [List.getElem_append_right (by omega)]
            exact List.getElem_mem (by simp at hltAll; omega)
          have hfalse := hno _ hmemE
          simp [hfalse] at hsig
      have hsigL : isSignatureAt log (maxCommittableIndex (log ++ extra)) = true := by
        have h1 := Ledger.isSignatureAt_take_of_le hltLog hsig
        rwa [List.take_append_of_le_length (Nat.le_refl _), List.take_length] at h1
      exact Ledger.signatureIndex_le_maxCommittableIndex hsigL
  have heq : maxCommittableIndex (log ++ extra) = maxCommittableIndex log := Nat.le_antisymm hle hge
  refine ⟨heq, ?_⟩
  unfold maxCommittableTerm; rw [heq]
  exact Safety.termAt_of_prefix (List.prefix_append _ _)
    (Ledger.maxCommittableIndexBounded log)

private theorem highestCommittableIndex_gt_props {state : NodeState} {self : NodeID}
    (hgt : state.commitIndex < highestCommittableIndex state self)
    : highestCommittableIndex state self <= state.log.length
      /\ isSignatureAt state.log (highestCommittableIndex state self) = true
      /\ termAt state.log (highestCommittableIndex state self) = state.currentTerm := by
  unfold highestCommittableIndex at hgt ⊢
  dsimp only at hgt ⊢
  have hstep : forall (xs : List Nat) (init : Nat),
      (forall x, x ∈ xs -> x <= state.log.length)
      -> (init = state.commitIndex
          \/ (init <= state.log.length
              /\ isSignatureAt state.log init = true
              /\ termAt state.log init = state.currentTerm))
      -> let res := xs.foldl (fun commitIndex index =>
            if index > commitIndex
                /\ isSignatureAt state.log index = true
                /\ termAt state.log index = state.currentTerm
                /\ hasQuorum
                    ((activeConfigurations state.log commitIndex).filter
                      fun configuration => configuration.index <= index)
                    (state.activeMembers.filter fun node => node = self \/ state.matchIndex node >= index) then
              index
            else commitIndex) init
         res = state.commitIndex
         \/ (res <= state.log.length
             /\ isSignatureAt state.log res = true
             /\ termAt state.log res = state.currentTerm) := by
    intro xs; induction xs with
    | nil => intro init _ h; exact h
    | cons hd tl ih =>
        intro init hmem hinit; simp only [List.foldl_cons]
        refine ih _ (fun x hx => hmem x (List.mem_cons_of_mem _ hx)) ?_
        split
        · rename_i hcond
          exact Or.inr ⟨hmem hd List.mem_cons_self, hcond.2.1, hcond.2.2.1⟩
        · exact hinit
  have hres := hstep (List.range (state.log.length + 1)) state.commitIndex
    (fun x hx => Nat.le_of_lt_succ (List.mem_range.mp hx)) (Or.inl rfl)
  rcases hres with heq | hprops
  · omega
  · exact hprops

private theorem hasQuorum_all_members {configs : List Configuration}
    (hne : configs ≠ [])
    (hmemNe : forall c, c ∈ configs -> c.nodes.Nonempty)
    : hasQuorum configs (configurationMembers configs) := by
  refine ⟨hne, List.all_eq_true.mpr fun c hc => ?_⟩
  simp only [decide_eq_true_eq, hasConfigurationMajority]
  have hsub : c.nodes ⊆ configurationMembers configs := fun x hx =>
    mem_configurationMembers_iff.mpr ⟨c, hc, hx⟩
  have hinter : configurationMembers configs ∩ c.nodes = c.nodes := by
    apply Finset.ext; intro x; simp only [Finset.mem_inter]
    exact ⟨fun h => h.2, fun h => ⟨hsub h, h⟩⟩
  rw [hinter]
  obtain ⟨x, hx⟩ := hmemNe c hc
  have hpos : 0 < c.nodes.card := List.length_pos_iff.mpr (List.ne_nil_of_mem hx)
  omega

private theorem hasQuorum_inter_members {configs : List Configuration}
    {voters : Finset NodeID} (hq : hasQuorum configs voters)
    : hasQuorum configs (voters ∩ configurationMembers configs) := by
  refine ⟨hq.1, List.all_eq_true.mpr fun c hc => ?_⟩
  have hmaj := List.all_eq_true.mp hq.2 c hc
  simp only [decide_eq_true_eq, hasConfigurationMajority] at hmaj ⊢
  have heq : voters ∩ configurationMembers configs ∩ c.nodes = voters ∩ c.nodes := by
    apply Finset.ext; intro x; simp only [Finset.mem_inter]
    exact ⟨fun h => ⟨h.1.1, h.2⟩, fun h => ⟨⟨h.1, mem_configurationMembers_iff.mpr ⟨c, hc, h.2⟩⟩, h.2⟩⟩
  rw [heq]; exact hmaj

private theorem txid_le_of_voteLogUpToDate {vState leaderState : NodeState}
    (f : CommitFrontier leaderState)
    (h
      : CCF.TxID.le
          {
            view := maxCommittableTerm vState.log, seqno := maxCommittableIndex vState.log
          }
          {
            view := maxCommittableTerm leaderState.log,
            seqno := maxCommittableIndex leaderState.log
          })
    : voteLogUpToDate vState (makeRequestVoteRequest leaderState) := by
  unfold voteLogUpToDate makeRequestVoteRequest lastCommittableTerm
  rw [lastCommittableIndex_eq f]
  exact h

/-! ## Section 3: Max-Led Term Analysis & Monotonicity -/

private theorem exists_max_led [Config.InitialConfiguration] {nodes : List NodeID}
    {history : Safety.History} (_exec : Safety.Exec nodes history)
    : exists tMax leader,
        2 <= tMax
        /\ Safety.Led history leader tMax
        /\ forall n t, Safety.Led history n t -> t <= tMax := by
  have foldl_max_init : forall (xs : List Nat) (a : Nat), a <= xs.foldl max a := by
    intro xs; induction xs with
    | nil => intro a; exact Nat.le_refl _
    | cons y ys ih =>
        intro a; simp only [List.foldl_cons]; exact Nat.le_trans (Nat.le_max_left _ _) (ih _)
  have foldl_max_ge : forall (xs : List Nat) (init x : Nat), x ∈ xs -> x <= xs.foldl max init := by
    intro xs; induction xs with
    | nil => intro _ _ h; cases h
    | cons hd tl ih =>
        intro init x hx; simp only [List.foldl_cons]
        rcases List.mem_cons.mp hx with rfl | htl
        · exact Nat.le_trans (Nat.le_max_right _ _) (foldl_max_init tl _)
        · exact ih _ x htl
  have hbound : forall t, (exists n, Safety.Led history n t) ->
      t <= (history.map fun st => (st.nodes.map fun p => p.2.currentTerm).foldl max 0).foldl max 2 := by
    intro t ⟨n, hled⟩
    rcases hled with ⟨rfl, _⟩ | ⟨log, commit, a, b, r, hsuf, helect⟩
    · exact foldl_max_init _ 2
    · obtain ⟨_, lState, _, hlMem, _, _, _, _, hlTerm, _⟩ := helect
      have haMem : a ∈ history := mem_of_suffix hsuf List.mem_cons_self
      have hleA : t <= (a.nodes.map fun p => p.2.currentTerm).foldl max 0 :=
        foldl_max_ge _ 0 t (List.mem_map.mpr ⟨(n, lState), hlMem, hlTerm⟩)
      exact Nat.le_trans hleA (foldl_max_ge _ 2 _ (List.mem_map.mpr ⟨a, haMem, rfl⟩))
  obtain ⟨tMax, ⟨leader, hled⟩, hgreatest⟩ :=
    Deadlock.Witness.exists_greatest (P := fun t => exists n, Safety.Led history n t)
      hbound (n := 2) ⟨Config.INITIAL_PRIMARY, Or.inl ⟨rfl, rfl⟩⟩
  exact ⟨tMax, leader, hgreatest 2 ⟨Config.INITIAL_PRIMARY, Or.inl ⟨rfl, rfl⟩⟩, hled,
    fun n t h => hgreatest t ⟨n, h⟩⟩

/-- Once the unique leader `w` of the maximum led term `tMax` has led `tMax` at state `s1`,
its log grows monotonically by term-`tMax` entries and only advances `commitIndex` via a
term-`tMax` signature. -/
private theorem leader_mono_at_max_led [Config.InitialConfiguration] {nodes : List NodeID}
    {history : Safety.History} (exec : Safety.Exec nodes history)
    {tMax : Nat} {w : NodeID}
    (ht2 : 2 <= tMax)
    (hmaxLed : forall n t, Safety.Led history n t -> t <= tMax)
    {state1 state2 : Model.State} {rest1 rest2 : Safety.History}
    (hsuf1 : state1 :: rest1 <:+ history)
    (hsuf12 : state1 :: rest1 <:+ state2 :: rest2)
    (hsuf2 : state2 :: rest2 <:+ history)
    {s1 s2 : NodeState}
    (hm1 : (w, s1) ∈ state1.nodes) (hm2 : (w, s2) ∈ state2.nodes)
    (ht1 : tMax <= s1.currentTerm)
    (hled1 : Safety.Led (state1 :: rest1) w tMax)
    : s1.log <+: s2.log
      /\ s1.commitIndex <= s2.commitIndex
      /\ (forall i,
            s1.log.length <= i -> (h : i < s2.log.length) -> s2.log[i].term = tMax)
      /\ (s1.commitIndex < s2.commitIndex
          -> exists idx,
              idx <= s2.commitIndex
              /\ idx <= s2.log.length
              /\ isSignatureAt s2.log idx = true
              /\ termAt s2.log idx = tMax) := by
  obtain ⟨prefix_, hpre⟩ := hsuf12
  induction prefix_ generalizing state2 rest2 s2 with
  | nil =>
      simp only [List.nil_append, List.cons.injEq] at hpre
      obtain ⟨rfl, rfl⟩ := hpre
      have heq := mem_nodes_unique (exec.keys (mem_of_suffix hsuf1 List.mem_cons_self)) hm1 hm2
      subst heq
      exact ⟨List.prefix_refl _, Nat.le_refl _, fun i h1 h2 => by omega, fun h => by omega⟩
  | cons hd tl ih =>
      simp only [List.cons_append, List.cons.injEq] at hpre
      obtain ⟨rfl, rfl⟩ := hpre
      have hmidNe : tl ++ state1 :: rest1 ≠ [] := by simp
      obtain ⟨midState, midRest, hmidEq⟩ := List.exists_cons_of_ne_nil hmidNe
      have hsufMid2 : midState :: midRest <:+ hd :: (tl ++ state1 :: rest1) := by
        rw [← hmidEq]; exact List.suffix_cons _ _
      have hsufMid : midState :: midRest <:+ history := hsufMid2.trans hsuf2
      have hsuf1Mid : state1 :: rest1 <:+ midState :: midRest := ⟨tl, hmidEq⟩
      have hkeysMid : w ∈ midState.nodes.map Prod.fst := by
        rw [Deadlock.Witness.exec_keys exec (mem_of_suffix hsufMid List.mem_cons_self),
            ← Deadlock.Witness.exec_keys exec (mem_of_suffix hsuf1 List.mem_cons_self)]
        exact List.mem_map.mpr ⟨(w, s1), hm1, rfl⟩
      obtain ⟨sMid, hmMid⟩ := mem_nodes_of_mem_keys hkeysMid
      obtain ⟨hlogM, hciM, htermM, hadvM⟩ := ih hsufMid hmMid hmidEq
      have good := Safety.good_of_exec exec
      have invMid := good _ hsufMid (List.cons_ne_nil _ _)
      have htMid : tMax <= sMid.currentTerm := by
        have := invMid.term_mono w sMid s1 hmMid (⟨state1, mem_of_suffix hsuf1Mid List.mem_cons_self, hm1⟩)
        omega
      have exec2 : Safety.Exec nodes (hd :: midState :: midRest) := by
        have h' : hd :: midState :: midRest <:+ history := by rw [← hmidEq]; exact hsuf2
        exact exec.suffix h' (List.cons_ne_nil _ _)
      cases exec2 with
      | @step _ _ _ action prior stepped =>
          obtain ⟨tr⟩ := Safety.LocalTransition.ofStep stepped
          rw [tr.nodesEq] at hm2
          rcases mem_replaceNode hm2 with ⟨rfl, rfl⟩ | ⟨_, old⟩
          · have heq : tr.pre = sMid :=
              mem_nodes_unique (exec.keys (mem_of_suffix hsufMid List.mem_cons_self))
                (mem_of_nodeState tr.found) hmMid
            subst heq
            obtain ⟨_, _, _, _, _, _, hkind, _⟩ := Safety.LocalTransition.summary tr
            cases hkind with
            | same hlog hci =>
                rw [hlog, hci]; exact ⟨hlogM, hciM, htermM, hadvM⟩
            | append entries sent hleader hterms hadv =>
                have htEq : tr.pre.currentTerm = tMax :=
                  Nat.le_antisymm
                    (hmaxLed tr.actor _ ((invMid.leader_led tr.actor tr.pre (mem_of_nodeState tr.found) hleader).mono hsufMid))
                    htMid
                have hlogP : tr.post.log = tr.pre.log ++ entries := by
                  rcases hadv with heq | ⟨hl, _⟩
                  · rw [heq]
                  · exact hl
                have hciGe : tr.pre.commitIndex <= tr.post.commitIndex := by
                  rcases hadv with heq | ⟨_, _, _, _, _, _, hlt, _⟩
                  · rw [heq]; exact Nat.le_refl _
                  · exact Nat.le_of_lt hlt
                refine ⟨
                  hlogM.trans (hlogP ▸ List.prefix_append _ _),
                  Nat.le_trans hciM hciGe,
                  ?_,
                  ?_
                ⟩
                · intro i h1 h2
                  by_cases hi : i < tr.pre.log.length
                  · have hget : tr.post.log[i] = tr.pre.log[i] := by
                      simp only [hlogP]; exact List.getElem_append_left hi
                    rw [hget]; exact htermM i h1 hi
                  · have hget : tr.post.log[i] = entries[i - tr.pre.log.length]'(by rw [hlogP, List.length_append] at h2; omega) := by
                      simp only [hlogP]; exact List.getElem_append_right (Nat.le_of_not_lt hi)
                    rw [hget]; exact (hterms _ (List.getElem_mem _)).trans htEq
                · intro hlt
                  rcases hadv with heq | ⟨hl, _, _, _, _, _, hltA, hciEq, _⟩
                  · obtain ⟨idx, hciLe, hlen, hsig, hterm⟩ := hadvM (by rw [heq] at hlt; exact hlt)
                    have hpreApp : tr.pre.log <+: tr.post.log := hlogP ▸ List.prefix_append _ _
                    exact ⟨idx, by rw [heq]; exact hciLe, Nat.le_trans hlen hpreApp.length_le,
                      Ledger.isSignatureAt_of_prefix hpreApp hsig,
                      (Safety.termAt_of_prefix hpreApp hlen).trans hterm⟩
                  · have hprops := highestCommittableIndex_gt_props (hciEq ▸ hltA)
                    rw [← hciEq, ← hl] at hprops
                    exact ⟨tr.post.commitIndex, Nat.le_refl _, hprops.1, hprops.2.1, hprops.2.2.trans htEq⟩
            | ack _ _ _ hleader _ _ hadv =>
                have htEq : tr.pre.currentTerm = tMax :=
                  Nat.le_antisymm
                    (hmaxLed tr.actor _ ((invMid.leader_led tr.actor tr.pre (mem_of_nodeState tr.found) hleader).mono hsufMid))
                    htMid
                have hlogP : tr.post.log = tr.pre.log := by
                  rcases hadv with heq | ⟨hl, _⟩
                  · rw [heq]
                  · exact hl
                have hciGe : tr.pre.commitIndex <= tr.post.commitIndex := by
                  rcases hadv with heq | ⟨_, _, _, _, _, _, hlt, _⟩
                  · rw [heq]; exact Nat.le_refl _
                  · exact Nat.le_of_lt hlt
                refine ⟨hlogP ▸ hlogM, Nat.le_trans hciM hciGe, ?_, ?_⟩
                · intro i h1 h2
                  have h2' : i < tr.pre.log.length := hlogP ▸ h2
                  have hget : tr.post.log[i] = tr.pre.log[i] := by simp only [hlogP]
                  rw [hget]; exact htermM i h1 h2'
                · intro hlt
                  rcases hadv with heq | ⟨hl, _, _, _, _, _, hltA, hciEq, _⟩
                  · obtain ⟨idx, hciLe, hlen, hsig, hterm⟩ := hadvM (by rw [heq] at hlt; exact hlt)
                    exact ⟨idx, by rw [heq]; exact hciLe, hlogP ▸ hlen, hlogP ▸ hsig, hlogP ▸ hterm⟩
                  · have hprops := highestCommittableIndex_gt_props (hciEq ▸ hltA)
                    rw [← hciEq, ← hl] at hprops
                    exact ⟨tr.post.commitIndex, Nat.le_refl _, hprops.1, hprops.2.1, hprops.2.2.trans htEq⟩
            | accept source req hrecv hacc =>
                exfalso
                rcases tr.source with ⟨_, hev, _⟩ | ⟨env, hqueued, htarget, hev, _⟩
                · rw [hrecv] at hev; cases hev
                · rw [hrecv] at hev
                  obtain ⟨rfl, hpay⟩ := Event.receive.inj hev
                  have hmok := invMid.messages env hqueued
                  unfold Safety.MessageOK at hmok
                  rw [← hpay] at hmok
                  obtain ⟨earlier, hsufE, sender, ⟨_, _, _, hledS⟩, hae⟩ := hmok
                  have hreqTermEq : req.term = tMax :=
                    Nat.le_antisymm
                      (hmaxLed env.source req.term ((hledS.mono hsufE).mono hsufMid))
                      (Nat.le_trans htMid hacc.2.1)
                  have heqN := invMid.election_safety env.source tr.actor tMax
                    (hreqTermEq ▸ hledS.mono hsufE) (hled1.mono hsuf1Mid)
                  exact hae.1 (htarget.trans heqN.symm)
            | elect hwins =>
                exfalso
                obtain ⟨cand, hcamp, _, _, _, _⟩ := Safety.Wins.facts hwins
                have hsufHd : hd :: midState :: midRest <:+ history := by rw [← hmidEq]; exact hsuf2
                have hledHd : Safety.Led (hd :: midState :: midRest) tr.actor tr.post.currentTerm := by
                  let hctx : Safety.Ctx nodes hd midState midRest :=
                    ⟨Safety.Exec.step prior stepped, tr, fun h hs hn => good h (hs.trans hsufMid) hn⟩
                  exact Or.inr ⟨tr.pre.log, tr.pre.commitIndex, hd, midState, midRest,
                    List.suffix_refl _, hctx.wins_elect hwins⟩
                have hledPost : Safety.Led history tr.actor tr.post.currentTerm :=
                  hledHd.mono hsufHd
                have hlePost := hmaxLed tr.actor _ hledPost
                rcases hcamp.2.2.2 with ⟨_, hsucc, _⟩ | ⟨hcandRole, _, _⟩
                · omega
                · have hcur := invMid.led_cur tr.actor tr.pre tMax (mem_of_nodeState tr.found) (hled1.mono hsuf1Mid)
                  rcases hcur with hlt | ⟨_, hnc⟩
                  · omega
                  · exact hnc hcandRole
            | install _ _ _ _ hfresh _ _ _ _ =>
                have hzero : tr.pre.currentTerm = 0 := hfresh.2.1; omega
          · have heq := mem_nodes_unique (exec.keys (mem_of_suffix hsufMid List.mem_cons_self)) hmMid old
            subst heq
            exact ⟨hlogM, hciM, htermM, hadvM⟩

/-- In an execution where `tMax` is the maximum led term and NO canonical log of `tMax`
has a signature of term `tMax`, and `wLog` contains every canonical log of `tMax`:
any node `v` with `tMax <= s1.currentTerm` and `txid(s1) <= txid(wLog)` retains
`txid(s2) <= txid(wLog)` in every subsequent state. -/
private theorem txid_le_bound_at_max_term [Config.InitialConfiguration]
    {nodes : List NodeID} {history : Safety.History} (exec : Safety.Exec nodes history)
    {tMax : Nat} {wLog : List Entry}
    (hmaxLed : forall n t, Safety.Led history n t -> t <= tMax)
    (hnoSig
      : forall log,
          Safety.Canon history tMax log
          -> forall idx,
              idx <= log.length -> isSignatureAt log idx = true -> termAt log idx < tMax)
    (hwMax : forall log, Safety.Canon history tMax log -> log <+: wLog)
    (hwSorted : wLog.Pairwise fun a b => a.term <= b.term) {state1 state2 : Model.State}
    {rest1 rest2 : Safety.History} (hsuf1 : state1 :: rest1 <:+ history)
    (hsuf12 : state1 :: rest1 <:+ state2 :: rest2) (hsuf2 : state2 :: rest2 <:+ history)
    {v : NodeID} {s1 s2 : NodeState} (hm1 : (v, s1) ∈ state1.nodes)
    (hm2 : (v, s2) ∈ state2.nodes) (ht1 : tMax <= s1.currentTerm) (htPos : 2 <= tMax)
    (hbound1
      : CCF.TxID.le
          { view := maxCommittableTerm s1.log, seqno := maxCommittableIndex s1.log }
          { view := maxCommittableTerm wLog, seqno := maxCommittableIndex wLog })
    : CCF.TxID.le
        { view := maxCommittableTerm s2.log, seqno := maxCommittableIndex s2.log }
        { view := maxCommittableTerm wLog, seqno := maxCommittableIndex wLog } := by
  obtain ⟨prefix_, hpre⟩ := hsuf12
  induction prefix_ generalizing state2 rest2 s2 with
  | nil =>
      simp only [List.nil_append, List.cons.injEq] at hpre
      obtain ⟨rfl, rfl⟩ := hpre
      have heq := mem_nodes_unique (exec.keys (mem_of_suffix hsuf1 List.mem_cons_self)) hm1 hm2
      exact heq ▸ hbound1
  | cons hd tl ih =>
      simp only [List.cons_append, List.cons.injEq] at hpre
      obtain ⟨rfl, rfl⟩ := hpre
      have hmidNe : tl ++ state1 :: rest1 ≠ [] := by simp
      obtain ⟨midState, midRest, hmidEq⟩ := List.exists_cons_of_ne_nil hmidNe
      have hsufMid2 : midState :: midRest <:+ hd :: (tl ++ state1 :: rest1) := by
        rw [← hmidEq]; exact List.suffix_cons _ _
      have hsufMid : midState :: midRest <:+ history := hsufMid2.trans hsuf2
      have hsuf1Mid : state1 :: rest1 <:+ midState :: midRest := ⟨tl, hmidEq⟩
      have hkeysMid : v ∈ midState.nodes.map Prod.fst := by
        rw [Deadlock.Witness.exec_keys exec (mem_of_suffix hsufMid List.mem_cons_self),
            ← Deadlock.Witness.exec_keys exec (mem_of_suffix hsuf1 List.mem_cons_self)]
        exact List.mem_map.mpr ⟨(v, s1), hm1, rfl⟩
      obtain ⟨sMid, hmMid⟩ := mem_nodes_of_mem_keys hkeysMid
      have hboundMid := ih hsufMid hmMid hmidEq
      have good := Safety.good_of_exec exec
      have invMid := good _ hsufMid (List.cons_ne_nil _ _)
      have htMid : tMax <= sMid.currentTerm := by
        have := invMid.term_mono v sMid s1 hmMid (⟨state1, mem_of_suffix hsuf1Mid List.mem_cons_self, hm1⟩)
        omega
      have exec2 : Safety.Exec nodes (hd :: midState :: midRest) := by
        have h' : hd :: midState :: midRest <:+ history := by rw [← hmidEq]; exact hsuf2
        exact exec.suffix h' (List.cons_ne_nil _ _)
      cases exec2 with
      | @step _ _ _ action prior stepped =>
          obtain ⟨tr⟩ := Safety.LocalTransition.ofStep stepped
          rw [tr.nodesEq] at hm2
          rcases mem_replaceNode hm2 with ⟨rfl, rfl⟩ | ⟨_, old⟩
          · have heq : tr.pre = sMid :=
              mem_nodes_unique (exec.keys (mem_of_suffix hsufMid List.mem_cons_self))
                (mem_of_nodeState tr.found) hmMid
            subst heq
            obtain ⟨_, _, _, _, _, _, hkind, _⟩ := Safety.LocalTransition.summary tr
            cases hkind with
            | same hlog _ => rw [hlog]; exact hboundMid
            | append entries sent hleader hterms hadv =>
                have hlogPost : tr.post.log = tr.pre.log ++ entries := by
                  rcases hadv with heq | ⟨hl, _⟩
                  · rw [heq]
                  · exact hl
                have hled : Safety.Led history tr.actor tr.pre.currentTerm :=
                  (invMid.leader_led tr.actor tr.pre (mem_of_nodeState tr.found) hleader).mono hsufMid
                have htermEq : tr.pre.currentTerm = tMax :=
                  Nat.le_antisymm (hmaxLed tr.actor _ hled) htMid
                have hnoE : forall e, e ∈ entries -> e.content.isSignature = false := by
                  intro e he
                  by_cases hsig : e.content.isSignature = true
                  · exfalso
                    obtain ⟨k, hk, rfl⟩ := List.getElem_of_mem he
                    have hpostMem : (tr.actor, tr.post) ∈ hd.nodes := by
                      rw [tr.nodesEq]; exact mem_replaceNode_self (mem_of_nodeState tr.found)
                    have hnotCand : Not (tr.post.role = .candidate) := by
                      rcases hadv with heq | ⟨_, _, _, _, _, _, _, _, hr⟩
                      · rw [heq]; dsimp only; rw [hleader]; simp
                      · rcases hr with hr | hr
                        · intro hc; rw [hr, hleader] at hc; exact Role.noConfusion hc
                        · intro hc; rw [hr] at hc; exact Role.noConfusion hc
                    have hpostTerm : tr.post.currentTerm = tMax := by
                      rcases hadv with heq | ⟨_, ht, _⟩
                      · rw [heq]; exact htermEq
                      · exact ht.trans htermEq
                    have hsufHd : hd :: midState :: midRest <:+ history := by rw [← hmidEq]; exact hsuf2
                    have hledHd : Safety.Led (hd :: midState :: midRest) tr.actor tr.pre.currentTerm :=
                      (invMid.leader_led tr.actor tr.pre (mem_of_nodeState tr.found) hleader).mono (List.suffix_cons _ _)
                    have hcanPost : Safety.Canon history tMax tr.post.log :=
                      ⟨hd :: midState :: midRest, hsufHd, tr.actor, tr.post,
                        ⟨hpostMem, hpostTerm, hnotCand, htermEq ▸ hledHd⟩, rfl⟩
                    have hidxLe : tr.pre.log.length + k + 1 <= tr.post.log.length := by
                      rw [hlogPost]; simp; omega
                    have hsigAt : isSignatureAt tr.post.log (tr.pre.log.length + k + 1) = true := by
                      unfold isSignatureAt entryAt?
                      simp only [Nat.add_sub_cancel, Nat.succ_ne_zero, ite_false]
                      rw [List.getElem?_eq_getElem (by omega)]
                      have hget : tr.post.log[tr.pre.log.length + k] = entries[k] := by
                        simp only [hlogPost, List.getElem_append_right (Nat.le_add_right _ _),
                          Nat.add_sub_cancel_left]
                      simpa [hget] using hsig
                    have htermAt : termAt tr.post.log (tr.pre.log.length + k + 1) = tMax := by
                      unfold termAt entryAt?
                      simp only [Nat.add_sub_cancel, Nat.succ_ne_zero, ite_false]
                      rw [List.getElem?_eq_getElem (by omega)]
                      have hget : tr.post.log[tr.pre.log.length + k] = entries[k] := by
                        simp only [hlogPost, List.getElem_append_right (Nat.le_add_right _ _),
                          Nat.add_sub_cancel_left]
                      simp [hget, hterms entries[k] (List.getElem_mem hk), htermEq]
                    have hltBad := hnoSig tr.post.log hcanPost _ hidxLe hsigAt
                    omega
                  · cases hb : e.content.isSignature <;> simp_all
                have ⟨hidxEq, htermEq'⟩ : maxCommittableIndex (tr.pre.log ++ entries) = maxCommittableIndex tr.pre.log
                    /\ maxCommittableTerm (tr.pre.log ++ entries) = maxCommittableTerm tr.pre.log :=
                  maxCommittable_append_no_sig hnoE
                rw [hlogPost, hidxEq, htermEq']; exact hboundMid
            | ack _ _ _ _ _ _ hadv =>
                have hlogPost : tr.post.log = tr.pre.log := by
                  rcases hadv with heq | ⟨hl, _⟩
                  · rw [heq]
                  · exact hl
                rw [hlogPost]; exact hboundMid
            | accept source req hrecv hacc =>
                rcases tr.source with ⟨_, hev, _⟩ | ⟨env, hqueued, htarget, hev, _⟩
                · rw [hrecv] at hev; cases hev
                · rw [hrecv] at hev
                  obtain ⟨rfl, hpay⟩ := Event.receive.inj hev
                  have hmok := invMid.messages env hqueued
                  unfold Safety.MessageOK at hmok
                  rw [← hpay] at hmok
                  obtain ⟨earlier, hsufE, sender, ⟨hsNow, hsterm, hnotCand, hled⟩, hae⟩ := hmok
                  have hreqTermEq : req.term = tMax :=
                    Nat.le_antisymm
                      (hmaxLed env.source req.term ((hled.mono hsufE).mono hsufMid))
                      (Nat.le_trans htMid hacc.2.1)
                  have hcanS : Safety.Canon history tMax sender.log :=
                    ⟨earlier, hsufE.trans hsufMid, env.source, sender,
                      ⟨hsNow, hreqTermEq ▸ hsterm, hnotCand, hreqTermEq ▸ hled⟩, rfl⟩
                  have hsSubW : sender.log <+: wLog := hwMax sender.log hcanS
                  have haligned : forall j, 0 < j -> j <= tr.pre.log.length -> j <= sender.log.length
                      -> termAt tr.pre.log j = termAt sender.log j -> tr.pre.log.take j = sender.log.take j :=
                    fun j hjPos hjF hjS hjTerm =>
                      Safety.log_matching
                        ((good.everywhere fun inv => inv.anchor).suffix hsufMid)
                        ((good.everywhere fun inv => inv.canon_mono).suffix hsufMid)
                        ⟨midState, List.mem_cons_self, mem_of_nodeState tr.found⟩
                        (hsNow.seen.mono hsufE) hjPos hjF hjS hjTerm
                  have hprevAgree : tr.pre.log.take req.prevLogIndex = sender.log.take req.prevLogIndex := by
                    rcases Nat.eq_zero_or_pos req.prevLogIndex with h0 | hpos
                    · simp [h0]
                    · exact haligned req.prevLogIndex hpos hacc.2.2.2.1 hae.2.2.1 (hacc.2.2.2.2.1.trans hae.2.2.2.1)
                  have hshape := Safety.acceptLog_eq hacc.2.2.2.1 hae.2.2.1 hprevAgree hae.2.2.2.2.1 haligned
                  rw [hacc.2.2.2.2.2.1, hshape]
                  split
                  · rename_i hsame
                    have heq : sender.log.take (req.prevLogIndex + req.entries.length)
                        ++ tr.pre.log.drop (req.prevLogIndex + req.entries.length) = tr.pre.log := by
                      rw [← hsame, List.take_append_drop]
                    rw [heq]; exact hboundMid
                  · rw [List.append_nil]
                    exact txid_le_of_prefix ((List.take_prefix _ _).trans hsSubW) hwSorted
            | elect hwins =>
                obtain ⟨cand, hcamp, _, hlogEq, _⟩ := Safety.Wins.facts hwins
                have hsub : tr.post.log <+: tr.pre.log := by
                  rw [hlogEq]; unfold primaryState; dsimp only; rw [hcamp.2.1]
                  split
                  · exact List.take_prefix _ _
                  · exact List.prefix_refl _
                exact txid_le_trans
                  (txid_le_of_prefix hsub
                    (invMid.sorted tr.actor tr.pre (mem_of_nodeState tr.found)))
                  hboundMid
            | install _ _ _ _ hfresh _ _ _ _ =>
                have hzero : tr.pre.currentTerm = 0 := hfresh.2.1; omega
          · have heq := mem_nodes_unique (exec.keys (mem_of_suffix hsufMid List.mem_cons_self)) hmMid old
            exact heq ▸ hboundMid

/-! ## Section 4: Public ViableLeader Definition and Main Theorem -/

/-- A viable leader `leader` in `state` with voter quorum `voters`:
`leader` is not retired-committed, is either primary or able to start an election,
and has a quorum `voters ⊆ leader.signedActiveMembers` all present in `state.nodes`
with logs no more up-to-date than `leader`. -/
public def ViableLeader (state : Model.State) : Prop :=
  exists (leader : NodeID) (leaderState : NodeState) (voters : Finset NodeID),
    (leader, leaderState) ∈ state.nodes
    /\ Not (leaderState.isRetiredCommitted leader)
    /\ (leader ∈ leaderState.signedActiveMembers
        \/ leader ∈ leaderState.retirementCompletedNodes)
    /\ (leaderState.role = .primary \/ canStartElection leaderState leader)
    /\ hasQuorum leaderState.signedActiveConfigurations voters
    /\ voters ⊆ leaderState.signedActiveMembers
    /\ forall v,
        v ∈ voters
        -> exists vState,
            (v, vState) ∈ state.nodes
            /\ voteLogUpToDate vState (makeRequestVoteRequest leaderState)

/-- `configurationHistory (log.take m)` is exactly `(configurationHistory log).filter (·.index <= m)`. -/
private theorem configurationHistory_take (log : List Entry) (m : Nat)
    : configurationHistory (log.take m)
      = (configurationHistory log).filter fun c => decide (c.index <= m) := by
  have hgen : forall (xs : List Entry) (k n : Nat),
      ((xs.take n).zipIdx k).filterMap (fun (e, idx) => e.content.metadata.configuration.map fun ns => ({ index := idx, nodes := ns } : Configuration))
      = ((xs.zipIdx k).filterMap (fun (e, idx) => e.content.metadata.configuration.map fun ns => ({ index := idx, nodes := ns } : Configuration))).filter
          fun c => decide (c.index < k + n) := by
    intro xs
    induction xs with
    | nil => intro k n; simp
    | cons hd tl ih =>
        intro k n
        cases n with
        | zero =>
            simp only [List.take_zero, List.zipIdx_nil, List.filterMap_nil, Nat.add_zero]
            symm
            refine List.filter_eq_nil_iff.mpr fun c hc => ?_
            obtain ⟨⟨e, idx⟩, hmemZ, hmap⟩ := List.mem_filterMap.mp hc
            obtain ⟨ns, _, heq⟩ := Option.map_eq_some_iff.mp hmap
            have hge := (List.mem_zipIdx hmemZ).1
            rw [← heq]; simp; omega
        | succ n' =>
            simp only [List.take_succ_cons, List.zipIdx_cons, List.filterMap_cons]
            have hih := ih (k + 1) n'
            have hadd : k + 1 + n' = k + (n' + 1) := by omega
            rw [hadd] at hih
            cases hcfg : hd.content.metadata.configuration with
            | none => simp [hih]
            | some ns =>
                have hlt : k < k + (n' + 1) := by omega
                simp [hlt, hih]
  unfold configurationHistory
  have h := hgen log 1 m
  have hpred : (fun (c : Configuration) => decide (c.index < 1 + m))
      = (fun (c : Configuration) => decide (c.index <= m)) := by
    funext c; simp only [Nat.lt_succ_iff, Nat.add_comm 1 m]
  rwa [hpred] at h

/-- Filtering `activeConfigurations log ci` to `<= m` (when `ci <= m`) depends only on `log.take m`. -/
private theorem activeConfigurations_filter_eq_take (log : List Entry) {ci m : Nat}
    (hle : ci <= m)
    : ((activeConfigurations log ci).filter fun c => decide (c.index <= m))
      = activeConfigurations (log.take m) ci := by
  unfold activeConfigurations
  dsimp only
  rw [configurationHistory_take log m]
  have hfiltComm :
      ((configurationHistory log).filter fun c => decide (c.index <= m)).filter (fun c => decide (c.index <= ci))
      = (configurationHistory log).filter fun c => decide (c.index <= ci) := by
    rw [List.filter_filter]
    apply List.filter_congr
    intro c _
    by_cases h1 : c.index <= ci
    · have h2 : c.index <= m := Nat.le_trans h1 hle
      simp [h1, h2]
    · simp [h1]
  rw [hfiltComm]
  -- Show `(xs.drop k).filter (·.index <= m) = (xs.filter (·.index <= m)).drop k` when `xs` is sorted and `k <= (xs.filter (·.index <= m)).length`!
  have hsorted := Deadlock.Configs.history_sorted log
  have hleLen : ((configurationHistory log).filter fun c => decide (c.index <= ci)).length - 1
      <= ((configurationHistory log).filter fun c => decide (c.index <= m)).length := by
    have hsub : ((configurationHistory log).filter fun c => decide (c.index <= ci)).length
        <= ((configurationHistory log).filter fun c => decide (c.index <= m)).length := by
      have hgen : forall (xs : List Configuration),
          (xs.filter fun c => decide (c.index <= ci)).length
          <= (xs.filter fun c => decide (c.index <= m)).length := by
        intro xs; induction xs with
        | nil => simp
        | cons hd tl ih =>
            simp only [List.filter_cons]
            by_cases h1 : hd.index <= ci
            · have h2 : hd.index <= m := Nat.le_trans h1 hle
              simp [h1, h2]; omega
            · by_cases h2 : hd.index <= m <;> simp [h1, h2] <;> omega
      exact hgen _
    omega
  have hdropFilt : forall (xs : List Configuration) (k : Nat),
      xs.Pairwise (fun a b => a.index < b.index)
      -> k <= (xs.filter fun c => decide (c.index <= m)).length
      -> (xs.drop k).filter (fun c => decide (c.index <= m))
         = (xs.filter fun c => decide (c.index <= m)).drop k := by
    intro xs
    induction xs with
    | nil => intro k _ _; simp
    | cons hd tl ih =>
        intro k hpw hk
        cases k with
        | zero => simp
        | succ k' =>
            have ⟨hrel, htl⟩ := List.pairwise_cons.mp hpw
            have hhdLe : hd.index <= m := by
              by_cases h1 : hd.index <= m
              · exact h1
              · exfalso
                have hfl : ((hd :: tl).filter fun c => decide (c.index <= m)) = [] :=
                  List.filter_eq_nil_iff.mpr fun c hc => by
                    rcases List.mem_cons.mp hc with rfl | hcT
                    · simpa using h1
                    · have := hrel c hcT; simp; omega
                rw [hfl] at hk; simp at hk
            simp only [List.drop_succ_cons, List.filter_cons, decide_eq_true hhdLe, ite_true] at hk ⊢
            exact ih k' htl (Nat.le_of_succ_le_succ hk)
  exact hdropFilt _ _ hsorted hleLen

/-- Given `Safety.Led history w t` with `3 <= t`, there is an earliest suffix
`aE :: bE :: rE <:+ history` where `Safety.ElectStep aE bE rE w t logE commE` holds
and `Not (Safety.Led (bE :: rE) w t)`. -/
private theorem earliest_electStep [Config.InitialConfiguration] {nodes : List NodeID}
    {history : Safety.History} (exec : Safety.Exec nodes history)
    {w : NodeID} {t : Nat} (ht3 : 3 <= t) (hled : Safety.Led history w t)
    : exists aE bE rE logE commE,
        aE :: bE :: rE <:+ history
        /\ Safety.ElectStep aE bE rE w t logE commE
        /\ Not (Safety.Led (bE :: rE) w t) := by
  induction exec with
  | initial _ =>
      rcases hled with ⟨rfl, _⟩ | ⟨_, _, a, b, r, hsuf, _⟩
      · simp [Model.BOOTSTRAP_TERM] at ht3
      · have := hsuf.length_le; simp at this
  | @step before after rest _ prior _ ih =>
      by_cases hold : Safety.Led (before :: rest) w t
      · obtain ⟨aE, bE, rE, logE, commE, hsuf, helect, hnot⟩ := ih hold
        exact ⟨aE, bE, rE, logE, commE, hsuf.trans (List.suffix_cons _ _), helect, hnot⟩
      · rcases hled with ⟨rfl, _⟩ | ⟨logE, commE, aE, bE, rE, hsuf, helect⟩
        · simp [Model.BOOTSTRAP_TERM] at ht3
        · rcases List.suffix_cons_iff.mp hsuf with heq | hinner
          · cases heq
            exact ⟨after, before, rest, logE, commE, List.suffix_refl _, helect, hold⟩
          · exact absurd (Or.inr ⟨logE, commE, aE, bE, rE, hinner, helect⟩) hold

private theorem handleAEReq_props (self src : NodeID) (st : NodeState)
    (req : AppendEntriesRequest)
    : let st0 :=
        if req.term = st.currentTerm
            /\ (st.role = .candidate \/ st.role = .preVoteCandidate) then
          becomeAwareOfNewTerm st req.term
        else
          st
      Keeps
        (fun post =>
          post = st0
          \/ (st0.currentTerm <= req.term
              /\ post.currentTerm = st0.currentTerm
              /\ post.votedFor = st0.votedFor))
        (handleAppendEntriesRequest (Capabilities.record self) self src st req) := by
  intro st0
  have hrec : forall (s : NodeState) ci, (s.recordCommit self ci).currentTerm = s.currentTerm
      /\ (s.recordCommit self ci).votedFor = s.votedFor := by
    intro s ci; unfold NodeState.recordCommit; dsimp only; split <;> exact ⟨rfl, rfl⟩
  have hfold : forall (xs : List Entry) (s : NodeState),
      (xs.foldl (fun s e =>
        let s := { s with log := s.log ++ [e] }
        if e.content.isSignature then s.recordCommit self (max s.commitIndex (maxCommittableIndexUpTo s.log
          (min req.primaryCommit (req.prevLogIndex + req.entries.length)))) else s) s).currentTerm = s.currentTerm
      /\ (xs.foldl (fun s e =>
        let s := { s with log := s.log ++ [e] }
        if e.content.isSignature then s.recordCommit self (max s.commitIndex (maxCommittableIndexUpTo s.log
          (min req.primaryCommit (req.prevLogIndex + req.entries.length)))) else s) s).votedFor = s.votedFor := by
    intro xs; induction xs with
    | nil => intro s; exact ⟨rfl, rfl⟩
    | cons hd tl ih =>
        intro s; simp only [List.foldl_cons]
        let s1 : NodeState := { s with log := s.log ++ [hd] }
        let s2 : NodeState := if hd.content.isSignature then
          s1.recordCommit self (max s1.commitIndex (maxCommittableIndexUpTo s1.log
            (min req.primaryCommit (req.prevLogIndex + req.entries.length)))) else s1
        have ⟨h1, h2⟩ := ih s2
        rw [h1, h2]; dsimp only [s2]
        split
        · exact hrec s1 _
        · exact ⟨rfl, rfl⟩
  unfold handleAppendEntriesRequest
  change Keeps _ (if req.term < st0.currentTerm \/ Not (appendEntryMatchesLog st0 req) then _ else _)
  refine Direct.Keeps.ite' ?_ ?_
  · intro _
    exact Direct.Keeps.ite'
      (fun _ => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' (Or.inl rfl))
      (fun _ => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' (Or.inl rfl))
  · intro hnr
    have hge : st0.currentTerm <= req.term := Nat.le_of_not_lt fun h => hnr (Or.inl h)
    refine Direct.Keeps.ite'
      (fun _ => Direct.Keeps.pure' (Or.inr ⟨hge, rfl, rfl⟩))
      (fun _ => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' (Or.inr ⟨hge, ?_, ?_⟩))
    · dsimp only
      rw [(hrec _ _).1, (hfold _ _).1]
      cases firstTermConflictIndex { st0 with primaryKnown := true } req <;> rfl
    · dsimp only
      rw [(hrec _ _).2, (hfold _ _).2]
      cases firstTermConflictIndex { st0 with primaryKnown := true } req <;> rfl

/-- A step that keeps `commitIndex` unchanged and ends with `role = .none` while either
increasing `currentTerm` or starting from `role = .candidate` must be accepting an
`AppendEntriesRequest` of term `post.currentTerm`. -/
private theorem step_role_none_same_ci {self : NodeID} {pre post : NodeState}
    {event : Event} {outputs : Outputs NodeID Message Notification}
    (ran
      : (Model.Node.step (Capabilities.record self) self pre event).run {}
        = some (post, outputs))
    (hnone : post.role = .none)
    (hci : post.commitIndex = pre.commitIndex)
    (hadv : pre.currentTerm < post.currentTerm \/ pre.role = .candidate)
    : exists src req,
        event = .receive src (.appendEntriesRequest req)
        /\ req.term = post.currentTerm := by
  have adv_role_ne : forall (s : NodeState), s.role = .primary ->
      Keeps (fun s' => s'.commitIndex = s.commitIndex -> s'.role ≠ .none)
        (Model.Node.advanceCommit (Capabilities.record self) s self) := by
    intro s hp
    unfold Model.Node.advanceCommit
    refine Direct.Keeps.ite' (fun _ => Direct.Keeps.pure' fun _ => by rw [hp]; simp) fun hgt => ?_
    have hciGt : s.commitIndex < highestCommittableIndex s self := by omega
    have hciNe : (s.recordCommit self (highestCommittableIndex s self)).commitIndex ≠ s.commitIndex := by
      unfold NodeState.recordCommit; dsimp only; split <;> (dsimp only; omega)
    refine Direct.Keeps.ite' (fun _ => Direct.Keeps.ite' (fun _ => Direct.Keeps.seq' fun _ =>
        Direct.Keeps.pure' fun heq => absurd heq hciNe)
      (fun _ => Direct.Keeps.pure' fun heq => absurd heq hciNe))
      (fun _ => Direct.Keeps.pure' fun heq => absurd heq hciNe)
  have bp_role_ne : forall (s : NodeState),
      Keeps (fun s' => s'.commitIndex = s.commitIndex -> s'.role ≠ .none)
        (Model.Node.becomePrimary (Capabilities.record self) self s) := by
    intro s; unfold Model.Node.becomePrimary
    refine Direct.Keeps.bind' (adv_role_ne (primaryState s) rfl) fun st1 h1 =>
      Direct.Keeps.seq' fun _ => Direct.Keeps.pure' h1
  have el_role_ne : forall (s : NodeState), s.role ≠ .none ->
      Keeps (fun s' => s'.commitIndex = s.commitIndex -> s'.role ≠ .none)
        (Model.Node.electIfQuorum (Capabilities.record self) self s) := by
    intro s hne; unfold Model.Node.electIfQuorum
    exact Direct.Keeps.ite' (fun _ => bp_role_ne s) (fun _ => Direct.Keeps.pure' fun _ => hne)
  have bc_role_ne : forall (s : NodeState),
      Keeps (fun s' => s'.commitIndex = s.commitIndex -> s'.role ≠ .none)
        (Model.Node.becomeCandidate (Capabilities.record self) s self) := by
    intro s; unfold Model.Node.becomeCandidate
    refine Direct.Keeps.bind' (el_role_ne _ (by simp)) fun st1 h1 =>
      Direct.Keeps.seq' fun _ => Direct.Keeps.pure' h1
  cases event with
  | internal inp =>
      exfalso
      cases inp with
      | append entries =>
          simp only [Model.Node.step, Model.Node.act, appendBatch] at ran
          have hprim : pre.role = .primary :=
            keeps_guardBind (fun hg => fun _ _ _ _ => hg.1) {} post outputs ran
          have htermEq : post.currentTerm = pre.currentTerm := by
            have hrecT : forall (s : NodeState) ci, (s.recordCommit self ci).currentTerm = s.currentTerm := by
              intro s ci; unfold NodeState.recordCommit; dsimp only; split <;> rfl
            have hadvT : forall (s : NodeState),
                Keeps (fun s' => s'.currentTerm = s.currentTerm) (Model.Node.advanceCommit (Capabilities.record self) s self) := by
              intro s; unfold Model.Node.advanceCommit
              exact Direct.Keeps.ite' (fun _ => Direct.Keeps.pure' rfl) fun _ =>
                Direct.Keeps.ite' (fun _ => Direct.Keeps.ite' (fun _ => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' (hrecT _ _))
                  (fun _ => Direct.Keeps.pure' (hrecT _ _))) (fun _ => Direct.Keeps.pure' (hrecT _ _))
            have happT : forall (s : NodeState) (c : EntryContent),
                Keeps (fun s' => s'.currentTerm = s.currentTerm) (Model.Node.appendEntry (Capabilities.record self) self s c) := by
              intro s c; unfold Model.Node.appendEntry; simp only [pure_bind]
              refine Direct.Keeps.ite' (fun _ => Direct.Keeps.seq' fun _ => ?_) (fun _ => ?_) <;>
                (refine Direct.Keeps.ite' (fun _ => Direct.Keeps.seq' fun _ => ?_) (fun _ => ?_) <;>
                  (cases c.metadata.configuration with
                  | none => exact Direct.Keeps.pure' rfl
                  | some _ => exact keeps_guardBind fun _ => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' rfl))
            have hflT : forall (fs : List (NodeID × Nat)) (s : NodeState),
                Keeps (fun s' => s'.currentTerm = s.currentTerm)
                  (fs.foldlM (fun st (d, e) => Model.Node.sendEntries (Capabilities.record self) self st d e) s) := by
              intro fs; induction fs with
              | nil => intro s; exact Direct.Keeps.pure' rfl
              | cons _ _ ihf =>
                  intro s; simp only [List.foldlM_cons]
                  refine Direct.Keeps.bind' ?_ fun s1 h1 => Direct.Keeps.mono (ihf s1) fun _ h2 => h2.trans h1
                  unfold Model.Node.sendEntries; exact keeps_guardBind fun _ => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' rfl
            have hfoldT : forall (es : List AppendEntryInput) (s : NodeState),
                Keeps (fun s' => s'.currentTerm = s.currentTerm)
                  (es.foldlM (fun st entry => do
                    let st <- Model.Node.appendEntry (Capabilities.record self) self st entry.content
                    entry.flushes.foldlM (fun st (d, e) => Model.Node.sendEntries (Capabilities.record self) self st d e) st) s) := by
              intro es; induction es with
              | nil => intro s; exact Direct.Keeps.pure' rfl
              | cons hd _ ihe =>
                  intro s; simp only [List.foldlM_cons, bind_assoc]
                  refine Direct.Keeps.bind' (happT s hd.content) fun s1 h1 =>
                    Direct.Keeps.bind' (hflT hd.flushes s1) fun s2 h2 =>
                      Direct.Keeps.mono (ihe s2) fun _ h3 => h3.trans (h2.trans h1)
            exact keeps_guardBind
              (fun _ => Direct.Keeps.bind' (hfoldT entries pre) fun s1 h1 =>
                Direct.Keeps.mono (hadvT s1) fun _ h2 => h2.trans h1) {} post outputs ran
          rcases hadv with hlt | hc
          · omega
          · rw [hprim] at hc; cases hc
      | sendEntries dest endIdx =>
          have hsend : Keeps (fun s' => s'.role = .primary)
              (Model.Node.sendEntries (Capabilities.record self) self pre dest endIdx) := by
            unfold Model.Node.sendEntries; dsimp only
            exact keeps_guardBind fun hg => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' hg.1
          have h1 : post.role = .primary := hsend {} post outputs ran
          rw [hnone] at h1; cases h1
      | timeout k =>
          cases k with
          | election =>
              unfold Model.Node.step Model.Node.act startElection becomePreVoteCandidate at ran
              have hne : post.role ≠ .none :=
                keeps_guardBind (fun _ => Direct.Keeps.ite' (fun _ => bc_role_ne _)
                  (fun _ => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' fun _ => by simp))
                  {} post outputs ran hci
              exact hne hnone
          | checkQuorum =>
              have hcq : Keeps (fun s' => s'.role = .follower) (Model.Node.checkQuorum pre self) := by
                unfold Model.Node.checkQuorum
                exact keeps_guardBind fun _ => Direct.Keeps.pure' rfl
              have h1 : post.role = .follower := hcq {} post outputs ran
              rw [hnone] at h1; cases h1
      | nominateSuccessor =>
          have hnom : Keeps (fun s' => s'.role = .primary)
              (Model.Node.nominateSuccessor (Capabilities.record self) pre self ∅) := by
            unfold Model.Node.nominateSuccessor; dsimp only
            refine keeps_guardBind fun hg => ?_
            split
            · exact Direct.Keeps.seq' fun _ => Direct.Keeps.pure' hg
            · exact Direct.Keeps.pure' hg
          have h1 : post.role = .primary := hnom {} post outputs ran
          rw [hnone] at h1; cases h1
      | initAsBackup entries =>
          have hinit : Keeps (fun s' => s'.role = .follower)
              (Model.Node.initAsBackup pre entries) := by
            unfold Model.Node.initAsBackup
            exact keeps_guardBind fun _ => Direct.Keeps.pure' rfl
          have h1 : post.role = .follower := hinit {} post outputs ran
          rw [hnone] at h1; cases h1
  | receive src msg =>
      have hupd : forall (t : Nat), (updateTerm pre t).role ≠ .none
          \/ ((updateTerm pre t).currentTerm = pre.currentTerm /\ (updateTerm pre t).role = pre.role) := by
        intro t; unfold updateTerm
        by_cases hlt : pre.currentTerm < t
        · simp [hlt, becomeAwareOfNewTerm]
        · simp [hlt]
      have hobsCases : (observeTerm pre msg).role ≠ .none
          \/ ((observeTerm pre msg).currentTerm = pre.currentTerm /\ (observeTerm pre msg).role = pre.role) := by
        cases msg with
        | proposeRequestVoteRequest _ => exact Or.inr ⟨rfl, rfl⟩
        | appendEntriesResponse resp =>
            unfold observeTerm; dsimp only
            split
            · exact hupd resp.term
            · exact Or.inr ⟨rfl, rfl⟩
        | appendEntriesRequest req => exact hupd req.term
        | requestVoteRequest req => exact hupd req.term
        | requestVoteResponse resp => exact hupd resp.term
        | requestPreVoteRequest req => exact hupd req.term
        | requestPreVoteResponse resp => exact hupd resp.term
      cases msg with
      | appendEntriesRequest req =>
          simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
            ite_false] at ran
          let obs := observeTerm pre (.appendEntriesRequest req)
          let st0 := if req.term = obs.currentTerm /\ (obs.role = .candidate \/ obs.role = .preVoteCandidate)
                     then becomeAwareOfNewTerm obs req.term else obs
          have hst0Contra : st0.role = .none -> st0.currentTerm = post.currentTerm -> False := by
            intro hs0n hs0t
            dsimp only [st0] at hs0n hs0t
            split at hs0n
            · simp [becomeAwareOfNewTerm] at hs0n
            · rename_i hnc
              simp only [hnc, ite_false] at hs0t
              change obs.role ≠ .none \/ (obs.currentTerm = pre.currentTerm /\ obs.role = pre.role) at hobsCases
              rcases hobsCases with hne | ⟨ht, hr⟩
              · exact hne hs0n
              · rcases hadv with hlt | hc
                · omega
                · rw [hr, hc] at hs0n; cases hs0n
          have hobsLe : req.term <= obs.currentTerm := by
            change req.term <= (updateTerm pre req.term).currentTerm
            unfold updateTerm
            by_cases hlt : pre.currentTerm < req.term
            · simp [hlt, becomeAwareOfNewTerm]
            · simp [hlt]; omega
          have hreqLe : req.term <= st0.currentTerm := by
            dsimp only [st0]; split
            · rename_i hi; simp [becomeAwareOfNewTerm, hi.1]
            · exact hobsLe
          rcases handleAEReq_props self src obs req {} post outputs ran with heq | ⟨hge, hpostT, _⟩
          · change post = st0 at heq
            exact False.elim (hst0Contra (heq ▸ hnone) (by rw [heq]))
          · exact ⟨src, req, rfl, (Nat.le_antisymm hreqLe hge).trans hpostT.symm⟩
      | appendEntriesResponse resp =>
          exfalso
          simp only [Model.Node.step, Model.Node.receive, true_and] at ran
          split at ran
          · have heq : post = pre := by simp at ran; exact ran.1.symm
            rw [heq] at hnone hadv
            rcases hadv with hlt | hc
            · omega
            · rw [hnone] at hc; cases hc
          · unfold handleAppendEntriesResponse at ran
            let Q : NodeState -> Prop := fun s' =>
              (s'.commitIndex = pre.commitIndex -> s'.role ≠ .none)
              \/ (s'.currentTerm = pre.currentTerm /\ s'.role = pre.role)
            have hobsQ : Q (observeTerm pre (.appendEntriesResponse resp)) :=
              Or.imp (fun h _ => h) id hobsCases
            have hne : Q post := by
              refine (Direct.Keeps.ite' (P := Q) (fun _ => Direct.Keeps.pure' hobsQ) fun hprimB =>
                Direct.Keeps.ite' (P := Q)
                  (fun _ => Direct.Keeps.ite' (P := Q) (fun _ => ?_) (fun _ => Direct.Keeps.pure' hobsQ))
                  (fun _ => Direct.Keeps.pure' (by simpa [Q] using hobsQ))) {} post outputs ran
              · have hprim : (observeTerm pre (.appendEntriesResponse resp)).role = .primary := by simpa using hprimB
                have hciEq : (observeTerm pre (.appendEntriesResponse resp)).commitIndex = pre.commitIndex :=
                  Concrete.observeTerm_commitIndex pre _
                have hup : { observeTerm pre (.appendEntriesResponse resp) with
                    matchIndex := CCF.Function.update (observeTerm pre (.appendEntriesResponse resp)).matchIndex src
                      (max ((observeTerm pre (.appendEntriesResponse resp)).matchIndex src) resp.lastLogIndex) }.role = .primary := hprim
                refine Direct.Keeps.mono (adv_role_ne _ hup) fun s' hs' => ?_
                exact Or.inl fun hci' => hs' (by simpa [hciEq] using hci')
            rcases hne with h1 | ⟨ht, hr⟩
            · exact h1 hci hnone
            · rcases hadv with hlt | hc
              · omega
              · rw [hr, hc] at hnone; cases hnone
      | requestVoteRequest req =>
          exfalso
          simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
            ite_false, handleRequestVoteRequest] at ran
          have heq : post.role = (observeTerm pre (.requestVoteRequest req)).role
              /\ post.currentTerm = (observeTerm pre (.requestVoteRequest req)).currentTerm :=
            (Direct.Keeps.seq' (P := fun s' => s'.role = (observeTerm pre (.requestVoteRequest req)).role
              /\ s'.currentTerm = (observeTerm pre (.requestVoteRequest req)).currentTerm)
              fun _ => Direct.Keeps.pure' (by split <;> exact ⟨rfl, rfl⟩)) {} post outputs ran
          rcases hobsCases with hne | ⟨ht, hr⟩
          · exact hne (heq.1.symm.trans hnone)
          · rcases hadv with hlt | hc
            · omega
            · rw [heq.1, hr, hc] at hnone; cases hnone
      | requestVoteResponse resp =>
          exfalso
          simp only [Model.Node.step, Model.Node.receive, true_and] at ran
          split at ran
          · have heq : post = pre := by simp at ran; exact ran.1.symm
            rw [heq] at hnone hadv; rcases hadv with hlt | hc
            · omega
            · rw [hnone] at hc; cases hc
          · unfold handleRequestVoteResponse at ran
            let Q : NodeState -> Prop := fun s' =>
              (s'.commitIndex = pre.commitIndex -> s'.role ≠ .none)
              \/ (s'.currentTerm = pre.currentTerm /\ s'.role = pre.role)
            have hobsQ : Q (observeTerm pre (.requestVoteResponse resp)) :=
              Or.imp (fun h _ => h) id hobsCases
            have hne : Q post := by
              refine (Direct.Keeps.ite' (P := Q) (fun hwin => ?_)
                (fun _ => Direct.Keeps.pure' hobsQ)) {} post outputs ran
              have hciEq : (observeTerm pre (.requestVoteResponse resp)).commitIndex = pre.commitIndex :=
                Concrete.observeTerm_commitIndex pre _
              refine Direct.Keeps.mono (el_role_ne _ (by dsimp only; rw [hwin.1]; simp)) fun s' hs' => ?_
              exact Or.inl fun hci' => hs' (by simpa [hciEq] using hci')
            rcases hne with h1 | ⟨ht, hr⟩
            · exact h1 hci hnone
            · rcases hadv with hlt | hc
              · omega
              · rw [hr, hc] at hnone; cases hnone
      | requestPreVoteRequest req =>
          exfalso
          simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
            ite_false, handleRequestPreVoteRequest] at ran
          have heq : post = observeTerm pre (.requestPreVoteRequest req) :=
            (Direct.Keeps.seq' (P := fun s' => s' = observeTerm pre (.requestPreVoteRequest req))
              fun _ => Direct.Keeps.pure' rfl) {} post outputs ran
          rcases hobsCases with hne | ⟨ht, hr⟩
          · exact hne (heq ▸ hnone)
          · rw [heq] at hnone hadv; rcases hadv with hlt | hc
            · omega
            · rw [hr, hc] at hnone; cases hnone
      | requestPreVoteResponse resp =>
          exfalso
          simp only [Model.Node.step, Model.Node.receive, true_and] at ran
          split at ran
          · have heq : post = pre := by simp at ran; exact ran.1.symm
            rw [heq] at hnone hadv; rcases hadv with hlt | hc
            · omega
            · rw [hnone] at hc; cases hc
          · unfold handleRequestPreVoteResponse at ran
            let Q : NodeState -> Prop := fun s' =>
              (s'.commitIndex = pre.commitIndex -> s'.role ≠ .none)
              \/ (s'.currentTerm = pre.currentTerm /\ s'.role = pre.role)
            have hobsQ : Q (observeTerm pre (.requestPreVoteResponse resp)) :=
              Or.imp (fun h _ => h) id hobsCases
            have hne : Q post := by
              refine (Direct.Keeps.ite' (P := Q) (fun hwin => Direct.Keeps.ite' (P := Q)
                (fun _ => Direct.Keeps.mono (bc_role_ne _) fun s' hs' =>
                  Or.inl fun hci' => hs' (by dsimp only; rw [Concrete.observeTerm_commitIndex]; exact hci'))
                (fun _ => Direct.Keeps.pure' (Or.inl fun _ => by dsimp only; rw [hwin.1]; simp)))
                (fun _ => Direct.Keeps.pure' hobsQ)) {} post outputs ran
            rcases hne with h1 | ⟨ht, hr⟩
            · exact h1 hci hnone
            · rcases hadv with hlt | hc
              · omega
              · rw [hr, hc] at hnone; cases hnone
      | proposeRequestVoteRequest term =>
          exfalso
          simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
            ite_false, handleProposeRequestVoteRequest] at ran
          let Q : NodeState -> Prop := fun s' =>
            (s'.commitIndex = pre.commitIndex -> s'.role ≠ .none)
            \/ (s'.currentTerm = pre.currentTerm /\ s'.role = pre.role)
          have hobsQ : Q (observeTerm pre (.proposeRequestVoteRequest term)) :=
            Or.imp (fun h _ => h) id hobsCases
          have hne : Q post := by
            refine (Direct.Keeps.ite' (P := Q)
              (fun _ => Direct.Keeps.mono (bc_role_ne _) fun s' hs' =>
                Or.inl fun hci' => hs' (by rw [Concrete.observeTerm_commitIndex]; exact hci'))
              (fun _ => Direct.Keeps.pure' hobsQ)) {} post outputs ran
          rcases hne with h1 | ⟨ht, hr⟩
          · exact h1 hci hnone
          · rcases hadv with hlt | hc
            · omega
            · rw [hr, hc] at hnone; cases hnone

/-- At the earliest `ElectStep` for `(w, t)` (`3 <= t`), the underlying `LocalTransition`
is `w` winning an election (`Safety.Wins`). -/
private theorem electStep_earliest_wins [Config.InitialConfiguration]
    {nodes : List NodeID} {aE bE : Model.State} {rE : Safety.History}
    (execE : Safety.Exec nodes (aE :: bE :: rE)) {w : NodeID} {t : Nat}
    {logE : List Entry} {commE : Nat} (helect : Safety.ElectStep aE bE rE w t logE commE)
    (hnotPrev : Not (Safety.Led (bE :: rE) w t))
    : exists (tr : Safety.LocalTransition bE aE),
        tr.actor = w
        /\ (w, tr.pre) ∈ bE.nodes
        /\ (w, tr.post) ∈ aE.nodes
        /\ tr.pre.log = logE
        /\ tr.pre.commitIndex = commE
        /\ Safety.Wins w tr.pre tr.event tr.post := by
  have goodE := Safety.good_of_exec execE
  have invB := goodE _ (List.suffix_cons _ _) (List.cons_ne_nil _ _)
  have invA := goodE _ (List.suffix_refl _) (List.cons_ne_nil _ _)
  have ⟨cand, lSt, hcMem, hlMem, hcLog, hcCi, _, htermCase, hlTerm, hlRole, _, _, _, _, _⟩ := helect
  cases execE with
  | @step _ _ _ _ priorE steppedE =>
      obtain ⟨tr⟩ := Safety.LocalTransition.ofStep steppedE
      have hactorEq : tr.actor = w := by
        by_cases heq : tr.actor = w
        · exact heq
        · exfalso
          have hlInB : (w, lSt) ∈ bE.nodes := by
            rw [tr.nodesEq] at hlMem
            rcases mem_replaceNode hlMem with ⟨rfl, _⟩ | ⟨_, old⟩
            · exact absurd rfl heq
            · exact old
          have heqS := mem_nodes_unique (priorE.keys List.mem_cons_self) hcMem hlInB
          subst heqS
          rcases htermCase with hlt | ⟨_, hcr⟩
          · omega
          · rcases hlRole with hp | hn
            · rw [hp] at hcr; cases hcr
            · rw [hn] at hcr; cases hcr
      subst hactorEq
      have hpreEq : tr.pre = cand :=
        mem_nodes_unique (priorE.keys List.mem_cons_self) (mem_of_nodeState tr.found) hcMem
      have hpostEq : tr.post = lSt :=
        mem_nodes_unique ((Safety.Exec.step priorE steppedE).keys List.mem_cons_self)
          (by rw [tr.nodesEq]; exact mem_replaceNode_self (mem_of_nodeState tr.found)) hlMem
      obtain ⟨_, _, _, _, hleaderS, _, hkind, _⟩ := Safety.LocalTransition.summary tr
      refine ⟨
        tr,
        rfl,
        mem_of_nodeState tr.found,
        by rw [tr.nodesEq]; exact mem_replaceNode_self (mem_of_nodeState tr.found),
        hpreEq ▸ hcLog,
        hpreEq ▸ hcCi,
        ?_
      ⟩
      cases hkind with
      | elect hw => exact hw
      | same _ hci =>
          rcases hlRole with hp | hnone
          · rcases hleaderS (hpostEq ▸ hp) with ⟨hpreP, hte⟩ | hw
            · exfalso
              have hte' : tr.pre.currentTerm = t := hte.symm.trans (hpostEq ▸ hlTerm)
              exact hnotPrev (hte' ▸ invB.leader_led tr.actor tr.pre (mem_of_nodeState tr.found) hpreP)
            · exact hw
          · exfalso
            have hadvPre : tr.pre.currentTerm < tr.post.currentTerm \/ tr.pre.role = .candidate := by
              rw [hpreEq, hpostEq, hlTerm]
              rcases htermCase with hlt | ⟨_, hcr⟩
              · exact Or.inl hlt
              · exact Or.inr hcr
            obtain ⟨src, req, hrecv, hreqT⟩ := step_role_none_same_ci tr.ran (hpostEq ▸ hnone) hci hadvPre
            rcases tr.source with ⟨_, hev, _⟩ | ⟨env, hqueued, _, hev, _⟩
            · rw [hrecv] at hev; cases hev
            · rw [hrecv] at hev
              obtain ⟨rfl, hpay⟩ := Event.receive.inj hev
              have hmok := invB.messages env hqueued
              unfold Safety.MessageOK at hmok
              rw [← hpay] at hmok
              obtain ⟨earlier, hsuf, sender, ⟨_, _, _, hledS⟩, _⟩ := hmok
              have hreqTermEq : req.term = t := hreqT.trans (hpostEq ▸ hlTerm)
              have hledB : Safety.Led (bE :: rE) env.source t := hreqTermEq ▸ hledS.mono hsuf
              have heqW := invA.election_safety env.source tr.actor t
                (hledB.mono (List.suffix_cons _ _))
                (Or.inr ⟨logE, commE, aE, bE, rE, List.suffix_refl _, helect⟩)
              exact hnotPrev (heqW ▸ hledB)
      | append _ _ hleader _ hadv =>
          exfalso
          have hte : tr.post.currentTerm = tr.pre.currentTerm := by
            rcases hadv with heq | ⟨_, ht, _⟩
            · rw [heq]
            · simp [ht]
          have hpreT : tr.pre.currentTerm = t := hte.symm.trans (hpostEq ▸ hlTerm)
          exact hnotPrev
            (hpreT ▸ invB.leader_led tr.actor tr.pre (mem_of_nodeState tr.found) hleader)
      | ack _ _ _ hleader _ _ hadv =>
          exfalso
          have hte : tr.post.currentTerm = tr.pre.currentTerm := by
            rcases hadv with heq | ⟨_, ht, _⟩
            · rw [heq]
            · simp [ht]
          have hpreT : tr.pre.currentTerm = t := hte.symm.trans (hpostEq ▸ hlTerm)
          exact hnotPrev
            (hpreT ▸ invB.leader_led tr.actor tr.pre (mem_of_nodeState tr.found) hleader)
      | accept source req hrecv hacc =>
          exfalso
          rcases tr.source with ⟨_, hev, _⟩ | ⟨env, hqueued, _, hev, _⟩
          · rw [hrecv] at hev; cases hev
          · rw [hrecv] at hev
            obtain ⟨rfl, hpay⟩ := Event.receive.inj hev
            have hmok := invB.messages env hqueued
            unfold Safety.MessageOK at hmok
            rw [← hpay] at hmok
            obtain ⟨earlier, hsuf, sender, ⟨_, _, _, hledS⟩, _⟩ := hmok
            have hreqT : req.term = t := hacc.1.trans (hpostEq ▸ hlTerm)
            have hledB : Safety.Led (bE :: rE) env.source t := hreqT ▸ hledS.mono hsuf
            have heqW := invA.election_safety env.source tr.actor t
              (hledB.mono (List.suffix_cons _ _))
              (Or.inr ⟨logE, commE, aE, bE, rE, List.suffix_refl _, helect⟩)
            exact hnotPrev (heqW ▸ hledB)
      | install _ _ _ _ _ _ _ _ hroleF =>
          exfalso
          rw [hpostEq] at hroleF
          rcases hlRole with hp | hn
          · rw [hp] at hroleF; cases hroleF
          · rw [hn] at hroleF; cases hroleF

private theorem exists_max_in_list {α : Type} (P : α -> Prop) (score : α -> Nat)
    {xs : List α} (hne : exists x, x ∈ xs /\ P x)
    : exists best,
        best ∈ xs /\ P best /\ forall x, x ∈ xs -> P x -> score x <= score best := by
  induction xs with
  | nil => obtain ⟨_, hm, _⟩ := hne; cases hm
  | cons hd tl ih =>
      by_cases htl : exists x, x ∈ tl /\ P x
      · obtain ⟨b, hbMem, hbP, hbMax⟩ := ih htl
        by_cases hhd : P hd
        · by_cases hcmp : score b <= score hd
          · refine ⟨hd, List.mem_cons_self, hhd, fun x hx hPx => ?_⟩
            rcases List.mem_cons.mp hx with rfl | hxT
            · exact Nat.le_refl _
            · exact Nat.le_trans (hbMax x hxT hPx) hcmp
          · refine ⟨b, List.mem_cons_of_mem _ hbMem, hbP, fun x hx hPx => ?_⟩
            rcases List.mem_cons.mp hx with rfl | hxT
            · omega
            · exact hbMax x hxT hPx
        · refine ⟨b, List.mem_cons_of_mem _ hbMem, hbP, fun x hx hPx => ?_⟩
          rcases List.mem_cons.mp hx with rfl | hxT
          · exact absurd hPx hhd
          · exact hbMax x hxT hPx
      · obtain ⟨x, hx, hPx⟩ := hne
        rcases List.mem_cons.mp hx with rfl | hxT
        · refine ⟨x, List.mem_cons_self, hPx, fun y hy hPy => ?_⟩
          rcases List.mem_cons.mp hy with rfl | hyT
          · exact Nat.le_refl _
          · exact absurd ⟨y, hyT, hPy⟩ htl
        · exact absurd ⟨x, hxT, hPx⟩ htl

/-- In every reachable bootstrapped state whose logged configurations only name nodes
in `state.nodes`, there exists a `ViableLeader`. -/
public theorem viable_leader_of_bootstrapped {config : Finset NodeID}
    {nodes : List NodeID} {state : Model.State}
    (reach : (Model.transitionSystem config nodes).Reachable state)
    (boot : Properties.Bootstrapped state) (allIn : Properties.AllConfigsInNodes state)
    : ViableLeader state := by
  let _ : Config.InitialConfiguration := ⟨config⟩
  obtain ⟨rest, exec⟩ := Safety.exec_of_reachable reach
  have good := Safety.good_of_exec exec
  have inv : Safety.Inv (state :: rest) := good _ (List.suffix_refl _) (List.cons_ne_nil _ _)
  have monos := good.everywhere Safety.Inv.canon_mono
  have bounds := nodeBounds_of_exec exec
  have campHas := campaignLogHasSelf_of_exec exec
  -- Longest committed prefix from `Bootstrapped`
  obtain ⟨bNode, bState, hbMem, hbPos⟩ := boot
  obtain ⟨_, hbBack⟩ := (inv.commit_backed bNode bState hbMem).1
  rcases hbBack with h0 | ⟨t0, part0, hcomm0, _, hbWithin⟩
  · omega
  obtain ⟨tComm, part, hpartComm, hpartLonger, hpartLongest⟩ :=
    Deadlock.Witness.longest_committed inv monos hcomm0
  obtain ⟨c1, r1, l1, ls1, base1, idx1, hsuf1, hstep1, hpartEq, _⟩ := hpartComm.shape
  obtain ⟨hcanon1, hbaseLe1, _, hidxLe1, hsig1, hterm1, voters1, hquorum1, hacks1⟩ := hstep1
  have hpartLen : part.length = idx1 := by rw [hpartEq, List.length_take, Nat.min_eq_left hidxLe1]
  have hpartSig : isSignatureAt part idx1 = true := hpartEq ▸ Ledger.isSignatureAt_take_of_le (Nat.le_refl _) hsig1
  have hpartPos : 0 < idx1 := Safety.signature_pos hsig1
  have hpartLogOk : Deadlock.Logs.LogOK part :=
    hpartEq ▸ (Deadlock.Logs.leader_logs_of_exec exec _ hsuf1 (List.cons_ne_nil _ _) l1 ls1 tComm hcanon1).take idx1
  -- Maximum led term `tMax` and its unique leader `w`
  obtain ⟨tMax, w, htMax2, hwLed, hmaxLed⟩ := exists_max_led exec
  -- Every canonical log of `tMax` is a prefix of `stW.log` (and `w` is in `state.nodes`).
  have hwStateAndMax : exists stW, (w, stW) ∈ state.nodes
      /\ tMax <= stW.currentTerm
      /\ (forall log, Safety.Canon (state :: rest) tMax log -> log <+: stW.log) := by
    rcases hwLed with ⟨rfl, rfl⟩ | ⟨logE, commE, aE, bE, rE, hsufE, helect⟩
    · -- `tMax = 2`: `hcanon1` has `tComm = 2` and `l1 = INITIAL_PRIMARY`!
      have htCommLe : tComm <= 2 := hmaxLed l1 tComm (hcanon1.2.2.2.mono hsuf1)
      have htCommGe : 2 <= tComm := hpartComm.signature.2.2
      have htCommEq : tComm = 2 := by omega
      subst htCommEq
      have hl1Eq : l1 = Config.INITIAL_PRIMARY :=
        inv.election_safety l1 Config.INITIAL_PRIMARY 2 (hcanon1.2.2.2.mono hsuf1) (Or.inl ⟨rfl, rfl⟩)
      subst hl1Eq
      have hkey : Config.INITIAL_PRIMARY ∈ state.nodes.map Prod.fst := by
        rw [Deadlock.Witness.exec_keys exec List.mem_cons_self,
            ← Deadlock.Witness.exec_keys exec (mem_of_suffix hsuf1 List.mem_cons_self)]
        exact List.mem_map.mpr ⟨(Config.INITIAL_PRIMARY, ls1), hcanon1.1, rfl⟩
      obtain ⟨stW, hwMem⟩ := mem_nodes_of_mem_keys hkey
      have htW : 2 <= stW.currentTerm := by
        have := inv.term_mono Config.INITIAL_PRIMARY stW ls1 hwMem (hcanon1.1.seen.mono hsuf1)
        rw [hcanon1.2.1] at this; exact this
      refine ⟨stW, hwMem, htW, fun log hcan => ?_⟩
      obtain ⟨earlier, hsuf, l, ls, ⟨hnow, hterm, _, hled⟩, rfl⟩ := hcan
      have hlEq : l = Config.INITIAL_PRIMARY :=
        inv.election_safety l Config.INITIAL_PRIMARY 2 (hled.mono hsuf) (Or.inl ⟨rfl, rfl⟩)
      subst hlEq
      cases earlier with
      | nil => cases hnow
      | cons eState eRest =>
          exact (leader_mono_at_max_led exec htMax2 hmaxLed hsuf hsuf (List.suffix_refl _)
            hnow hwMem (by omega) hled).1
    · have ⟨_, lState, _, hlMem, _, _, _, _, hlTerm, _, _, _, _⟩ := helect
      have hkey : w ∈ state.nodes.map Prod.fst := by
        rw [Deadlock.Witness.exec_keys exec List.mem_cons_self,
            ← Deadlock.Witness.exec_keys exec (mem_of_suffix hsufE List.mem_cons_self)]
        exact List.mem_map.mpr ⟨(w, lState), hlMem, rfl⟩
      obtain ⟨stW, hwMem⟩ := mem_nodes_of_mem_keys hkey
      have htW : tMax <= stW.currentTerm := by
        have := inv.term_mono w stW lState hwMem (⟨aE, mem_of_suffix hsufE List.mem_cons_self, hlMem⟩)
        rw [hlTerm] at this; exact this
      refine ⟨stW, hwMem, htW, fun log hcan => ?_⟩
      obtain ⟨earlier, hsuf, l, ls, ⟨hnow, hterm, _, hled⟩, rfl⟩ := hcan
      have hlEq : l = w := inv.election_safety l w tMax (hled.mono hsuf) (Or.inr ⟨_, _, _, _, _, hsufE, helect⟩)
      subst hlEq
      cases earlier with
      | nil => cases hnow
      | cons eState eRest =>
          exact (leader_mono_at_max_led exec htMax2 hmaxLed hsuf hsuf (List.suffix_refl _)
                  hnow hwMem (by omega) hled).1
  obtain ⟨stW, hwMem, htW, hwMax⟩ := hwStateAndMax
  have hwFrontier : CommitFrontier stW :=
    Safety.Seen.frontier exec ⟨state, List.mem_cons_self, hwMem⟩
  have hwSorted := inv.sorted w stW hwMem
  have hwLoc := Direct.NodeInvariant.reachable Deadlock.Local.loc_invariant reach w stW hwMem
  -- Every node's `maxCommittableTerm` is `<= tMax`, and if `= tMax` then its signed prefix is `<+: stW.log`.
  have htermLeMax : forall (v : NodeID) (stV : NodeState), (v, stV) ∈ state.nodes ->
      maxCommittableTerm stV.log <= tMax
      /\ (maxCommittableTerm stV.log = tMax -> stV.log.take (maxCommittableIndex stV.log) <+: stW.log) := by
    intro v stV hvMem
    rcases Nat.eq_zero_or_pos (maxCommittableIndex stV.log) with h0 | hpos
    · refine ⟨by simp [maxCommittableTerm, h0, termAt, entryAt?], fun heq => by
        simp [maxCommittableTerm, h0, termAt, entryAt?] at heq; omega⟩
    · have hbound := Ledger.maxCommittableIndexBounded stV.log
      obtain ⟨canonLog, hcan, hlenC, htakeC⟩ :=
        inv.anchor v stV (maxCommittableIndex stV.log) hvMem hpos hbound
      obtain ⟨earlier, hsuf, l, ls, ⟨hnow, hterm, hprim, hled⟩, hlogEq⟩ := hcan
      refine ⟨hmaxLed l _ (hled.mono hsuf), fun heq => ?_⟩
      rw [htakeC]
      have hcanMax : Safety.Canon (state :: rest) tMax canonLog :=
        ⟨earlier, hsuf, l, ls, ⟨hnow, hterm.trans heq, hprim, heq ▸ hled⟩, hlogEq⟩
      exact (List.take_prefix _ _).trans (hwMax canonLog hcanMax)
  -- Split on whether `w` signed in term `tMax`!
  by_cases hwSigned : maxCommittableTerm stW.log = tMax
  · -- === CASE 2: `w` signed in term `tMax` ===
    -- Then `stW` has the GLOBAL maximum `(maxCommittableTerm, maxCommittableIndex)` across all nodes!
    have hwGlobalMax : forall (v : NodeID) (stV : NodeState), (v, stV) ∈ state.nodes ->
        voteLogUpToDate stV (makeRequestVoteRequest stW) := by
      intro v stV hvMem
      apply txid_le_of_voteLogUpToDate hwFrontier
      have ⟨hle, hpre⟩ := htermLeMax v stV hvMem
      rcases Nat.lt_or_eq_of_le hle with hlt | heq
      · exact Or.inl (hwSigned ▸ hlt)
      · refine Or.inr ⟨heq.trans hwSigned.symm, ?_⟩
        have hsub := hpre heq
        rcases Nat.eq_zero_or_pos (maxCommittableIndex stV.log) with h0 | hpos
        · rw [h0]; exact Nat.zero_le _
        · have hsigV := Ledger.maxCommittableIndexPositiveIsSignature hpos
          have hsigTake := Ledger.isSignatureAt_take_of_le (Nat.le_refl _) hsigV
          exact Ledger.signatureIndex_le_maxCommittableIndex (Ledger.isSignatureAt_of_prefix hsub hsigTake)
    -- Subcase 2a: `w ∉ retiredCommittedNodes stW.committedLog` -> `w` itself is a `ViableLeader`!
    by_cases hwConf : w ∉ retiredCommittedNodes stW.committedLog
    · have ⟨hwLatchNone, hwNotRet⟩ := not_retired_of_not_confirmed hwLoc hwConf
      have hwIdxPos : 0 < maxCommittableIndex stW.log := by
        by_cases h0 : maxCommittableIndex stW.log = 0
        · simp [maxCommittableTerm, h0, termAt, entryAt?] at hwSigned
          have := htMax2; omega
        · omega
      -- `w` has `signedActiveConfigurations ≠ []` (rooted at GENESIS at index 1 <= maxCommittableIndex stW.log)
      have hwSignedNe : stW.signedActiveConfigurations ≠ [] := by
        have hroot := inv.rooted w stW hwMem
        have hwLogNe : stW.log ≠ [] := by
          intro hemp; rw [hemp] at hwIdxPos; simp [maxCommittableIndex] at hwIdxPos
        have htake1 : stW.log.take 1 = [Config.GENESIS] := by
          rcases hroot with hemp | h1
          · exact absurd hemp hwLogNe
          · exact h1
        have hhistNe : configurationHistory stW.log ≠ [] :=
          Safety.configurationHistory_ne_nil htake1 Config.GENESIS_configured
        let hcommFilt := (configurationHistory stW.log).filter fun c => decide (c.index <= stW.commitIndex)
        by_cases hcommEmpty : hcommFilt = []
        · -- `activeConfigurations = configurationHistory stW.log`, and `GENESIS` at index 1 is `<= maxCommittableIndex stW.log`!
          have hgenMem : ({ index := 1, nodes := config } : Configuration) ∈ configurationHistory stW.log := by
            refine Deadlock.Configs.mem_configurationHistory.mpr ⟨0, ?_, rfl, ?_⟩
            · exact List.length_pos_iff.mpr hwLogNe
            · have : stW.log[0]'(List.length_pos_iff.mpr hwLogNe) = Config.GENESIS := by
                have hget : (stW.log.take 1)[0]'(by rw [htake1]; simp) = Config.GENESIS := by simp [htake1]
                simpa using hget
              rw [this]; rfl
          have hactEq : stW.activeConfigurations = configurationHistory stW.log := by
            unfold NodeState.activeConfigurations activeConfigurations
            change (configurationHistory stW.log).drop (hcommFilt.length - 1) = _
            rw [hcommEmpty]; simp
          refine List.ne_nil_of_mem (List.mem_filter.mpr ⟨hactEq ▸ hgenMem, by simp; omega⟩)
        · -- The last committed config is in `activeConfigurations` and has `index <= commitIndex <= maxCommittableIndex`!
          have hcommHistNe : configurationHistory stW.committedLog ≠ [] := by
            obtain ⟨c, hcM⟩ := List.exists_mem_of_ne_nil _ hcommEmpty
            have ⟨hcH, hcLe⟩ := List.mem_filter.mp hcM
            exact List.ne_nil_of_mem (Deadlock.Configs.history_to_prefix (List.take_prefix _ _) hcH
              (by rw [List.length_take]; exact Nat.le_min.mpr ⟨of_decide_eq_true hcLe, (Deadlock.Configs.index_bounds hcH).2⟩))
          let lc := (configurationHistory stW.committedLog).getLast hcommHistNe
          have hlcAct : lc ∈ stW.activeConfigurations :=
            Deadlock.Witness.active_of_latest (List.take_prefix _ _) hcommHistNe
              (by rw [List.length_take, Nat.min_eq_left hwFrontier.1]; exact Nat.le_refl _)
          have hlcLe : lc.index <= maxCommittableIndex stW.log :=
            Nat.le_trans
              (Nat.le_trans (Deadlock.Configs.index_bounds (List.getLast_mem hcommHistNe)).2 (List.length_take_le _ _))
              (commitIndex_le_maxCommittable hwFrontier)
          exact List.ne_nil_of_mem (List.mem_filter.mpr ⟨hlcAct, by simpa using hlcLe⟩)
      -- `w` appeared in a config `<= max 1 (maxCommittableIndex stW.log)` (from `CampaignLogHasSelf` when `w` led `tMax`)!
      have hwHasSelf : exists c, c ∈ configurationHistory stW.log
          /\ c.index <= maxCommittableIndex stW.log /\ w ∈ c.nodes := by
        rcases hwLed with ⟨rfl, rfl⟩ | ⟨_, _, aE, bE, rE, hsufE, helect⟩
        · have hroot := inv.rooted Config.INITIAL_PRIMARY stW hwMem
          have hwLogNe : stW.log ≠ [] := by
            intro hemp; rw [hemp] at hwIdxPos; simp [maxCommittableIndex] at hwIdxPos
          have htake1 : stW.log.take 1 = [Config.GENESIS] := hroot.resolve_left hwLogNe
          have hgenMem : ({ index := 1, nodes := config } : Configuration) ∈ configurationHistory stW.log := by
            refine Deadlock.Configs.mem_configurationHistory.mpr ⟨0, List.length_pos_iff.mpr hwLogNe, rfl, ?_⟩
            have hget : (stW.log.take 1)[0]'(by rw [htake1]; simp) = Config.GENESIS := by simp [htake1]
            have : stW.log[0]'(List.length_pos_iff.mpr hwLogNe) = Config.GENESIS := by simpa using hget
            rw [this]; rfl
          have hcfgNe : config.Nonempty :=
            (bounds state Config.INITIAL_PRIMARY stW List.mem_cons_self hwMem).2 _ hgenMem
          have hmin : config.min? = some Config.INITIAL_PRIMARY := by
            unfold Config.INITIAL_PRIMARY Finset.min?
            cases hs : config.val with
            | nil =>
                obtain ⟨x, hx⟩ := hcfgNe
                change x ∈ config.val at hx; rw [hs] at hx; cases hx
            | cons hd tl => simp
          exact ⟨{ index := 1, nodes := config }, hgenMem, hwIdxPos, mem_of_min?_eq_some hmin⟩
        · have ⟨cand, lSt, hcMem, hlMem, hcLog, _, _, _, hlTerm, hrole, _, _, _⟩ := helect
          have hlPrim : lSt.role = .primary := by
            rcases hrole with hp | hnone
            · exact hp
            · exfalso
              have hlocL := Direct.NodeInvariant.reachable Deadlock.Local.loc_invariant
                (exec.suffix hsufE (List.cons_ne_nil _ _)).reachable w lSt hlMem
              rcases hlocL.2 hnone with hsome | hlt2
              · have hmono := leader_mono_at_max_led exec htMax2 hmaxLed hsufE hsufE (List.suffix_refl _)
                  hlMem hwMem (by omega) (Or.inr ⟨_, _, aE, bE, rE, List.suffix_refl _, helect⟩)
                have hcommSub : lSt.committedLog <+: stW.committedLog := by
                  unfold NodeState.committedLog
                  have h2 : lSt.log.take lSt.commitIndex = stW.log.take lSt.commitIndex :=
                    (Safety.take_eq_of_prefix hmono.1 (Safety.Seen.commit_le (exec.suffix hsufE (List.cons_ne_nil _ _))
                      (Safety.Now.seen hlMem))).symm
                  rw [h2]; exact Safety.take_prefix_take stW.log hmono.2.1
                exact hwConf (retiredCommittedNodes_mono hcommSub (hlocL.1 hsome))
              · omega
          obtain ⟨⟨c, hcHist, hcLe, hcSelf⟩, _⟩ :=
            campHas aE w lSt (mem_of_suffix hsufE List.mem_cons_self) hlMem (Or.inr (Or.inr hlPrim))
          have hmono := leader_mono_at_max_led exec htMax2 hmaxLed hsufE hsufE (List.suffix_refl _)
            hlMem hwMem (by omega) (Or.inr ⟨_, _, aE, bE, rE, List.suffix_refl _, helect⟩)
          have hmLe := maxCommittableIndex_prefix hmono.1
          exact ⟨c, Deadlock.Configs.history_of_prefix hmono.1 hcHist, by grind, hcSelf⟩
      have hwRoleNe : stW.role ≠ .none := by
        intro hnone
        rcases hwLoc.2 hnone with hsome | hlt2
        · simp [hwLatchNone] at hsome
        · omega
      have hwInCfg : w ∈ stW.signedActiveMembers \/ w ∈ stW.retirementCompletedNodes :=
        signedActive_or_retComp_of_history hwFrontier hwConf hwHasSelf
      have hwActs : stW.role = .primary \/ canStartElection stW w := by
        by_cases hp : stW.role = .primary
        · exact Or.inl hp
        · right; exact ⟨by cases hr : stW.role <;> simp_all, hwInCfg, hwNotRet⟩
      refine ⟨w, stW, stW.signedActiveMembers, hwMem, hwNotRet, hwInCfg, hwActs, ?_, Finset.Subset.refl _, ?_⟩
      · exact hasQuorum_all_members hwSignedNe fun c hc =>
          (bounds state w stW List.mem_cons_self hwMem).2 c
            ((Safety.activeConfigurations_sublist _ _).mem (List.mem_filter.mp hc).1)
      · intro v hv
        obtain ⟨c, hcSigned, hvC⟩ := mem_configurationMembers_iff.mp hv
        have hcHist := (Safety.activeConfigurations_sublist _ _).mem (List.mem_filter.mp hcSigned).1
        obtain ⟨stV, hvMem⟩ := mem_nodes_of_mem_keys (allIn w stW hwMem c hcHist v hvC)
        exact ⟨stV, hvMem, hwGlobalMax v stV hvMem⟩
    · -- === SUBCASE 2b: `w ∈ retiredCommittedNodes stW.committedLog` ===
      have hwConfIn : w ∈ retiredCommittedNodes stW.committedLog := Decidable.of_not_not hwConf
      have hwCommInPart : stW.committedLog <+: part := by
        obtain ⟨_, hbw⟩ := (inv.commit_backed w stW hwMem).1
        rcases hbw with h0 | ⟨_, other, otherComm, _, hwithin⟩
        · simp [NodeState.committedLog, h0]
        · exact hwithin.trans (hpartLongest _ _ otherComm)
      have htCommEq : tComm = tMax := by
        have htLe : tComm <= tMax := hmaxLed l1 tComm (hcanon1.2.2.2.mono hsuf1)
        rcases Nat.eq_or_lt_of_le htMax2 with h2 | ht3
        · have := hpartComm.signature.2.2; omega
        · obtain ⟨aE, bE, rE, logE, commE, hsufE, helect, hnotPrev⟩ :=
            earliest_electStep exec ht3 hwLed
          have execE := exec.suffix hsufE (List.cons_ne_nil _ _)
          obtain ⟨trE, hactE, hpreMem, hpostMem, hpreLog, hpreCi, hwinsE⟩ :=
            electStep_earliest_wins execE helect hnotPrev
          have ⟨c', hcamp', _, hadvE⟩ := hwinsE
          have hpostTerm : trE.post.currentTerm = tMax := by
            have ⟨_, lSt, _, hlMem, _, _, _, _, hlTerm, _⟩ := helect
            have heq := mem_nodes_unique (execE.keys List.mem_cons_self) hpostMem hlMem
            exact heq ▸ hlTerm
          have hcandNotConf : w ∉ retiredCommittedNodes trE.pre.committedLog := by
            have execB := exec.suffix ((List.suffix_cons _ _).trans hsufE) (List.cons_ne_nil _ _)
            have hlogOkC := logOK_of_exec execB (List.suffix_refl _) hpreMem
            have hretOkC := (retireStateOK_of_exec execB).1 bE w trE.pre List.mem_cons_self hpreMem
            by_cases hcp : trE.pre.role = .preVoteCandidate \/ trE.pre.role = .candidate \/ trE.pre.role = .primary
            · exact (campHas bE w trE.pre (mem_of_suffix hsufE (List.mem_cons_of_mem _ List.mem_cons_self))
                hpreMem hcp).2
            · -- `trE.pre.role` is `.follower` (or `.none`, impossible for `Engaged`) and `trE.pre` started a fresh term `c'.currentTerm = trE.pre.currentTerm + 1`!
              -- Only `startElection` or `handleProposeRequestVoteRequest` can transition a non-preVote/non-candidate/non-primary node to a higher-term election win, and BOTH check `canStartElection trE.pre w`!
              have htermLt : trE.pre.currentTerm < trE.post.currentTerm := by
                have htw : trE.post.currentTerm = c'.currentTerm := by
                  rcases hadvE with heqA | ⟨_, ht, _⟩
                  · rw [heqA]; rfl
                  · exact ht
                rcases hcamp'.2.2.2 with ⟨_, hsucc, _, _⟩ | ⟨hcandR, _, _, _⟩
                · omega
                · exact absurd (Or.inr (Or.inl hcandR)) hcp
              have hnotFoll : trE.post.role ≠ .follower := by
                have ⟨_, lSt, _, hlMem, _, _, _, _, _, hroleE, _⟩ := helect
                have heqL := mem_nodes_unique (execE.keys List.mem_cons_self) hpostMem hlMem
                rw [heqL]
                rcases hroleE with hp | hn
                · simp [hp]
                · simp [hn]
              have ranE := trE.ran
              rw [hactE] at ranE
              cases hev : trE.event with
              | internal inp =>
                  rw [hev] at ranE
                  cases inp with
                  | append _ =>
                      exfalso; simp only [Model.Node.step, Model.Node.act, appendBatch] at ranE
                      have hp : trE.pre.role = .primary := keeps_guardBind (fun hg => fun _ _ _ _ => hg.1) {} trE.post trE.outputs ranE
                      exact hcp (Or.inr (Or.inr hp))
                  | sendEntries d e =>
                      exfalso
                      have hp : trE.pre.role = .primary := by
                        unfold Model.Node.step Model.Node.act Model.Node.sendEntries at ranE; dsimp only at ranE
                        exact keeps_guardBind (fun hg => fun _ _ _ _ => hg.1) {} trE.post trE.outputs ranE
                      exact hcp (Or.inr (Or.inr hp))
                  | timeout k =>
                      cases k with
                      | election =>
                          unfold Model.Node.step Model.Node.act startElection at ranE
                          by_cases hcan : canStartElection trE.pre w
                          · exact not_retConf_of_canStartElection hlogOkC hretOkC hcan
                          · simp [guard, hcan] at ranE
                      | checkQuorum =>
                          exfalso
                          have hcq : Keeps (fun s' => s'.role = .follower) (Model.Node.checkQuorum trE.pre w) := by
                            unfold Model.Node.checkQuorum; exact keeps_guardBind fun _ => Direct.Keeps.pure' rfl
                          exact hnotFoll (hcq {} trE.post trE.outputs ranE)
                  | nominateSuccessor =>
                      exfalso; unfold Model.Node.step Model.Node.act nominateSuccessor at ranE; dsimp only at ranE
                      have hp : trE.pre.role = .primary := keeps_guardBind (fun hg => fun _ _ _ _ => hg) {} trE.post trE.outputs ranE
                      exact hcp (Or.inr (Or.inr hp))
                  | initAsBackup entries =>
                      exfalso
                      have hi : Keeps (fun s' => s'.role = .follower) (Model.Node.initAsBackup trE.pre entries) := by
                        unfold Model.Node.initAsBackup; exact keeps_guardBind fun _ => Direct.Keeps.pure' rfl
                      exact hnotFoll (hi {} trE.post trE.outputs ranE)
              | receive src msg =>
                  rw [hev] at ranE
                  cases msg with
                  | proposeRequestVoteRequest term =>
                      simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                        ite_false, handleProposeRequestVoteRequest, observeTerm] at ranE
                      by_cases hcan : canStartElection trE.pre w
                      · exact not_retConf_of_canStartElection hlogOkC hretOkC hcan
                      · exfalso
                        have heqR : trE.post = trE.pre := by
                          simp [hcan] at ranE; exact ranE.1.symm
                        rw [heqR] at htermLt; omega
                  | appendEntriesRequest req =>
                      exfalso
                      rcases trE.source with ⟨_, h1, _⟩ | ⟨env, hq, _, h1, _⟩
                      · rw [hev] at h1; cases h1
                      · rw [hev] at h1
                        obtain ⟨rfl, hpay⟩ := Event.receive.inj h1
                        have hmok := (Safety.good_of_exec execE _ (List.suffix_cons _ _) (List.cons_ne_nil _ _)).messages env hq
                        unfold Safety.MessageOK at hmok; rw [← hpay] at hmok
                        obtain ⟨earlier, hsufM, _, ⟨_, _, _, hledS⟩, _⟩ := hmok
                        have hreqT : req.term = trE.post.currentTerm := by
                          simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                            ite_false] at ranE
                          let obs := observeTerm trE.pre (.appendEntriesRequest req)
                          have hobsT : obs.currentTerm = max trE.pre.currentTerm req.term := by
                            change (updateTerm trE.pre req.term).currentTerm = _
                            unfold updateTerm; by_cases hlt : trE.pre.currentTerm < req.term
                            · simp [hlt, becomeAwareOfNewTerm]; omega
                            · simp [hlt]; omega
                          have hst0T : (if req.term = obs.currentTerm /\ (obs.role = .candidate \/ obs.role = .preVoteCandidate)
                              then becomeAwareOfNewTerm obs req.term else obs).currentTerm = max trE.pre.currentTerm req.term := by
                            split
                            · rename_i hi; simp [becomeAwareOfNewTerm]; exact hi.1.trans hobsT
                            · exact hobsT
                          have hpostEqM : trE.post.currentTerm = max trE.pre.currentTerm req.term := by
                            rcases handleAEReq_props w env.source obs req {} trE.post trE.outputs ranE with heq | ⟨_, ht, _⟩
                            · rw [heq]; exact hst0T
                            · exact ht.trans hst0T
                          omega
                        have hledB : Safety.Led (bE :: rE) env.source tMax := (hreqT.trans hpostTerm) ▸ hledS.mono hsufM
                        have heqW := (Safety.good_of_exec execE _ (List.suffix_refl _) (List.cons_ne_nil _ _)).election_safety
                          env.source w tMax (hledB.mono (List.suffix_cons _ _))
                          (Or.inr ⟨logE, commE, aE, bE, rE, List.suffix_refl _, helect⟩)
                        exact hnotPrev (heqW ▸ hledB)
                  | appendEntriesResponse resp =>
                      exfalso
                      simp only [Model.Node.step, Model.Node.receive, true_and] at ranE
                      split at ranE
                      · have heqR : trE.post = trE.pre := by simp at ranE; exact ranE.1.symm
                        rw [heqR] at htermLt; omega
                      · have hnotP : trE.pre.role ≠ .primary := fun hp => hcp (Or.inr (Or.inr hp))
                        have hobsEq : observeTerm trE.pre (.appendEntriesResponse resp) = trE.pre := by
                          unfold observeTerm; simp [hnotP]
                        unfold handleAppendEntriesResponse at ranE
                        rw [hobsEq] at ranE
                        have hneB : (trE.pre.role != .primary) = true := by simp [hnotP]
                        simp only [hneB, ite_true] at ranE
                        have heqR : trE.post = trE.pre := by simp at ranE; exact ranE.1.symm
                        rw [heqR] at htermLt; omega
                  | requestVoteRequest req =>
                      exfalso
                      simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                        ite_false, handleRequestVoteRequest] at ranE
                      have hfol : trE.post.role = (observeTerm trE.pre (.requestVoteRequest req)).role
                          /\ trE.post.currentTerm = (observeTerm trE.pre (.requestVoteRequest req)).currentTerm :=
                        (Direct.Keeps.seq' (P := fun (s' : NodeState) => s'.role = (observeTerm trE.pre (.requestVoteRequest req)).role
                          /\ s'.currentTerm = (observeTerm trE.pre (.requestVoteRequest req)).currentTerm)
                          fun _ => Direct.Keeps.pure' (by split <;> exact ⟨rfl, rfl⟩)) {} trE.post trE.outputs ranE
                      change trE.post.role = (updateTerm trE.pre req.term).role
                          /\ trE.post.currentTerm = (updateTerm trE.pre req.term).currentTerm at hfol
                      unfold updateTerm at hfol
                      by_cases hlt : trE.pre.currentTerm < req.term
                      · simp only [hlt, ite_true, becomeAwareOfNewTerm] at hfol; exact hnotFoll hfol.1
                      · simp only [hlt, ite_false] at hfol; omega
                  | requestVoteResponse resp =>
                      exfalso
                      simp only [Model.Node.step, Model.Node.receive, true_and] at ranE
                      split at ranE
                      · have heqR : trE.post = trE.pre := by simp at ranE; exact ranE.1.symm
                        rw [heqR] at htermLt; omega
                      · unfold handleRequestVoteResponse at ranE
                        have hnotC : (observeTerm trE.pre (.requestVoteResponse resp)).role ≠ .candidate := by
                          change (updateTerm trE.pre resp.term).role ≠ .candidate
                          unfold updateTerm; by_cases hlt : trE.pre.currentTerm < resp.term
                          · simp [hlt, becomeAwareOfNewTerm]
                          · simp [hlt]; intro hc; exact hcp (Or.inr (Or.inl hc))
                        simp only [hnotC, false_and, ite_false] at ranE
                        have heqR : trE.post = updateTerm trE.pre resp.term := by
                          simp at ranE; exact ranE.1.symm
                        unfold updateTerm at heqR
                        by_cases hlt : trE.pre.currentTerm < resp.term
                        · simp only [hlt, ite_true] at heqR; exact hnotFoll (by rw [heqR]; rfl)
                        · simp only [hlt, ite_false] at heqR; rw [heqR] at htermLt; omega
                  | requestPreVoteRequest req =>
                      exfalso
                      simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                        ite_false, handleRequestPreVoteRequest] at ranE
                      have heqR : trE.post = updateTerm trE.pre req.term :=
                        (Direct.Keeps.seq' (P := fun (s' : NodeState) => s' = observeTerm trE.pre (.requestPreVoteRequest req))
                          fun _ => Direct.Keeps.pure' rfl) {} trE.post trE.outputs ranE
                      unfold updateTerm at heqR
                      by_cases hlt : trE.pre.currentTerm < req.term
                      · simp only [hlt, ite_true] at heqR; exact hnotFoll (by rw [heqR]; rfl)
                      · simp only [hlt, ite_false] at heqR; rw [heqR] at htermLt; omega
                  | requestPreVoteResponse resp =>
                      exfalso
                      simp only [Model.Node.step, Model.Node.receive, true_and] at ranE
                      split at ranE
                      · have heqR : trE.post = trE.pre := by simp at ranE; exact ranE.1.symm
                        rw [heqR] at htermLt; omega
                      · unfold handleRequestPreVoteResponse at ranE
                        have hnotPV : (observeTerm trE.pre (.requestPreVoteResponse resp)).role ≠ .preVoteCandidate := by
                          change (updateTerm trE.pre resp.term).role ≠ .preVoteCandidate
                          unfold updateTerm; by_cases hlt : trE.pre.currentTerm < resp.term
                          · simp [hlt, becomeAwareOfNewTerm]
                          · simp [hlt]; intro hpv; exact hcp (Or.inl hpv)
                        simp only [hnotPV, false_and, ite_false] at ranE
                        have heqR : trE.post = updateTerm trE.pre resp.term := by
                          simp at ranE; exact ranE.1.symm
                        unfold updateTerm at heqR
                        by_cases hlt : trE.pre.currentTerm < resp.term
                        · simp only [hlt, ite_true] at heqR; exact hnotFoll (by rw [heqR]; rfl)
                        · simp only [hlt, ite_false] at heqR; rw [heqR] at htermLt; omega
          have hmono := leader_mono_at_max_led exec htMax2 hmaxLed hsufE hsufE (List.suffix_refl _)
            hpostMem hwMem (by omega) (Or.inr ⟨logE, commE, aE, bE, rE, List.suffix_refl _, helect⟩)
          have hciLt : trE.pre.commitIndex < stW.commitIndex := by
            by_cases hle : stW.commitIndex <= trE.pre.commitIndex
            · exfalso
              have hwinP : trE.pre.log.take (maxCommittableIndex trE.pre.log) <+: trE.post.log := by
                have hlogEq : trE.post.log = (primaryState c').log := by
                  rcases hadvE with heqA | ⟨hl, _⟩
                  · rw [heqA]
                  · exact hl
                rw [hlogEq]; unfold primaryState; dsimp only
                split
                · unfold lastCommittableIndex; rw [hcamp'.2.1]; exact Safety.take_prefix_take _ (Nat.le_max_right _ _)
                · rw [hcamp'.2.1]; exact List.take_prefix _ _
              have hpreF : CommitFrontier trE.pre :=
                Safety.Seen.frontier (exec.suffix ((List.suffix_cons _ _).trans hsufE) (List.cons_ne_nil _ _))
                  ⟨bE, List.mem_cons_self, hpreMem⟩
              have hcommInW : trE.pre.committedLog <+: stW.log :=
                (Safety.take_prefix_take trE.pre.log (commitIndex_le_maxCommittable hpreF)).trans (hwinP.trans hmono.1)
              have htakeEq : stW.log.take trE.pre.commitIndex = trE.pre.committedLog := by
                have h1 := Safety.take_eq_of_prefix hcommInW (by rw [NodeState.committedLog, List.length_take, Nat.min_eq_left hpreF.1]; exact Nat.le_refl _)
                simpa [NodeState.committedLog, List.take_take] using h1
              have hsub : stW.committedLog <+: trE.pre.committedLog := by
                unfold NodeState.committedLog at htakeEq ⊢; rw [← htakeEq]; exact Safety.take_prefix_take stW.log hle
              exact hcandNotConf (retiredCommittedNodes_mono hsub hwConfIn)
            · omega
          have hexTermInComm : exists idx, idx <= stW.commitIndex /\ termAt stW.log idx = tMax := by
            rcases Nat.lt_or_eq_of_le hmono.2.1 with hlt2 | heq2
            · obtain ⟨idx, hciLe, _, _, hterm⟩ := hmono.2.2.2 hlt2
              exact ⟨idx, hciLe, hterm⟩
            · have hlt1 : trE.pre.commitIndex < trE.post.commitIndex := by omega
              rcases hadvE with heqA | ⟨hl, ht, _, _, _, _, hltA, hciEq, _⟩
              · have : (primaryState c').commitIndex = trE.pre.commitIndex := hcamp'.2.2.1
                rw [heqA] at hlt1; omega
              · have hprops := highestCommittableIndex_gt_props (hciEq ▸ hltA)
                rw [← hciEq, ← hl] at hprops
                refine ⟨trE.post.commitIndex, hmono.2.1, ?_⟩
                rw [Safety.termAt_of_prefix hmono.1 hprops.1, hprops.2.2, ← ht, hpostTerm]
          obtain ⟨idxC, hidxLeCi, htermIdxC⟩ := hexTermInComm
          have hpartSorted : part.Pairwise fun a b => a.term <= b.term := by
            rw [hpartEq]
            exact ((good _ hsuf1 (List.cons_ne_nil _ _)).sorted l1 ls1 hcanon1.1).take
          have htermP : termAt part idxC = tMax := by
            have h1 : termAt stW.committedLog idxC = tMax := by
              unfold NodeState.committedLog; rw [Safety.termAt_take hidxLeCi, htermIdxC]
            rw [← h1]
            exact Safety.termAt_of_prefix hwCommInPart (by rw [NodeState.committedLog, List.length_take, Nat.min_eq_left hwFrontier.1]; exact hidxLeCi)
          have hleTComm : tMax <= tComm := by
            rw [← htermP, ← hpartComm.signature.2.1]
            have hciLeP : idxC <= part.length := by
              have := hwCommInPart.length_le
              rw [NodeState.committedLog, List.length_take, Nat.min_eq_left hwFrontier.1] at this
              omega
            exact Safety.termAt_mono hpartSorted hciLeP (Nat.le_refl _)
          omega
      let Ugood : (NodeID × NodeState) -> Prop := fun (u, stU) =>
        part <+: stU.log
        /\ u ∉ retiredCommittedNodes stU.committedLog
        /\ stU.role ≠ .none
        /\ (u ∈ stU.signedActiveMembers \/ u ∈ stU.retirementCompletedNodes)
      have hUgoodNe : exists p, p ∈ state.nodes /\ Ugood p := by
        obtain ⟨someC, someMem⟩ := List.exists_mem_of_ne_nil _ hquorum1.1
        have someActive := (List.mem_filter.mp someMem).1
        have someLe : someC.index <= idx1 := by simpa using (List.mem_filter.mp someMem).2
        have someHist : someC ∈ configurationHistory ls1.log :=
          (Safety.activeConfigurations_sublist _ _).mem someActive
        have hpartHistNe : configurationHistory part ≠ [] :=
          List.ne_nil_of_mem (Deadlock.Configs.history_to_prefix (hpartEq ▸ List.take_prefix _ _) someHist (hpartLen ▸ someLe))
        let lastC := (configurationHistory part).getLast hpartHistNe
        have hlastLe : lastC.index <= idx1 := hpartLen ▸ (Deadlock.Configs.index_bounds (List.getLast_mem hpartHistNe)).2
        have hlastFilt : lastC ∈ (activeConfigurations ls1.log base1).filter fun c => c.index <= idx1 :=
          List.mem_filter.mpr ⟨Deadlock.Witness.active_of_latest (hpartEq ▸ List.take_prefix _ _) hpartHistNe (hpartLen ▸ hbaseLe1), by simpa using hlastLe⟩
        have hmaj := List.all_eq_true.mp hquorum1.2 _ hlastFilt
        simp only [decide_eq_true_eq, hasConfigurationMajority] at hmaj
        obtain ⟨u, huMem⟩ := Deadlock.Witness.nonempty_of_card_pos (by omega : 0 < (voters1 ∩ lastC.nodes).card)
        obtain ⟨huV, huLast⟩ := Finset.mem_inter.mp huMem
        obtain ⟨acker, hseen, hackerTerm, hackerLog⟩ := hacks1 u huV
        rw [← hpartEq] at hackerLog
        have hseenNow : Safety.Seen (state :: rest) u acker := hseen.mono hsuf1
        obtain ⟨s', hs'Mem, huIn⟩ := hseenNow
        have huKey : u ∈ state.nodes.map Prod.fst := by
          rw [Deadlock.Witness.exec_keys exec List.mem_cons_self, ← Deadlock.Witness.exec_keys exec hs'Mem]
          exact List.mem_map.mpr ⟨(u, acker), huIn, rfl⟩
        obtain ⟨stU, huMemS⟩ := mem_nodes_of_mem_keys huKey
        have hackerTake : acker.log.take idx1 = part := by rw [← hpartLen]; exact (List.prefix_iff_eq_take.mp hackerLog).symm
        have hackerSig : isSignatureAt acker.log idx1 = true := Ledger.isSignatureAt_of_prefix hackerLog hpartSig
        have hpartInU : part <+: stU.log := by
          rcases inv.persist u stU acker idx1 huMemS ⟨s', hs'Mem, huIn⟩ hackerSig with hkept | ⟨later, logL, hlt, _, hcanL, hmiss⟩
          · rwa [hackerTake] at hkept
          · exfalso
            have hackerTermAt : termAt acker.log idx1 = tComm := by
              rw [← Safety.termAt_take (Nat.le_refl idx1), hackerTake, ← hpartLen]
              exact hpartComm.signature.2.1
            rw [hackerTake] at hmiss; rw [hackerTermAt] at hlt
            exact hmiss (Safety.committed_in_canon inv.completeness monos hpartComm hcanL hlt)
        have huCommInPart : stU.committedLog <+: part := by
          obtain ⟨_, hbu⟩ := (inv.commit_backed u stU huMemS).1
          rcases hbu with h0 | ⟨_, other, otherComm, _, hwithin⟩
          · simp [NodeState.committedLog, h0]
          · exact hwithin.trans (hpartLongest _ _ otherComm)
        have huNotRemoved : u ∉ removedNodes part := by
          intro hrem; simp only [removedNodes, Deadlock.Configs.latest_eq hpartHistNe] at hrem
          exact (Finset.mem_sdiff.mp hrem).2 huLast
        have huNotConf : u ∉ retiredCommittedNodes stU.committedLog := by
          intro hconf
          have hconfP := retiredCommittedNodes_mono huCommInPart hconf
          obtain ⟨entry, heMem, hinC⟩ := Deadlock.mem_retiredCommittedNodes.mp hconfP
          obtain ⟨n, hbn, rfl⟩ := List.getElem_of_mem heMem
          exact huNotRemoved (Deadlock.Logs.removedNodes_prefix hpartLogOk (List.take_prefix _ _) ((hpartLogOk n hbn).2 hinC))
        have huLoc := Direct.NodeInvariant.reachable Deadlock.Local.loc_invariant reach u stU huMemS
        have huF := Safety.Seen.frontier exec ⟨state, List.mem_cons_self, huMemS⟩
        have huTwo : 2 <= stU.currentTerm := by
          have := inv.term_mono u stU acker huMemS ⟨s', hs'Mem, huIn⟩
          rw [hackerTerm] at this; exact Nat.le_trans hpartComm.signature.2.2 this
        have huRoleNe : stU.role ≠ .none := by
          intro hnone
          rcases huLoc.2 hnone with hsome | hlt2
          · exact huNotConf (huLoc.1 hsome)
          · omega
        have huHas : exists c, c ∈ configurationHistory stU.log /\ c.index <= maxCommittableIndex stU.log /\ u ∈ c.nodes := by
          refine ⟨lastC, Deadlock.Configs.history_of_prefix hpartInU (List.getLast_mem hpartHistNe), ?_, huLast⟩
          exact Nat.le_trans hlastLe (Ledger.signatureIndex_le_maxCommittableIndex (Ledger.isSignatureAt_of_prefix hpartInU hpartSig))
        exact ⟨(u, stU), huMemS, hpartInU, huNotConf, huRoleNe, signedActive_or_retComp_of_history huF huNotConf huHas⟩
      obtain ⟨⟨p, stP⟩, hpMem, ⟨hpartInP, hpNotConf, hpRoleNe, hpInCfg⟩, hpMax⟩ :=
        exists_max_in_list Ugood (fun x => maxCommittableIndex x.2.log) hUgoodNe
      have hpF := Safety.Seen.frontier exec ⟨state, List.mem_cons_self, hpMem⟩
      have hpLoc := Direct.NodeInvariant.reachable Deadlock.Local.loc_invariant reach p stP hpMem
      have ⟨_, hpNotRet⟩ := not_retired_of_not_confirmed hpLoc hpNotConf
      have hpIdxGe : idx1 <= maxCommittableIndex stP.log :=
        Ledger.signatureIndex_le_maxCommittableIndex (Ledger.isSignatureAt_of_prefix hpartInP hpartSig)
      have hpTermEq : maxCommittableTerm stP.log = tMax := by
        have hle := (htermLeMax p stP hpMem).1
        have hge : tMax <= maxCommittableTerm stP.log := by
          have h1 : termAt stP.log idx1 = tMax := by
            rw [Safety.termAt_of_prefix hpartInP (by omega), ← hpartLen, hpartComm.signature.2.1, htCommEq]
          rw [← h1]
          exact Safety.termAt_mono (inv.sorted p stP hpMem) hpIdxGe (Ledger.maxCommittableIndexBounded stP.log)
        omega
      have hpSignedNe : stP.signedActiveConfigurations ≠ [] := by
        have hpartHistNe : configurationHistory part ≠ [] := by
          obtain ⟨someC, someMem⟩ := List.exists_mem_of_ne_nil _ hquorum1.1
          have someLe : someC.index <= idx1 := by simpa using (List.mem_filter.mp someMem).2
          exact List.ne_nil_of_mem (Deadlock.Configs.history_to_prefix (hpartEq ▸ List.take_prefix _ _)
            ((Safety.activeConfigurations_sublist _ _).mem (List.mem_filter.mp someMem).1) (hpartLen ▸ someLe))
        let lastC := (configurationHistory part).getLast hpartHistNe
        have hpCommInPart : stP.committedLog <+: part := by
          obtain ⟨_, hbp⟩ := (inv.commit_backed p stP hpMem).1
          rcases hbp with h0 | ⟨_, other, otherComm, _, hwithin⟩
          · simp [NodeState.committedLog, h0]
          · exact hwithin.trans (hpartLongest _ _ otherComm)
        have hciLe : stP.commitIndex <= part.length := by
          have := hpCommInPart.length_le; rwa [NodeState.committedLog, List.length_take, Nat.min_eq_left hpF.1] at this
        have hlastAct : lastC ∈ stP.activeConfigurations :=
          Deadlock.Witness.active_of_latest hpartInP hpartHistNe hciLe
        have hlastLe : lastC.index <= maxCommittableIndex stP.log :=
          Nat.le_trans (hpartLen ▸ (Deadlock.Configs.index_bounds (List.getLast_mem hpartHistNe)).2) hpIdxGe
        exact List.ne_nil_of_mem (List.mem_filter.mpr ⟨hlastAct, by simpa using hlastLe⟩)
      have hpActs : stP.role = .primary \/ canStartElection stP p := by
        by_cases hprim : stP.role = .primary
        · exact Or.inl hprim
        · right; exact ⟨by cases hr : stP.role <;> simp_all, hpInCfg, hpNotRet⟩
      refine ⟨p, stP, stP.signedActiveMembers, hpMem, hpNotRet, hpInCfg, hpActs, ?_, Finset.Subset.refl _, ?_⟩
      · exact hasQuorum_all_members hpSignedNe fun c hc =>
          (bounds state p stP List.mem_cons_self hpMem).2 c
            ((Safety.activeConfigurations_sublist _ _).mem (List.mem_filter.mp hc).1)
      · intro v hv
        obtain ⟨c, hcSigned, hvC⟩ := mem_configurationMembers_iff.mp hv
        have hcAct := (List.mem_filter.mp hcSigned).1
        have hcLe : c.index <= maxCommittableIndex stP.log := of_decide_eq_true (List.mem_filter.mp hcSigned).2
        have hcHist := (Safety.activeConfigurations_sublist _ _).mem hcAct
        obtain ⟨stV, hvMem⟩ := mem_nodes_of_mem_keys (allIn p stP hpMem c hcHist v hvC)
        refine ⟨stV, hvMem, txid_le_of_voteLogUpToDate hpF ?_⟩
        have ⟨hvTermLe, hvPreW⟩ := htermLeMax v stV hvMem
        rcases Nat.lt_or_eq_of_le hvTermLe with hlt | heq
        · exact Or.inl (hpTermEq ▸ hlt)
        · refine Or.inr ⟨heq.trans hpTermEq.symm, ?_⟩
          by_cases hleIdx : maxCommittableIndex stV.log <= maxCommittableIndex stP.log
          · exact hleIdx
          · exfalso
            have hgtIdx : maxCommittableIndex stP.log < maxCommittableIndex stV.log := Nat.lt_of_not_le hleIdx
            have hpPreW := (htermLeMax p stP hpMem).2 hpTermEq
            have hvPreW' := hvPreW heq
            have hpSubV : stP.log.take (maxCommittableIndex stP.log) <+: stV.log := by
              have hlenP : (stP.log.take (maxCommittableIndex stP.log)).length = maxCommittableIndex stP.log :=
                List.length_take_of_le (Ledger.maxCommittableIndexBounded stP.log)
              have hlenV : (stV.log.take (maxCommittableIndex stV.log)).length = maxCommittableIndex stV.log :=
                List.length_take_of_le (Ledger.maxCommittableIndexBounded stV.log)
              have htakeEqP : stP.log.take (maxCommittableIndex stP.log) = stW.log.take (maxCommittableIndex stP.log) := by
                have h1 := Safety.take_eq_of_prefix hpPreW (by rw [hlenP]; exact Nat.le_refl _)
                simpa [List.take_take] using h1.symm
              have htakeEqV : stV.log.take (maxCommittableIndex stV.log) = stW.log.take (maxCommittableIndex stV.log) := by
                have h1 := Safety.take_eq_of_prefix hvPreW' (by rw [hlenV]; exact Nat.le_refl _)
                simpa [List.take_take] using h1.symm
              have h1 : stP.log.take (maxCommittableIndex stP.log) <+: stV.log.take (maxCommittableIndex stV.log) := by
                rw [htakeEqP, htakeEqV]; exact Safety.take_prefix_take stW.log (Nat.le_of_lt hgtIdx)
              exact h1.trans (List.take_prefix _ _)
            have hpartInV : part <+: stV.log := by
              have hpartInTake : part <+: stP.log.take (maxCommittableIndex stP.log) := by
                have htakeP : stP.log.take idx1 = part := by
                  have h1 := Safety.take_eq_of_prefix hpartInP (by omega : idx1 <= part.length)
                  simpa [← hpartLen] using h1
                rw [← htakeP]
                exact Safety.take_prefix_take stP.log hpIdxGe
              exact hpartInTake.trans hpSubV
            have hvCommInPart : stV.committedLog <+: part := by
              obtain ⟨_, hbv⟩ := (inv.commit_backed v stV hvMem).1
              rcases hbv with h0 | ⟨_, other, otherComm, _, hwithin⟩
              · simp [NodeState.committedLog, h0]
              · exact hwithin.trans (hpartLongest _ _ otherComm)
            have hvNotConf : v ∉ retiredCommittedNodes stV.committedLog := by
              intro hconf
              have hconfP : v ∈ retiredCommittedNodes stP.log :=
                retiredCommittedNodes_mono (hvCommInPart.trans hpartInP) hconf
              have hnotAct := not_in_activeMembers_of_retireConfirm
                (logOK_of_exec exec (List.suffix_refl _) hpMem)
                ((retireStateOK_of_exec exec).1 state p stP List.mem_cons_self hpMem) hconfP
              exact hnotAct (mem_configurationMembers_iff.mpr ⟨c, hcAct, hvC⟩)
            have hvLoc := Direct.NodeInvariant.reachable Deadlock.Local.loc_invariant reach v stV hvMem
            have hvF := Safety.Seen.frontier exec ⟨state, List.mem_cons_self, hvMem⟩
            have hvTwo : 2 <= stV.currentTerm := by
              have htermV : termAt stV.log (maxCommittableIndex stV.log) = tMax := heq
              have hleCur := inv.terms v stV hvMem
              have hboundV := Ledger.maxCommittableIndexBounded stV.log
              unfold termAt entryAt? at htermV
              have hneV : maxCommittableIndex stV.log ≠ 0 := by omega
              simp only [hneV, ite_false] at htermV
              rw [List.getElem?_eq_getElem (by omega)] at htermV
              simp only [Option.map_some, Option.getD_some] at htermV
              have hleT := hleCur _ (List.getElem_mem (by omega : maxCommittableIndex stV.log - 1 < stV.log.length))
              have := htMax2; omega
            have hvRoleNe : stV.role ≠ .none := by
              intro hnone; rcases hvLoc.2 hnone with hsome | hlt2
              · exact hvNotConf (hvLoc.1 hsome)
              · omega
            have hvHas : exists c', c' ∈ configurationHistory stV.log
                /\ c'.index <= maxCommittableIndex stV.log /\ v ∈ c'.nodes := by
              have hcInTake : c ∈ configurationHistory (stP.log.take (maxCommittableIndex stP.log)) :=
                Deadlock.Configs.history_to_prefix (List.take_prefix _ _) hcHist
                  (by rw [List.length_take, Nat.min_eq_left (Ledger.maxCommittableIndexBounded stP.log)]; exact hcLe)
              exact ⟨c, Deadlock.Configs.history_of_prefix hpSubV hcInTake, Nat.le_trans hcLe (Nat.le_of_lt hgtIdx), hvC⟩
            have hvGood : Ugood (v, stV) :=
              ⟨hpartInV, hvNotConf, hvRoleNe, signedActive_or_retComp_of_history hvF hvNotConf hvHas⟩
            have hleMax := hpMax (v, stV) hvMem hvGood
            exact Nat.not_le.mpr hgtIdx hleMax
  · -- === CASE 1: `maxCommittableTerm stW.log ≠ tMax` (`w` NEVER signed in `tMax`) ===
    have hnoSigMax : forall log, Safety.Canon (state :: rest) tMax log ->
        forall idx, idx <= log.length -> isSignatureAt log idx = true -> termAt log idx < tMax := by
      intro log hcan idx hlen hsig
      have hsub := hwMax log hcan
      have hsigW := Ledger.isSignatureAt_of_prefix hsub hsig
      have hleIdx := Ledger.signatureIndex_le_maxCommittableIndex hsigW
      have htermW : termAt log idx = termAt stW.log idx := (Safety.termAt_of_prefix hsub hlen).symm
      have hleTerm : termAt stW.log idx <= maxCommittableTerm stW.log :=
        Safety.termAt_mono hwSorted hleIdx (Ledger.maxCommittableIndexBounded stW.log)
      have hwTermLe := (htermLeMax w stW hwMem).1
      omega
    have htMax3 : 3 <= tMax := by
      rcases Nat.eq_or_lt_of_le htMax2 with h2 | hgt
      · exfalso
        have htCommLe : tComm <= 2 := h2 ▸ hmaxLed l1 tComm (hcanon1.2.2.2.mono hsuf1)
        have htCommGe : 2 <= tComm := hpartComm.signature.2.2
        have htComm2 : tComm = tMax := by omega
        have hcanP : Safety.Canon (state :: rest) tMax ls1.log :=
          ⟨c1 :: r1, hsuf1, l1, ls1, htComm2 ▸ hcanon1, rfl⟩
        have hltBad := hnoSigMax ls1.log hcanP idx1 hidxLe1 hsig1
        omega
      · exact hgt
    obtain ⟨aE, bE, rE, logE, commE, hsufE, helect, hnotPrev⟩ :=
      earliest_electStep exec htMax3 hwLed
    have execE := exec.suffix hsufE (List.cons_ne_nil _ _)
    obtain ⟨trE, hactE, hcMem, hlMem, hcLog, hcCi, hwinsE⟩ :=
      electStep_earliest_wins execE helect hnotPrev
    have ⟨cand, lSt, hcMem', hlMem', _, _, _, _, hlTerm', _, hwinLog', _, votersE, hquorumE, hgrantedE⟩ := helect
    have hcandEq : trE.pre = cand := mem_nodes_unique (exec.keys (mem_of_suffix hsufE (List.mem_cons_of_mem _ List.mem_cons_self))) hcMem hcMem'
    have hlStEq : trE.post = lSt := mem_nodes_unique (exec.keys (mem_of_suffix hsufE List.mem_cons_self)) hlMem hlMem'
    subst hcandEq; subst hlStEq
    have ⟨c', hcamp', _, hadvE⟩ := hwinsE
    have hmono := leader_mono_at_max_led exec htMax2 hmaxLed hsufE hsufE (List.suffix_refl _)
      hlMem hwMem (by omega) (Or.inr ⟨logE, commE, aE, bE, rE, List.suffix_refl _, helect⟩)
    have hnoNewSig : forall e, e ∈ stW.log.drop trE.post.log.length -> e.content.isSignature = false := by
      intro e he
      obtain ⟨k, hk, rfl⟩ := List.getElem_of_mem he
      have hltW : trE.post.log.length + k < stW.log.length := by simp at hk; omega
      have hget : (stW.log.drop trE.post.log.length)[k] = stW.log[trE.post.log.length + k] := List.getElem_drop
      have htermE : stW.log[trE.post.log.length + k].term = tMax := hmono.2.2.1 _ (Nat.le_add_right _ _) hltW
      by_cases hsig : stW.log[trE.post.log.length + k].content.isSignature = true
      · exfalso
        have hsigAt : isSignatureAt stW.log (trE.post.log.length + k + 1) = true := by
          unfold isSignatureAt entryAt?
          simp only [Nat.add_sub_cancel, Nat.succ_ne_zero, ite_false]
          rw [List.getElem?_eq_getElem hltW]; simpa using hsig
        have hleIdx := Ledger.signatureIndex_le_maxCommittableIndex hsigAt
        have htermAt : termAt stW.log (trE.post.log.length + k + 1) = tMax := by
          unfold termAt entryAt?
          simp only [Nat.add_sub_cancel, Nat.succ_ne_zero, ite_false]
          rw [List.getElem?_eq_getElem hltW]; simpa using htermE
        have hge : tMax <= maxCommittableTerm stW.log := by
          rw [← htermAt]; exact Safety.termAt_mono hwSorted hleIdx (Ledger.maxCommittableIndexBounded stW.log)
        have hle := (htermLeMax w stW hwMem).1
        omega
      · rw [hget]; cases hb : stW.log[trE.post.log.length + k].content.isSignature <;> simp_all
    have hstWLogSplit : stW.log = trE.post.log ++ stW.log.drop trE.post.log.length := by
      have h1 : stW.log.take trE.post.log.length = trE.post.log := by
        simpa using Safety.take_eq_of_prefix hmono.1 (Nat.le_refl _)
      calc stW.log = stW.log.take trE.post.log.length ++ stW.log.drop trE.post.log.length :=
            (List.take_append_drop _ _).symm
        _ = trE.post.log ++ stW.log.drop trE.post.log.length := by rw [h1]
    have ⟨hidxEqWL, htermEqWL⟩ : maxCommittableIndex stW.log = maxCommittableIndex trE.post.log
        /\ maxCommittableTerm stW.log = maxCommittableTerm trE.post.log := by
      rw [hstWLogSplit]; exact maxCommittable_append_no_sig hnoNewSig
    have hciEqWL : stW.commitIndex = trE.post.commitIndex := by
      rcases Nat.eq_or_lt_of_le hmono.2.1 with heq | hlt
      · exact heq.symm
      · exfalso
        obtain ⟨idx, _, hlen, hsig, hterm⟩ := hmono.2.2.2 hlt
        have hleIdx := Ledger.signatureIndex_le_maxCommittableIndex hsig
        have hge : tMax <= maxCommittableTerm stW.log := by
          rw [← hterm]; exact Safety.termAt_mono hwSorted hleIdx (Ledger.maxCommittableIndexBounded stW.log)
        have hle := (htermLeMax w stW hwMem).1
        omega
    have hlLogSub : trE.post.log <+: trE.pre.log := by
      have hlogE : trE.post.log = (primaryState c').log := by
        rcases hadvE with heqA | ⟨hl, _⟩
        · rw [heqA]
        · exact hl
      rw [hlogE]; unfold primaryState; dsimp only; rw [hcamp'.2.1]
      split
      · exact List.take_prefix _ _
      · exact List.prefix_refl _
    have hmEqLC : maxCommittableIndex trE.post.log = maxCommittableIndex trE.pre.log := by
      refine Nat.le_antisymm (maxCommittableIndex_prefix hlLogSub) ?_
      rcases Nat.eq_zero_or_pos (maxCommittableIndex trE.pre.log) with h0 | hpos
      · omega
      · have hsigT := Ledger.isSignatureAt_take_of_le (Nat.le_refl _) (Ledger.maxCommittableIndexPositiveIsSignature hpos)
        exact Ledger.signatureIndex_le_maxCommittableIndex (Ledger.isSignatureAt_of_prefix (hcLog ▸ hwinLog') hsigT)
    have htEqLC : maxCommittableTerm trE.post.log = maxCommittableTerm trE.pre.log := by
      unfold maxCommittableTerm; rw [hmEqLC]
      exact (Safety.termAt_of_prefix hlLogSub (hmEqLC ▸ Ledger.maxCommittableIndexBounded trE.post.log)).symm
    have htakeEqLC : trE.post.log.take (maxCommittableIndex trE.post.log) = trE.pre.log.take (maxCommittableIndex trE.pre.log) := by
      rw [hmEqLC]; exact (Safety.take_eq_of_prefix hlLogSub (hmEqLC ▸ Ledger.maxCommittableIndexBounded trE.post.log)).symm
    have hadvEq : trE.post = primaryState c' := by
      rcases hadvE with heqA | ⟨hl, ht, _, _, _, _, hltA, hciEq, _⟩
      · exact heqA
      · exfalso
        have hprops := highestCommittableIndex_gt_props (hciEq ▸ hltA)
        rw [← hciEq, ← hl] at hprops
        have hsigW := Ledger.isSignatureAt_of_prefix hmono.1 hprops.2.1
        have htermW : termAt stW.log trE.post.commitIndex = tMax := by
          rw [Safety.termAt_of_prefix hmono.1 hprops.1, hprops.2.2, ← ht, hlTerm']
        have hleIdx := Ledger.signatureIndex_le_maxCommittableIndex hsigW
        have hge : tMax <= maxCommittableTerm stW.log := by
          rw [← htermW]; exact Safety.termAt_mono hwSorted hleIdx (Ledger.maxCommittableIndexBounded stW.log)
        have hle := (htermLeMax w stW hwMem).1
        omega
    have hciEqLC : trE.post.commitIndex = trE.pre.commitIndex := by rw [hadvEq]; unfold primaryState; exact hcamp'.2.2.1
    have hlRolePrim : trE.post.role = .primary := by rw [hadvEq]; rfl
    have hwSignedEq : stW.signedActiveConfigurations =
        (activeConfigurations logE commE).filter fun c => c.index <= maxCommittableIndex logE := by
      unfold NodeState.signedActiveConfigurations NodeState.activeConfigurations
      rw [← hcLog, ← hcCi, hciEqWL, hciEqLC, hidxEqWL, hmEqLC]
      have hcandF : CommitFrontier trE.pre :=
        Safety.Seen.frontier (exec.suffix ((List.suffix_cons _ _).trans hsufE) (List.cons_ne_nil _ _))
          ⟨bE, List.mem_cons_self, hcMem⟩
      have hciLeM := commitIndex_le_maxCommittable hcandF
      rw [activeConfigurations_filter_eq_take stW.log hciLeM,
          activeConfigurations_filter_eq_take trE.pre.log hciLeM]
      have htakeSW : stW.log.take (maxCommittableIndex trE.pre.log) = trE.pre.log.take (maxCommittableIndex trE.pre.log) := by
        have h1 : stW.log.take (maxCommittableIndex trE.post.log) = trE.post.log.take (maxCommittableIndex trE.post.log) :=
          Safety.take_eq_of_prefix hmono.1 (Ledger.maxCommittableIndexBounded trE.post.log)
        calc stW.log.take (maxCommittableIndex trE.pre.log)
            = stW.log.take (maxCommittableIndex trE.post.log) := by rw [hmEqLC]
          _ = trE.post.log.take (maxCommittableIndex trE.post.log) := h1
          _ = trE.pre.log.take (maxCommittableIndex trE.pre.log) := htakeEqLC
      rw [htakeSW]
    have ⟨⟨cSelf, hcSelfH, hcSelfLe, hwInCSelf⟩, hlNotConf⟩ :=
      campHas aE w trE.post (mem_of_suffix hsufE List.mem_cons_self) hlMem (Or.inr (Or.inr hlRolePrim))
    have hwCommEqL : stW.committedLog = trE.post.committedLog := by
      unfold NodeState.committedLog; rw [hciEqWL]
      exact Safety.take_eq_of_prefix hmono.1 (Safety.Seen.commit_le execE ⟨aE, List.mem_cons_self, hlMem⟩)
    have hwNotConf : w ∉ retiredCommittedNodes stW.committedLog := hwCommEqL ▸ hlNotConf
    have ⟨hwLatchNone, hwNotRet⟩ := not_retired_of_not_confirmed hwLoc hwNotConf
    have hwRoleNe : stW.role ≠ .none := by
      intro hnone; rcases hwLoc.2 hnone with hsome | hlt2
      · simp [hwLatchNone] at hsome
      · omega
    have hwIdxPos : 0 < maxCommittableIndex stW.log := by
      have hne : stW.signedActiveConfigurations ≠ [] := hwSignedEq ▸ hquorumE.1
      obtain ⟨c, hcM⟩ := List.exists_mem_of_ne_nil _ hne
      have hcLe : c.index <= maxCommittableIndex stW.log := of_decide_eq_true (List.mem_filter.mp hcM).2
      have hcPos : 0 < c.index := (Deadlock.Configs.index_bounds ((Safety.activeConfigurations_sublist _ _).mem (List.mem_filter.mp hcM).1)).1
      omega
    have hwInCfg : w ∈ stW.signedActiveMembers \/ w ∈ stW.retirementCompletedNodes :=
      signedActive_or_retComp_of_history hwFrontier hwNotConf
        ⟨cSelf, Deadlock.Configs.history_of_prefix hmono.1 hcSelfH, by grind, hwInCSelf⟩
    have hwActs : stW.role = .primary \/ canStartElection stW w := by
      by_cases hp : stW.role = .primary
      · exact Or.inl hp
      · right
        have hroleE : stW.role = .follower \/ stW.role = .preVoteCandidate \/ stW.role = .candidate := by
          cases hr : stW.role with
          | none => exact absurd hr hwRoleNe
          | primary => exact absurd hr hp
          | follower => exact Or.inl rfl
          | preVoteCandidate => exact Or.inr (Or.inl rfl)
          | candidate => exact Or.inr (Or.inr rfl)
        exact ⟨hroleE, hwInCfg, hwNotRet⟩
    refine ⟨w, stW, votersE ∩ stW.signedActiveMembers, hwMem, hwNotRet, hwInCfg, hwActs, ?_, ?_, ?_⟩
    · exact hasQuorum_inter_members (hwSignedEq ▸ hquorumE)
    · intro x hx; exact (Finset.mem_inter.mp hx).2
    · intro v hv
      have hvInE : v ∈ votersE := (Finset.mem_inter.mp hv).1
      obtain ⟨aG, bG, rG, hsufG, ⟨sG1, sG2, hmG1, hmG2, htG1, htG2, hvotedG, hup⟩, _⟩ := hgrantedE v hvInE
      have hsufGFull : aG :: bG :: rG <:+ state :: rest := hsufG.trans hsufE
      have hvKey : v ∈ state.nodes.map Prod.fst := by
        rw [Deadlock.Witness.exec_keys exec List.mem_cons_self,
            ← Deadlock.Witness.exec_keys exec (mem_of_suffix hsufGFull List.mem_cons_self)]
        exact List.mem_map.mpr ⟨(v, sG2), hmG2, rfl⟩
      obtain ⟨stV, hvMem⟩ := mem_nodes_of_mem_keys hvKey
      refine ⟨stV, hvMem, txid_le_of_voteLogUpToDate hwFrontier ?_⟩
      have hboundG1 : CCF.TxID.le
          { view := maxCommittableTerm sG1.log, seqno := maxCommittableIndex sG1.log }
          { view := maxCommittableTerm stW.log, seqno := maxCommittableIndex stW.log } := by
        rw [hidxEqWL, htermEqWL, hmEqLC, htEqLC]
        have hcandF : CommitFrontier trE.pre :=
          Safety.Seen.frontier (exec.suffix ((List.suffix_cons _ _).trans hsufE) (List.cons_ne_nil _ _))
            ⟨bE, List.mem_cons_self, hcMem⟩
        have hvals : (Safety.vals tMax logE commE).lastCommittableIndex = maxCommittableIndex trE.pre.log
            /\ (Safety.vals tMax logE commE).lastCommittableTerm = maxCommittableTerm trE.pre.log := by
          unfold Safety.vals; rw [← hcLog, ← hcCi]
          have hlci := lastCommittableIndex_eq hcandF
          unfold lastCommittableIndex at hlci
          exact ⟨hlci, by dsimp only; rw [hlci]; rfl⟩
        unfold voteLogUpToDate at hup
        rw [hvals.1, hvals.2] at hup
        exact hup
      have hboundG2 : CCF.TxID.le
          { view := maxCommittableTerm sG2.log, seqno := maxCommittableIndex sG2.log }
          { view := maxCommittableTerm stW.log, seqno := maxCommittableIndex stW.log } := by
        have execG := exec.suffix hsufGFull (List.cons_ne_nil _ _)
        cases execG with
        | @step _ _ _ _ priorG steppedG =>
            obtain ⟨trG⟩ := Safety.LocalTransition.ofStep steppedG
            by_cases ha : trG.actor = v
            · subst ha
              have h1 := mem_nodes_unique (priorG.keys List.mem_cons_self) (mem_of_nodeState trG.found) hmG1
              have h2 := mem_nodes_unique ((Safety.Exec.step priorG steppedG).keys List.mem_cons_self)
                (by rw [trG.nodesEq]; exact mem_replaceNode_self (mem_of_nodeState trG.found)) hmG2
              subst h1; subst h2
              obtain ⟨_, _, _, _, _, _, hkindG, _⟩ := Safety.LocalTransition.summary trG
              cases hkindG with
              | same hl _ => rw [hl]; exact hboundG1
              | elect hwinsG =>
                  obtain ⟨cG, hcampG, _, hlogG, _⟩ := Safety.Wins.facts hwinsG
                  have hsub : trG.post.log <+: trG.pre.log := by
                    rw [hlogG]; unfold primaryState; dsimp only; rw [hcampG.2.1]
                    split
                    · exact List.take_prefix _ _
                    · exact List.prefix_refl _
                  exact txid_le_trans
                    (txid_le_of_prefix hsub ((good _ ((List.suffix_cons _ _).trans hsufGFull) (List.cons_ne_nil _ _)).sorted trG.actor trG.pre hmG1))
                    hboundG1
              | append _ _ _ _ hadvG =>
                  have hte : trG.post.currentTerm = trG.pre.currentTerm := by
                    rcases hadvG with heq | ⟨_, ht, _⟩
                    · rw [heq]
                    · exact ht
                  exact txid_le_bound_at_max_term exec hmaxLed hnoSigMax hwMax hwSorted
                    ((List.suffix_cons _ _).trans hsufGFull) (List.suffix_cons _ _) hsufGFull
                    hmG1 hmG2 (by omega) htMax2 hboundG1
              | ack _ _ _ _ _ _ hadvG =>
                  have hlogG : trG.post.log = trG.pre.log := by
                    rcases hadvG with heq | ⟨hl, _⟩
                    · rw [heq]
                    · exact hl
                  rw [hlogG]; exact hboundG1
              | accept srcG reqG hrecvG haccG =>
                  rcases Nat.lt_or_eq_of_le htG1 with hltG | heqG
                  · exfalso
                    have hreqT : reqG.term = tMax := haccG.1.trans htG2
                    have hobsVF : (observeTerm trG.pre (.appendEntriesRequest reqG)).votedFor = none := by
                      unfold observeTerm updateTerm becomeAwareOfNewTerm
                      simp only [Message.term, hreqT, hltG, ite_true]
                      have hne : trG.pre.currentTerm ≠ tMax := by omega
                      simp [hne]
                    have hvNone : trG.post.votedFor = none := by
                      have ranG := trG.ran
                      rw [hrecvG] at ranG
                      simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                        ite_false] at ranG
                      let obsG := observeTerm trG.pre (.appendEntriesRequest reqG)
                      have hobsVF' : obsG.votedFor = none := hobsVF
                      have hst0VF : (if reqG.term = obsG.currentTerm /\ (obsG.role = .candidate \/ obsG.role = .preVoteCandidate)
                          then becomeAwareOfNewTerm obsG reqG.term else obsG).votedFor = none := by
                        split
                        · simp [becomeAwareOfNewTerm, hobsVF']
                        · exact hobsVF'
                      rcases handleAEReq_props trG.actor srcG obsG reqG {} trG.post trG.outputs ranG with heq | ⟨_, _, hvf⟩
                      · rw [heq]; exact hst0VF
                      · exact hvf.trans hst0VF
                    rw [hvNone] at hvotedG; cases hvotedG
                  · exact txid_le_bound_at_max_term exec hmaxLed hnoSigMax hwMax hwSorted
                      ((List.suffix_cons _ _).trans hsufGFull) (List.suffix_cons _ _) hsufGFull
                      hmG1 hmG2 (by omega) htMax2 hboundG1
              | install entries hinit _ _ hfresh _ _ _ _ =>
                  exfalso
                  have ranG := trG.ran
                  rw [hinit] at ranG
                  have hpostT : trG.post.currentTerm = termAt entries entries.length := by
                    have hk : Keeps (fun s' => s'.currentTerm = termAt entries entries.length)
                        (Model.Node.initAsBackup trG.pre entries) := by
                      unfold Model.Node.initAsBackup
                      exact keeps_guardBind fun _ => Direct.Keeps.pure' rfl
                    exact hk {} trG.post trG.outputs ranG
                  have hvNone : trG.post.votedFor = none := by
                    have hk : Keeps (fun s' => s'.votedFor = none)
                        (Model.Node.initAsBackup trG.pre entries) := by
                      unfold Model.Node.initAsBackup
                      exact keeps_guardBind fun _ => Direct.Keeps.pure' (by
                        unfold becomeAwareOfNewTerm; dsimp only
                        have hne : trG.pre.currentTerm ≠ termAt entries entries.length := by
                          have := hfresh.1; omega
                        simp [hne])
                    exact hk {} trG.post trG.outputs ranG
                  rw [hvNone] at hvotedG; cases hvotedG
            · rw [trG.nodesEq] at hmG2
              rcases mem_replaceNode hmG2 with ⟨rfl, _⟩ | ⟨_, old⟩
              · exact absurd rfl ha
              · have heq := mem_nodes_unique (priorG.keys List.mem_cons_self) hmG1 old
                rw [← heq]; exact hboundG1
      exact txid_le_bound_at_max_term exec hmaxLed hnoSigMax hwMax hwSorted
        hsufGFull hsufGFull (List.suffix_refl _) hmG2 hvMem (by omega) htMax2 hboundG2

end Consensus.Proofs.Liveness
