module

public import PqIdentity.Model
public import CCF.Execution

import PqIdentity.Proofs.ActivationPull
import PqIdentity.Proofs.ActivationCustody
import PqIdentity.Proofs.ActivationCommitment
import all PqIdentity.Proofs.LiveQuorum
import all Consensus.Proofs.Direct
import PqIdentity.Proofs.Backtracking
import all PqIdentity.Proofs.Election
import PqIdentity.Proofs.Projection
import all Consensus.Proofs.Liveness.RunCommit
import all Consensus.Proofs.SafetyInvariant
import CCF.Proofs.Finset

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (NodeState Effects)
open Consensus.Model.Node hiding NodeID NodeState step
open Consensus.Proofs

private abbrev CS := Consensus.Model.Node.NodeState

private def Ready (leader follower : CS) (q : NodeID) : Prop :=
  follower.commitIndex ≤ leader.sentIndex q
  ∧ leader.log.take (leader.sentIndex q) <+: follower.log
  ∧ follower.currentTerm ≤ leader.currentTerm
  ∧ (follower.currentTerm < leader.currentTerm
      ∨ follower.isNewFollower = true
      ∨ follower.log.length = leader.sentIndex q)

private theorem commit_frame (s : CS) (q : NodeID) (i : Nat)
    : (s.recordCommit q i).log = s.log
      ∧ (s.recordCommit q i).commitIndex = i
      ∧ (s.recordCommit q i).currentTerm = s.currentTerm
      ∧ (s.recordCommit q i).isNewFollower = s.isNewFollower := by
  unfold Consensus.Model.Node.NodeState.recordCommit
  dsimp only
  split <;> exact ⟨rfl, rfl, rfl, rfl⟩

private theorem append_one (base : CS) (q : NodeID) (r : AppendEntriesRequest)
    (entry : Entry) (singleton : r.entries = [entry])
    (low : base.commitIndex ≤ r.prevLogIndex) (k : Nat) (index : r.prevLogIndex = k)
    : let result := handleAppendEntiresFromPrimary q base r
      result.1.log = base.log ++ [entry].drop (base.log.length - k)
      ∧ result.1.commitIndex ≤ k + 1
      ∧ result.1.currentTerm = base.currentTerm
      ∧ result.1.isNewFollower = base.isNewFollower
      ∧ result.2
        = { term := base.currentTerm, success := true, lastLogIndex := k + 1 } := by
  let limit := min r.primaryCommit (k + 1)
  let commit (s : CS) := s.recordCommit q
    (max s.commitIndex (maxCommittableIndexUpTo s.log limit))
  have frame (s : CS) (le : s.commitIndex ≤ k + 1) :
      (commit s).log = s.log ∧ (commit s).commitIndex ≤ k + 1 ∧
      (commit s).currentTerm = s.currentTerm ∧ (commit s).isNewFollower = s.isNewFollower := by
    have info := commit_frame s q (max s.commitIndex (maxCommittableIndexUpTo s.log limit))
    refine ⟨info.1, ?_, info.2.2⟩
    unfold commit
    rw [info.2.1]
    exact Nat.max_le.mpr ⟨le, Nat.le_trans (Ledger.maxCommittableIndexBounded _)
      (Nat.le_trans (List.length_take_le _ _) (Nat.min_le_right ..))⟩
  have start : base.commitIndex ≤ k + 1 := by omega
  simp only [handleAppendEntiresFromPrimary, singleton, index, List.length_cons, List.length_nil]
  cases d : base.log.length - k with
  | zero =>
      let added := { base with log := base.log ++ [entry] }
      let first := if entry.content.isSignature then commit added else added
      have info : first.log = added.log ∧ first.commitIndex ≤ k + 1 ∧
          first.currentTerm = base.currentTerm ∧ first.isNewFollower = base.isNewFollower := by
        unfold first
        split
        · exact frame added start
        · exact ⟨rfl, start, rfl, rfl⟩
      have last := frame first info.2.1
      have term := last.2.2.1.trans info.2.2.1
      exact ⟨last.1.trans info.1, last.2.1, term, last.2.2.2.trans info.2.2.2,
        congrArg (fun t => AppendEntriesResponse.mk t true (k + 1)) term⟩
  | succ n =>
      rw [List.drop_eq_nil_of_le (by simp)]
      have last := frame base start
      refine ⟨?_, last.2.1, last.2.2.1, last.2.2.2,
        congrArg (fun t => AppendEntriesResponse.mk t true (k + 1)) last.2.2.1⟩
      exact last.1.trans (List.append_nil _).symm

private theorem next_entry {config : Config} {state : State} {p q : NodeID}
    {ps qs : NodeState}
    (reach : (transitionSystem config).Reachable state)
    (primary : nodeState state p = some ps) (peer : nodeState state q = some qs)
    (ready : Ready ps.consensus qs.consensus q)
    (within : ps.consensus.sentIndex q < ps.consensus.log.length)
    : let leader := ps.consensus
      let k := leader.sentIndex q
      let request := makeAppendEntriesRequest leader q (k + 1)
      let updated :=
        { leader with sentIndex := CCF.Function.update leader.sentIndex q (k + 1) }
      let reply : Consensus.Model.Envelope :=
        ⟨
          q,
          p,
          .appendEntriesResponse
            { term := leader.currentTerm, success := true, lastLogIndex := k + 1 }
        ⟩
      ∃ cs,
        (Consensus.Model.Node.step (CCF.Capabilities.record q) q qs.consensus
            (.receive p (.appendEntriesRequest request))).run
            {}
          = some (cs, { outgoing := [reply] })
        ∧ Ready updated cs q
        ∧ (cs.log = qs.consensus.log ∨ cs.log = leader.log.take (k + 1)) := by
  intro leader k request updated reply
  change k < leader.log.length at within
  let entry := leader.log[k]'within
  have singleton : request.entries = [entry] := by
    change messageEntries leader.log k (k + 1) = _
    rw [messageEntries, List.drop_eq_getElem_cons within, Nat.add_sub_cancel_left]
    rfl
  obtain ⟨low, common, term, safe⟩ := ready
  let observed := updateTerm qs.consensus leader.currentTerm
  let follower := if request.term = observed.currentTerm ∧
      (observed.role = .candidate ∨ observed.role = .preVoteCandidate) then
    becomeAwareOfNewTerm observed request.term else observed
  have fields : follower.currentTerm = leader.currentTerm ∧ follower.log = qs.consensus.log ∧
      follower.commitIndex = qs.consensus.commitIndex ∧
      (follower.isNewFollower = true ∨ follower.log.length = k) := by
    have obs : observed.currentTerm = leader.currentTerm ∧ observed.log = qs.consensus.log ∧
        observed.commitIndex = qs.consensus.commitIndex ∧
        (observed.isNewFollower = true ∨ observed.log.length = k) := by
      unfold observed updateTerm
      split
      · exact ⟨rfl, rfl, rfl, .inl rfl⟩
      · rename_i notNew
        exact ⟨Nat.le_antisymm term (Nat.le_of_not_gt notNew), rfl, rfl, safe.resolve_left notNew⟩
    unfold follower
    split
    · exact ⟨rfl, obs.2.1, obs.2.2.1, .inl rfl⟩
    · exact obs
  have len : (leader.log.take k).length = k :=
    (List.length_take ..).trans (Nat.min_eq_left (Nat.le_of_lt within))
  have le := Nat.le_of_eq len.symm
  have matchPrev : appendEntryMatchesLog follower request := by
    unfold appendEntryMatchesLog
    rw [fields.2.1]
    exact ⟨Nat.le_trans le common.length_le, (Safety.termAt_of_prefix common le).trans
      (Safety.termAt_of_prefix (List.take_prefix _ _) le).symm⟩
  let base := { follower with primaryKnown := true }
  let clipped := match firstTermConflictIndex base request with
    | none => base
    | some i => { base with log := base.log.take (i - 1), isNewFollower := false }
  have conflict := Liveness.firstTermConflictIndex_singleton (st := base) singleton
  have pass : ¬(request.prevLogIndex < base.commitIndex ∨
      ((firstTermConflictIndex base request).isSome ∧ !base.isNewFollower)) := by
    rintro (bad | ⟨bad, stale⟩)
    · exact Nat.not_lt_of_ge low (fields.2.2.1 ▸ (show k < follower.commitIndex from bad))
    · rcases fields.2.2.2 with fresh | full
      · simp [base, fresh] at stale
      · rw [conflict.1 (Nat.le_of_eq full)] at bad
        contradiction
  have clippedFields : clipped.currentTerm = leader.currentTerm ∧
      clipped.commitIndex ≤ k := by
    have ci : base.commitIndex ≤ k := Nat.le_trans (Nat.le_of_eq fields.2.2.1) low
    unfold clipped
    split <;> exact ⟨fields.1, ci⟩
  let res := handleAppendEntiresFromPrimary q clipped request
  have result := append_one clipped q request entry singleton clippedFields.2 k rfl
  have log : res.1.log = clipped.log ++ [entry].drop (clipped.log.length - k) := result.1
  have replyEq : res.2 = { term := leader.currentTerm, success := true, lastLogIndex := k + 1 } :=
    result.2.2.2.2.trans (by rw [clippedFields.1])
  have raw
      : (Consensus.Model.Node.step (CCF.Capabilities.record q) q qs.consensus
          (.receive p (.appendEntriesRequest request))).run
          {}
        = some (res.1, { outgoing := [reply] }) := by
    change (handleAppendEntriesRequest (CCF.Capabilities.record q) q p observed request).run {} = _
    unfold handleAppendEntriesRequest
    dsimp only
    have agree
        : ¬(request.term < follower.currentTerm
            ∨ ¬appendEntryMatchesLog follower request) := by
      rw [fields.1]; exact not_or.mpr ⟨Nat.lt_irrefl _, fun h => h matchPrev⟩
    rw [ite_eq_right agree, ite_eq_right pass]
    have out : reply = ⟨q, p, .appendEntriesResponse res.2⟩ := by rw [replyEq]
    rw [out]
    rfl
  have shape : (clipped.log = leader.log.take k) ∨
      (clipped.log = qs.consensus.log ∧ clipped.isNewFollower = true ∧
        leader.log.take (k + 1) <+: qs.consensus.log) := by
    have commonEq := List.prefix_iff_eq_take.mp common
    rw [len] at commonEq
    have baseLog : base.log = qs.consensus.log := fields.2.1
    by_cases overlaps : k < base.log.length
    · by_cases aligned : (base.log[k]'overlaps).term = entry.term
      · have same : clipped = base := by unfold clipped; rw [(conflict.2 overlaps).1 aligned]
        have fresh : base.isNewFollower = true :=
          fields.2.2.2.resolve_right (Nat.ne_of_gt overlaps)
        refine .inr ⟨same ▸ baseLog, same ▸ fresh, ?_⟩
        let _ : Consensus.Proofs.Config.InitialConfiguration := ⟨config.initialConfiguration⟩
        obtain ⟨_, exec⟩ := Safety.exec_of_reachable (projected_reachable reach)
        have good := Safety.good_of_exec exec
        have bound : k < qs.consensus.log.length := baseLog ▸ overlaps
        have termEq : termAt leader.log (k + 1) = termAt qs.consensus.log (k + 1) := by
          rw [← baseLog]
          simp [termAt, entryAt?, List.getElem?_eq_getElem within,
            List.getElem?_eq_getElem overlaps]
          exact aligned.symm
        have eq := Safety.log_matching (fun h s ne => (good h s ne).anchor)
          (fun h s ne => (good h s ne).canon_mono) (node := p) (other := q)
          (first := ps.consensus) (second := qs.consensus)
          ⟨_, List.mem_cons_self, List.mem_map_of_mem (nodeState_member primary)⟩
          ⟨_, List.mem_cons_self, List.mem_map_of_mem (nodeState_member peer)⟩
          (index := k + 1) (Nat.succ_pos _) within bound termEq
        exact eq.symm ▸ List.take_prefix _ _
      · left
        unfold clipped
        rw [(conflict.2 overlaps).2 aligned]
        change base.log.take (k + 1 - 1) = _
        rw [Nat.add_sub_cancel, baseLog, ← commonEq]
    · left
      unfold clipped
      rw [conflict.1 (Nat.le_of_not_gt overlaps)]
      change base.log = _
      rw [commonEq, ← baseLog, List.take_of_length_le (Nat.le_of_not_gt overlaps)]
  have index : updated.sentIndex q = k + 1 := by simp [updated, CCF.Function.update]
  have eqTerm : res.1.currentTerm = leader.currentTerm := result.2.2.1.trans clippedFields.1
  refine ⟨res.1, raw, ?_⟩
  unfold Ready
  rw [index]
  rcases shape with short | ⟨same, fresh, ext⟩
  · have copied : res.1.log = leader.log.take (k + 1) := by
      rw [log, short, len, Nat.sub_self, List.drop_zero, List.take_succ_eq_append_getElem within]
    exact ⟨⟨result.2.1, copied ▸ List.prefix_refl _, Nat.le_of_eq eqTerm,
      .inr (.inr (by rw [copied, List.length_take, Nat.min_eq_left within]))⟩, .inr copied⟩
  · have enough := ext.length_le
    rw [List.length_take, Nat.min_eq_left within] at enough
    have kept : res.1.log = qs.consensus.log := by
      have empty : [entry].drop (qs.consensus.log.length - k) = [] := by
        apply List.drop_eq_nil_of_le
        change 1 ≤ qs.consensus.log.length - k
        exact Nat.le_sub_of_add_le (by rwa [Nat.add_comm])
      rw [log, same, empty, List.append_nil]
    exact ⟨⟨result.2.1, kept ▸ ext, Nat.le_of_eq eqTerm,
      .inr (.inl (result.2.2.2.1.trans fresh))⟩, .inl kept⟩

private theorem prepare_entry {config : Config} {state : State} {p q : NodeID}
    {ps qs : NodeState}
    (reach : (transitionSystem config).Reachable state)
    (primary : nodeState state p = some ps) (peer : nodeState state q = some qs)
    (running : ps.lifecycle = .running) (alive : qs.lifecycle = .running)
    (role : ps.consensus.role = .primary) (retired : ¬ps.consensus.isRetiredCommitted p)
    (member : q ∈ ps.consensus.activeMembers)
    (attested : (ps.speculativeView state.rolloutTxs).validAttestation q = true)
    (ready : Ready ps.consensus qs.consensus q)
    (within : ps.consensus.sentIndex q < ps.consensus.log.length)
    : ∃ actions mid ms,
        CCF.Execution.Run (transitionSystem config) state actions mid
        ∧ nodeState mid q = some ms
        ∧ ms.lifecycle = .running
        ∧ ms.consensus.log = qs.consensus.log
        ∧ Ready ps.consensus ms.consensus q
        ∧ mid.rolloutTxs = state.rolloutTxs
        ∧ (∀ n, n ≠ q → nodeState mid n = nodeState state n)
        ∧ ∀ key,
            (viewOfLog state.rolloutTxs
                (ps.consensus.log.take (ps.consensus.sentIndex q + 1))).phase
              = .active key
            → key ∈ ms.heldKeys := by
  classical
  let phase := (viewOfLog state.rolloutTxs
    (ps.consensus.log.take (ps.consensus.sentIndex q + 1))).phase
  by_cases ok : ∀ key, phase = .active key → key ∈ qs.heldKeys
  · exact ⟨[], state, qs, .nil _, peer, alive, rfl, ready, rfl, fun _ _ => rfl, ok⟩
  simp only [Classical.not_forall] at ok
  obtain ⟨key, active, missing⟩ := ok
  obtain ⟨lo, pref, term, retry⟩ := ready
  obtain ⟨actions, mid, ms, run, lookup, live, has, log, ci, current, fresh, store, other⟩ :=
    heartbeat_then_pull reach primary peer running alive role retired member attested missing term
      lo within pref active
  refine ⟨actions, mid, ms, run, lookup, live, log, ⟨ci, log ▸ pref, Nat.le_of_eq current, ?_⟩,
    store, other, ?_⟩
  · rcases retry with newer | new | empty
    · exact .inr (.inl (fresh (.inl newer)))
    · exact .inr (.inl (fresh (.inr new)))
    · exact .inr (.inr ((congrArg List.length log).trans empty))
  · intro k eq
    cases Phase.active.inj (active.symm.trans eq)
    exact has

private def replyAt (p q : NodeID) (term index : Nat) : Consensus.Model.Envelope :=
  ⟨q, p, .appendEntriesResponse { term, success := true, lastLogIndex := index }⟩

private def advanceCursor (ps : NodeState) (q : NodeID) (idx : Nat) : NodeState :=
  {
    ps with
      consensus :=
        {
          ps.consensus with
            sentIndex := CCF.Function.update ps.consensus.sentIndex q idx
        }
  }

private theorem forward_one {config : Config} {state : State} {p q : NodeID}
    {ps qs : NodeState}
    (reach : (transitionSystem config).Reachable state)
    (primary : nodeState state p = some ps) (peer : nodeState state q = some qs)
    (running : ps.lifecycle = .running) (alive : qs.lifecycle = .running)
    (role : ps.consensus.role = .primary) (retired : ¬ps.consensus.isRetiredCommitted p)
    (member : q ∈ ps.consensus.activeMembers.erase p)
    (attested : (ps.speculativeView state.rolloutTxs).validAttestation q = true)
    (ready : Ready ps.consensus qs.consensus q)
    (within : ps.consensus.sentIndex q < ps.consensus.log.length)
    : let k := ps.consensus.sentIndex q + 1
      ∃ actions final fs,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some (advanceCursor ps q k)
        ∧ nodeState final q = some fs
        ∧ fs.lifecycle = .running
        ∧ Ready (advanceCursor ps q k).consensus fs.consensus q
        ∧ (fs.consensus.log = qs.consensus.log
            ∨ (fs.consensus.log = ps.consensus.log.take k
                ∧ (k = ps.consensus.log.length
                    → ps.consensus.commitIndex ≤ fs.consensus.commitIndex)))
        ∧ replyAt p q ps.consensus.currentTerm k ∈ final.consensusNetwork
        ∧ final.rolloutTxs = state.rolloutTxs
        ∧ ∀ n, n ≠ p → n ≠ q → nodeState final n = nodeState state n := by
  intro endIndex
  obtain ⟨ne, active⟩ := CCF.Finset.mem_erase.mp member
  obtain ⟨actions, mid, ms, run, msFound, msLive, msLog, msReady, store, other, keys⟩ :=
    prepare_entry reach primary peer running alive role retired active attested ready within
  have midP := (other p ne.symm).trans primary
  have midReach := Liveness.Run.reachable reach run
  let k := ps.consensus.sentIndex q
  let request := makeAppendEntriesRequest ps.consensus q endIndex
  let env : Consensus.Model.Envelope := ⟨p, q, .appendEntriesRequest request⟩
  let output : Effects := { outgoing := [env] }
  let updated := advanceCursor ps q endIndex
  let sent := mid.applyNodeStep p updated output
  have raw : (Consensus.Model.Node.step (CCF.Capabilities.record p) p ps.consensus
      (.internal (.sendEntries q endIndex))).run {} =
      some (updated.consensus, { outgoing := [env] }) := by
    have eligible : q ∈ eligiblePeers ps.consensus p :=
      CCF.Finset.mem_erase.mpr ⟨ne, CCF.Finset.mem_union.mpr (.inl active)⟩
    have msg : messageEntries ps.consensus.log k endIndex = [ps.consensus.log[k]'within] := by
      unfold messageEntries endIndex k
      rw [List.drop_eq_getElem_cons within, Nat.add_sub_cancel_left]
      rfl
    have term : termAt ps.consensus.log endIndex = (ps.consensus.log[k]'within).term := by
      simp [termAt, entryAt?, endIndex, k, List.getElem?_eq_getElem within]
    change (sendEntries (CCF.Capabilities.record p) p ps.consensus q endIndex).run {} = _
    unfold sendEntries guard
    dsimp only
    split
    · rfl
    · rename_i blocked
      apply False.elim
      apply blocked
      refine ⟨role, eligible, Nat.le_succ _, within, ?_, .inl retired⟩
      change ((messageEntries ps.consensus.log k endIndex).all _) = _
      rw [msg, term]
      simp
  have send : step mid (.consensus (.local p (.sendEntries q endIndex))) = some sent :=
    stepNode_enabled (input := .consensus (.internal (.sendEntries q endIndex))) midP
      (consensus_result (txs := mid.rolloutTxs) running (by rfl) raw)
  obtain ⟨cs, taken, nextReady, shape⟩ := next_entry midReach midP msFound msReady within
  let after := { ms with consensus := cs }
  let response : Effects := { outgoing := [replyAt p q ps.consensus.currentTerm endIndex] }
  have sentQ : nodeState sent q = some ms := (nodeState_applyNodeStep_ne ne).trans msFound
  have sentP : nodeState sent p = some updated := nodeState_applyNodeStep_eq midP
  have txs : sent.rolloutTxs = state.rolloutTxs := (unchanged_rolloutTxs rfl).trans store
  have receiveRaw : Node.runLocalConsensus q ms (.receive p (.appendEntriesRequest request)) =
      some (after, response) := by
    simp [Node.runLocalConsensus, msLive, Bind.bind, guard, pure, request, endIndex, taken,
      after, response, replyAt]
  have enabled : Node.consensus sent.rolloutTxs q ms (.receive p (.appendEntriesRequest request)) =
      some (after, response) := by
    apply (appendEntries_enabled_iff receiveRaw).mpr
    intro key phase
    change (viewOfLog sent.rolloutTxs cs.log).phase = .active key at phase
    rw [txs] at phase
    rcases shape with same | copied
    · rw [same, ← store] at phase
      have held := running_holds_activated_key (node := q) midReach
        (by simp [nodeLifecycle, msFound, msLive]) (by rw [speculativeView_found msFound]; exact phase)
      simpa [nodeHeldKeys, msFound, after] using held
    · rw [copied] at phase
      exact keys key phase
  let final := afterDelivery sent env after response
  have queued : env ∈ sent.consensusNetwork := List.mem_append_right _ List.mem_cons_self
  have delivered : step sent (.consensus (.deliver env)) = some final :=
    deliver_exact queued sentQ enabled
  refine ⟨
    actions
    ++ [.consensus (.local p (.sendEntries q endIndex)), .consensus (.deliver env)],
    final,
    after,
    Liveness.Run.trans run (.cons send (.cons delivered (.nil _))),
    (deliver_lookup_other (env := env) (state := sent) (after := after)
      (effects := response) (other := p) ne.symm).trans
      sentP,
    deliver_lookup_self (env := env) sentQ,
    msLive,
    nextReady,
    ?_,
    List.mem_append_right _ List.mem_cons_self,
    ?_,
    ?_
  ⟩
  · by_cases same : cs.log = ms.consensus.log
    · exact .inl (same.trans msLog)
    have copied := shape.resolve_left same
    refine .inr ⟨copied, fun last => ?_⟩
    have frontier := commit_frontier reach primary
    have whole : cs.log = ps.consensus.log := by rw [copied, List.take_of_length_le (Nat.le_of_eq last.symm)]
    by_cases zero : ps.consensus.commitIndex = 0
    · exact zero ▸ Nat.zero_le _
    have len : ps.consensus.committedLog.length = ps.consensus.commitIndex := by
      rw [Consensus.Model.Node.NodeState.committedLog, List.length_take, Nat.min_eq_left frontier.1]
    have signed : isSignatureAt ps.consensus.committedLog ps.consensus.committedLog.length = true := by
      rw [len]
      exact Consensus.Proofs.Ledger.isSignatureAt_take_of_le (Nat.le_refl _)
        (frontier.2 (Nat.pos_of_ne_zero zero))
    have pref : ps.consensus.committedLog <+: after.consensus.log := by
      change _ <+: cs.log
      rw [whole]; exact List.take_prefix ..
    have adopted := changed_log_adopts_signed_prefix enabled same pref signed (Nat.le_of_eq len)
    have bound := adopted.length_le
    rw [len, Consensus.Model.Node.NodeState.committedLog, List.length_take] at bound
    exact Nat.le_trans bound (Nat.min_le_left ..)
  · simpa only [final, afterDelivery, State.applyNodeStep, State.updateNode, response,
      Option.toList_none, List.append_nil] using txs
  · intro n np nq
    exact (deliver_lookup_other (env := env) (state := sent) (after := after)
      (effects := response) (other := n) nq).trans
      ((nodeState_applyNodeStep_ne np).trans (other n nq))

private theorem forward_all {config : Config} {state : State} {p q : NodeID}
    {ps qs : NodeState}
    (reach : (transitionSystem config).Reachable state)
    (primary : nodeState state p = some ps) (peer : nodeState state q = some qs)
    (running : ps.lifecycle = .running) (alive : qs.lifecycle = .running)
    (role : ps.consensus.role = .primary) (retired : ¬ps.consensus.isRetiredCommitted p)
    (member : q ∈ ps.consensus.activeMembers.erase p)
    (attested : (ps.speculativeView state.rolloutTxs).validAttestation q = true)
    (ready : Ready ps.consensus qs.consensus q)
    (within : ps.consensus.sentIndex q < ps.consensus.log.length)
    (fresh : ¬ps.consensus.log <+: qs.consensus.log)
    : ∃ actions final fs,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some (advanceCursor ps q ps.consensus.log.length)
        ∧ nodeState final q = some fs
        ∧ fs.lifecycle = .running
        ∧ fs.consensus.log = ps.consensus.log
        ∧ ps.consensus.commitIndex ≤ fs.consensus.commitIndex
        ∧ fs.consensus.currentTerm ≤ ps.consensus.currentTerm
        ∧ replyAt p q ps.consensus.currentTerm ps.consensus.log.length
          ∈ final.consensusNetwork
        ∧ final.rolloutTxs = state.rolloutTxs
        ∧ ∀ n, n ≠ p → n ≠ q → nodeState final n = nodeState state n := by
  obtain ⟨actions, mid, ms, run, midP, midQ, msLive, midReady, shape, ack, txs, other⟩ :=
    forward_one reach primary peer running alive role retired member attested ready within
  let k := ps.consensus.sentIndex q + 1
  let updated := advanceCursor ps q k
  have sent : updated.consensus.sentIndex q = k := by
    simp [updated, advanceCursor, CCF.Function.update]
  rcases Nat.lt_or_eq_of_le (show k ≤ ps.consensus.log.length from within) with lt | eq
  · have more : updated.consensus.sentIndex q < updated.consensus.log.length := sent ▸ lt
    have attested' : (updated.speculativeView mid.rolloutTxs).validAttestation q = true := by
      rw [txs]
      exact attested
    have absent : ¬updated.consensus.log <+: ms.consensus.log := by
      intro h
      rcases shape with same | ⟨copied, _⟩
      · exact fresh (same ▸ h)
      · have bound := h.length_le
        rw [copied, List.length_take] at bound
        exact Nat.not_le_of_gt lt (Nat.le_trans bound (Nat.min_le_left ..))
    obtain ⟨tail, final, fs, done, lastP, lastQ, live, pref, ci, bound, reply, store, unchanged⟩ :=
      forward_all (Liveness.Run.reachable reach run) midP midQ running msLive role retired member
        attested' midReady more absent
    have twice : advanceCursor updated q updated.consensus.log.length =
        advanceCursor ps q ps.consensus.log.length := by
      have update : CCF.Function.update updated.consensus.sentIndex q updated.consensus.log.length =
          CCF.Function.update ps.consensus.sentIndex q ps.consensus.log.length := by
        funext n
        by_cases same : n = q <;> simp [updated, advanceCursor, CCF.Function.update, same]
      exact congrArg (fun f => { ps with consensus := { ps.consensus with sentIndex := f } }) update
    exact ⟨_, final, fs, Liveness.Run.trans run done, lastP.trans (congrArg some twice), lastQ,
      live, pref, ci, bound, reply, store.trans txs, fun n np nq => (unchanged n np nq).trans (other n np nq)⟩
  · have prefixLog : updated.consensus.log.take (updated.consensus.sentIndex q) <+:
        ms.consensus.log := midReady.2.1
    rw [sent, eq] at prefixLog
    have complete : ps.consensus.log <+: ms.consensus.log := by
      simpa only [updated, advanceCursor, List.take_length] using prefixLog
    change nodeState mid p = some (advanceCursor ps q k) at midP
    change replyAt p q ps.consensus.currentTerm k ∈ mid.consensusNetwork at ack
    rw [eq] at midP ack
    obtain ⟨copied, lower⟩ := shape.resolve_left (fun same => fresh (same ▸ complete))
    rw [List.take_of_length_le (Nat.le_of_eq eq.symm)] at copied
    exact ⟨
      actions,
      mid,
      ms,
      run,
      midP,
      midQ,
      msLive,
      copied,
      lower eq,
      midReady.2.2.1,
      ack,
      txs,
      other
    ⟩
termination_by ps.consensus.log.length - ps.consensus.sentIndex q
decreasing_by
  change updated.consensus.log.length - updated.consensus.sentIndex q < _
  rw [sent]
  change ps.consensus.log.length - (ps.consensus.sentIndex q + 1) < _
  omega

/-- Catch up one running peer to a fresh log tail. Keep the success response
queued until the primary is ready to advance its commit index. -/
theorem replicate_live_peer {config : Config} {state : State} {p q : NodeID}
    {ps qs : NodeState}
    (reach : (transitionSystem config).Reachable state)
    (primary : nodeState state p = some ps) (peer : nodeState state q = some qs)
    (running : ps.lifecycle = .running) (alive : qs.lifecycle = .running)
    (role : ps.consensus.role = .primary) (retired : ¬ps.consensus.isRetiredCommitted p)
    (member : q ∈ ps.consensus.activeMembers.erase p)
    (attested : (ps.speculativeView state.rolloutTxs).validAttestation q = true)
    (reset : ps.consensus.matchIndex q = 0)
    (lo : qs.consensus.commitIndex ≤ ps.consensus.sentIndex q)
    (hi : ps.consensus.sentIndex q ≤ ps.consensus.log.length)
    (term
      : qs.consensus.currentTerm < ps.consensus.currentTerm
        ∨ (qs.consensus.currentTerm = ps.consensus.currentTerm
            ∧ qs.consensus.isNewFollower = true))
    (extendsPeer : qs.consensus.committedLog <+: ps.consensus.log)
    (fresh : ¬ps.consensus.log <+: qs.consensus.log)
    : ∃ actions final fp fq,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some fp
        ∧ nodeState final q = some fq
        ∧ fp.lifecycle = .running
        ∧ fq.lifecycle = .running
        ∧ fp.consensus
          = {
            ps.consensus with
              sentIndex :=
                CCF.Function.update ps.consensus.sentIndex q ps.consensus.log.length
          }
        ∧ fq.consensus.log = ps.consensus.log
        ∧ ps.consensus.commitIndex ≤ fq.consensus.commitIndex
        ∧ fq.consensus.currentTerm ≤ ps.consensus.currentTerm
        ∧ (⟨
              q,
              p,
              .appendEntriesResponse
                {
                  term := ps.consensus.currentTerm,
                  success := true,
                  lastLogIndex := ps.consensus.log.length
                }
            ⟩
            : Consensus.Model.Envelope)
          ∈ final.consensusNetwork
        ∧ final.rolloutTxs = state.rolloutTxs
        ∧ ∀ n, n ≠ p → n ≠ q → nodeState final n = nodeState state n := by
  obtain ⟨actions, mid, mp, mq, run, atP, atQ, liveP, liveQ, store, other, update, log, _,
    current, low, high, shared⟩ :=
    backtrack_live_peer reach primary peer running alive role retired member reset lo hi term
      extendsPeer
  have pLog : mp.consensus.log = ps.consensus.log := congrArg (·.log) update
  have pTerm : mp.consensus.currentTerm = ps.consensus.currentTerm := congrArg (·.currentTerm) update
  have within : mp.consensus.sentIndex q < mp.consensus.log.length := by
    rw [pLog]
    apply Nat.lt_of_le_of_ne high
    intro eq
    rw [eq, List.take_length, log] at shared
    exact fresh shared
  have ready : Ready mp.consensus mq.consensus q := by
    refine ⟨low, by rw [pLog]; exact shared, ?_⟩
    rw [pTerm]
    rcases current with lt | ⟨eq, nf⟩
    · exact ⟨Nat.le_of_lt lt, .inl lt⟩
    · exact ⟨Nat.le_of_eq eq, .inr (.inl nf)⟩
  have role' : mp.consensus.role = .primary := (congrArg (·.role) update).trans role
  have retired' : ¬mp.consensus.isRetiredCommitted p := by rw [update]; exact retired
  have member' : q ∈ mp.consensus.activeMembers.erase p := by rw [update]; exact member
  have attested' : (mp.speculativeView mid.rolloutTxs).validAttestation q = true := by
    rw [Node.NodeState.speculativeView, store, pLog]
    exact attested
  obtain ⟨tail, final, fq, done, fpFound, fqFound, aliveQ, pref, ci, bound, queued, txs, unchanged⟩ :=
    forward_all (Liveness.Run.reachable reach run) atP atQ liveP liveQ role' retired' member'
      attested' ready within (by rw [pLog, log]; exact fresh)
  rw [pLog, pTerm] at queued
  refine ⟨
    _,
    final,
    _,
    fq,
    Liveness.Run.trans run done,
    fpFound,
    fqFound,
    liveP,
    aliveQ,
    ?_,
    pref.trans pLog,
    by rw [update] at ci; exact ci,
    by rw [pTerm] at bound; exact bound,
    queued,
    txs.trans store,
    fun n np nq => (unchanged n np nq).trans (other n np nq)
  ⟩
  simp only [advanceCursor]
  conv => lhs; rw [update]
  simp only
  congr 1
  funext n
  by_cases eq : n = q <;> simp [CCF.Function.update, eq]

end PqIdentity.Proofs
