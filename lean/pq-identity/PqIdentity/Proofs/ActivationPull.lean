module

public import PqIdentity.Model
public import PqIdentity.Proofs.FixedRun
public import CCF.Execution

import PqIdentity.Proofs.ActivationCommitment
import PqIdentity.Proofs.ActivationCustody
import all PqIdentity.Proofs.Election
import all PqIdentity.Proofs.Recoverability
import all Consensus.Proofs.Liveness.RetireConfirm
import all Consensus.Proofs.SafetyInvariant
import CCF.Proofs.Finset

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (NodeState Effects)
open Consensus.Model.Node hiding NodeID NodeState step

private theorem heartbeat_receive {config : Config} {state : State} {q p : NodeID}
    {qs : NodeState} {r : AppendEntriesRequest}
    (reach : (transitionSystem config).Reachable state)
    (found : nodeState state q = some qs) (running : qs.lifecycle = .running)
    (empty : r.entries = []) (current : qs.consensus.currentTerm ≤ r.term)
    (matched : appendEntryMatchesLog qs.consensus r)
    (low : qs.consensus.commitIndex ≤ r.prevLogIndex)
    : ∃ after effects,
        Node.consensus state.rolloutTxs q qs (.receive p (.appendEntriesRequest r))
          = some (after, effects)
        ∧ after.lifecycle = .running
        ∧ after.heldKeys = qs.heldKeys
        ∧ after.consensus.log = qs.consensus.log
        ∧ effects.rolloutTx = none
        ∧ after.consensus.currentTerm = r.term
        ∧ (qs.consensus.currentTerm < r.term ∨ qs.consensus.isNewFollower = true
            → after.consensus.isNewFollower = true)
        ∧ maxCommittableIndexUpTo qs.consensus.log (min r.primaryCommit r.prevLogIndex)
          ≤ after.consensus.commitIndex
        ∧ after.consensus.commitIndex ≤ r.prevLogIndex := by
  let observed := updateTerm qs.consensus r.term
  let follower := if r.term = observed.currentTerm ∧
      (observed.role = .candidate ∨ observed.role = .preVoteCandidate) then
    becomeAwareOfNewTerm observed r.term else observed
  have fields : follower.currentTerm = r.term ∧ follower.log = qs.consensus.log ∧
      follower.commitIndex = qs.consensus.commitIndex := by
    have term : observed.currentTerm = r.term := by
      unfold observed updateTerm
      split
      · rfl
      · omega
    unfold follower
    split <;> simp only [becomeAwareOfNewTerm, term, true_and] <;>
      unfold observed updateTerm <;> split <;> exact ⟨rfl, rfl⟩
  let base := { follower with primaryKnown := true }
  let result := handleAppendEntiresFromPrimary q base r
  let after := { qs with consensus := result.1 }
  let effects : Effects := { outgoing := [⟨q, p, .appendEntriesResponse result.2⟩] }
  have raw
      : (Consensus.Model.Node.step (CCF.Capabilities.record q) q qs.consensus
          (.receive p (.appendEntriesRequest r))).run
          {}
        = some (result.1, { outgoing := effects.outgoing }) := by
    have matches' : appendEntryMatchesLog follower r := by
      unfold appendEntryMatchesLog
      rw [fields.2.1]
      exact matched
    have conflict : firstTermConflictIndex base r = none := by
      simp [firstTermConflictIndex, empty]
    change (handleAppendEntriesRequest (CCF.Capabilities.record q) q p observed r).run {} = _
    unfold handleAppendEntriesRequest
    dsimp only
    have pass : ¬(r.term < follower.currentTerm ∨ ¬appendEntryMatchesLog follower r) := by
      simp [fields.1, matches']
    rw [ite_eq_right pass]
    have proceed : ¬(r.prevLogIndex < base.commitIndex ∨
        ((firstTermConflictIndex base r).isSome ∧ !base.isNewFollower)) := by
      rw [conflict]
      simp [base, fields.2.2, low]
    rw [ite_eq_right proceed, conflict]
    rfl
  have ran : Node.runLocalConsensus q qs (.receive p (.appendEntriesRequest r))
      = some (after, effects) := by
    simp [Node.runLocalConsensus, guard, running, Bind.bind, pure, raw, after, effects]
  let limit := min r.primaryCommit r.prevLogIndex
  have resultEq : result.1 = base.recordCommit q
      (max base.commitIndex (maxCommittableIndexUpTo base.log limit)) := by
    simp [result, handleAppendEntiresFromPrimary, empty, limit]
  have info := recordCommit_fields q base
    (max base.commitIndex (maxCommittableIndexUpTo base.log limit))
  have log : after.consensus.log = qs.consensus.log := by
    change result.1.log = _
    rw [resultEq, info.1]
    exact fields.2.1
  have retry : after.consensus.currentTerm = r.term ∧
      (qs.consensus.currentTerm < r.term ∨ qs.consensus.isNewFollower = true →
        after.consensus.isNewFollower = true) := by
    have fresh : qs.consensus.currentTerm < r.term ∨ qs.consensus.isNewFollower = true →
        follower.isNewFollower = true := by
      intro h
      unfold follower
      split
      · rfl
      · unfold observed updateTerm
        split
        · rfl
        · exact h.resolve_left (by assumption)
    change result.1.currentTerm = _ ∧ (_ → result.1.isNewFollower = true)
    rw [resultEq]
    unfold Consensus.Model.Node.NodeState.recordCommit
    dsimp only
    split <;> exact ⟨fields.1, fresh⟩
  refine ⟨after, effects, (appendEntries_enabled_iff ran).mpr ?_, running, rfl, log, rfl,
    retry.1, retry.2, ?_⟩
  · intro key active
    rw [Node.NodeState.speculativeView, log] at active
    have held := running_holds_activated_key (node := q) reach
      (by simp [nodeLifecycle, found, running]) (by rw [speculativeView_found found]; exact active)
    simpa [nodeHeldKeys, found, after] using held
  · change _ ≤ result.1.commitIndex ∧ result.1.commitIndex ≤ _
    rw [resultEq, info.2]
    simp only [base, fields.2.1, fields.2.2]
    exact ⟨Nat.le_max_right .., Nat.max_le.mpr ⟨low,
      Nat.le_trans (Consensus.Proofs.Ledger.maxCommittableIndexBounded _)
        (Nat.le_trans (List.length_take_le _ _) (Nat.min_le_right ..))⟩⟩

private theorem heartbeat_send {state : State} {p q : NodeID} {ps : NodeState}
    (found : nodeState state p = some ps) (running : ps.lifecycle = .running)
    (role : ps.consensus.role = .primary) (retired : ¬ps.consensus.isRetiredCommitted p)
    (peer : q ∈ eligiblePeers ps.consensus p)
    (within : ps.consensus.sentIndex q ≤ ps.consensus.log.length)
    : let k := ps.consensus.sentIndex q
      let r := makeAppendEntriesRequest ps.consensus q k
      let effects : Effects := { outgoing := [⟨p, q, .appendEntriesRequest r⟩] }
      step state (.consensus (.local p (.sendEntries q k)))
      = some (state.applyNodeStep p ps effects) := by
  intro k r effects
  have update : CCF.Function.update ps.consensus.sentIndex q k = ps.consensus.sentIndex := by
    funext x
    unfold CCF.Function.update
    split <;> simp_all [k]
  have raw : (Consensus.Model.Node.step (CCF.Capabilities.record p) p ps.consensus
      (.internal (.sendEntries q k))).run {} =
      some (ps.consensus, { outgoing := effects.outgoing }) := by
    change (sendEntries (CCF.Capabilities.record p) p ps.consensus q k).run {} = _
    unfold sendEntries guard
    dsimp only
    have unchanged : { ps.consensus with
        sentIndex := CCF.Function.update ps.consensus.sentIndex q k } = ps.consensus := by
      rw [update]
    rw [unchanged]
    split
    · rfl
    · rename_i blocked
      exact (blocked ⟨role, peer, Nat.le_refl _, within,
        by simp [messageEntries, k], .inl retired⟩).elim
  exact stepNode_enabled (input := .consensus (.internal (.sendEntries q k))) found
    (consensus_result (txs := state.rolloutTxs) running (by rfl) raw)

/-- At the last matching index before activation a heartbeat suffices, even if
the recipient has a longer, divergent suffix. It advertises the distributing
signature without sending any activation entry or advancing the send cursor. -/
theorem heartbeat_then_pull {config : Config} {state : State} {p q : NodeID}
    {ps qs : NodeState} {key : KeyId}
    (reach : (transitionSystem config).Reachable state)
    (primary : nodeState state p = some ps) (recipient : nodeState state q = some qs)
    (running : ps.lifecycle = .running) (alive : qs.lifecycle = .running)
    (role : ps.consensus.role = .primary) (retired : ¬ps.consensus.isRetiredCommitted p)
    (member : q ∈ ps.consensus.activeMembers)
    (attested : (ps.speculativeView state.rolloutTxs).validAttestation q = true)
    (missing : key ∉ qs.heldKeys)
    (current : qs.consensus.currentTerm ≤ ps.consensus.currentTerm)
    (low : qs.consensus.commitIndex ≤ ps.consensus.sentIndex q)
    (within : ps.consensus.sentIndex q < ps.consensus.log.length)
    (common : ps.consensus.log.take (ps.consensus.sentIndex q) <+: qs.consensus.log)
    (activation
      : (viewOfLog state.rolloutTxs
          (ps.consensus.log.take (ps.consensus.sentIndex q + 1))).phase
        = .active key)
    : ∃ actions final fs,
        FixedRun config state actions final
        ∧ nodeState final q = some fs
        ∧ fs.lifecycle = .running
        ∧ key ∈ fs.heldKeys
        ∧ fs.consensus.log = qs.consensus.log
        ∧ fs.consensus.commitIndex ≤ ps.consensus.sentIndex q
        ∧ fs.consensus.currentTerm = ps.consensus.currentTerm
        ∧ (qs.consensus.currentTerm < ps.consensus.currentTerm
              ∨ qs.consensus.isNewFollower = true
            → fs.consensus.isNewFollower = true)
        ∧ final.rolloutTxs = state.rolloutTxs
        ∧ ∀ other, other ≠ q → nodeState final other = nodeState state other := by
  let k := ps.consensus.sentIndex q
  let r := makeAppendEntriesRequest ps.consensus q k
  let e : Consensus.Model.Envelope := ⟨p, q, .appendEntriesRequest r⟩
  let output : Effects := { outgoing := [e] }
  let sent := state.applyNodeStep p ps output
  have active := active_phase_of_prefix (List.take_prefix _ _) activation
  have held : key ∈ ps.heldKeys := by
    have h := running_holds_activated_key (node := p) reach
      (by simp [nodeLifecycle, primary, running]) (by rw [speculativeView_found primary]; exact active)
    simpa [nodeHeldKeys, primary] using h
  have distinct : q ≠ p := by
    intro eq
    subst q
    exact missing ((Option.some.inj (primary.symm.trans recipient)) ▸ held)
  have peer : q ∈ eligiblePeers ps.consensus p :=
    CCF.Finset.mem_erase.mpr ⟨distinct, CCF.Finset.mem_union.mpr (.inl member)⟩
  have send : step state (.consensus (.local p (.sendEntries q k))) = some sent :=
    heartbeat_send primary running role retired peer (Nat.le_of_lt within)
  have reachSent : (transitionSystem config).Reachable sent :=
    .step (action := .consensus (.local p (.sendEntries q k))) reach send
  have sentQ : nodeState sent q = some qs := (unchanged_lookup primary q).trans recipient
  have sentP : nodeState sent p = some ps := (unchanged_lookup primary p).trans primary
  have length : (ps.consensus.log.take k).length = k :=
    (List.length_take ..).trans (Nat.min_eq_left (Nat.le_of_lt within))
  have matches' : appendEntryMatchesLog qs.consensus r := by
    have le : k ≤ (ps.consensus.log.take k).length := Nat.le_of_eq length.symm
    exact ⟨Nat.le_trans le common.length_le,
      (Consensus.Proofs.Safety.termAt_of_prefix common le).trans
        (Consensus.Proofs.Safety.termAt_of_prefix (List.take_prefix _ _) le).symm⟩
  obtain ⟨after, effects, received, live, keys, log, noTx, term, fresh, lower, upper⟩ :=
    heartbeat_receive (p := p) (r := r) reachSent sentQ alive
      (by simp [r, makeAppendEntriesRequest, messageEntries, k]) current matches' low
  let mid := afterDelivery sent e after effects
  have queued : e ∈ sent.consensusNetwork := List.mem_append_right _ List.mem_cons_self
  have deliver : step sent (.consensus (.deliver e)) = some mid :=
    deliver_exact queued sentQ received
  have midP : nodeState mid p = some ps :=
    (deliver_lookup_other (env := e) (after := after) (effects := effects)
      (state := sent) (other := p) distinct.symm).trans sentP
  have midQ : nodeState mid q = some after := deliver_lookup_self (env := e) sentQ
  have store : mid.rolloutTxs = state.rolloutTxs := by
    simp [mid, afterDelivery, sent, output, State.applyNodeStep, State.updateNode, noTx]
  obtain ⟨part, pref, sig, dist⟩ := activation_committed_prefix reach primary active
  have partLog := pref.trans (List.take_prefix _ _)
  have before : part.length ≤ k := by
    by_cases le : k + 1 ≤ part.length
    · have sub : ps.consensus.log.take (k + 1) <+: part := by
        rw [List.prefix_iff_eq_take.mp partLog]
        exact List.take_prefix_take_left le
      have clash := active_phase_of_prefix sub activation
      rw [dist] at clash
      contradiction
    · omega
  have partQ : part <+: qs.consensus.log := by
    rw [List.prefix_iff_eq_take.mp partLog]
    exact (List.take_prefix_take_left before).trans common
  have learnt : part.length ≤ after.consensus.commitIndex :=
    Nat.le_trans (Consensus.Proofs.Liveness.maxCommittableIndexUpTo_ge_of_sig
      (Nat.le_min.mpr ⟨Nat.le_trans pref.length_le (List.length_take_le _ _), before⟩)
      (fun _ => Consensus.Proofs.Ledger.isSignatureAt_of_prefix partQ sig)) lower
  have receiverKey : Node.rolloutKey (after.committedView mid.rolloutTxs).phase = some key := by
    rw [store]
    apply rollout_key_between reach primary active dist
    · unfold Consensus.Model.Node.NodeState.committedLog
      rw [log, List.prefix_iff_eq_take.mp partQ]
      exact List.take_prefix_take_left learnt
    · unfold Consensus.Model.Node.NodeState.committedLog
      rw [log]
      have eq := List.prefix_iff_eq_take.mp common
      rw [length] at eq
      exact (List.take_prefix_take_left upper).trans
        (eq ▸ (List.take_prefix k ps.consensus.log))
  obtain ⟨final, run, _, installed, txs, others⟩ := pull_installs_committed_key (config := config)
    midP midQ running live (store ▸ activated_rollout_key reach primary active) receiverKey
    held (keys ▸ missing) member (store ▸ attested)
  refine ⟨
    [
      .consensus (.local p (.sendEntries q k)),
      .consensus (.deliver e),
      .pull q p .hybrid,
      .deliver ⟨p, q, key, .hybrid⟩
    ],
    final,
    _,
    ⟨.cons send (.cons deliver run), by simp [Properties.NoReconfiguration]⟩,
    installed,
    live,
    List.mem_cons_self,
    log,
    upper,
    term,
    fresh,
    txs.trans store,
    ?_
  ⟩
  intro other ne
  rw [others other ne]
  exact (deliver_lookup_other (env := e) (after := after) (effects := effects)
    (state := sent) (other := other) ne).trans (unchanged_lookup primary other)

end PqIdentity.Proofs
