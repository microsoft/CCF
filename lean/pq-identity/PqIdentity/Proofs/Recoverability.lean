module

public import PqIdentity.Proofs.Steps
public import CCF.Execution

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (Effects KeyExchangeGroup Message NodeState)
open Consensus.Model.Node (AppendEntriesRequest Entry)

theorem active_phase_of_prefix {txs : List TxPayload} {prefixLog log : List Entry}
    {key : KeyId} (prefixOf : prefixLog <+: log)
    (active : (viewOfLog txs prefixLog).phase = .active key)
    : (viewOfLog txs log).phase = .active key := by
  obtain ⟨suffix, rfl⟩ := prefixOf
  change (tablesOfLog txs prefixLog).phase = .active key at active
  change (tablesOfLog txs (prefixLog ++ suffix)).phase = .active key
  unfold tablesOfLog at active ⊢
  rw [List.foldl_append]
  refine List.foldlRecOn
    (motive := fun tables : RolloutTables => tables.phase = .active key) _ _ active ?_
  intro tables held entry _
  have stay (payload : TxPayload) :
      ((tables.apply payload).getD tables).phase = .active key := by
    cases payload <;> simp [RolloutTables.apply, held]
  obtain ⟨_, content⟩ := entry
  cases content with
  | signature => exact held
  | transaction req metadata =>
      change (if isRolloutReqId req = true then
        (txs[rolloutSlot req]?.bind tables.apply).getD tables else tables).phase = .active key
      by_cases rollout : isRolloutReqId req = true
      · rw [ite_eq_left rollout]
        cases txs[rolloutSlot req]? with
        | none => exact held
        | some payload => exact stay payload
      · simpa only [ite_eq_right rollout] using held

/-- Once local consensus has computed the result of an AppendEntries delivery, the
rollout gate checks that result, not the incoming packet in isolation. -/
theorem appendEntries_enabled_iff {txs : List TxPayload} {self source : NodeID}
    {before after : NodeState} {request : AppendEntriesRequest} {effects : Effects}
    (ran
      : Node.runLocalConsensus self before
          (.receive source (.appendEntriesRequest request))
        = some (after, effects))
    : Node.consensus txs self before (.receive source (.appendEntriesRequest request))
        = some (after, effects)
      ↔ ∀ key,
          (after.speculativeView txs).phase = .active key -> key ∈ after.heldKeys := by
  simp only [Node.consensus, Bind.bind, Option.bind, pure, ran, guard, failure]
  cases phase : (after.speculativeView txs).phase
  · simp [Node.lacksActivatedKey, phase]
  · simp [Node.lacksActivatedKey, phase]
  · rename_i key
    by_cases held : key ∈ after.heldKeys <;> simp [Node.lacksActivatedKey, phase, held]

/-- An active snapshot carries the same key as the responder's full log. If the
responder satisfies key custody, the successful join installs that key. -/
theorem join_installs_active_snapshot_key {txs : List TxPayload}
    {responder joiner : NodeID} {before joinBefore after : NodeState}
    {response effects : Effects} {group : KeyExchangeGroup} {index : Nat} {key : KeyId}
    {entries : List Entry}
    (served
      : Node.step txs responder before (.serveJoin joiner group index)
        = some (before, response))
    (snapshot : response.snapshot = some entries)
    (joined
      : Node.step txs joiner joinBefore
          (.initAsJoiner entries (response.keyMessage.map (·.key)))
        = some (after, effects))
    (active : (viewOfLog txs entries).phase = .active key)
    (custody
      : ∀ key, (before.speculativeView txs).phase = .active key -> key ∈ before.heldKeys)
    : key ∈ after.heldKeys := by
  obtain ⟨_, _, _, snap, bound⟩ := serveJoin_snapshot served
  have eq := Option.some.inj (snapshot.symm.trans snap)
  subst entries
  have committed : (before.committedView txs).phase = .active key :=
    active_phase_of_prefix (List.take_prefix_take_left bound) active
  have full : (before.speculativeView txs).phase = .active key :=
    active_phase_of_prefix (List.take_prefix _ _) active
  have held := custody key full
  simp [Node.step, Node.serveJoin, Node.rolloutKey, committed, held, Bind.bind,
    guard, pure, failure] at served
  have exported : response.keyMessage.map (·.key) = some key := by
    grind
  simp only [exported, Node.step, Node.initAsJoiner, Bind.bind, Option.bind_eq_some_iff,
    Option.some.injEq, Prod.mk.injEq, Prod.exists, pure, guard, failure] at joined
  grind

/-- Once a recipient learns the committed key, an eligible hybrid pull and delivery suffice
to install it. Neither action runs consensus or requires a new join. -/
theorem pull_installs_committed_key {config : Config} {state : State}
    {holder recipient : NodeID} {sender receiver : NodeState} {key : KeyId}
    (senderFound : nodeState state holder = some sender)
    (receiverFound : nodeState state recipient = some receiver)
    (senderRunning : sender.lifecycle = .running)
    (receiverRunning : receiver.lifecycle = .running)
    (senderKey : Node.rolloutKey (sender.committedView state.rolloutTxs).phase = some key)
    (receiverKey
      : Node.rolloutKey (receiver.committedView state.rolloutTxs).phase = some key)
    (held : key ∈ sender.heldKeys)
    (missing : key ∉ receiver.heldKeys)
    (member : recipient ∈ sender.consensus.activeMembers)
    (attested
      : (sender.speculativeView state.rolloutTxs).validAttestation recipient = true)
    : ∃ final,
        CCF.Execution.Run (transitionSystem config) state
          [.pull recipient holder .hybrid, .deliver ⟨holder, recipient, key, .hybrid⟩]
          final
        ∧ key ∈ nodeHeldKeys final recipient
        ∧ nodeState final recipient
          = some { receiver with heldKeys := key :: receiver.heldKeys }
        ∧ final.rolloutTxs = state.rolloutTxs
        ∧ ∀ other, other ≠ recipient → nodeState final other = nodeState state other := by
  let message : Message := ⟨holder, recipient, key, .hybrid⟩
  let effects : Effects := { keyMessage := some message }
  let requested := state.applyNodeStep recipient receiver {}
  let sent := requested.applyNodeStep holder sender effects
  have asked : stepNode state recipient .requestKey = some (requested, {}) := by
    simp [stepNode, receiverFound, Node.step, Node.requestKey, receiverRunning,
      receiverKey, missing, requested, Bind.bind, pure, guard]
  have senderStill : nodeState requested holder = some sender :=
    (unchanged_lookup (effects := {}) receiverFound holder).trans senderFound
  have requestTxs : requested.rolloutTxs = state.rolloutTxs :=
    unchanged_rolloutTxs (effects := {}) rfl
  have served :
      stepNode requested holder (.servePull recipient .hybrid) = some (sent, effects) := by
    simp [stepNode, senderStill, Node.step, Node.servePull, senderRunning, requestTxs,
      senderKey, held, member, attested, effects, message, sent, Bind.bind, pure, guard]
  have pulled : step state (.pull recipient holder .hybrid) = some sent := by
    simp [step, Bind.bind, asked, served]
  have receiverStill : nodeState sent recipient = some receiver :=
    (unchanged_lookup senderStill recipient).trans
      ((unchanged_lookup (effects := {}) receiverFound recipient).trans receiverFound)
  have sentTxs : sent.rolloutTxs = state.rolloutTxs :=
    (unchanged_rolloutTxs (effects := effects) rfl).trans requestTxs
  have queued : message ∈ sent.messages := by
    simp [sent, State.applyNodeStep, State.updateNode, effects]
  let installed := { receiver with heldKeys := key :: receiver.heldKeys }
  have install : Node.step sent.rolloutTxs recipient receiver (.receiveKey message) =
      some (installed, {}) := by
    simp [Node.step, Node.receiveKey, receiverRunning, sentTxs, receiverKey, missing,
      message, installed, Bind.bind, pure, guard]
  have delivered : step sent (.deliver message) =
      some (sent.applyNodeStep recipient installed {}) := by
    simpa [step, Bind.bind, guard, pure, queued, message]
      using stepNode_enabled receiverStill install
  refine ⟨
    _,
    .cons pulled (.cons delivered (.nil _)),
    ?_,
    nodeState_applyNodeStep_eq receiverStill,
    (unchanged_rolloutTxs rfl).trans sentTxs,
    ?_
  ⟩
  · simp [nodeHeldKeys, nodeState_applyNodeStep_eq (effects := {}) receiverStill, installed]
  · intro other ne
    rw [nodeState_applyNodeStep_ne ne, unchanged_lookup senderStill, unchanged_lookup receiverFound]

section BoundedAppend

open Consensus.Model.Node (handleAppendEntiresFromPrimary maxCommittableIndexUpTo termAt)

private theorem recordCommit_fields (self : NodeID)
    (state : Consensus.Model.Node.NodeState) (index : Nat)
    : (state.recordCommit self index).log = state.log
      ∧ (state.recordCommit self index).commitIndex = index := by
  unfold Consensus.Model.Node.NodeState.recordCommit
  dsimp only
  split <;> exact ⟨rfl, rfl⟩

private theorem appendFromPrimary_fields (self : NodeID)
    (state : Consensus.Model.Node.NodeState) (request : AppendEntriesRequest)
    : let limit :=
        min request.primaryCommit (request.prevLogIndex + request.entries.length)
      let out := (handleAppendEntiresFromPrimary self state request).1
      out.log
        = state.log ++ request.entries.drop (state.log.length - request.prevLogIndex)
      ∧ maxCommittableIndexUpTo out.log limit ≤ out.commitIndex := by
  let limit := min request.primaryCommit (request.prevLogIndex + request.entries.length)
  let commit (s : Consensus.Model.Node.NodeState) :=
    s.recordCommit self (max s.commitIndex (maxCommittableIndexUpTo s.log limit))
  let append (s : Consensus.Model.Node.NodeState) (entry : Entry) :=
    let s := { s with log := s.log ++ [entry] }
    if entry.content.isSignature then commit s else s
  have appendLog (s : Consensus.Model.Node.NodeState) (entry : Entry) :
      (append s entry).log = s.log ++ [entry] := by
    unfold append
    dsimp only
    split
    · exact (recordCommit_fields self _ _).1
    · rfl
  have foldLog (entries : List Entry) (s : Consensus.Model.Node.NodeState) :
      (entries.foldl append s).log = s.log ++ entries := by
    induction entries generalizing s with
    | nil => simp
    | cons entry entries ih =>
        rw [List.foldl_cons, ih, appendLog]
        simp
  let appended := (request.entries.drop (state.log.length - request.prevLogIndex)).foldl
    append state
  change (commit appended).log = _ ∧
    maxCommittableIndexUpTo (commit appended).log limit ≤ (commit appended).commitIndex
  have fields := recordCommit_fields self appended
    (max appended.commitIndex (maxCommittableIndexUpTo appended.log limit))
  change (commit appended).log = appended.log ∧
    (commit appended).commitIndex = _ at fields
  rw [fields.1, fields.2]
  exact ⟨foldLog _ _, Nat.le_max_right ..⟩

/-- A same-term batch beginning at a running follower's matching log end can teach the
commitment without sending activation. The advertised commit frontier must cover the
batch's final signature. -/
theorem matched_batch_learns_commitment {txs : List TxPayload} {self source : NodeID}
    {before : NodeState} {request : AppendEntriesRequest} {key : KeyId}
    (running : before.lifecycle = .running)
    (follower : before.consensus.role = .follower)
    (term : request.term = before.consensus.currentTerm)
    (index : request.prevLogIndex = before.consensus.log.length)
    (logTerm : request.prevLogTerm = termAt before.consensus.log request.prevLogIndex)
    (frontier : before.consensus.commitIndex ≤ request.prevLogIndex)
    (covered
      : (before.consensus.log ++ request.entries).length
        ≤ maxCommittableIndexUpTo (before.consensus.log ++ request.entries)
            (min request.primaryCommit (request.prevLogIndex + request.entries.length)))
    (distributing
      : (viewOfLog txs (before.consensus.log ++ request.entries)).phase
        = .distributing key)
    : ∃ after effects,
        Node.consensus txs self before (.receive source (.appendEntriesRequest request))
          = some (after, effects)
        ∧ (after.committedView txs).phase = .distributing key := by
  let base := { before.consensus with primaryKnown := true }
  let response := handleAppendEntiresFromPrimary self base request
  let after := { before with consensus := response.1 }
  let effects : Effects := {
    outgoing := [⟨self, source, .appendEntriesResponse response.2⟩]
  }
  have fields := appendFromPrimary_fields self base request
  have log : after.consensus.log = before.consensus.log ++ request.entries := by
    simpa [after, response, base, index] using fields.1
  have commit : after.consensus.log.length ≤ after.consensus.commitIndex := by
    have bound := fields.2
    change maxCommittableIndexUpTo after.consensus.log _ ≤ after.consensus.commitIndex at bound
    rw [log] at bound ⊢
    exact Nat.le_trans covered bound
  have ran : Node.runLocalConsensus self before
      (.receive source (.appendEntriesRequest request)) = some (after, effects) := by
    have within : ¬before.consensus.log.length < before.consensus.commitIndex :=
      Nat.not_lt.mpr (index ▸ frontier)
    simp [Node.runLocalConsensus, running, Consensus.Model.Node.step,
      Consensus.Model.Node.receive, Consensus.Model.Node.observeTerm,
      Consensus.Model.Node.Message.term, Consensus.Model.Node.updateTerm,
      Consensus.Model.Node.handleAppendEntriesRequest, Consensus.Model.Node.firstTermConflictIndex,
      follower, term, index, logTerm, within, base, response, after, effects,
      CCF.Capabilities.record, Bind.bind, StateT.run, pure, guard, modify] <;> rfl
  have noActivation : ∀ k, (after.speculativeView txs).phase = .active k ->
      k ∈ after.heldKeys := by
    simp [Node.NodeState.speculativeView, log, distributing]
  refine ⟨_, _, (appendEntries_enabled_iff ran).mpr noActivation, ?_⟩
  change (viewOfLog txs (after.consensus.log.take after.consensus.commitIndex)).phase = _
  rwa [List.take_of_length_le commit, log]

/-- Delivering a queued, aligned batch ending at the commitment lets a keyless recipient
catch up and pull the key, even though a batch through activation could be refused. -/
theorem matched_batch_then_pull {config : Config} {state : State}
    {holder recipient : NodeID} {sender receiver : NodeState}
    {request : AppendEntriesRequest} {key : KeyId}
    (senderFound : nodeState state holder = some sender)
    (receiverFound : nodeState state recipient = some receiver)
    (senderRunning : sender.lifecycle = .running)
    (receiverRunning : receiver.lifecycle = .running)
    (senderKey : Node.rolloutKey (sender.committedView state.rolloutTxs).phase = some key)
    (held : key ∈ sender.heldKeys)
    (missing : key ∉ receiver.heldKeys)
    (member : recipient ∈ sender.consensus.activeMembers)
    (attested
      : (sender.speculativeView state.rolloutTxs).validAttestation recipient = true)
    (queued
      : (⟨holder, recipient, .appendEntriesRequest request⟩ : Consensus.Model.Envelope)
        ∈ state.consensusNetwork)
    (follower : receiver.consensus.role = .follower)
    (term : request.term = receiver.consensus.currentTerm)
    (index : request.prevLogIndex = receiver.consensus.log.length)
    (logTerm : request.prevLogTerm = termAt receiver.consensus.log request.prevLogIndex)
    (frontier : receiver.consensus.commitIndex ≤ request.prevLogIndex)
    (covered
      : (receiver.consensus.log ++ request.entries).length
        ≤ maxCommittableIndexUpTo (receiver.consensus.log ++ request.entries)
            (min request.primaryCommit (request.prevLogIndex + request.entries.length)))
    (distributing
      : (viewOfLog state.rolloutTxs (receiver.consensus.log ++ request.entries)).phase
        = .distributing key)
    : ∃ final,
        CCF.Execution.Run (transitionSystem config) state
          [
            .consensus (.deliver ⟨holder, recipient, .appendEntriesRequest request⟩),
            .pull recipient holder .hybrid,
            .deliver ⟨holder, recipient, key, .hybrid⟩
          ] final
        ∧ key ∈ nodeHeldKeys final recipient := by
  obtain ⟨after, effects, enabled, phase⟩ := matched_batch_learns_commitment
    (self := recipient) (source := holder) receiverRunning follower term index logTerm
    frontier covered distributing
  have localRan := (consensus_eq_some enabled).2
  obtain ⟨_, _, _, afterEq, effectsEq⟩ := localConsensus_eq_some localRan
  have distinct : holder ≠ recipient := by
    intro eq
    subst holder
    have same := Option.some.inj (senderFound.symm.trans receiverFound)
    exact missing (same ▸ held)
  let packet : Consensus.Model.Envelope := ⟨holder, recipient, .appendEntriesRequest request⟩
  let dequeued := {
    state with
      consensusNetwork := CCF.MultiNodeTransitionSystem.removeOne packet state.consensusNetwork
  }
  let mid := dequeued.applyNodeStep recipient after effects
  have ran : Node.step dequeued.rolloutTxs recipient receiver
      (.consensus (.receive holder (.appendEntriesRequest request))) = some (after, effects) :=
    enabled
  have delivered : step state (.consensus (.deliver packet)) = some mid := by
    simpa [step, packet, Bind.bind, guard, pure, queued, dequeued, mid]
      using stepNode_enabled (state := dequeued) receiverFound ran
  have sameTxs : mid.rolloutTxs = state.rolloutTxs :=
    unchanged_rolloutTxs (state := dequeued) (by simp [effectsEq])
  have requester := nodeState_applyNodeStep_eq
    (state := dequeued) (effects := effects) (after := after) receiverFound
  have responder : nodeState mid holder = some sender :=
    (nodeState_applyNodeStep_ne (state := dequeued) (after := after)
      (effects := effects) distinct).trans senderFound
  have receiverPhase : Node.rolloutKey (after.committedView mid.rolloutTxs).phase = some key := by
    rw [sameTxs, phase]
    rfl
  obtain ⟨final, rest, installed, _⟩ := pull_installs_committed_key responder requester senderRunning
    (afterEq ▸ receiverRunning) (sameTxs ▸ senderKey) receiverPhase held (afterEq ▸ missing)
    member (sameTxs ▸ attested)
  exact ⟨final, .cons delivered rest, installed⟩

end BoundedAppend

end PqIdentity.Proofs
