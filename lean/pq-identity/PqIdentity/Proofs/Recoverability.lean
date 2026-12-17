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

private theorem recordCommit_fields (self : NodeID)
    (state : Consensus.Model.Node.NodeState) (index : Nat)
    : (state.recordCommit self index).log = state.log
      ∧ (state.recordCommit self index).commitIndex = index := by
  unfold Consensus.Model.Node.NodeState.recordCommit
  dsimp only
  split <;> exact ⟨rfl, rfl⟩

end PqIdentity.Proofs
