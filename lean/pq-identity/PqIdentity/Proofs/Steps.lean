module

public import PqIdentity.Proofs.Local

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (Effects Input Message NodeState)

theorem stepNode_enabled {state : State} {node : NodeID} {input : Input}
    {before after : NodeState} {effects : Effects}
    (found : nodeState state node = some before)
    (ran : Node.step state.rolloutTxs node before input = some (after, effects))
    : (stepNode state node input).map Prod.fst
      = some (state.applyNodeStep node after effects) := by
  simp [stepNode, found, ran]

theorem unchanged_lookup {state : State} {node : NodeID} {before : NodeState}
    {effects : Effects} (found : nodeState state node = some before) (other : NodeID)
    : nodeState (state.applyNodeStep node before effects) other
      = nodeState state other := by
  by_cases eq : other = node
  · subst other
    rw [nodeState_applyNodeStep_eq (effects := effects) found, found]
  · exact nodeState_applyNodeStep_ne (state := state) (after := before) (effects := effects) eq

theorem unchanged_rolloutTxs {state : State} {node : NodeID} {after : NodeState}
    {effects : Effects} (noTx : effects.rolloutTx = none)
    : (state.applyNodeStep node after effects).rolloutTxs = state.rolloutTxs := by
  simp [State.applyNodeStep, State.updateNode, noTx]

theorem unchanged_committedView {state : State} {node other : NodeID} {before : NodeState}
    {effects : Effects} (found : nodeState state node = some before)
    (noTx : effects.rolloutTx = none)
    : committedView (state.applyNodeStep node before effects) other
      = committedView state other := by
  simp only [committedView, unchanged_lookup found, unchanged_rolloutTxs noTx]

private theorem messages_apply {state : State} {node : NodeID} {before after : NodeState}
    {input : Input} {effects : Effects} (found : nodeState state node = some before)
    (ran : Node.step state.rolloutTxs node before input = some (after, effects))
    : ∀ msg ∈ effects.keyMessage.toList,
        msg.group = .hybrid
        ∧ msg.target
          ∈ ((nodeState state msg.source).map (·.consensus.activeMembers)).getD ∅
        ∧ (speculativeView state msg.source).validAttestation msg.target = true := by
  intro msg member
  obtain ⟨rfl, group, trusted, attested⟩ :=
    LocalFrame.keyMessage (localFrame ran) msg (Option.mem_toList.mp member)
  simpa [found, speculativeView_found found] using And.intro group ⟨trusted, attested⟩

theorem pq_key_only_sent_over_attested_hybrid
    : ∀ (state next : State) (action : Action),
        step state action = some next
        -> ∃ new,
            next.messages = state.messages ++ new
            ∧ ∀ msg ∈ new,
                msg.group = .hybrid
                ∧ msg.target
                  ∈ ((nodeState state msg.source).map (·.consensus.activeMembers)).getD ∅
                ∧ (speculativeView state msg.source).validAttestation msg.target
                  = true := by
  intro state next action ran
  cases stepTrace ran with
  | atomic h =>
      obtain ⟨_, _, found, localRan, rfl⟩ := stepNode_eq_some h
      exact ⟨_, rfl, messages_apply found localRan⟩
  | consensusDelivery queued h =>
      obtain ⟨_, _, found, localRan, rfl⟩ := stepNode_eq_some h
      exact ⟨_, rfl, messages_apply found localRan⟩
  | pull asked sent =>
      obtain ⟨_, _, found, localAsk, rfl⟩ := stepNode_eq_some asked
      obtain ⟨rfl, rfl⟩ := requestKey_unchanged localAsk
      obtain ⟨_, _, responder, localSend, rfl⟩ := stepNode_eq_some sent
      refine ⟨_, by simp [State.applyNodeStep, State.updateNode]; rfl, ?_⟩
      intro msg member
      have h := messages_apply responder localSend msg member
      simpa only [speculativeView, unchanged_lookup found,
        unchanged_rolloutTxs (effects := {})
          rfl]
        using h
  | ack sent ackKey recorded =>
      obtain ⟨_, _, _, localSend, rfl⟩ := stepNode_eq_some sent
      obtain ⟨rfl, rfl, _⟩ := sendAck_unchanged localSend ackKey
      obtain ⟨_, _, _, localRecord, rfl⟩ := stepNode_eq_some recorded
      exact ⟨
        [],
        by simp [State.applyNodeStep, State.updateNode,
          (recordAck_effects localRecord).2],
        by simp
      ⟩
  | join sent snapshot joined =>
      obtain ⟨_, _, found, localSend, rfl⟩ := stepNode_eq_some sent
      obtain ⟨_, _, _, localJoin, rfl⟩ := stepNode_eq_some joined
      refine ⟨_, ?_, messages_apply found localSend⟩
      simp [State.applyNodeStep, State.updateNode, initAsJoiner_noMessage localJoin]

private theorem serving_apply {state : State} {self node : NodeID} {key : KeyId}
    {before after : NodeState} {input : Input} {effects : Effects}
    (found : nodeState state self = some before)
    (ran : Node.step state.rolloutTxs self before input = some (after, effects))
    (old : nodeServingIdentity state node ≠ some (.joint key))
    (new
      : nodeServingIdentity (state.applyNodeStep self after effects) node
        = some (.joint key))
    : (committedView state node).phase = .active key ∧ key ∈ nodeHeldKeys state node := by
  by_cases eq : node = self
  · subst node
    simp only [nodeServingIdentity, found, Option.map_some] at old
    have old' : before.servingIdentity ≠ .joint key := fun eq => old (congrArg some eq)
    simp only [nodeServingIdentity, nodeState_applyNodeStep_eq (effects := effects) found,
      Option.map_some, Option.some.injEq] at new
    rw [committedView_found found]
    simpa [nodeHeldKeys, found] using LocalFrame.newServing (localFrame ran) key old' new
  · exact (old (by simpa only [nodeServingIdentity,
      nodeState_applyNodeStep_ne (state := state) (after := after) (effects := effects) eq]
      using new)).elim

theorem serving_requires_committed_activation
    : ∀ (state next : State) (action : Action) (node : NodeID) (key : KeyId),
        step state action = some next
        -> nodeServingIdentity state node ≠ some (.joint key)
        -> nodeServingIdentity next node = some (.joint key)
        -> (committedView state node).phase = .active key
            ∧ key ∈ nodeHeldKeys state node := by
  intro state next action node key ran old new
  cases stepTrace ran with
  | atomic h =>
      obtain ⟨_, _, found, localRan, rfl⟩ := stepNode_eq_some h
      exact serving_apply found localRan old new
  | consensusDelivery queued h =>
      obtain ⟨_, _, found, localRan, rfl⟩ := stepNode_eq_some h
      exact serving_apply found localRan old new
  | pull asked sent =>
      obtain ⟨_, _, found, localAsk, rfl⟩ := stepNode_eq_some asked
      obtain ⟨rfl, rfl⟩ := requestKey_unchanged localAsk
      obtain ⟨_, _, responder, localSend, rfl⟩ := stepNode_eq_some sent
      obtain ⟨rfl, _, _⟩ := servePull_unchanged localSend
      exact (old
              (by simpa only [nodeServingIdentity, unchanged_lookup responder,
                unchanged_lookup found] using new)).elim
  | ack sent ackKey recorded =>
      obtain ⟨_, _, found, localSend, rfl⟩ := stepNode_eq_some sent
      obtain ⟨rfl, rfl, _⟩ := sendAck_unchanged localSend ackKey
      obtain ⟨_, _, primary, localRecord, rfl⟩ := stepNode_eq_some recorded
      have h := serving_apply primary localRecord
        (fun eq => old (by simpa only [nodeServingIdentity, unchanged_lookup found] using eq)) new
      simpa only [nodeHeldKeys, unchanged_lookup found,
        unchanged_committedView (effects := { ackKey := some _ }) found rfl]
        using h
  | join sent snapshot joined =>
      obtain ⟨_, _, found, localSend, rfl⟩ := stepNode_eq_some sent
      obtain ⟨rfl, _, tx, _, _⟩ := serveJoin_snapshot localSend
      obtain ⟨_, _, joiner, localJoin, rfl⟩ := stepNode_eq_some joined
      simp only [nodeServingIdentity] at old
      have h := serving_apply joiner localJoin
        (fun eq => old (by simpa only [nodeServingIdentity, unchanged_lookup found] using eq)) new
      simpa only [committedView, nodeHeldKeys, unchanged_lookup found,
        unchanged_rolloutTxs tx]
        using h

theorem activation_requires_unanimous_acks
    : ∀ (state next : State) (node : NodeID),
        step state (.writeActivation node) = some next
        -> ∃ ns key,
            nodeState state node = some ns
            ∧ ns.consensus.role = .primary
            ∧ key ∈ ns.heldKeys
            ∧ (speculativeView state node).phase = .distributing key
            ∧ ns.consensus.activeMembers ⊆ (speculativeView state node).acks
            ∧ next.rolloutTxs = state.rolloutTxs ++ [.activation key] := by
  intro state next node ran
  obtain ⟨before, after, effects, found, localRan, rfl⟩ := stepNode_map_eq_some ran
  rw [speculativeView_found found]
  cases phase : (before.speculativeView state.rolloutTxs).phase <;>
    simp only [Node.step, Node.writeActivation, phase, guard, Bind.bind, failure, pure,
      Option.bind_eq_some_iff, reduceCtorEq] at localRan
  rename_i key
  split at localRan
  · rename_i checks
    obtain ⟨held, role, _, allAcked⟩ := checks
    obtain ⟨_, _, appended⟩ := localRan
    exact ⟨before, key, found, role, held, rfl, allAcked,
      by simp [State.applyNodeStep, State.updateNode, (appendRolloutTx_effects appended).1]⟩
  · simp at localRan

end PqIdentity.Proofs
