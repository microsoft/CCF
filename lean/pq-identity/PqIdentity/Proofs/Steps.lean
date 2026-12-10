module

public import PqIdentity.Proofs.Local
public import CCF.Proofs.Finset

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

theorem report_enabled {state : State} {reporter receiver : NodeID} {key : KeyId}
    {rs ps after : NodeState} {heard : Effects}
    (reporterFound : nodeState state reporter = some rs)
    (told
      : Node.step state.rolloutTxs reporter rs .sendReport
        = some (rs, { report := some key }))
    (receiverFound : nodeState state receiver = some ps)
    (recorded
      : Node.step state.rolloutTxs receiver ps (.receiveReport reporter key)
        = some (after, heard))
    : (step state (.report reporter receiver)).isSome = true := by
  have look
      : nodeState (state.applyNodeStep reporter rs { report := some key }) receiver
        = some ps := by
    rw [unchanged_lookup reporterFound]
    exact receiverFound
  have txs
      : (state.applyNodeStep reporter rs { report := some key }).rolloutTxs
        = state.rolloutTxs :=
    unchanged_rolloutTxs rfl
  simp [step, Bind.bind, stepNode, reporterFound, told, look, txs, recorded]

private theorem messages_apply {state : State} {node : NodeID} {before after : NodeState}
    {input : Input} {effects : Effects} (found : nodeState state node = some before)
    (ran : Node.step state.rolloutTxs node before input = some (after, effects))
    : ∀ msg ∈ effects.keyMessage.toList,
        msg.group = .hybrid
        ∧ msg.target ∈ (speculativeView state msg.source).trusted
        ∧ (speculativeView state msg.source).validAttestation msg.target = true := by
  intro msg member
  obtain ⟨rfl, group, trusted, attested⟩ :=
    LocalFrame.keyMessage (localFrame ran) msg (Option.mem_toList.mp member)
  rw [speculativeView_found found]
  exact ⟨group, trusted, attested⟩

theorem pq_key_only_sent_over_attested_hybrid
    : ∀ (state next : State) (action : Action),
        step state action = some next
        -> ∃ new,
            next.messages = state.messages ++ new
            ∧ ∀ msg ∈ new,
                msg.group = .hybrid
                ∧ msg.target ∈ (speculativeView state msg.source).trusted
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
  | report told carried heard =>
      obtain ⟨_, _, _, localTell, rfl⟩ := stepNode_eq_some told
      obtain ⟨_, _, _, noMessage, _⟩ := sendReport_unchanged localTell
      obtain ⟨_, _, _, localHear, rfl⟩ := stepNode_eq_some heard
      obtain ⟨_, rfl⟩ := receiveReport_recorded localHear
      exact ⟨[], by simp [State.applyNodeStep, State.updateNode, noMessage], by simp⟩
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
  | report told carried heard =>
      obtain ⟨_, _, found, localTell, rfl⟩ := stepNode_eq_some told
      obtain ⟨rfl, _, tx, _, _⟩ := sendReport_unchanged localTell
      obtain ⟨_, _, receiver, localHear, rfl⟩ := stepNode_eq_some heard
      simp only [nodeServingIdentity] at old
      have h := serving_apply receiver localHear
        (fun eq => old (by simpa only [nodeServingIdentity, unchanged_lookup found] using eq)) new
      simpa only [committedView, nodeHeldKeys, unchanged_lookup found,
        unchanged_rolloutTxs tx]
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

theorem timeout_keeps_node_running
    : ∀ (state next : State) (node : NodeID),
        step state (.rolloutTimeout node) = some next
        -> nodeLifecycle next node = some .running
            ∧ nodeHeldKeys next node = nodeHeldKeys state node
            ∧ (nodeState next node).map (·.rolloutTimer) = some .expired := by
  intro state next node ran
  obtain ⟨before, after, effects, found, localRan, rfl⟩ := stepNode_map_eq_some ran
  cases phase : (before.committedView state.rolloutTxs).phase <;>
    by_cases running : before.lifecycle = .running <;>
    by_cases armed : before.rolloutTimer = .armed <;>
    simp [Node.step, Node.rolloutTimeout, phase, guard, Bind.bind, failure, pure, running,
      armed] at localRan
  obtain ⟨rfl, rfl⟩ := localRan
  simp [nodeLifecycle, nodeHeldKeys, nodeState_applyNodeStep_eq (effects := {}) found,
    found]

theorem activation_requires_expired_timer_key_and_reports
    : ∀ (state next : State) (node : NodeID),
        step state (.writeActivation node) = some next
        -> ∃ key,
            (committedView state node).phase = .distributing key
            ∧ (nodeState state node).map (·.rolloutTimer) = some .expired
            ∧ (nodeState state node).map (·.consensus.role) = some .primary
            ∧ key ∈ nodeHeldKeys state node
            ∧ (∀ other ∈ (speculativeView state node).trusted,
                other = node ∨ (other, key) ∈ nodeReports state node)
            ∧ next.rolloutTxs = state.rolloutTxs ++ [.activation key] := by
  intro state next node ran
  obtain ⟨before, after, effects, found, localRan, rfl⟩ := stepNode_map_eq_some ran
  rw [committedView_found found, speculativeView_found found]
  cases phase : (before.committedView state.rolloutTxs).phase <;>
    simp only [Node.step, Node.writeActivation, phase, guard, Bind.bind, failure, pure,
      Option.bind_eq_some_iff, reduceCtorEq] at localRan
  rename_i key
  split at localRan
  · rename_i checks
    obtain ⟨timer, held, role, _, _, unanimous⟩ := checks
    obtain ⟨_, _, appended⟩ := localRan
    simp only [Node.appendRolloutTx, guard, Bind.bind, failure, pure, Option.bind_eq_some_iff,
      Option.some.injEq, Prod.mk.injEq, Prod.exists] at appended
    split at appended
    · obtain ⟨_, _, _, _, _, _, rfl⟩ := appended
      exact ⟨key, rfl, by simp [found, timer], by simp [found, role],
        by simpa [nodeHeldKeys, found] using held,
        fun other member => by
          simpa [nodeReports, found] using unanimous other (CCF.Finset.mem_sort.mpr member),
        rfl⟩
    · simp at appended
  · simp at localRan

end PqIdentity.Proofs
