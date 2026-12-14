module

public import PqIdentity.Proofs.Replay
public import PqIdentity.Properties.Recoverability

import PqIdentity.Proofs.ActivationCustody

@[expose] public section

namespace PqIdentity.Proofs.Witnesses

open Model Replay
open Model.Node (Message)

open Properties in
theorem activation_recoverable_without_reconfiguration_witness
    : ∃ (config : Config) (state : State) (members : CCF.Finset NodeID),
        (transitionSystem config).Reachable state
        ∧ members = {1, 2}
        ∧ StableConfiguration state members
        ∧ (∀ node ∈ members, Live state node)
        ∧ (∀ node ∈ members,
            ∀ peer ∈ members, (committedView state node).validAttestation peer = true)
        ∧ (∀ node ∈ members,
            (nodeState state node).map (·.consensus.role) ≠ some .primary)
        ∧ (speculativeView state 1).phase = .distributing (1, 0)
        ∧ (speculativeView state 2).phase = .idle
        ∧ nodeHeldKeys state 2 = [] := by
  let members := twoNodes.initialConfiguration
  let c : Consensus.Model.Node.Configuration := ⟨1, members⟩
  obtain ⟨_, state, member, valid, attested, roles, phases⟩ :=
    script_witness twoNodes
      (bootstrap [2] ++ [.act (.commitKey 1), .act (.consensus (.local 1 (.timeout .checkQuorum)))])
      (fun state =>
        (∀ node ∈ members, (nodeState state node).any fun (ns : Model.Node.NodeState) => decide
          (ns.consensus.activeConfigurations = [c] ∧ c.index ≤ ns.consensus.commitIndex ∧
            ns.lifecycle = .running ∧ node ∈ ns.consensus.signedActiveMembers ∧
            ¬ns.consensus.isRetiredCommitted node))
        ∧ (∀ node ∈ members, ∀ peer ∈ members, (committedView state node).validAttestation peer = true)
        ∧ (∀ node ∈ members, (nodeState state node).map (·.consensus.role) ≠ some .primary)
        ∧ (speculativeView state 1).phase = .distributing (1, 0)
        ∧ (speculativeView state 2).phase = .idle
        ∧ nodeHeldKeys state 2 = [])
      (by decide) (by decide +kernel)
  have ready (n : NodeID) (mem : n ∈ members) :
      (∃ ns, nodeState state n = some ns ∧ ns.consensus.activeConfigurations = [c] ∧
        c.index ≤ ns.consensus.commitIndex) ∧ Live state n := by
    have checked := valid n mem
    cases hit : nodeState state n with
    | none => simp [hit] at checked
    | some ns =>
        simp only [hit, Option.any_some, decide_eq_true_eq] at checked
        obtain ⟨cfg, ci, runs, signed, retired⟩ := checked
        exact ⟨⟨ns, rfl, cfg, ci⟩, ns, hit, runs, .inl signed, retired⟩
  exact ⟨
    twoNodes,
    state,
    members,
    CCF.Execution.reachable_iff_behaviour.mpr ⟨_, member⟩,
    rfl,
    ⟨by decide, c, rfl, fun n h => (ready n h).1⟩,
    fun n h => (ready n h).2,
    attested,
    roles,
    phases
  ⟩

theorem running_holds_activated_key_witness
    : ∃ (config : Config) (state : State) (node : NodeID) (key : KeyId),
        (transitionSystem config).Reachable state
        ∧ nodeLifecycle state node = some .running
        ∧ (speculativeView state node).phase = .active key
        ∧ (committedView state node).phase = .distributing key
        ∧ key ∈ nodeHeldKeys state node := by
  obtain ⟨_, state, member, running, active, distributing⟩ :=
    script_witness twoNodes jointSigning
      (fun state => nodeLifecycle state 1 = some .running
        ∧ (speculativeView state 1).phase = .active (1, 0)
        ∧ (committedView state 1).phase = .distributing (1, 0))
      (by decide) (by decide +kernel)
  have reachable := CCF.Execution.reachable_iff_behaviour.mpr ⟨_, member⟩
  exact ⟨_, state, 1, (1, 0), reachable, running, active, distributing,
    Proofs.running_holds_activated_key reachable running active⟩

theorem pq_key_only_sent_over_attested_hybrid_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State) (action : Action) (message : Message),
        state ∈ behaviour
        ∧ step state action = some next
        ∧ next.messages = state.messages ++ [message] := by
  obtain ⟨behaviour, state, member, appended⟩ :=
    script_witness twoNodes pullReady
      (fun state => ((step state (.pull 2 1 .hybrid)).map (·.messages)).any
        (· == state.messages ++ [⟨1, 2, (1, 0), .hybrid⟩]))
      (by decide) (by decide +kernel)
  cases stepped : step state (.pull 2 1 .hybrid) with
  | none => simp [stepped] at appended
  | some next =>
      exact ⟨
        twoNodes,
        behaviour,
        state,
        next,
        .pull 2 1 .hybrid,
        ⟨1, 2, (1, 0), .hybrid⟩,
        member,
        stepped,
        by simpa [stepped] using appended
      ⟩

theorem held_key_provenance_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (node : NodeID) (key : KeyId) (message : Message),
        state ∈ behaviour
        ∧ key ∈ nodeHeldKeys state node
        ∧ message ∈ state.messages
        ∧ message.target = node
        ∧ message.key = key := by
  obtain ⟨behaviour, state, member, held, sent⟩ :=
    script_witness twoNodes keyReceived
      (fun state => (1, 0) ∈ nodeHeldKeys state 2 ∧ ⟨1, 2, (1, 0), .hybrid⟩ ∈ state.messages)
      (by decide) (by decide +kernel)
  exact ⟨_, behaviour, state, 2, (1, 0), _, member, held, sent, rfl, rfl⟩

theorem acks_only_from_key_holders_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State) (node primary : NodeID),
        state ∈ behaviour ∧ step state (.ack node primary) = some next := by
  obtain ⟨behaviour, state, member, enabled⟩ :=
    script_witness twoNodes keyReceived
      (fun state => (step state (.ack 2 1)).isSome) (by decide) (by decide +kernel)
  obtain ⟨next, stepped⟩ := Option.isSome_iff_exists.mp enabled
  exact ⟨twoNodes, behaviour, state, next, 2, 1, member, stepped⟩

theorem activation_requires_unanimous_acks_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State) (node : NodeID),
        state ∈ behaviour ∧ step state (.writeActivation node) = some next := by
  obtain ⟨behaviour, state, member, enabled⟩ :=
    script_witness twoNodes activationReady
      (fun state => (step state (.writeActivation 1)).isSome) (by decide) (by decide +kernel)
  obtain ⟨next, stepped⟩ := Option.isSome_iff_exists.mp enabled
  exact ⟨twoNodes, behaviour, state, next, 1, member, stepped⟩

theorem serving_requires_committed_activation_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State) (action : Action) (node : NodeID) (key : KeyId),
        state ∈ behaviour
        ∧ step state action = some next
        ∧ nodeServingIdentity state node ≠ some (.joint key)
        ∧ nodeServingIdentity next node = some (.joint key) := by
  obtain ⟨behaviour, state, member, notYet, activated⟩ :=
    script_witness twoNodes activationCommitted
      (fun state => nodeServingIdentity state 1 ≠ some (.joint (1, 0))
        ∧ ((step state (.applyCommittedActivation 1)).map (nodeServingIdentity · 1)).any
          (· == some (.joint (1, 0))))
      (by decide) (by decide +kernel)
  cases stepped : step state (.applyCommittedActivation 1) with
  | none => simp [stepped] at activated
  | some next =>
      exact ⟨
        twoNodes,
        behaviour,
        state,
        next,
        .applyCommittedActivation 1,
        1,
        (1, 0),
        member,
        stepped,
        notYet,
        by simpa [stepped] using activated
      ⟩

theorem sign_requires_ledger_key_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State) (node : NodeID) (key : KeyId),
        state ∈ behaviour
        ∧ step state (.sign node) = some next
        ∧ (nodeState state node).map
            (fun ns => ledgerIdentity state.rolloutTxs ns.consensus.log)
          = some (.joint key) := by
  obtain ⟨behaviour, state, member, ledger, enabled⟩ :=
    script_witness twoNodes jointSigning
      (fun state => (nodeState state 1).map (fun ns =>
          ledgerIdentity state.rolloutTxs ns.consensus.log) = some (.joint (1, 0))
        ∧ (step state (.sign 1)).isSome) (by decide) (by decide +kernel)
  obtain ⟨next, stepped⟩ := Option.isSome_iff_exists.mp enabled
  exact ⟨twoNodes, behaviour, state, next, 1, (1, 0), member, stepped, ledger⟩

theorem consensus_projection_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State),
        state ∈ behaviour
        ∧ (nodeState state 2).map (·.consensus.commitIndex) = some 2 := by
  obtain ⟨behaviour, state, member, committed⟩ :=
    script_witness twoNodes (bootstrap [2])
      (fun state => (nodeState state 2).map (·.consensus.commitIndex) = some 2)
      (by decide) (by decide +kernel)
  exact ⟨_, behaviour, state, member, committed⟩

theorem deadlock_free_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State),
        state ∈ behaviour := by
  obtain ⟨behaviour, state, member, _⟩ :=
    script_witness twoNodes [] (fun _ => True) (by decide) (by decide +kernel)
  exact ⟨_, behaviour, state, member⟩

end PqIdentity.Proofs.Witnesses
