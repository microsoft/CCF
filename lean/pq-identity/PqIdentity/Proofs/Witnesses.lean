module

public import PqIdentity.Proofs.Replay
public import PqIdentity.Proofs.Liveness

@[expose] public section

namespace PqIdentity.Proofs.Witnesses

open Model Replay Properties
open Model.Node (Message NodeState)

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

theorem timeout_keeps_node_running_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State) (node : NodeID) (key : KeyId),
        state ∈ behaviour
        ∧ (committedView state node).phase = .distributing key
        ∧ key ∉ nodeHeldKeys state node
        ∧ step state (.rolloutTimeout node) = some next := by
  obtain ⟨behaviour, state, member, dist, keyless, enabled⟩ :=
    script_witness twoNodes pullReady
      (fun state => (committedView state 2).phase = .distributing (1, 0)
        ∧ (1, 0) ∉ nodeHeldKeys state 2 ∧ (step state (.rolloutTimeout 2)).isSome)
      (by decide) (by decide +kernel)
  obtain ⟨next, stepped⟩ := Option.isSome_iff_exists.mp enabled
  exact ⟨twoNodes, behaviour, state, next, 2, (1, 0), member, dist, keyless, stepped⟩

theorem reported_nodes_hold_key_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (node reporter : NodeID) (key : KeyId),
        state ∈ behaviour
        ∧ (reporter, key) ∈ nodeReports state node
        ∧ nodeLifecycle state reporter = some .running := by
  obtain ⟨behaviour, state, member, reported, running⟩ :=
    script_witness twoNodes activationReady
      (fun state => (2, (1, 0)) ∈ nodeReports state 1
        ∧ nodeLifecycle state 2 = some .running)
      (by decide) (by decide +kernel)
  exact ⟨twoNodes, behaviour, state, 1, 2, (1, 0), member, reported, running⟩

theorem activation_requires_expired_timer_key_and_reports_witness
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

private theorem find_configured {state : State} {node : NodeID} {ns : NodeState}
    (keys : state.nodes.map Prod.fst = [1, 2, 3])
    (found : nodeState state node = some ns)
    : node = 1 ∨ node = 2 ∨ node = 3 := by
  obtain ⟨entry, h, _⟩ := Option.map_eq_some_iff.mp found
  have hit := List.find?_some (p := fun e : NodeID × NodeState => e.1 == node) h
  have hId : entry.1 = node := beq_iff_eq.mp hit
  have sk := List.mem_map_of_mem (f := Prod.fst) (List.mem_of_find?_eq_some h)
  simpa [keys, hId] using sk

private def completedState : State :=
  (runScript (initialState twoNodes) rolloutDone).get (by decide +kernel)

private def completedNode (node : NodeID)
    (present : (nodeState completedState node).isSome)
    : NodeState :=
  (nodeState completedState node).get present

theorem rollout_end_state_is_pq_service_or_waits_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (primary : NodeID),
        state ∈ behaviour
        ∧ Settled state primary
        ∧ Quiescent state
        ∧ (committedView state primary).phase ≠ .idle := by
  have ran : runScript (initialState twoNodes) rolloutDone = some completedState := by
    exact (Option.some_get _).symm
  have init : (transitionSystem twoNodes).init (initialState twoNodes) :=
    ⟨rfl, by decide, by decide, rfl, by decide, rfl, by
      simp [initialState, State.toConsensusState, Consensus.Model.protocol]⟩
  obtain ⟨behaviour, member⟩ := CCF.Execution.reachable_iff_behaviour.mp
    (runScript_reachable rolloutDone (.initial init) ran)
  have keys : completedState.nodes.map Prod.fst = [1, 2, 3] := rfl
  let ps := completedNode 1 (by decide +kernel)
  have phase : (committedView completedState 1).phase = .active (1, 0) := rfl
  refine ⟨twoNodes, behaviour, completedState, 1, member, ?_, ?_, by rw [phase]; decide⟩
  · refine ⟨ps, rfl, rfl, rfl, by decide +kernel, by decide +kernel, ?_⟩
    intro node ns found running
    rcases find_configured keys found with rfl | rfl | rfl
    · change some ps = some ns at found
      have eq := Option.some.inj found
      subst ns
      exact ⟨rfl, rfl⟩
    · let other := completedNode 2 (by decide +kernel)
      change some other = some ns at found
      have eq := Option.some.inj found
      subst ns
      exact ⟨rfl, rfl⟩
    · let other := completedNode 3 (by decide +kernel)
      change some other = some ns at found
      have eq := Option.some.inj found
      subst ns
      change Model.Node.Lifecycle.unstarted = .running at running
      contradiction
  · intro node
    cases look : nodeState completedState node with
    | none => simp [step, stepNode, look]
    | some ns =>
        rcases find_configured keys look with rfl | rfl | rfl <;>
          exact ⟨rfl, rfl, rfl, rfl, rfl, fun _ => rfl⟩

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
