module

public import PqIdentity.Model
public import CCF.Proofs.Execution

/-!
Non-vacuity witnesses and counterexamples, constructed by replaying model actions.
-/

@[expose] public section

namespace PqIdentity.Proofs.Witnesses

open Model

/-- Apply actions in order; `none` if one of them is disabled. -/
def replay (config : Config) (state : State) : List Action -> Option State
  | [] => some state
  | action :: rest => (step state action).bind fun next => replay config next rest

/-- The state reached by replaying actions from the initial state. -/
def run (config : Config) (actions : List Action) : State :=
  (replay config (initialState config) actions).getD (initialState config)

theorem replay_reachable {config : Config} (actions : List Action) {before after : State}
    (reachable : (transitionSystem config).Reachable before)
    (replayed : replay config before actions = some after)
    : (transitionSystem config).Reachable after := by
  induction actions generalizing before with
  | nil =>
      cases replayed
      exact reachable
  | cons action rest ih =>
      obtain ⟨middle, transition, restReplayed⟩ := Option.bind_eq_some_iff.mp replayed
      exact ih (.step reachable transition) restReplayed

theorem run_member {config : Config} (valid : config.nodes.Nodup) (actions : List Action)
    (enabled : (replay config (initialState config) actions).isSome = true)
    : ∃ behaviour : CCF.Execution.Behaviour (transitionSystem config),
        run config actions ∈ behaviour := by
  obtain ⟨final, replayed⟩ := Option.isSome_iff_exists.mp enabled
  have same : run config actions = final := by simp [run, replayed]
  rw [same]
  exact (CCF.Execution.reachable_iff_behaviour (system := transitionSystem config)).mp
    (replay_reachable actions (.initial ⟨valid, rfl⟩) replayed)

/-- A service of five nodes. -/
def fiveNodes : Config := { nodes := [1, 2, 3, 4, 5] }

/-- Node 1 is elected, generates key 0 and sends it to nodes 2 and 3. -/
def distribution : List Action :=
  [.elect 1 [1, 2, 3], .propose, .send 1 2 .hybrid, .send 1 3 .hybrid]

/-- Nodes 2 and 3 receive key 0, and nodes 1, 2 and 3 acknowledge it. Nodes 4 and 5
never receive it. -/
def acknowledgement : List Action :=
  distribution
  ++ [.deliver ⟨1, 2, 0, .hybrid⟩, .deliver ⟨1, 3, 0, .hybrid⟩, .ack 1, .ack 2, .ack 3]

/-- Node 1 activates key 0, which retires nodes 4 and 5. -/
def rollout : List Action :=
  acknowledgement ++ [.activate]

/-- After the rollout, node 1 stops and the retiring node 4 is elected by nodes 2 and 3
and itself. -/
def retiringElected : List Action :=
  rollout ++ [.crash 1, .elect 4 [2, 3, 4]]

/-- After the rollout, node 6 joins and is sent key 0. -/
def joinerReady : List Action :=
  rollout ++ [.trust 6, .send 1 6 .hybrid, .deliver ⟨1, 6, 0, .hybrid⟩]

/-- While key 0 is being distributed, node 6 joins and is sent the key. -/
def joinerDuringDistribution : List Action :=
  [.elect 1 [1, 2, 3], .propose, .trust 6, .send 1 6 .hybrid, .deliver ⟨1, 6, 0, .hybrid⟩]

theorem private_key_only_sent_over_hybrid_groups_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (transfer : Transfer),
        state ∈ behaviour ∧ transfer ∈ state.wire := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) distribution (by decide)
  exact ⟨fiveNodes, behaviour, _, ⟨1, 2, 0, .hybrid⟩, member, by decide⟩

theorem private_key_release_checks_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State) (source target : NodeId) (group : Group),
        state ∈ behaviour ∧ step state (.send source target group) = some next := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) [.elect 1 [1, 2, 3], .propose] (by decide)
  obtain ⟨next, enabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide
        : (step (run fiveNodes [.elect 1 [1, 2, 3], .propose])
            (.send 1 2 .hybrid)).isSome = true)
  exact ⟨fiveNodes, behaviour, _, next, 1, 2, .hybrid, member, enabled⟩

theorem key_holders_generated_or_received_key_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (node : NodeId) (key : KeyId) (transfer : Transfer),
        state ∈ behaviour
        ∧ node ∈ state.holders
        ∧ state.phase.key? = some key
        ∧ transfer ∈ state.wire
        ∧ transfer.target = node
        ∧ transfer.key = key := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) acknowledgement (by decide)
  exact ⟨
    fiveNodes,
    behaviour,
    _,
    2,
    0,
    ⟨1, 2, 0, .hybrid⟩,
    member,
    by decide,
    by decide,
    by decide,
    rfl,
    rfl
  ⟩

theorem active_identity_never_changes_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state later : State) (key : KeyId) (action : Action),
        state ∈ behaviour
        ∧ state.phase = .active key
        ∧ CCF.Execution.Run (transitionSystem config) state [action] later := by
  obtain ⟨behaviour, member⟩ := run_member (config := fiveNodes) (by decide) rollout (by decide)
  obtain ⟨later, enabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide : (step (run fiveNodes rollout) .sign).isSome = true)
  have finished : CCF.Execution.Run (transitionSystem fiveNodes) later [] later :=
    CCF.Execution.Run.nil (system := transitionSystem fiveNodes) later
  exact ⟨
    fiveNodes,
    behaviour,
    _,
    later,
    0,
    .sign,
    member,
    by decide,
    CCF.Execution.Run.cons (system := transitionSystem fiveNodes) enabled finished
  ⟩

theorem activated_identity_is_current_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (key : KeyId) (retired : List NodeId),
        state ∈ behaviour ∧ Entry.activation key retired ∈ state.ledger := by
  obtain ⟨behaviour, member⟩ := run_member (config := fiveNodes) (by decide) rollout (by decide)
  exact ⟨fiveNodes, behaviour, _, 0, [4, 5], member, by decide⟩

theorem abandoned_key_never_returns_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (abandoned current : KeyId),
        state ∈ behaviour
        ∧ Entry.abandon abandoned ∈ state.ledger
        ∧ state.phase.key? = some current := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide)
      [.elect 1 [1, 2, 3], .propose, .abandon, .propose] (by decide)
  exact ⟨fiveNodes, behaviour, _, 0, 1, member, by decide, by decide⟩

theorem signatures_after_activation_are_dual_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (first second : Nat) (key : KeyId) (retired : List NodeId)
        (pq : Option KeyId),
        state ∈ behaviour
        ∧ first < second
        ∧ state.ledger[first]? = some (.activation key retired)
        ∧ state.ledger[second]? = some (.signature pq) := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) (rollout ++ [.sign]) (by decide)
  exact ⟨
    fiveNodes,
    behaviour,
    _,
    9,
    10,
    0,
    [4, 5],
    some 0,
    member,
    by decide,
    by decide,
    by decide
  ⟩

theorem activation_retires_unacknowledged_nodes_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State) (node : NodeId),
        state ∈ behaviour
        ∧ step state .activate = some next
        ∧ node ∈ state.trusted
        ∧ node ∉ state.acks := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) acknowledgement (by decide)
  obtain ⟨next, enabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide : (step (run fiveNodes acknowledgement) .activate).isSome = true)
  exact ⟨fiveNodes, behaviour, _, next, 4, member, enabled, by decide, by decide⟩

theorem configuration_members_hold_key_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (node : NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ node ∈ state.trusted
        ∧ node ∉ state.unstarted
        ∧ node ∉ state.crashed := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) (joinerReady ++ [.start 6]) (by decide)
  exact ⟨fiveNodes, behaviour, _, 6, member, by decide, by decide, by decide, by decide⟩

theorem joiner_starts_with_key_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State) (node : NodeId),
        state ∈ behaviour
        ∧ state.phase ≠ .idle
        ∧ step state (.start node) = some next := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) joinerDuringDistribution (by decide)
  obtain ⟨next, enabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide
        : (step (run fiveNodes joinerDuringDistribution) (.start 6)).isSome = true)
  exact ⟨fiveNodes, behaviour, _, next, 6, member, by decide, enabled⟩

theorem nodes_joined_during_rollout_hold_key_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (first second : Nat) (key : KeyId) (generator node : NodeId),
        state ∈ behaviour
        ∧ first < second
        ∧ state.ledger[first]? = some (.commitment key generator)
        ∧ state.ledger[second]? = some (.trust node)
        ∧ state.phase.key? = some key
        ∧ node ∈ state.trusted
        ∧ node ∉ state.unstarted
        ∧ node ∉ state.crashed := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) (joinerDuringDistribution ++ [.start 6])
      (by decide)
  exact ⟨
    fiveNodes,
    behaviour,
    _,
    5,
    6,
    0,
    1,
    6,
    member,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide
  ⟩

theorem elected_configuration_member_can_sign_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State) (node : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ node ∈ state.trusted
        ∧ step state (.elect node voters) = some next := by
  obtain ⟨behaviour, member⟩ := run_member (config := fiveNodes) (by decide) rollout (by decide)
  obtain ⟨next, enabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide : (step (run fiveNodes rollout) (.elect 2 [2, 3])).isSome = true)
  exact ⟨fiveNodes, behaviour, _, next, 2, [2, 3], member, by decide, by decide, enabled⟩

theorem configuration_majority_elects_signer_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (node : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ node ∈ voters
        ∧ voters.Nodup
        ∧ (∀ voter ∈ voters,
            voter ∈ state.trusted ∧ voter ∉ state.crashed ∧ voter ∉ state.unstarted)
        ∧ state.trusted.length < 2 * configurationVotes state.trusted voters
        ∧ step state .sign = none := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) retiringElected (by decide)
  exact ⟨
    fiveNodes,
    behaviour,
    _,
    2,
    [2, 3],
    member,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide
  ⟩

theorem keyless_primary_cannot_commit_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (primary : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ state.primary = some (primary, voters)
        ∧ primary ∉ state.holders := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) retiringElected (by decide)
  exact ⟨fiveNodes, behaviour, _, 4, [2, 3, 4], member, by decide, by decide, by decide⟩

theorem keyless_primary_steps_down_for_signer_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (primary : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ state.primary = some (primary, voters)
        ∧ primary ∉ state.crashed
        ∧ primary ∉ state.holders
        ∧ (∀ voter ∈ voters, voter ∉ state.crashed) := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) retiringElected (by decide)
  exact ⟨
    fiveNodes,
    behaviour,
    _,
    4,
    [2, 3, 4],
    member,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide
  ⟩

/-- A node retired by the activation can be elected, before its retirement is committed,
by majorities of both the configuration and the configuration that preceded the
activation. It does not hold the key, and no node may send it the key. -/
theorem retiring_node_elected_without_key
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (primary : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ state.primary = some (primary, voters)
        ∧ primary ∈ state.retiring
        ∧ primary ∉ state.crashed
        ∧ (∀ voter ∈ voters, voter ∉ state.crashed)
        ∧ state.trusted.length < 2 * configurationVotes state.trusted voters
        ∧ (state.trusted ++ state.retiring).length < 2 * voters.length
        ∧ (∃ voter ∈ voters, voter ∈ state.holders)
        ∧ primary ∉ state.holders
        ∧ (∀ source group, step state (.send source primary group) = none) := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) retiringElected (by decide)
  refine ⟨
    fiveNodes,
    behaviour,
    _,
    4,
    [2, 3, 4],
    member,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide,
    ⟨2, by decide, by decide⟩,
    by decide,
    ?_
  ⟩
  intro source group
  have outside : 4 ∉ (run fiveNodes retiringElected).trusted := by decide
  simp only [step]
  unfold send
  split
  · exact ite_eq_right fun allowed => outside allowed.2.2.1
  · rfl

end PqIdentity.Proofs.Witnesses
