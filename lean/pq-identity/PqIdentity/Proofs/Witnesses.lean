module

public import PqIdentity.Properties.Fairness
public import CCF.Proofs.Execution

/-!
Non-vacuity witnesses and counterexamples, constructed by replaying model actions.
-/

@[expose] public section

namespace PqIdentity.Proofs.Witnesses

open Model

/-- Apply actions in order; `none` if one of them is disabled. -/
def replay (state : State) : List Action -> Option State
  | [] => some state
  | action :: rest => (step state action).bind fun next => replay next rest

/-- The state reached by replaying actions from the initial state. -/
def run (config : Config) (actions : List Action) : State :=
  (replay (initialState config) actions).getD (initialState config)

theorem replay_reachable {config : Config} (actions : List Action) {before after : State}
    (reachable : (transitionSystem config).Reachable before)
    (replayed : replay before actions = some after)
    : (transitionSystem config).Reachable after := by
  induction actions generalizing before with
  | nil =>
      cases replayed
      exact reachable
  | cons action rest ih =>
      obtain ⟨middle, transition, restReplayed⟩ := Option.bind_eq_some_iff.mp replayed
      exact ih (.step reachable transition) restReplayed

theorem run_member {config : Config} (valid : config.nodes.Nodup) (actions : List Action)
    (enabled : (replay (initialState config) actions).isSome = true)
    : ∃ behaviour : CCF.Execution.Behaviour (transitionSystem config),
        run config actions ∈ behaviour := by
  obtain ⟨final, replayed⟩ := Option.isSome_iff_exists.mp enabled
  have same : run config actions = final := by simp [run, replayed]
  rw [same]
  exact (CCF.Execution.reachable_iff_behaviour (system := transitionSystem config)).mp
    (replay_reachable actions (.initial ⟨valid, rfl⟩) replayed)

/-- A service of five nodes. -/
def fiveNodes : Config := { nodes := [1, 2, 3, 4, 5] }

/-- Node 1 is elected, generates the key and sends it to the four other nodes. -/
def distribution : List Action :=
  [
    .elect 1 [1, 2, 3],
    .propose,
    .send 1 2 .hybrid,
    .send 1 3 .hybrid,
    .send 1 4 .hybrid,
    .send 1 5 .hybrid
  ]

/-- Every node receives the key. -/
def received : List Action :=
  distribution
  ++ [
    .deliver ⟨2, .hybrid⟩,
    .deliver ⟨3, .hybrid⟩,
    .deliver ⟨4, .hybrid⟩,
    .deliver ⟨5, .hybrid⟩
  ]

/-- The timer of node 1 fires, and every node tells node 1 that it holds the key. -/
def collected : List Action :=
  received ++ [.timeout 1, .report 1, .report 2, .report 3, .report 4, .report 5]

/-- Node 1 activates the identity. -/
def rollout : List Action :=
  collected ++ [.activate]

/-- While the key is being distributed, node 6 joins and is sent the key. -/
def joinerDuringDistribution : List Action :=
  [.elect 1 [1, 2, 3], .propose, .trust 6, .send 1 6 .hybrid, .deliver ⟨6, .hybrid⟩]

/-- Node 1 generates the key, and node 5 stops before it receives it. -/
def stoppedNode : List Action :=
  [.elect 1 [1, 2, 3], .propose, .crash 5]

/-- Node 5 stops before it receives the key and is retired. The four other nodes hold the
key. -/
def stoppedNodeRetired : List Action :=
  [
    .elect 1 [1, 2, 3],
    .propose,
    .send 1 2 .hybrid,
    .send 1 3 .hybrid,
    .send 1 4 .hybrid,
    .deliver ⟨2, .hybrid⟩,
    .deliver ⟨3, .hybrid⟩,
    .deliver ⟨4, .hybrid⟩,
    .crash 5,
    .retire 5
  ]

theorem private_key_only_sent_over_hybrid_groups_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (transfer : Transfer),
        state ∈ behaviour ∧ transfer ∈ state.wire := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) distribution (by decide)
  exact ⟨fiveNodes, behaviour, _, ⟨2, .hybrid⟩, member, by decide⟩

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
        (state : State) (node : NodeId) (transfer : Transfer),
        state ∈ behaviour
        ∧ node ∈ state.holders
        ∧ transfer ∈ state.wire
        ∧ transfer.target = node := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) received (by decide)
  exact ⟨fiveNodes, behaviour, _, 2, ⟨2, .hybrid⟩, member, by decide, by decide, rfl⟩

theorem rollout_only_moves_forward_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state later : State) (action : Action),
        state ∈ behaviour
        ∧ state.phase = .active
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
    .sign,
    member,
    by decide,
    CCF.Execution.Run.cons (system := transitionSystem fiveNodes) enabled finished
  ⟩

theorem signatures_after_activation_are_dual_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (first second : Nat) (dual : Bool),
        state ∈ behaviour
        ∧ first < second
        ∧ state.ledger[first]? = some .activation
        ∧ state.ledger[second]? = some (.signature dual) := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) (rollout ++ [.sign]) (by decide)
  exact ⟨fiveNodes, behaviour, _, 6, 7, true, member, by decide, by decide, by decide⟩

theorem reported_nodes_hold_key_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (node : NodeId),
        state ∈ behaviour ∧ node ∈ state.reported ∧ node ∉ state.crashed := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) collected (by decide)
  exact ⟨fiveNodes, behaviour, _, 2, member, by decide, by decide⟩

theorem activation_needs_unanimous_reports_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State),
        state ∈ behaviour ∧ step state .activate = some next := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) collected (by decide)
  obtain ⟨next, enabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide : (step (run fiveNodes collected) .activate).isSome = true)
  exact ⟨fiveNodes, behaviour, _, next, member, enabled⟩

theorem running_nodes_hold_key_after_activation_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (node : NodeId),
        state ∈ behaviour
        ∧ state.phase = .active
        ∧ node ∈ state.trusted
        ∧ node ∉ state.unstarted
        ∧ node ∉ state.crashed := by
  obtain ⟨behaviour, member⟩ := run_member (config := fiveNodes) (by decide) rollout (by decide)
  exact ⟨fiveNodes, behaviour, _, 4, member, by decide, by decide, by decide, by decide⟩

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

theorem elected_node_can_sign_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State) (node : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase = .active
        ∧ step state (.elect node voters) = some next := by
  obtain ⟨behaviour, member⟩ := run_member (config := fiveNodes) (by decide) rollout (by decide)
  obtain ⟨next, enabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide : (step (run fiveNodes rollout) (.elect 5 [3, 4, 5])).isSome = true)
  exact ⟨fiveNodes, behaviour, _, next, 5, [3, 4, 5], member, by decide, enabled⟩

theorem rollout_stops_no_node_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State) (action : Action),
        state ∈ behaviour
        ∧ state.phase = .distributing
        ∧ step state action = some next := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) distribution (by decide)
  obtain ⟨next, enabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide : (step (run fiveNodes distribution) (.timeout 4)).isSome = true)
  exact ⟨fiveNodes, behaviour, _, next, .timeout 4, member, by decide, enabled⟩

theorem key_holding_configuration_can_activate_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (node : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase = .distributing
        ∧ node ∈ voters
        ∧ Quorum state voters
        ∧ (∀ other ∈ state.trusted, other ∉ state.unstarted -> other ∈ state.holders)
        ∧ Entry.retire 5 ∈ state.ledger := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) stoppedNodeRetired (by decide)
  exact ⟨
    fiveNodes,
    behaviour,
    _,
    1,
    [1, 2, 3],
    member,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide
  ⟩

/-- Pair each action with the state it reaches, stopping at the first disabled action. -/
def record (state : State) : List Action -> List (Action × State)
  | [] => []
  | action :: rest =>
      match step state action with
      | some next => (action, next) :: record next rest
      | none => []

theorem record_valid (config : Config) (actions : List Action) (state : State)
    : CCF.Execution.StepsFrom (transitionSystem config) state (record state actions) := by
  induction actions generalizing state with
  | nil => exact trivial
  | cons action rest ih =>
      unfold record
      split
      · rename_i next enabled
        exact ⟨enabled, ih next⟩
      · exact trivial

/-- The behaviour that performs the rollout and stops. -/
def rolloutBehaviour : CCF.Execution.Behaviour (transitionSystem fiveNodes) :=
  CCF.Execution.ofSteps (initialState fiveNodes) (record (initialState fiveNodes) rollout)
    ⟨by decide, rfl⟩ (record_valid fiveNodes rollout (initialState fiveNodes))

/-- The actions of the rollout behaviour. -/
def rolloutActions : List Action :=
  (record (initialState fiveNodes) rollout).map Prod.fst

theorem rolloutBehaviour_stateAt (index : Nat)
    : rolloutBehaviour.stateAt index
      = (initialState fiveNodes
          :: (record (initialState fiveNodes) rollout).map Prod.snd)[index]? :=
  CCF.Execution.ofSteps_stateAt index

theorem rolloutBehaviour_actionAt (index : Nat)
    : rolloutBehaviour.actionAt index = rolloutActions[index]? :=
  CCF.Execution.ofSteps_actionAt index

theorem rolloutBehaviour_ends {index : Nat} {current : State}
    (present : rolloutBehaviour.stateAt index = some current)
    : index ≤ 17 := by
  rw [rolloutBehaviour_stateAt] at present
  obtain ⟨bound, _⟩ := List.getElem?_eq_some_iff.mp present
  have length
      : (initialState fiveNodes
            :: (record (initialState fiveNodes) rollout).map Prod.snd).length
        = 18 := by
    decide
  omega

theorem rolloutBehaviour_last
    : rolloutBehaviour.stateAt 17 = some (run fiveNodes rollout) := by
  rw [rolloutBehaviour_stateAt]
  decide

/-- The rollout behaviour ends with the identity active, so every action of the rollout
is disabled in its last state. -/
theorem rolloutBehaviour_fair (action : Action)
    (disabled : step (run fiveNodes rollout) action = none)
    : Properties.WeaklyFair rolloutBehaviour 10 action := by
  intro index current _ present
  exact ⟨
    17,
    rolloutBehaviour_ends present,
    Or.inr ⟨run fiveNodes rollout, rolloutBehaviour_last, disabled⟩
  ⟩

theorem report_disabled_after_rollout (node : NodeId)
    : step (run fiveNodes rollout) (.report node) = none := by
  have active : (run fiveNodes rollout).phase = .active := by decide
  simp only [step]
  unfold report
  exact ite_eq_right fun guard => absurd (active.symm.trans guard.1) (by decide)

/-- The action is not an election, a failure, a join or a retirement. -/
def quiet : Action -> Bool
  | .elect _ _ => false
  | .crash _ => false
  | .trust _ => false
  | .retire _ => false
  | _ => true

theorem quiet_undisturbed {action : Action} (calm : quiet action = true)
    : (∀ node voters, action ≠ .elect node voters)
      ∧ (∀ node, action ≠ .crash node)
      ∧ (∀ node, action ≠ .trust node)
      ∧ (∀ node, action ≠ .retire node) := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;>
    · intros
      intro same
      subst same
      simp [quiet] at calm

theorem stable_configuration_eventually_activates_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (start : Nat) (state : State) (primary : NodeId),
        behaviour.stateAt start = some state
        ∧ state.phase = .distributing
        ∧ state.primary = some primary
        ∧ primary ∈ state.trusted
        ∧ state.unstarted = []
        ∧ (∀ node ∈ state.trusted, node ∉ state.crashed ∧ node ∈ state.holders)
        ∧ (∀ index action,
            start ≤ index
            -> behaviour.actionAt index = some action
            -> (∀ node voters, action ≠ .elect node voters)
                ∧ (∀ node ∈ state.trusted, action ≠ .crash node)
                ∧ (∀ node, action ≠ .trust node)
                ∧ (∀ node, action ≠ .retire node))
        ∧ Properties.WeaklyFair behaviour start (.timeout primary)
        ∧ (∀ node ∈ state.trusted, Properties.WeaklyFair behaviour start (.report node))
        ∧ Properties.WeaklyFair behaviour start .activate := by
  refine ⟨
    fiveNodes,
    rolloutBehaviour,
    10,
    run fiveNodes received,
    1,
    ?_,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide,
    ?_,
    rolloutBehaviour_fair _ (by decide),
    fun node _ => rolloutBehaviour_fair _ (report_disabled_after_rollout node),
    rolloutBehaviour_fair _ (by decide)
  ⟩
  · rw [rolloutBehaviour_stateAt]
    decide
  · intro index action after chosen
    rw [rolloutBehaviour_actionAt] at chosen
    obtain ⟨offset, rfl⟩ := Nat.exists_eq_add_of_le after
    have inside : action ∈ rolloutActions.drop 10 :=
      List.mem_of_getElem? (by rw [List.getElem?_drop]; exact chosen)
    obtain ⟨noElection, noCrash, noTrust, noRetire⟩ :=
      quiet_undisturbed
        ((by decide : ∀ taken ∈ rolloutActions.drop 10, quiet taken = true) action inside)
    exact ⟨noElection, fun node _ => noCrash node, noTrust, noRetire⟩

theorem stopped_node_blocks_activation_until_retired_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state later : State) (node : NodeId) (actions : List Action),
        state ∈ behaviour
        ∧ state.phase = .distributing
        ∧ node ∈ state.trusted
        ∧ node ∉ state.unstarted
        ∧ node ∈ state.crashed
        ∧ node ∉ state.holders
        ∧ node ∉ state.reported
        ∧ Action.retire node ∉ actions
        ∧ CCF.Execution.Run (transitionSystem config) state actions later := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) stoppedNode (by decide)
  obtain ⟨later, enabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide : (step (run fiveNodes stoppedNode) (.send 1 2 .hybrid)).isSome = true)
  have finished : CCF.Execution.Run (transitionSystem fiveNodes) later [] later :=
    CCF.Execution.Run.nil (system := transitionSystem fiveNodes) later
  exact ⟨
    fiveNodes,
    behaviour,
    _,
    later,
    5,
    [.send 1 2 .hybrid],
    member,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide,
    CCF.Execution.Run.cons (system := transitionSystem fiveNodes) enabled finished
  ⟩

end PqIdentity.Proofs.Witnesses
