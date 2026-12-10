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

/-- Node 1 is elected, generates key 0 and sends it to nodes 2 and 3. -/
def distribution : List Action :=
  [.elect 1 [1, 2, 3], .propose 0, .send 1 2 .hybrid, .send 1 3 .hybrid]

/-- Nodes 2 and 3 receive key 0. Nodes 4 and 5 never receive it. -/
def received : List Action :=
  distribution ++ [.deliver ⟨1, 2, 0, .hybrid⟩, .deliver ⟨1, 3, 0, .hybrid⟩]

/-- The timer of node 1 fires. -/
def expiredPrimary : List Action :=
  received ++ [.timeout 1]

/-- Node 1 activates key 0. The timers of the other nodes have not fired. -/
def rollout : List Action :=
  expiredPrimary ++ [.activate]

/-- After the rollout, node 5, which does not hold the key, is elected by nodes 2 and 3
and itself. -/
def keylessElected : List Action :=
  rollout ++ [.elect 5 [2, 3, 5]]

/-- After the rollout, node 6 joins and is sent key 0. -/
def joinerReady : List Action :=
  rollout ++ [.trust 6, .send 1 6 .hybrid, .deliver ⟨1, 6, 0, .hybrid⟩]

/-- While key 0 is being distributed, node 6 joins and is sent the key. -/
def joinerDuringDistribution : List Action :=
  [
    .elect 1 [1, 2, 3],
    .propose 0,
    .trust 6,
    .send 1 6 .hybrid,
    .deliver ⟨1, 6, 0, .hybrid⟩
  ]

/-- Node 1 generates key 0, and the timers of the four other nodes fire before any of
them receives it. -/
def lostQuorum : List Action :=
  [.elect 1 [1, 2, 3], .propose 0, .timeout 2, .timeout 3, .timeout 4, .timeout 5]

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
    run_member (config := fiveNodes) (by decide) [.elect 1 [1, 2, 3], .propose 0] (by decide)
  obtain ⟨next, enabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide
        : (step (run fiveNodes [.elect 1 [1, 2, 3], .propose 0])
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
    run_member (config := fiveNodes) (by decide) received (by decide)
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
        (state : State) (key : KeyId),
        state ∈ behaviour ∧ Entry.activation key ∈ state.ledger := by
  obtain ⟨behaviour, member⟩ := run_member (config := fiveNodes) (by decide) rollout (by decide)
  exact ⟨fiveNodes, behaviour, _, 0, member, by decide⟩

theorem committed_key_stays_current_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (key : KeyId) (generator : NodeId),
        state ∈ behaviour ∧ Entry.commitment key generator ∈ state.ledger := by
  obtain ⟨behaviour, member⟩ := run_member (config := fiveNodes) (by decide) rollout (by decide)
  exact ⟨fiveNodes, behaviour, _, 0, 1, member, by decide⟩

/-- Node 1 is elected, generates key 0 and stops before sending it. -/
def generatorStopped : List Action := [.elect 1 [1, 2, 3], .propose 0, .crash 1]

theorem lost_key_is_never_activated_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state later : State) (key : KeyId) (action : Action),
        state ∈ behaviour
        ∧ state.phase = .distributing key
        ∧ state.holders = []
        ∧ state.wire = []
        ∧ CCF.Execution.Run (transitionSystem config) state [action] later := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) generatorStopped (by decide)
  obtain ⟨later, enabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide : (step (run fiveNodes generatorStopped) (.timeout 2)).isSome = true)
  have finished : CCF.Execution.Run (transitionSystem fiveNodes) later [] later :=
    CCF.Execution.Run.nil (system := transitionSystem fiveNodes) later
  exact ⟨
    fiveNodes,
    behaviour,
    _,
    later,
    0,
    .timeout 2,
    member,
    by decide,
    by decide,
    by decide,
    CCF.Execution.Run.cons (system := transitionSystem fiveNodes) enabled finished
  ⟩

theorem signatures_after_activation_are_dual_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (first second : Nat) (key : KeyId) (pq : Option KeyId),
        state ∈ behaviour
        ∧ first < second
        ∧ state.ledger[first]? = some (.activation key)
        ∧ state.ledger[second]? = some (.signature pq) := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) (rollout ++ [.sign]) (by decide)
  exact ⟨
    fiveNodes,
    behaviour,
    _,
    6,
    7,
    0,
    some 0,
    member,
    by decide,
    by decide,
    by decide
  ⟩

theorem timeout_shuts_down_exactly_keyless_nodes_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state kept stopped : State) (holder keyless : NodeId),
        state ∈ behaviour
        ∧ holder ∈ state.holders
        ∧ keyless ∉ state.holders
        ∧ step state (.timeout holder) = some kept
        ∧ step state (.timeout keyless) = some stopped := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) received (by decide)
  obtain ⟨kept, holderEnabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide : (step (run fiveNodes received) (.timeout 2)).isSome = true)
  obtain ⟨stopped, keylessEnabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide : (step (run fiveNodes received) (.timeout 4)).isSome = true)
  exact ⟨
    fiveNodes,
    behaviour,
    _,
    kept,
    stopped,
    2,
    4,
    member,
    by decide,
    by decide,
    holderEnabled,
    keylessEnabled
  ⟩

theorem timeout_survivors_hold_key_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (node : NodeId),
        state ∈ behaviour ∧ node ∈ state.expired ∧ node ∉ state.crashed := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) expiredPrimary (by decide)
  exact ⟨fiveNodes, behaviour, _, 1, member, by decide, by decide⟩

theorem activation_only_after_timeout_by_key_holder_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State),
        state ∈ behaviour ∧ step state .activate = some next := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) expiredPrimary (by decide)
  obtain ⟨next, enabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide : (step (run fiveNodes expiredPrimary) .activate).isSome = true)
  exact ⟨fiveNodes, behaviour, _, next, member, enabled⟩

theorem shutdown_only_without_key_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State) (node : NodeId),
        state ∈ behaviour ∧ step state (.shutDown node) = some next := by
  obtain ⟨behaviour, member⟩ := run_member (config := fiveNodes) (by decide) rollout (by decide)
  obtain ⟨next, enabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide : (step (run fiveNodes rollout) (.shutDown 4)).isSome = true)
  exact ⟨fiveNodes, behaviour, _, next, 4, member, enabled⟩

theorem keyless_node_can_shut_down_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (node : NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ (node ∈ state.trusted ∨ node ∈ state.retiring)
        ∧ node ∉ state.unstarted
        ∧ node ∉ state.crashed
        ∧ node ∉ state.holders := by
  obtain ⟨behaviour, member⟩ := run_member (config := fiveNodes) (by decide) rollout (by decide)
  exact ⟨
    fiveNodes,
    behaviour,
    _,
    4,
    member,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide
  ⟩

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

theorem key_holding_majority_elects_signer_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (node : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ node ∈ voters
        ∧ voters.Nodup
        ∧ (∀ voter ∈ voters,
            voter ∈ state.trusted
            ∧ voter ∉ state.crashed
            ∧ voter ∉ state.unstarted
            ∧ voter ∈ state.holders)
        ∧ state.trusted.length < 2 * configurationVotes state.trusted voters
        ∧ step state .sign = none := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) keylessElected (by decide)
  exact ⟨
    fiveNodes,
    behaviour,
    _,
    2,
    [1, 2, 3],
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
    run_member (config := fiveNodes) (by decide) keylessElected (by decide)
  exact ⟨fiveNodes, behaviour, _, 5, [2, 3, 5], member, by decide, by decide, by decide⟩

/-- A node of the configuration whose timer has not fired can be elected after the
activation without holding the key. -/
theorem keyless_node_elected_after_activation
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (primary : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ state.primary = some (primary, voters)
        ∧ primary ∈ state.trusted
        ∧ primary ∉ state.crashed
        ∧ primary ∉ state.holders
        ∧ (∀ voter ∈ voters, voter ∉ state.crashed)
        ∧ state.trusted.length < 2 * configurationVotes state.trusted voters := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) keylessElected (by decide)
  exact ⟨
    fiveNodes,
    behaviour,
    _,
    5,
    [2, 3, 5],
    member,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide
  ⟩

theorem length_le_one_of_nodup_of_all_eq {value : NodeId}
    : ∀ {nodes : List NodeId},
        nodes.Nodup -> (∀ node ∈ nodes, node = value) -> nodes.length ≤ 1
  | [], _, _ => Nat.zero_le _
  | [_], _, _ => Nat.le_refl _
  | first :: second :: _, nodup, same => by
      have firstSame := same first (by simp)
      have secondSame := same second (by simp)
      have distinct : first ≠ second := by
        intro equal
        subst equal
        simp at nodup
      exact absurd (firstSame.trans secondSame.symm) distinct

/-- The timers of four of five nodes can fire before they receive the key. They shut
down, and the node that remains cannot be elected: no election is possible. -/
theorem timeouts_can_leave_no_quorum
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (key : KeyId),
        state ∈ behaviour
        ∧ state.phase = .distributing key
        ∧ (∀ node voters, step state (.elect node voters) = none) := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) lostQuorum (by decide)
  refine ⟨fiveNodes, behaviour, _, 0, member, by decide, ?_⟩
  intro node voters
  have trusted : (run fiveNodes lostQuorum).trusted = [1, 2, 3, 4, 5] := by decide
  have retiring : (run fiveNodes lostQuorum).retiring = [] := by decide
  have crashed : (run fiveNodes lostQuorum).crashed = [5, 4, 3, 2] := by decide
  simp only [step]
  unfold elect
  apply ite_eq_right
  intro ⟨_, nodup, live, majority⟩
  have onlyFirst : ∀ voter ∈ voters, voter = 1 := by
    intro voter inside
    obtain ⟨status, alive, _⟩ := live voter inside
    rw [trusted, retiring] at status
    rw [crashed] at alive
    simp at status alive
    obtain ⟨notFifth, notFourth, notThird, notSecond⟩ := alive
    rcases status with first | second | third | fourth | fifth
    · exact first
    · exact absurd second notSecond
    · exact absurd third notThird
    · exact absurd fourth notFourth
    · exact absurd fifth notFifth
  have short := length_le_one_of_nodup_of_all_eq nodup onlyFirst
  have counted : configurationVotes (run fiveNodes lostQuorum).trusted voters ≤ voters.length :=
    List.countP_le_length
  rw [trusted] at majority counted
  simp only [List.length_cons, List.length_nil] at majority
  omega

theorem key_holding_majority_can_activate_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (key : KeyId) (node : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase = .distributing key
        ∧ node ∈ voters
        ∧ voters.Nodup
        ∧ (∀ voter ∈ voters,
            voter ∈ state.trusted
            ∧ voter ∉ state.crashed
            ∧ voter ∉ state.unstarted
            ∧ voter ∈ state.holders)
        ∧ state.trusted.length < 2 * configurationVotes state.trusted voters := by
  obtain ⟨behaviour, member⟩ := run_member (config := fiveNodes) (by decide) received (by decide)
  exact ⟨
    fiveNodes,
    behaviour,
    _,
    0,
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

theorem rolloutBehaviour_stateAt (index : Nat)
    : rolloutBehaviour.stateAt index
      = (initialState fiveNodes
          :: (record (initialState fiveNodes) rollout).map Prod.snd)[index]? :=
  CCF.Execution.ofSteps_stateAt index

theorem rolloutBehaviour_actionAt (index : Nat)
    : rolloutBehaviour.actionAt index
      = ((record (initialState fiveNodes) rollout).map Prod.fst)[index]? :=
  CCF.Execution.ofSteps_actionAt index

theorem rolloutBehaviour_ends {index : Nat} {current : State}
    (present : rolloutBehaviour.stateAt index = some current)
    : index ≤ 8 := by
  rw [rolloutBehaviour_stateAt] at present
  obtain ⟨bound, _⟩ := List.getElem?_eq_some_iff.mp present
  have length
      : (initialState fiveNodes
            :: (record (initialState fiveNodes) rollout).map Prod.snd).length
        = 9 := by
    decide
  omega

theorem rolloutBehaviour_last
    : rolloutBehaviour.stateAt 8 = some (run fiveNodes rollout) := by
  rw [rolloutBehaviour_stateAt]
  decide

theorem stable_key_holding_primary_eventually_activates_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (start : Nat) (state : State) (key : KeyId) (primary : NodeId)
        (voters : List NodeId),
        behaviour.stateAt start = some state
        ∧ state.phase = .distributing key
        ∧ state.primary = some (primary, voters)
        ∧ primary ∈ state.holders
        ∧ CanSign state primary
        ∧ primary ∉ state.unstarted
        ∧ (∀ index action,
            start ≤ index
            -> behaviour.actionAt index = some action
            -> (∀ node electors, action ≠ .elect node electors)
                ∧ action ≠ .crash primary
                ∧ action ≠ .completeRetirement primary)
        ∧ (∀ index current,
            start ≤ index
            -> behaviour.stateAt index = some current
            -> ∃ later,
                index ≤ later
                ∧ (behaviour.actionAt later = some (.timeout primary)
                    ∨ ∃ reached,
                        behaviour.stateAt later = some reached
                        ∧ step reached (.timeout primary) = none))
        ∧ (∀ index current,
            start ≤ index
            -> behaviour.stateAt index = some current
            -> ∃ later,
                index ≤ later
                ∧ (behaviour.actionAt later = some .activate
                    ∨ ∃ reached,
                        behaviour.stateAt later = some reached
                        ∧ step reached .activate = none)) := by
  refine ⟨
    fiveNodes,
    rolloutBehaviour,
    6,
    run fiveNodes received,
    0,
    1,
    [1, 2, 3],
    ?_,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide,
    ?_,
    ?_,
    ?_
  ⟩
  · rw [rolloutBehaviour_stateAt]
    decide
  · intro index action after chosen
    rw [rolloutBehaviour_actionAt] at chosen
    obtain ⟨bound, found⟩ := List.getElem?_eq_some_iff.mp chosen
    have length : ((record (initialState fiveNodes) rollout).map Prod.fst).length = 8 := by
      decide
    obtain rfl | rfl : index = 6 ∨ index = 7 := by omega
    · obtain rfl : Action.timeout 1 = action := found
      exact ⟨fun _ _ same => (by cases same), by decide, by decide⟩
    · obtain rfl : Action.activate = action := found
      exact ⟨fun _ _ same => (by cases same), by decide, by decide⟩
  · intro index current _ present
    exact ⟨
      8,
      rolloutBehaviour_ends present,
      Or.inr ⟨run fiveNodes rollout, rolloutBehaviour_last, by decide⟩
    ⟩
  · intro index current _ present
    exact ⟨
      8,
      rolloutBehaviour_ends present,
      Or.inr ⟨run fiveNodes rollout, rolloutBehaviour_last, by decide⟩
    ⟩

end PqIdentity.Proofs.Witnesses
