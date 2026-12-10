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

/-- Node 1 is elected, generates the key and sends it to nodes 2 and 3. -/
def distribution : List Action :=
  [.elect 1 [1, 2, 3], .propose, .send 1 2 .hybrid, .send 1 3 .hybrid]

/-- Nodes 2 and 3 receive the key. Nodes 4 and 5 never receive it. -/
def received : List Action :=
  distribution ++ [.deliver ⟨2, .hybrid⟩, .deliver ⟨3, .hybrid⟩]

/-- The timer of node 1 fires. -/
def expiredPrimary : List Action :=
  received ++ [.timeout 1]

/-- Node 1 activates the identity, and nodes 2 and 3 acknowledge it. The timers of the
other nodes have not fired. -/
def rollout : List Action :=
  expiredPrimary ++ [.activate [1, 2, 3]]

/-- After the rollout, node 5, which does not hold the key, is elected by nodes 2 and 3
and itself. -/
def keylessElected : List Action :=
  rollout ++ [.elect 5 [2, 3, 5]]

/-- While the key is being distributed, node 6 joins and is sent the key. -/
def joinerDuringDistribution : List Action :=
  [.elect 1 [1, 2, 3], .propose, .trust 6, .send 1 6 .hybrid, .deliver ⟨6, .hybrid⟩]

/-- Node 1 generates the key, and the timers of the four other nodes fire before any of
them receives it. -/
def lostQuorum : List Action :=
  [.elect 1 [1, 2, 3], .propose, .timeout 2, .timeout 3, .timeout 4, .timeout 5]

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

theorem activation_needs_key_holding_majority_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state next : State) (ackers : List NodeId),
        state ∈ behaviour ∧ step state (.activate ackers) = some next := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) expiredPrimary (by decide)
  obtain ⟨next, enabled⟩ :=
    Option.isSome_iff_exists.mp
      (by decide
        : (step (run fiveNodes expiredPrimary) (.activate [1, 2, 3])).isSome = true)
  exact ⟨fiveNodes, behaviour, _, next, [1, 2, 3], member, enabled⟩

theorem keyless_nodes_shut_down_after_activation_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (node : NodeId),
        state ∈ behaviour
        ∧ state.phase = .active
        ∧ node ∈ state.trusted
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

theorem key_holding_majority_elects_signer_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (node : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase = .active
        ∧ node ∈ voters
        ∧ Quorum state voters
        ∧ (∀ voter ∈ voters, voter ∈ state.holders) := by
  obtain ⟨behaviour, member⟩ := run_member (config := fiveNodes) (by decide) rollout (by decide)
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
    by decide
  ⟩

theorem key_holding_majority_can_activate_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (node : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase = .distributing
        ∧ node ∈ voters
        ∧ Quorum state voters
        ∧ (∀ voter ∈ voters, voter ∈ state.holders) := by
  obtain ⟨behaviour, member⟩ := run_member (config := fiveNodes) (by decide) received (by decide)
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

/-- The rollout behaviour ends with the identity active, so every action of the rollout
is disabled in its last state. -/
theorem rolloutBehaviour_fair (action : Action)
    (disabled : step (run fiveNodes rollout) action = none)
    : Properties.WeaklyFair rolloutBehaviour 6 action := by
  intro index current _ present
  exact ⟨
    8,
    rolloutBehaviour_ends present,
    Or.inr ⟨run fiveNodes rollout, rolloutBehaviour_last, disabled⟩
  ⟩

theorem stable_quorum_eventually_activates_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (start : Nat) (state : State) (primary : NodeId) (quorum : List NodeId),
        behaviour.stateAt start = some state
        ∧ state.phase = .distributing
        ∧ state.primary = some primary
        ∧ primary ∈ quorum
        ∧ Quorum state quorum
        ∧ (∀ node ∈ quorum, node ∈ state.holders)
        ∧ (∀ index action,
            start ≤ index
            -> behaviour.actionAt index = some action
            -> (∀ node voters, action ≠ .elect node voters)
                ∧ (∀ node ∈ quorum, action ≠ .crash node)
                ∧ (∀ node, action ≠ .trust node))
        ∧ Properties.WeaklyFair behaviour start (.timeout primary)
        ∧ Properties.WeaklyFair behaviour start (.activate quorum) := by
  refine ⟨
    fiveNodes,
    rolloutBehaviour,
    6,
    run fiveNodes received,
    1,
    [1, 2, 3],
    ?_,
    by decide,
    by decide,
    by decide,
    by decide,
    by decide,
    ?_,
    rolloutBehaviour_fair _ (by decide),
    rolloutBehaviour_fair _ (by decide)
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
      exact ⟨fun _ _ same => (by cases same), fun _ _ same => (by cases same),
        fun _ same => (by cases same)⟩
    · obtain rfl : Action.activate [1, 2, 3] = action := found
      exact ⟨fun _ _ same => (by cases same), fun _ _ same => (by cases same),
        fun _ same => (by cases same)⟩

theorem keyless_primary_cannot_commit_witness
    : ∃ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config))
        (state : State) (primary : NodeId),
        state ∈ behaviour
        ∧ state.phase = .active
        ∧ state.primary = some primary
        ∧ primary ∉ state.holders := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) keylessElected (by decide)
  exact ⟨fiveNodes, behaviour, _, 5, member, by decide, by decide, by decide⟩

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
        (state : State),
        state ∈ behaviour
        ∧ state.phase = .distributing
        ∧ (∀ node voters, step state (.elect node voters) = none) := by
  obtain ⟨behaviour, member⟩ :=
    run_member (config := fiveNodes) (by decide) lostQuorum (by decide)
  refine ⟨fiveNodes, behaviour, _, member, by decide, ?_⟩
  intro node voters
  have trusted : (run fiveNodes lostQuorum).trusted = [1, 2, 3, 4, 5] := by decide
  have crashed : (run fiveNodes lostQuorum).crashed = [5, 4, 3, 2] := by decide
  simp only [step]
  unfold elect
  apply ite_eq_right
  intro ⟨_, nodup, live, majority⟩
  have onlyFirst : ∀ voter ∈ voters, voter = 1 := by
    intro voter inside
    obtain ⟨status, alive, _⟩ := live voter inside
    rw [trusted] at status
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
  rw [trusted] at majority
  simp only [List.length_cons, List.length_nil] at majority
  omega

end PqIdentity.Proofs.Witnesses
