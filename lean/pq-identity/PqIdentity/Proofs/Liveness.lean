module

public import PqIdentity.Proofs.Steps
public import PqIdentity.Properties.Fairness
public import CCF.Proofs.Execution

/-!
Progress of the rollout: a quorum that holds the private key can activate the identity,
and eventually does if it stays up under a stable primary whose timer and activation are
weakly fair.
-/

@[expose] public section

namespace PqIdentity.Proofs

open Model

theorem timeout_holder_enabled {state : State} {node : NodeId}
    (distributing : state.phase = .distributing) (member : node ∈ state.trusted)
    (started : node ∉ state.unstarted) (live : node ∉ state.crashed)
    (fresh : node ∉ state.expired) (holds : node ∈ state.holders)
    : step state (.timeout node)
      = some { state with expired := node :: state.expired } := by
  simp only [step]
  unfold timeout
  simp [distributing, member, started, live, fresh, holds]

theorem activate_enabled {state : State} {primary : NodeId} {ackers : List NodeId}
    (distributing : state.phase = .distributing)
    (elected : state.primary = some primary) (expired : primary ∈ state.expired)
    (acked : primary ∈ ackers) (quorum : Quorum state ackers)
    (hold : ∀ acker ∈ ackers, acker ∈ state.holders)
    : step state (.activate ackers)
      = some
          {
            state with
              phase := .active
              ledger := state.ledger ++ [.activation]
          } := by
  obtain ⟨inTrusted, alive, _⟩ := quorum.2.1 primary acked
  have can : CanSign state primary := ⟨inTrusted, alive, fun _ => hold primary acked⟩
  simp only [step]
  unfold activate withCommitter
  rw [elected]
  simp only [can, ↓reduceIte]
  exact ite_eq_left ⟨distributing, expired, acked, quorum, hold⟩

theorem key_holding_majority_can_activate (config : Config) (state : State)
    (node : NodeId) (voters : List NodeId)
    (premises
      : state.phase = .distributing
        ∧ node ∈ voters
        ∧ Quorum state voters
        ∧ (∀ voter ∈ voters, voter ∈ state.holders))
    : ∃ actions later,
        actions.length ≤ 3
        ∧ CCF.Execution.Run (transitionSystem config) state actions later
        ∧ later.phase = .active
        ∧ later.primary = some node
        ∧ CanSign later node := by
  obtain ⟨distributing, inVoters, quorum, hold⟩ := premises
  obtain ⟨inTrusted, alive, started⟩ := quorum.2.1 node inVoters
  have holds := hold node inVoters
  have elected
      : step state (.elect node voters) = some { state with primary := some node } := by
    simp only [step]
    unfold elect
    exact ite_eq_left ⟨inVoters, quorum⟩
  by_cases fired : node ∈ state.expired
  · have activated :=
      activate_enabled (state := { state with primary := some node }) (ackers := voters)
        distributing rfl fired inVoters quorum hold
    exact ⟨
      [.elect node voters, .activate voters],
      _,
      by simp,
      .cons (system := transitionSystem config) elected
        (.cons (system := transitionSystem config) activated
          (.nil (system := transitionSystem config) _)),
      rfl,
      rfl,
      inTrusted,
      alive,
      fun _ => holds
    ⟩
  · have timed :=
      timeout_holder_enabled (state := { state with primary := some node }) distributing
        inTrusted started alive fired holds
    have activated :=
      activate_enabled
        (state :=
          {
            state with
              primary := some node
              expired := node :: state.expired
          })
        (ackers := voters) distributing rfl List.mem_cons_self inVoters quorum hold
    exact ⟨
      [.elect node voters, .timeout node, .activate voters],
      _,
      by simp,
      .cons (system := transitionSystem config) elected
        (.cons (system := transitionSystem config) timed
          (.cons (system := transitionSystem config) activated
            (.nil (system := transitionSystem config) _))),
      rfl,
      rfl,
      inTrusted,
      alive,
      fun _ => holds
    ⟩

/-- The key is being distributed, and the primary is part of a quorum that holds the
private key. -/
structure StableQuorum (state : State) (primary : NodeId) (quorum : List NodeId)
    : Prop where
  distributing : state.phase = .distributing
  elected : state.primary = some primary
  member : primary ∈ quorum
  running : Quorum state quorum
  hold : ∀ node ∈ quorum, node ∈ state.holders

/-- The action does not replace the primary, stop a node of the quorum, or change the
configuration. -/
def Undisturbed (quorum : List NodeId) (action : Action) : Prop :=
  (∀ node voters, action ≠ .elect node voters)
  ∧ (∀ node ∈ quorum, action ≠ .crash node)
  ∧ (∀ node, action ≠ .trust node)

theorem stableQuorum_step {state next : State} {action : Action} {primary : NodeId}
    {quorum : List NodeId} (stable : StableQuorum state primary quorum)
    (undisturbed : Undisturbed quorum action) (enabled : step state action = some next)
    : (StableQuorum next primary quorum
        ∧ (primary ∈ state.expired -> primary ∈ next.expired))
      ∨ next.phase = .active := by
  obtain ⟨noElection, noCrash, noTrust⟩ := undisturbed
  obtain ⟨distributing, elected, member, ⟨nodup, running, majority⟩, hold⟩ := stable
  cases action with
  | elect node voters => exact absurd rfl (noElection node voters)
  | crash node =>
      obtain rfl := crash_some enabled
      have outside : ∀ other ∈ quorum, other ≠ node :=
        fun other inside same => noCrash other inside (by rw [same])
      refine Or.inl ⟨⟨distributing, elected, member, ⟨nodup, ?_, majority⟩, ?_⟩, id⟩
      · intro other inside
        obtain ⟨inTrusted, alive, started⟩ := running other inside
        refine ⟨inTrusted, ?_, started⟩
        intro dead
        rcases List.mem_cons.mp dead with same | old
        · exact outside other inside same
        · exact alive old
      · intro other inside
        exact List.mem_filter.mpr ⟨hold other inside, by simpa using outside other inside⟩
  | trust node => exact absurd rfl (noTrust node)
  | start node =>
      obtain ⟨_, _, _, rfl⟩ := start_some enabled
      refine Or.inl ⟨⟨distributing, elected, member, ⟨nodup, ?_, majority⟩, hold⟩, id⟩
      intro other inside
      obtain ⟨inTrusted, alive, started⟩ := running other inside
      exact ⟨inTrusted, alive, fun unstarted => started (List.mem_filter.mp unstarted).1⟩
  | revoke node =>
      obtain ⟨_, _, _, _, rfl⟩ := revoke_some enabled
      exact Or.inl ⟨⟨distributing, elected, member, ⟨nodup, running, majority⟩, hold⟩, id⟩
  | propose =>
      obtain ⟨_, _, _, idle, _⟩ := propose_some enabled
      rw [distributing] at idle
      cases idle
  | send source target group =>
      obtain ⟨_, _, _, _, _, rfl⟩ := send_some enabled
      exact Or.inl ⟨⟨distributing, elected, member, ⟨nodup, running, majority⟩, hold⟩, id⟩
  | deliver transfer =>
      obtain ⟨_, _, _, _, rfl⟩ := deliver_some enabled
      exact
        Or.inl
          ⟨
            ⟨
              distributing,
              elected,
              member,
              ⟨nodup, running, majority⟩,
              fun other inside => List.mem_cons_of_mem _ (hold other inside)
            ⟩,
            id
          ⟩
  | timeout node =>
      obtain ⟨_, _, _, _, _, outcome⟩ := timeout_some enabled
      rcases outcome with ⟨_, rfl⟩ | ⟨keyless, rfl⟩
      · exact
          Or.inl
            ⟨
              ⟨distributing, elected, member, ⟨nodup, running, majority⟩, hold⟩,
              List.mem_cons_of_mem _
            ⟩
      · refine Or.inl ⟨⟨distributing, elected, member, ⟨nodup, ?_, majority⟩, hold⟩, id⟩
        intro other inside
        obtain ⟨inTrusted, alive, started⟩ := running other inside
        refine ⟨inTrusted, ?_, started⟩
        intro dead
        rcases List.mem_cons.mp dead with same | old
        · subst same
          exact keyless (hold other inside)
        · exact alive old
  | activate ackers =>
      obtain ⟨_, _, _, _, _, _, _, _, rfl⟩ := activate_some enabled
      exact Or.inr rfl
  | sign =>
      obtain ⟨_, _, _, rfl⟩ := sign_some enabled
      exact Or.inl ⟨⟨distributing, elected, member, ⟨nodup, running, majority⟩, hold⟩, id⟩
  | shutDown node =>
      obtain ⟨active, _⟩ := shutDown_some enabled
      rw [distributing] at active
      cases active

theorem behaviour_taken {config : Config}
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) {index : Nat}
    {action : Action} (chosen : behaviour.actionAt index = some action)
    : ∃ before after,
        behaviour.stateAt index = some before
        ∧ behaviour.stateAt (index + 1) = some after
        ∧ step before action = some after := by
  have present : (behaviour.states.get? (index + 1)).isSome :=
    (behaviour.valid_domains index).mp
      (by
        change (behaviour.actionAt index).isSome
        rw [chosen]
        rfl)
  obtain ⟨after, next⟩ := Option.isSome_iff_exists.mp present
  rcases Option.eq_none_or_eq_some (behaviour.stateAt index) with previous | ⟨before, previous⟩
  · have absent := behaviour.states.le_stable (Nat.le_succ index) previous
    rw [absent] at next
    cases next
  · exact ⟨
      before,
      after,
      previous,
      next,
      (behaviour.valid_step index before action previous chosen).trans next
    ⟩

theorem behaviour_previous {config : Config}
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) {index : Nat}
    {after : State} (next : behaviour.stateAt (index + 1) = some after)
    : ∃ before action,
        behaviour.stateAt index = some before
        ∧ behaviour.actionAt index = some action
        ∧ step before action = some after := by
  have present : (behaviour.actions.get? index).isSome :=
    (behaviour.valid_domains index).mpr
      (by
        change (behaviour.stateAt (index + 1)).isSome
        rw [next]
        rfl)
  obtain ⟨action, chosen⟩ := Option.isSome_iff_exists.mp present
  obtain ⟨before, reached, previous, following, stepped⟩ := behaviour_taken behaviour chosen
  rw [next] at following
  cases following
  exact ⟨before, action, previous, chosen, stepped⟩

/-- A fact that undisturbed steps preserve until the activation holds from `origin` on, in
a behaviour that is undisturbed from `start` and never activates. -/
theorem propagate {config : Config}
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) {start : Nat}
    {quorum : List NodeId} (holds : State -> Prop)
    (preserved
      : ∀ state next action,
          holds state
          -> Undisturbed quorum action
          -> step state action = some next
          -> holds next ∨ next.phase = .active)
    (undisturbed
      : ∀ index action,
          start ≤ index
          -> behaviour.actionAt index = some action
          -> Undisturbed quorum action)
    (never
      : ∀ index state,
          start ≤ index -> behaviour.stateAt index = some state -> state.phase ≠ .active)
    {origin : Nat} {state : State} (after : start ≤ origin)
    (found : behaviour.stateAt origin = some state) (initially : holds state)
    : ∀ index later,
        origin ≤ index -> behaviour.stateAt index = some later -> holds later := by
  intro index later ordered present
  obtain ⟨distance, rfl⟩ := Nat.exists_eq_add_of_le ordered
  clear ordered
  induction distance generalizing later with
  | zero =>
      rw [Nat.add_zero, found] at present
      cases present
      exact initially
  | succ distance ih =>
      obtain ⟨before, action, previous, chosen, stepped⟩ :=
        behaviour_previous behaviour (index := origin + distance) present
      rcases
        preserved before later action (ih before previous)
          (undisturbed _ action (by omega) chosen) stepped with
        kept | active
      · exact kept
      · exact absurd active (never (origin + distance + 1) later (by omega) present)

theorem stable_quorum_eventually_activates (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (start : Nat)
    (state : State) (primary : NodeId) (quorum : List NodeId)
    (premises
      : behaviour.stateAt start = some state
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
        ∧ Properties.WeaklyFair behaviour start (.activate quorum))
    : ∃ index active,
        start ≤ index
        ∧ behaviour.stateAt index = some active
        ∧ active.phase = .active := by
  obtain
    ⟨found, distributing, elected, member, running, hold, undisturbed, timerFair,
      activationFair⟩ :=
    premises
  have stable : StableQuorum state primary quorum :=
    ⟨distributing, elected, member, running, hold⟩
  refine Classical.byContradiction fun stuck => ?_
  have never
      : ∀ index reached,
          start ≤ index
          -> behaviour.stateAt index = some reached
          -> reached.phase ≠ .active :=
    fun index reached after present active => stuck ⟨index, reached, after, present, active⟩
  have stableLater :=
    propagate behaviour (fun reached => StableQuorum reached primary quorum)
      (fun _ _ _ kept quiet stepped => (stableQuorum_step kept quiet stepped).imp And.left id)
      undisturbed never (Nat.le_refl start) found stable
  have fired
      : ∃ origin reached,
          start ≤ origin
          ∧ behaviour.stateAt origin = some reached
          ∧ StableQuorum reached primary quorum
          ∧ primary ∈ reached.expired := by
    obtain ⟨later, after, taken | ⟨reached, present, disabled⟩⟩ :=
      timerFair start state (Nat.le_refl start) found
    · obtain ⟨before, next, present, following, stepped⟩ := behaviour_taken behaviour taken
      have beforeStable := stableLater later before after present
      have nextExpired : primary ∈ next.expired := by
        obtain ⟨_, _, _, _, _, outcome⟩ := timeout_some stepped
        rcases outcome with ⟨_, rfl⟩ | ⟨keyless, _⟩
        · exact List.mem_cons_self
        · exact absurd (beforeStable.hold primary member) keyless
      exact ⟨
        later + 1,
        next,
        by omega,
        following,
        stableLater (later + 1) next (by omega) following,
        nextExpired
      ⟩
    · have reachedStable := stableLater later reached after present
      obtain ⟨inTrusted, alive, started⟩ := reachedStable.running.2.1 primary member
      refine ⟨later, reached, after, present, reachedStable, ?_⟩
      refine Classical.byContradiction fun fresh => ?_
      rw [
        timeout_holder_enabled reachedStable.distributing inTrusted started alive fresh
          (reachedStable.hold primary member)
      ] at disabled
      cases disabled
  obtain ⟨origin, reached, after, present, reachedStable, expired⟩ := fired
  have expiredLater :=
    propagate behaviour
      (fun current => StableQuorum current primary quorum ∧ primary ∈ current.expired)
      (fun _ _ _ kept quiet stepped =>
        (stableQuorum_step kept.1 quiet stepped).imp
          (fun next => ⟨next.1, next.2 kept.2⟩) id)
      undisturbed never after present ⟨reachedStable, expired⟩
  obtain ⟨later, ordered, taken | ⟨current, currentPresent, disabled⟩⟩ :=
    activationFair origin reached after present
  · obtain ⟨before, next, _, following, stepped⟩ := behaviour_taken behaviour taken
    obtain ⟨_, _, _, _, _, _, _, _, rfl⟩ := activate_some stepped
    exact never (later + 1) _ (by omega) following rfl
  · obtain ⟨currentStable, currentExpired⟩ :=
      expiredLater later current ordered currentPresent
    rw [
      activate_enabled currentStable.distributing currentStable.elected currentExpired
        currentStable.member currentStable.running currentStable.hold
    ] at disabled
    cases disabled

end PqIdentity.Proofs
