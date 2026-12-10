module

public import PqIdentity.Proofs.Invariant
public import CCF.Proofs.Execution

/-!
Progress of the rollout: a majority that holds the private key can activate the identity,
and a stable primary that holds it eventually does, if its timer and the activation are
weakly fair.
-/

@[expose] public section

namespace PqIdentity.Proofs

open Model

theorem timeout_holder_enabled {state : State} {key : KeyId} {node : NodeId}
    (distributing : state.phase = .distributing key)
    (member : node ∈ state.trusted ∨ node ∈ state.retiring)
    (started : node ∉ state.unstarted) (live : node ∉ state.crashed)
    (fresh : node ∉ state.expired) (holds : node ∈ state.holders)
    : step state (.timeout node)
      = some { state with expired := node :: state.expired } := by
  simp only [step]
  unfold timeout
  rw [distributing]
  simp [member, started, live, fresh, holds]

theorem activate_enabled {state : State} {key : KeyId} {primary : NodeId}
    {voters : List NodeId} (distributing : state.phase = .distributing key)
    (elected : state.primary = some (primary, voters))
    (member : primary ∈ state.trusted ∨ primary ∈ state.retiring)
    (live : primary ∉ state.crashed) (holds : primary ∈ state.holders)
    (expired : primary ∈ state.expired)
    : step state .activate
      = some
          {
            state with
              phase := .active key
              ledger := state.ledger ++ [.activation key]
          } := by
  have can : CanSign state primary := ⟨member, live, fun _ => holds⟩
  simp only [step]
  unfold activate withCommitter
  rw [elected]
  simp only [can, ↓reduceIte]
  rw [distributing]
  simp [expired, holds]

theorem key_holding_majority_can_activate (config : Config) (state : State) (key : KeyId)
    (node : NodeId) (voters : List NodeId)
    (premises
      : state.phase = .distributing key
        ∧ node ∈ voters
        ∧ voters.Nodup
        ∧ (∀ voter ∈ voters,
            voter ∈ state.trusted
            ∧ voter ∉ state.crashed
            ∧ voter ∉ state.unstarted
            ∧ voter ∈ state.holders)
        ∧ state.trusted.length < 2 * configurationVotes state.trusted voters)
    : ∃ actions later,
        actions.length ≤ 3
        ∧ CCF.Execution.Run (transitionSystem config) state actions later
        ∧ later.phase = .active key
        ∧ later.primary = some (node, voters)
        ∧ CanSign later node := by
  obtain ⟨distributing, inVoters, nodup, live, majority⟩ := premises
  obtain ⟨inTrusted, alive, started, holds⟩ := live node inVoters
  have eligible
      : ∀ voter ∈ voters,
          (voter ∈ state.trusted ∨ voter ∈ state.retiring)
          ∧ voter ∉ state.crashed
          ∧ voter ∉ state.unstarted :=
    fun voter inside =>
      ⟨Or.inl (live voter inside).1, (live voter inside).2.1, (live voter inside).2.2.1⟩
  have elected
      : step state (.elect node voters)
        = some { state with primary := some (node, voters) } := by
    simp only [step]
    unfold elect
    exact ite_eq_left ⟨inVoters, nodup, eligible, majority⟩
  by_cases fired : node ∈ state.expired
  · have activated :=
      activate_enabled (state := { state with primary := some (node, voters) })
        distributing rfl (Or.inl inTrusted) alive holds fired
    exact ⟨
      [.elect node voters, .activate],
      _,
      by simp,
      .cons (system := transitionSystem config) elected
        (.cons (system := transitionSystem config) activated
          (.nil (system := transitionSystem config) _)),
      rfl,
      rfl,
      Or.inl inTrusted,
      alive,
      fun _ => holds
    ⟩
  · have timed :=
      timeout_holder_enabled (state := { state with primary := some (node, voters) })
        distributing (Or.inl inTrusted) started alive fired holds
    have activated :=
      activate_enabled
        (state :=
          {
            state with
              primary := some (node, voters)
              expired := node :: state.expired
          })
        distributing rfl (Or.inl inTrusted) alive holds List.mem_cons_self
    exact ⟨
      [.elect node voters, .timeout node, .activate],
      _,
      by simp,
      .cons (system := transitionSystem config) elected
        (.cons (system := transitionSystem config) timed
          (.cons (system := transitionSystem config) activated
            (.nil (system := transitionSystem config) _))),
      rfl,
      rfl,
      Or.inl inTrusted,
      alive,
      fun _ => holds
    ⟩

/-- The rollout is in progress under a started primary that holds the private key and can
sign. -/
structure StablePrimary (state : State) (key : KeyId) (primary : NodeId)
    (voters : List NodeId)
    : Prop where
  distributing : state.phase = .distributing key
  elected : state.primary = some (primary, voters)
  holds : primary ∈ state.holders
  member : primary ∈ state.trusted ∨ primary ∈ state.retiring
  live : primary ∉ state.crashed
  started : primary ∉ state.unstarted
  logged : Entry.trust primary ∈ state.ledger

/-- The action does not replace or stop the primary. -/
def Undisturbed (primary : NodeId) (action : Action) : Prop :=
  (∀ node electors, action ≠ .elect node electors)
  ∧ action ≠ .crash primary
  ∧ action ≠ .completeRetirement primary

theorem stablePrimary_step {state next : State} {action : Action} {key : KeyId}
    {primary : NodeId} {voters : List NodeId}
    (stable : StablePrimary state key primary voters)
    (undisturbed : Undisturbed primary action)
    (enabled : step state action = some next)
    : (StablePrimary next key primary voters
        ∧ (primary ∈ state.expired -> primary ∈ next.expired))
      ∨ next.phase = .active key := by
  obtain ⟨noElection, noCrash, noRetirement⟩ := undisturbed
  obtain ⟨distributing, elected, holds, member, live, started, logged⟩ := stable
  cases action with
  | elect node electors => exact absurd rfl (noElection node electors)
  | crash node =>
      obtain rfl := crash_some enabled
      have distinct : primary ≠ node := fun same => noCrash (by rw [same])
      refine Or.inl ⟨⟨distributing, elected, ?_, member, ?_, started, logged⟩, id⟩
      · exact List.mem_filter.mpr ⟨holds, by simpa using distinct⟩
      · intro dead
        rcases List.mem_cons.mp dead with same | old
        · exact distinct same
        · exact live old
  | trust node =>
      obtain ⟨_, _, _, _, _, fresh, rfl⟩ := trust_some enabled
      have distinct : primary ≠ node := by
        intro same
        subst same
        exact fresh logged
      refine
        Or.inl
          ⟨
            ⟨
              distributing,
              elected,
              holds,
              member.imp (List.mem_cons_of_mem _) id,
              live,
              ?_,
              List.mem_append_left _ logged
            ⟩,
            id
          ⟩
      intro unstarted
      rcases List.mem_cons.mp unstarted with same | old
      · exact distinct same
      · exact started old
  | start node =>
      obtain ⟨_, _, _, rfl⟩ := start_some enabled
      exact
        Or.inl
          ⟨
            ⟨
              distributing,
              elected,
              holds,
              member,
              live,
              fun inside => started (List.mem_filter.mp inside).1,
              logged
            ⟩,
            id
          ⟩
  | retire node =>
      obtain ⟨_, _, _, _, _, rfl⟩ := retire_some enabled
      refine Or.inl
        ⟨
          ⟨
            distributing,
            elected,
            holds,
            ?_,
            live,
            started,
            List.mem_append_left _ logged
          ⟩,
          id
        ⟩
      rcases member with trusted | retiring
      · by_cases same : primary = node
        · subst same
          exact Or.inr List.mem_cons_self
        · exact Or.inl (List.mem_filter.mpr ⟨trusted, by simpa using same⟩)
      · exact Or.inr (List.mem_cons_of_mem _ retiring)
  | completeRetirement node =>
      obtain ⟨_, _, _, _, _, rfl⟩ := completeRetirement_some enabled
      have distinct : primary ≠ node := fun same => noRetirement (by rw [same])
      exact Or.inl
        ⟨
          ⟨
            distributing,
            elected,
            holds,
            member.imp id
              (fun retiring => List.mem_filter.mpr ⟨retiring, by simpa using distinct⟩),
            live,
            started,
            List.mem_append_left _ logged
          ⟩,
          id
        ⟩
  | revoke node =>
      obtain ⟨_, _, _, _, _, rfl⟩ := revoke_some enabled
      exact
        Or.inl
          ⟨
            ⟨distributing, elected, holds, member, live, started, List.mem_append_left _ logged⟩,
            id
          ⟩
  | propose proposed =>
      obtain ⟨_, _, _, _, idle, _⟩ := propose_some enabled
      rw [distributing] at idle
      cases idle
  | send source target group =>
      obtain ⟨_, _, _, _, _, _, _, rfl⟩ := send_some enabled
      exact Or.inl ⟨⟨distributing, elected, holds, member, live, started, logged⟩, id⟩
  | deliver transfer =>
      obtain ⟨_, _, _, _, _, _, rfl⟩ := deliver_some enabled
      exact
        Or.inl
          ⟨
            ⟨distributing, elected, List.mem_cons_of_mem _ holds, member, live, started, logged⟩,
            id
          ⟩
  | timeout node =>
      obtain ⟨_, _, _, _, _, _, outcome⟩ := timeout_some enabled
      rcases outcome with ⟨_, rfl⟩ | ⟨keyless, rfl⟩
      · exact
          Or.inl
            ⟨
              ⟨distributing, elected, holds, member, live, started, logged⟩,
              List.mem_cons_of_mem _
            ⟩
      · have distinct : primary ≠ node := by
          intro same
          subst same
          exact keyless holds
        refine Or.inl ⟨⟨distributing, elected, holds, member, ?_, started, logged⟩, id⟩
        intro dead
        rcases List.mem_cons.mp dead with same | old
        · exact distinct same
        · exact live old
  | activate =>
      obtain ⟨_, _, activated, _, _, current, _, _, rfl⟩ := activate_some enabled
      rw [distributing] at current
      cases current
      exact Or.inr rfl
  | sign =>
      obtain ⟨_, _, _, _, rfl⟩ := sign_some enabled
      exact
        Or.inl
          ⟨
            ⟨distributing, elected, holds, member, live, started, List.mem_append_left _ logged⟩,
            id
          ⟩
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
    {key : KeyId} {primary : NodeId} (holds : State -> Prop)
    (preserved
      : ∀ state next action,
          holds state
          -> Undisturbed primary action
          -> step state action = some next
          -> holds next ∨ next.phase = .active key)
    (undisturbed
      : ∀ index action,
          start ≤ index
          -> behaviour.actionAt index = some action
          -> Undisturbed primary action)
    (never
      : ∀ index state,
          start ≤ index
          -> behaviour.stateAt index = some state
          -> state.phase ≠ .active key)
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

theorem stable_key_holding_primary_eventually_activates (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (start : Nat)
    (state : State) (key : KeyId) (primary : NodeId) (voters : List NodeId)
    (premises
      : behaviour.stateAt start = some state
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
                        ∧ step reached .activate = none)))
    : ∃ index active,
        start ≤ index
        ∧ behaviour.stateAt index = some active
        ∧ active.phase = .active key := by
  obtain
    ⟨found, distributing, elected, holds, can, started, undisturbed, timerFair,
      activationFair⟩ :=
    premises
  have inv :=
    invariant_reachable (behaviour.reachable (CCF.Execution.Behaviour.stateAt_mem found))
  have logged : Entry.trust primary ∈ state.ledger :=
    can.1.elim (inv.trustedLogged primary) (inv.retiringLogged primary)
  have stable : StablePrimary state key primary voters :=
    ⟨distributing, elected, holds, can.1, can.2.1, started, logged⟩
  refine Classical.byContradiction fun stuck => ?_
  have never
      : ∀ index reached,
          start ≤ index
          -> behaviour.stateAt index = some reached
          -> reached.phase ≠ .active key :=
    fun index reached after present active => stuck ⟨index, reached, after, present, active⟩
  have stableLater :=
    propagate behaviour (fun reached => StablePrimary reached key primary voters)
      (fun _ _ _ kept quiet stepped => (stablePrimary_step kept quiet stepped).imp And.left id)
      undisturbed never (Nat.le_refl start) found stable
  have fired
      : ∃ origin reached,
          start ≤ origin
          ∧ behaviour.stateAt origin = some reached
          ∧ StablePrimary reached key primary voters
          ∧ primary ∈ reached.expired := by
    obtain ⟨later, after, taken | ⟨reached, present, disabled⟩⟩ :=
      timerFair start state (Nat.le_refl start) found
    · obtain ⟨before, next, present, following, stepped⟩ := behaviour_taken behaviour taken
      have beforeStable := stableLater later before after present
      have nextExpired : primary ∈ next.expired := by
        obtain ⟨_, _, _, _, _, _, outcome⟩ := timeout_some stepped
        rcases outcome with ⟨_, rfl⟩ | ⟨keyless, _⟩
        · exact List.mem_cons_self
        · exact absurd beforeStable.holds keyless
      exact ⟨
        later + 1,
        next,
        by omega,
        following,
        stableLater (later + 1) next (by omega) following,
        nextExpired
      ⟩
    · have reachedStable := stableLater later reached after present
      refine ⟨later, reached, after, present, reachedStable, ?_⟩
      refine Classical.byContradiction fun fresh => ?_
      rw [
        timeout_holder_enabled reachedStable.distributing reachedStable.member
          reachedStable.started reachedStable.live fresh reachedStable.holds
      ] at disabled
      cases disabled
  obtain ⟨origin, reached, after, present, reachedStable, expired⟩ := fired
  have expiredLater :=
    propagate behaviour
      (fun current => StablePrimary current key primary voters ∧ primary ∈ current.expired)
      (fun _ _ _ kept quiet stepped =>
        (stablePrimary_step kept.1 quiet stepped).imp
          (fun next => ⟨next.1, next.2 kept.2⟩) id)
      undisturbed never after present ⟨reachedStable, expired⟩
  obtain ⟨later, ordered, taken | ⟨current, currentPresent, disabled⟩⟩ :=
    activationFair origin reached after present
  · obtain ⟨before, next, beforePresent, following, stepped⟩ :=
      behaviour_taken behaviour taken
    have beforeStable := (expiredLater later before ordered beforePresent).1
    obtain ⟨_, _, activated, _, _, current, _, _, rfl⟩ := activate_some stepped
    rw [beforeStable.distributing] at current
    cases current
    exact never (later + 1) _ (by omega) following rfl
  · obtain ⟨currentStable, currentExpired⟩ :=
      expiredLater later current ordered currentPresent
    rw [
      activate_enabled currentStable.distributing currentStable.elected currentStable.member
        currentStable.live currentStable.holds currentExpired
    ] at disabled
    cases disabled

end PqIdentity.Proofs
