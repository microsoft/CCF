module

public import PqIdentity.Proofs.Invariant
public import CCF.Proofs.Execution

/-!
The safety theorems, derived from the inductive invariant.
-/

@[expose] public section

namespace PqIdentity.Proofs

open Model

theorem private_key_only_sent_over_hybrid_groups (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : ∀ transfer ∈ state.wire, transfer.group = .hybrid :=
  (invariant_reachable (behaviour.reachable member)).wireHybrid

theorem private_key_only_sent_to_configuration_members (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : ∀ transfer ∈ state.wire, Entry.trust transfer.target ∈ state.ledger :=
  (invariant_reachable (behaviour.reachable member)).wireTrusted

theorem private_key_release_checks (state next : State) (source target : NodeId)
    (group : Group) (enabled : step state (.send source target group) = some next)
    : source ∈ state.holders
      ∧ source ∈ state.trusted
      ∧ target ∈ state.trusted
      ∧ target ∉ state.revoked
      ∧ group = .hybrid := by
  obtain ⟨_, _, holder, member, trusted, attested, hybrid, _⟩ := send_some enabled
  exact ⟨holder, member, trusted, attested, hybrid⟩

theorem key_holders_generated_or_received_key (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : ∀ node ∈ state.holders,
        ∀ key,
          state.phase.key? = some key
          -> Entry.commitment key node ∈ state.ledger
              ∨ ∃ transfer ∈ state.wire,
                  transfer.target = node
                  ∧ transfer.key = key
                  ∧ transfer.group = .hybrid := by
  have inv := invariant_reachable (behaviour.reachable member)
  intro node held key current
  rcases inv.provenance node held key current with committed | received
  · exact Or.inl committed
  · obtain ⟨transfer, sent, target, sameKey⟩ := received
    exact Or.inr ⟨transfer, sent, target, sameKey, inv.wireHybrid transfer sent⟩

theorem step_preserves_active {state next : State} {action : Action} {key : KeyId}
    (active : state.phase = .active key) (enabled : step state action = some next)
    : next.phase = .active key := by
  cases action with
  | elect node voters =>
      obtain ⟨_, _, _, _, rfl⟩ := elect_some enabled
      exact active
  | crash node =>
      obtain rfl := crash_some enabled
      exact active
  | trust node =>
      obtain ⟨_, _, _, _, _, _, rfl⟩ := trust_some enabled
      exact active
  | start node =>
      obtain ⟨_, _, _, rfl⟩ := start_some enabled
      exact active
  | retire node =>
      obtain ⟨_, _, _, _, _, rfl⟩ := retire_some enabled
      exact active
  | completeRetirement node =>
      obtain ⟨_, _, _, _, _, rfl⟩ := completeRetirement_some enabled
      exact active
  | revoke node =>
      obtain ⟨_, _, _, _, _, rfl⟩ := revoke_some enabled
      exact active
  | propose =>
      obtain ⟨_, _, _, _, idle, rfl⟩ := propose_some enabled
      rw [active] at idle
      cases idle
  | send source target group =>
      obtain ⟨_, _, _, _, _, _, _, rfl⟩ := send_some enabled
      exact active
  | deliver transfer =>
      obtain ⟨_, _, _, _, _, _, rfl⟩ := deliver_some enabled
      exact active
  | ack node =>
      obtain ⟨_, _, _, _, _, _, _, _, _, rfl⟩ := ack_some enabled
      exact active
  | activate =>
      obtain ⟨_, _, _, _, _, distributing, _, _, rfl⟩ := activate_some enabled
      rw [active] at distributing
      cases distributing
  | abandon =>
      obtain ⟨_, _, _, _, _, distributing, rfl⟩ := abandon_some enabled
      rw [active] at distributing
      cases distributing
  | sign =>
      obtain ⟨_, _, _, _, rfl⟩ := sign_some enabled
      exact active
  | stepDown =>
      obtain ⟨_, _, _, _, _, _, rfl⟩ := stepDown_some enabled
      exact active

theorem active_identity_never_changes (config : Config) (state later : State)
    (key : KeyId) (actions : List Action)
    (premises
      : state.phase = .active key
        ∧ CCF.Execution.Run (transitionSystem config) state actions later)
    : later.phase = .active key := by
  obtain ⟨active, run⟩ := premises
  induction run using @CCF.Execution.Run.rec (transitionSystem config) with
  | nil _ => exact active
  | cons transition _ ih => exact ih (step_preserves_active active transition)

theorem activated_identity_is_current (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : ∀ key retired,
        Entry.activation key retired ∈ state.ledger -> state.phase = .active key :=
  (invariant_reachable (behaviour.reachable member)).activationLogged

theorem abandoned_key_never_returns (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : ∀ key, Entry.abandon key ∈ state.ledger -> state.phase.key? ≠ some key :=
  fun key logged =>
    ((invariant_reachable (behaviour.reachable member)).abandonedStale key logged).2

theorem signatures_after_activation_are_dual (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : ∀ (first second : Nat) (key : KeyId) (retired : List NodeId) (pq : Option KeyId),
        first < second
        -> state.ledger[first]? = some (.activation key retired)
        -> state.ledger[second]? = some (.signature pq)
        -> pq = some key :=
  (invariant_reachable (behaviour.reachable member)).dualSigned

theorem activation_retires_unacknowledged_nodes (state next : State)
    (enabled : step state .activate = some next)
    : (∀ node ∈ next.trusted, node ∈ state.trusted ∧ node ∈ state.acks)
      ∧ (∀ node ∈ state.trusted,
          node ∉ state.acks -> node ∈ next.retiring ∧ node ∉ next.trusted) := by
  obtain ⟨_, _, _, _, _, _, _, _, rfl⟩ := activate_some enabled
  refine ⟨?_, ?_⟩
  · intro node inside
    exact ⟨(List.mem_filter.mp inside).1, by simpa using (List.mem_filter.mp inside).2⟩
  · intro node inTrusted unacked
    refine ⟨?_, ?_⟩
    · exact
        List.mem_append_right _ (List.mem_filter.mpr ⟨inTrusted, by simpa using unacked⟩)
    · intro inside
      exact unacked (by simpa using (List.mem_filter.mp inside).2)

theorem configuration_members_hold_key (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (premises : state ∈ behaviour ∧ state.phase.isActive = true)
    : ∀ node ∈ state.trusted,
        node ∉ state.unstarted -> node ∉ state.crashed -> node ∈ state.holders :=
  (invariant_reachable (behaviour.reachable premises.1)).membersHold premises.2

theorem joiner_starts_with_key (state next : State) (node : NodeId)
    (premises : state.phase ≠ .idle ∧ step state (.start node) = some next)
    : node ∈ state.holders := by
  obtain ⟨committed, enabled⟩ := premises
  obtain ⟨_, _, holds, _⟩ := start_some enabled
  exact holds.resolve_left committed

theorem nodes_joined_during_rollout_hold_key (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : ∀ (first second : Nat) (key : KeyId) (generator node : NodeId),
        first < second
        -> state.ledger[first]? = some (.commitment key generator)
        -> state.ledger[second]? = some (.trust node)
        -> state.phase.key? = some key
        -> node ∈ state.trusted
        -> node ∉ state.unstarted
        -> node ∉ state.crashed
        -> node ∈ state.holders :=
  (invariant_reachable (behaviour.reachable member)).joinersHold

theorem elected_configuration_member_can_sign (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state next : State)
    (node : NodeId) (voters : List NodeId)
    (premises
      : state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ node ∈ state.trusted
        ∧ step state (.elect node voters) = some next)
    : CanSign next node := by
  obtain ⟨member, active, inTrusted, enabled⟩ := premises
  have inv := invariant_reachable (behaviour.reachable member)
  obtain ⟨inVoters, _, live, _, rfl⟩ := elect_some enabled
  obtain ⟨_, alive, started⟩ := live node inVoters
  exact ⟨
    Or.inl inTrusted,
    alive,
    fun _ => inv.membersHold active node inTrusted started alive
  ⟩

theorem configuration_majority_elects_signer (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (node : NodeId) (voters : List NodeId)
    (premises
      : state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ node ∈ voters
        ∧ voters.Nodup
        ∧ (∀ voter ∈ voters,
            voter ∈ state.trusted ∧ voter ∉ state.crashed ∧ voter ∉ state.unstarted)
        ∧ state.trusted.length < 2 * configurationVotes state.trusted voters)
    : ∃ next, step state (.elect node voters) = some next ∧ CanSign next node := by
  obtain ⟨member, active, inVoters, nodup, live, majority⟩ := premises
  have inv := invariant_reachable (behaviour.reachable member)
  obtain ⟨inTrusted, alive, started⟩ := live node inVoters
  have eligible
      : ∀ voter ∈ voters,
          (voter ∈ state.trusted ∨ voter ∈ state.retiring)
          ∧ voter ∉ state.crashed
          ∧ voter ∉ state.unstarted :=
    fun voter inside =>
      ⟨Or.inl (live voter inside).1, (live voter inside).2.1, (live voter inside).2.2⟩
  refine ⟨{ state with primary := some (node, voters) }, ?_, ?_⟩
  · simp only [step]
    unfold elect
    exact ite_eq_left ⟨inVoters, nodup, eligible, majority⟩
  · exact ⟨
      Or.inl inTrusted,
      alive,
      fun _ => inv.membersHold active node inTrusted started alive
    ⟩

theorem keyless_primary_cannot_commit (state : State) (primary : NodeId)
    (voters : List NodeId)
    (premises
      : state.phase.isActive = true
        ∧ state.primary = some (primary, voters)
        ∧ primary ∉ state.holders)
    : step state .sign = none
      ∧ step state .propose = none
      ∧ step state .activate = none
      ∧ step state .abandon = none
      ∧ ∀ node,
          step state (.trust node) = none
          ∧ step state (.retire node) = none
          ∧ step state (.completeRetirement node) = none
          ∧ step state (.revoke node) = none
          ∧ step state (.ack node) = none := by
  obtain ⟨active, found, keyless⟩ := premises
  have blocked : ∀ body, withCommitter state body = none := by
    intro body
    unfold withCommitter
    rw [found]
    exact ite_eq_right fun can => keyless (can.2.2 active)
  exact ⟨
    blocked _,
    blocked _,
    blocked _,
    blocked _,
    fun _ => ⟨blocked _, blocked _, blocked _, blocked _, blocked _⟩
  ⟩

theorem keyless_primary_steps_down_for_signer (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (primary : NodeId) (voters : List NodeId)
    (premises
      : state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ state.primary = some (primary, voters)
        ∧ primary ∉ state.crashed
        ∧ primary ∉ state.holders
        ∧ (∀ voter ∈ voters, voter ∉ state.crashed))
    : ∃ stepped,
        step state .stepDown = some stepped
        ∧ ∃ node ∈ voters,
            ∃ next,
              step stepped (.elect node voters) = some next ∧ CanSign next node := by
  obtain ⟨member, active, found, live, keyless, votersLive⟩ := premises
  have inv := invariant_reachable (behaviour.reachable member)
  obtain ⟨_, nodup, eligible, majority⟩ :=
    inv.primaryQuorum active primary voters found live keyless
  have positive : 0 < configurationVotes state.trusted voters := by omega
  obtain ⟨node, inside, isTrusted⟩ := List.countP_pos_iff.mp positive
  have inTrusted : node ∈ state.trusted := by simpa using isTrusted
  have holds :=
    inv.membersHold active node inTrusted (eligible node inside).2 (votersLive node inside)
  refine ⟨{ state with primary := none }, ?_, node, inside, ?_⟩
  · simp only [step]
    unfold stepDown
    rw [found]
    exact ite_eq_left ⟨live, active, keyless⟩
  · refine ⟨{ state with primary := some (node, voters) }, ?_, ?_⟩
    · simp only [step]
      unfold elect
      exact
        ite_eq_left
          ⟨
            inside,
            nodup,
            fun voter member =>
              ⟨(eligible voter member).1, votersLive voter member, (eligible voter member).2⟩,
            majority
          ⟩
    · exact ⟨Or.inl inTrusted, votersLive node inside, fun _ => holds⟩

end PqIdentity.Proofs
