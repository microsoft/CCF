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
  | propose proposed =>
      obtain ⟨_, _, _, _, idle, rfl⟩ := propose_some enabled
      rw [active] at idle
      cases idle
  | send source target group =>
      obtain ⟨_, _, _, _, _, _, _, rfl⟩ := send_some enabled
      exact active
  | deliver transfer =>
      obtain ⟨_, _, _, _, _, _, rfl⟩ := deliver_some enabled
      exact active
  | timeout node =>
      obtain ⟨_, distributing, _⟩ := timeout_some enabled
      rw [active] at distributing
      cases distributing
  | activate =>
      obtain ⟨_, _, _, _, _, distributing, _, _, rfl⟩ := activate_some enabled
      rw [active] at distributing
      cases distributing
  | sign =>
      obtain ⟨_, _, _, _, rfl⟩ := sign_some enabled
      exact active
  | shutDown node =>
      obtain ⟨_, _, _, _, _, rfl⟩ := shutDown_some enabled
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
    : ∀ key, Entry.activation key ∈ state.ledger -> state.phase = .active key :=
  (invariant_reachable (behaviour.reachable member)).activationLogged

theorem committed_key_stays_current (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : ∀ key generator,
        Entry.commitment key generator ∈ state.ledger -> state.phase.key? = some key :=
  (invariant_reachable (behaviour.reachable member)).committedCurrent

theorem signatures_after_activation_are_dual (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : ∀ (first second : Nat) (key : KeyId) (pq : Option KeyId),
        first < second
        -> state.ledger[first]? = some (.activation key)
        -> state.ledger[second]? = some (.signature pq)
        -> pq = some key :=
  (invariant_reachable (behaviour.reachable member)).dualSigned

theorem timeout_shuts_down_exactly_keyless_nodes (state next : State) (node : NodeId)
    (enabled : step state (.timeout node) = some next)
    : (node ∈ state.holders -> node ∈ next.expired ∧ next.crashed = state.crashed)
      ∧ (node ∉ state.holders -> node ∈ next.crashed) := by
  obtain ⟨_, _, _, _, _, _, outcome⟩ := timeout_some enabled
  rcases outcome with ⟨held, rfl⟩ | ⟨keyless, rfl⟩
  · exact ⟨fun _ => ⟨List.mem_cons_self, rfl⟩, fun keyless => absurd held keyless⟩
  · exact ⟨fun held => absurd held keyless, fun _ => List.mem_cons_self⟩

theorem timeout_survivors_hold_key (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : ∀ node ∈ state.expired, node ∉ state.crashed -> node ∈ state.holders :=
  (invariant_reachable (behaviour.reachable member)).expiredHold

theorem activation_only_after_timeout_by_key_holder (state next : State)
    (enabled : step state .activate = some next)
    : ∃ primary voters key,
        state.primary = some (primary, voters)
        ∧ state.phase = .distributing key
        ∧ primary ∈ state.expired
        ∧ primary ∈ state.holders
        ∧ next.phase = .active key
        ∧ next.trusted = state.trusted
        ∧ next.retiring = state.retiring := by
  obtain ⟨primary, voters, key, found, _, distributing, expired, holder, rfl⟩ :=
    activate_some enabled
  exact ⟨primary, voters, key, found, distributing, expired, holder, rfl, rfl, rfl⟩

theorem shutdown_only_without_key (state next : State) (node : NodeId)
    (enabled : step state (.shutDown node) = some next)
    : state.phase.isActive = true ∧ node ∉ state.holders ∧ node ∈ next.crashed := by
  obtain ⟨active, _, _, _, keyless, rfl⟩ := shutDown_some enabled
  exact ⟨active, keyless, List.mem_cons_self⟩

theorem keyless_node_can_shut_down (state : State) (node : NodeId)
    (premises
      : state.phase.isActive = true
        ∧ (node ∈ state.trusted ∨ node ∈ state.retiring)
        ∧ node ∉ state.unstarted
        ∧ node ∉ state.crashed
        ∧ node ∉ state.holders)
    : ∃ next, step state (.shutDown node) = some next ∧ node ∈ next.crashed := by
  refine ⟨{ state with crashed := node :: state.crashed }, ?_, List.mem_cons_self⟩
  simp only [step]
  unfold shutDown
  exact ite_eq_left premises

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

theorem key_holding_majority_elects_signer (state : State) (node : NodeId)
    (voters : List NodeId)
    (premises
      : node ∈ voters
        ∧ voters.Nodup
        ∧ (∀ voter ∈ voters,
            voter ∈ state.trusted
            ∧ voter ∉ state.crashed
            ∧ voter ∉ state.unstarted
            ∧ voter ∈ state.holders)
        ∧ state.trusted.length < 2 * configurationVotes state.trusted voters)
    : ∃ next, step state (.elect node voters) = some next ∧ CanSign next node := by
  obtain ⟨inVoters, nodup, live, majority⟩ := premises
  obtain ⟨inTrusted, alive, _, holds⟩ := live node inVoters
  have eligible
      : ∀ voter ∈ voters,
          (voter ∈ state.trusted ∨ voter ∈ state.retiring)
          ∧ voter ∉ state.crashed
          ∧ voter ∉ state.unstarted :=
    fun voter inside =>
      ⟨Or.inl (live voter inside).1, (live voter inside).2.1, (live voter inside).2.2.1⟩
  refine ⟨{ state with primary := some (node, voters) }, ?_, ?_⟩
  · simp only [step]
    unfold elect
    exact ite_eq_left ⟨inVoters, nodup, eligible, majority⟩
  · exact ⟨Or.inl inTrusted, alive, fun _ => holds⟩

theorem keyless_primary_cannot_commit (state : State) (primary : NodeId)
    (voters : List NodeId)
    (premises
      : state.phase.isActive = true
        ∧ state.primary = some (primary, voters)
        ∧ primary ∉ state.holders)
    : step state .sign = none
      ∧ step state .activate = none
      ∧ (∀ key, step state (.propose key) = none)
      ∧ ∀ node,
          step state (.trust node) = none
          ∧ step state (.retire node) = none
          ∧ step state (.completeRetirement node) = none
          ∧ step state (.revoke node) = none := by
  obtain ⟨active, found, keyless⟩ := premises
  have blocked : ∀ body, withCommitter state body = none := by
    intro body
    unfold withCommitter
    rw [found]
    exact ite_eq_right fun can => keyless (can.2.2 active)
  exact ⟨
    blocked _,
    blocked _,
    fun _ => blocked _,
    fun _ => ⟨blocked _, blocked _, blocked _, blocked _⟩
  ⟩

/-- The private key is lost: no node holds it and no message carries it. -/
def KeyLost (state : State) (key : KeyId) : Prop :=
  state.phase = .distributing key ∧ state.holders = [] ∧ state.wire = []

theorem step_preserves_key_lost {state next : State} {action : Action} {key : KeyId}
    (lost : KeyLost state key) (enabled : step state action = some next)
    : KeyLost next key := by
  obtain ⟨distributing, noHolders, noWire⟩ := lost
  cases action with
  | elect node voters =>
      obtain ⟨_, _, _, _, rfl⟩ := elect_some enabled
      exact ⟨distributing, noHolders, noWire⟩
  | crash node =>
      obtain rfl := crash_some enabled
      exact ⟨distributing, by simp [noHolders], noWire⟩
  | trust node =>
      obtain ⟨_, _, _, _, _, _, rfl⟩ := trust_some enabled
      exact ⟨distributing, noHolders, noWire⟩
  | start node =>
      obtain ⟨_, _, _, rfl⟩ := start_some enabled
      exact ⟨distributing, noHolders, noWire⟩
  | retire node =>
      obtain ⟨_, _, _, _, _, rfl⟩ := retire_some enabled
      exact ⟨distributing, noHolders, noWire⟩
  | completeRetirement node =>
      obtain ⟨_, _, _, _, _, rfl⟩ := completeRetirement_some enabled
      exact ⟨distributing, noHolders, noWire⟩
  | revoke node =>
      obtain ⟨_, _, _, _, _, rfl⟩ := revoke_some enabled
      exact ⟨distributing, noHolders, noWire⟩
  | propose proposed =>
      obtain ⟨_, _, _, _, idle, _⟩ := propose_some enabled
      rw [distributing] at idle
      cases idle
  | send source target group =>
      obtain ⟨_, _, holder, _⟩ := send_some enabled
      rw [noHolders] at holder
      cases holder
  | deliver transfer =>
      obtain ⟨sent, _⟩ := deliver_some enabled
      rw [noWire] at sent
      cases sent
  | timeout node =>
      obtain ⟨_, _, _, _, _, _, outcome⟩ := timeout_some enabled
      rcases outcome with ⟨held, _⟩ | ⟨_, rfl⟩
      · rw [noHolders] at held
        cases held
      · exact ⟨distributing, noHolders, noWire⟩
  | activate =>
      obtain ⟨_, _, _, _, _, _, _, holder, _⟩ := activate_some enabled
      rw [noHolders] at holder
      cases holder
  | sign =>
      obtain ⟨_, _, _, _, rfl⟩ := sign_some enabled
      exact ⟨distributing, noHolders, noWire⟩
  | shutDown node =>
      obtain ⟨active, _⟩ := shutDown_some enabled
      rw [distributing] at active
      cases active

theorem run_preserves_key_lost {config : Config} {state later : State} {key : KeyId}
    {actions : List Action} (lost : KeyLost state key)
    (run : CCF.Execution.Run (transitionSystem config) state actions later)
    : KeyLost later key := by
  induction run using @CCF.Execution.Run.rec (transitionSystem config) with
  | nil _ => exact lost
  | cons transition _ ih => exact ih (step_preserves_key_lost lost transition)

theorem lost_key_is_never_activated (config : Config) (state later : State) (key : KeyId)
    (actions : List Action)
    (premises
      : state.phase = .distributing key
        ∧ state.holders = []
        ∧ state.wire = []
        ∧ CCF.Execution.Run (transitionSystem config) state actions later)
    : later.phase = .distributing key ∧ later.holders = [] := by
  obtain ⟨distributing, noHolders, noWire, run⟩ := premises
  have kept := run_preserves_key_lost ⟨distributing, noHolders, noWire⟩ run
  exact ⟨kept.1, kept.2.1⟩

end PqIdentity.Proofs
