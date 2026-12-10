module

public import PqIdentity.Proofs.Invariant
public import CCF.Proofs.Execution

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
  obtain ⟨holder, member, trusted, attested, hybrid, _⟩ := send_some enabled
  exact ⟨holder, member, trusted, attested, hybrid⟩

theorem key_holders_generated_or_received_key (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : ∀ node ∈ state.holders,
        Entry.commitment node ∈ state.ledger
        ∨ ∃ transfer ∈ state.wire, transfer.target = node ∧ transfer.group = .hybrid := by
  have inv := invariant_reachable (behaviour.reachable member)
  intro node held
  rcases inv.provenance node held with committed | ⟨transfer, sent, target⟩
  · exact Or.inl committed
  · exact Or.inr ⟨transfer, sent, target, inv.wireHybrid transfer sent⟩

/-- A step keeps the phase, commits the public key, or activates the identity. -/
theorem step_phase {state next : State} {action : Action}
    (enabled : step state action = some next)
    : next.phase = state.phase
      ∨ (state.phase = .idle ∧ next.phase = .distributing)
      ∨ (state.phase = .distributing ∧ next.phase = .active) := by
  cases action with
  | elect node voters =>
      obtain ⟨_, _, rfl⟩ := elect_some enabled
      exact Or.inl rfl
  | crash node =>
      obtain rfl := crash_some enabled
      exact Or.inl rfl
  | trust node =>
      obtain ⟨_, _, _, _, rfl⟩ := trust_some enabled
      exact Or.inl rfl
  | start node =>
      obtain ⟨_, _, _, rfl⟩ := start_some enabled
      exact Or.inl rfl
  | revoke node =>
      obtain ⟨_, _, _, _, rfl⟩ := revoke_some enabled
      exact Or.inl rfl
  | propose =>
      obtain ⟨_, _, _, idle, rfl⟩ := propose_some enabled
      exact Or.inr (Or.inl ⟨idle, rfl⟩)
  | send source target group =>
      obtain ⟨_, _, _, _, _, rfl⟩ := send_some enabled
      exact Or.inl rfl
  | deliver transfer =>
      obtain ⟨_, _, _, _, rfl⟩ := deliver_some enabled
      exact Or.inl rfl
  | timeout node =>
      obtain ⟨_, _, _, _, _, outcome⟩ := timeout_some enabled
      rcases outcome with ⟨_, rfl⟩ | ⟨_, rfl⟩ <;> exact Or.inl rfl
  | activate ackers =>
      obtain ⟨_, _, _, distributing, _, _, _, _, rfl⟩ := activate_some enabled
      exact Or.inr (Or.inr ⟨distributing, rfl⟩)
  | sign =>
      obtain ⟨_, _, _, rfl⟩ := sign_some enabled
      exact Or.inl rfl
  | shutDown node =>
      obtain ⟨_, _, _, _, _, rfl⟩ := shutDown_some enabled
      exact Or.inl rfl

theorem rollout_only_moves_forward (config : Config) (state later : State)
    (actions : List Action)
    (run : CCF.Execution.Run (transitionSystem config) state actions later)
    : (state.phase ≠ .idle -> later.phase ≠ .idle)
      ∧ (state.phase = .active -> later.phase = .active) := by
  induction run using @CCF.Execution.Run.rec (transitionSystem config) with
  | nil _ => exact ⟨id, id⟩
  | cons transition _ ih =>
      obtain ⟨started, stays⟩ := ih
      rcases step_phase transition with same | ⟨_, distributing⟩ | ⟨distributing, active⟩
      · rw [same] at started stays
        exact ⟨started, stays⟩
      · refine ⟨fun _ => started (by rw [distributing]; exact fun idle => nomatch idle), ?_⟩
        intro active
        exact stays (by simp_all)
      · refine ⟨fun _ => started (by rw [active]; exact fun idle => nomatch idle), ?_⟩
        intro _
        exact stays active

theorem signatures_after_activation_are_dual (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : ∀ (first second : Nat) (dual : Bool),
        first < second
        -> state.ledger[first]? = some .activation
        -> state.ledger[second]? = some (.signature dual)
        -> dual = true :=
  (invariant_reachable (behaviour.reachable member)).dualSigned

theorem timeout_shuts_down_exactly_keyless_nodes (state next : State) (node : NodeId)
    (enabled : step state (.timeout node) = some next)
    : (node ∈ state.holders -> node ∈ next.expired ∧ next.crashed = state.crashed)
      ∧ (node ∉ state.holders -> node ∈ next.crashed) := by
  obtain ⟨_, _, _, _, _, outcome⟩ := timeout_some enabled
  rcases outcome with ⟨held, rfl⟩ | ⟨keyless, rfl⟩
  · exact ⟨fun _ => ⟨List.mem_cons_self, rfl⟩, fun keyless => absurd held keyless⟩
  · exact ⟨fun held => absurd held keyless, fun _ => List.mem_cons_self⟩

theorem timeout_survivors_hold_key (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : ∀ node ∈ state.expired, node ∉ state.crashed -> node ∈ state.holders :=
  (invariant_reachable (behaviour.reachable member)).expiredHold

theorem activation_needs_key_holding_majority (state next : State) (ackers : List NodeId)
    (enabled : step state (.activate ackers) = some next)
    : ∃ primary,
        state.primary = some primary
        ∧ state.phase = .distributing
        ∧ primary ∈ state.expired
        ∧ primary ∈ ackers
        ∧ Quorum state ackers
        ∧ (∀ acker ∈ ackers, acker ∈ state.holders)
        ∧ next.phase = .active
        ∧ next.trusted = state.trusted := by
  obtain ⟨primary, found, _, distributing, expired, acked, quorum, hold, rfl⟩ :=
    activate_some enabled
  exact ⟨primary, found, distributing, expired, acked, quorum, hold, rfl, rfl⟩

theorem keyless_nodes_shut_down_after_activation (state : State) (node : NodeId)
    : (∃ next, step state (.shutDown node) = some next ∧ node ∈ next.crashed)
      ↔ (state.phase = .active
          ∧ node ∈ state.trusted
          ∧ node ∉ state.unstarted
          ∧ node ∉ state.crashed
          ∧ node ∉ state.holders) := by
  constructor
  · rintro ⟨next, enabled, _⟩
    obtain ⟨active, member, started, live, keyless, _⟩ := shutDown_some enabled
    exact ⟨active, member, started, live, keyless⟩
  · intro premises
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

theorem key_holding_majority_elects_signer (state : State) (node : NodeId)
    (voters : List NodeId)
    (premises
      : node ∈ voters ∧ Quorum state voters ∧ (∀ voter ∈ voters, voter ∈ state.holders))
    : ∃ next, step state (.elect node voters) = some next ∧ CanSign next node := by
  obtain ⟨inVoters, quorum, hold⟩ := premises
  obtain ⟨inTrusted, alive, _⟩ := quorum.2.1 node inVoters
  refine ⟨{ state with primary := some node }, ?_, ?_⟩
  · simp only [step]
    unfold elect
    exact ite_eq_left ⟨inVoters, quorum⟩
  · exact ⟨inTrusted, alive, fun _ => hold node inVoters⟩

theorem keyless_primary_cannot_commit (state : State) (primary : NodeId)
    (premises
      : state.phase = .active ∧ state.primary = some primary ∧ primary ∉ state.holders)
    : step state .sign = none
      ∧ step state .propose = none
      ∧ (∀ ackers, step state (.activate ackers) = none)
      ∧ ∀ node, step state (.trust node) = none ∧ step state (.revoke node) = none := by
  obtain ⟨active, found, keyless⟩ := premises
  have blocked : ∀ body, withCommitter state body = none := by
    intro body
    unfold withCommitter
    rw [found]
    exact ite_eq_right fun can => keyless (can.2.2 active)
  exact ⟨blocked _, blocked _, fun _ => blocked _, fun _ => ⟨blocked _, blocked _⟩⟩

end PqIdentity.Proofs
