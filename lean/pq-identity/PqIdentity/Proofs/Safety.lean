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
      obtain ⟨_, _, _, _, _, rfl⟩ := trust_some enabled
      exact Or.inl rfl
  | start node =>
      obtain ⟨_, _, _, rfl⟩ := start_some enabled
      exact Or.inl rfl
  | retire node =>
      obtain ⟨_, _, _, _, rfl⟩ := retire_some enabled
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
      obtain ⟨_, _, _, _, rfl⟩ := timeout_some enabled
      exact Or.inl rfl
  | report node =>
      obtain ⟨_, _, rfl⟩ := report_some enabled
      exact Or.inl rfl
  | activate =>
      obtain ⟨_, _, _, distributing, _, _, rfl⟩ := activate_some enabled
      exact Or.inr (Or.inr ⟨distributing, rfl⟩)
  | sign =>
      obtain ⟨_, _, _, rfl⟩ := sign_some enabled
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

theorem reported_nodes_hold_key (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : ∀ node ∈ state.reported, node ∉ state.crashed -> node ∈ state.holders :=
  (invariant_reachable (behaviour.reachable member)).reportedHold

theorem activation_needs_unanimous_reports (state next : State)
    (enabled : step state .activate = some next)
    : ∃ primary,
        state.primary = some primary
        ∧ state.phase = .distributing
        ∧ primary ∈ state.expired
        ∧ (∀ node ∈ state.trusted, node ∉ state.unstarted -> node ∈ state.reported)
        ∧ next.phase = .active
        ∧ next.trusted = state.trusted := by
  obtain ⟨primary, found, _, distributing, expired, unanimous, rfl⟩ := activate_some enabled
  exact ⟨primary, found, distributing, expired, unanimous, rfl, rfl⟩

theorem running_nodes_hold_key_after_activation (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : state.phase = .active
      -> ∀ node ∈ state.trusted,
          node ∉ state.unstarted -> node ∉ state.crashed -> node ∈ state.holders :=
  (invariant_reachable (behaviour.reachable member)).activeHold

theorem joiner_starts_with_key (state next : State) (node : NodeId)
    (premises : state.phase ≠ .idle ∧ step state (.start node) = some next)
    : node ∈ state.holders := by
  obtain ⟨committed, enabled⟩ := premises
  obtain ⟨_, _, holds, _⟩ := start_some enabled
  exact holds.resolve_left committed

theorem elected_node_can_sign (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State)
    (member : state ∈ behaviour)
    : ∀ node voters next,
        step state (.elect node voters) = some next -> CanSign next node := by
  intro node voters next enabled
  obtain ⟨inVoters, quorum, rfl⟩ := elect_some enabled
  obtain ⟨inTrusted, alive, started⟩ := quorum.2.1 node inVoters
  exact ⟨
    inTrusted,
    alive,
    fun active =>
      (invariant_reachable (behaviour.reachable member)).activeHold active node inTrusted
        started alive
  ⟩

theorem rollout_stops_no_node (state next : State) (action : Action)
    (enabled : step state action = some next)
    : next.crashed = state.crashed ∨ ∃ node, action = .crash node := by
  cases action with
  | elect node voters =>
      obtain ⟨_, _, rfl⟩ := elect_some enabled
      exact Or.inl rfl
  | crash node => exact Or.inr ⟨node, rfl⟩
  | trust node =>
      obtain ⟨_, _, _, _, _, rfl⟩ := trust_some enabled
      exact Or.inl rfl
  | start node =>
      obtain ⟨_, _, _, rfl⟩ := start_some enabled
      exact Or.inl rfl
  | retire node =>
      obtain ⟨_, _, _, _, rfl⟩ := retire_some enabled
      exact Or.inl rfl
  | revoke node =>
      obtain ⟨_, _, _, _, rfl⟩ := revoke_some enabled
      exact Or.inl rfl
  | propose =>
      obtain ⟨_, _, _, _, rfl⟩ := propose_some enabled
      exact Or.inl rfl
  | send source target group =>
      obtain ⟨_, _, _, _, _, rfl⟩ := send_some enabled
      exact Or.inl rfl
  | deliver transfer =>
      obtain ⟨_, _, _, _, rfl⟩ := deliver_some enabled
      exact Or.inl rfl
  | timeout node =>
      obtain ⟨_, _, _, _, rfl⟩ := timeout_some enabled
      exact Or.inl rfl
  | report node =>
      obtain ⟨_, _, rfl⟩ := report_some enabled
      exact Or.inl rfl
  | activate =>
      obtain ⟨_, _, _, _, _, _, rfl⟩ := activate_some enabled
      exact Or.inl rfl
  | sign =>
      obtain ⟨_, _, _, rfl⟩ := sign_some enabled
      exact Or.inl rfl

/-- A started node of the configuration stopped before it told the primary that it holds
the private key. -/
structure Blocked (state : State) (node : NodeId) : Prop where
  distributing : state.phase = .distributing
  member : node ∈ state.trusted
  started : node ∉ state.unstarted
  stopped : node ∈ state.crashed
  keyless : node ∉ state.holders
  silent : node ∉ state.reported

theorem blocked_step {state next : State} {action : Action} {node : NodeId}
    (blocked : Blocked state node) (kept : action ≠ .retire node)
    (enabled : step state action = some next)
    : Blocked next node := by
  obtain ⟨distributing, member, started, stopped, keyless, silent⟩ := blocked
  cases action with
  | elect other voters =>
      obtain ⟨_, _, rfl⟩ := elect_some enabled
      exact ⟨distributing, member, started, stopped, keyless, List.not_mem_nil⟩
  | crash other =>
      obtain rfl := crash_some enabled
      exact ⟨
        distributing,
        member,
        started,
        List.mem_cons_of_mem _ stopped,
        fun held => keyless (List.mem_filter.mp held).1,
        silent
      ⟩
  | trust other =>
      obtain ⟨_, _, _, absent, _, rfl⟩ := trust_some enabled
      refine ⟨distributing, List.mem_cons_of_mem _ member, ?_, stopped, keyless, silent⟩
      intro unstarted
      rcases List.mem_cons.mp unstarted with same | old
      · subst same
        exact absent member
      · exact started old
  | start other =>
      obtain ⟨_, _, _, rfl⟩ := start_some enabled
      exact ⟨
        distributing,
        member,
        fun unstarted => started (List.mem_filter.mp unstarted).1,
        stopped,
        keyless,
        silent
      ⟩
  | retire other =>
      obtain ⟨_, _, _, _, rfl⟩ := retire_some enabled
      have distinct : node ≠ other := fun same => kept (by rw [same])
      exact ⟨
        distributing,
        List.mem_filter.mpr ⟨member, by simpa using distinct⟩,
        started,
        stopped,
        keyless,
        silent
      ⟩
  | revoke other =>
      obtain ⟨_, _, _, _, rfl⟩ := revoke_some enabled
      exact ⟨distributing, member, started, stopped, keyless, silent⟩
  | propose =>
      obtain ⟨_, _, _, idle, _⟩ := propose_some enabled
      rw [distributing] at idle
      cases idle
  | send source target group =>
      obtain ⟨_, _, _, _, _, rfl⟩ := send_some enabled
      exact ⟨distributing, member, started, stopped, keyless, silent⟩
  | deliver transfer =>
      obtain ⟨_, _, live, _, rfl⟩ := deliver_some enabled
      refine ⟨distributing, member, started, stopped, ?_, silent⟩
      intro held
      rcases List.mem_cons.mp held with same | old
      · subst same
        exact live stopped
      · exact keyless old
  | timeout other =>
      obtain ⟨_, _, _, _, rfl⟩ := timeout_some enabled
      exact ⟨distributing, member, started, stopped, keyless, silent⟩
  | report other =>
      obtain ⟨_, held, rfl⟩ := report_some enabled
      refine ⟨distributing, member, started, stopped, keyless, ?_⟩
      intro reported
      rcases List.mem_cons.mp reported with same | old
      · subst same
        exact keyless held
      · exact silent old
  | activate =>
      obtain ⟨_, _, _, _, _, unanimous, _⟩ := activate_some enabled
      exact absurd (unanimous node member started) silent
  | sign =>
      obtain ⟨_, _, _, rfl⟩ := sign_some enabled
      exact ⟨distributing, member, started, stopped, keyless, silent⟩

theorem stopped_node_blocks_activation_until_retired (config : Config)
    (state later : State) (node : NodeId) (actions : List Action)
    (premises
      : state.phase = .distributing
        ∧ node ∈ state.trusted
        ∧ node ∉ state.unstarted
        ∧ node ∈ state.crashed
        ∧ node ∉ state.holders
        ∧ node ∉ state.reported
        ∧ Action.retire node ∉ actions
        ∧ CCF.Execution.Run (transitionSystem config) state actions later)
    : later.phase = .distributing := by
  obtain ⟨distributing, member, started, stopped, keyless, silent, kept, run⟩ := premises
  have blocked : Blocked state node :=
    ⟨distributing, member, started, stopped, keyless, silent⟩
  clear distributing member started stopped keyless silent
  induction run using @CCF.Execution.Run.rec (transitionSystem config) with
  | nil _ => exact blocked.distributing
  | cons transition _ ih =>
      exact ih (fun inside => kept (List.mem_cons_of_mem _ inside))
        (blocked_step blocked (fun same => kept (by rw [same]; exact List.mem_cons_self))
          transition)

end PqIdentity.Proofs
