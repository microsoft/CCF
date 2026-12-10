module

public import PqIdentity.Proofs.Steps
public import PqIdentity.Properties.Fairness
public import CCF.Proofs.Execution

/-!
Progress of the rollout: once every node of the configuration holds the private key, the
identity can be activated, and eventually is if the configuration stays up under a stable
primary and the timer, the reports and the activation are weakly fair.
-/

@[expose] public section

namespace PqIdentity.Proofs

open Model

theorem timeout_enabled {state : State} {node : NodeId}
    (distributing : state.phase = .distributing) (member : node ∈ state.trusted)
    (live : node ∉ state.crashed) (fresh : node ∉ state.expired)
    : step state (.timeout node)
      = some { state with expired := node :: state.expired } := by
  simp only [step]
  unfold timeout
  exact ite_eq_left ⟨distributing, member, live, fresh⟩

theorem report_enabled {state : State} {node : NodeId}
    (distributing : state.phase = .distributing) (holds : node ∈ state.holders)
    : step state (.report node)
      = some { state with reported := node :: state.reported } := by
  simp only [step]
  unfold report
  exact ite_eq_left ⟨distributing, holds⟩

theorem activate_enabled {state : State} {primary : NodeId}
    (distributing : state.phase = .distributing)
    (elected : state.primary = some primary) (member : primary ∈ state.trusted)
    (live : primary ∉ state.crashed) (expired : primary ∈ state.expired)
    (unanimous : ∀ node ∈ state.trusted, node ∉ state.unstarted -> node ∈ state.reported)
    : step state .activate
      = some
          {
            state with
              phase := .active
              ledger := state.ledger ++ [.activation]
          } := by
  have can : CanSign state primary :=
    ⟨member, live, fun active => by rw [distributing] at active; cases active⟩
  simp only [step]
  unfold activate withCommitter
  rw [elected]
  simp only [can, ↓reduceIte]
  exact ite_eq_left ⟨distributing, expired, unanimous⟩

theorem run_append {config : Config} {first middle last : State}
    {before after : List Action}
    (head : CCF.Execution.Run (transitionSystem config) first before middle)
    (tail : CCF.Execution.Run (transitionSystem config) middle after last)
    : CCF.Execution.Run (transitionSystem config) first (before ++ after) last := by
  induction head using @CCF.Execution.Run.rec (transitionSystem config) with
  | nil _ => exact tail
  | cons transition _ ih =>
      exact CCF.Execution.Run.cons (system := transitionSystem config) transition (ih tail)

/-- Nodes that hold the private key tell the primary, one after the other. -/
theorem reports_run (config : Config) (nodes : List NodeId)
    : ∀ state : State,
        state.phase = .distributing
        -> (∀ node ∈ nodes, node ∈ state.holders)
        -> CCF.Execution.Run (transitionSystem config) state (nodes.map .report)
            { state with reported := nodes.reverse ++ state.reported } := by
  induction nodes with
  | nil =>
      intro state _ _
      exact CCF.Execution.Run.nil (system := transitionSystem config) state
  | cons node rest ih =>
      intro state distributing hold
      have enabled := report_enabled distributing (hold node List.mem_cons_self)
      have remaining :=
        ih { state with reported := node :: state.reported } distributing
          (fun other inside => hold other (List.mem_cons_of_mem _ inside))
      have same
          : (node :: rest).reverse ++ state.reported
            = rest.reverse ++ (node :: state.reported) := by
        simp
      rw [same]
      exact CCF.Execution.Run.cons (system := transitionSystem config) enabled remaining

/-- The started nodes of the configuration. -/
def started (state : State) : List NodeId :=
  state.trusted.filter fun node => decide (node ∉ state.unstarted)

/-- A primary whose timer has fired collects the reports and activates the identity. -/
theorem ready_can_activate (config : Config) (state : State) (node : NodeId)
    (distributing : state.phase = .distributing) (elected : state.primary = some node)
    (member : node ∈ state.trusted) (live : node ∉ state.crashed)
    (running : node ∉ state.unstarted) (expired : node ∈ state.expired)
    (hold : ∀ other ∈ state.trusted, other ∉ state.unstarted -> other ∈ state.holders)
    : ∃ actions later,
        CCF.Execution.Run (transitionSystem config) state actions later
        ∧ later.phase = .active
        ∧ later.primary = some node
        ∧ CanSign later node := by
  have holders : ∀ other ∈ started state, other ∈ state.holders := by
    intro other inside
    obtain ⟨trusted, unstarted⟩ := List.mem_filter.mp inside
    exact hold other trusted (by simpa using unstarted)
  have reports := reports_run config (started state) state distributing holders
  have activated :=
    activate_enabled
      (state := { state with reported := (started state).reverse ++ state.reported })
      distributing elected member live expired
      (by
        intro other trusted unstarted
        exact
          List.mem_append_left _
            (List.mem_reverse.mpr
              (List.mem_filter.mpr ⟨trusted, by simpa using unstarted⟩)))
  exact ⟨
    (started state).map .report ++ [.activate],
    {
      state with
        reported := (started state).reverse ++ state.reported
        phase := .active
        ledger := state.ledger ++ [.activation]
    },
    run_append reports
      (CCF.Execution.Run.cons (system := transitionSystem config) activated
        (CCF.Execution.Run.nil (system := transitionSystem config) _)),
    rfl,
    elected,
    member,
    live,
    fun _ => hold node member running
  ⟩

theorem key_holding_configuration_can_activate (config : Config) (state : State)
    (node : NodeId) (voters : List NodeId)
    (premises
      : state.phase = .distributing
        ∧ node ∈ voters
        ∧ Quorum state voters
        ∧ (∀ other ∈ state.trusted, other ∉ state.unstarted -> other ∈ state.holders))
    : ∃ actions later,
        CCF.Execution.Run (transitionSystem config) state actions later
        ∧ later.phase = .active
        ∧ later.primary = some node
        ∧ CanSign later node := by
  obtain ⟨distributing, inVoters, quorum, hold⟩ := premises
  obtain ⟨member, live, running⟩ := quorum.2.1 node inVoters
  have elected
      : step state (.elect node voters)
        = some
          {
            state with
              primary := some node
              reported := []
          } := by
    simp only [step]
    unfold elect
    exact ite_eq_left ⟨inVoters, quorum⟩
  by_cases fired : node ∈ state.expired
  · obtain ⟨actions, later, run, active, primary, can⟩ :=
      ready_can_activate config
        {
          state with
            primary := some node
            reported := []
        }
        node distributing rfl member live running fired hold
    exact ⟨
      .elect node voters :: actions,
      later,
      CCF.Execution.Run.cons (system := transitionSystem config) elected run,
      active,
      primary,
      can
    ⟩
  · have timed :=
      timeout_enabled
        (state :=
          {
            state with
              primary := some node
              reported := []
          })
        distributing member live fired
    obtain ⟨actions, later, run, active, primary, can⟩ :=
      ready_can_activate config
        {
          state with
            primary := some node
            reported := []
            expired := node :: state.expired
        }
        node distributing rfl member live running List.mem_cons_self hold
    exact ⟨
      .elect node voters :: .timeout node :: actions,
      later,
      CCF.Execution.Run.cons (system := transitionSystem config) elected
        (CCF.Execution.Run.cons (system := transitionSystem config) timed run),
      active,
      primary,
      can
    ⟩

/-- The key is being distributed, every node of the configuration has started, is running
and holds the private key, and the primary has collected `reports`. -/
structure Waiting (state : State) (primary : NodeId) (configuration : List NodeId)
    (fired : Bool) (reports : List NodeId)
    : Prop where
  distributing : state.phase = .distributing
  elected : state.primary = some primary
  member : primary ∈ configuration
  unchanged : state.trusted = configuration
  started : state.unstarted = []
  healthy : ∀ node ∈ configuration, node ∉ state.crashed ∧ node ∈ state.holders
  timer : fired = true -> primary ∈ state.expired
  reported : ∀ node ∈ reports, node ∈ state.reported

theorem Waiting.fire {state : State} {primary : NodeId} {configuration : List NodeId}
    {fired : Bool} {reports : List NodeId}
    (waiting : Waiting state primary configuration fired reports)
    (expired : primary ∈ state.expired)
    : Waiting state primary configuration true reports :=
  ⟨
    waiting.distributing,
    waiting.elected,
    waiting.member,
    waiting.unchanged,
    waiting.started,
    waiting.healthy,
    fun _ => expired,
    waiting.reported
  ⟩

theorem Waiting.report {state : State} {primary node : NodeId}
    {configuration : List NodeId} {fired : Bool} {reports : List NodeId}
    (waiting : Waiting state primary configuration fired reports)
    (inside : node ∈ state.reported)
    : Waiting state primary configuration fired (node :: reports) :=
  ⟨
    waiting.distributing,
    waiting.elected,
    waiting.member,
    waiting.unchanged,
    waiting.started,
    waiting.healthy,
    waiting.timer,
    fun other member =>
      (List.mem_cons.mp member).elim (fun same => same ▸ inside) (waiting.reported other)
  ⟩

/-- The action does not replace the primary, stop a node of the configuration, or change
the configuration. -/
def Undisturbed (configuration : List NodeId) (action : Action) : Prop :=
  (∀ node voters, action ≠ .elect node voters)
  ∧ (∀ node ∈ configuration, action ≠ .crash node)
  ∧ (∀ node, action ≠ .trust node)
  ∧ (∀ node, action ≠ .retire node)

theorem waiting_step {state next : State} {action : Action} {primary : NodeId}
    {configuration : List NodeId} {fired : Bool} {reports : List NodeId}
    (waiting : Waiting state primary configuration fired reports)
    (undisturbed : Undisturbed configuration action)
    (enabled : step state action = some next)
    : Waiting next primary configuration fired reports ∨ next.phase = .active := by
  obtain ⟨noElection, noCrash, noTrust, noRetire⟩ := undisturbed
  obtain ⟨distributing, elected, member, unchanged, started, healthy, timer, reported⟩ :=
    waiting
  cases action with
  | elect node voters => exact absurd rfl (noElection node voters)
  | crash node =>
      obtain rfl := crash_some enabled
      have outside : ∀ other ∈ configuration, other ≠ node :=
        fun other inside same => noCrash other inside (by rw [same])
      refine Or.inl
        ⟨distributing, elected, member, unchanged, started, ?_, timer, reported⟩
      intro other inside
      obtain ⟨alive, holds⟩ := healthy other inside
      refine ⟨?_, List.mem_filter.mpr ⟨holds, by simpa using outside other inside⟩⟩
      intro dead
      rcases List.mem_cons.mp dead with same | old
      · exact outside other inside same
      · exact alive old
  | trust node => exact absurd rfl (noTrust node)
  | start node =>
      obtain ⟨unstarted, _⟩ := start_some enabled
      rw [started] at unstarted
      cases unstarted
  | retire node => exact absurd rfl (noRetire node)
  | revoke node =>
      obtain ⟨_, _, _, _, rfl⟩ := revoke_some enabled
      exact Or.inl ⟨distributing, elected, member, unchanged, started, healthy, timer, reported⟩
  | propose =>
      obtain ⟨_, _, _, idle, _⟩ := propose_some enabled
      rw [distributing] at idle
      cases idle
  | send source target group =>
      obtain ⟨_, _, _, _, _, rfl⟩ := send_some enabled
      exact Or.inl ⟨distributing, elected, member, unchanged, started, healthy, timer, reported⟩
  | deliver transfer =>
      obtain ⟨_, _, _, _, rfl⟩ := deliver_some enabled
      exact
        Or.inl
          ⟨
            distributing,
            elected,
            member,
            unchanged,
            started,
            fun other inside =>
              ⟨(healthy other inside).1, List.mem_cons_of_mem _ (healthy other inside).2⟩,
            timer,
            reported
          ⟩
  | timeout node =>
      obtain ⟨_, _, _, _, rfl⟩ := timeout_some enabled
      exact
        Or.inl
          ⟨
            distributing,
            elected,
            member,
            unchanged,
            started,
            healthy,
            fun fire => List.mem_cons_of_mem _ (timer fire),
            reported
          ⟩
  | report node =>
      obtain ⟨_, _, rfl⟩ := report_some enabled
      exact
        Or.inl
          ⟨
            distributing,
            elected,
            member,
            unchanged,
            started,
            healthy,
            timer,
            fun other inside => List.mem_cons_of_mem _ (reported other inside)
          ⟩
  | activate =>
      obtain ⟨_, _, _, _, _, _, rfl⟩ := activate_some enabled
      exact Or.inr rfl
  | sign =>
      obtain ⟨_, _, _, rfl⟩ := sign_some enabled
      exact Or.inl ⟨distributing, elected, member, unchanged, started, healthy, timer, reported⟩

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
    {configuration : List NodeId} (holds : State -> Prop)
    (preserved
      : ∀ state next action,
          holds state
          -> Undisturbed configuration action
          -> step state action = some next
          -> holds next ∨ next.phase = .active)
    (undisturbed
      : ∀ index action,
          start ≤ index
          -> behaviour.actionAt index = some action
          -> Undisturbed configuration action)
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

theorem stable_configuration_eventually_activates (config : Config)
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (start : Nat)
    (state : State) (primary : NodeId)
    (premises
      : behaviour.stateAt start = some state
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
        ∧ Properties.WeaklyFair behaviour start .activate)
    : ∃ index active,
        start ≤ index
        ∧ behaviour.stateAt index = some active
        ∧ active.phase = .active := by
  obtain
    ⟨found, distributing, elected, member, started, healthy, undisturbed, timerFair,
      reportFair, activationFair⟩ :=
    premises
  refine Classical.byContradiction fun stuck => ?_
  have never
      : ∀ index reached,
          start ≤ index
          -> behaviour.stateAt index = some reached
          -> reached.phase ≠ .active :=
    fun index reached after present active => stuck ⟨index, reached, after, present, active⟩
  have keep
      : ∀ {fired : Bool} {reports : List NodeId} {origin : Nat} {reached : State},
          start ≤ origin
          -> behaviour.stateAt origin = some reached
          -> Waiting reached primary state.trusted fired reports
          -> ∀ index later,
              origin ≤ index
              -> behaviour.stateAt index = some later
              -> Waiting later primary state.trusted fired reports :=
    fun {fired reports _ _} after present waiting =>
      propagate behaviour
        (fun current => Waiting current primary state.trusted fired reports)
        (fun _ _ _ kept quiet stepped => waiting_step kept quiet stepped) undisturbed never
        after present waiting
  have initial : Waiting state primary state.trusted false [] :=
    ⟨distributing, elected, member, rfl, started, healthy, by simp, by simp⟩
  have fired
      : ∃ origin reached,
          start ≤ origin
          ∧ behaviour.stateAt origin = some reached
          ∧ Waiting reached primary state.trusted true [] := by
    obtain ⟨later, after, taken | ⟨reached, present, disabled⟩⟩ :=
      timerFair start state (Nat.le_refl start) found
    · obtain ⟨before, next, _, following, stepped⟩ := behaviour_taken behaviour taken
      have waiting :=
        keep (Nat.le_refl start) found initial (later + 1) next (by omega) following
      obtain ⟨_, _, _, _, rfl⟩ := timeout_some stepped
      exact ⟨later + 1, _, by omega, following, waiting.fire List.mem_cons_self⟩
    · have waiting := keep (Nat.le_refl start) found initial later reached after present
      refine ⟨later, reached, after, present, waiting.fire ?_⟩
      refine Classical.byContradiction fun fresh => ?_
      rw [
        timeout_enabled waiting.distributing
          (by rw [waiting.unchanged]; exact waiting.member)
          (waiting.healthy primary waiting.member).1 fresh
      ] at disabled
      cases disabled
  have collected
      : ∀ reports : List NodeId,
          (∀ node ∈ reports, node ∈ state.trusted)
          -> ∃ origin reached,
              start ≤ origin
              ∧ behaviour.stateAt origin = some reached
              ∧ Waiting reached primary state.trusted true reports := by
    intro reports
    induction reports with
    | nil => exact fun _ => fired
    | cons node rest ih =>
        intro inside
        obtain ⟨origin, reached, after, present, waiting⟩ :=
          ih (fun other member => inside other (List.mem_cons_of_mem _ member))
        obtain ⟨later, ordered, taken | ⟨current, currentPresent, disabled⟩⟩ :=
          reportFair node (inside node List.mem_cons_self) origin reached after present
        · obtain ⟨before, next, _, following, stepped⟩ := behaviour_taken behaviour taken
          have nextWaiting :=
            keep after present waiting (later + 1) next (by omega) following
          obtain ⟨_, _, rfl⟩ := report_some stepped
          exact ⟨
            later + 1,
            _,
            by omega,
            following,
            nextWaiting.report List.mem_cons_self
          ⟩
        · have currentWaiting :=
            keep after present waiting later current ordered currentPresent
          rw [
            report_enabled currentWaiting.distributing
              (currentWaiting.healthy node (inside node List.mem_cons_self)).2
          ] at disabled
          cases disabled
  obtain ⟨origin, reached, after, present, waiting⟩ :=
    collected state.trusted (fun _ inside => inside)
  obtain ⟨later, ordered, taken | ⟨current, currentPresent, disabled⟩⟩ :=
    activationFair origin reached after present
  · obtain ⟨before, next, _, following, stepped⟩ := behaviour_taken behaviour taken
    obtain ⟨_, _, _, _, _, _, rfl⟩ := activate_some stepped
    exact never (later + 1) _ (by omega) following rfl
  · have ready := keep after present waiting later current ordered currentPresent
    rw [
      activate_enabled ready.distributing ready.elected
        (by rw [ready.unchanged]; exact ready.member)
        (ready.healthy primary ready.member).1 (ready.timer rfl)
        (fun node inside _ => ready.reported node (by rw [← ready.unchanged]; exact inside))
    ] at disabled
    cases disabled

end PqIdentity.Proofs
