module

public import DisasterRecovery.Properties.Utils

import all Init.Control.State

@[expose] public section

namespace DisasterRecovery.Proofs.Local

open CCF
open Model.Local

@[local simp]
private theorem effect_bind {S A B : Type} (a : StateT S Option A)
    (f : A -> StateT S Option B) (s : S)
    : (a >>= f) s = (a s).bind (fun (a, s) => f a s) :=
  rfl

@[local simp]
private theorem effect_lift {S A : Type} (a : Option A) (s : S)
    : (liftM a : StateT S Option A) s = a.map (fun a => (a, s)) := by
  cases a <;> rfl

private theorem effect_orElse_internal {S A : Type} (a : StateT S Option A)
    (b : Unit -> StateT S Option A) (s : S)
    : (StateT.orElse a b) s = (a s <|> b () s) :=
  rfl

@[local simp]
private theorem effect_orElse {S A : Type} (a : StateT S Option A)
    (b : Unit -> StateT S Option A) (s : S)
    : (StateT.orElse a b) s = (a s <|> b () s) :=
  effect_orElse_internal a b s

private theorem validStep_run {config : Model.Config}
    {s
      : MultiNodeTransitionSystem.LocalStep Location NodeState Event Message Notification}
    (valid : (Model.protocol config).ValidStep s)
    : exists recovered,
        Model.recoveredTxID config s.node = some recovered
        /\ (step (Capabilities.record s.node) config.protocol recovered s.before
              s.action).run
              {}
            = some (s.after, s.effects) := by
  simp [MultiNodeTransitionSystem.Protocol.ValidStep, Model.protocol, StateT.run,
    Option.bind_eq_some_iff, Option.map_eq_some_iff] at valid
  obtain ⟨_, _, ⟨_, found, rfl, rfl⟩, stepped⟩ := valid
  exact ⟨_, found, stepped⟩

theorem gossip_freezes_after_choice
    : forall (config : Model.Config),
      forall localStep : Properties.LocalStep,
      forall (source : Model.Local.Location) (txid : Model.Local.TxID),
        ((Model.protocol config).ValidStep localStep
          /\ localStep.action = .receiveGossip source txid .accepted
          /\ localStep.before.chosen.isSome = true)
        -> localStep.after = localStep.before
            /\ .rejected "gossip-frozen" ∈ localStep.effects.notifications := by
  rintro config s source txid ⟨valid, action, chosen⟩
  obtain ⟨recovered, _, run⟩ := validStep_run valid
  have selected : s.before.chosen ≠ none := by
    cases h : s.before.chosen <;> simp_all
  simp [step, action, selected, rejected, Capabilities.record,
    ] at run
  obtain ⟨states, effects⟩ := run
  exact ⟨states.symm, by rw [← effects]; simp⟩

theorem rejected_gossip_stutters
    : forall (config : Model.Config),
      forall localStep : Properties.LocalStep,
      forall (source : Model.Local.Location) (txid : Model.Local.TxID),
        ((Model.protocol config).ValidStep localStep
          /\ localStep.action = .receiveGossip source txid .rejected)
        -> localStep.after = localStep.before
            /\ .rejected "quote-or-certificate" ∈ localStep.effects.notifications := by
  rintro config s source txid ⟨valid, action⟩
  obtain ⟨recovered, _, run⟩ := validStep_run valid
  simp [step, action, rejected, Capabilities.record,
    ] at run
  obtain ⟨states, effects⟩ := run
  exact ⟨states.symm, by rw [← effects]; simp⟩

private theorem quorum_advance_opens (config : Config) (state : NodeState)
    (source : Location) (timeout : Bool) (phase : state.phase = .voting)
    (quorum : state.votes.length >= voteQuorum config)
    : exists next effects,
        (advance (Capabilities.record source) config state timeout).run {}
          = some (next, effects)
        /\ next.phase = .opening
        /\ next.openKind = some .quorum
        /\ .opening .quorum ∈ effects.notifications := by
  have nonempty : state.votes ≠ [] := by
    intro empty
    simp [empty, voteQuorum] at quorum
  simp [advance, phase, quorum, nonempty]
  cases timeout <;>
    simp [Capabilities.record, advanceTimeoutLane, advanceTimeoutState, and_assoc]

theorem quorum_step_opens
    : forall (config : Model.Config),
      forall localStep : Properties.LocalStep,
        ((Model.protocol config).ValidStep localStep
          /\ (localStep.action = .timeout
              \/ exists source, localStep.action = .receiveVote source .accepted)
          /\ localStep.before.phase = .voting
          /\ localStep.before.votes.length >= Model.Local.voteQuorum config.protocol)
        -> localStep.after.phase = .opening
            /\ localStep.after.openKind = some .quorum
            /\ .opening .quorum ∈ localStep.effects.notifications := by
  rintro config s ⟨valid, action, phase, quorum⟩
  obtain ⟨recovered, _, run⟩ := validStep_run valid
  rcases action with action | ⟨source, action⟩
  · obtain ⟨advanced, effects, adv, opening, kind, notification⟩ :=
      quorum_advance_opens config.protocol s.before s.node true phase quorum
    simp [step, action, adv] at run
    obtain ⟨rfl, rfl⟩ := run
    exact ⟨opening, kind, notification⟩
  · have quorum' : (insertVote source s.before.votes).length >= voteQuorum config.protocol := by
      have length : s.before.votes.length <= (insertVote source s.before.votes).length := by
        simp [insertVote]
        split <;> simp
      omega
    obtain ⟨advanced, effects, adv, opening, kind, notification⟩ :=
      quorum_advance_opens config.protocol
        { s.before with votes := insertVote source s.before.votes } s.node false phase quorum'
    rw [action] at run
    change (StateT.orElse
      (advance (Capabilities.record s.node) config.protocol
        { s.before with votes := insertVote source s.before.votes } false)
      (fun _ => rejected (Capabilities.record s.node) s.before "vote-advance")).run {}
      = some (s.after, s.effects) at run
    simp only [StateT.run] at adv run
    rw [effect_orElse, adv] at run
    change some (advanced, effects) = some (s.after, s.effects) at run
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj (Option.some.inj run)
    exact ⟨opening, kind, notification⟩

theorem aligned_opening_timeout_completes
    : forall (config : Model.Config),
      forall localStep : Properties.LocalStep,
        ((Model.protocol config).ValidStep localStep
          /\ localStep.action = .timeout
          /\ localStep.before.phase = .opening
          /\ localStep.before.timeoutState = .opening)
        -> localStep.after = { localStep.before with phase := .open }
            /\ .completed ∈ localStep.effects.notifications := by
  rintro config s ⟨valid, action, phase, timeout⟩
  obtain ⟨recovered, _, run⟩ := validStep_run valid
  simp [step, action, advance, phase, timeout, validTimeout, Capabilities.record,
    ] at run
  obtain ⟨states, effects⟩ := run
  constructor
  · have states' : s.after = { s.before with phase := .open, timeoutState := .opening } := states.symm
    simpa [timeout] using states'
  · change ({ outgoing := [], notifications := [.completed] } :
      Outputs Location Message Notification) = s.effects at effects
    rw [← effects]
    change Notification.completed ∈ [Notification.completed]
    simp

theorem restart_requires_joining
    : forall (config : Model.Config),
      forall localStep : Properties.LocalStep,
      forall (target : Model.Local.Location),
        ((Model.protocol config).ValidStep localStep
          /\ .restart target ∈ localStep.effects.notifications)
        -> localStep.before.phase = .joining
            /\ localStep.before.chosen = some target
            /\ localStep.action = .restart
            /\ localStep.after = { localStep.before with restartRequested := true } := by
  rintro config s target ⟨valid, notified⟩
  obtain ⟨recovered, _, run⟩ := validStep_run valid
  have no_restart_advance
      : forall state timeout next effects,
          (advance (Capabilities.record s.node) config.protocol state timeout).run {}
            = some (next, effects)
          -> .restart target ∉ effects.notifications := by
    intro state timeout next effects adv
    unfold advance at adv
    cases phase : state.phase with
    | gossiping =>
        simp only [phase] at adv
        split at adv
        · cases gossip : maximumGossip state.gossips with
          | none =>
              rw [gossip] at adv
              cases adv
          | some entry =>
              rw [gossip] at adv
              simp at adv
              rw [← adv.2]
              simp
        · simp at adv
          rw [← adv.2]
          simp
    | voting =>
        simp only [phase] at adv
        split at adv
        · split at adv
          · simp at adv
            rw [← adv.2]
            simp
          · simp [Capabilities.record] at adv
            rw [← adv.2]
            simp
        · simp at adv
          rw [← adv.2]
          simp
    | joining =>
        simp only [phase] at adv
        cases chosen : state.chosen with
        | none =>
            rw [chosen] at adv
            cases adv
        | some _ =>
            rw [chosen] at adv
            simp at adv
            rw [← adv.2]
            simp
    | opening =>
        simp only [phase] at adv
        split at adv
        · simp [Capabilities.record] at adv
          rw [← adv.2]
          simp
        · simp at adv
          rw [← adv.2]
          simp
    | «open» =>
        simp only [phase] at adv
        simp at adv
        rw [← adv.2]
        simp
  have no_restart_rejected
      : forall fallback reason,
          (rejected (Capabilities.record s.node) fallback reason).run {}
            = some (s.after, s.effects)
          -> .restart target ∉ s.effects.notifications := by
    intro fallback reason h
    simp [rejected, Capabilities.record] at h
    rw [← h.2]
    simp
  have no_restart_advance_or_reject
      : forall state fallback reason,
          ((advance (Capabilities.record s.node) config.protocol state false
              <|> rejected (Capabilities.record s.node) fallback reason).run
              {})
            = some (s.after, s.effects)
          -> .restart target ∉ s.effects.notifications := by
    intro state fallback reason stepped
    change (StateT.orElse
      (advance (Capabilities.record s.node) config.protocol state false)
      (fun _ => rejected (Capabilities.record s.node) fallback reason)) {} = _ at stepped
    rw [effect_orElse] at stepped
    change ((advance (Capabilities.record s.node) config.protocol state false).run {} <|> _)
      = _ at stepped
    cases adv
          : (advance (Capabilities.record s.node) config.protocol state false).run {} with
    | none =>
        rw [adv] at stepped
        exact no_restart_rejected fallback reason stepped
    | some result =>
        rw [adv] at stepped
        have same : result = (s.after, s.effects) := by simpa using stepped
        exact no_restart_advance state false s.after s.effects (same ▸ adv)
  have forIn_send_notifications
      : forall (msg : Message) (targets : List Location)
          (outputs : Outputs Location Message Notification) res out,
          (forIn (m := StateT (Outputs Location Message Notification) Option)
            targets PUnit.unit
            (fun dest _ => do
              (Capabilities.record s.node).send msg dest
              pure (ForInStep.yield PUnit.unit)))
            outputs
          = some (res, out)
          -> out.notifications = outputs.notifications := by
    intro msg targets
    induction targets with
    | nil =>
        intro outputs res out h
        simp [List.forIn_nil, pure, StateT.pure] at h
        exact congrArg Outputs.notifications h.symm
    | cons head tail ih =>
        intro outputs res out h
        have h' :
            (forIn (m := StateT (Outputs Location Message Notification) Option)
              tail PUnit.unit
              (fun dest _ => do
                (Capabilities.record s.node).send msg dest
                pure (ForInStep.yield PUnit.unit)))
              { outputs with outgoing := outputs.outgoing ++ [{ source := s.node, target := head, payload := msg }] }
            = some (res, out) := by
          simpa [List.forIn_cons, effect_bind, Capabilities.record, modify, modifyGet,
            MonadStateOf.modifyGet, StateT.modifyGet, pure, StateT.pure]
            using h
        exact ih
          {
            outputs with
              outgoing :=
                outputs.outgoing ++ [{ source := s.node, target := head, payload := msg }]
          }
          res out h'
  have guard_outputs
      : forall (p : Prop) [Decidable p]
          (outputs : Outputs Location Message Notification) u out,
          (guard p : StateT (Outputs Location Message Notification) Option Unit) outputs
            = some (u, out)
          -> out = outputs := by
    intro p _ outputs u out h
    unfold guard at h
    split at h
    · simp [pure, StateT.pure] at h
      exact h.symm
    · cases h
  cases action : s.action with
  | receiveGossip source txid validation =>
      rw [action] at run
      cases validation <;> simp only [step] at run
      · split at run
        · exact False.elim (no_restart_rejected _ _ run notified)
        · exact False.elim (no_restart_advance_or_reject _ _ _ run notified)
      · exact False.elim (no_restart_rejected _ _ run notified)
  | receiveVote source validation =>
      rw [action] at run
      cases validation <;> simp only [step] at run
      · exact False.elim (no_restart_advance_or_reject _ _ _ run notified)
      · exact False.elim (no_restart_rejected _ _ run notified)
  | receiveIAmOpen source validation =>
      rw [action] at run
      cases validation <;> simp only [step] at run
      · cases phase : s.before.phase <;> simp only [phase] at run
        all_goals first
          | exact False.elim (no_restart_advance_or_reject _ _ _ run notified)
          | exact False.elim (no_restart_rejected _ _ run notified)
      · exact False.elim (no_restart_rejected _ _ run notified)
  | timeout =>
      rw [action] at run
      exact False.elim (no_restart_advance s.before true s.after s.effects run notified)
  | retry =>
      rw [action] at run
      cases phase : s.before.phase with
      | gossiping =>
          simp only [step, phase, StateT.run, effect_bind, Option.bind_eq_some_iff] at run
          obtain ⟨⟨u, mid⟩, g, rest⟩ := run
          have hmid := guard_outputs _ _ u mid g
          have hrest :
              ((forIn (m := StateT (Outputs Location Message Notification) Option)
                  config.protocol.expectedLocations PUnit.unit
                  (fun dest _ => do
                    (Capabilities.record s.node).send (.gossip recovered) dest
                    pure (ForInStep.yield PUnit.unit)))
                  mid).bind (fun (_, out') => some (s.before, out'))
                = some (s.after, s.effects) := by
            simpa [effect_bind, pure, StateT.pure] using rest
          obtain ⟨⟨res, out'⟩, loop, tail⟩ := Option.bind_eq_some_iff.mp hrest
          have effectsEq : out' = s.effects := (Prod.mk.inj (Option.some.inj tail)).2
          have hnot := forIn_send_notifications (.gossip recovered) config.protocol.expectedLocations mid res out' loop
          rw [hmid] at hnot
          rw [← effectsEq, hnot] at notified
          simp at notified
      | voting =>
          cases chosen : s.before.chosen with
          | none =>
              simp only [step, phase, chosen, StateT.run, effect_bind, Option.bind_eq_some_iff] at run
              obtain ⟨⟨u, mid⟩, g, rest⟩ := run
              have hmid := guard_outputs _ _ u mid g
              have hrest :
                  ((forIn (m := StateT (Outputs Location Message Notification) Option)
                      config.protocol.expectedLocations PUnit.unit
                      (fun dest _ => do
                        (Capabilities.record s.node).send (.gossip recovered) dest
                        pure (ForInStep.yield PUnit.unit)))
                      mid).bind (fun (_, out') => some (s.before, out'))
                    = some (s.after, s.effects) := by
                simpa [effect_bind, pure, StateT.pure] using rest
              obtain ⟨⟨res, out'⟩, loop, tail⟩ := Option.bind_eq_some_iff.mp hrest
              have effectsEq : out' = s.effects := (Prod.mk.inj (Option.some.inj tail)).2
              have hnot := forIn_send_notifications (.gossip recovered) config.protocol.expectedLocations mid res out' loop
              rw [hmid] at hnot
              rw [← effectsEq, hnot] at notified
              simp at notified
          | some dest =>
              simp only [step, phase, chosen, StateT.run, effect_bind, Option.bind_eq_some_iff] at run
              obtain ⟨⟨u, mid⟩, g, rest⟩ := run
              have hmid := guard_outputs _ _ u mid g
              have hrest :
                  ((forIn (m := StateT (Outputs Location Message Notification) Option)
                      config.protocol.expectedLocations PUnit.unit
                      (fun dest _ => do
                        (Capabilities.record s.node).send (.gossip recovered) dest
                        pure (ForInStep.yield PUnit.unit)))
                      { mid with outgoing := mid.outgoing ++ [{ source := s.node, target := dest, payload := .vote }] }).bind
                    (fun (_, out') => some (s.before, out'))
                    = some (s.after, s.effects) := by
                simpa [effect_bind, Capabilities.record, modify, modifyGet,
                  MonadStateOf.modifyGet, StateT.modifyGet, pure, StateT.pure]
                  using rest
              obtain ⟨⟨res, out'⟩, loop, tail⟩ := Option.bind_eq_some_iff.mp hrest
              have effectsEq : out' = s.effects := (Prod.mk.inj (Option.some.inj tail)).2
              have hnot := forIn_send_notifications (.gossip recovered) config.protocol.expectedLocations _ res out' loop
              rw [hmid] at hnot
              rw [← effectsEq, hnot] at notified
              simp at notified
      | opening =>
          simp only [step, phase, StateT.run, effect_bind, Option.bind_eq_some_iff] at run
          obtain ⟨⟨u, mid⟩, g, rest⟩ := run
          have hmid := guard_outputs _ _ u mid g
          simp only [pure, StateT.pure] at rest
          obtain ⟨⟨res, out'⟩, loop, tail⟩ := rest
          have effectsEq : out' = s.effects := (Prod.mk.inj (Option.some.inj tail)).2
          have hnot := forIn_send_notifications .iAmOpen _ mid res out' loop
          rw [hmid] at hnot
          rw [← effectsEq, hnot] at notified
          simp at notified
      | joining =>
          simp [step, phase, StateT.run, failure, StateT.failure] at run
      | «open» =>
          simp [step, phase, StateT.run, failure, StateT.failure] at run
  | restart =>
      rw [action] at run
      cases phase : s.before.phase <;> cases chosen : s.before.chosen <;>
        simp [step, phase, chosen, StateT.run, Capabilities.record, failure, StateT.failure,
          modify, modifyGet, MonadStateOf.modifyGet, StateT.modifyGet, pure, StateT.pure] at run
      have afterEq := run.1
      have effectsEq := run.2
      rw [← effectsEq] at notified
      simp at notified
      exact ⟨
        rfl,
        congrArg some notified.symm,
        rfl,
        by simpa [phase, chosen] using afterEq.symm
      ⟩

end DisasterRecovery.Proofs.Local
