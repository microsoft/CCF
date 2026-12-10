module

public import PqIdentity.Proofs.Payloads

import Consensus.Properties

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (Effects Input NodeState)
open Consensus.Model.Node (Entry)

private def HasKeyPhase (key : KeyId) (phase : Phase) : Prop :=
  phase = .distributing key ∨ phase = .active key

private abbrev applyEntry (txs : List TxPayload) (tables : RolloutTables) (entry : Entry)
    : RolloutTables :=
  match entry.content with
  | .transaction req _ =>
      if isRolloutReqId req then
        (txs[rolloutSlot req]?.bind tables.apply).getD tables
      else
        tables
  | .signature => tables

private theorem apply_keepsPhase {key : KeyId} {tables : RolloutTables}
    (h : HasKeyPhase key tables.phase) (payload : TxPayload)
    : HasKeyPhase key ((tables.apply payload).getD tables).phase := by
  rcases h with dist | active
  · cases payload <;>
      simp [RolloutTables.apply, dist, HasKeyPhase, guard, Bind.bind, pure, failure]
    split <;> (try simp_all) <;> grind
  · cases payload <;> simp [RolloutTables.apply, active, HasKeyPhase]

private theorem fold_keepsPhase {key : KeyId} {txs : List TxPayload}
    {tables : RolloutTables} (h : HasKeyPhase key tables.phase) (log : List Entry)
    : HasKeyPhase key (log.foldl (applyEntry txs) tables).phase := by
  induction log generalizing tables with
  | nil => exact h
  | cons hd tl ih =>
      apply ih
      cases content : hd.content with
      | signature => simpa [applyEntry, content] using h
      | transaction req metadata =>
          by_cases odd : isRolloutReqId req = true
          · cases lookup : txs[rolloutSlot req]? with
            | none => simpa [applyEntry, content, odd, lookup] using h
            | some payload =>
                simpa [applyEntry, content, odd, lookup] using apply_keepsPhase h payload
          · simpa [applyEntry, content, odd] using h

private theorem fold_unchanged {before extra : List TxPayload} {log : List Entry}
    (valid : Contents.LogOK (InBounds before.length) log) (initial : RolloutTables)
    : log.foldl (applyEntry (before ++ extra)) initial
      = log.foldl (applyEntry before) initial := by
  induction log generalizing initial with
  | nil => rfl
  | cons hd tl ih =>
      have same : applyEntry (before ++ extra) initial hd = applyEntry before initial hd := by
        have hHd := valid hd List.mem_cons_self
        cases content : hd.content with
        | signature => simp [applyEntry, content]
        | transaction req metadata =>
            by_cases odd : isRolloutReqId req = true
            · rw [content] at hHd
              simp [applyEntry, content, odd, List.getElem?_append_left (hHd odd)]
            · simp [applyEntry, content, odd]
      simp only [List.foldl_cons, same]
      exact ih (fun e he => valid e (List.mem_cons_of_mem _ he)) _

private theorem phase_mono {beforeTx afterTx : List TxPayload}
    {oldLog newLog : List Entry} (txs : beforeTx <+: afterTx) (logs : oldLog <+: newLog)
    (valid : Contents.LogOK (InBounds beforeTx.length) oldLog) {key : KeyId}
    (h : HasKeyPhase key (viewOfLog beforeTx oldLog).phase)
    : HasKeyPhase key (viewOfLog afterTx newLog).phase := by
  obtain ⟨txExtra, rfl⟩ := txs
  obtain ⟨logExtra, rfl⟩ := logs
  change HasKeyPhase key ((oldLog ++ logExtra).foldl (applyEntry (beforeTx ++ txExtra)) {}).phase
  rw [List.foldl_append, fold_unchanged valid]
  exact fold_keepsPhase h logExtra

private theorem stepNode_txs_prefix {state next : State} {node : NodeID} {input : Input}
    {effects : Effects} (h : stepNode state node input = some (next, effects))
    : state.rolloutTxs <+: next.rolloutTxs := by
  obtain ⟨_, _, _, _, rfl⟩ := stepNode_eq_some h
  exact List.prefix_append _ _

private theorem step_txs_prefix {state next : State} {action : Action}
    (ran : step state action = some next)
    : state.rolloutTxs <+: next.rolloutTxs := by
  cases stepTrace ran with
  | atomic h => exact stepNode_txs_prefix h
  | consensusDelivery _ h =>
      have pref := stepNode_txs_prefix h
      exact pref
  | pull h1 h2 | join h1 _ h2 =>
      exact (stepNode_txs_prefix h1).trans (stepNode_txs_prefix h2)

private theorem step_committed_prefix {config : Config} {state next : State}
    {action : Action} (unique : (state.nodes.map Prod.fst).Nodup)
    (ran : step state action = some next) {node : NodeID} {before after : NodeState}
    (old : nodeState state node = some before) (new : nodeState next node = some after)
    : before.consensus.committedLog <+: after.consensus.committedLog := by
  rcases step_consensus (initCfg := config.initialConfiguration) unique ran with same | ⟨ca, h⟩
  · have eq := congrArg (fun s : Consensus.Model.State =>
      CCF.MultiNodeTransitionSystem.nodeState s node) same
    rw [nodeState_toConsensus, nodeState_toConsensus, old, new] at eq
    have sameLocal := Option.some.inj eq
    change after.consensus = before.consensus at sameLocal
    rw [sameLocal]
    exact List.prefix_refl _
  · have huniq : (state.toConsensusState.nodes.map Prod.fst).Nodup := by
      simpa [State.toConsensusState, List.map_map, Function.comp_def] using unique
    exact Consensus.Properties.single_node_committed_log_monotonic
      config.initialConfiguration config.nodes state.toConsensusState
      next.toConsensusState node before.consensus after.consensus ca
      ⟨
        huniq,
        h,
        List.mem_map_of_mem (nodeState_member old),
        List.mem_map_of_mem (nodeState_member new)
      ⟩

private def TimerHistory (state : State) (node : NodeID) (after : NodeState) : Prop :=
  ∃ before,
    nodeState state node = some before
    ∧ ((before.rolloutTimer = .expired ∧ ∀ key ∈ before.heldKeys, key ∈ after.heldKeys)
        ∨ ∃ key,
            (committedView state node).phase = .distributing key ∧ key ∈ after.heldKeys)

private theorem timerHistory_stepNode {state next : State} {self node : NodeID}
    {input : Input} {effects : Effects} {after : NodeState}
    (ran : stepNode state self input = some (next, effects))
    (new : nodeState next node = some after) (expired : after.rolloutTimer = .expired)
    : TimerHistory state node after := by
  obtain ⟨before, localAfter, found, localRan, rfl⟩ := stepNode_eq_some ran
  by_cases same : node = self
  · subst node
    rw [nodeState_applyNodeStep_eq (effects := effects) found] at new
    obtain rfl := Option.some.inj new
    refine ⟨before, found, ?_⟩
    rw [committedView_found found]
    exact LocalFrame.expiredKey (localFrame localRan) expired
  · rw [nodeState_applyNodeStep_ne (state := state) (after := localAfter)
      (effects := effects) same] at new
    exact ⟨after, new, Or.inl ⟨expired, fun _ h => h⟩⟩

private theorem timerHistory_step {state next : State} {action : Action} {node : NodeID}
    {after : NodeState} (ran : step state action = some next)
    (new : nodeState next node = some after) (expired : after.rolloutTimer = .expired)
    : TimerHistory state node after := by
  cases stepTrace ran with
  | atomic h => exact timerHistory_stepNode h new expired
  | consensusDelivery _ h =>
      have history := timerHistory_stepNode h new expired
      exact history
  | pull asked sent =>
      obtain ⟨_, _, found, localRan, rfl⟩ := stepNode_eq_some asked
      obtain ⟨rfl, rfl⟩ := requestKey_unchanged localRan
      have hist := timerHistory_stepNode sent new expired
      simpa only [TimerHistory, unchanged_lookup found,
        unchanged_committedView (effects := {}) found rfl] using hist
  | join sent snap joined =>
      obtain ⟨_, _, found, localRan, rfl⟩ := stepNode_eq_some sent
      obtain ⟨rfl, _, noTx, _, _⟩ := serveJoin_snapshot localRan
      have hist := timerHistory_stepNode joined new expired
      simpa only [TimerHistory, unchanged_lookup found,
        unchanged_committedView found noTx]
        using hist

private def ExpiredCustody (state : State) : Prop :=
  ∀ node ns,
    nodeState state node = some ns
    -> ns.rolloutTimer = .expired
    -> ∃ key, HasKeyPhase key (committedView state node).phase ∧ key ∈ ns.heldKeys

private theorem expiredCustody {config : Config} {state : State}
    (reachable : (transitionSystem config).Reachable state)
    : ExpiredCustody state := by
  induction reachable
    using @CCF.TransitionSystem.Reachable.rec (transitionSystem config) with
  | initial initialized =>
      obtain ⟨rfl, _⟩ := initialized
      intro node ns found expired
      obtain ⟨_, _, eq⟩ := List.mem_map.mp (nodeState_member found)
      have timerEq := congrArg (fun p : NodeID × NodeState => p.2.rolloutTimer) eq
      change Node.RolloutTimer.idle = ns.rolloutTimer at timerEq
      rw [expired] at timerEq
      contradiction
  | @step beforeState afterState action prev ran ih =>
      intro node after new expired
      obtain ⟨before, old, history⟩ := timerHistory_step ran new expired
      have update (key : KeyId)
          (known : HasKeyPhase key (committedView beforeState node).phase) :
          HasKeyPhase key (committedView afterState node).phase := by
        rw [committedView_found old] at known
        rw [committedView_found new]
        exact phase_mono (step_txs_prefix ran)
          (step_committed_prefix (config := config) (reachable_nodes_keys prev).2 ran old new)
          (fun e he => (reachable_payloads_bounded prev).1 _ (nodeState_member old) e
            (List.mem_of_mem_take he)) known
      rcases history with keep | first
      · obtain ⟨key, phase, held⟩ := ih node before old keep.1
        exact ⟨key, update key phase, keep.2 key held⟩
      · obtain ⟨key, phase, held⟩ := first
        exact ⟨key, update key (Or.inl phase), held⟩

/-- An expired rollout timer still has the key of any ongoing distribution in its view. -/
theorem expired_timer_holds_key {config : Config} {state : State}
    (reachable : (transitionSystem config).Reachable state) {node : NodeID}
    {ns : NodeState} (found : nodeState state node = some ns)
    (expired : ns.rolloutTimer = .expired) {key : KeyId}
    (dist : (committedView state node).phase = .distributing key)
    : key ∈ ns.heldKeys := by
  obtain ⟨priorKey, phase, held⟩ := expiredCustody reachable node ns found expired
  rcases phase with prior | active
  · have eq := Phase.distributing.inj (prior.symm.trans dist)
    exact eq ▸ held
  · rw [dist] at active
    contradiction

end PqIdentity.Proofs
