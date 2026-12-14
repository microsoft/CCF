module

public import PqIdentity.Proofs.Invariants
public import CCF.Execution

import PqIdentity.Proofs.Recoverability
import all Consensus.Proofs.Liveness.RunCommit

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (Effects Input NodeState)
open CCF (Finset)
open Consensus.Model.Node (Entry)

theorem nodeState_toConsensus (state : State) (node : NodeID)
    : CCF.MultiNodeTransitionSystem.nodeState state.toConsensusState node
      = (nodeState state node).map (·.consensus) := by
  simp only [CCF.MultiNodeTransitionSystem.nodeState, State.toConsensusState, nodeState]
  induction state.nodes with
  | nil => rfl
  | cons hd tl ih =>
      simp only [List.map_cons, List.find?_cons]
      cases (hd.1 == node)
      · exact ih
      · rfl

theorem nodeState_member {state : State} {node : NodeID} {ns : NodeState}
    (found : nodeState state node = some ns)
    : (node, ns) ∈ state.nodes := by
  obtain ⟨entry, h, rfl⟩ := Option.map_eq_some_iff.mp found
  have hit := List.find?_some (p := fun e : NodeID × NodeState => e.1 == node) h
  have eq := beq_iff_eq.mp hit
  have member := List.mem_of_find?_eq_some h
  exact (Prod.ext eq rfl : entry = (node, entry.2)) ▸ member

private theorem projected_update_nodes (xs : List (NodeID × NodeState)) (node : NodeID)
    (after : NodeState)
    : (xs.map fun entry => if entry.1 == node then (node, after) else entry).map
        (fun (id, ns) => (id, ns.consensus))
      = (xs.map fun (id, ns) => (id, ns.consensus)).map
          fun entry => if entry.1 == node then (node, after.consensus) else entry := by
  induction xs with
  | nil => rfl
  | cons hd tl ih =>
      simp only [List.map_cons]
      cases (hd.1 == node) <;> exact congrArg (List.cons _) ih

private theorem projected_update_same (xs : List (NodeID × NodeState))
    (node : NodeID) (before after : NodeState) (unique : (xs.map Prod.fst).Nodup)
    (found : (xs.find? fun entry => entry.1 == node).map Prod.snd = some before)
    (same : after.consensus = before.consensus)
    : (xs.map fun entry => if entry.1 == node then (node, after) else entry).map
        (fun (id, ns) => (id, ns.consensus))
      = xs.map fun (id, ns) => (id, ns.consensus) := by
  induction xs with
  | nil => simp at found
  | cons head tail ih =>
      simp only [List.map_cons, List.nodup_cons] at unique
      simp only [List.find?_cons] at found
      cases hEq : (head.1 == node)
      · rw [hEq] at found
        simp only [List.map_cons, hEq, Bool.false_eq_true, ↓reduceIte]
        exact congrArg (List.cons (head.1, head.2.consensus)) (ih unique.2 found)
      · have hId : head.1 = node := beq_iff_eq.mp hEq
        rw [hEq] at found
        simp only [Option.map_some, Option.some.injEq] at found
        subst node
        subst before
        simp only [List.map_cons, beq_self_eq_true, ↓reduceIte, same]
        congr 1
        rw [List.map_map]
        refine List.map_congr_left ?_
        intro entry member
        have hNe : entry.1 ≠ head.1 := by
          intro eq
          exact unique.1 (eq ▸ List.mem_map_of_mem (f := Prod.fst) member)
        simp [hNe]

private theorem project_stutter {state : State} {node : NodeID} {before after : NodeState}
    {effects : Effects} (unique : (state.nodes.map Prod.fst).Nodup)
    (found : nodeState state node = some before)
    (same : after.consensus = before.consensus) (out : effects.outgoing = [])
    : (state.applyNodeStep node after effects).toConsensusState
      = state.toConsensusState := by
  simp only [State.applyNodeStep, State.toConsensusState, State.updateNode, out, List.append_nil]
  congr 1
  exact projected_update_same state.nodes node before after unique found same

private theorem project_local {initCfg : Finset NodeID} {state : State} {node : NodeID}
    {before after : NodeState} {input : Consensus.Model.Node.Input} {effects : Effects}
    {out
      : CCF.Outputs NodeID Consensus.Model.Node.Message Consensus.Model.Node.Notification}
    (allowed
      : ∀ entries,
          input = .initAsBackup entries
          -> Consensus.Model.committedPrefixOf state.toConsensusState entries = true)
    (found : nodeState state node = some before)
    (ran
      : (Consensus.Model.Node.step (CCF.Capabilities.record node) node before.consensus
          (.internal input)).run
          {}
        = some (after.consensus, out))
    (outEq : effects.outgoing = out.outgoing)
    : Consensus.Model.networkStep initCfg state.toConsensusState (.local node input)
      = some (state.applyNodeStep node after effects).toConsensusState := by
  have network : Consensus.Model.networkStep initCfg state.toConsensusState (.local node input)
      = CCF.MultiNodeTransitionSystem.next (Consensus.Model.protocol initCfg)
          state.toConsensusState (.local node input) := by
    cases input with
    | initAsBackup entries => simp [Consensus.Model.networkStep, allowed entries rfl]
    | _ => rfl
  rw [network]
  simp only [CCF.MultiNodeTransitionSystem.next, Consensus.Model.protocol,
    Bind.bind, pure, Option.bind_some]
  rw [nodeState_toConsensus, found]
  simp only [Option.map_some, Option.bind_some, ran, Option.some.injEq,
    State.toConsensusState, State.applyNodeStep, State.updateNode, outEq]
  congr 1
  exact (projected_update_nodes state.nodes node after).symm

private theorem project_delivery {initCfg : Finset NodeID} {state next : State}
    {env : Consensus.Model.Envelope} {effects : Effects}
    (queued : state.consensusNetwork.contains env = true)
    (ran
      : stepNode
          {
            state with
              consensusNetwork :=
                CCF.MultiNodeTransitionSystem.removeOne env state.consensusNetwork
          }
          env.target (.consensus (.receive env.source env.payload))
        = some (next, effects))
    : Consensus.Model.networkStep initCfg state.toConsensusState (.deliver env)
      = some next.toConsensusState := by
  obtain ⟨before, after, found, localRan, rfl⟩ := stepNode_eq_some ran
  change nodeState state env.target = some before at found
  obtain ⟨_, localRan⟩ := consensus_eq_some (by simpa only [Node.step] using localRan)
  obtain ⟨cs, out, consRan, rfl, rfl⟩ := localConsensus_eq_some localRan
  simp only [Consensus.Model.networkStep, CCF.MultiNodeTransitionSystem.next,
    Consensus.Model.protocol, show state.toConsensusState.network = state.consensusNetwork from rfl,
    queued, guard, pure, Bind.bind, ↓reduceIte, Option.bind_some]
  rw [nodeState_toConsensus, found]
  simp only [Option.map_some, Option.bind_some, consRan, Option.some.injEq,
    State.toConsensusState, State.applyNodeStep, State.updateNode]
  congr 1
  exact (projected_update_nodes state.nodes env.target
          { before with consensus := cs }).symm

private theorem prefix_allowed {state : State} {responder : NodeID} {ns : NodeState}
    {idx : Nat} (found : nodeState state responder = some ns)
    (le : idx ≤ ns.consensus.commitIndex)
    : Consensus.Model.committedPrefixOf state.toConsensusState (ns.consensus.log.take idx)
      = true := by
  simp only [Consensus.Model.committedPrefixOf, State.toConsensusState, List.any_eq_true]
  refine ⟨(responder, ns.consensus), List.mem_map_of_mem (nodeState_member found), ?_⟩
  simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq]
  refine ⟨Nat.le_trans (List.length_take_le idx _) le, ?_⟩
  rw [List.length_take]
  by_cases h : idx ≤ ns.consensus.log.length
  · rw [Nat.min_eq_left h]
  · have hGe : ns.consensus.log.length ≤ idx := Nat.le_of_not_ge h
    rw [Nat.min_eq_right hGe, List.take_length, List.take_of_length_le hGe]

private theorem project_atomic {initCfg : Finset NodeID} {state next : State}
    {node : NodeID} {input : Input} {effects : Effects}
    (unique : (state.nodes.map Prod.fst).Nodup)
    (ran : stepNode state node input = some (next, effects))
    (noJoin : ∀ entries key, input ≠ .initAsJoiner entries key)
    (noReceive : ∀ source msg, input ≠ .consensus (.receive source msg))
    : next.toConsensusState = state.toConsensusState
      ∨ ∃ ca,
          Consensus.Model.networkStep initCfg state.toConsensusState ca
          = some next.toConsensusState := by
  obtain ⟨before, after, found, localRan, rfl⟩ := stepNode_eq_some ran
  rcases LocalFrame.consensusTrace (localFrame localRan) with ⟨same, out⟩
    | ⟨event, cs, eff, h, csEq, out, isJoin, isReceive⟩
  · exact Or.inl (project_stutter unique found same out)
  · subst cs
    cases event with
    | internal input =>
        exact Or.inr ⟨_, project_local
          (fun entries eq => by
            obtain ⟨key, eq⟩ := isJoin entries (congrArg Consensus.Model.Node.Event.internal eq)
            exact (noJoin entries key eq).elim) found h out⟩
    | receive source msg =>
        exact (noReceive source msg (isReceive source msg rfl)).elim

theorem step_consensus {initCfg : Finset NodeID} {state next : State} {action : Action}
    (unique : (state.nodes.map Prod.fst).Nodup) (ran : step state action = some next)
    : next.toConsensusState = state.toConsensusState
      ∨ ∃ ca,
          Consensus.Model.networkStep initCfg state.toConsensusState ca
          = some next.toConsensusState := by
  cases stepTrace ran with
  | atomic ran _ noJoin noReceive _ => exact project_atomic unique ran noJoin noReceive
  | consensusDelivery queued ran =>
      exact Or.inr ⟨_, project_delivery queued ran⟩
  | pull asked sent =>
      have uniqueMid := (stepNode_keys asked).symm ▸ unique
      obtain ⟨_, _, found, localAsk, rfl⟩ := stepNode_eq_some asked
      obtain ⟨rfl, rfl⟩ := requestKey_unchanged localAsk
      obtain ⟨_, _, responder, localSend, rfl⟩ := stepNode_eq_some sent
      obtain ⟨rfl, out, _⟩ := servePull_unchanged localSend
      exact Or.inl ((project_stutter uniqueMid responder rfl out).trans
        (project_stutter unique found rfl rfl))
  | ack sent ackKey recorded =>
      have uniqueMid := (stepNode_keys sent).symm ▸ unique
      obtain ⟨_, _, found, localSend, rfl⟩ := stepNode_eq_some sent
      obtain ⟨same, effects, _⟩ := sendAck_unchanged localSend ackKey
      have stutter := project_stutter unique found (congrArg NodeState.consensus same)
        (congrArg Effects.outgoing effects)
      rw [← stutter]
      exact project_atomic uniqueMid recorded (by simp) (by simp)
  | join sent snap joined =>
      obtain ⟨_, _, found, localSend, rfl⟩ := stepNode_eq_some sent
      obtain ⟨rfl, out, _, snapshot, le⟩ := serveJoin_snapshot localSend
      have stutter := project_stutter unique found rfl out
      have allowed := prefix_allowed found le
      rw [← stutter] at allowed
      obtain ⟨before, after, joiner, localJoin, rfl⟩ := stepNode_eq_some joined
      simp [Node.step, Node.initAsJoiner, Bind.bind, guard, pure, failure,
        Option.bind_eq_some_iff] at localJoin
      obtain ⟨_, base, h, rfl⟩ := localJoin
      obtain ⟨_, _, consRan, rfl, rfl⟩ := localConsensus_eq_some (after := base) h
      rw [← stutter]
      exact Or.inr ⟨_, project_local (fun entries eq => by
        cases Consensus.Model.Node.Input.initAsBackup.inj eq
        exact (Option.some.inj (snap.symm.trans snapshot)) ▸ allowed) joiner consRan rfl⟩

theorem projected_reachable {config : Config} {state : State}
    (reach : (transitionSystem config).Reachable state)
    : (Consensus.Model.transitionSystem config.initialConfiguration
        config.nodes).Reachable
        state.toConsensusState := by
  induction reach using @CCF.TransitionSystem.Reachable.rec (transitionSystem config) with
  | initial initialized => exact .initial initialized.2.2
  | step earlier ran ih =>
      rcases step_consensus (initCfg := config.initialConfiguration)
          (reachable_nodes_keys earlier).2 ran with same | ⟨action, taken⟩
      · exact same.symm ▸ ih
      · exact .step (action := action) ih taken

/-- Project a finite PQ run to consensus, omitting steps that leave consensus unchanged. -/
theorem projected_run {config : Config} {before after : State} {actions : List Action}
    (reach : (transitionSystem config).Reachable before)
    (run : CCF.Execution.Run (transitionSystem config) before actions after)
    : ∃ projected,
        CCF.Execution.Run
          (Consensus.Model.transitionSystem config.initialConfiguration config.nodes)
          before.toConsensusState projected after.toConsensusState := by
  induction run using @CCF.Execution.Run.rec (transitionSystem config) with
  | nil => exact ⟨[], .nil _⟩
  | cons taken tail ih =>
      have midReach := CCF.TransitionSystem.Reachable.step reach taken
      obtain ⟨projected, suffix⟩ := ih midReach
      rcases step_consensus (initCfg := config.initialConfiguration)
          (reachable_nodes_keys reach).2 taken with same | ⟨action, stepped⟩
      · exact ⟨projected, same ▸ suffix⟩
      · exact ⟨action :: projected, .cons stepped suffix⟩

/-- Consensus leader completeness also applies across PQ runs: a primary elected above
the initial terms includes every initial committed log, even from a crashed node. -/
theorem fresh_primary_extends_committed_log {config : Config} {before after : State}
    {actions : List Action} {holder primary : NodeID} {hs ps : NodeState}
    (reach : (transitionSystem config).Reachable before)
    (run : CCF.Execution.Run (transitionSystem config) before actions after)
    (held : nodeState before holder = some hs)
    (elected : nodeState after primary = some ps) (role : ps.consensus.role = .primary)
    (fresh
      : ∀ node ns,
          (node, ns) ∈ before.nodes → ns.consensus.currentTerm < ps.consensus.currentTerm)
    : hs.consensus.committedLog <+: ps.consensus.log := by
  obtain ⟨_, projected⟩ := projected_run reach run
  have limit (log : List (NodeID × Consensus.Model.Node.NodeState)) (initial : Nat)
      (init : initial < ps.consensus.currentTerm)
      (terms : ∀ pair ∈ log, pair.2.currentTerm < ps.consensus.currentTerm) :
      log.foldl (fun acc e => max acc e.2.currentTerm) initial < ps.consensus.currentTerm := by
    induction log generalizing initial with
    | nil => exact init
    | cons h t ih =>
        refine ih _ (Nat.max_lt.mpr ⟨init, terms h List.mem_cons_self⟩) ?_
        intro pair member
        exact terms pair (List.mem_cons_of_mem _ member)
  have freshMax : Consensus.Proofs.Liveness.maxTermOfNodes before.toConsensusState.nodes <
      ps.consensus.currentTerm := by
    refine limit _ 0 (Nat.zero_lt_of_lt (fresh holder hs (nodeState_member held))) ?_
    intro pair member
    change pair ∈ before.nodes.map (fun e => (e.1, e.2.consensus)) at member
    obtain ⟨⟨node, ns⟩, found, rfl⟩ := List.mem_map.mp member
    exact fresh node ns found
  exact Consensus.Proofs.Liveness.committedLog_prefix_of_fresh_leader
    (projected_reachable reach) projected (List.mem_map_of_mem (nodeState_member elected))
    role freshMax (List.mem_map_of_mem (nodeState_member held)) rfl

private theorem consensus_lifecycle_frame {state : State} {target : NodeID}
    {before after : NodeState} {effects : Effects}
    (found : nodeState state target = some before)
    (same : after.lifecycle = before.lifecycle)
    : ∀ node,
        nodeLifecycle (state.applyNodeStep target after effects) node
        = nodeLifecycle state node := by
  intro node
  by_cases eq : node = target
  · subst node
    simp only [nodeLifecycle, nodeState_applyNodeStep_eq (effects := effects) found, found,
      Option.map_some, same]
  · simp only [nodeLifecycle, nodeState_applyNodeStep_ne (effects := effects) eq]

/-- Lift an external consensus input when its target is running. -/
theorem lift_external_consensus_step {config : Config} {state : State}
    {target : NodeID} {input : Consensus.Model.Node.Input} {after : Consensus.Model.State}
    (running : nodeLifecycle state target = some .running)
    (external : Node.isExternalConsensusInput input = true)
    (ran
      : Consensus.Model.networkStep config.initialConfiguration state.toConsensusState
          (.local target input)
        = some after)
    : ∃ next,
        step state (.consensus (.local target input)) = some next
        ∧ next.toConsensusState = after
        ∧ ∀ node, nodeLifecycle next node = nodeLifecycle state node := by
  have ordinary : Consensus.Model.networkStep config.initialConfiguration state.toConsensusState
      (.local target input)
      = CCF.MultiNodeTransitionSystem.next (Consensus.Model.protocol config.initialConfiguration)
          state.toConsensusState (.local target input) := by
    cases input with
    | initAsBackup => simp [Node.isExternalConsensusInput] at external
    | _ => rfl
  cases found : nodeState state target with
  | none => simp [nodeLifecycle, found] at running
  | some before =>
      have started : before.lifecycle = .running := by simpa [nodeLifecycle, found] using running
      have result := ran
      rw [ordinary] at ran
      simp only [CCF.MultiNodeTransitionSystem.next, Consensus.Model.protocol, Bind.bind, pure,
        nodeState_toConsensus, found, Option.map_some, Option.bind_some, Option.bind_eq_some_iff]
        at ran
      obtain ⟨⟨cs, output⟩, ran, _⟩ := ran
      let updated := { before with consensus := cs }
      let effects : Effects := { outgoing := output.outgoing }
      have localRan : Node.step state.rolloutTxs target before (.consensus (.internal input))
          = some (updated, effects) := by
        simp [Node.step, Node.consensus, Node.runLocalConsensus, Bind.bind, guard, pure, started,
          external, ran, updated, effects]
      have stepRan : step state (.consensus (.local target input))
          = some (state.applyNodeStep target updated effects) :=
        stepNode_enabled found localRan
      have noInit : ∀ entries, input = .initAsBackup entries →
          Consensus.Model.committedPrefixOf state.toConsensusState entries = true := by
        intro entries eq
        simp [eq, Node.isExternalConsensusInput] at external
      have sameStep := project_local (initCfg := config.initialConfiguration) (after := updated)
        (effects := effects) noInit found ran rfl
      exact ⟨_, stepRan, Option.some.inj (sameStep.symm.trans result),
        consensus_lifecycle_frame found rfl⟩

/-- Replay consensus delivery to a running receiver if the resulting AppendEntries
log does not activate a key absent from that receiver. -/
theorem lift_consensus_delivery {config : Config} {state : State}
    {env : Consensus.Model.Envelope} {after : Consensus.Model.State}
    (running : nodeLifecycle state env.target = some .running)
    (custody
      : ∀ request key,
          env.payload = .appendEntriesRequest request
          → (viewOfLog state.rolloutTxs
              ((CCF.MultiNodeTransitionSystem.nodeState after env.target)
                |>.map (·.log)
                |>.getD [])).phase
            = .active key
          → key ∈ nodeHeldKeys state env.target)
    (ran
      : Consensus.Model.networkStep config.initialConfiguration state.toConsensusState
          (.deliver env)
        = some after)
    : ∃ next,
        step state (.consensus (.deliver env)) = some next
        ∧ next.toConsensusState = after
        ∧ ∀ node, nodeLifecycle next node = nodeLifecycle state node := by
  have queued : state.consensusNetwork.contains env = true := by
    by_cases queued : state.consensusNetwork.contains env = true
    · exact queued
    · have absent : env ∉ state.consensusNetwork := fun h =>
        queued (List.contains_iff_mem.mpr h)
      simp [Consensus.Model.networkStep, CCF.MultiNodeTransitionSystem.next, State.toConsensusState,
        guard, absent, Bind.bind, pure, failure] at ran
  cases found : nodeState state env.target with
  | none => simp [nodeLifecycle, found] at running
  | some before =>
      have started : before.lifecycle = .running := by simpa [nodeLifecycle, found] using running
      have result := ran
      simp only [Consensus.Model.networkStep, CCF.MultiNodeTransitionSystem.next,
        Consensus.Model.protocol, show state.toConsensusState.network = state.consensusNetwork
          from rfl, queued, guard, Bind.bind, pure, ↓reduceIte, Option.bind_some,
        nodeState_toConsensus, found, Option.map_some, Option.bind_eq_some_iff] at ran
      obtain ⟨⟨cs, output⟩, ran, resultShape⟩ := ran
      let updated := { before with consensus := cs }
      let effects : Effects := { outgoing := output.outgoing }
      let pending : State := {
        state with
        consensusNetwork := CCF.MultiNodeTransitionSystem.removeOne env state.consensusNetwork
      }
      have bare : Node.runLocalConsensus env.target before (.receive env.source env.payload)
          = some (updated, effects) := by
        simp [Node.runLocalConsensus, Bind.bind, guard, pure, started, ran, updated, effects]
      have localRan : Node.step state.rolloutTxs env.target before
          (.consensus (.receive env.source env.payload)) = some (updated, effects) := by
        cases h : env.payload with
        | appendEntriesRequest req =>
            have foundAfter
                : CCF.MultiNodeTransitionSystem.nodeState after env.target = some cs := by
              have outputEq
                  : (pending.applyNodeStep env.target updated effects).toConsensusState
                    = after := by
                rw [← Option.some.inj resultShape]
                simp only [State.applyNodeStep, State.updateNode, State.toConsensusState]
                congr 1
                exact projected_update_nodes state.nodes env.target updated
              rw [← outputEq, nodeState_toConsensus, nodeState_applyNodeStep_eq
                (state := pending) (effects := effects) (by exact found)]
              rfl
            simp only [Node.step]
            rw [appendEntries_enabled_iff (by simpa only [h] using bare)]
            intro key active
            have held := custody req key h (by
              simp only [foundAfter, Option.map_some, Option.getD_some]
              exact active)
            simpa only [nodeHeldKeys, found, Option.map_some, Option.getD_some] using held
        | _ =>
            have bypass : Node.consensus state.rolloutTxs env.target before
              (.receive env.source env.payload) =
                Node.runLocalConsensus env.target before (.receive env.source env.payload) := by
              simp [h, Node.consensus, Bind.bind, pure] <;> exact Option.bind_fun_some _
            simp only [Node.step, ← h, bypass]
            exact bare
      have nodeRan : stepNode pending env.target (.consensus (.receive env.source env.payload))
          = some (pending.applyNodeStep env.target updated effects, effects) := by
        simp [stepNode, show nodeState pending env.target = some before from found,
          show pending.rolloutTxs = state.rolloutTxs from rfl, localRan]
      have stepRan : step state (.consensus (.deliver env))
          = some (pending.applyNodeStep env.target updated effects) := by
        have member := List.contains_iff_mem.mp queued
        simp [step, member, Bind.bind, guard, pure, nodeRan, pending]
      exact ⟨
        _,
        stepRan,
        Option.some.inj ((project_delivery queued nodeRan).symm.trans result),
        consensus_lifecycle_frame (state := pending) found rfl
      ⟩

/-- Election deliveries are independent of the rollout phase. -/
theorem lift_non_append_delivery {config : Config} {state : State}
    {env : Consensus.Model.Envelope} {after : Consensus.Model.State}
    (running : nodeLifecycle state env.target = some .running)
    (notAppend : ∀ request, env.payload ≠ .appendEntriesRequest request)
    (ran
      : Consensus.Model.networkStep config.initialConfiguration state.toConsensusState
          (.deliver env)
        = some after)
    : ∃ next,
        step state (.consensus (.deliver env)) = some next
        ∧ next.toConsensusState = after
        ∧ ∀ node, nodeLifecycle next node = nodeLifecycle state node :=
  lift_consensus_delivery running (fun req _ h _ => (notAppend req h).elim) ran

private theorem run_nil_eq {system : CCF.TransitionSystem} {before after : system.State}
    (ran : CCF.Execution.Run system before [] after)
    : before = after := by
  cases ran
  rfl

private theorem run_cons_inv {system : CCF.TransitionSystem} {before after : system.State}
    {action : system.Action} {rest : List system.Action}
    (ran : CCF.Execution.Run system before (action :: rest) after)
    : ∃ middle,
        system.step before action = some middle
        ∧ CCF.Execution.Run system middle rest after := by
  cases ran with
  | cons taken tail => exact ⟨_, taken, tail⟩

/-- Replay a consensus run with only running targets, external inputs and non-AppendEntries
deliveries. In particular, election traffic needs no key or attestation checks. -/
theorem lift_external_consensus_run {config : Config} {state : State}
    {actions : List Consensus.Model.Action} {before after : Consensus.Model.State}
    (ran
      : CCF.Execution.Run
          (Consensus.Model.transitionSystem config.initialConfiguration config.nodes)
          before actions after)
    (projected : state.toConsensusState = before)
    (allowed
      : ∀ action ∈ actions,
          match action with
          | .local node input =>
              nodeLifecycle state node = some .running
              ∧ Node.isExternalConsensusInput input = true
          | .deliver env =>
              nodeLifecycle state env.target = some .running
              ∧ ∀ request, env.payload ≠ .appendEntriesRequest request)
    : ∃ next,
        CCF.Execution.Run (transitionSystem config) state (actions.map .consensus) next
        ∧ next.toConsensusState = after := by
  induction actions generalizing state before with
  | nil => exact ⟨state, .nil _, projected.trans (run_nil_eq ran)⟩
  | cons action rest ih =>
      obtain ⟨middle, taken, tail⟩ := run_cons_inv ran
      rw [← projected] at taken
      have permission := allowed action List.mem_cons_self
      have lifted : ∃ intermediate, step state (.consensus action) = some intermediate
          ∧ intermediate.toConsensusState = middle
          ∧ ∀ node, nodeLifecycle intermediate node = nodeLifecycle state node := by
        cases action with
        | «local» node input =>
            exact lift_external_consensus_step (config := config) permission.1 permission.2 taken
        | deliver env =>
            exact lift_non_append_delivery (config := config) permission.1 permission.2 taken
      obtain ⟨intermediate, lifted, projection, preserved⟩ := lifted
      have permissionRest : ∀ a ∈ rest,
          match a with
          | .local node input =>
              nodeLifecycle intermediate node = some .running
              ∧ Node.isExternalConsensusInput input = true
          | .deliver env =>
              nodeLifecycle intermediate env.target = some .running
              ∧ ∀ request, env.payload ≠ .appendEntriesRequest request := by
        intro a member
        have h := allowed a (List.mem_cons_of_mem _ member)
        cases a <;> simpa only [preserved] using h
      obtain ⟨next, replayed, final⟩ := ih tail projection permissionRest
      exact ⟨next, .cons lifted replayed, final⟩

private noncomputable def countSteps (P : Nat -> Prop) : Nat -> Nat
  | 0 => 0
  | n + 1 => countSteps P n + if Classical.propDecidable (P n) |>.decide then 1 else 0

private theorem countSteps_succ (P : Nat -> Prop) (n : Nat)
    : countSteps P (n + 1)
      = countSteps P n + if Classical.propDecidable (P n) |>.decide then 1 else 0 :=
  rfl

private theorem countSteps_succ_of_pos {P : Nat -> Prop} {n : Nat} (h : P n)
    : countSteps P (n + 1) = countSteps P n + 1 := by
  simp [countSteps, h]

private theorem countSteps_succ_of_neg {P : Nat -> Prop} {n : Nat} (h : ¬P n)
    : countSteps P (n + 1) = countSteps P n := by
  simp [countSteps, h]

private theorem countSteps_mono (P : Nat -> Prop) {m n : Nat} (h : m ≤ n)
    : countSteps P m ≤ countSteps P n := by
  induction h with
  | refl => exact Nat.le_refl _
  | step _ ih =>
      rw [countSteps_succ]
      omega

private theorem countSteps_exists_lt (P : Nat -> Prop) {n k : Nat}
    (h : k < countSteps P n)
    : ∃ i, i < n ∧ P i ∧ countSteps P i = k := by
  induction n with
  | zero => simp [countSteps] at h
  | succ n ih =>
      by_cases hk : k < countSteps P n
      · obtain ⟨i, hi, hPi, hEq⟩ := ih hk
        exact ⟨i, Nat.lt_succ_of_lt hi, hPi, hEq⟩
      · by_cases hPn : P n
        · have hSucc := countSteps_succ_of_pos hPn
          have hEq : countSteps P n = k := by omega
          exact ⟨n, Nat.lt_succ_self n, hPn, hEq⟩
        · have hSucc := countSteps_succ_of_neg hPn
          omega

private theorem countSteps_unique {P : Nat -> Prop} {i j : Nat}
    (hi : P i) (hj : P j) (hEq : countSteps P i = countSteps P j)
    : i = j := by
  rcases Nat.lt_trichotomy i j with hlt | rfl | hgt
  · have h1 := countSteps_succ_of_pos hi
    have h2 := countSteps_mono P (show i + 1 ≤ j by omega)
    omega
  · rfl
  · have h1 := countSteps_succ_of_pos hj
    have h2 := countSteps_mono P (show j + 1 ≤ i by omega)
    omega

theorem consensus_projection
    : ∀ (config : Config) (behaviour : CCF.Execution.Behaviour (transitionSystem config)),
        ∃ (consensusBehaviour
            : CCF.Execution.Behaviour
                (Consensus.Model.transitionSystem config.initialConfiguration
                  config.nodes))
          (index : Nat -> Nat),
          (∀ m n, m ≤ n -> index m ≤ index n)
          ∧ ∀ n state,
              behaviour.stateAt n = some state
              -> consensusBehaviour.stateAt (index n) = some state.toConsensusState := by
  classical
  intro config behaviour
  let csys :=
    Consensus.Model.transitionSystem config.initialConfiguration config.nodes
  let P (i : Nat) : Prop :=
    ∃ before after ca,
      behaviour.stateAt i = some before
      ∧ behaviour.stateAt (i + 1) = some after
      ∧ csys.step before.toConsensusState ca = some after.toConsensusState
  let index : Nat -> Nat := countSteps P
  let stepAt (i : Nat) (h : P i) : Consensus.Model.Action × Consensus.Model.State :=
    let before := Classical.choose h
    let h1 := Classical.choose_spec h
    let after := Classical.choose h1
    let h2 := Classical.choose_spec h1
    let ca := Classical.choose h2
    (ca, after.toConsensusState)
  have stepAt_spec (i : Nat) (h : P i)
      : ∃ before after,
          behaviour.stateAt i = some before
          ∧ behaviour.stateAt (i + 1) = some after
          ∧ (stepAt i h).2 = after.toConsensusState
          ∧ csys.step before.toConsensusState (stepAt i h).1 = some after.toConsensusState := by
    let before := Classical.choose h
    let h1 := Classical.choose_spec h
    let after := Classical.choose h1
    let h2 := Classical.choose_spec h1
    let ca := Classical.choose h2
    have h3 := Classical.choose_spec h2
    exact ⟨before, after, h3.1, h3.2.1, rfl, h3.2.2⟩
  let stepsGet (k : Nat) : Option (Consensus.Model.Action × Consensus.Model.State) :=
    if h : ∃ i, P i ∧ index i = k then
      some (stepAt (Classical.choose h) (Classical.choose_spec h).1)
    else
      none
  have stepsStable : ∀ {k}, stepsGet k = none -> stepsGet (k + 1) = none := by
    intro k hNone
    by_cases hNext : ∃ j, P j ∧ index j = k + 1
    · obtain ⟨j, _, hIdx⟩ := hNext
      have hLt : k < index j := by omega
      obtain ⟨i, _, hPi, hIdxI⟩ := countSteps_exists_lt P hLt
      have hEx : ∃ i, P i ∧ index i = k := ⟨i, hPi, hIdxI⟩
      simp [stepsGet, hEx] at hNone
    · simp [stepsGet, hNext]
  let cSteps : CCF.Seq (Consensus.Model.Action × Consensus.Model.State) :=
    ⟨stepsGet, stepsStable⟩
  let cImpl : CCF.Execution.BehaviourImpl csys :=
    { init := behaviour.val.init.toConsensusState, steps := cSteps }
  have state_corresp
      : ∀ n state,
          behaviour.stateAt n = some state
          -> (CCF.Seq.cons cImpl.init (cImpl.steps.map Prod.snd)).get? (index n)
            = some state.toConsensusState := by
    intro n
    induction n with
    | zero =>
        intro state hAt
        have hEq : state = behaviour.val.init := by
          simp [CCF.Execution.Behaviour.stateAt, CCF.Execution.Behaviour.states] at hAt
          exact hAt.symm
        subst hEq
        rfl
    | succ n ih =>
        intro state hAt
        cases hPrev : behaviour.stateAt n with
        | none =>
            have hAbsent := behaviour.states.stable hPrev
            change behaviour.stateAt (n + 1) = none at hAbsent
            rw [hAbsent] at hAt
            cases hAt
        | some before =>
            by_cases hPn : P n
            · have hIdxSucc : index (n + 1) = index n + 1 := countSteps_succ_of_pos hPn
              rw [hIdxSucc]
              simp only [CCF.Seq.get?_cons_succ, CCF.Seq.map_get?]
              have hEx : ∃ i, P i ∧ index i = index n := ⟨n, hPn, rfl⟩
              change (stepsGet (index n)).map Prod.snd = some state.toConsensusState
              simp only [stepsGet, hEx, ↓reduceDIte, Option.map_some]
              have hChSpec := Classical.choose_spec hEx
              have hChEq : Classical.choose hEx = n :=
                countSteps_unique hChSpec.1 hPn hChSpec.2
              obtain ⟨_, after, _, hAfter, hSnd, _⟩ := stepAt_spec _ hChSpec.1
              rw [hChEq] at hAfter
              rw [hAt] at hAfter
              cases hAfter
              exact congrArg some hSnd
            · have hIdxSucc : index (n + 1) = index n := countSteps_succ_of_neg hPn
              rw [hIdxSucc]
              obtain ⟨action, hStep⟩ := behaviour.step n before state hPrev hAt
              have unique := (reachable_nodes_keys (behaviour.reachable ⟨n, hPrev⟩)).2
              rcases step_consensus (initCfg := config.initialConfiguration) unique hStep with
                hSame | ⟨ca, hNet⟩
              · rw [hSame]
                exact ih before hPrev
              · exact absurd ⟨before, state, ca, hPrev, hAt, hNet⟩ hPn
  have cValid : cImpl.Valid := by
    refine ⟨behaviour.property.1.2.2, ?_⟩
    intro k beforeC ca hBefore hAction
    change (stepsGet k).map Prod.fst = some ca at hAction
    by_cases hEx : ∃ i, P i ∧ index i = k
    · simp only [stepsGet, hEx, ↓reduceDIte, Option.map_some, Option.some.injEq] at hAction
      have hChSpec := Classical.choose_spec hEx
      obtain ⟨before, after, hAtBefore, _, hSnd, hStep⟩ := stepAt_spec _ hChSpec.1
      have hCorresp := state_corresp (Classical.choose hEx) before hAtBefore
      rw [hChSpec.2] at hCorresp
      rw [hCorresp] at hBefore
      cases hBefore
      rw [← hAction]
      change csys.step before.toConsensusState (stepAt (Classical.choose hEx) hChSpec.1).1
        = (stepsGet k).map Prod.snd
      simp only [stepsGet, hEx, ↓reduceDIte, Option.map_some]
      rw [hSnd]
      exact hStep
    · simp [stepsGet, hEx] at hAction
  exact ⟨⟨cImpl, cValid⟩, index, fun _ _ h => countSteps_mono P h, state_corresp⟩

end PqIdentity.Proofs
