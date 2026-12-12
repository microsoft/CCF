module

public import PqIdentity.Proofs.ActivationCustody
public import CCF.Execution

import all PqIdentity.Proofs.Projection
import CCF.Proofs.Finset
import all Consensus.Proofs.Deadlock
import Consensus.Proofs.Liveness.Invariants
import all Consensus.Proofs.Liveness.RunCommit

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (Effects NodeState)
open Consensus.Model.Node hiding NodeState NodeID step

/-- Replay a replication delivery whose output stays within the receiver's old log or a
leader prefix. Only an activation newly learned from the leader needs an extra custody premise. -/
theorem lift_prefix_delivery {config : Config} {state : State}
    {env : Consensus.Model.Envelope} {after : Consensus.Model.State} {log : List Entry}
    (reach : (transitionSystem config).Reachable state)
    (running : nodeLifecycle state env.target = some .running)
    (accepted
      : ∀ request,
          env.payload = .appendEntriesRequest request
          → let output :=
              (CCF.MultiNodeTransitionSystem.nodeState after env.target).map (·.log)
              |>.getD []
            output <+: log
            ∨ output <+: ((nodeState state env.target).map (·.consensus.log) |>.getD []))
    (holds
      : ∀ key,
          (viewOfLog state.rolloutTxs log).phase = .active key
          → key ∈ nodeHeldKeys state env.target)
    (ran
      : Consensus.Model.networkStep config.initialConfiguration state.toConsensusState
          (.deliver env)
        = some after)
    : ∃ next,
        step state (.consensus (.deliver env)) = some next
        ∧ next.toConsensusState = after
        ∧ ∀ node, nodeLifecycle next node = nodeLifecycle state node := by
  refine lift_consensus_delivery running (fun req key eq phase => ?_) ran
  rcases accepted req eq with leader | follower
  · exact holds key (active_phase_of_prefix leader phase)
  · exact running_holds_activated_key reach running (active_phase_of_prefix follower phase)

private theorem activation_blocks_only_missing {state : State} {node : NodeID}
    {before : NodeState} {config : Config}
    (reach : (transitionSystem config).Reachable state)
    (found : nodeState state node = some before) (running : before.lifecycle = .running)
    : ∀ key,
        ledgerIdentity state.rolloutTxs before.consensus.log = .joint key
        → key ∈ before.heldKeys := by
  intro key identity
  have localPhase : (before.speculativeView state.rolloutTxs).phase = .active key := by
    change Identity.ofPhase (tablesOfLog state.rolloutTxs before.consensus.log).phase =
      .joint key at identity
    cases h : (tablesOfLog state.rolloutTxs before.consensus.log).phase <;>
      simp [h, Identity.ofPhase] at identity
    subst key
    exact h
  have held := running_holds_activated_key reach (node := node)
    (by simpa only [nodeLifecycle, found, Option.map_some] using congrArg some running)
    ((speculativeView_found found).symm ▸ localPhase)
  simpa only [nodeHeldKeys, found, Option.map_some, Option.getD_some] using held

/-- A running node can align its signer without changing its ledger or keys. -/
theorem align_signer {config : Config} {state : State} {node : NodeID}
    {before : NodeState} (reach : (transitionSystem config).Reachable state)
    (found : nodeState state node = some before) (running : before.lifecycle = .running)
    : ∃ actions next,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ nodeState next node
          = some
              {
                before with
                  signingIdentity := ledgerIdentity state.rolloutTxs before.consensus.log
              }
        ∧ next.rolloutTxs = state.rolloutTxs
        ∧ next.toConsensusState = state.toConsensusState
        ∧ ∀ other, other ≠ node → nodeState next other = nodeState state other := by
  let identity := ledgerIdentity state.rolloutTxs before.consensus.log
  let updated := { before with signingIdentity := identity }
  by_cases same : before.signingIdentity = identity
  · refine ⟨[], state, .nil _, ?_, rfl, rfl, fun _ _ => rfl⟩
    have eq : updated = before := by cases before; simp_all [updated, identity]
    exact eq.symm ▸ found
  · have key := activation_blocks_only_missing reach found running
    have localRan : Node.step state.rolloutTxs node before .updateSigningIdentity =
        some (updated, {}) := by
      have differ : ledgerIdentity state.rolloutTxs before.consensus.log ≠
          before.signingIdentity := Ne.symm same
      simp only [Node.step, Node.updateSigningIdentity, guard, running, ↓reduceIte,
        Bind.bind, pure, Option.bind_some]
      split
      · simp only [Option.bind_some]
        cases eq : ledgerIdentity state.rolloutTxs before.consensus.log with
        | classical => simp only [updated, identity, eq, running]
        | joint k =>
            simp only [key k eq, ↓reduceIte, Option.bind_some, updated, identity, eq, running]
      · rename_i disabled
        exact (disabled differ).elim
    let next := state.applyNodeStep node updated {}
    have stepped : step state (.updateSigningIdentity node) = some next :=
      stepNode_enabled (input := .updateSigningIdentity) found localRan
    have projected : next.toConsensusState = state.toConsensusState :=
      project_stutter (reachable_nodes_keys reach).2 found rfl rfl
    have stores : next.rolloutTxs = state.rolloutTxs := List.append_nil _
    exact ⟨
      [.updateSigningIdentity node],
      next,
      .cons stepped (.nil _),
      nodeState_applyNodeStep_eq found,
      stores,
      projected,
      fun _ ne => nodeState_applyNodeStep_ne ne
    ⟩

/-- Replay a consensus signature append, scheduling the local signer hook first if needed. -/
theorem lift_signature {config : Config} {state : State} {node : NodeID}
    {before : NodeState} {after : Consensus.Model.State}
    (reach : (transitionSystem config).Reachable state)
    (found : nodeState state node = some before) (running : before.lifecycle = .running)
    (ran
      : Consensus.Model.networkStep config.initialConfiguration state.toConsensusState
          (.local node (.append [{ content := .signature }]))
        = some after)
    : ∃ actions next,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ next.toConsensusState = after
        ∧ next.rolloutTxs = state.rolloutTxs
        ∧ ∀ other, nodeLifecycle next other = nodeLifecycle state other := by
  obtain ⟨actions, mid, front, midFound, store, proj, others⟩ := align_signer reach found running
  let aligned := { before with
    signingIdentity := ledgerIdentity state.rolloutTxs before.consensus.log }
  change nodeState mid node = some aligned at midFound
  rw [← proj] at ran
  simp only [Consensus.Model.networkStep, CCF.MultiNodeTransitionSystem.next,
    Consensus.Model.protocol, Bind.bind, pure, Option.bind_some, nodeState_toConsensus, midFound,
    Option.map_some, Option.bind_eq_some_iff] at ran
  obtain ⟨⟨cs, output⟩, localRan, shape⟩ := ran
  let updated := { aligned with consensus := cs }
  let effects : Effects := { outgoing := output.outgoing }
  let next := mid.applyNodeStep node updated effects
  have localSign : Node.step mid.rolloutTxs node aligned .sign = some (updated, effects) := by
    have same : aligned.signingIdentity = ledgerIdentity mid.rolloutTxs aligned.consensus.log :=
      store.symm ▸ rfl
    have live : aligned.lifecycle = .running := running
    simp [Node.step, Node.sign, Node.runLocalConsensus, Bind.bind, guard, same, live, pure,
      localRan, updated, effects]
  have stepped : step mid (.sign node) = some next :=
    stepNode_enabled (input := .sign) midFound localSign
  have projected : next.toConsensusState = after := by
    rw [← Option.some.inj shape]
    simp only [State.toConsensusState]
    congr 1
    exact projected_update_nodes mid.nodes node updated
  have sameTxs : next.rolloutTxs = mid.rolloutTxs := List.append_nil _
  refine ⟨actions ++ [.sign node], next,
    Consensus.Proofs.Liveness.Run.trans front (.cons stepped (.nil _)),
    projected, sameTxs.trans store, ?_⟩
  intro other
  rw [consensus_lifecycle_frame midFound (after := updated) (effects := effects) rfl]
  by_cases eq : other = node
  · subst other
    simp only [nodeLifecycle, midFound, found, Option.map_some]
    rfl
  · simp only [nodeLifecycle, others other eq]

/-- A running, non-retired primary with a nonempty log can append a signature. -/
theorem append_fresh_signature {config : Config} {state : State} {node : NodeID}
    {before : NodeState} (reach : (transitionSystem config).Reachable state)
    (found : nodeState state node = some before) (running : before.lifecycle = .running)
    (primary : before.consensus.role = .primary)
    (retired : ¬before.consensus.isRetiredCommitted node)
    (nonempty : before.consensus.log ≠ [])
    : ∃ actions next ns,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ nodeState next node = some ns
        ∧ ns.consensus.log
          = before.consensus.log
            ++ [{ term := before.consensus.currentTerm, content := .signature }]
        ∧ next.rolloutTxs = state.rolloutTxs
        ∧ ∀ other, nodeLifecycle next other = nodeLifecycle state other := by
  let base := before.consensus
  let extended : Consensus.Model.Node.NodeState := {
    base with log := base.log ++ [{ term := base.currentTerm, content := .signature }]
  }
  obtain ⟨⟨cs, output⟩, advance⟩ := Option.isSome_iff_exists.mp
    (Consensus.Proofs.Deadlock.Total.advanceCommit node extended {})
  have localAppend : (Consensus.Model.Node.step (CCF.Capabilities.record node) node base
      (.internal (.append [{ content := .signature }]))).run {} = some (cs, output) := by
    have entry := Consensus.Proofs.Liveness.appendEntry_sig_run node base nonempty {}
    change (appendEntry (CCF.Capabilities.record node) node base .signature).run {} =
      some (extended, {}) at entry
    have enabled : base.role = .primary ∧ ¬base.isRetiredCommitted node ∧
        ([{ content := .signature }] : List AppendEntryInput) ≠ [] :=
      ⟨primary, retired, List.cons_ne_nil _ _⟩
    simp only [Consensus.Model.Node.step, act, appendBatch, List.foldlM_cons, List.foldlM_nil]
    unfold guard
    rw [ite_eq_left_iff.mpr (fun bad => absurd enabled bad)]
    simp [bind, StateT.bind, StateT.run, pure, StateT.pure] at entry ⊢
    rw [entry]
    exact advance
  let updated := { before with consensus := cs }
  let after := (state.applyNodeStep node updated { outgoing := output.outgoing }).toConsensusState
  have project : Consensus.Model.networkStep config.initialConfiguration state.toConsensusState
        (.local node (.append [{ content := .signature }])) = some after :=
    project_local (input := .append [{ content := .signature }]) (by simp) found localAppend rfl
  obtain ⟨actions, next, run, projected, store, life⟩ :=
    lift_signature reach found running project
  have lookup : (nodeState next node).map NodeState.consensus = some cs := by
    rw [← nodeState_toConsensus, projected, nodeState_toConsensus, nodeState_applyNodeStep_eq found]
    rfl
  obtain ⟨ns, foundNext, same⟩ := Option.map_eq_some_iff.mp lookup
  refine ⟨actions, next, ns, run, foundNext, ?_, store, life⟩
  rw [same]
  have preserve : ∀ index, (extended.recordCommit node index).log = extended.log := by
    intro index
    unfold Consensus.Model.Node.NodeState.recordCommit
    dsimp only
    split <;> rfl
  unfold advanceCommit at advance
  dsimp only at advance
  split at advance
  · exact (congrArg (fun x => x.1.log) (Option.some.inj advance)).symm
  · split at advance
    · simp only [StateT.run_bind, StateT.run_pure] at advance
      change Option.bind _ _ = some (cs, output) at advance
      obtain ⟨_, _, eq⟩ := Option.bind_eq_some_iff.mp advance
      exact (congrArg (fun x => x.1.log) (Option.some.inj eq)).symm.trans (preserve _)
    · exact (congrArg (fun x => x.1.log) (Option.some.inj advance)).symm.trans (preserve _)

private theorem committed_view_frame {a b : State}
    (projected : a.toConsensusState = b.toConsensusState)
    (store : a.rolloutTxs = b.rolloutTxs) (node : NodeID)
    : committedView a node = committedView b node := by
  have cs : (nodeState a node).map NodeState.consensus =
      (nodeState b node).map NodeState.consensus := by
    simp only [← nodeState_toConsensus, projected]
  have logs := congrArg (Option.map Consensus.Model.Node.NodeState.committedLog) cs
  simp only [Option.map_map, Function.comp_def] at logs
  simp only [committedView, store, logs]

/-- After replication teaches a committed activation, all selected running nodes can switch
their listeners without changing the consensus state. -/
theorem serve_committed_members {config : Config} {state : State} {key : KeyId}
    (reach : (transitionSystem config).Reachable state) (members : List NodeID)
    (ready
      : ∀ node ∈ members,
          nodeLifecycle state node = some .running
          ∧ (committedView state node).phase = .active key)
    : ∃ actions next,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ next.toConsensusState = state.toConsensusState
        ∧ next.rolloutTxs = state.rolloutTxs
        ∧ (∀ node,
            (nodeState next node).map (fun ns => (ns.lifecycle, ns.heldKeys))
            = (nodeState state node).map (fun ns => (ns.lifecycle, ns.heldKeys)))
        ∧ ∀ node ∈ members, nodeServingIdentity next node = some (.joint key) := by
  induction members generalizing state with
  | nil => exact ⟨[], state, .nil _, rfl, rfl, fun _ => rfl, by simp⟩
  | cons node members ih =>
      obtain ⟨actions, mid, front, projected, store, keys, serves⟩ :=
        ih reach fun n mem => ready n (List.mem_cons_of_mem _ mem)
      have midReach := Consensus.Proofs.Liveness.Run.reachable reach front
      have frame : ∀ n, nodeLifecycle mid n = nodeLifecycle state n := by
        intro n
        simpa only [Option.map_map, Function.comp_def, nodeLifecycle]
          using congrArg (Option.map Prod.fst) (keys n)
      have midRun := (frame node).trans (ready node List.mem_cons_self).1
      have midActive : (committedView mid node).phase = .active key := by
        rw [committed_view_frame projected store node]
        exact (ready node List.mem_cons_self).2
      rcases committed_activation_can_serve midReach midRun midActive with done | ⟨next, ran, done⟩
      · refine ⟨actions, mid, front, projected, store, keys, ?_⟩
        intro n mem
        rcases List.mem_cons.mp mem with rfl | earlier
        · exact done
        · exact serves n earlier
      · obtain ⟨before, after, eff, found, localRan, shape⟩ := stepNode_map_eq_some ran
        have active : (before.committedView mid.rolloutTxs).phase = .active key := by
          simpa only [committedView_found found] using midActive
        have live : before.lifecycle = .running := by
          simpa only [nodeLifecycle, found, Option.map_some, Option.some.injEq]
            using midRun
        have shapeLocal
            : after = { before with servingIdentity := .joint key } ∧ eff = {} := by
          simp only [Node.step, Node.applyCommittedActivation, guard, Bind.bind, pure,
            live, ↓reduceIte, Option.bind_some, active]
            at localRan
          split at localRan
          · exact ⟨by simpa only [live] using (congrArg Prod.fst (Option.some.inj localRan)).symm,
              (congrArg Prod.snd (Option.some.inj localRan)).symm⟩
          · contradiction
        obtain ⟨rfl, rfl⟩ := shapeLocal
        have nextProjected : next.toConsensusState = mid.toConsensusState := by
          rw [shape]
          exact project_stutter (reachable_nodes_keys midReach).2 found rfl rfl
        have nextStore : next.rolloutTxs = mid.rolloutTxs := shape ▸ List.append_nil _
        refine ⟨actions ++ [.applyCommittedActivation node], next,
          Consensus.Proofs.Liveness.Run.trans front (.cons ran (.nil _)),
          nextProjected.trans projected, nextStore.trans store, ?_, ?_⟩
        · intro n
          rw [← keys n, shape]
          by_cases same : n = node
          · subst n
            rw [nodeState_applyNodeStep_eq found, found]
            rfl
          · rw [nodeState_applyNodeStep_ne same]
        · intro n mem
          by_cases same : n = node
          · exact same.symm ▸ done
          · have earlier := (List.mem_cons.mp mem).resolve_left same
            simpa only [nodeServingIdentity, shape, nodeState_applyNodeStep_ne same]
              using serves n earlier

/-- Finish the rollout once a running node and its active members know the committed
activation. No additional consensus traffic is needed. -/
theorem finish_committed_activation {config : Config} {state : State} {key : KeyId}
    {p : NodeID} {ps : NodeState}
    (reach : (transitionSystem config).Reachable state)
    (found : nodeState state p = some ps) (running : ps.lifecycle = .running)
    (active : (committedView state p).phase = .active key)
    (ready
      : ∀ node ∈ ps.consensus.activeMembers,
          nodeLifecycle state node = some .running
          ∧ (committedView state node).phase = .active key)
    : ∃ actions final fs,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some fs
        ∧ fs.lifecycle = .running
        ∧ (committedView final p).phase = .active key
        ∧ ∀ node ∈ fs.consensus.activeMembers,
            nodeLifecycle final node = some .running
            ∧ key ∈ nodeHeldKeys final node
            ∧ nodeServingIdentity final node = some (.joint key) := by
  obtain ⟨actions, final, run, projected, store, keys, serves⟩ :=
    serve_committed_members reach ps.consensus.activeMembers.sort
      (fun node mem => ready node (CCF.Finset.mem_sort.mp mem))
  have lookup : (nodeState final p).map NodeState.consensus = some ps.consensus := by
    rw [← nodeState_toConsensus, projected, nodeState_toConsensus, found]
    rfl
  obtain ⟨fs, foundFinal, same⟩ := Option.map_eq_some_iff.mp lookup
  have live (node : NodeID) : nodeLifecycle final node = nodeLifecycle state node := by
    simpa only [Option.map_map, Function.comp_def, nodeLifecycle]
      using congrArg (Option.map Prod.fst) (keys node)
  have pLive : fs.lifecycle = .running := by
    simpa only [nodeLifecycle, foundFinal, found, Option.map_some, Option.some.injEq,
      running]
      using live p
  refine ⟨actions, final, fs, run, foundFinal, pLive, ?_, ?_⟩
  · rw [committed_view_frame projected store p]
    exact active
  · intro node mem
    rw [same] at mem
    obtain ⟨nodeRunning, nodeActive⟩ := ready node mem
    have finalRunning := (live node).trans nodeRunning
    have finalActive : (committedView final node).phase = .active key := by
      rw [committed_view_frame projected store node]
      exact nodeActive
    have specActive : (speculativeView final node).phase = .active key := by
      cases look : nodeState final node with
      | none => simp [nodeLifecycle, look] at finalRunning
      | some ns =>
          rw [committedView_found look] at finalActive
          rw [speculativeView_found look]
          exact active_phase_of_prefix (List.take_prefix _ _) finalActive
    have holds := running_holds_activated_key
      (Consensus.Proofs.Liveness.Run.reachable reach run) finalRunning specActive
    exact ⟨finalRunning, holds, serves node (CCF.Finset.mem_sort.mpr mem)⟩

end PqIdentity.Proofs
