module

public import PqIdentity.Proofs.ActivationCustody
public import PqIdentity.Proofs.FixedRun
public import CCF.Execution

import all PqIdentity.Proofs.Projection
import CCF.Proofs.Finset

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (NodeState)
open Consensus.Model.Node hiding NodeState NodeID step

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
        FixedRun config state actions next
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
        FixedRun config state actions next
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
      have midReach := front.reachable reach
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
          front.trans (.cons ran (.nil _)),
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
  refine ⟨actions, final, fs, run.run, foundFinal, pLive, ?_, ?_⟩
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
      (run.reachable reach) finalRunning specActive
    exact ⟨finalRunning, holds, serves node (CCF.Finset.mem_sort.mpr mem)⟩

end PqIdentity.Proofs
