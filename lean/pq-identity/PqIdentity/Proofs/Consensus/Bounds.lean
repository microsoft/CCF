module

public import Consensus.Model
public import CCF.Execution

import all Consensus.Proofs.SafetyInvariant
import all Consensus.Proofs.Deadlock
import CCF.Proofs.Execution
import CCF.Proofs.Finset
import CCF.Proofs.Function
import all Init.Control.State

/-! Finite runs, node lookups and signed log bounds. -/

namespace PqIdentity.Recovery

open Consensus Consensus.Proofs
open CCF CCF.Execution CCF.MultiNodeTransitionSystem
open Model.Node
open Consensus.Proofs.Concrete (replaceNode)
open Consensus.Proofs.Direct (CommitFrontier)

public theorem Run.trans {system : TransitionSystem}
    {s1 s2 s3 : system.State} {a1 a2 : List system.Action}
    (r1 : Run system s1 a1 s2) (r2 : Run system s2 a2 s3)
    : Run system s1 (a1 ++ a2) s3 := by
  induction r1 with
  | nil _ => exact r2
  | cons step _ ih => exact .cons step (ih r2)

public theorem Run.single {system : TransitionSystem}
    {s1 s2 : system.State} {a : system.Action}
    (step : system.step s1 a = some s2)
    : Run system s1 [a] s2 :=
  .cons step (.nil s2)

public theorem Run.reachable {system : TransitionSystem}
    {s1 s2 : system.State} {actions : List system.Action}
    (start : system.Reachable s1) (run : Run system s1 actions s2)
    : system.Reachable s2 := by
  induction run with
  | nil _ => exact start
  | cons step _ ih => exact ih (.step start step)

private theorem replaceNode_keys (table : List (NodeID × NodeState)) (node : NodeID)
    (value : NodeState)
    : (replaceNode table node value).map Prod.fst = table.map Prod.fst := by
  induction table with
  | nil => rfl
  | cons head tail ih =>
      simp only [replaceNode, List.map_cons] at ih ⊢
      by_cases h : head.1 = node
      · simp [h] at ih ⊢; exact ih
      · have hne : (head.1 == node) = false := beq_eq_false_iff_ne.mpr h
        simp [hne] at ih ⊢; exact ih

private theorem nodeState_of_mem' {state : Model.State} {node : NodeID}
    {local_ : NodeState} (nodup : (state.nodes.map Prod.fst).Nodup)
    (member : (node, local_) ∈ state.nodes)
    : nodeState state node = some local_ := by
  let _ : Config.InitialConfiguration := ⟨∅⟩
  exact Direct.nodeState_of_mem nodup member

private theorem mem_replaceNode_self {table : List (NodeID × NodeState)}
    {node : NodeID} {old value : NodeState}
    (mem : (node, old) ∈ table)
    : (node, value) ∈ replaceNode table node value := by
  simp only [replaceNode, List.mem_map]
  exact ⟨(node, old), mem, by simp⟩

private theorem mem_replaceNode_other {table : List (NodeID × NodeState)}
    {node other : NodeID} {old value : NodeState}
    (ne : other ≠ node) (mem : (other, old) ∈ table)
    : (other, old) ∈ replaceNode table node value := by
  simp only [replaceNode, List.mem_map]
  have hne : (other == node) = false := beq_eq_false_iff_ne.mpr ne
  exact ⟨(other, old), mem, by simp [hne]⟩

private theorem mem_nodes_of_mem_keys {table : List (NodeID × NodeState)} {node : NodeID}
    (mem : node ∈ table.map Prod.fst)
    : exists state, (node, state) ∈ table := by
  obtain ⟨⟨k, st⟩, hmem, hkey⟩ := List.mem_map.mp mem
  simp only at hkey; subst hkey
  exact ⟨st, hmem⟩

private theorem step_local_run {config : Finset NodeID} {nodes : List NodeID}
    {state : Model.State} {node : NodeID} {local_ after : NodeState}
    {input : Input} {outputs : Outputs NodeID Message Notification}
    (nodup : (state.nodes.map Prod.fst).Nodup)
    (member : (node, local_) ∈ state.nodes)
    (notInit : forall entries, input ≠ .initAsBackup entries)
    (ran
      : (Model.Node.act (Capabilities.record node) node local_ input).run {}
        = some (after, outputs))
    : (Model.transitionSystem config nodes).step state (.local node input)
      = some
          {
            nodes := replaceNode state.nodes node after
            network := state.network ++ outputs.outgoing
          } := by
  have global : Model.networkStep config state (.local node input)
      = next (Model.protocol config) state (.local node input) := by
    cases input with
    | initAsBackup entries => exact (notInit entries rfl).elim
    | _ => rfl
  change Model.networkStep config state (.local node input) = _
  rw [global]
  have found := nodeState_of_mem' nodup member
  simp [next, Model.protocol, Model.Node.step, found, ran, replaceNode]

private theorem step_deliver_run {config : Finset NodeID} {nodes : List NodeID}
    {state : Model.State} {env : Model.Envelope} {local_ after : NodeState}
    {outputs : Outputs NodeID Message Notification}
    (nodup : (state.nodes.map Prod.fst).Nodup)
    (queued : env ∈ state.network)
    (member : (env.target, local_) ∈ state.nodes)
    (ran
      : (Model.Node.receive (Capabilities.record env.target) env.target
          env.source local_ env.payload).run
          {}
        = some (after, outputs))
    : (Model.transitionSystem config nodes).step state (.deliver env)
      = some
          {
            nodes := replaceNode state.nodes env.target after
            network := removeOne env state.network ++ outputs.outgoing
          } := by
  change Model.networkStep config state (.deliver env) = _
  have found := nodeState_of_mem' nodup member
  simp [Model.networkStep, next, Model.protocol, Model.Node.step, queued, guard,
    found, ran, replaceNode]

private theorem state_nodup_of_reachable {config : Finset NodeID} {nodes : List NodeID}
    {state : Model.State} (reach : (Model.transitionSystem config nodes).Reachable state)
    : (state.nodes.map Prod.fst).Nodup /\ state.nodes.map Prod.fst = nodes := by
  let _ : Config.InitialConfiguration := ⟨config⟩
  obtain ⟨history, exec⟩ := Safety.exec_of_reachable reach
  exact ⟨exec.keys List.mem_cons_self, Deadlock.Witness.exec_keys exec List.mem_cons_self⟩

public theorem mem_configurationMembers_iff {history : List Configuration} {node : NodeID}
    : node ∈ configurationMembers history
      <-> exists c, c ∈ history /\ node ∈ c.nodes := by
  constructor
  · intro h
    unfold configurationMembers at h
    have hfold : forall (xs : List Configuration) (acc : Finset NodeID),
        node ∈ xs.foldl (fun s c => s ∪ c.nodes) acc
        -> node ∈ acc \/ exists c, c ∈ xs /\ node ∈ c.nodes := by
      intro xs
      induction xs with
      | nil => intro acc hm; exact Or.inl hm
      | cons hd tl ih =>
          intro acc hm
          simp only [List.foldl_cons] at hm
          rcases ih (acc ∪ hd.nodes) hm with hin | ⟨c, hc, hmem⟩
          · rcases Finset.mem_union.mp hin with ha | hb
            · exact Or.inl ha
            · exact Or.inr ⟨hd, List.mem_cons_self, hb⟩
          · exact Or.inr ⟨c, List.mem_cons_of_mem _ hc, hmem⟩
    rcases hfold history ∅ h with h0 | h1
    · exact absurd h0 (Finset.notMem_empty node)
    · exact h1
  · rintro ⟨c, hc, hmem⟩
    exact Deadlock.Configs.mem_configurationMembers hc hmem

public theorem maxCommittableIndex_prefix {small large : List Entry}
    (sub : small <+: large)
    : maxCommittableIndex small <= maxCommittableIndex large := by
  rcases Nat.eq_zero_or_pos (maxCommittableIndex small) with h0 | hpos
  · omega
  · have hsig := Ledger.maxCommittableIndexPositiveIsSignature hpos
    exact Ledger.signatureIndex_le_maxCommittableIndex (Ledger.isSignatureAt_of_prefix sub hsig)

private theorem commitIndex_le_maxCommittable {state : NodeState}
    (f : CommitFrontier state)
    : state.commitIndex <= maxCommittableIndex state.log := by
  rcases Nat.eq_zero_or_pos state.commitIndex with h0 | hpos
  · omega
  · exact Ledger.signatureIndex_le_maxCommittableIndex (f.2 hpos)

private theorem lastCommittableIndex_eq {state : NodeState} (f : CommitFrontier state)
    : lastCommittableIndex state = maxCommittableIndex state.log := by
  unfold lastCommittableIndex
  exact Nat.max_eq_right (commitIndex_le_maxCommittable f)

end PqIdentity.Recovery
