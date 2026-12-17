module

public import Consensus.Model
public import Consensus.Properties.Bootstrap
public import CCF.Execution

import all Consensus.Proofs.SafetyInvariant
import all Consensus.Proofs.Deadlock
import CCF.Proofs.Execution
import CCF.Proofs.Finset
import CCF.Proofs.Function
import all Init.Control.State

/-!
Run combinators and `NodeBounds` invariant for post-bootstrap commit liveness.
-/

namespace Consensus.Proofs.Liveness

open CCF CCF.Execution CCF.MultiNodeTransitionSystem
open Model.Node
open Consensus.Proofs.Concrete (replaceNode mem_replaceNode mem_of_nodeState)
open Consensus.Proofs.Direct (Keeps CommitFrontier)

/-! ## Section 1: Finite Run combinators and node-table helpers -/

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

private theorem mem_nodes_unique {table : List (NodeID × NodeState)}
    (nodup : (table.map Prod.fst).Nodup) {node : NodeID} {s1 s2 : NodeState}
    (m1 : (node, s1) ∈ table) (m2 : (node, s2) ∈ table)
    : s1 = s2 := by
  have h1 := nodeState_of_mem' (state := { nodes := table }) nodup m1
  have h2 := nodeState_of_mem' (state := { nodes := table }) nodup m2
  rw [h1] at h2
  exact Option.some.inj h2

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

/-! ## Section 2: General Effect / Config / Log Helpers -/

private theorem keeps_guardBind {α : Type} {P : α -> Prop} {c : Prop} [Decidable c]
    {m : NodeEffect α} (h : c -> Keeps P m)
    : Keeps P (guard c >>= fun _ => m) := by
  intro outputs result after ran
  by_cases hc : c
  · simp only [guard, hc, ite_true, StateT.run_bind, pure] at ran
    exact h hc outputs result after ran
  · simp only [guard, hc, ite_false, StateT.run_bind] at ran
    cases ran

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

private theorem mem_of_min?_eq_some {s : Finset NodeID} {x : NodeID} (h : s.min? = some x)
    : x ∈ s := by
  unfold Finset.min? at h
  cases hs : s.val with
  | nil => simp [hs] at h
  | cons hd tl =>
      simp only [hs, List.head?_cons, Option.some.injEq] at h
      subst h
      show hd ∈ s.val
      rw [hs]
      exact List.mem_cons_self

/-! ## Section 3: NodeBounds invariant -/

/-- Bounds on primary index tracking and nonemptiness of logged configurations. -/
public def NodeBounds (state : NodeState) : Prop :=
  (state.role = .primary
    -> (forall q, state.sentIndex q <= state.log.length)
        /\ (forall q, state.matchIndex q <= state.log.length))
  /\ (forall c, c ∈ configurationHistory state.log -> c.nodes.Nonempty)

private theorem NodeBounds.observeTerm {state : NodeState} {msg : Message}
    (b : NodeBounds state)
    : NodeBounds (Model.Node.observeTerm state msg) := by
  have upd : forall t, NodeBounds (updateTerm state t) := by
    intro t; unfold updateTerm becomeAwareOfNewTerm; split
    · exact ⟨(fun h => by cases h), b.2⟩
    · exact b
  cases msg with
  | proposeRequestVoteRequest _ => exact b
  | appendEntriesResponse resp =>
      simp only [Model.Node.observeTerm]; split
      · exact upd resp.term
      · exact b
  | _ => exact upd _

private theorem NodeBounds.recordCommit {self : NodeID} {state : NodeState} {ci : Nat}
    (b : NodeBounds state)
    : NodeBounds (state.recordCommit self ci) := by
  unfold NodeState.recordCommit; dsimp only; split
  · exact ⟨(fun h => by cases h), b.2⟩
  · exact b

private theorem NodeBounds.advanceCommit {caps : Caps} {self : NodeID} {state : NodeState}
    (b : NodeBounds state)
    : Keeps NodeBounds (Model.Node.advanceCommit caps state self) := by
  unfold Model.Node.advanceCommit
  refine Direct.Keeps.ite' (fun _ => Direct.Keeps.pure' b) fun _ => ?_
  refine Direct.Keeps.ite' (fun _ => ?_) (fun _ => Direct.Keeps.pure' (NodeBounds.recordCommit b))
  refine Direct.Keeps.ite' (fun _ => ?_) (fun _ => Direct.Keeps.pure' (NodeBounds.recordCommit b))
  exact Direct.Keeps.seq' fun _ => Direct.Keeps.pure' (NodeBounds.recordCommit b)

private theorem NodeBounds.sendEntries {caps : Caps} {self dest : NodeID} {endIdx : Nat}
    {state : NodeState} (b : NodeBounds state)
    : Keeps NodeBounds (Model.Node.sendEntries caps self state dest endIdx) := by
  unfold Model.Node.sendEntries
  refine keeps_guardBind fun h => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' ?_
  refine ⟨fun hp => ⟨fun q => ?_, (b.1 hp).2⟩, b.2⟩
  by_cases hq : q = dest
  · subst hq; simp [CCF.Function.update, h.2.2.2.1]
  · simp [CCF.Function.update, hq, (b.1 hp).1 q]

private theorem NodeBounds.appendEntry {caps : Caps} {self : NodeID}
    {state : NodeState} {content : EntryContent} (b : NodeBounds state)
    : Keeps NodeBounds (Model.Node.appendEntry caps self state content) := by
  unfold Model.Node.appendEntry
  simp only [pure_bind]
  refine Direct.Keeps.ite' (fun _ => Direct.Keeps.seq' fun _ => ?_) (fun _ => ?_) <;>
    (refine Direct.Keeps.ite' (fun _ => Direct.Keeps.seq' fun _ => ?_) (fun _ => ?_) <;>
      (cases hcfg : content.metadata.configuration with
      | none =>
          refine Direct.Keeps.pure' ⟨fun hp => ⟨fun q => ?_, fun q => ?_⟩, fun c hc => ?_⟩
          · simp only [List.length_append, List.length_singleton]; exact Nat.le_trans ((b.1 hp).1 q) (Nat.le_succ _)
          · simp only [List.length_append, List.length_singleton]; exact Nat.le_trans ((b.1 hp).2 q) (Nat.le_succ _)
          · rw [Deadlock.Logs.configurationHistory_append] at hc
            rcases List.mem_append.mp hc with old | new
            · exact b.2 c old
            · simp [hcfg] at new
      | some nodes =>
          refine keeps_guardBind fun hguard => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' ?_
          refine ⟨fun hp => ⟨fun q => ?_, fun q => ?_⟩, fun c hc => ?_⟩
          · simp only [List.length_append, List.length_singleton]
            split
            · exact Nat.le_succ _
            · exact Nat.le_trans ((b.1 hp).1 q) (Nat.le_succ _)
          · simp only [List.length_append, List.length_singleton]; exact Nat.le_trans ((b.1 hp).2 q) (Nat.le_succ _)
          · rw [Deadlock.Logs.configurationHistory_append] at hc
            rcases List.mem_append.mp hc with old | new
            · exact b.2 c old
            · simp [hcfg] at new; rw [new]; exact hguard.1))

private theorem NodeBounds.foldlM_append {caps : Caps} {self : NodeID}
    (entries : List AppendEntryInput) (state : NodeState) (b : NodeBounds state)
    : Keeps NodeBounds
        (entries.foldlM
          (fun state entry => do
            let state <- Model.Node.appendEntry caps self state entry.content
            entry.flushes.foldlM
              (fun state (destination, endIndex) =>
                Model.Node.sendEntries caps self state destination endIndex)
              state)
          state) := by
  induction entries generalizing state with
  | nil => exact Direct.Keeps.pure' b
  | cons head tail ih =>
      simp only [List.foldlM_cons, bind_assoc]
      refine Direct.Keeps.bind' (NodeBounds.appendEntry b) fun st1 b1 => ?_
      have hflush : Keeps NodeBounds
          (head.flushes.foldlM
            (fun st (dest, endIdx) => Model.Node.sendEntries caps self st dest endIdx) st1) := by
        clear ih b state
        induction head.flushes generalizing st1 with
        | nil => exact Direct.Keeps.pure' b1
        | cons fl rest ihf =>
            simp only [List.foldlM_cons]
            exact Direct.Keeps.bind' (NodeBounds.sendEntries b1) fun st2 b2 => ihf st2 b2
      exact Direct.Keeps.bind' hflush fun st2 b2 => ih st2 b2

private theorem NodeBounds.becomePrimary {caps : Caps} {self : NodeID} {state : NodeState}
    (b : NodeBounds state)
    : Keeps NodeBounds (Model.Node.becomePrimary caps self state) := by
  unfold Model.Node.becomePrimary
  have bp : NodeBounds (primaryState state) := by
    unfold primaryState
    refine ⟨fun _ => ⟨fun _ => Nat.le_refl _, fun _ => Nat.zero_le _⟩, fun c hc => ?_⟩
    split at hc
    · exact b.2 c (Deadlock.Configs.history_of_prefix (List.take_prefix _ _) hc)
    · exact b.2 c hc
  refine Direct.Keeps.bind' (NodeBounds.advanceCommit bp) fun st bst => ?_
  exact Direct.Keeps.seq' fun _ => Direct.Keeps.pure' bst

private theorem NodeBounds.electIfQuorum {caps : Caps} {self : NodeID} {state : NodeState}
    (b : NodeBounds state)
    : Keeps NodeBounds (Model.Node.electIfQuorum caps self state) := by
  unfold Model.Node.electIfQuorum
  exact Direct.Keeps.ite' (fun _ => NodeBounds.becomePrimary b) (fun _ => Direct.Keeps.pure' b)

private theorem NodeBounds.becomeCandidate {caps : Caps} {self : NodeID}
    {state : NodeState} (b : NodeBounds state)
    : Keeps NodeBounds (Model.Node.becomeCandidate caps state self) := by
  unfold Model.Node.becomeCandidate
  have bc : NodeBounds
      { state with
          role := .candidate, currentTerm := state.currentTerm + 1, votedFor := some self,
          primaryKnown := false, votesGranted := {self}, preVotesGranted := ∅ } :=
    ⟨(fun h => by cases h), b.2⟩
  refine Direct.Keeps.bind' (NodeBounds.electIfQuorum bc) fun st bst => ?_
  exact Direct.Keeps.seq' fun _ => Direct.Keeps.pure' bst

private theorem NodeBounds.becomePreVoteCandidate {caps : Caps} {self : NodeID}
    {state : NodeState} (b : NodeBounds state)
    : Keeps NodeBounds (Model.Node.becomePreVoteCandidate caps state self) := by
  unfold Model.Node.becomePreVoteCandidate
  have bpv : NodeBounds
      { state with role := .preVoteCandidate, primaryKnown := false, preVotesGranted := {self} } :=
    ⟨(fun h => by cases h), b.2⟩
  refine Direct.Keeps.ite' (fun _ => NodeBounds.becomeCandidate bpv) fun _ => ?_
  exact Direct.Keeps.seq' fun _ => Direct.Keeps.pure' bpv

private theorem configs_nonempty_of_entries {log : List Entry}
    (h
      : forall entry,
          entry ∈ log
          -> forall nodes,
              entry.content.metadata.configuration = some nodes -> nodes.Nonempty)
    : forall c, c ∈ configurationHistory log -> c.nodes.Nonempty := by
  intro c hc
  obtain ⟨idx, hlt, _, hcfg⟩ := Deadlock.Configs.mem_configurationHistory.mp hc
  exact h log[idx] (List.getElem_mem hlt) c.nodes hcfg

private theorem entries_nonempty_of_configs {log : List Entry}
    (h : forall c, c ∈ configurationHistory log -> c.nodes.Nonempty)
    : forall entry,
        entry ∈ log
        -> forall nodes,
            entry.content.metadata.configuration = some nodes -> nodes.Nonempty := by
  intro entry hmem nodes hcfg
  obtain ⟨k, hk, rfl⟩ := List.getElem_of_mem hmem
  have hc : ({ index := k + 1, nodes } : Configuration) ∈ configurationHistory log :=
    Deadlock.Configs.mem_configurationHistory.mpr ⟨k, hk, rfl, hcfg⟩
  exact h _ hc

private theorem fromLeader_log_mem (self : NodeID) (state : NodeState)
    (request : AppendEntriesRequest)
    : forall entry,
        entry ∈ (handleAppendEntiresFromPrimary self state request).1.log
        -> entry ∈ state.log \/ entry ∈ request.entries := by
  unfold handleAppendEntiresFromPrimary; dsimp only
  have hrec : forall (s : NodeState) ci, (s.recordCommit self ci).log = s.log := by
    intro s ci; unfold NodeState.recordCommit; dsimp only; split <;> rfl
  have hfold : forall (xs : List Entry) (st : NodeState),
      (forall e, e ∈ st.log -> e ∈ state.log \/ e ∈ request.entries)
      -> (forall e, e ∈ xs -> e ∈ request.entries)
      -> forall e, e ∈ (xs.foldl
            (fun st entry =>
              let st := { st with log := st.log ++ [entry] }
              if entry.content.isSignature then
                st.recordCommit self (max st.commitIndex (maxCommittableIndexUpTo st.log
                  (min request.primaryCommit (request.prevLogIndex + request.entries.length))))
              else st)
            st).log
          -> e ∈ state.log \/ e ∈ request.entries := by
    intro xs
    induction xs with
    | nil => intro st hst _ e he; exact hst e he
    | cons head tail ih =>
        intro st hst hxs
        simp only [List.foldl_cons]
        refine ih _ (fun e he => ?_) (fun e he => hxs e (List.mem_cons_of_mem _ he))
        have he' : e ∈ st.log ++ [head] := by split at he <;> first | (rwa [hrec] at he) | exact he
        rcases List.mem_append.mp he' with old | new
        · exact hst e old
        · rw [List.mem_singleton.mp new]; exact Or.inr (hxs head List.mem_cons_self)
  intro entry he
  rw [hrec] at he
  exact hfold _ state (fun _ h => Or.inl h) (fun _ h => List.mem_of_mem_drop h) entry he

private theorem fromLeader_role (self : NodeID) (state : NodeState)
    (request : AppendEntriesRequest)
    (hr
      : state.role ≠ .preVoteCandidate
        /\ state.role ≠ .candidate
        /\ state.role ≠ .primary)
    : let r := (handleAppendEntiresFromPrimary self state request).1.role
      r ≠ .preVoteCandidate /\ r ≠ .candidate /\ r ≠ .primary := by
  have hrec : forall (s : NodeState) ci,
      (s.role ≠ .preVoteCandidate /\ s.role ≠ .candidate /\ s.role ≠ .primary)
      -> let r := (s.recordCommit self ci).role
         r ≠ .preVoteCandidate /\ r ≠ .candidate /\ r ≠ .primary := by
    intro s ci h; unfold NodeState.recordCommit; dsimp only; split
    · simp
    · exact h
  have hfold : forall (xs : List Entry) (s : NodeState),
      (s.role ≠ .preVoteCandidate /\ s.role ≠ .candidate /\ s.role ≠ .primary)
      -> let r := (xs.foldl (fun s entry =>
            let s := { s with log := s.log ++ [entry] }
            if entry.content.isSignature then
              s.recordCommit self (max s.commitIndex (maxCommittableIndexUpTo s.log
                (min request.primaryCommit (request.prevLogIndex + request.entries.length))))
            else s) s).role
         r ≠ .preVoteCandidate /\ r ≠ .candidate /\ r ≠ .primary := by
    intro xs
    induction xs with
    | nil => intro s hs; exact hs
    | cons hd tl ih =>
        intro s hs; simp only [List.foldl_cons]; apply ih; split
        · exact hrec _ _ hs
        · exact hs
  unfold handleAppendEntiresFromPrimary; dsimp only
  exact hrec _ _ (hfold _ state hr)

private theorem NodeBounds.handleAERequest {caps : Caps} {self source : NodeID}
    {state : NodeState} {req : AppendEntriesRequest}
    (b : NodeBounds state)
    (notPrim : Not (req.term < state.currentTerm) -> state.role ≠ .primary)
    (reqNonempty
      : forall e,
          e ∈ req.entries
          -> forall nodes,
              e.content.metadata.configuration = some nodes -> nodes.Nonempty)
    : Keeps NodeBounds (handleAppendEntriesRequest caps self source state req) := by
  unfold handleAppendEntriesRequest; dsimp only
  let st0 :=
    if req.term = state.currentTerm
        /\ (state.role = .candidate \/ state.role = .preVoteCandidate) then
      becomeAwareOfNewTerm state req.term
    else state
  have st0B : NodeBounds st0 := by
    dsimp only [st0]; split
    · exact ⟨(fun h => by simp [becomeAwareOfNewTerm] at h), b.2⟩
    · exact b
  have st0NotPrim : Not (req.term < st0.currentTerm) -> st0.role ≠ .primary := by
    intro hge hprim
    dsimp only [st0] at hge hprim
    split at hprim
    · simp [becomeAwareOfNewTerm] at hprim
    · rename_i hnc
      simp only [hnc, ite_false] at hge
      exact notPrim hge hprim
  refine Direct.Keeps.ite'
    (fun _ => Direct.Keeps.ite'
      (fun _ => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' st0B)
      (fun _ => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' st0B))
    fun hmatch => ?_
  have hnotPrim := st0NotPrim (fun h => hmatch (Or.inl h))
  refine Direct.Keeps.ite'
    (fun _ => Direct.Keeps.pure' ⟨(fun h => absurd h hnotPrim), st0B.2⟩)
    fun _ => Direct.Keeps.seq' fun _ => Direct.Keeps.pure' ?_
  refine ⟨(fun h => ?_), configs_nonempty_of_entries fun e he nodes hcfg => ?_⟩
  · exfalso
    have hrec : forall (s : NodeState) ci, s.role ≠ .primary -> (s.recordCommit self ci).role ≠ .primary := by
      intro s ci hr; unfold NodeState.recordCommit; dsimp only; split <;> simp [hr]
    have hfold : forall (xs : List Entry) (s : NodeState), s.role ≠ .primary ->
        (xs.foldl (fun s entry =>
          let s := { s with log := s.log ++ [entry] }
          if entry.content.isSignature then
            s.recordCommit self (max s.commitIndex (maxCommittableIndexUpTo s.log
              (min req.primaryCommit (req.prevLogIndex + req.entries.length))))
          else s) s).role ≠ .primary := by
      intro xs; induction xs with
      | nil => intro s hs; exact hs
      | cons hd tl ih =>
          intro s hs; simp only [List.foldl_cons]; apply ih; split; exact hrec _ _ hs; exact hs
    unfold handleAppendEntiresFromPrimary at h; dsimp only at h
    exact hrec _ _
      (hfold _ _
        (by
          cases firstTermConflictIndex { st0 with primaryKnown := true } req <;> exact hnotPrim))
      h
  · rcases fromLeader_log_mem self _ req e he with hold | hnew
    · have hold' : e ∈ st0.log := by
        generalize firstTermConflictIndex { st0 with primaryKnown := true } req = ci at hold
        cases ci with
        | none => exact hold
        | some idx => exact List.mem_of_mem_take hold
      exact entries_nonempty_of_configs st0B.2 e hold' nodes hcfg
    · exact reqNonempty e hnew nodes hcfg

private theorem NodeBounds.handleAEResponse {caps : Caps} {self source : NodeID}
    {state : NodeState} {resp : AppendEntriesResponse}
    (b : NodeBounds state)
    (hmatchLe
      : state.role = .primary
        -> resp.success = true
        -> resp.term = state.currentTerm
        -> resp.lastLogIndex <= state.log.length)
    : Keeps NodeBounds (handleAppendEntriesResponse caps self state source resp) := by
  unfold handleAppendEntriesResponse
  refine Direct.Keeps.ite' (fun _ => Direct.Keeps.pure' b) fun hprimB => ?_
  have hprim : state.role = .primary := by simpa using hprimB
  refine Direct.Keeps.ite' (fun hsucc => ?_) fun _ => ?_
  · refine Direct.Keeps.ite' (fun hterm => ?_) (fun _ => Direct.Keeps.pure' b)
    have hle := hmatchLe hprim hsucc hterm
    have bUpd : NodeBounds
        { state with
            matchIndex := CCF.Function.update state.matchIndex source
              (max (state.matchIndex source) resp.lastLogIndex) } := by
      refine ⟨fun hp2 => ⟨(b.1 hp2).1, fun q => ?_⟩, b.2⟩
      by_cases hq : q = source
      · rw [hq]; simp only [CCF.Function.update, ite_true]
        exact Nat.max_le.mpr ⟨(b.1 hp2).2 source, hle⟩
      · simp [CCF.Function.update, hq, (b.1 hp2).2 q]
    exact NodeBounds.advanceCommit bUpd
  · refine Direct.Keeps.pure' ⟨fun hp2 => ⟨fun q => ?_, (b.1 hp2).2⟩, b.2⟩
    by_cases hq : q = source
    · rw [hq]; simp only [CCF.Function.update, ite_true]
      exact Nat.max_le.mpr ⟨Nat.le_trans (Nat.min_le_right _ _) ((b.1 hp2).1 source), (b.1 hp2).2 source⟩
    · simp [CCF.Function.update, hq, (b.1 hp2).1 q]

private theorem nodeBounds_of_exec [Config.InitialConfiguration] {nodes : List NodeID}
    {history : Safety.History} (exec : Safety.Exec nodes history)
    : forall state node local_,
        state ∈ history -> (node, local_) ∈ state.nodes -> NodeBounds local_ := by
  have good := Safety.good_of_exec exec
  induction exec with
  | initial h =>
      intro state node local_ hmem hnode
      simp only [List.mem_singleton] at hmem; subst hmem
      have hinit := h.2.2.2.2 (node, local_) hnode
      simp only [Model.protocol, Model.initialNodeState] at hinit; subst hinit
      refine ⟨fun _ => ⟨fun _ => Nat.zero_le _, fun _ => Nat.zero_le _⟩, fun c hc => ?_⟩
      split at hc
      · simp only [configurationHistory, List.zipIdx_cons, List.zipIdx_nil, List.filterMap_cons,
          List.filterMap_nil, EntryContent.metadata, Option.map_some, List.mem_singleton] at hc
        rw [hc]; exact h.1
      · simp [configurationHistory] at hc
  | @step before after rest action prior stepped ih =>
      have invB : Safety.Inv (before :: rest) :=
        good _ (List.suffix_cons _ _) (List.cons_ne_nil _ _)
      have ihPrev : forall state node local_,
          state ∈ before :: rest -> (node, local_) ∈ state.nodes -> NodeBounds local_ :=
        ih (fun h hs hn => good h (hs.trans (List.suffix_cons _ _)) hn)
      obtain ⟨tr⟩ := Safety.LocalTransition.ofStep stepped
      intro state node local_ hmem hnode
      rcases List.mem_cons.mp hmem with rfl | hold
      · rw [tr.nodesEq] at hnode
        rcases mem_replaceNode hnode with ⟨rfl, rfl⟩ | ⟨_, old⟩
        · have preB : NodeBounds tr.pre :=
            ihPrev before tr.actor tr.pre List.mem_cons_self (mem_of_nodeState tr.found)
          have ran := tr.ran
          rcases tr.source with ⟨input, hev, _⟩ | ⟨env, hqueued, htarget, hev, _⟩
          · rw [hev] at ran
            cases input with
            | append entries =>
                simp only [Model.Node.step, Model.Node.act, appendBatch] at ran
                exact keeps_guardBind
                  (fun _ => Direct.Keeps.bind' (NodeBounds.foldlM_append entries tr.pre preB)
                    fun st bst => NodeBounds.advanceCommit bst)
                  {} tr.post tr.outputs ran
            | sendEntries dest endIdx =>
                exact NodeBounds.sendEntries preB {} tr.post tr.outputs ran
            | timeout kind =>
                cases kind with
                | election =>
                    exact keeps_guardBind (fun _ => NodeBounds.becomePreVoteCandidate preB)
                      {} tr.post tr.outputs ran
                | checkQuorum =>
                    unfold Model.Node.step Model.Node.act Model.Node.checkQuorum at ran
                    exact keeps_guardBind
                      (fun _ => Direct.Keeps.pure' ⟨(fun h => by cases h), preB.2⟩)
                      {} tr.post tr.outputs ran
            | nominateSuccessor =>
                unfold Model.Node.step Model.Node.act Model.Node.nominateSuccessor at ran
                refine keeps_guardBind (fun _ => ?_) {} tr.post tr.outputs ran
                split
                · exact Direct.Keeps.seq' fun _ => Direct.Keeps.pure' preB
                · exact Direct.Keeps.pure' preB
            | initAsBackup entries =>
                have avail := tr.available entries hev
                simp only [Model.committedPrefixOf, List.any_eq_true, Bool.and_eq_true,
                  decide_eq_true_eq, beq_iff_eq] at avail
                obtain ⟨⟨other, otherSt⟩, otherMem, _, htake⟩ := avail
                have otherB := ihPrev before other otherSt List.mem_cons_self otherMem
                unfold Model.Node.step Model.Node.act Model.Node.initAsBackup at ran
                have hInit : NodeBounds
                    (becomeAwareOfNewTerm
                      { tr.pre with log := entries, commitIndex := entries.length }
                      (termAt entries entries.length)) := by
                  refine ⟨(fun h => by cases h), fun c hc => ?_⟩
                  change c ∈ configurationHistory entries at hc
                  rw [← htake] at hc
                  exact otherB.2 c (Deadlock.Configs.history_of_prefix (List.take_prefix _ _) hc)
                exact keeps_guardBind (fun _ => Direct.Keeps.pure' hInit) {} tr.post
                  tr.outputs ran
          · rw [hev] at ran
            have mok := invB.messages env hqueued
            have preObs : NodeBounds (observeTerm tr.pre env.payload) := NodeBounds.observeTerm preB
            cases hp : env.payload with
            | appendEntriesRequest req =>
                unfold Safety.MessageOK at mok
                rw [hp] at ran mok preObs
                simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                  ite_false] at ran
                obtain ⟨earlier, hsuf, sender, ⟨hnow, _, _, hled⟩, hae⟩ := mok
                obtain ⟨sState, hsMem, hsNode⟩ := hnow.seen.mono hsuf
                have senderB := ihPrev sState env.source sender hsMem hsNode
                refine NodeBounds.handleAERequest preObs ?_ ?_ {} tr.post tr.outputs ran
                · intro hge hprim
                  have hprePrim : tr.pre.role = .primary /\ tr.pre.currentTerm = req.term := by
                    simp only [observeTerm, updateTerm, becomeAwareOfNewTerm, Message.term] at hge hprim
                    by_cases hlt : tr.pre.currentTerm < req.term
                    · simp [hlt] at hprim
                    · simp [hlt] at hge hprim; exact ⟨hprim, by omega⟩
                  have hledActor :=
                    invB.leader_led tr.actor tr.pre (mem_of_nodeState tr.found) hprePrim.1
                  have heqNode :=
                    invB.election_safety env.source tr.actor req.term
                      (hled.mono hsuf) (hprePrim.2 ▸ hledActor)
                  exact hae.1 (htarget.trans heqNode.symm)
                · intro e he nodes hcfg
                  exact entries_nonempty_of_configs senderB.2 e
                    (List.mem_of_mem_drop (hae.2.2.2.2.1.subset he)) nodes hcfg
            | appendEntriesResponse resp =>
                unfold Safety.MessageOK at mok
                simp only [hp] at ran mok preObs
                simp only [Model.Node.step, Model.Node.receive, true_and] at ran
                split at ran
                · exact Direct.Keeps.pure' preB {} tr.post tr.outputs ran
                · refine NodeBounds.handleAEResponse preObs ?_ {} tr.post tr.outputs ran
                  intro hprim hsucc hterm
                  obtain ⟨_, log, _, _, hcanon, hle, _⟩ := mok hsucc
                  have hprePrim : tr.pre.role = .primary /\ tr.pre.currentTerm = resp.term := by
                    simp only [observeTerm, updateTerm, becomeAwareOfNewTerm] at hprim hterm
                    split at hprim
                    · split at hprim
                      · simp at hprim
                      · rename_i hnotlt
                        simp only [hprim, ite_true, hnotlt, ite_false] at hterm
                        exact ⟨hprim, hterm.symm⟩
                    · rename_i hnp; exact absurd hprim hnp
                  have hobsEq : observeTerm tr.pre (.appendEntriesResponse resp) = tr.pre := by
                    unfold observeTerm updateTerm; simp [hprePrim.1, hprePrim.2]
                  have hcanonLe : log <+: tr.pre.log :=
                    (invB.canon_mono tr.actor tr.pre (mem_of_nodeState tr.found)
                      (by rw [hprePrim.1]; simp)
                      (invB.leader_led tr.actor tr.pre (mem_of_nodeState tr.found) hprePrim.1)).1
                      log (hprePrim.2 ▸ hcanon)
                  rw [hobsEq]; exact Nat.le_trans hle hcanonLe.length_le
            | requestVoteRequest req =>
                rw [hp] at ran preObs
                simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                  ite_false, handleRequestVoteRequest] at ran
                exact Direct.Keeps.seq'
                  (fun _ => Direct.Keeps.pure' (by split <;> exact preObs)) {} tr.post
                  tr.outputs ran
            | requestVoteResponse resp =>
                rw [hp] at ran preObs
                simp only [Model.Node.step, Model.Node.receive, true_and] at ran
                split at ran
                · exact Direct.Keeps.pure' preB {} tr.post tr.outputs ran
                · unfold handleRequestVoteResponse at ran
                  exact Direct.Keeps.ite'
                    (fun _ => NodeBounds.electIfQuorum (state :=
                      { observeTerm tr.pre (.requestVoteResponse resp) with
                          votesGranted := insert env.source
                            (observeTerm tr.pre (.requestVoteResponse resp)).votesGranted }) preObs)
                    (fun _ => Direct.Keeps.pure' preObs)
                    {} tr.post tr.outputs ran
            | requestPreVoteRequest req =>
                rw [hp] at ran preObs
                simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                  ite_false, handleRequestPreVoteRequest] at ran
                exact Direct.Keeps.seq' (fun _ => Direct.Keeps.pure' preObs) {} tr.post tr.outputs ran
            | requestPreVoteResponse resp =>
                rw [hp] at ran preObs
                simp only [Model.Node.step, Model.Node.receive, true_and] at ran
                split at ran
                · exact Direct.Keeps.pure' preB {} tr.post tr.outputs ran
                · unfold handleRequestPreVoteResponse at ran
                  exact Direct.Keeps.ite'
                    (fun _ =>
                      let st1 : NodeState :=
                        { observeTerm tr.pre (.requestPreVoteResponse resp) with
                            preVotesGranted := insert env.source
                              (observeTerm tr.pre (.requestPreVoteResponse resp)).preVotesGranted }
                      Direct.Keeps.ite'
                        (fun _ => NodeBounds.becomeCandidate (state := st1) preObs)
                        (fun _ => Direct.Keeps.pure' (value := st1) preObs))
                    (fun _ => Direct.Keeps.pure' preObs)
                    {} tr.post tr.outputs ran
            | proposeRequestVoteRequest term =>
                rw [hp] at ran preObs
                simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                  ite_false, handleProposeRequestVoteRequest] at ran
                exact Direct.Keeps.ite'
                  (fun _ => NodeBounds.becomeCandidate preObs)
                  (fun _ => Direct.Keeps.pure' preObs)
                  {} tr.post tr.outputs ran
        · exact ihPrev before node local_ List.mem_cons_self old
      · exact ihPrev state node local_ hold hnode

public theorem nodeBounds_of_reachable {config : Finset NodeID} {nodes : List NodeID}
    {state : Model.State} (reach : (Model.transitionSystem config nodes).Reachable state)
    {node : NodeID} {local_ : NodeState} (mem : (node, local_) ∈ state.nodes)
    : NodeBounds local_ := by
  let _ : Config.InitialConfiguration := ⟨config⟩
  obtain ⟨_, exec⟩ := Safety.exec_of_reachable reach
  exact nodeBounds_of_exec exec state node local_ List.mem_cons_self mem

end Consensus.Proofs.Liveness
