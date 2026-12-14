module

public import Consensus.Model
public import CCF.Execution

import all Consensus.Proofs.SafetyInvariant
import all Consensus.Proofs.Deadlock
import all PqIdentity.Proofs.Consensus.Bounds
import all PqIdentity.Proofs.Consensus.Retirement
import all PqIdentity.Proofs.Consensus.Membership
import CCF.Proofs.Execution
import CCF.Proofs.Finset
import CCF.Proofs.Function
import all Init.Control.State

/-! Election, signature, commit and backtracking steps used by the rollout. -/

namespace PqIdentity.Recovery

open Consensus Consensus.Proofs
open CCF CCF.Execution CCF.MultiNodeTransitionSystem
open Model.Node
open Consensus.Proofs.Concrete (replaceNode mem_replaceNode)
open Consensus.Proofs.Direct (CommitFrontier)

private theorem forIn_send_run {α : Type} (xs : List α)
    (msg : α -> Message) (dest : α -> NodeID) (self : NodeID)
    (outs : Outputs NodeID Message Notification)
    : (forIn xs PUnit.unit
          fun x _ => do
            (Capabilities.record self).send (msg x) (dest x)
            pure (ForInStep.yield PUnit.unit)
        : NodeEffect PUnit).run
        outs
      = some
          (
            PUnit.unit,
            {
              outs with
                outgoing :=
                  outs.outgoing
                  ++ xs.map
                      fun x =>
                        { source := self, target := dest x, payload := msg x }
            }
          ) := by
  induction xs generalizing outs with
  | nil =>
      simp only [List.forIn_nil, StateT.run, pure, StateT.pure, List.map_nil, List.append_nil]
  | cons hd tl ih =>
      have hstep : (forIn (hd :: tl) PUnit.unit fun x _ => do
            (Capabilities.record self).send (msg x) (dest x)
            pure (ForInStep.yield PUnit.unit) : NodeEffect PUnit).run outs
          = (forIn tl PUnit.unit fun x _ => do
            (Capabilities.record self).send (msg x) (dest x)
            pure (ForInStep.yield PUnit.unit) : NodeEffect PUnit).run
              { outgoing := outs.outgoing ++ [{ source := self, target := dest hd, payload := msg hd }],
                notifications := outs.notifications } := by
        simp only [List.forIn_cons, bind, StateT.bind, StateT.run, Capabilities.record]
        rfl
      rw [hstep, ih]
      simp [List.append_assoc]

private theorem broadcastToOthers_run (self : NodeID) (state : NodeState) (msg : Message)
    (outs : Outputs NodeID Message Notification)
    : (broadcastToOthers (Capabilities.record self) self state msg).run outs
      = some
          (
            (),
            {
              outs with
                outgoing :=
                  outs.outgoing
                  ++ ((state.signedActiveMembers.erase self).sort.map
                        fun d =>
                          { source := self, target := d, payload := msg })
            }
          ) := by
  unfold broadcastToOthers
  have h := forIn_send_run (state.signedActiveMembers.erase self).sort (fun _ => msg) (fun d => d) self outs
  simp only [bind, StateT.bind, StateT.run, pure, StateT.pure] at h ⊢
  rw [h]; rfl

private theorem becomeCandidate_run_no_solo {self : NodeID} {state : NodeState}
    (hnoSolo : Not (hasQuorum state.signedActiveConfigurations {self}))
    (outs : Outputs NodeID Message Notification)
    : let cand : NodeState :=
        {
          state with
            role := .candidate
            currentTerm := state.currentTerm + 1
            votedFor := some self
            primaryKnown := false
            votesGranted := {self}
            preVotesGranted := ∅
        }
      (becomeCandidate (Capabilities.record self) state self).run outs
      = some
          (
            cand,
            {
              outs with
                outgoing :=
                  outs.outgoing
                  ++ ((cand.signedActiveMembers.erase self).sort.map
                        fun d =>
                          {
                            source := self,
                            target := d,
                            payload := .requestVoteRequest (makeRequestVoteRequest cand)
                          })
            }
          ) := by
  intro cand
  unfold becomeCandidate electIfQuorum
  have hnoEl : Not (cand.role = .candidate
      /\ hasQuorum cand.signedActiveConfigurations cand.votesGranted
      /\ Not (cand.isRetiredCommitted self)) := fun ⟨_, h1, _⟩ => hnoSolo h1
  dsimp only
  rw [ite_eq_right_iff.mpr fun h => absurd h hnoEl]
  simp only [pure_bind]
  have hb := broadcastToOthers_run self cand (.requestVoteRequest (makeRequestVoteRequest cand)) outs
  simp only [bind, StateT.bind, StateT.run, pure, StateT.pure] at hb ⊢
  rw [hb]; rfl

private theorem highestCommittableIndex_eq_of_no_term_sig {state : NodeState}
    {self : NodeID}
    (hno
      : forall i,
          state.commitIndex < i
          -> i <= state.log.length
          -> isSignatureAt state.log i = true
          -> termAt state.log i ≠ state.currentTerm)
    : highestCommittableIndex state self = state.commitIndex := by
  unfold highestCommittableIndex
  dsimp only
  have hgen : forall (xs : List Nat),
      (forall i, i ∈ xs -> i <= state.log.length) ->
      xs.foldl (fun ci idx =>
        if idx > ci /\ isSignatureAt state.log idx = true /\ termAt state.log idx = state.currentTerm
            /\ hasQuorum ((activeConfigurations state.log ci).filter fun c => c.index <= idx)
                (state.activeMembers.filter fun node => node = self \/ state.matchIndex node >= idx)
        then idx else ci) state.commitIndex = state.commitIndex := by
    intro xs hxs
    induction xs with
    | nil => rfl
    | cons hd tl ih =>
        simp only [List.foldl_cons]
        have hhd : hd <= state.log.length := hxs hd List.mem_cons_self
        have hfalse : Not (hd > state.commitIndex /\ isSignatureAt state.log hd = true
            /\ termAt state.log hd = state.currentTerm
            /\ hasQuorum ((activeConfigurations state.log state.commitIndex).filter fun c => c.index <= hd)
                (state.activeMembers.filter fun node => node = self \/ state.matchIndex node >= hd)) := by
          intro ⟨hgt, hsig, hterm, _⟩
          exact hno hd hgt hhd hsig hterm
        rw [ite_eq_right_iff.mpr fun h => absurd h hfalse]
        exact ih fun i hi => hxs i (List.mem_cons_of_mem _ hi)
  exact hgen _ fun i hi => by rw [List.mem_range] at hi; omega

private theorem advanceCommit_noop_of_no_term_sig {self : NodeID} {state : NodeState}
    (hno
      : forall i,
          state.commitIndex < i
          -> i <= state.log.length
          -> isSignatureAt state.log i = true
          -> termAt state.log i ≠ state.currentTerm)
    (outs : Outputs NodeID Message Notification)
    : (Model.Node.advanceCommit (Capabilities.record self) state self).run outs
      = some (state, outs) := by
  unfold Model.Node.advanceCommit
  rw [highestCommittableIndex_eq_of_no_term_sig hno]
  simp [StateT.run, pure, StateT.pure]

private theorem becomePrimary_run_of_no_term_sig {self : NodeID} {state : NodeState}
    (hno
      : forall i,
          (primaryState state).commitIndex < i
          -> i <= (primaryState state).log.length
          -> isSignatureAt (primaryState state).log i = true
          -> termAt (primaryState state).log i ≠ (primaryState state).currentTerm)
    (outs : Outputs NodeID Message Notification)
    : exists newOut,
        (becomePrimary (Capabilities.record self) self state).run outs
        = some
            (primaryState state, { outs with outgoing := outs.outgoing ++ newOut }) := by
  unfold becomePrimary
  have hadv := advanceCommit_noop_of_no_term_sig (self := self) hno outs
  have hfor := forIn_send_run ((eligiblePeers (primaryState state) self).sort)
    (fun peer => .appendEntriesRequest (makeAppendEntriesRequest (primaryState state) peer (primaryState state).log.length))
    (fun peer => peer) self outs
  simp only [bind, StateT.bind, StateT.run, pure, StateT.pure] at hadv ⊢
  rw [hadv]
  exact ⟨
    _,
    by
      have h1 :=
        congrArg (fun o => Option.bind o fun x => some (primaryState state, x.2)) hfor
      exact h1
  ⟩

private theorem primaryState_preserves_signedActive {state : NodeState}
    (frontier : CommitFrontier state)
    : (primaryState state).signedActiveConfigurations = state.signedActiveConfigurations
      /\ (primaryState state).signedActiveMembers = state.signedActiveMembers
      /\ lastCommittableIndex (primaryState state) = lastCommittableIndex state
      /\ lastCommittableTerm (primaryState state) = lastCommittableTerm state
      /\ (primaryState state).committedLog = state.committedLog
      /\ (primaryState state).commitIndex = state.commitIndex
      /\ (primaryState state).retiredCommittedIndex = state.retiredCommittedIndex := by
  have hlci := lastCommittableIndex_eq frontier
  have hciLe : state.commitIndex <= maxCommittableIndex state.log := commitIndex_le_maxCommittable frontier
  have hmaxEq : maxCommittableIndex (primaryState state).log = maxCommittableIndex state.log := by
    unfold primaryState; dsimp only
    split
    · rename_i hpos
      have hmPos : 0 < maxCommittableIndex state.log := by omega
      rw [hlci]
      refine Nat.le_antisymm (maxCommittableIndex_prefix (List.take_prefix _ _)) ?_
      exact Ledger.signatureIndex_le_maxCommittableIndex
        (Ledger.isSignatureAt_take_of_le (Nat.le_refl _) (Ledger.maxCommittableIndexPositiveIsSignature hmPos))
    · rfl
  have hcommEq : (primaryState state).committedLog = state.committedLog := by
    unfold primaryState NodeState.committedLog; dsimp only
    split
    · rw [hlci, List.take_take, Nat.min_eq_left hciLe]
    · rfl
  have hlciEq : lastCommittableIndex (primaryState state) = lastCommittableIndex state := by
    unfold lastCommittableIndex
    have hciP : (primaryState state).commitIndex = state.commitIndex := rfl
    rw [hciP, hmaxEq]
  have hlctEq : lastCommittableTerm (primaryState state) = lastCommittableTerm state := by
    unfold lastCommittableTerm
    rw [hlciEq, hlci]
    unfold primaryState; dsimp only
    split
    · rw [hlci]
      let _ : Config.InitialConfiguration := ⟨∅⟩
      exact Safety.termAt_take (Nat.le_refl _)
    · rfl
  have htakeEq : (primaryState state).log.take (maxCommittableIndex (primaryState state).log)
      = state.log.take (maxCommittableIndex state.log) := by
    rw [hmaxEq]; unfold primaryState; dsimp only
    split
    · rw [hlci, List.take_take, Nat.min_eq_left (Nat.le_refl _)]
    · rfl
  have hcfgEq : (primaryState state).signedActiveConfigurations = state.signedActiveConfigurations := by
    unfold NodeState.signedActiveConfigurations NodeState.activeConfigurations
    have hciP : (primaryState state).commitIndex = state.commitIndex := rfl
    rw [hciP, hmaxEq]
    have h1 := activeConfigurations_filter_eq_take (primaryState state).log hciLe
    have h2 := activeConfigurations_filter_eq_take state.log hciLe
    rw [hmaxEq] at htakeEq
    rw [h1, h2, htakeEq]
  refine ⟨hcfgEq, ?_, hlciEq, hlctEq, hcommEq, rfl, rfl⟩
  unfold NodeState.signedActiveMembers
  rw [hcfgEq]

private theorem primaryState_not_retired_of_none {self : NodeID} {state : NodeState}
    (hnone : state.retiredCommittedIndex = none)
    : Not ((primaryState state).isRetiredCommitted self) := by
  intro hret
  have hsome := Deadlock.Local.latch_of_retired hret
  have hnone' : (primaryState state).retiredCommittedIndex = none := hnone
  simp [hnone'] at hsome

private theorem retiredCommittedIndex_none_of_not_retired {config : Finset NodeID}
    {nodes : List NodeID} {state : Model.State}
    (reach : (Model.transitionSystem config nodes).Reachable state)
    {p : NodeID} {stP : NodeState} (hpMem : (p, stP) ∈ state.nodes)
    (hnot : Not (stP.isRetiredCommitted p))
    : stP.retiredCommittedIndex = none := by
  let _ : Config.InitialConfiguration := ⟨config⟩
  obtain ⟨history, exec⟩ := Safety.exec_of_reachable reach
  have hloc := Direct.NodeInvariant.reachable Deadlock.Local.loc_invariant reach p stP hpMem
  have hlogOk := logOK_of_exec exec (List.suffix_refl _) hpMem
  have hretOk := (retireStateOK_of_exec exec).1 state p stP List.mem_cons_self hpMem
  cases hopt : stP.retiredCommittedIndex with
  | none => rfl
  | some idx =>
      exfalso
      have hconf : p ∈ retiredCommittedNodes stP.committedLog := hloc.1 (by simp [hopt])
      have hconfLog : p ∈ retiredCommittedNodes stP.log :=
        retiredCommittedNodes_mono (List.take_prefix _ _) hconf
      obtain ⟨entry, heMem, hpE⟩ := Deadlock.mem_retiredCommittedNodes.mp hconfLog
      obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem heMem
      obtain ⟨r, _, _, _, hremR⟩ := hretOk i hi p hpE
      have hidxSome := retirementIndex_some_of_removed (Deadlock.Logs.removedNodes_prefix hlogOk (List.take_prefix _ _) hremR)
      apply hnot
      unfold NodeState.isRetiredCommitted NodeState.retirement
      cases hri : retirementIndexInLog p stP.log with
      | none => simp [hri] at hidxSome
      | some _ => simp [hopt]

private theorem primaryState_retComp {state : NodeState} (frontier : CommitFrontier state)
    : (primaryState state).retirementCompletedNodes = state.retirementCompletedNodes := by
  have hcomm := (primaryState_preserves_signedActive frontier).2.2.2.2.1
  unfold NodeState.retirementCompletedNodes
  rw [hcomm]

private theorem primaryState_makeRV_eq {state : NodeState}
    (frontier : CommitFrontier state)
    : (makeRequestVoteRequest (primaryState state)).lastCommittableIndex
        = (makeRequestVoteRequest state).lastCommittableIndex
      /\ (makeRequestVoteRequest (primaryState state)).lastCommittableTerm
          = (makeRequestVoteRequest state).lastCommittableTerm := by
  have hp := primaryState_preserves_signedActive frontier
  exact ⟨hp.2.2.1, hp.2.2.2.1⟩

private theorem no_term_sig_of_gt_all {state : NodeState} {t : Nat}
    (hgt : forall e, e ∈ state.log -> e.term < t)
    : forall i,
        state.commitIndex < i
        -> i <= state.log.length
        -> isSignatureAt state.log i = true
        -> termAt state.log i ≠ t := by
  intro i hgtCi hlen _
  have hne : i ≠ 0 := by omega
  unfold termAt entryAt?
  simp only [hne, ite_false]
  rw [List.getElem?_eq_getElem (by omega)]
  simp only [Option.map_some, Option.getD_some]
  have hlt := hgt state.log[i - 1] (List.getElem_mem (by omega))
  omega

private theorem terms_lt_succ_of_reachable {config : Finset NodeID} {nodes : List NodeID}
    {state : Model.State} (reach : (Model.transitionSystem config nodes).Reachable state)
    {p : NodeID} {stP : NodeState} (hpMem : (p, stP) ∈ state.nodes)
    : forall e, e ∈ stP.log -> e.term < stP.currentTerm + 1 := by
  let _ : Config.InitialConfiguration := ⟨config⟩
  obtain ⟨history, exec⟩ := Safety.exec_of_reachable reach
  have inv := Safety.good_of_exec exec _ (List.suffix_refl _) (List.cons_ne_nil _ _)
  intro e he
  have := inv.terms p stP hpMem e he
  omega

private theorem hasQuorum_mono {cfgs : List Configuration} {s1 s2 : Finset NodeID}
    (hsub : s1 ⊆ s2) (hq : hasQuorum cfgs s1)
    : hasQuorum cfgs s2 := by
  refine ⟨hq.1, List.all_eq_true.mpr fun c hc => ?_⟩
  have h1 := List.all_eq_true.mp hq.2 c hc
  simp only [decide_eq_true_eq, hasConfigurationMajority] at h1 ⊢
  have hcard : (s1 ∩ c.nodes).card <= (s2 ∩ c.nodes).card := by
    apply Finset.card_le_card
    intro x hx
    have ⟨h1x, h2x⟩ := Finset.mem_inter.mp hx
    exact Finset.mem_inter.mpr ⟨hsub h1x, h2x⟩
  omega

private theorem mem_removeOne_of_beq_false {α : Type} [BEq α] {a b : α} {xs : List α}
    (hne : (a == b) = false) (hmem : a ∈ xs)
    : a ∈ removeOne b xs := by
  induction xs with
  | nil => cases hmem
  | cons hd tl ih =>
      simp only [removeOne]
      by_cases h : (hd == b) = true
      · simp only [h, ite_true]
        rcases List.mem_cons.mp hmem with rfl | htl
        · rw [hne] at h; cases h
        · exact htl
      · simp only [ite_eq_right_iff.mpr fun h1 => absurd h1 h]
        rcases List.mem_cons.mp hmem with rfl | htl
        · exact List.mem_cons_self
        · exact List.mem_cons_of_mem _ (ih htl)

private def maxTermOfNodes (ns : List (NodeID × NodeState)) : Nat :=
  ns.foldl (fun acc p => max acc p.2.currentTerm) 0

private theorem currentTerm_le_maxTermOfNodes {ns : List (NodeID × NodeState)}
    {u : NodeID} {st : NodeState} (hmem : (u, st) ∈ ns)
    : st.currentTerm <= maxTermOfNodes ns := by
  have hgen : forall (xs : List (NodeID × NodeState)) (init : Nat),
      (u, st) ∈ xs -> st.currentTerm <= xs.foldl (fun acc p => max acc p.2.currentTerm) init := by
    intro xs; induction xs with
    | nil => intro _ h; cases h
    | cons hd tl ih =>
        intro init h
        simp only [List.foldl_cons]
        rcases List.mem_cons.mp h with rfl | htl
        · have hge : forall (ys : List (NodeID × NodeState)) (a : Nat),
              a <= ys.foldl (fun acc p => max acc p.2.currentTerm) a := by
            intro ys; induction ys with
            | nil => intro a; exact Nat.le_refl _
            | cons _ _ ihy =>
                intro a; simp only [List.foldl_cons]; exact Nat.le_trans (Nat.le_max_left _ _) (ihy _)
          exact Nat.le_trans (Nat.le_max_right _ _) (hge tl _)
        · exact ih _ htl
  exact hgen ns 0 hmem

private theorem exec_of_run [Config.InitialConfiguration] {nodes : List NodeID}
    {state mid : Model.State} {actions : List Model.Action}
    (run
      : Run (Model.transitionSystem Config.INITIAL_CONFIGURATION nodes) state actions mid)
    {rest : Safety.History}
    (exec : Safety.Exec nodes (state :: rest))
    : exists restM, state :: rest <:+ mid :: restM /\ Safety.Exec nodes (mid :: restM) :=
  match run with
  | .nil _ => ⟨rest, List.suffix_refl _, exec⟩
  | .cons step restRun =>
      let ⟨restM, hsuf, hex⟩ := exec_of_run restRun (Safety.Exec.step exec step)
      ⟨restM, (List.suffix_cons _ _).trans hsuf, hex⟩

private theorem committedLog_prefix_of_fresh_leader {config : Finset NodeID}
    {nodes : List NodeID} {state mid : Model.State} {actions : List Model.Action}
    (reach : (Model.transitionSystem config nodes).Reachable state)
    (run : Run (Model.transitionSystem config nodes) state actions mid) {p : NodeID}
    {stP' : NodeState} (hpM : (p, stP') ∈ mid.nodes) (hroleM : stP'.role = .primary)
    (htGt : maxTermOfNodes state.nodes < stP'.currentTerm) {q : NodeID}
    {stQ0 stQ : NodeState} (hq0 : (q, stQ0) ∈ state.nodes)
    (hcommEq : stQ.committedLog = stQ0.committedLog)
    : stQ.committedLog <+: stP'.log := by
  let _ : Config.InitialConfiguration := ⟨config⟩
  obtain ⟨rest, exec0⟩ := Safety.exec_of_reachable reach
  obtain ⟨restM, hsuf, execM⟩ := exec_of_run run exec0
  have goodM := Safety.good_of_exec execM
  have inv0 := goodM _ hsuf (List.cons_ne_nil _ _)
  have invM := goodM _ (List.suffix_refl _) (List.cons_ne_nil _ _)
  rw [hcommEq]
  obtain ⟨_, hback⟩ := (inv0.commit_backed q stQ0 hq0).1
  rcases hback with h0 | ⟨tQ, other, hcommQ, _, hwithin⟩
  · simp [NodeState.committedLog, h0]
  · obtain ⟨c1, r1, l1, ls1, _, _, hsuf1, hstep1, _, _⟩ := hcommQ.shape
    have htQLe : tQ <= maxTermOfNodes state.nodes := by
      have hlKey : l1 ∈ state.nodes.map Prod.fst := by
        rw [Deadlock.Witness.exec_keys exec0 List.mem_cons_self,
            ← Deadlock.Witness.exec_keys exec0 (mem_of_suffix hsuf1 List.mem_cons_self)]
        exact List.mem_map.mpr ⟨(l1, ls1), hstep1.1.1, rfl⟩
      obtain ⟨stL, hlMem⟩ := mem_nodes_of_mem_keys hlKey
      have hmono := inv0.term_mono l1 stL ls1 hlMem ⟨c1, mem_of_suffix hsuf1 List.mem_cons_self, hstep1.1.1⟩
      have hleMax := currentTerm_le_maxTermOfNodes hlMem
      have hterm1 : ls1.currentTerm = tQ := hstep1.1.2.1
      omega
    have hcommM : Safety.Committed (mid :: restM) tQ other := hcommQ.mono hsuf
    have hcanP : Safety.Canon (mid :: restM) stP'.currentTerm stP'.log :=
      ⟨mid :: restM, List.suffix_refl _, p, stP',
        ⟨hpM, rfl, by rw [hroleM]; simp, invM.leader_led p stP' hpM hroleM⟩, rfl⟩
    have hmonos := goodM.everywhere Safety.Inv.canon_mono
    exact hwithin.trans (Safety.committed_in_canon invM.completeness hmonos hcommM hcanP (by omega))

private theorem configurationHistory_append_no_cfg (log extra : List Entry)
    (hno : forall e, e ∈ extra -> e.content.metadata.configuration = none)
    : configurationHistory (log ++ extra) = configurationHistory log := by
  have hgen : forall (xs ys : List Entry) (k : Nat),
      (forall e, e ∈ ys -> e.content.metadata.configuration = none) ->
      ((xs ++ ys).zipIdx k).filterMap (fun (e, idx) =>
        e.content.metadata.configuration.map fun ns => ({ index := idx, nodes := ns } : Configuration))
      = (xs.zipIdx k).filterMap (fun (e, idx) =>
        e.content.metadata.configuration.map fun ns => ({ index := idx, nodes := ns } : Configuration)) := by
    intro xs ys k hno'
    rw [List.zipIdx_append, List.filterMap_append]
    suffices hnil : (ys.zipIdx (k + xs.length)).filterMap (fun (e, idx) =>
        e.content.metadata.configuration.map fun ns => ({ index := idx, nodes := ns } : Configuration)) = [] by
      rw [hnil, List.append_nil]
    have hloop : forall (zs : List Entry) (m : Nat),
        (forall e, e ∈ zs -> e.content.metadata.configuration = none) ->
        (zs.zipIdx m).filterMap (fun (e, idx) =>
          e.content.metadata.configuration.map fun ns => ({ index := idx, nodes := ns } : Configuration)) = [] := by
      intro zs; induction zs with
      | nil => intro _ _; rfl
      | cons hd tl ih =>
          intro m hzs
          simp only [List.zipIdx_cons, List.filterMap_cons, hzs hd List.mem_cons_self, Option.map_none]
          exact ih (m + 1) fun e he => hzs e (List.mem_cons_of_mem _ he)
    exact hloop ys (k + xs.length) hno'
  unfold configurationHistory
  exact hgen log extra 1 hno

private theorem appendEntry_tx_run (self : NodeID) (state : NodeState) (reqId : ReqID)
    (outs : Outputs NodeID Message Notification)
    : (Model.Node.appendEntry (Capabilities.record self) self state
        (.transaction reqId {})).run
        outs
      = some
          (
            {
              state with
                log :=
                  state.log
                  ++ [{ term := state.currentTerm, content := .transaction reqId {} }]
            },
            outs
          ) := by
  unfold Model.Node.appendEntry
  have hneR : Not (({} : TransactionMetadata).retirementConfirmations.Nonempty) :=
    fun ⟨x, hx⟩ => Finset.notMem_empty x hx
  simp only [EntryContent.isSignature, EntryContent.metadata, Bool.false_eq_true, ite_false,
    hneR, pure_bind]
  rfl

private theorem appendEntry_sig_run (self : NodeID) (state : NodeState)
    (hne : state.log ≠ []) (outs : Outputs NodeID Message Notification)
    : (Model.Node.appendEntry (Capabilities.record self) self state .signature).run outs
      = some
          (
            {
              state with
                log := state.log ++ [{ term := state.currentTerm, content := .signature }]
            },
            outs
          ) := by
  unfold Model.Node.appendEntry
  have h1 : Not (state.log = []) := hne
  have hneR : Not (({} : TransactionMetadata).retirementConfirmations.Nonempty) :=
    fun ⟨x, hx⟩ => Finset.notMem_empty x hx
  simp only [EntryContent.isSignature, EntryContent.metadata, ite_true, hneR, ite_false]
  unfold guard
  rw [ite_eq_left_iff.mpr fun h => absurd h1 h]
  simp only [pure_bind]
  rfl

private theorem active_configs_shrink {a b : NodeState}
    (same : configurationHistory b.log = configurationHistory a.log)
    (grows : a.commitIndex ≤ b.commitIndex)
    : b.activeConfigurations.Sublist a.activeConfigurations := by
  unfold Consensus.Model.Node.NodeState.activeConfigurations activeConfigurations
  rw [same]
  have le : ((configurationHistory a.log).filter fun c => decide (c.index ≤ a.commitIndex)).length ≤
      ((configurationHistory a.log).filter fun c => decide (c.index ≤ b.commitIndex)).length := by
    induction configurationHistory a.log with
    | nil => exact Nat.le_refl _
    | cons head rest ih =>
        simp only [List.filter_cons]
        split <;> split <;> simp_all only [List.length_cons, decide_eq_true_eq] <;> omega
  have drop (xs : List Configuration) {i j : Nat} (le : i ≤ j) :
      (xs.drop j).Sublist (xs.drop i) := by
    have eq : xs.drop j = (xs.drop i).drop (j - i) := by rw [List.drop_drop, Nat.add_sub_cancel' le]
    rw [eq]
    exact List.drop_sublist ..
  exact drop _ (Nat.sub_le_sub_right le 1)

private theorem highestCommittableIndex_eq_len_of_all_rep {state : NodeState}
    {self : NodeID} (hgt : state.commitIndex < state.log.length)
    (hsig : isSignatureAt state.log state.log.length = true)
    (hterm : termAt state.log state.log.length = state.currentTerm)
    (hcfgNe : configurationHistory state.log ≠ [])
    (hcfgNonempty : forall c, c ∈ state.activeConfigurations -> c.nodes.Nonempty)
    (hrep
      : forall q,
          q ∈ state.activeMembers -> q = self \/ state.matchIndex q >= state.log.length)
    : highestCommittableIndex state self = state.log.length := by
  unfold highestCommittableIndex
  dsimp only
  have hrange : List.range (state.log.length + 1) = List.range state.log.length ++ [state.log.length] :=
    List.range_succ
  rw [hrange, List.foldl_append, List.foldl_cons, List.foldl_nil]
  let ciMid := (List.range state.log.length).foldl
    (fun ci idx =>
      if idx > ci /\ isSignatureAt state.log idx = true /\ termAt state.log idx = state.currentTerm
          /\ hasQuorum ((activeConfigurations state.log ci).filter fun c => c.index <= idx)
              (state.activeMembers.filter fun node => node = self \/ state.matchIndex node >= idx)
      then idx else ci) state.commitIndex
  have hciMidBounds : state.commitIndex <= ciMid /\ ciMid < state.log.length := by
    have hgen : forall (xs : List Nat) (init : Nat),
        state.commitIndex <= init -> init < state.log.length ->
        (forall x, x ∈ xs -> x < state.log.length) ->
        let res := xs.foldl (fun ci idx =>
          if idx > ci /\ isSignatureAt state.log idx = true /\ termAt state.log idx = state.currentTerm
              /\ hasQuorum ((activeConfigurations state.log ci).filter fun c => c.index <= idx)
                  (state.activeMembers.filter fun node => node = self \/ state.matchIndex node >= idx)
          then idx else ci) init
        state.commitIndex <= res /\ res < state.log.length := by
      intro xs; induction xs with
      | nil => intro init h1 h2 _; exact ⟨h1, h2⟩
      | cons hd tl ih =>
          intro init h1 h2 hxs
          simp only [List.foldl_cons]
          split
          · rename_i hc
            exact ih hd (by omega) (hxs hd List.mem_cons_self) fun x hx => hxs x (List.mem_cons_of_mem _ hx)
          · exact ih init h1 h2 fun x hx => hxs x (List.mem_cons_of_mem _ hx)
    exact hgen (List.range state.log.length) state.commitIndex (Nat.le_refl _) hgt
      fun x hx => List.mem_range.mp hx
  have hrepEq : (state.activeMembers.filter fun node => node = self \/ state.matchIndex node >= state.log.length)
      = state.activeMembers := by
    apply Finset.ext; intro x
    simp only [Finset.mem_filter, and_iff_left_iff_imp]
    exact hrep x
  have hactMidNe : activeConfigurations state.log ciMid ≠ [] := by
    unfold activeConfigurations; dsimp only
    intro hemp
    have hle := List.drop_eq_nil_iff.mp hemp
    have hfiltLe : ((configurationHistory state.log).filter fun c => decide (c.index <= ciMid)).length
        <= (configurationHistory state.log).length := List.length_filter_le _ _
    have hpos : 0 < (configurationHistory state.log).length := List.length_pos_iff.mpr hcfgNe
    omega
  have hfiltEq : ((activeConfigurations state.log ciMid).filter fun c => decide (c.index <= state.log.length))
      = activeConfigurations state.log ciMid := by
    refine List.filter_eq_self.mpr fun c hc => ?_
    have hcH := (Safety.activeConfigurations_sublist _ _).mem hc
    exact decide_eq_true (Deadlock.Configs.index_bounds hcH).2
  have sub : List.Sublist (activeConfigurations state.log ciMid) state.activeConfigurations :=
    active_configs_shrink (a := state) (b := { state with commitIndex := ciMid }) rfl hciMidBounds.1
  have hq : hasQuorum ((activeConfigurations state.log ciMid).filter fun c => c.index <= state.log.length)
      (state.activeMembers.filter fun node => node = self \/ state.matchIndex node >= state.log.length) := by
    rw [hrepEq, hfiltEq]
    refine ⟨hactMidNe, List.all_eq_true.mpr fun c hc => ?_⟩
    simp only [decide_eq_true_eq, hasConfigurationMajority]
    have hne := hcfgNonempty c (sub.mem hc)
    have hinter : state.activeMembers ∩ c.nodes = c.nodes := by
      apply Finset.ext; intro x
      simp only [Finset.mem_inter, and_iff_right_iff_imp]
      exact fun hx => mem_configurationMembers_iff.mpr ⟨c, sub.mem hc, hx⟩
    rw [hinter]
    have hpos : 0 < c.nodes.card := by
      obtain ⟨y, hy⟩ := hne
      have h1 : ({y} : Finset NodeID).card <= c.nodes.card :=
        Finset.card_le_card fun z hz => by rw [Finset.mem_singleton.mp hz]; exact hy
      have h2 : ({y} : Finset NodeID).card = 1 := rfl
      omega
    omega
  have hcond : state.log.length > ciMid /\ isSignatureAt state.log state.log.length = true
      /\ termAt state.log state.log.length = state.currentTerm
      /\ hasQuorum ((activeConfigurations state.log ciMid).filter fun c => c.index <= state.log.length)
          (state.activeMembers.filter fun node => node = self \/ state.matchIndex node >= state.log.length) :=
    ⟨hciMidBounds.2, hsig, hterm, hq⟩
  rw [ite_eq_left_iff.mpr fun h => absurd hcond h]

private theorem findHighestPossibleMatch_le (log : List Entry) (idx term : Nat)
    : findHighestPossibleMatch log idx term <= min idx log.length := by
  unfold findHighestPossibleMatch
  have hgen : forall (xs : List Nat) (init : Nat),
      init <= min idx log.length -> (forall x, x ∈ xs -> x <= min idx log.length) ->
      xs.foldl (fun best cand => if cand > 0 /\ termAt log cand <= term then max best cand else best) init
        <= min idx log.length := by
    intro xs; induction xs with
    | nil => intro init hi _; exact hi
    | cons hd tl ih =>
        intro init hi hxs; simp only [List.foldl_cons]
        split
        · exact ih (max init hd) (Nat.max_le.mpr ⟨hi, hxs hd List.mem_cons_self⟩)
            fun x hx => hxs x (List.mem_cons_of_mem _ hx)
        · exact ih init hi fun x hx => hxs x (List.mem_cons_of_mem _ hx)
  exact hgen _ 0 (Nat.zero_le _) fun x hx => by rw [List.mem_range] at hx; omega

private theorem findHighestPossibleMatch_ge {log : List Entry} {idx term c : Nat}
    (hcLe : c <= min idx log.length) (hcTerm : termAt log c <= term)
    : c <= findHighestPossibleMatch log idx term := by
  rcases Nat.eq_zero_or_pos c with rfl | hpos
  · exact Nat.zero_le _
  · unfold findHighestPossibleMatch
    have hmono : forall (xs : List Nat) (a : Nat),
        a <= xs.foldl (fun best cand => if cand > 0 /\ termAt log cand <= term then max best cand else best) a := by
      intro xs; induction xs with
      | nil => intro a; exact Nat.le_refl _
      | cons hd tl ih =>
          intro a; simp only [List.foldl_cons]; split
          · exact Nat.le_trans (Nat.le_max_left _ _) (ih _)
          · exact ih a
    have hmem : forall (xs : List Nat) (a : Nat),
        c ∈ xs -> c <= xs.foldl (fun best cand => if cand > 0 /\ termAt log cand <= term then max best cand else best) a := by
      intro xs; induction xs with
      | nil => intro _ h; cases h
      | cons hd tl ih =>
          intro a h; simp only [List.foldl_cons]
          rcases List.mem_cons.mp h with rfl | htl
          · have hc : c > 0 /\ termAt log c <= term := ⟨hpos, hcTerm⟩
            rw [ite_eq_left_iff.mpr fun h1 => absurd hc h1]
            exact Nat.le_trans (Nat.le_max_right _ _) (hmono tl _)
          · exact ih _ htl
    exact hmem _ 0 (List.mem_range.mpr (by omega))

private theorem findHighestPossibleMatch_lt_of_gt {log : List Entry} {k term : Nat}
    (hkPos : 0 < k) (hkLe : k <= log.length)
    (hlt : term < termAt log k)
    : findHighestPossibleMatch log k term < k := by
  unfold findHighestPossibleMatch
  have hgen : forall (xs : List Nat) (init : Nat),
      init < k -> (forall x, x ∈ xs -> x <= k) ->
      xs.foldl (fun best cand => if cand > 0 /\ termAt log cand <= term then max best cand else best) init < k := by
    intro xs; induction xs with
    | nil => intro init hi _; exact hi
    | cons hd tl ih =>
        intro init hi hxs; simp only [List.foldl_cons]
        split
        · rename_i hc
          have hhdLe := hxs hd List.mem_cons_self
          have hhdLt : hd < k := by
            rcases Nat.lt_or_eq_of_le hhdLe with h | rfl
            · exact h
            · omega
          exact ih (max init hd) (Nat.max_lt.mpr ⟨hi, hhdLt⟩) fun x hx => hxs x (List.mem_cons_of_mem _ hx)
        · exact ih init hi fun x hx => hxs x (List.mem_cons_of_mem _ hx)
  exact hgen _ 0 hkPos fun x hx => by rw [List.mem_range] at hx; omega

private theorem termAt_pos_of_reachable {config : Finset NodeID} {nodes : List NodeID}
    {state : Model.State} (reach : (Model.transitionSystem config nodes).Reachable state)
    {q : NodeID} {stQ : NodeState} (hqMem : (q, stQ) ∈ state.nodes)
    {k : Nat} (hkPos : 0 < k) (hkLe : k <= stQ.log.length)
    : 2 <= termAt stQ.log k := by
  let _ : Config.InitialConfiguration := ⟨config⟩
  obtain ⟨_, exec⟩ := Safety.exec_of_reachable reach
  have inv := Safety.good_of_exec exec _ (List.suffix_refl _) (List.cons_ne_nil _ _)
  have hroot := inv.rooted q stQ hqMem
  have hsorted := inv.sorted q stQ hqMem
  have hne : stQ.log ≠ [] := by intro h; rw [h] at hkLe; simp at hkLe; omega
  have htake1 : stQ.log.take 1 = [Config.GENESIS] := hroot.resolve_left hne
  have ht1 : termAt stQ.log 1 = 2 := by
    unfold termAt entryAt?; simp only [Nat.one_ne_zero, ite_false, Nat.sub_self]
    rw [List.getElem?_eq_getElem (by omega)]
    have h0 : stQ.log[0]'(by omega) = Config.GENESIS := by
      have hget : (stQ.log.take 1)[0]'(by rw [htake1]; simp) = Config.GENESIS := by simp [htake1]
      simpa using hget
    rw [h0]; rfl
  rw [← ht1]
  exact Safety.termAt_mono hsorted hkPos hkLe

private def BacktrackAction (p q : NodeID) : Model.Action → Prop
  | .local n (.sendEntries peer _) => n = p ∧ peer = q
  | .deliver env =>
      (env.target = p ∨ env.target = q)
      ∧ ∀ request, env.payload = .appendEntriesRequest request → request.entries = []
  | _ => False

/-- Empty heartbeats and negative replies find a matching prefix without
changing either log or backing up past the follower's committed prefix. -/
private theorem backtrack_peer {config : Finset NodeID} {nodes : List NodeID}
    {p q : NodeID} (hqp : q ≠ p)
    (k : Nat)
    : forall (state : Model.State) (stP stQ : NodeState),
        (Model.transitionSystem config nodes).Reachable state
        -> (p, stP) ∈ state.nodes
        -> (q, stQ) ∈ state.nodes
        -> stP.role = .primary
        -> Not (stP.isRetiredCommitted p)
        -> q ∈ stP.activeMembers.erase p
        -> stP.sentIndex q = k
        -> stP.matchIndex q = 0
        -> stQ.commitIndex <= k /\ k <= stP.log.length
        -> (stQ.currentTerm < stP.currentTerm
            \/ (stQ.currentTerm = stP.currentTerm /\ stQ.isNewFollower = true))
        -> stQ.committedLog <+: stP.log
        -> exists actions mid stP' stQ',
            Run (Model.transitionSystem config nodes) state actions mid
            /\ (forall action, action ∈ actions -> BacktrackAction p q action)
            /\ (p, stP') ∈ mid.nodes
            /\ (q, stQ') ∈ mid.nodes
            /\ (forall u stU,
                  u ≠ p -> u ≠ q -> ((u, stU) ∈ mid.nodes <-> (u, stU) ∈ state.nodes))
            /\ stP'
                = {
                  stP with
                    sentIndex := CCF.Function.update stP.sentIndex q (stP'.sentIndex q)
                }
            /\ stQ'.log = stQ.log
            /\ stQ'.commitIndex = stQ.commitIndex
            /\ (stQ'.currentTerm < stP.currentTerm
                \/ (stQ'.currentTerm = stP.currentTerm /\ stQ'.isNewFollower = true))
            /\ stQ'.commitIndex <= stP'.sentIndex q
            /\ stP'.sentIndex q <= stP.log.length
            /\ appendEntryMatchesLog stQ'
                (makeAppendEntriesRequest stP' q (stP'.sentIndex q)) := by
  induction k using Nat.strongRecOn with
  | ind k ih =>
      intro state stP stQ reach hpMem hqMem hrole hnotRet hqAct hsi hmi ⟨hciLe, hkLe⟩ hqTerm hcommPre
      by_cases hmatch : appendEntryMatchesLog stQ (makeAppendEntriesRequest stP q k)
      · refine ⟨[], state, stP, stQ, Run.nil (system := Model.transitionSystem config nodes) state,
          by simp, hpMem, hqMem, fun _ _ _ _ => Iff.rfl, ?_, rfl, rfl, hqTerm, hsi.symm ▸ hciLe, hsi.symm ▸ hkLe, ?_⟩
        · have hupd : CCF.Function.update stP.sentIndex q (stP.sentIndex q) = stP.sentIndex := by
            funext x; unfold CCF.Function.update; split <;> simp_all
          cases stP; dsimp only; congr; exact hupd.symm
        · rw [hsi]; exact hmatch
      · -- `k > 0` because `appendEntryMatchesLog` always holds at `k = 0`!
        have hkPos : 0 < k := by
          rcases Nat.eq_zero_or_pos k with rfl | hpos
          · exfalso; apply hmatch
            exact ⟨by simp [makeAppendEntriesRequest, hsi], by simp [makeAppendEntriesRequest, hsi]; rfl⟩
          · exact hpos
        have hnodup := (state_nodup_of_reachable reach).1
        let _ : Config.InitialConfiguration := ⟨config⟩
        obtain ⟨_, exec⟩ := Safety.exec_of_reachable reach
        have inv := Safety.good_of_exec exec _ (List.suffix_refl _) (List.cons_ne_nil _ _)
        have hsortedP := inv.sorted p stP hpMem
        have hsortedQ := inv.sorted q stQ hqMem
        have hqElig : q ∈ eligiblePeers stP p := by
          unfold eligiblePeers
          have ⟨h1, h2⟩ := Finset.mem_erase.mp hqAct
          exact Finset.mem_erase.mpr ⟨h1, Finset.mem_union.mpr (Or.inl h2)⟩
        -- Probe at the current send index without sending any log entries.
        let req := makeAppendEntriesRequest stP q k
        let envReq : Model.Envelope := { source := p, target := q, payload := .appendEntriesRequest req }
        have hmsgEmpty : messageEntries stP.log k k = [] := by
          unfold messageEntries; simp
        have hupdSame : CCF.Function.update stP.sentIndex q k = stP.sentIndex := by
          funext x; unfold CCF.Function.update; split <;> simp_all
        have hran1 : (Model.Node.act (Capabilities.record p) p stP (.sendEntries q k)).run {}
            = some (stP, { outgoing := [envReq], notifications := [] }) := by
          unfold Model.Node.act Model.Node.sendEntries guard
          have hcond : stP.role = .primary /\ q ∈ eligiblePeers stP p /\ stP.sentIndex q <= k
              /\ k <= stP.log.length
              /\ ((messageEntries stP.log (stP.sentIndex q) k).all fun e => e.term == termAt stP.log k) = true
              /\ (Not (stP.isRetiredCommitted p) \/ stP.sentIndex q + 1 <= k) :=
            ⟨hrole, hqElig, by omega, hkLe, by rw [hsi, hmsgEmpty]; rfl, Or.inl hnotRet⟩
          dsimp only
          rw [ite_eq_left_iff.mpr fun h => absurd hcond h]
          simp only [pure_bind]
          have hstEq : { stP with sentIndex := CCF.Function.update stP.sentIndex q k } = stP := by
            cases stP; simp_all
          rw [hstEq]; rfl
        have hstep1 := step_local_run (config := config) (nodes := nodes) hnodup hpMem (fun _ h => by cases h) hran1
        let s1 : Model.State := { nodes := replaceNode state.nodes p stP, network := state.network ++ [envReq] }
        have hnodup1 : (s1.nodes.map Prod.fst).Nodup := by rw [replaceNode_keys]; exact hnodup
        have hpMem1 : (p, stP) ∈ s1.nodes := mem_replaceNode_self hpMem
        have hqMem1 : (q, stQ) ∈ s1.nodes := mem_replaceNode_other hqp hqMem
        have henvReqIn : envReq ∈ s1.network := List.mem_append_right _ List.mem_cons_self
        -- The follower adopts the primary's term and rejects the mismatched prefix.
        let stQ1 := updateTerm stQ stP.currentTerm
        have hstQ1Term : stQ1.currentTerm = stP.currentTerm := by
          dsimp only [stQ1]; unfold updateTerm
          rcases hqTerm with hlt | ⟨heq, _⟩
          · simp [hlt, becomeAwareOfNewTerm]
          · simp [heq]
        have hstQ1Log : stQ1.log = stQ.log := by dsimp only [stQ1]; unfold updateTerm; split <;> rfl
        have hstQ1Ci : stQ1.commitIndex = stQ.commitIndex := by dsimp only [stQ1]; unfold updateTerm; split <;> rfl
        have hstQ1NF : stQ1.isNewFollower = true := by
          dsimp only [stQ1]; unfold updateTerm
          rcases hqTerm with hlt | ⟨heq, hnf⟩
          · simp [hlt, becomeAwareOfNewTerm]
          · simp [heq, hnf]
        let stQ2 := if req.term = stQ1.currentTerm /\ (stQ1.role = .candidate \/ stQ1.role = .preVoteCandidate)
                    then becomeAwareOfNewTerm stQ1 req.term else stQ1
        have hstQ2Fields : stQ2.currentTerm = stP.currentTerm /\ stQ2.log = stQ.log
            /\ stQ2.commitIndex = stQ.commitIndex /\ stQ2.isNewFollower = true := by
          dsimp only [stQ2]; split
          · exact ⟨by simp [becomeAwareOfNewTerm, req, makeAppendEntriesRequest], by simp [becomeAwareOfNewTerm, hstQ1Log],
              by simp [becomeAwareOfNewTerm, hstQ1Ci], by simp [becomeAwareOfNewTerm]⟩
          · exact ⟨hstQ1Term, hstQ1Log, hstQ1Ci, hstQ1NF⟩
        have hnotMatch2 : Not (appendEntryMatchesLog stQ2 req) := by
          intro hm; apply hmatch
          unfold appendEntryMatchesLog at hm ⊢
          rw [hstQ2Fields.2.1] at hm; exact hm
        have hrej2 : req.term < stQ2.currentTerm \/ Not (appendEntryMatchesLog stQ2 req) := Or.inr hnotMatch2
        let nackResp : AppendEntriesResponse :=
          if req.term < stQ2.currentTerm \/ termAt stQ2.log req.prevLogIndex = 0 then
            { term := stQ2.currentTerm, success := false, lastLogIndex := stQ2.log.length }
          else
            let lli := findHighestPossibleMatch stQ2.log req.prevLogIndex req.prevLogTerm
            { term := termAt stQ2.log lli, success := false, lastLogIndex := lli }
        let envResp : Model.Envelope := { source := q, target := p, payload := .appendEntriesResponse nackResp }
        have hran2 : (Model.Node.receive (Capabilities.record q) q p stQ (.appendEntriesRequest req)).run {}
            = some (stQ2, { outgoing := [envResp], notifications := [] }) := by
          have hobs : observeTerm stQ (.appendEntriesRequest req) = stQ1 := rfl
          unfold Model.Node.receive; dsimp only
          rw [ite_eq_right_iff.mpr (fun h => by cases h.1), hobs]
          unfold handleAppendEntriesRequest; dsimp only
          rw [ite_eq_left_iff.mpr fun h => absurd hrej2 h]
          by_cases hbr : req.term < stQ2.currentTerm \/ termAt stQ2.log req.prevLogIndex = 0
          · rw [ite_eq_left_iff.mpr fun h => absurd hbr h]
            simp only [envResp, nackResp, hbr, ite_true]; rfl
          · rw [ite_eq_right_iff.mpr fun h => absurd h hbr]
            simp only [envResp, nackResp, hbr, ite_false]; rfl
        have hstep2 := step_deliver_run (config := config) (nodes := nodes) hnodup1 henvReqIn hqMem1 hran2
        let s2 : Model.State :=
          { nodes := replaceNode s1.nodes q stQ2, network := removeOne envReq s1.network ++ [envResp] }
        have hnodup2 : (s2.nodes.map Prod.fst).Nodup := by rw [replaceNode_keys]; exact hnodup1
        have hpMem2 : (p, stP) ∈ s2.nodes := mem_replaceNode_other hqp.symm hpMem1
        have hqMem2 : (q, stQ2) ∈ s2.nodes := mem_replaceNode_self hqMem1
        have henvRespIn : envResp ∈ s2.network := List.mem_append_right _ List.mem_cons_self
        -- The negative reply must move the cursor back, but not past the committed prefix.
        have hnackTermLe : nackResp.term <= stP.currentTerm := by
          dsimp only [nackResp]; split
          · rw [hstQ2Fields.1]; exact Nat.le_refl _
          · rename_i hnbr
            dsimp only
            let lli := findHighestPossibleMatch stQ2.log req.prevLogIndex req.prevLogTerm
            have htermLli : termAt stQ2.log lli <= req.prevLogTerm := by
              unfold lli findHighestPossibleMatch
              have hgen : forall (xs : List Nat) (init : Nat),
                  termAt stQ2.log init <= req.prevLogTerm ->
                  termAt stQ2.log (xs.foldl (fun best cand => if cand > 0 /\ termAt stQ2.log cand <= req.prevLogTerm then max best cand else best) init) <= req.prevLogTerm := by
                intro xs; induction xs with
                | nil => intro init hi; exact hi
                | cons hd tl ih =>
                    intro init hi; simp only [List.foldl_cons]; split
                    · rename_i hc
                      apply ih
                      rcases Nat.le_total init hd with hle | hle
                      · rw [Nat.max_eq_right hle]; exact hc.2
                      · rw [Nat.max_eq_left hle]; exact hi
                    · exact ih init hi
              exact hgen _ 0 (by simp [termAt, entryAt?])
            have hprevLe : req.prevLogTerm <= stP.currentTerm := by
              change termAt stP.log (stP.sentIndex q) <= stP.currentTerm
              rw [hsi]
              unfold termAt entryAt?; simp only [show k ≠ 0 by omega, ite_false]
              rw [List.getElem?_eq_getElem (by omega)]
              exact inv.terms p stP hpMem _ (List.getElem_mem (by omega))
            exact Nat.le_trans htermLli hprevLe
        let retryIdx := findHighestPossibleMatch stP.log nackResp.lastLogIndex nackResp.term
        let k' := max (min retryIdx (stP.sentIndex q)) (stP.matchIndex q)
        have hstP3Eq : k' = min retryIdx k := by simp [k', hsi, hmi]
        have hltK : k' < k := by
          rw [hstP3Eq]
          suffices h : retryIdx < k by omega
          dsimp only [retryIdx, nackResp]
          split
          · rename_i hbr
            dsimp only
            have hnotLt : Not (req.term < stQ2.currentTerm) := by rw [hstQ2Fields.1]; change Not (stP.currentTerm < stP.currentTerm); omega
            have hzero : termAt stQ2.log k = 0 := by
              rcases hbr with h1 | h2
              · exact absurd h1 hnotLt
              · simpa [req, makeAppendEntriesRequest, hsi] using h2
            have hkGtQ : stQ.log.length < k := by
              by_cases hle : k <= stQ.log.length
              · exfalso
                have hge2 := termAt_pos_of_reachable reach hqMem hkPos hle
                rw [hstQ2Fields.2.1] at hzero; omega
              · omega
            have hleR := findHighestPossibleMatch_le stP.log stQ2.log.length stQ2.currentTerm
            have hminL := Nat.min_le_left stQ2.log.length stP.log.length
            rw [hstQ2Fields.2.1] at hleR hminL ⊢
            exact Nat.lt_of_le_of_lt (Nat.le_trans hleR hminL) hkGtQ
          · rename_i hnbr
            dsimp only
            let lli := findHighestPossibleMatch stQ2.log req.prevLogIndex req.prevLogTerm
            have hlliLe : lli <= k := Nat.le_trans (findHighestPossibleMatch_le _ _ _)
              (Nat.le_trans (Nat.min_le_left _ _) (by simp [req, makeAppendEntriesRequest, hsi]))
            rcases Nat.lt_or_eq_of_le hlliLe with hltL | heqL
            · have hleR := findHighestPossibleMatch_le stP.log lli (termAt stQ2.log lli)
              change findHighestPossibleMatch stP.log lli (termAt stQ2.log lli) < k
              have := Nat.min_le_left lli stP.log.length; omega
            · have hkLeQ : k <= stQ.log.length := by
                have h1 := findHighestPossibleMatch_le stQ2.log req.prevLogIndex req.prevLogTerm
                change lli <= min req.prevLogIndex stQ2.log.length at h1
                have := Nat.min_le_right req.prevLogIndex stQ2.log.length
                rw [heqL, hstQ2Fields.2.1] at h1; rw [hstQ2Fields.2.1] at this; omega
              have htermNe : termAt stQ.log k ≠ termAt stP.log k := by
                intro heq; apply hmatch
                exact ⟨by simpa [req, makeAppendEntriesRequest, hsi] using hkLeQ,
                  by simpa [req, makeAppendEntriesRequest, hsi] using heq⟩
              have htermLe : termAt stQ2.log lli <= req.prevLogTerm := by
                unfold lli findHighestPossibleMatch
                have hgen : forall (xs : List Nat) (init : Nat),
                    termAt stQ2.log init <= req.prevLogTerm ->
                    termAt stQ2.log (xs.foldl (fun best cand => if cand > 0 /\ termAt stQ2.log cand <= req.prevLogTerm then max best cand else best) init) <= req.prevLogTerm := by
                  intro xs; induction xs with
                  | nil => intro init hi; exact hi
                  | cons hd tl ih =>
                      intro init hi; simp only [List.foldl_cons]; split
                      · rename_i hc; apply ih
                        rcases Nat.le_total init hd with hle | hle
                        · rw [Nat.max_eq_right hle]; exact hc.2
                        · rw [Nat.max_eq_left hle]; exact hi
                      · exact ih init hi
                exact hgen _ 0 (by simp [termAt, entryAt?])
              change findHighestPossibleMatch stP.log lli (termAt stQ2.log lli) < k
              rw [heqL] at htermLe ⊢
              have htermLt : termAt stQ2.log k < termAt stP.log k := by
                rw [hstQ2Fields.2.1] at htermLe ⊢
                change termAt stQ.log k <= termAt stP.log (stP.sentIndex q) at htermLe
                rw [hsi] at htermLe; omega
              exact findHighestPossibleMatch_lt_of_gt hkPos hkLe htermLt
        have hciLeK' : stQ.commitIndex <= k' := by
          rw [hstP3Eq]
          refine Nat.le_min.mpr ⟨?_, hciLe⟩
          have hfQ : CommitFrontier stQ := Safety.Seen.frontier exec ⟨state, List.mem_cons_self, hqMem⟩
          have hciLeQLen : stQ.commitIndex <= stQ.log.length := hfQ.1
          have htermEqCi : termAt stQ.log stQ.commitIndex = termAt stP.log stQ.commitIndex := by
            have h1 := Safety.termAt_of_prefix hcommPre (by rw [NodeState.committedLog, List.length_take, Nat.min_eq_left hciLeQLen]; exact Nat.le_refl _)
            unfold NodeState.committedLog at h1
            rw [Safety.termAt_take (Nat.le_refl _)] at h1
            exact h1.symm
          dsimp only [retryIdx, nackResp]
          split
          · dsimp only
            apply findHighestPossibleMatch_ge
            · rw [hstQ2Fields.2.1]; exact Nat.le_min.mpr ⟨hciLeQLen, Nat.le_trans hciLe hkLe⟩
            · rw [hstQ2Fields.1]
              rcases Nat.eq_zero_or_pos stQ.commitIndex with h0 | hposC
              · rw [h0]; simp [termAt, entryAt?]
              · unfold termAt entryAt?; simp only [show stQ.commitIndex ≠ 0 by omega, ite_false]
                rw [List.getElem?_eq_getElem (by omega)]
                exact inv.terms p stP hpMem _ (List.getElem_mem (by omega))
          · dsimp only
            let lli := findHighestPossibleMatch stQ2.log req.prevLogIndex req.prevLogTerm
            have hciLeLli : stQ.commitIndex <= lli := by
              apply findHighestPossibleMatch_ge
              · rw [hstQ2Fields.2.1]; simp only [req, makeAppendEntriesRequest, hsi]
                exact Nat.le_min.mpr ⟨hciLe, hciLeQLen⟩
              · rw [hstQ2Fields.2.1, htermEqCi]
                simp only [req, makeAppendEntriesRequest, hsi]
                exact Safety.termAt_mono hsortedP hciLe hkLe
            have hlliLeQ : lli <= stQ.log.length :=
              Nat.le_trans (findHighestPossibleMatch_le _ _ _) (by rw [hstQ2Fields.2.1]; exact Nat.min_le_right _ _)
            change stQ.commitIndex <= findHighestPossibleMatch stP.log lli (termAt stQ2.log lli)
            apply findHighestPossibleMatch_ge
            · exact Nat.le_min.mpr ⟨hciLeLli, Nat.le_trans hciLe hkLe⟩
            · rw [hstQ2Fields.2.1, ← htermEqCi]
              exact Safety.termAt_mono hsortedQ hciLeLli hlliLeQ
        let stP3 : NodeState := { stP with sentIndex := CCF.Function.update stP.sentIndex q k' }
        have hran3 : (Model.Node.receive (Capabilities.record p) p q stP (.appendEntriesResponse nackResp)).run {}
            = some (stP3, {}) := by
          have hnotIgn : Not (true = true /\ q ∉ eligiblePeers stP p) := fun ⟨_, h⟩ => h hqElig
          have hobs : observeTerm stP (.appendEntriesResponse nackResp) = stP := by
            unfold observeTerm updateTerm; dsimp only
            simp [hrole, show Not (stP.currentTerm < nackResp.term) by omega]
          have hnackSucc : nackResp.success = false := by dsimp only [nackResp]; split <;> rfl
          unfold Model.Node.receive; dsimp only
          rw [ite_eq_right_iff.mpr fun h => absurd h hnotIgn, hobs]
          unfold handleAppendEntriesResponse; dsimp only
          have hneP : (stP.role != .primary) = false := by simp [hrole]
          simp [hneP, hnackSucc, stP3, k', retryIdx, StateT.run, pure, StateT.pure]
        have hstep3 := step_deliver_run (config := config) (nodes := nodes) hnodup2 henvRespIn hpMem2 hran3
        let s3 : Model.State :=
          { nodes := replaceNode s2.nodes p stP3, network := removeOne envResp s2.network ++ [] }
        have hrun3 := Run.cons hstep1 (Run.cons hstep2 (Run.single hstep3))
        have hreach3 := Run.reachable reach hrun3
        have hpMem3 : (p, stP3) ∈ s3.nodes := mem_replaceNode_self hpMem2
        have hqMem3 : (q, stQ2) ∈ s3.nodes := mem_replaceNode_other hqp hqMem2
        have hsi3 : stP3.sentIndex q = k' := by simp [stP3, CCF.Function.update]
        have hmi3 : stP3.matchIndex q = 0 := hmi
        obtain ⟨acts4, mid, stP', stQ', hrun4, allowed, hpM, hqM, hoth4, hstP'Eq, hlogQ', hciQ', hqTerm', hciLe', hkLe', hmatch'⟩ :=
          ih k' hltK s3 stP3 stQ2 hreach3 hpMem3 hqMem3 hrole hnotRet hqAct hsi3 hmi3
            ⟨hstQ2Fields.2.2.1.symm ▸ hciLeK', Nat.le_trans (Nat.le_of_lt hltK) hkLe⟩
            (Or.inr ⟨hstQ2Fields.1, hstQ2Fields.2.2.2⟩)
            (by unfold NodeState.committedLog; rw [hstQ2Fields.2.1, hstQ2Fields.2.2.1]; exact hcommPre)
        refine ⟨[.local p (.sendEntries q k), .deliver envReq, .deliver envResp] ++ acts4, mid, stP', stQ',
          Run.trans hrun3 hrun4, ?_, hpM, hqM, ?_, ?_, hlogQ'.trans hstQ2Fields.2.1, hciQ'.trans hstQ2Fields.2.2.1,
          hqTerm', hciLe', hkLe', hmatch'⟩
        · intro action member
          rcases List.mem_append.mp member with first | rest
          · simp only [List.mem_cons, List.not_mem_nil, or_false] at first
            rcases first with rfl | rfl | rfl <;>
              simp [BacktrackAction, envReq, envResp, req, makeAppendEntriesRequest, hsi, hmsgEmpty]
          · exact allowed action rest
        · intro u stU hup huq
          rw [hoth4 u stU hup huq]
          constructor
          · intro hm
            rcases mem_replaceNode hm with ⟨rfl, _⟩ | ⟨_, hm2⟩
            · exact absurd rfl hup
            · rcases mem_replaceNode hm2 with ⟨rfl, _⟩ | ⟨_, hm1⟩
              · exact absurd rfl huq
              · rcases mem_replaceNode hm1 with ⟨rfl, _⟩ | ⟨_, hm0⟩
                · exact absurd rfl hup
                · exact hm0
          · intro hm
            exact mem_replaceNode_other hup (mem_replaceNode_other huq (mem_replaceNode_other hup hm))
        · rw [hstP'Eq]
          dsimp only [stP3]
          have hupd2 : CCF.Function.update (CCF.Function.update stP.sentIndex q k') q (stP'.sentIndex q)
              = CCF.Function.update stP.sentIndex q (stP'.sentIndex q) := by
            funext x; unfold CCF.Function.update; by_cases hxq : x = q <;> simp [hxq]
          simp [hupd2]

private theorem firstTermConflictIndex_singleton {st : NodeState}
    {req : AppendEntriesRequest} {e : Entry} (hent : req.entries = [e])
    : (st.log.length <= req.prevLogIndex -> firstTermConflictIndex st req = none)
      /\ (forall (hlt : req.prevLogIndex < st.log.length),
            ((st.log[req.prevLogIndex]'hlt).term = e.term
              -> firstTermConflictIndex st req = none)
            /\ ((st.log[req.prevLogIndex]'hlt).term ≠ e.term
                -> firstTermConflictIndex st req = some (req.prevLogIndex + 1))) := by
  constructor
  · intro hle
    unfold firstTermConflictIndex; dsimp only
    rw [List.drop_eq_nil_iff.mpr hle]; rfl
  · intro hlt
    have hdrop : st.log.drop req.prevLogIndex = st.log[req.prevLogIndex]'hlt :: st.log.drop (req.prevLogIndex + 1) :=
      List.drop_eq_getElem_cons hlt
    constructor
    · intro heq
      unfold firstTermConflictIndex; dsimp only
      rw [hdrop, hent]
      have hneB : ((st.log[req.prevLogIndex]'hlt).term != e.term) = false := by simp [heq]
      simp only [List.zip_cons_cons, List.zip_nil_right, List.zipIdx_cons, List.zipIdx_nil,
        List.find?_cons, List.find?_nil, hneB, Option.map_none]
    · intro hne
      unfold firstTermConflictIndex; dsimp only
      rw [hdrop, hent]
      have hneB : ((st.log[req.prevLogIndex]'hlt).term != e.term) = true := by simp [hne]
      simp only [List.zip_cons_cons, List.zip_nil_right, List.zipIdx_cons, List.zipIdx_nil,
        List.find?_cons, hneB, Option.map_some]

end PqIdentity.Recovery
