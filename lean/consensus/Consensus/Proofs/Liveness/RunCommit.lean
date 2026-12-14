module

public import Consensus.Model
public import Consensus.Properties.Bootstrap
public import CCF.Execution

import all Consensus.Proofs.SafetyInvariant
import all Consensus.Proofs.Deadlock
import all Consensus.Proofs.Liveness.Invariants
import all Consensus.Proofs.Liveness.RetireConfirm
import all Consensus.Proofs.Liveness.ViableLeader
import CCF.Proofs.Execution
import CCF.Proofs.Finset
import CCF.Proofs.Function
import all Init.Control.State

/-!
Constructive liveness trace from any reachable bootstrapped state with `AllConfigsInNodes`:
1. `elect_viable_leader`: from `ViableLeader state`, either hit the solo-primary fast path
   (`role = .primary` and `activeMembers.erase p = ∅`) or elect `p` to a term strictly above
   every node's `currentTerm` in `state`.
2. `append_and_replicate`: append `M` dummy transactions + `transaction reqId` + `.signature`
   so `tx(reqId)` is at index `L - 1 > M` and `.signature` is at `L`, then backtrack and
   replicate 1 entry at a time to `activeMembers` until `commitIndex = L`.
3. `commit_liveness_after_bootstrap`: combines `viable_leader_of_bootstrapped`,
   `elect_viable_leader`, and `append_and_replicate`.
-/

namespace Consensus.Proofs.Liveness

open CCF CCF.Execution CCF.MultiNodeTransitionSystem
open Model.Node
open Consensus.Proofs.Concrete (replaceNode mem_replaceNode mem_of_nodeState)
open Consensus.Proofs.Direct (Keeps CommitFrontier)

/-! ## Section 1: Exact execution helpers for `Model.Node` -/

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

/-! ## Section 2: Quorum & Election Step Lemmas -/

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

/-- Pre-vote NACK bump: if `p` has `stP.currentTerm < stV.currentTerm` for some `v ∈ V.erase p`
and `Not (hasQuorum stP.signedActiveConfigurations {p})`, 3 steps bump `p.currentTerm` to `stV.currentTerm`
without modifying any node's log, commitIndex, or other nodes' terms. -/
private theorem bump_term_via_prevote_nack {config : Finset NodeID} {nodes : List NodeID}
    {state : Model.State}
    (reach : (Model.transitionSystem config nodes).Reachable state)
    {p v : NodeID} {stP stV : NodeState}
    (hpMem : (p, stP) ∈ state.nodes)
    (hvMem : (v, stV) ∈ state.nodes)
    (hcan : canStartElection stP p)
    (hnoSolo : Not (hasQuorum stP.signedActiveConfigurations {p}))
    (hvInSigned : v ∈ stP.signedActiveMembers.erase p)
    (hlt : stP.currentTerm < stV.currentTerm)
    : exists actions mid stP',
        Run (Model.transitionSystem config nodes) state actions mid
        /\ (p, stP') ∈ mid.nodes
        /\ (forall u stU, u ≠ p -> ((u, stU) ∈ mid.nodes <-> (u, stU) ∈ state.nodes))
        /\ stP'
            = becomeAwareOfNewTerm
                {
                  stP with
                    role := .preVoteCandidate,
                    primaryKnown := false,
                    preVotesGranted := {p}
                }
                stV.currentTerm := by
  have hnodup := (state_nodup_of_reachable reach).1
  have hvp : v ≠ p := (Finset.mem_erase.mp hvInSigned).1
  -- Step 1: `p` runs `.timeout .election` -> enters `.preVoteCandidate` and broadcasts `requestPreVoteRequest`
  let stP1 : NodeState := { stP with role := .preVoteCandidate, primaryKnown := false, preVotesGranted := {p} }
  have hnoSolo1 : Not (hasQuorum stP1.signedActiveConfigurations {p}) := hnoSolo
  let rvReq := makeRequestVoteRequest stP1
  let out1List := (stP1.signedActiveMembers.erase p).sort.map fun d =>
    ({ source := p, target := d, payload := .requestPreVoteRequest rvReq } : Model.Envelope)
  have hran1 : (Model.Node.act (Capabilities.record p) p stP (.timeout .election)).run {}
      = some (stP1, { outgoing := out1List, notifications := [] }) := by
    unfold Model.Node.act startElection becomePreVoteCandidate
    unfold guard
    rw [ite_eq_left_iff.mpr fun h => absurd hcan h]
    simp only [pure_bind]
    have hns : ¬hasQuorum stP1.signedActiveConfigurations {p} := hnoSolo1
    rw [ite_eq_right_iff.mpr fun h => absurd h hns]
    have hb := broadcastToOthers_run p stP1 (.requestPreVoteRequest rvReq) {}
    simp only [bind, StateT.bind, StateT.run, pure, StateT.pure] at hb ⊢
    rw [hb]; rfl
  have hstep1 := step_local_run (config := config) (nodes := nodes) hnodup hpMem (fun _ h => by cases h) hran1
  let s1 : Model.State := { nodes := replaceNode state.nodes p stP1, network := state.network ++ out1List }
  have hnodup1 : (s1.nodes.map Prod.fst).Nodup := by rw [replaceNode_keys]; exact hnodup
  have hpMem1 : (p, stP1) ∈ s1.nodes := mem_replaceNode_self hpMem
  have hvMem1 : (v, stV) ∈ s1.nodes := mem_replaceNode_other hvp hvMem
  let envReq : Model.Envelope := { source := p, target := v, payload := .requestPreVoteRequest rvReq }
  have henvReqIn : envReq ∈ s1.network := by
    refine List.mem_append_right _ (List.mem_map.mpr ⟨v, ?_, rfl⟩)
    exact Finset.mem_sort.mpr hvInSigned
  -- Step 2: deliver `envReq` to `v` -> `v` ignores term bump (`stP.currentTerm < stV.currentTerm`), replies NACK!
  let resp : RequestVoteResponse := { term := stV.currentTerm, voteGranted := false }
  let envResp : Model.Envelope := { source := v, target := p, payload := .requestPreVoteResponse resp }
  have hran2 : (Model.Node.receive (Capabilities.record v) v p stV (.requestPreVoteRequest rvReq)).run {}
      = some (stV, { outgoing := [envResp], notifications := [] }) := by
    have hnotLt : Not (stV.currentTerm < rvReq.term) := by
      change Not (stV.currentTerm < stP.currentTerm); omega
    have hne : Not (rvReq.term = stV.currentTerm /\ voteLogUpToDate stV rvReq) := by
      intro ⟨heq, _⟩; change stP.currentTerm = stV.currentTerm at heq; omega
    have hobs : observeTerm stV (.requestPreVoteRequest rvReq) = stV := by
      unfold observeTerm updateTerm; simp [Message.term, hnotLt]
    unfold Model.Node.receive
    dsimp only
    rw [ite_eq_right_iff.mpr (fun h => by cases h.1), hobs]
    unfold handleRequestPreVoteRequest; dsimp only
    rw [decide_eq_false hne]
    rfl
  have hstep2 := step_deliver_run (config := config) (nodes := nodes) hnodup1 henvReqIn hvMem1 hran2
  let s2 : Model.State := { nodes := replaceNode s1.nodes v stV, network := removeOne envReq s1.network ++ [envResp] }
  have hnodup2 : (s2.nodes.map Prod.fst).Nodup := by rw [replaceNode_keys]; exact hnodup1
  have hpMem2 : (p, stP1) ∈ s2.nodes := mem_replaceNode_other hvp.symm hpMem1
  have henvRespIn : envResp ∈ s2.network := List.mem_append_right _ List.mem_cons_self
  -- Step 3: deliver `envResp` to `p` -> `observeTerm` bumps `p` to `becomeAwareOfNewTerm stP1 stV.currentTerm`!
  have hvElig : v ∈ eligiblePeers stP1 p := by
    unfold eligiblePeers
    have ⟨hvp', hvS⟩ := Finset.mem_erase.mp hvInSigned
    refine Finset.mem_erase.mpr ⟨hvp', Finset.mem_union.mpr (Or.inl ?_)⟩
    obtain ⟨c, hcS, hvC⟩ := mem_configurationMembers_iff.mp hvS
    exact mem_configurationMembers_iff.mpr ⟨c, (List.mem_filter.mp hcS).1, hvC⟩
  let stP2 := becomeAwareOfNewTerm stP1 stV.currentTerm
  have hran3 : (Model.Node.receive (Capabilities.record p) p v stP1 (.requestPreVoteResponse resp)).run {}
      = some (stP2, {}) := by
    unfold Model.Node.receive observeTerm updateTerm handleRequestPreVoteResponse
    dsimp only
    have hnotNot : Not (true = true /\ v ∉ eligiblePeers stP1 p) := fun ⟨_, h⟩ => h hvElig
    have hlt1 : stP1.currentTerm < resp.term := hlt
    have hnotPV : Not (stP2.role = Role.preVoteCandidate /\ resp.term = stP2.currentTerm /\ resp.voteGranted = true) := by
      intro ⟨hr, _⟩; simp [stP2, becomeAwareOfNewTerm] at hr
    rw [ite_eq_right_iff.mpr fun h => absurd h hnotNot]
    simp only [Message.term, hlt1, ite_true]
    rw [ite_eq_right_iff.mpr fun h => absurd h hnotPV]
    rfl
  have hstep3 := step_deliver_run (config := config) (nodes := nodes) hnodup2 henvRespIn hpMem2 hran3
  let s3 : Model.State := { nodes := replaceNode s2.nodes p stP2, network := removeOne envResp s2.network ++ [] }
  refine ⟨
    [.local p (.timeout .election), .deliver envReq, .deliver envResp],
    s3,
    stP2,
    Run.cons hstep1 (Run.cons hstep2 (Run.single hstep3)),
    mem_replaceNode_self hpMem2,
    ?_,
    rfl
  ⟩
  intro u stU hup
  constructor
  · intro hm
    rcases mem_replaceNode hm with ⟨rfl, _⟩ | ⟨_, hm2⟩
    · exact absurd rfl hup
    · rcases mem_replaceNode hm2 with ⟨rfl, rfl⟩ | ⟨_, hm1⟩
      · exact hvMem
      · rcases mem_replaceNode hm1 with ⟨rfl, _⟩ | ⟨_, hm0⟩
        · exact absurd rfl hup
        · exact hm0
  · intro hm
    have hm1 : (u, stU) ∈ s1.nodes := mem_replaceNode_other hup hm
    have hm2 : (u, stU) ∈ s2.nodes := by
      by_cases huv : u = v
      · subst huv
        have heq := mem_nodes_unique hnodup hm hvMem
        rw [heq]; exact mem_replaceNode_self hvMem1
      · exact mem_replaceNode_other huv hm1
    exact mem_replaceNode_other hup hm2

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

private theorem env_beq_false_of_target_ne {s1 s2 t1 t2 : NodeID} {m1 m2 : Message}
    (hne : t1 ≠ t2)
    : (({ source := s1, target := t1, payload := m1 } : Model.Envelope)
        == ({ source := s2, target := t2, payload := m2 } : Model.Envelope))
      = false := by
  simp [BEq.beq, instBEqEnvelope.beq]; intro _ h; exact absurd h hne

private theorem env_beq_false_of_source_ne {s1 s2 t1 t2 : NodeID} {m1 m2 : Message}
    (hne : s1 ≠ s2)
    : (({ source := s1, target := t1, payload := m1 } : Model.Envelope)
        == ({ source := s2, target := t2, payload := m2 } : Model.Envelope))
      = false := by
  simp [BEq.beq, instBEqEnvelope.beq]; intro h; exact absurd h hne

private theorem env_beq_false_of_payload_ne {e1 e2 : Model.Envelope}
    (hne : (e1.payload == e2.payload) = false)
    : (e1 == e2) = false := by
  cases e1; cases e2
  simp [BEq.beq, instBEqEnvelope.beq]
  intro _ _ hm; simp [hm] at hne

/-- Step 2a of a quorum election round: deliver `.requestPreVoteRequest` to every `v ∈ vs`. -/
private theorem deliver_prevote_reqs {config : Finset NodeID} {nodes : List NodeID}
    {p : NodeID} {T : Nat} {rvReq : RequestVoteRequest}
    (hreqTerm : rvReq.term = T)
    (vs : List NodeID)
    : forall (state : Model.State),
        (Model.transitionSystem config nodes).Reachable state
        -> vs.Nodup
        -> (forall v,
              v ∈ vs
              -> v ≠ p
                  /\ ({
                          source := p,
                          target := v,
                          payload := .requestPreVoteRequest rvReq
                        }
                        : Model.Envelope)
                      ∈ state.network
                  /\ exists stV,
                      (v, stV) ∈ state.nodes
                      /\ stV.currentTerm <= T
                      /\ voteLogUpToDate stV rvReq)
        -> exists actions mid,
            Run (Model.transitionSystem config nodes) state actions mid
            /\ (forall env,
                  env ∈ state.network
                  -> (env.payload == .requestPreVoteRequest rvReq) = false
                  -> env ∈ mid.network)
            /\ (forall u stU, u ∉ vs -> ((u, stU) ∈ mid.nodes <-> (u, stU) ∈ state.nodes))
            /\ (forall v,
                  v ∈ vs
                  -> ({
                            source := v,
                            target := p,
                            payload :=
                              .requestPreVoteResponse { term := T, voteGranted := true }
                          }
                          : Model.Envelope)
                        ∈ mid.network
                      /\ exists stV',
                          (v, stV') ∈ mid.nodes
                          /\ stV'.currentTerm = T
                          /\ voteLogUpToDate stV' rvReq
                          /\ exists stV0,
                              (v, stV0) ∈ state.nodes
                              /\ stV'.log = stV0.log
                              /\ stV'.commitIndex = stV0.commitIndex) := by
  induction vs with
  | nil =>
      intro state _ _ _
      exact ⟨[], state, Run.nil (system := Model.transitionSystem config nodes) state,
        fun _ h _ => h, fun _ _ _ => Iff.rfl, fun _ h => by cases h⟩
  | cons v tl ih =>
      intro state reach hnd hall
      have hnodup := (state_nodup_of_reachable reach).1
      obtain ⟨hvNotTl, htlNd⟩ := List.nodup_cons.mp hnd
      obtain ⟨hvp, henvIn, stV, hvMem, hvLe, hvUp⟩ := hall v List.mem_cons_self
      let envReq : Model.Envelope := { source := p, target := v, payload := .requestPreVoteRequest rvReq }
      let stV' := updateTerm stV T
      have hstV'Term : stV'.currentTerm = T := by
        dsimp only [stV']; unfold updateTerm
        by_cases hlt : stV.currentTerm < T
        · simp [hlt, becomeAwareOfNewTerm]
        · simp [hlt]; omega
      have hstV'Log : stV'.log = stV.log := by
        dsimp only [stV']; unfold updateTerm; split <;> rfl
      have hstV'Ci : stV'.commitIndex = stV.commitIndex := by
        dsimp only [stV']; unfold updateTerm; split <;> rfl
      let envResp : Model.Envelope :=
        { source := v, target := p, payload := .requestPreVoteResponse { term := T, voteGranted := true } }
      have hran : (Model.Node.receive (Capabilities.record v) v p stV (.requestPreVoteRequest rvReq)).run {}
          = some (stV', { outgoing := [envResp], notifications := [] }) := by
        have hup' : voteLogUpToDate stV' rvReq := by unfold voteLogUpToDate; rw [hstV'Log]; exact hvUp
        have hcond : rvReq.term = stV'.currentTerm /\ voteLogUpToDate stV' rvReq :=
          ⟨hreqTerm.trans hstV'Term.symm, hup'⟩
        have hobs : observeTerm stV (.requestPreVoteRequest rvReq) = stV' := by
          unfold observeTerm; simp only [Message.term, hreqTerm]; rfl
        unfold Model.Node.receive; dsimp only
        rw [ite_eq_right_iff.mpr (fun h => by cases h.1), hobs]
        unfold handleRequestPreVoteRequest; dsimp only
        rw [decide_eq_true hcond, hstV'Term]
        rfl
      have hstep := step_deliver_run (config := config) (nodes := nodes) hnodup henvIn hvMem hran
      let s1 : Model.State :=
        { nodes := replaceNode state.nodes v stV', network := removeOne envReq state.network ++ [envResp] }
      have hreach1 := Run.reachable reach (Run.single hstep)
      have hall1 : forall w, w ∈ tl -> w ≠ p
          /\ ({ source := p, target := w, payload := .requestPreVoteRequest rvReq } : Model.Envelope) ∈ s1.network
          /\ exists stW, (w, stW) ∈ s1.nodes /\ stW.currentTerm <= T /\ voteLogUpToDate stW rvReq := by
        intro w hw
        have hne : w ≠ v := fun heq => hvNotTl (heq ▸ hw)
        obtain ⟨hwp, hwe, stW, hwM, hwLe, hwUp⟩ := hall w (List.mem_cons_of_mem _ hw)
        refine ⟨hwp, List.mem_append_left _ (mem_removeOne_of_beq_false (env_beq_false_of_target_ne hne) hwe),
          stW, mem_replaceNode_other hne hwM, hwLe, hwUp⟩
      obtain ⟨acts, mid, hrun, hkeepNet, hother, hres⟩ := ih s1 hreach1 htlNd hall1
      refine ⟨.deliver envReq :: acts, mid, Run.cons hstep hrun, ?_, ?_, ?_⟩
      · intro env henv hnePay
        exact hkeepNet env (List.mem_append_left _ (mem_removeOne_of_beq_false (env_beq_false_of_payload_ne hnePay) henv)) hnePay
      · intro u stU huNot
        have hneV : u ≠ v := fun heq => huNot (heq ▸ List.mem_cons_self)
        have hnotTl : u ∉ tl := fun h => huNot (List.mem_cons_of_mem _ h)
        rw [hother u stU hnotTl]
        constructor
        · intro hm; rcases mem_replaceNode hm with ⟨rfl, _⟩ | ⟨_, old⟩
          · exact absurd rfl hneV
          · exact old
        · exact mem_replaceNode_other hneV
      · intro w hw
        rcases List.mem_cons.mp hw with rfl | htl
        · refine ⟨hkeepNet envResp (List.mem_append_right _ List.mem_cons_self) rfl,
            stV', (hother w stV' hvNotTl).mpr (mem_replaceNode_self hvMem), hstV'Term,
            by unfold voteLogUpToDate; rw [hstV'Log]; exact hvUp, stV, hvMem, hstV'Log, hstV'Ci⟩
        · obtain ⟨hnetW, stW', hmW', htW', hupW', stW0, hmW0, hlogW, hciW⟩ := hres w htl
          have hneV : w ≠ v := fun heq => hvNotTl (heq ▸ htl)
          have hmW0' : (w, stW0) ∈ state.nodes := by
            rcases mem_replaceNode hmW0 with ⟨rfl, _⟩ | ⟨_, old⟩
            · exact absurd rfl hneV
            · exact old
          exact ⟨hnetW, stW', hmW', htW', hupW', stW0, hmW0', hlogW, hciW⟩

/-- Step 2b of a quorum election round: deliver `.requestPreVoteResponse` from `vs` to `p` until
`p` transitions from `.preVoteCandidate` to `.candidate` (or all `vs` are delivered). -/
private theorem deliver_prevote_resps {config : Finset NodeID} {nodes : List NodeID}
    {p : NodeID} {T : Nat}
    (vs : List NodeID)
    : forall (state : Model.State) (stP : NodeState) (acc : Finset NodeID),
        (Model.transitionSystem config nodes).Reachable state
        -> vs.Nodup
        -> (p, stP) ∈ state.nodes
        -> stP.role = .preVoteCandidate
        -> stP.currentTerm = T
        -> stP.preVotesGranted = acc
        -> Not (hasQuorum stP.signedActiveConfigurations acc)
        -> Not (hasQuorum stP.signedActiveConfigurations {p})
        -> (forall v,
              v ∈ vs
              -> v ∈ eligiblePeers stP p
                  /\ ({
                          source := v,
                          target := p,
                          payload :=
                            .requestPreVoteResponse { term := T, voteGranted := true }
                        }
                        : Model.Envelope)
                      ∈ state.network)
        -> exists actions mid stP',
            Run (Model.transitionSystem config nodes) state actions mid
            /\ (p, stP') ∈ mid.nodes
            /\ (forall u stU, u ≠ p -> ((u, stU) ∈ mid.nodes <-> (u, stU) ∈ state.nodes))
            /\ ((stP'.role = .preVoteCandidate
                  /\ stP'.currentTerm = T
                  /\ stP'.log = stP.log
                  /\ stP'.commitIndex = stP.commitIndex
                  /\ stP'.retiredCommittedIndex = stP.retiredCommittedIndex
                  /\ stP'.preVotesGranted = acc ∪ vs.foldr insert ∅
                  /\ Not (hasQuorum stP'.signedActiveConfigurations stP'.preVotesGranted))
                \/ (stP'.role = .candidate
                    /\ stP'.currentTerm = T + 1
                    /\ stP'.log = stP.log
                    /\ stP'.commitIndex = stP.commitIndex
                    /\ stP'.retiredCommittedIndex = stP.retiredCommittedIndex
                    /\ stP'.votedFor = some p
                    /\ stP'.votesGranted = {p}
                    /\ forall d,
                        d ∈ stP.signedActiveMembers.erase p
                        -> ({
                                source := p,
                                target := d,
                                payload :=
                                  .requestVoteRequest (makeRequestVoteRequest stP')
                              }
                              : Model.Envelope)
                            ∈ mid.network)) := by
  induction vs with
  | nil =>
      intro state stP acc _ _ hpMem hrole hterm hacc hnoAcc _ _
      exact ⟨
        [],
        state,
        stP,
        Run.nil (system := Model.transitionSystem config nodes) state,
        hpMem,
        fun _ _ _ => Iff.rfl,
        Or.inl
          ⟨
            hrole,
            hterm,
            rfl,
            rfl,
            rfl,
            by rw [hacc]; apply Finset.ext; intro x; simp,
            hacc ▸ hnoAcc
          ⟩
      ⟩
  | cons v tl ih =>
      intro state stP acc reach hnd hpMem hrole hterm hacc _ hnoSolo hall
      have hnodup := (state_nodup_of_reachable reach).1
      obtain ⟨hvNotTl, htlNd⟩ := List.nodup_cons.mp hnd
      obtain ⟨hvElig, henvIn⟩ := hall v List.mem_cons_self
      let resp : RequestVoteResponse := { term := T, voteGranted := true }
      let envResp : Model.Envelope := { source := v, target := p, payload := .requestPreVoteResponse resp }
      let stP1 : NodeState := { stP with preVotesGranted := insert v acc }
      have hobs : observeTerm stP (.requestPreVoteResponse resp) = stP := by
        unfold observeTerm updateTerm; simp [Message.term, hterm, resp]
      have hnotIgn : Not (true = true /\ v ∉ eligiblePeers stP p) := fun ⟨_, h⟩ => h hvElig
      have hcond : stP.role = .preVoteCandidate /\ resp.term = stP.currentTerm /\ resp.voteGranted = true :=
        ⟨hrole, hterm.symm, rfl⟩
      by_cases hq : hasQuorum stP1.signedActiveConfigurations stP1.preVotesGranted
      · -- Quorum reached! `handleRequestPreVoteResponse` calls `becomeCandidate`!
        let cand : NodeState :=
          { stP1 with
              role := .candidate
              currentTerm := T + 1
              votedFor := some p
              primaryKnown := false
              votesGranted := {p}
              preVotesGranted := ∅ }
        let outList := (cand.signedActiveMembers.erase p).sort.map fun d =>
          ({ source := p, target := d, payload := .requestVoteRequest (makeRequestVoteRequest cand) } : Model.Envelope)
        have hran : (Model.Node.receive (Capabilities.record p) p v stP (.requestPreVoteResponse resp)).run {}
            = some (cand, { outgoing := outList, notifications := [] }) := by
          unfold Model.Node.receive handleRequestPreVoteResponse
          dsimp only
          rw [ite_eq_right_iff.mpr fun h => absurd h hnotIgn]
          rw [hobs]
          rw [ite_eq_left_iff.mpr fun h => absurd hcond h]
          simp only [hacc]
          rw [ite_eq_left_iff.mpr fun h => absurd hq h]
          have hbc := becomeCandidate_run_no_solo (self := p) (state := stP1) hnoSolo {}
          simpa [cand, stP1, hterm, outList] using hbc
        have hstep := step_deliver_run (config := config) (nodes := nodes) hnodup henvIn hpMem hran
        let s1 : Model.State :=
          { nodes := replaceNode state.nodes p cand, network := removeOne envResp state.network ++ outList }
        refine ⟨[.deliver envResp], s1, cand, Run.single hstep, mem_replaceNode_self hpMem, ?_, Or.inr ?_⟩
        · intro u stU hup
          constructor
          · intro hm; rcases mem_replaceNode hm with ⟨rfl, _⟩ | ⟨_, old⟩
            · exact absurd rfl hup
            · exact old
          · exact mem_replaceNode_other hup
        · refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, fun d hd => ?_⟩
          refine List.mem_append_right _ (List.mem_map.mpr ⟨d, ?_, rfl⟩)
          exact Finset.mem_sort.mpr hd
      · -- Not yet quorum: `p` stays `.preVoteCandidate` with `preVotesGranted := insert v acc`
        have hran : (Model.Node.receive (Capabilities.record p) p v stP (.requestPreVoteResponse resp)).run {}
            = some (stP1, {}) := by
          unfold Model.Node.receive handleRequestPreVoteResponse
          dsimp only
          rw [ite_eq_right_iff.mpr fun h => absurd h hnotIgn]
          rw [hobs]
          rw [ite_eq_left_iff.mpr fun h => absurd hcond h]
          simp only [hacc]
          rw [ite_eq_right_iff.mpr fun h => absurd h hq]
          rfl
        have hstep := step_deliver_run (config := config) (nodes := nodes) hnodup henvIn hpMem hran
        let s1 : Model.State :=
          { nodes := replaceNode state.nodes p stP1, network := removeOne envResp state.network ++ [] }
        have hreach1 := Run.reachable reach (Run.single hstep)
        have hall1 : forall w, w ∈ tl -> w ∈ eligiblePeers stP1 p
            /\ ({ source := w, target := p,
                  payload := .requestPreVoteResponse { term := T, voteGranted := true } } : Model.Envelope) ∈ s1.network := by
          intro w hw
          have hne : w ≠ v := fun heq => hvNotTl (heq ▸ hw)
          obtain ⟨hwEl, hwEnv⟩ := hall w (List.mem_cons_of_mem _ hw)
          exact ⟨hwEl, List.mem_append_left _ (mem_removeOne_of_beq_false (env_beq_false_of_source_ne hne) hwEnv)⟩
        obtain ⟨acts, mid, stP', hrun, hpMem', hother, hres⟩ :=
          ih s1 stP1 (insert v acc) hreach1 htlNd (mem_replaceNode_self hpMem) hrole hterm rfl hq hnoSolo hall1
        refine ⟨.deliver envResp :: acts, mid, stP', Run.cons hstep hrun, hpMem', ?_, ?_⟩
        · intro u stU hup
          rw [hother u stU hup]
          constructor
          · intro hm; rcases mem_replaceNode hm with ⟨rfl, _⟩ | ⟨_, old⟩
            · exact absurd rfl hup
            · exact old
          · exact mem_replaceNode_other hup
        · rcases hres with ⟨h1, h2, h3, h4, h5, h6, h7⟩ | hcand
          · left
            refine ⟨h1, h2, h3, h4, h5, ?_, h7⟩
            rw [h6]; apply Finset.ext; intro x; simp only [List.foldr_cons, Finset.mem_union, Finset.mem_insert]
            grind
          · exact Or.inr hcand

/-- Step 3a of a quorum election round: deliver `.requestVoteRequest` (term `T + 1`) to every `v ∈ vs`. -/
private theorem deliver_vote_reqs {config : Finset NodeID} {nodes : List NodeID}
    {p : NodeID} {T : Nat} {rvReq : RequestVoteRequest}
    (hreqTerm : rvReq.term = T + 1)
    (vs : List NodeID)
    : forall (state : Model.State),
        (Model.transitionSystem config nodes).Reachable state
        -> vs.Nodup
        -> (forall v,
              v ∈ vs
              -> v ≠ p
                  /\ ({ source := p, target := v, payload := .requestVoteRequest rvReq }
                        : Model.Envelope)
                      ∈ state.network
                  /\ exists stV,
                      (v, stV) ∈ state.nodes
                      /\ stV.currentTerm = T
                      /\ voteLogUpToDate stV rvReq)
        -> exists actions mid,
            Run (Model.transitionSystem config nodes) state actions mid
            /\ (forall env,
                  env ∈ state.network
                  -> (env.payload == .requestVoteRequest rvReq) = false
                  -> env ∈ mid.network)
            /\ (forall u stU, u ∉ vs -> ((u, stU) ∈ mid.nodes <-> (u, stU) ∈ state.nodes))
            /\ (forall v,
                  v ∈ vs
                  -> ({
                            source := v,
                            target := p,
                            payload :=
                              .requestVoteResponse { term := T + 1, voteGranted := true }
                          }
                          : Model.Envelope)
                        ∈ mid.network
                      /\ exists stV',
                          (v, stV') ∈ mid.nodes
                          /\ stV'.currentTerm = T + 1
                          /\ stV'.isNewFollower = true
                          /\ voteLogUpToDate stV' rvReq
                          /\ exists stV0,
                              (v, stV0) ∈ state.nodes
                              /\ stV'.log = stV0.log
                              /\ stV'.commitIndex = stV0.commitIndex) := by
  induction vs with
  | nil =>
      intro state _ _ _
      exact ⟨[], state, Run.nil (system := Model.transitionSystem config nodes) state,
        fun _ h _ => h, fun _ _ _ => Iff.rfl, fun _ h => by cases h⟩
  | cons v tl ih =>
      intro state reach hnd hall
      have hnodup := (state_nodup_of_reachable reach).1
      obtain ⟨hvNotTl, htlNd⟩ := List.nodup_cons.mp hnd
      obtain ⟨hvp, henvIn, stV, hvMem, hvT, hvUp⟩ := hall v List.mem_cons_self
      let envReq : Model.Envelope := { source := p, target := v, payload := .requestVoteRequest rvReq }
      let stV1 := becomeAwareOfNewTerm stV (T + 1)
      let stV' : NodeState := { stV1 with votedFor := some p }
      let envResp : Model.Envelope :=
        { source := v, target := p, payload := .requestVoteResponse { term := T + 1, voteGranted := true } }
      have hneT : stV.currentTerm ≠ T + 1 := by omega
      have hvf1 : stV1.votedFor = none := by simp [stV1, becomeAwareOfNewTerm, hneT]
      have hran : (Model.Node.receive (Capabilities.record v) v p stV (.requestVoteRequest rvReq)).run {}
          = some (stV', { outgoing := [envResp], notifications := [] }) := by
        have hlt : stV.currentTerm < T + 1 := by omega
        have hup1 : voteLogUpToDate stV1 rvReq := hvUp
        have hcond : rvReq.term = stV1.currentTerm /\ voteLogUpToDate stV1 rvReq
            /\ !stV1.primaryKnown /\ (stV1.votedFor = none \/ stV1.votedFor = some p) :=
          ⟨hreqTerm, hup1, rfl, Or.inl hvf1⟩
        have hobs : observeTerm stV (.requestVoteRequest rvReq) = stV1 := by
          unfold observeTerm updateTerm; simp [Message.term, hreqTerm, hlt, stV1]
        unfold Model.Node.receive; dsimp only
        rw [ite_eq_right_iff.mpr (fun h => by cases h.1), hobs]
        unfold handleRequestVoteRequest; dsimp only
        rw [decide_eq_true hcond]
        rfl
      have hstep := step_deliver_run (config := config) (nodes := nodes) hnodup henvIn hvMem hran
      let s1 : Model.State :=
        { nodes := replaceNode state.nodes v stV', network := removeOne envReq state.network ++ [envResp] }
      have hreach1 := Run.reachable reach (Run.single hstep)
      have hall1 : forall w, w ∈ tl -> w ≠ p
          /\ ({ source := p, target := w, payload := .requestVoteRequest rvReq } : Model.Envelope) ∈ s1.network
          /\ exists stW, (w, stW) ∈ s1.nodes /\ stW.currentTerm = T /\ voteLogUpToDate stW rvReq := by
        intro w hw
        have hne : w ≠ v := fun heq => hvNotTl (heq ▸ hw)
        obtain ⟨hwp, hwe, stW, hwM, hwT, hwUp⟩ := hall w (List.mem_cons_of_mem _ hw)
        refine ⟨hwp, List.mem_append_left _ (mem_removeOne_of_beq_false (env_beq_false_of_target_ne hne) hwe),
          stW, mem_replaceNode_other hne hwM, hwT, hwUp⟩
      obtain ⟨acts, mid, hrun, hkeepNet, hother, hres⟩ := ih s1 hreach1 htlNd hall1
      refine ⟨.deliver envReq :: acts, mid, Run.cons hstep hrun, ?_, ?_, ?_⟩
      · intro env henv hnePay
        exact hkeepNet env (List.mem_append_left _ (mem_removeOne_of_beq_false (env_beq_false_of_payload_ne hnePay) henv)) hnePay
      · intro u stU huNot
        have hneV : u ≠ v := fun heq => huNot (heq ▸ List.mem_cons_self)
        have hnotTl : u ∉ tl := fun h => huNot (List.mem_cons_of_mem _ h)
        rw [hother u stU hnotTl]
        constructor
        · intro hm; rcases mem_replaceNode hm with ⟨rfl, _⟩ | ⟨_, old⟩
          · exact absurd rfl hneV
          · exact old
        · exact mem_replaceNode_other hneV
      · intro w hw
        rcases List.mem_cons.mp hw with rfl | htl
        · refine ⟨hkeepNet envResp (List.mem_append_right _ List.mem_cons_self) rfl,
            stV', (hother w stV' hvNotTl).mpr (mem_replaceNode_self hvMem), rfl, rfl,
            hvUp, stV, hvMem, rfl, rfl⟩
        · obtain ⟨hnetW, stW', hmW', htW', hnfW', hupW', stW0, hmW0, hlogW, hciW⟩ := hres w htl
          have hneV : w ≠ v := fun heq => hvNotTl (heq ▸ htl)
          have hmW0' : (w, stW0) ∈ state.nodes := by
            rcases mem_replaceNode hmW0 with ⟨rfl, _⟩ | ⟨_, old⟩
            · exact absurd rfl hneV
            · exact old
          exact ⟨hnetW, stW', hmW', htW', hnfW', hupW', stW0, hmW0', hlogW, hciW⟩

/-- Step 3b of a quorum election round: deliver `.requestVoteResponse` from `vs` to `p` until
`p` transitions from `.candidate` to `.primary` (at `primaryState` since `p.log` has no term-`T+1` sig). -/
private theorem deliver_vote_resps {config : Finset NodeID} {nodes : List NodeID}
    {p : NodeID} {T : Nat}
    (vs : List NodeID)
    : forall (state : Model.State) (stP : NodeState) (acc : Finset NodeID),
        (Model.transitionSystem config nodes).Reachable state
        -> vs.Nodup
        -> (p, stP) ∈ state.nodes
        -> stP.role = .candidate
        -> stP.currentTerm = T + 1
        -> stP.votesGranted = acc
        -> Not (hasQuorum stP.signedActiveConfigurations acc)
        -> Not (stP.isRetiredCommitted p)
        -> (forall e, e ∈ stP.log -> e.term < T + 1)
        -> (forall v,
              v ∈ vs
              -> v ∈ eligiblePeers stP p
                  /\ ({
                          source := v,
                          target := p,
                          payload :=
                            .requestVoteResponse { term := T + 1, voteGranted := true }
                        }
                        : Model.Envelope)
                      ∈ state.network)
        -> exists actions mid stP',
            Run (Model.transitionSystem config nodes) state actions mid
            /\ (p, stP') ∈ mid.nodes
            /\ (forall u stU, u ≠ p -> ((u, stU) ∈ mid.nodes <-> (u, stU) ∈ state.nodes))
            /\ ((stP'.role = .candidate
                  /\ stP'.currentTerm = T + 1
                  /\ stP'.log = stP.log
                  /\ stP'.commitIndex = stP.commitIndex
                  /\ stP'.retiredCommittedIndex = stP.retiredCommittedIndex
                  /\ stP'.votesGranted = acc ∪ vs.foldr insert ∅
                  /\ Not (hasQuorum stP'.signedActiveConfigurations stP'.votesGranted))
                \/ stP'
                    = primaryState { stP with votesGranted := stP'.votesGranted }) := by
  induction vs with
  | nil =>
      intro state stP acc _ _ hpMem hrole hterm hacc hnoAcc _ _ _
      exact ⟨
        [],
        state,
        stP,
        Run.nil (system := Model.transitionSystem config nodes) state,
        hpMem,
        fun _ _ _ => Iff.rfl,
        Or.inl
          ⟨
            hrole,
            hterm,
            rfl,
            rfl,
            rfl,
            by rw [hacc]; apply Finset.ext; intro x; simp,
            hacc ▸ hnoAcc
          ⟩
      ⟩
  | cons v tl ih =>
      intro state stP acc reach hnd hpMem hrole hterm hacc _ hnotRet hterms hall
      have hnodup := (state_nodup_of_reachable reach).1
      obtain ⟨hvNotTl, htlNd⟩ := List.nodup_cons.mp hnd
      obtain ⟨hvElig, henvIn⟩ := hall v List.mem_cons_self
      let resp : RequestVoteResponse := { term := T + 1, voteGranted := true }
      let envResp : Model.Envelope := { source := v, target := p, payload := .requestVoteResponse resp }
      let stP1 : NodeState := { stP with votesGranted := insert v acc }
      have hobs : observeTerm stP (.requestVoteResponse resp) = stP := by
        unfold observeTerm updateTerm; simp [Message.term, hterm, resp]
      have hnotIgn : Not (true = true /\ v ∉ eligiblePeers stP p) := fun ⟨_, h⟩ => h hvElig
      have hcond : stP.role = .candidate /\ resp.term = stP.currentTerm /\ resp.voteGranted = true :=
        ⟨hrole, hterm.symm, rfl⟩
      by_cases hq : hasQuorum stP1.signedActiveConfigurations stP1.votesGranted
      · have hnoSig : forall i, (primaryState stP1).commitIndex < i -> i <= (primaryState stP1).log.length ->
            isSignatureAt (primaryState stP1).log i = true ->
            termAt (primaryState stP1).log i ≠ (primaryState stP1).currentTerm := by
          apply no_term_sig_of_gt_all
          intro e he
          have hsub : (primaryState stP1).log <+: stP.log := by
            unfold primaryState; dsimp only; split
            · exact List.take_prefix _ _
            · exact List.prefix_refl _
          have hct : (primaryState stP1).currentTerm = T + 1 := hterm
          rw [hct]; exact hterms e (hsub.subset he)
        obtain ⟨newOut, hbp⟩ := becomePrimary_run_of_no_term_sig (self := p) hnoSig {}
        have hnotRet1 : Not (stP1.isRetiredCommitted p) := hnotRet
        have helCond : stP1.role = .candidate /\ hasQuorum stP1.signedActiveConfigurations stP1.votesGranted
            /\ Not (stP1.isRetiredCommitted p) := ⟨hrole, hq, hnotRet1⟩
        have hran : (Model.Node.receive (Capabilities.record p) p v stP (.requestVoteResponse resp)).run {}
            = some (primaryState stP1, { outgoing := newOut, notifications := [] }) := by
          unfold Model.Node.receive handleRequestVoteResponse electIfQuorum
          dsimp only
          rw [ite_eq_right_iff.mpr fun h => absurd h hnotIgn]
          rw [hobs]
          rw [ite_eq_left_iff.mpr fun h => absurd hcond h]
          simp only [hacc]
          rw [ite_eq_left_iff.mpr fun h => absurd helCond h]
          simpa using hbp
        have hstep := step_deliver_run (config := config) (nodes := nodes) hnodup henvIn hpMem hran
        let s1 : Model.State :=
          { nodes := replaceNode state.nodes p (primaryState stP1),
            network := removeOne envResp state.network ++ newOut }
        refine ⟨[.deliver envResp], s1, primaryState stP1, Run.single hstep, mem_replaceNode_self hpMem, ?_, Or.inr rfl⟩
        intro u stU hup
        constructor
        · intro hm; rcases mem_replaceNode hm with ⟨rfl, _⟩ | ⟨_, old⟩
          · exact absurd rfl hup
          · exact old
        · exact mem_replaceNode_other hup
      · have hnotEl : Not (stP1.role = .candidate /\ hasQuorum stP1.signedActiveConfigurations stP1.votesGranted
            /\ Not (stP1.isRetiredCommitted p)) := fun ⟨_, h1, _⟩ => hq h1
        have hran : (Model.Node.receive (Capabilities.record p) p v stP (.requestVoteResponse resp)).run {}
            = some (stP1, {}) := by
          unfold Model.Node.receive handleRequestVoteResponse electIfQuorum
          dsimp only
          rw [ite_eq_right_iff.mpr fun h => absurd h hnotIgn]
          rw [hobs]
          rw [ite_eq_left_iff.mpr fun h => absurd hcond h]
          simp only [hacc]
          rw [ite_eq_right_iff.mpr fun h => absurd h hnotEl]
          rfl
        have hstep := step_deliver_run (config := config) (nodes := nodes) hnodup henvIn hpMem hran
        let s1 : Model.State :=
          { nodes := replaceNode state.nodes p stP1, network := removeOne envResp state.network ++ [] }
        have hreach1 := Run.reachable reach (Run.single hstep)
        have hall1 : forall w, w ∈ tl -> w ∈ eligiblePeers stP1 p
            /\ ({ source := w, target := p,
                  payload := .requestVoteResponse { term := T + 1, voteGranted := true } } : Model.Envelope) ∈ s1.network := by
          intro w hw
          have hne : w ≠ v := fun heq => hvNotTl (heq ▸ hw)
          obtain ⟨hwEl, hwEnv⟩ := hall w (List.mem_cons_of_mem _ hw)
          exact ⟨hwEl, List.mem_append_left _ (mem_removeOne_of_beq_false (env_beq_false_of_source_ne hne) hwEnv)⟩
        obtain ⟨acts, mid, stP', hrun, hpMem', hother, hres⟩ :=
          ih s1 stP1 (insert v acc) hreach1 htlNd (mem_replaceNode_self hpMem) hrole hterm rfl hq hnotRet hterms hall1
        refine ⟨.deliver envResp :: acts, mid, stP', Run.cons hstep hrun, hpMem', ?_, ?_⟩
        · intro u stU hup
          rw [hother u stU hup]
          constructor
          · intro hm; rcases mem_replaceNode hm with ⟨rfl, _⟩ | ⟨_, old⟩
            · exact absurd rfl hup
            · exact old
          · exact mem_replaceNode_other hup
        · rcases hres with ⟨h1, h2, h3, h4, h5, h6, h7⟩ | hprim
          · left
            refine ⟨h1, h2, h3, h4, h5, ?_, h7⟩
            rw [h6]; apply Finset.ext; intro x; simp only [List.foldr_cons, Finset.mem_union, Finset.mem_insert]
            grind
          · exact Or.inr (by simpa [stP1] using hprim)

private theorem mem_foldr_insert (xs : List NodeID) (x : NodeID)
    : x ∈ xs.foldr insert (∅ : Finset NodeID) <-> x ∈ xs := by
  induction xs with
  | nil => simp
  | cons hd tl ih =>
      simp only [List.foldr_cons, Finset.mem_insert, List.mem_cons, ih]

/-- One full quorum election round (for `Not (hasQuorum stP.signedActiveConfigurations {p})`),
advancing `p` from `canStartElection stP p` at term `T >= max_{v ∈ V} stV.currentTerm` to
`.primary` at term `T + 1`, with every `v ∈ V.erase p` at term `T + 1` and `isNewFollower = true`,
and every node outside `V ∪ {p}` untouched. -/
private theorem quorum_election_round {config : Finset NodeID} {nodes : List NodeID}
    {state : Model.State} {p : NodeID} {stP : NodeState} {V : Finset NodeID}
    (reach : (Model.transitionSystem config nodes).Reachable state)
    (hpMem : (p, stP) ∈ state.nodes)
    (hcan : canStartElection stP p)
    (hnoSolo : Not (hasQuorum stP.signedActiveConfigurations {p}))
    (hquorum : hasQuorum stP.signedActiveConfigurations V)
    (hVsub : V ⊆ stP.signedActiveMembers)
    (hVterms
      : forall v,
          v ∈ V.erase p
          -> exists stV,
              (v, stV) ∈ state.nodes
              /\ stV.currentTerm <= stP.currentTerm
              /\ voteLogUpToDate stV (makeRequestVoteRequest stP))
    : exists actions mid stP',
        Run (Model.transitionSystem config nodes) state actions mid
        /\ (p, stP') ∈ mid.nodes
        /\ stP'.role = .primary
        /\ stP'.currentTerm = stP.currentTerm + 1
        /\ stP'.log = (primaryState stP).log
        /\ stP'.commitIndex = stP.commitIndex
        /\ stP'.retiredCommittedIndex = stP.retiredCommittedIndex
        /\ stP'.sentIndex = (fun _ => stP'.log.length)
        /\ stP'.matchIndex = (fun _ => 0)
        /\ (forall u stU,
              u ≠ p -> u ∉ V.erase p -> ((u, stU) ∈ mid.nodes <-> (u, stU) ∈ state.nodes))
        /\ (forall v,
              v ∈ V.erase p
              -> exists stV' stV0,
                  (v, stV') ∈ mid.nodes
                  /\ (v, stV0) ∈ state.nodes
                  /\ stV'.currentTerm = stP.currentTerm + 1
                  /\ stV'.isNewFollower = true
                  /\ stV'.log = stV0.log
                  /\ stV'.commitIndex = stV0.commitIndex) := by
  have hnodup := (state_nodup_of_reachable reach).1
  have htermsP := terms_lt_succ_of_reachable reach hpMem
  let T := stP.currentTerm
  let vs := (V.erase p).sort
  have hvsNd : vs.Nodup := Finset.nodup_of_sorted (V.erase p).sorted
  have hvsMem : forall v, v ∈ vs <-> v ∈ V.erase p := fun v => Finset.mem_sort
  -- Step 1: `p` runs `.timeout .election` -> `.preVoteCandidate` at `T`
  let stP1 : NodeState := { stP with role := .preVoteCandidate, primaryKnown := false, preVotesGranted := {p} }
  let rv1 := makeRequestVoteRequest stP1
  let out1 := (stP1.signedActiveMembers.erase p).sort.map fun d =>
    ({ source := p, target := d, payload := .requestPreVoteRequest rv1 } : Model.Envelope)
  have hran1 : (Model.Node.act (Capabilities.record p) p stP (.timeout .election)).run {}
      = some (stP1, { outgoing := out1, notifications := [] }) := by
    unfold Model.Node.act startElection becomePreVoteCandidate
    unfold guard
    rw [ite_eq_left_iff.mpr fun h => absurd hcan h]
    simp only [pure_bind]
    have hns : Not (hasQuorum stP1.signedActiveConfigurations {p}) := hnoSolo
    rw [ite_eq_right_iff.mpr fun h => absurd h hns]
    have hb := broadcastToOthers_run p stP1 (.requestPreVoteRequest rv1) {}
    simp only [bind, StateT.bind, StateT.run, pure, StateT.pure] at hb ⊢
    rw [hb]; rfl
  have hstep1 := step_local_run (config := config) (nodes := nodes) hnodup hpMem (fun _ h => by cases h) hran1
  let s1 : Model.State := { nodes := replaceNode state.nodes p stP1, network := state.network ++ out1 }
  have hreach1 := Run.reachable reach (Run.single hstep1)
  have hreq1 : forall v, v ∈ vs -> v ≠ p
      /\ ({ source := p, target := v, payload := .requestPreVoteRequest rv1 } : Model.Envelope) ∈ s1.network
      /\ exists stV, (v, stV) ∈ s1.nodes /\ stV.currentTerm <= T /\ voteLogUpToDate stV rv1 := by
    intro v hv
    have hvErase := (hvsMem v).mp hv
    have ⟨hvp, hvV⟩ := Finset.mem_erase.mp hvErase
    obtain ⟨stV, hvM, hvLe, hvUp⟩ := hVterms v hvErase
    refine ⟨hvp, List.mem_append_right _ (List.mem_map.mpr ⟨v, Finset.mem_sort.mpr (Finset.mem_erase.mpr ⟨hvp, hVsub hvV⟩), rfl⟩),
      stV, mem_replaceNode_other hvp hvM, hvLe, hvUp⟩
  -- Step 2: deliver pre-vote requests to `vs`
  obtain ⟨acts2, s2, hrun2, _, hother2, hres2⟩ := deliver_prevote_reqs (p := p) (T := T) rfl vs s1 hreach1 hvsNd hreq1
  have hreach2 := Run.reachable hreach1 hrun2
  have hpNotVs : p ∉ vs := fun h => (Finset.mem_erase.mp ((hvsMem p).mp h)).1 rfl
  have hpMem2 : (p, stP1) ∈ s2.nodes := (hother2 p stP1 hpNotVs).mpr (mem_replaceNode_self hpMem)
  -- Step 3: deliver pre-vote responses from `vs` to `p`
  have hresp2 : forall v, v ∈ vs -> v ∈ eligiblePeers stP1 p
      /\ ({ source := v, target := p,
            payload := .requestPreVoteResponse { term := T, voteGranted := true } } : Model.Envelope) ∈ s2.network := by
    intro v hv
    have hvErase := (hvsMem v).mp hv
    have ⟨hvp, hvV⟩ := Finset.mem_erase.mp hvErase
    refine ⟨?_, (hres2 v hv).1⟩
    unfold eligiblePeers
    refine Finset.mem_erase.mpr ⟨hvp, Finset.mem_union.mpr (Or.inl ?_)⟩
    obtain ⟨c, hcS, hvC⟩ := mem_configurationMembers_iff.mp (hVsub hvV)
    exact mem_configurationMembers_iff.mpr ⟨c, (List.mem_filter.mp hcS).1, hvC⟩
  obtain ⟨acts3, s3, stP3, hrun3, hpMem3, hother3, hres3⟩ :=
    deliver_prevote_resps vs s2 stP1 {p} hreach2 hvsNd hpMem2 rfl rfl rfl hnoSolo hnoSolo hresp2
  have hVsubUnion : V ⊆ ({p} : Finset NodeID) ∪ vs.foldr insert ∅ := by
    intro x hx
    by_cases hxp : x = p
    · subst hxp; exact Finset.mem_union.mpr (Or.inl (Finset.mem_singleton.mpr rfl))
    · refine Finset.mem_union.mpr (Or.inr ((mem_foldr_insert vs x).mpr ((hvsMem x).mpr (Finset.mem_erase.mpr ⟨hxp, hx⟩))))
  have hcand3 : stP3.role = .candidate /\ stP3.currentTerm = T + 1
      /\ stP3.log = stP.log /\ stP3.commitIndex = stP.commitIndex
      /\ stP3.retiredCommittedIndex = stP.retiredCommittedIndex
      /\ stP3.votedFor = some p /\ stP3.votesGranted = {p}
      /\ forall d, d ∈ stP.signedActiveMembers.erase p ->
          ({ source := p, target := d,
             payload := .requestVoteRequest (makeRequestVoteRequest stP3) } : Model.Envelope) ∈ s3.network := by
    rcases hres3 with ⟨_, _, hlog3, hci3, _, hpv3, hnoQ3⟩ | hcand
    · exfalso
      have hcfgEq : stP3.signedActiveConfigurations = stP.signedActiveConfigurations := by
        unfold NodeState.signedActiveConfigurations NodeState.activeConfigurations
        rw [hlog3, hci3]
      rw [hcfgEq, hpv3] at hnoQ3
      exact hnoQ3 (hasQuorum_mono hVsubUnion hquorum)
    · exact hcand
  obtain ⟨hrole3, hterm3, hlog3, hci3, hret3, _, hvotes3, hrvQueued⟩ := hcand3
  have hreach3 := Run.reachable hreach2 hrun3
  -- Step 4: deliver regular `.requestVoteRequest` (term `T + 1`) to `vs`
  let rv3 := makeRequestVoteRequest stP3
  have hrv3Term : rv3.term = T + 1 := hterm3
  have hrv3Req : forall v, v ∈ vs -> v ≠ p
      /\ ({ source := p, target := v, payload := .requestVoteRequest rv3 } : Model.Envelope) ∈ s3.network
      /\ exists stV, (v, stV) ∈ s3.nodes /\ stV.currentTerm = T /\ voteLogUpToDate stV rv3 := by
    intro v hv
    have hvErase := (hvsMem v).mp hv
    have ⟨hvp, hvV⟩ := Finset.mem_erase.mp hvErase
    obtain ⟨_, stV2, hmV2, htV2, hupV2, _⟩ := hres2 v hv
    refine ⟨hvp, hrvQueued v (Finset.mem_erase.mpr ⟨hvp, hVsub hvV⟩),
      stV2, (hother3 v stV2 hvp).mpr hmV2, htV2, ?_⟩
    dsimp only [rv3, rv1] at hupV2 ⊢
    unfold voteLogUpToDate makeRequestVoteRequest lastCommittableTerm lastCommittableIndex at hupV2 ⊢
    rw [hlog3, hci3]; exact hupV2
  obtain ⟨acts4, s4, hrun4, _, hother4, hres4⟩ := deliver_vote_reqs (p := p) (T := T) hrv3Term vs s3 hreach3 hvsNd hrv3Req
  have hreach4 := Run.reachable hreach3 hrun4
  have hpMem4 : (p, stP3) ∈ s4.nodes := (hother4 p stP3 hpNotVs).mpr hpMem3
  -- Step 5: deliver `.requestVoteResponse` from `vs` to `p`
  have hresp4 : forall v, v ∈ vs -> v ∈ eligiblePeers stP3 p
      /\ ({ source := v, target := p,
            payload := .requestVoteResponse { term := T + 1, voteGranted := true } } : Model.Envelope) ∈ s4.network := by
    intro v hv
    have hvErase := (hvsMem v).mp hv
    have ⟨hvp, hvV⟩ := Finset.mem_erase.mp hvErase
    refine ⟨?_, (hres4 v hv).1⟩
    unfold eligiblePeers NodeState.activeMembers NodeState.activeConfigurations
    rw [hlog3, hci3]
    refine Finset.mem_erase.mpr ⟨hvp, Finset.mem_union.mpr (Or.inl ?_)⟩
    obtain ⟨c, hcS, hvC⟩ := mem_configurationMembers_iff.mp (hVsub hvV)
    exact mem_configurationMembers_iff.mpr ⟨c, (List.mem_filter.mp hcS).1, hvC⟩
  have hnotRet3 : Not (stP3.isRetiredCommitted p) := by
    have hnone := retiredCommittedIndex_none_of_not_retired reach hpMem hcan.2.2
    intro hret; have hs := Deadlock.Local.latch_of_retired hret; simp [hret3, hnone] at hs
  have hnoSolo3 : Not (hasQuorum stP3.signedActiveConfigurations {p}) := by
    unfold NodeState.signedActiveConfigurations NodeState.activeConfigurations
    rw [hlog3, hci3]; exact hnoSolo
  obtain ⟨acts5, s5, stP5, hrun5, hpMem5, hother5, hres5⟩ :=
    deliver_vote_resps vs s4 stP3 {p} hreach4 hvsNd hpMem4 hrole3 hterm3 hvotes3 hnoSolo3 hnotRet3 (hlog3 ▸ htermsP) hresp4
  have hprim5 : stP5 = primaryState { stP3 with votesGranted := stP5.votesGranted } := by
    rcases hres5 with ⟨_, _, hlog5, hci5, _, hvg5, hnoQ5⟩ | hprim
    · exfalso
      have hcfgEq : stP5.signedActiveConfigurations = stP.signedActiveConfigurations := by
        unfold NodeState.signedActiveConfigurations NodeState.activeConfigurations
        rw [hlog5, hci5, hlog3, hci3]
      rw [hcfgEq, hvg5] at hnoQ5
      exact hnoQ5 (hasQuorum_mono hVsubUnion hquorum)
    · exact hprim
  have hrunAll := Run.cons hstep1 (Run.trans hrun2 (Run.trans hrun3 (Run.trans hrun4 hrun5)))
  refine ⟨_, s5, stP5, hrunAll, hpMem5, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [hprim5]; rfl
  · rw [hprim5]; exact hterm3
  · rw [hprim5]; unfold primaryState lastCommittableIndex; dsimp only; rw [hlog3, hci3]
  · rw [hprim5]; exact hci3
  · rw [hprim5]; exact hret3
  · rw [hprim5]; rfl
  · rw [hprim5]; rfl
  · intro u stU hup huNotErase
    have huNotVs : u ∉ vs := fun h => huNotErase ((hvsMem u).mp h)
    rw [hother5 u stU hup, hother4 u stU huNotVs, hother3 u stU hup, hother2 u stU huNotVs]
    constructor
    · intro hm; rcases mem_replaceNode hm with ⟨rfl, _⟩ | ⟨_, old⟩
      · exact absurd rfl hup
      · exact old
    · exact mem_replaceNode_other hup
  · intro v hvErase
    have hvVs : v ∈ vs := (hvsMem v).mpr hvErase
    have hvp : v ≠ p := (Finset.mem_erase.mp hvErase).1
    obtain ⟨_, stV4, hmV4, htV4, hnfV4, _, stV3, hmV3, hlog4, hci4⟩ := hres4 v hvVs
    obtain ⟨_, stV2, hmV2, _, _, stV1, hmV1, hlog2, hci2⟩ := hres2 v hvVs
    have hmV3' : (v, stV3) ∈ s2.nodes := (hother3 v stV3 hvp).mp hmV3
    have heq23 : stV3 = stV2 := mem_nodes_unique (state_nodup_of_reachable hreach2).1 hmV3' hmV2
    have hmV1' : (v, stV1) ∈ state.nodes := by
      rcases mem_replaceNode hmV1 with ⟨rfl, _⟩ | ⟨_, old⟩
      · exact absurd rfl hvp
      · exact old
    exact ⟨stV4, stV1, (hother5 v stV4 hvp).mpr hmV4, hmV1', htV4, hnfV4,
      hlog4.trans (heq23 ▸ hlog2), hci4.trans (heq23 ▸ hci2)⟩

/-- One solo self-election step when `{p}` already forms a quorum of `signedActiveConfigurations`. -/
private theorem solo_election_round {config : Finset NodeID} {nodes : List NodeID}
    {state : Model.State} {p : NodeID} {stP : NodeState}
    (reach : (Model.transitionSystem config nodes).Reachable state)
    (hpMem : (p, stP) ∈ state.nodes)
    (hcan : canStartElection stP p)
    (hsolo : hasQuorum stP.signedActiveConfigurations {p})
    : exists actions mid stP',
        Run (Model.transitionSystem config nodes) state actions mid
        /\ (p, stP') ∈ mid.nodes
        /\ stP'.role = .primary
        /\ stP'.currentTerm = stP.currentTerm + 1
        /\ stP'.log = (primaryState stP).log
        /\ stP'.commitIndex = stP.commitIndex
        /\ stP'.retiredCommittedIndex = stP.retiredCommittedIndex
        /\ stP'.sentIndex = (fun _ => stP'.log.length)
        /\ stP'.matchIndex = (fun _ => 0)
        /\ (forall u stU,
              u ≠ p -> ((u, stU) ∈ mid.nodes <-> (u, stU) ∈ state.nodes)) := by
  have hnodup := (state_nodup_of_reachable reach).1
  have htermsP := terms_lt_succ_of_reachable reach hpMem
  let stP1 : NodeState := { stP with role := .preVoteCandidate, primaryKnown := false, preVotesGranted := {p} }
  let cand : NodeState :=
    { stP1 with
        role := .candidate
        currentTerm := stP.currentTerm + 1
        votedFor := some p
        primaryKnown := false
        votesGranted := {p}
        preVotesGranted := ∅ }
  have hnoSig : forall i, (primaryState cand).commitIndex < i -> i <= (primaryState cand).log.length ->
      isSignatureAt (primaryState cand).log i = true ->
      termAt (primaryState cand).log i ≠ (primaryState cand).currentTerm := by
    apply no_term_sig_of_gt_all
    intro e he
    have hsub : (primaryState cand).log <+: stP.log := by
      unfold primaryState; dsimp only; split
      · exact List.take_prefix _ _
      · exact List.prefix_refl _
    exact htermsP e (hsub.subset he)
  obtain ⟨newOut, hbp⟩ := becomePrimary_run_of_no_term_sig (self := p) hnoSig {}
  have helCond : cand.role = .candidate /\ hasQuorum cand.signedActiveConfigurations cand.votesGranted
      /\ Not (cand.isRetiredCommitted p) := ⟨rfl, hsolo, hcan.2.2⟩
  have hb := broadcastToOthers_run p cand (.requestVoteRequest (makeRequestVoteRequest cand))
    { outgoing := newOut, notifications := [] }
  have hran : (Model.Node.act (Capabilities.record p) p stP (.timeout .election)).run {}
      = some (primaryState cand,
          { outgoing := newOut ++ (cand.signedActiveMembers.erase p).sort.map fun d =>
              { source := p, target := d, payload := .requestVoteRequest (makeRequestVoteRequest cand) },
            notifications := [] }) := by
    unfold Model.Node.act startElection becomePreVoteCandidate
    unfold guard
    rw [ite_eq_left_iff.mpr fun h => absurd hcan h]
    simp only [pure_bind]
    have hq1 : hasQuorum stP1.signedActiveConfigurations {p} := hsolo
    rw [ite_eq_left_iff.mpr fun h => absurd hq1 h]
    unfold becomeCandidate electIfQuorum
    dsimp only
    rw [ite_eq_left_iff.mpr fun h => absurd helCond h]
    simp only [bind, StateT.bind, StateT.run, pure, StateT.pure] at hbp hb ⊢
    rw [hbp]
    simpa [List.append_assoc] using congrArg (fun o => Option.bind o fun x => some (primaryState cand, x.2)) hb
  have hstep := step_local_run (config := config) (nodes := nodes) hnodup hpMem (fun _ h => by cases h) hran
  let s1 : Model.State :=
    { nodes := replaceNode state.nodes p (primaryState cand),
      network := state.network ++ (newOut ++ (cand.signedActiveMembers.erase p).sort.map fun d =>
        { source := p, target := d, payload := .requestVoteRequest (makeRequestVoteRequest cand) }) }
  refine ⟨[.local p (.timeout .election)], s1, primaryState cand, Run.single hstep,
    mem_replaceNode_self hpMem, rfl, rfl, rfl, rfl, rfl, rfl, rfl, ?_⟩
  intro u stU hup
  constructor
  · intro hm; rcases mem_replaceNode hm with ⟨rfl, _⟩ | ⟨_, old⟩
    · exact absurd rfl hup
    · exact old
  · exact mem_replaceNode_other hup

/-- One `checkQuorum` step turning a primary with at least one other active member into a follower. -/
private theorem checkQuorum_step {config : Finset NodeID} {nodes : List NodeID}
    {state : Model.State} {p : NodeID} {stP : NodeState}
    (reach : (Model.transitionSystem config nodes).Reachable state)
    (hpMem : (p, stP) ∈ state.nodes)
    (hprim : stP.role = .primary)
    (hne : (stP.activeMembers.erase p).Nonempty)
    : let stP' : NodeState := { stP with role := .follower, primaryKnown := false }
      let s1 : Model.State :=
        { nodes := replaceNode state.nodes p stP', network := state.network }
      Run (Model.transitionSystem config nodes) state [.local p (.timeout .checkQuorum)]
        s1
      /\ (p, stP') ∈ s1.nodes
      /\ (forall u stU, u ≠ p -> ((u, stU) ∈ s1.nodes <-> (u, stU) ∈ state.nodes)) := by
  intro stP' s1
  have hnodup := (state_nodup_of_reachable reach).1
  have hran : (Model.Node.act (Capabilities.record p) p stP (.timeout .checkQuorum)).run {}
      = some (stP', {}) := by
    unfold Model.Node.act checkQuorum guard
    have hcond : stP.role = .primary /\ (stP.activeMembers.erase p).Nonempty := ⟨hprim, hne⟩
    rw [ite_eq_left_iff.mpr fun h => absurd hcond h]
    rfl
  have hstep := step_local_run (config := config) (nodes := nodes) hnodup hpMem (fun _ h => by cases h) hran
  have hs1Eq : { nodes := replaceNode state.nodes p stP', network := state.network ++ ([] : List Model.Envelope) } = s1 := by
    simp [s1]
  rw [hs1Eq] at hstep
  refine ⟨Run.single hstep, mem_replaceNode_self hpMem, fun u stU hup => ?_⟩
  constructor
  · intro hm; rcases mem_replaceNode hm with ⟨rfl, _⟩ | ⟨_, old⟩
    · exact absurd rfl hup
    · exact old
  · exact mem_replaceNode_other hup

private theorem finset_nonempty_of_ne_empty {s : Finset NodeID} (hne : s ≠ ∅)
    : s.Nonempty := by
  cases s with
  | mk val sorted =>
      cases val with
      | nil => exact absurd rfl hne
      | cons hd tl => exact ⟨hd, List.mem_cons_self⟩

/-- Repeat solo self-elections (stepping down via `checkQuorum` between rounds) until either
`p.activeMembers.erase p = ∅` (solo fast path) or `p.currentTerm >= target`. -/
private theorem repeat_solo_elections {config : Finset NodeID} {nodes : List NodeID}
    {p : NodeID} (target : Nat) (k : Nat)
    : forall (state : Model.State) (stP : NodeState),
        (Model.transitionSystem config nodes).Reachable state
        -> (p, stP) ∈ state.nodes
        -> target <= stP.currentTerm + k
        -> stP.retiredCommittedIndex = none
        -> (p ∈ stP.signedActiveMembers \/ p ∈ stP.retirementCompletedNodes)
        -> (stP.role = .primary \/ canStartElection stP p)
        -> hasQuorum stP.signedActiveConfigurations {p}
        -> exists actions mid stP',
            Run (Model.transitionSystem config nodes) state actions mid
            /\ (p, stP') ∈ mid.nodes
            /\ stP'.role = .primary
            /\ stP'.log <+: stP.log
            /\ stP'.retiredCommittedIndex = none
            /\ stP'.signedActiveConfigurations = stP.signedActiveConfigurations
            /\ (forall u stU, u ≠ p -> ((u, stU) ∈ mid.nodes <-> (u, stU) ∈ state.nodes))
            /\ (stP'.activeMembers.erase p = ∅
                \/ (target <= stP'.currentTerm
                    /\ stP'.sentIndex = (fun _ => stP'.log.length)
                    /\ stP'.matchIndex = (fun _ => 0)
                    /\ forall e, e ∈ stP'.log -> e.term < stP'.currentTerm)) := by
  induction k with
  | zero =>
      intro state stP reach hpMem hle hnone hInCfg hacts hsolo
      -- Even at `k = 0`, we need `stP'.role = .primary` AND either solo-fast-path or fresh-term!
      -- If `stP.role = .primary` and `activeMembers.erase p = ∅`, done immediately;
      -- otherwise run ONE solo election (stepping down first if primary) -> `currentTerm = stP.currentTerm + 1 >= target`!
      by_cases hfast : stP.role = .primary /\ stP.activeMembers.erase p = ∅
      · exact ⟨[], state, stP, Run.nil (system := Model.transitionSystem config nodes) state,
          hpMem, hfast.1, List.prefix_refl _, hnone, rfl, fun _ _ _ => Iff.rfl, Or.inl hfast.2⟩
      · have hstepCan : exists a0 s0 st0,
            Run (Model.transitionSystem config nodes) state a0 s0
            /\ (p, st0) ∈ s0.nodes
            /\ canStartElection st0 p
            /\ st0.currentTerm = stP.currentTerm
            /\ st0.log = stP.log
            /\ st0.commitIndex = stP.commitIndex
            /\ st0.retiredCommittedIndex = none
            /\ st0.signedActiveConfigurations = stP.signedActiveConfigurations
            /\ (forall u stU, u ≠ p -> ((u, stU) ∈ s0.nodes <-> (u, stU) ∈ state.nodes)) := by
          rcases hacts with hprim | hcan
          · have hne : (stP.activeMembers.erase p).Nonempty := by
              by_cases hemp : stP.activeMembers.erase p = ∅
              · exact absurd ⟨hprim, hemp⟩ hfast
              · exact finset_nonempty_of_ne_empty hemp
            obtain ⟨hr, hm, hoth⟩ := checkQuorum_step reach hpMem hprim hne
            have hnotRet : Not (({ stP with role := .follower, primaryKnown := false } : NodeState).isRetiredCommitted p) := by
              intro hret; have hs := Deadlock.Local.latch_of_retired hret; simp [hnone] at hs
            exact ⟨_, _, _, hr, hm, ⟨Or.inl rfl, hInCfg, hnotRet⟩, rfl, rfl, rfl, hnone, rfl, hoth⟩
          · exact ⟨[], state, stP, Run.nil (system := Model.transitionSystem config nodes) state,
              hpMem, hcan, rfl, rfl, rfl, hnone, rfl, fun _ _ _ => Iff.rfl⟩
        obtain ⟨a0, s0, st0, hr0, hm0, hcan0, ht0, hlog0, hci0, hnone0, hcfg0, hoth0⟩ := hstepCan
        have hreach0 := Run.reachable reach hr0
        let _ : Config.InitialConfiguration := ⟨config⟩
        obtain ⟨_, exec0⟩ := Safety.exec_of_reachable hreach0
        have hf0 : CommitFrontier st0 := Safety.Seen.frontier exec0 ⟨s0, List.mem_cons_self, hm0⟩
        have hterms0 := terms_lt_succ_of_reachable hreach0 hm0
        obtain ⟨a1, s1, st1, hr1, hm1, hrole1, ht1, hlog1, hci1, hret1, hsi1, hmi1, hoth1⟩ :=
          solo_election_round hreach0 hm0 hcan0 (hcfg0.symm ▸ hsolo)
        have hsub1 : st1.log <+: stP.log := by
          rw [hlog1, ← hlog0]; unfold primaryState; dsimp only; split
          · exact List.take_prefix _ _
          · exact List.prefix_refl _
        have hpres := primaryState_preserves_signedActive hf0
        have hcfg1 : st1.signedActiveConfigurations = stP.signedActiveConfigurations := by
          unfold NodeState.signedActiveConfigurations NodeState.activeConfigurations
          rw [hlog1, hci1]
          have h1 := hpres.1
          unfold NodeState.signedActiveConfigurations NodeState.activeConfigurations at h1
          exact h1.trans hcfg0
        refine ⟨a0 ++ a1, s1, st1, Run.trans hr0 hr1, hm1, hrole1, hsub1, hret1.trans hnone0, hcfg1,
          fun u stU hup => (hoth1 u stU hup).trans (hoth0 u stU hup), Or.inr ⟨by omega, hsi1, hmi1, ?_⟩⟩
        intro e he
        have he0 : e ∈ st0.log := by
          have hsub0 : st1.log <+: st0.log := by
            rw [hlog1]; unfold primaryState; dsimp only; split
            · exact List.take_prefix _ _
            · exact List.prefix_refl _
          exact hsub0.subset he
        rw [ht1]; exact hterms0 e he0
  | succ k ih =>
      intro state stP reach hpMem hle hnone hInCfg hacts hsolo
      by_cases hfast : stP.role = .primary /\ stP.activeMembers.erase p = ∅
      · exact ⟨[], state, stP, Run.nil (system := Model.transitionSystem config nodes) state,
          hpMem, hfast.1, List.prefix_refl _, hnone, rfl, fun _ _ _ => Iff.rfl, Or.inl hfast.2⟩
      · have hstepCan : exists a0 s0 st0,
            Run (Model.transitionSystem config nodes) state a0 s0
            /\ (p, st0) ∈ s0.nodes
            /\ canStartElection st0 p
            /\ st0.currentTerm = stP.currentTerm
            /\ st0.log = stP.log
            /\ st0.commitIndex = stP.commitIndex
            /\ st0.retiredCommittedIndex = none
            /\ st0.signedActiveConfigurations = stP.signedActiveConfigurations
            /\ (p ∈ st0.signedActiveMembers \/ p ∈ st0.retirementCompletedNodes)
            /\ (forall u stU, u ≠ p -> ((u, stU) ∈ s0.nodes <-> (u, stU) ∈ state.nodes)) := by
          rcases hacts with hprim | hcan
          · have hne : (stP.activeMembers.erase p).Nonempty := by
              by_cases hemp : stP.activeMembers.erase p = ∅
              · exact absurd ⟨hprim, hemp⟩ hfast
              · exact finset_nonempty_of_ne_empty hemp
            obtain ⟨hr, hm, hoth⟩ := checkQuorum_step reach hpMem hprim hne
            have hnotRet : Not (({ stP with role := .follower, primaryKnown := false } : NodeState).isRetiredCommitted p) := by
              intro hret; have hs := Deadlock.Local.latch_of_retired hret; simp [hnone] at hs
            exact ⟨_, _, _, hr, hm, ⟨Or.inl rfl, hInCfg, hnotRet⟩, rfl, rfl, rfl, hnone, rfl, hInCfg, hoth⟩
          · exact ⟨[], state, stP, Run.nil (system := Model.transitionSystem config nodes) state,
              hpMem, hcan, rfl, rfl, rfl, hnone, rfl, hInCfg, fun _ _ _ => Iff.rfl⟩
        obtain ⟨a0, s0, st0, hr0, hm0, hcan0, ht0, hlog0, hci0, hnone0, hcfg0, hInCfg0, hoth0⟩ := hstepCan
        have hreach0 := Run.reachable reach hr0
        let _ : Config.InitialConfiguration := ⟨config⟩
        obtain ⟨_, exec0⟩ := Safety.exec_of_reachable hreach0
        have hf0 : CommitFrontier st0 := Safety.Seen.frontier exec0 ⟨s0, List.mem_cons_self, hm0⟩
        obtain ⟨a1, s1, st1, hr1, hm1, hrole1, ht1, hlog1, hci1, hret1, _, _, hoth1⟩ :=
          solo_election_round hreach0 hm0 hcan0 (hcfg0.symm ▸ hsolo)
        have hreach1 := Run.reachable hreach0 hr1
        have hpres := primaryState_preserves_signedActive hf0
        have hcfg1 : st1.signedActiveConfigurations = stP.signedActiveConfigurations := by
          unfold NodeState.signedActiveConfigurations NodeState.activeConfigurations
          rw [hlog1, hci1]
          have h1 := hpres.1
          unfold NodeState.signedActiveConfigurations NodeState.activeConfigurations at h1
          exact h1.trans hcfg0
        have hInCfg1 : p ∈ st1.signedActiveMembers \/ p ∈ st1.retirementCompletedNodes := by
          have hsEq : st1.signedActiveMembers = st0.signedActiveMembers := by
            unfold NodeState.signedActiveMembers; rw [hcfg1, hcfg0]
          have hrEq : st1.retirementCompletedNodes = st0.retirementCompletedNodes := by
            unfold NodeState.retirementCompletedNodes
            have hcEq : st1.committedLog = st0.committedLog := by
              unfold NodeState.committedLog; rw [hlog1, hci1]; exact hpres.2.2.2.2.1
            rw [hcEq]
          rw [hsEq, hrEq]; exact hInCfg0
        obtain ⟨a2, s2, st2, hr2, hm2, hrole2, hsub2, hret2, hcfg2, hoth2, hfin2⟩ :=
          ih s1 st1 hreach1 hm1 (by omega) (hret1.trans hnone0) hInCfg1 (Or.inl hrole1) (hcfg1.symm ▸ hsolo)
        have hsub1 : st1.log <+: stP.log := by
          rw [hlog1, ← hlog0]; unfold primaryState; dsimp only; split
          · exact List.take_prefix _ _
          · exact List.prefix_refl _
        exact ⟨(a0 ++ a1) ++ a2, s2, st2, Run.trans (Run.trans hr0 hr1) hr2, hm2, hrole2,
          hsub2.trans hsub1, hret2, hcfg2.trans hcfg1,
          fun u stU hup => (hoth2 u stU hup).trans ((hoth1 u stU hup).trans (hoth0 u stU hup)), hfin2⟩

/-- Repeat quorum election rounds (for `Not (hasQuorum stP.signedActiveConfigurations {p})`)
starting from `stP.currentTerm >= max_{v ∈ V} stV.currentTerm` until `p.currentTerm >= target`. -/
private theorem repeat_quorum_elections {config : Finset NodeID} {nodes : List NodeID}
    {p : NodeID} {V : Finset NodeID} (target : Nat) (k : Nat)
    : forall (state : Model.State) (stP : NodeState),
        (Model.transitionSystem config nodes).Reachable state
        -> (p, stP) ∈ state.nodes
        -> target <= stP.currentTerm + k
        -> stP.retiredCommittedIndex = none
        -> (p ∈ stP.signedActiveMembers \/ p ∈ stP.retirementCompletedNodes)
        -> (stP.role = .primary \/ canStartElection stP p)
        -> Not (hasQuorum stP.signedActiveConfigurations {p})
        -> hasQuorum stP.signedActiveConfigurations V
        -> V ⊆ stP.signedActiveMembers
        -> (forall v,
              v ∈ V.erase p
              -> exists stV,
                  (v, stV) ∈ state.nodes
                  /\ stV.currentTerm <= stP.currentTerm
                  /\ voteLogUpToDate stV (makeRequestVoteRequest stP))
        -> exists actions mid stP',
            Run (Model.transitionSystem config nodes) state actions mid
            /\ (p, stP') ∈ mid.nodes
            /\ stP'.role = .primary
            /\ target <= stP'.currentTerm
            /\ stP'.log <+: stP.log
            /\ stP'.retiredCommittedIndex = none
            /\ stP'.signedActiveConfigurations = stP.signedActiveConfigurations
            /\ stP'.sentIndex = (fun _ => stP'.log.length)
            /\ stP'.matchIndex = (fun _ => 0)
            /\ (forall e, e ∈ stP'.log -> e.term < stP'.currentTerm)
            /\ (forall u stU,
                  u ≠ p
                  -> u ∉ V.erase p
                  -> ((u, stU) ∈ mid.nodes <-> (u, stU) ∈ state.nodes))
            /\ (forall v,
                  v ∈ V.erase p
                  -> exists stV' stV0,
                      (v, stV') ∈ mid.nodes
                      /\ (v, stV0) ∈ state.nodes
                      /\ stV'.currentTerm = stP'.currentTerm
                      /\ stV'.isNewFollower = true
                      /\ stV'.log = stV0.log
                      /\ stV'.commitIndex = stV0.commitIndex) := by
  have hVeraseNe : forall (cfgs : List Configuration),
      Not (hasQuorum cfgs {p}) -> hasQuorum cfgs V -> (V.erase p).Nonempty := by
    intro cfgs hno hq
    by_cases hemp : V.erase p = ∅
    · exfalso
      apply hno
      refine hasQuorum_mono (fun x hx => ?_) hq
      by_cases hxp : x = p
      · exact Finset.mem_singleton.mpr hxp
      · exfalso
        have : x ∈ V.erase p := Finset.mem_erase.mpr ⟨hxp, hx⟩
        rw [hemp] at this; exact Finset.notMem_empty x this
    · exact finset_nonempty_of_ne_empty hemp
  have hactiveEraseNe : forall (st : NodeState),
      Not (hasQuorum st.signedActiveConfigurations {p})
      -> hasQuorum st.signedActiveConfigurations V
      -> V ⊆ st.signedActiveMembers
      -> (st.activeMembers.erase p).Nonempty := by
    intro st hno hq hsub
    obtain ⟨v, hv⟩ := hVeraseNe st.signedActiveConfigurations hno hq
    have ⟨hvp, hvV⟩ := Finset.mem_erase.mp hv
    refine ⟨v, Finset.mem_erase.mpr ⟨hvp, ?_⟩⟩
    obtain ⟨c, hcS, hvC⟩ := mem_configurationMembers_iff.mp (hsub hvV)
    exact mem_configurationMembers_iff.mpr ⟨c, (List.mem_filter.mp hcS).1, hvC⟩
  induction k with
  | zero =>
      intro state stP reach hpMem hle hnone hInCfg hacts hnoSolo hq hVsub hVterms
      -- Run 1 quorum election round (stepping down via `checkQuorum` first if primary) -> `currentTerm = stP.currentTerm + 1 >= target`!
      have hstepCan : exists a0 s0 st0,
          Run (Model.transitionSystem config nodes) state a0 s0
          /\ (p, st0) ∈ s0.nodes /\ canStartElection st0 p
          /\ st0.currentTerm = stP.currentTerm /\ st0.log = stP.log /\ st0.commitIndex = stP.commitIndex
          /\ st0.retiredCommittedIndex = none
          /\ st0.signedActiveConfigurations = stP.signedActiveConfigurations
          /\ st0.signedActiveMembers = stP.signedActiveMembers
          /\ (forall u stU, u ≠ p -> ((u, stU) ∈ s0.nodes <-> (u, stU) ∈ state.nodes)) := by
        rcases hacts with hprim | hcan
        · obtain ⟨hr, hm, hoth⟩ := checkQuorum_step reach hpMem hprim (hactiveEraseNe stP hnoSolo hq hVsub)
          have hnotRet : Not (({ stP with role := .follower, primaryKnown := false } : NodeState).isRetiredCommitted p) := by
            intro hret; have hs := Deadlock.Local.latch_of_retired hret; simp [hnone] at hs
          exact ⟨_, _, _, hr, hm, ⟨Or.inl rfl, hInCfg, hnotRet⟩, rfl, rfl, rfl, hnone, rfl, rfl, hoth⟩
        · exact ⟨[], state, stP, Run.nil (system := Model.transitionSystem config nodes) state,
            hpMem, hcan, rfl, rfl, rfl, hnone, rfl, rfl, fun _ _ _ => Iff.rfl⟩
      obtain ⟨a0, s0, st0, hr0, hm0, hcan0, ht0, hlog0, hci0, hnone0, hcfg0, hsm0, hoth0⟩ := hstepCan
      have hreach0 := Run.reachable reach hr0
      let _ : Config.InitialConfiguration := ⟨config⟩
      obtain ⟨_, exec0⟩ := Safety.exec_of_reachable hreach0
      have hf0 : CommitFrontier st0 := Safety.Seen.frontier exec0 ⟨s0, List.mem_cons_self, hm0⟩
      have hterms0 := terms_lt_succ_of_reachable hreach0 hm0
      have hVt0 : forall v, v ∈ V.erase p ->
          exists stV, (v, stV) ∈ s0.nodes /\ stV.currentTerm <= st0.currentTerm
            /\ voteLogUpToDate stV (makeRequestVoteRequest st0) := by
        intro v hv
        obtain ⟨stV, hvM, hvLe, hvUp⟩ := hVterms v hv
        have hvp : v ≠ p := (Finset.mem_erase.mp hv).1
        refine ⟨stV, (hoth0 v stV hvp).mpr hvM, ht0 ▸ hvLe, ?_⟩
        unfold voteLogUpToDate makeRequestVoteRequest lastCommittableTerm lastCommittableIndex at hvUp ⊢
        rw [hlog0, hci0]; exact hvUp
      obtain ⟨a1, s1, st1, hr1, hm1, hrole1, ht1, hlog1, hci1, hret1, hsi1, hmi1, hoth1, hVres1⟩ :=
        quorum_election_round hreach0 hm0 hcan0 (hcfg0.symm ▸ hnoSolo) (hcfg0.symm ▸ hq) (hsm0.symm ▸ hVsub) hVt0
      have hsub1 : st1.log <+: stP.log := by
        rw [hlog1, ← hlog0]; unfold primaryState; dsimp only; split
        · exact List.take_prefix _ _
        · exact List.prefix_refl _
      have hpres := primaryState_preserves_signedActive hf0
      have hcfg1 : st1.signedActiveConfigurations = stP.signedActiveConfigurations := by
        unfold NodeState.signedActiveConfigurations NodeState.activeConfigurations
        rw [hlog1, hci1]
        have h1 := hpres.1
        unfold NodeState.signedActiveConfigurations NodeState.activeConfigurations at h1
        exact h1.trans hcfg0
      refine ⟨
        a0 ++ a1,
        s1,
        st1,
        Run.trans hr0 hr1,
        hm1,
        hrole1,
        by omega,
        hsub1,
        hret1.trans hnone0,
        hcfg1,
        hsi1,
        hmi1,
        ?_,
        fun u stU hup huNot => (hoth1 u stU hup huNot).trans (hoth0 u stU hup),
        ?_
      ⟩
      · intro e he
        have hsub0 : st1.log <+: st0.log := by
          rw [hlog1]; unfold primaryState; dsimp only; split
          · exact List.take_prefix _ _
          · exact List.prefix_refl _
        rw [ht1]; exact hterms0 e (hsub0.subset he)
      · intro v hv
        obtain ⟨stV1, stV0, hmV1, hmV0, htV1, hnfV1, hlogV, hciV⟩ := hVres1 v hv
        exact ⟨stV1, stV0, hmV1, (hoth0 v stV0 (Finset.mem_erase.mp hv).1).mp hmV0,
          htV1.trans ht1.symm, hnfV1, hlogV, hciV⟩
  | succ k ih =>
      intro state stP reach hpMem hle hnone hInCfg hacts hnoSolo hq hVsub hVterms
      have hstepCan : exists a0 s0 st0,
          Run (Model.transitionSystem config nodes) state a0 s0
          /\ (p, st0) ∈ s0.nodes /\ canStartElection st0 p
          /\ st0.currentTerm = stP.currentTerm /\ st0.log = stP.log /\ st0.commitIndex = stP.commitIndex
          /\ st0.retiredCommittedIndex = none
          /\ st0.signedActiveConfigurations = stP.signedActiveConfigurations
          /\ st0.signedActiveMembers = stP.signedActiveMembers
          /\ (p ∈ st0.signedActiveMembers \/ p ∈ st0.retirementCompletedNodes)
          /\ (forall u stU, u ≠ p -> ((u, stU) ∈ s0.nodes <-> (u, stU) ∈ state.nodes)) := by
        rcases hacts with hprim | hcan
        · obtain ⟨hr, hm, hoth⟩ := checkQuorum_step reach hpMem hprim (hactiveEraseNe stP hnoSolo hq hVsub)
          have hnotRet : Not (({ stP with role := .follower, primaryKnown := false } : NodeState).isRetiredCommitted p) := by
            intro hret; have hs := Deadlock.Local.latch_of_retired hret; simp [hnone] at hs
          exact ⟨_, _, _, hr, hm, ⟨Or.inl rfl, hInCfg, hnotRet⟩, rfl, rfl, rfl, hnone, rfl, rfl, hInCfg, hoth⟩
        · exact ⟨[], state, stP, Run.nil (system := Model.transitionSystem config nodes) state,
            hpMem, hcan, rfl, rfl, rfl, hnone, rfl, rfl, hInCfg, fun _ _ _ => Iff.rfl⟩
      obtain ⟨a0, s0, st0, hr0, hm0, hcan0, ht0, hlog0, hci0, hnone0, hcfg0, hsm0, hInCfg0, hoth0⟩ := hstepCan
      have hreach0 := Run.reachable reach hr0
      let _ : Config.InitialConfiguration := ⟨config⟩
      obtain ⟨_, exec0⟩ := Safety.exec_of_reachable hreach0
      have hf0 : CommitFrontier st0 := Safety.Seen.frontier exec0 ⟨s0, List.mem_cons_self, hm0⟩
      have hVt0 : forall v, v ∈ V.erase p ->
          exists stV, (v, stV) ∈ s0.nodes /\ stV.currentTerm <= st0.currentTerm
            /\ voteLogUpToDate stV (makeRequestVoteRequest st0) := by
        intro v hv
        obtain ⟨stV, hvM, hvLe, hvUp⟩ := hVterms v hv
        refine ⟨stV, (hoth0 v stV (Finset.mem_erase.mp hv).1).mpr hvM, ht0 ▸ hvLe, ?_⟩
        unfold voteLogUpToDate makeRequestVoteRequest lastCommittableTerm lastCommittableIndex at hvUp ⊢
        rw [hlog0, hci0]; exact hvUp
      obtain ⟨a1, s1, st1, hr1, hm1, hrole1, ht1, hlog1, hci1, hret1, _, _, hoth1, hVres1⟩ :=
        quorum_election_round hreach0 hm0 hcan0 (hcfg0.symm ▸ hnoSolo) (hcfg0.symm ▸ hq) (hsm0.symm ▸ hVsub) hVt0
      have hreach1 := Run.reachable hreach0 hr1
      have hpres := primaryState_preserves_signedActive hf0
      have hcfg1 : st1.signedActiveConfigurations = stP.signedActiveConfigurations := by
        unfold NodeState.signedActiveConfigurations NodeState.activeConfigurations
        rw [hlog1, hci1]
        have h1 := hpres.1
        unfold NodeState.signedActiveConfigurations NodeState.activeConfigurations at h1
        exact h1.trans hcfg0
      have hsm1 : st1.signedActiveMembers = stP.signedActiveMembers := by
        unfold NodeState.signedActiveMembers; rw [hcfg1]
      have hInCfg1 : p ∈ st1.signedActiveMembers \/ p ∈ st1.retirementCompletedNodes := by
        have hrEq : st1.retirementCompletedNodes = st0.retirementCompletedNodes := by
          unfold NodeState.retirementCompletedNodes
          have hcEq : st1.committedLog = st0.committedLog := by
            unfold NodeState.committedLog; rw [hlog1, hci1]; exact hpres.2.2.2.2.1
          rw [hcEq]
        rw [hsm1, ← hsm0, hrEq]; exact hInCfg0
      have hVt1 : forall v, v ∈ V.erase p ->
          exists stV, (v, stV) ∈ s1.nodes /\ stV.currentTerm <= st1.currentTerm
            /\ voteLogUpToDate stV (makeRequestVoteRequest st1) := by
        intro v hv
        obtain ⟨stV1, stV0, hmV1, hmV0, htV1, _, hlogV, _⟩ := hVres1 v hv
        obtain ⟨stV', hmV', _, hvUp0⟩ := hVt0 v hv
        have heqV : stV0 = stV' := mem_nodes_unique (state_nodup_of_reachable hreach0).1 hmV0 hmV'
        refine ⟨stV1, hmV1, by omega, ?_⟩
        have hlci1 : lastCommittableIndex st1 = lastCommittableIndex st0 := by
          unfold lastCommittableIndex; rw [hlog1, hci1]; exact hpres.2.2.1
        have hlct1 : lastCommittableTerm st1 = lastCommittableTerm st0 := by
          unfold lastCommittableTerm; rw [hlci1, hlog1]
          have h1 := hpres.2.2.2.1
          unfold lastCommittableTerm at h1
          rwa [hpres.2.2.1] at h1
        unfold voteLogUpToDate makeRequestVoteRequest at hvUp0 ⊢
        rw [hlogV, heqV, hlci1, hlct1]; exact hvUp0
      obtain ⟨a2, s2, st2, hr2, hm2, hrole2, ht2, hsub2, hret2, hcfg2, hsi2, hmi2, hterms2, hoth2, hVres2⟩ :=
        ih s1 st1 hreach1 hm1 (by omega) (hret1.trans hnone0) hInCfg1 (Or.inl hrole1)
          (hcfg1.symm ▸ hnoSolo) (hcfg1.symm ▸ hq) (hsm1.symm ▸ hVsub) hVt1
      have hsub1 : st1.log <+: stP.log := by
        rw [hlog1, ← hlog0]; unfold primaryState; dsimp only; split
        · exact List.take_prefix _ _
        · exact List.prefix_refl _
      refine ⟨
        (a0 ++ a1) ++ a2,
        s2,
        st2,
        Run.trans (Run.trans hr0 hr1) hr2,
        hm2,
        hrole2,
        ht2,
        hsub2.trans hsub1,
        hret2,
        hcfg2.trans hcfg1,
        hsi2,
        hmi2,
        hterms2,
        fun u stU hup huNot =>
          (hoth2 u stU hup huNot).trans ((hoth1 u stU hup huNot).trans (hoth0 u stU hup)),
        ?_
      ⟩
      intro v hv
      obtain ⟨stV2, stV1, hmV2, hmV1, htV2, hnfV2, hlogV2, hciV2⟩ := hVres2 v hv
      obtain ⟨stV1', stV0, hmV1', hmV0, _, _, hlogV1, hciV1⟩ := hVres1 v hv
      have heq1 := mem_nodes_unique (state_nodup_of_reachable hreach1).1 hmV1 hmV1'
      exact ⟨stV2, stV0, hmV2, (hoth0 v stV0 (Finset.mem_erase.mp hv).1).mp hmV0,
        htV2, hnfV2, hlogV2.trans (heq1 ▸ hlogV1), hciV2.trans (heq1 ▸ hciV1)⟩

/-- Helper: maximum `currentTerm` over a list of `(NodeID × NodeState)` entries. -/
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

/-- Stage 1 master lemma: from any reachable state with `ViableLeader state`, reach a state `mid`
where `p` is `.primary` (not retired), `AllConfigsInNodes mid`, and either:
- **Solo fast path**: `p.activeMembers.erase p = ∅`, OR
- **Fresh-term primary**: `p.currentTerm > maxTermOfNodes state.nodes`, `p.sentIndex = fun _ => p.log.length`,
  `p.matchIndex = fun _ => 0`, all entries in `p.log` have term `< p.currentTerm`, and every other node
  `q ≠ p` has `q.currentTerm < p.currentTerm \/ (q.currentTerm = p.currentTerm /\ q.isNewFollower = true)`
  and `q.committedLog <+: p.log`. -/
private theorem elect_viable_leader {config : Finset NodeID} {nodes : List NodeID}
    {state : Model.State}
    (reach : (Model.transitionSystem config nodes).Reachable state)
    (allIn : Properties.AllConfigsInNodes state)
    (hviable : ViableLeader state)
    : exists actions mid p stP',
        Run (Model.transitionSystem config nodes) state actions mid
        /\ Properties.AllConfigsInNodes mid
        /\ (p, stP') ∈ mid.nodes
        /\ stP'.role = .primary
        /\ Not (stP'.isRetiredCommitted p)
        /\ stP'.signedActiveConfigurations ≠ []
        /\ (stP'.activeMembers.erase p = ∅
            \/ (maxTermOfNodes state.nodes < stP'.currentTerm
                /\ stP'.sentIndex = (fun _ => stP'.log.length)
                /\ stP'.matchIndex = (fun _ => 0)
                /\ (forall e, e ∈ stP'.log -> e.term < stP'.currentTerm)
                /\ (forall q stQ,
                      q ≠ p
                      -> (q, stQ) ∈ mid.nodes
                      -> (stQ.currentTerm < stP'.currentTerm
                            \/ (stQ.currentTerm = stP'.currentTerm
                                /\ stQ.isNewFollower = true))
                          /\ stQ.committedLog <+: stP'.log
                          /\ (forall e, e ∈ stQ.log -> e.term < stP'.currentTerm)))) := by
  obtain ⟨p, stP, V, hpMem, hnotRet, hInCfg, hacts, hquorum, hVsub, hVup⟩ := hviable
  have hnone := retiredCommittedIndex_none_of_not_retired reach hpMem hnotRet
  let T_all := maxTermOfNodes state.nodes
  let target := T_all + 1
  by_cases hsolo : hasQuorum stP.signedActiveConfigurations {p}
  · -- Solo quorum path!
    obtain ⟨acts, mid, stP', hrun, hpM, hroleM, hsubM, hnoneM, hcfgM, hothM, hresM⟩ :=
      repeat_solo_elections target target state stP reach hpMem (by omega) hnone hInCfg hacts hsolo
    have hreachM := Run.reachable reach hrun
    have hnotRetM : Not (stP'.isRetiredCommitted p) := by
      intro hret; have hs := Deadlock.Local.latch_of_retired hret; simp [hnoneM] at hs
    have hallInM : Properties.AllConfigsInNodes mid := by
      intro u stU huM c hcH n hnC
      rw [(state_nodup_of_reachable hreachM).2, ← (state_nodup_of_reachable reach).2]
      by_cases hup : u = p
      · rw [hup] at huM
        have heq := mem_nodes_unique (state_nodup_of_reachable hreachM).1 huM hpM
        rw [heq] at hcH
        exact allIn p stP hpMem c (Deadlock.Configs.history_of_prefix hsubM hcH) n hnC
      · exact allIn u stU ((hothM u stU hup).mp huM) c hcH n hnC
    refine ⟨acts, mid, p, stP', hrun, hallInM, hpM, hroleM, hnotRetM, hcfgM.symm ▸ hsolo.1, ?_⟩
    rcases hresM with hemp | ⟨hgeT, hsiM, hmiM, htermsM⟩
    · exact Or.inl hemp
    · right
      refine ⟨by omega, hsiM, hmiM, htermsM, fun q stQ hqp hqM => ⟨Or.inl ?_, ?_, ?_⟩⟩
      · have hq0 := (hothM q stQ hqp).mp hqM
        have := currentTerm_le_maxTermOfNodes hq0
        omega
      · exact committedLog_prefix_of_fresh_leader reach hrun hpM hroleM (by omega)
          ((hothM q stQ hqp).mp hqM) rfl
      · intro e he
        let _ : Config.InitialConfiguration := ⟨config⟩
        obtain ⟨_, exec0⟩ := Safety.exec_of_reachable reach
        have inv0 := Safety.good_of_exec exec0 _ (List.suffix_refl _) (List.cons_ne_nil _ _)
        have hq0 := (hothM q stQ hqp).mp hqM
        have h1 := inv0.terms q stQ hq0 e he
        have h2 := currentTerm_le_maxTermOfNodes hq0
        omega
  · -- Quorum election path (`Not (hasQuorum stP.signedActiveConfigurations {p})`)!
    -- First step down via `checkQuorum` if `p` is currently primary, then bump `p.currentTerm` to `max_{v ∈ V} stV.currentTerm` if needed!
    have hactiveEraseNe : (stP.activeMembers.erase p).Nonempty := by
      by_cases hemp : V.erase p = ∅
      · exfalso; apply hsolo
        refine hasQuorum_mono (fun x hx => ?_) hquorum
        by_cases hxp : x = p
        · exact Finset.mem_singleton.mpr hxp
        · exfalso; have : x ∈ V.erase p := Finset.mem_erase.mpr ⟨hxp, hx⟩
          rw [hemp] at this; exact Finset.notMem_empty x this
      · obtain ⟨v, hv⟩ := finset_nonempty_of_ne_empty hemp
        have ⟨hvp, hvV⟩ := Finset.mem_erase.mp hv
        obtain ⟨c, hcS, hvC⟩ := mem_configurationMembers_iff.mp (hVsub hvV)
        exact ⟨v, Finset.mem_erase.mpr ⟨hvp, mem_configurationMembers_iff.mpr ⟨c, (List.mem_filter.mp hcS).1, hvC⟩⟩⟩
    have hstep0 : exists a0 s0 st0,
        Run (Model.transitionSystem config nodes) state a0 s0
        /\ (p, st0) ∈ s0.nodes /\ canStartElection st0 p
        /\ st0.log = stP.log /\ st0.commitIndex = stP.commitIndex
        /\ st0.retiredCommittedIndex = none
        /\ st0.signedActiveConfigurations = stP.signedActiveConfigurations
        /\ st0.signedActiveMembers = stP.signedActiveMembers
        /\ (p ∈ st0.signedActiveMembers \/ p ∈ st0.retirementCompletedNodes)
        /\ (forall u stU, u ≠ p -> ((u, stU) ∈ s0.nodes <-> (u, stU) ∈ state.nodes)) := by
      rcases hacts with hprim | hcan
      · obtain ⟨hr, hm, hoth⟩ := checkQuorum_step reach hpMem hprim hactiveEraseNe
        have hnotRet0 : Not (({ stP with role := .follower, primaryKnown := false } : NodeState).isRetiredCommitted p) := by
          intro hret; have hs := Deadlock.Local.latch_of_retired hret; simp [hnone] at hs
        exact ⟨_, _, _, hr, hm, ⟨Or.inl rfl, hInCfg, hnotRet0⟩, rfl, rfl, hnone, rfl, rfl, hInCfg, hoth⟩
      · exact ⟨[], state, stP, Run.nil (system := Model.transitionSystem config nodes) state,
          hpMem, hcan, rfl, rfl, hnone, rfl, rfl, hInCfg, fun _ _ _ => Iff.rfl⟩
    obtain ⟨a0, s0, st0, hr0, hm0, hcan0, hlog0, hci0, hnone0, hcfg0, hsm0, hInCfg0, hoth0⟩ := hstep0
    have hreach0 := Run.reachable reach hr0
    -- Bump `st0.currentTerm` if some `v ∈ V.erase p` has `stV.currentTerm > st0.currentTerm`!
    have hstepBump : exists aB sB stB,
        Run (Model.transitionSystem config nodes) s0 aB sB
        /\ (p, stB) ∈ sB.nodes /\ canStartElection stB p
        /\ stB.log = stP.log /\ stB.commitIndex = stP.commitIndex
        /\ stB.retiredCommittedIndex = none
        /\ stB.signedActiveConfigurations = stP.signedActiveConfigurations
        /\ stB.signedActiveMembers = stP.signedActiveMembers
        /\ (p ∈ stB.signedActiveMembers \/ p ∈ stB.retirementCompletedNodes)
        /\ (forall u stU, u ≠ p -> ((u, stU) ∈ sB.nodes <-> (u, stU) ∈ state.nodes))
        /\ (forall v, v ∈ V.erase p ->
            exists stV, (v, stV) ∈ sB.nodes /\ stV.currentTerm <= stB.currentTerm
              /\ voteLogUpToDate stV (makeRequestVoteRequest stB)) := by
      by_cases hallLe : forall v, v ∈ V.erase p ->
          exists stV, (v, stV) ∈ s0.nodes /\ stV.currentTerm <= st0.currentTerm
      · refine ⟨[], s0, st0, Run.nil (system := Model.transitionSystem config nodes) s0,
          hm0, hcan0, hlog0, hci0, hnone0, hcfg0, hsm0, hInCfg0, hoth0, fun v hv => ?_⟩
        obtain ⟨stV, hvM, hvLe⟩ := hallLe v hv
        obtain ⟨stV', hvM', hvUp⟩ := hVup v (Finset.mem_erase.mp hv).2
        have heqV := mem_nodes_unique (state_nodup_of_reachable reach).1 ((hoth0 v stV (Finset.mem_erase.mp hv).1).mp hvM) hvM'
        refine ⟨stV, hvM, hvLe, ?_⟩
        unfold voteLogUpToDate makeRequestVoteRequest lastCommittableTerm lastCommittableIndex at hvUp ⊢
        rw [heqV, hlog0, hci0]; exact hvUp
      · -- Pick `vHi ∈ V.erase p` with maximum `currentTerm` (> `st0.currentTerm`)!
        have hexGt : exists x, x ∈ s0.nodes /\ x.1 ∈ V.erase p := by
          have hneV : (V.erase p).Nonempty := by
            by_cases hemp : V.erase p = ∅
            · exfalso; apply hallLe; intro v hv; rw [hemp] at hv; exact False.elim (Finset.notMem_empty v hv)
            · exact finset_nonempty_of_ne_empty hemp
          obtain ⟨v, hv⟩ := hneV
          obtain ⟨stV, hvM, _⟩ := hVup v (Finset.mem_erase.mp hv).2
          exact ⟨(v, stV), (hoth0 v stV (Finset.mem_erase.mp hv).1).mpr hvM, hv⟩
        obtain ⟨⟨vHi, stVHi⟩, hvHiMem, hvHiIn, hvHiMax⟩ :=
          exists_max_in_list (fun (x : NodeID × NodeState) => x.1 ∈ V.erase p) (fun x => x.2.currentTerm) hexGt
        have hltHi : st0.currentTerm < stVHi.currentTerm := by
          by_cases hlt : st0.currentTerm < stVHi.currentTerm
          · exact hlt
          · exfalso
            apply hallLe
            intro v hv
            obtain ⟨stV, hvM, _⟩ := hVup v (Finset.mem_erase.mp hv).2
            have hvM0 := (hoth0 v stV (Finset.mem_erase.mp hv).1).mpr hvM
            have hle := hvHiMax (v, stV) hvM0 hv
            dsimp only at hle
            exact ⟨stV, hvM0, by omega⟩
        have hvHiSigned : vHi ∈ st0.signedActiveMembers.erase p := by
          rw [hsm0]
          have ⟨hvp, hvV⟩ := Finset.mem_erase.mp hvHiIn
          exact Finset.mem_erase.mpr ⟨hvp, hVsub hvV⟩
        obtain ⟨aB, sB, stB, hrB, hmB, hothB, hstBEq⟩ :=
          bump_term_via_prevote_nack hreach0 hm0 hvHiMem hcan0 (hcfg0.symm ▸ hsolo) hvHiSigned hltHi
        have hnotRetB : Not (stB.isRetiredCommitted p) := by
          intro hret; have hs := Deadlock.Local.latch_of_retired hret; rw [hstBEq] at hs
          simp [becomeAwareOfNewTerm, hnone0] at hs
        have hInCfgB : p ∈ stB.signedActiveMembers \/ p ∈ stB.retirementCompletedNodes := by
          have hsEq : stB.signedActiveMembers = st0.signedActiveMembers := by rw [hstBEq]; rfl
          have hrEq : stB.retirementCompletedNodes = st0.retirementCompletedNodes := by rw [hstBEq]; rfl
          rw [hsEq, hrEq]; exact hInCfg0
        have hcanB : canStartElection stB p := ⟨Or.inl (by rw [hstBEq]; rfl), hInCfgB, hnotRetB⟩
        refine ⟨aB, sB, stB, hrB, hmB, hcanB, by rw [hstBEq]; exact hlog0, by rw [hstBEq]; exact hci0,
          by rw [hstBEq]; exact hnone0, by rw [hstBEq]; exact hcfg0, by rw [hstBEq]; exact hsm0,
          hInCfgB, fun u stU hup => (hothB u stU hup).trans (hoth0 u stU hup), fun v hv => ?_⟩
        obtain ⟨stV, hvM, hvUp⟩ := hVup v (Finset.mem_erase.mp hv).2
        have hvM0 := (hoth0 v stV (Finset.mem_erase.mp hv).1).mpr hvM
        have hvMB := (hothB v stV (Finset.mem_erase.mp hv).1).mpr hvM0
        have hleMax := hvHiMax (v, stV) hvM0 hv
        have htB : stB.currentTerm = stVHi.currentTerm := by rw [hstBEq]; rfl
        refine ⟨stV, hvMB, htB.symm ▸ hleMax, ?_⟩
        unfold voteLogUpToDate makeRequestVoteRequest lastCommittableTerm lastCommittableIndex at hvUp ⊢
        rw [show stB.log = stP.log by rw [hstBEq]; exact hlog0,
            show stB.commitIndex = stP.commitIndex by rw [hstBEq]; exact hci0]
        exact hvUp
    obtain ⟨aB, sB, stB, hrB, hmB, hcanB, hlogB, hciB, hnoneB, hcfgB, hsmB, hInCfgB, hothB, hVtB⟩ := hstepBump
    have hreachB := Run.reachable hreach0 hrB
    obtain ⟨aQ, mid, stP', hrQ, hpM, hroleM, htGeM, hsubM, hnoneM, hcfgM, hsiM, hmiM, htermsM, hothQ, hVresM⟩ :=
      repeat_quorum_elections target target sB stB hreachB hmB (by omega) hnoneB hInCfgB
        (Or.inr hcanB) (hcfgB.symm ▸ hsolo) (hcfgB.symm ▸ hquorum) (hsmB.symm ▸ hVsub) hVtB
    have hrunAll := Run.trans (Run.trans hr0 hrB) hrQ
    have hreachM := Run.reachable reach hrunAll
    have hnotRetM : Not (stP'.isRetiredCommitted p) := by
      intro hret; have hs := Deadlock.Local.latch_of_retired hret; simp [hnoneM] at hs
    have hlogSame : forall q stQ, q ≠ p -> (q, stQ) ∈ mid.nodes ->
        exists stQ0, (q, stQ0) ∈ state.nodes /\ stQ.log = stQ0.log /\ stQ.commitIndex = stQ0.commitIndex := by
      intro q stQ hqp hqM
      by_cases hqV : q ∈ V.erase p
      · obtain ⟨stV', stVB, hmV', hmVB, _, _, hlogV, hciV⟩ := hVresM q hqV
        have heq := mem_nodes_unique (state_nodup_of_reachable hreachM).1 hqM hmV'
        exact ⟨stVB, (hothB q stVB hqp).mp hmVB, heq ▸ hlogV, heq ▸ hciV⟩
      · exact ⟨stQ, (hothB q stQ hqp).mp ((hothQ q stQ hqp hqV).mp hqM), rfl, rfl⟩
    have hallInM : Properties.AllConfigsInNodes mid := by
      intro u stU huM c hcH n hnC
      rw [(state_nodup_of_reachable hreachM).2, ← (state_nodup_of_reachable reach).2]
      by_cases hup : u = p
      · rw [hup] at huM
        have heq := mem_nodes_unique (state_nodup_of_reachable hreachM).1 huM hpM
        rw [heq] at hcH
        have hsubP : stP'.log <+: stP.log := hlogB ▸ hsubM
        exact allIn p stP hpMem c (Deadlock.Configs.history_of_prefix hsubP hcH) n hnC
      · obtain ⟨stU0, hu0, hlogU, _⟩ := hlogSame u stU hup huM
        rw [hlogU] at hcH
        exact allIn u stU0 hu0 c hcH n hnC
    refine ⟨(a0 ++ aB) ++ aQ, mid, p, stP', hrunAll, hallInM, hpM, hroleM, hnotRetM, (hcfgM.trans hcfgB).symm ▸ hquorum.1, Or.inr ?_⟩
    refine ⟨by omega, hsiM, hmiM, htermsM, fun q stQ hqp hqM => ⟨?_, ?_, ?_⟩⟩
    · by_cases hqV : q ∈ V.erase p
      · obtain ⟨stV', _, hmV', _, htV', hnfV', _, _⟩ := hVresM q hqV
        have heq := mem_nodes_unique (state_nodup_of_reachable hreachM).1 hqM hmV'
        exact Or.inr ⟨heq ▸ htV', heq ▸ hnfV'⟩
      · have hq0 := (hothB q stQ hqp).mp ((hothQ q stQ hqp hqV).mp hqM)
        have := currentTerm_le_maxTermOfNodes hq0
        exact Or.inl (by omega)
    · obtain ⟨stQ0, hq0, hlogQ, hciQ⟩ := hlogSame q stQ hqp hqM
      exact committedLog_prefix_of_fresh_leader reach hrunAll hpM hroleM (by omega) hq0
        (by unfold NodeState.committedLog; rw [hlogQ, hciQ])
    · intro e he
      let _ : Config.InitialConfiguration := ⟨config⟩
      obtain ⟨_, exec0⟩ := Safety.exec_of_reachable reach
      have inv0 := Safety.good_of_exec exec0 _ (List.suffix_refl _) (List.cons_ne_nil _ _)
      obtain ⟨stQ0, hq0, hlogQ, _⟩ := hlogSame q stQ hqp hqM
      have h1 := inv0.terms q stQ0 hq0 e (hlogQ ▸ he)
      have h2 := currentTerm_le_maxTermOfNodes hq0
      omega

/-! ## Section 3: Appending dummy transactions + target transaction + signature -/

private def maxCommitOfNodes (ns : List (NodeID × NodeState)) : Nat :=
  ns.foldl (fun acc p => max acc p.2.commitIndex) 0

private theorem commitIndex_le_maxCommitOfNodes {ns : List (NodeID × NodeState)}
    {u : NodeID} {st : NodeState} (hmem : (u, st) ∈ ns)
    : st.commitIndex <= maxCommitOfNodes ns := by
  have hgen : forall (xs : List (NodeID × NodeState)) (init : Nat),
      (u, st) ∈ xs -> st.commitIndex <= xs.foldl (fun acc p => max acc p.2.commitIndex) init := by
    intro xs; induction xs with
    | nil => intro _ h; cases h
    | cons hd tl ih =>
        intro init h; simp only [List.foldl_cons]
        rcases List.mem_cons.mp h with rfl | htl
        · have hge : forall (ys : List (NodeID × NodeState)) (a : Nat),
              a <= ys.foldl (fun acc p => max acc p.2.commitIndex) a := by
            intro ys; induction ys with
            | nil => intro a; exact Nat.le_refl _
            | cons _ _ ihy =>
                intro a; simp only [List.foldl_cons]; exact Nat.le_trans (Nat.le_max_left _ _) (ihy _)
          exact Nat.le_trans (Nat.le_max_right _ _) (hge tl _)
        · exact ih _ htl
  exact hgen ns 0 hmem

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

private def dummyTxEntries (n : Nat) (term : Nat) : List Entry :=
  List.replicate n { term, content := .transaction 0 {} }

private def dummyTxInputs (n : Nat) : List AppendEntryInput :=
  List.replicate n { content := .transaction 0 {}, flushes := [] }

private theorem foldlM_dummyTx_run (self : NodeID) (n : Nat) (state : NodeState)
    (outs : Outputs NodeID Message Notification)
    : ((dummyTxInputs n).foldlM
        (fun (st : NodeState) (entry : AppendEntryInput) => do
          let st <- Model.Node.appendEntry (Capabilities.record self) self st
                      entry.content
          entry.flushes.foldlM
            (fun st (d, e) =>
              Model.Node.sendEntries (Capabilities.record self) self st d e)
            st)
        state).run
        outs
      = some
          (
            { state with log := state.log ++ dummyTxEntries n state.currentTerm },
            outs
          ) := by
  induction n generalizing state with
  | zero => simp [dummyTxInputs, dummyTxEntries, StateT.run, pure, StateT.pure]
  | succ k ih =>
      simp only [dummyTxInputs, List.replicate_succ, List.foldlM_cons]
      have h1 := appendEntry_tx_run self state 0 outs
      have h2 := ih { state with log := state.log ++ [{ term := state.currentTerm, content := .transaction 0 {} }] }
      simp only [bind, StateT.bind, StateT.run, List.foldlM_nil, pure, StateT.pure] at h1 h2 ⊢
      rw [h1]
      simp only [Option.bind_some]
      simpa [dummyTxInputs, dummyTxEntries, List.replicate_succ, List.append_assoc] using h2

private theorem highestCommittableIndex_eq_len_of_all_rep {state : NodeState}
    {self : NodeID} (hgt : state.commitIndex < state.log.length)
    (hsig : isSignatureAt state.log state.log.length = true)
    (hterm : termAt state.log state.log.length = state.currentTerm)
    (hcfgNe : configurationHistory state.log ≠ [])
    (hcfgNonempty : forall c, c ∈ configurationHistory state.log -> c.nodes.Nonempty)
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
  have hsubAct : forall c, c ∈ activeConfigurations state.log ciMid -> c.nodes ⊆ state.activeMembers := by
    intro c hc
    have hsub : List.Sublist (activeConfigurations state.log ciMid) state.activeConfigurations := by
      unfold NodeState.activeConfigurations activeConfigurations; dsimp only
      have hfiltLe : ((configurationHistory state.log).filter fun c => decide (c.index <= state.commitIndex)).length
          <= ((configurationHistory state.log).filter fun c => decide (c.index <= ciMid)).length := by
        have hmono : forall (xs : List Configuration),
            (xs.filter fun c => decide (c.index <= state.commitIndex)).length
            <= (xs.filter fun c => decide (c.index <= ciMid)).length := by
          intro xs; induction xs with
          | nil => exact Nat.le_refl _
          | cons hd tl ih =>
              simp only [List.filter_cons]
              by_cases h1 : hd.index <= state.commitIndex
              · have h2 : hd.index <= ciMid := Nat.le_trans h1 hciMidBounds.1
                simp [h1, h2]; exact ih
              · by_cases h2 : hd.index <= ciMid
                · simp [h1, h2]; omega
                · simp [h1, h2]; exact ih
        exact hmono _
      have hdrop : forall (xs : List Configuration) {a b : Nat}, a <= b -> List.Sublist (xs.drop b) (xs.drop a) := by
        intro xs a b hab
        have h1 : xs.drop b = (xs.drop a).drop (b - a) := by rw [List.drop_drop, Nat.add_sub_cancel' hab]
        rw [h1]; exact List.drop_sublist _ _
      exact hdrop _ (Nat.sub_le_sub_right hfiltLe 1)
    intro x hx
    exact mem_configurationMembers_iff.mpr ⟨c, hsub.mem hc, hx⟩
  have hq : hasQuorum ((activeConfigurations state.log ciMid).filter fun c => c.index <= state.log.length)
      (state.activeMembers.filter fun node => node = self \/ state.matchIndex node >= state.log.length) := by
    rw [hrepEq, hfiltEq]
    refine ⟨hactMidNe, List.all_eq_true.mpr fun c hc => ?_⟩
    simp only [decide_eq_true_eq, hasConfigurationMajority]
    have hne := hcfgNonempty c ((Safety.activeConfigurations_sublist _ _).mem hc)
    have hinter : state.activeMembers ∩ c.nodes = c.nodes := by
      apply Finset.ext; intro x
      simp only [Finset.mem_inter, and_iff_right_iff_imp]
      exact fun hx => hsubAct c hc hx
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

private theorem highestCommittableIndex_eq_or_len {state : NodeState} {self : NodeID}
    (hunique
      : forall i,
          state.commitIndex < i
          -> i < state.log.length
          -> isSignatureAt state.log i = true
          -> termAt state.log i ≠ state.currentTerm)
    : highestCommittableIndex state self = state.commitIndex
      \/ highestCommittableIndex state self = state.log.length := by
  unfold highestCommittableIndex; dsimp only
  have hrange : List.range (state.log.length + 1) = List.range state.log.length ++ [state.log.length] :=
    List.range_succ
  rw [hrange, List.foldl_append, List.foldl_cons, List.foldl_nil]
  have hgen : forall (xs : List Nat),
      (forall i, i ∈ xs -> i < state.log.length) ->
      xs.foldl (fun ci idx =>
        if idx > ci /\ isSignatureAt state.log idx = true /\ termAt state.log idx = state.currentTerm
            /\ hasQuorum ((activeConfigurations state.log ci).filter fun c => c.index <= idx)
                (state.activeMembers.filter fun node => node = self \/ state.matchIndex node >= idx)
        then idx else ci) state.commitIndex = state.commitIndex := by
    intro xs hxs; induction xs with
    | nil => rfl
    | cons hd tl ih =>
        simp only [List.foldl_cons]
        have hlt := hxs hd List.mem_cons_self
        have hfalse : Not (hd > state.commitIndex /\ isSignatureAt state.log hd = true
            /\ termAt state.log hd = state.currentTerm
            /\ hasQuorum ((activeConfigurations state.log state.commitIndex).filter fun c => c.index <= hd)
                (state.activeMembers.filter fun node => node = self \/ state.matchIndex node >= hd)) := by
          intro ⟨hgt, hsig, hterm, _⟩
          exact hunique hd hgt hlt hsig hterm
        rw [ite_eq_right_iff.mpr fun h => absurd h hfalse]
        exact ih fun i hi => hxs i (List.mem_cons_of_mem _ hi)
  rw [hgen (List.range state.log.length) fun i hi => List.mem_range.mp hi]
  split
  · exact Or.inr rfl
  · exact Or.inl rfl

private theorem append_batch_step {config : Finset NodeID} {nodes : List NodeID}
    {state : Model.State} {p : NodeID} {stP : NodeState}
    (reach : (Model.transitionSystem config nodes).Reachable state)
    (hpMem : (p, stP) ∈ state.nodes)
    (hrole : stP.role = .primary)
    (hnotRet : Not (stP.isRetiredCommitted p))
    (hsigNe : stP.signedActiveConfigurations ≠ [])
    (M : Nat) (reqId : ReqID)
    : let extra : List Entry :=
        dummyTxEntries M stP.currentTerm
        ++ [
          { term := stP.currentTerm, content := .transaction reqId {} },
          { term := stP.currentTerm, content := .signature }
        ]
      let stApp : NodeState := { stP with log := stP.log ++ extra }
      exists actions mid stP',
        Run (Model.transitionSystem config nodes) state actions mid
        /\ (p, stP') ∈ mid.nodes
        /\ (forall u stU, u ≠ p -> ((u, stU) ∈ mid.nodes <-> (u, stU) ∈ state.nodes))
        /\ stP'.log = stApp.log
        /\ stP'.currentTerm = stP.currentTerm
        /\ stP'.sentIndex = stP.sentIndex
        /\ stP'.matchIndex = stP.matchIndex
        /\ (stP.activeMembers.erase p = ∅ -> stP'.commitIndex = stApp.log.length)
        /\ ((forall e, e ∈ stP.log -> e.term < stP.currentTerm)
            -> stP'.commitIndex = stApp.log.length
                \/ (stP' = stApp
                    /\ stP'.commitIndex < stApp.log.length
                    /\ stP'.activeConfigurations = stP.activeConfigurations
                    /\ Not (stP'.isRetiredCommitted p))) := by
  intro extra stApp
  have hnodup := (state_nodup_of_reachable reach).1
  let _ : Config.InitialConfiguration := ⟨config⟩
  obtain ⟨rest, exec⟩ := Safety.exec_of_reachable reach
  have hbounds := nodeBounds_of_exec exec state p stP List.mem_cons_self hpMem
  have hfP : CommitFrontier stP := Safety.Seen.frontier exec ⟨state, List.mem_cons_self, hpMem⟩
  let batch : List AppendEntryInput :=
    dummyTxInputs M ++ [{ content := .transaction reqId {}, flushes := [] }, { content := .signature, flushes := [] }]
  have hbatchNe : Not (batch = []) := by simp [batch]
  have hnoCfgExtra : forall e, e ∈ extra -> e.content.metadata.configuration = none := by
    intro e he
    simp only [extra, dummyTxEntries, List.mem_append, List.mem_replicate, List.mem_cons, List.not_mem_nil, or_false] at he
    rcases he with ⟨_, rfl⟩ | rfl | rfl <;> rfl
  have hhistEq : configurationHistory stApp.log = configurationHistory stP.log :=
    configurationHistory_append_no_cfg stP.log extra hnoCfgExtra
  have hhistNe : configurationHistory stApp.log ≠ [] := by
    rw [hhistEq]
    intro hemp
    obtain ⟨c, hcM⟩ := List.exists_mem_of_ne_nil _ hsigNe
    have hcH := (Safety.activeConfigurations_sublist _ _).mem (List.mem_filter.mp hcM).1
    rw [hemp] at hcH; cases hcH
  have hlenApp : stApp.log.length = stP.log.length + M + 2 := by
    simp [stApp, extra, dummyTxEntries]; omega
  have hciLt : stP.commitIndex < stApp.log.length := by have := hfP.1; omega
  have hlastEntry : stApp.log[stApp.log.length - 1]'(by omega)
      = { term := stP.currentTerm, content := .signature } := by
    let pre : List Entry :=
      stP.log ++ dummyTxEntries M stP.currentTerm
      ++ [{ term := stP.currentTerm, content := .transaction reqId {} }]
    have h1 : stApp.log = pre ++ [{ term := stP.currentTerm, content := .signature }] := by
      simp [stApp, pre, extra, List.append_assoc]
    have hlen1 : pre.length = stApp.log.length - 1 := by
      simp [pre, hlenApp, dummyTxEntries]; omega
    have hget : (pre ++ [{ term := stP.currentTerm, content := .signature }])[stApp.log.length - 1]'(by rw [← h1]; omega)
        = { term := stP.currentTerm, content := .signature } := by
      rw [List.getElem_append_right (by omega : pre.length <= stApp.log.length - 1)]
      simp [hlen1]
    have hget2 : stApp.log[stApp.log.length - 1]'(by omega)
        = (pre ++ [{ term := stP.currentTerm, content := .signature }])[stApp.log.length - 1]'(by rw [← h1]; omega) := by
      simp [h1]
    exact hget2.trans hget
  have hsigAtL : isSignatureAt stApp.log stApp.log.length = true := by
    unfold isSignatureAt entryAt?
    have hne0 : stApp.log.length ≠ 0 := by omega
    simp only [hne0, ite_false]
    rw [List.getElem?_eq_getElem (by omega)]
    simp [hlastEntry, EntryContent.isSignature]
  have htermAtL : termAt stApp.log stApp.log.length = stP.currentTerm := by
    unfold termAt entryAt?
    have hne0 : stApp.log.length ≠ 0 := by omega
    simp only [hne0, ite_false]
    rw [List.getElem?_eq_getElem (by omega)]
    simp [hlastEntry]
  -- Evaluate `appendBatch` up to `advanceCommit`!
  have hfoldBatch : (batch.foldlM (fun (st : NodeState) (entry : AppendEntryInput) => do
      let st <- Model.Node.appendEntry (Capabilities.record p) p st entry.content
      entry.flushes.foldlM (fun st (d, e) => Model.Node.sendEntries (Capabilities.record p) p st d e) st) stP).run {}
      = some (stApp, {}) := by
    dsimp only [batch]
    rw [List.foldlM_append]
    have h1 := foldlM_dummyTx_run p M stP {}
    let st1 : NodeState := { stP with log := stP.log ++ dummyTxEntries M stP.currentTerm }
    let st2 : NodeState := { st1 with log := st1.log ++ [{ term := stP.currentTerm, content := .transaction reqId {} }] }
    have h2 := appendEntry_tx_run p st1 reqId {}
    have hst2Ne : st2.log ≠ [] := by simp [st2]
    have h3 := appendEntry_sig_run p st2 hst2Ne {}
    simp only [bind, StateT.bind, StateT.run, pure, StateT.pure, List.foldlM_cons, List.foldlM_nil] at h1 h2 h3 ⊢
    rw [h1]; simp only [Option.bind_some]
    have h2' : (Model.Node.appendEntry (Capabilities.record p) p st1 (EntryContent.transaction reqId { })).run { }
        = some (st2, { }) := h2
    simp only [StateT.run] at h2'
    rw [h2']; simp only [Option.bind_some]
    have h3' : (Model.Node.appendEntry (Capabilities.record p) p st2 EntryContent.signature).run { }
        = some ({ st2 with log := st2.log ++ [{ term := stP.currentTerm, content := EntryContent.signature }] }, { }) := h3
    simp only [StateT.run] at h3'
    rw [h3']; simp only [Option.bind_some]
    simp [stApp, st2, st1, extra, List.append_assoc]
  -- Run `advanceCommit` on `stApp`!
  -- Notice `advanceCommit` ALWAYS succeeds (`some (stP', outs)`), keeping `log`, `currentTerm`, `sentIndex`, `matchIndex` unchanged!
  have hadvRun : exists stP' outs,
      (Model.Node.advanceCommit (Capabilities.record p) stApp p).run {} = some (stP', outs)
      /\ stP'.log = stApp.log /\ stP'.currentTerm = stP.currentTerm
      /\ stP'.sentIndex = stP.sentIndex /\ stP'.matchIndex = stP.matchIndex
      /\ (highestCommittableIndex stApp p <= stApp.commitIndex -> stP' = stApp)
      /\ (stApp.commitIndex < highestCommittableIndex stApp p -> stP'.commitIndex = highestCommittableIndex stApp p) := by
    unfold Model.Node.advanceCommit
    by_cases hle : highestCommittableIndex stApp p <= stApp.commitIndex
    · refine ⟨stApp, {}, by rw [ite_eq_left_iff.mpr fun h => absurd hle h]; rfl, rfl, rfl, rfl, rfl, fun _ => rfl, fun h => by omega⟩
    · have hgt : stApp.commitIndex < highestCommittableIndex stApp p := Nat.lt_of_not_le hle
      let stRec := stApp.recordCommit p (highestCommittableIndex stApp p)
      have hrecFields : stRec.log = stApp.log /\ stRec.currentTerm = stP.currentTerm
          /\ stRec.sentIndex = stP.sentIndex /\ stRec.matchIndex = stP.matchIndex
          /\ stRec.commitIndex = highestCommittableIndex stApp p := by
        dsimp only [stRec]; unfold NodeState.recordCommit; dsimp only; split <;> exact ⟨rfl, rfl, rfl, rfl, rfl⟩
      by_cases hretR : stRec.isRetiredCommitted p
      · by_cases hprimR : stApp.role = .primary
        · have hnom : exists outN,
              (Model.Node.nominateSuccessor (Capabilities.record p) stApp p
                (retiredCommittedNodes (stRec.log.take (stRec.retiredCommittedIndex.getD (highestCommittableIndex stApp p))))).run {}
              = some (stApp, outN) := by
            unfold Model.Node.nominateSuccessor guard
            rw [ite_eq_left_iff.mpr fun h => absurd hprimR h]
            simp only [pure_bind]
            cases hfs
                  : findSuccessor stApp p
                      (retiredCommittedNodes
                        (stRec.log.take
                          (stRec.retiredCommittedIndex.getD
                            (highestCommittableIndex stApp p)))) with
            | none => exact ⟨{}, by simp [StateT.run, pure, StateT.pure]⟩
            | some succ =>
                refine ⟨{ outgoing := [{ source := p, target := succ, payload := .proposeRequestVoteRequest stApp.currentTerm }], notifications := [] }, ?_⟩
                rfl
          obtain ⟨outN, hnomRun⟩ := hnom
          refine ⟨
            stRec,
            outN,
            ?_,
            hrecFields.1,
            hrecFields.2.1,
            hrecFields.2.2.1,
            hrecFields.2.2.2.1,
            fun h => by omega,
            fun _ => hrecFields.2.2.2.2
          ⟩
          rw [ite_eq_right_iff.mpr fun h => absurd h hle]
          dsimp only
          rw [ite_eq_left_iff.mpr fun h => absurd hretR h, ite_eq_left_iff.mpr fun h => absurd hprimR h]
          simp only [bind, StateT.bind, StateT.run, pure, StateT.pure] at hnomRun ⊢
          rw [hnomRun]; rfl
        · refine ⟨stRec, {}, ?_, hrecFields.1, hrecFields.2.1, hrecFields.2.2.1, hrecFields.2.2.2.1,
            fun h => by omega, fun _ => hrecFields.2.2.2.2⟩
          rw [ite_eq_right_iff.mpr fun h => absurd h hle]; dsimp only
          rw [ite_eq_left_iff.mpr fun h => absurd hretR h, ite_eq_right_iff.mpr fun h => absurd h hprimR]; rfl
      · refine ⟨stRec, {}, ?_, hrecFields.1, hrecFields.2.1, hrecFields.2.2.1, hrecFields.2.2.2.1,
          fun h => by omega, fun _ => hrecFields.2.2.2.2⟩
        rw [ite_eq_right_iff.mpr fun h => absurd h hle]; dsimp only
        rw [ite_eq_right_iff.mpr fun h => absurd h hretR]; rfl
  obtain ⟨stP', outs, hadv, hlog', hterm', hsi', hmi', hnoop, hgtCi⟩ := hadvRun
  have hran : (Model.Node.act (Capabilities.record p) p stP (.append batch)).run {} = some (stP', outs) := by
    unfold Model.Node.act appendBatch guard
    dsimp only
    have hcond : stP.role = .primary /\ Not (stP.isRetiredCommitted p) /\ Not (batch = []) :=
      ⟨hrole, hnotRet, hbatchNe⟩
    rw [ite_eq_left_iff.mpr fun h => absurd hcond h]
    simp only [bind, StateT.bind, StateT.run, pure, StateT.pure, Option.bind_some] at hfoldBatch hadv ⊢
    rw [hfoldBatch]; exact hadv
  have hstep := step_local_run (config := config) (nodes := nodes) hnodup hpMem (fun _ h => by cases h) hran
  let mid : Model.State := { nodes := replaceNode state.nodes p stP', network := state.network ++ outs.outgoing }
  have hactAppEq : stApp.activeConfigurations = stP.activeConfigurations := by
    unfold NodeState.activeConfigurations activeConfigurations; dsimp only; rw [hhistEq]
  have hactMemAppEq : stApp.activeMembers = stP.activeMembers := by
    unfold NodeState.activeMembers; rw [hactAppEq]
  -- Wait: if `stP'.commitIndex = stP.commitIndex`, then `stP'.activeConfigurations = stP.activeConfigurations`;
  -- what if `stP'.commitIndex > stP.commitIndex` AND `< stApp.log.length`?
  -- Wait: in `append_batch_step`, we ONLY need `stP'.activeConfigurations = stP.activeConfigurations` when `stP'.commitIndex = stP.commitIndex`!
  -- Wait: what if `stP` ALREADY had an earlier term-`stP.currentTerm` signature in `stP.log` AND was in the solo fast path?
  -- In the solo fast path, `stP.activeMembers.erase p = ∅`, so `highestCommittableIndex stApp p = stApp.log.length` (the `Or.inl` branch!),
  -- where we DON'T EVEN NEED `stP'.activeConfigurations = stP.activeConfigurations`!
  -- And in the fresh-term path, `stP.log` has NO entries of term `stP.currentTerm` (`forall e ∈ stP.log, e.term < stP.currentTerm`),
  -- so the ONLY term-`stP.currentTerm` signature in `stApp.log` is `stApp.log.length`!
  -- Therefore `highestCommittableIndex stApp p` is EITHER `stApp.commitIndex` OR `stApp.log.length`!!
  refine ⟨
    [.local p (.append batch)],
    mid,
    stP',
    Run.single hstep,
    mem_replaceNode_self hpMem,
    fun u stU hup =>
      ⟨
        fun hm => by
          rcases mem_replaceNode hm with ⟨rfl, _⟩ | ⟨_, old⟩; exact absurd rfl hup; exact old,
        mem_replaceNode_other hup
      ⟩,
    hlog',
    hterm',
    hsi',
    hmi',
    ?_,
    ?_
  ⟩
  · intro hemp
    have hrepSolo : forall q, q ∈ stApp.activeMembers -> q = p \/ stApp.matchIndex q >= stApp.log.length := by
      intro q hq
      rw [hactMemAppEq] at hq
      by_cases hqp : q = p
      · exact Or.inl hqp
      · exfalso
        have : q ∈ stP.activeMembers.erase p := Finset.mem_erase.mpr ⟨hqp, hq⟩
        rw [hemp] at this; exact Finset.notMem_empty q this
    have hhci := highestCommittableIndex_eq_len_of_all_rep (self := p) hciLt hsigAtL htermAtL hhistNe
      (fun c hc => hbounds.2 c (hhistEq ▸ hc)) hrepSolo
    exact (hgtCi (hhci.symm ▸ hciLt)).trans hhci
  · intro hterms
    have hunique : forall i, stApp.commitIndex < i -> i < stApp.log.length ->
        isSignatureAt stApp.log i = true -> termAt stApp.log i ≠ stApp.currentTerm := by
      intro i hgtCi hltL hsigI
      have hne0 : i ≠ 0 := by omega
      by_cases hiOld : i <= stP.log.length
      · unfold termAt entryAt?
        simp only [hne0, ite_false]
        rw [List.getElem?_eq_getElem (by omega)]
        have hget : stApp.log[i - 1]'(by omega) = stP.log[i - 1]'(by omega) := by
          simp only [stApp, List.getElem_append_left (by omega : i - 1 < stP.log.length)]
        simp only [hget, Option.map_some, Option.getD_some]
        have := hterms stP.log[i - 1] (List.getElem_mem (by omega))
        change stP.log[i - 1].term ≠ stP.currentTerm; omega
      · exfalso
        unfold isSignatureAt entryAt? at hsigI
        simp only [hne0, ite_false] at hsigI
        rw [List.getElem?_eq_getElem (by omega)] at hsigI
        have hextraLen : extra.length = M + 2 := by simp [extra, dummyTxEntries]
        have hiLtLen : i < stP.log.length + M + 2 := hlenApp ▸ hltL
        have hkLt : i - 1 - stP.log.length < M + 1 := by omega
        have hkExtra : i - 1 - stP.log.length < extra.length := by omega
        have hget : stApp.log[i - 1]'(by omega) = extra[i - 1 - stP.log.length]'hkExtra := by
          simp only [stApp, List.getElem_append_right (by omega : stP.log.length <= i - 1)]
        rw [hget] at hsigI
        have htx : extra[i - 1 - stP.log.length]'hkExtra = { term := stP.currentTerm, content := .transaction 0 {} }
            \/ extra[i - 1 - stP.log.length]'hkExtra = { term := stP.currentTerm, content := .transaction reqId {} } := by
          let j := i - 1 - stP.log.length
          change extra[j]'hkExtra = _ \/ extra[j]'hkExtra = _
          by_cases hkM : j < M
          · left
            have hrepLen : (dummyTxEntries M stP.currentTerm).length = M := List.length_replicate
            have h1 : extra[j]'hkExtra = (dummyTxEntries M stP.currentTerm)[j]'(by omega) := by
              simp only [extra, List.getElem_append_left (by omega : j < (dummyTxEntries M stP.currentTerm).length)]
            rw [h1]; simp [dummyTxEntries]
          · right
            have hrepLen : (dummyTxEntries M stP.currentTerm).length = M := List.length_replicate
            have hjLt : j < M + 1 := hkLt
            have h1 : extra[j]'hkExtra
                = ([{ term := stP.currentTerm, content := .transaction reqId {} },
                    { term := stP.currentTerm, content := .signature }] : List Entry)[j - M]'(by simp; omega) := by
              simp only [extra, List.getElem_append_right (by omega : (dummyTxEntries M stP.currentTerm).length <= j), hrepLen]
            have heqM : j - M = 0 := by omega
            rw [h1]; simp [heqM]
        rcases htx with h1 | h1 <;> simp [h1, EntryContent.isSignature] at hsigI
    rcases highestCommittableIndex_eq_or_len (self := p) hunique with heqCi | heqLen
    · right
      have hstEq : stP' = stApp := hnoop (by rw [heqCi]; exact Nat.le_refl _)
      have hnone := retiredCommittedIndex_none_of_not_retired reach hpMem hnotRet
      have hnotRetApp : Not (stApp.isRetiredCommitted p) := by
        intro hret; have hs := Deadlock.Local.latch_of_retired hret; simp [stApp, hnone] at hs
      exact ⟨hstEq, by rw [hstEq]; exact hciLt, by rw [hstEq]; exact hactAppEq, by rw [hstEq]; exact hnotRetApp⟩
    · left
      exact (hgtCi (heqLen.symm ▸ hciLt)).trans heqLen

/-! ## Section 4: `findHighestPossibleMatch` lemmas, backtracking, and 1-by-1 replication -/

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

/-- Backtrack `p.sentIndex q` via empty heartbeats + NACKs until `appendEntryMatchesLog` holds at `k = p.sentIndex q`,
preserving `q.commitIndex <= k <= p.log.length`, `q.currentTerm = T`, `q.isNewFollower = true`,
and leaving `p.log`, `p.commitIndex`, `p.matchIndex`, `q.log`, `q.commitIndex`, and all other nodes unchanged! -/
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
        -- Step 1: `p` runs `sendEntries q k` (empty heartbeat at `k`)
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
        -- Step 2: deliver `envReq` to `q` -> `q` bumps term to `stP.currentTerm` (keeping `isNewFollower = true`), rejects & sends NACK!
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
        -- Step 3: deliver NACK to `p` -> `p.sentIndex q` strictly decreases to `k' < k` while keeping `stQ.commitIndex <= k'`!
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
        -- Prove `k' < k` AND `stQ.commitIndex <= k'`!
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

private theorem handleAEReq_accept_run (q p : NodeID) (st : NodeState)
    (req : AppendEntriesRequest)
    (hnotCand
      : Not
          (req.term = st.currentTerm
            /\ (st.role = .candidate \/ st.role = .preVoteCandidate)))
    (hnotRej : Not (req.term < st.currentTerm \/ Not (appendEntryMatchesLog st req)))
    (hnoBlock
      : Not
          (req.prevLogIndex < st.commitIndex
            \/ ((firstTermConflictIndex { st with primaryKnown := true } req).isSome
                /\ !st.isNewFollower)))
    : let st3 := { st with primaryKnown := true }
      let st4 :=
        match firstTermConflictIndex st3 req with
        | none => st3
        | some index =>
            { st3 with log := st3.log.take (index - 1), isNewFollower := false }
      let res := handleAppendEntiresFromPrimary q st4 req
      (handleAppendEntriesRequest (Capabilities.record q) q p st req).run {}
      = some
          (
            res.1,
            {
              outgoing :=
                [{ source := q, target := p, payload := .appendEntriesResponse res.2 }],
              notifications := []
            }
          ) := by
  unfold handleAppendEntriesRequest
  rw [ite_eq_right_iff.mpr fun h => absurd h hnotCand]
  rw [ite_eq_right_iff.mpr fun h => absurd h hnotRej]
  dsimp only
  rw [ite_eq_right_iff.mpr fun h => absurd h hnoBlock]
  rfl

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

/-- Replicate `p.log` to `q` from `k = stP.sentIndex q < stP.log.length` (with `k + (d + 1) = stP.log.length`)
one entry at a time, updating `matchIndex q` to `stP.log.length` (or committing `stP.log.length` early). -/
private theorem replicate_peer_pos {config : Finset NodeID} {nodes : List NodeID}
    {p q : NodeID} (hqp : q ≠ p)
    (d : Nat)
    : forall (state : Model.State) (stP stQ : NodeState),
        (Model.transitionSystem config nodes).Reachable state
        -> (p, stP) ∈ state.nodes
        -> (q, stQ) ∈ state.nodes
        -> stP.role = .primary
        -> Not (stP.isRetiredCommitted p)
        -> q ∈ stP.activeMembers.erase p
        -> stP.commitIndex < stP.log.length
        -> (forall i,
              stP.commitIndex < i
              -> i < stP.log.length
              -> isSignatureAt stP.log i = true
              -> termAt stP.log i ≠ stP.currentTerm)
        -> stP.sentIndex q + (d + 1) = stP.log.length
        -> stQ.commitIndex <= stP.sentIndex q
        -> (stQ.currentTerm < stP.currentTerm
            \/ (stQ.currentTerm = stP.currentTerm
                /\ (stQ.isNewFollower = true \/ stQ.log.length = stP.sentIndex q)))
        -> appendEntryMatchesLog stQ (makeAppendEntriesRequest stP q (stP.sentIndex q))
        -> exists actions mid stP',
            Run (Model.transitionSystem config nodes) state actions mid
            /\ (p, stP') ∈ mid.nodes
            /\ (forall u stU,
                  u ≠ p -> u ≠ q -> ((u, stU) ∈ mid.nodes <-> (u, stU) ∈ state.nodes))
            /\ stP'.log = stP.log
            /\ stP'.currentTerm = stP.currentTerm
            /\ (stP'.commitIndex = stP.log.length
                \/ (stP'.role = .primary
                    /\ Not (stP'.isRetiredCommitted p)
                    /\ stP'.commitIndex = stP.commitIndex
                    /\ stP'.retiredCommittedIndex = stP.retiredCommittedIndex
                    /\ stP'.sentIndex = CCF.Function.update stP.sentIndex q stP.log.length
                    /\ stP'.matchIndex
                        = CCF.Function.update stP.matchIndex q
                            (max (stP.matchIndex q) stP.log.length)
                    /\ highestCommittableIndex stP' p = stP'.commitIndex)) := by
  induction d with
  | zero =>
      intro state stP stQ reach hpMem hqMem hrole hnotRet hqAct hciLt hunique hrem hciLe hqTerm hmatch
      -- Single 1-entry replication step from `k = stP.sentIndex q` to `k + 1 = stP.log.length`!
      have hnodup := (state_nodup_of_reachable reach).1
      let k := stP.sentIndex q
      have hkLt : k < stP.log.length := by omega
      have hqElig : q ∈ eligiblePeers stP p := by
        unfold eligiblePeers
        have ⟨h1, h2⟩ := Finset.mem_erase.mp hqAct
        exact Finset.mem_erase.mpr ⟨h1, Finset.mem_union.mpr (Or.inl h2)⟩
      -- Step 1: `p` runs `sendEntries q (k + 1)`
      let e := stP.log[k]'hkLt
      have hmsg1 : messageEntries stP.log k (k + 1) = [e] := by
        unfold messageEntries
        have hdrop : stP.log.drop k = e :: stP.log.drop (k + 1) := by
          rw [List.drop_eq_getElem_cons hkLt]
        rw [hdrop, Nat.add_sub_cancel_left]; rfl
      have htermK1 : termAt stP.log (k + 1) = e.term := by
        unfold termAt entryAt?; simp only [Nat.succ_ne_zero, ite_false, Nat.add_sub_cancel]
        rw [List.getElem?_eq_getElem hkLt]; rfl
      let req := makeAppendEntriesRequest stP q (k + 1)
      let envReq : Model.Envelope := { source := p, target := q, payload := .appendEntriesRequest req }
      let stP1 : NodeState := { stP with sentIndex := CCF.Function.update stP.sentIndex q (k + 1) }
      have hran1 : (Model.Node.act (Capabilities.record p) p stP (.sendEntries q (k + 1))).run {}
          = some (stP1, { outgoing := [envReq], notifications := [] }) := by
        unfold Model.Node.act Model.Node.sendEntries guard
        have hcond : stP.role = .primary /\ q ∈ eligiblePeers stP p /\ stP.sentIndex q <= k + 1
            /\ k + 1 <= stP.log.length
            /\ ((messageEntries stP.log (stP.sentIndex q) (k + 1)).all fun entry => entry.term == termAt stP.log (k + 1)) = true
            /\ (Not (stP.isRetiredCommitted p) \/ stP.sentIndex q + 1 <= k + 1) :=
          ⟨hrole, hqElig, Nat.le_succ k, hkLt, by change ((messageEntries stP.log k (k + 1)).all _) = true; rw [hmsg1, htermK1]; simp, Or.inl hnotRet⟩
        dsimp only
        rw [ite_eq_left_iff.mpr fun h => absurd hcond h]
        simp only [pure_bind]; rfl
      have hstep1 := step_local_run (config := config) (nodes := nodes) hnodup hpMem (fun _ h => by cases h) hran1
      let s1 : Model.State := { nodes := replaceNode state.nodes p stP1, network := state.network ++ [envReq] }
      have hnodup1 : (s1.nodes.map Prod.fst).Nodup := by rw [replaceNode_keys]; exact hnodup
      have hpMem1 : (p, stP1) ∈ s1.nodes := mem_replaceNode_self hpMem
      have hqMem1 : (q, stQ) ∈ s1.nodes := mem_replaceNode_other hqp hqMem
      have henvReqIn : envReq ∈ s1.network := List.mem_append_right _ List.mem_cons_self
      -- Step 2: deliver `envReq` to `q` -> `q` accepts and sends ACK `{ term := stP.currentTerm, success := true, lastLogIndex := k + 1 }`!
      let stQ1 := updateTerm stQ stP.currentTerm
      have hstQ1Fields : stQ1.currentTerm = stP.currentTerm /\ stQ1.log = stQ.log /\ stQ1.commitIndex = stQ.commitIndex
          /\ (stQ1.isNewFollower = true \/ stQ1.log.length = k) := by
        dsimp only [stQ1]; unfold updateTerm
        rcases hqTerm with hlt | ⟨heq, hnf⟩
        · exact ⟨by simp [hlt, becomeAwareOfNewTerm], by simp [hlt, becomeAwareOfNewTerm],
            by simp [hlt, becomeAwareOfNewTerm], Or.inl (by simp [hlt, becomeAwareOfNewTerm])⟩
        · exact ⟨by simp [heq], by simp [heq], by simp [heq], by simpa [heq] using hnf⟩
      let stQ2 := if req.term = stQ1.currentTerm /\ (stQ1.role = .candidate \/ stQ1.role = .preVoteCandidate)
                  then becomeAwareOfNewTerm stQ1 req.term else stQ1
      have hstQ2Fields : stQ2.currentTerm = stP.currentTerm /\ stQ2.log = stQ.log /\ stQ2.commitIndex = stQ.commitIndex
          /\ (stQ2.isNewFollower = true \/ stQ2.log.length = k) := by
        dsimp only [stQ2]; split
        · exact ⟨by simp [becomeAwareOfNewTerm, req, makeAppendEntriesRequest], by simp [becomeAwareOfNewTerm, hstQ1Fields.2.1],
            by simp [becomeAwareOfNewTerm, hstQ1Fields.2.2.1], Or.inl (by simp [becomeAwareOfNewTerm])⟩
        · exact hstQ1Fields
      have hmatch2 : appendEntryMatchesLog stQ2 req := by
        unfold appendEntryMatchesLog at hmatch ⊢
        rw [hstQ2Fields.2.1]; exact hmatch
      have hnotRej : Not (req.term < stQ2.currentTerm \/ Not (appendEntryMatchesLog stQ2 req)) := by
        intro h; rcases h with h1 | h2
        · rw [hstQ2Fields.1] at h1; change stP.currentTerm < stP.currentTerm at h1; omega
        · exact h2 hmatch2
      let stQ3 : NodeState := { stQ2 with primaryKnown := true }
      let confIdx := firstTermConflictIndex stQ3 req
      have hnotCand2 : Not (req.term = stQ2.currentTerm /\ (stQ2.role = .candidate \/ stQ2.role = .preVoteCandidate)) := by
        dsimp only [stQ2]; split
        · intro ⟨_, hr⟩; rcases hr with h | h <;> simp [becomeAwareOfNewTerm] at h
        · rename_i hnc; exact hnc
      have hnoConfBlock : Not (req.prevLogIndex < stQ2.commitIndex \/ (confIdx.isSome /\ !stQ2.isNewFollower)) := by
        intro h; rcases h with h1 | ⟨h2, h3⟩
        · change k < stQ2.commitIndex at h1; rw [hstQ2Fields.2.2.1] at h1; omega
        · rcases hstQ2Fields.2.2.2 with hnf | hlenK
          · simp [hnf] at h3
          · have hcn := (firstTermConflictIndex_singleton (st := stQ3) (req := req) hmsg1).1 (Nat.le_of_eq hlenK)
            rw [show confIdx = none from hcn] at h2; cases h2
      let stQ4 : NodeState :=
        match firstTermConflictIndex stQ3 req with
        | none => stQ3
        | some index => { stQ3 with log := stQ3.log.take (index - 1), isNewFollower := false }
      let resQ := handleAppendEntiresFromPrimary q stQ4 req
      let ackResp : AppendEntriesResponse :=
        { term := stP.currentTerm, success := true, lastLogIndex := k + 1 }
      have hrespEq : resQ.2 = ackResp := by
        have hrecT : forall (s : NodeState) ci, (s.recordCommit q ci).currentTerm = s.currentTerm := by
          intro s ci; unfold NodeState.recordCommit; dsimp only; split <;> rfl
        have hfoldT
            : forall (xs : List Entry) (s : NodeState),
                (xs.foldl
                  (fun s entry =>
                    let s := { s with log := s.log ++ [entry] }
                    if entry.content.isSignature then
                      s.recordCommit q
                        (max s.commitIndex
                          (maxCommittableIndexUpTo s.log
                            (min req.primaryCommit
                              (req.prevLogIndex + req.entries.length))))
                    else
                      s)
                  s).currentTerm
                = s.currentTerm := by
          intro xs; induction xs with
          | nil => intro s; rfl
          | cons _ _ ihe =>
              intro s; simp only [List.foldl_cons]; rw [ihe]; split; exact hrecT _ _; rfl
        have hstQ4T : stQ4.currentTerm = stP.currentTerm := by
          cases hcf : firstTermConflictIndex stQ3 req with
          | none =>
              have h4 : stQ4 = stQ3 := by dsimp only [stQ4]; rw [hcf]
              rw [h4]; exact hstQ2Fields.1
          | some idx =>
              have h4 : stQ4 = { stQ3 with log := stQ3.log.take (idx - 1), isNewFollower := false } := by dsimp only [stQ4]; rw [hcf]
              rw [h4]; exact hstQ2Fields.1
        have hreqLen : req.prevLogIndex + req.entries.length = k + 1 := by
          change k + (messageEntries stP.log k (k + 1)).length = k + 1
          rw [hmsg1]; rfl
        dsimp only [resQ, ackResp]; unfold handleAppendEntiresFromPrimary; dsimp only
        rw [hrecT, hfoldT, hstQ4T, hreqLen]
      let envAck : Model.Envelope := { source := q, target := p, payload := .appendEntriesResponse ackResp }
      have hran2 : (Model.Node.receive (Capabilities.record q) q p stQ (.appendEntriesRequest req)).run {}
          = some (resQ.1, { outgoing := [envAck], notifications := [] }) := by
        have hobs : observeTerm stQ (.appendEntriesRequest req) = stQ1 := rfl
        unfold Model.Node.receive; dsimp only
        rw [ite_eq_right_iff.mpr (fun h => by cases h.1), hobs]
        have hst0 : (if req.term = stQ1.currentTerm /\ (stQ1.role = .candidate \/ stQ1.role = .preVoteCandidate)
            then becomeAwareOfNewTerm stQ1 req.term else stQ1) = stQ2 := rfl
        have hacc := handleAEReq_accept_run q p stQ2 req hnotCand2 hnotRej hnoConfBlock
        unfold handleAppendEntriesRequest at hacc ⊢
        rw [hst0]
        rw [ite_eq_right_iff.mpr fun h => absurd h hnotCand2] at hacc
        simpa [stQ3, stQ4, resQ, hrespEq, envAck] using hacc
      have hstep2 := step_deliver_run (config := config) (nodes := nodes) hnodup1 henvReqIn hqMem1 hran2
      let s2 : Model.State :=
        { nodes := replaceNode s1.nodes q resQ.1, network := removeOne envReq s1.network ++ [envAck] }
      have hnodup2 : (s2.nodes.map Prod.fst).Nodup := by rw [replaceNode_keys]; exact hnodup1
      have hpMem2 : (p, stP1) ∈ s2.nodes := mem_replaceNode_other hqp.symm hpMem1
      have henvAckIn : envAck ∈ s2.network := List.mem_append_right _ List.mem_cons_self
      -- Step 3: deliver ACK to `p`! `p` updates `matchIndex q := max (matchIndex q) (k + 1)` and calls `advanceCommit`!
      let stP2 : NodeState :=
        { stP1 with matchIndex := CCF.Function.update stP1.matchIndex q (max (stP1.matchIndex q) (k + 1)) }
      have hnotIgn3 : Not (true = true /\ q ∉ eligiblePeers stP1 p) := fun ⟨_, h⟩ => h hqElig
      have hobs3 : observeTerm stP1 (.appendEntriesResponse ackResp) = stP1 := by
        unfold observeTerm updateTerm; dsimp only; simp [hrole, ackResp, stP1]
      have hunique2 : forall i, stP2.commitIndex < i -> i < stP2.log.length ->
          isSignatureAt stP2.log i = true -> termAt stP2.log i ≠ stP2.currentTerm := hunique
      -- `highestCommittableIndex stP2 p` is either `stP2.commitIndex` or `stP2.log.length`!
      rcases highestCommittableIndex_eq_or_len (self := p) hunique2 with hnoAdv | hcommitL
      · -- Did not commit `L` yet (`advanceCommit` is a no-op -> returns `stP2`)!
        have hadv3 : (Model.Node.advanceCommit (Capabilities.record p) stP2 p).run {} = some (stP2, {}) := by
          unfold Model.Node.advanceCommit; rw [hnoAdv]; simp [StateT.run, pure, StateT.pure]
        have hran3 : (Model.Node.receive (Capabilities.record p) p q stP1 (.appendEntriesResponse ackResp)).run {}
            = some (stP2, {}) := by
          unfold Model.Node.receive; dsimp only
          rw [ite_eq_right_iff.mpr fun h => absurd h hnotIgn3, hobs3]
          unfold handleAppendEntriesResponse; dsimp only
          have hneP : (stP1.role != .primary) = false := by simp [hrole, stP1]
          have htermEq3 : ackResp.term = stP1.currentTerm := rfl
          simp only [hneP, Bool.false_eq_true, ite_false, ackResp, ite_true]
          rw [ite_eq_left_iff.mpr fun h => absurd htermEq3 h]
          exact hadv3
        have hstep3 := step_deliver_run (config := config) (nodes := nodes) hnodup2 henvAckIn hpMem2 hran3
        let s3 : Model.State :=
          { nodes := replaceNode s2.nodes p stP2, network := removeOne envAck s2.network ++ [] }
        have hrun3 := Run.cons hstep1 (Run.cons hstep2 (Run.single hstep3))
        refine ⟨_, s3, stP2, hrun3, mem_replaceNode_self hpMem2, ?_, rfl, rfl,
          Or.inr ⟨hrole, hnotRet, rfl, rfl, by simp [stP2, stP1, k, hrem], by simp [stP2, stP1, k, hrem], hnoAdv⟩⟩
        intro u stU hup huq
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
      · -- Committed `L` (`highestCommittableIndex stP2 p = stP.log.length > stP2.commitIndex`)!
        let stRec := stP2.recordCommit p stP.log.length
        have hrecFields : stRec.log = stP.log /\ stRec.currentTerm = stP.currentTerm
            /\ stRec.commitIndex = stP.log.length := by
          dsimp only [stRec]; unfold NodeState.recordCommit; dsimp only; split <;> exact ⟨rfl, rfl, rfl⟩
        have hadv3 : exists out3, (Model.Node.advanceCommit (Capabilities.record p) stP2 p).run {} = some (stRec, out3) := by
          unfold Model.Node.advanceCommit; rw [hcommitL]
          have hnotLe : Not (stP2.log.length <= stP2.commitIndex) := by
            change Not (stP.log.length <= stP.commitIndex); omega
          rw [ite_eq_right_iff.mpr fun h => absurd h hnotLe]; dsimp only
          by_cases hretR : stRec.isRetiredCommitted p
          · rw [ite_eq_left_iff.mpr fun h => absurd hretR h]
            have hprim2 : stP2.role = .primary := hrole
            rw [ite_eq_left_iff.mpr fun h => absurd hprim2 h]
            unfold Model.Node.nominateSuccessor guard
            rw [ite_eq_left_iff.mpr fun h => absurd hprim2 h]
            simp only [pure_bind]
            cases hfs : findSuccessor stP2 p (retiredCommittedNodes (stRec.log.take (stRec.retiredCommittedIndex.getD stP.log.length))) with
            | none => exact ⟨{}, rfl⟩
            | some succ =>
                refine ⟨{ outgoing := [{ source := p, target := succ, payload := .proposeRequestVoteRequest stP2.currentTerm }], notifications := [] }, ?_⟩
                rfl
          · rw [ite_eq_right_iff.mpr fun h => absurd h hretR]; exact ⟨{}, rfl⟩
        obtain ⟨out3, hadv3Run⟩ := hadv3
        have hran3 : (Model.Node.receive (Capabilities.record p) p q stP1 (.appendEntriesResponse ackResp)).run {}
            = some (stRec, out3) := by
          unfold Model.Node.receive; dsimp only
          rw [ite_eq_right_iff.mpr fun h => absurd h hnotIgn3, hobs3]
          unfold handleAppendEntriesResponse; dsimp only
          have hneP : (stP1.role != .primary) = false := by simp [hrole, stP1]
          have htermEq3 : ackResp.term = stP1.currentTerm := rfl
          simp only [hneP, Bool.false_eq_true, ite_false, ackResp, ite_true]
          rw [ite_eq_left_iff.mpr fun h => absurd htermEq3 h]
          exact hadv3Run
        have hstep3 := step_deliver_run (config := config) (nodes := nodes) hnodup2 henvAckIn hpMem2 hran3
        let s3 : Model.State :=
          { nodes := replaceNode s2.nodes p stRec, network := removeOne envAck s2.network ++ out3.outgoing }
        have hrun3 := Run.cons hstep1 (Run.cons hstep2 (Run.single hstep3))
        refine ⟨_, s3, stRec, hrun3, mem_replaceNode_self hpMem2, ?_, hrecFields.1, hrecFields.2.1, Or.inl hrecFields.2.2⟩
        intro u stU hup huq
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
  | succ d ih =>
      intro state stP stQ reach hpMem hqMem hrole hnotRet hqAct hciLt hunique hrem hciLe hqTerm hmatch
      -- Same 1-entry replication step from `k = stP.sentIndex q` to `k + 1`, then recurse on `d`!
      have hnodup := (state_nodup_of_reachable reach).1
      let k := stP.sentIndex q
      have hkLt : k < stP.log.length := by omega
      have hqElig : q ∈ eligiblePeers stP p := by
        unfold eligiblePeers
        have ⟨h1, h2⟩ := Finset.mem_erase.mp hqAct
        exact Finset.mem_erase.mpr ⟨h1, Finset.mem_union.mpr (Or.inl h2)⟩
      let e := stP.log[k]'hkLt
      have hmsg1 : messageEntries stP.log k (k + 1) = [e] := by
        unfold messageEntries
        have hdrop : stP.log.drop k = e :: stP.log.drop (k + 1) := List.drop_eq_getElem_cons hkLt
        rw [hdrop, Nat.add_sub_cancel_left]; rfl
      have htermK1 : termAt stP.log (k + 1) = e.term := by
        unfold termAt entryAt?; simp only [Nat.succ_ne_zero, ite_false, Nat.add_sub_cancel]
        rw [List.getElem?_eq_getElem hkLt]; rfl
      let req := makeAppendEntriesRequest stP q (k + 1)
      let envReq : Model.Envelope := { source := p, target := q, payload := .appendEntriesRequest req }
      let stP1 : NodeState := { stP with sentIndex := CCF.Function.update stP.sentIndex q (k + 1) }
      have hran1 : (Model.Node.act (Capabilities.record p) p stP (.sendEntries q (k + 1))).run {}
          = some (stP1, { outgoing := [envReq], notifications := [] }) := by
        unfold Model.Node.act Model.Node.sendEntries guard
        have hcond : stP.role = .primary /\ q ∈ eligiblePeers stP p /\ stP.sentIndex q <= k + 1
            /\ k + 1 <= stP.log.length
            /\ ((messageEntries stP.log (stP.sentIndex q) (k + 1)).all fun entry => entry.term == termAt stP.log (k + 1)) = true
            /\ (Not (stP.isRetiredCommitted p) \/ stP.sentIndex q + 1 <= k + 1) :=
          ⟨hrole, hqElig, Nat.le_succ k, hkLt, by change ((messageEntries stP.log k (k + 1)).all _) = true; rw [hmsg1, htermK1]; simp, Or.inl hnotRet⟩
        dsimp only
        rw [ite_eq_left_iff.mpr fun h => absurd hcond h]
        simp only [pure_bind]; rfl
      have hstep1 := step_local_run (config := config) (nodes := nodes) hnodup hpMem (fun _ h => by cases h) hran1
      let s1 : Model.State := { nodes := replaceNode state.nodes p stP1, network := state.network ++ [envReq] }
      have hnodup1 : (s1.nodes.map Prod.fst).Nodup := by rw [replaceNode_keys]; exact hnodup
      have hpMem1 : (p, stP1) ∈ s1.nodes := mem_replaceNode_self hpMem
      have hqMem1 : (q, stQ) ∈ s1.nodes := mem_replaceNode_other hqp hqMem
      have henvReqIn : envReq ∈ s1.network := List.mem_append_right _ List.mem_cons_self
      let stQ1 := updateTerm stQ stP.currentTerm
      have hstQ1Fields : stQ1.currentTerm = stP.currentTerm /\ stQ1.log = stQ.log /\ stQ1.commitIndex = stQ.commitIndex
          /\ (stQ1.isNewFollower = true \/ stQ1.log.length = k) := by
        dsimp only [stQ1]; unfold updateTerm
        rcases hqTerm with hlt | ⟨heq, hnf⟩
        · exact ⟨by simp [hlt, becomeAwareOfNewTerm], by simp [hlt, becomeAwareOfNewTerm],
            by simp [hlt, becomeAwareOfNewTerm], Or.inl (by simp [hlt, becomeAwareOfNewTerm])⟩
        · exact ⟨by simp [heq], by simp [heq], by simp [heq], by simpa [heq] using hnf⟩
      let stQ2 := if req.term = stQ1.currentTerm /\ (stQ1.role = .candidate \/ stQ1.role = .preVoteCandidate)
                  then becomeAwareOfNewTerm stQ1 req.term else stQ1
      have hstQ2Fields : stQ2.currentTerm = stP.currentTerm /\ stQ2.log = stQ.log /\ stQ2.commitIndex = stQ.commitIndex
          /\ (stQ2.isNewFollower = true \/ stQ2.log.length = k) := by
        dsimp only [stQ2]; split
        · exact ⟨by simp [becomeAwareOfNewTerm, req, makeAppendEntriesRequest], by simp [becomeAwareOfNewTerm, hstQ1Fields.2.1],
            by simp [becomeAwareOfNewTerm, hstQ1Fields.2.2.1], Or.inl (by simp [becomeAwareOfNewTerm])⟩
        · exact hstQ1Fields
      have hmatch2 : appendEntryMatchesLog stQ2 req := by
        unfold appendEntryMatchesLog at hmatch ⊢; rw [hstQ2Fields.2.1]; exact hmatch
      have hnotRej : Not (req.term < stQ2.currentTerm \/ Not (appendEntryMatchesLog stQ2 req)) := by
        intro h; rcases h with h1 | h2
        · rw [hstQ2Fields.1] at h1; change stP.currentTerm < stP.currentTerm at h1; omega
        · exact h2 hmatch2
      let stQ3 : NodeState := { stQ2 with primaryKnown := true }
      let confIdx := firstTermConflictIndex stQ3 req
      have hnotCand2 : Not (req.term = stQ2.currentTerm /\ (stQ2.role = .candidate \/ stQ2.role = .preVoteCandidate)) := by
        dsimp only [stQ2]; split
        · intro ⟨_, hr⟩; rcases hr with h | h <;> simp [becomeAwareOfNewTerm] at h
        · rename_i hnc; exact hnc
      have hnoConfBlock : Not (req.prevLogIndex < stQ2.commitIndex \/ (confIdx.isSome /\ !stQ2.isNewFollower)) := by
        intro h; rcases h with h1 | ⟨h2, h3⟩
        · change k < stQ2.commitIndex at h1; rw [hstQ2Fields.2.2.1] at h1; omega
        · rcases hstQ2Fields.2.2.2 with hnf | hlenK
          · simp [hnf] at h3
          · have hcn := (firstTermConflictIndex_singleton (st := stQ3) (req := req) hmsg1).1 (Nat.le_of_eq hlenK)
            rw [show confIdx = none from hcn] at h2; cases h2
      let stQ4 : NodeState :=
        match firstTermConflictIndex stQ3 req with
        | none => stQ3
        | some index => { stQ3 with log := stQ3.log.take (index - 1), isNewFollower := false }
      let resQ := handleAppendEntiresFromPrimary q stQ4 req
      have hrecProps : forall (s : NodeState) ci,
          (s.recordCommit q ci).currentTerm = s.currentTerm
          /\ (s.recordCommit q ci).log = s.log
          /\ (s.recordCommit q ci).commitIndex = ci
          /\ (s.recordCommit q ci).isNewFollower = s.isNewFollower := by
        intro s ci; unfold NodeState.recordCommit; dsimp only; split <;> exact ⟨rfl, rfl, rfl, rfl⟩
      have hreqLen : req.prevLogIndex + req.entries.length = k + 1 := by
        change k + (messageEntries stP.log k (k + 1)).length = k + 1; rw [hmsg1]; rfl
      have hreqEntries : req.entries = [e] := hmsg1
      have hresQProps : resQ.1.currentTerm = stP.currentTerm
          /\ resQ.1.commitIndex <= k + 1
          /\ k + 1 <= resQ.1.log.length
          /\ termAt resQ.1.log (k + 1) = termAt stP.log (k + 1)
          /\ (resQ.1.isNewFollower = true \/ resQ.1.log.length = k + 1)
          /\ resQ.2 = { term := stP.currentTerm, success := true, lastLogIndex := k + 1 } := by
        have hstQ4Base : stQ4.currentTerm = stP.currentTerm /\ stQ4.commitIndex = stQ.commitIndex := by
          cases hcf : firstTermConflictIndex stQ3 req with
          | none =>
              have h4 : stQ4 = stQ3 := by dsimp only [stQ4]; rw [hcf]
              rw [h4]; exact ⟨hstQ2Fields.1, hstQ2Fields.2.2.1⟩
          | some idx =>
              have h4 : stQ4 = { stQ3 with log := stQ3.log.take (idx - 1), isNewFollower := false } := by dsimp only [stQ4]; rw [hcf]
              rw [h4]; exact ⟨hstQ2Fields.1, hstQ2Fields.2.2.1⟩
        have hlimLe : min req.primaryCommit (req.prevLogIndex + req.entries.length) <= k + 1 := by
          rw [hreqLen]; exact Nat.min_le_right _ _
        have hmaxCiLe : forall (l : List Entry), maxCommittableIndexUpTo l (min req.primaryCommit (req.prevLogIndex + req.entries.length)) <= k + 1 := by
          intro l
          have h1 : maxCommittableIndexUpTo l (min req.primaryCommit (req.prevLogIndex + req.entries.length))
              <= min req.primaryCommit (req.prevLogIndex + req.entries.length) := by
            unfold maxCommittableIndexUpTo
            exact Nat.le_trans (Ledger.maxCommittableIndexBounded _) (List.length_take_le _ _)
          omega
        have hstQ4Cases : (stQ4.log.length = k)
            \/ (exists hlen : k + 1 <= stQ4.log.length,
                (stQ4.log[k]'(by omega)).term = e.term /\ stQ4.isNewFollower = true) := by
          have hft := firstTermConflictIndex_singleton (st := stQ3) hreqEntries
          by_cases hlenEq : stQ3.log.length = k
          · left
            have hcn : firstTermConflictIndex stQ3 req = none := hft.1 (by change stQ3.log.length <= k; omega)
            have h4 : stQ4 = stQ3 := by dsimp only [stQ4]; rw [hcn]
            rw [h4]; exact hlenEq
          · have hkLtQ : req.prevLogIndex < stQ3.log.length := by
              have hle : k <= stQ3.log.length := hmatch2.1
              change k < stQ3.log.length; omega
            have hkLtQ' : k < stQ3.log.length := hkLtQ
            by_cases htermEq : (stQ3.log[req.prevLogIndex]'hkLtQ).term = e.term
            · right
              have hcn : firstTermConflictIndex stQ3 req = none := (hft.2 hkLtQ).1 htermEq
              have hnfQ : stQ3.isNewFollower = true := by
                rcases hstQ2Fields.2.2.2 with h1 | h2
                · exact h1
                · exfalso; exact hlenEq h2
              have hst4Eq : stQ4 = stQ3 := by dsimp only [stQ4]; rw [hcn]
              refine ⟨by rw [hst4Eq]; exact hkLtQ', ?_, by rw [hst4Eq]; exact hnfQ⟩
              have hget : stQ4.log[k]'(by rw [hst4Eq]; exact hkLtQ')
                  = stQ3.log[req.prevLogIndex]'hkLtQ := by simp [hst4Eq, req, makeAppendEntriesRequest, k]
              rw [hget]; exact htermEq
            · left
              have hcn : firstTermConflictIndex stQ3 req = some (req.prevLogIndex + 1) := (hft.2 hkLtQ).2 htermEq
              have h4 : stQ4 = { stQ3 with log := stQ3.log.take k, isNewFollower := false } := by
                dsimp only [stQ4]; rw [hcn]; rfl
              rw [h4]; simp [List.length_take, Nat.min_eq_left (Nat.le_of_lt (by change k < stQ3.log.length at hkLtQ; exact hkLtQ))]
        rcases hstQ4Cases with hlenK | ⟨hk1Le, htermMatch, hnf4⟩
        · have hdrop0 : req.entries.drop (stQ4.log.length - req.prevLogIndex) = [e] := by
            rw [hreqEntries, hlenK]; change ([e]).drop (k - k) = [e]; simp
          dsimp only [resQ]; unfold handleAppendEntiresFromPrimary; dsimp only
          rw [hdrop0, List.foldl_cons, List.foldl_nil]
          have hmidLog : (if e.content.isSignature then
              ({ stQ4 with log := stQ4.log ++ [e] }).recordCommit q
                (max stQ4.commitIndex (maxCommittableIndexUpTo (stQ4.log ++ [e]) (min req.primaryCommit (req.prevLogIndex + req.entries.length))))
            else { stQ4 with log := stQ4.log ++ [e] }).log = stQ4.log ++ [e] := by
            split
            · exact (hrecProps _ _).2.1
            · rfl
          have hmidT : (if e.content.isSignature then
              ({ stQ4 with log := stQ4.log ++ [e] }).recordCommit q
                (max stQ4.commitIndex (maxCommittableIndexUpTo (stQ4.log ++ [e]) (min req.primaryCommit (req.prevLogIndex + req.entries.length))))
            else { stQ4 with log := stQ4.log ++ [e] }).currentTerm = stP.currentTerm := by
            split
            · exact (hrecProps _ _).1.trans hstQ4Base.1
            · exact hstQ4Base.1
          have hmidCi : (if e.content.isSignature then
              ({ stQ4 with log := stQ4.log ++ [e] }).recordCommit q
                (max stQ4.commitIndex (maxCommittableIndexUpTo (stQ4.log ++ [e]) (min req.primaryCommit (req.prevLogIndex + req.entries.length))))
            else { stQ4 with log := stQ4.log ++ [e] }).commitIndex <= k + 1 := by
            split
            · rw [(hrecProps _ _).2.2.1]; exact Nat.max_le.mpr ⟨by omega, hmaxCiLe _⟩
            · dsimp only; omega
          refine ⟨(hrecProps _ _).1.trans hmidT, ?_, ?_, ?_, Or.inr ?_, ?_⟩
          · rw [(hrecProps _ _).2.2.1]; exact Nat.max_le.mpr ⟨hmidCi, hmaxCiLe _⟩
          · rw [(hrecProps _ _).2.1, hmidLog, List.length_append, hlenK]; exact Nat.le_refl _
          · rw [(hrecProps _ _).2.1, hmidLog, htermK1]
            unfold termAt entryAt?; simp only [Nat.succ_ne_zero, ite_false, Nat.add_sub_cancel]
            rw [List.getElem?_eq_getElem (by rw [List.length_append, hlenK]; simp)]
            simp [hlenK]
          · rw [(hrecProps _ _).2.1, hmidLog, List.length_append, hlenK]; rfl
          · rw [(hrecProps _ _).1, hmidT, hreqLen]
        · have hdropNil : req.entries.drop (stQ4.log.length - req.prevLogIndex) = [] := by
            rw [hreqEntries, List.drop_eq_nil_iff]; change 1 <= stQ4.log.length - k; omega
          dsimp only [resQ]; unfold handleAppendEntiresFromPrimary; dsimp only
          rw [hdropNil, List.foldl_nil]
          refine ⟨(hrecProps _ _).1.trans hstQ4Base.1, ?_, ?_, ?_, Or.inl ?_, ?_⟩
          · rw [(hrecProps _ _).2.2.1]; exact Nat.max_le.mpr ⟨by omega, hmaxCiLe _⟩
          · rw [(hrecProps _ _).2.1]; exact hk1Le
          · rw [(hrecProps _ _).2.1, htermK1]
            unfold termAt entryAt?; simp only [Nat.succ_ne_zero, ite_false, Nat.add_sub_cancel]
            rw [List.getElem?_eq_getElem (by omega)]; exact htermMatch
          · rw [(hrecProps _ _).2.2.2]; exact hnf4
          · rw [(hrecProps _ _).1, hstQ4Base.1, hreqLen]
      let ackResp : AppendEntriesResponse := { term := stP.currentTerm, success := true, lastLogIndex := k + 1 }
      let envAck : Model.Envelope := { source := q, target := p, payload := .appendEntriesResponse ackResp }
      have hran2 : (Model.Node.receive (Capabilities.record q) q p stQ (.appendEntriesRequest req)).run {}
          = some (resQ.1, { outgoing := [envAck], notifications := [] }) := by
        have hobs : observeTerm stQ (.appendEntriesRequest req) = stQ1 := rfl
        unfold Model.Node.receive; dsimp only
        rw [ite_eq_right_iff.mpr (fun h => by cases h.1), hobs]
        have hst0 : (if req.term = stQ1.currentTerm /\ (stQ1.role = .candidate \/ stQ1.role = .preVoteCandidate)
            then becomeAwareOfNewTerm stQ1 req.term else stQ1) = stQ2 := rfl
        have hacc := handleAEReq_accept_run q p stQ2 req hnotCand2 hnotRej hnoConfBlock
        unfold handleAppendEntriesRequest at hacc ⊢
        rw [hst0]
        rw [ite_eq_right_iff.mpr fun h => absurd h hnotCand2] at hacc
        simpa [stQ3, stQ4, resQ, hresQProps.2.2.2.2.2, envAck] using hacc
      have hstep2 := step_deliver_run (config := config) (nodes := nodes) hnodup1 henvReqIn hqMem1 hran2
      let s2 : Model.State :=
        { nodes := replaceNode s1.nodes q resQ.1, network := removeOne envReq s1.network ++ [envAck] }
      have hnodup2 : (s2.nodes.map Prod.fst).Nodup := by rw [replaceNode_keys]; exact hnodup1
      have hpMem2 : (p, stP1) ∈ s2.nodes := mem_replaceNode_other hqp.symm hpMem1
      have hqMem2 : (q, resQ.1) ∈ s2.nodes := mem_replaceNode_self hqMem1
      have henvAckIn : envAck ∈ s2.network := List.mem_append_right _ List.mem_cons_self
      -- Step 3: deliver ACK to `p`!
      let stP2 : NodeState :=
        { stP1 with matchIndex := CCF.Function.update stP1.matchIndex q (max (stP1.matchIndex q) (k + 1)) }
      have hnotIgn3 : Not (true = true /\ q ∉ eligiblePeers stP1 p) := fun ⟨_, h⟩ => h hqElig
      have hobs3 : observeTerm stP1 (.appendEntriesResponse ackResp) = stP1 := by
        unfold observeTerm updateTerm; dsimp only; simp [hrole, ackResp, stP1]
      have hunique2 : forall i, stP2.commitIndex < i -> i < stP2.log.length ->
          isSignatureAt stP2.log i = true -> termAt stP2.log i ≠ stP2.currentTerm := hunique
      rcases highestCommittableIndex_eq_or_len (self := p) hunique2 with hnoAdv | hcommitL
      · have hadv3 : (Model.Node.advanceCommit (Capabilities.record p) stP2 p).run {} = some (stP2, {}) := by
          unfold Model.Node.advanceCommit; rw [hnoAdv]; simp [StateT.run, pure, StateT.pure]
        have hran3 : (Model.Node.receive (Capabilities.record p) p q stP1 (.appendEntriesResponse ackResp)).run {}
            = some (stP2, {}) := by
          unfold Model.Node.receive; dsimp only
          rw [ite_eq_right_iff.mpr fun h => absurd h hnotIgn3, hobs3]
          unfold handleAppendEntriesResponse; dsimp only
          have hneP : (stP1.role != .primary) = false := by simp [hrole, stP1]
          have htermEq3 : ackResp.term = stP1.currentTerm := rfl
          simp only [hneP, Bool.false_eq_true, ite_false, ackResp, ite_true]
          rw [ite_eq_left_iff.mpr fun h => absurd htermEq3 h]
          exact hadv3
        have hstep3 := step_deliver_run (config := config) (nodes := nodes) hnodup2 henvAckIn hpMem2 hran3
        let s3 : Model.State :=
          { nodes := replaceNode s2.nodes p stP2, network := removeOne envAck s2.network ++ [] }
        have hrun3 := Run.cons hstep1 (Run.cons hstep2 (Run.single hstep3))
        have hreach3 := Run.reachable reach hrun3
        have hsi3 : stP2.sentIndex q = k + 1 := by simp [stP2, stP1, CCF.Function.update]
        have hmatch3 : appendEntryMatchesLog resQ.1 (makeAppendEntriesRequest stP2 q (stP2.sentIndex q)) := by
          unfold appendEntryMatchesLog makeAppendEntriesRequest; dsimp only
          rw [hsi3]; exact ⟨hresQProps.2.2.1, hresQProps.2.2.2.1⟩
        have hrem3 : stP2.sentIndex q + (d + 1) = stP2.log.length := by
          rw [hsi3]; change k + 1 + (d + 1) = stP.log.length; omega
        obtain ⟨acts4, mid, stP', hrun4, hpM, hoth4, hlog4, hterm4, hfin4⟩ :=
          ih s3 stP2 resQ.1 hreach3 (mem_replaceNode_self hpMem2) (mem_replaceNode_other hqp hqMem2)
            hrole hnotRet hqAct hciLt hunique2 hrem3 (hsi3.symm ▸ hresQProps.2.1)
            (Or.inr ⟨hresQProps.1, hsi3.symm ▸ hresQProps.2.2.2.2.1⟩) hmatch3
        refine ⟨_, mid, stP', Run.trans hrun3 hrun4, hpM, ?_, hlog4, hterm4, ?_⟩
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
        · rcases hfin4 with hciL | ⟨hr4, hnr4, hci4, hret4, hsi4, hmi4, hhci4⟩
          · exact Or.inl hciL
          · right
            refine ⟨hr4, hnr4, hci4, hret4, ?_, ?_, hhci4⟩
            · rw [hsi4]; funext x; unfold CCF.Function.update; by_cases hxq : x = q <;> simp [hxq, stP2, stP1]
            · rw [hmi4]; funext x; unfold CCF.Function.update
              by_cases hxq : x = q
              · subst hxq; simp [stP2, stP1]; omega
              · simp [hxq, stP2, stP1]
      · -- Committed `L` early on this step!
        let stRec := stP2.recordCommit p stP.log.length
        have hrecFields : stRec.log = stP.log /\ stRec.currentTerm = stP.currentTerm
            /\ stRec.commitIndex = stP.log.length := by
          dsimp only [stRec]; unfold NodeState.recordCommit; dsimp only; split <;> exact ⟨rfl, rfl, rfl⟩
        have hadv3 : exists out3, (Model.Node.advanceCommit (Capabilities.record p) stP2 p).run {} = some (stRec, out3) := by
          unfold Model.Node.advanceCommit; rw [hcommitL]
          have hnotLe : Not (stP2.log.length <= stP2.commitIndex) := by
            change Not (stP.log.length <= stP.commitIndex); omega
          rw [ite_eq_right_iff.mpr fun h => absurd h hnotLe]; dsimp only
          by_cases hretR : stRec.isRetiredCommitted p
          · rw [ite_eq_left_iff.mpr fun h => absurd hretR h]
            have hprim2 : stP2.role = .primary := hrole
            rw [ite_eq_left_iff.mpr fun h => absurd hprim2 h]
            unfold Model.Node.nominateSuccessor guard
            rw [ite_eq_left_iff.mpr fun h => absurd hprim2 h]
            simp only [pure_bind]
            cases hfs : findSuccessor stP2 p (retiredCommittedNodes (stRec.log.take (stRec.retiredCommittedIndex.getD stP.log.length))) with
            | none => exact ⟨{}, rfl⟩
            | some succ =>
                refine ⟨{ outgoing := [{ source := p, target := succ, payload := .proposeRequestVoteRequest stP2.currentTerm }], notifications := [] }, ?_⟩
                rfl
          · rw [ite_eq_right_iff.mpr fun h => absurd h hretR]; exact ⟨{}, rfl⟩
        obtain ⟨out3, hadv3Run⟩ := hadv3
        have hran3 : (Model.Node.receive (Capabilities.record p) p q stP1 (.appendEntriesResponse ackResp)).run {}
            = some (stRec, out3) := by
          unfold Model.Node.receive; dsimp only
          rw [ite_eq_right_iff.mpr fun h => absurd h hnotIgn3, hobs3]
          unfold handleAppendEntriesResponse; dsimp only
          have hneP : (stP1.role != .primary) = false := by simp [hrole, stP1]
          have htermEq3 : ackResp.term = stP1.currentTerm := rfl
          simp only [hneP, Bool.false_eq_true, ite_false, ackResp, ite_true]
          rw [ite_eq_left_iff.mpr fun h => absurd htermEq3 h]
          exact hadv3Run
        have hstep3 := step_deliver_run (config := config) (nodes := nodes) hnodup2 henvAckIn hpMem2 hran3
        let s3 : Model.State :=
          { nodes := replaceNode s2.nodes p stRec, network := removeOne envAck s2.network ++ out3.outgoing }
        have hrun3 := Run.cons hstep1 (Run.cons hstep2 (Run.single hstep3))
        refine ⟨_, s3, stRec, hrun3, mem_replaceNode_self hpMem2, ?_, hrecFields.1, hrecFields.2.1, Or.inl hrecFields.2.2⟩
        intro u stU hup huq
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

/-- Replicate to a list `qs` of peers (`qs ⊆ stP.activeMembers.erase p`), either committing `L` early
or finishing with every `q ∈ qs` having `matchIndex q >= L` (and `highestCommittableIndex = commitIndex` if `qs ≠ []`). -/
private theorem replicate_peers_list {config : Finset NodeID} {nodes : List NodeID}
    {p : NodeID} (qs : List NodeID)
    : forall (state : Model.State) (stP : NodeState),
        (Model.transitionSystem config nodes).Reachable state
        -> qs.Nodup
        -> (p, stP) ∈ state.nodes
        -> stP.role = .primary
        -> Not (stP.isRetiredCommitted p)
        -> stP.commitIndex < stP.log.length
        -> termAt stP.log stP.log.length = stP.currentTerm
        -> (forall i,
              stP.commitIndex < i
              -> i < stP.log.length
              -> isSignatureAt stP.log i = true
              -> termAt stP.log i ≠ stP.currentTerm)
        -> (forall q,
              q ∈ qs
              -> q ∈ stP.activeMembers.erase p
                  /\ stP.sentIndex q <= stP.log.length
                  /\ stP.matchIndex q = 0
                  /\ exists stQ,
                      (q, stQ) ∈ state.nodes
                      /\ (stQ.currentTerm < stP.currentTerm
                          \/ (stQ.currentTerm = stP.currentTerm
                              /\ stQ.isNewFollower = true))
                      /\ stQ.commitIndex <= stP.sentIndex q
                      /\ stQ.committedLog <+: stP.log
                      /\ (forall e, e ∈ stQ.log -> e.term < stP.currentTerm))
        -> exists actions mid stP',
            Run (Model.transitionSystem config nodes) state actions mid
            /\ (p, stP') ∈ mid.nodes
            /\ stP'.log = stP.log
            /\ stP'.currentTerm = stP.currentTerm
            /\ (stP'.commitIndex = stP.log.length
                \/ (stP'.role = .primary
                    /\ Not (stP'.isRetiredCommitted p)
                    /\ stP'.commitIndex = stP.commitIndex
                    /\ (forall r, r ∉ qs -> stP'.matchIndex r = stP.matchIndex r)
                    /\ (forall q, q ∈ qs -> stP'.matchIndex q >= stP.log.length)
                    /\ (qs ≠ []
                        -> highestCommittableIndex stP' p = stP'.commitIndex))) := by
  induction qs with
  | nil =>
      intro state stP _ _ hpMem hrole hnotRet _ _ _ _
      exact ⟨[], state, stP, Run.nil (system := Model.transitionSystem config nodes) state,
        hpMem, rfl, rfl, Or.inr ⟨hrole, hnotRet, rfl, fun _ _ => rfl, (fun _ h => by cases h), fun h => absurd rfl h⟩⟩
  | cons q tl ih =>
      intro state stP reach hnd hpMem hrole hnotRet hciLt htermL hunique hall
      obtain ⟨hqNotTl, htlNd⟩ := List.nodup_cons.mp hnd
      obtain ⟨hqAct, hsiLe, hmi0, stQ, hqMem, hqTerm, hciLeSi, hcommPre, hqTermsLt⟩ := hall q List.mem_cons_self
      have hqp : q ≠ p := (Finset.mem_erase.mp hqAct).1
      -- Step 1: backtrack `q` until `appendEntryMatchesLog` holds at `k = stP1.sentIndex q`
      obtain ⟨a1, s1, stP1, stQ1, hr1, _, hpM1, hqM1, hoth1, hstP1Eq, hlogQ1, hciQ1, hqTerm1, hciLe1, hkLe1, hmatch1⟩ :=
        backtrack_peer hqp (stP.sentIndex q) state stP stQ reach hpMem hqMem hrole hnotRet hqAct rfl hmi0
          ⟨hciLeSi, hsiLe⟩ hqTerm hcommPre
      have hreach1 := Run.reachable reach hr1
      -- `stP1.sentIndex q < stP.log.length` strictly (because `termAt stP.log L = T`, while `stQ1.log = stQ.log` has all terms `< T`)!
      have hkLtL : stP1.sentIndex q < stP1.log.length := by
        rcases Nat.lt_or_eq_of_le hkLe1 with hlt | heq
        · exact hstP1Eq ▸ hlt
        · exfalso
          have hm1 := hmatch1
          unfold appendEntryMatchesLog makeAppendEntriesRequest at hm1
          rw [heq, hstP1Eq] at hm1
          dsimp only at hm1
          have hposL : 0 < stP.log.length := by omega
          have hlenQ : stP.log.length <= stQ.log.length := hlogQ1 ▸ hm1.1
          have htermQ : termAt stQ.log stP.log.length < stP.currentTerm := by
            unfold termAt entryAt?; simp only [show stP.log.length ≠ 0 by omega, ite_false]
            rw [List.getElem?_eq_getElem (by omega)]
            exact hqTermsLt _ (List.getElem_mem (by omega))
          have hEq := hm1.2
          rw [hlogQ1, htermL] at hEq
          omega
      -- Step 2: replicate 1 entry at a time from `stP1.sentIndex q` to `stP1.log.length`!
      let d := stP1.log.length - stP1.sentIndex q - 1
      have hrem : stP1.sentIndex q + (d + 1) = stP1.log.length := by omega
      have hrole1 : stP1.role = .primary := by rw [hstP1Eq]; exact hrole
      have hnotRet1 : Not (stP1.isRetiredCommitted p) := by rw [hstP1Eq]; exact hnotRet
      have hqAct1 : q ∈ stP1.activeMembers.erase p := by rw [hstP1Eq]; exact hqAct
      have hciLt1 : stP1.commitIndex < stP1.log.length := by rw [hstP1Eq]; exact hciLt
      have hunique1 : forall i, stP1.commitIndex < i -> i < stP1.log.length ->
          isSignatureAt stP1.log i = true -> termAt stP1.log i ≠ stP1.currentTerm := by rw [hstP1Eq]; exact hunique
      have hqTerm1' : stQ1.currentTerm < stP1.currentTerm
          \/ (stQ1.currentTerm = stP1.currentTerm /\ (stQ1.isNewFollower = true \/ stQ1.log.length = stP1.sentIndex q)) := by
        have ht1 : stP1.currentTerm = stP.currentTerm := by rw [hstP1Eq]
        rw [ht1]
        rcases hqTerm1 with h1 | ⟨h1, h2⟩
        · exact Or.inl h1
        · exact Or.inr ⟨h1, Or.inl h2⟩
      obtain ⟨a2, s2, stP2, hr2, hpM2, hoth2, hlog2, hterm2, hres2⟩ :=
        replicate_peer_pos hqp d s1 stP1 stQ1 hreach1 hpM1 hqM1 hrole1 hnotRet1 hqAct1 hciLt1 hunique1 hrem
          hciLe1 hqTerm1' hmatch1
      have hrun12 := Run.trans hr1 hr2
      have hreach2 := Run.reachable reach hrun12
      have hlog2Eq : stP2.log = stP.log := hlog2.trans (by rw [hstP1Eq])
      have hterm2Eq : stP2.currentTerm = stP.currentTerm := hterm2.trans (by rw [hstP1Eq])
      rcases hres2 with hcommL | ⟨hrole2, hnotRet2, hci2, _, hsi2, hmi2, hhci2⟩
      · exact ⟨a1 ++ a2, s2, stP2, hrun12, hpM2, hlog2Eq, hterm2Eq, Or.inl (hcommL.trans (by rw [hstP1Eq]))⟩
      · -- Peer `q` finished without committing `L` yet; recurse on `tl`!
        have hci2Eq : stP2.commitIndex = stP.commitIndex := hci2.trans (by rw [hstP1Eq])
        have hsi2Other : forall r, r ≠ q -> stP2.sentIndex r = stP.sentIndex r := by
          intro r hrq
          have h1 : stP2.sentIndex r = stP1.sentIndex r := by rw [hsi2]; simp [CCF.Function.update, hrq]
          have h2 : stP1.sentIndex r = stP.sentIndex r := by
            conv => lhs; rw [hstP1Eq]
            simp [CCF.Function.update, hrq]
          exact h1.trans h2
        have hmi2Other : forall r, r ≠ q -> stP2.matchIndex r = stP.matchIndex r := by
          intro r hrq
          have h1 : stP2.matchIndex r = stP1.matchIndex r := by rw [hmi2]; simp [CCF.Function.update, hrq]
          have h2 : stP1.matchIndex r = stP.matchIndex r := by conv => lhs; rw [hstP1Eq]
          exact h1.trans h2
        have hmi2Q : stP2.matchIndex q >= stP.log.length := by
          have h1 : stP2.matchIndex q = max (stP1.matchIndex q) stP1.log.length := by rw [hmi2]; simp [CCF.Function.update]
          have hlen1 : stP1.log.length = stP.log.length := by conv => lhs; rw [hstP1Eq]
          omega
        have hallTl : forall r, r ∈ tl -> r ∈ stP2.activeMembers.erase p
            /\ stP2.sentIndex r <= stP2.log.length
            /\ stP2.matchIndex r = 0
            /\ exists stR, (r, stR) ∈ s2.nodes
                /\ (stR.currentTerm < stP2.currentTerm \/ (stR.currentTerm = stP2.currentTerm /\ stR.isNewFollower = true))
                /\ stR.commitIndex <= stP2.sentIndex r
                /\ stR.committedLog <+: stP2.log
                /\ (forall e, e ∈ stR.log -> e.term < stP2.currentTerm) := by
          intro r hrTl
          have hrq : r ≠ q := fun heq => hqNotTl (heq ▸ hrTl)
          obtain ⟨hrAct, hrSiLe, hrMi0, stR, hrMem, hrTerm, hrCiLe, hrComm, hrTermsLt⟩ :=
            hall r (List.mem_cons_of_mem _ hrTl)
          have hrp : r ≠ p := (Finset.mem_erase.mp hrAct).1
          have hactEq2 : stP2.activeMembers = stP.activeMembers := by
            unfold NodeState.activeMembers NodeState.activeConfigurations; rw [hlog2Eq, hci2Eq]
          refine ⟨hactEq2.symm ▸ hrAct, by rw [hsi2Other r hrq, hlog2Eq]; exact hrSiLe,
            by rw [hmi2Other r hrq]; exact hrMi0,
            stR, (hoth2 r stR hrp hrq).mpr ((hoth1 r stR hrp hrq).mpr hrMem),
            hterm2Eq.symm ▸ hrTerm, by rw [hsi2Other r hrq]; exact hrCiLe,
            hlog2Eq.symm ▸ hrComm, hterm2Eq.symm ▸ hrTermsLt⟩
        obtain ⟨a3, mid, stP', hr3, hpM3, hlog3, hterm3, hres3⟩ :=
          ih s2 stP2 hreach2 htlNd hpM2 hrole2 hnotRet2 (by rw [hlog2Eq, hci2Eq]; exact hciLt)
            (by rw [hlog2Eq, hterm2Eq]; exact htermL)
            (by rw [hlog2Eq, hci2Eq, hterm2Eq]; exact hunique) hallTl
        refine ⟨(a1 ++ a2) ++ a3, mid, stP', Run.trans hrun12 hr3, hpM3, hlog3.trans hlog2Eq, hterm3.trans hterm2Eq, ?_⟩
        rcases hres3 with hcomm3 | ⟨hr3', hnr3', hci3', hmiOth3, hmiTl3, hhci3⟩
        · exact Or.inl (hcomm3.trans (congrArg List.length hlog2Eq))
        · right
          refine ⟨hr3', hnr3', hci3'.trans hci2Eq, ?_, ?_, ?_⟩
          · intro r hrNot
            have hrq : r ≠ q := fun heq => hrNot (heq ▸ List.mem_cons_self)
            have hrNotTl : r ∉ tl := fun h => hrNot (List.mem_cons_of_mem _ h)
            exact (hmiOth3 r hrNotTl).trans (hmi2Other r hrq)
          · intro r hrIn
            rcases List.mem_cons.mp hrIn with rfl | hrTl
            · rw [hmiOth3 r hqNotTl]; exact hmi2Q
            · rw [hlog2Eq] at hmiTl3; exact hmiTl3 r hrTl
          · intro _
            cases tl with
            | nil =>
                -- `stP' = stP2` (no peers in `tl`, so `highestCommittableIndex` equals `hhci2`!)
                have hmiAllEq : stP'.matchIndex = stP2.matchIndex := by
                  funext r; exact hmiOth3 r (by simp)
                have hciEq32 : stP'.commitIndex = stP2.commitIndex := hci3'
                have hlogEq32 : stP'.log = stP2.log := hlog3
                have htEq32 : stP'.currentTerm = stP2.currentTerm := hterm3
                unfold highestCommittableIndex NodeState.activeMembers NodeState.activeConfigurations at hhci2 ⊢
                rw [hlogEq32, hciEq32, htEq32, hmiAllEq]
                exact hhci2
            | cons _ _ => exact hhci3 (List.cons_ne_nil _ _)

/-! ## Section 5: Unconditional Post-Bootstrap Commit Liveness -/

/-- From every reachable bootstrapped state whose logged configurations only name nodes
in `state.nodes`, and for every `reqId`, there is a finite run to a state where some
node has committed a new non-signature transaction with `reqId` at an index strictly
greater than every node's `commitIndex` in `state`. -/
public theorem commit_liveness_after_bootstrap {config : Finset NodeID}
    {nodes : List NodeID} {state : Model.State}
    (reach : (Model.transitionSystem config nodes).Reachable state)
    (boot : Properties.Bootstrapped state) (allIn : Properties.AllConfigsInNodes state)
    (reqId : ReqID)
    : exists (actions : List Model.Action) (final : Model.State) (leader
                                                                  : NodeID) (leaderState
                                                                              : NodeState) (index term
                                                                                            : Nat),
        Run (Model.transitionSystem config nodes) state actions final
        /\ (leader, leaderState) ∈ final.nodes
        /\ (forall u stU, (u, stU) ∈ state.nodes -> stU.commitIndex < index)
        /\ index <= leaderState.commitIndex
        /\ entryAt? leaderState.log index
            = some { term, content := .transaction reqId {} } := by
  let M := maxCommitOfNodes state.nodes
  have hviable := viable_leader_of_bootstrapped reach boot allIn
  obtain ⟨a1, s1, p, stP1, hr1, allIn1, hpM1, hrole1, hnotRet1, hsigNe1, hmode1⟩ :=
    elect_viable_leader reach allIn hviable
  have hreach1 := Run.reachable reach hr1
  obtain ⟨a2, s2, stP2, hr2, hpM2, hoth2, hlog2, hterm2, hsi2, hmi2, hsolo2, hfresh2⟩ :=
    append_batch_step hreach1 hpM1 hrole1 hnotRet1 hsigNe1 M reqId
  have hrun12 := Run.trans hr1 hr2
  have hreach2 := Run.reachable reach hrun12
  let extra : List Entry :=
    dummyTxEntries M stP1.currentTerm
    ++ [{ term := stP1.currentTerm, content := .transaction reqId {} },
        { term := stP1.currentTerm, content := .signature }]
  let L := (stP1.log ++ extra).length
  have hrepLen : (dummyTxEntries M stP1.currentTerm).length = M := List.length_replicate
  have hextraLen : extra.length = M + 2 := by simp [extra, hrepLen]
  have hL : L = stP1.log.length + M + 2 := by simp [L, hextraLen]; omega
  have htxAt : entryAt? (stP1.log ++ extra) (L - 1)
      = some { term := stP1.currentTerm, content := .transaction reqId {} } := by
    unfold entryAt?
    have hne0 : L - 1 ≠ 0 := by omega
    simp only [hne0, ite_false]
    rw [List.getElem?_eq_getElem (by omega)]
    have hidx : L - 1 - 1 - stP1.log.length = M := by omega
    have h1 : (stP1.log ++ extra)[L - 1 - 1]'(by omega) = extra[M]'(by omega) := by
      rw [List.getElem_append_right (by omega : stP1.log.length <= L - 1 - 1)]
      simp [hidx]
    have h2 : extra[M]'(by omega) = { term := stP1.currentTerm, content := .transaction reqId {} } := by
      have h2' : extra[M]'(by omega) = ([{ term := stP1.currentTerm, content := .transaction reqId {} },
          { term := stP1.currentTerm, content := .signature }] : List Entry)[M - M]'(by simp) := by
        simp only [extra, List.getElem_append_right (by omega : (dummyTxEntries M stP1.currentTerm).length <= M), hrepLen]
      rw [h2']; simp
    rw [h1, h2]
  have hsigLast : (stP1.log ++ extra)[L - 1]'(by omega) = { term := stP1.currentTerm, content := .signature } := by
    have hidx : L - 1 - stP1.log.length = M + 1 := by omega
    have h1 : (stP1.log ++ extra)[L - 1]'(by omega) = extra[M + 1]'(by omega) := by
      rw [List.getElem_append_right (by omega : stP1.log.length <= L - 1)]
      simp [hidx]
    have h2 : extra[M + 1]'(by omega) = { term := stP1.currentTerm, content := .signature } := by
      have h2' : extra[M + 1]'(by omega) = ([{ term := stP1.currentTerm, content := .transaction reqId {} },
          { term := stP1.currentTerm, content := .signature }] : List Entry)[M + 1 - M]'(by simp) := by
        simp only [extra, List.getElem_append_right (by omega : (dummyTxEntries M stP1.currentTerm).length <= M + 1), hrepLen]
      rw [h2']; simp [show M + 1 - M = 1 by omega]
    exact h1.trans h2
  have hgtAll : forall u stU, (u, stU) ∈ state.nodes -> stU.commitIndex < L - 1 := by
    intro u stU hu
    have := commitIndex_le_maxCommitOfNodes hu
    omega
  rcases hmode1 with hsoloFast | ⟨htGtAll, hsi1, hmi1, hterms1, hpeers1⟩
  · -- Solo fast path: `stP2` ALREADY committed `L`!
    have hciL : stP2.commitIndex = L := hsolo2 hsoloFast
    exact ⟨a1 ++ a2, s2, p, stP2, L - 1, stP1.currentTerm, hrun12, hpM2, hgtAll, by omega, hlog2 ▸ htxAt⟩
  · -- Fresh-term path: either `stP2` already committed `L`, or replicate to all active peers!
    rcases hfresh2 hterms1 with hciL | ⟨hstP2Eq, hciLt2, hact2Eq, hnotRet2⟩
    · have hciL' : stP2.commitIndex = L := hciL
      exact ⟨a1 ++ a2, s2, p, stP2, L - 1, stP1.currentTerm, hrun12, hpM2, hgtAll, by omega, hlog2 ▸ htxAt⟩
    · have hciLt2' : stP2.commitIndex < stP2.log.length := hlog2.symm ▸ hciLt2
      by_cases hempAct : stP2.activeMembers.erase p = ∅
      · have hemp1 : stP1.activeMembers.erase p = ∅ := by
          have : stP2.activeMembers = stP1.activeMembers := by unfold NodeState.activeMembers; rw [hact2Eq]
          rwa [← this]
        have hciL : stP2.commitIndex = L := hsolo2 hemp1
        exact ⟨a1 ++ a2, s2, p, stP2, L - 1, stP1.currentTerm, hrun12, hpM2, hgtAll, by omega, hlog2 ▸ htxAt⟩
      · let qs := (stP2.activeMembers.erase p).sort
        have hqsNd : qs.Nodup := Finset.nodup_of_sorted (stP2.activeMembers.erase p).sorted
        have hqsNe : qs ≠ [] := by
          obtain ⟨q, hq⟩ := finset_nonempty_of_ne_empty hempAct
          exact List.ne_nil_of_mem (Finset.mem_sort.mpr hq)
        have hrole2 : stP2.role = .primary := by rw [hstP2Eq]; exact hrole1
        have hlen2EqL : stP2.log.length = L := congrArg List.length hlog2
        have htermL2 : termAt stP2.log stP2.log.length = stP2.currentTerm := by
          rw [hlen2EqL, hlog2, hterm2]
          unfold termAt entryAt?; simp only [show L ≠ 0 by omega, ite_false]
          rw [List.getElem?_eq_getElem (by change L - 1 < L; omega), hsigLast]; rfl
        have hsigL2 : isSignatureAt stP2.log stP2.log.length = true := by
          rw [hlen2EqL, hlog2]
          unfold isSignatureAt entryAt?; simp only [show L ≠ 0 by omega, ite_false]
          rw [List.getElem?_eq_getElem (by change L - 1 < L; omega), hsigLast]; rfl
        have hunique2 : forall i, stP2.commitIndex < i -> i < stP2.log.length ->
            isSignatureAt stP2.log i = true -> termAt stP2.log i ≠ stP2.currentTerm := by
          intro i hgtCi hltL hsigI
          rw [hlen2EqL] at hltL
          rw [hlog2] at hsigI ⊢
          rw [hterm2]
          have hne0 : i ≠ 0 := by omega
          by_cases hiOld : i <= stP1.log.length
          · unfold termAt entryAt?; simp only [hne0, ite_false]
            rw [List.getElem?_eq_getElem (by change i - 1 < L; omega)]
            rw [List.getElem_append_left (by omega : i - 1 < stP1.log.length)]
            have := hterms1 stP1.log[i - 1] (List.getElem_mem (by omega)); simp; omega
          · exfalso
            unfold isSignatureAt entryAt? at hsigI; simp only [hne0, ite_false] at hsigI
            rw [List.getElem?_eq_getElem (by change i - 1 < L; omega)] at hsigI
            have hiLtLen : i < stP1.log.length + M + 2 := hL ▸ hltL
            let j := i - 1 - stP1.log.length
            have hjLt : j < M + 1 := by dsimp only [j]; omega
            have hjExtra : j < extra.length := by omega
            have hget : (stP1.log ++ extra)[i - 1]'(by change i - 1 < L; omega) = extra[j]'hjExtra :=
              List.getElem_append_right (by omega : stP1.log.length <= i - 1)
            rw [hget] at hsigI
            have htx : extra[j]'hjExtra = { term := stP1.currentTerm, content := .transaction 0 {} }
                \/ extra[j]'hjExtra = { term := stP1.currentTerm, content := .transaction reqId {} } := by
              by_cases hjM : j < M
              · left
                have h1 : extra[j]'hjExtra = (dummyTxEntries M stP1.currentTerm)[j]'(by omega) := by
                  simp only [extra, List.getElem_append_left (by omega : j < (dummyTxEntries M stP1.currentTerm).length)]
                rw [h1]; simp [dummyTxEntries]
              · right
                have h1 : extra[j]'hjExtra = ([{ term := stP1.currentTerm, content := .transaction reqId {} },
                    { term := stP1.currentTerm, content := .signature }] : List Entry)[j - M]'(by simp; omega) := by
                  simp only [extra, List.getElem_append_right (by omega : (dummyTxEntries M stP1.currentTerm).length <= j), hrepLen]
                have heq : j - M = 0 := by omega
                rw [h1]; simp [heq]
            rcases htx with h1 | h1 <;> simp [h1, EntryContent.isSignature] at hsigI
        have hallQs : forall q, q ∈ qs -> q ∈ stP2.activeMembers.erase p
            /\ stP2.sentIndex q <= stP2.log.length
            /\ stP2.matchIndex q = 0
            /\ exists stQ, (q, stQ) ∈ s2.nodes
                /\ (stQ.currentTerm < stP2.currentTerm \/ (stQ.currentTerm = stP2.currentTerm /\ stQ.isNewFollower = true))
                /\ stQ.commitIndex <= stP2.sentIndex q
                /\ stQ.committedLog <+: stP2.log
                /\ (forall e, e ∈ stQ.log -> e.term < stP2.currentTerm) := by
          intro q hqQs
          have hqAct2 : q ∈ stP2.activeMembers.erase p := Finset.mem_sort.mp hqQs
          have ⟨hqp, hqMemAct2⟩ := Finset.mem_erase.mp hqAct2
          have hqAct1 : q ∈ stP1.activeMembers := by
            unfold NodeState.activeMembers at hqMemAct2 ⊢; rw [hact2Eq] at hqMemAct2; exact hqMemAct2
          obtain ⟨c, hcAct1, hqC⟩ := mem_configurationMembers_iff.mp hqAct1
          have hcHist1 := (Safety.activeConfigurations_sublist _ _).mem hcAct1
          obtain ⟨stQ, hqMem1⟩ := mem_nodes_of_mem_keys (allIn1 p stP1 hpM1 c hcHist1 q hqC)
          obtain ⟨hqTerm1, hqComm1, hqTermsLt1⟩ := hpeers1 q stQ hqp hqMem1
          have hsiQ2 : stP2.sentIndex q = stP1.log.length := by rw [hsi2, hsi1]
          have hmiQ2 : stP2.matchIndex q = 0 := by rw [hmi2, hmi1]
          have hciLeSi : stQ.commitIndex <= stP1.log.length := by
            let _ : Config.InitialConfiguration := ⟨config⟩
            obtain ⟨_, exec1⟩ := Safety.exec_of_reachable hreach1
            have hfQ : CommitFrontier stQ := Safety.Seen.frontier exec1 ⟨s1, List.mem_cons_self, hqMem1⟩
            have h1 := hqComm1.length_le
            rwa [NodeState.committedLog, List.length_take, Nat.min_eq_left hfQ.1] at h1
          refine ⟨hqAct2, by rw [hsiQ2, hlog2, List.length_append]; exact Nat.le_add_right _ _, hmiQ2,
            stQ, (hoth2 q stQ hqp).mpr hqMem1, hterm2.symm ▸ hqTerm1, hsiQ2.symm ▸ hciLeSi,
            hlog2.symm ▸ (hqComm1.trans (List.prefix_append _ _)), hterm2.symm ▸ hqTermsLt1⟩
        obtain ⟨a3, final, stPF, hr3, hpMF, hlogF, htermF, hres3⟩ :=
          replicate_peers_list qs s2 stP2 hreach2 hqsNd hpM2 hrole2 hnotRet2 hciLt2' htermL2 hunique2 hallQs
        have hrunAll := Run.trans hrun12 hr3
        have hciFL : stPF.commitIndex = L := by
          rcases hres3 with hcommL | ⟨_, _, hciEqF, _, hmiQs, hhciF⟩
          · exact hcommL.trans (congrArg List.length hlog2)
          · exfalso
            let _ : Config.InitialConfiguration := ⟨config⟩
            obtain ⟨_, execF⟩ := Safety.exec_of_reachable (Run.reachable reach hrunAll)
            have hboundsF := nodeBounds_of_exec execF final p stPF List.mem_cons_self hpMF
            have hactFEq : stPF.activeMembers = stP2.activeMembers := by
              unfold NodeState.activeMembers NodeState.activeConfigurations; rw [hlogF, hciEqF]
            have hcfgNeF : configurationHistory stPF.log ≠ [] := by
              rw [hlogF, hlog2]
              have hnoCfg : forall e, e ∈ extra -> e.content.metadata.configuration = none := by
                intro e he; simp only [extra, dummyTxEntries, List.mem_append, List.mem_replicate,
                  List.mem_cons, List.not_mem_nil, or_false] at he
                rcases he with ⟨_, rfl⟩ | rfl | rfl <;> rfl
              rw [configurationHistory_append_no_cfg _ _ hnoCfg]
              intro hemp
              obtain ⟨c, hcM⟩ := List.exists_mem_of_ne_nil _ hsigNe1
              have hcH := (Safety.activeConfigurations_sublist _ _).mem (List.mem_filter.mp hcM).1
              rw [hemp] at hcH; cases hcH
            have hrepF : forall r, r ∈ stPF.activeMembers -> r = p \/ stPF.matchIndex r >= stPF.log.length := by
              intro r hr
              by_cases hrp : r = p
              · exact Or.inl hrp
              · right; rw [hlogF]
                exact hmiQs r (Finset.mem_sort.mpr (Finset.mem_erase.mpr ⟨hrp, hactFEq ▸ hr⟩))
            have hgtF : stPF.commitIndex < stPF.log.length := by rw [hlogF, hciEqF]; exact hciLt2'
            have hhciEqL := highestCommittableIndex_eq_len_of_all_rep (self := p)
              hgtF (by rw [hlogF]; exact hsigL2) (by rw [hlogF, htermF]; exact htermL2) hcfgNeF hboundsF.2 hrepF
            have hbad := hhciF hqsNe
            rw [hhciEqL] at hbad
            omega
        exact ⟨(a1 ++ a2) ++ a3, final, p, stPF, L - 1, stP1.currentTerm, hrunAll, hpMF, hgtAll,
          by omega, (hlogF.trans hlog2) ▸ htxAt⟩

end Consensus.Proofs.Liveness
