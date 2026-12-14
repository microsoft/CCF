module

public import PqIdentity.Properties.Recoverability

import PqIdentity.Proofs.Projection
import CCF.Proofs.Finset
import Consensus.Proofs.Liveness.Invariants
import all Consensus.Proofs.Deadlock
import all Consensus.Proofs.Liveness.RetireConfirm
import all Consensus.Proofs.Liveness.ViableLeader
import all Consensus.Proofs.SafetyInvariant
import all Consensus.Proofs.Direct

@[expose] public section

namespace PqIdentity.Proofs

open Model Properties
open Model.Node (NodeState)
open Consensus.Model.Node (
  hasQuorum lastCommittableIndex lastCommittableTerm
    makeRequestVoteRequest maxCommittableIndex maxCommittableTerm voteLogUpToDate
  )

private def electionRank (ns : NodeState) : CCF.TxID :=
  ⟨lastCommittableTerm ns.consensus, lastCommittableIndex ns.consensus⟩

private theorem commit_frontier {config : Config} {state : State} {n : NodeID}
    {ns : NodeState} (reach : (transitionSystem config).Reachable state)
    (found : nodeState state n = some ns)
    : Consensus.Proofs.Direct.CommitFrontier ns.consensus := by
  let _ : Consensus.Proofs.Config.InitialConfiguration := ⟨config.initialConfiguration⟩
  obtain ⟨_, execution⟩ := Consensus.Proofs.Safety.exec_of_reachable (projected_reachable reach)
  have projected : (n, ns.consensus) ∈ state.toConsensusState.nodes :=
    List.mem_map.mpr ⟨(n, ns), nodeState_member found, rfl⟩
  exact Consensus.Proofs.Safety.Seen.frontier execution ⟨_, List.mem_cons_self, projected⟩

private theorem commit_le_signature {ns : Consensus.Model.Node.NodeState}
    (frontier : Consensus.Proofs.Direct.CommitFrontier ns)
    : ns.commitIndex ≤ maxCommittableIndex ns.log := by
  by_cases zero : ns.commitIndex = 0
  · simp [zero]
  · exact Consensus.Proofs.Ledger.signatureIndex_le_maxCommittableIndex
      (frontier.2 (Nat.pos_of_ne_zero zero))

private theorem greatest_rank {entries : List (NodeID × NodeState)}
    (nonempty : entries ≠ [])
    : ∃ best ∈ entries,
        ∀ e ∈ entries, CCF.TxID.le (electionRank e.2) (electionRank best.2) := by
  induction entries with
  | nil => contradiction
  | cons head tail ih =>
      by_cases empty : tail = []
      · subst tail
        exact ⟨head, by simp, by simp [CCF.TxID.le]⟩
      obtain ⟨best, bestIn, greatest⟩ := ih empty
      by_cases before : CCF.TxID.le (electionRank head.2) (electionRank best.2)
      · exact ⟨best, List.mem_cons_of_mem _ bestIn, by grind⟩
      · refine ⟨head, List.mem_cons_self, fun e found => ?_⟩
        rcases List.mem_cons.mp found with rfl | inTail
        · exact Or.inr ⟨rfl, Nat.le_refl _⟩
        · have leBest := greatest e inTail
          grind

/-- Every live voter considers the freshest live candidate's log sufficiently up to date. -/
theorem freshest_live_candidate_where {config : Config} {state : State}
    (reach : (transitionSystem config).Reachable state)
    {select : NodeID → Prop} (existsLive : ∃ node, Live state node ∧ select node)
    : ∃ node ns,
        nodeState state node = some ns
        ∧ Live state node
        ∧ select node
        ∧ ∀ voter vs,
            Live state voter
            → select voter
            → nodeState state voter = some vs
            → voteLogUpToDate vs.consensus (makeRequestVoteRequest ns.consensus) := by
  classical
  let candidates := state.nodes.filter fun (n, ns) =>
    decide (Live state n ∧ select n ∧ nodeState state n = some ns)
  have candidate (n : NodeID) (ns : NodeState) (live : Live state n)
      (chosen : select n)
      (found : nodeState state n = some ns) : (n, ns) ∈ candidates := by
    simp [candidates, nodeState_member found, live, chosen, found]
  obtain ⟨n, live, chosen⟩ := existsLive
  have ⟨ns, found, _⟩ := live
  have nonempty : candidates ≠ [] := List.ne_nil_of_mem (candidate n ns live chosen found)
  obtain ⟨⟨p, ps⟩, pIn, greatest⟩ := greatest_rank nonempty
  have valid : Live state p ∧ select p ∧ nodeState state p = some ps := by
    simpa [candidates] using (List.mem_filter.mp pIn).2
  refine ⟨p, ps, valid.2.2, valid.1, valid.2.1, fun v vs liveV chosenV foundV => ?_⟩
  have rank := greatest (v, vs) (candidate v vs liveV chosenV foundV)
  have index : lastCommittableIndex vs.consensus = maxCommittableIndex vs.consensus.log :=
    Nat.max_eq_right (commit_le_signature (commit_frontier reach foundV))
  simpa only [electionRank, lastCommittableTerm, index, maxCommittableTerm,
    makeRequestVoteRequest, voteLogUpToDate]
    using rank

open Consensus.Model.Node hiding NodeID NodeState in
theorem freshest_live_candidate {config : Config} {state : State}
    (reach : (transitionSystem config).Reachable state)
    (existsLive : ∃ node, Live state node)
    : ∃ node ns,
        nodeState state node = some ns
        ∧ Live state node
        ∧ ∀ voter vs,
            Live state voter
            → nodeState state voter = some vs
            → voteLogUpToDate vs.consensus (makeRequestVoteRequest ns.consensus) := by
  obtain ⟨node, ns, found, live, _, fresh⟩ :=
    freshest_live_candidate_where (select := fun _ => True) reach
      (existsLive.imp fun _ live => ⟨live, trivial⟩)
  exact ⟨node, ns, found, live, fun voter vs hv => fresh voter vs hv trivial⟩

open Consensus.Model.Node hiding NodeID NodeState in
private theorem live_has_signed_configuration {config : Config} {state : State}
    {n : NodeID} {ns : NodeState} (reach : (transitionSystem config).Reachable state)
    (found : nodeState state n = some ns) (live : Live state n)
    : ns.consensus.signedActiveConfigurations ≠ [] := by
  obtain ⟨ls, look, _, member | retired, _⟩ := live
  all_goals have same : ls = ns := Option.some.inj (look.symm.trans found)
  · subst ls
    obtain ⟨cfg, inside, _⟩ := Consensus.Proofs.Liveness.mem_configurationMembers_iff.mp member
    exact List.ne_nil_of_mem inside
  · subst ls
    let cs := ns.consensus
    let history := configurationHistory cs.committedLog
    have earlier : n ∈ configurationMembers history :=
      (CCF.Finset.mem_sdiff.mp (CCF.Finset.mem_sdiff.mp retired).1).1
    obtain ⟨cfg, inside, _⟩ := Consensus.Proofs.Liveness.mem_configurationMembers_iff.mp earlier
    have historyNonempty := List.ne_nil_of_mem inside
    let last := history.getLast historyNonempty
    have frontier := commit_frontier reach found
    have lengthEq : cs.committedLog.length = cs.commitIndex :=
      (List.length_take ..).trans (Nat.min_eq_left frontier.1)
    let _ : Consensus.Proofs.Config.InitialConfiguration := ⟨config.initialConfiguration⟩
    have active : last ∈ cs.activeConfigurations :=
      Consensus.Proofs.Deadlock.Witness.active_of_latest (List.take_prefix _ _) historyNonempty
        (Nat.le_of_eq lengthEq.symm)
    have index : last.index ≤ maxCommittableIndex cs.log :=
      Nat.le_trans ((Consensus.Proofs.Deadlock.Configs.index_bounds
        (List.getLast_mem historyNonempty)).2)
        (lengthEq ▸ commit_le_signature frontier)
    exact List.ne_nil_of_mem (List.mem_filter.mpr ⟨active, by simpa using index⟩)

open Classical in
/-- The live members of a candidate's signed configurations form an election quorum. -/
theorem live_signed_quorum {config : Config} {state : State} {node : NodeID}
    {ns : NodeState} (reach : (transitionSystem config).Reachable state)
    (quorum : QuorumLive state) (found : nodeState state node = some ns)
    (live : Live state node)
    : hasQuorum ns.consensus.signedActiveConfigurations
        (ns.consensus.signedActiveMembers.filter fun n => Live state n) := by
  refine ⟨live_has_signed_configuration reach found live, List.all_eq_true.mpr ?_⟩
  intro cfg member
  have active := (List.mem_filter.mp member).1
  have majority := quorum.2 node ns (nodeState_member found) cfg active
  have members : cfg.nodes ⊆ ns.consensus.signedActiveMembers := fun _ h =>
    Consensus.Proofs.Liveness.mem_configurationMembers_iff.mpr ⟨cfg, member, h⟩
  have voters :
      (ns.consensus.signedActiveMembers.filter (Live state)) ∩ cfg.nodes
        = cfg.nodes.filter (Live state) := by
    apply CCF.Finset.ext
    intro n
    simp only [CCF.Finset.mem_inter, CCF.Finset.mem_filter]
    exact ⟨fun h => ⟨h.2, h.1.2⟩, fun h => ⟨⟨members h.1, h.2⟩, h.1⟩⟩
  simp only [decide_eq_true_eq, Consensus.Model.Node.hasConfigurationMajority, voters]
  simpa only [Nat.mul_comm 2] using majority

open Consensus.Model.Node hiding NodeID NodeState in
/-- Live nodes in reachable states are either already primary or may start an election. -/
theorem live_can_campaign {config : Config} {state : State} {n : NodeID} {ns : NodeState}
    (reach : (transitionSystem config).Reachable state)
    (found : nodeState state n = some ns) (live : Live state n)
    : ns.consensus.role = .primary ∨ canStartElection ns.consensus n := by
  by_cases primary : ns.consensus.role = .primary
  · exact Or.inl primary
  have signed := live_has_signed_configuration reach found live
  obtain ⟨ls, look, _, member, notRetired⟩ := live
  have same : ls = ns := Option.some.inj (look.symm.trans found)
  subst ls
  let _ : Consensus.Proofs.Config.InitialConfiguration := ⟨config.initialConfiguration⟩
  have projected : (n, ns.consensus) ∈ state.toConsensusState.nodes :=
    List.mem_map.mpr ⟨(n, ns), nodeState_member found, rfl⟩
  have projectedReach := projected_reachable reach
  obtain ⟨_, execution⟩ := Consensus.Proofs.Safety.exec_of_reachable projectedReach
  have current := Consensus.Proofs.Safety.good_of_exec execution _
    (List.suffix_refl _) (List.cons_ne_nil _ _)
  have loc := Consensus.Proofs.Direct.NodeInvariant.reachable
    Consensus.Proofs.Deadlock.Local.loc_invariant projectedReach n ns.consensus projected
  have role : ns.consensus.role ≠ .none := by
    intro none
    rcases loc.2 none with confirmed | tooEarly
    · let follower := { ns.consensus with role := .follower }
      have can : canStartElection follower n := ⟨Or.inl rfl, member, notRetired⟩
      have logOk := Consensus.Proofs.Liveness.logOK_of_exec execution
        (List.suffix_refl _) projected
      have retOk := (Consensus.Proofs.Liveness.retireStateOK_of_exec execution).1
        _ n ns.consensus List.mem_cons_self projected
      exact Consensus.Proofs.Liveness.not_retConf_of_canStartElection (state := follower)
        logOk retOk can (loc.1 confirmed)
    · have nonempty : ns.consensus.log ≠ [] := by
        intro empty
        exact signed (by simp [NodeState.signedActiveConfigurations, NodeState.activeConfigurations,
          activeConfigurations, configurationHistory, empty])
      have genesis := (current.rooted n ns.consensus projected).resolve_left nonempty
      have genMem : Consensus.Proofs.Config.GENESIS ∈ ns.consensus.log :=
        List.mem_of_mem_take (i := 1) (by simp [genesis])
      have term := current.terms n ns.consensus projected _ genMem
      exact (Nat.not_lt_of_ge term) tooEarly
  exact Or.inr ⟨by cases h : ns.consensus.role <;> simp_all, member, notRetired⟩

open Consensus.Model.Node hiding NodeID NodeState in
/-- Pre-voting at an adequate term preserves the voter's log and returns a grant. -/
theorem grant_preVote {txs : List TxPayload} {self candidate : NodeID} {voter : NodeState}
    {request : RequestVoteRequest} (running : voter.lifecycle = .running)
    (term : voter.consensus.currentTerm ≤ request.term)
    (fresh : voteLogUpToDate voter.consensus request)
    : Model.Node.consensus txs self voter
        (.receive candidate (.requestPreVoteRequest request))
      = some
          (
            { voter with consensus := updateTerm voter.consensus request.term },
            {
              outgoing :=
                [⟨self, candidate, .requestPreVoteResponse ⟨request.term, true⟩⟩]
            }
          ) := by
  have observe : (updateTerm voter.consensus request.term).currentTerm = request.term := by
    by_cases newer : voter.consensus.currentTerm < request.term
    · simp [updateTerm, newer, becomeAwareOfNewTerm]
    · simp [updateTerm, Nat.le_antisymm term (Nat.not_lt.mp newer)]
  have log : (updateTerm voter.consensus request.term).log = voter.consensus.log := by
    unfold updateTerm
    split <;> rfl
  have up : voteLogUpToDate (updateTerm voter.consensus request.term) request := by
    simpa only [voteLogUpToDate, log] using fresh
  simp [Model.Node.consensus, Model.Node.runLocalConsensus, Consensus.Model.Node.step,
    receive, observeTerm, Message.term, handleRequestPreVoteRequest, observe, up, running,
    CCF.Capabilities.record, guard, bind, StateT.run, pure, modify] <;> rfl

open Consensus.Model.Node hiding NodeID NodeState in
/-- A vote request in a strictly newer term resets the old vote and returns a grant. -/
theorem grant_vote {txs : List TxPayload} {self candidate : NodeID} {voter : NodeState}
    {request : RequestVoteRequest} (running : voter.lifecycle = .running)
    (term : voter.consensus.currentTerm < request.term)
    (fresh : voteLogUpToDate voter.consensus request)
    : Model.Node.consensus txs self voter
        (.receive candidate (.requestVoteRequest request))
      = some
          (
            {
              voter with
                consensus :=
                  {
                    becomeAwareOfNewTerm voter.consensus request.term with
                      votedFor := some candidate
                  }
            },
            { outgoing := [⟨self, candidate, .requestVoteResponse ⟨request.term, true⟩⟩] }
          ) := by
  have diff : voter.consensus.currentTerm ≠ request.term := Nat.ne_of_lt term
  simp [Model.Node.consensus, Model.Node.runLocalConsensus, Consensus.Model.Node.step,
    receive, observeTerm, Message.term, updateTerm, becomeAwareOfNewTerm, handleRequestVoteRequest,
    term, diff, fresh, running, CCF.Capabilities.record, guard, bind, StateT.run, pure, modify]
    <;> rfl

end PqIdentity.Proofs
