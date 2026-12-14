module

public import PqIdentity.Properties.Recoverability
public import CCF.Execution

import all PqIdentity.Proofs.LiveQuorum
import PqIdentity.Proofs.Projection
import PqIdentity.Proofs.Steps
import CCF.Proofs.Finset
import all Consensus.Proofs.Liveness.RunCommit
import all Consensus.Proofs.Liveness.ViableLeader
import all Consensus.Proofs.Direct
import all Init.Control.State

@[expose] public section

namespace PqIdentity.Proofs

open Model Properties
open CCF (Capabilities)
open Consensus.Model.Node hiding NodeID NodeState step
open Model.Node (Effects NodeState)

private abbrev ConsensusNode := Consensus.Model.Node.NodeState

private def preCandidate (self : NodeID) (state : ConsensusNode) : ConsensusNode :=
  {
    state with
      role := .preVoteCandidate, primaryKnown := false, preVotesGranted := {self}
  }

private def candidate (self : NodeID) (state : ConsensusNode) : ConsensusNode :=
  {
    state with
      role := .candidate
      currentTerm := state.currentTerm + 1
      votedFor := some self
      primaryKnown := false
      votesGranted := {self}
      preVotesGranted := ∅
  }

private def broadcast (self : NodeID) (state : ConsensusNode) (msg : Message)
    : List Consensus.Model.Envelope :=
  (state.signedActiveMembers.erase self).sort.map fun peer => ⟨self, peer, msg⟩

private theorem consensus_result {txs : List TxPayload} {self : NodeID}
    {before : NodeState} {event : Event} {after : ConsensusNode}
    {effects : CCF.Outputs NodeID Message Notification}
    (running : before.lifecycle = .running)
    (allowed
      : match event with
        | .internal input => Model.Node.isExternalConsensusInput input = true
        | .receive _ msg => ∀ request, msg ≠ .appendEntriesRequest request)
    (ran
      : (Consensus.Model.Node.step (Capabilities.record self) self before.consensus
          event).run
          {}
        = some (after, effects))
    : Model.Node.consensus txs self before event
      = some ({ before with consensus := after }, { outgoing := effects.outgoing }) := by
  cases event with
  | «internal» input =>
      simp [Model.Node.consensus, Model.Node.runLocalConsensus, Bind.bind, guard, pure, allowed,
        running, ran]
  | receive source message =>
      cases message
      · exact (allowed _ rfl).elim
      all_goals
        simp [Model.Node.consensus, Model.Node.runLocalConsensus, Bind.bind, guard, pure, running,
          ran]

private theorem begin_preVote {txs : List TxPayload} {self : NodeID} {before : NodeState}
    (running : before.lifecycle = .running) (can : canStartElection before.consensus self)
    (notSolo : ¬hasQuorum before.consensus.signedActiveConfigurations {self})
    : let after := preCandidate self before.consensus
      Model.Node.consensus txs self before (.internal (.timeout .election))
      = some
          (
            { before with consensus := after },
            {
              outgoing :=
                broadcast self after
                  (.requestPreVoteRequest (makeRequestVoteRequest after))
            }
          ) := by
  intro after
  let msg := Message.requestPreVoteRequest (makeRequestVoteRequest after)
  have ran : (Consensus.Model.Node.act (Capabilities.record self) self before.consensus
      (.timeout .election)).run {}
      = some (after, { outgoing := broadcast self after msg }) := by
    unfold Consensus.Model.Node.act startElection becomePreVoteCandidate guard
    rw [ite_eq_left_iff.mpr (fun bad => absurd can bad)]
    simp only [pure_bind]
    have notEnough : ¬hasQuorum after.signedActiveConfigurations after.preVotesGranted :=
      notSolo
    change (if hasQuorum after.signedActiveConfigurations after.preVotesGranted then _ else _
      : NodeEffect ConsensusNode).run {} = _
    rw [ite_eq_right_iff.mpr (fun enough => absurd enough notEnough)]
    have sent := Consensus.Proofs.Liveness.broadcastToOthers_run self after
      msg {}
    simp only [bind, StateT.bind, StateT.run, pure, StateT.pure] at sent ⊢
    exact congrArg (fun o => Option.bind o fun x => some (after, x.2)) sent
  exact consensus_result (self := self) (event := .internal (.timeout .election)) running
    rfl ran

private theorem accept_preVote {txs : List TxPayload} {self peer : NodeID}
    {before : NodeState} (running : before.lifecycle = .running)
    (role : before.consensus.role = .preVoteCandidate)
    (eligible : peer ∈ eligiblePeers before.consensus self)
    (notSolo : ¬hasQuorum before.consensus.signedActiveConfigurations {self})
    : let granted :=
        {
          before.consensus with
            preVotesGranted := insert peer before.consensus.preVotesGranted
        }
      let out :=
        broadcast self (candidate self granted)
          (.requestVoteRequest (makeRequestVoteRequest (candidate self granted)))
      Model.Node.consensus txs self before
        (.receive peer (.requestPreVoteResponse ⟨before.consensus.currentTerm, true⟩))
      = if hasQuorum granted.signedActiveConfigurations granted.preVotesGranted then
          some ({ before with consensus := candidate self granted }, { outgoing := out })
        else
          some ({ before with consensus := granted }, {}) := by
  intro granted out
  have localReceive :
      receive (Capabilities.record self) self peer before.consensus
        (.requestPreVoteResponse ⟨before.consensus.currentTerm, true⟩)
      = handleRequestPreVoteResponse (Capabilities.record self) self before.consensus peer
          ⟨before.consensus.currentTerm, true⟩ := by
    simp [receive, eligible, observeTerm, Message.term, updateTerm]
  have localCount :
      handleRequestPreVoteResponse (Capabilities.record self) self before.consensus peer
          ⟨before.consensus.currentTerm, true⟩
      = if hasQuorum granted.signedActiveConfigurations granted.preVotesGranted then
          becomeCandidate (Capabilities.record self) granted self else pure granted := by
    simp [handleRequestPreVoteResponse, role, granted]
  by_cases quorum : hasQuorum granted.signedActiveConfigurations granted.preVotesGranted
  · rw [ite_eq_left_iff.mpr (fun bad => absurd quorum bad)]
    have ran : (Consensus.Model.Node.step (Capabilities.record self) self before.consensus
        (.receive peer (.requestPreVoteResponse ⟨before.consensus.currentTerm, true⟩))).run {}
        = some (candidate self granted, { outgoing := out }) := by
      rw [Consensus.Model.Node.step, localReceive, localCount,
        ite_eq_left_iff.mpr (fun bad => absurd quorum bad)]
      have notSolo' : ¬hasQuorum granted.signedActiveConfigurations {self} := notSolo
      have entered := Consensus.Proofs.Liveness.becomeCandidate_run_no_solo notSolo'
        (self := self) {}
      simpa [candidate, out, broadcast] using entered
    exact consensus_result running (by simp) ran
  · rw [ite_eq_right_iff.mpr (fun enough => absurd enough quorum)]
    have ran : (Consensus.Model.Node.step (Capabilities.record self) self before.consensus
        (.receive peer (.requestPreVoteResponse ⟨before.consensus.currentTerm, true⟩))).run {}
        = some (granted, {}) := by
      rw [Consensus.Model.Node.step, localReceive, localCount,
        ite_eq_right_iff.mpr (fun enough => absurd enough quorum)]
      rfl
    exact consensus_result running (by simp) ran

private theorem accept_vote {txs : List TxPayload} {self peer : NodeID}
    {before : NodeState} (running : before.lifecycle = .running)
    (role : before.consensus.role = .candidate)
    (eligible : peer ∈ eligiblePeers before.consensus self)
    (notRetired : ¬before.consensus.isRetiredCommitted self)
    (noSignature
      : ∀ i,
          before.consensus.commitIndex < i
          → i ≤ (primaryState before.consensus).log.length
          → isSignatureAt (primaryState before.consensus).log i = true
          → termAt (primaryState before.consensus).log i ≠ before.consensus.currentTerm)
    : let granted :=
        {
          before.consensus with
            votesGranted := insert peer before.consensus.votesGranted
        }
      ∃ output,
        Model.Node.consensus txs self before
          (.receive peer (.requestVoteResponse ⟨before.consensus.currentTerm, true⟩))
        = if hasQuorum granted.signedActiveConfigurations granted.votesGranted then
            some
              ({ before with consensus := primaryState granted }, { outgoing := output })
          else
            some ({ before with consensus := granted }, {}) := by
  intro granted
  have localReceive :
      receive (Capabilities.record self) self peer before.consensus
        (.requestVoteResponse ⟨before.consensus.currentTerm, true⟩)
      = handleRequestVoteResponse (Capabilities.record self) self before.consensus peer
          ⟨before.consensus.currentTerm, true⟩ := by
    simp [receive, eligible, observeTerm, Message.term, updateTerm]
  have localCount :
      handleRequestVoteResponse (Capabilities.record self) self before.consensus peer
          ⟨before.consensus.currentTerm, true⟩
      = electIfQuorum (Capabilities.record self) self granted := by
    simp [handleRequestVoteResponse, role, granted]
  have localPromote :
      electIfQuorum (Capabilities.record self) self granted =
        if hasQuorum granted.signedActiveConfigurations granted.votesGranted then
          becomePrimary (Capabilities.record self) self granted else pure granted := by
    have role' : granted.role = .candidate := role
    have notRetired' : ¬granted.isRetiredCommitted self := notRetired
    simp [electIfQuorum, role', notRetired']
  by_cases quorum : hasQuorum granted.signedActiveConfigurations granted.votesGranted
  · have noSignature' : ∀ i, (primaryState granted).commitIndex < i
        → i ≤ (primaryState granted).log.length
        → isSignatureAt (primaryState granted).log i = true
        → termAt (primaryState granted).log i ≠ (primaryState granted).currentTerm := noSignature
    obtain ⟨output, promoted⟩ :=
      Consensus.Proofs.Liveness.becomePrimary_run_of_no_term_sig (self := self) noSignature' {}
    refine ⟨output, ?_⟩
    rw [ite_eq_left_iff.mpr (fun bad => absurd quorum bad)]
    have ran : (Consensus.Model.Node.step (Capabilities.record self) self before.consensus
        (.receive peer (.requestVoteResponse ⟨before.consensus.currentTerm, true⟩))).run {}
        = some (primaryState granted, { outgoing := output }) := by
      rw [Consensus.Model.Node.step, localReceive, localCount, localPromote,
        ite_eq_left_iff.mpr (fun bad => absurd quorum bad)]
      simpa using promoted
    exact consensus_result running (by simp) ran
  · refine ⟨[], ?_⟩
    rw [ite_eq_right_iff.mpr (fun enough => absurd enough quorum)]
    have ran : (Consensus.Model.Node.step (Capabilities.record self) self before.consensus
        (.receive peer (.requestVoteResponse ⟨before.consensus.currentTerm, true⟩))).run {}
        = some (granted, {}) := by
      rw [Consensus.Model.Node.step, localReceive, localCount, localPromote,
        ite_eq_right_iff.mpr (fun enough => absurd enough quorum)]
      rfl
    exact consensus_result running (by simp) ran

private def packet (src dst : NodeID) (payload : Message) : Consensus.Model.Envelope :=
  ⟨src, dst, payload⟩

private def afterDelivery (state : State) (env : Consensus.Model.Envelope)
    (after : NodeState) (effects : Effects)
    : State :=
  {
    state with
      consensusNetwork :=
        CCF.MultiNodeTransitionSystem.removeOne env state.consensusNetwork
  }.applyNodeStep
    env.target after effects

private theorem deliver_exact {state : State} {env : Consensus.Model.Envelope}
    {before after : NodeState} {effects : Effects}
    (queued : env ∈ state.consensusNetwork)
    (found : nodeState state env.target = some before)
    (localRan
      : Model.Node.consensus state.rolloutTxs env.target before
          (.receive env.source env.payload)
        = some (after, effects))
    : step state (.consensus (.deliver env))
      = some (afterDelivery state env after effects) := by
  let pending : State := {
    state with consensusNetwork :=
      CCF.MultiNodeTransitionSystem.removeOne env state.consensusNetwork
  }
  have ran := stepNode_enabled (state := pending) (input := .consensus
    (.receive env.source env.payload)) (by exact found) (by exact localRan)
  simpa [step, queued, Bind.bind, guard, pure, pending, afterDelivery] using ran

private theorem deliver_lookup_self {state : State} {env : Consensus.Model.Envelope}
    {before after : NodeState} {effects : Effects}
    (found : nodeState state env.target = some before)
    : nodeState (afterDelivery state env after effects) env.target = some after :=
  nodeState_applyNodeStep_eq (effects := effects) (by exact found)

private theorem deliver_lookup_other {state : State} {env : Consensus.Model.Envelope}
    {after : NodeState} {effects : Effects} {other : NodeID}
    (distinct : other ≠ env.target)
    : nodeState (afterDelivery state env after effects) other = nodeState state other :=
  nodeState_applyNodeStep_ne (effects := effects) distinct

private theorem delivery_keeps_packet {state : State}
    {env other : Consensus.Model.Envelope} {after : NodeState} {effects : Effects}
    (queued : other ∈ state.consensusNetwork) (distinct : other ≠ env)
    : other ∈ (afterDelivery state env after effects).consensusNetwork :=
  List.mem_append_left _
    (Consensus.Proofs.Liveness.mem_removeOne_of_beq_false
      (by simpa using distinct) queued)

private theorem deliver_exchange {config : Config} {state : State} {p v : NodeID}
    {candidateBefore voterBefore candidateAfter voterAfter : NodeState}
    {request response : Message} {outgoing : List Consensus.Model.Envelope}
    (distinct : p ≠ v)
    (pFound : nodeState state p = some candidateBefore)
    (vFound : nodeState state v = some voterBefore)
    (queued : packet p v request ∈ state.consensusNetwork)
    (accept
      : Model.Node.consensus state.rolloutTxs v voterBefore (.receive p request)
        = some (voterAfter, { outgoing := [packet v p response] }))
    (count
      : Model.Node.consensus state.rolloutTxs p candidateBefore (.receive v response)
        = some (candidateAfter, { outgoing }))
    : ∃ next,
        CCF.Execution.Run (transitionSystem config) state
          [
            .consensus (.deliver (packet p v request)),
            .consensus (.deliver (packet v p response))
          ]
          next
        ∧ nodeState next p = some candidateAfter
        ∧ nodeState next v = some voterAfter
        ∧ (∀ other, other ≠ p → other ≠ v → nodeState next other = nodeState state other)
        ∧ (∀ env ∈ state.consensusNetwork,
            env ≠ packet p v request
            → env ≠ packet v p response
            → env ∈ next.consensusNetwork)
        ∧ ∀ env ∈ outgoing, env ∈ next.consensusNetwork := by
  let first := packet p v request
  let reply := packet v p response
  let mid := afterDelivery state first voterAfter { outgoing := [reply] }
  let next := afterDelivery mid reply candidateAfter { outgoing }
  have ranV : step state (.consensus (.deliver first)) = some mid :=
    deliver_exact queued vFound accept
  have pStill : nodeState mid p = some candidateBefore :=
    (deliver_lookup_other (env := first) distinct).trans pFound
  have replyQueued : reply ∈ mid.consensusNetwork := List.mem_append_right _ (by simp)
  have txs : mid.rolloutTxs = state.rolloutTxs := by
    simp [mid, afterDelivery, State.applyNodeStep, State.updateNode]
  have ranP : step mid (.consensus (.deliver reply)) = some next :=
    deliver_exact replyQueued pStill (txs.symm ▸ count)
  refine ⟨
    next,
    .cons ranV (.cons ranP (.nil _)),
    deliver_lookup_self pStill,
    ?_,
    ?_,
    ?_,
    ?_
  ⟩
  · exact (deliver_lookup_other (env := reply) (Ne.symm distinct)).trans
      (deliver_lookup_self vFound)
  · intro other otherP otherV
    exact (deliver_lookup_other (env := reply) otherP).trans
      (deliver_lookup_other (env := first) otherV)
  · intro env old keepReq keepReply
    exact delivery_keeps_packet (delivery_keeps_packet old keepReq) keepReply
  · intro env member
    exact List.mem_append_right _ member

private theorem signed_peer_eligible {self peer : NodeID} {state : ConsensusNode}
    (member : peer ∈ state.signedActiveMembers.erase self)
    : peer ∈ eligiblePeers state self := by
  obtain ⟨distinct, signed⟩ := CCF.Finset.mem_erase.mp member
  obtain ⟨cfg, inside, peerIn⟩ :=
    Consensus.Proofs.Liveness.mem_configurationMembers_iff.mp signed
  have active : peer ∈ state.activeMembers :=
    Consensus.Proofs.Liveness.mem_configurationMembers_iff.mpr
      ⟨cfg, (List.mem_filter.mp inside).1, peerIn⟩
  exact CCF.Finset.mem_erase.mpr ⟨distinct, CCF.Finset.mem_union.mpr (.inl active)⟩

private theorem begin_preVote_step {state : State} {p : NodeID} {ns : NodeState}
    (found : nodeState state p = some ns) (running : ns.lifecycle = .running)
    (can : canStartElection ns.consensus p)
    (notSolo : ¬hasQuorum ns.consensus.signedActiveConfigurations {p})
    : let pre := preCandidate p ns.consensus
      let output := broadcast p pre (.requestPreVoteRequest (makeRequestVoteRequest pre))
      step state (.consensus (.local p (.timeout .election)))
      = some
          (state.applyNodeStep p { ns with consensus := pre }
            { outgoing := output }) := by
  intro pre output
  exact stepNode_enabled (input := .consensus (.internal (.timeout .election))) found
    (begin_preVote (txs := state.rolloutTxs) running can notSolo)

private theorem higher_preVote_voter {txs : List TxPayload} {self p : NodeID}
    {before : NodeState} {req : RequestVoteRequest}
    (running : before.lifecycle = .running)
    (higher : req.term < before.consensus.currentTerm)
    : Model.Node.consensus txs self before (.receive p (.requestPreVoteRequest req))
      = some
          (
            before,
            {
              outgoing :=
                [packet self p
                  (.requestPreVoteResponse ⟨before.consensus.currentTerm, false⟩)]
            }
          ) := by
  have older := Nat.not_lt_of_ge (Nat.le_of_lt higher)
  have denied := Nat.ne_of_lt higher
  have ran : (Consensus.Model.Node.step (Capabilities.record self) self before.consensus
      (.receive p (.requestPreVoteRequest req))).run {}
      = some (before.consensus, { outgoing :=
          [packet self p (.requestPreVoteResponse ⟨before.consensus.currentTerm, false⟩)] }) := by
    simp [Consensus.Model.Node.step, receive, observeTerm, Message.term, updateTerm,
      handleRequestPreVoteRequest, older, denied, packet, Capabilities.record, bind,
      StateT.run, pure, modify] <;> rfl
  exact consensus_result running (by simp) ran

private theorem higher_preVote_candidate {txs : List TxPayload} {self v : NodeID}
    {before : NodeState} {term : Nat} (running : before.lifecycle = .running)
    (higher : before.consensus.currentTerm < term)
    (eligible : v ∈ eligiblePeers before.consensus self)
    : Model.Node.consensus txs self before
        (.receive v (.requestPreVoteResponse ⟨term, false⟩))
      = some
          (
            { before with consensus := becomeAwareOfNewTerm before.consensus term },
            {}
          ) := by
  simp [Model.Node.consensus, Model.Node.runLocalConsensus, Consensus.Model.Node.step,
    receive, eligible, observeTerm, Message.term, updateTerm, handleRequestPreVoteResponse,
    becomeAwareOfNewTerm, higher, running, guard, bind, StateT.run, pure] <;> rfl

/-- A pre-vote rejection raises the candidate to a higher voter's term without changing
either ledger. Only the candidate and the selected running voter take steps. -/
theorem campaign_term_bump {config : Config} {state : State} {p v : NodeID}
    {ps vs : NodeState} (foundP : nodeState state p = some ps)
    (foundV : nodeState state v = some vs) (runningP : ps.lifecycle = .running)
    (runningV : vs.lifecycle = .running) (can : canStartElection ps.consensus p)
    (notSolo : ¬hasQuorum ps.consensus.signedActiveConfigurations {p})
    (member : v ∈ ps.consensus.signedActiveMembers.erase p)
    (higher : ps.consensus.currentTerm < vs.consensus.currentTerm)
    : ∃ actions next,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ nodeState next p
          = some
              {
                ps with
                  consensus := becomeAwareOfNewTerm ps.consensus vs.consensus.currentTerm
              }
        ∧ ∀ n, n ≠ p → nodeState next n = nodeState state n := by
  let pre := preCandidate p ps.consensus
  let request := Message.requestPreVoteRequest (makeRequestVoteRequest pre)
  let output := broadcast p pre request
  let first := state.applyNodeStep p { ps with consensus := pre } { outgoing := output }
  have started : step state (.consensus (.local p (.timeout .election))) = some first :=
    begin_preVote_step foundP runningP can notSolo
  have distinct := (CCF.Finset.mem_erase.mp member).1
  have foundP' : nodeState first p = some { ps with consensus := pre } :=
    nodeState_applyNodeStep_eq foundP
  have foundV' : nodeState first v = some vs :=
    (nodeState_applyNodeStep_ne distinct).trans foundV
  have queued : packet p v request ∈ first.consensusNetwork :=
    List.mem_append_right _ (List.mem_map.mpr ⟨v, CCF.Finset.mem_sort.mpr member, rfl⟩)
  obtain ⟨next, tail, afterP, afterV, others, _, _⟩ :=
    deliver_exchange (config := config) distinct.symm foundP' foundV' queued
      (higher_preVote_voter runningV higher)
      (higher_preVote_candidate runningP higher (signed_peer_eligible member))
  refine ⟨_, next, .cons (action := Action.consensus (.local p (.timeout .election))) started tail,
    afterP, fun n ne => ?_⟩
  by_cases same : n = v
  · subst n
    exact afterV.trans foundV.symm
  · exact (others n ne same).trans (nodeState_applyNodeStep_ne ne)

private def ledgerView (ns : NodeState) :=
  (
    ns.lifecycle,
    ns.consensus.log,
    ns.consensus.commitIndex,
    ns.consensus.retiredCommittedIndex
  )

private def VoterFrame (p : NodeID) (term : Nat) (before after : State) : Prop :=
  ∀ v,
    v ≠ p
    → (nodeState before v).map ledgerView = (nodeState after v).map ledgerView
      ∧ ∀ bs as,
          nodeState before v = some bs
          → nodeState after v = some as
          → as.consensus.currentTerm ≤ max bs.consensus.currentTerm term
            ∧ (as.consensus = bs.consensus ∨ as.consensus.isNewFollower = true)

private theorem VoterFrame.trans {p : NodeID} {term : Nat} {before middle after : State}
    (first : VoterFrame p term before middle) (second : VoterFrame p term middle after)
    : VoterFrame p term before after := by
  intro v other
  obtain ⟨ledgerFirst, termFirst⟩ := first v other
  obtain ⟨ledgerSecond, termSecond⟩ := second v other
  refine ⟨ledgerFirst.trans ledgerSecond, fun bs as b a => ?_⟩
  cases m : nodeState middle v with
  | none => simp [b, m] at ledgerFirst
  | some ms =>
      obtain ⟨lower, firstCase⟩ := termFirst bs ms b m
      obtain ⟨upper, secondCase⟩ := termSecond ms as m a
      exact ⟨by omega, by grind⟩

private theorem exchange_frame {state next : State} {p v : NodeID}
    {before after : NodeState} {term : Nat}
    (found : nodeState state v = some before) (updated : nodeState next v = some after)
    (others : ∀ n, n ≠ p → n ≠ v → nodeState next n = nodeState state n)
    (ledger : ledgerView before = ledgerView after)
    (termBound : after.consensus.currentTerm ≤ max before.consensus.currentTerm term)
    (reset : after.consensus = before.consensus ∨ after.consensus.isNewFollower = true)
    : VoterFrame p term state next := by
  intro n other
  by_cases same : n = v
  · subst n
    simpa [found, updated] using And.intro ledger (And.intro termBound reset)
  · rw [others n other same]
    refine ⟨rfl, fun bs as b a => ?_⟩
    cases Option.some.inj (b.symm.trans a)
    exact ⟨Nat.le_max_left .., .inl rfl⟩

private theorem keep_request {p v n : NodeID} {req resp : Message}
    (notP : n ≠ p) (notV : n ≠ v)
    : packet p n req ≠ packet p v req ∧ packet p n req ≠ packet v p resp := by
  exact ⟨fun h => notV (congrArg (·.target) h), fun h => notP (congrArg (·.target) h)⟩

private theorem run_preVotes {config : Config} {state : State} {p : NodeID}
    {ps : NodeState} {voters : List NodeID} (found : nodeState state p = some ps)
    (running : ps.lifecycle = .running) (role : ps.consensus.role = .preVoteCandidate)
    (notSolo : ¬hasQuorum ps.consensus.signedActiveConfigurations {p})
    (below
      : ¬hasQuorum ps.consensus.signedActiveConfigurations ps.consensus.preVotesGranted)
    (eventually
      : hasQuorum ps.consensus.signedActiveConfigurations
          (voters.foldl (fun votes v => insert v votes) ps.consensus.preVotesGranted))
    (distinct : voters.Nodup)
    (ready
      : ∀ v ∈ voters,
          v ∈ ps.consensus.signedActiveMembers.erase p
          ∧ packet p v (.requestPreVoteRequest (makeRequestVoteRequest ps.consensus))
            ∈ state.consensusNetwork
          ∧ ∃ vs,
              nodeState state v = some vs
              ∧ vs.lifecycle = .running
              ∧ vs.consensus.currentTerm ≤ ps.consensus.currentTerm
              ∧ voteLogUpToDate vs.consensus (makeRequestVoteRequest ps.consensus))
    : ∃ actions next,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ nodeState next p = some { ps with consensus := candidate p ps.consensus }
        ∧ VoterFrame p ps.consensus.currentTerm state next
        ∧ ∀ packet ∈
            broadcast p (candidate p ps.consensus)
              (.requestVoteRequest (makeRequestVoteRequest (candidate p ps.consensus))),
            packet ∈ next.consensusNetwork := by
  induction voters generalizing state ps with
  | nil => exact (below eventually).elim
  | cons v rest ih =>
      obtain ⟨separate, restDistinct⟩ := List.nodup_cons.mp distinct
      obtain ⟨member, queued, vs, foundV, runningV, termV, freshV⟩ :=
        ready v List.mem_cons_self
      let updatedV := { vs with consensus := updateTerm vs.consensus ps.consensus.currentTerm }
      let response := Message.requestPreVoteResponse ⟨ps.consensus.currentTerm, true⟩
      let granted := { ps.consensus with preVotesGranted := insert v ps.consensus.preVotesGranted }
      have ledgerV : ledgerView vs = ledgerView updatedV := by
        dsimp [updatedV, ledgerView, updateTerm]
        split <;> rfl
      have boundV : updatedV.consensus.currentTerm ≤
          max vs.consensus.currentTerm ps.consensus.currentTerm := by
        dsimp only [updatedV]
        unfold updateTerm
        split
        · exact Nat.le_max_right ..
        · exact Nat.le_max_left ..
      have grant := grant_preVote (txs := state.rolloutTxs) (self := v) (candidate := p)
        (request := makeRequestVoteRequest ps.consensus) runningV termV freshV
      have count := accept_preVote (txs := state.rolloutTxs) (self := p) running role
        (signed_peer_eligible member) notSolo
      dsimp only at count
      have notP := (CCF.Finset.mem_erase.mp member).1
      have reset : updatedV.consensus = vs.consensus ∨ updatedV.consensus.isNewFollower = true := by
        dsimp only [updatedV, updateTerm]
        split
        · exact .inr rfl
        · exact .inl rfl
      by_cases enough :
        hasQuorum granted.signedActiveConfigurations granted.preVotesGranted
      · rw [ite_eq_left_iff.mpr (fun bad => absurd enough bad)] at count
        obtain ⟨next, run, nextP, nextV, others, _, out⟩ :=
          deliver_exchange (config := config) notP.symm found foundV queued grant count
        exact ⟨_, next, run, nextP, exchange_frame foundV nextV others ledgerV boundV reset, out⟩
      · rw [ite_eq_right_iff.mpr (fun q => absurd q enough)] at count
        obtain ⟨middle, run, midP, midV, others, keep, _⟩ :=
          deliver_exchange (config := config) notP.symm found foundV queued grant count
        have firstFrame := exchange_frame foundV midV others ledgerV boundV reset
        let ms : NodeState := { ps with consensus := granted }
        have readyRest : ∀ n ∈ rest,
            n ∈ ms.consensus.signedActiveMembers.erase p
            ∧ packet p n (.requestPreVoteRequest (makeRequestVoteRequest ms.consensus))
                ∈ middle.consensusNetwork
            ∧ ∃ ns, nodeState middle n = some ns ∧ ns.lifecycle = .running
                ∧ ns.consensus.currentTerm ≤ ms.consensus.currentTerm
                ∧ voteLogUpToDate ns.consensus (makeRequestVoteRequest ms.consensus) := by
          intro n inRest
          obtain ⟨signed, inQueue, ns, nsFound, nsRunning, nsTerm, nsFresh⟩ :=
            ready n (List.mem_cons_of_mem _ inRest)
          have neV : n ≠ v := fun eq => separate (eq ▸ inRest)
          have neP := (CCF.Finset.mem_erase.mp signed).1
          obtain ⟨keepReq, keepResp⟩ :=
            keep_request (req := .requestPreVoteRequest (makeRequestVoteRequest ps.consensus))
              (resp := response) neP neV
          exact ⟨signed, keep _ inQueue keepReq keepResp, ns,
            (others n neP neV).trans nsFound, nsRunning, nsTerm, nsFresh⟩
        obtain ⟨actions, next, tail, afterP, tailFrame, out⟩ :=
          ih midP running role notSolo enough eventually restDistinct readyRest
        exact ⟨_, next, Consensus.Proofs.Liveness.Run.trans run tail, afterP,
          firstFrame.trans tailFrame, out⟩

private theorem run_votes {config : Config} {state : State} {p : NodeID} {ps : NodeState}
    {voters : List NodeID} (found : nodeState state p = some ps)
    (running : ps.lifecycle = .running) (role : ps.consensus.role = .candidate)
    (notRetired : ¬ps.consensus.isRetiredCommitted p)
    (below : ¬hasQuorum ps.consensus.signedActiveConfigurations ps.consensus.votesGranted)
    (eventually
      : hasQuorum ps.consensus.signedActiveConfigurations
          (voters.foldl (fun votes v => insert v votes) ps.consensus.votesGranted))
    (noSignature
      : ∀ i,
          ps.consensus.commitIndex < i
          → i ≤ (primaryState ps.consensus).log.length
          → isSignatureAt (primaryState ps.consensus).log i = true
          → termAt (primaryState ps.consensus).log i ≠ ps.consensus.currentTerm)
    (distinct : voters.Nodup)
    (ready
      : ∀ v ∈ voters,
          v ∈ ps.consensus.signedActiveMembers.erase p
          ∧ packet p v (.requestVoteRequest (makeRequestVoteRequest ps.consensus))
            ∈ state.consensusNetwork
          ∧ ∃ vs,
              nodeState state v = some vs
              ∧ vs.lifecycle = .running
              ∧ vs.consensus.currentTerm < ps.consensus.currentTerm
              ∧ voteLogUpToDate vs.consensus (makeRequestVoteRequest ps.consensus))
    : ∃ actions next votes,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ nodeState next p
          = some
              {
                ps with
                  consensus := primaryState { ps.consensus with votesGranted := votes }
              }
        ∧ VoterFrame p ps.consensus.currentTerm state next := by
  induction voters generalizing state ps with
  | nil => exact (below eventually).elim
  | cons v rest ih =>
      obtain ⟨separate, restDistinct⟩ := List.nodup_cons.mp distinct
      obtain ⟨member, queued, vs, foundV, runningV, termV, freshV⟩ :=
        ready v List.mem_cons_self
      let updatedV := { vs with consensus :=
        { becomeAwareOfNewTerm vs.consensus ps.consensus.currentTerm with votedFor := some p } }
      let response := Message.requestVoteResponse ⟨ps.consensus.currentTerm, true⟩
      let granted := { ps.consensus with votesGranted := insert v ps.consensus.votesGranted }
      have ledgerV : ledgerView vs = ledgerView updatedV := rfl
      have boundV : updatedV.consensus.currentTerm ≤
          max vs.consensus.currentTerm ps.consensus.currentTerm := Nat.le_max_right ..
      have grant := grant_vote (txs := state.rolloutTxs) (self := v) (candidate := p)
        (request := makeRequestVoteRequest ps.consensus) runningV termV freshV
      obtain ⟨output, count⟩ :=
        accept_vote (txs := state.rolloutTxs) (self := p) running role
          (signed_peer_eligible member) notRetired noSignature
      have notP := (CCF.Finset.mem_erase.mp member).1
      by_cases enough : hasQuorum granted.signedActiveConfigurations granted.votesGranted
      · rw [ite_eq_left_iff.mpr (fun bad => absurd enough bad)] at count
        obtain ⟨next, run, nextP, nextV, others, _, _⟩ :=
          deliver_exchange (config := config) notP.symm found foundV queued grant count
        exact ⟨_, next, granted.votesGranted, run, nextP,
          exchange_frame foundV nextV others ledgerV boundV (.inr rfl)⟩
      · rw [ite_eq_right_iff.mpr (fun q => absurd q enough)] at count
        obtain ⟨middle, run, midP, midV, others, keep, _⟩ :=
          deliver_exchange (config := config) notP.symm found foundV queued grant count
        have firstFrame := exchange_frame foundV midV others ledgerV boundV (.inr rfl)
        let ms : NodeState := { ps with consensus := granted }
        have readyRest : ∀ n ∈ rest,
            n ∈ ms.consensus.signedActiveMembers.erase p
            ∧ packet p n (.requestVoteRequest (makeRequestVoteRequest ms.consensus))
                ∈ middle.consensusNetwork
            ∧ ∃ ns, nodeState middle n = some ns ∧ ns.lifecycle = .running
                ∧ ns.consensus.currentTerm < ms.consensus.currentTerm
                ∧ voteLogUpToDate ns.consensus (makeRequestVoteRequest ms.consensus) := by
          intro n inRest
          obtain ⟨signed, inQueue, ns, nsFound, nsRunning, nsTerm, nsFresh⟩ :=
            ready n (List.mem_cons_of_mem _ inRest)
          have neV : n ≠ v := fun eq => separate (eq ▸ inRest)
          have neP := (CCF.Finset.mem_erase.mp signed).1
          obtain ⟨keepReq, keepResp⟩ :=
            keep_request (req := .requestVoteRequest (makeRequestVoteRequest ps.consensus))
              (resp := response) neP neV
          exact ⟨signed, keep _ inQueue keepReq keepResp, ns,
            (others n neP neV).trans nsFound, nsRunning, nsTerm, nsFresh⟩
        obtain ⟨actions, next, votes, tail, afterP, tailFrame⟩ :=
          ih midP running role notRetired enough eventually noSignature restDistinct readyRest
        exact ⟨_, next, votes, Consensus.Proofs.Liveness.Run.trans run tail, afterP,
          firstFrame.trans tailFrame⟩

private theorem all_votes {voters : CCF.Finset NodeID} {p : NodeID}
    : voters ⊆ (voters.erase p).sort.foldl (fun votes v => insert v votes) {p} := by
  have foldMem (xs : List NodeID) (acc : CCF.Finset NodeID) (n : NodeID) :
      n ∈ xs ∨ n ∈ acc → n ∈ xs.foldl (fun votes v => insert v votes) acc := by
    induction xs generalizing acc with
    | nil => simp
    | cons h t ih =>
        simp only [List.foldl_cons, List.mem_cons]
        intro member
        apply ih
        rcases member with (rfl | tail) | old
        · exact Or.inr (CCF.Finset.mem_insert.mpr (.inl rfl))
        · exact Or.inl tail
        · exact Or.inr (CCF.Finset.mem_insert.mpr (.inr old))
  intro n member
  apply foldMem
  by_cases same : n = p
  · exact .inr (CCF.Finset.mem_singleton.mpr same)
  · exact .inl (CCF.Finset.mem_sort.mpr (CCF.Finset.mem_erase.mpr ⟨same, member⟩))

private theorem voterView {p n : NodeID} {term : Nat} {before after : State}
    (frame : VoterFrame p term before after) (distinct : n ≠ p) {bs : NodeState}
    (found : nodeState before n = some bs)
    : ∃ as,
        nodeState after n = some as
        ∧ ledgerView as = ledgerView bs
        ∧ as.consensus.currentTerm ≤ max bs.consensus.currentTerm term := by
  obtain ⟨ledger, bound⟩ := frame n distinct
  cases a : nodeState after n with
  | none => simp [found, a] at ledger
  | some as =>
      refine ⟨as, rfl, ?_, (bound bs as found a).1⟩
      simpa only [found, a, Option.map_some, Option.some.injEq] using ledger.symm

private theorem elect_round {config : Config} {state : State} {p : NodeID}
    {ps : NodeState} {voters : CCF.Finset NodeID}
    (reach : (transitionSystem config).Reachable state)
    (found : nodeState state p = some ps) (running : ps.lifecycle = .running)
    (can : canStartElection ps.consensus p)
    (notSolo : ¬hasQuorum ps.consensus.signedActiveConfigurations {p})
    (quorum : hasQuorum ps.consensus.signedActiveConfigurations voters)
    (ready
      : ∀ v ∈ voters.erase p,
          v ∈ ps.consensus.signedActiveMembers.erase p
          ∧ ∃ vs,
              nodeState state v = some vs
              ∧ vs.lifecycle = .running
              ∧ vs.consensus.currentTerm ≤ ps.consensus.currentTerm
              ∧ voteLogUpToDate vs.consensus (makeRequestVoteRequest ps.consensus))
    : ∃ actions next votes,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ nodeState next p
          = some
              {
                ps with
                  consensus :=
                    primaryState { candidate p ps.consensus with votesGranted := votes }
              }
        ∧ VoterFrame p (ps.consensus.currentTerm + 1) state next := by
  let pre := preCandidate p ps.consensus
  let req := Message.requestPreVoteRequest (makeRequestVoteRequest pre)
  let first := state.applyNodeStep p { ps with consensus := pre }
    { outgoing := broadcast p pre req }
  have started : step state (.consensus (.local p (.timeout .election))) = some first :=
    begin_preVote_step found running can notSolo
  have firstP := nodeState_applyNodeStep_eq
    (after := { ps with consensus := pre }) (effects := { outgoing := broadcast p pre req }) found
  have preReady : ∀ v ∈ (voters.erase p).sort,
      v ∈ pre.signedActiveMembers.erase p
      ∧ packet p v req ∈ first.consensusNetwork
      ∧ ∃ vs, nodeState first v = some vs ∧ vs.lifecycle = .running
          ∧ vs.consensus.currentTerm ≤ pre.currentTerm
          ∧ voteLogUpToDate vs.consensus (makeRequestVoteRequest pre) := by
    intro v member
    obtain ⟨signed, vs, vsFound, vsRunning, vsTerm, vsFresh⟩ :=
      ready v (CCF.Finset.mem_sort.mp member)
    have ne := (CCF.Finset.mem_erase.mp signed).1
    exact ⟨signed, List.mem_append_right _ (List.mem_map.mpr
      ⟨v, CCF.Finset.mem_sort.mpr signed, rfl⟩), vs,
      (nodeState_applyNodeStep_ne ne).trans vsFound, vsRunning, vsTerm, vsFresh⟩
  have distinct := CCF.Finset.nodup_of_sorted (voters.erase p).sorted
  have enough := Consensus.Proofs.Liveness.hasQuorum_mono (all_votes (p := p)) quorum
  obtain ⟨preActions, middle, preRun, midP, frame, outgoing⟩ :=
    run_preVotes (config := config) firstP running rfl notSolo notSolo enough distinct preReady
  let cs := candidate p ps.consensus
  have realReady : ∀ v ∈ (voters.erase p).sort,
      v ∈ cs.signedActiveMembers.erase p
      ∧ packet p v (.requestVoteRequest (makeRequestVoteRequest cs))
          ∈ middle.consensusNetwork
      ∧ ∃ vs, nodeState middle v = some vs ∧ vs.lifecycle = .running
          ∧ vs.consensus.currentTerm < cs.currentTerm
          ∧ voteLogUpToDate vs.consensus (makeRequestVoteRequest cs) := by
    intro v member
    obtain ⟨signed, vs, vsFound, vsRunning, vsTerm, vsFresh⟩ :=
      ready v (CCF.Finset.mem_sort.mp member)
    have ne := (CCF.Finset.mem_erase.mp signed).1
    have beforeV : nodeState first v = some vs :=
      (nodeState_applyNodeStep_ne ne).trans vsFound
    obtain ⟨as, asFound, ledgers, bound⟩ := voterView frame ne beforeV
    change as.consensus.currentTerm ≤ max vs.consensus.currentTerm ps.consensus.currentTerm at bound
    have term : as.consensus.currentTerm < cs.currentTerm := by
      change as.consensus.currentTerm < ps.consensus.currentTerm + 1
      omega
    have lifecycle := congrArg Prod.fst ledgers
    have log : as.consensus.log = vs.consensus.log := congrArg (fun x => x.2.1) ledgers
    exact ⟨signed, outgoing _ (List.mem_map.mpr
      ⟨v, CCF.Finset.mem_sort.mpr signed, rfl⟩), as, asFound, lifecycle.trans vsRunning, term,
      by rwa [show voteLogUpToDate as.consensus (makeRequestVoteRequest cs)
        ↔ voteLogUpToDate vs.consensus (makeRequestVoteRequest ps.consensus) from by
          simp only [voteLogUpToDate, log]; rfl]⟩
  have terms := Consensus.Proofs.Liveness.terms_lt_succ_of_reachable
    (projected_reachable reach) (List.mem_map.mpr ⟨(p, ps), nodeState_member found, rfl⟩)
  have noSignature : ∀ i, cs.commitIndex < i → i ≤ (primaryState cs).log.length
      → isSignatureAt (primaryState cs).log i = true
      → termAt (primaryState cs).log i ≠ cs.currentTerm := by
    apply Consensus.Proofs.Liveness.no_term_sig_of_gt_all (state := primaryState cs)
    intro e mem
    apply terms e
    unfold primaryState at mem
    split at mem
    · exact List.mem_of_mem_take mem
    · exact mem
  obtain ⟨voteActions, next, votes, voteRun, nextP, voteFrame⟩ :=
    run_votes (config := config) midP running rfl can.2.2 notSolo enough noSignature
      distinct realReady
  refine ⟨
    _,
    next,
    votes,
    .cons (action := Action.consensus (.local p (.timeout .election)))
      started (Consensus.Proofs.Liveness.Run.trans preRun voteRun),
    nextP,
    ?_
  ⟩
  have initialFrame : VoterFrame p (ps.consensus.currentTerm + 1) state first := by
    intro v ne
    rw [nodeState_applyNodeStep_ne ne]
    refine ⟨rfl, fun bs as b a => ?_⟩
    cases Option.some.inj (b.symm.trans a)
    exact ⟨Nat.le_max_left .., .inl rfl⟩
  apply initialFrame.trans
  apply VoterFrame.trans (middle := middle) ?_ voteFrame
  intro v ne
  obtain ⟨same, bound⟩ := frame v ne
  exact ⟨
    same,
    fun bs as b a => by
      have h
          : as.consensus.currentTerm
            ≤ max bs.consensus.currentTerm ps.consensus.currentTerm :=
        (bound bs as b a).1
      refine ⟨?_, (bound bs as b a).2⟩
      change as.consensus.currentTerm ≤ max bs.consensus.currentTerm (ps.consensus.currentTerm + 1)
      omega
  ⟩

private theorem elect_solo {config : Config} {state : State} {p : NodeID} {ps : NodeState}
    (reach : (transitionSystem config).Reachable state)
    (found : nodeState state p = some ps) (running : ps.lifecycle = .running)
    (can : canStartElection ps.consensus p)
    (quorum : hasQuorum ps.consensus.signedActiveConfigurations {p})
    : ∃ actions next,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ nodeState next p
          = some { ps with consensus := primaryState (candidate p ps.consensus) }
        ∧ VoterFrame p (ps.consensus.currentTerm + 1) state next := by
  let pre := preCandidate p ps.consensus
  let cs := candidate p ps.consensus
  let new := primaryState cs
  have terms := Consensus.Proofs.Liveness.terms_lt_succ_of_reachable
    (projected_reachable reach) (List.mem_map.mpr ⟨(p, ps), nodeState_member found, rfl⟩)
  have noSig : ∀ i, new.commitIndex < i → i ≤ new.log.length → isSignatureAt new.log i = true
      → termAt new.log i ≠ new.currentTerm := by
    apply Consensus.Proofs.Liveness.no_term_sig_of_gt_all (state := new)
    intro e mem
    apply terms e
    change e ∈ (primaryState cs).log at mem
    unfold primaryState at mem
    split at mem
    · exact List.mem_of_mem_take mem
    · exact mem
  obtain ⟨outs, promoted⟩ :=
    Consensus.Proofs.Liveness.becomePrimary_run_of_no_term_sig (self := p) noSig {}
  let msg := Message.requestVoteRequest (makeRequestVoteRequest cs)
  let output := outs ++ broadcast p cs msg
  have ran : (Consensus.Model.Node.act (Capabilities.record p) p ps.consensus
      (.timeout .election)).run {} = some (new, { outgoing := output }) := by
    unfold Consensus.Model.Node.act startElection becomePreVoteCandidate guard
    rw [ite_eq_left_iff.mpr (fun bad => absurd can bad)]
    simp only [pure_bind]
    have preQuorum : hasQuorum pre.signedActiveConfigurations pre.preVotesGranted := quorum
    change (if hasQuorum pre.signedActiveConfigurations pre.preVotesGranted then _ else _
      : NodeEffect ConsensusNode).run {} = _
    rw [ite_eq_left_iff.mpr (fun bad => absurd preQuorum bad)]
    unfold becomeCandidate electIfQuorum
    dsimp only
    have elected : cs.role = .candidate ∧ hasQuorum cs.signedActiveConfigurations cs.votesGranted
        ∧ ¬cs.isRetiredCommitted p := ⟨rfl, quorum, can.2.2⟩
    change (Bind.bind (if cs.role = .candidate ∧
      hasQuorum cs.signedActiveConfigurations cs.votesGranted ∧ ¬cs.isRetiredCommitted p then
        becomePrimary (Capabilities.record p) p cs else pure cs)
      (fun elected => do
        broadcastToOthers (Capabilities.record p) p cs msg
        pure elected) : NodeEffect ConsensusNode).run {} = _
    rw [ite_eq_left_iff.mpr (fun bad => absurd elected bad)]
    have sent := Consensus.Proofs.Liveness.broadcastToOthers_run p cs msg { outgoing := outs }
    simp only [bind, StateT.bind, StateT.run, pure, StateT.pure] at promoted sent ⊢
    simp only [List.nil_append] at promoted
    have first : (becomePrimary (Capabilities.record p) p cs) {} =
        some (new, { outgoing := outs }) := promoted
    change Option.bind ((becomePrimary (Capabilities.record p) p cs) {}) _ = _
    rw [first]
    exact congrArg (fun o => Option.bind o fun x => some (new, x.2)) sent
  have localRan := consensus_result (txs := state.rolloutTxs) (self := p)
    (event := .internal (.timeout .election)) running rfl ran
  let next := state.applyNodeStep p { ps with consensus := new } { outgoing := output }
  have stepped : step state (.consensus (.local p (.timeout .election))) = some next :=
    stepNode_enabled (input := .consensus (.internal (.timeout .election))) found localRan
  refine ⟨_, next, .cons (action := Action.consensus (.local p (.timeout .election)))
    stepped (.nil _), nodeState_applyNodeStep_eq found, ?_⟩
  intro v ne
  have eq : nodeState next v = nodeState state v := nodeState_applyNodeStep_ne ne
  rw [eq]
  refine ⟨rfl, fun bs as b a => ?_⟩
  cases Option.some.inj (b.symm.trans a)
  exact ⟨Nat.le_max_left .., .inl rfl⟩

private theorem raise_term {config : Config} {state : State} {p : NodeID} {ps : NodeState}
    {target : Nat} {voters : CCF.Finset NodeID}
    (found : nodeState state p = some ps) (running : ps.lifecycle = .running)
    (can : canStartElection ps.consensus p)
    (notSolo : ¬hasQuorum ps.consensus.signedActiveConfigurations {p})
    (peers
      : ∀ v ∈ voters.erase p,
          v ∈ ps.consensus.signedActiveMembers.erase p
          ∧ ∃ vs,
              nodeState state v = some vs
              ∧ vs.lifecycle = .running
              ∧ vs.consensus.currentTerm ≤ target)
    : ∃ actions next ns,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ nodeState next p = some ns
        ∧ ledgerView ns = ledgerView ps
        ∧ ps.consensus.currentTerm ≤ ns.consensus.currentTerm
        ∧ canStartElection ns.consensus p
        ∧ (∀ n, n ≠ p → nodeState next n = nodeState state n)
        ∧ ∀ v ∈ voters.erase p,
            ∀ vs,
              nodeState next v = some vs
              → vs.consensus.currentTerm ≤ ns.consensus.currentTerm := by
  by_cases ready : ∀ v ∈ voters.erase p, ∀ vs, nodeState state v = some vs →
      vs.consensus.currentTerm ≤ ps.consensus.currentTerm
  · exact ⟨[], state, ps, .nil _, found, rfl, Nat.le_refl _, can, fun _ _ => rfl, ready⟩
  have higherV : ∃ v ∈ voters.erase p, ∃ vs, nodeState state v = some vs
      ∧ ps.consensus.currentTerm < vs.consensus.currentTerm := by
    classical
    simp only [Classical.not_forall, Nat.not_le] at ready
    obtain ⟨v, member, vs, foundV, higher⟩ := ready
    exact ⟨v, member, vs, foundV, higher⟩
  obtain ⟨v, member, vs, foundV, higher⟩ := higherV
  obtain ⟨signed, vs', foundV', runningV, bound⟩ := peers v member
  cases Option.some.inj (foundV'.symm.trans foundV)
  obtain ⟨actions, middle, bump, foundP, other⟩ :=
    campaign_term_bump (config := config) found foundV running runningV can notSolo signed higher
  let ns := { ps with consensus := becomeAwareOfNewTerm ps.consensus vs.consensus.currentTerm }
  have readyNext : ∀ v ∈ voters.erase p, v ∈ ns.consensus.signedActiveMembers.erase p
      ∧ ∃ vs, nodeState middle v = some vs ∧ vs.lifecycle = .running
          ∧ vs.consensus.currentTerm ≤ target := by
    intro v member
    obtain ⟨signed, vs, foundV, runningV, bound⟩ := peers v member
    have distinct := (CCF.Finset.mem_erase.mp signed).1
    exact ⟨signed, vs, (other v distinct).trans foundV, runningV, bound⟩
  have can' : canStartElection ns.consensus p := ⟨.inl rfl, can.2⟩
  obtain ⟨tail, next, ps', ran, lookup, ledger, monotone, canFinal, same, final⟩ :=
    raise_term (target := target) (voters := voters) foundP running can' notSolo readyNext
  exact ⟨_, next, ps', Consensus.Proofs.Liveness.Run.trans bump ran, lookup, ledger,
    Nat.le_trans (Nat.le_of_lt higher) monotone,
    canFinal, fun n ne => (same n ne).trans (other n ne), final⟩
termination_by target - ps.consensus.currentTerm
decreasing_by simp only [becomeAwareOfNewTerm]; omega

private def MembershipView (ns : NodeState) (n : NodeID) : Prop :=
  ns.lifecycle = .running
  ∧ (n ∈ ns.consensus.signedActiveMembers ∨ n ∈ ns.consensus.retirementCompletedNodes)
  ∧ ¬ns.consensus.isRetiredCommitted n

private theorem live_iff_view {state : State} {n : NodeID}
    : Live state n ↔ ∃ ns, nodeState state n = some ns ∧ MembershipView ns n :=
  Iff.rfl

private theorem view_congr {a b : NodeState} (eq : ledgerView a = ledgerView b)
    (n : NodeID)
    : a.consensus.activeConfigurations = b.consensus.activeConfigurations
      ∧ (MembershipView a n ↔ MembershipView b n) := by
  have lifecycle : a.lifecycle = b.lifecycle := congrArg Prod.fst eq
  have log : a.consensus.log = b.consensus.log := congrArg (fun x => x.2.1) eq
  have commit : a.consensus.commitIndex = b.consensus.commitIndex :=
    congrArg (fun x => x.2.2.1) eq
  have retire : a.consensus.retiredCommittedIndex = b.consensus.retiredCommittedIndex :=
    congrArg (fun x => x.2.2.2) eq
  simp only [MembershipView, Consensus.Model.Node.NodeState.activeConfigurations,
    Consensus.Model.Node.NodeState.signedActiveMembers,
    Consensus.Model.Node.NodeState.signedActiveConfigurations,
    Consensus.Model.Node.NodeState.retirementCompletedNodes,
    Consensus.Model.Node.NodeState.committedLog, Consensus.Model.Node.NodeState.retirement,
    Consensus.Model.Node.NodeState.isRetiredCommitted,
    lifecycle, log, commit, retire, and_self]

private theorem found_of_member {config : Config} {state : State} {n : NodeID}
    {ns : NodeState} (reach : (transitionSystem config).Reachable state)
    (member : (n, ns) ∈ state.nodes)
    : nodeState state n = some ns := by
  have generic (xs : List (NodeID × NodeState)) (unique : (xs.map Prod.fst).Nodup)
      (member : (n, ns) ∈ xs) : xs.find? (fun e => e.1 == n) = some (n, ns) := by
    induction xs with
    | nil => simp at member
    | cons hd tl ih =>
        simp only [List.map_cons, List.nodup_cons] at unique
        obtain ⟨unused, distinct⟩ := unique
        rcases List.mem_cons.mp member with same | tail
        · simp [← same]
        · have ne : hd.1 ≠ n := fun same =>
            unused (same ▸ (List.mem_map.mpr ⟨(n, ns), tail, rfl⟩ : n ∈ tl.map Prod.fst))
          simp [ne, ih distinct tail]
  simp only [nodeState, generic _ (reachable_nodes_keys reach).2 member, Option.map_some]

private theorem campaign_preserves {config : Config} {state final : State} {p : NodeID}
    {old base : NodeState} {term : Nat}
    (reach : (transitionSystem config).Reachable state)
    (reachFinal : (transitionSystem config).Reachable final)
    (found : nodeState state p = some old) (oldLive : MembershipView old p)
    (baseSame : ledgerView base = ledgerView old)
    (primaryFound
      : nodeState final p = some { base with consensus := primaryState base.consensus })
    (others : VoterFrame p term state final)
    (quorum : QuorumLive state)
    : QuorumLive final
      ∧ Live final p
      ∧ ∀ v vs,
          Live final v
          → nodeState final v = some vs
          → (∃ earlier,
              nodeState state v = some earlier
              ∧ Live state v
              ∧ (v ≠ p → earlier.consensus.log = vs.consensus.log)) := by
  let new := { base with consensus := primaryState base.consensus }
  have csLog : base.consensus.log = old.consensus.log := congrArg (fun x => x.2.1) baseSame
  have csCommit : base.consensus.commitIndex = old.consensus.commitIndex :=
    congrArg (fun x => x.2.2.1) baseSame
  have csRetire : base.consensus.retiredCommittedIndex = old.consensus.retiredCommittedIndex :=
    congrArg (fun x => x.2.2.2) baseSame
  have frontier : Consensus.Proofs.Direct.CommitFrontier base.consensus := by
    have original := commit_frontier reach found
    simpa [Consensus.Proofs.Direct.CommitFrontier, csLog, csCommit] using original
  have preserve := Consensus.Proofs.Liveness.primaryState_preserves_signedActive frontier
  have ret := Consensus.Proofs.Liveness.primaryState_retComp frontier
  have projected : (p, old.consensus) ∈ state.toConsensusState.nodes :=
    List.mem_map.mpr ⟨(p, old), nodeState_member found, rfl⟩
  have notRetired := Consensus.Proofs.Liveness.retiredCommittedIndex_none_of_not_retired
    (projected_reachable reach) projected oldLive.2.2
  have baseLive := (view_congr baseSame p).2.mpr oldLive
  have newLive : MembershipView new p := by
    refine ⟨baseLive.1, ?_, ?_⟩
    · change p ∈ (primaryState base.consensus).signedActiveMembers ∨
        p ∈ (primaryState base.consensus).retirementCompletedNodes
      rw [preserve.2.1, ret]
      exact baseLive.2.1
    · exact Consensus.Proofs.Liveness.primaryState_not_retired_of_none
        (csRetire.trans notRetired)
  have liveFinal : Live final p := ⟨new, primaryFound, newLive⟩
  have backwards : ∀ v vs, Live final v → nodeState final v = some vs →
      ∃ earlier, nodeState state v = some earlier ∧ Live state v
        ∧ (v ≠ p → earlier.consensus.log = vs.consensus.log) := by
    intro v vs live look
    by_cases same : v = p
    · subst v
      exact ⟨old, found, ⟨old, found, oldLive⟩, fun h => (h rfl).elim⟩
    · have frame := (others v same).1
      rw [look] at frame
      obtain ⟨earlier, earlierFound, ledgers⟩ := Option.map_eq_some_iff.mp frame
      obtain ⟨now, nowFound, nowLive⟩ := live_iff_view.mp live
      have nowEq : now = vs := Option.some.inj (nowFound.symm.trans look)
      subst now
      exact ⟨earlier, earlierFound, ⟨earlier, earlierFound, (view_congr ledgers v).2.mpr nowLive⟩,
        fun _ => congrArg (fun x => x.2.1) ledgers⟩
  have forward : ∀ v, Live state v → Live final v := by
    intro v live
    by_cases same : v = p
    · subst v; exact liveFinal
    · obtain ⟨earlier, look, earlierLive⟩ := live_iff_view.mp live
      obtain ⟨now, nowFound, ledger, _⟩ := voterView others same look
      exact ⟨now, nowFound, (view_congr ledger v).2.mpr earlierLive⟩
  have activeSubset : ∀ c ∈ new.consensus.activeConfigurations,
      c ∈ old.consensus.activeConfigurations := by
    have activeEq : base.consensus.activeConfigurations = old.consensus.activeConfigurations :=
      (view_congr baseSame p).1
    rw [← activeEq]
    intro c member
    change c ∈ (primaryState base.consensus).activeConfigurations at member
    unfold primaryState at member
    split at member
    · have bound : base.consensus.commitIndex ≤ lastCommittableIndex base.consensus :=
        Nat.le_max_left ..
      have h := Consensus.Proofs.Liveness.activeConfigurations_filter_eq_take
        base.consensus.log bound
      change c ∈ activeConfigurations (base.consensus.log.take
        (lastCommittableIndex base.consensus)) base.consensus.commitIndex at member
      rw [← h] at member
      exact (List.mem_filter.mp member).1
    · exact member
  classical
  refine ⟨⟨⟨p, liveFinal⟩, ?_⟩, liveFinal, backwards⟩
  intro v ns member c cMem
  have lookup := found_of_member reachFinal member
  have oldCfg : ∃ bs, (v, bs) ∈ state.nodes ∧ c ∈ bs.consensus.activeConfigurations := by
    by_cases same : v = p
    · subst v
      have eq : ns = new := Option.some.inj (lookup.symm.trans primaryFound)
      exact ⟨old, nodeState_member found, activeSubset c (eq ▸ cMem)⟩
    · have frame := (others v same).1
      rw [lookup] at frame
      obtain ⟨bs, look, ledger⟩ := Option.map_eq_some_iff.mp frame
      exact ⟨bs, nodeState_member look, (view_congr ledger v).1.symm ▸ cMem⟩
  obtain ⟨bs, earlier, cEarlier⟩ := oldCfg
  have majority := quorum.2 v bs earlier c cEarlier
  have subset : c.nodes.filter (Live state) ⊆ c.nodes.filter (Live final) := by
    intro n old
    obtain ⟨inCfg, live⟩ := CCF.Finset.mem_filter.mp old
    exact CCF.Finset.mem_filter.mpr ⟨inCfg, forward n live⟩
  have card := CCF.Finset.card_le_card subset
  change c.nodes.card < 2 * (c.nodes.filter (Live final)).card
  exact Nat.lt_of_lt_of_le majority (Nat.mul_le_mul_left 2 card)

private theorem vote_fresh_congr {a b : ConsensusNode}
    (log : a.log = b.log) (commit : a.commitIndex = b.commitIndex) (voter : ConsensusNode)
    : voteLogUpToDate voter (makeRequestVoteRequest a)
      ↔ voteLogUpToDate voter (makeRequestVoteRequest b) := by
  simp only [voteLogUpToDate, makeRequestVoteRequest, lastCommittableIndex, lastCommittableTerm,
    log, commit]

open Classical in
/-- Elect a selected live candidate using a quorum of live voters. Freshness
outside the requested scope (which includes the selected voters) is not required. -/
private theorem elect_with_frame {config : Config} {state : State}
    {p : NodeID} {ps : NodeState}
    (reach : (transitionSystem config).Reachable state) (quorum : QuorumLive state)
    (found : nodeState state p = some ps) (live : Live state p)
    {voters : CCF.Finset NodeID} {scope : NodeID → Prop}
    (voterQuorum : hasQuorum ps.consensus.signedActiveConfigurations voters)
    (eligible
      : ∀ v ∈ voters, v ∈ ps.consensus.signedActiveMembers ∧ Live state v ∧ scope v)
    (fresh
      : ∀ v vs,
          scope v
          → Live state v
          → nodeState state v = some vs
          → voteLogUpToDate vs.consensus (makeRequestVoteRequest ps.consensus))
    : ∃ actions final fs,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some fs
        ∧ fs.consensus.role = .primary
        ∧ fs.consensus.commitIndex = ps.consensus.commitIndex
        ∧ Live final p
        ∧ QuorumLive final
        ∧ (ps.consensus.role ≠ .primary
            → ps.consensus.currentTerm < fs.consensus.currentTerm
              ∧ fs.consensus.log <+: ps.consensus.log
              ∧ (∀ q,
                  fs.consensus.sentIndex q = fs.consensus.log.length
                  ∧ fs.consensus.matchIndex q = 0)
              ∧ VoterFrame p fs.consensus.currentTerm state final)
        ∧ ∀ v vs,
            scope v
            → Live final v
            → nodeState final v = some vs
            → voteLogUpToDate vs.consensus (makeRequestVoteRequest fs.consensus) := by
  have mem : MembershipView ps p := by
    obtain ⟨ns, lookup, mem⟩ := live_iff_view.mp live
    cases Option.some.inj (lookup.symm.trans found)
    exact mem
  have can := live_can_campaign reach found live
  rcases can with already | can
  · exact ⟨[], state, ps, .nil _, found, already, rfl, live, quorum,
      fun ne => (ne already).elim, fresh⟩
  have finish (final : State) (actions : List Action) (base : NodeState)
      (growth : ps.consensus.currentTerm < base.consensus.currentTerm)
      (run : CCF.Execution.Run (transitionSystem config) state actions final)
      (same : ledgerView base = ledgerView ps)
      (foundFinal : nodeState final p =
        some { base with consensus := primaryState base.consensus })
      (other : VoterFrame p base.consensus.currentTerm state final) : ∃ actions final fs,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some fs ∧ fs.consensus.role = .primary
        ∧ fs.consensus.commitIndex = ps.consensus.commitIndex
        ∧ Live final p ∧ QuorumLive final
        ∧ (ps.consensus.role ≠ .primary →
            ps.consensus.currentTerm < fs.consensus.currentTerm ∧
            fs.consensus.log <+: ps.consensus.log ∧
            (∀ q, fs.consensus.sentIndex q = fs.consensus.log.length ∧
              fs.consensus.matchIndex q = 0) ∧
            VoterFrame p fs.consensus.currentTerm state final)
        ∧ ∀ v vs, scope v → Live final v → nodeState final v = some vs →
            voteLogUpToDate vs.consensus (makeRequestVoteRequest fs.consensus) := by
    have reachFinal := Consensus.Proofs.Liveness.Run.reachable reach run
    obtain ⟨quorumFinal, pLive, backwards⟩ :=
      campaign_preserves reach reachFinal found mem same foundFinal other quorum
    refine ⟨actions, final, _, run, foundFinal, rfl, congrArg (fun x => x.2.2.1) same,
      pLive, quorumFinal, fun _ => ⟨growth, ?_, fun _ => ⟨rfl, rfl⟩, other⟩, ?_⟩
    · have log : base.consensus.log = ps.consensus.log := congrArg (fun x => x.2.1) same
      change (primaryState base.consensus).log <+: ps.consensus.log
      rw [← log]
      unfold primaryState
      split
      · exact List.take_prefix ..
      · exact List.prefix_refl _
    intro v vs inScope vLive vFound
    by_cases self : v = p
    · subst v
      cases Option.some.inj (vFound.symm.trans foundFinal)
      have h := commit_le_signature (commit_frontier reachFinal foundFinal)
      exact .inr ⟨by simp [makeRequestVoteRequest, lastCommittableTerm,
          lastCommittableIndex, maxCommittableTerm, Nat.max_eq_right h],
        Nat.le_max_right ..⟩
    · obtain ⟨earlier, look, live, log⟩ := backwards v vs vLive vFound
      have baseLog : base.consensus.log = ps.consensus.log := congrArg (fun x => x.2.1) same
      have ci : base.consensus.commitIndex = ps.consensus.commitIndex :=
        congrArg (fun x => x.2.2.1) same
      have frontier : Consensus.Proofs.Direct.CommitFrontier base.consensus := by
        simpa [Consensus.Proofs.Direct.CommitFrontier, baseLog, ci]
          using commit_frontier reach found
      have fields := Consensus.Proofs.Liveness.primaryState_makeRV_eq frontier
      have up :=
        (vote_fresh_congr baseLog ci earlier.consensus).mpr (fresh v earlier inScope live look)
      simpa only [voteLogUpToDate, fields.1, fields.2, ← log self] using up
  by_cases solo : hasQuorum ps.consensus.signedActiveConfigurations {p}
  · obtain ⟨actions, final, run, endP, others⟩ := elect_solo reach found mem.1 can solo
    exact finish final actions { ps with consensus := candidate p ps.consensus }
      (Nat.lt_succ_self _) run rfl endP others
  · let target := state.nodes.foldl (fun t entry => max t entry.2.consensus.currentTerm) 0
    have bound (ls : List (NodeID × NodeState)) (term : Nat) (v : NodeID) (vs : NodeState)
        (member : (v, vs) ∈ ls) :
        vs.consensus.currentTerm ≤ ls.foldl (fun t e => max t e.2.consensus.currentTerm) term := by
      have acc (xs : List (NodeID × NodeState)) (term : Nat) :
          term ≤ xs.foldl (fun t e => max t e.2.consensus.currentTerm) term := by
        induction xs generalizing term with
        | nil => exact Nat.le_refl _
        | cons a xs ih => exact Nat.le_trans (Nat.le_max_left ..) (ih _)
      induction ls generalizing term with
      | nil => simp at member
      | cons hd tl ih =>
          rcases List.mem_cons.mp member with rfl | tail
          · exact Nat.le_trans (Nat.le_max_right ..) (acc tl _)
          · exact ih _ tail
    have peers : ∀ v ∈ voters.erase p, v ∈ ps.consensus.signedActiveMembers.erase p
        ∧ ∃ vs, nodeState state v = some vs ∧ vs.lifecycle = .running
          ∧ vs.consensus.currentTerm ≤ target := by
      intro v member
      obtain ⟨ne, voter⟩ := CCF.Finset.mem_erase.mp member
      obtain ⟨signed, memberLive, _⟩ := eligible v voter
      obtain ⟨vs, lookup, running, _⟩ := memberLive
      exact ⟨CCF.Finset.mem_erase.mpr ⟨ne, signed⟩, vs, lookup, running,
        bound _ _ _ _ (nodeState_member lookup)⟩
    obtain ⟨bumpActions, mid, ms, bumpRun, midP, same, growth, midCan, unchanged, current⟩ :=
      raise_term (config := config) (voters := voters) found mem.1 can solo peers
    have log : ms.consensus.log = ps.consensus.log := congrArg (fun x => x.2.1) same
    have commit : ms.consensus.commitIndex = ps.consensus.commitIndex :=
      congrArg (fun x => x.2.2.1) same
    have signedCfg : ms.consensus.signedActiveConfigurations =
        ps.consensus.signedActiveConfigurations := by
      simp only [Consensus.Model.Node.NodeState.signedActiveConfigurations,
        Consensus.Model.Node.NodeState.activeConfigurations, log, commit]
    have midQuorum : hasQuorum ms.consensus.signedActiveConfigurations voters :=
      signedCfg.symm ▸ voterQuorum
    have midSolo : ¬hasQuorum ms.consensus.signedActiveConfigurations {p} :=
      signedCfg.symm ▸ solo
    have ready : ∀ v ∈ voters.erase p, v ∈ ms.consensus.signedActiveMembers.erase p
        ∧ ∃ vs, nodeState mid v = some vs ∧ vs.lifecycle = .running
          ∧ vs.consensus.currentTerm ≤ ms.consensus.currentTerm
          ∧ voteLogUpToDate vs.consensus (makeRequestVoteRequest ms.consensus) := by
      intro v member
      obtain ⟨ne, voter⟩ := CCF.Finset.mem_erase.mp member
      obtain ⟨signed, memberLive, inScope⟩ := eligible v voter
      have alive := memberLive
      obtain ⟨vs, lookup, running, _⟩ := memberLive
      have midV := (unchanged v ne).trans lookup
      have signed' : v ∈ ms.consensus.signedActiveMembers := by
        simpa only [Consensus.Model.Node.NodeState.signedActiveMembers, signedCfg]
          using signed
      exact ⟨CCF.Finset.mem_erase.mpr ⟨ne, signed'⟩, vs, midV, running,
        current v member vs midV, (vote_fresh_congr log commit vs.consensus).mpr
          (fresh v vs inScope alive lookup)⟩
    have msRunning : ms.lifecycle = .running := (congrArg Prod.fst same).trans mem.1
    obtain ⟨actions, final, votes, run, finalP, others⟩ :=
      elect_round (Consensus.Proofs.Liveness.Run.reachable reach bumpRun)
        midP msRunning midCan midSolo midQuorum ready
    have initial : VoterFrame p (ms.consensus.currentTerm + 1) state mid := by
      intro v ne
      rw [unchanged v ne]
      refine ⟨rfl, fun bs as b a => ?_⟩
      cases Option.some.inj (b.symm.trans a)
      exact ⟨Nat.le_max_left .., .inl rfl⟩
    exact finish final _
      { ms with consensus := { candidate p ms.consensus with votesGranted := votes } }
      (Nat.lt_succ_of_le growth) (Consensus.Proofs.Liveness.Run.trans bumpRun run) same
      finalP (initial.trans others)

open Classical in
/-- Elect a selected live candidate using only the specified voting quorum. -/
theorem elect_live_primary_with_voters {config : Config} {state : State}
    {p : NodeID} {ps : NodeState}
    (reach : (transitionSystem config).Reachable state) (quorum : QuorumLive state)
    (found : nodeState state p = some ps) (live : Live state p)
    {voters : CCF.Finset NodeID} {scope : NodeID → Prop}
    (voterQuorum : hasQuorum ps.consensus.signedActiveConfigurations voters)
    (eligible
      : ∀ v ∈ voters, v ∈ ps.consensus.signedActiveMembers ∧ Live state v ∧ scope v)
    (fresh
      : ∀ v vs,
          scope v
          → Live state v
          → nodeState state v = some vs
          → voteLogUpToDate vs.consensus (makeRequestVoteRequest ps.consensus))
    : ∃ actions final fs,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some fs
        ∧ fs.consensus.role = .primary
        ∧ fs.consensus.commitIndex = ps.consensus.commitIndex
        ∧ Live final p
        ∧ QuorumLive final
        ∧ ∀ v vs,
            scope v
            → Live final v
            → nodeState final v = some vs
            → voteLogUpToDate vs.consensus (makeRequestVoteRequest fs.consensus) := by
  obtain ⟨actions, final, fs, run, atP, role, ci, alive, majority, _, newest⟩ :=
    elect_with_frame reach quorum found live voterQuorum eligible fresh
  exact ⟨actions, final, fs, run, atP, role, ci, alive, majority, newest⟩

open Classical in
/-- Elect a selected candidate with a freshest live log, keeping its commit index. -/
theorem elect_selected_live_primary {config : Config} {state : State}
    {p : NodeID} {ps : NodeState}
    (reach : (transitionSystem config).Reachable state) (quorum : QuorumLive state)
    (found : nodeState state p = some ps) (live : Live state p)
    (fresh
      : ∀ v vs,
          Live state v
          → nodeState state v = some vs
          → voteLogUpToDate vs.consensus (makeRequestVoteRequest ps.consensus))
    : ∃ actions final fs,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some fs
        ∧ fs.consensus.role = .primary
        ∧ fs.consensus.commitIndex = ps.consensus.commitIndex
        ∧ Live final p
        ∧ QuorumLive final
        ∧ ∀ v vs,
            Live final v
            → nodeState final v = some vs
            → voteLogUpToDate vs.consensus (makeRequestVoteRequest fs.consensus) := by
  obtain ⟨actions, final, fs, trace, atFinal, role, commit, pLive, liveQuorum, freshest⟩ :=
    elect_live_primary_with_voters (scope := fun _ => True) reach quorum found live
      (live_signed_quorum reach quorum found live)
      (fun _ mem => ⟨(CCF.Finset.mem_filter.mp mem).1, (CCF.Finset.mem_filter.mp mem).2, trivial⟩)
      (fun v vs _ => fresh v vs)
  exact ⟨actions, final, fs, trace, atFinal, role, commit, pLive, liveQuorum,
    fun v vs => freshest v vs trivial⟩

/-- Elect the freshest live candidate by delivering only live voters' traffic. The
leader retains the freshest signed frontier, and no active configuration loses its
live majority during the election. -/
theorem elect_live_primary {config : Config} {state : State}
    (reach : (transitionSystem config).Reachable state) (quorum : QuorumLive state)
    : ∃ actions final p ps,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some ps
        ∧ ps.consensus.role = .primary
        ∧ Live final p
        ∧ QuorumLive final
        ∧ ∀ v vs,
            Live final v
            → nodeState final v = some vs
            → voteLogUpToDate vs.consensus (makeRequestVoteRequest ps.consensus) := by
  obtain ⟨p, ps, found, live, fresh⟩ := freshest_live_candidate reach quorum.1
  obtain ⟨actions, final, fs, run, foundFinal, role, _, liveFinal, quorumFinal, freshFinal⟩ :=
    elect_selected_live_primary reach quorum found live fresh
  exact ⟨actions, final, p, fs, run, foundFinal, role, liveFinal, quorumFinal, freshFinal⟩

end PqIdentity.Proofs
