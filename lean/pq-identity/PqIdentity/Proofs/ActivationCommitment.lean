module

public import PqIdentity.Model

import all PqIdentity.Proofs.ActivationCustody
import all PqIdentity.Proofs.Projection
import all PqIdentity.Proofs.Local
import CCF.Proofs.Finset
import all Consensus.Proofs.Direct
import all Consensus.Proofs.Liveness.RetireConfirm
import all Consensus.Proofs.SafetyInvariant

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (Effects Input NodeState)
open Consensus.Model.Node (Entry isSignatureAt updateTerm)

private theorem find_ack_payload {state next : State} {actor node : NodeID}
    {key : KeyId} {input : Input} {effects : Effects}
    (ran : stepNode state actor input = some (next, effects))
    (member : TxPayload.ack node key ∈ next.rolloutTxs)
    : TxPayload.ack node key ∈ state.rolloutTxs
      ∨ ∃ req, input = .recordAck node key req := by
  obtain ⟨_, _, _, localRan, rfl⟩ := stepNode_eq_some ran
  rcases List.mem_append.mp member with old | new
  · exact .inl old
  · exact .inr (LocalFrame.ackSource (localFrame localRan) node key (Option.mem_toList.mp new))

private theorem ack_origin {state next : State} {action : Action} {node : NodeID}
    {key : KeyId} (ran : step state action = some next)
    (member : TxPayload.ack node key ∈ next.rolloutTxs)
    : TxPayload.ack node key ∈ state.rolloutTxs
      ∨ ∃ ns,
          nodeState state node = some ns
          ∧ (ns.committedView state.rolloutTxs).phase = .distributing key := by
  cases stepTrace ran with
  | atomic localRan _ _ _ notAck =>
      exact (find_ack_payload localRan member).imp id
        (fun ⟨req, eq⟩ => (notAck node key req eq).elim)
  | consensusDelivery _ localRan =>
      exact (find_ack_payload localRan member).imp id (by simp)
  | pull asked sent =>
      rcases find_ack_payload sent member with old | ⟨_, eq⟩
      · exact (find_ack_payload asked old).imp id (by simp)
      · contradiction
  | join sent _ joined =>
      rcases find_ack_payload joined member with old | ⟨_, eq⟩
      · exact (find_ack_payload sent old).imp id (by simp)
      · contradiction
  | ack sent ackKey recorded =>
      rcases find_ack_payload recorded member with old | ⟨_, eq⟩
      · exact (find_ack_payload sent old).imp id (by simp)
      · cases eq
        obtain ⟨ns, _, found, send, _⟩ := stepNode_eq_some sent
        refine .inr ⟨ns, found, ?_⟩
        cases phase : (ns.committedView state.rolloutTxs).phase <;>
          simp [Node.step, Node.sendAck, phase, guard, Bind.bind, failure, pure] at send
        grind

private theorem projected_member {state : State} {node : NodeID} {ns : NodeState}
    (found : nodeState state node = some ns)
    : (node, ns.consensus) ∈ state.toConsensusState.nodes :=
  List.mem_map_of_mem (nodeState_member found)

private theorem lookup_after {config : Config} {state next : State} {action : Action}
    {node : NodeID} {ns : NodeState} (reach : (transitionSystem config).Reachable state)
    (ran : step state action = some next) (found : nodeState state node = some ns)
    : ∃ ms, nodeState next node = some ms := by
  have listed := List.mem_map_of_mem (f := Prod.fst) (nodeState_member found)
  rw [(reachable_nodes_keys reach).1,
    ← (reachable_nodes_keys (.step (action := action) reach ran)).1] at listed
  obtain ⟨⟨id, ms⟩, member, eq⟩ := List.mem_map.mp listed
  change id = node at eq
  subst id
  cases h : next.nodes.find? (fun entry => entry.1 == node) with
  | none => simpa using List.find?_eq_none.mp h (node, ms) member
  | some entry => exact ⟨entry.2, by simp only [nodeState, h, Option.map_some]⟩

private theorem committed_log_grows {config : Config} {state next : State}
    {action : Action} {node : NodeID} {ns ms : NodeState}
    (reach : (transitionSystem config).Reachable state)
    (ran : step state action = some next) (found : nodeState state node = some ns)
    (foundNext : nodeState next node = some ms)
    : ns.consensus.committedLog <+: ms.consensus.committedLog := by
  have unique := (reachable_nodes_keys reach).2
  rcases step_consensus (initCfg := config.initialConfiguration) unique ran with same | ⟨ca, took⟩
  · have eq : some ns.consensus = some ms.consensus := by
      rw [← Option.map_some, ← found, ← nodeState_toConsensus, ← same,
        nodeState_toConsensus, foundNext, Option.map_some]
    rw [Option.some.inj eq]
    exact List.prefix_refl _
  · exact Consensus.Proofs.Direct.single_node_committed_log_monotonic
      config.initialConfiguration config.nodes _ _ node _ _ ca
      ⟨by simpa [State.toConsensusState, List.map_map, Function.comp_def] using unique,
        took, projected_member found, projected_member foundNext⟩

/-- Every recorded ack has a distributing prefix in the sender's own committed log.
It survives changes of primary, subsequent commitments, and crashes. -/
theorem ack_committed_prefix {config : Config} {state : State} {node : NodeID}
    {key : KeyId} (reach : (transitionSystem config).Reachable state)
    (ack : TxPayload.ack node key ∈ state.rolloutTxs)
    : ∃ ns log,
        nodeState state node = some ns
        ∧ log <+: ns.consensus.committedLog
        ∧ isSignatureAt log log.length = true
        ∧ (viewOfLog state.rolloutTxs log).phase = .distributing key := by
  induction reach using @CCF.TransitionSystem.Reachable.rec (transitionSystem config) with
  | initial init =>
      obtain ⟨rfl, _⟩ := init
      simp [initialState] at ack
  | step earlier ran ih =>
      rename_i pre next action
      obtain ⟨suffix, payloads⟩ := rollout_payloads_append_only ran
      rcases ack_origin ran ack with old | ⟨ns, found, phase⟩
      · obtain ⟨ns, log, found, preLog, signed, phase⟩ := ih old
        obtain ⟨ms, foundNext⟩ := lookup_after earlier ran found
        have logEq := List.prefix_iff_eq_take.mp (preLog.trans (List.take_prefix _ _))
        have stable :=
          (reachable_rollout_slot_stability earlier suffix).1 node ns found log.length
        rw [← logEq] at stable
        exact ⟨
          ms,
          log,
          foundNext,
          preLog.trans (committed_log_grows earlier ran found foundNext),
          signed,
          by rw [← payloads, stable, phase]
        ⟩
      · obtain ⟨ms, foundNext⟩ := lookup_after earlier ran found
        have stable := (reachable_rollout_slot_stability earlier suffix).1 node ns found
          ns.consensus.commitIndex
        have positive : 0 < ns.consensus.commitIndex := by
          by_cases zero : ns.consensus.commitIndex = 0
          · simp [Node.NodeState.committedView,
              Consensus.Model.Node.NodeState.committedLog, zero, viewOfLog, tablesOfLog]
              at phase
          · omega
        let _ : Consensus.Proofs.Config.InitialConfiguration :=
          ⟨config.initialConfiguration⟩
        have frontier := Consensus.Proofs.Direct.commitFrontier_invariant.reachable
          (projected_reachable earlier) node ns.consensus (projected_member found)
        have signed
            : isSignatureAt ns.consensus.committedLog ns.consensus.committedLog.length
              = true := by
          change isSignatureAt (ns.consensus.log.take ns.consensus.commitIndex)
            (ns.consensus.log.take ns.consensus.commitIndex).length = true
          rw [List.length_take, Nat.min_eq_left frontier.1]
          exact Consensus.Proofs.Ledger.isSignatureAt_take_of_le (Nat.le_refl _)
            (frontier.2 positive)
        exact ⟨
          ms,
          ns.consensus.committedLog,
          foundNext,
          committed_log_grows earlier ran found foundNext,
          signed,
          by
            rw [← payloads]
            change (viewOfLog _ (ns.consensus.log.take ns.consensus.commitIndex)).phase = _
            rw [stable]
            exact phase
        ⟩

private theorem folded_ack_payload {txs : List TxPayload} {log : List Entry}
    {key : KeyId} {node : NodeID}
    (phase : (viewOfLog txs log).phase = .distributing key)
    (acked : node ∈ (viewOfLog txs log).acks)
    : TxPayload.ack node key ∈ txs := by
  have fold : ∀ key, (tablesOfLog txs log).phase = .distributing key →
      ∀ node ∈ (tablesOfLog txs log).acks, TxPayload.ack node key ∈ txs := by
    unfold tablesOfLog
    refine List.foldlRecOn (motive := fun tables : RolloutTables =>
      ∀ key, tables.phase = .distributing key →
        ∀ node ∈ tables.acks, TxPayload.ack node key ∈ txs) log _ ?_ ?_
    · intro key phase
      contradiction
    · intro tables known entry _
      have apply (payload : TxPayload) (mem : payload ∈ txs) :
          ∀ key, ((tables.apply payload).getD tables).phase = .distributing key →
            ∀ node ∈ ((tables.apply payload).getD tables).acks,
              TxPayload.ack node key ∈ txs := by
        cases phase : tables.phase <;> cases payload <;>
          simp [RolloutTables.apply, phase, guard, Bind.bind, pure, failure,
            CCF.Finset.notMem_empty] <;> grind [CCF.Finset.mem_insert]
      cases entry.content with
      | signature => exact known
      | transaction req _ =>
          cases odd : isRolloutReqId req with
          | false => simpa only [odd, Bool.false_eq_true, ↓reduceIte] using known
          | true =>
              simp only [odd, ↓reduceIte]
              cases lookup : txs[rolloutSlot req]? with
              | none => exact known
              | some payload =>
                  exact apply payload (List.mem_of_getElem? lookup)
  exact fold key phase node acked

/-- A primary appending activation must previously have committed a prefix distributing
that key itself: it is trusted and active, so unanimity requires its own recorded ack. -/
theorem activation_writer_committed_prefix {config : Config} {state next : State}
    {node : NodeID} (reach : (transitionSystem config).Reachable state)
    (ran : step state (.writeActivation node) = some next)
    : ∃ key ns log,
        nodeState state node = some ns
        ∧ log <+: ns.consensus.committedLog
        ∧ isSignatureAt log log.length = true
        ∧ (viewOfLog state.rolloutTxs log).phase = .distributing key
        ∧ next.rolloutTxs = state.rolloutTxs ++ [.activation key]
        ∧ ∀ member ∈ ns.consensus.activeMembers,
            ∃ ms prefixLog,
              nodeState state member = some ms
              ∧ prefixLog <+: ms.consensus.committedLog
              ∧ isSignatureAt prefixLog prefixLog.length = true
              ∧ (viewOfLog state.rolloutTxs prefixLog).phase = .distributing key := by
  obtain ⟨ns, key, found, _, _, distributing, allAcked, appended⟩ :=
    activation_requires_unanimous_acks state next node ran
  obtain ⟨before, _, _, oldFound, localRan, _⟩ := stepNode_map_eq_some ran
  cases Option.some.inj (found.symm.trans oldFound)
  have ownPhase := (congrArg (fun (v : ServiceView) => v.phase)
    (speculativeView_found found)).symm.trans distributing
  have trusted : node ∈ (ns.speculativeView state.rolloutTxs).trusted := by
    simp only [Node.step, Node.writeActivation, ownPhase, guard, Bind.bind, pure, failure,
      Option.bind_eq_some_iff] at localRan
    split at localRan
    · rename_i checks
      exact checks.2.2.1
    · simp at localRan
  have acked := allAcked (trusted_mem_active trusted)
  have payload := folded_ack_payload distributing acked
  obtain ⟨witness, log, atNode, pref, signed, phase⟩ := ack_committed_prefix reach payload
  cases Option.some.inj (found.symm.trans atNode)
  refine ⟨key, ns, log, found, pref, signed, phase, appended, ?_⟩
  intro member activeMember
  exact ack_committed_prefix reach
    (folded_ack_payload distributing (allAcked activeMember))

/-- A log-changing delivery commits any signed prefix of the resulting log that
fits within both the batch and the sender's advertised commit frontier.
It need not commit the activation itself. -/
theorem changed_log_adopts_signed_prefix {txs : List TxPayload} {self source : NodeID}
    {before after : NodeState} {effects : Effects} {log : List Entry}
    {request : Consensus.Model.Node.AppendEntriesRequest}
    (ran
      : Node.consensus txs self before (.receive source (.appendEntriesRequest request))
        = some (after, effects))
    (changed : after.consensus.log ≠ before.consensus.log)
    (pref : log <+: after.consensus.log)
    (signed : isSignatureAt log log.length = true)
    (covered
      : log.length
        ≤ min request.primaryCommit (request.prevLogIndex + request.entries.length))
    : log <+: after.consensus.committedLog := by
  obtain ⟨_, localRan⟩ := consensus_eq_some ran
  obtain ⟨cs, output, raw, rfl, rfl⟩ := localConsensus_eq_some localRan
  let observed := Consensus.Model.Node.observeTerm before.consensus (.appendEntriesRequest request)
  have enoughTerm : request.term ≤ observed.currentTerm := by
    change request.term ≤ (updateTerm before.consensus request.term).currentTerm
    unfold updateTerm
    split
    · exact Nat.le_refl _
    · omega
  change (Consensus.Model.Node.handleAppendEntriesRequest (CCF.Capabilities.record self)
    self source observed request).run {} = some (cs, output) at raw
  obtain ⟨sent, _, reply⟩ :=
    Consensus.Proofs.Safety.aeReply self source observed request enoughTerm {} cs output raw
  have oldLog : observed.log = before.consensus.log :=
    Consensus.Proofs.Concrete.observeTerm_log _ _
  have oldCommit : observed.commitIndex = before.consensus.commitIndex :=
    Consensus.Proofs.Concrete.observeTerm_commitIndex _ _
  have commit : cs.commitIndex = max before.consensus.commitIndex
      (Consensus.Model.Node.maxCommittableIndexUpTo cs.log
        (min request.primaryCommit (request.prevLogIndex + request.entries.length))) := by
    rcases reply.2.2.2.2.2 with ⟨logEq, _, _⟩ | accepted
    · exact (changed (logEq.trans oldLog)).elim
    · rw [← oldCommit]
      exact accepted.2.2.2.2.1
  have bound := Consensus.Proofs.Liveness.maxCommittableIndexUpTo_ge_of_sig (log := cs.log) covered
    (fun _ => Consensus.Proofs.Ledger.isSignatureAt_of_prefix pref signed)
  have prefEq := List.prefix_iff_eq_take.mp pref
  change log <+: cs.log.take cs.commitIndex
  rw [prefEq]
  exact List.take_prefix_take_left (by omega)

end PqIdentity.Proofs
