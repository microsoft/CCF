module

public import PqIdentity.Model
public import PqIdentity.Properties.Recoverability
public import CCF.Execution

import all PqIdentity.Proofs.ActivationCustody
import PqIdentity.Proofs.Election
import PqIdentity.Proofs.LiveQuorum
import all PqIdentity.Proofs.Projection
import all PqIdentity.Proofs.Local
import CCF.Proofs.Finset
import all Consensus.Proofs.Direct
import all Consensus.Proofs.Liveness.RetireConfirm
import all Consensus.Proofs.Liveness.RunCommit
import all Consensus.Proofs.Liveness.ViableLeader
import all Consensus.Proofs.SafetyInvariant

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Properties (Live QuorumLive)
open Model.Node (Effects Input NodeState)
open Consensus.Model.Node (
  Entry hasQuorum isSignatureAt makeRequestVoteRequest termAt updateTerm voteLogUpToDate)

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
          ∧ (ns.committedView state.rolloutTxs).phase = .distributing key
          ∧ key ∈ ns.heldKeys := by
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

private theorem stepNode_custody_backwards {state next : State} {actor node : NodeID}
    {input : Input} {effects : Effects} {ns : NodeState}
    (ran : stepNode state actor input = some (next, effects))
    (found : nodeState next node = some ns) (alive : ns.lifecycle ≠ .crashed)
    : ∃ ms,
        nodeState state node = some ms
        ∧ ms.lifecycle ≠ .crashed
        ∧ ∀ key ∈ ms.heldKeys, key ∈ ns.heldKeys := by
  obtain ⟨before, after, localFound, localRan, rfl⟩ := stepNode_eq_some ran
  by_cases same : node = actor
  · subst node
    rw [nodeState_applyNodeStep_eq localFound] at found
    cases found
    exact ⟨before, localFound,
      (LocalFrame.preservesCustody (localFrame localRan)).resolve_left alive⟩
  · rw [nodeState_applyNodeStep_ne same] at found
    exact ⟨ns, found, alive, fun _ mem => mem⟩

private theorem step_custody_backwards {state next : State} {action : Action}
    {node : NodeID} {ns : NodeState} (ran : step state action = some next)
    (found : nodeState next node = some ns) (alive : ns.lifecycle ≠ .crashed)
    : ∃ ms,
        nodeState state node = some ms
        ∧ ms.lifecycle ≠ .crashed
        ∧ ∀ key ∈ ms.heldKeys, key ∈ ns.heldKeys := by
  have pair {mid : State} {actor₁ actor₂ : NodeID} {input₁ input₂ : Input}
      {effects₁ effects₂ : Effects}
      (first : stepNode state actor₁ input₁ = some (mid, effects₁))
      (second : stepNode mid actor₂ input₂ = some (next, effects₂)) :
      ∃ ms, nodeState state node = some ms ∧ ms.lifecycle ≠ .crashed
        ∧ ∀ key ∈ ms.heldKeys, key ∈ ns.heldKeys := by
    obtain ⟨middle, inMid, aliveMid, holdsMid⟩ := stepNode_custody_backwards second found alive
    obtain ⟨ms, inPre, alivePre, holdsPre⟩ := stepNode_custody_backwards first inMid aliveMid
    exact ⟨ms, inPre, alivePre, fun key mem => holdsMid key (holdsPre key mem)⟩
  cases stepTrace ran with
  | atomic localRan => exact stepNode_custody_backwards localRan found alive
  | consensusDelivery _ localRan =>
      obtain ⟨prior, inPre, alivePre, holds⟩ :=
        stepNode_custody_backwards localRan found alive
      exact ⟨prior, inPre, alivePre, holds⟩
  | pull asked sent => exact pair asked sent
  | ack sent _ recorded => exact pair sent recorded
  | join sent _ joined => exact pair sent joined

/-- Every recorded ack comes from a node that held the key, and it can only lose
that key by crashing. This does not depend on which branch contains the ack. -/
theorem ack_key_retained {config : Config} {state : State} {node : NodeID} {key : KeyId}
    {ns : NodeState} (reach : (transitionSystem config).Reachable state)
    (ack : TxPayload.ack node key ∈ state.rolloutTxs)
    (found : nodeState state node = some ns) (alive : ns.lifecycle ≠ .crashed)
    : key ∈ ns.heldKeys := by
  induction reach
    using @CCF.TransitionSystem.Reachable.rec (transitionSystem config)
      generalizing ns with
  | initial initialized =>
      obtain ⟨rfl, _⟩ := initialized
      simp [initialState] at ack
  | step earlier ran ih =>
      obtain ⟨before, inPre, alivePre, holds⟩ := step_custody_backwards ran found alive
      rcases ack_origin ran ack with old | ⟨sender, senderFound, _, held⟩
      · exact holds key (ih old inPre alivePre)
      · cases Option.some.inj (inPre.symm.trans senderFound)
        exact holds key held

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
      rcases ack_origin ran ack with old | ⟨ns, found, phase, _⟩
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

private theorem run_payloads_extend {config : Config} {before after : State}
    {actions : List Action}
    (run : CCF.Execution.Run (transitionSystem config) before actions after)
    : before.rolloutTxs <+: after.rolloutTxs := by
  induction run using @CCF.Execution.Run.rec (transitionSystem config) with
  | nil => exact List.prefix_refl _
  | cons took _ ih => exact (rollout_payloads_append_only took).trans ih

/-- A knowledgeable acker can be elected with a live quorum that accepts its signed
frontier, regardless of fresher nodes outside that quorum. No commit is needed in
the new term for the elected acker to retain the distributing prefix. -/
theorem elect_knowledgeable_acker {config : Config} {state : State}
    {key : KeyId} {node : NodeID} {ns : NodeState} {voters : CCF.Finset NodeID}
    (reach : (transitionSystem config).Reachable state) (quorum : QuorumLive state)
    (ack : TxPayload.ack node key ∈ state.rolloutTxs)
    (found : nodeState state node = some ns) (live : Live state node)
    (votes : hasQuorum ns.consensus.signedActiveConfigurations voters)
    (eligible : ∀ v ∈ voters, v ∈ ns.consensus.signedActiveMembers ∧ Live state v)
    (fresh
      : ∀ v ∈ voters,
          ∀ vs,
            nodeState state v = some vs
            → voteLogUpToDate vs.consensus (makeRequestVoteRequest ns.consensus))
    : ∃ actions final fs prefixLog,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final node = some fs
        ∧ fs.consensus.role = .primary
        ∧ Live final node
        ∧ QuorumLive final
        ∧ key ∈ fs.heldKeys
        ∧ prefixLog <+: fs.consensus.committedLog
        ∧ isSignatureAt prefixLog prefixLog.length = true
        ∧ (viewOfLog final.rolloutTxs prefixLog).phase = .distributing key := by
  obtain ⟨actions, final, fs, run, finalFound, role, _, liveFinal, quorumFinal, _⟩ :=
    elect_live_primary_with_voters (scope := fun v => v ∈ voters) reach quorum found live votes
      (fun v mem => ⟨(eligible v mem).1, (eligible v mem).2, mem⟩)
      (fun v vs mem _ => fresh v mem vs)
  have reachFinal := Consensus.Proofs.Liveness.Run.reachable reach run
  have ackFinal := (run_payloads_extend run).mem ack
  obtain ⟨holder, log, foundHolder, committed, signed, phase⟩ :=
    ack_committed_prefix reachFinal ackFinal
  cases Option.some.inj (foundHolder.symm.trans finalFound)
  have running : fs.lifecycle = .running := by
    obtain ⟨liveState, liveFound, running, _⟩ := liveFinal
    cases Option.some.inj (liveFound.symm.trans finalFound)
    exact running
  exact ⟨
    actions,
    final,
    fs,
    log,
    run,
    finalFound,
    role,
    liveFinal,
    quorumFinal,
    ack_key_retained reachFinal ackFinal finalFound (by simp [running]),
    committed,
    signed,
    phase
  ⟩

/-- If the freshest acknowledger's signed configurations have live quorums made
of acknowledgers, elect it without comparing its frontier against other voters. -/
theorem elect_freshest_acker_with_ack_quorum {config : Config} {state : State}
    {key : KeyId} (reach : (transitionSystem config).Reachable state)
    (quorum : QuorumLive state)
    (someAcker : ∃ n, Live state n ∧ TxPayload.ack n key ∈ state.rolloutTxs)
    (quorums
      : ∀ n ns,
          Live state n
          → TxPayload.ack n key ∈ state.rolloutTxs
          → nodeState state n = some ns
          → ∃ voters : CCF.Finset NodeID,
              hasQuorum ns.consensus.signedActiveConfigurations voters
              ∧ ∀ v ∈ voters,
                  v ∈ ns.consensus.signedActiveMembers
                  ∧ Live state v
                  ∧ TxPayload.ack v key ∈ state.rolloutTxs)
    : ∃ node actions final fs prefixLog,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final node = some fs
        ∧ fs.consensus.role = .primary
        ∧ Live final node
        ∧ QuorumLive final
        ∧ key ∈ fs.heldKeys
        ∧ prefixLog <+: fs.consensus.committedLog
        ∧ isSignatureAt prefixLog prefixLog.length = true
        ∧ (viewOfLog final.rolloutTxs prefixLog).phase = .distributing key := by
  obtain ⟨n, ns, found, live, ack, fresh⟩ := freshest_live_candidate_where reach someAcker
  obtain ⟨_, votes, eligible⟩ := quorums n ns live ack found
  obtain ⟨actions, final, fs, log, result⟩ :=
    elect_knowledgeable_acker reach quorum ack found live votes
      (fun v mem => ⟨(eligible v mem).1, (eligible v mem).2.1⟩)
      (fun v mem vs => fresh v vs (eligible v mem).2.1 (eligible v mem).2.2)
  exact ⟨n, actions, final, fs, log, result⟩

/-- Every fresh-term primary inherits the signed commitment that backed an earlier ack.
If it commits a signature in its own term, its advertised commit frontier covers that
commitment. Leader completeness alone does not give that last conclusion. -/
theorem fresh_primary_has_ack_commitment {config : Config} {before after : State}
    {actions : List Action} {holder primary : NodeID} {ps : NodeState} {key : KeyId}
    (reach : (transitionSystem config).Reachable before)
    (run : CCF.Execution.Run (transitionSystem config) before actions after)
    (ack : TxPayload.ack holder key ∈ before.rolloutTxs)
    (elected : nodeState after primary = some ps) (role : ps.consensus.role = .primary)
    (fresh
      : ∀ node ns,
          (node, ns) ∈ before.nodes → ns.consensus.currentTerm < ps.consensus.currentTerm)
    : ∃ log,
        log <+: ps.consensus.log
        ∧ isSignatureAt log log.length = true
        ∧ (viewOfLog after.rolloutTxs log).phase = .distributing key
        ∧ (termAt ps.consensus.log ps.consensus.commitIndex = ps.consensus.currentTerm
            → log <+: ps.consensus.committedLog) := by
  obtain ⟨hs, log, found, committed, signed, phase⟩ := ack_committed_prefix reach ack
  have inherits := committed.trans
    (fresh_primary_extends_committed_log reach run found elected role fresh)
  have inOld := committed.trans (List.take_prefix hs.consensus.commitIndex hs.consensus.log)
  obtain ⟨suffix, txs⟩ := run_payloads_extend run
  have stable := (reachable_rollout_slot_stability reach suffix).1 holder hs found log.length
  rw [← List.prefix_iff_eq_take.mp inOld] at stable
  refine ⟨log, inherits, signed, by rw [← txs, stable, phase], ?_⟩
  intro current
  let _ : Consensus.Proofs.Config.InitialConfiguration := ⟨config.initialConfiguration⟩
  obtain ⟨_, _, inv⟩ := Consensus.Proofs.Safety.inv_of_reachable (projected_reachable reach)
  have earlier := inv.terms holder hs.consensus (projected_member found)
  have older (entry : Entry) (mem : entry ∈ log) : entry.term ≤ hs.consensus.currentTerm :=
    earlier entry (inOld.mem mem)
  have covers : log.length ≤ ps.consensus.commitIndex := by
    by_cases inPrefix : ps.consensus.commitIndex ≤ log.length
    · have eq := Consensus.Proofs.Safety.termAt_of_prefix inherits inPrefix
      have le := Consensus.Proofs.Safety.termAt_le_of_mem older ps.consensus.commitIndex
      have lt := fresh holder hs (nodeState_member found)
      omega
    · omega
  rw [List.prefix_iff_eq_take.mp inherits]
  exact List.take_prefix_take_left covers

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
              ∧ (viewOfLog state.rolloutTxs prefixLog).phase = .distributing key
              ∧ TxPayload.ack member key ∈ state.rolloutTxs
              ∧ (ms.lifecycle ≠ .crashed → key ∈ ms.heldKeys) := by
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
  have ack := folded_ack_payload distributing (allAcked activeMember)
  obtain ⟨ms, prefixLog, found, pref, sig, phase⟩ := ack_committed_prefix reach ack
  exact ⟨ms, prefixLog, found, pref, sig, phase, ack, ack_key_retained reach ack found⟩

/-- On every later branch, live members of the activation writer's original active
configurations retain both the key and a signed distributing prefix. -/
theorem live_activation_ackers {config : Config} {state next later : State}
    {writer : NodeID} {actions : List Action}
    (reach : (transitionSystem config).Reachable state)
    (wrote : step state (.writeActivation writer) = some next)
    (run : CCF.Execution.Run (transitionSystem config) next actions later)
    : ∃ key ns,
        nodeState state writer = some ns
        ∧ next.rolloutTxs = state.rolloutTxs ++ [.activation key]
        ∧ ∀ member ∈ ns.consensus.activeMembers,
            Live later member
            → ∃ ms prefixLog,
                nodeState later member = some ms
                ∧ key ∈ ms.heldKeys
                ∧ prefixLog <+: ms.consensus.committedLog
                ∧ isSignatureAt prefixLog prefixLog.length = true
                ∧ (viewOfLog later.rolloutTxs prefixLog).phase = .distributing key := by
  obtain ⟨key, ns, _, writerFound, _, _, _, payloads, acknowledged⟩ :=
    activation_writer_committed_prefix reach wrote
  have nextReach : (transitionSystem config).Reachable next :=
    .step (action := .writeActivation writer) reach wrote
  have laterReach := Consensus.Proofs.Liveness.Run.reachable nextReach run
  have payloadPrefix :=
    (rollout_payloads_append_only (action := .writeActivation writer) wrote).trans
      (run_payloads_extend run)
  refine ⟨key, ns, writerFound, payloads, ?_⟩
  intro member belongs live
  obtain ⟨_, _, _, _, _, _, ack, _⟩ := acknowledged member belongs
  have ackLater := payloadPrefix.mem ack
  obtain ⟨ms, log, found, committed, signed, phase⟩ :=
    ack_committed_prefix laterReach ackLater
  obtain ⟨liveState, liveFound, running, _⟩ := live
  cases Option.some.inj (found.symm.trans liveFound)
  exact ⟨
    ms,
    log,
    found,
    ack_key_retained laterReach ackLater found (by simp [running]),
    committed,
    signed,
    phase
  ⟩

open Classical in
/-- Any configuration that the writer required and that is still active has a
strict majority of live key holders under `QuorumLive`. -/
theorem live_activation_ackers_majority {config : Config} {state next later : State}
    {writer : NodeID} {actions : List Action}
    (reach : (transitionSystem config).Reachable state)
    (wrote : step state (.writeActivation writer) = some next)
    (run : CCF.Execution.Run (transitionSystem config) next actions later)
    (quorum : QuorumLive later)
    : ∃ key ns,
        nodeState state writer = some ns
        ∧ next.rolloutTxs = state.rolloutTxs ++ [.activation key]
        ∧ ∀ c ∈ ns.consensus.activeConfigurations,
            (∃ n ms, (n, ms) ∈ later.nodes ∧ c ∈ ms.consensus.activeConfigurations)
            → c.nodes.card
              < 2
                * (c.nodes.filter
                    fun n => Live later n ∧ key ∈ nodeHeldKeys later n).card := by
  obtain ⟨key, ns, found, payloads, ackers⟩ := live_activation_ackers reach wrote run
  refine ⟨key, ns, found, payloads, ?_⟩
  intro c original ⟨node, ms, laterMember, laterActive⟩
  refine Nat.lt_of_lt_of_le (quorum.2 node ms laterMember c laterActive)
    (Nat.mul_le_mul_left 2 (CCF.Finset.card_le_card ?_))
  intro n liveInConfig
  obtain ⟨inConfig, live⟩ := CCF.Finset.mem_filter.mp liveInConfig
  have originallyActive : n ∈ ns.consensus.activeMembers :=
    Consensus.Proofs.Liveness.mem_configurationMembers_iff.mpr ⟨c, original, inConfig⟩
  obtain ⟨holder, _, holderFound, held, _⟩ := ackers n originallyActive live
  exact CCF.Finset.mem_filter.mpr
    ⟨inConfig, live, by simpa [nodeHeldKeys, holderFound] using held⟩

/-- On the activation writer's branch, catching up to the writer's old commit
frontier removes any older configurations from the candidate's obligations.
Configurations appended after the writer's log are not covered by its acks. -/
theorem shared_activation_configs_were_acked
    {writer candidate : Consensus.Model.Node.NodeState}
    (same : candidate.log.take writer.log.length = writer.log)
    (caughtUp : writer.commitIndex ≤ candidate.commitIndex)
    (within : candidate.commitIndex ≤ writer.log.length)
    {c : Consensus.Model.Node.Configuration} (active : c ∈ candidate.activeConfigurations)
    (beforeActivation : c.index ≤ writer.log.length)
    : c ∈ writer.activeConfigurations := by
  have current := Consensus.Proofs.Liveness.activeConfigurations_filter_eq_take
    candidate.log within
  have filtered : c ∈ (candidate.activeConfigurations.filter
      fun cfg => decide (cfg.index ≤ writer.log.length)) :=
    List.mem_filter.mpr ⟨active, by simp [beforeActivation]⟩
  have inShared : c ∈ Consensus.Model.Node.activeConfigurations writer.log candidate.commitIndex :=
    same ▸ current ▸ filtered
  let history := Consensus.Model.Node.configurationHistory writer.log
  have count (xs : List Consensus.Model.Node.Configuration) :
      (xs.filter fun cfg => decide (cfg.index ≤ writer.commitIndex)).length ≤
      (xs.filter fun cfg => decide (cfg.index ≤ candidate.commitIndex)).length := by
    induction xs with
    | nil => simp
    | cons hd tl ih =>
        have implies := fun (h : hd.index ≤ writer.commitIndex) => Nat.le_trans h caughtUp
        by_cases a : hd.index ≤ writer.commitIndex <;>
          by_cases b : hd.index ≤ candidate.commitIndex <;> simp [a, b] <;> omega
  exact (List.drop_sublist_drop_left history (Nat.sub_le_sub_right (count history) 1)).mem
    inShared

/-- An inheriting primary whose commit frontier lags the writer's still tracks the
writer's active configurations, so it has not lost contact with the ackers. -/
theorem old_activation_configs_still_active
    {writer candidate : Consensus.Model.Node.NodeState}
    (same : candidate.log.take writer.log.length = writer.log)
    (behind : candidate.commitIndex ≤ writer.commitIndex)
    (within : writer.commitIndex ≤ writer.log.length)
    {c : Consensus.Model.Node.Configuration} (active : c ∈ writer.activeConfigurations)
    (index : c.index ≤ writer.log.length)
    : c ∈ candidate.activeConfigurations := by
  have onPrefix := shared_activation_configs_were_acked
    (writer := { writer with commitIndex := candidate.commitIndex }) (candidate := writer)
    (by simp) behind within active index
  have filtered := Consensus.Proofs.Liveness.activeConfigurations_filter_eq_take
    candidate.log (Nat.le_trans behind within)
  have inFiltered : c ∈ candidate.activeConfigurations.filter
      (fun cfg => decide (cfg.index ≤ writer.log.length)) := by
    change c ∈ List.filter (fun cfg => decide (cfg.index ≤ writer.log.length))
      (Consensus.Model.Node.activeConfigurations candidate.log candidate.commitIndex)
    rw [filtered, same]
    exact onPrefix
  exact (List.mem_filter.mp inFiltered).1

/-- A log-changing delivery commits any signed prefix of the resulting log covered
by the sender's advertised commit frontier. The changed log ends within the batch,
which need not include a signature covering activation. -/
theorem changed_log_adopts_signed_prefix {txs : List TxPayload} {self source : NodeID}
    {before after : NodeState} {effects : Effects} {log : List Entry}
    {request : Consensus.Model.Node.AppendEntriesRequest}
    (ran
      : Node.consensus txs self before (.receive source (.appendEntriesRequest request))
        = some (after, effects))
    (changed : after.consensus.log ≠ before.consensus.log)
    (pref : log <+: after.consensus.log)
    (signed : isSignatureAt log log.length = true)
    (covered : log.length ≤ request.primaryCommit)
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
        (min request.primaryCommit (request.prevLogIndex + request.entries.length)))
      ∧ cs.log.length ≤ request.prevLogIndex + request.entries.length := by
    rcases reply.2.2.2.2.2 with ⟨logEq, _, _⟩ | accepted
    · exact (changed (logEq.trans oldLog)).elim
    · refine ⟨oldCommit ▸ accepted.2.2.2.2.1, ?_⟩
      have logEq := accepted.2.2.2.1
      rw [logEq]
      unfold Consensus.Proofs.Safety.acceptLog
      split
      · rename_i conflict
        simp only [Consensus.Proofs.Safety.conflictIndex, Option.map_eq_some_iff] at conflict
        obtain ⟨⟨entry, index⟩, found, rfl⟩ := conflict
        have zipped := List.mem_zipIdx (List.mem_of_find?_eq_some found)
        simp only [List.length_zip] at zipped
        simp only [List.length_append, List.length_take, List.length_drop]
        omega
      · apply Decidable.byContradiction
        intro tooLong
        rename_i conflict
        have empty :
            request.entries.drop (observed.log.length - request.prevLogIndex) = [] := by
          apply List.drop_eq_nil_of_le
          simp only [List.length_append, List.length_drop] at tooLong
          omega
        apply changed
        exact (by simpa only [Consensus.Proofs.Safety.acceptLog, conflict, empty,
          List.append_nil] using logEq : cs.log = observed.log).trans oldLog
  have coveredBatch := Nat.le_min.mpr ⟨covered, Nat.le_trans pref.length_le commit.2⟩
  have bound := Consensus.Proofs.Liveness.maxCommittableIndexUpTo_ge_of_sig
    (log := cs.log) coveredBatch
    (fun _ => Consensus.Proofs.Ledger.isSignatureAt_of_prefix pref signed)
  have prefEq := List.prefix_iff_eq_take.mp pref
  have frontier := commit.1
  change log <+: cs.log.take cs.commitIndex
  rw [prefEq]
  exact List.take_prefix_take_left (by omega)

/-- For a batch generated at a known committed frontier, the commitment transfer
does not depend on the sender first committing a signature in the new term. -/
theorem changed_log_adopts_generated_commitment {txs : List TxPayload}
    {self source : NodeID} {sender before after : NodeState} {effects : Effects}
    {log : List Entry} {endIndex : Nat} (known : log <+: sender.consensus.committedLog)
    (signed : isSignatureAt log log.length = true)
    (ran
      : Node.consensus txs self before
          (.receive source
            (.appendEntriesRequest
              (Consensus.Model.Node.makeAppendEntriesRequest sender.consensus self
                endIndex)))
        = some (after, effects))
    (changed : after.consensus.log ≠ before.consensus.log)
    (pref : log <+: after.consensus.log)
    : log <+: after.consensus.committedLog := by
  exact changed_log_adopts_signed_prefix ran changed pref signed
    (Nat.le_trans known.length_le (List.length_take_le _ _))

open Consensus.Proofs

private theorem distributing_origin {txs : List TxPayload} {log : List Entry}
    {key : KeyId} (dist : (viewOfLog txs log).phase = .distributing key)
    : ∃ generator, TxPayload.commitment key generator ∈ txs := by
  suffices (tablesOfLog txs log).phase = .distributing key →
    ∃ generator, TxPayload.commitment key generator ∈ txs from this dist
  unfold tablesOfLog
  refine List.foldlRecOn
    (motive :=
      fun tables : RolloutTables =>
        tables.phase = .distributing key
        → ∃ generator, TxPayload.commitment key generator ∈ txs)
    log _ (by simp) ?_
  intro tables known entry _
  have apply (payload : TxPayload) (mem : payload ∈ txs) :
      ((tables.apply payload).getD tables).phase = .distributing key →
        ∃ generator, TxPayload.commitment key generator ∈ txs := by
    cases phase : tables.phase <;> cases payload <;>
      simp [RolloutTables.apply, phase, guard, Bind.bind, pure, failure] <;> grind
  cases entry.content with
  | signature => exact known
  | transaction req _ =>
      cases odd : isRolloutReqId req with
      | false => simpa only [odd, Bool.false_eq_true, ↓reduceIte] using known
      | true =>
          simp only [odd, ↓reduceIte]
          cases lookup : txs[rolloutSlot req]? with
          | none => exact known
          | some payload => exact apply payload (List.mem_of_getElem? lookup)

private def Continuous (txs : List TxPayload) (log : List Entry) : Prop :=
  ∀ a b c key,
    a <+: b
    → b <+: c
    → c <+: log
    → (viewOfLog txs a).phase = .distributing key
    → Node.rolloutKey (viewOfLog txs c).phase = some key
    → Node.rolloutKey (viewOfLog txs b).phase = some key

private theorem Continuous.prefix {txs : List TxPayload} {log small : List Entry}
    (cont : Continuous txs log) (pref : small <+: log)
    : Continuous txs small :=
  fun a b c k ab bc cs => cont a b c k ab bc (cs.trans pref)

private theorem Continuous.extend {txs : List TxPayload} {log : List Entry}
    (cont : Continuous txs log) (backed : LogBacked txs.length log)
    (extra : List TxPayload)
    : Continuous (txs ++ extra) log := by
  intro a b c k ab bc cl
  rw [backed_view_append (backed.prefix (ab.trans (bc.trans cl))),
    backed_view_append (backed.prefix cl), backed_view_append (backed.prefix (bc.trans cl))]
  exact cont a b c k ab bc cl

private theorem Continuous.ordinary {txs : List TxPayload} {log extra : List Entry}
    (cont : Continuous txs log) (ordinary : LogBacked 0 extra)
    : Continuous txs (log ++ extra) := by
  have unchanged (xs : List Entry) (pref : log <+: xs) (inside : xs <+: log ++ extra) :
      (viewOfLog txs xs).phase = (viewOfLog txs log).phase := by
    obtain ⟨suffix, rfl⟩ := pref
    obtain ⟨tail, eq⟩ := inside
    rw [List.append_assoc] at eq
    exact ordinary_phase (ordinary.prefix ⟨tail, List.append_cancel_left eq⟩)
  intro a b c k ab bc cl dist ends
  rcases List.prefix_or_prefix_of_prefix cl (List.prefix_append _ _) with prior | ext
  · exact cont a b c k ab bc prior dist ends
  rw [unchanged c ext cl] at ends
  rcases List.prefix_or_prefix_of_prefix bc ext with prior | ext
  · exact cont a b log k ab prior (List.prefix_refl _) dist ends
  rw [unchanged b ext (bc.trans cl)]
  exact ends

private theorem Continuous.publish {txs : List TxPayload} {log : List Entry}
    (cont : Continuous txs log) (backed : LogBacked txs.length log)
    (term : Nat) (payload : TxPayload)
    (fresh : ∀ k g, payload = .commitment k g → ∀ gen, TxPayload.commitment k gen ∉ txs)
    : Continuous (txs ++ [payload])
        (log ++ [⟨term, .transaction (rolloutReqId txs.length) {}⟩]) := by
  have splitLast {xs : List Entry} {entry : Entry} (xsPref : xs <+: log ++ [entry]) :
      xs <+: log ∨ xs = log ++ [entry] := by
    rcases List.prefix_or_prefix_of_prefix xsPref (List.prefix_append _ _) with prior | ext
    · exact Or.inl prior
    by_cases same : log = xs
    · exact Or.inl (same ▸ List.prefix_refl _)
    have lt := Nat.lt_of_le_of_ne ext.length_le (fun eq => same (ext.eq_of_length eq))
    exact Or.inr (xsPref.eq_of_length (Nat.le_antisymm xsPref.length_le
      (by simpa using Nat.succ_le_of_lt lt)))
  intro a b c k ab bc cl dist ends
  rcases splitLast cl with prior | rfl
  · exact (cont.extend backed [payload]) a b c k ab bc prior dist ends
  rcases splitLast bc with prior | rfl
  · rw [backed_view_append (backed.prefix (ab.trans prior))] at dist
    rw [backed_view_append (backed.prefix prior)]
    rw [published_phase backed] at ends
    apply cont a b log k ab prior (List.prefix_refl _) dist
    obtain ⟨gen, mem⟩ := distributing_origin dist
    have ne (g) : payload ≠ .commitment k g := fun eq => fresh k g eq gen mem
    change Node.rolloutKey (tablesOfLog txs log).phase = some k
    cases h : (tablesOfLog txs log).phase <;> cases payload <;>
      simp [RolloutTables.apply, h, Node.rolloutKey, Bind.bind, pure, failure, guard] at ends ⊢ <;>
      grind [Option.bind, Option.getD]
  · exact ends

private structure Covered (txs : List TxPayload) (log : List Entry) (bound : Nat)
    : Prop where
  cont : Continuous txs log
  active
    : ∀ key,
        (viewOfLog txs log).phase = .active key
        → ∃ part,
            part <+: log.take bound
            ∧ isSignatureAt part part.length = true
            ∧ (viewOfLog txs part).phase = .distributing key

private theorem Covered.prefix {txs : List TxPayload} {log small : List Entry}
    {bound : Nat} (known : Covered txs log bound) (pref : small <+: log)
    : Covered txs small bound := by
  refine ⟨known.cont.prefix pref, ?_⟩
  intro key active
  obtain ⟨part, inside, sig, phase⟩ := known.active key (active_phase_of_prefix pref active)
  have inFull := inside.trans (List.take_prefix _ _)
  have fits : part.length ≤ small.length := by
    rcases List.prefix_or_prefix_of_prefix inFull pref with sub | sub
    · exact sub.length_le
    have clash := active_phase_of_prefix sub active
    rw [phase] at clash
    contradiction
  refine ⟨part, ?_, sig, phase⟩
  rw [List.prefix_iff_eq_take.mp pref, List.take_take, List.prefix_iff_eq_take.mp inFull]
  exact List.take_prefix_take_left (Nat.le_min.mpr
    ⟨Nat.le_trans inside.length_le (List.length_take_le _ _), fits⟩)

private theorem Covered.extend {txs : List TxPayload} {log : List Entry}
    {bound : Nat} (known : Covered txs log bound) (backed : LogBacked txs.length log)
    (suffix : List TxPayload)
    : Covered (txs ++ suffix) log bound := by
  refine ⟨known.cont.extend backed suffix, ?_⟩
  intro key active
  rw [backed_view_append backed] at active
  obtain ⟨part, inside, sig, phase⟩ := known.active key active
  refine ⟨part, inside, sig, ?_⟩
  rw [backed_view_append (backed.prefix (inside.trans (List.take_prefix _ _))), phase]

/-- The sender may have rolled back since sending. Retain the actual send-time
log and a run to the current state, so log matching covers the omitted entries. -/
private def Batch (config : Config) (state : State)
    (request : Consensus.Model.Node.AppendEntriesRequest)
    : Prop :=
  ∃ origin actions node sender,
    (transitionSystem config).Reachable origin
    ∧ CCF.Execution.Run (transitionSystem config) origin actions state
    ∧ nodeState origin node = some sender
    ∧ request.prevLogIndex ≤ sender.consensus.log.length
    ∧ request.prevLogTerm = termAt sender.consensus.log request.prevLogIndex
    ∧ request.entries <+: sender.consensus.log.drop request.prevLogIndex
    ∧ Covered state.rolloutTxs sender.consensus.log request.primaryCommit

private theorem Batch.later {config : Config} {state next : State} {action : Action}
    {request : Consensus.Model.Node.AppendEntriesRequest}
    (batch : Batch config state request) (ran : step state action = some next)
    : Batch config next request := by
  obtain ⟨origin, actions, n, ns, reach, run, found, prev, term, entries, covered⟩ := batch
  obtain ⟨suffix, txs⟩ := rollout_payloads_append_only ran
  refine ⟨
    origin,
    actions ++ [action],
    n,
    ns,
    reach,
    Consensus.Proofs.Liveness.Run.trans run (.cons ran (.nil _)),
    found,
    prev,
    term,
    entries,
    ?_
  ⟩
  rw [← txs]
  apply covered.extend
  obtain ⟨extra, eq⟩ := run_payloads_extend run
  rw [← eq]
  exact ((reachableSafe reach).logs _ _ found).mono (by simp)

private theorem Batch.accept {config : Config} {state : State} {node : NodeID}
    {before : NodeState} {request : Consensus.Model.Node.AppendEntriesRequest}
    (batch : Batch config state request) (found : nodeState state node = some before)
    (matchesPrev : Consensus.Model.Node.appendEntryMatchesLog before.consensus request)
    (changed : Safety.acceptLog before.consensus.log request ≠ before.consensus.log)
    : Covered state.rolloutTxs (Safety.acceptLog before.consensus.log request)
        request.primaryCommit := by
  obtain ⟨origin, actions, n, ns, reach, run, sender, prev, term, entries, covered⟩ := batch
  let _ : Consensus.Proofs.Config.InitialConfiguration := ⟨config.initialConfiguration⟩
  obtain ⟨_, projected⟩ := projected_run reach run
  obtain ⟨rest, exec⟩ := Safety.exec_of_reachable (projected_reachable reach)
  obtain ⟨history, suffix, final⟩ := Consensus.Proofs.Liveness.exec_of_run projected exec
  have good := Safety.good_of_exec final
  have aligned : ∀ j, 0 < j → j ≤ before.consensus.log.length →
      j ≤ ns.consensus.log.length → termAt before.consensus.log j = termAt ns.consensus.log j →
      before.consensus.log.take j = ns.consensus.log.take j :=
    fun _ pos left right eq => Safety.log_matching
      (fun h s ne => (good h s ne).anchor) (fun h s ne => (good h s ne).canon_mono)
      (node := node) (other := n) (first := before.consensus) (second := ns.consensus)
      ⟨_, List.mem_cons_self, projected_member found⟩
      ⟨_, suffix.sublist.mem List.mem_cons_self, projected_member sender⟩
      pos left right eq
  have agree : before.consensus.log.take request.prevLogIndex =
      ns.consensus.log.take request.prevLogIndex := by
    rcases Nat.eq_zero_or_pos request.prevLogIndex with zero | pos
    · simp [zero]
    · exact aligned _ pos matchesPrev.1 prev (matchesPrev.2.trans term)
  have shape := Safety.acceptLog_eq matchesPrev.1 prev agree entries aligned
  split at shape
  · rename_i same
    rw [← same, List.take_append_drop] at shape
    exact (changed shape).elim
  · rw [shape, List.append_nil]
    exact covered.prefix (List.take_prefix _ _)

private def Frontier (before after : NodeState) (effects : Effects) (bound : Nat)
    : Prop :=
  bound = after.consensus.commitIndex
  ∨ (before.consensus.commitIndex ≤ bound
      ∧ ∃ e ∈ effects.outgoing, ∃ r, e.payload = .appendEntriesRequest r)

private theorem receive_covered {config : Config} {state : State} {self source : NodeID}
    {before after : NodeState} {effects : Effects} {bound : Nat}
    {request : Consensus.Model.Node.AppendEntriesRequest}
    (batch : Batch config state request) (found : nodeState state self = some before)
    (ran
      : Node.consensus state.rolloutTxs self before
          (.receive source (.appendEntriesRequest request))
        = some (after, effects))
    (changed : after.consensus.log ≠ before.consensus.log)
    (frontier : Frontier before after effects bound)
    : Covered state.rolloutTxs after.consensus.log bound := by
  have adopt := fun part => changed_log_adopts_signed_prefix (log := part) ran changed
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
  obtain ⟨sent, out, reply⟩ := Safety.aeReply self source observed request enoughTerm {} cs output raw
  have oldLog : observed.log = before.consensus.log := Concrete.observeTerm_log _ _
  rcases reply.2.2.2.2.2 with ⟨same, _⟩ | ⟨_, _, matchesPrev, logEq, _, e, singleton, _, _, resp⟩
  · exact (changed (same.trans oldLog)).elim
  have endEq : bound = cs.commitIndex := by
    rcases frontier with eq | ⟨_, p, member, r, msg⟩
    · exact eq
    · have eq : p = e := by simpa [out, singleton] using member
      rw [eq, resp] at msg
      contradiction
  rw [oldLog] at logEq
  unfold Consensus.Model.Node.appendEntryMatchesLog at matchesPrev
  rw [oldLog] at matchesPrev
  have covered := batch.accept found matchesPrev (logEq ▸ changed)
  rw [← logEq] at covered
  refine ⟨covered.cont, ?_⟩
  intro key active
  obtain ⟨part, pref, sig, phase⟩ := covered.active key active
  rw [endEq]
  exact ⟨part, adopt part (pref.trans (List.take_prefix _ _)) sig
    (Nat.le_trans pref.length_le (List.length_take_le _ _)), sig, phase⟩

private theorem snapshot_covered {txs : List TxPayload} {self : NodeID}
    {before after : NodeState} {effects : Effects} {bound : Nat}
    {entries : List Entry} {exported : Option KeyId}
    (known : Covered txs entries entries.length)
    (ran
      : Node.step txs self before (.initAsJoiner entries exported)
        = some (after, effects))
    (frontier : Frontier before after effects bound)
    : Covered txs after.consensus.log bound := by
  simp [Node.step, Node.initAsJoiner, Bind.bind, guard, pure, failure,
    Option.bind_eq_some_iff] at ran
  obtain ⟨_, base, h, rfl⟩ := ran
  obtain ⟨_, _, raw, rfl, rfl⟩ := localConsensus_eq_some (after := base) h
  simp [Consensus.Model.Node.step, Consensus.Model.Node.act, Consensus.Model.Node.initAsBackup,
    StateT.run_bind, guard, pure, failure] at raw
  split at raw
  · cases Option.some.inj raw
    simp [Frontier, Consensus.Model.Node.becomeAwareOfNewTerm] at frontier
    subst bound
    exact known
  · contradiction

private theorem writer_covered {config : Config} {state : State} {node : NodeID}
    {before after : NodeState} {effects : Effects} {key : KeyId} {input : Input}
    (reach : (transitionSystem config).Reachable state)
    (found : nodeState state node = some before)
    (fresh : FreshInput state.rolloutTxs.length input)
    (ran : Node.step state.rolloutTxs node before input = some (after, effects))
    (writes : effects.rolloutTx = some (.activation key))
    : ∃ part,
        part <+: before.consensus.committedLog
        ∧ isSignatureAt part part.length = true
        ∧ (viewOfLog state.rolloutTxs part).phase = .distributing key := by
  obtain ⟨req, rfl⟩ := LocalFrame.activationSource (localFrame ran) key writes
  change req = rolloutReqId state.rolloutTxs.length at fresh
  subst req
  obtain ⟨k, ns, part, atNode, pref, sig, phase, txs, _⟩ :=
    activation_writer_committed_prefix (node := node) reach (stepNode_enabled found ran)
  cases Option.some.inj (found.symm.trans atNode)
  change state.rolloutTxs ++ effects.rolloutTx.toList = _ at txs
  simp [writes] at txs
  exact ⟨part, pref, sig, by grind⟩

private def Nonces (state : State) : Prop :=
  ∀ n ns,
    nodeState state n = some ns
    → ∀ nonce gen,
        TxPayload.commitment (n, nonce) gen ∈ state.rolloutTxs → nonce < ns.keyNonce

private theorem local_covered {config : Config} {state : State} {node : NodeID}
    {before after : NodeState} {effects : Effects} {input : Input} {bound : Nat}
    (reach : (transitionSystem config).Reachable state)
    (found : nodeState state node = some before)
    (known : Covered state.rolloutTxs before.consensus.log before.consensus.commitIndex)
    (nonces : Nonces state)
    (fresh : FreshInput state.rolloutTxs.length input)
    (ran : Node.step state.rolloutTxs node before input = some (after, effects))
    (growth : before.consensus.committedLog <+: after.consensus.committedLog)
    (frontier : Frontier before after effects bound)
    (incoming
      : ∀ source request,
          input = .consensus (.receive source (.appendEntriesRequest request))
          → Batch config state request)
    (snapshot
      : ∀ entries exported,
          input = .initAsJoiner entries exported
          → Covered state.rolloutTxs entries entries.length)
    : Covered (state.rolloutTxs ++ effects.rolloutTx.toList) after.consensus.log
        bound := by
  have keep : before.consensus.committedLog <+: after.consensus.log.take bound := by
    rcases frontier with eq | ⟨le, _⟩
    · exact eq.symm ▸ growth
    · have pref := growth.trans (List.take_prefix _ _)
      rw [List.prefix_iff_eq_take.mp pref]
      exact List.take_prefix_take_left (Nat.le_trans (List.length_take_le _ _) le)
  have backed := (reachableSafe reach).logs node before found
  have transfer (suffix : List TxPayload) (key : KeyId)
      (witness : ∃ part, part <+: before.consensus.committedLog ∧
        isSignatureAt part part.length = true ∧
        (viewOfLog state.rolloutTxs part).phase = .distributing key) :
      ∃ part, part <+: after.consensus.log.take bound ∧
        isSignatureAt part part.length = true ∧
        (viewOfLog (state.rolloutTxs ++ suffix) part).phase = .distributing key := by
    obtain ⟨part, pref, sig, phase⟩ := witness
    refine ⟨part, pref.trans keep, sig, ?_⟩
    rw [backed_view_append (backed.prefix (pref.trans (List.take_prefix _ _))), phase]
  generalize he : effects.rolloutTx = payload
  have delta := localDelta fresh ran
  rw [he] at delta
  cases delta with
  | retain pref _ =>
      refine ⟨by simpa using known.cont.prefix pref, ?_⟩
      intro key active
      simp only [Option.toList_none, List.append_nil] at active
      exact transfer _ _ (known.active key (active_phase_of_prefix pref active))
  | ordinary entries eq ordinary _ =>
      refine ⟨by simpa [eq] using known.cont.ordinary ordinary, ?_⟩
      intro key active
      simp only [Option.toList_none, List.append_nil, eq, ordinary_phase ordinary] at active
      exact transfer _ _ (known.active key active)
  | receive _ _ =>
      simp only [Option.toList_none, List.append_nil]
      by_cases same : after.consensus.log = before.consensus.log
      · refine ⟨same.symm ▸ known.cont, ?_⟩
        intro key active
        rw [same] at active
        simpa using transfer [] key (known.active key active)
      · exact receive_covered (incoming _ _ rfl) found ran same frontier
  | snapshot _ =>
      simp only [Option.toList_none, List.append_nil]
      exact snapshot_covered (snapshot _ _ rfl) ran frontier
  | @publish _ payload term eq _ _ =>
      constructor
      · rw [Option.toList_some, eq]
        apply known.cont.publish backed
        intro k g published gen mem
        have same := ((LocalFrame.nonce (localFrame ran)).2 k g
          (he.trans (congrArg some published))).1
        subst k
        exact Nat.lt_irrefl _ (nonces _ _ found _ _ mem)
      intro key active
      rw [Option.toList_some, eq, published_phase backed] at active
      apply transfer
      rcases active_after_payload active with old | writes
      · exact known.active key old
      · exact writer_covered reach found fresh ran (he.trans (congrArg some writes))

private structure Knowledge (config : Config) (state : State) : Prop where
  nonces : Nonces state
  logs
    : ∀ node ns,
        nodeState state node = some ns
        → Covered state.rolloutTxs ns.consensus.log ns.consensus.commitIndex
  packets
    : ∀ e ∈ state.consensusNetwork,
        ∀ r, e.payload = .appendEntriesRequest r → Batch config state r

private theorem Knowledge.update {config : Config} {state next mid : State}
    {node : NodeID} {action : Action} {input : Input} {effects : Effects}
    (old : Knowledge config state) (reach : (transitionSystem config).Reachable state)
    (ran : step state action = some next)
    (localStep : stepNode mid node input = some (next, effects))
    (nodes : ∀ n, nodeState mid n = nodeState state n)
    (store : mid.rolloutTxs = state.rolloutTxs)
    (queued : ∀ e ∈ mid.consensusNetwork, e ∈ state.consensusNetwork)
    (fresh : FreshInput state.rolloutTxs.length input)
    (incoming
      : ∀ source request,
          input = .consensus (.receive source (.appendEntriesRequest request))
          → Batch config state request)
    (snapshot
      : ∀ entries exported,
          input = .initAsJoiner entries exported
          → Covered state.rolloutTxs entries entries.length)
    : Knowledge config next := by
  obtain ⟨before, after, midFound, taken, rfl⟩ := stepNode_eq_some localStep
  have found := (nodes node).symm.trans midFound
  rw [store] at taken
  have post := nodeState_applyNodeStep_eq (after := after) (effects := effects) midFound
  have growth := committed_log_grows reach ran found post
  have cover (bound : Nat) (frontier : Frontier before after effects bound) :
      Covered (mid.applyNodeStep node after effects).rolloutTxs after.consensus.log bound := by
    change Covered (mid.rolloutTxs ++ effects.rolloutTx.toList) _ _
    rw [store]
    exact local_covered reach found (old.logs _ _ found) old.nonces fresh taken growth frontier
      incoming snapshot
  constructor
  · intro n ns lookup nonce gen mem
    have frame := LocalFrame.nonce (localFrame taken)
    change TxPayload.commitment (n, nonce) gen ∈ mid.rolloutTxs ++ effects.rolloutTx.toList at mem
    rw [store] at mem
    rcases List.mem_append.mp mem with prior | new
    · by_cases eq : n = node
      · subst n
        cases Option.some.inj (post.symm.trans lookup)
        exact Nat.lt_of_lt_of_le (old.nonces _ _ found _ _ prior) frame.1
      · rw [nodeState_applyNodeStep_ne eq, nodes] at lookup
        exact old.nonces _ _ lookup _ _ prior
    · obtain ⟨eq, lt⟩ := frame.2 _ _ (Option.mem_toList.mp new)
      cases eq
      cases Option.some.inj (post.symm.trans lookup)
      exact lt
  · intro n ns lookup
    by_cases eq : n = node
    · subst n
      cases Option.some.inj (post.symm.trans lookup)
      exact cover _ (Or.inl rfl)
    · rw [nodeState_applyNodeStep_ne eq, nodes] at lookup
      change Covered (mid.rolloutTxs ++ effects.rolloutTx.toList) _ _
      rw [store]
      exact (old.logs _ _ lookup).extend ((reachableSafe reach).logs _ _ lookup) _
  · intro e member r payload
    change e ∈ mid.consensusNetwork ++ effects.outgoing at member
    rcases List.mem_append.mp member with prior | new
    · exact (old.packets e (queued e prior) r payload).later ran
    rcases LocalFrame.consensusTrace (localFrame taken) with
      ⟨_, empty⟩ | ⟨event, cs, eff, raw, eq, sent, _⟩
    · simp [empty] at new
    obtain ⟨_, out, summary⟩ := Safety.summary node before.consensus event {} _ _ raw
    have ok := Safety.Summary.sends summary e (by simpa [sent, out] using new)
    unfold Safety.SendOK at ok
    rw [payload, ← eq] at ok
    obtain ⟨_, ⟨_, _, prev, term, entries, _⟩, _, _, lower⟩ := ok
    exact ⟨_, [], node, after, .step (action := action) reach ran, .nil _, post,
      prev, term, entries, cover _ (.inr ⟨lower, e, new, r, payload⟩)⟩

private theorem Knowledge.step {config : Config} {state next : State} {action : Action}
    (old : Knowledge config state) (reach : (transitionSystem config).Reachable state)
    (ran : step state action = some next)
    : Knowledge config next := by
  cases stepTrace ran with
  | atomic h _ noJoin noReceive _ fresh =>
      exact old.update reach ran h (fun _ => rfl) rfl (fun _ => id) fresh
        (fun source _ eq => (noReceive source _ eq).elim)
        (fun entries key eq => (noJoin entries key eq).elim)
  | @consensusDelivery e _ _ queued h =>
      refine old.update reach ran h (fun _ => rfl) rfl (fun _ mem => mem_removeOne mem)
        (by simp [FreshInput]) ?_ (by simp)
      intro source request eq
      exact old.packets e (List.contains_iff_mem.mp queued) request
        (Consensus.Model.Node.Event.receive.inj (Input.consensus.inj eq)).2
  | pull asked sent =>
      obtain ⟨_, _, found, ask, rfl⟩ := stepNode_eq_some asked
      obtain ⟨rfl, rfl⟩ := requestKey_unchanged ask
      exact old.update reach ran sent (unchanged_lookup found) (unchanged_rolloutTxs rfl)
        (by simp [State.applyNodeStep, State.updateNode]) (by simp [FreshInput])
        (by simp) (by simp)
  | ack sent key recorded =>
      obtain ⟨_, _, found, send, rfl⟩ := stepNode_eq_some sent
      obtain ⟨rfl, rfl, _⟩ := sendAck_unchanged send key
      exact old.update reach ran recorded (unchanged_lookup found)
        (unchanged_rolloutTxs rfl) (by simp [State.applyNodeStep, State.updateNode])
        (by simp [FreshInput, State.applyNodeStep, State.updateNode]) (by simp) (by simp)
  | @join _ _ _ idx _ _ _ _ _ sent snapshot joined =>
      obtain ⟨_, _, found, serve, rfl⟩ := stepNode_eq_some sent
      obtain ⟨rfl, out, noTx, snap, _⟩ := serveJoin_snapshot serve
      refine old.update reach ran joined (unchanged_lookup found)
        (unchanged_rolloutTxs noTx) (by simp [State.applyNodeStep, State.updateNode, out])
        (by simp [FreshInput]) (by simp) ?_
      intro entries exported eq
      cases eq
      rw [Option.some.inj (snapshot.symm.trans snap)]
      have known := (old.logs _ _ found).prefix (List.take_prefix idx _)
      refine ⟨known.cont, ?_⟩
      intro key active
      obtain ⟨part, pref, sig, phase⟩ := known.active key active
      rw [List.take_length]
      exact ⟨part, pref.trans (List.take_prefix _ _), sig, phase⟩

private theorem reachable_knowledge {config : Config} {state : State}
    (reach : (transitionSystem config).Reachable state)
    : Knowledge config state := by
  induction reach using @CCF.TransitionSystem.Reachable.rec (transitionSystem config) with
  | initial init =>
      obtain ⟨rfl, _⟩ := init
      constructor
      · simp [Nonces, initialState]
      · intro n s lookup
        constructor
        · intro a b c k _ _ _ dist
          obtain ⟨gen, mem⟩ := distributing_origin dist
          simp [initialState] at mem
        intro k phase
        simp only [nodeState, Option.map_eq_some_iff] at lookup
        obtain ⟨entry, atNode, rfl⟩ := lookup
        obtain ⟨id, _, rfl⟩ := List.mem_map.mp (List.mem_of_find?_eq_some atNode)
        simp only [initialState, Consensus.Model.initialNodeState] at phase
        split at phase <;> simp [viewOfLog, tablesOfLog, isRolloutReqId] at phase
      · simp [initialState]
  | step earlier ran ih => exact ih.step earlier ran

/-- A speculative activation already has a signed distributing prefix in the
local committed log, even if the activation itself is not yet committed. -/
theorem activation_committed_prefix {config : Config} {state : State} {node : NodeID}
    {ns : NodeState} {key : KeyId} (reach : (transitionSystem config).Reachable state)
    (found : nodeState state node = some ns)
    (active : (ns.speculativeView state.rolloutTxs).phase = .active key)
    : ∃ part,
        part <+: ns.consensus.committedLog
        ∧ isSignatureAt part part.length = true
        ∧ (viewOfLog state.rolloutTxs part).phase = .distributing key :=
  ((reachable_knowledge reach).logs _ _ found).active key active

/-- No retry can intervene between a key's signed distributing prefix and
activation: each commitment consumes a fresh nonce. -/
theorem rollout_key_between {config : Config} {state : State} {node : NodeID}
    {ns : NodeState} {key : KeyId} {part mid : List Entry}
    (reach : (transitionSystem config).Reachable state)
    (found : nodeState state node = some ns)
    (active : (ns.speculativeView state.rolloutTxs).phase = .active key)
    (dist : (viewOfLog state.rolloutTxs part).phase = .distributing key)
    (lo : part <+: mid) (hi : mid <+: ns.consensus.log)
    : Node.rolloutKey (viewOfLog state.rolloutTxs mid).phase = some key := by
  have known := (reachable_knowledge reach).logs _ _ found
  apply known.cont part mid _ key lo hi (List.prefix_refl _) dist
  change Node.rolloutKey (ns.speculativeView state.rolloutTxs).phase = _
  rw [active]
  rfl

/-- A node inheriting an activation knows which committed key to gossip. -/
theorem activated_rollout_key {config : Config} {state : State} {node : NodeID}
    {ns : NodeState} {key : KeyId} (reach : (transitionSystem config).Reachable state)
    (found : nodeState state node = some ns)
    (active : (ns.speculativeView state.rolloutTxs).phase = .active key)
    : Node.rolloutKey (ns.committedView state.rolloutTxs).phase = some key := by
  obtain ⟨_, pref, _, dist⟩ := activation_committed_prefix reach found active
  exact rollout_key_between reach found active dist pref (List.take_prefix _ _)

end PqIdentity.Proofs
