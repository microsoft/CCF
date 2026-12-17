module

public import PqIdentity.Model
public import CCF.Execution

import all PqIdentity.Proofs.ActivationCustody
import all PqIdentity.Proofs.LiveQuorum
import all PqIdentity.Proofs.Election
import PqIdentity.Proofs.Projection
import PqIdentity.Proofs.Steps
import PqIdentity.Proofs.Replication
import all Consensus.Proofs.Deadlock
import all Consensus.Proofs.Direct
import all PqIdentity.Proofs.Consensus.Bounds
import all PqIdentity.Proofs.Consensus.Replication
import all PqIdentity.Proofs.Consensus.Retirement
import all Consensus.Proofs.SafetyInvariant
import CCF.Proofs.Finset

@[expose] public section

namespace PqIdentity.Proofs

/-! Local primary steps shared by the reconfiguration and fixed-membership schedules. -/

open Model
open Model.Node (NodeState)
open Consensus.Model.Node hiding NodeID NodeState step
open Consensus.Proofs

private abbrev Ledger := Consensus.Model.Node.NodeState

private structure Solo (p : NodeID) (ps : NodeState) : Prop where
  running : ps.lifecycle = .running
  role : ps.consensus.role = .primary
  unlatch : ps.consensus.retiredCommittedIndex = none
  active : ps.consensus.activeMembers ⊆ {p}
  trusted : p ∈ latestConfigurationMembers (configurationHistory ps.consensus.log)

private theorem Solo.notRetired {p : NodeID} {ps : NodeState} (solo : Solo p ps)
    : ¬ps.consensus.isRetiredCommitted p := by
  intro h
  have := Deadlock.Local.latch_of_retired h
  simp [solo.unlatch] at this

private theorem active_latest {cs : Ledger} {p : NodeID}
    (trusted : p ∈ latestConfigurationMembers (configurationHistory cs.log))
    : p ∈ cs.activeMembers := by
  have ne : configurationHistory cs.log ≠ [] := by
    intro eq
    simp [latestConfigurationMembers, eq] at trusted
  rw [Deadlock.Configs.latest_eq ne] at trusted
  apply Recovery.mem_configurationMembers_iff.mpr
  refine ⟨_, ?_, trusted⟩
  unfold Consensus.Model.Node.NodeState.activeConfigurations activeConfigurations
  have sorted := Deadlock.Configs.history_sorted cs.log
  exact Deadlock.Configs.mem_drop_of_latest sorted (List.getLast_mem ne)
    (fun _ mem _ => Deadlock.Configs.le_getLast sorted ne mem)

private theorem active_shrinks {a b : Ledger}
    (same : configurationHistory b.log = configurationHistory a.log)
    (grows : a.commitIndex ≤ b.commitIndex)
    : b.activeMembers ⊆ a.activeMembers := by
  intro q h
  obtain ⟨c, mem, member⟩ := Recovery.mem_configurationMembers_iff.mp h
  exact Recovery.mem_configurationMembers_iff.mpr
    ⟨c, (Recovery.active_configs_shrink same grows).mem mem, member⟩

private theorem sign_solo {config : Config} {state : State} {p : NodeID} {ps : NodeState}
    (reach : (transitionSystem config).Reachable state)
    (found : nodeState state p = some ps) (solo : Solo p ps)
    (populated : ∀ c ∈ ps.consensus.activeConfigurations, c.nodes.Nonempty)
    : ∃ actions next ns,
        FixedRun config state actions next
        ∧ nodeState next p = some ns
        ∧ Solo p ns
        ∧ ns.consensus.commitIndex = ns.consensus.log.length
        ∧ configurationHistory ns.consensus.log = configurationHistory ps.consensus.log
        ∧ ps.consensus.commitIndex ≤ ns.consensus.commitIndex := by
  let _ : Consensus.Proofs.Config.InitialConfiguration := ⟨config.initialConfiguration⟩
  have projected : (p, ps.consensus) ∈ state.toConsensusState.nodes :=
    List.mem_map.mpr ⟨(p, ps), nodeState_member found, rfl⟩
  obtain ⟨_, execution⟩ := Safety.exec_of_reachable (projected_reachable reach)
  have logOk := Recovery.logOK_of_exec execution (List.suffix_refl _) projected
  have retOk := (Recovery.retireStateOK_of_exec execution).1 _ p ps.consensus List.mem_cons_self projected
  have no : p ∉ retiredCommittedNodes ps.consensus.log :=
    fun h => Recovery.not_in_activeMembers_of_retireConfirm (st := ps.consensus) logOk retOk h
      (active_latest solo.trusted)
  let base := ps.consensus
  let sig : Entry := ⟨base.currentTerm, .signature⟩
  let ext := { base with log := base.log ++ [sig] }
  have hist : configurationHistory ext.log = configurationHistory base.log :=
    Recovery.configurationHistory_append_no_cfg _ _ (by simp [sig, EntryContent.metadata])
  have nonempty : configurationHistory base.log ≠ [] := by
    intro eq
    have h := solo.trusted
    change p ∈ latestConfigurationMembers (configurationHistory base.log) at h
    simp [eq, latestConfigurationMembers] at h
  have logNe : base.log ≠ [] := by
    intro eq
    exact nonempty (by simp [configurationHistory, eq])
  have ahead : ext.commitIndex < ext.log.length := by
    simpa [ext, base] using Nat.lt_succ_of_le (commit_frontier reach found).1
  have last : entryAt? ext.log ext.log.length = some sig := by
    simp [entryAt?, ext]
  have full : highestCommittableIndex ext p = ext.log.length := by
    refine Recovery.highestCommittableIndex_eq_len_of_all_rep ahead
      (by rw [isSignatureAt, last]; rfl) (by rw [termAt, last]; rfl)
      (by rw [hist]; exact nonempty) (fun c mem =>
        populated c ((Recovery.active_configs_shrink hist (Nat.le_refl _)).mem mem)) ?_
    intro q mem
    exact .inl (CCF.Finset.mem_singleton.mp (solo.active (active_shrinks hist (Nat.le_refl _) mem)))
  let post := ext.recordCommit p ext.log.length
  have latch : post.retiredCommittedIndex = none := by
    cases h : post.retiredCommittedIndex with
    | none => rfl
    | some index =>
        have latched : post.retiredCommittedIndex.isSome := by simp [h]
        have rel := Deadlock.Local.Rel.recordCommit (self := p) ext (Nat.le_of_lt ahead)
        rcases rel.2.2.1 latched with old | recent
        · simp [ext, base, solo.unlatch] at old
        · have same : post.committedLog = ext.log := by
            unfold Consensus.Model.Node.NodeState.committedLog
            unfold post
            rw [Consensus.Proofs.Ledger.NodeState.recordCommit_log,
              Consensus.Proofs.Ledger.NodeState.recordCommit_commitIndex,
              List.take_length]
          rw [same] at recent
          obtain ⟨entry, mem, confirmed⟩ := Deadlock.mem_retiredCommittedNodes.mp recent
          rcases List.mem_append.mp mem with old | lastEntry
          · exact (no (Deadlock.mem_retiredCommittedNodes.mpr ⟨entry, old, confirmed⟩)).elim
          · cases List.mem_singleton.mp lastEntry
            exact (CCF.Finset.notMem_empty p confirmed).elim
  have keep : ¬post.isRetiredCommitted p := by
    intro h
    have := Deadlock.Local.latch_of_retired h
    simp [latch] at this
  have advance : (advanceCommit (CCF.Capabilities.record p) ext p).run {} = some (post, {}) := by
    unfold advanceCommit
    rw [full, ite_eq_right (Nat.not_le.mpr ahead)]
    dsimp only
    rw [ite_eq_right keep]
    rfl
  have raw : (Consensus.Model.Node.step (CCF.Capabilities.record p) p base
      (.internal (.append [{ content := .signature }]))).run {} = some (post, {}) := by
    have entry := Recovery.appendEntry_sig_run p base logNe {}
    have enabled : base.role = .primary ∧ ¬base.isRetiredCommitted p ∧
        ([{ content := .signature }] : List AppendEntryInput) ≠ [] :=
      ⟨solo.role, solo.notRetired, List.cons_ne_nil _ _⟩
    simp only [Consensus.Model.Node.step, act, appendBatch, List.foldlM_cons, List.foldlM_nil]
    unfold guard
    rw [ite_eq_left enabled]
    simp [bind, StateT.bind, StateT.run, pure, StateT.pure] at entry ⊢
    rw [entry]
    exact advance
  obtain ⟨actions, mid, run, midP, txs, _, _⟩ := align_signer reach found solo.running
  let aligned := { ps with signingIdentity := ledgerIdentity state.rolloutTxs base.log }
  let ns := { aligned with consensus := post }
  have localSign : Node.step mid.rolloutTxs p aligned .sign = some (ns, {}) := by
    have same : aligned.signingIdentity = ledgerIdentity mid.rolloutTxs aligned.consensus.log :=
      txs.symm ▸ rfl
    have live : aligned.lifecycle = .running := solo.running
    change (Consensus.Model.Node.step _ _ aligned.consensus _).run _ = _ at raw
    simp [Node.step, Node.sign, Node.runLocalConsensus, Bind.bind, guard, same, live, pure,
      raw, ns]
  let next := mid.applyNodeStep p ns {}
  have stepped : step mid (.sign p) = some next := stepNode_enabled (input := .sign) midP localSign
  have postLog : post.log = ext.log := Consensus.Proofs.Ledger.NodeState.recordCommit_log ..
  have ci : post.commitIndex = ext.log.length := Consensus.Proofs.Ledger.NodeState.recordCommit_commitIndex ..
  have sameHist : configurationHistory post.log = configurationHistory ps.consensus.log := by
    rw [postLog, hist]
  have leader : post.role = .primary := by
    unfold post Consensus.Model.Node.NodeState.recordCommit at keep ⊢
    dsimp only at keep ⊢
    split at keep <;> rename_i h
    · exact (keep h.2).elim
    · rw [ite_eq_right h]; exact solo.role
  have done : Solo p ns := ⟨solo.running, leader, latch,
    CCF.Finset.Subset.trans (active_shrinks sameHist (ci.symm ▸ Nat.le_of_lt ahead)) solo.active,
    by change p ∈ latestConfigurationMembers (configurationHistory post.log)
       rw [sameHist]; exact solo.trusted⟩
  exact ⟨
    actions ++ [.sign p],
    next,
    ns,
    run.trans (.cons stepped (.nil _)),
    nodeState_applyNodeStep_eq midP,
    done,
    ci.trans (congrArg List.length postLog.symm),
    sameHist,
    ci.symm ▸ Nat.le_of_lt ahead
  ⟩

private def NoPending (cs : Ledger) : Prop :=
  ∀ i,
    cs.commitIndex < i
    → i ≤ cs.log.length
    → isSignatureAt cs.log i = true
    → termAt cs.log i ≠ cs.currentTerm

private theorem no_pending_tx {cs : Ledger} (clean : NoPending cs) (id : ReqID)
    (metadata : TransactionMetadata)
    : NoPending
        { cs with log := cs.log ++ [⟨cs.currentTerm, .transaction id metadata⟩] } := by
  intro i lo hi signed
  simp only [List.length_append, List.length_cons, List.length_nil] at hi
  change cs.commitIndex < i at lo
  have pos : i ≠ 0 := by omega
  by_cases early : i ≤ cs.log.length
  · simp only [isSignatureAt, termAt, entryAt?, pos, ite_false,
      List.getElem?_append_left (by omega : i - 1 < cs.log.length)] at signed ⊢
    have old := clean i lo early
    simp only [isSignatureAt, termAt, entryAt?, pos, ite_false] at old
    exact old signed
  · have eq : i = cs.log.length + 1 := by omega
    simp [isSignatureAt, entryAt?, eq, EntryContent.isSignature] at signed

private def pendingTx (ps : NodeState) (id : ReqID) : NodeState :=
  {
    ps with
      consensus :=
        {
          ps.consensus with
            log := ps.consensus.log ++ [⟨ps.consensus.currentTerm, .transaction id {}⟩]
        }
  }

private theorem append_tx {p : NodeID} {ps : NodeState}
    (running : ps.lifecycle = .running) (role : ps.consensus.role = .primary)
    (notRetired : ¬ps.consensus.isRetiredCommitted p) (clean : NoPending ps.consensus)
    (slot : Nat) (payload : TxPayload)
    : Node.appendRolloutTx p ps (rolloutReqId slot) payload
      = some (pendingTx ps (rolloutReqId slot), { rolloutTx := some payload }) := by
  let id := rolloutReqId slot
  have raw : (Consensus.Model.Node.step (CCF.Capabilities.record p) p ps.consensus
      (.internal (.append [{ content := .transaction id {} }]))).run {} =
      some ((pendingTx ps id).consensus, {}) := by
    have entry := Recovery.appendEntry_tx_run p ps.consensus id {}
    have enabled : ps.consensus.role = .primary ∧ ¬ps.consensus.isRetiredCommitted p ∧
        ([{ content := .transaction id {} }] : List AppendEntryInput) ≠ [] :=
      ⟨role, notRetired, List.cons_ne_nil _ _⟩
    simp only [Consensus.Model.Node.step, act, appendBatch, List.foldlM_cons, List.foldlM_nil]
    unfold guard
    rw [ite_eq_left enabled]
    simp [bind, StateT.bind, StateT.run, pure, StateT.pure] at entry ⊢
    rw [entry]
    exact Recovery.advanceCommit_noop_of_no_term_sig (no_pending_tx clean id {}) {}
  unfold id at raw
  simp [Node.appendRolloutTx, freshOdd, Node.runLocalConsensus, running, guard, Bind.bind, pure, raw]
  rw [← running]
  rfl

private theorem clean_full {cs : Ledger} (full : cs.commitIndex = cs.log.length)
    : NoPending cs :=
  fun _ lo hi => (Nat.not_lt_of_ge hi (full ▸ lo)).elim

private theorem send_ack {config : Config} {state : State} {p : NodeID}
    {ps : NodeState} {key : KeyId} (reach : (transitionSystem config).Reachable state)
    (found : nodeState state p = some ps) (running : ps.lifecycle = .running)
    (phase : (ps.committedView state.rolloutTxs).phase = .distributing key)
    (held : key ∈ ps.heldKeys)
    : stepNode state p .sendAck = some (state, { ackKey := some key }) := by
  have report : Node.sendAck state.rolloutTxs ps = some (ps, { ackKey := some key }) := by
    simp [Node.sendAck, running, phase, held, guard]
  have self : state.updateNode p ps = state := by
    unfold State.updateNode
    have eq : state.nodes.map (fun pair => if pair.1 = p then (p, ps) else pair) = state.nodes := by
      refine (List.map_congr_left (g := id) ?_).trans (List.map_id _)
      intro pair mem
      split
      · rename_i same
        obtain ⟨n, ns⟩ := pair
        change n = p at same
        subst n
        have lookup := found_of_member reach mem
        rw [Option.some.inj (lookup.symm.trans found)]
        rfl
      · rfl
    simp [eq]
  simp [stepNode, found, Node.step, report, State.applyNodeStep, self]

end PqIdentity.Proofs
