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
import all Consensus.Proofs.Liveness.Invariants
import all Consensus.Proofs.Liveness.RunCommit
import all Consensus.Proofs.Liveness.RetireConfirm
import all Consensus.Proofs.SafetyInvariant
import CCF.Proofs.Finset

@[expose] public section

namespace PqIdentity.Proofs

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
  apply Liveness.mem_configurationMembers_iff.mpr
  refine ⟨_, ?_, trusted⟩
  unfold Consensus.Model.Node.NodeState.activeConfigurations activeConfigurations
  have sorted := Deadlock.Configs.history_sorted cs.log
  exact Deadlock.Configs.mem_drop_of_latest sorted (List.getLast_mem ne)
    (fun _ mem _ => Deadlock.Configs.le_getLast sorted ne mem)

private theorem active_configs_shrink {a b : Ledger}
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

private theorem active_shrinks {a b : Ledger}
    (same : configurationHistory b.log = configurationHistory a.log)
    (grows : a.commitIndex ≤ b.commitIndex)
    : b.activeMembers ⊆ a.activeMembers := by
  intro q h
  obtain ⟨c, mem, member⟩ := Liveness.mem_configurationMembers_iff.mp h
  exact Liveness.mem_configurationMembers_iff.mpr
    ⟨c, (active_configs_shrink same grows).mem mem, member⟩

private theorem sign_solo {config : Config} {state : State} {p : NodeID} {ps : NodeState}
    (reach : (transitionSystem config).Reachable state)
    (found : nodeState state p = some ps) (solo : Solo p ps)
    : ∃ actions next ns,
        FixedRun config state actions next
        ∧ nodeState next p = some ns
        ∧ Solo p ns
        ∧ ns.consensus.commitIndex = ns.consensus.log.length
        ∧ ns.heldKeys = ps.heldKeys
        ∧ (configurationHistory ns.consensus.log = configurationHistory ps.consensus.log
            ∧ ps.consensus.commitIndex ≤ ns.consensus.commitIndex)
        ∧ tablesOfLog next.rolloutTxs ns.consensus.log
          = tablesOfLog state.rolloutTxs ps.consensus.log := by
  let _ : Consensus.Proofs.Config.InitialConfiguration := ⟨config.initialConfiguration⟩
  have projected : (p, ps.consensus) ∈ state.toConsensusState.nodes :=
    List.mem_map.mpr ⟨(p, ps), nodeState_member found, rfl⟩
  obtain ⟨_, execution⟩ := Safety.exec_of_reachable (projected_reachable reach)
  have bounds := Liveness.nodeBounds_of_exec execution _ p ps.consensus List.mem_cons_self projected
  have logOk := Liveness.logOK_of_exec execution (List.suffix_refl _) projected
  have retOk := (Liveness.retireStateOK_of_exec execution).1 _ p ps.consensus List.mem_cons_self projected
  have no : p ∉ retiredCommittedNodes ps.consensus.log :=
    fun h => Liveness.not_in_activeMembers_of_retireConfirm (st := ps.consensus) logOk retOk h
      (active_latest solo.trusted)
  let base := ps.consensus
  let sig : Entry := ⟨base.currentTerm, .signature⟩
  let ext := { base with log := base.log ++ [sig] }
  have hist : configurationHistory ext.log = configurationHistory base.log :=
    Liveness.configurationHistory_append_no_cfg _ _ (by simp [sig, EntryContent.metadata])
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
    refine Liveness.highestCommittableIndex_eq_len_of_all_rep ahead
      (by rw [isSignatureAt, last]; rfl) (by rw [termAt, last]; rfl)
      (by rw [hist]; exact nonempty) (fun c mem => bounds.2 c (hist ▸ mem)) ?_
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
    have entry := Liveness.appendEntry_sig_run p base logNe {}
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
  refine ⟨
    actions ++ [.sign p],
    next,
    ns,
    run.trans (.cons stepped (.nil _)),
    nodeState_applyNodeStep_eq midP,
    done,
    ci.trans (congrArg List.length postLog.symm),
    rfl,
    ⟨sameHist, ci.symm ▸ Nat.le_of_lt ahead⟩,
    ?_
  ⟩
  change tablesOfLog next.rolloutTxs post.log = _
  rw [show next.rolloutTxs = state.rolloutTxs from (unchanged_rolloutTxs rfl).trans txs, postLog]
  simp [ext, sig, tablesOfLog, base]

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
    have entry := Liveness.appendEntry_tx_run p ps.consensus id {}
    have enabled : ps.consensus.role = .primary ∧ ¬ps.consensus.isRetiredCommitted p ∧
        ([{ content := .transaction id {} }] : List AppendEntryInput) ≠ [] :=
      ⟨role, notRetired, List.cons_ne_nil _ _⟩
    simp only [Consensus.Model.Node.step, act, appendBatch, List.foldlM_cons, List.foldlM_nil]
    unfold guard
    rw [ite_eq_left enabled]
    simp [bind, StateT.bind, StateT.run, pure, StateT.pure] at entry ⊢
    rw [entry]
    exact Liveness.advanceCommit_noop_of_no_term_sig (no_pending_tx clean id {}) {}
  unfold id at raw
  simp [Node.appendRolloutTx, freshOdd, Node.runLocalConsensus, running, guard, Bind.bind, pure, raw]
  rw [← running]
  rfl

private theorem publish_solo {config : Config} {state : State} {p : NodeID}
    {ps : NodeState} (reach : (transitionSystem config).Reachable state)
    (found : nodeState state p = some ps) (solo : Solo p ps)
    (clean : NoPending ps.consensus) (payload : TxPayload) (action : Action)
    (held : List KeyId) (nonce : Nat)
    (enabled
      : let base := { ps with heldKeys := held, keyNonce := nonce }
        let ns := pendingTx base (rolloutReqId state.rolloutTxs.length)
        step state action = some (state.applyNodeStep p ns { rolloutTx := some payload }))
    : ∃ next ns,
        step state action = some next
        ∧ nodeState next p = some ns
        ∧ Solo p ns
        ∧ NoPending ns.consensus
        ∧ ns.heldKeys = held
        ∧ tablesOfLog next.rolloutTxs ns.consensus.log
          = ((tablesOfLog state.rolloutTxs ps.consensus.log).apply payload).getD
              (tablesOfLog state.rolloutTxs ps.consensus.log) := by
  let base := { ps with heldKeys := held, keyNonce := nonce }
  let ns := pendingTx base (rolloutReqId state.rolloutTxs.length)
  have hist : configurationHistory ns.consensus.log = configurationHistory ps.consensus.log :=
    Liveness.configurationHistory_append_no_cfg _ _ (by simp [EntryContent.metadata])
  have kept : Solo p ns := ⟨solo.running, solo.role, solo.unlatch,
    CCF.Finset.Subset.trans (active_shrinks hist (Nat.le_refl _)) solo.active,
    by rw [hist]; exact solo.trusted⟩
  exact ⟨
    _,
    ns,
    enabled,
    nodeState_applyNodeStep_eq found,
    kept,
    no_pending_tx clean _ _,
    rfl,
    published_tables ((reachable_rollout_slots reach).1 _ _ found)
      ps.consensus.currentTerm payload
  ⟩

private theorem clean_full {cs : Ledger} (full : cs.commitIndex = cs.log.length)
    : NoPending cs :=
  fun _ lo hi => (Nat.not_lt_of_ge hi (full ▸ lo)).elim

private theorem solo_retry {config : Config} {state : State} {p : NodeID} {ps : NodeState}
    (reach : (transitionSystem config).Reachable state)
    (found : nodeState state p = some ps) (solo : Solo p ps)
    (full : ps.consensus.commitIndex = ps.consensus.log.length)
    (inactive : ∀ k, (tablesOfLog state.rolloutTxs ps.consensus.log).phase ≠ .active k)
    : ∃ actions final fs key,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some fs
        ∧ Solo p fs
        ∧ fs.consensus.commitIndex = fs.consensus.log.length
        ∧ key ∈ fs.heldKeys
        ∧ (tablesOfLog final.rolloutTxs fs.consensus.log).phase = .distributing key
        ∧ (tablesOfLog final.rolloutTxs fs.consensus.log).acks = ∅ := by
  let key := (p, ps.keyNonce)
  let tx := TxPayload.commitment key p
  let table := tablesOfLog state.rolloutTxs ps.consensus.log
  have valid
      : table.apply tx = some { table with phase := .distributing key, acks := ∅ } := by
    unfold RolloutTables.apply
    cases phase : table.phase with
    | idle | distributing => rfl
    | active k => exact (inactive k phase).elim
  obtain ⟨mid, ms, first, midP, single, _, held, tables⟩ :=
    publish_solo reach found solo (clean_full full) tx (.commitKey p) (key :: ps.heldKeys)
      (ps.keyNonce + 1) (by
        apply stepNode_enabled (input := .commitKey (rolloutReqId state.rolloutTxs.length)) found
        have trusted : p ∈ (ps.speculativeView state.rolloutTxs).trusted := solo.trusted
        have allowed : ((ps.speculativeView state.rolloutTxs).toRolloutTables.apply
            (.commitment (p, ps.keyNonce) p)).isSome := Option.isSome_iff_exists.mpr ⟨_, valid⟩
        simp only [Node.step, Node.commitKey, guard, trusted, allowed, ite_true, pure_bind]
        exact append_tx (ps := { ps with heldKeys := key :: ps.heldKeys, keyNonce := ps.keyNonce + 1 })
          solo.running solo.role solo.notRetired (clean_full full) _ _)
  have prefixRun : CCF.Execution.Run (transitionSystem config) state [.commitKey p] mid :=
    .cons first (.nil _)
  obtain ⟨actions, final, fs, run, atP, kept, committed, keys, _, log⟩ :=
    sign_solo (Liveness.Run.reachable reach prefixRun) midP single
  rw [tables, valid] at log
  exact ⟨
    _,
    final,
    fs,
    key,
    Liveness.Run.trans prefixRun run.run,
    atP,
    kept,
    committed,
    by rw [keys, held]; exact List.mem_cons_self,
    congrArg RolloutTables.phase log,
    congrArg RolloutTables.acks log
  ⟩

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

private theorem solo_activate {config : Config} {state : State} {p : NodeID}
    {ps : NodeState} {key : KeyId} (reach : (transitionSystem config).Reachable state)
    (found : nodeState state p = some ps) (solo : Solo p ps)
    (full : ps.consensus.commitIndex = ps.consensus.log.length) (held : key ∈ ps.heldKeys)
    (phase : (tablesOfLog state.rolloutTxs ps.consensus.log).phase = .distributing key)
    (empty : (tablesOfLog state.rolloutTxs ps.consensus.log).acks = ∅)
    : ∃ actions final fs,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some fs
        ∧ Solo p fs
        ∧ (committedView final p).phase = .active key := by
  let table := tablesOfLog state.rolloutTxs ps.consensus.log
  have valid : table.apply (.ack p key) = some { table with acks := insert p table.acks } := by
    change table.phase = _ at phase
    simp [RolloutTables.apply, phase, guard]
  have localPhase : (ps.committedView state.rolloutTxs).phase = .distributing key := by
    rw [Node.NodeState.committedView, Consensus.Model.Node.NodeState.committedLog, full, List.take_length]
    exact phase
  have ack := send_ack reach found solo.running localPhase held
  obtain ⟨mid, ms, first, midP, kept, clean, keys, tables⟩ :=
    publish_solo reach found solo (clean_full full) (.ack p key) (.ack p p) ps.heldKeys ps.keyNonce
      (by
        simp only [step, ack]
        apply stepNode_enabled (input := .recordAck p key (rolloutReqId state.rolloutTxs.length)) found
        have enabled : ps.consensus.role = .primary ∧
            (ps.speculativeView state.rolloutTxs).phase = .distributing key ∧
            p ∈ (ps.speculativeView state.rolloutTxs).trusted ∧
            p ∉ (ps.speculativeView state.rolloutTxs).acks :=
          ⟨solo.role, phase, solo.trusted, by
            change p ∉ (tablesOfLog state.rolloutTxs ps.consensus.log).acks
            rw [empty]; exact CCF.Finset.notMem_empty _⟩
        simp only [Node.step, Node.recordAck, guard, enabled]
        exact append_tx solo.running solo.role solo.notRetired (clean_full full) _ _)
  rw [valid] at tables
  have prefixRun : CCF.Execution.Run (transitionSystem config) state [.ack p p] mid := .cons first (.nil _)
  have midReach := Liveness.Run.reachable reach prefixRun
  have distributing : (tablesOfLog mid.rolloutTxs ms.consensus.log).phase = .distributing key :=
    (congrArg RolloutTables.phase tables).trans phase
  have all : ms.consensus.activeMembers ⊆ (ms.speculativeView mid.rolloutTxs).acks := by
    intro n mem
    have eq := CCF.Finset.mem_singleton.mp (kept.active mem)
    change n ∈ (tablesOfLog mid.rolloutTxs ms.consensus.log).acks
    rw [tables, eq]
    exact CCF.Finset.mem_insert.mpr (.inl rfl)
  obtain ⟨next, ns, second, nextP, single, _, _, active⟩ :=
    publish_solo midReach midP kept clean (.activation key) (.writeActivation p) ms.heldKeys ms.keyNonce
      (by
        apply stepNode_enabled (input := .writeActivation (rolloutReqId mid.rolloutTxs.length)) midP
        have phase' : (ms.speculativeView mid.rolloutTxs).phase = .distributing key := distributing
        have enabled : key ∈ ms.heldKeys ∧ ms.consensus.role = .primary ∧
            p ∈ (ms.speculativeView mid.rolloutTxs).trusted ∧
            ms.consensus.activeMembers ⊆ (ms.speculativeView mid.rolloutTxs).acks :=
          ⟨keys.symm ▸ held, kept.role, kept.trusted, all⟩
        simp only [Node.step, Node.writeActivation, phase', guard, enabled]
        exact append_tx kept.running kept.role kept.notRetired clean _ _)
  have both : CCF.Execution.Run (transitionSystem config) state [.ack p p, .writeActivation p] next :=
    .cons first (.cons second (.nil _))
  obtain ⟨tail, final, fs, run, finalP, finalSolo, committed, _, _, log⟩ :=
    sign_solo (Liveness.Run.reachable reach both) nextP single
  refine ⟨_, final, fs, Liveness.Run.trans both run.run, finalP, finalSolo, ?_⟩
  rw [committedView_found finalP, Node.NodeState.committedView,
    Consensus.Model.Node.NodeState.committedLog, committed, List.take_length]
  change (tablesOfLog final.rolloutTxs fs.consensus.log).phase = _
  rw [log, active]
  simp [RolloutTables.apply, distributing, guard]

/-- A primary that is the only remaining member can complete any rollout.
Sign first to commit a speculative activation; otherwise start a fresh key,
acknowledge it locally, activate, and run the serving hook. -/
theorem solo_activation_recoverable {config : Config} {state : State} {p : NodeID}
    {ps : NodeState} (reach : (transitionSystem config).Reachable state)
    (found : nodeState state p = some ps) (running : ps.lifecycle = .running)
    (role : ps.consensus.role = .primary)
    (notRetired : ¬ps.consensus.isRetiredCommitted p)
    (only : ps.consensus.activeMembers ⊆ {p})
    (trusted : p ∈ latestConfigurationMembers (configurationHistory ps.consensus.log))
    : ∃ actions final fs key,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some fs
        ∧ fs.lifecycle = .running
        ∧ (committedView final p).phase = .active key
        ∧ ∀ node ∈ fs.consensus.activeMembers,
            nodeLifecycle final node = some .running
            ∧ key ∈ nodeHeldKeys final node
            ∧ nodeServingIdentity final node = some (.joint key) := by
  have latch := Liveness.retiredCommittedIndex_none_of_not_retired (projected_reachable reach)
    (List.mem_map.mpr ⟨(p, ps), nodeState_member found, rfl⟩) notRetired
  obtain ⟨first, mid, ms, run, midP, single, committed, _, _, _⟩ :=
    sign_solo reach found ⟨running, role, latch, only, trusted⟩
  have midReach := run.reachable reach
  have ready : ∃ actions next ns key,
      CCF.Execution.Run (transitionSystem config) mid actions next ∧
      nodeState next p = some ns ∧ Solo p ns ∧ (committedView next p).phase = .active key := by
    by_cases already : ∃ key, (tablesOfLog mid.rolloutTxs ms.consensus.log).phase = .active key
    · obtain ⟨key, active⟩ := already
      refine ⟨[], mid, ms, key, .nil _, midP, single, ?_⟩
      rw [committedView_found midP, Node.NodeState.committedView,
        Consensus.Model.Node.NodeState.committedLog, committed, List.take_length]
      exact active
    obtain ⟨front, after, ns, key, retry, atP, solo, full, held, phase, empty⟩ :=
      solo_retry midReach midP single committed (fun key h => already ⟨key, h⟩)
    obtain ⟨tail, next, fs, activate, hit, kept, done⟩ :=
      solo_activate (Liveness.Run.reachable midReach retry) atP solo full held phase empty
    exact ⟨_, next, fs, key, Liveness.Run.trans retry activate, hit, kept, done⟩
  obtain ⟨actions, next, ns, key, post, nextP, solo, active⟩ := ready
  obtain ⟨tail, final, fs, serving, result⟩ :=
    finish_committed_activation (Liveness.Run.reachable midReach post) nextP solo.running active
      (fun n mem => by
        have eq := CCF.Finset.mem_singleton.mp (solo.active mem)
        subst n
        exact ⟨by simp [nodeLifecycle, nextP, solo.running], active⟩)
  exact ⟨
    _,
    final,
    fs,
    key,
    Liveness.Run.trans run.run (Liveness.Run.trans post serving),
    result
  ⟩

end PqIdentity.Proofs
