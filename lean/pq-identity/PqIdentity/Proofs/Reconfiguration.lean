module

public import PqIdentity.Properties.Recoverability
public import CCF.Execution

import all PqIdentity.Proofs.ActivationCustody
import all PqIdentity.Proofs.Election
import PqIdentity.Proofs.FreshCampaign
import PqIdentity.Proofs.Forward
import all PqIdentity.Proofs.LiveQuorum
import PqIdentity.Proofs.Projection
import all PqIdentity.Proofs.QuorumCommit
import PqIdentity.Proofs.Replication
import all PqIdentity.Proofs.PrimarySteps
import PqIdentity.Proofs.Steps
import all Consensus.Proofs.Deadlock
import all Consensus.Proofs.Direct
import all PqIdentity.Proofs.Consensus.Bounds
import all PqIdentity.Proofs.Consensus.Replication
import all PqIdentity.Proofs.Consensus.Retirement
import all PqIdentity.Proofs.Consensus.Membership
import all Consensus.Proofs.SafetyInvariant
import CCF.Proofs.Finset

@[expose] public section

namespace PqIdentity.Proofs

open Model Properties
open Model.Node (NodeState)
open Consensus.Model.Node hiding NodeID NodeState step
open Consensus.Proofs

private abbrev CS := Consensus.Model.Node.NodeState

private def latest (cs : CS) := latestConfigurationMembers (configurationHistory cs.log)

private theorem last_config {cs : CS} (ne : configurationHistory cs.log ≠ [])
    : (configurationHistory cs.log).getLast ne ∈ cs.activeConfigurations := by
  have sorted := Deadlock.Configs.history_sorted cs.log
  exact Deadlock.Configs.mem_drop_of_latest sorted (List.getLast_mem ne)
    (fun _ mem _ => Deadlock.Configs.le_getLast sorted ne mem)

private theorem active_unlatched {config : Config} {state : State} {p : NodeID}
    {ps : NodeState} (reach : (transitionSystem config).Reachable state)
    (found : nodeState state p = some ps) (member : p ∈ ps.consensus.activeMembers)
    : ¬ps.consensus.isRetiredCommitted p := by
  let _ : Consensus.Proofs.Config.InitialConfiguration := ⟨config.initialConfiguration⟩
  have projected : (p, ps.consensus) ∈ state.toConsensusState.nodes :=
    List.mem_map.mpr ⟨(p, ps), nodeState_member found, rfl⟩
  obtain ⟨_, execution⟩ := Safety.exec_of_reachable (projected_reachable reach)
  have loc := Direct.NodeInvariant.reachable Deadlock.Local.loc_invariant
    (projected_reachable reach) p ps.consensus projected
  have logOk := Recovery.logOK_of_exec execution (List.suffix_refl _) projected
  have retOk := (Recovery.retireStateOK_of_exec execution).1 _ p ps.consensus List.mem_cons_self projected
  intro retired
  exact Recovery.not_in_activeMembers_of_retireConfirm (st := ps.consensus) logOk retOk
    (Recovery.retiredCommittedNodes_mono (List.take_prefix _ _)
      (loc.1 (Deadlock.Local.latch_of_retired retired))) member

private def Peers (state : State) (p : NodeID) (cs : CS) : Prop :=
  ∀ q qs,
    q ≠ p
    → nodeState state q = some qs
    → cs.matchIndex q = 0
      ∧ qs.consensus.commitIndex ≤ cs.sentIndex q
      ∧ cs.sentIndex q ≤ cs.log.length
      ∧ (qs.consensus.currentTerm < cs.currentTerm
          ∨ (qs.consensus.currentTerm = cs.currentTerm
              ∧ qs.consensus.isNewFollower = true))
      ∧ qs.consensus.committedLog <+: cs.log
      ∧ ∀ e ∈ qs.consensus.log, e.term < cs.currentTerm

private structure Plan (state : State) (p q : NodeID) (ps : NodeState)
    (voters : CCF.Finset NodeID)
    : Prop where
  found : nodeState state p = some ps
  running : ps.lifecycle = .running
  role : ps.consensus.role = .primary
  latch : ps.consensus.retiredCommittedIndex = none
  peers : Peers state p ps.consensus
  quorum : hasQuorum ps.consensus.activeConfigurations voters
  alive : ∀ n ∈ voters, ∃ ns, nodeState state n = some ns ∧ ns.lifecycle = .running
  chosen : q ∈ voters
  trusted : q ∈ latest ps.consensus

private theorem Plan.notRetired {state : State} {p q : NodeID} {ps : NodeState}
    {voters : CCF.Finset NodeID} (plan : Plan state p q ps voters)
    : ¬ps.consensus.isRetiredCommitted p := by
  intro h
  have := Deadlock.Local.latch_of_retired h
  simp [plan.latch] at this

private theorem Plan.extend {state next : State} {p q : NodeID} {ps ns : NodeState}
    {voters : CCF.Finset NodeID} (plan : Plan state p q ps voters)
    (atP : nodeState next p = some ns) (running : ns.lifecycle = .running)
    (others : ∀ n, n ≠ p → nodeState next n = nodeState state n) (extra : List Entry)
    (eq : ns.consensus = { ps.consensus with log := ps.consensus.log ++ extra })
    (quorum : hasQuorum ns.consensus.activeConfigurations voters)
    (trusted : q ∈ latest ns.consensus)
    : Plan next p q ns voters := by
  refine ⟨
    atP,
    running,
    by rw [eq]; exact plan.role,
    by rw [eq]; exact plan.latch,
    ?_,
    quorum,
    ?_,
    plan.chosen,
    trusted
  ⟩
  · intro n vs ne found
    rw [others n ne] at found
    obtain ⟨zero, lo, hi, term, pref, terms⟩ := plan.peers n vs ne found
    rw [eq]
    exact ⟨zero, lo, Nat.le_trans hi (List.prefix_append _ _).length_le, term,
      pref.trans (List.prefix_append _ _), terms⟩
  · intro n voter
    by_cases self : n = p
    · subst n; exact ⟨ns, atP, running⟩
    · rw [others n self]; exact plan.alive n voter

private theorem Plan.ordinary {state next : State} {p q : NodeID} {ps ns : NodeState}
    {voters : CCF.Finset NodeID} (plan : Plan state p q ps voters)
    (atP : nodeState next p = some ns) (running : ns.lifecycle = .running)
    (others : ∀ n, n ≠ p → nodeState next n = nodeState state n) (entry : Entry)
    (eq : ns.consensus = { ps.consensus with log := ps.consensus.log ++ [entry] })
    (ordinary : entry.content.metadata.configuration = none)
    : Plan next p q ns voters := by
  have history : configurationHistory ns.consensus.log = configurationHistory ps.consensus.log := by
    rw [eq]
    exact Recovery.configurationHistory_append_no_cfg _ _ (by simpa using ordinary)
  apply plan.extend atP running others [entry] eq
  · unfold Consensus.Model.Node.NodeState.activeConfigurations activeConfigurations
    rw [history]
    have ci : ns.consensus.commitIndex = ps.consensus.commitIndex := by rw [eq]
    rw [ci]
    exact plan.quorum
  · unfold latest; rw [history]; exact plan.trusted

open Classical in
private theorem live_member {state : State} {p : NodeID} {ps : NodeState}
    (quorum : QuorumLive state) (found : nodeState state p = some ps)
    {c : Configuration} (active : c ∈ ps.consensus.activeConfigurations)
    : ∃ q, q ∈ c.nodes ∧ Live state q := by
  have majority := quorum.2 p ps (nodeState_member found) c active
  have pos : 0 < (c.nodes.filter (Live state)).card := by
    change c.nodes.card < 2 * (c.nodes.filter (Live state)).card at majority
    omega
  obtain ⟨q, member⟩ := List.exists_mem_of_length_pos pos
  exact ⟨q, CCF.Finset.mem_filter.mp (show q ∈ c.nodes.filter (Live state) from member)⟩

private theorem choose_target {config : Config} {state : State} {p : NodeID}
    {ps : NodeState} (reach : (transitionSystem config).Reachable state)
    (found : nodeState state p = some ps) (live : Live state p)
    (quorum : QuorumLive state)
    : ∃ q, q ∈ latest ps.consensus ∧ Live state q := by
  obtain ⟨cfg, mem⟩ := List.exists_mem_of_ne_nil _ (live_has_signed_configuration reach found live)
  have hist := (Safety.activeConfigurations_sublist _ _).mem (List.mem_filter.mp mem).1
  have ne := List.ne_nil_of_mem hist
  rw [latest, Deadlock.Configs.latest_eq ne]
  exact live_member quorum found (last_config ne)

open Classical in
private theorem make_plan {config : Config} {state : State} {p q : NodeID}
    {ps : NodeState} (reach : (transitionSystem config).Reachable state)
    (found : nodeState state p = some ps) (role : ps.consensus.role = .primary)
    (live : Live state p) (quorum : QuorumLive state) (peers : Peers state p ps.consensus)
    (trusted : q ∈ latest ps.consensus) (alive : Live state q)
    : ∃ voters, Plan state p q ps voters := by
  let voters := ps.consensus.activeMembers.filter (Live state)
  obtain ⟨before, lookup, running, _, retired⟩ := live
  have eq := Option.some.inj (lookup.symm.trans found)
  subst before
  have latch := Recovery.retiredCommittedIndex_none_of_not_retired (projected_reachable reach)
    (List.mem_map.mpr ⟨(p, ps), nodeState_member found, rfl⟩) retired
  refine ⟨voters, found, running, role, latch, peers, ?_, ?_,
    CCF.Finset.mem_filter.mpr ⟨active_latest trusted, alive⟩, trusted⟩
  · obtain ⟨cfg, mem, _⟩ := Recovery.mem_configurationMembers_iff.mp
      (active_latest (cs := ps.consensus) trusted)
    refine ⟨List.ne_nil_of_mem mem, List.all_eq_true.mpr ?_⟩
    intro c member
    have inter : voters ∩ c.nodes = c.nodes.filter (Live state) := by
      apply CCF.Finset.ext
      intro n
      simp only [voters, CCF.Finset.mem_inter, CCF.Finset.mem_filter]
      exact ⟨fun h => ⟨h.2, h.1.2⟩,
        fun h => ⟨⟨Recovery.mem_configurationMembers_iff.mpr ⟨c, member, h.1⟩, h.2⟩, h.1⟩⟩
    simp only [decide_eq_true_eq, hasConfigurationMajority, inter]
    simpa only [Nat.mul_comm 2] using quorum.2 p ps (nodeState_member found) c member
  · intro n mem
    obtain ⟨ns, atN, runs, _⟩ := (CCF.Finset.mem_filter.mp mem).2
    exact ⟨ns, atN, runs⟩

private theorem shrink {config : Config} {state : State} {p q : NodeID} {ps : NodeState}
    {voters : CCF.Finset NodeID}
    (reach : (transitionSystem config).Reachable state) (plan : Plan state p q ps voters)
    (clean : NoPending ps.consensus)
    : ∃ actions next ns,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ Plan next p q ns voters
        ∧ NoPending ns.consensus
        ∧ latest ns.consensus = {q} := by
  by_cases single : latest ps.consensus = {q}
  · exact ⟨[], state, ps, .nil _, plan, clean, single⟩
  let metadata : TransactionMetadata := { configuration := some {q} }
  let entry : Entry := ⟨ps.consensus.currentTerm, .transaction 0 metadata⟩
  let cs := { ps.consensus with log := ps.consensus.log ++ [entry] }
  let ns := { ps with consensus := cs }
  let next := state.applyNodeStep p ns {}
  let action : Action := .consensus (.local p (.append [{ content := entry.content }]))
  have legal : ({q} : CCF.Finset NodeID).Nonempty ∧
      ¬({q} : CCF.Finset NodeID) = latestConfigurationMembers (configurationHistory ps.consensus.log) ∧
      CCF.Finset.Disjoint {q} (removedNodes ps.consensus.log) := by
    refine ⟨⟨q, CCF.Finset.mem_singleton.mpr rfl⟩, Ne.symm single, ?_⟩
    intro n member removed
    have eq := CCF.Finset.mem_singleton.mp member
    subst n
    exact (CCF.Finset.mem_sdiff.mp removed).2 plan.trusted
  have added : (({q} : CCF.Finset NodeID) \ eligiblePeers ps.consensus p).erase p = ∅ := by
    apply CCF.Finset.ext
    intro n
    refine ⟨fun mem => ?_, fun h => (CCF.Finset.notMem_empty _ h).elim⟩
    obtain ⟨ne, rest⟩ := CCF.Finset.mem_erase.mp mem
    obtain ⟨singleton, missing⟩ := CCF.Finset.mem_sdiff.mp rest
    have eq := CCF.Finset.mem_singleton.mp singleton
    subst n
    exact (missing (CCF.Finset.mem_erase.mpr ⟨ne, CCF.Finset.mem_union.mpr
      (.inl (active_latest plan.trusted))⟩)).elim
  have append : (appendEntry (CCF.Capabilities.record p) p ps.consensus entry.content).run {} =
      some (cs, {}) := by
    have no : ¬metadata.retirementConfirmations.Nonempty :=
      fun ⟨n, mem⟩ => CCF.Finset.notMem_empty n mem
    unfold appendEntry
    simp only [entry, EntryContent.isSignature, EntryContent.metadata, Bool.false_eq_true,
      ite_false, no, pure_bind]
    unfold metadata guard
    simp only [legal, added, CCF.Finset.notMem_empty, ite_false]
    rfl
  have safe : NoPending cs := no_pending_tx clean 0 metadata
  have raw : (Consensus.Model.Node.step (CCF.Capabilities.record p) p ps.consensus
      (.internal (.append [{ content := entry.content }]))).run {} = some (cs, {}) := by
    have enabled : ps.consensus.role = .primary ∧ ¬ps.consensus.isRetiredCommitted p ∧
        ([{ content := entry.content }] : List AppendEntryInput) ≠ [] :=
      ⟨plan.role, plan.notRetired, List.cons_ne_nil _ _⟩
    simp only [Consensus.Model.Node.step, act, appendBatch, List.foldlM_cons, List.foldlM_nil]
    unfold guard
    rw [ite_eq_left enabled]
    simp [bind, StateT.bind, StateT.run, pure, StateT.pure] at append ⊢
    rw [append]
    exact Recovery.advanceCommit_noop_of_no_term_sig safe {}
  have ran : step state action = some next :=
    stepNode_enabled (input := .consensus (.internal (.append [{ content := entry.content }])))
      plan.found (consensus_result (txs := state.rolloutTxs) plan.running rfl raw)
  let last : Configuration := ⟨ps.consensus.log.length + 1, {q}⟩
  have history : configurationHistory cs.log = configurationHistory ps.consensus.log ++ [last] := by
    simp [configurationHistory, cs, List.zipIdx_append, entry, EntryContent.metadata, metadata, last,
      Nat.add_comm]
  have trusted : latest cs = {q} := by simp [latest, history, latestConfigurationMembers, last]
  have active : cs.activeConfigurations = ps.consensus.activeConfigurations ++ [last] := by
    have outside : ¬last.index ≤ ps.consensus.commitIndex :=
      Nat.not_le.mpr (Nat.lt_succ_of_le (commit_frontier reach plan.found).1)
    unfold Consensus.Model.Node.NodeState.activeConfigurations activeConfigurations
    rw [history]
    have eq : cs.commitIndex = ps.consensus.commitIndex := rfl
    simp only [eq, List.filter_append, List.filter_cons, outside, decide_false, Bool.false_eq_true, ite_false,
      List.filter_nil, List.append_nil]
    apply List.drop_append_of_le_length
    exact Nat.le_trans (Nat.sub_le ..) (List.length_filter_le ..)
  have quorum : hasQuorum cs.activeConfigurations voters := by
    rw [active]
    have ok : voters ∩ last.nodes = {q} := by
      apply CCF.Finset.ext
      intro n
      simp only [last, CCF.Finset.mem_inter, CCF.Finset.mem_singleton]
      exact ⟨And.right, fun eq => ⟨eq.symm ▸ plan.chosen, eq⟩⟩
    have maj : hasConfigurationMajority voters last := by
      rw [hasConfigurationMajority, ok]
      exact Nat.lt_succ_self 1
    refine ⟨by simp, List.all_eq_true.mpr ?_⟩
    intro c mem
    rcases List.mem_append.mp mem with old | new
    · exact List.all_eq_true.mp plan.quorum.2 _ old
    · rw [List.mem_singleton.mp new]; exact decide_eq_true maj
  have nextP : nodeState next p = some ns := nodeState_applyNodeStep_eq plan.found
  exact ⟨
    [action],
    next,
    ns,
    .cons ran (.nil _),
    plan.extend nextP plan.running (fun _ ne => nodeState_applyNodeStep_ne ne) [entry] rfl
      quorum
      (by change q ∈ latest cs; rw [trusted]; exact CCF.Finset.mem_singleton.mpr rfl),
    safe,
    trusted
  ⟩

private theorem attest {config : Config} {state : State} {p q : NodeID} {ps : NodeState}
    {voters : CCF.Finset NodeID}
    (reach : (transitionSystem config).Reachable state) (plan : Plan state p q ps voters)
    (clean : NoPending ps.consensus) (single : latest ps.consensus = {q})
    : ∃ next ns,
        step state (.setAttestationPolicy p ps.consensus.activeMembers) = some next
        ∧ Plan next p q ns voters
        ∧ NoPending ns.consensus
        ∧ latest ns.consensus = {q}
        ∧ ∀ n ∈ ns.consensus.activeMembers,
            (ns.speculativeView next.rolloutTxs).validAttestation n = true := by
  let members := ps.consensus.activeMembers
  let payload := TxPayload.attestationPolicy members
  let id := rolloutReqId state.rolloutTxs.length
  let ns := pendingTx ps id
  let next := state.applyNodeStep p ns { rolloutTx := some payload }
  have valid (t : RolloutTables) : t.apply payload = some { t with attested := some members } := by
    unfold RolloutTables.apply
    cases t.phase <;> rfl
  have ran : step state (.setAttestationPolicy p members) = some next := by
    apply stepNode_enabled (input := .setAttestationPolicy id members) plan.found
    have enabled : ps.consensus.activeMembers ⊆ members := CCF.Finset.Subset.refl _
    change Node.setAttestationPolicy state.rolloutTxs p ps id members = _
    unfold Node.setAttestationPolicy guard
    rw [ite_eq_left enabled]
    simp only [pure_bind]
    rw [valid, ite_eq_left (by rfl)]
    exact append_tx plan.running plan.role plan.notRetired clean _ _
  have atP : nodeState next p = some ns := nodeState_applyNodeStep_eq plan.found
  let entry : Entry := ⟨ps.consensus.currentTerm, .transaction id {}⟩
  have history : configurationHistory ns.consensus.log = configurationHistory ps.consensus.log :=
    Recovery.configurationHistory_append_no_cfg _ _ (by simp [EntryContent.metadata])
  refine ⟨
    next,
    ns,
    ran,
    plan.ordinary atP plan.running (fun _ ne => nodeState_applyNodeStep_ne ne)
      entry rfl rfl,
    no_pending_tx clean _ _,
    by rw [latest, history]; exact single,
    ?_
  ⟩
  intro n mem
  have active := active_shrinks (b := ns.consensus) (a := ps.consensus) history (Nat.le_refl _) mem
  have tables : tablesOfLog next.rolloutTxs ns.consensus.log =
      ((tablesOfLog state.rolloutTxs ps.consensus.log).apply payload).getD
        (tablesOfLog state.rolloutTxs ps.consensus.log) :=
    published_tables ((reachable_rollout_slots reach).1 _ _ plan.found) ps.consensus.currentTerm payload
  change (tablesOfLog next.rolloutTxs ns.consensus.log).validAttestation n = true
  rw [tables, valid]
  exact decide_eq_true (show n ∈ members from active)

private def SoloReached (state : State) (p : NodeID) : Prop :=
  StableConfiguration state {p} ∧ Live state p

private theorem solo_of_commit {config : Config} {state : State} {p : NodeID}
    {ps : NodeState} (reach : (transitionSystem config).Reachable state)
    (found : nodeState state p = some ps) (running : ps.lifecycle = .running)
    (full : ps.consensus.commitIndex = ps.consensus.log.length)
    (single : latest ps.consensus = {p})
    : SoloReached state p := by
  have trusted : p ∈ latest ps.consensus := by rw [single]; exact CCF.Finset.mem_singleton.mpr rfl
  have notRetired := active_unlatched reach found (active_latest trusted)
  have ne : configurationHistory ps.consensus.log ≠ [] := by
    intro eq
    simp [latest, latestConfigurationMembers, eq] at trusted
  have all : ((configurationHistory ps.consensus.log).filter fun c =>
      decide (c.index ≤ ps.consensus.commitIndex)) = configurationHistory ps.consensus.log :=
    List.filter_eq_self.mpr fun c mem => decide_eq_true (full.symm ▸ (Deadlock.Configs.index_bounds mem).2)
  have last {xs : List Configuration} (h : xs ≠ []) :
      xs.drop (xs.length - 1) = [xs.getLast h] := by
    calc
      _ = (xs.dropLast ++ [xs.getLast h]).drop xs.dropLast.length := by
        rw [List.dropLast_concat_getLast h, List.length_dropLast]
      _ = _ := List.drop_left
  let c := (configurationHistory ps.consensus.log).getLast ne
  have nodes : c.nodes = {p} := (Deadlock.Configs.latest_eq ne).symm.trans single
  have active : ps.consensus.activeConfigurations = [c] := by
    unfold Consensus.Model.Node.NodeState.activeConfigurations activeConfigurations
    dsimp only
    rw [all, last ne]
  have committed : c.index ≤ ps.consensus.commitIndex := by
    rw [full]
    exact (Deadlock.Configs.index_bounds (List.getLast_mem ne)).2
  refine ⟨⟨⟨p, CCF.Finset.mem_singleton.mpr rfl⟩, c, nodes, ?_⟩,
    ps, found, running, .inl ?_, notRetired⟩
  · intro n h
    rw [CCF.Finset.mem_singleton.mp h]
    exact ⟨ps, found, active, committed⟩
  · apply Recovery.mem_configurationMembers_iff.mpr
    exact ⟨c, List.mem_filter.mpr ⟨by rw [active]; exact List.mem_cons_self,
      decide_eq_true (Nat.le_trans committed (commit_le_signature (commit_frontier reach found)))⟩,
      by rw [nodes]; exact CCF.Finset.mem_singleton.mpr rfl⟩

private structure Signed (state : State) (p q : NodeID) (ps : NodeState)
    (voters : CCF.Finset NodeID)
    : Prop
    extends Plan state p q ps voters where
  single : latest ps.consensus = {q}
  attested
    : ∀ n ∈ ps.consensus.activeMembers,
        (ps.speculativeView state.rolloutTxs).validAttestation n = true
  last
    : entryAt? ps.consensus.log ps.consensus.log.length
      = some ⟨ps.consensus.currentTerm, .signature⟩
  ahead : ps.consensus.commitIndex < ps.consensus.log.length
  only : OnlyTail ps.consensus
  stable : highestCommittableIndex ps.consensus p = ps.consensus.commitIndex

private theorem perform_sign {config : Config} {state : State} {p : NodeID}
    {ps : NodeState} (reach : (transitionSystem config).Reachable state)
    (found : nodeState state p = some ps) (running : ps.lifecycle = .running)
    (role : ps.consensus.role = .primary)
    (notRetired : ¬ps.consensus.isRetiredCommitted p) (logNe : ps.consensus.log ≠ [])
    (clean : NoPending ps.consensus)
    : let sig : Entry := ⟨ps.consensus.currentTerm, .signature⟩
      let ext := { ps.consensus with log := ps.consensus.log ++ [sig] }
      ∃ actions next ns,
        FixedRun config state actions next
        ∧ nodeState next p = some ns
        ∧ ns.lifecycle = .running
        ∧ next.rolloutTxs = state.rolloutTxs
        ∧ (∀ n, n ≠ p → nodeState next n = nodeState state n)
        ∧ ext.commitIndex < ext.log.length
        ∧ entryAt? ext.log ext.log.length = some sig
        ∧ OnlyTail ext
        ∧ ((ns.consensus = ext ∧ highestCommittableIndex ext p = ext.commitIndex)
            ∨ (ns.consensus = ext.recordCommit p ext.log.length
                ∧ highestCommittableIndex ext p = ext.log.length)) := by
  let base := ps.consensus
  let sig : Entry := ⟨base.currentTerm, .signature⟩
  let ext := { base with log := base.log ++ [sig] }
  have ahead : ext.commitIndex < ext.log.length := by
    simpa [ext, base] using Nat.lt_succ_of_le (commit_frontier reach found).1
  have last : entryAt? ext.log ext.log.length = some sig := by simp [entryAt?, ext]
  have only : OnlyTail ext := by
    intro i lo hi signed
    have early : i ≤ base.log.length := by simp [ext] at hi; omega
    have same : entryAt? ext.log i = entryAt? base.log i := by
      have pos : i ≠ 0 := by omega
      simp only [entryAt?, pos, ite_false, ext, List.getElem?_append_left (by omega : i - 1 < base.log.length)]
    rw [isSignatureAt, same] at signed
    rw [termAt, same]
    exact clean i lo early signed
  obtain ⟨⟨cs, output⟩, advance⟩ := Option.isSome_iff_exists.mp
    (Deadlock.Total.advanceCommit p ext {})
  have raw : (Consensus.Model.Node.step (CCF.Capabilities.record p) p base
      (.internal (.append [{ content := .signature }]))).run {} = some (cs, output) := by
    have entry := Recovery.appendEntry_sig_run p base logNe {}
    have enabled : base.role = .primary ∧ ¬base.isRetiredCommitted p ∧
        ([{ content := .signature }] : List AppendEntryInput) ≠ [] :=
      ⟨role, notRetired, List.cons_ne_nil _ _⟩
    simp only [Consensus.Model.Node.step, act, appendBatch, List.foldlM_cons, List.foldlM_nil]
    unfold guard
    rw [ite_eq_left enabled]
    simp [bind, StateT.bind, StateT.run, pure, StateT.pure] at entry ⊢
    rw [entry]
    exact advance
  obtain ⟨actions, mid, run, midP, txs, _, other⟩ := align_signer reach found running
  let aligned := { ps with signingIdentity := ledgerIdentity state.rolloutTxs base.log }
  let ns := { aligned with consensus := cs }
  let effects : Node.Effects := { outgoing := output.outgoing }
  have localSign : Node.step mid.rolloutTxs p aligned .sign = some (ns, effects) := by
    have same : aligned.signingIdentity = ledgerIdentity mid.rolloutTxs aligned.consensus.log :=
      txs.symm ▸ rfl
    have live : aligned.lifecycle = .running := running
    change (Consensus.Model.Node.step _ _ aligned.consensus _).run _ = _ at raw
    simp [Node.step, Node.sign, Node.runLocalConsensus, Bind.bind, guard, same, live, pure,
      raw, ns, effects]
  let next := mid.applyNodeStep p ns effects
  have stepped : step mid (.sign p) = some next := stepNode_enabled (input := .sign) midP localSign
  have nextP : nodeState next p = some ns := nodeState_applyNodeStep_eq midP
  refine ⟨
    _,
    next,
    ns,
    run.trans (.cons stepped (.nil _)),
    nextP,
    running,
    (unchanged_rolloutTxs rfl).trans txs,
    fun n diff => (nodeState_applyNodeStep_ne diff).trans (other n diff),
    ahead,
    last,
    only,
    ?_
  ⟩
  rcases tail_commit_cases (self := p) only with stable | full
  · unfold advanceCommit at advance
    rw [stable] at advance
    simp [StateT.run, pure, StateT.pure] at advance
    exact .inl ⟨advance.1.symm, stable⟩
  · have eq : cs = ext.recordCommit p ext.log.length := by
      unfold advanceCommit at advance
      rw [full, ite_eq_right (Nat.not_le.mpr ahead)] at advance
      dsimp only at advance
      split at advance
      · simp only [StateT.run_bind, StateT.run_pure] at advance
        change Option.bind _ _ = some (cs, output) at advance
        obtain ⟨_, _, result⟩ := Option.bind_eq_some_iff.mp advance
        exact (congrArg Prod.fst (Option.some.inj result)).symm
      · exact (congrArg Prod.fst (Option.some.inj advance)).symm
    exact .inr ⟨eq, full⟩

private theorem sign_plan {config : Config} {state : State} {p q : NodeID}
    {ps : NodeState} {voters : CCF.Finset NodeID}
    (reach : (transitionSystem config).Reachable state) (plan : Plan state p q ps voters)
    (clean : NoPending ps.consensus) (single : latest ps.consensus = {q})
    (attested
      : ∀ n ∈ ps.consensus.activeMembers,
          (ps.speculativeView state.rolloutTxs).validAttestation n = true)
    : ∃ actions next,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ (SoloReached next q ∨ ∃ ns, Signed next p q ns voters) := by
  let base := ps.consensus
  let sig : Entry := ⟨base.currentTerm, .signature⟩
  let ext := { base with log := base.log ++ [sig] }
  have hist : configurationHistory ext.log = configurationHistory base.log :=
    Recovery.configurationHistory_append_no_cfg _ _ (by simp [sig, EntryContent.metadata])
  have alone : latest ext = {q} := by rw [latest, hist]; exact single
  have ne : configurationHistory base.log ≠ [] := by
    intro eq
    have h : q ∈ latest base := plan.trusted
    simp [latest, eq, latestConfigurationMembers] at h
  have logNe : base.log ≠ [] := fun eq => ne (by simp [configurationHistory, eq])
  obtain ⟨_, next, ns, trace, nextP, running, store, other, ahead, last, only, result⟩ :=
    perform_sign reach plan.found plan.running plan.role plan.notRetired logNe clean
  have whole := trace.run
  refine ⟨_, next, whole, ?_⟩
  rcases result with ⟨eq, stable⟩ | result
  · have extended := plan.ordinary nextP running other sig eq rfl
    refine .inr
      ⟨
        ns,
        extended,
        eq.symm ▸ alone,
        ?_,
        ?_,
        eq.symm ▸ ahead,
        eq.symm ▸ only,
        eq.symm ▸ stable
      ⟩
    · intro n member
      rw [eq] at member
      have was := active_shrinks (a := base) (b := ext) hist (Nat.le_refl _) member
      change (tablesOfLog next.rolloutTxs ns.consensus.log).validAttestation n = true
      rw [store, eq]
      simpa [ext, sig, tablesOfLog, base]
        using (show (tablesOfLog state.rolloutTxs base.log).validAttestation n = true
                from attested n was)
    · rw [eq]; exact last
  · obtain ⟨eq, full⟩ := result
    have self : q = p := by
      by_cases eq : q = p
      · exact eq
      obtain ⟨qs, atQ, _⟩ := plan.alive q plan.chosen
      have zero : ext.matchIndex q = 0 := (plan.peers q qs eq atQ).1
      rw [tail_commit_eq only] at full
      split at full
      · rename_i ok
        have nonempty : configurationHistory ext.log ≠ [] := hist.symm ▸ ne
        have vote := List.all_eq_true.mp ok.2.2.2.2 _ (last_config (cs := ext) nonempty)
        have latestEq : ((configurationHistory ext.log).getLast nonempty).nodes = {q} :=
          (Deadlock.Configs.latest_eq nonempty).symm.trans alone
        simp only [decide_eq_true_eq, hasConfigurationMajority, latestEq] at vote
        have none : (ext.activeMembers.filter fun n => n = p ∨ ext.matchIndex n ≥ ext.log.length)
            ∩ ({q} : CCF.Finset NodeID) = ∅ := by
          apply CCF.Finset.ext
          intro n
          simp only [CCF.Finset.mem_inter, CCF.Finset.mem_filter, CCF.Finset.mem_singleton,
            CCF.Finset.notMem_empty, iff_false]
          rintro ⟨⟨_, bad⟩, rfl⟩
          exact (Nat.not_le_of_gt (Nat.zero_lt_of_lt ahead)) (zero ▸ bad.resolve_left eq)
        rw [none, CCF.Finset.card_empty] at vote
        omega
      · exact (Nat.ne_of_lt ahead full).elim
    subst q
    refine .inl (solo_of_commit (Recovery.Run.reachable reach whole) nextP running ?_ ?_)
    · change ns.consensus.commitIndex = ns.consensus.log.length
      rw [eq, Consensus.Proofs.Ledger.NodeState.recordCommit_log,
        Consensus.Proofs.Ledger.NodeState.recordCommit_commitIndex]
    · change latest ns.consensus = _
      rw [latest, eq, Consensus.Proofs.Ledger.NodeState.recordCommit_log]
      exact alone

private theorem Signed.absent {state : State} {p q : NodeID} {ps : NodeState}
    {voters : CCF.Finset NodeID} (s : Signed state p q ps voters)
    {n : NodeID} {ns : NodeState} (ne : n ≠ p) (atN : nodeState state n = some ns)
    : ¬ps.consensus.log <+: ns.consensus.log := by
  intro pref
  obtain ⟨_, _, _, _, _, old⟩ := s.peers n ns ne atN
  have mem : (⟨ps.consensus.currentTerm, .signature⟩ : Entry) ∈ ps.consensus.log := by
    have pos := Nat.zero_lt_of_lt s.ahead
    have last := s.last
    rw [entryAt?, ite_eq_right (Nat.ne_of_gt pos)] at last
    exact List.mem_of_getElem? last
  exact Nat.lt_irrefl _ (old _ (pref.mem mem))

private theorem commit_self {config : Config} {state : State} {p : NodeID}
    {ps : NodeState} {voters : CCF.Finset NodeID}
    (reach : (transitionSystem config).Reachable state) (s : Signed state p p ps voters)
    : ∃ actions next,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ SoloReached next p := by
  have signed : isSignatureAt ps.consensus.log ps.consensus.log.length = true := by
    rw [isSignatureAt, s.last]; rfl
  have term : termAt ps.consensus.log ps.consensus.log.length = ps.consensus.currentTerm := by
    rw [termAt, s.last]; rfl
  obtain ⟨actions, final, fp, run, found, live, log, ci, _, _⟩ :=
    commit_with_live_quorum reach s.found s.running s.role s.notRetired s.ahead signed term s.only
      s.stable (Recovery.hasQuorum_inter_members s.quorum) CCF.Finset.inter_subset_right
      (fun n mem => by
        obtain ⟨ne, voter⟩ := CCF.Finset.mem_erase.mp mem
        obtain ⟨inside, active⟩ := CCF.Finset.mem_inter.mp voter
        obtain ⟨ns, lookup, alive⟩ := s.alive n inside
        obtain ⟨reset, lo, hi, terms, pref, _⟩ := s.peers n ns ne lookup
        exact ⟨s.attested n active, reset, ns, lookup, alive, lo, hi, terms, pref, s.absent ne lookup⟩)
  exact ⟨
    _,
    final,
    run,
    solo_of_commit
      (Recovery.Run.reachable reach run)
      found live
      (by rw [log]; exact ci)
      (by rw [latest, log]; exact s.single)
  ⟩

private structure Handoff (state : State) (q : NodeID) (qs : NodeState)
    (voters : CCF.Finset NodeID)
    : Prop where
  found : nodeState state q = some qs
  live : qs.lifecycle = .running
  can : canStartElection qs.consensus q
  single : latest qs.consensus = {q}
  chosen : q ∈ voters
  quorum : hasQuorum qs.consensus.activeConfigurations voters
  signed : qs.consensus.signedActiveConfigurations = qs.consensus.activeConfigurations
  full : maxCommittableIndex qs.consensus.log = qs.consensus.log.length
  alive : ∀ n ∈ voters, ∃ ns, nodeState state n = some ns ∧ ns.lifecycle = .running
  peers
    : ∀ n ns,
        n ≠ q
        → nodeState state n = some ns
        → ns.consensus.currentTerm ≤ qs.consensus.currentTerm
          ∧ ns.consensus.committedLog <+: qs.consensus.log
          ∧ voteLogUpToDate ns.consensus (makeRequestVoteRequest qs.consensus)

private theorem deliver_handoff {config : Config} {state : State} {p q : NodeID}
    {ps : NodeState} {voters : CCF.Finset NodeID}
    (reach : (transitionSystem config).Reachable state) (s : Signed state p q ps voters)
    (different : q ≠ p)
    : ∃ actions next qs,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ Handoff next q qs voters := by
  let _ : Consensus.Proofs.Config.InitialConfiguration := ⟨config.initialConfiguration⟩
  obtain ⟨before, oldQ, running⟩ := s.alive q s.chosen
  obtain ⟨reset, lo, hi, terms, pref, _⟩ := s.peers q before different oldQ
  have member := active_latest (cs := ps.consensus) s.trusted
  obtain ⟨actions, next, np, nq, run, nextP, nextQ, liveP, liveQ, update, log, ci, le, _, _, other⟩ :=
    replicate_live_peer reach s.found oldQ s.running running s.role s.notRetired
      (CCF.Finset.mem_erase.mpr ⟨different, member⟩) (s.attested q member)
      reset lo hi terms pref (s.absent different oldQ)
  have nextReach := run.reachable reach
  have full : maxCommittableIndex nq.consensus.log = nq.consensus.log.length := by
    rw [log]
    exact Nat.le_antisymm (Ledger.maxCommittableIndexBounded _)
      (Ledger.signatureIndex_le_maxCommittableIndex (by rw [isSignatureAt, s.last]; rfl))
  have signed : nq.consensus.signedActiveConfigurations = nq.consensus.activeConfigurations := by
    apply List.filter_eq_self.mpr
    intro c mem
    rw [full]
    exact decide_eq_true (Deadlock.Configs.index_bounds
      ((Safety.activeConfigurations_sublist _ _).mem mem)).2
  have latestQ : latest nq.consensus = {q} := by rw [latest, log]; exact s.single
  have active : q ∈ nq.consensus.activeMembers :=
    active_latest (by change q ∈ latest nq.consensus; rw [latestQ]; exact CCF.Finset.mem_singleton.mpr rfl)
  have qLive : Live next q := ⟨nq, nextQ, liveQ, .inl (by
    rw [Consensus.Model.Node.NodeState.signedActiveMembers, signed]; exact active),
    active_unlatched nextReach nextQ active⟩
  have projected : (q, nq.consensus) ∈ next.toConsensusState.nodes :=
    List.mem_map.mpr ⟨(q, nq), nodeState_member nextQ, rfl⟩
  have equal : nq.consensus.currentTerm = ps.consensus.currentTerm := by
    have bound := Recovery.terms_lt_succ_of_reachable (projected_reachable nextReach) projected
    have last := s.last
    rw [entryAt?, ite_eq_right (Nat.ne_of_gt (Nat.zero_lt_of_lt s.ahead))] at last
    rw [log] at bound
    exact Nat.le_antisymm le (Nat.le_of_lt_succ (bound _ (List.mem_of_getElem? last)))
  have can : canStartElection nq.consensus q := by
    apply (live_can_campaign nextReach nextQ qLive).resolve_left
    intro leader
    exact different (Election.primary_eq_of_reachable (projected_reachable nextReach) projected
      (List.mem_map.mpr ⟨(p, np), nodeState_member nextP, rfl⟩) leader
      (by rw [update]; exact s.role) (by rw [update]; exact equal))
  have quorum : hasQuorum nq.consensus.activeConfigurations voters := by
    obtain ⟨c, mem, _⟩ := Recovery.mem_configurationMembers_iff.mp active
    refine ⟨List.ne_nil_of_mem mem, List.all_eq_true.mpr ?_⟩
    intro cfg inside
    apply List.all_eq_true.mp s.quorum.2
    exact (Recovery.active_configs_shrink (congrArg configurationHistory log) ci).mem inside
  refine ⟨
    _,
    next,
    nq,
    run.run,
    nextQ,
    liveQ,
    can,
    latestQ,
    s.chosen,
    quorum,
    signed,
    full,
    ?_,
    ?_
  ⟩
  · intro n voter
    by_cases self : n = q
    · subst n; exact ⟨nq, nextQ, liveQ⟩
    by_cases prior : n = p
    · subst n; exact ⟨np, nextP, liveP⟩
    rw [other n prior self]
    exact s.alive n voter
  · intro n ns ne found
    have lastIndex : lastCommittableIndex nq.consensus = nq.consensus.log.length :=
      (Nat.max_eq_right (commit_le_signature (commit_frontier nextReach nextQ))).trans full
    have lastTerm : lastCommittableTerm nq.consensus = ps.consensus.currentTerm := by
      rw [lastCommittableTerm, lastIndex, log, termAt, s.last]; rfl
    rw [equal, voteLogUpToDate, makeRequestVoteRequest, lastIndex, lastTerm, log]
    by_cases prior : n = p
    · subst n
      cases Option.some.inj (found.symm.trans nextP)
      have maxEq : maxCommittableIndex ps.consensus.log = ps.consensus.log.length := by
        rw [log] at full; exact full
      rw [update]
      refine ⟨Nat.le_refl _, List.take_prefix .., .inr ⟨?_, Nat.le_of_eq maxEq⟩⟩
      change maxCommittableTerm ps.consensus.log = ps.consensus.currentTerm
      rw [maxCommittableTerm, maxEq, termAt, s.last]; rfl
    rw [other n prior ne] at found
    obtain ⟨_, _, _, term, sub, old⟩ := s.peers n ns prior found
    refine ⟨term.elim Nat.le_of_lt (fun h => Nat.le_of_eq h.1), sub, .inl ?_⟩
    change maxCommittableTerm ns.consensus.log < ps.consensus.currentTerm
    have pos : 0 < ps.consensus.currentTerm := by
      obtain ⟨_, _, inv⟩ := Safety.inv_of_reachable (projected_reachable reach)
      have led := inv.leader_led p ps.consensus (List.mem_map_of_mem (nodeState_member s.found)) s.role
      exact Nat.lt_of_lt_of_le (by decide : 0 < 2) led.two_le
    unfold maxCommittableTerm termAt entryAt?
    split
    · exact pos
    · cases h : ns.consensus.log[maxCommittableIndex ns.consensus.log - 1]? with
      | none => exact pos
      | some e => exact old e (List.mem_of_getElem? h)

private theorem elect_successor {config : Config} {state : State} {q : NodeID}
    {qs : NodeState} {voters : CCF.Finset NodeID}
    (reach : (transitionSystem config).Reachable state)
    (handoff : Handoff state q qs voters)
    : ∃ actions next ns,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ Plan next q q ns voters
        ∧ latest ns.consensus = {q}
        ∧ NoPending ns.consensus := by
  have round : ∃ actions next votes,
      FixedRun config state actions next ∧
      nodeState next q = some { qs with
        consensus := primaryState { candidate q qs.consensus with votesGranted := votes } } ∧
      VoterFrame q (qs.consensus.currentTerm + 1) state next := by
    by_cases one : hasQuorum qs.consensus.signedActiveConfigurations {q}
    · obtain ⟨actions, next, run, now, frame⟩ :=
        elect_solo reach handoff.found handoff.live handoff.can one
      exact ⟨_, next, {q}, run, now, frame⟩
    have majority : hasQuorum qs.consensus.signedActiveConfigurations voters := by
      rw [handoff.signed]; exact handoff.quorum
    refine elect_round reach handoff.found handoff.live handoff.can one
      (Recovery.hasQuorum_inter_members majority) ?_
    intro n mem
    obtain ⟨ne, voter⟩ := CCF.Finset.mem_erase.mp mem
    obtain ⟨inside, member⟩ := CCF.Finset.mem_inter.mp voter
    obtain ⟨ns, found, running⟩ := handoff.alive n inside
    obtain ⟨terms, _, fresh⟩ := handoff.peers n ns ne found
    exact ⟨CCF.Finset.mem_erase.mpr ⟨ne, member⟩, ns, found, running, terms, fresh⟩
  obtain ⟨actions, next, votes, run, found, frame⟩ := round
  let base := { candidate q qs.consensus with votesGranted := votes }
  let ns := { qs with consensus := primaryState base }
  have log : ns.consensus.log = qs.consensus.log := by
    have frontier := (commit_frontier reach handoff.found).1
    have last : lastCommittableIndex base = qs.consensus.log.length := by
      change max qs.consensus.commitIndex (maxCommittableIndex qs.consensus.log) = _
      rw [handoff.full, Nat.max_eq_right frontier]
    unfold ns primaryState
    dsimp only
    split
    · rw [last]; exact List.take_length
    · rfl
  have alone : latest ns.consensus = {q} := by rw [latest, log]; exact handoff.single
  have leader : ns.consensus.currentTerm = qs.consensus.currentTerm + 1 := rfl
  have quorum : hasQuorum ns.consensus.activeConfigurations voters := by
    rw [Consensus.Model.Node.NodeState.activeConfigurations, log]; exact handoff.quorum
  have latch := Recovery.retiredCommittedIndex_none_of_not_retired (projected_reachable reach)
    (List.mem_map.mpr ⟨(q, qs), nodeState_member handoff.found, rfl⟩) handoff.can.2.2
  have old := Recovery.terms_lt_succ_of_reachable (projected_reachable reach)
    (List.mem_map.mpr ⟨(q, qs), nodeState_member handoff.found, rfl⟩)
  have clean : NoPending ns.consensus := by
    apply Recovery.no_term_sig_of_gt_all
    rw [log, leader]
    exact old
  refine ⟨
    _,
    next,
    ns,
    run.run,
    ⟨
      found,
      handoff.live,
      rfl,
      latch,
      ?_,
      quorum,
      ?_,
      handoff.chosen,
      by rw [alone]; exact CCF.Finset.mem_singleton.mpr rfl
    ⟩,
    alone,
    clean
  ⟩
  · intro n vs ne atN
    obtain ⟨ledger, termFrame⟩ := frame n ne
    rw [atN] at ledger
    obtain ⟨before, prior, same⟩ := Option.map_eq_some_iff.mp ledger
    obtain ⟨bound, pref, _⟩ := handoff.peers n before ne prior
    have ledgerEq : before.consensus.log = vs.consensus.log := congrArg (fun x => x.2.1) same
    have commit : before.consensus.commitIndex = vs.consensus.commitIndex :=
      congrArg (fun x => x.2.2.1) same
    have extendsPeer : vs.consensus.committedLog <+: ns.consensus.log := by
      rw [log, Consensus.Model.Node.NodeState.committedLog, ← commit, ← ledgerEq]
      exact pref
    have lo := extendsPeer.length_le
    rw [Consensus.Model.Node.NodeState.committedLog, List.length_take,
      Nat.min_eq_left (commit_frontier (run.reachable reach) atN).1] at lo
    refine ⟨rfl, lo, Nat.le_refl _, ?_, extendsPeer, ?_⟩
    · rw [leader]
      obtain ⟨le, unchanged | fresh⟩ := termFrame before vs prior atN
      · rw [unchanged]; exact .inl (Nat.lt_succ_of_le bound)
      · exact (Nat.lt_or_eq_of_le (show vs.consensus.currentTerm ≤ qs.consensus.currentTerm + 1
          by omega)).imp_right (fun eq => ⟨eq, fresh⟩)
    · rw [← ledgerEq, leader]
      have terms := Recovery.terms_lt_succ_of_reachable (projected_reachable reach)
        (List.mem_map.mpr ⟨(n, before), nodeState_member prior, rfl⟩)
      exact fun e mem => Nat.lt_of_lt_of_le (terms e mem) (Nat.succ_le_succ bound)
  · intro n voter
    by_cases self : n = q
    · subst n; exact ⟨ns, found, handoff.live⟩
    obtain ⟨before, earlier, alive⟩ := handoff.alive n voter
    obtain ⟨now, lookup, same, _⟩ := voterView frame self earlier
    exact ⟨now, lookup, (congrArg Prod.fst same).trans alive⟩

private theorem sign_reconfiguration {config : Config} {state : State} {p q : NodeID}
    {ps : NodeState} {voters : CCF.Finset NodeID}
    (reach : (transitionSystem config).Reachable state) (plan : Plan state p q ps voters)
    (clean : NoPending ps.consensus) (single : latest ps.consensus = {q})
    : ∃ actions next,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ (SoloReached next q ∨ ∃ ns, Signed next p q ns voters) := by
  obtain ⟨mid, ms, write, updated, safe, alone, attested⟩ := attest reach plan clean single
  have first : CCF.Execution.Run (transitionSystem config) state
      [.setAttestationPolicy p ps.consensus.activeMembers] mid := .cons write (.nil _)
  obtain ⟨actions, next, run, result⟩ := sign_plan (Recovery.Run.reachable reach first) updated
    safe alone attested
  exact ⟨_, next, Recovery.Run.trans first run, result⟩

/-- Choose a live member of the latest configuration and, if necessary, transfer
leadership to it before committing the removal of the other members. -/
private theorem reach_singleton {config : Config} {state : State}
    (reach : (transitionSystem config).Reachable state) (quorum : QuorumLive state)
    : ∃ actions next q,
        CCF.Execution.Run (transitionSystem config) state actions next
        ∧ SoloReached next q := by
  obtain ⟨actions, elected, p, ps, election, atP, leader, majority, live, ready⟩ :=
    elect_replication_primary reach quorum
  have electedReach := Recovery.Run.reachable reach election
  obtain ⟨q, trusted, alive⟩ := choose_target electedReach atP live majority
  rcases ready with solo | ⟨prior, peers⟩
  · have self : q = p := by
      apply Decidable.byContradiction
      exact fun ne => solo ⟨q, CCF.Finset.mem_erase.mpr ⟨ne, active_latest trusted⟩⟩
    subst q
    obtain ⟨before, hit, running, _, notRetired⟩ := live
    have eq := Option.some.inj (hit.symm.trans atP)
    subst before
    have only : ps.consensus.activeMembers ⊆ {p} := by
      intro n mem
      apply CCF.Finset.mem_singleton.mpr
      exact Decidable.byContradiction fun ne => solo ⟨n, CCF.Finset.mem_erase.mpr ⟨ne, mem⟩⟩
    have latch := Recovery.retiredCommittedIndex_none_of_not_retired
      (projected_reachable electedReach)
      (List.mem_map.mpr ⟨(p, ps), nodeState_member atP, rfl⟩) notRetired
    have populated : ∀ c ∈ ps.consensus.activeConfigurations, c.nodes.Nonempty := by
      intro c mem
      obtain ⟨n, member, _⟩ := live_member majority atP mem
      exact ⟨n, member⟩
    obtain ⟨_, final, fs, run, hit, single, full, _⟩ :=
      sign_solo electedReach atP ⟨running, leader, latch, only, trusted⟩ populated
    refine ⟨_, final, p, Recovery.Run.trans election run.run,
      solo_of_commit (run.reachable electedReach) hit single.running full ?_⟩
    apply CCF.Finset.ext
    intro n
    exact ⟨fun mem => single.active (active_latest mem),
      fun mem => (CCF.Finset.mem_singleton.mp mem).symm ▸ single.trusted⟩
  obtain ⟨voters, plan⟩ := make_plan electedReach atP leader live majority peers trusted alive
  have clean : NoPending ps.consensus := Recovery.no_term_sig_of_gt_all prior
  obtain ⟨_, staged, ss, change, pending, safe, alone⟩ := shrink electedReach plan clean
  obtain ⟨_, signed, signRun, result⟩ :=
    sign_reconfiguration (Recovery.Run.reachable electedReach change) pending safe alone
  have start := Recovery.Run.trans election (Recovery.Run.trans change signRun)
  have signedReach := Recovery.Run.reachable reach start
  rcases result with done | ⟨ns, stagedPlan⟩
  · exact ⟨_, signed, q, start, done⟩
  by_cases same : q = p
  · subst q
    obtain ⟨_, final, run, done⟩ := commit_self signedReach stagedPlan
    exact ⟨_, final, p, Recovery.Run.trans start run, done⟩
  obtain ⟨_, copied, qs, send, handoff⟩ := deliver_handoff signedReach stagedPlan same
  have copiedReach := Recovery.Run.reachable signedReach send
  obtain ⟨_, newTerm, ms, transfer, successor, latestQ, cleanQ⟩ := elect_successor copiedReach handoff
  obtain ⟨_, last, finalSign, result⟩ :=
    sign_reconfiguration (Recovery.Run.reachable copiedReach transfer) successor cleanQ latestQ
  have prefixRun := Recovery.Run.trans start (Recovery.Run.trans send (Recovery.Run.trans transfer finalSign))
  rcases result with done | ⟨_, needsVotes⟩
  · exact ⟨_, last, q, prefixRun, done⟩
  obtain ⟨_, final, finish, done⟩ :=
    commit_self (Recovery.Run.reachable reach prefixRun) needsVotes
  exact ⟨_, final, q, Recovery.Run.trans prefixRun finish, done⟩

end PqIdentity.Proofs
