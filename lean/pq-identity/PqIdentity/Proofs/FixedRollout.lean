module

public import PqIdentity.Proofs.FixedRun

import all PqIdentity.Proofs.FixedElection
import all PqIdentity.Proofs.FixedReplication
import all PqIdentity.Proofs.ActivationCustody
import all PqIdentity.Proofs.ActivationCommitment
import all PqIdentity.Proofs.Reconfiguration
import all PqIdentity.Proofs.PrimarySteps
import all PqIdentity.Proofs.Election
import all PqIdentity.Proofs.Recoverability
import all PqIdentity.Proofs.Replication
import PqIdentity.Proofs.Projection
import PqIdentity.Proofs.Steps
import all PqIdentity.Proofs.Consensus.Replication
import CCF.Proofs.Finset

@[expose] public section

namespace PqIdentity.Proofs

open Model Properties
open Model.Node (NodeState)
open Consensus.Model.Node hiding NodeID NodeState step
open Consensus.Proofs

private theorem retains_key {config : Config} {state next : State} {actions : List Action}
    {p : NodeID} {ps ns : NodeState} {key : KeyId}
    (run : CCF.Execution.Run (transitionSystem config) state actions next)
    (before : nodeState state p = some ps) (after : nodeState next p = some ns)
    (alive : ns.lifecycle ≠ .crashed) (held : key ∈ ps.heldKeys)
    : key ∈ ns.heldKeys := by
  have backwards : ∃ as, nodeState state p = some as ∧ as.lifecycle ≠ .crashed ∧
      (key ∈ as.heldKeys → key ∈ ns.heldKeys) := by
    clear before held
    induction run using @CCF.Execution.Run.rec (transitionSystem config) with
    | nil => exact ⟨_, after, alive, id⟩
    | cons first _ ih =>
        obtain ⟨_, hit, live, keeps⟩ := ih after
        obtain ⟨_, lookup, valid, prior⟩ := step_custody_backwards first hit live
        exact ⟨_, lookup, valid, fun h => keeps (prior key h)⟩
  obtain ⟨_, hit, _, keeps⟩ := backwards
  exact keeps ((Option.some.inj (before.symm.trans hit)) ▸ held)

private theorem Synchronized.member_phase {state : State} {c : Configuration}
    {p : NodeID} {ps : NodeState} (sync : Synchronized c p state ps)
    (n : NodeID) (mem : n ∈ c.nodes)
    : ∃ ns,
        nodeState state n = some ns
        ∧ ns.lifecycle = .running
        ∧ AtConfig c ns.consensus
        ∧ (ns.committedView state.rolloutTxs).phase
          = (tablesOfLog state.rolloutTxs ps.consensus.log).phase := by
  have member : ∃ ns, nodeState state n = some ns ∧ ns.lifecycle = .running ∧
      ns.consensus.log = ps.consensus.log ∧ ns.consensus.commitIndex = ns.consensus.log.length := by
    by_cases self : n = p
    · subst n; exact ⟨ps, sync.found, sync.running, rfl, sync.full⟩
    obtain ⟨ns, hit, runs, copied, full⟩ := sync.sync n (CCF.Finset.mem_erase.mpr ⟨self, mem⟩)
    exact ⟨ns, hit, runs, copied.1, full⟩
  obtain ⟨ns, hit, runs, log, full⟩ := member
  refine ⟨
    ns,
    hit,
    runs,
    sync.cfg.extend
      (by rw [log])
      (by rw [full, log, sync.full]; exact Nat.le_refl _),
    ?_
  ⟩
  rw [Node.NodeState.committedView, Consensus.Model.Node.NodeState.committedLog, full,
    List.take_length, log]
  rfl

private theorem publish_fixed {config : Config} {state : State} {c : Configuration}
    {p : NodeID} {ps : NodeState} (reach : (transitionSystem config).Reachable state)
    (plan : Prepared c p state ps) (payload : TxPayload) (action : Action)
    (held : List KeyId) (nonce : Nat)
    (enabled
      : let base := { ps with heldKeys := held, keyNonce := nonce }
        let ns := pendingTx base (rolloutReqId state.rolloutTxs.length)
        step state action = some (state.applyNodeStep p ns { rolloutTx := some payload }))
    : ∃ next ns,
        step state action = some next
        ∧ Prepared c p next ns
        ∧ ns.heldKeys = held
        ∧ tablesOfLog next.rolloutTxs ns.consensus.log
          = ((tablesOfLog state.rolloutTxs ps.consensus.log).apply payload).getD
              (tablesOfLog state.rolloutTxs ps.consensus.log)
        ∧ (∀ n, n ≠ p → nodeState next n = nodeState state n)
        ∧ (∀ n, committedView next n = committedView state n) := by
  let base := { ps with heldKeys := held, keyNonce := nonce }
  let ns := pendingTx base (rolloutReqId state.rolloutTxs.length)
  let next := state.applyNodeStep p ns { rolloutTx := some payload }
  have hit : nodeState next p = some ns := nodeState_applyNodeStep_eq plan.found
  have other : ∀ n, n ≠ p → nodeState next n = nodeState state n :=
    fun _ ne => nodeState_applyNodeStep_ne ne
  have hist : configurationHistory ns.consensus.log = configurationHistory ps.consensus.log :=
    Recovery.configurationHistory_append_no_cfg _ _ (by simp [EntryContent.metadata])
  have store : next.rolloutTxs = state.rolloutTxs ++ [payload] := rfl
  refine ⟨next, ns, enabled, ⟨⟨hit, plan.running, plan.role,
    plan.cfg.extend hist (Nat.le_refl _), plan.member⟩, no_pending_tx plan.clean _ _, ?_⟩,
    rfl, published_tables ((reachable_rollout_slots reach).1 _ _ plan.found)
      ps.consensus.currentTerm payload, other, ?_⟩
  · intro q mem
    obtain ⟨qs, atQ, runs, ready⟩ := plan.peers q mem
    exact ⟨qs, (other q (CCF.Finset.mem_erase.mp mem).1).trans atQ, runs, ready.extend⟩
  intro n
  by_cases self : n = p
  · subst n
    rw [committedView_found hit, committedView_found plan.found, store,
      Node.NodeState.committedView, Node.NodeState.committedView]
    have eq : ns.consensus.committedLog = ps.consensus.committedLog := by
      simp only [Consensus.Model.Node.NodeState.committedLog, ns, pendingTx, base]
      exact List.take_append_of_le_length (commit_frontier reach plan.found).1
    rw [eq]
    exact backed_view_append (((reachable_rollout_slots reach).1 _ _ plan.found).prefix
      (List.take_prefix _ _)) _
  cases atN : nodeState state n with
  | none => simp [committedView, other n self, atN, viewOfLog, tablesOfLog]
  | some vs =>
      rw [committedView_found ((other n self).trans atN), committedView_found atN, store]
      exact backed_view_append (((reachable_rollout_slots reach).1 _ _ atN).prefix
        (List.take_prefix _ _)) _

private theorem ensure_attested {config : Config} {state : State} {c : Configuration}
    {p : NodeID} {ps : NodeState} (reach : (transitionSystem config).Reachable state)
    (plan : Prepared c p state ps)
    : ∃ actions next ns,
        FixedRun config state actions next
        ∧ Prepared c p next ns
        ∧ TrustedAll c next ns := by
  by_cases attested : TrustedAll c state ps
  · exact ⟨[], state, ps, .nil _, plan, attested⟩
  let payload := TxPayload.attestationPolicy c.nodes
  have valid (t : RolloutTables) : t.apply payload = some { t with attested := some c.nodes } := by
    unfold RolloutTables.apply
    cases t.phase <;> rfl
  obtain ⟨next, ns, first, ok, _, tables, _⟩ :=
    publish_fixed reach plan payload (.setAttestationPolicy p c.nodes) ps.heldKeys ps.keyNonce (by
      apply stepNode_enabled (input := .setAttestationPolicy (rolloutReqId state.rolloutTxs.length) c.nodes)
        plan.found
      have enabled : ps.consensus.activeMembers ⊆ c.nodes := by
        rw [plan.cfg.members]; exact CCF.Finset.Subset.refl _
      simp only [Node.step, Node.setAttestationPolicy, guard, enabled, ite_true, pure_bind]
      rw [valid, ite_eq_left (by rfl)]
      exact append_tx plan.running plan.role (plan.retired reach) plan.clean _ _)
  refine ⟨_, next, ns, .cons first (.nil _), ok, ?_⟩
  intro n mem
  change (tablesOfLog next.rolloutTxs ns.consensus.log).validAttestation n = true
  rw [tables, valid]
  exact decide_eq_true mem

private structure Distributing (c : Configuration) (p : NodeID) (key : KeyId)
    (state : State) (ps : NodeState)
    : Prop
    extends Prepared c p state ps where
  trust : TrustedAll c state ps
  held : key ∈ ps.heldKeys
  phase : (tablesOfLog state.rolloutTxs ps.consensus.log).phase = .distributing key
  committed : ∀ n ∈ c.nodes, (committedView state n).phase = .distributing key

private theorem start_distribution {config : Config} {state : State} {c : Configuration}
    {p : NodeID} {ps : NodeState} (reach : (transitionSystem config).Reachable state)
    (plan : Prepared c p state ps) (trust : TrustedAll c state ps)
    (inactive : ∀ k, (tablesOfLog state.rolloutTxs ps.consensus.log).phase ≠ .active k)
    : ∃ actions final fs key,
        FixedRun config state actions final ∧ Distributing c p key final fs := by
  let key := (p, ps.keyNonce)
  let tx := TxPayload.commitment key p
  let table := tablesOfLog state.rolloutTxs ps.consensus.log
  have valid
      : table.apply tx = some { table with phase := .distributing key, acks := ∅ } := by
    unfold RolloutTables.apply
    cases phase : table.phase with
    | idle | distributing => rfl
    | active k => exact (inactive k phase).elim
  obtain ⟨mid, ms, first, kept, keys, tables, _⟩ :=
    publish_fixed reach plan tx (.commitKey p) (key :: ps.heldKeys) (ps.keyNonce + 1) (by
      apply stepNode_enabled (input := .commitKey (rolloutReqId state.rolloutTxs.length)) plan.found
      have trusted : p ∈ (ps.speculativeView state.rolloutTxs).trusted := by
        change p ∈ latest ps.consensus
        rw [plan.cfg.last]
        exact plan.member
      have allowed : ((ps.speculativeView state.rolloutTxs).toRolloutTables.apply
          (.commitment (p, ps.keyNonce) p)).isSome := Option.isSome_iff_exists.mpr ⟨_, valid⟩
      simp only [Node.step, Node.commitKey, guard, trusted, allowed, ite_true, pure_bind]
      exact append_tx (ps := { ps with heldKeys := key :: ps.heldKeys, keyNonce := ps.keyNonce + 1 })
        plan.running plan.role (plan.retired reach) plan.clean _ _)
  rw [valid] at tables
  have start : FixedRun config state [.commitKey p] mid := .cons first (.nil _)
  obtain ⟨_, final, fs, trace, sync, view⟩ := synchronize (start.reachable reach) kept (by
    intro n mem
    change (tablesOfLog mid.rolloutTxs ms.consensus.log).validAttestation n = true
    rw [tables]
    exact trust n mem)
  have held := retains_key (key := key) trace.run kept.found sync.found (by simp [sync.running])
    (by rw [keys]; exact List.mem_cons_self)
  have phase : (tablesOfLog final.rolloutTxs fs.consensus.log).phase = .distributing key := by
    rw [view, tables]; rfl
  refine ⟨_, final, fs, key, start.trans trace,
    ⟨⟨sync.toFixedLeader, clean_full sync.full, ?_⟩, sync.trust, held, phase, ?_⟩⟩
  · intro q mem
    obtain ⟨qs, hit, live, ⟨log, sent, term⟩, _⟩ := sync.sync q mem
    exact ⟨qs, hit, live, .inr ⟨by rw [log]; exact List.prefix_refl _,
      (congrArg List.length log).trans sent.symm, term⟩⟩
  intro n mem
  obtain ⟨ns, hit, _, _, eq⟩ := sync.member_phase n mem
  rw [committedView_found hit, eq, phase]

private theorem install_for_ack {config : Config} {state : State} {c : Configuration}
    {p q : NodeID} {ps : NodeState} {key : KeyId} (d : Distributing c p key state ps)
    (mem : q ∈ c.nodes)
    : ∃ actions next qs,
        FixedRun config state actions next
        ∧ Distributing c p key next ps
        ∧ nodeState next q = some qs
        ∧ qs.lifecycle = .running
        ∧ key ∈ qs.heldKeys
        ∧ next.rolloutTxs = state.rolloutTxs := by
  by_cases self : q = p
  · subst q
    exact ⟨[], state, ps, .nil _, d, d.found, d.running, d.held, rfl⟩
  obtain ⟨qs, hit, alive, ready⟩ := d.peers q (CCF.Finset.mem_erase.mpr ⟨self, mem⟩)
  by_cases held : key ∈ qs.heldKeys
  · exact ⟨[], state, qs, .nil _, d, hit, alive, held, rfl⟩
  have sender := d.committed p d.member
  have receiver := d.committed q mem
  rw [committedView_found d.found] at sender
  rw [committedView_found hit] at receiver
  obtain ⟨next, run, _, installed, store, others⟩ := pull_installs_committed_key (config := config)
    d.found hit d.running alive (by rw [sender]; rfl) (by rw [receiver]; rfl) d.held held
    (d.cfg.members.symm ▸ mem) (d.trust q mem)
  have found := (others p (Ne.symm self)).trans d.found
  refine ⟨
    _,
    next,
    _,
    ⟨run, by simp [NoReconfiguration]⟩,
    ⟨
      ⟨{ d.toFixedLeader with found }, d.clean, ?_⟩,
      ?_,
      d.held,
      by rw [store]; exact d.phase,
      ?_
    ⟩,
    installed,
    alive,
    List.mem_cons_self,
    store
  ⟩
  · intro n h
    by_cases eq : n = q
    · subst n; exact ⟨_, installed, alive, ready⟩
    rw [others n eq]
    exact d.peers n h
  · intro n h
    rw [store]
    exact d.trust n h
  intro n h
  by_cases eq : n = q
  · subst n; rw [committedView_found installed, store]; exact receiver
  simpa only [committedView, store, others n eq] using d.committed n h

private theorem ack_one {config : Config} {state : State} {c : Configuration}
    {p q : NodeID} {ps : NodeState} {key : KeyId}
    (reach : (transitionSystem config).Reachable state)
    (d : Distributing c p key state ps) (mem : q ∈ c.nodes)
    : ∃ actions next ns,
        FixedRun config state actions next
        ∧ Distributing c p key next ns
        ∧ (tablesOfLog next.rolloutTxs ns.consensus.log).acks
          = insert q (tablesOfLog state.rolloutTxs ps.consensus.log).acks := by
  by_cases acked : q ∈ (tablesOfLog state.rolloutTxs ps.consensus.log).acks
  · refine ⟨[], state, ps, .nil _, d, ?_⟩
    apply CCF.Finset.ext
    intro n
    rw [CCF.Finset.mem_insert]
    exact ⟨Or.inr, fun h => h.elim (fun eq => eq.symm ▸ acked) id⟩
  obtain ⟨_, mid, qs, start, pending, atQ, alive, held, store⟩ :=
    install_for_ack (config := config) d mem
  have midReach := start.reachable reach
  have phase := pending.committed q mem
  rw [committedView_found atQ] at phase
  have report := send_ack midReach atQ alive phase held
  obtain ⟨next, ns, first, ready, keys, tables, _, committed⟩ :=
    publish_fixed midReach pending.toPrepared (.ack q key) (.ack q p) ps.heldKeys ps.keyNonce (by
      simp only [step, report]
      apply stepNode_enabled (input := .recordAck q key (rolloutReqId mid.rolloutTxs.length)) pending.found
      have enabled : ps.consensus.role = .primary ∧
          (ps.speculativeView mid.rolloutTxs).phase = .distributing key ∧
          q ∈ (ps.speculativeView mid.rolloutTxs).trusted ∧
          q ∉ (ps.speculativeView mid.rolloutTxs).acks :=
        ⟨d.role, pending.phase, by change q ∈ latest ps.consensus; rw [d.cfg.last]; exact mem,
          by rw [store]; exact acked⟩
      simp only [Node.step, Node.recordAck, guard, enabled]
      exact append_tx d.running d.role (pending.retired midReach) d.clean _ _)
  let t := tablesOfLog state.rolloutTxs ps.consensus.log
  have valid : t.apply (.ack q key) = some { t with acks := insert q t.acks } := by
    simp [RolloutTables.apply, t, d.phase, guard]
  rw [store, valid] at tables
  refine ⟨_, next, ns, start.trans (.cons first (.nil _)),
    ⟨ready, ?_, keys.symm ▸ d.held, ?_, ?_⟩, congrArg RolloutTables.acks tables⟩
  · intro n h
    change (tablesOfLog next.rolloutTxs ns.consensus.log).validAttestation n = true
    rw [tables]
    exact d.trust n h
  · rw [tables]; exact d.phase
  · intro n h
    rw [committed n]
    exact pending.committed n h

private theorem ack_all {config : Config} {state : State} {c : Configuration} {p : NodeID}
    {ps : NodeState} {key : KeyId} (members : List NodeID)
    (reach : (transitionSystem config).Reachable state)
    (d : Distributing c p key state ps) (subset : ∀ n ∈ members, n ∈ c.nodes)
    : ∃ actions next ns,
        FixedRun config state actions next
        ∧ Distributing c p key next ns
        ∧ ∀ n ∈ members, n ∈ (tablesOfLog next.rolloutTxs ns.consensus.log).acks := by
  induction members generalizing state ps with
  | nil => exact ⟨[], state, ps, .nil _, d, by simp⟩
  | cons q rest ih =>
      obtain ⟨_, mid, ms, run, pending, reports⟩ := ih reach d
        (fun n h => subset n (List.mem_cons_of_mem _ h))
      obtain ⟨_, next, ns, tail, ready, acks⟩ :=
        ack_one (run.reachable reach) pending (subset q List.mem_cons_self)
      refine ⟨_, next, ns, run.trans tail, ready, ?_⟩
      intro n h
      rw [acks, CCF.Finset.mem_insert]
      exact (List.mem_cons.mp h).imp_right (reports n)

private theorem commit_fixed_activation {config : Config} {state : State}
    {c : Configuration} {p : NodeID} {ps : NodeState}
    (reach : (transitionSystem config).Reachable state) (plan : Prepared c p state ps)
    (trust : TrustedAll c state ps)
    : ∃ actions final fs key,
        FixedRun config state actions final
        ∧ Synchronized c p final fs
        ∧ (tablesOfLog final.rolloutTxs fs.consensus.log).phase = .active key := by
  by_cases active : ∃ k, (tablesOfLog state.rolloutTxs ps.consensus.log).phase = .active k
  · obtain ⟨key, phase⟩ := active
    obtain ⟨_, final, fs, run, done, view⟩ := synchronize reach plan trust
    exact ⟨_, final, fs, key, run, done, by rw [view, phase]⟩
  obtain ⟨_, first, leader, key, start, d⟩ :=
    start_distribution reach plan trust (fun k h => active ⟨k, h⟩)
  obtain ⟨_, mid, ms, replies, pending, acks⟩ :=
    ack_all c.nodes.sort (start.reachable reach) d (fun _ h => CCF.Finset.mem_sort.mp h)
  have midReach := (start.trans replies).reachable reach
  have all : ms.consensus.activeMembers ⊆ (ms.speculativeView mid.rolloutTxs).acks := by
    rw [pending.cfg.members]
    exact fun n h => acks n (CCF.Finset.mem_sort.mpr h)
  obtain ⟨next, ns, write, ready, _, tables, _⟩ :=
    publish_fixed midReach pending.toPrepared (.activation key) (.writeActivation p)
      ms.heldKeys ms.keyNonce (by
        apply stepNode_enabled (input := .writeActivation (rolloutReqId mid.rolloutTxs.length)) pending.found
        have phase : (ms.speculativeView mid.rolloutTxs).phase = .distributing key := pending.phase
        have enabled : key ∈ ms.heldKeys ∧ ms.consensus.role = .primary ∧
            p ∈ (ms.speculativeView mid.rolloutTxs).trusted ∧
            ms.consensus.activeMembers ⊆ (ms.speculativeView mid.rolloutTxs).acks :=
          ⟨pending.held, pending.role, by
            change p ∈ latest ms.consensus
            rw [pending.cfg.last]
            exact pending.member, all⟩
        simp only [Node.step, Node.writeActivation, phase, guard, enabled]
        exact append_tx pending.running pending.role (pending.retired midReach) pending.clean _ _)
  have activate : FixedRun config mid [.writeActivation p] next := .cons write (.nil _)
  let t := tablesOfLog mid.rolloutTxs ms.consensus.log
  have valid : t.apply (.activation key) = some { t with phase := .active key } := by
    simp [RolloutTables.apply, t, pending.phase, guard]
  rw [valid] at tables
  obtain ⟨_, final, fs, finish, done, view⟩ :=
    synchronize (activate.reachable midReach) ready (by
      intro n h
      change (tablesOfLog next.rolloutTxs ns.consensus.log).validAttestation n = true
      rw [tables]
      exact pending.trust n h)
  exact ⟨
    _,
    final,
    fs,
    key,
    (start.trans replies).trans (activate.trans finish),
    done,
    by rw [view, tables]; rfl
  ⟩

/-- The constructive schedule uses only the original members. A policy refresh
can restore attestation eligibility if the elected speculative view needs it. -/
theorem activation_recoverable_without_reconfiguration {config : Config} {state : State}
    {members : CCF.Finset NodeID} (reach : (transitionSystem config).Reachable state)
    (stable : StableConfiguration state members)
    (live : ∀ node ∈ members, Live state node)
    : ∃ actions final key,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ (∀ action ∈ actions, NoReconfiguration action)
        ∧ StableConfiguration final members
        ∧ ∀ node ∈ members,
            nodeLifecycle final node = some .running
            ∧ (committedView final node).trusted = members
            ∧ (committedView final node).phase = .active key
            ∧ key ∈ nodeHeldKeys final node
            ∧ nodeServingIdentity final node = some (.joint key) := by
  obtain ⟨nonempty, c, rfl, cfg⟩ := stable
  obtain ⟨_, elected, p, primary, election, plan⟩ :=
    prepare_fixed (c := c) reach nonempty (by
      intro n h
      obtain ⟨ns, hit, active, le⟩ := cfg n h
      exact ⟨ns, hit, active, le⟩) live
  obtain ⟨_, ready, leader, refresh, prepared, trust⟩ :=
    ensure_attested (election.reachable reach) plan
  obtain ⟨_, mid, ms, key, rollout, sync, phase⟩ :=
    commit_fixed_activation ((election.trans refresh).reachable reach) prepared trust
  have front := (election.trans refresh).trans rollout
  have midReach := front.reachable reach
  have readyAll (n : NodeID) (mem : n ∈ c.nodes) :
      nodeLifecycle mid n = some .running ∧ (committedView mid n).phase = .active key := by
    obtain ⟨ns, hit, runs, _, eq⟩ := sync.member_phase n mem
    exact ⟨by simp [nodeLifecycle, hit, runs], by rw [committedView_found hit, eq, phase]⟩
  obtain ⟨_, final, serve, projected, store, frame, serves⟩ :=
    serve_committed_members midReach c.nodes.sort (fun n h => readyAll n (CCF.Finset.mem_sort.mp h))
  have run := front.trans serve
  have finalCfg (n : NodeID) (mem : n ∈ c.nodes) :
      ∃ ns, nodeState final n = some ns ∧ AtConfig c ns.consensus := by
    obtain ⟨ns, hit, _, active, _⟩ := sync.member_phase n mem
    have look : (nodeState final n).map NodeState.consensus = some ns.consensus := by
      rw [← nodeState_toConsensus, projected, nodeState_toConsensus, hit]
      rfl
    obtain ⟨fs, found, same⟩ := Option.map_eq_some_iff.mp look
    exact ⟨fs, found, same.symm ▸ active⟩
  refine ⟨_, final, key, run.run, run.allowed, ⟨nonempty, c, rfl, ?_⟩, ?_⟩
  · intro n mem
    obtain ⟨ns, hit, configAt⟩ := finalCfg n mem
    exact ⟨ns, hit, configAt.active, configAt.committed⟩
  intro n mem
  obtain ⟨ns, hit, configAt⟩ := finalCfg n mem
  have running : nodeLifecycle final n = some .running := by
    have eq : nodeLifecycle final n = nodeLifecycle mid n := by
      simpa only [Option.map_map, Function.comp_def, nodeLifecycle]
        using congrArg (Option.map Prod.fst) (frame n)
    exact eq.trans (readyAll n mem).1
  have active : (committedView final n).phase = .active key := by
    rw [committed_view_frame projected store n]
    exact (readyAll n mem).2
  have spec : (speculativeView final n).phase = .active key := by
    rw [committedView_found hit] at active
    rw [speculativeView_found hit]
    exact active_phase_of_prefix (List.take_prefix _ _) active
  refine ⟨
    running,
    ?_,
    active,
    running_holds_activated_key (run.reachable reach) running spec,
    serves n (CCF.Finset.mem_sort.mpr mem)
  ⟩
  rw [committedView_found hit]
  have cfgCommitted : AtConfig c { ns.consensus with log := ns.consensus.committedLog } :=
    configAt.truncate (List.take_prefix _ _) rfl (by
      change ns.consensus.commitIndex ≤ ns.consensus.committedLog.length
      rw [Consensus.Model.Node.NodeState.committedLog, List.length_take,
        Nat.min_eq_left (commit_frontier (run.reachable reach) hit).1]
      exact Nat.le_refl _)
  exact cfgCommitted.last

/-- After reconfiguration, use the fixed-membership proof with one member. -/
theorem activation_recoverable {config : Config} {state : State}
    (reach : (transitionSystem config).Reachable state) (quorum : QuorumLive state)
    : ∃ actions final p ps key,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some ps
        ∧ ps.lifecycle = .running
        ∧ (committedView final p).phase = .active key
        ∧ ∀ node ∈ ps.consensus.activeMembers,
            nodeLifecycle final node = some .running
            ∧ key ∈ nodeHeldKeys final node
            ∧ nodeServingIdentity final node = some (.joint key) := by
  obtain ⟨_, next, p, first, stable, live⟩ := reach_singleton reach quorum
  have allLive : ∀ n ∈ ({p} : CCF.Finset NodeID), Live next n := by
    intro n mem
    rw [CCF.Finset.mem_singleton.mp mem]
    exact live
  obtain ⟨_, final, key, tail, _, ⟨_, c, nodes, cfg⟩, ready⟩ :=
    activation_recoverable_without_reconfiguration (Recovery.Run.reachable reach first) stable allLive
  have self := CCF.Finset.mem_singleton.mpr (rfl : p = p)
  obtain ⟨fs, found, active, committed⟩ := cfg p self
  obtain ⟨running, _, phase, _⟩ := ready p self
  rw [nodeLifecycle, found] at running
  refine ⟨_, final, p, fs, key, Recovery.Run.trans first tail, found,
    Option.some.inj running, phase, ?_⟩
  rw [AtConfig.members (c := c) (cs := fs.consensus) ⟨active, committed⟩, nodes]
  intro n mem
  obtain ⟨alive, _, _, held, serving⟩ := ready n mem
  exact ⟨alive, held, serving⟩

end PqIdentity.Proofs
