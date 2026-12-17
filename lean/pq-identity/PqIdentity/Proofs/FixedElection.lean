module

public import PqIdentity.Proofs.FixedRun

import all PqIdentity.Proofs.Election
import all PqIdentity.Proofs.LiveQuorum
import all PqIdentity.Proofs.FreshCampaign
import all PqIdentity.Proofs.Reconfiguration
import all PqIdentity.Proofs.PrimarySteps
import PqIdentity.Proofs.Projection
import PqIdentity.Proofs.Steps
import all PqIdentity.Proofs.Consensus.Replication
import all PqIdentity.Proofs.Consensus.Retirement
import all Consensus.Proofs.Deadlock
import all Consensus.Proofs.SafetyInvariant
import CCF.Proofs.Finset

@[expose] public section

namespace PqIdentity.Proofs

open Model Properties
open Model.Node (NodeState)
open Consensus.Model.Node hiding NodeID NodeState step
open Consensus.Proofs

private abbrev FixedCS := Consensus.Model.Node.NodeState

private structure AtConfig (c : Configuration) (cs : FixedCS) : Prop where
  active : cs.activeConfigurations = [c]
  committed : c.index ≤ cs.commitIndex

private theorem AtConfig.members {c : Configuration} {cs : FixedCS} (h : AtConfig c cs)
    : cs.activeMembers = c.nodes := by
  apply CCF.Finset.ext
  intro n
  rw [Consensus.Model.Node.NodeState.activeMembers, h.active, Recovery.mem_configurationMembers_iff]
  simp

private theorem AtConfig.last {c : Configuration} {cs : FixedCS} (h : AtConfig c cs)
    : latest cs = c.nodes := by
  have ne : configurationHistory cs.log ≠ [] :=
    List.ne_nil_of_mem ((Safety.activeConfigurations_sublist _ _).mem
      (show c ∈ cs.activeConfigurations by rw [h.active]; exact List.mem_cons_self))
  have mem := last_config (cs := cs) ne
  rw [h.active] at mem
  rw [latest, Deadlock.Configs.latest_eq ne, List.mem_singleton.mp mem]

private theorem AtConfig.extend {c : Configuration} {a b : FixedCS} (h : AtConfig c a)
    (hist : configurationHistory b.log = configurationHistory a.log)
    (grow : a.commitIndex ≤ b.commitIndex)
    : AtConfig c b := by
  have sub := Recovery.active_configs_shrink (a := a) (b := b) hist grow
  rw [h.active] at sub
  have ne : configurationHistory b.log ≠ [] := by
    rw [hist]
    exact List.ne_nil_of_mem ((Safety.activeConfigurations_sublist _ _).mem
      (show c ∈ a.activeConfigurations by rw [h.active]; exact List.mem_cons_self))
  refine ⟨
    sub.eq_of_length (Nat.le_antisymm sub.length_le ?_),
    Nat.le_trans h.committed grow
  ⟩
  exact List.length_pos_of_mem (last_config (cs := b) ne)

private theorem AtConfig.truncate {c : Configuration} {a b : FixedCS} (h : AtConfig c a)
    (pref : b.log <+: a.log) (ci : b.commitIndex = a.commitIndex)
    (bound : b.commitIndex ≤ b.log.length)
    : AtConfig c b := by
  refine ⟨?_, ci.symm ▸ h.committed⟩
  have eq := Recovery.activeConfigurations_filter_eq_take a.log (ci ▸ bound : a.commitIndex ≤ b.log.length)
  rw [← List.prefix_iff_eq_take.mp pref] at eq
  change b.activeConfigurations = _
  unfold Consensus.Model.Node.NodeState.activeConfigurations
  rw [ci, ← eq]
  change a.activeConfigurations.filter _ = _
  rw [h.active]
  simp [Nat.le_trans h.committed (ci ▸ bound : a.commitIndex ≤ b.log.length)]

private theorem full_quorum {c : Configuration} {p : NodeID} (mem : p ∈ c.nodes)
    : hasQuorum [c] c.nodes := by
  have eq : c.nodes ∩ c.nodes = c.nodes := by
    apply CCF.Finset.ext
    intro n
    simp [CCF.Finset.mem_inter]
  have pos : 0 < c.nodes.card := List.length_pos_of_mem mem
  simp [hasQuorum, hasConfigurationMajority, eq]
  omega

private def ReadyElect (c : Configuration) (p : NodeID) (state : State) (ps : NodeState)
    : Prop :=
  nodeState state p = some ps
  ∧ AtConfig c ps.consensus
  ∧ (∀ n ∈ c.nodes, Live state n)
  ∧ ∀ v vs,
      v ∈ c.nodes
      → Live state v
      → nodeState state v = some vs
      → voteLogUpToDate vs.consensus (makeRequestVoteRequest ps.consensus)

private theorem fixed_round {config : Config} {state : State} {c : Configuration}
    {p : NodeID} {ps : NodeState} (reach : (transitionSystem config).Reachable state)
    (member : p ∈ c.nodes) (ready : ReadyElect c p state ps)
    (peers : (c.nodes.erase p).Nonempty)
    : ∃ actions next ns,
        FixedRun config state actions next
        ∧ ReadyElect c p next ns
        ∧ ns.consensus.role = .primary
        ∧ ps.consensus.currentTerm < ns.consensus.currentTerm
        ∧ ns.consensus.log <+: ps.consensus.log
        ∧ (∀ q,
            ns.consensus.sentIndex q = ns.consensus.log.length
            ∧ ns.consensus.matchIndex q = 0)
        ∧ VoterFrame p ns.consensus.currentTerm state next := by
  obtain ⟨found, cfg, live, fresh⟩ := ready
  have prepare : ∃ actions mid ms, FixedRun config state actions mid ∧
      ReadyElect c p mid ms ∧ ms.consensus.role ≠ .primary ∧
      ms.consensus.currentTerm = ps.consensus.currentTerm ∧ ms.consensus.log = ps.consensus.log ∧
      ∀ n, n ≠ p → nodeState mid n = nodeState state n := by
    by_cases role : ps.consensus.role = .primary
    · obtain ⟨old, lookup, running, rest⟩ := live p member
      have eq := Option.some.inj (lookup.symm.trans found)
      subst ps
      let cs := { old.consensus with role := Role.follower, primaryKnown := false }
      let ns := { old with consensus := cs }
      let mid := state.applyNodeStep p ns {}
      have raw : (Consensus.Model.Node.step (CCF.Capabilities.record p) p old.consensus
          (.internal (.timeout .checkQuorum))).run {} = some (cs, {}) := by
        unfold Consensus.Model.Node.step act checkQuorum guard
        rw [ite_eq_left ⟨role, cfg.members.symm ▸ peers⟩]
        rfl
      have stepped : step state (.consensus (.local p (.timeout .checkQuorum))) = some mid :=
        stepNode_enabled (input := .consensus (.internal (.timeout .checkQuorum))) lookup
          (consensus_result (txs := state.rolloutTxs) running rfl raw)
      have now : nodeState mid p = some ns := nodeState_applyNodeStep_eq lookup
      have outside (n : NodeID) (ne : n ≠ p) : nodeState mid n = nodeState state n :=
        nodeState_applyNodeStep_ne ne
      refine ⟨_, mid, ns, .cons stepped (.nil _), ⟨now, ⟨cfg.active, cfg.committed⟩, ?_, ?_⟩,
        by simp [ns, cs], rfl, rfl, outside⟩
      · intro n mem
        by_cases eq : n = p
        · subst n; exact ⟨ns, now, running, rest⟩
        · simp only [Live, outside n eq]; exact live n mem
      · intro v vs mem _ atV
        by_cases eq : v = p
        · subst v
          cases Option.some.inj (atV.symm.trans now)
          exact fresh p old member (live p member) lookup
        · rw [outside v eq] at atV
          exact fresh v vs mem (live v mem) atV
    · exact ⟨[], state, ps, .nil _, ⟨found, cfg, live, fresh⟩, role, rfl, rfl, fun _ _ => rfl⟩
  obtain ⟨front, mid, ms, start, ⟨hit, mc, alive, newest⟩, follower, term, log, outside⟩ := prepare
  have midReach := start.reachable reach
  have signed : ms.consensus.signedActiveConfigurations = [c] := by
    have le := Nat.le_trans mc.committed (commit_le_signature (commit_frontier midReach hit))
    rw [Consensus.Model.Node.NodeState.signedActiveConfigurations, mc.active]
    simp [le]
  obtain ⟨_, next, ns, run, atP, role, ci, runs, _, details, newest'⟩ :=
    elect_with_frame (scope := fun n => n ∈ c.nodes) (voters := c.nodes) midReach hit
      (alive p member) (signed.symm ▸ full_quorum member)
      (fun v mem => ⟨Recovery.mem_configurationMembers_iff.mpr
        ⟨c, by rw [signed]; exact List.mem_cons_self, mem⟩, alive v mem, mem⟩) newest
  obtain ⟨growth, pref, reset, frame⟩ := details follower
  have before : VoterFrame p ns.consensus.currentTerm state mid := by
    intro v ne
    rw [outside v ne]
    refine ⟨rfl, fun a b left right => ?_⟩
    cases Option.some.inj (left.symm.trans right)
    exact ⟨Nat.le_max_left .., .inl rfl⟩
  refine ⟨_, next, ns, start.trans run, ⟨atP,
    mc.truncate pref ci (commit_frontier (run.reachable midReach) atP).1, ?_, newest'⟩,
    role, term ▸ growth, log ▸ pref, reset, before.trans frame⟩
  intro v mem
  by_cases eq : v = p
  · exact eq.symm ▸ runs
  obtain ⟨vs, atV, valid⟩ := live_iff_view.mp (alive v mem)
  obtain ⟨after, later, ledger, _⟩ := voterView frame eq atV
  exact ⟨after, later, (view_congr ledger v).2.mpr valid⟩

private theorem fixed_above {config : Config} {state : State} {c : Configuration}
    {p : NodeID} {ps : NodeState} (target : Nat)
    (reach : (transitionSystem config).Reachable state) (member : p ∈ c.nodes)
    (ready : ReadyElect c p state ps) (peers : (c.nodes.erase p).Nonempty)
    : ∃ actions next ns,
        FixedRun config state actions next
        ∧ ReadyElect c p next ns
        ∧ ns.consensus.role = .primary
        ∧ target < ns.consensus.currentTerm
        ∧ ns.consensus.log <+: ps.consensus.log
        ∧ (∀ q,
            ns.consensus.sentIndex q = ns.consensus.log.length
            ∧ ns.consensus.matchIndex q = 0)
        ∧ VoterFrame p ns.consensus.currentTerm state next := by
  obtain ⟨_, mid, ms, run, ok, role, growth, pref, reset, frame⟩ :=
    fixed_round reach member ready peers
  by_cases enough : target < ms.consensus.currentTerm
  · exact ⟨_, mid, ms, run, ok, role, enough, pref, reset, frame⟩
  obtain ⟨_, next, ns, done, valid, leader, above, shorter, cursors, rest⟩ :=
    fixed_above target (run.reachable reach) member ok peers
  exact ⟨
    _,
    next,
    ns,
    run.trans done,
    valid,
    leader,
    above,
    shorter.trans pref,
    cursors,
    (widen_frame frame (by omega)).trans rest
  ⟩
termination_by target + 1 - ps.consensus.currentTerm
decreasing_by omega

private structure FixedLeader (c : Configuration) (p : NodeID) (state : State)
    (ps : NodeState)
    : Prop where
  found : nodeState state p = some ps
  running : ps.lifecycle = .running
  role : ps.consensus.role = .primary
  cfg : AtConfig c ps.consensus
  member : p ∈ c.nodes

private theorem FixedLeader.retired {config : Config} {state : State} {p : NodeID}
    {c : Configuration} {ps : NodeState} (lead : FixedLeader c p state ps)
    (reach : (transitionSystem config).Reachable state)
    : ¬ps.consensus.isRetiredCommitted p :=
  active_unlatched reach lead.found (lead.cfg.members.symm ▸ lead.member)

private def CopyFrom (cs qs : FixedCS) (q : NodeID) : Prop :=
  (cs.matchIndex q = 0
    ∧ qs.commitIndex ≤ cs.sentIndex q
    ∧ cs.sentIndex q ≤ cs.log.length
    ∧ (qs.currentTerm < cs.currentTerm
        ∨ (qs.currentTerm = cs.currentTerm ∧ qs.isNewFollower = true))
    ∧ qs.committedLog <+: cs.log
    ∧ ∀ e ∈ qs.log, e.term < cs.currentTerm)
  ∨ (qs.log <+: cs.log ∧ qs.log.length = cs.sentIndex q ∧ qs.currentTerm ≤ cs.currentTerm)

private structure Prepared (c : Configuration) (p : NodeID) (state : State)
    (ps : NodeState)
    : Prop
    extends FixedLeader c p state ps where
  clean : NoPending ps.consensus
  peers
    : ∀ q ∈ c.nodes.erase p,
        ∃ qs,
          nodeState state q = some qs
          ∧ qs.lifecycle = .running
          ∧ CopyFrom ps.consensus qs.consensus q

private theorem prepare_fixed {config : Config} {state : State} {c : Configuration}
    (reach : (transitionSystem config).Reachable state)
    (nonempty : c.nodes.Nonempty)
    (stable : ∀ n ∈ c.nodes, ∃ ns, nodeState state n = some ns ∧ AtConfig c ns.consensus)
    (live : ∀ n ∈ c.nodes, Live state n)
    : ∃ actions final p ps,
        FixedRun config state actions final ∧ Prepared c p final ps := by
  obtain ⟨n, mem⟩ := nonempty
  obtain ⟨p, ps, found, alive, member, fresh⟩ :=
    freshest_live_candidate_where (select := fun n => n ∈ c.nodes) reach ⟨n, live n mem, mem⟩
  obtain ⟨old, lookup, cfg⟩ := stable p member
  have eq := Option.some.inj (lookup.symm.trans found)
  subst old
  by_cases peers : (c.nodes.erase p).Nonempty
  · obtain ⟨_, final, fs, run, ⟨atP, fc, allLive, _⟩, role, above, pref, reset, frame⟩ :=
      fixed_above (Recovery.maxTermOfNodes state.toConsensusState.nodes) reach member
        ⟨found, cfg, live, fun v vs inC lv => fresh v vs lv inC⟩ peers
    obtain ⟨older, ready⟩ := campaign_cursors reach run.run found atP role above pref reset frame
    obtain ⟨self, hit, running, _⟩ := allLive p member
    refine ⟨_, final, p, fs, run, ⟨⟨atP, (Option.some.inj (hit.symm.trans atP)) ▸ running, role, fc, member⟩,
      Recovery.no_term_sig_of_gt_all older, ?_⟩⟩
    intro q hq
    obtain ⟨ne, inC⟩ := CCF.Finset.mem_erase.mp hq
    obtain ⟨qs, atQ, runs, _⟩ := allLive q inC
    exact ⟨qs, atQ, runs, .inl (ready q qs ne atQ)⟩
  have signed : ps.consensus.signedActiveConfigurations = [c] := by
    have le := Nat.le_trans cfg.committed (commit_le_signature (commit_frontier reach found))
    rw [Consensus.Model.Node.NodeState.signedActiveConfigurations, cfg.active]
    simp [le]
  obtain ⟨_, mid, ms, start, atP, role, ci, runs, _, details, _⟩ :=
    elect_with_frame (scope := fun n => n ∈ c.nodes) (voters := c.nodes) reach found alive
      (signed.symm ▸ full_quorum member)
      (fun v h => ⟨Recovery.mem_configurationMembers_iff.mpr
        ⟨c, by rw [signed]; exact List.mem_cons_self, h⟩, live v h, h⟩)
      (fun v vs inC lv => fresh v vs lv inC)
  have solo (cs : FixedCS) (h : AtConfig c cs) : cs.activeMembers ⊆ {p} := by
    intro v inV
    rw [h.members] at inV
    exact CCF.Finset.mem_singleton.mpr (by
      apply Decidable.byContradiction
      exact fun ne => peers ⟨v, CCF.Finset.mem_erase.mpr ⟨ne, inV⟩⟩)
  have finish {t : State} {ns : NodeState} {actions : List Action}
      (run : FixedRun config state actions t) (lead : FixedLeader c p t ns) :
      ∃ actions final p ps, FixedRun config state actions final ∧ Prepared c p final ps := by
    have projected := projected_reachable (run.reachable reach)
    have latch := Recovery.retiredCommittedIndex_none_of_not_retired projected
      (List.mem_map.mpr ⟨(p, ns), nodeState_member lead.found, rfl⟩)
      (lead.retired (run.reachable reach))
    obtain ⟨_, final, fs, post, last, single, full, hist, grow⟩ :=
      sign_solo (run.reachable reach) lead.found ⟨lead.running, lead.role, latch, solo _ lead.cfg,
        by change p ∈ latest ns.consensus; rw [lead.cfg.last]; exact member⟩ (by
        intro other mem
        rw [lead.cfg.active] at mem
        exact (List.mem_singleton.mp mem).symm ▸ (show c.nodes.Nonempty from ⟨p, member⟩))
    exact ⟨_, final, p, fs, run.trans post, ⟨⟨last, single.running, single.role,
      lead.cfg.extend hist grow, member⟩, clean_full full, fun q h => (peers ⟨q, h⟩).elim⟩⟩
  by_cases primary : ps.consensus.role = .primary
  · obtain ⟨old, atOld, running, _⟩ := alive
    exact finish (.nil _) ⟨found, (Option.some.inj (atOld.symm.trans found)) ▸ running, primary, cfg, member⟩
  obtain ⟨old, atOld, running, _⟩ := runs
  exact finish start
    ⟨
      atP,
      (Option.some.inj (atOld.symm.trans atP)) ▸ running,
      role,
      cfg.truncate (details primary).2.1 ci
        (commit_frontier (start.reachable reach) atP).1,
      member
    ⟩

end PqIdentity.Proofs
