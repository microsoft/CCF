module

public import PqIdentity.Properties.Recoverability
public import CCF.Execution

import all PqIdentity.Proofs.Election
import all PqIdentity.Proofs.LiveQuorum
import PqIdentity.Proofs.Projection
import PqIdentity.Proofs.Steps
import CCF.Proofs.Finset
import all PqIdentity.Proofs.Consensus.Replication
import all Consensus.Proofs.Direct

@[expose] public section

namespace PqIdentity.Proofs

open Model Properties
open Consensus.Model.Node hiding NodeID NodeState step
open Model.Node (NodeState)
open Consensus.Proofs

private def Freshest (state : State) (ps : NodeState) : Prop :=
  ∀ v vs,
    Live state v
    → nodeState state v = some vs
    → voteLogUpToDate vs.consensus (makeRequestVoteRequest ps.consensus)

private theorem step_down {config : Config} {state : State} {p : NodeID} {ps : NodeState}
    (reach : (transitionSystem config).Reachable state) (quorum : QuorumLive state)
    (found : nodeState state p = some ps) (role : ps.consensus.role = .primary)
    (live : Live state p) (fresh : Freshest state ps)
    (other : (ps.consensus.activeMembers.erase p).Nonempty)
    : ∃ next ns,
        step state (.consensus (.local p (.timeout .checkQuorum))) = some next
        ∧ nodeState next p = some ns
        ∧ ns.consensus.role ≠ .primary
        ∧ ns.consensus.currentTerm = ps.consensus.currentTerm
        ∧ ns.consensus.log = ps.consensus.log
        ∧ QuorumLive next
        ∧ Live next p
        ∧ Freshest next ns
        ∧ ∀ n, n ≠ p → nodeState next n = nodeState state n := by
  classical
  obtain ⟨old, lookup, running, member⟩ := live
  have eq := Option.some.inj (lookup.symm.trans found)
  subst ps
  let cs := { old.consensus with role := Role.follower, primaryKnown := false }
  let ns := { old with consensus := cs }
  let next := state.applyNodeStep p ns {}
  have raw : (Consensus.Model.Node.step (CCF.Capabilities.record p) p old.consensus
      (.internal (.timeout .checkQuorum))).run {} = some (cs, {}) := by
    unfold Consensus.Model.Node.step act checkQuorum guard
    rw [ite_eq_left ⟨role, other⟩]
    rfl
  have stepped : step state (.consensus (.local p (.timeout .checkQuorum))) = some next :=
    stepNode_enabled (input := .consensus (.internal (.timeout .checkQuorum))) lookup
      (consensus_result (txs := state.rolloutTxs) running rfl raw)
  have now : nodeState next p = some ns := nodeState_applyNodeStep_eq lookup
  have outside (n : NodeID) (ne : n ≠ p) : nodeState next n = nodeState state n :=
    nodeState_applyNodeStep_ne ne
  have alive : Live next p := ⟨ns, now, running, member⟩
  have liveEq : Live next = Live state := by
    funext n
    apply propext
    by_cases eq : n = p
    · subst n
      exact iff_of_true alive ⟨old, lookup, running, member⟩
    · simp only [Live, outside n eq]
  refine ⟨next, ns, stepped, now, by simp [ns, cs], rfl, rfl, ?_, alive, ?_, outside⟩
  · refine ⟨⟨p, alive⟩, ?_⟩
    intro n vs inNodes c mem
    have nextReach := Recovery.Run.reachable reach
      (Recovery.Run.single (a := Action.consensus (.local p (.timeout .checkQuorum))) stepped)
    have atN := found_of_member nextReach inNodes
    change c.nodes.card < 2 * (c.nodes.filter (Live next)).card
    rw [liveEq]
    by_cases eq : n = p
    · subst n
      cases Option.some.inj (atN.symm.trans now)
      exact quorum.2 _ _ (nodeState_member lookup) c mem
    · rw [outside n eq] at atN
      exact quorum.2 _ _ (nodeState_member atN) c mem
  · intro n vs liveV atV
    rw [liveEq] at liveV
    by_cases eq : n = p
    · subst n
      cases Option.some.inj (atV.symm.trans now)
      exact fresh p old liveV lookup
    · rw [outside n eq] at atV
      exact fresh n vs liveV atV

private theorem widen_frame {p : NodeID} {a b : Nat} {s t : State}
    (frame : VoterFrame p a s t) (le : a ≤ b)
    : VoterFrame p b s t := by
  intro v ne
  obtain ⟨ledger, terms⟩ := frame v ne
  refine ⟨ledger, fun bs as before after => ?_⟩
  obtain ⟨bound, reset⟩ := terms bs as before after
  exact ⟨by omega, reset⟩

open Classical in
private theorem campaign_above {config : Config} {state : State} {p : NodeID}
    {ps : NodeState} (target : Nat) (reach : (transitionSystem config).Reachable state)
    (quorum : QuorumLive state) (found : nodeState state p = some ps)
    (role : ps.consensus.role = .primary) (live : Live state p)
    (fresh : Freshest state ps)
    : ∃ actions final fs,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some fs
        ∧ fs.consensus.role = .primary
        ∧ QuorumLive final
        ∧ Live final p
        ∧ (¬(fs.consensus.activeMembers.erase p).Nonempty
            ∨ (target < fs.consensus.currentTerm
                ∧ fs.consensus.log <+: ps.consensus.log
                ∧ (∀ q,
                    fs.consensus.sentIndex q = fs.consensus.log.length
                    ∧ fs.consensus.matchIndex q = 0)
                ∧ VoterFrame p fs.consensus.currentTerm state final)) := by
  by_cases peers : (ps.consensus.activeMembers.erase p).Nonempty
  · obtain ⟨mid, ms, timeout, midP, follower, term, log, majority, alive, newest, untouched⟩ :=
      step_down reach quorum found role live fresh peers
    have first : CCF.Execution.Run (transitionSystem config) state
        [.consensus (.local p (.timeout .checkQuorum))] mid := .cons timeout (.nil _)
    have midReach := Recovery.Run.reachable reach first
    obtain ⟨actions, next, ns, run, atP, leader, _, running, preserve, details, stillFresh⟩ :=
      elect_with_frame (scope := fun _ => True) midReach midP alive
        (live_signed_quorum midReach majority midP alive)
        (fun _ mem => ⟨(CCF.Finset.mem_filter.mp mem).1, (CCF.Finset.mem_filter.mp mem).2, trivial⟩)
        (fun v vs _ => newest v vs)
    obtain ⟨increase, shorter, cursors, frame⟩ := details follower
    rw [log] at shorter
    rw [term] at increase
    have voters := preserve majority
    have prefixRun := Recovery.Run.trans first run.run
    have before : VoterFrame p ns.consensus.currentTerm state mid := by
      intro v ne
      rw [untouched v ne]
      refine ⟨rfl, fun a b left right => ?_⟩
      cases Option.some.inj (left.symm.trans right)
      exact ⟨Nat.le_max_left .., .inl rfl⟩
    have joined := before.trans frame
    by_cases enough : target < ns.consensus.currentTerm
    · exact ⟨_, next, ns, prefixRun, atP, leader, voters, running, .inr ⟨enough, shorter, cursors, joined⟩⟩
    obtain ⟨tail, final, fs, done, lastP, primary, liveQ, liveP, outcome⟩ :=
      campaign_above target (Recovery.Run.reachable reach prefixRun) voters atP leader running
        (fun n vs => stillFresh n vs trivial)
    refine ⟨_, final, fs, Recovery.Run.trans prefixRun done, lastP, primary, liveQ, liveP, ?_⟩
    rcases outcome with solo | ⟨above, prefixLog, reset, rest⟩
    · exact .inl solo
    · exact .inr ⟨above, prefixLog.trans shorter, reset, (widen_frame joined (by omega)).trans rest⟩
  · exact ⟨[], state, ps, .nil _, found, role, quorum, live, .inl peers⟩
termination_by target + 1 - ps.consensus.currentTerm
decreasing_by omega

private theorem campaign_cursors {config : Config} {mid final : State} {p : NodeID}
    {mp ps : NodeState} {actions : List Action}
    (midReach : (transitionSystem config).Reachable mid)
    (run : CCF.Execution.Run (transitionSystem config) mid actions final)
    (atP : nodeState mid p = some mp) (found : nodeState final p = some ps)
    (role : ps.consensus.role = .primary)
    (above
      : Recovery.maxTermOfNodes mid.toConsensusState.nodes < ps.consensus.currentTerm)
    (shorter : ps.consensus.log <+: mp.consensus.log)
    (cursors
      : ∀ q,
          ps.consensus.sentIndex q = ps.consensus.log.length
          ∧ ps.consensus.matchIndex q = 0)
    (frame : VoterFrame p ps.consensus.currentTerm mid final)
    : (∀ e ∈ ps.consensus.log, e.term < ps.consensus.currentTerm)
      ∧ ∀ q qs,
          q ≠ p
          → nodeState final q = some qs
          → ps.consensus.matchIndex q = 0
            ∧ qs.consensus.commitIndex ≤ ps.consensus.sentIndex q
            ∧ ps.consensus.sentIndex q ≤ ps.consensus.log.length
            ∧ (qs.consensus.currentTerm < ps.consensus.currentTerm
                ∨ (qs.consensus.currentTerm = ps.consensus.currentTerm
                    ∧ qs.consensus.isNewFollower = true))
            ∧ qs.consensus.committedLog <+: ps.consensus.log
            ∧ ∀ e ∈ qs.consensus.log, e.term < ps.consensus.currentTerm := by
  have fresh (n : NodeID) (ns : NodeState) (mem : (n, ns) ∈ mid.nodes) :
      ns.consensus.currentTerm < ps.consensus.currentTerm :=
    Nat.lt_of_le_of_lt (Recovery.currentTerm_le_maxTermOfNodes
      (ns := mid.toConsensusState.nodes) (u := n) (List.mem_map_of_mem mem)) above
  have entries (n : NodeID) (ns : NodeState) (mem : (n, ns) ∈ mid.nodes) :
      ∀ e ∈ ns.consensus.log, e.term < ps.consensus.currentTerm := by
    have bound := Recovery.terms_lt_succ_of_reachable (projected_reachable midReach)
      (List.mem_map.mpr ⟨(n, ns), mem, rfl⟩)
    exact fun e h => Nat.lt_of_lt_of_le (bound e h) (fresh n ns mem)
  refine ⟨fun e h => entries p mp (nodeState_member atP) e (shorter.mem h), ?_⟩
  intro q qs ne peer
  obtain ⟨ledger, terms⟩ := frame q ne
  rw [peer] at ledger
  obtain ⟨before, earlier, same⟩ := Option.map_eq_some_iff.mp ledger
  have log : before.consensus.log = qs.consensus.log := congrArg (fun x => x.2.1) same
  have commit : before.consensus.commitIndex = qs.consensus.commitIndex :=
    congrArg (fun x => x.2.2.1) same
  have pref := fresh_primary_extends_committed_log midReach run earlier found role fresh
  unfold Consensus.Model.Node.NodeState.committedLog at pref
  rw [log, commit] at pref
  have size := pref.length_le
  rw [List.length_take, Nat.min_eq_left (commit_frontier (Recovery.Run.reachable midReach run) peer).1] at size
  obtain ⟨sent, zero⟩ := cursors q
  rw [sent]
  refine ⟨zero, size, Nat.le_refl _, ?_, pref, ?_⟩
  · obtain ⟨bound, unchanged | newFollower⟩ := terms before qs earlier peer
    · rw [unchanged]
      exact .inl (fresh q before (nodeState_member earlier))
    · have lower := fresh q before (nodeState_member earlier)
      exact (Nat.lt_or_eq_of_le (show qs.consensus.currentTerm ≤ ps.consensus.currentTerm by omega)).imp_right
        (fun eq => ⟨eq, newFollower⟩)
  · rw [← log]
    exact entries q before (nodeState_member earlier)

/-- A fresh campaign leaves every peer ready for backtracking, except when
there are no peers and the primary can commit alone. -/
theorem elect_replication_primary {config : Config} {state : State}
    (reach : (transitionSystem config).Reachable state) (quorum : QuorumLive state)
    : ∃ actions final p ps,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some ps
        ∧ ps.consensus.role = .primary
        ∧ QuorumLive final
        ∧ Live final p
        ∧ (¬(ps.consensus.activeMembers.erase p).Nonempty
            ∨ ((∀ e ∈ ps.consensus.log, e.term < ps.consensus.currentTerm)
                ∧ ∀ q qs,
                    q ≠ p
                    → nodeState final q = some qs
                    → ps.consensus.matchIndex q = 0
                      ∧ qs.consensus.commitIndex ≤ ps.consensus.sentIndex q
                      ∧ ps.consensus.sentIndex q ≤ ps.consensus.log.length
                      ∧ (qs.consensus.currentTerm < ps.consensus.currentTerm
                          ∨ (qs.consensus.currentTerm = ps.consensus.currentTerm
                              ∧ qs.consensus.isNewFollower = true))
                      ∧ qs.consensus.committedLog <+: ps.consensus.log
                      ∧ ∀ e ∈ qs.consensus.log, e.term < ps.consensus.currentTerm)) := by
  obtain ⟨start, mid, p, mp, first, atP, primary, alive, majority, newest⟩ :=
    elect_live_primary reach quorum
  let target := Recovery.maxTermOfNodes mid.toConsensusState.nodes
  have midReach := Recovery.Run.reachable reach first
  obtain ⟨tail, final, ps, run, found, role, liveQ, liveP, result⟩ :=
    campaign_above target midReach majority atP primary alive newest
  refine ⟨_, final, p, ps, Recovery.Run.trans first run, found, role, liveQ, liveP, ?_⟩
  rcases result with solo | ⟨above, shorter, cursors, frame⟩
  · exact .inl solo
  exact .inr (campaign_cursors midReach run atP found role above shorter cursors frame)

end PqIdentity.Proofs
