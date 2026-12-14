module

public import PqIdentity.Proofs.FixedRun

import all PqIdentity.Proofs.FixedElection
import all PqIdentity.Proofs.Forward
import all PqIdentity.Proofs.QuorumCommit
import all PqIdentity.Proofs.Reconfiguration
import all PqIdentity.Proofs.PrimarySteps
import all PqIdentity.Proofs.ActivationPull
import all PqIdentity.Proofs.Election
import all PqIdentity.Proofs.LiveQuorum
import PqIdentity.Proofs.Steps
import all PqIdentity.Proofs.Consensus.Replication
import all Consensus.Proofs.SafetyInvariant
import CCF.Proofs.Finset

@[expose] public section

namespace PqIdentity.Proofs

open Model Properties
open Model.Node (NodeState Effects)
open Consensus.Model.Node hiding NodeID NodeState step
open Consensus.Proofs

private def TrustedAll (c : Configuration) (state : State) (ps : NodeState) : Prop :=
  ∀ n ∈ c.nodes, (ps.speculativeView state.rolloutTxs).validAttestation n = true

private def ToCopy (cs qs : FixedCS) (q : NodeID) : Prop :=
  CopyFrom cs qs q ∧ ¬cs.log <+: qs.log

private def Copied (cs qs : FixedCS) (q : NodeID) : Prop :=
  qs.log = cs.log ∧ cs.sentIndex q = cs.log.length ∧ qs.currentTerm ≤ cs.currentTerm

private def PendingOrDone (cs : FixedCS) (c : Configuration) (p : NodeID)
    (rest : List NodeID)
    : Prop :=
  cs.commitIndex = cs.log.length
  ∨ (cs.commitIndex < cs.log.length
      ∧ OnlyTail cs
      ∧ highestCommittableIndex cs p = cs.commitIndex
      ∧ ∀ q ∈ c.nodes, q = p ∨ q ∈ rest ∨ cs.log.length ≤ cs.matchIndex q)

private structure Round (c : Configuration) (p : NodeID) (rest : List NodeID)
    (state : State) (ps : NodeState)
    : Prop
    extends FixedLeader c p state ps where
  trust : TrustedAll c state ps
  last
    : entryAt? ps.consensus.log ps.consensus.log.length
      = some ⟨ps.consensus.currentTerm, .signature⟩
  progress : PendingOrDone ps.consensus c p rest
  peers
    : ∀ q ∈ c.nodes.erase p,
        ∃ qs,
          nodeState state q = some qs
          ∧ qs.lifecycle = .running
          ∧ (if q ∈ rest then
                ToCopy ps.consensus qs.consensus q
              else
                Copied ps.consensus qs.consensus q)

private theorem CopyFrom.extend {cs qs : FixedCS} {q : NodeID} {extra : List Entry}
    (ready : CopyFrom cs qs q)
    : CopyFrom { cs with log := cs.log ++ extra } qs q := by
  rcases ready with ⟨reset, lo, hi, term, pref, old⟩ | ⟨pref, size, term⟩
  · exact .inl ⟨reset, lo, Nat.le_trans hi (List.prefix_append ..).length_le, term,
      pref.trans (List.prefix_append ..), old⟩
  · exact .inr ⟨pref.trans (List.prefix_append ..), size, term⟩

private theorem begin_round {config : Config} {state : State} {p : NodeID}
    {c : Configuration} {ps : NodeState}
    (reach : (transitionSystem config).Reachable state) (plan : Prepared c p state ps)
    (trust : TrustedAll c state ps)
    : ∃ actions next ns,
        FixedRun config state actions next
        ∧ Round c p (c.nodes.erase p).sort next ns
        ∧ tablesOfLog next.rolloutTxs ns.consensus.log
          = tablesOfLog state.rolloutTxs ps.consensus.log := by
  have nonempty : ps.consensus.log ≠ [] := by
    intro eq
    have active := plan.cfg.active
    simp [Consensus.Model.Node.NodeState.activeConfigurations, activeConfigurations,
      configurationHistory, eq] at active
  obtain ⟨_, next, ns, run, found, live, store, others, ahead, last, only, result⟩ :=
    perform_sign reach plan.found plan.running plan.role (plan.retired reach) nonempty plan.clean
  let sig : Entry := ⟨ps.consensus.currentTerm, .signature⟩
  let ext := { ps.consensus with log := ps.consensus.log ++ [sig] }
  have cfg : AtConfig c ext := plan.cfg.extend
    (Recovery.configurationHistory_append_no_cfg _ _ (by simp [sig, EntryContent.metadata])) (Nat.le_refl _)
  have fields : ns.consensus.log = ext.log ∧ ns.consensus.currentTerm = ext.currentTerm ∧
      ns.consensus.sentIndex = ext.sentIndex ∧ ns.consensus.matchIndex = ext.matchIndex ∧
      AtConfig c ns.consensus ∧ ns.consensus.role = .primary ∧
      PendingOrDone ns.consensus c p (c.nodes.erase p).sort := by
    rcases result with ⟨eq, stable⟩ | ⟨eq, _⟩
    · rw [eq]
      refine ⟨rfl, rfl, rfl, rfl, cfg, plan.role, .inr ⟨ahead, only, stable, ?_⟩⟩
      intro q mem
      by_cases same : q = p
      · exact .inl same
      exact .inr (.inl (CCF.Finset.mem_sort.mpr (CCF.Finset.mem_erase.mpr ⟨same, mem⟩)))
    · change ns.consensus = ext.recordCommit p ext.log.length at eq
      have log : ns.consensus.log = ext.log := by rw [eq, Ledger.NodeState.recordCommit_log]
      have ci : ns.consensus.commitIndex = ext.log.length := by
        rw [eq, Ledger.NodeState.recordCommit_commitIndex]
      have fixed := cfg.extend (b := ns.consensus) (by rw [log]) (ci.symm ▸ Nat.le_of_lt ahead)
      have keep := active_unlatched (run.reachable reach) found (fixed.members.symm ▸ plan.member)
      refine ⟨log, ?_, ?_, ?_, fixed, ?_, .inl (ci.trans (congrArg List.length log.symm))⟩
      all_goals
        rw [eq] at keep ⊢
        unfold Consensus.Model.Node.NodeState.recordCommit at keep ⊢
        dsimp only at keep ⊢
        split at keep <;> rename_i h
        · exact (keep h.2).elim
        · rw [ite_eq_right h] <;> exact plan.role
  obtain ⟨log, term, sent, matched, fixed, role, progress⟩ := fields
  have tables : tablesOfLog next.rolloutTxs ns.consensus.log =
      tablesOfLog state.rolloutTxs ps.consensus.log := by
    rw [log, store]
    simp [ext, sig, tablesOfLog]
  refine ⟨
    _,
    next,
    ns,
    run,
    ⟨
      ⟨found, live, role, fixed, plan.member⟩,
      ?_,
      by rw [log, term]; exact last,
      progress,
      ?_
    ⟩,
    tables
  ⟩
  · intro n mem
    change (tablesOfLog next.rolloutTxs ns.consensus.log).validAttestation n = true
    rw [tables]
    exact trust n mem
  intro q mem
  obtain ⟨qs, hit, runs, ready⟩ := plan.peers q mem
  refine ⟨qs, (others q (CCF.Finset.mem_erase.mp mem).1).trans hit, runs, ?_⟩
  rw [ite_eq_left (CCF.Finset.mem_sort.mpr mem)]
  unfold ToCopy CopyFrom
  rw [log, term, sent, matched]
  refine ⟨ready.extend, fun pref => ?_⟩
  rcases ready with ⟨_, _, _, _, _, old⟩ | ⟨sub, _⟩
  · exact (Nat.lt_irrefl _ (old sig (pref.mem (List.mem_append_right _ List.mem_cons_self))))
  · have le := Nat.le_trans pref.length_le sub.length_le
    simp [ext] at le
    omega

private theorem copy_peer {config : Config} {state : State} {p q : NodeID}
    {c : Configuration} {ps qs : NodeState}
    (reach : (transitionSystem config).Reachable state) (lead : FixedLeader c p state ps)
    (trust : TrustedAll c state ps) (mem : q ∈ c.nodes.erase p)
    (peer : nodeState state q = some qs) (alive : qs.lifecycle = .running)
    (todo : ToCopy ps.consensus qs.consensus q)
    : ∃ actions next np nq,
        FixedRun config state actions next
        ∧ nodeState next p = some np
        ∧ nodeState next q = some nq
        ∧ np.lifecycle = .running
        ∧ nq.lifecycle = .running
        ∧ np.consensus
          = {
            ps.consensus with
              sentIndex :=
                CCF.Function.update ps.consensus.sentIndex q ps.consensus.log.length
          }
        ∧ nq.consensus.log = ps.consensus.log
        ∧ nq.consensus.currentTerm ≤ ps.consensus.currentTerm
        ∧ replyAt p q ps.consensus.currentTerm ps.consensus.log.length
          ∈ next.consensusNetwork
        ∧ next.rolloutTxs = state.rolloutTxs
        ∧ ∀ n, n ≠ p → n ≠ q → nodeState next n = nodeState state n := by
  have member : q ∈ ps.consensus.activeMembers.erase p := lead.cfg.members.symm ▸ mem
  have attested := trust q (CCF.Finset.mem_erase.mp mem).2
  obtain ⟨ready, fresh⟩ := todo
  rcases ready with ⟨reset, lo, hi, term, prefixLog, _⟩ | ⟨pref, size, term⟩
  · obtain ⟨_, next, np, nq, run, atP, atQ, runs, live, update, log, _, bound, reply, store, other⟩ :=
      replicate_live_peer reach lead.found peer lead.running alive lead.role (lead.retired reach)
        member attested reset lo hi term prefixLog fresh
    exact ⟨_, next, np, nq, run, atP, atQ, runs, live, update, log, bound, reply, store, other⟩
  · have ready : Ready ps.consensus qs.consensus q := by
      refine ⟨size ▸ (commit_frontier reach peer).1, ?_, term, .inr (.inr size)⟩
      rw [← size, ← List.prefix_iff_eq_take.mp pref]
      exact List.prefix_refl _
    have within : ps.consensus.sentIndex q < ps.consensus.log.length := by
      rw [← size]
      apply Nat.lt_of_le_of_ne pref.length_le
      intro eq
      exact fresh (by rw [pref.eq_of_length eq]; exact List.prefix_refl _)
    obtain ⟨_, next, nq, run, atP, atQ, live, log, _, bound, reply, store, other⟩ :=
      forward_all reach lead.found peer lead.running alive lead.role (lead.retired reach)
        member attested ready within fresh
    exact ⟨_, next, _, nq, run, atP, atQ, lead.running, live, rfl, log, bound, reply, store, other⟩

private theorem finish_copy {config : Config} {state : State} {p q : NodeID}
    {c : Configuration} {ps : NodeState} {rest : List NodeID}
    (reach : (transitionSystem config).Reachable state) (lead : FixedLeader c p state ps)
    (mem : q ∈ c.nodes.erase p) (progress : PendingOrDone ps.consensus c p (q :: rest))
    (ack
      : replyAt p q ps.consensus.currentTerm ps.consensus.log.length
        ∈ state.consensusNetwork)
    : ∃ actions next ns,
        FixedRun config state actions next
        ∧ FixedLeader c p next ns
        ∧ PendingOrDone ns.consensus c p rest
        ∧ ns.consensus.log = ps.consensus.log
        ∧ ns.consensus.currentTerm = ps.consensus.currentTerm
        ∧ ns.consensus.sentIndex = ps.consensus.sentIndex
        ∧ (∀ n, n ≠ q → ns.consensus.matchIndex n = ps.consensus.matchIndex n)
        ∧ next.rolloutTxs = state.rolloutTxs
        ∧ ∀ n, n ≠ p → nodeState next n = nodeState state n := by
  rcases progress with done | ⟨ahead, only, _, support⟩
  · exact ⟨[], state, ps, .nil _, lead, .inl done, rfl, rfl, rfl, fun _ _ => rfl, rfl, fun _ _ => rfl⟩
  obtain ⟨env, next, ns, deliver, found, running, log, term, sent, matched, result, txs, others⟩ :=
    deliver_tail lead.found lead.running lead.role (lead.cfg.members.symm ▸ mem) ahead only ack
  have run : FixedRun config state [.consensus (.deliver env)] next := .cons deliver (.nil _)
  have fields : FixedLeader c p next ns ∧ PendingOrDone ns.consensus c p rest := by
    rcases result with ⟨ci, status⟩ | ⟨eq, stable⟩
    · have cfg := lead.cfg.extend (b := ns.consensus) (by rw [log]) (ci.symm ▸ Nat.le_of_lt ahead)
      have keep := active_unlatched (run.reachable reach) found (cfg.members.symm ▸ lead.member)
      exact ⟨⟨found, running, status.resolve_right keep, cfg, lead.member⟩,
        .inl (ci.trans (congrArg List.length log.symm))⟩
    · refine ⟨⟨found, running, by rw [eq]; exact lead.role, ?_, lead.member⟩,
        .inr ⟨by rw [eq]; exact ahead, by rw [eq]; exact only, stable, ?_⟩⟩
      · rw [eq]; exact ⟨lead.cfg.active, lead.cfg.committed⟩
      intro n member
      by_cases same : n = q
      · exact .inr (.inr (by simp [eq, matchedTail, CCF.Function.update, same, Nat.le_max_right]))
      simpa [eq, matchedTail, CCF.Function.update, same] using support n member
  refine ⟨_, next, ns, run, fields.1, fields.2, log, term, sent, ?_, txs, others⟩
  intro n ne
  simp [matched, matchedTail, CCF.Function.update, ne]

private theorem round_step {config : Config} {state : State} {p q : NodeID}
    {c : Configuration} {ps : NodeState} {rest : List NodeID}
    (reach : (transitionSystem config).Reachable state)
    (round : Round c p (q :: rest) state ps) (mem : q ∈ c.nodes.erase p)
    (distinct : q ∉ rest)
    : ∃ actions next ns,
        FixedRun config state actions next
        ∧ Round c p rest next ns
        ∧ ns.consensus.log = ps.consensus.log
        ∧ next.rolloutTxs = state.rolloutTxs := by
  obtain ⟨qs, atQ, running, ready⟩ := round.peers q mem
  rw [ite_eq_left List.mem_cons_self] at ready
  obtain ⟨_, mid, mp, mq, run, midP, midQ, liveP, liveQ, update, copied, bound, ack, store, other⟩ :=
    copy_peer reach round.toFixedLeader round.trust mem atQ running ready
  have lead : FixedLeader c p mid mp :=
    ⟨midP, liveP, by rw [update]; exact round.role,
      by rw [update]; exact ⟨round.cfg.active, round.cfg.committed⟩, round.member⟩
  have progress : PendingOrDone mp.consensus c p (q :: rest) := by
    rw [update]; exact round.progress
  obtain ⟨_, next, ns, done, leader, newProgress, log, term, sent, matched, txs, outside⟩ :=
    finish_copy (run.reachable reach) lead mem progress (by rw [update]; exact ack)
  rw [update] at log term sent matched
  dsimp only at log term sent matched
  have payload := txs.trans store
  refine ⟨
    _,
    next,
    ns,
    run.trans done,
    ⟨leader, ?_, by rw [log, term]; exact round.last, newProgress, ?_⟩,
    log,
    payload
  ⟩
  · intro n inC
    rw [Node.NodeState.speculativeView, payload, log]
    exact round.trust n inC
  intro n inC
  have ne := (CCF.Finset.mem_erase.mp inC).1
  by_cases eq : n = q
  · subst n
    refine ⟨mq, (outside q ne).trans midQ, liveQ, ?_⟩
    rw [ite_eq_right distinct]
    unfold Copied
    rw [log, term, sent]
    exact ⟨copied, by simp [CCF.Function.update], bound⟩
  obtain ⟨vs, hit, alive, before⟩ := round.peers n inC
  refine ⟨vs, (outside n ne).trans ((other n ne eq).trans hit), alive, ?_⟩
  simp only [List.mem_cons, eq, false_or] at before
  simp only [ToCopy, CopyFrom, Copied, log, term, sent, matched n eq, CCF.Function.update,
    eq, ite_false]
  exact before

private theorem copy_all {config : Config} {state : State} {p : NodeID}
    {c : Configuration} {ps : NodeState} (rest : List NodeID)
    (reach : (transitionSystem config).Reachable state) (round : Round c p rest state ps)
    (subset : ∀ q ∈ rest, q ∈ c.nodes.erase p) (distinct : rest.Nodup)
    : ∃ actions next ns,
        FixedRun config state actions next
        ∧ Round c p [] next ns
        ∧ ns.consensus.log = ps.consensus.log
        ∧ next.rolloutTxs = state.rolloutTxs := by
  induction rest generalizing state ps with
  | nil => exact ⟨[], state, ps, .nil _, round, rfl, rfl⟩
  | cons q rest ih =>
      obtain ⟨ne, unique⟩ := List.nodup_cons.mp distinct
      obtain ⟨_, mid, ms, run, ready, log, txs⟩ :=
        round_step reach round (subset q List.mem_cons_self) ne
      obtain ⟨_, next, ns, post, done, eq, store⟩ :=
        ih (run.reachable reach) ready (fun n h => subset n (List.mem_cons_of_mem _ h)) unique
      exact ⟨_, next, ns, run.trans post, done, eq.trans log, store.trans txs⟩

private theorem Round.full {state : State} {p : NodeID} {c : Configuration}
    {ps : NodeState} (round : Round c p [] state ps)
    : ps.consensus.commitIndex = ps.consensus.log.length := by
  rcases round.progress with done | ⟨ahead, only, stable, support⟩
  · exact done
  have quorum : hasQuorum ps.consensus.activeConfigurations c.nodes := by
    rw [round.cfg.active]
    exact full_quorum round.member
  have full := quorum_commits (p := p) ahead (by simp [isSignatureAt, round.last])
    (by simp [termAt, round.last]) only quorum (by
      intro q mem
      rw [round.cfg.members]
      exact ⟨mem, by simpa using support q mem⟩)
  exact stable.symm.trans full

private def InSync (cs qs : FixedCS) (q : NodeID) : Prop :=
  Copied cs qs q ∧ qs.commitIndex = qs.log.length

private structure Synchronized (c : Configuration) (p : NodeID) (state : State)
    (ps : NodeState)
    : Prop
    extends FixedLeader c p state ps where
  trust : TrustedAll c state ps
  full : ps.consensus.commitIndex = ps.consensus.log.length
  sync
    : ∀ q ∈ c.nodes.erase p,
        ∃ qs,
          nodeState state q = some qs
          ∧ qs.lifecycle = .running
          ∧ InSync ps.consensus qs.consensus q

private theorem announce_one {config : Config} {state : State} {p q : NodeID}
    {c : Configuration} {ps qs : NodeState}
    (reach : (transitionSystem config).Reachable state) (lead : FixedLeader c p state ps)
    (signed : isSignatureAt ps.consensus.log ps.consensus.log.length = true)
    (full : ps.consensus.commitIndex = ps.consensus.log.length)
    (mem : q ∈ c.nodes.erase p) (hit : nodeState state q = some qs)
    (alive : qs.lifecycle = .running) (copied : Copied ps.consensus qs.consensus q)
    : ∃ actions next ns,
        FixedRun config state actions next
        ∧ nodeState next q = some ns
        ∧ ns.lifecycle = .running
        ∧ InSync ps.consensus ns.consensus q
        ∧ next.rolloutTxs = state.rolloutTxs
        ∧ ∀ n, n ≠ q → nodeState next n = nodeState state n := by
  obtain ⟨log, sent, current⟩ := copied
  let k := ps.consensus.sentIndex q
  let r := makeAppendEntriesRequest ps.consensus q k
  let e : Consensus.Model.Envelope := ⟨p, q, .appendEntriesRequest r⟩
  let output : Effects := { outgoing := [e] }
  let mid := state.applyNodeStep p ps output
  have peer : q ∈ eligiblePeers ps.consensus p := by
    obtain ⟨ne, inC⟩ := CCF.Finset.mem_erase.mp mem
    exact CCF.Finset.mem_erase.mpr ⟨ne, CCF.Finset.mem_union.mpr
      (.inl (lead.cfg.members.symm ▸ inC))⟩
  have send : step state (.consensus (.local p (.sendEntries q k))) = some mid :=
    heartbeat_send lead.found lead.running lead.role (lead.retired reach) peer (Nat.le_of_eq sent)
  have midReach : (transitionSystem config).Reachable mid :=
    .step (action := .consensus (.local p (.sendEntries q k))) reach send
  have midQ : nodeState mid q = some qs := (unchanged_lookup lead.found q).trans hit
  have matched : appendEntryMatchesLog qs.consensus r := by
    simp [appendEntryMatchesLog, r, makeAppendEntriesRequest, log, sent]
  have low : qs.consensus.commitIndex ≤ r.prevLogIndex := by
    have le := (commit_frontier reach hit).1
    rw [log, ← sent] at le
    exact le
  obtain ⟨after, effects, received, live, _, same, noTx, term, _, lower, upper⟩ :=
    heartbeat_receive (p := p) (r := r) midReach midQ alive
      (by simp [r, makeAppendEntriesRequest, messageEntries, k]) current matched low
  let next := afterDelivery mid e after effects
  have queued : e ∈ mid.consensusNetwork := List.mem_append_right _ List.mem_cons_self
  have deliver : step mid (.consensus (.deliver e)) = some next := deliver_exact queued midQ received
  refine ⟨
    _,
    next,
    after,
    .cons send (.cons deliver (.nil _)),
    deliver_lookup_self (env := e) midQ,
    live,
    ⟨⟨same.trans log, sent, Nat.le_of_eq term⟩, ?_⟩,
    ?_,
    ?_
  ⟩
  · rw [same, log]
    change after.consensus.commitIndex ≤ ps.consensus.sentIndex q at upper
    rw [sent] at upper
    refine Nat.le_antisymm upper (Nat.le_trans ?_ lower)
    rw [log]
    exact Recovery.maxCommittableIndexUpTo_ge_of_sig
      (by simp [r, makeAppendEntriesRequest, full, sent]) (fun _ => signed)
  · simp [next, afterDelivery, mid, output, State.applyNodeStep, State.updateNode, noTx]
  intro n ne
  exact (deliver_lookup_other (env := e) (after := after) (effects := effects)
    (state := mid) (other := n) ne).trans (unchanged_lookup lead.found n)

private theorem announce {config : Config} {state : State} {p : NodeID}
    {c : Configuration} {ps : NodeState} (rest : List NodeID)
    (reach : (transitionSystem config).Reachable state) (lead : FixedLeader c p state ps)
    (signed : isSignatureAt ps.consensus.log ps.consensus.log.length = true)
    (full : ps.consensus.commitIndex = ps.consensus.log.length)
    (ready
      : ∀ q ∈ rest,
          q ∈ c.nodes.erase p
          ∧ ∃ qs,
              nodeState state q = some qs
              ∧ qs.lifecycle = .running
              ∧ Copied ps.consensus qs.consensus q)
    : ∃ actions next,
        FixedRun config state actions next
        ∧ next.rolloutTxs = state.rolloutTxs
        ∧ (∀ n, n ∉ rest → nodeState next n = nodeState state n)
        ∧ ∀ q ∈ rest,
            ∃ qs,
              nodeState next q = some qs
              ∧ qs.lifecycle = .running
              ∧ InSync ps.consensus qs.consensus q := by
  induction rest generalizing state with
  | nil => exact ⟨[], state, .nil _, rfl, fun _ _ => rfl, by simp⟩
  | cons q rest ih =>
      obtain ⟨mem, qs, hit, alive, copied⟩ := ready q List.mem_cons_self
      obtain ⟨_, mid, ms, run, midQ, live, sync, txs, other⟩ :=
        announce_one reach lead signed full mem hit alive copied
      have atP := (other p (CCF.Finset.mem_erase.mp mem).1.symm).trans lead.found
      have midLead : FixedLeader c p mid ps := { lead with found := atP }
      have pending : ∀ n ∈ rest, n ∈ c.nodes.erase p ∧ ∃ ns, nodeState mid n = some ns ∧
          ns.lifecycle = .running ∧ Copied ps.consensus ns.consensus n := by
        intro n h
        by_cases eq : n = q
        · subst n; exact ⟨mem, ms, midQ, live, sync.1⟩
        rw [other n eq]
        exact ready n (List.mem_cons_of_mem _ h)
      obtain ⟨_, next, done, store, outside, all⟩ :=
        ih (run.reachable reach) midLead pending
      refine ⟨_, next, run.trans done, store.trans txs, ?_, ?_⟩
      · intro n away
        simp only [List.mem_cons, not_or] at away
        exact (outside n away.2).trans (other n away.1)
      intro n h
      by_cases again : n ∈ rest
      · exact all _ again
      have eq := (List.mem_cons.mp h).resolve_right again
      subst n
      exact ⟨ms, (outside q again).trans midQ, live, sync⟩

/-- Copy the entire signed tail, then send an empty commit announcement to
every original peer, including those who replied before the commit. -/
private theorem synchronize {config : Config} {state : State} {p : NodeID}
    {c : Configuration} {ps : NodeState}
    (reach : (transitionSystem config).Reachable state) (plan : Prepared c p state ps)
    (trust : TrustedAll c state ps)
    : ∃ actions next ns,
        FixedRun config state actions next
        ∧ Synchronized c p next ns
        ∧ tablesOfLog next.rolloutTxs ns.consensus.log
          = tablesOfLog state.rolloutTxs ps.consensus.log := by
  obtain ⟨_, mid, ms, sign, start, tables⟩ := begin_round reach plan trust
  obtain ⟨_, sent, ss, copy, round, log, store⟩ :=
    copy_all _ (sign.reachable reach) start (fun _ h => CCF.Finset.mem_sort.mp h)
      (CCF.Finset.nodup_of_sorted (c.nodes.erase p).sorted)
  obtain ⟨_, next, notify, txs, outside, all⟩ :=
    announce (c.nodes.erase p).sort ((sign.trans copy).reachable reach) round.toFixedLeader
      (by simp [isSignatureAt, round.last]) round.full (by
        intro q mem
        have inside := CCF.Finset.mem_sort.mp mem
        exact ⟨inside, by simpa using round.peers q inside⟩)
  have found := (outside p (fun h => (CCF.Finset.mem_erase.mp (CCF.Finset.mem_sort.mp h)).1 rfl)).trans
    round.found
  refine ⟨
    _,
    next,
    ss,
    (sign.trans copy).trans notify,
    ⟨
      { round.toFixedLeader with found },
      ?_,
      round.full,
      fun q mem => all q (CCF.Finset.mem_sort.mpr mem)
    ⟩,
    ?_
  ⟩
  · intro n mem
    rw [txs]
    exact round.trust n mem
  rw [txs, store, log]
  exact tables

end PqIdentity.Proofs
