module

public import PqIdentity.Model
public import CCF.Execution

import PqIdentity.Proofs.Forward
import all PqIdentity.Proofs.Election
import all Consensus.Proofs.Deadlock
import all PqIdentity.Proofs.Consensus.Replication
import all Consensus.Proofs.SafetyInvariant
import CCF.Proofs.Finset

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (NodeState Effects)
open Consensus.Model.Node hiding NodeID NodeState step
open Consensus.Proofs

private abbrev Leader := Consensus.Model.Node.NodeState

private def OnlyTail (leader : Leader) : Prop :=
  ∀ i,
    leader.commitIndex < i
    → i < leader.log.length
    → isSignatureAt leader.log i = true
    → termAt leader.log i ≠ leader.currentTerm

private theorem tail_commit_eq {leader : Leader} {p : NodeID} (only : OnlyTail leader)
    : highestCommittableIndex leader p
      = if leader.log.length > leader.commitIndex
            ∧ isSignatureAt leader.log leader.log.length = true
            ∧ termAt leader.log leader.log.length = leader.currentTerm
            ∧ hasQuorum leader.activeConfigurations
                (leader.activeMembers.filter
                  fun n => n = p ∨ leader.matchIndex n ≥ leader.log.length) then
          leader.log.length
        else
          leader.commitIndex := by
  let advance (ci idx : Nat) :=
    if idx > ci ∧ isSignatureAt leader.log idx = true ∧ termAt leader.log idx = leader.currentTerm ∧
      hasQuorum ((activeConfigurations leader.log ci).filter fun c => c.index ≤ idx)
        (leader.activeMembers.filter fun n => n = p ∨ leader.matchIndex n ≥ idx)
    then idx else ci
  have previous (xs : List Nat) (lt : ∀ i ∈ xs, i < leader.log.length) :
      xs.foldl advance leader.commitIndex = leader.commitIndex := by
    induction xs with
    | nil => rfl
    | cons i rest ih =>
        have no : advance leader.commitIndex i = leader.commitIndex := by
          unfold advance
          split
          · rename_i h
            exact (only i h.1 (lt i List.mem_cons_self) h.2.1 h.2.2.1).elim
          · rfl
        rw [List.foldl_cons, no]
        exact ih fun j mem => lt j (List.mem_cons_of_mem _ mem)
  change (List.range (leader.log.length + 1)).foldl advance leader.commitIndex = _
  rw [List.range_succ, List.foldl_append, previous _ (fun _ mem => List.mem_range.mp mem),
    List.foldl_cons, List.foldl_nil]
  have all : (leader.activeConfigurations.filter fun c => decide (c.index ≤ leader.log.length)) =
      leader.activeConfigurations := by
    apply List.filter_eq_self.mpr
    intro c mem
    exact decide_eq_true (Deadlock.Configs.index_bounds
      ((Safety.activeConfigurations_sublist _ _).mem mem)).2
  unfold advance
  unfold Consensus.Model.Node.NodeState.activeConfigurations at all
  rw [all]
  rfl

private theorem tail_commit_cases {state : Leader} {self : NodeID} (only : OnlyTail state)
    : highestCommittableIndex state self = state.commitIndex
      ∨ highestCommittableIndex state self = state.log.length := by
  rw [tail_commit_eq only]
  split <;> simp

private theorem quorum_commits {leader : Leader} {p : NodeID} {voters : CCF.Finset NodeID}
    (uncommitted : leader.commitIndex < leader.log.length)
    (signed : isSignatureAt leader.log leader.log.length = true)
    (current : termAt leader.log leader.log.length = leader.currentTerm)
    (only : OnlyTail leader)
    (quorum : hasQuorum leader.activeConfigurations voters)
    (replicated
      : ∀ q ∈ voters,
          q ∈ leader.activeMembers ∧ (q = p ∨ leader.log.length ≤ leader.matchIndex q))
    : highestCommittableIndex leader p = leader.log.length := by
  rw [tail_commit_eq only]
  apply ite_eq_left
  refine ⟨uncommitted, signed, current, ?_⟩
  exact Recovery.hasQuorum_mono
    (fun q mem => CCF.Finset.mem_filter.mpr (replicated q mem)) quorum

private def matchedTail (leader : Leader) (q : NodeID) : Leader :=
  {
    leader with
      matchIndex :=
        CCF.Function.update leader.matchIndex q
          (max (leader.matchIndex q) leader.log.length)
  }

private theorem deliver_tail {state : State} {p q : NodeID} {ps : NodeState}
    (primary : nodeState state p = some ps) (running : ps.lifecycle = .running)
    (role : ps.consensus.role = .primary)
    (member : q ∈ ps.consensus.activeMembers.erase p)
    (uncommitted : ps.consensus.commitIndex < ps.consensus.log.length)
    (only : OnlyTail ps.consensus)
    (queued
      : (⟨
            q,
            p,
            .appendEntriesResponse
              {
                term := ps.consensus.currentTerm,
                success := true,
                lastLogIndex := ps.consensus.log.length
              }
          ⟩
          : Consensus.Model.Envelope)
        ∈ state.consensusNetwork)
    : ∃ env final fp,
        step state (.consensus (.deliver env)) = some final
        ∧ nodeState final p = some fp
        ∧ fp.lifecycle = .running
        ∧ fp.consensus.log = ps.consensus.log
        ∧ fp.consensus.currentTerm = ps.consensus.currentTerm
        ∧ fp.consensus.sentIndex = ps.consensus.sentIndex
        ∧ fp.consensus.matchIndex = (matchedTail ps.consensus q).matchIndex
        ∧ ((fp.consensus.commitIndex = ps.consensus.log.length
              ∧ (fp.consensus.role = .primary ∨ fp.consensus.isRetiredCommitted p))
            ∨ (fp.consensus = matchedTail ps.consensus q
                ∧ highestCommittableIndex fp.consensus p = fp.consensus.commitIndex))
        ∧ final.rolloutTxs = state.rolloutTxs
        ∧ ∀ n, n ≠ p → nodeState final n = nodeState state n := by
  let leader := ps.consensus
  let updated := matchedTail leader q
  let response : AppendEntriesResponse :=
    { term := leader.currentTerm, success := true, lastLogIndex := leader.log.length }
  let env : Consensus.Model.Envelope := ⟨q, p, .appendEntriesResponse response⟩
  obtain ⟨⟨after, output⟩, advance⟩ := Option.isSome_iff_exists.mp
    (Deadlock.Total.advanceCommit p updated {})
  have raw : (Consensus.Model.Node.step (CCF.Capabilities.record p) p leader
      (.receive q (.appendEntriesResponse response))).run {} = some (after, output) := by
    have eligible : q ∈ eligiblePeers leader p :=
      CCF.Finset.mem_erase.mpr ⟨(CCF.Finset.mem_erase.mp member).1,
        CCF.Finset.mem_union.mpr (.inl (CCF.Finset.mem_erase.mp member).2)⟩
    have isLeader : leader.role = .primary := role
    simp [Consensus.Model.Node.step, Consensus.Model.Node.receive, eligible, observeTerm,
      updateTerm, response, isLeader, handleAppendEntriesResponse]
    simpa only [updated, matchedTail, isLeader] using advance
  have fields : after.log = leader.log ∧
      after.currentTerm = leader.currentTerm ∧ after.sentIndex = leader.sentIndex ∧
      after.matchIndex = updated.matchIndex ∧
      ((after.commitIndex = leader.log.length ∧
        (after.role = .primary ∨ after.isRetiredCommitted p)) ∨
        (after = updated ∧ highestCommittableIndex after p = after.commitIndex)) := by
    rcases tail_commit_cases (state := updated) (self := p) only with
      same | full
    · unfold advanceCommit at advance
      rw [same] at advance
      simp [StateT.run, pure, StateT.pure] at advance
      cases advance.1
      exact ⟨rfl, rfl, rfl, rfl, .inr ⟨rfl, same⟩⟩
    · have eq : after = updated.recordCommit p updated.log.length := by
        unfold advanceCommit at advance
        rw [full] at advance
        have ahead : ¬updated.log.length ≤ updated.commitIndex := Nat.not_le.mpr uncommitted
        rw [ite_eq_right ahead] at advance
        dsimp only at advance
        split at advance
        · split at advance
          · simp only [StateT.run_bind, StateT.run_pure] at advance
            change Option.bind _ _ = some (after, output) at advance
            obtain ⟨_, _, result⟩ := Option.bind_eq_some_iff.mp advance
            exact (congrArg Prod.fst (Option.some.inj result)).symm
          · exact (congrArg Prod.fst (Option.some.inj advance)).symm
        · exact (congrArg Prod.fst (Option.some.inj advance)).symm
      rw [eq]
      unfold Consensus.Model.Node.NodeState.recordCommit
      dsimp only
      split
      · rename_i h
        exact ⟨rfl, rfl, rfl, rfl, .inl ⟨rfl, .inr h.2⟩⟩
      · exact ⟨rfl, rfl, rfl, rfl, .inl ⟨rfl, .inl role⟩⟩
  let fp := { ps with consensus := after }
  let effects : Effects := { outgoing := output.outgoing }
  let final := afterDelivery state env fp effects
  have enabled : Node.consensus state.rolloutTxs p ps (.receive q env.payload) =
      some (fp, effects) := consensus_result running (by simp [env]) raw
  exact ⟨
    env,
    final,
    fp,
    deliver_exact queued primary enabled,
    deliver_lookup_self (env := env) primary,
    running,
    fields.1,
    fields.2.1,
    fields.2.2.1,
    fields.2.2.2.1,
    fields.2.2.2.2,
    by simp [final, afterDelivery, State.applyNodeStep, State.updateNode, effects],
    fun n ne => deliver_lookup_other (env := env) ne
  ⟩

private def PeerReady (state : State) (ps : NodeState) (p q : NodeID) : Prop :=
  q ∈ ps.consensus.activeMembers.erase p
  ∧ (ps.speculativeView state.rolloutTxs).validAttestation q = true
  ∧ ps.consensus.matchIndex q = 0
  ∧ ∃ qs,
      nodeState state q = some qs
      ∧ qs.lifecycle = .running
      ∧ qs.consensus.commitIndex ≤ ps.consensus.sentIndex q
      ∧ ps.consensus.sentIndex q ≤ ps.consensus.log.length
      ∧ (qs.consensus.currentTerm < ps.consensus.currentTerm
          ∨ (qs.consensus.currentTerm = ps.consensus.currentTerm
              ∧ qs.consensus.isNewFollower = true))
      ∧ qs.consensus.committedLog <+: ps.consensus.log
      ∧ ¬ps.consensus.log <+: qs.consensus.log

private theorem replicate_support {config : Config} {state : State} {p : NodeID}
    {ps : NodeState} {voters : CCF.Finset NodeID} (remaining : List NodeID)
    (reach : (transitionSystem config).Reachable state)
    (primary : nodeState state p = some ps) (running : ps.lifecycle = .running)
    (role : ps.consensus.role = .primary) (retired : ¬ps.consensus.isRetiredCommitted p)
    (uncommitted : ps.consensus.commitIndex < ps.consensus.log.length)
    (signed : isSignatureAt ps.consensus.log ps.consensus.log.length = true)
    (current : termAt ps.consensus.log ps.consensus.log.length = ps.consensus.currentTerm)
    (only : OnlyTail ps.consensus)
    (stable : highestCommittableIndex ps.consensus p = ps.consensus.commitIndex)
    (quorum : hasQuorum ps.consensus.activeConfigurations voters)
    (distinct : remaining.Nodup)
    (ready : ∀ q ∈ remaining, PeerReady state ps p q)
    (support
      : ∀ q ∈ voters,
          q ∈ ps.consensus.activeMembers
          ∧ (q = p ∨ q ∈ remaining ∨ ps.consensus.log.length ≤ ps.consensus.matchIndex q))
    : ∃ actions final fp,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some fp
        ∧ fp.lifecycle = .running
        ∧ fp.consensus.log = ps.consensus.log
        ∧ fp.consensus.commitIndex = ps.consensus.log.length
        ∧ (fp.consensus.role = .primary ∨ fp.consensus.isRetiredCommitted p)
        ∧ final.rolloutTxs = state.rolloutTxs
        ∧ ∀ n, n ≠ p → n ∉ remaining → nodeState final n = nodeState state n := by
  induction remaining generalizing state ps with
  | nil =>
      have atEnd := quorum_commits (p := p) uncommitted signed current only quorum
        (fun q mem => by simpa using support q mem)
      exact (Nat.ne_of_lt uncommitted (stable.symm.trans atEnd)).elim
  | cons q rest ih =>
      obtain ⟨notRest, unique⟩ := List.nodup_cons.mp distinct
      obtain ⟨member, attested, zero, qs, peer, alive, lo, hi, term, extendsPeer, fresh⟩ :=
        ready q List.mem_cons_self
      obtain ⟨actions, mid, mp, mq, run, midP, _, live, _, update, _, _, _, ack, store, untouched⟩ :=
        replicate_live_peer reach primary peer running alive role retired member attested
          zero lo hi term extendsPeer fresh
      have log : mp.consensus.log = ps.consensus.log := congrArg (·.log) update
      have mpRole : mp.consensus.role = .primary := by rw [update]; exact role
      have mpMember : q ∈ mp.consensus.activeMembers.erase p := by
        rw [update]; exact member
      have ahead : mp.consensus.commitIndex < mp.consensus.log.length := by
        rw [update]; exact uncommitted
      have uniqueSig : OnlyTail mp.consensus := by rw [update]; exact only
      rw [← log, ← show mp.consensus.currentTerm = ps.consensus.currentTerm from
        congrArg (·.currentTerm) update] at ack
      obtain ⟨env, next, np, delivered, atP, liveP, kept, _, _, _, result, txs, unchanged⟩ :=
        deliver_tail midP live mpRole mpMember ahead uniqueSig ack
      have run' : CCF.Execution.Run (transitionSystem config) state
          (actions ++ [.consensus (.deliver env)]) next :=
        Recovery.Run.trans run.run (Recovery.Run.single delivered)
      have same (n : NodeID) (ne : n ≠ p) (other : n ≠ q) :
          nodeState next n = nodeState state n := (unchanged n ne).trans (untouched n ne other)
      rcases result with ⟨committed, status⟩ | ⟨response, fixed⟩
      · rw [log] at committed
        exact ⟨_, next, np, run', atP, liveP, kept.trans log, committed, status, txs.trans store,
          fun n ne away => same n ne (fun eq => away (List.mem_cons.mpr (.inl eq)))⟩
      have pending : ∀ n ∈ rest, PeerReady next np p n := by
        intro n mem
        have diff : n ≠ q := fun eq => notRest (eq ▸ mem)
        have earlier := ready n (List.mem_cons_of_mem _ mem)
        have ne := (CCF.Finset.mem_erase.mp earlier.1).1
        unfold PeerReady
        simp only [Node.NodeState.speculativeView, txs, store, response, matchedTail, update,
          same n ne diff, CCF.Function.update, diff, ite_false]
        exact earlier
      have restSupport
          : ∀ n ∈ voters,
              n ∈ np.consensus.activeMembers
              ∧ (n = p
                  ∨ n ∈ rest
                  ∨ np.consensus.log.length ≤ np.consensus.matchIndex n) := by
        intro n mem
        obtain ⟨active, covered⟩ := support n mem
        rw [response, update]
        refine ⟨active, ?_⟩
        by_cases eq : n = q
        · exact .inr
            (.inr (by simp [matchedTail, CCF.Function.update, eq, Nat.le_max_right]))
        · simpa [matchedTail, CCF.Function.update, eq] using covered
      obtain ⟨tail, final, fp, finish, found, liveF, last, committed, status, payloads, others⟩ :=
        ih
          (Recovery.Run.reachable reach run')
          atP liveP
          (by rw [response]; exact mpRole)
          (by rw [response, update]; exact retired)
          (by rw [response]; exact ahead)
          (by rw [response, update]; exact signed)
          (by rw [response, update]; exact current)
          (by rw [response]; exact uniqueSig)
          fixed
          (by rw [response, update]; exact quorum)
          unique pending restSupport
      rw [kept, log] at committed last
      refine ⟨
        _,
        final,
        fp,
        Recovery.Run.trans run' finish,
        found,
        liveF,
        last,
        committed,
        status,
        payloads.trans (txs.trans store),
        ?_
      ⟩
      intro n ne absent
      simp only [List.mem_cons, not_or] at absent
      exact (others n ne absent.2).trans (same n ne absent.1)

/-- Commit a fresh signed tail with just the selected quorum, not necessarily
all active members. Stop on the first committing response, even if it retires
the primary. -/
theorem commit_with_live_quorum {config : Config} {state : State} {p : NodeID}
    {ps : NodeState} {voters : CCF.Finset NodeID}
    (reach : (transitionSystem config).Reachable state)
    (primary : nodeState state p = some ps) (running : ps.lifecycle = .running)
    (role : ps.consensus.role = .primary) (retired : ¬ps.consensus.isRetiredCommitted p)
    (uncommitted : ps.consensus.commitIndex < ps.consensus.log.length)
    (signed : isSignatureAt ps.consensus.log ps.consensus.log.length = true)
    (current : termAt ps.consensus.log ps.consensus.log.length = ps.consensus.currentTerm)
    (only
      : ∀ i,
          ps.consensus.commitIndex < i
          → i < ps.consensus.log.length
          → isSignatureAt ps.consensus.log i = true
          → termAt ps.consensus.log i ≠ ps.consensus.currentTerm)
    (stable : highestCommittableIndex ps.consensus p = ps.consensus.commitIndex)
    (quorum : hasQuorum ps.consensus.activeConfigurations voters)
    (active : voters ⊆ ps.consensus.activeMembers)
    (ready
      : ∀ q ∈ voters.erase p,
          (ps.speculativeView state.rolloutTxs).validAttestation q = true
          ∧ ps.consensus.matchIndex q = 0
          ∧ ∃ qs,
              nodeState state q = some qs
              ∧ qs.lifecycle = .running
              ∧ qs.consensus.commitIndex ≤ ps.consensus.sentIndex q
              ∧ ps.consensus.sentIndex q ≤ ps.consensus.log.length
              ∧ (qs.consensus.currentTerm < ps.consensus.currentTerm
                  ∨ (qs.consensus.currentTerm = ps.consensus.currentTerm
                      ∧ qs.consensus.isNewFollower = true))
              ∧ qs.consensus.committedLog <+: ps.consensus.log
              ∧ ¬ps.consensus.log <+: qs.consensus.log)
    : ∃ actions final fp,
        CCF.Execution.Run (transitionSystem config) state actions final
        ∧ nodeState final p = some fp
        ∧ fp.lifecycle = .running
        ∧ fp.consensus.log = ps.consensus.log
        ∧ fp.consensus.commitIndex = ps.consensus.log.length
        ∧ (fp.consensus.role = .primary ∨ fp.consensus.isRetiredCommitted p)
        ∧ final.rolloutTxs = state.rolloutTxs
        ∧ ∀ n, n ≠ p → n ∉ voters → nodeState final n = nodeState state n := by
  have pending (q : NodeID) (mem : q ∈ (voters.erase p).sort) : PeerReady state ps p q := by
    obtain ⟨ne, voter⟩ := CCF.Finset.mem_erase.mp (CCF.Finset.mem_sort.mp mem)
    exact ⟨CCF.Finset.mem_erase.mpr ⟨ne, active voter⟩, ready q mem⟩
  obtain ⟨actions, final, fp, run, found, live, log, committed, status, store, rest⟩ :=
    replicate_support (voters.erase p).sort reach primary running role retired uncommitted
      signed current only stable quorum (CCF.Finset.nodup_of_sorted (voters.erase p).sorted)
      pending (fun q mem => ⟨active mem, by
        by_cases eq : q = p
        · exact .inl eq
        · exact .inr (.inl (CCF.Finset.mem_erase.mpr ⟨eq, mem⟩))⟩)
  exact ⟨actions, final, fp, run, found, live, log, committed, status, store,
    fun n ne away => rest n ne (fun mem => away (CCF.Finset.mem_erase.mp mem).2)⟩

end PqIdentity.Proofs
