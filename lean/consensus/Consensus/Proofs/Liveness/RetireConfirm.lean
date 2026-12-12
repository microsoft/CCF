module

public import Consensus.Model
public import Consensus.Properties.Bootstrap

import all Consensus.Proofs.SafetyInvariant
import all Consensus.Proofs.Deadlock
import all Consensus.Proofs.Liveness.Invariants
import CCF.Proofs.Finset
import CCF.Proofs.Function
import all Init.Control.State

/-!
Retirement-confirmation invariant for commit liveness:
- `retireStateOK_of_exec`: every retirement confirmation in a node's log is preceded
  by a committed signature after which that node is in `removedNodes`.
- `not_in_activeMembers_of_retireConfirm`: no node confirmed retired in `st.log` can
  appear in `st.activeMembers`.
-/

namespace Consensus.Proofs.Liveness

open CCF CCF.MultiNodeTransitionSystem
open Model.Node
open Consensus.Proofs.Concrete (mem_replaceNode mem_of_nodeState)
open Consensus.Proofs.Direct (CommitFrontier)

/-- Every retirement confirmation at 0-based index `i` in `log` is preceded by a
committed signature at `r <= i` (`r <= commitIdx`) after which `q` is removed. -/
private def LogRetireOK (log : List Entry) (commitIdx : Nat) : Prop :=
  forall (i : Nat) (hlt : i < log.length) (q : NodeID),
    q ∈ log[i].content.metadata.retirementConfirmations
    -> exists r,
        r <= i
        /\ r <= commitIdx
        /\ (0 < r -> isSignatureAt log r = true)
        /\ q ∈ removedNodes (log.take r)

private theorem LogRetireOK.mono_commit {log : List Entry} {c1 c2 : Nat}
    (h : LogRetireOK log c1) (hle : c1 <= c2)
    : LogRetireOK log c2 := by
  intro i hlt q hq
  obtain ⟨r, hri, hrc, hsig, hrem⟩ := h i hlt q hq
  exact ⟨r, hri, Nat.le_trans hrc hle, hsig, hrem⟩

private theorem LogRetireOK.take {log : List Entry} {ci n : Nat}
    (h : LogRetireOK log ci) (hle : ci <= n)
    : LogRetireOK (log.take n) ci := by
  intro i hlt q hq
  have hltL : i < log.length := by grind
  have hget : (log.take n)[i] = log[i] := List.getElem_take
  rw [hget] at hq
  obtain ⟨r, hri, hrc, hsig, hrem⟩ := h i hltL q hq
  refine ⟨r, hri, hrc, ?_, ?_⟩
  · intro hpos; exact Ledger.isSignatureAt_take_of_le (by omega) (hsig hpos)
  · rw [List.take_take, Nat.min_eq_left (by omega)]; exact hrem

private theorem LogRetireOK.append_entry {log : List Entry} {ci : Nat} {entry : Entry}
    (h : LogRetireOK log ci)
    (hnew
      : forall q,
          q ∈ entry.content.metadata.retirementConfirmations
          -> exists r,
              r <= log.length
              /\ r <= ci
              /\ (0 < r -> isSignatureAt log r = true)
              /\ q ∈ removedNodes (log.take r))
    : LogRetireOK (log ++ [entry]) ci := by
  intro i hlt q hq
  by_cases hi : i < log.length
  · have hget : (log ++ [entry])[i] = log[i] := List.getElem_append_left hi
    rw [hget] at hq
    obtain ⟨r, hri, hrc, hsig, hrem⟩ := h i hi q hq
    refine ⟨r, hri, hrc, ?_, ?_⟩
    · intro hpos; exact Ledger.isSignatureAt_of_prefix (List.prefix_append _ _) (hsig hpos)
    · rw [List.take_append_of_le_length (by omega)]; exact hrem
  · have heq : i = log.length := by simp at hlt; omega
    subst heq
    have hget : (log ++ [entry])[log.length] = entry := by simp
    rw [hget] at hq
    obtain ⟨r, hrl, hrc, hsig, hrem⟩ := hnew q hq
    refine ⟨r, hrl, hrc, ?_, ?_⟩
    · intro hpos; exact Ledger.isSignatureAt_of_prefix (List.prefix_append _ _) (hsig hpos)
    · rw [List.take_append_of_le_length hrl]; exact hrem

private theorem maxCommittableIndexUpTo_ge_of_sig {log : List Entry} {limit r : Nat}
    (hle : r <= limit) (hsig : 0 < r -> isSignatureAt log r = true)
    : r <= maxCommittableIndexUpTo log limit := by
  rcases Nat.eq_zero_or_pos r with rfl | hpos
  · exact Nat.zero_le _
  · unfold maxCommittableIndexUpTo
    exact Ledger.signatureIndex_le_maxCommittableIndex
      (Ledger.isSignatureAt_take_of_le hle (hsig hpos))

private theorem logRetireOK_of_recordCommit {self : NodeID} {state : NodeState} {ci : Nat}
    (h : LogRetireOK state.log state.commitIndex) (hle : state.commitIndex <= ci)
    : LogRetireOK (state.recordCommit self ci).log
        (state.recordCommit self ci).commitIndex := by
  unfold NodeState.recordCommit; dsimp only
  split <;> exact h.mono_commit hle

private theorem fromLeader_commitIndex_ge (self : NodeID) (state : NodeState)
    (request : AppendEntriesRequest)
    : let post := (handleAppendEntiresFromPrimary self state request).1
      state.commitIndex <= post.commitIndex
      /\ maxCommittableIndexUpTo post.log
            (min request.primaryCommit (request.prevLogIndex + request.entries.length))
          <= post.commitIndex := by
  unfold handleAppendEntiresFromPrimary; dsimp only
  have hrecCi : forall (s : NodeState) ci, (s.recordCommit self ci).commitIndex = ci := by
    intro s ci; unfold NodeState.recordCommit; dsimp only; split <;> rfl
  have hfoldCi : forall (xs : List Entry) (s : NodeState),
      s.commitIndex <= (xs.foldl (fun s entry =>
        let s := { s with log := s.log ++ [entry] }
        if entry.content.isSignature then
          s.recordCommit self (max s.commitIndex (maxCommittableIndexUpTo s.log
            (min request.primaryCommit (request.prevLogIndex + request.entries.length))))
        else s) s).commitIndex := by
    intro xs; induction xs with
    | nil => intro s; exact Nat.le_refl _
    | cons hd tl ih =>
        intro s; simp only [List.foldl_cons]
        refine Nat.le_trans ?_ (ih _)
        split
        · rw [hrecCi]; exact Nat.le_max_left _ _
        · exact Nat.le_refl _
  have hrecLog : forall (s : NodeState) ci, (s.recordCommit self ci).log = s.log := by
    intro s ci; unfold NodeState.recordCommit; dsimp only; split <;> rfl
  rw [hrecCi, hrecLog]
  exact ⟨Nat.le_trans (hfoldCi _ state) (Nat.le_max_left _ _), Nat.le_max_right _ _⟩

private theorem fromLeader_log_eq (self : NodeID) (state : NodeState)
    (request : AppendEntriesRequest)
    : (handleAppendEntiresFromPrimary self state request).1.log
      = state.log ++ request.entries.drop (state.log.length - request.prevLogIndex) := by
  unfold handleAppendEntiresFromPrimary; dsimp only
  have hrecLog : forall (s : NodeState) ci, (s.recordCommit self ci).log = s.log := by
    intro s ci; unfold NodeState.recordCommit; dsimp only; split <;> rfl
  have hfoldLog : forall (xs : List Entry) (s : NodeState),
      (xs.foldl (fun s entry =>
        let s := { s with log := s.log ++ [entry] }
        if entry.content.isSignature then
          s.recordCommit self (max s.commitIndex (maxCommittableIndexUpTo s.log
            (min request.primaryCommit (request.prevLogIndex + request.entries.length))))
        else s) s).log = s.log ++ xs := by
    intro xs; induction xs with
    | nil => intro s; simp
    | cons hd tl ih =>
        intro s; simp only [List.foldl_cons]; rw [ih]
        split
        · rw [hrecLog]; simp [List.append_assoc]
        · simp [List.append_assoc]
  rw [hrecLog, hfoldLog]

private theorem sends_any_nonAE {self : NodeID} {state : NodeState} {msg : Message}
    (hmsg
      : match msg with
        | .appendEntriesRequest _ => False
        | _ => True)
    : Safety.Sends
        (fun _ sent =>
          forall env,
            env ∈ sent
            -> match env.payload with
                | .appendEntriesRequest _ => False
                | _ => True)
        (Model.Node.broadcastToOthers (Capabilities.record self) self state msg) := by
  refine Safety.Sends.mono (Safety.broadcast_sends self state msg) fun _ _ hs env henv => ?_
  rw [(hs env henv).2.2]
  exact hmsg

private def SentAERetireOK (after : NodeState) (env : Model.Envelope) : Prop :=
  match env.payload with
  | .appendEntriesRequest req =>
      exists (sLog : List Entry),
        sLog <+: after.log
        /\ LogRetireOK sLog req.primaryCommit
        /\ req.term = after.currentTerm
        /\ req.prevLogIndex <= sLog.length
        /\ req.prevLogTerm = termAt sLog req.prevLogIndex
        /\ req.entries <+: sLog.drop req.prevLogIndex
  | _ => True

private theorem SentAERetireOK.of_prefix {s1 s2 : NodeState} {env : Model.Envelope}
    (h : SentAERetireOK s1 env) (hpre : s1.log <+: s2.log)
    (hterm : s2.currentTerm = s1.currentTerm)
    : SentAERetireOK s2 env := by
  unfold SentAERetireOK at h ⊢
  cases hp : env.payload with
  | appendEntriesRequest req =>
      rw [hp] at h
      obtain ⟨sLog, hsub, hok, ht, hpIdx, hpt, he⟩ := h
      exact ⟨sLog, hsub.trans hpre, hok, ht.trans hterm.symm, hpIdx, hpt, he⟩
  | _ => trivial

private theorem logRetireOK_of_appendEntry {self : NodeID}
    {state : NodeState} {content : EntryContent}
    (frontier : CommitFrontier state)
    (h : LogRetireOK state.log state.commitIndex)
    : Safety.Sends
        (fun after sent =>
          LogRetireOK after.log after.commitIndex
          /\ CommitFrontier after
          /\ after.currentTerm = state.currentTerm
          /\ state.log <+: after.log
          /\ forall env, env ∈ sent -> SentAERetireOK after env)
        (Model.Node.appendEntry (Capabilities.record self) self state content) := by
  have hfront (s' : NodeState)
      (hl : s'.log = state.log ++ [{ term := state.currentTerm, content }])
      (hc : s'.commitIndex = state.commitIndex)
      : CommitFrontier s' :=
    ⟨by rw [hl, hc]; simp; exact Nat.le_trans frontier.1 (Nat.le_succ _),
     fun hpos => by
       rw [hl, hc]
       exact Ledger.isSignatureAt_of_prefix (List.prefix_append _ _) (frontier.2 (hc ▸ hpos))⟩
  unfold Model.Node.appendEntry
  simp only [pure_bind]
  refine Safety.Sends.ite'
    (fun _ => Safety.Sends.guard_bind fun _ => ?_) (fun _ => ?_) <;>
    (refine Safety.Sends.ite'
      (fun _ => Safety.Sends.guard_bind fun hsub => ?_)
      (fun hnot => ?_))
  all_goals
    have hretOk : forall q, q ∈ content.metadata.retirementConfirmations ->
        q ∈ state.retirementCompletedNodes := by
      intro q hq
      first
      | exact (Finset.mem_sdiff.mp (hsub hq)).1
      | exact absurd ⟨q, hq⟩ hnot
    have hnew : forall q, q ∈ content.metadata.retirementConfirmations ->
        exists r, r <= state.log.length /\ r <= state.commitIndex
          /\ (0 < r -> isSignatureAt state.log r = true)
          /\ q ∈ removedNodes (state.log.take r) := fun q hq =>
      ⟨state.commitIndex, frontier.1, Nat.le_refl _, frontier.2, (Finset.mem_sdiff.mp (hretOk q hq)).1⟩
    cases hcfg : content.metadata.configuration with
    | none =>
        exact Safety.Sends.pure'
          ⟨h.append_entry hnew, hfront _ rfl rfl, rfl, List.prefix_append _ _, fun _ hm => by cases hm⟩
    | some nodes =>
        refine Safety.Sends.guard_bind fun _ => ?_
        let addedPeers := (nodes \ eligiblePeers state self).erase self
        let st1 : NodeState :=
          { state with sentIndex := fun peer => if peer ∈ addedPeers then state.log.length else state.sentIndex peer }
        let postSt : NodeState := { st1 with log := state.log ++ [{ term := state.currentTerm, content }] }
        refine Safety.Sends.bind'
          (Safety.Sends.forIn' (R := SentAERetireOK postSt) fun peer _ hmem => ?_)
          fun _ sent hsent => Safety.Sends.pure' ?_
        · refine Safety.Sends.bind' (Safety.Sends.send _ _ _) fun _ s hs => Safety.Sends.pure' ?_
          intro env henv
          simp only [List.append_nil] at henv
          rw [hs] at henv; simp only [List.mem_singleton] at henv; subst henv
          have hpeer : peer ∈ addedPeers := Finset.mem_sort.mp hmem
          refine ⟨state.log, List.prefix_append _ _, h, rfl, ?_, ?_, ?_⟩
          · show st1.sentIndex peer <= state.log.length; simp [st1, hpeer]
          · rfl
          · show messageEntries state.log (st1.sentIndex peer) state.log.length <+: state.log.drop (st1.sentIndex peer)
            simp [st1, hpeer, messageEntries]
        · exact ⟨h.append_entry hnew, hfront _ rfl rfl, rfl, List.prefix_append _ _,
            fun env henv => hsent env (by simpa using henv)⟩

private theorem logRetireOK_of_sendEntries {self dest : NodeID} {endIdx : Nat}
    {state : NodeState} (frontier : CommitFrontier state)
    (h : LogRetireOK state.log state.commitIndex)
    : Safety.Sends
        (fun after sent =>
          LogRetireOK after.log after.commitIndex
          /\ CommitFrontier after
          /\ after.currentTerm = state.currentTerm
          /\ state.log <+: after.log
          /\ forall env, env ∈ sent -> SentAERetireOK after env)
        (Model.Node.sendEntries (Capabilities.record self) self state dest endIdx) := by
  unfold Model.Node.sendEntries
  refine Safety.Sends.guard_bind fun hg => ?_
  refine Safety.Sends.bind' (Safety.Sends.send _ _ _) fun _ sent hs => Safety.Sends.pure' ?_
  refine ⟨h, frontier, rfl, List.prefix_refl _, fun env henv => ?_⟩
  simp only [List.append_nil] at henv
  rw [hs] at henv; simp only [List.mem_singleton] at henv; subst henv
  refine ⟨state.log, List.prefix_refl _, h, rfl, Nat.le_trans hg.2.2.1 hg.2.2.2.1, rfl, ?_⟩
  exact List.take_prefix _ _

private theorem logRetireOK_of_advanceCommit {self : NodeID} {state : NodeState}
    (h : LogRetireOK state.log state.commitIndex)
    : Safety.Sends
        (fun after sent =>
          LogRetireOK after.log after.commitIndex
          /\ after.log = state.log
          /\ after.currentTerm = state.currentTerm
          /\ after.sentIndex = state.sentIndex
          /\ state.commitIndex <= after.commitIndex
          /\ forall env, env ∈ sent -> SentAERetireOK after env)
        (Model.Node.advanceCommit (Capabilities.record self) state self) := by
  unfold Model.Node.advanceCommit
  refine Safety.Sends.ite'
    (fun _ =>
      Safety.Sends.pure' ⟨h, rfl, rfl, rfl, Nat.le_refl _, fun _ hm => by cases hm⟩)
    fun hgt => ?_
  have hle : state.commitIndex <= highestCommittableIndex state self := by omega
  have hrec := logRetireOK_of_recordCommit (self := self) h hle
  have hlog : (state.recordCommit self (highestCommittableIndex state self)).log = state.log := by
    unfold NodeState.recordCommit; dsimp only; split <;> rfl
  have hterm : (state.recordCommit self (highestCommittableIndex state self)).currentTerm = state.currentTerm := by
    unfold NodeState.recordCommit; dsimp only; split <;> rfl
  have hsent : (state.recordCommit self (highestCommittableIndex state self)).sentIndex = state.sentIndex := by
    unfold NodeState.recordCommit; dsimp only; split <;> rfl
  have hci : state.commitIndex <= (state.recordCommit self (highestCommittableIndex state self)).commitIndex := by
    unfold NodeState.recordCommit; dsimp only; split <;> exact hle
  refine Safety.Sends.ite' (fun _ => ?_)
    (fun _ => Safety.Sends.pure' ⟨hrec, hlog, hterm, hsent, hci, fun _ hm => by cases hm⟩)
  refine Safety.Sends.ite' (fun _ => ?_)
    (fun _ => Safety.Sends.pure' ⟨hrec, hlog, hterm, hsent, hci, fun _ hm => by cases hm⟩)
  refine Safety.Sends.bind' (Safety.nominate_sends self state _)
    fun _ s hs => Safety.Sends.pure' ?_
  refine ⟨hrec, hlog, hterm, hsent, hci, fun env henv => ?_⟩
  simp only [List.append_nil] at henv
  have hp := (hs.2.2 env henv).2
  unfold SentAERetireOK; rw [hp]; trivial

private theorem logRetireOK_of_becomePrimary {self : NodeID} {state : NodeState}
    (h : LogRetireOK state.log state.commitIndex)
    : Safety.Sends
        (fun after sent =>
          LogRetireOK after.log after.commitIndex
          /\ after.currentTerm = state.currentTerm
          /\ forall env, env ∈ sent -> SentAERetireOK after env)
        (Model.Node.becomePrimary (Capabilities.record self) self state) := by
  unfold Model.Node.becomePrimary
  have hp : LogRetireOK (primaryState state).log (primaryState state).commitIndex := by
    unfold primaryState; dsimp only; split
    · exact h.take (Nat.le_max_left _ _)
    · exact h
  refine Safety.Sends.bind' (logRetireOK_of_advanceCommit hp)
    fun st1 s1 ⟨hr1, hl1, ht1, hsIdx1, _, hs1⟩ => ?_
  refine Safety.Sends.bind'
    (Safety.Sends.forIn' (R := SentAERetireOK st1) fun peer _ _ => ?_)
    fun _ s2 hs2 => Safety.Sends.pure' ?_
  · refine Safety.Sends.bind' (Safety.Sends.send _ _ _) fun _ s hs => Safety.Sends.pure' ?_
    intro env henv
    simp only [List.append_nil] at henv
    rw [hs] at henv; simp only [List.mem_singleton] at henv; subst henv
    have hpeq : st1.sentIndex peer = st1.log.length := by rw [hsIdx1, hl1]; rfl
    refine ⟨st1.log, List.prefix_refl _, hr1, rfl, ?_, ?_, ?_⟩
    · show st1.sentIndex peer <= st1.log.length; rw [hpeq]; exact Nat.le_refl _
    · rfl
    · show messageEntries st1.log (st1.sentIndex peer) st1.log.length <+: st1.log.drop (st1.sentIndex peer)
      rw [hpeq]; simp [messageEntries]
  · refine ⟨hr1, ht1, fun env henv => ?_⟩
    simp only [List.append_nil] at henv
    rcases List.mem_append.mp henv with m1 | m2
    · exact hs1 env m1
    · exact hs2 env m2

private theorem logRetireOK_of_electIfQuorum {self : NodeID} {state : NodeState}
    (h : LogRetireOK state.log state.commitIndex)
    : Safety.Sends
        (fun after sent =>
          LogRetireOK after.log after.commitIndex
          /\ forall env, env ∈ sent -> SentAERetireOK after env)
        (Model.Node.electIfQuorum (Capabilities.record self) self state) := by
  unfold Model.Node.electIfQuorum
  refine Safety.Sends.ite' (fun _ => Safety.Sends.mono (logRetireOK_of_becomePrimary h)
      fun _ _ ⟨hr, _, hs⟩ => ⟨hr, hs⟩)
    (fun _ => Safety.Sends.pure' ⟨h, fun _ hm => by cases hm⟩)

private theorem logRetireOK_of_becomeCandidate {self : NodeID} {state : NodeState}
    (h : LogRetireOK state.log state.commitIndex)
    : Safety.Sends
        (fun after sent =>
          LogRetireOK after.log after.commitIndex
          /\ forall env, env ∈ sent -> SentAERetireOK after env)
        (Model.Node.becomeCandidate (Capabilities.record self) state self) := by
  unfold Model.Node.becomeCandidate
  refine Safety.Sends.bind' (logRetireOK_of_electIfQuorum h) fun st1 s1 ⟨hr1, hs1⟩ => ?_
  refine Safety.Sends.bind' (sends_any_nonAE (self := self) trivial)
    fun _ s2 hs2 => Safety.Sends.pure' ⟨hr1, fun env henv => ?_⟩
  simp only [List.append_nil] at henv
  rcases List.mem_append.mp henv with m1 | m2
  · exact hs1 env m1
  · have hnr := hs2 env m2
    unfold SentAERetireOK
    cases hp : env.payload <;> simp_all

private theorem logRetireOK_of_becomePreVoteCandidate {self : NodeID}
    {state : NodeState} (h : LogRetireOK state.log state.commitIndex)
    : Safety.Sends
        (fun after sent =>
          LogRetireOK after.log after.commitIndex
          /\ forall env, env ∈ sent -> SentAERetireOK after env)
        (Model.Node.becomePreVoteCandidate (Capabilities.record self) state self) := by
  unfold Model.Node.becomePreVoteCandidate
  refine Safety.Sends.ite' (fun _ => logRetireOK_of_becomeCandidate h) fun _ => ?_
  refine Safety.Sends.bind' (sends_any_nonAE (self := self) trivial)
    fun _ s hs => Safety.Sends.pure' ⟨h, fun env henv => ?_⟩
  simp only [List.append_nil] at henv
  have hnr := hs env henv
  unfold SentAERetireOK
  cases hp : env.payload <;> simp_all

private theorem logRetireOK_of_foldlM_append {self : NodeID}
    (entries : List AppendEntryInput) (state : NodeState)
    (frontier : CommitFrontier state) (h : LogRetireOK state.log state.commitIndex)
    : Safety.Sends
        (fun after sent =>
          LogRetireOK after.log after.commitIndex
          /\ CommitFrontier after
          /\ after.currentTerm = state.currentTerm
          /\ state.log <+: after.log
          /\ forall env, env ∈ sent -> SentAERetireOK after env)
        (entries.foldlM
          (fun state entry => do
            let state <- Model.Node.appendEntry (Capabilities.record self) self state
                          entry.content
            entry.flushes.foldlM
              (fun state (destination, endIndex) =>
                Model.Node.sendEntries (Capabilities.record self) self state destination
                  endIndex)
              state)
          state) := by
  induction entries generalizing state with
  | nil =>
      exact Safety.Sends.pure' ⟨h, frontier, rfl, List.prefix_refl _, fun _ hm => by cases hm⟩
  | cons hd tl ih =>
      simp only [List.foldlM_cons, bind_assoc]
      refine Safety.Sends.bind' (logRetireOK_of_appendEntry frontier h)
        fun st1 s1 ⟨h1, f1, ht1, hp1, hs1⟩ => ?_
      have hfl : forall (fs : List (NodeID × Nat)) (st : NodeState),
          CommitFrontier st -> LogRetireOK st.log st.commitIndex ->
          Safety.Sends
            (fun after sent =>
              LogRetireOK after.log after.commitIndex
              /\ CommitFrontier after
              /\ after.currentTerm = st.currentTerm
              /\ st.log <+: after.log
              /\ forall env, env ∈ sent -> SentAERetireOK after env)
            (fs.foldlM
              (fun st (dest, endIdx) =>
                Model.Node.sendEntries (Capabilities.record self) self st dest endIdx) st) := by
        intro fs
        induction fs with
        | nil =>
            intro st fst hst
            exact Safety.Sends.pure' ⟨hst, fst, rfl, List.prefix_refl _, fun _ hm => by cases hm⟩
        | cons fl fls ihf =>
            intro st fst hst
            simp only [List.foldlM_cons]
            refine Safety.Sends.bind' (logRetireOK_of_sendEntries fst hst)
              fun st2 s2 ⟨h2, f2, ht2, hp2, hs2⟩ => ?_
            refine Safety.Sends.mono (ihf st2 f2 h2) fun st3 s3 ⟨h3, f3, ht3, hp3, hs3⟩ => ?_
            refine ⟨h3, f3, ht3.trans ht2, hp2.trans hp3, fun env henv => ?_⟩
            rcases List.mem_append.mp henv with m2 | m3
            · exact (hs2 env m2).of_prefix hp3 ht3
            · exact hs3 env m3
      refine Safety.Sends.bind' (hfl hd.flushes st1 f1 h1)
        fun st2 s2 ⟨h2, f2, ht2, hp2, hs2⟩ => ?_
      refine Safety.Sends.mono (ih st2 f2 h2) fun st3 s3 ⟨h3, f3, ht3, hp3, hs3⟩ => ?_
      refine ⟨
        h3,
        f3,
        ht3.trans (ht2.trans ht1),
        hp1.trans (hp2.trans hp3),
        fun env henv => ?_
      ⟩
      rcases List.mem_append.mp henv with m1 | m23
      · exact (hs1 env m1).of_prefix (hp2.trans hp3) (ht3.trans ht2)
      · rcases List.mem_append.mp m23 with m2 | m3
        · exact (hs2 env m2).of_prefix hp3 ht3
        · exact hs3 env m3

private theorem handleAERequest_retire {self source : NodeID} {state : NodeState}
    {req : AppendEntriesRequest} {sLog : List Entry}
    (preOK : LogRetireOK state.log state.commitIndex)
    (hsOK : LogRetireOK sLog req.primaryCommit)
    (hprevLe : req.prevLogIndex <= sLog.length)
    (hprevTerm : req.prevLogTerm = termAt sLog req.prevLogIndex)
    (hentries : req.entries <+: sLog.drop req.prevLogIndex)
    (haligned
      : forall j,
          0 < j
          -> j <= state.log.length
          -> j <= sLog.length
          -> termAt state.log j = termAt sLog j
          -> state.log.take j = sLog.take j)
    : Safety.Sends
        (fun after sent =>
          LogRetireOK after.log after.commitIndex
          /\ forall env, env ∈ sent -> SentAERetireOK after env)
        (handleAppendEntriesRequest (Capabilities.record self) self source state
          req) := by
  unfold handleAppendEntriesRequest; dsimp only
  let st0 :=
    if req.term = state.currentTerm
        /\ (state.role = .candidate \/ state.role = .preVoteCandidate) then
      becomeAwareOfNewTerm state req.term
    else state
  have st0Log : st0.log = state.log := by dsimp only [st0]; split <;> rfl
  have st0Ci : st0.commitIndex = state.commitIndex := by dsimp only [st0]; split <;> rfl
  have st0OK : LogRetireOK st0.log st0.commitIndex := st0Log ▸ st0Ci ▸ preOK
  refine Safety.Sends.ite'
    (fun _ => Safety.Sends.ite'
      (fun _ => Safety.Sends.bind' (Safety.Sends.send _ _ _) fun _ s hs =>
        Safety.Sends.pure' ⟨st0OK, fun e he => by
          simp only [List.append_nil] at he; rw [hs] at he
          simp only [List.mem_singleton] at he; subst he; trivial⟩)
      (fun _ => Safety.Sends.bind' (Safety.Sends.send _ _ _) fun _ s hs =>
        Safety.Sends.pure' ⟨st0OK, fun e he => by
          simp only [List.append_nil] at he; rw [hs] at he
          simp only [List.mem_singleton] at he; subst he; trivial⟩))
    (fun hmatch => Safety.Sends.ite'
      (fun _ => Safety.Sends.pure' ⟨st0OK, fun _ hm => by cases hm⟩)
      (fun _ => Safety.Sends.bind' (Safety.Sends.send _ _ _) fun _ s hs =>
        Safety.Sends.pure' ⟨?_, fun e he => by
          simp only [List.append_nil] at he; rw [hs] at he
          simp only [List.mem_singleton] at he; subst he; trivial⟩))
  have hmatchLog : appendEntryMatchesLog st0 req :=
    Decidable.of_not_not fun h => hmatch (Or.inr h)
  have hprevF : req.prevLogIndex <= st0.log.length := hmatchLog.1
  have hprevTermF : termAt st0.log req.prevLogIndex = req.prevLogTerm := hmatchLog.2
  have haligned0 : forall j, 0 < j -> j <= st0.log.length -> j <= sLog.length
      -> termAt st0.log j = termAt sLog j -> st0.log.take j = sLog.take j := by
    rw [st0Log]; exact haligned
  have hprevAgree : st0.log.take req.prevLogIndex = sLog.take req.prevLogIndex := by
    rcases Nat.eq_zero_or_pos req.prevLogIndex with h0 | hpos
    · simp [h0]
    · exact haligned0 req.prevLogIndex hpos hprevF hprevLe (hprevTermF.trans hprevTerm)
  have hshape := Safety.acceptLog_eq hprevF hprevLe hprevAgree hentries haligned0
  have hlogEq :
      (handleAppendEntiresFromPrimary self
        (match firstTermConflictIndex { st0 with primaryKnown := true } req with
          | none => { st0 with primaryKnown := true }
          | some index =>
              { st0 with
                  primaryKnown := true,
                  log := st0.log.take (index - 1),
                  isNewFollower := false })
        req).1.log = Safety.acceptLog st0.log req := by
    have hcEq : firstTermConflictIndex { st0 with primaryKnown := true } req
        = Safety.conflictIndex st0.log req := rfl
    rw [hcEq]
    unfold Safety.acceptLog
    cases Safety.conflictIndex st0.log req with
    | none => exact fromLeader_log_eq self { st0 with primaryKnown := true } req
    | some index =>
        exact fromLeader_log_eq self
          { st0 with primaryKnown := true, log := st0.log.take (index - 1), isNewFollower := false }
          req
  have hciGe := fromLeader_commitIndex_ge self
    (match firstTermConflictIndex { st0 with primaryKnown := true } req with
      | none => { st0 with primaryKnown := true }
      | some index =>
          { st0 with
              primaryKnown := true,
              log := st0.log.take (index - 1),
              isNewFollower := false })
    req
  have hciPre : st0.commitIndex <=
      (handleAppendEntiresFromPrimary self
        (match firstTermConflictIndex { st0 with primaryKnown := true } req with
          | none => { st0 with primaryKnown := true }
          | some index =>
              { st0 with
                  primaryKnown := true,
                  log := st0.log.take (index - 1),
                  isNewFollower := false })
        req).1.commitIndex := by
    refine Nat.le_trans ?_ hciGe.1
    cases firstTermConflictIndex { st0 with primaryKnown := true } req <;> exact Nat.le_refl _
  let stMid :=
    match firstTermConflictIndex { st0 with primaryKnown := true } req with
    | none => { st0 with primaryKnown := true }
    | some index =>
        { st0 with
            primaryKnown := true,
            log := st0.log.take (index - 1),
            isNewFollower := false }
  change LogRetireOK (handleAppendEntiresFromPrimary self stMid req).1.log
    (handleAppendEntiresFromPrimary self stMid req).1.commitIndex
  change (handleAppendEntiresFromPrimary self stMid req).1.log = Safety.acceptLog st0.log req at hlogEq
  change st0.commitIndex <= (handleAppendEntiresFromPrimary self stMid req).1.commitIndex at hciPre
  rw [hlogEq, hshape]
  split
  · rename_i hsame
    have heq : sLog.take (req.prevLogIndex + req.entries.length)
        ++ st0.log.drop (req.prevLogIndex + req.entries.length) = st0.log := by
      rw [← hsame, List.take_append_drop]
    rw [heq]; exact st0OK.mono_commit hciPre
  · rename_i hdiff
    rw [List.append_nil]
    intro i hlt q hq
    have hbatchLe : req.prevLogIndex + req.entries.length <= sLog.length :=
      Nat.add_le_of_le_sub' hprevLe
        (Nat.le_trans hentries.length_le (Nat.le_of_eq List.length_drop))
    have hltBatch : i < req.prevLogIndex + req.entries.length := by
      rw [List.length_take, Nat.min_eq_left hbatchLe] at hlt; exact hlt
    have hltS : i < sLog.length := Nat.lt_of_lt_of_le hltBatch hbatchLe
    have hget : (sLog.take (req.prevLogIndex + req.entries.length))[i] = sLog[i] :=
      List.getElem_take
    rw [hget] at hq
    obtain ⟨r, hri, hrc, hsig, hrem⟩ := hsOK i hltS q hq
    have hrLim : r <= min req.primaryCommit (req.prevLogIndex + req.entries.length) :=
      Nat.le_min.mpr ⟨hrc, by omega⟩
    have hsigPost : 0 < r -> isSignatureAt (sLog.take (req.prevLogIndex + req.entries.length)) r = true :=
      fun hpos => Ledger.isSignatureAt_take_of_le (by omega) (hsig hpos)
    have hrCi : r <= (handleAppendEntiresFromPrimary self stMid req).1.commitIndex := by
      refine Nat.le_trans ?_ hciGe.2
      change r <= maxCommittableIndexUpTo (handleAppendEntiresFromPrimary self stMid req).1.log _
      rw [hlogEq, hshape, ite_eq_right_iff.mpr (fun h => absurd h hdiff), List.append_nil]
      exact maxCommittableIndexUpTo_ge_of_sig hrLim hsigPost
    refine ⟨r, hri, hrCi, hsigPost, ?_⟩
    rw [List.take_take, Nat.min_eq_left (by omega)]
    exact hrem

private def RetireStateOK [Config.InitialConfiguration] (history : Safety.History)
    : Prop :=
  (forall state node local_,
    state ∈ history
    -> (node, local_) ∈ state.nodes
    -> LogRetireOK local_.log local_.commitIndex)
  /\ (forall state env,
        state ∈ history
        -> env ∈ state.network
        -> match env.payload with
            | .appendEntriesRequest req =>
                exists (sLog canonLog : List Entry),
                  Safety.Canon history req.term canonLog
                  /\ sLog <+: canonLog
                  /\ LogRetireOK sLog req.primaryCommit
                  /\ req.prevLogIndex <= sLog.length
                  /\ req.prevLogTerm = termAt sLog req.prevLogIndex
                  /\ req.entries <+: sLog.drop req.prevLogIndex
            | _ => True)

private theorem retireStateOK_of_exec [Config.InitialConfiguration] {nodes : List NodeID}
    {history : Safety.History} (exec : Safety.Exec nodes history)
    : RetireStateOK history := by
  have good := Safety.good_of_exec exec
  induction exec with
  | initial h =>
      refine ⟨
        fun state node local_ hmem hnode i hlt q hq => ?_,
        fun state env hmem henv => ?_
      ⟩
      · simp only [List.mem_singleton] at hmem; subst hmem
        have hinit := h.2.2.2.2 (node, local_) hnode
        simp only [Model.protocol, Model.initialNodeState] at hinit; subst hinit
        split at hlt
        · rename_i hmin
          have hi0 : i = 0 := by simp at hlt; omega
          subst hi0
          simp [hmin, EntryContent.metadata] at hq
        · simp at hlt
      · simp only [List.mem_singleton] at hmem; subst hmem
        rw [h.2.2.2.1] at henv; cases henv
  | @step before after rest action prior stepped ih =>
      have invB : Safety.Inv (before :: rest) :=
        good _ (List.suffix_cons _ _) (List.cons_ne_nil _ _)
      have invA : Safety.Inv (after :: before :: rest) :=
        good _ (List.suffix_refl _) (List.cons_ne_nil _ _)
      have ⟨ihNodes, ihMsgs⟩ := ih (fun h hs hn => good h (hs.trans (List.suffix_cons _ _)) hn)
      obtain ⟨tr⟩ := Safety.LocalTransition.ofStep stepped
      have preOK : LogRetireOK tr.pre.log tr.pre.commitIndex :=
        ihNodes before tr.actor tr.pre List.mem_cons_self (mem_of_nodeState tr.found)
      have preFrontier : CommitFrontier tr.pre :=
        Safety.Seen.frontier prior ⟨before, List.mem_cons_self, mem_of_nodeState tr.found⟩
      have postMem : (tr.actor, tr.post) ∈ after.nodes := by
        rw [tr.nodesEq]; exact mem_replaceNode_self (mem_of_nodeState tr.found)
      have hstep : LogRetireOK tr.post.log tr.post.commitIndex
          /\ forall env, env ∈ tr.outputs.outgoing -> SentAERetireOK tr.post env := by
        let PostRetire : NodeState -> List Model.Envelope -> Prop :=
          fun st sent => LogRetireOK st.log st.commitIndex /\ forall env, env ∈ sent -> SentAERetireOK st env
        suffices hs : PostRetire tr.post tr.outputs.outgoing from hs
        have applySends {m : NodeEffect NodeState}
            (hm : Safety.Sends PostRetire m)
            (hran : m.run {} = some (tr.post, tr.outputs))
            : PostRetire tr.post tr.outputs.outgoing := by
          obtain ⟨new, hnew, hres⟩ := hm {} tr.post tr.outputs hran
          simp only [List.nil_append] at hnew; rwa [hnew]
        have ran := tr.ran
        rcases tr.source with ⟨input, hev, _⟩ | ⟨env, hqueued, htarget, hev, _⟩
        · rw [hev] at ran
          cases input with
          | append entries =>
              simp only [Model.Node.step, Model.Node.act, appendBatch] at ran
              refine applySends (Safety.Sends.guard_bind fun _ =>
                Safety.Sends.bind' (logRetireOK_of_foldlM_append entries tr.pre preFrontier preOK)
                  fun st1 s1 ⟨h1, _, _, _, hs1⟩ =>
                    Safety.Sends.mono (logRetireOK_of_advanceCommit h1)
                      fun st2 s2 ⟨h2, hl2, ht2, _, _, hs2⟩ =>
                        ⟨h2, fun e he => by
                          rcases List.mem_append.mp he with m1 | m2
                          · exact (hs1 e m1).of_prefix (hl2 ▸ List.prefix_refl _) ht2
                          · exact hs2 e m2⟩) ran
          | sendEntries dest endIdx =>
              have ran' : (Model.Node.sendEntries (Capabilities.record tr.actor) tr.actor tr.pre dest endIdx).run {}
                  = some (tr.post, tr.outputs) := ran
              refine applySends (Safety.Sends.mono (logRetireOK_of_sendEntries preFrontier preOK)
                fun _ _ ⟨h1, _, _, _, hs1⟩ => ⟨h1, hs1⟩) ran'
          | timeout kind =>
              cases kind with
              | election =>
                  unfold Model.Node.step Model.Node.act startElection at ran
                  exact applySends (Safety.Sends.guard_bind fun _ => logRetireOK_of_becomePreVoteCandidate preOK) ran
              | checkQuorum =>
                  unfold Model.Node.step Model.Node.act checkQuorum at ran
                  exact applySends (Safety.Sends.guard_bind fun _ =>
                    Safety.Sends.pure' (value := { tr.pre with role := .follower, primaryKnown := false })
                      ⟨preOK, fun _ hm => by cases hm⟩) ran
          | nominateSuccessor =>
              unfold Model.Node.step Model.Node.act nominateSuccessor at ran
              refine applySends (Safety.Sends.guard_bind fun _ => ?_) ran
              split
              · refine Safety.Sends.bind' (Safety.Sends.send _ _ _) fun _ s hs =>
                  Safety.Sends.pure' ⟨preOK, fun e he => by
                    simp only [List.append_nil] at he; rw [hs] at he
                    simp only [List.mem_singleton] at he; subst he; trivial⟩
              · exact Safety.Sends.pure' ⟨preOK, fun _ hm => by cases hm⟩
          | initAsBackup entries =>
              have avail := tr.available entries hev
              simp only [Model.committedPrefixOf, List.any_eq_true, Bool.and_eq_true,
                decide_eq_true_eq, beq_iff_eq] at avail
              obtain ⟨⟨other, otherSt⟩, otherMem, hlen, htake⟩ := avail
              have otherOK := ihNodes before other otherSt List.mem_cons_self otherMem
              have hInitOK : LogRetireOK entries entries.length := by
                intro i hlt q hq
                have hltO : i < otherSt.log.length := by
                  have := otherSt.log.length_take (i := entries.length)
                  rw [htake] at this; omega
                have hget : entries[i] = otherSt.log[i] := by
                  have : (otherSt.log.take entries.length)[i]'(by rw [htake]; exact hlt) = otherSt.log[i] :=
                    List.getElem_take
                  simpa [htake] using this
                rw [hget] at hq
                obtain ⟨r, hri, hrc, hsig, hrem⟩ := otherOK i hltO q hq
                refine ⟨r, hri, by omega, ?_, ?_⟩
                · intro hpos; rw [← htake]; exact Ledger.isSignatureAt_take_of_le (by omega) (hsig hpos)
                · rw [← htake, List.take_take, Nat.min_eq_left (by omega)]; exact hrem
              unfold Model.Node.step Model.Node.act initAsBackup at ran
              exact applySends (Safety.Sends.guard_bind fun _ =>
                Safety.Sends.pure' ⟨hInitOK, fun _ hm => by cases hm⟩) ran
        · rw [hev] at ran
          have preObsOK : LogRetireOK (observeTerm tr.pre env.payload).log
              (observeTerm tr.pre env.payload).commitIndex := by
            rw [Concrete.observeTerm_log, Concrete.observeTerm_commitIndex]; exact preOK
          cases hp : env.payload with
          | appendEntriesRequest req =>
              have hmsgB := ihMsgs before env List.mem_cons_self hqueued
              rw [hp] at hmsgB ran preObsOK
              obtain ⟨sLog, canonLog, hcanon, hsSub, hsOK, hprevLe, hprevTerm, hentries⟩ := hmsgB
              simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                ite_false] at ran
              have haligned : forall j, 0 < j -> j <= (observeTerm tr.pre (.appendEntriesRequest req)).log.length
                  -> j <= sLog.length
                  -> termAt (observeTerm tr.pre (.appendEntriesRequest req)).log j = termAt sLog j
                  -> (observeTerm tr.pre (.appendEntriesRequest req)).log.take j = sLog.take j := by
                rw [Concrete.observeTerm_log]
                intro j hjPos hjF hjS hjTerm
                obtain ⟨earlier, hsuf, sNode, sState, ⟨hsNow, _, _, _⟩, rfl⟩ := hcanon
                have htermEq : termAt tr.pre.log j = termAt sState.log j := by
                  rw [hjTerm, Safety.termAt_of_prefix hsSub hjS]
                have htakeCanon := Safety.log_matching
                  (good.everywhere (fun inv => inv.anchor) |> fun a => a.suffix (List.suffix_cons _ _))
                  (good.everywhere (fun inv => inv.canon_mono) |> fun m => m.suffix (List.suffix_cons _ _))
                  ⟨before, List.mem_cons_self, mem_of_nodeState tr.found⟩
                  (hsNow.seen.mono hsuf) hjPos
                  hjF (Nat.le_trans hjS hsSub.length_le) htermEq
                rw [htakeCanon]
                exact Safety.take_eq_of_prefix hsSub hjS
              exact applySends
                (handleAERequest_retire preObsOK hsOK hprevLe hprevTerm hentries haligned)
                ran
          | appendEntriesResponse resp =>
              rw [hp] at ran preObsOK
              simp only [Model.Node.step, Model.Node.receive, true_and] at ran
              split at ran
              · exact applySends (Safety.Sends.pure' ⟨preOK, fun _ hm => by cases hm⟩) ran
              · unfold handleAppendEntriesResponse at ran
                refine applySends (Safety.Sends.ite'
                  (fun _ => Safety.Sends.pure' ⟨preObsOK, fun _ hm => by cases hm⟩)
                  fun _ => Safety.Sends.ite'
                    (fun _ => Safety.Sends.ite'
                      (fun _ => Safety.Sends.mono
                        (logRetireOK_of_advanceCommit (state :=
                          { observeTerm tr.pre (.appendEntriesResponse resp) with
                              matchIndex := CCF.Function.update
                                (observeTerm tr.pre (.appendEntriesResponse resp)).matchIndex env.source
                                (max ((observeTerm tr.pre (.appendEntriesResponse resp)).matchIndex env.source)
                                  resp.lastLogIndex) }) preObsOK)
                        fun _ _ ⟨hr, _, _, _, _, hs⟩ => ⟨hr, hs⟩)
                      (fun _ => Safety.Sends.pure' ⟨preObsOK, fun _ hm => by cases hm⟩))
                    (fun _ => Safety.Sends.pure' (value :=
                      { observeTerm tr.pre (.appendEntriesResponse resp) with
                          sentIndex := CCF.Function.update
                            (observeTerm tr.pre (.appendEntriesResponse resp)).sentIndex env.source
                            (max (min (findHighestPossibleMatch (observeTerm tr.pre (.appendEntriesResponse resp)).log
                                resp.lastLogIndex resp.term)
                              ((observeTerm tr.pre (.appendEntriesResponse resp)).sentIndex env.source))
                              ((observeTerm tr.pre (.appendEntriesResponse resp)).matchIndex env.source)) })
                      ⟨preObsOK, fun _ hm => by cases hm⟩)) ran
          | requestVoteRequest req =>
              rw [hp] at ran preObsOK
              simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                ite_false, handleRequestVoteRequest] at ran
              exact applySends
                (Safety.Sends.bind' (Safety.Sends.send _ _ _)
                  fun _ s hs =>
                    Safety.Sends.pure'
                      ⟨
                        (by split <;> exact preObsOK),
                        fun e he => by
                          simp only [List.append_nil] at he; rw [hs] at he
                          simp only [List.mem_singleton] at he; subst he; trivial
                      ⟩)
                ran
          | requestVoteResponse resp =>
              rw [hp] at ran preObsOK
              simp only [Model.Node.step, Model.Node.receive, true_and] at ran
              split at ran
              · exact applySends (Safety.Sends.pure' ⟨preOK, fun _ hm => by cases hm⟩) ran
              · unfold handleRequestVoteResponse at ran
                exact applySends (Safety.Sends.ite'
                  (fun _ => logRetireOK_of_electIfQuorum (state :=
                    { observeTerm tr.pre (.requestVoteResponse resp) with
                        votesGranted := insert env.source
                          (observeTerm tr.pre (.requestVoteResponse resp)).votesGranted }) preObsOK)
                  (fun _ => Safety.Sends.pure' ⟨preObsOK, fun _ hm => by cases hm⟩)) ran
          | requestPreVoteRequest req =>
              rw [hp] at ran preObsOK
              simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                ite_false, handleRequestPreVoteRequest] at ran
              exact applySends (Safety.Sends.bind' (Safety.Sends.send _ _ _) fun _ s hs =>
                Safety.Sends.pure' ⟨preObsOK, fun e he => by
                  simp only [List.append_nil] at he; rw [hs] at he
                  simp only [List.mem_singleton] at he; subst he; trivial⟩) ran
          | requestPreVoteResponse resp =>
              rw [hp] at ran preObsOK
              simp only [Model.Node.step, Model.Node.receive, true_and] at ran
              split at ran
              · exact applySends (Safety.Sends.pure' ⟨preOK, fun _ hm => by cases hm⟩) ran
              · unfold handleRequestPreVoteResponse at ran
                exact applySends (Safety.Sends.ite'
                  (fun _ =>
                    let st1 : NodeState :=
                      { observeTerm tr.pre (.requestPreVoteResponse resp) with
                          preVotesGranted := insert env.source
                            (observeTerm tr.pre (.requestPreVoteResponse resp)).preVotesGranted }
                    Safety.Sends.ite'
                      (fun _ => logRetireOK_of_becomeCandidate (state := st1) preObsOK)
                      (fun _ => Safety.Sends.pure' (value := st1) ⟨preObsOK, fun _ hm => by cases hm⟩))
                  (fun _ => Safety.Sends.pure' ⟨preObsOK, fun _ hm => by cases hm⟩)) ran
          | proposeRequestVoteRequest term =>
              rw [hp] at ran preObsOK
              simp only [Model.Node.step, Model.Node.receive, Bool.false_eq_true, false_and,
                ite_false, handleProposeRequestVoteRequest] at ran
              exact applySends (Safety.Sends.ite'
                (fun _ => logRetireOK_of_becomeCandidate preObsOK)
                (fun _ => Safety.Sends.pure' ⟨preObsOK, fun _ hm => by cases hm⟩)) ran
      refine ⟨fun state node local_ hmem hnode => ?_, fun state env hmem henv => ?_⟩
      · rcases List.mem_cons.mp hmem with rfl | hold
        · rw [tr.nodesEq] at hnode
          rcases mem_replaceNode hnode with ⟨rfl, rfl⟩ | ⟨_, old⟩
          · exact hstep.1
          · exact ihNodes before node local_ List.mem_cons_self old
        · exact ihNodes state node local_ hold hnode
      · rcases List.mem_cons.mp hmem with rfl | hold
        · rw [tr.networkEq] at henv
          rcases List.mem_append.mp henv with hpend | hout
          · have hprev := ihMsgs before env List.mem_cons_self (tr.pendingSub env hpend)
            cases hp : env.payload with
            | appendEntriesRequest req =>
                rw [hp] at hprev
                obtain ⟨sLog, canonLog, hcan, hsub, hok, hpl, hpt, he⟩ := hprev
                exact ⟨sLog, canonLog, hcan.mono (List.suffix_cons _ _), hsub, hok, hpl, hpt, he⟩
            | _ => trivial
          · have hsent := hstep.2 env hout
            unfold SentAERetireOK at hsent
            cases hp : env.payload with
            | appendEntriesRequest req =>
                rw [hp] at hsent
                obtain ⟨sLog, hsub, hok, ht, hpl, hpt, he⟩ := hsent
                have hmsgA := invA.messages env (by
                  show env ∈ state.network; rw [tr.networkEq]; exact List.mem_append_right _ hout)
                unfold Safety.MessageOK at hmsgA; rw [hp] at hmsgA
                obtain ⟨earlier, hsuf, sender, ⟨_, _, _, hled⟩, _⟩ := hmsgA
                have hsrc : env.source = tr.actor := by
                  obtain ⟨_, _, _, _, _, _, _, hsends⟩ := Safety.LocalTransition.summary tr
                  exact (hsends env hout).1
                have hnotCandPost : Not (tr.post.role = .candidate) := by
                  intro hcand
                  have hcur := invA.led_cur tr.actor tr.post req.term postMem (hsrc ▸ hled.mono hsuf)
                  rcases hcur with hlt | ⟨_, hnc⟩
                  · omega
                  · exact hnc hcand
                have hcanPost : Safety.Canon (state :: before :: rest) req.term tr.post.log :=
                  ⟨state :: before :: rest, List.suffix_refl _, tr.actor, tr.post,
                    ⟨postMem, ht.symm, hnotCandPost, hsrc ▸ hled.mono hsuf⟩, rfl⟩
                exact ⟨sLog, tr.post.log, hcanPost, hsub, hok, hpl, hpt, he⟩
            | _ => trivial
        · have hprev := ihMsgs state env hold henv
          cases hp : env.payload with
          | appendEntriesRequest req =>
              rw [hp] at hprev
              obtain ⟨sLog, canonLog, hcan, hsub, hok, hpl, hpt, he⟩ := hprev
              exact ⟨sLog, canonLog, hcan.mono (List.suffix_cons _ _), hsub, hok, hpl, hpt, he⟩
          | _ => trivial

/-- Corollary: if `LogOK st.log` and `LogRetireOK st.log st.commitIndex` and
`q ∈ retiredCommittedNodes st.log`, then `q ∉ st.activeMembers`. -/
private theorem not_in_activeMembers_of_retireConfirm {st : NodeState} {q : NodeID}
    (logOk : Deadlock.Logs.LogOK st.log)
    (retOk : LogRetireOK st.log st.commitIndex)
    (hret : q ∈ retiredCommittedNodes st.log)
    : q ∉ st.activeMembers := by
  obtain ⟨entry, heMem, hqIn⟩ := Deadlock.mem_retiredCommittedNodes.mp hret
  obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem heMem
  obtain ⟨r, _, hrc, _, hremR⟩ := retOk i hi q hqIn
  have hremComm : q ∈ removedNodes st.committedLog :=
    Deadlock.Logs.removedNodes_prefix (logOk.take st.commitIndex)
      (Safety.take_prefix_take st.log hrc) hremR
  intro hact
  obtain ⟨c, hcAct, hqC⟩ := mem_configurationMembers_iff.mp hact
  have hcommNe : configurationHistory st.committedLog ≠ [] := by
    intro hemp
    simp [removedNodes, hemp, configurationMembers] at hremComm
  let lastC := (configurationHistory st.committedLog).getLast hcommNe
  have hqNotLast : q ∉ lastC.nodes := by
    simp only [removedNodes, Deadlock.Configs.latest_eq hcommNe] at hremComm
    exact (Finset.mem_sdiff.mp hremComm).2
  have hcHist : c ∈ configurationHistory st.log := (Safety.activeConfigurations_sublist _ _).mem hcAct
  have hlastIdx : lastC.index <= c.index := by
    have hsorted := Deadlock.Configs.history_sorted st.log
    by_cases hle : lastC.index <= c.index
    · exact hle
    · exfalso
      have hlt' : c.index < lastC.index := Nat.lt_of_not_le hle
      have hlastComm : lastC.index <= st.commitIndex :=
        Nat.le_trans (Deadlock.Configs.index_bounds (List.getLast_mem hcommNe)).2 (List.length_take_le _ _)
      unfold NodeState.activeConfigurations activeConfigurations at hcAct
      dsimp only at hcAct
      have hlastHist : lastC ∈ configurationHistory st.log :=
        Deadlock.Configs.history_of_prefix (List.take_prefix _ _) (List.getLast_mem hcommNe)
      have hgen : forall (xs : List Configuration) (ci : Nat),
          xs.Pairwise (fun a b => a.index < b.index)
          -> c ∈ xs -> lastC ∈ xs -> c.index < lastC.index -> lastC.index <= ci
          -> c ∉ xs.drop ((xs.filter fun x => decide (x.index <= ci)).length - 1) := by
        intro xs ci hpw hcM hlM hcl hli
        induction xs with
        | nil => cases hcM
        | cons hd tl ih =>
            have ⟨hrel, htl⟩ := List.pairwise_cons.mp hpw
            rcases List.mem_cons.mp hcM with rfl | hcT
            · have hlT : lastC ∈ tl := by
                rcases List.mem_cons.mp hlM with heq | hmem
                · rw [heq] at hcl; exact (Nat.lt_irrefl _ hcl).elim
                · exact hmem
              have hhdLe : c.index <= ci := by omega
              have htlPos : 0 < (tl.filter fun x => decide (x.index <= ci)).length :=
                List.length_pos_iff.mpr (List.ne_nil_of_mem (List.mem_filter.mpr ⟨hlT, by simpa using hli⟩))
              simp only [List.filter_cons, decide_eq_true hhdLe, ite_true, List.length_cons, Nat.add_sub_cancel]
              intro hcDrop
              have hcInTl : c ∈ tl := by
                cases hlen : (tl.filter fun x => decide (x.index <= ci)).length with
                | zero => omega
                | succ m =>
                    rw [hlen, List.drop_succ_cons] at hcDrop; exact List.mem_of_mem_drop hcDrop
              exact Nat.lt_irrefl _ (hrel c hcInTl)
            · have hhdLt : hd.index < c.index := hrel c hcT
              have hhdLe : hd.index <= ci := by omega
              have hlT : lastC ∈ tl := by
                rcases List.mem_cons.mp hlM with rfl | hmem
                · omega
                · exact hmem
              have htlPos : 0 < (tl.filter fun x => decide (x.index <= ci)).length :=
                List.length_pos_iff.mpr (List.ne_nil_of_mem (List.mem_filter.mpr ⟨hlT, by simpa using hli⟩))
              simp only [List.filter_cons, decide_eq_true hhdLe, ite_true, List.length_cons, Nat.add_sub_cancel]
              cases hlen : (tl.filter fun x => decide (x.index <= ci)).length with
              | zero => omega
              | succ m =>
                  rw [List.drop_succ_cons]
                  have hih := ih htl hcT hlT
                  rw [hlen, Nat.succ_sub_one] at hih
                  exact hih
      exact hgen _ _ hsorted hcHist hlastHist hlt' hlastComm hcAct
  rcases Nat.eq_or_lt_of_le hlastIdx with heq | hgt
  · obtain ⟨ic, _, hcIdx, hcCfg⟩ := Deadlock.Configs.mem_configurationHistory.mp hcHist
    obtain ⟨il, _, hlIdx, hlCfg⟩ := Deadlock.Configs.mem_configurationHistory.mp
      (Deadlock.Configs.history_of_prefix (List.take_prefix _ _) (List.getLast_mem hcommNe))
    have hiEq : ic = il := by
      have : ic + 1 = il + 1 := by rw [← hcIdx, ← hlIdx]; exact heq.symm
      omega
    subst hiEq
    rw [hcCfg] at hlCfg
    exact hqNotLast ((Option.some.inj hlCfg) ▸ hqC)
  · have hcGtComm : st.commitIndex < c.index := by
      by_cases hle : st.commitIndex < c.index
      · exact hle
      · exfalso
        have hcLe : c.index <= st.commitIndex := Nat.le_of_not_lt hle
        have hcComm : c ∈ configurationHistory st.committedLog :=
          Deadlock.Configs.history_to_prefix (List.take_prefix _ _) hcHist
            (by rw [List.length_take]
                exact Nat.le_min.mpr ⟨hcLe, (Deadlock.Configs.index_bounds hcHist).2⟩)
        have hleLast : c.index <= lastC.index :=
          Deadlock.Configs.le_getLast (Deadlock.Configs.history_sorted st.committedLog) hcommNe hcComm
        omega
    obtain ⟨ic, hic, hcIdx, hcCfg⟩ := Deadlock.Configs.mem_configurationHistory.mp hcHist
    have hdisj := (logOk ic hic).1 c.nodes hcCfg
    have hremIc : q ∈ removedNodes (st.log.take ic) :=
      Deadlock.Logs.removedNodes_prefix (logOk.take ic)
        (Safety.take_prefix_take st.log (by omega : st.commitIndex <= ic)) hremComm
    exact Finset.disjoint_left.mp hdisj hqC hremIc

end Consensus.Proofs.Liveness
