module

public import Consensus.Model

import all Consensus.Proofs.Direct
import all Consensus.Proofs.SafetyInvariant

@[expose] public section

namespace PqIdentity.Proofs.LedgerFrame

open CCF
open Consensus.Model.Node
open Consensus.Proofs.Direct (Keeps)

/-- Ledger changes visible to the rollout layer. Ordinary events only keep or truncate
the old ledger; a receive can also copy entries from its packet. -/
def LogChange (before : NodeState) (event : Event) (log : List Entry) : Prop :=
  match event with
  | .internal (.append items) =>
      log = before.log ++ items.map (fun item => ⟨before.currentTerm, item.content⟩)
  | .internal (.initAsBackup entries) => log = entries
  | .receive _ (.appendEntriesRequest request) =>
      ∀ entry ∈ log, entry ∈ before.log ∨ entry ∈ request.entries
  | _ => log <+: before.log

variable (caps : Caps) (self : NodeID)

private theorem advanceLog (state : NodeState)
    : Keeps (fun after => after.log = state.log) (advanceCommit caps state self) := by
  unfold advanceCommit
  refine Keeps.ite' (fun _ => Keeps.pure' rfl) fun _ => ?_
  dsimp only
  have same := Consensus.Proofs.Ledger.NodeState.recordCommit_log self state
    (highestCommittableIndex state self)
  exact Keeps.ite' (fun _ => Keeps.ite'
    (fun _ => Keeps.seq' fun _ => Keeps.pure' same)
    (fun _ => Keeps.pure' same)) (fun _ => Keeps.pure' same)

private theorem sendLog (state : NodeState) (peer : NodeID) (index : Nat)
    : Keeps (fun after => after.log = state.log ∧ after.currentTerm = state.currentTerm)
        (sendEntries caps self state peer index) := by
  unfold sendEntries
  exact Keeps.seq' fun _ => Keeps.seq' fun _ => Keeps.pure' ⟨rfl, rfl⟩

private theorem appendLog (state : NodeState) (content : EntryContent)
    : Keeps
        (fun after =>
          after.log = state.log ++ [⟨state.currentTerm, content⟩]
          ∧ after.currentTerm = state.currentTerm)
        (appendEntry caps self state content) := by
  unfold appendEntry
  simp only [pure_bind]
  repeat' first
    | exact Keeps.pure' ⟨rfl, rfl⟩
    | refine Keeps.ite' (fun _ => ?_) fun _ => ?_
    | refine Keeps.seq' fun _ => ?_
    | split

private theorem flushLog (state : NodeState) (flushes : List (NodeID × Nat))
    : Keeps (fun after => after.log = state.log ∧ after.currentTerm = state.currentTerm)
        (flushes.foldlM
          (fun current (peer, index) => sendEntries caps self current peer index)
          state) := by
  refine Keeps.foldlM' (P := fun after : NodeState =>
    after.log = state.log ∧ after.currentTerm = state.currentTerm) ?_ flushes state ?_
  · intro current item prev
    obtain ⟨peer, index⟩ := item
    exact (sendLog caps self current peer index).mono fun _ kept =>
      ⟨kept.1.trans prev.1, kept.2.trans prev.2⟩
  · exact ⟨rfl, rfl⟩

private theorem batchLog (state : NodeState) (entries : List AppendEntryInput)
    : Keeps
        (fun after =>
          after.log
            = state.log ++ entries.map (fun item => ⟨state.currentTerm, item.content⟩)
          ∧ after.currentTerm = state.currentTerm)
        (entries.foldlM
          (fun current item => do
            let current ← appendEntry caps self current item.content
            item.flushes.foldlM
              (fun current (peer, index) => sendEntries caps self current peer index)
              current)
          state) := by
  induction entries generalizing state with
  | nil => exact Keeps.pure' ⟨by simp, rfl⟩
  | cons item rest ih =>
      simp only [List.foldlM_cons]
      refine Keeps.bind'
        (Q :=
          fun current : NodeState =>
            current.log = state.log ++ [⟨state.currentTerm, item.content⟩]
            ∧ current.currentTerm = state.currentTerm)
        (Keeps.bind'
          (appendLog caps self state item.content)
          fun current added =>
            (flushLog caps self current item.flushes).mono
              fun _ flushed =>
                ⟨flushed.1.trans added.1, flushed.2.trans added.2⟩)
        fun current updated => ?_
      exact (ih current).mono
        fun _ later =>
          ⟨by rw [later.1, updated.1, updated.2]; simp, later.2.trans updated.2⟩

private theorem electLog (state : NodeState)
    : Keeps (fun after => after.log <+: state.log) (electIfQuorum caps self state) := by
  unfold electIfQuorum
  refine Keeps.ite' (fun _ => ?_) (fun _ => Keeps.pure' (List.prefix_refl _))
  unfold becomePrimary
  refine Keeps.bind' (advanceLog caps self _) fun _ log => Keeps.seq' fun _ => Keeps.pure' ?_
  rw [log]
  simp only [primaryState]
  split
  · exact List.take_prefix _ _
  · exact List.prefix_refl _

private theorem campaignLog (state : NodeState)
    : Keeps (fun after => after.log <+: state.log) (becomeCandidate caps state self) := by
  unfold becomeCandidate
  exact Keeps.bind' (electLog caps self _) fun _ log =>
    Keeps.seq' fun _ => Keeps.pure' log

private theorem acceptLogMembers (state : NodeState) (source : NodeID)
    (request : AppendEntriesRequest)
    : Keeps
        (fun after => ∀ entry ∈ after.log, entry ∈ state.log ∨ entry ∈ request.entries)
        (handleAppendEntriesRequest caps self source state request) := by
  have fromLeader (current : NodeState) (kept : current.log <+: state.log) :
      ∀ entry ∈ (handleAppendEntiresFromPrimary self current request).1.log,
        entry ∈ state.log ∨ entry ∈ request.entries := by
    obtain ⟨_, _, _, eq, _⟩ :=
      Consensus.Proofs.Ledger.handleAppendEntiresFromPrimary_eq self current request
    rw [eq]
    intro entry member
    rcases List.mem_append.mp member with left | right
    · exact Or.inl (kept.mem left)
    · exact Or.inr (List.mem_of_mem_drop right)
  unfold handleAppendEntriesRequest
  generalize currentEq : (if request.term = state.currentTerm ∧
      (state.role = .candidate ∨ state.role = .preVoteCandidate) then
        becomeAwareOfNewTerm state request.term else state) = current
  have same : current.log = state.log := by rw [← currentEq]; split <;> rfl
  refine Keeps.ite' (fun _ => ?_) fun _ => ?_
  · dsimp only
    split <;> exact Keeps.seq' fun _ => Keeps.pure' fun _ h => Or.inl (same ▸ h)
  dsimp only
  refine Keeps.ite' (fun _ => Keeps.pure' fun _ h => Or.inl (same ▸ h)) fun _ => ?_
  split
  · exact Keeps.seq' fun _ => Keeps.pure' (fromLeader _ (same ▸ List.prefix_refl _))
  · exact Keeps.seq' fun _ => Keeps.pure' (fromLeader _ (same ▸ List.take_prefix _ _))

private theorem keepsLogChange (before : NodeState) (event : Event)
    : Keeps (fun after => LogChange before event after.log)
        (step caps self before event) := by
  cases event with
  | internal input =>
      cases input with
      | append entries =>
          unfold step act appendBatch
          refine Keeps.seq' fun _ => Keeps.bind' (batchLog caps self before entries) ?_
          intro current added
          exact (advanceLog caps self current).mono fun _ eq => eq.trans added.1
      | sendEntries peer index =>
          exact (sendLog caps self before peer index).mono fun _ eq =>
            eq.1 ▸ List.prefix_refl _
      | timeout kind =>
          cases kind with
          | election =>
              unfold step act startElection becomePreVoteCandidate
              exact Keeps.seq' fun _ => Keeps.ite'
                (fun _ => campaignLog caps self _)
                (fun _ => Keeps.seq' fun _ => Keeps.pure' (List.prefix_refl _))
          | checkQuorum =>
              unfold step act checkQuorum
              exact Keeps.seq' fun _ => Keeps.pure' (List.prefix_refl _)
      | nominateSuccessor =>
          exact (Keeps.nominateSuccessor caps self before).mono fun _ eq =>
            eq ▸ List.prefix_refl _
      | initAsBackup entries =>
          unfold step act initAsBackup
          exact Keeps.seq' fun _ => Keeps.pure' rfl
  | receive source message =>
      have observed := Consensus.Proofs.Concrete.observeTerm_log before message
      unfold step receive
      refine Keeps.ite' (fun _ => ?_) fun _ => ?_
      · cases message <;> exact Keeps.pure' (by simp [LogChange]; try exact fun _ => Or.inl)
      dsimp only
      generalize observeTerm before message = current at observed ⊢
      cases message with
      | appendEntriesRequest request =>
          exact (acceptLogMembers caps self current source request).mono fun _ member =>
            fun e he => observed ▸ member e he
      | appendEntriesResponse response =>
          unfold handleAppendEntriesResponse
          refine Keeps.ite' (fun _ => Keeps.pure' (observed ▸ List.prefix_refl _)) fun _ => ?_
          refine Keeps.ite' (fun _ => ?_)
            (fun _ => Keeps.pure' (observed ▸ List.prefix_refl _))
          exact Keeps.ite' (fun _ => (advanceLog caps self _).mono fun _ kept =>
            (kept.trans observed) ▸ List.prefix_refl _)
            (fun _ => Keeps.pure' (observed ▸ List.prefix_refl _))
      | requestVoteRequest request =>
          unfold handleRequestVoteRequest
          exact Keeps.seq'
            fun _ => Keeps.pure' (by split <;> exact observed ▸ List.prefix_refl _)
      | requestVoteResponse response =>
          unfold handleRequestVoteResponse
          exact Keeps.ite' (fun _ => (electLog caps self _).mono fun _ kept => by
            simpa only [LogChange, observed] using kept)
            (fun _ => Keeps.pure' (observed ▸ List.prefix_refl _))
      | requestPreVoteRequest request =>
          unfold handleRequestPreVoteRequest
          exact Keeps.seq' fun _ => Keeps.pure' (observed ▸ List.prefix_refl _)
      | requestPreVoteResponse response =>
          unfold handleRequestPreVoteResponse
          refine Keeps.ite' (fun _ => ?_) (fun _ => Keeps.pure' (observed ▸ List.prefix_refl _))
          exact Keeps.ite' (fun _ => (campaignLog caps self _).mono fun _ kept => by
            simpa only [LogChange, observed] using kept)
            (fun _ => Keeps.pure' (observed ▸ List.prefix_refl _))
      | proposeRequestVoteRequest term =>
          unfold handleProposeRequestVoteRequest
          exact Keeps.ite' (fun _ => (campaignLog caps self current).mono fun _ kept => by
            simpa only [LogChange, observed] using kept)
            (fun _ => Keeps.pure' (observed ▸ List.prefix_refl _))

theorem logChange {before after : NodeState} {event : Event}
    {initial effects : CCF.Outputs NodeID Message Notification}
    (ran : (step caps self before event).run initial = some (after, effects))
    : LogChange before event after.log :=
  keepsLogChange caps self before event initial _ effects ran

/-- Entries in newly emitted AppendEntries come from the sender's resulting log. -/
theorem outgoingLog {self : NodeID} {before after : NodeState} {event : Event}
    {effects : CCF.Outputs NodeID Message Notification}
    (ran
      : (step (Capabilities.record self) self before event).run {}
        = some (after, effects))
    {envelope : Consensus.Model.Envelope} (sent : envelope ∈ effects.outgoing)
    {request : AppendEntriesRequest}
    (packet : envelope.payload = .appendEntriesRequest request)
    : ∀ entry ∈ request.entries, entry ∈ after.log := by
  obtain ⟨_, eq, summary⟩ := Consensus.Proofs.Safety.summary self before event {} _ _ ran
  have ok := Consensus.Proofs.Safety.Summary.sends summary envelope
    (by simpa [eq] using sent)
  unfold Consensus.Proofs.Safety.SendOK at ok
  rw [packet] at ok
  intro entry member
  exact List.mem_of_mem_drop (ok.2.1.2.2.2.2.1.mem member)

end PqIdentity.Proofs.LedgerFrame
