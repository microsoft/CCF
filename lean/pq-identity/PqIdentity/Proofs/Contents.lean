module

public import Consensus.Model

import all Init.Control.State

@[expose] public section

namespace PqIdentity.Proofs.Contents

open Consensus.Model.Node

/-!
Consensus preserves entry-content predicates supplied by callers: appends take their
entries from the input, replication from the local log or a delivery, and joins from a
snapshot. The rollout instantiates this with bounds on odd payload identifiers.
-/

def LogOK (p : EntryContent -> Prop) (log : List Entry) : Prop :=
  ∀ entry ∈ log, p entry.content

def MessageOK (p : EntryContent -> Prop) : Message -> Prop
  | .appendEntriesRequest request => LogOK p request.entries
  | _ => True

abbrev Out := CCF.Outputs NodeID Message Notification

def OutputOK (p : EntryContent -> Prop) (out : Out) : Prop :=
  ∀ envelope ∈ out.outgoing, MessageOK p envelope.payload

private structure Safe {α : Type} (p : EntryContent -> Prop) (spec : α -> Prop)
    (effect : NodeEffect α)
    : Prop where
  run
    : ∀ {before after value},
        OutputOK p before
        -> effect.run before = some (value, after)
        -> spec value ∧ OutputOK p after

private theorem Safe.pure {α : Type} {p : EntryContent -> Prop} {spec : α -> Prop}
    {a : α} (ha : spec a)
    : Safe p spec (pure a) := by
  constructor
  intro before after value ok ran
  change some (a, before) = some (value, after) at ran
  cases ran
  exact ⟨ha, ok⟩

private theorem Safe.bind {α β : Type} {p : EntryContent -> Prop}
    {spec : α -> Prop} {result : β -> Prop} {x : NodeEffect α} {f : α -> NodeEffect β}
    (hx : Safe p spec x) (hf : ∀ a, spec a -> Safe p result (f a))
    : Safe p result (x >>= f) := by
  constructor
  intro before after value ok ran
  change ((x.run before).bind (fun (a, out) => (f a).run out)) = some (value, after) at ran
  obtain ⟨⟨a, out⟩, h1, h2⟩ := Option.bind_eq_some_iff.mp ran
  obtain ⟨ha, hout⟩ := hx.run ok h1
  exact (hf a ha).run hout h2

private theorem Safe.guard {p : EntryContent -> Prop} (condition : Prop)
    [Decidable condition]
    : Safe p (fun _ => condition) (guard condition) := by
  by_cases h : condition
  · simpa only [_root_.guard, h, ↓reduceIte]
      using Safe.pure (p := p) (spec := fun _ => condition) (a := ()) h
  · constructor
    intro _ _ _ _ ran
    simp only [_root_.guard, h, ↓reduceIte] at ran
    change none = some (_, _) at ran
    cases ran

private theorem Safe.send {p : EntryContent -> Prop} {self target : NodeID}
    {msg : Message} (ok : MessageOK p msg)
    : Safe p (fun _ => True) ((CCF.Capabilities.record self).send msg target) := by
  constructor
  intro before after value network ran
  change some ((), { before with outgoing := before.outgoing ++ [⟨self, target, msg⟩] })
    = some (value, after) at ran
  cases ran
  refine ⟨trivial, ?_⟩
  intro envelope h
  rcases List.mem_append.mp h with old | new
  · exact network _ old
  · simpa using (List.mem_singleton.mp new).symm ▸ ok

private theorem Safe.foldlM {α β : Type} {p : EntryContent -> Prop}
    {spec : α -> Prop} {allowed : β -> Prop} {f : α -> β -> NodeEffect α}
    {entries : List β} {start : α} (hStart : spec start)
    (hEntries : ∀ b ∈ entries, allowed b)
    (hStep : ∀ a b, spec a -> allowed b -> Safe p spec (f a b))
    : Safe p spec (entries.foldlM f start) := by
  induction entries generalizing start with
  | nil => exact Safe.pure hStart
  | cons hd tl ih =>
      exact Safe.bind
        (hStep _ _ hStart (hEntries hd List.mem_cons_self))
        (fun _ h => ih h (fun b hb => hEntries b (List.mem_cons_of_mem _ hb)))

private theorem Safe.forIn {α : Type} {p : EntryContent -> Prop}
    {entries : List α} {f : α -> PUnit -> NodeEffect (ForInStep PUnit)}
    (h : ∀ a ∈ entries, Safe p (· = .yield PUnit.unit) (f a PUnit.unit))
    : Safe p (fun _ => True) (ForIn.forIn entries PUnit.unit f) := by
  induction entries with
  | nil => rw [List.forIn_nil]; exact Safe.pure trivial
  | cons hd tl ih =>
      rw [List.forIn_cons]
      refine Safe.bind (h _ List.mem_cons_self) ?_
      intro a eq
      subst a
      exact ih (fun a ha => h a (List.mem_cons_of_mem _ ha))

private theorem LogOK.take {p : EntryContent -> Prop} {log : List Entry}
    (h : LogOK p log) (n : Nat)
    : LogOK p (log.take n) :=
  fun _ mem => h _ (List.mem_of_mem_take mem)

private theorem LogOK.drop {p : EntryContent -> Prop} {log : List Entry}
    (h : LogOK p log) (n : Nat)
    : LogOK p (log.drop n) :=
  fun _ mem => h _ (List.mem_of_mem_drop mem)

private theorem LogOK.snoc {p : EntryContent -> Prop} {log : List Entry} {entry : Entry}
    (h : LogOK p log) (he : p entry.content)
    : LogOK p (log ++ [entry]) := by
  intro e mem
  rcases List.mem_append.mp mem with old | new
  · exact h e old
  · simpa only [List.mem_singleton.mp new] using he

private abbrev LocOK (p : EntryContent -> Prop) (state : NodeState) : Prop :=
  LogOK p state.log

private theorem recordCommit_ok {p : EntryContent -> Prop} {state : NodeState}
    (self idx : Nat) (ok : LocOK p state)
    : LocOK p (state.recordCommit self idx) := by
  unfold NodeState.recordCommit
  dsimp only
  split <;> exact ok

private theorem makeAppendEntries_ok {p : EntryContent -> Prop} {state : NodeState}
    (ok : LocOK p state) (target endIndex : Nat)
    : MessageOK p
        (.appendEntriesRequest (makeAppendEntriesRequest state target endIndex)) :=
  (ok.drop _).take _

private theorem nominate_ok {p : EntryContent -> Prop} {state : NodeState}
    (ok : LocOK p state) (self : Nat) (excluded : CCF.Finset NodeID)
    : Safe p (LocOK p)
        (nominateSuccessor (CCF.Capabilities.record self) state self excluded) := by
  unfold nominateSuccessor
  refine Safe.bind (Safe.guard _) (fun _ _ => ?_)
  split
  · exact Safe.bind (Safe.send trivial) (fun _ _ => Safe.pure ok)
  · exact Safe.pure ok

private theorem advance_ok {p : EntryContent -> Prop} {state : NodeState}
    (ok : LocOK p state) (self : Nat)
    : Safe p (LocOK p) (advanceCommit (CCF.Capabilities.record self) state self) := by
  unfold advanceCommit
  dsimp only
  split
  · exact Safe.pure ok
  · split
    · have h := recordCommit_ok self (highestCommittableIndex state self) ok
      split
      · exact Safe.bind (nominate_ok ok self _) (fun _ _ => Safe.pure h)
      · exact Safe.pure h
    · exact Safe.pure (recordCommit_ok self _ ok)

private theorem sendEntries_ok {p : EntryContent -> Prop} {state : NodeState}
    (ok : LocOK p state) (self target endIndex : Nat)
    : Safe p (LocOK p)
        (sendEntries (CCF.Capabilities.record self) self state target endIndex) := by
  unfold sendEntries
  refine Safe.bind (Safe.guard _) (fun _ _ => ?_)
  refine Safe.bind (Safe.send (makeAppendEntries_ok ok target endIndex)) (fun _ _ => ?_)
  apply Safe.pure
  exact ok

private theorem appendEntry_ok {p : EntryContent -> Prop} {state : NodeState}
    (ok : LocOK p state) (self : Nat) {content : EntryContent} (valid : p content)
    : Safe p (LocOK p)
        (appendEntry (CCF.Capabilities.record self) self state content) := by
  unfold appendEntry
  dsimp only
  split <;> try refine Safe.bind (Safe.guard _) (fun _ _ => ?_)
  all_goals split <;> try refine Safe.bind (Safe.guard _) (fun _ _ => ?_)
  all_goals split
  all_goals try
    refine Safe.bind (Safe.guard _) (fun _ _ => ?_)
    refine Safe.bind (Safe.forIn ?_) (fun _ _ => ?_)
    · intro peer _
      refine Safe.bind (Safe.send ?_) (fun _ _ => Safe.pure rfl)
      exact makeAppendEntries_ok (by exact ok) peer _
  all_goals
    refine Safe.bind (spec := LocOK p) ?_ (fun _ hs => Safe.pure (LogOK.snoc hs valid))
    apply Safe.pure
    exact ok

private theorem appendBatch_ok {p : EntryContent -> Prop} {state : NodeState}
    (ok : LocOK p state) (self : Nat) {entries : List AppendEntryInput}
    (valid : ∀ entry ∈ entries, p entry.content)
    : Safe p (LocOK p)
        (appendBatch (CCF.Capabilities.record self) self state entries) := by
  unfold appendBatch
  refine Safe.bind (Safe.guard _) (fun _ _ => ?_)
  refine Safe.bind (Safe.foldlM ok valid ?_) (fun _ hs => advance_ok hs self)
  intro s entry hs he
  refine Safe.bind (appendEntry_ok hs self he) (fun _ hs' => ?_)
  exact Safe.foldlM (allowed := fun _ => True) hs' (fun _ _ => trivial)
    (fun s peer hs _ => sendEntries_ok hs self peer.1 peer.2)

private theorem primary_ok {p : EntryContent -> Prop} {state : NodeState}
    (ok : LocOK p state) (self : Nat)
    : Safe p (LocOK p) (becomePrimary (CCF.Capabilities.record self) self state) := by
  have hPrimary : LocOK p (primaryState state) := by
    unfold primaryState
    split <;> first | exact ok | exact ok.take _
  unfold becomePrimary
  refine Safe.bind (advance_ok hPrimary self) (fun _ hs => ?_)
  refine Safe.bind (Safe.forIn ?_) (fun _ _ => Safe.pure hs)
  intro peer _
  exact Safe.bind (Safe.send (makeAppendEntries_ok hs peer _)) (fun _ _ => Safe.pure rfl)

private theorem elect_ok {p : EntryContent -> Prop} {state : NodeState}
    (ok : LocOK p state) (self : Nat)
    : Safe p (LocOK p) (electIfQuorum (CCF.Capabilities.record self) self state) := by
  unfold electIfQuorum
  split
  · exact primary_ok ok self
  · exact Safe.pure ok

private theorem broadcast_ok {p : EntryContent -> Prop} {state : NodeState}
    (self : Nat) {message : Message} (ok : MessageOK p message)
    : Safe p (fun _ => True)
        (broadcastToOthers (CCF.Capabilities.record self) self state message) := by
  unfold broadcastToOthers
  refine Safe.bind (Safe.forIn ?_) (fun _ _ => Safe.pure trivial)
  intro _ _
  exact Safe.bind (Safe.send ok) (fun _ _ => Safe.pure rfl)

private theorem candidate_ok {p : EntryContent -> Prop} {state : NodeState}
    (ok : LocOK p state) (self : Nat)
    : Safe p (LocOK p) (becomeCandidate (CCF.Capabilities.record self) state self) := by
  unfold becomeCandidate
  refine Safe.bind (elect_ok (by exact ok) self) (fun _ hs => ?_)
  exact Safe.bind (broadcast_ok self (p := p) (message := .requestVoteRequest _) trivial)
    (fun _ _ => Safe.pure hs)

private theorem preCandidate_ok {p : EntryContent -> Prop} {state : NodeState}
    (ok : LocOK p state) (self : Nat)
    : Safe p (LocOK p)
        (becomePreVoteCandidate (CCF.Capabilities.record self) state self) := by
  unfold becomePreVoteCandidate
  dsimp only
  split
  · exact candidate_ok (by exact ok) self
  · exact Safe.bind (broadcast_ok self (p := p) (message := .requestPreVoteRequest _) trivial)
      (fun _ _ => Safe.pure (spec := LocOK p) (by exact ok))

private theorem incomingEntries_ok {p : EntryContent -> Prop} {state : NodeState}
    {request : AppendEntriesRequest} (ok : LocOK p state)
    (valid : LogOK p request.entries) (self : Nat)
    : LocOK p (handleAppendEntiresFromPrimary self state request).1 := by
  unfold handleAppendEntiresFromPrimary
  apply recordCommit_ok
  have fold {entries : List Entry} (h : LogOK p entries) (start : NodeState)
      (hs : LocOK p start) :
      LocOK p (entries.foldl
        (fun s entry =>
          let s := { s with log := s.log ++ [entry] }
          if entry.content.isSignature then s.recordCommit self
            (max s.commitIndex (maxCommittableIndexUpTo s.log
              (min request.primaryCommit (request.prevLogIndex + request.entries.length))))
          else s) start) := by
    induction entries generalizing start with
    | nil => exact hs
    | cons hd tl ih =>
        simp only [List.foldl_cons]
        apply ih (fun e mem => h e (List.mem_cons_of_mem _ mem))
        have hHd := hs.snoc (h hd List.mem_cons_self)
        split
        · exact recordCommit_ok _ _ hHd
        · exact hHd
  exact fold (valid.drop _) _ ok

private theorem request_ok {p : EntryContent -> Prop} {state : NodeState}
    {request : AppendEntriesRequest} (ok : LocOK p state)
    (valid : LogOK p request.entries) (self source : Nat)
    : Safe p (LocOK p)
        (handleAppendEntriesRequest (CCF.Capabilities.record self) self source state
          request) := by
  have unchanged : LocOK p (if request.term = state.currentTerm
      ∧ (state.role = .candidate ∨ state.role = .preVoteCandidate) then
        becomeAwareOfNewTerm state request.term else state) := by
    split <;> exact ok
  unfold handleAppendEntriesRequest
  dsimp only
  generalize (if request.term = state.currentTerm
      ∧ (state.role = .candidate ∨ state.role = .preVoteCandidate) then
        becomeAwareOfNewTerm state request.term else state) = adjusted at unchanged ⊢
  split
  · split <;> exact Safe.bind (Safe.send trivial) (fun _ _ => Safe.pure unchanged)
  · split
    · exact Safe.pure (spec := LocOK p) (by exact unchanged)
    · generalize firstTermConflictIndex { adjusted with primaryKnown := true } request = conflict
      cases conflict <;> refine Safe.bind (Safe.send trivial) (fun _ _ => ?_)
      all_goals
        apply Safe.pure
        apply incomingEntries_ok (valid := valid) (self := self)
      · exact unchanged
      · exact unchanged.take _

private theorem response_ok {p : EntryContent -> Prop} {state : NodeState}
    (ok : LocOK p state) (response : AppendEntriesResponse) (self source : Nat)
    : Safe p (LocOK p)
        (handleAppendEntriesResponse (CCF.Capabilities.record self) self state source
          response) := by
  unfold handleAppendEntriesResponse
  split
  · exact Safe.pure ok
  · split
    · split
      · exact advance_ok (by exact ok) self
      · exact Safe.pure ok
    · exact Safe.pure ok

private theorem observe_ok {p : EntryContent -> Prop} {state : NodeState}
    (ok : LocOK p state) (msg : Message)
    : LocOK p (observeTerm state msg) := by
  have update (term : Nat) : LocOK p (updateTerm state term) := by
    unfold updateTerm
    split <;> exact ok
  cases msg <;> simp only [observeTerm]
  all_goals first | exact update _ | exact ok | split <;> first | exact update _ | exact ok

private theorem receive_ok {p : EntryContent -> Prop} {state : NodeState}
    (ok : LocOK p state) {msg : Message} (valid : MessageOK p msg) (self source : Nat)
    : Safe p (LocOK p)
        (receive (CCF.Capabilities.record self) self source state msg) := by
  have observed := observe_ok ok msg
  cases msg <;> simp only [receive, Bool.false_eq_true, false_and, ite_false, true_and, eq_self]
  case appendEntriesRequest req => exact request_ok observed valid self source
  case appendEntriesResponse resp =>
    split
    · exact Safe.pure ok
    · exact response_ok observed resp self source
  case requestVoteRequest req =>
    unfold handleRequestVoteRequest
    dsimp only
    exact Safe.bind (Safe.send trivial) (fun _ _ => by
      apply Safe.pure
      split <;> exact observed)
  case requestPreVoteRequest req =>
    unfold handleRequestPreVoteRequest
    exact Safe.bind (Safe.send trivial) (fun _ _ => Safe.pure observed)
  case requestVoteResponse resp =>
    split
    · exact Safe.pure ok
    unfold handleRequestVoteResponse
    split
    · exact elect_ok (by exact observed) self
    · exact Safe.pure observed
  case requestPreVoteResponse resp =>
    split
    · exact Safe.pure ok
    unfold handleRequestPreVoteResponse
    split
    · dsimp only
      split
      · exact candidate_ok (by exact observed) self
      · exact Safe.pure (spec := LocOK p) (by exact observed)
    · exact Safe.pure observed
  case proposeRequestVoteRequest term =>
    unfold handleProposeRequestVoteRequest
    split
    · exact candidate_ok observed self
    · exact Safe.pure observed

def EventOK (p : EntryContent -> Prop) : Event -> Prop
  | .internal (.append entries) => ∀ entry ∈ entries, p entry.content
  | .internal (.initAsBackup log) => LogOK p log
  | .receive _ msg => MessageOK p msg
  | _ => True

theorem step_ok {p : EntryContent -> Prop} {self : NodeID} {before after : NodeState}
    {event : Event} {out : Out}
    (ok : LogOK p before.log) (valid : EventOK p event)
    (ran
      : (step (CCF.Capabilities.record self) self before event).run {}
        = some (after, out))
    : LogOK p after.log ∧ OutputOK p out := by
  have safe : Safe p (LocOK p) (step (CCF.Capabilities.record self) self before event) := by
    cases event with
    | receive src msg => exact receive_ok ok valid self src
    | internal input =>
        cases input with
        | append entries => exact appendBatch_ok ok self valid
        | sendEntries dst last => exact sendEntries_ok ok self dst last
        | nominateSuccessor => exact nominate_ok ok self _
        | timeout kind =>
            cases kind with
            | election =>
                change Safe p _ (startElection _ _ _)
                unfold startElection
                exact Safe.bind (Safe.guard _) (fun _ _ => preCandidate_ok ok self)
            | checkQuorum =>
                change Safe p _ (checkQuorum _ _)
                unfold checkQuorum
                exact Safe.bind (Safe.guard _) (fun _ _ => Safe.pure ok)
        | initAsBackup entries =>
            change Safe p _ (initAsBackup _ _)
            unfold initAsBackup
            exact Safe.bind (Safe.guard _) (fun _ _ => Safe.pure valid)
  exact safe.run (by intro env mem; cases mem) ran

end PqIdentity.Proofs.Contents
