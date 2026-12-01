module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import Consensus.Replay.Interpreter

@[expose] public section

/-!
# Mid-trace encoder bounds specification

Reviewable completeness bounds (`Config`, `Bounds`, `Bounds.holds`) and state-level
log-gap stretching (`stretchStateSeams`) for `Properties.encode_exact`.
-/

namespace Consensus.MidTrace.Properties

open Model.Node
open Replay (Envelope)

/-- Shift a one-based log index across seam `(p, D)`. -/
def stretchIdx (p D i : Nat) : Nat :=
  if i <= p then i else i + D

/-- Plain filler entry inserted at seam `p`, carrying the term at `p + 1`. -/
def stretchFiller (term : Nat) : Entry :=
  {term, content := .transaction 0 {}}

/-- Stretch a log across seam `(p, D)` when it extends strictly past `p`. -/
def stretchLog (p D : Nat) (log : List Entry) : List Entry :=
  if log.length <= p then
    log
  else
    log.take p ++ List.replicate D (stretchFiller (termAt log (p + 1))) ++ log.drop p

/-- Stretch a node state across seam `(p, D)`. -/
def stretchNode (p D : Nat) (state : NodeState) : NodeState :=
  {
    state with
      log := stretchLog p D state.log
      commitIndex := stretchIdx p D state.commitIndex
      sentIndex := fun peer => stretchIdx p D (state.sentIndex peer)
      matchIndex := fun peer => stretchIdx p D (state.matchIndex peer)
      retiredCommittedIndex := state.retiredCommittedIndex.map (stretchIdx p D)
  }

/-- Stretch an AppendEntries request across seam `(p, D)`. -/
def stretchAE (p D : Nat) (r : AppendEntriesRequest) : AppendEntriesRequest :=
  let entries :=
    if r.prevLogIndex <= p && p < r.prevLogIndex + r.entries.length then
      let off := p - r.prevLogIndex
      r.entries.take off
      ++ List.replicate D (stretchFiller (termAt r.entries (off + 1)))
      ++ r.entries.drop off
    else
      r.entries
  {
    r with
      prevLogIndex := stretchIdx p D r.prevLogIndex
      entries
      primaryCommit := stretchIdx p D r.primaryCommit
  }

/-- Stretch a protocol message across seam `(p, D)`. -/
def stretchMessage (p D : Nat) : Message → Message
  | .appendEntriesRequest r => .appendEntriesRequest (stretchAE p D r)
  | .appendEntriesResponse r =>
      .appendEntriesResponse {r with lastLogIndex := stretchIdx p D r.lastLogIndex}
  | .requestVoteRequest r =>
      .requestVoteRequest
        {r with lastCommittableIndex := stretchIdx p D r.lastCommittableIndex}
  | .requestPreVoteRequest r =>
      .requestPreVoteRequest
        {r with lastCommittableIndex := stretchIdx p D r.lastCommittableIndex}
  | .requestVoteResponse r => .requestVoteResponse r
  | .requestPreVoteResponse r => .requestPreVoteResponse r
  | .proposeRequestVoteRequest t => .proposeRequestVoteRequest t

/-- Stretch an envelope across seam `(p, D)`. -/
def stretchEnvelope (p D : Nat) (e : Envelope) : Envelope :=
  {e with payload := stretchMessage p D e.payload}

/-- Stretch a full network state across seam `(p, D)`. -/
def stretchState (p D : Nat) (state : Model.State) : Model.State :=
  {
    nodes := state.nodes.map fun (id, ns) => (id, stretchNode p D ns)
    network := state.network.map (stretchEnvelope p D)
  }

/-- Apply a list of seams sequentially to a model state. -/
def stretchStateSeams (seams : List (Nat × Nat)) (state : Model.State) : Model.State :=
  seams.foldl (fun acc (p, D) => stretchState p D acc) state

end Consensus.MidTrace.Properties

namespace Consensus.MidTrace.Gen

open Replay (Group)
open Model.Node (Entry Message NodeState)

/-- Pure encoding configuration (bounds and initial-invariant toggle). -/
structure Config where
  Q : Nat := 4
  slack : Nat := 4
  invariant : Bool := true

/-- Entry metadata node IDs stay within the declared universe `n`. -/
def EntryWithin (n : Nat) (e : Entry) : Prop :=
  ∀ id,
    id
      ∈ e.content.metadata.configuration.getD ∅
        ∪ e.content.metadata.retirementConfirmations
    → id < n

/-- A compressed node state lies within universe `n` and log/index bound `L`. -/
def NodeWithin (n L : Nat) (s : NodeState) : Prop :=
  s.log.length ≤ L
  ∧ s.commitIndex ≤ L
  ∧ (∀ p, p < n → s.sentIndex p ≤ L + 1 ∧ s.matchIndex p ≤ L)
  ∧ (∀ v, s.votedFor = some v → v < n)
  ∧ (∀ v, v ∈ s.votesGranted → v < n)
  ∧ (∀ v, v ∈ s.preVotesGranted → v < n)
  ∧ (∀ i, s.retiredCommittedIndex = some i → i ≤ L)
  ∧ (∀ e ∈ s.log, EntryWithin n e)

/-- A compressed protocol message lies within universe `n` and log/index bound `L`. -/
def MessageWithin (n L : Nat) : Message → Prop
  | .appendEntriesRequest r =>
      r.prevLogIndex ≤ L
      ∧ r.entries.length ≤ L
      ∧ r.primaryCommit ≤ L
      ∧ ∀ e ∈ r.entries, EntryWithin n e
  | .appendEntriesResponse r => r.lastLogIndex ≤ L
  | .requestVoteRequest r => r.lastCommittableIndex ≤ L
  | .requestPreVoteRequest r => r.lastCommittableIndex ≤ L
  | .requestVoteResponse _ | .requestPreVoteResponse _ | .proposeRequestVoteRequest _ =>
      True

/-- A compressed cut state lies within `(n, Q, L)`. -/
def StateWithin (n Q L : Nat) (s0 : Model.State) : Prop :=
  s0.nodes.map Prod.fst = List.range n
  ∧ (∀ p ∈ s0.nodes, NodeWithin n L p.2)
  ∧ (∀ e ∈ s0.network, e.source < n ∧ e.target < n ∧ MessageWithin n L e.payload)
  ∧ ∀ a b, (s0.network.filter fun e => e.source == a && e.target == b).length ≤ Q

/-- Bounds and compression seams produced by `encode`. -/
structure Bounds where
  n : Nat
  Q : Nat
  L : Nat
  seams : List (Nat × Nat) := []
  compressed : Array Group := #[]

/-- Whether an original-coordinate starting state `s0` falls within these bounds. -/
def Bounds.holds (b : Bounds) (s0 : Model.State) : Prop :=
  ∃ s0c, s0 = Properties.stretchStateSeams b.seams s0c ∧ StateWithin b.n b.Q b.L s0c

end Consensus.MidTrace.Gen
