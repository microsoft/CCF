module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import Consensus.Replay.Interpreter
public import MidTrace.Encoder.Stretch

@[expose] public section

/-!
# Mid-trace encoder bounds specification

Reviewable completeness bounds (`Config`, `Bounds`, `Bounds.holds`) for `encode_exact`.
Separated from the encoder implementation so UNSAT-completeness reviewers only inspect
this file alongside `MidTrace/Model/` and `MidTrace/Properties.lean`.
-/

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

/--
Bounds and compression seams produced by `encode`.
Lives in `MidTrace.Encoder` so SAT soundness need not expose it on the reviewable spec.
-/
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
