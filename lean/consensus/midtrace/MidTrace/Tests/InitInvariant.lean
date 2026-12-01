module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

meta import Consensus.Replay.Interpreter
meta import MidTrace.Encoder.Reify
meta import MidTrace.Encoder.InitInvariant

public import Consensus.Replay.Interpreter
public import MidTrace.Encoder.Reify
public import MidTrace.Encoder.InitInvariant

@[expose] public section

namespace Consensus.MidTrace.Tests.InitInvariant

open Model.Node Gen

def node (c : Ctx) (s : NodeState) : GM SNode := do
  let role :=
    match s.role with
    | .none => ROLE_NONE
    | .follower => ROLE_FOLLOWER
    | .preVoteCandidate => ROLE_PREVOTE
    | .candidate => ROLE_CANDIDATE
    | .primary => ROLE_PRIMARY
  let code (o : Option Nat) : Tm := .int ((o.map Int.ofNat).getD (-1))
  return {
    role := .int role,
    ct := .int s.currentTerm,
    log := ← literalLog c s.log,
    ci := .int s.commitIndex
    sent := c.nodes.toArray.map fun j => .int (s.sentIndex j)
    mi := c.nodes.toArray.map fun j => .int (s.matchIndex j)
    nf := .bool s.isNewFollower,
    vf := code s.votedFor,
    pk := .bool s.primaryKnown
    votes := c.bitsOf s.votesGranted,
    pv := c.bitsOf s.preVotesGranted,
    rci := code s.retiredCommittedIndex
  }

def message (c : Ctx) : Message → GM SMsg
  | .appendEntriesRequest r => do
      mkMsg c TAG_AE (.int r.term)
        [
          (M_PREV, .int r.prevLogIndex),
          (M_PREV_TERM, .int r.prevLogTerm),
          (M_PRIMARY_COMMIT, .int r.primaryCommit)
        ]
        (← literalLog c r.entries)
  | .appendEntriesResponse r =>
      mkMsg c TAG_AER (.int r.term)
        [(M_SUCCESS, .bool r.success), (M_LAST_LOG, .int r.lastLogIndex)]
  | .requestVoteRequest r =>
      mkMsg c TAG_RV (.int r.term)
        [
          (M_LC_TERM, .int r.lastCommittableTerm),
          (M_LC_INDEX, .int r.lastCommittableIndex)
        ]
  | .requestPreVoteRequest r =>
      mkMsg c TAG_RPV (.int r.term)
        [
          (M_LC_TERM, .int r.lastCommittableTerm),
          (M_LC_INDEX, .int r.lastCommittableIndex)
        ]
  | .requestVoteResponse r =>
      mkMsg c TAG_RVR (.int r.term) [(M_GRANTED, .bool r.voteGranted)]
  | .requestPreVoteResponse r =>
      mkMsg c TAG_RPVR (.int r.term) [(M_GRANTED, .bool r.voteGranted)]
  | .proposeRequestVoteRequest t => mkMsg c TAG_PROPOSE (.int t) []

/-- Run both independent checkers, requiring the expected verdict and clauses. -/
def checkBoth (h : Replay.Header) (s : Model.State) (reject : Option String := none)
    (rejectSymbolic := reject)
    : Except String Unit := do
  let c := { n := h.declared.length : Ctx }
  let build : BuildM Unit := do
    let nodes ← s.nodes.toArray.mapM fun (_, a) => node c a
    let msgs ← s.network.toArray.mapM fun e => do return (e, ← message c e.payload)
    for (t, why) in ← MidTrace.InitInvariant.constrain c h.bootstrap nodes do
      require t why
    for (e, m) in msgs do
      for (t, why)
          in ← MidTrace.InitInvariant.constrainMessage e.source e.target
                (fun i => nodes[i]!) (.bool true) m do
        require t why
  let (_, enc) := Dag.lower (reify (build.run {} 0).2) {}
  if let some (_, why) := enc.unsupported then throw why
  let concrete :=
    match MidTrace.InitInvariant.check h.bootstrap s with
    | .error why => some why
    | .ok () => none
  let symbolic := enc.falsified.map Prod.snd
  for (reason, expected) in [(concrete, reject), (symbolic, rejectSymbolic)] do
    unless reason == expected do
      throw s!"expected {expected}, got {reason}"

def header : Replay.Header := { bootstrap := {0, 1}, declared := ["A", "B"] }

private def rejects : Except String Unit := do
  let h := header
  checkBoth h h.initial
  let a := Model.initialNodeState h.bootstrap 0
  let b := Model.initialNodeState h.bootstrap 1
  let state (x y : NodeState) : Model.State := { nodes := [(0, x), (1, y)] }
  let sig (t : Nat) : Entry := ⟨t, .signature⟩
  checkBoth h (state { a with currentTerm := 3, log := a.log ++ [sig 3, sig 2] } b)
    "node 0: terms_sorted"
  checkBoth h (state a a) "nodes 0, 1: election_safety"
  let bad := { h.initial with network := [⟨0, 1, .proposeRequestVoteRequest 3⟩] }
  checkBoth h bad "message_invariants: 0 -> 1"
  let committed (s : NodeState) (req : Nat) :=
    { s with log := a.log ++ [⟨2, .transaction req {}⟩, sig 2], commitIndex := 3 }
  checkBoth h (state (committed a 1) (committed b 2))
    "nodes 0, 1: committed_logs_comparable" "node 1: committed_logs_comparable"

/-- Nodes 0 and 2 commit conflicting logs while node 1 commits nothing, so only the
shared committed log relates them. -/
private def conflicts : Except String Unit := do
  let h : Replay.Header := { bootstrap := {0, 1, 2}, declared := ["A", "B", "C"] }
  let init := Model.initialNodeState h.bootstrap
  let committed (s : NodeState) (req : Nat) :=
    {
      s with
        log := (init 0).log ++ [⟨2, .transaction req {}⟩, ⟨2, .signature⟩],
        commitIndex := 3
    }
  let state (x z : NodeState) : Model.State := { nodes := [(0, x), (1, init 1), (2, z)] }
  checkBoth h (state (committed (init 0) 1) (committed (init 2) 1))
  checkBoth h (state (committed (init 0) 1) (committed (init 2) 2))
    "nodes 0, 2: committed_logs_comparable" "node 2: committed_logs_comparable"

#eval IO.ofExcept rejects
#eval IO.ofExcept conflicts

end Consensus.MidTrace.Tests.InitInvariant
