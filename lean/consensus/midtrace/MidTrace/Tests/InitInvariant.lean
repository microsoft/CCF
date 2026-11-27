module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

meta import Consensus.Replay.Interpreter
meta import MidTrace.GenLower
meta import MidTrace.InitInvariant

public import Consensus.Replay.Interpreter
public import MidTrace.GenLower
public import MidTrace.InitInvariant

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
  let code (o : Option Nat) := Smt.Tm.int ((o.map Int.ofNat).getD (-1))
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
  let build : GM Unit := do
    let nodes ← s.nodes.toArray.mapM fun (_, a) => node c a
    let msgs ← s.network.toArray.mapM fun e => do return (e, ← message c e.payload)
    MidTrace.InitInvariant.constrain c h.bootstrap nodes
    for (e, m) in msgs do
      MidTrace.InitInvariant.constrainMessage e.source e.target (fun i => nodes[i]!)
        (.bool true) m
  let (_, enc) := lower (build.run {}).2 {} #[(0, 127)]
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

/-- A declared log of length 128 with the bootstrap root, terms 3 on `[60, 64]` and a
signature of term `sigTerm` at 127; the rest is gap. -/
private def gapLog (c : Ctx) (h : Replay.Header) (sigTerm : Nat) : GM SList := do
  let l ← declareLog c (.int 128)
  let root :=
    entryRecord c (.int 2) (.transaction 0 { configuration := some h.bootstrap })
  let sig := entryRecord c (.int sigTerm) .signature
  let arrs ←
    l.arrs.mapIdxM
      fun i a => do
        let a ← store (← store a (.int 0) root[i]!) (.int 127) sig[i]!
        if i != E_TERM then return a
        [60, 61, 62, 63, 64].foldlM (fun a k => store a (.int k) (.int 3)) a
  return { l with arrs }

private def gaps : Except String Unit := do
  let h := header
  let c : Ctx := ⟨2⟩
  let primary := { (Model.initialNodeState h.bootstrap 0) with currentTerm := 3 }
  let candidate :=
    {
      primary with
        role := .candidate,
        currentTerm := 4,
        votedFor := some 1,
        votesGranted := {1},
        primaryKnown := false
    }
  let build := do
    let nodes ←
      #[primary, candidate].mapM
        fun s => do
          return { (← node c s) with ci := .int 128, log := ← gapLog c h 3 }
    MidTrace.InitInvariant.constrain c h.bootstrap nodes
  let (ls, enc) := lower (build.run {}).2 {} #[(0, 0), (60, 64), (127, 127)]
  if let some (_, why) := enc.unsupported then throw why
  if let some (_, why) := enc.falsified then throw why
  unless ls.probed > 0 && ls.enumerated.isEmpty do
    throw "term-3 gap was not summarized"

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
  -- The same conflict at index 127, with summarized gaps either side of `[60, 64]`.
  let c : Ctx := ⟨3⟩
  let build := do
    let nodes ←
      #[
        ({ init 0 with currentTerm := 3 }, 3),
        (init 1, 0),
        ({ init 2 with currentTerm := 4 }, 4)
      ].mapM
        fun (s, sigTerm) => do
          if sigTerm == 0 then return ← node c s
          return { (← node c s) with ci := .int 128, log := ← gapLog c h sigTerm }
    MidTrace.InitInvariant.constrain c h.bootstrap nodes
  let (ls, enc) := lower (build.run {}).2 {} #[(0, 0), (60, 64), (127, 127)]
  if let some (_, why) := enc.unsupported then throw why
  let reason := enc.falsified.map Prod.snd
  unless reason == some "node 2: committed_logs_comparable" do
    throw s!"expected the gap conflict to be rejected, got {reason}"
  unless ls.probed > 0 && ls.enumerated.isEmpty do
    throw "conflicting logs' gaps were not summarized"

#eval IO.ofExcept rejects
#eval IO.ofExcept gaps
#eval IO.ofExcept conflicts

end Consensus.MidTrace.Tests.InitInvariant
