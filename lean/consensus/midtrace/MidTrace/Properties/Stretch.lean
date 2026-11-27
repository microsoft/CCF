module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Properties.Certificate

@[expose] public section

/-!
Log-gap stretching for compressed mid-trace certification.

A seam `(p, D)` with `p >= 1` inserts `D` plain non-signature, non-configuration
transaction entries of term `termAt log (p + 1)` immediately after one-based index `p`
of any log strictly longer than `p`, shifting every index strictly above `p` by `+ D`.
Applying seams in strictly descending order of `p` composes cleanly without shifting
earlier seams.
-/

namespace Consensus.MidTrace.Properties

open Model.Node
open Replay
  (
  Envelope Group Header Instruction NativeSend Origin Packet ReplayState StateSnapshot
    Step
  )

/-- Shift a one-based log index across seam `(p, D)`. -/
def stretchIdx (p D i : Nat) : Nat :=
  if i <= p then i else i + D

/-- Plain filler entry inserted at seam `p`, carrying the term at `p + 1`. -/
def stretchFiller (term : Nat) : Entry :=
  { term, content := .transaction 0 {} }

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
def stretchMessage (p D : Nat) : Message -> Message
  | .appendEntriesRequest r => .appendEntriesRequest (stretchAE p D r)
  | .appendEntriesResponse r =>
      .appendEntriesResponse { r with lastLogIndex := stretchIdx p D r.lastLogIndex }
  | .requestVoteRequest r =>
      .requestVoteRequest
        { r with lastCommittableIndex := stretchIdx p D r.lastCommittableIndex }
  | .requestPreVoteRequest r =>
      .requestPreVoteRequest
        { r with lastCommittableIndex := stretchIdx p D r.lastCommittableIndex }
  | .requestVoteResponse r => .requestVoteResponse r
  | .requestPreVoteResponse r => .requestPreVoteResponse r
  | .proposeRequestVoteRequest t => .proposeRequestVoteRequest t

/-- Stretch an envelope across seam `(p, D)`. -/
def stretchEnvelope (p D : Nat) (e : Envelope) : Envelope :=
  { e with payload := stretchMessage p D e.payload }

/-- Stretch a full network state across seam `(p, D)`. -/
def stretchState (p D : Nat) (state : Model.State) : Model.State :=
  {
    nodes := state.nodes.map fun (id, ns) => (id, stretchNode p D ns)
    network := state.network.map (stretchEnvelope p D)
  }

/-- Stretch a replay state across seam `(p, D)`. -/
def stretchReplayState (p D : Nat) (replay : ReplayState) : ReplayState :=
  {
    state := stretchState p D replay.state
    queued := replay.queued.map (stretchEnvelope p D)
  }

/-- Stretch a wire packet across seam `(p, D)`. -/
def stretchPacket (p D : Nat) : Packet -> Packet
  | .appendEntries ae =>
      .appendEntries
        {
          ae with
            prev_idx := stretchIdx p D ae.prev_idx
            idx := stretchIdx p D ae.idx
            leader_commit_idx := stretchIdx p D ae.leader_commit_idx
        }
  | .appendEntriesResponse aer =>
      .appendEntriesResponse { aer with last_log_idx := stretchIdx p D aer.last_log_idx }
  | .requestVote rv =>
      .requestVote
        { rv with last_committable_idx := stretchIdx p D rv.last_committable_idx }
  | .requestPreVote rv =>
      .requestPreVote
        { rv with last_committable_idx := stretchIdx p D rv.last_committable_idx }
  | .requestVoteResponse rvr => .requestVoteResponse rvr
  | .requestPreVoteResponse rvr => .requestPreVoteResponse rvr
  | .proposeRequestVote prv => .proposeRequestVote prv

/-- Stretch a state snapshot across seam `(p, D)`. -/
def stretchSnapshot (p D : Nat) (s : StateSnapshot) : StateSnapshot :=
  {
    s with
      last_idx := s.last_idx.map (stretchIdx p D)
      commit_idx := s.commit_idx.map (stretchIdx p D)
      committable_indices := s.committable_indices.map (·.map (stretchIdx p D))
      retirement_idx := s.retirement_idx.map (stretchIdx p D)
      retirement_committable_idx := s.retirement_committable_idx.map (stretchIdx p D)
      retired_committed_idx := s.retired_committed_idx.map (stretchIdx p D)
  }

/-- Stretch a local node input across seam `(p, D)`. -/
def stretchInput (p D : Nat) : Input -> Input
  | .append entries =>
      .append
        (entries.map
          fun e =>
            {
              e with
                flushes := e.flushes.map fun (dest, idx) => (dest, stretchIdx p D idx)
            })
  | .sendEntries dest endIndex => .sendEntries dest (stretchIdx p D endIndex)
  | .timeout kind => .timeout kind
  | .nominateSuccessor => .nominateSuccessor
  | .initAsBackup entries => .initAsBackup (stretchLog p D entries)

/-- Stretch a replay step across seam `(p, D)`. -/
def stretchStep (p D : Nat) : Step -> Step
  | .local node input => .local node (stretchInput p D input)
  | .receive src dst pkt => .receive src dst (stretchPacket p D pkt)
  | .initAsBackup node idx view => .initAsBackup node (stretchIdx p D idx) view

/-- Stretch a replay instruction across seam `(p, D)`. -/
def stretchInstruction (p D : Nat) : Instruction -> Instruction
  | .action step origin => .action (stretchStep p D step) origin
  | .observeNodeState node expected origin =>
      .observeNodeState node (stretchSnapshot p D expected) origin
  | .observeSends sends origin =>
      .observeSends (sends.map fun s => { s with packet := stretchPacket p D s.packet })
        origin

/-- Stretch a replay group across seam `(p, D)`. -/
def stretchGroup (p D : Nat) (group : Group) : Group :=
  { group with instructions := group.instructions.map (stretchInstruction p D) }

/-- Stretch an array of replay groups across seam `(p, D)`. -/
def stretchGroups (p D : Nat) (groups : Array Group) : Array Group :=
  groups.map (stretchGroup p D)

/-- Apply a list of seams sequentially to a model state. -/
def stretchStateSeams (seams : List (Nat × Nat)) (state : Model.State) : Model.State :=
  seams.foldl (fun acc (p, D) => stretchState p D acc) state

/-- Apply a list of seams sequentially to a replay state. -/
def stretchReplayStateSeams (seams : List (Nat × Nat)) (replay : ReplayState)
    : ReplayState :=
  seams.foldl (fun acc (p, D) => stretchReplayState p D acc) replay

/-- Apply a list of seams sequentially to an array of replay groups. -/
def stretchGroupsSeams (seams : List (Nat × Nat)) (groups : Array Group) : Array Group :=
  seams.foldl (fun acc (p, D) => stretchGroups p D acc) groups

/-- Seams must be strictly descending with every seam index at least 1. -/
def seamsValid : List (Nat × Nat) -> Bool
  | [] => true
  | [(p, _)] => decide (1 <= p)
  | (p1, _) :: (p2, d2) :: rest => decide (p2 < p1) && seamsValid ((p2, d2) :: rest)

/-- Check that `instruction` does not cross any seam in `seams`. -/
def checkInstructionSeams (header : Header) (seams : List (Nat × Nat))
    (replay : ReplayState) (instruction : Instruction)
    : Except String Unit := do
  match instruction with
  | .action (.local node (.append entries)) _ =>
      let nodeId ← header.nodeId node
      let some ns := replay.state.nodes.lookup nodeId
      | throw s!"node '{node}' is not in the network"
      let len := ns.log.length
      for (p, _) in seams do
        unless len + entries.length <= p || p < len do
          throw s!"append on '{node}' crosses stretch seam {p}"
  | .action (.local _ (.initAsBackup _)) _ =>
      unless seams.isEmpty do
        throw "literal initAsBackup cannot be stretched"
  | _ => pure ()

/-- Replay `groups` from `start`, checking that no local append crosses any seam. -/
def replayFromChecked (header : Header) (seams : List (Nat × Nat)) (start : ReplayState)
    (groups : Array Group)
    : Except String ReplayState :=
  groups.foldlM
    (fun replay group =>
      group.instructions.foldlM
        (fun replay instruction => do
          checkInstructionSeams header seams replay instruction
          Replay.runInstruction header replay instruction)
        replay)
    start

/-- Structural equality on `Origin`. -/
def sameOrigin (a b : Origin) : Bool :=
  a.file == b.file && a.line == b.line && a.rule == b.rule

/-- Structural equality on `StateSnapshot`. -/
def sameSnapshot (a b : StateSnapshot) : Bool :=
  a.node_id == b.node_id
  && a.current_view == b.current_view
  && a.last_idx == b.last_idx
  && a.commit_idx == b.commit_idx
  && a.leadership_state == b.leadership_state
  && a.membership_state == b.membership_state
  && a.committable_indices == b.committable_indices
  && a.retirement_phase == b.retirement_phase
  && a.retirement_idx == b.retirement_idx
  && a.retirement_committable_idx == b.retirement_committable_idx
  && a.retired_committed_idx == b.retired_committed_idx

/-- Structural equality on `NativeSend`. -/
def sameNativeSend (a b : NativeSend) : Bool :=
  a.target == b.target && a.packet == b.packet && sameOrigin a.origin b.origin

/-- Structural equality on `Step`. -/
def sameStep : Step -> Step -> Bool
  | .local n1 i1, .local n2 i2 => n1 == n2 && i1 == i2
  | .receive s1 d1 p1, .receive s2 d2 p2 => s1 == s2 && d1 == d2 && p1 == p2
  | .initAsBackup n1 i1 v1, .initAsBackup n2 i2 v2 => n1 == n2 && i1 == i2 && v1 == v2
  | _, _ => false

/-- Structural equality on `Instruction`. -/
def sameInstruction : Instruction -> Instruction -> Bool
  | .action s1 o1, .action s2 o2 => sameStep s1 s2 && sameOrigin o1 o2
  | .observeNodeState n1 e1 o1, .observeNodeState n2 e2 o2 =>
      n1 == n2 && sameSnapshot e1 e2 && sameOrigin o1 o2
  | .observeSends s1 o1, .observeSends s2 o2 =>
      s1.length == s2.length
      && (s1.zip s2).all (fun (x, y) => sameNativeSend x y)
      && sameOrigin o1 o2
  | _, _ => false

/-- Structural equality on `Group`. -/
def sameGroup (a b : Group) : Bool :=
  a.node == b.node
  && a.start == b.start
  && a.m_ts == b.m_ts
  && a.ts == b.ts
  && a.instructions.size == b.instructions.size
  && (a.instructions.toList.zip b.instructions.toList).all
      fun (x, y) => sameInstruction x y

/-- Structural equality on arrays of groups. -/
def sameGroups (a b : Array Group) : Bool :=
  a.size == b.size && (a.toList.zip b.toList).all fun (x, y) => sameGroup x y

/--
Single trusted certification gate for compressed mid-trace witnesses.
Checks seam ordering, verifies that stretching `compressed` reproduces `original`,
checks `InitInvariant` when enabled, and replays `compressed` ensuring no append crosses
any seam.
-/
def certifyStretched (header : Header) (checkInvariant : Bool) (s0 : Model.State)
    (compressed : Array Group) (seams : List (Nat × Nat)) (original : Array Group)
    : Except String ReplayState := do
  unless seamsValid seams do
    throw "invalid stretch seams"
  unless sameGroups (stretchGroupsSeams seams compressed) original do
    throw "stretched groups do not match original trace"
  if checkInvariant then
    InitInvariant.check header.bootstrap s0
  replayFromChecked header seams { state := s0 } compressed

end Consensus.MidTrace.Properties
