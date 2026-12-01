module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import Consensus.Replay.Interpreter
public import MidTrace.Model.Bounds
public import MidTrace.Model.InitInvariant

@[expose] public section

/-!
Log-gap stretching for compressed mid-trace certification (packets, instructions,
groups, and `certifyStretched`). State-level stretching lives in `MidTrace.Model.Bounds`.
-/

namespace Consensus.MidTrace.Properties

open Model.Node
open Replay
  (
  Envelope Group Header Instruction NativeSend Origin Packet ReplayState StateSnapshot
    Step
  )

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

/--
Single certification gate for compressed mid-trace witnesses.
Checks seam ordering, verifies that stretching `compressed` reproduces `original`,
checks `InitInvariant` when enabled, and replays `compressed` ensuring no append crosses
any seam.
-/
def certifyStretched (header : Header) (checkInvariant : Bool) (s0 : Model.State)
    (compressed : Array Group) (seams : List (Nat × Nat)) (original : Array Group)
    : Except String ReplayState := do
  unless seamsValid seams do
    throw "invalid stretch seams"
  unless stretchGroupsSeams seams compressed == original do
    throw "stretched groups do not match original trace"
  if checkInvariant then
    InitInvariant.check header.bootstrap s0
  replayFromChecked header seams { state := s0 } compressed

end Consensus.MidTrace.Properties
