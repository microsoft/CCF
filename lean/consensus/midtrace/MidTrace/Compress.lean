module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Properties.Stretch

@[expose] public section

/-!
Untrusted R5 log-gap compressor.

Collects every log index mentioned in a trace suffix, collapses untouched gaps wider than
`2 * margin + 1` into `(p, D)` stretch seams (stored in strictly descending order of `p`),
and rewrites the suffix into compressed coordinates. Soundness never trusts this module:
`Properties.certifyStretched` independently verifies that stretching the compressed groups
by `seams` reproduces the original suffix and that no append crosses a seam.
-/

namespace Consensus.MidTrace

open Model.Node
open Replay (Group Instruction Packet StateSnapshot Step)
open Consensus.MidTrace.Properties (stretchGroupsSeams sameGroups seamsValid)

/-- Collect every log index mentioned in `groups`. -/
private def mentionedIndices (groups : Array Group) : Array Nat :=
  Id.run do
    let mut out : Array Nat := #[0, 1]
    let pushOpt (xs : Array Nat) (v : Option Nat) : Array Nat :=
      match v with
      | some n => xs.push n
      | none => xs
    let pushPkt (xs : Array Nat) : Packet → Array Nat
      | .appendEntries p => xs.push p.prev_idx |>.push p.idx |>.push p.leader_commit_idx
      | .appendEntriesResponse p => xs.push p.last_log_idx
      | .requestVote p | .requestPreVote p => xs.push p.last_committable_idx
      | _ => xs
    for g in groups do
      for inst in g.instructions do
        match inst with
        | .observeNodeState _ s _ =>
            out := pushOpt out s.last_idx
            out := pushOpt out s.commit_idx
            if let some cis := s.committable_indices then
              for i in cis do
                out := out.push i
            out := pushOpt out s.retirement_idx
            out := pushOpt out s.retirement_committable_idx
            out := pushOpt out s.retired_committed_idx
        | .observeSends sends _ =>
            for s in sends do
              out := pushPkt out s.packet
        | .action step _ =>
            match step with
            | .local _ (.sendEntries _ endIdx) => out := out.push endIdx
            | .local _ (.append entries) =>
                for e in entries do
                  for (_, idx) in e.flushes do
                    out := out.push idx
            | .receive _ _ pkt => out := pushPkt out pkt
            | .initAsBackup _ idx _ => out := out.push idx
            | _ => pure ()
    return out

/-- Map an original index down to compressed coordinates given ascending original cuts `(origLo, shift)`. -/
private def compressIdx (cuts : Array (Nat × Nat)) (i : Nat) : Nat :=
  Id.run do
    let mut totalShift := 0
    for (origThreshold, d) in cuts do
      if origThreshold < i then
        totalShift := totalShift + d
      else
        break
    return i - totalShift

private def compressPacket (f : Nat → Nat) : Packet → Packet
  | .appendEntries ae =>
      .appendEntries
        {
          ae with
            prev_idx := f ae.prev_idx
            idx := f ae.idx
            leader_commit_idx := f ae.leader_commit_idx
        }
  | .appendEntriesResponse aer =>
      .appendEntriesResponse { aer with last_log_idx := f aer.last_log_idx }
  | .requestVote rv =>
      .requestVote { rv with last_committable_idx := f rv.last_committable_idx }
  | .requestPreVote rv =>
      .requestPreVote { rv with last_committable_idx := f rv.last_committable_idx }
  | p => p

private def compressSnapshot (f : Nat → Nat) (s : StateSnapshot) : StateSnapshot :=
  {
    s with
      last_idx := s.last_idx.map f
      commit_idx := s.commit_idx.map f
      committable_indices := s.committable_indices.map (·.map f)
      retirement_idx := s.retirement_idx.map f
      retirement_committable_idx := s.retirement_committable_idx.map f
      retired_committed_idx := s.retired_committed_idx.map f
  }

private def compressStep (f : Nat → Nat) : Step → Step
  | .local node (.append entries) =>
      .local node
        (.append
          (entries.map
            fun e => { e with flushes := e.flushes.map fun (d, idx) => (d, f idx) }))
  | .local node (.sendEntries dest endIdx) => .local node (.sendEntries dest (f endIdx))
  | .receive src dst pkt => .receive src dst (compressPacket f pkt)
  | .initAsBackup node idx view => .initAsBackup node (f idx) view
  | s => s

private def compressInstruction (f : Nat → Nat) : Instruction → Instruction
  | .action step origin => .action (compressStep f step) origin
  | .observeNodeState node snap origin =>
      .observeNodeState node (compressSnapshot f snap) origin
  | .observeSends sends origin =>
      .observeSends (sends.map fun s => { s with packet := compressPacket f s.packet })
        origin

private def compressGroup (f : Nat → Nat) (g : Group) : Group :=
  { g with instructions := g.instructions.map (compressInstruction f) }

/--
Compress untouched log gaps wider than `2 * margin + 1` between mentioned indices, keeping
`margin` (at least 3) entries on each side of every gap. Returns `(compressedGroups, seams)`
where `seams` is in strictly descending order of compressed seam index `p >= 1`.
If compression cannot safely round-trip (for example due to a literal `Input.initAsBackup`),
falls back to returning `(groups, [])`.
-/
@[no_expose]
def compressGroups (groups : Array Group) (margin : Nat := 4)
    : Array Group × List (Nat × Nat) :=
  Id.run do
    let hasLiteralInit :=
      groups.any
        fun g =>
          g.instructions.any
            fun
            | .action (.local _ (.initAsBackup _)) _ => true
            | _ => false
    if hasLiteralInit then return (groups, [])
    let mut appendsByNode : Std.HashMap String Nat := {}
    for g in groups do
      let mut added := 0
      for inst in g.instructions do
        if let .action (.local _ (.append entries)) _ := inst then
          added := added + entries.length
      if added > 0 then
        appendsByNode := appendsByNode.insert g.node (appendsByNode.getD g.node 0 + added)
    let maxNodeAppends := appendsByNode.fold (fun m _ v => max m v) 0
    let k := max margin 3 + maxNodeAppends
    let raw := (mentionedIndices groups).qsort (· < ·)
    let mut pts : Array Nat := #[]
    for x in raw do
      if pts.back? != some x then
        pts := pts.push x
    -- Build ascending `(origThreshold, D)` cuts and ascending `(compressedP, D)` seams.
    let mut cuts : Array (Nat × Nat) := #[]
    let mut ascSeams : Array (Nat × Nat) := #[]
    let mut totalShift : Nat := 0
    for i in [0:pts.size - 1] do
      let a := pts[i]!
      let b := pts[i + 1]!
      if b - a > 2 * k + 1 then
        let origP := a + k
        let d := (b - a) - (2 * k + 1)
        let compP := origP - totalShift
        if compP >= 1 && d > 0 then
          cuts := cuts.push (origP, d)
          ascSeams := ascSeams.push (compP, d)
          totalShift := totalShift + d
    if ascSeams.isEmpty then return (groups, [])
    let seams := ascSeams.toList.reverse
    let f := compressIdx cuts
    let compressed := groups.map (compressGroup f)
    if seamsValid seams && sameGroups (stretchGroupsSeams seams compressed) groups then
      return (compressed, seams)
    else
      return (groups, [])

end Consensus.MidTrace
