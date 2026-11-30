module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Encoder.Stretch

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
open Consensus.MidTrace.Properties (stretchGroupsSeams seamsValid)

/-- Collect every log index mentioned in `groups`, including post-append endpoints `last_idx + es.length`. -/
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
      let mut prevObs : Option (String × Nat) := none
      for inst in g.instructions do
        match inst with
        | .observeNodeState node s _ =>
            prevObs := s.last_idx.map (node, ·)
            out := pushOpt out s.last_idx
            out := pushOpt out s.commit_idx
            if let some cis := s.committable_indices then
              for i in cis do
                out := out.push i
            out := pushOpt out s.retirement_idx
            out := pushOpt out s.retirement_committable_idx
            out := pushOpt out s.retired_committed_idx
        | .observeSends sends _ =>
            prevObs := none
            for s in sends do
              out := pushPkt out s.packet
        | .action step _ =>
            match step with
            | .local _ (.sendEntries _ endIdx) => out := out.push endIdx
            | .local node (.append entries) =>
                if let some (obsNode, len) := prevObs then
                  if obsNode == node then
                    out := out.push (len + entries.length)
                for e in entries do
                  for (_, idx) in e.flushes do
                    out := out.push idx
            | .receive _ _ pkt => out := pushPkt out pkt
            | .initAsBackup _ idx _ => out := out.push idx
            | _ => pure ()
            prevObs := none
    return out

/-- Check that every local `.append` immediately follows an `observeNodeState` on the same
node with `last_idx = some len` outside every original gap `(lo, hi]`, and no `sendEntries`
or flush end index lands on `hi + 1`. -/
private def gapsAdmissible (groups : Array Group) (origGaps : Array (Nat × Nat)) : Bool :=
  groups.all
    fun g =>
      Id.run do
        let mut prevObs : Option (String × Nat) := none
        for inst in g.instructions do
          match inst with
          | .observeNodeState node s _ =>
              prevObs := s.last_idx.map (node, ·)
          | .observeSends .. =>
              prevObs := none
          | .action step _ =>
              match step with
              | .local node (.append entries) =>
                  match prevObs with
                  | some (obsNode, len) =>
                      if obsNode != node then return false
                      for (lo, hi) in origGaps do
                        unless len + entries.length <= lo || hi < len do
                          return false
                  | none => return false
                  for e in entries do
                    for (_, idx) in e.flushes do
                      for (_, hi) in origGaps do
                        if idx == hi + 1 then return false
              | .local _ (.sendEntries _ endIdx) =>
                  for (_, hi) in origGaps do
                    if endIdx == hi + 1 then return false
              | .local _ (.initAsBackup _) => return false
              | _ => pure ()
              prevObs := none
        return true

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
    let k := max margin 3
    let raw := (mentionedIndices groups).qsort (· < ·)
    let mut pts : Array Nat := #[]
    for x in raw do
      if pts.back? != some x then
        pts := pts.push x
    -- Build ascending `(origThreshold, D)` cuts, original gaps `(lo, hi]`, and `(compressedP, D)` seams.
    let mut cuts : Array (Nat × Nat) := #[]
    let mut origGaps : Array (Nat × Nat) := #[]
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
          origGaps := origGaps.push (origP, origP + d)
          ascSeams := ascSeams.push (compP, d)
          totalShift := totalShift + d
    if ascSeams.isEmpty then return (groups, [])
    unless gapsAdmissible groups origGaps do
      return (groups, [])
    let seams := ascSeams.toList.reverse
    let f := compressIdx cuts
    let compressed := groups.map (compressGroup f)
    if seamsValid seams && stretchGroupsSeams seams compressed == groups then
      return (compressed, seams)
    else
      return (groups, [])

end Consensus.MidTrace
