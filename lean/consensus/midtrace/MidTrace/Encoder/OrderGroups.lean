module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import Consensus.Replay.Groups
public import Std.Data.HashMap

@[expose] public section

namespace Consensus.MidTrace

/-- A packet on a channel: source, destination and packet. -/
private abbrev Wire := String × String × Replay.Packet

/-- The receive a group starts with, which decides whether it waits. -/
private def firstReceive (g : Replay.Group) : Option Wire :=
  match g.instructions.find? (· matches .action ..) with
  | some (.action (.receive src dst pkt) _) => some (src, dst, pkt)
  | _ => none

/-- The packets a group natively sends. -/
private def sends (g : Replay.Group) : Array Wire :=
  g.instructions.flatMap
    fun
    | .observeSends sends _ => sends.toArray.map fun s => (g.node, s.target, s.packet)
    | _ => #[]

private def bump (counts : Std.HashMap Wire Nat) (w : Wire) (delta : Int)
    : Std.HashMap Wire Nat :=
  counts.insert w (counts.getD w 0 + delta).toNat

/-- Pick the next queue index to emit: earliest ready head, falling back to earliest head. -/
private def pickQueueStep (queues : Array (Array Replay.Group)) (next : Array Nat)
    (sent pending : Std.HashMap Wire Nat)
    (st : Option (Nat × Nat) × Option (Nat × Nat)) (i : Nat)
    : Option (Nat × Nat) × Option (Nat × Nat) :=
  let (ready, any) := st
  if h : i < queues.size then
    match queues[i][next[i]!]? with
    | some g =>
        let time := g.ts.getD g.m_ts
        let any := if any.all (time < ·.1) then some (time, i) else any
        let waits :=
          match firstReceive g with
          | some w => sent.getD w 0 == 0 && pending.getD w 0 > 0
          | none => false
        let ready := if !waits && ready.all (time < ·.1) then some (time, i) else ready
        (ready, any)
    | none => (ready, any)
  else
    (ready, any)

private def pickQueue (queues : Array (Array Replay.Group)) (next : Array Nat)
    (sent pending : Std.HashMap Wire Nat)
    : Option Nat :=
  let (ready, any) :=
    (List.range queues.size).foldl (pickQueueStep queues next sent pending) (none, none)
  (ready.orElse fun _ => any).map Prod.snd

/--
Merge queue heads without replay or bootstrap. A backwards clock cannot reorder a queue.
Clocks of different processes may disagree, so a receive waits while no scheduled group
has sent its packet and its sender still sends it later; the packet may otherwise come
from the network at the cut. The earliest ready head runs, then by queue; if every head
waits, as in a cycle, the earliest head runs anyway.
-/
@[no_expose]
def orderGroups (queues : Array (Array Replay.Group)) : Array Replay.Group :=
  let total := queues.foldl (· + ·.size) 0
  let initPending : Std.HashMap Wire Nat :=
    queues.foldl
      (fun acc q =>
        q.foldl (fun acc g => (sends g).foldl (fun acc w => bump acc w 1) acc) acc)
      {}
  let rec loop (steps : Nat) (next : Array Nat) (sent pending : Std.HashMap Wire Nat)
      (ordered : Array Replay.Group)
      : Array Replay.Group :=
    match steps with
    | 0 => ordered
    | steps + 1 =>
        match pickQueue queues next sent pending with
        | none => ordered
        | some i =>
            match queues[i]? >>= fun q => q[next[i]!]? with
            | none => ordered
            | some g =>
                let sent :=
                  match firstReceive g with
                  | some w => if sent.getD w 0 > 0 then bump sent w (-1) else sent
                  | none => sent
                let (sent, pending) :=
                  (sends g).foldl
                    (fun (s, p) w => (bump s w 1, bump p w (-1)))
                    (sent, pending)
                loop steps (next.modify i (· + 1)) sent pending (ordered.push g)
  loop total (Array.replicate queues.size 0) {} initPending #[]

end Consensus.MidTrace
