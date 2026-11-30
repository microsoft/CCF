module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import Consensus.Replay.Groups
public import MidTrace.Encoder.OrderGroups

@[expose] public section

namespace Consensus.MidTrace

/-- The groups of a successful strict schedule, in the order it ran them. -/
def scheduleGroups (header : Replay.Header) (queues : Array (Array Replay.Group))
    : Except String (Array Replay.Group) := do
  let (result, groups) := ((Replay.schedule header queues false).run).run #[]
  discard result
  return groups

/-- Split the successful strict schedule, replaying exactly its removed prefix. -/
def cutGroups (header : Replay.Header) (queues : Array (Array Replay.Group)) (cut : Nat)
    : Except String (Model.State × Array Replay.Group × Array Replay.Group) := do
  let groups ← scheduleGroups header queues
  let before := groups.extract 0 cut
  let atCut ← Replay.replayFrom header { state := header.initial } before
  return (atCut.state, before, groups.extract cut groups.size)

end Consensus.MidTrace
