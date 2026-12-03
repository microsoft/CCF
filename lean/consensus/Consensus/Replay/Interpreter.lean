module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import Consensus.Model
public import Consensus.Replay.Trace

import Std.Data.HashMap.Basic

public section

namespace Consensus.Replay

open Model.Node
open CCF (Finset)
open CCF.MultiNodeTransitionSystem (removeOne)

abbrev Envelope := Model.Envelope

/-- Source evidence and the named rule which uses it. -/
structure Origin where
  file : String
  line : Nat
  rule : String
deriving Inhabited

def Origin.label (origin : Origin) : String :=
  s!"{origin.file}:{origin.line} [{origin.rule}]"

/-- Bootstrap and nodes identified by native events or configurations. -/
structure Header where
  bootstrap : Finset NodeID
  declared : List String

def Header.nodeId (header : Header) (node : String) : Except String NodeID := do
  let some index := header.declared.findIdx? (· == node)
  | throw s!"undeclared node '{node}'"
  return index

inductive Step where
  | local (node : String) (input : Input)
  /-- `applied` holds the entries, by index, which the node traced applying from the packet. -/
  | receive (source destination : String) (packet : Packet)
    (applied : List (Nat × Entry) := [])

def Step.name : Step → String
  | .local _ (.append _) => "append"
  | .local _ (.sendEntries ..) => "sendEntries"
  | .local _ (.timeout _) => "timeout"
  | .local _ .nominateSuccessor => "nominateSuccessor"
  | .local _ (.initAsBackup _) => "initAsBackup"
  | .receive .. => "receive"

/-- One node, replayed alone. -/
structure ReplayState where
  state : NodeState
  /-- Envelopes queued by the group's actions which no send observation has matched. -/
  queued : List Envelope := []
  /-- The model applied an entry which the node did not trace applying. -/
  untraced : Bool := false

/-- A traced native send, or the proposal a nomination implies. -/
structure NativeSend where
  target : String
  packet : Packet
  origin : Origin

/-- Direct model actions and boundary snapshots; there is no replay wire schema. -/
inductive Instruction where
  | action (step : Step) (origin : Origin)
  | observeNodeState (node : String) (expected : StateSnapshot) (origin : Origin)
  /-- The envelopes queued since the last send observation must equal `sends`, as a multiset. -/
  | observeSends (sends : List NativeSend) (origin : Origin)

def Instruction.origin : Instruction → Origin
  | .action _ origin
  | .observeNodeState _ _ origin
  | .observeSends _ origin => origin

/--
A head event and its follow-on events on the same node: one hold of the node's consensus
lock.
-/
structure Group where
  /-- The node whose lock hold this is. -/
  node : String
  /-- Index of the head event among its node's events. -/
  start : Nat
  /-- `m_ts` of the head event: where the group starts in its process's order. -/
  m_ts : Nat
  /-- `ts` of the head event, when the trace records it. -/
  ts : Option Nat
  /-- What the group's rule emitted, run with no other group's actions in between. -/
  instructions : Array Instruction
  /-- No event of the node follows the group, so a capture cut short may have cut it. -/
  final : Bool := false

/-- Where the group starts, with its rule. -/
def Group.label (group : Group) : String :=
  (group.instructions[0]?.map (·.origin.label)).getD ""

/-- Compare a field of a snapshot, if it has it, with the model's. -/
private def check {α : Type} [BEq α] [Repr α] (field : String) (observed : Option α)
    (model : Unit → α)
    : Except String Unit := do
  let some observed := observed | return
  unless observed == model () do
    throw s!"{field}: observed {repr observed}, model {repr (model ())}"

/-- Compare an action-boundary snapshot with the current model node. -/
def observeState (header : Header) (node : String) (expected : StateSnapshot)
    (replay : ReplayState)
    : Except String Unit := do
  let state := replay.state
  let self ← header.nodeId node
  check "node_id" (some expected.node_id) fun _ => node
  check "leadership_state" expected.leadership_state
    fun _ =>
      match state.role with
      | .none => "None"
      | .follower => "Follower"
      | .preVoteCandidate => "PreVoteCandidate"
      | .candidate => "Candidate"
      | .primary => "Leader"
  check "current_view" expected.current_view fun _ => state.currentTerm
  check "last_idx" expected.last_idx fun _ => state.log.length
  check "commit_idx" expected.commit_idx fun _ => state.commitIndex
  check "committable_indices" expected.committable_indices
    fun _ =>
      let indices :=
        (state.log.zipIdx 1).filterMap
          fun (entry, index) =>
            if index > state.commitIndex && entry.content.isSignature then
              some index
            else
              none
      -- Native telemetry records only the first and last cache entries.
      match indices with
      | [] => []
      | first :: rest => first :: rest.getLast?.toList
  check "membership_state" expected.membership_state
    fun _ =>
      if (state.retirement self).phase == .noRetirementObserved then
        "Active"
      else
        "Retired"
  -- The trace has a retirement field only once the node retires.
  check "retirement_phase" (expected.retirement_phase.map some)
    fun _ =>
      match (state.retirement self).phase with
      | .noRetirementObserved => none
      | .retirementOrdered => some "Ordered"
      | .retirementSigned => some "Signed"
      | .retirementCompleted => some "Completed"
      | .retiredCommitted => some "RetiredCommitted"
  check "retirement_idx" (expected.retirement_idx.map some)
    fun _ => (state.retirement self).index
  check "retirement_committable_idx" (expected.retirement_committable_idx.map some)
    fun _ => (state.retirement self).committableIndex
  check "retired_committed_idx" (expected.retired_committed_idx.map some)
    fun _ => state.retiredCommittedIndex

/-- Physical packet coordinates; lower-term NACK hints are not election terms. -/
def Packet.ofMessage : Model.Node.Message → Packet
  | .appendEntriesRequest request =>
      .appendEntries
        {
          term := request.term
          prev_idx := request.prevLogIndex
          prev_term := request.prevLogTerm
          idx := request.prevLogIndex + request.entries.length
          leader_commit_idx := request.primaryCommit
          term_of_idx :=
            request.entries.getLast?.map Entry.term |>.getD request.prevLogTerm
          contains_new_view := false
        }
  | .appendEntriesResponse response =>
      .appendEntriesResponse
        {
          term := response.term
          last_log_idx := response.lastLogIndex
          success := if response.success then "OK" else "FAIL"
        }
  | .requestVoteRequest request => .requestVote (vote request)
  | .requestPreVoteRequest request => .requestPreVote (vote request)
  | .requestVoteResponse response =>
      .requestVoteResponse { term := response.term, vote_granted := response.voteGranted }
  | .requestPreVoteResponse response =>
      .requestPreVoteResponse
        { term := response.term, vote_granted := response.voteGranted }
  | .proposeRequestVoteRequest term => .proposeRequestVote { term }
where
  vote (request : RequestVoteRequest) : Packet.RequestVote :=
    {
      term := request.term
      last_committable_idx := request.lastCommittableIndex
      term_of_last_committable_idx := request.lastCommittableTerm
    }

/-- A packet, as diagnostics show it. -/
private def render (packet : Packet) : String := (repr packet).pretty (width := 1000)

/-- A native packet matches when it has exactly the fields the model renders, with equal values. -/
private def checkPacket (packet : Packet) (message : Model.Node.Message)
    : Except String Unit := do
  let actual := Packet.ofMessage message
  unless packet == actual do
    throw s!"observed {render packet}, model {render actual}"

/-- The first matching envelope, else the first with the same `msg`, to diagnose a mismatch. -/
private def closest (packet : Packet) (envelopes : List Envelope) : Option Envelope :=
  envelopes.find? (fun envelope => (checkPacket packet envelope.payload).isOk)
  <|> envelopes.find?
        fun envelope => (Packet.ofMessage envelope.payload).msg == packet.msg

/-- Why a group does not validate. -/
private inductive Failure where
  /-- The trace contradicts the model. -/
  | mismatch (reason : String)
  /-- The model did more than the trace shows, as when the capture ends inside the group. -/
  | incomplete (reason : String)

/--
The message of a received packet, the reverse of `Packet.ofMessage`.
A packet omits the entries of an AppendEntries, so they are those the node holds, up to its first of another term, then those it traced applying,
all in the packet's term. An entry which the node did not read is unknown, so a placeholder
stands for it: the second result is the first, by index, which the model must not apply.
-/
private def Packet.toMessage (packet : Packet) (log : List Entry)
    (applied : List (Nat × Entry))
    : Except String (Message × Option (Nat × Entry)) := do
  let vote (p : Packet.RequestVote) : RequestVoteRequest :=
    ⟨p.term, p.term_of_last_committable_idx, p.last_committable_idx⟩
  let (message, firstUntraced) ←
    match packet with
    | .appendEntries p => do
        unless p.prev_idx ≤ p.idx && !p.contains_new_view do
          throw "impossible AppendEntries header"
        let heldThrough :=
          p.prev_idx
          + ((List.range (p.idx - p.prev_idx)).takeWhile
              fun k =>
                (entryAt? log (p.prev_idx + k + 1)).any (·.term == p.term_of_idx)).length
        unless applied.all
                  (fun (i, entry) =>
                    heldThrough < i && i ≤ p.idx && entry.term == p.term_of_idx)
                && (applied.zip applied.tail).all (fun (a, b) => a.1 + 1 == b.1)
                && applied.head?.all (·.1 == heldThrough + 1) do
          throw "applied entries do not follow those the node holds, in the packet's term"
        let entries :=
          (List.range (p.idx - p.prev_idx)).map
            fun k =>
              let i := p.prev_idx + k + 1
              match if i ≤ heldThrough then entryAt? log i else applied.lookup i with
              | some entry => (i, entry, true)
              | none => (i, ⟨p.term_of_idx, .transaction (i - 1) {}⟩, false)
        pure
          (
            Message.appendEntriesRequest
              ⟨p.term, p.prev_idx, p.prev_term, entries.map (·.2.1), p.leader_commit_idx⟩,
            (entries.find? (!·.2.2)).map fun (i, entry, _) => (i, entry)
          )
    | .appendEntriesResponse p =>
        pure (.appendEntriesResponse ⟨p.term, p.success == "OK", p.last_log_idx⟩, none)
    | .requestVote p => pure (.requestVoteRequest (vote p), none)
    | .requestPreVote p => pure (.requestPreVoteRequest (vote p), none)
    | .requestVoteResponse p =>
        pure (.requestVoteResponse ⟨p.term, p.vote_granted⟩, none)
    | .requestPreVoteResponse p =>
        pure (.requestPreVoteResponse ⟨p.term, p.vote_granted⟩, none)
    | .proposeRequestVote p => pure (.proposeRequestVoteRequest p.term, none)
  checkPacket packet message
  return (message, firstUntraced)

/-- Run one action on the model of the node, recording the envelopes it queues. -/
private def ReplayState.run (replay : ReplayState) (self : NodeID)
    (event : Model.Node.Event) (name : String)
    : Except String ReplayState := do
  let some (state, outputs) :=
    (Model.Node.step (CCF.Capabilities.record self) self replay.state event).run {}
  | throw s!"disabled model action '{name}'"
  return { replay with state, queued := replay.queued ++ outputs.outgoing }

/-- Observations never change model state or repair a disabled action. -/
def runInstruction (header : Header) (replay : ReplayState) (instruction : Instruction)
    : Except String ReplayState := do
  match instruction with
  | .observeNodeState node expected _ =>
      observeState header node expected replay
      return replay
  | .observeSends sends _ =>
      let mut queued := replay.queued
      for send in sends do
        let context := s!"{send.origin.label}: send to '{send.target}'"
        let target ← (header.nodeId send.target).mapError (s!"{context}: " ++ ·)
        let some envelope := closest send.packet (queued.filter (·.target == target))
        | throw s!"{context}: not queued by the model: {render send.packet}"
        (checkPacket send.packet envelope.payload).mapError (s!"{context}: " ++ ·)
        queued := removeOne envelope queued
      return { replay with queued }
  | .action (step@(.local node input)) _ =>
      let node ← header.nodeId node
      match input with
      | .sendEntries destination _ =>
          unless destination < header.declared.length do
            throw s!"undeclared model node {destination}"
      | .append entries =>
          for entry in entries do
            let metadata := entry.content.metadata
            for member
                in metadata.configuration.getD ∅ ∪ metadata.retirementConfirmations
                    |>.sort do
              unless member < header.declared.length do
                throw s!"undeclared model node {member}"
            for (destination, _) in entry.flushes do
              unless destination < header.declared.length do
                throw s!"undeclared model node {destination}"
      | _ => pure ()
      replay.run node (.internal input) step.name
  | .action (.receive source destination packet applied) _ =>
      let source ← header.nodeId source
      let (message, firstUntraced) ← packet.toMessage replay.state.log applied
      let next ←
        replay.run (← header.nodeId destination) (.receive source message) "receive"
      unless applied.all fun (i, entry) => entryAt? next.state.log i == some entry do
        throw "the node traced applying an entry which the model did not"
      let untraced :=
        next.state.log != replay.state.log
        && firstUntraced.any fun (i, entry) => entryAt? next.state.log i == some entry
      return { next with untraced := next.untraced || untraced }

/--
Run a group's instructions with no other group's actions between them.
What the model did and the group does not show makes it incomplete, unless its sends show
that the node was past an entry it did not trace applying.
-/
private def runGroup (header : Header) (replay : ReplayState) (group : Group)
    : Except Failure ReplayState := do
  let replay ←
    (group.instructions.foldlM
      (fun replay instruction =>
        (runInstruction header replay instruction).mapError
          (s!"{instruction.origin.label}: " ++ ·))
      replay).mapError
      .mismatch
  if let some envelope := replay.queued.head? then
    let target := header.declared[envelope.target]?.getD (toString envelope.target)
    throw
      (.incomplete
        s!"{group.label}: model queued {render (Packet.ofMessage envelope.payload)} to '{target}' with no native send")
  if replay.untraced then
    throw
      (.mismatch
        s!"{group.label}: the model applied an entry which the node did not trace")
  return replay

structure Result where
  /-- Groups run of each node, fewer than it has only if replay is lenient. -/
  ran : Array Nat
  actions : Nat
  observations : Nat
  /-- Receives with no traced send, none unless replay is lenient. -/
  unsent : Nat
deriving Repr, BEq

/--
The signatures which `log` holds after the entries it shares with `before`, each by index and
term, with the entries behind it, from the signature before. Every node which holds the
signature must hold these, and so, signature by signature, the same log up to it.
-/
private def signatures (before log : List Entry) : List ((Nat × Nat) × List Entry) :=
  if before == log then
    []
  else
    let shared := ((before.zip log).takeWhile fun (a, b) => a == b).length
    let indexed := log.zipIdx 1
    (indexed.filter fun (entry, index) => shared < index && entry.content.isSignature).map
      fun (entry, index) =>
        let previous :=
          (indexed.filter
            fun (entry, i) => i < index && entry.content.isSignature).getLast?
        (
          (index, entry.term),
          (log.take (index - 1)).drop ((previous.map (·.2)).getD 1 - 1)
        )

/--
Validate each node alone: run its groups, in order, on the model of that node from its
initial state. If `lenient`, a node stops before a final group which is incomplete.
Then check the nodes against each other. Nodes which hold the same signature, by index and
term, must hold the same entries behind it; a snapshot's entries are inferred, so they are
not compared. Each receive must have a send of its packet, traced by its source, as a
multiset; if `lenient`, the source's trace may have ended before the send, so a receive
without one is counted instead.
-/
def validate (header : Header) (queues : Array (Array Group)) (lenient := false)
    : Except String Result := do
  unless !header.declared.isEmpty
          && header.declared.all (!·.isEmpty)
          && header.declared.eraseDups == header.declared do
    throw "declared nodes must be nonempty and distinct"
  unless header.declared == header.declared.mergeSort do
    throw "declared nodes must be sorted lexically"
  unless header.bootstrap.Nonempty do
    throw "initial membership must be nonempty"
  for node in header.bootstrap.sort do
    unless node < header.declared.length do
      throw s!"undeclared model node {node}"
  let mut next := #[]
  let mut signed : Std.HashMap (Nat × Nat) (String × List Entry) := {}
  for groups in queues do
    let mut ran := 0
    if let some first := groups[0]? then
      let self ← header.nodeId first.node
      let mut replay : ReplayState :=
        { state := Model.initialNodeState header.bootstrap self }
      for group in groups do
        match runGroup header replay group with
        | .ok after =>
            unless group.instructions.any
                    (· matches .action (.local _ (.initAsBackup _)) _) do
              for (signature, behind) in signatures replay.state.log after.state.log do
                match signed[signature]? with
                | none => signed := signed.insert signature (group.node, behind)
                | some (other, entries) =>
                    unless entries == behind do
                      throw
                        s!"{group.label}: nodes '{other}' and '{group.node}' hold different entries behind the signature at index {signature.1} of term {signature.2}"
            replay := after
            ran := ran + 1
        | .error (.incomplete reason) =>
            unless lenient && group.final do
              throw reason
            break
        | .error (.mismatch reason) => throw reason
    next := next.push ran
  let instructions :=
    queues.zipIdx.flatMap
      fun (groups, queue) => (groups.extract 0 next[queue]!).flatMap (·.instructions)
  let mut sent : Std.HashMap (String × String × Packet) Nat := {}
  for group in queues.flatten do
    for instruction in group.instructions do
      if let .observeSends sends _ := instruction then
        for send in sends do
          sent :=
            sent.alter (group.node, send.target, send.packet) fun n => some (n.getD 0 + 1)
  let mut unsent := 0
  for instruction in instructions do
    if let .action (.receive source destination packet _) origin := instruction then
      let key := (source, destination, packet)
      if sent.getD key 0 > 0 then
        sent := sent.modify key (· - 1)
      else if lenient then
        unsent := unsent + 1
      else
        throw s!"{origin.label}: no node traced sending {render packet} from '{source}'"
  let actions := (instructions.filter (· matches .action ..)).size
  return { ran := next, actions, observations := instructions.size - actions, unsent }

end Consensus.Replay
