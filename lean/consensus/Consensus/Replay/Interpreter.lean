module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import Consensus.Model
public import Consensus.Replay.Trace

public section

namespace Consensus.Replay

open Model.Node
open CCF (Finset)
open CCF.MultiNodeTransitionSystem (nodeState removeOne)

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

def Header.initial (header : Header) : Model.State :=
  {
    nodes :=
      header.declared.mapIdx
        fun node _ =>
          (node, Model.initialNodeState header.bootstrap node)
  }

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

structure ReplayState where
  state : Model.State
  /-- Envelopes queued by actions since the last send observation. -/
  queued : List Envelope := []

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

private def lookup (header : Header) (replay : ReplayState) (node : String)
    : Except String NodeState := do
  let nodeId ← header.nodeId node
  let some state := nodeState replay.state nodeId
  | throw s!"node '{node}' is not in the network"
  return state

private def observeNodeState (node : String) (self : NodeID) (expected : StateSnapshot)
    (state : NodeState)
    : Except String Unit := do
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

/-- Compare an action-boundary snapshot with the current model node. -/
def observeState (header : Header) (node : String) (expected : StateSnapshot)
    (replay : ReplayState)
    : Except String Unit := do
  observeNodeState node (← header.nodeId node) expected (← lookup header replay node)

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

private def pendingBetween (replay : ReplayState) (source destination : NodeID)
    : List Envelope :=
  replay.state.network.filter
    fun envelope => envelope.source == source && envelope.target == destination

/-- Why no queued envelope renders `packet`, diffing the closest in rendered order. -/
private def missing (header : Header) (pending : List Envelope)
    (source destination : NodeID) (packet : Packet)
    : String :=
  let name (node : NodeID) := header.declared[node]?.getD (toString node)
  let sorted :=
    (pending.map fun envelope => (render (Packet.ofMessage envelope.payload), envelope))
    |>.mergeSort fun a b => a.1 ≤ b.1
  let pending := sorted.map Prod.snd
  match closest packet pending <|> pending.head? with
  | none => s!"no pending packet from '{name source}' to '{name destination}'"
  | some envelope =>
      let queued := s!"queued from '{name source}': {sorted.map Prod.fst}"
      match checkPacket packet envelope.payload with
      | .error error => s!"{error}; {queued}"
      | .ok _ => queued

/-- Whether a message has each of the `applied` entries at its index. -/
private def carries (applied : List (Nat × Entry)) : Model.Node.Message → Bool
  | .appendEntriesRequest request =>
      applied.all
        fun (index, entry) =>
          request.prevLogIndex < index
          && request.entries[index - request.prevLogIndex - 1]? == some entry
  | _ => applied.isEmpty

/--
Deliver any matching queued envelope which carries the `applied` entries; loss is
non-delivery.
-/
private def selectPacket (replay : ReplayState) (source destination : NodeID)
    (packet : Packet) (applied : List (Nat × Entry))
    : Except String Envelope := do
  let pending := pendingBetween replay source destination
  let some envelope := closest packet pending <|> pending.head?
  | throw s!"no pending packet from '{source}' to '{destination}'"
  checkPacket packet envelope.payload
  let matching :=
    pending.filter
      fun other =>
        (checkPacket packet other.payload).isOk && carries applied other.payload
  let some envelope := matching.head?
  | throw
      s!"no matching packet from '{source}' to '{destination}' carries the entries applied at {applied.map (·.1)}"
  unless matching.all (·.payload == envelope.payload) do
    throw
      s!"ambiguous delivery from '{source}' to '{destination}': matching packets differ in model payload"
  return envelope

/--
A node whose committed prefix has the length of `entries`, the log of a snapshot as its node
traced it, and ends as it does: at a signature, in the same term.
-/
private def initSource (replay : ReplayState) (entries : List Entry)
    : Except String NodeState := do
  let index := entries.length
  let view := termAt entries index
  -- Committed prefixes in a reachable state are comparable, so any such node will do.
  let some (_, source) :=
    replay.state.nodes.find?
      fun (_, state) =>
        index <= state.commitIndex
        && (index == 0 || isSignatureAt state.log index)
        && termAt state.log index == view
  | throw s!"no node has a committed signature at {index} in term {view}"
  return source

/--
Check a committed prefix against `entries`, the log of a snapshot as its node traced it:
the term of each entry, the configuration in force and the retirements. A snapshot traces
neither a configuration which a later one replaced, nor a retirement since removed, nor
which entries before its last are signatures.
-/
private def checkSnapshot (committed entries : List Entry) : Except String Unit := do
  let configuration (log : List Entry) :=
    (log.filterMap (·.content.metadata.configuration)).getLast?
  let retired (log : List Entry) :=
    log.foldl (· ∪ ·.content.metadata.retirementConfirmations) (∅ : Finset NodeID)
  unless committed.map Entry.term == entries.map Entry.term do
    throw
      s!"term history: observed terms {entries.map Entry.term}, model {committed.map Entry.term}"
  unless configuration committed == configuration entries do
    throw "snapshot configuration differs from the model's"
  unless (retired entries).sort.all (· ∈ retired committed) do
    throw "snapshot retirement which the model has not confirmed"

/-- Run one model action, recording the envelopes it queues. -/
private def ReplayState.run (replay : ReplayState) (header : Header)
    (action : Model.Action) (name : String)
    : Except String ReplayState := do
  let some state := Model.networkStep header.bootstrap replay.state action
  | throw s!"disabled model action '{name}'"
  -- A step appends the acting node's sends to the network left after any delivery.
  let pending := replay.state.network.length - if action matches .deliver _ then 1 else 0
  return { state, queued := replay.queued ++ state.network.drop pending }

private def matchSends (header : Header) (queued : List Envelope)
    (sends : List NativeSend)
    : Except String (List Envelope) := do
  let mut queued := queued
  for send in sends do
    let context := s!"{send.origin.label}: send to '{send.target}'"
    let target ← (header.nodeId send.target).mapError (s!"{context}: " ++ ·)
    let some envelope := closest send.packet (queued.filter (·.target == target))
    | throw s!"{context}: not queued by the model: {render send.packet}"
    (checkPacket send.packet envelope.payload).mapError (s!"{context}: " ++ ·)
    queued := removeOne envelope queued
  return queued

private def checkLocalInput (header : Header) (input : Input) : Except String Unit := do
  match input with
  | .sendEntries destination _ =>
      unless destination < header.declared.length do
        throw s!"undeclared model node {destination}"
  | .append entries =>
      for entry in entries do
        let metadata := entry.content.metadata
        for member
            in metadata.configuration.getD ∅ ∪ metadata.retirementConfirmations |>.sort do
          unless member < header.declared.length do
            throw s!"undeclared model node {member}"
        for (destination, _) in entry.flushes do
          unless destination < header.declared.length do
            throw s!"undeclared model node {destination}"
  | _ => pure ()

/-- Observations never change model state or repair a disabled action. -/
def runInstruction (header : Header) (replay : ReplayState) (instruction : Instruction)
    : Except String ReplayState := do
  match instruction with
  | .observeNodeState node expected _ =>
      observeState header node expected replay
      return replay
  | .observeSends sends _ =>
      let queued ← matchSends header replay.queued sends
      if let some envelope := queued.head? then
        let target := header.declared[envelope.target]?.getD (toString envelope.target)
        throw
          s!"model queued {render (Packet.ofMessage envelope.payload)} to '{target}' with no native send"
      return { replay with queued := [] }
  | .action (step@(.local node (.initAsBackup entries))) _ =>
      let joiner ← header.nodeId node
      let committed := (← initSource replay entries).log.take entries.length
      checkSnapshot committed entries
      replay.run header (.local joiner (.initAsBackup committed)) step.name
  | .action (step@(.local node input)) _ =>
      let node ← header.nodeId node
      checkLocalInput header input
      replay.run header (.local node input) step.name
  | .action (.receive source destination packet applied) _ =>
      let before := (← lookup header replay destination).log
      let envelope ←
        selectPacket replay (← header.nodeId source) (← header.nodeId destination) packet
          applied
      let next ← replay.run header (.deliver envelope) "receive"
      -- The model applies the entries after those the node keeps.
      let after := (← lookup header next destination).log
      let kept := ((before.zip after).takeWhile fun (a, b) => a == b).length
      let model := ((after.zipIdx 1).drop kept).map fun (entry, index) => (index, entry)
      unless model == applied do
        throw
          s!"the model applied the entries at {model.map (·.1)}, the node traced applying {applied.map (·.1)}"
      return next

/--
Why a step must wait: a receive has no matching queued packet, or an initialization has no
committed source. Both only become enabled as other nodes act. Other steps are local to a
node changed only by its own groups, so a disabled one fails when its group runs.
The reason is built only on demand: a waiting group is retried after every other group.
-/
private def Step.waiting (header : Header) (replay : ReplayState)
    : Step → Except String (Option (Unit → String))
  | .receive source destination packet _ => do
      let source ← header.nodeId source
      let destination ← header.nodeId destination
      let pending := pendingBetween replay source destination
      if pending.any fun envelope => (checkPacket packet envelope.payload).isOk then
        return none
      return some fun _ => missing header pending source destination packet
  | .local _ (.initAsBackup entries) =>
      match initSource replay entries with
      | .ok _ => return none
      | .error reason => return some fun _ => reason
  | .local .. => pure none

/-- Why a group must wait before its first action, located at that action. -/
private def Group.waiting (header : Header) (replay : ReplayState) (group : Group)
    : Except String (Option (Unit → String)) := do
  let some (.action step origin) := group.instructions.find? (· matches .action ..)
  | return none
  let located := (s!"{origin.label}: " ++ ·)
  return (located ∘ ·) <$> (← (step.waiting header replay).mapError located)

/-- Run a group's instructions with no other group's actions between them. -/
private def runGroup (header : Header) (replay : ReplayState) (group : Group)
    : Except String ReplayState :=
  group.instructions.foldlM
    (fun replay instruction =>
      (runInstruction header replay instruction).mapError
        (s!"{instruction.origin.label}: " ++ ·))
    replay

structure Result where
  /-- Groups run of each node, fewer than it has only if replay is lenient. -/
  ran : Array Nat
  actions : Nat
  observations : Nat
deriving Repr, BEq

/-- Where a group natively sends `packet` to `destination`. -/
private def Group.send? (group : Group) (destination : String) (packet : Packet)
    : Option Origin :=
  group.instructions.findSome?
    fun
    | .observeSends sends _ =>
        (sends.find? fun send => send.target == destination && send.packet == packet).map
          (·.origin)
    | _ => none

/--
Explain a replay in which every node's next group waits. A receive whose sender does not
send its packet in the rest of the trace can never run; the other groups wait for another
node.
-/
private def stuck (rest : Array Group) (blocked : Array (Group × (Unit → String)))
    : String :=
  let (never, waits) :=
    blocked.toList.partitionMap
      fun (group, reason) =>
        let waiting := s!"node '{group.node}' waits at {reason ()}"
        match group.instructions.find? (· matches .action ..) with
        | some (.action (.receive source destination packet _) _) =>
            let sender := rest.filter (·.node == source)
            match sender.findSome? (·.send? destination packet) with
            | none => .inl s!"{waiting}; '{source}' sends no such packet later"
            | some origin =>
                .inr s!"{waiting}; '{source}' sends it later at {origin.label}"
        | _ => .inr waiting
  let list (title : String) (lines : List String) :=
    if lines.isEmpty then "" else s!"\n{title}:\n  {"\n  ".intercalate lines}"
  "no enabled group"
  ++ list "can never run" never
  ++ list "waiting for another node" waits

/--
Run each node's groups in order, recording the groups run, ending with any that failed.
The enabled group with the earliest wall-clock time runs, then by node; without wall-clock
times `m_ts` stands in, which is the order of execution within a process and otherwise only
makes diagnostics reproducible, as counters of different processes are not comparable.
A group's node changes only through its own groups, other nodes only add packets it may
receive, and a committed prefix stays committed, so the verdict does not depend on which
enabled group runs.
If `lenient`, replay ends without failing once no group may run.
-/
private def checkHeader (header : Header) : Except String Unit := do
  unless !header.declared.isEmpty
          && header.declared.all (!·.isEmpty)
          && header.declared.eraseDups == header.declared do
    throw "declared nodes must be nonempty and distinct"
  unless header.declared == header.declared.mergeSort do
    throw "declared nodes must be sorted lexically"
  for node in header.bootstrap.sort do
    unless node < header.declared.length do
      throw s!"undeclared model node {node}"

def schedule (header : Header) (queues : Array (Array Group)) (lenient := false)
    : ExceptT String (StateM (Array Group)) Result := do
  ofExcept (checkHeader header)
  unless header.bootstrap.Nonempty do
    throw "initial membership must be nonempty"
  let total := queues.foldl (· + ·.size) 0
  let key (group : Group) := group.ts.getD group.m_ts
  let mut state : ReplayState := { state := header.initial }
  let mut next := Array.replicate queues.size 0
  for _ in [:total] do
    let heads :=
      (queues.zipIdx.filterMap
        fun (groups, queue) => (·, queue) <$> groups[next[queue]!]?)
      |>.qsort fun (a, i) (b, j) => key a < key b || (key a == key b && i < j)
    let mut chosen := none
    let mut blocked := #[]
    for (group, queue) in heads do
      match ← ofExcept (group.waiting header state) with
      | none =>
          chosen := some (group, queue)
          break
      | some reason => blocked := blocked.push (group, reason)
    let some (group, queue) := chosen
    |
      if lenient then
        break
      let rest := queues.zipIdx.flatMap fun (groups, queue) => groups.extract next[queue]!
      throw (stuck rest blocked)
    modify (·.push group)
    state ← ofExcept (runGroup header state group)
    next := next.modify queue (· + 1)
  let instructions :=
    queues.zipIdx.flatMap
      fun (groups, queue) => (groups.extract 0 next[queue]!).flatMap (·.instructions)
  let actions := (instructions.filter (· matches .action ..)).size
  return { ran := next, actions, observations := instructions.size - actions }

/--
The message of a received packet, the reverse of `Packet.ofMessage`.
A packet omits the entries of an AppendEntries, so they are those the node holds, up to its
first of another term, then those it traced applying, all in the packet's term. An entry
which the node did not read is unknown, so a placeholder stands for it: the second result is
the first, by index, which the model must not apply.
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
        let count := p.idx - p.prev_idx
        let held := ((log.drop p.prev_idx).take count).takeWhile (·.term == p.term_of_idx)
        let heldThrough := p.prev_idx + held.length
        unless applied.all (·.2.term == p.term_of_idx)
                && applied.map Prod.fst
                    == (List.range applied.length).map (heldThrough + 1 + ·)
                && held.length + applied.length ≤ count do
          throw "applied entries do not follow those the node holds, in the packet's term"
        let start := heldThrough + applied.length + 1
        let unread :=
          (List.range (count - held.length - applied.length)).map
            fun k => ⟨p.term_of_idx, .transaction (start + k - 1) {}⟩
        let entries := held ++ applied.map Prod.snd ++ unread
        pure
          (
            Message.appendEntriesRequest
              ⟨p.term, p.prev_idx, p.prev_term, entries, p.leader_commit_idx⟩,
            unread.head?.map (start, ·)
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

/-- Why a single-node group does not validate. -/
private inductive Failure where
  | mismatch (reason : String)
  | incomplete (reason : String)

/-- One node, replayed alone on `Model.Node.step`. -/
private structure NodeReplay where
  state : NodeState
  /-- Envelopes queued by the group's actions which no send observation has matched. -/
  queued : List Envelope := []
  /-- The model applied an entry which the node did not trace applying. -/
  untraced : Bool := false

private def NodeReplay.run (replay : NodeReplay) (self : NodeID)
    (event : Model.Node.Event) (name : String)
    : Except String NodeReplay := do
  let some (state, outputs) :=
    (Model.Node.step (CCF.Capabilities.record self) self replay.state event).run {}
  | throw s!"disabled model action '{name}'"
  return { replay with state, queued := replay.queued ++ outputs.outgoing }

private def runNodeInstruction (header : Header) (self : NodeID) (replay : NodeReplay)
    (instruction : Instruction)
    : Except String NodeReplay := do
  match instruction with
  | .observeNodeState node expected _ =>
      observeNodeState node self expected replay.state
      return replay
  | .observeSends sends _ =>
      return { replay with queued := ← matchSends header replay.queued sends }
  | .action (step@(.local node input)) _ =>
      unless (← header.nodeId node) == self do
        throw s!"action belongs to node '{node}'"
      checkLocalInput header input
      replay.run self (.internal input) step.name
  | .action (.receive source destination packet applied) _ =>
      unless (← header.nodeId destination) == self do
        throw s!"receive belongs to node '{destination}'"
      let source ← header.nodeId source
      let (message, firstUntraced) ← packet.toMessage replay.state.log applied
      let next ← replay.run self (.receive source message) "receive"
      unless applied.all fun (i, entry) => entryAt? next.state.log i == some entry do
        throw "the node traced applying an entry which the model did not"
      let untraced :=
        next.state.log != replay.state.log
        && firstUntraced.any fun (i, entry) => entryAt? next.state.log i == some entry
      return { next with untraced := next.untraced || untraced }

private def runNodeGroup (header : Header) (self : NodeID) (replay : NodeReplay)
    (group : Group)
    : Except Failure NodeReplay := do
  let replay ←
    (group.instructions.foldlM
      (fun replay instruction =>
        (runNodeInstruction header self replay instruction).mapError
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

/--
Validate one node's groups alone on `Model.Node.step`, from its initial state.
No other node is read, so this does not show that a received packet was sent or that a
snapshot was committed. If `lenient`, stops before a final group which is incomplete.
-/
def validateNode (header : Header) (groups : Array Group) (lenient := false)
    : Except String Result := do
  checkHeader header
  let mut ran := 0
  if let some first := groups[0]? then
    let self ← header.nodeId first.node
    let mut replay : NodeReplay :=
      { state := Model.initialNodeState header.bootstrap self }
    for group in groups do
      unless group.node == first.node do
        throw
          s!"{group.label}: group belongs to node '{group.node}', expected '{first.node}'"
      match runNodeGroup header self replay group with
      | .ok after =>
          replay := after
          ran := ran + 1
      | .error (.incomplete reason) =>
          unless lenient && group.final do
            throw reason
          break
      | .error (.mismatch reason) => throw reason
  let instructions := (groups.extract 0 ran).flatMap (·.instructions)
  let actions := (instructions.filter (· matches .action ..)).size
  return { ran := #[ran], actions, observations := instructions.size - actions }

end Consensus.Replay
