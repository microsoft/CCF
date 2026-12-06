module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import CCF.Msgpack

public section

/-!
The records of a `ccf.cft` trace, as `src/consensus/aft/cft_trace_msgpack.h` writes them.
Each is declared with the reader of its MessagePack map, mapping descriptive Lean field names
to the compact 2-3 character wire keys defined in `src/consensus/aft/cft_trace_msgpack.h`.
-/

namespace Consensus.Replay

open CCF.Msgpack

/--
`msg.st`: the consensus state of the node which emitted the event.
A field which the state lacks is not observed.
-/
structure StateSnapshot where
  node_id : String
  current_view : Option Nat
  last_idx : Option Nat
  commit_idx : Option Nat
  leadership_state : Option String
  membership_state : Option String
  committable_indices : Option (List Nat)
  retirement_phase : Option String
  retirement_idx : Option Nat
  retirement_committable_idx : Option Nat
  retired_committed_idx : Option Nat
deriving Inhabited

def StateSnapshot.read : Reader StateSnapshot :=
  readMapStrict
  <| StateSnapshot.mk <$> field "id" readStr
      <*> optField "vw" readNat
      <*> optField "li" readNat
      <*> optField "ci" readNat
      <*> optField "ls" readStr
      <*> optField "ms" readStr
      <*> optField "cis" (readList readNat)
      <*> optField "rp" readStr
      <*> optField "ri" readNat
      <*> optField "rci" readNat
      <*> optField "rcd" readNat

structure Packet.AppendEntries where
  term : Nat
  prev_idx : Nat
  prev_term : Nat
  idx : Nat
  leader_commit_idx : Nat
  term_of_idx : Nat
  contains_new_view : Bool
deriving DecidableEq, Repr

def Packet.AppendEntries.fields : MapReader Packet.AppendEntries :=
  Packet.AppendEntries.mk <$> field "tm" readNat
  <*> field "pi" readNat
  <*> field "pt" readNat
  <*> field "idx" readNat
  <*> field "lci" readNat
  <*> field "toi" readNat
  <*> field "cnv" readBool

structure Packet.AppendEntriesResponse where
  term : Nat
  last_log_idx : Nat
  success : String
deriving DecidableEq, Repr

def Packet.AppendEntriesResponse.fields : MapReader Packet.AppendEntriesResponse :=
  Packet.AppendEntriesResponse.mk <$> field "tm" readNat
  <*> field "lli" readNat
  <*> field "ok" readStr

structure Packet.RequestVote where
  term : Nat
  last_committable_idx : Nat
  term_of_last_committable_idx : Nat
deriving DecidableEq, Repr

def Packet.RequestVote.fields : MapReader Packet.RequestVote :=
  Packet.RequestVote.mk <$> field "tm" readNat
  <*> field "cmi" readNat
  <*> field "cmt" readNat

structure Packet.RequestVoteResponse where
  term : Nat
  vote_granted : Bool
deriving DecidableEq, Repr

def Packet.RequestVoteResponse.fields : MapReader Packet.RequestVoteResponse :=
  Packet.RequestVoteResponse.mk <$> field "tm" readNat <*> field "vg" readBool

structure Packet.ProposeRequestVote where
  term : Nat
deriving DecidableEq, Repr

def Packet.ProposeRequestVote.fields : MapReader Packet.ProposeRequestVote :=
  Packet.ProposeRequestVote.mk <$> field "tm" readNat

/-- A consensus packet, by its `msg`. -/
inductive Packet where
  | appendEntries (packet : Packet.AppendEntries)
  | appendEntriesResponse (packet : Packet.AppendEntriesResponse)
  | requestVote (packet : Packet.RequestVote)
  | requestPreVote (packet : Packet.RequestVote)
  | requestVoteResponse (packet : Packet.RequestVoteResponse)
  | requestPreVoteResponse (packet : Packet.RequestVoteResponse)
  | proposeRequestVote (packet : Packet.ProposeRequestVote)
deriving DecidableEq, Repr

/-- The packet's `msg`. -/
def Packet.msg : Packet → String
  | .appendEntries _ => "append_entries"
  | .appendEntriesResponse _ => "append_entries_response"
  | .requestVote _ => "request_vote"
  | .requestPreVote _ => "request_pre_vote"
  | .requestVoteResponse _ => "request_vote_response"
  | .requestPreVoteResponse _ => "request_pre_vote_response"
  | .proposeRequestVote _ => "propose_request_vote"

/-- Read a packet: `msg` is its first key, and selects the reader of the others. -/
def Packet.read : Reader Packet := do
  let n ← readMapHeader
  unless ← strIs "msg" do
    throw "the first key of a packet must be msg"
  match ← readStr with
  | "append_entries" =>
      .appendEntries <$> readFieldsStrict (n - 1) Packet.AppendEntries.fields
  | "append_entries_response" =>
      .appendEntriesResponse
      <$> readFieldsStrict (n - 1) Packet.AppendEntriesResponse.fields
  | "request_vote" => .requestVote <$> readFieldsStrict (n - 1) Packet.RequestVote.fields
  | "request_pre_vote" =>
      .requestPreVote <$> readFieldsStrict (n - 1) Packet.RequestVote.fields
  | "request_vote_response" =>
      .requestVoteResponse <$> readFieldsStrict (n - 1) Packet.RequestVoteResponse.fields
  | "request_pre_vote_response" =>
      .requestPreVoteResponse
      <$> readFieldsStrict (n - 1) Packet.RequestVoteResponse.fields
  | "propose_request_vote" =>
      .proposeRequestVote <$> readFieldsStrict (n - 1) Packet.ProposeRequestVote.fields
  | msg => throw s!"unknown packet '{msg}'"

/-- An event which traces only the state of its node, such as `tick`. -/
structure StateOnly where
  state : StateSnapshot
deriving Inhabited

def StateOnly.fields : MapReader StateOnly :=
  StateOnly.mk <$> field "st" StateSnapshot.read

/-- A `send_*` event. -/
structure Send where
  state : StateSnapshot
  to_node_id : String
  packet : Packet

def Send.fields : MapReader Send :=
  Send.mk <$> field "st" StateSnapshot.read
  <*> field "to" readStr
  <*> field "pkt" Packet.read

/-- A `recv_*` event. -/
structure Recv where
  state : StateSnapshot
  from_node_id : String
  packet : Packet

def Recv.fields : MapReader Recv :=
  Recv.mk <$> field "st" StateSnapshot.read
  <*> field "frm" readStr
  <*> field "pkt" Packet.read

structure ReplicateEntry where
  state : StateSnapshot
  seqno : Option Nat
  globally_committable : Bool

def ReplicateEntry.fields : MapReader ReplicateEntry :=
  ReplicateEntry.mk <$> field "st" StateSnapshot.read
  <*> optField "sn" readNat
  <*> field "gc" readBool

structure AddConfiguration where
  state : StateSnapshot
  idx : Option Nat
  nodes : List String

def AddConfiguration.fields : MapReader AddConfiguration :=
  AddConfiguration.mk <$> field "st" StateSnapshot.read
  <*> optField "idx" readNat
  <*> field "nds" readMapKeys

/-- Traced by a ledger hook, with the node instead of its state. -/
structure RetiredCommittedTx where
  node_id : String
  seqno : Nat
  retired_node_id : String

def RetiredCommittedTx.fields : MapReader RetiredCommittedTx :=
  RetiredCommittedTx.mk <$> field "id" readStr
  <*> field "sn" readNat
  <*> field "ret" readStr

structure InitAsBackup where
  state : StateSnapshot
  seqno : Nat
  view : Nat

def InitAsBackup.fields : MapReader InitAsBackup :=
  InitAsBackup.mk <$> field "st" StateSnapshot.read
  <*> field "sn" readNat
  <*> field "vw" readNat

/-- The fields of an event, by its `function`. -/
inductive Body where
  | stateOnly (event : StateOnly)
  | send (event : Send)
  | recv (event : Recv)
  | replicateEntry (event : ReplicateEntry)
  | addConfiguration (event : AddConfiguration)
  | retiredCommittedTx (event : RetiredCommittedTx)
  | initAsBackup (event : InitAsBackup)
deriving Inhabited

/-- Read the `n` fields which follow the `function` of an event. -/
def Body.read (function : String) (n : Nat) : Reader Body :=
  readFields n
  <| if function.startsWith "send_" then
        .send <$> Send.fields
      else if function.startsWith "recv_" then
        .recv <$> Recv.fields
      else
        match function with
        | "replicate_entry" => .replicateEntry <$> ReplicateEntry.fields
        | "add_configuration" => .addConfiguration <$> AddConfiguration.fields
        | "retired_committed_tx" => .retiredCommittedTx <$> RetiredCommittedTx.fields
        | "init_as_backup" => .initAsBackup <$> InitAsBackup.fields
        | _ => .stateOnly <$> StateOnly.fields

/-- The state an event traces: only its node, for a `retired_committed_tx`. -/
def Body.state : Body → StateSnapshot
  | .stateOnly event => event.state
  | .send event => event.state
  | .recv event => event.state
  | .replicateEntry event => event.state
  | .addConfiguration event => event.state
  | .initAsBackup event => event.state
  | .retiredCommittedTx event =>
      { (default : StateSnapshot) with node_id := event.node_id }

/-- `msg`: an event, or a command of the scenario driver, which replay skips. -/
inductive Msg where
  | cmd
  | event (function : String) (body : Body)
deriving Inhabited

/-- Read a `msg`: `fn` or `cmd` is its first key. -/
def Msg.read : Reader Msg := do
  let start ← get
  let n ← readMapHeader
  if n == 0 then
    throw "the first key of a msg must be fn or cmd"
  if ← strIs "fn" then
    let function ← readStr
    return .event function (← Body.read function (n - 1))
  unless ← strIs "cmd" do
    throw "the first key of a msg must be fn or cmd"
  set start
  skip
  return .cmd

/-- What a process emits for an event: the record of a Fluentd message. -/
structure Emitted where
  pid : String
  m_ts : Nat
  msg : Msg
deriving Inhabited

def Emitted.read : Reader Emitted :=
  readMap
  <| Emitted.mk <$> field "pid" readStr <*> field "m_ts" readNat <*> field "msg" Msg.read

/--
Read a Fluentd Forward message `[tag, time, record]`: the time in nanoseconds and the
record, if the tag is `ccf.cft`. A message of another tag is skipped, without decoding it.
-/
def readMessage : Reader (Option (Option Nat × Emitted)) := do
  unless (← readArrayHeader) == 3 do
    throw "expected [tag, time, record]"
  if ← strIs "ccf.cft" then
    return some (← readEventTime, ← Emitted.read)
  skip
  skip
  skip
  return none

end Consensus.Replay
