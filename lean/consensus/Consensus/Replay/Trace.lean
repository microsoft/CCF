module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import CCF.Msgpack

public section

/-!
The records of a `ccf.cft` trace, as `src/consensus/aft/cft_trace_msgpack.h` writes them.
Each is declared with the reader of its MessagePack map, using the compact 2-3 character wire
keys defined in `src/consensus/aft/cft_trace_msgpack.h`:

- Event (`msg`): `fn` (function), `st` (state), `pkt` (packet), `frm` (from_node_id),
  `to` (to_node_id), `mi` (match_idx), `si` (sent_idx), `cfg` (configurations), `vw` (view),
  `sn` (seqno), `gc` (globally_committable), `id` (node_id), `ret` (retired_node_id),
  `idx`, `nds` (nodes), `rid`.
- State (`st`): `id` (node_id), `vw` (current_view), `li` (last_idx), `ci` (commit_idx),
  `ls` (leadership_state), `ms` (membership_state), `cis` (committable_indices),
  `rp` (retirement_phase), `ri` (retirement_idx), `rci` (retirement_committable_idx),
  `rcd` (retired_committed_idx).
- Packet (`pkt`): `msg`, `idx`, `pi` (prev_idx), `tm` (term), `pt` (prev_term),
  `lci` (leader_commit_idx), `toi` (term_of_idx), `cnv` (contains_new_view),
  `lli` (last_log_idx), `ok` (success), `cmi` (last_committable_idx),
  `cmt` (term_of_last_committable_idx), `vg` (vote_granted).
-/

namespace Consensus.Replay

open CCF.Msgpack

msgpack_struct!
  /--
  `msg.st`: the consensus state of the node which emitted the event.
  A field which the state lacks is not observed.
  -/
  structure StateSnapshot where
    node_id : String := ("id", readStr)
    current_view : Option Nat := ("vw", readNat)
    last_idx : Option Nat := ("li", readNat)
    commit_idx : Option Nat := ("ci", readNat)
    leadership_state : Option String := ("ls", readStr)
    membership_state : Option String := ("ms", readStr)
    committable_indices : Option (List Nat) := ("cis", readList readNat)
    retirement_phase : Option String := ("rp", readStr)
    retirement_idx : Option Nat := ("ri", readNat)
    retirement_committable_idx : Option Nat := ("rci", readNat)
    retired_committed_idx : Option Nat := ("rcd", readNat)

msgpack_struct!
  structure Packet.AppendEntries where
    term : Nat := ("tm", readNat)
    prev_idx : Nat := ("pi", readNat)
    prev_term : Nat := ("pt", readNat)
    idx : Nat := readNat
    leader_commit_idx : Nat := ("lci", readNat)
    term_of_idx : Nat := ("toi", readNat)
    contains_new_view : Bool := ("cnv", readBool)

msgpack_struct!
  structure Packet.AppendEntriesResponse where
    term : Nat := ("tm", readNat)
    last_log_idx : Nat := ("lli", readNat)
    success : String := ("ok", readStr)

msgpack_struct!
  structure Packet.RequestVote where
    term : Nat := ("tm", readNat)
    last_committable_idx : Nat := ("cmi", readNat)
    term_of_last_committable_idx : Nat := ("cmt", readNat)

msgpack_struct!
  structure Packet.RequestVoteResponse where
    term : Nat := ("tm", readNat)
    vote_granted : Bool := ("vg", readBool)

msgpack_struct!
  structure Packet.ProposeRequestVote where
    term : Nat := ("tm", readNat)

deriving instance Inhabited for StateSnapshot

deriving instance
  DecidableEq, Repr
for
  Packet.AppendEntries, Packet.AppendEntriesResponse, Packet.RequestVote, Packet.RequestVoteResponse, Packet.ProposeRequestVote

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
  | "append_entries" => .appendEntries <$> Packet.AppendEntries.readFields (n - 1)
  | "append_entries_response" =>
      .appendEntriesResponse <$> Packet.AppendEntriesResponse.readFields (n - 1)
  | "request_vote" => .requestVote <$> Packet.RequestVote.readFields (n - 1)
  | "request_pre_vote" => .requestPreVote <$> Packet.RequestVote.readFields (n - 1)
  | "request_vote_response" =>
      .requestVoteResponse <$> Packet.RequestVoteResponse.readFields (n - 1)
  | "request_pre_vote_response" =>
      .requestPreVoteResponse <$> Packet.RequestVoteResponse.readFields (n - 1)
  | "propose_request_vote" =>
      .proposeRequestVote <$> Packet.ProposeRequestVote.readFields (n - 1)
  | msg => throw s!"unknown packet '{msg}'"

msgpack_struct
  /-- An event which traces only the state of its node, such as `tick`. -/
  structure StateOnly where
    state : StateSnapshot := ("st", StateSnapshot.read)

msgpack_struct
  /-- A `send_*` event. -/
  structure Send where
    state : StateSnapshot := ("st", StateSnapshot.read)
    to_node_id : String := ("to", readStr)
    packet : Packet := ("pkt", Packet.read)

msgpack_struct
  /-- A `recv_*` event. -/
  structure Recv where
    state : StateSnapshot := ("st", StateSnapshot.read)
    from_node_id : String := ("frm", readStr)
    packet : Packet := ("pkt", Packet.read)

msgpack_struct
  structure ReplicateEntry where
    state : StateSnapshot := ("st", StateSnapshot.read)
    seqno : Option Nat := ("sn", readNat)
    globally_committable : Bool := ("gc", readBool)

msgpack_struct
  structure AddConfiguration where
    state : StateSnapshot := ("st", StateSnapshot.read)
    idx : Option Nat := readNat
    nodes : List String := ("nds", readMapKeys)

msgpack_struct
  /-- Traced by a ledger hook, with the node instead of its state. -/
  structure RetiredCommittedTx where
    node_id : String := ("id", readStr)
    seqno : Nat := ("sn", readNat)
    retired_node_id : String := ("ret", readStr)

msgpack_struct
  structure InitAsBackup where
    state : StateSnapshot := ("st", StateSnapshot.read)
    seqno : Nat := ("sn", readNat)
    view : Nat := ("vw", readNat)

deriving instance Inhabited for StateOnly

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
  if function.startsWith "send_" then
    .send <$> Send.readFields n
  else if function.startsWith "recv_" then
    .recv <$> Recv.readFields n
  else
    match function with
    | "replicate_entry" => .replicateEntry <$> ReplicateEntry.readFields n
    | "add_configuration" => .addConfiguration <$> AddConfiguration.readFields n
    | "retired_committed_tx" => .retiredCommittedTx <$> RetiredCommittedTx.readFields n
    | "init_as_backup" => .initAsBackup <$> InitAsBackup.readFields n
    | _ => .stateOnly <$> StateOnly.readFields n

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

msgpack_struct
  /-- What a process emits for an event: the record of a Fluentd message. -/
  structure Emitted where
    pid : String := readStr
    m_ts : Nat := readNat
    msg : Msg := Msg.read

deriving instance Inhabited for Emitted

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
