module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

meta import Consensus.Replay.Interpreter

public import Consensus.Replay.Interpreter

public section

namespace Consensus.Tests.ReplayDelivery

open Consensus Consensus.Replay Consensus.Model.Node

private def header : Header := { bootstrap := {0}, declared := ["0", "1"] }

/-- An AppendEntries from 0 to 1; its rendered packet omits the entry request ID. -/
private def appendEntries (request : ReqID) : Envelope :=
  {
    source := 0
    target := 1
    payload :=
      .appendEntriesRequest
        {
          term := 2
          prevLogIndex := 0
          prevLogTerm := 0
          entries := [{ term := 2, content := .transaction request {} }]
          primaryCommit := 0
        }
  }

/-- Node 1 receives the packet of `appendEntries`, tracing that it applied `applied`. -/
private def receive (network : List Envelope) (applied : List ReqID := [1])
    : Except String ReplayState :=
  runInstruction header { state := { header.initial with network } }
    (.action
      (.receive "0" "1" (Packet.ofMessage (appendEntries 1).payload)
        (applied.map
          fun request => (1, { term := 2, content := .transaction request {} })))
      default)

/-- Checks delivery selection by rendered packet and by the entries the receiver applied. -/
def run : IO Unit := do
  match receive [appendEntries 1, appendEntries 1] with
  | .ok replay =>
      unless replay.state.network.count (appendEntries 1) == 1 do
        throw
          (IO.userError "identical candidates: exactly one occurrence must be delivered")
  | .error error => throw (IO.userError s!"identical candidates: {error}")
  match receive [appendEntries 1, appendEntries 2] with
  | .ok replay =>
      unless !replay.state.network.contains (appendEntries 1) do
        throw (IO.userError "different entries: the applied entry must select the packet")
  | .error error => throw (IO.userError s!"different entries: {error}")
  match receive [appendEntries 2] with
  | .error error =>
      unless error.startsWith "no matching packet" do
        throw (IO.userError s!"entry not sent: unexpected error {error}")
  | .ok _ => throw (IO.userError "entry not sent: delivery must fail")
  match receive [appendEntries 1] (applied := []) with
  | .error error =>
      unless error.startsWith "the model applied" do
        throw (IO.userError s!"entry not traced: unexpected error {error}")
  | .ok _ => throw (IO.userError "entry not traced: delivery must fail")
  IO.println "Replay delivery checks passed."

#eval run

end Consensus.Tests.ReplayDelivery
