module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

meta import MidTrace.Cut
meta import MidTrace.Encoder.Encode
meta import MidTrace.SmtSession
meta import MidTrace.StateJson
meta import MidTrace.Tests.InitInvariant

public import MidTrace.Cut
public import MidTrace.Encoder.Encode
public import MidTrace.SmtSession
public import MidTrace.StateJson
public import MidTrace.Tests.InitInvariant

@[expose] public section

namespace Consensus.MidTrace.Tests.Validation

open Model.Node
open Consensus.MidTrace.Tests.InitInvariant (checkBoth header)

-- Group metadata alone is not an action on a node.
#eval
  show IO Unit from do
    let g : Replay.Group := ⟨"unresolved", 0, 0, none, #[.observeSends [] default]⟩
    let h : Replay.Header := { bootstrap := ∅, declared := [] }
    let s : Model.State := { nodes := [] }
    let (_, script) ← IO.ofExcept (Gen.encode h {} #[g])
    unless script.isEmpty
            && (Replay.replayFrom h { state := s } #[g]).isOk
            && (MidTrace.InitInvariant.check ∅ s).isOk do
      throw (IO.userError "empty network rejects an empty send observation")
    let bad :=
      {
        g with
          instructions := #[.action (.local "unresolved" (.timeout .election)) default]
      }
    let (_, script) ← IO.ofExcept (Gen.encode h {} #[g, bad])
    unless script == #[SmtAst.Cmd.assert (.atom (.bool false))]
            && !(Replay.replayFrom h { state := s } #[g, bad]).isOk do
      throw (IO.userError "empty network permits an action")

private def roundTrip : Except String Unit := do
  let h := header
  let e : Entry :=
    ⟨4, .transaction 17 { configuration := some {1}, retirementConfirmations := {0} }⟩
  let s :=
    {
      (Model.initialNodeState h.bootstrap 0) with
        log := [e, ⟨4, .signature⟩],
        role := .preVoteCandidate,
        currentTerm := 4,
        sentIndex := (· + 1),
        matchIndex := (· + 2),
        isNewFollower := true,
        votedFor := some 0,
        votesGranted := {0},
        preVotesGranted := {1},
        retiredCommittedIndex := some 1,
        commitIndex := 2
    }
  let vote : RequestVoteRequest := ⟨4, 3, 7⟩
  let msgs : List Message :=
    [
      .appendEntriesRequest ⟨4, 2, 3, [e], 1⟩,
      .appendEntriesResponse ⟨4, true, 2⟩,
      .requestVoteRequest vote,
      .requestVoteResponse ⟨4, false⟩,
      .requestPreVoteRequest vote,
      .requestPreVoteResponse ⟨3, true⟩,
      .proposeRequestVoteRequest 4
    ]
  let state : Model.State :=
    { nodes := [(0, s), (1, s)], network := msgs.map (⟨0, 1, ·⟩) }
  let json := encodeState h state
  if (decodeState h (encodeState h { state with nodes := state.nodes.reverse })).isOk then
    throw "accepted nodes out of ID order"
  let decoded ← decodeState h (← Lean.Json.parse json.compress)
  let some actual := decoded.nodes.lookup 0 | throw "node missing from decoded state"
  unless actual.log == s.log
          && actual.retiredCommittedIndex == s.retiredCommittedIndex
          && (List.range 2).all
              (fun i =>
                actual.sentIndex i == s.sentIndex i
                && actual.matchIndex i == s.matchIndex i)
          && decoded.network == state.network
          && encodeState h decoded == json do
    throw "state round-trip mismatch"
  let undeclared : Entry := ⟨4, .transaction 1 { retirementConfirmations := {5} }⟩
  for bad
      in [
        { state with nodes := [(0, { s with votedFor := some 999 }), (1, s)] },
        { state with nodes := [(0, { s with log := [undeclared] }), (1, s)] },
        { state with network := [⟨0, 999, .proposeRequestVoteRequest 4⟩] },
        {
          state with
            network := [⟨0, 1, .appendEntriesRequest ⟨4, 2, 3, [undeclared], 1⟩⟩]
        }
      ] do
    if (decodeState h (encodeState h bad)).isOk then
      throw "accepted an undeclared node id"

/-- Parentheses in string literals and comments do not nest. -/
private def sexps : Except String Unit := do
  match Smt.parseSExps
          "(error \"unexpected ')' \"\"(\"\"\") ; (\n((v1 (- 2)) (v2 |a)b|))" with
  | #[
    .list #[.atom "error", .atom _],
    .list #[.list #[.atom "v1", v], .list #[_, .atom "|a)b|"]]
  ] =>
      unless v.toInt? == some (-2) do
        throw "negative value"
  | _ => throw "string, comment or quoted symbol misparsed"

private def cuts : Except String Unit := do
  let h := header
  let group (n : String) (t : Nat) (i : Replay.Instruction) : Replay.Group :=
    ⟨n, 0, t, none, #[i]⟩
  let sig :=
    group "A" 10 (.action (.local "A" (.append [{ content := .signature }])) default)
  let send := group "A" 9 (.action (.local "A" (.sendEntries 1 2)) default)
  let queues := #[#[sig, send]]
  for k in [:4] do
    let (s, pre, post) ← cutGroups h queues k
    unless pre.size == min k 2 && post.size == 2 - k do
      throw "wrong cut"
    checkBoth h s
    unless s.network.length == (if 2 <= k then 1 else 0) do
      throw "wrong pending packets"
  let ties :=
    orderGroups #[#[sig, send], #[{ sig with node := "B", ts := some 10, m_ts := 0 }]]
  unless ties.map (·.m_ts) == #[10, 9, 0] do
    throw "unstable head merge"

/-- Reject non-reducer group shapes and out-of-range bootstrap IDs in `Encoder.encode`. -/
private def inputGuards : Except String Unit := do
  let okHeader : Replay.Header := { bootstrap := {0}, declared := ["A", "B"] }
  let badBootstrap : Replay.Header := { bootstrap := {0, 99}, declared := ["A"] }
  let gNom : Replay.Group :=
    ⟨"A", 0, 0, none, #[.action (.local "A" .nominateSuccessor) default]⟩
  if (Gen.encode badBootstrap {} #[gNom]).isOk then
    throw "accepted undeclared bootstrap id"
  let crossNode : Replay.Group :=
    ⟨"A", 0, 0, none, #[.action (.local "B" (.timeout .election)) default]⟩
  if (Gen.encode okHeader {} #[crossNode]).isOk then
    throw "accepted cross-node action inside group"
  let recvPkt : Replay.Packet := .proposeRequestVote { term := 2 }
  let recvAfterSend : Replay.Group :=
    ⟨
      "A",
      0,
      0,
      none,
      #[
        .action (.local "A" .nominateSuccessor) default,
        .action (.receive "B" "A" recvPkt) default,
        .observeSends [] default
      ]
    ⟩
  if (Gen.encode okHeader {} #[recvAfterSend]).isOk then
    throw "accepted receive after unobserved action"
  let recv : Replay.Group :=
    ⟨"A", 0, 0, none, #[.action (.receive "B" "A" recvPkt) default]⟩
  let observe : Replay.Group := ⟨"A", 0, 0, none, #[.observeSends [] default]⟩
  if (Gen.validateInputs okHeader #[gNom, recv]).isOk then
    throw "group boundary cleared an unobserved action before a receive"
  Gen.validateInputs okHeader #[gNom, observe, recv]
  match Gen.encode okHeader {} #[gNom] with
  | .error why => throw s!"rejected valid input: {why}"
  | .ok _ => pure ()

#eval IO.ofExcept roundTrip
#eval IO.ofExcept cuts
#eval IO.ofExcept sexps
#eval IO.ofExcept inputGuards

end Consensus.MidTrace.Tests.Validation
