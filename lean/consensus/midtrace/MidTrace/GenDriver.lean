module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Encoder.Denotation
public import Consensus.Replay.Interpreter
public import MidTrace.Encoder.Encode
public import MidTrace.Properties.Certificate
public import MidTrace.SmtSession

@[expose] public section

namespace Consensus.MidTrace.Gen

open Replay (Group)
open Model.Node (Entry EntryContent Message NodeState)

structure Settings where
  solver : String := "yices-smt2"
  Q : Nat := 4
  slack : Nat := 4
  retry : Nat := 4
  invariant : Bool := true
  dump : Option String := none
  wantWitness : Bool := false
  /-- The solver time limit in seconds, if any. -/
  timeout : Option Nat := none

def Settings.toConfig (s : Settings) : Config :=
  { Q := s.Q, slack := s.slack, invariant := s.invariant }

private structure Valuation where
  memo : Std.HashMap Nat Dag.Val
  cells : Std.HashMap (Nat × Array Int × Int) Smt.Tm
  values : Std.HashMap Nat Int
  nodes : Array Dag.Node

private def Valuation.smt (v : Valuation) : Smt.Tm → Int
  | .ref i => v.values[i]!
  | .bool b => if b then 1 else 0
  | .int n => n

private def Valuation.input (v : Valuation) (id : Nat) (path : Array Int) : Srt → Value
  | .arr s => .arr fun k => v.input id (path.push k) s
  | sort =>
      let n :=
        match path.back? with
        | some k => (v.cells[(id, path.pop, k)]?.map v.smt).getD 0
        | none =>
            match v.memo[id]? with
            | some (.s a) => v.smt a
            | _ => 0
      if sort == .bool then .bool (n != 0) else .int n

private def Valuation.scalar (v : Valuation) (t : Tm) : Int :=
  match t.eval (fun id => v.input id #[] v.nodes[id]!.srt) (fun _ => .int 0) with
  | .int n => n
  | .bool b => if b then 1 else 0
  | .arr _ => 0

private def Valuation.log (v : Valuation) (n : Nat) (log : SList) (bases : Array Tm)
    (canonBases : Option (Array Tm) := none) (commitIndex : Nat := 0)
    : List Entry :=
  Id.run do
    let mut entries := #[]
    let off := (v.scalar log.off).toNat
    for k in [off:off + (v.scalar log.len).toNat] do
      let key : Int := k
      let srcBases :=
        match canonBases with
        | some cb => if k < commitIndex then cb else bases
        | none => bases
      let field (i : Nat) (fallback : Int := 0) : Int :=
        match srcBases[i]! with
        | .ref id _ => (v.cells[(id, (#[] : Array Int), key)]?.map v.smt).getD fallback
        | _ => fallback
      let members (offset : Nat) :=
        CCF.Finset.ofList ((List.range n).filter fun j => field (offset + j) != 0)
      let term := (field E_TERM 0).toNat
      let content :=
        if field E_SIG != 0 then
          .signature
        else
          EntryContent.transaction (field E_REQ).toNat
            {
              configuration :=
                if field E_HAS_CFG == 0 then none else some (members E_CFG_START),
              retirementConfirmations := members (E_RC_START n)
            }
      entries := entries.push (⟨term, content⟩ : Entry)
    return entries.toList

private def Valuation.node (v : Valuation) (n : Nat) (st : SNode) (bases : Array Tm)
    (canonBases : Option (Array Tm))
    : NodeState :=
  let nat t := (v.scalar t).toNat
  let opt t := if v.scalar t < 0 then none else some (nat t)
  let bit t := v.scalar t != 0
  let ci := nat st.ci
  let role :=
    match v.scalar st.role with
    | 1 => .follower
    | 2 => .preVoteCandidate
    | 3 => .candidate
    | 4 => .primary
    | _ => Model.Node.Role.none
  let set (xs : Array Tm) := CCF.Finset.ofList ((List.range n).filter fun i => bit xs[i]!)
  let peer (xs : Array Tm) := fun i => (xs[i]?.map nat).getD 0
  {
    role,
    currentTerm := nat st.ct,
    log := v.log n st.log bases canonBases ci,
    commitIndex := ci,
    sentIndex := peer st.sent,
    matchIndex := peer st.mi,
    isNewFollower := bit st.nf,
    votedFor := opt st.vf,
    primaryKnown := bit st.pk,
    votesGranted := set st.votes,
    preVotesGranted := set st.pv,
    retiredCommittedIndex := opt st.rci
  }

private def Valuation.message (v : Valuation) (n : Nat) (slot : InitialSlot) : Message :=
  let f (i : Nat) := (v.scalar slot.msg[i]!).toNat
  let term := f M_TERM
  let vote : Model.Node.RequestVoteRequest :=
    { term, lastCommittableTerm := f M_LC_TERM, lastCommittableIndex := f M_LC_INDEX }
  let response : Model.Node.RequestVoteResponse :=
    { term, voteGranted := f M_GRANTED != 0 }
  match f M_TAG with
  | 0 =>
      .appendEntriesRequest
        {
          term,
          prevLogIndex := f M_PREV,
          prevLogTerm := f M_PREV_TERM,
          entries := v.log n (msgEntries slot.msg) slot.bases,
          primaryCommit := f M_PRIMARY_COMMIT
        }
  | 1 =>
      .appendEntriesResponse
        { term, success := f M_SUCCESS != 0, lastLogIndex := f M_LAST_LOG }
  | 2 => .requestVoteRequest vote
  | 3 => .requestVoteResponse response
  | 4 => .requestPreVoteRequest vote
  | 5 => .requestPreVoteResponse response
  | _ => .proposeRequestVoteRequest term

private def witness (session : Smt.Session) (ir : Dag.Ir) (ls : Dag.LState) (sys : Sys)
    : IO (Except String Model.State) := do
  let mut ids := #[]
  for h : i in [:ir.nodes.size] do
    if ir.nodes[i].op matches .var .. then
      if let some (.s (.ref sid)) := ls.memo[i]? then ids := ids.push sid
  let mut cells := {}
  for (id, path, k, t) in ls.baseCells do
    cells := cells.insert (id, path, k) t
    if let .ref sid := t then ids := ids.push sid
  let values ←
    match ← session.values ids with
    | .ok values => pure values
    | .error why => return .error why
  let v : Valuation := ⟨ls.memo, cells, values, ir.nodes⟩
  let n := sys.initial.size
  return .ok
    {
      nodes :=
        sys.initial.toList.mapIdx fun i (s, bases) => (i, v.node n s bases sys.canonBases)
      network :=
        sys.initialSlots.toList.filterMap
          fun s =>
            if v.scalar s.present != 0 then
              some ⟨s.channel.1, s.channel.2, v.message n s⟩
            else
              none
    }

structure Outcome where
  verdict : Verdict := .unknown
  detail : String := ""
  assumptions : Assumptions
  witness : Option Model.State := none
  seams : List (Nat × Nat) := []
  buildMs : Nat := 0
  lowerMs : Nat := 0
  solveMs : Nat := 0
  certifyMs : Nat := 0
  irNodes : Nat := 0
  smtLines : Nat := 0
  foldPoints : Nat := 0

/-- A diagnostic at instruction `i` of the flattened suffix, located at its trace origin. -/
private def located (suffix : Array Group) (i : Nat) (why : String) : String :=
  match (suffix.flatMap (·.instructions))[i]? with
  | some instruction => s!"{instruction.origin.label}: {why} (instruction {i + 1})"
  | none => s!"instruction {i + 1}: {why}"

private def preamble := "(set-option :produce-models true)\n(set-logic QF_LIA)\n"

private def describe (answer : String) : String :=
  if answer.isEmpty then "no response" else answer

private def bootstrapGapNote (header : Replay.Header) (seams : List (Nat × Nat))
    : String :=
  if header.bootstrap.Nonempty && !seams.isEmpty then
    "; note: --bootstrap with compressed gaps limits unobserved pre-cut reconfigurations to kept margin slots"
  else
    ""

private def solve (session : Smt.Session) (header : Replay.Header) (settings : Settings)
    (encoded : Encoded) (original : Array Group) (base : Outcome)
    : IO Outcome := do
  let t ← IO.monoMsNow
  session.send (Smt.printScript preamble encoded.script)
  let answer ← session.response
  let base := { base with solveMs := (← IO.monoMsNow) - t }
  match answer with
  | "unsat" =>
      return {
        base with
          verdict := .invalidBounded
          detail :=
            "unsatisfiable within stated bounds"
            ++ bootstrapGapNote header encoded.bounds.seams
      }
  | "sat" =>
      if !settings.wantWitness then
        return { base with verdict := .validCertified, seams := encoded.bounds.seams }
      let t ← IO.monoMsNow
      let state ←
        match ← witness session encoded.ir encoded.ls encoded.sys with
        | .ok state => pure state
        | .error why => return { base with detail := s!"solver: {why}" }
      let result :=
        Properties.certifyStretched header settings.invariant state
          encoded.bounds.compressed encoded.bounds.seams original
      let base := { base with certifyMs := (← IO.monoMsNow) - t }
      match result with
      | .ok _ =>
          return {
            base with
              verdict := .validCertified,
              witness := some state,
              seams := encoded.bounds.seams
          }
      | .error why => return { base with detail := s!"ENGINE-BUG: {why}" }
  | _ => return { base with detail := s!"solver: {describe answer}" }

private def runOnce (header : Replay.Header) (suffix : Array Group) (settings : Settings)
    (retried : Bool)
    : IO Outcome := do
  let t0 ← IO.monoMsNow
  let encoded ← IO.ofExcept (encodeFull header settings.toConfig suffix)
  let t1 ← IO.monoMsNow
  let seams := encoded.bounds.seams
  let gapPolicy := if !seams.isEmpty then "compressed" else "off"
  let assumptions : Assumptions :=
    {
      Q := settings.Q,
      L := encoded.bounds.L,
      slack := settings.slack,
      gapPolicy,
      seams,
      invariant := if settings.invariant then "on" else "off",
      retried,
      timeout := settings.timeout
    }
  let base : Outcome :=
    {
      assumptions,
      seams,
      irNodes := encoded.ir.nodes.size,
      smtLines := encoded.script.size,
      foldPoints := encoded.ls.points,
      lowerMs := t1 - t0
    }
  if let some path := settings.dump then
    IO.FS.writeFile path (Smt.printScript preamble encoded.script)
  if let some (i, why) := encoded.enc.unsupported then
    return { base with detail := s!"unsupported: {located suffix i why}" }
  if let some (i, why) := encoded.enc.falsified then
    return {
      base with
        verdict := .invalidBounded
        detail := located suffix i why ++ bootstrapGapNote header seams
    }
  let session ←
    try
      Smt.Session.spawn settings.solver settings.timeout
    catch err =>
      return { base with detail := s!"solver: {err}" }
  let result ←
    try
      Except.ok <$> solve session header settings encoded suffix base
    catch err =>
      pure (.error s!"solver: {err}")
  let stderr ← session.close (abort := result.toOption.all (·.verdict == .unknown))
  let timedOut ← session.timedOut.get
  let withStderr (detail : String) :=
    if stderr.isEmpty then detail else s!"{detail}; stderr: {stderr.take 1000}"
  -- A solver killed at its time limit stops answering; say why rather than what failed.
  let why (detail : String) :=
    match settings.timeout with
    | some secs => if timedOut then s!"solver: timed out after {secs} s" else detail
    | none => detail
  match result with
  | .ok outcome =>
      if outcome.verdict == .unknown then
        return { outcome with detail := withStderr (why outcome.detail) }
      return outcome
  | .error detail => return { base with detail := withStderr (why detail) }

/-- UNSAT is bounded. Report the second verdict even when relaxing the bounds yields unknown. -/
@[no_expose]
def run (header : Replay.Header) (suffix : Array Group) (settings : Settings := {})
    : IO Outcome := do
  let first ← runOnce header suffix settings false
  if first.verdict != .invalidBounded || settings.retry <= 1 then return first
  let relaxed ←
    runOnce header suffix
      {
        settings with
          Q := settings.Q * settings.retry, slack := settings.slack * settings.retry
      }
      true
  return {
    relaxed with
      detail := s!"{relaxed.detail} (first attempt: {first.detail})".trimAscii.toString,
      buildMs := first.buildMs + relaxed.buildMs,
      lowerMs := first.lowerMs + relaxed.lowerMs,
      solveMs := first.solveMs + relaxed.solveMs,
      certifyMs := first.certifyMs + relaxed.certifyMs,
      irNodes := first.irNodes + relaxed.irNodes,
      smtLines := first.smtLines + relaxed.smtLines,
      foldPoints := first.foldPoints + relaxed.foldPoints
  }

end Consensus.MidTrace.Gen
