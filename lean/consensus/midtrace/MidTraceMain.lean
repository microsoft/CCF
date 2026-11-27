module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import Consensus.Replay.Groups
public import MidTrace.Cut
public import MidTrace.GenDriver
public import MidTrace.Properties.Certificate
public import MidTrace.StateJson

@[expose] public section

open Lean (Json toJson fromJson?)
open Consensus Consensus.MidTrace

private def usage :=
  "usage:
  consensus-midtrace check [OPTIONS] TRACE.msgpack
  consensus-midtrace replay-from [SLICE] [--invariant on|off] [--bootstrap NODE]
    [--node NODE] STATE.json TRACE.msgpack
  consensus-midtrace true-state TRACE.msgpack N
SLICE:
  --from-cut [--lenient]  --cut N  --tail K  --head K
OPTIONS (check):
  --solver PATH  --timeout N  --Q N  --slack N  --retry N  --backbone N
  --gaps literal|uniform|off  --invariant on|off  --reuse on|off  --no-refine
  --bootstrap NODE  --node NODE  --dump PATH  --ir-dump PATH  --dump-witness PATH  --json
EXIT CODES (check):
  0 validCertified  1 invalidBounded  2 usage or input error  3 unknown"

private structure Options where
  settings : Gen.Settings := {}
  fromCut : Bool := false
  lenient : Bool := false
  cut : Option Nat := none
  tail : Option Nat := none
  head : Option Nat := none
  bootstrap : List String := []
  nodes : List String := []
  json : Bool := false
  witness : Option String := none
  paths : Array String := #[]

private def number (s : String) :=
  s.toNat?.elim (Except.error s!"expected a natural number, got '{s}'") Except.ok

private def toggle : String → Except String Bool
  | "on" => .ok true
  | "off" => .ok false
  | s => .error s!"expected on or off, got '{s}'"

/-- Options of `check`, or of `replay-from` if not `check`. -/
private def parse (check : Bool) (args : List String) (o : Options := {})
    : Except String Options := do
  let s := o.settings
  match args with
  | [] =>
      if o.lenient && !o.fromCut then throw "--lenient requires --from-cut"
      return o
  | "--from-cut" :: rest => parse check rest { o with fromCut := true }
  | "--lenient" :: rest => parse check rest { o with lenient := true }
  | "--cut" :: value :: rest => parse check rest { o with cut := some (← number value) }
  | "--tail" :: value :: rest => parse check rest { o with tail := some (← number value) }
  | "--head" :: value :: rest => parse check rest { o with head := some (← number value) }
  | "--invariant" :: value :: rest =>
      parse check rest { o with settings.invariant := ← toggle value }
  | "--bootstrap" :: node :: rest =>
      parse check rest { o with bootstrap := o.bootstrap ++ [node] }
  | "--node" :: node :: rest =>
      parse check rest { o with nodes := o.nodes ++ [node] }
  | "--json" :: rest =>
      if check then parse check rest { o with json := true } else throw usage
  | "--no-refine" :: rest =>
      if check then parse check rest { o with settings.refine := false } else throw usage
  | key :: value :: rest =>
      if !key.startsWith "--" then
        return ← parse check (value :: rest) { o with paths := o.paths.push key }
      unless check do
        throw s!"unknown option {key}"
      if key == "--dump-witness" then
        return ← parse check rest { o with witness := some value }
      let settings ←
        match key with
        | "--solver" => pure { s with solver := value }
        | "--timeout" => do
            let secs ← number value
            pure { s with timeout := if secs == 0 then none else some secs }
        | "--Q" => do pure { s with Q := ← number value }
        | "--slack" => do pure { s with slack := ← number value }
        | "--retry" => do pure { s with retry := ← number value }
        | "--backbone" => do pure { s with backbone := ← number value }
        | "--gaps" =>
            match value with
            | "literal" => pure { s with gaps := some .literal }
            | "uniform" => pure { s with gaps := some .uniform }
            | "off" => pure { s with gaps := none }
            | _ => throw "expected --gaps literal, uniform or off"
        | "--reuse" => do pure { s with reuse := ← toggle value }
        | "--dump" => pure { s with dump := some value }
        | "--ir-dump" => pure { s with irDump := some value }
        | _ => throw s!"unknown option {key}"
      parse check rest { o with settings }
  | [path] =>
      if path.startsWith "--" then throw s!"invalid or incomplete option {path}"
      parse check [] { o with paths := o.paths.push path }

/-- The declared nodes must be nonempty, named, distinct and sorted. -/
private def validateHeader (header : Replay.Header) : Except String Unit := do
  let declared := header.declared
  if declared.isEmpty then throw "empty capture: no declared nodes"
  unless declared.all (!·.isEmpty) do
    throw "blank node name in capture"
  unless declared.eraseDups == declared do
    throw "declared nodes must be distinct"
  unless declared == declared.mergeSort do
    throw "declared nodes must be sorted lexically"

/--
Read and reduce a trace. With `fromCut` there need be no bootstrap; with `lenient` too,
each node's leading events before its first group head and any events from its first
ungrouped one, such as a group the capture truncates, are dropped and reported.
-/
private def reduceTrace (path : String) (fromCut := false) (lenient := false)
    (extraNames : List String := [])
    : IO Replay.Reduced := do
  if extraNames.any (·.isEmpty) then
    throw (IO.userError "blank node name in options")
  let records ← IO.ofExcept (← Replay.readLog path)
  let (streams, names) ←
    IO.ofExcept (Replay.prepareEvents records (includePacketPeers := fromCut))
  if names.isEmpty then
    throw (IO.userError "empty capture: no declared nodes")
  let declared := (names ++ extraNames).mergeSort.eraseDups
  let r ←
    if fromCut && lenient then
      let trimmed := streams.map Replay.trimLeadingToGroupHead
      let r ←
        IO.ofExcept
          (Replay.reduce (trimmed.map (·.1)) declared (lenient := true)
            (requireBootstrap := false))
      for ((stream, events, leading), (total, consumed))
          in (streams.zip trimmed).zip r.events do
        let some first := stream[0]? | continue
        if leading > 0 then
          IO.eprintln s!"lenient: node '{first.node}': dropped {leading} leading events"
        if consumed < total then
          let location := events[consumed]!.record.location
          IO.eprintln
            s!"lenient: node '{first.node}': dropped {total - consumed} trailing events from {location}"
      pure r
    else
      IO.ofExcept (Replay.reduce streams declared (requireBootstrap := !fromCut))
  IO.ofExcept (validateHeader r.header)
  return r

/-- Reduce, schedule or causally order, and slice a trace into groups for mid-trace checks. -/
private def loadGroups (path : String) (o : Options) (extraNames : List String := [])
    : IO (Replay.Header × Array Replay.Group) := do
  let r ← reduceTrace path o.fromCut o.lenient (o.bootstrap ++ o.nodes ++ extraNames)
  let mut groups ←
    if o.fromCut then
      pure (orderGroups r.queues)
    else
      IO.ofExcept (scheduleGroups r.header r.queues)
  if let some n := o.cut then
    if n > groups.size then
      throw (IO.userError s!"cut {n} exceeds {groups.size} groups")
    groups := groups.extract n groups.size
  if let some k := o.tail then
    groups := groups.extract (groups.size - k) groups.size
  if let some k := o.head then
    groups := groups.extract 0 (min k groups.size)
  if groups.isEmpty then
    throw (IO.userError "empty input: no groups")
  let bootstrapIds ← IO.ofExcept (o.bootstrap.mapM r.header.nodeId)
  return ({ r.header with bootstrap := CCF.Finset.ofList bootstrapIds }, groups)

private def name : Verdict → String
  | .validCertified => "validCertified"
  | .invalidBounded => "invalidBounded"
  | .unknown => "unknown"

private def resultJson (r : Gen.Outcome) (o : Options) (header : Replay.Header)
    (groups : Nat)
    : Json :=
  Json.mkObj
    [
      ("schemaVersion", toJson 2),
      ("verdict", toJson (name r.verdict)),
      ("certified", toJson (r.verdict == .validCertified)),
      ("detail", toJson r.detail),
      ("assumptions", toJson r.assumptions),
      ("groups", toJson groups),
      ("declaredNodes", toJson header.declared),
      ("bootstrap", toJson o.bootstrap.mergeSort.eraseDups),
      ("solver", toJson o.settings.solver),
      (
        "timings",
        Json.mkObj
          [
            ("buildMs", toJson r.buildMs),
            ("lowerMs", toJson r.lowerMs),
            ("probeMs", toJson r.probeMs),
            ("solveMs", toJson r.solveMs),
            ("certifyMs", toJson r.certifyMs)
          ]
      ),
      (
        "stats",
        Json.mkObj
          [
            ("irNodes", toJson r.irNodes),
            ("smtLines", toJson r.smtLines),
            ("probes", toJson r.probes),
            ("pinned", toJson r.pinned),
            ("gapProbed", toJson r.gapProbed),
            ("gapEnumerated", toJson r.gapEnumerated),
            ("foldPoints", toJson r.foldPoints),
            ("foldReused", toJson r.foldReused),
            ("scansSeeded", toJson r.scansSeeded)
          ]
      )
    ]

/-- Write `text` to `path` through a temporary file, so `path` is never partly written. -/
private def writeAtomically (path text : String) : IO Unit := do
  let tmp := path ++ ".tmp"
  IO.FS.writeFile tmp text
  IO.FS.rename tmp path

/--
Write a certified witness. Otherwise, write nothing and remove any earlier file at `path`,
so that a caller cannot mistake it for this run's witness.
-/
private def dumpWitness (path : String) (header : Replay.Header) (result : Gen.Outcome)
    : IO Unit := do
  if result.verdict == .validCertified then
    if let some s := result.witness then
      return ← writeAtomically path ((encodeState header s).compress ++ "\n")
  if ← System.FilePath.pathExists path then IO.FS.removeFile path
  IO.eprintln s!"no witness written to {path}: verdict {name result.verdict}"

@[no_expose]
def main (args : List String) : IO UInt32 := do
  try
    match args with
    | ["true-state", path, k] =>
        let r ← reduceTrace path
        let some cut := k.toNat? | throw
                                    (IO.userError
                                      s!"expected a natural number, got '{k}'")
        let groups ← IO.ofExcept (scheduleGroups r.header r.queues)
        if cut > groups.size then
          throw (IO.userError s!"cut {cut} exceeds {groups.size} groups")
        let atCut ←
          IO.ofExcept
            (Replay.replayFrom r.header { state := r.header.initial }
              (groups.extract 0 cut))
        IO.println (encodeState r.header atCut.state).compress
        return 0
    | "replay-from" :: rest =>
        let o ← IO.ofExcept (parse false rest)
        let #[state, path] := o.paths | throw (IO.userError usage)
        let json ← IO.ofExcept (Json.parse (← IO.FS.readFile state))
        let snapshot : StateJson.Snapshot ← IO.ofExcept (fromJson? json)
        let (header, groups) ← loadGroups path o snapshot.declared
        let s ← IO.ofExcept (decodeState header json)
        discard <| IO.ofExcept (Properties.certify header o.settings.invariant s groups)
        IO.println s!"ok: {groups.size} groups"
        return 0
    | "check" :: rest =>
        let o ← IO.ofExcept (parse true rest)
        let #[path] := o.paths | throw (IO.userError usage)
        if let some file := o.witness then
          if ← System.FilePath.pathExists file then IO.FS.removeFile file
        let (header, groups) ← loadGroups path o
        let result ← Gen.run header groups o.settings
        if let some file := o.witness then dumpWitness file header result
        if o.json then
          IO.println (resultJson result o header groups.size).compress
        else
          IO.println
            s!"{name result.verdict}: {groups.size} groups; {result.detail} assumptions={(toJson result.assumptions).compress}"
        match result.verdict with
        | .validCertified => return 0
        | .invalidBounded => return 1
        | .unknown => return 3
    | _ => IO.eprintln usage; return 2
  catch e =>
    IO.eprintln (toString e); return 2
