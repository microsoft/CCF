module

public import PqIdentity.Model

public section

/-!
# Scenario DSL

A `Scenario` is a script over the global model `State`. `act` runs one `Model.step`; the other
verbs bundle a few steps. A disabled step or a false `expect` fails the script, naming the
current `beat`.
-/

namespace PqIdentity.Tests.ScenarioDsl

open PqIdentity.Model
open Consensus.Model.Node (Entry TransactionMetadata termAt)

structure Script where
  state : State
  beat : String := "setup"

abbrev Scenario := StateT Script IO

def abort {α : Type} (message : String) : Scenario α := do
  throw (IO.userError s!"[{(← get).beat}] {message}")

/-- Start the next beat of the story; it labels any later failure. -/
def beat (text : String) : Scenario Unit := modify ({ · with beat := text })

/-- Run one model action; fail if it is disabled. -/
def act (action : Action) : Scenario Unit := do
  match step (← get).state action with
  | some state => modify ({ · with state })
  | none => abort "action disabled"

def expect (message : String) (condition : State → Bool) : Scenario Unit := do
  unless condition (← get).state do
    abort message

def expectDisabled (message : String) (action : Action) : Scenario Unit :=
  expect message fun state => (step state action).isNone

/-- `target` pulls the key from `holder` over hybrid TLS, then receives it. -/
def gossip (holder target : NodeID) : Scenario Unit := do
  act (.pull target holder .hybrid)
  match (← get).state.messages.reverse.find?
          (fun m => m.source == holder && m.target == target) with
  | some message => act (.deliver message)
  | none => abort s!"no key message {holder} -> {target}"

/-- Primary appends a generic (even-`ReqID`) transaction. -/
def appTx (primary : NodeID) (reqId : Nat) (metadata : TransactionMetadata := {})
    : Scenario Unit :=
  act (.consensus (.local primary (.append [{ content := .transaction reqId metadata }])))

/-- Deliver the most recently queued consensus envelope from `source` to `target`. -/
def deliverLatest (source target : NodeID) : Scenario Unit := do
  match (← get).state.consensusNetwork.reverse.find?
          (fun e => e.source == source && e.target == target) with
  | some envelope => act (.consensus (.deliver envelope))
  | none => abort s!"no consensus message {source} -> {target}"

private def pending (source target : NodeID) : Scenario Nat := do
  return (← get).state.consensusNetwork.countP
    (fun e => e.source == source && e.target == target)

private def batchEnd (log : List Entry) (previous : Nat) : Nat :=
  let term := termAt log (previous + 1)
  previous + ((log.drop previous).takeWhile (·.term == term)).length

/-- AppendEntries round trips until `follower` matches `primary`'s log and commit index; with
`converge := false`, stop silently once `follower` refuses the entries or the round budget is
spent. -/
def replicate (primary follower : NodeID) (converge := true) : Scenario Unit := do
  for _ in [0:10] do
    let state := (← get).state
    let (some leader, some replica) := (nodeState state primary, nodeState state follower)
    | abort s!"unknown node {primary} or {follower}"
    if leader.consensus.matchIndex follower == leader.consensus.log.length
        && replica.consensus.commitIndex == leader.consensus.commitIndex then
      return
    let endIndex := batchEnd leader.consensus.log (leader.consensus.sentIndex follower)
    act (.consensus (.local primary (.sendEntries follower endIndex)))
    let responses ← pending follower primary
    if !converge then
      let some envelope :=
        (← get).state.consensusNetwork.reverse.find?
          (fun e => e.source == primary && e.target == follower)
      | abort s!"no consensus message {primary} -> {follower}"
      if (step (← get).state (.consensus (.deliver envelope))).isNone then return
    deliverLatest primary follower
    if (← pending follower primary) > responses then deliverLatest follower primary
  if converge then abort s!"replication {primary} -> {follower} did not converge"

/-- `primary` signs, then replicates to `followers` until all have committed the signature. Two
passes, so followers also learn the commit index that the first pass advanced. -/
def signAndCommit (primary : NodeID) (followers : List NodeID) : Scenario Unit := do
  act (.sign primary)
  for follower in followers ++ followers do
    replicate primary follower

private def isVote : Consensus.Model.Node.Message → Bool
  | .requestVoteRequest _ | .requestVoteResponse _ => true
  | .requestPreVoteRequest _ | .requestPreVoteResponse _ => true
  | _ => false

/-- `candidate`'s election timer fires; deliver (pre-)votes between it and `voters`. -/
def elect (candidate : NodeID) (voters : List NodeID) : Scenario Unit := do
  act (.consensus (.local candidate (.timeout .election)))
  for _ in [0:100] do
    let between (s t : NodeID) :=
      (s == candidate && t ∈ voters) || (s ∈ voters && t == candidate)
    match (← get).state.consensusNetwork.find?
            (fun e => isVote e.payload && between e.source e.target) with
    | some envelope => act (.consensus (.deliver envelope))
    | none => return
  abort s!"election of {candidate} did not settle"

/-- Run `scenario` from `initialState config`; failures are prefixed with `name`. -/
def runScenario (name : String) (config : Config) (scenario : Scenario Unit)
    : IO Unit := do
  try
    discard <| scenario.run { state := initialState config }
  catch error =>
    throw (IO.userError s!"{name}: {error}")

end PqIdentity.Tests.ScenarioDsl
