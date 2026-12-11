module

meta import PqIdentity.Tests.ScenarioDsl

public import PqIdentity.Tests.ScenarioDsl

public section

/-!
# Rollout scenarios

Each scenario is a fixed schedule; its `beat`s follow the README "Message flows" diagrams.
`act` runs one model action, while `gossip`, `signAndCommit` and `elect` bundle several (see
`ScenarioDsl`). `#eval run` executes them while this module elaborates,
so a failed `expect` fails the build. They check concrete schedules, not universal theorems.
-/

namespace PqIdentity.Tests.Scenarios

open PqIdentity.Model
open PqIdentity.Tests.ScenarioDsl

/-- Nodes 1-3 form the service, with 1 as primary; node 4 can join later. -/
private def config : Config :=
  { initialConfiguration := {1, 2, 3}, nodes := [1, 2, 3, 4] }

/-- The ML-DSA key that node 1 generates in `commitKey`, as (generator, nonce). -/
private def K : KeyId := (1, 0)

private def isPrimary (node : NodeID) (state : State) : Bool :=
  (nodeState state node).map (·.consensus.role) == some .primary

private def holdsK (node : NodeID) (state : State) : Bool := K ∈ nodeHeldKeys state node

private def lifecycleIs (node : NodeID) (lifecycle : Node.Lifecycle) (state : State)
    : Bool :=
  nodeLifecycle state node == some lifecycle

/-- `node` signs and serves under the joint identity, and has committed the activation. -/
private def usesJointK (node : NodeID) (state : State) : Bool :=
  nodeSigningIdentity state node == some (.joint K)
  && nodeServingIdentity state node == some (.joint K)
  && (committedView state node).phase == .active K

/-- Opening shared by every diagram: 1 commits the commitment and every node arms its timer. -/
private def commitment : Scenario Unit := do
  beat "1 signs and commits the genesis transaction"
  signAndCommit 1 [2, 3]
  beat "commitKey: 1 generates K in RAM and appends the commitment"
  act (.commitKey 1)
  expect "only 1 holds K" fun s => holdsK 1 s && !holdsK 2 s && !holdsK 3 s
  beat "1 replicates the commitment until it is globally committed"
  signAndCommit 1 [2, 3]
  beat "commitment globally committed: every node arms its rollout timer"
  for node in [1, 2, 3] do
    act (.startRolloutTimer node)

/-- Closing of a successful rollout. `writeActivation` is enabled only if `primary` holds K and
its timer has expired. -/
private def activate (primary : NodeID) (followers : List NodeID) : Scenario Unit := do
  beat s!"{primary} writes the activation and signs under the joint identity"
  act (.writeActivation primary)
  act (.updateSigningIdentity primary)
  signAndCommit primary followers
  beat "activation in local log: followers sign under the joint identity"
  for node in followers do
    act (.updateSigningIdentity node)
  beat "activation globally committed: every node serves under the joint identity"
  for node in primary :: followers do
    act (.applyCommittedActivation node)
  expect "primary and followers must sign and serve under the joint identity"
    fun s => (primary :: followers).all (usesJointK · s)

/-- README "Happy path" diagram. -/
private def happyPath : Scenario Unit := do
  commitment
  expectDisabled "keys must not be sent over classical TLS" (.pull 2 1 .classical)
  beat "aside: generic even-ReqID transactions still commit mid-rollout"
  appTx 1 2
  signAndCommit 1 [2, 3]
  beat "gossip over attested hybrid TLS: 2 pulls K from 1, then 3 pulls K from 2"
  gossip 1 2
  gossip 2 3
  beat "timers expire: every node holds K, so every node keeps running"
  for node in [1, 2, 3] do
    act (.rolloutTimeout node)
  expect "key holders must keep running on timeout"
    fun s => [1, 2, 3].all (lifecycleIs · .running s)
  expectDisabled "a follower must not write the activation" (.writeActivation 2)
  activate 1 [2, 3]
  beat "aside: the service keeps committing under the joint identity"
  appTx 1 4
  signAndCommit 1 [2, 3]
  expect "the service must keep committing under the joint identity"
    fun s =>
      (nodeState s 2).map (·.consensus.commitIndex)
      == (nodeState s 1).map (·.consensus.commitIndex)
  beat
    "join: 1 adds 4 to the configuration; 4 joins from 1's snapshot at index 0 and receives K"
  appTx 1 6 { configuration := some {1, 2, 3, 4} }
  act (.join 4 1 .hybrid 0)
  expect "a post-activation joiner must receive the key" (holdsK 4)

/-- Primary crash after gossip. Unlike `failureNeedsDR`, K reached 2 and 3 before 1 crashed;
that alone decides whether the new primary can activate. -/
private def primaryCrash : Scenario Unit := do
  commitment
  beat "gossip: 2 and 3 pull K from 1"
  gossip 1 2
  gossip 1 3
  beat "2 and 3 time out holding K, so keep running with expired timers"
  act (.rolloutTimeout 2)
  act (.rolloutTimeout 3)
  beat "1 crashes before writing the activation; 2 is elected"
  act (.crash 1)
  elect 2 [3]
  expect "2 must become primary" (isPrimary 2)
  expect "2 and 3 must still hold K" fun s => holdsK 2 s && holdsK 3 s
  activate 2 [3]

/-- README "DR path" diagram: 1 crashes before gossip, so K is lost with its RAM. -/
private def failureNeedsDR : Scenario Unit := do
  commitment
  beat "1 crashes before gossip, losing K; 2 is elected"
  act (.crash 1)
  elect 2 [3]
  expect "2 must become primary" (isPrimary 2)
  beat "no node holds K, so neither survivor can pull it from the other"
  expect "no node holds K" fun s => [1, 2, 3].all (!holdsK · s)
  expectDisabled "3 holds no key to serve to 2" (.pull 2 3 .hybrid)
  expectDisabled "2 holds no key to serve to 3" (.pull 3 2 .hybrid)
  beat "2 and 3 time out without K and shut down"
  act (.rolloutTimeout 2)
  act (.rolloutTimeout 3)
  expect "1 crashed and 2 and 3 shut down: no node runs, so the service needs DR"
    fun s => lifecycleIs 1 .crashed s && [2, 3].all (lifecycleIs · .shutdown s)

def run : IO Unit := do
  runScenario "happyPath" config happyPath
  runScenario "primaryCrash" config primaryCrash
  runScenario "failureNeedsDR" config failureNeedsDR
  IO.println "All rollout scenarios passed."

#eval run

end PqIdentity.Tests.Scenarios
