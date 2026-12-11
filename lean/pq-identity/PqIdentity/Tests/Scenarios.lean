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

/-- The ML-DSA key that node 1 generates in its first `commitKey`, as (generator, nonce). -/
private def K : KeyId := (1, 0)

/-- The key that node 2 generates in a governance retry. -/
private def K2 : KeyId := (2, 0)

private def isPrimary (node : NodeID) (state : State) : Bool :=
  (nodeState state node).map (·.consensus.role) == some .primary

private def holds (key : KeyId) (node : NodeID) (state : State) : Bool :=
  key ∈ nodeHeldKeys state node

/-- `node` signs and serves under `.joint key`, and has committed the activation. -/
private def usesJoint (key : KeyId) (node : NodeID) (state : State) : Bool :=
  nodeSigningIdentity state node == some (.joint key)
  && nodeServingIdentity state node == some (.joint key)
  && (committedView state node).phase == .active key

/-- Opening shared by every diagram: 1 generates K and commits the commitment. -/
private def commitment : Scenario Unit := do
  beat "1 signs and commits the genesis transaction"
  signAndCommit 1 [2, 3]
  beat "commitKey: 1 generates K in RAM and appends the commitment"
  act (.commitKey 1)
  expect "only 1 holds K" fun s => holds K 1 s && !holds K 2 s && !holds K 3 s
  beat "1 replicates the commitment until it is globally committed"
  signAndCommit 1 [2, 3]

/-- Each of `nodes` reports holding the distributing key to `primary`, which records an ack. -/
private def ackAll (primary : NodeID) (nodes : List NodeID) : Scenario Unit := do
  beat s!"acks: {nodes} report holding the key to primary {primary}"
  for node in nodes do
    act (.ack node primary)

/-- Closing of a successful rollout: unanimity is already reached in `primary`'s log. -/
private def activate (key : KeyId) (primary : NodeID) (followers : List NodeID)
    : Scenario Unit := do
  beat s!"every active member acked: {primary} writes the activation, signs joint"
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
    fun s => (primary :: followers).all (usesJoint key · s)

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
  ackAll 1 [1, 2]
  expectDisabled "activation waits for 3's ack" (.writeActivation 1)
  ackAll 1 [3]
  expectDisabled "a follower must not write the activation" (.writeActivation 2)
  activate K 1 [2, 3]
  expectDisabled "governance commitKey is a no-op once active" (.commitKey 1)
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
  expect "a post-activation joiner must receive the key" (holds K 4)

/-- Unanimity follows consensus membership: a node added mid-rollout must ack too. -/
private def reconfigurationDuringRollout : Scenario Unit := do
  commitment
  gossip 1 2
  gossip 1 3
  ackAll 1 [1, 2, 3]
  beat "governance adds 4 before the activation: 4 is now an active member"
  appTx 1 2 { configuration := some {1, 2, 3, 4} }
  signAndCommit 1 [2, 3]
  expectDisabled "activation waits for the new member's ack" (.writeActivation 1)
  beat "4 joins from 3's snapshot at index 0 and receives K with it"
  act (.join 4 3 .hybrid 0)
  signAndCommit 1 [2, 3, 4]
  ackAll 1 [4]
  activate K 1 [2, 3, 4]

/-- Primary crash after the acks are committed: they survive in the KV, so the new primary
activates without collecting them again. -/
private def primaryCrash : Scenario Unit := do
  commitment
  beat "gossip: 2 and 3 pull K from 1"
  gossip 1 2
  gossip 1 3
  ackAll 1 [1, 2, 3]
  signAndCommit 1 [2, 3]
  beat "1 crashes before writing the activation; 2 is elected"
  act (.crash 1)
  elect 2 [3]
  expect "2 must become primary" (isPrimary 2)
  activate K 2 [3]

/-- README "Retry path" diagram: 1 crashes before gossip, so K is lost with its RAM and the
rollout stalls until governance retries. -/
private def stallThenRetry : Scenario Unit := do
  commitment
  beat "1 crashes before gossip, losing K; 2 is elected"
  act (.crash 1)
  elect 2 [3]
  expect "2 must become primary" (isPrimary 2)
  beat "no node holds K: nothing to pull, ack or activate, so the rollout stalls"
  expect "no node holds K" fun s => [1, 2, 3].all (!holds K · s)
  expectDisabled "3 holds no key to serve to 2" (.pull 2 3 .hybrid)
  expectDisabled "2 cannot ack K" (.ack 2 2)
  expectDisabled "2 cannot activate" (.writeActivation 2)
  expect "2 and 3 keep running"
    fun s =>
      [2, 3].all (nodeLifecycle s · == some .running)
  beat "governance retry: 2 generates K2; the new commitment wipes K's state"
  act (.commitKey 2)
  signAndCommit 2 [3]
  gossip 2 3
  ackAll 2 [2, 3]
  expectDisabled "crashed member 1 has not acked K2" (.writeActivation 2)
  beat "governance removes crashed node 1 from the configuration"
  appTx 2 2 { configuration := some {2, 3} }
  signAndCommit 2 [3]
  activate K2 2 [3]

private def commitIndexOf (node : NodeID) (state : State) : Nat :=
  ((nodeState state node).map (·.consensus.commitIndex)).getD 0

/-- Rollback route: 4 joins before activation through a node without K, its membership is
rolled back, and governance re-adds it after activation without a new join. 4 is then a
member without K, and a configuration dropping every holder needs only 4's acknowledgement
from the new configuration. -/
private def rollbackReAdd : Scenario Unit := do
  commitment
  beat "1 appends an unsigned configuration adding 4 and replicates it only to 2"
  appTx 1 2 { configuration := some {1, 2, 3, 4} }
  replicate 1 2
  beat "4 joins through 2, which has not pulled K"
  act (.join 4 2 .hybrid 0)
  expect "4 runs without K" fun s => nodeLifecycle s 4 == some .running && !holds K 4 s
  beat "3 is elected with 2's vote and truncates the unsigned configuration"
  elect 3 [2]
  expect "3 must become primary" (isPrimary 3)
  act (.sign 3)
  replicate 3 1
  replicate 3 2
  replicate 3 1
  replicate 3 2
  beat "2 and 3 pull K from 1; unanimity over {1, 2, 3}; activation commits"
  gossip 1 2
  gossip 1 3
  ackAll 3 [1, 2, 3]
  activate K 3 [1, 2]
  beat "governance re-adds 4, which is already running; 4 refuses the entries"
  appTx 3 6 { configuration := some {1, 2, 3, 4} }
  replicate 3 4 (converge := false)
  signAndCommit 3 [1, 2]
  expect "4 is a member without K" fun s => !holds K 4 s
  beat "governance appends a configuration of only 4; it stalls while 4 lacks K"
  appTx 3 8 { configuration := some {4} }
  act (.sign 3)
  let before := commitIndexOf 3 (← get).state
  for node in [1, 2, 1, 2] do
    replicate 3 node
  replicate 3 4 (converge := false)
  expect "the configuration dropping every holder does not commit"
    fun s => commitIndexOf 3 s == before
  beat "4 pulls K from 3, then accepts the entries; the configuration commits"
  gossip 3 4
  replicate 3 4
  expect "commit advances with 4 holding K"
    fun s => commitIndexOf 3 s > before && holds K 4 s

def run : IO Unit := do
  runScenario "happyPath" config happyPath
  runScenario "reconfigurationDuringRollout" config reconfigurationDuringRollout
  runScenario "primaryCrash" config primaryCrash
  runScenario "stallThenRetry" config stallThenRetry
  runScenario "rollbackReAdd" config rollbackReAdd
  IO.println "All rollout scenarios passed."

#eval run

end PqIdentity.Tests.Scenarios
