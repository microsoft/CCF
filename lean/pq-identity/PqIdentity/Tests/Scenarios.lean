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

private def singletonConfig : Config :=
  { initialConfiguration := {1}, nodes := [1, 2] }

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

/-- Counterexample to checking running majorities only in running nodes' logs.
The only possible message exchange ends at the crashed primary, so nothing can
supply a signed log to the joiner. -/
private def strandedEmptyJoiner : Scenario Unit := do
  beat "1 bootstraps the service as its sole member"
  act (.sign 1)
  beat "1 adds 2 speculatively, and 2 initializes from an empty snapshot"
  appTx 1 2 { configuration := some {1, 2} }
  act (.join 2 1 .hybrid 0)
  beat "1 crashes before replicating any log entries to 2"
  act (.crash 1)
  expect "the crashed node still witnesses Bootstrapped"
    fun s =>
      nodeLifecycle s 1 == some .crashed && commitIndexOf 1 s > 0
  expect "all logged configurations name configured nodes"
    fun s =>
      s.nodes.all
        fun (_, ns) =>
          (Consensus.Model.Node.configurationHistory ns.consensus.log).all
            fun c =>
              c.nodes.sort.all fun n => (nodeState s n).isSome
  expect "the old quorum check holds vacuously at the only running node"
    fun s =>
      (nodeState s 2).any
        fun ns =>
          ns.lifecycle == .running
          && ns.consensus.log.isEmpty
          && ns.consensus.activeConfigurations.isEmpty
  expect "the crashed node's active singleton fails the strengthened quorum check"
    fun s =>
      (nodeState s 1).any
        fun ns =>
          ns.consensus.activeConfigurations.any
            fun c =>
              c.nodes == {1}
  beat "the only queued consensus message is a heartbeat, not a source of log entries"
  let [heartbeat] := (← get).state.consensusNetwork
  | abort "expected only the new-peer heartbeat"
  let .appendEntriesRequest request := heartbeat.payload
  | abort "expected AppendEntries"
  expect "there are no queued log entries or private keys"
    fun s =>
      heartbeat.target == 2 && request.entries.isEmpty && s.messages.isEmpty
  act (.consensus (.deliver heartbeat))
  let [reply] := (← get).state.consensusNetwork
  | abort "expected only the joiner's reply"
  expectDisabled "the crashed node cannot receive the reply" (.consensus (.deliver reply))
  expect "the joiner's log stays empty"
    fun s =>
      (nodeState s 2).any (·.consensus.log.isEmpty)
  expectDisabled "the empty joiner cannot start an election"
    (.consensus (.local 2 (.timeout .election)))
  expectDisabled "the empty joiner cannot sign" (.sign 2)
  expectDisabled "the empty joiner cannot start a rollout" (.commitKey 2)

/-- A signed suffix still needs node 2 for commit after its speculative removal.
Node 2 remains eligible to pull the key until the removal commits. -/
private def signedRemovalBlocksPull : Scenario Unit := do
  beat "2 joins before rollout; 1 re-elects itself and rolls back 2's unsigned addition"
  act (.sign 1)
  let genesis := commitIndexOf 1 (← get).state
  appTx 1 2 { configuration := some {1, 2} }
  act (.join 2 1 .hybrid genesis)
  act (.consensus (.local 1 (.timeout .checkQuorum)))
  elect 1 []
  beat "1 commits and activates K in the singleton configuration"
  act (.commitKey 1)
  act (.sign 1)
  let distributing := commitIndexOf 1 (← get).state
  ackAll 1 [1]
  activate K 1 []
  let active := commitIndexOf 1 (← get).state
  beat "1 re-adds 2, then removes 2 in the same signed but uncommitted suffix"
  appTx 1 4 { configuration := some {1, 2} }
  appTx 1 6 { configuration := some {1} }
  act (.sign 1)
  expect "all logged configurations consist of running nodes"
    fun s =>
      s.nodes.all
        fun (_, ns) =>
          (Consensus.Model.Node.configurationHistory ns.consensus.log).all
            fun c =>
              decide c.nodes.Nonempty
              && c.nodes.sort.all (nodeLifecycle s · == some .running)
  expect "1 still needs 2 even though 2 is absent from the latest configuration"
    fun s =>
      (nodeState s 1).any (fun ns => decide (2 ∈ ns.consensus.activeMembers))
      && !(decide (2 ∈ (speculativeView s 1).trusted))
      && commitIndexOf 1 s == active
  beat "2 accepts entries through the commitment, but cannot yet accept activation"
  deliverLatest 1 2
  deliverLatest 2 1
  act (.consensus (.local 1 (.sendEntries 2 distributing)))
  deliverLatest 1 2
  deliverLatest 2 1
  expect "2 knows which key to request but does not hold it"
    fun s =>
      (committedView s 2).phase == .distributing K && !holds K 2 s && s.messages.isEmpty
  let endIndex := ((nodeState (← get).state 1).map (·.consensus.log.length)).getD 0
  act (.consensus (.local 1 (.sendEntries 2 endIndex)))
  let some envelope := (← get).state.consensusNetwork.getLast?
  | abort "expected AppendEntries through the signed configurations"
  expectDisabled "2 refuses the entries containing activation"
    (.consensus (.deliver envelope))
  expectDisabled "governance cannot revoke 2's attestation while 2 is still needed"
    (.setAttestationPolicy 1 {1})
  beat "2 pulls K while it is still needed, then acknowledges the signed removal"
  gossip 1 2
  act (.consensus (.deliver envelope))
  deliverLatest 2 1
  expect "the removal commits and 2 is no longer an active member"
    fun s =>
      holds K 2 s
      && commitIndexOf 1 s == endIndex
      && (nodeState s 1).any (fun ns => decide (2 ∉ ns.consensus.activeMembers))
  expect "the responder denies key release after removal commits"
    fun s =>
      (nodeState s 1).any (fun ns => (Node.servePull s.rolloutTxs 1 ns 2 .hybrid).isNone)

/-- Whether a node is running and its own log lets it stand for election, mirroring
`Properties.QuorumLive`. -/
private def liveIn (s : State) (n : NodeID) : Bool :=
  match nodeState s n with
  | some ns =>
      ns.lifecycle == .running
      && decide
          (n ∈ ns.consensus.signedActiveMembers
            ∨ n ∈ ns.consensus.retirementCompletedNodes)
      && !decide (ns.consensus.isRetiredCommitted n)
  | none => false

/-- Running majorities do not guarantee an election: the newest signature can be stranded
on a learner that cannot campaign but can veto a candidate in another signed configuration.
`replacement` is the configuration 1 signs before stepping down; it must contain 4. -/
private def learnerBlocksElection (replacement : CCF.Finset NodeID) : Scenario Unit := do
  commitment
  let commonCommit := commitIndexOf 1 (← get).state
  beat "1 signs a replacement configuration containing 4, then steps down"
  appTx 1 2 { configuration := some replacement }
  act (.join 4 1 .hybrid 0)
  act (.sign 1)
  act (.consensus (.local 1 (.timeout .checkQuorum)))
  beat "2 and 3 elect 2 without seeing the signed replacement"
  elect 2 [3]
  expect "2 became primary using the original configuration" (isPrimary 2)
  beat "2 signs in the new term, then speculatively adds 4 without signing its addition"
  act (.sign 2)
  let newerSignature := ((nodeState (← get).state 2).map (·.consensus.log.length)).getD 0
  appTx 2 4 { configuration := some {1, 2, 3, 4} }
  beat "4 receives the newer signature but not its own membership entry"
  deliverLatest 2 4
  deliverLatest 4 2
  act (.consensus (.local 2 (.sendEntries 4 commonCommit)))
  deliverLatest 2 4
  deliverLatest 4 2
  act (.consensus (.local 2 (.sendEntries 4 newerSignature)))
  deliverLatest 2 4
  beat "2 crashes before either reconfiguration commits"
  act (.crash 2)
  expect "every active configuration still has a running majority"
    fun s =>
      s.nodes.any (fun (_, ns) => ns.lifecycle == .running)
      && s.nodes.all
          (fun (_, ns) =>
            ns.consensus.activeConfigurations.all
              fun c =>
                decide
                  (c.nodes.card
                    < 2
                      * (c.nodes.filter fun n => nodeLifecycle s n = some .running).card))
  expect "but 1's signed replacement lacks a live majority, because 4 cannot stand"
    fun s =>
      !liveIn s 4
      && (nodeState s 1).any
          fun ns =>
            ns.consensus.signedActiveConfigurations.any
              fun c =>
                c.nodes == replacement
                && !decide (c.nodes.card < 2 * (c.nodes.filter fun n => liveIn s n).card)
  expect "bootstrapping and the commitment remain committed on all survivors"
    fun s =>
      commonCommit > 0
      && [1, 3, 4].all
          fun n =>
            commitIndexOf n s == commonCommit
            && (committedView s n).phase == .distributing K
  expect "all logged configuration members are configured in the model"
    fun s =>
      s.nodes.all
        fun (_, ns) =>
          (Consensus.Model.Node.configurationHistory ns.consensus.log).all
            fun c =>
              c.nodes.sort.all fun n => (nodeState s n).isSome
  expect "queued traffic cannot extend the logs, commit more entries, or supply a vote"
    fun s =>
      s.consensusNetwork.all
        fun envelope =>
          match envelope.payload with
          | .appendEntriesRequest req =>
              req.entries.isEmpty && req.primaryCommit <= commonCommit
          | .requestVoteResponse response => !response.voteGranted
          | _ => true
  let s := (← get).state
  let some one := (nodeState s 1).map (·.consensus) | abort "missing node 1"
  let some three := (nodeState s 3).map (·.consensus) | abort "missing node 3"
  let some four := (nodeState s 4).map (·.consensus) | abort "missing node 4"
  expect "survivors are followers without any accumulated votes"
    fun _ =>
      [one, three, four].all
        fun ns =>
          ns.role == .follower && ns.votesGranted == ∅ && ns.preVotesGranted == ∅
  expect "1 requires 4's vote, but 4 has a strictly fresher signed log"
    fun _ =>
      one.signedActiveConfigurations.any (fun c => c.nodes == replacement)
      && !(decide
            (Consensus.Model.Node.voteLogUpToDate four
              (Consensus.Model.Node.makeRequestVoteRequest one)))
  expect "3 requires 1's vote, but 1 has a strictly fresher signed log"
    fun _ =>
      three.signedActiveConfigurations.any (fun c => c.nodes == {1, 2, 3})
      && !(decide
            (Consensus.Model.Node.voteLogUpToDate one
              (Consensus.Model.Node.makeRequestVoteRequest three)))
  expect "4 cannot run for election because its own membership was not replicated"
    fun _ => !(decide (4 ∈ four.signedActiveMembers ∨ 4 ∈ four.retirementCompletedNodes))
  beat "none of the survivors can establish a primary even after trying each candidate"
  for _ in [0:2] do
    elect 1 [3, 4]
    elect 3 [1, 4]
  expectDisabled "the learner still cannot start an election"
    (.consensus (.local 4 (.timeout .election)))
  expect "no running primary can retry the rollout"
    fun state => [1, 3, 4].all fun n => !(isPrimary n state)

def run : IO Unit := do
  runScenario "happyPath" config happyPath
  runScenario "reconfigurationDuringRollout" config reconfigurationDuringRollout
  runScenario "primaryCrash" config primaryCrash
  runScenario "stallThenRetry" config stallThenRetry
  runScenario "rollbackReAdd" config rollbackReAdd
  runScenario "strandedEmptyJoiner" singletonConfig strandedEmptyJoiner
  runScenario "signedRemovalBlocksPull" singletonConfig signedRemovalBlocksPull
  runScenario "learnerBlocksElection" config (learnerBlocksElection {4})
  runScenario "learnerBlocksElectionFull" config (learnerBlocksElection {1, 2, 3, 4})
  IO.println "All rollout scenarios passed."

#eval run

end PqIdentity.Tests.Scenarios
