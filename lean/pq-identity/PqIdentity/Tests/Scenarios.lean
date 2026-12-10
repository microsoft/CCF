module

meta import PqIdentity.Model

public import PqIdentity.Model

public section

/-!
# Rollout scenarios

Fixed scripted schedules executed via `#eval run` during module elaboration; any failed
assertion fails the build. These check concrete behaviours (not universal theorems):
- happy path: commitment, gossip, timeouts, activation, joint signing and serving;
- the original primary crashes after the followers' timers expired, and a new primary
  holding the key writes the activation;
- failure path: the key never spreads, keyless followers shut down on timeout, and the
  activation cannot commit, so the service needs disaster recovery.
-/

namespace PqIdentity.Tests.Scenarios

open PqIdentity.Model
open PqIdentity.Model.Node (KeyExchangeGroup Lifecycle Message NodeState)
open Consensus.Model.Node (Entry Input Role TransactionMetadata termAt)

/-- Scripted helper steps (`del` delivers the newest matching envelope; `sync` and `votes`
are bounded helper loops, not single protocol actions). -/
private inductive Step where
  | act (action : Action)
  | input (node : NodeID) (input : Input)
  | del (source target : NodeID)
  | sync (primary follower : NodeID)
  | votes (candidate : NodeID) (voters : List NodeID)

private def latestDelivery (state : State) (source target : NodeID) : Option Action :=
  (state.consensusNetwork.reverse.find?
    fun envelope => envelope.source == source && envelope.target == target).map
    fun envelope => .consensus (.deliver envelope)

private def pending (state : State) (source target : NodeID) : Nat :=
  state.consensusNetwork.countP
    fun envelope => envelope.source == source && envelope.target == target

private def isVote : Consensus.Model.Node.Message -> Bool
  | .requestVoteRequest _ | .requestVoteResponse _ => true
  | .requestPreVoteRequest _ | .requestPreVoteResponse _ => true
  | _ => false

private def batchEnd (log : List Entry) (previous : Nat) : Nat :=
  let term := termAt log (previous + 1)
  previous + ((log.drop previous).takeWhile (·.term == term)).length

private def syncLoop (primary follower : NodeID) : Nat -> State -> Option State
  | 0, _ => none
  | fuel + 1, state => do
      let leader <- nodeState state primary
      let replica <- nodeState state follower
      if leader.consensus.matchIndex follower == leader.consensus.log.length
          && replica.consensus.commitIndex == leader.consensus.commitIndex then
        some state
      else
        let endIndex :=
          batchEnd leader.consensus.log (leader.consensus.sentIndex follower)
        let state <- step state
                      (.consensus (.local primary (.sendEntries follower endIndex)))
        let responses := pending state follower primary
        let deliverReq <- latestDelivery state primary follower
        let state <- step state deliverReq
        let state <-  if pending state follower primary > responses then do
                        let deliverResp <- latestDelivery state follower primary
                        step state deliverResp
                      else
                        some state
        syncLoop primary follower fuel state

private def votesLoop (candidate : NodeID) (voters : List NodeID)
    : Nat -> State -> Option State
  | 0, _ => none
  | fuel + 1, state =>
      let between (source target : NodeID) :=
        (source == candidate && voters.contains target)
        || (voters.contains source && target == candidate)
      match state.consensusNetwork.find?
              fun envelope =>
                isVote envelope.payload && between envelope.source envelope.target with
      | none => some state
      | some envelope => do
          let state <- step state (.consensus (.deliver envelope))
          votesLoop candidate voters fuel state

private def runStep (state : State) : Step -> Option State
  | .act action => step state action
  | .input node nodeInput => step state (.consensus (.local node nodeInput))
  | .del source target => (latestDelivery state source target).bind (step state)
  | .sync primary follower => syncLoop primary follower 10 state
  | .votes candidate voters => votesLoop candidate voters 100 state

private def check (condition : Bool) (message : String) : IO Unit :=
  unless condition do throw (IO.userError message)

private def runSteps (name : String) (state : State) (steps : List Step) : IO State :=
  steps.zipIdx.foldlM
    (fun state (s, index) =>
      match runStep state s with
      | some next => pure next
      | none =>
          throw
            (IO.userError s!"{name}: step {index + 1} disabled or helper fuel exhausted"))
    state

private def assertDisabled (state : State) (action : Action) (message : String)
    : IO Unit :=
  check ((step state action).isNone) message

private def role (state : State) (node : NodeID) : Option Role :=
  (nodeState state node).map (·.consensus.role)

private def threeNodeConfig : Config :=
  { initialConfiguration := {1, 2, 3}, nodes := [1, 2, 3, 4] }

private def commitAll (primary : NodeID) (followers : List NodeID) : List Step :=
  (followers ++ followers).map (.sync primary ·)

private def bootstrap (followers : List NodeID) : List Step :=
  .act (.sign 1) :: commitAll 1 followers

private def appendExternal (primary : NodeID) (reqId : Nat)
    (metadata : TransactionMetadata := {})
    : Step :=
  .input primary (.append [{ content := .transaction reqId metadata }])

private def commitActions (primary : NodeID) (actions : List Step)
    (followers : List NodeID)
    : List Step :=
  actions ++ .act (.sign primary) :: commitAll primary followers

private def distribute (holder : NodeID) (targets : List NodeID) (key : KeyId)
    : List Step :=
  targets.flatMap
    fun target =>
      [.act (.pull target holder .hybrid), .act (.deliver ⟨holder, target, key, .hybrid⟩)]

/-- Commit the governance commitment on primary 1 and arm every node's timer. -/
private def committedRollout (nodes : List NodeID) : List Step :=
  bootstrap (nodes.erase 1)
  ++ commitActions 1 [.act (.commitKey 1)] (nodes.erase 1)
  ++ nodes.map (.act <| .startRolloutTimer ·)

/-- `primary` writes the activation, signs under the joint identity, and commits it; then
every node adopts the joint identity for signing and serving. -/
private def activate (primary : NodeID) (nodes : List NodeID) : List Step :=
  [
    .act (.writeActivation primary),
    .act (.updateSigningIdentity primary),
    .act (.sign primary)
  ]
  ++ commitAll primary (nodes.erase primary)
  ++ (nodes.erase primary).map (.act <| .updateSigningIdentity ·)
  ++ nodes.map (.act <| .applyCommittedActivation ·)

private def campaign (candidate : NodeID) (voters : List NodeID) : List Step :=
  [.input candidate (.timeout .election), .votes candidate voters]

private def allJoint (state : State) (nodes : List NodeID) (key : KeyId) : Bool :=
  nodes.all
    fun node =>
      nodeSigningIdentity state node == some (.joint key)
      && nodeServingIdentity state node == some (.joint key)
      && (committedView state node).phase == .active key

private def happyPath : IO Unit := do
  let nodes := [1, 2, 3]
  let state <- runSteps "happy/commit" (initialState threeNodeConfig)
                (committedRollout nodes)
  assertDisabled state (.pull 2 1 .classical) "keys must not be sent over classical TLS"
  -- Generic even-`ReqID` transactions still commit mid-rollout.
  let state <- runSteps "happy/app-tx" state (commitActions 1 [appendExternal 1 2] [2, 3])
  let state <- runSteps "happy/gossip" state
                (distribute 1 [2] (1, 0) ++ distribute 2 [3] (1, 0))
  let state <- runSteps "happy/timeouts" state (nodes.map (.act <| .rolloutTimeout ·))
  check (nodes.all (nodeLifecycle state · == some .running))
    "key holders must keep running on timeout"
  assertDisabled state (.writeActivation 2) "a follower must not write the activation"
  let state <- runSteps "happy/activate" state (activate 1 nodes)
  check (allJoint state nodes (1, 0))
    "all nodes must sign and serve under the joint identity"
  let state <- runSteps "happy/steady" state (commitActions 1 [appendExternal 1 4] [2, 3])
  check
    ((nodeState state 2).map (·.consensus.commitIndex)
      == (nodeState state 1).map (·.consensus.commitIndex))
    "the service must keep committing under the joint identity"
  -- Node 4 joins after activation and receives the key with the snapshot.
  let state <- runSteps "happy/join" state
                [
                  appendExternal 1 6 { configuration := some {1, 2, 3, 4} },
                  .act (.join 4 1 .hybrid 0)
                ]
  check ((1, 0) ∈ nodeHeldKeys state 4) "a post-activation joiner must receive the key"

private def primaryCrash : IO Unit := do
  let state <- runSteps "crash/setup" (initialState threeNodeConfig)
                (committedRollout [1, 2, 3]
                  ++ distribute 1 [2, 3] (1, 0)
                  ++ [.act (.rolloutTimeout 2), .act (.rolloutTimeout 3), .act (.crash 1)]
                  ++ campaign 2 [3])
  check (role state 2 == some .primary) "2 must become primary"
  let state <- runSteps "crash/activate" state (activate 2 [2, 3])
  check (allJoint state [2, 3] (1, 0))
    "new primary 2 must activate with its expired timer; 2 and 3 use the joint identity"

private def failureNeedsDR : IO Unit := do
  let state <- runSteps "dr/setup" (initialState threeNodeConfig)
                (committedRollout [1, 2, 3]
                  ++ [
                    .act (.rolloutTimeout 2),
                    .act (.rolloutTimeout 3),
                    .act (.rolloutTimeout 1),
                    .act (.writeActivation 1),
                    .act (.updateSigningIdentity 1),
                    .act (.sign 1)
                  ])
  check
    (nodeLifecycle state 2 == some .shutdown && nodeLifecycle state 3 == some .shutdown)
    "followers without the key must shut down on timeout"
  check
    ((speculativeView state 1).phase == .active (1, 0)
      && (committedView state 1).phase == .distributing (1, 0))
    "the activation cannot commit without a quorum: the service needs DR"

def run : IO Unit := do
  happyPath
  primaryCrash
  failureNeedsDR
  IO.println "All rollout scenarios passed."

#eval run

end PqIdentity.Tests.Scenarios
