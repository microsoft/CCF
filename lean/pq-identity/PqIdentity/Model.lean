module

public import PqIdentity.Model.Node

@[expose] public section

/-!
# Global rollout network model

Composes local `Node.NodeState` transitions (`Model/Node.lean`) with the global consensus
network, private-key message log, and odd-`ReqID` rollout payload store.
-/

namespace PqIdentity.Model

open CCF (Finset)
open CCF.MultiNodeTransitionSystem (removeOne)
open Node (KeyExchangeGroup Lifecycle Message NodeState)

/-- Global network state: per-node local states, in-flight consensus envelopes, append-only
odd-`ReqID` rollout payloads, and append-only record of private-key messages. -/
structure State where
  nodes : List (NodeID × NodeState)
  consensusNetwork : List Consensus.Model.Envelope := []
  rolloutTxs : List TxPayload := []
  messages : List Message := []

/-- Project global state onto `Consensus.Model.State`. -/
def State.toConsensusState (state : State) : Consensus.Model.State :=
  {
    nodes := state.nodes.map fun (id, ns) => (id, ns.consensus)
    network := state.consensusNetwork
  }

def nodeState (state : State) (node : NodeID) : Option NodeState :=
  (state.nodes.find? fun entry => entry.1 == node).map Prod.snd

def nodeHeldKeys (state : State) (node : NodeID) : List KeyId :=
  (nodeState state node).map (·.heldKeys) |>.getD []

def nodeReports (state : State) (node : NodeID) : List (NodeID × KeyId) :=
  (nodeState state node).map (·.reports) |>.getD []

def nodeLifecycle (state : State) (node : NodeID) : Option Lifecycle :=
  (nodeState state node).map (·.lifecycle)

def nodeSigningIdentity (state : State) (node : NodeID) : Option Identity :=
  (nodeState state node).map (·.signingIdentity)

def nodeServingIdentity (state : State) (node : NodeID) : Option Identity :=
  (nodeState state node).map (·.servingIdentity)

def State.updateNode (state : State) (node : NodeID) (after : NodeState)
    (outgoing : List Consensus.Model.Envelope := [])
    : State :=
  {
    state with
      nodes :=
        state.nodes.map fun entry => if entry.1 == node then (node, after) else entry
      consensusNetwork := state.consensusNetwork ++ outgoing
  }

/-- Service view folded over `node`'s full (possibly uncommitted) log. -/
def speculativeView (state : State) (node : NodeID) : ServiceView :=
  viewOfLog state.rolloutTxs ((nodeState state node).map (·.consensus.log) |>.getD [])

/-- Service view folded over `node`'s committed log prefix. -/
def committedView (state : State) (node : NodeID) : ServiceView :=
  viewOfLog state.rolloutTxs
    ((nodeState state node).map (·.consensus.committedLog) |>.getD [])

inductive Action where
  /-- Any non-rollout consensus step (including generic even-`ReqID` appends, reconfigs,
  elections, and message delivery). -/
  | consensus (action : Consensus.Model.Action)
  /-- Running primary appends a signature entry; its signing identity must match the local
  log's ledger identity. -/
  | sign (node : NodeID)
  /-- Governance commitment tx allocating a fresh local key on `node` at an odd `ReqID`. -/
  | commitKey (node : NodeID)
  /-- Governance attestation-policy update setting the valid node set at an odd `ReqID`. -/
  | setAttestationPolicy (node : NodeID) (valid : Finset NodeID)
  /-- Off-ledger attested gossip pull over a TLS key-exchange group. -/
  | pull (requester responder : NodeID) (group : KeyExchangeGroup)
  /-- Deliver a previously sent private-key message into `message.target`'s RAM. -/
  | deliver (message : Message)
  /-- Hook on `node` after seeing `.distributing key` committed: arm its rollout timer. -/
  | startRolloutTimer (node : NodeID)
  /-- Rollout timer expiry on `node`. -/
  | rolloutTimeout (node : NodeID)
  /-- `reporter` tells `receiver`, off the ledger, that it holds the committed rollout
  key. -/
  | report (reporter receiver : NodeID)
  /-- Primary `node` with an expired timer and a report from every other trusted node
  writes the activation tx at an odd `ReqID`. -/
  | writeActivation (node : NodeID)
  /-- Local hook on `node`: signing identity follows its log's ledger identity. -/
  | updateSigningIdentity (node : NodeID)
  /-- Local handler on `node` after seeing `.active key` globally committed. -/
  | applyCommittedActivation (node : NodeID)
  /-- `joiner` starts from `responder`'s committed prefix `log.take snapshotIndex`. -/
  | join (joiner responder : NodeID) (group : KeyExchangeGroup) (snapshotIndex : Nat)
  /-- Configured node crashes and loses its RAM keys (idempotent if already crashed). -/
  | crash (node : NodeID)

/-- Record `node`'s new local state and publish its effects. -/
def State.applyNodeStep (state : State) (node : NodeID) (after : NodeState)
    (effects : Node.Effects)
    : State :=
  {
    state with
      rolloutTxs := state.rolloutTxs ++ effects.rolloutTx.toList
      messages := state.messages ++ effects.keyMessage.toList
  }.updateNode
    node after effects.outgoing

/-- Run `Node.step` on `node`, returning the new global state and the node's effects. -/
def stepNode (state : State) (node : NodeID) (input : Node.Input)
    : Option (State × Node.Effects) := do
  let before <- nodeState state node
  let (after, effects) <- Node.step state.rolloutTxs node before input
  pure (state.applyNodeStep node after effects, effects)

def step (state : State) : Action -> Option State
  | .consensus (.local node input) =>
      (·.1) <$> stepNode state node (.consensus (.internal input))
  | .consensus (.deliver envelope) => do
      guard (state.consensusNetwork.contains envelope)
      let state :=
        { state with consensusNetwork := removeOne envelope state.consensusNetwork }
      (·.1)
      <$> stepNode state envelope.target
            (.consensus (.receive envelope.source envelope.payload))
  | .sign node => (·.1) <$> stepNode state node .sign
  | .commitKey node =>
      (·.1) <$> stepNode state node (.commitKey (rolloutReqId state.rolloutTxs.length))
  | .setAttestationPolicy node valid =>
      (·.1)
      <$> stepNode state node
            (.setAttestationPolicy (rolloutReqId state.rolloutTxs.length) valid)
  | .pull requester responder group => do
      let (state, _) <- stepNode state requester .requestKey
      (·.1) <$> stepNode state responder (.servePull requester group)
  | .deliver message => do
      guard (message ∈ state.messages)
      (·.1) <$> stepNode state message.target (.receiveKey message)
  | .startRolloutTimer node => (·.1) <$> stepNode state node .startRolloutTimer
  | .rolloutTimeout node => (·.1) <$> stepNode state node .rolloutTimeout
  | .report reporter receiver => do
      let (state, sent) <- stepNode state reporter .sendReport
      let key <- sent.report
      (·.1) <$> stepNode state receiver (.receiveReport reporter key)
  | .writeActivation node =>
      (·.1)
      <$> stepNode state node (.writeActivation (rolloutReqId state.rolloutTxs.length))
  | .updateSigningIdentity node => (·.1) <$> stepNode state node .updateSigningIdentity
  | .applyCommittedActivation node =>
      (·.1) <$> stepNode state node .applyCommittedActivation
  | .join joiner responder group snapshotIndex => do
      let (state, response) <- stepNode state responder
                                (.serveJoin joiner group snapshotIndex)
      let entries <- response.snapshot
      (·.1)
      <$> stepNode state joiner (.initAsJoiner entries (response.keyMessage.map (·.key)))
  | .crash node => (·.1) <$> stepNode state node .crash

/-- Initial state: configured initial members are `.running`, others `.unstarted`. -/
def initialState (config : Config) : State :=
  {
    nodes :=
      config.nodes.map
        fun node =>
          (
            node,
            {
              consensus :=
                Consensus.Model.initialNodeState config.initialConfiguration node
              lifecycle :=
                if node ∈ config.initialConfiguration then .running else .unstarted
            }
          )
  }

/-- Live ML-DSA service identity rollout over CCF consensus. Generic transactions use even
`ReqID`s directly through consensus; rollout and attestation-policy transactions use odd
`ReqID`s. -/
abbrev transitionSystem (config : Config) : CCF.TransitionSystem where
  State := State
  Action := Action
  init state :=
    state = initialState config
    ∧ (∀ node ∈ config.initialConfiguration, node ∈ config.nodes)
    ∧ (Consensus.Model.transitionSystem config.initialConfiguration config.nodes).init
        state.toConsensusState
  step := step

end PqIdentity.Model
