module

public import PqIdentity.Model.ServiceTables

@[expose] public section

/-!
# Local node state and transitions

Everything owned and decided by a single node: its embedded `Consensus.Model.Node.NodeState`,
lifecycle, RAM-held ML-DSA keys, activated PQ listener, and local key nonce. No function in
this module inspects any other node's state.
-/

namespace PqIdentity.Model.Node

open CCF (Finset)
open Consensus.Model.Node (AppendEntryInput Entry Event ReqID)

/-- TLS key-exchange group negotiated for a transfer; cryptographic confidentiality under
`.hybrid` is assumed rather than modeled. -/
inductive KeyExchangeGroup where
  | hybrid
  | classical
deriving DecidableEq, Repr

/-- Recorded private-key message between nodes over a TLS key-exchange group. -/
structure Message where
  source : NodeID
  target : NodeID
  key : KeyId
  group : KeyExchangeGroup
deriving DecidableEq, Repr

/-- Node execution lifecycle: `.unstarted` before joining, `.running` once started, or
`.crashed` on fault, which drops in-memory keys and stops consensus participation. The
rollout protocol never stops a node. -/
inductive Lifecycle where
  | unstarted
  | running
  | crashed
deriving DecidableEq, Repr

/-- Complete local state of one node. -/
structure NodeState where
  consensus : Consensus.Model.Node.NodeState
  lifecycle : Lifecycle
  /-- ML-DSA private key IDs held in RAM on this node (survive rollback, cleared on
  crash). -/
  heldKeys : List KeyId := []
  /-- Service identity this node signs under. Follows `ledgerIdentity` of the local log via
  `updateSigningIdentity`. Reset on crash. -/
  signingIdentity : Identity := .classical
  /-- Service identity this node serves under (e.g., PQ TLS listener). Switches to
  `.joint key` on global commit of `.activation key`. Reset on crash. -/
  servingIdentity : Identity := .classical
  /-- Per-node monotonic nonce for generating locally unique `KeyId`s. -/
  keyNonce : Nat := 0

/-- Service view folded over this node's full (possibly uncommitted) log. -/
def NodeState.speculativeView (rolloutTxs : List TxPayload) (ns : NodeState)
    : ServiceView :=
  viewOfLog rolloutTxs ns.consensus.log

/-- Service view folded over this node's committed log prefix. -/
def NodeState.committedView (rolloutTxs : List TxPayload) (ns : NodeState)
    : ServiceView :=
  viewOfLog rolloutTxs ns.consensus.committedLog

/-- External (non-rollout) consensus appends must carry even `ReqID`s and no signatures
(signatures route through `sign`). -/
def isExternalAppendEntry (entry : AppendEntryInput) : Bool :=
  match entry.content with
  | .transaction reqId _ => isExternalReqId reqId
  | .signature => false

/-- Consensus inputs permitted through the generic consensus path: everything except
`initAsBackup` (handled by join) and rollout/signature appends. -/
def isExternalConsensusInput : Consensus.Model.Node.Input -> Bool
  | .initAsBackup _ => false
  | .append entries => entries.all isExternalAppendEntry
  | _ => true

/-- Inputs to one node. Odd rollout `ReqID`s are allocated by the caller. -/
inductive Input where
  /-- Generic (non-rollout) consensus event. -/
  | consensus (event : Event)
  /-- Append a consensus signature. -/
  | sign
  /-- Governance commitment tx at odd `reqId`. -/
  | commitKey (reqId : ReqID)
  /-- Governance attestation-policy tx at odd `reqId`. -/
  | setAttestationPolicy (reqId : ReqID) (valid : Finset NodeID)
  /-- Periodic task: ask a peer for the committed rollout key over attested TLS while it
  is missing. -/
  | requestKey
  /-- Answer an attested gossip pull from `requester`. -/
  | servePull (requester : NodeID) (group : KeyExchangeGroup)
  /-- Install a gossiped private key. -/
  | receiveKey (message : Message)
  /-- Periodic task: report holding the committed distributing key to the primary. -/
  | sendAck
  /-- Primary's ack RPC handler: record that `node` holds `key` at odd `reqId`. -/
  | recordAck (node : NodeID) (key : KeyId) (reqId : ReqID)
  /-- Primary writes the activation tx at odd `reqId` once every active member has acked. -/
  | writeActivation (reqId : ReqID)
  /-- Signing identity follows the local log. -/
  | updateSigningIdentity
  /-- Serving identity switches on observing `.active key` globally committed. -/
  | applyCommittedActivation
  /-- Answer a join request from `joiner` with a committed snapshot and maybe the key. -/
  | serveJoin (joiner : NodeID) (group : KeyExchangeGroup) (snapshotIndex : Nat)
  /-- Start from a join response. -/
  | initAsJoiner (entries : List Entry) (exportedKey : Option KeyId)
  /-- Crash fault. -/
  | crash

/-- Externally visible effects of one local step. -/
structure Effects where
  /-- Outgoing consensus envelopes. -/
  outgoing : List Consensus.Model.Envelope := []
  /-- Rollout payload stored at the odd `ReqID` this step appended. -/
  rolloutTx : Option TxPayload := none
  /-- Private-key message sent to another node. -/
  keyMessage : Option Message := none
  /-- Key this node reports holding in an ack RPC to the primary. -/
  ackKey : Option KeyId := none
  /-- Committed log prefix sent to a joiner. -/
  snapshot : Option (List Entry) := none

abbrev Result := Option (NodeState × Effects)

/-- Sole gate for running `Consensus.Model.Node.step` locally: requires `.running`. -/
def runLocalConsensus (self : NodeID) (ns : NodeState) (event : Event) : Result := do
  guard (ns.lifecycle = .running)
  let (consensus, effects) <- (Consensus.Model.Node.step (CCF.Capabilities.record self)
                                self ns.consensus event).run
                                {}
  pure ({ ns with consensus }, { outgoing := effects.outgoing })

/-- Append a single transaction at `reqId` and record `payload` as its rollout tx. -/
def appendRolloutTx (self : NodeID) (ns : NodeState) (reqId : ReqID) (payload : TxPayload)
    : Result := do
  guard (isRolloutReqId reqId = true)
  let (ns, effects) <- runLocalConsensus self ns
                        (.internal (.append [{ content := .transaction reqId {} }]))
  pure (ns, { effects with rolloutTx := some payload })

/-- Whether `ns`'s log activates a key that `ns` does not hold. -/
def lacksActivatedKey (rolloutTxs : List TxPayload) (ns : NodeState) : Bool :=
  match (ns.speculativeView rolloutTxs).phase with
  | .active key => decide (key ∉ ns.heldKeys)
  | _ => false

/-- Generic consensus event; internal inputs cannot append odd `ReqID`s, signatures, or raw
`initAsBackup`. A node does not accept an AppendEntries that leaves its log activating a key it
does not hold, so it never acknowledges, and never counts towards, a commit after activation
without the key. -/
def consensus (rolloutTxs : List TxPayload) (self : NodeID) (ns : NodeState)
    (event : Event)
    : Result := do
  match event with
  | .internal input => guard (isExternalConsensusInput input = true)
  | .receive _ _ => pure ()
  let (after, effects) <- runLocalConsensus self ns event
  match event with
  | .receive _ (.appendEntriesRequest _) =>
      guard (lacksActivatedKey rolloutTxs after = false)
  | _ => pure ()
  pure (after, effects)

/-- Append a signature; requires this node's signing identity to match the ledger's. -/
def sign (rolloutTxs : List TxPayload) (self : NodeID) (ns : NodeState) : Result := do
  guard (ns.signingIdentity = ledgerIdentity rolloutTxs ns.consensus.log)
  runLocalConsensus self ns (.internal (.append [{ content := .signature }]))

/-- Generate a fresh `(self, keyNonce)` key in RAM and append `.commitment key self`. -/
def commitKey (rolloutTxs : List TxPayload) (self : NodeID) (ns : NodeState)
    (reqId : ReqID)
    : Result := do
  let spec := ns.speculativeView rolloutTxs
  guard (self ∈ spec.trusted)
  let key : KeyId := (self, ns.keyNonce)
  let payload := TxPayload.commitment key self
  guard (spec.toRolloutTables.apply payload).isSome
  let ns := { ns with heldKeys := key :: ns.heldKeys, keyNonce := ns.keyNonce + 1 }
  appendRolloutTx self ns reqId payload

/-- Append `.attestationPolicy valid`: the valid node set going forward. The policy must keep
every member of this node's active configurations attested. A member without the key refuses
entries past the activation, so it may be needed to commit anything, including its own removal,
and it can only get the key by an attested pull. Governance removes a node before revoking it. -/
def setAttestationPolicy (rolloutTxs : List TxPayload) (self : NodeID) (ns : NodeState)
    (reqId : ReqID) (valid : Finset NodeID)
    : Result := do
  guard (ns.consensus.activeMembers ⊆ valid)
  let payload := TxPayload.attestationPolicy valid
  guard ((ns.speculativeView rolloutTxs).toRolloutTables.apply payload).isSome
  appendRolloutTx self ns reqId payload

/-- The key of the committed rollout (`.distributing key` or `.active key`), if any. -/
def rolloutKey (phase : Phase) : Option KeyId :=
  match phase with
  | .distributing key | .active key => some key
  | .idle => none

/-- Send the held, committed rollout key over `.hybrid` to an attested requester in any
active configuration. A removal must commit before it revokes pull eligibility. -/
def servePull (rolloutTxs : List TxPayload) (self : NodeID) (ns : NodeState)
    (requester : NodeID) (group : KeyExchangeGroup)
    : Result := do
  guard (ns.lifecycle = .running)
  let key <- rolloutKey (ns.committedView rolloutTxs).phase
  let spec := ns.speculativeView rolloutTxs
  guard
    (key ∈ ns.heldKeys
      ∧ requester ∈ ns.consensus.activeMembers
      ∧ spec.validAttestation requester = true
      ∧ group = .hybrid)
  pure (ns, { keyMessage := some ⟨self, requester, key, group⟩ })

/-- Install the committed rollout key received over `.hybrid`. -/
def receiveKey (rolloutTxs : List TxPayload) (self : NodeID) (ns : NodeState)
    (message : Message)
    : Result := do
  guard (ns.lifecycle = .running ∧ message.target = self)
  let key <- rolloutKey (ns.committedView rolloutTxs).phase
  guard (message.key = key ∧ message.group = .hybrid ∧ message.key ∉ ns.heldKeys)
  pure ({ ns with heldKeys := message.key :: ns.heldKeys }, {})

/-- Local hook: adopt the ledger identity of the local log as signing identity (joint on
local commit of `.activation key`, back to classical if it is rolled back). Requires holding
the key; the classical key is assumed held by every node. CCF runs no KV hooks on rollback,
so an implementation must also re-evaluate this in `history->rollback` (or read the ledger
identity when emitting each signature). -/
def updateSigningIdentity (rolloutTxs : List TxPayload) (ns : NodeState) : Result := do
  guard (ns.lifecycle = .running)
  let identity := ledgerIdentity rolloutTxs ns.consensus.log
  guard (identity ≠ ns.signingIdentity)
  match identity with
  | .joint key => guard (key ∈ ns.heldKeys)
  | .classical => pure ()
  pure ({ ns with signingIdentity := identity }, {})

/-- Periodic task: request the committed rollout key from a peer while it is missing. Also
runs after activation, so a node that joined without the key still obtains it. -/
def requestKey (rolloutTxs : List TxPayload) (ns : NodeState) : Result := do
  guard (ns.lifecycle = .running)
  let key <- rolloutKey (ns.committedView rolloutTxs).phase
  guard (key ∉ ns.heldKeys)
  pure (ns, {})

/-- Periodic task: report holding the committed distributing key to the primary. -/
def sendAck (rolloutTxs : List TxPayload) (ns : NodeState) : Result := do
  guard (ns.lifecycle = .running)
  let .distributing key := (ns.committedView rolloutTxs).phase | none
  guard (key ∈ ns.heldKeys)
  pure (ns, { ackKey := some key })

/-- Primary's ack RPC handler: if `key` matches the distributing commitment in its current
(speculative) view, and `node` is trusted and not yet acked, append `.ack node key`. -/
def recordAck (rolloutTxs : List TxPayload) (self : NodeID) (ns : NodeState)
    (node : NodeID) (key : KeyId) (reqId : ReqID)
    : Result := do
  let spec := ns.speculativeView rolloutTxs
  guard
    (ns.consensus.role = .primary
      ∧ spec.phase = .distributing key
      ∧ node ∈ spec.trusted
      ∧ node ∉ spec.acks)
  appendRolloutTx self ns reqId (.ack node key)

/-- Unanimity: a primary holding the distributing `key` appends `.activation key` once
every active consensus member (last committed configuration and any pending one) has acked
it in its current (speculative) view. KV ordering places the activation after those acks,
so a rollback that drops an ack also drops the activation. -/
def writeActivation (rolloutTxs : List TxPayload) (self : NodeID) (ns : NodeState)
    (reqId : ReqID)
    : Result := do
  let spec := ns.speculativeView rolloutTxs
  let .distributing key := spec.phase | none
  guard
    (key ∈ ns.heldKeys
      ∧ ns.consensus.role = .primary
      ∧ self ∈ spec.trusted
      ∧ ns.consensus.activeMembers ⊆ spec.acks)
  appendRolloutTx self ns reqId (.activation key)

/-- On global commit of `.activation key`: switch the serving identity to joint once `key` is
held (a node without it keeps pulling). Level-triggered here; in CCF this must also run when
a node starts from a snapshot, since global hooks fire only on compaction. -/
def applyCommittedActivation (rolloutTxs : List TxPayload) (ns : NodeState) : Result := do
  guard (ns.lifecycle = .running)
  let .active key := (ns.committedView rolloutTxs).phase | none
  guard (key ∈ ns.heldKeys ∧ ns.servingIdentity ≠ .joint key)
  pure ({ ns with servingIdentity := .joint key }, {})

/-- Join RPC handler for an already-trusted joiner (the pending/governance phase is
omitted): the joiner must be trusted and attested in this node's current (speculative) view.
Sends the committed prefix `log.take snapshotIndex` and, as with CCF's `network.identity`,
the committed rollout key over `.hybrid` if this node holds it. CCF's trusted-join branch
checks only the node certificate and TRUSTED status, so the attestation and `.hybrid` group
checks are new handler logic. -/
def serveJoin (rolloutTxs : List TxPayload) (self : NodeID) (ns : NodeState)
    (joiner : NodeID) (group : KeyExchangeGroup) (snapshotIndex : Nat)
    : Result := do
  guard (ns.lifecycle = .running ∧ snapshotIndex ≤ ns.consensus.commitIndex)
  let spec := ns.speculativeView rolloutTxs
  guard (joiner ∈ spec.trusted ∧ spec.validAttestation joiner = true)
  let snapshot := some (ns.consensus.log.take snapshotIndex)
  match rolloutKey (ns.committedView rolloutTxs).phase with
  | some key =>
      if key ∈ ns.heldKeys then
        guard (group = .hybrid)
        return (ns, { snapshot, keyMessage := some ⟨self, joiner, key, group⟩ })
      pure (ns, { snapshot })
  | none => pure (ns, { snapshot })

/-- Transition `.unstarted -> .running`, initialize consensus from `entries`, and install
`exportedKey` if present. -/
def initAsJoiner (self : NodeID) (ns : NodeState) (entries : List Entry)
    (exportedKey : Option KeyId)
    : Result := do
  guard (ns.lifecycle = .unstarted)
  let (ns, effects) <- runLocalConsensus self { ns with lifecycle := .running }
                        (.internal (.initAsBackup entries))
  pure ({ ns with heldKeys := exportedKey.toList ++ ns.heldKeys }, effects)

/-- Crash fault: stop the node and drop in-memory keys and listener state. -/
def crash (ns : NodeState) : Result :=
  pure
    (
      {
        ns with
          lifecycle := .crashed
          heldKeys := []
          signingIdentity := .classical
          servingIdentity := .classical
      },
      {}
    )

/-- Local step function for one node. -/
def step (rolloutTxs : List TxPayload) (self : NodeID) (ns : NodeState) : Input -> Result
  | .consensus event => consensus rolloutTxs self ns event
  | .sign => sign rolloutTxs self ns
  | .commitKey reqId => commitKey rolloutTxs self ns reqId
  | .setAttestationPolicy reqId valid =>
      setAttestationPolicy rolloutTxs self ns reqId valid
  | .requestKey => requestKey rolloutTxs ns
  | .servePull requester group => servePull rolloutTxs self ns requester group
  | .receiveKey message => receiveKey rolloutTxs self ns message
  | .sendAck => sendAck rolloutTxs ns
  | .recordAck node key reqId => recordAck rolloutTxs self ns node key reqId
  | .writeActivation reqId => writeActivation rolloutTxs self ns reqId
  | .updateSigningIdentity => updateSigningIdentity rolloutTxs ns
  | .applyCommittedActivation => applyCommittedActivation rolloutTxs ns
  | .serveJoin joiner group snapshotIndex =>
      serveJoin rolloutTxs self ns joiner group snapshotIndex
  | .initAsJoiner entries exportedKey => initAsJoiner self ns entries exportedKey
  | .crash => crash ns

end PqIdentity.Model.Node
