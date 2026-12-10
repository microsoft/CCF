module

public import PqIdentity.Model.ServiceTables

@[expose] public section

/-!
# Local node state and transitions

Everything owned and decided by a single node: its embedded `Consensus.Model.Node.NodeState`,
lifecycle, RAM-held ML-DSA keys, collected key reports, activated PQ listener, and local key
nonce. No function in this module inspects any other node's state.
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

/-- Node execution lifecycle: `.unstarted` before joining, `.running` once started,
`.shutdown` when stopped by the rollout protocol (missing key at activation), or `.crashed`
on fault. Both `.shutdown` and `.crashed` drop in-memory keys and stop consensus
participation. -/
inductive Lifecycle where
  | unstarted
  | running
  | shutdown
  | crashed
deriving DecidableEq, Repr

/-- Local rollout timer. Armed on observing `.distributing key` globally committed; expiry
is nondeterministic (abstract time). Expiry stops no node: it only lets a primary write the
activation tx, and is kept so that a node that later becomes primary can still do so. -/
inductive RolloutTimer where
  | idle
  | armed
  | expired
deriving DecidableEq, Repr

/-- Complete local state of one node. -/
structure NodeState where
  consensus : Consensus.Model.Node.NodeState
  lifecycle : Lifecycle
  /-- ML-DSA private key IDs held in RAM on this node (survive rollback, cleared on
  shutdown or crash). -/
  heldKeys : List KeyId := []
  /-- Service identity this node signs under. Follows `ledgerIdentity` of the local log via
  `updateSigningIdentity`. Reset on shutdown or crash. -/
  signingIdentity : Identity := .classical
  /-- Service identity this node serves under (e.g., PQ TLS listener). Switches to
  `.joint key` on global commit of `.activation key`. Reset on shutdown or crash. -/
  servingIdentity : Identity := .classical
  rolloutTimer : RolloutTimer := .idle
  /-- Peers that told this node, off the ledger, that they hold a key. Kept in RAM only
  (cleared on shutdown or crash), so a new primary relies on the reports it collected
  itself. -/
  reports : List (NodeID × KeyId) := []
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
  /-- Hook on observing `.distributing key` globally committed: arm the rollout timer.
  Level-triggered here; in CCF this must also run when a node starts from a snapshot whose
  committed phase is already `.distributing`, since global hooks fire only on compaction. -/
  | startRolloutTimer
  /-- Ask a peer for the key over attested TLS while the timer is armed and the key is
  missing. -/
  | requestKey
  /-- Answer an attested gossip pull from `requester`. -/
  | servePull (requester : NodeID) (group : KeyExchangeGroup)
  /-- Install a gossiped private key. -/
  | receiveKey (message : Message)
  /-- Rollout timer expiry: mark the timer expired. -/
  | rolloutTimeout
  /-- Tell a peer, off the ledger, that this node holds the committed rollout key. -/
  | sendReport
  /-- Record `reporter`'s report that it holds `key`. -/
  | receiveReport (reporter : NodeID) (key : KeyId)
  /-- Primary with an expired timer, the key, and a report from every other trusted node
  writes the activation tx at odd `reqId`. -/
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
  /-- Key this node reported holding. -/
  report : Option KeyId := none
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

/-- Generic consensus event; internal inputs cannot append odd `ReqID`s, signatures, or raw
`initAsBackup`. -/
def consensus (self : NodeID) (ns : NodeState) (event : Event) : Result := do
  match event with
  | .internal input => guard (isExternalConsensusInput input = true)
  | .receive _ _ => pure ()
  runLocalConsensus self ns event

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

/-- Append `.attestationPolicy valid`: the valid node set going forward. -/
def setAttestationPolicy (rolloutTxs : List TxPayload) (self : NodeID) (ns : NodeState)
    (reqId : ReqID) (valid : Finset NodeID)
    : Result := do
  let payload := TxPayload.attestationPolicy valid
  guard ((ns.speculativeView rolloutTxs).toRolloutTables.apply payload).isSome
  appendRolloutTx self ns reqId payload

/-- The key of the committed rollout (`.distributing key` or `.active key`), if any. -/
def rolloutKey (phase : Phase) : Option KeyId :=
  match phase with
  | .distributing key | .active key => some key
  | .idle => none

/-- RPC handler: send the committed rollout key to `requester` over `.hybrid`, only if `key`
is held and, in this node's current (speculative) view, both are trusted and `requester` is
attested. -/
def servePull (rolloutTxs : List TxPayload) (self : NodeID) (ns : NodeState)
    (requester : NodeID) (group : KeyExchangeGroup)
    : Result := do
  guard (ns.lifecycle = .running)
  let key <- rolloutKey (ns.committedView rolloutTxs).phase
  let spec := ns.speculativeView rolloutTxs
  guard
    (self ∈ spec.trusted
      ∧ key ∈ ns.heldKeys
      ∧ requester ∈ spec.trusted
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

/-- Stop the node and drop in-memory keys and listener state. -/
def shutdown (ns : NodeState) : NodeState :=
  {
    ns with
      lifecycle := .shutdown
      heldKeys := []
      signingIdentity := .classical
      servingIdentity := .classical
      rolloutTimer := .idle
      reports := []
  }

/-- Hook on observing `.distributing key` globally committed: arm the rollout timer. -/
def startRolloutTimer (rolloutTxs : List TxPayload) (ns : NodeState) : Result := do
  guard (ns.lifecycle = .running)
  let .distributing _ := (ns.committedView rolloutTxs).phase | none
  guard (ns.rolloutTimer = .idle)
  pure ({ ns with rolloutTimer := .armed }, {})

/-- Gossip request: once the timer has been armed for the committed `.distributing key`,
for as long as `key` is not held. Timer expiry does not stop it. -/
def requestKey (rolloutTxs : List TxPayload) (ns : NodeState) : Result := do
  guard (ns.lifecycle = .running)
  let .distributing key := (ns.committedView rolloutTxs).phase | none
  guard (ns.rolloutTimer ≠ .idle ∧ key ∉ ns.heldKeys)
  pure (ns, {})

/-- Rollout timer expiry for the committed `.distributing key`: mark the timer expired.
The node keeps running whether or not it holds `key`. -/
def rolloutTimeout (rolloutTxs : List TxPayload) (ns : NodeState) : Result := do
  guard (ns.lifecycle = .running)
  let .distributing _ := (ns.committedView rolloutTxs).phase | none
  guard (ns.rolloutTimer = .armed)
  pure ({ ns with rolloutTimer := .expired }, {})

/-- Off-ledger report: a node holding the committed `.distributing key` tells a peer. -/
def sendReport (rolloutTxs : List TxPayload) (ns : NodeState) : Result := do
  guard (ns.lifecycle = .running)
  let .distributing key := (ns.committedView rolloutTxs).phase | none
  guard (key ∈ ns.heldKeys)
  pure (ns, { report := some key })

/-- Record that `reporter` holds `key`. Nothing is written to the ledger. -/
def receiveReport (ns : NodeState) (reporter : NodeID) (key : KeyId) : Result := do
  guard (ns.lifecycle = .running ∧ (reporter, key) ∉ ns.reports)
  pure ({ ns with reports := (reporter, key) :: ns.reports }, {})

/-- Primary holding `key` with an expired timer for the committed `.distributing key`
appends `.activation key` once every other node it trusts in its current (speculative) view
has reported holding `key`, unless its log already contains the activation. Until then
nothing happens, so the rollout waits. -/
def writeActivation (rolloutTxs : List TxPayload) (self : NodeID) (ns : NodeState)
    (reqId : ReqID)
    : Result := do
  let .distributing key := (ns.committedView rolloutTxs).phase | none
  let spec := ns.speculativeView rolloutTxs
  guard
    (ns.rolloutTimer = .expired
      ∧ key ∈ ns.heldKeys
      ∧ ns.consensus.role = .primary
      ∧ spec.phase = .distributing key
      ∧ self ∈ spec.trusted
      ∧ ∀ node ∈ spec.trusted.sort, node = self ∨ (node, key) ∈ ns.reports)
  appendRolloutTx self ns reqId (.activation key)

/-- On global commit of `.activation key`: switch the serving identity to joint if `key` is
held, else shut down. This is a safety net: every node the activating primary trusted had
reported holding `key`. As with `startRolloutTimer`, CCF must also check this on snapshot
start. -/
def applyCommittedActivation (rolloutTxs : List TxPayload) (ns : NodeState) : Result := do
  guard (ns.lifecycle = .running)
  let .active key := (ns.committedView rolloutTxs).phase | none
  if key ∉ ns.heldKeys then
    return (shutdown ns, {})
  guard (ns.servingIdentity ≠ .joint key)
  pure ({ ns with servingIdentity := .joint key }, {})

/-- Join RPC handler for an already-trusted joiner (the pending/governance phase is
omitted): the joiner must be trusted and attested in this node's current (speculative) view.
Sends the committed prefix `log.take snapshotIndex` and, as with CCF's `network.identity`,
the committed rollout key over `.hybrid`. Once a rollout is committed, a node that does not
hold the key does not serve joins, so a joiner always starts with it. CCF's trusted-join branch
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
      guard (key ∈ ns.heldKeys ∧ group = .hybrid)
      pure (ns, { snapshot, keyMessage := some ⟨self, joiner, key, group⟩ })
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

/-- Crash fault: as `shutdown`, but marked `.crashed`. -/
def crash (ns : NodeState) : Result :=
  pure ({ shutdown ns with lifecycle := .crashed }, {})

/-- Local step function for one node. -/
def step (rolloutTxs : List TxPayload) (self : NodeID) (ns : NodeState) : Input -> Result
  | .consensus event => consensus self ns event
  | .sign => sign rolloutTxs self ns
  | .commitKey reqId => commitKey rolloutTxs self ns reqId
  | .setAttestationPolicy reqId valid =>
      setAttestationPolicy rolloutTxs self ns reqId valid
  | .startRolloutTimer => startRolloutTimer rolloutTxs ns
  | .requestKey => requestKey rolloutTxs ns
  | .servePull requester group => servePull rolloutTxs self ns requester group
  | .receiveKey message => receiveKey rolloutTxs self ns message
  | .rolloutTimeout => rolloutTimeout rolloutTxs ns
  | .sendReport => sendReport rolloutTxs ns
  | .receiveReport reporter key => receiveReport ns reporter key
  | .writeActivation reqId => writeActivation rolloutTxs self ns reqId
  | .updateSigningIdentity => updateSigningIdentity rolloutTxs ns
  | .applyCommittedActivation => applyCommittedActivation rolloutTxs ns
  | .serveJoin joiner group snapshotIndex =>
      serveJoin rolloutTxs self ns joiner group snapshotIndex
  | .initAsJoiner entries exportedKey => initAsJoiner self ns entries exportedKey
  | .crash => crash ns

end PqIdentity.Model.Node
