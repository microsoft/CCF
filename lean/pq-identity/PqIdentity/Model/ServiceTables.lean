module

public import Consensus.Model

@[expose] public section

/-!
# Service tables folded from the consensus log

The rollout is layered on the consensus model using an even/odd `ReqID` partition:
- Even `reqId` (`r % 2 = 0`): non-rollout / generic consensus transactions (genesis `0`,
  membership reconfigurations, retirement confirmations, ordinary app writes).
- Odd `reqId` (`r % 2 = 1`): rollout and attestation-policy transactions, indexed by
  `rolloutSlot reqId = reqId / 2` in `State.rolloutTxs`.

Folding a log prefix over odd `ReqID` payloads yields `RolloutTables`; attaching consensus
membership yields a `ServiceView`.
-/

namespace PqIdentity.Model

open CCF (Finset)
open Consensus.Model.Node (Entry ReqID configurationHistory latestConfigurationMembers)

abbrev NodeID := Consensus.Model.Node.NodeID

/-- Locally allocated ML-DSA key identifier `(generator, nonce)`. -/
abbrev KeyId := NodeID × Nat

/-- Odd `ReqID`s belong exclusively to rollout and attestation-policy transactions. -/
def isRolloutReqId (reqId : ReqID) : Bool :=
  reqId % 2 == 1

/-- Even `ReqID`s belong exclusively to non-rollout / generic consensus transactions. -/
def isExternalReqId (reqId : ReqID) : Bool :=
  reqId % 2 == 0

/-- Allocate the odd `ReqID` for slot `slot` in `rolloutTxs`. -/
def rolloutReqId (slot : Nat) : ReqID :=
  2 * slot + 1

/-- Index into `rolloutTxs` for an odd `ReqID`. -/
def rolloutSlot (reqId : ReqID) : Nat :=
  reqId / 2

structure Config where
  initialConfiguration : Finset NodeID
  /-- Fixed universe of node IDs that may participate, started or not. -/
  nodes : List NodeID

/-- Effective rollout phase in a log prefix: `.idle -> .distributing key -> .active key`.
A governance retry moves `.distributing key` to `.distributing key'`; activation is
terminal. -/
inductive Phase where
  | idle
  | distributing (key : KeyId)
  | active (key : KeyId)
deriving DecidableEq

/-- Rollout and attestation-policy payloads stored at odd `ReqID`s. Membership and
retirement confirmations live in consensus metadata on even `ReqID`s; no payload carries
private key material. -/
inductive TxPayload where
  /-- Set the set of node IDs whose attestation is valid under governance policy from
  this transaction onward. -/
  | attestationPolicy (valid : Finset NodeID)
  /-- Governance transaction committing to a fresh ML-DSA `key` generated in RAM on
  `generator`. Accepted while `.idle` or `.distributing` (a retry, which wipes the acks);
  ignored once `.active`. -/
  | commitment (key : KeyId) (generator : NodeID)
  /-- Primary records that `node` reported holding `key`. Ignored unless `key` is the
  distributing key, so acks for a superseded commitment are dropped. -/
  | ack (node : NodeID) (key : KeyId)
  /-- Make `key` the active joint service identity (pure metadata write; no
  reconfiguration). -/
  | activation (key : KeyId)
deriving DecidableEq

/-- Application tables folded from odd-`ReqID` transaction payloads alone. `attested = none`
means no attestation restriction has been written yet (all nodes valid). -/
structure RolloutTables where
  attested : Option (Finset NodeID) := none
  phase : Phase := .idle
  /-- Nodes that acknowledged holding the distributing key; wiped by each commitment. -/
  acks : Finset NodeID := ∅
deriving DecidableEq

/-- Whether `node` is valid under the folded attestation policy. -/
def RolloutTables.validAttestation (tables : RolloutTables) (node : NodeID) : Bool :=
  match tables.attested with
  | none => true
  | some valid => decide (node ∈ valid)

/-- Full service view at a log prefix: folded rollout tables plus consensus membership. -/
structure ServiceView extends RolloutTables where
  trusted : Finset NodeID
deriving DecidableEq

/-- Single state machine for rollout table writes. Returns `none` when `payload` is invalid
for `tables`. -/
def RolloutTables.apply (tables : RolloutTables) (payload : TxPayload)
    : Option RolloutTables :=
  match tables.phase, payload with
  | _, .attestationPolicy valid => some { tables with attested := some valid }
  | .idle, .commitment key _ | .distributing _, .commitment key _ =>
      some { tables with phase := .distributing key, acks := ∅ }
  | .distributing currentKey, .ack node key => do
      guard (currentKey = key)
      pure { tables with acks := insert node tables.acks }
  | .distributing currentKey, .activation key => do
      guard (currentKey = key)
      pure { tables with phase := .active key }
  | _, _ => none

/-- Fold odd-`ReqID` transaction payloads into rollout tables. Even-`ReqID` transactions and
signatures leave `tables` unchanged. -/
def tablesOfLog (rolloutTxs : List TxPayload) (log : List Entry) : RolloutTables :=
  log.foldl
    (fun tables entry =>
      match entry.content with
      | .transaction reqId _ =>
          if isRolloutReqId reqId then
            (rolloutTxs[rolloutSlot reqId]?.bind tables.apply).getD tables
          else
            tables
      | .signature => tables)
    {}

/-- Service identity: the classical identity, or the joint classical + ML-DSA identity. -/
inductive Identity where
  | classical
  | joint (key : KeyId)
deriving DecidableEq, Repr

def Identity.ofPhase : Phase -> Identity
  | .active key => .joint key
  | _ => .classical

/-- Fold `log` into rollout tables and attach consensus-derived `trusted` membership from
`Consensus.Model.Node`. -/
def viewOfLog (rolloutTxs : List TxPayload) (log : List Entry) : ServiceView :=
  {
    tablesOfLog rolloutTxs log with
      trusted := latestConfigurationMembers (configurationHistory log)
  }

/-- Service identity recorded in `log`: joint from the activation tx onward. Signatures
appended after `log` must be produced under this identity. -/
def ledgerIdentity (rolloutTxs : List TxPayload) (log : List Entry) : Identity :=
  .ofPhase (tablesOfLog rolloutTxs log).phase

end PqIdentity.Model
