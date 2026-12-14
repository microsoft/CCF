# ML-DSA service identity rollout model

An executable Lean model of the live ML-DSA service identity rollout proposed in [#8972](https://github.com/microsoft/CCF/issues/8972), using **off-ledger attested gossip** and **unanimous, KV-recorded acks**:

1. **Commitment:** a governance transaction (`.commitKey`) generates a fresh ML-DSA key in RAM on the primary and writes its commitment to the ledger.
2. **Gossip:** a node that sees a committed rollout key it does not hold periodically pulls it from peers over attested hybrid TLS (`.pull` / `.deliver`).
   The responder requires the requester to be attested and in one of its active configurations, so a speculative removal does not cut off a node whose acknowledgement may still be needed to commit it.
   For the same reason, an attestation policy (`.setAttestationPolicy`) must keep every active member attested: governance removes a node before revoking it.
3. **Acks:** a node holding the committed distributing key periodically reports it to the primary (`.ack`); if the key matches the commitment, the primary records the node in a KV set of acks.
4. **Activation:** once every active consensus member (the last committed configuration and any pending one) has acked, the primary writes the activation transaction (`.writeActivation`).
   Each node signs under the joint identity once the activation is in its local log (`.updateSigningIdentity`), and serves under it once the activation is globally committed (`.applyCommittedActivation`).
   A node refuses AppendEntries that would put an activation of a key it does not hold into its log, so a node without the key never counts towards a commit after activation (in CCF, this would be a failure to decrypt entries under a ledger secret rotated at activation and released only with the key).
5. **Retry:** the protocol never stops a node.
   If the key is lost before every member holds it, the rollout stalls until governance retries: a new commitment (another `.commitKey`) generates a new key and wipes the previous key's acks, and it is a no-op once the rollout is active.

[`Properties.lean`](PqIdentity/Properties.lean) states safety and recoverability results for the abstract model, not cryptographic security or implementation correspondence.

## Recoverability

See [`activation_recoverable`](PqIdentity/Properties.lean#L376) for the live-majority theorem and [the property definitions](PqIdentity/Properties/Recoverability.lean) for its hypotheses.
The proof constructs one finite recovery schedule, not a guarantee that every execution makes progress.
It uses reachability and `QuorumLive` directly; it does not need to invoke `Bootstrapped` or `AllConfigsInNodes` separately.
A node is live when it is running and its own log lets it stand for election; a running node whose own configuration entry was rolled back counts as failed, since it can veto candidates but never become primary (`learnerBlocksElection`).

The [fresh campaign](PqIdentity/Proofs/FreshCampaign.lean) uses check-quorum timeouts, higher-term pre-vote replies and elections to reset replication cursors, unless the primary can already proceed alone.
The [reconfiguration run](PqIdentity/Proofs/Reconfiguration.lean) chooses a live node in the latest configuration and reduces membership to that node.
If it is not the primary, it receives the signed configuration and wins an election before the old primary commits its own removal.
The [quorum commit run](PqIdentity/Proofs/QuorumCommit.lean) needs only a voting majority in each active configuration.
The [singleton rollout](PqIdentity/Proofs/SoloRollout.lean) keeps an existing activation or retries with a fresh key, then runs the [serving hook](PqIdentity/Properties.lean#L323).
Shrinking to one node is a proof strategy, not an operational recommendation.

[`activation_recoverable_without_reconfiguration`](PqIdentity/Properties.lean#L394) keeps the original nonempty membership instead.
Each member must have committed the same configuration with no later configuration in its log, be live, and attest every member in its committed view.
The [two-member witness](PqIdentity/Properties.lean#L414) starts with no primary, unequal logs and a keyless follower.
The [election](PqIdentity/Proofs/FixedElection.lean) uses only these members, and the [replication schedule](PqIdentity/Proofs/FixedReplication.lean) continues after a quorum commits until every member learns the commit.
The [rollout](PqIdentity/Proofs/FixedRollout.lean) can retry an unfinished commitment, arrange hybrid pulls, collect unanimous acknowledgements and run every serving hook.
It can also refresh the attestation policy if the elected speculative view needs it, so the proof does not rely on the initial attestation assumption.
The [execution certificate](PqIdentity/Proofs/FixedRun.lean) checks every action for configuration transactions, not just the membership at the end.

An inherited activation can block replication to a keyless voter.
The [commitment proof](PqIdentity/Proofs/ActivationCommitment.lean) tracks the sender's log and advertised commit frontier for queued batches and uses nonce freshness to rule out intervening retries.
The [forward run](PqIdentity/Proofs/Forward.lean) starts by [backtracking](PqIdentity/Proofs/Backtracking.lean) to a common prefix.
Before sending an activation to a keyless voter, it can [send a heartbeat and arrange a key pull](PqIdentity/Proofs/ActivationPull.lean), even if the voter has a longer divergent tail.

The `inheritedActivationStall` scenario shows a new primary teaching a keyless voter the committed key with a batch that ends before activation, then committing after the voter pulls the key.
The `electKnowledgeableAcker` scenario takes a different schedule from the same state: the surviving acknowledgers elect one of their own without the fresher joiner's vote, remove the crashed writer, and finish activation.
The `ackerRetainsOlderConfig` scenario shows why knowing the key commitment alone does not determine the voter set: an acknowledger can still need a configuration the writer has already retired.
The scenarios record the counterexamples that shaped the refusal rule, the active-membership pull check and the hypothesis.

## Source map

| Area                                                     | Lean source                                                       |
| -------------------------------------------------------- | ----------------------------------------------------------------- |
| Even/odd `ReqID` partition, phase machine, service views | [`Model/ServiceTables.lean`](PqIdentity/Model/ServiceTables.lean) |
| Local `NodeState` and single-node transitions            | [`Model/Node.lean`](PqIdentity/Model/Node.lean)                   |
| Global network state, dispatcher, transition system      | [`Model.lean`](PqIdentity/Model.lean)                             |
| Formal model properties and witnesses                    | [`Properties.lean`](PqIdentity/Properties.lean)                   |
| Supporting proofs                                        | [`Proofs/`](PqIdentity/Proofs)                                    |
| Scripted scenario assertions (run on module elaboration) | [`Tests/Scenarios.lean`](PqIdentity/Tests/Scenarios.lean)         |

Shared transition systems come from [`ccf_common`](../common/README.md), replication from the unmodified [consensus model](../consensus/README.md), and package layout rules from [`lean/AGENT.md`](../AGENT.md).

## Model interactions

Local state (`NodeState` in `Model/Node.lean`) is separated from global network state (`State` in `Model.lean`).
Transaction request IDs are partitioned by parity: even `ReqID`s carry generic/consensus transactions (genesis `0`, reconfigurations, retirement confirmations, app writes) directly through `.consensus`, while odd `ReqID`s carry rollout and attestation-policy payloads stored in `State.rolloutTxs`.
Each node derives two views by folding its consensus log over odd `ReqID`s: a **speculative view** (full log) and a **committed view** (committed prefix).
ML-DSA private keys (`NodeState.heldKeys`) live in RAM across rollback and are cleared on crash.

| State / view                | Written by                                                                                                          | Read by                                                                  |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| `consensus`                 | `runLocalConsensus` (generic consensus, `sign`, rollout txs, `initAsJoiner`)                                        | speculative and committed views, `sign`, `serveJoin`, `writeActivation`  |
| `rolloutTxs`                | `appendRolloutTx` (`commitKey`, `setAttestationPolicy`, `recordAck`, `writeActivation`)                             | `tablesOfLog`                                                            |
| `phase`, `acks`, `attested` | `RolloutTables.apply` (`commitment`, `ack`, `activation`, `attestationPolicy`)                                      | gossip, acks, `writeActivation`, `applyCommittedActivation`, `serveJoin` |
| `heldKeys` (RAM)            | `commitKey`, `receiveKey`, `initAsJoiner` (cleared on crash)                                                        | gossip, `sendAck`, `writeActivation`, identity hooks, `serveJoin`        |
| `signingIdentity`           | `updateSigningIdentity` (follows the local log's ledger identity)                                                   | `sign` (must equal the ledger identity)                                  |
| `servingIdentity`           | `applyCommittedActivation` (reset on crash)                                                                         | `applyCommittedActivation`                                               |
| `messages`                  | `servePull`, `serveJoin` (`.hybrid`, attested target; pull checks active membership, join checks latest membership) | `receiveKey`                                                             |
| `lifecycle`                 | `initialState`, `initAsJoiner`, `crash`                                                                             | every local hook                                                         |

**Abstractions and limits:** cryptography and attestation freshness are symbolic, periodic tasks (pull, ack) fire nondeterministically, and the ack RPC is modelled as one atomic step.

## Message flows

Solid arrows are off-ledger RPCs (key gossip and join responses over attested hybrid TLS, and acks to the primary); dashed arrows are consensus replication.

<details>
<summary>Happy path (scenario <code>happyPath</code>)</summary>

```mermaid
sequenceDiagram
    participant N1 as Node 1 (primary)
    participant N2 as Node 2
    participant N3 as Node 3
    participant N4 as Node 4 (joiner)
    Note over N1: commitKey: generate key K in RAM, append commitment
    N1-->>N2: replicate commitment
    N1-->>N3: replicate commitment
    Note over N1,N3: commitment globally committed: nodes without K start pulling
    N2->>N1: pull (hybrid, N2 active and attested)
    N1->>N2: deliver K
    N3->>N2: pull (hybrid, N3 active and attested)
    N2->>N3: deliver K
    Note over N1: ack from itself: record ack N1
    N2->>N1: ack K
    N3->>N1: ack K
    Note over N1: K matches the commitment: record acks N2, N3
    Note over N1: every active member acked: writeActivation, then sign under the joint identity
    N1-->>N2: replicate acks, activation and signature
    N1-->>N3: replicate acks, activation and signature
    Note over N2,N3: activation in local log: sign under the joint identity
    Note over N1,N3: activation globally committed: every node serves under the joint identity
    N4->>N1: join (hybrid, N4 trusted and attested)
    N1->>N4: snapshot and K
```

</details>

<details>
<summary>Retry path: the primary fails before gossip (scenario <code>stallThenRetry</code>)</summary>

```mermaid
sequenceDiagram
    participant N1 as Node 1 (primary)
    participant N2 as Node 2
    participant N3 as Node 3
    Note over N1: commitKey: generate key K in RAM, append commitment
    N1-->>N2: replicate commitment
    N1-->>N3: replicate commitment
    Note over N1: crash: K is lost with node 1's RAM
    Note over N2,N3: N2 elected primary; no node holds K, so no pull, ack or activation succeeds
    Note over N2,N3: rollout stalls; both keep running under the classical identity
    Note over N2: governance retry: commitKey generates K2, wiping K's acks
    N2-->>N3: replicate commitment
    N3->>N2: pull (hybrid)
    N2->>N3: deliver K2
    N3->>N2: ack K2
    Note over N2: record acks N2, N3; crashed N1 has not acked
    Note over N2: governance removes N1 from the configuration
    Note over N2: every active member acked: writeActivation
    N2-->>N3: replicate activation
    Note over N2,N3: both sign and serve under the joint identity
```

</details>

## Scenarios and validation

[`Tests/Scenarios.lean`](PqIdentity/Tests/Scenarios.lean) runs fixed scripted schedules via `#eval run` during module elaboration (imported by `PqIdentity.lean`) and fails elaboration if an assertion breaks.
The scripts cover the happy path (including a post-activation join), a node added mid-rollout that must ack before activation, a primary crash after the acks are committed, and a primary crash before gossip that stalls the rollout until a governance retry.
Each scenario is written in the verbs of [`Tests/ScenarioDsl.lean`](PqIdentity/Tests/ScenarioDsl.lean), with `beat`s that follow the diagram steps.
To add a scenario, define a `Scenario Unit` and call `runScenario` on it from `run` in `Tests/Scenarios.lean`.

Install Lean through [elan](https://lean-lang.org/install/), then run from `lean/pq-identity/`:

```sh
lake build PqIdentity.Tests.Scenarios            # build the model and elaborate scenarios
lake env lean PqIdentity/Tests/Scenarios.lean    # re-run scenarios even when cached
lake check --inadvisably-no-sandbox              # build PqIdentity (incl. scenarios) and kernel-check proofs
lake exe check-imports                           # verify layer imports (run after building PqIdentity)
lake lint                                        # run Lean built-in linters
../../scripts/lean-format-checks.sh pq-identity  # check formatting via leanfmt
```

`lake check --inadvisably-no-sandbox` executes build-time code (which must be trusted) and verifies all proofs against Lean's standard axiom allowlist with no `sorry`.
See [`lean/AGENT.md`](../AGENT.md) for the import-layer and proof conventions.
