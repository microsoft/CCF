# ML-DSA service identity rollout model

An executable Lean model of the live ML-DSA service identity rollout proposed in [#8972](https://github.com/microsoft/CCF/issues/8972), using **off-ledger attested gossip** and **timer-driven activation or shutdown**:

1. **Commitment:** a governance transaction (`.commitKey`) generates a fresh ML-DSA key in RAM on the primary and writes its commitment to the ledger.
2. **Off-ledger gossip and timer:** once a node sees the commitment globally committed, it arms a local rollout timer (`.startRolloutTimer`) and, while the timer is armed, pulls the private key from peers over attested hybrid TLS (`.pull` / `.deliver`).
   No acknowledgements are tracked on the ledger.
3. **Timer expiry (`.rolloutTimeout`):** a node missing the key shuts down; a node holding the key marks its timer expired.
   A primary holding the key with an expired timer writes the activation transaction (`.writeActivation`), so a follower that later becomes primary can still activate.
4. **Activation:** each node signs under the joint identity once the activation transaction is in its local log (`.updateSigningIdentity`), and serves under it once the activation is globally committed (`.applyCommittedActivation`); a node missing the key shuts down instead.
   The two protocol outcomes are that PQ activates or that quorum is lost and the service needs disaster recovery.

[`Properties.lean`](PqIdentity/Properties.lean) states the model's formal claims, including that every settled end state of a rollout runs under the new identity.
This is an end-state characterisation, not temporal liveness, and all claims are properties of the abstract model, not cryptographic security or implementation correspondence.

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
ML-DSA private keys (`NodeState.heldKeys`) live in RAM across rollback and are cleared on shutdown or crash.

| State / view        | Written by                                                                                         | Read by                                                                    |
| ------------------- | -------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `consensus`         | `runLocalConsensus` (generic consensus, `sign`, rollout txs, `initAsJoiner`)                       | speculative and committed views, `sign`, `serveJoin`                       |
| `rolloutTxs`        | `appendRolloutTx` (`commitKey`, `setAttestationPolicy`, `writeActivation`)                         | `tablesOfLog`                                                              |
| `phase`, `attested` | `RolloutTables.apply` (`commitment`, `activation`, `attestationPolicy`)                            | timer hooks, gossip, `writeActivation`, `applyCommittedActivation`, `join` |
| `heldKeys` (RAM)    | `commitKey`, `receiveKey`, `initAsJoiner` (cleared on shutdown or crash)                           | gossip, timer hooks, `writeActivation`, identity hooks, `serveJoin`        |
| `rolloutTimer`      | `startRolloutTimer` (`armed`), `rolloutTimeout` (`expired`), shutdown/crash (`idle`)               | `requestKey`, `rolloutTimeout`, `writeActivation`                          |
| `signingIdentity`   | `updateSigningIdentity` (follows the local log's ledger identity)                                  | `sign` (must equal the ledger identity)                                    |
| `servingIdentity`   | `applyCommittedActivation` (reset on shutdown or crash)                                            | `applyCommittedActivation`                                                 |
| `messages`          | `servePull`, `serveJoin` (`.hybrid`, target trusted and attested in the sender's speculative view) | `receiveKey`                                                               |
| `lifecycle`         | `initialState`, `initAsJoiner`, `rolloutTimeout`/`applyCommittedActivation`, `crash`               | every local hook                                                           |

**Abstractions and limits:** cryptography and attestation freshness are symbolic, and rollout timer expiry is nondeterministic, so `.rolloutTimeout` may fire at any point after the timer is armed.

## Message flows

Solid arrows are off-ledger traffic (key gossip and join responses over attested hybrid TLS); dashed arrows are consensus replication.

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
    Note over N1,N3: commitment globally committed: every node arms its rollout timer
    N2->>N1: pull (hybrid, N2 trusted and attested)
    N1->>N2: deliver K
    N3->>N2: pull (hybrid, N3 trusted and attested)
    N2->>N3: deliver K
    Note over N1,N3: timers expire: every node holds K, so timers become expired
    Note over N1: writeActivation, then sign under the joint identity once it is in the local log
    N1-->>N2: replicate activation and signature
    N1-->>N3: replicate activation and signature
    Note over N2,N3: activation in local log: sign under the joint identity
    Note over N1,N3: activation globally committed: every node serves under the joint identity
    N4->>N1: join (hybrid, N4 trusted and attested)
    N1->>N4: snapshot and K
```

</details>

<details>
<summary>DR path: the primary fails before gossip (scenario <code>failureNeedsDR</code>)</summary>

```mermaid
sequenceDiagram
    participant N1 as Node 1 (primary)
    participant N2 as Node 2
    participant N3 as Node 3
    Note over N1: commitKey: generate key K in RAM, append commitment
    N1-->>N2: replicate commitment
    N1-->>N3: replicate commitment
    Note over N1,N3: commitment globally committed: every node arms its rollout timer
    Note over N1: crash: K is lost with node 1's RAM
    Note over N2,N3: N2 elected primary; no surviving node holds K, so pulls cannot succeed
    Note over N2: timer expires without K: shut down
    Note over N3: timer expires without K: shut down
    Note over N1,N3: no running nodes: the service needs disaster recovery
```

</details>

## Scenarios and validation

[`Tests/Scenarios.lean`](PqIdentity/Tests/Scenarios.lean) runs fixed scripted schedules via `#eval run` during module elaboration (imported by `PqIdentity.lean`) and fails elaboration if an assertion breaks.
The scripts cover the happy path (including a post-activation join), a happy path where the original primary crashes and a follower holding the key activates, and a failure path where the primary crashes before any other node receives the key, so the service needs disaster recovery.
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
