# ML-DSA service identity rollout model

An executable Lean model of the live ML-DSA service identity rollout proposed in [#8972](https://github.com/microsoft/CCF/issues/8972), using **off-ledger attested gossip** and **activation on unanimous off-ledger reports**:

1. **Commitment:** a governance transaction (`.commitKey`) generates a fresh ML-DSA key in RAM on the primary and writes its commitment to the ledger.
2. **Off-ledger gossip and timer:** once a node sees the commitment globally committed, it arms a local rollout timer (`.startRolloutTimer`) and, for as long as it does not hold the key, pulls it from peers over attested hybrid TLS (`.pull` / `.deliver`).
   A node that joins from then on is only served by a node that holds the key, and receives the key with its snapshot.
3. **Timer expiry (`.rolloutTimeout`):** the node marks its timer expired and keeps running, whether or not it holds the key.
4. **Reports (`.report`):** a node that holds the key tells its peers, off the ledger.
   Each node keeps the reports it received in RAM, so a new primary relies on the ones it collected itself.
5. **Activation:** a primary holding the key, with an expired timer and a report from every other node it trusts, writes the activation transaction (`.writeActivation`).
   Until then nothing happens: the rollout waits and the service keeps running under the classical identity.
   Each node signs under the joint identity once the activation transaction is in its local log (`.updateSigningIdentity`), and serves under it once the activation is globally committed (`.applyCommittedActivation`).
   As a safety net, a node missing the key at that point shuts down instead.

The rollout never costs the service its quorum: a node that stopped before reporting blocks the activation until governance retires it.

The model structure, including the wrapping of the consensus model, is shared with the timer-driven variant in [#8992](https://github.com/microsoft/CCF/pull/8992), so that the two differ only where the designs do: timer expiry stops no node, reports are new, and the activation needs them.

[`Properties.lean`](PqIdentity/Properties.lean) states the model's formal claims, including that every settled end state of a rollout either runs under the new identity or is waiting for a node of the configuration.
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
ML-DSA private keys (`NodeState.heldKeys`) and received reports (`NodeState.reports`) live in RAM across rollback and are cleared on shutdown or crash.

| State / view        | Written by                                                                                         | Read by                                                                    |
| ------------------- | -------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `consensus`         | `runLocalConsensus` (generic consensus, `sign`, rollout txs, `initAsJoiner`)                       | speculative and committed views, `sign`, `serveJoin`                       |
| `rolloutTxs`        | `appendRolloutTx` (`commitKey`, `setAttestationPolicy`, `writeActivation`)                         | `tablesOfLog`                                                              |
| `phase`, `attested` | `RolloutTables.apply` (`commitment`, `activation`, `attestationPolicy`)                            | timer hooks, gossip, `writeActivation`, `applyCommittedActivation`, `join` |
| `heldKeys` (RAM)    | `commitKey`, `receiveKey`, `initAsJoiner` (cleared on shutdown or crash)                           | gossip, timer hooks, `writeActivation`, identity hooks, `serveJoin`        |
| `rolloutTimer`      | `startRolloutTimer` (`armed`), `rolloutTimeout` (`expired`), shutdown/crash (`idle`)               | `requestKey`, `rolloutTimeout`, `writeActivation`                          |
| `signingIdentity`   | `updateSigningIdentity` (follows the local log's ledger identity)                                  | `sign` (must equal the ledger identity)                                    |
| `servingIdentity`   | `applyCommittedActivation` (reset on shutdown or crash)                                            | `applyCommittedActivation`                                                 |
| `reports` (RAM)     | `receiveReport` (cleared on shutdown or crash)                                                     | `writeActivation`                                                          |
| `messages`          | `servePull`, `serveJoin` (`.hybrid`, target trusted and attested in the sender's speculative view) | `receiveKey`                                                               |
| `lifecycle`         | `initialState`, `initAsJoiner`, `applyCommittedActivation`, `crash`                                | every local hook                                                           |

**Abstractions and limits:** cryptography and attestation freshness are symbolic, and rollout timer expiry is nondeterministic, so `.rolloutTimeout` may fire at any point after the timer is armed.

## Scenarios and validation

[`Tests/Scenarios.lean`](PqIdentity/Tests/Scenarios.lean) runs fixed scripted schedules via `#eval run` during module elaboration (imported by `PqIdentity.lean`) and fails elaboration if an assertion breaks.
The scripts cover the happy path (including a post-activation join), a path where the original primary crashes and a follower holding the key activates once the crashed node is retired, and a slow distribution where the timers expire first, every node keeps running, and the activation waits for the last report.
To add a scenario, define an `IO Unit` helper and call it from `run` in `Tests/Scenarios.lean`.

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
