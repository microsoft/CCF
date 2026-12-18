# Lean disaster recovery model

This package contains a Lean model of CCF's recovery decision protocol (`src/node/recovery_decision_protocol.cpp`), its safety properties, machine-checked proofs of those properties, and a replayer that checks recorded C++ runs against the model.
The public proof API is `DisasterRecovery.Properties`; its full theorem statements link to implementations under `DisasterRecovery/Proofs/`.

## Contents

| Purpose                              | Location                                        |
| ------------------------------------ | ----------------------------------------------- |
| Safety theorems and witness lemmas   | `DisasterRecovery/Properties.lean`              |
| Single-node protocol                 | `DisasterRecovery/Model/Local.lean`             |
| Network composition                  | `DisasterRecovery/Model.lean`, `../common/CCF/` |
| Definitions used by the statements   | `DisasterRecovery/Properties/Utils.lean`        |
| Proof implementations                | `DisasterRecovery/Proofs/`                      |
| Executable checks and behaviours     | `DisasterRecovery/Tests/`                       |
| Replay of recorded C++ traces        | `DisasterRecovery/TraceValidation.lean`         |
| Parsing and ordering of those traces | `DisasterRecovery/TraceValidation/`             |
| Replayer executable and test traces  | `replayer/`                                     |

Human review covers the model, the full theorem and lemma statements in `Properties.lean`, the definitions they use, and their one-line references to proof implementations.
The proof implementations under `Proofs/` are verified by the build and `lake check` and are marked `linguist-generated` in `.gitattributes`.
Lake checks independent proof modules in parallel; the global witness constructions share the execution helpers in `Proofs/Evaluation.lean`.

## Model

`Model/Local.lean` defines one node.
Its phases are gossiping, voting, opening, joining, and open.
It also models a timeout lane, retries, failover, and restart.
`Local.step` returns `none` for a disabled event.
For an enabled event it returns the next state and invokes the host's `send` and `notify` callbacks.
A rejected receive is an enabled step that emits a notification.
`Validation.accepted` and `Validation.rejected` represent the results of the C++ quote and certificate checks.
The model does not define that cryptography.

[`CCF.MultiNodeTransitionSystem`](../common/CCF/MultiNodeTransitionSystem.lean) in the [common package](../common/README.md) composes copies of one local protocol into a message-passing network.
Each step executes one node once, collects its outputs with `Capabilities.record`, and appends its sends to the queue.
Delivery consumes any queued envelope, not only the first.
Notifications are not stored in the global state.

`Model.lean` supplies each node's recovered TxID and adds `Config.Valid` to the initial-state predicate.
The model records no history.
The proofs reconstruct sends and notifications by re-executing the recorded actions.

## Properties

The local properties are invariants of `Local.step`.
They hold for every node state, not only reachable ones.
Each quantifies a `LocalStep` record and assumes `ValidStep`: re-executing the step yields exactly the recorded after-state and outputs.

The global properties quantify a `Behaviour config`, a valid finite or infinite execution recording an initial state and actions paired with their destination states.
See the [shared behaviour definitions](../common/README.md#transition-systems) for indexed access and the domain convention for finite behaviours.
`Behaviour.NotificationAt` states that the recorded action at step `i`, taken by `node` between states `i` and `i + 1`, emitted a given notification.

`quorum_opener_unique` states that all `opening quorum` notifications in a behaviour originate from one node.

`deadlock_free` proves the [shared deadlock-freedom property](../common/README.md#transition-systems) for every recovery configuration.
Enabled stutters after completion count, so this does not assert eventual recovery or fairness.
The corresponding witness supplies a reachable initial state for every valid recovery configuration.

`quorum_open_preserves_commit` and `full_gossip_preserves_commit` conclude that the opener satisfies the CCF consensus protocol's vote freshness check against a strict majority of the recovered ledgers.
`LogUpToDate` is that check, comparing view and then sequence number, as in `recv_request_vote` in `src/consensus/aft/cft.h`.
The first property requires each voter to have received its own gossip; without this premise, `Tests/QuorumCommit.lean` exhibits a stale node opening by quorum.
The second requires a state in which every node's gossip equals `config.recovered`, and it also covers failover openings.

Each safety theorem has a corresponding `_witness` lemma asserting that, for every valid configuration, some valid behaviour or step satisfies its premises.
`ValidConfig` restricts `Model.Config` to configurations satisfying the existing `Config.Valid` predicate without changing the model configuration type.
The full-gossip witness includes a failover opening and requires at least two expected locations, since a single vote already forms a quorum in a single-location configuration.
`Tests/Witnesses.lean` applies each public witness lemma to its corresponding safety theorem.

Freshness is a necessary condition for election, not a definition of commitment in CCF.
`update_commit` additionally requires a current-term signature replicated on a majority, and the [consensus safety properties](../consensus/Consensus/Properties.lean) are stated on committed log prefixes.
The model stores only the last signed TxID of each ledger, so this package does not prove committed-prefix preservation.
Eventual-progress and fairness properties are out of scope.

## Trace validation

`DisasterRecovery/TraceValidation.lean` and the modules in `DisasterRecovery/TraceValidation/` check C++ runs recorded with the `CCF_RECOVERY_TRACE` environment variable set against `Model.transitionSystem`.
[`replayer/README.md`](replayer/README.md) describes the records, the reduction rules, where CI runs it, and what a successful replay does and does not show.

## Validation

Run the following commands from this directory:

```console
lake build --wfail --fail-fast
lake exe check-imports
lake build CCF
lake lint
lake exe runLinter --no-build CCF DisasterRecovery replayer.Main
./replayer/check-fixtures.sh
lake check --inadvisably-no-sandbox
```

See the [shared validation settings](../README.md#validation), [CI package isolation](../README.md#ci-package-isolation), and [formatting commands](../README.md#formatting).

The model, proofs, tests, and replayer use Lean's module system.
The properties entrypoint publicly imports the model types and property helpers used by its statements, while its implementation imports remain private.
Proof modules and the assembled root follow the shared [dependency import contract](../common/README.md#dependency-imports); import additional facilities explicitly rather than relying on incidental reexports.
`@[expose] public section` keeps definitions used by cross-module proofs transparent; runtime-only helpers remain private.
`mk_all --module` generates the corresponding package-level import root.

Proofs that evaluate upstream implementations use narrowly scoped `import all` directives to retain access to those definitions.

`runLinter` checks every module imported by `CCF.lean`, `DisasterRecovery.lean`, and `replayer.Main`.
The package's default targets are the complete library and the replayer executable.
Canonical scenario and state-enumeration checks run with `#eval` when `Tests/CanonicalTests.lean` is built, and assertion failures fail the build.
Their runner is namespaced, leaving the replayer as the only `main` entrypoint so both targets can be checked together.

`lake check` covers the complete library import root, canonical tests, and replayer, not just the exported property theorems.
These checks supplement the executable model and behaviour tests.
