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

`DisasterRecovery/Model/Local.lean` defines one node whose state owns a [`CCF.OCC.Store`](../common/CCF/OCC.lean) (`db`) holding six protocol tables (`phase`, `timeoutPhase`, `gossips`, `chosen`, `votes`, and `openKind`), a version counter, and a queue of pending transaction attempts.
Its phases are gossiping, voting, opening, joining, and open.
It also models a timeout lane, retries, failover, and restart notifications.
Receive and timeout handlers are `CCF.OCC.Program` transactions executed by `Local.perform`, which delegates snapshot runs (`Operation.run`) and commits (`Operation.commit index`) to `CCF.OCC.Store.start` and `CCF.OCC.Store.commit`, releases outputs through `CCF.Capabilities.release`, and handles message retries (`Operation.retry`) directly over the committed state.
`Local.perform` returns `none` for a disabled operation.
Running a failing transaction notifies a rejection and leaves the node unchanged; otherwise the attempt is queued with its staged writes, read dependencies, and outputs, without releasing outputs before commit.
Only `receiveIAmOpen` writes `joining` and stages a restart notification, so subsequent votes or timeouts in `joining` do not notify another restart.
Committing a read-only attempt releases its outputs without validation.
Committing a writing attempt validates its read dependencies against the committed store: if valid, it publishes the writes at the next version and releases the outputs; otherwise it discards the conflicting attempt and runs its event again on the committed store (queueing a fresh attempt, or notifying a rejection if it now fails).
Commits in this model are irrevocable: it models OCC conflict rollback before commit, not consensus rollback between local and global commit.
`Validation.accepted` and `Validation.rejected` represent the results of the C++ quote and certificate checks.
The model does not define that cryptography, and it does not model the C++ `nodes` table (read by receive handlers and written on first contact from a source to enforce per-location certificate stability).

[`CCF.MultiNodeTransitionSystem`](../common/CCF/MultiNodeTransitionSystem.lean) in the [common package](../common/README.md) composes copies of one local protocol into a message-passing network.
Each step executes one node once, collects its outputs with `Capabilities.record`, and appends its sends to the queue.
Delivery consumes any queued envelope, not only the first, and runs the receive handler's transaction.
Notifications are not stored in the global state.

`DisasterRecovery/Model.lean` supplies each node's recovered TxID and adds `Config.Valid` to the initial-state predicate.
The model records no history.
The proofs reconstruct sends and notifications by re-executing the recorded actions.

## Properties

The local properties are invariants of `Local.perform`.
They hold for every node state, not only reachable ones.
Each quantifies a `LocalStep` record and assumes `ValidStep`: re-executing the step yields exactly the recorded after-state and outputs.
The two commit properties additionally assume `Commits`, meaning the indexed pending attempt was produced by running its transaction on some snapshot and validates against the current store.

The global properties quantify a `Behaviour config`, a valid finite or infinite execution recording an initial state and actions paired with their destination states.
See the [shared behaviour definitions](../common/README.md#transition-systems) for indexed access and the domain convention for finite behaviours.
`Behaviour.NotificationAt` states that the recorded action at step `i`, taken by `node` between states `i` and `i + 1`, emitted a given notification.

`quorum_opener_unique` states that all `opening quorum` notifications in a behaviour originate from one node.

`restart_excludes_opening` states that a node notifying a restart in a behaviour never notifies an opening, before or after.
`Tests/OpenerRestart.lean` exercises the conflicting `IAmOpen` interleaving against this rule.

`deadlock_free` proves the [shared deadlock-freedom property](../common/README.md#transition-systems) for every recovery configuration.
Enabled stutters and rejected transactions count, so this does not assert eventual recovery or fairness.
The corresponding witness supplies a reachable initial state for every valid recovery configuration.

`quorum_open_preserves_commit` and `full_gossip_preserves_commit` conclude that the opener satisfies the CCF consensus protocol's vote freshness check against a strict majority of the recovered ledgers.
`LogUpToDate` is that check, comparing view and then sequence number, as in `recv_request_vote` in `src/consensus/aft/cft.h`.
The first property requires each voter to have received its own gossip; without this premise, `Tests/QuorumCommit.lean` exhibits a stale node opening by quorum.
The second requires a state in which every node's gossip equals `config.recovered`, and it also covers failover openings.

Each safety theorem has a corresponding `_witness` lemma asserting that for every valid configuration (with at least two expected locations for the full-gossip and restart witnesses), some valid behaviour or step satisfies its premises.
`ValidConfig` restricts `Model.Config` to configurations satisfying the existing `Config.Valid` predicate without changing the model configuration type.
The full-gossip and restart witnesses need at least two expected locations because a single vote already forms a quorum in a single-location configuration and a failover opener needs a peer to notify.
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

`--wfail` treats all build warnings, including `sorry`, as errors.
`--fail-fast` stops scheduling new build jobs after the first failure.
`lake lint` runs Lean's built-in linters.
The Lake package enables the complete `linter.extra` set (duplicated namespaces, unnecessary `<;>`, unreachable tactics, and unused decidability instances), plus `linter.missingDocs`, `linter.omit`, `linter.loopingSimpArgs`, `linter.redundantVisibility`, and `linter.unusedVariables.analyzeTactics`.
These supplement Lean's default checks, and linter findings fail validation.
The options are set in `lakefile.toml` so ordinary builds use them too; `lake lint` also runs the environment checks on the built declarations.
The opt-ins are explicit rather than `linter.all`, which would enable every optional linter registered by dependencies.
Lean's internal-module and collection-variable naming conventions, and its debugging-only `linter.tacticCheckInstances`, are not enabled.

The package also sets `autoImplicit = false`, requiring declaration headers to bind their parameters explicitly rather than silently introducing undeclared names.
This applies to ordinary Lake builds as well as CI.

The model, proofs, tests, and replayer use Lean's module system.
The properties entrypoint publicly imports the model types and property helpers used by its statements, while its implementation imports remain private.
Proof modules and the assembled root follow the shared [dependency import contract](../common/README.md#dependency-imports); import additional facilities explicitly rather than relying on incidental reexports.
`@[expose] public section` keeps definitions used by cross-module proofs transparent; runtime-only helpers remain private.
`mk_all --module` generates the corresponding package-level import root.

Proofs that evaluate upstream implementations use narrowly scoped `import all` directives to retain access to those definitions.

`runLinter` uses Batteries' declaration-lint driver, including the slow checks, over every module imported by `CCF.lean`, `DisasterRecovery.lean`, and `replayer.Main`.
It lints our declarations rather than dependencies, and findings fail the command.
The package's default targets are the complete library and the replayer executable.
Canonical scenario and state-enumeration checks run with `#eval` when `Tests/CanonicalTests.lean` is built, and assertion failures fail the build.
Their runner is namespaced, leaving the replayer as the only `main` entrypoint so both targets can be checked together.

`lake check`, introduced in [Lean 4.35](https://lean-lang.org/doc/reference/4.35.0/releases/v4.35.0/), builds and exports all default targets, then rechecks the export with Lean's kernel.
It also checks axiom dependencies, rejecting any use of axioms other than `propext`, `Classical.choice`, and `Quot.sound`, so a separate axiom-audit dependency is unnecessary.
The checked targets include the complete library import root, canonical tests, and replayer, not just the exported property theorems.
These supplement the executable model and behaviour tests.
The `--inadvisably-no-sandbox` flag allows the check to build the shared modules directly from `../common`.
It disables build isolation, not proof or axiom checking; run it only on code you trust.
CI checks the package in an Ubuntu 26.04 job using disk-backed temporary storage.
Additional bundled checkers are not enabled.

### CI package isolation

The [Lean workflow](../../.github/workflows/lean.yml) checks `consensus`, `common`, `consistency`, `disaster-recovery`, and `kv` in one matrix with fail-fast disabled, using the same [package workflow](../../.github/workflows/lean-package.yml).
Each invocation has its own checkout and writable build directories, including `common/.lake`, because the packages reference `../common` without copying it.
Kernel and axiom checking precedes import/architecture checking, formatting, linting, and package-specific fixtures.
Common receives its own kernel, import, and lint checks; the disaster-recovery formatting selector also covers common and tracked Lean files outside `lean/`.
Recovery schema validation and positive/negative replay fixtures run in the disaster-recovery job.

Native CCF consensus and KV captures run independently of package checking.
The [CCF consensus replay job](../consensus/replay/README.md#ci-captures-and-replay) and the KV replay job each wait only for their corresponding native captures and build their own replay executable without depending on the package matrix.
The final check retains the name `Lean models and proofs` and requires all package checks, captures, and replay to succeed.
Failed, cancelled, skipped, or missing prerequisites cannot yield a successful gate; a cancelled workflow may cancel the gate itself.
The gate also rejects package inventory drift.
Adding or removing a package requires updating the workflow matrix, gate inventory, reusable workflow input validation, and formatting ownership.

Concurrency trades additional simultaneous runners and repeated dependency setup/builds for potential wall-time reduction.
It is not a same-hardware speedup, and actual latency and aggregate runner minutes need matched CI measurements.

See [Formatting](#formatting) for the [leanfmt](https://github.com/duckki/leanfmt) check.
To update a tool dependency without changing the toolchain, run `lake update --keep-toolchain <package>`.

## Formatting

Install Lean via [elan](https://lean-lang.org/install/) before the first formatting check.
From the repository root, check every tracked `.lean` file:

```console
scripts/lean-format-checks.sh
```

To apply formatting fixes, run:

```console
scripts/lean-format-checks.sh -f
```

The script builds the model's imported modules and runs the pinned leanfmt dependency.
The Lean CI workflow runs the same check after the proof checks.
Files outside `lean/` are included; untracked files and downloaded dependencies are excluded.
Add new Lean files to Git before running the check.
