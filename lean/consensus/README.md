# CCF consensus protocol model

An executable Lean model of the CCF consensus protocol ([`src/consensus/aft/cft.h`](../../src/consensus/aft/cft.h)) and the safety properties it is intended to satisfy.
It assumes familiarity with the [CCF consensus protocol documentation](../../doc/architecture/consensus/index.rst).

## Source map

| Area                                   | Source                                                                                                                         |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| Node state, log entries, log queries   | [`Model/NodeState.lean`](Consensus/Model/NodeState.lean)                                                                       |
| Configurations, quorums, retirement    | [`Model/ClusterConfig.lean`](Consensus/Model/ClusterConfig.lean) (`activeConfigurations`, `hasQuorum`, `NodeState.retirement`) |
| Messages                               | [`Model/Messages.lean`](Consensus/Model/Messages.lean)                                                                         |
| Protocol policy (one node's step)      | [`Model/Node.lean`](Consensus/Model/Node.lean) (`Node.step`, `receive`, `act`, `highestCommittableIndex`, `eligiblePeers`)     |
| Initial states and network composition | [`Model.lean`](Consensus/Model.lean) (`initialNodeState`, `transitionSystem`)                                                  |
| Safety theorems and witness lemmas     | [`Properties.lean`](Consensus/Properties.lean)                                                                                 |
| Valid initial memberships              | [`Properties/Config.lean`](Consensus/Properties/Config.lean)                                                                   |
| Supporting proofs and executions       | [`Proofs/`](Consensus/Proofs)                                                                                                  |
| Action-trace tests                     | [`Tests/CanonicalTraces.lean`](Consensus/Tests/CanonicalTraces.lean)                                                           |

Transition systems, behaviours, effects and network composition come from the local [`ccf_common` package](../common/README.md).
Each node reads membership, quorums and retirement from its own ledger; there is no model-wide configuration after initialization.
Initialization takes a nonempty initial voting membership, whose smallest member starts as primary with the genesis configuration transaction.
Production starts with singleton voting membership; the model also accepts multi-node initial configurations supported by the consensus testing infrastructure.
Actions are local inputs (including timeouts) or delivery of a queued message; no clock is modeled.

## Scope

Like CCF's `init_as_backup`, a fresh node may initialize once as a follower: with an empty ledger in term zero, or from another node's committed ledger prefix ending at a signature, in that signature's term.
Crashes are not modeled, so a committed prefix keeps its history, and a valid snapshot, fetched from another node or read from a local file, is such a prefix ([`Model.networkStep`](Consensus/Model.lean)).
The join protocol is not modeled: a configuration may add any node, and a fresh node may instead follow from its first AppendEntries.
Node identities are never reused, so a configuration may not name a node removed by an earlier configuration in the same log.
There are no fairness assumptions or guarantees of eventual election or commitment.

## Validation

Install Lean via [elan](https://lean-lang.org/install/), then run from this directory:

```sh
lake build --wfail --fail-fast
lake exe check-imports
lake lint
lake exe replay-checks
../../scripts/lean-format-checks.sh consensus
```

Run `lake check` only in CI, not locally.
The [kernel check](replay/README.md#kernel-checks) builds with compiler warnings, including `sorry`, treated as errors, before replaying the compiled proofs in Lean's kernel and rejecting nonstandard axioms.
Kernel tracing reports the declarations checked during compilation; cached modules do not emit fresh compilation traces.
CI runs this before import coverage, formatting, and linting so the initial build and its traces occur in this step.
The build also runs explicit action traces from an initialized network: committing a client request, and adding two nodes, one joining from a snapshot, then electing a new primary and committing another request.
The reconfiguration trace checks each node's ledger before delivery, after setup, after replication and commitment, after election, and after the new primary's client request.
Append regressions check configuration heartbeats followed by flushing, pre-commit packet headers, per-entry flushing, term-bounded packets, and atomic rejection of invalid flush choices.
These are regression examples, not exhaustive checking.
CI runs `lake check` separately for each default target, `Consensus`, `consensus-replay` and `MidTrace`, and for `consensus-reduction` and `consensus-midtrace`.
`consensus-reduction` and `consensus-midtrace` are not default targets, since every executable defines `main` and no two can be checked in one environment.
It runs without sandboxing here, so build-time code must be trusted.
`Consensus.lean` reexports `Properties.lean` and the replay API transitively, while importing tests privately.
The shared `check-imports` command rejects modules missing from that import closure.

## Proofs

[`Properties.lean`](Consensus/Properties.lean) contains the full theorem and witness-lemma statements, with one-line proof links into `Proofs/`.
Import `Consensus.Properties` and use `Consensus.Properties.<name>` for these declarations.
Proof modules follow the shared [dependency import contract](../common/README.md#dependency-imports); import additional facilities explicitly rather than relying on incidental reexports.
`Proofs/Direct.lean` establishes node-local commit invariants; `Proofs/SafetyInvariant.lean` establishes the cross-node history invariant, in the `Consensus.Proofs.Safety` namespace, used for election safety and committed-log comparability.
[`Proofs/Witnesses.lean`](Consensus/Proofs/Witnesses.lean) supplies the checked witness implementations, using shared execution-construction helpers in [`Proofs/GenericWitnesses.lean`](Consensus/Proofs/GenericWitnesses.lean).
The safety-invariant proof remains independent of the witness construction, allowing Lake to check them in parallel.
`Proofs/Deadlock.lean` proves deadlock freedom after bootstrapping on top of the cross-node history invariant, so it imports `Proofs/SafetyInvariant.lean` with `import all`.

To list the safety-invariant declarations used by the exported theorems, run `lake env lean scripts/invariant-dependencies.lean`.

## Trace replay

The [trace replayer](replay/README.md) checks finite driver observations against direct model transitions, independently of proofs.
It checks each native send against the model, delivers any matching queued packet, treats undelivered packets as lost, and never repairs model state.
The current native Fluentd capture path and replay's assurance limits are documented there.

### Mid-trace validation

`consensus-midtrace` checks a suffix of a trace whose start is missing, such as a capture that begins mid-run, by searching for an initial state that satisfies consensus invariants and from which the model replays the suffix.
`consensus-reduction --trace` writes a trace's groups as self-contained NDJSON lines for it to read, so a Unix slice selects the suffix:

```sh
lake exe consensus-reduction --trace path/to/trace.msgpack | lake exe consensus-midtrace check --json
lake exe consensus-reduction --trace path/to/trace.msgpack | tail -n 100 | lake exe consensus-midtrace check --json
```

It needs an SMT solver, `yices-smt2` on `PATH` by default or another one given with `--solver PATH`.
See [`MidTrace/Properties.lean`](midtrace/MidTrace/Properties.lean) for the checked certification theorems and their witnesses.
The [MidTrace README](midtrace/README.md) documents its guarantees, bounds, performance and usage.
