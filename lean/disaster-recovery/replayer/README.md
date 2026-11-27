# Trace replay

`disaster-recovery-replay` checks the node logs of one e2e recovery scenario against the model:

```text
node logs -(DisasterRecovery/TraceValidation/Records.lean)-> records
          -(DisasterRecovery/TraceValidation/Reduction.lean)-> actions and observations, in commit order
          -(DisasterRecovery/TraceValidation.lean)-> success or discrepancy
```

It is an executable target of the shared Lake package in `lean/disaster-recovery`.
Run it from that package directory:

```bash
lake exe disaster-recovery-replay --participants N [--wait-ms N] LOG...
```

By default it waits up to 20 seconds for the nodes to log a complete scenario; `--wait-ms 0` makes any incompleteness fail immediately.
It replays the reduced trace through `Model.transitionSystem`, prints how many actions and observations it replayed, and checks the scenario.
Malformed records, records that no commit order explains, disabled actions and observation mismatches fail it immediately.
Each instruction names the log line and the rule it comes from, so a failure points back to both.

The recovery decision protocol scenarios only run in the SNP Genoa CI job, which sets `CCF_RECOVERY_TRACE=1` for its tests, and `tests/infra/remote.py` passes it on to the nodes.
After the quorum, failover and multiple-timeout scenarios in `tests/e2e_operations.py`, `tests/infra/recovery_trace.py` writes a `*_recovery_trace.json` manifest (and replays inline when `CCF_LEAN_TRACE_REPLAYER` is set locally).
The follow-up `Replay e2e traces` job in `.github/workflows/ci.yml` runs `tests/recovery_trace_validation.py` on the uploaded SNP logs to replay each manifest through `disaster-recovery-replay`.
`.github/workflows/lean.yml` checks the records of committed fixtures of those three scenarios against the schema, then builds and lints the replayer and runs `check-fixtures.sh` on them.
The replayer and model share the same [built-in linter checks](../README.md#validation).
The kernel-check job verifies both together with Lean's kernel without build sandboxing.
Run `lake check --inadvisably-no-sandbox` from the package directory as described in the [validation instructions](../README.md#validation).
This disables build isolation, not proof or axiom checking; run it only on code you trust.

## Records

When the `CCF_RECOVERY_TRACE` environment variable is set to a non-empty value, `src/node/recovery_decision_protocol.cpp` logs `RDP_TRACE` followed by one JSON object.
Every record has `node`, `sequence`, a per-node counter from 0, and `kind`:

| Kind                                                              | Emitted when                                                       |
| ----------------------------------------------------------------- | ------------------------------------------------------------------ |
| `start`                                                           | The global hook sees the protocol start in Gossiping, at `version` |
| `gossip_accepted`, `vote_accepted`, `iamopen_accepted`, `timeout` | The endpoint's locally committed function runs                     |
| `send`                                                            | A retry is about to dispatch one `message` to its `target`         |

`start` also carries the `expected_locations`.
Handler records hold the phase and timeout phase that `advance()` read and wrote (`pre`, `pre_timeout`, `post`, `post_timeout`), and any `chosen` node, `open_kind` or `restart` flag it read, wrote or logged.
An IAmOpen's `pre` and `chosen` are its own Joining writes, which `advance()` then reads.
Only handler executions whose transaction committed locally are logged, with the seqno of the TxID that CCF reported as their `version`: the version the transaction committed at if it wrote, and the version it read at otherwise.
`advance()` logs `restart: true` whenever it runs in Joining, while only `iamopen_accepted` writes `SMState = Joining` and triggers the model's restart notification; in C++, the `SMState` global hook issues the actual restart once that write is globally committed, so conflicting or rolled-back writes request none.
A vote or IAmOpen always writes, and any other write that the replay can observe changes a phase, so the replayer treats an execution that changes neither phase as a read.

Receives name their sender in `source`.
A send's `message` is `gossip`, `vote` or `iamopen`.
The sends of one retry share a `batch` and the version of the `sm_state` value the retry read, in `pre_version`.
Gossip records and sends carry the gossiped `txid`, as `"view.seqno"`.

`trace.schema.json` is the JSON Schema of the records: the fields of each kind and the values that the C++ writes for them, but none of the protocol's rules, which the replay checks.
`./replayer/check-schema.py LOG...`, which needs the `jsonschema` Python package, checks the records of node logs against it.

## Rules

The reduction orders each node's records as they committed, and tells logs that are still growing, which it waits for, from logs that no order explains, which fail.
The replay checks everything else.

| Rule           | Effect                                                                                                        |
| -------------- | ------------------------------------------------------------------------------------------------------------- |
| `config`       | Every node's `start` record carries the same `expected_locations`                                             |
| `start`        | Each node starts once, and every execution is at or after its start version                                   |
| `delivery`     | Each receive takes an earlier send of its message from its `source` that no other receive has taken           |
| `commit-order` | A node's executions run in version order; an execution that wrote nothing runs after the write at its version |
| `retry`        | A retry runs right after the `sm_state` write at the version it read                                          |
| `scenario`     | Every participant logs, no extra nodes log, each ends Opening, Open or Joining, and one opens                 |

A replayed execution checks the pre-state, runs the handler, checks that the run emitted no outputs, immediately commits its pending attempt at index zero, then checks the commit's notifications and the recorded post-state.
Executions that do not commit locally are not logged and are not replayed.
Replay checks a single non-rolled-back commit history against the model's irrevocable commits; post-local-commit rollback and global-hook timing are verified by the C++ unit tests rather than trace replay.
A retry is its action and the messages it sent.
Items of different nodes are interleaved so that each message is received after it is sent.
As in the model's network, any queued copy of a message can be the one received, so receives are matched to sends by content.

The e2e tests do not wait for the timeout from Opening to Open, so the scenario accepts Opening.
Which kind of opening a scenario should end with is left to the e2e tests: the replay already checks each recorded open kind against the model.
The scenario is checked after the replay, so its failures report how many actions and observations replayed.

## Why this is the commit order

CCF gives each transaction that writes a new version, in the order in which transactions commit, and a transaction that writes nothing reads the state at the version it reports.
So ordering a node's executions by version, with each write before the transactions that read it, is the order in which they took effect.
A retry reads one snapshot, and its messages depend only on the phase and chosen node, which are written together, so it can run right after the `sm_state` write it read.
Executions whose transactions did not commit locally are not logged, and have no effect on the KV.

A successful replay shows that one model execution explains every record: each action is enabled, and each observation matches.
It does not show behaviour that no record shows, or liveness.

## Fixtures

`fixtures/` holds the trace lines of the quorum, failover and multiple-timeout scenarios of one SNP run.
Each scenario's `invalid/` and `valid/` hold traces that the replayer must reject and accept, as diffs against the recorded ones.
`field.KIND.FIELD.N.diff` differs from them only in `FIELD` of the `N`th `KIND` record, and the others are named after how they differ.
Commit order is covered by named invalid traces rather than by ones that differ only in `version`.
`check-fixtures.sh` (which uses `jq` and `git`) replays the recorded, valid and invalid traces:

```bash
cd lean/disaster-recovery
lake build --wfail --fail-fast disaster-recovery-replay
./replayer/check-fixtures.sh
```

To refresh the fixtures from a traced SNP run, download its `logs-caci-snp-genoa` artifact and keep the `RDP_TRACE` part of each line of the three scenarios' node logs.
The `scenario.json` files do not change.
The valid and invalid traces are diffs against the recorded ones, so refreshing the recorded traces means recreating each diff, as its name describes.

```bash
gh run download RUN_ID --repo microsoft/CCF --name logs-caci-snp-genoa --dir artifact
W=artifact/build/workspace/platform_snp_platform_tests_recovery_decision_protocol
F=lean/disaster-recovery/replayer/fixtures
refresh() { for s in "${@:2}"; do grep -o 'RDP_TRACE .*' "$W$s/out" > "$F/$1/$(basename "$W$s").out"; done; }
refresh quorum _3 _4 _5
refresh timeout _timeout_3
refresh multiple-timeout _multiple_timeout_3 _multiple_timeout_4 _multiple_timeout_5
```
