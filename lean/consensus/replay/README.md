# CCF consensus protocol trace replay

Replay native `cft_driver` captures against the Lean model of the CCF consensus protocol.
The existing `cft_scenario_test` collects native traces; `consensus-replay` validates one trace per invocation.

## Run replay

Install the [native build prerequisites](../../../doc/contribute/build_ccf.rst), [Lean](https://lean-lang.org/install/) and Python `msgpack`.
The Lean version is [pinned](../../lean-toolchain).
From `lean/consensus`, build the validator and validate a saved trace:

```sh
lake build --wfail consensus-replay
./.lake/build/bin/consensus-replay path/to/trace.msgpack
```

To read a trace, [`dump-trace.py`](../../../scripts/dump-trace.py) dumps it as NDJSON, a record per line, which [`pack-trace.py`](../../../scripts/pack-trace.py) packs again:

```sh
../../scripts/dump-trace.py < path/to/trace.msgpack | grep -n ccf.cft
```

Replay names a record as `<trace>:<n>`, by its number among the records of every tag: it is line `n` of the dump, which `grep -n` prefixes.

To generate captures, build the native driver and run the existing scenario test.
The driver links the [scenarios](../../../tests/cft_scenarios/README.md), which are Lean programs, so CMake must find `lake`.
Use a fresh build directory to avoid replaying stale captures from earlier runs.
This needs Python `msgpack` available to CTest:

```bash
set -euo pipefail
cmake -S ../.. -B /tmp/cft-build -GNinja
cmake --build /tmp/cft-build --target cft_driver
ctest --test-dir /tmp/cft-build -VV -R '^cft_scenario_test$' --no-tests=error
for trace in /tmp/cft-build/consensus/raw/*.msgpack; do
  ./.lake/build/bin/consensus-replay "$trace"
done
```

The scenario runner writes the raw MessagePack records to `consensus/raw/`.
The Fluentd tag is `ccf.cft`; packet message names are unprefixed, for example `append_entries` and `request_vote`.

## Replay contract

A trace is a stream of Fluentd Forward MessagePack records `[tag, EventTime|nil, {pid, m_ts, msg}]` from all nodes, in any record order, where `pid` identifies the process that emitted the record.
Replay skips records whose `tag` is not `ccf.cft` without UTF-8 decoding their payloads, so a capture may hold events of other tags such as `ccf.log`.
It reads a `ccf.cft` record into the type of its `fn` (event function name), using the compact 2-3 character wire keys defined in [`cft_trace_msgpack.h`](../../../src/consensus/aft/cft_trace_msgpack.h): `fn` is the first key of `msg`, and `msg` the first key of a `pkt` (packet).
Other keys may be in any order; an unknown key is skipped in an event, and rejected in a `st` (state) or a `pkt` (packet).
A record which does not read as its type fails the trace, with `--lenient` too.
Replay orders each process's records by `m_ts`, a counter that must not repeat within the process and may have gaps because other tags share it.
It then splits events into one stream per node; a process may trace several nodes, as `cft_driver` does, but each node's records must come from one process.
Native code emits consensus events while holding the node's consensus lock, so a node's `m_ts` order is the order of its lock holds, whichever threads took them.
Every protocol event must match a named rule; the node whose stream starts with bootstrap selects the initial singleton membership.
Bootstrap accepts bare ticks and nominations before genesis, which native code runs asynchronously after the first node becomes leader, and a flush of the genesis entry.
Rules reduce each node's stream independently into groups, one per hold of the consensus lock, and read action inputs from its events; only top-level alternatives backtrack.
A native `replicate` event and the entries that follow it, each starting with its `replicate_entry` event, form one group and one model append, so the model checks commit once per batch, as CCF does.
A `replicate` call rejected at its first entry traces no entries and appends nothing.
Snapshot installation runs its `add_configuration` and `retired_committed_tx` hooks outside the lock, before the node's `init_as_backup`; the hooks form no group, so the initialization's group starts at `init_as_backup` and groups that fall between them, such as ticks of any node, replay as usual.

After bootstrap, each group emits one read-only observation before its model actions, comparing the native group's entry snapshot with the current model state.
A tick with no action emits no group, so its snapshot is not compared: the node's next group compares the state it starts from.
A trace may so have no group at all.

A receive gives the node the message that its own events describe, whose rendered packet has exactly the native packet's fields, with equal values.
Nothing is delivered for a `drop_pending_to`, so it emits no observation or action.
After each rule's actions, the envelopes they queued must equal the rule's native sends, as a multiset of target and rendered packet.

## Per-node validation

Replay validates each node alone, in three steps.

1. **Reduce:** the rules turn one node's events into its groups, up to the first event that no rule reads.
2. **Validate:** [`validate`](../Consensus/Replay/Interpreter.lean) runs the node's groups on `Node.step` from its initial state, comparing the boundary snapshots and the multiset of sends, up to the first group that does not validate.
3. **Report:** `watermark` is the minimum over nodes of the fraction of the node's events that are both reduced and validated.

No step reads another node's state; the [cross-node checks](#cross-node-checks) then compare what the nodes observed.

`consensus-replay TRACE.msgpack` requires every event to reduce and every group to validate.
`--lenient` is for a capture that was cut short, which CI may not assume complete.
Reduction then ends at the first event that no rule reads, whatever the reason, as it did before.
Validation ends before a node's last group if that group is incomplete: the model sent a packet which the trace does not show.
A group which contradicts the model, by a snapshot, a disabled action, a send the model did not make or an entry it did not apply, is an error in either mode.

A node's own events give every input of its model:

- **Receive:** votes, responses and empty heartbeats are fully determined by the packet. A packet omits the entries of a nonempty AppendEntries, so they are those the node holds, then those it traced applying: each `execute_append_entries_sync` gives the view, seqno and signature flag of one, and the hooks that follow give its configuration and retirements. An entry the node rejected unread is a placeholder, which the model must not apply.
- **Join:** `init_as_backup` gives the snapshot's seqno, view and term history, the first seqno of each view, and the hooks before it give the snapshot's configurations and retirements. The node's log is built from these: each entry's term, and the signature that ends it. Which earlier entries were signatures is not traced, and the node does not depend on it.

Replay uses `seqno - 1` as the model's request ID of a transaction, so every node names an entry alike without coordination.

## Cross-node checks

After the nodes validate alone, `validate` checks them against each other.

- **Every receive has a send:** the packets that nodes received must be among the packets that their sources traced sending, as a multiset of source, destination and packet. A packet that was sent need not be received. A node's trace can end before its last sends, which other nodes still receive, so with `--lenient` a receive with no send is not an error: the result counts such receives as `unsent`, which is 0 otherwise.
- **Logs behind signatures align:** nodes that hold the same signature, by index and term, must hold the same entries behind it, back to the signature before: term, signature flag, configuration and retirements. Signature by signature, they so hold the same log up to it. This compares what each node observed whenever its log gained a signature, so it is an error with `--lenient` too. A snapshot's entries are inferred rather than observed, so they are not compared; the signatures the joiner applies afterwards are.

The e2e test infrastructure knows when a capture is not cut short: a node that exits cleanly logs how many events each of its trace sinks dropped, and a killed node logs nothing.
If every node of a network reports none for the capture's sink, [`network.py`](../../../tests/infra/network.py) ends the capture with a `capture.complete` record, which replay skips like any record of another tag.
[`cft_trace_validation.py`](../../../tests/cft_trace_validation.py) still replays every capture with `--lenient`, and fails a complete one whose `unsent` is not 0.

Packets are paired by their fields alone: `m_ts` orders one process only and `ts` is subject to clock skew, so replay does not check that a send precedes its receive.
Nodes do not yet trace the Merkle root that a signature signs, so the alignment check compares the model's entries, not the ledger's.

[`check-per-node.py`](check-per-node.py) checks exact watermarks for captures cut short, that a capture altered elsewhere is an error, and that the cross-node checks reject a receive with no send and logs that differ behind a signature.

```sh
python3 replay/check-per-node.py .lake/build/bin/consensus-replay
```

## Source and checks

- [`Trace.lean`](../Consensus/Replay/Trace.lean): the types of trace records, each declared with the reader of its MessagePack map.
- [`Input.lean`](../Consensus/Replay/Input.lean): read events, order and split them into per-node streams and collect identities.
- [`Reduction.lean`](../Consensus/Replay/Reduction.lean): named rules, each reducing one lock hold of a node, explicit boundaries and rule-tagged snapshot checks.
- [`Groups.lean`](../Consensus/Replay/Groups.lean): runs the rules over each node's stream, taking each rule's instructions as a group.
- [`Interpreter.lean`](../Consensus/Replay/Interpreter.lean): instructions and groups, and the validation of each node's groups on the model of that node, then of the nodes against each other.
- [`ReplayMain.lean`](ReplayMain.lean): single-trace validation CLI.
- [`cft_scenarios_runner.py`](../../../tests/cft_scenarios_runner.py): existing native scenario runner and capture generation.

See [failure fixtures](fixtures/README.md) for examples and expected diagnostics.
