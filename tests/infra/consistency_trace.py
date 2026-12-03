# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
"""Check consensus protocol traces against the lean/consistency model.

Nodes export their ccf.cft trace events to a local collector. Tests add only
what nodes cannot observe: transaction statuses reported to clients. The joint
trace is replayed by consistency-replay.
"""

import contextlib
import json
import os
import struct
import subprocess
import threading
import time

from loguru import logger as LOG

import infra.fluentd

# The consensus events that the consistency replayer uses.
FUNCTIONS = ("become_leader", "send_request_vote", "replicate_entry", "commit")

# Upper bound on the nodes started by one test.
MAX_NODES = 64

# The trace recorded by the current thread, if any: record key to
# (nanoseconds since the epoch, per-process sequence number, record).
_recording = threading.local()


def tx_status(body, ts=None):
    """Record a transaction status given to a client: the body of a /tx response."""
    events = getattr(_recording, "events", None)
    if events is not None:
        view, seqno = body["transaction_id"].split(".")
        msg = {
            "fn": "tx_status",
            "vw": int(view),
            "sn": int(seqno),
            "status": body["status"],
        }
        events[("client", len(events))] = (ts or time.time_ns(), 0, {"msg": msg})


def _consistency_profile_file():
    profile_file = os.environ.get("LLVM_PROFILE_FILE")
    if not profile_file:
        return None
    directory, filename = os.path.split(profile_file)
    return os.path.join(directory, f"consistency-{filename}")


@contextlib.contextmanager
def _profile_for_consistency(args):
    profile_file = _consistency_profile_file()
    if not profile_file:
        yield
        return
    had_profile = hasattr(args, "llvm_profile_file")
    prev_profile = getattr(args, "llvm_profile_file", None)
    args.llvm_profile_file = profile_file
    try:
        yield
    finally:
        if had_profile:
            args.llvm_profile_file = prev_profile
        elif hasattr(args, "llvm_profile_file"):
            delattr(args, "llvm_profile_file")


@contextlib.contextmanager
def recording(args):
    """Trace the nodes started with args, then replay the trace.

    Does nothing unless CCF_LEAN_CONSISTENCY_REPLAYER names the replayer,
    except tagging args.llvm_profile_file when LLVM_PROFILE_FILE is set so
    coverage can distinguish consistency-traced nodes from untraced processes
    in the same test. The body must stop its nodes. The trace is not replayed
    if the body raises.
    """
    with _profile_for_consistency(args):
        replayer = os.getenv("CCF_LEAN_CONSISTENCY_REPLAYER")
        if not replayer:
            yield
            return
        events = {}

        def node_event(tag, timestamp, record):
            if tag == "ccf.cft" and record["msg"]["fn"] in FUNCTIONS:
                seconds, nanos = struct.unpack(">II", timestamp.data)
                # Keyed by origin, as delivery retries can duplicate records.
                events[(record["pid"], record["m_ts"])] = (
                    seconds * 10**9 + nanos,
                    record["m_ts"],
                    record,
                )

        path = os.path.join(args.workspace, f"{args.label}_consistency_trace.ndjson")
        had_observability = hasattr(args, "observability")
        prev_observability = getattr(args, "observability", None)
        try:
            with infra.fluentd.Collector(MAX_NODES, node_event) as collector:
                endpoint = {**collector.endpoint, "tag-prefix-allow-list": ["ccf.cft"]}
                args.observability = {"fluentd": [endpoint]}
                _recording.events = events
                yield
        finally:
            _recording.events = None
            if had_observability:
                args.observability = prev_observability
            elif hasattr(args, "observability"):
                delattr(args, "observability")
            ordered = sorted(events.values(), key=lambda e: e[:2])
            with open(path, "w", encoding="ascii") as f:
                f.writelines(
                    json.dumps({"ts": ts, **record}) + "\n" for ts, _, record in ordered
                )
        result = subprocess.run(
            [replayer, path], capture_output=True, text=True, check=False
        )
        assert (
            result.returncode == 0
        ), f"Lean consistency replay failed:\n{result.stdout}{result.stderr}"
        LOG.info(result.stdout.strip())
