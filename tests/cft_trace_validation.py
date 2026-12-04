#!/usr/bin/env python3
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
"""Replay the --capture-trace captures under the given directories against
the Lean model of the CCF consensus protocol.

usage: cft_trace_validation.py CONSENSUS_REPLAY DIRECTORY...

A capture may be incomplete, for example if a node was killed, so replay need
not validate every event. Fails if the model disagrees with a capture, if replay
validates less than WATERMARK of the events of one of its nodes, or if there is
no capture to replay. The test infrastructure marks a capture complete if every
node exited having sent all of its events: such a capture also fails if a node
received a packet which no node traced sending. Captures without ccf.cft
events, as of a network whose first node did not start, are not replayed.
"""

import concurrent.futures
import functools
import json
import os
import pathlib
import subprocess
import sys

import msgpack

WATERMARK = 0.9
# As infra.network.TRACE_COMPLETE, which ends a complete capture.
COMPLETE = msgpack.packb(["capture.complete", None, {}])


def replay(replayer, path):
    """The least validated fraction of a node's events, if replay accepts the
    capture, and the replayer's output."""
    result = subprocess.run(
        [replayer, "--lenient", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    output = (result.stdout + result.stderr).strip()
    if result.returncode != 0:
        return None, output
    report = json.loads(result.stdout)
    if report["unsent"] and path.read_bytes().endswith(COMPLETE):
        return None, f"{output}: a complete capture has receives with no send"
    return report["watermark"], output


def has_cft_events(path):
    with open(path, "rb") as capture:
        # Log messages need not be valid UTF-8.
        messages = msgpack.Unpacker(capture, raw=False, unicode_errors="replace")
        return any(tag == "ccf.cft" for tag, _, _ in messages)


def main(replayer, *directories):
    paths = sorted(
        path
        for directory in directories
        for path in pathlib.Path(directory).rglob("*_trace/*.msgpack")
        if has_cft_events(path)
    )
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        results = list(pool.map(functools.partial(replay, replayer), paths))
    rejected = 0
    for path, (watermark, output) in zip(paths, results, strict=True):
        accepted = watermark is not None and watermark >= WATERMARK
        rejected += not accepted
        print(f"{'OK  ' if accepted else 'FAIL'} {path}: {output}")
    print(f"{len(paths) - rejected} accepted, {rejected} rejected")
    watermarks = [w for w, _ in results if w is not None]
    if watermarks:
        print(f"Minimum validated watermark: {min(watermarks):.2%}")
    return 0 if paths and not rejected else 1


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))
