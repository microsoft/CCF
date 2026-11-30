#!/usr/bin/env python3
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
"""Replay recorded recovery-decision-protocol traces against the Lean model.

usage: recovery_trace_validation.py DISASTER_RECOVERY_REPLAY DIRECTORY...
"""

import concurrent.futures
import functools
import json
import os
import pathlib
import subprocess
import sys


def replay(replayer, manifest_path):
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    base = manifest_path.parent.resolve()
    logs = [str((base / rel).resolve()) for rel in manifest["logs"]]
    result = subprocess.run(
        [
            replayer,
            "--participants",
            str(manifest["participants"]),
            "--wait-ms",
            "0",
            *logs,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    output = ((result.stdout or "") + (result.stderr or "")).strip()
    return result.returncode == 0, manifest["label"], output


def main(replayer, *directories):
    manifests = sorted(
        path
        for directory in directories
        for path in pathlib.Path(directory).rglob("*_recovery_trace.json")
    )
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        results = list(pool.map(functools.partial(replay, replayer), manifests))
    rejected = 0
    for accepted, label, output in results:
        rejected += not accepted
        print(f"{'OK  ' if accepted else 'FAIL'} {label}: {output}")
    print(f"{len(manifests) - rejected} accepted, {rejected} rejected")
    return 0 if manifests and not rejected else 1


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))
