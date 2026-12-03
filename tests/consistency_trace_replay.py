#!/usr/bin/env python3
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
"""Replay recorded consistency traces against the Lean model.

usage: consistency_trace_replay.py CONSISTENCY_REPLAY DIRECTORY...
"""

import concurrent.futures
import functools
import os
import pathlib
import subprocess
import sys


def replay(replayer, path):
    result = subprocess.run(
        [replayer, str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    output = ((result.stdout or "") + (result.stderr or "")).strip()
    return result.returncode == 0, output


def main(replayer, *directories):
    paths = sorted(
        path
        for directory in directories
        for path in pathlib.Path(directory).rglob("*_consistency_trace/*.ndjson")
    )
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        results = list(pool.map(functools.partial(replay, replayer), paths))
    rejected = 0
    for path, (accepted, output) in zip(paths, results, strict=True):
        rejected += not accepted
        print(f"{'OK  ' if accepted else 'FAIL'} {path}: {output}")
    print(f"{len(paths) - rejected} accepted, {rejected} rejected")
    return 0 if paths and not rejected else 1


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))
