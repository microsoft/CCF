#!/usr/bin/env python3
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
"""List or run the follow-up e2e trace replay checks."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECKS = [
    (
        "cft_trace_validation",
        "tests/cft_trace_validation.py",
        "lean/consensus/.lake/build/bin/consensus-replay",
        "e2e-logs",
    ),
    (
        "consistency_trace_replay",
        "tests/consistency_trace_replay.py",
        "lean/consistency/.lake/build/bin/consistency-replay",
        "e2e-logs",
    ),
    (
        "recovery_trace_validation",
        "tests/recovery_trace_validation.py",
        "lean/disaster-recovery/.lake/build/bin/disaster-recovery-replay",
        "snp-logs",
    ),
]


def main(argv):
    if argv == ["--list"]:
        for name, script, _, _ in CHECKS:
            if not (ROOT / script).is_file():
                sys.exit(f"missing trace replay script: {script}")
            print(name)
        return 0
    if len(argv) != 1:
        sys.exit("usage: trace_replay.py --list | LOGS_ROOT")
    logs_root = Path(argv[0])
    failed = []
    for name, script, replayer, subdir in CHECKS:
        print(f"=== {name} ===", flush=True)
        cmd = [
            sys.executable,
            str(ROOT / script),
            str(ROOT / replayer),
            str(logs_root / subdir),
        ]
        if subprocess.run(cmd, check=False).returncode != 0:
            failed.append(name)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
