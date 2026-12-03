# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

import json
import os
import subprocess
from pathlib import Path

from loguru import logger as LOG


def validate_recovery_trace_if_enabled(network, label):
    """Record a recovery-trace manifest when tracing, and replay inline if requested."""
    tracing = bool(os.getenv("CCF_RECOVERY_TRACE"))
    replayer = os.getenv("CCF_LEAN_TRACE_REPLAYER")
    if not tracing and not replayer:
        return
    logs = [node.get_logs()[0] for node in network.nodes if node.remote is not None]
    if tracing:
        workspace = Path(network.args.workspace).resolve()
        manifest = {
            "label": label,
            "participants": len(logs),
            "logs": [
                Path(os.path.relpath(Path(log).resolve(), workspace)).as_posix()
                for log in logs
            ],
        }
        (workspace / f"{label}_recovery_trace.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="ascii"
        )
    if not replayer:
        return
    result = subprocess.run(
        [replayer, "--participants", str(len(logs)), *logs],
        capture_output=True,
        text=True,
        check=False,
    )
    assert (
        result.returncode == 0
    ), f"Lean trace replay failed for {label}:\n{result.stdout}{result.stderr}"
    LOG.info(result.stdout.strip())
