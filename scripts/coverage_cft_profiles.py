#!/usr/bin/env python3
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

"""List .profraw profiles corresponding to Lean consensus trace-validated tests.

Outputs one profile path per line:
- All cft_scenario-*.profraw files (validated by lean/consensus in lean.yml).
- Every virtual e2e [consistency-]<test_name>-<pid>.profraw whose OS PID
  emitted ccf.cft events in workspace/*_trace/*.msgpack with a trace directory
  label matching <test_name> (matching tests/cft_trace_validation.py in ci.yml).
"""

import argparse
import pathlib
import sys

import msgpack


def label_matches_test(label: str, test_name: str) -> bool:
    return (
        label == test_name
        or label.startswith(f"{test_name}_")
        or label.endswith(f"_{test_name}")
        or f"_{test_name}_" in label
    )


def collect_cft_pids(workspace: pathlib.Path) -> dict[str, set[str]]:
    """Map each traced OS PID to the trace directory labels with ccf.cft events."""
    pid_to_labels: dict[str, set[str]] = {}
    for capture_path in sorted(workspace.rglob("*_trace/*.msgpack")):
        label = capture_path.parent.name.removesuffix("_trace")
        with capture_path.open("rb") as capture:
            unpacker = msgpack.Unpacker(capture, raw=False, unicode_errors="replace")
            for entry in unpacker:
                if (
                    isinstance(entry, (list, tuple))
                    and len(entry) == 3
                    and entry[0] == "ccf.cft"
                    and isinstance(entry[2], dict)
                ):
                    raw_pid = entry[2].get("pid")
                    if raw_pid is not None:
                        pid = str(raw_pid).split("-", 1)[0]
                        if pid.isdigit():
                            pid_to_labels.setdefault(pid, set()).add(label)
    return pid_to_labels


def select_profiles(build_dir: pathlib.Path) -> tuple[list[pathlib.Path], int, int]:
    cft_scenarios = sorted(build_dir.glob("cft_scenario-*.profraw"))
    if not cft_scenarios:
        raise RuntimeError(f"No cft_scenario-*.profraw files found in {build_dir}")

    pid_to_labels = collect_cft_pids(build_dir / "workspace")

    e2e_profiles: list[pathlib.Path] = []
    for profraw in sorted(build_dir.glob("*.profraw")):
        stem_pid = profraw.name.removesuffix(".profraw")
        if "-" not in stem_pid:
            continue
        test_name, pid = stem_pid.rsplit("-", 1)
        test_name = test_name.removeprefix("consistency-")
        if test_name == "cft_scenario" or not pid.isdigit():
            continue
        labels = pid_to_labels.get(pid)
        if labels and any(label_matches_test(lbl, test_name) for lbl in labels):
            e2e_profiles.append(profraw)

    if not e2e_profiles:
        raise RuntimeError(
            "No e2e .profraw files matched workspace/*_trace/*.msgpack ccf.cft events"
        )

    return cft_scenarios + e2e_profiles, len(cft_scenarios), len(e2e_profiles)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "build_dir",
        nargs="?",
        default=".",
        type=pathlib.Path,
        help="CCF coverage build directory (default: .)",
    )
    args = parser.parse_args()

    try:
        profiles, scenario_count, e2e_count = select_profiles(args.build_dir)
    except RuntimeError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    print(
        f"consensus: selected {scenario_count} cft_scenario and {e2e_count} e2e .profraw file(s)",
        file=sys.stderr,
    )
    for path in profiles:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
