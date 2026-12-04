#!/bin/bash
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

# Validates all lean/<spec>/coverage_mask.json files against
# lean/COVERAGE_MAPPING.md and the current C++ sources, and runs the
# lean_coverage_report unit tests.
# Accepts -f for interface consistency, but no auto-fix is available.

set -euo pipefail

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"
ROOT_DIR=$( dirname "$SCRIPT_DIR" )
cd "$ROOT_DIR" || exit 1

"$SCRIPT_DIR"/lean_coverage_report.py --check-masks
"$SCRIPT_DIR"/tests/lean_coverage_report_test.py
