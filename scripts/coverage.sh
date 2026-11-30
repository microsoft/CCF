#!/bin/bash
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

# Aggregate LLVM coverage data produced by test runs and produce coverage
# statistics, including overall summaries and details of uncovered lines.

set -euo pipefail

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS] [<binary> ...]

Aggregate LLVM coverage data from test runs and produce coverage reports.

Build CCF with -DCOVERAGE=ON, run the desired tests (e.g. via ctest -L unit),
then call this script from the build directory.

Options:
  -d <dir>          Build directory containing coverage_binaries.txt,
                    compile_commands.json, and (unless --profraw-dir or
                    --profiles-file is given) .profraw files (default: .)
  --profraw-dir <dir>
                    Directory to search for .profraw files instead of -d
  --profiles-file <file>
                    Read newline-separated .profraw/.profdata paths from <file>
                    (or '-' for stdin) instead of scanning for .profraw files
  -o <file>         Output merged profile file (default: <profraw-dir>/coverage.profdata)
  --add-profile <file>
                    Also merge <file>, a .profraw or .profdata file such as one
                    produced with --merge-only on another machine (repeatable)
  --merge-only      Only merge profiles into the output file, without reading
                    binaries or producing reports
  --no-summary      Skip the text summary report (requires --html, --json, or
                    --show-uncovered)
  --html <dir>      Generate an HTML coverage report in <dir>
  --json <file>     Export LLVM JSON coverage data to <file> (gzip-compressed
                    if <file> ends with .gz; macro expansions are omitted)
  --show-uncovered  Print files and line numbers with zero coverage
  -h, --help        Show this help

Binaries:
  One or more instrumented executables may be given as positional arguments.
  If none are given, the script reads the list from <dir>/coverage_binaries.txt,
  which is generated automatically by CMake when -DCOVERAGE=ON is set.

Examples:
  # From the build directory after running unit tests:
  ctest -L unit
  ../scripts/coverage.sh

  # Generate an HTML report:
  ../scripts/coverage.sh --html ./coverage_html

  # Export LLVM JSON coverage data (gzip-compressed):
  ../scripts/coverage.sh --json ./coverage.json.gz

  # Show which specific lines are uncovered:
  ../scripts/coverage.sh --show-uncovered

  # Specify binaries explicitly:
  ../scripts/coverage.sh map_test crypto_test

  # Combine with coverage collected in another build directory, for example
  # on another machine or platform:
  ../scripts/coverage.sh --merge-only -o other.profdata  # in that directory
  ../scripts/coverage.sh --add-profile other.profdata    # in this directory

Notes:
  - Tests must be built and run with -DCOVERAGE=ON. The build system
    automatically sets LLVM_PROFILE_FILE so each test writes its own
    uniquely-named .profraw file.
  - Profiles added with --add-profile should come from builds of the same
    source revision, compiler and compile options. llvm-cov reports
    functions compiled differently as having mismatched data, and excludes
    them from reports.
  - Reports include framework code under src/ and include/, excluding tests
    and performance code.
  - Requires llvm-profdata, llvm-cov and python3 (any of -18 / -15 suffixed
    llvm variants are also accepted).
  - Line coverage, per file and in the TOTAL row, is corrected to count each
    physical source line once (scripts/coverage_lines.py), rather than
    llvm-cov's own per-function summary, which distorts C++ line counts. All
    other columns, including branch coverage, are unmodified llvm-cov output.
    See scripts/coverage_lines.py for why.
EOF
  exit 0
}

BUILD_DIR="."
PROFRAW_DIR=""
PROFILES_FILE=""
OUTPUT_FILE=""
ADDITIONAL_PROFILES=()
MERGE_ONLY=0
NO_SUMMARY=0
HTML_DIR=""
JSON_FILE=""
SHOW_UNCOVERED=0
BINARIES=()
SOURCE_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
FRAMEWORK_SOURCE_DIRS=("${SOURCE_DIR}/src" "${SOURCE_DIR}/include")

while [[ $# -gt 0 ]]; do
  case "$1" in
    -d) BUILD_DIR="$2"; shift 2 ;;
    --profraw-dir) PROFRAW_DIR="$2"; shift 2 ;;
    --profiles-file) PROFILES_FILE="$2"; shift 2 ;;
    -o) OUTPUT_FILE="$2"; shift 2 ;;
    --add-profile) ADDITIONAL_PROFILES+=("$2"); shift 2 ;;
    --merge-only) MERGE_ONLY=1; shift ;;
    --no-summary) NO_SUMMARY=1; shift ;;
    --html) HTML_DIR="$2"; shift 2 ;;
    --json) JSON_FILE="$2"; shift 2 ;;
    --show-uncovered) SHOW_UNCOVERED=1; shift ;;
    -h|--help) usage ;;
    --) shift; BINARIES+=("$@"); break ;;
    -*) echo "Unknown option: $1" >&2; exit 1 ;;
    *) BINARIES+=("$1"); shift ;;
  esac
done

if [[ -n "${PROFILES_FILE}" && -n "${PROFRAW_DIR}" ]]; then
  echo "Error: --profiles-file cannot be combined with --profraw-dir." >&2
  exit 1
fi

if [[ -z "${PROFRAW_DIR}" ]]; then
  PROFRAW_DIR="${BUILD_DIR}"
fi

if [[ -z "${OUTPUT_FILE}" ]]; then
  OUTPUT_FILE="${PROFRAW_DIR}/coverage.profdata"
fi

if [[ "${MERGE_ONLY}" -eq 1 ]] &&
  [[ "${NO_SUMMARY}" -eq 1 || -n "${HTML_DIR}" || -n "${JSON_FILE}" || "${SHOW_UNCOVERED}" -eq 1 || ${#BINARIES[@]} -gt 0 ]]; then
  echo "Error: --merge-only cannot be combined with binaries or report options." >&2
  exit 1
fi

if [[ "${NO_SUMMARY}" -eq 1 ]] &&
  [[ -z "${HTML_DIR}" && -z "${JSON_FILE}" && "${SHOW_UNCOVERED}" -eq 0 ]]; then
  echo "Error: --no-summary requires at least one of --html, --json, or --show-uncovered." >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# Locate llvm tools, accepting versioned suffixes
# ---------------------------------------------------------------------------
find_tool() {
  local tool="$1"
  for candidate in "${tool}" "${tool}-18" "${tool}-15"; do
    if command -v "${candidate}" &>/dev/null; then
      printf '%s' "${candidate}"
      return 0
    fi
  done
  echo "Error: '${tool}' not found in PATH (also tried -18 and -15 suffixes)" >&2
  return 1
}

LLVM_PROFDATA=$(find_tool llvm-profdata)
if [[ "${MERGE_ONLY}" -eq 0 ]]; then
  LLVM_COV=$(find_tool llvm-cov)
fi

# ---------------------------------------------------------------------------
# Auto-discover binaries from coverage_binaries.txt if none given explicitly
# ---------------------------------------------------------------------------
if [[ "${MERGE_ONLY}" -eq 0 && ${#BINARIES[@]} -eq 0 ]]; then
  BINARIES_FILE="${BUILD_DIR}/coverage_binaries.txt"
  if [[ ! -f "${BINARIES_FILE}" ]]; then
    echo "Error: no binaries specified and '${BINARIES_FILE}' not found." >&2
    echo "Either pass binary paths as arguments or build with -DCOVERAGE=ON." >&2
    exit 1
  fi
  mapfile -t BINARIES < "${BINARIES_FILE}"
  # Drop blank lines (file(GENERATE) may add a trailing newline)
  readarray -t BINARIES < <(printf '%s\n' "${BINARIES[@]}" | grep -v '^[[:space:]]*$')
fi

if [[ "${MERGE_ONLY}" -eq 0 && ${#BINARIES[@]} -eq 0 ]]; then
  echo "Error: no instrumented binaries found." >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# Collect profile files
# ---------------------------------------------------------------------------
if [[ -n "${PROFILES_FILE}" ]]; then
  if [[ "${PROFILES_FILE}" == "-" ]]; then
    mapfile -t PROFRAW_FILES < <(grep -v '^[[:space:]]*$' || true)
  else
    if [[ ! -f "${PROFILES_FILE}" ]]; then
      echo "Error: profiles file '${PROFILES_FILE}' not found." >&2
      exit 1
    fi
    mapfile -t PROFRAW_FILES < <(grep -v '^[[:space:]]*$' "${PROFILES_FILE}" || true)
  fi
  if [[ ${#PROFRAW_FILES[@]} -eq 0 ]]; then
    echo "No profile files provided via '${PROFILES_FILE}'." >&2
    exit 1
  fi
  echo "Using ${#PROFRAW_FILES[@]} profile file(s) from '${PROFILES_FILE}'"
else
  mapfile -t PROFRAW_FILES < <(find "${PROFRAW_DIR}" -name "*.profraw" -type f | sort)

  if [[ ${#PROFRAW_FILES[@]} -eq 0 ]]; then
    echo "No .profraw files found in '${PROFRAW_DIR}'." >&2
    echo "Make sure tests were built and run with -DCOVERAGE=ON." >&2
    exit 1
  fi

  echo "Found ${#PROFRAW_FILES[@]} .profraw file(s) in '${PROFRAW_DIR}'"
fi

# ---------------------------------------------------------------------------
# Merge profile data
# ---------------------------------------------------------------------------
for profile in "${ADDITIONAL_PROFILES[@]}"; do
  echo "Including additional profile '${profile}'"
done

echo "Merging coverage data into '${OUTPUT_FILE}'..."
mkdir -p "$(dirname "${OUTPUT_FILE}")"
"${LLVM_PROFDATA}" merge -sparse "${PROFRAW_FILES[@]}" "${ADDITIONAL_PROFILES[@]}" \
  -o "${OUTPUT_FILE}"

if [[ "${MERGE_ONLY}" -eq 1 ]]; then
  exit 0
fi

# ---------------------------------------------------------------------------
# Detect -ffile-prefix-map and compute -compilation-dir for llvm-cov.
# The build uses -ffile-prefix-map=<real>=<mapped> (e.g.
# /workspaces/CCF=CCF) to make binaries reproducible.  This turns all
# recorded source paths into relative paths like CCF/include/...  By
# default llvm-cov resolves these relative to the (also-mapped)
# compilation directory, producing non-existent doubled paths such as
# CCF/build/CCF/include/...  Setting -compilation-dir to the parent of
# the real source tree lets llvm-cov resolve the mapped paths correctly:
# e.g. CCF/include/... relative to /workspaces -> /workspaces/CCF/include/...
# Path equivalence also handles source directories not named CCF.
# ---------------------------------------------------------------------------
COMPILATION_DIR=""
PATH_EQUIVALENCE=""
COMPILE_DB="${BUILD_DIR}/compile_commands.json"
if [[ -f "${COMPILE_DB}" ]]; then
  prefix_map=$(grep -m1 -o '\-ffile-prefix-map=[^ "]*' "${COMPILE_DB}" | sed 's/-ffile-prefix-map=//' || true)
  if [[ -n "${prefix_map}" ]]; then
    real_path="${prefix_map%%=*}"
    COMPILATION_DIR=$(dirname "${real_path}")
    PATH_EQUIVALENCE="${COMPILATION_DIR}/${prefix_map#*=},${real_path}"
    echo "Detected file-prefix-map, using compilation-dir: ${COMPILATION_DIR}"
  fi
fi

# ---------------------------------------------------------------------------
# Build common llvm-cov argument list
# ---------------------------------------------------------------------------
build_cov_args() {
  # First binary is the positional argument; additional binaries use -object
  local args=("${BINARIES[0]}" "-instr-profile=${OUTPUT_FILE}")
  for bin in "${BINARIES[@]:1}"; do
    args+=("-object" "${bin}")
  done
  # Exclude third-party and test code: coverage should measure the framework
  # being tested, not the tests exercising it.
  args+=("-ignore-filename-regex=3rdparty/|/test/|/tests/|_test\.(cpp|h)$|/perf/")
  # Override compilation directory so llvm-cov can resolve mapped source paths
  if [[ -n "${COMPILATION_DIR}" ]]; then
    args+=("-compilation-dir=${COMPILATION_DIR}")
    args+=("-path-equivalence=${PATH_EQUIVALENCE}")
  fi
  args+=("--sources" "${FRAMEWORK_SOURCE_DIRS[@]}")
  printf '%s\n' "${args[@]}"
}

mapfile -t COV_ARGS < <(build_cov_args)

# ---------------------------------------------------------------------------
# Overall coverage summary
#
# llvm-cov's own report computes line coverage per function then sums per
# file, which distorts C++ totals (see scripts/coverage_lines.py for why).
# The line count/missed/coverage of each per-file row and of the TOTAL row is
# patched below to count each physical source line once instead; all other
# columns are unmodified llvm-cov output.
# ---------------------------------------------------------------------------
REPORT_FILE=""
JSON_TMP=""
cleanup() {
  if [[ -n "${REPORT_FILE}" ]]; then
    rm -f "${REPORT_FILE}"
  fi
  if [[ -n "${JSON_TMP}" ]]; then
    rm -f "${JSON_TMP}"
  fi
}
trap cleanup EXIT

if [[ "${NO_SUMMARY}" -eq 0 ]]; then
  REPORT_FILE=$(mktemp)
  "${LLVM_COV}" report "${COV_ARGS[@]}" > "${REPORT_FILE}"

  echo ""
  echo "=== Coverage Summary ==="
  "${LLVM_COV}" export -format=lcov "${COV_ARGS[@]}" |
    "${SOURCE_DIR}/scripts/coverage_lines.py" "${REPORT_FILE}"
fi

# ---------------------------------------------------------------------------
# Uncovered lines detail
# ---------------------------------------------------------------------------
if [[ "${SHOW_UNCOVERED}" -eq 1 ]]; then
  echo ""
  echo "=== Uncovered Lines ==="
  # llvm-cov show --format=text emits blocks like:
  #     <spaces><line_num>|<count>|<source>
  # A file header line ends with a bare colon: "/path/to/file.cpp:"
  # Lines whose count field is exactly 0 are unexecuted executable lines.
  "${LLVM_COV}" show "${COV_ARGS[@]}" --format=text |
    awk '
      # Match a file header (ends with colon, no leading whitespace)
      /^[^[:space:]].*:$/ {
        current_file = substr($0, 1, length($0) - 1)
        printed_header = 0
        next
      }
      # Match lines with a zero execution count: " <N>| 0|<source>"
      /^[[:space:]]+[0-9]+\|[[:space:]]+0\|/ {
        if (!printed_header) {
          print current_file ":"
          printed_header = 1
        }
        # Strip leading whitespace and reformat as "  <line>: <source>"
        line = $0
        sub(/^[[:space:]]+/, "", line)
        n = split(line, parts, "|")
        printf "  %s: %s\n", parts[1], parts[3]
      }
    '
fi

# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------
if [[ -n "${HTML_DIR}" ]]; then
  echo ""
  echo "Generating HTML report in '${HTML_DIR}'..."
  mkdir -p "${HTML_DIR}"
  "${LLVM_COV}" show "${COV_ARGS[@]}" --format=html --output-dir="${HTML_DIR}"
  echo "HTML report written to '${HTML_DIR}/index.html'"
  echo "Note: the HTML index totals use llvm-cov's own per-function summary,"
  echo "not the corrected line counts above. Each file's own source view is"
  echo "unaffected, and already shows every line once."
fi

# ---------------------------------------------------------------------------
# JSON export
# ---------------------------------------------------------------------------
if [[ -n "${JSON_FILE}" ]]; then
  echo ""
  echo "Exporting JSON coverage report to '${JSON_FILE}'..."
  mkdir -p "$(dirname "${JSON_FILE}")"
  # Write via a temp file in the destination directory so an incomplete export
  # never leaves a truncated file behind.
  JSON_TMP=$(mktemp "${JSON_FILE}.XXXXXX")
  if [[ "${JSON_FILE}" == *.gz ]]; then
    "${LLVM_COV}" export -format=text -skip-expansions "${COV_ARGS[@]}" |
      gzip -c > "${JSON_TMP}"
  else
    "${LLVM_COV}" export -format=text -skip-expansions "${COV_ARGS[@]}" \
      > "${JSON_TMP}"
  fi
  mv -f "${JSON_TMP}" "${JSON_FILE}"
  JSON_TMP=""
  echo "JSON coverage report written to '${JSON_FILE}'"
fi
