#!/usr/bin/env python3
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

"""Compute CI line/branch coverage and code/spec LoC for each Lean specification.

Reads the Lean-to-C++ file mapping in ``lean/COVERAGE_MAPPING.md``, fetches the
latest patched ``llvm-cov report`` from the GitHub Actions ``coverage-history``
artifact (or reads a local report via ``--report``), and prints a summary table
with C++ code LoC, Lean spec LoC, total Lean LoC, line coverage, and branch
coverage per specification.
"""

import argparse
import gzip
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, NamedTuple

from coverage_summary import (
    DEFAULT_REPOSITORY,
    FileCoverage,
    extract_coverage,
    extract_file_coverage,
)

DEFAULT_MAPPING = "lean/COVERAGE_MAPPING.md"
DEFAULT_BRANCH = "main"
EXPORT_JSON_ARTIFACT = "coverage-export-json"
TRACE_VALIDATED_JSON_ARTIFACT = "coverage-trace-validated-json"
HTML_REPORT_ARTIFACT = "coverage-report-html"

_SPEC_HEADING_RE = re.compile(r"^##\s+.+?\(`lean/([^/`]+)`\)\s*$")
_SUBSECTION_RE = re.compile(r"^###\s+(.+?)\s*$")
_MARKDOWN_LINK_PATH_RE = re.compile(r"\[`((?:src|include)/[^`]+)`\]\([^)]+\)")
_CODE_PATH_RE = re.compile(r"`((?:src|include)/[^`]+)`")
_HISTORY_FILENAME_RE = re.compile(r"^(\d+)-(\d+)\.txt$")

# Bullet prefixes that introduce commentary or explicitly excluded files rather
# than files mapped to the specification.
_NON_MAPPING_BULLET_PREFIXES = (
    "- **Partial coverage",
    "- **Unmodeled paths",
    "- **Explicitly excluded",
)

# Bare punctuation or context-free keywords that are too weak as standalone
# single-line start_anchor values.
_WEAK_START_ANCHORS = frozenset(
    {
        "{",
        "}",
        "namespace",
        "public:",
        "private:",
        "protected:",
        "if",
        "if (",
        "else",
        "try",
        "catch",
        "template <>",
        "struct",
        "class",
        "default:",
    }
)

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _is_cpp_digit_separator(line: str, idx: int) -> bool:
    """Return True if ``line[idx] == "'"`` is a C++14 numeric digit separator."""
    if idx <= 0 or idx + 1 >= len(line):
        return False
    if line[idx - 1] not in _HEX_DIGITS or line[idx + 1] not in _HEX_DIGITS:
        return False
    # Walk back to the start of the current token. Numeric literals begin with
    # an ASCII digit (or '.' followed by a digit), whereas character-literal
    # prefixes such as u8'a' start with a letter.
    j = idx - 1
    while j > 0 and (line[j - 1].isalnum() or line[j - 1] in "_'."):
        j -= 1
    if line[j] == "." and j + 1 < len(line):
        return line[j + 1].isdigit()
    return line[j].isdigit()


class SpecMapping(NamedTuple):
    name: str
    files: list[str]


class SpecMetrics(NamedTuple):
    name: str
    files: list[str]
    missing_from_report: list[str]
    code_loc: int
    spec_loc: int
    total_lean_loc: int
    lines: int
    missed_lines: int
    branches: int
    missed_branches: int
    masked: bool = False
    branches_available: bool = True
    tv_lines: int = 0
    tv_missed_lines: int = 0
    tv_branches: int = 0
    tv_missed_branches: int = 0
    tv_available: bool = False
    tv_branches_available: bool = False

    @property
    def lines_hit(self) -> int:
        return self.lines - self.missed_lines

    @property
    def branches_hit(self) -> int:
        return self.branches - self.missed_branches

    @property
    def line_coverage(self) -> float | None:
        return _percentage(self.lines, self.missed_lines)

    @property
    def branch_coverage(self) -> float | None:
        if not self.branches_available:
            return None
        return _percentage(self.branches, self.missed_branches)

    @property
    def tv_line_coverage(self) -> float | None:
        if not self.tv_available:
            return None
        return _percentage(self.tv_lines, self.tv_missed_lines)

    @property
    def tv_branch_coverage(self) -> float | None:
        if not (self.tv_available and self.tv_branches_available):
            return None
        return _percentage(self.tv_branches, self.tv_missed_branches)


class RemovedMetrics(NamedTuple):
    name: str
    masked_files: int
    code_loc: int
    lines: int
    missed_lines: int
    branches: int
    missed_branches: int
    branches_available: bool = True
    tv_lines: int = 0
    tv_missed_lines: int = 0
    tv_branches: int = 0
    tv_missed_branches: int = 0
    tv_available: bool = False
    tv_branches_available: bool = False

    @property
    def lines_hit(self) -> int:
        return self.lines - self.missed_lines

    @property
    def branches_hit(self) -> int:
        return self.branches - self.missed_branches

    @property
    def line_coverage(self) -> float | None:
        return _percentage(self.lines, self.missed_lines)

    @property
    def branch_coverage(self) -> float | None:
        if not self.branches_available:
            return None
        return _percentage(self.branches, self.missed_branches)

    @property
    def tv_line_coverage(self) -> float | None:
        if not self.tv_available:
            return None
        return _percentage(self.tv_lines, self.tv_missed_lines)

    @property
    def tv_branch_coverage(self) -> float | None:
        if not (self.tv_available and self.tv_branches_available):
            return None
        return _percentage(self.tv_branches, self.tv_missed_branches)


class BranchRecord(NamedTuple):
    line: int
    col: int
    end_line: int
    end_col: int
    true_count: int
    false_count: int


class DetailedFileCoverage(NamedTuple):
    lines: dict[int, int]
    branches: list[BranchRecord] | None = None


class ReportSource(NamedTuple):
    text: str
    description: str
    run_id: int | None = None
    run_number: str | None = None
    head_sha: str | None = None
    detail_description: str | None = None
    trace_validated_description: str | None = None


def _percentage(total: int, missed: int) -> float | None:
    if total == 0:
        return None
    return 100.0 * (total - missed) / total


def _format_percentage(value: float | None) -> str:
    return f"{value:.2f}%" if value is not None else "-"


def _extract_bullet_paths(line: str) -> list[str]:
    """Extract repo-relative implementation paths from the subject of a bullet.

    Only inspects the portion of the bullet before the first ``:`` (when a
    colon is present outside link targets) so files mentioned only in
    explanatory prose are not captured.
    """
    body = line[2:].strip()
    # Find the first colon not inside (...) link syntax.
    depth = 0
    subject = body
    for idx, ch in enumerate(body):
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif ch == ":" and depth == 0:
            subject = body[:idx]
            break

    paths: list[str] = []
    seen: set[str] = set()
    for pattern in (_MARKDOWN_LINK_PATH_RE, _CODE_PATH_RE):
        for match in pattern.finditer(subject):
            path = match.group(1)
            if path not in seen:
                seen.add(path)
                paths.append(path)
    return paths


def parse_coverage_mapping(text: str) -> list[SpecMapping]:
    """Parse ``lean/COVERAGE_MAPPING.md`` into per-specification file lists."""
    mappings: list[SpecMapping] = []
    current_name: str | None = None
    current_files: list[str] = []
    in_scope_section = False

    def flush() -> None:
        nonlocal current_name, current_files
        if current_name is not None:
            mappings.append(SpecMapping(name=current_name, files=current_files))
        current_name = None
        current_files = []

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        spec_match = _SPEC_HEADING_RE.match(line)
        if spec_match:
            flush()
            current_name = spec_match.group(1)
            in_scope_section = False
            continue

        if current_name is None:
            continue

        sub_match = _SUBSECTION_RE.match(line)
        if sub_match:
            heading = sub_match.group(1).lower()
            in_scope_section = heading.startswith(
                ("in-scope implementation", "core implementation")
            )
            continue

        if not in_scope_section or not line.startswith("- "):
            continue

        if any(line.startswith(prefix) for prefix in _NON_MAPPING_BULLET_PREFIXES):
            continue

        for path in _extract_bullet_paths(line):
            if path not in current_files:
                current_files.append(path)

    flush()
    return mappings


def count_cpp_loc(text: str, included_lines: set[int] | None = None) -> int:
    """Count non-blank, non-comment C/C++ lines of code (SLOC).

    When ``included_lines`` is given, every line is still lexed to keep block
    comment and raw-string state accurate, but only 1-based line numbers in
    ``included_lines`` are counted.
    """
    loc = 0
    in_block_comment = False
    raw_delim: str | None = None

    for line_no, line in enumerate(text.splitlines(), start=1):
        i = 0
        n = len(line)
        has_code = False
        in_string = False
        in_char = False

        while i < n:
            if raw_delim is not None:
                end_marker = ")" + raw_delim + '"'
                pos = line.find(end_marker, i)
                has_code = True
                if pos == -1:
                    i = n
                else:
                    i = pos + len(end_marker)
                    raw_delim = None
                continue

            if in_block_comment:
                end_pos = line.find("*/", i)
                if end_pos == -1:
                    i = n
                else:
                    i = end_pos + 2
                    in_block_comment = False
                continue

            ch = line[i]
            if in_string:
                has_code = True
                if ch == "\\" and i + 1 < n:
                    i += 2
                elif ch == '"':
                    in_string = False
                    i += 1
                else:
                    i += 1
                continue

            if in_char:
                has_code = True
                if ch == "\\" and i + 1 < n:
                    i += 2
                elif ch == "'":
                    in_char = False
                    i += 1
                else:
                    i += 1
                continue

            if ch == "/" and i + 1 < n:
                nxt = line[i + 1]
                if nxt == "/":
                    break
                if nxt == "*":
                    in_block_comment = True
                    i += 2
                    continue

            if ch == "R" and i + 1 < n and line[i + 1] == '"':
                paren = line.find("(", i + 2)
                if paren != -1:
                    candidate = line[i + 2 : paren]
                    if all(c not in " \t()\\" for c in candidate):
                        has_code = True
                        raw_delim = candidate
                        i = paren + 1
                        continue

            if ch == '"':
                has_code = True
                in_string = True
                i += 1
                continue

            if ch == "'":
                has_code = True
                if not _is_cpp_digit_separator(line, i):
                    in_char = True
                i += 1
                continue

            if not ch.isspace():
                has_code = True
            i += 1

        if has_code and (included_lines is None or line_no in included_lines):
            loc += 1

    return loc


def count_lean_loc(text: str) -> int:
    """Count non-blank, non-comment Lean lines of code (SLOC).

    Handles Lean's nested ``/- ... -/`` block comments (including ``/--`` and
    ``/-!`` doc comments) and ``--`` line comments.
    """
    loc = 0
    block_depth = 0

    for line in text.splitlines():
        i = 0
        n = len(line)
        has_code = False
        in_string = False

        while i < n:
            if block_depth > 0:
                if line[i : i + 2] == "/-":
                    block_depth += 1
                    i += 2
                elif line[i : i + 2] == "-/":
                    block_depth -= 1
                    i += 2
                else:
                    i += 1
                continue

            ch = line[i]
            if in_string:
                has_code = True
                if ch == "\\" and i + 1 < n:
                    i += 2
                elif ch == '"':
                    in_string = False
                    i += 1
                else:
                    i += 1
                continue

            if line[i : i + 2] == "--":
                break
            if line[i : i + 2] == "/-":
                block_depth += 1
                i += 2
                continue
            # Lean char literals like '"' or '\n' (distinct from identifier primes like x').
            if ch == "'":
                if i + 3 < n and line[i + 1] == "\\" and line[i + 3] == "'":
                    has_code = True
                    i += 4
                    continue
                if i + 2 < n and line[i + 1] != "\\" and line[i + 2] == "'":
                    has_code = True
                    i += 3
                    continue
            if ch == '"':
                has_code = True
                in_string = True
                i += 1
                continue

            if not ch.isspace():
                has_code = True
            i += 1

        if has_code:
            loc += 1

    return loc


def _is_spec_lean_file(rel_path: Path) -> bool:
    """Return True for Model and Properties files (the human-reviewed spec)."""
    parts = rel_path.parts
    if len(parts) == 2 and parts[1] in ("Model.lean", "Properties.lean"):
        return True
    return len(parts) >= 3 and parts[1] in ("Model", "Properties")


def count_lean_package_loc(package_dir: Path) -> tuple[int, int]:
    """Return ``(spec_loc, total_lean_loc)`` for a Lean package directory."""
    spec_loc = 0
    total_loc = 0
    for root, dirs, filenames in os.walk(package_dir):
        dirs[:] = [d for d in dirs if d not in (".lake", "scripts")]
        for filename in sorted(filenames):
            if not filename.endswith(".lean"):
                continue
            file_path = Path(root) / filename
            rel = file_path.relative_to(package_dir)
            loc = count_lean_loc(file_path.read_text(encoding="utf-8"))
            total_loc += loc
            if _is_spec_lean_file(rel):
                spec_loc += loc
    return spec_loc, total_loc


def _run_gh(args: Sequence[str]) -> str:
    try:
        proc = subprocess.run(
            ["gh", *args],
            check=True,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            "GitHub CLI 'gh' is required to fetch CI coverage artifacts."
        ) from exc
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "").strip()
        raise RuntimeError(f"'gh {' '.join(args)}' failed: {detail}") from exc
    return proc.stdout


def _select_latest_report(directory: Path) -> tuple[int, str, str]:
    """Select the newest complete ``<run_id>-<run_number>.txt`` report."""
    candidates: list[tuple[int, str, Path]] = []
    for entry in directory.iterdir():
        if not entry.is_file():
            continue
        match = _HISTORY_FILENAME_RE.match(entry.name)
        if match:
            candidates.append((int(match.group(1)), match.group(2), entry))

    for run_id, run_number, path in sorted(candidates, reverse=True):
        text = path.read_text(encoding="utf-8", errors="replace")
        if extract_coverage(text) is not None and extract_file_coverage(text):
            return run_id, run_number, text

    raise RuntimeError("No complete llvm-cov report found in downloaded artifact")


def _fetch_run_head_sha(repo: str, run_id: int) -> str | None:
    raw = _run_gh(["api", f"repos/{repo}/actions/runs/{run_id}"])
    payload = json.loads(raw)
    sha = payload.get("head_sha")
    return str(sha) if isinstance(sha, str) and sha else None


def verify_run_revision(
    repo_root: Path,
    head_sha: str,
    mapped_files: Sequence[str],
) -> None:
    """Verify that mapped files in ``repo_root`` match the CI run's ``head_sha``."""
    check = subprocess.run(
        ["git", "-C", str(repo_root), "cat-file", "-e", f"{head_sha}^{{commit}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if check.returncode != 0:
        raise RuntimeError(
            f"CI coverage run commit {head_sha[:12]} is not present in the local "
            "git checkout, so mask alignment cannot be verified. Run 'git fetch' "
            "or pass --allow-revision-mismatch to proceed anyway."
        )

    if not mapped_files:
        return

    diff = subprocess.run(
        [
            "git",
            "-C",
            str(repo_root),
            "diff",
            "--name-only",
            head_sha,
            "--",
            *mapped_files,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if diff.returncode != 0:
        raise RuntimeError(
            f"Failed to compare mapped files against CI run commit "
            f"{head_sha[:12]}: {diff.stderr.strip()}"
        )
    changed = [line.strip() for line in diff.stdout.splitlines() if line.strip()]
    if changed:
        changed_preview = ", ".join(changed[:5])
        if len(changed) > 5:
            changed_preview += f", ... (+{len(changed) - 5} more)"
        raise RuntimeError(
            f"Mapped source files differ between the current checkout and CI "
            f"coverage run commit {head_sha[:12]} ({changed_preview}). "
            "Masks validated against this checkout may not align with the "
            "downloaded coverage export. Check out that commit, pass a matching "
            "--run-id, or pass --allow-revision-mismatch to proceed anyway."
        )


def fetch_ci_coverage_report(
    repo: str,
    branch: str,
    run_id: int | None = None,
) -> ReportSource:
    """Download the latest coverage-history artifact from GitHub Actions."""
    slug = branch.replace("/", "-")
    artifact_name = f"coverage-history-{slug}"

    run_head_shas: dict[int, str] = {}
    if run_id is not None:
        candidate_run_ids = [run_id]
    else:
        raw = _run_gh(
            [
                "api",
                f"repos/{repo}/actions/artifacts?name={artifact_name}&per_page=100",
            ]
        )
        payload = json.loads(raw)
        artifacts = [
            a
            for a in payload.get("artifacts", [])
            if not a.get("expired", False)
            and a.get("workflow_run", {}).get("head_branch") == branch
        ]
        artifacts.sort(key=lambda a: a.get("created_at", ""), reverse=True)
        candidate_run_ids = []
        seen_ids: set[int] = set()
        for artifact in artifacts:
            wf_run = artifact.get("workflow_run", {})
            wf_id = wf_run.get("id")
            if isinstance(wf_id, int) and wf_id not in seen_ids:
                seen_ids.add(wf_id)
                candidate_run_ids.append(wf_id)
                wf_sha = wf_run.get("head_sha")
                if isinstance(wf_sha, str) and wf_sha:
                    run_head_shas[wf_id] = wf_sha
        if not candidate_run_ids:
            raise RuntimeError(
                f"No non-expired '{artifact_name}' artifacts found for branch "
                f"'{branch}' in {repo}."
            )

    last_error: str | None = None
    for candidate_id in candidate_run_ids[:10]:
        with tempfile.TemporaryDirectory() as tmpdir:
            try:
                _run_gh(
                    [
                        "run",
                        "download",
                        str(candidate_id),
                        "--repo",
                        repo,
                        "--name",
                        artifact_name,
                        "--dir",
                        tmpdir,
                    ]
                )
                report_run_id, report_run_number, text = _select_latest_report(
                    Path(tmpdir)
                )
                head_sha = run_head_shas.get(report_run_id)
                if head_sha is None:
                    head_sha = _fetch_run_head_sha(repo, report_run_id)
                return ReportSource(
                    text=text,
                    description=(
                        f"{repo} run #{report_run_number} (ID {report_run_id}, "
                        f"artifact `{artifact_name}` on `{branch}`)"
                    ),
                    run_id=report_run_id,
                    run_number=report_run_number,
                    head_sha=head_sha,
                )
            except RuntimeError as exc:
                last_error = str(exc)

    raise RuntimeError(
        f"Failed to download '{artifact_name}' from {repo}: {last_error}"
    )


def _validate_start_anchor(
    mask_path: Path,
    rel_path: str,
    source_lines: Sequence[str],
    start: int,
    start_anchor: Any,
) -> None:
    if not isinstance(start_anchor, str) or not start_anchor.strip():
        raise ValueError(
            f"{mask_path}: {rel_path}:{start} start_anchor must be a non-empty string"
        )
    anchor_lines = start_anchor.splitlines()
    if len(anchor_lines) == 1:
        stripped = anchor_lines[0].strip()
        if stripped in _WEAK_START_ANCHORS or not re.search(r"[A-Za-z_]", stripped):
            raise ValueError(
                f"{mask_path}: {rel_path}:{start} start_anchor {start_anchor!r} "
                "is too weak (use an identifier-bearing anchor or multi-line anchor)"
            )
    else:
        if not any(
            line.strip() not in _WEAK_START_ANCHORS and re.search(r"[A-Za-z_]", line)
            for line in anchor_lines
        ):
            raise ValueError(
                f"{mask_path}: {rel_path}:{start} start_anchor {start_anchor!r} "
                "contains no meaningful identifier context"
            )
    if start - 1 + len(anchor_lines) > len(source_lines):
        raise ValueError(
            f"{mask_path}: {rel_path}:{start} multi-line start_anchor extends past EOF"
        )
    for offset, expected in enumerate(anchor_lines):
        actual = source_lines[start - 1 + offset]
        if expected not in actual:
            raise ValueError(
                f"{mask_path}: {rel_path}:{start + offset} start_anchor "
                f"{expected!r} not found in {actual!r}"
            )


def _check_cpp_brace_balance(
    mask_path: Path,
    rel_path: str,
    source_lines: Sequence[str],
    start: int,
    end: int,
    kind: str,
) -> None:
    """Verify lexical '{' / '}' balance across lines ``[start, end]``."""
    in_block_comment = False
    raw_delim: str | None = None
    brace_depth = 0

    for line_no in range(1, end + 1):
        line = source_lines[line_no - 1]
        in_range = line_no >= start
        i = 0
        n = len(line)
        in_string = False
        in_char = False

        while i < n:
            if raw_delim is not None:
                end_marker = ")" + raw_delim + '"'
                pos = line.find(end_marker, i)
                if pos == -1:
                    i = n
                else:
                    i = pos + len(end_marker)
                    raw_delim = None
                continue

            if in_block_comment:
                end_pos = line.find("*/", i)
                if end_pos == -1:
                    i = n
                else:
                    i = end_pos + 2
                    in_block_comment = False
                continue

            ch = line[i]
            if in_string:
                if ch == "\\" and i + 1 < n:
                    i += 2
                elif ch == '"':
                    in_string = False
                    i += 1
                else:
                    i += 1
                continue

            if in_char:
                if ch == "\\" and i + 1 < n:
                    i += 2
                elif ch == "'":
                    in_char = False
                    i += 1
                else:
                    i += 1
                continue

            if ch == "/" and i + 1 < n:
                nxt = line[i + 1]
                if nxt == "/":
                    break
                if nxt == "*":
                    in_block_comment = True
                    i += 2
                    continue

            if ch == "R" and i + 1 < n and line[i + 1] == '"':
                paren = line.find("(", i + 2)
                if paren != -1:
                    candidate = line[i + 2 : paren]
                    if all(c not in " \t()\\" for c in candidate):
                        raw_delim = candidate
                        i = paren + 1
                        continue

            if ch == '"':
                in_string = True
                i += 1
                continue

            if ch == "'":
                if not _is_cpp_digit_separator(line, i):
                    in_char = True
                i += 1
                continue

            if in_range:
                if ch == "{":
                    brace_depth += 1
                elif ch == "}":
                    brace_depth -= 1
                    if brace_depth < 0:
                        raise ValueError(
                            f"{mask_path}: {rel_path} {kind} range {start}-{end} "
                            f"has unbalanced '}}' at line {line_no}"
                        )
            i += 1

    if brace_depth != 0:
        raise ValueError(
            f"{mask_path}: {rel_path} {kind} range {start}-{end} "
            f"has unbalanced braces (net depth {brace_depth})"
        )


def _expand_mask_ranges(
    mask_path: Path,
    rel_path: str,
    source_lines: Sequence[str],
    entries: Sequence[dict[str, Any]],
    kind: str,
) -> set[int]:
    num_lines = len(source_lines)
    selected: set[int] = set()
    for entry in entries:
        start = int(entry["start"])
        end = int(entry["end"])
        if not (1 <= start <= end <= num_lines):
            raise ValueError(
                f"{mask_path}: {rel_path} {kind} range {start}-{end} "
                f"is out of bounds (file has {num_lines} lines)"
            )
        _validate_start_anchor(
            mask_path, rel_path, source_lines, start, entry.get("start_anchor")
        )
        end_anchor = entry.get("end_anchor")
        if not isinstance(end_anchor, str) or not end_anchor.strip():
            raise ValueError(
                f"{mask_path}: {rel_path}:{end} end_anchor must be a non-empty string"
            )
        if end_anchor not in source_lines[end - 1]:
            raise ValueError(
                f"{mask_path}: {rel_path}:{end} end_anchor "
                f"{end_anchor!r} not found in {source_lines[end - 1]!r}"
            )
        _check_cpp_brace_balance(mask_path, rel_path, source_lines, start, end, kind)
        line_range = set(range(start, end + 1))
        overlap = selected & line_range
        if overlap:
            raise ValueError(
                f"{mask_path}: {rel_path} {kind} range {start}-{end} overlaps "
                f"an earlier range at line {min(overlap)}"
            )
        selected.update(line_range)
    return selected


def validate_disjoint_specs(
    repo_root: Path,
    mappings: Sequence[SpecMapping],
    spec_masks: dict[str, dict[str, set[int]]] | None = None,
) -> None:
    """Verify that no source line is mapped to more than one specification."""
    claimed: dict[str, dict[int, str]] = {}
    line_count_cache: dict[str, int] = {}

    for mapping in mappings:
        mask = (spec_masks or {}).get(mapping.name, {})
        for rel_path in mapping.files:
            if rel_path not in line_count_cache:
                line_count_cache[rel_path] = len(
                    (repo_root / rel_path).read_text(encoding="utf-8").splitlines()
                )
            included = mask.get(rel_path)
            lines = (
                included
                if included is not None
                else set(range(1, line_count_cache[rel_path] + 1))
            )
            file_claims = claimed.setdefault(rel_path, {})
            for line_no in sorted(lines):
                prev = file_claims.get(line_no)
                if prev is not None and prev != mapping.name:
                    raise ValueError(
                        f"Disjointness violation: {rel_path}:{line_no} is mapped "
                        f"to both '{prev}' and '{mapping.name}'"
                    )
                file_claims[line_no] = mapping.name


def load_spec_mask(
    repo_root: Path,
    spec_name: str,
    mapped_files: Sequence[str] | None = None,
) -> dict[str, set[int]]:
    """Load and validate ``lean/<spec>/coverage_mask.json`` if present.

    Returns a mapping from repo-relative file path to the 1-based set of
    included line numbers. Files without an entry in the mask are omitted from
    the returned dict (meaning the whole file is included). Raises
    ``ValueError`` if any line range is out of bounds or an anchor fails to
    match the current source file.
    """
    mask_path = repo_root / "lean" / spec_name / "coverage_mask.json"
    if not mask_path.is_file():
        return {}

    payload = json.loads(mask_path.read_text(encoding="utf-8"))
    if payload.get("spec") not in (None, spec_name):
        raise ValueError(
            f"{mask_path}: 'spec' is {payload.get('spec')!r}, expected {spec_name!r}"
        )

    files_cfg = payload.get("files", {})
    if not isinstance(files_cfg, dict):
        raise TypeError(f"{mask_path}: 'files' must be an object")

    mapped_set = set(mapped_files) if mapped_files is not None else None
    result: dict[str, set[int]] = {}

    for rel_path, rule in files_cfg.items():
        if mapped_set is not None and rel_path not in mapped_set:
            raise ValueError(
                f"{mask_path}: masked file '{rel_path}' is not in the "
                f"'{spec_name}' mapping"
            )
        source_path = repo_root / rel_path
        if not source_path.is_file():
            raise ValueError(f"{mask_path}: file '{rel_path}' does not exist")
        source_lines = source_path.read_text(encoding="utf-8").splitlines()
        num_lines = len(source_lines)

        include_entries = rule.get("include")
        exclude_entries = rule.get("exclude", [])
        if include_entries is not None:
            included = _expand_mask_ranges(
                mask_path, rel_path, source_lines, include_entries, "include"
            )
        else:
            included = set(range(1, num_lines + 1))
        if exclude_entries:
            included -= _expand_mask_ranges(
                mask_path, rel_path, source_lines, exclude_entries, "exclude"
            )
        result[rel_path] = included

    return result


def _parse_html_count(raw: str) -> int:
    """Parse an llvm-cov HTML execution count cell such as '0', '42', or '1.2k'."""
    text = raw.strip()
    if not text:
        return 0
    if text.isdigit():
        return int(text)
    suffix_mult = {"k": 1_000, "M": 1_000_000, "G": 1_000_000_000}
    if text[-1] in suffix_mult:
        return max(1, int(float(text[:-1]) * suffix_mult[text[-1]]))
    return 1


class _HtmlTopLevelLineParser(HTMLParser):
    """Extract per-line execution counts from the top-level llvm-cov HTML table."""

    def __init__(self) -> None:
        super().__init__()
        self.table_depth = 0
        self.in_tr = False
        self.td_idx = -1
        self.cur_td_class = ""
        self.cur_text: list[str] = []
        self.line_no: int | None = None
        self.cls: str | None = None
        self.cnt: str | None = None
        self.lines: dict[int, int] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag == "table":
            self.table_depth += 1
        elif self.table_depth == 1:
            if tag == "tr":
                self.in_tr = True
                self.td_idx = -1
                self.line_no = self.cls = self.cnt = None
            elif self.in_tr and tag == "td":
                self.td_idx += 1
                self.cur_td_class = attr_map.get("class") or ""
                self.cur_text = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "table":
            self.table_depth -= 1
        elif self.table_depth == 1:
            if self.in_tr and tag == "td":
                txt = "".join(self.cur_text).strip()
                if self.td_idx == 0 and txt.isdigit():
                    self.line_no = int(txt)
                elif self.td_idx == 1:
                    self.cls = self.cur_td_class
                    self.cnt = txt
            elif tag == "tr" and self.in_tr:
                if (
                    self.line_no is not None
                    and self.cls in ("covered-line", "uncovered-line")
                    and self.cnt
                ):
                    self.lines[self.line_no] = _parse_html_count(self.cnt)
                self.in_tr = False

    def handle_data(self, data: str) -> None:
        if self.table_depth == 1 and self.in_tr and self.td_idx in (0, 1):
            self.cur_text.append(data)


def parse_html_file_coverage(html_text: str) -> dict[int, int]:
    """Return ``{line_no: hit_count}`` for instrumented lines in an llvm-cov HTML file."""
    parser = _HtmlTopLevelLineParser()
    parser.feed(html_text)
    return parser.lines


def load_html_coverage_dir(
    html_dir: Path,
    target_files: Sequence[str],
) -> dict[str, DetailedFileCoverage]:
    """Load per-line coverage from an extracted ``coverage-report-html`` directory."""
    all_html = [
        p.as_posix() for p in html_dir.rglob("*.html") if p.name != "index.html"
    ]
    details: dict[str, DetailedFileCoverage] = {}
    for rel_path in target_files:
        suffix = "/" + rel_path + ".html"
        matches = [p for p in all_html if p == rel_path + ".html" or p.endswith(suffix)]
        if not matches:
            continue
        html_path = Path(min(matches, key=len))
        line_counts = parse_html_file_coverage(
            html_path.read_text(encoding="utf-8", errors="replace")
        )
        details[rel_path] = DetailedFileCoverage(lines=line_counts, branches=None)
    return details


def _lines_from_llvm_segments(segments: Sequence[Sequence[Any]]) -> dict[int, int]:
    """Decode ``llvm-cov export`` file segments into per-line hit counts.

    Follows LLVM's ``LineCoverageStats`` rules so each physical instrumented
    line is counted once.
    """
    if not segments:
        return {}

    by_line: dict[int, list[tuple[int, int, bool, bool, bool]]] = {}
    min_line = int(segments[0][0])
    max_line = min_line
    for seg in segments:
        line = int(seg[0])
        col = int(seg[1])
        count = int(seg[2])
        has_count = bool(seg[3])
        is_entry = bool(seg[4])
        is_gap = bool(seg[5]) if len(seg) > 5 else False
        by_line.setdefault(line, []).append((col, count, has_count, is_entry, is_gap))
        min_line = min(min_line, line)
        max_line = max(max_line, line)

    result: dict[int, int] = {}
    wrapped: tuple[int, int, bool, bool, bool] | None = None
    for line in range(min_line, max_line + 1):
        line_segs = by_line.get(line, [])
        wrapped_active = (
            wrapped is not None
            and wrapped[2]
            and not wrapped[4]
            and not (line_segs and line_segs[0][0] == 1)
        )
        entry_counts = [seg[1] for seg in line_segs if seg[2] and seg[3] and not seg[4]]
        if wrapped_active or entry_counts:
            candidates = list(entry_counts)
            if wrapped_active and wrapped is not None:
                candidates.append(wrapped[1])
            result[line] = max(candidates)
        if line_segs:
            wrapped = line_segs[-1]
    return result


def parse_llvm_cov_export_json(
    payload: dict[str, Any],
) -> dict[str, DetailedFileCoverage]:
    """Parse ``llvm-cov export -format=text`` JSON into per-file line and branch data."""
    details: dict[str, DetailedFileCoverage] = {}
    for export_entry in payload.get("data", []):
        for file_entry in export_entry.get("files", []):
            filename = str(file_entry.get("filename", ""))
            if not filename:
                continue
            line_counts = _lines_from_llvm_segments(file_entry.get("segments", []))
            branch_map: dict[tuple[int, int, int, int], tuple[int, int]] = {}
            for raw_branch in file_entry.get("branches", []):
                if len(raw_branch) < 6:
                    continue
                line_start = int(raw_branch[0])
                col_start = int(raw_branch[1])
                line_end = int(raw_branch[2])
                col_end = int(raw_branch[3])
                true_count = int(raw_branch[4])
                false_count = int(raw_branch[5])
                key = (line_start, col_start, line_end, col_end)
                prev = branch_map.get(key)
                if prev is None:
                    branch_map[key] = (true_count, false_count)
                else:
                    branch_map[key] = (
                        max(prev[0], true_count),
                        max(prev[1], false_count),
                    )
            branches = [
                BranchRecord(k[0], k[1], k[2], k[3], v[0], v[1])
                for k, v in sorted(branch_map.items())
            ]
            details[filename] = DetailedFileCoverage(
                lines=line_counts,
                branches=branches,
            )
    return details


def load_export_json(path: Path) -> dict[str, DetailedFileCoverage]:
    """Load an ``llvm-cov export`` JSON file (plain ``.json`` or ``.json.gz``)."""
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            payload = json.load(fh)
    else:
        payload = json.loads(path.read_text(encoding="utf-8"))
    return parse_llvm_cov_export_json(payload)


def fetch_ci_detailed_coverage(
    repo: str,
    run_id: int,
    target_files: Sequence[str],
) -> tuple[dict[str, DetailedFileCoverage], str]:
    """Fetch per-line (and when available, per-branch) coverage for a CI run.

    Prefers ``coverage-export-json`` (which includes branch regions) and falls
    back to ``coverage-report-html`` (line counts only) on runs that do not
    upload the JSON export artifact.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        try:
            _run_gh(
                [
                    "run",
                    "download",
                    str(run_id),
                    "--repo",
                    repo,
                    "--name",
                    EXPORT_JSON_ARTIFACT,
                    "--dir",
                    tmpdir,
                ]
            )
            json_files = sorted([*tmp.rglob("*.json.gz"), *tmp.rglob("*.json")])
            if json_files:
                return load_export_json(json_files[0]), EXPORT_JSON_ARTIFACT
        except RuntimeError:
            pass

    with tempfile.TemporaryDirectory() as tmpdir:
        _run_gh(
            [
                "run",
                "download",
                str(run_id),
                "--repo",
                repo,
                "--name",
                HTML_REPORT_ARTIFACT,
                "--dir",
                tmpdir,
            ]
        )
        return (
            load_html_coverage_dir(Path(tmpdir), target_files),
            HTML_REPORT_ARTIFACT,
        )


def load_trace_validated_dir(
    directory: Path,
    spec_names: Sequence[str],
) -> dict[str, dict[str, DetailedFileCoverage]]:
    """Load per-spec ``<spec>.json.gz`` (or ``<spec>.json``) trace-validated exports."""
    loaded: dict[str, dict[str, DetailedFileCoverage]] = {}
    for name in spec_names:
        for ext in (".json.gz", ".json"):
            candidate = directory / f"{name}{ext}"
            if candidate.is_file():
                loaded[name] = load_export_json(candidate)
                break
    return loaded


def fetch_ci_trace_validated_coverage(
    repo: str,
    run_id: int,
    spec_names: Sequence[str],
) -> tuple[dict[str, dict[str, DetailedFileCoverage]], str | None]:
    """Fetch per-spec trace-validated JSON exports from CI if uploaded on ``run_id``."""
    with tempfile.TemporaryDirectory() as tmpdir:
        try:
            _run_gh(
                [
                    "run",
                    "download",
                    str(run_id),
                    "--repo",
                    repo,
                    "--name",
                    TRACE_VALIDATED_JSON_ARTIFACT,
                    "--dir",
                    tmpdir,
                ]
            )
        except RuntimeError:
            return {}, None
        loaded = load_trace_validated_dir(Path(tmpdir), spec_names)
        if not loaded:
            return {}, None
        return loaded, TRACE_VALIDATED_JSON_ARTIFACT


def _lookup_detailed_coverage(
    path: str,
    by_path: dict[str, DetailedFileCoverage],
) -> DetailedFileCoverage | None:
    if path in by_path:
        return by_path[path]
    suffix = "/" + path
    matches = [k for k in by_path if k.endswith(suffix)]
    if matches:
        return by_path[min(matches, key=len)]
    return None


def _summarize_detailed(
    detail: DetailedFileCoverage,
    included_lines: set[int] | None,
) -> tuple[int, int, int, int, bool]:
    """Return ``(lines, missed_lines, branches, missed_branches, branches_ok)``."""
    lines = missed_lines = 0
    for line_no, count in detail.lines.items():
        if included_lines is None or line_no in included_lines:
            lines += 1
            if count == 0:
                missed_lines += 1

    if detail.branches is None:
        return lines, missed_lines, 0, 0, False

    branches = missed_branches = 0
    for br in detail.branches:
        if included_lines is None or br.line in included_lines:
            branches += 2
            if br.true_count == 0:
                missed_branches += 1
            if br.false_count == 0:
                missed_branches += 1
    return lines, missed_lines, branches, missed_branches, True


def _summarize_trace_validated(
    tv_detail: DetailedFileCoverage,
    baseline_detail: DetailedFileCoverage | None,
    included_lines: set[int] | None,
) -> tuple[int, int, int, int, bool]:
    """Summarize trace-validated coverage reconciled against baseline coordinates.

    When ``baseline_detail`` is available (for example from the full CI
    ``llvm-cov`` export), line and branch denominators are taken over the union
    of baseline and trace-validated coordinates in ``included_lines``. Any
    baseline coordinate absent from ``tv_detail`` (such as header functions or
    template instantiations not compiled into the trace-validated binaries) is
    counted as missed rather than omitted from the denominator.
    """
    if baseline_detail is None:
        return _summarize_detailed(tv_detail, included_lines)

    all_line_nos = set(baseline_detail.lines) | set(tv_detail.lines)
    lines = missed_lines = 0
    for line_no in all_line_nos:
        if included_lines is None or line_no in included_lines:
            lines += 1
            if tv_detail.lines.get(line_no, 0) == 0:
                missed_lines += 1

    if tv_detail.branches is None:
        return lines, missed_lines, 0, 0, False

    if baseline_detail.branches is None:
        _, _, branches, missed_branches, branches_ok = _summarize_detailed(
            tv_detail, included_lines
        )
        return lines, missed_lines, branches, missed_branches, branches_ok

    tv_branch_map: dict[tuple[int, int, int, int], tuple[int, int]] = {
        (br.line, br.col, br.end_line, br.end_col): (br.true_count, br.false_count)
        for br in tv_detail.branches
    }
    all_branch_keys = {
        (br.line, br.col, br.end_line, br.end_col) for br in baseline_detail.branches
    } | set(tv_branch_map)

    branches = missed_branches = 0
    for key in all_branch_keys:
        if included_lines is None or key[0] in included_lines:
            branches += 2
            true_count, false_count = tv_branch_map.get(key, (0, 0))
            if true_count == 0:
                missed_branches += 1
            if false_count == 0:
                missed_branches += 1
    return lines, missed_lines, branches, missed_branches, True


def _lookup_coverage(
    path: str,
    by_path: dict[str, FileCoverage],
) -> FileCoverage | None:
    if path in by_path:
        return by_path[path]
    suffix = "/" + path
    matches = [entry for k, entry in by_path.items() if k.endswith(suffix)]
    if len(matches) == 1:
        return matches[0]
    return None


def _file_metrics(
    path: str,
    included_lines: set[int] | None,
    by_path: dict[str, FileCoverage],
    detailed_by_path: dict[str, DetailedFileCoverage] | None,
) -> tuple[int, int, int, int, bool, bool]:
    """Return ``(lines, missed_lines, branches, missed_branches, branches_ok, present)``.

    When detailed coverage with branch data (``llvm-cov export`` JSON) is
    available, use it uniformly for both masked and unmasked files so masked,
    whole-file, and removed-region comparisons share identical branch
    deduplication semantics.
    """
    detail = (
        _lookup_detailed_coverage(path, detailed_by_path)
        if detailed_by_path is not None
        else None
    )

    if included_lines is not None:
        if detail is None:
            if _lookup_coverage(path, by_path) is None:
                return 0, 0, 0, 0, True, False
            raise RuntimeError(
                f"File '{path}' has a line mask, but per-line coverage data "
                "is unavailable. Pass --html-dir, --export-json, or fetch from CI."
            )
        lines, missed_lines, branches, missed_branches, branches_ok = (
            _summarize_detailed(detail, included_lines)
        )
        return lines, missed_lines, branches, missed_branches, branches_ok, True

    if detail is not None and detail.branches is not None:
        lines, missed_lines, branches, missed_branches, branches_ok = (
            _summarize_detailed(detail, None)
        )
        return lines, missed_lines, branches, missed_branches, branches_ok, True

    cov = _lookup_coverage(path, by_path)
    if cov is not None:
        return (
            cov.lines,
            cov.missed_lines,
            cov.branches,
            cov.missed_branches,
            True,
            True,
        )

    if detail is not None:
        lines, missed_lines, branches, missed_branches, branches_ok = (
            _summarize_detailed(detail, None)
        )
        return lines, missed_lines, branches, missed_branches, branches_ok, True

    return 0, 0, 0, 0, True, False


def compute_metrics(
    repo_root: Path,
    mappings: Sequence[SpecMapping],
    coverage_files: Sequence[FileCoverage],
    spec_masks: dict[str, dict[str, set[int]]] | None = None,
    detailed_coverage: dict[str, DetailedFileCoverage] | None = None,
    trace_validated_coverage: dict[str, dict[str, DetailedFileCoverage]] | None = None,
) -> tuple[list[SpecMetrics], SpecMetrics, int]:
    """Aggregate LoC and coverage metrics per specification and overall."""
    by_path: dict[str, FileCoverage] = {entry.path: entry for entry in coverage_files}
    text_cache: dict[str, str] = {}

    def file_text(rel_path: str) -> str:
        if rel_path not in text_cache:
            text_cache[rel_path] = (repo_root / rel_path).read_text(encoding="utf-8")
        return text_cache[rel_path]

    def cpp_loc(rel_path: str, included_lines: set[int] | None) -> int:
        return count_cpp_loc(file_text(rel_path), included_lines)

    per_spec: list[SpecMetrics] = []
    all_unique_files: list[str] = []
    # Maps each unique file to its merged included line set across specs
    # (None means at least one spec includes the whole file).
    merged_masks: dict[str, set[int] | None] = {}

    for mapping in mappings:
        files = list(mapping.files)

        mask = (spec_masks or {}).get(mapping.name, {})
        spec_is_masked = any(path in mask for path in files)
        tv_by_path = (trace_validated_coverage or {}).get(mapping.name)

        code_loc = 0
        lines = missed_lines = branches = missed_branches = 0
        branches_available = True
        tv_lines = tv_missed_lines = tv_branches = tv_missed_branches = 0
        tv_available = tv_by_path is not None
        tv_branches_available = tv_available
        missing: list[str] = []

        for path in files:
            included = mask.get(path)
            code_loc += cpp_loc(path, included)
            f_lines, f_missed, f_br, f_br_missed, f_br_ok, present = _file_metrics(
                path, included, by_path, detailed_coverage
            )
            if not present:
                missing.append(path)
            else:
                lines += f_lines
                missed_lines += f_missed
                if f_br_ok:
                    branches += f_br
                    missed_branches += f_br_missed
                else:
                    branches_available = False

            if tv_by_path is not None:
                tv_detail = _lookup_detailed_coverage(path, tv_by_path)
                baseline_detail = (
                    _lookup_detailed_coverage(path, detailed_coverage)
                    if detailed_coverage is not None
                    else None
                )
                if tv_detail is not None:
                    tl, tml, tbr, tmbr, tbr_ok = _summarize_trace_validated(
                        tv_detail, baseline_detail, included
                    )
                    tv_lines += tl
                    tv_missed_lines += tml
                    if tbr_ok:
                        tv_branches += tbr
                        tv_missed_branches += tmbr
                    else:
                        tv_branches_available = False
                elif present:
                    # File was instrumented in the full run but absent from the
                    # trace-validated export (e.g. its binary never ran): count
                    # all of its instrumented lines/branches as missed.
                    tv_lines += f_lines
                    tv_missed_lines += f_lines
                    if f_br_ok:
                        tv_branches += f_br
                        tv_missed_branches += f_br
                    else:
                        tv_branches_available = False

            if path not in merged_masks:
                all_unique_files.append(path)
                merged_masks[path] = None if included is None else set(included)
            elif merged_masks[path] is not None:
                if included is None:
                    merged_masks[path] = None
                else:
                    merged_masks[path] |= included

        spec_loc, total_lean_loc = count_lean_package_loc(
            repo_root / "lean" / mapping.name
        )
        per_spec.append(
            SpecMetrics(
                name=mapping.name,
                files=files,
                missing_from_report=missing,
                code_loc=code_loc,
                spec_loc=spec_loc,
                total_lean_loc=total_lean_loc,
                lines=lines,
                missed_lines=missed_lines,
                branches=branches,
                missed_branches=missed_branches,
                masked=spec_is_masked,
                branches_available=branches_available,
                tv_lines=tv_lines,
                tv_missed_lines=tv_missed_lines,
                tv_branches=tv_branches,
                tv_missed_branches=tv_missed_branches,
                tv_available=tv_available,
                tv_branches_available=tv_branches_available,
            )
        )

    total_code_loc = 0
    total_lines = total_missed_lines = total_branches = total_missed_branches = 0
    total_branches_available = True
    total_missing: list[str] = []
    for path in all_unique_files:
        included = merged_masks[path]
        total_code_loc += cpp_loc(path, included)
        f_lines, f_missed, f_br, f_br_missed, f_br_ok, present = _file_metrics(
            path, included, by_path, detailed_coverage
        )
        if not present:
            total_missing.append(path)
        else:
            total_lines += f_lines
            total_missed_lines += f_missed
            if f_br_ok:
                total_branches += f_br
                total_missed_branches += f_br_missed
            else:
                total_branches_available = False

    # Because specs are disjoint, summing each spec's own trace-validated
    # counts gives the exact aggregate trace-validated coverage.
    total_tv_available = bool(per_spec) and all(m.tv_available for m in per_spec)
    total_tv_branches_available = total_tv_available and all(
        m.tv_branches_available for m in per_spec
    )
    total_metrics = SpecMetrics(
        name="Total (unique)",
        files=all_unique_files,
        missing_from_report=total_missing,
        code_loc=total_code_loc,
        spec_loc=sum(m.spec_loc for m in per_spec),
        total_lean_loc=sum(m.total_lean_loc for m in per_spec),
        lines=total_lines,
        missed_lines=total_missed_lines,
        branches=total_branches,
        missed_branches=total_missed_branches,
        masked=any(m.masked for m in per_spec),
        branches_available=total_branches_available,
        tv_lines=sum(m.tv_lines for m in per_spec) if total_tv_available else 0,
        tv_missed_lines=(
            sum(m.tv_missed_lines for m in per_spec) if total_tv_available else 0
        ),
        tv_branches=(
            sum(m.tv_branches for m in per_spec) if total_tv_branches_available else 0
        ),
        tv_missed_branches=(
            sum(m.tv_missed_branches for m in per_spec)
            if total_tv_branches_available
            else 0
        ),
        tv_available=total_tv_available,
        tv_branches_available=total_tv_branches_available,
    )

    common_dir = repo_root / "lean" / "common"
    common_lean_loc = (
        count_lean_package_loc(common_dir)[1] if common_dir.is_dir() else 0
    )

    return per_spec, total_metrics, common_lean_loc


def compute_removed_metrics(
    repo_root: Path,
    mappings: Sequence[SpecMapping],
    coverage_files: Sequence[FileCoverage],
    spec_masks: dict[str, dict[str, set[int]]],
    detailed_coverage: dict[str, DetailedFileCoverage] | None,
    trace_validated_coverage: dict[str, dict[str, DetailedFileCoverage]] | None = None,
) -> tuple[list[RemovedMetrics], RemovedMetrics]:
    """Compute LoC and coverage over lines excluded by masks for each spec."""
    by_path: dict[str, FileCoverage] = {entry.path: entry for entry in coverage_files}
    per_spec: list[RemovedMetrics] = []
    tot_files = 0
    tot_loc = tot_lines = tot_missed_lines = tot_br = tot_missed_br = 0
    tot_br_ok = True

    for mapping in mappings:
        mask = spec_masks.get(mapping.name, {})
        tv_by_path = (trace_validated_coverage or {}).get(mapping.name)
        masked_count = 0
        loc = lines = missed_lines = branches = missed_branches = 0
        branches_ok = True
        tv_lines = tv_missed_lines = tv_branches = tv_missed_branches = 0
        tv_available = tv_by_path is not None
        tv_branches_ok = tv_available

        for path in mapping.files:
            included = mask.get(path)
            if included is None:
                continue
            masked_count += 1
            text = (repo_root / path).read_text(encoding="utf-8")
            num_lines = len(text.splitlines())
            excluded = set(range(1, num_lines + 1)) - included
            loc += count_cpp_loc(text, excluded)
            f_lines, f_missed, f_br, f_br_missed, f_br_ok, present = _file_metrics(
                path, excluded, by_path, detailed_coverage
            )
            if present:
                lines += f_lines
                missed_lines += f_missed
                if f_br_ok:
                    branches += f_br
                    missed_branches += f_br_missed
                else:
                    branches_ok = False

            if tv_by_path is not None:
                tv_detail = _lookup_detailed_coverage(path, tv_by_path)
                baseline_detail = (
                    _lookup_detailed_coverage(path, detailed_coverage)
                    if detailed_coverage is not None
                    else None
                )
                if tv_detail is not None:
                    tl, tml, tbr, tmbr, tbr_ok = _summarize_trace_validated(
                        tv_detail, baseline_detail, excluded
                    )
                    tv_lines += tl
                    tv_missed_lines += tml
                    if tbr_ok:
                        tv_branches += tbr
                        tv_missed_branches += tmbr
                    else:
                        tv_branches_ok = False
                elif present:
                    tv_lines += f_lines
                    tv_missed_lines += f_lines
                    if f_br_ok:
                        tv_branches += f_br
                        tv_missed_branches += f_br
                    else:
                        tv_branches_ok = False

        per_spec.append(
            RemovedMetrics(
                name=mapping.name,
                masked_files=masked_count,
                code_loc=loc,
                lines=lines,
                missed_lines=missed_lines,
                branches=branches,
                missed_branches=missed_branches,
                branches_available=branches_ok,
                tv_lines=tv_lines,
                tv_missed_lines=tv_missed_lines,
                tv_branches=tv_branches,
                tv_missed_branches=tv_missed_branches,
                tv_available=tv_available,
                tv_branches_available=tv_branches_ok,
            )
        )
        tot_files += masked_count
        tot_loc += loc
        tot_lines += lines
        tot_missed_lines += missed_lines
        if branches_ok:
            tot_br += branches
            tot_missed_br += missed_branches
        else:
            tot_br_ok = False

    tot_tv_ok = bool(per_spec) and all(m.tv_available for m in per_spec)
    tot_tv_br_ok = tot_tv_ok and all(m.tv_branches_available for m in per_spec)
    total = RemovedMetrics(
        name="Total",
        masked_files=tot_files,
        code_loc=tot_loc,
        lines=tot_lines,
        missed_lines=tot_missed_lines,
        branches=tot_br,
        missed_branches=tot_missed_br,
        branches_available=tot_br_ok,
        tv_lines=sum(m.tv_lines for m in per_spec) if tot_tv_ok else 0,
        tv_missed_lines=sum(m.tv_missed_lines for m in per_spec) if tot_tv_ok else 0,
        tv_branches=sum(m.tv_branches for m in per_spec) if tot_tv_br_ok else 0,
        tv_missed_branches=(
            sum(m.tv_missed_branches for m in per_spec) if tot_tv_br_ok else 0
        ),
        tv_available=tot_tv_ok,
        tv_branches_available=tot_tv_br_ok,
    )
    return per_spec, total


def _format_two_level_table(
    leading_headers: Sequence[str],
    group_headers: Sequence[tuple[str, Sequence[str]]],
    rows: Sequence[Sequence[str]],
    right_align: Sequence[bool],
    markdown: bool,
    bold_last_row: bool = False,
) -> str:
    """Render a table with a two-level column header.

    In Markdown mode, emits a GitHub-compatible HTML ``<table>`` using
    ``rowspan="2"`` for ``leading_headers`` and ``colspan`` for each entry in
    ``group_headers``. In text mode, emits an aligned two-row ASCII header.
    """
    sub_headers = [
        *leading_headers,
        *(col for _, cols in group_headers for col in cols),
    ]
    if markdown:
        lines: list[str] = ["<table>", "  <thead>", "    <tr>"]
        for i, header in enumerate(leading_headers):
            align = "right" if right_align[i] else "left"
            lines.append(f'      <th rowspan="2" align="{align}">{header}</th>')
        for group_title, cols in group_headers:
            lines.append(
                f'      <th colspan="{len(cols)}" align="center">{group_title}</th>'
            )
        lines.extend(["    </tr>", "    <tr>"])
        col_idx = len(leading_headers)
        for _, cols in group_headers:
            for col in cols:
                align = "right" if right_align[col_idx] else "left"
                lines.append(f'      <th align="{align}">{col}</th>')
                col_idx += 1
        lines.extend(["    </tr>", "  </thead>", "  <tbody>"])
        for r_idx, row in enumerate(rows):
            is_bold = bold_last_row and r_idx == len(rows) - 1
            lines.append("    <tr>")
            for i, cell in enumerate(row):
                align = "right" if right_align[i] else "left"
                content = f"<strong>{cell}</strong>" if is_bold and i == 0 else cell
                lines.append(f'      <td align="{align}">{content}</td>')
            lines.append("    </tr>")
        lines.extend(["  </tbody>", "</table>"])
        return "\n".join(lines)

    widths = [len(h) for h in sub_headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    # Ensure each grouped column span is wide enough for its top-level header.
    col_idx = len(leading_headers)
    for group_title, cols in group_headers:
        span_width = sum(widths[col_idx : col_idx + len(cols)]) + 2 * (len(cols) - 1)
        if len(group_title) > span_width:
            widths[col_idx + len(cols) - 1] += len(group_title) - span_width
        col_idx += len(cols)

    top_cells = [" " * widths[i] for i in range(len(leading_headers))]
    col_idx = len(leading_headers)
    for group_title, cols in group_headers:
        span_width = sum(widths[col_idx : col_idx + len(cols)]) + 2 * (len(cols) - 1)
        top_cells.append(group_title.center(span_width))
        col_idx += len(cols)

    def render_row(cells: Sequence[str]) -> str:
        return "  ".join(
            cell.rjust(widths[i]) if right_align[i] else cell.ljust(widths[i])
            for i, cell in enumerate(cells)
        )

    out_lines = [
        "  ".join(top_cells).rstrip(),
        render_row(sub_headers),
        "  ".join("-" * w for w in widths),
    ]
    out_lines.extend(render_row(row) for row in rows)
    return "\n".join(out_lines)


def render_report(
    per_spec: Sequence[SpecMetrics],
    total: SpecMetrics,
    common_lean_loc: int,
    source: ReportSource,
    per_file: bool,
    coverage_files: Sequence[FileCoverage],
    repo_root: Path,
    markdown: bool = True,
    spec_masks: dict[str, dict[str, set[int]]] | None = None,
    detailed_coverage: dict[str, DetailedFileCoverage] | None = None,
    removed_per_spec: Sequence[RemovedMetrics] | None = None,
    removed_total: RemovedMetrics | None = None,
    trace_validated_coverage: dict[str, dict[str, DetailedFileCoverage]] | None = None,
) -> str:
    leading_headers = [
        "Item",
        "Files",
        "Code LoC",
        "Spec LoC",
        "Total Lean LoC",
    ]
    group_headers = [
        ("Total", ["Line Cov", "Branch Cov"]),
        ("Trace-validated", ["Line Cov", "Branch Cov"]),
    ]
    right_align = [False, True, True, True, True, True, True, True, True]

    rows: list[list[str]] = []
    for item in [*per_spec, total]:
        name = item.name
        if item.masked and item is not total:
            name = f"{name} (masked)"
        rows.append(
            [
                name,
                str(len(item.files)),
                f"{item.code_loc:,}",
                f"{item.spec_loc:,}",
                f"{item.total_lean_loc:,}",
                _format_percentage(item.line_coverage),
                _format_percentage(item.branch_coverage),
                _format_percentage(item.tv_line_coverage),
                _format_percentage(item.tv_branch_coverage),
            ]
        )

    out: list[str] = [
        _format_two_level_table(
            leading_headers,
            group_headers,
            rows,
            right_align,
            markdown,
            bold_last_row=True,
        )
    ]

    detail_note = (
        f"; per-line/branch source: {source.detail_description}"
        if source.detail_description
        else ""
    )
    tv_note = (
        f"; trace-validated source: {source.trace_validated_description}"
        if source.trace_validated_description
        else ""
    )
    notes = [
        f"Coverage source: {source.description} (in-scope files{detail_note}{tv_note}).",
        (
            "Code LoC counts non-blank, non-comment C/C++ lines; "
            "Spec LoC counts non-blank, non-comment Lean lines in Model and Properties; "
            "Total Lean LoC includes Proofs, TraceValidation/Replay, and Tests "
            f"(shared lean/common adds {common_lean_loc:,} LoC)."
        ),
    ]
    masked_specs = [m.name for m in per_spec if m.masked]
    if masked_specs:
        mask_files = ", ".join(
            (
                f"`lean/{name}/coverage_mask.json`"
                if markdown
                else f"lean/{name}/coverage_mask.json"
            )
            for name in masked_specs
        )
        notes.append(f"Line-range masks applied: {mask_files}.")
    if any(not m.branches_available for m in [*per_spec, total]):
        notes.append(
            "Masked branch coverage requires an llvm-cov JSON export "
            f"(artifact `{EXPORT_JSON_ARTIFACT}` or --export-json); "
            "rows with masked files show '-' for branches when only HTML line coverage is available."
        )
    if any(not m.tv_available for m in per_spec):
        notes.append(
            "Trace-validated coverage requires per-spec llvm-cov JSON exports "
            f"(artifact `{TRACE_VALIDATED_JSON_ARTIFACT}` or --trace-validated-dir); "
            "rows without a trace-validated export show '-'."
        )
    if total.missing_from_report:
        missing_list = ", ".join(
            f"`{p}`" if markdown else p for p in total.missing_from_report
        )
        notes.append(
            f"Mapped files absent from llvm-cov report (0 instrumented lines; counted in Code LoC): {missing_list}."
        )

    out.append("")
    out.extend(notes)

    if removed_per_spec is not None and removed_total is not None:
        rem_leading = ["Removed regions", "Masked Files", "Excluded LoC"]
        rem_align = [False, True, True, True, True, True, True]
        rem_rows: list[list[str]] = []
        for rem in [*removed_per_spec, removed_total]:
            rem_rows.append(
                [
                    rem.name,
                    str(rem.masked_files),
                    f"{rem.code_loc:,}",
                    _format_percentage(rem.line_coverage),
                    _format_percentage(rem.branch_coverage),
                    _format_percentage(rem.tv_line_coverage),
                    _format_percentage(rem.tv_branch_coverage),
                ]
            )
        out.append("")
        out.append(
            _format_two_level_table(
                rem_leading,
                group_headers,
                rem_rows,
                rem_align,
                markdown,
                bold_last_row=True,
            )
        )

    if per_file:
        by_path = {entry.path: entry for entry in coverage_files}
        file_leading = ["Item", "File", "Code LoC"]
        file_align = [False, False, True, True, True, True, True]
        file_rows: list[list[str]] = []
        for item in per_spec:
            mask = (spec_masks or {}).get(item.name, {})
            tv_by_path = (trace_validated_coverage or {}).get(item.name)
            for path in item.files:
                included = mask.get(path)
                loc = count_cpp_loc(
                    (repo_root / path).read_text(encoding="utf-8"), included
                )
                f_lines, f_missed, f_br, f_br_missed, f_br_ok, present = _file_metrics(
                    path, included, by_path, detailed_coverage
                )
                if not present:
                    line_cov = "-"
                    branch_cov = "-"
                else:
                    line_cov = _format_percentage(_percentage(f_lines, f_missed))
                    branch_cov = (
                        _format_percentage(_percentage(f_br, f_br_missed))
                        if f_br_ok
                        else "-"
                    )
                tv_line_cov = "-"
                tv_branch_cov = "-"
                if tv_by_path is not None and present:
                    tv_detail = _lookup_detailed_coverage(path, tv_by_path)
                    baseline_detail = (
                        _lookup_detailed_coverage(path, detailed_coverage)
                        if detailed_coverage is not None
                        else None
                    )
                    if tv_detail is not None:
                        tl, tml, tbr, tmbr, tbr_ok = _summarize_trace_validated(
                            tv_detail, baseline_detail, included
                        )
                        tv_line_cov = _format_percentage(_percentage(tl, tml))
                        tv_branch_cov = (
                            _format_percentage(_percentage(tbr, tmbr))
                            if tbr_ok
                            else "-"
                        )
                    else:
                        tv_line_cov = _format_percentage(_percentage(f_lines, f_lines))
                        tv_branch_cov = (
                            _format_percentage(_percentage(f_br, f_br))
                            if f_br_ok
                            else "-"
                        )
                file_label = f"<code>{path}</code>" if markdown else path
                if included is not None:
                    file_label += " (masked)"
                file_rows.append(
                    [
                        item.name,
                        file_label,
                        f"{loc:,}",
                        line_cov,
                        branch_cov,
                        tv_line_cov,
                        tv_branch_cov,
                    ]
                )
        out.append("")
        out.append(
            _format_two_level_table(
                file_leading,
                group_headers,
                file_rows,
                file_align,
                markdown,
                bold_last_row=False,
            )
        )

    return "\n".join(out)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Report CI line/branch coverage and code/spec LoC per Lean "
            "specification from lean/COVERAGE_MAPPING.md."
        )
    )
    parser.add_argument(
        "--mapping",
        default=DEFAULT_MAPPING,
        help=f"Path to coverage mapping Markdown file (default: {DEFAULT_MAPPING}).",
    )
    parser.add_argument(
        "--repo",
        default=DEFAULT_REPOSITORY,
        help=f"GitHub repository to fetch artifacts from (default: {DEFAULT_REPOSITORY}).",
    )
    parser.add_argument(
        "--branch",
        default=DEFAULT_BRANCH,
        help=f"Branch whose coverage-history artifact to fetch (default: {DEFAULT_BRANCH}).",
    )
    parser.add_argument(
        "--run-id",
        type=int,
        default=None,
        help="Specific GitHub Actions Coverage workflow run ID to download.",
    )
    parser.add_argument(
        "--report",
        default=None,
        help="Path to a local llvm-cov report file (skips GitHub artifact download).",
    )
    parser.add_argument(
        "--export-json",
        default=None,
        help=(
            "Path to a local llvm-cov export JSON (.json or .json.gz) for "
            "uniform per-line and deduplicated per-branch coverage."
        ),
    )
    parser.add_argument(
        "--trace-validated-dir",
        default=None,
        help=(
            "Directory containing per-spec trace-validated llvm-cov JSON exports "
            "(<spec>.json.gz or <spec>.json)."
        ),
    )
    parser.add_argument(
        "--html-dir",
        default=None,
        help=(
            "Path to an extracted coverage-report-html directory for masked "
            "line coverage."
        ),
    )
    parser.add_argument(
        "--check-masks",
        action="store_true",
        help=(
            "Validate lean/COVERAGE_MAPPING.md, all lean/<spec>/coverage_mask.json "
            "anchors and brace balance, and cross-spec disjointness, then exit."
        ),
    )
    parser.add_argument(
        "--no-masks",
        action="store_true",
        help="Ignore lean/<spec>/coverage_mask.json files and report whole-file numbers.",
    )
    parser.add_argument(
        "--show-removed",
        action="store_true",
        help="Also print a summary table of LoC and coverage over mask-excluded regions.",
    )
    parser.add_argument(
        "--per-file",
        action="store_true",
        help="Also print a per-file breakdown table.",
    )
    parser.add_argument(
        "--allow-revision-mismatch",
        action="store_true",
        help=(
            "Allow computing a report even when mapped files in the local "
            "checkout differ from the CI coverage run's source commit."
        ),
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "text"),
        default="markdown",
        help="Output table format (default: markdown).",
    )
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parent.parent
    mapping_path = Path(args.mapping)
    if not mapping_path.is_absolute():
        mapping_path = repo_root / mapping_path

    mappings = parse_coverage_mapping(mapping_path.read_text(encoding="utf-8"))
    if not mappings:
        print(f"No specification mappings found in {mapping_path}.", file=sys.stderr)
        return 1

    spec_masks: dict[str, dict[str, set[int]]] = {}
    if not args.no_masks:
        for mapping in mappings:
            mask = load_spec_mask(repo_root, mapping.name, mapping.files)
            if mask:
                spec_masks[mapping.name] = mask

    validate_disjoint_specs(repo_root, mappings, spec_masks)

    if args.check_masks:
        for mapping in mappings:
            for rel_path in mapping.files:
                if not (repo_root / rel_path).is_file():
                    raise ValueError(
                        f"{mapping_path}: mapped file '{rel_path}' for "
                        f"'{mapping.name}' does not exist"
                    )
        print(
            f"Validated {len(mappings)} specifications and "
            f"{sum(len(m) for m in spec_masks.values())} masked files."
        )
        return 0

    all_mapped_files: list[str] = []
    for mapping in mappings:
        for path in mapping.files:
            if path not in all_mapped_files:
                all_mapped_files.append(path)

    detailed_coverage: dict[str, DetailedFileCoverage] | None = None
    detail_description: str | None = None

    if args.report is not None:
        report_path = Path(args.report)
        source = ReportSource(
            text=report_path.read_text(encoding="utf-8", errors="replace"),
            description=str(report_path),
        )
        coverage_files = extract_file_coverage(source.text)
    elif args.export_json is not None and args.run_id is None:
        export_path = Path(args.export_json)
        detailed_coverage = load_export_json(export_path)
        detail_description = str(export_path)
        source = ReportSource(
            text="",
            description=str(export_path),
            detail_description=detail_description,
        )
        coverage_files = []
    else:
        source = fetch_ci_coverage_report(args.repo, args.branch, args.run_id)
        if source.head_sha is not None:
            if args.allow_revision_mismatch:
                try:
                    verify_run_revision(repo_root, source.head_sha, all_mapped_files)
                except RuntimeError as exc:
                    print(f"Warning: {exc}", file=sys.stderr)
            else:
                verify_run_revision(repo_root, source.head_sha, all_mapped_files)
        coverage_files = extract_file_coverage(source.text)

    if detailed_coverage is None:
        if args.export_json is not None:
            export_path = Path(args.export_json)
            detailed_coverage = load_export_json(export_path)
            detail_description = str(export_path)
        elif args.html_dir is not None:
            html_path = Path(args.html_dir)
            detailed_coverage = load_html_coverage_dir(html_path, all_mapped_files)
            detail_description = str(html_path)
        elif source.run_id is not None:
            detailed_coverage, artifact_used = fetch_ci_detailed_coverage(
                args.repo, source.run_id, all_mapped_files
            )
            detail_description = f"artifact `{artifact_used}`"

    spec_names = [mapping.name for mapping in mappings]
    trace_validated_coverage: dict[str, dict[str, DetailedFileCoverage]] = {}
    tv_description: str | None = None
    if args.trace_validated_dir is not None:
        tv_dir = Path(args.trace_validated_dir)
        trace_validated_coverage = load_trace_validated_dir(tv_dir, spec_names)
        tv_description = str(tv_dir)
    elif source.run_id is not None:
        trace_validated_coverage, tv_artifact = fetch_ci_trace_validated_coverage(
            args.repo, source.run_id, spec_names
        )
        if tv_artifact is not None:
            tv_description = f"artifact `{tv_artifact}`"

    if detail_description is not None and source.detail_description is None:
        source = source._replace(detail_description=detail_description)
    if tv_description is not None:
        source = source._replace(trace_validated_description=tv_description)

    if not coverage_files and detailed_coverage is None:
        print("No per-file coverage rows found in report.", file=sys.stderr)
        return 1

    per_spec, total, common_lean_loc = compute_metrics(
        repo_root=repo_root,
        mappings=mappings,
        coverage_files=coverage_files,
        spec_masks=spec_masks,
        detailed_coverage=detailed_coverage,
        trace_validated_coverage=trace_validated_coverage or None,
    )

    removed_per_spec = removed_total = None
    if args.show_removed and spec_masks:
        removed_per_spec, removed_total = compute_removed_metrics(
            repo_root=repo_root,
            mappings=mappings,
            coverage_files=coverage_files,
            spec_masks=spec_masks,
            detailed_coverage=detailed_coverage,
            trace_validated_coverage=trace_validated_coverage or None,
        )

    print(
        render_report(
            per_spec=per_spec,
            total=total,
            common_lean_loc=common_lean_loc,
            source=source,
            per_file=args.per_file,
            coverage_files=coverage_files,
            repo_root=repo_root,
            markdown=(args.format == "markdown"),
            spec_masks=spec_masks,
            detailed_coverage=detailed_coverage,
            removed_per_spec=removed_per_spec,
            removed_total=removed_total,
            trace_validated_coverage=trace_validated_coverage or None,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
