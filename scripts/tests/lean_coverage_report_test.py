#!/usr/bin/env python3
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

import gzip
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
import coverage_summary
import lean_coverage_report


class LeanCoverageReportTest(unittest.TestCase):
    def test_parse_coverage_mapping(self) -> None:
        doc = """
# Title

## Alpha (`lean/alpha`)

### In-scope implementation files

- [`src/a/one.h`](../src/a/one.h): core file mentioning `src/ignored/in_prose.h`.
- [`src/a/two.cpp`](../src/a/two.cpp) and [`include/ccf/a.h`](../include/ccf/a.h): paired files.

### Out-of-scope subsystems and abstractions

- [`src/a/excluded.h`](../src/a/excluded.h): explicitly out of scope.
"""
        mappings = lean_coverage_report.parse_coverage_mapping(doc)
        self.assertEqual(len(mappings), 1)
        self.assertEqual(mappings[0].name, "alpha")
        self.assertEqual(
            mappings[0].files,
            ["src/a/one.h", "src/a/two.cpp", "include/ccf/a.h"],
        )

    def test_count_cpp_loc(self) -> None:
        code = """
// line comment
/* single line block */
int x = 1; // trailing comment
/* multi-line
   comment */ int y = 2;
const char* s = "// not a comment";
const char* r = R"raw(
// still inside raw string
)raw";

"""
        # Lines: int x, int y, const char* s, const char* r, // still..., )raw";
        self.assertEqual(lean_coverage_report.count_cpp_loc(code), 6)

    def test_count_lean_loc_nested_comments_and_chars(self) -> None:
        code = """
-- line comment
/- outer
   /- nested -/
   still comment -/
def f (x' : Char) : Bool :=
  x' == '"' -- char literal quote does not open string
/-- doc comment -/
def g : Nat := 1
"""
        self.assertEqual(lean_coverage_report.count_lean_loc(code), 3)

    def test_compute_metrics_deduplicates_totals_and_tracks_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src/a").mkdir(parents=True)
            (root / "src/a/core.h").write_text("int a();\nint b();\n", encoding="utf-8")
            (root / "src/a/types.h").write_text("struct T {};\n", encoding="utf-8")
            (root / "lean/alpha/Alpha/Model").mkdir(parents=True)
            (root / "lean/alpha/Alpha/Proofs").mkdir(parents=True)
            (root / "lean/alpha/Alpha/Model.lean").write_text(
                "def s := 1\n", encoding="utf-8"
            )
            (root / "lean/alpha/Alpha/Model/Sub.lean").write_text(
                "def t := 2\n", encoding="utf-8"
            )
            (root / "lean/alpha/Alpha/Proofs/P.lean").write_text(
                "theorem p : True := trivial\n", encoding="utf-8"
            )
            (root / "lean/beta/Beta").mkdir(parents=True)
            (root / "lean/beta/Beta/Properties.lean").write_text(
                "theorem q : True := trivial\n", encoding="utf-8"
            )

            mappings = [
                lean_coverage_report.SpecMapping(
                    name="alpha",
                    files=["src/a/core.h", "src/a/types.h"],
                ),
                lean_coverage_report.SpecMapping(
                    name="beta",
                    files=["src/a/core.h"],
                ),
            ]
            cov_files = [
                coverage_summary.FileCoverage(
                    path="src/a/core.h",
                    lines=10,
                    missed_lines=2,
                    branches=4,
                    missed_branches=1,
                )
            ]

            per_spec, total, _ = lean_coverage_report.compute_metrics(
                root, mappings, cov_files
            )
            self.assertEqual(per_spec[0].code_loc, 3)
            self.assertEqual(per_spec[0].spec_loc, 2)
            self.assertEqual(per_spec[0].total_lean_loc, 3)
            self.assertEqual(per_spec[0].missing_from_report, ["src/a/types.h"])
            # Total deduplicates src/a/core.h across alpha and beta.
            self.assertEqual(total.code_loc, 3)
            self.assertEqual(total.lines, 10)
            self.assertEqual(total.missed_lines, 2)
            self.assertEqual(total.branches, 4)
            self.assertEqual(total.missed_branches, 1)
            self.assertEqual(total.spec_loc, 3)
            self.assertEqual(total.total_lean_loc, 4)

    def test_count_cpp_loc_with_mask_preserves_block_comment_state(self) -> None:
        code = (
            "int keep_1 = 1;\n"
            "/* comment starts in excluded range\n"
            "   still commented inside included range */\n"
            "int keep_2 = 2;\n"
            "int drop_me = 3;\n"
        )
        # Include lines 1, 3, 4; exclude lines 2 and 5.
        # Line 3 is still inside the block comment opened on excluded line 2.
        self.assertEqual(lean_coverage_report.count_cpp_loc(code, {1, 3, 4}), 2)

    def test_load_spec_mask_and_anchor_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src/kv").mkdir(parents=True)
            (root / "lean/kv").mkdir(parents=True)
            (root / "src/kv/a.h").write_text(
                "int keep();\nvoid skip_me()\n{\n}\nint also_keep();\n",
                encoding="utf-8",
            )
            mask = {
                "spec": "kv",
                "files": {
                    "src/kv/a.h": {
                        "exclude": [
                            {
                                "start": 2,
                                "end": 4,
                                "start_anchor": "void skip_me()",
                                "end_anchor": "}",
                                "reason": "unmodeled",
                            }
                        ]
                    }
                },
            }
            mask_path = root / "lean/kv/coverage_mask.json"
            mask_path.write_text(json.dumps(mask), encoding="utf-8")

            loaded = lean_coverage_report.load_spec_mask(root, "kv", ["src/kv/a.h"])
            self.assertEqual(loaded, {"src/kv/a.h": {1, 5}})

            # Anchor drift must raise ValueError.
            mask["files"]["src/kv/a.h"]["exclude"][0]["start_anchor"] = "wrong()"
            mask_path.write_text(json.dumps(mask), encoding="utf-8")
            with self.assertRaises(ValueError):
                lean_coverage_report.load_spec_mask(root, "kv", ["src/kv/a.h"])

            # Weak punctuation-only start_anchor must raise ValueError.
            (root / "src/kv/a.h").write_text(
                "int keep();\n{\n  int x = 1;\n}\nint also_keep();\n",
                encoding="utf-8",
            )
            mask["files"]["src/kv/a.h"]["exclude"][0]["start_anchor"] = "{"
            mask_path.write_text(json.dumps(mask), encoding="utf-8")
            with self.assertRaises(ValueError):
                lean_coverage_report.load_spec_mask(root, "kv", ["src/kv/a.h"])

            # Multi-line start_anchor with identifier context passes.
            mask["files"]["src/kv/a.h"]["exclude"][0]["start_anchor"] = "{\nint x = 1;"
            mask_path.write_text(json.dumps(mask), encoding="utf-8")
            loaded_multi = lean_coverage_report.load_spec_mask(
                root, "kv", ["src/kv/a.h"]
            )
            self.assertEqual(loaded_multi, {"src/kv/a.h": {1, 5}})

            # Unbalanced braces in range must raise ValueError.
            mask["files"]["src/kv/a.h"]["exclude"][0]["end"] = 3
            mask["files"]["src/kv/a.h"]["exclude"][0]["end_anchor"] = "int x = 1;"
            mask_path.write_text(json.dumps(mask), encoding="utf-8")
            with self.assertRaises(ValueError):
                lean_coverage_report.load_spec_mask(root, "kv", ["src/kv/a.h"])

    def test_validate_disjoint_specs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src/a").mkdir(parents=True)
            (root / "src/a/f.h").write_text("int a;\nint b;\n", encoding="utf-8")
            mappings = [
                lean_coverage_report.SpecMapping(name="s1", files=["src/a/f.h"]),
                lean_coverage_report.SpecMapping(name="s2", files=["src/a/f.h"]),
            ]
            # Disjoint masks pass.
            lean_coverage_report.validate_disjoint_specs(
                root,
                mappings,
                {"s1": {"src/a/f.h": {1}}, "s2": {"src/a/f.h": {2}}},
            )
            # Overlapping masks fail.
            with self.assertRaises(ValueError):
                lean_coverage_report.validate_disjoint_specs(
                    root,
                    mappings,
                    {"s1": {"src/a/f.h": {1, 2}}, "s2": {"src/a/f.h": {2}}},
                )

    def test_parse_html_ignores_nested_expansion_tables(self) -> None:
        html = (
            "<table>"
            "<tr><td class='line-number'><a name='L1'><pre>1</pre></a></td>"
            "<td class='covered-line'><pre>1.2k</pre></td>"
            "<td class='code'><pre>int x;</pre></td></tr>"
            "<tr><td class='line-number'><a name='L2'><pre>2</pre></a></td>"
            "<td class='uncovered-line'><pre>0</pre></td>"
            "<td class='code'><pre><table>"
            "<tr><td class='line-number'><a name='L1'><pre>1</pre></a></td>"
            "<td class='uncovered-line'><pre>0</pre></td>"
            "<td class='code'><pre>nested</pre></td></tr>"
            "</table></pre></td></tr>"
            "</table>"
        )
        parsed = lean_coverage_report.parse_html_file_coverage(html)
        self.assertEqual(parsed, {1: 1200, 2: 0})

    def test_load_export_json_gz_and_masked_branches(self) -> None:
        payload = {
            "data": [
                {
                    "files": [
                        {
                            "filename": "/__w/CCF/src/kv/a.h",
                            "segments": [
                                [1, 1, 5, True, True, False],
                                [3, 1, 0, False, False, False],
                                [4, 1, 0, True, True, False],
                                [5, 1, 0, False, False, False],
                            ],
                            "branches": [
                                [1, 5, 1, 10, 4, 1, 0, 0, 4],
                                # Duplicate instantiation of same branch location:
                                [1, 5, 1, 10, 0, 2, 0, 0, 4],
                                # Branch on excluded line 4:
                                [4, 5, 4, 10, 0, 0, 0, 0, 4],
                            ],
                        }
                    ]
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src/kv").mkdir(parents=True)
            (root / "lean/kv/Kv").mkdir(parents=True)
            (root / "src/kv/a.h").write_text(
                "if (a) {}\nint b = 1;\n\nif (c) {}\n", encoding="utf-8"
            )
            (root / "lean/kv/Kv/Model.lean").write_text(
                "def x := 1\n", encoding="utf-8"
            )

            gz_path = root / "coverage.json.gz"
            with gzip.open(gz_path, "wt", encoding="utf-8") as fh:
                json.dump(payload, fh)

            details = lean_coverage_report.load_export_json(gz_path)
            mappings = [
                lean_coverage_report.SpecMapping(name="kv", files=["src/kv/a.h"])
            ]
            # Mask includes lines 1-3, excludes line 4.
            per_spec, total, _ = lean_coverage_report.compute_metrics(
                repo_root=root,
                mappings=mappings,
                coverage_files=[],
                spec_masks={"kv": {"src/kv/a.h": {1, 2, 3}}},
                detailed_coverage=details,
            )
            kv = per_spec[0]
            self.assertTrue(kv.masked)
            self.assertTrue(kv.branches_available)
            self.assertEqual(kv.code_loc, 2)
            # Lines 1 and 2 are covered (count 5); line 3 ends region at col 1; line 4 excluded.
            self.assertEqual((kv.lines, kv.missed_lines), (2, 0))
            # Only the deduplicated branch on line 1 is included: both true (4) and false (2) hit.
            self.assertEqual((kv.branches, kv.missed_branches), (2, 0))
            self.assertEqual((total.lines, total.branches), (2, 2))

            rem_per_spec, rem_total = lean_coverage_report.compute_removed_metrics(
                repo_root=root,
                mappings=mappings,
                coverage_files=[],
                spec_masks={"kv": {"src/kv/a.h": {1, 2, 3}}},
                detailed_coverage=details,
            )
            self.assertEqual(rem_per_spec[0].code_loc, 1)
            self.assertEqual(
                (rem_per_spec[0].lines, rem_per_spec[0].missed_lines), (1, 1)
            )
            self.assertEqual(
                (rem_per_spec[0].branches, rem_per_spec[0].missed_branches), (2, 2)
            )
            self.assertEqual((rem_total.lines, rem_total.branches), (1, 2))

    def test_trace_validated_coverage_and_two_level_table(self) -> None:
        full_payload = {
            "data": [
                {
                    "files": [
                        {
                            "filename": "/__w/CCF/src/kv/a.h",
                            "segments": [
                                [1, 1, 5, True, True, False],
                                [3, 1, 0, False, False, False],
                            ],
                            "branches": [[1, 5, 1, 10, 4, 1, 0, 0, 4]],
                        },
                        {
                            "filename": "/__w/CCF/src/kv/b.h",
                            "segments": [
                                [1, 1, 3, True, True, False],
                                [2, 1, 0, False, False, False],
                            ],
                            "branches": [[1, 5, 1, 10, 2, 1, 0, 0, 4]],
                        },
                    ]
                }
            ]
        }
        # Trace-validated run covers only line 1 of a.h (one branch arm hit)
        # and does not execute b.h at all.
        tv_payload = {
            "data": [
                {
                    "files": [
                        {
                            "filename": "/__w/CCF/src/kv/a.h",
                            "segments": [
                                [1, 1, 2, True, True, False],
                                [2, 1, 0, True, True, False],
                                [3, 1, 0, False, False, False],
                            ],
                            "branches": [[1, 5, 1, 10, 2, 0, 0, 0, 4]],
                        }
                    ]
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src/kv").mkdir(parents=True)
            (root / "lean/kv/Kv").mkdir(parents=True)
            (root / "tv").mkdir()
            (root / "src/kv/a.h").write_text(
                "if (a) {}\nint x = 1;\n", encoding="utf-8"
            )
            (root / "src/kv/b.h").write_text("if (b) {}\n", encoding="utf-8")
            (root / "lean/kv/Kv/Model.lean").write_text(
                "def x := 1\n", encoding="utf-8"
            )
            with gzip.open(root / "tv/kv.json.gz", "wt", encoding="utf-8") as fh:
                json.dump(tv_payload, fh)

            full_details = lean_coverage_report.parse_llvm_cov_export_json(full_payload)
            tv_by_spec = lean_coverage_report.load_trace_validated_dir(
                root / "tv", ["kv"]
            )
            mappings = [
                lean_coverage_report.SpecMapping(
                    name="kv", files=["src/kv/a.h", "src/kv/b.h"]
                )
            ]
            per_spec, total, common_loc = lean_coverage_report.compute_metrics(
                repo_root=root,
                mappings=mappings,
                coverage_files=[],
                detailed_coverage=full_details,
                trace_validated_coverage=tv_by_spec,
            )
            kv = per_spec[0]
            self.assertTrue(kv.tv_available)
            self.assertTrue(kv.tv_branches_available)
            # Total: 3/3 lines (100%), 4/4 branches (100%).
            self.assertEqual((kv.lines, kv.missed_lines), (3, 0))
            self.assertEqual((kv.branches, kv.missed_branches), (4, 0))
            # Trace-validated: 1/3 lines (a.h:1 hit, a.h:2 missed, b.h:1 absent->missed)
            # and 1/4 branches (a.h true hit, false missed; b.h absent->2 missed).
            self.assertEqual((kv.tv_lines, kv.tv_missed_lines), (3, 2))
            self.assertEqual((kv.tv_branches, kv.tv_missed_branches), (4, 3))
            self.assertEqual((total.tv_lines, total.tv_missed_lines), (3, 2))
            self.assertEqual((total.tv_branches, total.tv_missed_branches), (4, 3))

            source = lean_coverage_report.ReportSource(text="", description="unit-test")
            md_out = lean_coverage_report.render_report(
                per_spec=per_spec,
                total=total,
                common_lean_loc=common_loc,
                source=source,
                per_file=False,
                coverage_files=[],
                repo_root=root,
                markdown=True,
                detailed_coverage=full_details,
                trace_validated_coverage=tv_by_spec,
            )
            self.assertIn('<th colspan="2" align="center">Total</th>', md_out)
            self.assertIn('<th colspan="2" align="center">Trace-validated</th>', md_out)
            self.assertNotIn("Lines (Hit/Total)", md_out)
            self.assertNotIn("Branches (Hit/Total)", md_out)
            self.assertIn("33.33%", md_out)
            self.assertIn("25.00%", md_out)

            txt_out = lean_coverage_report.render_report(
                per_spec=per_spec,
                total=total,
                common_lean_loc=common_loc,
                source=source,
                per_file=False,
                coverage_files=[],
                repo_root=root,
                markdown=False,
                detailed_coverage=full_details,
                trace_validated_coverage=tv_by_spec,
            )
            self.assertIn("Total", txt_out)
            self.assertIn("Trace-validated", txt_out)
            self.assertIn("33.33%", txt_out)

    def test_repo_coverage_masks_are_valid(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        mappings = lean_coverage_report.parse_coverage_mapping(
            (repo_root / "lean/COVERAGE_MAPPING.md").read_text(encoding="utf-8")
        )
        expected_masked_files = {
            "consensus": {
                "src/consensus/aft/cft.h",
                "src/consensus/aft/impl/state.h",
                "src/consensus/aft/cft_types.h",
            },
            "consistency": {
                "src/endpoints/base_endpoint_registry.cpp",
                "src/endpoints/common_endpoint_registry.cpp",
                "src/endpoints/endpoint_registry.cpp",
                "src/node/rpc/frontend.h",
            },
            "disaster-recovery": {
                "src/node/recovery_decision_protocol.cpp",
            },
            "kv": {
                "src/kv/store.h",
                "src/kv/untyped_map.h",
                "src/kv/untyped_change_set.h",
                "src/kv/tx.cpp",
                "include/ccf/kv/tx.h",
                "src/kv/committable_tx.h",
            },
        }
        self.assertEqual({m.name for m in mappings}, set(expected_masked_files.keys()))
        all_masks: dict[str, dict[str, set[int]]] = {}
        for mapping in mappings:
            loaded = lean_coverage_report.load_spec_mask(
                repo_root, mapping.name, mapping.files
            )
            self.assertEqual(
                set(loaded.keys()),
                expected_masked_files[mapping.name],
                msg=f"Unexpected masked files for {mapping.name}",
            )
            all_masks[mapping.name] = loaded
        lean_coverage_report.validate_disjoint_specs(repo_root, mappings, all_masks)

    def test_check_masks_cli_succeeds(self) -> None:
        self.assertEqual(lean_coverage_report.main(["--check-masks"]), 0)

    def test_check_masks_cli_rejects_missing_mapped_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mapping_path = Path(tmp) / "COVERAGE_MAPPING.md"
            mapping_path.write_text(
                "## Alpha (`lean/alpha`)\n\n"
                "### In-scope implementation files\n\n"
                "- [`src/does/not/exist.h`](../src/does/not/exist.h): missing.\n",
                encoding="utf-8",
            )
            with self.assertRaises(FileNotFoundError):
                lean_coverage_report.main(
                    ["--check-masks", "--mapping", str(mapping_path)]
                )

    def test_cpp_digit_separators_not_treated_as_char_literals(self) -> None:
        code = (
            "void f() { auto n = 1'000; auto h = 0xDEAD'BEEF; "
            "auto b = 0b1010'0101; auto x = .5'0; "
            "char u = u8'a'; char c = '}'; }\n"
            "int after = 1'000; /* block\ncomment */\n"
        )
        # Lines 1 and 2 have code; line 3 is inside the block comment.
        self.assertEqual(lean_coverage_report.count_cpp_loc(code), 2)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src/a").mkdir(parents=True)
            (root / "lean/alpha").mkdir(parents=True)
            (root / "src/a/num.h").write_text(code, encoding="utf-8")
            mask = {
                "spec": "alpha",
                "files": {
                    "src/a/num.h": {
                        "include": [
                            {
                                "start": 1,
                                "end": 1,
                                "start_anchor": "void f()",
                                "end_anchor": "}",
                                "reason": "digit separators inside balanced range",
                            }
                        ]
                    }
                },
            }
            (root / "lean/alpha/coverage_mask.json").write_text(
                json.dumps(mask), encoding="utf-8"
            )
            loaded = lean_coverage_report.load_spec_mask(root, "alpha", ["src/a/num.h"])
            self.assertEqual(loaded, {"src/a/num.h": {1}})

    def test_missing_or_empty_end_anchor_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src/a").mkdir(parents=True)
            (root / "lean/alpha").mkdir(parents=True)
            (root / "src/a/f.h").write_text("void f()\n{\n}\n", encoding="utf-8")
            mask_path = root / "lean/alpha/coverage_mask.json"

            for bad_entry in [
                {"start": 1, "end": 3, "start_anchor": "void f()"},
                {"start": 1, "end": 3, "start_anchor": "void f()", "end_anchor": None},
                {"start": 1, "end": 3, "start_anchor": "void f()", "end_anchor": ""},
                {"start": 1, "end": 3, "start_anchor": "void f()", "end_anchor": "   "},
            ]:
                mask = {
                    "spec": "alpha",
                    "files": {"src/a/f.h": {"exclude": [bad_entry]}},
                }
                mask_path.write_text(json.dumps(mask), encoding="utf-8")
                with self.assertRaises(ValueError):
                    lean_coverage_report.load_spec_mask(root, "alpha", ["src/a/f.h"])

    def test_trace_validated_reconciles_against_baseline_coordinates(self) -> None:
        # Baseline covers lines 1-2 (in-scope) and 4-5 (excluded), each with a branch.
        full_payload = {
            "data": [
                {
                    "files": [
                        {
                            "filename": "/__w/CCF/src/kv/h.h",
                            "segments": [
                                [1, 1, 5, True, True, False],
                                [3, 1, 0, False, False, False],
                                [4, 1, 5, True, True, False],
                                [6, 1, 0, False, False, False],
                            ],
                            "branches": [
                                [1, 5, 1, 10, 4, 1, 0, 0, 4],
                                [2, 5, 2, 10, 3, 2, 0, 0, 4],
                                [4, 5, 4, 10, 2, 1, 0, 0, 4],
                                [5, 5, 5, 10, 1, 1, 0, 0, 4],
                            ],
                        }
                    ]
                }
            ]
        }
        # Trace-validated export only compiled/emitted lines 1 and 4 (omitting 2 and 5).
        tv_payload = {
            "data": [
                {
                    "files": [
                        {
                            "filename": "/__w/CCF/src/kv/h.h",
                            "segments": [
                                [1, 1, 2, True, True, False],
                                [2, 1, 0, False, False, False],
                                [4, 1, 2, True, True, False],
                                [5, 1, 0, False, False, False],
                            ],
                            "branches": [
                                [1, 5, 1, 10, 2, 1, 0, 0, 4],
                                [4, 5, 4, 10, 2, 1, 0, 0, 4],
                            ],
                        }
                    ]
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src/kv").mkdir(parents=True)
            (root / "lean/kv/Kv").mkdir(parents=True)
            (root / "src/kv/h.h").write_text(
                "if (a) {}\nif (b) {}\n\nif (c) {}\nif (d) {}\n", encoding="utf-8"
            )
            (root / "lean/kv/Kv/Model.lean").write_text(
                "def m := 1\n", encoding="utf-8"
            )

            full_details = lean_coverage_report.parse_llvm_cov_export_json(full_payload)
            tv_details = {
                "kv": lean_coverage_report.parse_llvm_cov_export_json(tv_payload)
            }
            mappings = [
                lean_coverage_report.SpecMapping(name="kv", files=["src/kv/h.h"])
            ]
            spec_masks = {"kv": {"src/kv/h.h": {1, 2, 3}}}

            per_spec, total, common_loc = lean_coverage_report.compute_metrics(
                repo_root=root,
                mappings=mappings,
                coverage_files=[],
                spec_masks=spec_masks,
                detailed_coverage=full_details,
                trace_validated_coverage=tv_details,
            )
            kv = per_spec[0]
            # Line 1 hit, line 2 absent from tv -> 1/2 = 50% (not 1/1 = 100%).
            self.assertEqual((kv.tv_lines, kv.tv_missed_lines), (2, 1))
            # Branch on line 1 (2/2 hit), branch on line 2 absent (0/2 hit) -> 2/4 = 50%.
            self.assertEqual((kv.tv_branches, kv.tv_missed_branches), (4, 2))
            self.assertAlmostEqual(kv.tv_line_coverage or 0.0, 50.0, places=2)
            self.assertAlmostEqual(kv.tv_branch_coverage or 0.0, 50.0, places=2)

            rem_per_spec, rem_total = lean_coverage_report.compute_removed_metrics(
                repo_root=root,
                mappings=mappings,
                coverage_files=[],
                spec_masks=spec_masks,
                detailed_coverage=full_details,
                trace_validated_coverage=tv_details,
            )
            self.assertEqual(
                (rem_per_spec[0].tv_lines, rem_per_spec[0].tv_missed_lines), (2, 1)
            )
            self.assertEqual(
                (rem_per_spec[0].tv_branches, rem_per_spec[0].tv_missed_branches),
                (4, 2),
            )
            self.assertEqual((rem_total.tv_lines, rem_total.tv_missed_lines), (2, 1))

            rendered = lean_coverage_report.render_report(
                per_spec=per_spec,
                total=total,
                common_lean_loc=common_loc,
                source=lean_coverage_report.ReportSource(
                    text="", description="test-export"
                ),
                per_file=True,
                coverage_files=[],
                repo_root=root,
                markdown=False,
                spec_masks=spec_masks,
                detailed_coverage=full_details,
                trace_validated_coverage=tv_details,
            )
            per_file_section = rendered.splitlines()[-1]
            self.assertIn("src/kv/h.h (masked)", per_file_section)
            self.assertIn("50.00%", per_file_section)

    def test_verify_run_revision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            env.update(
                {
                    "GIT_AUTHOR_NAME": "Test",
                    "GIT_AUTHOR_EMAIL": "test@example.com",
                    "GIT_COMMITTER_NAME": "Test",
                    "GIT_COMMITTER_EMAIL": "test@example.com",
                    "GIT_CONFIG_GLOBAL": "/dev/null",
                    "GIT_CONFIG_NOSYSTEM": "1",
                }
            )
            subprocess.run(["git", "init", "-q", str(root)], check=True, env=env)
            (root / "src").mkdir()
            (root / "src/mapped.h").write_text("int a = 1;\n", encoding="utf-8")
            (root / "other.txt").write_text("v1\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True, env=env)
            subprocess.run(
                ["git", "-C", str(root), "commit", "-q", "-m", "init"],
                check=True,
                env=env,
            )
            sha1 = subprocess.check_output(
                ["git", "-C", str(root), "rev-parse", "HEAD"], text=True, env=env
            ).strip()

            # Matching revision passes.
            lean_coverage_report.verify_run_revision(root, sha1, ["src/mapped.h"])

            # Unrelated file changes still pass because mapped files match.
            (root / "other.txt").write_text("v2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "."], check=True, env=env)
            subprocess.run(
                ["git", "-C", str(root), "commit", "-q", "-m", "unrelated"],
                check=True,
                env=env,
            )
            lean_coverage_report.verify_run_revision(root, sha1, ["src/mapped.h"])

            # Editing a mapped file fails verification.
            (root / "src/mapped.h").write_text("int a = 2;\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                lean_coverage_report.verify_run_revision(root, sha1, ["src/mapped.h"])

            # Unknown commit SHA fails verification.
            with self.assertRaises(RuntimeError):
                lean_coverage_report.verify_run_revision(
                    root, "0" * 40, ["src/mapped.h"]
                )


if __name__ == "__main__":
    unittest.main()
