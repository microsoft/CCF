# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[2]
VERSION_SCRIPT = ROOT / "scripts/derive_python_version.py"
INSTALL_COMMANDS = [
    (path, line.strip())
    for path in ("tests/tests.sh", "tests/test_install.sh", "tests/sandbox/sandbox.sh")
    for line in (ROOT / path).read_text().splitlines()
    if "uv pip install" in line and "--reinstall-package ccf" in line
]


def run(*command: str, **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, capture_output=True, text=True, **kwargs)


def create_wheel(directory: Path, version: str) -> None:
    info = f"ccf-{version}.dist-info"
    with zipfile.ZipFile(directory / f"ccf-{version}-py3-none-any.whl", "w") as wheel:
        wheel.writestr(
            f"{info}/METADATA",
            f"Metadata-Version: 2.1\nName: ccf\nVersion: {version}\n",
        )
        wheel.writestr(
            f"{info}/WHEEL",
            "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        )
        wheel.writestr(f"{info}/RECORD", "")


class ReleasedPythonPackageTest(unittest.TestCase):
    def test_selection_bounds(self):
        cases = [
            ("ccf-7.0.50", ["6.0.0", "7.0.49", "7.0.51", "8.0.5"], "7.0.49"),
            ("ccf-7.0.50", ["6.0.0", "8.0.5"], "6.0.0"),
            (
                "ccf-8.0.0-dev2",
                ["7.0.50", "8.0.0.dev1", "8.0.0.dev3", "8.0.0"],
                "8.0.0.dev1",
            ),
            ("ccf-8.0.0", ["7.0.50", "8.0.0.dev1", "8.0.5"], "8.0.0.dev1"),
            ("ccf-8.0.0", ["8.0.0.dev1", "8.0.0", "8.0.5"], "8.0.0"),
            ("ccf-7.0.50", ["8.0.5"], None),
        ]
        self.assertTrue(INSTALL_COMMANDS)
        for tag, versions, expected in cases:
            maximum = run(
                sys.executable, str(VERSION_SCRIPT), "--public", tag, check=True
            ).stdout.strip()
            with tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary)
                index = directory / "wheels"
                index.mkdir()
                for version in versions:
                    create_wheel(index, version)
                python = directory / "env/bin/python"
                run(
                    "uv",
                    "venv",
                    "--offline",
                    "--python",
                    sys.executable,
                    str(python.parent.parent),
                    check=True,
                )
                for path, command in INSTALL_COMMANDS:
                    with self.subTest(tag=tag, versions=versions, path=path):
                        result = run(
                            "bash",
                            "-euc",
                            command
                            + " "
                            + shlex.join(
                                [
                                    "--python",
                                    str(python),
                                    "--no-index",
                                    "--find-links",
                                    str(index),
                                ]
                            ),
                            env={
                                **os.environ,
                                "CCF_PYTHON_PACKAGE_MAX_VERSION": maximum,
                            },
                        )
                        if expected is None:
                            self.assertNotEqual(result.returncode, 0)
                            self.assertIn("No solution found", result.stderr)
                        else:
                            self.assertEqual(result.returncode, 0, result.stderr)
                            installed = run(
                                str(python),
                                "-c",
                                "from importlib.metadata import version; "
                                "print(version('ccf'))",
                                check=True,
                            ).stdout.strip()
                            self.assertEqual(installed, expected)

    def test_public_bound_preserves_publishing_validation(self):
        tag = "ccf-8.0.0-dev2-5-gabcdef"
        result = run(sys.executable, str(VERSION_SCRIPT), "--public", tag, check=True)
        self.assertEqual(result.stdout.strip(), "8.0.0.dev2")
        result = run(sys.executable, str(VERSION_SCRIPT), tag)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PyPI does not accept local versions", result.stderr)


if __name__ == "__main__":
    unittest.main()
