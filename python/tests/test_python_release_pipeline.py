# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
INDEX = (
    "https://build:test-only-token@pkgs.dev.azure.com/org/_packaging/deps/pypi/simple/"
)
UPLOAD = "https://pkgs.dev.azure.com/org/project/_packaging/releases/pypi/upload/"


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "install_uv.sh").write_text("exit 0\n")
    shutil.copy2(ROOT / "scripts" / "validate_python_package.py", scripts)
    (tmp_path / "python").mkdir()
    with zipfile.ZipFile(tmp_path / "fixture.whl", "w") as wheel:
        wheel.writestr(
            "ccf-1.2.3.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: ccf\nVersion: 1.2.3\n",
        )
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    uv = bin_dir / "uv"
    uv.write_text(f"#!{sys.executable}\n" """import json
import os
import shutil
import sys
from pathlib import Path

args = sys.argv[1:]
with Path("uv-calls").open("a") as calls:
    calls.write(json.dumps([args, os.environ.get("UV_INDEX_URL")]) + "\\n")
if args[0] == "publish":
    assert os.environ["UV_PUBLISH_USERNAME"] == "build"
    assert os.environ["UV_PUBLISH_PASSWORD"] == "test-only-token"
    sys.exit(int(os.environ.get("PUBLISH_EXIT_CODE", "0")))
assert os.environ["UV_INDEX_URL"] == os.environ["PIP_INDEX_URL"]
if args[0] == "run":
    print("1.2.3")
elif args[0] == "build":
    Path("python/dist").mkdir()
    shutil.copyfile("fixture.whl", "python/dist/ccf-1.2.3-py3-none-any.whl")
elif args[0] == "venv":
    target = Path(args[1]) / "bin"
    target.mkdir()
    (target / "python").symlink_to(sys.executable)
elif args[0] not in ("version", "pip"):
    raise SystemExit("Unexpected uv command")
""")
    uv.chmod(0o755)
    # The build's final smoke check imports these modules in its test environment.
    package = tmp_path / "ccf"
    package.mkdir()
    for module in ("__init__", "cose", "ledger"):
        (package / f"{module}.py").touch()
    return tmp_path


def run_script(
    workspace: Path, script: str, *args: str, **overrides: str
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    for name in (
        "PIP_INDEX_URL",
        "UV_INDEX_URL",
        "UV_PUBLISH_URL",
        "UV_PUBLISH_USERNAME",
        "UV_PUBLISH_PASSWORD",
    ):
        env.pop(name, None)
    env.update(
        BUILD_SOURCEBRANCH="refs/tags/ccf-1.2.3",
        BUILD_SOURCESDIRECTORY=str(workspace),
        PATH=f"{workspace / 'bin'}:{env['PATH']}",
        PYTHONPATH=str(workspace),
    )
    env.update(overrides)
    return subprocess.run(
        ["bash", str(ROOT / ".pipelines" / "scripts" / script), *args],
        cwd=workspace,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_build_uses_authenticated_feed_throughout(workspace: Path) -> None:
    result = run_script(
        workspace,
        "build-pypi-package.sh",
        PIP_INDEX_URL=INDEX,
        UV_INDEX_URL="https://pypi.org/simple/",
    )
    assert result.returncode == 0, result.stderr
    calls = [
        json.loads(line) for line in (workspace / "uv-calls").read_text().splitlines()
    ]
    assert [args[0] for args, _ in calls] == [
        "run",
        "version",
        "build",
        "venv",
        "pip",
    ]
    assert all(index == INDEX for _, index in calls)
    assert "test-only-token" not in result.stdout + result.stderr
    assert (workspace / "out" / "ccf-1.2.3-py3-none-any.whl").is_file()


def test_build_requires_feed_authentication(workspace: Path) -> None:
    result = run_script(workspace, "build-pypi-package.sh")
    assert result.returncode == 1
    assert "PIP_INDEX_URL must be set" in result.stderr
    assert not (workspace / "uv-calls").exists()


@pytest.mark.parametrize("exit_code", [0, 42])
def test_publish_uploads_existing_wheel_and_preserves_failure(
    workspace: Path, exit_code: int
) -> None:
    artifact = workspace / "download" / "nested"
    artifact.mkdir(parents=True)
    wheel = artifact / "ccf-1.2.3-py3-none-any.whl"
    shutil.copyfile(workspace / "fixture.whl", wheel)
    result = run_script(
        workspace,
        "publish-internal-python-package.sh",
        str(artifact.parent),
        UV_PUBLISH_URL=UPLOAD,
        UV_PUBLISH_USERNAME="build",
        UV_PUBLISH_PASSWORD="test-only-token",
        PUBLISH_EXIT_CODE=str(exit_code),
    )
    assert result.returncode == exit_code, result.stderr
    calls = (workspace / "uv-calls").read_text().splitlines()
    assert len(calls) == 1
    assert json.loads(calls[0])[0] == ["publish", str(wheel)]
    assert wheel.read_bytes() == (workspace / "fixture.whl").read_bytes()
    assert "test-only-token" not in result.stdout + result.stderr


@pytest.mark.parametrize(
    "overrides, error",
    [
        ({"UV_PUBLISH_URL": ""}, "CCF_INTERNAL_PYPI_UPLOAD_URL"),
        (
            {"UV_PUBLISH_URL": "$(CCF_INTERNAL_PYPI_UPLOAD_URL)"},
            "CCF_INTERNAL_PYPI_UPLOAD_URL",
        ),
        (
            {"UV_PUBLISH_URL": "https://unapproved.example/pypi/upload/"},
            "CCF_INTERNAL_PYPI_UPLOAD_URL",
        ),
        (
            {"UV_PUBLISH_URL": UPLOAD.replace("https://", "https://user:secret@")},
            "CCF_INTERNAL_PYPI_UPLOAD_URL",
        ),
        ({"UV_PUBLISH_PASSWORD": ""}, "pipeline access token"),
        ({"UV_PUBLISH_PASSWORD": "$(System.AccessToken)"}, "pipeline access token"),
        ({"BUILD_SOURCEBRANCH": "refs/heads/main"}, "ccf-* tag"),
    ],
)
def test_publish_rejects_invalid_configuration(
    workspace: Path, overrides: dict[str, str], error: str
) -> None:
    env = {
        "UV_PUBLISH_URL": UPLOAD,
        "UV_PUBLISH_USERNAME": "build",
        "UV_PUBLISH_PASSWORD": "test-only-token",
        **overrides,
    }
    result = run_script(
        workspace, "publish-internal-python-package.sh", str(workspace), **env
    )
    assert result.returncode == 1
    assert error in result.stderr
    assert not (workspace / "uv-calls").exists()


@pytest.mark.parametrize("wheel_count", [0, 2])
def test_publish_requires_exactly_one_wheel(workspace: Path, wheel_count: int) -> None:
    for index in range(wheel_count):
        (workspace / f"ccf-{index}-py3-none-any.whl").touch()
    result = run_script(
        workspace,
        "publish-internal-python-package.sh",
        str(workspace),
        UV_PUBLISH_URL=UPLOAD,
        UV_PUBLISH_USERNAME="build",
        UV_PUBLISH_PASSWORD="test-only-token",
    )
    assert result.returncode == 1
    assert "Expected exactly one validated CCF wheel" in result.stderr
    assert not (workspace / "uv-calls").exists()
