---
name: testing
user-invocable: false
description: "Select, run, and write CCF unit, end-to-end, partition, compatibility, coverage, and Python SDK tests. Covers prerequisites, the tests.sh wrapper, test labels, and e2e registration."
---

# Testing

## Running tests

Follow the global validation policy for choosing relevant tests and reporting blockers. Before running tests, configure and build the affected targets using the documented development environment. The Copilot formatting/lint setup alone is not a full test environment.

From the repository root, enter the configured build directory (shown here as `build`). Use its generated `tests.sh` wrapper for e2e tests: it creates/activates a Python venv, installs the SDK and test dependencies, then invokes `ctest`. First-time setup requires Python venv support and network access; subsequent runs still invoke dependency installation.

```bash
cd build
./tests.sh -N                       # Discover registered tests; does not run them
./tests.sh -L '^unit$' --no-tests=error
./tests.sh -L '^e2e$' --no-tests=error
./tests.sh -L '^partitions$' --no-tests=error  # Requires NET_ADMIN
./tests.sh -VV --timeout 360 -R '^recovery_test$' --no-tests=error
```

Use `-R` for name regexes and `-L` for labels. `./tests.sh` without a filter runs all registered tests; do not make this the default for a small change. Pure C++ unit tests and test discovery may use `ctest` directly from the build directory without Python setup. Use `--no-tests=error` for execution so an empty selection is not mistaken for passing tests.

Labels include `unit`, `e2e`, `partitions`, `perf`, `benchmark`, `cft_scenario`, `suite`, `lts_compatibility`, `snp`, and CI routing labels `bucket_a`, `bucket_b`, `bucket_c`. Registration depends on build options; inspect the configured inventory rather than assuming a named test exists.

`cft_scenario_test` runs the [consensus scenarios](../../../tests/cft_scenarios/README.md), Lean programs linked into `cft_driver`. If CMake cannot find `lake` when configuring, it does not build `cft_driver` and disables the test; install Lean and reconfigure rather than reporting the disabled test as passing.

`cft_model_test` runs the same scenarios with the [consensus model driver](../../../tests/cft_model/README.md), which binds their commands to the Lean model of the protocol and not to the implementation.
CMake registers it only when configured with `-DCFT_MODEL_DRIVER=ON`.

The release workflow sets `CCF_USE_RELEASED_PYTHON_PACKAGE=1` and derives `CCF_PYTHON_PACKAGE_MAX_VERSION` from the build's `VERSION_LONG`, normalized to a public Python version.
With this flag, `tests.sh`, installed-package tests, and sandboxes install the latest published `ccf` package from PyPI no newer than that upper bound, including prereleases, replacing any previously installed editable SDK.
Older-major SDKs are eligible; there is no lower bound.
Without this flag, development and normal CI tests retain their editable local SDK installation.
Installed sandboxes still default to the SDK version matching the installed CCF release.
An existing caller-supplied `VENV_DIR` is reused without reinstalling packages; `tests.sh` selects the SDK before exporting its environment to child sandboxes.

### Compatibility

For changes affecting older releases, run from the build directory:

```bash
./tests.sh -R '^lts_compatibility$' --no-tests=error
```

This covers live upgrades from releases built for the distribution it runs on. Releases before 8.0 are only built for Azure Linux 3, so upgrades from 7.x, and recovery of its ledger and snapshots, run through `tests/docker/run_lts_compatibility.sh` (with `--check-ledger-compatibility` for the recovery), which runs each build in a container and needs Docker and prebuilt install archives; see the [Cross-platform LTS](../../workflows/README.md#cross-platform-lts) workflow. The `lts_compatibility` test is not registered with `SAN=ON`; use a suitable separate build rather than silently skipping it. It also needs access to older releases; report unavailable downloads as blockers.

### Python SDK

SDK tests are separate from e2e. From the repository root, in an activated Python venv meeting `python/pyproject.toml`'s Python requirement, install the SDK and pytest as the SDK CI job does:

```bash
uv pip install -e ./python pytest
cd python
pytest
```

Exit status 0 indicates success; report the selected tests and their actual result, not merely a successful setup step.

## Code coverage

Configure with `-DCOVERAGE=ON`, build instrumented targets, and run the selected tests. From that build directory, with `llvm-profdata` and `llvm-cov` available:

```bash
../scripts/coverage.sh                          # Print summary
../scripts/coverage.sh --html report/           # Generate HTML report
../scripts/coverage.sh --json coverage.json.gz  # Export LLVM JSON coverage data
```

These paths assume `build` is immediately under the repository root. For another layout, use the actual path to `scripts/coverage.sh` while retaining the build working directory. The script consumes `.profraw` files and the generated `coverage_binaries.txt`; building alone does not produce coverage.

To combine coverage from another build directory of the same revision, compiler and options, such as one on a different platform, run `../scripts/coverage.sh --merge-only -o <name>.profdata` there, then pass the resulting file to the reporting run with `--add-profile <name>.profdata`. llvm-cov excludes functions compiled differently from reports and warns that they have mismatched data.

Text and HTML reports include only framework sources under `src/` and `include/`, excluding test and performance code. First-party C++ static libraries are instrumented, but only linked binaries are report inputs; archives are not counted a second time. Their coverage runtime link requirement also applies to consumers of installed instrumented libraries. Rust is not instrumented by the C++ coverage flags.

For a baseline, use a fresh coverage build/profile directory and record the source revision, build options and exact test selection. Targeted tests do not establish a full-suite baseline. Reports predating library instrumentation have a different denominator and are not directly comparable; including previously invisible code can lower the headline percentage.

## End-to-end test infrastructure

E2e tests use the infrastructure in `tests/infra/`. The key classes are:

- `infra.network.Network`: manages a multi-node network; use the existing `infra.network.network(...)` context-manager pattern for lifecycle cleanup.
- `infra.node.Node`: represents one node process.
- `infra.consortium.Consortium`: member governance operations.
- `infra.runner.ConcurrentRunner`: schedules `run_*(args)` functions, each owning its network.

## Writing e2e tests

Follow a nearby test for the same application. In `tests/e2e_logging.py`, individual test cases accept `(network, args)`, while `run(args)` creates/opens the network and calls those cases. Requirement decorators from `suite.test_requirements` express the case's prerequisites.

- Register the network-owning `run_*(args)` function with `ConcurrentRunner.add`, not a `(network, args)` case. The runner invokes its target with one argument.
- `ConcurrentRunner.add(prefix, target, **args_overrides)` already deep-copies arguments and assigns a distinct label. Prefer its overrides for separate configurations rather than duplicating that work. Deep-copy arguments and set a distinct label yourself only when manually creating an additional independent configuration outside that mechanism.
- Reuse network/client/governance helpers; assert observable behaviour and clean up through existing context managers.
- Ensure the case is called by a runner. For a new e2e executable entry point, follow existing CMake `add_e2e_test` registration, including its CI bucket. Run `scripts/test-buckets-checks.sh` from the repository root when changing inventory, and update `tests/ci-buckets.txt` only for intentional registration changes.
