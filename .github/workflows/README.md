Documents the various GitHub Actions workflows, the role they fulfill and 3rd party (i.e. outside of https://github.com/actions/) dependencies if any.

Jobs that build or run CCF use 1ES hosted pools targeted by pool name only, for example `runs-on: [gha-vmss-d16av7-ci-azl4]`.
Lightweight jobs that do not, such as the Lean package checks and trace replays, use GitHub-hosted runners.

# Shared actions

## Azure Linux CI dependencies

The local composite action in `.github/actions/install-ci-dependencies/action.yml` installs Azure Linux 3 and 4 CI dependencies and caches downloaded RPM and npm packages. Cache keys separate runner architectures, hash the relevant dependency inputs, and include the date of the most recent Sunday at midnight UTC. The RPM key also separates package managers, while the npm key separates jobs so each job can save the packages it downloads. The weekly date makes GitHub Actions create refreshed immutable caches each week.

At a weekly rollover, restore keys first reuse the latest cache for the same dependency inputs and then fall back to a compatible cache for the same architecture. The package managers refresh registry metadata and download only missing or updated packages. `actions/cache` saves each populated directory automatically after a successful job when the exact weekly key was not restored.

The action also assigns uv a writable cache directory outside `/github/home/.cache`, because some tests clear that directory. A weekly cache persists uv's content-addressed package cache, keyed on the pinned uv installer, `python/pyproject.toml`, and the `python-requirements` input, which each workflow sets to the requirements files it installs so unrelated jobs do not invalidate each other's cache; jobs that do not install Python packages disable this cache entirely with `cache-python-packages: false`. CI dependency setup uses `uv pip` so cached packages remain reusable, with workflows configuring the package index through `UV_INDEX_URL`. Pip is not used for package installation because the PyPI proxy redirects artifacts to short-lived URLs that pip cannot reuse across jobs.

## Lean

The local composite action in `.github/actions/install-lean/action.yml` installs elan and the Lean toolchain pinned by `lean/lean-toolchain`.
The jobs which run `cft_scenario_test` in `ci.yml`, `coverage.yml`, `long-test.yml` and `lean.yml` use it, because `cft_driver` links the [consensus scenarios](../../tests/cft_scenarios/README.md), which are Lean programs.
Without Lean, CMake does not build `cft_driver` and disables that test.
The release build in `release.yml` does not install Lean, so it does not run that test.

# Maintained

## Bencher

Builds and runs CCF performance tests, both end to end and micro-benchmarks.
Results are stored as artifacts and summarized in the workflow run against an EWMA baseline with the same half-life for all benchmarks and metrics.
Triggered on every commit on `main`, twice daily on week days, and manually, but not on PR builds because the setup required to build from forks is complex and fragile in terms of security, and the increase in pool usage would be substantial.

Tests are run on two different testbeds for comparison: gha-vmss-d16av7-ci-azl4 (Standard_D16ads_v7 VMs with 16 vCPUs and 64 GiB RAM) and gha-aci-genoa-al4 (Azure Container Instances with SEV-SNP).
The Virtual job runs in an Azure Linux 4 container, while the SNP job runs directly on the `gha-aci-genoa-al4` pool image, which is built from `tests/ci/ccf_caci_ci`.
It is built with the repository root as the build context, for example `docker build -f tests/ci/ccf_caci_ci .`.
Azure Linux 4 does not package the GitHub CLI used to restore previous perf artifacts, so both jobs install a pinned, checksum-verified release with `scripts/install_gh.sh`.

The Basic JS workload disables JavaScript execution metrics logging in its deployed benchmark bundle; other applications retain the enabled default.

The `FluentD` benchmark reuses Basic Blocking with one node and 20 ms signatures, exporting traces to a lightweight local decoding collector.
Its throughput, latency, and node memory are charted alongside the other benchmarks, which run without trace export.
Received-event counts, exporter drops, and drop rate are logged and saved as `*_fluentd.json` in the network's common directory under `workspace`, then uploaded for validation, not charted.

File: `bencher.yml`
3rd party dependencies: GitHub CLI

## Bencher A/B

Builds and runs CCF performance tests on the PR branch, then renders radar charts comparing up to five recent branch runs against the recent trend on `main`.
Two nested shaded blue bands show the EWMA baseline +/- 1 and +/- 2 standard deviations of the latest `main` runs, using the same seven-run half-life as [Bencher](#bencher) for all benchmarks and metrics.
Both branch and `main` histories are restored from cumulative perf artifacts, and the orange branch lines progress from the faintest oldest run to the strongest latest run.
Triggered on PRs that have the label `bench-ab`.
Runs on the same Virtual and SNP testbeds as [Bencher](#bencher), with separate branch and `main` histories and charts for each platform.
For same-repository PRs, a comment combines the two platform summaries and reports failed jobs without hiding a successful platform's results.
Otherwise, results are in the workflow job summaries.

Includes the same `FluentD` workload as [Bencher](#bencher), with validation counts uploaded separately as `fluentd-counts-virtual` and `fluentd-counts-snp`.

File: `bencher-ab.yml`
3rd party dependencies: GitHub CLI

## Copilot Setup Steps

Sets up dependencies for the Copilot coding agent. Triggered when the workflow or setup script changes, and manually.

File: `copilot-setup-steps.yml`
3rd party dependencies: None

# Continuous Integration

Main continuous integration job.
Builds CCF on Azure Linux 4 for all target platforms, runs unit, end to end and partition tests.
Runs on PRs, merge queue runs, manually, and once a week, regardless of commits.

Each Azure Linux 4 job sets `PATH` on its container, because the image does not declare one and the runner would otherwise replace `PATH` with only the directories added through `GITHUB_PATH`, such as the one added by the Lean action.

The `lts_compatibility` test only upgrades from releases built for the distribution it runs on, so on Azure Linux 4 it starts from the latest 8.x release.
On development branches, where no final release of the version under development exists yet, that is its latest published pre-release.
Upgrades from 7.x, which is only built for Azure Linux 3, are covered by [Cross-platform LTS](#cross-platform-lts).
So is recovery from the ledger and snapshots of 7.x, in the `long` runs of the same workflow.

The Virtual A, B, and C jobs target `gha-vmss-d16av7-ci-azl4`, `gha-vmss-d16av7-ci-b-azl4`, and `gha-vmss-d16av7-ci-c-azl4`, respectively, to distribute demand across the regional pools.

End to end tests record each network's trace events, of every tag, and upload the capture with their logs.
The Virtual B and C jobs also run with `CCF_CONSISTENCY_TRACE=1`, record consistency traces for each traced network, and upload them with their logs.
The SNP Genoa job also runs with `CCF_RECOVERY_TRACE=1`, records a recovery trace manifest for each recovery decision protocol scenario, and uploads the manifests with its node logs.
The `Replay e2e traces` job runs after the Virtual and SNP Genoa jobs complete (unless the workflow is cancelled), builds or restores the cached Lean replayers, and invokes `tests/trace_replay.py` to validate both sets of logs.
It replays the `ccf.cft` events of every capture from the Virtual logs against the consensus model with `tests/cft_trace_validation.py`.
A capture may be incomplete, for example if a test killed a node, so consensus replay runs with `--lenient` and fails if the model disagrees with a capture, if replay consumes less than 90% of the events of one of a capture's nodes, or if there is no capture.
It replays the consistency traces from the Virtual logs against the consistency model with `tests/consistency_trace_replay.py`, failing if replay rejects a trace or if no trace is found.
It replays the recovery decision protocol node logs referenced by each manifest in the SNP Genoa logs against the disaster recovery model with `tests/recovery_trace_validation.py`, failing if any manifest is invalid, if replay rejects a scenario, or if no manifest is found.

File: `ci.yml`
3rd party dependencies: elan

## Test failure annotations

On GitHub Actions, `tests/tests.sh` automatically enables `tests/infra/test_reporting.py` to publish test failures as error annotations and a job-summary table.
The Python SDK job invokes the reporter with `../tests/infra/test_reporting.py pytest`.
Each invocation publishes up to ten annotations and 100 summary rows.
Full test output is available in the job logs, with node logs in the log artifacts.

Python e2e annotations identify the CTest test, concurrent scenario, logical case, exception, source location, and workspace prefix where available.
Failures are captured by `ConcurrentRunner`, the e2e suite runner, and the shared CLI's uncaught-exception handler.
Description decorators provide case names and descriptions.
Child threads should use `infra.concurrency.Thread` (or `StoppableThread`) to retain their owning scenario.
Subclasses implement `_run()` rather than overriding `run()`, so their work executes inside the context-propagation and exception-reporting wrapper.
Uninstrumented threads can only be identified by the outer test and thread name.

CTest and pytest XML results supply diagnostics for failures outside the Python e2e handlers, including native test failures, crashes, timeouts, and missing executables.
Doctest assertion details supplement CTest's termination diagnostic.
Setup or collection failures without test results receive a command-level annotation.
Handled exceptions, intentional skips, and ordinary error log messages do not generate failure annotations.
The reporter preserves failing command exit statuses and fails an otherwise successful invocation if reporting fails.

Reporting options are managed by the wrapper and reporter.
Intermediate results are stored per invocation under `build/test-results/` for CTest and `python/test-results/` for pytest; these directories are not uploaded.
Local `./tests.sh ...` commands run CTest without XML reporting or GitHub annotations.

# Cross-platform LTS

Builds CCF install trees on Azure Linux 3 and Azure Linux 4 in parallel, then runs the LTS live-upgrade test directly on a VMSS runner.
By default, it upgrades from the latest stable 7.x release, built on Azure Linux 3, to the commit under test, built on Azure Linux 4; both versions can be overridden using the manual inputs in [`cross-platform-lts.yml`](cross-platform-lts.yml).
Separate runtime images install only the required shared-library packages and copy in the matching install tree.
Each CCF node runs in the container matching the distribution on which its binary was built, while the existing Python test infrastructure orchestrates the rolling upgrade over host networking.
Runs on PRs, merge queue runs, weekly and manually.

With the `long` input, it also tests recovery with the same two builds: the 7.x release recovers the end-of-life service files, then the commit under test recovers that service, once from its ledger and once from its snapshots.
[Long Tests](#long-tests) calls this workflow with `long` set, and it can also be set on a manual run.
The concurrency group is named explicitly rather than after `github.workflow`, which is the name of the caller when the workflow is called and would make the run cancel its caller.

Because the upgrade job runs directly on the runner rather than in a container, it first restores ownership of the workspace with `sudo chown`. VMSS runners are reused across jobs, and `--user root` container jobs, including the Azure Linux 3 build in the same run, can leave root-owned files in the shared workspace that would otherwise make `actions/checkout` fail with permission errors.

Shared workflow environment values define the Python version, base images, runner pool labels, install archive filename, and test workspace.

File: `cross-platform-lts.yml`
3rd party dependencies: None

# Coverage

Builds CCF with coverage enabled, runs unit, end to end and partition tests, and uploads HTML coverage reports.
Triggered on every commit on `main`, twice daily on week days, and manually.
The Virtual job runs in an Azure Linux 4 container, and installs the GitHub CLI with `scripts/install_gh.sh` as in [Bencher](#bencher).

A parallel job on `gha-aci-genoa-al4` builds with coverage and runs the same SEV-SNP tests as the ACI SNP Genoa job in `ci.yml`, excluding benchmarks, then uploads their merged coverage profile.
Before generating reports, the Virtual job waits for that job and merges its profile into the overall statistics.
This does not lengthen the workflow, because the SNP job normally finishes well before the Virtual tests.
Profiles only match binaries built with the same compiler and compile options, so the Virtual job also checks that both jobs used the same compiler version.
If the SNP job does not succeed, or its compiler differs, the Virtual job fails rather than report statistics without SNP coverage, which also keeps that run out of the coverage trend.

The Virtual job summary plots line and branch coverage together on a shared percentage axis with endpoint labels, for the previous successful runs on the same branch, recovered from their job logs, followed by the current run. The GitHub API sometimes returns an outdated list of runs, so a list is only used if it includes the current run, and is otherwise requested again. If no up-to-date list is returned, the trend only includes the current run, and the job reports a warning.

File: `coverage.yml`
3rd party dependencies: elan, GitHub CLI

# Long Tests

Secondary continuous integration job. Runs more expensive, longer tests, such as tests against ASAN and TSAN builds, extended fuzzing etc.
The jobs run in Azure Linux 4 containers, except for the Azure Linux 3 build in `Long LTS`.

- Runs daily on week days.
- Can be manually run on a PR by setting `run-long-test` label, or via workflow dispatch.
- VMSS jobs target `gha-vmss-d16av7-ci-c-azl4` (pool C).
- The `Long LTS` job calls [Cross-platform LTS](#cross-platform-lts) with `long` set, to test recovery from the previous LTS as well as the live upgrade.

File: `long-test.yml`
3rd party dependencies: elan

# CodeQL analysis

Builds CCF with CodeQL, and runs the security-extended checks. Triggered on PRs that affect ".github/workflows/codeql-analysis.yml", on pushes to main, once a week on schedule, and manually.
The build runs in an Azure Linux 4 container.

File: `codeql-analysis.yml`
3rd party dependencies:

- `github/codeql-action/init@v4`
- `github/codeql-action/analyze@v4`

# Lean

Runs Lean verification for the repository, with each package checked in an isolated reusable-workflow job.
All five packages (consensus, common, consistency, disaster-recovery, and kv) run in one matrix.
Package checks and trace replays run directly on GitHub-hosted Ubuntu 26.04 runners, as does the lightweight final gate.
Native trace captures build CCF, so they remain on `gha-vmss-d16av7-ci-c-azl4` with Azure Linux 4 containers.
Each matrix job caches its third-party dependency checkouts and build outputs, leanfmt and (for disaster-recovery and kv) Batteries, using GitHub Actions caching.
Caches are isolated by package and runner architecture and invalidated by changes to the Ubuntu version, Lean toolchain, package and common dependency manifests/configuration, or reusable workflow.
CCF package and common build outputs are not cached, and all verification steps still run.
CCF consensus, KV, and consistency trace captures run in parallel with package checks.
The CCF consensus capture job also builds the [consensus model driver](../../tests/cft_model/README.md) with `-DCFT_MODEL_DRIVER=ON`, and runs `cft_model_test`, which runs each scenario on the Lean model without the implementation.
Two independent trace-validation jobs, for consensus and KV, each build their own replayer, download the corresponding capture artifacts, and replay the traces without depending on the package matrix.
Consistency capture reuses the existing `consistency_trace_validation` e2e test, which replays its own trace in the capture job.
A final summary job requires every package and trace job to succeed.

The disaster recovery job builds the library and replayer with `lake build --wfail --fail-fast` and runs Lean's built-in linters with `lake lint` on Ubuntu 26.04 on relevant pull requests.
Canonical behavior checks run with `#eval` when their test module is built, and assertion failures fail the build.
The build includes both the human-reviewed model and system properties and the proof implementation files marked as generated for review purposes.
The shared `lake exe check-imports` command checks that each package's library roots transitively import every library source module, including private test imports, so newly added proofs cannot silently escape the checks.
Build, import coverage, and kernel/axiom checks have separate package-labelled log groups.

The kernel-check job runs `lake check --inadvisably-no-sandbox` on Ubuntu 26.04 for the disaster-recovery model and replayer package, including its imported common infrastructure.
Build isolation is disabled so disaster recovery can use the sibling common sources directly; kernel rechecking and the axiom-dependency audit remain enabled.
The replayer is the only executable default target; the canonical test runner is namespaced within the library.
The job builds and exports every default target, including the complete library import root and replayer, and requires Lean's kernel to accept the declarations with only the standard axioms.
This provides the axiom-dependency check and supplements the build, linters, and executable tests.
Temporary exports use disk-backed runner storage rather than `/tmp`.
Additional bundled checkers are not enabled.

The disaster recovery job also checks the records of the recovery trace fixtures in `lean/disaster-recovery/replayer/fixtures` against `trace.schema.json`, with `check-schema.py`.
It runs `replayer/check-fixtures.sh` using the package's built `disaster-recovery-replay` executable.
That replays the fixtures' quorum, failover and multiple-timeout traces, which must pass, and invalid and valid traces stored as diffs against them, which must fail and pass.

The Genoa SNP job in `ci.yml` runs with `CCF_RECOVERY_TRACE=1`, writes a manifest for each recovery decision protocol scenario, and uploads the manifests with its node logs.
The follow-up `Replay e2e traces` job builds or restores the cached `disaster-recovery-replay` target and replays those scenarios against the model.

The `KV trace captures` job builds the `CCF_KV_TRACING` unit tests on Azure Linux 4 and captures their traces with `tests/kv_trace_validation.py --capture-only`.
The KV package job checks `lean/kv/replayer/check-fixtures.sh` against the KV fixtures.
The dedicated replay job builds `kv-replay` separately to validate the captured traces; no replay executables are transferred between jobs.

After the build, `scripts/lean-format-checks.sh` checks every tracked `.lean` file with the pinned leanfmt dependency.
The workflow runs on pull requests that change `lean/` (except `lean/mathlib-equivalence/`), any `.lean` file, the formatter script, or the workflow.
It also runs on changes to the C++ sources and trace runners checked against the CCF consensus and KV models: `src/consensus/aft/`, the CCF consensus scenario tests and model driver, `src/kv/`, the public KV and transaction headers, and the KV trace runner.
See the [local formatting commands](../../lean/disaster-recovery/README.md#formatting) to apply fixes.

File: `lean.yml`
3rd party dependencies: leanfmt and Batteries (pinned in the Lake packages), and elan.

# Lean Mathlib equivalence

Proves that the local replacements for Mathlib definitions in `lean/common` (`CCF.Seq`, `CCF.Finset` and `CCF.Function`) and the consensus successor ranking are equivalent to the Mathlib definitions they replaced.
The proofs live in the separate `lean/mathlib-equivalence` package, which is the only Lean package that depends on Mathlib; the main Lean workflow does not schedule it.
The job runs on a GitHub-hosted Ubuntu 26.04 runner, restores Mathlib's upstream build cache, runs `lake check --inadvisably-no-sandbox` to build the proofs and replay them through the kernel with only the standard axioms, and checks the package's formatting.
It caches third-party dependency checkouts and build outputs like the main Lean package jobs.
The workflow runs only on pull requests that change the replacement definitions, the equivalence package, the Lean toolchain, the formatter script, or the workflow, and can be run manually.

File: `lean-mathlib-equivalence.yml`
3rd party dependencies: Mathlib (pinned in the Lake package), leanfmt and elan.

# Lean Rust KV verification

Re-extracts `src/rust/ccf-kv` via pinned Charon and Aeneas, builds `lean/kv-rust` with warnings treated as errors, replays every `KvRust` module through `leanchecker`, and verifies Lean formatting via `scripts/lean-format-checks.sh kv-rust`.
Triggered on pull requests touching `src/rust/ccf-kv`, `lean/kv`, `lean/kv-rust`, `lean/common`, `lean/lean-toolchain`, the formatter script, or this workflow, and can be run manually.

File: `lean-kv-rust.yml`
3rd party dependencies: Aeneas and Charon (pinned in `lean/kv-rust/lakefile.toml`), leanfmt, Batteries, elan, and opam.

# Rust KV

Runs Rust unit tests for `ccf-kv`, `ccf-kv-ffi`, and `ccf-app`, builds and tests the opt-in Rust KV adapter (`-DBUILD_RUST_KV_TESTS=ON -DCCF_KV_TRACING=ON`) including C++/Rust interop and Lean `kv-replay` trace validation, and builds CCF with `-DUSE_RUST_KV=ON` to run the full unit suite and core e2e tests.
Triggered on pull requests touching `src/rust/ccf-kv`, `src/rust/ccf-app`, `src/rust/app_bridge.cpp`, `src/kv`, `include/ccf/kv`, `include/ccf/rust_ffi.h`, the Rust KV CMake files, `tests/kv_trace_validation*.py`, or this workflow, and can be run manually.

File: `rust-kv.yml`
3rd party dependencies: None beyond the CI image and Lean toolchain for `kv-replay`.

# Vendored Dependency Verification

Verifies that files under `3rdparty/` match the Git commits or release artifacts recorded in `cgmanifest.json`. Triggered on pull requests and pushes to `main` that change vendored sources, the manifest, the verifier, or this workflow. It can also be run manually.

File: `vendor-verification.yml`
3rd party dependencies: None

# Backport checks

Checks that every `git cherry-pick -x` commit in a PR targeting `release/**` is an unchanged clean replay of a commit merged to `main`, by running `scripts/backport.py` and its tests. Triggered on pull requests and merge groups targeting `release/**`. Uses only git, not the GitHub API. See the [backporting skill](../skills/backporting/SKILL.md).

File: `backport-checks.yml`
3rd party dependencies: None

# Release

Produces CCF reference release artifacts, excluding the Python package.
Triggered on tags matching `ccf-[78].*`, and manually with an optional dry run.
The output of a non-dry-run job is a draft release, which needs to be published manually.
Publishing triggers the downstream jobs listed below.

The build and package test jobs run in Azure Linux 4 containers.
The build container is pinned by digest, but its packages are not pinned to a snapshot time, because dnf5 on Azure Linux 4 has no equivalent of `tdnf --snapshottime` yet.
The release therefore does not test that the RPM is reproducible, and does not publish `reproduce.json` or `start_container_and_reproduce_rpm.sh`.

Python packages are built and published separately by the [OneBranch pipeline](../../.pipelines/README.md), without attestations.

Release-build tests, installed-package tests, and the recovery benchmark use the latest published `ccf` Python package from PyPI no newer than the CCF version under test, including prereleases.
Older-major SDKs are eligible, but newer SDKs are not.
The release job sets `CCF_USE_RELEASED_PYTHON_PACKAGE=1`; normal development and CI tests continue to use the local package.

File: `release.yml`
3rd party dependencies: None

# Release Attestation

Generate signed build provenance attestations for non-Python release artifacts. Triggered on release publishing. Python wheels and existing attestation bundles are excluded.

File: `release-attestation.yml`
3rd party dependencies: None

# NPM

Publishes ccf-app TS package from a GitHub release to NPM. Triggered on release publishing.

File: `npm.yml`
3rd party dependencies: None

# Documentation

Builds a single documentation site from the checked-out source on every workflow run.
The build runs in an Azure Linux 4 container.
Pushes to `main` and manual runs on `main` publish to GitHub Pages at `/main/`, with a redirect from the site root.
The `github-pages` deployment environment should allow deployments only from `main`.

File: `documentation.yml`
3rd party dependencies: None
