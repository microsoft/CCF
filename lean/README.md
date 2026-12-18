# CCF Lean models and proofs

## CI package isolation

The [Lean workflow](../.github/workflows/lean.yml) checks `consensus`, `common`, `consistency`, `disaster-recovery`, `kv`, and `replay` in one matrix with fail-fast disabled, using the same [package workflow](../.github/workflows/lean-package.yml).
Each invocation has its own checkout and writable build directories, including `common/.lake`, so packages that reference `../common` can build it independently.
Kernel and axiom checking precedes import/architecture checking, formatting, linting, and package-specific fixtures.
Common receives its own kernel, import, and lint checks.
Recovery schema validation and positive/negative replay fixtures run in the disaster-recovery job.

Native CCF consensus and KV captures run independently of package checking.
The [CCF consensus replay](consensus/replay/README.md) and [KV replay](kv/README.md#validation) jobs each wait only for their corresponding native captures and build their own replay executable without depending on the package matrix.
The final `Lean models and proofs` check requires all package checks, captures, and replay to succeed.
Failed, cancelled, skipped, or missing prerequisites cannot yield a successful gate; a cancelled workflow may cancel the gate itself.
The gate also rejects package inventory drift.
Adding or removing a package requires updating the workflow matrix, gate inventory, reusable workflow input validation, and formatting ownership.

Running packages in parallel uses more runners and repeats dependency setup and builds.
Compare matched CI runs to measure the effect on elapsed time and total runner minutes.

## Validation

The [disaster recovery](disaster-recovery/README.md#validation) and [KV](kv/README.md#validation) packages share the following validation settings.
See each package's README for the commands and targets to run.

`--wfail` treats all build warnings, including `sorry`, as errors.
`--fail-fast` stops scheduling new build jobs after the first failure.
`lake lint` runs Lean's built-in linters.
Both packages enable the complete `linter.extra` set (duplicated namespaces, unnecessary `<;>`, unreachable tactics, and unused decidability instances), plus `linter.missingDocs`, `linter.omit`, `linter.loopingSimpArgs`, `linter.redundantVisibility`, and `linter.unusedVariables.analyzeTactics`.
The options are set in `lakefile.toml` so ordinary builds use them too; `lake lint` also runs the environment checks on the built declarations.
The opt-ins are explicit rather than `linter.all`, which would enable every optional linter registered by dependencies.
Lean's internal-module and collection-variable naming conventions, and its debugging-only `linter.tacticCheckInstances`, are not enabled.

Both packages also set `autoImplicit = false`, requiring declaration headers to bind their parameters explicitly rather than silently introducing undeclared names.
This applies to ordinary Lake builds as well as CI.

`runLinter` uses Batteries' declaration-lint driver, including the slow checks.
It lints our declarations rather than dependencies, and findings fail the command.

`lake check`, introduced in [Lean 4.35](https://lean-lang.org/doc/reference/4.35.0/releases/v4.35.0/), builds and exports all default targets, then rechecks the export with Lean's kernel.
It also checks axiom dependencies, rejecting any use of axioms other than `propext`, `Classical.choice`, and `Quot.sound`, so a separate axiom-audit dependency is unnecessary.
The `--inadvisably-no-sandbox` flag allows the check to build the shared modules directly from `../common`.
It disables build isolation, not proof or axiom checking; run it only on code you trust.
CI runs these checks on Ubuntu 26.04 using disk-backed temporary storage.
Additional bundled checkers are not enabled.

## Formatting

Install Lean via [elan](https://lean-lang.org/install/) before the first formatting check.
From the repository root, check the packages in the CI matrix:

```console
scripts/lean-format-checks.sh
```

To apply formatting fixes, run:

```console
scripts/lean-format-checks.sh -f
```

The script builds imported modules and runs the pinned [leanfmt](https://github.com/duckki/leanfmt) dependency.
The Lean CI workflow runs the same check after the proof checks.
Pass a package name such as `kv` to restrict the check, or `mathlib-equivalence` to check that package separately.
The `disaster-recovery` selector also covers `common` and tracked Lean files outside `lean/`, except `tests/cft_model`, which belongs to `consensus`.
Untracked files and downloaded dependencies are excluded.
Add new Lean files to Git before running the check.

To update a tool dependency without changing the toolchain, run `lake update --keep-toolchain <package>` from the package directory.
