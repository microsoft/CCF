# Consistency (`lean/consistency`) Uncovered Lines Analysis

This document inventories every uncovered line in the masked in-scope implementation files mapped to `lean/consistency` in [`lean/COVERAGE_MAPPING.md`](../COVERAGE_MAPPING.md) and [`lean/consistency/coverage_mask.json`](coverage_mask.json), explains why each block is not executed in CI, and recommends tests where coverage is actionable.

Coverage data comes from `microsoft/CCF` Coverage run #1011 (ID `46378634832`, `main` commit `fbe99f5a2`, artifact `coverage-export-json`), which merges virtual unit/e2e/partition tests with SNP Genoa coverage and deduplicates branches per source location.

## Summary

| File                                                                                             | Missed Lines | Total Lines |   Line Cov | Missed Branches | Total Branches | Branch Cov | Notes                                                                 |
| ------------------------------------------------------------------------------------------------ | -----------: | ----------: | ---------: | --------------: | -------------: | ---------: | --------------------------------------------------------------------- |
| [`include/ccf/tx_status.h`](../../include/ccf/tx_status.h)                                       |            0 |          49 |    100.00% |               0 |             22 |    100.00% | Fully covered                                                         |
| [`src/endpoints/base_endpoint_registry.cpp`](../../src/endpoints/base_endpoint_registry.cpp)     |            0 |          19 |    100.00% |               0 |              2 |    100.00% | Fully covered                                                         |
| [`src/endpoints/common_endpoint_registry.cpp`](../../src/endpoints/common_endpoint_registry.cpp) |            0 |          47 |    100.00% |               0 |              6 |    100.00% | Fully covered                                                         |
| [`src/endpoints/endpoint_registry.cpp`](../../src/endpoints/endpoint_registry.cpp)               |            0 |          79 |    100.00% |               0 |             10 |    100.00% | Fully covered                                                         |
| [`src/node/rpc/frontend.h`](../../src/node/rpc/frontend.h)                                       |           13 |         377 |     96.55% |               5 |             98 |     94.90% | Closed-frontend check (`L933-939`) and fatal `abort()` (`L1099-1104`) |
| **Total (in-scope masked)**                                                                      |       **13** |     **571** | **97.72%** |           **5** |        **138** | **96.38%** |                                                                       |

Following `#8871`, four of the five in-scope files (`tx_status.h`, `base_endpoint_registry.cpp`, `common_endpoint_registry.cpp`, `endpoint_registry.cpp`) have **100% line and 100% branch coverage**.
Only two blocks (13 lines) remain uncovered in `src/node/rpc/frontend.h`.

## `src/node/rpc/frontend.h` (13 uncovered lines, 5 missed branch outcomes)

### `process_command_inner()` closed-frontend check (L933-939)

- **Uncovered lines**: `933, 934, 935, 936, 937, 938, 939` (7 lines).
- **What it does**: Returns `404 FrontendNotOpen` if `!is_open()` when `process_command_inner` starts.
- **Why not covered**: All frontend unit and e2e tests call `frontend.open()` before dispatching requests.
- **Suggested test**: Add a unit test in `src/node/rpc/test/frontend_test.cpp` dispatching a request to a fresh `BaseTestFrontend` before calling `open()`, asserting `404 FrontendNotOpen`.

### `process_command_inner()` fatal `KvSerialiserException` abort (L1099-1104)

- **Uncovered lines**: `1099, 1100, 1101, 1102, 1103, 1104` (6 lines).
- **What it does**: Catches `ccf::kv::KvSerialiserException` thrown after local commit and calls `abort()` because post-commit serialisation failure cannot be safely rolled back.
- **Why not covered**: Fatal process-aborting error handler; cannot run in-process without terminating the test runner.
- **Suggested test**: Leave uncovered (or test only via an isolated death test).
  The remaining four missed branch outcomes in `frontend.h` are `L558` (`current_consensus == nullptr` inside `forward()`, where `redirect_or_forward` already checks `forwardable`), `L771` (`forwardable == false` when `!is_primary` is impossible because `is_primary` is true whenever `current_consensus == nullptr`), and implicit `default` edges on exhaustive switches at `L773` and `L840`.
