# Key-Value Store (`lean/kv`) Uncovered Lines Analysis

This document inventories every uncovered line in the masked in-scope implementation files mapped to `lean/kv` in [`lean/COVERAGE_MAPPING.md`](../COVERAGE_MAPPING.md) and [`lean/kv/coverage_mask.json`](coverage_mask.json), explains why each block is not executed in CI, and recommends tests where coverage is actionable.

Coverage data comes from `microsoft/CCF` Coverage run #1011 (ID `46378634832`, `main` commit `fbe99f5a2`, artifact `coverage-export-json`), which merges virtual unit/e2e/partition tests with SNP Genoa coverage and deduplicates branches per source location.

## Summary

| File                                                                                   | Missed Lines | Total Lines |   Line Cov | Missed Branches | Total Branches | Branch Cov | Notes                                                                              |
| -------------------------------------------------------------------------------------- | -----------: | ----------: | ---------: | --------------: | -------------: | ---------: | ---------------------------------------------------------------------------------- |
| [`src/kv/store.h`](../../src/kv/store.h)                                               |            0 |         321 |    100.00% |               3 |             62 |     95.16% | 100% lines; 3 missed branch outcomes (`L364` `NoVersion`, `L1223` `for (; true;)`) |
| [`src/kv/untyped_map.h`](../../src/kv/untyped_map.h)                                   |            0 |         198 |    100.00% |               0 |             46 |    100.00% | Fully covered                                                                      |
| [`src/kv/tx.cpp`](../../src/kv/tx.cpp)                                                 |            0 |          85 |    100.00% |               0 |             16 |    100.00% | Fully covered                                                                      |
| [`src/kv/committable_tx.h`](../../src/kv/committable_tx.h)                             |           13 |         175 |     92.57% |               0 |             30 |    100.00% | Unused `CommittableTx::commit_term()`                                              |
| [`src/kv/apply_changes.h`](../../src/kv/apply_changes.h)                               |            0 |          82 |    100.00% |               0 |             40 |    100.00% | Fully covered                                                                      |
| [`src/kv/untyped_change_set.h`](../../src/kv/untyped_change_set.h)                     |            0 |          10 |    100.00% |               0 |              0 |          - | Fully covered                                                                      |
| [`src/kv/untyped_map_handle.cpp`](../../src/kv/untyped_map_handle.cpp)                 |            0 |         202 |    100.00% |               0 |             44 |    100.00% | Fully covered                                                                      |
| [`include/ccf/kv/tx.h`](../../include/ccf/kv/tx.h)                                     |            0 |          50 |    100.00% |               0 |              8 |    100.00% | Fully covered                                                                      |
| [`src/kv/compacted_version_conflict.h`](../../src/kv/compacted_version_conflict.h)     |            0 |           4 |    100.00% |               0 |              0 |          - | Fully covered                                                                      |
| [`src/kv/version_v.h`](../../src/kv/version_v.h)                                       |            0 |           2 |    100.00% |               0 |              0 |          - | Fully covered                                                                      |
| `include/ccf/kv/untyped_map_handle.h`, `src/kv/tx_pimpl.h`, `include/ccf/kv/version.h` |            0 |           0 |          - |               0 |              0 |          - | Declarations/types only (0 instrumented lines)                                     |
| **Total (in-scope masked)**                                                            |       **13** |   **1,129** | **98.85%** |           **3** |        **246** | **98.78%** |                                                                                    |

Following `#8869`, nine of the ten instrumented in-scope KV files are at **100% line coverage** (and eight of nine branched files are at **100% branch coverage**).
The only remaining uncovered lines in the entire masked KV surface are the 13 lines of unused `CommittableTx::commit_term()`, and the only three missed branch outcomes are in `src/kv/store.h` (`L364` `map_creation_version == NoVersion`, which only arises after unmodeled `swap_private_maps`, and `L1223` `for (Version offset = 1; true; ++offset)`, an LLVM constant-condition loop artifact).

## `src/kv/committable_tx.h` (13 uncovered lines, 0 missed branch outcomes)

### `CommittableTx::commit_term()` (L438-450)

- **Uncovered lines**: `438, 439, 440, 441, 442, 443, 444, 445, 446, 447, 448, 449, 450` (13 lines).
- **What it does**: Public accessor returning `pimpl->commit_view` after verifying `committed` and `success`.
- **Why not covered**: Callers use `get_txid()` (which returns both view and seqno) rather than `commit_term()`, so `commit_term()` is never called in CCF or its tests.
- **Suggested test**: Add unit tests in `src/kv/test/kv_test.cpp` covering `commit_term()` before commit (throws), after conflict (throws), and after successful commit (returns expected view), or remove `commit_term()` if unused.
