# Disaster Recovery (`lean/disaster-recovery`) Uncovered Lines Analysis

This document inventories every uncovered line in the masked in-scope implementation files mapped to `lean/disaster-recovery` in [`lean/COVERAGE_MAPPING.md`](../COVERAGE_MAPPING.md) and [`lean/disaster-recovery/coverage_mask.json`](coverage_mask.json), explains why each block is not executed in CI, and recommends tests where coverage is actionable.

Coverage data comes from `microsoft/CCF` Coverage run #1011 (ID `46378634832`, `main` commit `fbe99f5a2`, artifact `coverage-export-json`), which merges virtual unit/e2e/partition tests with SNP Genoa coverage and deduplicates branches per source location.

## Summary

| File                                                                                                     | Missed Lines | Total Lines |   Line Cov | Missed Branches | Total Branches | Branch Cov | Notes                                                                  |
| -------------------------------------------------------------------------------------------------------- | -----------: | ----------: | ---------: | --------------: | -------------: | ---------: | ---------------------------------------------------------------------- |
| [`src/node/recovery_decision_protocol.cpp`](../../src/node/recovery_decision_protocol.cpp)               |           13 |         499 |     97.39% |               6 |            130 |     95.38% | Strictly redundant `!maximum` check and `default:` invalid-enum throws |
| [`src/node/rpc/self_healing_open_handlers.h`](../../src/node/rpc/self_healing_open_handlers.h)           |            0 |         309 |    100.00% |               0 |             38 |    100.00% | Fully covered                                                          |
| [`include/ccf/service/tables/self_healing_open.h`](../../include/ccf/service/tables/self_healing_open.h) |            0 |           6 |    100.00% |               0 |              0 |          - | Fully covered                                                          |
| [`src/node/recovery_decision_protocol.h`](../../src/node/recovery_decision_protocol.h)                   |            0 |           0 |          - |               0 |              0 |          - | Declarations/types only (0 instrumented lines)                         |
| **Total (in-scope masked)**                                                                              |       **13** |     **814** | **98.40%** |           **6** |        **168** | **96.43%** |                                                                        |

Following `#8872` (which added comprehensive virtual unit tests and Lean trace validation in `src/node/test/recovery_decision_protocol.cpp` and `tests/disaster_recovery_trace_validation.py`), `self_healing_open_handlers.h` and `self_healing_open.h` are at **100% line and 100% branch coverage**.
Every remaining uncovered line (13 lines) in `src/node/recovery_decision_protocol.cpp` is strictly unreachable or defensive enum-corruption boilerplate.

## `src/node/recovery_decision_protocol.cpp` (13 uncovered lines, 6 missed branch outcomes)

### Redundant `!maximum.has_value()` check in `advance()` (L315-317)

- **Uncovered lines**: `315, 316, 317` (3 lines).
- **What it does**: Throws `std::logic_error("No valid gossip addresses provided")` if `maximum` is empty after iterating `gossip_handle`.
- **Why not covered**: Strictly unreachable because line 297 (`if (gossip_handle->size() == 0)`) has already thrown whenever `gossip_handle` is empty, so the `foreach` loop always visits at least one entry and populates `maximum`.
- **Suggested test**: None needed; consider removing the redundant check.

### Invalid `StateMachine` enum `default:` throws in `advance()` and `retry_task` (L427-431, L554-558)

- **Uncovered lines**: `427, 428, 429, 430, 431, 554, 555, 556, 557, 558` (10 lines).
- **What it does**: Throws `std::logic_error("Unknown recovery-decision-protocol state: ...")` if `SMState` in KV holds an integer outside the five valid `StateMachine` enumerators.
- **Why not covered**: All five valid enumerators (`GOSSIPING`, `VOTING`, `OPENING`, `JOINING`, `OPEN`) are handled by explicit `case` arms.
- **Suggested test**: Defensive enum guards; coverable in a unit test only by writing a corrupted underlying integer into `Tables::RECOVERY_DECISION_PROTOCOL_SM_STATE`.
  Of the remaining missed branch outcomes, `L455` is the analogous `default:` in the timeout switch, `L549` (`case StateMachine::OPEN:` inside `retry_task`) is strictly unreachable because line 502 already returns early when `sm_state == OPEN`, and `L658` (`if (retry_task)` false in `stop_timers()`) only runs when `stop_timers()` is called after `retry_task` is already null.
