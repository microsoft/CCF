# Consensus (`lean/consensus`) Uncovered Lines Analysis

This document inventories every uncovered line in the masked in-scope implementation files mapped to `lean/consensus` in [`lean/COVERAGE_MAPPING.md`](../COVERAGE_MAPPING.md) and [`lean/consensus/coverage_mask.json`](coverage_mask.json), explains why each block is not executed in CI, and recommends tests where coverage is actionable.

Coverage data comes from `microsoft/CCF` Coverage run #1011 (ID `46378634832`, `main` commit `fbe99f5a2`, artifact `coverage-export-json`), which merges virtual unit/e2e/partition tests with SNP Genoa coverage and deduplicates branches per source location.

## Summary

| File                                                                     | Missed Lines | Total Lines |   Line Cov | Missed Branches | Total Branches | Branch Cov | Notes                                                                                        |
| ------------------------------------------------------------------------ | -----------: | ----------: | ---------: | --------------: | -------------: | ---------: | -------------------------------------------------------------------------------------------- |
| [`src/consensus/aft/cft.h`](../../src/consensus/aft/cft.h)               |           38 |       1,807 |     97.90% |              26 |            460 |     94.35% | Defensive/invariant `std::logic_error` guards, retired-committed edge cases, legacy fallback |
| [`src/consensus/aft/impl/state.h`](../../src/consensus/aft/impl/state.h) |            8 |          81 |     90.12% |               1 |             24 |     95.83% | Unused copy/assignment on `AtomicLeadershipState` and `end_of_view` `InvalidView` branch     |
| [`src/consensus/aft/cft_types.h`](../../src/consensus/aft/cft_types.h)   |            0 |           0 |          - |               0 |              0 |          - | Type declarations only once unmodeled `Store`/`Adaptor` and `std::formatter` are masked out  |
| [`src/node/hooks.h`](../../src/node/hooks.h)                             |            6 |          58 |     89.66% |               1 |             20 |     95.00% | Defensive `default:` unknown `NodeStatus` throw                                              |
| **Total (in-scope masked)**                                              |       **52** |   **1,946** | **97.33%** |          **28** |        **504** | **94.44%** |                                                                                              |

Following `#8870` (which covered the `!is_new_follower` conflict canary, non-`std::exception` hook catch, empty-configuration `become_candidate`, `become_leader` after retirement, `find_successor` configuration scan, and `RetirementPhase::Signed -> Ordered` rollback), almost all 52 remaining uncovered lines are defensive `std::logic_error` guards, retired-committed guards subsumed by leadership loss, unused `AtomicLeadershipState` copy boilerplate, or a legacy `InvalidView` fallback.

## `src/consensus/aft/cft.h` (38 uncovered lines, 26 missed branch outcomes)

### `replicate()` after `is_retired_committed()` (L684-690)

- **Uncovered lines**: `684, 685, 686, 687, 688, 689, 690` (7 lines).
- **What it does**: Rejects `replicate()` with `rollback(state->last_idx); return false;` when the primary has already committed its own retirement (`is_retired_committed()`).
- **Why not covered**: Once `set_retired_committed` commits, `become_retired` clears leadership (`LeadershipState::None`), so the preceding `!is_primary()` check triggers first.
  Reaching this branch requires `is_primary()` to still hold while `is_retired_committed()` is true.
- **Suggested test**: Defensive guard subsumed by `!is_primary()`; consider asserting the invariant or keeping as defense in depth.

### `send_append_entries_range()` heartbeat suppression when retired-committed (L1074, L1077-1078)

- **Uncovered lines**: `1074, 1077, 1078` (3 lines).
- **What it does**: Skips sending empty heartbeats (`start_idx >= end_idx`) once `is_retired_committed()` is true while still allowing replication of remaining entries.
- **Why not covered**: After a primary commits its own retirement, it steps down and stops periodic heartbeats, so `send_append_entries_range()` is not invoked with `start_idx >= end_idx` while `is_retired_committed()` holds.
- **Suggested test**: Add a Lean CFT scenario or unit test invoking `send_append_entries_range` on a retired-committed node when peers are already caught up, or treat as a defensive guard subsumed by leadership step-down.

### `execute_append_entries_sync()` legacy `InvalidView` fallback on signature (L1462-1464)

- **Uncovered lines**: `1462, 1463, 1464` (3 lines).
- **What it does**: When a signature entry arrives with `r.term_of_idx == aft::ViewHistory::InvalidView` (0), records `state->view_history.update(1, r.term)`.
- **Why not covered**: Modern primaries always populate `r.term_of_idx` with the entry's actual term on every `AppendEntries` packet; `InvalidView` only arises from malformed or legacy packets.
- **Suggested test**: Add a unit test in `src/consensus/aft/test/main.cpp` delivering a crafted `AppendEntries` containing a signature with `term_of_idx == VIEW_UNKNOWN` (or remove if wire compatibility with pre-`term_of_idx` primaries is no longer needed).

### `add_vote_for_me()` empty configuration and invalid-state guards (L2334-2339, L2395-2402)

- **Uncovered lines**: `2334, 2335, 2336, 2337, 2338, 2339, 2395, 2396, 2397, 2398, 2399, 2400, 2401, 2402` (14 lines).
- **What it does**:
  - `L2334-2339`: early return when `configurations.empty()`.
  - `L2395-2402`: throws `std::logic_error` if `add_vote_for_me()` is called while in `None`, `Leader`, or `Follower` state.
- **Why not covered**: `add_vote_for_me()` is a private helper only called from `become_pre_vote_candidate`, `become_candidate`, `recv_request_vote_response`, and `recv_request_pre_vote_response` after checking role and configurations.
- **Suggested test**: Defensive invariant check; unreachable through the public API.

### `update_commit()` non-leader guard (L2416-2419)

- **Uncovered lines**: `2416, 2417, 2418, 2419` (4 lines).
- **What it does**: Defensive `std::logic_error` if `update_commit()` is invoked when not `Leader`.
- **Why not covered**: `update_commit()` is private and all call sites are guarded by `is_primary()`.
- **Suggested test**: Defensive invariant check; not reachable through the public API.

### `commit()` bounds and monotonicity guards (L2561-2564, L2571-2573)

- **Uncovered lines**: `2561, 2562, 2563, 2564, 2571, 2572, 2573` (7 lines).
- **What it does**:
  - `L2561-2564`: throws `std::logic_error` if `idx > state->last_idx`.
  - `L2571-2573`: returns early if `idx <= state->commit_idx`.
- **Why not covered**: Callers clamp `commit(idx)` to `last_idx` and check `idx > state->commit_idx` before calling `commit()`.
- **Suggested test**: `L2561-2564` is a defensive invariant check; for `L2571-2573`, add a CFT scenario where a follower receives an `AppendEntries` carrying a stale `leader_commit_idx <= commit_idx` (or accept as a defensive monotonicity check).

## `src/consensus/aft/impl/state.h` (8 uncovered lines, 1 missed branch outcome)

### `AtomicLeadershipState` copy constructor and copy assignment (L149, L152-158)

- **Uncovered lines**: `149, 152, 153, 154, 155, 156, 157, 158` (8 lines).
- **What it does**: Implements copy construction and copy assignment for `AtomicLeadershipState` (so `aft::State` remains copyable).
- **Why not covered**: `aft::State` is held by pointer/reference in `Aft` and never copied or copy-assigned during tests.
- **Suggested test**: Add a small unit test in `src/consensus/aft/test/main.cpp` copying and copy-assigning `AtomicLeadershipState` (including self-assignment), or delete copy operations on `AtomicLeadershipState` if copying `aft::State` is unused.
  Note that `ViewHistory::end_of_view()` (`L100`) also has one missed branch outcome on `view == InvalidView` because `start_of_view(InvalidView)` already returns `NoVersion` on the preceding line.

## `src/node/hooks.h` (6 uncovered lines, 1 missed branch outcome)

### `ConfigurationChangeHook` unknown `NodeStatus` guard (L74-79)

- **Uncovered lines**: `74, 75, 76, 77, 78, 79` (6 lines).
- **What it does**: Throws `std::logic_error` in the `default:` arm of `switch (ni.status)` if a `Nodes::Write` carries a `NodeStatus` other than `PENDING`, `TRUSTED`, or `RETIRED`.
- **Why not covered**: All valid `NodeStatus` enumerators are handled by explicit `case` arms.
- **Suggested test**: Defensive enum guard; coverable in a unit test only by casting an invalid underlying integer to `NodeStatus`.
