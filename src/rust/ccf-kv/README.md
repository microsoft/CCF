# Rust KV Architecture, Trade-offs, and Verification Guide

This document explains how the opt-in Rust KV engine (`src/rust/ccf-kv`) compares to CCF's legacy C++ KV engine (`src/kv/store.h`, `src/kv/untyped_map.h`), why each architectural choice was made, what the Lean proofs in `lean/kv-rust` actually establish (and what they do not), and where functional behavior is identical versus subtly different.

The Rust KV backend is selected at build time with `-DUSE_RUST_KV=ON` (default `OFF`) and keeps all public KV headers under `include/ccf/kv/` unchanged.
The standalone adapter tests, C++/Rust interoperability tests, and side-by-side benchmarks can also be built alongside the default C++ KV with `-DBUILD_RUST_KV_TESTS=ON`.

## 1. High-Level Comparison: C++ KV vs Rust KV

| Dimension            | Legacy C++ KV (`USE_RUST_KV=OFF`)                                                     | Rust KV (`USE_RUST_KV=ON`)                                                                               |
| -------------------- | ------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| Core storage         | Per-map persistent CHAMP hash-trie (`src/ds/champ_map.h`)                             | Single-arena persistent 17-way nibble radix tree (`src/rust/ccf-kv/src/radix.rs`)                        |
| Key ordering         | Hash-bucket order for `foreach`; sorted copy for `range`                              | Native ascending packed `(map_len, map, key)` byte order for both `foreach` and `range`                  |
| Version history      | Per-map doubly linked `LocalCommit` lists (`Roll`)                                    | Store-wide ring-buffered active branch (`BranchLog`) plus metadata-only `retained` list                  |
| Reclamation          | `std::shared_ptr` reference counting on every CHAMP node                              | Exact `u32` slab refcounts, FIFO `RetireQueue`, bounded/scaled retirement, and trailing slab shrink      |
| Concurrency          | `maps_lock`, `version_lock`, `commit_lock`, plus per-map mutexes                      | Rust `ShardedRwLock` (8 reader stripes) + 256-slot `HazardTable` + 4 C++ locks (`-Wthread-safety`)       |
| Read snapshot path   | Locks `version_lock`, `maps_lock`, and each map mutex; increments `shared_ptr` counts | Lock-free `HazardSlot` claim under a striped `ReadGuard`; zero per-key heap allocations                  |
| Rust app (`ccf-app`) | `ccf-app` -> `app_bridge.cpp` -> `MapHandle` -> CHAMP (multiple copies)               | Direct C ABI (`ccf_rust_kv_direct_*`) from `ccf-app` into `libccf_kv_rust.a` (fallback on tracing/`OFF`) |
| Formal verification  | Runtime trace validation (`kv-replay`) against `lean/kv`                              | Aeneas extraction + Lean refinement proofs against `lean/kv` (`leanchecker`) plus `kv-replay`            |

## 2. Architecture of the Rust KV Stack

The implementation is split into three layers with strict safety and verification boundaries.

```text
+----------------------------------------------------------------------------+
| CCF Node / JS / C++ Apps (include/ccf/kv/*)  |  Rust Apps (ccf-app)        |
+----------------------+-----------------------+--------------+--------------+
                       |                                      |
                       v                                      | Direct fast path
+----------------------------------------------+              | (when tracing off)
| Layer 3: C++ Adapter (src/kv/)               |              |
|  - RustStore : AbstractStore                 |              |
|  - FlatMapWrite, ledger/snapshot codecs,     |              |
|    encryption, hooks, pending_txs batching   |              |
|  - 4 C++ locks with Clang -Wthread-safety    |              |
+----------------------+-----------------------+              |
                       | C ABI (src/kv/rust_kv_ffi.h)         |
                       v                                      v
+----------------------------------------------------------------------------+
| Layer 2: Rust Concurrency & FFI Crate (src/rust/ccf-kv/ffi/)               |
|  - ShardedRwLock<StoreState> (8 cache-line-aligned reader stripes)         |
|  - HazardTable (256 slots, 4x64-bit atomic bitmasks, 12 roots/slot)        |
|  - ConcurrentStore::write_synced (mandatory sync_hazards_locked barrier)   |
|  - Thin extern "C" exports (ccf_rust_kv_*)                                 |
+--------------------------------------+-------------------------------------+
                                       | Safe Rust API
                                       v
+----------------------------------------------------------------------------+
| Layer 1: Verified Safe Rust Core (src/rust/ccf-kv/, forbid(unsafe_code))   |
|  - engine.rs: Store, DetachedTx, OCC, commit, compact, rollback, replay,   |
|    install_snapshot, reserve_placeholder_ccf, apply_backfill_ccf           |
|  - kv_index.rs + radix.rs: SingleRadix slab arena, packed addresses        |
|  - branch_log.rs: ring-buffered active frames + sparse shrink              |
|  - retire_queue.rs: FIFO retirement queue + sparse shrink                  |
+----------------------------------------------------------------------------+
         |
         | Charon -> Aeneas extraction (zero opaque templates)
         v
+----------------------------------------------------------------------------+
| Formal Proofs (lean/kv-rust/, kernel-checked with leanchecker)             |
|  - Refines lean/kv (Kv.Model) via initialized_run_matches                  |
|  - Standalone proofs: Detached, Backfill, SnapshotInstall,                 |
|    ReplayAndSnapshot, ConcurrencyModel                                     |
+----------------------------------------------------------------------------+
```

### Layer 1: Verified Safe Rust Core (`src/rust/ccf-kv/`)

Layer 1 enforces `#![forbid(unsafe_code)]`, `#![deny(warnings)]`, and has zero third-party crate dependencies.
Everything in `src/rust/ccf-kv/src/` is extracted directly into Lean 4 via Charon and Aeneas with zero handwritten external axioms or opaque templates.

- **Single-arena persistent radix tree (`radix.rs`, `kv_index.rs`)**: All maps share one persistent `SingleRadix` arena backed by contiguous `Vec<Option<RadixDir>>` and `Vec<Option<RadixRow<V>>>` slabs with parallel `u32` refcount vectors and free lists.
  Addresses are packed into a single byte key as `u64_le(map.len()) || map || key`, giving an injective, prefix-free encoding whose lexicographic order partitions keys cleanly by map.
  Internal directories branch on 4-bit nibbles plus an end-of-key slot (`RADIX_FANOUT = 17`), compress shared prefixes, and pack directory vs leaf references into tagged `u32` links (`RADIX_LEAF_TAG = 0x8000_0000`).
  Point lookups via `AddressIndex::get_bytes` format keys <= 248 bytes on the stack to avoid heap allocation.
- **Bounded/scaled retirement and slab shrinkage (`retire_queue.rs`, `radix.rs`)**: Releasing a root decrements its `u32` refcount and pushes zero-refcount links onto a ring-buffered `RetireQueue` FIFO rather than recursing unboundedly.
  Normal operations drain a fixed `RETIRE_BUDGET = 16` slots per step; `compact` and `rollback` drain `retire_scaled(16)` (4x the pending queue depth) and call `shrink_if_sparse()`; `install_snapshot` drains the entire queue and shrinks slabs.
  `shrink_if_sparse()` trims trailing vacant tail entries (when a slab exceeds `SLAB_SHRINK_MIN = 256` and is at least half vacant, or when completely empty) without moving any live index, so existing `u32` links never change.
- **Ring-buffered branch log and metadata retention (`branch_log.rs`, `engine.rs`)**: Active uncompacted versions live in a growable/shrinkable ring buffer (`BranchLog<Frame>`), giving O(1) indexing by `version - base_version`.
  When `compact` pops frames off the front, their radix roots are released immediately; only lightweight metadata-only frames (with `data = 0`) are copied into `retained` if a live transaction snapshot or acquired view lineage still references them, and pruned on `End`.
- **Transaction execution (`engine.rs`)**: Staged writes are stored in descending key order with binary search and in-place replacement.
  `DetachedTx` lets callers execute point reads and stage writes on thread-private state outside exclusive store locks, while `reserve_placeholder_ccf` and `apply_backfill_ccf` allow normal transactions to commit concurrently across an open reserved signature version.

### Layer 2: Concurrency and C ABI Boundary (`src/rust/ccf-kv/ffi/`)

Because Aeneas extracts sequential Rust without `std::sync::atomic` or `UnsafeCell`, all synchronization and C ABI marshaling live in the small `ccf-kv-ffi` wrapper crate (zero external crates; release LTO enabled; all non-`ccf_rust_kv_*` symbols localized via `objcopy` and checked by `cmake/verify_ccf_kv_rust_exports.cmake`).

- **`ShardedRwLock<T>` (`concurrent.rs`)**: A writer-preferring reader-writer lock with 8 cache-line-aligned reader stripes (`NUM_STRIPES = 8`).
  Readers touch only their thread-local stripe cache line (`fetch_add(1, AcqRel)` / `fetch_sub(1, Release)`), eliminating cache-line bouncing on read-heavy workloads.
  Writers serialize on `write_gate`, set `WRITER_BIT` on all 8 stripes, and wait for active readers to drain.
  When built with `-DTSAN=ON`, `--cfg ccf_tsan` emits `__tsan_acquire` / `__tsan_release` annotations so ThreadSanitizer verifies happens-before edges across the Rust static library with zero overhead in non-TSAN builds.
- **`HazardTable` (`concurrent.rs`)**: 256 hazard slots (`NUM_HAZARD_SLOTS = 256`) tracked by 4 cache-line-aligned 64-bit atomic bitmasks (`claimed_masks`), each holding up to `ROOTS_PER_HAZARD = 12` radix root IDs and a snapshot version.
  Under `ReadGuard`, a transaction claims a slot, acquires a read-only view via `Store::snapshot_and_acquire_readonly`, publishes its root IDs into the slot with `Release` stores, and drops `ReadGuard`.
  Subsequent reads run lock-free against the immutable radix root.
  If a transaction exceeds 12 distinct roots, or if all 256 slots are full, it promotes cleanly to registered `Store` pins under `WriteGuard`.
- **Structurally enforced `write_synced` (`concurrent.rs`)**: Every `ConcurrentStore` method that can drop frames, release roots, or recycle slab slots must go through `write_synced`, which calls `sync_hazards_locked()` under `WriteGuard` before mutating the store.
  `sync_hazards_locked()` promotes all currently published hazard roots/snapshots into `Store` pins (`retain_root_raw` / `pin_snapshot_stub`) and releases pins for dropped hazard slots (`release_root_raw` / `unpin_snapshot_stub`).
- **Direct `ccf-app` fast path (`lib.rs`, `include/ccf/rust_ffi.h`, `src/rust/app_bridge.cpp`, `src/rust/ccf-app/src/lib.rs`)**: When `USE_RUST_KV=ON` and `CCF_KV_TRACING` is inactive, `ccf-app` obtains flat-primitive function pointers (`ccf_rust_kv_direct_{get,has,write}`) once per request via `ccf_rust_kv_direct_access` and calls straight into `libccf_kv_rust.a`, bypassing C++ `untyped::MapHandle` and intermediate `std::string`/`std::vector` copies while preserving `CompactedVersionConflict` retries and read-only guards.

### Layer 3: C++ CCF Adapter (`src/kv/rust_kv_store_impl.h`, `src/kv/rust_kv_backend.cpp`)

`ccf::kv::RustStore` inherits from `ccf::kv::AbstractStore` and integrates the Rust engine with CCF's wire format, encryption, consensus, and hooks without changing `include/ccf/kv/`.

- **Lock discipline**: Four C++ locks plus the Rust `ShardedRwLock` follow a strict 5-tier order enforced statically by Clang `-Wthread-safety` (`CCF_CAPABILITY`, `CCF_SCOPED_CAPABILITY`, `CCF_ACQUIRED_AFTER`, `CCF_GUARDED_BY`, `CCF_REQUIRES`):
  1. `commit_lock` (consensus replication and `pending_txs` ordering)
  2. `compaction_lock` (`compact()` and global-hook delivery)
  3. `maps_lock` (store-wide structural barriers: `lock_maps`, replay, snapshot, rollback)
  4. `state_lock` (C++ metadata: versions, hooks, `map_deltas`, `pending_txs`)
  5. Rust `ShardedRwLock` (never calls back into locks 1-4)
- **Dual-store lock ordering**: `swap_private_maps` and `swap_recovery_maps` lock stores in canonical memory-address order (`DualAdaptiveGuard` in C++ and pointer ordering in Rust).
- **Off-lock commit pipeline**: Staged writes run lock-free; `prepare_commit` publishes into Rust under `WriteGuard`, extracts contiguous `FlatMapWrite` buffers, and releases store locks before encryption, span serialisation, `write_set_observer` callbacks, and consensus replication.
- **Delta retention**: `map_deltas` tracks committed writes for `global_hooks` and `TxDiff`.
  On live stores, maps without a registered `global_hook` retain at most the single latest delta to bound memory growth between compactions; historical stores and hooked maps preserve full per-version deltas.

## 3. Why These Choices Were Made and Their Trade-offs

### 1. Single-arena persistent 17-way slab radix tree vs per-map C++ CHAMP

- **Why**: Aeneas requires safe Rust without raw pointers, interior mutability, or custom allocators.
  Representing a persistent tree as `Vec` slabs indexed by `u32` links lets Aeneas translate the exact production data structure directly into pure functional Lean with zero unsafe code, while naturally supporting byte-ordered prefix scans (`foreach` and `range`) without maintaining a hash table plus a separate sorted index.
  Sharing one root across all maps also makes multi-map snapshots O(1) to capture and pin.
- **Trade-offs**:
  - Lookup cost scales with packed key length in nibbles (rather than O(log_32 N) hash-trie depth), though stack-buffered key formatting and dense `u32` cache locality make real point reads faster than C++ CHAMP (`~65 ns` vs `~500 ns` in `kv_backend_bench`).
  - Slab indices are `u32` with the high bit tagging leaves, capping an arena at `2^31 - 1` directories and `2^31 - 1` rows simultaneously.
  - `shrink_if_sparse()` only trims _trailing_ vacant slots to avoid rewriting live `u32` links.
    Vacant slots in the middle are immediately reused via free lists, but a single long-lived key allocated near the high-water mark can pin trailing slab capacity until that key is updated or deleted (unlike per-node heap freeing).

### 2. Store-wide `ShardedRwLock` + `HazardTable` vs per-map mutexes + `shared_ptr`

- **Why**: C++ KV acquires per-map locks and updates `std::shared_ptr` refcounts on every read and handle acquisition, causing severe cache-line contention across threads.
  Moving read acquisition onto a striped `ShardedRwLock` plus lock-free `HazardTable` lets concurrent readers scale linearly (`44.4M ops/s` vs `8.38M ops/s` at 16 threads in `kv_backend_bench`) and eliminates per-map lock ordering complexity.
- **Trade-offs**:
  - Writers still serialize through `ShardedRwLock::write()`, which must briefly drain active readers on all 8 stripes.
    In practice, writer critical sections are short because encryption, serialisation, observers, and consensus replication all run off-lock.
  - Lock-free hazard pinning is bounded by 256 concurrent hazard transactions and 12 distinct roots per transaction.
    Exceeding either bound does not fail, but falls back to registered `Store` pinning under `WriteGuard` (which adds write-lock contention under extreme >256-thread reader concurrency).
  - The concurrency primitives (`ShardedRwLock`, `HazardTable`, `extern "C"` glue) require `unsafe` Rust in `ccf-kv-ffi` and are therefore outside Aeneas extraction.

### 3. Ring-buffered branch log + deferred FIFO retirement vs per-map linked rolls

- **Why**: Per-map `LocalCommit` lists require iterating over every map during `compact`, `rollback`, and `snapshot`, and dropping a large tree synchronously can cause latency spikes.
  A single `BranchLog` ring buffer plus metadata-only `retained` entries keeps active history O(active window) and makes compaction/rollback O(dropped frames) regardless of map count, while FIFO retirement bounds per-operation teardown work.
- **Trade-offs**:
  - Deferred retirement means memory from a large delete is not returned to the free list on the exact commit that dropped it; `retire_scaled(16)` on `compact`/`rollback` and full drain on `install_snapshot` mitigate delayed RSS reclamation.
  - Metadata-only `retained` entries exist solely to preserve OCC rollback-lineage checks for long-running transactions that outlive compaction.

### 4. Key-ordered staging vs recency-ordered staging

- **Why**: Maintaining staged writes in sorted key order allows O(log n) binary search and in-place overwrite without hashing or a second map structure, keeping both the Rust code and Aeneas proofs simple and fast.
- **Trade-offs**: Whole-map scans and `Apply` write reports emerge in key order rather than write-recency or hash-bucket order.
  `lean/kv` was relaxed accordingly to permit permutation equivalence for whole-map scans and applied write reports while keeping exact equality for point operations, sizes, and byte-sorted ranges.

### 5. Build-time switch (`USE_RUST_KV`, default `OFF`) + direct `ccf-app` fast path

- **Why**: Keeping `USE_RUST_KV=OFF` by default allows incremental adoption, A/B benchmarking, and C++/Rust ledger and snapshot interop testing (`kv_rust_interop_test`) without risking regressions in existing deployments, while the direct `ccf-app` fast path eliminates the double C-FFI tax for Rust applications.
- **Trade-offs**: Dual `#ifdef CCF_USE_RUST_KV` branches in `src/kv/` and `src/rust/app_bridge.cpp` must be maintained (and tested in both modes in CI) until a future decision retires the C++ KV engine.

## 4. What the Lean Proofs Cover and Do Not Cover

All proofs live in `lean/kv-rust/KvRust/` (`~40.8k` LOC across 49 files), compile with `lake build --wfail`, contain zero `sorry`s and zero custom axioms, and are replayed by the standalone `leanchecker` kernel verifier (`lean/kv-rust/verify.sh`).

### What IS formally proved in Lean

1. **End-to-end single-store simulation and transaction-view opacity (`OpaqueModel.lean`, `Simulation.lean::initialized_run_matches`, `Simulation.lean::initialized_run_preserves_opaque_view`)**:
   - Proves a step-by-step forward simulation from the Aeneas-extracted `ccf_kv::engine::Store::execute` to `KvRust.OpaqueModel`, an opacity-hardened refinement of `Kv.Model` in `lean/kv/Kv/Model/Transitions.lean`.
   - Every single-store property already proved on `Kv.Model` in `lean/kv/Kv/Properties.lean` transfers to all in-bounds executions of the extracted Rust core: read-your-writes, atomic publication, snapshot/branch/segment serializability, OCC validation (point and whole-map), durable-cut rollback, stale-term rejection, discarded-lineage rejection, and compaction semantics.
   - Additionally enforces and proves universal transaction-view opacity (`Kv.Properties.OpaqueView` from `microsoft/CCF#8795`) at every prefix of every in-bounds execution (`initialized_run_preserves_opaque_view`), while proving step-for-step agreement with upstream `Kv.Model` on every non-stale-rollback transition (`execute_matches_upstream_when_non_stale`) and proving that `#8795`'s rollback counterexample returns `Unavailable` (`opacity_witness_returns_unavailable`).
2. **Data-structure and reclamation invariants (`Radix.lean`, `RadixBatch.lean`, `RadixLiveness.lean`, `RetireQueue.lean`, `RadixSingleReclaim.lean`, `BranchLog.lean`, `IndexedHistory.lean`, `RetainedCuts.lean`)**:
   - Exact `u32` refcount accounting (`RefCountsExact`), zero dangling links (`SingleLiveness`), lockstep preservation of all pinned roots across `put`, `remove`, sorted batch build, `retire_budget`, `retire_scaled`, `shrink_if_sparse`, ring grow/shrink, and retained-metadata pruning.
3. **Adapter fast paths (`Detached.lean`)**:
   - Verifies the extracted `DetachedTx` operations, `Store::snapshot_and_acquire_readonly`, `Store::promote_detached_tx`, `Store::end_detached`, `Store::reserve_placeholder_ccf`, and the 256-byte stack-buffered `AddressIndex::get_bytes` against `AddressIndex::get`.
4. **Reserved-slot backfill linearizability (`Backfill.lean`)**:
   - Verifies `BranchLog::replace_active_at` and `Store::apply_backfill_ccf`: proves `IndexLiveness`, `BranchValid`, `HistoryIndexValid`, and end-to-end linearizability against `Kv.Model.publish` (`apply_backfill_ccf_linearizes`) under the `NoSilentRemove` condition, together with `silent_remove_counterexample` proving `NoSilentRemove` is necessary.
5. **Snapshot installation and ledger replay (`SnapshotInstall.lean`, `ReplayAndSnapshot.lean`)**:
   - Verifies sorted-batch merging and duplicate rejection (`sort_and_check_unique_batch`), `Store::install_snapshot` (single-frame reset, full queue drain, sparse shrink, preservation of external pins, early rejections), `Store::replay_indexed_ccf` (both empty-base sorted-batch fast path and fallback `append_replay`), provisional replacement replay (`Store::replay_ccf` when `version <= head`), and `Store::swap_recovery_maps` early guard rejections.
6. **Concurrency protocol, weak-memory model, and deadlock freedom (`ConcurrencyModel.lean`)**:
   - Verifies the Aeneas-extracted primitives `retain_root_raw`, `release_root_raw`, `pin_snapshot_stub`, and `unpin_snapshot_stub`.
   - Formalizes the `ShardedRwLock` + `HazardSlot` + `sync_hazards_locked` transition system (`ConcStep`/`ConcTrace`) and proves both **zero use-after-free & snapshot linearizability** (`conc_hazard_reads_linearizable_and_no_uaf`) and **complete quiescent no-leak pin drain** (`conc_quiescent_drain_complete`).
   - Formalizes an axiomatic RC11 Release-Acquire weak-memory model (`RAExecution`/`RAConsistent`) proving `ShardedRwLock` writer mutual exclusion, reader-writer data-race freedom across release sequences, and ARM64 `HazardTable` visibility (`hazard_table_visibility_arm64`).
   - Proves **lock-order deadlock freedom** (`ordered_lock_system_deadlock_free`) across `RustStore`'s 5-tier lexicographic `(tier, storeAddr)` lock hierarchy, including dual-store `swap_private_maps`.

### What is NOT formally proved in Lean (and how each gap is mitigated)

| Unproved boundary                                 | Why it is outside the Lean proof                                                                                      | Current mitigation                                                                                                                                                     |
| ------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Machine capacity bounds (`FitsTrace`)             | `Kv.Model` uses unbounded `Nat`/lists; Rust uses `usize`/`u32`/`u64` and finite slab indices                          | Overflow/exhaustion checks return `Error::Exhausted`; bounds are documented in `FitsTrace`                                                                             |
| Whole-map `Scan` & `Apply` list order             | Proved up to list permutation (`FrameOrderEq` / `OutputMatches`), not identical ordering                              | Exact order proved for `Get`, `Has`, `Previous`, `Size`, and byte-sorted `Range`                                                                                       |
| Rust `ccf-kv-ffi` atomic implementation           | Aeneas does not extract `std::sync::atomic`, `UnsafeCell`, or `extern "C"`                                            | `ConcurrencyModel.lean` protocol + RC11 proofs, Clang TSAN (`--cfg ccf_tsan`), 1,680-schedule exhaustive DFS test, 128-thread stress test                              |
| C++ `RustStore`, codecs, hooks, `ccf-app` bridge  | C++ code and `ccf-app` are outside Aeneas extraction                                                                  | 100+ shared contract tests, `kv_rust_interop_test`, Lean `kv-replay` trace validation, Clang `-Wthread-safety`, full-node TSAN, 25/25 e2e suites + `lts_compatibility` |
| `swap_recovery_maps` success branch               | Multi-store transfer is outside single-store `Kv.Model`; only early guard rejections are proved                       | Shared recovery contract tests, `kv_rust_interop_test`, and recovery e2e suites                                                                                        |
| `NoSilentRemove` on reserved backfill             | Assumption on callers of `next_txid()` / `ReservedTx` (proved necessary by counterexample)                            | In CCF, reserved slots only write disjoint internal signature tables                                                                                                   |
| Allocation failure (OOM) & OS scheduling fairness | Rust `Vec` OOM aborts; `deadlock_free` is proved on `Kv.Model` and lock-order acyclicity, not OS scheduler starvation | Standard CCF process model; bounded ring buffers, scaled retirement, and sparse slab shrink                                                                            |

## 5. Honest Assessment of Functional Equivalence

At the CCF application, node, and wire-protocol levels, the Rust KV engine is **functionally equivalent as a drop-in replacement** for the C++ KV engine:

- **Wire & storage compatibility**: Ledger entries and snapshots produced by Rust KV and C++ KV are mutually readable in both directions, verified by `kv_rust_interop_test` and the full `lts_compatibility` e2e suite against released C++ CCF versions.
- **Full-node & API parity**: All public headers under `include/ccf/kv/` are unchanged.
  Under `-DUSE_RUST_KV=ON`, all 66/66 unit tests, `cft_scenario_test`, 25/25 e2e tests and suites (including governance, code update, JS/modules, programmability, reconfiguration, snapshot recovery, `e2e_basic_rust`, and `lts_compatibility`), full-node TSAN (`kv_test`, `cft_test`, `historical_queries_test`, `snapshot_test`, `frontend_test`, `node_frontend_test`, `retry_on_compacted_version_conflict_test`, `e2e_logging`, `e2e_basic_rust`), and `test_install.sh` pass.

However, there are **seven real, observable differences and caveats** worth keeping in mind:

1. **Transaction-view opacity across rollback (`microsoft/CCF#8795`)**: Rust KV stamps every `Frame` and `Snapshot` with a monotonic frame `identity` and rejects lazy map acquisition (`CompactedVersionConflict` / `Output::Unavailable`) if a rollback discarded or replaced the transaction's captured snapshot frame.
   Upstream C++ KV instead clamps lazy map acquisition to the surviving head or a replacement frame at the same version, which violates `Kv.Properties.OpaqueView` (`transaction_view_opacity_counterexample`); CCF's request frontend already retries `CompactedVersionConflict` automatically.
2. **Map iteration order (`foreach`, `foreach_key`, `foreach_value`)**: C++ CHAMP iterates keys in hash-bucket order; Rust KV iterates keys in ascending byte order.
   CCF's KV API never guaranteed a specific `foreach` order (`range` is byte-ordered in both), but any test or app that implicitly relied on CHAMP's iteration order can observe a different order (for example, `tests/programmability.py` had to sort returned module lists before comparing).
3. **Internal C++ `AbstractMap` virtuals**: `RustStore::get_map`, `get_map_unsafe`, and `add_dynamic_map` throw `std::logic_error` because Rust KV does not materialize per-map C++ `untyped::Map` objects.
   No production node code or public `include/ccf/kv/` API calls these methods; only legacy C++-specific unit tests (`FakeMap` / `add_dynamic_map` error tests and raw C++ `Map::Snapshot` codec tests) depended on them.
4. **Pre-application stale-term classification and exception messages**: Rust KV rejects stale-term commits before local publication (`FAIL_NO_REPLICATE`), and a few internal `std::logic_error` exception strings differ slightly from C++ KV.
5. **Live-store `map_deltas` trimming**: For maps without a registered `global_hook` on a live store, `RustStore` retains only the latest committed delta rather than every intermediate uncompacted delta.
   Hooked maps and historical stores preserve every version's delta, matching C++ behavior for global hooks and historical `TxDiff`.
6. **Memory release dynamics under pathological key lifetimes**: Peak RSS under sustained churn is substantially lower than C++ (`~12.3 MB` in `pinned-churn 65536`), and `compact`/`rollback`/`install_snapshot` drain and shrink sparse trailing slabs.
   However, because slab shrinkage never relocates live indices, a workload that spikes to millions of keys, keeps one newly allocated high-index key forever, and deletes everything else will keep the slab backing array allocated (with free slots reusable by future writes) until that high-index key is rewritten or deleted.
7. **Remaining CI-only environment checks**: Local validation on non-root x86_64 Linux could not run `partitions` (needs `CAP_NET_ADMIN` / `iptables`), ARM64 (`aarch64`) hardware concurrency tests, `scripts/clang-tidier.py` (`clang-query` not installed; checked by scan), or RPM `cpack` generation (`rpmbuild` not installed).
   Those checks remain to be confirmed in GitHub Actions CI before switching the default or retiring C++ KV.
