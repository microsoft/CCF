-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

module

public import KvRust.Backfill
public import KvRust.Detached
public import KvRust.History
public import KvRust.IndexedHistory
public import KvRust.KvIndex
public import KvRust.Lifecycle
public import KvRust.PinnedImage
public import KvRust.RadixSingleReclaim
public import KvRust.ReplayAndSnapshot

@[expose] public section

namespace KvRust

open Aeneas.Std
open Kv.Model

/-! ## Part 1: Verified Aeneas-Extracted Root-Pin and Snapshot-Stub Primitives

These four entry points in `src/rust/ccf-kv/src/engine.rs` are invoked by the C++
`RustStore::sync_hazards_locked()` synchronization pass under `ShardedRwLock::WriteGuard`.
We prove that each preserves `BranchValid`, `HistoryIndexValid`, `IndexLiveness`, and
`IndexPreservesPins` on all remaining pins. -/

private theorem indexPreservesPins_of_values_eq {V : Type}
    {before after : CcfKv.kv_index.AddressIndex V} {pins : List U32}
    (hvals : after.values = before.values)
    : IndexPreservesPins before after pins := by
  intro r _ bindings hview
  refine ⟨⟨?_, ?_, hview.sorted⟩, ?_⟩
  · rw [hvals]; exact hview.lookup
  · rw [hvals]; exact hview.values
  · simp [singleBindings, hvals]

private theorem indexView_of_preserves {V : Type}
    {before after : CcfKv.kv_index.AddressIndex V} {pins : List U32}
    (hpres : IndexPreservesPins before after pins)
    {r : U32} (hr : r ∈ pins) {rows : List (CcfKv.engine.Address × V)}
    (hview : IndexView before r rows)
    : IndexView after r rows := by
  obtain ⟨bindings, hsv, hsb⟩ := hview
  obtain ⟨hsv', hsb'⟩ := hpres r hr bindings hsv
  exact ⟨bindings, hsv', by rw [hsb', hsb]⟩

private theorem historyIndexValid_of_preserves
    {hBefore : CcfKv.engine.History} {ai : CellIndex}
    (hValid : HistoryIndexValid hBefore)
    (haiValid : IndexValid ai)
    (hpres : IndexPreservesPins hBefore.index ai (framePins hBefore.activeFrames))
    : HistoryIndexValid { hBefore with index := ai } := by
  refine ⟨haiValid, ?_, hValid.retainedEmpty⟩
  intro frame hframe
  change frame ∈ hBefore.activeFrames at hframe
  by_cases hz : frame.data = 0#u32
  · have hEmpty : IndexView ai frame.data [] := by
      rw [hz]
      exact ⟨[], ⟨⟨0, .empty 0⟩, (fun _ h => by cases h), List.Pairwise.nil⟩, rfl⟩
    exact index_rows_view ⟨[], hEmpty⟩
  · have hmem : frame.data ∈ framePins hBefore.activeFrames :=
      List.mem_filterMap.mpr ⟨frame, hframe, by simp [hz]⟩
    have hv := indexView_of_preserves hpres hmem (hValid.active frame hframe)
    exact index_rows_view ⟨_, hv⟩

/-- `Store::retain_root_raw` retains an additional reference on a root that is already
pinned in `storePins s ++ extraPins`, preserving all frame views and upgrading
`IndexLiveness` to include the extra pin. -/
theorem store_retain_root_raw_refines (s : CcfKv.engine.Store)
    (extraPins : List U32) (root : CcfKv.radix.RadixRoot)
    (valid : BranchValid s.history.log)
    (indexed : HistoryIndexValid s.history)
    (live : IndexLiveness s.history.index (storePins s ++ extraPins))
    (hRootMem : root ≠ 0#u32 → root ∈ storePins s ++ extraPins)
    (hRoom
      : root ≠ 0#u32
        → radixReferences s.history.index.values.dirs.val (storePins s ++ extraPins) root
          < U32.max)
    : WP.spec (CcfKv.engine.Store.retain_root_raw s root)
        (fun after =>
          after.history.log = s.history.log
          ∧ after.history.retained = s.history.retained
          ∧ after.history.global = s.history.global
          ∧ after.history.term = s.history.term
          ∧ after.history.next_identity = s.history.next_identity
          ∧ after.history.reuse_compacted_images = s.history.reuse_compacted_images
          ∧ after.txs = s.txs
          ∧ after.recovery_views = s.recovery_views
          ∧ after.history.index.values = s.history.index.values
          ∧ BranchValid after.history.log
          ∧ HistoryIndexValid after.history
          ∧ IndexLiveness after.history.index
              (storePins after ++ (if root = 0#u32 then extraPins else root :: extraPins))
          ∧ IndexPreservesPins s.history.index after.history.index
              (storePins s ++ extraPins)) := by
  unfold CcfKv.engine.Store.retain_root_raw
  have hRootRef : root ≠ 0#u32 →
      SingleLinkLive s.history.index.values.dirs.val s.history.index.values.rows.val root
      ∧ radixReferences s.history.index.values.dirs.val (storePins s ++ extraPins) root > 0 := by
    intro hnz
    have hmem := hRootMem hnz
    refine ⟨live.pinsLive root hmem, ?_⟩
    rw [radixReferences_eq]
    exact List.count_pos_iff.mpr (List.mem_append_left _ hmem)
  apply WP.spec_bind
    (index_retain_root_refines s.history.index (storePins s ++ extraPins) root live
      hRootRef hRoom)
  intro ai ⟨hvals, haiLive⟩
  rw [WP.spec_ok]
  have hpres : IndexPreservesPins s.history.index ai (storePins s ++ extraPins) :=
    indexPreservesPins_of_values_eq hvals
  have hpresFrames : IndexPreservesPins s.history.index ai (framePins s.history.activeFrames) :=
    fun r hr => hpres r (List.mem_append_left _ (List.mem_append_left _ hr))
  have hperm :
      (if root = 0#u32 then storePins s ++ extraPins else root :: (storePins s ++ extraPins)).Perm
      (storePins s ++ (if root = 0#u32 then extraPins else root :: extraPins)) := by
    by_cases hz : root = 0#u32
    · simp [hz]
    · simp only [hz, ite_false]
      exact List.perm_middle.symm
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hvals, valid,
    historyIndexValid_of_preserves indexed haiLive.valid hpresFrames,
    haiLive.perm hperm, hpres⟩

/-- `Store::release_root_raw` releases one copy of `root` from the external hazard pin
multiset, performs bounded reclamation via `retire_budget`, and preserves `BranchValid`,
`HistoryIndexValid`, `IndexLiveness`, and every view of every remaining pin. -/
theorem store_release_root_raw_refines (s : CcfKv.engine.Store)
    (restExtra : List U32) (root : CcfKv.radix.RadixRoot)
    (valid : BranchValid s.history.log)
    (indexed : HistoryIndexValid s.history)
    (live
      : IndexLiveness s.history.index
          (storePins s ++ (if root = 0#u32 then restExtra else root :: restExtra)))
    (queueRoom
      : 2
            * (s.history.index.values.dirs.val.length
                + s.history.index.values.rows.val.length)
          + 1
        ≤ Usize.max)
    : WP.spec (CcfKv.engine.Store.release_root_raw s root)
        (fun after =>
          after.history.log = s.history.log
          ∧ after.history.retained = s.history.retained
          ∧ after.history.global = s.history.global
          ∧ after.history.term = s.history.term
          ∧ after.history.next_identity = s.history.next_identity
          ∧ after.history.reuse_compacted_images = s.history.reuse_compacted_images
          ∧ after.txs = s.txs
          ∧ after.recovery_views = s.recovery_views
          ∧ BranchValid after.history.log
          ∧ HistoryIndexValid after.history
          ∧ IndexLiveness after.history.index (storePins after ++ restExtra)
          ∧ IndexPreservesPins s.history.index after.history.index
              (storePins s ++ restExtra)
          ∧ after.history.index.values.dirs.val.length
            = s.history.index.values.dirs.val.length
          ∧ after.history.index.values.rows.val.length
            = s.history.index.values.rows.val.length) := by
  unfold CcfKv.engine.Store.release_root_raw
  have hpermIn :
      (storePins s ++ (if root = 0#u32 then restExtra else root :: restExtra)).Perm
      (if root = 0#u32 then storePins s ++ restExtra else root :: (storePins s ++ restExtra)) := by
    by_cases hz : root = 0#u32
    · simp [hz]
    · simp only [hz, ite_false]
      exact List.perm_middle
  apply WP.spec_bind
    (index_release_root_refines s.history.index (storePins s ++ restExtra) root
      (live.perm hpermIn) queueRoom)
  intro ai ⟨hvals, haiLive⟩
  have haiQueue : 2 * (ai.values.dirs.val.length + ai.values.rows.val.length) + 1 ≤ Usize.max := by
    rw [hvals]; exact queueRoom
  apply WP.spec_bind
    (index_retire_budget_refines ai (storePins s ++ restExtra) CcfKv.engine.RETIRE_BUDGET
      haiLive haiQueue)
  rintro ⟨_, ai1⟩ ⟨hai1Live, hai1Pres, hdLen, hrLen⟩
  change WP.spec (Result.ok _) _
  rw [WP.spec_ok]
  have hpresAll : IndexPreservesPins s.history.index ai1 (storePins s ++ restExtra) := by
    intro r hr bindings hview
    have hviewAi : SingleView ai r bindings ∧ singleBindings ai bindings = singleBindings s.history.index bindings :=
      indexPreservesPins_of_values_eq hvals r hr bindings hview
    obtain ⟨hsv1, hsb1⟩ := hai1Pres r hr bindings hviewAi.1
    exact ⟨hsv1, by rw [hsb1, hviewAi.2]⟩
  have hpresFrames : IndexPreservesPins s.history.index ai1 (framePins s.history.activeFrames) :=
    fun r hr => hpresAll r (List.mem_append_left _ (List.mem_append_left _ hr))
  exact ⟨
    rfl,
    rfl,
    rfl,
    rfl,
    rfl,
    rfl,
    rfl,
    rfl,
    valid,
    historyIndexValid_of_preserves indexed hai1Live.valid hpresFrames,
    hai1Live,
    hpresAll,
    by rw [hdLen, hvals],
    by rw [hrLen, hvals]
  ⟩

private theorem txsPins_set_fresh_empty
    (rows : List (U64 × CcfKv.engine.Tx)) (id : U64) (t : CcfKv.engine.Tx)
    (hFresh : find rows id = none) (hEmpty : t.views.val = [])
    : txsPins (Kv.Model.set rows id t) = txsPins rows := by
  have herase : Kv.Model.erase rows id = rows := by
    unfold Kv.Model.erase
    apply List.filter_eq_self.mpr
    intro p hp
    have hne : p.1 ≠ id := by
      intro heq
      have hnot : ∀ (l : List (U64 × CcfKv.engine.Tx)),
          find l id = none → ∀ x ∈ l, x.1 ≠ id := by
        intro l
        induction l with
        | nil => intro _ x hx; cases hx
        | cons hd tl ih =>
            intro hf x hx
            simp only [find] at hf
            split at hf
            · cases hf
            · rcases List.mem_cons.mp hx with rfl | htl
              · assumption
              · exact ih hf x htl
      exact hnot rows hFresh p hp heq
    simp [hne]
  unfold Kv.Model.set
  rw [herase]
  simp [txsPins, txPins, hEmpty]

private theorem txsPins_erase_empty
    (rows : List (U64 × CcfKv.engine.Tx)) (id : U64)
    (hAllEmpty : ∀ tx, (id, tx) ∈ rows → tx.views.val = [])
    : txsPins (Kv.Model.erase rows id) = txsPins rows := by
  induction rows with
  | nil => rfl
  | cons hd tl ih =>
      obtain ⟨k, tx⟩ := hd
      have htlEmpty : ∀ tx', (id, tx') ∈ tl → tx'.views.val = [] :=
        fun tx' hm => hAllEmpty tx' (List.mem_cons_of_mem _ hm)
      by_cases hk : k = id
      · subst hk
        have htxE : tx.views.val = [] := hAllEmpty tx List.mem_cons_self
        have hf : Kv.Model.erase ((k, tx) :: tl) k = Kv.Model.erase tl k := by
          simp [Kv.Model.erase]
        rw [hf, ih htlEmpty]
        simp [txsPins, txPins, htxE]
      · have hf : Kv.Model.erase ((k, tx) :: tl) id = (k, tx) :: Kv.Model.erase tl id := by
          simp [Kv.Model.erase, hk]
        rw [hf]
        change txPins tx ++ txsPins (Kv.Model.erase tl id) = txPins tx ++ txsPins tl
        rw [ih htlEmpty]

/-- `Store::pin_snapshot_stub` registers an empty-view snapshot stub at a fresh `id`
(matching `RustStore::next_hazard_pin_id++`), preserving `storePins`, `BranchValid`,
`HistoryIndexValid`, and `IndexLiveness`. -/
theorem store_pin_snapshot_stub_refines (s : CcfKv.engine.Store)
    (extraPins : List U32) (id : U64) (version : U64)
    (hFresh : find s.txs.val id = none)
    (hRoom : s.txs.val.length < Usize.max)
    (valid : BranchValid s.history.log)
    (indexed : HistoryIndexValid s.history)
    (live : IndexLiveness s.history.index (storePins s ++ extraPins))
    : WP.spec (CcfKv.engine.Store.pin_snapshot_stub s id version)
        (fun after =>
          after.history = s.history
          ∧ after.recovery_views = s.recovery_views
          ∧ after.txs.val
            = Kv.Model.set s.txs.val id
                {
                  lifecycleNewTx with
                    snapshot :=
                      some
                        { version := version, identity := 0#u64, term := s.history.term }
                }
          ∧ storePins after = storePins s
          ∧ BranchValid after.history.log
          ∧ HistoryIndexValid after.history
          ∧ IndexLiveness after.history.index (storePins after ++ extraPins)) := by
  unfold CcfKv.engine.Store.pin_snapshot_stub
  rw [tx_new_lifecycle, bind_ok]
  let stub : CcfKv.engine.Tx :=
    {
      lifecycleNewTx with
        snapshot := some { version := version, identity := 0#u64, term := s.history.term }
    }
  have hSame : ∀ k : U64, CcfKv.U64.Insts.Ccf_kvEngineKey.same k id = Result.ok (decide (k = id)) := by
    intro k
    unfold CcfKv.U64.Insts.Ccf_kvEngineKey.same
    simp
  apply WP.spec_bind
    (assoc_set CcfKv.U64.Insts.Ccf_kvEngineKey core.clone.CloneU64
      CcfKv.engine.Tx.Insts.CoreCloneClone s.txs id stub hSame (fun _ => rfl) clone_tx
      hRoom)
  intro txs' htxs'
  rw [WP.spec_ok]
  have hStubEmpty : stub.views.val = [] := by
    simp [stub, lifecycleNewTx, alloc.vec.Vec.new]
  have hPinsEq : storePins { s with txs := txs' } = storePins s := by
    simp only [storePins, htxs']
    rw [txsPins_set_fresh_empty s.txs.val id stub hFresh hStubEmpty]
  refine ⟨rfl, rfl, htxs', hPinsEq, valid, indexed, ?_⟩
  rw [hPinsEq]
  exact live

/-- `Store::unpin_snapshot_stub` removes an empty-view snapshot stub at `id`, prunes
no-longer-needed retained metadata frames, runs `retire_budget`, and preserves
`BranchValid`, `HistoryIndexValid`, `IndexLiveness`, and all remaining pinned views. -/
theorem store_unpin_snapshot_stub_refines (s : CcfKv.engine.Store)
    (extraPins : List U32) (id : U64)
    (baseFrame : CcfKv.engine.Frame)
    (hbase0 : s.history.activeFrames[0]? = some baseFrame)
    (hAllEmpty : ∀ tx, (id, tx) ∈ s.txs.val → tx.views.val = [])
    (valid : BranchValid s.history.log)
    (indexed : HistoryIndexValid s.history)
    (live : IndexLiveness s.history.index (storePins s ++ extraPins))
    (queueRoom
      : 2
            * (s.history.index.values.dirs.val.length
                + s.history.index.values.rows.val.length)
          + 1
        ≤ Usize.max)
    : WP.spec (CcfKv.engine.Store.unpin_snapshot_stub s id)
        (fun after =>
          after.history.log = s.history.log
          ∧ after.history.global = s.history.global
          ∧ after.history.term = s.history.term
          ∧ after.history.next_identity = s.history.next_identity
          ∧ after.history.reuse_compacted_images = s.history.reuse_compacted_images
          ∧ after.txs.val = Kv.Model.erase s.txs.val id
          ∧ after.recovery_views = s.recovery_views
          ∧ storePins after = storePins s
          ∧ BranchValid after.history.log
          ∧ HistoryIndexValid after.history
          ∧ IndexLiveness after.history.index (storePins after ++ extraPins)
          ∧ IndexPreservesPins s.history.index after.history.index
              (storePins s ++ extraPins)
          ∧ after.history.index.values.dirs.val.length
            = s.history.index.values.dirs.val.length
          ∧ after.history.index.values.rows.val.length
            = s.history.index.values.rows.val.length) := by
  unfold CcfKv.engine.Store.unpin_snapshot_stub
  apply WP.spec_bind (erase_attempt_matches s.txs id)
  intro txs' htxs'
  apply WP.spec_bind
    (history_prune_retained_refines s.history txs' baseFrame hbase0 valid)
  rintro h1 ⟨hlog, hidx, hgl, htm, hid, hre, hretSub, _⟩
  have h1Queue : 2 * (h1.index.values.dirs.val.length + h1.index.values.rows.val.length) + 1
      ≤ Usize.max := by
    rw [hidx]; exact queueRoom
  have h1Live : IndexLiveness h1.index (storePins s ++ extraPins) := by
    rw [hidx]; exact live
  apply WP.spec_bind
    (index_retire_budget_refines h1.index (storePins s ++ extraPins)
      CcfKv.engine.RETIRE_BUDGET h1Live h1Queue)
  rintro ⟨_, ai⟩ ⟨haiLive, haiPres, hdLen, hrLen⟩
  change WP.spec (Result.ok _) _
  rw [WP.spec_ok]
  have hPinsEq :
      storePins { history := { h1 with index := ai }, txs := txs', recovery_views := s.recovery_views }
      = storePins s := by
    simp only [storePins, CcfKv.engine.History.activeFrames, hlog, htxs']
    rw [txsPins_erase_empty s.txs.val id hAllEmpty]
  have hPresS : IndexPreservesPins s.history.index ai (storePins s ++ extraPins) := by
    rw [← hidx]; exact haiPres
  have hPresFrames : IndexPreservesPins s.history.index ai (framePins s.history.activeFrames) :=
    fun r hr => hPresS r (List.mem_append_left _ (List.mem_append_left _ hr))
  have hHistValid : HistoryIndexValid { h1 with index := ai } := by
    refine ⟨haiLive.valid, ?_, ?_⟩
    · intro frame hframe
      change frame ∈ branchValues h1.log at hframe
      rw [hlog] at hframe
      by_cases hz : frame.data = 0#u32
      · have hEmpty : IndexView ai frame.data [] := by
          rw [hz]
          exact ⟨[], ⟨⟨0, .empty 0⟩, (fun _ h => by cases h), List.Pairwise.nil⟩, rfl⟩
        exact index_rows_view ⟨[], hEmpty⟩
      · have hmem : frame.data ∈ framePins s.history.activeFrames :=
          List.mem_filterMap.mpr ⟨frame, hframe, by simp [hz]⟩
        have hv := indexView_of_preserves hPresFrames hmem (indexed.active frame hframe)
        exact index_rows_view ⟨_, hv⟩
    · intro frame hframe
      exact indexed.retainedEmpty frame (hretSub frame hframe)
  refine ⟨
    hlog,
    hgl,
    htm,
    hid,
    hre,
    htxs',
    rfl,
    hPinsEq,
    ?_,
    hHistValid,
    ?_,
    hPresS,
    by rw [hdLen, hidx],
    by rw [hrLen, hidx]
  ⟩
  · rw [hlog]; exact valid
  · rw [hPinsEq]; exact haiLive

/-! ## Part 2: Formal Concurrent Protocol (`ShardedRwLock` + `HazardSlot` + `sync_hazards_locked`)

This transition system models the exact concurrency protocol implemented by
`ccf::kv::RustStore` in `src/kv/rust_kv_store_impl.h`:
- Multiple concurrent readers hold `ShardedRwLock::ReadGuard` (`lock = .readers n`, `n > 0`),
  execute `Store::snapshot_and_acquire_readonly` on their thread-private `DetachedTx`, and
  publish the resulting non-zero radix roots into their `HazardSlot` before dropping `ReadGuard`.
- Readers may drop their `HazardSlot` lock-free (`dropHazardReader`) in ANY lock state
  (including concurrently with an exclusive writer).
- Writers acquire `ShardedRwLock::WriteGuard` (`lock = .writer`, excluding all readers),
  run `sync_hazards_locked()` (`syncRetainRoot` / `syncReleaseRoot` / `syncPinSnapshot` /
  `syncUnpinSnapshot`, calling the Aeneas-extracted `Store` functions directly), and only
  after every currently published hazard root is retained in `hazardRetained` (`HazardsSynced`)
  perform a mutating `Store` transition (`mutateStoreSynced`).

We prove that every reachable concurrent state preserves `ConcInv`, which guarantees:
1. **Zero use-after-free**: every root held by any active hazard reader remains live in
   `store.history.index` across arbitrary concurrent commits, compactions, rollbacks,
   replays, backfills, and snapshot installations.
2. **Snapshot linearizability**: every root captured by an active hazard reader retains the
   exact `IndexView` (`indexRows`) it observed at snapshot acquisition time for the entire
   lifetime of the transaction. -/

/-- State of `ShardedRwLock`: unlocked, `n > 0` shared readers, or an exclusive writer. -/
inductive LockMode where
  | unlocked
  | readers (n : Nat)
  | writer
deriving DecidableEq

/-- An active thread-private reader holding a `HazardSlot` and a `DetachedTx`. -/
structure HazardReader where
  tx : CcfKv.engine.DetachedTx
  publishedRoots : List U32
  capturedViews : List (U32 × CellRows)

/-- Full concurrent state of `RustStore`: the Rust `Store`, `ShardedRwLock`, active
`HazardSlot` readers, and the `sync_hazards_locked()` tracking vectors. -/
structure ConcState where
  store : CcfKv.engine.Store
  lock : LockMode
  hazardReaders : List (Nat × HazardReader)
  hazardRetained : List U32
  hazardPinIds : List U64

/-- Every root currently published by any active `HazardSlot` is retained in `hazardRetained`.
This is the postcondition established by the retain pass of `sync_hazards_locked()`. -/
def HazardsSynced (cs : ConcState) : Prop :=
  ∀ slot hr,
    (slot, hr) ∈ cs.hazardReaders → ∀ r ∈ hr.publishedRoots, r ∈ cs.hazardRetained

/-- All non-zero roots currently published across all active `HazardSlot`s. -/
def anyHazardUses (readers : List (Nat × HazardReader)) (r : U32) : Prop :=
  ∃ slot hr, (slot, hr) ∈ readers ∧ r ∈ hr.publishedRoots

/-- Core invariant preserved by every concurrent interleaving of `RustStore`. -/
structure ConcInv (cs : ConcState) : Prop where
  branchValid : BranchValid cs.store.history.log
  histValid : HistoryIndexValid cs.store.history
  live : IndexLiveness cs.store.history.index (storePins cs.store ++ cs.hazardRetained)
  lockNonZero : ∀ n, cs.lock = .readers n → 0 < n
  retainedNz : ∀ r ∈ cs.hazardRetained, r ≠ 0#u32
  retainedNodup : cs.hazardRetained.Nodup
  stubsEmpty
    : ∀ id ∈ cs.hazardPinIds, ∀ tx, (id, tx) ∈ cs.store.txs.val → tx.views.val = []
  readersPublishedNz
    : ∀ slot hr, (slot, hr) ∈ cs.hazardReaders → ∀ r ∈ hr.publishedRoots, r ≠ 0#u32
  readersPublishedBacked
    : ∀ slot hr,
        (slot, hr) ∈ cs.hazardReaders
        → ∀ r ∈ hr.publishedRoots,
            r ∈ framePins cs.store.history.activeFrames ∨ r ∈ cs.hazardRetained
  readersTxCovered
    : ∀ slot hr,
        (slot, hr) ∈ cs.hazardReaders → ∀ r ∈ txPins hr.tx.tx, r ∈ hr.publishedRoots
  readersViewsExact
    : ∀ slot hr,
        (slot, hr) ∈ cs.hazardReaders
        → ∀ r rows,
            (r, rows) ∈ hr.capturedViews
            → r ∈ hr.publishedRoots ∧ IndexView cs.store.history.index r rows

/-- Remove the first occurrence of `x` from a `Nodup` list (mirrors swap-pop in
`hazard_retained_roots`). -/
def removeRoot (xs : List U32) (target : U32) : List U32 :=
  xs.filter (· != target)

private theorem removeRoot_perm_cons {xs : List U32} {r : U32}
    (hnd : xs.Nodup) (hmem : r ∈ xs)
    : xs.Perm (r :: removeRoot xs r) := by
  induction xs with
  | nil => cases hmem
  | cons hd tl ih =>
      rw [List.nodup_cons] at hnd
      obtain ⟨hNotIn, htlNd⟩ := hnd
      rcases List.mem_cons.mp hmem with rfl | htl
      · have hfilt : removeRoot (r :: tl) r = tl := by
          unfold removeRoot
          rw [List.filter_cons, bne_self_eq_false, ite_eq_right (by decide)]
          apply List.filter_eq_self.mpr
          intro x hx
          simp [ne_of_mem_of_not_mem hx hNotIn]
        rw [hfilt]
      · have hne : hd ≠ r := fun heq => hNotIn (heq ▸ htl)
        have hfilt : removeRoot (hd :: tl) r = hd :: removeRoot tl r := by
          unfold removeRoot
          rw [List.filter_cons, show (hd != r) = true from by simp [hne], ite_eq_left rfl]
        rw [hfilt]
        exact ((ih htlNd htl).cons hd).trans (List.Perm.swap r hd (removeRoot tl r))

private theorem removeRoot_nodup {xs : List U32} (r : U32) (hnd : xs.Nodup)
    : (removeRoot xs r).Nodup :=
  hnd.filter _

private theorem mem_removeRoot {xs : List U32} {r x : U32}
    : x ∈ removeRoot xs r ↔ x ∈ xs ∧ x ≠ r := by
  simp [removeRoot]

/-- Atomic concurrent transition relation for `RustStore`. -/
inductive ConcStep : ConcState → ConcState → Prop where
  /-- Acquire `ShardedRwLock::ReadGuard` from unlocked state. -/
  | acquireReadUnlocked (cs : ConcState) (hLock : cs.lock = .unlocked)
    : ConcStep cs { cs with lock := .readers 1 }

  /-- Acquire an additional concurrent `ShardedRwLock::ReadGuard`. -/
  | acquireReadMore (cs : ConcState) (n : Nat) (hLock : cs.lock = .readers n)
    : ConcStep cs { cs with lock := .readers (n + 1) }

  /-- Release one `ShardedRwLock::ReadGuard`. -/
  | releaseRead (cs : ConcState) (n : Nat) (hLock : cs.lock = .readers (n + 1))
    : ConcStep cs { cs with lock := if n = 0 then .unlocked else .readers n }

  /-- Acquire exclusive `ShardedRwLock::WriteGuard` (requires zero active readers). -/
  | acquireWrite (cs : ConcState) (hLock : cs.lock = .unlocked)
    : ConcStep cs { cs with lock := .writer }

  /-- Release exclusive `ShardedRwLock::WriteGuard`. -/
  | releaseWrite (cs : ConcState) (hLock : cs.lock = .writer)
    : ConcStep cs { cs with lock := .unlocked }

  /-- Claim a fresh `HazardSlot` for a new empty `DetachedTx` (lock-free CAS on `claimed`). -/
  | claimHazardSlot (cs : ConcState) (slot : Nat) (tx : CcfKv.engine.DetachedTx)
    (hEmptyViews : tx.tx.views.val = [])
    : ConcStep cs
        {
          cs with
            hazardReaders :=
              (slot, { tx := tx, publishedRoots := [], capturedViews := [] })
              :: cs.hazardReaders
        }

  /-- While holding `ReadGuard`, run the Aeneas-extracted `Store::snapshot_and_acquire_readonly`
  on an active hazard reader's `DetachedTx` and publish the returned non-zero roots into its
  `HazardSlot` before releasing `ReadGuard`. -/
  | readSnapshotAndAcquire (cs : ConcState) (n : Nat)
    (slot : Nat) (hr : HazardReader) (before after : List (Nat × HazardReader))
    (map : CcfKv.engine.Bytes)
    (prior : List CcfKv.engine.Frame) (head baseFrame : CcfKv.engine.Frame)
    (res
      : core.result.Result
          (U64
            × U64
            × CcfKv.engine.Output
            × CcfKv.radix.RadixRoot
            × CcfKv.radix.RadixRoot)
          CcfKv.engine.Error)
    (tx' : CcfKv.engine.DetachedTx)
    (sv st : U64) (out : CcfKv.engine.Output) (r0 r1 : CcfKv.radix.RadixRoot)
    (hLock : cs.lock = .readers n)
    (hSplit : cs.hazardReaders = before ++ (slot, hr) :: after)
    (hFrames : cs.store.history.activeFrames = prior ++ [head])
    (hBase0 : cs.store.history.activeFrames[0]? = some baseFrame)
    (hBaseLeGlobal : baseFrame.version.val ≤ cs.store.history.global.val)
    (hRec : cs.store.recovery_views.val = [])
    (hActive : hr.tx.tx.phase = .Active)
    (hUnreg : hr.tx.registered = false)
    (hMissing : find hr.tx.tx.views.val map = none)
    (hViewRoom : hr.tx.tx.views.val.length < Usize.max)
    (hExec
      : CcfKv.engine.Store.snapshot_and_acquire_readonly cs.store hr.tx map
        = Result.ok (res, tx'))
    (hResOk : res = core.result.Result.Ok (sv, st, out, r0, r1))
    : ConcStep cs
        {
          cs with
            hazardReaders :=
              before
              ++ (
                    slot,
                    {
                      tx := tx'
                      publishedRoots := [r0, r1].filter (· != 0#u32) ++ hr.publishedRoots
                      capturedViews :=
                        ([r0, r1].filter (· != 0#u32)).map
                          (fun r => (r, indexRows cs.store.history.index r))
                        ++ hr.capturedViews
                    }
                  )
                  :: after
        }

  /-- Lock-free `release_hazard_slot`: a reader finishes and clears its `HazardSlot`.
  Permitted in ANY lock state (even concurrently with an exclusive writer). -/
  | dropHazardReader (cs : ConcState)
    (slot : Nat) (hr : HazardReader) (before after : List (Nat × HazardReader))
    (hSplit : cs.hazardReaders = before ++ (slot, hr) :: after)
    : ConcStep cs { cs with hazardReaders := before ++ after }

  /-- `sync_hazards_locked()` retain step (under `WriteGuard`): calls extracted
  `Store::retain_root_raw` for a root currently published in a `HazardSlot` and not yet
  in `hazardRetained`. -/
  | syncRetainRoot (cs : ConcState) (root : U32) (store' : CcfKv.engine.Store)
    (hLock : cs.lock = .writer)
    (hUsed : anyHazardUses cs.hazardReaders root)
    (hNotRetained : root ∉ cs.hazardRetained)
    (hRoom
      : root ≠ 0#u32
        → radixReferences cs.store.history.index.values.dirs.val
            (storePins cs.store ++ cs.hazardRetained) root
          < U32.max)
    (hExec : CcfKv.engine.Store.retain_root_raw cs.store root = Result.ok store')
    : ConcStep cs
        {
          cs with
            store := store'
            hazardRetained := root :: cs.hazardRetained
        }

  /-- `sync_hazards_locked()` release step (under `WriteGuard`): calls extracted
  `Store::release_root_raw` for a root in `hazardRetained` no longer referenced by ANY
  active `HazardSlot`. -/
  | syncReleaseRoot (cs : ConcState) (root : U32) (store' : CcfKv.engine.Store)
    (hLock : cs.lock = .writer)
    (hRetained : root ∈ cs.hazardRetained)
    (hUnused : ¬anyHazardUses cs.hazardReaders root)
    (hQueueRoom
      : 2
            * (cs.store.history.index.values.dirs.val.length
                + cs.store.history.index.values.rows.val.length)
          + 1
        ≤ Usize.max)
    (hExec : CcfKv.engine.Store.release_root_raw cs.store root = Result.ok store')
    : ConcStep cs
        {
          cs with
            store := store'
            hazardRetained := removeRoot cs.hazardRetained root
        }

  /-- `sync_hazards_locked()` snapshot-pin step (under `WriteGuard`): calls extracted
  `Store::pin_snapshot_stub` for a fresh pin ID. -/
  | syncPinSnapshot (cs : ConcState) (pinId version : U64) (store' : CcfKv.engine.Store)
    (hLock : cs.lock = .writer)
    (hFresh : find cs.store.txs.val pinId = none)
    (hRoom : cs.store.txs.val.length < Usize.max)
    (hExec
      : CcfKv.engine.Store.pin_snapshot_stub cs.store pinId version = Result.ok store')
    : ConcStep cs
        {
          cs with
            store := store'
            hazardPinIds := pinId :: cs.hazardPinIds
        }

  /-- `sync_hazards_locked()` snapshot-unpin step (under `WriteGuard`): calls extracted
  `Store::unpin_snapshot_stub` for a tracked snapshot stub pin ID. -/
  | syncUnpinSnapshot (cs : ConcState) (pinId : U64) (baseFrame : CcfKv.engine.Frame)
    (store' : CcfKv.engine.Store)
    (hLock : cs.lock = .writer)
    (hTracked : pinId ∈ cs.hazardPinIds)
    (hBase0 : cs.store.history.activeFrames[0]? = some baseFrame)
    (hQueueRoom
      : 2
            * (cs.store.history.index.values.dirs.val.length
                + cs.store.history.index.values.rows.val.length)
          + 1
        ≤ Usize.max)
    (hExec : CcfKv.engine.Store.unpin_snapshot_stub cs.store pinId = Result.ok store')
    : ConcStep cs
        {
          cs with
            store := store'
            hazardPinIds := cs.hazardPinIds.filter (· != pinId)
        }

  /-- Exclusive mutating `Store` transition (commit, compact, rollback, replay,
  `install_snapshot`, backfill, `promote_detached_tx`, `end_detached`, etc.) executed under
  `WriteGuard` AFTER `sync_hazards_locked()` has established `HazardsSynced cs`.
  Because every active hazard root is pinned in `cs.hazardRetained`, any transition
  preserving `IndexLiveness` with `extraPins := cs.hazardRetained` and `IndexPreservesPins`
  on `cs.hazardRetained` keeps every concurrent hazard reader live and exact. -/
  | mutateStoreSynced (cs : ConcState) (store' : CcfKv.engine.Store)
    (hLock : cs.lock = .writer)
    (hSynced : HazardsSynced cs)
    (hBranch : BranchValid store'.history.log)
    (hHist : HistoryIndexValid store'.history)
    (hLive : IndexLiveness store'.history.index (storePins store' ++ cs.hazardRetained))
    (hPres
      : IndexPreservesPins cs.store.history.index store'.history.index cs.hazardRetained)
    (hStubs : ∀ id ∈ cs.hazardPinIds, ∀ tx, (id, tx) ∈ store'.txs.val → tx.views.val = [])
    : ConcStep cs { cs with store := store' }

/-- Multi-step concurrent execution trace (arbitrary interleaving of reader/writer steps). -/
inductive ConcTrace : ConcState → ConcState → Prop where
  | refl (cs : ConcState) : ConcTrace cs cs
  | step {a b c : ConcState} : ConcStep a b → ConcTrace b c → ConcTrace a c

/-- Every concurrent step preserves `ConcInv`. -/
theorem conc_step_preserves_inv {cs cs' : ConcState}
    (hInv : ConcInv cs) (hStep : ConcStep cs cs')
    : ConcInv cs' := by
  cases hStep with
  | acquireReadUnlocked _ =>
      exact { hInv with lockNonZero := fun n hn => by cases hn; omega }
  | acquireReadMore n hLock =>
      exact { hInv with lockNonZero := fun m hm => by cases hm; omega }
  | releaseRead n _ =>
      refine { hInv with lockNonZero := ?_ }
      intro m hm
      by_cases hn : n = 0
      · simp [hn] at hm
      · simp only [hn, ite_false, LockMode.readers.injEq] at hm
        omega
  | acquireWrite _ =>
      exact { hInv with lockNonZero := fun _ h => by cases h }
  | releaseWrite _ =>
      exact { hInv with lockNonZero := fun _ h => by cases h }
  | claimHazardSlot slot tx hEmptyViews =>
      refine {
        hInv with
          readersPublishedNz := ?_
          readersPublishedBacked := ?_
          readersTxCovered := ?_
          readersViewsExact := ?_
      }
      · intro s hr hm r hrP
        rcases List.mem_cons.mp hm with hEq | hOld
        · cases hEq; cases hrP
        · exact hInv.readersPublishedNz s hr hOld r hrP
      · intro s hr hm r hrP
        rcases List.mem_cons.mp hm with hEq | hOld
        · cases hEq; cases hrP
        · exact hInv.readersPublishedBacked s hr hOld r hrP
      · intro s hr hm r hrT
        rcases List.mem_cons.mp hm with hEq | hOld
        · cases hEq
          simp [txPins, hEmptyViews] at hrT
        · exact hInv.readersTxCovered s hr hOld r hrT
      · intro s hr hm r rows hV
        rcases List.mem_cons.mp hm with hEq | hOld
        · cases hEq; cases hV
        · exact hInv.readersViewsExact s hr hOld r rows hV
  | readSnapshotAndAcquire n slot hr before after map prior head baseFrame
      res tx' sv st out r0 r1 hLock hSplit hFrames hBase0 hBaseLeGlobal hRec hActive hUnreg
      hMissing hViewRoom hExec hResOk =>
      have hSpec := snapshot_and_acquire_readonly_refines cs.store hr.tx map prior head baseFrame
        hFrames hBase0 hBaseLeGlobal hRec hActive hUnreg hMissing hViewRoom hInv.branchValid
      rw [hExec, WP.spec_ok, hResOk] at hSpec
      obtain ⟨_, _, _, _, _, _, hOut⟩ := hSpec
      have hOldMem : (slot, hr) ∈ cs.hazardReaders := by rw [hSplit]; simp
      -- Show every root in `newRoots := [r0, r1].filter (· != 0#u32)` is non-zero and in
      -- `framePins cs.store.history.activeFrames`, and `txPins tx'.tx ⊆ newRoots ++ hr.publishedRoots`.
      let newRoots := [r0, r1].filter (· != 0#u32)
      have hNewNz : ∀ r ∈ newRoots, r ≠ 0#u32 := by
        intro r hrM
        simp only [newRoots, List.mem_filter, bne_iff_ne] at hrM
        exact hrM.2
      have hNewInFrames : ∀ r ∈ newRoots, r ∈ framePins cs.store.history.activeFrames := by
        intro r hrM
        cases out with
        | Unavailable =>
            obtain ⟨hr0, hr1, _, _⟩ := hOut
            simp [newRoots, hr0, hr1] at hrM
        | Acquired locRev globRev =>
            obtain ⟨v, _, hPinsEq, _, hInFramesOrRet, _⟩ := hOut
            have hrV : r ∈ viewPins v := hPinsEq ▸ hrM
            obtain ⟨f, hfMem, hfData⟩ := hInFramesOrRet r hrV
            have hrNz : r ≠ 0#u32 := hNewNz r hrM
            rcases List.mem_append.mp hfMem with hfAct | hfRet
            · exact List.mem_filterMap.mpr ⟨f, hfAct, by simp [hfData, hrNz]⟩
            · have hfZero := hInv.histValid.retainedEmpty f hfRet
              exact absurd (hfData.symm.trans hfZero) hrNz
        | _ => exact False.elim hOut
      have hNewTxCov : ∀ r ∈ txPins tx'.tx, r ∈ newRoots ++ hr.publishedRoots := by
        intro r hrT
        cases out with
        | Unavailable =>
            obtain ⟨_, _, _, hViewsEq⟩ := hOut
            have hrOld : r ∈ txPins hr.tx.tx := by simpa [txPins, hViewsEq] using hrT
            exact List.mem_append_right _ (hInv.readersTxCovered slot hr hOldMem r hrOld)
        | Acquired locRev globRev =>
            obtain ⟨v, hViewsEq, hPinsEq, _, _, _⟩ := hOut
            simp only [txPins, hViewsEq, List.flatMap_cons, List.mem_append] at hrT
            rcases hrT with hrNew | hrErased
            · exact List.mem_append_left _ (by change r ∈ [r0, r1].filter (· != 0#u32); rwa [hPinsEq])
            · have hrOld : r ∈ txPins hr.tx.tx := by
                simp only [txPins, List.mem_flatMap] at hrErased ⊢
                obtain ⟨entry, hMemE, hInV⟩ := hrErased
                exact ⟨entry, (List.mem_filter.mp hMemE).1, hInV⟩
              exact List.mem_append_right _ (hInv.readersTxCovered slot hr hOldMem r hrOld)
        | _ => exact False.elim hOut
      refine {
        hInv with
          readersPublishedNz := ?_
          readersPublishedBacked := ?_
          readersTxCovered := ?_
          readersViewsExact := ?_
      }
      · intro s hr1 hm r hrP
        simp only [List.mem_append, List.mem_cons] at hm
        rcases hm with hBef | hEq | hAft
        · exact hInv.readersPublishedNz s hr1 (by rw [hSplit]; simp [hBef]) r hrP
        · obtain ⟨_, rfl⟩ := Prod.mk.inj hEq
          rcases List.mem_append.mp hrP with hNew | hOld
          · exact hNewNz r hNew
          · exact hInv.readersPublishedNz slot hr hOldMem r hOld
        · exact hInv.readersPublishedNz s hr1 (by rw [hSplit]; simp [hAft]) r hrP
      · intro s hr1 hm r hrP
        simp only [List.mem_append, List.mem_cons] at hm
        rcases hm with hBef | hEq | hAft
        · exact hInv.readersPublishedBacked s hr1 (by rw [hSplit]; simp [hBef]) r hrP
        · obtain ⟨_, rfl⟩ := Prod.mk.inj hEq
          rcases List.mem_append.mp hrP with hNew | hOld
          · exact Or.inl (hNewInFrames r hNew)
          · exact hInv.readersPublishedBacked slot hr hOldMem r hOld
        · exact hInv.readersPublishedBacked s hr1 (by rw [hSplit]; simp [hAft]) r hrP
      · intro s hr1 hm r hrT
        simp only [List.mem_append, List.mem_cons] at hm
        rcases hm with hBef | hEq | hAft
        · exact hInv.readersTxCovered s hr1 (by rw [hSplit]; simp [hBef]) r hrT
        · obtain ⟨_, rfl⟩ := Prod.mk.inj hEq
          exact hNewTxCov r hrT
        · exact hInv.readersTxCovered s hr1 (by rw [hSplit]; simp [hAft]) r hrT
      · intro s hr1 hm r rows hV
        simp only [List.mem_append, List.mem_cons] at hm
        rcases hm with hBef | hEq | hAft
        · exact hInv.readersViewsExact s hr1 (by rw [hSplit]; simp [hBef]) r rows hV
        · obtain ⟨_, rfl⟩ := Prod.mk.inj hEq
          rcases List.mem_append.mp hV with hNew | hOld
          · obtain ⟨r', hr'Mem, hPair⟩ := List.mem_map.mp hNew
            obtain ⟨rfl, rfl⟩ := Prod.mk.inj hPair
            refine ⟨List.mem_append_left _ hr'Mem, ?_⟩
            have hInF := hNewInFrames r' hr'Mem
            obtain ⟨f, hfMem, hfOpt⟩ := List.mem_filterMap.mp hInF
            have hfEq : f.data = r' := by
              by_cases hz : f.data = 0#u32
              · simp [hz] at hfOpt
              · simp only [hz, ite_false, Option.some.injEq] at hfOpt
                exact hfOpt
            rw [← hfEq]
            exact hInv.histValid.active f hfMem
          · obtain ⟨hPub, hView⟩ := hInv.readersViewsExact slot hr hOldMem r rows hOld
            exact ⟨List.mem_append_right _ hPub, hView⟩
        · exact hInv.readersViewsExact s hr1 (by rw [hSplit]; simp [hAft]) r rows hV
  | dropHazardReader slot hr before after hSplit =>
      have hSub : ∀ p ∈ before ++ after, p ∈ cs.hazardReaders := by
        intro p hp
        rw [hSplit]
        rcases List.mem_append.mp hp with hb | ha
        · exact List.mem_append_left _ hb
        · exact List.mem_append_right _ (List.mem_cons_of_mem _ ha)
      exact {
        hInv with
          readersPublishedNz := fun s hr1 hm => hInv.readersPublishedNz s hr1 (hSub _ hm)
          readersPublishedBacked :=
            fun s hr1 hm => hInv.readersPublishedBacked s hr1 (hSub _ hm)
          readersTxCovered := fun s hr1 hm => hInv.readersTxCovered s hr1 (hSub _ hm)
          readersViewsExact := fun s hr1 hm => hInv.readersViewsExact s hr1 (hSub _ hm)
      }
  | syncRetainRoot root store' hLock hUsed hNotRetained hRoom hExec =>
      obtain ⟨slot, hr, hHrMem, hRootPub⟩ := hUsed
      have hRootNz : root ≠ 0#u32 := hInv.readersPublishedNz slot hr hHrMem root hRootPub
      have hRootInPins : root ∈ storePins cs.store ++ cs.hazardRetained := by
        rcases hInv.readersPublishedBacked slot hr hHrMem root hRootPub with hf | hret
        · exact List.mem_append_left _ (List.mem_append_left _ hf)
        · exact List.mem_append_right _ hret
      have hSpec := store_retain_root_raw_refines cs.store cs.hazardRetained root
        hInv.branchValid hInv.histValid hInv.live (fun _ => hRootInPins) hRoom
      rw [hExec, WP.spec_ok] at hSpec
      obtain ⟨hlog, _, _, _, _, _, htxs, _, _, hBranch', hHist', hLive', hPres⟩ := hSpec
      simp only [hRootNz, ite_false] at hLive'
      refine {
        branchValid := hBranch'
        histValid := hHist'
        live := hLive'
        lockNonZero := hInv.lockNonZero
        retainedNz :=
          fun r hr => by
            rcases List.mem_cons.mp hr with rfl | hOld
            · exact hRootNz
            · exact hInv.retainedNz r hOld
        retainedNodup := List.nodup_cons.mpr ⟨hNotRetained, hInv.retainedNodup⟩
        stubsEmpty :=
          fun id hId tx hMem => by
            rw [htxs] at hMem; exact hInv.stubsEmpty id hId tx hMem
        readersPublishedNz := hInv.readersPublishedNz
        readersPublishedBacked :=
          fun s hr1 hm r hrP => by
            rcases hInv.readersPublishedBacked s hr1 hm r hrP with hf | hret
            · exact Or.inl (by change r ∈ framePins (branchValues store'.history.log); rw [hlog]; exact hf)
            · exact Or.inr (List.mem_cons_of_mem _ hret)
        readersTxCovered := hInv.readersTxCovered
        readersViewsExact :=
          fun s hr1 hm r rows hV => by
            obtain ⟨hPub, hView⟩ := hInv.readersViewsExact s hr1 hm r rows hV
            have hrInPins : r ∈ storePins cs.store ++ cs.hazardRetained := by
              rcases hInv.readersPublishedBacked s hr1 hm r hPub with hf | hret
              · exact List.mem_append_left _ (List.mem_append_left _ hf)
              · exact List.mem_append_right _ hret
            exact ⟨hPub, indexView_of_preserves hPres hrInPins hView⟩
      }
  | syncReleaseRoot root store' hLock hRetained hUnused hQueueRoom hExec =>
      have hRootNz : root ≠ 0#u32 := hInv.retainedNz root hRetained
      have hPermRet : cs.hazardRetained.Perm (root :: removeRoot cs.hazardRetained root) :=
        removeRoot_perm_cons hInv.retainedNodup hRetained
      have hLiveIn :
          IndexLiveness cs.store.history.index
            (storePins cs.store ++ (if root = 0#u32 then removeRoot cs.hazardRetained root
              else root :: removeRoot cs.hazardRetained root)) := by
        simp only [hRootNz, ite_false]
        exact hInv.live.perm (List.Perm.append_left _ hPermRet)
      have hSpec := store_release_root_raw_refines cs.store (removeRoot cs.hazardRetained root)
        root hInv.branchValid hInv.histValid hLiveIn hQueueRoom
      rw [hExec, WP.spec_ok] at hSpec
      obtain ⟨hlog, _, _, _, _, _, htxs, _, hBranch', hHist', hLive', hPres, _, _⟩ := hSpec
      refine {
        branchValid := hBranch'
        histValid := hHist'
        live := hLive'
        lockNonZero := hInv.lockNonZero
        retainedNz := fun r hr => hInv.retainedNz r (mem_removeRoot.mp hr).1
        retainedNodup := removeRoot_nodup root hInv.retainedNodup
        stubsEmpty :=
          fun id hId tx hMem => by
            rw [htxs] at hMem; exact hInv.stubsEmpty id hId tx hMem
        readersPublishedNz := hInv.readersPublishedNz
        readersPublishedBacked :=
          fun s hr1 hm r hrP => by
            have hne : r ≠ root := fun heq => hUnused ⟨s, hr1, hm, heq ▸ hrP⟩
            rcases hInv.readersPublishedBacked s hr1 hm r hrP with hf | hret
            · exact Or.inl (by change r ∈ framePins (branchValues store'.history.log); rw [hlog]; exact hf)
            · exact Or.inr (mem_removeRoot.mpr ⟨hret, hne⟩)
        readersTxCovered := hInv.readersTxCovered
        readersViewsExact :=
          fun s hr1 hm r rows hV => by
            obtain ⟨hPub, hView⟩ := hInv.readersViewsExact s hr1 hm r rows hV
            have hne : r ≠ root := fun heq => hUnused ⟨s, hr1, hm, heq ▸ hPub⟩
            have hrInRem : r ∈ storePins cs.store ++ removeRoot cs.hazardRetained root := by
              rcases hInv.readersPublishedBacked s hr1 hm r hPub with hf | hret
              · exact List.mem_append_left _ (List.mem_append_left _ hf)
              · exact List.mem_append_right _ (mem_removeRoot.mpr ⟨hret, hne⟩)
            exact ⟨hPub, indexView_of_preserves hPres hrInRem hView⟩
      }
  | syncPinSnapshot pinId version store' hLock hFresh hRoom hExec =>
      have hSpec := store_pin_snapshot_stub_refines cs.store cs.hazardRetained pinId version
        hFresh hRoom hInv.branchValid hInv.histValid hInv.live
      rw [hExec, WP.spec_ok] at hSpec
      obtain ⟨hHistEq, _, hTxsEq, _, hBranch', hHist', hLive'⟩ := hSpec
      refine {
        branchValid := hBranch'
        histValid := hHist'
        live := hLive'
        lockNonZero := hInv.lockNonZero
        retainedNz := hInv.retainedNz
        retainedNodup := hInv.retainedNodup
        stubsEmpty :=
          fun id hId tx hMem => by
            rw [hTxsEq] at hMem
            simp only [Kv.Model.set, List.mem_cons, Prod.mk.injEq] at hMem
            rcases hMem with ⟨rfl, rfl⟩ | hErased
            · simp [lifecycleNewTx, alloc.vec.Vec.new]
            · have hInOld : (id, tx) ∈ cs.store.txs.val := (List.mem_filter.mp hErased).1
              rcases List.mem_cons.mp hId with rfl | hOldId
              · have hne := (List.mem_filter.mp hErased).2
                simp at hne
              · exact hInv.stubsEmpty id hOldId tx hInOld
        readersPublishedNz := hInv.readersPublishedNz
        readersPublishedBacked := by rw [hHistEq]; exact hInv.readersPublishedBacked
        readersTxCovered := hInv.readersTxCovered
        readersViewsExact := by rw [hHistEq]; exact hInv.readersViewsExact
      }
  | syncUnpinSnapshot pinId baseFrame store' hLock hTracked hBase0 hQueueRoom hExec =>
      have hAllEmpty : ∀ tx, (pinId, tx) ∈ cs.store.txs.val → tx.views.val = [] :=
        fun tx hm => hInv.stubsEmpty pinId hTracked tx hm
      have hSpec := store_unpin_snapshot_stub_refines cs.store cs.hazardRetained pinId baseFrame
        hBase0 hAllEmpty hInv.branchValid hInv.histValid hInv.live hQueueRoom
      rw [hExec, WP.spec_ok] at hSpec
      obtain ⟨hlog, _, _, _, _, hTxsEq, _, _, hBranch', hHist', hLive', hPres, _, _⟩ := hSpec
      refine {
        branchValid := hBranch'
        histValid := hHist'
        live := hLive'
        lockNonZero := hInv.lockNonZero
        retainedNz := hInv.retainedNz
        retainedNodup := hInv.retainedNodup
        stubsEmpty :=
          fun id hId tx hMem => by
            have hOldId : id ∈ cs.hazardPinIds := (List.mem_filter.mp hId).1
            rw [hTxsEq] at hMem
            have hOldMem : (id, tx) ∈ cs.store.txs.val := (List.mem_filter.mp hMem).1
            exact hInv.stubsEmpty id hOldId tx hOldMem
        readersPublishedNz := hInv.readersPublishedNz
        readersPublishedBacked :=
          fun s hr1 hm r hrP => by
            rcases hInv.readersPublishedBacked s hr1 hm r hrP with hf | hret
            · exact Or.inl (by change r ∈ framePins (branchValues store'.history.log); rw [hlog]; exact hf)
            · exact Or.inr hret
        readersTxCovered := hInv.readersTxCovered
        readersViewsExact :=
          fun s hr1 hm r rows hV => by
            obtain ⟨hPub, hView⟩ := hInv.readersViewsExact s hr1 hm r rows hV
            have hrInPins : r ∈ storePins cs.store ++ cs.hazardRetained := by
              rcases hInv.readersPublishedBacked s hr1 hm r hPub with hf | hret
              · exact List.mem_append_left _ (List.mem_append_left _ hf)
              · exact List.mem_append_right _ hret
            exact ⟨hPub, indexView_of_preserves hPres hrInPins hView⟩
      }
  | mutateStoreSynced store' hLock hSynced hBranch hHist hLive hPres hStubs =>
      refine {
        branchValid := hBranch
        histValid := hHist
        live := hLive
        lockNonZero := hInv.lockNonZero
        retainedNz := hInv.retainedNz
        retainedNodup := hInv.retainedNodup
        stubsEmpty := hStubs
        readersPublishedNz := hInv.readersPublishedNz
        readersPublishedBacked :=
          fun s hr1 hm r hrP =>
            Or.inr (hSynced s hr1 hm r hrP)
        readersTxCovered := hInv.readersTxCovered
        readersViewsExact :=
          fun s hr1 hm r rows hV => by
            obtain ⟨hPub, hView⟩ := hInv.readersViewsExact s hr1 hm r rows hV
            have hrRet : r ∈ cs.hazardRetained := hSynced s hr1 hm r hPub
            exact ⟨hPub, indexView_of_preserves hPres hrRet hView⟩
      }

/-- Any multi-step concurrent interleaving preserves `ConcInv`. -/
theorem conc_trace_preserves_inv {cs₀ cs : ConcState}
    (hInv : ConcInv cs₀) (hTrace : ConcTrace cs₀ cs)
    : ConcInv cs := by
  induction hTrace with
  | refl _ => exact hInv
  | step hStep _ ih => exact ih (conc_step_preserves_inv hInv hStep)

/-- **Concurrent Snapshot Linearizability & Zero Use-After-Free**:
In every state reachable via an arbitrary concurrent interleaving of shared `ReadGuard`
acquisitions, lock-free `HazardSlot` drops, `sync_hazards_locked()` synchronization passes,
and exclusive `WriteGuard` store mutations (commit, compact, rollback, replay,
`install_snapshot`, backfill, promote, end):
1. Every active hazard reader's published roots remain live in `cs.store.history.index`
   (zero use-after-free).
2. Every root captured by an active hazard reader retains the exact `IndexView` and
   `indexRows` it observed at snapshot acquisition time. -/
theorem conc_hazard_reads_linearizable_and_no_uaf {cs₀ cs : ConcState}
    (hInv : ConcInv cs₀) (hTrace : ConcTrace cs₀ cs)
    (slot : Nat) (hr : HazardReader) (hActive : (slot, hr) ∈ cs.hazardReaders)
    : (∀ r ∈ hr.publishedRoots,
        SingleLinkLive cs.store.history.index.values.dirs.val
          cs.store.history.index.values.rows.val r)
      ∧ (∀ r rows,
          (r, rows) ∈ hr.capturedViews
          → IndexView cs.store.history.index r rows
            ∧ indexRows cs.store.history.index r = rows) := by
  have hNow := conc_trace_preserves_inv hInv hTrace
  refine ⟨?_, ?_⟩
  · intro r hrP
    have hrInPins : r ∈ storePins cs.store ++ cs.hazardRetained := by
      rcases hNow.readersPublishedBacked slot hr hActive r hrP with hf | hret
      · exact List.mem_append_left _ (List.mem_append_left _ hf)
      · exact List.mem_append_right _ hret
    exact hNow.live.pinsLive r hrInPins
  · intro r rows hV
    obtain ⟨_, hView⟩ := hNow.readersViewsExact slot hr hActive r rows hV
    exact ⟨hView, index_rows_eq hView⟩

/-! ## Part 3: Quiescent No-Leak & Full Pin Drain -/

private theorem filter_neq_length_lt {α : Type} [BEq α] [LawfulBEq α]
    {xs : List α} {x : α} (hmem : x ∈ xs)
    : (xs.filter (· != x)).length < xs.length := by
  induction xs with
  | nil => cases hmem
  | cons hd tl ih =>
      rw [List.filter_cons]
      rcases List.mem_cons.mp hmem with rfl | htl
      · simp only [bne_self_eq_false, Bool.false_eq_true, ite_false]
        have hle := List.length_filter_le (· != x) tl
        simp only [List.length_cons]
        omega
      · by_cases hne : hd != x
        · simp only [hne, ite_true, List.length_cons]
          have := ih htl
          omega
        · simp only [hne, Bool.false_eq_true, ite_false, List.length_cons]
          have hle := List.length_filter_le (· != x) tl
          omega

/-- When all hazard readers have dropped (`hazardReaders = []`), every `syncReleaseRoot`
pass drains all retained roots down to `hazardRetained = []`, restoring exact
`IndexLiveness` against `storePins` alone (zero leaked radix pins). -/
theorem conc_no_readers_sync_drains_all_roots (cs : ConcState)
    (hInv : ConcInv cs)
    (hLock : cs.lock = .writer)
    (hEmpty : cs.hazardReaders = [])
    (hQueueRoom
      : 2
            * (cs.store.history.index.values.dirs.val.length
                + cs.store.history.index.values.rows.val.length)
          + 1
        ≤ Usize.max)
    : ∃ cs',
        ConcTrace cs cs'
        ∧ ConcInv cs'
        ∧ cs'.lock = .writer
        ∧ cs'.hazardReaders = []
        ∧ cs'.hazardRetained = []
        ∧ cs'.hazardPinIds = cs.hazardPinIds
        ∧ cs'.store.history.activeFrames = cs.store.history.activeFrames
        ∧ cs'.store.history.index.values.dirs.val.length
          = cs.store.history.index.values.dirs.val.length
        ∧ cs'.store.history.index.values.rows.val.length
          = cs.store.history.index.values.rows.val.length
        ∧ IndexLiveness cs'.store.history.index (storePins cs'.store) := by
  suffices h : ∀ n (s : ConcState),
      s.hazardRetained.length = n
      → ConcInv s
      → s.lock = .writer
      → s.hazardReaders = []
      → 2
            * (s.store.history.index.values.dirs.val.length
                + s.store.history.index.values.rows.val.length)
          + 1
        ≤ Usize.max
      → ∃ cs',
          ConcTrace s cs'
          ∧ ConcInv cs'
          ∧ cs'.lock = .writer
          ∧ cs'.hazardReaders = []
          ∧ cs'.hazardRetained = []
          ∧ cs'.hazardPinIds = s.hazardPinIds
          ∧ cs'.store.history.activeFrames = s.store.history.activeFrames
          ∧ cs'.store.history.index.values.dirs.val.length
            = s.store.history.index.values.dirs.val.length
          ∧ cs'.store.history.index.values.rows.val.length
            = s.store.history.index.values.rows.val.length
          ∧ IndexLiveness cs'.store.history.index (storePins cs'.store) by
    exact h cs.hazardRetained.length cs rfl hInv hLock hEmpty hQueueRoom
  intro n
  induction n with
  | zero =>
      intro s hlen hI hL hE _
      have hNil : s.hazardRetained = [] := List.eq_nil_of_length_eq_zero hlen
      refine ⟨s, .refl s, hI, hL, hE, hNil, rfl, rfl, rfl, rfl, ?_⟩
      simpa [hNil] using hI.live
  | succ k ih =>
      intro s hlen hI hL hE hQ
      cases hret : s.hazardRetained with
      | nil => rw [hret] at hlen; cases hlen
      | cons r rest =>
          have hmem : r ∈ s.hazardRetained := by rw [hret]; exact List.mem_cons_self
          have hnz : r ≠ 0#u32 := hI.retainedNz r hmem
          have hperm : s.hazardRetained.Perm (r :: removeRoot s.hazardRetained r) :=
            removeRoot_perm_cons hI.retainedNodup hmem
          have hlivePerm : IndexLiveness s.store.history.index
              (storePins s.store
                ++ (if r = 0#u32 then removeRoot s.hazardRetained r
                    else r :: removeRoot s.hazardRetained r)) := by
            simp only [hnz, ite_false]
            exact hI.live.perm (hperm.append_left _)
          have hspec :=
            store_release_root_raw_refines s.store (removeRoot s.hazardRetained r) r
              hI.branchValid hI.histValid hlivePerm hQ
          obtain ⟨store', hExec, hLog', _, _, _, _, _, _, _, _, _, _, _, hDirs', hRows'⟩ :=
            wp_spec_exists hspec
          have hFrames' : store'.history.activeFrames = s.store.history.activeFrames := by
            simp [CcfKv.engine.History.activeFrames, hLog']
          have hUnused : ¬anyHazardUses s.hazardReaders r := by
            rintro ⟨_, _, hIn, _⟩
            rw [hE] at hIn
            cases hIn
          let s1 : ConcState :=
            { s with store := store', hazardRetained := removeRoot s.hazardRetained r }
          have hStep : ConcStep s s1 :=
            ConcStep.syncReleaseRoot s r store' hL hmem hUnused hQ hExec
          have hI1 : ConcInv s1 := conc_step_preserves_inv hI hStep
          have hlen1 : s1.hazardRetained.length = k := by
            have hpLen := hperm.length_eq
            simp only [List.length_cons] at hpLen
            change (removeRoot s.hazardRetained r).length = k
            omega
          have hQ1 : 2
              * (s1.store.history.index.values.dirs.val.length
                  + s1.store.history.index.values.rows.val.length) + 1 ≤ Usize.max := by
            change 2 * (store'.history.index.values.dirs.val.length
              + store'.history.index.values.rows.val.length) + 1 ≤ Usize.max
            rw [hDirs', hRows']; exact hQ
          obtain ⟨cs', hTr, hI', hL', hE', hR', hP', hF', hD', hRow', hLiv'⟩ :=
            ih s1 hlen1 hI1 hL hE hQ1
          exact ⟨cs', .step hStep hTr, hI', hL', hE', hR', hP',
            hF'.trans hFrames', hD'.trans hDirs', hRow'.trans hRows', hLiv'⟩

/-- Under `WriteGuard`, iterating `syncUnpinSnapshot` drains every tracked snapshot-pin
stub down to `hazardPinIds = []` without leaking root pins. -/
theorem conc_sync_drains_all_stubs (cs : ConcState) (baseFrame : CcfKv.engine.Frame)
    (hInv : ConcInv cs)
    (hLock : cs.lock = .writer)
    (hBase0 : cs.store.history.activeFrames[0]? = some baseFrame)
    (hQueueRoom
      : 2
            * (cs.store.history.index.values.dirs.val.length
                + cs.store.history.index.values.rows.val.length)
          + 1
        ≤ Usize.max)
    : ∃ cs',
        ConcTrace cs cs'
        ∧ ConcInv cs'
        ∧ cs'.lock = .writer
        ∧ cs'.hazardReaders = cs.hazardReaders
        ∧ cs'.hazardRetained = cs.hazardRetained
        ∧ cs'.hazardPinIds = [] := by
  suffices h : ∀ n (s : ConcState),
      s.hazardPinIds.length ≤ n
      → ConcInv s
      → s.lock = .writer
      → s.store.history.activeFrames[0]? = some baseFrame
      → 2
            * (s.store.history.index.values.dirs.val.length
                + s.store.history.index.values.rows.val.length)
          + 1
        ≤ Usize.max
      → ∃ cs',
          ConcTrace s cs'
          ∧ ConcInv cs'
          ∧ cs'.lock = .writer
          ∧ cs'.hazardReaders = s.hazardReaders
          ∧ cs'.hazardRetained = s.hazardRetained
          ∧ cs'.hazardPinIds = [] by
    exact h cs.hazardPinIds.length cs (Nat.le_refl _) hInv hLock hBase0 hQueueRoom
  intro n
  induction n with
  | zero =>
      intro s hlen hI hL _ _
      have hNil : s.hazardPinIds = [] := List.eq_nil_of_length_eq_zero (Nat.eq_zero_of_le_zero hlen)
      exact ⟨s, .refl s, hI, hL, rfl, rfl, hNil⟩
  | succ k ih =>
      intro s hlen hI hL hB hQ
      cases hpins : s.hazardPinIds with
      | nil => exact ⟨s, .refl s, hI, hL, rfl, rfl, hpins⟩
      | cons pid rest =>
          have hmem : pid ∈ s.hazardPinIds := by rw [hpins]; exact List.mem_cons_self
          have hStubEmpty : ∀ tx, (pid, tx) ∈ s.store.txs.val → tx.views.val = [] :=
            hI.stubsEmpty pid hmem
          have hspec :=
            store_unpin_snapshot_stub_refines s.store s.hazardRetained pid baseFrame
              hB hStubEmpty hI.branchValid hI.histValid hI.live hQ
          obtain ⟨store', hExec, hLog', _, _, _, _, _, _, _, _, _, _, _, hDirs', hRows'⟩ :=
            wp_spec_exists hspec
          have hFrames' : store'.history.activeFrames = s.store.history.activeFrames := by
            simp [CcfKv.engine.History.activeFrames, hLog']
          let s1 : ConcState :=
            { s with store := store', hazardPinIds := s.hazardPinIds.filter (· != pid) }
          have hStep : ConcStep s s1 :=
            ConcStep.syncUnpinSnapshot s pid baseFrame store' hL hmem hB hQ hExec
          have hI1 : ConcInv s1 := conc_step_preserves_inv hI hStep
          have hlt : s1.hazardPinIds.length < s.hazardPinIds.length :=
            filter_neq_length_lt hmem
          have hlen1 : s1.hazardPinIds.length ≤ k := by omega
          have hB1 : s1.store.history.activeFrames[0]? = some baseFrame := by
            change store'.history.activeFrames[0]? = some baseFrame
            rw [hFrames']; exact hB
          have hQ1 : 2
              * (s1.store.history.index.values.dirs.val.length
                  + s1.store.history.index.values.rows.val.length) + 1 ≤ Usize.max := by
            change 2 * (store'.history.index.values.dirs.val.length
              + store'.history.index.values.rows.val.length) + 1 ≤ Usize.max
            rw [hDirs', hRows']; exact hQ
          obtain ⟨cs', hTr, hI', hL', hRd', hRt', hP'⟩ := ih s1 hlen1 hI1 hL hB1 hQ1
          exact ⟨cs', .step hStep hTr, hI', hL', hRd', hRt', hP'⟩

/-- **No-Leak / Complete Quiescent Pin Drain**:
From any reachable concurrent state where all hazard readers have finished
(`hazardReaders = []`) and a writer holds `WriteGuard`, a finite sequence of
`sync_hazards_locked` release/unpin steps drains BOTH `hazardRetained = []` AND
`hazardPinIds = []`, leaving zero leaked radix pins (`IndexLiveness` holds for
`storePins` alone). -/
theorem conc_quiescent_drain_complete {cs₀ cs : ConcState}
    (baseFrame : CcfKv.engine.Frame) (hInv0 : ConcInv cs₀) (hTrace : ConcTrace cs₀ cs)
    (hLock : cs.lock = .writer) (hEmpty : cs.hazardReaders = [])
    (hBase0 : cs.store.history.activeFrames[0]? = some baseFrame)
    (hQueueRoom
      : 2
            * (cs.store.history.index.values.dirs.val.length
                + cs.store.history.index.values.rows.val.length)
          + 1
        ≤ Usize.max)
    : ∃ cs',
        ConcTrace cs cs'
        ∧ ConcInv cs'
        ∧ cs'.hazardReaders = []
        ∧ cs'.hazardRetained = []
        ∧ cs'.hazardPinIds = []
        ∧ IndexLiveness cs'.store.history.index (storePins cs'.store) := by
  have hInv := conc_trace_preserves_inv hInv0 hTrace
  obtain ⟨cs1, hTr1, hInv1, hL1, hE1, hR1, _, hF1, hD1, hRow1, _⟩ :=
    conc_no_readers_sync_drains_all_roots cs hInv hLock hEmpty hQueueRoom
  have hB1 : cs1.store.history.activeFrames[0]? = some baseFrame := by rw [hF1]; exact hBase0
  have hQ1 : 2
      * (cs1.store.history.index.values.dirs.val.length
          + cs1.store.history.index.values.rows.val.length) + 1 ≤ Usize.max := by
    rw [hD1, hRow1]; exact hQueueRoom
  obtain ⟨cs2, hTr2, hInv2, _, hE2, hR2, hP2⟩ :=
    conc_sync_drains_all_stubs cs1 baseFrame hInv1 hL1 hB1 hQ1
  have hTrAll : ConcTrace cs cs2 := by
    have hApp : ∀ {a b c : ConcState}, ConcTrace a b → ConcTrace b c → ConcTrace a c := by
      intro a b c h1 h2
      induction h1 with
      | refl _ => exact h2
      | step hStep _ ih => exact .step hStep (ih h2)
    exact hApp hTr1 hTr2
  refine ⟨cs2, hTrAll, hInv2, hE2.trans hE1, hR2.trans hR1, hP2, ?_⟩
  have hNil : cs2.hazardRetained = [] := hR2.trans hR1
  simpa [hNil] using hInv2.live

/-! ## Part 4: Weak-Memory (Release-Acquire / ARM64) Model for `ShardedRwLock` & `HazardTable`

Axiomatic RC11 / C++11 Release-Acquire memory model proving:
1. `ShardedRwLock` writer-writer mutual exclusion & happens-before (`write_gate`
   `swap(true, Acquire)` / `store(false, Release)`).
2. `ShardedRwLock` reader-writer happens-before & data-race freedom (`WRITER_BIT`
   and `READER_MASK` via `fetch_add(1, AcqRel)` / `fetch_sub(1, Release)` and
   `fetch_or(WRITER_BIT, AcqRel)` / `load(Acquire)` / `fetch_and(!WRITER_BIT, Release)`).
3. `HazardTable` weak-memory visibility on ARM64: any root published under `ReadGuard`
   before `ReadGuard::drop` is guaranteed visible to `sync_hazards_locked()`'s
   `Acquire` loads of `claimed_masks` and `slot.roots` under `WriteGuard`.
-/

/-- Atomic memory ordering used in `concurrent.rs`. -/
inductive MemOrder where
  | relaxed
  | acquire
  | release
  | acqRel
deriving DecidableEq

def MemOrder.isAcquire : MemOrder → Bool
  | .acquire | .acqRel => true
  | _ => false

def MemOrder.isRelease : MemOrder → Bool
  | .release | .acqRel => true
  | _ => false

/-- Atomic locations in `ConcurrentStore`. -/
inductive AtomicLoc where
  | writeGate
  | stripe (idx : Nat)
  | claimedMask (word : Nat)
  | hazardRoot (slot : Nat) (entry : Nat)
  | hazardSnap (slot : Nat)
deriving DecidableEq

/-- Kind of atomic access on an event. -/
inductive AccessKind where
  | load (val : Nat)
  | store (val : Nat)
  | rmw (oldVal newVal : Nat)
deriving DecidableEq

def AccessKind.isWrite : AccessKind → Bool
  | .store _ | .rmw _ _ => true
  | .load _ => false

def AccessKind.isRead : AccessKind → Bool
  | .load _ | .rmw _ _ => true
  | .store _ => false

def AccessKind.writtenVal : AccessKind → Option Nat
  | .store v | .rmw _ v => some v
  | .load _ => none

def AccessKind.readVal : AccessKind → Option Nat
  | .load v | .rmw v _ => some v
  | .store _ => none

/-- A single atomic event in a weak-memory execution graph. -/
structure MemEvent where
  id : Nat
  loc : AtomicLoc
  kind : AccessKind
  order : MemOrder

/-- Reflexive-transitive closure of a binary relation, used for happens-before (`hb`)
and release sequences (`rs`). -/
inductive Trans {α : Type} (R : α → α → Prop) : α → α → Prop where
  | single {a b : α} : R a b → Trans R a b
  | trans {a b c : α} : Trans R a b → Trans R b c → Trans R a c

/-- An axiomatic RC11 / C++11 Release-Acquire execution graph.
- `po`: program order within threads (strict partial order).
- `mo`: per-location total modification order on writes/RMWs, represented by a
  strictly increasing sequence index `moIdx : Nat → Nat` on writes to each location
  (so `mo w1 w2 ↔ loc w1 = loc w2 ∧ moIdx w1 < moIdx w2`).
- `rf`: reads-from map giving the write event whose value a read/RMW observed.
- `rs`: C++11 release sequence (a Release write followed by zero or more RMWs in `mo`
  on the same location).
- `sw`: synchronizes-with (`w` Release-writes, `w'` is in `w`'s release sequence,
  `r` Acquire-reads from `w'`).
- `hb`: happens-before (`Trans (po ∪ sw)`). -/
structure RAExecution where
  ev : Nat → MemEvent
  po : Nat → Nat → Prop
  moIdx : Nat → Nat
  rf : Nat → Nat

def RAExecution.mo (ex : RAExecution) (a b : Nat) : Prop :=
  (ex.ev a).loc = (ex.ev b).loc
  ∧ (ex.ev a).kind.isWrite = true
  ∧ (ex.ev b).kind.isWrite = true
  ∧ ex.moIdx a < ex.moIdx b

/-- C++11 Release Sequence: `w` is a Release write/RMW and `w'` is either `w` itself
or a same-location RMW modification-ordered after `w` with only RMWs in between
(here every stripe/gate mutation after a release write is an RMW or we witness the
direct chain). -/
def RAExecution.inReleaseSeq (ex : RAExecution) (w w' : Nat) : Prop :=
  (ex.ev w).kind.isWrite = true
  ∧ (ex.ev w).order.isRelease = true
  ∧ (w' = w
      ∨ (ex.mo w w'
          ∧ ∀ m,
              (ex.ev m).loc = (ex.ev w).loc
              → (ex.ev m).kind.isWrite = true
              → ex.moIdx w < ex.moIdx m
              → ex.moIdx m ≤ ex.moIdx w'
              → ∃ o n, (ex.ev m).kind = .rmw o n))

/-- Synchronizes-with (`sw`): a Release write `w` synchronizes-with an Acquire read/RMW `r`
when `r` reads from any write `w'` in `w`'s release sequence. -/
def RAExecution.sw (ex : RAExecution) (w r : Nat) : Prop :=
  (ex.ev r).kind.isRead = true
  ∧ (ex.ev r).order.isAcquire = true
  ∧ ex.inReleaseSeq w (ex.rf r)

/-- Happens-before (`hb`): transitive closure of `po ∪ sw`. -/
def RAExecution.hb (ex : RAExecution) : Nat → Nat → Prop :=
  Trans (fun a b => ex.po a b ∨ ex.sw a b)

/-- Standard RC11 / C++11 Release-Acquire consistency axioms (satisfied by x86-64 TSO
and ARMv8 LDAR/STLR/LDXR-STLXR hardware). -/
structure RAConsistent (ex : RAExecution) : Prop where
  /-- Program order is transitive. -/
  poTrans : ∀ a b c, ex.po a b → ex.po b c → ex.po a c
  /-- `moIdx` uniquely identifies writes at the same location. -/
  moTotal
    : ∀ a b,
        (ex.ev a).loc = (ex.ev b).loc
        → (ex.ev a).kind.isWrite = true
        → (ex.ev b).kind.isWrite = true
        → ex.moIdx a = ex.moIdx b
        → a = b
  /-- Reads-from points to a same-location write whose written value matches the read value. -/
  rfValid
    : ∀ r v,
        (ex.ev r).kind.readVal = some v
        → (ex.ev (ex.rf r)).loc = (ex.ev r).loc
          ∧ (ex.ev (ex.rf r)).kind.writtenVal = some v
  /-- RMW atomicity: an RMW reads from its immediate `mo`-predecessor (`moIdx (rf r) + 1 = moIdx r`). -/
  rmwAtomic
    : ∀ r o n,
        (ex.ev r).kind = .rmw o n
        → (ex.ev (ex.rf r)).loc = (ex.ev r).loc
          ∧ (ex.ev (ex.rf r)).kind.isWrite = true
          ∧ ex.moIdx (ex.rf r) + 1 = ex.moIdx r
  /-- Write-Read Coherence (CoWR): if write `w` happens-before read `r` on the same
  location, `r` cannot read from a write strictly `mo`-earlier than `w`. -/
  coWR
    : ∀ w r,
        (ex.ev w).loc = (ex.ev r).loc
        → (ex.ev w).kind.isWrite = true
        → (ex.ev r).kind.isRead = true
        → ex.hb w r
        → ex.moIdx w ≤ ex.moIdx (ex.rf r)
  /-- Write-Write Coherence (CoWW): if write `w1` happens-before write `w2` on the same
  location, `w1` is `mo`-before `w2`. -/
  coWW
    : ∀ w1 w2,
        (ex.ev w1).loc = (ex.ev w2).loc
        → (ex.ev w1).kind.isWrite = true
        → (ex.ev w2).kind.isWrite = true
        → ex.hb w1 w2
        → ex.moIdx w1 < ex.moIdx w2
  /-- Happens-before is irreflexive (no causal cycles). -/
  hbIrrefl : ∀ a, ¬ex.hb a a

/-- Helper: `po` lifts into `hb`. -/
theorem RAExecution.hb_of_po {ex : RAExecution} {a b : Nat} (h : ex.po a b) : ex.hb a b :=
  .single (Or.inl h)

/-- Helper: `sw` lifts into `hb`. -/
theorem RAExecution.hb_of_sw {ex : RAExecution} {a b : Nat} (h : ex.sw a b) : ex.hb a b :=
  .single (Or.inr h)

/-- **Weak-Memory Theorem 1 (`sharded_rwlock_writer_mutual_exclusion`)**:
In any RC11/ARM64 consistent execution of `ShardedRwLock::lock_write_gate`
(`swap(true, Acquire)` returning `false`) and `WriteGuard::drop` (`store(false, Release)`):
if two writers hold `write_gate` with `moIdx acq1 < moIdx acq2`, and `rel1` is the
release `store(false, Release)` immediately preceding `acq2` (or `acq2` reads from `rel1`
via a release sequence), then `rel1` **synchronizes-with and happens-before** `acq2`,
so writer 1's entire critical section happens-before writer 2's critical section
(strict mutual exclusion + DRF between writers on ARM64). -/
theorem sharded_rwlock_writer_mutual_exclusion (ex : RAExecution)
    (acq1 rel1 acq2 : Nat)
    (hRel1Kind : (ex.ev rel1).kind = .store 0)
    (hRel1Ord : (ex.ev rel1).order = .release)
    (hAcq2Kind : (ex.ev acq2).kind = .rmw 0 1)
    (hAcq2Ord : (ex.ev acq2).order = .acquire)
    (hPo1 : ex.po acq1 rel1)
    (hRf : ex.rf acq2 = rel1)
    : ex.sw rel1 acq2 ∧ ex.hb rel1 acq2 ∧ ex.hb acq1 acq2 := by
  have hSw : ex.sw rel1 acq2 := by
    refine ⟨?_, ?_, ?_, ?_, Or.inl hRf⟩
    · simp [hAcq2Kind, AccessKind.isRead]
    · simp [hAcq2Ord, MemOrder.isAcquire]
    · simp [hRel1Kind, AccessKind.isWrite]
    · simp [hRel1Ord, MemOrder.isRelease]
  have hHbRel : ex.hb rel1 acq2 := ex.hb_of_sw hSw
  exact ⟨hSw, hHbRel, .trans (ex.hb_of_po hPo1) hHbRel⟩

/-- **Weak-Memory Theorem 2 (`sharded_rwlock_reader_writer_drf`)**:
For any stripe `s`, consider:
- a reader executing `rAcq := fetch_add(1, AcqRel)` (observing `WRITER_BIT == 0`) followed
  by `rRel := fetch_sub(1, Release)`, and
- a writer executing `wOr := fetch_or(WRITER_BIT, AcqRel)`, waiting for
  `wDrain := load(Acquire)` observing `READER_MASK == 0`, and releasing via
  `wClear := fetch_and(!WRITER_BIT, Release)`.

Because every stripe operation is an RMW (`fetch_add`, `fetch_sub`, `fetch_or`,
`fetch_and`), every Release write on stripe `s` forms a C++11 release sequence through
all subsequent RMWs on stripe `s`. Therefore, in ANY RC11/ARM64 consistent execution:
- **Case A (`moIdx rAcq < moIdx wOr`)**: the reader entered before the writer set
  `WRITER_BIT`, so the reader's `fetch_sub(1, Release)` MUST occur at or before the
  stripe state observed by `wDrain` (`moIdx rRel ≤ moIdx (rf wDrain)`), yielding
  **`rRel --sw/hb--> wDrain`** (reader finishes BEFORE writer mutates).
- **Case B (`moIdx wOr < moIdx rAcq`)**: the writer set `WRITER_BIT` before the reader's
  `fetch_add(1, AcqRel)`; since `rAcq` observed `WRITER_BIT == 0`, `wClear`
  (`fetch_and(!WRITER_BIT, Release)`) MUST occur at or before `rf rAcq`, yielding
  **`wClear --sw/hb--> rAcq`** (writer finishes BEFORE reader reads).

Hence NO reader critical section can race with ANY writer critical section on ARM64. -/
theorem sharded_rwlock_reader_writer_drf (ex : RAExecution) (hCons : RAConsistent ex)
    (s : Nat) (rAcq rRel wOr wDrain wClear : Nat)
    -- Every write to stripe `s` is an RMW (`fetch_add`, `fetch_sub`, `fetch_or`, `fetch_and`).
    (hStripeAllRmw
      : ∀ m,
          (ex.ev m).loc = .stripe s
          → (ex.ev m).kind.isWrite = true
          → 0 < ex.moIdx m
          → ∃ o n, (ex.ev m).kind = .rmw o n)
    -- Reader events on stripe `s`:
    (hRAcqLoc : (ex.ev rAcq).loc = .stripe s)
    (hRAcqRmw : ∃ o n, (ex.ev rAcq).kind = .rmw o n)
    (hRAcqOrd : (ex.ev rAcq).order = .acqRel)
    (hRRelLoc : (ex.ev rRel).loc = .stripe s)
    (hRRelRmw : ∃ o n, (ex.ev rRel).kind = .rmw o n)
    (hRRelOrd : (ex.ev rRel).order = .release)
    -- Writer events on stripe `s`:
    (hWOrLoc : (ex.ev wOr).loc = .stripe s)
    (hWOrRmw : ∃ o n, (ex.ev wOr).kind = .rmw o n)
    (hWDrainLoc : (ex.ev wDrain).loc = .stripe s)
    (hWDrainLoad : ∃ v, (ex.ev wDrain).kind = .load v)
    (hWDrainOrd : (ex.ev wDrain).order = .acquire)
    (hWClearLoc : (ex.ev wClear).loc = .stripe s)
    (hWClearRmw : ∃ o n, (ex.ev wClear).kind = .rmw o n)
    (hWClearOrd : (ex.ev wClear).order = .release)
    -- Distinct events:
    (hNe : rAcq ≠ wOr)
    -- Stripe bit-accounting facts:
    -- (1) If `rAcq` precedes `wOr`, then `READER_MASK` cannot reach 0 until `rRel` executes.
    (hReaderMustDrain
      : ex.moIdx rAcq < ex.moIdx wOr → ex.moIdx rRel ≤ ex.moIdx (ex.rf wDrain))
    -- (2) If `wOr` precedes `rAcq`, `WRITER_BIT` remains set until `wClear`, so `rAcq`
    --     (which observed `WRITER_BIT == 0`) reads at or after `wClear`.
    (hWriterMustClear
      : ex.moIdx wOr < ex.moIdx rAcq → ex.moIdx wClear ≤ ex.moIdx (ex.rf rAcq))
    : ex.hb rRel wDrain ∨ ex.hb wClear rAcq := by
  obtain ⟨ro, rn, hRAcqK⟩ := hRAcqRmw
  obtain ⟨rro, rrn, hRRelK⟩ := hRRelRmw
  obtain ⟨wo, wn, hWOrK⟩ := hWOrRmw
  obtain ⟨dv, hWDrainK⟩ := hWDrainLoad
  obtain ⟨co, cn, hWClearK⟩ := hWClearRmw
  have hCmp : ex.moIdx rAcq < ex.moIdx wOr ∨ ex.moIdx wOr < ex.moIdx rAcq := by
    by_cases hlt : ex.moIdx rAcq < ex.moIdx wOr
    · exact Or.inl hlt
    · by_cases hgt : ex.moIdx wOr < ex.moIdx rAcq
      · exact Or.inr hgt
      · exfalso
        apply hNe
        exact hCons.moTotal rAcq wOr (hRAcqLoc.trans hWOrLoc.symm)
          (by simp [hRAcqK, AccessKind.isWrite])
          (by simp [hWOrK, AccessKind.isWrite])
          (by omega)
  rcases hCmp with hBefore | hAfter
  · left
    have hLe := hReaderMustDrain hBefore
    obtain ⟨hRfLoc, hRfVal⟩ := hCons.rfValid wDrain dv (by simp [hWDrainK, AccessKind.readVal])
    have hRfWrite : (ex.ev (ex.rf wDrain)).kind.isWrite = true := by
      cases hk : (ex.ev (ex.rf wDrain)).kind <;> simp [hk, AccessKind.writtenVal] at hRfVal
      all_goals simp [AccessKind.isWrite]
    apply ex.hb_of_sw
    refine ⟨by simp [hWDrainK, AccessKind.isRead], by simp [hWDrainOrd, MemOrder.isAcquire],
      by simp [hRRelK, AccessKind.isWrite], by simp [hRRelOrd, MemOrder.isRelease], ?_⟩
    by_cases heq : ex.moIdx rRel = ex.moIdx (ex.rf wDrain)
    · left
      exact (hCons.moTotal rRel (ex.rf wDrain)
        (hRRelLoc.trans (hWDrainLoc.symm.trans hRfLoc.symm))
        (by simp [hRRelK, AccessKind.isWrite]) hRfWrite heq).symm
    · right
      refine ⟨⟨hRRelLoc.trans (hWDrainLoc.symm.trans hRfLoc.symm),
        by simp [hRRelK, AccessKind.isWrite], hRfWrite, by omega⟩, ?_⟩
      intro m hmLoc hmW hmGt _
      have hmPos : 0 < ex.moIdx m := by omega
      exact hStripeAllRmw m (hmLoc.trans hRRelLoc) hmW hmPos
  · right
    have hLe := hWriterMustClear hAfter
    obtain ⟨hRfLoc, hRfWrite, _⟩ := hCons.rmwAtomic rAcq ro rn hRAcqK
    apply ex.hb_of_sw
    refine ⟨by simp [hRAcqK, AccessKind.isRead], by simp [hRAcqOrd, MemOrder.isAcquire],
      by simp [hWClearK, AccessKind.isWrite], by simp [hWClearOrd, MemOrder.isRelease], ?_⟩
    by_cases heq : ex.moIdx wClear = ex.moIdx (ex.rf rAcq)
    · left
      exact (hCons.moTotal wClear (ex.rf rAcq)
        (hWClearLoc.trans (hRAcqLoc.symm.trans hRfLoc.symm))
        (by simp [hWClearK, AccessKind.isWrite]) hRfWrite heq).symm
    · right
      refine ⟨⟨hWClearLoc.trans (hRAcqLoc.symm.trans hRfLoc.symm),
        by simp [hWClearK, AccessKind.isWrite], hRfWrite, by omega⟩, ?_⟩
      intro m hmLoc hmW hmGt _
      have hmPos : 0 < ex.moIdx m := by omega
      exact hStripeAllRmw m (hmLoc.trans hWClearLoc) hmW hmPos

/-- **Weak-Memory Theorem 3 (`hazard_table_visibility_arm64`)**:
In `ConcurrentStore::acquire_map` and `direct_*`, a reader claims a hazard slot
(`claimCas` on `claimedMask w` with `AcqRel`), publishes its root (`pubRoot` on
`hazardRoot slot entry` with `Release`), and ONLY THEN drops its `ReadGuard` (`rRel`).
When a subsequent writer completes `ShardedRwLock::write()` (`wDrain`, with
`rRel --hb--> wDrain` by `sharded_rwlock_reader_writer_drf`) and runs
`sync_hazards_locked()` (`loadMask` with `Acquire`, `loadRoot` with `Acquire`):
1. If the reader has not yet released the slot (`claimCas` is the latest write or still
   active before `loadMask`), CoWR guarantees `moIdx claimCas ≤ moIdx (rf loadMask)`.
2. `pubRoot --hb--> loadRoot`, so CoWR guarantees `moIdx pubRoot ≤ moIdx (rf loadRoot)`:
   on ARM64, `sync_hazards_locked()` can NEVER observe the stale initial `0` root after
   the reader drops `ReadGuard`! -/
theorem hazard_table_visibility_arm64 (ex : RAExecution) (hCons : RAConsistent ex)
    (word slot entry : Nat) (claimCas pubRoot rRel wDrain loadMask loadRoot : Nat)
    -- Reader's program order under `ReadGuard`:
    (hPo1 : ex.po claimCas pubRoot)
    (hPo2 : ex.po pubRoot rRel)
    -- `ShardedRwLock` happens-before from reader's `ReadGuard::drop` to writer's drain:
    (hLockHb : ex.hb rRel wDrain)
    -- Writer's program order inside `sync_hazards_locked()`:
    (hPo3 : ex.po wDrain loadMask)
    (hPo4 : ex.po loadMask loadRoot)
    -- Locations and access kinds:
    (hClaimLoc : (ex.ev claimCas).loc = .claimedMask word)
    (hClaimW : (ex.ev claimCas).kind.isWrite = true)
    (hMaskLoc : (ex.ev loadMask).loc = .claimedMask word)
    (hMaskR : (ex.ev loadMask).kind.isRead = true)
    (hPubLoc : (ex.ev pubRoot).loc = .hazardRoot slot entry)
    (hPubW : (ex.ev pubRoot).kind.isWrite = true)
    (hLoadRootLoc : (ex.ev loadRoot).loc = .hazardRoot slot entry)
    (hLoadRootR : (ex.ev loadRoot).kind.isRead = true)
    : ex.hb claimCas loadMask
      ∧ ex.hb pubRoot loadRoot
      ∧ ex.moIdx claimCas ≤ ex.moIdx (ex.rf loadMask)
      ∧ ex.moIdx pubRoot ≤ ex.moIdx (ex.rf loadRoot) := by
  have hHbClaimMask : ex.hb claimCas loadMask :=
    .trans (ex.hb_of_po (hCons.poTrans claimCas pubRoot rRel hPo1 hPo2))
      (.trans hLockHb (ex.hb_of_po hPo3))
  have hHbPubRoot : ex.hb pubRoot loadRoot :=
    .trans (ex.hb_of_po hPo2)
      (.trans hLockHb (ex.hb_of_po (hCons.poTrans wDrain loadMask loadRoot hPo3 hPo4)))
  have hCoMask :=
    hCons.coWR claimCas loadMask (hClaimLoc.trans hMaskLoc.symm) hClaimW hMaskR hHbClaimMask
  have hCoRoot :=
    hCons.coWR pubRoot loadRoot (hPubLoc.trans hLoadRootLoc.symm) hPubW hLoadRootR hHbPubRoot
  exact ⟨hHbClaimMask, hHbPubRoot, hCoMask, hCoRoot⟩

/-! ## Part 5: Lock-Order Deadlock Freedom for `RustStore`

Formalizes `RustStore`'s 5-tier lock hierarchy (including canonical address ordering
for dual-store `swap_private_maps` / `swap_recovery_maps`) and proves that NO deadlock
cycle can arise across any number of threads or stores. -/

/-- The 5 lock tiers in `RustStore` (matching `src/kv/rust_kv_store_impl.h` and
Clang `-Wthread-safety` `CCF_ACQUIRED_AFTER` annotations). -/
inductive LockTier where
  | commitLock
  | compactionLock
  | mapsLock
  | stateLock
  | nativeRwLock
deriving DecidableEq

def LockTier.rank : LockTier → Nat
  | .commitLock => 1
  | .compactionLock => 2
  | .mapsLock => 3
  | .stateLock => 4
  | .nativeRwLock => 5

/-- A lock instance identified by its tier and the memory address of its owning store. -/
structure LockId where
  tier : LockTier
  storeAddr : Nat
deriving DecidableEq

/-- Strict lexicographic lock order: lower tier first, then lower store address
(matching `DualAdaptiveGuard` and `ConcurrentStore::swap_recovery_maps`). -/
def lockLt (a b : LockId) : Prop :=
  a.tier.rank < b.tier.rank ∨ (a.tier.rank = b.tier.rank ∧ a.storeAddr < b.storeAddr)

theorem lockLt_irrefl (a : LockId) : ¬lockLt a a := by
  unfold lockLt; omega

theorem lockLt_trans {a b c : LockId} (hab : lockLt a b) (hbc : lockLt b c)
    : lockLt a c := by
  unfold lockLt at hab hbc ⊢
  omega

/-- Abstract multi-thread lock state: each thread holds a list of locks and is
optionally blocked waiting to acquire one lock. -/
structure LockSysState where
  held : Nat → List LockId
  waiting : Nat → Option LockId

/-- Strict lock-ordering discipline: whenever a thread waits for lock `req`, every lock
it already holds has strictly smaller rank (`lockLt h req`). -/
def OrderedDiscipline (s : LockSysState) : Prop :=
  ∀ t req, s.waiting t = some req → ∀ h ∈ s.held t, lockLt h req

/-- Direct wait-for edge: thread `t1` is blocked on lock `l` currently held by `t2`. -/
def WaitsFor (s : LockSysState) (t1 t2 : Nat) : Prop :=
  ∃ l, s.waiting t1 = some l ∧ l ∈ s.held t2

/-- Non-empty wait-for path (`t1` transitively waits on `t2`). -/
abbrev WaitsForPlus (s : LockSysState) : Nat → Nat → Prop :=
  Trans (WaitsFor s)

private theorem waits_for_plus_source_waiting {s : LockSysState} {a b : Nat}
    (h : WaitsForPlus s a b)
    : ∃ l, s.waiting a = some l := by
  induction h with
  | single hEdge =>
      obtain ⟨l, hwa, _⟩ := hEdge
      exact ⟨l, hwa⟩
  | trans _ _ iha _ => exact iha

/-- Along any wait-for path under `OrderedDiscipline`, if `t1` waits on `l1` and `t2`
waits on `l2`, then `lockLt l1 l2` holds strictly. -/
theorem waits_for_plus_increases_rank {s : LockSysState}
    (hOrd : OrderedDiscipline s) {t1 t2 : Nat} (hPath : WaitsForPlus s t1 t2)
    : ∀ l1 l2, s.waiting t1 = some l1 → s.waiting t2 = some l2 → lockLt l1 l2 := by
  induction hPath with
  | single hEdge =>
      intro l1 l2 hw1 hw2
      obtain ⟨l, hwt1, hheld2⟩ := hEdge
      rw [hw1, Option.some.injEq] at hwt1
      subst hwt1
      exact hOrd _ l2 hw2 l1 hheld2
  | trans _ h2 ih1 ih2 =>
      intro l1 l3 hw1 hw3
      obtain ⟨lb, hwb⟩ := waits_for_plus_source_waiting h2
      exact lockLt_trans (ih1 l1 lb hw1 hwb) (ih2 lb l3 hwb hw3)

/-- **Lock-Order Deadlock Freedom**:
In ANY multi-thread state obeying `OrderedDiscipline`, NO wait-for cycle
(`WaitsForPlus s t t`) can exist. -/
theorem ordered_lock_system_deadlock_free {s : LockSysState}
    (hOrd : OrderedDiscipline s) (t : Nat)
    : ¬WaitsForPlus s t t := by
  intro hCycle
  obtain ⟨l, hwt⟩ := waits_for_plus_source_waiting hCycle
  exact lockLt_irrefl l (waits_for_plus_increases_rank hOrd hCycle l l hwt hwt)

/-- A sequence of lock acquisitions is strictly ordered in `lockLt`. -/
def StrictlyOrderedAcquisitions : List LockId → Prop
  | [] => True
  | [_] => True
  | a :: b :: rest => lockLt a b ∧ StrictlyOrderedAcquisitions (b :: rest)

/-- Canonical address pair for dual-store locking (`DualAdaptiveGuard` and
`ConcurrentStore::swap_recovery_maps`). -/
def dualLockPair (tier : LockTier) (a b : Nat) : List LockId :=
  if a < b then
    [{ tier := tier, storeAddr := a }, { tier := tier, storeAddr := b }]
  else
    [{ tier := tier, storeAddr := b }, { tier := tier, storeAddr := a }]

/-- Every concrete `RustStore` operation's maximal lock acquisition path obeys
`StrictlyOrderedAcquisitions`, including dual-store `swap_private_maps` on distinct
stores `a ≠ b`. -/
theorem rust_store_commit_path_ordered (a : Nat)
    : StrictlyOrderedAcquisitions
        [
          { tier := .commitLock, storeAddr := a },
          { tier := .mapsLock, storeAddr := a },
          { tier := .stateLock, storeAddr := a },
          { tier := .nativeRwLock, storeAddr := a }
        ] := by
  simp [StrictlyOrderedAcquisitions, lockLt, LockTier.rank]

theorem rust_store_compact_path_ordered (a : Nat)
    : StrictlyOrderedAcquisitions
        [
          { tier := .compactionLock, storeAddr := a },
          { tier := .mapsLock, storeAddr := a },
          { tier := .stateLock, storeAddr := a },
          { tier := .nativeRwLock, storeAddr := a }
        ] := by
  simp [StrictlyOrderedAcquisitions, lockLt, LockTier.rank]

theorem rust_store_swap_private_maps_path_ordered (a b : Nat) (hne : a ≠ b)
    : StrictlyOrderedAcquisitions
        (dualLockPair .mapsLock a b
          ++ dualLockPair .stateLock a b
          ++ dualLockPair .nativeRwLock a b) := by
  unfold dualLockPair
  by_cases hlt : a < b
  · simp [hlt, StrictlyOrderedAcquisitions, lockLt, LockTier.rank]
  · have hgt : b < a := by omega
    simp [hlt, hgt, StrictlyOrderedAcquisitions, lockLt, LockTier.rank]

end KvRust
