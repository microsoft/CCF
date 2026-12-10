// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "apply_changes.h"
#include "ccf/crypto/sha256_hash.h"
#include "ccf/ds/locking.h"
#include "ccf/kv/read_only_store.h"
#include "deserialise.h"
#include "ds/internal_logger.h"
#include "kv/claims.h"
#include "kv/committable_tx.h"
#include "kv/ledger_chunker_interface.h"
#include "kv/snapshot.h"
#include "kv/untyped_map.h"
#include "kv_serialiser.h"
#include "kv_types.h"

#include <algorithm>
#include <atomic>
#include <format>
#include <memory>

namespace ccf::kv
{
  enum class StoreReadiness : uint8_t
  {
    Unavailable,
    InstallingSnapshot,
    Ready,
    Failed
  };

  class StoreState
  {
  protected:
    // All collections of Map must be ordered so that we lock their contained
    // maps in a stable order. The order here is by map name. The version
    // indicates the version at which the Map was created.
    using Maps = std::map<
      std::string,
      std::pair<ccf::kv::Version, std::shared_ptr<untyped::Map>>>;
    ccf::ds::Mutex maps_lock;
    Maps maps;

    ccf::ds::Mutex version_lock;
    std::atomic<Version> version = 0;
    std::atomic<Version> compacted = 0;

    // Calls to Store::commit are made atomic by taking this lock.
    ccf::ds::Mutex commit_lock;

    // Term at which write future transactions should be committed.
    std::atomic<Term> term_of_next_version = 0;

    // Term at which the last entry was committed. Further transactions
    // should read in that term. Note that it is assumed that the history of
    // terms of past transactions is kept track of by and specified by the
    // caller on rollback
    Term term_of_last_version = 0;

    Version last_replicated = 0;
    // Version of the latest committable entry (signature) known to this
    // store, whether committed by this store, deserialised from the ledger or
    // from another node, or the version at which a snapshot was installed.
    // Always <= version: rollback() clamps it.
    Version last_committable = 0;

    // Advances when map history is invalidated by rollback, installation, or
    // replacement. Each map records the last store epoch observed by its
    // history, including subsequent writes.
    Version validity_epoch CCF_GUARDED_BY(version_lock) = 0;
    // Written only under version_lock; atomic so check_rollback_count() can
    // read it without contending on version_lock.
    std::atomic<Version> rollback_count = 0;

    std::unordered_map<Version, std::tuple<std::unique_ptr<PendingTx>, bool>>
      pending_txs;

  public:
    void clear()
    {
      // StoreState is only a base of the store, so it cannot name it.
      KV_TRACE(trace::unsupported(nullptr, "store clear"));
      ccf::ds::MutexGuard mguard(maps_lock);
      ccf::ds::MutexGuard vguard(version_lock);

      maps.clear();
      pending_txs.clear();

      version = 0;
      compacted = 0;
      term_of_next_version = 0;
      term_of_last_version = 0;

      last_replicated = 0;
      last_committable = 0;
      validity_epoch = 0;
      rollback_count = 0;
    }
  };

  class Store : public AbstractStore,
                public StoreState,
                public ExecutionWrapperStore,
                public ReadOnlyStore
  {
  private:
    using Hooks = std::map<std::string, ccf::kv::untyped::Map::CommitHook>;
    using MapHooks = std::map<std::string, ccf::kv::untyped::Map::MapHook>;
    Hooks global_hooks;
    MapHooks map_hooks;

    std::atomic<std::shared_ptr<Consensus>> consensus = nullptr;
    std::shared_ptr<TxHistory> history = nullptr;
    std::shared_ptr<ILedgerChunker> chunker = nullptr;
    EncryptorPtr encryptor = nullptr;
    SnapshotterPtr snapshotter = nullptr;
    size_t max_transaction_size = max_serialised_entry_size;

    // If true, use historical ledger secrets to deserialise entries
    const bool is_historical = false;

    // Store-level flags (AbstractStore::StoreFlag) influencing behaviour such
    // as snapshot and ledger chunk decisions. Atomic because _unsafe accessors
    // may be called from different threads without a common lock.
    std::atomic<uint8_t> flags = 0;

    std::atomic<StoreReadiness> readiness = StoreReadiness::Ready;

    // Holds the lock of every map in a collection for its lifetime, releasing
    // them on every exit path. The collection must not change while held.
    class ScopedMapLocks
    {
    private:
      Maps& maps;

    public:
      explicit ScopedMapLocks(Maps& maps_) : maps(maps_)
      {
        for (auto& [_, entry] : maps)
        {
          entry.second->lock();
        }
      }

      ~ScopedMapLocks()
      {
        for (auto& [_, entry] : maps)
        {
          entry.second->unlock();
        }
      }

      ScopedMapLocks(const ScopedMapLocks&) = delete;
      ScopedMapLocks& operator=(const ScopedMapLocks&) = delete;
    };

    bool commit_deserialised(
      OrderedChanges& changes,
      Version v,
      Term term,
      const MapCollection& new_maps,
      ccf::kv::ConsensusHookPtrs& hooks,
      bool track_deletes_on_missing_keys,
      bool committable) override
    {
      KV_TRACE(trace::unsupported(this, "commit deserialised"));
      std::unique_lock<ccf::ds::Mutex> maps_guard(maps_lock, std::defer_lock);
      if (!new_maps.empty())
      {
        maps_guard.lock();
      }

      auto c = apply_changes(
        changes,
        [v]() { return v; },
        hooks,
        new_maps,
        std::nullopt,
        track_deletes_on_missing_keys);
      if (!c.has_value())
      {
        LOG_FAIL_FMT("Failed to commit deserialised Tx at version {}", v);
        return false;
      }
      {
        std::lock_guard<ccf::ds::Mutex> vguard(version_lock);
        version = v;
        last_replicated = version;
        term_of_last_version = term;
        if (committable)
        {
          // Replayed signatures count towards committable_gap(), so that a
          // node which later becomes primary does not see a stale gap.
          // committable is derived from the tables written by the entry, and
          // the signature itself is only verified by the caller after this
          // returns. If that verification fails, version and last_committable
          // both remain at v until the entry is re-applied, when fill_maps()
          // rolls back to v - 1 and clamps last_committable with it. The gap
          // can then briefly undercount, which only delays an on-demand
          // signature; the periodic signature task does not depend on it.
          last_committable = v;
        }
      }
      return true;
    }

    Version next_version_unsafe()
    {
      // Get the next global version
      ++version;

      // Version was previously signed, with negative values representing
      // deletions. Maintain this restriction for compatibility with old code.
      if (version > std::numeric_limits<int64_t>::max())
      {
        LOG_FAIL_FMT("KV version too large - wrapping to 0");
        version = 0;
      }

      // Further transactions should read in the commit term
      term_of_last_version = term_of_next_version;

      return version;
    }

    TxID current_txid_unsafe()
    {
      // version_lock should be first acquired
      return {term_of_last_version, version};
    }

  public:
    explicit Store(bool is_historical_ = false) : is_historical(is_historical_)
    {
      KV_TRACE(trace::store_create(this));
    }

    ~Store() override
    {
      KV_TRACE(trace::store_end(this));
    }

    Store(const Store& that) = delete;

    void set_readiness(StoreReadiness readiness_)
    {
      readiness.store(readiness_, std::memory_order_release);
    }

    [[nodiscard]] StoreReadiness get_readiness() const
    {
      return readiness.load(std::memory_order_acquire);
    }

    [[nodiscard]] bool is_ready() const
    {
      return get_readiness() == StoreReadiness::Ready;
    }

    std::shared_ptr<Consensus> get_consensus() override
    {
      return consensus.load();
    }

    void set_consensus(const std::shared_ptr<Consensus>& consensus_)
    {
      consensus.store(consensus_);
    }

    std::shared_ptr<TxHistory> get_history() override
    {
      return history;
    }

    void set_history(const std::shared_ptr<TxHistory>& history_)
    {
      KV_TRACE(if (history_) {
        trace::unsupported(this, "transaction history machinery");
      });
      history = history_;
    }

    std::shared_ptr<ILedgerChunker> get_chunker() override
    {
      return chunker;
    }

    void set_chunker(const std::shared_ptr<ILedgerChunker>& chunker_)
    {
      KV_TRACE(
        if (chunker_) { trace::unsupported(this, "ledger chunk machinery"); });
      chunker = chunker_;
    }

    void set_encryptor(const EncryptorPtr& encryptor_)
    {
      encryptor = encryptor_;
    }

    EncryptorPtr get_encryptor() override
    {
      return encryptor;
    }

    void set_max_transaction_size(size_t max_transaction_size_)
    {
      // The limit covers the whole ledger entry, so it can never usefully
      // exceed the largest entry the header can describe, nor the largest
      // buffer the allocator can produce
      static const size_t max_allocatable = std::vector<uint8_t>().max_size();
      const auto effective_max =
        std::min(max_serialised_entry_size, max_allocatable);
      if (max_transaction_size_ > effective_max)
      {
        throw std::logic_error(std::format(
          "Configured maximum transaction size {} exceeds the largest "
          "serialisable ledger entry size {}",
          max_transaction_size_,
          effective_max));
      }
      max_transaction_size = max_transaction_size_;
    }

    [[nodiscard]] size_t get_max_transaction_size() const override
    {
      return max_transaction_size;
    }

    void set_snapshotter(const SnapshotterPtr& snapshotter_)
    {
      KV_TRACE(
        if (snapshotter_) { trace::unsupported(this, "snapshot machinery"); });
      snapshotter = snapshotter_;
    }

    /** Get a map by name, iff it exists at the given version.
     *
     * This means a prior transaction must have created the map, and
     * successfully committed at a version <= v. If this has not happened (the
     * map has never been created, or never been committed, or committed at a
     * later version) this will return nullptr.
     *
     * @param v Version at which the map must exist
     * @param map_name Name of requested map
     *
     * @return Abstract shared-owning pointer to requested map, or nullptr if no
     * such map exists
     */
    std::shared_ptr<AbstractMap> get_map(
      ccf::kv::Version v, const std::string& map_name) override
    {
      std::lock_guard<ccf::ds::Mutex> mguard(maps_lock);
      return get_map_internal(v, map_name);
    }

    std::shared_ptr<AbstractMap> get_map_unsafe(
      ccf::kv::Version v, const std::string& map_name) override
    {
      return get_map_internal(v, map_name);
    }

    std::shared_ptr<ccf::kv::untyped::Map> get_map_internal(
      ccf::kv::Version v, const std::string& map_name)
    {
      auto search = maps.find(map_name);
      if (search != maps.end())
      {
        const auto& [map_creation_version, map_ptr] = search->second;
        if (v >= map_creation_version || map_creation_version == NoVersion)
        {
          return map_ptr;
        }
      }

      return nullptr;
    }

    /** Transfer ownership of a dynamically created map to this Store.
     *
     * Should be called as part of the commit process, once a transaction is
     * known to be conflict-free and has been assigned a unique Version. This
     * publishes dynamically created Maps so they can be retrieved via get_map
     * in future transactions.
     *
     * @param v Version at which map is being committed/created
     * @param map_ Map to add
     */
    void add_dynamic_map(
      ccf::kv::Version v, const std::shared_ptr<AbstractMap>& map_) override
    {
      KV_TRACE(if (trace::context().tx == 0) {
        trace::unsupported(this, "map publication outside transaction");
      });
      auto map = std::dynamic_pointer_cast<ccf::kv::untyped::Map>(map_);
      if (map == nullptr)
      {
        throw std::logic_error(std::format(
          "Can't add dynamic map - {} is not of expected type",
          map_->get_name()));
      }

      const auto map_name = map->get_name();
      if (get_map_unsafe(v, map_name) != nullptr)
      {
        throw std::logic_error(std::format(
          "Can't add dynamic map - already have a map named {}", map_name));
      }

      LOG_DEBUG_FMT("Adding newly created map '{}' at version {}", map_name, v);
      maps[map_name] = std::make_pair(v, map);

      {
        // If we have any hooks for the given map name, set them on this new map
        const auto global_it = global_hooks.find(map_name);
        if (global_it != global_hooks.end())
        {
          map->set_global_hook(global_it->second);
        }

        const auto map_it = map_hooks.find(map_name);
        if (map_it != map_hooks.end())
        {
          map->set_map_hook(map_it->second);
        }
      }
    }

    std::unique_ptr<AbstractSnapshot> snapshot_unsafe_maps(Version v) override
    {
      auto cv = compacted_version();
      if (v < cv)
      {
        throw std::logic_error(std::format(
          "Cannot snapshot at version {} which is earlier than last "
          "compacted version {} ",
          v,
          cv));
      }

      if (v > current_version())
      {
        throw std::logic_error(std::format(
          "Cannot snapshot at version {} which is later than current "
          "version {} ",
          v,
          current_version()));
      }

      auto snapshot = std::make_unique<StoreSnapshot>(v);

      {
        for (auto& it : maps)
        {
          auto& [_, map] = it.second;
          snapshot->add_map_snapshot(map->snapshot(v));
        }

        auto h = get_history();
        if (h)
        {
          snapshot->add_hash_at_snapshot(h->get_raw_leaf(v));
        }

        auto c = get_consensus();
        if (c)
        {
          snapshot->add_view_history(c->get_view_history(v));
        }
      }

      return snapshot;
    }

    void lock_maps() CCF_ACQUIRE(maps_lock) override
    {
      maps_lock.lock();
      for (auto& it : maps)
      {
        auto& [_, map] = it.second;
        map->lock();
      }
    }

    void unlock_maps() CCF_RELEASE(maps_lock) override
    {
      for (auto& it : maps)
      {
        auto& [_, map] = it.second;
        map->unlock();
      }
      maps_lock.unlock();
    }

    std::vector<uint8_t> serialise_snapshot(
      std::unique_ptr<AbstractSnapshot> snapshot) override
    {
      auto e = get_encryptor();
      // Snapshots capture the entire committed state and are legitimately
      // larger than any single transaction, so max_transaction_size does not
      // apply to them.
      return snapshot->serialise(e);
    }

    ApplyResult deserialise_snapshot(
      const uint8_t* data,
      size_t size,
      ccf::kv::ConsensusHookPtrs& hooks,
      std::vector<Version>* view_history = nullptr,
      bool public_only = false) override
    {
      return deserialise_snapshot_internal(
        data,
        size,
        nullptr,
        hooks,
        view_history,
        public_only,
        nullptr,
        nullptr);
    }

    /** Public maps captured while deserialising a snapshot's public domain
     * (see deserialise_public_snapshot_capturing()), so that a later
     * deserialisation of the same snapshot can install their states rather
     * than deserialising a second copy. States are persistent, so holding them
     * shares structure with the store they were installed in.
     *
     * Opaque and move-only: only a Store can create one or read it, so each
     * captured state stays paired with the version and digest of the
     * serialised bytes it was deserialised from.
     */
    class SnapshotPublicMaps
    {
    public:
      SnapshotPublicMaps(const SnapshotPublicMaps&) = delete;
      SnapshotPublicMaps& operator=(const SnapshotPublicMaps&) = delete;
      SnapshotPublicMaps(SnapshotPublicMaps&&) noexcept = default;
      SnapshotPublicMaps& operator=(SnapshotPublicMaps&&) noexcept = default;
      ~SnapshotPublicMaps() = default;

    private:
      friend class Store;

      struct CapturedMap
      {
        Version version;
        ccf::kv::untyped::State state;
        // Digest of the map's serialised state in the snapshot, binding the
        // captured state to those exact bytes
        ccf::crypto::Sha256Hash serialised_digest;
      };

      SnapshotPublicMaps() = default;

      Version snapshot_version = NoVersion;
      std::map<std::string, CapturedMap> maps;
    };

    /** As deserialise_snapshot() with public_only, also capturing every
     * deserialised public map. captured is set on success, and empty
     * otherwise.
     */
    ApplyResult deserialise_public_snapshot_capturing(
      const uint8_t* data,
      size_t size,
      ccf::kv::ConsensusHookPtrs& hooks,
      std::vector<Version>* view_history,
      std::optional<SnapshotPublicMaps>& captured)
    {
      captured.reset();
      return deserialise_snapshot_internal(
        data, size, nullptr, hooks, view_history, true, &captured, nullptr);
    }

    /** As deserialise_snapshot(), for all domains, but decrypts the private
     * domain in place in data, so that no second buffer of its size is
     * needed. The contents of data are unspecified afterwards.
     *
     * If public_maps is set, it must have been captured from this snapshot:
     * every public map in the snapshot must match a captured map (same name,
     * version and serialised bytes, compared by digest) and every captured map
     * must be in the snapshot. The captured states are then installed, rather
     * than deserialised again.
     */
    ApplyResult deserialise_snapshot_in_place(
      std::span<uint8_t> data,
      ccf::kv::ConsensusHookPtrs& hooks,
      std::vector<Version>* view_history = nullptr,
      const SnapshotPublicMaps* public_maps = nullptr)
    {
      return deserialise_snapshot_internal(
        data.data(),
        data.size(),
        data.data(),
        hooks,
        view_history,
        false,
        nullptr,
        public_maps);
    }

  private:
    // mutable_data is either nullptr, or data, writable. At most one of
    // capture_public_maps and reuse_public_maps is set.
    ApplyResult deserialise_snapshot_internal(
      const uint8_t* data,
      size_t size,
      uint8_t* mutable_data,
      ccf::kv::ConsensusHookPtrs& hooks,
      std::vector<Version>* view_history,
      bool public_only,
      std::optional<SnapshotPublicMaps>* capture_public_maps,
      const SnapshotPublicMaps* reuse_public_maps)
    {
      KV_TRACE(trace::unsupported(this, "snapshot import"));
      auto e = get_encryptor();
      auto d = RawKvStoreDeserialiser(
        e,
        public_only ? ccf::kv::SecurityDomain::PUBLIC :
                      std::optional<ccf::kv::SecurityDomain>());

      ccf::kv::Term term = 0;
      ccf::kv::EntryFlags entry_flags = {};
      auto v_ = mutable_data != nullptr ?
        d.init_in_place(mutable_data, size, term, entry_flags, is_historical) :
        d.init(data, size, term, entry_flags, is_historical);
      if (!v_.has_value())
      {
        LOG_FAIL_FMT("Initialisation of deserialise object failed");
        return ApplyResult::FAIL;
      }
      auto v = v_.value();
      if (
        reuse_public_maps != nullptr &&
        reuse_public_maps->snapshot_version != v)
      {
        LOG_FAIL_FMT(
          "Public maps were captured from a snapshot at {}, not {}",
          reuse_public_maps->snapshot_version,
          v);
        return ApplyResult::FAIL;
      }
      SnapshotPublicMaps captured;
      captured.snapshot_version = v;
      size_t reused_count = 0;

      std::shared_ptr<TxHistory> h = nullptr;
      std::vector<uint8_t> hash_at_snapshot;
      std::vector<Version> view_history_;
      {
        std::lock_guard<ccf::ds::Mutex> mguard(maps_lock);

        // maps_lock serialises epoch allocation; publish it only on apply.
        const auto snapshot_epoch = current_validity_epoch() + 1;
        OrderedChanges changes;
        MapCollection new_maps;

        {
          // Existing maps are locked while the snapshot is parsed, and released
          // however parsing ends, including on failure
          ScopedMapLocks map_locks(maps);

          h = get_history();
          if (h)
          {
            hash_at_snapshot = d.deserialise_raw();
          }

          if (view_history != nullptr)
          {
            view_history_ = d.deserialise_view_history();
          }

          for (auto r = d.start_map(); r.has_value(); r = d.start_map())
          {
            const auto& map_name = r.value();

            std::shared_ptr<ccf::kv::untyped::Map> map = nullptr;

            auto search = maps.find(map_name);
            if (search == maps.end())
            {
              map = std::make_shared<ccf::kv::untyped::Map>(this, map_name);
              new_maps[map_name] = map;
              LOG_DEBUG_FMT(
                "Creating map {} while deserialising snapshot at version {}",
                map_name,
                v);
            }
            else
            {
              map = search->second.second;
            }

            auto changes_search = changes.find(map_name);
            if (changes_search != changes.end())
            {
              LOG_FAIL_FMT("Failed to deserialise snapshot at version {}", v);
              LOG_DEBUG_FMT("Multiple writes on map {}", map_name);
              return ApplyResult::FAIL;
            }

            ccf::kv::untyped::ChangeSetPtr deserialised_snapshot_changes =
              nullptr;
            if (
              (capture_public_maps != nullptr ||
               reuse_public_maps != nullptr) &&
              ccf::kv::get_security_domain(map_name) == SecurityDomain::PUBLIC)
            {
              const auto [map_version, serialised_state] =
                map->read_snapshot_entry(d);
              const ccf::crypto::Sha256Hash serialised_digest(
                serialised_state.data(), serialised_state.size());

              if (reuse_public_maps != nullptr)
              {
                const auto captured_it = reuse_public_maps->maps.find(map_name);
                if (
                  captured_it == reuse_public_maps->maps.end() ||
                  captured_it->second.version != map_version ||
                  captured_it->second.serialised_digest != serialised_digest)
                {
                  LOG_FAIL_FMT(
                    "Public map {} in snapshot at {} does not match the "
                    "captured public maps",
                    map_name,
                    v);
                  return ApplyResult::FAIL;
                }
                deserialised_snapshot_changes =
                  ccf::kv::untyped::Map::make_snapshot_changes(
                    captured_it->second.state, map_version, snapshot_epoch);
                ++reused_count;
              }
              else
              {
                auto state = ccf::kv::untyped::Map::deserialise_snapshot_state(
                  serialised_state);
                captured.maps.emplace(
                  map_name,
                  SnapshotPublicMaps::CapturedMap{
                    map_version, state, serialised_digest});
                deserialised_snapshot_changes =
                  ccf::kv::untyped::Map::make_snapshot_changes(
                    std::move(state), map_version, snapshot_epoch);
              }
            }
            else
            {
              deserialised_snapshot_changes =
                map->deserialise_snapshot_changes(d, snapshot_epoch);
            }

            // Take ownership of the produced change set, store it to be
            // committed later
            changes.emplace_hint(
              changes_search,
              std::piecewise_construct,
              std::forward_as_tuple(map_name),
              std::forward_as_tuple(
                map, std::move(deserialised_snapshot_changes)));
          }
        }

        // Each captured map matched a distinct map in the snapshot, so this
        // also rules out captured maps which are absent from the snapshot
        if (
          reuse_public_maps != nullptr &&
          reused_count != reuse_public_maps->maps.size())
        {
          LOG_FAIL_FMT(
            "Snapshot at {} contains {} of {} captured public maps",
            v,
            reused_count,
            reuse_public_maps->maps.size());
          return ApplyResult::FAIL;
        }

        // Each map is committed at a different version, independently of the
        // overall snapshot version. The commit versions for each map are
        // contained in the snapshot and applied when the snapshot is committed.
        bool track_deletes_on_missing_keys = false;
        auto r = apply_changes(
          changes,
          [&]() {
            ccf::ds::MutexGuard vguard(version_lock);
            validity_epoch = snapshot_epoch;
            return NoVersion;
          },
          hooks,
          new_maps,
          std::nullopt,
          track_deletes_on_missing_keys);
        if (!r.has_value())
        {
          LOG_FAIL_FMT(
            "Failed to commit deserialised snapshot at version {}", v);
          return ApplyResult::FAIL;
        }

        {
          std::lock_guard<ccf::ds::Mutex> vguard(version_lock);
          version = v;
          last_replicated = v;
          // Snapshots are only generated at signature seqnos
          last_committable = v;
        }
      }

      if (h)
      {
        if (!h->init_from_snapshot(hash_at_snapshot))
        {
          return ApplyResult::FAIL;
        }
      }

      if (view_history != nullptr)
      {
        *view_history = std::move(view_history_);
      }

      if (capture_public_maps != nullptr)
      {
        *capture_public_maps = std::move(captured);
      }

      return ApplyResult::PASS;
    }

  public:
    void compact(Version v) override
    {
#ifdef CCF_KV_TRACING
      trace::Environment trace_environment;
#endif
      // This is called when the store will never be rolled back to any
      // state before the specified version.
      // No transactions can be prepared or committed during compaction.

      if (snapshotter)
      {
        auto c = get_consensus();
        bool generate_snapshot = c && c->is_primary();
        snapshotter->commit(v, generate_snapshot);
      }

      if (chunker)
      {
        chunker->compacted_to(v);
      }

      std::lock_guard<ccf::ds::Mutex> mguard(maps_lock);

      if (v > current_version())
      {
#ifdef CCF_KV_TRACING
        if (trace::enabled())
        {
          // The no-op is only traced faithfully if no version was allocated
          // since the check above.
          std::lock_guard<ccf::ds::Mutex> trace_vguard(version_lock);
          if (v <= version)
          {
            trace::unsupported(
              this, "above-head compaction overlaps version allocation");
          }
          trace::compact(this, compacted, v);
        }
#endif
        return;
      }

      for (auto& it : maps)
      {
        auto& [_, map] = it.second;
        map->lock();
      }

      for (auto& it : maps)
      {
        auto& [_, map] = it.second;
        map->compact(v);
      }

      KV_TRACE(trace::compact(this, v, v));
      for (auto& it : maps)
      {
        auto& [_, map] = it.second;
        map->unlock();
      }

      {
        std::lock_guard<ccf::ds::Mutex> vguard(version_lock);
        compacted = v;

        auto h = get_history();
        if (h)
        {
          h->compact(v);
        }
      }

      for (auto& it : maps)
      {
        auto& [_, map] = it.second;
        map->post_compact();
      }
    }

    void rollback(const TxID& tx_id, Term term_of_next_version_) override
    {
#ifdef CCF_KV_TRACING
      trace::Environment trace_environment;
#endif
      // This is called to roll the store back to the state it was in
      // at the specified version.
      // No transactions can be prepared or committed during rollback.

      std::lock_guard<ccf::ds::Mutex> mguard(maps_lock);

#ifdef CCF_KV_TRACING
      trace::Rollback trace_rollback(this);
#endif
      Version rollback_epoch = 0;
      {
        ccf::ds::MutexGuard vguard(version_lock);
        if (tx_id.seqno < compacted)
        {
          KV_TRACE(trace_rollback.rejected(tx_id.seqno, term_of_next_version_));
          throw std::logic_error(std::format(
            "Attempting rollback to {}, earlier than commit version {}",
            tx_id.seqno,
            compacted.load()));
        }

        // The term should always be updated on rollback() when passed
        // regardless of whether version needs to be updated or not
        term_of_next_version = term_of_next_version_;
        term_of_last_version = tx_id.view;

        // History must be informed of the term_of_last_version change, even if
        // no actual rollback is required
        auto h = get_history();
        if (h)
        {
          h->rollback(tx_id, term_of_next_version);
        }

        if (tx_id.seqno >= version)
        {
          if (snapshotter)
          {
            snapshotter->rollback(tx_id.seqno);
          }
          if (chunker)
          {
            // Nothing local is discarded here, but the rollback target may be
            // at or beyond the Store's current version. Clamp so this cannot
            // move chunk metadata forward past the Store.
            chunker->rolled_back_to(std::min<Version>(tx_id.seqno, version));
          }
          KV_TRACE(
            trace_rollback.result(version, tx_id.seqno, term_of_next_version_));
          return;
        }

        version = tx_id.seqno;
        last_replicated = tx_id.seqno;
        // In practice rollback is only called at signature seqnos, so
        // clamping here restores the latest committable entry. Clamping also
        // keeps last_committable <= version, so committable_gap() cannot
        // underflow.
        last_committable = std::min(last_committable, tx_id.seqno);
        unset_flag_unsafe(StoreFlag::SNAPSHOT_AT_NEXT_SIGNATURE);
        rollback_epoch = ++validity_epoch;
        ++rollback_count;
        pending_txs.clear();
        if (snapshotter)
        {
          snapshotter->rollback(tx_id.seqno);
        }
        if (chunker)
        {
          // Keep this ordered with append_entry_size() below, so a commit
          // cannot restore chunk metadata after this rollback.
          chunker->rolled_back_to(tx_id.seqno);
        }
        auto e = get_encryptor();
        if (e)
        {
          e->rollback(tx_id.seqno);
        }
      }

      for (auto& it : maps)
      {
        auto& [_, map] = it.second;
        map->lock();
      }

      auto it = maps.begin();
      while (it != maps.end())
      {
        auto& [map_creation_version, map] = it->second;
        // Rollback this map whether we're forgetting about it or not. Anyone
        // else still holding it should see it has rolled back
        map->rollback(tx_id.seqno, rollback_epoch);
        if (map_creation_version > tx_id.seqno)
        {
          // Map was created more recently; its creation is being forgotten.
          // Erase our knowledge of it
          map->unlock();
          it = maps.erase(it);
        }
        else
        {
          ++it;
        }
      }

      KV_TRACE(
        trace_rollback.result(tx_id.seqno, tx_id.seqno, term_of_next_version_));
      for (auto& map_it : maps)
      {
        auto& [_, map] = map_it.second;
        map->unlock();
      }
    }

    LocalWritePermit acquire_local_write_permit() override
    {
      auto c = get_consensus();
      if (c == nullptr)
      {
        return {std::shared_lock<ccf::ds::SharedMutex>{}, true};
      }
      auto permit = c->acquire_local_write_permit();
      permit.set_owner(c);
      return permit;
    }

    [[nodiscard]] bool local_writes_enabled() override
    {
      auto c = get_consensus();
      return c == nullptr || c->local_writes_enabled();
    }

    void initialise_term(Term t) override
    {
      // Note: This should only be called once, when the store is first
      // initialised. term_of_next_version is later updated via rollback.
      std::lock_guard<ccf::ds::Mutex> vguard(version_lock);
      KV_TRACE(trace::initialise_term(this));
      if (term_of_next_version != 0)
      {
        throw std::logic_error("term_of_next_version is already initialised");
      }

      term_of_next_version = t;
      auto h = get_history();
      if (h)
      {
        h->set_term(term_of_next_version);
      }
    }

    bool fill_maps(
      const std::vector<uint8_t>& data,
      bool public_only,
      ccf::kv::Version& v,
      ccf::kv::Term& view,
      ccf::kv::EntryFlags& entry_flags,
      OrderedChanges& changes,
      MapCollection& new_maps,
      ccf::ClaimsDigest& claims_digest,
      std::optional<ccf::crypto::Sha256Hash>& commit_evidence_digest) override
    {
      KV_TRACE(trace::unsupported(this, "deserialisation"));
      auto e = get_encryptor();

      auto d = RawKvStoreDeserialiser(
        e,
        public_only ? ccf::kv::SecurityDomain::PUBLIC :
                      std::optional<ccf::kv::SecurityDomain>());

      auto v_ =
        d.init(data.data(), data.size(), view, entry_flags, is_historical);
      if (!v_.has_value())
      {
        LOG_FAIL_FMT("Initialisation of deserialise object failed");
        return false;
      }
      v = v_.value();

      claims_digest = std::move(d.consume_claims_digest());
      LOG_TRACE_FMT(
        "Deserialised claim digest {} {}",
        claims_digest.value(),
        claims_digest.empty());

      commit_evidence_digest = std::move(d.consume_commit_evidence_digest());
      if (commit_evidence_digest.has_value())
      {
        LOG_TRACE_FMT(
          "Deserialised commit evidence digest {}",
          commit_evidence_digest.value());
      }

      // Throw away any local commits that have not propagated via the
      // consensus.
      rollback({term_of_last_version, v - 1}, term_of_next_version);

      // Deserialised transactions express read dependencies as versions,
      // rather than with the actual value read. As a result, they don't
      // need snapshot isolation on the map state, and so do not need to
      // lock each of the maps before creating the transaction.
      std::lock_guard<ccf::ds::Mutex> mguard(maps_lock);

      for (auto r = d.start_map(); r.has_value(); r = d.start_map())
      {
        const auto& map_name = r.value();

        auto map = get_map_internal(v, map_name);
        if (map == nullptr)
        {
          auto new_map =
            std::make_shared<ccf::kv::untyped::Map>(this, map_name);
          map = new_map;
          new_maps[map_name] = new_map;
          LOG_DEBUG_FMT(
            "Creating map '{}' while deserialising transaction at version {}",
            map_name,
            v);
        }

        auto change_search = changes.find(map_name);
        if (change_search != changes.end())
        {
          LOG_FAIL_FMT("Failed to deserialise transaction at version {}", v);
          LOG_DEBUG_FMT("Multiple writes on map {}", map_name);
          return false;
        }

        auto deserialised_changes = map->deserialise_changes(d, v);

        // Take ownership of the produced change set, store it to be applied
        // later
        changes.emplace_hint(
          change_search,
          std::piecewise_construct,
          std::forward_as_tuple(map_name),
          std::forward_as_tuple(map, std::move(deserialised_changes)));
      }

      return true;
    }

    std::unique_ptr<ccf::kv::AbstractExecutionWrapper> deserialize(
      const std::vector<uint8_t>& data,
      bool public_only = false,
      const std::optional<TxID>& expected_txid = std::nullopt) override
    {
      auto exec = std::make_unique<CFTExecutionWrapper>(
        this, get_history(), get_chunker(), data, public_only, expected_txid);
      return exec;
    }

    Version current_version() override
    {
      return version;
    }

    ccf::TxID current_txid() override
    {
      // Must lock in case the version or read term is being incremented.
      std::lock_guard<ccf::ds::Mutex> vguard(version_lock);
      return current_txid_unsafe();
    }

    std::tuple<TxID, Term, Version>
    current_txid_commit_term_and_validity_epoch() override
    {
      // Must lock in case the version or commit term is being incremented.
      ccf::ds::MutexGuard vguard(version_lock);
      KV_TRACE(trace::snapshot(this, version, term_of_next_version));
      return {current_txid_unsafe(), term_of_next_version, validity_epoch};
    }

    std::tuple<TxID, ccf::crypto::Sha256Hash, Term, Version>
    get_replicated_state_txid_and_root()
    {
      // Rollback takes the store version lock before the history state lock.
      // Hold both while pairing the history snapshot with the store epoch.
      ccf::ds::MutexGuard vguard(version_lock);
      auto [txid, root, term] = history->get_replicated_state_txid_and_root();
      return {txid, root, term, validity_epoch};
    }

    Version compacted_version() override
    {
      return compacted;
    }

    Term commit_view() override
    {
      // Must lock in case the commit_view is being incremented.
      return term_of_next_version;
    }

    CommitResult commit(
      const TxID& txid,
      std::unique_ptr<PendingTx> pending_tx,
      bool globally_committable) override
    {
      auto c = get_consensus();
      if (!c)
      {
        return CommitResult::SUCCESS;
      }

      std::lock_guard<ccf::ds::Mutex> cguard(commit_lock);

      LOG_DEBUG_FMT(
        "Store::commit {}{}",
        txid.seqno,
        (globally_committable ? " globally_committable" : ""));

      // Held from admission until the batch is published to the history and
      // chunker, so that consensus cannot discard local state between this
      // check and publication. It is released before calling consensus.
      auto permit = c->acquire_local_write_permit();
      if (!permit.allows_writes())
      {
        LOG_DEBUG_FMT(
          "Refusing to commit {} because this node does not accept local "
          "writes",
          txid.seqno);
        return CommitResult::FAIL_NO_REPLICATE;
      }

      BatchVector batch;
      Version previous_last_replicated = 0;
      Version next_last_replicated = 0;
      Version previous_validity_epoch = 0;
      ccf::View replication_view = 0;

      std::vector<std::tuple<std::unique_ptr<PendingTx>, bool>>
        contiguous_pending_txs;
      auto h = get_history();

      {
        ccf::ds::MutexGuard vguard(version_lock);
        if (txid.view != term_of_next_version)
        {
          // This can happen when a transaction started before a view change,
          // but tries to commit after the view change is complete. Reject it
          // even after stepping down, before it can enter pending_txs.
          LOG_DEBUG_FMT(
            "Want to commit for term {} but term is {}",
            txid.view,
            term_of_next_version.load());

          return CommitResult::FAIL_NO_REPLICATE;
        }

        if (globally_committable && txid.seqno > last_committable)
        {
          last_committable = txid.seqno;
        }

        pending_txs.insert(
          {txid.seqno,
           std::make_tuple(std::move(pending_tx), globally_committable)});

        LOG_TRACE_FMT("Inserting pending tx at {}", txid.seqno);

        for (Version offset = 1; true; ++offset)
        {
          auto search = pending_txs.find(last_replicated + offset);
          if (search == pending_txs.end())
          {
            LOG_TRACE_FMT(
              "Couldn't find {} = {} + {}, giving up on batch while committing "
              "{}.{}",
              last_replicated + offset,
              last_replicated,
              offset,
              txid.view,
              txid.seqno);
            break;
          }

          contiguous_pending_txs.emplace_back(std::move(search->second));
          pending_txs.erase(search);
        }

        previous_validity_epoch = validity_epoch;
        previous_last_replicated = last_replicated;
        next_last_replicated = last_replicated + contiguous_pending_txs.size();

        replication_view = term_of_next_version;
      }
      // Release version lock

      if (contiguous_pending_txs.empty())
      {
        return CommitResult::SUCCESS;
      }

      size_t offset = 1;
      for (auto& [pending_tx_, committable_] : contiguous_pending_txs)
      {
        auto
          [success_, data_, claims_digest_, commit_evidence_digest_, hooks_] =
            pending_tx_->call();
        auto data_shared =
          std::make_shared<std::vector<uint8_t>>(std::move(data_));
        auto hooks_shared =
          std::make_shared<ccf::kv::ConsensusHookPtrs>(std::move(hooks_));

        // A pending tx may fail here if rollback invalidated a reserved
        // signature tx after it was dequeued from pending_txs.
        if (success_ == CommitResult::FAIL_NO_REPLICATE)
        {
          LOG_DEBUG_FMT(
            "Failed Tx commit {}", previous_last_replicated + offset);
          return success_;
        }
        // We should never fail from here, as normal txs have already succeeded
        // and reserved txs only fail with FAIL_NO_REPLICATE
        if (success_ != CommitResult::SUCCESS)
        {
          LOG_FAIL_FMT(
            "Unexpected failure reason {} during commit of {}.{}",
            static_cast<int>(success_),
            txid.view,
            txid.seqno);
        }

        auto leaf = h ?
          std::optional<ccf::crypto::Sha256Hash>(ccf::entry_leaf(
            *data_shared, commit_evidence_digest_, claims_digest_)) :
          std::nullopt;

        {
          ccf::ds::MutexGuard vguard(version_lock);
          // A rollback can only discard this batch's writes by truncating,
          // which requires its target to be below `version` and therefore
          // increments validity_epoch. A rollback that does not truncate
          // leaves the writes intact, but may still move the term on, which
          // consensus will reject - so both are checked here. Consensus does
          // not roll back while local writes are accepted, so this only
          // happens when the Store is rolled back directly.
          if (
            previous_validity_epoch != validity_epoch ||
            replication_view != term_of_next_version)
          {
            LOG_DEBUG_FMT(
              "Batch for commit of {}.{} was rolled back at {}",
              txid.view,
              txid.seqno,
              previous_last_replicated + offset);
            return CommitResult::FAIL_NO_REPLICATE;
          }

          // Published under version_lock, so that a rollback either discards
          // these or prevents them from being published.
          if (leaf.has_value())
          {
            h->append_entry(leaf.value(), replication_view);
          }

          if (chunker)
          {
            chunker->append_entry_size(data_shared->size());
          }
        }

        LOG_DEBUG_FMT(
          "Batching {} ({}) during commit of {}.{}",
          previous_last_replicated + offset,
          data_shared->size(),
          txid.view,
          txid.seqno);

        batch.emplace_back(
          previous_last_replicated + offset,
          data_shared,
          committable_,
          hooks_shared);

        offset++;
      }

      // Consensus takes the role lock exclusively under its own lock, so this
      // must not be held across a call which takes that lock. If this node
      // stops being primary before replicate() runs, consensus discards the
      // batch as it does so, and refuses it here, or by its old term if it has
      // since been re-elected.
      permit.release();

      if (c->replicate(batch, replication_view))
      {
        ccf::ds::MutexGuard vguard(version_lock);
        if (
          last_replicated == previous_last_replicated &&
          previous_validity_epoch == validity_epoch)
        {
          last_replicated = next_last_replicated;
        }
        return CommitResult::SUCCESS;
      }

      LOG_DEBUG_FMT("Failed to replicate");
      return CommitResult::FAIL_NO_REPLICATE;
    }

    bool should_schedule_snapshot()
    {
      std::lock_guard<ccf::ds::Mutex> vguard(version_lock);
      if (snapshotter)
      {
        return snapshotter->should_schedule_snapshot(last_committable);
      }
      return false;
    }

    std::optional<bool> should_create_ledger_chunk_for_reserved_tx(
      Version version,
      Term expected_term,
      Version expected_validity_epoch) override
    {
      ccf::ds::MutexGuard vguard(version_lock);
      if (
        term_of_next_version != expected_term ||
        validity_epoch != expected_validity_epoch)
      {
        return std::nullopt;
      }

      const auto should_create_chunk =
        should_create_ledger_chunk_unsafe(version);
      if (should_create_chunk && chunker)
      {
        chunker->produced_chunk_at(version);
      }
      return should_create_chunk;
    }

    bool should_create_ledger_chunk(Version version) override
    {
      std::lock_guard<ccf::ds::Mutex> vguard(version_lock);
      return should_create_ledger_chunk_unsafe(version);
    }

    bool should_create_ledger_chunk_unsafe(Version version) override
    {
      // Note that snapshotter->record_committable, and therefore this function,
      // assumes that `version` is a committable entry/signature.

      bool r = false;

      if (chunker)
      {
        r |= chunker->is_chunk_end_requested(version);
      }

      if (snapshotter)
      {
        r |= snapshotter->record_committable(version);
      }
      else
      {
        // This branch is required to ensure that when there is no snapshotter,
        // that this still triggers chunk ends if the flag is set.
        r |= flag_enabled_unsafe(StoreFlag::SNAPSHOT_AT_NEXT_SIGNATURE);
      }

      return r;
    }

    void lock_map_set() CCF_ACQUIRE(maps_lock) override
    {
      maps_lock.lock();
    }

    void unlock_map_set() CCF_RELEASE(maps_lock) override
    {
      maps_lock.unlock();
    }

    bool check_validity_epoch(Version expected_epoch) override
    {
      ccf::ds::MutexGuard vguard(version_lock);
      return validity_epoch == expected_epoch;
    }

    Version current_validity_epoch() override
    {
      ccf::ds::MutexGuard vguard(version_lock);
      return validity_epoch;
    }

    bool check_rollback_count(Version count) override
    {
      return rollback_count.load() == count;
    }

    std::optional<std::tuple<Version, Version>> next_version(
      Term expected_commit_term, const LocalWritePermit& permit) override
    {
      if (!permit.allows_writes())
      {
        KV_TRACE(trace::local_result("no_replicate", 0));
        LOG_DEBUG_FMT(
          "Refusing to assign a version to a transaction because this node "
          "does not accept local writes");
        return std::nullopt;
      }

      ccf::ds::MutexGuard vguard(version_lock);
      // If rollback updates the term before this lock is acquired, reject the
      // transaction before map writes are applied. If version allocation wins
      // the race, rollback observes the new version and truncates those writes.
      if (term_of_next_version != expected_commit_term)
      {
        KV_TRACE(trace::local_result("no_replicate", 0));
        LOG_DEBUG_FMT(
          "Refusing to assign a version to a transaction from term {} because "
          "the current term is {}",
          expected_commit_term,
          term_of_next_version.load());
        return std::nullopt;
      }

      Version v = next_version_unsafe();
      KV_TRACE(trace::apply(this, v, term_of_next_version));

      return std::make_tuple(v, validity_epoch);
    }

    std::optional<TxID> next_txid() override
    {
      KV_TRACE(trace::unsupported(this, "reserved transaction ID"));
      auto permit = acquire_local_write_permit();
      if (!permit.allows_writes())
      {
        return std::nullopt;
      }

      std::lock_guard<ccf::ds::Mutex> vguard(version_lock);
      next_version_unsafe();

      return TxID{term_of_next_version, version};
    }

    size_t committable_gap() override
    {
      std::lock_guard<ccf::ds::Mutex> vguard(version_lock);
      return version - last_committable;
    }

    /** This is only safe in very restricted circumstances, and is only
     * meant to be used during catastrophic recovery, between a KV
     * with public-state only and a KV with full state, to swap in the
     * private state from the latter into the former.
     *
     * It's also important to note that swapping in private state
     * may result in previously uncompacted writes becoming effectively
     * compacted, from a user's perspective (they would not be internally
     * compacted until the next compact() however). So it is important to
     * make sure that the private state being swapped in is fully compacted
     * before the swap.
     *
     * Each of source's private maps is paired with the map of the same name
     * in *this, which is created if it does not exist yet. Since a map's
     * security domain is derived from its name, both maps of each pair are
     * private. This pairing is done before any map is locked, and the swaps
     * themselves cannot throw, so an exception never leaves a map locked.
     **/
    void swap_private_maps(Store& store)
    {
      KV_TRACE(trace::unsupported(this, "swap private maps"));
      KV_TRACE(trace::unsupported(&store, "swap private maps"));
      {
        const auto source_version = store.current_version();
        const auto target_version = current_version();
        if (source_version > target_version)
        {
          throw std::runtime_error(std::format(
            "Invalid call to swap_private_maps. Source is at version {} while "
            "target is at {}",
            source_version,
            target_version));
        }
      }

      std::scoped_lock<ccf::ds::Mutex, ccf::ds::Mutex> guard_both_store_maps(
        maps_lock, store.maps_lock);

      // Each entry is (MyMap, TheirMap)
      std::vector<std::pair<untyped::Map*, untyped::Map*>> entries;
      for (auto& [name, pair] : store.maps)
      {
        auto& [_, their_map] = pair;
        if (their_map->get_security_domain() != SecurityDomain::PRIVATE)
        {
          continue;
        }

        auto it = maps.find(name);
        if (it == maps.end())
        {
          // NB: We lose the creation version from the original map, but assume
          // it is irrelevant - its creation should no longer be at risk of
          // rollback
          it = maps
                 .emplace(
                   name,
                   std::make_pair(
                     NoVersion, std::make_shared<untyped::Map>(this, name)))
                 .first;
        }

        entries.emplace_back(it->second.second.get(), their_map.get());
      }

      for (auto& [my_map, their_map] : entries)
      {
        their_map->lock();
      }

      for (auto& [my_map, their_map] : entries)
      {
        my_map->lock();
      }

      if (!entries.empty())
      {
        // Epochs from different stores are not comparable. Allocate a fresh
        // epoch in each store for the incoming history, invalidating pre-swap
        // change sets and preventing old transactions from acquiring it.
        ccf::ds::MutexGuard guard_my_version(version_lock);
        ++validity_epoch;

        ccf::ds::MutexGuard guard_their_version(store.version_lock);
        ++store.validity_epoch;

        for (auto& [my_map, their_map] : entries)
        {
          my_map->swap(*their_map, validity_epoch, store.validity_epoch);
        }
      }

      for (auto& [my_map, their_map] : entries)
      {
        my_map->unlock();
        their_map->unlock();
      }
    }

    void set_map_hook(
      const std::string& map_name, const ccf::kv::untyped::Map::MapHook& hook)
    {
      map_hooks[map_name] = hook;

      const auto it = maps.find(map_name);
      if (it != maps.end())
      {
        it->second.second->set_map_hook(hook);
      }
    }

    void unset_map_hook(const std::string& map_name)
    {
      map_hooks.erase(map_name);

      const auto it = maps.find(map_name);
      if (it != maps.end())
      {
        it->second.second->unset_map_hook();
      }
    }

    void set_global_hook(
      const std::string& map_name,
      const ccf::kv::untyped::Map::CommitHook& hook)
    {
      global_hooks[map_name] = hook;

      const auto it = maps.find(map_name);
      if (it != maps.end())
      {
        it->second.second->set_global_hook(hook);
      }
    }

    void unset_global_hook(const std::string& map_name)
    {
      global_hooks.erase(map_name);

      const auto it = maps.find(map_name);
      if (it != maps.end())
      {
        it->second.second->unset_global_hook();
      }
    }

    std::pair<Version, Version> materialised_read_state() override
    {
      std::lock_guard<ccf::ds::Mutex> vguard(version_lock);
      // Consensus may compact synchronously in replicate(), before
      // last_replicated is advanced. Both versions are complete prefixes.
      return {
        std::max(last_replicated, compacted.load()), rollback_count.load()};
    }

    ReadOnlyTx create_read_only_tx() override
    {
      if (is_historical)
      {
        return create_read_only_tx_at_replicated_state();
      }
      return {this};
    }

    std::unique_ptr<ReadOnlyTx> create_read_only_tx_ptr() override
    {
      if (is_historical)
      {
        return std::make_unique<ReadOnlyTx>(
          this, BaseTx::MaterialisedReadOnlyTag{});
      }
      return std::make_unique<ReadOnlyTx>(this);
    }

    TxDiff create_tx_diff() override
    {
      if (is_historical)
      {
        return {this, BaseTx::MaterialisedReadOnlyTag{}};
      }
      return {this};
    }

    ReadOnlyTx create_read_only_tx_at_replicated_state()
    {
      return {this, BaseTx::MaterialisedReadOnlyTag{}};
    }

    CommittableTx create_tx()
    {
      return {this};
    }

    std::unique_ptr<CommittableTx> create_tx_ptr()
    {
      return std::make_unique<CommittableTx>(this);
    }

    ReservedTx create_reserved_tx(const TxID& tx_id)
    {
      ccf::ds::MutexGuard vguard(version_lock);
      return {this, term_of_last_version, tx_id, validity_epoch};
    }

    bool apply_tx_flags(
      Version tx_version,
      Term expected_term,
      Version expected_validity_epoch,
      bool force_ledger_chunk,
      bool snapshot_at_next_signature) override
    {
      ccf::ds::MutexGuard vguard(version_lock);
      if (
        term_of_next_version != expected_term ||
        validity_epoch != expected_validity_epoch)
      {
        return false;
      }

      if (force_ledger_chunk && chunker)
      {
        chunker->force_end_of_chunk(tx_version);
      }

      if (snapshot_at_next_signature)
      {
        set_flag_unsafe(StoreFlag::SNAPSHOT_AT_NEXT_SIGNATURE);
      }

      return true;
    }

    void set_flag(StoreFlag f) override
    {
      std::lock_guard<ccf::ds::Mutex> vguard(version_lock);
      set_flag_unsafe(f);
    }

    bool flag_enabled(StoreFlag f) override
    {
      std::lock_guard<ccf::ds::Mutex> vguard(version_lock);
      return flag_enabled_unsafe(f);
    }

    void set_flag_unsafe(StoreFlag f) override
    {
      this->flags.fetch_or(static_cast<uint8_t>(f), std::memory_order_relaxed);
    }

    void unset_flag_unsafe(StoreFlag f) override
    {
      this->flags.fetch_and(
        ~static_cast<uint8_t>(f), std::memory_order_relaxed);
    }

    [[nodiscard]] bool flag_enabled_unsafe(StoreFlag f) const override
    {
      return (flags.load(std::memory_order_relaxed) &
              static_cast<uint8_t>(f)) != 0;
    }
  };

  using StorePtr = std::shared_ptr<ccf::kv::Store>;
}
