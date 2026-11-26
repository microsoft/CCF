// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "ccf/kv/untyped_map_handle.h"

#include "ds/internal_logger.h"
#ifdef CCF_USE_RUST_KV
#  include "kv/store.h"
#endif
#include "kv/untyped_change_set.h"

namespace ccf::kv::untyped
{
#ifdef CCF_KV_TRACING
  namespace
  {
    // Traces one iteration: its start, every visited entry followed by the
    // callback's decision to continue, and its end. iterate runs the
    // untraced iteration with the given visitor.
    template <typename Iterate>
    void traced_foreach(
      trace::MapMetadata& metadata,
      const std::string& map_name,
      const MapHandle::ElementVisitorWithEarlyOut& f,
      Iterate&& iterate)
    {
      const auto iteration = ++metadata.iteration;
      trace::operation(
        metadata, "foreach_begin", map_name, {{"iteration", iteration}});
      try
      {
        iterate(
          [&](const MapHandle::KeyType& k, const MapHandle::ValueType& v) {
            trace::operation(
              metadata,
              "foreach_entry",
              map_name,
              {{"iteration", iteration},
               {"key", ccf::ds::to_hex(k)},
               {"value", ccf::ds::to_hex(v)}});
            const auto result = f(k, v);
            trace::operation(
              metadata,
              "foreach_continue",
              map_name,
              {{"iteration", iteration}, {"value", result}});
            return result;
          });
      }
      catch (...)
      {
        trace::transaction(
          metadata.id,
          "unsupported",
          {{"operation", "foreach callback exception"}});
        throw;
      }
      trace::operation(
        metadata, "foreach_end", map_name, {{"iteration", iteration}});
    }
  }
#endif

#ifdef CCF_USE_RUST_KV
  namespace
  {
    rust_detail::Response rust_operate(
      const ChangeSet& tx_changes,
      const std::string& map_name,
      rust_ffi::Opcode op,
      rust_ffi::ByteView key = {},
      rust_ffi::ByteView value = {},
      bool global = false)
    {
      return tx_changes.rust_store->operate_tx_read(
        tx_changes.rust_tx,
        {.op = op,
         .inspect_finished = *tx_changes.rust_committed,
         .attempt = 0,
         .number = global,
         .map = rust_detail::bytes(map_name),
         .key = key,
         .value = value});
    }
  }

  const MapHandle::ValueType* MapHandle::read_key(const KeyType&)
  {
    throw std::logic_error("MapHandle::read_key is not used by Rust KV");
  }

  void MapHandle::foreach_state_and_writes(
    const ElementVisitorWithEarlyOut& f, bool)
  {
    foreach(f);
  }

  MapHandle::MapHandle(ccf::kv::untyped::ChangeSet& cs, std::string map_name_) :
    tx_changes(cs),
    map_name(std::move(map_name_))
  {}

  std::string MapHandle::get_name_of_map() const
  {
    return map_name;
  }

  std::optional<MapHandle::ValueType> MapHandle::get(
    const MapHandle::KeyType& key)
  {
    ValueType out;
    rust_ffi::Status status;
    {
      Store::ShardedRwLock::ReadGuard guard(tx_changes.rust_store->native_lock);
      status = rust_ffi::ccf_rust_kv_tx_get(
        tx_changes.rust_store->native.get(),
        tx_changes.rust_tx,
        *tx_changes.rust_committed,
        tx_changes.rust_read_only,
        false,
        rust_detail::bytes(map_name),
        rust_detail::bytes(key),
        &out,
        +[](void* ctx, const uint8_t* ptr, size_t len) {
          auto* dst = static_cast<ValueType*>(ctx);
          if (len != 0)
          {
            *dst = ValueType(ptr, ptr + len);
          }
        });
    }
    if (status == rust_ffi::Status::MISSING)
    {
      KV_TRACE(trace::operation(
        tx_changes.trace_metadata,
        "get",
        map_name,
        {{"key", ccf::ds::to_hex(key)}, {"value", trace::Json(nullptr)}}));
      return std::nullopt;
    }
    if (status != rust_ffi::Status::OK)
    {
      throw std::logic_error(
        "Unexpected Rust KV status " +
        std::to_string(static_cast<unsigned>(status)));
    }
    KV_TRACE(trace::operation(
      tx_changes.trace_metadata,
      "get",
      map_name,
      {{"key", ccf::ds::to_hex(key)}, {"value", trace::bytes(&out)}}));
    return out;
  }

  std::optional<Version> MapHandle::get_version_of_previous_write(
    const MapHandle::KeyType& key)
  {
    auto r = [&]() {
      Store::ShardedRwLock::ReadGuard guard(tx_changes.rust_store->native_lock);
      return rust_detail::wrap_reply(rust_ffi::ccf_rust_kv_tx_previous(
        tx_changes.rust_store->native.get(),
        tx_changes.rust_tx,
        *tx_changes.rust_committed,
        tx_changes.rust_read_only,
        rust_detail::bytes(map_name),
        rust_detail::bytes(key)));
    }();
    if (r.status == rust_ffi::Status::MISSING)
    {
      KV_TRACE(trace::operation(
        tx_changes.trace_metadata,
        "previous_write",
        map_name,
        {{"key", ccf::ds::to_hex(key)}, {"value", trace::Json(nullptr)}}));
      return std::nullopt;
    }
    r.require();
    KV_TRACE(trace::operation(
      tx_changes.trace_metadata,
      "previous_write",
      map_name,
      {{"key", ccf::ds::to_hex(key)}, {"value", trace::Json(r.number)}}));
    return r.number;
  }

  std::optional<MapHandle::ValueType> MapHandle::get_globally_committed(
    const MapHandle::KeyType& key)
  {
    ValueType out;
    rust_ffi::Status status;
    {
      Store::ShardedRwLock::ReadGuard guard(tx_changes.rust_store->native_lock);
      status = rust_ffi::ccf_rust_kv_tx_get(
        tx_changes.rust_store->native.get(),
        tx_changes.rust_tx,
        *tx_changes.rust_committed,
        tx_changes.rust_read_only,
        true,
        rust_detail::bytes(map_name),
        rust_detail::bytes(key),
        &out,
        +[](void* ctx, const uint8_t* ptr, size_t len) {
          auto* dst = static_cast<ValueType*>(ctx);
          if (len != 0)
          {
            *dst = ValueType(ptr, ptr + len);
          }
        });
    }
    if (status == rust_ffi::Status::MISSING)
    {
      KV_TRACE(trace::operation(
        tx_changes.trace_metadata,
        "get_global",
        map_name,
        {{"key", ccf::ds::to_hex(key)}, {"value", trace::Json(nullptr)}}));
      return std::nullopt;
    }
    if (status != rust_ffi::Status::OK)
    {
      throw std::logic_error(
        "Unexpected Rust KV status " +
        std::to_string(static_cast<unsigned>(status)));
    }
    KV_TRACE(trace::operation(
      tx_changes.trace_metadata,
      "get_global",
      map_name,
      {{"key", ccf::ds::to_hex(key)}, {"value", trace::bytes(&out)}}));
    return out;
  }

  bool MapHandle::has(const MapHandle::KeyType& key)
  {
    auto r = [&]() {
      Store::ShardedRwLock::ReadGuard guard(tx_changes.rust_store->native_lock);
      return rust_detail::wrap_reply(rust_ffi::ccf_rust_kv_tx_has(
        tx_changes.rust_store->native.get(),
        tx_changes.rust_tx,
        *tx_changes.rust_committed,
        tx_changes.rust_read_only,
        false,
        rust_detail::bytes(map_name),
        rust_detail::bytes(key)));
    }();
    r.require();
    const bool found = r.number != 0;
    KV_TRACE(trace::operation(
      tx_changes.trace_metadata,
      "has",
      map_name,
      {{"key", ccf::ds::to_hex(key)}, {"value", found}}));
    return found;
  }

  bool MapHandle::has_globally_committed(const MapHandle::KeyType& key)
  {
    auto r = [&]() {
      Store::ShardedRwLock::ReadGuard guard(tx_changes.rust_store->native_lock);
      return rust_detail::wrap_reply(rust_ffi::ccf_rust_kv_tx_has(
        tx_changes.rust_store->native.get(),
        tx_changes.rust_tx,
        *tx_changes.rust_committed,
        tx_changes.rust_read_only,
        true,
        rust_detail::bytes(map_name),
        rust_detail::bytes(key)));
    }();
    r.require();
    const bool found = r.number != 0;
    KV_TRACE(trace::operation(
      tx_changes.trace_metadata,
      "has_global",
      map_name,
      {{"key", ccf::ds::to_hex(key)}, {"value", found}}));
    return found;
  }

  void MapHandle::put(
    const MapHandle::KeyType& key, const MapHandle::ValueType& value)
  {
    if (*tx_changes.rust_committed)
    {
      throw std::logic_error("Unexpected Rust KV status 1");
    }
    const auto status = rust_ffi::ccf_rust_kv_tx_write(
      tx_changes.rust_tx,
      rust_detail::bytes(map_name),
      rust_detail::bytes(key),
      rust_detail::bytes(value));
    if (status != rust_ffi::Status::OK)
    {
      throw std::logic_error(
        "Unexpected Rust KV status " +
        std::to_string(static_cast<unsigned>(status)));
    }
    KV_TRACE(trace::operation(
      tx_changes.trace_metadata,
      "put",
      map_name,
      {{"key", ccf::ds::to_hex(key)}, {"value", ccf::ds::to_hex(value)}}));
  }

  void MapHandle::remove(const MapHandle::KeyType& key)
  {
    if (*tx_changes.rust_committed)
    {
      throw std::logic_error("Unexpected Rust KV status 1");
    }
    const auto status = rust_ffi::ccf_rust_kv_tx_write(
      tx_changes.rust_tx,
      rust_detail::bytes(map_name),
      rust_detail::bytes(key),
      {});
    if (status != rust_ffi::Status::OK)
    {
      throw std::logic_error(
        "Unexpected Rust KV status " +
        std::to_string(static_cast<unsigned>(status)));
    }
    KV_TRACE(trace::operation(
      tx_changes.trace_metadata,
      "remove",
      map_name,
      {{"key", ccf::ds::to_hex(key)}}));
  }

  void MapHandle::clear()
  {
    KV_TRACE(trace::operation(tx_changes.trace_metadata, "clear", map_name));
    rust_operate(tx_changes, map_name, rust_ffi::Opcode::CLEAR).require();
  }

  void MapHandle::foreach(const MapHandle::ElementVisitorWithEarlyOut& f)
  {
    auto run = [&](const ElementVisitorWithEarlyOut& visit) {
      auto r = rust_operate(tx_changes, map_name, rust_ffi::Opcode::SCAN);
      r.require();
      for (size_t i = 0; i < r.size; ++i)
      {
        const auto row = r.entry(i);
        if (!visit(rust_detail::copy(row.key), rust_detail::copy(row.value)))
        {
          break;
        }
      }
    };
    KV_TRACE(if (tx_changes.trace_metadata.suppressed == 0) {
      traced_foreach(tx_changes.trace_metadata, map_name, f, run);
      return;
    });
    run(f);
  }

  size_t MapHandle::size()
  {
    auto r = rust_operate(tx_changes, map_name, rust_ffi::Opcode::SIZE);
    r.require();
    KV_TRACE(trace::operation(
      tx_changes.trace_metadata, "size", map_name, {{"value", r.size}}));
    return r.size;
  }

  void MapHandle::range(
    const MapHandle::ElementVisitor& f,
    const std::optional<MapHandle::KeyType>& from,
    const std::optional<MapHandle::KeyType>& to)
  {
    auto run = [&](rust_ffi::ByteView lo, rust_ffi::ByteView hi) {
      auto r =
        rust_operate(tx_changes, map_name, rust_ffi::Opcode::RANGE, lo, hi);
      r.require();
#  ifdef CCF_KV_TRACING
      if (trace::enabled())
      {
        auto observed = trace::Json::array();
        for (size_t i = 0; i < r.size; ++i)
        {
          const auto row = r.entry(i);
          const auto k = rust_detail::copy(row.key);
          const auto v = rust_detail::copy(row.value);
          observed.push_back(
            {{"key", ccf::ds::to_hex(k)}, {"value", ccf::ds::to_hex(v)}});
        }
        trace::operation(
          tx_changes.trace_metadata,
          "range",
          map_name,
          {{"from", trace::bytes(from.has_value() ? &*from : nullptr)},
           {"to", trace::bytes(to.has_value() ? &*to : nullptr)},
           {"entries", std::move(observed)}});
      }
#  endif
      for (size_t i = 0; i < r.size; ++i)
      {
        const auto row = r.entry(i);
        f(rust_detail::copy(row.key), rust_detail::copy(row.value));
      }
    };
    if (from && to)
    {
      run(rust_detail::bytes(*from), rust_detail::bytes(*to));
    }
    else if (from)
    {
      run(rust_detail::bytes(*from), {});
    }
    else if (to)
    {
      run({}, rust_detail::bytes(*to));
    }
    else
    {
      run({}, {});
    }
  }
#else

  const MapHandle::ValueType* MapHandle::read_key(const KeyType& key)
  {
    // A write followed by a read doesn't introduce a read dependency.
    // If we have written, return the value without updating the read set.
    auto write = tx_changes.writes.find(key);
    if (write != tx_changes.writes.end())
    {
      MapHandle::ValueType* ptr = nullptr;
      auto& value_opt = write->second;
      if (value_opt.has_value())
      {
        ptr = &(value_opt.value());
      }
      return ptr;
    }

    // If the key doesn't exist, return empty and record that we depend on
    // the key not existing.
    const auto* const search = tx_changes.state.getp(key);
    if (search == nullptr)
    {
      tx_changes.reads.insert(std::make_pair(key, NoVersion));
      return nullptr;
    }

    // Record the version that we depend on.
    tx_changes.reads.insert(std::make_pair(key, search->version));

    // Return the value.
    return &search->value;
  }

  void MapHandle::foreach_state_and_writes(
    const MapHandle::ElementVisitorWithEarlyOut& f, bool always_consider_writes)
  {
    // Record a global read dependency.
    tx_changes.read_version = tx_changes.start_version;

    // Take a snapshot copy of the writes. This is what we will iterate over,
    // while any additional modifications made by the functor will modify the
    // original tx_changes.writes, and be visible outside of the functor's
    // args
    auto w = tx_changes.writes;
    bool should_continue = true;

    tx_changes.state.foreach(
      [&w, &f, &should_continue](const KeyType& k, const VersionV& v) {
        auto write = w.find(k);

        if (write == w.end())
        {
          should_continue = f(k, v.value);
        }

        return should_continue;
      });

    if (always_consider_writes || should_continue)
    {
      for (auto& write : w)
      {
        if (write.second.has_value())
        {
          should_continue = f(write.first, write.second.value());
        }

        if (!should_continue)
        {
          break;
        }
      }
    }
  }

  MapHandle::MapHandle(ccf::kv::untyped::ChangeSet& cs, std::string map_name) :
    tx_changes(cs),
    map_name(std::move(map_name))
  {}

  std::string MapHandle::get_name_of_map() const
  {
    return map_name;
  }

  std::optional<MapHandle::ValueType> MapHandle::get(
    const MapHandle::KeyType& key)
  {
    const auto* value_p = read_key(key);
    auto found = value_p != nullptr;
    KV_TRACE(trace::operation(
      tx_changes.trace_metadata,
      "get",
      map_name,
      {{"key", ccf::ds::to_hex(key)}, {"value", trace::bytes(value_p)}}));
    LOG_TRACE_FMT(
      "KV[{}]::get({}) - {}found", map_name, key, found ? "" : "not ");
    if (!found)
    {
      return std::nullopt;
    }

    return *value_p;
  }

  std::optional<Version> MapHandle::get_version_of_previous_write(
    const MapHandle::KeyType& key)
  {
    // If the key doesn't exist, return empty and record that we depend on
    // the key not existing.
    const auto* const search = tx_changes.state.getp(key);
    KV_TRACE(trace::operation(
      tx_changes.trace_metadata,
      "previous_write",
      map_name,
      {{"key", ccf::ds::to_hex(key)},
       {"value",
        search == nullptr ? trace::Json(nullptr) :
                            trace::Json(search->version)}}));
    if (search == nullptr)
    {
      tx_changes.reads.insert(std::make_pair(key, NoVersion));
      return std::nullopt;
    }

    // Record the version that we depend on.
    tx_changes.reads.insert(std::make_pair(key, search->version));

    return search->version;
  }

  std::optional<MapHandle::ValueType> MapHandle::get_globally_committed(
    const MapHandle::KeyType& key)
  {
    tx_changes.read_globally_committed = true;

    // If there is no committed value, return empty.
    auto search = tx_changes.committed.get(key);
    KV_TRACE(trace::operation(
      tx_changes.trace_metadata,
      "get_global",
      map_name,
      {{"key", ccf::ds::to_hex(key)},
       {"value",
        trace::bytes(search.has_value() ? &search->value : nullptr)}}));
    if (!search.has_value())
    {
      return std::nullopt;
    }

    // Return the value.
    return search->value;
  }

  bool MapHandle::has(const MapHandle::KeyType& key)
  {
    const auto* versionv_p = read_key(key);
    auto found = versionv_p != nullptr;
    KV_TRACE(trace::operation(
      tx_changes.trace_metadata,
      "has",
      map_name,
      {{"key", ccf::ds::to_hex(key)}, {"value", found}}));
    LOG_TRACE_FMT(
      "KV[{}]::has({}) - {}found", map_name, key, found ? "" : "not ");
    return found;
  }

  bool MapHandle::has_globally_committed(const MapHandle::KeyType& key)
  {
    tx_changes.read_globally_committed = true;

    const auto* raw = tx_changes.committed.getp(key);
    KV_TRACE(trace::operation(
      tx_changes.trace_metadata,
      "has_global",
      map_name,
      {{"key", ccf::ds::to_hex(key)}, {"value", raw != nullptr}}));
    return raw != nullptr;
  }

  void MapHandle::put(
    const MapHandle::KeyType& key, const MapHandle::ValueType& value)
  {
    LOG_TRACE_FMT("KV[{}]::put({}, {})", map_name, key, value);
    // Record in the write set.
    tx_changes.writes[key] = value;
    KV_TRACE(trace::operation(
      tx_changes.trace_metadata,
      "put",
      map_name,
      {{"key", ccf::ds::to_hex(key)}, {"value", ccf::ds::to_hex(value)}}));
  }

  void MapHandle::remove(const MapHandle::KeyType& key)
  {
    LOG_TRACE_FMT("KV[{}]::remove({})", map_name, key);
    // Record in the write set
    tx_changes.writes[key] = std::nullopt;
    KV_TRACE(trace::operation(
      tx_changes.trace_metadata,
      "remove",
      map_name,
      {{"key", ccf::ds::to_hex(key)}}));
  }

  void MapHandle::clear()
  {
    KV_TRACE(trace::operation(tx_changes.trace_metadata, "clear", map_name));
#  ifdef CCF_KV_TRACING
    trace::Suppress trace_suppress(tx_changes.trace_metadata);
#  endif
    foreach([this](const auto& k, const auto&) {
      remove(k);
      return true;
    });
  }

  void MapHandle::foreach(const MapHandle::ElementVisitorWithEarlyOut& f)
  {
    KV_TRACE(if (tx_changes.trace_metadata.suppressed == 0) {
      traced_foreach(
        tx_changes.trace_metadata, map_name, f, [this](const auto& visit) {
          foreach_state_and_writes(visit, false);
        });
      return;
    });
    foreach_state_and_writes(f, false);
  }

  size_t MapHandle::size()
  {
    size_t size_ = 0;

    {
#  ifdef CCF_KV_TRACING
      trace::Suppress trace_suppress(tx_changes.trace_metadata);
#  endif
      foreach([&size_](const auto&, const auto&) {
        ++size_;
        return true;
      });
    }

    KV_TRACE(trace::operation(
      tx_changes.trace_metadata, "size", map_name, {{"value", size_}}));
    return size_;
  }

  void MapHandle::range(
    const MapHandle::ElementVisitor& f,
    const std::optional<MapHandle::KeyType>& from,
    const std::optional<MapHandle::KeyType>& to)
  {
#  ifdef CCF_KV_TRACING
    // Records the bounds and the collected entries, in visiting order, before
    // any callback runs.
    const auto trace_range = [&](const std::map<KeyType, ValueType>& entries) {
      auto observed = trace::Json::array();
      for (const auto& [k, v] : entries)
      {
        observed.push_back(
          {{"key", ccf::ds::to_hex(k)}, {"value", ccf::ds::to_hex(v)}});
      }
      trace::operation(
        tx_changes.trace_metadata,
        "range",
        map_name,
        {{"from", trace::bytes(from.has_value() ? &*from : nullptr)},
         {"to", trace::bytes(to.has_value() ? &*to : nullptr)},
         {"entries", std::move(observed)}});
    };
#  endif
    // Current limitations/ineficiencies:
    // - The state and writes are wastefully looped over until `from` is
    // found.
    // - All keys and values in the range are stored in the intermediate map
    // `res`.
    // - The constructed range is loop over at the end to call lambda on.
    // Optimisation is possible to only loop over the state/writes once, in
    // order, and call the user lambda on each element in the range directly.
    // This should include adding an iterator to the underlying ordered state
    // to find the start/end of the range using
    // std::lower_bound()/std::upper_bound() and loop over it, interleaves
    // with the local writes.

    if (
      from.has_value() && to.has_value() &&
      (from.value() == to.value() || to.value() < from.value()))
    {
      KV_TRACE(trace_range({}));
      return;
    }

    // CHAMP maps are unordered, so we cannot early-out when we encounter a
    // key past the end of the range - there may still be in-range keys later
    // in the iteration. If the underlying state used an ordered collection,
    // this could be set to false to stop iteration once `to` is exceeded.
    bool continue_past_range_to = true;

    std::map<KeyType, ValueType> res;
    auto g = [&res, &from, &to, continue_past_range_to](
               const KeyType& k, const ValueType& v) {
      if (from.has_value() && k < from.value())
      {
        // Start of range is not yet found.
        return true;
      }

      if (to.has_value() && (k == to.value() || to.value() < k))
      {
        // End of range. Note: `to` is excluded.
        return continue_past_range_to;
      }

      res[k] = v;
      return true;
    };
    foreach_state_and_writes(g, true);
    KV_TRACE(trace_range(res));

    for (const auto& e : res)
    {
      f(e.first, e.second);
    }
  }
#endif
}