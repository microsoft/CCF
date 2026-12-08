// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/byte_vector.h"
#include "ccf/kv/hooks.h"
#include "ccf/kv/untyped.h"
#include "ds/champ_map.h"
#include "kv/kv_types.h"
#ifdef CCF_USE_RUST_KV
#  include "kv/rust_kv_ffi.h"
#endif
#include "kv/trace.h"
#include "kv/version_v.h"

#include <optional>

namespace ccf::kv
{
  class Store;
#ifdef CCF_USE_RUST_KV
  namespace rust_detail
  {
    struct FlatMapWrite;
  }
#endif
}

namespace ccf::kv::untyped
{
  using SerialisedEntry = ccf::ByteVector;
  using SerialisedKeyHasher = std::hash<SerialisedEntry>;

  using K = SerialisedEntry;
  using V = SerialisedEntry;
  using H = SerialisedKeyHasher;

  using VersionV = ccf::kv::VersionV<V>;

  using State = champ::Map<K, VersionV, H>;

  // This is a map of keys and the key's write version when read, or NoVersion
  // if the key did not exist
  using Read = std::map<K, Version>;

  // This is a container for a write-set + dependencies. It can be applied to
  // a given state, or used to track a set of operations on a state
  struct ChangeSet : public AbstractChangeSet
  {
  protected:
    ChangeSet() = default;

  public:
#ifdef CCF_KV_TRACING
    trace::MapMetadata trace_metadata;
#endif
    const size_t rollback_counter = {};
    const ccf::kv::untyped::State state;
    const ccf::kv::untyped::State committed;
    const Version start_version = {};

    std::optional<Version> read_version = std::nullopt;
    bool read_globally_committed = false;
    ccf::kv::untyped::Read reads;
    ccf::kv::untyped::Write writes;

#ifdef CCF_USE_RUST_KV
    ccf::kv::Store* rust_store = nullptr;
    ccf::kv::rust_ffi::NativeTx* rust_tx = nullptr;
    const bool* rust_committed = nullptr;
    bool rust_read_only = false;
    bool rust_is_diff = false;
    bool rust_has_read = false;
    std::shared_ptr<const ccf::kv::rust_detail::FlatMapWrite> rust_diff;

    ChangeSet(
      ccf::kv::Store* store_,
      ccf::kv::rust_ffi::NativeTx* tx_,
      const bool* committed_,
      bool read_only_) :
      rust_store(store_),
      rust_tx(tx_),
      rust_committed(committed_),
      rust_read_only(read_only_)
    {}

    explicit ChangeSet(
      std::shared_ptr<const ccf::kv::rust_detail::FlatMapWrite> diff_writes) :
      rust_is_diff(true),
      rust_diff(std::move(diff_writes))
    {}
#endif

    ChangeSet(
      size_t rollbacks,
      ccf::kv::untyped::State& current_state,
      ccf::kv::untyped::State& committed_state,
      ccf::kv::untyped::Write changed_writes,
      Version current_version) :
      rollback_counter(rollbacks),
      state(current_state),
      committed(committed_state),
      start_version(current_version),
      writes(std::move(changed_writes))
    {}

    ChangeSet(ChangeSet&) = delete;

    [[nodiscard]] bool has_writes() const override
    {
      return !writes.empty();
    }
  };

  using ChangeSetPtr = std::unique_ptr<ChangeSet>;

  // This is a container for a snapshot. It has no dependencies as the snapshot
  // obliterates the current state.
  struct SnapshotChangeSet : public ChangeSet
  {
    const ccf::kv::untyped::State state;
    const Version version;

    SnapshotChangeSet(
      ccf::kv::untyped::State&& snapshot_state, Version version_) :
      state(std::move(snapshot_state)),
      version(version_)
    {}

    SnapshotChangeSet(SnapshotChangeSet&) = delete;

    [[nodiscard]] bool has_writes() const override
    {
      return true;
    }
  };
}

namespace map
{
  template <>
  inline size_t get_size<ccf::kv::untyped::VersionV>(
    const ccf::kv::untyped::VersionV& data)
  {
    return sizeof(uint64_t) + sizeof(data.version) + data.value.size();
  }

  template <>
  inline size_t serialize<ccf::kv::untyped::VersionV>(
    const ccf::kv::untyped::VersionV& t, uint8_t*& data, size_t& size)
  {
    uint64_t data_size = sizeof(t.version) + t.value.size();
    serialized::write(
      data,
      size,
      reinterpret_cast<const uint8_t*>(&data_size),
      sizeof(uint64_t));
    serialized::write(
      data,
      size,
      reinterpret_cast<const uint8_t*>(&t.version),
      sizeof(t.version));
    serialized::write(
      data,
      size,
      reinterpret_cast<const uint8_t*>(t.value.data()),
      t.value.size());
    return sizeof(uint64_t) + sizeof(t.version) + t.value.size();
  }

  template <>
  inline ccf::kv::untyped::VersionV deserialize<ccf::kv::untyped::VersionV>(
    const uint8_t*& data, size_t& size)
  {
    ccf::kv::untyped::VersionV ret;
    auto data_size = serialized::read<uint64_t>(data, size);
    auto version = serialized::read<ccf::kv::Version>(data, size);
    ret.version = version;
    data_size -= sizeof(ccf::kv::Version);
    ret.value.append(data, data + data_size);
    serialized::skip(data, size, data_size);
    return ret;
  }

  template <>
  inline size_t get_size<ccf::kv::untyped::SerialisedEntry>(
    const ccf::kv::untyped::SerialisedEntry& data)
  {
    return sizeof(uint64_t) + data.size();
  }

  template <>
  inline size_t serialize<ccf::kv::untyped::SerialisedEntry>(
    const ccf::kv::untyped::SerialisedEntry& t, uint8_t*& data, size_t& size)
  {
    uint64_t data_size = t.size();
    serialized::write(
      data,
      size,
      reinterpret_cast<const uint8_t*>(&data_size),
      sizeof(uint64_t));
    serialized::write(
      data, size, reinterpret_cast<const uint8_t*>(t.data()), data_size);
    return sizeof(uint64_t) + data_size;
  }

  template <>
  inline ccf::kv::untyped::SerialisedEntry deserialize<
    ccf::kv::untyped::SerialisedEntry>(const uint8_t*& data, size_t& size)
  {
    auto data_size = serialized::read<uint64_t>(data, size);
    ccf::kv::untyped::SerialisedEntry ret;
    ret.append(data, data + data_size);
    serialized::skip(data, size, data_size);
    return ret;
  }
}