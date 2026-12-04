// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/kv/tx.h"
#include "kv/trace.h"

namespace ccf::kv
{
  struct BaseTx::PrivateImpl
  {
    enum class Role : std::uint8_t
    {
      Ordinary,
      Reserved,
      MaterialisedReadOnly
    };

    AbstractStore* store = nullptr;
    Role role = Role::Ordinary;
#ifdef CCF_KV_TRACING
    trace::Attempt trace_attempt;
#endif

    // NB: This exists only to maintain the old API, where this Tx stores
    // MapHandles and returns raw pointers to them. It could be removed entirely
    // with a near-identical API if we return `shared_ptr`s, and assuming that
    // we don't actually care about returning exactly the same Handle instance
    // if `rw` is called multiple times
    using PossibleHandles = std::list<std::unique_ptr<AbstractHandle>>;
    std::map<std::string, PossibleHandles> all_handles;

    // Note: read_txid version is set to NoVersion for the first transaction in
    // the service, before anything has been applied to the KV.
    std::optional<TxID> read_txid = std::nullopt;
    Version read_rollback_count = 0;
    ccf::View commit_view = ccf::VIEW_UNKNOWN;
    // Reserved transactions are write-only and validate their reservation on
    // commit instead of selecting a read snapshot.
    std::optional<Version> read_validity_epoch = std::nullopt;

    std::map<std::string, std::shared_ptr<AbstractMap>> created_maps;
  };
}