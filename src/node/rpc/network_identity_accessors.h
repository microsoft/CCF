// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/tx_id.h"
#include "service/tables/previous_service_identity.h"

#include <chrono>
#include <functional>
#include <optional>

namespace ccf
{
  // The current service's identity, with the create-txid and endorsements read
  // together from the same KV transaction.
  struct CurrentServiceIdentity
  {
    std::optional<TxID> create_txid;

    std::optional<CoseEndorsement> endorsement;

    std::optional<CoseEndorsement> pq_endorsement;
    // Only set for a standalone, globally committed PQ self-endorsement.
    std::optional<SeqNo> pq_activation = std::nullopt;
  };

  // The previous service identity endorsements written by one transaction
  struct IdentityEndorsements
  {
    std::optional<CoseEndorsement> classical;

    // May be written alone at activation.
    std::optional<CoseEndorsement> pq;
  };

  struct INodeStateAccessor
  {
    virtual ~INodeStateAccessor() = default;

    [[nodiscard]] virtual bool is_part_of_network() const = 0;

    // Read the current service create-txid and previous-identity endorsements
    // together, only when the service status is OPEN.
    virtual CurrentServiceIdentity get_current_service_identity() = 0;
  };

  struct IHistoricalStateAccessor
  {
    virtual ~IHistoricalStateAccessor() = default;

    // Endorsements written at the given historical kv version, or nullopt
    // if the historical state is not yet loaded. Implementations may
    // throw on hard errors.
    virtual std::optional<IdentityEndorsements> get_endorsements_at(SeqNo) = 0;
  };

  struct TaskScheduler
  {
    virtual ~TaskScheduler() = default;

    virtual void add_delayed_task(
      std::function<void()> fn, std::chrono::milliseconds delay) = 0;
  };
}
