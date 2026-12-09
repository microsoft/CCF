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

    // The PQ endorsement written with the CLASSICAL one, by the opening of a
    // service with a PQ identity
    std::optional<CoseEndorsement> pq_endorsement;
  };

  // The previous service identity endorsements written by one transaction
  struct IdentityEndorsements
  {
    CoseEndorsement classical;

    // Written by the opening of a service with a PQ identity
    std::optional<CoseEndorsement> pq;
  };

  struct INodeStateAccessor
  {
    virtual ~INodeStateAccessor() = default;

    [[nodiscard]] virtual bool is_part_of_network() const = 0;

    // Read the current service create-txid and previous-identity endorsements
    // together, only when the service status is OPEN. This guarantees they
    // belong to the same service, because the endorsements are written in the
    // same transaction that opens the service.
    virtual CurrentServiceIdentity get_current_service_identity() = 0;
  };

  struct IHistoricalStateAccessor
  {
    virtual ~IHistoricalStateAccessor() = default;

    // Endorsements written at the given historical kv version, or nullopt
    // if the historical state is not yet loaded. Implementations may
    // throw on hard errors, including a missing CLASSICAL endorsement.
    virtual std::optional<IdentityEndorsements> get_endorsements_at(SeqNo) = 0;

    // PQ endorsement written at the given historical kv version, or nullopt
    // if the historical state is not yet loaded or has no PQ endorsement.
    virtual std::optional<CoseEndorsement> get_pq_endorsement_at(SeqNo)
    {
      return std::nullopt;
    }
  };

  struct TaskScheduler
  {
    virtual ~TaskScheduler() = default;

    virtual void add_delayed_task(
      std::function<void()> fn, std::chrono::milliseconds delay) = 0;
  };
}
