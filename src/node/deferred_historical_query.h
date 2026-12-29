// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/historical_queries_interface.h"

namespace ccf::historical
{
  class StateCache;

  class DeferredQuery
  {
    std::shared_ptr<StateCache> cache;
    RequestHandle handle;
    std::chrono::milliseconds deadline;
    enum class Phase
    {
      New,
      Pending,
      Complete
    };
    Phase phase = Phase::New;

  public:
    const TxID target;
    StatePtr state;
    bool timed_out = false;

    DeferredQuery(
      std::shared_ptr<StateCache> cache,
      TxID target,
      std::chrono::milliseconds timeout);
    ~DeferredQuery();
    DeferredQuery(const DeferredQuery&) = delete;
    DeferredQuery& operator=(const DeferredQuery&) = delete;

    std::chrono::milliseconds next_check() const;
    bool ready();
  };
}
