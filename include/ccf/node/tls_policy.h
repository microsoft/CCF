// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/tls_mode.h"

namespace ccf
{
  struct TLSPolicy
  {
    /// Dedicated consensus/forwarding transport and outbound node HTTP.
    TLSMode node_to_node = TLSMode::Compatible;
    /// Minimum permitted configuration for every RPC interface.
    TLSMode rpc = TLSMode::Compatible;

    bool operator==(const TLSPolicy&) const = default;
  };

  DECLARE_JSON_TYPE(TLSPolicy);
  DECLARE_JSON_REQUIRED_FIELDS(TLSPolicy, node_to_node, rpc);

  /// Applications may implement this function to select a static TLS policy.
  /// Compile the override into the application sources; an otherwise unused
  /// static archive member may not replace the weak default.
  /// Return a constant policy.
  /// RequirePQ currently requires hybrid ML-KEM key exchange.
  TLSPolicy get_tls_policy();

  /// Immutable process policy, captured on first use.
  inline const TLSPolicy& tls_policy()
  {
    static const auto policy = get_tls_policy();
    return policy;
  }
}
