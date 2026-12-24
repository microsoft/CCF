// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/node/tls_policy.h"
#include "ccf/service/node_info_network.h"

#include <format>
#include <stdexcept>

namespace ccf
{
  inline void validate_rpc_tls_policy(
    const NodeInfoNetwork::RpcInterfaces& interfaces, TLSMode rpc_policy)
  {
    for (const auto& [name, interface] : interfaces)
    {
      if (
        rpc_policy == TLSMode::RequirePQ &&
        interface.tls_mode != TLSMode::RequirePQ)
      {
        throw std::logic_error(std::format(
          "RPC interface '{}' must set tls_mode to RequirePQ to satisfy the "
          "application's static RPC TLS policy",
          name));
      }
      if (
        interface.tls_mode == TLSMode::RequirePQ &&
        ((interface.endorsement.has_value() &&
          interface.endorsement->authority == Authority::UNSECURED) ||
         interface.protocol == "udp"))
      {
        throw std::logic_error(std::format(
          "RPC interface '{}' requires PQ TLS and cannot use plaintext or UDP",
          name));
      }
    }
  }
}
