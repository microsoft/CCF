// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/crypto/ec_key_pair.h"
#include "ccf/entity_id.h"
#include "node/node_types.h"

#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace ccf
{
  // Receives authenticated TLS frames. Peer-controlled input: implementations
  // must tolerate malformed payloads. Called on the transport's thread;
  // implementations must be thread-safe and must not block.
  class NodeInboundHandler
  {
  public:
    virtual ~NodeInboundHandler() = default;

    virtual void recv_node_inbound(
      NodeMsgType type, const NodeId& from, std::vector<uint8_t>&& payload) = 0;
  };

  // Thread-safe TLS transport. Operations never block on the network.
  // AppendEntries assembly follows preceding ledger mutations.
  class AbstractNodeTransport
  {
  public:
    virtual ~AbstractNodeTransport() = default;

    virtual void set_inbound_handler(
      std::shared_ptr<NodeInboundHandler> handler) = 0;

    virtual void stop_tls() = 0;

    virtual void close_tls(const NodeId& peer_id) = 0;

    virtual void associate_tls_address(
      const NodeId& peer_id, const std::optional<std::string>& address) = 0;

    virtual void set_tls_identity(
      const crypto::Pem& service_cert,
      crypto::ECKeyPairPtr key,
      const crypto::Pem& node_cert) = 0;

    virtual bool send_tls(
      const NodeId& to,
      NodeMsgType type,
      const NodeId& from,
      std::span<const uint8_t> header,
      std::span<const uint8_t> data) = 0;
  };
}
