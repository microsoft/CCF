// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/crypto/ec_key_pair.h"
#include "ccf/entity_id.h"
#include "node/node_types.h"

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace ccf
{
  // Receives frames from peers. Peer-controlled input: implementations must
  // tolerate malformed payloads. Called by the transport on its own thread, so
  // implementations must be thread-safe and must not block.
  class NodeInboundHandler
  {
  public:
    virtual ~NodeInboundHandler() = default;

    virtual void recv_node_inbound(
      NodeMsgType type, const NodeId& from, std::vector<uint8_t>&& payload) = 0;

    virtual void recv_node_tls_inbound(
      NodeMsgType /*type*/,
      const NodeId& /*from*/,
      std::vector<uint8_t>&& /*payload*/)
    {
      throw std::logic_error("TLS node ingress is not installed");
    }
  };

  // Node-to-node transport, implemented by the host. All methods are
  // thread-safe and never block on the network. Operations are applied in a
  // single total order consistent with each caller's call order, so a caller
  // holding a lock across its calls gets FIFO delivery per peer.
  //
  // An AppendEntries sent after the corresponding ledger entries were passed
  // to the ledger subsystem is framed with those entries: the host reads
  // (prev_idx, idx] from the ledger after all earlier ledger mutations.
  class AbstractNodeTransport
  {
  public:
    virtual ~AbstractNodeTransport() = default;

    virtual void associate_node_address(
      const NodeId& peer_id,
      const std::string& peer_hostname,
      const std::string& peer_service) = 0;

    // payload is everything after the message type and sender ID on the wire.
    virtual void send(
      const NodeId& to,
      NodeMsgType type,
      const NodeId& from,
      std::vector<uint8_t>&& payload) = 0;

    virtual void close(const NodeId& peer_id) = 0;

    // Frames received before a handler is set are dropped.
    virtual void set_inbound_handler(
      std::shared_ptr<NodeInboundHandler> handler) = 0;

    virtual void stop_tls() {}

    virtual void close_tls(const NodeId& /*peer_id*/) {}

    virtual void associate_tls_address(
      const NodeId& /*peer_id*/, const std::optional<std::string>& /*address*/)
    {}

    virtual void set_tls_identity(
      const crypto::Pem& /*service_cert*/,
      crypto::ECKeyPairPtr /*key*/,
      const crypto::Pem& /*node_cert*/)
    {}

    enum class TlsSendResult : uint8_t
    {
      NotSelected,
      Sent,
      Failed
    };

    // Select the backend once per send. Only NotSelected permits legacy
    // dispatch; a failed TLS send must never trigger a downgrade.
    virtual TlsSendResult send_tls(
      const NodeId& /*to*/,
      NodeMsgType /*type*/,
      const NodeId& /*from*/,
      std::span<const uint8_t> /*header*/,
      std::span<const uint8_t> /*data*/)
    {
      return TlsSendResult::NotSelected;
    }
  };
}
