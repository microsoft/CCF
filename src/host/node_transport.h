// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "host/node_frame.h"
#include "node/node_tls.h"

#include <format>
#include <map>
#include <mutex>

namespace asynchost
{
  class NodeTransport : public ccf::AbstractNodeTransport
  {
    Ledger& ledger;
    LedgerSubsystem& ledger_subsystem;
    std::shared_ptr<ccf::NodeTLS> tls;
    std::mutex peers_mutex;
    std::map<ccf::NodeId, const std::optional<std::string>> peers;

  public:
    NodeTransport(
      Ledger& ledger_,
      LedgerSubsystem& ledger_subsystem_,
      std::shared_ptr<ccf::NodeTLS> tls_) :
      ledger(ledger_),
      ledger_subsystem(ledger_subsystem_),
      tls(std::move(tls_))
    {}

    void stop_tls() override
    {
      tls->stop();
    }

    void associate_tls_address(
      const ccf::NodeId& peer,
      const std::optional<std::string>& address) override
    {
      std::scoped_lock guard(peers_mutex);
      const auto [it, inserted] = peers.try_emplace(peer, address);
      if (!inserted && it->second != address)
      {
        throw std::logic_error(std::format(
          "Cannot change registered node TLS endpoint for peer {}", peer));
      }
    }

    void set_tls_identity(
      const ccf::crypto::Pem& service,
      ccf::crypto::ECKeyPairPtr key,
      const ccf::crypto::Pem& cert) override
    {
      tls->set_identity(service, std::move(key), cert);
    }

    bool send_tls(
      const ccf::NodeId& to,
      ccf::NodeMsgType type,
      const ccf::NodeId& from,
      std::span<const uint8_t> header,
      std::span<const uint8_t> data) override
    {
      std::optional<std::string> address;
      {
        std::scoped_lock guard(peers_mutex);
        const auto it = peers.find(to);
        if (it != peers.end())
        {
          address = it->second;
        }
      }
      std::vector<uint8_t> payload;
      payload.reserve(header.size() + data.size());
      payload.insert(payload.end(), header.begin(), header.end());
      payload.insert(payload.end(), data.begin(), data.end());
      return tls->send(
        to,
        type,
        address,
        [this, to, type, from, payload = std::move(payload)](
          ::tcp::ConnID id) mutable {
          send_node_frame(
            ledger,
            ledger_subsystem,
            to,
            type,
            from,
            std::move(payload),
            [tls = tls, id](std::vector<uint8_t>&& frame) {
              tls->send_frame(id, std::move(frame));
            });
        });
    }

    void close_tls(const ccf::NodeId& peer) override
    {
      tls->close(peer);
    }

    void set_inbound_handler(
      std::shared_ptr<ccf::NodeInboundHandler> handler) override
    {
      tls->set_handler(std::move(handler));
    }
  };
}
