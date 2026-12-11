// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "consensus/aft/cft_types.h"
#include "consensus/aft/consensus_channels.h"
#include "ds/serialized.h"
#include "node/node_transport.h"

namespace ccf
{
  class NodeToNode : public aft::ConsensusChannels
  {
    std::shared_ptr<AbstractNodeTransport> transport;
    NodeId self;
    crypto::Pem service;
    crypto::ECKeyPairPtr key;

  public:
    explicit NodeToNode(std::shared_ptr<AbstractNodeTransport> transport_) :
      transport(std::move(transport_))
    {}

    void initialize(
      const NodeId& self_,
      const crypto::Pem& service_,
      crypto::ECKeyPairPtr key_,
      const std::optional<crypto::Pem>& cert = std::nullopt)
    {
      self = self_;
      service = service_;
      key = std::move(key_);
      if (cert)
      {
        transport->set_tls_identity(service, key, *cert);
      }
    }

    void set_endorsed_node_cert(const crypto::Pem& cert)
    {
      transport->set_tls_identity(service, key, cert);
    }

    void associate_node_tls_address(
      const NodeId& peer, const std::optional<std::string>& address) override
    {
      transport->associate_tls_address(peer, address);
    }

    void close_channel(const NodeId& peer)
    {
      transport->close_tls(peer);
    }

    using aft::ConsensusChannels::send_consensus_message;

    bool send_consensus_message(
      const NodeId& to, const uint8_t* data, size_t size) override
    {
      return transport->send_tls(to, consensus_msg, self, {}, {data, size});
    }

    static size_t consensus_header_size(const uint8_t* data, size_t size)
    {
      switch (serialized::peek<aft::CftMsgType>(data, size))
      {
        case aft::append_entries:
        {
          return sizeof(aft::AppendEntries);
        }
        case aft::append_entries_response:
        {
          return sizeof(aft::AppendEntriesResponse);
        }
        case aft::request_vote:
        {
          return sizeof(aft::RequestVote);
        }
        case aft::request_vote_response:
        {
          return sizeof(aft::RequestVoteResponse);
        }
        case aft::request_pre_vote:
        {
          return sizeof(aft::RequestPreVote);
        }
        case aft::request_pre_vote_response:
        {
          return sizeof(aft::RequestPreVoteResponse);
        }
        case aft::propose_request_vote:
        {
          return sizeof(aft::ProposeRequestVote);
        }
        case aft::append_entries_signed_response:
        default:
        {
          throw std::runtime_error("Unsupported consensus message");
        }
      }
    }

    template <class T>
    bool send_encrypted(
      const NodeId& to,
      NodeMsgType type,
      const std::vector<uint8_t>& data,
      const T& header)
    {
      return transport->send_tls(
        to,
        type,
        self,
        {reinterpret_cast<const uint8_t*>(&header), sizeof(T)},
        data);
    }
  };
}
