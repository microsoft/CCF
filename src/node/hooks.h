// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/reconfiguration_type.h"
#include "ccf/service/node_info_network.h"
#include "ds/internal_logger.h"
#include "service/tables/config.h"
#include "service/tables/signatures.h"

#include <format>
#include <stdexcept>

namespace ccf
{
  struct NodeAddr
  {
    std::string hostname;
    std::string port;
    std::optional<std::string> tls_address;
  };

  class ConfigurationChangeHook : public ccf::kv::ConsensusHook
  {
    ccf::kv::Version version;
    std::map<NodeId, std::optional<NodeAddr>> cfg_delta;
    std::vector<NodeId> retired_committed;

  public:
    ConfigurationChangeHook(ccf::kv::Version version_, const Nodes::Write& w) :
      version(version_)
    {
      for (const auto& [node_id, opt_ni] : w)
      {
        if (!opt_ni.has_value())
        {
          // A node is normally written as RETIRED before its row is deleted,
          // and that RETIRED write already removes it from consensus. Disaster
          // recovery is different: replaying the public ledger rebuilds the
          // previous service's trusted-node configuration in the new consensus
          // instance, then the recovery create transaction deletes those rows
          // directly. The deletions must therefore also remove the old nodes
          // from consensus, or they remain voters and the recovery nodes may be
          // unable to elect a primary. If a node was already retired, erasing
          // it from the configuration is a no-op.
          cfg_delta.try_emplace(node_id, std::nullopt);
          continue;
        }

        const auto& ni = opt_ni.value();
        if (ni.retired_committed)
        {
          retired_committed.push_back(node_id);
        }
        const auto [host, port] =
          split_net_address(ni.node_to_node_interface.published_address);
        switch (ni.status)
        {
          case NodeStatus::PENDING:
          {
            // Pending nodes are not added to consensus until they are
            // trusted
            break;
          }
          case NodeStatus::TRUSTED:
          {
            cfg_delta.try_emplace(
              node_id,
              NodeAddr{
                .hostname = host,
                .port = port,
                .tls_address = ni.node_to_node_tls_interface ?
                  std::make_optional(
                    ni.node_to_node_tls_interface->published_address) :
                  std::nullopt});
            break;
          }
          case NodeStatus::RETIRED:
          {
            cfg_delta.try_emplace(node_id, std::nullopt);
            break;
          }
          default:
          {
            throw std::logic_error(std::format(
              "Unknown node status {} for node {} in configuration change hook",
              static_cast<uint8_t>(ni.status),
              node_id));
          }
        }
      }
    }

    // Called under the consensus lock when the write is replicated or applied,
    // and without it when installing a snapshot or recovering a public ledger.
    // Traces retired_committed nodes before any add_configuration.
    void call(ccf::kv::ConfigurableConsensus* consensus) override
    {
      if (!retired_committed.empty())
      {
        consensus->trace_retired_committed_tx(version, retired_committed);
      }

      auto configuration = consensus->get_latest_configuration_unsafe();
      bool configuration_changed = false;
      for (const auto& [node_id, opt_ni] : cfg_delta)
      {
        if (opt_ni.has_value())
        {
          configuration_changed |=
            configuration
              .try_emplace(
                node_id, opt_ni->hostname, opt_ni->port, opt_ni->tls_address)
              .second;
        }
        else
        {
          configuration_changed |= configuration.erase(node_id) > 0;
        }
      }
      if (configuration_changed)
      {
        consensus->add_configuration(version, configuration);
      }
    }
  };
}
