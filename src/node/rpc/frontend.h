// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/join.h"
#include "ccf/ds/locking.h"
#include "ccf/endpoint_registry.h"
#include "ccf/http_status.h"
#include "ccf/node_context.h"
#include "ccf/rpc_exception.h"
#include "ccf/service/node_info_network.h"
#include "ccf/service/signed_req.h"
#include "ccf/service/tables/jwt.h"
#include "ccf/service/tables/nodes.h"
#include "ccf/service/tables/service.h"
#include "forwarder.h"
#include "http/http_jwt.h"
#include "kv/compacted_version_conflict.h"
#include "kv/map_access_denied.h"
#include "kv/store.h"
#include "node/endpoint_context_impl.h"
#include "node/internal_tables_access.h"
#include "node/node_configuration_state.h"
#include "node/node_configuration_subsystem.h"
#include "node/rpc/rpc_handler.h"
#include "tasks/periodic_task_owner.h"

#include <atomic>
#include <cstdint>
#include <format>
#include <utility>
#include <vector>

namespace ccf
{
  class RpcFrontend : public RpcHandler,
                      public ForwardedRpcHandler,
                      public ccf::tasks::PeriodicTaskOwner
  {
  protected:
    ccf::kv::Store& tables;
    endpoints::EndpointRegistry& endpoints;
    ccf::AbstractNodeContext& node_context;

  private:
    ccf::ds::Mutex open_lock;
    std::atomic<bool> is_open_{false};

    std::atomic<ccf::kv::Consensus*> consensus{nullptr};
    std::shared_ptr<AbstractForwarder> cmd_forwarder;
    std::atomic<ccf::kv::TxHistory*> history{nullptr};

    // Looked up on first use. Requests are processed on several worker
    // threads, so the pointer is cached in an atomic. The node context owns
    // the subsystem for the lifetime of the node.
    mutable std::atomic<NodeConfigurationStateInterface*>
      node_configuration_subsystem{nullptr};

    NodeConfigurationStateInterface* get_node_configuration_subsystem() const
    {
      auto* subsystem =
        node_configuration_subsystem.load(std::memory_order_acquire);
      if (subsystem == nullptr)
      {
        subsystem =
          node_context.get_subsystem<NodeConfigurationStateInterface>().get();
        if (subsystem != nullptr)
        {
          node_configuration_subsystem.store(
            subsystem, std::memory_order_release);
        }
      }
      return subsystem;
    }

    endpoints::EndpointDefinitionPtr find_endpoint(
      std::shared_ptr<ccf::RpcContextImpl> ctx, ccf::kv::CommittableTx& tx)
    {
      const auto endpoint = endpoints.find_endpoint(tx, *ctx);
      if (endpoint == nullptr)
      {
        // Every path from here should populate an appropriate response error
        const auto allowed_verbs = endpoints.get_allowed_verbs(tx, *ctx);
        if (allowed_verbs.empty())
        {
          ctx->set_error(
            HTTP_STATUS_NOT_FOUND,
            ccf::errors::ResourceNotFound,
            std::format("Unknown path: {}.", ctx->get_method()));
        }
        else
        {
          std::vector<char const*> allowed_verb_strs;
          allowed_verb_strs.push_back(llhttp_method_name(HTTP_OPTIONS));
          for (auto verb : allowed_verbs)
          {
            allowed_verb_strs.push_back(verb.c_str());
          }
          const std::string allow_header_value =
            std::format("{}", ccf::ds::join(allowed_verb_strs, ", "));
          // List allowed methods in 2 places:
          // - ALLOW header for standards compliance + machine parsing
          // - Body for visiblity + human readability (unless this was an
          // OPTIONS request, which returns a 204 No Content)
          ctx->set_response_header(http::headers::ALLOW, allow_header_value);
          if (ctx->get_request_verb() == HTTP_OPTIONS)
          {
            ctx->set_response_status(HTTP_STATUS_NO_CONTENT);
          }
          else
          {
            ctx->set_error(
              HTTP_STATUS_METHOD_NOT_ALLOWED,
              ccf::errors::UnsupportedHttpVerb,
              std::format(
                "Allowed methods for '{}' are: {}.",
                ctx->get_method(),
                allow_header_value));
          }
        }
      }

      return endpoint;
    }

    bool check_uri_allowed(
      std::shared_ptr<ccf::RpcContextImpl> ctx,
      const endpoints::EndpointDefinitionPtr& endpoint)
    {
      auto interface_id = ctx->get_session_context()->interface_id;
      if (interface_id)
      {
        // These rejections historically have no body on default interfaces.
        auto reject = [&ctx](http_status status) {
          if (ctx->error_encoder == nullptr)
          {
            ctx->set_response_status(status);
          }
          else if (status == HTTP_STATUS_SERVICE_UNAVAILABLE)
          {
            ctx->set_error(
              status,
              ccf::errors::EndpointNotAvailable,
              "Endpoint unavailable on this interface.");
          }
          else
          {
            ctx->set_error(
              status,
              ccf::errors::InternalError,
              "Missing node configuration.");
          }
          return false;
        };

        auto* node_configuration = get_node_configuration_subsystem();
        if (node_configuration == nullptr)
        {
          return reject(HTTP_STATUS_INTERNAL_SERVER_ERROR);
        }

        const auto& ncs = node_configuration->get();

        const auto& required_features = endpoint->required_operator_features;
        if (!required_features.empty())
        {
          // Check that all required opt-in features are present on this
          // interface's enabled features
          const auto& interfaces = ncs.node_config.network.rpc_interfaces;
          auto interface_it = interfaces.find(*interface_id);
          if (interface_it == interfaces.end())
          {
            throw std::runtime_error(std::format(
              "Could not find RPC interface named '{}' in startup config",
              *interface_id));
          }

          const auto& enabled_features =
            interface_it->second.enabled_operator_features;
          for (const auto& required_feature : required_features)
          {
            if (!enabled_features.contains(required_feature))
            {
              LOG_INFO_FMT(
                "Incoming request {} requires opt-in feature {}, which is not "
                "enabled on interface {} where this request was received - "
                "returning error",
                endpoint->full_uri_path,
                std::to_underlying(required_feature),
                *interface_id);
              // Respond as find_endpoint() does for an unknown path
              ctx->set_error(
                HTTP_STATUS_NOT_FOUND,
                ccf::errors::ResourceNotFound,
                std::format("Unknown path: {}.", ctx->get_method()));
              return false;
            }
          }
        }

        auto rit = ncs.rpc_interface_regexes.find(*interface_id);

        if (rit != ncs.rpc_interface_regexes.end())
        {
          bool ok = false;
          for (const auto& re : rit->second)
          {
            if (std::regex_match(endpoint->full_uri_path, re))
            {
              ok = true;
              break;
            }
          }
          if (!ok)
          {
            return reject(HTTP_STATUS_SERVICE_UNAVAILABLE);
          }
        }
        else
        {
          const auto& icfg =
            ncs.node_config.network.rpc_interfaces.at(*interface_id);
          if (
            icfg.endorsement.has_value() &&
            icfg.endorsement->authority == Authority::UNSECURED)
          {
            // Unsecured interfaces are opt-in only.
            LOG_FAIL_FMT(
              "Request for {} rejected because the interface is unsecured and "
              "no accepted_endpoints have been configured.",
              endpoint->full_uri_path);
            return reject(HTTP_STATUS_SERVICE_UNAVAILABLE);
          }
        }
      }
      else
      {
        // Internal or forwarded requests have no interface ID. Forwarded
        // requests have already been checked by the forwarder.
      }

      return true;
    }

    // default_role is the role a NodeByRole resolver targets when its target
    // does not name one, ie - the role of the redirections field (to_primary
    // or to_backup) that the resolver was configured under
    std::optional<std::string> resolve_redirect_location(
      const RedirectionResolverConfig& resolver,
      const std::string& default_role,
      ccf::kv::ReadOnlyTx& tx,
      const ccf::ListenInterfaceID& incoming_interface,
      ccf::kv::Consensus* current_consensus)
    {
      switch (resolver.kind)
      {
        case (RedirectionResolutionKind::NodeByRole):
        {
          std::string role = default_role;
          const auto role_it = resolver.target.find("role");
          if (role_it != resolver.target.end())
          {
            if (!role_it->is_string())
            {
              return std::nullopt;
            }
            role = role_it->get<std::string>();
          }
          const bool seeking_primary = role == "primary";
          const bool seeking_backup = role == "backup";
          if (!seeking_primary && !seeking_backup)
          {
            return std::nullopt;
          }

          const auto interface_it = resolver.target.find("interface");
          const auto target_interface =
            (interface_it == resolver.target.end()) ?
            incoming_interface :
            interface_it.value().get<std::string>();

          std::vector<std::map<NodeId, NodeInfo>::const_iterator>
            target_node_its;
          const auto nodes = InternalTablesAccess::get_trusted_nodes(tx);

          if (current_consensus == nullptr)
          {
            return std::nullopt;
          }

          {
            const auto primary_id = current_consensus->primary();
            if (seeking_primary && primary_id.has_value())
            {
              target_node_its.push_back(nodes.find(primary_id.value()));
            }
            else if (seeking_backup)
            {
              for (auto it = nodes.begin(); it != nodes.end(); ++it)
              {
                if (it->first != primary_id)
                {
                  target_node_its.push_back(it);
                }
              }
            }
          }
          if (target_node_its.empty())
          {
            return std::nullopt;
          }

          const auto node_it =
            target_node_its[random() % target_node_its.size()];
          if (node_it != nodes.end())
          {
            const auto& interfaces = node_it->second.rpc_interfaces;

            const auto target_interface_it = interfaces.find(target_interface);
            if (target_interface_it != interfaces.end())
            {
              return target_interface_it->second.published_address;
            }
          }
          else
          {
            return std::nullopt;
          }
          break;
        }

        case (RedirectionResolutionKind::StaticAddress):
        {
          return resolver.target["address"].get<std::string>();
          break;
        }
      }

      return std::nullopt;
    }

    bool check_redirect(
      ccf::kv::ReadOnlyTx& tx,
      std::shared_ptr<ccf::RpcContextImpl> ctx,
      const endpoints::EndpointDefinitionPtr& endpoint,
      const ccf::NodeInfoNetwork_v2::NetInterface::Redirections& redirections,
      ccf::kv::Consensus* current_consensus)
    {
      auto rs = endpoint->properties.redirection_strategy;

      switch (rs)
      {
        case (ccf::endpoints::RedirectionStrategy::None):
        {
          return false;
        }

        case (ccf::endpoints::RedirectionStrategy::ToPrimary):
        {
          const bool is_primary =
            current_consensus != nullptr && current_consensus->can_replicate();

          if (!is_primary)
          {
            auto resolver = redirections.to_primary;

            const auto listen_interface =
              ctx->get_session_context()->interface_id.value_or(
                PRIMARY_RPC_INTERFACE);
            const auto location = resolve_redirect_location(
              resolver, "primary", tx, listen_interface, current_consensus);
            if (location.has_value())
            {
              ctx->set_response_header(
                http::headers::LOCATION,
                std::format(
                  "https://{}{}", location.value(), ctx->get_request_url()));
              ctx->set_response_status(HTTP_STATUS_TEMPORARY_REDIRECT);
              return true;
            }

            // Should have redirected, but don't know how to. Return an error
            ctx->set_error(
              HTTP_STATUS_SERVICE_UNAVAILABLE,
              ccf::errors::PrimaryNotFound,
              "Request should be redirected to primary, but receiving node "
              "does not know current primary address");
            return true;
          }
          return false;
        }

        case (ccf::endpoints::RedirectionStrategy::ToBackup):
        {
          const bool is_backup =
            current_consensus != nullptr && !current_consensus->can_replicate();

          if (!is_backup)
          {
            auto resolver = redirections.to_backup;

            const auto listen_interface =
              ctx->get_session_context()->interface_id.value_or(
                PRIMARY_RPC_INTERFACE);
            const auto location = resolve_redirect_location(
              resolver, "backup", tx, listen_interface, current_consensus);
            if (location.has_value())
            {
              ctx->set_response_header(
                http::headers::LOCATION,
                std::format(
                  "https://{}{}", location.value(), ctx->get_request_url()));
              ctx->set_response_status(HTTP_STATUS_TEMPORARY_REDIRECT);
              return true;
            }

            // Should have redirected, but don't know how to. Return an error
            ctx->set_error(
              HTTP_STATUS_SERVICE_UNAVAILABLE,
              ccf::errors::BackupNotFound,
              "Request should be redirected to backup, but receiving node "
              "does not know any current backup address");
            return true;
          }
          return false;
        }

        default:
        {
          LOG_FAIL_FMT(
            "Unhandled redirection strategy: {}", std::to_underlying(rs));
          return false;
        }
      }
    }

    std::optional<ccf::NodeInfoNetwork_v2::NetInterface::Redirections>
    get_redirections_config(const ccf::ListenInterfaceID& incoming_interface)
    {
      auto* node_configuration = get_node_configuration_subsystem();
      if (node_configuration == nullptr)
      {
        LOG_FAIL_FMT("Unable to access NodeConfigurationSubsystem");
        return std::nullopt;
      }

      const auto& node_config_state = node_configuration->get();
      const auto& interfaces =
        node_config_state.node_config.network.rpc_interfaces;
      const auto interface_it = interfaces.find(incoming_interface);
      if (interface_it == interfaces.end())
      {
        LOG_FAIL_FMT(
          "Could not find startup config for interface {}", incoming_interface);
        return std::nullopt;
      }

      return interface_it->second.redirections;
    }

    bool check_session_consistency(
      std::shared_ptr<ccf::RpcContextImpl> ctx,
      ccf::kv::Consensus* current_consensus)
    {
      if (current_consensus != nullptr)
      {
        auto current_view = current_consensus->get_view();
        auto session_ctx = ctx->get_session_context();
        if (!session_ctx->active_view.has_value())
        {
          // First request on this session - assign the active term
          session_ctx->active_view = current_view;
        }
        // NOLINTNEXTLINE(bugprone-unchecked-optional-access)
        else if (current_view != *session_ctx->active_view)
        {
          auto msg = std::format(
            "Potential loss of session consistency on session {}. Started "
            "in view {}, now in view {}. Closing session.",
            session_ctx->client_session_id,
            *session_ctx // NOLINT(bugprone-unchecked-optional-access)
               ->active_view,
            current_view);
          LOG_INFO_FMT("{}", msg);

          ctx->set_error(
            HTTP_STATUS_INTERNAL_SERVER_ERROR,
            ccf::errors::SessionConsistencyLost,
            std::move(msg));
          ctx->terminate_session = true;
          return false;
        }
      }

      return true;
    }

    std::unique_ptr<AuthnIdentity> get_authenticated_identity(
      std::shared_ptr<ccf::RpcContextImpl> ctx,
      ccf::kv::CommittableTx& tx,
      const endpoints::EndpointDefinitionPtr& endpoint)
    {
      if (endpoint->authn_policies.empty())
      {
        return nullptr;
      }

      std::unique_ptr<AuthnIdentity> identity = nullptr;

      std::string auth_error_reason;
      std::vector<ODataAuthErrorDetails> error_details;
      for (const auto& policy : endpoint->authn_policies)
      {
        identity = policy->authenticate(tx, ctx, auth_error_reason);
        if (identity != nullptr)
        {
          break;
        }
        // Collate error details
        error_details.emplace_back(ODataAuthErrorDetails{
          .auth_policy = policy->get_security_scheme_name(),
          .code = ccf::errors::InvalidAuthenticationInfo,
          .message = auth_error_reason});
      }

      if (identity == nullptr)
      {
        // If none were accepted, let the last set the response header
        endpoint->authn_policies.back()->set_unauthenticated_error(
          ctx, std::move(auth_error_reason));
        // Return collated error details for the auth policies
        // declared in the request
        std::vector<nlohmann::json> json_details;
        json_details.reserve(error_details.size());
        for (auto& details : error_details)
        {
          json_details.emplace_back(details);
        }
        ctx->set_error(
          HTTP_STATUS_UNAUTHORIZED,
          ccf::errors::InvalidAuthenticationInfo,
          "Invalid authentication credentials.",
          json_details);
      }

      return identity;
    }

    [[nodiscard]] std::chrono::milliseconds get_forwarding_timeout(
      std::shared_ptr<ccf::RpcContextImpl> ctx) const
    {
      auto r = std::chrono::milliseconds(3'000);

      auto interface_id = ctx->get_session_context()->interface_id;
      auto* node_configuration = get_node_configuration_subsystem();
      if (interface_id.has_value() && node_configuration != nullptr)
      {
        const auto& ncs = node_configuration->get();
        auto rit = ncs.node_config.network.rpc_interfaces.find(*interface_id);
        if (rit != ncs.node_config.network.rpc_interfaces.end())
        {
          if (rit->second.forwarding_timeout_ms.has_value())
          {
            // NOLINTNEXTLINE(bugprone-unchecked-optional-access)
            r = std::chrono::milliseconds(*rit->second.forwarding_timeout_ms);
          }
        }
      }

      return r;
    }

    void forward(
      std::shared_ptr<ccf::RpcContextImpl> ctx,
      ccf::kv::ReadOnlyTx& /*tx*/,
      const endpoints::EndpointDefinitionPtr& /*endpoint*/,
      ccf::kv::Consensus* current_consensus)
    {
      if (!cmd_forwarder || current_consensus == nullptr)
      {
        ctx->set_error(
          HTTP_STATUS_INTERNAL_SERVER_ERROR,
          ccf::errors::InternalError,
          "No consensus or forwarder to forward request.");

        return;
      }

      if (ctx->get_session_context()->is_forwarded)
      {
        // If the request was already forwarded, return an error to prevent
        // daisy chains.
        ctx->set_error(
          HTTP_STATUS_SERVICE_UNAVAILABLE,
          ccf::errors::RequestAlreadyForwarded,
          "RPC was already forwarded.");

        return;
      }

      // Before attempting to forward, make sure we're in the same View as we
      // previously thought we were.
      if (!check_session_consistency(ctx, current_consensus))
      {
        return;
      }

      auto primary_id = current_consensus->primary();
      if (!primary_id.has_value())
      {
        ctx->set_error(
          HTTP_STATUS_SERVICE_UNAVAILABLE,
          ccf::errors::InternalError,
          "RPC could not be forwarded to unknown primary.");

        return;
      }

      if (!cmd_forwarder->forward_command(
            ctx,
            primary_id.value(),
            ctx->get_session_context()->caller_cert,
            get_forwarding_timeout(ctx)))
      {
        ctx->set_error(
          HTTP_STATUS_SERVICE_UNAVAILABLE,
          ccf::errors::InternalError,
          "Unable to establish channel to forward to primary.");

        return;
      }

      LOG_TRACE_FMT("RPC forwarded to primary {}", primary_id.value());

      // Indicate that the RPC has been forwarded to primary
      ctx->response_is_pending = true;

      // Ensure future requests on this session are forwarded for session
      // consistency
      ctx->get_session_context()->is_forwarding = true;
    }

    void process_command(std::shared_ptr<ccf::RpcContextImpl> ctx)
    {
      size_t attempts = 0;
      endpoints::EndpointDefinitionPtr endpoint = nullptr;

      const auto start_time = std::chrono::high_resolution_clock::now();

      try
      {
        process_command_inner(ctx, endpoint, attempts);
      }
      catch (const ccf::kv::MapAccessDenied& e)
      {
        ctx->clear_response_headers();
        ctx->set_error(
          HTTP_STATUS_INTERNAL_SERVER_ERROR,
          ccf::errors::InternalError,
          e.what());
      }
      catch (RpcException& e)
      {
        ctx->clear_response_headers();
        ctx->set_error(std::move(e.error));
      }
      catch (const ccf::JsonParseError& e)
      {
        ctx->clear_response_headers();
        ctx->set_error(
          HTTP_STATUS_BAD_REQUEST, ccf::errors::InvalidInput, e.describe());
      }
      catch (const nlohmann::json::exception& e)
      {
        ctx->clear_response_headers();
        ctx->set_error(
          HTTP_STATUS_BAD_REQUEST, ccf::errors::InvalidInput, e.what());
      }
      catch (const std::exception& e)
      {
        ctx->clear_response_headers();
        ctx->set_error(
          HTTP_STATUS_INTERNAL_SERVER_ERROR,
          ccf::errors::InternalError,
          e.what());
      }

      if (ctx->deferred_query && ctx->response_is_pending)
      {
        if (ctx->get_response_status() < 400 && !ctx->terminate_session)
        {
          // Completion will re-enter the frontend with a fresh transaction.
          return;
        }
        // Endpoint and session errors take precedence over deferral.
        ctx->response_is_pending = false;
        ctx->deferred_query.reset();
      }
      const auto end_time = std::chrono::high_resolution_clock::now();

      if (endpoint != nullptr)
      {
        endpoints::RequestCompletedEvent rce;
        rce.method = endpoint->dispatch.verb.c_str();
        rce.dispatch_path = endpoint->dispatch.uri_path;
        rce.status = ctx->get_response_status();
        // Although enclave time returns a microsecond value, the actual
        // precision/granularity depends on the host's TimeUpdater. By default
        // this only advances each millisecond. Avoid implying more precision
        // than that, by rounding to milliseconds
        rce.exec_time = std::chrono::duration_cast<std::chrono::milliseconds>(
          end_time - start_time);
        rce.attempts = attempts;

        endpoints.handle_event_request_completed(rce);
      }
      else
      {
        endpoints::DispatchFailedEvent dfe;
        dfe.method = ctx->get_method();
        dfe.status = ctx->get_response_status();

        endpoints.handle_event_dispatch_failed(dfe);
      }
    }

    bool process_command_without_kv(
      std::shared_ptr<ccf::RpcContextImpl> ctx,
      endpoints::EndpointDefinitionPtr& endpoint,
      size_t& attempts)
    {
      try
      {
        endpoint = endpoints.find_endpoint_without_kv(*ctx);
        if (
          endpoint == nullptr ||
          endpoint->execution_mode !=
            endpoints::EndpointExecutionMode::Command ||
          !endpoint->authn_policies.empty() ||
          endpoint->properties.forwarding_required !=
            endpoints::ForwardingRequired::Never)
        {
          ctx->set_error(
            HTTP_STATUS_SERVICE_UNAVAILABLE,
            ccf::errors::FrontendNotOpen,
            "KV store is not ready.");
          return true;
        }

        if (!check_uri_allowed(ctx, endpoint))
        {
          return true;
        }

        ++attempts;
        endpoints::CommandEndpointContext args(ctx);
        endpoints.execute_command_endpoint(endpoint, args);
      }
      catch (const ccf::kv::CompactedVersionConflict& e)
      {
        // A command endpoint may observe readiness transition to Ready mid-call
        // and conflict with a concurrent compaction or rollback. Retry in the
        // outer loop so the next attempt runs against the current readiness.
        LOG_DEBUG_FMT(
          "Command execution conflicted with compaction: {}", e.what());
        return false;
      }

      return true;
    }

    bool check_backpressure(
      const std::shared_ptr<ccf::RpcContextImpl>& ctx,
      ccf::kv::Consensus* current_consensus)
    {
      if (current_consensus != nullptr)
      {
        if (
          endpoints.apply_uncommitted_tx_backpressure() &&
          current_consensus->should_apply_backpressure())
        {
          ctx->set_error(
            HTTP_STATUS_SERVICE_UNAVAILABLE,
            ccf::errors::TooManyPendingTransactions,
            "Too many transactions pending commit on the service.");
          return false;
        }
      }

      return true;
    }

    bool redirect_or_forward(
      ccf::kv::ReadOnlyTx& tx,
      const std::shared_ptr<ccf::RpcContextImpl>& ctx,
      const endpoints::EndpointDefinitionPtr& endpoint,
      std::optional<ccf::NodeInfoNetwork_v2::NetInterface::Redirections>&
        redirections,
      ccf::kv::Consensus* current_consensus)
    {
      // If there's no interface ID, this is already forwarded or otherwise
      // special - don't try to redirect it
      if (ctx->get_session_context()->interface_id.has_value())
      {
        redirections = get_redirections_config(
          // NOLINTNEXTLINE(bugprone-unchecked-optional-access)
          *ctx->get_session_context()->interface_id);
      }

      // If a redirections config was specified, then redirections are used
      // and no forwarding is done
      if (redirections.has_value())
      {
        if (check_redirect(tx, ctx, endpoint, *redirections, current_consensus))
        {
          return true;
        }
      }
      else
      {
        bool is_primary =
          current_consensus == nullptr || current_consensus->can_replicate();
        const bool forwardable = current_consensus != nullptr;

        if (!is_primary && forwardable)
        {
          switch (endpoint->properties.forwarding_required)
          {
            case endpoints::ForwardingRequired::Never:
            {
              break;
            }

            case endpoints::ForwardingRequired::Sometimes:
            {
              if (ctx->get_session_context()->is_forwarding)
              {
                forward(ctx, tx, endpoint, current_consensus);
                return true;
              }
              break;
            }

            case endpoints::ForwardingRequired::Always:
            {
              forward(ctx, tx, endpoint, current_consensus);
              return true;
            }
          }
        }
      }

      return false;
    }

    enum class CommitAction : uint8_t
    {
      Done,
      Retry
    };

    CommitAction commit_transaction(
      const std::shared_ptr<ccf::RpcContextImpl>& ctx,
      const endpoints::EndpointDefinitionPtr& endpoint,
      ccf::EndpointContextImpl& args,
      ccf::kv::Consensus* current_consensus,
      ccf::kv::TxHistory* current_history)
    {
      // args owns a valid Tx relating to a non-pending response, which
      // should be applied
      ccf::kv::CommittableTx& tx = *args.owned_tx;

      // Only capture write set digest and commit evidence if the
      // handler has set a consensus committed callback that may need
      // them for receipt construction. Avoids unnecessary hashing
      // on the common path.
      ccf::crypto::Sha256Hash captured_ws_digest;
      std::string captured_commit_evidence;
      ccf::kv::CommittableTx::WriteSetObserver ws_observer = nullptr;
      ccf::endpoints::ConsensusCommittedEndpointFunction committed_func =
        ctx->consensus_committed_func;
      if (committed_func != nullptr)
      {
        ws_observer = [&captured_ws_digest, &captured_commit_evidence](
                        const ccf::crypto::Sha256Hash& ws_digest,
                        const std::string& ce) {
          captured_ws_digest = ws_digest;
          captured_commit_evidence = ce;
        };
      }

      ccf::kv::CommitResult result = tx.commit(ctx->claims, ws_observer);

      switch (result)
      {
        case ccf::kv::CommitResult::SUCCESS:
        {
          auto tx_id_opt = tx.get_txid();
          if (tx_id_opt.has_value() && current_consensus != nullptr)
          {
            ccf::TxID tx_id = tx_id_opt.value();

            try
            {
              // Only transactions that acquired one or more map handles
              // have a TxID, while others (e.g. unauthenticated commands)
              // don't. Also, only report a TxID if the consensus is set, as
              // the consensus is required to verify that a TxID is valid.
              endpoints.execute_endpoint_locally_committed(
                endpoint, args, tx_id);
            }
            catch (const std::exception& e)
            {
              // run default handler to set transaction id in header
              ctx->clear_response_headers();
              ccf::endpoints::default_locally_committed_func(args, tx_id);
              ctx->set_error(
                HTTP_STATUS_INTERNAL_SERVER_ERROR,
                ccf::errors::InternalError,
                std::format(
                  "Failed to execute local commit handler func: {}", e.what()));
            }
            catch (...)
            {
              // run default handler to set transaction id in header
              ctx->clear_response_headers();
              ccf::endpoints::default_locally_committed_func(args, tx_id);
              ctx->set_error(
                HTTP_STATUS_INTERNAL_SERVER_ERROR,
                ccf::errors::InternalError,
                "Failed to execute local commit handler func");
            }

            {
              if (committed_func != nullptr)
              {
                ctx->respond_on_commit =
                  ccf::RpcContextImpl::RespondOnCommitInfo{
                    .tx_id = tx_id,
                    .committed_func = committed_func,
                    .write_set_digest = std::move(captured_ws_digest),
                    .commit_evidence = std::move(captured_commit_evidence),
                    .claims_digest = ctx->claims};
              }
            }
          }

          if (
            current_consensus != nullptr &&
            current_consensus->can_replicate() && current_history != nullptr)
          {
            current_history->try_emit_signature();
          }

          return CommitAction::Done;
        }

        case ccf::kv::CommitResult::FAIL_CONFLICT:
        {
          break;
        }

        case ccf::kv::CommitResult::FAIL_NO_REPLICATE:
        {
          ctx->clear_response_headers();
          ctx->set_error(
            HTTP_STATUS_SERVICE_UNAVAILABLE,
            ccf::errors::TransactionReplicationFailed,
            "Transaction failed to replicate.");

          return CommitAction::Done;
        }
      }

      return CommitAction::Retry;
    }

    void process_command_inner(
      std::shared_ptr<ccf::RpcContextImpl> ctx,
      endpoints::EndpointDefinitionPtr& endpoint,
      size_t& attempts)
    {
      constexpr auto max_attempts = 30;
      while (attempts < max_attempts)
      {
        if (!is_open())
        {
          ctx->set_error(
            HTTP_STATUS_NOT_FOUND,
            ccf::errors::FrontendNotOpen,
            "Frontend is not open.");
          return;
        }

        if (attempts > 0)
        {
          // If the endpoint has already been executed, the effects of its
          // execution should be dropped
          ctx->reset_response();
          if (ctx->deferred_query)
          {
            // Only defer again if the retried endpoint requests it.
            ctx->response_is_pending = false;
          }
        }

        if (!tables.is_ready())
        {
          if (process_command_without_kv(ctx, endpoint, attempts))
          {
            return;
          }
          continue;
        }

        // Readiness is published after these pointers. Load them only after
        // the acquire above so this request observes their publication.
        auto* current_consensus = consensus.load(std::memory_order_acquire);
        auto* current_history = history.load(std::memory_order_acquire);

        if (!check_backpressure(ctx, current_consensus))
        {
          return;
        }

        std::unique_ptr<ccf::kv::CommittableTx> tx_p = tables.create_tx_ptr();
        set_root_on_proposals(*ctx, *tx_p, current_history);

        ++attempts;

        try
        {
          endpoint = find_endpoint(ctx, *tx_p);
          if (endpoint == nullptr)
          {
            return;
          }

          if (!check_uri_allowed(ctx, endpoint))
          {
            return;
          }

          std::optional<ccf::NodeInfoNetwork_v2::NetInterface::Redirections>
            redirections = std::nullopt;

          if (redirect_or_forward(
                *tx_p, ctx, endpoint, redirections, current_consensus))
          {
            return;
          }

          std::unique_ptr<AuthnIdentity> identity =
            get_authenticated_identity(ctx, *tx_p, endpoint);

          auto args = ccf::EndpointContextImpl(ctx, std::move(tx_p));
          // NB: tx_p is no longer valid, and must be accessed from args, which
          // may change it!

          // If any auth policy was required, check that at least one is
          // accepted
          if (!endpoint->authn_policies.empty())
          {
            if (identity == nullptr)
            {
              return;
            }
            args.caller = std::move(identity);
          }

          endpoints.execute_endpoint(endpoint, args);

          // If we've seen a View change, abandon this transaction as
          // inconsistent
          if (!check_session_consistency(ctx, current_consensus))
          {
            return;
          }

          if (!ctx->should_apply_writes())
          {
            return;
          }

          if (ctx->response_is_pending)
          {
            return;
          }

          if (args.owned_tx == nullptr)
          {
            LOG_FAIL_FMT(
              "Bad endpoint: During execution of {} {}, returned a non-pending "
              "response but stole ownership of Tx object",
              ctx->get_request_verb().c_str(),
              ctx->get_request_path());

            ctx->clear_response_headers();
            ctx->set_error(
              HTTP_STATUS_INTERNAL_SERVER_ERROR,
              ccf::errors::InternalError,
              "Illegal endpoint implementation");
            return;
          }
          if (
            commit_transaction(
              ctx, endpoint, args, current_consensus, current_history) ==
            CommitAction::Done)
          {
            return;
          }
        }
        catch (const ccf::kv::CompactedVersionConflict& e)
        {
          // The executing transaction failed because of a conflicting
          // compaction. Reset and retry
          LOG_DEBUG_FMT(
            "Transaction execution conflicted with compaction: {}", e.what());
          continue;
        }
        catch (const ccf::kv::MaxTransactionSizeExceeded& e)
        {
          // Thrown before the transaction is applied, so the store is
          // unchanged and later transactions are unaffected
          ctx->clear_response_headers();
          ctx->set_error(
            HTTP_STATUS_PAYLOAD_TOO_LARGE,
            ccf::errors::TransactionTooLarge,
            e.what());

          return;
        }
        catch (const ccf::kv::KvSerialiserException& e)
        {
          // If serialising the committed transaction fails, there is no way
          // to recover safely (https://github.com/microsoft/CCF/issues/338).
          // Better to abort.
          LOG_DEBUG_FMT("Failed to serialise: {}", e.what());
          LOG_FATAL_FMT("Failed to serialise");
          ccf::logger::write_fatal_diagnostic(
            "Failed to serialise committed transaction");
          abort();
        }
      } // end of while loop

      ctx->clear_response_headers();
      ctx->set_error(
        HTTP_STATUS_SERVICE_UNAVAILABLE,
        ccf::errors::TransactionCommitAttemptsExceedLimit,
        std::format(
          "Transaction continued to conflict after {} attempts. Retry "
          "later.",
          max_attempts));

      static constexpr size_t retry_after_seconds = 3;
      ctx->set_response_header(http::headers::RETRY_AFTER, retry_after_seconds);
    }

  public:
    RpcFrontend(
      ccf::kv::Store& tables_,
      endpoints::EndpointRegistry& handlers_,
      ccf::AbstractNodeContext& node_context_) :
      tables(tables_),
      endpoints(handlers_),
      node_context(node_context_)
    {}

    void set_cmd_forwarder(
      std::shared_ptr<AbstractForwarder> cmd_forwarder_) override
    {
      cmd_forwarder = cmd_forwarder_;
    }

    void open() override
    {
      std::scoped_lock mguard(open_lock);
      if (!is_open_.load(std::memory_order_relaxed))
      {
        LOG_INFO_FMT("Opening frontend");
        endpoints.init_handlers();
        is_open_.store(true, std::memory_order_release);
      }
    }

    void set_consensus_and_history(
      ccf::kv::Consensus* consensus_, ccf::kv::TxHistory* history_) override
    {
      endpoints.set_history(history_);
      endpoints.set_consensus(consensus_);
      history.store(history_, std::memory_order_release);
      consensus.store(consensus_, std::memory_order_release);
    }

    bool is_open() override
    {
      return is_open_.load(std::memory_order_acquire);
    }

    void set_root_on_proposals(
      const ccf::RpcContextImpl& ctx,
      ccf::kv::CommittableTx& tx,
      ccf::kv::TxHistory* current_history)
    {
      if (endpoints.request_needs_root(ctx))
      {
        if (current_history != nullptr)
        {
          // Warning: Retrieving the current TxID and root from the history
          // should only ever be used for the proposal creation endpoint and
          // nothing else. Many bad things could happen otherwise (e.g. breaking
          // session consistency).
          const auto& [txid, root, term_of_next_version] =
            current_history->get_replicated_state_txid_and_root();
          tx.set_read_txid(txid, term_of_next_version);
          tx.set_root_at_read_version(root);
        }
      }
    }

    /** Process a serialised command with the associated RPC context
     *
     * If an RPC that requires writing to the kv store is processed on a
     * backup, the serialised RPC is forwarded to the current network primary.
     *
     * @param ctx Context for this RPC. Will be populated with response details
     * before this call returns, or else response_is_pending will be set to true
     */
    void process(std::shared_ptr<ccf::RpcContextImpl> ctx) override
    {
      // NB: If we want to re-execute on backups, the original command could
      // be propagated from here
      process_command(ctx);
    }

    /** Process a serialised input forwarded from another node
     *
     * @param ctx Context for this forwarded RPC
     */
    void process_forwarded(std::shared_ptr<ccf::RpcContextImpl> ctx) override
    {
      if (!ctx->get_session_context()->is_forwarded)
      {
        throw std::logic_error(
          "Processing forwarded command with unitialised forwarded context");
      }

      process_command(ctx);
      if (ctx->response_is_pending)
      {
        // This should never be called when process_command is called with a
        // forwarded RPC context
        throw std::logic_error("Forwarded RPC cannot be forwarded");
      }
    }

    void tick(std::chrono::milliseconds elapsed) override
    {
      if (is_open_.load(std::memory_order_acquire))
      {
        endpoints.tick(elapsed);
      }
    }

    void start_periodic_tick(
      ccf::tasks::JobBoard& job_board,
      std::chrono::milliseconds period) override
    {
      schedule_periodic_task(
        job_board,
        period,
        [this](std::chrono::milliseconds elapsed) { tick(elapsed); },
        "RPC frontend tick");
    }
  };
}
