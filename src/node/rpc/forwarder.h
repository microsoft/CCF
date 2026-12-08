// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/join.h"
#include "kv/kv_types.h"
#include "node/node_to_node.h"
#include "node/rpc/forwarder_types.h"
#include "node/rpc/http_rpc_context.h"
#include "node/rpc/rpc_map.h"
#include "tasks/basic_task.h"
#include "tasks/task_system.h"

#include <format>
#include <utility>

namespace ccf
{
  class RpcContextImpl;

  class ForwardedRpcHandler
  {
  public:
    virtual ~ForwardedRpcHandler() = default;

    virtual void process_forwarded(
      std::shared_ptr<ccf::RpcContextImpl> fwd_ctx) = 0;
  };

  template <typename ChannelProxy>
  class Forwarder : public AbstractForwarder
  {
  private:
    std::weak_ptr<ccf::AbstractRPCResponder> rpcresponder;
    std::shared_ptr<ChannelProxy> n2n_channels;
    std::weak_ptr<ccf::RPCMap> rpc_map;

    using ForwardedCommandId = ForwardedHeader_v2::ForwardedCommandId;
    ForwardedCommandId next_command_id = 0;

    struct TimeoutState
    {
      ccf::ds::Mutex lock;
      std::unordered_map<ForwardedCommandId, ccf::tasks::Task> tasks;
      std::weak_ptr<ccf::AbstractRPCResponder> rpcresponder;

      explicit TimeoutState(
        std::weak_ptr<ccf::AbstractRPCResponder> responder) :
        rpcresponder(std::move(responder))
      {}
    };

    std::shared_ptr<TimeoutState> timeout_state;

    using IsCallerCertForwarded = bool;

    template <typename T>
    std::pair<T, std::vector<uint8_t>> receive_forwarded(
      const NodeId& from, const uint8_t*& data, size_t& size, bool tls)
    {
      if (!tls)
      {
        return n2n_channels->template recv_encrypted<T>(from, data, size);
      }
      const auto header = serialized::read<T>(data, size);
      return {header, serialized::read(data, size, size)};
    }

    static void send_timeout_error_response(
      TimeoutState& state,
      ForwardedCommandId command_id,
      NodeId to,
      size_t client_session_id,
      const std::chrono::milliseconds& timeout)
    {
      {
        std::lock_guard<ccf::ds::Mutex> guard(state.lock);
        auto it = state.tasks.find(command_id);
        if (it == state.tasks.end())
        {
          return;
        }
        state.tasks.erase(it);
      }

      auto rpc_responder_shared = state.rpcresponder.lock();
      if (rpc_responder_shared)
      {
        rpc_responder_shared->reply_async(
          client_session_id,
          false,
          ::http::error(
            HTTP_STATUS_GATEWAY_TIMEOUT,
            ccf::errors::ForwardingTimeout,
            std::format(
              "Request was forwarded to node {}, but no response was received "
              "after {}ms",
              to,
              timeout.count())));
      }
    }

    bool cancel_timeout_task(ForwardedCommandId command_id)
    {
      std::lock_guard<ccf::ds::Mutex> guard(timeout_state->lock);
      auto it = timeout_state->tasks.find(command_id);
      if (it == timeout_state->tasks.end())
      {
        return false;
      }
      it->second->cancel_task();
      timeout_state->tasks.erase(it);
      return true;
    }

  public:
    Forwarder(
      std::weak_ptr<ccf::AbstractRPCResponder> rpcresponder_,
      std::shared_ptr<ChannelProxy> n2n_channels,
      std::weak_ptr<ccf::RPCMap> rpc_map_) :
      rpcresponder(std::move(rpcresponder_)),
      n2n_channels(std::move(n2n_channels)),
      rpc_map(std::move(rpc_map_)),
      timeout_state(std::make_shared<TimeoutState>(rpcresponder))
    {}

    ~Forwarder() override
    {
      std::lock_guard<ccf::ds::Mutex> guard(timeout_state->lock);
      for (auto& [_, task] : timeout_state->tasks)
      {
        task->cancel_task();
      }
      timeout_state->tasks.clear();
    }

    bool forward_command(
      std::shared_ptr<ccf::RpcContextImpl> rpc_ctx,
      const NodeId& to,
      const std::vector<uint8_t>& caller_cert,
      const std::chrono::milliseconds& timeout) override
    {
      auto session_ctx = rpc_ctx->get_session_context();
      const auto view_opt = session_ctx->active_view;
      if (!view_opt.has_value())
      {
        throw std::logic_error(
          "Expected active_view to be set before forwarding");
      }

      IsCallerCertForwarded include_caller = false;
      const auto& raw_request = rpc_ctx->get_serialised_request();
      auto client_session_id = session_ctx->client_session_id;
      size_t size = sizeof(client_session_id) + sizeof(IsCallerCertForwarded) +
        raw_request.size();
      if (!caller_cert.empty())
      {
        size += sizeof(size_t) + caller_cert.size();
        include_caller = true;
      }

      std::vector<uint8_t> plain(size);
      auto* data_ = plain.data();
      auto size_ = plain.size();
      serialized::write(data_, size_, client_session_id);
      serialized::write(data_, size_, include_caller);
      if (include_caller)
      {
        serialized::write(data_, size_, caller_cert.size());
        serialized::write(data_, size_, caller_cert.data(), caller_cert.size());
      }
      serialized::write(data_, size_, raw_request.data(), raw_request.size());

      ForwardedCommandId command_id = 0;
      {
        std::lock_guard<ccf::ds::Mutex> guard(timeout_state->lock);
        command_id = next_command_id++;
        auto task = ccf::tasks::make_basic_task([state = timeout_state,
                                                 command_id,
                                                 to,
                                                 client_session_id,
                                                 timeout]() {
          send_timeout_error_response(
            *state, command_id, to, client_session_id, timeout);
        });
        timeout_state->tasks[command_id] = task;
        ccf::tasks::add_delayed_task(task, timeout);
      }

      ForwardedCommandHeader_v3 header(command_id, view_opt.value());

      bool sent = false;
      try
      {
        sent = n2n_channels->send_encrypted(
          to, NodeMsgType::forwarded_msg, plain, header);
      }
      catch (...)
      {
        cancel_timeout_task(command_id);
        throw;
      }

      if (!sent)
      {
        cancel_timeout_task(command_id);
        return false;
      }

      return true;
    }

    template <typename TFwdHdr>
    std::shared_ptr<::http::HttpRpcContext> recv_forwarded_command(
      const NodeId& from, const uint8_t* data, size_t size, bool tls = false)
    {
      std::pair<TFwdHdr, std::vector<uint8_t>> r;
      try
      {
        LOG_TRACE_FMT("Receiving forwarded command of {} bytes", size);
        LOG_TRACE_FMT(" => {:02x}", ccf::ds::join(data, data + size, ""));

        r = receive_forwarded<TFwdHdr>(from, data, size, tls);
      }
      catch (const std::logic_error& err)
      {
        LOG_FAIL_FMT("Invalid forwarded command");
        LOG_DEBUG_FMT("Invalid forwarded command: {}", err.what());
        return nullptr;
      }

      std::vector<uint8_t> caller_cert;
      const auto& plain_ = r.second;
      auto data_ = plain_.data();
      auto size_ = plain_.size();
      auto client_session_id = serialized::read<size_t>(data_, size_);
      auto includes_caller =
        serialized::read<IsCallerCertForwarded>(data_, size_);
      if (includes_caller)
      {
        auto caller_size = serialized::read<size_t>(data_, size_);
        // NOLINTNEXTLINE(readability-suspicious-call-argument)
        caller_cert = serialized::read(data_, size_, caller_size);
      }
      std::vector<uint8_t> raw_request = serialized::read(data_, size_, size_);

      auto session =
        std::make_shared<ccf::SessionContext>(client_session_id, caller_cert);
      session->is_forwarded = true;

      if constexpr (std::is_same_v<TFwdHdr, ForwardedCommandHeader_v3>)
      {
        ccf::View view = r.first.active_view;
        session->active_view = view;
      }

      try
      {
        return ccf::make_fwd_rpc_context(
          session, raw_request, r.first.frame_format);
      }
      catch (const ::http::RequestTooLargeException& rexc)
      {
        LOG_FAIL_FMT("Forwarded request exceeded limit: {}", rexc.what());
        return nullptr;
      }
      catch (const std::exception& err)
      {
        LOG_FAIL_FMT("Invalid forwarded request");
        LOG_DEBUG_FMT("Invalid forwarded request: {}", err.what());
        return nullptr;
      }
    }

    template <typename TFwdHdr>
    void send_forwarded_response(
      size_t client_session_id,
      const NodeId& from_node,
      const TFwdHdr& header,
      const std::vector<uint8_t>& data)
    {
      std::vector<uint8_t> plain(sizeof(client_session_id) + data.size());
      auto* data_ = plain.data();
      auto size_ = plain.size();
      serialized::write(data_, size_, client_session_id);
      serialized::write(data_, size_, data.data(), data.size());

      if (!n2n_channels->send_encrypted(
            from_node, NodeMsgType::forwarded_msg, plain, header))
      {
        LOG_FAIL_FMT("Failed to send forwarded response to {}", from_node);
      }
    }

    struct ForwardedResponseResult
    {
      ForwardedCommandId cmd_id{};
      size_t client_session_id{};
      std::vector<uint8_t> response_body;
      bool should_terminate_session = false;
    };

    template <typename TFwdHdr>
    std::optional<ForwardedResponseResult> recv_forwarded_response(
      const NodeId& from, const uint8_t* data, size_t size, bool tls = false)
    {
      ForwardedResponseResult ret = {};
      try
      {
        LOG_TRACE_FMT("Receiving response of {} bytes", size);
        LOG_TRACE_FMT(" => {:02x}", ccf::ds::join(data, data + size, ""));

        auto r = receive_forwarded<TFwdHdr>(from, data, size, tls);
        ret.cmd_id = r.first.id;
        if constexpr (std::is_same_v<TFwdHdr, ForwardedResponseHeader_v3>)
        {
          ret.should_terminate_session = r.first.terminate_session;
        }

        const auto& plain_ = r.second;
        auto data_ = plain_.data();
        auto size_ = plain_.size();
        ret.client_session_id = serialized::read<size_t>(data_, size_);
        ret.response_body = serialized::read(data_, size_, size_);
      }
      catch (const std::logic_error& err)
      {
        LOG_FAIL_FMT("Invalid forwarded response");
        LOG_DEBUG_FMT("Invalid forwarded response: {}", err.what());
        return std::nullopt;
      }

      return ret;
    }

    std::shared_ptr<ForwardedRpcHandler> get_forwarder_handler(
      std::shared_ptr<::http::HttpRpcContext>& ctx)
    {
      if (ctx == nullptr)
      {
        LOG_FAIL_FMT("Failed to receive forwarded command");
        return nullptr;
      }

      std::shared_ptr<ccf::RPCMap> rpc_map_shared = rpc_map.lock();
      if (rpc_map_shared == nullptr)
      {
        LOG_FAIL_FMT("Failed to obtain RPCMap");
        return nullptr;
      }

      std::shared_ptr<ccf::RpcHandler> search =
        ::http::fetch_rpc_handler(ctx, rpc_map_shared);

      auto fwd_handler = std::dynamic_pointer_cast<ForwardedRpcHandler>(search);
      if (!fwd_handler)
      {
        LOG_FAIL_FMT(
          "Failed to process forwarded command: handler is not a "
          "ForwardedRpcHandler");
        return nullptr;
      }

      return fwd_handler;
    }

    void recv_message(
      const ccf::NodeId& from,
      const uint8_t* data,
      size_t size,
      bool tls = false)
    {
      try
      {
        const auto forwarded_msg = serialized::peek<ForwardedMsg>(data, size);
        LOG_TRACE_FMT(
          "recv_message({}, {} bytes) (type={})",
          from,
          size,
          (size_t)forwarded_msg);

        switch (forwarded_msg)
        {
          case ForwardedMsg::forwarded_cmd_v3:
          {
            auto ctx = recv_forwarded_command<ForwardedCommandHeader_v3>(
              from, data, size, tls);

            auto fwd_handler = get_forwarder_handler(ctx);
            if (fwd_handler == nullptr)
            {
              return;
            }

            const auto forwarded_hdr_v3 =
              serialized::peek<ForwardedCommandHeader_v3>(data, size);
            const auto cmd_id = forwarded_hdr_v3.id;

            fwd_handler->process_forwarded(ctx);

            // frame_format is deliberately unset, the forwarder ignores it
            // and expects the same format they forwarded.
            ForwardedResponseHeader_v3 response_header(
              cmd_id, ctx->terminate_session);

            LOG_DEBUG_FMT("Sending forwarded response to {}", from);

            send_forwarded_response(
              ctx->get_session_context()->client_session_id,
              from,
              response_header,
              ctx->serialise_response());
            break;
          }

          case ForwardedMsg::forwarded_response_v3:
          {
            auto rep = recv_forwarded_response<ForwardedResponseHeader_v3>(
              from, data, size, tls);

            if (!rep.has_value())
            {
              return;
            }

            // Cancel and delete the corresponding timeout task only after the
            // forwarded response has been authenticated and parsed.
            if (!cancel_timeout_task(rep->cmd_id))
            {
              LOG_FAIL_FMT(
                "Response for {} received too late - already sent timeout "
                "error to client",
                rep->cmd_id);
              return;
            }

            LOG_DEBUG_FMT(
              "Sending forwarded response to RPC endpoint {}",
              rep->client_session_id);

            auto rpc_responder_shared = rpcresponder.lock();
            if (
              rpc_responder_shared &&
              !rpc_responder_shared->reply_async(
                rep->client_session_id,
                rep->should_terminate_session,
                std::move(rep->response_body)))
            {
              return;
            }

            break;
          }

          case ForwardedMsg::forwarded_cmd_v1:
          case ForwardedMsg::forwarded_response_v1:
          case ForwardedMsg::forwarded_cmd_v2:
          case ForwardedMsg::forwarded_response_v2:
          {
            LOG_FAIL_FMT(
              "Forwarded msg type {} is no longer supported on receive, "
              "dropping message",
              (size_t)forwarded_msg);
            break;
          }

          default:
          {
            LOG_FAIL_FMT(
              "Unknown frontend msg type: {}",
              std::to_underlying(forwarded_msg));
            break;
          }
        }
      }
      catch (const NodeToNode::DroppedMessageException& e)
      {
        LOG_DEBUG_FMT(
          "Dropping forwarded message from {}: channel could not authenticate "
          "message",
          e.from);
        return;
      }
      catch (const std::exception& e)
      {
        LOG_FAIL_FMT("Exception in {}", __PRETTY_FUNCTION__);
        LOG_DEBUG_FMT("Error: {}", e.what());
        return;
      }
    }
  };
}
