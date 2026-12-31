// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ds/internal_logger.h"
#include "http/error_reporter.h"
#include "http/http_parser.h"
#include "http/http_responder.h"
#include "http_rpc_context.h"
#include "node/commit_callback_subsystem.h"
#include "node/deferred_historical_query.h"
#include "node/rpc/rpc_handler.h"
#include "node/rpc/rpc_map.h"
#include "node/rpc/session.h"
#include "tasks/basic_task.h"
#include "tls/inbound_admission.h"

#include <deque>
#include <format>

namespace http
{
  class HTTPServerSession : public ccf::PlaintextSession,
                            public http::RequestProcessor,
                            public ccf::http::HTTPResponder
  {
  private:
    http::RequestParser request_parser;

    std::shared_ptr<ccf::RPCMap> rpc_map;
    std::shared_ptr<ccf::SessionContext> session_ctx;
    std::shared_ptr<ErrorReporter> error_reporter;
    std::shared_ptr<ccf::CommitCallbackSubsystem> commit_callbacks;
    std::shared_ptr<ccf::tls::InboundAdmission> inbound_admission;
    ccf::ListenInterfaceID interface_id;
    // Only the ordered session task touches the parser and the input queue.
    // Keep the queue runnable for writes, including replies from the primary.
    bool waiting_for_reply = false;
    size_t outstanding_replies = 0;
    // One stalled pipeline must not hold the node-wide inbound budget.
    static constexpr size_t MAX_BUFFERED_BYTES = 1024UL * 1024;
    size_t buffered_bytes = 0;
    std::deque<std::vector<uint8_t>> buffered;
    size_t offset = 0;

    void release_buffered(size_t size)
    {
      buffered_bytes -= size;
      inbound_admission->release_waiting(size);
      PlaintextSession::on_inbound_consumed(size);
    }

    std::weak_ptr<HTTPServerSession> weak_session()
    {
      return std::static_pointer_cast<HTTPServerSession>(shared_from_this());
    }

    void send_rpc_response(const std::shared_ptr<HttpRpcContext>& ctx)
    {
      if (ctx->terminate_session)
      {
        // The write can run on another worker before close_session().
        mark_closing();
      }
      send_response(
        ctx->get_response_http_status(),
        ctx->get_response_headers(),
        ctx->get_response_trailers(),
        std::move(ctx->take_response_body()));
      if (ctx->terminate_session)
      {
        close_session();
      }
    }

    void complete_response(const std::shared_ptr<HttpRpcContext>& ctx)
    {
      // A consensus callback may outlive the historical request.
      ctx->deferred_query.reset();
      if (!ctx->respond_on_commit)
      {
        send_rpc_response(ctx);
        return;
      }

      auto info = std::move(*ctx->respond_on_commit);
      ctx->respond_on_commit.reset();
      const auto tx_id = info.tx_id;
      commit_callbacks->add_callback(
        tx_id,
        [session = weak_session(), ctx, info = std::move(info)](
          ccf::TxID transaction_id, ccf::FinalTxStatus status) {
          auto self = session.lock();
          try
          {
            ccf::endpoints::CommittedTxInfo result{
              .rpc_ctx = ctx,
              .tx_id = transaction_id,
              .status = status,
              .write_set_digest = info.write_set_digest,
              .commit_evidence = info.commit_evidence,
              .claims_digest = info.claims_digest};
            info.committed_func(result);
            if (self && !self->closing())
            {
              self->send_rpc_response(ctx);
            }
          }
          catch (const std::exception& e)
          {
            LOG_FAIL_FMT(
              "Exception thrown while executing commit callback for {}: {}",
              transaction_id.to_str(),
              e.what());
            if (self)
            {
              self->close_session();
            }
          }
        });
    }

    // At most one delayed task owns this RPC. Dropping the task on shutdown
    // releases its cache handle, without running application code.
    static void wait_for_history(
      std::weak_ptr<HTTPServerSession> session,
      std::shared_ptr<HttpRpcContext> ctx,
      std::shared_ptr<ccf::RpcHandler> handler)
    {
      const auto delay = ctx->deferred_query->next_check();
      ccf::tasks::add_delayed_task(
        ccf::tasks::make_basic_task(
          [session, ctx, handler]() {
            auto self = session.lock();
            if (!self || self->closing())
            {
              return;
            }
            try
            {
              if (!ctx->deferred_query->ready())
              {
                wait_for_history(session, ctx, handler);
                return;
              }

              ctx->response_is_pending = false;
              ctx->reset_response();
              handler->process(ctx);
              if (!self->closing() && !ctx->response_is_pending)
              {
                self->complete_response(ctx);
              }
            }
            catch (const std::exception& e)
            {
              LOG_FAIL_FMT("Failed to complete historical query: {}", e.what());
              self->close_session();
            }
          },
          "Wait for historical state"),
        delay);
    }

  public:
    HTTPServerSession(
      std::shared_ptr<ccf::RPCMap> rpc_map_,
      ::tcp::ConnID session_id_,
      ccf::ListenInterfaceID interface_id_,
      ccf::SessionWriter& writer,
      std::vector<uint8_t> peer_cert,
      const ccf::http::ParserConfiguration& configuration,
      const std::shared_ptr<ErrorReporter>& error_reporter_,
      const std::shared_ptr<ccf::CommitCallbackSubsystem>& commit_callbacks_,
      const std::shared_ptr<ccf::tls::InboundAdmission>& inbound_admission_) :
      ccf::PlaintextSession(session_id_, writer, std::move(peer_cert)),
      HTTPResponder(rpc_map_->get_error_encoder(interface_id_)),
      request_parser(*this, configuration),
      rpc_map(std::move(rpc_map_)),
      error_reporter(error_reporter_),
      commit_callbacks(commit_callbacks_),
      inbound_admission(inbound_admission_),
      interface_id(std::move(interface_id_))
    {}

    ~HTTPServerSession() override
    {
      // The transport reclaims the total inbound charge on disconnect.
      if (buffered_bytes != 0)
      {
        inbound_admission->release_waiting(buffered_bytes);
      }
    }

    void handle_incoming_data_thread(std::vector<uint8_t>&& data) override
    {
      if (!waiting_for_reply && (!parse(data) || offset == 0))
      {
        return;
      }
      // Allocate the queue entry before reserving its full size, including
      // any parsed prefix, so a failed allocation cannot strand a reservation.
      const auto size = data.size();
      buffered.push_back(std::move(data));
      if (
        size > MAX_BUFFERED_BYTES - buffered_bytes ||
        !inbound_admission->try_reserve_waiting(size))
      {
        LOG_DEBUG_FMT("Closing HTTP session with too much pipelined input");
        buffered.clear();
        release_buffered(buffered_bytes);
        close_session();
        return;
      }
      buffered_bytes += size;
    }

    void on_inbound_consumed(size_t bytes) override
    {
      // Buffered input stays charged to the transport until it is parsed.
      if (buffered.empty() || closing())
      {
        PlaintextSession::on_inbound_consumed(bytes);
      }
    }

    void send_data_thread(std::vector<uint8_t>&& data) override
    {
      PlaintextSession::send_data_thread(std::move(data));
      // Earlier synchronous responses may already be queued ahead of the
      // pending one. Only the last write can release the parser.
      if (outstanding_replies != 0)
      {
        --outstanding_replies;
      }
      if (!waiting_for_reply || outstanding_replies != 0 || closing())
      {
        return;
      }
      waiting_for_reply = false;
      while (!buffered.empty() && !waiting_for_reply && !closing())
      {
        auto& bytes = buffered.front();
        parse(std::span(bytes).subspan(offset));
        if (offset == 0)
        {
          release_buffered(bytes.size());
          buffered.pop_front();
        }
      }
    }

    bool parse(std::span<const uint8_t> data) override
    {
      // Catch request parsing errors and convert them to error responses
      try
      {
        const auto consumed = request_parser.execute(data.data(), data.size());
        offset = consumed < data.size() ? offset + consumed : 0;
        return true;
      }
      catch (RequestPayloadTooLargeException& e)
      {
        if (error_reporter)
        {
          error_reporter->report_request_payload_too_large_error(interface_id);
        }

        LOG_DEBUG_FMT("Request is too large: {}", e.what());

        send_error_response(ccf::ErrorDetails{
          .status = HTTP_STATUS_PAYLOAD_TOO_LARGE,
          .code = ccf::errors::RequestBodyTooLarge,
          .msg = e.what()});

        close_session();
      }
      catch (RequestTargetTooLongException& e)
      {
        if (error_reporter)
        {
          error_reporter->report_request_target_too_long_error(interface_id);
        }

        LOG_DEBUG_FMT("Request target is too long: {}", e.what());

        send_error_response(ccf::ErrorDetails{
          .status = HTTP_STATUS_URI_TOO_LONG,
          .code = ccf::errors::RequestTargetTooLong,
          .msg = e.what()});

        close_session();
      }
      catch (RequestHeaderTooLargeException& e)
      {
        if (error_reporter)
        {
          error_reporter->report_request_header_too_large_error(interface_id);
        }

        LOG_DEBUG_FMT("Request header is too large: {}", e.what());

        send_error_response(ccf::ErrorDetails{
          .status = HTTP_STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE,
          .code = ccf::errors::RequestHeaderTooLarge,
          .msg = e.what()});

        close_session();
      }
      catch (const std::exception& e)
      {
        if (error_reporter)
        {
          error_reporter->report_parsing_error(interface_id);
        }
        LOG_DEBUG_FMT("Error parsing HTTP request: {}", e.what());

        if (error_encoder != nullptr)
        {
          send_error_response(ccf::ErrorDetails{
            .status = HTTP_STATUS_BAD_REQUEST,
            .code = ccf::errors::InvalidInput,
            .msg = e.what()});
          close_session();
          return false;
        }

        ccf::http::HeaderMap headers;
        headers[ccf::http::headers::CONTENT_TYPE] =
          ccf::http::headervalues::contenttype::TEXT;

        // NB: Avoid formatting input data a string, as it may contain null
        // bytes. Instead insert it at the end of this message, verbatim
        auto body_s = std::format(
          "Unable to parse data as a HTTP request. Error message is: {}\n"
          "Error occurred while parsing fragment:\n",
          e.what());
        std::vector<uint8_t> response_body(
          std::begin(body_s), std::end(body_s));
        response_body.insert(response_body.end(), data.begin(), data.end());

        send_response(
          HTTP_STATUS_BAD_REQUEST,
          std::move(headers),
          {},
          std::move(response_body));

        close_session();
      }

      return false;
    }

    void handle_request(
      llhttp_method verb,
      const std::string_view& url,
      ccf::http::HeaderMap&& headers,
      std::vector<uint8_t>&& body) override
    {
      LOG_TRACE_FMT(
        "Processing msg({}, {} [{} bytes])",
        llhttp_method_name(verb),
        url,
        body.size());

      try
      {
        if (session_ctx == nullptr)
        {
          session_ctx = std::make_shared<ccf::SessionContext>(
            session_id, peer_cert(), interface_id);
        }

        std::shared_ptr<http::HttpRpcContext> rpc_ctx = nullptr;
        try
        {
          rpc_ctx = std::make_shared<HttpRpcContext>(
            session_ctx, verb, url, std::move(headers), std::move(body));
          rpc_ctx->error_encoder = error_encoder;
        }
        catch (std::exception& e)
        {
          send_error_response(ccf::ErrorDetails{
            .status = HTTP_STATUS_INTERNAL_SERVER_ERROR,
            .code = ccf::errors::InternalError,
            .msg = std::format("Error constructing RpcContext: {}", e.what())});
          close_session();
          return;
        }

        std::shared_ptr<ccf::RpcHandler> search =
          http::fetch_rpc_handler(rpc_ctx, rpc_map);

        search->process(rpc_ctx);

        ++outstanding_replies;
        if (
          rpc_ctx->response_is_pending || rpc_ctx->respond_on_commit ||
          rpc_ctx->terminate_session)
        {
          waiting_for_reply = true;
          request_parser.pause_after_message();
        }
        if (rpc_ctx->response_is_pending)
        {
          if (rpc_ctx->deferred_query)
          {
            wait_for_history(
              weak_session(), std::move(rpc_ctx), std::move(search));
          }
          // If the RPC is pending, hold the connection.
          LOG_TRACE_FMT("Pending");
          return;
        }

        complete_response(rpc_ctx);
      }
      catch (const std::exception& e)
      {
        send_error_response(ccf::ErrorDetails{
          .status = HTTP_STATUS_INTERNAL_SERVER_ERROR,
          .code = ccf::errors::InternalError,
          .msg = std::format("Exception: {}", e.what())});

        // On any exception, close the connection.
        LOG_FAIL_FMT("Closing connection");
        LOG_DEBUG_FMT("Closing connection due to exception: {}", e.what());
        close_session();
        throw;
      }
    }

    bool send_response(
      ccf::http_status status_code,
      ccf::http::HeaderMap&& headers,
      ccf::http::HeaderMap&& trailers,
      std::vector<uint8_t>&& body) override
    {
      if (!trailers.empty())
      {
        throw std::logic_error("Cannot return trailers over HTTP/1");
      }

      auto response = ::http::Response(status_code);
      for (const auto& [k, v] : headers)
      {
        response.set_header(k, v);
      }

      response.set_body(
        body.data(),
        body.size(),
        false /* Don't overwrite any existing content-length header */
      );

      send_data(response.build_response());
      return true;
    }
  };
}
