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
    ccf::ListenInterfaceID interface_id;
    std::shared_ptr<HttpRpcContext> deferred;
    std::shared_ptr<ccf::RpcHandler> deferred_handler;

    void complete_response(
      const std::shared_ptr<HttpRpcContext>& ctx,
      ccf::tasks::Resumable paused = nullptr)
    {
      // A consensus callback may outlive the historical request.
      ctx->deferred_query.reset();
      if (!ctx->respond_on_commit)
      {
        send_response(
          ctx->get_response_http_status(),
          ctx->get_response_headers(),
          ctx->get_response_trailers(),
          std::move(ctx->take_response_body()));
        if (ctx->terminate_session)
        {
          close_session();
        }
        if (paused)
        {
          ccf::tasks::resume_task(paused);
        }
        return;
      }

      // Reuse the session pause when history was fetched asynchronously.
      // Only the commit callback may resume it once registered.
      auto info = std::move(*ctx->respond_on_commit);
      ctx->respond_on_commit.reset();
      const auto tx_id = info.tx_id;
      commit_callbacks->add_callback(
        tx_id,
        [self = shared_from_this(), ctx, paused, info = std::move(info)](
          ccf::TxID transaction_id, ccf::FinalTxStatus status) {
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
            if (!self->closing())
            {
              send_response_impl(
                *self,
                ctx->get_response_http_status(),
                ctx->get_response_headers(),
                ctx->get_response_trailers(),
                std::move(ctx->take_response_body()));
            }
          }
          catch (const std::exception& e)
          {
            LOG_FAIL_FMT(
              "Exception thrown while executing commit callback for {}: {}",
              transaction_id.to_str(),
              e.what());
            ctx->terminate_session = true;
          }
          if (ctx->terminate_session)
          {
            self->close_session();
          }
          ccf::tasks::resume_task(paused);
        });
    }

    // At most one delayed task owns this RPC. Dropping the task on shutdown
    // releases its cache handle, without running application code.
    static void wait_for_history(
      std::weak_ptr<HTTPServerSession> session,
      std::shared_ptr<HttpRpcContext> ctx,
      std::shared_ptr<ccf::RpcHandler> handler,
      ccf::tasks::Resumable paused,
      bool close_after_response)
    {
      const auto delay = ctx->deferred_query->next_check();
      ccf::tasks::add_delayed_task(
        ccf::tasks::make_basic_task(
          [session, ctx, handler, paused, close_after_response]() {
            auto self = session.lock();
            if (!self || self->closing())
            {
              ccf::tasks::resume_task(paused);
              return;
            }
            try
            {
              if (!ctx->deferred_query->ready())
              {
                wait_for_history(
                  session, ctx, handler, paused, close_after_response);
                return;
              }

              ctx->response_is_pending = false;
              ctx->reset_response();
              handler->process(ctx);
              if (!self->closing() && !ctx->response_is_pending)
              {
                if (close_after_response)
                {
                  ctx->set_response_header("connection", "close");
                  ctx->terminate_session = true;
                }
                self->complete_response(ctx, paused);
                return;
              }
            }
            catch (const std::exception& e)
            {
              LOG_FAIL_FMT("Failed to complete historical query: {}", e.what());
              self->close_session();
            }
            ccf::tasks::resume_task(paused);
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
      const std::shared_ptr<ccf::CommitCallbackSubsystem>& commit_callbacks_) :
      ccf::PlaintextSession(session_id_, writer, std::move(peer_cert)),
      request_parser(*this, configuration),
      rpc_map(std::move(rpc_map_)),
      error_reporter(error_reporter_),
      commit_callbacks(commit_callbacks_),
      interface_id(std::move(interface_id_))
    {}

    bool parse(std::span<const uint8_t> data) override
    {
      // Catch request parsing errors and convert them to error responses
      try
      {
        const auto consumed = request_parser.execute(data.data(), data.size());
        if (deferred)
        {
          // Pause only this session. If more requests were pipelined in
          // this same buffer, close after the reply rather than reorder them.
          auto ctx = std::move(deferred);
          auto paused = ccf::tasks::pause_current_task();
          if (deferred_handler)
          {
            wait_for_history(
              std::static_pointer_cast<HTTPServerSession>(shared_from_this()),
              std::move(ctx),
              std::move(deferred_handler),
              paused,
              consumed < data.size());
          }
          else
          {
            if (consumed < data.size())
            {
              ctx->set_response_header("connection", "close");
              ctx->terminate_session = true;
            }
            complete_response(ctx, paused);
          }
        }

        return true;
      }
      catch (RequestPayloadTooLargeException& e)
      {
        if (error_reporter)
        {
          error_reporter->report_request_payload_too_large_error(interface_id);
        }

        LOG_DEBUG_FMT("Request is too large: {}", e.what());

        send_odata_error_response(ccf::ErrorDetails{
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

        send_odata_error_response(ccf::ErrorDetails{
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

        send_odata_error_response(ccf::ErrorDetails{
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
        }
        catch (std::exception& e)
        {
          send_odata_error_response(ccf::ErrorDetails{
            .status = HTTP_STATUS_INTERNAL_SERVER_ERROR,
            .code = ccf::errors::InternalError,
            .msg = std::format("Error constructing RpcContext: {}", e.what())});
          close_session();
          return;
        }

        std::shared_ptr<ccf::RpcHandler> search =
          http::fetch_rpc_handler(rpc_ctx, rpc_map);

        search->process(rpc_ctx);

        if (rpc_ctx->response_is_pending)
        {
          if (rpc_ctx->deferred_query)
          {
            deferred = std::move(rpc_ctx);
            deferred_handler = std::move(search);
            request_parser.pause_after_message();
          }
          // If the RPC is pending, hold the connection.
          LOG_TRACE_FMT("Pending");
          return;
        }

        if (rpc_ctx->respond_on_commit)
        {
          deferred = std::move(rpc_ctx);
          request_parser.pause_after_message();
          return;
        }
        complete_response(rpc_ctx);
      }
      catch (const std::exception& e)
      {
        send_odata_error_response(ccf::ErrorDetails{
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

    static bool send_response_impl(
      ccf::ThreadedSession& session,
      ccf::http_status status_code,
      ccf::http::HeaderMap&& headers,
      ccf::http::HeaderMap&& trailers,
      std::vector<uint8_t>&& body)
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

      // We are on the session's ordered task or hold its pause. Queue the
      // write directly on the transport, before any buffered request can
      // pause this session again.
      session.send_data_thread(response.build_response());
      return true;
    }

    bool send_response(
      ccf::http_status status_code,
      ccf::http::HeaderMap&& headers,
      ccf::http::HeaderMap&& trailers,
      std::vector<uint8_t>&& body) override
    {
      return send_response_impl(
        *this,
        status_code,
        std::move(headers),
        std::move(trailers),
        std::move(body));
    }
  };
}
