// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/hex.h"
#include "ccf/http_configuration.h"
#include "ccf/http_query.h"
#include "ds/internal_logger.h"
#include "http/ccf_http_parser_ffi.h"
#include "http/http_exceptions.h"
#include "http_builder.h"
#include "http_proc.h"

#include <algorithm>
#include <cctype>
#include <exception>
#include <format>
#include <llhttp/llhttp.h>
#include <map>
#include <memory>
#include <queue>
#include <regex>
#include <string>
#include <string_view>
#include <utility>

namespace http
{
  inline auto split_url_path(const std::string_view& url)
  {
    LOG_TRACE_FMT("Received url to parse: {}", std::string_view(url));

    const auto path_end = url.find('?');
    const auto query_start =
      path_end == std::string::npos ? url.size() : path_end + 1;

    const auto query_end = url.find('#', query_start);
    const auto fragment_start =
      query_end == std::string::npos ? url.size() : query_end + 1;

    return std::make_tuple(
      url.substr(0, path_end),
      url.substr(query_start, query_end - query_start),
      url.substr(fragment_start));
  }

  // Percent-decodes an entire string, used for URL path fragments. Query
  // strings must instead be decoded per-component, after splitting on '&' and
  // '=' (see ccf::http::parse_query), so that escaped separators are preserved.
  // The decoding rules (lenient '%XX', '+' -> space) are shared with, and
  // implemented by, ccf::http::decode_query_component.
  static std::string url_decode(const std::string_view& s_)
  {
    return ccf::http::decode_query_component(s_);
  }

  inline bool status_success(ccf::http_status status)
  {
    return status >= 200 && status < 300;
  }

  struct SimpleRequestProcessor : public http::RequestProcessor
  {
  public:
    ~SimpleRequestProcessor() override = default;

    struct Request
    {
      llhttp_method method;
      std::string url;
      ccf::http::HeaderMap headers;
      std::vector<uint8_t> body;
    };

    std::queue<Request> received;

    void handle_request(
      llhttp_method method,
      const std::string_view& url,
      ccf::http::HeaderMap&& headers,
      std::vector<uint8_t>&& body) override
    {
      received.emplace(Request{
        .method = method,
        .url = std::string(url),
        .headers = headers,
        .body = body});
    }
  };

  struct SimpleResponseProcessor : public ::http::ResponseProcessor
  {
  public:
    ~SimpleResponseProcessor() override = default;

    struct Response
    {
      ccf::http_status status;
      ccf::http::HeaderMap headers;
      std::vector<uint8_t> body;
    };

    std::queue<Response> received;

    void handle_response(
      ccf::http_status status,
      ccf::http::HeaderMap&& headers,
      std::vector<uint8_t>&& body) override
    {
      received.emplace(
        Response{.status = status, .headers = headers, .body = body});
    }
  };

  enum class State : uint8_t
  {
    DONE,
    IN_MESSAGE
  };
  using enum State;

  struct URL
  {
    std::string scheme;
    std::string host;
    std::string port;
    std::string path;
    std::string query;
    std::string fragment;
  };

  inline URL parse_url_full(const std::string& url)
  {
    LOG_TRACE_FMT("Received url to parse: {}", url);

    // From https://tools.ietf.org/html/rfc3986#appendix-B
    std::regex url_regex(
      "^(([^:/?#]+):)?(//([^/?#]*))?([^?#]*)(\\?([^#]*))?(#(.*))?");

    std::smatch match;
    if (!std::regex_match(url, match, url_regex))
    {
      throw std::invalid_argument(std::format("Unable to parse url: {}", url));
    }

    const auto host_port = match[4].str();

    // IPv6 hosts may contain colons, so only search for port after the closing
    // square bracket
    const auto closing_bracket = host_port.rfind(']');
    const auto port_delim_start =
      closing_bracket == std::string::npos ? 0 : closing_bracket;
    const auto port_delim = host_port.find(':', port_delim_start);

    URL u;
    u.scheme = match[2].str();
    u.host = host_port.substr(0, port_delim);
    if (port_delim != std::string::npos)
    {
      u.port = host_port.substr(port_delim + 1);
    }
    u.path = match[5].str();
    u.query = match[7].str();
    u.fragment = match[9].str();
    return u;
  }

  class Parser
  {
  private:
    struct ParserDeleter
    {
      void operator()(CcfHttpParser* p) const noexcept
      {
        ccf_rs_http_parser_free(p);
      }
    };

    static int cb_message_begin(void* user_data) noexcept
    {
      auto* p = static_cast<Parser*>(user_data);
      try
      {
        p->new_message();
        return 0;
      }
      catch (...)
      {
        p->pending_exception = std::current_exception();
        return 1;
      }
    }

    static int cb_request_head(
      void* user_data,
      uint8_t method,
      const uint8_t* url,
      size_t url_len) noexcept
    {
      auto* p = static_cast<Parser*>(user_data);
      try
      {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        p->on_request_head(
          static_cast<llhttp_method>(method),
          reinterpret_cast<const char*>(url),
          url_len);
        return 0;
      }
      catch (...)
      {
        p->pending_exception = std::current_exception();
        return 1;
      }
    }

    static int cb_response_head(void* user_data, uint16_t status_code) noexcept
    {
      auto* p = static_cast<Parser*>(user_data);
      try
      {
        p->on_response_head(status_code);
        return 0;
      }
      catch (...)
      {
        p->pending_exception = std::current_exception();
        return 1;
      }
    }

    static int cb_header(
      void* user_data,
      const uint8_t* name,
      size_t name_len,
      const uint8_t* value,
      size_t value_len) noexcept
    {
      auto* p = static_cast<Parser*>(user_data);
      try
      {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        p->add_header(
          reinterpret_cast<const char*>(name),
          name_len,
          reinterpret_cast<const char*>(value),
          value_len);
        return 0;
      }
      catch (...)
      {
        p->pending_exception = std::current_exception();
        return 1;
      }
    }

    static int cb_headers_complete(void* user_data) noexcept
    {
      auto* p = static_cast<Parser*>(user_data);
      try
      {
        p->headers_complete();
        return 0;
      }
      catch (...)
      {
        p->pending_exception = std::current_exception();
        return 1;
      }
    }

    static int cb_body(
      void* user_data, const uint8_t* data, size_t length) noexcept
    {
      auto* p = static_cast<Parser*>(user_data);
      try
      {
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast)
        p->append_body(reinterpret_cast<const char*>(data), length);
        return 0;
      }
      catch (...)
      {
        p->pending_exception = std::current_exception();
        return 1;
      }
    }

    static int cb_message_complete(void* user_data) noexcept
    {
      auto* p = static_cast<Parser*>(user_data);
      try
      {
        p->end_message();
        return 0;
      }
      catch (...)
      {
        p->pending_exception = std::current_exception();
        return 1;
      }
    }

  public:
    virtual ~Parser() = default;
    Parser(const Parser&) = delete;
    Parser& operator=(const Parser&) = delete;
    Parser(Parser&&) = delete;
    Parser& operator=(Parser&&) = delete;

  protected:
    std::unique_ptr<CcfHttpParser, ParserDeleter> parser;
    CcfHttpCallbacks callbacks{};
    std::exception_ptr pending_exception;
    ccf::http::ParserConfiguration configuration;
    State state = DONE;

    std::vector<uint8_t> body_buf;
    ccf::http::HeaderMap headers;

    void set_lenient_chunked_length(bool enabled)
    {
      ccf_rs_http_parser_set_lenient_chunked_length(parser.get(), enabled);
    }

    Parser(
      CcfHttpParserKind kind,
      ccf::http::ParserConfiguration config =
        ccf::http::ParserConfiguration{}) :
      configuration(std::move(config))
    {
      const CcfHttpParserConfig ffi_config{
        .max_body_size =
          configuration.max_body_size.value_or(ccf::http::default_max_body_size)
            .count_bytes(),
        .max_header_size = configuration.max_header_size
                             .value_or(ccf::http::default_max_header_size)
                             .count_bytes(),
        .max_request_target_size =
          configuration.max_request_target_size
            .value_or(ccf::http::default_max_request_target_size)
            .count_bytes(),
        .max_headers_count = configuration.max_headers_count.value_or(
          ccf::http::default_max_headers_count),
      };

      parser.reset(ccf_rs_http_parser_new(kind, ffi_config));
      if (!parser)
      {
        throw std::runtime_error("Failed to initialize Rust HTTP parser");
      }

      callbacks.user_data = this;
      callbacks.on_message_begin = cb_message_begin;
      callbacks.on_request_head = cb_request_head;
      callbacks.on_response_head = cb_response_head;
      callbacks.on_header = cb_header;
      callbacks.on_headers_complete = cb_headers_complete;
      callbacks.on_body = cb_body;
      callbacks.on_message_complete = cb_message_complete;
    }

    virtual void on_request_head(
      [[maybe_unused]] llhttp_method method,
      [[maybe_unused]] const char* url,
      [[maybe_unused]] size_t url_len)
    {}

    virtual void on_response_head([[maybe_unused]] uint16_t status_code) {}

  public:
    void execute(const uint8_t* data, size_t size)
    {
      pending_exception = nullptr;
      const auto result =
        ccf_rs_http_parser_execute(parser.get(), data, size, &callbacks);

      if (pending_exception)
      {
        std::rethrow_exception(std::exchange(pending_exception, nullptr));
      }

      switch (result.status)
      {
        case CcfHttpStatus::Ok:
        {
          return;
        }

        case CcfHttpStatus::ErrTargetTooLong:
        {
          const auto max_target =
            configuration.max_request_target_size
              .value_or(ccf::http::default_max_request_target_size)
              .count_bytes();
          throw RequestTargetTooLongException(std::format(
            "HTTP request target is too long (max size allowed: {})",
            max_target));
        }

        case CcfHttpStatus::ErrHeaderKeyTooLarge:
        {
          const auto max_header =
            configuration.max_header_size
              .value_or(ccf::http::default_max_header_size)
              .count_bytes();
          throw RequestHeaderTooLargeException(std::format(
            "Header key is too large (max size allowed: {})", max_header));
        }

        case CcfHttpStatus::ErrHeaderValueTooLarge:
        {
          const auto max_header =
            configuration.max_header_size
              .value_or(ccf::http::default_max_header_size)
              .count_bytes();
          throw RequestHeaderTooLargeException(std::format(
            "Header value is too large (max size allowed: {})", max_header));
        }

        case CcfHttpStatus::ErrTooManyHeaders:
        {
          const auto max_headers = configuration.max_headers_count.value_or(
            ccf::http::default_max_headers_count);
          throw RequestHeaderTooLargeException(std::format(
            "Too many headers (max number allowed: {})", max_headers));
        }

        case CcfHttpStatus::ErrBodyTooLarge:
        {
          const auto max_body_size =
            configuration.max_body_size
              .value_or(ccf::http::default_max_body_size)
              .count_bytes();
          if (result.content_length > 0)
          {
            throw RequestPayloadTooLargeException(std::format(
              "HTTP message body is too large (Content-Length: {}, max size "
              "allowed: {})",
              result.content_length,
              max_body_size));
          }
          throw RequestPayloadTooLargeException(std::format(
            "HTTP request body is too large (max size allowed: {})",
            max_body_size));
        }

        case CcfHttpStatus::ErrCallbackAbort:
        {
          throw std::runtime_error("HTTP parser callback aborted");
        }

        case CcfHttpStatus::ErrParse:
        default:
        {
          throw std::runtime_error(std::format(
            "HTTP parsing failed ({}: {}) around byte {}",
            result.error_code != nullptr ? result.error_code : "HPE_INTERNAL",
            result.error_reason != nullptr ? result.error_reason :
                                             "Unknown error",
            result.error_pos));
        }
      }
    }

    void append_body(const char* at, size_t length)
    {
      if (state == IN_MESSAGE)
      {
        LOG_TRACE_FMT("Appending chunk [{} bytes]", length);
        std::copy(at, at + length, std::back_inserter(body_buf));

        auto const& max_body_size = configuration.max_body_size.value_or(
          ccf::http::default_max_body_size);
        if (body_buf.size() > max_body_size)
        {
          throw RequestPayloadTooLargeException(std::format(
            "HTTP request body is too large (max size allowed: {})",
            max_body_size));
        }
      }
      else
      {
        throw std::runtime_error("Receiving content outside of message");
      }
    }

    virtual void new_message()
    {
      if (state == DONE)
      {
        LOG_TRACE_FMT("Entering new message");
        state = IN_MESSAGE;
        body_buf.clear();
        headers.clear();
      }
      else
      {
        throw std::runtime_error(
          "Entering new message when previous message isn't complete");
      }
    }

    virtual void handle_completed_message() = 0;

    void end_message()
    {
      if (state == IN_MESSAGE)
      {
        LOG_TRACE_FMT("Done with message");
        handle_completed_message();
        state = DONE;
      }
      else
      {
        throw std::runtime_error("Ending message, but not in a message");
      }
    }

    void add_header(
      const char* name, size_t name_len, const char* value, size_t value_len)
    {
      // HTTP headers are stored lowercase as it is easier to verify HTTP
      // signatures later on
      std::string key(name, name_len);
      ccf::nonstd::to_lower(key);
      headers.emplace(std::move(key), std::string(value, value_len));
    }

    void headers_complete() {}
  };

  // Request-specific
  class RequestParser : public Parser
  {
  private:
    RequestProcessor& proc;

    llhttp_method method = HTTP_DELETE;
    std::string url;
    size_t max_request_target_size;

  protected:
    void on_request_head(
      llhttp_method m, const char* target, size_t target_len) override
    {
      method = m;
      append_url(target, target_len);
    }

  public:
    ~RequestParser() override = default;

    RequestParser(
      RequestProcessor& proc_,
      const ccf::http::ParserConfiguration& config =
        ccf::http::ParserConfiguration{}) :
      Parser(CcfHttpParserKind::Request, config),
      proc(proc_),
      max_request_target_size(
        config.max_request_target_size
          .value_or(ccf::http::default_max_request_target_size)
          .count_bytes())
    {}

    void append_url(const char* at, size_t length)
    {
      if (
        length > max_request_target_size ||
        url.size() > max_request_target_size - length)
      {
        throw RequestTargetTooLongException(std::format(
          "HTTP request target is too long (max size allowed: {})",
          max_request_target_size));
      }
      url.append(at, length);
    }

    void new_message() override
    {
      Parser::new_message();
      method = HTTP_DELETE;
      url.clear();
    }

    void handle_completed_message() override
    {
      if (url.empty())
      {
        proc.handle_request(
          method, {}, std::move(headers), std::move(body_buf));
      }
      else
      {
        proc.handle_request(
          method, url, std::move(headers), std::move(body_buf));
      }
    }
  };

  // Response-specific
  class ResponseParser : public Parser
  {
  private:
    ResponseProcessor& proc;
    uint16_t status_code = 0;

  protected:
    void on_response_head(uint16_t status) override
    {
      status_code = status;
    }

  public:
    ~ResponseParser() override = default;

    ResponseParser(ResponseProcessor& proc_) :
      Parser(CcfHttpParserKind::Response, ccf::http::ParserConfiguration{}),
      proc(proc_)
    {}

    void new_message() override
    {
      Parser::new_message();
      status_code = 0;
    }

    void handle_completed_message() override
    {
      proc.handle_response(
        ccf::http_status(status_code), std::move(headers), std::move(body_buf));
    }
  };
}
