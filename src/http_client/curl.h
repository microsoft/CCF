// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/locking.h"
#include "ccf/ds/nonstd.h"
#include "ccf/http_configuration.h"
#include "ccf/rest_verb.h"
#include "ds/internal_logger.h"
#include "uv/proxy.h"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <curl/curl.h>
#include <curl/multi.h>
#include <deque>
#include <exception>
#include <format>
#include <functional>
#include <memory>
#include <nlohmann/json.hpp>
#include <optional>
#include <regex>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <uv.h>
#include <vector>

#define CHECK_CURL_EASY(fn, ...) \
  do \
  { \
    const auto res = fn(__VA_ARGS__); \
    if (res != CURLE_OK) \
    { \
      throw std::runtime_error(std::format( \
        "Error calling " #fn ": {} ({})", \
        std::to_underlying(res), \
        curl_easy_strerror(res))); \
    } \
  } while (0)

#define CHECK_CURL_EASY_SETOPT(handle, info, arg) \
  CHECK_CURL_EASY(curl_easy_setopt, handle, info, arg)
#define CHECK_CURL_EASY_GETINFO(handle, info, arg) \
  CHECK_CURL_EASY(curl_easy_getinfo, handle, info, arg)

#define CHECK_CURL_MULTI(fn, ...) \
  do \
  { \
    const auto res = fn(__VA_ARGS__); \
    if (res != CURLM_OK) \
    { \
      throw std::runtime_error(std::format( \
        "Error calling " #fn ": {} ({})", \
        std::to_underlying(res), \
        curl_multi_strerror(res))); \
    } \
  } while (0)

#define CHECK_UV(fn, ...) \
  do \
  { \
    const auto rc = fn(__VA_ARGS__); \
    if (rc < 0) \
    { \
      throw std::runtime_error( \
        std::format("Error calling " #fn ": {} ({})", rc, uv_strerror(rc))); \
    } \
  } while (0)

namespace ccf::http_client
{
  // Returns true for libcurl transfer failures at the transport/protocol layer
  // that are generally safe to retry: the peer may not be ready yet, a
  // connection was dropped, or a transient HTTP/2 framing error occurred.
  // Callers that run a retry loop (e.g. the node join client) use this to
  // distinguish retryable transport failures from fatal TLS/certificate or
  // application errors.
  //
  // This deliberately excludes CURLE_WRITE_ERROR: that indicates our own write
  // callback rejected the response (e.g. it exceeded the caller's size cap),
  // which is an anomalous response the caller should treat as fatal rather
  // than retry indefinitely.
  inline bool is_transient_transport_error(CURLcode code)
  {
    return code == CURLE_COULDNT_RESOLVE_PROXY ||
      code == CURLE_COULDNT_RESOLVE_HOST || code == CURLE_COULDNT_CONNECT ||
      code == CURLE_OPERATION_TIMEDOUT || code == CURLE_GOT_NOTHING ||
      code == CURLE_RECV_ERROR || code == CURLE_SEND_ERROR ||
      code == CURLE_PARTIAL_FILE || code == CURLE_WEIRD_SERVER_REPLY ||
      code == CURLE_HTTP2 || code == CURLE_HTTP2_STREAM;
  }

  inline bool is_retryable_join_error(
    CURLcode code, bool has_received_pending_join_response)
  {
    // CURLE_SSL_CONNECT_ERROR is intentionally not generally transient: it
    // covers permanent TLS configuration and protocol errors as well as a peer
    // disappearing during the handshake. Once this joiner has received a
    // PENDING response, the same TLS configuration and pinned service identity
    // have already succeeded, so a later handshake failure may be retried while
    // that target changes role.
    return is_transient_transport_error(code) ||
      (has_received_pending_join_response && code == CURLE_SSL_CONNECT_ERROR);
  }

  class UniqueCURL
  {
  private:
    std::unique_ptr<CURL, void (*)(CURL*)> p;

  public:
    UniqueCURL() : p(curl_easy_init(), [](auto x) { curl_easy_cleanup(x); })
    {
      if (p == nullptr)
      {
        throw std::runtime_error("Error initialising curl easy request");
      }
    }

    // No implicit copying: unique ownership of the CURL handle
    UniqueCURL(const UniqueCURL&) = delete;
    UniqueCURL& operator=(const UniqueCURL&) = delete;

    // Move semantics
    UniqueCURL(UniqueCURL&& other) noexcept : p(std::move(other.p)) {}

    UniqueCURL& operator=(UniqueCURL&& other) noexcept
    {
      p = std::move(other.p);
      return *this;
    }

    ~UniqueCURL() = default;

    operator CURL*() const
    {
      return p.get();
    }

    void set_blob_opt(auto option, const uint8_t* data, size_t length)
    {
      if (data == nullptr || length == 0)
      {
        throw std::invalid_argument(
          "Data pointer cannot be null or length zero");
      }

      if (p == nullptr)
      {
        throw std::logic_error("Cannot set option on a null CURL handle");
      }

      struct curl_blob blob
      {
        .data = const_cast<uint8_t*>(data), .len = length,
        .flags = CURL_BLOB_COPY,
      };

      CHECK_CURL_EASY_SETOPT(p.get(), option, &blob);
    }

    void set_opt(auto option, auto value)
    {
      CHECK_CURL_EASY_SETOPT(p.get(), option, value);
    }

    struct SystemTrustStoreLocations
    {
      std::optional<std::string> ca_file;
      std::optional<std::string> ca_dir;
      bool overridden = false;
    };

    static SystemTrustStoreLocations system_trust_store_locations()
    {
      SystemTrustStoreLocations locations;

      // NOLINTNEXTLINE(concurrency-mt-unsafe)
      const char* cert_file = std::getenv("SSL_CERT_FILE");
      if (cert_file != nullptr && cert_file[0] != '\0')
      {
        locations.ca_file = cert_file;
        locations.overridden = true;
      }

      // NOLINTNEXTLINE(concurrency-mt-unsafe)
      const char* cert_dir = std::getenv("SSL_CERT_DIR");
      if (cert_dir != nullptr && cert_dir[0] != '\0')
      {
        locations.ca_dir = cert_dir;
        locations.overridden = true;
      }

      if (!locations.overridden)
      {
        if (const auto* info = curl_version_info(CURLVERSION_NOW);
            info != nullptr && info->age >= CURLVERSION_SEVENTH)
        {
          if (info->cainfo != nullptr && info->cainfo[0] != '\0')
          {
            locations.ca_file = info->cainfo;
          }
          if (info->capath != nullptr && info->capath[0] != '\0')
          {
            locations.ca_dir = info->capath;
          }
        }
      }

      return locations;
    }

    // Verify peer certificates against the system trust store. libcurl uses
    // the CA bundle compiled into it by default, but ignores the OpenSSL
    // environment variables, so SSL_CERT_FILE and SSL_CERT_DIR are applied
    // here. When either variable is set, the unset counterpart is explicitly
    // cleared so libcurl does not also consult a compiled-in default CA source.
    void use_system_trust_store()
    {
      set_opt(CURLOPT_SSL_VERIFYPEER, 1L);
      set_opt(CURLOPT_SSL_VERIFYHOST, 2L);

      const auto locations = system_trust_store_locations();
      if (!locations.overridden)
      {
        return;
      }

      set_opt(
        CURLOPT_CAINFO,
        locations.ca_file.has_value() ? locations.ca_file->c_str() : nullptr);
      set_opt(
        CURLOPT_CAPATH,
        locations.ca_dir.has_value() ? locations.ca_dir->c_str() : nullptr);
    }
  };

  class UniqueCURLM
  {
  protected:
    std::unique_ptr<CURLM, void (*)(CURLM*)> p;

  public:
    UniqueCURLM() : p(curl_multi_init(), [](auto x) { curl_multi_cleanup(x); })
    {
      if (p == nullptr)
      {
        throw std::runtime_error("Error initialising curl multi request");
      }
    }

    ~UniqueCURLM() = default;
    UniqueCURLM(const UniqueCURLM&) = delete;
    UniqueCURLM& operator=(const UniqueCURLM&) = delete;

    UniqueCURLM(UniqueCURLM&& other) noexcept : p(std::move(other.p)) {}

    UniqueCURLM& operator=(UniqueCURLM&& other) noexcept
    {
      p = std::move(other.p);
      return *this;
    }

    operator CURLM*() const
    {
      return p.get();
    }
  };

  class UniqueSlist
  {
  private:
    std::unique_ptr<curl_slist, void (*)(curl_slist*)> p;

  public:
    UniqueSlist() : p(nullptr, [](auto x) { curl_slist_free_all(x); }) {}

    ~UniqueSlist() = default;
    UniqueSlist(const UniqueSlist&) = delete;
    UniqueSlist& operator=(const UniqueSlist&) = delete;

    UniqueSlist(UniqueSlist&& other) noexcept : p(std::move(other.p)) {}

    UniqueSlist& operator=(UniqueSlist&& other) noexcept
    {
      p = std::move(other.p);
      return *this;
    }

    void append(const char* str)
    {
      auto* current = p.get();
      auto* updated = curl_slist_append(current, str);
      if (updated == nullptr)
      {
        throw std::runtime_error("Error calling curl_slist_append");
      }
      if (updated != current)
      {
        p.reset(updated);
      }
    }

    void append(const std::string& key, const std::string& value)
    {
      append(std::format("{}: {}", key, value).c_str());
    }

    [[nodiscard]] curl_slist* get() const
    {
      return p.get();
    }
  };

  class RequestBody
  {
    std::vector<uint8_t> buffer;
    std::span<const uint8_t> unsent;

    void rewind(size_t offset = 0)
    {
      unsent = std::span<const uint8_t>(buffer).subspan(offset);
    }

  public:
    RequestBody(const std::vector<uint8_t>& buffer_) :
      buffer(buffer_),
      unsent(buffer)
    {}

    RequestBody(std::vector<uint8_t>&& buffer_) :
      buffer(std::move(buffer_)),
      unsent(buffer)
    {}

    RequestBody(nlohmann::json json)
    {
      auto json_str = json.dump();
      buffer = std::vector<uint8_t>(
        json_str.begin(), json_str.end()); // Convert to vector of bytes
      rewind();
    }

    static size_t send_data(
      char* ptr, size_t size, size_t nitems, RequestBody* data)
    {
      if (data == nullptr)
      {
        LOG_FAIL_FMT("send_data called with null userdata");
        return 0;
      }
      const auto bytes_to_copy = std::min(data->unsent.size(), size * nitems);
      if (bytes_to_copy > 0)
      {
        std::memcpy(ptr, data->unsent.data(), bytes_to_copy);
      }
      data->unsent = data->unsent.subspan(bytes_to_copy);
      return bytes_to_copy;
    }

    bool seek(curl_off_t offset, int origin)
    {
      size_t base = 0;
      switch (origin)
      {
        case SEEK_SET:
        {
          break;
        }
        case SEEK_CUR:
        {
          base = buffer.size() - unsent.size();
          break;
        }
        case SEEK_END:
        {
          base = buffer.size();
          break;
        }
        default:
        {
          return false;
        }
      }

      size_t position = 0;
      if (
        __builtin_add_overflow(base, offset, &position) ||
        position > buffer.size())
      {
        return false;
      }

      rewind(position);
      return true;
    }

    static int seek_data(void* userdata, curl_off_t offset, int origin)
    {
      if (userdata == nullptr)
      {
        LOG_FAIL_FMT("seek_data called with null userdata");
        return CURL_SEEKFUNC_FAIL;
      }

      auto* data = static_cast<RequestBody*>(userdata);
      return data->seek(offset, origin) ? CURL_SEEKFUNC_OK :
                                          CURL_SEEKFUNC_CANTSEEK;
    }

    [[nodiscard]] size_t size() const
    {
      return unsent.size();
    }

    void attach_to_curl(CURL* curl)
    {
      if (curl == nullptr)
      {
        throw std::logic_error(
          "Cannot attach request body to a null CURL handle");
      }
      CHECK_CURL_EASY_SETOPT(curl, CURLOPT_READDATA, this);
      CHECK_CURL_EASY_SETOPT(curl, CURLOPT_READFUNCTION, send_data);
      CHECK_CURL_EASY_SETOPT(curl, CURLOPT_SEEKDATA, this);
      CHECK_CURL_EASY_SETOPT(curl, CURLOPT_SEEKFUNCTION, seek_data);
      // The body size is declared by the caller in a method-specific way
      // (CURLOPT_POSTFIELDSIZE_LARGE for POST, CURLOPT_INFILESIZE_LARGE for a
      // PUT upload), so it is intentionally not set here.
    }
  };

  class ResponseBody
  {
  public:
    std::vector<uint8_t> buffer;
    size_t maximum_size;

    // Ensure there is always a maximum size set
    ResponseBody() = delete;

    // _max_size is the maximum size of the response body
    ResponseBody(size_t max_size_) : maximum_size(max_size_) {}

    static size_t write_response_chunk(
      const uint8_t* ptr, size_t size, size_t nmemb, ResponseBody* response)
    {
      if (response == nullptr)
      {
        LOG_FAIL_FMT(
          "write_response_chunk called with a null response pointer");
        return CURL_WRITEFUNC_ERROR;
      }
      auto bytes_to_copy = size * nmemb;
      if (response->buffer.size() + bytes_to_copy > response->maximum_size)
      {
        LOG_INFO_FMT(
          "Response size limit exceeded: {} bytes, maximum is {} bytes",
          response->buffer.size() + bytes_to_copy,
          response->maximum_size);
        return CURL_WRITEFUNC_ERROR;
      }

      response->buffer.insert(response->buffer.end(), ptr, ptr + bytes_to_copy);
      return bytes_to_copy;
    }

    void attach_to_curl(CURL* curl)
    {
      if (curl == nullptr)
      {
        throw std::logic_error("Cannot attach response to a null CURL handle");
      }
      CHECK_CURL_EASY_SETOPT(curl, CURLOPT_WRITEDATA, this);
      CHECK_CURL_EASY_SETOPT(curl, CURLOPT_WRITEFUNCTION, write_response_chunk);
    }

    static size_t noop_write_function(
      const uint8_t* ptr, size_t size, size_t nmemb, ResponseBody* response)
    {
      (void)ptr;
      (void)response;
      return size * nmemb;
    }

    static void attach_noop_response(CURL* curl)
    {
      if (curl == nullptr)
      {
        throw std::logic_error(
          "Cannot attach noop response to a null CURL handle");
      }
      CHECK_CURL_EASY_SETOPT(curl, CURLOPT_WRITEDATA, nullptr);
      CHECK_CURL_EASY_SETOPT(curl, CURLOPT_WRITEFUNCTION, noop_write_function);
    }
  };

  class ResponseHeaders
  {
  public:
    using HeaderMap = std::unordered_map<std::string, std::string>;
    bool is_first_header = true;
    size_t header_count = 0;
    HeaderMap data;

    static size_t recv_header_line(
      char* buffer, size_t size, size_t nitems, ResponseHeaders* response)
    {
      if (response == nullptr)
      {
        LOG_FAIL_FMT("recv_header_line called with a null response pointer");
        return 0;
      }
      auto bytes_to_read = size * nitems;
      std::string_view header(buffer, bytes_to_read);
      const auto max_header_size =
        ccf::http::default_max_header_size.count_bytes();

      // strip \r\n etc
      header = ccf::nonstd::trim(header);

      // Ignore the http status line (e.g. "HTTP/1.1 200") which should be the
      // first header
      static const std::regex http_status_line_regex(R"(^HTTP\/[1-9]+.*)");
      if (response->is_first_header)
      {
        response->is_first_header = false;
        if (header.size() > max_header_size)
        {
          LOG_INFO_FMT(
            "Response status line is too large: {} bytes, maximum is {} bytes",
            header.size(),
            max_header_size);
          return 0;
        }
        if (!std::regex_match(std::string(header), http_status_line_regex))
        {
          LOG_FAIL_FMT(
            "Expected HTTP status line as first header, got '{}'", header);
          return bytes_to_read;
        }
      }
      else
      {
        // ignore empty headers
        if (!header.empty())
        {
          if (response->header_count >= ccf::http::default_max_headers_count)
          {
            LOG_INFO_FMT(
              "Too many response headers: maximum is {}",
              ccf::http::default_max_headers_count);
            return 0;
          }
          response->header_count++;

          const auto [field, value] = ccf::nonstd::split_1(header, ": ");
          if (field.size() > max_header_size)
          {
            LOG_INFO_FMT(
              "Response header field is too large: {} bytes, maximum is {} "
              "bytes",
              field.size(),
              max_header_size);
            return 0;
          }
          if (value.size() > max_header_size)
          {
            LOG_INFO_FMT(
              "Response header value for '{}' is too large: {} bytes, "
              "maximum is {} bytes",
              field,
              value.size(),
              max_header_size);
            return 0;
          }
          if (!value.empty())
          {
            std::string field_str(field);
            nonstd::to_lower(field_str);
            if (response->data.contains(field_str))
            {
              auto current = response->data[field_str];
              LOG_DEBUG_FMT(
                "Duplicate header for '{}', current = '{}', new = '{}'",
                field_str,
                current,
                value);
            }
            response->data[field_str] = ccf::nonstd::trim(value);
          }
          else
          {
            LOG_DEBUG_FMT("Ignoring invalid-looking HTTP Header '{}'", header);
          }
        }
      }

      return bytes_to_read;
    }

    void attach_to_curl(CURL* curl)
    {
      if (curl == nullptr)
      {
        throw std::logic_error("Cannot attach response to a null CURL handle");
      }
      CHECK_CURL_EASY_SETOPT(curl, CURLOPT_HEADERDATA, this);
      CHECK_CURL_EASY_SETOPT(curl, CURLOPT_HEADERFUNCTION, recv_header_line);
    }
  };

  class CurlRequest
  {
  public:
    using ResponseCallback = std::function<void(
      std::unique_ptr<CurlRequest>&& request,
      CURLcode curl_response_code,
      long status_code)>;

  private:
    UniqueCURL curl_handle;
    RESTVerb method;
    std::string url;
    ccf::http_client::UniqueSlist headers;
    std::unique_ptr<ccf::http_client::RequestBody> request_body;
    std::unique_ptr<ccf::http_client::ResponseBody> response;
    ResponseHeaders response_headers;
    std::optional<ResponseCallback> response_callback;

  public:
    CurlRequest(
      UniqueCURL&& curl_handle_,
      RESTVerb method_,
      std::string url_,
      UniqueSlist&& headers_,
      std::unique_ptr<RequestBody>&& request_body_,
      std::unique_ptr<ccf::http_client::ResponseBody>&& response_,
      std::optional<ResponseCallback>&& response_callback_) :
      curl_handle(std::move(curl_handle_)),
      method(method_),
      url(std::move(url_)),
      headers(std::move(headers_)),
      request_body(std::move(request_body_)),
      response(std::move(response_)),
      response_callback(std::move(response_callback_))
    {
      if (url.empty())
      {
        throw std::invalid_argument("URL cannot be empty");
      }
      CHECK_CURL_EASY_SETOPT(curl_handle, CURLOPT_URL, url.c_str());

      auto http_method = method.get_http_method();
      if (!http_method.has_value())
      {
        throw std::logic_error(
          std::format("Unsupported HTTP method: {}", method.c_str()));
      }

      switch (static_cast<int>(http_method.value()))
      {
        case HTTP_GET:
        {
          CHECK_CURL_EASY_SETOPT(curl_handle, CURLOPT_HTTPGET, 1L);
          break;
        }
        case HTTP_HEAD:
        {
          CHECK_CURL_EASY_SETOPT(curl_handle, CURLOPT_NOBODY, 1L);
          break;
        }
        case HTTP_PUT:
        {
          CHECK_CURL_EASY_SETOPT(curl_handle, CURLOPT_UPLOAD, 1L);
          if (request_body == nullptr)
          {
            // If no request body is provided, curl will try reading from
            // stdin, which causes a blockage
            request_body =
              std::make_unique<RequestBody>(std::vector<uint8_t>());
          }
          // For an upload (PUT), declare the body size via
          // CURLOPT_INFILESIZE_LARGE so a Content-Length is sent rather than
          // switching to chunked transfer encoding. (POST declares its size
          // via CURLOPT_POSTFIELDSIZE_LARGE below.)
          CHECK_CURL_EASY_SETOPT(
            curl_handle,
            CURLOPT_INFILESIZE_LARGE,
            static_cast<curl_off_t>(request_body->size()));
          break;
        }
        case HTTP_POST:
        {
          // CURLOPT_POST takes a long: a non-zero value (1L) selects a
          // regular HTTP POST request.
          // See https://curl.se/libcurl/c/CURLOPT_POST.html
          CHECK_CURL_EASY_SETOPT(curl_handle, CURLOPT_POST, 1L);
          if (request_body == nullptr)
          {
            // If no request body is provided, curl will try reading from
            // stdin, which causes a blockage
            request_body =
              std::make_unique<RequestBody>(std::vector<uint8_t>());
          }
          // With CURLOPT_POST set and no CURLOPT_POSTFIELDS, libcurl obtains
          // the request body from the read callback attached below. Declare
          // the size so a Content-Length is sent rather than switching to
          // chunked transfer encoding.
          CHECK_CURL_EASY_SETOPT(
            curl_handle,
            CURLOPT_POSTFIELDSIZE_LARGE,
            static_cast<curl_off_t>(request_body->size()));
          break;
        }
        default:
        {
          throw std::logic_error(
            std::format("Unsupported HTTP method: {}", method.c_str()));
        }
      }

      if (request_body != nullptr)
      {
        request_body->attach_to_curl(curl_handle);
      }

      if (response != nullptr)
      {
        response->attach_to_curl(curl_handle);
      }
      else
      {
        ResponseBody::attach_noop_response(curl_handle);
      }

      response_headers.attach_to_curl(curl_handle);

      if (headers.get() != nullptr)
      {
        CHECK_CURL_EASY_SETOPT(curl_handle, CURLOPT_HTTPHEADER, headers.get());
      }
    }

    static void handle_response(
      std::unique_ptr<CurlRequest>&& request, CURLcode curl_response_code)
    {
      LOG_TRACE_FMT("Handling response for {}", request->url);
      auto& callback = request->response_callback;
      if (callback.has_value())
      {
        if (callback.value() != nullptr)
        {
          long status_code = 0;
          CHECK_CURL_EASY_GETINFO(
            request->curl_handle, CURLINFO_RESPONSE_CODE, &status_code);
          callback.value()(std::move(request), curl_response_code, status_code);
        }
      }
    }

    static void synchronous_perform(std::unique_ptr<CurlRequest>&& request)
    {
      if (request == nullptr)
      {
        throw std::logic_error("Cannot perform a null CurlRequest");
      }
      if (request->curl_handle == nullptr)
      {
        throw std::logic_error(
          "Cannot curl_easy_perform on a null CURL handle");
      }

      auto curl_code = curl_easy_perform(request->curl_handle);

      handle_response(
        std::move(request),
        curl_code); // handle the response callback if set
    }

    static void abort(std::unique_ptr<CurlRequest>&& request)
    {
      if (request == nullptr)
      {
        throw std::logic_error("Cannot abort a null CurlRequest");
      }

      handle_response(std::move(request), CURLE_ABORTED_BY_CALLBACK);
    }

    [[nodiscard]] CURL* get_easy_handle() const
    {
      return curl_handle;
    }

    [[nodiscard]] UniqueCURL& get_easy_handle_ptr()
    {
      return curl_handle;
    }

    [[nodiscard]] RESTVerb get_method() const
    {
      return method;
    }

    [[nodiscard]] std::string get_url() const
    {
      return url;
    }

    [[nodiscard]] ResponseBody* get_response_body()
    {
      return response.get();
    }

    [[nodiscard]] std::unique_ptr<ResponseBody>& get_response_ptr()
    {
      return response;
    }

    [[nodiscard]] const ResponseHeaders::HeaderMap& get_response_headers() const
    {
      return response_headers.data;
    }
  };

  class CurlRequestCURLM : public UniqueCURLM
  {
  public:
    void attach_curl_request(std::unique_ptr<CurlRequest>&& request)
    {
      if (p == nullptr)
      {
        throw std::logic_error(
          "Cannot attach CurlRequest to a null CURLM handle");
      }
      if (request == nullptr)
      {
        throw std::logic_error("Cannot attach a null CurlRequest");
      }
      LOG_DEBUG_FMT("Attaching CurlRequest to {} to Curlm", request->get_url());
      CURL* curl_handle = request->get_easy_handle();
      CHECK_CURL_EASY_SETOPT(curl_handle, CURLOPT_PRIVATE, request.get());
      CHECK_CURL_MULTI(curl_multi_add_handle, p.get(), curl_handle);
      std::ignore = request.release();
    }

    int perform()
    {
      if (p == nullptr)
      {
        throw std::logic_error("Cannot perform on a null CURLM handle");
      }

      int running_handles = 0;
      CHECK_CURL_MULTI(curl_multi_perform, p.get(), &running_handles);

      // handle all completed curl requests
      int msgq = 0;
      CURLMsg* msg = nullptr;
      do
      {
        msg = curl_multi_info_read(p.get(), &msgq);

        if ((msg != nullptr) && msg->msg == CURLMSG_DONE)
        {
          auto* easy = msg->easy_handle;
          auto result = msg->data.result;

          // retrieve the request data and attach a lifetime to it
          ccf::http_client::CurlRequest* request = nullptr;
          try
          {
            CHECK_CURL_EASY_GETINFO(easy, CURLINFO_PRIVATE, &request);
          }
          catch (const std::runtime_error&)
          {
            CHECK_CURL_MULTI(curl_multi_remove_handle, p.get(), easy);
            throw;
          }
          if (request == nullptr)
          {
            CHECK_CURL_MULTI(curl_multi_remove_handle, p.get(), easy);
            throw std::runtime_error(
              "CURLMSG_DONE received with no associated request data");
          }
          std::unique_ptr<ccf::http_client::CurlRequest> request_data_ptr(
            request);

          // detach the easy handle such that it can be cleaned up with the
          // destructor of CurlRequest
          CHECK_CURL_MULTI(curl_multi_remove_handle, p.get(), easy);

          // handle response inline. Note that if this is expensive, it should
          // defer its work to a task
          CurlRequest::handle_response(std::move(request_data_ptr), result);
        }
      } while (msgq > 0);
      return running_handles;
    }
  };

  // Must be created on the same thread as the uv loop is running
  class CurlmLibuvContextImpl
  {
    /* Very high level:
     * CURLM triggers timeout callback with some delay for libuv
     * libuv calls the timeout callback which then triggers the curl socket
     *   action
     * curl calls the socket callback to register the libuv polling
     * libuv waits on the socket events and calls the socket poll callback
     * socket poll callback triggers relevant libuv action
     * etc.
     *
     * Example flow:
     *
     * Initially a CURL* is attached to the curl_multi CURLM* handle
     * This calls the curl_multi's timeout function curl_timeout_callback with
     * 0 delay which then registers the libuv timeout callback with 0 delay
     * libuv_timeout_callback then registers a timeout socket_action with curl
     * which then registers the socket polling at the libuv level
     *
     * At this point, either the relevant timeout will fire and call the
     * relevant timeout callbacks, or the socket polling will trigger allowing
     * data to be sent/received
     */
  private:
    uv_loop_t* loop;
    uv_timer_t uv_handle{};
    CurlRequestCURLM curl_request_curlm;
    std::atomic<bool> is_stopping = false;

    class SocketContextImpl : public ccf::uv::with_uv_handle<uv_poll_t>
    {
      friend class CurlmLibuvContextImpl;

    public:
      curl_socket_t socket{};
      CurlmLibuvContextImpl* context = nullptr;
    };

    using SocketContext = ccf::uv::proxy_ptr<SocketContextImpl>;

    uv_async_t async_requests_handle{};
    ccf::ds::Mutex requests_mutex;
    std::deque<std::unique_ptr<CurlRequest>> pending_requests
      CCF_GUARDED_BY(requests_mutex);

    static bool log_uv_error(const char* function_name, int rc)
    {
      if (rc < 0)
      {
        LOG_FAIL_FMT(
          "Error calling {}: {} ({})", function_name, rc, uv_strerror(rc));
        return true;
      }

      return false;
    }

    static bool log_curl_multi_error(const char* function_name, CURLMcode rc)
    {
      if (rc != CURLM_OK)
      {
        LOG_FAIL_FMT(
          "Error calling {}: {} ({})",
          function_name,
          std::to_underlying(rc),
          curl_multi_strerror(rc));
        return true;
      }

      return false;
    }

    static void safe_perform(CurlmLibuvContextImpl* self, const char* caller)
    {
      try
      {
        self->curl_request_curlm.perform();
      }
      catch (const std::exception& e)
      {
        LOG_FAIL_FMT(
          "{} failed to process curl completions: {}", caller, e.what());
      }
      catch (...)
      {
        LOG_FAIL_FMT("{} failed to process curl completions", caller);
      }
    }

    static void safe_abort_request(
      std::unique_ptr<CurlRequest>&& request, const char* caller)
    {
      try
      {
        CurlRequest::abort(std::move(request));
      }
      catch (const std::exception& e)
      {
        LOG_FAIL_FMT("{} failed to abort curl request: {}", caller, e.what());
      }
      catch (...)
      {
        LOG_FAIL_FMT("{} failed to abort curl request", caller);
      }
    }

    static void async_requests_callback(uv_async_t* handle)
    {
      auto* self = static_cast<CurlmLibuvContextImpl*>(handle->data);
      if (self == nullptr)
      {
        LOG_FAIL_FMT("async_requests_callback called with null self pointer");
        return;
      }

      std::deque<std::unique_ptr<CurlRequest>> requests_to_abort;
      std::deque<std::unique_ptr<CurlRequest>> requests_to_add;
      {
        ccf::ds::MutexGuard requests_lock(self->requests_mutex);
        if (self->is_stopping)
        {
          LOG_DEBUG_FMT("async_requests_callback called while stopping");
          requests_to_abort.swap(self->pending_requests);
        }
        else
        {
          LOG_DEBUG_FMT("Libuv: processing pending curl requests");
          requests_to_add.swap(self->pending_requests);
        }
      }

      for (auto& req : requests_to_abort)
      {
        safe_abort_request(std::move(req), "async_requests_callback");
      }

      if (self->is_stopping)
      {
        for (auto& req : requests_to_add)
        {
          safe_abort_request(std::move(req), "async_requests_callback");
        }
        return;
      }

      for (auto& req : requests_to_add)
      {
        auto request_to_add = std::move(req);
        try
        {
          self->curl_request_curlm.attach_curl_request(
            std::move(request_to_add));
        }
        catch (const std::exception& e)
        {
          LOG_FAIL_FMT("Error attaching curl request: {}", e.what());
          if (request_to_add != nullptr)
          {
            safe_abort_request(
              std::move(request_to_add), "async_requests_callback");
          }
        }
      }
    }

  public:
    static void libuv_timeout_callback(uv_timer_t* handle)
    {
      auto* self = static_cast<CurlmLibuvContextImpl*>(handle->data);
      if (self == nullptr)
      {
        LOG_FAIL_FMT("libuv_timeout_callback called with null self pointer");
        return;
      }

      if (self->is_stopping)
      {
        LOG_DEBUG_FMT("libuv_timeout_callback called while stopping");
        return;
      }

      LOG_DEBUG_FMT("Libuv timeout");

      int running_handles = 0;
      if (log_curl_multi_error(
            "curl_multi_socket_action",
            curl_multi_socket_action(
              self->curl_request_curlm,
              CURL_SOCKET_TIMEOUT,
              0,
              &running_handles)))
      {
        return;
      }
      safe_perform(self, "libuv_timeout_callback");
    }

    static int curl_timeout_callback(
      CURLM* multi, long timeout_ms, CurlmLibuvContextImpl* self)
    {
      (void)multi;
      if (self == nullptr)
      {
        LOG_FAIL_FMT("curl_timeout_callback called with null self pointer");
        return 0;
      }

      if (self->is_stopping)
      {
        LOG_DEBUG_FMT("curl_timeout_callback called while stopping");
        return 0;
      }

      LOG_DEBUG_FMT("Curl timeout {}ms", timeout_ms);

      if (timeout_ms < 0)
      {
        // No timeout set, stop the timer
        log_uv_error("uv_timer_stop", uv_timer_stop(&self->uv_handle));
      }
      else
      {
        // If timeout is zero, this will trigger immediately, possibly within a
        // callback so clamp it to at least 1ms
        timeout_ms = std::max(timeout_ms, 1L);
        log_uv_error(
          "uv_timer_start",
          uv_timer_start(
            &self->uv_handle, libuv_timeout_callback, timeout_ms, 0));
      }
      return 0;
    }

    // Called when libuv detects a socket event
    static void libuv_socket_poll_callback(
      uv_poll_t* req, int status, int events)
    {
      auto* socket_context = static_cast<SocketContextImpl*>(req->data);
      if (socket_context == nullptr)
      {
        LOG_FAIL_FMT(
          "libuv_socket_poll_callback called with null request context");
        return;
      }

      auto* self = socket_context->context;
      if (self == nullptr)
      {
        LOG_FAIL_FMT(
          "libuv_socket_poll_callback called with null self pointer");
        return;
      }

      if (self->is_stopping)
      {
        LOG_DEBUG_FMT(
          "libuv_socket_poll_callback called on {} while stopped",
          socket_context->socket);
        return;
      }

      if (status < 0)
      {
        if (status == UV_EBADF)
        {
          // Thrown when POLLERR is thrown by the epoll socket, such as when a
          // TCP socket received a reset at a bad time
          // https://docs.libuv.org/en/v1.x/poll.html#c.uv_poll_start
          // https://github.com/libuv/libuv/issues/3796
          LOG_INFO_FMT(
            "Socket poll error on {}: {}",
            socket_context->socket,
            uv_strerror(status));
        }
        else
        {
          LOG_FAIL_FMT(
            "Socket poll error on {}: {}",
            socket_context->socket,
            uv_strerror(status));
        }

        // Notify curl of the error
        int running_handles = 0;
        if (log_curl_multi_error(
              "curl_multi_socket_action",
              curl_multi_socket_action(
                self->curl_request_curlm,
                socket_context->socket,
                CURL_CSELECT_ERR,
                &running_handles)))
        {
          return;
        }
        safe_perform(self, "libuv_socket_poll_callback");
        return;
      }

      LOG_DEBUG_FMT(
        "Libuv socket poll callback on {}: {}",
        static_cast<int>(socket_context->socket),
        static_cast<int>(events));

      int action = 0;
      action |= ((events & UV_READABLE) != 0) ? CURL_CSELECT_IN : 0;
      action |= ((events & UV_WRITABLE) != 0) ? CURL_CSELECT_OUT : 0;
      int running_handles = 0;
      if (log_curl_multi_error(
            "curl_multi_socket_action",
            curl_multi_socket_action(
              self->curl_request_curlm,
              socket_context->socket,
              action,
              &running_handles)))
      {
        return;
      }
      safe_perform(self, "libuv_socket_poll_callback");
    }

    // Called when the status of a socket changes (creation/deletion)
    static int curl_socket_callback(
      CURL* easy,
      curl_socket_t s,
      int action,
      CurlmLibuvContextImpl* self,
      SocketContextImpl* socket_context)
    {
      if (self == nullptr)
      {
        LOG_FAIL_FMT("curl_socket_callback called with null self pointer");
        return 0;
      }
      (void)easy;

      switch (action)
      {
        case CURL_POLL_IN:
        case CURL_POLL_OUT:
        case CURL_POLL_INOUT:
        {
          LOG_DEBUG_FMT(
            "Curl socket callback: listen on socket {}, {}",
            static_cast<int>(s),
            static_cast<int>(action));

          // During shutdown ignore requests to add new sockets
          if (self->is_stopping)
          {
            return 0;
          }

          if (socket_context == nullptr)
          {
            auto socket_context_ptr = std::make_unique<SocketContextImpl>();
            socket_context_ptr->context = self;
            socket_context_ptr->socket = s;
            if (log_uv_error(
                  "uv_poll_init_socket",
                  uv_poll_init_socket(
                    self->loop, &socket_context_ptr->uv_handle, s)))
            {
              return 0;
            }
            socket_context_ptr->uv_handle.data =
              socket_context_ptr.get(); // Attach the context
            // attach the lifetime to the socket handle
            if (log_curl_multi_error(
                  "curl_multi_assign",
                  curl_multi_assign(
                    self->curl_request_curlm, s, socket_context_ptr.get())))
            {
              return 0;
            }
            socket_context = socket_context_ptr.release();
          }

          int events = 0;
          events |= (action != CURL_POLL_IN) ? UV_WRITABLE : 0;
          events |= (action != CURL_POLL_OUT) ? UV_READABLE : 0;

          if (log_uv_error(
                "uv_poll_start",
                uv_poll_start(
                  &socket_context->uv_handle,
                  events,
                  libuv_socket_poll_callback)))
          {
            const auto assign_res =
              curl_multi_assign(self->curl_request_curlm, s, nullptr);
            if (assign_res != CURLM_OK)
            {
              LOG_FAIL_FMT(
                "Error calling curl_multi_assign while handling "
                "uv_poll_start failure: {} ({})",
                std::to_underlying(assign_res),
                curl_multi_strerror(assign_res));
            }
            SocketContext socket_context_ptr(socket_context);
            return 0;
          }
          break;
        }
        case CURL_POLL_REMOVE:
        {
          if (socket_context != nullptr)
          {
            LOG_DEBUG_FMT(
              "CurlmLibuv: curl socket callback: remove socket {}",
              static_cast<int>(s));
            SocketContext socket_context_ptr(socket_context);
            log_uv_error(
              "uv_poll_stop", uv_poll_stop(&socket_context->uv_handle));
            log_curl_multi_error(
              "curl_multi_assign",
              curl_multi_assign(self->curl_request_curlm, s, nullptr));
          }
          break;
        }
        default:
        {
          LOG_FAIL_FMT("Unknown action in curl_socket_callback: {}", action);
          return 0;
        }
      }
      return 0;
    }

    CurlmLibuvContextImpl(uv_loop_t* loop) : loop(loop)
    {
      CHECK_UV(uv_timer_init, loop, &uv_handle);
      uv_handle.data = this; // Attach this instance to the timer

      CHECK_UV(
        uv_async_init, loop, &async_requests_handle, async_requests_callback);
      async_requests_handle.data = this;
      uv_unref(reinterpret_cast<uv_handle_t*>(
        &async_requests_handle)); // allow the loop to exit if this is the
                                  // only active handle

      // attach timeouts
      CHECK_CURL_MULTI(
        curl_multi_setopt, curl_request_curlm, CURLMOPT_TIMERDATA, this);
      CHECK_CURL_MULTI(
        curl_multi_setopt,
        curl_request_curlm,
        CURLMOPT_TIMERFUNCTION,
        curl_timeout_callback);

      // attach socket events
      CHECK_CURL_MULTI(
        curl_multi_setopt, curl_request_curlm, CURLMOPT_SOCKETDATA, this);
      CHECK_CURL_MULTI(
        curl_multi_setopt,
        curl_request_curlm,
        CURLMOPT_SOCKETFUNCTION,
        curl_socket_callback);
    }

    void attach_request(std::unique_ptr<CurlRequest>&& request)
    {
      LOG_DEBUG_FMT("Adding request to {} to queue", request->get_url());
      std::unique_ptr<CurlRequest> request_to_abort = nullptr;
      {
        ccf::ds::MutexGuard requests_lock(requests_mutex);
        if (is_stopping)
        {
          LOG_FAIL_FMT(
            "CurlmLibuvContext already closed, cannot attach request");
          request_to_abort = std::move(request);
        }
        else
        {
          pending_requests.push_back(std::move(request));
          const auto rc = uv_async_send(&async_requests_handle);
          if (log_uv_error("uv_async_send", rc))
          {
            request_to_abort = std::move(pending_requests.back());
            pending_requests.pop_back();
          }
        }
      }

      if (request_to_abort != nullptr)
      {
        safe_abort_request(std::move(request_to_abort), "attach_request");
      }
    }

  private:
    // Interface to allow the proxy pointer to close and delete this safely
    // Make the templated ccf::uv::close_ptr a friend so it can call close()
    template <typename T>
    friend class ::ccf::uv::close_ptr;
    size_t closed_uv_handle_count = 0;

    void close_impl()
    {
      LOG_TRACE_FMT("Closing CurlmLibuvContext");

      // Prevent multiple close calls
      std::deque<std::unique_ptr<CurlRequest>> pending_requests_to_complete;
      {
        ccf::ds::MutexGuard requests_lock(requests_mutex);
        if (is_stopping)
        {
          LOG_INFO_FMT(
            "CurlmLibuvContext already closed, nothing to stop or remove");
          return;
        }
        is_stopping = true;
        pending_requests_to_complete.swap(pending_requests);
      }

      // remove, stop and cleanup all curl easy handles
      auto* easy_handles_raw = curl_multi_get_handles(curl_request_curlm);
      if (easy_handles_raw == nullptr)
      {
        LOG_FAIL_FMT("Error calling curl_multi_get_handles while closing");
      }
      else
      {
        std::unique_ptr<CURL*, void (*)(CURL**)> easy_handles(
          easy_handles_raw,
          // NOLINTNEXTLINE(bugprone-multi-level-implicit-pointer-conversion)
          [](CURL** handles) { curl_free(static_cast<void*>(handles)); });
        // curl_multi_get_handles returns the handles as a null-terminated array
        for (size_t i = 0; easy_handles.get()[i] != nullptr; ++i)
        {
          auto* easy = easy_handles.get()[i];
          const auto remove_res =
            curl_multi_remove_handle(curl_request_curlm, easy);
          if (remove_res != CURLM_OK)
          {
            LOG_FAIL_FMT(
              "Error calling curl_multi_remove_handle while closing: {} ({})",
              std::to_underlying(remove_res),
              curl_multi_strerror(remove_res));
          }
          if (easy != nullptr)
          {
            // attach a lifetime to the request
            ccf::http_client::CurlRequest* request = nullptr;
            const auto getinfo_res =
              curl_easy_getinfo(easy, CURLINFO_PRIVATE, &request);
            if (getinfo_res != CURLE_OK)
            {
              LOG_FAIL_FMT(
                "Error calling curl_easy_getinfo while closing: {} ({})",
                std::to_underlying(getinfo_res),
                curl_easy_strerror(getinfo_res));
              curl_easy_cleanup(easy);
              continue;
            }
            if (request == nullptr)
            {
              LOG_FAIL_FMT(
                "CURL easy handle had no associated request data while "
                "closing");
              curl_easy_cleanup(easy);
              continue;
            }
            std::unique_ptr<ccf::http_client::CurlRequest> request_data_ptr(
              request);
            long status_code = 0;
            const auto status_res =
              curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &status_code);
            if (status_res != CURLE_OK)
            {
              LOG_FAIL_FMT(
                "Error calling curl_easy_getinfo for response code while "
                "closing: {} ({})",
                std::to_underlying(status_res),
                curl_easy_strerror(status_res));
            }
            CurlRequest::handle_response(
              std::move(request_data_ptr), CURLE_ABORTED_BY_CALLBACK);
          }
        }
      }
      for (auto& request : pending_requests_to_complete)
      {
        try
        {
          CurlRequest::abort(std::move(request));
        }
        catch (const std::exception& e)
        {
          LOG_FAIL_FMT(
            "Error completing pending curl request while closing: {}",
            e.what());
        }
      }
      // Dispatch uv_close to asynchronously close the timer handle
      uv_close(
        reinterpret_cast<uv_handle_t*>(&async_requests_handle), on_close);
      uv_close(reinterpret_cast<uv_handle_t*>(&uv_handle), on_close);
    }

    // called by the close_ptr within the destructor of the proxy_ptr
    void close() noexcept
    {
      try
      {
        close_impl();
      }
      catch (const std::exception& e)
      {
        LOG_FAIL_FMT("Error closing CurlmLibuvContext: {}", e.what());
      }
      catch (...)
      {
        LOG_FAIL_FMT("Unknown error closing CurlmLibuvContext");
      }
    }

    static void on_close(uv_handle_t* handle)
    {
      auto& close_count = static_cast<CurlmLibuvContextImpl*>(handle->data)
                            ->closed_uv_handle_count;
      close_count++;
      if (close_count >= 2)
      {
        static_cast<CurlmLibuvContextImpl*>(handle->data)->on_close();
      }
    }

    void on_close()
    {
      // We are being notified asynchronously that libuv has finished closing
      delete this;
    }
  };

  // Required destructor sequence triggered by proxy_ptr calling close
  // 1. Detach CURLM handle from this object and clean up all easy handles.
  //    Detaching prevents new easy handles being added.
  //    curl_multi_cleanup detaches all sockets from libuv
  // 2. Close the libuv timer handle.
  //    Prevents any further callbacks from the libuv timer
  // 3. Delete CurlmLibuvContextImpl via the on_close callback
  using CurlmLibuvContext = ccf::uv::proxy_ptr<CurlmLibuvContextImpl>;

  class CurlmLibuvContextSingleton
  {
  private:
    static std::unique_ptr<CurlmLibuvContext>& instance()
    {
      static std::unique_ptr<CurlmLibuvContext> curlm_libuv_context_instance =
        nullptr;
      return curlm_libuv_context_instance;
    }

  public:
    static CurlmLibuvContext& get_instance()
    {
      if (instance() == nullptr)
      {
        throw std::logic_error(
          "CurlmLibuvContextSingleton instance not initialized");
      }
      return *instance();
    }

    CurlmLibuvContextSingleton(uv_loop_t* loop)
    {
      if (instance() != nullptr)
      {
        throw std::logic_error(
          "CurlmLibuvContextSingleton instance already initialized");
      }
      instance() = std::make_unique<CurlmLibuvContext>(loop);
    }

    ~CurlmLibuvContextSingleton()
    {
      instance().reset(); // Clean up the instance
    }

    CurlmLibuvContextSingleton(const CurlmLibuvContextSingleton&) = delete;
    CurlmLibuvContextSingleton& operator=(const CurlmLibuvContextSingleton&) =
      delete;
    CurlmLibuvContextSingleton(CurlmLibuvContextSingleton&&) = default;
    CurlmLibuvContextSingleton& operator=(CurlmLibuvContextSingleton&&) =
      default;
  };
} // namespace ccf::http_client