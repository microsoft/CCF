// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/http_header_map.h"
#include "http/error_response.h"

namespace ccf::http
{
  class HTTPResponder
  {
  protected:
    const ErrorEncoder error_encoder;

    explicit HTTPResponder(ErrorEncoder encoder) : error_encoder(encoder) {}

  public:
    virtual ~HTTPResponder() = default;

    virtual bool send_response(
      http_status status_code,
      http::HeaderMap&& headers,
      http::HeaderMap&& trailers,
      std::vector<uint8_t>&& body) = 0;

    bool send_error_response(ccf::ErrorDetails&& error)
    {
      const auto status = error.status;
      auto encoded = encode_error(error_encoder, std::move(error));
      http::HeaderMap headers;
      headers[http::headers::CONTENT_TYPE] = std::move(encoded.content_type);
      return send_response(
        status, std::move(headers), {}, std::move(encoded.body));
    }
  };
}
