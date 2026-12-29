// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/http_consts.h"
#include "ccf/odata_error.h"
#include "ds/internal_logger.h"

namespace ccf::http
{
  inline EncodedError encode_error(
    ErrorEncoder encoder,
    ErrorDetails&& error,
    const std::vector<nlohmann::json>& details = {})
  {
    if (encoder != nullptr)
    {
      try
      {
        auto encoded = encoder(error);
        if (
          !encoded.content_type.empty() &&
          encoded.content_type.find_first_of("\r\n\0", 0, 3) ==
            std::string::npos)
        {
          return encoded;
        }
        LOG_FAIL_FMT("Invalid error content type, falling back to OData");
      }
      catch (const std::exception& e)
      {
        LOG_FAIL_FMT(
          "Error encoder failed, falling back to OData: {}", e.what());
      }
      catch (...)
      {
        LOG_FAIL_FMT(
          "Error encoder threw a non-standard exception, falling back to "
          "OData");
      }
    }

    nlohmann::json body = ODataErrorResponse{ODataError{
      .code = std::move(error.code),
      .message = std::move(error.msg),
      .details = details}};
    const auto s =
      body.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);
    return {
      .content_type = headervalues::contenttype::JSON,
      .body = {s.begin(), s.end()}};
  }
}
