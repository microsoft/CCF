// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/json.h"
#include "ccf/http_query.h"

#include <cstdint>
#include <format>
#include <optional>
#include <string>

namespace ccf
{
  /// Cryptographic family of an identity.
  // Preserve the existing 64-bit C++ representation.
  // NOLINTNEXTLINE(performance-enum-size)
  enum class IdentityType : uint64_t
  {
    /// Classical cryptographic identity.
    CLASSICAL = 0,
    /// Post-quantum cryptographic identity.
    PQ = 1,
  };

  DECLARE_JSON_ENUM(
    IdentityType,
    {{IdentityType::CLASSICAL, "CLASSICAL"}, {IdentityType::PQ, "PQ"}});

  /// Name of the query parameter which selects an identity type.
  inline constexpr auto IDENTITY_TYPE_QUERY_PARAM = "identity_type";

  /// Identity type selected by the query, CLASSICAL if absent. Returns
  /// std::nullopt and sets error_reason if it is invalid.
  inline std::optional<IdentityType> identity_type_from_query(
    const ccf::http::ParsedQuery& query, std::string& error_reason)
  {
    const auto it = query.find(IDENTITY_TYPE_QUERY_PARAM);
    if (it == query.end())
    {
      return IdentityType::CLASSICAL;
    }

    try
    {
      return nlohmann::json(it->second).get<IdentityType>();
    }
    catch (const ccf::JsonParseError&)
    {
      error_reason = std::format(
        "The value '{}' passed as '{}' could not be converted to a valid "
        "identity type.",
        it->second,
        IDENTITY_TYPE_QUERY_PARAM);
      return std::nullopt;
    }
  }
}
