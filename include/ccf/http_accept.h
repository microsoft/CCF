// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/nonstd.h"
#include "ccf/http_status.h"
#include "ccf/odata_error.h"
#include "ccf/rpc_exception.h"

#include <algorithm>
#include <charconv>
#include <format>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

namespace ccf::http
{
  struct AcceptHeaderField
  {
    std::string mime_type;
    std::string mime_subtype;
    // Must not be NaN, or operator< is no longer a valid ordering.
    // parse_accept_header() only produces values in [0, 1]
    float q_factor;

    static bool is_wildcard(const std::string_view& s)
    {
      return s == "*";
    }

    [[nodiscard]] bool matches(const std::string& mime) const
    {
      const auto [t, st] = ccf::nonstd::split_1(mime, "/");

      if (is_wildcard(mime_type) || mime_type == t)
      {
        if (is_wildcard(mime_subtype) || mime_subtype == st)
        {
          return true;
        }
      }

      return false;
    }

    bool operator==(const AcceptHeaderField& other) const
    {
      return mime_type == other.mime_type &&
        mime_subtype == other.mime_subtype && q_factor == other.q_factor;
    }

    bool operator<(const AcceptHeaderField& other) const
    {
      // This is used as a sort comparator, so it must be a strict weak
      // ordering: std::sort may access out of bounds otherwise. Comparing
      // tuples of keys lexicographically guarantees that, where hand-written
      // branches or approximate float comparisons may not.
      // Lower quality-values are ordered first, then wildcards before specific
      // types. Spec says the remaining mime types are equivalent. For
      // stability, we order them lexicographically
      const auto key = [](const AcceptHeaderField& f) {
        return std::make_tuple(
          f.q_factor,
          !is_wildcard(f.mime_type),
          !is_wildcard(f.mime_subtype),
          std::string_view(f.mime_type),
          std::string_view(f.mime_subtype));
      };

      return key(*this) < key(other);
    }
  };

  inline std::vector<AcceptHeaderField> parse_accept_header(std::string s)
  {
    // Strip out all spaces
    std::erase(s, ' ');

    if (s.empty())
    {
      return {};
    }

    std::vector<AcceptHeaderField> fields;

    const auto elements = ccf::nonstd::split(s, ",");
    for (const auto& element : elements)
    {
      const auto [types, q_string] = ccf::nonstd::split_1(element, ";q=");
      const auto [type, subtype] = ccf::nonstd::split_1(types, "/");
      if (type.empty() || subtype.empty())
      {
        throw ccf::RpcException(
          HTTP_STATUS_BAD_REQUEST,
          ccf::errors::InvalidHeaderValue,
          std::format(
            "Entry in Accept header is not a valid MIME type: {}", element));
      }

      float q_factor = 1.0f;
      if (!q_string.empty())
      {
        // Only accept a plain decimal in [0, 1], consuming the whole string
        const auto [p, ec] = std::from_chars(
          q_string.begin(), q_string.end(), q_factor, std::chars_format::fixed);
        // Also false for NaN, which must not reach the sort below
        const bool in_range = q_factor >= 0.0f && q_factor <= 1.0f;
        if (ec != std::errc() || p != q_string.end() || !in_range)
        {
          throw ccf::RpcException(
            HTTP_STATUS_BAD_REQUEST,
            ccf::errors::InvalidHeaderValue,
            std::format(
              "Could not parse q-factor from MIME type in Accept header: "
              "{}",
              element));
        }
      }

      fields.push_back(
        AcceptHeaderField{std::string(type), std::string(subtype), q_factor});
    }

    // Sort in _reverse_, so the 'largest' (highest quality-value) entry is
    // first
    std::ranges::sort(
      fields, [](const auto& a, const auto& b) { return b < a; });
    return fields;
  }
}