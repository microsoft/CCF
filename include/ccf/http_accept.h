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

    // Like find(), but ignores any separator within a quoted-string, such as
    // a quoted parameter value. An unterminated quoted-string extends to the
    // end of the input
    const auto find_unquoted =
      [](std::string_view in, std::string_view separator, size_t pos) {
        bool in_quotes = false;
        for (; pos < in.size(); ++pos)
        {
          const auto c = in[pos];
          if (in_quotes)
          {
            if (c == '\\')
            {
              // Skip the escaped character
              ++pos;
            }
            else if (c == '"')
            {
              in_quotes = false;
            }
          }
          else if (c == '"')
          {
            in_quotes = true;
          }
          else if (in.substr(pos).starts_with(separator))
          {
            return pos;
          }
        }

        return std::string_view::npos;
      };

    // A decimal between 0 and 1, as in RFC 9110's qvalue but allowing any
    // number of fractional digits. This is checked on the text, as a value
    // slightly above 1 would be rounded to 1 when converted
    const auto is_qvalue = [](std::string_view q) {
      if (q.empty() || (q[0] != '0' && q[0] != '1'))
      {
        return false;
      }

      if (q.size() == 1)
      {
        return true;
      }

      if (q[1] != '.')
      {
        return false;
      }

      const auto fraction = q.substr(2);
      return fraction.find_first_not_of(q[0] == '1' ? "0" : "0123456789") ==
        std::string_view::npos;
    };

    const std::string_view header(s);
    std::vector<std::string_view> elements;
    for (size_t start = 0; start != std::string_view::npos;)
    {
      const auto end = find_unquoted(header, ",", start);
      elements.push_back(header.substr(start, end - start));
      start = end == std::string_view::npos ? end : end + 1;
    }

    for (const auto& element : elements)
    {
      static constexpr std::string_view q_prefix = ";q=";
      const auto q_pos = find_unquoted(element, q_prefix, 0);
      const auto types = element.substr(0, q_pos);
      const auto q_params = q_pos == std::string_view::npos ?
        std::string_view() :
        element.substr(q_pos + q_prefix.size());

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
      if (!q_params.empty())
      {
        // The quality-value ends at any following parameter, and may be
        // surrounded by optional whitespace
        const auto q_string =
          ccf::nonstd::trim(q_params.substr(0, q_params.find(';')), " \t");

        // Only text which is a valid quality-value is converted, so NaN can
        // never reach the sort below
        bool valid = is_qvalue(q_string);
        if (valid)
        {
          const auto* const q_begin = q_string.data();
          const auto* const q_end = q_begin + q_string.size();
          const auto [p, ec] =
            std::from_chars(q_begin, q_end, q_factor, std::chars_format::fixed);
          valid = ec == std::errc() && p == q_end;
        }

        if (!valid)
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