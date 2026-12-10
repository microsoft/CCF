// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/nonstd.h"
#include "ccf/http_status.h"
#include "ccf/odata_error.h"
#include "ccf/rpc_exception.h"

#include <algorithm>
#include <cmath>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace ccf::http
{
  namespace detail
  {
    constexpr bool is_ows(char c)
    {
      return c == ' ' || c == '\t';
    }

    constexpr char to_lower_ascii(char c)
    {
      return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    }

    inline std::string to_lower_ascii_string(std::string_view s)
    {
      std::string out(s);
      for (char& c : out)
      {
        c = to_lower_ascii(c);
      }
      return out;
    }

    inline bool iequals_ascii(std::string_view a, std::string_view b)
    {
      return a.size() == b.size() &&
        std::ranges::equal(a, b, [](char x, char y) {
               return to_lower_ascii(x) == to_lower_ascii(y);
             });
    }

    // RFC 9110 Section 5.6.2 token characters
    constexpr bool is_tchar(char c)
    {
      constexpr std::string_view tchars =
        "!#$%&'*+-.^_`|~0123456789"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
      return tchars.find(c) != std::string_view::npos;
    }

    // RFC 9110 Section 5.6.4 qdtext and quoted-pair characters
    constexpr bool is_qdtext(unsigned char c)
    {
      return c == '\t' || c == ' ' || c == 0x21 || (c >= 0x23 && c <= 0x5B) ||
        (c >= 0x5D && c <= 0x7E) || c >= 0x80;
    }

    constexpr bool is_quoted_pair_char(unsigned char c)
    {
      return c == '\t' || c == ' ' || (c >= 0x21 && c <= 0x7E) || c >= 0x80;
    }

    inline void skip_ows(std::string_view in, size_t& pos)
    {
      while (pos < in.size() && is_ows(in[pos]))
      {
        ++pos;
      }
    }

    inline std::string_view read_token(std::string_view in, size_t& pos)
    {
      const size_t start = pos;
      while (pos < in.size() && is_tchar(in[pos]))
      {
        ++pos;
      }
      return in.substr(start, pos - start);
    }

    // RFC 9110 Section 12.4.2 qvalue:
    // ( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "." 0*3("0") ] )
    inline std::optional<float> parse_qvalue(std::string_view q)
    {
      if (
        q.empty() || q.size() > 5 || (q[0] != '0' && q[0] != '1') ||
        (q.size() > 1 && q[1] != '.'))
      {
        return std::nullopt;
      }

      unsigned thousandths = static_cast<unsigned>(q[0] - '0') * 1000U;
      unsigned scale = 100U;
      for (size_t i = 2; i < q.size(); ++i)
      {
        const char c = q[i];
        if (c < '0' || c > '9')
        {
          return std::nullopt;
        }
        thousandths += static_cast<unsigned>(c - '0') * scale;
        scale /= 10U;
      }

      if (thousandths > 1000U)
      {
        return std::nullopt;
      }

      return static_cast<float>(thousandths) / 1000.0f;
    }

    [[noreturn]] inline void throw_invalid_accept(
      std::string_view reason, std::string_view header)
    {
      throw ccf::RpcException(
        HTTP_STATUS_BAD_REQUEST,
        ccf::errors::InvalidHeaderValue,
        std::format("Invalid Accept header ({}): {}", reason, header));
    }

    inline void skip_quoted_string(std::string_view in, size_t& pos)
    {
      ++pos; // consume opening '"'
      while (pos < in.size())
      {
        const auto c = static_cast<unsigned char>(in[pos]);
        ++pos;
        if (c == '"')
        {
          return;
        }
        if (c == '\\')
        {
          if (pos >= in.size())
          {
            throw_invalid_accept("invalid escape in quoted parameter", in);
          }
          const auto escaped = static_cast<unsigned char>(in[pos]);
          ++pos;
          if (!is_quoted_pair_char(escaped))
          {
            throw_invalid_accept("invalid escape in quoted parameter", in);
          }
        }
        else if (!is_qdtext(c))
        {
          throw_invalid_accept("invalid character in quoted parameter", in);
        }
      }

      throw_invalid_accept("unterminated quoted parameter", in);
    }

    // Parameters are validated syntactically; only q is used for ordering
    // and other media-type parameters are ignored
    inline float parse_parameters(std::string_view in, size_t& pos)
    {
      float q_factor = 1.0f;
      bool has_q = false;

      while (true)
      {
        skip_ows(in, pos);
        if (pos >= in.size() || in[pos] != ';')
        {
          return q_factor;
        }
        ++pos;
        skip_ows(in, pos);

        // RFC 9110 allows empty parameter slots: *( OWS ";" OWS [ parameter ] )
        if (pos >= in.size() || in[pos] == ',' || in[pos] == ';')
        {
          continue;
        }

        const auto param_name = read_token(in, pos);
        if (param_name.empty() || pos >= in.size() || in[pos] != '=')
        {
          throw_invalid_accept("expected parameter", in);
        }
        ++pos;

        const bool is_q = iequals_ascii(param_name, "q");
        if (pos < in.size() && in[pos] == '"')
        {
          if (is_q)
          {
            throw_invalid_accept("quoted quality-value", in);
          }
          skip_quoted_string(in, pos);
          continue;
        }

        const auto param_value = read_token(in, pos);
        if (param_value.empty())
        {
          throw_invalid_accept("expected parameter value", in);
        }

        if (is_q)
        {
          if (has_q)
          {
            throw_invalid_accept("duplicate quality-value", in);
          }
          const auto parsed_q = parse_qvalue(param_value);
          if (!parsed_q.has_value())
          {
            throw_invalid_accept("invalid quality-value", in);
          }
          q_factor = *parsed_q;
          has_q = true;
        }
      }
    }
  }

  struct AcceptHeaderField
  {
    std::string mime_type;
    std::string mime_subtype;
    // parse_accept_header() only produces values in [0, 1]
    float q_factor = 0.0f;

    static bool is_wildcard(const std::string_view& s)
    {
      return s == "*";
    }

    // Matches a bare "type/subtype" string (media-range parameters are ignored)
    [[nodiscard]] bool matches(const std::string& mime) const
    {
      const auto [t, st] = ccf::nonstd::split_1(mime, "/");
      if (t.empty() || st.empty())
      {
        return false;
      }

      if (is_wildcard(mime_type) || detail::iequals_ascii(mime_type, t))
      {
        if (
          is_wildcard(mime_subtype) || detail::iequals_ascii(mime_subtype, st))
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
      // NaN quality-values are ordered below all non-NaN values so directly
      // constructed fields still satisfy strict weak ordering.
      // Lower quality-values are ordered first, then wildcards before specific
      // types. Spec says the remaining mime types are equivalent. For
      // stability, we order them lexicographically
      const auto key = [](const AcceptHeaderField& f) {
        const bool is_nan = std::isnan(f.q_factor);
        return std::make_tuple(
          !is_nan,
          is_nan ? 0.0f : f.q_factor,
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
    const std::string_view in(s);
    size_t pos = 0;

    detail::skip_ows(in, pos);
    if (pos == in.size())
    {
      return {};
    }

    std::vector<AcceptHeaderField> fields;

    while (true)
    {
      detail::skip_ows(in, pos);
      const auto type = detail::read_token(in, pos);
      if (type.empty() || pos >= in.size() || in[pos] != '/')
      {
        detail::throw_invalid_accept("expected media type", in);
      }
      ++pos;

      const auto subtype = detail::read_token(in, pos);
      if (subtype.empty() || (type == "*" && subtype != "*"))
      {
        detail::throw_invalid_accept("expected media subtype", in);
      }

      const float q_factor = detail::parse_parameters(in, pos);

      fields.push_back(AcceptHeaderField{
        .mime_type = detail::to_lower_ascii_string(type),
        .mime_subtype = detail::to_lower_ascii_string(subtype),
        .q_factor = q_factor});

      if (pos == in.size())
      {
        break;
      }
      if (in[pos] != ',')
      {
        detail::throw_invalid_accept("unexpected character", in);
      }
      ++pos;
    }

    // Sort in _reverse_, so the 'largest' (highest quality-value) entry is
    // first
    std::ranges::sort(
      fields, [](const auto& a, const auto& b) { return b < a; });
    return fields;
  }
}