// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "ccf/ds/base64.h"

#include "ds/internal_logger.h"
#include "openssl/base64.h"

#include <algorithm>
#include <stdexcept>

namespace ccf::ds
{
  using Base64Impl = ccf::crypto::Base64_openssl;

  std::vector<uint8_t> raw_from_b64(const std::string_view& b64_string)
  {
    return Base64Impl::raw_from_b64(b64_string);
  }

  std::vector<uint8_t> raw_from_b64url(const std::string_view& b64url_string)
  {
    std::string b64_string = std::string(b64url_string);
    for (char& c : b64_string)
    {
      switch (c)
      {
        case '-':
        {
          c = '+';
          break;
        }
        case '_':
        {
          c = '/';
          break;
        }
        default:
        {
          continue;
        }
      }
    }
    auto padding = b64_string.size() % 4 == 2 ? 2 :
      b64_string.size() % 4 == 3              ? 1 :
                                                0;
    b64_string += std::string(padding, '=');
    return raw_from_b64(b64_string);
  }

  std::vector<uint8_t> raw_from_b64url_strict(std::string_view b64url_string)
  {
    const auto is_b64url = [](char c) {
      return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
        (c >= '0' && c <= '9') || c == '-' || c == '_';
    };
    // Checked before decoding, as raw_from_b64url() also accepts the base64
    // alphabet, padding and whitespace
    if (
      b64url_string.size() % 4 == 1 ||
      !std::ranges::all_of(b64url_string, is_b64url))
    {
      throw std::invalid_argument("Not unpadded base64url");
    }
    auto raw = raw_from_b64url(b64url_string);
    // Reject unused bits set in the last character, so that a byte string
    // has a single encoding
    if (b64url_from_raw(raw, false /* with_padding */) != b64url_string)
    {
      throw std::invalid_argument("Not canonical base64url");
    }
    return raw;
  }

  std::string b64_from_raw(const uint8_t* data, size_t size)
  {
    return Base64Impl::b64_from_raw(data, size);
  }

  std::string b64_from_raw(std::span<const uint8_t> data)
  {
    return b64_from_raw(data.data(), data.size());
  }

  std::string b64url_from_raw(
    const uint8_t* data, size_t size, bool with_padding)
  {
    auto r = Base64Impl::b64_from_raw(data, size);

    for (char& c : r)
    {
      switch (c)
      {
        case '+':
        {
          c = '-';
          break;
        }
        case '/':
        {
          c = '_';
          break;
        }
        default:
        {
          continue;
        }
      }
    }

    if (!with_padding)
    {
      while (r.ends_with('='))
      {
        r.pop_back();
      }
    }

    return r;
  }

  std::string b64url_from_raw(
    const std::vector<uint8_t>& data, bool with_padding)
  {
    return b64url_from_raw(data.data(), data.size(), with_padding);
  }
}
