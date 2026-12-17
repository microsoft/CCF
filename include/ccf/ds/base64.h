// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ccf::ds
{
  std::vector<uint8_t> raw_from_b64(const std::string_view& b64_string);

  std::vector<uint8_t> raw_from_b64url(const std::string_view& b64url_string);

  /** Decode the canonical unpadded base64url encoding of a byte string
   * (RFC 4648 Section 5, as used by RFC 7515).
   *
   * Unlike raw_from_b64url(), this accepts a single encoding of each byte
   * string: the base64 alphabet, padding, whitespace and unused bits set in
   * the last character are all rejected.
   *
   * @param b64url_string Encoded string
   *
   * @throws std::invalid_argument if @p b64url_string is not canonical
   * unpadded base64url
   */
  std::vector<uint8_t> raw_from_b64url_strict(std::string_view b64url_string);

  std::string b64_from_raw(const uint8_t* data, size_t size);

  std::string b64_from_raw(std::span<const uint8_t> data);

  std::string b64url_from_raw(
    const uint8_t* data, size_t size, bool with_padding = true);

  std::string b64url_from_raw(
    const std::vector<uint8_t>& data, bool with_padding = true);
}
