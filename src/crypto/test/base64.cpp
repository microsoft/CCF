// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "ccf/ds/base64.h"

#include "crypto/openssl/base64.h"

#include <algorithm>
#include <chrono>
#include <doctest/doctest.h>
#include <random>
#include <string>
#include <vector>

using namespace std;
using namespace ccf::crypto;

static constexpr auto MAX_LEN = 2000;

TEST_CASE("base64 explicit")
{
  using Vec = std::vector<uint8_t>;

  REQUIRE(ccf::ds::b64_from_raw(Vec{}) == "");
  REQUIRE(ccf::ds::raw_from_b64("") == Vec{});
  REQUIRE(ccf::ds::raw_from_b64url("") == Vec{});

  const Vec raw{1, 2, 3, 4, 5, 6, 7, 8};
  REQUIRE(ccf::ds::b64_from_raw(raw) == "AQIDBAUGBwg=");
  REQUIRE(ccf::ds::b64_from_raw(raw.data(), 0) == "");
  REQUIRE(ccf::ds::b64_from_raw(raw.data(), 1) == "AQ==");
  REQUIRE(ccf::ds::b64_from_raw(raw.data(), 2) == "AQI=");
  REQUIRE(ccf::ds::b64_from_raw(raw.data(), 3) == "AQID");
  REQUIRE(ccf::ds::b64_from_raw(raw.data(), 4) == "AQIDBA==");
  REQUIRE(ccf::ds::b64_from_raw(raw.data(), 5) == "AQIDBAU=");
  REQUIRE(ccf::ds::b64_from_raw(raw.data(), 6) == "AQIDBAUG");
  REQUIRE(ccf::ds::b64_from_raw(raw.data(), 7) == "AQIDBAUGBw==");
  REQUIRE(ccf::ds::b64_from_raw(raw.data(), 8) == "AQIDBAUGBwg=");

  REQUIRE(ccf::ds::raw_from_b64("AQIDBAUGBwg=") == raw);
  REQUIRE(ccf::ds::raw_from_b64("") == Vec{});
  REQUIRE_THROWS(ccf::ds::raw_from_b64("="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64("=="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64("==="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64("===="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64("====="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64("A"));
  REQUIRE_THROWS(ccf::ds::raw_from_b64("A="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64("A=="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64("A==="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64("A===="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64("AQ"));
  REQUIRE_THROWS(ccf::ds::raw_from_b64("AQ="));
  REQUIRE(ccf::ds::raw_from_b64("AQ==") == Vec{1});
  REQUIRE_THROWS(ccf::ds::raw_from_b64("AQ==="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64("AQ===="));
  REQUIRE(ccf::ds::raw_from_b64("AQI=") == Vec{1, 2});
  REQUIRE(ccf::ds::raw_from_b64("AQID") == Vec{1, 2, 3});
  REQUIRE(ccf::ds::raw_from_b64("AQIDBA==") == Vec{1, 2, 3, 4});
  REQUIRE(ccf::ds::raw_from_b64("AQIDBAU=") == Vec{1, 2, 3, 4, 5});
  REQUIRE(ccf::ds::raw_from_b64("AQIDBAUG") == Vec{1, 2, 3, 4, 5, 6});
  REQUIRE(ccf::ds::raw_from_b64("AQIDBAUGBw==") == Vec{1, 2, 3, 4, 5, 6, 7});
  REQUIRE(ccf::ds::raw_from_b64("AQIDBAUGBwg=") == Vec{1, 2, 3, 4, 5, 6, 7, 8});

  REQUIRE(ccf::ds::raw_from_b64url("AQIDBAUGBwg=") == raw);
  REQUIRE(ccf::ds::raw_from_b64url("") == Vec{});
  REQUIRE_THROWS(ccf::ds::raw_from_b64url("="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64url("=="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64url("==="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64url("===="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64url("====="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64url("A"));
  REQUIRE_THROWS(ccf::ds::raw_from_b64url("A="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64url("A=="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64url("A==="));
  REQUIRE_THROWS(ccf::ds::raw_from_b64url("A===="));
  REQUIRE(ccf::ds::raw_from_b64url("AQ") == Vec{1});
  REQUIRE(ccf::ds::raw_from_b64url("AQ=") == Vec{1});
  REQUIRE(ccf::ds::raw_from_b64url("AQ==") == Vec{1});
  REQUIRE_THROWS(ccf::ds::raw_from_b64url("AQ==="));
  REQUIRE(ccf::ds::raw_from_b64url("AQI=") == Vec{1, 2});
  REQUIRE(ccf::ds::raw_from_b64url("AQID") == Vec{1, 2, 3});
  REQUIRE(ccf::ds::raw_from_b64url("AQIDBA==") == Vec{1, 2, 3, 4});
  REQUIRE(ccf::ds::raw_from_b64url("AQIDBAU=") == Vec{1, 2, 3, 4, 5});
  REQUIRE(ccf::ds::raw_from_b64url("AQIDBAUG") == Vec{1, 2, 3, 4, 5, 6});
  REQUIRE(ccf::ds::raw_from_b64url("AQIDBAUGBw==") == Vec{1, 2, 3, 4, 5, 6, 7});
  REQUIRE(
    ccf::ds::raw_from_b64url("AQIDBAUGBwg=") == Vec{1, 2, 3, 4, 5, 6, 7, 8});

  REQUIRE(
    ccf::ds::raw_from_b64url("+/+/++//") ==
    Vec{0xfb, 0xff, 0xbf, 0xfb, 0xef, 0xff});
  REQUIRE(
    ccf::ds::raw_from_b64url("+/-_+-/_") ==
    Vec{0xfb, 0xff, 0xbf, 0xfb, 0xef, 0xff});
}

TEST_CASE("base64url strict")
{
  using Vec = std::vector<uint8_t>;

  REQUIRE(ccf::ds::raw_from_b64url_strict("") == Vec{});
  REQUIRE(ccf::ds::raw_from_b64url_strict("AQ") == Vec{1});
  REQUIRE(ccf::ds::raw_from_b64url_strict("AQI") == Vec{1, 2});
  REQUIRE(ccf::ds::raw_from_b64url_strict("AQID") == Vec{1, 2, 3});
  REQUIRE(
    ccf::ds::raw_from_b64url_strict("-_-_--__") ==
    Vec{0xfb, 0xff, 0xbf, 0xfb, 0xef, 0xff});

  // Each of these is accepted by raw_from_b64url()
  for (const auto* accepted_when_lax : {
         "AQ==", // padding
         "AQI=",
         "+/+/++//", // base64 alphabet
         "AQ ID", // whitespace
         "AQID\n",
         "AR", // unused bits set in the last character
         "AQJ",
       })
  {
    CAPTURE(accepted_when_lax);
    REQUIRE_NOTHROW(ccf::ds::raw_from_b64url(accepted_when_lax));
    REQUIRE_THROWS_AS(
      ccf::ds::raw_from_b64url_strict(accepted_when_lax),
      std::invalid_argument);
  }

  REQUIRE_THROWS_AS(
    ccf::ds::raw_from_b64url_strict("A"), std::invalid_argument);
  REQUIRE_THROWS_AS(
    ccf::ds::raw_from_b64url_strict("AQIDB"), std::invalid_argument);
  REQUIRE_THROWS_AS(
    ccf::ds::raw_from_b64url_strict("AQ!D"), std::invalid_argument);
}

TEST_CASE("base64 random")
{
  for (size_t length = 0; length < MAX_LEN; ++length)
  {
    std::vector<uint8_t> raw(length);
    std::generate(raw.begin(), raw.end(), rand);

    auto encoded = ccf::ds::b64_from_raw(raw.data(), raw.size());
    std::vector<uint8_t> decoded;

    SUBCASE("base64url")
    {
      std::replace(encoded.begin(), encoded.end(), '+', '-');
      std::replace(encoded.begin(), encoded.end(), '/', '_');
      encoded.erase(
        std::find(encoded.begin(), encoded.end(), '='), encoded.end());
      decoded = ccf::ds::raw_from_b64url(encoded);
    }
    else
    {
      decoded = ccf::ds::raw_from_b64(encoded);
    }
    REQUIRE(decoded == raw);
  }
}

// Encodes 3 bytes into 4 characters without the OpenSSL context, so a
// chunked result can be compared against an independent expectation.
static std::string reference_b64(const std::vector<uint8_t>& raw)
{
  static constexpr std::string_view alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out((raw.size() + 2) / 3 * 4, '=');
  size_t o = 0;
  for (size_t i = 0; i < raw.size(); i += 3, o += 4)
  {
    const uint32_t b0 = raw[i];
    const uint32_t b1 = i + 1 < raw.size() ? raw[i + 1] : 0;
    const uint32_t b2 = i + 2 < raw.size() ? raw[i + 2] : 0;
    const uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
    out[o] = alphabet[(triple >> 18) & 0x3f];
    out[o + 1] = alphabet[(triple >> 12) & 0x3f];
    if (i + 1 < raw.size())
    {
      out[o + 2] = alphabet[(triple >> 6) & 0x3f];
    }
    if (i + 2 < raw.size())
    {
      out[o + 3] = alphabet[triple & 0x3f];
    }
  }
  return out;
}

TEST_CASE("base64 inputs spanning several OpenSSL updates")
{
  // Input is fed to the encoder in chunks of BASE64_MAX_UPDATE_SIZE bytes,
  // which is not a multiple of its 48-byte group, so every chunk boundary
  // splits a group
  static_assert(BASE64_MAX_UPDATE_SIZE % 48 != 0);
  std::vector<uint8_t> raw(BASE64_MAX_UPDATE_SIZE * 2 + 1);
  std::generate(raw.begin(), raw.end(), rand);

  for (const size_t length :
       {BASE64_MAX_UPDATE_SIZE - 1, BASE64_MAX_UPDATE_SIZE + 1, raw.size()})
  {
    INFO("length = " << length);
    const std::vector<uint8_t> input(raw.begin(), raw.begin() + length);
    const auto encoded = ccf::ds::b64_from_raw(input.data(), input.size());
    REQUIRE(encoded == reference_b64(input));
    REQUIRE(ccf::ds::raw_from_b64(encoded) == input);
  }
}

TEST_CASE("base64 chunked encoding matches a single OpenSSL call")
{
  std::mt19937 rng(42);
  for (size_t length = 0; length < 200; ++length)
  {
    std::vector<uint8_t> raw(length);
    std::generate(raw.begin(), raw.end(), [&]() { return rng() & 0xff; });
    // The default chunk size is far larger than the input, so this is a
    // single update call
    const auto expected = Base64_openssl::b64_from_raw(raw.data(), raw.size());
    REQUIRE(expected == reference_b64(raw));
    for (size_t chunk_size = 1; chunk_size <= 9; ++chunk_size)
    {
      INFO("length = " << length << ", chunk_size = " << chunk_size);
      REQUIRE(
        Base64_openssl::b64_from_raw(raw.data(), raw.size(), chunk_size) ==
        expected);
    }
    // Out-of-range chunk sizes are clamped rather than passed to OpenSSL
    for (const size_t chunk_size : {size_t{0}, SIZE_MAX})
    {
      INFO("length = " << length << ", chunk_size = " << chunk_size);
      REQUIRE(
        Base64_openssl::b64_from_raw(raw.data(), raw.size(), chunk_size) ==
        expected);
    }
  }
}
