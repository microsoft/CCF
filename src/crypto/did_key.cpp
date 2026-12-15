// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "ccf/crypto/did_key.h"

#include "ccf/crypto/openssl/openssl_wrappers.h"
#include "crypto/openssl/mldsa.h"

#include <array>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <stdexcept>

namespace ccf::crypto
{
  namespace
  {
    using namespace OpenSSL;
    constexpr std::string_view BASE58 =
      "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    constexpr std::array<int8_t, 128> BASE58_DECODE = []() {
      std::array<int8_t, 128> table{};
      table.fill(-1);
      for (size_t i = 0; i < BASE58.size(); ++i)
      {
        table[static_cast<unsigned char>(BASE58[i])] = static_cast<int8_t>(i);
      }
      return table;
    }();
    constexpr std::string_view PREFIX = "did:key:z";
    // The length of the longest supported did:key, for an ML-DSA-87 key
    constexpr size_t MAX_DID_SIZE = 3552;

    // Every supported multicodec is a two-byte varint ending with this byte
    constexpr uint8_t MULTICODEC_SUFFIX = 0x24;

    struct MLDSACodec
    {
      // First byte of the varint of mldsa-44-pub (0x1210), mldsa-65-pub
      // (0x1211) or mldsa-87-pub (0x1212)
      uint8_t multicodec_prefix;
      MLDSAParameterSet parameter_set;
      // Size of the FIPS 204 encoding of a public key
      size_t public_key_size;
    };

    constexpr std::array<MLDSACodec, 3> MLDSA_CODECS = {
      {{.multicodec_prefix = 0x90,
        .parameter_set = MLDSAParameterSet::ML_DSA_44,
        .public_key_size = 1312},
       {.multicodec_prefix = 0x91,
        .parameter_set = MLDSAParameterSet::ML_DSA_65,
        .public_key_size = 1952},
       {.multicodec_prefix = 0x92,
        .parameter_set = MLDSAParameterSet::ML_DSA_87,
        .public_key_size = 2592}}};

    [[noreturn]] void invalid_key()
    {
      throw std::invalid_argument(
        "Invalid did:key public key: " + first_error());
    }

    Unique_PKEY parse_public_key(std::span<const uint8_t> der)
    {
      const auto* p = der.data();
      auto* key = d2i_PUBKEY(nullptr, &p, der.size());
      Unique_PKEY result(key, EVP_PKEY_free, false);
      if (key == nullptr || p != der.data() + der.size())
      {
        invalid_key();
      }
      return result;
    }

    // Run when a did:key is decoded to enroll it. Deriving the did:key of a
    // key presented by a caller does not need it.
    void validate_public_key(EVP_PKEY* key)
    {
      Unique_EVP_PKEY_CTX ctx(key);
      if (EVP_PKEY_public_check(ctx) != 1)
      {
        invalid_key();
      }
    }

    // Base58 is converted by divide and conquer, as deriving the did:key of
    // the key presented by a caller must be cheap, and converting an ML-DSA
    // key a digit at a time is not.

    // The most base58 digits whose value always fits in a 64-bit word
    constexpr size_t WORD_DIGITS = 10;
    constexpr uint64_t WORD_BASE = 430804206899405824; // 58^10
    static_assert(sizeof(BN_ULONG) == sizeof(uint64_t));
    // A conversion at level i handles WORD_DIGITS << i digits, and the top
    // level every digit of the longest did:key.
    constexpr size_t TOP_LEVEL = 9;
    constexpr size_t MAX_DIGITS = WORD_DIGITS << TOP_LEVEL;
    static_assert(MAX_DIGITS >= MAX_DID_SIZE - PREFIX.size());
    // The size of the multicodec and public key of the longest did:key
    constexpr size_t MAX_ENCODED_SIZE = 2 + MLDSA_CODECS.back().public_key_size;

    // 58^(WORD_DIGITS << i), for each level i below the top
    const std::array<Unique_BIGNUM, TOP_LEVEL>& base58_powers()
    {
      static const auto powers = []() {
        std::array<Unique_BIGNUM, TOP_LEVEL> result;
        Unique_BN_CTX ctx;
        CHECK1(BN_set_word(result[0], WORD_BASE));
        for (size_t i = 1; i < result.size(); ++i)
        {
          CHECK1(BN_sqr(result[i], result[i - 1], ctx));
        }
        return result;
      }();
      return powers;
    }

    // Appends the WORD_DIGITS << level digits of a value which has no more
    // digits than that, with leading zero digits
    void append_base58(
      std::string& out, const BIGNUM* value, size_t level, BN_CTX* ctx)
    {
      const auto digits = WORD_DIGITS << level;
      if (BN_is_zero(value) != 0)
      {
        out.append(digits, BASE58[0]);
        return;
      }
      if (level == 0)
      {
        auto word = BN_get_word(value);
        const auto start = out.size();
        out.resize(start + digits);
        for (size_t i = digits; i-- > 0;)
        {
          out[start + i] = BASE58[word % BASE58.size()];
          word /= BASE58.size();
        }
        return;
      }
      BN_CTX_start(ctx);
      auto* high = BN_CTX_get(ctx);
      auto* low = BN_CTX_get(ctx);
      CHECKNULL(low);
      CHECK1(BN_div(high, low, value, base58_powers()[level - 1], ctx));
      append_base58(out, high, level - 1, ctx);
      append_base58(out, low, level - 1, ctx);
      BN_CTX_end(ctx);
    }

    // Encodes bytes which do not start with a zero byte, as is the case for
    // the multicodec of a key
    std::string encode_base58(std::span<const uint8_t> bytes)
    {
      if (bytes.size() > MAX_ENCODED_SIZE)
      {
        throw std::invalid_argument("Too many bytes to encode as base58");
      }
      Unique_BIGNUM value;
      CHECKNULL(BN_bin2bn(bytes.data(), bytes.size(), value));
      const auto& powers = base58_powers();
      size_t level = TOP_LEVEL;
      while (level > 0 && BN_cmp(value, powers[level - 1]) < 0)
      {
        --level;
      }
      Unique_BN_CTX ctx;
      std::string result;
      result.reserve(WORD_DIGITS << level);
      append_base58(result, value, level, ctx);
      result.erase(0, result.find_first_not_of(BASE58[0]));
      return result;
    }

    // Sets out to the value of at most WORD_DIGITS << level digits
    void parse_base58(
      BIGNUM* out, std::string_view digits, size_t level, BN_CTX* ctx)
    {
      if (level == 0)
      {
        uint64_t word = 0;
        for (auto c : digits)
        {
          const auto uc = static_cast<unsigned char>(c);
          const auto digit =
            uc < BASE58_DECODE.size() ? BASE58_DECODE[uc] : int8_t{-1};
          if (digit < 0)
          {
            throw std::invalid_argument("Invalid base58btc character");
          }
          word = (word * BASE58.size()) + static_cast<uint64_t>(digit);
        }
        CHECK1(BN_set_word(out, word));
        return;
      }
      const auto low_digits = WORD_DIGITS << (level - 1);
      if (digits.size() <= low_digits)
      {
        parse_base58(out, digits, level - 1, ctx);
        return;
      }
      BN_CTX_start(ctx);
      auto* high = BN_CTX_get(ctx);
      auto* low = BN_CTX_get(ctx);
      CHECKNULL(low);
      const auto high_digits = digits.size() - low_digits;
      parse_base58(high, digits.substr(0, high_digits), level - 1, ctx);
      parse_base58(low, digits.substr(high_digits), level - 1, ctx);
      CHECK1(BN_mul(out, high, base58_powers()[level - 1], ctx));
      CHECK1(BN_add(out, out, low));
      BN_CTX_end(ctx);
    }

    std::vector<uint8_t> decode_base58(std::string_view text)
    {
      if (text.size() > MAX_DIGITS)
      {
        throw std::invalid_argument("Too many base58btc characters");
      }
      Unique_BIGNUM value;
      Unique_BN_CTX ctx;
      parse_base58(value, text, TOP_LEVEL, ctx);
      const auto zeros = text.find_first_not_of(BASE58[0]);
      const auto leading_zeros =
        zeros == std::string_view::npos ? text.size() : zeros;
      std::vector<uint8_t> result(leading_zeros + BN_num_bytes(value));
      CHECKEQUAL(
        BN_num_bytes(value), BN_bn2bin(value, result.data() + leading_zeros));
      return result;
    }

    std::vector<uint8_t> serialise_public_key(EVP_PKEY* key)
    {
      const auto size = i2d_PUBKEY(key, nullptr);
      CHECKPOSITIVE(size);
      std::vector<uint8_t> result(size);
      auto* p = result.data();
      CHECKEQUAL(size, i2d_PUBKEY(key, &p));
      return result;
    }

    std::string encode_ec_did_key(EVP_PKEY* key)
    {
      char group[80] = {};
      size_t length = 0;
      CHECK1(EVP_PKEY_get_utf8_string_param(
        key, OSSL_PKEY_PARAM_GROUP_NAME, group, sizeof(group), &length));
      const auto nid = OBJ_txt2nid(group);
      std::vector<uint8_t> encoded;
      size_t coordinate_size = 0;
      if (nid == NID_X9_62_prime256v1)
      {
        encoded = {0x80, MULTICODEC_SUFFIX};
        coordinate_size = 32;
      }
      else if (nid == NID_secp384r1)
      {
        encoded = {0x81, MULTICODEC_SUFFIX};
        coordinate_size = 48;
      }
      else if (nid == NID_secp521r1)
      {
        encoded = {0x82, MULTICODEC_SUFFIX};
        coordinate_size = 66;
      }
      else
      {
        throw std::invalid_argument("Unsupported did:key EC curve");
      }
      BIGNUM* x_raw = nullptr;
      BIGNUM* y_raw = nullptr;
      CHECK1(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_X, &x_raw));
      Unique_BIGNUM x(x_raw, BN_free);
      CHECK1(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_EC_PUB_Y, &y_raw));
      Unique_BIGNUM y(y_raw, BN_free);
      encoded.push_back(BN_is_odd(y) != 0 ? 3 : 2);
      encoded.resize(3 + coordinate_size);
      CHECKEQUAL(
        coordinate_size, BN_bn2binpad(x, encoded.data() + 3, coordinate_size));
      return std::string(PREFIX) + encode_base58(encoded);
    }

    std::string encode_mldsa_did_key(EVP_PKEY* key, const MLDSACodec& codec)
    {
      std::vector<uint8_t> encoded(2 + codec.public_key_size);
      encoded[0] = codec.multicodec_prefix;
      encoded[1] = MULTICODEC_SUFFIX;
      size_t size = 0;
      CHECK1(EVP_PKEY_get_octet_string_param(
        key,
        OSSL_PKEY_PARAM_PUB_KEY,
        encoded.data() + 2,
        codec.public_key_size,
        &size));
      if (size != codec.public_key_size)
      {
        throw std::invalid_argument("Unexpected ML-DSA public key size");
      }
      return std::string(PREFIX) + encode_base58(encoded);
    }

    // Enforces the supported key profile, but does not validate the key.
    std::string encode_did_key(EVP_PKEY* key)
    {
      if (EVP_PKEY_is_a(key, "EC") == 1)
      {
        return encode_ec_did_key(key);
      }
      const auto parameter_set = mldsa::find_parameter_set(key);
      if (parameter_set.has_value())
      {
        for (const auto& codec : MLDSA_CODECS)
        {
          if (codec.parameter_set == *parameter_set)
          {
            return encode_mldsa_did_key(key, codec);
          }
        }
      }
      throw std::invalid_argument("Unsupported did:key public key type");
    }

    Unique_PKEY import_public_key(
      const char* key_type, const char* group, std::span<const uint8_t> bytes)
    {
      Unique_EVP_PKEY_CTX ctx(key_type);
      CHECK1(EVP_PKEY_fromdata_init(ctx));
      std::vector<OSSL_PARAM> params;
      if (group != nullptr)
      {
        params.push_back(OSSL_PARAM_construct_utf8_string(
          OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char*>(group), 0));
      }
      params.push_back(OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_PUB_KEY,
        const_cast<uint8_t*>(bytes.data()),
        bytes.size()));
      params.push_back(OSSL_PARAM_construct_end());
      EVP_PKEY* raw = nullptr;
      const auto rc =
        EVP_PKEY_fromdata(ctx, &raw, EVP_PKEY_PUBLIC_KEY, params.data());
      Unique_PKEY key(raw, EVP_PKEY_free, false);
      if (rc != 1 || raw == nullptr)
      {
        invalid_key();
      }
      return key;
    }

    // Validate a decoded key in the form in which it is stored and used: as
    // parsed from its SubjectPublicKeyInfo.
    std::vector<uint8_t> validated_public_key_der(
      EVP_PKEY* decoded, std::string_view id)
    {
      auto der = serialise_public_key(decoded);
      auto key = parse_public_key(der);
      validate_public_key(key);
      if (encode_did_key(key) != id)
      {
        throw std::invalid_argument(
          "did:key is not the deterministic encoding of its public key");
      }
      return der;
    }
  }

  std::string did_key_from_public_key_der(std::span<const uint8_t> der)
  {
    return encode_did_key(parse_public_key(der));
  }

  bool is_well_formed_did_key(std::string_view id)
  {
    return id.starts_with(PREFIX) && id.size() > PREFIX.size() &&
      id.size() <= MAX_DID_SIZE &&
      id.find_first_not_of(BASE58, PREFIX.size()) == std::string_view::npos;
  }

  std::vector<uint8_t> public_key_der_from_did_key(std::string_view id)
  {
    using namespace OpenSSL;
    if (id.starts_with("did:key:u"))
    {
      throw std::invalid_argument(
        "Only base58-btc (z) multibase did:key IDs are supported");
    }
    if (
      !id.starts_with(PREFIX) || id.size() <= PREFIX.size() ||
      id.size() > MAX_DID_SIZE)
    {
      throw std::invalid_argument("Invalid did:key prefix or length");
    }
    const auto encoded = decode_base58(id.substr(PREFIX.size()));
    if (encoded.size() < 3 || encoded[1] != MULTICODEC_SUFFIX)
    {
      throw std::invalid_argument("Unsupported did:key multicodec");
    }
    const auto bytes = std::span(encoded).subspan(2);
    for (const auto& codec : MLDSA_CODECS)
    {
      if (encoded[0] == codec.multicodec_prefix)
      {
        if (bytes.size() != codec.public_key_size)
        {
          throw std::invalid_argument("Invalid did:key ML-DSA public key size");
        }
        const auto key = import_public_key(
          mldsa::openssl_name(codec.parameter_set), nullptr, bytes);
        return validated_public_key_der(key, id);
      }
    }
    const char* group = nullptr;
    size_t size = 0;
    switch (encoded[0])
    {
      case 0x80:
      {
        group = "prime256v1";
        size = 33;
        break;
      }
      case 0x81:
      {
        group = "secp384r1";
        size = 49;
        break;
      }
      case 0x82:
      {
        group = "secp521r1";
        size = 67;
        break;
      }
      default:
      {
        throw std::invalid_argument("Unsupported did:key multicodec");
      }
    }
    if (bytes.size() != size || (bytes[0] != 2 && bytes[0] != 3))
    {
      throw std::invalid_argument("Invalid did:key EC point encoding");
    }
    const auto key = import_public_key("EC", group, bytes);
    return validated_public_key_der(key, id);
  }
}
