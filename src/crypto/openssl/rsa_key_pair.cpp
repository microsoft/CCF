// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "crypto/openssl/rsa_key_pair.h"

#include "ccf/crypto/openssl/openssl_wrappers.h"
#include "crypto/openssl/hash.h"

#include <climits>
#include <format>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/rsa.h>
#include <utility>

namespace
{
  using namespace ccf::crypto::OpenSSL;

  using SecretBignum = Unique_SSL_OBJECT<BIGNUM, BN_secure_new, BN_clear_free>;

  SecretBignum rsa_component_from_jwk(const std::string& encoded)
  {
    // Bound the decode too, allowing for base64 padding.
    constexpr size_t MAX_BYTES = OPENSSL_RSA_MAX_MODULUS_BITS / CHAR_BIT;
    constexpr size_t MAX_ENCODED_SIZE = 4 * ((MAX_BYTES + 2) / 3);
    if (encoded.size() > MAX_ENCODED_SIZE)
    {
      throw std::invalid_argument("RSA private JWK component is too large");
    }

    SecretBignum value;
    auto bytes = ccf::ds::raw_from_b64url(encoded);
    if (bytes.empty())
    {
      throw std::invalid_argument("RSA private JWK component is empty");
    }
    auto* result =
      BN_bin2bn(bytes.data(), static_cast<int>(bytes.size()), value);
    OPENSSL_cleanse(bytes.data(), bytes.size());
    CHECKNULL(result);
    return value;
  }

  // Rejects an RSA private key whose components do not belong together. p and
  // q are not tested for primality, which is too slow to run on every import.
  void check_rsa_components(
    const BIGNUM* n,
    const BIGNUM* e,
    const BIGNUM* d,
    const BIGNUM* p,
    const BIGNUM* q,
    const BIGNUM* dp,
    const BIGNUM* dq,
    const BIGNUM* qi)
  {
    const auto* one = BN_value_one();
    // Bound all operands before the first multiplication, including when
    // the supplied factors have no relation to the modulus.
    if (BN_num_bits(n) > OPENSSL_RSA_MAX_MODULUS_BITS)
    {
      throw std::invalid_argument(std::format(
        "RSA modulus exceeds the maximum of {} bits",
        OPENSSL_RSA_MAX_MODULUS_BITS));
    }
    for (const auto* component : {e, d, p, q, dp, dq, qi})
    {
      if (BN_cmp(component, one) < 0 || BN_cmp(component, n) >= 0)
      {
        throw std::invalid_argument("RSA private key component out of range");
      }
    }
    for (const auto* component : {e, p, q})
    {
      if (BN_is_one(component) != 0 || BN_is_odd(component) == 0)
      {
        throw std::invalid_argument(
          "RSA e, p and q must be odd and greater than one");
      }
    }

    constexpr auto INCONSISTENT = "RSA private key components are inconsistent";
    Unique_BN_CTX ctx;
    SecretBignum t;
    BN_set_flags(t, BN_FLG_CONSTTIME);
    CHECK1(BN_mul(t, p, q, ctx));
    if (BN_cmp(t, n) != 0 || BN_cmp(qi, p) >= 0)
    {
      throw std::invalid_argument(INCONSISTENT);
    }

    // d inverts e modulo each factor minus one. Compare the residues,
    // not a specific representative of the private exponent.
    SecretBignum m;
    BN_set_flags(m, BN_FLG_CONSTTIME);
    for (const auto& [factor, crt_exponent] :
         {std::pair{p, dp}, std::pair{q, dq}})
    {
      CHECK1(BN_sub(m, factor, one));
      CHECK1(BN_mod_mul(t, e, d, m, ctx));
      if (BN_is_one(t) == 0)
      {
        throw std::invalid_argument(INCONSISTENT);
      }
      CHECK1(BN_nnmod(t, d, m, ctx));
      if (BN_cmp(t, crt_exponent) != 0)
      {
        throw std::invalid_argument(INCONSISTENT);
      }
    }
    CHECK1(BN_mod_mul(t, q, qi, p, ctx));
    if (BN_is_one(t) == 0)
    {
      throw std::invalid_argument(INCONSISTENT);
    }
  }
}

namespace ccf::crypto
{
  using namespace OpenSSL;

  RSAKeyPair_OpenSSL::RSAKeyPair_OpenSSL(
    size_t public_key_size, size_t public_exponent)
  {
    // The key size is passed as an int
    if (public_key_size > INT_MAX)
    {
      throw std::invalid_argument(std::format(
        "RSA key size {} exceeds the maximum of {} bits",
        public_key_size,
        INT_MAX));
    }

    Unique_BIGNUM big_exp;
    CHECK1(BN_set_word(big_exp, public_exponent));

    Unique_EVP_PKEY_CTX pctx("RSA");
    CHECK1(EVP_PKEY_keygen_init(pctx));
    CHECKPOSITIVE(EVP_PKEY_CTX_set_rsa_keygen_bits(
      pctx, static_cast<int>(public_key_size)));
    CHECKPOSITIVE(EVP_PKEY_CTX_set1_rsa_keygen_pubexp(pctx, big_exp));
    EVP_PKEY* generated = nullptr;
    const auto rc = EVP_PKEY_generate(pctx, &generated);
    key.reset(generated);
    CHECK1(rc);
  }

  RSAKeyPair_OpenSSL::RSAKeyPair_OpenSSL(EVP_PKEY* k) : RSAPublicKey_OpenSSL(k)
  {}

  RSAKeyPair_OpenSSL::RSAKeyPair_OpenSSL(const Pem& pem)
  {
    Unique_BIO mem(pem);
    key.reset(PEM_read_bio_PrivateKey(mem, nullptr, nullptr, nullptr));
    OpenSSL::CHECKNULL(key);
    if (EVP_PKEY_get_base_id(key) != EVP_PKEY_RSA)
    {
      throw std::logic_error(
        "Cannot construct RSAKeyPair_OpenSSL from non-RSA key");
    }
    // OpenSSL cannot export parameters for a zero modulus.
    if (EVP_PKEY_get_bits(key) == 0)
    {
      throw std::invalid_argument("RSA modulus out of range");
    }
    // Query the presence of an extra factor without exporting its value.
    OSSL_PARAM extra[] = {
      OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_RSA_FACTOR3, nullptr, 0),
      OSSL_PARAM_construct_end()};
    CHECK1(EVP_PKEY_get_params(key, extra));
    if (OSSL_PARAM_modified(&extra[0]) != 0)
    {
      throw std::invalid_argument("Multi-prime RSA keys are not supported");
    }
    check_rsa_components(
      get_bn_param(OSSL_PKEY_PARAM_RSA_N),
      get_bn_param(OSSL_PKEY_PARAM_RSA_E),
      get_bn_param(OSSL_PKEY_PARAM_RSA_D),
      get_bn_param(OSSL_PKEY_PARAM_RSA_FACTOR1),
      get_bn_param(OSSL_PKEY_PARAM_RSA_FACTOR2),
      get_bn_param(OSSL_PKEY_PARAM_RSA_EXPONENT1),
      get_bn_param(OSSL_PKEY_PARAM_RSA_EXPONENT2),
      get_bn_param(OSSL_PKEY_PARAM_RSA_COEFFICIENT1));
  }

  RSAKeyPair_OpenSSL::RSAKeyPair_OpenSSL(const JsonWebKeyRSAPrivate& jwk)
  {
    if (jwk.kty != JsonWebKeyType::RSA)
    {
      throw std::logic_error("Cannot construct RSA key pair from non-RSA JWK");
    }
    const auto n = rsa_component_from_jwk(jwk.n);
    const auto e = rsa_component_from_jwk(jwk.e);
    const auto d = rsa_component_from_jwk(jwk.d);
    const auto p = rsa_component_from_jwk(jwk.p);
    const auto q = rsa_component_from_jwk(jwk.q);
    const auto dp = rsa_component_from_jwk(jwk.dp);
    const auto dq = rsa_component_from_jwk(jwk.dq);
    const auto qi = rsa_component_from_jwk(jwk.qi);

    // Checked before import, as a provider may replace components it derives.
    check_rsa_components(n, e, d, p, q, dp, dq, qi);

    // The builder preserves secure allocation for the native-endian copies.
    Unique_SSL_OBJECT<OSSL_PARAM_BLD, OSSL_PARAM_BLD_new, OSSL_PARAM_BLD_free>
      builder;
    CHECK1(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_N, n));
    CHECK1(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_E, e));
    CHECK1(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_D, d));
    CHECK1(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_FACTOR1, p));
    CHECK1(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_FACTOR2, q));
    CHECK1(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_EXPONENT1, dp));
    CHECK1(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_EXPONENT2, dq));
    CHECK1(
      OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, qi));
    Unique_SSL_OBJECT<OSSL_PARAM, nullptr, OSSL_PARAM_free> params(
      OSSL_PARAM_BLD_to_param(builder), OSSL_PARAM_free);

    Unique_EVP_PKEY_CTX pctx("RSA");
    CHECK1(EVP_PKEY_fromdata_init(pctx));
    EVP_PKEY* parsed = nullptr;
    const auto rc = EVP_PKEY_fromdata(pctx, &parsed, EVP_PKEY_KEYPAIR, params);
    key.reset(parsed);
    CHECK1(rc);
  }

  std::vector<uint8_t> RSAKeyPair_OpenSSL::rsa_oaep_unwrap(
    const std::vector<uint8_t>& input,
    const std::optional<std::vector<std::uint8_t>>& label)
  {
    const unsigned char* label_ = nullptr;
    size_t label_size = 0;
    if (label.has_value())
    {
      if (label->empty())
      {
        throw std::logic_error("empty wrapping label");
      }
      label_ = label->data();
      label_size = label->size();
    }

    Unique_EVP_PKEY_CTX ctx(key);
    CHECK1(EVP_PKEY_decrypt_init(ctx));
    CHECKPOSITIVE(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING));
    CHECKPOSITIVE(EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()));
    CHECKPOSITIVE(EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()));
    set_rsa_oaep_label(ctx, label_, label_size);

    size_t olen = 0;
    CHECK1(EVP_PKEY_decrypt(ctx, nullptr, &olen, input.data(), input.size()));

    std::vector<uint8_t> output(olen);
    CHECK1(
      EVP_PKEY_decrypt(ctx, output.data(), &olen, input.data(), input.size()));

    output.resize(olen);
    return output;
  }

  Pem RSAKeyPair_OpenSSL::private_key_pem() const
  {
    Unique_BIO buf;

    CHECK1(PEM_write_bio_PrivateKey(
      buf, key, nullptr, nullptr, 0, nullptr, nullptr));

    BUF_MEM* bptr = nullptr;
    BIO_get_mem_ptr(buf, &bptr);
    return {reinterpret_cast<uint8_t*>(bptr->data), bptr->length};
  }

  std::vector<uint8_t> RSAKeyPair_OpenSSL::private_key_der() const
  {
    Unique_BIO buf;

    OpenSSL::CHECK1(i2d_PrivateKey_bio(buf, key));

    BUF_MEM* bptr = nullptr;
    BIO_get_mem_ptr(buf, &bptr);
    return {bptr->data, bptr->data + bptr->length};
  }

  JsonWebKeyRSAPrivate RSAKeyPair_OpenSSL::private_key_jwk(
    const std::optional<std::string>& kid) const
  {
    JsonWebKeyRSAPrivate jwk;
    static_cast<JsonWebKeyRSAPublic&>(jwk) =
      RSAPublicKey_OpenSSL::public_key_jwk(kid);

    Unique_BIGNUM d;
    Unique_BIGNUM p;
    Unique_BIGNUM q;
    Unique_BIGNUM dp;
    Unique_BIGNUM dq;
    Unique_BIGNUM qi;

    d = RSAPublicKey_OpenSSL::get_bn_param(OSSL_PKEY_PARAM_RSA_D);
    p = RSAPublicKey_OpenSSL::get_bn_param(OSSL_PKEY_PARAM_RSA_FACTOR1);
    q = RSAPublicKey_OpenSSL::get_bn_param(OSSL_PKEY_PARAM_RSA_FACTOR2);
    dp = RSAPublicKey_OpenSSL::get_bn_param(OSSL_PKEY_PARAM_RSA_EXPONENT1);
    dq = RSAPublicKey_OpenSSL::get_bn_param(OSSL_PKEY_PARAM_RSA_EXPONENT2);
    qi = RSAPublicKey_OpenSSL::get_bn_param(OSSL_PKEY_PARAM_RSA_COEFFICIENT1);

    jwk.d = ccf::ds::b64url_from_raw(bn_to_bytes(d), false);
    jwk.p = ccf::ds::b64url_from_raw(bn_to_bytes(p), false);
    jwk.q = ccf::ds::b64url_from_raw(bn_to_bytes(q), false);
    jwk.dp = ccf::ds::b64url_from_raw(bn_to_bytes(dp), false);
    jwk.dq = ccf::ds::b64url_from_raw(bn_to_bytes(dq), false);
    jwk.qi = ccf::ds::b64url_from_raw(bn_to_bytes(qi), false);

    return jwk;
  }

  std::vector<uint8_t> RSAKeyPair_OpenSSL::sign(
    std::span<const uint8_t> d, MDType md_type, size_t salt_length) const
  {
    constexpr size_t MAX_SIG_SIZE = 2048;

    std::vector<uint8_t> r(MAX_SIG_SIZE);
    auto hash = OpenSSLHashProvider().hash(d.data(), d.size(), md_type);
    Unique_EVP_PKEY_CTX pctx(key);
    CHECK1(EVP_PKEY_sign_init(pctx));
    CHECKPOSITIVE(EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING));
    if (salt_length > INT_MAX)
    {
      throw std::invalid_argument(std::format(
        "salt_length {} exceeds maximum ({})", salt_length, INT_MAX));
    }
    CHECKPOSITIVE(EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, salt_length));
    CHECKPOSITIVE(EVP_PKEY_CTX_set_signature_md(pctx, get_md_type(md_type)));
    size_t olen = r.size();
    CHECK1(EVP_PKEY_sign(pctx, r.data(), &olen, hash.data(), hash.size()));
    r.resize(olen);
    return r;
  }

  RSAKeyPairPtr make_rsa_key_pair(
    size_t public_key_size, size_t public_exponent)
  {
    return std::make_shared<RSAKeyPair_OpenSSL>(
      public_key_size, public_exponent);
  }

  RSAKeyPairPtr make_rsa_key_pair(const Pem& pem)
  {
    return std::make_shared<RSAKeyPair_OpenSSL>(pem);
  }

  RSAKeyPairPtr make_rsa_key_pair(const JsonWebKeyRSAPrivate& jwk)
  {
    return std::make_shared<RSAKeyPair_OpenSSL>(jwk);
  }
}
