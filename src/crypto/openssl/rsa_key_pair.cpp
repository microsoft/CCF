// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "crypto/openssl/rsa_key_pair.h"

#include "ccf/crypto/openssl/openssl_wrappers.h"
#include "crypto/openssl/bignum.h"
#include "crypto/openssl/hash.h"

#include <climits>
#include <format>
#include <initializer_list>
#include <openssl/core_names.h>
#include <openssl/rsa.h>
#include <utility>

namespace ccf::crypto
{
  using namespace OpenSSL;

  namespace
  {
    using NamedComponent = std::pair<const char*, const BIGNUM*>;

    // Holds a private component, or a value derived from one, and wipes it
    // when it is released.
    struct Unique_SECRET_BIGNUM
      : public Unique_SSL_OBJECT<BIGNUM, BN_new, BN_clear_free>
    {
      using Unique_SSL_OBJECT::Unique_SSL_OBJECT;

      Unique_SECRET_BIGNUM(Unique_BIGNUM&& bn) :
        Unique_SSL_OBJECT(bn.release(), BN_clear_free)
      {}
    };

    // Every component of a valid key is positive and smaller than the
    // modulus. The cost of the key checks grows with the size of the values
    // they are given, so this is enforced before running them.
    void check_rsa_component_ranges(
      const BIGNUM* n, std::initializer_list<NamedComponent> components)
    {
      const auto modulus_bits = BN_num_bits(n);
      if (modulus_bits > OPENSSL_RSA_MAX_MODULUS_BITS)
      {
        throw std::invalid_argument(std::format(
          "RSA modulus of {} bits exceeds the maximum of {} bits",
          modulus_bits,
          OPENSSL_RSA_MAX_MODULUS_BITS));
      }
      for (const auto& [name, component] : components)
      {
        if (
          BN_is_zero(component) != 0 || BN_is_negative(component) != 0 ||
          BN_cmp(component, n) >= 0)
        {
          throw std::invalid_argument(std::format(
            "RSA private key component {} is not in the range (0, n)", name));
        }
      }
    }
  }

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
    // Only two-prime keys are supported, and further primes would not be
    // covered by the range check below.
    BIGNUM* third_factor = nullptr;
    // The absence of the parameter is the expected outcome, and must not
    // leave an error behind.
    ERR_set_mark();
    const auto has_third_factor =
      EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_FACTOR3, &third_factor);
    ERR_pop_to_mark();
    BN_clear_free(third_factor);
    if (has_third_factor == 1)
    {
      throw std::invalid_argument("Multi-prime RSA keys are not supported");
    }
    const auto n = get_bn_param(OSSL_PKEY_PARAM_RSA_N);
    const auto e = get_bn_param(OSSL_PKEY_PARAM_RSA_E);
    const Unique_SECRET_BIGNUM d(get_bn_param(OSSL_PKEY_PARAM_RSA_D));
    const Unique_SECRET_BIGNUM p(get_bn_param(OSSL_PKEY_PARAM_RSA_FACTOR1));
    const Unique_SECRET_BIGNUM q(get_bn_param(OSSL_PKEY_PARAM_RSA_FACTOR2));
    const Unique_SECRET_BIGNUM dp(get_bn_param(OSSL_PKEY_PARAM_RSA_EXPONENT1));
    const Unique_SECRET_BIGNUM dq(get_bn_param(OSSL_PKEY_PARAM_RSA_EXPONENT2));
    const Unique_SECRET_BIGNUM qi(
      get_bn_param(OSSL_PKEY_PARAM_RSA_COEFFICIENT1));
    check_rsa_component_ranges(
      n,
      {{"e", e},
       {"d", d},
       {"p", p},
       {"q", q},
       {"dp", dp},
       {"dq", dq},
       {"qi", qi}});
    // The decoder does not check that the modulus, exponents, factors and CRT
    // parameters are consistent with each other.
    OpenSSL::check_key(key, true);
  }

  RSAKeyPair_OpenSSL::RSAKeyPair_OpenSSL(const JsonWebKeyRSAPrivate& jwk)
  {
    auto d_raw = ccf::ds::raw_from_b64url(jwk.d);
    auto p_raw = ccf::ds::raw_from_b64url(jwk.p);
    auto q_raw = ccf::ds::raw_from_b64url(jwk.q);
    auto dp_raw = ccf::ds::raw_from_b64url(jwk.dp);
    auto dq_raw = ccf::ds::raw_from_b64url(jwk.dq);
    auto qi_raw = ccf::ds::raw_from_b64url(jwk.qi);

    const Unique_SECRET_BIGNUM d(bn_from_bytes(d_raw));
    const Unique_SECRET_BIGNUM p(bn_from_bytes(p_raw));
    const Unique_SECRET_BIGNUM q(bn_from_bytes(q_raw));
    const Unique_SECRET_BIGNUM dp(bn_from_bytes(dp_raw));
    const Unique_SECRET_BIGNUM dq(bn_from_bytes(dq_raw));
    const Unique_SECRET_BIGNUM qi(bn_from_bytes(qi_raw));
    const auto n = bn_from_bytes(ccf::ds::raw_from_b64url(jwk.n));
    const auto e = bn_from_bytes(ccf::ds::raw_from_b64url(jwk.e));
    // This also holds the supplied d to the range a private exponent has to
    // be in, whether or not the provider goes on to use it.
    check_rsa_component_ranges(
      n,
      {{"e", e},
       {"d", d},
       {"p", p},
       {"q", q},
       {"dp", dp},
       {"dq", dq},
       {"qi", qi}});

    // Note: raw vectors are big endians while OSSL_PARAM_construct_BN expects
    // native endianness
    std::vector<uint8_t> d_raw_native(d_raw.size());
    std::vector<uint8_t> p_raw_native(p_raw.size());
    std::vector<uint8_t> q_raw_native(q_raw.size());
    std::vector<uint8_t> dp_raw_native(dp_raw.size());
    std::vector<uint8_t> dq_raw_native(dq_raw.size());
    std::vector<uint8_t> qi_raw_native(qi_raw.size());
    CHECKPOSITIVE(BN_bn2nativepad(d, d_raw_native.data(), d_raw_native.size()));
    CHECKPOSITIVE(BN_bn2nativepad(p, p_raw_native.data(), p_raw_native.size()));
    CHECKPOSITIVE(BN_bn2nativepad(q, q_raw_native.data(), q_raw_native.size()));
    CHECKPOSITIVE(
      BN_bn2nativepad(dp, dp_raw_native.data(), dp_raw_native.size()));
    CHECKPOSITIVE(
      BN_bn2nativepad(dq, dq_raw_native.data(), dq_raw_native.size()));
    CHECKPOSITIVE(
      BN_bn2nativepad(qi, qi_raw_native.data(), qi_raw_native.size()));

    auto [n_raw, e_raw] = rsa_public_raw_from_jwk(jwk);

    // NOLINTBEGIN(cppcoreguidelines-avoid-magic-numbers,readability-magic-numbers)
    OSSL_PARAM params[9];
    params[0] = OSSL_PARAM_construct_BN(
      OSSL_PKEY_PARAM_RSA_N, n_raw.data(), n_raw.size());
    params[1] = OSSL_PARAM_construct_BN(
      OSSL_PKEY_PARAM_RSA_E, e_raw.data(), e_raw.size());
    params[2] = OSSL_PARAM_construct_BN(
      OSSL_PKEY_PARAM_RSA_D, d_raw_native.data(), d_raw_native.size());
    params[3] = OSSL_PARAM_construct_BN(
      OSSL_PKEY_PARAM_RSA_FACTOR1, p_raw_native.data(), p_raw_native.size());
    params[4] = OSSL_PARAM_construct_BN(
      OSSL_PKEY_PARAM_RSA_FACTOR2, q_raw_native.data(), q_raw_native.size());
    params[5] = OSSL_PARAM_construct_BN(
      OSSL_PKEY_PARAM_RSA_EXPONENT1,
      dp_raw_native.data(),
      dp_raw_native.size());
    params[6] = OSSL_PARAM_construct_BN(
      OSSL_PKEY_PARAM_RSA_EXPONENT2,
      dq_raw_native.data(),
      dq_raw_native.size());
    params[7] = OSSL_PARAM_construct_BN(
      OSSL_PKEY_PARAM_RSA_COEFFICIENT1,
      qi_raw_native.data(),
      qi_raw_native.size());
    params[8] = OSSL_PARAM_construct_end();
    // NOLINTEND(cppcoreguidelines-avoid-magic-numbers,readability-magic-numbers)

    Unique_EVP_PKEY_CTX pctx("RSA");
    CHECK1(EVP_PKEY_fromdata_init(pctx));
    EVP_PKEY* parsed = nullptr;
    const auto rc = EVP_PKEY_fromdata(
      pctx, &parsed, EVP_PKEY_KEYPAIR, static_cast<OSSL_PARAM*>(params));
    key.reset(parsed);
    CHECK1(rc);
    OpenSSL::check_key(key, true);

    // The checks above cover the key the provider holds. A provider may derive
    // the private exponent and CRT parameters from the factors rather than
    // import those supplied, so the JWK is also compared against that key.
    const auto differs = [this](const BIGNUM* supplied, const char* name) {
      const Unique_SECRET_BIGNUM held(get_bn_param(name));
      return BN_cmp(supplied, held) != 0;
    };
    // Valid private exponents differ by multiples of lcm(p - 1, q - 1), so d
    // is compared through its residues, which are the CRT exponents.
    const auto d_residue_differs =
      [&d](const BIGNUM* factor, const BIGNUM* crt_exponent) {
        Unique_SECRET_BIGNUM modulus(BN_dup(factor), BN_clear_free);
        CHECK1(BN_sub_word(modulus, 1));
        Unique_SECRET_BIGNUM residue;
        Unique_BN_CTX bn_ctx;
        CHECK1(BN_mod(residue, d, modulus, bn_ctx));
        return BN_cmp(residue, crt_exponent) != 0;
      };
    if (
      differs(n, OSSL_PKEY_PARAM_RSA_N) || differs(e, OSSL_PKEY_PARAM_RSA_E) ||
      differs(p, OSSL_PKEY_PARAM_RSA_FACTOR1) ||
      differs(q, OSSL_PKEY_PARAM_RSA_FACTOR2) ||
      differs(dp, OSSL_PKEY_PARAM_RSA_EXPONENT1) ||
      differs(dq, OSSL_PKEY_PARAM_RSA_EXPONENT2) ||
      differs(qi, OSSL_PKEY_PARAM_RSA_COEFFICIENT1) ||
      d_residue_differs(p, dp) || d_residue_differs(q, dq))
    {
      throw std::invalid_argument(
        "RSA JWK private key components are inconsistent");
    }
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
