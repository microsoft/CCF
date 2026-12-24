// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "ccf/crypto/openssl/openssl_wrappers.h"
#include "crypto/openssl/eddsa_key_pair.h"
#include "crypto/openssl/hash.h"
#include "ds/internal_logger.h"

#include <format>
#include <utility>

namespace ccf::crypto
{
  using namespace OpenSSL;

  EdDSAPublicKey_OpenSSL::EdDSAPublicKey_OpenSSL(const Pem& pem)
  {
    Unique_BIO mem(pem);
    Unique_PKEY pkey(mem);
    // A key of another family would otherwise verify signatures of that
    // family's algorithm.
    const auto base_id = EVP_PKEY_get_base_id(pkey);
    if (base_id != EVP_PKEY_ED25519 && base_id != EVP_PKEY_X25519)
    {
      throw std::logic_error(
        "Cannot construct EdDSAPublicKey_OpenSSL from non-EdDSA key");
    }
    key = pkey.release();
  }

  EdDSAPublicKey_OpenSSL::EdDSAPublicKey_OpenSSL(
    const JsonWebKeyEdDSAPublic& jwk)
  {
    if (jwk.kty != JsonWebKeyType::OKP)
    {
      throw std::logic_error(
        "Cannot construct EdDSA public key from non-OKP JWK");
    }

    int curve = 0;
    if (jwk.crv == JsonWebKeyEdDSACurve::ED25519)
    {
      curve = EVP_PKEY_ED25519;
    }
    else if (jwk.crv == JsonWebKeyEdDSACurve::X25519)
    {
      curve = EVP_PKEY_X25519;
    }
    else
    {
      throw std::logic_error(
        "Cannot construct EdDSA key pair from JWK that is neither Ed25519 nor "
        "X25519");
    }

    auto x_raw = ccf::ds::raw_from_b64url(jwk.x);
    key =
      EVP_PKEY_new_raw_public_key(curve, nullptr, x_raw.data(), x_raw.size());
    if (key == nullptr)
    {
      throw std::logic_error(std::format(
        "Error constructing EdDSA public key from JWK: {}",
        OpenSSL::first_error()));
    }
  }

  EdDSAPublicKey_OpenSSL::EdDSAPublicKey_OpenSSL(Unique_PKEY&& pkey) :
    key(pkey.release())
  {}

  EdDSAPublicKey_OpenSSL::~EdDSAPublicKey_OpenSSL()
  {
    if (key != nullptr)
    {
      EVP_PKEY_free(key);
    }
  }

  Pem EdDSAPublicKey_OpenSSL::public_key_pem() const
  {
    Unique_BIO buf;

    OpenSSL::CHECK1(PEM_write_bio_PUBKEY(buf, key));

    BUF_MEM* bptr = nullptr;
    BIO_get_mem_ptr(buf, &bptr);
    return {reinterpret_cast<uint8_t*>(bptr->data), bptr->length};
  }

  bool EdDSAPublicKey_OpenSSL::verify(
    const uint8_t* contents,
    size_t contents_size,
    const uint8_t* signature,
    size_t signature_size)
  {
    Unique_EVP_MD_CTX ctx;
    EVP_PKEY_CTX* pkctx = nullptr;

    OpenSSL::CHECK1(EVP_DigestVerifyInit(ctx, &pkctx, nullptr, nullptr, key));

    const auto rc =
      EVP_DigestVerify(ctx, signature, signature_size, contents, contents_size);
    if (rc != 1)
    {
      const auto error = OpenSSL::first_error();
      LOG_DEBUG_FMT("OpenSSL signature verification failure: {}", error);
      return false;
    }
    return true;
  }

  int EdDSAPublicKey_OpenSSL::get_openssl_group_id(CurveID gid)
  {
    switch (gid)
    {
      case CurveID::CURVE25519:
      {
        return EVP_PKEY_ED25519;
      }
      case CurveID::X25519:
      {
        return EVP_PKEY_X25519;
      }
      case CurveID::NONE:
      case CurveID::SECP384R1:
      case CurveID::SECP256R1:
      case CurveID::SECP521R1:
      {
        throw std::logic_error(std::format(
          "unsupported OpenSSL CurveID {}", std::to_underlying(gid)));
      }
    }
    return NID_undef;
  }

  CurveID EdDSAPublicKey_OpenSSL::get_curve_id() const
  {
    int nid = EVP_PKEY_id(key);
    switch (nid)
    {
      case NID_ED25519:
      {
        return CurveID::CURVE25519;
      }
      case NID_X25519:
      {
        return CurveID::X25519;
      }
      default:
      {
        throw std::runtime_error(std::format("Unknown OpenSSL curve {}", nid));
      }
    }
    return CurveID::NONE;
  }

  JsonWebKeyEdDSAPublic EdDSAPublicKey_OpenSSL::public_key_jwk_eddsa(
    const std::optional<std::string>& kid) const
  {
    JsonWebKeyEdDSAPublic jwk;
    std::vector<uint8_t> raw_pub(EVP_PKEY_size(key));
    size_t raw_pub_len = raw_pub.size();
    OpenSSL::CHECK1(
      EVP_PKEY_get_raw_public_key(key, raw_pub.data(), &raw_pub_len));
    raw_pub.resize(raw_pub_len);
    jwk.x = ccf::ds::b64url_from_raw(raw_pub, false);
    jwk.crv = curve_id_to_jwk_eddsa_curve(get_curve_id());
    jwk.kid = kid;
    jwk.kty = JsonWebKeyType::OKP;
    return jwk;
  }
}
