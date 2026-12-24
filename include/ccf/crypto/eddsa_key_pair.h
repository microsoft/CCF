// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/crypto/curve.h"
#include "ccf/crypto/eddsa_public_key.h"
#include "ccf/crypto/jwk.h"
#include "ccf/crypto/pem.h"
#include "ccf/crypto/san.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ccf::crypto
{
  class EdDSAKeyPair
  {
  public:
    virtual ~EdDSAKeyPair() = default;

    /**
     * Get the private key in PEM format
     */
    [[nodiscard]] virtual Pem private_key_pem() const = 0;

    /**
     * Get the public key in PEM format
     */
    [[nodiscard]] virtual Pem public_key_pem() const = 0;

    [[nodiscard]] virtual std::vector<uint8_t> sign(
      std::span<const uint8_t> d) const = 0;

    virtual bool verify(
      const uint8_t* contents,
      size_t contents_size,
      const uint8_t* signature,
      size_t signature_size) = 0;

    virtual bool verify(
      const std::vector<uint8_t>& contents,
      const std::vector<uint8_t>& signature)
    {
      return verify(
        contents.data(), contents.size(), signature.data(), signature.size());
    }

    [[nodiscard]] virtual CurveID get_curve_id() const = 0;

    [[nodiscard]] virtual JsonWebKeyEdDSAPrivate private_key_jwk_eddsa(
      const std::optional<std::string>& kid = std::nullopt) const = 0;
  };

  using EdDSAPublicKeyPtr = std::shared_ptr<EdDSAPublicKey>;
  using EdDSAKeyPairPtr = std::shared_ptr<EdDSAKeyPair>;

  /**
   * Create a public / private EdDSA public key from existing public key data
   *
   * Currently only Curve25519 is supported.
   *
   * @throws std::logic_error if the key is neither an Ed25519 nor an X25519
   * key
   */
  EdDSAPublicKeyPtr make_eddsa_public_key(const Pem& pem);

  /**
   * Create a public / private EdDSA public key from existing
   * JsonWebKeyEdDSAPublic object
   *
   * Currently only Curve25519 is supported.
   */
  EdDSAPublicKeyPtr make_eddsa_public_key(const JsonWebKeyEdDSAPublic& jwk);

  /**
   * Create a new public / private EdDSA key pair on specified curve and
   * implementation
   *
   * @param curve_id Elliptic curve to use. Currently only CURVE25519 is
   * supported.
   * @return Key pair
   */
  EdDSAKeyPairPtr make_eddsa_key_pair(CurveID curve_id = CurveID::CURVE25519);

  /**
   * Create a public / private EdDSA key pair from existing private key data
   *
   * Currently only Curve25519 is supported.
   *
   * @throws std::logic_error if the key is neither an Ed25519 nor an X25519
   * key
   */
  EdDSAKeyPairPtr make_eddsa_key_pair(const Pem& pem);

  /**
   * Create a public / private EdDSA key pair from existing
   * JsonWebKeyEdDSAPrivate object
   *
   * Currently only Curve25519 is supported.
   *
   * @throws std::invalid_argument if x is not the public key of d
   */
  EdDSAKeyPairPtr make_eddsa_key_pair(const JsonWebKeyEdDSAPrivate& jwk);
}
