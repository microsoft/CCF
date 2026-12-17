// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/crypto/mldsa_public_key.h"
#include "ccf/crypto/openssl/openssl_wrappers.h"

#include <optional>

namespace ccf::crypto
{
  class MLDSAPublicKey_OpenSSL : public MLDSAPublicKey
  {
  protected:
    OpenSSL::Unique_PKEY key{nullptr, EVP_PKEY_free, false};

    MLDSAPublicKey_OpenSSL() = default;

  public:
    explicit MLDSAPublicKey_OpenSSL(EVP_PKEY* pk);
    explicit MLDSAPublicKey_OpenSSL(OpenSSL::Unique_PKEY&& pk);
    explicit MLDSAPublicKey_OpenSSL(
      const Pem& pem, std::optional<MLDSAParameterSet> expected = std::nullopt);
    explicit MLDSAPublicKey_OpenSSL(
      std::span<const uint8_t> der,
      std::optional<MLDSAParameterSet> expected = std::nullopt);
    MLDSAPublicKey_OpenSSL(const MLDSAPublicKey_OpenSSL&) = delete;
    MLDSAPublicKey_OpenSSL& operator=(const MLDSAPublicKey_OpenSSL&) = delete;
    ~MLDSAPublicKey_OpenSSL() override = default;

    /// Import a FIPS 204 encoded public key of the given parameter set.
    static std::shared_ptr<MLDSAPublicKey_OpenSSL> from_raw(
      std::span<const uint8_t> raw_public_key, MLDSAParameterSet parameter_set);

    [[nodiscard]] MLDSAParameterSet get_parameter_set() const override;

    [[nodiscard]] Pem public_key_pem() const override;
    [[nodiscard]] std::vector<uint8_t> public_key_der() const override;
    [[nodiscard]] std::vector<uint8_t> public_key_raw() const override;
    [[nodiscard]] JsonWebKeyAKPPublic public_key_jwk(
      const std::optional<std::string>& kid = std::nullopt) const override;

    [[nodiscard]] bool verify(
      std::span<const uint8_t> contents,
      std::span<const uint8_t> signature,
      std::span<const uint8_t> context = {}) override;
  };
}
