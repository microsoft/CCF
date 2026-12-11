// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "crypto/openssl/verifier.h"

#include "ccf/crypto/ec_public_key.h"
#include "ccf/crypto/openssl/openssl_wrappers.h"
#include "crypto/openssl/ec_public_key.h"
#include "crypto/openssl/mldsa.h"
#include "crypto/openssl/mldsa_public_key.h"
#include "crypto/openssl/rsa_public_key.h"
#include "ds/internal_logger.h"
#include "x509_time.h"

#include <algorithm>
#include <format>
#include <openssl/evp.h>
#include <openssl/ossl_typ.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

namespace
{
  using namespace ccf::crypto;
  using namespace ccf::crypto::OpenSSL;

  enum class CertificateFormat : uint8_t
  {
    AUTO,
    PEM,
    DER
  };

  // Parse a certificate in the selected format, whatever its public key type
  Unique_X509 parse_x509(
    const std::vector<uint8_t>& c, CertificateFormat format)
  {
    Unique_BIO certbio(c);
    Unique_X509 cert(certbio, format != CertificateFormat::DER);
    if (cert == nullptr && format == CertificateFormat::AUTO)
    {
      BIO_reset(certbio);
      cert = Unique_X509(certbio, false);
    }
    if (cert == nullptr)
    {
      throw std::invalid_argument(
        std::format("OpenSSL error: {}", OpenSSL::first_error()));
    }
    return cert;
  }

  std::vector<uint8_t> x509_to_der(const X509* cert)
  {
    Unique_BIO mem;
    CHECK1(i2d_X509_bio(mem, cert));

    BUF_MEM* bptr = nullptr;
    CHECKPOSITIVE(BIO_get_mem_ptr(mem, &bptr));
    CHECKNULL(bptr);
    return {
      reinterpret_cast<uint8_t*>(bptr->data),
      reinterpret_cast<uint8_t*>(bptr->data) + bptr->length};
  }

  Pem x509_to_pem(const X509* cert)
  {
    Unique_BIO mem;
    CHECK1(PEM_write_bio_X509(mem, cert));

    BUF_MEM* bptr = nullptr;
    CHECKPOSITIVE(BIO_get_mem_ptr(mem, &bptr));
    CHECKNULL(bptr);
    return {reinterpret_cast<uint8_t*>(bptr->data), bptr->length};
  }

  using TimePoint = ccf::nonstd::SystemClock::time_point;

  std::pair<TimePoint, TimePoint> validity_time_points(const X509* cert)
  {
    return {
      ccf::ds::time_point_from_string(
        to_x509_time_string(X509_get0_notBefore(cert))),
      ccf::ds::time_point_from_string(
        to_x509_time_string(X509_get0_notAfter(cert)))};
  }

  // Both ends of the validity period are included. Before it starts, the whole
  // period remains; after it ends, or if it is inverted, nothing does.
  size_t remaining_seconds_of(
    const TimePoint& from, const TimePoint& to, const TimePoint& now)
  {
    const auto effective_now = std::max(now, from);
    const auto remaining =
      std::chrono::duration_cast<std::chrono::seconds>(to - effective_now)
        .count() +
      1;
    return remaining > 0 ? static_cast<size_t>(remaining) : 0;
  }
}

namespace ccf::crypto
{
  using namespace OpenSSL;

  Pem cert_der_to_pem(const std::vector<uint8_t>& der)
  {
    return x509_to_pem(parse_x509(der, CertificateFormat::DER));
  }

  std::vector<uint8_t> cert_pem_to_der(const Pem& pem)
  {
    return x509_to_der(parse_x509(pem.raw(), CertificateFormat::PEM));
  }

  Verifier_OpenSSL::Verifier_OpenSSL(const std::vector<uint8_t>& c) :
    cert(parse_x509(c, CertificateFormat::AUTO))
  {
    EVP_PKEY* pk = X509_get_pubkey(cert);
    if (pk == nullptr)
    {
      throw std::invalid_argument(std::format(
        "OpenSSL error loading certificate public key: {}",
        OpenSSL::first_error()));
    }

    // The constructed public key takes ownership of pk, so it is only freed
    // here on the branch where no public key is constructed.
    auto base_id = EVP_PKEY_get_base_id(pk);
    if (base_id == EVP_PKEY_EC)
    {
      public_key = std::make_shared<ECPublicKey_OpenSSL>(pk);
    }
    else if (base_id == EVP_PKEY_RSA)
    {
      public_key = std::make_shared<RSAPublicKey_OpenSSL>(pk);
    }
    // Provider-native ML-DSA keys have no legacy base id.
    else if (mldsa::find_parameter_set(pk).has_value())
    {
      public_key = std::make_shared<MLDSAPublicKey_OpenSSL>(pk);
    }
    else
    {
      EVP_PKEY_free(pk);
      throw std::logic_error("unsupported public key type");
    }
  }

  Verifier_OpenSSL::~Verifier_OpenSSL() = default;

  std::vector<uint8_t> Verifier_OpenSSL::cert_der()
  {
    return x509_to_der(cert);
  }

  Pem Verifier_OpenSSL::cert_pem()
  {
    return x509_to_pem(cert);
  }

  bool Verifier_OpenSSL::verify_certificate(
    const std::vector<const Pem*>& trusted_certs,
    const std::vector<const Pem*>& chain,
    bool ignore_time)
  {
    // Rejections are reported through the return value, but some, such as an
    // unparseable certificate or a bad signature, also queue OpenSSL errors.
    // Log and remove any, so that a later, unrelated, failure on this thread
    // does not report them. Most rejections, such as an expired certificate,
    // queue none.
    const auto log_queued_error = []() {
      if (ERR_peek_error() != 0)
      {
        const auto error = OpenSSL::first_error();
        LOG_DEBUG_FMT("OpenSSL error: {}", error);
      }
    };

    Unique_X509_STORE store;
    Unique_X509_STORE_CTX store_ctx;

    for (const auto& pem : trusted_certs)
    {
      Unique_BIO tcbio(*pem);
      Unique_X509 tc(tcbio, true);
      if (tc == nullptr)
      {
        LOG_DEBUG_FMT("Failed to load certificate from PEM: {}", pem->str());
        log_queued_error();
        return false;
      }

      auto rc = X509_check_ca(tc);
      // trusted certs should be a CA
      // (x509v3 basic constraints CA:TRUE or self-signed x509v1)
      // Excludes KeyUsage extensions and outdated Netscape extensions
      auto is_ca = (rc == 1 || rc == 3);
      if (!is_ca)
      {
        LOG_DEBUG_FMT("Trusted certificate is not a CA: {}", pem->str());
        log_queued_error();
        return false;
      }

      CHECK1(X509_STORE_add_cert(store, tc));
    }

    Unique_STACK_OF_X509 chain_stack;
    for (const auto& pem : chain)
    {
      Unique_BIO certbio(*pem);
      Unique_X509 chain_cert(certbio, true);
      if (chain_cert == nullptr)
      {
        LOG_DEBUG_FMT("Failed to load certificate from PEM: {}", pem->str());
        log_queued_error();
        return false;
      }

      CHECKPOSITIVE(sk_X509_push(chain_stack, chain_cert));
      (void)chain_cert.release();
    }

    // Allow to use intermediate CAs as trust anchors
    CHECK1(X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN));

    CHECK1(X509_STORE_CTX_init(store_ctx, store, cert, chain_stack));

    if (ignore_time)
    {
      X509_VERIFY_PARAM* param = nullptr;
      CHECKNULL(param = X509_VERIFY_PARAM_new());
      CHECK1(X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_NO_CHECK_TIME));
      X509_VERIFY_PARAM_set_depth(param, 1);
      X509_STORE_CTX_set0_param(store_ctx, param);
    }

    auto valid = X509_verify_cert(store_ctx) == 1;
    // Chain building can also queue errors for candidate issuers that it
    // rejects, even when verification then succeeds.
    log_queued_error();
    if (!valid)
    {
      auto error = X509_STORE_CTX_get_error(store_ctx);
      const auto* msg = X509_verify_cert_error_string(error);
      LOG_DEBUG_FMT("Failed to verify certificate: {}", msg);
      LOG_DEBUG_FMT("Target: {}", cert_pem().str());
      for (const auto* pem : chain)
      {
        LOG_DEBUG_FMT("Chain: {}", pem->str());
      }
      for (const auto* pem : trusted_certs)
      {
        LOG_DEBUG_FMT("Trusted: {}", pem->str());
      }
    }
    return valid;
  }

  bool Verifier_OpenSSL::is_self_signed() const
  {
    return (X509_get_extension_flags(cert) & EXFLAG_SS) != 0U;
  }

  std::string Verifier_OpenSSL::serial_number() const
  {
    const ASN1_INTEGER* sn = X509_get0_serialNumber(cert);
    Unique_BIO mem;
    CHECKPOSITIVE(i2a_ASN1_INTEGER(mem, sn));
    BUF_MEM* bptr = nullptr;
    CHECK1(BIO_get_mem_ptr(mem, &bptr));
    return {bptr->data, bptr->length};
  }

  std::pair<std::string, std::string> Verifier_OpenSSL::validity_period() const
  {
    return std::make_pair(
      to_x509_time_string(X509_get0_notBefore(cert)),
      to_x509_time_string(X509_get0_notAfter(cert)));
  }

  std::string Verifier_OpenSSL::subject() const
  {
    X509_NAME* name = X509_get_subject_name(cert);
    Unique_BIO mem;
    // With flags == XN_FLAG_COMPAT (0), this returns 1 on success.
    CHECK1(X509_NAME_print_ex(mem, name, 0, 0));
    BUF_MEM* bptr = nullptr;
    CHECK1(BIO_get_mem_ptr(mem, &bptr));
    return {bptr->data, bptr->length};
  }

  std::vector<uint8_t> Verifier_OpenSSL::subject_der() const
  {
    const unsigned char* der = nullptr;
    size_t der_size = 0;
    CHECK1(X509_NAME_get0_der(X509_get_subject_name(cert), &der, &der_size));
    return {der, der + der_size};
  }

  std::vector<uint8_t> Verifier_OpenSSL::issuer_der() const
  {
    const unsigned char* der = nullptr;
    size_t der_size = 0;
    CHECK1(X509_NAME_get0_der(X509_get_issuer_name(cert), &der, &der_size));
    return {der, der + der_size};
  }

  bool Verifier_OpenSSL::is_signed_by(const Pem& public_key) const
  {
    Unique_BIO mem(public_key);
    Unique_PKEY key(mem);

    // 1 only if the signature verifies. A mismatch is 0 and queues an error,
    // which is removed so that a later, unrelated, failure on this thread
    // does not report it. Errors queued before this call are kept.
    ERR_set_mark();
    const auto valid = X509_verify(cert, key) == 1;
    if (valid)
    {
      ERR_clear_last_mark();
    }
    else
    {
      ERR_pop_to_mark();
    }
    return valid;
  }

  size_t Verifier_OpenSSL::remaining_seconds(
    const ccf::nonstd::SystemClock::time_point& now) const
  {
    const auto [from, to] = validity_time_points(cert);
    return remaining_seconds_of(from, to, now);
  }

  double Verifier_OpenSSL::remaining_percentage(
    const ccf::nonstd::SystemClock::time_point& now) const
  {
    const auto [from, to] = validity_time_points(cert);
    const auto total_sec =
      std::chrono::duration_cast<std::chrono::seconds>(to - from).count() + 1;
    if (total_sec <= 0)
    {
      // Inverted validity period, so the certificate is never valid
      return 0.0;
    }
    return static_cast<double>(remaining_seconds_of(from, to, now)) /
      static_cast<double>(total_sec);
  }
}
