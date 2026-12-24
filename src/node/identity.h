// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/cose_signatures_config.h"
#include "ccf/crypto/curve.h"
#include "ccf/crypto/mldsa_key_pair.h"
#include "ccf/crypto/verifier.h"
#include "ccf/ds/locking.h"
#include "ccf/ds/thread_safety.h"
#include "crypto/certs.h"
#include "crypto/openssl/ec_key_pair.h"
#include "ds/internal_logger.h"

#include <mutex>
#include <openssl/crypto.h>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace ccf
{
  struct NetworkIdentity
  {
    ccf::crypto::Pem priv_key;
    ccf::crypto::Pem cert;
    std::optional<ccf::crypto::Pem> pq_priv_key = std::nullopt;
    std::optional<ccf::crypto::Pem> pq_cert = std::nullopt;

  private:
    // A pending key is local to this node, never copied or serialised.
    ccf::crypto::MLDSAKeyPairPtr pending_pq_key;
    // Protects the certificates and the transition from pending to active.
    mutable ccf::ds::Mutex certs_lock;

    // Renewal reads the subject of the current certificate, without holding
    // the lock while the new certificate is signed
    [[nodiscard]] std::vector<uint8_t> subject_der() const
    {
      const ccf::crypto::Pem current = locked_certs().cert;
      return ccf::crypto::make_verifier(current)->subject_der();
    }

  public:
    /// Holds the lock of the certificates of an identity for as long as it
    /// lives. References taken from it must not outlive it, and the identity
    /// must not be locked again while it lives, including by another call in
    /// the same expression.
    template <typename Cert, typename PQCert>
    class CCF_SCOPED_CAPABILITY LockedCerts
    {
    private:
      ccf::ds::Mutex& lock;

    public:
      Cert& cert;
      PQCert& pq_cert;

      LockedCerts(ccf::ds::Mutex& lock_, Cert& cert_, PQCert& pq_cert_)
        CCF_ACQUIRE(lock_) :
        lock(lock_),
        cert(cert_),
        pq_cert(pq_cert_)
      {
        lock.lock();
      }

      ~LockedCerts() CCF_RELEASE()
      {
        lock.unlock();
      }

      LockedCerts(const LockedCerts&) = delete;
      LockedCerts& operator=(const LockedCerts&) = delete;
    };

    using ConstLockedCerts = LockedCerts<
      const ccf::crypto::Pem,
      const std::optional<ccf::crypto::Pem>>;
    using MutLockedCerts =
      LockedCerts<ccf::crypto::Pem, std::optional<ccf::crypto::Pem>>;

    /// The certificates, locked for reading
    [[nodiscard]] ConstLockedCerts locked_certs() const CCF_ACQUIRE(certs_lock)
    {
      return {certs_lock, cert, pq_cert};
    }

    /// The certificates, locked for replacing them
    [[nodiscard]] MutLockedCerts locked_certs_mut() CCF_ACQUIRE(certs_lock)
    {
      return {certs_lock, cert, pq_cert};
    }

    bool operator==(const NetworkIdentity& other) const
    {
      if (this == &other)
      {
        return true;
      }
      std::scoped_lock guard(certs_lock, other.certs_lock);
      return priv_key == other.priv_key && pq_priv_key == other.pq_priv_key &&
        cert == other.cert && pq_cert == other.pq_cert;
    }

    NetworkIdentity(
      const std::string& subject_name,
      ccf::crypto::CurveID curve_id,
      ccf::crypto::MLDSAParameterSet pq_parameter_set,
      const std::string& valid_from,
      size_t validity_period_days)
    {
      auto identity_key_pair =
        std::make_shared<ccf::crypto::ECKeyPair_OpenSSL>(curve_id);
      priv_key = identity_key_pair->private_key_pem();

      cert = ccf::crypto::create_self_signed_cert(
        identity_key_pair,
        subject_name,
        {} /* SAN */,
        valid_from,
        validity_period_days);
      create_pq_identity(
        subject_name, pq_parameter_set, valid_from, validity_period_days);
    }

    NetworkIdentity(
      const std::vector<uint8_t>& subject_name_der,
      ccf::crypto::CurveID curve_id,
      ccf::crypto::MLDSAParameterSet pq_parameter_set,
      const std::string& valid_from,
      size_t validity_period_days)
    {
      auto identity_key_pair =
        std::make_shared<ccf::crypto::ECKeyPair_OpenSSL>(curve_id);
      priv_key = identity_key_pair->private_key_pem();

      cert = ccf::crypto::create_self_signed_cert(
        identity_key_pair,
        subject_name_der,
        {} /* SAN */,
        valid_from,
        validity_period_days);
      create_pq_identity(
        subject_name_der, pq_parameter_set, valid_from, validity_period_days);
    }

    NetworkIdentity(const NetworkIdentity& other)
    {
      *this = other;
    }

    NetworkIdentity& operator=(const NetworkIdentity& other)
    {
      if (this != &other)
      {
        std::scoped_lock guard(certs_lock, other.certs_lock);
        pending_pq_key.reset();
        priv_key = other.priv_key;
        pq_priv_key = other.pq_priv_key;
        cert = other.cert;
        pq_cert = other.pq_cert;
      }
      return *this;
    }

    NetworkIdentity() = default;

    virtual ~NetworkIdentity()
    {
      OPENSSL_cleanse(priv_key.data(), priv_key.size());
      if (pq_priv_key.has_value())
      {
        OPENSSL_cleanse(pq_priv_key->data(), pq_priv_key->size());
      }
    }

    ccf::crypto::Pem renew_certificate(
      const std::string& valid_from, size_t validity_period_days)
    {
      return ccf::crypto::create_self_signed_cert(
        get_key_pair(),
        subject_der(),
        {} /* SAN */,
        valid_from,
        validity_period_days);
    }

    /// Re-issues the ML-DSA certificate with the service certificate's
    /// subject; nullopt without an ML-DSA key.
    [[nodiscard]] std::optional<ccf::crypto::Pem> renew_pq_certificate(
      const std::string& valid_from, size_t validity_period_days) const
    {
      const auto key_pair = get_pq_key_pair();
      if (key_pair == nullptr)
      {
        return std::nullopt;
      }
      return ccf::crypto::create_self_signed_cert(
        key_pair,
        subject_der(),
        {} /* SAN */,
        valid_from,
        validity_period_days);
    }

    void set_certificate(const ccf::crypto::Pem& new_cert)
    {
      locked_certs_mut().cert = new_cert;
    }

    void set_committed_certificates(
      ccf::crypto::Pem new_cert, std::optional<ccf::crypto::Pem> new_pq_cert)
    {
      std::scoped_lock guard(certs_lock);
      if (new_pq_cert && pending_pq_key)
      {
        if (
          ccf::crypto::make_verifier(*new_pq_cert)->public_key_der() !=
          pending_pq_key->public_key_der())
        {
          throw std::logic_error(
            "Committed ML-DSA certificate does not match the pending key");
        }
        pq_priv_key = pending_pq_key->private_key_pem();
        pending_pq_key.reset();
      }
      cert = std::move(new_cert);
      pq_cert = std::move(new_pq_cert);
    }

    void set_pq_certificate(const std::optional<ccf::crypto::Pem>& new_pq_cert)
    {
      locked_certs_mut().pq_cert = new_pq_cert;
    }

    std::shared_ptr<ccf::crypto::ECKeyPair_OpenSSL> get_key_pair()
    {
      return std::make_shared<ccf::crypto::ECKeyPair_OpenSSL>(priv_key);
    }

    /// The ML-DSA service key, or nullptr for a classical-only service.
    [[nodiscard]] ccf::crypto::MLDSAKeyPairPtr get_pq_key_pair() const
    {
      std::scoped_lock guard(certs_lock);
      if (!pq_priv_key.has_value())
      {
        return nullptr;
      }
      return ccf::crypto::make_mldsa_key_pair(pq_priv_key.value());
    }

    [[nodiscard]] ccf::crypto::MLDSAKeyPairPtr get_pending_pq_key() const
    {
      std::scoped_lock guard(certs_lock);
      return pending_pq_key;
    }

    [[nodiscard]] ccf::crypto::MLDSAKeyPairPtr get_or_create_pending_pq_key(
      ccf::crypto::MLDSAParameterSet parameter_set)
    {
      std::scoped_lock guard(certs_lock);
      if (pq_priv_key)
      {
        throw std::logic_error("The service already has a PQ identity");
      }
      // Concurrent proposals and retries must prepare the same signing key.
      if (!pending_pq_key)
      {
        pending_pq_key = ccf::crypto::make_mldsa_key_pair(parameter_set);
      }
      return pending_pq_key;
    }

  private:
    template <typename SubjectName>
    void create_pq_identity(
      const SubjectName& subject_name,
      ccf::crypto::MLDSAParameterSet pq_parameter_set,
      const std::string& valid_from,
      size_t validity_period_days)
    {
      auto pq_key_pair = ccf::crypto::make_mldsa_key_pair(pq_parameter_set);
      pq_priv_key = pq_key_pair->private_key_pem();
      pq_cert = ccf::crypto::create_self_signed_cert(
        pq_key_pair,
        subject_name,
        {} /* SAN */,
        valid_from,
        validity_period_days);
    }
  };

  // Whether the current service identity received in a join response is
  // consistent, and is the one the operator configured. Compares public keys
  // rather than certificates, as renewal re-issues a certificate for the same
  // key. Throws if a key is unreadable.
  inline bool received_identity_matches_configured(
    const NetworkIdentity& received_identity,
    const std::vector<uint8_t>& configured_service_cert,
    const std::optional<std::vector<uint8_t>>& configured_pq_service_cert)
  {
    const auto certificate_key = [](const ccf::crypto::Pem& cert) {
      return ccf::crypto::public_key_der_from_cert(
        ccf::crypto::cert_pem_to_der(cert));
    };

    const auto key = ccf::crypto::make_ec_key_pair(received_identity.priv_key)
                       ->public_key_der();
    if (key != certificate_key(ccf::crypto::Pem(configured_service_cert)))
    {
      LOG_FAIL_FMT(
        "Service does not match the configured service certificate: the "
        "service has another identity");
      return false;
    }
    if (key != certificate_key(received_identity.cert))
    {
      LOG_FAIL_FMT(
        "Service does not match the configured service certificate: the "
        "received service certificate is for another key");
      return false;
    }

    if (
      received_identity.pq_priv_key.has_value() !=
      received_identity.pq_cert.has_value())
    {
      LOG_FAIL_FMT(
        "Received an ML-DSA service {} without its {}",
        received_identity.pq_cert.has_value() ? "certificate" : "key",
        received_identity.pq_cert.has_value() ? "key" : "certificate");
      return false;
    }
    if (!received_identity.pq_priv_key.has_value())
    {
      if (configured_pq_service_cert.has_value())
      {
        LOG_FAIL_FMT(
          "Service does not match the configured ML-DSA service certificate: "
          "the service has no ML-DSA identity");
        return false;
      }
      return true;
    }

    const auto pq_key = received_identity.get_pq_key_pair()->public_key_der();
    if (pq_key != certificate_key(received_identity.pq_cert.value()))
    {
      LOG_FAIL_FMT(
        "Received an ML-DSA service certificate which is for another key");
      return false;
    }
    if (
      configured_pq_service_cert.has_value() &&
      pq_key !=
        certificate_key(ccf::crypto::Pem(configured_pq_service_cert.value())))
    {
      LOG_FAIL_FMT(
        "Service does not match the configured ML-DSA service certificate: "
        "the service has another ML-DSA identity");
      return false;
    }
    return true;
  }
}
