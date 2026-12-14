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

#include <openssl/crypto.h>
#include <optional>
#include <string>
#include <tuple>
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
    // The certificates are replaced when a write to the service table
    // commits, while requests on other threads read them. Once the identity
    // is shared between threads they are accessed through locked_certs() or
    // locked_certs_mut(). The keys do not change by then.
    mutable ccf::ds::Mutex certs_lock;

    using Certs = std::pair<ccf::crypto::Pem, std::optional<ccf::crypto::Pem>>;

    // Renewal reads the subject of the current certificate, without holding
    // the lock while the new certificate is signed
    [[nodiscard]] std::vector<uint8_t> subject_der() const
    {
      const ccf::crypto::Pem current = locked_certs().cert;
      return ccf::crypto::make_verifier(current)->subject_der();
    }

    [[nodiscard]] Certs copy_certs() const
    {
      const auto certs = locked_certs();
      return {certs.cert, certs.pq_cert};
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
      // The certificates are copied one identity at a time, so that no two
      // locks are held together
      return this == &other ||
        (priv_key == other.priv_key && pq_priv_key == other.pq_priv_key &&
         copy_certs() == other.copy_certs());
    }

    NetworkIdentity(
      const std::string& subject_name,
      ccf::crypto::CurveID curve_id,
      std::optional<ccf::crypto::MLDSAParameterSet> pq_parameter_set,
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
      if (pq_parameter_set.has_value())
      {
        create_pq_identity(
          subject_name,
          pq_parameter_set.value(),
          valid_from,
          validity_period_days);
      }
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

    NetworkIdentity(const NetworkIdentity& other) :
      priv_key(other.priv_key),
      pq_priv_key(other.pq_priv_key)
    {
      std::tie(cert, pq_cert) = other.copy_certs();
    }

    NetworkIdentity& operator=(const NetworkIdentity& other)
    {
      if (this != &other)
      {
        priv_key = other.priv_key;
        pq_priv_key = other.pq_priv_key;
        auto other_certs = other.copy_certs();
        auto certs = locked_certs_mut();
        certs.cert = std::move(other_certs.first);
        certs.pq_cert = std::move(other_certs.second);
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
      if (!pq_priv_key.has_value())
      {
        return nullptr;
      }
      return ccf::crypto::make_mldsa_key_pair(pq_priv_key.value());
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
}
