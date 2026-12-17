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

#include <memory>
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
    // History shares these keys. Only the serving PEMs above are copied or
    // serialised, never keys held ahead of the committed prefix.
    std::shared_ptr<ccf::crypto::ECKeyPair_OpenSSL> held_key;
    ccf::crypto::Pem held_cert;
    ccf::crypto::MLDSAKeyPairPtr held_pq_key;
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

    class CCF_SCOPED_CAPABILITY LockedServing
    {
    private:
      ccf::ds::Mutex& lock;

    public:
      const ccf::crypto::Pem& priv_key;
      const ccf::crypto::Pem& cert;
      const std::optional<ccf::crypto::Pem>& pq_priv_key;
      const std::optional<ccf::crypto::Pem>& pq_cert;

      LockedServing(
        ccf::ds::Mutex& lock_,
        const ccf::crypto::Pem& priv_key_,
        const ccf::crypto::Pem& cert_,
        const std::optional<ccf::crypto::Pem>& pq_priv_key_,
        const std::optional<ccf::crypto::Pem>& pq_cert_) CCF_ACQUIRE(lock_) :
        lock(lock_),
        priv_key(priv_key_),
        cert(cert_),
        pq_priv_key(pq_priv_key_),
        pq_cert(pq_cert_)
      {
        lock.lock();
      }

      ~LockedServing() CCF_RELEASE()
      {
        lock.unlock();
      }

      LockedServing(const LockedServing&) = delete;
      LockedServing& operator=(const LockedServing&) = delete;
    };

    /// Serving keys and certificates, locked for reading.
    [[nodiscard]] LockedServing locked_serving() const CCF_ACQUIRE(certs_lock)
    {
      return {certs_lock, priv_key, cert, pq_priv_key, pq_cert};
    }

    /// Service CA certificate for authenticating peers over TLS, falling back
    /// to the certificate from the join response while catching up.
    [[nodiscard]] ccf::crypto::Pem service_ca_cert() const
    {
      std::scoped_lock guard(certs_lock);
      return cert.empty() ? held_cert : cert;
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
      held_key = std::make_shared<ccf::crypto::ECKeyPair_OpenSSL>(curve_id);
      priv_key = held_key->private_key_pem();

      cert = ccf::crypto::create_self_signed_cert(
        held_key, subject_name, {} /* SAN */, valid_from, validity_period_days);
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
      held_key = std::make_shared<ccf::crypto::ECKeyPair_OpenSSL>(curve_id);
      priv_key = held_key->private_key_pem();

      cert = ccf::crypto::create_self_signed_cert(
        held_key,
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
        held_key.reset();
        held_cert = {};
        held_pq_key.reset();
        priv_key = other.priv_key;
        pq_priv_key = other.pq_priv_key;
        cert = other.cert;
        pq_cert = other.pq_cert;
      }
      return *this;
    }

    NetworkIdentity() = default;

    static std::unique_ptr<NetworkIdentity> from_join_response(
      const NetworkIdentity& received)
    {
      auto identity = std::make_unique<NetworkIdentity>();
      // The sender's committed prefix may be ahead of our snapshot or replay.
      // Import both keys as held only until committed service state selects
      // them for serving. Keep the CA cert only for authenticating peers over
      // TLS while catching up.
      identity->held_key = received.get_key_pair();
      if (identity->held_key == nullptr)
      {
        throw std::logic_error(
          "Join response is missing the classical service key");
      }
      identity->held_cert = received.locked_certs().cert;
      identity->held_pq_key = received.get_pq_key_pair();
      return identity;
    }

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
      const auto key_pair = get_key_pair();
      if (key_pair == nullptr)
      {
        throw std::logic_error("No classical service key is active");
      }
      return ccf::crypto::create_self_signed_cert(
        key_pair,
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

    // Derive serving state from held keys and the committed service record.
    // Replay may still be in a previous service whose keys we do not hold, in
    // which case serving remains empty.
    void set_committed_certificates(
      ccf::crypto::Pem new_cert, std::optional<ccf::crypto::Pem> new_pq_cert)
    {
      ccf::ds::MutexGuard guard(certs_lock);
      seed_held_keys_locked();

      const auto clear_pq_serving = [&]() {
        if (pq_priv_key.has_value())
        {
          OPENSSL_cleanse(pq_priv_key->data(), pq_priv_key->size());
          pq_priv_key.reset();
        }
        pq_cert.reset();
      };

      if (
        held_key == nullptr ||
        ccf::crypto::make_verifier(new_cert)->public_key_der() !=
          held_key->public_key_der())
      {
        OPENSSL_cleanse(priv_key.data(), priv_key.size());
        priv_key = {};
        cert = {};
        clear_pq_serving();
        return;
      }

      if (priv_key.empty())
      {
        priv_key = held_key->private_key_pem();
      }
      cert = std::move(new_cert);

      if (new_pq_cert.has_value())
      {
        if (
          held_pq_key == nullptr ||
          ccf::crypto::make_verifier(*new_pq_cert)->public_key_der() !=
            held_pq_key->public_key_der())
        {
          throw std::logic_error(
            "No held key matches the committed ML-DSA certificate");
        }
        if (!pq_priv_key.has_value())
        {
          pq_priv_key = held_pq_key->private_key_pem();
        }
        pq_cert = std::move(new_pq_cert);
      }
      else
      {
        clear_pq_serving();
      }
    }

    [[nodiscard]] std::shared_ptr<ccf::crypto::ECKeyPair_OpenSSL> get_key_pair()
      const
    {
      std::scoped_lock guard(certs_lock);
      if (priv_key.empty())
      {
        return nullptr;
      }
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

    [[nodiscard]] std::shared_ptr<ccf::crypto::ECKeyPair_OpenSSL> get_held_key()
      const
    {
      std::scoped_lock guard(certs_lock);
      return held_key;
    }

    [[nodiscard]] ccf::crypto::MLDSAKeyPairPtr get_held_pq_key() const
    {
      std::scoped_lock guard(certs_lock);
      return held_pq_key;
    }

    [[nodiscard]] bool awaiting_pq_activation() const
    {
      std::scoped_lock guard(certs_lock);
      return held_pq_key != nullptr && !pq_priv_key.has_value();
    }

    [[nodiscard]] ccf::crypto::MLDSAKeyPairPtr get_or_create_held_pq_key(
      ccf::crypto::MLDSAParameterSet parameter_set)
    {
      std::scoped_lock guard(certs_lock);
      if (pq_priv_key.has_value())
      {
        throw std::logic_error("The service already has a PQ identity");
      }
      // Concurrent proposals and retries must prepare the same signing key.
      if (held_pq_key == nullptr)
      {
        held_pq_key = ccf::crypto::make_mldsa_key_pair(parameter_set);
      }
      return held_pq_key;
    }

  private:
    void seed_held_keys_locked() CCF_REQUIRES(certs_lock)
    {
      if (held_key == nullptr && !priv_key.empty())
      {
        held_key = std::make_shared<ccf::crypto::ECKeyPair_OpenSSL>(priv_key);
      }
      if (held_pq_key == nullptr && pq_priv_key.has_value())
      {
        held_pq_key = ccf::crypto::make_mldsa_key_pair(*pq_priv_key);
      }
    }

    template <typename SubjectName>
    void create_pq_identity(
      const SubjectName& subject_name,
      ccf::crypto::MLDSAParameterSet pq_parameter_set,
      const std::string& valid_from,
      size_t validity_period_days)
    {
      held_pq_key = ccf::crypto::make_mldsa_key_pair(pq_parameter_set);
      pq_priv_key = held_pq_key->private_key_pem();
      pq_cert = ccf::crypto::create_self_signed_cert(
        held_pq_key,
        subject_name,
        {} /* SAN */,
        valid_from,
        validity_period_days);
    }
  };
}
