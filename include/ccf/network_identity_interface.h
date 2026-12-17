// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/crypto/ec_public_key.h"
#include "ccf/crypto/mldsa_public_key.h"
#include "ccf/node_subsystem_interface.h"
#include "ccf/tx_id.h"

#include <exception>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ccf
{
  struct NetworkIdentity;

  /// A single raw COSE endorsement, stored as an opaque byte vector.
  using RawCoseEndorsement = std::vector<uint8_t>;
  /// An ordered chain of raw COSE endorsements.
  using CoseEndorsementsChain = std::vector<RawCoseEndorsement>;

  /// Status of the network identity endorsement fetching process.
  enum class FetchStatus : uint8_t
  {
    Retry, ///< Fetching should be retried
    Done, ///< Fetching completed successfully
    Failed, ///< Fetching failed
    Partial ///< Fetching completed but only a validated suffix of the
            ///< chain is available (e.g. ledger chunks were missing).
            ///< Terminal state: the subsystem will not attempt to
            ///< extend the chain.
  };

  inline std::string_view to_string(FetchStatus status)
  {
    switch (status)
    {
      case FetchStatus::Retry:
      {
        return "Retry";
      }
      case FetchStatus::Done:
      {
        return "Done";
      }
      case FetchStatus::Failed:
      {
        return "Failed";
      }
      case FetchStatus::Partial:
      {
        return "Partial";
      }
    }
    return "Unknown";
  }

  /// Map from sequence number to EC public key, representing the trusted
  /// network identity keys over the history of the service.
  using TrustedKeys = std::map<ccf::SeqNo, ccf::crypto::ECPublicKeyPtr>;

  /// Map from sequence number to ML-DSA public key, representing the trusted
  /// PQ network identity keys over the history of the service.
  using TrustedKeysPQ = std::map<ccf::SeqNo, ccf::crypto::MLDSAPublicKeyPtr>;

  /// Exception thrown when identity data is requested before the
  /// asynchronous identity-history-fetching process has completed.
  struct IdentityHistoryNotFetched : public std::exception
  {
    std::string msg;

    IdentityHistoryNotFetched(std::string msg) : msg(std::move(msg)) {}

    [[nodiscard]] const char* what() const noexcept override
    {
      return msg.c_str();
    }
  };

  /// Interface for accessing the network identity subsystem, which manages
  /// the service's cryptographic identity and its historical trusted keys.
  class NetworkIdentitySubsystemInterface : public ccf::AbstractNodeSubSystem
  {
  public:
    ~NetworkIdentitySubsystemInterface() override = default;

    static char const* get_subsystem_name()
    {
      return "NetworkIdentity";
    }

    /// Returns a reference to the current network identity.
    virtual const std::unique_ptr<NetworkIdentity>& get() = 0;

    /// Returns the current status of endorsement fetching.
    [[nodiscard]] virtual FetchStatus endorsements_fetching_status() const = 0;

    /// Returns the COSE endorsements chain for the given sequence number,
    /// or std::nullopt if the chain is not available for the given sequence
    /// number.
    ///
    /// @throws IdentityHistoryNotFetched if identity history fetching has not
    /// completed.
    [[nodiscard]] virtual std::optional<CoseEndorsementsChain>
    get_cose_endorsements_chain(ccf::SeqNo seqno) const = 0;

    /// Returns the COSE endorsements chain of the PQ network identities for
    /// the given sequence number, newest endorsement first.
    ///
    /// The chain is empty for a sequence number of the current service
    /// at or after PQ activation.
    /// Returns std::nullopt if the service has no PQ identity, or if the
    /// sequence number precedes the fetched PQ chain. When fetching settled
    /// as partial, the fetched PQ chain covers only the validated newest
    /// services, so std::nullopt means that no PQ chain was fetched for the
    /// sequence number.
    ///
    /// @throws IdentityHistoryNotFetched if identity history fetching has not
    /// completed or the committed PQ key is still being validated.
    [[nodiscard]] virtual std::optional<CoseEndorsementsChain>
    get_cose_endorsements_chain_pq(ccf::SeqNo seqno) const = 0;

    /// Returns the trusted EC public key that was active at the given
    /// sequence number, or nullptr if the sequence number precedes the
    /// earliest known trusted key.
    ///
    /// @throws IdentityHistoryNotFetched if identity history fetching has not
    /// completed.
    /// @throws std::logic_error if no trusted keys have been fetched, or if
    /// internal key resolution is inconsistent.
    [[nodiscard]] virtual ccf::crypto::ECPublicKeyPtr get_trusted_identity_for(
      ccf::SeqNo seqno) const = 0;

    /// Returns the trusted ML-DSA public key that was active at the given
    /// sequence number.
    ///
    /// Returns nullptr if the service has no PQ identity, or if the sequence
    /// number precedes the fetched PQ chain. When fetching settled as partial,
    /// nullptr means that no PQ key was fetched for the sequence number.
    ///
    /// @throws IdentityHistoryNotFetched if identity history fetching has not
    /// completed or the committed PQ key is still being validated.
    [[nodiscard]] virtual ccf::crypto::MLDSAPublicKeyPtr
    get_trusted_identity_for_pq(ccf::SeqNo seqno) const = 0;

    /// Returns all trusted network identity keys as a map from sequence
    /// number to EC public key.
    ///
    /// @throws IdentityHistoryNotFetched if identity history fetching has not
    /// completed.
    [[nodiscard]] virtual TrustedKeys get_trusted_keys() const = 0;
    /// Returns all trusted PQ network identity keys as a map from sequence
    /// number to ML-DSA public key. A key activated after service opening
    /// starts at the committed activation sequence number, not service
    /// creation. Empty for a service without a PQ identity. When fetching
    /// settled as partial, holds only the fetched keys.
    ///
    /// @throws IdentityHistoryNotFetched if identity history fetching has not
    /// completed or the committed PQ key is still being validated.
    [[nodiscard]] virtual TrustedKeysPQ get_trusted_keys_pq() const = 0;
  };
}
