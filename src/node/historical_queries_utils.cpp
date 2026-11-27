// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "ccf/historical_queries_utils.h"

#include "ccf/crypto/cose_verifier.h"
#include "ccf/ds/locking.h"
#include "ccf/rpc_context.h"
#include "ccf/service/tables/service.h"
#include "consensus/aft/cft_types.h"
#include "crypto/cose.h"
#include "kv/kv_types.h"
#include "node/cose_common.h"
#include "node/historical_queries.h"
#include "node/identity.h"
#include "node/tx_receipt_impl.h"
#include "service/tables/previous_service_identity.h"

#include <format>
#include <mutex>

namespace
{
  using Endorsements = std::vector<std::vector<uint8_t>>;

  struct FetchResult
  {
    std::optional<Endorsements> endorsements{std::nullopt};
    bool retry{false};
  };

  ccf::historical::CompoundHandle make_system_handle(ccf::SeqNo seq)
  {
    return ccf::historical::CompoundHandle{
      ccf::historical::RequestNamespace::System, seq};
  }
}

namespace ccf
{
  namespace
  {
    // Guards the caches below, which are shared by all historical queries
    ccf::ds::Mutex service_endorsement_lock;

    // Endorsements of previous service identities by the current one, keyed
    // by the endorsed public key and DER-encoded subject name
    using EndorsedIdentity = std::pair<ccf::crypto::Pem, std::vector<uint8_t>>;
    std::map<EndorsedIdentity, ccf::crypto::Pem> service_endorsement_cache;

    // Committed writes to the service table, as discovered by
    // find_previous_service_identity
    std::map<ccf::SeqNo, ServiceInfo> previous_service_info_cache;

    ccf::crypto::Pem endorse_previous_service_identity(
      const ccf::crypto::Pem& public_key,
      const std::vector<uint8_t>& subject_der,
      const NetworkIdentity& network_identity)
    {
      std::lock_guard<ccf::ds::Mutex> guard(service_endorsement_lock);

      // Note: validity period of service certificate may have changed
      // since we created the cached endorsements.
      const auto key = std::make_pair(public_key, subject_der);
      auto it = service_endorsement_cache.find(key);
      if (it == service_endorsement_cache.end())
      {
        auto ncv = ccf::crypto::make_unique_verifier(network_identity.cert);
        auto endorsement = create_endorsed_cert(
          public_key,
          subject_der,
          {},
          ncv->validity_period(),
          network_identity.priv_key,
          network_identity.cert,
          true /* CA */);
        it = service_endorsement_cache.emplace(key, endorsement).first;
      }
      return it->second;
    }

    // Builds the endorsement from the identity history already fetched and
    // validated by the network identity subsystem, so that no further
    // historical entries are needed. The service identity which signed the
    // receipt is named by the issuer of the node certificate. Returns nullopt
    // if that history does not provide an identity which endorses the node
    // certificate, for instance because it does not reach back far enough.
    std::optional<ccf::crypto::Pem> endorse_from_identity_history(
      ccf::SeqNo seqno,
      ccf::crypto::Verifier& node_cert_verifier,
      NetworkIdentitySubsystemInterface& network_identity_subsystem)
    {
      const auto fetching =
        network_identity_subsystem.endorsements_fetching_status();
      if (fetching != FetchStatus::Done && fetching != FetchStatus::Partial)
      {
        return std::nullopt;
      }

      try
      {
        const auto trusted_key =
          network_identity_subsystem.get_trusted_identity_for(seqno);
        if (trusted_key == nullptr)
        {
          return std::nullopt;
        }

        const auto& network_identity = network_identity_subsystem.get();
        auto endorsement = endorse_previous_service_identity(
          trusted_key->public_key_pem(),
          node_cert_verifier.issuer_der(),
          *network_identity);

        // Check the chain which a client verifies, from the node certificate
        // to the current service identity through the endorsement
        if (!node_cert_verifier.verify_certificate(
              {&network_identity->cert},
              {&endorsement},
              /* ignore_time */ true))
        {
          LOG_DEBUG_FMT(
            "Trusted service identity at seqno {} does not endorse the node "
            "certificate of the receipt",
            seqno);
          return std::nullopt;
        }

        return endorsement;
      }
      catch (const std::exception& e)
      {
        LOG_DEBUG_FMT(
          "Could not use fetched identity history to endorse the receipt at "
          "seqno {}: {}",
          seqno,
          e.what());
        return std::nullopt;
      }
    }
  }

  namespace historical
  {
    std::optional<ServiceInfo> find_previous_service_identity(
      ccf::kv::ReadOnlyTx& tx,
      ccf::historical::StatePtr& state,
      AbstractStateCache& state_cache)
    {
      SeqNo target_seqno = state->transaction_id.seqno;

      // We start at the previous write to the latest (current) service info.
      auto* service = tx.template ro<Service>(Tables::SERVICE);

      // Iterate until we find the most recent write to the service info that
      // precedes the target seqno.
      std::optional<ServiceInfo> hservice_info = service->get();
      SeqNo i = -1;

      do
      {
        if (!hservice_info)
        {
          throw std::runtime_error("Failed to locate service identity");
        }

        if (!hservice_info->previous_service_identity_version)
        {
          // Pre 2.0 we did not record the versions of previous identities in
          // the service table.
          throw std::runtime_error(
            "The service identity that signed the receipt cannot be found "
            "because it is in a pre-2.0 part of the ledger.");
        }
        i = hservice_info->previous_service_identity_version.value_or(i - 1);
        LOG_TRACE_FMT("historical service identity search at: {}", i);

        {
          // Steps already taken by earlier requests do not need to be fetched
          // again, so that only the first request pays for a long walk.
          std::lock_guard<ccf::ds::Mutex> guard(service_endorsement_lock);
          const auto known = previous_service_info_cache.find(i);
          if (known != previous_service_info_cache.end())
          {
            hservice_info = known->second;
            continue;
          }
        }

        const auto system_handle = make_system_handle(i);
        auto* cache_impl =
          dynamic_cast<ccf::historical::StateCacheImpl*>(&state_cache);
        if (cache_impl == nullptr)
        {
          throw std::logic_error(
            "StateCacheImpl required to access cache as "
            "RequestNamespace::System");
        }

        auto hstate = cache_impl->get_state_at(system_handle, i);
        if (!hstate)
        {
          return std::nullopt; // Not available yet - retry later.
        }

        auto htx = hstate->store->create_read_only_tx();
        auto* hservice = htx.ro<Service>(Tables::SERVICE);
        hservice_info = hservice->get();
        if (hservice_info)
        {
          std::lock_guard<ccf::ds::Mutex> guard(service_endorsement_lock);
          previous_service_info_cache.insert_or_assign(i, *hservice_info);
        }
      } while (i > target_seqno || (i > 1 && !hservice_info));

      if (!hservice_info)
      {
        throw std::runtime_error("Failed to locate previous service identity");
      }

      return hservice_info;
    }

    bool populate_service_endorsements(
      ccf::kv::ReadOnlyTx& tx,
      ccf::historical::StatePtr& state,
      AbstractStateCache& state_cache,
      std::shared_ptr<NetworkIdentitySubsystemInterface>
        network_identity_subsystem)
    {
      try
      {
        if (!network_identity_subsystem)
        {
          throw std::runtime_error(
            "The service identity endorsement for this receipt cannot be "
            "created "
            "because the current network identity is not available.");
        }

        const auto& network_identity = network_identity_subsystem->get();

        if (state && state->receipt)
        {
          auto& receipt = state->receipt;
          auto& node_cert = receipt->node_cert;

          if (node_cert.has_value())
          {
            if (node_cert->empty())
            {
              // Pre 2.0 receipts did not contain node certs.
              throw std::runtime_error(
                "Node certificate in receipt is empty, likely because the "
                "transaction is in a pre-2.0 part of the ledger.");
            }

            auto v = ccf::crypto::make_unique_verifier(node_cert.value());
            if (!v->verify_certificate(
                  {&network_identity->cert}, {}, /* ignore_time */ true))
            {
              // The current service identity does not endorse the node
              // certificate in the receipt, so it was signed by a previous
              // service identity, which needs endorsing.
              auto endorsement = endorse_from_identity_history(
                state->transaction_id.seqno, *v, *network_identity_subsystem);

              if (!endorsement.has_value())
              {
                // Otherwise search for the most recent write to the service
                // info table before the historical transaction ID to get the
                // historical service identity. This fetches one historical
                // entry per write to that table since the transaction.
                auto opt_psi =
                  find_previous_service_identity(tx, state, state_cache);
                if (!opt_psi)
                {
                  return false;
                }

                endorsement = endorse_previous_service_identity(
                  ccf::crypto::public_key_pem_from_cert(
                    ccf::crypto::cert_pem_to_der(opt_psi->cert)),
                  ccf::crypto::make_unique_verifier(opt_psi->cert)
                    ->subject_der(),
                  *network_identity);
              }

              receipt->service_endorsements = {*endorsement};
            }
          }
        }
      }
      catch (std::exception& ex)
      {
        LOG_DEBUG_FMT(
          "Exception while extracting previous service identities: {}",
          ex.what());
        // (We keep the incomplete receipt, no further error reporting)
      }

      return true;
    }

    bool populate_cose_service_endorsements(
      ccf::kv::ReadOnlyTx& tx,
      ccf::historical::StatePtr& state,
      std::shared_ptr<NetworkIdentitySubsystemInterface>
        network_identity_subsystem)
    {
      auto* service = tx.template ro<Service>(Tables::SERVICE);
      auto hservice_info = service->get();
      if (!hservice_info)
      {
        throw std::runtime_error("Failed to locate service identity");
      }
      if (!hservice_info->current_service_create_txid)
      {
        throw std::runtime_error(
          "The service identity is missing 'current_service_create_txid'");
      }

      if (
        state->transaction_id.seqno >=
        hservice_info->current_service_create_txid->seqno)
      {
        // This is handled by the network identity subsystem, but to test
        // mid-recovery receipts for the current service identity we set empty
        // chain as a valid chain early on.
        return true;
      }

      const auto fetching =
        network_identity_subsystem->endorsements_fetching_status();
      if (fetching == FetchStatus::Retry)
      {
        return false;
      }
      if (fetching == FetchStatus::Failed)
      {
        throw std::runtime_error(std::format(
          "The service identity endorsement for the receipt at seqno {} "
          "cannot be fetched",
          state->transaction_id.seqno));
      }
      if (fetching != FetchStatus::Done && fetching != FetchStatus::Partial)
      {
        throw std::runtime_error(std::format(
          "Unexpected endorsements fetching status: expected Done or "
          "Partial; "
          "got {}",
          ccf::to_string(fetching)));
      }

      auto cose_endorsements =
        network_identity_subsystem->get_cose_endorsements_chain(
          state->transaction_id.seqno);
      if (!cose_endorsements.has_value())
      {
        // Cannot tell whether this seqno was ever endorsed.
        throw std::runtime_error(std::format(
          "Cannot determine the service identity endorsement chain "
          "for the receipt at {}",
          state->transaction_id.to_str()));
      }
      std::map<IdentityType, CoseEndorsementsChain> chains;
      chains.emplace(
        IdentityType::CLASSICAL, std::move(cose_endorsements.value()));

      if (state->receipt->cose_signatures.contains(IdentityType::PQ))
      {
        auto pq_endorsements =
          network_identity_subsystem->get_cose_endorsements_chain_pq(
            state->transaction_id.seqno);
        if (pq_endorsements.has_value())
        {
          chains.emplace(IdentityType::PQ, std::move(pq_endorsements.value()));
        }
        else
        {
          LOG_DEBUG_FMT(
            "No PQ service identity endorsement chain for the receipt at {}",
            state->transaction_id.to_str());
        }
      }
      state->receipt->cose_endorsements = std::move(chains);
      return true;
    }

    void verify_self_issued_receipt(
      const std::vector<uint8_t>& cose_receipt,
      std::shared_ptr<NetworkIdentitySubsystemInterface>
        network_identity_subsystem)
    {
      auto receipt =
        cose::decode_ccf_receipt(cose_receipt, /* recompute_root */ true);

      const auto tx_id = ccf::TxID::from_str(receipt.phdr.ccf.txid);
      if (!tx_id.has_value())
      {
        throw std::logic_error(std::format(
          "Failed to convert txid {} to ccf::TxID", receipt.phdr.ccf.txid));
      }

      const bool is_pq_alg =
        ccf::cose::parameter_set_for_algorithm(receipt.phdr.alg).has_value();
      ccf::crypto::COSEVerifierUniquePtr verifier = nullptr;
      if (is_pq_alg)
      {
        const auto trusted_key =
          network_identity_subsystem->get_trusted_identity_for_pq(tx_id->seqno);
        if (!trusted_key)
        {
          throw std::logic_error(std::format(
            "Verifying receipt for seqno {} failed due to trusted PQ key "
            "absence",
            tx_id->seqno));
        }
        const auto trusted_key_der = trusted_key->public_key_der();
        verifier = ccf::crypto::make_cose_verifier_from_key(
          std::span<const uint8_t>(trusted_key_der));
      }
      else
      {
        const auto trusted_key =
          network_identity_subsystem->get_trusted_identity_for(tx_id->seqno);
        if (!trusted_key)
        {
          throw std::logic_error(std::format(
            "Verifying receipt for seqno {} failed due to trusted key absence",
            tx_id->seqno));
        }
        verifier = ccf::crypto::make_cose_verifier_from_key(
          trusted_key->public_key_pem());
      }

      if (!verifier->verify_detached(cose_receipt, receipt.merkle_root))
      {
        throw ccf::cose::COSESignatureValidationError(
          "COSE receipt signature verification failed");
      }
    }
  }
}
