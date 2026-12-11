// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/crypto/did_key.h"
#include "ccf/crypto/mldsa_key_pair.h"
#include "ccf/crypto/verifier.h"
#include "ccf/ds/hex.h"
#include "ccf/kv/tx.h"
#include "ccf/pal/attestation_sev_snp.h"
#include "ccf/pal/sev_snp_cpuid.h"
#include "ccf/service/tables/code_id.h"
#include "ccf/service/tables/constitution.h"
#include "ccf/service/tables/host_data.h"
#include "ccf/service/tables/members.h"
#include "ccf/service/tables/nodes.h"
#include "ccf/service/tables/snp_measurements.h"
#include "ccf/service/tables/tcb_verification.h"
#include "ccf/service/tables/users.h"
#include "ccf/service/tables/uvm_endorsements.h"
#include "ccf/service/tables/virtual_measurements.h"
#include "consensus/aft/cft_types.h"
#include "crypto/certs.h"
#include "crypto/cose.h"
#include "node/history.h"
#include "node/ledger_secrets.h"
#include "pal/uvm_endorsements.h"
#include "service/tables/config.h"
#include "service/tables/governance_history.h"
#include "service/tables/local_sealing.h"
#include "service/tables/previous_service_identity.h"
#include "service/tables/signing_identities.h"

#include <algorithm>
#include <format>
#include <ostream>
#include <set>
#include <stdexcept>
#include <utility>
#include <vector>

namespace ccf
{
  /* We can't query the past epochs' TXs if the service hasn't been opened
   * yet. We do guess values based on epoch value and seqno changing rules. */
  inline ccf::TxID previous_tx_if_recovery(ccf::TxID txid)
  {
    return ccf::TxID{
      .view = txid.view - aft::starting_view_change, .seqno = txid.seqno - 1};
  }

  inline ccf::TxID next_tx_if_recovery(ccf::TxID txid)
  {
    return ccf::TxID{
      .view = txid.view + aft::starting_view_change, .seqno = txid.seqno + 1};
  }

  // This class provides functions for interacting with various internal
  // service-governance tables. Specifically, it aims to maintain some
  // invariants amongst these tables (eg - keys being present in multiple
  // tables) despite access by distinct callers. These tables may be accessed
  // directly with a Tx object, but it is recommended to use these methods where
  // available.
  class InternalTablesAccess
  {
  private:
    static std::string check_identity_enrollment(
      const ccf::crypto::Pem& cert, const std::optional<std::string>& did_key)
    {
      if (did_key.has_value())
      {
        if (!cert.empty())
        {
          throw std::logic_error("did_key enrollment must not include cert");
        }
        // Validates that the DID decodes to a supported public key
        ccf::crypto::public_key_der_from_did_key(*did_key);
        return *did_key;
      }
      if (cert.empty())
      {
        throw std::logic_error(
          "Enrollment requires a legacy cert or a certificate-free did_key");
      }
      auto cert_der = ccf::crypto::make_verifier(cert)->cert_der();
      return ccf::crypto::Sha256Hash(cert_der).hex_str();
    }

    static void remove_nodes(ccf::kv::Tx& tx, const std::set<NodeId>& node_ids)
    {
      auto* nodes = tx.rw<ccf::Nodes>(Tables::NODES);
      auto* node_endorsed_certificates = tx.rw<ccf::NodeEndorsedCertificates>(
        Tables::NODE_ENDORSED_CERTIFICATES);
      auto* local_sealing_node_id_map =
        tx.rw<LocalSealingNodeIdMap>(Tables::SEALING_RECOVERY_NAMES);
      auto* sealed_recovery_keys =
        tx.rw<SealedRecoveryKeys>(Tables::SEALED_RECOVERY_KEYS);

      for (const auto& node_id : node_ids)
      {
        nodes->remove(node_id);
        node_endorsed_certificates->remove(node_id);
        sealed_recovery_keys->remove(node_id);
      }

      std::vector<sealing_recovery::Name> sealing_recovery_names;
      local_sealing_node_id_map->foreach(
        [&sealing_recovery_names, &node_ids](
          const auto& sealing_recovery_name, const auto& sealing_node_id) {
          if (node_ids.contains(sealing_node_id))
          {
            sealing_recovery_names.push_back(sealing_recovery_name);
          }
          return true;
        });
      for (const auto& sealing_recovery_name : sealing_recovery_names)
      {
        local_sealing_node_id_map->remove(sealing_recovery_name);
      }
    }

  public:
    // This class is purely a container for static methods, should not be
    // instantiated
    InternalTablesAccess() = delete;

    static void remove_node(ccf::kv::Tx& tx, const NodeId& node_id)
    {
      remove_nodes(tx, {node_id});
    }

    static void remove_previous_service_nodes(ccf::kv::Tx& tx)
    {
      auto* nodes = tx.rw<ccf::Nodes>(Tables::NODES);
      std::set<NodeId> previous_service_node_ids;
      nodes->foreach(
        [&previous_service_node_ids](const NodeId& node_id, const NodeInfo&) {
          previous_service_node_ids.insert(node_id);
          return true;
        });

      remove_nodes(tx, previous_service_node_ids);
    }

    static bool is_recovery_participant_or_owner(
      ccf::kv::ReadOnlyTx& tx, const MemberId& member_id)
    {
      auto* member_encryption_public_keys =
        tx.ro<ccf::MemberPublicEncryptionKeys>(
          Tables::MEMBER_ENCRYPTION_PUBLIC_KEYS);

      return member_encryption_public_keys->get(member_id).has_value();
    }

    static std::map<MemberId, ccf::crypto::Pem>
    get_active_recovery_participants(ccf::kv::ReadOnlyTx& tx)
    {
      auto* member_info = tx.ro<ccf::MemberInfo>(Tables::MEMBER_INFO);
      auto* member_encryption_public_keys =
        tx.ro<ccf::MemberPublicEncryptionKeys>(
          Tables::MEMBER_ENCRYPTION_PUBLIC_KEYS);

      std::map<MemberId, ccf::crypto::Pem> active_recovery_participants;

      member_encryption_public_keys->foreach(
        [&active_recovery_participants,
         &member_info](const auto& mid, const auto& pem) {
          auto info = member_info->get(mid);
          if (!info.has_value())
          {
            throw std::logic_error(
              std::format("Recovery member {} has no member info", mid));
          }

          if (
            info->status == MemberStatus::ACTIVE &&
            info->recovery_role.value_or(MemberRecoveryRole::Participant) ==
              MemberRecoveryRole::Participant)
          {
            active_recovery_participants[mid] = pem;
          }
          return true;
        });
      return active_recovery_participants;
    }

    static std::map<MemberId, ccf::crypto::Pem> get_active_recovery_owners(
      ccf::kv::ReadOnlyTx& tx)
    {
      auto* member_info = tx.ro<ccf::MemberInfo>(Tables::MEMBER_INFO);
      auto* member_encryption_public_keys =
        tx.ro<ccf::MemberPublicEncryptionKeys>(
          Tables::MEMBER_ENCRYPTION_PUBLIC_KEYS);

      std::map<MemberId, ccf::crypto::Pem> active_recovery_owners;

      member_encryption_public_keys->foreach(
        [&active_recovery_owners,
         &member_info](const auto& mid, const auto& pem) {
          auto info = member_info->get(mid);
          if (!info.has_value())
          {
            throw std::logic_error(
              std::format("Recovery member {} has no member info", mid));
          }

          if (
            info->status == MemberStatus::ACTIVE &&
            info->recovery_role.value_or(MemberRecoveryRole::Participant) ==
              MemberRecoveryRole::Owner)
          {
            active_recovery_owners[mid] = pem;
          }
          return true;
        });
      return active_recovery_owners;
    }

    static MemberId add_member(
      ccf::kv::Tx& tx, const NewMember& member_pub_info)
    {
      auto* member_certs = tx.rw<ccf::MemberCerts>(Tables::MEMBER_CERTS);
      auto* member_keys =
        tx.rw<ccf::MemberPublicKeys>(Tables::MEMBER_PUBLIC_KEYS);
      auto* member_info = tx.rw<ccf::MemberInfo>(Tables::MEMBER_INFO);

      MemberId id = check_identity_enrollment(
        member_pub_info.cert, member_pub_info.did_key);

      auto member = member_certs->get(id);
      if (member.has_value() || member_keys->has(id))
      {
        // No effect if member already exists
        return id;
      }

      if (member_pub_info.recovery_role.has_value())
      {
        auto member_recovery_role = member_pub_info.recovery_role.value();
        if (!member_pub_info.encryption_pub_key.has_value())
        {
          if (member_recovery_role != ccf::MemberRecoveryRole::NonParticipant)
          {
            throw std::logic_error(std::format(
              "Member {} cannot be added as recovery_role has a value set but "
              "no "
              "encryption public key is specified",
              id.value()));
          }
        }
        else
        {
          if (
            member_recovery_role != ccf::MemberRecoveryRole::Participant &&
            member_recovery_role != ccf::MemberRecoveryRole::Owner)
          {
            throw std::logic_error(std::format(
              "Recovery member {} cannot be added as with recovery role value "
              "of "
              "{}",
              id.value(),
              std::to_underlying(member_recovery_role)));
          }
        }
      }

      if (member_pub_info.did_key.has_value())
      {
        member_keys->put(
          id,
          ccf::crypto::public_key_der_from_did_key(*member_pub_info.did_key));
      }
      else
      {
        member_certs->put(id, member_pub_info.cert);
      }
      member_info->put(
        id,
        {.status = MemberStatus::ACCEPTED,
         .member_data = member_pub_info.member_data,
         .recovery_role = member_pub_info.recovery_role});

      if (member_pub_info.encryption_pub_key.has_value())
      {
        auto* member_encryption_public_keys =
          tx.rw<ccf::MemberPublicEncryptionKeys>(
            Tables::MEMBER_ENCRYPTION_PUBLIC_KEYS);
        member_encryption_public_keys->put(
          id, member_pub_info.encryption_pub_key.value());
      }

      return id;
    }

    static bool activate_member(ccf::kv::Tx& tx, const MemberId& member_id)
    {
      auto* member_info = tx.rw<ccf::MemberInfo>(Tables::MEMBER_INFO);

      auto member = member_info->get(member_id);
      if (!member.has_value())
      {
        throw std::logic_error(std::format(
          "Member {} cannot be activated as they do not exist", member_id));
      }

      const auto newly_active = member->status != MemberStatus::ACTIVE;

      member->status = MemberStatus::ACTIVE;
      member_info->put(member_id, member.value());

      return newly_active;
    }

    static UserId add_user(ccf::kv::Tx& tx, const NewUser& new_user)
    {
      auto* user_certs = tx.rw<ccf::UserCerts>(Tables::USER_CERTS);

      auto user_cert_der =
        ccf::crypto::make_verifier(new_user.cert)->cert_der();
      auto id = ccf::crypto::Sha256Hash(user_cert_der).hex_str();

      auto user_cert = user_certs->get(id);
      if (user_cert.has_value())
      {
        throw std::logic_error(
          std::format("Certificate already exists for user {}", id));
      }

      user_certs->put(id, new_user.cert);

      if (new_user.user_data != nullptr)
      {
        auto* user_info = tx.rw<ccf::UserInfo>(Tables::USER_INFO);
        auto ui = user_info->get(id);
        if (ui.has_value())
        {
          throw std::logic_error(
            std::format("User data already exists for user {}", id));
        }

        user_info->put(id, {new_user.user_data});
      }

      return id;
    }

    static void remove_user(ccf::kv::Tx& tx, const UserId& user_id)
    {
      // Has no effect if the user does not exist
      auto* user_certs = tx.rw<ccf::UserCerts>(Tables::USER_CERTS);
      auto* user_info = tx.rw<ccf::UserInfo>(Tables::USER_INFO);

      user_certs->remove(user_id);
      user_info->remove(user_id);
    }

    static void add_node(
      ccf::kv::Tx& tx, const NodeId& id, const NodeInfo& node_info)
    {
      auto* node = tx.rw<ccf::Nodes>(Tables::NODES);
      node->put(id, node_info);
    }

    static std::map<NodeId, NodeInfo> get_trusted_nodes(ccf::kv::ReadOnlyTx& tx)
    {
      std::map<NodeId, NodeInfo> active_nodes;

      auto* nodes = tx.ro<ccf::Nodes>(Tables::NODES);

      nodes->foreach(
        [&active_nodes, &nodes](const NodeId& nid, const NodeInfo& ni) {
          if (ni.status == ccf::NodeStatus::TRUSTED)
          {
            active_nodes[nid] = ni;
          }
          else if (ni.status == ccf::NodeStatus::RETIRED)
          {
            // If a node is retired, but knowledge of their retirement has not
            // yet been globally committed, they are still considered active.
            auto cni = nodes->get_globally_committed(nid);
            if (cni.has_value() && !cni->retired_committed)
            {
              active_nodes[nid] = ni;
            }
          }
          return true;
        });

      return active_nodes;
    }

    // Service status should use a state machine, very much like NodeState.
    static void create_service(
      ccf::kv::Tx& tx,
      const ccf::crypto::Pem& service_cert,
      const std::optional<ccf::crypto::Pem>& pq_service_cert,
      ccf::TxID create_txid,
      nlohmann::json service_data = nullptr,
      bool recovering = false,
      std::optional<ccf::crypto::Sha256Hash> previous_signed_root =
        std::nullopt)
    {
      auto* service = tx.rw<ccf::Service>(Tables::SERVICE);
      const auto prev_service_info = service->get();
      auto* signing_identities =
        tx.rw<SigningIdentities>(Tables::SIGNING_IDENTITIES);

      const auto service_key = ccf::crypto::COSEKey::from_der_cert(
        ccf::crypto::cert_pem_to_der(service_cert));
      if (service_key.ec_public_key() == nullptr)
      {
        throw std::logic_error(
          "Classical service signing key must be an EC key");
      }
      const auto signing_identity = signing_identity_from_key(service_key);

      // A service never loses its PQ identity. A new service has one unless
      // it is deferred, to be published later by activate_pq_service_identity.
      if (
        !pq_service_cert.has_value() &&
        ((prev_service_info.has_value() &&
          prev_service_info->pq_cert.has_value()) ||
         signing_identities->has(IdentityType::PQ)))
      {
        throw std::logic_error("An ML-DSA service certificate is required");
      }

      std::optional<Identity> pq_signing_identity;
      if (pq_service_cert.has_value())
      {
        const auto pq_service_key = ccf::crypto::COSEKey::from_der_cert(
          ccf::crypto::cert_pem_to_der(pq_service_cert.value()));
        if (pq_service_key.mldsa_public_key() == nullptr)
        {
          throw std::logic_error(
            "PQ service signing key must be an ML-DSA key");
        }
        pq_signing_identity = signing_identity_from_key(pq_service_key);
      }

      size_t recovery_count = 0;
      std::optional<ccf::kv::Version> prev_service_created_at = std::nullopt;

      if (service->has())
      {
        if (!prev_service_info.has_value())
        {
          throw std::logic_error("Failed to get previous service info");
        }

        if (!prev_service_info->current_service_create_txid.has_value())
        {
          throw std::logic_error(
            "Starting TX for the previous service doesn't have "
            "current_service_create_txid recorded");
        }
        prev_service_created_at =
          prev_service_info->current_service_create_txid.value().seqno;

        if (!previous_signed_root.has_value())
        {
          throw std::logic_error(
            "Previous service has no materialised signed root");
        }

        auto* previous_service_identity = tx.wo<ccf::PreviousServiceIdentity>(
          ccf::Tables::PREVIOUS_SERVICE_IDENTITY);
        previous_service_identity->put(prev_service_info->cert);

        auto* last_signed_root = tx.wo<ccf::PreviousServiceLastSignedRoot>(
          ccf::Tables::PREVIOUS_SERVICE_LAST_SIGNED_ROOT);
        last_signed_root->put(previous_signed_root.value());

        // Record number of recoveries for service. If the value does
        // not exist in the table (i.e. pre 2.x ledger), assume it is the
        // first recovery.
        recovery_count = prev_service_info->recovery_count.value_or(0) + 1;
      }

      // Publish the keys atomically with their service certificates.
      signing_identities->put(IdentityType::CLASSICAL, signing_identity);
      if (pq_signing_identity.has_value())
      {
        signing_identities->put(IdentityType::PQ, pq_signing_identity.value());
      }

      const ServiceInfo service_info{
        .cert = service_cert,
        .pq_cert = pq_service_cert,
        .status =
          recovering ? ServiceStatus::RECOVERING : ServiceStatus::OPENING,
        .previous_service_identity_version = prev_service_created_at,
        .recovery_count = recovery_count,
        .service_data = service_data,
        .current_service_create_txid = create_txid};
      service->put(service_info);
    }

    // Publishes the PQ identity of a service which has none, issuing a PQ
    // certificate for pq_service_key with the service certificate's subject,
    // and writing it with its signing identity and PQ self-endorsement in the
    // same transaction.
    // Signing follows from the next signature after this transaction.
    static void activate_pq_service_identity(
      ccf::kv::Tx& tx,
      const ccf::crypto::MLDSAKeyPairPtr& pq_service_key,
      const std::string& valid_from,
      size_t validity_period_days)
    {
      auto* service = tx.rw<ccf::Service>(Tables::SERVICE);
      auto service_info = service->get();
      if (!service_info.has_value())
      {
        throw std::logic_error("No service to activate a PQ identity for");
      }
      if (
        service_info->pq_cert.has_value() ||
        tx.ro<SigningIdentities>(Tables::SIGNING_IDENTITIES)
          ->has(IdentityType::PQ))
      {
        throw std::logic_error("The service already has a PQ identity");
      }

      const auto pq_service_cert = ccf::crypto::create_self_signed_cert(
        pq_service_key,
        ccf::crypto::make_verifier(service_info->cert)->subject_der(),
        {} /* SAN */,
        valid_from,
        validity_period_days);
      tx.wo<SigningIdentities>(Tables::SIGNING_IDENTITIES)
        ->put(IdentityType::PQ, signing_identity_from_cert(pq_service_cert));
      service_info->pq_cert = pq_service_cert;
      service->put(service_info.value());

      // Starts the PQ chain as if the current service had opened with it
      const auto iat = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
      const auto pq_endorsement = sign_previous_identity_endorsement(
        tx, IdentityType::PQ, *pq_service_key, false /* back_endorse */, iat);
      if (!pq_endorsement.has_value())
      {
        throw std::logic_error("Failed to endorse the PQ service identity");
      }
      tx.wo<ccf::PreviousServiceIdentityEndorsement>(
          ccf::Tables::PREVIOUS_SERVICE_IDENTITY_ENDORSEMENT)
        ->put(IdentityType::PQ, pq_endorsement.value());
    }

    static bool is_service_created(
      ccf::kv::ReadOnlyTx& tx, const ccf::crypto::Pem& expected_service_cert)
    {
      auto* service = tx.ro<ccf::Service>(Tables::SERVICE);
      auto service_info = service->get();
      return service_info.has_value() &&
        service_info->cert == expected_service_cert;
    }

  private:
    // Endorsement, signed with the service key of identity_type, of the key
    // which signed the previous endorsement of that type if back_endorse, or
    // else of the service key itself. Returns nullopt, already logged, if it
    // cannot be signed.
    template <typename KeyPair>
    static std::optional<ccf::CoseEndorsement>
    sign_previous_identity_endorsement(
      ccf::kv::Tx& tx,
      IdentityType identity_type,
      const KeyPair& service_key,
      bool back_endorse,
      int64_t iat)
    {
      auto* service = tx.ro<ccf::Service>(Tables::SERVICE);
      auto active_service = service->get();

      auto* previous_identity_endorsement =
        tx.ro<ccf::PreviousServiceIdentityEndorsement>(
          ccf::Tables::PREVIOUS_SERVICE_IDENTITY_ENDORSEMENT);

      ccf::CoseEndorsement endorsement{};
      std::vector<uint8_t> key_to_endorse{};
      std::vector<uint8_t> previous_root{};

      endorsement.endorsing_key = service_key.public_key_der();

      if (back_endorse)
      {
        const auto prev_endorsement =
          previous_identity_endorsement->get(identity_type);
        if (!prev_endorsement.has_value())
        {
          throw std::logic_error("Failed to get previous endorsement");
        }

        if (
          !active_service.has_value() ||
          !active_service->current_service_create_txid.has_value())
        {
          throw std::logic_error(
            "Active service or current_service_create_txid is not set");
        }

        endorsement.endorsement_epoch_begin =
          prev_endorsement->endorsement_epoch_end.has_value() ?
          next_tx_if_recovery(prev_endorsement->endorsement_epoch_end.value()) :
          prev_endorsement->endorsement_epoch_begin;

        endorsement.endorsement_epoch_end = previous_tx_if_recovery(
          active_service->current_service_create_txid.value());

        endorsement.previous_version =
          previous_identity_endorsement->get_version_of_previous_write(
            identity_type);

        key_to_endorse = prev_endorsement->endorsing_key;

        auto* previous_service_last_signed_root =
          tx.ro<ccf::PreviousServiceLastSignedRoot>(
            ccf::Tables::PREVIOUS_SERVICE_LAST_SIGNED_ROOT);
        if (!previous_service_last_signed_root->has())
        {
          LOG_FAIL_FMT(
            "Failed to sign previous {} service identity: no last signed root",
            identity_type);
          return std::nullopt;
        }

        auto root_opt = previous_service_last_signed_root->get();
        if (!root_opt.has_value())
        {
          LOG_FAIL_FMT(
            "Failed to sign previous {} service identity: no last signed root "
            "value",
            identity_type);
          return std::nullopt;
        }
        const auto root = root_opt.value();
        previous_root.assign(root.h.begin(), root.h.end());
      }
      else
      {
        // There's no `epoch_end` for the a self-endorsement, leave it
        // open-ranged and sign the current service key.

        if (
          !active_service.has_value() ||
          !active_service->current_service_create_txid.has_value())
        {
          throw std::logic_error(
            "Active service or current_service_create_txid is not set");
        }

        endorsement.endorsement_epoch_begin =
          active_service->current_service_create_txid.value();

        key_to_endorse = endorsement.endorsing_key;
      }

      // Checks the published identity of this type against its certificate
      const auto signing_identity =
        get_service_signing_identity(tx, identity_type);
      if (
        !signing_identity.has_value() ||
        !is_same_key(signing_identity.value(), endorsement.endorsing_key))
      {
        throw std::logic_error(std::format(
          "Endorsing key is not the {} service signing identity",
          identity_type));
      }

      auto from_txid = endorsement.endorsement_epoch_begin.to_str();
      std::string to_txid{};
      if (endorsement.endorsement_epoch_end)
      {
        to_txid = endorsement.endorsement_epoch_end->to_str();
      }

      try
      {
        endorsement.endorsement = cose::sign_endorsement(
          service_key, iat, from_txid, to_txid, previous_root, key_to_endorse);
      }
      catch (const std::exception& error)
      {
        LOG_FAIL_FMT(
          "Failed to sign previous {} service identity: {}",
          identity_type,
          error.what());
        return std::nullopt;
      }

      return endorsement;
    }

  public:
    // Endorses, with the service key of each identity type, the previous
    // service identity of that type, or the service key itself if there is
    // none. pq_service_key is the ML-DSA key this node holds, if any, which is
    // only used once its PQ identity is published.
    // Writes the endorsements of every type or none, and returns false if they
    // cannot be signed (already logged).
    static bool endorse_previous_identity(
      ccf::kv::Tx& tx,
      const ccf::crypto::ECKeyPair_OpenSSL& service_key,
      const ccf::crypto::MLDSAKeyPairPtr& pq_service_key)
    {
      auto* previous_identity_endorsement =
        tx.rw<ccf::PreviousServiceIdentityEndorsement>(
          ccf::Tables::PREVIOUS_SERVICE_IDENTITY_ENDORSEMENT);

      const auto iat = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();

      const auto classical_endorsement = sign_previous_identity_endorsement(
        tx,
        IdentityType::CLASSICAL,
        service_key,
        previous_identity_endorsement->has(IdentityType::CLASSICAL),
        iat);
      if (!classical_endorsement.has_value())
      {
        return false;
      }

      std::optional<ccf::CoseEndorsement> pq_endorsement = std::nullopt;
      if (get_service_signing_identity(tx, IdentityType::PQ).has_value())
      {
        if (pq_service_key == nullptr)
        {
          throw std::logic_error(
            "No ML-DSA service key for the published PQ service signing "
            "identity");
        }

        // The PQ chain continues only from a PQ endorsement written with the
        // previous CLASSICAL one, by the opening of the previous service, so
        // that the PQ back-endorsement has the same epochs and previous root
        // as the CLASSICAL one. Otherwise the previous service, if any, had no
        // PQ identity, and the PQ chain starts with a self-endorsement.
        const auto previous_pq_version =
          previous_identity_endorsement->get_version_of_previous_write(
            IdentityType::PQ);
        const bool continue_pq_chain = previous_pq_version.has_value() &&
          previous_pq_version ==
            previous_identity_endorsement->get_version_of_previous_write(
              IdentityType::CLASSICAL);
        if (previous_pq_version.has_value() && !continue_pq_chain)
        {
          LOG_INFO_FMT(
            "Previous PQ service identity endorsement at {} was not written by "
            "the previous service, starting a new PQ endorsement chain",
            previous_pq_version.value());
        }

        pq_endorsement = sign_previous_identity_endorsement(
          tx, IdentityType::PQ, *pq_service_key, continue_pq_chain, iat);
        if (!pq_endorsement.has_value())
        {
          return false;
        }
      }

      previous_identity_endorsement->put(
        IdentityType::CLASSICAL, classical_endorsement.value());
      if (pq_endorsement.has_value())
      {
        previous_identity_endorsement->put(
          IdentityType::PQ, pq_endorsement.value());
      }
      return true;
    }

    static bool open_service(ccf::kv::Tx& tx)
    {
      auto* service = tx.rw<ccf::Service>(Tables::SERVICE);

      auto active_recovery_participants_count =
        get_active_recovery_participants(tx).size();
      auto active_recovery_owners_count = get_active_recovery_owners(tx).size();
      if (
        active_recovery_participants_count == 0 &&
        active_recovery_owners_count != 0)
      {
        if (get_recovery_threshold(tx) > 1)
        {
          LOG_FAIL_FMT(
            "Cannot open network as a network with only active recovery owners "
            "({}) can have "
            "a recovery threshold of 1 but current recovery threshold value is "
            "({})",
            active_recovery_owners_count,
            get_recovery_threshold(tx));
        }
      }
      else if (active_recovery_participants_count < get_recovery_threshold(tx))
      {
        LOG_FAIL_FMT(
          "Cannot open network as number of active recovery members ({}) is "
          "less than recovery threshold ({})",
          active_recovery_participants_count,
          get_recovery_threshold(tx));
        return false;
      }

      auto active_service = service->get();
      if (!active_service.has_value())
      {
        LOG_FAIL_FMT("Failed to get active service");
        return false;
      }

      if (active_service->status == ServiceStatus::OPEN)
      {
        // If the service is already open, return with no effect
        return true;
      }

      if (
        active_service->status != ServiceStatus::OPENING &&
        active_service->status != ServiceStatus::WAITING_FOR_RECOVERY_SHARES)
      {
        LOG_FAIL_FMT(
          "Could not open current service: status is not OPENING or "
          "WAITING_FOR_RECOVERY_SHARES");
        return false;
      }

      active_service->status = ServiceStatus::OPEN;
      service->put(active_service.value());

      return true;
    }

    static std::optional<ServiceStatus> get_service_status(
      ccf::kv::ReadOnlyTx& tx)
    {
      auto* service = tx.ro<ccf::Service>(Tables::SERVICE);
      auto active_service = service->get();
      if (!active_service.has_value())
      {
        LOG_FAIL_FMT("Failed to get active service");
        return {};
      }

      return active_service->status;
    }

    static bool is_service_recovering(ccf::kv::ReadOnlyTx& tx)
    {
      const auto service_status = get_service_status(tx);
      return service_status.has_value() &&
        (service_status.value() == ServiceStatus::RECOVERING ||
         service_status.value() == ServiceStatus::WAITING_FOR_RECOVERY_SHARES);
    }

    static void trust_node(
      ccf::kv::Tx& tx,
      const NodeId& node_id,
      ccf::kv::Version latest_ledger_secret_seqno)
    {
      auto* nodes = tx.rw<ccf::Nodes>(Tables::NODES);
      auto node_info = nodes->get(node_id);

      if (!node_info.has_value())
      {
        throw std::logic_error(std::format("Node {} does not exist", node_id));
      }

      if (node_info->status == NodeStatus::RETIRED)
      {
        throw std::logic_error(std::format("Node {} is retired", node_id));
      }

      node_info->status = NodeStatus::TRUSTED;
      node_info->ledger_secret_seqno = latest_ledger_secret_seqno;
      nodes->put(node_id, node_info.value());

      LOG_INFO_FMT("Node {} is now {}", node_id, node_info->status);
    }

    static void set_constitution(
      ccf::kv::Tx& tx, const std::string& constitution)
    {
      tx.rw<ccf::Constitution>(Tables::CONSTITUTION)->put(constitution);
    }

    static void trust_node_measurement(
      ccf::kv::Tx& tx,
      const pal::PlatformAttestationMeasurement& node_measurement,
      const QuoteFormat& platform)
    {
      switch (platform)
      {
        case QuoteFormat::insecure_virtual:
        {
          tx.wo<VirtualMeasurements>(Tables::NODE_VIRTUAL_MEASUREMENTS)
            ->put(
              pal::VirtualAttestationMeasurement(
                node_measurement.data.begin(), node_measurement.data.end()),
              CodeStatus::ALLOWED_TO_JOIN);
          break;
        }
        case QuoteFormat::oe_sgx_v1:
        {
          tx.wo<CodeIDs>(Tables::NODE_CODE_IDS)
            ->put(
              pal::SgxAttestationMeasurement(node_measurement),
              CodeStatus::ALLOWED_TO_JOIN);
          break;
        }
        case QuoteFormat::amd_sev_snp_v1:
        {
          tx.wo<SnpMeasurements>(Tables::NODE_SNP_MEASUREMENTS)
            ->put(
              pal::SnpAttestationMeasurement(node_measurement),
              CodeStatus::ALLOWED_TO_JOIN);
          break;
        }
        default:
        {
          throw std::logic_error(std::format(
            "Unexpected quote format {} when trusting node code id",
            std::to_underlying(platform)));
        }
      }
    }

    static void trust_node_virtual_host_data(
      ccf::kv::Tx& tx, const HostData& host_data)
    {
      auto* host_data_table =
        tx.wo<ccf::VirtualHostDataMap>(Tables::VIRTUAL_HOST_DATA);
      host_data_table->insert(host_data);
    }

    static void trust_node_snp_host_data(
      ccf::kv::Tx& tx,
      const HostData& host_data,
      const std::optional<HostDataMetadata>& security_policy = std::nullopt)
    {
      auto* host_data_table = tx.wo<ccf::SnpHostDataMap>(Tables::HOST_DATA);
      if (security_policy.has_value())
      {
        auto raw_security_policy =
          ccf::ds::raw_from_b64(security_policy.value());
        host_data_table->put(
          host_data, {raw_security_policy.begin(), raw_security_policy.end()});
      }
      else
      {
        LOG_TRACE_FMT("Trusting node with unset policy");
        host_data_table->put(host_data, pal::snp::NO_SECURITY_POLICY);
      }
    }

    static void trust_node_uvm_endorsements(
      ccf::kv::Tx& tx,
      const std::optional<pal::UVMEndorsements>& uvm_endorsements,
      bool recovering)
    {
      if (!uvm_endorsements.has_value())
      {
        // UVM endorsements are optional
        return;
      }

      auto* uvme =
        tx.rw<ccf::SNPUVMEndorsements>(Tables::NODE_SNP_UVM_ENDORSEMENTS);

      if (!recovering)
      {
        uvme->put(
          uvm_endorsements->did,
          {{uvm_endorsements->feed, {uvm_endorsements->svn}}});
        LOG_INFO_FMT(
          "UVM descriptor set to did: {} feed: {} svn: {}",
          uvm_endorsements->did,
          uvm_endorsements->feed,
          uvm_endorsements->svn);
        return;
      }

      auto updated_map =
        uvme->get(uvm_endorsements->did).value_or(FeedToEndorsementsDataMap{});

      auto feed_it = updated_map.find(uvm_endorsements->feed);
      if (feed_it == updated_map.end())
      {
        updated_map[uvm_endorsements->feed] = {uvm_endorsements->svn};
        uvme->put(uvm_endorsements->did, updated_map);
        LOG_INFO_FMT(
          "UVM descriptor set to did: {} feed: {} svn: {} "
          "(no pre-existing entry for did and feed)",
          uvm_endorsements->did,
          uvm_endorsements->feed,
          uvm_endorsements->svn);
        return;
      }

      auto existing_svn = parse_svn(feed_it->second.svn);
      auto new_svn = parse_svn(uvm_endorsements->svn);
      auto min_svn = std::to_string(std::min(existing_svn, new_svn));

      if (min_svn != feed_it->second.svn)
      {
        updated_map[uvm_endorsements->feed] = {min_svn};
        uvme->put(uvm_endorsements->did, updated_map);
        LOG_INFO_FMT(
          "UVM descriptor set to did: {} feed: {} svn: {} (from {}) ",
          uvm_endorsements->did,
          uvm_endorsements->feed,
          min_svn,
          existing_svn);
        return;
      }

      LOG_INFO_FMT(
        "UVM descriptor unchanged for did: {} feed: {} svn: {} (startup "
        "svn is not lower: {})",
        uvm_endorsements->did,
        uvm_endorsements->feed,
        min_svn,
        new_svn);
    }

    static void trust_node_snp_tcb_version(
      ccf::kv::Tx& tx,
      const pal::snp::AttestationReport& attestation,
      bool recovering)
    {
      if (attestation == nullptr)
      {
        throw std::logic_error("Cannot access an empty SNP attestation report");
      }
      if (
        tav_snp_attestation_report_version(attestation.get()) <
        pal::snp::minimum_attestation_version)
      {
        throw std::logic_error(std::format(
          "SEV-SNP: attestation version {} is not supported. Minimum "
          "supported version is {}",
          tav_snp_attestation_report_version(attestation.get()),
          pal::snp::minimum_attestation_version));
      }
      // As cpuid -> attestation cpuid is surjective, we must use the local
      // cpuid and validate it against the attestation's cpuid
      auto cpuid = pal::snp::get_cpuid_untrusted();
      if (
        cpuid.get_family_id() !=
          tav_snp_attestation_report_cpuid_fam_id(attestation.get()) ||
        cpuid.get_model_id() !=
          tav_snp_attestation_report_cpuid_mod_id(attestation.get()) ||
        cpuid.stepping !=
          tav_snp_attestation_report_cpuid_step(attestation.get()))
      {
        throw std::runtime_error(std::format(
          "CPU-sourced cpuid does not match attestation cpuid ({} != {}, {}, "
          "{})",
          cpuid.hex_str(),
          tav_snp_attestation_report_cpuid_fam_id(attestation.get()),
          tav_snp_attestation_report_cpuid_mod_id(attestation.get()),
          tav_snp_attestation_report_cpuid_step(attestation.get())));
      }
      auto product = pal::snp::get_sev_snp_product(cpuid);
      const uint8_t* data = nullptr;
      size_t size = 0;
      tav_snp_attestation_report_reported_tcb(attestation.get(), &data, &size);
      trust_node_snp_tcb_version(
        tx,
        cpuid.hex_str(),
        pal::snp::TcbVersionRaw({data, size}).to_policy(product),
        recovering);
    }

    // On start, the reported TCB version is set as the minimum for the CPUID.
    // On recovery, an existing minimum is kept if it admits the reported TCB
    // version, and is otherwise replaced by it, so that the recovering node is
    // admitted. Either way, the minimum is one of the two values, unmodified,
    // never a combination of them.
    static void trust_node_snp_tcb_version(
      ccf::kv::Tx& tx,
      const std::string& cpuid,
      pal::snp::TcbVersionPolicy tcb_version,
      bool recovering)
    {
      auto* tcb_versions =
        tx.rw<ccf::SnpTcbVersionMap>(Tables::SNP_TCB_VERSIONS);
      auto existing = recovering ? tcb_versions->get(cpuid) : std::nullopt;
      if (existing.has_value())
      {
        if (pal::snp::TcbVersionPolicy::is_valid(existing.value(), tcb_version))
        {
          LOG_INFO_FMT(
            "SNP minimum TCB version for CPUID {} unchanged on recovery: {}",
            cpuid,
            nlohmann::json(existing.value()).dump());
          return;
        }

        LOG_INFO_FMT(
          "SNP minimum TCB version for CPUID {} set to {} on recovery, as the "
          "existing minimum {} does not admit it",
          cpuid,
          nlohmann::json(tcb_version).dump(),
          nlohmann::json(existing.value()).dump());
      }
      tcb_versions->put(cpuid, tcb_version);
    }

    static void init_configuration(
      ccf::kv::Tx& tx, const ServiceConfiguration& configuration)
    {
      auto* config = tx.rw<ccf::Configuration>(Tables::CONFIGURATION);
      if (config->has())
      {
        throw std::logic_error(
          "Cannot initialise service configuration: configuration already "
          "exists");
      }

      config->put(configuration);
    }

    static size_t get_recovery_threshold(ccf::kv::ReadOnlyTx& tx)
    {
      auto* config = tx.ro<ccf::Configuration>(Tables::CONFIGURATION);
      auto current_config = config->get();
      if (!current_config.has_value())
      {
        throw std::logic_error(
          "Failed to get recovery threshold: No active configuration found");
      }
      return current_config->recovery_threshold;
    }
  };
}
