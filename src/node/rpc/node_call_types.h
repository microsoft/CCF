// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/cose_signatures_config.h"
#include "ccf/ds/json_schema.h"
#include "ccf/identity_id_format.h"
#include "ccf/node/ledger_sign_mode.h"
#include "ccf/node_startup_state.h"
#include "ccf/service/local_sealing.h"
#include "ccf/service/node_info_network.h"
#include "ccf/service/service_config.h"
#include "ccf/service/tables/code_id.h"
#include "ccf/service/tables/host_data.h"
#include "ccf/service/tables/members.h"
#include "ccf/service/tables/self_healing_open.h"
#include "ccf/service/tables/service.h"
#include "node/identity.h"
#include "node/ledger_secrets.h"
#include "node/snapshot_verification_info.h"
#include "pal/uvm_endorsements.h"

#include <nlohmann/json.hpp>

namespace ccf
{
  struct GetState
  {
    using In = void;

    struct Out
    {
      ccf::NodeId node_id;
      ccf::NodeStartupState state{};
      ccf::kv::Version last_signed_seqno{};
      ccf::kv::Version startup_seqno{};

      // Only on recovery
      std::optional<ccf::kv::Version> recovery_target_seqno;
      std::optional<ccf::kv::Version> last_recovered_seqno;

      bool stop_notice{};
    };
  };

  struct GetVersion
  {
    using In = void;

    struct Out
    {
      std::string ccf_version;
      std::string quickjs_version;
      bool unsafe{};
    };
  };

  struct CreateNetworkNodeToNode
  {
    struct GenesisInfo
    {
      std::vector<ccf::NewMember> members;
      std::string constitution;
      ccf::ServiceConfiguration service_configuration;

      bool operator==(const GenesisInfo&) const = default;
    };

    struct In
    {
      NodeId node_id;
      ccf::crypto::Pem certificate_signing_request;
      ccf::crypto::Pem node_endorsed_certificate;
      ccf::crypto::Pem public_key;
      ccf::crypto::Pem service_cert;
      std::optional<ccf::crypto::Pem> pq_service_cert = std::nullopt;
      QuoteInfo quote_info;
      ccf::crypto::Pem public_encryption_key;
      pal::PlatformAttestationMeasurement measurement;
      std::optional<HostDataMetadata> snp_security_policy =
        std::nullopt; // base64-encoded
      std::optional<pal::UVMEndorsements> snp_uvm_endorsements = std::nullopt;
      NodeInfoNetwork node_info_network;
      nlohmann::json node_data;
      nlohmann::json service_data;
      ccf::TxID create_txid;
      std::optional<std::pair<SealedRecoveryKey, sealing_recovery::Name>>
        sealing_recovery_data = std::nullopt;

      // Only set on genesis transaction, but not on recovery
      std::optional<GenesisInfo> genesis_info = std::nullopt;
    };
  };

  DECLARE_JSON_TYPE(CreateNetworkNodeToNode::GenesisInfo);
  DECLARE_JSON_REQUIRED_FIELDS(
    CreateNetworkNodeToNode::GenesisInfo,
    members,
    constitution,
    service_configuration);

  struct JoinNetworkNodeToNode
  {
    struct In
    {
      IdentityIdFormat id_format = IdentityIdFormat::SHA256;
      NodeInfoNetwork node_info_network;
      QuoteInfo quote_info;
      ccf::crypto::Pem public_encryption_key;
      std::optional<ccf::kv::Version> startup_seqno = std::nullopt;
      std::optional<ccf::crypto::Pem> certificate_signing_request =
        std::nullopt;
      nlohmann::json node_data = nullptr;
      std::optional<std::pair<SealedRecoveryKey, sealing_recovery::Name>>
        sealing_recovery_data = std::nullopt;
      std::optional<std::vector<uint8_t>> code_transparent_statement =
        std::nullopt;
      std::optional<ccf::LedgerSignMode> ledger_sign_mode = std::nullopt;
      // Incremented by the joiner each time it retries a join request after
      // receiving a StartupSeqnoIsOld response.
      std::optional<uint32_t> join_fetch_count = std::nullopt;
      // Whether the joiner can hold an ML-DSA service identity. Absent on
      // nodes that predate the field, which cannot.
      std::optional<bool> mldsa_supported = std::nullopt;
    };

    struct Out
    {
      NodeStatus node_status{};

      // Deprecated in 2.x
      std::optional<NodeId> node_id = std::nullopt;

      struct NetworkInfo
      {
        bool public_only = false;
        ccf::kv::Version last_recovered_signed_idx = ccf::kv::NoVersion;
        LedgerSecretsMap ledger_secrets;
        NetworkIdentity identity;
        std::optional<ServiceStatus> service_status = std::nullopt;

        std::optional<ccf::crypto::Pem> endorsed_certificate = std::nullopt;
        std::optional<ccf::COSESignaturesConfig> cose_signatures_config =
          std::nullopt;
        // Recorded trusted-peer endpoints let the joiner reply before it has
        // replicated the node table. Older primaries omit this field.
        std::map<NodeId, std::string> node_to_node_tls_addresses;
        std::optional<SnapshotVerificationInfo> snapshot_verification_info =
          std::nullopt;
        // Candidate ML-DSA private key when joining during an active PQ
        // service identity rollout, before activation.
        std::optional<ccf::crypto::Pem> candidate_pq_priv_key = std::nullopt;

        NetworkInfo() = default;

        NetworkInfo(
          bool public_only,
          ccf::kv::Version last_recovered_signed_idx,
          LedgerSecretsMap ledger_secrets,
          const NetworkIdentity& identity,
          ServiceStatus service_status,
          std::optional<ccf::crypto::Pem> endorsed_certificate,
          std::optional<ccf::COSESignaturesConfig> cose_signatures_config_) :
          public_only(public_only),
          last_recovered_signed_idx(last_recovered_signed_idx),
          ledger_secrets(std::move(ledger_secrets)),
          identity(identity),
          service_status(service_status),
          endorsed_certificate(std::move(endorsed_certificate)),
          cose_signatures_config(std::move(cose_signatures_config_))
        {}

        bool operator==(const NetworkInfo& other) const
        {
          return public_only == other.public_only &&
            last_recovered_signed_idx == other.last_recovered_signed_idx &&
            ledger_secrets == other.ledger_secrets &&
            identity == other.identity &&
            service_status == other.service_status &&
            endorsed_certificate == other.endorsed_certificate &&
            cose_signatures_config == other.cose_signatures_config &&
            node_to_node_tls_addresses == other.node_to_node_tls_addresses &&
            snapshot_verification_info == other.snapshot_verification_info;
        }

        bool operator!=(const NetworkInfo& other) const
        {
          return !(*this == other);
        }
      };

      // Only set if the caller node is trusted
      std::optional<NetworkInfo> network_info = std::nullopt;
    };
  };

}
