// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/crypto/mldsa_parameter_set.h"
#include "ccf/crypto/pem.h"
#include "ccf/ds/quote_info.h"
#include "ccf/node_startup_state.h"
#include "ccf/service/node_info_network.h"
#include "ccf/service/tables/code_id.h"
#include "http/http_builder.h"
#include "http/http_parser.h"
#include "kv/store.h"
#include "node/configuration.h"
#include "node/ledger_secret.h"
#include "node/recovery_decision_protocol.h"
#include "node/rpc/gov_effects_interface.h"
#include "node/rpc/node_operation_interface.h"
#include "node/session_metrics.h"
#include "node/snapshot_verification_info.h"

namespace ccf
{
  class AbstractNodeState
  {
  public:
    virtual ~AbstractNodeState() = default;

    virtual void transition_service_to_open(
      ccf::kv::Tx& tx,
      AbstractGovernanceEffects::ServiceIdentities identities) = 0;
    virtual bool rekey_ledger(ccf::kv::Tx& tx) = 0;
    virtual void trigger_recovery_shares_refresh(ccf::kv::Tx& tx) = 0;
    virtual void trigger_ledger_chunk(ccf::kv::Tx& tx) = 0;
    virtual void trigger_snapshot(ccf::kv::Tx& tx) = 0;
    [[nodiscard]] virtual bool is_in_initialised_state() const = 0;
    [[nodiscard]] virtual bool is_part_of_public_network() const = 0;
    [[nodiscard]] virtual bool is_primary() const = 0;
    virtual bool can_replicate() = 0;
    virtual std::optional<ccf::NodeId> get_primary() = 0;
    [[nodiscard]] virtual bool is_reading_public_ledger() const = 0;
    [[nodiscard]] virtual bool is_reading_private_ledger() const = 0;
    [[nodiscard]] virtual bool is_part_of_network() const = 0;
    virtual ccf::kv::Version get_last_recovered_signed_idx() = 0;
    virtual void initiate_private_recovery(ccf::kv::Tx& tx) = 0;
    virtual ExtendedState state() = 0;
    virtual QuoteVerificationResult verify_quote(
      ccf::kv::ReadOnlyTx& tx,
      const QuoteInfo& quote_info,
      const std::vector<uint8_t>& expected_node_public_key_der,
      pal::PlatformAttestationMeasurement& measurement,
      const std::optional<std::vector<uint8_t>>& code_transparent_statement,
      std::shared_ptr<NetworkIdentitySubsystemInterface>
        network_identity_subsystem) = 0;
    virtual ccf::kv::Version get_startup_snapshot_seqno() = 0;
    virtual std::optional<SnapshotVerificationInfo>
    get_recovery_snapshot_verification_info() = 0;
    virtual SessionMetrics get_session_metrics() = 0;
    virtual ccf::crypto::Pem get_self_signed_certificate() = 0;
    virtual const ccf::COSESignaturesConfig& get_cose_signatures_config() = 0;
    virtual RecoveryDecisionProtocolSubsystem&
    get_recovery_decision_protocol() = 0;
    virtual void shuffle_sealed_shares(ccf::kv::Tx& tx) = 0;
    virtual void trigger_pq_service_identity_creation(
      ccf::kv::Tx& tx,
      ccf::crypto::MLDSAParameterSet parameter_set,
      const std::string& valid_from,
      std::optional<size_t> validity_period_days) = 0;
    virtual void abort_pq_service_identity_creation(ccf::kv::Tx& tx) = 0;

    [[nodiscard]] virtual std::optional<ccf::crypto::Pem>
    get_candidate_pq_priv_key()
    {
      return std::nullopt;
    }

    virtual bool commit_pq_candidate(
      ccf::kv::Tx& /*tx*/, const std::vector<uint8_t>& /*public_key_der*/)
    {
      return false;
    }

    virtual bool ack_pq_candidate(
      ccf::kv::Tx& /*tx*/, const ccf::NodeId& /*node_id*/)
    {
      return false;
    }

    virtual bool activate_pq_identity(ccf::kv::Tx& /*tx*/)
    {
      return false;
    }
    [[nodiscard]] virtual const ccf::CCFConfig& get_node_config() const = 0;
    [[nodiscard]] virtual const nlohmann::json& get_node_data() const = 0;
    virtual ccf::crypto::Pem get_network_cert() = 0;
    virtual void stop_notice() = 0;
    virtual bool has_received_stop_notice() = 0;
    virtual bool is_member_frontend_open() = 0;
    virtual bool is_user_frontend_open() = 0;
    [[nodiscard]] virtual bool is_accessible_to_members() const = 0;

    virtual std::shared_ptr<ccf::kv::Store> get_store() = 0;
  };
}
