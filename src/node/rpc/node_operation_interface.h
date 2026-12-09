// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/cose_signatures_config.h"
#include "ccf/crypto/pem.h"
#include "ccf/ds/quote_info.h"
#include "ccf/kv/tx.h"
#include "ccf/node/quote.h"
#include "ccf/node_startup_state.h"
#include "ccf/node_subsystem_interface.h"
#include "ccf/service/tables/code_id.h"
#include "node/recovery_decision_protocol.h"
#include "node/session_metrics.h"
#include "node/snapshot_verification_info.h"

namespace ccf
{
  using ExtendedState = std::tuple<
    NodeStartupState,
    std::optional<ccf::kv::Version> /* recovery_target_seqno */,
    std::optional<ccf::kv::Version> /* last_recovered_seqno */>;

  class AbstractNodeOperation : public ccf::AbstractNodeSubSystem
  {
  public:
    ~AbstractNodeOperation() override = default;

    static char const* get_subsystem_name()
    {
      return "NodeOperation";
    }

    virtual ExtendedState state() = 0;

    [[nodiscard]] virtual bool is_in_initialised_state() const = 0;
    [[nodiscard]] virtual bool is_part_of_public_network() const = 0;
    [[nodiscard]] virtual bool is_part_of_network() const = 0;
    [[nodiscard]] virtual bool is_reading_public_ledger() const = 0;
    [[nodiscard]] virtual bool is_reading_private_ledger() const = 0;

    virtual bool is_user_frontend_open() = 0;
    virtual bool is_member_frontend_open() = 0;
    [[nodiscard]] virtual bool is_accessible_to_members() const = 0;

    virtual bool can_replicate() = 0;
    virtual std::optional<ccf::NodeId> get_primary() = 0;

    virtual ccf::kv::Version get_last_recovered_signed_idx() = 0;
    virtual ccf::kv::Version get_startup_snapshot_seqno() = 0;
    virtual std::optional<SnapshotVerificationInfo>
    get_recovery_snapshot_verification_info() = 0;

    virtual SessionMetrics get_session_metrics() = 0;

    virtual QuoteVerificationResult verify_quote(
      ccf::kv::ReadOnlyTx& tx,
      const QuoteInfo& quote_info,
      const std::vector<uint8_t>& expected_node_public_key_der,
      pal::PlatformAttestationMeasurement& measurement,
      const std::optional<std::vector<uint8_t>>& code_transparent_statement,
      std::shared_ptr<NetworkIdentitySubsystemInterface>
        network_identity_subsystem) = 0;

    virtual void initiate_private_recovery(ccf::kv::Tx& tx) = 0;

    virtual void trigger_snapshot(ccf::kv::Tx& tx) = 0;

    virtual ccf::crypto::Pem get_self_signed_node_certificate() = 0;

    virtual const ccf::COSESignaturesConfig& get_cose_signatures_config() = 0;

    virtual RecoveryDecisionProtocolSubsystem& recovery_decision_protocol() = 0;

    virtual void shuffle_sealed_shares(ccf::kv::Tx& tx) = 0;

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
  };
}