// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/cose_signatures_config.h"
#include "ccf/crypto/entropy.h"
#include "ccf/crypto/mldsa_key_pair.h"
#include "ccf/crypto/pem.h"
#include "ccf/crypto/symmetric_key.h"
#include "ccf/crypto/verifier.h"
#include "ccf/ds/json.h"
#include "ccf/ds/locking.h"
#include "ccf/ds/x509_time_fmt.h"
#include "ccf/entity_id.h"
#include "ccf/js/core/context.h"
#include "ccf/kv/tx.h"
#include "ccf/node/start_type.h"
#include "ccf/pal/attestation_sev_snp.h"
#include "ccf/pal/platform.h"
#include "ccf/pal/snp_ioctl.h"
#include "ccf/pal/uvm_endorsements.h"
#include "ccf/reconfiguration_type.h"
#include "ccf/service/node_info_network.h"
#include "ccf/service/tables/self_healing_open.h"
#include "ccf/service/tables/service.h"
#include "consensus/aft/cft.h"
#include "consensus/ledger_enclave.h"
#include "crypto/certs.h"
#include "ds/ccf_assert.h"
#include "ds/files.h"
#include "ds/internal_logger.h"
#include "ds/state_machine.h"
#include "encryptor.h"
#include "history.h"
#include "http/http_parser.h"
#include "http_client/curl.h"
#include "js/global_class_ids.h"
#include "network_state.h"
#include "node/commit_callback_subsystem.h"
#include "node/configuration.h"
#include "node/env.h"
#include "node/hooks.h"
#include "node/http_node_client.h"
#include "node/internal_tables_access.h"
#include "node/jwt_key_auto_refresh.h"
#include "node/ledger_secret.h"
#include "node/ledger_secrets.h"
#include "node/local_sealing.h"
#include "node/node_channel_bridge.h"
#include "node/node_inbound_message.h"
#include "node/open_service.h"
#include "node/pending_node_cleanup.h"
#include "node/recovered_service_opening_task.h"
#include "node/recovery_decision_protocol.h"
#include "node/recovery_snapshot_ledger.h"
#include "node/retired_nodes_cleanup.h"
#include "service/tables/pq_identity_rollout.h"
#include "tls/openssl_connection_utils.h"

#include <openssl/crypto.h>
#include "node/retry_on_compacted_version_conflict.h"
#include "node/rpc/abstract_rpc_sessions.h"
#include "node/rpc/ledger_interface.h"
#include "node/runtime_control.h"
#include "node/signature_cache_subsystem.h"
#include "node/snapshotter.h"
#include "node/startup_inputs.h"
#include "node_to_node.h"
#include "pal/quote_generation.h"
#include "pal/uvm_endorsements.h"
#include "quote_endorsements_client.h"
#include "rpc/frontend.h"
#include "rpc/serialization.h"
#include "secret_broadcast.h"
#include "service/tables/local_sealing.h"
#include "service/tables/recovery_type.h"
#include "share_manager.h"
#include "snapshots/fetch.h"
#include "snapshots/filenames.h"
#include "tasks/job_board.h"

#include <arpa/inet.h>
#include <format>
#include <optional>

#ifdef USE_NULL_ENCRYPTOR
#  include "kv/null_encryptor.h"
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <limits>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <tuple>
#include <unordered_set>
#include <utility>
#include <vector>

namespace ccf
{
  using CftType = aft::Aft<::consensus::LedgerEnclave>;

  struct NodeCreateInfo
  {
    ccf::crypto::Pem self_signed_node_cert;
    ccf::crypto::Pem service_cert;
    std::optional<ccf::crypto::Pem> pq_service_cert = std::nullopt;
  };

  inline void reset_data(std::vector<uint8_t>& data)
  {
    data.clear();
    data.shrink_to_fit();
  }

  // Resolve the latest signature view from both signature tables.
  // In a mixed dual/COSE-only ledger, the traditional signature table may
  // contain a stale entry from before the switch to COSE-only. Always pick
  // the signature at the higher seqno.
  inline ccf::kv::Term resolve_latest_sig_view(ccf::kv::ReadOnlyTx& tx)
  {
    ccf::kv::Version best_seqno = 0;
    ccf::kv::Term best_view = 0;

    auto ls = tx.ro<ccf::Signatures>(Tables::SIGNATURES)->get();
    if (ls.has_value())
    {
      best_seqno = ls->seqno;
      best_view = ls->view;
    }

    auto lcs = tx.ro<ccf::CoseSignatures>(Tables::COSE_SIGNATURES)
                 ->get(ccf::IdentityType::CLASSICAL);
    if (lcs.has_value())
    {
      auto receipt = cose::decode_ccf_receipt(lcs.value(), false);
      auto tx_id_opt = ccf::TxID::from_str(receipt.phdr.ccf.txid);
      if (!tx_id_opt.has_value())
      {
        throw std::logic_error(std::format(
          "Failed to parse TxID from COSE signature: {}",
          receipt.phdr.ccf.txid));
      }
      if (tx_id_opt->seqno > best_seqno)
      {
        best_seqno = tx_id_opt->seqno;
        best_view = tx_id_opt->view;
      }
    }

    if (best_seqno == 0)
    {
      throw std::logic_error("No signature found");
    }

    return best_view;
  }

  class NodeState : public AbstractNodeState,
                    public std::enable_shared_from_this<NodeState>
  {
    friend class RecoveryDecisionProtocolSubsystem;
    friend struct RecoveryDecisionProtocolTestAccess;

    struct FetchSnapshot : public ccf::tasks::BaseTask
    {
      const ccf::CCFConfig::Command::Join join_config;
      const std::vector<uint8_t> service_cert;
      const ccf::CCFConfig::Snapshots snapshot_config;
      NodeState* owner;

      FetchSnapshot(
        ccf::CCFConfig::Command::Join join_config_,
        std::vector<uint8_t> service_cert_,
        ccf::CCFConfig::Snapshots snapshot_config_,
        NodeState* owner_) :
        join_config(std::move(join_config_)),
        service_cert(std::move(service_cert_)),
        snapshot_config(std::move(snapshot_config_)),
        owner(owner_)
      {}

      void do_task_implementation() override
      {
        // NB: Eventually this shouldn't be blocking, but reusing the current
        // (blocking) helper for now
        auto latest_peer_snapshot = snapshots::fetch_from_peer(
          join_config.target_rpc_address,
          service_cert,
          join_config.fetch_snapshot_max_attempts,
          join_config.fetch_snapshot_retry_interval.count_ms(),
          join_config.fetch_snapshot_max_size.count_bytes());

        // Ensure the in-flight task reference is cleared when this
        // task completes, regardless of outcome, so that a subsequent
        // join-retry can schedule a new fetch if needed.
        struct ClearOnExit
        {
          NodeState* owner;

          ~ClearOnExit()
          {
            std::lock_guard<ds::Mutex> guard(owner->lock);
            owner->snapshot_fetch_task = nullptr;
          }
        } clear_on_exit{owner};

        if (latest_peer_snapshot.has_value())
        {
          LOG_INFO_FMT(
            "Received snapshot {} from peer (size: {})",
            latest_peer_snapshot->snapshot_name,
            latest_peer_snapshot->snapshot_data.size());

          try
          {
            const auto segments =
              separate_segments(latest_peer_snapshot->snapshot_data);
            // The join response supplies the historical signer chain. Until
            // then, check only the receipt structure and snapshot digest.
            verify_snapshot(segments);
          }
          catch (const std::exception& e)
          {
            LOG_FAIL_FMT(
              "Error while verifying fetched snapshot {}: {}",
              latest_peer_snapshot->snapshot_name,
              e.what());

            return;
          }

          const auto snapshot_path =
            std::filesystem::path(latest_peer_snapshot->snapshot_name);

          // Ensure snapshot name is a simple filename (no directories, no "..",
          // not absolute) before using it as a filesystem path.
          if (
            snapshot_path.empty() || snapshot_path.is_absolute() ||
            snapshot_path.has_parent_path() ||
            snapshot_path.filename() != snapshot_path)
          {
            LOG_FAIL_FMT(
              "Rejecting snapshot with invalid name '{}' from peer",
              latest_peer_snapshot->snapshot_name);
            return;
          }
          const auto dst_path =
            std::filesystem::path(snapshot_config.directory) / snapshot_path;

          const auto snapshot_seqno =
            snapshots::get_snapshot_idx_from_file_name(
              latest_peer_snapshot->snapshot_name);

          std::lock_guard<ds::Mutex> guard(owner->lock);
          if (
            !owner->sm.check(NodeStartupState::pending) ||
            owner->network.tables->get_readiness() ==
              ccf::kv::StoreReadiness::Failed)
          {
            LOG_INFO_FMT(
              "Discarding fetched snapshot: join is no longer pending");
            return;
          }
          owner->set_startup_snapshot(
            snapshot_seqno, std::move(latest_peer_snapshot->snapshot_data));
          owner->fetched_snapshot_path = dst_path;
        }
      }

      [[nodiscard]] const std::string& get_name() const override
      {
        static const std::string name = "FetchSnapshot";
        return name;
      }
    };

    struct BackupSnapshotFetch : public ccf::tasks::BaseTask
    {
      const ccf::CCFConfig::Snapshots snapshot_config;
      ccf::kv::Version since_seqno;
      NodeState* owner;

      BackupSnapshotFetch(
        ccf::CCFConfig::Snapshots snapshot_config_,
        ccf::kv::Version since_seqno_,
        NodeState* owner_) :
        snapshot_config(std::move(snapshot_config_)),
        since_seqno(since_seqno_),
        owner(owner_)
      {}

      void do_task_implementation() override
      {
        struct ClearOnExit
        {
          NodeState* owner;
          BackupSnapshotFetch* task;

          ~ClearOnExit()
          {
            std::lock_guard<ds::Mutex> guard(
              owner->backup_snapshot_fetch_task_lock);
            if (owner->backup_snapshot_fetch_task.get() == task)
            {
              owner->backup_snapshot_fetch_task = nullptr;
            }
          }
        } clear_on_exit{owner, this};

        // Resolve the primary's RPC address
        std::string primary_address;
        std::vector<uint8_t> service_cert;
        {
          auto primary_id = owner->consensus->primary();
          if (!primary_id.has_value())
          {
            LOG_INFO_FMT(
              "BackupSnapshotFetch: No known primary, skipping fetch");
            return;
          }

          std::optional<ccf::NodeInfo> node_info;
          if (!ccf::retry_on_compacted_version_conflict(
                "BackupSnapshotFetch: Primary node lookup", [&] {
                  auto tx = owner->network.tables->create_read_only_tx();
                  node_info =
                    tx.ro<ccf::Nodes>(Tables::NODES)->get(primary_id.value());
                }))
          {
            LOG_FAIL_FMT(
              "BackupSnapshotFetch: Could not read primary node {} from nodes "
              "table after repeated compaction conflicts, skipping fetch",
              primary_id.value());
            return;
          }

          if (!node_info.has_value())
          {
            LOG_INFO_FMT(
              "BackupSnapshotFetch: Could not find primary node {} in nodes "
              "table",
              primary_id.value());
            return;
          }

          // Use the configured RPC interface to find the primary's address
          const auto& target_interface =
            snapshot_config.backup_fetch.target_rpc_interface;
          auto iface_it = node_info->rpc_interfaces.find(target_interface);
          if (iface_it == node_info->rpc_interfaces.end())
          {
            LOG_INFO_FMT(
              "BackupSnapshotFetch: Primary node {} does not have RPC "
              "interface '{}' configured",
              primary_id.value(),
              target_interface);
            return;
          }
          primary_address = iface_it->second.published_address;

          if (owner->network.identity == nullptr)
          {
            LOG_INFO_FMT(
              "BackupSnapshotFetch: No service identity available, cannot "
              "construct TLS credentials for fetching snapshot");
            return;
          }

          service_cert = owner->network.identity->cert.raw();
        }

        LOG_INFO_FMT(
          "BackupSnapshotFetch: Attempting to fetch snapshot from primary at "
          "{}",
          primary_address);

        const auto& bf = snapshot_config.backup_fetch;

        auto latest_peer_snapshot = snapshots::fetch_from_peer(
          primary_address,
          service_cert,
          bf.max_attempts,
          bf.retry_interval.count_ms(),
          bf.max_size.count_bytes(),
          since_seqno);

        if (latest_peer_snapshot.has_value())
        {
          LOG_INFO_FMT(
            "BackupSnapshotFetch: Received snapshot {} from primary (size: "
            "{})",
            latest_peer_snapshot->snapshot_name,
            latest_peer_snapshot->snapshot_data.size());

          const auto snapshot_path =
            std::filesystem::path(latest_peer_snapshot->snapshot_name);

          if (
            snapshot_path.empty() || snapshot_path.is_absolute() ||
            snapshot_path.has_parent_path() ||
            snapshot_path.filename() != snapshot_path)
          {
            LOG_FAIL_FMT(
              "BackupSnapshotFetch: Rejecting snapshot with invalid name "
              "'{}' from primary",
              latest_peer_snapshot->snapshot_name);
            return;
          }

          const auto dst_path =
            std::filesystem::path(snapshot_config.directory) / snapshot_path;

          if (files::exists(dst_path))
          {
            LOG_INFO_FMT(
              "BackupSnapshotFetch: Snapshot {} already exists locally, "
              "skipping write",
              dst_path.string());
            return;
          }

          try
          {
            files::dump(latest_peer_snapshot->snapshot_data, dst_path);
          }
          catch (const std::exception& e)
          {
            LOG_FAIL_FMT(
              "BackupSnapshotFetch: Failed to write snapshot {}: {}",
              dst_path.string(),
              e.what());

            // A partial file sits under the committed snapshot name, so it
            // would be mistaken for a usable snapshot and never fetched again
            std::error_code ec;
            std::filesystem::remove(dst_path, ec);
            if (ec)
            {
              LOG_FAIL_FMT(
                "BackupSnapshotFetch: Failed to remove incomplete snapshot {}: "
                "{}",
                dst_path.string(),
                ec.message());
            }
            return;
          }

          LOG_INFO_FMT(
            "BackupSnapshotFetch: Wrote snapshot {} ({} bytes)",
            dst_path.string(),
            latest_peer_snapshot->snapshot_data.size());
        }
        else
        {
          LOG_INFO_FMT(
            "BackupSnapshotFetch: No snapshot available from primary");
        }
      }

      [[nodiscard]] const std::string& get_name() const override
      {
        static const std::string name = "BackupSnapshotFetch";
        return name;
      }
    };

  private:
    //
    // this node's core state
    //
    ::ds::StateMachine<NodeStartupState> sm;
    ds::Mutex lock;
    StartType start_type = StartType::Start;

    ccf::crypto::CurveID curve_id;
    std::vector<ccf::crypto::SubjectAltName> subject_alt_names;

    std::shared_ptr<ccf::crypto::ECKeyPair_OpenSSL> node_sign_kp;
    NodeId self;
    std::shared_ptr<ccf::crypto::RSAKeyPair> node_encrypt_kp;
    ds::Mutex node_certificates_lock;
    ccf::crypto::Pem self_signed_node_cert;
    std::optional<ccf::crypto::Pem> endorsed_node_cert = std::nullopt;
    QuoteInfo quote_info;
    pal::PlatformAttestationMeasurement node_measurement;
    std::optional<pal::snp::TcbVersionRaw> snp_tcb_version = std::nullopt;
    ccf::CCFConfig config;
    std::string startup_time;
    StartupInputs startup_inputs;
    std::optional<pal::UVMEndorsements> snp_uvm_endorsements = std::nullopt;
    std::shared_ptr<QuoteEndorsementsClient> quote_endorsements_client =
      nullptr;

    std::atomic<bool> stop_noticed = false;
    ccf::AbstractRuntimeControl& runtime_control;

    //
    // kv store, replication, and I/O
    //
    std::shared_ptr<AbstractNodeTransport> node_transport;
    std::shared_ptr<AbstractLedgerSubsystemInterface> ledger_subsystem;
    ccf::consensus::Configuration consensus_config;
    size_t sig_tx_interval = 0;
    size_t sig_ms_interval = 0;

    NetworkState& network;

    std::shared_ptr<ccf::kv::Consensus> consensus;
    std::shared_ptr<RPCMap> rpc_map;
    std::shared_ptr<NodeToNode> n2n_channels;
    std::shared_ptr<Forwarder<NodeToNode>> cmd_forwarder;
    std::shared_ptr<ccf::CommitCallbackSubsystem> commit_callbacks = nullptr;
    std::shared_ptr<ccf::SignatureCacheSubsystem> signature_cache = nullptr;
    std::shared_ptr<AbstractRPCSessions> rpcsessions;

    std::shared_ptr<ccf::kv::TxHistory> history;
    std::shared_ptr<ccf::kv::AbstractTxEncryptor> encryptor;
    std::shared_ptr<HTTPNodeClient> node_client;

    enum class IdentityMsg : uint8_t
    {
      key_transfer = 0,
      key_ack = 1
    };

    ccf::ds::Mutex pq_rollout_lock;
    ccf::crypto::MLDSAKeyPairPtr candidate_pq_kp CCF_GUARDED_BY(pq_rollout_lock);

    ShareManager share_manager;
    std::shared_ptr<Snapshotter> snapshotter;

    //
    // recovery
    //
    std::shared_ptr<ccf::kv::Store> recovery_store;

    ccf::kv::Version recovery_v = 0;
    ccf::crypto::Sha256Hash recovery_root;
    std::vector<ccf::kv::Version> view_history;
    ::consensus::Index last_recovered_signed_idx = 0;

    // Dedicated mutex for the two recovery fields below, which are written
    // from KV hooks and read from governance paths which must not take the
    // broad NodeState::lock. Because the recovery map hook runs from
    // apply_changes(), with KV map locks held, this mutex must never be held
    // while accessing the KV store. Accessors copy the state out and release
    // the mutex before doing any KV work.
    ds::Mutex recovery_secrets_lock;
    RecoveredEncryptedLedgerSecrets recovered_encrypted_ledger_secrets;
    using SealedRecoveryData = std::optional<
      std::tuple<ccf::NodeId, std::vector<uint8_t>, SealedRecoveryKey>>;
    SealedRecoveryData cached_sealed_recovery_data = std::nullopt;

    ::consensus::Index last_recovered_idx = 0;
    static const size_t recovery_batch_size = 100;

    // Only a node which is primary when it completes private recovery opens
    // the recovered service then, and that opening can be rolled back by an
    // election before it commits, including one won by a node which completed
    // private recovery as a backup. So from when this node begins private
    // recovery until it sees an opening commit, a node which has completed
    // private recovery also tries to open the service in each view in which it
    // is primary. Committed is permanent, and may be set
    // before private recovery begins, since global hooks run in table order.
    // The service hook only acts on openings of this node's service identity,
    // which is new on recovery, so the only opening a recovering node can see
    // commit is the recovered service's.
    enum class RecoveredServiceOpening : uint8_t
    {
      NotRecovering,
      Pending,
      Committed
    };
    std::atomic<RecoveredServiceOpening> recovered_service_opening =
      RecoveredServiceOpening::NotRecovering;
    // View of this node's latest attempt to open the recovered service
    std::atomic<ccf::View> recovered_service_open_view = VIEW_UNKNOWN;

    //
    // JWT key auto-refresh
    //
    std::shared_ptr<JwtKeyAutoRefresh> jwt_key_auto_refresh;
    std::shared_ptr<PendingNodeCleanup> pending_node_cleanup;

    std::unique_ptr<StartupSnapshotInfo> startup_snapshot_info = nullptr;
    std::optional<std::filesystem::path> fetched_snapshot_path = std::nullopt;
    std::vector<CollectedCoseEndorsement> recovery_snapshot_endorsements;
    bool recovery_snapshot_endorsements_from_scan = false;
    std::optional<SnapshotVerificationInfo> snapshot_verification_info =
      std::nullopt;
    // Public maps captured when the startup snapshot's public domain is
    // installed, so that private recovery need not deserialise them again
    std::optional<ccf::kv::Store::SnapshotPublicMaps>
      startup_snapshot_public_maps = std::nullopt;
    // Set once private recovery has consumed the startup snapshot, whose
    // private domain is decrypted in place, so it cannot be used again
    bool startup_snapshot_consumed = false;
    // Set to the snapshot seqno when a node starts from one and remembered for
    // the lifetime of the node
    ccf::kv::Version startup_seqno = 0;

    ccf::tasks::Task join_periodic_task;
    ccf::tasks::Task snapshot_fetch_task;
    ds::Mutex backup_snapshot_fetch_task_lock;
    ccf::tasks::Task backup_snapshot_fetch_task;

    // Set while a join request is in flight so the periodic join timer does
    // not issue overlapping requests. The shared CurlmLibuvContextSingleton is
    // also used by other clients (JWT refresh, endorsements, snapshot fetch);
    // because config.command.join.retry_timeout (default 1s) is far shorter
    // than the per-attempt timeout (CONNECTTIMEOUT 5s / TIMEOUT 60s), unguarded
    // retries could accumulate in-flight requests and starve those other users.
    // Reset atomically from the response callback, which runs on the libuv
    // thread and so must not take NodeState::lock.
    std::atomic<bool> join_request_in_flight = false;

    // A successful PENDING response proves that this joiner's TLS settings and
    // pinned service identity are valid. A later generic TLS handshake failure
    // can then be retried safely while the target changes role.
    bool has_received_pending_join_response = false;

    // Number of times we have fetched the latest snapshot from the primary
    size_t join_fetch_count = 0;

    std::shared_ptr<ccf::kv::AbstractTxEncryptor> make_encryptor()
    {
#ifdef USE_NULL_ENCRYPTOR
      return std::make_shared<ccf::kv::NullTxEncryptor>();
#else
      return std::make_shared<NodeEncryptor>(network.ledger_secrets);
#endif
    }

    ccf::crypto::Sha256Hash verify_recovery_snapshot_receipt_unsafe(
      std::span<const uint8_t> receipt_bytes,
      ccf::kv::Version snapshot_seqno,
      std::vector<CollectedCoseEndorsement>& endorsements)
    {
      if (!startup_inputs.previous_service_identity.has_value())
      {
        throw std::logic_error("No previous service identity is configured");
      }

      const ccf::crypto::Pem target_identity(
        *startup_inputs.previous_service_identity);
      if (receipt_bytes.empty())
      {
        throw std::logic_error("Empty snapshot receipt");
      }

      constexpr uint8_t ENCODED_COSE_SIGN1_TAG = 0xD2;
      if (receipt_bytes[0] != ENCODED_COSE_SIGN1_TAG)
      {
        throw std::logic_error("Snapshot receipt is not a COSE_Sign1 receipt");
      }

      const auto receipt = ccf::cose::decode_ccf_receipt(
        {receipt_bytes.begin(), receipt_bytes.end()},
        /* recompute_root */ true);
      if (receipt.claims_digest.size() != ccf::crypto::Sha256Hash::SIZE)
      {
        throw std::logic_error("Invalid snapshot receipt claims digest size");
      }
      const auto claims_digest = ccf::crypto::Sha256Hash::from_span(
        std::span(receipt.claims_digest)
          .first<ccf::crypto::Sha256Hash::SIZE>());

      std::string direct_verification_error;
      try
      {
        const auto verifier =
          ccf::crypto::make_cose_verifier_from_pem_cert(target_identity);
        if (verifier->verify_detached(receipt_bytes, receipt.merkle_root))
        {
          LOG_INFO_FMT(
            "Recovery snapshot at {} is directly signed by the configured "
            "previous service identity",
            snapshot_seqno);
          return claims_digest;
        }
        direct_verification_error =
          "Previous service identity does not match the service identity that "
          "signed the snapshot";
      }
      catch (const std::exception& e)
      {
        direct_verification_error = e.what();
      }

      LOG_INFO_FMT(
        "Recovery snapshot at {} is not directly signed by the configured "
        "previous service identity ({}); scanning the public ledger suffix "
        "for COSE endorsements",
        snapshot_seqno,
        direct_verification_error);

      auto scan = scan_recovery_snapshot_ledger_files(
        config.ledger, network.tables->get_encryptor(), snapshot_seqno);
      const auto target_key = ccf::crypto::public_key_der_from_cert(
        ccf::crypto::cert_pem_to_der(target_identity));
      const auto snapshot_signer_key =
        validate_recovery_snapshot_endorsement_chain(
          scan.endorsements, target_key, snapshot_seqno);
      const auto verifier =
        ccf::crypto::make_cose_verifier_from_key(snapshot_signer_key);
      if (!verifier->verify_detached(receipt_bytes, receipt.merkle_root))
      {
        throw std::logic_error(
          "Snapshot receipt signature verification failed under the "
          "endorsed snapshot service identity");
      }
      LOG_INFO_FMT(
        "Validated {} recovery snapshot endorsement(s) in memory",
        scan.endorsements.size());
      endorsements = std::move(scan.endorsements);
      return claims_digest;
    }

    void find_local_startup_snapshot()
    {
      if (start_type != StartType::Join && start_type != StartType::Recover)
      {
        return;
      }

      std::vector<std::filesystem::path> directories;
      directories.emplace_back(config.snapshots.directory);
      const auto& read_only_dir = config.snapshots.read_only_directory;
      if (read_only_dir.has_value())
      {
        directories.emplace_back(read_only_dir.value());
      }

      const auto committed_snapshots =
        snapshots::find_committed_snapshots_in_directories(directories);
      for (const auto& [snapshot_seqno, snapshot_path] : committed_snapshots)
      {
        if (start_type == StartType::Recover)
        {
          try
          {
            std::ifstream input(snapshot_path, std::ios::binary);
            const auto receipt_bytes = read_snapshot_receipt(input);
            std::vector<CollectedCoseEndorsement> endorsements;
            const auto claims_digest = verify_recovery_snapshot_receipt_unsafe(
              receipt_bytes, snapshot_seqno, endorsements);
            auto snapshot_data = files::slurp(snapshot_path, true);
            const auto segments = separate_segments(snapshot_data);
            if (!std::ranges::equal(segments.receipt, receipt_bytes))
            {
              throw std::logic_error(
                "Snapshot receipt changed during validation");
            }
            verify_snapshot_digest(segments.header_and_body, claims_digest);
            verify_snapshot_seqno(
              segments, network.tables->get_encryptor(), snapshot_seqno);
            recovery_snapshot_endorsements = std::move(endorsements);
            recovery_snapshot_endorsements_from_scan =
              !recovery_snapshot_endorsements.empty();
            startup_snapshot_info = std::make_unique<StartupSnapshotInfo>(
              snapshot_seqno, std::move(snapshot_data));
            LOG_INFO_FMT(
              "Selected recovery snapshot {} at seqno {}",
              snapshot_path.string(),
              snapshot_seqno);
            return;
          }
          catch (const std::exception& e)
          {
            LOG_FAIL_FMT(
              "Recovery snapshot {} cannot be verified: {}. Looking for an "
              "older snapshot.",
              snapshot_path.string(),
              e.what());
            continue;
          }
        }

        auto snapshot_data = files::slurp(snapshot_path);
        LOG_INFO_FMT(
          "Found latest local snapshot file: {} (size: {})",
          snapshot_path.string(),
          snapshot_data.size());

        try
        {
          const auto segments = separate_segments(snapshot_data);
          verify_snapshot(segments, startup_inputs.previous_service_identity);
        }
        catch (const std::exception& e)
        {
          LOG_FAIL_FMT(
            "Error while verifying {}: {}", snapshot_path.string(), e.what());

          const auto dir = snapshot_path.parent_path();
          const auto file_name = snapshot_path.filename();

          if (dir == config.snapshots.directory)
          {
            LOG_INFO_FMT(
              "Ignoring corrupt snapshot {} in directory {} and looking for "
              "next",
              dir.string(),
              snapshot_path.string());
            try
            {
              snapshots::ignore_snapshot_file(dir, file_name.string());
            }
            catch (std::logic_error& e)
            {
              LOG_FAIL_FMT("Unable to mark snapshot as ignored: {}", e.what());
            }
          }
          else
          {
            LOG_FAIL_FMT(
              "Snapshot {} is in a read-only directory {}, so will not be "
              "modified. Ignoring and looking for next",
              snapshot_path.string(),
              dir.string());
          }

          continue;
        }

        set_startup_snapshot(snapshot_seqno, std::move(snapshot_data));
        return;
      }

      LOG_INFO_FMT("No usable local snapshot found");
    }

    void set_startup_snapshot(
      ccf::kv::Version snapshot_seqno, std::vector<uint8_t>&& snapshot_data)
    {
      if (network.tables->get_readiness() == ccf::kv::StoreReadiness::Failed)
      {
        throw std::logic_error(
          "Cannot install a startup snapshot after Store failure");
      }

      startup_snapshot_info = std::make_unique<StartupSnapshotInfo>(
        snapshot_seqno, std::move(snapshot_data));

      install_startup_snapshot();
    }

    void install_startup_snapshot()
    {
      if (!startup_snapshot_info)
      {
        throw std::logic_error("No startup snapshot selected for installation");
      }

      LOG_INFO_FMT(
        "Setting startup snapshot seqno to {}", startup_snapshot_info->seqno);

      startup_seqno = startup_snapshot_info->seqno;
      last_recovered_idx = startup_seqno;
      last_recovered_signed_idx = last_recovered_idx;

      if (start_type == StartType::Join)
      {
        // after fetching a snapshot, subsequent requests should use the
        // required bound instead of the preferred bound
        join_fetch_count += 1;
      }

      if (start_type == StartType::Recover)
      {
        const auto segments = separate_segments(startup_snapshot_info->raw);

        ccf::kv::ConsensusHookPtrs hooks;
        network.tables->set_readiness(
          ccf::kv::StoreReadiness::InstallingSnapshot);
        try
        {
          startup_snapshot_public_maps = deserialise_public_snapshot_capturing(
            network.tables, segments, hooks, &view_history);

          {
            auto tx = network.tables->create_read_only_tx();
            auto status =
              tx.ro<SnapshotStatusValue>(Tables::SNAPSHOT_STATUS)->get();
            if (status.has_value())
            {
              snapshotter->init_from_snapshot_status(status.value());
            }
          }
        }
        catch (...)
        {
          network.tables->set_readiness(ccf::kv::StoreReadiness::Failed);
          throw;
        }
      }
    }

    void start_public_ledger_recovery_unsafe()
    {
      sm.advance(NodeStartupState::readingPublicLedger);
      start_ledger_recovery_unsafe();
    }

    void install_recovery_snapshot_and_start_unsafe()
    {
      install_startup_snapshot();
      start_public_ledger_recovery_unsafe();
    }

    void schedule_snapshot_fetch_unsafe()
    {
      if (
        snapshot_fetch_task != nullptr && !snapshot_fetch_task->is_cancelled())
      {
        LOG_INFO_FMT("Snapshot fetch already in progress, skipping");
        return;
      }
      snapshot_fetch_task = std::make_shared<FetchSnapshot>(
        config.command.join,
        startup_inputs.join_service_cert,
        config.snapshots,
        this);
      ccf::tasks::add_task(snapshot_fetch_task);
    }

    void handle_join_transport_error_unsafe(
      CURLcode curl_response,
      const NodeInfoNetwork::NetAddress& target_address,
      size_t max_join_response_size)
    {
      // The legacy httpclient path silently dropped a failed
      // connection and relied on the periodic join timer to retry
      // when the target could not yet be reached, while treating TLS
      // explicit certificate verification/loading failures as fatal.
      // Preserve both behaviours: transient transport errors are
      // retried, everything else is fatal.
      if (ccf::http_client::is_retryable_join_error(
            curl_response, has_received_pending_join_response))
      {
        LOG_INFO_FMT(
          "Transient error contacting {} to join: {} ({}). The join "
          "timer will retry.",
          target_address,
          curl_easy_strerror(curl_response),
          static_cast<int>(curl_response));
        return;
      }

      // CURLE_WRITE_ERROR here means our own write callback rejected
      // the response body, which for the join can only be the body
      // exceeding max_join_response_size. Surface a clear, actionable
      // message rather than curl's generic "write error".
      if (curl_response == CURLE_WRITE_ERROR)
      {
        auto error_msg = std::format(
          "Join response from {} exceeded the maximum permitted size "
          "of {} bytes. Shutting down node gracefully...",
          target_address,
          max_join_response_size);
        LOG_FAIL_FMT("{}", error_msg);
        runtime_control.report_fatal_error(error_msg);
        return;
      }

      // Fatal TLS/protocol-layer failure. Certificate trust could
      // not be established: either the peer certificate failed
      // verification (an untrusted or expired service certificate,
      // a hostname/SAN mismatch under VERIFYHOST=2, or any other
      // peer verification failure), or the configured service
      // certificate could not be loaded (CURLE_SSL_CACERT_BADFILE).
      // Flag these with a stable marker so they can be told apart
      // from other fatal errors in logs and tests.
      const bool tls_certificate_trust_check_failed =
        curl_response == CURLE_PEER_FAILED_VERIFICATION ||
        curl_response == CURLE_SSL_CACERT_BADFILE;
      auto error_msg = std::format(
        "Early error when joining existing network at {}: {}{} ({}). "
        "Shutting down node gracefully...",
        target_address,
        tls_certificate_trust_check_failed ?
          "TLS certificate trust check failed: " :
          "",
        curl_easy_strerror(curl_response),
        static_cast<int>(curl_response));
      LOG_FAIL_FMT("{}", error_msg);
      runtime_control.report_fatal_error(error_msg);
    }

    void handle_join_client_error_unsafe(
      ccf::http_status status,
      const NodeInfoNetwork::NetAddress& target_address,
      const std::vector<uint8_t>& data)
    {
      std::optional<ccf::ODataErrorResponse> error_response = std::nullopt;

      try
      {
        auto j = ccf::parse_json_safe(data);
        error_response = j.get<ccf::ODataErrorResponse>();
      }
      catch (const ccf::JsonParseError& e)
      {
        LOG_FAIL_FMT(
          "Join request returned {}, body exceeds permitted JSON "
          "nesting "
          "depth: {}",
          std::to_underlying(status),
          e.what());
      }
      catch (const nlohmann::json::exception& e)
      {
        // Leave error_response == nullopt
        LOG_FAIL_FMT(
          "Join request returned {}, body is not ODataErrorResponse: "
          "{}",
          std::to_underlying(status),
          std::string(data.begin(), data.end()));
      }

      if (
        error_response.has_value() &&
        error_response->error.code == ccf::errors::StartupSeqnoIsOld &&
        config.command.join.fetch_recent_snapshot)
      {
        LOG_INFO_FMT(
          "Join request to {} returned {} error. Attempting to fetch "
          "fresher snapshot",
          target_address,
          ccf::errors::StartupSeqnoIsOld);

        // If we've followed a redirect, it will have been updated in
        // config.command.join. Note that this is fire-and-forget, it
        // is assumed that it proceeds in the background, updating
        // state when it completes, and the join timer separately
        // re-attempts join after this succeeds
        schedule_snapshot_fetch_unsafe();
        return;
      }

      auto error_msg = std::format(
        "Join request to {} returned {} Bad Request: {}. Shutting "
        "down node gracefully.",
        target_address,
        std::to_underlying(status),
        std::string(data.begin(), data.end()));
      LOG_FAIL_FMT("{}", error_msg);
      runtime_control.report_fatal_error(std::format(
        "Join request to {} returned HTTP status {}",
        target_address,
        std::to_underlying(status)));
    }

    void handle_join_unexpected_status_unsafe(
      ccf::http_status status,
      const ccf::http_client::ResponseHeaders::HeaderMap& headers,
      const std::vector<uint8_t>& data)
    {
      const auto& location = headers.find(http::headers::LOCATION);
      if (
        config.command.join.follow_redirect &&
        (status == HTTP_STATUS_PERMANENT_REDIRECT ||
         status == HTTP_STATUS_TEMPORARY_REDIRECT) &&
        location != headers.end())
      {
        const auto& url = ::http::parse_url_full(location->second);
        config.command.join.target_rpc_address =
          make_net_address(url.host, url.port);
        LOG_INFO_FMT("Target node redirected to {}", location->second);
      }
      else
      {
        LOG_FAIL_FMT(
          "An error occurred while joining the network: HTTP status {}{}",
          std::to_underlying(status),
          data.empty() ?
            "" :
            std::format("  '{}'", std::string(data.begin(), data.end())));
      }
    }

    void complete_join_unsafe(JoinNetworkNodeToNode::Out& resp)
    {
      if (!resp.network_info.has_value())
      {
        throw std::logic_error("Expected network info in join response");
      }

      if (startup_snapshot_info)
      {
        try
        {
          const auto segments = separate_segments(startup_snapshot_info->raw);
          if (resp.network_info->snapshot_verification_info.has_value())
          {
            verify_snapshot(
              segments,
              resp.network_info->snapshot_verification_info.value(),
              startup_seqno);
            verify_snapshot_seqno(
              segments, network.tables->get_encryptor(), startup_seqno);
            LOG_INFO_FMT(
              "Verified startup snapshot at {} using join response "
              "endorsements",
              startup_seqno);
          }
          else if (fetched_snapshot_path.has_value())
          {
            // Preserve fetched-snapshot authentication with older joinees.
            verify_snapshot(segments, startup_inputs.join_service_cert);
          }
        }
        catch (const std::exception& e)
        {
          LOG_FAIL_FMT("Failed to verify startup snapshot: {}", e.what());
          if (fetched_snapshot_path.has_value())
          {
            schedule_snapshot_fetch_unsafe();
            return;
          }
          network.tables->set_readiness(ccf::kv::StoreReadiness::Failed);
          runtime_control.report_fatal_error(
            "Failed to verify startup snapshot");
          return;
        }

        if (fetched_snapshot_path.has_value())
        {
          LOG_INFO_FMT(
            "Snapshot verified - now writing to {}",
            fetched_snapshot_path->string());
          if (files::exists(*fetched_snapshot_path))
          {
            LOG_FAIL_FMT(
              "Overwriting existing snapshot at {} with data retrieved from "
              "peer",
              fetched_snapshot_path->string());
          }
          files::dump(startup_snapshot_info->raw, *fetched_snapshot_path);
        }
      }

      // Import the service keys before updating any node state, so a
      // response with an unreadable key leaves the join retryable.
      auto identity =
        std::make_unique<ccf::NetworkIdentity>(resp.network_info->identity);
      auto service_kp = identity->get_key_pair();
      auto pq_service_kp = identity->get_pq_key_pair();

      if (resp.network_info->candidate_pq_priv_key.has_value())
      {
        auto candidate_kp = ccf::crypto::make_mldsa_key_pair(
          *resp.network_info->candidate_pq_priv_key);
        OPENSSL_cleanse(
          resp.network_info->candidate_pq_priv_key->data(),
          resp.network_info->candidate_pq_priv_key->size());
        std::lock_guard<ds::Mutex> pq_guard(pq_rollout_lock);
        candidate_pq_kp = std::move(candidate_kp);
      }

      network.identity = std::move(identity);
      network.ledger_secrets->init_from_map(
        std::move(resp.network_info->ledger_secrets));

      history->set_service_signing_identity(
        service_kp,
        pq_service_kp,
        resp.network_info->cose_signatures_config.value_or(
          ccf::COSESignaturesConfig{}));

      ccf::crypto::Pem n2n_channels_cert;
      if (!resp.network_info->endorsed_certificate.has_value())
      {
        // Endorsed certificate was added to join response in 2.x
        throw std::logic_error(
          "Expected endorsed certificate in join response");
      }
      n2n_channels_cert = resp.network_info->endorsed_certificate.value();

      setup_consensus(resp.network_info->public_only, n2n_channels_cert);
      for (const auto& [peer, address] :
           resp.network_info->node_to_node_tls_addresses)
      {
        if (peer != self)
        {
          n2n_channels->associate_node_tls_address(peer, address);
        }
      }
      auto_refresh_jwt_keys();

      if (resp.network_info->public_only)
      {
        last_recovered_signed_idx =
          resp.network_info->last_recovered_signed_idx;
        setup_recovery_hook();
        snapshotter->set_snapshot_generation(false);
      }

      View view = VIEW_UNKNOWN;
      std::vector<ccf::kv::Version> view_history_ = {};
      if (startup_snapshot_info)
      {
        // It is only possible to deserialise the entire snapshot now,
        // once the ledger secrets have been passed in by the network
        ccf::kv::ConsensusHookPtrs hooks;
        network.tables->set_readiness(
          ccf::kv::StoreReadiness::InstallingSnapshot);
        try
        {
          if (resp.network_info->public_only)
          {
            startup_snapshot_public_maps =
              deserialise_public_snapshot_capturing(
                network.tables,
                separate_segments(startup_snapshot_info->raw),
                hooks,
                &view_history_);
          }
          else
          {
            // The snapshot is discarded once installed (or the node stops if
            // this fails), so its private domain can be decrypted in place
            deserialise_snapshot_in_place(
              network.tables,
              startup_snapshot_info->raw,
              hooks,
              &view_history_);
          }

          for (auto& hook : hooks)
          {
            hook->call(consensus.get());
          }

          auto tx = network.tables->create_read_only_tx_at_replicated_state();
          view = resolve_latest_sig_view(tx);

          if (!resp.network_info->public_only)
          {
            // Only clear snapshot if not recovering. When joining the
            // public network the snapshot is used later to initialise
            // the recovery store
            startup_snapshot_info.reset();
          }

          LOG_INFO_FMT(
            "Joiner successfully resumed from snapshot at seqno {} "
            "and view {}",
            network.tables->current_version(),
            view);
        }
        catch (const std::exception& e)
        {
          network.tables->set_readiness(ccf::kv::StoreReadiness::Failed);
          if (join_periodic_task != nullptr)
          {
            join_periodic_task->cancel_task();
            join_periodic_task = nullptr;
          }

          auto error_msg = std::format(
            "Failed to install startup snapshot: {}. Shutting down "
            "node gracefully...",
            e.what());
          LOG_FAIL_FMT("{}", error_msg);
          runtime_control.report_fatal_error(
            "Failed to install startup snapshot");
          return;
        }
      }

      consensus->init_as_backup(
        network.tables->current_version(),
        view,
        view_history_,
        last_recovered_signed_idx);

      {
        auto snap_tx = network.tables->create_read_only_tx();
        auto snapshot_status =
          snap_tx.ro<SnapshotStatusValue>(Tables::SNAPSHOT_STATUS)->get();
        if (snapshot_status.has_value())
        {
          snapshotter->init_from_snapshot_status(snapshot_status.value());
        }
      }
      history->start_signature_emit_timer();
      network.tables->set_readiness(ccf::kv::StoreReadiness::Ready);

      if (resp.network_info->public_only)
      {
        snapshot_verification_info =
          std::move(resp.network_info->snapshot_verification_info);
        sm.advance(NodeStartupState::partOfPublicNetwork);
      }
      else
      {
        reset_data(quote_info.quote);
        reset_data(quote_info.endorsements);
        sm.advance(NodeStartupState::partOfNetwork);
      }

      if (join_periodic_task != nullptr)
      {
        join_periodic_task->cancel_task();
        join_periodic_task = nullptr;
      }

      LOG_INFO_FMT(
        "Node has now joined the network as node {}: {}",
        self,
        (resp.network_info->public_only ? "public only" : "all domains"));
    }

    RecoveryDecisionProtocolSubsystem recovery_decision_protocol;

  public:
    NodeState(
      std::shared_ptr<AbstractNodeTransport> node_transport_,
      NetworkState& network,
      std::shared_ptr<AbstractRPCSessions> rpcsessions,
      ccf::crypto::CurveID curve_id_,
      ccf::AbstractRuntimeControl& runtime_control_,
      std::shared_ptr<AbstractLedgerSubsystemInterface> ledger_subsystem_,
      IdentityIdFormat id_format = IdentityIdFormat::SHA256) :
      sm("NodeState", NodeStartupState::uninitialized),
      curve_id(curve_id_),
      node_sign_kp(std::make_shared<ccf::crypto::ECKeyPair_OpenSSL>(curve_id_)),
      self(compute_node_id_from_kp(node_sign_kp, id_format)),
      node_encrypt_kp(ccf::crypto::make_rsa_key_pair()),
      runtime_control(runtime_control_),
      node_transport(std::move(node_transport_)),
      ledger_subsystem(std::move(ledger_subsystem_)),
      network(network),
      rpcsessions(std::move(rpcsessions)),
      share_manager(network.ledger_secrets),
      recovery_decision_protocol(this)
    {
      network.tables->set_readiness(ccf::kv::StoreReadiness::Unavailable);
    }

    // Terminal cleanup after transports and task execution have stopped.
    void shutdown()
    {
      if (snapshotter != nullptr)
      {
        snapshotter->shutdown();
      }
      if (commit_callbacks != nullptr)
      {
        commit_callbacks->shutdown();
      }
    }

    QuoteVerificationResult verify_quote(
      ccf::kv::ReadOnlyTx& tx,
      const QuoteInfo& quote_info_,
      const std::vector<uint8_t>& expected_node_public_key_der,
      pal::PlatformAttestationMeasurement& measurement,
      const std::optional<std::vector<uint8_t>>& code_transparent_statement,
      std::shared_ptr<NetworkIdentitySubsystemInterface>
        network_identity_subsystem) override
    {
      return AttestationProvider::verify_quote_against_store(
        tx,
        quote_info_,
        expected_node_public_key_der,
        measurement,
        code_transparent_statement,
        network_identity_subsystem);
    }

    //
    // funcs in state "uninitialized"
    //
    void initialize(
      const ccf::consensus::Configuration& consensus_config_,
      std::shared_ptr<RPCMap> rpc_map_,
      std::shared_ptr<AbstractRPCResponder> rpc_sessions_,
      std::shared_ptr<ccf::CommitCallbackSubsystem> commit_callbacks_,
      std::shared_ptr<ccf::SignatureCacheSubsystem> signature_cache_,
      size_t sig_tx_interval_,
      size_t sig_ms_interval_,
      ccf::tasks::JobBoard& job_board_,
      std::chrono::milliseconds tick_interval_)
    {
      std::lock_guard<ds::Mutex> guard(lock);
      sm.expect(NodeStartupState::uninitialized);

      consensus_config = consensus_config_;
      rpc_map = rpc_map_;

      commit_callbacks = commit_callbacks_;
      signature_cache = signature_cache_;

      sig_tx_interval = sig_tx_interval_;
      sig_ms_interval = sig_ms_interval_;

      // Register through the concrete type before storing the channel
      // interface.
      auto channel_manager =
        std::make_shared<NodeChannelBridge>(node_transport);
      channel_manager->register_periodic_tasks(job_board_, tick_interval_);
      n2n_channels = std::move(channel_manager);

      cmd_forwarder = std::make_shared<Forwarder<NodeToNode>>(
        rpc_sessions_, n2n_channels, rpc_map);

      sm.advance(NodeStartupState::initialized);

      for (auto& [actor, fe] : rpc_map->frontends())
      {
        fe->set_cmd_forwarder(cmd_forwarder);
        fe->start_periodic_tick(job_board_, tick_interval_);
      }
    }

    //
    // funcs in state "initialized"
    //
    void launch_node()
    {
      if (network.tables->get_readiness() == ccf::kv::StoreReadiness::Failed)
      {
        throw std::logic_error("Cannot relaunch node after Store failure");
      }

      auto measurement = AttestationProvider::get_measurement(quote_info);
      if (measurement.has_value())
      {
        node_measurement = measurement.value();
      }
      else
      {
        throw std::logic_error("Failed to extract code id from quote");
      }

      auto snp_attestation =
        AttestationProvider::get_snp_attestation_report(quote_info);
      if (snp_attestation.has_value())
      {
        const uint8_t* data = nullptr;
        size_t size = 0;
        tav_snp_attestation_report_reported_tcb(
          snp_attestation.value().get(), &data, &size);
        snp_tcb_version = ccf::pal::snp::TcbVersionRaw({data, size});
      }

      // Verify that the security policy matches the quoted digest of the policy
      if (!config.attestation.environment.security_policy.has_value())
      {
        LOG_INFO_FMT(
          "Security policy not set, skipping check against attestation host "
          "data");
      }
      else
      {
        auto quoted_digest = AttestationProvider::get_host_data(quote_info);
        if (!quoted_digest.has_value())
        {
          throw std::logic_error("Unable to find host data in attestation");
        }

        auto const& security_policy =
          config.attestation.environment.security_policy.value();

        auto security_policy_digest =
          quote_info.format == QuoteFormat::amd_sev_snp_v1 ?
          ccf::crypto::Sha256Hash(ccf::ds::raw_from_b64(security_policy)) :
          ccf::crypto::Sha256Hash(security_policy);
        if (security_policy_digest != quoted_digest.value())
        {
          throw std::logic_error(std::format(
            "Digest of decoded security policy \"{}\" {} does not match "
            "attestation host data {}",
            security_policy,
            security_policy_digest.hex_str(),
            quoted_digest.value().hex_str()));
        }
        LOG_INFO_FMT(
          "Successfully verified attested security policy {}",
          security_policy_digest);
      }

      if (quote_info.format == QuoteFormat::amd_sev_snp_v1)
      {
        if (!config.attestation.environment.uvm_endorsements.has_value())
        {
          LOG_INFO_FMT(
            "UVM endorsements not set, skipping check against attestation "
            "measurement");
        }
        else
        {
          try
          {
            auto uvm_endorsements_raw = ccf::ds::raw_from_b64(
              config.attestation.environment.uvm_endorsements.value());
            // A node at this stage does not have a notion of what UVM
            // descriptor is acceptable. That is decided either by the Joinee,
            // or by Consortium endorsing the Start or Recovery node. For that
            // reason, we extract an endorsement descriptor from the UVM
            // endorsements and make it available in the ledger's initial or
            // recovery transaction.
            snp_uvm_endorsements = pal::verify_uvm_endorsements_descriptor(
              uvm_endorsements_raw, node_measurement);
            quote_info.uvm_endorsements = uvm_endorsements_raw;
            LOG_INFO_FMT(
              "Successfully verified attested UVM endorsements: {}",
              snp_uvm_endorsements->to_str());
          }
          catch (const std::exception& e)
          {
            throw std::logic_error(
              std::format("Error verifying UVM endorsements: {}", e.what()));
          }
        }
      }

      switch (start_type)
      {
        case StartType::Start:
        {
          create_and_send_boot_request(
            aft::starting_view_change, true /* Create new consortium */);
          return;
        }
        case StartType::Join:
        {
          find_local_startup_snapshot();

          sm.advance(NodeStartupState::pending);
          start_join_timer();
          return;
        }
        case StartType::Recover:
        {
          setup_recovery_hook();

          find_local_startup_snapshot();

          if (startup_snapshot_info)
          {
            install_recovery_snapshot_and_start_unsafe();
          }
          else
          {
            start_public_ledger_recovery_unsafe();
          }
          return;
        }
        default:
        {
          throw std::logic_error(std::format(
            "Node was launched in unknown mode {}",
            std::to_underlying(start_type)));
        }
      }
    }

    void initiate_quote_generation()
    {
      if (ccf::pal::platform == ccf::pal::Platform::SNP)
      {
        auto load_attestation_file = [](
                                       const std::optional<std::string>& path,
                                       std::optional<std::string>& contents,
                                       const std::string& name) {
          if (path.has_value())
          {
            LOG_DEBUG_FMT("Resolving {}_file: {}", name, path.value());
            const auto resolved =
              ccf::env::expand_envvars_in_path(path.value());
            LOG_DEBUG_FMT("Resolved {}_file: {}", name, resolved);
            contents = files::try_slurp_string(resolved);
            if (!contents.has_value())
            {
              LOG_FAIL_FMT("Could not read {} from {}", name, resolved);
            }
          }
        };
        auto& attestation = config.attestation;
        load_attestation_file(
          attestation.snp_security_policy_file,
          attestation.environment.security_policy,
          "snp_security_policy");
        load_attestation_file(
          attestation.snp_uvm_endorsements_file,
          attestation.environment.uvm_endorsements,
          "snp_uvm_endorsements");
        load_attestation_file(
          attestation.snp_endorsements_file,
          attestation.environment.snp_endorsements,
          "snp_endorsements");

        for (auto& server : attestation.snp_endorsements_servers)
        {
          auto& url = server.url;
          if (url.has_value())
          {
            LOG_DEBUG_FMT(
              "Resolving snp_endorsements_server url: {}", url.value());
            auto pos = url->find(':');
            if (pos == std::string::npos)
            {
              url = ccf::env::expand_envvar(url.value());
            }
            else
            {
              url = std::format(
                "{}:{}",
                ccf::env::expand_envvar(url->substr(0, pos)),
                ccf::env::expand_envvar(url->substr(pos + 1)));
            }
            LOG_DEBUG_FMT(
              "Resolved snp_endorsements_server url: {}", url.value());
          }
        }
      }

      auto fetch_endorsements = [this](
                                  const QuoteInfo& qi,
                                  const pal::snp::
                                    EndorsementEndpointsConfiguration&
                                      endpoint_config) {
        // Note: Node lock is already taken here as this is called back
        // synchronously with the call to pal::generate_quote
        this->quote_info = qi;

        auto b64encoded_quote = ccf::ds::b64url_from_raw(quote_info.quote);
        nlohmann::json jq;
        to_json(jq, quote_info.format);
        LOG_INFO_FMT(
          "Initial node attestation ({}): {}", jq.dump(), b64encoded_quote);

        if (quote_info.format == QuoteFormat::amd_sev_snp_v1)
        {
          // Use endorsements retrieved from file, if available
          if (config.attestation.environment.snp_endorsements.has_value())
          {
            bool loaded_endorsements = false;
            try
            {
              const auto raw_data = ccf::ds::raw_from_b64(
                config.attestation.environment.snp_endorsements.value());

              const auto j = ccf::parse_json_safe(raw_data);
              const auto aci_endorsements =
                j.get<ccf::pal::snp::ACIReportEndorsements>();

              // Check that tcbm in endorsement matches reported TCB in our
              // retrieved attestation
              const auto report =
                ccf::pal::snp::parse_attestation_report_unverified(
                  quote_info.quote);
              const uint8_t* data = nullptr;
              size_t size = 0;
              tav_snp_attestation_report_reported_tcb(
                report.get(), &data, &size);
              const auto reported_tcb =
                ccf::pal::snp::TcbVersionRaw({data, size});

              // tcbm is a single hex value, like DB18000000000004.
              auto tcb_as_hex = reported_tcb.to_hex();
              ccf::nonstd::to_upper(tcb_as_hex);

              if (tcb_as_hex == aci_endorsements.tcbm)
              {
                LOG_INFO_FMT(
                  "Using SNP endorsements loaded from file, endorsing TCB {}",
                  tcb_as_hex);

                std::vector<uint8_t> endorsements_pem;
                endorsements_pem.reserve(
                  aci_endorsements.vcek_cert.size() +
                  aci_endorsements.certificate_chain.size());
                endorsements_pem.insert(
                  endorsements_pem.end(),
                  aci_endorsements.vcek_cert.begin(),
                  aci_endorsements.vcek_cert.end());
                endorsements_pem.insert(
                  endorsements_pem.end(),
                  aci_endorsements.certificate_chain.begin(),
                  aci_endorsements.certificate_chain.end());
                quote_info.endorsements = std::move(endorsements_pem);
                loaded_endorsements = true;
              }
              else
              {
                LOG_FAIL_FMT(
                  "SNP endorsements loaded from disk ({}) contained tcbm {}, "
                  "which does not match reported TCB of current attestation "
                  "{}. "
                  "Falling back to fetching fresh endorsements from server.",
                  config.attestation.snp_endorsements_file.value(),
                  aci_endorsements.tcbm,
                  tcb_as_hex);
              }
            }
            catch (const std::exception& e)
            {
              LOG_FAIL_FMT(
                "Error attempting to use SNP endorsements from file: {}",
                e.what());
            }

            if (loaded_endorsements)
            {
              try
              {
                launch_node();
                return;
              }
              catch (const std::exception& e)
              {
                LOG_FAIL_FMT("Failed to launch node: {}", e.what());
                throw;
              }
            }
          }

          if (config.attestation.snp_endorsements_servers.empty())
          {
            throw std::runtime_error(
              "One or more SNP endorsements servers must be specified to fetch "
              "the collateral for the attestation");
          }
          // On SEV-SNP, fetch endorsements from servers if specified
          quote_endorsements_client = std::make_shared<QuoteEndorsementsClient>(
            endpoint_config, [this](std::vector<uint8_t>&& endorsements) {
              std::lock_guard<ds::Mutex> guard(lock);
              quote_info.endorsements = std::move(endorsements);
              try
              {
                launch_node();
              }
              catch (const std::exception& e)
              {
                LOG_FAIL_FMT("{}", e.what());
                throw;
              }
              quote_endorsements_client.reset();
            });

          quote_endorsements_client->fetch_endorsements();
          return;
        }

        if (quote_info.format != QuoteFormat::insecure_virtual)
        {
          throw std::runtime_error(std::format(
            "Unsupported quote format: {}",
            static_cast<int>(quote_info.format)));
        }

        launch_node();
      };

      pal::PlatformAttestationReportData report_data =
        ccf::crypto::Sha256Hash((node_sign_kp->public_key_der()));

      pal::generate_quote(
        report_data,
        fetch_endorsements,
        config.attestation.snp_endorsements_servers);
    }

    // Start and Recover must create an ML-DSA service identity; joiners
    // install the primary's.
    void check_pq_service_identity() const
    {
      if (!network.identity->pq_cert.has_value())
      {
        throw std::logic_error("No ML-DSA service identity was created");
      }
    }

    NodeCreateInfo create(StartType start_type_, const ccf::CCFConfig& config_)
    {
      std::lock_guard<ds::Mutex> guard(lock);
      sm.expect(NodeStartupState::initialized);
      start_type = start_type_;

      config = config_;
      startup_inputs = resolve_startup_inputs(config, start_type);
      if (config.sealing_recovery.has_value())
      {
        CCF_ASSERT_FMT(
          ccf::pal::platform == ccf::pal::Platform::SNP,
          "Sealing ledger secrets is only supported on SEV-SNP platforms");
      }
      const auto now = std::chrono::system_clock::now();
      LOG_INFO_FMT("Startup host time: {}", now);
      startup_time = ccf::ds::to_x509_time_string(now);
      subject_alt_names = get_subject_alternative_names();

      js::register_class_ids();
      const auto new_self_signed_node_cert = create_self_signed_cert(
        node_sign_kp,
        config.node_certificate.subject_name,
        subject_alt_names,
        startup_time,
        config.node_certificate.initial_validity_days);
      {
        std::lock_guard<ds::Mutex> cert_guard(node_certificates_lock);
        self_signed_node_cert = new_self_signed_node_cert;
      }

      accept_node_tls_connections(new_self_signed_node_cert);

      // Signatures are only emitted on a timer once the public ledger has been
      // recovered
      setup_history();
      setup_snapshotter();
      setup_encryptor();

      open_frontend(ActorsType::nodes);

      switch (start_type)
      {
        case StartType::Start:
        {
          LOG_INFO_FMT(
            "Creating new node: new network (with {} initial member(s) and {} "
            "member(s) required for recovery)",
            config.command.start.members.size(),
            config.command.start.service_configuration.recovery_threshold);
          network.identity = std::make_unique<ccf::NetworkIdentity>(
            config.command.start.service_subject_name,
            curve_id,
            config.command.start.service_mldsa_parameter_set,
            startup_time,
            config.command.start.initial_service_certificate_validity_days);
          check_pq_service_identity();

          network.ledger_secrets->init();

          history->set_service_signing_identity(
            network.identity->get_key_pair(),
            network.identity->get_pq_key_pair(),
            config.command.start.cose_signatures);

          setup_consensus(false);

          // Become the primary and force replication
          consensus->force_become_primary();

          network.tables->set_readiness(ccf::kv::StoreReadiness::Ready);

          initiate_quote_generation();

          LOG_INFO_FMT("Created new node {}", self);
          return {
            new_self_signed_node_cert,
            network.identity->cert,
            network.identity->pq_cert};
        }
        case StartType::Join:
        {
          LOG_INFO_FMT(
            "Creating new node - join existing network at {}",
            config.command.join.target_rpc_address);
          if (config.service_data_json_file.has_value())
          {
            LOG_FAIL_FMT(
              "Service data is ignored for start type {}",
              std::to_underlying(config.command.type));
          }
          initiate_quote_generation();

          LOG_INFO_FMT("Created join node {}", self);
          return {new_self_signed_node_cert, {}};
        }
        case StartType::Recover:
        {
          LOG_INFO_FMT("Creating new node - recover");
          // Already enforced by resolve_startup_inputs(); kept as a guard for
          // the dereference below, with the same message.
          if (!startup_inputs.previous_service_identity.has_value())
          {
            throw std::logic_error(
              "Recovery requires the certificate of the previous service "
              "identity");
          }
          ccf::crypto::Pem previous_service_identity_cert(
            startup_inputs.previous_service_identity.value());

          network.identity = std::make_unique<ccf::NetworkIdentity>(
            ccf::crypto::make_verifier(previous_service_identity_cert)
              ->subject_der(),
            curve_id,
            config.command.recover.service_mldsa_parameter_set,
            startup_time,
            config.command.recover.initial_service_certificate_validity_days);
          check_pq_service_identity();

          initiate_quote_generation();

          LOG_INFO_FMT("Created recovery node {}", self);
          return {
            new_self_signed_node_cert,
            network.identity->cert,
            network.identity->pq_cert};
        }
        default:
        {
          throw std::logic_error(std::format(
            "Node was started in unknown mode {}",
            std::to_underlying(start_type)));
        }
      }
    }

    //
    // funcs in state "pending"
    //

    void initiate_join_unsafe()
    {
      sm.expect(NodeStartupState::pending);

      if (network.tables->get_readiness() == ccf::kv::StoreReadiness::Failed)
      {
        LOG_FAIL_FMT("Not retrying join after startup Store failure");
        return;
      }

      // Only allow a single join request to be in flight at a time. The
      // periodic join timer fires every config.command.join.retry_timeout
      // (default 1s), but a single attempt can remain in flight for much longer
      // (up to CONNECTTIMEOUT/TIMEOUT). Without this gate, a slow or
      // unresponsive target would cause join requests to pile up on the shared
      // curl singleton, starving its other users. The flag is cleared when the
      // request completes (see the response callback below).
      if (join_request_in_flight.load())
      {
        LOG_DEBUG_FMT(
          "A join request to {} is already in flight; skipping this retry",
          config.command.join.target_rpc_address);
        return;
      }

      // Assemble the join request body.
      JoinNetworkNodeToNode::In join_params;
      join_params.id_format = config.node_certificate.id_format;
      join_params.node_info_network = config.network;
      join_params.public_encryption_key = node_encrypt_kp->public_key_pem();
      join_params.quote_info = quote_info;
      join_params.startup_seqno = startup_seqno;
      if (config.command.join.fetch_recent_snapshot)
      {
        join_params.join_fetch_count = join_fetch_count;
      }
      else
      {
        join_params.join_fetch_count = 1;
      }
      join_params.certificate_signing_request = node_sign_kp->create_csr(
        config.node_certificate.subject_name, subject_alt_names);
      join_params.node_data = startup_inputs.node_data;
      join_params.ledger_sign_mode = ccf::get_ledger_sign_mode();
      join_params.mldsa_supported = true;
      if (config.sealing_recovery.has_value() && snp_tcb_version.has_value())
      {
        join_params.sealing_recovery_data = std::make_pair(
          sealing::get_snp_sealed_recovery_key(snp_tcb_version.value()),
          config.sealing_recovery->location.name);
      }
      if (config.command.join.host_data_transparent_statement_path.has_value())
      {
        LOG_INFO_FMT(
          "Reading code_transparent_statement from file: {}",
          config.command.join.host_data_transparent_statement_path.value());
        auto ts = files::slurp(
          config.command.join.host_data_transparent_statement_path.value());
        join_params.code_transparent_statement = std::move(ts);
      }

      LOG_DEBUG_FMT(
        "Sending join request to {}", config.command.join.target_rpc_address);
      const auto body = nlohmann::json(join_params).dump();
      LOG_DEBUG_FMT("Sending join request body: {}", body);

      // The service certificate is the sole trust anchor for the join
      // connection. CURLOPT_CAINFO_BLOB installs it and CURLOPT_CAPATH=nullptr
      // prevents any fallback to the system CA store. The joining node presents
      // its self-signed node certificate for mutual TLS (it is not yet endorsed
      // at join time). CURLOPT_SSL_VERIFYHOST=2 additionally checks that the
      // target certificate matches the address we connected to.
      ccf::http_client::UniqueCURL curl_handle;
      curl_handle.set_opt(CURLOPT_SSL_VERIFYPEER, 1L);
      curl_handle.set_opt(CURLOPT_SSL_VERIFYHOST, 2L);
      curl_handle.set_opt(CURLOPT_PROTOCOLS_STR, "https");
      curl_handle.set_blob_opt(
        CURLOPT_CAINFO_BLOB,
        startup_inputs.join_service_cert.data(),
        startup_inputs.join_service_cert.size());
      curl_handle.set_opt(CURLOPT_CAPATH, nullptr);
      curl_handle.set_opt(
        CURLOPT_SSL_EC_CURVES, tls::details::HYBRID_MLKEM_GROUPS_LIST);

      // Bound each attempt so a stalled connection is eventually abandoned,
      // releasing the single-in-flight gate above so the periodic join timer
      // can issue a fresh attempt. A timeout surfaces as a transient error and
      // is retried.
      curl_handle.set_opt(CURLOPT_CONNECTTIMEOUT, 5L);
      curl_handle.set_opt(CURLOPT_TIMEOUT, 60L);

      const auto client_key_pem = node_sign_kp->private_key_pem();
      const auto self_signed_cert = get_self_signed_certificate();
      curl_handle.set_blob_opt(
        CURLOPT_SSLCERT_BLOB, self_signed_cert.data(), self_signed_cert.size());
      curl_handle.set_opt(CURLOPT_SSLCERTTYPE, "PEM");
      curl_handle.set_blob_opt(
        CURLOPT_SSLKEY_BLOB, client_key_pem.data(), client_key_pem.size());
      curl_handle.set_opt(CURLOPT_SSLKEYTYPE, "PEM");

      ccf::http_client::UniqueSlist request_headers;
      request_headers.append(
        http::headers::CONTENT_TYPE, http::headervalues::contenttype::JSON);

      const auto url = std::format(
        "https://{}/{}/{}",
        config.command.join.target_rpc_address,
        get_actor_prefix(ActorsType::nodes),
        "join");

      auto request_body = std::make_unique<ccf::http_client::RequestBody>(
        std::vector<uint8_t>(body.begin(), body.end()));

      // Generous cap on the join response body (service identity, endorsed
      // node certificate, and full ledger-secret history). Bounds memory use
      // without risking rejection of a legitimate response.
      static constexpr size_t max_join_response_size = 100UL * 1024 * 1024;

      // Capture target_address by value, and use it when logging about this
      // response. Do not use the config target address, which may have been
      // updated by a redirect in the interim.
      ccf::http_client::CurlRequest::ResponseCallback response_callback =
        [this, target_address = config.command.join.target_rpc_address](
          std::unique_ptr<ccf::http_client::CurlRequest>&& request,
          CURLcode curl_response,
          long status_code) {
          // The request has completed (with a response, a transport error, or
          // an abort during shutdown), so it is no longer in flight. Clear the
          // gate here, before any early return, so the periodic join timer can
          // issue the next attempt. This runs on the libuv thread and so must
          // not take NodeState::lock; an atomic store is used instead. Join
          // liveness depends on the curl singleton invoking this callback
          // exactly once per attached request.
          join_request_in_flight.store(false);

          if (curl_response == CURLE_ABORTED_BY_CALLBACK)
          {
            // Aborted, e.g. during node shutdown. Nothing to process, and
            // the task board may be stopping, so do not schedule a task.
            return;
          }

          // This callback runs on the shared host libuv loop thread. Keep it
          // minimal: capture the response and defer all node-state processing
          // to a task, matching the JWT refresh client. That processing can
          // deserialise a large snapshot and acquires NodeState::lock;
          // Running it on the libuv thread would stall every other user of the
          // shared curl loop.
          // NodeState outlives the curl singleton and the task board (both
          // are torn down during enclave shutdown, before NodeState is
          // destroyed), so capturing raw `this` is safe.
          auto response_headers =
            std::make_shared<ccf::http_client::ResponseHeaders::HeaderMap>(
              request->get_response_headers());
          auto response_body = std::make_shared<std::vector<uint8_t>>(
            request->get_response_body() != nullptr ?
              std::move(request->get_response_body()->buffer) :
              std::vector<uint8_t>{});

          ccf::tasks::add_task(ccf::tasks::make_basic_task([this,
                                                            target_address,
                                                            curl_response,
                                                            status_code,
                                                            response_headers,
                                                            response_body]() {
            std::lock_guard<ds::Mutex> guard(lock);
            if (
              !sm.check(NodeStartupState::pending) ||
              network.tables->get_readiness() ==
                ccf::kv::StoreReadiness::Failed)
            {
              return;
            }

            try
            {
              if (curl_response != CURLE_OK)
              {
                handle_join_transport_error_unsafe(
                  curl_response, target_address, max_join_response_size);
                return;
              }

              const auto status = static_cast<ccf::http_status>(status_code);
              const auto& headers = *response_headers;
              const auto& data = *response_body;

              if (is_http_status_client_error(status))
              {
                handle_join_client_error_unsafe(status, target_address, data);
                return;
              }

              if (status != HTTP_STATUS_OK)
              {
                handle_join_unexpected_status_unsafe(status, headers, data);
                return;
              }

              JoinNetworkNodeToNode::Out resp;
              try
              {
                auto j = ccf::parse_json_safe(data);
                resp = j.get<JoinNetworkNodeToNode::Out>();
              }
              catch (const std::exception& e)
              {
                LOG_FAIL_FMT(
                  "An error occurred while parsing the join network "
                  "response");

                LOG_DEBUG_FMT("Join network response error: {}", e.what());
                LOG_DEBUG_FMT(
                  "Join network response body: {}",
                  std::string(data.begin(), data.end()));

                return;
              }

              if (
                config.node_certificate.id_format == IdentityIdFormat::DIDKey &&
                (!resp.node_id.has_value() || *resp.node_id != self))
              {
                LOG_FAIL_FMT(
                  "Join target did not acknowledge this node's did:key ID");
                network.tables->set_readiness(ccf::kv::StoreReadiness::Failed);
                return;
              }

              // Set network secrets, node id and become part of network.
              if (resp.node_status == NodeStatus::TRUSTED)
              {
                complete_join_unsafe(resp);
              }
              else if (resp.node_status == NodeStatus::PENDING)
              {
                has_received_pending_join_response = true;
                LOG_INFO_FMT(
                  "Node {} is waiting for votes of members to be trusted",
                  self);
              }
            }
            catch (const std::exception& e)
            {
              LOG_FAIL_FMT(
                "Unhandled error while processing join response from {}: {}",
                target_address,
                e.what());
            }
          }));
        };

      auto join_request = std::make_unique<ccf::http_client::CurlRequest>(
        std::move(curl_handle),
        HTTP_POST,
        url,
        std::move(request_headers),
        std::move(request_body),
        std::make_unique<ccf::http_client::ResponseBody>(
          max_join_response_size),
        std::move(response_callback));

      // Mark a request as in flight before handing it to the shared curl
      // singleton. If attach_request aborts synchronously (e.g. the singleton
      // is shutting down) the response callback runs inline and clears this
      // again. If attach_request instead throws (e.g. bad_alloc) the callback
      // never runs, so reset the flag here to avoid gating out every future
      // retry and stranding the node in pending.
      join_request_in_flight.store(true);
      try
      {
        ccf::http_client::CurlmLibuvContextSingleton::get_instance()
          ->attach_request(std::move(join_request));
      }
      catch (...)
      {
        join_request_in_flight.store(false);
        throw;
      }
    }

    void start_join_timer()
    {
      // The initial attempt runs under NodeState::lock held by the caller
      // (launch_node, via create), satisfying the initiate_join_unsafe
      // precondition; the periodic task below re-acquires the lock per retry.
      initiate_join_unsafe();

      join_periodic_task = ccf::tasks::make_basic_task([this]() {
        std::lock_guard<ds::Mutex> guard(this->lock);
        if (this->sm.check(NodeStartupState::pending))
        {
          this->initiate_join_unsafe();
        }
      });

      ccf::tasks::add_periodic_task(
        join_periodic_task,
        config.command.join.retry_timeout,
        config.command.join.retry_timeout);
    }

    void auto_refresh_jwt_keys()
    {
      if (!consensus)
      {
        LOG_INFO_FMT(
          "JWT key auto-refresh: consensus not initialized, not starting "
          "auto-refresh");
        return;
      }
      jwt_key_auto_refresh = std::make_shared<JwtKeyAutoRefresh>(
        config.jwt.key_refresh_interval.count_s(),
        network,
        consensus,
        rpc_map,
        node_sign_kp,
        get_self_signed_certificate(),
        config.jwt.key_refresh_max_response_size);
      jwt_key_auto_refresh->start();

      network.tables->set_map_hook(
        network.jwt_issuers.get_name(),
        [this](ccf::kv::Version, const ccf::kv::untyped::Write&)
          -> ccf::kv::ConsensusHookPtr {
          jwt_key_auto_refresh->schedule_once();
          return {nullptr};
        });
    }

    //
    // funcs in state "readingPublicLedger"
    //
    void start_ledger_recovery_unsafe()
    {
      if (!sm.check(NodeStartupState::readingPublicLedger))
      {
        throw std::logic_error(std::format(
          "Node should be in state {} to start reading ledger",
          NodeStartupState::readingPublicLedger));
      }

      LOG_INFO_FMT("Starting to read public ledger");

      read_ledger_entries(
        last_recovered_idx + 1, last_recovered_idx + recovery_batch_size);
    }

    void recover_public_ledger_entries(const std::vector<uint8_t>& entries)
    {
      std::lock_guard<ds::Mutex> guard(lock);

      sm.expect(NodeStartupState::readingPublicLedger);

      const auto* data = entries.data();
      auto size = entries.size();

      if (size == 0)
      {
        recover_public_ledger_end_unsafe();
        return;
      }

      while (size > 0)
      {
        auto entry = ::consensus::LedgerEnclave::get_entry(data, size);

        LOG_INFO_FMT(
          "Deserialising public ledger entry #{} [{} bytes]",
          last_recovered_idx,
          entry.size());

        // When reading the private ledger, deserialise in the recovery store

        ccf::kv::ApplyResult result = ccf::kv::ApplyResult::FAIL;
        try
        {
          auto r = network.tables->deserialize(entry, true);
          result = r->apply();
          if (result == ccf::kv::ApplyResult::FAIL)
          {
            LOG_FAIL_FMT(
              "Failed to deserialise public ledger entry: {}",
              std::to_underlying(result));
            recover_public_ledger_end_unsafe();
            return;
          }
          ++last_recovered_idx;

          // Not synchronised because consensus isn't effectively running then
          for (auto& hook : r->get_hooks())
          {
            hook->call(consensus.get());
          }
        }
        catch (const std::exception& e)
        {
          LOG_FAIL_FMT(
            "Failed to deserialise public ledger entry: {}", e.what());
          recover_public_ledger_end_unsafe();
          return;
        }

        // If the ledger entry is a signature, it is safe to compact the store
        if (result == ccf::kv::ApplyResult::PASS_SIGNATURE)
        {
          // If the ledger entry is a signature, it is safe to compact the store
          network.tables->compact(last_recovered_idx);
          auto tx = network.tables->create_read_only_tx_at_replicated_state();

          // A scan's chain is already authenticated. Otherwise retain
          // endorsements only once a signature authenticates replayed state.
          if (!recovery_snapshot_endorsements_from_scan)
          {
            auto* endorsements = tx.ro<PreviousServiceIdentityEndorsement>(
              Tables::PREVIOUS_SERVICE_IDENTITY_ENDORSEMENT);
            const auto version = endorsements->get_version_of_previous_write(
              IdentityType::CLASSICAL);
            if (
              version.has_value() && *version > startup_seqno &&
              (recovery_snapshot_endorsements.empty() ||
               *version > recovery_snapshot_endorsements.back().write_version))
            {
              const auto endorsement =
                endorsements->get(IdentityType::CLASSICAL);
              if (endorsement.has_value() && !is_self_endorsement(*endorsement))
              {
                recovery_snapshot_endorsements.push_back(
                  {*version, *endorsement});
              }
            }
          }

          ccf::kv::Term sig_view = resolve_latest_sig_view(tx);

          LOG_DEBUG_FMT(
            "Read signature at {} for view {}", last_recovered_idx, sig_view);
          // Initial transactions, before the first signature, must have
          // happened in the first signature's view (eg - if the first
          // signature is at seqno 20 in view 4, then transactions 1->19 must
          // also have been in view 4). The brief justification is that while
          // the first node may start in an arbitrarily high view (it does not
          // necessarily start in view 1), it cannot _change_ view before a
          // valid signature.
          const auto view_start_idx =
            view_history.empty() ? 1 : last_recovered_signed_idx + 1;
          CCF_ASSERT_FMT(sig_view >= 0, "sig_view is invalid, {}", sig_view);
          for (auto i = view_history.size(); i < static_cast<size_t>(sig_view);
               ++i)
          {
            view_history.push_back(view_start_idx);
          }
          last_recovered_signed_idx = last_recovered_idx;
        }
      }

      read_ledger_entries(
        last_recovered_idx + 1, last_recovered_idx + recovery_batch_size);
    }

    void advance_part_of_public_network()
    {
      std::lock_guard<ds::Mutex> guard(lock);
      sm.expect(NodeStartupState::readingPublicLedger);
      history->start_signature_emit_timer();
      sm.advance(NodeStartupState::partOfPublicNetwork);
    }

    void advance_part_of_network()
    {
      std::lock_guard<ds::Mutex> guard(lock);
      sm.expect(NodeStartupState::initialized);
      history->start_signature_emit_timer();
      auto_refresh_jwt_keys();
      reset_data(quote_info.quote);
      reset_data(quote_info.endorsements);
      sm.advance(NodeStartupState::partOfNetwork);
    }

    void recover_public_ledger_end_unsafe()
    {
      sm.expect(NodeStartupState::readingPublicLedger);

      // When reaching the end of the public ledger, truncate to last signed
      // index
      const auto last_recovered_term = view_history.size();
      auto new_term = last_recovered_term + aft::starting_view_change;
      LOG_INFO_FMT("Setting term on public recovery store to {}", new_term);

      // Note: KV term must be set before the first Tx is committed
      network.tables->rollback(
        {last_recovered_term, last_recovered_signed_idx}, new_term);
      truncate_ledger(last_recovered_signed_idx, true);
      snapshotter->rollback(last_recovered_signed_idx);

      LOG_INFO_FMT(
        "End of public ledger recovery - Truncating ledger to last signed "
        "TxID: {}.{}",
        last_recovered_term,
        last_recovered_signed_idx);

      auto tx = network.tables->create_read_only_tx_at_replicated_state();
      network.ledger_secrets->init(last_recovered_signed_idx + 1);

      // Initialise snapshotter after public recovery
      snapshotter->init_after_public_recovery();
      snapshotter->set_snapshot_generation(false);

      ccf::kv::Version sig_seqno = 0;
      ccf::kv::Version cose_seqno = 0;
      ccf::kv::Version index = 0;
      ccf::kv::Term view = 0;

      auto ls = tx.ro(network.signatures)->get();
      if (ls.has_value())
      {
        const auto& s = ls.value();
        sig_seqno = s.seqno;
        index = s.seqno;
        view = s.view;
      }

      ccf::COSESignaturesConfig cs_cfg{};
      auto lcs =
        tx.ro(network.cose_signatures)->get(ccf::IdentityType::CLASSICAL);
      if (lcs.has_value())
      {
        const CoseSignature& cs = lcs.value();
        LOG_INFO_FMT("COSE signature found after recovery");

        auto as_receipt =
          cose::decode_ccf_receipt(cs, /* recompute_root */ false);

        try
        {
          auto tx_id_opt = ccf::TxID::from_str(as_receipt.phdr.ccf.txid);
          if (!tx_id_opt.has_value())
          {
            throw std::logic_error(std::format(
              "Failed to parse TxID from COSE signature: {}",
              as_receipt.phdr.ccf.txid));
          }

          cose_seqno = tx_id_opt->seqno;

          // Use the COSE signature's TxID only if it is newer than the
          // traditional signature's. In flip-flop scenarios (dual -> COSE ->
          // dual) the COSE signature may be older than the traditional one.
          if (tx_id_opt->seqno > index)
          {
            index = tx_id_opt->seqno;
            view = tx_id_opt->view;
          }

          auto issuer = as_receipt.phdr.cwt.iss;
          auto subject = as_receipt.phdr.cwt.sub;
          LOG_INFO_FMT(
            "COSE signature issuer: {}, subject: {}", issuer, subject);

          cs_cfg = ccf::COSESignaturesConfig{issuer, subject};
        }
        catch (const cose::COSEDecodeError& e)
        {
          LOG_FAIL_FMT("COSE signature decode error: {}", e.what());
          throw;
        }
      }
      else
      {
        LOG_INFO_FMT("No COSE signature found after recovery");
      }

      if (!ls.has_value() && !lcs.has_value())
      {
        throw std::logic_error("No signature found after recovery");
      }

      // Prevent downgrade: a Dual binary must not recover a COSE-only ledger
      // (one where the latest signature is COSE-only, i.e. COSE seqno is
      // strictly ahead of any traditional signature).
      if (
        ccf::get_ledger_sign_mode() == ccf::LedgerSignMode::Dual &&
        lcs.has_value() && cose_seqno > sig_seqno)
      {
        throw std::logic_error(
          "Cannot recover a COSE-only ledger with a Dual signing binary. "
          "Use a COSE-only binary to recover this ledger.");
      }

      history->set_service_signing_identity(
        network.identity->get_key_pair(),
        network.identity->get_pq_key_pair(),
        cs_cfg);

      auto* h = dynamic_cast<MerkleTxHistory*>(history.get());
      if (h != nullptr)
      {
        h->set_node_id(self);
      }

      // cache the previous sealed_recovery_key
      if (config.sealing_recovery.has_value())
      {
        auto& name = config.sealing_recovery->location.name;
        SealedRecoveryData sealed_recovery_data = std::nullopt;
        auto* node_id_lookup =
          tx.ro<LocalSealingNodeIdMap>(Tables::SEALING_RECOVERY_NAMES);
        auto local_sealing_node_id_opt = node_id_lookup->get(name);
        if (local_sealing_node_id_opt.has_value())
        {
          auto& local_sealing_node_id = local_sealing_node_id_opt.value();
          auto sealed_recovery_shares_opt =
            tx.ro<SealedShares>(Tables::SEALED_SHARES)->get();
          if (sealed_recovery_shares_opt.has_value())
          {
            auto sealed_recovery_shares = sealed_recovery_shares_opt.value();
            auto sealed_share_it =
              sealed_recovery_shares.encrypted_wrapping_keys.find(
                local_sealing_node_id);

            auto sealed_recovery_key =
              tx.ro<SealedRecoveryKeys>(Tables::SEALED_RECOVERY_KEYS)
                ->get(local_sealing_node_id.value());

            if (
              sealed_share_it !=
                sealed_recovery_shares.encrypted_wrapping_keys.end() &&
              sealed_recovery_key.has_value())
            {
              sealed_recovery_data = std::make_tuple(
                local_sealing_node_id.value(),
                sealed_share_it->second,
                sealed_recovery_key.value());
            }
          }
        }

        if (!sealed_recovery_data.has_value())
        {
          throw std::logic_error(std::format(
            "Failed to find sealed recovery data for location ({}) in ledger "
            "at {}",
            name,
            last_recovered_signed_idx));
        }

        {
          std::lock_guard<ds::Mutex> guard(recovery_secrets_lock);
          cached_sealed_recovery_data = std::move(sealed_recovery_data);
        }
      }

      if (!startup_inputs.previous_service_identity.has_value())
      {
        throw std::logic_error("No previous service identity is configured");
      }
      snapshot_verification_info = SnapshotVerificationInfo{
        ccf::crypto::Pem(*startup_inputs.previous_service_identity),
        std::move(recovery_snapshot_endorsements)};

      setup_consensus(true);
      auto_refresh_jwt_keys();

      LOG_DEBUG_FMT("Restarting consensus at view: {} seqno: {}", view, index);

      consensus->force_become_primary(index, view, view_history, index);

      network.tables->set_readiness(ccf::kv::StoreReadiness::Ready);

      create_and_send_boot_request(
        new_term, false /* Restore consortium from ledger */);
    }

    //
    // funcs in state "readingPrivateLedger"
    //
    void recover_private_ledger_entries(const std::vector<uint8_t>& entries)
    {
      std::lock_guard<ds::Mutex> guard(lock);
      if (!sm.check(NodeStartupState::readingPrivateLedger))
      {
        LOG_FAIL_FMT(
          "Node in state {} cannot recover private ledger entries", sm.value());
        return;
      }

      const auto* data = entries.data();
      auto size = entries.size();

      if (size == 0)
      {
        recover_private_ledger_end_unsafe();
        return;
      }

      while (size > 0)
      {
        auto entry = ::consensus::LedgerEnclave::get_entry(data, size);

        LOG_INFO_FMT(
          "Deserialising private ledger entry {} [{}]",
          last_recovered_idx + 1,
          entry.size());

        // When reading the private ledger, deserialise in the recovery store
        ccf::kv::ApplyResult result = ccf::kv::ApplyResult::FAIL;
        try
        {
          result = recovery_store->deserialize(entry)->apply();
          if (result == ccf::kv::ApplyResult::FAIL)
          {
            LOG_FAIL_FMT(
              "Failed to deserialise private ledger entry: {}",
              std::to_underlying(result));
            // Note: rollback terms do not matter here as recovery store is
            // about to be discarded
            recovery_store->rollback({0, last_recovered_idx}, 0);
            recover_private_ledger_end_unsafe();
            return;
          }
          ++last_recovered_idx;
        }
        catch (const std::exception& e)
        {
          LOG_FAIL_FMT(
            "Failed to deserialise private ledger entry: {}", e.what());
          recover_private_ledger_end_unsafe();
          return;
        }

        if (result == ccf::kv::ApplyResult::PASS_SIGNATURE)
        {
          recovery_store->compact(last_recovered_idx);
        }
      }

      if (recovery_store->current_version() == recovery_v)
      {
        LOG_INFO_FMT("Reached recovery final version at {}", recovery_v);
        recover_private_ledger_end_unsafe();
      }
      else
      {
        read_ledger_entries(
          last_recovered_idx + 1,
          std::min(last_recovered_idx + recovery_batch_size, recovery_v));
      }
    }

    void recover_private_ledger_end_unsafe()
    {
      // When reaching the end of the private ledger, make sure the same
      // ledger has been read and swap in private state

      sm.expect(NodeStartupState::readingPrivateLedger);

      LOG_INFO_FMT(
        "Try end private recovery at {}. Is primary: {}",
        recovery_v,
        consensus->is_primary());

      if (recovery_v != recovery_store->current_version())
      {
        throw std::logic_error(std::format(
          "Private recovery did not reach public ledger seqno: {}/{}",
          recovery_store->current_version(),
          recovery_v));
      }

      auto* h =
        dynamic_cast<MerkleTxHistory*>(recovery_store->get_history().get());
      if (h->get_replicated_state_root() != recovery_root)
      {
        throw std::logic_error(std::format(
          "Root of public store does not match root of private store at {}",
          recovery_v));
      }

      network.tables->swap_private_maps(*recovery_store);
      recovery_store.reset();

      // CCF should deserialise all security domains when the network is opened.
      consensus->enable_all_domains();

      // Snapshots are only generated after recovery is complete
      snapshotter->set_snapshot_generation(true);

      // Open the service if this node is primary. Otherwise, or if this
      // opening does not commit, a later primary's periodic check opens it.
      if (consensus->can_replicate())
      {
        LOG_INFO_FMT(
          "Try end private recovery at {}. Trigger service opening",
          recovery_v);

        recovered_service_open_view = consensus->get_view();
        if (!open_recovered_service_if_waiting())
        {
          // Retried periodically while this node is primary
          recovered_service_open_view = VIEW_UNKNOWN;
        }
      }
      {
        std::lock_guard<ds::Mutex> guard(recovery_secrets_lock);
        recovered_encrypted_ledger_secrets.clear();
      }
      reset_data(quote_info.quote);
      reset_data(quote_info.endorsements);
      sm.advance(NodeStartupState::partOfNetwork);
      if (recovered_service_opening.load() == RecoveredServiceOpening::Pending)
      {
        auto& board = ccf::tasks::get_main_job_board();
        const auto retry_interval =
          std::chrono::milliseconds(config.tick_interval);
        board.add_delayed_task(
          std::make_shared<RecoveredServiceOpeningTask<NodeState>>(
            shared_from_this(), board, retry_interval),
          retry_interval);
      }
    }

    // Opens the recovered service, from a node which has completed private
    // recovery and is primary. Does nothing if the service is already open in
    // this node's store: that opening is then in this primary's log, and
    // commits in its view. Returns false if the opening could not be
    // committed, but may be retried.
    bool open_recovered_service_if_waiting()
    {
      try
      {
        auto tx = network.tables->create_tx();
        const auto service_info = tx.ro<Service>(Tables::SERVICE)->get();
        if (
          service_info.has_value() &&
          service_info->status == ServiceStatus::OPEN)
        {
          LOG_INFO_FMT("Recovered service is already open");
          return true;
        }

        open_recovered_service(
          tx,
          share_manager,
          *network.identity->get_key_pair(),
          network.identity->get_pq_key_pair());
        const auto result = tx.commit();
        if (result != ccf::kv::CommitResult::SUCCESS)
        {
          LOG_FAIL_FMT(
            "Could not commit opening of recovered service: {}",
            static_cast<int>(result));
          return false;
        }
        return true;
      }
      catch (const ccf::kv::CompactedVersionConflict& e)
      {
        LOG_DEBUG_FMT(
          "Opening of recovered service conflicted with compaction: {}",
          e.what());
        return false;
      }
    }

    // Tries to open the recovered service, at most once per view in which this
    // node is primary, until it sees the opening commit. Returns whether
    // another delayed attempt is needed.
    bool open_recovered_service_if_primary()
    {
      if (recovered_service_opening.load() != RecoveredServiceOpening::Pending)
      {
        return false;
      }
      if (
        !sm.check(NodeStartupState::partOfNetwork) ||
        !consensus->can_replicate())
      {
        return true;
      }

      const auto view = consensus->get_view();
      if (recovered_service_open_view.exchange(view) == view)
      {
        return true;
      }

      LOG_INFO_FMT(
        "Primary in view {}: trying to open recovered service", view);
      if (!consensus->can_replicate() || !open_recovered_service_if_waiting())
      {
        // Allow another attempt in this view, if this node is still primary
        auto expected = view;
        recovered_service_open_view.compare_exchange_strong(
          expected, VIEW_UNKNOWN);
      }
      if (
        recovered_service_opening.load() == RecoveredServiceOpening::Committed)
      {
        return false;
      }
      return true;
    }

    void trigger_pq_service_identity_creation(
      ccf::kv::Tx& tx,
      ccf::crypto::MLDSAParameterSet parameter_set,
      const std::string& valid_from,
      std::optional<size_t> validity_period_days) override
    {
      const auto service = tx.ro(network.service)->get();
      if (!service.has_value() || service->status != ServiceStatus::OPEN)
      {
        throw std::logic_error(
          "Cannot create PQ service identity unless the service is open");
      }
      if (service->pq_cert.has_value())
      {
        throw std::logic_error(
          "Service already has an ML-DSA service identity");
      }
      auto* rollout_table = tx.rw(network.pq_identity_rollout);
      const auto existing = rollout_table->get();
      if (
        existing.has_value() &&
        existing->state != PqIdentityRolloutState::Aborted)
      {
        throw std::logic_error(
          "An ML-DSA service identity rollout is already in progress or "
          "active");
      }

      PqIdentityRollout rollout;
      rollout.state = PqIdentityRolloutState::Pending;
      rollout.parameter_set = parameter_set;
      rollout.valid_from = valid_from;
      rollout.validity_period_days = validity_period_days;
      rollout_table->put(std::move(rollout));
    }

    void abort_pq_service_identity_creation(ccf::kv::Tx& tx) override
    {
      auto* rollout_table = tx.rw(network.pq_identity_rollout);
      auto rollout = rollout_table->get();
      if (
        !rollout.has_value() ||
        (rollout->state != PqIdentityRolloutState::Pending &&
         rollout->state != PqIdentityRolloutState::Distributing))
      {
        throw std::logic_error(
          "No pending or distributing ML-DSA service identity rollout to "
          "abort");
      }

      rollout->state = PqIdentityRolloutState::Aborted;
      rollout->candidate_public_key_der.reset();
      rollout->acknowledgements.clear();
      rollout_table->put(std::move(*rollout));
    }

    [[nodiscard]] std::optional<ccf::crypto::Pem> get_candidate_pq_priv_key()
      override
    {
      std::lock_guard<ds::Mutex> pq_guard(pq_rollout_lock);
      if (candidate_pq_kp == nullptr)
      {
        return std::nullopt;
      }
      return candidate_pq_kp->private_key_pem();
    }

    bool commit_pq_candidate(
      ccf::kv::Tx& tx, const std::vector<uint8_t>& public_key_der) override
    {
      auto* rollout_table = tx.rw(network.pq_identity_rollout);
      auto rollout = rollout_table->get();
      if (
        !rollout.has_value() ||
        rollout->state != PqIdentityRolloutState::Pending)
      {
        return false;
      }
      rollout->state = PqIdentityRolloutState::Distributing;
      rollout->candidate_public_key_der = public_key_der;
      rollout_table->put(std::move(*rollout));
      return true;
    }

    bool ack_pq_candidate(
      ccf::kv::Tx& tx, const ccf::NodeId& node_id) override
    {
      auto* rollout_table = tx.rw(network.pq_identity_rollout);
      auto rollout = rollout_table->get();
      if (
        !rollout.has_value() ||
        rollout->state != PqIdentityRolloutState::Distributing)
      {
        return false;
      }
      const auto node_info = tx.ro(network.nodes)->get(node_id);
      if (!node_info.has_value() || node_info->status != NodeStatus::TRUSTED)
      {
        return false;
      }
      rollout->acknowledgements.insert(node_id);
      rollout_table->put(std::move(*rollout));
      return true;
    }

    bool activate_pq_identity(ccf::kv::Tx& tx) override
    {
      auto* rollout_table = tx.rw(network.pq_identity_rollout);
      auto rollout = rollout_table->get();
      if (
        !rollout.has_value() ||
        rollout->state != PqIdentityRolloutState::Distributing)
      {
        return false;
      }
      auto* service_table = tx.rw(network.service);
      auto service_info = service_table->get();
      if (
        !service_info.has_value() ||
        service_info->status != ServiceStatus::OPEN ||
        service_info->pq_cert.has_value())
      {
        return false;
      }

      ccf::crypto::MLDSAKeyPairPtr kp;
      {
        std::lock_guard<ds::Mutex> pq_guard(pq_rollout_lock);
        kp = candidate_pq_kp;
      }
      if (
        kp == nullptr || !rollout->candidate_public_key_der.has_value() ||
        kp->public_key_der() != *rollout->candidate_public_key_der)
      {
        return false;
      }

      const auto trusted_nodes = InternalTablesAccess::get_trusted_nodes(tx);
      if (
        !rollout->acknowledgements.contains(self) ||
        rollout->acknowledgements.size() * 2 <= trusted_nodes.size())
      {
        return false;
      }

      const auto validity_days = rollout->validity_period_days.value_or(
        config.service_certificate_validity_period_days);
      const auto valid_to = ccf::ds::compute_cert_valid_to_string(
        rollout->valid_from, validity_days);
      const auto pq_cert = ccf::crypto::create_self_signed_cert(
        kp,
        ccf::crypto::make_verifier(service_info->cert)->subject_der(),
        {} /* SAN */,
        rollout->valid_from,
        valid_to);

      service_info->pq_cert = pq_cert;
      service_table->put(*service_info);

      tx.rw(network.signing_identities)
        ->put(ccf::IdentityType::PQ, ccf::signing_identity_from_cert(pq_cert));

      if (!InternalTablesAccess::endorse_live_pq_identity(tx, *kp))
      {
        return false;
      }

      auto* nodes_table = tx.rw(network.nodes);
      for (const auto& [node_id, _] : trusted_nodes)
      {
        if (!rollout->acknowledgements.contains(node_id))
        {
          auto info = nodes_table->get(node_id);
          if (info.has_value() && info->status == NodeStatus::TRUSTED)
          {
            info->status = NodeStatus::RETIRED;
            nodes_table->put(node_id, *info);
          }
        }
      }

      rollout->state = PqIdentityRolloutState::Active;
      rollout_table->put(std::move(*rollout));
      return true;
    }

    void setup_recovered_opening_secret_hook()
    {
      network.tables->set_map_hook(
        network.encrypted_ledger_secrets.get_name(),
        make_recovered_opening_secret_hook(network.ledger_secrets));
    }

    //
    // funcs in state "readingPublicLedger" or "readingPrivateLedger"
    //
    void recover_ledger_end()
    {
      std::lock_guard<ds::Mutex> guard(lock);

      if (is_reading_public_ledger())
      {
        recover_public_ledger_end_unsafe();
      }
      else if (is_reading_private_ledger())
      {
        recover_private_ledger_end_unsafe();
      }
      else
      {
        LOG_FAIL_FMT(
          "Node in state {} cannot finalise ledger recovery", sm.value());
        return;
      }
    }

    //
    // funcs in state "partOfPublicNetwork"
    //
    void setup_private_recovery_store()
    {
      recovery_store = std::make_shared<ccf::kv::Store>(
        true /* Make use of historical secrets */);
      auto recovery_history = std::make_shared<MerkleTxHistory>(
        *recovery_store,
        self,
        *node_sign_kp,
        sig_tx_interval,
        sig_ms_interval,
        false /* No signature timer on recovery_history */);

      auto recovery_encryptor = make_encryptor();

      recovery_store->set_history(recovery_history);
      recovery_store->set_encryptor(recovery_encryptor);

      // Record a consistent public store version and root. The store's current
      // version can advance before its Merkle history is updated during commit,
      // so these must be captured together from the history.
      auto* h = dynamic_cast<MerkleTxHistory*>(history.get());
      const auto& [txid, root, _] = h->get_replicated_state_txid_and_root();
      recovery_v = txid.seqno;
      recovery_root = root;

      if (startup_snapshot_consumed)
      {
        throw std::logic_error(std::format(
          "Startup snapshot at {} was consumed by an earlier private "
          "recovery "
          "attempt. Restart the node to retry recovery.",
          startup_seqno));
      }

      if (startup_snapshot_info)
      {
        std::vector<ccf::kv::Version> view_history_;
        ccf::kv::ConsensusHookPtrs hooks;
        // The snapshot's private domain is decrypted in place, so the snapshot
        // is released here whether or not this succeeds. The public maps
        // captured from it are installed rather than deserialised again.
        startup_snapshot_consumed = true;
        const auto snapshot = std::move(startup_snapshot_info);
        const auto public_maps = std::move(startup_snapshot_public_maps);
        startup_snapshot_public_maps.reset();
        deserialise_snapshot_in_place(
          recovery_store,
          snapshot->raw,
          hooks,
          &view_history_,
          public_maps.has_value() ? &public_maps.value() : nullptr);
      }

      LOG_DEBUG_FMT(
        "Recovery store successfully setup at {}. Target recovery seqno: {}",
        recovery_store->current_version(),
        recovery_v);
    }

    void trigger_recovery_shares_refresh(ccf::kv::Tx& tx) override
    {
      if (InternalTablesAccess::is_service_recovering(tx))
      {
        throw std::logic_error(
          "Cannot refresh recovery shares while the service is recovering");
      }

      share_manager.shuffle_recovery_shares(tx);
    }

    void trigger_ledger_chunk(ccf::kv::Tx& tx) override
    {
      auto* tx_ = dynamic_cast<ccf::kv::CommittableTx*>(&tx);
      if (tx_ == nullptr)
      {
        throw std::logic_error("Could not cast tx to CommittableTx");
      }
      tx_->set_tx_flag(
        ccf::kv::CommittableTx::TxFlag::LEDGER_CHUNK_AT_NEXT_SIGNATURE);
    }

    void trigger_snapshot(ccf::kv::Tx& tx) override
    {
      ccf::trigger_snapshot(tx);
    }

    void transition_service_to_open(
      ccf::kv::Tx& tx,
      AbstractGovernanceEffects::ServiceIdentities identities) override
    {
      // NB: NodeState::lock is deliberately not taken here. This is called
      // from governance execution and from the recovery decision protocol
      // handlers, which are already operating on a KV transaction. Taking the
      // broad lock here would establish NodeState::lock -> KV locks, inverting
      // the KV locks -> NodeState::lock order taken by the KV hooks installed
      // by this class.
      //
      // Every member accessed below is either read through the caller's tx
      // (which has its own KV-level synchronisation), immutable once the node
      // reaches the states checked here (config, network.identity, sm),
      // independently synchronised (share_manager, via LedgerSecrets), or
      // copied out under recovery_secrets_lock.

      auto* service = tx.rw<Service>(Tables::SERVICE);
      auto service_info = service->get();
      if (!service_info.has_value())
      {
        throw std::logic_error(
          "Service information cannot be found to transition service to "
          "open");
      }

      // Idempotence: if the service is already open or waiting for recovery
      // shares, this function should succeed with no effect
      if (
        service_info->status == ServiceStatus::WAITING_FOR_RECOVERY_SHARES ||
        service_info->status == ServiceStatus::OPEN)
      {
        LOG_DEBUG_FMT(
          "Service in state {} is already open",
          std::to_underlying(service_info->status));
        return;
      }

      if (service_info->status == ServiceStatus::RECOVERING)
      {
        tx.rw(network.pq_identity_rollout)->clear();
        const auto prev_ident =
          tx.ro<PreviousServiceIdentity>(Tables::PREVIOUS_SERVICE_IDENTITY)
            ->get();
        if (!prev_ident.has_value() || !identities.previous.has_value())
        {
          throw std::logic_error(
            "Recovery with service certificates requires both, a previous "
            "service identity written to the KV during recovery genesis and a "
            "transition_service_to_open proposal that contains previous and "
            "next service certificates");
        }

        const ccf::crypto::Pem from_proposal(
          identities.previous->data(), identities.previous->size());
        if (prev_ident.value() != from_proposal)
        {
          throw std::logic_error(std::format(
            "Previous service identity does not match.\nActual:\n{}\nIn "
            "proposal:\n{}",
            prev_ident->str(),
            from_proposal.str()));
        }
      }

      if (identities.next != service_info->cert)
      {
        throw std::logic_error(std::format(
          "Service identity mismatch: the next service identity in the "
          "transition_service_to_open proposal does not match the current "
          "service identity:\nNext:\n{}\nCurrent:\n{}",
          identities.next.str(),
          service_info->cert.str()));
      }

      if (is_part_of_public_network())
      {
        // If the node is in public mode, start accepting member recovery
        // shares
        ShareManager::clear_submitted_recovery_shares(tx);
        service_info->status = ServiceStatus::WAITING_FOR_RECOVERY_SHARES;
        service->put(service_info.value());
        if (
          config.sealing_recovery.has_value() &&
          !config.sealing_recovery->location.name.empty())
        {
          auto sealed_recovery_data = get_cached_sealed_recovery_data();
          if (!sealed_recovery_data.has_value())
          {
            throw std::logic_error(
              "Missing cached sealed recovery key for private recovery");
          }

          auto& [last_sealed_node_id, last_sealed_wrapping_key, last_sealed_recovery_key] =
            sealed_recovery_data.value();
          auto unsealed_ls = sealing::unseal_share(
            tx, last_sealed_wrapping_key, last_sealed_recovery_key);
          if (unsealed_ls.has_value())
          {
            tx.wo<LastRecoveryType>(Tables::LAST_RECOVERY_TYPE)
              ->put(RecoveryType::LOCAL_UNSEALING);
            LOG_INFO_FMT("Unsealed ledger secret, initiating private recovery");
            initiate_private_recovery_unsealing(tx, unsealed_ls.value());
          }
          else
          {
            throw std::logic_error(
              "Failed to unseal ledger secret for private recovery");
          }
        }
        else
        {
          tx.wo<LastRecoveryType>(Tables::LAST_RECOVERY_TYPE)
            ->put(RecoveryType::RECOVERY_SHARES);
        }
        return;
      }

      if (is_part_of_network())
      {
        // Otherwise, if the node is part of the network. Open the network
        // straight away. Recovery shares are allocated to each recovery
        // member.
        try
        {
          // Failure to open or endorse has already been logged, and is not
          // treated as fatal to the governance action which requested it.
          std::ignore = ccf::open_service(
            tx,
            share_manager,
            *network.identity->get_key_pair(),
            network.identity->get_pq_key_pair());
        }
        catch (const std::logic_error& e)
        {
          throw std::logic_error(
            std::format("Failed to issue recovery shares: {}", e.what()));
        }
        return;
      }

      throw std::logic_error(
        std::format("Node in state {} cannot open service", sm.value()));
    }

  private:
    // Copies of the recovery state protected by recovery_secrets_lock. These
    // return by value so that callers never hold the mutex while touching the
    // KV store, which would invert the KV locks -> recovery_secrets_lock order
    // taken by the recovery map hook.
    SealedRecoveryData get_cached_sealed_recovery_data()
    {
      std::lock_guard<ds::Mutex> guard(recovery_secrets_lock);
      return cached_sealed_recovery_data;
    }

    RecoveredEncryptedLedgerSecrets get_recovered_encrypted_ledger_secrets()
    {
      std::lock_guard<ds::Mutex> guard(recovery_secrets_lock);
      return recovered_encrypted_ledger_secrets;
    }

  public:
    void initiate_private_recovery(ccf::kv::Tx& tx) override
    {
      std::lock_guard<ds::Mutex> guard(lock);
      sm.expect(NodeStartupState::partOfPublicNetwork);
      LedgerSecretsMap recovered_ledger_secrets =
        share_manager.restore_recovery_shares_info(
          tx, get_recovered_encrypted_ledger_secrets());
      broadcast_recovered_ledger_secrets(tx, recovered_ledger_secrets);
    }

    void initiate_private_recovery_unsealing(
      ccf::kv::Tx& tx, const LedgerSecretPtr& unsealed_ledger_secret)
    {
      sm.expect(NodeStartupState::partOfPublicNetwork);
      LedgerSecretsMap recovered_ledger_secrets =
        share_manager.restore_ledger_secrets_map(
          tx, get_recovered_encrypted_ledger_secrets(), unsealed_ledger_secret);
      broadcast_recovered_ledger_secrets(tx, recovered_ledger_secrets);
    }

    // Decrypts chain of ledger secrets, and writes those to the ledger
    // encrypted for each node. On a commit hook for this write, each node
    // (including this one!) will begin_private_recovery().
    void broadcast_recovered_ledger_secrets(
      ccf::kv::Tx& tx, LedgerSecretsMap recovered_ledger_secrets)
    {
      // Broadcast decrypted ledger secrets to other nodes for them to
      // initiate private recovery too
      LedgerSecretsBroadcast::broadcast_some(
        InternalTablesAccess::get_trusted_nodes(tx),
        tx.wo(network.secrets),
        recovered_ledger_secrets);
    }

    void stop_notice() override
    {
      consensus->nominate_successor();
      stop_noticed = true;
    }

    void request_restart()
    {
      runtime_control.request_restart();
    }

    bool has_received_stop_notice() override
    {
      return stop_noticed;
    }

    void recv_node_inbound(
      NodeMsgType msg_type,
      const NodeId& from,
      const uint8_t* data,
      size_t size)
    {
      if (!can_process_node_inbound_message(sm))
      {
        LOG_DEBUG_FMT(
          "Ignoring node msg received too early - current state is {}",
          sm.value());
        return;
      }

      recv_node_inbound_message(
        msg_type,
        from,
        data,
        size,
        cmd_forwarder.get(),
        n2n_channels.get(),
        consensus.get());
    }

    void recv_node_tls_inbound(
      NodeMsgType type, const NodeId& from, const uint8_t* data, size_t size)
    {
      if (!can_process_node_inbound_message(sm))
      {
        LOG_DEBUG_FMT("Ignoring TLS node message before joining network");
        return;
      }
      // Forwarding is deliberately dispatched independently of consensus.
      if (type == forwarded_msg)
      {
        cmd_forwarder->recv_message(from, data, size, true);
        return;
      }
      if (type == identity_msg)
      {
        handle_identity_tls_message(from, data, size);
        return;
      }
      if (type != consensus_msg)
      {
        throw std::logic_error("Unexpected TLS node message purpose");
      }
      const auto header_size = NodeToNode::consensus_header_size(data, size);
      const auto* header = data;
      serialized::skip(data, size, header_size);
      consensus->recv_message(
        from, std::span(header, header_size), std::span(data, size));
    }

    //
    // always available
    //
    [[nodiscard]] bool is_primary() const override
    {
      return (
        (sm.check(NodeStartupState::partOfNetwork) ||
         sm.check(NodeStartupState::partOfPublicNetwork) ||
         sm.check(NodeStartupState::readingPrivateLedger)) &&
        consensus->is_primary());
    }

    bool can_replicate() override
    {
      return (
        (sm.check(NodeStartupState::partOfNetwork) ||
         sm.check(NodeStartupState::partOfPublicNetwork) ||
         sm.check(NodeStartupState::readingPrivateLedger)) &&
        consensus->can_replicate());
    }

    std::optional<ccf::NodeId> get_primary() override
    {
      return consensus->primary();
    }

    [[nodiscard]] bool is_in_initialised_state() const override
    {
      return sm.check(NodeStartupState::initialized);
    }

    [[nodiscard]] bool is_part_of_network() const override
    {
      return sm.check(NodeStartupState::partOfNetwork);
    }

    // The TxID committed by consensus, once this node is part of the network.
    // Empty in every other state, when the commit point is not yet meaningful
    // to consumers such as indexing strategies.
    [[nodiscard]] std::optional<ccf::TxID> get_committed_txid() const
    {
      if (!sm.check(NodeStartupState::partOfNetwork))
      {
        return std::nullopt;
      }

      const auto [view, seqno] = consensus->get_committed_txid();
      return ccf::TxID{view, seqno};
    }

    [[nodiscard]] bool is_reading_public_ledger() const override
    {
      return sm.check(NodeStartupState::readingPublicLedger);
    }

    [[nodiscard]] bool is_reading_private_ledger() const override
    {
      return sm.check(NodeStartupState::readingPrivateLedger);
    }

    [[nodiscard]] bool is_part_of_public_network() const override
    {
      return sm.check(NodeStartupState::partOfPublicNetwork);
    }

    [[nodiscard]] bool is_accessible_to_members() const override
    {
      const auto val = sm.value();
      return val == NodeStartupState::partOfNetwork ||
        val == NodeStartupState::partOfPublicNetwork ||
        val == NodeStartupState::readingPrivateLedger;
    }

    ExtendedState state() override
    {
      std::lock_guard<ds::Mutex> guard(lock);
      auto s = sm.value();
      if (s == NodeStartupState::readingPrivateLedger)
      {
        return {s, recovery_v, recovery_store->current_version()};
      }

      return {s, std::nullopt, std::nullopt};
    }

    bool rekey_ledger(ccf::kv::Tx& tx) override
    {
      std::lock_guard<ds::Mutex> guard(lock);
      sm.expect(NodeStartupState::partOfNetwork);

      // The ledger should not be re-keyed when the service is not open
      // because:
      // - While waiting for recovery shares, the submitted shares are stored
      // in a public table, encrypted with the ledger secret generated at
      // startup of the first recovery node
      // - On recovery, historical ledger secrets can only be looked up in the
      // ledger once all ledger secrets have been restored
      const auto service_status = InternalTablesAccess::get_service_status(tx);
      if (
        !service_status.has_value() ||
        service_status.value() != ServiceStatus::OPEN)
      {
        LOG_FAIL_FMT("Cannot rekey ledger while the service is not open");
        return false;
      }

      // Effects of ledger rekey are only observed from the next transaction,
      // once the local hook on the secrets table has been triggered.

      auto new_ledger_secret = make_ledger_secret();
      share_manager.issue_recovery_shares(tx, new_ledger_secret);
      LedgerSecretsBroadcast::broadcast_new(
        InternalTablesAccess::get_trusted_nodes(tx),
        tx.wo(network.secrets),
        std::move(new_ledger_secret));

      return true;
    }

    void trigger_pq_service_identity_creation(
      ccf::kv::Tx& tx,
      ccf::crypto::MLDSAParameterSet parameter_set,
      const std::string& valid_from,
      std::optional<size_t> validity_period_days) override
    {
      const auto service = tx.ro(network.service)->get();
      if (!service.has_value() || service->status != ServiceStatus::OPEN)
      {
        throw std::logic_error(
          "Cannot create PQ service identity unless the service is open");
      }
      if (service->pq_cert.has_value())
      {
        throw std::logic_error(
          "Service already has an ML-DSA service identity");
      }
      auto* rollout_table = tx.rw(network.pq_identity_rollout);
      const auto existing = rollout_table->get();
      if (
        existing.has_value() &&
        existing->state != PqIdentityRolloutState::Aborted)
      {
        throw std::logic_error(
          "An ML-DSA service identity rollout is already in progress or "
          "active");
      }

      PqIdentityRollout rollout;
      rollout.state = PqIdentityRolloutState::Pending;
      rollout.parameter_set = parameter_set;
      rollout.valid_from = valid_from;
      rollout.validity_period_days = validity_period_days;
      rollout_table->put(std::move(rollout));
    }

    void abort_pq_service_identity_creation(ccf::kv::Tx& tx) override
    {
      auto* rollout_table = tx.rw(network.pq_identity_rollout);
      auto rollout = rollout_table->get();
      if (
        !rollout.has_value() ||
        (rollout->state != PqIdentityRolloutState::Pending &&
         rollout->state != PqIdentityRolloutState::Distributing))
      {
        throw std::logic_error(
          "No pending or distributing ML-DSA service identity rollout to "
          "abort");
      }

      rollout->state = PqIdentityRolloutState::Aborted;
      rollout->candidate_public_key_der.reset();
      rollout->acknowledgements.clear();
      rollout_table->put(std::move(*rollout));
    }

    [[nodiscard]] std::optional<ccf::crypto::Pem> get_candidate_pq_priv_key()
      override
    {
      std::lock_guard<ds::Mutex> pq_guard(pq_rollout_lock);
      if (candidate_pq_kp == nullptr)
      {
        return std::nullopt;
      }
      return candidate_pq_kp->private_key_pem();
    }

    bool commit_pq_candidate(
      ccf::kv::Tx& tx, const std::vector<uint8_t>& public_key_der) override
    {
      auto* rollout_table = tx.rw(network.pq_identity_rollout);
      auto rollout = rollout_table->get();
      if (
        !rollout.has_value() ||
        rollout->state != PqIdentityRolloutState::Pending)
      {
        return false;
      }
      rollout->state = PqIdentityRolloutState::Distributing;
      rollout->candidate_public_key_der = public_key_der;
      rollout_table->put(std::move(*rollout));
      return true;
    }

    bool ack_pq_candidate(
      ccf::kv::Tx& tx, const ccf::NodeId& node_id) override
    {
      auto* rollout_table = tx.rw(network.pq_identity_rollout);
      auto rollout = rollout_table->get();
      if (
        !rollout.has_value() ||
        rollout->state != PqIdentityRolloutState::Distributing)
      {
        return false;
      }
      const auto node_info = tx.ro(network.nodes)->get(node_id);
      if (!node_info.has_value() || node_info->status != NodeStatus::TRUSTED)
      {
        return false;
      }
      rollout->acknowledgements.insert(node_id);
      rollout_table->put(std::move(*rollout));
      return true;
    }

    bool activate_pq_identity(ccf::kv::Tx& tx) override
    {
      auto* rollout_table = tx.rw(network.pq_identity_rollout);
      auto rollout = rollout_table->get();
      if (
        !rollout.has_value() ||
        rollout->state != PqIdentityRolloutState::Distributing)
      {
        return false;
      }
      auto* service_table = tx.rw(network.service);
      auto service_info = service_table->get();
      if (
        !service_info.has_value() ||
        service_info->status != ServiceStatus::OPEN ||
        service_info->pq_cert.has_value())
      {
        return false;
      }

      ccf::crypto::MLDSAKeyPairPtr kp;
      {
        std::lock_guard<ds::Mutex> pq_guard(pq_rollout_lock);
        kp = candidate_pq_kp;
      }
      if (
        kp == nullptr || !rollout->candidate_public_key_der.has_value() ||
        kp->public_key_der() != *rollout->candidate_public_key_der)
      {
        return false;
      }

      const auto trusted_nodes = InternalTablesAccess::get_trusted_nodes(tx);
      if (
        !rollout->acknowledgements.contains(self) ||
        rollout->acknowledgements.size() * 2 <= trusted_nodes.size())
      {
        return false;
      }

      const auto validity_days = rollout->validity_period_days.value_or(
        config.service_certificate_validity_period_days);
      const auto valid_to = ccf::ds::compute_cert_valid_to_string(
        rollout->valid_from, validity_days);
      const auto pq_cert = ccf::crypto::create_self_signed_cert(
        kp,
        ccf::crypto::make_verifier(service_info->cert)->subject_der(),
        {} /* SAN */,
        rollout->valid_from,
        valid_to);

      service_info->pq_cert = pq_cert;
      service_table->put(*service_info);

      tx.rw(network.signing_identities)
        ->put(ccf::IdentityType::PQ, ccf::signing_identity_from_cert(pq_cert));

      if (!InternalTablesAccess::endorse_live_pq_identity(tx, *kp))
      {
        return false;
      }

      auto* nodes_table = tx.rw(network.nodes);
      for (const auto& [node_id, _] : trusted_nodes)
      {
        if (!rollout->acknowledgements.contains(node_id))
        {
          auto info = nodes_table->get(node_id);
          if (info.has_value() && info->status == NodeStatus::TRUSTED)
          {
            info->status = NodeStatus::RETIRED;
            nodes_table->put(node_id, *info);
          }
        }
      }

      rollout->state = PqIdentityRolloutState::Active;
      rollout_table->put(std::move(*rollout));
      return true;
    }

    [[nodiscard]] NodeId get_node_id() const
    {
      return self;
    }

    ccf::kv::Version get_startup_snapshot_seqno() override
    {
      std::lock_guard<ds::Mutex> guard(lock);
      return startup_seqno;
    }

    std::optional<SnapshotVerificationInfo>
    get_recovery_snapshot_verification_info() override
    {
      std::lock_guard<ds::Mutex> guard(lock);
      return snapshot_verification_info;
    }

    SessionMetrics get_session_metrics() override
    {
      return rpcsessions->get_session_metrics();
    }

    ccf::crypto::Pem get_self_signed_certificate() override
    {
      std::lock_guard<ds::Mutex> guard(node_certificates_lock);
      return self_signed_node_cert;
    }

    const ccf::COSESignaturesConfig& get_cose_signatures_config() override
    {
      if (history == nullptr)
      {
        throw std::logic_error(
          "Attempting to access COSE signatures config before history has been "
          "constructed");
      }

      return history->get_cose_signatures_config();
    }

  private:
    bool is_ip(const std::string_view& hostname)
    {
      if (hostname.contains(':'))
      {
        in6_addr addr{};
        if (inet_pton(AF_INET6, std::string(hostname).c_str(), &addr) == 1)
        {
          return true;
        }
      }

      // IP address components are purely numeric. DNS names may be largely
      // numeric, but at least the final component (TLD) must not be
      // all-numeric. So this distinguishes "1.2.3.4" (an IP address) from
      // "1.2.3.c4m" (a DNS name). "1.2.3." is invalid for either, and will
      // throw. Handles IPv6 by splitting on ':' after splitting on '.'.
      const auto final_component =
        ccf::nonstd::split(ccf::nonstd::split(hostname, ".").back(), ":")
          .back();
      if (final_component.empty())
      {
        throw std::runtime_error(std::format(
          "{} has a trailing period, is not a valid hostname", hostname));
      }

      return std::ranges::all_of(
        final_component, [](char c) { return c >= '0' && c <= '9'; });
    }

    std::vector<ccf::crypto::SubjectAltName> get_subject_alternative_names()
    {
      // If no Subject Alternative Name (SAN) is passed in at node creation,
      // default to using node's RPC address as single SAN. Otherwise, use
      // specified SANs.
      if (!config.node_certificate.subject_alt_names.empty())
      {
        return ccf::crypto::sans_from_string_list(
          config.node_certificate.subject_alt_names);
      }

      // Construct SANs from RPC interfaces, manually detecting whether each
      // is a domain name or IP
      std::vector<ccf::crypto::SubjectAltName> sans;
      for (const auto& [_, interface] : config.network.rpc_interfaces)
      {
        // split_net_address already strips brackets from IPv6 literals.
        const auto host = split_net_address(interface.published_address).first;
        sans.push_back({host, is_ip(host)});
      }
      return sans;
    }

    void accept_node_tls_connections(const ccf::crypto::Pem& self_signed_cert)
    {
      // Accept TLS connections, presenting self-signed (i.e. non-endorsed)
      // node certificate.
      rpcsessions->set_node_cert(
        self_signed_cert, node_sign_kp->private_key_pem());
      LOG_INFO_FMT("Node TLS connections now accepted");
    }

    void accept_network_tls_connections(const ccf::crypto::Pem& endorsed_cert)
    {
      // Accept TLS connections, presenting node certificate signed by network
      // certificate
      rpcsessions->set_network_cert(
        endorsed_cert, node_sign_kp->private_key_pem());
      LOG_INFO_FMT("Network TLS connections now accepted");
    }

    auto find_frontend(ActorsType actor)
    {
      auto fe = rpc_map->find(actor);
      if (!fe.has_value())
      {
        throw std::logic_error(
          std::format("Cannot find {} frontend", (int)actor));
      }
      return fe.value();
    }

    void open_frontend(ActorsType actor)
    {
      find_frontend(actor)->open();
    }

    void open_frontend_async(ActorsType actor)
    {
      // Global hooks may run while KV locks are held. Defer frontend
      // initialisation so its internal locks are acquired after the hook
      // returns. RpcFrontend::open() is idempotent.
      ccf::tasks::add_task(
        ccf::tasks::make_basic_task([this, actor]() { open_frontend(actor); }));
    }

    bool is_member_frontend_open() override
    {
      return find_frontend(ActorsType::members)->is_open();
    }

    bool is_user_frontend_open() override
    {
      return find_frontend(ActorsType::users)->is_open();
    }

    std::vector<uint8_t> serialize_create_request(
      View create_view, bool create_consortium = true)
    {
      CreateNetworkNodeToNode::In create_params;

      // False on recovery where the consortium is read from the existing
      // ledger
      if (create_consortium)
      {
        create_params.genesis_info = startup_inputs.genesis_info;
      }

      create_params.node_id = self;
      create_params.certificate_signing_request = node_sign_kp->create_csr(
        config.node_certificate.subject_name, subject_alt_names);
      create_params.node_endorsed_certificate =
        ccf::crypto::create_endorsed_cert(
          create_params.certificate_signing_request,
          startup_time,
          config.node_certificate.initial_validity_days,
          network.identity->priv_key,
          network.identity->cert);

      // Even though endorsed certificate is updated on (global) hook, history
      // requires it to generate signatures
      history->set_endorsed_certificate(
        create_params.node_endorsed_certificate);

      create_params.public_key = node_sign_kp->public_key_pem();
      create_params.service_cert = network.identity->cert;
      create_params.pq_service_cert = network.identity->pq_cert;
      create_params.quote_info = quote_info;
      create_params.public_encryption_key = node_encrypt_kp->public_key_pem();
      create_params.measurement = node_measurement;
      create_params.snp_uvm_endorsements = snp_uvm_endorsements;
      create_params.snp_security_policy =
        config.attestation.environment.security_policy;

      create_params.node_info_network = config.network;
      create_params.node_data = startup_inputs.node_data;
      create_params.service_data = startup_inputs.service_data;
      create_params.create_txid = {create_view, last_recovered_signed_idx + 1};

      if (config.sealing_recovery.has_value() && snp_tcb_version.has_value())
      {
        create_params.sealing_recovery_data = std::make_pair(
          sealing::get_snp_sealed_recovery_key(snp_tcb_version.value()),
          config.sealing_recovery->location.name);
      }

      const auto body = nlohmann::json(create_params).dump();

      ::http::Request request(
        std::format("/{}/{}", get_actor_prefix(ActorsType::nodes), "create"));
      request.set_header(
        ccf::http::headers::CONTENT_TYPE,
        ccf::http::headervalues::contenttype::JSON);

      request.set_body(body);

      return request.build_request();
    }

    bool extract_create_result(const std::shared_ptr<RpcContext>& ctx)
    {
      if (ctx == nullptr)
      {
        LOG_FAIL_FMT("Expected non-null context");
        return false;
      }

      const auto status = ctx->get_response_status();
      const auto& raw_body = ctx->get_response_body();
      if (status != HTTP_STATUS_OK)
      {
        LOG_FAIL_FMT(
          "Create response is error: {} {}\n{}",
          status,
          ccf::http_status_str((ccf::http_status)status),
          std::string(raw_body.begin(), raw_body.end()));
        return false;
      }

      const auto body = ccf::parse_json_safe(raw_body);
      if (!body.is_boolean())
      {
        LOG_FAIL_FMT("Expected boolean body in create response");
        LOG_DEBUG_FMT(
          "Expected boolean body in create response: {}", body.dump());
        return false;
      }

      return body;
    }

    bool send_create_request(const std::vector<uint8_t>& packed)
    {
      const auto self_signed_cert = get_self_signed_certificate();
      auto node_session = std::make_shared<SessionContext>(
        InvalidSessionId, self_signed_cert.raw());
      auto ctx = make_rpc_context(node_session, packed);

      std::shared_ptr<ccf::RpcHandler> search =
        ::http::fetch_rpc_handler(ctx, this->rpc_map);

      search->process(ctx);

      return extract_create_result(ctx);
    }

    void create_and_send_boot_request(
      View create_view, bool create_consortium = true)
    {
      // Service creation transaction is asynchronous to avoid deadlocks
      // (e.g. https://github.com/microsoft/CCF/issues/3788)
      ccf::tasks::add_task(
        ccf::tasks::make_basic_task([this, create_view, create_consortium]() {
          if (!this->send_create_request(
                this->serialize_create_request(create_view, create_consortium)))
          {
            throw std::runtime_error(
              "Service creation request could not be committed");
          }
          if (create_consortium)
          {
            this->advance_part_of_network();
          }
          else
          {
            this->advance_part_of_public_network();
          }
        }));
    }

    void begin_private_recovery()
    {
      sm.expect(NodeStartupState::partOfPublicNetwork);

      LOG_INFO_FMT("Beginning private recovery");

      setup_private_recovery_store();

      reset_recovery_hook();
      setup_recovered_opening_secret_hook();

      auto opening = RecoveredServiceOpening::NotRecovering;
      recovered_service_opening.compare_exchange_strong(
        opening, RecoveredServiceOpening::Pending);

      // Start reading private security domain of ledger
      sm.advance(NodeStartupState::readingPrivateLedger);
      last_recovered_idx = recovery_store->current_version();
      read_ledger_entries(
        last_recovered_idx + 1, last_recovered_idx + recovery_batch_size);
    }

    ccf::kv::ConsensusHookPtr on_secrets_local_commit(
      ccf::kv::Version hook_version, const Secrets::Write& w)
    {
      // Used to rekey the ledger on a live service
      if (!is_part_of_network())
      {
        // Ledger rekey is not allowed during recovery
        return {nullptr};
      }

      const auto& ledger_secrets_for_nodes = w;
      if (!ledger_secrets_for_nodes.has_value())
      {
        throw std::logic_error(std::format(
          "Unexpected removal from {} table", network.secrets.get_name()));
      }

      for (const auto& [node_id, encrypted_ledger_secrets] :
           ledger_secrets_for_nodes.value())
      {
        if (node_id != self)
        {
          // Only consider ledger secrets for this node
          continue;
        }

        for (const auto& encrypted_ledger_secret : encrypted_ledger_secrets)
        {
          auto plain_ledger_secret = LedgerSecretsBroadcast::decrypt(
            node_encrypt_kp, encrypted_ledger_secret.encrypted_secret);

          // When rekeying, set the encryption key for the next version
          // onward (backups deserialise this transaction with the
          // previous ledger secret)
          auto ledger_secret = std::make_shared<LedgerSecret>(
            std::move(plain_ledger_secret), hook_version);
          network.ledger_secrets->set_secret(
            hook_version + 1, std::move(ledger_secret));
        }
      }

      return {nullptr};
    }

    void on_secrets_global_commit(
      ccf::kv::Version hook_version, const Secrets::Write& w)
    {
      // Used on recovery to initiate private recovery on all nodes.
      if (!is_part_of_public_network())
      {
        return;
      }

      const auto& ledger_secrets_for_nodes = w;
      if (!ledger_secrets_for_nodes.has_value())
      {
        throw std::logic_error(std::format(
          "Unexpected removal from {} table", network.secrets.get_name()));
      }

      for (const auto& [node_id, encrypted_ledger_secrets] :
           ledger_secrets_for_nodes.value())
      {
        if (node_id != self)
        {
          // Only consider ledger secrets for this node
          continue;
        }

        LedgerSecretsMap restored_ledger_secrets = {};
        for (const auto& encrypted_ledger_secret : encrypted_ledger_secrets)
        {
          // On rekey, the version is inferred from the version at which
          // the hook is executed. Otherwise, on recovery, use the
          // version read from the write set.
          if (!encrypted_ledger_secret.version.has_value())
          {
            throw std::logic_error(std::format(
              "Commit hook at seqno {} for table {}: no version for "
              "encrypted ledger secret",
              hook_version,
              network.secrets.get_name()));
          }

          auto plain_ledger_secret = LedgerSecretsBroadcast::decrypt(
            node_encrypt_kp, encrypted_ledger_secret.encrypted_secret);

          restored_ledger_secrets.emplace(
            encrypted_ledger_secret.version.value(),
            std::make_shared<LedgerSecret>(
              std::move(plain_ledger_secret),
              encrypted_ledger_secret.previous_secret_stored_version));
        }

        if (!restored_ledger_secrets.empty())
        {
          // When recovering, restore ledger secrets and trigger end of
          // recovery protocol (backup only)
          network.ledger_secrets->restore_historical(
            std::move(restored_ledger_secrets));
          begin_private_recovery();
          return;
        }
      }

      LOG_INFO_FMT(
        "Found no ledger secrets for this node ({}) in global commit hook "
        "for {} @ {}",
        self,
        network.secrets.get_name(),
        hook_version);
    }

    void on_nodes_global_commit(
      ccf::kv::Version hook_version, const Nodes::Write& w)
    {
      std::vector<NodeId> retired_committed_nodes;
      std::vector<NodeId> deleted_nodes;
      for (const auto& [node_id, node_info] : w)
      {
        if (!node_info.has_value())
        {
          deleted_nodes.push_back(node_id);
        }
        else if (node_info->retired_committed)
        {
          retired_committed_nodes.push_back(node_id);
        }
      }
      consensus->set_retired_committed(hook_version, retired_committed_nodes);
      consensus->remove_deleted_nodes(hook_version, deleted_nodes);
    }

    ccf::kv::ConsensusHookPtr on_node_endorsed_certificates_local_commit(
      ccf::kv::Version hook_version, const NodeEndorsedCertificates::Write& w)
    {
      LOG_INFO_FMT(
        "[local] node_endorsed_certificates local hook at version {}, "
        "with {} writes",
        hook_version,
        w.size());
      for (auto const& [node_id, endorsed_certificate] : w)
      {
        if (node_id != self)
        {
          LOG_INFO_FMT(
            "[local] Ignoring endorsed certificate for other node {}", node_id);
          continue;
        }

        if (!endorsed_certificate.has_value())
        {
          LOG_FAIL_FMT(
            "[local] Endorsed cert for self ({}) has been deleted", self);
          throw std::logic_error(std::format(
            "Could not find endorsed node certificate for {}", self));
        }

        const auto new_endorsed_node_cert = endorsed_certificate.value();
        std::optional<ccf::crypto::Pem> previous_endorsed_node_cert;
        {
          std::lock_guard<ds::Mutex> cert_guard(node_certificates_lock);
          previous_endorsed_node_cert = endorsed_node_cert;
          endorsed_node_cert = new_endorsed_node_cert;
        }

        if (previous_endorsed_node_cert.has_value())
        {
          LOG_INFO_FMT(
            "[local] Previous endorsed node cert was:\n{}",
            previous_endorsed_node_cert->str());
        }

        LOG_INFO_FMT(
          "[local] Setting endorsed node cert to:\n{}",
          new_endorsed_node_cert.str());
        history->set_endorsed_certificate(new_endorsed_node_cert);
        n2n_channels->set_endorsed_node_cert(new_endorsed_node_cert);
      }

      return {nullptr};
    }

    void on_node_endorsed_certificates_global_commit(
      ccf::kv::Version hook_version, const NodeEndorsedCertificates::Write& w)
    {
      LOG_INFO_FMT(
        "[global] node_endorsed_certificates global hook at version {}, "
        "with {} writes",
        hook_version,
        w.size());
      for (auto const& [node_id, endorsed_certificate] : w)
      {
        if (node_id != self)
        {
          LOG_INFO_FMT(
            "[global] Ignoring endorsed certificate for other node {}",
            node_id);
          continue;
        }

        if (!endorsed_certificate.has_value())
        {
          LOG_FAIL_FMT(
            "[global] Endorsed cert for self ({}) has been deleted", self);
          throw std::logic_error(std::format(
            "Could not find endorsed node certificate for {}", self));
        }

        const auto new_endorsed_node_cert = endorsed_certificate.value();

        LOG_INFO_FMT("[global] Accepting network connections");
        accept_network_tls_connections(new_endorsed_node_cert);

        if (is_member_frontend_open())
        {
          // Also, automatically refresh self-signed node certificate,
          // using the same validity period as the endorsed certificate.
          // Note that this is only done when the certificate is renewed
          // via proposal (i.e. when the member frontend is open), and not
          // for the initial addition of the node (the self-signed
          // certificate is output to disk then).
          auto [valid_from, valid_to] =
            ccf::crypto::make_verifier(new_endorsed_node_cert)
              ->validity_period();
          LOG_INFO_FMT(
            "[global] Member frontend is open, so refreshing self-signed "
            "node cert");
          const auto new_self_signed_node_cert = create_self_signed_cert(
            node_sign_kp,
            config.node_certificate.subject_name,
            subject_alt_names,
            valid_from,
            valid_to);

          ccf::crypto::Pem previous_self_signed_node_cert;
          {
            std::lock_guard<ds::Mutex> cert_guard(node_certificates_lock);
            previous_self_signed_node_cert = self_signed_node_cert;
            self_signed_node_cert = new_self_signed_node_cert;
          }

          LOG_INFO_FMT(
            "[global] Previously:\n{}", previous_self_signed_node_cert.str());
          LOG_INFO_FMT("[global] Now:\n{}", new_self_signed_node_cert.str());

          LOG_INFO_FMT("[global] Accepting node connections");
          accept_node_tls_connections(new_self_signed_node_cert);
        }
        else
        {
          const auto current_self_signed_node_cert =
            get_self_signed_certificate();
          LOG_INFO_FMT("[global] Member frontend is NOT open");
          LOG_INFO_FMT(
            "[global] Self-signed node cert remains:\n{}",
            current_self_signed_node_cert.str());
        }

        LOG_INFO_FMT("[global] Opening members frontend");
        open_frontend_async(ActorsType::members);
      }
    }

    void on_service_global_commit(
      ccf::kv::Version hook_version, const Service::Write& w)
    {
      if (!w.has_value())
      {
        throw std::logic_error("Unexpected deletion in service value");
      }

      // Service open on historical service has no effect
      auto hook_pubk_pem = ccf::crypto::public_key_pem_from_cert(
        ccf::crypto::cert_pem_to_der(w->cert));
      auto current_pubk_pem =
        ccf::crypto::make_ec_key_pair(network.identity->priv_key)
          ->public_key_pem();
      if (hook_pubk_pem != current_pubk_pem)
      {
        LOG_TRACE_FMT(
          "Ignoring historical service open at seqno {} for {}",
          hook_version,
          w->cert.str());
        return;
      }

      LOG_INFO_FMT(
        "Executing global hook for service table at {}, to service "
        "status {}. Cert is:\n{}",
        hook_version,
        std::to_underlying(w->status),
        w->cert.str());

      network.identity->set_certificate(w->cert);
      network.identity->set_pq_certificate(w->pq_cert);
      if (w->status == ServiceStatus::OPEN)
      {
        recovered_service_opening = RecoveredServiceOpening::Committed;
        open_frontend_async(ActorsType::users);

        if (!ledger_subsystem->open())
        {
          throw std::logic_error("Ledger rejected open");
        }
        LOG_INFO_FMT("Service open at seqno {}", hook_version);
      }
    }

    void setup_basic_hooks()
    {
      network.tables->set_map_hook(
        network.secrets.get_name(),
        Secrets::wrap_map_hook(
          [this](ccf::kv::Version hook_version, const Secrets::Write& w) {
            return on_secrets_local_commit(hook_version, w);
          }));

      network.tables->set_global_hook(
        network.secrets.get_name(),
        Secrets::wrap_commit_hook(
          [this](ccf::kv::Version hook_version, const Secrets::Write& w) {
            on_secrets_global_commit(hook_version, w);
          }));

      network.tables->set_global_hook(
        network.nodes.get_name(),
        Nodes::wrap_commit_hook(
          [this](ccf::kv::Version hook_version, const Nodes::Write& w) {
            on_nodes_global_commit(hook_version, w);
          }));

      // Service-endorsed certificate is passed to history as early as _local_
      // commit since a new node may become primary (and thus, e.g. generate
      // signatures) before the transaction that added it is _globally_
      // committed (see https://github.com/microsoft/CCF/issues/4063). It is OK
      // if this transaction is rolled back as the node will no longer be part
      // of the service.
      network.tables->set_map_hook(
        network.node_endorsed_certificates.get_name(),
        NodeEndorsedCertificates::wrap_map_hook(
          [this](
            ccf::kv::Version hook_version,
            const NodeEndorsedCertificates::Write& w) {
            return on_node_endorsed_certificates_local_commit(hook_version, w);
          }));

      network.tables->set_global_hook(
        network.node_endorsed_certificates.get_name(),
        NodeEndorsedCertificates::wrap_commit_hook(
          [this](
            ccf::kv::Version hook_version,
            const NodeEndorsedCertificates::Write& w) {
            on_node_endorsed_certificates_global_commit(hook_version, w);
          }));

      network.tables->set_global_hook(
        network.service.get_name(),
        Service::wrap_commit_hook(
          [this](ccf::kv::Version hook_version, const Service::Write& w) {
            on_service_global_commit(hook_version, w);
          }));

      network.tables->set_global_hook(
        network.pq_identity_rollout.get_name(),
        PqIdentityRolloutTable::wrap_commit_hook(
          [this](
            ccf::kv::Version hook_version,
            const PqIdentityRolloutTable::Write& w) {
            on_pq_identity_rollout_global_commit(hook_version, w);
          }));
    }

    void post_internal_node_request(
      const std::string& path, const nlohmann::json& body)
    {
      if (node_client == nullptr)
      {
        return;
      }
      const auto body_str = body.dump();
      ::http::Request request(
        std::format(
          "/{}/{}", ccf::get_actor_prefix(ccf::ActorsType::nodes), path),
        HTTP_POST);
      request.set_header(
        http::headers::CONTENT_TYPE, http::headervalues::contenttype::JSON);
      request.set_header(
        http::headers::CONTENT_LENGTH, std::format("{}", body_str.size()));
      request.set_body(body_str);
      node_client->make_request(request);
    }

    void send_pq_ack(const std::optional<NodeId>& target_primary)
    {
      if (is_primary())
      {
        ccf::tasks::add_task(ccf::tasks::make_basic_task([this]() {
          post_internal_node_request(
            "network/pq_identity/ack", nlohmann::json::object());
        }));
      }
      else if (target_primary.has_value() && n2n_channels != nullptr)
      {
        std::vector<uint8_t> payload = {
          static_cast<uint8_t>(IdentityMsg::key_ack)};
        n2n_channels->send_authenticated(
          *target_primary,
          identity_msg,
          std::span<const uint8_t>{},
          payload);
      }
    }

    void handle_identity_tls_message(
      const NodeId& from, const uint8_t* data, size_t size)
    {
      if (size < 1)
      {
        return;
      }
      const auto msg_type = static_cast<IdentityMsg>(data[0]);
      const auto payload = std::span<const uint8_t>(data + 1, size - 1);

      auto ro_tx = network.tables->create_read_only_tx();
      const auto sender_info = ro_tx.ro(network.nodes)->get(from);
      const auto self_info = ro_tx.ro(network.nodes)->get(self);
      const auto rollout = ro_tx.ro(network.pq_identity_rollout)->get();
      if (
        !sender_info.has_value() ||
        sender_info->status != NodeStatus::TRUSTED ||
        !self_info.has_value() || self_info->status != NodeStatus::TRUSTED ||
        !rollout.has_value() ||
        rollout->state != PqIdentityRolloutState::Distributing ||
        !rollout->candidate_public_key_der.has_value())
      {
        return;
      }

      if (msg_type == IdentityMsg::key_transfer)
      {
        auto kp =
          ccf::crypto::make_mldsa_key_pair(payload, rollout->parameter_set);
        if (kp->public_key_der() != *rollout->candidate_public_key_der)
        {
          LOG_FAIL_FMT(
            "Received candidate ML-DSA key from {} that does not match "
            "committed public key",
            from);
          return;
        }
        {
          std::lock_guard<ds::Mutex> pq_guard(pq_rollout_lock);
          candidate_pq_kp = std::move(kp);
        }
        send_pq_ack(get_primary());
      }
      else if (msg_type == IdentityMsg::key_ack && is_primary())
      {
        ccf::tasks::add_task(ccf::tasks::make_basic_task([this, from]() {
          post_internal_node_request(
            "network/pq_identity/ack", nlohmann::json{{"node_id", from}});
        }));
      }
    }

    void on_pq_identity_rollout_global_commit(
      ccf::kv::Version /*hook_version*/, const PqIdentityRolloutTable::Write& w)
    {
      if (!w.has_value())
      {
        std::lock_guard<ds::Mutex> pq_guard(pq_rollout_lock);
        candidate_pq_kp.reset();
        return;
      }

      const auto& rollout = *w;
      if (rollout.state == PqIdentityRolloutState::Aborted)
      {
        std::lock_guard<ds::Mutex> pq_guard(pq_rollout_lock);
        candidate_pq_kp.reset();
        return;
      }

      if (rollout.state == PqIdentityRolloutState::Pending && is_primary())
      {
        ccf::crypto::MLDSAKeyPairPtr kp;
        {
          std::lock_guard<ds::Mutex> pq_guard(pq_rollout_lock);
          if (candidate_pq_kp == nullptr)
          {
            candidate_pq_kp =
              ccf::crypto::make_mldsa_key_pair(rollout.parameter_set);
          }
          kp = candidate_pq_kp;
        }
        const auto pubk_der = kp->public_key_der();
        ccf::tasks::add_task(ccf::tasks::make_basic_task([this, pubk_der]() {
          post_internal_node_request(
            "network/pq_identity/commit_candidate",
            nlohmann::json{{"public_key_der", pubk_der}});
        }));
        return;
      }

      if (rollout.state == PqIdentityRolloutState::Distributing)
      {
        ccf::crypto::MLDSAKeyPairPtr kp;
        {
          std::lock_guard<ds::Mutex> pq_guard(pq_rollout_lock);
          kp = candidate_pq_kp;
        }
        if (
          kp == nullptr || !rollout.candidate_public_key_der.has_value() ||
          kp->public_key_der() != *rollout.candidate_public_key_der)
        {
          return;
        }

        if (!rollout.acknowledgements.contains(self))
        {
          send_pq_ack(get_primary());
        }

        if (is_primary())
        {
          auto ro_tx = network.tables->create_read_only_tx();
          const auto trusted_nodes =
            InternalTablesAccess::get_trusted_nodes(ro_tx);

          if (
            rollout.acknowledgements.contains(self) &&
            rollout.acknowledgements.size() * 2 > trusted_nodes.size())
          {
            ccf::tasks::add_task(ccf::tasks::make_basic_task([this]() {
              post_internal_node_request(
                "network/pq_identity/activate", nlohmann::json::object());
            }));
            return;
          }

          auto priv_der = kp->private_key_der();
          std::vector<uint8_t> frame;
          frame.reserve(1 + priv_der.size());
          frame.push_back(static_cast<uint8_t>(IdentityMsg::key_transfer));
          frame.insert(frame.end(), priv_der.begin(), priv_der.end());
          OPENSSL_cleanse(priv_der.data(), priv_der.size());

          for (const auto& [peer_id, peer_info] : trusted_nodes)
          {
            if (
              peer_id == self || rollout.acknowledgements.contains(peer_id) ||
              n2n_channels == nullptr)
            {
              continue;
            }
            const auto peer_pubk_der =
              ccf::crypto::make_verifier(peer_info.cert)->public_key_der();
            pal::PlatformAttestationMeasurement measurement;
            const auto quote_res = verify_quote(
              ro_tx,
              peer_info.quote_info,
              peer_pubk_der,
              measurement,
              peer_info.code_transparent_statement,
              network_identity_subsystem);
            if (quote_res != QuoteVerificationResult::VERIFIED)
            {
              LOG_INFO_FMT(
                "Skipping ML-DSA key transfer to {}: quote verification failed",
                peer_id);
              continue;
            }
            n2n_channels->send_authenticated(
              peer_id, identity_msg, std::span<const uint8_t>{}, frame);
          }
          OPENSSL_cleanse(frame.data(), frame.size());
        }
        return;
      }

      if (rollout.state == PqIdentityRolloutState::Active)
      {
        ccf::crypto::MLDSAKeyPairPtr kp;
        {
          std::lock_guard<ds::Mutex> pq_guard(pq_rollout_lock);
          kp = std::move(candidate_pq_kp);
        }
        if (kp != nullptr)
        {
          network.identity->pq_priv_key = kp->private_key_pem();
          if (history != nullptr)
          {
            history->set_pq_service_signing_identity(kp);
          }
          if (network_identity_subsystem != nullptr)
          {
            network_identity_subsystem->on_live_pq_identity_activated();
          }
        }
      }
    }

    ccf::kv::Version get_last_recovered_signed_idx() override
    {
      // On recovery, only one node recovers the public ledger and is thus
      // aware of the version at which the new ledger secret is applicable
      // from. If the primary changes while the network is public-only, the
      // new primary should also know at which version the new ledger secret
      // is applicable from.
      std::lock_guard<ds::Mutex> guard(lock);
      return last_recovered_signed_idx;
    }

    void setup_recovery_hook()
    {
      network.tables->set_map_hook(
        network.encrypted_ledger_secrets.get_name(),
        EncryptedLedgerSecretsInfo::wrap_map_hook(
          [this](
            ccf::kv::Version version,
            const EncryptedLedgerSecretsInfo::Write& w)
            -> ccf::kv::ConsensusHookPtr {
            auto encrypted_ledger_secret_info = w;
            if (!encrypted_ledger_secret_info.has_value())
            {
              throw std::logic_error(std::format(
                "Unexpected removal from {} table",
                network.encrypted_ledger_secrets.get_name()));
            }

            // If the version of the next ledger secret is not set, deduce it
            // from the hook version (i.e. ledger rekey)
            if (!encrypted_ledger_secret_info->next_version.has_value())
            {
              encrypted_ledger_secret_info->next_version = version + 1;
            }

            if (encrypted_ledger_secret_info->previous_ledger_secret
                  .has_value())
            {
              LOG_DEBUG_FMT(
                "Recovering encrypted ledger secret valid at seqno {}",
                encrypted_ledger_secret_info->previous_ledger_secret->version);
            }

            {
              std::lock_guard<ds::Mutex> guard(recovery_secrets_lock);
              recovered_encrypted_ledger_secrets.emplace_back(
                std::move(encrypted_ledger_secret_info.value()));
            }

            return {nullptr};
          }));
    }

    void reset_recovery_hook()
    {
      network.tables->unset_map_hook(
        network.encrypted_ledger_secrets.get_name());
    }

    void setup_n2n_channels(
      const std::optional<ccf::crypto::Pem>& endorsed_node_certificate_ =
        std::nullopt)
    {
      // If the endorsed node certificate is available at the time the
      // consensus/node-to-node channels are initialised, use it (i.e. join).
      // Otherwise, specify it later, on endorsed certificate table hook (i.e.
      // start or recover).
      n2n_channels->initialize(
        self, network.identity->cert, node_sign_kp, endorsed_node_certificate_);
    }

    void setup_history()
    {
      if (history)
      {
        throw std::logic_error("History already initialised");
      }

      history = std::make_shared<MerkleTxHistory>(
        *network.tables,
        self,
        *node_sign_kp,
        sig_tx_interval,
        sig_ms_interval,
        false /* start timed signatures after first tx */);
      network.tables->set_history(history);
    }

    void setup_encryptor()
    {
      if (encryptor)
      {
        throw std::logic_error("Encryptor already initialised");
      }

      encryptor = make_encryptor();
      network.tables->set_encryptor(encryptor);
    }

    void setup_consensus(
      bool public_only = false,
      const std::optional<ccf::crypto::Pem>& endorsed_node_certificate_ =
        std::nullopt)
    {
      setup_n2n_channels(endorsed_node_certificate_);

      auto shared_state = std::make_shared<aft::State>(self);

      node_client = std::make_shared<HTTPNodeClient>(rpc_map, [this]() {
        std::lock_guard<ds::Mutex> guard(node_certificates_lock);
        return endorsed_node_cert.value_or(self_signed_node_cert);
      });

      auto retired_node_cleanup =
        std::make_shared<RetiredNodeCleanup>(node_client);

      auto cft = std::make_shared<CftType>(
        consensus_config,
        std::make_unique<aft::Adaptor<ccf::kv::Store>>(network.tables),
        std::make_unique<::consensus::LedgerEnclave>(ledger_subsystem),
        n2n_channels,
        shared_state,
        [retired_node_cleanup]() { retired_node_cleanup->cleanup(); },
        commit_callbacks,
        public_only);
      cft->register_periodic_tasks(
        ccf::tasks::get_main_job_board(),
        std::chrono::milliseconds(config.tick_interval));
      consensus = std::move(cft);

      pending_node_cleanup = std::make_shared<PendingNodeCleanup>(
        node_client,
        consensus,
        std::chrono::milliseconds(config.pending_node_timeout));
      pending_node_cleanup->start();

      network.tables->set_consensus(consensus);
      network.tables->set_snapshotter(snapshotter);

      for (auto& [actor, frontend] : rpc_map->frontends())
      {
        frontend->set_consensus_and_history(consensus.get(), history.get());
      }

      // When a node is added, even locally, inform consensus so that it
      // can add a new active configuration.
      network.tables->set_map_hook(
        network.nodes.get_name(),
        Nodes::wrap_map_hook(
          [](ccf::kv::Version version, const Nodes::Write& w)
            -> ccf::kv::ConsensusHookPtr {
            return std::make_unique<ConfigurationChangeHook>(version, w);
          }));

      // Note: The Signatures hook and SerialisedMerkleTree hook are separate
      // because the signature and the Merkle tree are recorded in distinct
      // tables (for serialisation performance reasons). However here, they are
      // expected to always be called together and for the same version as they
      // are always written by each signature transaction.

      network.tables->set_map_hook(
        network.cose_signatures.get_name(),
        CoseSignatures::wrap_map_hook(
          [s = this->snapshotter](
            ccf::kv::Version version,
            const CoseSignatures::Write& w) -> ccf::kv::ConsensusHookPtr {
            const auto cose_signatures = extract_cose_signatures(w);
            assert(!cose_signatures.empty());
            s->record_cose_signatures(version, cose_signatures);
            return {nullptr};
          }));

      network.tables->set_map_hook(
        network.serialise_tree.get_name(),
        SerialisedMerkleTree::wrap_map_hook(
          [s = this->snapshotter](
            ccf::kv::Version version,
            const SerialisedMerkleTree::Write& w) -> ccf::kv::ConsensusHookPtr {
            assert(w.has_value());
            const auto& tree = w.value();
            s->record_serialised_tree(version, tree);
            return {nullptr};
          }));

      network.tables->set_map_hook(
        network.snapshot_evidence.get_name(),
        SnapshotEvidence::wrap_map_hook(
          [s = this->snapshotter](
            ccf::kv::Version version,
            const SnapshotEvidence::Write& w) -> ccf::kv::ConsensusHookPtr {
            assert(w.has_value());
            auto snapshot_evidence = w.value();
            s->record_snapshot_evidence_idx(version, snapshot_evidence);
            return {nullptr};
          }));

      network.tables->set_global_hook(
        network.snapshot_evidence.get_name(),
        SnapshotEvidence::wrap_commit_hook(
          [this](
            [[maybe_unused]] ccf::kv::Version version,
            const SnapshotEvidence::Write& w) {
            if (!w.has_value())
            {
              return;
            }

            auto snapshot_evidence = w.value();

            // If backup snapshot fetching is enabled and this node is a
            // backup, schedule a fetch task
            if (
              config.snapshots.backup_fetch.enabled && consensus != nullptr &&
              !consensus->is_primary())
            {
              ccf::tasks::Task task_to_schedule = nullptr;
              {
                std::lock_guard<ds::Mutex> guard(
                  backup_snapshot_fetch_task_lock);
                if (
                  backup_snapshot_fetch_task != nullptr &&
                  !backup_snapshot_fetch_task->is_cancelled())
                {
                  LOG_DEBUG_FMT(
                    "Backup snapshot fetch already in progress, skipping");
                }
                else
                {
                  LOG_INFO_FMT(
                    "Snapshot evidence detected on backup - scheduling "
                    "snapshot fetch from primary (since seqno: {})",
                    snapshot_evidence.version);
                  backup_snapshot_fetch_task =
                    std::make_shared<BackupSnapshotFetch>(
                      config.snapshots, snapshot_evidence.version, this);
                  task_to_schedule = backup_snapshot_fetch_task;
                }
              }

              if (task_to_schedule != nullptr)
              {
                ccf::tasks::add_task(std::move(task_to_schedule));
              }
            }
          }));

      // Keep the globally committed snapshot baseline in sync between primary
      // and backups for bounded snapshotting.
      network.tables->set_global_hook(
        Tables::SNAPSHOT_STATUS,
        SnapshotStatusValue::wrap_commit_hook(
          [s = this->snapshotter](
            ccf::kv::Version, const SnapshotStatusValue::Write& w) {
            assert(w.has_value());
            s->record_snapshot_status(w.value());
          }));

      if (signature_cache != nullptr)
      {
        signature_cache->register_hooks(*network.tables);
      }

      setup_basic_hooks();
    }

    void setup_snapshotter()
    {
      if (snapshotter)
      {
        throw std::logic_error("Snapshotter already initialised");
      }

      if (
        config.snapshots.min_tx_count < 2 &&
        std::chrono::microseconds(config.snapshots.time_interval).count() > 0)
      {
        LOG_INFO_FMT(
          "snapshots.min_tx_count is lower than 2 while "
          "snapshots.time_interval is set to {}. Time-based snapshots may "
          "continue to be generated without application writes due to the "
          "writes to snapshot evidence and its signature.",
          config.snapshots.time_interval.str);
      }

      snapshotter = std::make_shared<Snapshotter>(
        config.snapshots.directory,
        network.tables,
        config.snapshots.tx_count,
        config.snapshots.min_tx_count,
        config.snapshots.time_interval);
    }

    void read_ledger_entries(::consensus::Index from, ::consensus::Index to)
    {
      if (!ledger_subsystem->get_range(
            from, to, [this](::consensus::LedgerRangeResult&& result) {
              if (result.status == ::consensus::LedgerRangeStatus::NotFound)
              {
                recover_ledger_end();
              }
              else if (
                result.status == ::consensus::LedgerRangeStatus::TooLarge)
              {
                throw std::logic_error(std::format(
                  "Ledger entry at {} exceeds the ledger range read budget "
                  "(ledger.max_read_size)",
                  result.from));
              }
              else if (is_reading_public_ledger())
              {
                recover_public_ledger_entries(result.entries);
              }
              else if (is_reading_private_ledger())
              {
                recover_private_ledger_entries(result.entries);
              }
              else
              {
                auto [s, _, __] = state();
                LOG_FAIL_FMT(
                  "Cannot recover ledger entry: Unexpected node state {}", s);
              }
            }))
      {
        throw std::logic_error("Ledger rejected recovery range read");
      }
    }

    void truncate_ledger(::consensus::Index idx, bool recovery_mode = false)
    {
      if (!ledger_subsystem->truncate(idx, recovery_mode))
      {
        throw std::logic_error("Ledger rejected recovery truncation");
      }
    }

  public:
    void set_n2n_message_limit(size_t message_limit)
    {
      n2n_channels->set_message_limit(message_limit);
    }

    void set_n2n_idle_timeout(std::chrono::milliseconds idle_timeout)
    {
      n2n_channels->set_idle_timeout(idle_timeout);
    }

    [[nodiscard]] const ccf::CCFConfig& get_node_config() const override
    {
      return config;
    }

    [[nodiscard]] const nlohmann::json& get_node_data() const override
    {
      return startup_inputs.node_data;
    }

    ccf::crypto::Pem get_network_cert() override
    {
      return network.identity->cert;
    }

    std::shared_ptr<ccf::kv::Store> get_store() override
    {
      return network.tables;
    }

    RecoveryDecisionProtocolSubsystem& get_recovery_decision_protocol() override
    {
      return recovery_decision_protocol;
    }

    void shuffle_sealed_shares(ccf::kv::Tx& tx) override
    {
      if (!is_part_of_network())
      {
        LOG_INFO_FMT(
          "Skipping shuffling of sealed shares during recovery as ledger "
          "secrets are not yet available");
        return;
      }
      auto latest_ledger_secret = network.ledger_secrets->get_latest(tx);
      sealing::shuffle_sealed_shares(tx, latest_ledger_secret.second);
    }
  };
}
