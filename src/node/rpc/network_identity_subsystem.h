// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/crypto/cose_verifier.h"
#include "ccf/crypto/sha256_hash.h"
#include "ccf/network_identity_interface.h"
#include "crypto/cose.h"
#include "ds/internal_logger.h"
#include "node/configuration.h"
#include "node/identity.h"
#include "node/rpc/network_identity_accessors.h"
#include "node/rpc/network_identity_chain_helpers.h"
#include "service/tables/identity_types.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <format>

namespace ccf
{
  class NetworkIdentitySubsystem : public NetworkIdentitySubsystemInterface
  {
  protected:
    std::shared_ptr<INodeStateAccessor> node_state_accessor;
    std::shared_ptr<IHistoricalStateAccessor> historical_state_accessor;
    const std::unique_ptr<NetworkIdentity>& network_identity;
    std::shared_ptr<TaskScheduler> scheduler;

    // Retry budget. Set once by start_with_config(); thereafter only
    // read by the scheduler thread. Happens-before from the writing
    // thread is established by the task scheduler when fetch_first()
    // is submitted.
    size_t max_attempts{CCFConfig::IdentityHistoryFetch{}.max_attempts};
    int64_t retry_interval_ms{static_cast<int64_t>(
      CCFConfig::IdentityHistoryFetch{}.retry_interval.count_ms())};
    // Single-shot guard: start_with_config() must be called exactly
    // once over the lifetime of the subsystem.
    bool started{false};

    struct Chain
    {
      std::map<SeqNo, CoseEndorsement> links;
      std::optional<CoseEndorsement> self;
      std::optional<SeqNo> next;

      [[nodiscard]] SeqNo oldest(SeqNo current) const
      {
        return links.empty() ? current : links.begin()->first;
      }
    };

    Chain classical;
    Chain pq;
    std::map<SeqNo, ccf::crypto::ECPublicKeyPtr> trusted_keys;
    std::optional<TxID> current_service_from;
    // Atomic: written by the scheduler thread when fetching settles,
    // read by RPC threads on every reader call.
    std::atomic<FetchStatus> fetch_status{FetchStatus::Retry};
    size_t fetch_attempts{0};
    std::optional<std::vector<uint8_t>> current_pq_key_der;
    std::optional<SeqNo> historical_activation;
    // Bootstrap state is immutable once published. A classical-only prefix
    // can subsequently gain one committed PQ key, but never a predecessor.
    std::atomic<std::shared_ptr<const TrustedKeysPQ>> pq_trusted_keys;
    std::atomic<bool> pq_fetch_pending{false};

  public:
    NetworkIdentitySubsystem(
      std::shared_ptr<INodeStateAccessor> node_state_accessor_,
      std::shared_ptr<IHistoricalStateAccessor> historical_state_accessor_,
      const std::unique_ptr<NetworkIdentity>& network_identity_,
      std::shared_ptr<TaskScheduler> scheduler_) :
      node_state_accessor(std::move(node_state_accessor_)),
      historical_state_accessor(std::move(historical_state_accessor_)),
      network_identity(network_identity_),
      scheduler(std::move(scheduler_))
    {
      // Note: bootstrap does not start until start_with_config() is
      // called. Until then the subsystem stays in Retry and readers
      // throw IdentityHistoryNotFetched.
    }

    // Apply the retry-budget configuration and kick off the initial
    // bootstrap. Must be called exactly once over the subsystem's
    // lifetime; subsequent calls throw std::logic_error. The default
    // argument uses the default-constructed config.
    void start_with_config(const CCFConfig::IdentityHistoryFetch& config = {})
    {
      if (started)
      {
        throw std::logic_error(
          "NetworkIdentitySubsystem::start_with_config called more than "
          "once");
      }
      started = true;
      max_attempts = config.max_attempts;
      retry_interval_ms =
        static_cast<int64_t>(config.retry_interval.count_ms());
      fetch_first();
    }

    // The service commit hook holds the store lock. Defer the KV read even
    // on joiners, which can already hold the key before replay reaches it.
    void on_pq_service_commit()
    {
      if (pq_trusted_keys.load() == nullptr && !pq_fetch_pending.exchange(true))
      {
        scheduler->add_delayed_task(
          [this]() { fetch_activation(); }, std::chrono::milliseconds(0));
      }
    }

    [[nodiscard]] FetchStatus endorsements_fetching_status() const override
    {
      return fetch_status.load();
    }

    const std::unique_ptr<NetworkIdentity>& get() override
    {
      return network_identity;
    }

    [[nodiscard]] std::optional<CoseEndorsementsChain>
    get_cose_endorsements_chain(ccf::SeqNo seqno) const override
    {
      check_fetched(
        std::format("COSE endorsements chain requested for seqno {}", seqno));
      // Settled, so unchanged since the check
      const auto status = fetch_status.load();

      if (!current_service_from.has_value())
      {
        LOG_FAIL_FMT(
          "Unset current_service_from when fetching endorsements chain");
        return std::nullopt;
      }

      // In Partial we cannot tell whether seqnos below the validated
      // suffix were ever endorsed; signal absence via nullopt.
      if (
        status == FetchStatus::Partial && seqno < current_service_from->seqno &&
        seqno < classical.oldest(current_service_from->seqno))
      {
        return std::nullopt;
      }

      if (classical.links.empty() || seqno >= current_service_from->seqno)
      {
        return CoseEndorsementsChain{};
      }

      auto it = classical.links.upper_bound(seqno);
      if (it == classical.links.begin())
      {
        LOG_INFO_FMT(
          "No endorsements found for seqno {}, earliest endorsed is {}",
          seqno,
          classical.oldest(current_service_from->seqno));
        return CoseEndorsementsChain{};
      }

      CoseEndorsementsChain result;
      for (--it; it != classical.links.end(); ++it)
      {
        result.push_back(it->second.endorsement);
      }
      std::ranges::reverse(result);
      return result;
    }

    [[nodiscard]] ccf::crypto::ECPublicKeyPtr get_trusted_identity_for(
      ccf::SeqNo seqno) const override
    {
      check_fetched(std::format("Trusted key requested for seqno {}", seqno));
      if (trusted_keys.empty())
      {
        throw std::logic_error(std::format(
          "No trusted keys fetched when requested one for seqno {}", seqno));
      }
      auto it = trusted_keys.upper_bound(seqno);
      if (it == trusted_keys.begin())
      {
        // The earliest known trusted seqno is greater than the requested one.
        return nullptr;
      }
      const auto& [key_seqno, key_ptr] = *(--it);
      if (key_seqno > seqno)
      {
        throw std::logic_error(std::format(
          "Resolved trusted key for {} with wrong starting seqno {}",
          seqno,
          key_seqno));
      }
      return key_ptr;
    }

    [[nodiscard]] TrustedKeys get_trusted_keys() const override
    {
      check_fetched("Trusted keys requested");
      return trusted_keys;
    }

    [[nodiscard]] std::optional<CoseEndorsementsChain>
    get_cose_endorsements_chain_pq(ccf::SeqNo seqno) const override
    {
      check_fetched(std::format(
        "PQ COSE endorsements chain requested for seqno {}", seqno));

      const auto keys = trusted_pq_keys();
      if (
        keys == nullptr || !current_service_from.has_value() ||
        seqno < keys->begin()->first)
      {
        return std::nullopt;
      }

      if (seqno >= current_service_from->seqno)
      {
        return CoseEndorsementsChain{};
      }

      // Earlier seqnos are covered from the service which introduced the PQ
      // identity, or in Partial from the earliest fetched PQ endorsement
      auto it = pq.links.upper_bound(seqno);
      if (it == pq.links.begin())
      {
        return std::nullopt;
      }

      CoseEndorsementsChain result;
      for (--it; it != pq.links.end(); ++it)
      {
        result.push_back(it->second.endorsement);
      }
      std::ranges::reverse(result);
      return result;
    }

    [[nodiscard]] ccf::crypto::MLDSAPublicKeyPtr get_trusted_identity_for_pq(
      ccf::SeqNo seqno) const override
    {
      check_fetched(
        std::format("Trusted PQ key requested for seqno {}", seqno));

      const auto keys = trusted_pq_keys();
      if (keys == nullptr)
      {
        return nullptr;
      }
      auto it = keys->upper_bound(seqno);
      if (it == keys->begin())
      {
        return nullptr;
      }
      return std::prev(it)->second;
    }

    [[nodiscard]] TrustedKeysPQ get_trusted_keys_pq() const override
    {
      check_fetched("Trusted PQ keys requested");
      const auto keys = trusted_pq_keys();
      return keys != nullptr ? *keys : TrustedKeysPQ{};
    }

  protected:
    std::shared_ptr<const TrustedKeysPQ> trusted_pq_keys() const
    {
      const auto pending = pq_fetch_pending.load();
      auto keys = pq_trusted_keys.load();
      if (pending && keys == nullptr)
      {
        throw IdentityHistoryNotFetched("PQ key activation is in progress");
      }
      return keys;
    }

    void fetch_activation()
    {
      // Bootstrap may have read a classical-only prefix just before the
      // commit. Wait for it to settle before reading its service epoch.
      const auto status = fetch_status.load();
      if (status == FetchStatus::Failed || pq_trusted_keys.load() != nullptr)
      {
        pq_fetch_pending.store(false);
        return;
      }
      if (status != FetchStatus::Retry)
      {
        try
        {
          const auto current =
            node_state_accessor->get_current_service_identity();
          if (current.create_txid.has_value())
          {
            publish_activation(current);
            pq_fetch_pending.store(false);
            return;
          }
        }
        catch (const std::exception& e)
        {
          fail_pq_fetching(e.what());
        }
      }
      scheduler->add_delayed_task(
        [this]() { fetch_activation(); },
        std::chrono::milliseconds(retry_interval_ms));
    }

    void publish_activation(const CurrentServiceIdentity& current)
    {
      if (
        !current_service_from.has_value() ||
        current.create_txid != current_service_from ||
        !current.pq_endorsement.has_value() ||
        !current.pq_activation.has_value())
      {
        throw std::logic_error("Invalid PQ activation for the current service");
      }
      const auto key = network_identity->get_pq_key_pair();
      if (key == nullptr)
      {
        throw std::logic_error("No key for committed PQ activation");
      }
      const auto der = key->public_key_der();
      validate_self_endorsement(
        *current.pq_endorsement, *current_service_from, der, key_digest);
      auto keys = std::make_shared<TrustedKeysPQ>();
      keys->emplace(*current.pq_activation, crypto::make_mldsa_public_key(der));
      pq_trusted_keys.store(keys);
    }

    void check_fetched(const std::string& request) const
    {
      const auto status = fetch_status.load();
      if (status != FetchStatus::Done && status != FetchStatus::Partial)
      {
        throw IdentityHistoryNotFetched(std::format(
          "{} but identity history fetching has not been completed yet",
          request));
      }
    }

    // Returns true if a retry was scheduled. Returns false if the
    // budget is exhausted.
    [[nodiscard]] bool schedule_retry(std::function<void()> fn)
    {
      ++fetch_attempts;
      if (fetch_attempts >= max_attempts)
      {
        return false;
      }
      scheduler->add_delayed_task(
        std::move(fn), std::chrono::milliseconds(retry_interval_ms));
      return true;
    }

    [[noreturn]] void fail_fetching(const std::string& err = "")
    {
      if (!err.empty())
      {
        LOG_FAIL_FMT("Failed fetching network identity: {}", err);
      }
      fetch_status.store(FetchStatus::Failed);

      // The caller may want to re-capture this, but by default it is
      // supposed to fail the node startup early. The endorsement chain
      // is essential for the node to produce receipts for past epochs,
      // which is a must-have functionality.
      throw std::runtime_error("Failed fetching network identity: " + err);
    }

    void complete_fetching(FetchStatus target_status)
    {
      if (!current_service_from.has_value())
      {
        // Invariant: every complete_fetching call site is downstream of
        // current_service_from being set. Reaching this branch means a
        // caller violated that contract.
        fail_fetching("Unset current_service_from when completing fetching");
      }

      try
      {
        trusted_keys = build_trusted_key_chain<ccf::crypto::ECPublicKeyPtr>(
          IdentityType::CLASSICAL,
          classical.links,
          classical.self,
          network_identity->get_key_pair()->public_key_der(),
          *current_service_from,
          [](const std::vector<uint8_t>& der) {
            return ccf::crypto::make_ec_public_key(der);
          });
      }
      catch (const std::exception& e)
      {
        fail_fetching(e.what());
      }

      if (current_pq_key_der.has_value())
      {
        try
        {
          auto keys = build_trusted_key_chain<ccf::crypto::MLDSAPublicKeyPtr>(
            IdentityType::PQ,
            pq.links,
            pq.self,
            current_pq_key_der.value(),
            *current_service_from,
            [](const std::vector<uint8_t>& der) {
              return ccf::crypto::make_mldsa_public_key(der);
            },
            historical_activation);
          pq_trusted_keys.store(
            std::make_shared<const TrustedKeysPQ>(std::move(keys)));
        }
        catch (const std::exception& e)
        {
          fail_pq_fetching(e.what());
        }
      }

      log_status(target_status);
      fetch_status.store(target_status);
    }

    [[noreturn]] void fail_pq_fetching(const std::string& err)
    {
      fail_fetching(std::format("PQ endorsements chain: {}", err));
    }

    // A join response can already carry the key while replay is still
    // before the transaction that first published it.
    void start_pq_chain(const CoseEndorsement& endorsement)
    {
      const auto pq_key = network_identity->get_pq_key_pair();
      if (pq_key == nullptr)
      {
        fail_pq_fetching(
          "a PQ endorsement was written, but the network identity of this "
          "node has no PQ key");
      }

      const auto& current_pq_key =
        current_pq_key_der.emplace(pq_key->public_key_der());
      if (endorsement.endorsing_key != current_pq_key)
      {
        fail_pq_fetching(std::format(
          "the PQ endorsement written when the current service opened is "
          "signed by public key {}, which is not the current PQ service "
          "public key {}",
          key_for_error(IdentityType::PQ, endorsement.endorsing_key),
          key_for_error(IdentityType::PQ, current_pq_key)));
      }
    }

    // A pair written in one transaction must describe the same recovery.
    // Its two previous writes need not be in the same transaction.
    void validate_pair(
      const CoseEndorsement& ec, const CoseEndorsement& endorsement)
    {
      if (!endorsement.previous_version.has_value())
      {
        return;
      }
      if (
        endorsement.endorsement_epoch_begin != ec.endorsement_epoch_begin ||
        endorsement.endorsement_epoch_end != ec.endorsement_epoch_end ||
        !endorsement.endorsement_epoch_end.has_value() ||
        !ec.previous_version.has_value() ||
        endorsement.previous_version < ec.previous_version)
      {
        fail_pq_fetching(std::format(
          "endorsement for {} - {} with previous version {} does not match "
          "the classical endorsement for {} - {} with previous version {} "
          "written with it",
          endorsement.endorsement_epoch_begin.to_str(),
          format_epoch(endorsement.endorsement_epoch_end),
          format_previous_version(endorsement.previous_version),
          ec.endorsement_epoch_begin.to_str(),
          format_epoch(ec.endorsement_epoch_end),
          format_previous_version(ec.previous_version)));
      }

      std::optional<std::vector<uint8_t>> previous_root;
      std::optional<std::vector<uint8_t>> classical_previous_root;
      try
      {
        previous_root = ccf::crypto::extract_cose_endorsement_previous_root(
          endorsement.endorsement);
        classical_previous_root =
          ccf::crypto::extract_cose_endorsement_previous_root(ec.endorsement);
      }
      catch (const std::exception& e)
      {
        fail_pq_fetching(e.what());
      }
      if (!previous_root.has_value())
      {
        fail_pq_fetching(std::format(
          "endorsement for {} - {} is not signed over a previous ledger root",
          endorsement.endorsement_epoch_begin.to_str(),
          format_epoch(endorsement.endorsement_epoch_end)));
      }
      if (previous_root != classical_previous_root)
      {
        fail_pq_fetching(std::format(
          "endorsement for {} - {} is signed over another previous ledger "
          "root than the classical endorsement written with it",
          endorsement.endorsement_epoch_begin.to_str(),
          format_epoch(endorsement.endorsement_epoch_end)));
      }

      if (endorsement.previous_version != ec.previous_version)
      {
        const auto version = endorsement.previous_version.value();
        if (
          version < endorsement.endorsement_epoch_begin.seqno ||
          version > endorsement.endorsement_epoch_end->seqno)
        {
          fail_pq_fetching("PQ activation is outside its service epoch");
        }
        historical_activation = version;
      }
    }

    static void log_status(FetchStatus status)
    {
      LOG_INFO_FMT(
        "Network identity fetching settled at {}", ccf::to_string(status));
    }

    void fetch_first()
    {
      // Pre-bootstrap waits are unbounded: KV reads can legitimately
      // block for arbitrary durations (e.g. waiting for service open
      // during recovery). The budget only applies to historical reads
      // in fetch_next.
      if (!node_state_accessor->is_part_of_network())
      {
        LOG_INFO_FMT(
          "Retry fetching network identity as node is not part of the network "
          "yet");
        scheduler->add_delayed_task(
          [this]() { this->fetch_first(); },
          std::chrono::milliseconds(retry_interval_ms));
        return;
      }

      CurrentServiceIdentity current;
      try
      {
        current = node_state_accessor->get_current_service_identity();
      }
      catch (const std::exception& e)
      {
        fail_fetching(e.what());
      }
      // A joiner can see a paired opening or a standalone activation before
      // the service hook selects the held keys for serving.
      const auto key_pair = network_identity->get_key_pair();
      if (
        !current.create_txid.has_value() || key_pair == nullptr ||
        (current.pq_endorsement.has_value() &&
         network_identity->awaiting_pq_activation()))
      {
        LOG_INFO_FMT(
          "Retrying network identity fetch: waiting for {}",
          !current.create_txid.has_value() ?
            "an open service with a committed identity" :
            (key_pair == nullptr ? "local service key activation" :
                                   "local PQ key activation"));
        scheduler->add_delayed_task(
          [this]() { this->fetch_first(); },
          std::chrono::milliseconds(retry_interval_ms));
        return;
      }

      const auto& endorsement = current.endorsement;
      if (!endorsement.has_value())
      {
        LOG_INFO_FMT(
          "Retrying fetching network identity as there is no previous "
          "service identity endorsement yet");
        scheduler->add_delayed_task(
          [this]() { this->fetch_first(); },
          std::chrono::milliseconds(retry_interval_ms));
        return;
      }

      // The topmost endorsement's endorsing key should match the current
      // network identity public key. During join from a stale snapshot, the
      // live KV may initially expose an older endorsement until ledger replay
      // catches up.
      const auto& current_pkey = key_pair->public_key_der();
      if (endorsement->endorsing_key != current_pkey)
      {
        // Unbounded retry (like the other pre-bootstrap waits above), logging
        // the mismatching keys for diagnosis while the local store catches up.
        LOG_INFO_FMT(
          "Retrying fetching network identity: topmost endorsement at {} is "
          "signed by public key {}, which differs from the expected current "
          "network identity public key {}",
          endorsement->endorsement_epoch_begin.to_str(),
          ccf::ds::to_hex(endorsement->endorsing_key),
          ccf::ds::to_hex(current_pkey));
        scheduler->add_delayed_task(
          [this]() { this->fetch_first(); },
          std::chrono::milliseconds(retry_interval_ms));
        return;
      }

      current_service_from = current.create_txid;
      advance(IdentityType::CLASSICAL, *endorsement);
      if (current.pq_activation.has_value())
      {
        try
        {
          publish_activation(current);
        }
        catch (const std::exception& e)
        {
          fail_pq_fetching(e.what());
        }
      }
      else if (current.pq_endorsement.has_value())
      {
        start_pq_chain(*current.pq_endorsement);
        advance(IdentityType::PQ, *current.pq_endorsement);
        validate_pair(*endorsement, *current.pq_endorsement);
      }
      fetch_next();
    }

    void advance(IdentityType type, const CoseEndorsement& endorsement)
    {
      auto& chain = type == IdentityType::PQ ? pq : classical;
      try
      {
        validate_fetched_endorsement(endorsement);
        const auto from = endorsement.endorsement_epoch_begin.seqno;
        if (!current_service_from.has_value())
        {
          throw std::logic_error(
            "Missing current service creation transaction");
        }
        const auto oldest = chain.oldest(current_service_from.value().seqno);
        if (
          chain.next.has_value() && endorsement.previous_version >= chain.next)
        {
          throw std::logic_error(
            "Previous endorsement must precede its successor");
        }
        chain.next = endorsement.previous_version;
        if (!chain.next.has_value())
        {
          if (from != oldest)
          {
            throw std::logic_error(std::format(
              "fetched self-endorsement at {} which has not been seen",
              endorsement.endorsement_epoch_begin.to_str()));
          }
          chain.self = endorsement;
          return;
        }
        // Skip double-sealed epochs. Final validation checks connectivity.
        if (has_ill_formed_epoch_range(endorsement))
        {
          return;
        }
        if (from >= oldest)
        {
          throw std::logic_error(
            std::format("Endorsement at {} does not precede {}", from, oldest));
        }
        chain.links.emplace(from, endorsement);
      }
      catch (const std::exception& e)
      {
        if (type == IdentityType::PQ)
        {
          fail_pq_fetching(e.what());
        }
        fail_fetching(e.what());
      }
    }

    static std::string format_previous_version(
      const std::optional<ccf::kv::Version>& previous_version)
    {
      return previous_version.has_value() ?
        std::to_string(previous_version.value()) :
        "null";
    }

    // ML-DSA public keys are several kilobytes, so they are identified by
    // their SHA-256
    static std::string key_digest(std::span<const uint8_t> key_der)
    {
      return std::format(
        "sha256:{}",
        ccf::crypto::Sha256Hash(key_der.data(), key_der.size()).hex_str());
    }

    static std::string key_for_log(
      IdentityType identity_type, const std::vector<uint8_t>& key_der)
    {
      return identity_type == IdentityType::PQ ? key_digest(key_der) :
                                                 ccf::ds::b64_from_raw(key_der);
    }

    static std::string key_for_error(
      IdentityType identity_type, std::span<const uint8_t> key_der)
    {
      return identity_type == IdentityType::PQ ? key_digest(key_der) :
                                                 ccf::ds::to_hex(key_der);
    }

    // Checks that the endorsements of a chain are connected up to the current
    // service, with valid signatures and linked keys, and returns the key
    // trusted from the start of each epoch. If fetching stopped at a
    // self-endorsement, checks that the oldest trusted key signed it.
    template <typename KeyPtr, typename MakeKey>
    static std::map<SeqNo, KeyPtr> build_trusted_key_chain(
      IdentityType identity_type,
      const std::map<SeqNo, CoseEndorsement>& chain,
      const std::optional<CoseEndorsement>& chain_self_endorsement,
      const std::vector<uint8_t>& current_pkey,
      const ccf::TxID& current_from,
      MakeKey make_key,
      std::optional<SeqNo> activation = std::nullopt)
    {
      if (!chain.empty())
      {
        auto next = chain.begin();
        auto prev = next++;
        while (next != chain.end())
        {
          verify_endorsements_connected(next->second, prev->second);
          ++prev;
          ++next;
        }
        validate_chain_front_connection(prev->second, current_from);
      }

      std::map<SeqNo, KeyPtr> keys;
      std::span<const uint8_t> previous_key_der{};
      // Key trusted for the oldest epoch, which the current service has if
      // no endorsement covers an older one
      std::vector<uint8_t> oldest_key = current_pkey;
      auto oldest_from = current_from;
      for (const auto& [seqno, endorsement] : chain)
      {
        std::vector<uint8_t> endorsed_key;
        try
        {
          endorsed_key = verify_cose_endorsement_signature(
            endorsement.endorsement, endorsement.endorsing_key);
        }
        catch (const std::logic_error&)
        {
          throw std::logic_error(std::format(
            "COSE endorsement chain integrity is violated, endorsement from "
            "{} to {} failed signature verification",
            endorsement.endorsement_epoch_begin.to_str(),
            format_epoch(endorsement.endorsement_epoch_end)));
        }

        if (previous_key_der.empty())
        {
          oldest_key = endorsed_key;
          oldest_from = endorsement.endorsement_epoch_begin;
        }

        // A standalone self-endorsement signs the whole service epoch, but
        // the key was only published partway through it.
        const auto trusted_from =
          keys.empty() ? activation.value_or(seqno) : seqno;
        LOG_INFO_FMT(
          "Adding trusted {} seq {} key {}",
          identity_type,
          trusted_from,
          key_for_log(identity_type, endorsed_key));
        keys.emplace(trusted_from, make_key(endorsed_key));

        if (
          !previous_key_der.empty() &&
          !std::ranges::equal(previous_key_der, endorsed_key))
        {
          throw std::logic_error(std::format(
            "Endorsement from {} to {} over public key {} doesn't chain with "
            "the previous endorsement with key {}",
            endorsement.endorsement_epoch_begin.to_str(),
            format_epoch(endorsement.endorsement_epoch_end),
            key_for_error(identity_type, endorsed_key),
            key_for_error(identity_type, previous_key_der)));
        }

        previous_key_der = endorsement.endorsing_key;
      }

      if (
        !previous_key_der.empty() &&
        !std::ranges::equal(previous_key_der, current_pkey))
      {
        throw std::logic_error(std::format(
          "Current service identity public key {} does not match the last "
          "endorsing key {}",
          key_for_error(identity_type, current_pkey),
          key_for_error(identity_type, previous_key_der)));
      }

      if (chain_self_endorsement.has_value())
      {
        validate_self_endorsement(
          chain_self_endorsement.value(),
          oldest_from,
          oldest_key,
          [identity_type](std::span<const uint8_t> key_der) {
            return key_for_error(identity_type, key_der);
          });
      }

      LOG_INFO_FMT(
        "Adding trusted {} seq {} key {}",
        identity_type,
        current_from.seqno,
        key_for_log(identity_type, current_pkey));
      keys.insert({current_from.seqno, make_key(current_pkey)});
      return keys;
    }

    void validate_write(SeqNo seq, const IdentityEndorsements& written)
    {
      if (classical.next != seq)
      {
        if (
          written.classical.has_value() || !written.pq.has_value() ||
          !is_self_endorsement(*written.pq))
        {
          fail_pq_fetching(std::format(
            "Expected a standalone PQ self-endorsement at {}", seq));
        }
        return;
      }
      if (!written.classical.has_value())
      {
        fail_fetching(std::format("Missing classical endorsement at {}", seq));
      }
      const auto& ec = *written.classical;
      if (pq.next == seq && !written.pq.has_value())
      {
        fail_pq_fetching(std::format(
          "no PQ endorsement was written with the classical endorsement "
          "for {} - {}",
          ec.endorsement_epoch_begin.to_str(),
          format_epoch(ec.endorsement_epoch_end)));
      }
      if (pq.next != seq && written.pq.has_value())
      {
        fail_pq_fetching(std::format(
          "a PQ endorsement was written with the classical endorsement for "
          "{} - {}, {}",
          ec.endorsement_epoch_begin.to_str(),
          format_epoch(ec.endorsement_epoch_end),
          pq.self.has_value() ?
            std::format(
              "which is older than the PQ self-endorsement at {}",
              pq.self->endorsement_epoch_begin.to_str()) :
            "but the current service has no PQ identity"));
      }
    }

    void fetch_next()
    {
      // Walk newest first, sharing a single read when the cursors coincide.
      while (const auto next = std::max(classical.next, pq.next))
      {
        const auto seq = *next;
        std::optional<IdentityEndorsements> written;
        try
        {
          written = historical_state_accessor->get_endorsements_at(seq);
        }
        catch (const std::exception& e)
        {
          fail_fetching(e.what());
        }

        if (!written.has_value())
        {
          if (schedule_retry([this]() { fetch_next(); }))
          {
            return;
          }
          LOG_FAIL_FMT(
            "Exhausted retry budget fetching endorsement at {}", seq);
          // Only stop the chains that need this unavailable transaction.
          if (classical.next == seq)
          {
            classical.next.reset();
          }
          if (pq.next == seq)
          {
            pq.next.reset();
          }
        }
        else
        {
          validate_write(seq, *written);
          if (written->classical.has_value())
          {
            advance(IdentityType::CLASSICAL, *written->classical);
          }
          if (written->pq.has_value())
          {
            advance(IdentityType::PQ, *written->pq);
          }
          if (written->classical.has_value() && written->pq.has_value())
          {
            validate_pair(*written->classical, *written->pq);
          }
        }
        fetch_attempts = 0;
      }
      const bool complete = classical.self.has_value() &&
        (!current_pq_key_der.has_value() || pq.self.has_value());
      complete_fetching(complete ? FetchStatus::Done : FetchStatus::Partial);
    }
  };
}
