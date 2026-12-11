// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/crypto/cose_key.h"
#include "ccf/crypto/cose_verifier.h"
#include "ccf/crypto/mldsa_key_pair.h"
#include "ccf/ds/locking.h"
#include "ccf/node/ledger_sign_mode.h"
#include "ccf/service/tables/nodes.h"
#include "ccf/service/tables/service.h"
#include "crypto/cose.h"
#include "crypto/openssl/ec_key_pair.h"
#include "crypto/openssl/hash.h"
#include "crypto/public_key.h"
#include "ds/internal_logger.h"
#include "endian.h"
#include "kv/kv_types.h"
#include "kv/store.h"
#include "node/cose_common.h"
#include "node/no_get_ledger_sign_mode.cpp" // NOLINT(bugprone-suspicious-include)
#include "node_signature_verify.h"
#include "service/tables/signatures.h"
#include "service/tables/signing_identities.h"
#include "tasks/basic_task.h"
#include "tasks/task_system.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <deque>
#include <format>
#include <map>
#include <memory>
#include <span>
#include <string.h>
#include <utility>
#include <vector>

#define HAVE_OPENSSL
#include <merklecpp/merklecpp.h>

namespace ccf
{
  enum class HashOp : uint8_t
  {
    APPEND,
    VERIFY,
    ROLLBACK,
    COMPACT
  };
  using enum HashOp;

#ifdef OVERRIDE_MAX_HISTORY_LEN
  constexpr int MAX_HISTORY_LEN = OVERRIDE_MAX_HISTORY_LEN;
#else
  constexpr int MAX_HISTORY_LEN = 0;
#endif

  static std::ostream& operator<<(std::ostream& os, HashOp flag)
  {
    switch (flag)
    {
      case APPEND:
      {
        os << "append";
        break;
      }

      case VERIFY:
      {
        os << "verify";
        break;
      }

      case ROLLBACK:
      {
        os << "rollback";
        break;
      }

      case COMPACT:
      {
        os << "compact";
        break;
      }
    }

    return os;
  }

  static inline void log_hash(const ccf::crypto::Sha256Hash& h, HashOp flag)
  {
    LOG_TRACE_FMT("History [{}] {}", std::to_underlying(flag), h);
  }

  // Use optimised CCF openssl_sha256 function to avoid performance regression
  // on OpenSSL 3.x
  static constexpr size_t sha256_byte_size = 32;

  static inline void sha256_history(
    const merkle::HashT<sha256_byte_size>& l,
    const merkle::HashT<sha256_byte_size>& r,
    merkle::HashT<sha256_byte_size>& out)

  {
    uint8_t block[sha256_byte_size * 2];
    memcpy(&block[0], l.bytes, sha256_byte_size);
    memcpy(&block[sha256_byte_size], r.bytes, sha256_byte_size);

    ccf::crypto::openssl_sha256(block, out.bytes);
  }

  using HistoryTree = merkle::TreeT<sha256_byte_size, ccf::sha256_history>;

  class Proof
  {
  private:
    HistoryTree::Hash root;
    std::shared_ptr<HistoryTree::Path> path = nullptr;

  public:
    Proof() = default;

    Proof(const std::vector<uint8_t>& v)
    {
      size_t position = 0;
      root.deserialise(v, position);
      path = std::make_shared<HistoryTree::Path>(v, position);
    }

    [[nodiscard]] const HistoryTree::Hash& get_root() const
    {
      return root;
    }

    std::shared_ptr<HistoryTree::Path> get_path()
    {
      return path;
    }

    Proof(HistoryTree* tree, uint64_t index) :
      root(tree->root()),
      path(tree->path(index))
    {}

    Proof(const Proof&) = delete;

    bool verify(HistoryTree* tree) const
    {
      if (path->max_index() > tree->max_index())
      {
        return false;
      }

      if (tree->max_index() == path->max_index())
      {
        return tree->root() == root && path->verify(root);
      }

      auto past_root = tree->past_root(path->max_index());
      return path->verify(*past_root);
    }

    [[nodiscard]] std::vector<uint8_t> to_v() const
    {
      std::vector<uint8_t> v;
      root.serialise(v);
      path->serialise(v);
      return v;
    }
  };

  // Encodes the inclusion proof carried by a COSE receipt, for the leaf with
  // these components and its path in a HistoryTree
  static inline std::vector<uint8_t> encode_merkle_proof(
    const ccf::crypto::Sha256Hash& write_set_digest,
    const std::string& commit_evidence,
    const ccf::crypto::Sha256Hash& claims_digest,
    const HistoryTree::Path& path)
  {
    cose::MerkleProof proof;
    proof.leaf.write_set_digest.assign(
      write_set_digest.h.begin(), write_set_digest.h.end());
    proof.leaf.commit_evidence = commit_evidence;
    proof.leaf.claims_digest.assign(
      claims_digest.h.begin(), claims_digest.h.end());
    for (const auto& element : path)
    {
      proof.path.emplace_back(
        element.direction == HistoryTree::Path::Direction::PATH_LEFT ? 1 : 0,
        std::vector<uint8_t>(
          element.hash.bytes, element.hash.bytes + element.hash.size()));
    }
    return cose::encode_merkle_proof(proof);
  }

  // The service signing identities published before each signature
  // transaction, which the primary must hold the private key of to sign it, as
  // backups require a signature by each of them. A signature transaction cannot
  // read the KV, so this records each write to the SigningIdentities table, fed
  // by a map hook and truncated on rollback. Then an identity published in a
  // live service, or the rollback of that write, changes the keys signatures
  // need at the right point in the ledger.
  //
  // Writers are serialised without a lock here: the map hook runs under the
  // SigningIdentities map lock, and the store does not commit transactions
  // while it rolls back. Readers see an immutable snapshot.
  class SigningIdState
  {
  public:
    // std::nullopt for an identity which does not deserialise
    using Published = std::map<IdentityType, std::optional<Identity>>;
    // The public key of each private key this node holds, by type
    using HeldKeys = std::map<IdentityType, std::vector<uint8_t>>;

  private:
    using Writes = std::vector<std::pair<ccf::kv::Version, Published>>;
    std::atomic<std::shared_ptr<const Writes>> writes =
      std::make_shared<const Writes>();

  public:
    void write(ccf::kv::Version version, const ccf::kv::untyped::Write& write)
    {
      // Untyped, as governance may write keys and values which do not
      // deserialise, and a throwing hook would fail the commit
      auto next =
        std::make_shared<Writes>(*writes.load(std::memory_order_acquire));
      auto published = next->empty() ? Published{} : next->back().second;
      for (const auto& [key, value] : write)
      {
        try
        {
          const auto identity_type =
            SigningIdentities::KeySerialiser::from_serialised(key);
          if (!value.has_value())
          {
            published.erase(identity_type);
            continue;
          }
          try
          {
            published[identity_type] =
              SigningIdentities::ValueSerialiser::from_serialised(
                value.value());
          }
          catch (const std::exception& e)
          {
            LOG_FAIL_FMT(
              "Malformed {} signing identity at {}: {}",
              identity_type,
              version,
              e.what());
            published[identity_type] = std::nullopt;
          }
        }
        catch (const std::exception& e)
        {
          LOG_FAIL_FMT("Unknown signing identity at {}: {}", version, e.what());
        }
      }
      next->emplace_back(version, std::move(published));
      writes.store(std::move(next), std::memory_order_release);
    }

    void rollback(ccf::kv::Version version)
    {
      const auto current = writes.load(std::memory_order_acquire);
      const auto it = std::ranges::find_if(
        *current, [version](const auto& w) { return w.first > version; });
      if (it != current->end())
      {
        writes.store(
          std::make_shared<const Writes>(current->begin(), it),
          std::memory_order_release);
      }
    }

    // The identities published before a signature transaction at version
    [[nodiscard]] Published published_before(ccf::kv::Version version) const
    {
      const auto current = writes.load(std::memory_order_acquire);
      const auto latest = std::ranges::find_if(
        current->rbegin(), current->rend(), [version](const auto& w) {
          return w.first < version;
        });
      return latest == current->rend() ? Published{} : latest->second;
    }

    // The published identities which no held key matches, so this node
    // cannot sign for. Matched by public key, as recovery replays the previous
    // service's identities before the create transaction publishes the new
    // ones.
    [[nodiscard]] static std::vector<IdentityType> unheld(
      const Published& published, const HeldKeys& held)
    {
      std::vector<IdentityType> missing;
      for (const auto& [identity_type, identity] : published)
      {
        const auto key = held.find(identity_type);
        bool matches = false;
        try
        {
          matches = identity.has_value() && key != held.end() &&
            is_same_key(identity.value(), key->second);
        }
        catch (const std::exception& e)
        {
          LOG_FAIL_FMT(
            "Unusable {} signing identity: {}", identity_type, e.what());
        }
        if (!matches)
        {
          missing.push_back(identity_type);
        }
      }
      return missing;
    }
  };

  inline SigningIdState::HeldKeys held_keys(
    ccf::crypto::ECKeyPair_OpenSSL& service_kp,
    const ccf::crypto::MLDSAKeyPairPtr& pq_service_kp)
  {
    SigningIdState::HeldKeys held{
      {IdentityType::CLASSICAL, service_kp.public_key_der()}};
    if (pq_service_kp != nullptr)
    {
      held.emplace(IdentityType::PQ, pq_service_kp->public_key_der());
    }
    return held;
  }

  template <class T>
  class MerkleTreeHistoryPendingTx : public ccf::kv::PendingTx
  {
    ccf::TxID txid;
    ccf::kv::Store& store;
    ccf::kv::TxHistory& history;
    NodeId id;
    ccf::crypto::ECKeyPair& node_kp;
    ccf::crypto::ECKeyPair_OpenSSL& service_kp;
    ccf::crypto::MLDSAKeyPairPtr pq_service_kp;
    std::shared_ptr<const SigningIdState> signing_id_state;
    std::shared_ptr<const ccf::crypto::Pem> endorsed_cert;
    const ccf::COSESignaturesConfig& cose_signatures_config;
    const ccf::LedgerSignMode ledger_sign_mode;

  public:
    MerkleTreeHistoryPendingTx(
      ccf::TxID txid_,
      ccf::kv::Store& store_,
      ccf::kv::TxHistory& history_,
      NodeId id_,
      ccf::crypto::ECKeyPair& node_kp_,
      ccf::crypto::ECKeyPair_OpenSSL& service_kp_,
      ccf::crypto::MLDSAKeyPairPtr pq_service_kp_,
      std::shared_ptr<const SigningIdState> signing_id_state_,
      std::shared_ptr<const ccf::crypto::Pem> endorsed_cert_,
      const ccf::COSESignaturesConfig& cose_signatures_config_,
      ccf::LedgerSignMode ledger_sign_mode_) :
      txid(txid_),
      store(store_),
      history(history_),
      id(std::move(id_)),
      node_kp(node_kp_),
      service_kp(service_kp_),
      pq_service_kp(std::move(pq_service_kp_)),
      signing_id_state(std::move(signing_id_state_)),
      endorsed_cert(std::move(endorsed_cert_)),
      cose_signatures_config(cose_signatures_config_),
      ledger_sign_mode(ledger_sign_mode_)
    {}

    ccf::kv::PendingTxInfo call() override
    {
      // Every transaction before this one has run its map hooks by now, so
      // this sees exactly the identities published before it.
      const auto published = signing_id_state->published_before(txid.seqno);
      const auto unheld =
        SigningIdState::unheld(published, held_keys(service_kp, pq_service_kp));
      if (!unheld.empty())
      {
        // emit_signature() refuses to sign in this case, so only a write
        // between its check and here gets here. Backups reject this signature
        // for its missing signature, as they would one by the wrong key.
        LOG_FAIL_FMT(
          "Signing at {} without a key for the published {} service "
          "identity",
          txid.to_str(),
          unheld.front());
      }

      auto sig = store.create_reserved_tx(txid);
      ccf::crypto::Sha256Hash root = history.get_replicated_state_root();

      std::vector<uint8_t> root_hash{
        root.h.data(), root.h.data() + root.h.size()};

      if (ledger_sign_mode == ccf::LedgerSignMode::Dual)
      {
        auto* signatures =
          sig.template wo<ccf::Signatures>(ccf::Tables::SIGNATURES);
        auto primary_sig =
          node_kp.sign_hash(root_hash.data(), root_hash.size());

        PrimarySignature sig_value(
          id,
          txid.seqno,
          txid.view,
          root,
          {}, // Nonce is currently empty
          primary_sig,
          *endorsed_cert);

        signatures->put(sig_value);
      }

      auto* cose_signatures =
        sig.template wo<ccf::CoseSignatures>(ccf::Tables::COSE_SIGNATURES);

      const auto tx_id = txid.to_str();

      const auto time_since_epoch =
        std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count();

      const auto sign = [&](const auto& key) {
        return cose::sign_ledger(
          key,
          ccf::crypto::kid_from_key(key.public_key_der()),
          time_since_epoch,
          cose_signatures_config.issuer,
          cose_signatures_config.subject,
          tx_id,
          root_hash);
      };

      // CLASSICAL is signed even when unpublished, as backups fall back to
      // the service certificate
      cose_signatures->put(ccf::IdentityType::CLASSICAL, sign(service_kp));
      if (
        published.contains(ccf::IdentityType::PQ) &&
        !std::ranges::contains(unheld, ccf::IdentityType::PQ))
      {
        cose_signatures->put(ccf::IdentityType::PQ, sign(*pq_service_kp));
      }

      auto* serialised_tree = sig.template wo<ccf::SerialisedMerkleTree>(
        ccf::Tables::SERIALISED_MERKLE_TREE);
      serialised_tree->put(history.serialise_tree(txid.seqno - 1));

      return sig.commit_reserved();
    }
  };

  class MerkleTreeHistory
  {
    std::unique_ptr<HistoryTree> tree;

  public:
    MerkleTreeHistory(MerkleTreeHistory const&) = delete;

    MerkleTreeHistory(const std::vector<uint8_t>& serialised) :
      tree(std::make_unique<HistoryTree>(serialised))
    {}

    MerkleTreeHistory(ccf::crypto::Sha256Hash first_hash = {}) :
      tree(std::make_unique<HistoryTree>(merkle::Hash(first_hash.h)))
    {}

    ~MerkleTreeHistory() = default;

    void deserialise(const std::vector<uint8_t>& serialised)
    {
      tree = std::make_unique<HistoryTree>(serialised);
    }

    void append(const ccf::crypto::Sha256Hash& hash)
    {
      tree->insert(merkle::Hash(hash.h));
    }

    [[nodiscard]] ccf::crypto::Sha256Hash get_root() const
    {
      const merkle::Hash& root = tree->root();
      ccf::crypto::Sha256Hash result;
      std::copy(root.bytes, root.bytes + root.size(), result.h.begin());
      return result;
    }

    MerkleTreeHistory& operator=(const MerkleTreeHistory& rhs)
    {
      if (this != &rhs)
      {
        ccf::crypto::Sha256Hash root(rhs.get_root());
        tree = std::make_unique<HistoryTree>(merkle::Hash(root.h));
      }
      return *this;
    }

    void flush(uint64_t index)
    {
      LOG_TRACE_FMT("mt_flush_to index={}", index);
      tree->flush_to(index);
    }

    void retract(uint64_t index)
    {
      LOG_TRACE_FMT("mt_retract_to index={}", index);
      tree->retract_to(index);
    }

    Proof get_proof(uint64_t index)
    {
      if (index < begin_index())
      {
        throw std::logic_error(std::format(
          "Cannot produce proof for {}: index is older than first index {}, "
          "and has been flushed from memory",
          index,
          begin_index()));
      }
      if (index > end_index())
      {
        throw std::logic_error(std::format(
          "Cannot produce proof for {}: index is later than last index {}",
          index,
          end_index()));
      }
      return {tree.get(), index};
    }

    bool verify(const Proof& r)
    {
      return r.verify(tree.get());
    }

    std::vector<uint8_t> serialise()
    {
      LOG_TRACE_FMT("mt_serialize_size {}", tree->serialised_size());
      std::vector<uint8_t> output;
      tree->serialise(output);
      return output;
    }

    std::vector<uint8_t> serialise(size_t from, size_t to)
    {
      LOG_TRACE_FMT(
        "mt_serialize_size ({},{}) {}",
        from,
        to,
        tree->serialised_size(from, to));
      std::vector<uint8_t> output;
      tree->serialise(from, to, output);
      return output;
    }

    uint64_t begin_index()
    {
      return tree->min_index();
    }

    uint64_t end_index()
    {
      return tree->max_index();
    }

    bool in_range(uint64_t index)
    {
      return index >= begin_index() && index <= end_index();
    }

    ccf::crypto::Sha256Hash get_leaf(uint64_t index)
    {
      const merkle::Hash& leaf = tree->leaf(index);
      ccf::crypto::Sha256Hash result;
      std::copy(leaf.bytes, leaf.bytes + leaf.size(), result.h.begin());
      return result;
    }
  };

  template <class T>
  class HashedTxHistory : public ccf::kv::TxHistory
  {
    ccf::kv::Store& store;
    NodeId id;
    T replicated_state_tree;

    ccf::crypto::ECKeyPair& node_kp;

    struct CachedCOSEVerifier
    {
      ccf::Identity identity;
      ccf::crypto::COSEVerifierUniquePtr verifier;
    };

    std::map<ccf::IdentityType, CachedCOSEVerifier> cose_verifiers;

    ccf::tasks::Task emit_signature_periodic_task;
    size_t sig_tx_interval;
    size_t sig_ms_interval;

    // Set by start_signature_emit_timer(), once the node is part of the
    // network and may sign. Until then, try_emit_signature() does nothing,
    // so that a signature triggered by an unrelated request cannot precede
    // this node's certificate in the ledger (e.g. the create transaction at
    // the end of public recovery), which would make it unverifiable on replay.
    std::atomic<bool> signing_enabled = false;

    ccf::ds::Mutex state_lock;
    ccf::kv::Term term_of_last_version = 0;
    ccf::kv::Term term_of_next_version{};

    std::atomic<std::shared_ptr<const ccf::crypto::Pem>> endorsed_cert =
      nullptr;

    struct ServiceSigningIdentity
    {
      const std::shared_ptr<ccf::crypto::ECKeyPair_OpenSSL> service_kp;
      // nullptr for a service without an ML-DSA identity
      const ccf::crypto::MLDSAKeyPairPtr pq_service_kp;
      const ccf::COSESignaturesConfig cose_signatures_config;
      const ccf::LedgerSignMode ledger_sign_mode = ccf::LedgerSignMode::Dual;
    };

    std::optional<ServiceSigningIdentity> signing_identity = std::nullopt;

    // Shared with the map hook and pending signatures, which may outlive this
    const std::shared_ptr<SigningIdState> signing_id_state =
      std::make_shared<SigningIdState>();

  public:
    HashedTxHistory(
      ccf::kv::Store& store_,
      NodeId id_,
      ccf::crypto::ECKeyPair& node_kp_,
      size_t sig_tx_interval_ = 0,
      size_t sig_ms_interval_ = 0,
      bool signature_timer = false) :
      store(store_),
      id(std::move(id_)),
      node_kp(node_kp_),
      sig_tx_interval(sig_tx_interval_),
      sig_ms_interval(sig_ms_interval_)
    {
      store.set_map_hook(
        ccf::Tables::SIGNING_IDENTITIES,
        [signing_id_state = signing_id_state](
          ccf::kv::Version version,
          const ccf::kv::untyped::Write& write) -> ccf::kv::ConsensusHookPtr {
          signing_id_state->write(version, write);
          return nullptr;
        });

      if (signature_timer)
      {
        start_signature_emit_timer();
      }
    }

    void set_service_signing_identity(
      std::shared_ptr<ccf::crypto::ECKeyPair_OpenSSL> service_kp_,
      ccf::crypto::MLDSAKeyPairPtr pq_service_kp_,
      const ccf::COSESignaturesConfig& cose_signatures_config_) override
    {
      if (signing_identity.has_value())
      {
        throw std::logic_error(
          "Called set_service_signing_identity() multiple times");
      }

      const auto ledger_sign_mode_ = ccf::get_ledger_sign_mode();

      std::string pq_key_description = "none";
      if (pq_service_kp_ != nullptr)
      {
        pq_key_description =
          nlohmann::json(pq_service_kp_->get_parameter_set()).dump();
      }

      signing_identity.emplace(ServiceSigningIdentity{
        service_kp_,
        pq_service_kp_,
        cose_signatures_config_,
        ledger_sign_mode_});

      LOG_INFO_FMT(
        "Setting service signing identity to iss: {} sub: {}. Ledger "
        "signature mode: {}. ML-DSA key: {}",
        cose_signatures_config_.issuer,
        cose_signatures_config_.subject,
        nlohmann::json(ledger_sign_mode_).dump(),
        pq_key_description);
    }

    const ccf::COSESignaturesConfig& get_cose_signatures_config() override
    {
      if (!signing_identity.has_value())
      {
        throw std::logic_error(
          "Called get_cose_signatures_config() before "
          "set_service_signing_identity()");
      }

      return signing_identity->cose_signatures_config;
    }

    void start_signature_emit_timer() override
    {
      signing_enabled.store(true, std::memory_order_release);

      const auto delay = std::chrono::milliseconds(sig_ms_interval);

      emit_signature_periodic_task = ccf::tasks::make_basic_task([this]() {
        std::unique_lock<ccf::ds::Mutex> mguard(
          this->signature_lock, std::defer_lock);

        bool should_emit_signature = false;

        if (mguard.try_lock())
        {
          auto consensus = this->store.get_consensus();
          if (consensus != nullptr)
          {
            auto sig_disp = consensus->get_signature_disposition();
            switch (sig_disp)
            {
              case ccf::kv::Consensus::SignatureDisposition::CANT_REPLICATE:
              {
                break;
              }
              case ccf::kv::Consensus::SignatureDisposition::CAN_SIGN:
              {
                // To snapshot we need to complete the chunk and to do that we
                // need to set the force_chunk_after flag on the last snapshot
                // in it.
                // At this point the previous signature is already replicating
                // and is immutable.
                // So if we need to snapshot, we need to emit a new signature to
                // ensure we can set the force_chunk_after flag, even if there
                // are no other transactions between this and the last snapshot
                if (
                  this->store.committable_gap() > 0 ||
                  this->store.should_schedule_snapshot())
                {
                  should_emit_signature = true;
                }
                break;
              }
              case ccf::kv::Consensus::SignatureDisposition::SHOULD_SIGN:
              {
                should_emit_signature = true;
                break;
              }
            }
          }
        }

        if (should_emit_signature)
        {
          this->emit_signature();
        }
      });

      ccf::tasks::add_periodic_task(emit_signature_periodic_task, delay, delay);
    }

    ~HashedTxHistory() override
    {
      if (emit_signature_periodic_task != nullptr)
      {
        emit_signature_periodic_task->cancel_task();
      }
    }

    void set_node_id(const NodeId& id_)
    {
      id = id_;
    }

    bool init_from_snapshot(
      const std::vector<uint8_t>& hash_at_snapshot) override
    {
      // The history can be initialised after a snapshot has been applied by
      // deserialising the tree in the signatures table and then applying the
      // hash of the transaction at which the snapshot was taken
      auto tx = store.create_read_only_tx_at_replicated_state();
      auto* tree_h = tx.template ro<ccf::SerialisedMerkleTree>(
        ccf::Tables::SERIALISED_MERKLE_TREE);
      auto tree = tree_h->get();
      if (!tree.has_value())
      {
        LOG_FAIL_FMT("No tree found in serialised tree map");
        return false;
      }

      // Delay taking this lock until _after_ the read above, to avoid lock
      // inversions
      std::scoped_lock guard(state_lock);

      CCF_ASSERT_FMT(
        !replicated_state_tree.in_range(1),
        "Tree is not empty before initialising from snapshot");

      replicated_state_tree.deserialise(tree.value());

      ccf::crypto::Sha256Hash hash;
      std::copy_n(
        hash_at_snapshot.begin(),
        ccf::crypto::Sha256Hash::SIZE,
        hash.h.begin());
      replicated_state_tree.append(hash);
      return true;
    }

    ccf::crypto::Sha256Hash get_replicated_state_root() override
    {
      std::scoped_lock guard(state_lock);
      return replicated_state_tree.get_root();
    }

    std::tuple<ccf::TxID, ccf::crypto::Sha256Hash, ccf::kv::Term>
    get_replicated_state_txid_and_root() override
    {
      std::scoped_lock guard(state_lock);
      return {
        {term_of_last_version,
         static_cast<ccf::kv::Version>(replicated_state_tree.end_index())},
        replicated_state_tree.get_root(),
        term_of_next_version};
    }

    bool verify_root_signatures(ccf::kv::Version version) override
    {
      auto tx = store.create_read_only_tx_at_replicated_state();

      // Since COSE signatures have not always been emitted, it is possible in a
      // mixed-service to see an _old_ COSE signature (by reading from the KV)
      // that does not refer to the _current root_. When this occurs
      // version_of_previous_write will not match the version at which we're
      // verifying.
      const auto cose_signatures_written =
        get_cose_signatures_written_at(tx, version);
      if (!cose_signatures_written.has_value())
      {
        return false;
      }
      const auto& cose_signatures = cose_signatures_written.value();
      auto root = get_replicated_state_root();
      log_hash(root, VERIFY);

      size_t signatures_passed = 0;

      // Only verify the node signature if it was actually written in this
      // version. In COSE-only mode, the signatures table is not written,
      // so an old value may be present from a previous dual-signed
      // transaction. Verifying that stale signature against the current
      // root would fail.
      auto* signatures =
        tx.template ro<ccf::Signatures>(ccf::Tables::SIGNATURES);
      auto sig = signatures->get();
      const auto sig_version = signatures->get_version_of_previous_write();
      if (
        sig.has_value() && sig_version.has_value() &&
        sig_version.value() == version)
      {
        if (!verify_node_signature(tx, sig->node, sig->sig, root))
        {
          return false;
        }
        signatures_passed++;
      }

      std::vector<uint8_t> root_hash{
        root.h.data(), root.h.data() + root.h.size()};
      for (const auto& [identity_type, cose_signature] : cose_signatures)
      {
        if (!verify_cose_signature(
              tx, version, identity_type, cose_signature, root_hash))
        {
          return false;
        }
        signatures_passed++;
      }

      if (!is_signed_by_every_signing_identity(tx, version, cose_signatures))
      {
        return false;
      }

      if (signatures_passed == 0)
      {
        LOG_FAIL_FMT("No signatures found in transaction {}", version);
      }

      return signatures_passed > 0;
    }

    std::vector<uint8_t> serialise_tree(size_t to) override
    {
      std::scoped_lock guard(state_lock);
      if (to <= replicated_state_tree.end_index())
      {
        return replicated_state_tree.serialise(
          replicated_state_tree.begin_index(), to);
      }

      return {};
    }

    void set_term(ccf::kv::Term t) override
    {
      // This should only be called once, when the store first knows about its
      // term
      std::scoped_lock guard(state_lock);
      term_of_last_version = t;
      term_of_next_version = t;
    }

    void rollback(
      const ccf::TxID& tx_id, ccf::kv::Term term_of_next_version_) override
    {
      std::scoped_lock guard(state_lock);
      LOG_TRACE_FMT("Rollback to {}.{}", tx_id.view, tx_id.seqno);
      term_of_last_version = tx_id.view;
      term_of_next_version = term_of_next_version_;
      replicated_state_tree.retract(tx_id.seqno);
      signing_id_state->rollback(tx_id.seqno);
      log_hash(replicated_state_tree.get_root(), ROLLBACK);
    }

    void compact(ccf::kv::Version v) override
    {
      std::scoped_lock guard(state_lock);
      // Receipts can only be retrieved to the flushed index. Keep a range of
      // history so that a range of receipts are available.
      if (v > MAX_HISTORY_LEN)
      {
        replicated_state_tree.flush(v - MAX_HISTORY_LEN);
      }
      log_hash(replicated_state_tree.get_root(), COMPACT);
    }

    ccf::ds::Mutex signature_lock;

    void try_emit_signature() override
    {
      if (!signing_enabled.load(std::memory_order_acquire))
      {
        return;
      }

      std::unique_lock<ccf::ds::Mutex> mguard(signature_lock, std::defer_lock);
      if (store.committable_gap() < sig_tx_interval || !mguard.try_lock())
      {
        return;
      }

      if (store.committable_gap() >= sig_tx_interval)
      {
        mguard.unlock();
        emit_signature();
      }
    }

    void emit_signature() override
    {
      // Signatures are only emitted when there is a consensus
      auto consensus = store.get_consensus();
      if (!consensus)
      {
        return;
      }

      auto endorsed_cert_ = endorsed_cert.load(std::memory_order_acquire);
      if (endorsed_cert_ == nullptr)
      {
        throw std::logic_error(
          std::format("No endorsed certificate set to emit signature"));
      }

      if (!signing_identity.has_value())
      {
        throw std::logic_error(
          std::format("No service key has been set yet to sign"));
      }

      // A node without the key of each published identity cannot sign. This
      // is checked before reserving a version, which must then be committed.
      // It sees every map hook run before this node became primary, so call()
      // can only find otherwise because of this node's own writes.
      const auto unheld = SigningIdState::unheld(
        signing_id_state->published_before(store.current_version() + 1),
        held_keys(
          *signing_identity->service_kp, signing_identity->pq_service_kp));
      if (!unheld.empty())
      {
        LOG_FAIL_FMT(
          "Not signing: this node does not hold the key of the published {} "
          "service identity",
          unheld.front());
        return;
      }

      // Refused if this node has stopped being primary, or completed
      // retirement, since the caller checked, so do not sign.
      auto next_txid = store.next_txid();
      if (!next_txid.has_value())
      {
        LOG_DEBUG_FMT("Not signing because local writes are disabled");
        return;
      }
      const auto txid = next_txid.value();

      LOG_DEBUG_FMT("Signed at {} in view: {}", txid.seqno, txid.view);

      store.commit(
        txid,
        std::make_unique<MerkleTreeHistoryPendingTx<T>>(
          txid,
          store,
          *this,
          id,
          node_kp,
          *signing_identity->service_kp,
          signing_identity->pq_service_kp,
          signing_id_state,
          std::move(endorsed_cert_),
          signing_identity->cose_signatures_config,
          signing_identity->ledger_sign_mode),
        true);
    }

    std::vector<uint8_t> get_proof(ccf::kv::Version index) override
    {
      std::scoped_lock guard(state_lock);
      return replicated_state_tree.get_proof(index).to_v();
    }

    bool verify_proof(const std::vector<uint8_t>& v) override
    {
      Proof proof(v);
      std::scoped_lock guard(state_lock);
      return replicated_state_tree.verify(proof);
    }

    std::vector<uint8_t> get_raw_leaf(uint64_t index) override
    {
      std::scoped_lock guard(state_lock);
      auto leaf = replicated_state_tree.get_leaf(index);
      return {leaf.h.begin(), leaf.h.end()};
    }

    void append(const std::vector<uint8_t>& data) override
    {
      ccf::crypto::Sha256Hash rh(data);
      log_hash(rh, APPEND);
      std::scoped_lock guard(state_lock);
      replicated_state_tree.append(rh);
    }

    void append_entry(
      const ccf::crypto::Sha256Hash& digest,
      std::optional<ccf::kv::Term> expected_term_of_next_version =
        std::nullopt) override
    {
      log_hash(digest, APPEND);
      std::scoped_lock guard(state_lock);
      if (expected_term_of_next_version.has_value())
      {
        if (expected_term_of_next_version.value() != term_of_next_version)
        {
          return;
        }
      }
      replicated_state_tree.append(digest);
    }

    void set_endorsed_certificate(const ccf::crypto::Pem& cert) override
    {
      endorsed_cert.store(
        std::make_shared<const ccf::crypto::Pem>(cert),
        std::memory_order_release);
    }

  private:
    // Returns nullopt if the table cannot be read, for example because it
    // holds an identity type unknown to this node
    static std::optional<ccf::CoseSignatureMap> get_cose_signatures_written_at(
      ccf::kv::ReadOnlyTx& tx, ccf::kv::Version version)
    {
      try
      {
        auto* cose_signatures =
          tx.template ro<ccf::CoseSignatures>(ccf::Tables::COSE_SIGNATURES);

        std::vector<ccf::IdentityType> identity_types;
        cose_signatures->foreach_key(
          [&identity_types](const ccf::IdentityType& identity_type) {
            identity_types.push_back(identity_type);
            return true;
          });

        ccf::CoseSignatureMap written;
        for (const auto identity_type : identity_types)
        {
          const auto written_at =
            cose_signatures->get_version_of_previous_write(identity_type);
          if (!written_at.has_value() || written_at.value() != version)
          {
            continue;
          }
          auto cose_signature = cose_signatures->get(identity_type);
          if (cose_signature.has_value())
          {
            written.emplace(identity_type, std::move(cose_signature.value()));
          }
        }
        return written;
      }
      catch (const std::exception& e)
      {
        LOG_FAIL_FMT(
          "Cannot read the COSE signatures of transaction {}: {}",
          version,
          e.what());
        return std::nullopt;
      }
    }

    bool verify_cose_signature(
      ccf::kv::ReadOnlyTx& tx,
      ccf::kv::Version version,
      ccf::IdentityType identity_type,
      const ccf::CoseSignature& cose_signature,
      std::span<const uint8_t> root_hash)
    {
      // CLASSICAL falls back to the service certificate, as in ledgers written
      // before the signing identities table existed
      try
      {
        const auto service_signing_identity =
          ccf::get_service_signing_identity(tx, identity_type);
        if (!service_signing_identity.has_value())
        {
          LOG_FAIL_FMT(
            "No {} service signing identity found to verify the signature in "
            "transaction {}",
            identity_type,
            version);
          return false;
        }

        if (!cose_verifier_cached(
               identity_type, service_signing_identity.value())
               .verify_detached(cose_signature, root_hash))
        {
          LOG_FAIL_FMT(
            "{} signature in transaction {} failed to verify",
            identity_type,
            version);
          return false;
        }
      }
      catch (const std::exception& e)
      {
        LOG_FAIL_FMT(
          "Cannot verify the {} signature in transaction {}: {}",
          identity_type,
          version,
          e.what());
        return false;
      }

      return true;
    }

    static bool is_signed_by_every_signing_identity(
      ccf::kv::ReadOnlyTx& tx,
      ccf::kv::Version version,
      const ccf::CoseSignatureMap& cose_signatures)
    {
      std::vector<ccf::IdentityType> published;
      try
      {
        tx.template ro<ccf::SigningIdentities>(ccf::Tables::SIGNING_IDENTITIES)
          ->foreach_key([&published](const ccf::IdentityType& identity_type) {
            published.push_back(identity_type);
            return true;
          });

        // A PQ certificate without its signing identity would otherwise let
        // a CLASSICAL signature alone pass
        const auto service_info =
          tx.template ro<ccf::Service>(ccf::Tables::SERVICE)->get();
        if (
          service_info.has_value() && service_info->pq_cert.has_value() &&
          std::ranges::find(published, ccf::IdentityType::PQ) ==
            published.end())
        {
          LOG_FAIL_FMT(
            "Cannot verify transaction {}: the service has a PQ certificate "
            "but no PQ service signing identity is published",
            version);
          return false;
        }
      }
      catch (const std::exception& e)
      {
        LOG_FAIL_FMT(
          "Cannot read the service signing identities to verify transaction "
          "{}: {}",
          version,
          e.what());
        return false;
      }

      for (const auto identity_type : published)
      {
        if (!cose_signatures.contains(identity_type))
        {
          LOG_FAIL_FMT(
            "Transaction {} has no {} signature, although a {} service "
            "signing identity is published",
            version,
            identity_type,
            identity_type);
          return false;
        }
      }
      return true;
    }

    const ccf::crypto::COSEVerifier& cose_verifier_cached(
      ccf::IdentityType identity_type, const ccf::Identity& identity)
    {
      auto& cached = cose_verifiers[identity_type];
      if (cached.verifier == nullptr || cached.identity != identity)
      {
        cached.verifier = ccf::crypto::make_cose_verifier_from_key(
          cose_key_from_identity(identity));
        cached.identity = identity;
      }
      return *cached.verifier;
    }
  };

  using MerkleTxHistory = HashedTxHistory<MerkleTreeHistory>;
}
