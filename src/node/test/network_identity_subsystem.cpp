// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "node/rpc/network_identity_subsystem.h"

#include "ccf/ds/locking.h"
#include "crypto/cose.h"
#include "crypto/openssl/ec_key_pair.h"
#include "kv/null_encryptor.h"
#include "kv/test/stub_consensus.h"
#include "node/internal_tables_access.h"
#include "node/rpc/network_identity_accessors.h"
#include "node/rpc/network_identity_accessors_impl.h"
#include "node/rpc/network_identity_chain_helpers.h"
#include "node/rpc/serialization.h"
#include "node/snapshot_serdes.h"
#include "service/tables/signing_identities.h"

#include <format>
#include <latch>
#include <thread>
#include <utility>

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "node/test/service_fixture.h"

#include <chrono>
#include <deque>
#include <doctest/doctest.h>

using namespace std::chrono_literals;

namespace
{
  // Build a synthetic CoseEndorsement covering range [begin_view:begin_seqno,
  // end_view:end_seqno]. Signature/key payloads are left empty: only the
  // range fields are exercised by the pure-helper validators tested here.
  ccf::CoseEndorsement make_range_endorsement(
    ccf::View begin_view,
    ccf::SeqNo begin_seqno,
    ccf::View end_view,
    ccf::SeqNo end_seqno,
    std::optional<ccf::kv::Version> previous_version = ccf::kv::Version{
      1} /* default: not self-endorsement */)
  {
    ccf::CoseEndorsement e;
    e.endorsement_epoch_begin = ccf::TxID{begin_view, begin_seqno};
    e.endorsement_epoch_end = ccf::TxID{end_view, end_seqno};
    e.previous_version = previous_version;
    return e;
  }

  ccf::CoseEndorsement make_self_endorsement(
    ccf::View begin_view, ccf::SeqNo begin_seqno)
  {
    ccf::CoseEndorsement e;
    e.endorsement_epoch_begin = ccf::TxID{begin_view, begin_seqno};
    // Self-endorsements have neither epoch_end nor previous_version
    e.endorsement_epoch_end = std::nullopt;
    e.previous_version = std::nullopt;
    return e;
  }

  // Test scaffolding -----------------------------------------------------

  // Mocks -- in-memory canned responses. `unavailable` lets tests
  // simulate "ledger chunk is not yet loadable" by making
  // get_endorsements_at(seq) return nullopt.
  class MockNodeStateAccessor : public ccf::INodeStateAccessor
  {
  public:
    bool part_of_network = true;
    std::optional<ccf::TxID> current_service_from;
    std::optional<ccf::CoseEndorsement> topmost;
    std::optional<ccf::CoseEndorsement> pq_topmost;
    // Thrown by get_current_service_identity when set
    std::optional<std::string> identity_error;

    [[nodiscard]] bool is_part_of_network() const override
    {
      return part_of_network;
    }

    ccf::CurrentServiceIdentity get_current_service_identity() override
    {
      if (identity_error.has_value())
      {
        throw std::logic_error(identity_error.value());
      }
      return {current_service_from, topmost, pq_topmost};
    }
  };

  // Serves the current service identity from a real KV store, through the
  // same read_current_service_identity that NodeStateAccessor uses. Only
  // is_part_of_network, which NodeStateAccessor forwards unchanged from the
  // node state, is faked.
  class StoreNodeStateAccessor : public ccf::INodeStateAccessor
  {
  public:
    struct TestStore : ccf::kv::Store
    {
      std::optional<ccf::TxID> rollback_to;

      std::shared_ptr<ccf::kv::AbstractMap> get_map(
        ccf::kv::Version version, const std::string& name) override
      {
        if (
          rollback_to &&
          name == ccf::Tables::PREVIOUS_SERVICE_IDENTITY_ENDORSEMENT)
        {
          const auto prefix = rollback_to.value();
          rollback_to.reset();
          rollback(prefix, prefix.view + 1);
        }
        return ccf::kv::Store::get_map(version, name);
      }
    };

    std::shared_ptr<TestStore> store;
    size_t identity_reads = 0;
    // Unused by the reader, but a service record must have one.
    ccf::crypto::Pem service_cert;

    StoreNodeStateAccessor()
    {
      store = std::make_shared<TestStore>();
      store->set_consensus(std::make_shared<ccf::kv::test::StubConsensus>());
      store->set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
      store->initialise_term(2);
      service_cert =
        ccf::crypto::ECKeyPair_OpenSSL(ccf::crypto::CurveID::SECP384R1)
          .self_sign("CN=Test Service", "20240101000000Z", "20250101000000Z");
    }

    [[nodiscard]] bool is_part_of_network() const override
    {
      return true;
    }

    ccf::CurrentServiceIdentity get_current_service_identity() override
    {
      ++identity_reads;
      return ccf::read_current_service_identity(*store);
    }

    // Commit a service record and, optionally, new previous-identity
    // endorsements in one transaction, as the transactions that create and
    // open a service do.
    void commit_service(
      ccf::ServiceStatus status,
      ccf::TxID create_txid,
      const std::optional<ccf::CoseEndorsement>& endorsement = std::nullopt,
      const std::optional<ccf::CoseEndorsement>& pq_endorsement = std::nullopt)
    {
      auto tx = store->create_tx();
      ccf::ServiceInfo info;
      info.cert = service_cert;
      info.status = status;
      info.current_service_create_txid = create_txid;
      tx.rw<ccf::Service>(ccf::Tables::SERVICE)->put(info);
      if (endorsement.has_value())
      {
        tx.rw<ccf::PreviousServiceIdentityEndorsement>(
            ccf::Tables::PREVIOUS_SERVICE_IDENTITY_ENDORSEMENT)
          ->put(ccf::IdentityType::CLASSICAL, endorsement.value());
      }
      if (pq_endorsement.has_value())
      {
        tx.rw<ccf::PreviousServiceIdentityEndorsement>(
            ccf::Tables::PREVIOUS_SERVICE_IDENTITY_ENDORSEMENT)
          ->put(ccf::IdentityType::PQ, pq_endorsement.value());
      }
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    }
  };

  class MockHistoricalStateAccessor : public ccf::IHistoricalStateAccessor
  {
  public:
    std::map<ccf::SeqNo, ccf::CoseEndorsement> entries;
    std::map<ccf::SeqNo, ccf::CoseEndorsement> pq_entries;
    std::set<ccf::SeqNo> unavailable;

    std::optional<ccf::IdentityEndorsements> get_endorsements_at(
      ccf::SeqNo seq) override
    {
      if (unavailable.contains(seq))
      {
        return std::nullopt;
      }
      ccf::IdentityEndorsements result;
      if (entries.contains(seq))
      {
        result.classical = entries.at(seq);
      }
      if (pq_entries.contains(seq))
      {
        result.pq = pq_entries.at(seq);
      }
      return result;
    }
  };

  // Fake TaskScheduler -- queues delayed tasks for tests to fire
  // deterministically.
  class FakeTaskScheduler : public ccf::TaskScheduler
  {
  public:
    ccf::ds::Mutex mtx;
    std::deque<std::function<void()>> delayed CCF_GUARDED_BY(mtx);

    void add_delayed_task(
      std::function<void()> fn, std::chrono::milliseconds /* delay */) override
    {
      ccf::ds::MutexGuard g(mtx);
      delayed.push_back(std::move(fn));
    }

    [[nodiscard]] size_t pending_delayed_count()
    {
      ccf::ds::MutexGuard g(mtx);
      return delayed.size();
    }

    // Fire all currently queued delayed tasks. Returns the number fired.
    size_t fire_delayed_once()
    {
      std::deque<std::function<void()>> batch;
      {
        ccf::ds::MutexGuard g(mtx);
        batch = std::move(delayed);
        delayed.clear();
      }
      size_t ran = 0;
      for (auto& fn : batch)
      {
        fn();
        ++ran;
      }
      return ran;
    }

    // Loop firing delayed tasks until the queue is empty.
    void run_to_completion(size_t safety_cap = 100)
    {
      while (pending_delayed_count() > 0 && safety_cap-- > 0)
      {
        fire_delayed_once();
      }
    }
  };

  // ChainBuilder -- mints real COSE-signed endorsements via the same
  // CCF crypto path production uses. Layout mirrors production:
  //
  //   * Service S_0 self-endorses, producing entry e_0. e_0 has no
  //     epoch_end and no previous_version. Its epoch_begin is the create
  //     TxID of S_0.
  //   * Each subsequent service S_i (i>=1) creates entry e_i whose
  //     endorsing_key is S_i's public key and whose COSE payload is
  //     S_{i-1}'s public key. e_i.epoch_begin equals the previous entry's
  //     epoch_begin if the previous is a self-endorsement, else
  //     next_tx_if_recovery(prev.epoch_end). e_i.epoch_end is one txid
  //     before S_i's create TxID. e_i.previous_version is the kv::Version
  //     at which e_{i-1} was written.
  //   * In production, e_N (the current KV entry) is what
  //     `get_current_endorsement` returns. e_0..e_{N-1} are what
  //     `get_endorsements_at(write_version)` returns. The current
  //     service's public key (in DER) must match e_N's signing key.
  //
  // For Test purposes we ignore the "previous_root" semantics -- the
  // subsystem doesn't validate it.
  class ChainBuilder
  {
  public:
    std::vector<std::shared_ptr<ccf::crypto::ECKeyPair_OpenSSL>> service_keys;
    std::vector<ccf::CoseEndorsement> entries;
    std::vector<ccf::kv::Version> write_versions;
    ccf::kv::Version next_write_version = 1;

    // Add the deepest service in the chain, self-endorsing.
    ChainBuilder& add_self(ccf::TxID begin)
    {
      auto kp = std::make_shared<ccf::crypto::ECKeyPair_OpenSSL>(
        ccf::crypto::CurveID::SECP384R1);
      ccf::CoseEndorsement e;
      e.endorsement_epoch_begin = begin;
      e.endorsing_key = kp->public_key_der();
      e.endorsement = sign(*kp, begin, std::nullopt, {}, kp->public_key_der());
      service_keys.push_back(kp);
      entries.push_back(e);
      write_versions.push_back(next_write_version++);
      return *this;
    }

    // Add the next service in the chain, endorsing the prior service's
    // key. `begin` and `end` define this entry's epoch range.
    ChainBuilder& add_next(ccf::TxID begin, ccf::TxID end)
    {
      REQUIRE(!service_keys.empty());
      auto kp = std::make_shared<ccf::crypto::ECKeyPair_OpenSSL>(
        ccf::crypto::CurveID::SECP384R1);
      const auto& prev_kp = service_keys.back();
      ccf::CoseEndorsement e;
      e.endorsement_epoch_begin = begin;
      e.endorsement_epoch_end = end;
      e.previous_version = write_versions.back();
      e.endorsing_key = kp->public_key_der();
      e.endorsement = sign(
        *kp,
        begin,
        end,
        std::vector<uint8_t>{0xaa, 0xbb, 0xcc, 0xdd},
        prev_kp->public_key_der());
      service_keys.push_back(kp);
      entries.push_back(e);
      write_versions.push_back(next_write_version++);
      return *this;
    }

    // The current service's public key (DER) -- matches the most-recent
    // entry's signing key.
    [[nodiscard]] std::vector<uint8_t> current_pkey_der() const
    {
      REQUIRE(!service_keys.empty());
      return service_keys.back()->public_key_der();
    }

    [[nodiscard]] std::shared_ptr<ccf::crypto::ECKeyPair_OpenSSL>
    current_key_pair() const
    {
      REQUIRE(!service_keys.empty());
      return service_keys.back();
    }

    // TxID at which the current service was created. Synthesised by
    // applying the recovery (view, seqno) increment to the most-recent
    // entry's epoch_end. The subsystem checks the resulting TxID against
    // the last entry's epoch_end via validate_chain_front_connection.
    [[nodiscard]] ccf::TxID synthesised_current_service_from() const
    {
      REQUIRE(!entries.empty());
      const auto& last = entries.back();
      REQUIRE(last.endorsement_epoch_end.has_value());
      return ccf::TxID{
        last.endorsement_epoch_end->view + aft::starting_view_change,
        last.endorsement_epoch_end->seqno + 1};
    }

    // For sources: pop the latest entry off (it lives in
    // get_current_endorsement, not in `historical`).
    ccf::CoseEndorsement topmost_entry() const
    {
      REQUIRE(!entries.empty());
      return entries.back();
    }

    std::map<ccf::SeqNo, ccf::CoseEndorsement> historical_entries() const
    {
      std::map<ccf::SeqNo, ccf::CoseEndorsement> m;
      // All but the topmost.
      for (size_t i = 0; i + 1 < entries.size(); ++i)
      {
        m.emplace(write_versions[i], entries[i]);
      }
      return m;
    }

  private:
    static std::vector<uint8_t> sign(
      ccf::crypto::ECKeyPair_OpenSSL& key,
      const ccf::TxID& begin,
      const std::optional<ccf::TxID>& end,
      const std::vector<uint8_t>& previous_root,
      const std::vector<uint8_t>& payload)
    {
      const auto begin_str = begin.to_str();
      const auto end_str = end.has_value() ? end->to_str() : std::string{};
      return ccf::cose::sign_endorsement(
        key,
        /*iat=*/1700000000,
        begin_str,
        end_str,
        previous_root,
        payload);
    }
  };

  // PQ endorsements that services with a PQ identity write with the CLASSICAL
  // entries of a ChainBuilder, from the service which wrote entry `first` on:
  // a self-endorsement there, then back-endorsements over the epochs of the
  // CLASSICAL entries, as endorse_previous_identity writes them.
  struct PQChain
  {
    // PQ key of the service which wrote each entry, from `first` on
    std::vector<ccf::crypto::MLDSAKeyPairPtr> keys;
    // PQ endorsement written with each CLASSICAL entry, by entry index
    std::map<size_t, ccf::CoseEndorsement> entries;

    PQChain(const ChainBuilder& cb, size_t first)
    {
      constexpr int64_t iat = 1700000000;
      for (size_t i = first; i < cb.entries.size(); ++i)
      {
        const auto& classical = cb.entries.at(i);
        auto kp = ccf::crypto::make_mldsa_key_pair(
          ccf::crypto::MLDSAParameterSet::ML_DSA_44);
        ccf::CoseEndorsement e;
        e.endorsing_key = kp->public_key_der();
        if (i == first)
        {
          // Starts at the creation of the service which wrote entry i
          e.endorsement_epoch_begin =
            classical.endorsement_epoch_end.has_value() ?
            ccf::TxID{
              classical.endorsement_epoch_end->view + aft::starting_view_change,
              classical.endorsement_epoch_end->seqno + 1} :
            classical.endorsement_epoch_begin;
          e.endorsement = ccf::cose::sign_endorsement(
            *kp,
            iat,
            e.endorsement_epoch_begin.to_str(),
            {},
            {},
            kp->public_key_der());
        }
        else
        {
          REQUIRE(classical.endorsement_epoch_end.has_value());
          e.endorsement_epoch_begin = classical.endorsement_epoch_begin;
          e.endorsement_epoch_end = classical.endorsement_epoch_end;
          e.previous_version = classical.previous_version;
          e.endorsement = ccf::cose::sign_endorsement(
            *kp,
            iat,
            e.endorsement_epoch_begin.to_str(),
            e.endorsement_epoch_end->to_str(),
            std::vector<uint8_t>{0xaa, 0xbb, 0xcc, 0xdd},
            keys.back()->public_key_der());
        }
        keys.push_back(kp);
        entries.emplace(i, e);
      }
    }

    [[nodiscard]] std::vector<uint8_t> key_der(size_t i) const
    {
      return keys.at(i)->public_key_der();
    }
  };

  // Fixture that owns the mocks, scheduler, and identity so tests can
  // build a subsystem with one call.
  struct SubsystemFixture
  {
    std::shared_ptr<MockNodeStateAccessor> node_state =
      std::make_shared<MockNodeStateAccessor>();
    std::shared_ptr<MockHistoricalStateAccessor> historical =
      std::make_shared<MockHistoricalStateAccessor>();
    std::shared_ptr<FakeTaskScheduler> scheduler =
      std::make_shared<FakeTaskScheduler>();
    std::unique_ptr<ccf::NetworkIdentity> identity;

    SubsystemFixture()
    {
      identity = std::make_unique<ccf::NetworkIdentity>();
      identity->priv_key = ccf::crypto::make_ec_key_pair()->private_key_pem();
    }

    // Replace the identity's key pair so its public key matches the chain
    // tail. Tests must do this BEFORE constructing the subsystem.
    void use_identity_key(
      const std::shared_ptr<ccf::crypto::ECKeyPair_OpenSSL>& kp)
    {
      identity->priv_key = kp->private_key_pem();
    }

    // As use_identity_key, for the ML-DSA key; nullptr for an identity
    // without one.
    void use_pq_identity_key(const ccf::crypto::MLDSAKeyPairPtr& kp)
    {
      if (kp == nullptr)
      {
        identity->pq_priv_key = std::nullopt;
        identity->pq_cert = std::nullopt;
        return;
      }
      identity->pq_priv_key = kp->private_key_pem();
    }

    // Small, deterministic retry budget so budget-exhaustion tests
    // do not have to spin a large number of fake delays. Tests that
    // care about specific budget values should pass an explicit
    // config.
    static ccf::CCFConfig::IdentityHistoryFetch default_config()
    {
      ccf::CCFConfig::IdentityHistoryFetch c;
      c.max_attempts = 30;
      c.retry_interval = ccf::ds::TimeString{"1000ms"};
      return c;
    }

    std::unique_ptr<ccf::NetworkIdentitySubsystem> make_subsystem(
      const ccf::CCFConfig::IdentityHistoryFetch& config = default_config())
    {
      auto sub = std::make_unique<ccf::NetworkIdentitySubsystem>(
        node_state, historical, identity, scheduler);
      sub->start_with_config(config);
      return sub;
    }
  };

  // Populate the mocks from `cb` to model a chain of length N already
  // committed to the ledger and topmost in the current store.
  void wire_chain(
    SubsystemFixture& f,
    const ChainBuilder& cb,
    std::optional<ccf::TxID> current_service_from = std::nullopt)
  {
    f.node_state->current_service_from =
      current_service_from.value_or(cb.synthesised_current_service_from());
    f.node_state->topmost = cb.topmost_entry();
    f.historical->entries = cb.historical_entries();
  }

  // Populate the mocks with the PQ endorsements of pq, written with the
  // CLASSICAL entries of cb, and give the identity the newest PQ key.
  void wire_pq_chain(
    SubsystemFixture& f, const ChainBuilder& cb, const PQChain& pq)
  {
    const auto topmost_index = cb.entries.size() - 1;
    f.node_state->pq_topmost = pq.entries.at(topmost_index);
    f.historical->pq_entries.clear();
    for (const auto& [i, endorsement] : pq.entries)
    {
      if (i != topmost_index)
      {
        f.historical->pq_entries.emplace(cb.write_versions.at(i), endorsement);
      }
    }
    f.use_pq_identity_key(pq.keys.back());
  }

  using PQKeysDer = std::map<ccf::SeqNo, std::vector<uint8_t>>;

  // Trusted PQ keys, as DER, to compare with the keys of a PQChain
  PQKeysDer pq_keys_der(const ccf::NetworkIdentitySubsystemInterface& sub)
  {
    PQKeysDer keys;
    for (const auto& [seqno, key] : sub.get_trusted_keys_pq())
    {
      keys.emplace(seqno, key->public_key_der());
    }
    return keys;
  }

  // Trusted PQ key for seqno, as DER, or nullopt if there is none
  std::optional<std::vector<uint8_t>> pq_key_der_for(
    const ccf::NetworkIdentitySubsystemInterface& sub, ccf::SeqNo seqno)
  {
    const auto key = sub.get_trusted_identity_for_pq(seqno);
    if (key == nullptr)
    {
      return std::nullopt;
    }
    return key->public_key_der();
  }

  // Populate the mocks from a partially replayed chain. The live KV exposes
  // entries[topmost_index] as the topmost endorsement, while historical access
  // contains only its predecessors. Use this when modelling a joiner whose
  // local KV is behind the latest network identity received from join.
  void wire_partially_replayed_chain(
    SubsystemFixture& f, const ChainBuilder& cb, size_t topmost_index)
  {
    REQUIRE(topmost_index < cb.entries.size());
    REQUIRE(cb.write_versions.size() == cb.entries.size());
    const auto& topmost = cb.entries.at(topmost_index);
    REQUIRE(topmost.endorsement_epoch_end.has_value());

    f.node_state->current_service_from = ccf::TxID{
      topmost.endorsement_epoch_end->view + aft::starting_view_change,
      topmost.endorsement_epoch_end->seqno + 1};
    f.node_state->topmost = topmost;
    f.historical->entries.clear();
    for (size_t i = 0; i < topmost_index; ++i)
    {
      f.historical->entries.emplace(cb.write_versions.at(i), cb.entries.at(i));
    }
  }
}

TEST_CASE("is_self_endorsement detects absence of previous_version")
{
  REQUIRE(ccf::is_self_endorsement(make_self_endorsement(2, 10)));
  REQUIRE_FALSE(ccf::is_self_endorsement(make_range_endorsement(3, 11, 3, 20)));
}

TEST_CASE("has_ill_formed_epoch_range detects inverted range")
{
  REQUIRE(
    ccf::has_ill_formed_epoch_range(make_range_endorsement(3, 20, 3, 10)));
  REQUIRE_FALSE(
    ccf::has_ill_formed_epoch_range(make_range_endorsement(3, 10, 3, 20)));
  // Self-endorsement has no epoch_end, so it is never ill-formed
  REQUIRE_FALSE(ccf::has_ill_formed_epoch_range(make_self_endorsement(2, 10)));
}

TEST_CASE("verify_endorsements_connected accepts adjacent endorsements")
{
  // older covers [v=2, 10..20]; newer starts at v=3, seqno=21.
  // The view rule is: newer.begin.view - aft::starting_view_change ==
  // older.end.view, and newer.begin.seqno - 1 == older.end.seqno.
  auto older = make_range_endorsement(2, 10, 2, 20);
  auto newer = make_range_endorsement(2 + aft::starting_view_change, 21, 3, 30);

  REQUIRE_NOTHROW(ccf::verify_endorsements_connected(newer, older));
}

TEST_CASE("verify_endorsements_connected rejects view discontinuity")
{
  auto older = make_range_endorsement(2, 10, 2, 20);
  // newer.begin.view should be 2 + starting_view_change; use a wrong value
  auto newer =
    make_range_endorsement(2 + aft::starting_view_change + 1, 21, 3, 30);

  REQUIRE_THROWS_AS(
    ccf::verify_endorsements_connected(newer, older), std::logic_error);
}

TEST_CASE("verify_endorsements_connected rejects seqno gap")
{
  auto older = make_range_endorsement(2, 10, 2, 20);
  // seqno gap: newer.begin.seqno should be 21
  auto newer = make_range_endorsement(2 + aft::starting_view_change, 22, 3, 30);

  REQUIRE_THROWS_AS(
    ccf::verify_endorsements_connected(newer, older), std::logic_error);
}

TEST_CASE("verify_endorsements_connected rejects older with no epoch_end")
{
  ccf::CoseEndorsement older = make_range_endorsement(2, 10, 2, 20);
  older.endorsement_epoch_end = std::nullopt;
  auto newer = make_range_endorsement(2 + aft::starting_view_change, 21, 3, 30);

  REQUIRE_THROWS_AS(
    ccf::verify_endorsements_connected(newer, older), std::logic_error);
}

TEST_CASE(
  "validate_chain_front_connection requires current_service_from to "
  "immediately follow the endorsement")
{
  ccf::CoseEndorsement e = make_range_endorsement(2, 10, 2, 20);

  // current_service_from must have view = 2 + starting_view_change and
  // seqno = 21 to be adjacent.
  ccf::TxID good{2 + aft::starting_view_change, 21};
  REQUIRE_NOTHROW(ccf::validate_chain_front_connection(e, good));

  ccf::TxID bad_seqno{2 + aft::starting_view_change, 22};
  REQUIRE_THROWS_AS(
    ccf::validate_chain_front_connection(e, bad_seqno), std::logic_error);

  ccf::TxID bad_view{3 + aft::starting_view_change, 21};
  REQUIRE_THROWS_AS(
    ccf::validate_chain_front_connection(e, bad_view), std::logic_error);
}

TEST_CASE(
  "validate_chain_front_connection rejects endorsement with no epoch_end")
{
  ccf::CoseEndorsement bad = make_range_endorsement(2, 10, 2, 20);
  bad.endorsement_epoch_end = std::nullopt;

  ccf::TxID after{2 + aft::starting_view_change, 21};
  REQUIRE_THROWS_AS(
    ccf::validate_chain_front_connection(bad, after), std::logic_error);
}

TEST_CASE("Recovery snapshot endorsements are validated newest-to-oldest")
{
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 100}).add_next({6, 101}, {8, 200});

  std::vector<ccf::CollectedCoseEndorsement> collected{
    {cb.write_versions[1], cb.entries[1]},
    {cb.write_versions[2], cb.entries[2]}};
  const auto target_key = cb.current_pkey_der();

  const auto snapshot_signer =
    ccf::validate_recovery_snapshot_endorsement_chain(collected, target_key, 1);
  REQUIRE(snapshot_signer == cb.service_keys.front()->public_key_der());
}

TEST_CASE("Recovery snapshot endorsements fail closed")
{
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 100}).add_next({6, 101}, {8, 200});

  std::vector<ccf::CollectedCoseEndorsement> collected{
    {cb.write_versions[1], cb.entries[1]},
    {cb.write_versions[2], cb.entries[2]}};
  const auto target_key = cb.current_pkey_der();

  // Snapshot seqno inconsistent with the collected endorsement chain.
  REQUIRE_THROWS_AS(
    ccf::validate_recovery_snapshot_endorsement_chain(
      collected, target_key, 1000),
    std::logic_error);

  const auto wrong_target_key =
    ccf::crypto::make_ec_key_pair()->public_key_der();
  REQUIRE_THROWS_AS(
    ccf::validate_recovery_snapshot_endorsement_chain(
      collected, wrong_target_key, 1),
    std::logic_error);

  auto broken_back_pointer = collected;
  broken_back_pointer.back().endorsement.previous_version = 999;
  REQUIRE_THROWS_AS(
    ccf::validate_recovery_snapshot_endorsement_chain(
      broken_back_pointer, target_key, 1),
    std::logic_error);

  auto epoch_mismatch = collected;
  epoch_mismatch.front().endorsement.endorsement_epoch_end->seqno -= 1;
  REQUIRE_THROWS_AS(
    ccf::validate_recovery_snapshot_endorsement_chain(
      epoch_mismatch, target_key, 1),
    std::logic_error);

  auto injected = collected;
  auto injected_endorsement = collected.back();
  ++injected_endorsement.write_version;
  injected_endorsement.endorsement.previous_version =
    collected.back().write_version;
  injected.emplace_back(std::move(injected_endorsement));
  REQUIRE_THROWS_AS(
    ccf::validate_recovery_snapshot_endorsement_chain(injected, target_key, 1),
    std::logic_error);
}

// ------------------------------------------------------------------------
// State-machine tests using Mock{NodeState,HistoricalState}Accessor +
// FakeTaskScheduler + ChainBuilder. Each test wires a synthetic ledger,
// constructs the subsystem, drives the scheduler, and asserts on the
// public state.
// ------------------------------------------------------------------------

TEST_CASE(
  "Constructor leaves subsystem in Retry until start_with_config is called")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 100});
  f.use_identity_key(cb.current_key_pair());
  f.node_state->current_service_from = {2, 100};
  f.node_state->topmost = cb.topmost_entry();

  // Construct WITHOUT calling start_with_config.
  auto sub = std::make_unique<ccf::NetworkIdentitySubsystem>(
    f.node_state, f.historical, f.identity, f.scheduler);

  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Retry);
  REQUIRE(f.scheduler->pending_delayed_count() == 0);
  REQUIRE_THROWS_AS(
    (void)sub->get_trusted_keys(), ccf::IdentityHistoryNotFetched);

  // Calling start_with_config bootstraps the subsystem.
  sub->start_with_config();
  f.scheduler->run_to_completion();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);

  // A second start_with_config must throw.
  REQUIRE_THROWS_AS(sub->start_with_config(), std::logic_error);
}

TEST_CASE("Bootstrap with self-only chain transitions immediately to Done")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 100});
  f.use_identity_key(cb.current_key_pair());
  // Self-only: topmost IS the self-endorsement, current_service_from
  // matches its epoch_begin.
  f.node_state->current_service_from = {2, 100};
  f.node_state->topmost = cb.topmost_entry();

  auto sub = f.make_subsystem();
  f.scheduler->run_to_completion();

  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);
  auto keys = sub->get_trusted_keys();
  REQUIRE(keys.size() == 1);
  // Current-epoch seqno: empty chain (short-circuited by the
  // seqno >= current_service_from branch).
  REQUIRE(sub->get_cose_endorsements_chain(100)->empty());
  // Older seqno: Done + !has_predecessors -> empty chain (pre-history,
  // no historical endorsements will ever cover it).
  REQUIRE(sub->get_cose_endorsements_chain(50)->empty());
}

TEST_CASE("Bootstrap with N-link chain reaches Done with full key map")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200}).add_next({6, 201}, {6, 400});

  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);

  auto sub = f.make_subsystem();
  f.scheduler->run_to_completion();

  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);
  REQUIRE(sub->get_trusted_keys().size() == 3);
}

// ------------------------------------------------------------------------
// Extended coverage: bootstrap waiting cases, Failed transitions, reader
// semantics, retry budgets.
// ------------------------------------------------------------------------

TEST_CASE("Bootstrap waits for is_part_of_network then proceeds")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1});
  f.use_identity_key(cb.current_key_pair());
  f.node_state->current_service_from = ccf::TxID{2, 1};
  f.node_state->topmost = cb.topmost_entry();
  f.node_state->part_of_network = false;

  auto sub = f.make_subsystem();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Retry);
  // A delayed retry should have been scheduled.
  REQUIRE(f.scheduler->pending_delayed_count() == 1);

  // Fire it: still not part of network -> another retry queued.
  f.scheduler->fire_delayed_once();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Retry);
  REQUIRE(f.scheduler->pending_delayed_count() == 1);

  // Become ready; next firing should bootstrap to Done.
  f.node_state->part_of_network = true;
  f.scheduler->fire_delayed_once();
  f.scheduler->run_to_completion();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);
}

// While bootstrap is in flight the subsystem is in Retry, and the
// readers must throw IdentityHistoryNotFetched (the original public
// contract preserved across this change).
TEST_CASE("Readers throw IdentityHistoryNotFetched while subsystem is in Retry")
{
  SubsystemFixture f;
  f.node_state->part_of_network = false;
  auto sub = f.make_subsystem();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Retry);

  REQUIRE_THROWS_AS(
    (void)sub->get_cose_endorsements_chain(0), ccf::IdentityHistoryNotFetched);
  REQUIRE_THROWS_AS(
    (void)sub->get_cose_endorsements_chain(123),
    ccf::IdentityHistoryNotFetched);
  REQUIRE_THROWS_AS(
    (void)sub->get_trusted_identity_for(0), ccf::IdentityHistoryNotFetched);
  REQUIRE_THROWS_AS(
    (void)sub->get_trusted_identity_for(999), ccf::IdentityHistoryNotFetched);
  REQUIRE_THROWS_AS(
    (void)sub->get_trusted_keys(), ccf::IdentityHistoryNotFetched);
}

TEST_CASE("Bootstrap waits for current_service_from then proceeds")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1});
  f.use_identity_key(cb.current_key_pair());
  // part_of_network=true (default) but no current_service_from yet
  f.node_state->topmost = cb.topmost_entry();

  auto sub = f.make_subsystem();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Retry);
  REQUIRE(f.scheduler->pending_delayed_count() == 1);

  f.node_state->current_service_from = ccf::TxID{2, 1};
  f.scheduler->fire_delayed_once();
  f.scheduler->run_to_completion();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);
}

TEST_CASE("Bootstrap waits for topmost endorsement entry then proceeds")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1});
  f.use_identity_key(cb.current_key_pair());
  f.node_state->current_service_from = ccf::TxID{2, 1};
  // topmost is unset

  auto sub = f.make_subsystem();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Retry);
  REQUIRE(f.scheduler->pending_delayed_count() == 1);

  f.node_state->topmost = cb.topmost_entry();
  f.scheduler->fire_delayed_once();
  f.scheduler->run_to_completion();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);
}

TEST_CASE(
  "Bootstrap retries when snapshot-era topmost identity lags latest network "
  "identity")
{
  SubsystemFixture f;
  ChainBuilder cb;
  const ccf::TxID initial_identity_begin{2, 1};
  const ccf::TxID snapshot_identity_end{4, 200};
  const ccf::TxID current_identity_begin{6, 201};
  const ccf::TxID current_identity_end{6, 400};
  cb.add_self(initial_identity_begin)
    .add_next(initial_identity_begin, snapshot_identity_end)
    .add_next(current_identity_begin, current_identity_end);
  f.use_identity_key(cb.current_key_pair());

  // Model a joiner which received the current identity from the join response,
  // but whose KV is still at the snapshot-era service identity while the
  // committed ledger suffix is being replayed.
  wire_partially_replayed_chain(f, cb, 1);

  auto sub = f.make_subsystem();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Retry);
  REQUIRE(f.scheduler->pending_delayed_count() == 1);

  // Once ledger replay advances the live KV to the latest service identity, the
  // next retry can build the complete chain.
  wire_chain(f, cb);
  f.scheduler->fire_delayed_once();
  f.scheduler->run_to_completion();

  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);
  REQUIRE(sub->get_trusted_keys().size() == 3);
}

TEST_CASE("read_current_service_identity reports a create txid only when open")
{
  StoreNodeStateAccessor node_state;
  ChainBuilder cb;
  cb.add_self({2, 1});
  const ccf::TxID create_txid{2, 1};

  INFO("An empty store has no current service identity");
  auto empty = node_state.get_current_service_identity();
  REQUIRE_FALSE(empty.create_txid.has_value());
  REQUIRE_FALSE(empty.endorsement.has_value());

  for (const auto status :
       {ccf::ServiceStatus::OPENING,
        ccf::ServiceStatus::RECOVERING,
        ccf::ServiceStatus::WAITING_FOR_RECOVERY_SHARES})
  {
    CAPTURE(status);
    node_state.commit_service(status, create_txid, cb.topmost_entry());
    auto current = node_state.get_current_service_identity();
    REQUIRE_FALSE(current.create_txid.has_value());
    REQUIRE_FALSE(current.endorsement.has_value());
  }

  node_state.commit_service(ccf::ServiceStatus::OPEN, create_txid);
  auto open = node_state.get_current_service_identity();
  REQUIRE(open.create_txid == create_txid);
  REQUIRE(open.endorsement.has_value());
  REQUIRE(open.endorsement->endorsing_key == cb.current_pkey_der());
}

TEST_CASE(
  "read_current_service_identity checks the signing identity against the "
  "service certificate")
{
  StoreNodeStateAccessor node_state;
  const ccf::TxID create_txid{2, 1};
  node_state.commit_service(ccf::ServiceStatus::OPEN, create_txid);
  const auto other_key =
    ccf::crypto::ECKeyPair_OpenSSL(ccf::crypto::CurveID::SECP384R1);

  INFO("A matching published signing identity is accepted");
  {
    auto tx = node_state.store->create_tx();
    tx.rw<ccf::SigningIdentities>(ccf::Tables::SIGNING_IDENTITIES)
      ->put(
        ccf::IdentityType::CLASSICAL,
        ccf::signing_identity_from_cert(node_state.service_cert));
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }
  REQUIRE(node_state.get_current_service_identity().create_txid == create_txid);

  INFO("A signing identity for another key is rejected");
  {
    auto tx = node_state.store->create_tx();
    const auto other_cert =
      other_key.self_sign("CN=Other", "20240101000000Z", "20250101000000Z");
    tx.rw<ccf::SigningIdentities>(ccf::Tables::SIGNING_IDENTITIES)
      ->put(
        ccf::IdentityType::CLASSICAL,
        ccf::signing_identity_from_cert(other_cert));
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }
  REQUIRE_THROWS_WITH_AS(
    node_state.get_current_service_identity(),
    "Service signing identity does not match its service certificate",
    std::logic_error);
}

TEST_CASE(
  "Joiner replaying a recovery from a pre-recovery snapshot retries until the "
  "recovered identity is in its KV")
{
  // The joiner's KV starts from a snapshot of the service before a recovery,
  // while its network identity is the recovered one, received on join. It
  // then replays the recovery's transactions. Each stage is committed to a
  // real store and read through read_current_service_identity.
  SubsystemFixture f;
  ChainBuilder cb;
  const ccf::TxID genesis{2, 1};
  const ccf::TxID last_before_recovery{2, 200};
  cb.add_self(genesis).add_next(genesis, last_before_recovery);
  const auto recovered_create_txid = cb.synthesised_current_service_from();
  const auto& original_endorsement = cb.entries.at(0);
  const auto& recovery_endorsement = cb.entries.at(1);
  f.use_identity_key(cb.current_key_pair());
  f.historical->entries = cb.historical_entries();

  auto node_state = std::make_shared<StoreNodeStateAccessor>();

  INFO("The snapshot has the original service open, self-endorsed");
  node_state->commit_service(
    ccf::ServiceStatus::OPEN, genesis, original_endorsement);
  auto stale = node_state->get_current_service_identity();
  REQUIRE(stale.create_txid == genesis);
  REQUIRE(stale.endorsement.has_value());
  REQUIRE(stale.endorsement->endorsing_key != cb.current_pkey_der());

  auto sub = std::make_unique<ccf::NetworkIdentitySubsystem>(
    node_state, f.historical, f.identity, f.scheduler);
  sub->start_with_config(SubsystemFixture::default_config());
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Retry);
  REQUIRE(f.scheduler->pending_delayed_count() == 1);

  INFO("Replay reaches the recovered service, created but not yet open");
  for (const auto status :
       {ccf::ServiceStatus::RECOVERING,
        ccf::ServiceStatus::WAITING_FOR_RECOVERY_SHARES})
  {
    CAPTURE(status);
    node_state->commit_service(status, recovered_create_txid);
    f.scheduler->fire_delayed_once();
    REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Retry);
    REQUIRE(f.scheduler->pending_delayed_count() == 1);
  }

  INFO("Replay reaches the opening, which endorses the original identity");
  node_state->commit_service(
    ccf::ServiceStatus::OPEN, recovered_create_txid, recovery_endorsement);
  f.scheduler->fire_delayed_once();
  f.scheduler->run_to_completion();

  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);
  const auto keys = sub->get_trusted_keys();
  REQUIRE(keys.size() == 2);
}

TEST_CASE("Failed: current service identity cannot be read")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200});
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  f.node_state->identity_error = "inconsistent endorsement versions";

  auto sub = std::make_unique<ccf::NetworkIdentitySubsystem>(
    f.node_state, f.historical, f.identity, f.scheduler);
  REQUIRE_THROWS_WITH_AS(
    sub->start_with_config(SubsystemFixture::default_config()),
    "Failed fetching network identity: inconsistent endorsement versions",
    std::runtime_error);
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Failed);
}

TEST_CASE("Failed: bad signature on topmost detected during bootstrap")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200});
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);

  // Tamper the topmost's signature: build_trusted_key_chain in
  // complete_fetching(Done) catches it and Failed escapes the ctor.
  REQUIRE(f.node_state->topmost.has_value());
  f.node_state->topmost->endorsement.back() ^= 0xFF;

  REQUIRE_THROWS_AS({ auto sub = f.make_subsystem(); }, std::exception);
}

TEST_CASE(
  "Failed: historical endorsement COSE header range disagrees with table "
  "fields -> Failed during bootstrap")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200}).add_next({6, 201}, {6, 400});
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);

  // Tamper a HISTORICAL entry's table-side epoch_end so it disagrees
  // with the signed COSE header range. validate_fetched_endorsement
  // catches the mismatch.
  auto mid_wv = cb.write_versions.at(1);
  f.historical->entries.at(mid_wv).endorsement_epoch_end = ccf::TxID{99, 99999};

  REQUIRE_THROWS_AS({ auto sub = f.make_subsystem(); }, std::exception);
}

TEST_CASE(
  "Failed: topmost endorsement COSE header range disagrees with table fields")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200}).add_next({6, 201}, {6, 400});
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);

  // Signed by the current key over a shorter range than the table fields,
  // which still connect to the current service
  f.node_state->topmost->endorsement = ccf::cose::sign_endorsement(
    *cb.current_key_pair(),
    1700000000,
    "6.201",
    "6.399",
    std::vector<uint8_t>{0xaa, 0xbb, 0xcc, 0xdd},
    cb.service_keys.at(1)->public_key_der());

  REQUIRE_THROWS_WITH_AS(
    { auto sub = f.make_subsystem(); },
    doctest::Contains("COSE endorsement fetched but range is invalid"),
    std::runtime_error);
}

TEST_CASE("Failed: chain link broken (wrong endorsing_key) during bootstrap")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200}).add_next({6, 201}, {6, 400});
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);

  // Replace the middle entry's endorsing_key with a stranger; the
  // actual signature was made with the original key, so verification
  // fails. Throw escapes the constructor.
  auto mid_wv = cb.write_versions.at(1);
  auto stranger = std::make_shared<ccf::crypto::ECKeyPair_OpenSSL>(
    ccf::crypto::CurveID::SECP384R1);
  f.historical->entries.at(mid_wv).endorsing_key = stranger->public_key_der();

  REQUIRE_THROWS_AS({ auto sub = f.make_subsystem(); }, std::exception);
}

TEST_CASE(
  "Failed: self-endorsement at unexpected seqno detected during bootstrap")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1});
  f.use_identity_key(cb.current_key_pair());
  // Advertise current_service_from at a different seqno than the
  // self-endorsement's epoch_begin.
  f.node_state->current_service_from = ccf::TxID{2, 99};
  f.node_state->topmost = cb.topmost_entry();

  REQUIRE_THROWS_AS({ auto sub = f.make_subsystem(); }, std::exception);
}

TEST_CASE("Failed: tampered self-endorsement of the current service")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1});
  f.use_identity_key(cb.current_key_pair());
  f.node_state->current_service_from = ccf::TxID{2, 1};
  f.node_state->topmost = cb.topmost_entry();
  f.node_state->topmost->endorsement.back() ^= 0xFF;

  REQUIRE_THROWS_WITH_AS(
    { auto sub = f.make_subsystem(); },
    doctest::Contains("Self-endorsement at 2.1 failed signature verification"),
    std::runtime_error);
}

TEST_CASE("Failed: invalid self-endorsement at which fetching stops")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200}).add_next({6, 201}, {8, 400});
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  auto& self = f.historical->entries.at(cb.write_versions.at(0));
  std::string expected_error;

  SUBCASE("Tampered signature")
  {
    self.endorsement.back() ^= 0xFF;
    expected_error = "Self-endorsement at 2.1 failed signature verification";
  }
  SUBCASE("Self-endorsement of a key which the chain does not endorse")
  {
    ChainBuilder stranger;
    stranger.add_self({2, 1});
    self = stranger.topmost_entry();
    expected_error = "trusted from that epoch";
  }
  SUBCASE("Signed for another epoch than its entry")
  {
    const auto& key = cb.service_keys.at(0);
    self.endorsement = ccf::cose::sign_endorsement(
      *key, 1700000000, "2.2", {}, {}, key->public_key_der());
    expected_error = "is signed for another epoch begin 2.2";
  }
  SUBCASE("Signed with an epoch end")
  {
    // A back-endorsement which endorses the key which signed it
    const auto& key = cb.service_keys.at(0);
    self.endorsement = ccf::cose::sign_endorsement(
      *key,
      1700000000,
      "2.1",
      "2.100",
      std::vector<uint8_t>{0xaa, 0xbb, 0xcc, 0xdd},
      key->public_key_der());
    expected_error = "is signed with an epoch end 2.100";
  }
  SUBCASE("Back-endorsement passed off as a self-endorsement")
  {
    // Would stop fetching before the oldest endorsements are reached
    auto& middle = f.historical->entries.at(cb.write_versions.at(1));
    middle.previous_version = std::nullopt;
    middle.endorsement_epoch_begin = ccf::TxID{6, 201};
    middle.endorsement_epoch_end = std::nullopt;
    expected_error = "which is not the key which signed it";
  }

  REQUIRE_THROWS_WITH_AS(
    { auto sub = f.make_subsystem(); },
    doctest::Contains(expected_error),
    std::runtime_error);
}

TEST_CASE("Reader: empty chain for current-epoch seqno in Done")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200});
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  auto sub = f.make_subsystem();
  f.scheduler->run_to_completion();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);
  // current_service_from = synthesised = view 6, seqno 201
  auto chain = sub->get_cose_endorsements_chain(500);
  REQUIRE(chain.has_value());
  REQUIRE(chain->empty());
}

TEST_CASE("Reader: empty chain for pre-history seqno in Done")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 100}).add_next({2, 100}, {4, 500});
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  auto sub = f.make_subsystem();
  f.scheduler->run_to_completion();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);
  auto chain = sub->get_cose_endorsements_chain(50);
  REQUIRE(chain.has_value());
  REQUIRE(chain->empty());
}

TEST_CASE("Reader: nullopt for uncovered seqno in Partial")
{
  SubsystemFixture f;
  ChainBuilder cb;
  // Pick a self-endorsement at seqno 100 so the topmost ends up with
  // earliest_endorsed_seq = 100 and a query at seqno 50 is genuinely
  // below the partial chain.
  cb.add_self({2, 100}).add_next({2, 100}, {4, 200});
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  f.historical->unavailable.insert(cb.write_versions.at(0));

  auto sub = f.make_subsystem();
  for (int i = 0; i < 30; ++i)
  {
    f.scheduler->fire_delayed_once();
  }
  f.scheduler->run_to_completion();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Partial);

  // earliest_endorsed_seq is the topmost's begin.seqno = 100.
  // A request strictly below that returns nullopt (we have no chain
  // for it; the caller fails the receipt request).
  REQUIRE_FALSE(sub->get_cose_endorsements_chain(50).has_value());
  // A request inside the topmost epoch returns a non-empty chain.
  auto chain = sub->get_cose_endorsements_chain(150);
  REQUIRE(chain.has_value());
  REQUIRE(chain->size() == 1);
}

TEST_CASE("Reader: get_trusted_identity_for boundary semantics")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200}).add_next({6, 201}, {6, 400});
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  auto sub = f.make_subsystem();
  f.scheduler->run_to_completion();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);

  // trusted_keys are at seqnos {1, 201, 401}
  // Below the earliest -> nullptr
  REQUIRE(sub->get_trusted_identity_for(0) == nullptr);
  // Exact boundary returns the key at that seqno
  REQUIRE(sub->get_trusted_identity_for(1) != nullptr);
  // Between boundaries: returns the most-recent <= seqno
  REQUIRE(sub->get_trusted_identity_for(100) != nullptr);
  REQUIRE(sub->get_trusted_identity_for(200) != nullptr);
  REQUIRE(sub->get_trusted_identity_for(201) != nullptr);
  // Far above last boundary -> returns the most-recent (current)
  REQUIRE(sub->get_trusted_identity_for(1000000) != nullptr);
}

TEST_CASE("Reader: get_trusted_keys returns partial map in Partial")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1})
    .add_next({2, 1}, {4, 200})
    .add_next({6, 201}, {6, 400})
    .add_next({8, 401}, {8, 600});
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  // Make all but the topmost unavailable.
  f.historical->unavailable = {
    cb.write_versions.at(0), cb.write_versions.at(1), cb.write_versions.at(2)};

  auto sub = f.make_subsystem();
  for (int i = 0; i < 30; ++i)
  {
    f.scheduler->fire_delayed_once();
  }
  f.scheduler->run_to_completion();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Partial);
  // Topmost + current-service: the only two keys whose endorsements
  // were validated.
  REQUIRE(sub->get_trusted_keys().size() == 2);
}

TEST_CASE("Done is terminal: no tasks queued after reaching Done")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200});
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);

  auto sub = f.make_subsystem();
  f.scheduler->run_to_completion();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);
  REQUIRE(f.scheduler->pending_delayed_count() == 0);
}

TEST_CASE("Chain walk exhausts retries on missing chunk and settles in Partial")
{
  SubsystemFixture f;
  ChainBuilder cb;
  // Topmost begins at seqno 100 so a request at seqno 50 is genuinely
  // below the validated suffix.
  cb.add_self({2, 100}).add_next({2, 100}, {4, 200});
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  // Predecessor chunk is missing during chain walk.
  f.historical->unavailable.insert(cb.write_versions.at(0));

  auto sub = f.make_subsystem();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Retry);

  // Drain delayed retries until the budget exhausts. schedule_retry
  // exits without queueing the next retry once the configured cap is
  // reached, so the loop terminates.
  int fired = 0;
  while (f.scheduler->pending_delayed_count() > 0)
  {
    f.scheduler->fire_delayed_once();
    ++fired;
  }
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Partial);
  REQUIRE(fired > 0);

  // Readers in Partial: chain reader returns nullopt for the missing
  // seqno (below validated suffix); trusted_keys is the suffix that
  // succeeded (topmost + current-service).
  REQUIRE_FALSE(sub->get_cose_endorsements_chain(50).has_value());
  REQUIRE(sub->get_trusted_keys().size() == 2);
}

// White-box invariant test: locks the contract that complete_fetching
// must be called only after current_service_from has been populated.
// Reaching that branch indicates a programmer error in a future
// refactor; we want a hard fail (matching the pre-PR fail_fetching
// behaviour) rather than a silent settle that leaves the subsystem
// usable-but-empty in a state that should be unreachable.
namespace
{
  class ExposedSubsystem : public ccf::NetworkIdentitySubsystem
  {
  public:
    using ccf::NetworkIdentitySubsystem::complete_fetching;
    using ccf::NetworkIdentitySubsystem::NetworkIdentitySubsystem;
  };
}

TEST_CASE(
  "complete_fetching with unset current_service_from is a hard invariant "
  "violation (Failed, not silent settle)")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1});
  f.use_identity_key(cb.current_key_pair());

  // Construct directly without start_with_config so we can drive
  // complete_fetching with a fresh subsystem whose current_service_from
  // is still nullopt.
  ExposedSubsystem sub(f.node_state, f.historical, f.identity, f.scheduler);

  REQUIRE(sub.endorsements_fetching_status() == ccf::FetchStatus::Retry);

  // Both target statuses must trip the invariant: Done and Partial
  // alike are illegitimate outcomes when the chain root is unknown.
  for (auto target : {ccf::FetchStatus::Done, ccf::FetchStatus::Partial})
  {
    REQUIRE_THROWS_AS(sub.complete_fetching(target), std::runtime_error);
    // Settles in Failed (set by fail_fetching), not in the requested
    // target_status.
    REQUIRE(sub.endorsements_fetching_status() == ccf::FetchStatus::Failed);
  }
}

// ------------------------------------------------------------------------
// PQ endorsements chain, fetched with the CLASSICAL one.
// ------------------------------------------------------------------------

TEST_CASE("PQ chain starts at the first service with a PQ identity")
{
  SubsystemFixture f;
  ChainBuilder cb;
  // Services created at 2.1, 6.201 and, current, 10.401
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200}).add_next({6, 201}, {8, 400});
  // The second service is the first with a PQ identity
  const PQChain pq(cb, 1);
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  wire_pq_chain(f, cb, pq);

  auto sub = f.make_subsystem();
  f.scheduler->run_to_completion();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);

  const auto pq_chain = sub->get_cose_endorsements_chain_pq(300);
  REQUIRE(pq_chain.has_value());
  REQUIRE(
    *pq_chain == ccf::CoseEndorsementsChain{pq.entries.at(2).endorsement});

  // The first service had no PQ identity
  REQUIRE_FALSE(sub->get_cose_endorsements_chain_pq(100).has_value());
  REQUIRE(sub->get_trusted_identity_for_pq(200) == nullptr);

  const auto current_chain = sub->get_cose_endorsements_chain_pq(500);
  REQUIRE(current_chain.has_value());
  REQUIRE(current_chain->empty());

  REQUIRE(pq_key_der_for(*sub, 201) == pq.key_der(0));
  REQUIRE(pq_key_der_for(*sub, 400) == pq.key_der(0));
  REQUIRE(pq_key_der_for(*sub, 401) == pq.key_der(1));
  REQUIRE(
    pq_keys_der(*sub) == PQKeysDer{{201, pq.key_der(0)}, {401, pq.key_der(1)}});

  // The classical chain covers every service
  REQUIRE(sub->get_trusted_keys().size() == 3);
  REQUIRE(sub->get_cose_endorsements_chain(100)->size() == 2);
}

TEST_CASE("PQ chain covers every service which has a PQ identity")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200}).add_next({6, 201}, {8, 400});
  const PQChain pq(cb, 0);
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  wire_pq_chain(f, cb, pq);

  auto sub = f.make_subsystem();
  f.scheduler->run_to_completion();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);

  const auto pq_chain = sub->get_cose_endorsements_chain_pq(100);
  REQUIRE(pq_chain.has_value());
  REQUIRE(
    *pq_chain ==
    ccf::CoseEndorsementsChain{
      pq.entries.at(2).endorsement, pq.entries.at(1).endorsement});
  REQUIRE(pq_chain->size() == sub->get_cose_endorsements_chain(100)->size());

  REQUIRE(pq_key_der_for(*sub, 1) == pq.key_der(0));
  REQUIRE(pq_key_der_for(*sub, 201) == pq.key_der(1));
  REQUIRE(pq_key_der_for(*sub, 1000) == pq.key_der(2));
}

TEST_CASE("PQ chain of the service which starts it is empty")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200});
  // Only the current service, created at 6.201, has a PQ identity
  const PQChain pq(cb, 1);
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  wire_pq_chain(f, cb, pq);

  auto sub = f.make_subsystem();
  f.scheduler->run_to_completion();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);

  REQUIRE_FALSE(sub->get_cose_endorsements_chain_pq(100).has_value());
  const auto current_chain = sub->get_cose_endorsements_chain_pq(201);
  REQUIRE(current_chain.has_value());
  REQUIRE(current_chain->empty());
  REQUIRE(sub->get_trusted_identity_for_pq(200) == nullptr);
  REQUIRE(pq_key_der_for(*sub, 201) == pq.key_der(0));
  REQUIRE(sub->get_cose_endorsements_chain(100)->size() == 1);
}

TEST_CASE("No PQ chain for a service without a PQ identity")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200}).add_next({6, 201}, {8, 400});
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);

  auto sub = f.make_subsystem();
  f.scheduler->run_to_completion();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);

  for (const ccf::SeqNo seqno : {100, 300, 500})
  {
    CAPTURE(seqno);
    REQUIRE_FALSE(sub->get_cose_endorsements_chain_pq(seqno).has_value());
    REQUIRE(sub->get_trusted_identity_for_pq(seqno) == nullptr);
  }
  REQUIRE(sub->get_trusted_keys_pq().empty());
  REQUIRE(sub->get_cose_endorsements_chain(100)->size() == 2);
}

TEST_CASE("A PQ endorsement outside the PQ chain fails fetching")
{
  SubsystemFixture f;
  ChainBuilder cb;
  // Services created at 2.1, 6.201, 10.401 and, current, 14.601
  cb.add_self({2, 1})
    .add_next({2, 1}, {4, 200})
    .add_next({6, 201}, {8, 400})
    .add_next({10, 401}, {12, 600});
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  // PQ endorsements of the first two services
  const PQChain older_pq(cb, 0);
  std::string expected_error;

  SUBCASE("Written by the service before the PQ self-endorsement")
  {
    const PQChain pq(cb, 2);
    wire_pq_chain(f, cb, pq);
    f.historical->pq_entries.emplace(
      cb.write_versions.at(1), older_pq.entries.at(1));
    expected_error =
      "PQ endorsements chain: a PQ endorsement was written with the classical "
      "endorsement for 2.1 - 4.200, which is older than the PQ "
      "self-endorsement at 10.401";
  }
  SUBCASE("Written by an older service than the PQ self-endorsement")
  {
    const PQChain pq(cb, 2);
    wire_pq_chain(f, cb, pq);
    f.historical->pq_entries.emplace(
      cb.write_versions.at(0), older_pq.entries.at(0));
    expected_error =
      "PQ endorsements chain: a PQ endorsement was written with the classical "
      "endorsement for 2.1 - null, which is older than the PQ "
      "self-endorsement at 10.401";
  }
  SUBCASE("Written before a current service without a PQ identity")
  {
    f.historical->pq_entries.emplace(
      cb.write_versions.at(2), older_pq.entries.at(2));
    expected_error =
      "PQ endorsements chain: a PQ endorsement was written with the classical "
      "endorsement for 6.201 - 8.400, but the current service has no PQ "
      "identity";
  }

  REQUIRE_THROWS_WITH_AS(
    { auto sub = f.make_subsystem(); },
    doctest::Contains(expected_error),
    std::runtime_error);
}

TEST_CASE("Classical chain continues past the start of the PQ chain")
{
  SubsystemFixture f;
  ChainBuilder cb;
  // Services created at 2.1, 6.201, 10.401 and, current, 14.601
  cb.add_self({2, 1})
    .add_next({2, 1}, {4, 200})
    .add_next({6, 201}, {8, 400})
    .add_next({10, 401}, {12, 600});
  // The third service is the first with a PQ identity, so the classical
  // chain has two more endorsements to fetch once the PQ one stops
  const PQChain pq(cb, 2);
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  wire_pq_chain(f, cb, pq);

  auto sub = f.make_subsystem();
  f.scheduler->run_to_completion();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);

  const auto pq_chain = sub->get_cose_endorsements_chain_pq(500);
  REQUIRE(pq_chain.has_value());
  REQUIRE(
    *pq_chain == ccf::CoseEndorsementsChain{pq.entries.at(3).endorsement});
  for (const ccf::SeqNo seqno : {100, 300})
  {
    CAPTURE(seqno);
    REQUIRE_FALSE(sub->get_cose_endorsements_chain_pq(seqno).has_value());
    REQUIRE(sub->get_trusted_identity_for_pq(seqno) == nullptr);
  }
  REQUIRE(
    pq_keys_der(*sub) == PQKeysDer{{401, pq.key_der(0)}, {601, pq.key_der(1)}});
  REQUIRE(sub->get_cose_endorsements_chain(100)->size() == 3);
}

TEST_CASE("PQ chain is read once the live KV reaches the current service")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200}).add_next({6, 201}, {6, 400});
  const PQChain pq(cb, 0);
  f.use_identity_key(cb.current_key_pair());

  // A joiner holds the current PQ key from the join response, while its live
  // KV still has the endorsements written when the previous service opened
  wire_partially_replayed_chain(f, cb, 1);
  f.node_state->pq_topmost = pq.entries.at(1);
  f.use_pq_identity_key(pq.keys.back());

  auto sub = f.make_subsystem();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Retry);
  REQUIRE(f.scheduler->pending_delayed_count() == 1);

  wire_chain(f, cb);
  wire_pq_chain(f, cb, pq);
  f.scheduler->fire_delayed_once();
  f.scheduler->run_to_completion();

  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);
  REQUIRE(
    pq_keys_der(*sub) ==
    PQKeysDer{{1, pq.key_der(0)}, {201, pq.key_der(1)}, {401, pq.key_der(2)}});
}

TEST_CASE("An inconsistent PQ chain fails fetching")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1}).add_next({2, 1}, {4, 200}).add_next({6, 201}, {8, 400});
  const PQChain pq(cb, 0);
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  wire_pq_chain(f, cb, pq);
  const auto middle_version = cb.write_versions.at(1);
  std::string expected_error;

  SUBCASE("Tampered PQ endorsement")
  {
    f.node_state->pq_topmost->endorsement.back() ^= 0xFF;
    expected_error =
      "PQ endorsements chain: COSE endorsement chain integrity is violated, "
      "endorsement from 6.201 to 8.400 failed signature verification";
  }
  SUBCASE("PQ endorsement signed by another PQ key")
  {
    f.node_state->pq_topmost->endorsing_key = pq.key_der(1);
    expected_error = "which is not the current PQ service public key";
  }
  SUBCASE("PQ endorsement written when the current service opened, no PQ key")
  {
    f.use_pq_identity_key(nullptr);
    expected_error = "the network identity of this node has no PQ key";
  }
  SUBCASE("Newest PQ endorsement whose entry disagrees with its signed epochs")
  {
    f.node_state->pq_topmost->endorsement_epoch_end = ccf::TxID{8, 399};
    expected_error = "range is invalid";
  }
  SUBCASE("PQ endorsement whose entry disagrees with its signed epochs")
  {
    f.historical->pq_entries.at(middle_version).endorsement_epoch_end =
      ccf::TxID{4, 199};
    expected_error = "range is invalid";
  }
  SUBCASE("PQ endorsement over other epochs than the classical one")
  {
    auto& endorsement = f.historical->pq_entries.at(middle_version);
    endorsement.endorsement_epoch_end = ccf::TxID{4, 199};
    endorsement.endorsement = ccf::cose::sign_endorsement(
      *pq.keys.at(1),
      1700000000,
      endorsement.endorsement_epoch_begin.to_str(),
      endorsement.endorsement_epoch_end->to_str(),
      std::vector<uint8_t>{0xaa, 0xbb, 0xcc, 0xdd},
      pq.key_der(0));
    expected_error = "does not match the classical endorsement";
  }
  SUBCASE("PQ link points back to its own write")
  {
    auto& endorsement = f.historical->pq_entries.at(middle_version);
    endorsement.previous_version = middle_version;
    expected_error = "Previous endorsement must precede its successor";
  }
  SUBCASE("PQ endorsement over another previous root than the classical")
  {
    auto& endorsement = f.historical->pq_entries.at(middle_version);
    endorsement.endorsement = ccf::cose::sign_endorsement(
      *pq.keys.at(1),
      1700000000,
      endorsement.endorsement_epoch_begin.to_str(),
      endorsement.endorsement_epoch_end->to_str(),
      std::vector<uint8_t>{0xaa, 0xbb, 0xcc, 0xde},
      pq.key_der(0));
    expected_error =
      "PQ endorsements chain: endorsement for 2.1 - 4.200 is signed over "
      "another previous ledger root";
  }
  SUBCASE("PQ and classical endorsements both without a previous root")
  {
    auto& endorsement = f.historical->pq_entries.at(middle_version);
    endorsement.endorsement = ccf::cose::sign_endorsement(
      *pq.keys.at(1),
      1700000000,
      endorsement.endorsement_epoch_begin.to_str(),
      endorsement.endorsement_epoch_end->to_str(),
      {},
      pq.key_der(0));
    auto& classical = f.historical->entries.at(middle_version);
    classical.endorsement = ccf::cose::sign_endorsement(
      *cb.service_keys.at(1),
      1700000000,
      classical.endorsement_epoch_begin.to_str(),
      classical.endorsement_epoch_end->to_str(),
      {},
      cb.service_keys.at(0)->public_key_der());
    expected_error =
      "PQ endorsements chain: endorsement for 2.1 - 4.200 is not signed over "
      "a previous ledger root";
  }
  SUBCASE("No PQ endorsement where the newer PQ endorsement points")
  {
    f.historical->pq_entries.erase(middle_version);
    expected_error =
      "no PQ endorsement was written with the classical endorsement for "
      "2.1 - 4.200";
  }
  SUBCASE("PQ self-endorsement of an epoch which no PQ endorsement covers")
  {
    f.historical->pq_entries.at(cb.write_versions.at(0))
      .endorsement_epoch_begin = ccf::TxID{2, 2};
    expected_error =
      "PQ endorsements chain: fetched self-endorsement at 2.2 which has not "
      "been seen";
  }
  SUBCASE("Tampered PQ self-endorsement")
  {
    f.historical->pq_entries.at(cb.write_versions.at(0)).endorsement.back() ^=
      0xFF;
    expected_error =
      "PQ endorsements chain: Self-endorsement at 2.1 failed signature "
      "verification";
  }
  SUBCASE("PQ back-endorsement passed off as a self-endorsement")
  {
    // Would stop the PQ chain before its oldest endorsements are reached
    auto& endorsement = f.historical->pq_entries.at(middle_version);
    endorsement.previous_version = std::nullopt;
    endorsement.endorsement_epoch_begin = ccf::TxID{6, 201};
    endorsement.endorsement_epoch_end = std::nullopt;
    f.historical->pq_entries.erase(cb.write_versions.at(0));
    expected_error =
      "PQ endorsements chain: Self-endorsement at 6.201 endorses public key "
      "sha256:";
  }
  SUBCASE("PQ endorsement over a key which is not an ML-DSA key")
  {
    auto& endorsement = f.node_state->pq_topmost.value();
    endorsement.endorsement = ccf::cose::sign_endorsement(
      *pq.keys.at(2),
      1700000000,
      endorsement.endorsement_epoch_begin.to_str(),
      endorsement.endorsement_epoch_end->to_str(),
      std::vector<uint8_t>{0xaa, 0xbb, 0xcc, 0xdd},
      cb.current_key_pair()->public_key_der());
    expected_error = "PQ endorsements chain: Expected an ML-DSA key";
  }
  SUBCASE("PQ endorsement which endorses another key")
  {
    // Signed by the current PQ key, over a key which did not sign the PQ
    // endorsement before it
    auto& endorsement = f.node_state->pq_topmost.value();
    endorsement.endorsement = ccf::cose::sign_endorsement(
      *pq.keys.at(2),
      1700000000,
      endorsement.endorsement_epoch_begin.to_str(),
      endorsement.endorsement_epoch_end->to_str(),
      std::vector<uint8_t>{0xaa, 0xbb, 0xcc, 0xdd},
      ccf::crypto::make_mldsa_key_pair(
        ccf::crypto::MLDSAParameterSet::ML_DSA_44)
        ->public_key_der());
    expected_error = "doesn't chain with the previous endorsement";
  }

  auto sub = std::make_unique<ccf::NetworkIdentitySubsystem>(
    f.node_state, f.historical, f.identity, f.scheduler);
  REQUIRE_THROWS_WITH_AS(
    sub->start_with_config(SubsystemFixture::default_config()),
    doctest::Contains(expected_error),
    std::runtime_error);
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Failed);
  REQUIRE_THROWS_AS(
    (void)sub->get_cose_endorsements_chain_pq(100),
    ccf::IdentityHistoryNotFetched);
  REQUIRE_THROWS_AS(
    (void)sub->get_cose_endorsements_chain(100),
    ccf::IdentityHistoryNotFetched);
}

TEST_CASE("An inconsistent PQ chain fails fetching in Partial")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1})
    .add_next({2, 1}, {4, 200})
    .add_next({6, 201}, {6, 400})
    .add_next({8, 401}, {8, 600});
  const PQChain pq(cb, 0);
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  wire_pq_chain(f, cb, pq);
  f.historical->unavailable = {
    cb.write_versions.at(0), cb.write_versions.at(1)};
  f.node_state->pq_topmost->endorsement.back() ^= 0xFF;

  auto sub = f.make_subsystem();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Retry);
  REQUIRE_THROWS_WITH_AS(
    f.scheduler->run_to_completion(),
    doctest::Contains("failed signature verification"),
    std::runtime_error);
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Failed);
}

TEST_CASE("PQ chain which ends before the classical one settles as Partial")
{
  SubsystemFixture f;
  ChainBuilder cb;
  // Services created at 2.1, 6.201, 8.401 and, current, 10.601
  cb.add_self({2, 1})
    .add_next({2, 1}, {4, 200})
    .add_next({6, 201}, {6, 400})
    .add_next({8, 401}, {8, 600});
  // The third service is the first with a PQ identity, so the PQ chain
  // reaches its self-endorsement before the classical one misses an entry
  const PQChain pq(cb, 2);
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  wire_pq_chain(f, cb, pq);
  f.historical->unavailable = {cb.write_versions.at(1)};

  SUBCASE("PQ self-endorsement is validated")
  {
    auto sub = f.make_subsystem();
    while (f.scheduler->pending_delayed_count() > 0)
    {
      f.scheduler->fire_delayed_once();
    }
    REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Partial);
    REQUIRE(
      pq_keys_der(*sub) ==
      PQKeysDer{{401, pq.key_der(0)}, {601, pq.key_der(1)}});
  }

  SUBCASE("Tampered PQ self-endorsement fails fetching")
  {
    f.historical->pq_entries.at(cb.write_versions.at(2)).endorsement.back() ^=
      0xFF;

    auto sub = f.make_subsystem();
    REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Retry);
    REQUIRE_THROWS_WITH_AS(
      f.scheduler->run_to_completion(),
      doctest::Contains(
        "Self-endorsement at 8.401 failed signature verification"),
      std::runtime_error);
    REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Failed);
  }
}

TEST_CASE("PQ chain is the validated suffix in Partial")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1})
    .add_next({2, 1}, {4, 200})
    .add_next({6, 201}, {6, 400})
    .add_next({8, 401}, {8, 600});
  const PQChain pq(cb, 0);
  f.use_identity_key(cb.current_key_pair());
  wire_chain(f, cb);
  wire_pq_chain(f, cb, pq);
  f.historical->unavailable = {
    cb.write_versions.at(0), cb.write_versions.at(1)};

  auto sub = f.make_subsystem();
  while (f.scheduler->pending_delayed_count() > 0)
  {
    f.scheduler->fire_delayed_once();
  }
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Partial);

  const auto pq_chain = sub->get_cose_endorsements_chain_pq(300);
  REQUIRE(pq_chain.has_value());
  REQUIRE(
    *pq_chain ==
    ccf::CoseEndorsementsChain{
      pq.entries.at(3).endorsement, pq.entries.at(2).endorsement});
  REQUIRE_FALSE(sub->get_cose_endorsements_chain_pq(100).has_value());
  REQUIRE(pq_key_der_for(*sub, 201) == pq.key_der(1));
  REQUIRE(sub->get_trusted_identity_for_pq(200) == nullptr);
  REQUIRE(
    pq_keys_der(*sub) ==
    PQKeysDer{
      {201, pq.key_der(1)}, {401, pq.key_der(2)}, {601, pq.key_der(3)}});
}

TEST_CASE("PQ readers wait for identity history fetching")
{
  SubsystemFixture f;
  f.node_state->part_of_network = false;
  auto sub = f.make_subsystem();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Retry);
  REQUIRE_THROWS_AS(
    (void)sub->get_cose_endorsements_chain_pq(1),
    ccf::IdentityHistoryNotFetched);
  REQUIRE_THROWS_AS(
    (void)sub->get_trusted_identity_for_pq(1), ccf::IdentityHistoryNotFetched);
  REQUIRE_THROWS_AS(
    (void)sub->get_trusted_keys_pq(), ccf::IdentityHistoryNotFetched);
}

TEST_CASE("Reject unpublished and stale PQ endorsements")
{
  StoreNodeStateAccessor node_state;
  const ccf::TxID first_create_txid{2, 1};
  const ccf::TxID second_create_txid{4, 10};

  ccf::CoseEndorsement classical;
  classical.endorsement_epoch_begin = first_create_txid;
  classical.endorsement = {1};
  ccf::CoseEndorsement pq;
  pq.endorsement_epoch_begin = first_create_txid;
  pq.endorsement = {2};

  INFO("A paired endorsement cannot substitute for publishing the PQ identity");
  node_state.commit_service(
    ccf::ServiceStatus::OPEN, first_create_txid, classical, pq);
  REQUIRE_THROWS_WITH_AS(
    node_state.get_current_service_identity(),
    doctest::Contains("does not match the published identity"),
    std::logic_error);

  INFO("A later opening which writes CLASSICAL only is rejected");
  classical.endorsement_epoch_begin = second_create_txid;
  classical.endorsement = {3};
  node_state.commit_service(
    ccf::ServiceStatus::OPEN, second_create_txid, classical);
  REQUIRE_THROWS_WITH_AS(
    node_state.get_current_service_identity(),
    doctest::Contains(
      "The PQ previous service identity endorsement was written at"),
    std::logic_error);
}

TEST_CASE("A service without a PQ identity has no current PQ endorsement")
{
  StoreNodeStateAccessor node_state;
  const ccf::TxID create_txid{2, 1};
  ccf::CoseEndorsement classical;
  classical.endorsement_epoch_begin = create_txid;
  classical.endorsement = {1};

  node_state.commit_service(ccf::ServiceStatus::OPEN, create_txid, classical);
  const auto current = node_state.get_current_service_identity();
  REQUIRE(current.endorsement.has_value());
  REQUIRE_FALSE(current.pq_endorsement.has_value());
}

namespace
{
  // Consecutive services written by InternalTablesAccess, as a node creates
  // and opens them, with the fetcher reading what each opening wrote
  struct WrittenServices
  {
    using Keys = ccf::test::ServiceKeys;

    SubsystemFixture f;
    std::shared_ptr<StoreNodeStateAccessor> node_state =
      std::make_shared<StoreNodeStateAccessor>();
    ccf::MerkleTreeHistory tree;
    size_t count = 0;

    void create_and_open(
      const Keys& keys, const ccf::TxID& create_txid, bool with_pq = true)
    {
      const auto cert = ccf::test::create_and_open_service(
        *node_state->store,
        keys,
        create_txid,
        with_pq,
        count != 0 ? std::make_optional(tree.get_root()) : std::nullopt);
      tree.append(ccf::crypto::Sha256Hash(cert.str()));
      ++count;

      // The historical state at a version holds what that transaction wrote
      auto tx = node_state->store->create_read_only_tx();
      auto* endorsements = tx.ro<ccf::PreviousServiceIdentityEndorsement>(
        ccf::Tables::PREVIOUS_SERVICE_IDENTITY_ENDORSEMENT);
      const auto version =
        endorsements
          ->get_version_of_previous_write(ccf::IdentityType::CLASSICAL)
          .value();
      f.historical->entries.emplace(
        version, endorsements->get(ccf::IdentityType::CLASSICAL).value());
      if (
        endorsements->get_version_of_previous_write(ccf::IdentityType::PQ) ==
        version)
      {
        f.historical->pq_entries.emplace(
          version, endorsements->get(ccf::IdentityType::PQ).value());
      }

      f.use_identity_key(keys.key);
      f.identity->cert = cert;
      f.use_pq_identity_key(with_pq ? keys.pq_key : nullptr);
    }

    std::unique_ptr<ccf::NetworkIdentitySubsystem> fetch()
    {
      auto sub = std::make_unique<ccf::NetworkIdentitySubsystem>(
        node_state, f.historical, f.identity, f.scheduler);
      sub->start_with_config(SubsystemFixture::default_config());
      f.scheduler->run_to_completion();
      REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);
      return sub;
    }
  };

  using KeysDer = std::map<ccf::SeqNo, std::vector<uint8_t>>;

  KeysDer keys_der(const ccf::NetworkIdentitySubsystemInterface& sub)
  {
    KeysDer keys;
    for (const auto& [seqno, key] : sub.get_trusted_keys())
    {
      keys.emplace(seqno, key->public_key_der());
    }
    return keys;
  }
}

TEST_CASE("A published PQ identity requires its endorsement")
{
  WrittenServices services;
  const WrittenServices::Keys first;
  services.create_and_open(first, {.view = 2, .seqno = 1});
  auto tx = services.node_state->store->create_tx();
  tx.rw<ccf::PreviousServiceIdentityEndorsement>(
      ccf::Tables::PREVIOUS_SERVICE_IDENTITY_ENDORSEMENT)
    ->remove(ccf::IdentityType::PQ);
  REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  REQUIRE_THROWS_WITH_AS(
    services.node_state->get_current_service_identity(),
    doctest::Contains("Missing endorsement"),
    std::logic_error);
}

TEST_CASE("A joiner selects its serving keys from the committed service")
{
  WrittenServices services;
  const WrittenServices::Keys first;
  services.create_and_open(first, {2, 1});
  auto tx = services.node_state->store->create_read_only_tx();
  const auto service = tx.ro<ccf::Service>(ccf::Tables::SERVICE)->get().value();
  services.f.identity->pq_cert = service.pq_cert;
  services.f.identity =
    ccf::NetworkIdentity::from_join_response(*services.f.identity);
  auto& identity = *services.f.identity;
  REQUIRE(identity.get_held_key());
  REQUIRE(identity.get_held_pq_key());
  REQUIRE_FALSE(identity.get_key_pair());
  REQUIRE_FALSE(identity.get_pq_key_pair());
  REQUIRE_THROWS_AS(
    (void)identity.renew_certificate("20240101000000Z", 365), std::logic_error);
  REQUIRE_FALSE(identity.renew_pq_certificate("20240101000000Z", 365));
  REQUIRE_FALSE(nlohmann::json(identity).contains("pq_priv_key"));

  const ccf::NetworkIdentity previous(
    "CN=previous",
    ccf::crypto::CurveID::SECP384R1,
    ccf::crypto::MLDSAParameterSet::ML_DSA_65,
    "20240101000000Z",
    365);
  identity.set_committed_certificates(previous.cert, previous.pq_cert);
  REQUIRE_FALSE(identity.get_key_pair());
  REQUIRE_FALSE(identity.get_pq_key_pair());

  SUBCASE("Replay sees a paired opening before its service hook")
  {
    auto sub = std::make_unique<ccf::NetworkIdentitySubsystem>(
      services.node_state,
      services.f.historical,
      services.f.identity,
      services.f.scheduler);
    sub->start_with_config();
    REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Retry);
    identity.set_committed_certificates(service.cert, service.pq_cert);
    services.f.scheduler->run_to_completion();
    REQUIRE(sub->get_trusted_identity_for_pq(1));
  }
  SUBCASE("Verified snapshot already includes the opening")
  {
    identity.set_committed_certificates(service.cert, service.pq_cert);
    REQUIRE(services.fetch()->get_trusted_identity_for_pq(1));
  }
  REQUIRE(identity.get_key_pair());
  REQUIRE(
    identity.get_key_pair()->public_key_der() == first.key->public_key_der());
  REQUIRE(identity.get_pq_key_pair());
  REQUIRE(
    identity.get_pq_key_pair()->public_key_der() ==
    first.pq_key->public_key_der());
  REQUIRE(nlohmann::json(identity).contains("pq_priv_key"));
}

TEST_CASE("PQ trust begins at committed activation, including during replay")
{
  for (bool joining : {false, true})
  {
    CAPTURE(joining);
    WrittenServices services;
    const WrittenServices::Keys first;
    services.create_and_open(first, {.view = 2, .seqno = 1}, false);
    auto& store = *services.node_state->store;
    store.compact(store.current_version());
    const auto initial_cert = services.f.identity->cert;
    if (joining)
    {
      services.f.use_pq_identity_key(first.pq_key);
      services.f.identity->pq_cert = first.pq_key->self_sign(
        "CN=test", "20240101000000Z", "20250101000000Z");
      services.f.identity =
        ccf::NetworkIdentity::from_join_response(*services.f.identity);
    }
    auto& identity = *services.f.identity;
    const auto key = joining ? identity.get_held_pq_key() :
                               identity.get_or_create_held_pq_key(
                                 ccf::crypto::MLDSAParameterSet::ML_DSA_65);
    REQUIRE(key);
    identity.set_committed_certificates(initial_cert, std::nullopt);
    REQUIRE(identity.get_key_pair());
    REQUIRE_FALSE(identity.get_pq_key_pair());
    REQUIRE_FALSE(nlohmann::json(identity).contains("pq_priv_key"));
    auto live = services.fetch();
    REQUIRE(live->get_trusted_keys_pq().empty());
    const auto prefix = store.current_txid();
    auto tx = store.create_tx();
    ccf::InternalTablesAccess::activate_pq_service_identity(
      tx, key, "20240101000000Z", 365);
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    const ccf::SeqNo activation = tx.commit_version();
    REQUIRE(live->get_trusted_keys_pq().empty());
    auto during = std::make_unique<ccf::NetworkIdentitySubsystem>(
      services.node_state,
      services.f.historical,
      services.f.identity,
      services.f.scheduler);
    during->start_with_config();
    REQUIRE(during->endorsements_fetching_status() == ccf::FetchStatus::Retry);
    if (joining)
    {
      store.rollback_to = prefix;
      services.f.scheduler->fire_delayed_once();
      REQUIRE_FALSE(store.rollback_to.has_value());
      REQUIRE(during->endorsements_fetching_status() == ccf::FetchStatus::Done);
      REQUIRE(during->get_trusted_keys_pq().empty());
      REQUIRE(live->get_trusted_keys_pq().empty());
      auto retry = store.create_tx();
      ccf::InternalTablesAccess::activate_pq_service_identity(
        retry, key, "20240101000000Z", 365);
      REQUIRE(retry.commit() == ccf::kv::CommitResult::SUCCESS);
      REQUIRE(retry.commit_version() == tx.commit_version());
    }
    store.compact(activation);
    REQUIRE_FALSE(identity.get_pq_key_pair());
    if (!joining)
    {
      services.f.scheduler->fire_delayed_once();
      REQUIRE(
        during->endorsements_fetching_status() == ccf::FetchStatus::Retry);
      REQUIRE(live->get_trusted_keys_pq().empty());
    }
    auto read = store.create_read_only_tx();
    const auto service = read.ro<ccf::Service>(ccf::Tables::SERVICE)->get();
    identity.set_committed_certificates(service->cert, service->pq_cert);
    REQUIRE(
      identity.get_pq_key_pair()->public_key_der() == key->public_key_der());
    const auto reads = services.node_state->identity_reads;
    const auto queued = services.f.scheduler->pending_delayed_count();
    live->on_pq_service_commit();
    live->on_pq_service_commit();
    REQUIRE(services.f.scheduler->pending_delayed_count() == queued + 1);
    during->on_pq_service_commit();
    REQUIRE_THROWS_AS(
      (void)live->get_trusted_identity_for_pq(activation),
      ccf::IdentityHistoryNotFetched);
    REQUIRE_THROWS_AS(
      (void)live->get_cose_endorsements_chain_pq(activation),
      ccf::IdentityHistoryNotFetched);
    REQUIRE_THROWS_AS(
      (void)live->get_trusted_keys_pq(), ccf::IdentityHistoryNotFetched);
    REQUIRE(live->get_trusted_identity_for(activation));
    REQUIRE(services.node_state->identity_reads == reads);
    services.f.scheduler->fire_delayed_once();
    REQUIRE(services.node_state->identity_reads == reads + 2);
    live->on_pq_service_commit();
    REQUIRE(services.f.scheduler->pending_delayed_count() == 0);
    auto replayed = services.fetch();
    const auto published_reads = services.node_state->identity_reads;
    for (const auto* sub : {live.get(), during.get(), replayed.get()})
    {
      REQUIRE(
        pq_keys_der(*sub) == PQKeysDer{{activation, key->public_key_der()}});
      REQUIRE_FALSE(sub->get_trusted_identity_for_pq(activation - 1));
      REQUIRE_FALSE(sub->get_cose_endorsements_chain_pq(activation - 1));
      REQUIRE(sub->get_trusted_identity_for_pq(activation));
      REQUIRE(sub->get_cose_endorsements_chain_pq(activation)->empty());
    }
    REQUIRE(services.node_state->identity_reads == published_reads);
  }
}

TEST_CASE("PQ publication retries unavailable reads but rejects bad evidence")
{
  SubsystemFixture f;
  ChainBuilder cb;
  cb.add_self({2, 1});
  f.use_identity_key(cb.current_key_pair());
  f.node_state->current_service_from = ccf::TxID{2, 1};
  f.node_state->topmost = cb.topmost_entry();
  auto sub = f.make_subsystem();
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Done);
  sub->on_pq_service_commit();
  f.node_state->current_service_from.reset();
  REQUIRE(f.scheduler->fire_delayed_once() == 1);
  REQUIRE_THROWS_AS(
    (void)sub->get_trusted_keys_pq(), ccf::IdentityHistoryNotFetched);
  f.node_state->identity_error = "Invalid PQ endorsement";
  REQUIRE_THROWS_WITH_AS(
    f.scheduler->fire_delayed_once(),
    doctest::Contains("Invalid PQ endorsement"),
    std::runtime_error);
  REQUIRE(sub->endorsements_fetching_status() == ccf::FetchStatus::Failed);
}

TEST_CASE("Endorsements written by consecutive services are fetched")
{
  WrittenServices services;
  const WrittenServices::Keys first;
  const WrittenServices::Keys second;
  const WrittenServices::Keys third;

  SUBCASE("PQ identity from the first service")
  {
    services.create_and_open(first, {2, 1});
    services.create_and_open(second, {4, 10});
    services.create_and_open(third, {6, 20});
    const auto sub = services.fetch();

    REQUIRE(
      keys_der(*sub) ==
      KeysDer{
        {1, first.key->public_key_der()},
        {10, second.key->public_key_der()},
        {20, third.key->public_key_der()}});
    REQUIRE(
      pq_keys_der(*sub) ==
      PQKeysDer{
        {1, first.pq_key->public_key_der()},
        {10, second.pq_key->public_key_der()},
        {20, third.pq_key->public_key_der()}});
    REQUIRE(sub->get_cose_endorsements_chain(5)->size() == 2);
    REQUIRE(sub->get_cose_endorsements_chain_pq(5)->size() == 2);
  }

  SUBCASE("PQ identity introduced by a recovery")
  {
    services.create_and_open(first, {2, 1}, false);
    services.create_and_open(second, {4, 10});
    services.create_and_open(third, {6, 20});
    const auto sub = services.fetch();

    REQUIRE(keys_der(*sub).size() == 3);
    REQUIRE(
      pq_keys_der(*sub) ==
      PQKeysDer{
        {10, second.pq_key->public_key_der()},
        {20, third.pq_key->public_key_der()}});
    REQUIRE(sub->get_cose_endorsements_chain(5)->size() == 2);
    REQUIRE_FALSE(sub->get_cose_endorsements_chain_pq(5).has_value());
    REQUIRE(sub->get_cose_endorsements_chain_pq(15)->size() == 1);
  }

  SUBCASE("PQ activated after opening, then recovered twice")
  {
    services.create_and_open(first, {.view = 2, .seqno = 1}, false);
    auto& store = *services.node_state->store;
    auto tx = store.create_tx();
    ccf::InternalTablesAccess::activate_pq_service_identity(
      tx, first.pq_key, "20240101000000Z", 365);
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    const ccf::SeqNo activation = tx.commit_version();
    auto read = store.create_read_only_tx();
    const auto written = read
                           .ro<ccf::PreviousServiceIdentityEndorsement>(
                             ccf::Tables::PREVIOUS_SERVICE_IDENTITY_ENDORSEMENT)
                           ->get(ccf::IdentityType::PQ);
    if (!written)
    {
      FAIL("Missing PQ activation endorsement");
      return;
    }
    auto& self = services.f.historical->pq_entries[activation];
    self = *written;
    services.create_and_open(second, {.view = 4, .seqno = 10});
    services.create_and_open(third, {.view = 6, .seqno = 20});

    SUBCASE("Divergent PQ link points to a paired write")
    {
      auto& entries = services.f.historical->entries;
      entries.emplace(activation, entries.begin()->second);
      REQUIRE_THROWS_WITH_AS(
        services.fetch(),
        doctest::Contains("Expected a standalone PQ self-endorsement"),
        std::runtime_error);
      return;
    }
    SUBCASE("A missing activation does not stop classical validation")
    {
      services.f.historical->unavailable.insert(activation);
      ccf::NetworkIdentitySubsystem sub(
        services.node_state,
        services.f.historical,
        services.f.identity,
        services.f.scheduler);
      sub.start_with_config(SubsystemFixture::default_config());
      SUBCASE("The classical self-endorsement is still checked")
      {
        services.f.historical->entries.begin()->second.endorsement.back() ^= 1;
        REQUIRE_THROWS_WITH_AS(
          services.f.scheduler->run_to_completion(),
          doctest::Contains("failed signature verification"),
          std::runtime_error);
        REQUIRE(sub.endorsements_fetching_status() == ccf::FetchStatus::Failed);
      }
      SUBCASE("The partial PQ chain still starts at activation")
      {
        services.f.scheduler->run_to_completion();
        REQUIRE(
          sub.endorsements_fetching_status() == ccf::FetchStatus::Partial);
        REQUIRE(sub.get_trusted_identity_for(1));
        REQUIRE_FALSE(sub.get_trusted_identity_for_pq(activation - 1));
        REQUIRE(sub.get_trusted_identity_for_pq(activation));
      }
      return;
    }
    SUBCASE("The standalone endorsement is validated")
    {
      self.endorsement.back() ^= 1;
      REQUIRE_THROWS_WITH_AS(
        services.fetch(),
        doctest::Contains("failed signature verification"),
        std::runtime_error);
      return;
    }
    SUBCASE("Both chains survive recovery")
    {
      const auto sub = services.fetch();
      REQUIRE(
        pq_keys_der(*sub) ==
        PQKeysDer{
          {activation, first.pq_key->public_key_der()},
          {10, second.pq_key->public_key_der()},
          {20, third.pq_key->public_key_der()}});
      const auto classical = sub->get_cose_endorsements_chain(1);
      REQUIRE((classical && classical->size() == 2));
      REQUIRE_FALSE(sub->get_cose_endorsements_chain_pq(activation - 1));
      const auto pq = sub->get_cose_endorsements_chain_pq(activation);
      REQUIRE((pq && pq->size() == 2));
    }
  }
}

TEST_CASE("NetworkIdentity carries an ML-DSA identity when the build has one")
{
  const std::string valid_from = "20240101000000Z";
  // A non-default parameter set shows the configured choice is honoured
  const auto parameter_set = ccf::crypto::MLDSAParameterSet::ML_DSA_44;
  const ccf::NetworkIdentity identity(
    "CN=Test Service,O=CCF",
    ccf::crypto::CurveID::SECP384R1,
    parameter_set,
    valid_from,
    365);
  const auto classical = ccf::crypto::make_verifier(identity.cert);

  const auto json = nlohmann::json(identity);
  REQUIRE(json.contains("pq_cert"));
  REQUIRE(json.contains("pq_priv_key"));
  REQUIRE(json.get<ccf::NetworkIdentity>() == identity);

  REQUIRE(identity.pq_cert.has_value());
  REQUIRE(identity.pq_priv_key.has_value());
  const auto pq = ccf::crypto::make_verifier(identity.pq_cert.value());
  REQUIRE(pq->is_self_signed());
  REQUIRE(pq->subject_der() == classical->subject_der());
  REQUIRE(pq->validity_period() == classical->validity_period());
  REQUIRE(
    ccf::crypto::make_mldsa_key_pair(
      identity.pq_priv_key.value(), parameter_set)
      ->public_key_der() == pq->public_key_der());
  const auto key_pair = identity.get_pq_key_pair();
  REQUIRE(key_pair != nullptr);
  REQUIRE(key_pair->get_parameter_set() == parameter_set);
  REQUIRE(key_pair->public_key_der() == pq->public_key_der());
}

TEST_CASE("NetworkIdentity exposes a held key only after activation commits")
{
  const std::string valid_from = "20260101000000Z";
  const auto parameter_set = ccf::crypto::MLDSAParameterSet::ML_DSA_44;
  ccf::NetworkIdentity identity;
  const auto key = ccf::crypto::make_ec_key_pair();
  identity.priv_key = key->private_key_pem();
  identity.cert =
    key->self_sign("CN=Test Service", valid_from, "20270101000000Z");
  REQUIRE(identity.get_held_pq_key() == nullptr);
  REQUIRE(identity.get_pq_key_pair() == nullptr);
  const auto pending = identity.get_or_create_held_pq_key(parameter_set);
  REQUIRE(pending != nullptr);
  REQUIRE(pending->get_parameter_set() == parameter_set);
  identity.set_committed_certificates(identity.cert, std::nullopt);
  REQUIRE(identity.get_or_create_held_pq_key(parameter_set) == pending);
  REQUIRE(identity.get_pq_key_pair() == nullptr);
  REQUIRE_FALSE(identity.renew_pq_certificate(valid_from, 30).has_value());
  const ccf::NetworkIdentity before(identity);
  REQUIRE(before.get_held_pq_key() == nullptr);
  REQUIRE(before == identity);
  const auto json = nlohmann::json(identity);
  REQUIRE_FALSE(json.contains("pq_priv_key"));
  REQUIRE_FALSE(json.contains("pq_cert"));
  REQUIRE(json == nlohmann::json(before));

  const auto other = ccf::crypto::make_mldsa_key_pair(parameter_set);
  REQUIRE_THROWS_AS(
    identity.set_committed_certificates(
      identity.cert,
      other->self_sign("CN=Test Service", valid_from, "20270101000000Z")),
    std::logic_error);
  REQUIRE(identity == before);
  REQUIRE(identity.get_held_pq_key() == pending);

  const auto cert =
    pending->self_sign("CN=Test Service", valid_from, "20270101000000Z");
  identity.set_committed_certificates(identity.cert, cert);
  REQUIRE(identity.get_held_pq_key() == pending);
  REQUIRE_THROWS_AS(
    static_cast<void>(identity.get_or_create_held_pq_key(parameter_set)),
    std::logic_error);
  REQUIRE(
    identity.get_pq_key_pair()->public_key_der() == pending->public_key_der());
  REQUIRE(identity.pq_cert == cert);
  REQUIRE(before.get_pq_key_pair() == nullptr);
  const ccf::NetworkIdentity after(identity);
  REQUIRE(after == identity);
  REQUIRE(nlohmann::json(after).get<ccf::NetworkIdentity>() == identity);
}

TEST_CASE("A classical-only NetworkIdentity has no PQ key pair")
{
  ccf::NetworkIdentity identity;
  identity.priv_key = ccf::crypto::make_ec_key_pair()->private_key_pem();
  REQUIRE(identity.get_key_pair() != nullptr);
  REQUIRE(identity.get_pq_key_pair() == nullptr);
}

TEST_CASE(
  "NetworkIdentity renews its ML-DSA certificate like the classical one")
{
  ccf::NetworkIdentity identity(
    "CN=Test Service,O=CCF",
    ccf::crypto::CurveID::SECP384R1,
    ccf::crypto::MLDSAParameterSet::ML_DSA_65,
    "20240101000000Z",
    1);

  const std::string renewed_from = "20250101000000Z";
  const auto classical =
    ccf::crypto::make_verifier(identity.renew_certificate(renewed_from, 30));
  const auto renewed = identity.renew_pq_certificate(renewed_from, 30);

  REQUIRE(renewed.has_value());
  const auto pq = ccf::crypto::make_verifier(renewed.value());
  const auto initial = ccf::crypto::make_verifier(identity.pq_cert.value());
  REQUIRE(pq->is_self_signed());
  REQUIRE(pq->subject_der() == classical->subject_der());
  REQUIRE(pq->validity_period() == classical->validity_period());
  REQUIRE(pq->validity_period() != initial->validity_period());
  REQUIRE(pq->public_key_der() == initial->public_key_der());

  REQUIRE_FALSE(
    ccf::NetworkIdentity().renew_pq_certificate(renewed_from, 30).has_value());
}

TEST_CASE("NetworkIdentity certificates can be renewed while they are read")
{
  ccf::NetworkIdentity identity(
    "CN=Test Service,O=CCF",
    ccf::crypto::CurveID::SECP384R1,
    ccf::crypto::MLDSAParameterSet::ML_DSA_65,
    "20240101000000Z",
    1);

  using Certificates =
    std::pair<ccf::crypto::Pem, std::optional<ccf::crypto::Pem>>;
  const Certificates initial{identity.cert, identity.pq_cert};
  const std::string renewed_from = "20250101000000Z";
  const Certificates renewed{
    identity.renew_certificate(renewed_from, 30),
    identity.renew_pq_certificate(renewed_from, 30)};
  REQUIRE(renewed != initial);

  constexpr size_t iterations = 10'000;
  std::latch start(1);
  std::thread renewer([&]() {
    start.wait();
    for (size_t i = 0; i < iterations; ++i)
    {
      const auto& next = i % 2 == 0 ? renewed : initial;
      auto certs = identity.locked_certs_mut();
      certs.cert = next.first;
      certs.pq_cert = next.second;
    }
  });

  // Both certificates are always those of one renewal, whether read under
  // the lock or from a copy of the identity
  bool consistent = true;
  start.count_down();
  for (size_t i = 0; i < iterations; ++i)
  {
    Certificates read;
    {
      const auto certs = identity.locked_certs();
      read = {certs.cert, certs.pq_cert};
    }
    const ccf::NetworkIdentity copy(identity);
    const Certificates copied{copy.cert, copy.pq_cert};
    consistent = consistent && (read == initial || read == renewed) &&
      (copied == initial || copied == renewed);
  }
  renewer.join();
  REQUIRE(consistent);
}
