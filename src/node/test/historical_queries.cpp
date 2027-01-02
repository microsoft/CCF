// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#define OVERRIDE_MAX_HISTORY_LEN 4

#include "node/historical_queries.h"

#include "ccf/crypto/rsa_key_pair.h"
#include "ccf/ds/join.h"
#include "ccf/ds/locking.h"
#include "ccf/endpoints/common_auth_policies.h"
#include "ccf/historical_queries_adapter.h"
#include "ccf/historical_queries_utils.h"
#include "ccf/receipt.h"
#include "consensus/test/ledger_stub.h"
#include "crypto/cbor_helpers.h"
#include "crypto/cbor_tags.h"
#include "crypto/openssl/hash.h"
#include "crypto/test/cbor_printer.h"
#include "kv/null_encryptor.h"
#include "kv/test/stub_consensus.h"
#include "node/history.h"
#include "node/identity.h"
#include "node/internal_tables_access.h"
#include "node/rpc/frontend.h"
#include "node/rpc/http_session.h"
#include "node/share_manager.h"
#include "node/signature_cache_subsystem.h"

#include <algorithm>
#include <format>
#include <fstream>
#include <iostream>
#include <random>
#include <tav/cbor.hpp>
#include <unistd.h>
#include <utility>
#define DOCTEST_CONFIG_IMPLEMENT
#include <doctest/doctest.h>

using NumToString = ccf::kv::Map<size_t, std::string>;

constexpr size_t certificate_validity_period_days = 365;
using namespace std::literals;
auto valid_from =
  ccf::ds::to_x509_time_string(std::chrono::system_clock::now() - 24h);

auto valid_to = ccf::crypto::compute_cert_valid_to_string(
  valid_from, certificate_validity_period_days);

struct TestState
{
  std::shared_ptr<ccf::kv::Store> kv_store = nullptr;
  std::shared_ptr<ccf::LedgerSecrets> ledger_secrets = nullptr;
  ccf::crypto::ECKeyPairPtr node_kp = nullptr;
  std::shared_ptr<ccf::crypto::ECKeyPair_OpenSSL> service_kp = nullptr;
};

TestState create_and_init_state(
  bool initialise_ledger_rekey = true,
  ccf::crypto::MLDSAKeyPairPtr pq_service_kp = nullptr)
{
  TestState ts;

  ts.kv_store = std::make_shared<ccf::kv::Store>();
  ts.kv_store->set_consensus(std::make_shared<ccf::kv::test::StubConsensus>());
  auto encryptor = std::make_shared<ccf::kv::NullTxEncryptor>();
  ts.kv_store->set_encryptor(encryptor);

  ts.node_kp = ccf::crypto::make_ec_key_pair();
  ts.service_kp = std::dynamic_pointer_cast<ccf::crypto::ECKeyPair_OpenSSL>(
    ccf::crypto::make_ec_key_pair());

  // Make history to produce signatures
  const ccf::NodeId node_id = std::string("node_id");
  auto h =
    std::make_shared<ccf::MerkleTxHistory>(*ts.kv_store, node_id, *ts.node_kp);
  h->set_endorsed_certificate({});
  h->set_service_signing_identity(
    ts.service_kp, std::move(pq_service_kp), ccf::COSESignaturesConfig{});
  ts.kv_store->set_history(h);
  ts.kv_store->initialise_term(2);

  {
    INFO("Store the signing node's key");
    auto tx = ts.kv_store->create_tx();
    auto nodes = tx.rw<ccf::Nodes>(ccf::Tables::NODES);
    ccf::NodeInfo ni;
    ni.cert = ts.node_kp->self_sign("CN=Test node", valid_from, valid_to);
    ni.status = ccf::NodeStatus::TRUSTED;
    ni.encryption_pub_key = ts.node_kp->public_key_pem();
    nodes->put(node_id, ni);
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }

  // Create ledger secrets to test decrypting entries across rekeys
  ts.ledger_secrets = std::make_shared<ccf::LedgerSecrets>();
  // NB: Encryptor is deliberately set _after_ adding the signing node. That
  // first transaction needed to be unencrypted
  ts.kv_store->set_encryptor(
    std::make_shared<ccf::NodeEncryptor>(ts.ledger_secrets));

  if (initialise_ledger_rekey)
  {
    ts.ledger_secrets->init();

    INFO("Store one recovery member");
    // This is necessary to rekey the ledger and issue recovery shares for the
    // new ledger secret
    auto tx = ts.kv_store->create_tx();
    auto config = tx.rw<ccf::Configuration>(ccf::Tables::CONFIGURATION);
    size_t recovery_threshold = 1;
    config->put({recovery_threshold});
    auto member_info = tx.rw<ccf::MemberInfo>(ccf::Tables::MEMBER_INFO);
    auto member_public_encryption_keys = tx.rw<ccf::MemberPublicEncryptionKeys>(
      ccf::Tables::MEMBER_ENCRYPTION_PUBLIC_KEYS);

    auto kp = ccf::crypto::make_ec_key_pair();
    auto cert = kp->self_sign("CN=member", valid_from, valid_to);
    auto member_id =
      ccf::crypto::Sha256Hash(ccf::crypto::cert_pem_to_der(cert)).hex_str();

    member_info->put(member_id, {ccf::MemberStatus::ACTIVE});
    member_public_encryption_keys->put(
      member_id, ccf::crypto::make_rsa_key_pair()->public_key_pem());
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }

  return ts;
}

ccf::kv::Version write_transactions(ccf::kv::Store& kv_store, size_t tx_count)
{
  const auto begin = kv_store.current_version();
  const auto end = begin + tx_count;
  for (size_t i = begin; i < end; ++i)
  {
    auto tx = kv_store.create_tx();
    auto public_map = tx.rw<NumToString>("public:data");
    auto private_map = tx.rw<NumToString>("data");
    const auto s = std::to_string(i);
    public_map->put(i, s);
    private_map->put(i, s);

    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }

  REQUIRE(kv_store.current_version() == end);
  return kv_store.current_version();
}

ccf::kv::Version write_transactions_and_signature(
  ccf::kv::Store& kv_store, size_t tx_count)
{
  write_transactions(kv_store, tx_count);

  kv_store.get_history()->emit_signature();

  auto consensus =
    dynamic_cast<ccf::kv::test::StubConsensus*>(kv_store.get_consensus().get());
  REQUIRE(consensus != nullptr);
  REQUIRE(consensus->get_committed_seqno() == kv_store.current_version());

  consensus->set_last_signature_at(kv_store.current_version());

  kv_store.compact(kv_store.current_version());

  return kv_store.current_version();
}

ccf::kv::Version rekey(
  ccf::kv::Store& kv_store,
  const std::shared_ptr<ccf::LedgerSecrets>& ledger_secrets)
{
  ccf::ShareManager share_manager(ledger_secrets);

  auto tx = kv_store.create_tx();
  auto new_ledger_secret = ccf::make_ledger_secret();
  share_manager.issue_recovery_shares(tx, new_ledger_secret);
  tx.rw<NumToString>("data")->put(0, "rekey");
  REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);

  auto tx_version = tx.commit_version();

  ledger_secrets->set_secret(
    tx_version + 1,
    std::make_shared<ccf::LedgerSecret>(
      std::move(new_ledger_secret->raw_key), tx_version));

  return tx_version;
}

void validate_business_transaction(
  ccf::kv::ReadOnlyStorePtr store, ccf::SeqNo seqno)
{
  REQUIRE(store != nullptr);

  auto tx = store->create_read_only_tx();
  auto public_map = tx.ro<NumToString>("public:data");
  auto private_map = tx.ro<NumToString>("data");

  const auto k = seqno - 1;
  const auto v = std::to_string(k);

  auto public_v = public_map->get(k);
  REQUIRE(public_v.has_value());
  REQUIRE(*public_v == v);

  auto private_v = private_map->get(k);
  REQUIRE(private_v.has_value());
  REQUIRE(*private_v == v);

  const size_t public_count = public_map->size();
  REQUIRE(public_count == 1);

  const size_t private_count = private_map->size();
  REQUIRE(private_count == 1);
}

void validate_business_transaction(
  ccf::historical::StatePtr state, ccf::SeqNo seqno)
{
  REQUIRE(state != nullptr);
  validate_business_transaction(state->store, seqno);

  REQUIRE(state->receipt != nullptr);

  const auto state_txid = state->transaction_id;
  const auto store_txid = state->store->current_txid();
  REQUIRE(state_txid.view == store_txid.view);
  REQUIRE(state_txid.seqno == store_txid.seqno);
}

std::map<ccf::SeqNo, std::vector<uint8_t>> construct_host_ledger(
  std::shared_ptr<ccf::kv::Consensus> c)
{
  auto consensus = dynamic_cast<ccf::kv::test::StubConsensus*>(c.get());
  REQUIRE(consensus != nullptr);

  INFO("Rebuild ledger as seen by host");
  std::map<ccf::SeqNo, std::vector<uint8_t>> ledger;

  auto next_ledger_entry = consensus->pop_oldest_entry();
  auto version = std::get<0>(next_ledger_entry.value());
  while (next_ledger_entry.has_value())
  {
    const auto ib = ledger.insert(std::make_pair(
      std::get<0>(next_ledger_entry.value()),
      *std::get<1>(next_ledger_entry.value())));
    REQUIRE(ib.second);
    next_ledger_entry = consensus->pop_oldest_entry();
    if (next_ledger_entry.has_value())
    {
      REQUIRE(version + 1 == std::get<0>(next_ledger_entry.value()));
      version = std::get<0>(next_ledger_entry.value());
    }
  }

  return ledger;
}

size_t get_cache_limit_for_entries(
  const std::vector<std::vector<uint8_t>>& entries)
{
  return std::accumulate(
    entries.begin(),
    entries.end(),
    0ll,
    [&](size_t prev, const std::vector<uint8_t>& entry) {
      return prev + entry.size();
    });
}

struct MerkleProofData
{
  using PathItem =
    std::pair</* left/right */ bool, /* digest */ std::vector<uint8_t>>;

  std::vector<uint8_t> write_set_digest;
  std::string commit_evidence;
  std::vector<uint8_t> claims_digest;
  std::vector<PathItem> path;
};

MerkleProofData decode_merkle_proof(const std::vector<uint8_t>& encoded)
{
  MerkleProofData data;

  auto decoded = tav::cbor::nondet_parse(encoded);

  const auto& leaf = decoded.map_at(tav::cbor::make_signed(
    std::to_underlying(ccf::MerkleProofLabel::MERKLE_PROOF_LEAF_LABEL)));

  REQUIRE_EQ(leaf.size(), 3);

  const auto& wsd = leaf.array_at(0).as_bytes();
  data.write_set_digest.assign(wsd.begin(), wsd.end());

  data.commit_evidence = leaf.array_at(1).as_string();

  const auto& cd = leaf.array_at(2).as_bytes();
  data.claims_digest.assign(cd.begin(), cd.end());

  const auto& path = decoded.map_at(tav::cbor::make_signed(
    std::to_underlying(ccf::MerkleProofLabel::MERKLE_PROOF_PATH_LABEL)));

  for (size_t i = 0; i < path.size(); i++)
  {
    const auto& node = path.array_at(i);
    const auto& dir = node.array_at(0).as_simple();
    const auto& hash = node.array_at(1).as_bytes();

    MerkleProofData::PathItem item;
    item.first = tav::cbor::simple_to_boolean(dir);
    item.second.assign(hash.begin(), hash.end());
    data.path.push_back(item);
  }

  return data;
}

struct MaintenanceCache : public ccf::historical::StateCache
{
  using StateCache::StateCache;
  using ReplyRole = ReplyConsumerIndex::Role;
  using ConsumerRoles = std::map<ccf::historical::CompoundHandle, uint8_t>;

  size_t request_count()
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    return requests.size();
  }

  size_t store_slot_count()
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    return all_stores.size();
  }

  size_t pending_fetch_count()
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    return maintenance.pending_fetches.size();
  }

  size_t released_candidate_count()
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    return maintenance.released_seqnos.size();
  }

  // True when the next tick has nothing to visit: no pending fetch, no
  // released store to check, and no request due to expire
  bool is_quiescent()
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    return !pending_secret && maintenance.pending_fetches.empty() &&
      maintenance.released_seqnos.empty() &&
      (expiry_order.empty() || expiry_order.begin()->first > cache_time);
  }

  std::optional<std::chrono::milliseconds> earliest_deadline()
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    if (expiry_order.empty())
    {
      return std::nullopt;
    }
    return expiry_order.begin()->first;
  }

  TickWork tick_work()
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    return last_tick_work;
  }

  ReplyWork reply_work()
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    return last_reply_work;
  }

  ConsumerRoles consumers_for(ccf::SeqNo seqno)
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    const auto& index = get_reply_consumer_index();
    const auto it = index.entries.find(seqno);
    return it == index.entries.end() ? ConsumerRoles{} : it->second.roles;
  }

  size_t secret_waiter_count(ccf::SeqNo seqno)
  {
    return std::ranges::count_if(consumers_for(seqno), [](const auto& entry) {
      return (entry.second & static_cast<uint8_t>(ReplyRole::LedgerSecret)) !=
        0;
    });
  }

  size_t expected_reply_visits(ccf::SeqNo seqno)
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    size_t count = 0;
    for (const auto& [_, request] : requests)
    {
      if (
        request.my_stores.contains(seqno) ||
        request.supporting_signatures.contains(seqno) ||
        request.awaiting_ledger_secrets == seqno)
      {
        ++count;
      }
    }
    return count;
  }

  void check_reply_invariants()
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    check_reply_invariants_locked();
  }

  size_t tick_work_total()
  {
    const auto work = tick_work();
    return work.requests_expired + work.requests_evicted +
      work.released_seqnos_checked + work.pending_fetches_visited;
  }

  // Checks the bookkeeping which lets tick skip untouched entries, at any
  // point between operations: every live store still being fetched has a
  // pending entry for the same wrapper, every live pending entry is such a
  // store, a stale pending entry only remains where the slot it tracked has
  // gone too, and the deadline index mirrors the requests.
  void check_invariants()
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    size_t fetching = 0;
    for (const auto& [seqno, weak_details] : all_stores)
    {
      auto details = weak_details.lock();
      if (details != nullptr && details->current_stage == StoreStage::Fetching)
      {
        ++fetching;
        auto pending_it = maintenance.pending_fetches.find(seqno);
        REQUIRE(pending_it != maintenance.pending_fetches.end());
        REQUIRE(pending_it->second.store.lock() == details);
      }
    }
    size_t live_pending = 0;
    if (pending_secret)
    {
      REQUIRE(maintenance.pending_fetches.contains(*pending_secret));
    }
    for (const auto& [seqno, fetch] : maintenance.pending_fetches)
    {
      auto details = fetch.store.lock();
      auto slot_it = all_stores.find(seqno);
      if (details == nullptr)
      {
        if (pending_secret == seqno)
        {
          continue;
        }
        REQUIRE((slot_it == all_stores.end() || slot_it->second.expired()));
        continue;
      }
      ++live_pending;
      REQUIRE(details->current_stage == StoreStage::Fetching);
      REQUIRE(slot_it != all_stores.end());
      REQUIRE(slot_it->second.lock() == details);
    }
    REQUIRE(live_pending == fetching);

    REQUIRE(expiry_order.size() == requests.size());
    for (const auto& [handle, request] : requests)
    {
      REQUIRE(expiry_order.contains({request.expiry_at, handle}));
    }
    check_reply_invariants_locked();
  }

  // Checks that a tick has reaped every store nobody owns any more, and has
  // nothing left over to check
  void check_no_expired_slots()
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    for (const auto& [seqno, weak_details] : all_stores)
    {
      REQUIRE_FALSE(weak_details.expired());
    }
    for (const auto& [seqno, fetch] : maintenance.pending_fetches)
    {
      REQUIRE((pending_secret == seqno || !fetch.store.expired()));
    }
    REQUIRE(maintenance.released_seqnos.empty());
  }

  bool is_accounted(ccf::SeqNo seqno)
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    return store_to_requests.contains(seqno);
  }

  auto weak_store_details(ccf::SeqNo seqno)
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    return all_stores.at(seqno);
  }

private:
  void check_reply_invariants_locked()
  {
    std::map<ccf::SeqNo, ConsumerRoles> expected;
    // Derive routing only from each request's own fields, not the shared
    // all_stores lookup or byte-accounting references.
    for (const auto& [handle, request] : requests)
    {
      for (const auto& [seqno, _] : request.my_stores)
      {
        expected[seqno][handle] |= static_cast<uint8_t>(ReplyRole::Direct);
      }
      for (const auto& [seqno, _] : request.supporting_signatures)
      {
        expected[seqno][handle] |=
          static_cast<uint8_t>(ReplyRole::SupportingSignature);
      }
      if (request.awaiting_ledger_secrets.has_value())
      {
        const auto seqno = *request.awaiting_ledger_secrets;
        expected[seqno][handle] |=
          static_cast<uint8_t>(ReplyRole::LedgerSecret);
      }
    }
    const auto& actual = get_reply_consumer_index().entries;
    REQUIRE(actual.size() == expected.size());
    for (const auto& [seqno, consumers] : actual)
    {
      REQUIRE_FALSE(consumers.roles.empty());
      REQUIRE(expected.contains(seqno));
      REQUIRE(consumers.roles == expected.at(seqno));
      // Routing membership must agree with the predicate which selects the
      // requests dropped when this entry turns out to be missing
      for (const auto& [handle, _] : consumers.roles)
      {
        REQUIRE(requests.at(handle).is_interested_in(seqno));
      }
    }
  }
};

struct BenchmarkCache : public MaintenanceCache
{
  using MaintenanceCache::MaintenanceCache;

  void trust_all_stores()
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    for (const auto& [seqno, weak_details] : all_stores)
    {
      auto details = weak_details.lock();
      REQUIRE(details != nullptr);
      details->current_stage = StoreStage::Trusted;
      maintenance.pending_fetches.erase(seqno);
    }
  }

  struct RoutingSize
  {
    size_t buckets = 0;
    size_t handles = 0;
    // Value storage only: excludes tree links, allocator overhead, the
    // Request's index reference/handle and the transient reply snapshot.
    size_t value_bytes = 0;
  };

  RoutingSize routing_size()
  {
    std::lock_guard<ccf::ds::Mutex> guard(requests_lock);
    const auto& index = get_reply_consumer_index();
    RoutingSize size;
    size.buckets = index.entries.size();
    size.value_bytes = sizeof(index) +
      size.buckets * sizeof(decltype(index.entries)::value_type);
    for (const auto& [_, consumers] : index.entries)
    {
      size.handles += consumers.roles.size();
    }
    size.value_bytes += size.handles * sizeof(ConsumerRoles::value_type);
    return size;
  }
};

TEST_CASE("StateCache idle expiry deadlines")
{
  auto state = create_and_init_state(false);
  state.ledger_secrets->init();
  const auto seqno = write_transactions_and_signature(*state.kv_store, 1);
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);

  REQUIRE(cache.get_store_at(0, seqno, 1s) == nullptr);
  REQUIRE(cache.earliest_deadline() == std::optional(1000ms));
  REQUIRE(cache.handle_ledger_entry(seqno, ledger.at(seqno)));
  REQUIRE(cache.get_store_at(1, seqno, 10s) != nullptr);
  cache.tick(0ms);
  REQUIRE(cache.is_quiescent());

  cache.tick(999ms);
  REQUIRE(cache.request_count() == 2);
  cache.tick(1ms);
  REQUIRE(cache.request_count() == 1);
  REQUIRE(cache.store_slot_count() == 1);

  REQUIRE(cache.get_store_at(1, seqno, 2s) != nullptr);
  cache.tick(0ms);
  cache.tick(500ms);
  REQUIRE(cache.get_store_at(1, seqno, 10s) != nullptr);
  cache.tick(0ms);
  cache.tick(1500ms);
  REQUIRE(cache.request_count() == 1);
  REQUIRE(cache.is_quiescent());

  REQUIRE(cache.get_store_at(2, seqno, 1s) != nullptr);
  REQUIRE(cache.earliest_deadline() == std::optional(4000ms));
  cache.tick(999ms);
  REQUIRE(cache.request_count() == 2);
  cache.tick(1ms);
  REQUIRE(cache.request_count() == 1);
  cache.tick(7499ms);
  REQUIRE(cache.request_count() == 1);
  cache.tick(1ms);
  REQUIRE(cache.request_count() == 0);
  REQUIRE(cache.store_slot_count() == 0);
  REQUIRE(cache.is_quiescent());
  REQUIRE_FALSE(cache.earliest_deadline().has_value());
  REQUIRE(reader->writes.empty());
}

TEST_CASE("StateCache default and immediate expiry while idle")
{
  auto state = create_and_init_state(false);
  state.ledger_secrets->init();
  const auto seqno = write_transactions_and_signature(*state.kv_store, 1);
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);

  cache.set_default_expiry_duration(2s);
  REQUIRE(cache.get_store_at(0, seqno) == nullptr);
  REQUIRE(cache.handle_ledger_entry(seqno, ledger.at(seqno)));
  cache.tick(0ms);
  cache.set_default_expiry_duration(1s);
  cache.tick(1500ms);
  REQUIRE(cache.request_count() == 1);
  cache.tick(500ms);
  REQUIRE(cache.request_count() == 0);

  REQUIRE(cache.get_store_at(0, seqno) == nullptr);
  REQUIRE(cache.handle_ledger_entry(seqno, ledger.at(seqno)));
  cache.tick(0ms);
  cache.tick(999ms);
  REQUIRE(cache.request_count() == 1);
  cache.tick(1ms);
  REQUIRE(cache.request_count() == 0);

  for (const auto expiry : {0s, -1s})
  {
    REQUIRE(cache.get_store_at(0, seqno, expiry) == nullptr);
    cache.tick(0ms);
    REQUIRE(cache.request_count() == 0);
    REQUIRE(cache.store_slot_count() == 0);
    REQUIRE(cache.is_quiescent());
  }
  REQUIRE(reader->writes.empty());
}

TEST_CASE("StateCache partially constructed requests expire like any other")
{
  auto state = create_and_init_state(false);
  state.ledger_secrets->init(2);
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);
  cache.tick(2500ms);

  // The only known secret starts at 2, and none is recorded before it. This
  // error happens after committing the direct field.
  REQUIRE_THROWS_AS(cache.get_store_at(0, 1, 1s), std::logic_error);
  REQUIRE(cache.request_count() == 1);
  REQUIRE(cache.consumers_for(1).size() == 1);
  REQUIRE(cache.earliest_deadline() == std::optional(3500ms));
  cache.check_invariants();
  cache.tick(0ms);
  REQUIRE(cache.request_count() == 1);
  cache.tick(1000ms);
  REQUIRE(cache.request_count() == 0);
  REQUIRE_FALSE(cache.earliest_deadline().has_value());
  REQUIRE(cache.is_quiescent());
  cache.check_invariants();
}

TEST_CASE("StateCache rejects seqno 0 without changing requests")
{
  auto state = create_and_init_state();
  const auto target = write_transactions(*state.kv_store, 3);
  const auto first_rekey = rekey(*state.kv_store, state.ledger_secrets);
  write_transactions(*state.kv_store, 3);
  const auto second_rekey = rekey(*state.kv_store, state.ledger_secrets);
  write_transactions_and_signature(*state.kv_store, 2);
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());

  // Only the latest secret is known, so older ones must be fetched first
  auto recovered = create_and_init_state(false);
  auto tx = recovered.kv_store->create_read_only_tx();
  ccf::LedgerSecretsMap secrets;
  secrets.emplace(state.ledger_secrets->get_latest(tx));
  recovered.ledger_secrets->restore_historical(std::move(secrets));
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*recovered.kv_store, recovered.ledger_secrets, reader);

  const auto check_rejected = [&](ccf::historical::RequestHandle handle) {
    REQUIRE_THROWS_AS(cache.get_store_at(handle, 0, 60s), std::logic_error);
    REQUIRE_THROWS_AS(cache.get_state_at(handle, 0, 60s), std::logic_error);
    REQUIRE_THROWS_AS(
      cache.get_store_range(handle, 0, target, 60s), std::logic_error);
    ccf::SeqNoCollection seqnos;
    seqnos.insert(0);
    seqnos.insert(target);
    REQUIRE_THROWS_AS(
      cache.get_stores_for(handle, seqnos, 60s), std::logic_error);
  };

  check_rejected(0);
  REQUIRE(cache.request_count() == 0);
  REQUIRE(reader->writes.empty());

  REQUIRE(cache.get_store_at(0, target, 60s) == nullptr);
  const auto fetches = reader->writes.size();
  check_rejected(0);
  REQUIRE(cache.request_count() == 1);
  REQUIRE(reader->writes.size() == fetches);
  cache.check_invariants();

  REQUIRE(cache.handle_ledger_entry(second_rekey, ledger.at(second_rekey)));
  REQUIRE(cache.handle_ledger_entry(first_rekey, ledger.at(first_rekey)));
  REQUIRE(cache.handle_ledger_entry(target, ledger.at(target)));
  REQUIRE(cache.get_store_at(0, target, 60s) != nullptr);
}

TEST_CASE("StateCache idle mutations preserve payload lifetime")
{
  auto state = create_and_init_state();
  const auto signature = write_transactions_and_signature(*state.kv_store, 3);
  const auto target = signature - 3;
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);

  REQUIRE(cache.get_store_range(1, target, signature, 5s).empty());
  REQUIRE(cache.get_state_at(0, target, 5s) == nullptr);
  for (auto seqno = target; seqno <= signature; ++seqno)
  {
    REQUIRE(cache.handle_ledger_entry(seqno, ledger.at(seqno)));
  }
  auto returned_state = cache.get_state_at(0, target, 5s);
  REQUIRE(returned_state != nullptr);
  cache.tick(0ms);
  REQUIRE(cache.is_quiescent());

  auto weak_signature = cache.weak_store_details(signature);
  REQUIRE(cache.drop_cached_states(1));
  cache.tick(0ms);
  REQUIRE(cache.store_slot_count() == 2);
  REQUIRE_FALSE(cache.is_accounted(signature));
  REQUIRE_FALSE(weak_signature.expired());
  REQUIRE(cache.is_quiescent());

  REQUIRE(cache.get_store_at(0, target, 5s) != nullptr);
  REQUIRE(weak_signature.expired());
  cache.tick(0ms);
  REQUIRE(cache.store_slot_count() == 1);
  REQUIRE(cache.is_quiescent());

  auto weak_details = cache.weak_store_details(target);
  auto weak_payload = std::weak_ptr(returned_state->store);
  SUBCASE("Dropping the final handle")
  {
    REQUIRE(cache.drop_cached_states(0));
    REQUIRE(cache.released_candidate_count() == 1);
  }
  SUBCASE("Expiring the final handle")
  {
    cache.tick(5s);
  }
  SUBCASE("Evicting the final handle")
  {
    cache.set_soft_cache_limit(0);
    cache.tick(0ms);
  }

  REQUIRE(weak_details.expired());
  REQUIRE_FALSE(weak_payload.expired());
  validate_business_transaction(returned_state, target);
  REQUIRE(ccf::describe_merkle_proof_v1(*returned_state->receipt).has_value());
  cache.tick(0ms);
  REQUIRE(cache.request_count() == 0);
  REQUIRE(cache.store_slot_count() == 0);
  REQUIRE(cache.is_quiescent());

  std::thread release_payload(
    [returned_state = std::move(returned_state)]() mutable {
      returned_state.reset();
    });
  release_payload.join();
  REQUIRE(weak_payload.expired());
  cache.tick(1000ms);
  REQUIRE(cache.store_slot_count() == 0);
  REQUIRE(cache.is_quiescent());
  REQUIRE(reader->writes.empty());
}

TEST_CASE("StateCache resumes fetches and reaps a late failed range")
{
  auto state = create_and_init_state();
  const auto signature = write_transactions_and_signature(*state.kv_store, 3);
  const auto target = signature - 3;
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);
  cache.tick(0ms);
  REQUIRE(cache.is_quiescent());

  REQUIRE(cache.get_store_range(0, target, signature - 1, 10s).empty());
  cache.tick(0ms);
  REQUIRE(reader->writes.size() == 1);
  REQUIRE(reader->writes.front().from == target);
  REQUIRE(reader->writes.front().to == signature - 1);
  reader->writes.clear();
  cache.tick(999ms);
  REQUIRE(reader->writes.empty());
  cache.tick(1ms);
  REQUIRE(reader->writes.size() == 1);
  REQUIRE(reader->writes.front().from == target);
  REQUIRE(reader->writes.front().to == signature - 1);
  reader->writes.clear();

  for (auto seqno = target; seqno < signature; ++seqno)
  {
    REQUIRE(cache.handle_ledger_entry(seqno, ledger.at(seqno)));
  }
  cache.tick(0ms);
  REQUIRE(cache.is_quiescent());

  REQUIRE(cache.get_store_range(0, target, signature, 10s).empty());
  cache.tick(0ms);
  REQUIRE(reader->writes.size() == 1);
  REQUIRE(reader->writes.front().from == signature);
  REQUIRE(reader->writes.front().to == signature);
  reader->writes.clear();
  REQUIRE(cache.handle_ledger_entry(signature, ledger.at(signature)));
  cache.tick(0ms);
  REQUIRE(cache.is_quiescent());

  cache.handle_no_entry_range(target, signature - 1);
  REQUIRE(cache.request_count() == 0);
  REQUIRE(cache.store_slot_count() == 1);
  cache.tick(0ms);
  REQUIRE(cache.store_slot_count() == 0);
  REQUIRE(cache.is_quiescent());
  REQUIRE_FALSE(cache.handle_ledger_entry(signature, ledger.at(signature)));
  cache.tick(0ms);
  REQUIRE(cache.is_quiescent());
  REQUIRE(reader->writes.empty());
}

TEST_CASE("StateCache secret-fetch ownership and cleanup")
{
  auto state = create_and_init_state();
  write_transactions(*state.kv_store, 3);
  const auto first_rekey = rekey(*state.kv_store, state.ledger_secrets);
  write_transactions(*state.kv_store, 3);
  const auto second_rekey = rekey(*state.kv_store, state.ledger_secrets);
  write_transactions_and_signature(*state.kv_store, 1);
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());

  auto recovered_state = create_and_init_state(false);
  auto tx = recovered_state.kv_store->create_read_only_tx();
  ccf::LedgerSecretsMap recovered_secrets;
  recovered_secrets.emplace(state.ledger_secrets->get_latest(tx));
  recovered_state.ledger_secrets->restore_historical(
    std::move(recovered_secrets));

  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(
    *recovered_state.kv_store, recovered_state.ledger_secrets, reader);
  const auto target = first_rekey - 1;
  REQUIRE(cache.get_store_at(0, target, 60s) == nullptr);
  REQUIRE(cache.store_slot_count() == 0);
  REQUIRE_FALSE(cache.is_accounted(second_rekey));
  cache.tick(0ms);

  REQUIRE(cache.drop_cached_states(0));
  cache.tick(0ms);
  REQUIRE(cache.request_count() == 0);
  REQUIRE(cache.store_slot_count() == 0);
  REQUIRE(cache.pending_fetch_count() == 1);
  reader->writes.clear();
  cache.tick(999ms);
  REQUIRE(reader->writes.empty());
  cache.tick(1ms);
  REQUIRE(reader->writes.size() == 1);
  REQUIRE(reader->writes.front().from == second_rekey);
  REQUIRE(reader->writes.front().to == second_rekey);
  reader->writes.clear();

  REQUIRE(cache.get_store_at(1, target, 60s) == nullptr);
  REQUIRE(cache.handle_ledger_entry(second_rekey, ledger.at(second_rekey)));
  cache.tick(0ms);
  REQUIRE(cache.store_slot_count() == 0);
  REQUIRE_FALSE(cache.is_accounted(first_rekey));
  REQUIRE(cache.handle_ledger_entry(first_rekey, ledger.at(first_rekey)));
  cache.tick(0ms);
  REQUIRE(cache.store_slot_count() == 1);
  REQUIRE(cache.handle_ledger_entry(target, ledger.at(target)));
  auto historical_store = cache.get_store_at(1, target, 60s);
  validate_business_transaction(historical_store, target);
  cache.tick(0ms);
  REQUIRE(cache.is_quiescent());

  REQUIRE(cache.drop_cached_states(1));
  cache.tick(0ms);
  REQUIRE(cache.store_slot_count() == 0);
  REQUIRE(cache.is_quiescent());
  validate_business_transaction(historical_store, target);
}

TEST_CASE("StateCache deadline arithmetic is checked")
{
  auto state = create_and_init_state(false);
  state.ledger_secrets->init();
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);
  REQUIRE_THROWS_AS(
    cache.get_store_at(0, 1, ccf::historical::ExpiryDuration::max()),
    std::overflow_error);
  REQUIRE_THROWS_AS(
    cache.get_store_at(0, 1, ccf::historical::ExpiryDuration::min()),
    std::overflow_error);
  REQUIRE(cache.request_count() == 0);

  cache.tick(std::chrono::milliseconds::max());
  REQUIRE_THROWS_AS(cache.tick(1ms), std::overflow_error);
  REQUIRE_THROWS_AS(cache.get_store_at(0, 1, 1s), std::overflow_error);
  REQUIRE(cache.request_count() == 0);
  REQUIRE(cache.get_store_at(0, 1, -1s) == nullptr);
  cache.tick(0ms);
  REQUIRE(cache.request_count() == 0);
}

TEST_CASE("StateCache shared stores outlive their first owner")
{
  auto state = create_and_init_state(false);
  state.ledger_secrets->init();
  const auto seqno = write_transactions_and_signature(*state.kv_store, 1);
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);

  REQUIRE(cache.get_store_at(0, seqno, 60s) == nullptr);
  REQUIRE(cache.get_store_at(1, seqno, 60s) == nullptr);
  REQUIRE(cache.store_slot_count() == 1);
  REQUIRE(cache.pending_fetch_count() == 1);
  cache.check_invariants();
  cache.tick(0ms);
  REQUIRE(cache.tick_work().pending_fetches_visited == 1);
  REQUIRE(reader->writes.size() == 1);
  REQUIRE(cache.handle_ledger_entry(seqno, ledger.at(seqno)));
  REQUIRE(cache.pending_fetch_count() == 0);
  cache.check_invariants();

  auto weak_details = cache.weak_store_details(seqno);
  REQUIRE(cache.drop_cached_states(0));
  REQUIRE(cache.released_candidate_count() == 1);
  cache.tick(0ms);
  REQUIRE(cache.tick_work().released_seqnos_checked == 1);
  REQUIRE(cache.store_slot_count() == 1);
  REQUIRE_FALSE(weak_details.expired());
  REQUIRE(cache.get_store_at(1, seqno, 60s) != nullptr);
  cache.tick(0ms);
  REQUIRE(cache.tick_work_total() == 0);
  REQUIRE(cache.is_quiescent());
  cache.check_invariants();

  REQUIRE(cache.drop_cached_states(1));
  REQUIRE(weak_details.expired());
  cache.tick(0ms);
  REQUIRE(cache.tick_work().released_seqnos_checked == 1);
  REQUIRE(cache.store_slot_count() == 0);
  cache.check_no_expired_slots();
  cache.check_invariants();
}

TEST_CASE("StateCache retargeting releases only the abandoned stores")
{
  auto state = create_and_init_state(false);
  state.ledger_secrets->init();
  const auto signature = write_transactions_and_signature(*state.kv_store, 4);
  const auto first = signature - 4;
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);

  REQUIRE(cache.get_store_range(0, first, first + 2, 60s).empty());
  cache.tick(0ms);
  REQUIRE(cache.tick_work().pending_fetches_visited == 3);
  REQUIRE(reader->writes.size() == 1);
  reader->writes.clear();
  for (auto seqno = first; seqno <= first + 2; ++seqno)
  {
    REQUIRE(cache.handle_ledger_entry(seqno, ledger.at(seqno)));
  }
  REQUIRE(cache.get_store_range(0, first, first + 2, 60s).size() == 3);
  cache.tick(0ms);
  REQUIRE(cache.is_quiescent());

  auto weak_first = cache.weak_store_details(first);
  REQUIRE(cache.get_store_range(0, first + 1, first + 3, 60s).empty());
  REQUIRE(weak_first.expired());
  REQUIRE(cache.released_candidate_count() == 1);
  REQUIRE(cache.pending_fetch_count() == 1);
  cache.check_invariants();

  cache.tick(0ms);
  const auto work = cache.tick_work();
  REQUIRE(work.released_seqnos_checked == 1);
  REQUIRE(work.pending_fetches_visited == 1);
  REQUIRE(work.requests_expired == 0);
  REQUIRE(work.requests_evicted == 0);
  REQUIRE(cache.store_slot_count() == 3);
  REQUIRE(reader->writes.size() == 1);
  REQUIRE(reader->writes.front().from == first + 3);
  REQUIRE(reader->writes.front().to == first + 3);
  cache.check_no_expired_slots();

  REQUIRE(cache.handle_ledger_entry(first + 3, ledger.at(first + 3)));
  REQUIRE(cache.get_store_range(0, first + 1, first + 3, 60s).size() == 3);
  cache.tick(0ms);
  REQUIRE(cache.is_quiescent());
  cache.check_invariants();
}

TEST_CASE("StateCache seqno re-requested before cleanup keeps the new store")
{
  auto state = create_and_init_state(false);
  state.ledger_secrets->init();
  const auto seqno = write_transactions_and_signature(*state.kv_store, 1);
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);

  REQUIRE(cache.get_store_at(0, seqno, 60s) == nullptr);
  REQUIRE(cache.handle_ledger_entry(seqno, ledger.at(seqno)));
  REQUIRE(cache.get_store_at(0, seqno, 60s) != nullptr);
  cache.tick(0ms);
  REQUIRE(cache.is_quiescent());

  SUBCASE("Dropped")
  {
    REQUIRE(cache.drop_cached_states(0));
  }
  SUBCASE("Expired")
  {
    REQUIRE(cache.get_store_at(0, seqno, 0s) != nullptr);
    cache.tick(0ms);
    REQUIRE(cache.request_count() == 0);
    // The expiring tick already reaped the slot, so re-create it to exercise
    // the same path with a stale candidate
    REQUIRE(cache.store_slot_count() == 0);
    REQUIRE(cache.get_store_at(0, seqno, 60s) == nullptr);
    REQUIRE(cache.handle_ledger_entry(seqno, ledger.at(seqno)));
    REQUIRE(cache.drop_cached_states(0));
  }
  REQUIRE(cache.released_candidate_count() == 1);
  REQUIRE(cache.weak_store_details(seqno).expired());

  // Re-requested before the tick which would have forgotten it
  REQUIRE(cache.get_store_at(1, seqno, 60s) == nullptr);
  auto new_details = cache.weak_store_details(seqno).lock();
  REQUIRE(new_details != nullptr);
  REQUIRE(cache.pending_fetch_count() == 1);
  cache.check_invariants();

  cache.tick(0ms);
  REQUIRE(cache.tick_work().released_seqnos_checked == 1);
  REQUIRE(cache.tick_work().pending_fetches_visited == 1);
  REQUIRE(cache.store_slot_count() == 1);
  REQUIRE(cache.weak_store_details(seqno).lock() == new_details);
  REQUIRE(reader->writes.size() == 1);
  REQUIRE(reader->writes.front().from == seqno);
  cache.check_no_expired_slots();
  cache.check_invariants();

  new_details.reset();
  REQUIRE(cache.handle_ledger_entry(seqno, ledger.at(seqno)));
  REQUIRE(cache.get_store_at(1, seqno, 60s) != nullptr);
  cache.tick(0ms);
  REQUIRE(cache.is_quiescent());
}

TEST_CASE("StateCache tick work is bounded by pending work, not retention")
{
  auto state = create_and_init_state(false);
  state.ledger_secrets->init();
  constexpr size_t retained = 20;
  const auto signature =
    write_transactions_and_signature(*state.kv_store, retained + 1);
  const auto first = signature - retained - 1;
  const auto held_back = signature - 1;
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);

  for (size_t i = 0; i < retained; ++i)
  {
    REQUIRE(cache.get_store_at(i, first + i, 60s) == nullptr);
  }
  cache.tick(0ms);
  REQUIRE(cache.tick_work().pending_fetches_visited == retained);
  REQUIRE(reader->writes.size() == 1);
  REQUIRE(reader->writes.front().from == first);
  REQUIRE(reader->writes.front().to == first + retained - 1);
  reader->writes.clear();
  for (size_t i = 0; i < retained; ++i)
  {
    REQUIRE(cache.handle_ledger_entry(first + i, ledger.at(first + i)));
  }
  cache.tick(0ms);
  REQUIRE(cache.tick_work_total() == 0);
  REQUIRE(cache.is_quiescent());
  cache.check_invariants();

  INFO("Renewals cost nothing at the next tick");
  for (size_t i = 0; i < retained; i += 3)
  {
    REQUIRE(cache.get_store_at(i, first + i, 60s) != nullptr);
  }
  cache.tick(10ms);
  REQUIRE(cache.tick_work_total() == 0);
  REQUIRE(cache.is_quiescent());

  INFO("A single new fetch is the only store visited");
  REQUIRE(cache.get_store_at(retained, held_back, 60s) == nullptr);
  cache.tick(10ms);
  auto work = cache.tick_work();
  REQUIRE(work.pending_fetches_visited == 1);
  REQUIRE(work.released_seqnos_checked == 0);
  REQUIRE(work.requests_expired == 0);
  REQUIRE(work.requests_evicted == 0);
  REQUIRE(reader->writes.size() == 1);
  reader->writes.clear();

  INFO("The pending fetch is retried on schedule, without visiting the rest");
  cache.tick(999ms);
  REQUIRE(cache.tick_work().pending_fetches_visited == 1);
  REQUIRE(reader->writes.empty());
  cache.tick(1ms);
  REQUIRE(cache.tick_work().pending_fetches_visited == 1);
  REQUIRE(reader->writes.size() == 1);
  reader->writes.clear();

  INFO("Dropping one handle checks only its store");
  REQUIRE(cache.drop_cached_states(3));
  cache.tick(10ms);
  work = cache.tick_work();
  REQUIRE(work.released_seqnos_checked == 1);
  REQUIRE(work.pending_fetches_visited == 1);
  REQUIRE(cache.store_slot_count() == retained);
  cache.check_no_expired_slots();

  INFO("Expiry visits only the due requests");
  REQUIRE(cache.get_store_at(5, first + 5, 1s) != nullptr);
  REQUIRE(cache.get_store_at(7, first + 7, 1s) != nullptr);
  cache.tick(999ms);
  REQUIRE(cache.tick_work().requests_expired == 0);
  // The outstanding fetch is retried again, a second after its last attempt
  REQUIRE(reader->writes.size() == 1);
  reader->writes.clear();
  cache.tick(1ms);
  work = cache.tick_work();
  REQUIRE(work.requests_expired == 2);
  REQUIRE(work.released_seqnos_checked == 2);
  REQUIRE(work.pending_fetches_visited == 1);
  REQUIRE(cache.request_count() == retained - 2);
  REQUIRE(cache.store_slot_count() == retained - 2);
  cache.check_no_expired_slots();

  INFO("Completing the fetch leaves nothing to visit");
  REQUIRE(cache.handle_ledger_entry(held_back, ledger.at(held_back)));
  REQUIRE(cache.get_store_at(retained, held_back, 60s) != nullptr);
  cache.tick(10ms);
  REQUIRE(cache.tick_work_total() == 0);
  REQUIRE(cache.is_quiescent());
  cache.check_invariants();
  REQUIRE(reader->writes.empty());
}

TEST_CASE("StateCache maintenance bookkeeping under random operations")
{
  auto state = create_and_init_state();
  const auto first_seqno = state.kv_store->current_version() + 1;
  ccf::SeqNo last_seqno = 0;
  for (size_t batch = 0; batch < 4; ++batch)
  {
    last_seqno = write_transactions_and_signature(*state.kv_store, 3);
    if (batch != 3)
    {
      rekey(*state.kv_store, state.ledger_secrets);
    }
  }
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto recovered = create_and_init_state(false);
  auto tx = recovered.kv_store->create_read_only_tx();
  ccf::LedgerSecretsMap secrets;
  secrets.emplace(state.ledger_secrets->get_latest(tx));
  recovered.ledger_secrets->restore_historical(std::move(secrets));

  for (auto* active_state : {&state, &recovered})
  {
    for (uint32_t seed = 1; seed <= 4; ++seed)
    {
      auto reader = std::make_shared<consensus::test::StubLedgerReader>();
      MaintenanceCache cache(
        *active_state->kv_store, active_state->ledger_secrets, reader);
      auto& compound_cache =
        static_cast<ccf::historical::StateCacheImpl&>(cache);
      std::mt19937 rng(seed);
      auto roll = [&](size_t n) {
        return std::uniform_int_distribution<size_t>(0, n - 1)(rng);
      };
      auto random_seqno = [&]() {
        return first_seqno + (ccf::SeqNo)roll(last_seqno - first_seqno + 1);
      };
      constexpr size_t handle_count = 6;

      for (size_t step = 0; step < 400; ++step)
      {
        INFO("Seed: ", seed, ", step: ", step);
        const ccf::historical::CompoundHandle handle{
          roll(2) == 0 ? ccf::historical::RequestNamespace::Application :
                         ccf::historical::RequestNamespace::System,
          roll(handle_count)};
        const auto expiry = std::chrono::seconds(1 + roll(5));
        switch (roll(14))
        {
          case 0:
          case 1:
          {
            compound_cache.get_store_at(handle, random_seqno(), expiry);
            break;
          }
          case 2:
          case 3:
          {
            const auto from = random_seqno();
            const auto to = std::min(last_seqno, from + (ccf::SeqNo)roll(4));
            compound_cache.get_store_range(handle, from, to, expiry);
            break;
          }
          case 4:
          {
            compound_cache.get_state_at(handle, random_seqno(), expiry);
            break;
          }
          case 5:
          {
            compound_cache.drop_cached_states(handle);
            break;
          }
          case 6:
          case 7:
          {
            // Deliver one requested range, possibly after it was abandoned
            if (!reader->writes.empty())
            {
              const auto write = reader->writes.at(roll(reader->writes.size()));
              for (auto seqno = write.from; seqno <= write.to; ++seqno)
              {
                const auto expected = cache.expected_reply_visits(seqno);
                const auto accepted =
                  cache.handle_ledger_entry(seqno, ledger.at(seqno));
                REQUIRE(
                  cache.reply_work().requests_visited ==
                  (accepted ? expected : 0));
                cache.check_invariants();
              }
              reader->writes.clear();
            }
            break;
          }
          case 8:
          {
            if (roll(4) == 0)
            {
              const auto seqno = random_seqno();
              cache.handle_no_entry_range(seqno, seqno);
            }
            else
            {
              cache.set_soft_cache_limit(roll(2) == 0 ? 0 : 1024 * 1024);
            }
            break;
          }
          case 9:
          case 10:
          {
            const auto from = random_seqno();
            const auto to = std::min(last_seqno, from + (ccf::SeqNo)roll(4));
            compound_cache.get_state_range(handle, from, to, expiry);
            break;
          }
          case 11:
          case 12:
          {
            ccf::SeqNoCollection seqnos;
            for (size_t i = 0; i < 4; ++i)
            {
              seqnos.insert(random_seqno());
            }
            if (roll(2) == 0)
            {
              compound_cache.get_stores_for(handle, seqnos, expiry);
            }
            else
            {
              compound_cache.get_states_for(handle, seqnos, expiry);
            }
            break;
          }
          default:
          {
            const auto requests_before = cache.request_count();
            const auto pending_before = cache.pending_fetch_count();
            const auto released_before = cache.released_candidate_count();
            cache.tick(std::chrono::milliseconds(roll(1500)));
            cache.check_no_expired_slots();
            const auto work = cache.tick_work();
            REQUIRE(
              work.requests_expired + work.requests_evicted ==
              requests_before - cache.request_count());
            // Requests expired or evicted by this tick add their own stores
            REQUIRE(work.released_seqnos_checked >= released_before);
            REQUIRE(work.pending_fetches_visited <= pending_before);
            break;
          }
        }
        cache.check_invariants();
      }

      for (size_t handle = 0; handle < handle_count; ++handle)
      {
        compound_cache.drop_cached_states(
          {ccf::historical::RequestNamespace::Application, handle});
        compound_cache.drop_cached_states(
          {ccf::historical::RequestNamespace::System, handle});
      }
      cache.tick(0ms);
      cache.check_invariants();
      REQUIRE(cache.request_count() == 0);
      REQUIRE(cache.store_slot_count() == 0);
      if (active_state == &state)
      {
        REQUIRE(cache.pending_fetch_count() == 0);
        REQUIRE(cache.is_quiescent());
      }
      else
      {
        // A secret fetch can outlive every external request without a store.
        REQUIRE(cache.pending_fetch_count() <= 1);
        cache.check_no_expired_slots();
      }
    }
  }
}

TEST_CASE("StateCache replies visit direct and supporting consumers once")
{
  using namespace ccf::historical;
  auto state = create_and_init_state(false);
  state.ledger_secrets->init();
  const auto signature = write_transactions_and_signature(*state.kv_store, 12);
  const auto first = signature - 12;
  const auto target = signature - 2;
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);
  auto& compound_cache = static_cast<StateCacheImpl&>(cache);
  constexpr size_t retained = 8;
  for (size_t handle = 0; handle < retained; ++handle)
  {
    REQUIRE(cache.get_store_at(handle, first + handle, 60s) == nullptr);
  }
  const CompoundHandle app{RequestNamespace::Application, retained};
  const CompoundHandle system{RequestNamespace::System, retained};
  REQUIRE(compound_cache.get_state_at(app, target, 60s) == nullptr);
  REQUIRE(compound_cache.get_state_at(system, target, 60s) == nullptr);
  REQUIRE(cache.get_store_at(retained + 1, target, 60s) == nullptr);
  cache.check_invariants();

  REQUIRE(cache.handle_ledger_entry(first, ledger.at(first)));
  REQUIRE(cache.reply_work().requests_visited == 1);
  REQUIRE(cache.handle_ledger_entry(target, ledger.at(target)));
  REQUIRE(cache.reply_work().requests_visited == 3);
  cache.check_invariants();

  const auto direct = static_cast<uint8_t>(MaintenanceCache::ReplyRole::Direct);
  const auto supporting =
    static_cast<uint8_t>(MaintenanceCache::ReplyRole::SupportingSignature);
  const auto consumers = cache.consumers_for(target + 1);
  REQUIRE(consumers.size() == 2);
  REQUIRE(consumers.at(app) == (direct | supporting));
  REQUIRE(consumers.at(system) == supporting);
  REQUIRE(cache.handle_ledger_entry(target + 1, ledger.at(target + 1)));
  REQUIRE(cache.reply_work().requests_visited == 2);
  cache.check_invariants();
  REQUIRE(cache.handle_ledger_entry(signature, ledger.at(signature)));
  REQUIRE(cache.reply_work().requests_visited == 2);
  cache.check_invariants();

  validate_business_transaction(
    compound_cache.get_state_at(app, target, 60s), target);
  validate_business_transaction(
    compound_cache.get_state_at(system, target, 60s), target);
  REQUIRE(cache.get_store_at(retained + 1, target, 60s) != nullptr);
  REQUIRE(cache.request_count() == retained + 3);
  REQUIRE_FALSE(cache.handle_ledger_entry(target, ledger.at(target)));
  REQUIRE(cache.reply_work().requests_visited == 0);
}

TEST_CASE(
  "StateCache routes supporting-only replies independently of accounting")
{
  using namespace ccf::historical;
  auto state = create_and_init_state();
  const auto signature = write_transactions_and_signature(*state.kv_store, 3);
  const auto target = signature - 3;
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);
  const CompoundHandle handle{RequestNamespace::Application, 0};

  REQUIRE(cache.get_store_range(1, target + 1, signature, 60s).empty());
  REQUIRE(cache.get_state_at(0, target, 60s) == nullptr);
  REQUIRE(cache.handle_ledger_entry(target, ledger.at(target)));
  REQUIRE(cache.reply_work().requests_visited == 1);
  const auto supporting =
    static_cast<uint8_t>(MaintenanceCache::ReplyRole::SupportingSignature);
  REQUIRE(cache.consumers_for(target + 1).at(handle) == supporting);
  cache.check_invariants();

  size_t consumers = 2;
  SUBCASE("Keep the shared wrapper's direct owner") {}
  SUBCASE("Drop the direct owner before its supporting-only consumer replies")
  {
    REQUIRE(cache.drop_cached_states(1));
    REQUIRE_FALSE(cache.is_accounted(target + 1));
    REQUIRE(cache.consumers_for(target + 1).size() == 1);
    consumers = 1;
    cache.check_invariants();
  }
  for (auto seqno = target + 1; seqno <= signature; ++seqno)
  {
    REQUIRE(cache.handle_ledger_entry(seqno, ledger.at(seqno)));
    REQUIRE(cache.reply_work().requests_visited == consumers);
    cache.check_invariants();
  }
  auto returned = cache.get_state_at(0, target, 60s);
  validate_business_transaction(returned, target);
  REQUIRE(ccf::describe_merkle_proof_v1(*returned->receipt).has_value());
  REQUIRE(cache.drop_cached_states(0));
  cache.drop_cached_states(1);
  cache.tick(0ms);
  cache.check_invariants();
  cache.check_no_expired_slots();
  REQUIRE(cache.request_count() == 0);
  REQUIRE(cache.store_slot_count() == 0);
  validate_business_transaction(returned, target);
}

TEST_CASE(
  "StateCache retargeting removes roles without losing overlapping ones")
{
  using namespace ccf::historical;
  auto state = create_and_init_state();
  const auto signature = write_transactions_and_signature(*state.kv_store, 3);
  const auto target = signature - 3;
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);
  const CompoundHandle handle{RequestNamespace::Application, 0};
  const auto direct = static_cast<uint8_t>(MaintenanceCache::ReplyRole::Direct);
  const auto supporting =
    static_cast<uint8_t>(MaintenanceCache::ReplyRole::SupportingSignature);

  REQUIRE(cache.get_state_at(0, target, 60s) == nullptr);
  REQUIRE(cache.handle_ledger_entry(target, ledger.at(target)));
  REQUIRE(cache.consumers_for(target + 1).at(handle) == (direct | supporting));
  cache.check_invariants();
  auto weak_supporting = cache.weak_store_details(target + 1);
  REQUIRE(cache.get_store_at(0, target, 60s) != nullptr);
  REQUIRE(cache.consumers_for(target + 1).at(handle) == direct);
  REQUIRE_FALSE(weak_supporting.expired());
  cache.check_invariants();

  REQUIRE(cache.handle_ledger_entry(target + 1, ledger.at(target + 1)));
  REQUIRE(cache.reply_work().requests_visited == 1);
  REQUIRE(cache.consumers_for(target + 2).empty());
  cache.check_invariants();
  // Existing range adjustment retains an overlapping supporting store until
  // the next adjustment after receipts are disabled.
  REQUIRE(cache.get_store_at(0, target, 60s) != nullptr);
  REQUIRE(cache.consumers_for(target + 1).empty());
  REQUIRE(weak_supporting.expired());
  cache.check_invariants();

  ccf::SeqNoCollection sparse;
  sparse.insert(target);
  sparse.insert(signature);
  REQUIRE(cache.get_states_for(0, sparse, 60s).empty());
  cache.check_invariants();
  REQUIRE(cache.handle_ledger_entry(signature, ledger.at(signature)));
  REQUIRE(cache.reply_work().requests_visited == 1);
  REQUIRE(cache.handle_ledger_entry(target + 1, ledger.at(target + 1)));
  REQUIRE(cache.reply_work().requests_visited == 1);
  REQUIRE(cache.handle_ledger_entry(target + 2, ledger.at(target + 2)));
  REQUIRE(cache.reply_work().requests_visited == 1);
  cache.check_invariants();
  auto states = cache.get_states_for(0, sparse, 60s);
  REQUIRE(states.size() == 2);
  validate_business_transaction(states.front(), target);
  REQUIRE(states.back()->transaction_id.seqno == signature);
  cache.check_invariants();
}

TEST_CASE("StateCache reply routing tracks successive secret dependencies")
{
  using namespace ccf::historical;
  auto state = create_and_init_state();
  write_transactions(*state.kv_store, 3);
  const auto first_rekey = rekey(*state.kv_store, state.ledger_secrets);
  write_transactions(*state.kv_store, 3);
  const auto second_rekey = rekey(*state.kv_store, state.ledger_secrets);
  write_transactions(*state.kv_store, 3);
  const auto third_rekey = rekey(*state.kv_store, state.ledger_secrets);
  const auto signature = write_transactions_and_signature(*state.kv_store, 2);
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto recovered = create_and_init_state(false);
  auto tx = recovered.kv_store->create_read_only_tx();
  ccf::LedgerSecretsMap secrets;
  secrets.emplace(state.ledger_secrets->get_latest(tx));
  recovered.ledger_secrets->restore_historical(std::move(secrets));
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*recovered.kv_store, recovered.ledger_secrets, reader);
  auto& compound_cache = static_cast<StateCacheImpl&>(cache);
  const CompoundHandle app{RequestNamespace::Application, 0};
  const CompoundHandle system{RequestNamespace::System, 0};
  const CompoundHandle overlapping{RequestNamespace::Application, 2};
  const auto oldest = first_rekey - 1;
  const auto middle = second_rekey + 1;
  const auto latest = signature - 1;
  REQUIRE(compound_cache.get_store_at(app, oldest, 60s) == nullptr);
  REQUIRE(compound_cache.get_store_at(system, oldest, 60s) == nullptr);
  REQUIRE(cache.get_store_at(1, middle, 60s) == nullptr);
  REQUIRE(cache.get_state_at(2, third_rekey, 60s) == nullptr);
  REQUIRE(cache.get_store_at(3, latest, 60s) == nullptr);
  REQUIRE(cache.get_store_at(4, oldest, 60s) == nullptr);
  REQUIRE(cache.secret_waiter_count(third_rekey) == 5);
  REQUIRE(cache.get_store_at(4, latest, 60s) == nullptr);
  REQUIRE(cache.secret_waiter_count(third_rekey) == 4);
  REQUIRE(cache.drop_cached_states(4));
  // Only the immediately readable latest entry needs a store.
  REQUIRE(cache.store_slot_count() == 1);
  cache.check_invariants();

  const auto direct = static_cast<uint8_t>(MaintenanceCache::ReplyRole::Direct);
  const auto secret =
    static_cast<uint8_t>(MaintenanceCache::ReplyRole::LedgerSecret);
  REQUIRE(
    cache.consumers_for(third_rekey).at(overlapping) == (direct | secret));
  REQUIRE(reader->writes.size() == 1);
  cache.tick(0ms);
  REQUIRE(reader->writes.size() == 2);
  REQUIRE(reader->writes.back().from == latest);
  REQUIRE(reader->writes.back().to == latest);
  cache.check_invariants();
  REQUIRE(cache.handle_ledger_entry(third_rekey, ledger.at(third_rekey)));
  REQUIRE(cache.reply_work().requests_visited == 4);
  REQUIRE(cache.secret_waiter_count(third_rekey) == 0);
  REQUIRE(cache.secret_waiter_count(second_rekey) == 2);
  REQUIRE(cache.consumers_for(third_rekey).at(overlapping) == direct);
  const auto rekey_store = cache.get_store_at(4, third_rekey, 60s);
  REQUIRE(rekey_store != nullptr);
  auto rekey_tx = rekey_store->create_read_only_tx();
  REQUIRE(rekey_tx.ro<NumToString>("data")->get(0) == "rekey");
  REQUIRE(
    cache.get_estimated_store_cache_size() == ledger.at(third_rekey).size());
  REQUIRE(cache.get_state_at(2, third_rekey, 60s) == nullptr);
  cache.check_invariants();

  REQUIRE(cache.handle_ledger_entry(middle, ledger.at(middle)));
  REQUIRE(cache.reply_work().requests_visited == 1);
  validate_business_transaction(cache.get_store_at(1, middle, 60s), middle);
  REQUIRE(cache.handle_ledger_entry(second_rekey, ledger.at(second_rekey)));
  REQUIRE(cache.reply_work().requests_visited == 2);
  REQUIRE(cache.secret_waiter_count(second_rekey) == 0);
  REQUIRE(cache.secret_waiter_count(first_rekey) == 2);
  cache.check_invariants();
  REQUIRE(cache.handle_ledger_entry(first_rekey, ledger.at(first_rekey)));
  REQUIRE(cache.reply_work().requests_visited == 2);
  REQUIRE(cache.secret_waiter_count(first_rekey) == 0);
  cache.check_invariants();
  REQUIRE(cache.handle_ledger_entry(oldest, ledger.at(oldest)));
  REQUIRE(cache.reply_work().requests_visited == 2);
  validate_business_transaction(
    compound_cache.get_store_at(app, oldest, 60s), oldest);
  validate_business_transaction(
    compound_cache.get_store_at(system, oldest, 60s), oldest);
  REQUIRE(cache.handle_ledger_entry(latest, ledger.at(latest)));
  REQUIRE(cache.reply_work().requests_visited == 1);
  validate_business_transaction(cache.get_store_at(3, latest, 60s), latest);
  cache.check_invariants();

  reader->writes.clear();
  cache.tick(0ms);
  REQUIRE(reader->writes.size() == 1);
  REQUIRE(reader->writes.front().from == third_rekey + 1);
  REQUIRE(reader->writes.front().to == third_rekey + 1);
  REQUIRE(cache.get_state_at(2, third_rekey, 60s) == nullptr);
  REQUIRE(
    cache.handle_ledger_entry(third_rekey + 1, ledger.at(third_rekey + 1)));
  REQUIRE(cache.reply_work().requests_visited == 1);
  REQUIRE(cache.handle_ledger_entry(signature, ledger.at(signature)));
  REQUIRE(cache.reply_work().requests_visited == 1);
  REQUIRE(cache.get_state_at(2, third_rekey, 60s) != nullptr);
  cache.check_invariants();
  REQUIRE(compound_cache.drop_cached_states(app));
  REQUIRE(compound_cache.drop_cached_states(system));
  for (size_t handle = 1; handle <= 4; ++handle)
  {
    REQUIRE(cache.drop_cached_states(handle));
  }
  cache.tick(0ms);
  cache.check_invariants();
  REQUIRE(cache.request_count() == 0);
  REQUIRE(cache.store_slot_count() == 0);
}

TEST_CASE("StateCache finds a signature past an entry with a receipt")
{
  auto state = create_and_init_state(false);
  state.ledger_secrets->init();
  const auto signature = write_transactions_and_signature(*state.kv_store, 2);
  const auto shared = signature - 1;
  const auto earlier = signature - 2;
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);

  REQUIRE(cache.get_store_at(2, signature) == nullptr);
  REQUIRE(cache.handle_ledger_entry(signature, ledger.at(signature)));
  REQUIRE(cache.get_state_at(0, shared) == nullptr);
  REQUIRE(cache.get_state_at(1, earlier) == nullptr);
  REQUIRE(cache.handle_ledger_entry(earlier, ledger.at(earlier)));
  // Request 0 is visited first and fills the shared entry's receipt. Request 1
  // must still search beyond that entry for its own signature.
  REQUIRE(cache.handle_ledger_entry(shared, ledger.at(shared)));
  REQUIRE(cache.get_state_at(0, shared) != nullptr);
  validate_business_transaction(cache.get_state_at(1, earlier), earlier);
  cache.check_invariants();
}

TEST_CASE("StateCache only builds receipts for the entry which was signed")
{
  auto state = create_and_init_state(false);
  state.ledger_secrets->init();
  const auto signature = write_transactions_and_signature(*state.kv_store, 1);
  const auto target = signature - 1;
  const auto ledger = construct_host_ledger(state.kv_store->get_consensus());

  // A different entry for the same transaction ID, under the same secret
  auto fork = create_and_init_state(false);
  fork.kv_store->set_encryptor(
    std::make_shared<ccf::NodeEncryptor>(state.ledger_secrets));
  auto tx = fork.kv_store->create_tx();
  tx.rw<NumToString>("public:data")->put(0, "forked");
  REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  REQUIRE(tx.commit_version() == target);
  const auto fork_ledger =
    construct_host_ledger(fork.kv_store->get_consensus());

  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);

  REQUIRE(cache.get_state_at(0, target) == nullptr);
  REQUIRE(cache.handle_ledger_entry(target, fork_ledger.at(target)));
  REQUIRE(cache.handle_ledger_entry(signature, ledger.at(signature)));
  REQUIRE(cache.get_state_at(0, target) == nullptr);
  cache.check_invariants();

  REQUIRE(cache.drop_cached_states(0));
  cache.tick(0ms);
  REQUIRE(cache.get_state_at(0, target) == nullptr);
  REQUIRE(cache.handle_ledger_entry(target, ledger.at(target)));
  REQUIRE(cache.handle_ledger_entry(signature, ledger.at(signature)));
  validate_business_transaction(cache.get_state_at(0, target), target);
}

TEST_CASE("StateCache shares a rekey reply with an earlier receipt request")
{
  auto state = create_and_init_state();
  const auto earlier = write_transactions(*state.kv_store, 1);
  const auto rekey_seqno = rekey(*state.kv_store, state.ledger_secrets);
  const auto signature = write_transactions_and_signature(*state.kv_store, 1);
  const auto later = signature - 1;
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto recovered = create_and_init_state(false);
  auto tx = recovered.kv_store->create_read_only_tx();
  ccf::LedgerSecretsMap secrets;
  secrets.emplace(state.ledger_secrets->get_latest(tx));
  recovered.ledger_secrets->restore_historical(std::move(secrets));
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*recovered.kv_store, recovered.ledger_secrets, reader);

  REQUIRE(cache.get_store_range(2, later, signature).empty());
  REQUIRE(cache.handle_ledger_entry(later, ledger.at(later)));
  REQUIRE(cache.handle_ledger_entry(signature, ledger.at(signature)));
  REQUIRE(cache.get_state_at(0, rekey_seqno) == nullptr);
  // The second request can use the shared later store for its receipt even
  // while its own stores are pending the earlier secret.
  ccf::SeqNoCollection requested;
  requested.insert(earlier);
  requested.insert(later);
  REQUIRE(cache.get_states_for(1, requested).empty());
  SUBCASE("A damaged private domain cannot satisfy the shared read")
  {
    auto corrupted = ledger.at(rekey_seqno);
    corrupted.back() ^= 1;
    REQUIRE_FALSE(cache.handle_ledger_entry(rekey_seqno, corrupted));
    REQUIRE(cache.get_store_at(3, rekey_seqno, 60s) == nullptr);
    REQUIRE(cache.handle_ledger_entry(rekey_seqno, ledger.at(rekey_seqno)));
    REQUIRE(cache.get_store_at(3, rekey_seqno, 60s) != nullptr);
    REQUIRE(cache.drop_cached_states(3));
    REQUIRE(cache.drop_cached_states(0));
  }
  SUBCASE("The direct request gets the rekey's receipt first")
  {
    REQUIRE(cache.handle_ledger_entry(rekey_seqno, ledger.at(rekey_seqno)));
    REQUIRE(cache.get_state_at(0, rekey_seqno) != nullptr);
    REQUIRE(cache.drop_cached_states(0));
  }
  SUBCASE("Only the earlier request remains when the secret arrives")
  {
    REQUIRE(cache.drop_cached_states(0));
    REQUIRE(cache.handle_ledger_entry(rekey_seqno, ledger.at(rekey_seqno)));
  }
  REQUIRE(cache.handle_ledger_entry(earlier, ledger.at(earlier)));
  REQUIRE(cache.handle_ledger_entry(rekey_seqno, ledger.at(rekey_seqno)));

  const auto states = cache.get_states_for(1, requested);
  REQUIRE(states.size() == 2);
  validate_business_transaction(states.front(), earlier);
  validate_business_transaction(states.back(), later);
  REQUIRE(cache.drop_cached_states(1));
  REQUIRE(cache.drop_cached_states(2));
  cache.tick(0ms);
  cache.check_invariants();
  REQUIRE(cache.store_slot_count() == 0);
  REQUIRE(cache.get_estimated_store_cache_size() == 0);
}

TEST_CASE("StateCache authenticates a secret stored by a recovery")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;
  const auto earlier = write_transactions(kv_store, 1);

  // Unlike a rekey, a recovery starts using the new secret before storing the
  // old one
  state.ledger_secrets->set_secret(earlier + 1, ccf::make_ledger_secret());
  write_transactions(kv_store, 1);
  auto opening = kv_store.create_tx();
  ccf::ShareManager(state.ledger_secrets).issue_recovery_shares(opening);
  opening.rw<NumToString>("data")->put(0, "opening");
  REQUIRE(opening.commit() == ccf::kv::CommitResult::SUCCESS);
  const auto opening_seqno = opening.commit_version();
  state.ledger_secrets->adjust_previous_secret_stored_version(opening_seqno);
  auto ledger = construct_host_ledger(kv_store.get_consensus());

  auto recovered = create_and_init_state(false);
  auto tx = recovered.kv_store->create_read_only_tx();
  ccf::LedgerSecretsMap secrets;
  secrets.emplace(state.ledger_secrets->get_latest(tx));
  recovered.ledger_secrets->restore_historical(std::move(secrets));
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*recovered.kv_store, recovered.ledger_secrets, reader);

  SUBCASE("An earlier entry is requested")
  {
    REQUIRE(cache.get_store_at(0, earlier) == nullptr);

    // A public-only read would not notice damage to the private domain
    auto corrupted = ledger.at(opening_seqno);
    corrupted.back() ^= 1;
    REQUIRE_FALSE(cache.handle_ledger_entry(opening_seqno, corrupted));

    REQUIRE(cache.handle_ledger_entry(opening_seqno, ledger.at(opening_seqno)));
  }
  SUBCASE("Only the opening is requested")
  {
    REQUIRE(cache.get_store_at(1, opening_seqno) == nullptr);
    REQUIRE(cache.secret_waiter_count(opening_seqno) == 0);
    REQUIRE(cache.handle_ledger_entry(opening_seqno, ledger.at(opening_seqno)));

    const auto store = cache.get_store_at(1, opening_seqno);
    REQUIRE(store != nullptr);
    auto opening_tx = store->create_read_only_tx();
    REQUIRE(opening_tx.ro<NumToString>("data")->get(0) == "opening");

    // That was not a secret fetch, so an earlier entry reads the opening again
    REQUIRE(cache.get_store_at(0, earlier) == nullptr);
    REQUIRE(cache.secret_waiter_count(opening_seqno) == 1);
    REQUIRE(cache.handle_ledger_entry(opening_seqno, ledger.at(opening_seqno)));
    REQUIRE(cache.get_store_at(1, opening_seqno) == store);
  }

  REQUIRE(cache.handle_ledger_entry(earlier, ledger.at(earlier)));
  validate_business_transaction(cache.get_store_at(0, earlier), earlier);
  cache.check_invariants();
}

TEST_CASE("StateCache replaces the current secret fetch when an opening moves")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;
  const auto oldest = write_transactions(kv_store, 1);
  const auto rekey_seqno = rekey(kv_store, state.ledger_secrets);
  const auto earlier = write_transactions(kv_store, 1);
  state.ledger_secrets->set_secret(earlier + 1, ccf::make_ledger_secret());
  write_transactions(kv_store, 1);

  // An election rolled back the first opening. This took its place, and a later
  // primary then opened the service again.
  const auto old_opening = write_transactions(kv_store, 1);
  auto opening = kv_store.create_tx();
  ccf::ShareManager(state.ledger_secrets).issue_recovery_shares(opening);
  REQUIRE(opening.commit() == ccf::kv::CommitResult::SUCCESS);
  const auto new_opening = opening.commit_version();
  state.ledger_secrets->adjust_previous_secret_stored_version(old_opening);
  auto ledger = construct_host_ledger(kv_store.get_consensus());

  auto recovered = create_and_init_state(false);
  auto tx = recovered.kv_store->create_read_only_tx();
  ccf::LedgerSecretsMap secrets;
  secrets.emplace(state.ledger_secrets->get_latest(tx));
  recovered.ledger_secrets->restore_historical(std::move(secrets));
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*recovered.kv_store, recovered.ledger_secrets, reader);

  // Request 1 wants the old opening itself. Request 2 looks for the
  // secret where the opening has moved to, and request 0 follows once polled.
  REQUIRE(cache.get_store_at(0, earlier) == nullptr);
  REQUIRE(cache.get_store_at(1, old_opening) == nullptr);
  recovered.ledger_secrets->adjust_previous_secret_stored_version(new_opening);
  REQUIRE(cache.get_store_at(2, oldest) == nullptr);
  REQUIRE(cache.secret_waiter_count(old_opening) == 1);
  REQUIRE(cache.secret_waiter_count(new_opening) == 1);

  REQUIRE(cache.handle_ledger_entry(old_opening, ledger.at(old_opening)));
  REQUIRE(cache.get_store_at(0, earlier) == nullptr);
  REQUIRE(cache.secret_waiter_count(old_opening) == 0);
  REQUIRE(cache.secret_waiter_count(new_opening) == 2);
  cache.check_invariants();

  REQUIRE(cache.handle_ledger_entry(new_opening, ledger.at(new_opening)));
  REQUIRE(cache.secret_waiter_count(rekey_seqno) == 1);
  REQUIRE_FALSE(cache.handle_ledger_entry(old_opening, ledger.at(old_opening)));
  cache.check_invariants();

  validate_business_transaction(
    cache.get_store_at(1, old_opening), old_opening);

  // The older secret is still retried, without request 2 polling to restart it
  reader->writes.clear();
  cache.tick(1000ms);
  REQUIRE(std::ranges::any_of(reader->writes, [&](const auto& read) {
    return read.from <= rekey_seqno && rekey_seqno <= read.to;
  }));
  REQUIRE(cache.handle_ledger_entry(rekey_seqno, ledger.at(rekey_seqno)));
  REQUIRE(cache.handle_ledger_entry(earlier, ledger.at(earlier)));
  REQUIRE(cache.handle_ledger_entry(oldest, ledger.at(oldest)));
  validate_business_transaction(cache.get_store_at(0, earlier), earlier);
  validate_business_transaction(cache.get_store_at(2, oldest), oldest);
  cache.check_invariants();
}

TEST_CASE("StateCache reads an entry again after discarding its reply")
{
  auto state = create_and_init_state(false);
  state.ledger_secrets->init();
  const auto target = write_transactions(*state.kv_store, 1);
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);

  REQUIRE(cache.get_store_at(0, target) == nullptr);
  cache.tick(10ms);
  REQUIRE(reader->writes.size() == 1);
  reader->writes.clear();
  REQUIRE(cache.drop_cached_states(0));

  SUBCASE("The reply was discarded")
  {
    REQUIRE_FALSE(cache.handle_ledger_entry(target, ledger.at(target)));
    REQUIRE(cache.get_store_at(1, target) == nullptr);
    cache.tick(10ms);
    REQUIRE(reader->writes.size() == 1);
  }
  SUBCASE("The reply is still to come")
  {
    REQUIRE(cache.get_store_at(1, target) == nullptr);
    cache.tick(10ms);
    REQUIRE(reader->writes.empty());
  }

  REQUIRE(cache.handle_ledger_entry(target, ledger.at(target)));
  validate_business_transaction(cache.get_store_at(1, target), target);
  cache.check_invariants();
}

TEST_CASE("StateCache finds an opening rewritten after its old entry was read")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;
  const auto earlier = write_transactions(kv_store, 1);
  state.ledger_secrets->set_secret(earlier + 1, ccf::make_ledger_secret());
  write_transactions(kv_store, 1);

  // An election rolled back the first opening, and an ordinary entry took its
  // place before the service was opened again
  const auto old_opening = write_transactions(kv_store, 1);
  auto opening = kv_store.create_tx();
  ccf::ShareManager(state.ledger_secrets).issue_recovery_shares(opening);
  REQUIRE(opening.commit() == ccf::kv::CommitResult::SUCCESS);
  const auto new_opening = opening.commit_version();
  state.ledger_secrets->adjust_previous_secret_stored_version(old_opening);
  auto ledger = construct_host_ledger(kv_store.get_consensus());

  auto recovered = create_and_init_state(false);
  auto tx = recovered.kv_store->create_read_only_tx();
  ccf::LedgerSecretsMap secrets;
  secrets.emplace(state.ledger_secrets->get_latest(tx));
  recovered.ledger_secrets->restore_historical(std::move(secrets));
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*recovered.kv_store, recovered.ledger_secrets, reader);

  REQUIRE(cache.get_store_at(0, earlier) == nullptr);
  SUBCASE("Only the secret is wanted") {}
  SUBCASE("The old entry is also requested")
  {
    REQUIRE(cache.get_store_at(1, old_opening) == nullptr);
  }

  // The secret is not there, but nothing says where it has moved to yet. Wait
  // for the timer, rather than reading the same entry again at once.
  reader->writes.clear();
  for (size_t i = 0; i < 3; ++i)
  {
    REQUIRE(cache.handle_ledger_entry(old_opening, ledger.at(old_opening)));
    REQUIRE(reader->writes.empty());
    cache.check_invariants();
  }
  recovered.ledger_secrets->adjust_previous_secret_stored_version(new_opening);

  const auto answer_reads = [&]() {
    cache.tick(1000ms);
    auto reads = std::move(reader->writes);
    reader->writes.clear();
    for (const auto& read : reads)
    {
      for (auto seqno = read.from; seqno <= read.to; ++seqno)
      {
        cache.handle_ledger_entry(seqno, ledger.at(seqno));
      }
    }
  };
  for (size_t i = 0; i < 5; ++i)
  {
    cache.get_store_at(0, earlier);
    answer_reads();
  }
  validate_business_transaction(cache.get_store_at(0, earlier), earlier);
  cache.check_invariants();
}

TEST_CASE("StateCache follows a moved opening when its old entry is unreadable")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;
  const auto earlier = write_transactions(kv_store, 1);
  state.ledger_secrets->set_secret(earlier + 1, ccf::make_ledger_secret());
  const auto old_opening = write_transactions(kv_store, 1);
  auto opening_tx = kv_store.create_tx();
  ccf::ShareManager(state.ledger_secrets).issue_recovery_shares(opening_tx);
  REQUIRE(opening_tx.commit() == ccf::kv::CommitResult::SUCCESS);
  const auto new_opening = opening_tx.commit_version();
  state.ledger_secrets->adjust_previous_secret_stored_version(old_opening);
  auto ledger = construct_host_ledger(kv_store.get_consensus());

  auto recovered = create_and_init_state(false);
  auto tx = recovered.kv_store->create_read_only_tx();
  ccf::LedgerSecretsMap secrets;
  secrets.emplace(state.ledger_secrets->get_latest(tx));
  recovered.ledger_secrets->restore_historical(std::move(secrets));
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*recovered.kv_store, recovered.ledger_secrets, reader);

  REQUIRE(cache.get_store_at(0, earlier) == nullptr);
  REQUIRE_FALSE(cache.handle_ledger_entry(old_opening, {}));
  recovered.ledger_secrets->adjust_previous_secret_stored_version(new_opening);
  REQUIRE(cache.get_store_at(0, earlier) == nullptr);
  REQUIRE(cache.handle_ledger_entry(new_opening, ledger.at(new_opening)));
  REQUIRE(cache.handle_ledger_entry(earlier, ledger.at(earlier)));
  validate_business_transaction(cache.get_store_at(0, earlier), earlier);
  cache.tick(0ms);
  cache.check_invariants();
}

TEST_CASE("StateCache reads a range narrowed to entries it has secrets for")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;
  const auto earlier = write_transactions(kv_store, 1);
  state.ledger_secrets->set_secret(earlier + 1, ccf::make_ledger_secret());
  const auto readable = write_transactions(kv_store, 1);
  auto opening_tx = kv_store.create_tx();
  ccf::ShareManager(state.ledger_secrets).issue_recovery_shares(opening_tx);
  REQUIRE(opening_tx.commit() == ccf::kv::CommitResult::SUCCESS);
  state.ledger_secrets->adjust_previous_secret_stored_version(
    opening_tx.commit_version());
  auto ledger = construct_host_ledger(kv_store.get_consensus());

  auto recovered = create_and_init_state(false);
  auto tx = recovered.kv_store->create_read_only_tx();
  ccf::LedgerSecretsMap secrets;
  secrets.emplace(state.ledger_secrets->get_latest(tx));
  recovered.ledger_secrets->restore_historical(std::move(secrets));
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*recovered.kv_store, recovered.ledger_secrets, reader);

  REQUIRE(cache.get_store_range(0, earlier, readable).empty());
  REQUIRE(cache.get_store_range(0, readable, readable).empty());
  REQUIRE(cache.handle_ledger_entry(readable, ledger.at(readable)));
  REQUIRE(cache.get_store_range(0, readable, readable).size() == 1);
  cache.check_invariants();
}

TEST_CASE("StateCache secret waiters all resume after a partial exception")
{
  struct ThrowingLedgerReader : public consensus::test::StubLedgerReader
  {
    bool fail = false;

    bool get_range(
      consensus::Index from,
      consensus::Index to,
      consensus::LedgerRangeCallback&& callback) override
    {
      if (fail)
      {
        throw std::bad_alloc();
      }
      return StubLedgerReader::get_range(from, to, std::move(callback));
    }
  };

  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;
  write_transactions(kv_store, 3);
  const auto first_rekey = rekey(kv_store, state.ledger_secrets);
  const auto last_old = write_transactions(kv_store, 3);
  state.ledger_secrets->set_secret(last_old + 1, ccf::make_ledger_secret());
  write_transactions(kv_store, 1);
  auto opening_tx = kv_store.create_tx();
  ccf::ShareManager(state.ledger_secrets).issue_recovery_shares(opening_tx);
  REQUIRE(opening_tx.commit() == ccf::kv::CommitResult::SUCCESS);
  const auto opening = opening_tx.commit_version();
  state.ledger_secrets->adjust_previous_secret_stored_version(opening);
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto recovered = create_and_init_state(false);
  auto tx = recovered.kv_store->create_read_only_tx();
  ccf::LedgerSecretsMap secrets;
  secrets.emplace(state.ledger_secrets->get_latest(tx));
  recovered.ledger_secrets->restore_historical(std::move(secrets));
  auto reader = std::make_shared<ThrowingLedgerReader>();
  MaintenanceCache cache(*recovered.kv_store, recovered.ledger_secrets, reader);
  const auto target = first_rekey - 1;
  REQUIRE(cache.get_store_at(0, target) == nullptr);
  REQUIRE(cache.get_store_at(1, target - 1) == nullptr);
  bool poll_both = false;
  SUBCASE("Both polled")
  {
    poll_both = true;
  }
  SUBCASE("Not directly requested") {}
  SUBCASE("Also directly requested")
  {
    cache.get_store_at(2, opening);
  }
  reader->fail = true;
  REQUIRE_THROWS_AS(
    cache.handle_ledger_entry(opening, ledger.at(opening)), std::bad_alloc);
  reader->fail = false;
  for (size_t i = 0; i < 8; ++i)
  {
    cache.get_store_at(0, target);
    if (poll_both)
    {
      cache.get_store_at(1, target - 1);
    }
    cache.tick(1000ms);
    auto reads = std::move(reader->writes);
    reader->writes.clear();
    for (const auto& read : reads)
    {
      for (auto seqno = read.from; seqno <= read.to; ++seqno)
      {
        cache.handle_ledger_entry(seqno, ledger.at(seqno));
      }
    }
  }
  CHECK(cache.get_store_at(0, target) != nullptr);
  for (size_t i = 0; i < 3; ++i)
  {
    cache.get_store_at(1, target - 1);
    cache.tick(1000ms);
    auto reads = std::move(reader->writes);
    reader->writes.clear();
    for (const auto& read : reads)
    {
      for (auto seqno = read.from; seqno <= read.to; ++seqno)
      {
        cache.handle_ledger_entry(seqno, ledger.at(seqno));
      }
    }
  }
  CHECK(cache.get_store_at(1, target - 1) != nullptr);
}

TEST_CASE(
  "StateCache fresh replies without consumers still trust shared stores")
{
  auto state = create_and_init_state(false);
  state.ledger_secrets->init();
  const auto signature = write_transactions_and_signature(*state.kv_store, 1);
  const auto target = signature - 1;
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);
  REQUIRE(cache.get_store_at(0, target, 60s) == nullptr);
  auto held_details = cache.weak_store_details(target).lock();
  REQUIRE(cache.drop_cached_states(0));
  REQUIRE(cache.consumers_for(target).empty());
  cache.check_invariants();
  REQUIRE(cache.handle_ledger_entry(target, ledger.at(target)));
  REQUIRE(cache.reply_work().requests_visited == 0);
  REQUIRE(cache.get_estimated_store_cache_size() == 0);
  auto returned = cache.get_store_at(1, target, 60s);
  validate_business_transaction(returned, target);
  REQUIRE(cache.get_estimated_store_cache_size() == ledger.at(target).size());
  held_details.reset();
  REQUIRE(cache.drop_cached_states(1));
  cache.tick(0ms);
  cache.check_invariants();
  REQUIRE(cache.store_slot_count() == 0);
  REQUIRE(cache.get_estimated_store_cache_size() == 0);
  validate_business_transaction(returned, target);
}

TEST_CASE("StateCache routing preserves rejection and partial failure behavior")
{
  auto state = create_and_init_state(false);
  state.ledger_secrets->init();
  const auto signature = write_transactions_and_signature(*state.kv_store, 5);
  const auto first = signature - 5;
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  MaintenanceCache cache(*state.kv_store, state.ledger_secrets, reader);
  REQUIRE(cache.get_store_at(0, first + 4, 60s) == nullptr);
  REQUIRE(cache.get_store_range(1, first, first + 2, 60s).empty());
  REQUIRE(cache.get_store_at(2, first + 1, 60s) == nullptr);
  REQUIRE_FALSE(cache.handle_ledger_entry(signature, ledger.at(signature)));
  REQUIRE(cache.reply_work().requests_visited == 0);
  REQUIRE_FALSE(cache.handle_ledger_entry(first, {}));
  REQUIRE(cache.reply_work().requests_visited == 0);
  REQUIRE_FALSE(cache.handle_ledger_entry(first, ledger.at(first + 1)));
  REQUIRE(cache.reply_work().requests_visited == 0);
  auto corrupted = ledger.at(first);
  corrupted.back() ^= 1;
  REQUIRE_FALSE(cache.handle_ledger_entry(first, corrupted));
  REQUIRE(cache.reply_work().requests_visited == 0);
  cache.check_invariants();

  const auto consensus = state.kv_store->get_consensus();
  auto fork = std::make_shared<ccf::kv::test::StubConsensus>();
  fork->view_history.update(1, 3);
  state.kv_store->set_consensus(fork);
  REQUIRE_FALSE(cache.handle_ledger_entry(first, ledger.at(first)));
  REQUIRE(cache.reply_work().requests_visited == 0);
  state.kv_store->set_consensus(consensus);
  cache.check_invariants();

  auto partial = ledger.at(first);
  const auto& next = ledger.at(first + 1);
  partial.insert(
    partial.end(),
    next.begin(),
    next.begin() + ccf::kv::serialised_entry_header_size);
  REQUIRE_FALSE(cache.handle_ledger_entries(first, first + 1, partial));
  REQUIRE(cache.reply_work().requests_visited == 1);
  cache.check_invariants();
  REQUIRE_FALSE(cache.handle_ledger_entry(first, ledger.at(first)));
  REQUIRE(cache.reply_work().requests_visited == 0);
  // A missing entry drops only the requests interested in it, including the
  // one sharing the wrapper as a supporting dependency, so the unrelated
  // request for first + 4 survives
  cache.handle_no_entry(first + 1);
  REQUIRE(cache.request_count() == 1);
  cache.check_invariants();
  REQUIRE_FALSE(cache.handle_ledger_entry(first + 1, ledger.at(first + 1)));
  REQUIRE(cache.reply_work().requests_visited == 0);
  REQUIRE(cache.handle_ledger_entry(first + 4, ledger.at(first + 4)));
  REQUIRE(cache.reply_work().requests_visited == 1);
  validate_business_transaction(
    cache.get_store_at(0, first + 4, 60s), first + 4);
  cache.check_invariants();
  REQUIRE(cache.drop_cached_states(0));
  cache.tick(0ms);
  cache.check_invariants();
  REQUIRE(cache.store_slot_count() == 0);
}

TEST_CASE(
  "StateCache committed dependencies stay routed after partial exceptions")
{
  struct ThrowingLedgerReader : public consensus::test::StubLedgerReader
  {
    bool fail = false;

    bool get_range(
      consensus::Index from,
      consensus::Index to,
      consensus::LedgerRangeCallback&& callback) override
    {
      if (fail)
      {
        throw std::bad_alloc();
      }
      return StubLedgerReader::get_range(from, to, std::move(callback));
    }
  };

  auto state = create_and_init_state();
  write_transactions(*state.kv_store, 3);
  const auto first_rekey = rekey(*state.kv_store, state.ledger_secrets);
  write_transactions(*state.kv_store, 3);
  const auto second_rekey = rekey(*state.kv_store, state.ledger_secrets);
  write_transactions_and_signature(*state.kv_store, 1);
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  auto recovered = create_and_init_state(false);
  auto tx = recovered.kv_store->create_read_only_tx();
  ccf::LedgerSecretsMap secrets;
  secrets.emplace(state.ledger_secrets->get_latest(tx));
  recovered.ledger_secrets->restore_historical(std::move(secrets));
  auto reader = std::make_shared<ThrowingLedgerReader>();
  MaintenanceCache cache(*recovered.kv_store, recovered.ledger_secrets, reader);
  const auto target = first_rekey - 1;

  reader->fail = true;
  REQUIRE_THROWS_AS(cache.get_store_at(0, target, 60s), std::bad_alloc);
  REQUIRE(cache.consumers_for(target).size() == 1);
  REQUIRE(cache.consumers_for(second_rekey).empty());
  cache.check_invariants();
  reader->fail = false;
  REQUIRE(cache.get_store_at(0, target, 60s) == nullptr);
  REQUIRE(cache.secret_waiter_count(second_rekey) == 1);
  cache.check_invariants();

  // The secret is installed before fetching the next one throws.
  // The old forward waiter and its role must both survive the exception.
  reader->fail = true;
  REQUIRE_THROWS_AS(
    cache.handle_ledger_entry(second_rekey, ledger.at(second_rekey)),
    std::bad_alloc);
  REQUIRE(cache.reply_work().requests_visited == 1);
  REQUIRE(cache.secret_waiter_count(second_rekey) == 1);
  REQUIRE(cache.consumers_for(first_rekey).empty());
  cache.check_invariants();
  reader->fail = false;
  REQUIRE(cache.get_store_at(0, target, 60s) == nullptr);
  REQUIRE(cache.secret_waiter_count(second_rekey) == 0);
  REQUIRE(cache.secret_waiter_count(first_rekey) == 1);
  cache.check_invariants();
  REQUIRE(cache.handle_ledger_entry(first_rekey, ledger.at(first_rekey)));
  REQUIRE(cache.reply_work().requests_visited == 1);
  cache.check_invariants();
  REQUIRE(cache.handle_ledger_entry(target, ledger.at(target)));
  REQUIRE(cache.reply_work().requests_visited == 1);
  validate_business_transaction(cache.get_store_at(0, target, 60s), target);
  REQUIRE(cache.drop_cached_states(0));
  cache.tick(0ms);
  cache.check_invariants();
  REQUIRE(cache.store_slot_count() == 0);
}

TEST_CASE("Dropping the last historical secret waiter stops retries")
{
  auto state = create_and_init_state();
  const auto target = write_transactions(*state.kv_store, 1);
  const auto secret = rekey(*state.kv_store, state.ledger_secrets);
  auto recovered = create_and_init_state(false);
  auto tx = recovered.kv_store->create_read_only_tx();
  ccf::LedgerSecretsMap secrets;
  secrets.emplace(state.ledger_secrets->get_latest(tx));
  recovered.ledger_secrets->restore_historical(std::move(secrets));
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  auto cache = std::make_shared<MaintenanceCache>(
    *recovered.kv_store, recovered.ledger_secrets, reader);

  {
    ccf::historical::DeferredQuery query(cache, {2, target}, 100ms);
    REQUIRE_FALSE(query.ready());
    REQUIRE(cache->get_store_at(0, target) == nullptr);
    REQUIRE(cache->secret_waiter_count(secret) == 2);
    REQUIRE(cache->drop_cached_states(0));
    reader->writes.clear();
    cache->tick(1s);
    REQUIRE(reader->writes.size() == 1);
    CHECK(reader->writes.front().from == secret);
  }
  reader->writes.clear();
  cache->tick(1s);
  CHECK(reader->writes.empty());
  CHECK(cache->is_quiescent());
  cache->check_invariants();
}

TEST_CASE("Deferred historical HTTP requests")
{
  struct Writer : ccf::SessionWriter
  {
    std::vector<std::string> responses;
    size_t consumed = 0;
    size_t closes = 0;

    void inbound_consumed(int64_t, size_t bytes) override
    {
      consumed += bytes;
    }

    void write_outbound(int64_t, std::vector<uint8_t>&& bytes) override
    {
      responses.emplace_back(bytes.begin(), bytes.end());
    }

    void close_socket(int64_t) override
    {
      ++closes;
    }
  } writer;

  struct Configuration : ccf::NodeConfigurationStateInterface
  {
    ccf::CCFConfig config;
    nlohmann::json data;
    ccf::NodeConfigurationState state{config, data, {}, true};

    Configuration()
    {
      config.network.rpc_interfaces["test"] = {};
    }

    const ccf::NodeConfigurationState& get() override
    {
      return state;
    }
  };

  auto state = create_and_init_state();
  auto& store = *state.kv_store;
  const auto cert = ccf::crypto::make_ec_key_pair()->self_sign(
    "CN=Historical user", valid_from, valid_to);
  ccf::UserId user;
  {
    auto tx = store.create_tx();
    user = ccf::InternalTablesAccess::add_user(tx, {cert});
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }
  const ccf::SeqNo signature = write_transactions_and_signature(store, 1);
  const auto target = signature - 1;
  auto ledger = construct_host_ledger(store.get_consensus());
  auto cache = std::make_shared<MaintenanceCache>(
    store,
    state.ledger_secrets,
    std::make_shared<consensus::test::StubLedgerReader>());
  ccf::AbstractNodeContext node;
  node.install_subsystem(cache);
  node.install_subsystem(std::make_shared<Configuration>());
  ccf::endpoints::EndpointRegistry registry("app");
  auto handler = std::make_shared<ccf::RpcFrontend>(store, registry, node);
  handler->set_consensus_and_history(store.get_consensus().get(), nullptr);
  handler->open();
  bool wait_for_commit = false;
  bool compact_after_adapter = false;
  size_t callbacks = 0;
  auto make_adapter = [&](std::chrono::milliseconds timeout) {
    return ccf::historical::deferred_read_only_adapter(
      [target, &wait_for_commit, &callbacks](auto& args, auto result) {
        ++callbacks;
        validate_business_transaction(result, target);
        args.rpc_ctx->set_response_body("receipt ready");
        if (wait_for_commit)
        {
          args.tx.template ro<ccf::Configuration>(ccf::Tables::CONFIGURATION);
          args.rpc_ctx->set_consensus_committed_function([](auto& info) {
            info.rpc_ctx->set_response_body("commit callback");
          });
        }
      },
      node,
      [&store](auto view, auto seqno, auto& reason) {
        return ccf::historical::is_tx_committed_v2(
          store.get_consensus().get(), view, seqno, reason);
      },
      timeout);
  };
  auto adapter = make_adapter(100ms);
  registry
    .make_read_only_endpoint(
      "/history",
      HTTP_GET,
      [&](auto& args) {
        if (!wait_for_commit)
        {
          args.rpc_ctx->set_apply_writes(false);
        }
        adapter(args);
        if (compact_after_adapter)
        {
          compact_after_adapter = false;
          write_transactions(store, 1);
          store.compact(store.current_version());
          ccf::tasks::tick(50ms);
          args.tx.template ro<NumToString>("public:data")->get(0);
          FAIL("Expected a compaction conflict");
        }
      },
      {ccf::user_cert_auth_policy})
    .set_forwarding_required(ccf::endpoints::ForwardingRequired::Never)
    .install();
  registry
    .make_read_only_endpoint(
      "/pending",
      HTTP_GET,
      [](auto& args) {
        std::static_pointer_cast<ccf::RpcContextImpl>(args.rpc_ctx)
          ->response_is_pending = true;
      },
      ccf::no_auth_required)
    .install();
  auto commits = std::make_shared<ccf::CommitCallbackSubsystem>();
  auto map = std::make_shared<ccf::RPCMap>();
  map->register_frontend<ccf::ActorsType::users>(handler);

  struct Session : http::HTTPServerSession
  {
    using HTTPServerSession::HTTPServerSession;
    bool closing_at_send = false;

    void send_data(std::vector<uint8_t>&& data) override
    {
      closing_at_send = closing();
      HTTPServerSession::send_data(std::move(data));
    }
  };

  constexpr size_t mib = 1024UL * 1024;
  auto admission = std::make_shared<ccf::tls::InboundAdmission>(4 * mib);
  const auto make_session = [&](int64_t id) {
    return std::make_shared<Session>(
      map,
      id,
      "test",
      writer,
      ccf::crypto::make_verifier(cert)->cert_der(),
      ccf::http::ParserConfiguration{},
      nullptr,
      commits,
      admission);
  };
  auto session = make_session(1);
  auto& board = ccf::tasks::get_main_job_board();
  const auto run = [&board](auto elapsed) {
    board.tick(elapsed);
    while (auto task = board.get_task())
    {
      task->do_task();
    }
  };
  const auto request = std::format(
    "GET /app/history HTTP/1.1\r\nx-ms-ccf-transaction-id: {}.{}\r\n\r\n",
    store.get_consensus()->get_view(target),
    target);
  session->handle_incoming_data({request.begin(), request.end()});
  run(0ms);
  REQUIRE(writer.responses.empty());
  REQUIRE(cache->request_count() == 1);

  SUBCASE("Ignoring Upgrade on a deferred request preserves the next GET")
  {
    run(100ms);
    REQUIRE(writer.responses.size() == 1);
    const auto upgrade = request.substr(0, request.size() - 2) +
      "Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
    const std::string next = "GET /app/unknown HTTP/1.1\r\n\r\n";
    bool pipelined = false;
    SUBCASE("Next GET sent after the response") {}
    SUBCASE("Next GET in the same buffer")
    {
      pipelined = true;
    }
    const auto input = pipelined ? upgrade + next : upgrade;
    session->handle_incoming_data({input.begin(), input.end()});
    run(0ms);
    REQUIRE(writer.responses.size() == 1);
    REQUIRE(cache->handle_ledger_entry(target, ledger.at(target)));
    REQUIRE(cache->handle_ledger_entry(signature, ledger.at(signature)));
    run(10ms);
    if (!pipelined)
    {
      REQUIRE(writer.responses.size() == 2);
      session->handle_incoming_data({next.begin(), next.end()});
      run(0ms);
    }
    REQUIRE(writer.responses.size() == 3);
    CHECK(writer.responses[1].ends_with("receipt ready"));
    CHECK(writer.responses[2].starts_with("HTTP/1.1 404"));
    CHECK(writer.consumed == request.size() + upgrade.size() + next.size());
  }
  SUBCASE("A revoked user cannot receive the historical result")
  {
    auto tx = store.create_tx();
    ccf::InternalTablesAccess::remove_user(tx, user);
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    REQUIRE(cache->handle_ledger_entry(target, ledger.at(target)));
    REQUIRE(cache->handle_ledger_entry(signature, ledger.at(signature)));
    run(10ms);
    REQUIRE(writer.responses.size() == 1);
    CHECK(writer.responses.front().starts_with("HTTP/1.1 401"));
    CHECK(callbacks == 0);
  }
  SUBCASE("A ready receipt survives eviction before dispatch")
  {
    REQUIRE(cache->handle_ledger_entry(target, ledger.at(target)));
    REQUIRE(cache->handle_ledger_entry(signature, ledger.at(signature)));
    SUBCASE("Evicted before the deadline") {}
    SUBCASE("Evicted after the deadline")
    {
      board.tick(101ms);
    }
    cache->set_soft_cache_limit(0);
    cache->tick(1ms);
    REQUIRE(cache->request_count() == 0);
    cache->check_invariants();
    run(10ms);
    REQUIRE(writer.responses.size() == 1);
    CHECK(writer.responses.front().ends_with("receipt ready"));
  }
  SUBCASE("A waiting connection cannot retain the entire inbound budget")
  {
    session->handle_incoming_data(std::vector<uint8_t>(mib / 2));
    session->handle_incoming_data(std::vector<uint8_t>(mib / 2));
    run(0ms);
    CHECK(writer.closes == 0);
    CHECK(writer.consumed == request.size());
    session->handle_incoming_data({'x'});
    run(10ms);
    CHECK(writer.closes == 1);
    CHECK(writer.consumed == request.size() + mib + 1);
    CHECK(writer.responses.empty());
    REQUIRE(admission->try_reserve_waiting(2 * mib));
    admission->release_waiting(2 * mib);
  }
  SUBCASE("Waiting sessions can retain only half the shared inbound budget")
  {
    auto second = make_session(2);
    auto third = make_session(3);
    for (const auto& other : {second, third})
    {
      other->handle_incoming_data({request.begin(), request.end()});
    }
    session->handle_incoming_data(std::vector<uint8_t>(mib));
    second->handle_incoming_data(std::vector<uint8_t>(mib));
    run(0ms);
    REQUIRE(writer.closes == 0);
    third->handle_incoming_data({'x'});
    run(0ms);
    CHECK(third->closing());
    CHECK(writer.closes == 1);
    CHECK(writer.consumed == 3 * request.size() + 1);

    // A new request can still run, and teardown frees both reservations.
    auto active = make_session(4);
    const std::string unknown = "GET /app/unknown HTTP/1.1\r\n\r\n";
    active->handle_incoming_data({unknown.begin(), unknown.end()});
    run(0ms);
    REQUIRE(writer.responses.size() == 1);
    CHECK(writer.responses.front().starts_with("HTTP/1.1 404"));
    session.reset();
    second.reset();
    run(10ms);
    CHECK(writer.responses.size() == 1);
    REQUIRE(admission->try_reserve_waiting(2 * mib));
    admission->release_waiting(2 * mib);
  }
  SUBCASE("One response only after both the entry and its receipt")
  {
    REQUIRE(cache->handle_ledger_entry(target, ledger.at(target)));
    bool progressed = false;
    board.add_task(ccf::tasks::make_basic_task([&]() { progressed = true; }));
    run(10ms);
    REQUIRE(progressed);
    REQUIRE(writer.responses.empty());
    REQUIRE(cache->handle_ledger_entry(signature, ledger.at(signature)));
    // A truncated retry must not invalidate the already completed fetch.
    REQUIRE_FALSE(cache->handle_ledger_entries(target, target, {}));
    run(10ms);
    REQUIRE(writer.responses.size() == 1);
    CHECK(writer.responses.front().ends_with("receipt ready"));
  }
  SUBCASE("Timeout")
  {
    run(100ms);
    REQUIRE(writer.responses.size() == 1);
    CHECK(writer.responses.front().starts_with("HTTP/1.1 504"));
    CHECK(writer.responses.front().contains("HistoricalQueryTimeout"));
  }
  SUBCASE("A stale ledger miss cannot discard a deferred receipt")
  {
    REQUIRE(cache->get_state_at(0, target) == nullptr);
    REQUIRE(cache->handle_ledger_entry(target, ledger.at(target)));
    REQUIRE(cache->handle_ledger_entry(signature, ledger.at(signature)));
    cache->handle_no_entry_range(target, signature);
    CHECK_FALSE(cache->drop_cached_states(0));
    cache->check_invariants();
    run(10ms);
    REQUIRE(writer.responses.size() == 1);
    CHECK(writer.responses.front().ends_with("receipt ready"));
  }
  SUBCASE("A KV retry preserves the pending query and its deadline")
  {
    run(100ms);
    REQUIRE(writer.responses.size() == 1);
    compact_after_adapter = true;
    session->handle_incoming_data({request.begin(), request.end()});
    run(0ms);
    REQUIRE_FALSE(compact_after_adapter);
    REQUIRE(writer.responses.size() == 1);
    REQUIRE(cache->request_count() == 1);
    run(50ms);
    REQUIRE(writer.responses.size() == 2);
    CHECK(writer.responses.back().contains("HistoricalQueryTimeout"));
  }
  SUBCASE("A receipt ready before a short deadline survives delayed dispatch")
  {
    run(100ms);
    REQUIRE(writer.responses.size() == 1);
    adapter = make_adapter(5ms);
    session->handle_incoming_data({request.begin(), request.end()});
    run(0ms);
    run(1ms);
    REQUIRE(cache->handle_ledger_entry(target, ledger.at(target)));
    REQUIRE(cache->handle_ledger_entry(signature, ledger.at(signature)));
    run(4ms);
    REQUIRE(writer.responses.size() == 2);
    CHECK(writer.responses.back().ends_with("receipt ready"));
  }
  SUBCASE("A receipt arriving after the deadline is too late")
  {
    ccf::historical::DeferredQuery late(
      cache, {store.get_consensus()->get_view(target), target}, 100ms);
    board.tick(101ms);
    REQUIRE(cache->handle_ledger_entry(target, ledger.at(target)));
    REQUIRE(cache->handle_ledger_entry(signature, ledger.at(signature)));
    // This request's first cache lookup sees a receipt made after its deadline.
    REQUIRE(late.ready());
    CHECK(late.timed_out);
    CHECK_FALSE(late.state);
    cache->set_soft_cache_limit(0);
    cache->tick(1ms);
    REQUIRE(cache->request_count() == 0);
    run(0ms);
    REQUIRE(writer.responses.size() == 1);
    CHECK(writer.responses.front().contains("HistoricalQueryTimeout"));
  }
  SUBCASE("A deferred response still waits for a requested commit callback")
  {
    wait_for_commit = true;
    REQUIRE(cache->handle_ledger_entry(target, ledger.at(target)));
    REQUIRE(cache->handle_ledger_entry(signature, ledger.at(signature)));
    run(10ms);
    REQUIRE(writer.responses.empty());
    CHECK(cache->request_count() == 0);
    aft::ViewHistory history;
    history.update(1, store.current_txid().view);
    commits->on_commit(store.current_txid(), history);
    run(0ms);
    REQUIRE(writer.responses.size() == 1);
    CHECK(writer.responses.front().ends_with("commit callback"));
  }
  SUBCASE("A second read cannot postpone the first reply")
  {
    session->handle_incoming_data({request.begin(), request.end()});
    run(100ms);
    REQUIRE(writer.responses.size() == 1);
    CHECK(writer.responses.front().contains("HistoricalQueryTimeout"));
    REQUIRE(cache->request_count() == 1);
    REQUIRE(cache->handle_ledger_entry(target, ledger.at(target)));
    REQUIRE(cache->handle_ledger_entry(signature, ledger.at(signature)));
    run(10ms);
    REQUIRE(writer.responses.size() == 2);
    CHECK(writer.responses.back().ends_with("receipt ready"));
  }
  SUBCASE("A missing entry before the deadline remains a failure")
  {
    board.tick(99ms);
    cache->handle_no_entry(target);
    run(10ms);
    REQUIRE(writer.responses.size() == 1);
    CHECK(writer.responses.front().starts_with("HTTP/1.1 500"));
    CHECK(writer.responses.front().contains("HistoricalQueryFailed"));
  }
  SUBCASE("A missing entry at the deadline cannot replace a timeout")
  {
    board.tick(100ms);
    cache->handle_no_entry(target);
    run(0ms);
    REQUIRE(writer.responses.size() == 1);
    CHECK(writer.responses.front().starts_with("HTTP/1.1 504"));
    CHECK(writer.responses.front().contains("HistoricalQueryTimeout"));
  }
  SUBCASE("A truncated supporting signature fails only the deferred caller")
  {
    REQUIRE(cache->get_state_at(0, target) == nullptr);
    auto batch = ledger.at(target);
    const auto& sig = ledger.at(signature);
    size_t bytes = ccf::kv::serialised_entry_header_size;
    SUBCASE("Partial header")
    {
      --bytes;
    }
    SUBCASE("Missing body") {}
    batch.insert(batch.end(), sig.begin(), sig.begin() + bytes);
    REQUIRE_FALSE(cache->handle_ledger_entries(target, signature, batch));
    run(10ms);
    REQUIRE(writer.responses.size() == 1);
    CHECK(writer.responses.front().contains("HistoricalQueryFailed"));
    REQUIRE(cache->handle_ledger_entry(signature, sig));
    REQUIRE(cache->get_state_at(0, target) != nullptr);
    REQUIRE(cache->drop_cached_states(0));
  }
  SUBCASE("Invalid reply fails this request without dropping a polling caller")
  {
    REQUIRE(cache->get_state_at(0, target) == nullptr);
    REQUIRE_FALSE(cache->handle_ledger_entry(target, ledger.at(signature)));
    run(10ms);
    REQUIRE(writer.responses.size() == 1);
    CHECK(writer.responses.front().contains("HistoricalQueryFailed"));
    REQUIRE(cache->drop_cached_states(0));
  }
  SUBCASE("A local history request cannot overtake a forwarded response")
  {
    run(100ms);
    REQUIRE(writer.responses.size() == 1);
    const auto pipeline =
      "GET /app/unknown HTTP/1.1\r\n\r\nGET /app/pending HTTP/1.1\r\n\r\n" +
      request;
    session->handle_incoming_data({pipeline.begin(), pipeline.end()});
    run(0ms);
    REQUIRE(writer.responses.size() == 2);
    CHECK(writer.responses.back().starts_with("HTTP/1.1 404"));
    REQUIRE(cache->request_count() == 0);
    CHECK(writer.consumed == request.size());
    // Forwarded responses arrive via Session::send_data.
    session->send_data({'f', 'w', 'd'});
    run(0ms);
    REQUIRE(writer.responses.size() == 3);
    CHECK(writer.responses.back() == "fwd");
    CHECK(writer.consumed == request.size() + pipeline.size());
    REQUIRE(admission->try_reserve_waiting(2 * mib));
    admission->release_waiting(2 * mib);
    REQUIRE(cache->request_count() == 1);
    REQUIRE(cache->handle_ledger_entry(target, ledger.at(target)));
    REQUIRE(cache->handle_ledger_entry(signature, ledger.at(signature)));
    run(10ms);
    REQUIRE(writer.responses.size() == 4);
    CHECK(writer.responses.back().ends_with("receipt ready"));
  }
  SUBCASE("Disconnect cancels even with another request queued")
  {
    session->handle_incoming_data({request.begin(), request.end()});
    session->mark_closing();
    run(10ms);
    CHECK(writer.responses.empty());
  }
  SUBCASE("A view change stops parsing before the final write is queued")
  {
    session->handle_incoming_data({request.begin(), request.end()});
    auto consensus = std::static_pointer_cast<ccf::kv::test::StubConsensus>(
      store.get_consensus());
    ++consensus->current_view;
    REQUIRE(cache->handle_ledger_entry(target, ledger.at(target)));
    REQUIRE(cache->handle_ledger_entry(signature, ledger.at(signature)));
    run(10ms);
    REQUIRE(writer.responses.size() == 1);
    CHECK(writer.responses.front().contains("SessionConsistencyLost"));
    CHECK(session->closing_at_send);
  }
  SUBCASE("Abandoned delayed task releases the request without replying")
  {
    board.tick(10ms);
    auto task = board.get_task();
    REQUIRE(task);
    task->shutdown();
    CHECK(writer.responses.empty());
  }

  REQUIRE(cache->request_count() == 0);
  const auto sent = writer.responses.size();
  run(1s);
  CHECK(writer.responses.size() == sent);
}

TEST_CASE("StateCache periodic tick")
{
  using namespace std::chrono_literals;

  auto state = create_and_init_state();
  auto stub_writer = std::make_shared<consensus::test::StubLedgerReader>();
  auto cache = std::make_shared<ccf::historical::StateCache>(
    *state.kv_store, state.ledger_secrets, stub_writer);
  REQUIRE(cache->get_state_at(0, 1) == nullptr);

  ccf::tasks::JobBoard job_board;
  cache->start_periodic_tick(job_board, 10ms);

  job_board.tick(10ms);
  REQUIRE(stub_writer->writes.empty());
  auto task = job_board.get_task();
  REQUIRE(task != nullptr);
  task->do_task();
  REQUIRE(!stub_writer->writes.empty());

  cache.reset();
  job_board.tick(10ms);
  REQUIRE(job_board.get_task() == nullptr);
}

TEST_CASE("Historical receipts preserve the transaction view across signatures")
{
  auto signing_mode = ccf::LedgerSignMode::Dual;
  SUBCASE("Raw and COSE signatures") {}
  SUBCASE("COSE-only signatures")
  {
    signing_mode = ccf::LedgerSignMode::CoseOnly;
  }

  auto state = create_and_init_state();
  auto& store = *state.kv_store;
  const auto emit_signature = [&]() {
    const auto txid = store.next_txid().value();
    auto history = store.get_history();
    auto cert = std::make_shared<const ccf::crypto::Pem>(
      state.node_kp->self_sign("CN=Test node", valid_from, valid_to));
    REQUIRE(
      store.commit(
        txid,
        std::make_unique<
          ccf::MerkleTreeHistoryPendingTx<ccf::MerkleTreeHistory>>(
          txid,
          store,
          *history,
          ccf::NodeId{"node_id"},
          *state.node_kp,
          *state.service_kp,
          nullptr,
          cert,
          history->get_cose_signatures_config(),
          signing_mode),
        true) == ccf::kv::CommitResult::SUCCESS);
    REQUIRE(store.get_consensus()->get_committed_seqno() == txid.seqno);
    store.compact(txid.seqno);
    return txid;
  };

  const auto seqno = write_transactions(store, 1);
  const auto transaction_id = store.current_txid();
  const auto closing_signature_id = emit_signature();
  REQUIRE(closing_signature_id.view == transaction_id.view);
  store.rollback(closing_signature_id, closing_signature_id.view + 1);
  const auto later_signature_id = emit_signature();
  REQUIRE(later_signature_id.view == transaction_id.view + 1);
  REQUIRE(later_signature_id.seqno == closing_signature_id.seqno + 1);

  auto ledger = construct_host_ledger(store.get_consensus());
  const auto node_cert =
    state.node_kp->self_sign("CN=Test node", valid_from, valid_to);

  // Checks that a receipt for the transaction verifies, and that it was
  // produced by the given signature
  const auto check_transaction_receipt =
    [&](const ccf::TxReceiptImpl& receipt, const ccf::TxID& signature_id) {
      REQUIRE(receipt.commit_evidence.has_value());
      REQUIRE(receipt.write_set_digest.has_value());
      REQUIRE(receipt.path != nullptr);
      const auto cose_receipt = ccf::describe_cose_receipt_v1(receipt);
      REQUIRE(cose_receipt.has_value());
      const auto decoded_receipt =
        ccf::cose::decode_ccf_receipt(cose_receipt.value(), false);
      CHECK(decoded_receipt.phdr.ccf.txid == signature_id.to_str());

      auto root = receipt.claims_digest.empty() ?
        ccf::crypto::Sha256Hash(
          receipt.write_set_digest.value(),
          ccf::crypto::Sha256Hash(receipt.commit_evidence.value())) :
        ccf::crypto::Sha256Hash(
          receipt.write_set_digest.value(),
          ccf::crypto::Sha256Hash(receipt.commit_evidence.value()),
          receipt.claims_digest.value());
      for (const auto& step : *receipt.path)
      {
        ccf::crypto::Sha256Hash sibling;
        std::copy(
          std::begin(step.hash.bytes),
          std::end(step.hash.bytes),
          sibling.h.begin());
        root = step.direction == ccf::HistoryTree::Path::Direction::PATH_LEFT ?
          ccf::crypto::Sha256Hash(sibling, root) :
          ccf::crypto::Sha256Hash(root, sibling);
      }
      const auto cose_verifier = ccf::crypto::make_cose_verifier_from_key(
        state.service_kp->public_key_pem());
      CHECK(cose_verifier->verify_detached(cose_receipt.value(), root.h));

      if (signing_mode == ccf::LedgerSignMode::Dual)
      {
        REQUIRE(receipt.signature.has_value());
        const auto verifier = ccf::crypto::make_verifier(node_cert);
        // The root is a SHA-256 digest, so the digest type must be given
        // explicitly (as verify_node_signature does): the default for a P-384
        // key is SHA-384, and stock OpenSSL rejects a 32-byte input for it.
        CHECK(verifier->verify_hash(
          root.h, receipt.signature.value(), ccf::crypto::MDType::SHA256));
      }
      else
      {
        REQUIRE_FALSE(receipt.signature.has_value());
      }
    };

  // Checks that a signature transaction reports its own TxID, and keeps the
  // receipt formed from its own signature rather than a proof from a later
  // signature
  const auto check_signature_state =
    [&](
      const ccf::historical::StatePtr& historical_state,
      const ccf::TxID& signature_id) {
      REQUIRE(historical_state != nullptr);
      CHECK(historical_state->transaction_id == signature_id);
      REQUIRE(historical_state->receipt != nullptr);
      CHECK(historical_state->receipt->path == nullptr);
      const auto cose_signature =
        ccf::describe_cose_signature_v1(*historical_state->receipt);
      REQUIRE(cose_signature.has_value());
      CHECK(
        ccf::cose::decode_ccf_receipt(cose_signature.value(), false)
          .phdr.ccf.txid == signature_id.to_str());
    };

  // The transaction is covered both by the closing signature of its own view
  // and by the first signature of the next view. Whichever arrives first
  // produces its receipt, which must be formed with the transaction's own
  // view, and the other must not replace it.
  for (const bool later_signature_first : {false, true})
  {
    CAPTURE(later_signature_first);
    const auto first_signature_id =
      later_signature_first ? later_signature_id : closing_signature_id;
    const auto second_signature_id =
      later_signature_first ? closing_signature_id : later_signature_id;

    auto reader = std::make_shared<consensus::test::StubLedgerReader>();
    ccf::historical::StateCache cache(store, state.ledger_secrets, reader);
    REQUIRE(cache.get_state_range(0, seqno, later_signature_id.seqno).empty());
    cache.tick(std::chrono::milliseconds(0));
    REQUIRE(cache.handle_ledger_entry(seqno, ledger.at(seqno)));
    REQUIRE(cache.handle_ledger_entry(
      first_signature_id.seqno, ledger.at(first_signature_id.seqno)));

    {
      const auto historical_state = cache.get_state_at(1, seqno);
      REQUIRE(historical_state != nullptr);
      CHECK(historical_state->transaction_id == transaction_id);
      REQUIRE(historical_state->receipt != nullptr);
      check_transaction_receipt(*historical_state->receipt, first_signature_id);
    }

    REQUIRE(cache.handle_ledger_entry(
      second_signature_id.seqno, ledger.at(second_signature_id.seqno)));
    const auto historical_states =
      cache.get_state_range(0, seqno, later_signature_id.seqno);
    REQUIRE(historical_states.size() == 3);

    const auto& historical_state = historical_states[0];
    REQUIRE(historical_state != nullptr);
    CHECK(historical_state->transaction_id == transaction_id);
    REQUIRE(historical_state->receipt != nullptr);
    check_transaction_receipt(*historical_state->receipt, first_signature_id);

    check_signature_state(historical_states[1], closing_signature_id);
    check_signature_state(historical_states[2], later_signature_id);
  }
}

TEST_CASE("Historical cache rejects signatures which misreport their TxID")
{
  auto signing_mode = ccf::LedgerSignMode::Dual;
  SUBCASE("Raw and COSE signatures") {}
  SUBCASE("COSE-only signatures")
  {
    signing_mode = ccf::LedgerSignMode::CoseOnly;
  }

  auto state = create_and_init_state();
  auto& store = *state.kv_store;
  auto history = store.get_history();
  const auto node_cert =
    state.node_kp->self_sign("CN=Test node", valid_from, valid_to);

  write_transactions(store, 1);

  // Write a signature transaction by hand, which declares a TxID in a later
  // view than the one it is actually committed in
  const auto signature_txid = store.next_txid().value();
  const auto signature_seqno = signature_txid.seqno;
  const ccf::TxID declared_id{signature_txid.view + 1, signature_seqno};
  {
    class MisreportedSignatureTx : public ccf::kv::PendingTx
    {
      ccf::kv::Store& store;
      ccf::TxID txid;
      ccf::TxID declared_id;
      ccf::LedgerSignMode signing_mode;
      ccf::crypto::Sha256Hash root;
      std::vector<uint8_t> serialised_tree;
      ccf::crypto::ECKeyPairPtr node_kp;
      ccf::crypto::Pem node_cert;
      ccf::crypto::ECKeyPairPtr service_kp;
      ccf::COSESignaturesConfig cose_config;

    public:
      MisreportedSignatureTx(
        ccf::kv::Store& store_,
        ccf::TxID txid_,
        ccf::TxID declared_id_,
        ccf::LedgerSignMode signing_mode_,
        ccf::crypto::Sha256Hash root_,
        std::vector<uint8_t> serialised_tree_,
        ccf::crypto::ECKeyPairPtr node_kp_,
        ccf::crypto::Pem node_cert_,
        ccf::crypto::ECKeyPairPtr service_kp_,
        ccf::COSESignaturesConfig cose_config_) :
        store(store_),
        txid(txid_),
        declared_id(declared_id_),
        signing_mode(signing_mode_),
        root(root_),
        serialised_tree(std::move(serialised_tree_)),
        node_kp(std::move(node_kp_)),
        node_cert(std::move(node_cert_)),
        service_kp(std::move(service_kp_)),
        cose_config(std::move(cose_config_))
      {}

      ccf::kv::PendingTxInfo call() override
      {
        auto tx = store.create_reserved_tx(txid);
        const std::vector<uint8_t> root_hash(root.h.begin(), root.h.end());
        if (signing_mode == ccf::LedgerSignMode::Dual)
        {
          tx.wo<ccf::Signatures>(ccf::Tables::SIGNATURES)
            ->put(ccf::PrimarySignature(
              ccf::NodeId{"node_id"},
              declared_id.seqno,
              declared_id.view,
              root,
              {},
              node_kp->sign_hash(root_hash.data(), root_hash.size()),
              node_cert));
        }
        tx.wo<ccf::CoseSignatures>(ccf::Tables::COSE_SIGNATURES)
          ->put(
            ccf::IdentityType::CLASSICAL,
            ccf::cose::sign_ledger(
              *service_kp,
              ccf::crypto::kid_from_key(service_kp->public_key_der()),
              0,
              cose_config.issuer,
              cose_config.subject,
              declared_id.to_str(),
              root_hash));
        tx.wo<ccf::SerialisedMerkleTree>(ccf::Tables::SERIALISED_MERKLE_TREE)
          ->put(serialised_tree);
        return tx.commit_reserved();
      }
    };

    auto pending = std::make_unique<MisreportedSignatureTx>(
      store,
      signature_txid,
      declared_id,
      signing_mode,
      history->get_replicated_state_root(),
      history->serialise_tree(signature_seqno - 1),
      state.node_kp,
      node_cert,
      state.service_kp,
      history->get_cose_signatures_config());
    REQUIRE(
      store.commit(signature_txid, std::move(pending), true) ==
      ccf::kv::CommitResult::SUCCESS);
  }
  const auto signature_id = store.current_txid();
  REQUIRE(signature_id.seqno == signature_seqno);
  REQUIRE(signature_id != declared_id);

  auto ledger = construct_host_ledger(store.get_consensus());
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  ccf::historical::StateCache cache(store, state.ledger_secrets, reader);
  REQUIRE(cache.get_state_at(0, signature_id.seqno) == nullptr);
  cache.tick(std::chrono::milliseconds(0));
  CHECK_FALSE(cache.handle_ledger_entry(
    signature_id.seqno, ledger.at(signature_id.seqno)));
  CHECK(cache.get_state_at(0, signature_id.seqno) == nullptr);
}

TEST_CASE("StateCache point queries")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;

  ccf::kv::Version low_signature_transaction;
  ccf::kv::Version high_signature_transaction;

  {
    INFO("Build some interesting state in the store");
    low_signature_transaction = write_transactions_and_signature(kv_store, 3);
    high_signature_transaction = write_transactions_and_signature(kv_store, 20);
    REQUIRE(kv_store.current_version() == high_signature_transaction);
  }

  const auto low_seqno = low_signature_transaction + 2;
  const auto high_seqno = high_signature_transaction - 3;
  const auto unsigned_seqno = high_signature_transaction + 5;

  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  REQUIRE(ledger.size() == high_signature_transaction);

  // Now we actually get to the historical queries
  auto stub_writer = std::make_shared<consensus::test::StubLedgerReader>();
  ccf::historical::StateCache cache(
    kv_store, state.ledger_secrets, stub_writer);

  static const ccf::historical::RequestHandle default_handle = 0;
  static const ccf::historical::RequestHandle low_handle = 1;
  static const ccf::historical::RequestHandle high_handle = 2;

  {
    INFO(
      "Initially, no stores are available, even if they're requested multiple "
      "times");
    REQUIRE(cache.get_state_at(low_handle, low_seqno) == nullptr);
    REQUIRE(cache.get_state_at(low_handle, low_seqno) == nullptr);
    REQUIRE(cache.get_state_at(high_handle, high_seqno) == nullptr);
    REQUIRE(cache.get_state_at(low_handle, low_seqno) == nullptr);
    REQUIRE(cache.get_state_at(default_handle, unsigned_seqno) == nullptr);
    REQUIRE(cache.get_state_at(high_handle, high_seqno) == nullptr);
    REQUIRE(cache.get_state_at(low_handle, low_seqno) == nullptr);
  }

  {
    INFO("No stores are requested until tick occurs");
    REQUIRE(stub_writer->writes.empty());

    cache.tick(std::chrono::milliseconds(0));

    REQUIRE(!stub_writer->writes.empty());
    INFO(
      "If too much time passes without providing request seqnos, failures are "
      "logged");
  }

  {
    INFO("The host sees requests for these indices");
    REQUIRE(!stub_writer->writes.empty());
    std::set<ccf::SeqNo> expected{low_seqno, high_seqno, unsigned_seqno};
    std::set<ccf::SeqNo> actual;
    for (const auto& write : stub_writer->writes)
    {
      REQUIRE(write.from == write.to);
      // Despite multiple calls for each seqno, the host only sees a single
      // request for each
      REQUIRE(actual.insert(write.from).second);
    }
    stub_writer->writes.clear();
    REQUIRE(actual == expected);
  }

  {
    INFO(
      "Once sufficient time passed, requested but unprovided entries will be "
      "re-requested");

    REQUIRE(stub_writer->writes.empty());
    cache.tick(ccf::historical::slow_fetch_threshold);
    REQUIRE(!stub_writer->writes.empty());

    const auto& write = stub_writer->writes[0];
    REQUIRE(write.from == write.to);
    REQUIRE(write.from == low_seqno);
    stub_writer->writes.clear();
  }

  auto provide_ledger_entry = [&](size_t i) {
    bool accepted = cache.handle_ledger_entry(i, ledger.at(i));
    return accepted;
  };

  {
    INFO("Cache doesn't accept arbitrary entries");
    REQUIRE_FALSE(provide_ledger_entry(high_seqno - 1));
    REQUIRE_FALSE(provide_ledger_entry(high_seqno + 1));
  }

  {
    INFO(
      "Cache accepts requested entries, and then range of supporting entries");
    REQUIRE(provide_ledger_entry(high_seqno));

    {
      INFO("Cache doesn't accept repeat submissions for known entries");
      REQUIRE_FALSE(provide_ledger_entry(high_seqno));
    }

    // Count up to next signature
    for (size_t i = high_seqno + 1; i < high_signature_transaction; ++i)
    {
      REQUIRE(provide_ledger_entry(i));
      REQUIRE(cache.get_state_at(high_handle, high_seqno) == nullptr);
    }

    REQUIRE(provide_ledger_entry(high_signature_transaction));
    REQUIRE(cache.get_state_at(high_handle, high_seqno) != nullptr);
  }

  {
    INFO(
      "Cache accepts _wrong_ requested entry, and the range of supporting "
      "entries");
    // NB: This is _a_ valid entry, but not at this seqno.
    REQUIRE(cache.get_state_at(low_handle, low_seqno) == nullptr);
    REQUIRE_FALSE(
      cache.handle_ledger_entry(low_seqno, ledger.at(low_seqno + 1)));
  }

  {
    INFO("Historical state can be retrieved from provided entries");
    auto state_at_seqno = cache.get_state_at(high_handle, high_seqno);
    REQUIRE(state_at_seqno != nullptr);

    validate_business_transaction(state_at_seqno, high_seqno);
  }

  {
    INFO("Cache doesn't throw when given junk");
    REQUIRE(cache.get_state_at(default_handle, unsigned_seqno) == nullptr);
    bool result;
    REQUIRE_NOTHROW(result = cache.handle_ledger_entry(unsigned_seqno, {}));
    REQUIRE(!result);
    REQUIRE_NOTHROW(
      result = cache.handle_ledger_entry(unsigned_seqno, {0x1, 0x2, 0x3}));
    REQUIRE(!result);
    REQUIRE_NOTHROW(
      result = cache.handle_ledger_entry(unsigned_seqno, ledger[low_seqno]));
    REQUIRE(!result);
    REQUIRE_NOTHROW(
      result = cache.handle_ledger_entry(
        unsigned_seqno, ledger[high_signature_transaction]));
    REQUIRE(!result);
  }

  {
    // Drop state so it doesn't interfere with next test
    cache.drop_cached_states(low_handle);
    cache.drop_cached_states(high_handle);

    INFO(std::format(
      "Signature transactions can be requested between {} and {}",
      low_signature_transaction,
      high_signature_transaction));
    for (const auto i : {low_signature_transaction, high_signature_transaction})
    {
      INFO(std::format("Requesting signature at {}", i));
      auto state_at_seqno = cache.get_state_at(default_handle, i);

      REQUIRE(state_at_seqno == nullptr);

      REQUIRE(provide_ledger_entry(i));

      state_at_seqno = cache.get_state_at(default_handle, i);
      REQUIRE(state_at_seqno != nullptr);
      INFO(std::format("Receipt for transaction at {}", i));
      REQUIRE(state_at_seqno->receipt.get() != nullptr);
    }

    {
      INFO("State remains available for future requests using the same handle");
      const auto state1 =
        cache.get_state_at(default_handle, high_signature_transaction);
      REQUIRE(state1 != nullptr);

      const auto state2 =
        cache.get_state_at(default_handle, high_signature_transaction);
      REQUIRE(*state1 == *state2);
    }

    {
      INFO("Dropping a handle deletes it, and it can no longer be retrieved");
      cache.drop_cached_states(default_handle);
      const auto dropped_state =
        cache.get_state_at(default_handle, high_signature_transaction);
      REQUIRE(dropped_state == nullptr);
      cache.drop_cached_states(default_handle);
    }

    {
      INFO("Handles are dropped automatically after their expiry duration");
      const auto high_handle_expiry_time = std::chrono::seconds(30);

      // Initial requests - low uses default expiry while high gets custom
      // expiry
      cache.set_default_expiry_duration(std::chrono::seconds(60));
      cache.get_state_at(low_handle, low_signature_transaction);
      cache.get_state_at(
        high_handle, high_signature_transaction, high_handle_expiry_time);

      REQUIRE(provide_ledger_entry(low_signature_transaction));
      REQUIRE(provide_ledger_entry(high_signature_transaction));

      // NB: Calling get_state_at always resets the expiry time, so it must be
      // passed on each retrieval attempt

      // No time has passed, both are available
      REQUIRE(
        cache.get_state_at(low_handle, low_signature_transaction) != nullptr);
      REQUIRE(
        cache.get_state_at(
          high_handle, high_signature_transaction, high_handle_expiry_time) !=
        nullptr);

      // Some time passes, but not enough for either expiry
      cache.tick(std::chrono::milliseconds(20'000));
      REQUIRE(
        cache.get_state_at(low_handle, low_signature_transaction) != nullptr);
      REQUIRE(
        cache.get_state_at(
          high_handle, high_signature_transaction, high_handle_expiry_time) !=
        nullptr);

      // More time passes, and one request expires
      cache.tick(std::chrono::milliseconds(40'000));
      REQUIRE(
        cache.get_state_at(low_handle, low_signature_transaction) != nullptr);
      REQUIRE(
        cache.get_state_at(
          high_handle, high_signature_transaction, high_handle_expiry_time) ==
        nullptr);

      // More time passes, and both requests expire
      cache.tick(std::chrono::milliseconds(60'000));
      REQUIRE(
        cache.get_state_at(low_handle, low_signature_transaction) == nullptr);
      REQUIRE(
        cache.get_state_at(
          high_handle, high_signature_transaction, high_handle_expiry_time) ==
        nullptr);
    }
  }
}

TEST_CASE("StateCache get store vs get state")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;

  ccf::kv::Version signature_transaction;

  {
    INFO("Build some interesting state in the store");
    signature_transaction = write_transactions_and_signature(kv_store, 8);
    REQUIRE(kv_store.current_version() == signature_transaction);
  }

  const auto seqno_a = signature_transaction / 3;
  const auto seqno_b = signature_transaction / 2;

  auto ledger = construct_host_ledger(kv_store.get_consensus());
  REQUIRE(ledger.size() == signature_transaction);

  // Now we actually get to the historical queries
  auto stub_writer = std::make_shared<consensus::test::StubLedgerReader>();
  ccf::historical::StateCache cache(
    kv_store, state.ledger_secrets, stub_writer);

  static const ccf::historical::RequestHandle default_handle = 0;

  auto provide_ledger_entry = [&](size_t i) {
    bool accepted = cache.handle_ledger_entry(i, ledger.at(i));
    return accepted;
  };

  auto provide_ledger_entry_range = [&](size_t a, size_t b) {
    for (size_t i = a; i <= b; ++i)
    {
      bool accepted = provide_ledger_entry(i);
      if (!accepted)
      {
        return false;
      }
    }
    return true;
  };

  {
    INFO("Stores can be retrieved directly");
    REQUIRE(cache.get_store_at(default_handle, seqno_a) == nullptr);
    REQUIRE(provide_ledger_entry(seqno_a));
    REQUIRE(cache.get_store_at(default_handle, seqno_a) != nullptr);
    cache.drop_cached_states(default_handle);

    REQUIRE(cache.get_store_at(default_handle, seqno_b) == nullptr);
    REQUIRE(provide_ledger_entry(seqno_b));
    REQUIRE(cache.get_store_at(default_handle, seqno_b) != nullptr);
    cache.drop_cached_states(default_handle);

    REQUIRE(
      cache.get_store_at(default_handle, signature_transaction) == nullptr);
    REQUIRE(provide_ledger_entry(signature_transaction));
    REQUIRE(
      cache.get_store_at(default_handle, signature_transaction) != nullptr);
    cache.drop_cached_states(default_handle);
  }

  {
    INFO("States require additional context");
    REQUIRE(cache.get_state_at(default_handle, seqno_a) == nullptr);
    REQUIRE(provide_ledger_entry(seqno_a));
    REQUIRE(cache.get_state_at(default_handle, seqno_a) == nullptr);
    REQUIRE(provide_ledger_entry_range(seqno_a + 1, signature_transaction));
    auto state_a = cache.get_state_at(default_handle, seqno_a);
    REQUIRE(state_a != nullptr);
    REQUIRE(state_a->receipt != nullptr);
    cache.drop_cached_states(default_handle);

    REQUIRE(cache.get_state_at(default_handle, seqno_b) == nullptr);
    REQUIRE(provide_ledger_entry(seqno_b));
    REQUIRE(cache.get_state_at(default_handle, seqno_b) == nullptr);
    REQUIRE(provide_ledger_entry_range(seqno_b + 1, signature_transaction));
    auto state_b = cache.get_state_at(default_handle, seqno_b);
    REQUIRE(state_b != nullptr);
    REQUIRE(state_b->receipt != nullptr);
    cache.drop_cached_states(default_handle);

    REQUIRE(
      cache.get_state_at(default_handle, signature_transaction) == nullptr);
    REQUIRE(provide_ledger_entry(signature_transaction));
    auto state_sig = cache.get_state_at(default_handle, signature_transaction);
    REQUIRE(state_sig != nullptr);
    REQUIRE(state_sig->receipt != nullptr);
    cache.drop_cached_states(default_handle);
  }

  {
    INFO("Switching between store requests and state requests");
    {
      REQUIRE(cache.get_store_at(default_handle, seqno_a) == nullptr);
      REQUIRE(provide_ledger_entry(seqno_a));
      REQUIRE(cache.get_store_at(default_handle, seqno_a) != nullptr);

      REQUIRE(cache.get_state_at(default_handle, seqno_a) == nullptr);
      REQUIRE(provide_ledger_entry_range(seqno_a + 1, signature_transaction));
      auto state_a = cache.get_state_at(default_handle, seqno_a);
      REQUIRE(state_a != nullptr);
      REQUIRE(state_a->receipt != nullptr);
      cache.drop_cached_states(default_handle);
    }

    {
      REQUIRE(cache.get_state_at(default_handle, seqno_b) == nullptr);
      REQUIRE(provide_ledger_entry_range(seqno_b, signature_transaction));
      auto state_b = cache.get_state_at(default_handle, seqno_b);
      REQUIRE(state_b != nullptr);
      REQUIRE(state_b->receipt != nullptr);

      REQUIRE(cache.get_store_at(default_handle, seqno_b) != nullptr);

      state_b = cache.get_state_at(default_handle, seqno_b);
      REQUIRE(state_b != nullptr);
      REQUIRE(state_b->receipt != nullptr);
      cache.drop_cached_states(default_handle);
    }

    {
      REQUIRE(
        cache.get_store_at(default_handle, signature_transaction) == nullptr);
      REQUIRE(provide_ledger_entry(signature_transaction));
      REQUIRE(
        cache.get_store_at(default_handle, signature_transaction) != nullptr);

      auto state_sig =
        cache.get_state_at(default_handle, signature_transaction);
      REQUIRE(state_sig != nullptr);
      REQUIRE(state_sig->receipt != nullptr);
      cache.drop_cached_states(default_handle);
    }
  }

  {
    INFO("Switching between range store requests and range state requests");
    {
      REQUIRE(cache.get_store_range(default_handle, seqno_a, seqno_b).empty());
      REQUIRE(provide_ledger_entry_range(seqno_a, seqno_b));
      REQUIRE_FALSE(
        cache.get_store_range(default_handle, seqno_a, seqno_b).empty());

      REQUIRE(cache.get_state_range(default_handle, seqno_a, seqno_b).empty());
      REQUIRE(provide_ledger_entry_range(seqno_b + 1, signature_transaction));
      auto states = cache.get_state_range(default_handle, seqno_a, seqno_b);
      REQUIRE_FALSE(states.empty());
      for (auto& range_state : states)
      {
        REQUIRE(range_state != nullptr);
        REQUIRE(range_state->receipt != nullptr);
      }
      cache.drop_cached_states(default_handle);
    }

    {
      REQUIRE(cache.get_state_range(default_handle, seqno_a, seqno_b).empty());
      REQUIRE(provide_ledger_entry_range(seqno_a, signature_transaction));
      auto states = cache.get_state_range(default_handle, seqno_a, seqno_b);
      REQUIRE_FALSE(states.empty());
      for (auto& range_state : states)
      {
        REQUIRE(range_state != nullptr);
        REQUIRE(range_state->receipt != nullptr);
      }

      REQUIRE_FALSE(
        cache.get_store_range(default_handle, seqno_a, seqno_b).empty());

      states = cache.get_state_range(default_handle, seqno_a, seqno_b);
      REQUIRE_FALSE(states.empty());
      for (auto& range_state : states)
      {
        REQUIRE(range_state != nullptr);
        REQUIRE(range_state->receipt != nullptr);
      }
      cache.drop_cached_states(default_handle);
    }

    {
      REQUIRE(
        cache.get_store_range(default_handle, seqno_a, signature_transaction)
          .empty());
      REQUIRE(provide_ledger_entry_range(seqno_a, signature_transaction));
      REQUIRE_FALSE(
        cache.get_store_range(default_handle, seqno_a, signature_transaction)
          .empty());

      auto states =
        cache.get_state_range(default_handle, seqno_a, signature_transaction);
      REQUIRE_FALSE(states.empty());
      for (auto& range_state : states)
      {
        REQUIRE(range_state != nullptr);
        REQUIRE(range_state->receipt != nullptr);
      }
      cache.drop_cached_states(default_handle);
    }
  }

  {
    INFO("Empty ranges are an error");

    const ccf::SeqNoCollection empty{};
    REQUIRE_THROWS(cache.get_stores_for(default_handle, empty));
    REQUIRE_THROWS(cache.get_states_for(default_handle, empty));
  }
}

TEST_CASE("StateCache range queries")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;

  std::vector<ccf::kv::Version> signature_versions;

  const auto begin_seqno = kv_store.current_version() + 1;

  {
    INFO("Build some interesting state in the store");
    for (size_t batch_size : {10, 5, 2, 20, 5})
    {
      signature_versions.push_back(
        write_transactions_and_signature(kv_store, batch_size));
    }
  }

  const auto end_seqno = kv_store.current_version();

  ccf::historical::StateCache cache(
    kv_store,
    state.ledger_secrets,
    std::make_shared<consensus::test::StubLedgerReader>());
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());

  auto provide_ledger_entry = [&](size_t i) {
    bool accepted = cache.handle_ledger_entry(i, ledger.at(i));
    return accepted;
  };

  std::random_device rd;
  std::mt19937 g(rd());
  auto fetch_and_validate_range = [&](
                                    ccf::kv::Version range_start,
                                    ccf::kv::Version range_end) {
    constexpr auto this_handle = 42;
    {
      auto stores = cache.get_store_range(this_handle, range_start, range_end);
      REQUIRE(stores.empty());
    }

    // Cache is robust to receiving these out-of-order, so stress that by
    // submitting out-of-order
    std::vector<size_t> to_provide(1 + range_end - range_start);
    std::iota(to_provide.begin(), to_provide.end(), range_start);
    std::shuffle(to_provide.begin(), to_provide.end(), g);

    for (const auto seqno : to_provide)
    {
      // Some of these may be unrequested since they overlapped with the
      // previous range so are already known. Provide them all blindly for
      // simplicity, and make no assertion on the return code.
      provide_ledger_entry(seqno);
    }

    {
      auto stores = cache.get_store_range(this_handle, range_start, range_end);
      REQUIRE(!stores.empty());

      const auto range_size = to_provide.size();
      REQUIRE(stores.size() == range_size);
      for (auto& store : stores)
      {
        REQUIRE(store != nullptr);
        const auto seqno = store->current_txid().seqno;

        // Don't validate anything about signature transactions, just the
        // business transactions between them
        if (!std::ranges::contains(signature_versions, seqno))
        {
          validate_business_transaction(store, seqno);
        }
      }
    }

    // Drop state to allow fresh test next time
    cache.drop_cached_states(this_handle);
  };

  {
    INFO("Fetch a single explicit range");
    const auto range_start = 4;
    const auto range_end = 7;

    fetch_and_validate_range(range_start, range_end);
  }

  {
    INFO("Fetch ranges of various sizes, including across multiple signatures");
    const size_t whole_range = end_seqno - begin_seqno;
    std::vector<size_t> range_sizes{3, 8, whole_range / 2, whole_range};
    for (const size_t range_size : range_sizes)
    {
      for (auto range_start = begin_seqno;
           range_start <= (end_seqno - range_size);
           ++range_start)
      {
        const auto range_end = range_start + range_size;
        fetch_and_validate_range(range_start, range_end);
      }
    }
  }
}

TEST_CASE("Ledger entry bounds")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;
  const auto begin_seqno = kv_store.current_version() + 1;
  const auto end_seqno = write_transactions_and_signature(kv_store, 2);
  const auto ledger = construct_host_ledger(kv_store.get_consensus());
  ccf::historical::StateCache cache(
    kv_store,
    state.ledger_secrets,
    std::make_shared<consensus::test::StubLedgerReader>());

  constexpr auto handle = 0;
  REQUIRE(cache.get_store_range(handle, begin_seqno, end_seqno).empty());

  std::vector<uint8_t> combined;
  auto invalid_seqno = begin_seqno;
  SUBCASE("Invalid first entry") {}
  SUBCASE("Invalid entry after a valid entry")
  {
    // Check against the remaining bytes, not the original batch size.
    combined = ledger.at(begin_seqno);
    ++invalid_seqno;
  }

  // Claim a one-byte body, but supply only the header.
  ccf::kv::SerialisedEntryHeader header;
  header.set_size(1);
  const auto offset = combined.size();
  combined.resize(offset + ccf::kv::serialised_entry_header_size);
  auto* data = combined.data() + offset;
  auto size = ccf::kv::serialised_entry_header_size;
  serialized::write(data, size, header);

  REQUIRE_FALSE(
    cache.handle_ledger_entries(begin_seqno, invalid_seqno, combined));
  REQUIRE(cache.get_store_range(handle, begin_seqno, end_seqno).empty());

  // Retry from the rejected entry. Any valid prefix must remain cached.
  combined.clear();
  for (auto seqno = invalid_seqno; seqno <= end_seqno; ++seqno)
  {
    const auto& entry = ledger.at(seqno);
    combined.insert(combined.end(), entry.begin(), entry.end());
  }
  REQUIRE(cache.handle_ledger_entries(invalid_seqno, end_seqno, combined));
  REQUIRE(
    cache.get_store_range(handle, begin_seqno, end_seqno).size() ==
    end_seqno - begin_seqno + 1);
}

TEST_CASE("Missing entries only drop interested requests")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;

  const auto begin_seqno = kv_store.current_version() + 1;
  write_transactions_and_signature(kv_store, 10);
  const auto ledger = construct_host_ledger(kv_store.get_consensus());

  // Requests are visited in handle order, so the unrelated request must have
  // the lowest handle to detect it being dropped before the interested ones
  constexpr ccf::historical::RequestHandle unrelated_handle = 0;
  constexpr ccf::historical::RequestHandle owner_handle = 1;
  constexpr ccf::historical::RequestHandle receipt_handle = 2;

  const auto unrelated_start = begin_seqno;
  const auto unrelated_end = begin_seqno + 2;

  auto serve_unrelated_request = [&](ccf::historical::StateCache& cache) {
    for (auto seqno = unrelated_start; seqno <= unrelated_end; ++seqno)
    {
      REQUIRE(cache.handle_ledger_entry(seqno, ledger.at(seqno)));
    }

    const auto stores =
      cache.get_store_range(unrelated_handle, unrelated_start, unrelated_end);
    REQUIRE(stores.size() == unrelated_end - unrelated_start + 1);
    for (const auto& store : stores)
    {
      validate_business_transaction(store, store->current_txid().seqno);
    }

    REQUIRE(cache.drop_cached_states(unrelated_handle));
  };

  {
    INFO("Missing entry was requested directly");
    ccf::historical::StateCache cache(
      kv_store,
      state.ledger_secrets,
      std::make_shared<consensus::test::StubLedgerReader>());

    const auto owner_start = unrelated_end + 2;
    const auto owner_end = owner_start + 2;
    const auto missing_seqno = owner_start + 1;

    REQUIRE(
      cache.get_store_range(unrelated_handle, unrelated_start, unrelated_end)
        .empty());
    REQUIRE(
      cache.get_store_range(owner_handle, owner_start, owner_end).empty());

    cache.handle_no_entry(missing_seqno);

    serve_unrelated_request(cache);

    // The request which asked for the missing entry was dropped, so its other
    // entries are no longer wanted
    REQUIRE_FALSE(
      cache.handle_ledger_entry(owner_start, ledger.at(owner_start)));
    REQUIRE_FALSE(cache.drop_cached_states(owner_handle));
  }

  {
    INFO("Missing entry was fetched as a potential supporting signature");
    ccf::historical::StateCache cache(
      kv_store,
      state.ledger_secrets,
      std::make_shared<consensus::test::StubLedgerReader>());

    const auto receipt_seqno = unrelated_end + 2;
    const auto missing_seqno = receipt_seqno + 1;

    REQUIRE(
      cache.get_store_range(unrelated_handle, unrelated_start, unrelated_end)
        .empty());

    // Another request is already fetching the entry after receipt_seqno, so
    // the receipt request only tracks it as a supporting signature
    REQUIRE(cache.get_store_range(owner_handle, missing_seqno, missing_seqno)
              .empty());
    REQUIRE(cache.get_state_at(receipt_handle, receipt_seqno) == nullptr);
    REQUIRE(cache.handle_ledger_entry(receipt_seqno, ledger.at(receipt_seqno)));
    REQUIRE(cache.get_state_at(receipt_handle, receipt_seqno) == nullptr);

    cache.handle_no_entry(missing_seqno);

    serve_unrelated_request(cache);

    REQUIRE_FALSE(cache.drop_cached_states(owner_handle));
    REQUIRE_FALSE(cache.drop_cached_states(receipt_handle));
  }
}

TEST_CASE("Missing ledger secret entries only drop waiting requests")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;

  write_transactions(kv_store, 10);
  const auto rekey_seqno = rekey(kv_store, state.ledger_secrets);
  write_transactions_and_signature(kv_store, 10);

  // Encrypted with the previous ledger secret, which is stored at rekey_seqno
  const auto early_seqno = rekey_seqno - 3;
  // Encrypted with the latest ledger secret
  const auto late_seqno = rekey_seqno + 2;

  const auto ledger = construct_host_ledger(kv_store.get_consensus());

  auto recovered_state = create_and_init_state(false);
  {
    INFO("Recover a new service which only knows the latest ledger secret");
    auto tx = recovered_state.kv_store->create_read_only_tx();
    ccf::LedgerSecretsMap recovered_ledger_secrets;
    recovered_ledger_secrets.emplace(state.ledger_secrets->get_latest(tx));
    recovered_state.ledger_secrets->restore_historical(
      std::move(recovered_ledger_secrets));
  }

  ccf::historical::StateCache cache(
    *recovered_state.kv_store,
    recovered_state.ledger_secrets,
    std::make_shared<consensus::test::StubLedgerReader>());

  constexpr ccf::historical::RequestHandle unrelated_handle = 0;
  constexpr ccf::historical::RequestHandle waiting_handle = 1;

  REQUIRE(
    cache.get_store_range(unrelated_handle, late_seqno, late_seqno).empty());

  // Too early for the known ledger secrets, so this request first waits for
  // the previous ledger secret to be fetched from rekey_seqno
  REQUIRE(
    cache.get_store_range(waiting_handle, early_seqno, early_seqno).empty());

  cache.handle_no_entry(rekey_seqno);

  REQUIRE(cache.handle_ledger_entry(late_seqno, ledger.at(late_seqno)));
  const auto stores =
    cache.get_store_range(unrelated_handle, late_seqno, late_seqno);
  REQUIRE(stores.size() == 1);
  validate_business_transaction(stores[0], late_seqno);

  REQUIRE_FALSE(cache.drop_cached_states(waiting_handle));
}

TEST_CASE("Incremental progress")
{
  const auto seed = time(NULL);
  INFO("Using seed: ", seed);
  srand(seed);

  // If host takes multiple attempts to fulfill the range (eg - because the
  // entries are too large for a single write), then collaborative retries will
  // make eventual progress
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;

  std::vector<ccf::kv::Version> signature_versions;

  const auto begin_seqno = kv_store.current_version() + 1;

  {
    INFO("Build some interesting state in the store");
    for (size_t batch_size :
         {rand() % 10 + 1, rand() % 10 + 1, rand() % 10 + 1, rand() % 10 + 1})
    {
      signature_versions.push_back(
        write_transactions_and_signature(kv_store, batch_size));
    }
  }

  const auto end_seqno = kv_store.current_version();

  auto stub_writer = std::make_shared<consensus::test::StubLedgerReader>();
  ccf::historical::StateCache cache(
    kv_store, state.ledger_secrets, stub_writer);
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());

  auto provide_ledger_entries = [&](size_t from, size_t to) {
    std::vector<uint8_t> combined;
    for (auto seqno = from; seqno <= to; ++seqno)
    {
      const auto it = ledger.find(seqno);
      REQUIRE(it != ledger.end());
      combined.insert(combined.end(), it->second.begin(), it->second.end());
    }
    bool accepted = cache.handle_ledger_entries(from, to, combined);
    return accepted;
  };

  auto require_single_read_request = [&](size_t from, size_t to) {
    REQUIRE(stub_writer->writes.size() == 1);
    const auto& write = stub_writer->writes[0];
    REQUIRE(write.from == from);
    REQUIRE(write.to == to);

    stub_writer->writes.clear();
  };

  constexpr auto this_handle = 0;

  {
    auto stores = cache.get_store_range(this_handle, begin_seqno, end_seqno);
    REQUIRE(stores.empty());

    cache.tick({});
    require_single_read_request(begin_seqno, end_seqno);
  }

  auto sub_range_begin = begin_seqno;
  while (true)
  {
    auto sub_range_end =
      std::min(sub_range_begin + 1 + (rand() % 8), end_seqno);

    REQUIRE(provide_ledger_entries(sub_range_begin, sub_range_end));

    auto stores = cache.get_store_range(this_handle, begin_seqno, end_seqno);
    if (sub_range_end == end_seqno)
    {
      REQUIRE(!stores.empty());
      break;
    }

    // Stores aren't returned as complete range is not yet available
    REQUIRE(stores.empty());

    // Additional request has not yet caused re-request to host
    REQUIRE(stub_writer->writes.empty());

    // When enough time has passed, another query will result in a re-request
    // for the still-pending range
    cache.tick(ccf::historical::slow_fetch_threshold);
    stores = cache.get_store_range(this_handle, begin_seqno, end_seqno);
    REQUIRE(stores.empty());

    const auto next_sub_range_begin = sub_range_end + 1;
    require_single_read_request(next_sub_range_begin, end_seqno);

    sub_range_begin = next_sub_range_begin;
  }
}

TEST_CASE("StateCache soft zero limit with increasing")
{
  // Try get two states. Shouldn't be able to retrieve anything with 0 cache
  // limit. After increasing to the size of first state only that one is
  // available, but later overwritten by the second one, and finally all are
  // evicted after setting again to 0.
  //
  // ! DISCLAIMER ! If you change this bear in mind that each attempt to get the
  // store promotes the handle, and so requests eviction order changes,
  // therefore this test in particular is quite fragile.

  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;

  auto seq_low = write_transactions_and_signature(kv_store, 1);
  auto seq_high = write_transactions_and_signature(kv_store, 1);
  REQUIRE(kv_store.current_version() == seq_high);

  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  REQUIRE(ledger.size() == seq_high);

  auto stub_writer = std::make_shared<consensus::test::StubLedgerReader>();
  ccf::historical::StateCache cache(
    kv_store, state.ledger_secrets, stub_writer);

  cache.set_soft_cache_limit(0);

  REQUIRE(!cache.get_state_at(0, seq_low));
  cache.tick(std::chrono::milliseconds(100));

  cache.handle_ledger_entry(seq_low, ledger.at(seq_low));
  cache.tick(std::chrono::milliseconds(100));

  // Ledger entry fecthed and instantly removed because of the parent request
  // eviction due to zero cache limit.
  REQUIRE(!cache.get_state_at(0, seq_low));

  cache.set_soft_cache_limit(
    get_cache_limit_for_entries({ledger.at(seq_low), ledger.at(seq_high)}) - 1);

  cache.handle_ledger_entry(seq_low, ledger.at(seq_low));
  cache.tick(std::chrono::milliseconds(100));

  REQUIRE(cache.get_state_at(0, seq_low));
  REQUIRE(!cache.get_state_at(1, seq_high));

  cache.tick(std::chrono::milliseconds(100));

  cache.handle_ledger_entry(seq_high, ledger.at(seq_high));

  // Both available because tick hasn't been called yet.
  REQUIRE(cache.get_state_at(0, seq_low));
  REQUIRE(cache.get_state_at(1, seq_high));

  cache.tick(std::chrono::milliseconds(100));

  REQUIRE(!cache.get_state_at(0, seq_low));
  REQUIRE(cache.get_state_at(1, seq_high));

  cache.set_soft_cache_limit(0);
  cache.tick(std::chrono::milliseconds(100));

  REQUIRE(!cache.get_state_at(0, seq_low));
  REQUIRE(!cache.get_state_at(1, seq_high));
}

TEST_CASE("StateCache dropping state explicitly")
{
  // Adding two states to the cache (limit is hit). Drop state2 and add state3.
  // State1 should remain available, as well as state3, state2 was force-evicted
  // from LRU because it's been dropped explicitly.
  //
  // ! DISCLAIMER ! If you change this bear in mind that each attempt to get the
  // store promotes the handle, and so requests eviction order changes,
  // therefore this test in particular is quite fragile.

  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;

  auto seq_low = write_transactions_and_signature(kv_store, 1);
  auto seq_mid = write_transactions_and_signature(kv_store, 1);
  auto seq_high = write_transactions_and_signature(kv_store, 1);
  REQUIRE(kv_store.current_version() == seq_high);

  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  REQUIRE(ledger.size() == seq_high);

  auto stub_writer = std::make_shared<consensus::test::StubLedgerReader>();
  ccf::historical::StateCache cache(
    kv_store, state.ledger_secrets, stub_writer);

  REQUIRE(!cache.get_state_at(0, seq_low));
  REQUIRE(!cache.get_state_at(1, seq_mid));

  cache.tick(std::chrono::milliseconds(100));

  cache.handle_ledger_entry(seq_low, ledger.at(seq_low));
  cache.handle_ledger_entry(seq_mid, ledger.at(seq_mid));

  REQUIRE(cache.get_state_at(0, seq_low));
  REQUIRE(cache.get_state_at(1, seq_mid));

  cache.set_soft_cache_limit(
    get_cache_limit_for_entries(
      {ledger.at(seq_low), ledger.at(seq_mid), ledger.at(seq_high)}) -
    1);

  cache.tick(std::chrono::milliseconds(100));

  REQUIRE(!cache.get_state_at(2, seq_high));
  cache.tick(std::chrono::milliseconds(100));

  // Ledger entries not provided yet, so previous are not evicted.
  REQUIRE(cache.get_state_at(0, seq_low));
  REQUIRE(cache.get_state_at(1, seq_mid));
  REQUIRE(!cache.get_state_at(2, seq_high));

  cache.drop_cached_states(1);
  cache.tick(std::chrono::milliseconds(100));

  cache.handle_ledger_entry(seq_high, ledger.at(seq_high));
  cache.tick(std::chrono::milliseconds(100));

  REQUIRE(cache.get_state_at(0, seq_low));
  REQUIRE(!cache.get_state_at(1, seq_mid));
  REQUIRE(cache.get_state_at(2, seq_high));
}

TEST_CASE("StateCache sparse queries")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;

  std::vector<ccf::kv::Version> signature_versions;

  const auto begin_seqno = kv_store.current_version() + 1;

  {
    INFO("Build some interesting state in the store");
    for (size_t batch_size : {10, 5, 2, 20, 5})
    {
      signature_versions.push_back(
        write_transactions_and_signature(kv_store, batch_size));
    }
  }

  const auto end_seqno = kv_store.current_version();

  ccf::historical::StateCache cache(
    kv_store,
    state.ledger_secrets,
    std::make_shared<consensus::test::StubLedgerReader>());
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());

  auto provide_ledger_entry = [&](size_t i) {
    bool accepted = cache.handle_ledger_entry(i, ledger.at(i));
    return accepted;
  };

  std::random_device rd;
  std::mt19937 g(rd());
  auto fetch_and_validate_sparse_set = [&](const ccf::SeqNoCollection& seqnos) {
    constexpr auto this_handle = 42;
    {
      auto stores = cache.get_stores_for(this_handle, seqnos);
      REQUIRE(stores.empty());
    }

    // Cache is robust to receiving these out-of-order, so stress that by
    // submitting out-of-order
    std::vector<ccf::SeqNo> to_provide;
    for (auto it = seqnos.begin(); it != seqnos.end(); ++it)
    {
      to_provide.emplace_back(*it);
    }
    std::shuffle(to_provide.begin(), to_provide.end(), g);

    for (const auto seqno : to_provide)
    {
      // Some of these may be unrequested since they overlapped with the
      // previous range so are already known. Provide them all blindly for
      // simplicity, and make no assertion on the return code.
      provide_ledger_entry(seqno);
    }

    {
      auto stores = cache.get_stores_for(this_handle, seqnos);
      REQUIRE(!stores.empty());

      const auto range_size = to_provide.size();
      REQUIRE(stores.size() == range_size);
      for (auto& store : stores)
      {
        REQUIRE(store != nullptr);
        const auto seqno = store->current_txid().seqno;

        // Don't validate anything about signature transactions, just the
        // business transactions between them
        if (!std::ranges::contains(signature_versions, seqno))
        {
          validate_business_transaction(store, seqno);
        }
      }
    }

    cache.drop_cached_states(this_handle);
  };

  {
    INFO("Fetch a single explicit sparse set");

    ccf::SeqNoCollection seqnos;
    seqnos.insert(4);
    seqnos.insert(5);
    seqnos.insert(7);
    seqnos.insert(9);
    seqnos.insert(10);
    seqnos.insert(11);
    seqnos.insert(12);
    seqnos.insert(13);

    fetch_and_validate_sparse_set(seqnos);
  }

  {
    INFO(
      "Fetch sparse sets of various sizes, including across multiple "
      "signatures");
    for (size_t n = 0; n < 10; ++n)
    {
      ccf::SeqNoCollection seqnos;
      for (auto seqno = begin_seqno; seqno < end_seqno; ++seqno)
      {
        if (rand() % 3 == 0)
        {
          seqnos.insert(seqno);
        }
      }

      fetch_and_validate_sparse_set(seqnos);
    }
  }
}

namespace
{
  // Simulates the host, serving the ledger entries requested by the cache until
  // finished is set
  void serve_ledger_requests_until_finished(
    const std::atomic<bool>& finished,
    consensus::test::StubLedgerReader& writer,
    ccf::historical::StateCache& cache,
    const std::shared_ptr<ccf::kv::Consensus>& consensus)
  {
    auto ledger = construct_host_ledger(consensus);

    while (!finished)
    {
      while (writer.size() > 0)
      {
        auto request = writer.pop_request();
        std::vector<uint8_t> combined;
        for (auto seqno = request.from; seqno <= request.to; ++seqno)
        {
          const auto it = ledger.find(seqno);
          REQUIRE(it != ledger.end());
          combined.insert(combined.end(), it->second.begin(), it->second.end());
        }
        const auto response_to = request.to;
        writer.respond(std::move(request), response_to, std::move(combined));
      }

      cache.tick(std::chrono::milliseconds(100));
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  }

  bool fetch_until_timeout(
    const std::function<void()>& fetch_result,
    const std::function<bool()>& check_result,
    const std::function<void()>& error_printer)
  {
    using Clock = std::chrono::system_clock;
    // Add a watchdog timeout. Even in Debug+SAN the concurrent access test
    // takes <3 secs, so taking this long for any single entry is surely
    // deadlock
    const auto too_long = std::chrono::seconds(3);

    const auto start_time = Clock::now();
    while (true)
    {
      fetch_result();
      if (check_result())
      {
        break;
      }

      if (Clock::now() - start_time > too_long)
      {
        error_printer();
        return false;
      }

      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    return true;
  }

  void default_error_printer(
    size_t handle,
    size_t i,
    const std::vector<std::string>& previously_requested)
  {
    std::cout << std::format(
                   "Thread <{}>, i [{}]: {} - still no answer!",
                   handle,
                   i,
                   previously_requested.back())
              << std::endl;
    std::cout << std::format(
                   "I've previously used handle {} to request:", handle)
              << std::endl;
    for (const auto& s : previously_requested)
    {
      std::cout << "  " << s << std::endl;
    }
  }

  // Queries against a StateCache, which may be made concurrently, validating
  // every result
  struct ConcurrentQueries
  {
    using ErrorPrinter = std::function<void()>;

    static constexpr size_t per_thread_queries = 30;

    ccf::historical::StateCache& cache;
    const std::vector<ccf::kv::Version>& signature_versions;
    const ccf::SeqNo begin_seqno;
    const ccf::SeqNo end_seqno;

    [[nodiscard]] ccf::SeqNo random_seqno() const
    {
      return begin_seqno + (rand() % (end_seqno - begin_seqno - 1));
    }

    void validate_all_stores(
      const std::vector<ccf::kv::ReadOnlyStorePtr>& stores) const
    {
      for (const auto& store : stores)
      {
        REQUIRE(store != nullptr);
        const auto seqno = store->current_txid().seqno;
        if (!std::ranges::contains(signature_versions, seqno))
        {
          validate_business_transaction(store, seqno);
        }
      }
    }

    void validate_all_states(
      const std::vector<ccf::historical::StatePtr>& states) const
    {
      for (const auto& state : states)
      {
        REQUIRE(state != nullptr);
        const auto seqno = state->store->current_txid().seqno;
        if (!std::ranges::contains(signature_versions, seqno))
        {
          validate_business_transaction(state, seqno);
        }
      }
    }

    void query_random_point_store(
      ccf::SeqNo target_seqno,
      size_t handle,
      const ErrorPrinter& error_printer) const
    {
      ccf::kv::ReadOnlyStorePtr store;
      auto fetch_result = [&]() {
        store = cache.get_store_at(handle, target_seqno);
      };
      auto check_result = [&]() { return store != nullptr; };
      REQUIRE(fetch_until_timeout(fetch_result, check_result, error_printer));
      REQUIRE(store != nullptr);
      validate_all_stores({store});
    }

    void query_random_range_stores(
      ccf::SeqNo range_start,
      ccf::SeqNo range_end,
      size_t handle,
      const ErrorPrinter& error_printer) const
    {
      std::vector<ccf::kv::ReadOnlyStorePtr> stores;
      auto fetch_result = [&]() {
        stores = cache.get_store_range(handle, range_start, range_end);
      };
      auto check_result = [&]() { return !stores.empty(); };
      REQUIRE(fetch_until_timeout(fetch_result, check_result, error_printer));
      REQUIRE(stores.size() == range_end - range_start + 1);
      validate_all_stores(stores);
    }

    void query_random_range_states(
      ccf::SeqNo range_start,
      ccf::SeqNo range_end,
      size_t handle,
      const ErrorPrinter& error_printer) const
    {
      std::vector<ccf::historical::StatePtr> states;
      auto fetch_result = [&]() {
        states = cache.get_state_range(handle, range_start, range_end);
      };
      auto check_result = [&]() { return !states.empty(); };
      REQUIRE(fetch_until_timeout(fetch_result, check_result, error_printer));
      REQUIRE(states.size() == range_end - range_start + 1);
      validate_all_states(states);
    }

    void query_random_sparse_set_stores(
      const ccf::SeqNoCollection& seqnos,
      size_t handle,
      const ErrorPrinter& error_printer) const
    {
      std::vector<ccf::kv::ReadOnlyStorePtr> stores;
      auto fetch_result = [&]() {
        stores = cache.get_stores_for(handle, seqnos);
      };
      auto check_result = [&]() { return !stores.empty(); };
      REQUIRE(fetch_until_timeout(fetch_result, check_result, error_printer));
      REQUIRE(stores.size() == seqnos.size());
      validate_all_stores(stores);
    }

    void query_random_sparse_set_states(
      const ccf::SeqNoCollection& seqnos,
      size_t handle,
      const ErrorPrinter& error_printer) const
    {
      std::vector<ccf::historical::StatePtr> states;
      auto fetch_result = [&]() {
        states = cache.get_states_for(handle, seqnos);
      };
      auto check_result = [&]() { return !states.empty(); };
      REQUIRE(fetch_until_timeout(fetch_result, check_result, error_printer));
      REQUIRE(states.size() == seqnos.size());
      validate_all_states(states);
    }

    void run_n_queries(size_t handle) const
    {
      std::vector<std::string> previously_requested;
      for (size_t i = 0; i < per_thread_queries; ++i)
      {
        auto error_printer = [&]() {
          default_error_printer(handle, i, previously_requested);
        };

        const auto query_kind = rand() % 3;
        const bool store_or_state = rand() % 2 != 0;
        const auto ss = store_or_state ? "Stores" : "States";
        switch (query_kind)
        {
          case 0:
          {
            // Fetch a single point
            const auto target_seqno = random_seqno();
            previously_requested.push_back(
              std::format("Point {} [{}]", target_seqno, ss));
            if (store_or_state)
            {
              query_random_point_store(target_seqno, handle, error_printer);
            }
            else
            {
              query_random_point_store(target_seqno, handle, error_printer);
            }
            break;
          }
          case 1:
          {
            // Fetch a single range
            auto range_start = random_seqno();
            auto range_end = random_seqno();
            if (range_start > range_end)
            {
              std::swap(range_start, range_end);
            }
            previously_requested.push_back(
              std::format("Range {}->{} [{}]", range_start, range_end, ss));
            if (store_or_state)
            {
              query_random_range_stores(
                range_start, range_end, handle, error_printer);
            }
            else
            {
              query_random_range_states(
                range_start, range_end, handle, error_printer);
            }
            break;
          }
          case 2:
          {
            // Fetch a sparse set of ranges
            auto range_start = random_seqno();
            auto range_end = random_seqno();
            if (range_start > range_end)
            {
              std::swap(range_start, range_end);
            }
            ccf::SeqNoCollection seqnos;
            seqnos.insert(range_start);
            for (auto range_seqno = range_start; range_seqno != range_end;
                 ++range_seqno)
            {
              if (range_seqno % 3 != 0)
              {
                seqnos.insert(range_seqno);
              }
            }
            seqnos.insert(range_end);
            std::vector<std::string> range_descriptions;
            for (const auto& [from, additional] : seqnos.get_ranges())
            {
              range_descriptions.push_back(
                std::format("{}->{}", from, from + additional));
            }

            previously_requested.push_back(std::format(
              "Ranges {} [{}]", ccf::ds::join(range_descriptions, ", "), ss));

            if (store_or_state)
            {
              query_random_sparse_set_stores(seqnos, handle, error_printer);
            }
            else
            {
              query_random_sparse_set_states(seqnos, handle, error_printer);
            }
            break;
          }
          default:
          {
            throw std::logic_error("Oops, miscounted!");
          }
        }
      }
    }
  };
}

TEST_CASE("StateCache concurrent access")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;

  std::vector<ccf::kv::Version> signature_versions;

  const auto begin_seqno = kv_store.current_version() + 1;

  {
    INFO("Build some interesting state in the store");
    for (size_t batch_size : {5, 10, 5})
    {
      signature_versions.push_back(
        write_transactions_and_signature(kv_store, batch_size));
    }
  }

  const auto end_seqno = kv_store.current_version();

  auto writer = std::make_shared<consensus::test::StubLedgerReader>();
  ccf::historical::StateCache cache(kv_store, state.ledger_secrets, writer);

  std::atomic<bool> finished = false;
  std::thread host_thread([&]() {
    serve_ledger_requests_until_finished(
      finished, *writer, cache, state.kv_store->get_consensus());
  });

  const ConcurrentQueries queries{
    .cache = cache,
    .signature_versions = signature_versions,
    .begin_seqno = begin_seqno,
    .end_seqno = end_seqno};

  // Explicitly test some problematic cases
  {
    INFO("Problem case 1");
    std::vector<std::string> previously_requested;
    const auto i = 0;
    const auto handle = 42;
    auto error_printer = [&]() {
      default_error_printer(handle, i, previously_requested);
    };
    previously_requested.push_back("A");
    queries.query_random_range_states(9, 12, handle, error_printer);
    ccf::SeqNoCollection seqnos;
    seqnos.insert(3);
    seqnos.insert(9);
    seqnos.insert(12);
    previously_requested.push_back("B");
    queries.query_random_sparse_set_states(seqnos, handle, error_printer);
  }
  {
    INFO("Problem case 2");
    std::vector<std::string> previously_requested;
    const auto i = 0;
    const auto handle = 42;
    auto error_printer = [&]() {
      default_error_printer(handle, i, previously_requested);
    };
    previously_requested.push_back("A");
    queries.query_random_range_stores(3, 23, handle, error_printer);
    previously_requested.push_back("B");
    queries.query_random_range_states(14, 17, handle, error_printer);
  }
  {
    INFO("Problem case 3");
    std::vector<std::string> previously_requested;
    const auto i = 0;
    const auto handle = 42;
    auto error_printer = [&]() {
      default_error_printer(handle, i, previously_requested);
    };
    ccf::SeqNoCollection seqnos;
    seqnos.insert(4);
    seqnos.insert(5);
    seqnos.insert(7);
    seqnos.insert(8);
    seqnos.insert(10);
    seqnos.insert(11);
    seqnos.insert(13);
    seqnos.insert(14);
    seqnos.insert(16);
    previously_requested.push_back("A");
    queries.query_random_sparse_set_states(seqnos, handle, error_printer);
  }
  {
    INFO("Problem case 4");
    std::vector<std::string> previously_requested;
    const auto i = 0;
    const auto handle = 42;
    auto error_printer = [&]() {
      default_error_printer(handle, i, previously_requested);
    };
    {
      ccf::SeqNoCollection seqnos;
      seqnos.insert(14);
      seqnos.insert(16);
      seqnos.insert(17);
      seqnos.insert(19);
      seqnos.insert(20);
      seqnos.insert(21);
      previously_requested.push_back("A");
      queries.query_random_sparse_set_states(seqnos, handle, error_printer);
    }
    {
      ccf::SeqNoCollection seqnos;
      seqnos.insert(6);
      seqnos.insert(7);
      seqnos.insert(8);
      seqnos.insert(10);
      seqnos.insert(11);
      seqnos.insert(12);
      seqnos.insert(13);
      seqnos.insert(14);
      seqnos.insert(16);
      seqnos.insert(17);
      seqnos.insert(19);
      seqnos.insert(20);
      seqnos.insert(22);
      previously_requested.push_back("B");
      queries.query_random_sparse_set_states(seqnos, handle, error_printer);
    }
  }
  {
    INFO("Problem case 6");
    std::vector<std::string> previously_requested;
    const auto i = 0;
    const auto handle = 42;
    auto error_printer = [&]() {
      default_error_printer(handle, i, previously_requested);
    };
    ccf::SeqNoCollection seqnos;
    seqnos.insert(22);
    seqnos.insert(23);
    previously_requested.push_back("A");
    queries.query_random_sparse_set_states(seqnos, handle, error_printer);
    previously_requested.push_back("B");
    queries.query_random_range_states(20, 23, handle, error_printer);
  }
  {
    INFO("Problem case 7");
    const auto handle_a = 42;
    const auto handle_b = 43;
    std::vector<std::string> messages;
    auto error_printer = [&]() {
      for (const auto& msg : messages)
      {
        std::cout << msg << std::endl;
      }
    };
    {
      messages.push_back(std::format(
        "Handle {} requested stores (no sigs) from 3 to 8", handle_a));
      queries.query_random_range_stores(3, 8, handle_a, error_printer);
    }
    {
      messages.push_back(std::format(
        "Handle {} requested states (with sigs) from 5 to 8", handle_b));
      queries.query_random_range_states(5, 8, handle_b, error_printer);
    }
    {
      messages.push_back(std::format(
        "Handle {} requested states (with sigs) from 3 to 8", handle_b));
      queries.query_random_range_states(3, 8, handle_b, error_printer);
    }
  }

  const auto seed = time(NULL);
  INFO("Using seed: ", seed);
  srand(seed);

  const auto num_threads = 30;
  std::vector<std::thread> random_queries;
  for (size_t i = 0; i < num_threads; ++i)
  {
    random_queries.emplace_back([&queries, i]() { queries.run_n_queries(i); });
  }

  for (auto& thread : random_queries)
  {
    thread.join();
  }

  finished = true;
  host_thread.join();
}

TEST_CASE("Recover historical ledger secrets")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;

  INFO("Create entries and populate ledger");

  // Rekey ledger every 10 transactions
  write_transactions(kv_store, 10);
  const auto first_rekey_seqno = rekey(kv_store, state.ledger_secrets);
  write_transactions(kv_store, 10);
  const auto second_rekey_seqno = rekey(kv_store, state.ledger_secrets);
  write_transactions(kv_store, 10);
  const auto third_rekey_seqno = rekey(kv_store, state.ledger_secrets);

  // Only one signature, valid with the latest ledger secret
  const auto signature_seqno = write_transactions_and_signature(kv_store, 5);

  const auto first_seqno = first_rekey_seqno - 3;
  const auto second_seqno = second_rekey_seqno + 1;
  const auto third_seqno = third_rekey_seqno + 2;

  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  REQUIRE(ledger.size() == signature_seqno);

  // Register node in recovered network (note that this won't be necessary when
  // historical nodes are fetched from snapshot, see
  // https://github.com/microsoft/CCF/issues/1705)
  auto recovered_state = create_and_init_state(false);

  {
    INFO("Recover a new service, as if the node had recovered from a snapshot");

    // Initially, the new service has only access to the very latest ledger
    // secret. The historical ledger secrets will be recovered from the
    // ledger before fetching historical entries.
    auto tx = recovered_state.kv_store->create_read_only_tx();
    ccf::LedgerSecretsMap recovered_ledger_secrets;
    recovered_ledger_secrets.emplace(state.ledger_secrets->get_latest(tx));
    recovered_state.ledger_secrets->restore_historical(
      std::move(recovered_ledger_secrets));
  }

  // Now we actually get to the historical queries
  auto writer = std::make_shared<consensus::test::StubLedgerReader>();
  ccf::historical::StateCache cache(
    *recovered_state.kv_store, recovered_state.ledger_secrets, writer);
  constexpr ccf::historical::RequestHandle default_handle = 42;

  auto provide_ledger_entry = [&](size_t i) {
    bool accepted = cache.handle_ledger_entry(i, ledger.at(i));
    return accepted;
  };

  {
    INFO("Retrieve latest seqno, applicable with latest ledger secret");
    REQUIRE(cache.get_state_at(default_handle, third_seqno) == nullptr);

    // Provide target and subsequent entries until next signature
    for (size_t i = third_seqno; i <= signature_seqno; ++i)
    {
      REQUIRE(provide_ledger_entry(i));
    }

    // Store is now trusted, proceed to recover entries
    auto historical_state = cache.get_state_at(default_handle, third_seqno);
    REQUIRE(historical_state != nullptr);

    validate_business_transaction(historical_state, third_seqno);
  }

  {
    INFO("Retrieve second seqno, requiring one historical ledger secret");
    REQUIRE(cache.get_state_at(default_handle, second_seqno) == nullptr);

    // Request is always in flight
    REQUIRE(cache.get_state_at(default_handle, second_seqno) == nullptr);

    // The encrypted ledger secret applicable for second_seqno was recorded in
    // the store at the next rekey
    REQUIRE(provide_ledger_entry(third_rekey_seqno));

    // Ledger secret has already been fetched
    REQUIRE_FALSE(provide_ledger_entry(third_rekey_seqno));

    // Provide target and subsequent entries until next signature
    for (size_t i = second_seqno; i <= signature_seqno; ++i)
    {
      provide_ledger_entry(i);
    }

    // Store is now trusted, proceed to recover entries
    auto historical_state = cache.get_state_at(default_handle, second_seqno);
    REQUIRE(historical_state != nullptr);

    validate_business_transaction(historical_state, second_seqno);
  }

  {
    INFO("Retrieve first seqno, requiring all historical ledger secrets");
    REQUIRE(cache.get_state_at(default_handle, first_seqno) == nullptr);

    // Recover all ledger secrets since the start of time
    REQUIRE(provide_ledger_entry(second_rekey_seqno));
    REQUIRE(provide_ledger_entry(first_rekey_seqno));

    // Provide target and subsequent entries until next signature
    for (size_t i = first_seqno; i <= signature_seqno; ++i)
    {
      provide_ledger_entry(i);
    }

    // Store is now trusted, proceed to recover entries
    auto historical_state = cache.get_state_at(default_handle, first_seqno);
    REQUIRE(historical_state != nullptr);

    validate_business_transaction(historical_state, first_seqno);
  }
}

TEST_CASE("Valid merkle proof from receipts")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;
  auto sigseq = write_transactions_and_signature(kv_store, 10);
  auto ledger = construct_host_ledger(kv_store.get_consensus());
  REQUIRE(ledger.size() == sigseq);

  auto writer = std::make_shared<consensus::test::StubLedgerReader>();
  ccf::historical::StateCache cache(kv_store, state.ledger_secrets, writer);

  const auto target = sigseq - 1;
  REQUIRE(cache.get_state_at(target, target) == nullptr);
  REQUIRE(cache.handle_ledger_entry(target, ledger.at(target)));
  REQUIRE(cache.handle_ledger_entry(sigseq, ledger.at(sigseq)));
  auto historical_state = cache.get_state_at(target, target);
  REQUIRE(historical_state != nullptr);
  REQUIRE(historical_state->receipt != nullptr);

  auto proof = ccf::describe_merkle_proof_v1(*historical_state->receipt);
  REQUIRE(proof.has_value());

  auto decoded = decode_merkle_proof(*proof);

  REQUIRE_EQ(
    ccf::ds::to_hex(decoded.write_set_digest),
    historical_state->receipt->write_set_digest->hex_str());
  REQUIRE_EQ(
    decoded.commit_evidence, *historical_state->receipt->commit_evidence);
  REQUIRE_EQ(
    ccf::ds::to_hex(decoded.claims_digest),
    historical_state->receipt->claims_digest.value()
      .hex_str()); // HEX as workaround empty claims (set flag).

  auto it = decoded.path.begin();
  for (const auto& node : *historical_state->receipt->path)
  {
    const bool dir =
      (node.direction == ccf::HistoryTree::Path::Direction::PATH_LEFT);
    std::vector<uint8_t> hash{node.hash};

    REQUIRE_EQ(it->first, dir);
    REQUIRE_EQ(it->second, hash);

    ++it;
  }

  REQUIRE(it == decoded.path.end());

  historical_state = cache.get_state_at(sigseq, sigseq);
  REQUIRE(historical_state != nullptr);

  // We don't provide a merkle proof for the signature itself.
  proof = ccf::describe_merkle_proof_v1(*historical_state->receipt);
  REQUIRE_FALSE(proof.has_value());
}

TEST_CASE("Cache size estimation")
{
  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;

  write_transactions_and_signature(kv_store, 10);

  auto ledger = construct_host_ledger(state.kv_store->get_consensus());

  auto stub_writer = std::make_shared<consensus::test::StubLedgerReader>();
  ccf::historical::StateCacheImpl cache(
    kv_store, state.ledger_secrets, stub_writer);

  cache.set_soft_cache_limit(0);

  ccf::historical::CompoundHandle handle = {
    ccf::historical::RequestNamespace::Application, 1};

  {
    ccf::ds::ContiguousSet<ccf::SeqNo> seqnos;
    seqnos.insert(10);
    cache.get_stores_for(handle, seqnos, std::chrono::seconds(1));
  }

  REQUIRE(cache.get_estimated_store_cache_size() == 0);
  cache.handle_ledger_entry(10, ledger.at(10));
  REQUIRE(cache.get_estimated_store_cache_size() == ledger.at(10).size());

  {
    ccf::ds::ContiguousSet<ccf::SeqNo> seqnos;
    seqnos.insert(5);
    cache.get_stores_for(handle, seqnos, std::chrono::seconds(1));
  }

  cache.tick(std::chrono::milliseconds(1000));

  REQUIRE(cache.get_estimated_store_cache_size() == 0);
}

TEST_CASE("Cache size with populate_receipts")
{
  // Verifies that when a non-signature transaction is requested with receipts,
  // the supporting stores created by populate_receipts (to find the next
  // signature) are properly eliminated from the cache.

  auto state = create_and_init_state();
  auto& kv_store = *state.kv_store;

  // Write 3 data transactions followed by a signature
  // After create_and_init_state, current version is 2
  // write_transactions(3) creates seqnos 3, 4, 5
  // emit_signature creates seqno 6
  const auto sig_seqno = write_transactions_and_signature(kv_store, 3);
  REQUIRE(sig_seqno == 6);

  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  REQUIRE(ledger.size() == sig_seqno);

  auto stub_writer = std::make_shared<consensus::test::StubLedgerReader>();
  ccf::historical::StateCacheImpl cache(
    kv_store, state.ledger_secrets, stub_writer);

  constexpr ccf::SeqNo target_seqno = 3;

  ccf::historical::CompoundHandle handle = {
    ccf::historical::RequestNamespace::Application, 1};

  {
    INFO("Request a non-signature transaction with receipts");
    ccf::ds::ContiguousSet<ccf::SeqNo> seqnos;
    seqnos.insert(target_seqno);
    auto states =
      cache.get_states_for(handle, seqnos, std::chrono::seconds(30));
    REQUIRE(states.empty());
  }

  size_t expected_cache_size = 0;
  REQUIRE(cache.get_estimated_store_cache_size() == expected_cache_size);

  // Tick to trigger fetch of seqno 3
  cache.tick(std::chrono::milliseconds(100));

  {
    INFO(
      "Feed entries one at a time. Each non-signature entry triggers "
      "populate_receipts which discovers the next gap and creates a "
      "supporting store for it.");

    // Feed seqno 3 - populate_receipts(3) adds supporting store for seqno 4
    cache.handle_ledger_entry(target_seqno, ledger.at(target_seqno));
    expected_cache_size += ledger.at(target_seqno).size();
    REQUIRE(cache.get_estimated_store_cache_size() == expected_cache_size);

    // Tick to fetch the supporting store at seqno 4
    cache.tick(std::chrono::milliseconds(100));

    // Feed seqno 4 - populate_receipts(4) adds supporting store for seqno 5
    cache.handle_ledger_entry(4, ledger.at(4));
    expected_cache_size += ledger.at(4).size();
    REQUIRE(cache.get_estimated_store_cache_size() == expected_cache_size);

    cache.tick(std::chrono::milliseconds(100));

    // Feed seqno 5 - populate_receipts(5) adds supporting store for seqno 6
    cache.handle_ledger_entry(5, ledger.at(5));
    expected_cache_size += ledger.at(5).size();
    REQUIRE(cache.get_estimated_store_cache_size() == expected_cache_size);

    cache.tick(std::chrono::milliseconds(100));

    // Feed seqno 6 (the signature) - receipt is produced for seqno 3
    cache.handle_ledger_entry(sig_seqno, ledger.at(sig_seqno));
    expected_cache_size += ledger.at(sig_seqno).size();
    REQUIRE(cache.get_estimated_store_cache_size() == expected_cache_size);
  }

  // Clear all outgoing writes to the RB, to be able to detect any unexpected
  // ones in the next steps
  stub_writer->writes.clear();

  for (size_t i = 0; i < 5; ++i)
  {
    INFO("Verify the state is now available with a receipt");
    ccf::ds::ContiguousSet<ccf::SeqNo> seqnos;
    seqnos.insert(target_seqno);
    auto states =
      cache.get_states_for(handle, seqnos, std::chrono::seconds(30));
    REQUIRE(states.size() == 1);
    REQUIRE(states[0]->receipt != nullptr);
    // No more requests for additional entries, such as 4 (supporting
    // signature!)
    REQUIRE(stub_writer->writes.empty());

    REQUIRE(cache.get_estimated_store_cache_size() <= expected_cache_size);
    expected_cache_size = cache.get_estimated_store_cache_size();
  }

  // Cache still contains something
  REQUIRE(cache.get_estimated_store_cache_size() > 0);

  {
    INFO("Drop the request and verify all store sizes are properly cleaned up");
    cache.drop_cached_states(handle);
    REQUIRE(cache.get_estimated_store_cache_size() == 0);
  }
}

TEST_CASE("adjust_ranges")
{
  using SeqNoSet = std::set<ccf::SeqNo>;

  struct AdjustRangesAccessor : public ccf::historical::StateCacheImpl
  {
    ReplyConsumerIndex reply_index;
    Request request;

    AdjustRangesAccessor(
      ccf::kv::Store& store,
      const std::shared_ptr<ccf::LedgerSecrets>& secrets,
      const std::shared_ptr<::consensus::AbstractLedgerReader>& ledger_reader) :
      StateCacheImpl(store, secrets, ledger_reader),
      request(
        all_stores,
        maintenance,
        reply_index,
        {ccf::historical::RequestNamespace::Application, 0})
    {}

    std::pair<SeqNoSet, SeqNoSet> adjust_ranges(const SeqNoSet& seqnos)
    {
      ccf::SeqNoCollection seqno_collection;
      for (const auto& seqno : seqnos)
      {
        seqno_collection.insert(seqno);
      }

      auto [removed_v, added_v] =
        request.adjust_ranges(seqno_collection, true, 0);
      SeqNoSet removed(removed_v.begin(), removed_v.end());
      SeqNoSet added(added_v.begin(), added_v.end());
      return {removed, added};
    }
  };

  auto state = create_and_init_state();
  auto stub_writer = std::make_shared<consensus::test::StubLedgerReader>();

  {
    DOCTEST_INFO("Minimal regression test");
    AdjustRangesAccessor cache(
      *state.kv_store, state.ledger_secrets, stub_writer);

    auto [removed1, added1] = cache.adjust_ranges({100});
    REQUIRE(added1.size() == 1);
    REQUIRE(added1 == SeqNoSet{100});
    REQUIRE(removed1.size() == 0);

    auto [removed2, added2] = cache.adjust_ranges({42});
    REQUIRE(added2.size() == 1);
    REQUIRE(added2 == SeqNoSet{42});
    REQUIRE(removed2.size() == 1);
    REQUIRE(removed2 == SeqNoSet{100});
  }

  {
    const auto seed = time(NULL);
    DOCTEST_INFO("Random permutations, using seed: ", seed);
    srand(seed);
    for (size_t i = 0; i < 100; ++i)
    {
      DOCTEST_INFO("Iteration #", i);
      AdjustRangesAccessor cache(
        *state.kv_store, state.ledger_secrets, stub_writer);
      SeqNoSet before;
      for (auto j = 0; j < rand() % 6; ++j)
      {
        before.insert(rand() % 30);
      }

      auto [removed_init, added_init] = cache.adjust_ranges(before);
      REQUIRE(added_init == before);
      REQUIRE(removed_init.empty());

      std::set<ccf::SeqNo> after;
      for (auto j = 0; j < rand() % 6; ++j)
      {
        after.insert(rand() % 30);
      }

      auto [actual_removed, actual_added] = cache.adjust_ranges(after);

      SeqNoSet expected_added;
      std::set_difference(
        after.begin(),
        after.end(),
        before.begin(),
        before.end(),
        std::inserter(expected_added, expected_added.begin()));
      SeqNoSet expected_removed;
      std::set_difference(
        before.begin(),
        before.end(),
        after.begin(),
        after.end(),
        std::inserter(expected_removed, expected_removed.begin()));

      REQUIRE(actual_added == expected_added);
      REQUIRE(actual_removed == expected_removed);
    }
  }
}

TEST_CASE(
  "Historical and cached COSE signatures belong to the same transaction")
{
  auto state = create_and_init_state();
  auto& store = *state.kv_store;
  ccf::SignatureCacheSubsystem signature_cache;
  signature_cache.register_hooks(store);
  ccf::historical::StateCache historical_cache(
    store,
    state.ledger_secrets,
    std::make_shared<consensus::test::StubLedgerReader>());

  const std::vector<ccf::CoseSignatureMap> signature_transactions{
    {{ccf::IdentityType::CLASSICAL, {1, 2}}, {ccf::IdentityType::PQ, {3, 4}}},
    {{ccf::IdentityType::CLASSICAL, {5, 6}}},
    {{ccf::IdentityType::PQ, {7, 8}}}};

  for (const auto& written_signatures : signature_transactions)
  {
    const auto txid = store.next_txid().value();
    auto tx = store.create_reserved_tx(txid);
    auto* signatures = tx.wo<ccf::CoseSignatures>(ccf::Tables::COSE_SIGNATURES);
    for (const auto& [identity_type, signature] : written_signatures)
    {
      signatures->put(identity_type, signature);
    }
    tx.wo<ccf::SerialisedMerkleTree>(ccf::Tables::SERIALISED_MERKLE_TREE)
      ->put({});
    auto info = tx.commit_reserved();
    REQUIRE(info.success == ccf::kv::CommitResult::SUCCESS);
    REQUIRE(
      store.commit(
        txid,
        std::make_unique<ccf::kv::MovePendingTx>(
          std::move(info.data),
          std::move(info.claims_digest),
          std::move(info.commit_evidence_digest),
          std::move(info.hooks)),
        true) == ccf::kv::CommitResult::SUCCESS);

    REQUIRE(store.current_txid() == txid);
    INFO("Signature transaction: ", txid.to_str());
    {
      auto read_tx = store.create_read_only_tx_at_replicated_state();
      REQUIRE(
        read_tx.ro<ccf::CoseSignatures>(ccf::Tables::COSE_SIGNATURES)->size() ==
        2);
    }
    store.compact(txid.seqno);
    const auto cached = signature_cache.get_signature_for(txid.seqno - 1);
    REQUIRE(cached.has_value());
    REQUIRE(cached->sig_seqno == txid.seqno);
    REQUIRE(cached->cose_signatures == written_signatures);

    const auto ledger = construct_host_ledger(store.get_consensus());
    const auto& entry = ledger.at(txid.seqno);
    auto result = ccf::kv::ApplyResult::FAIL;
    ccf::ClaimsDigest claims_digest;
    std::optional<ccf::crypto::Sha256Hash> commit_evidence_digest;
    const auto historical_store = historical_cache.deserialise_ledger_entry(
      txid.seqno,
      entry.data(),
      entry.size(),
      result,
      claims_digest,
      commit_evidence_digest);
    REQUIRE(historical_store != nullptr);
    REQUIRE(result == ccf::kv::ApplyResult::PASS_SIGNATURE);
    REQUIRE(historical_store->current_txid() == txid);
    REQUIRE(
      ccf::historical::get_cose_signatures(historical_store) ==
      cached->cose_signatures);
  }
}

TEST_CASE("COSE receipt descriptions: _v1 are CLASSICAL, _v2 take the type")
{
  const ccf::CoseSignature classical_signature{1, 2, 3};
  const ccf::CoseSignature pq_signature{4, 5, 6};
  ccf::TxReceiptImpl receipt(
    std::nullopt,
    {{ccf::IdentityType::CLASSICAL, classical_signature},
     {ccf::IdentityType::PQ, pq_signature}},
    std::nullopt,
    nullptr,
    ccf::NodeId{},
    std::nullopt);

  REQUIRE(ccf::describe_cose_signature_v1(receipt) == classical_signature);
  REQUIRE(
    ccf::describe_cose_signature_v2(receipt, ccf::IdentityType::CLASSICAL) ==
    classical_signature);
  REQUIRE(
    ccf::describe_cose_signature_v2(receipt, ccf::IdentityType::PQ) ==
    pq_signature);
  REQUIRE(
    ccf::historical::select_described_cose_signature(receipt.cose_signatures) ==
    classical_signature);

  INFO("Endorsements are described for the identity types which have them");
  const ccf::CoseEndorsementsChain classical_endorsements{{7}, {8}};
  const ccf::CoseEndorsementsChain pq_endorsements{{9}};
  REQUIRE_FALSE(ccf::describe_cose_endorsements_v1(receipt).has_value());
  receipt.cose_endorsements[ccf::IdentityType::CLASSICAL] =
    classical_endorsements;
  REQUIRE(
    ccf::describe_cose_endorsements_v1(receipt) == classical_endorsements);
  REQUIRE_FALSE(
    ccf::describe_cose_endorsements_v2(receipt, ccf::IdentityType::PQ)
      .has_value());
  receipt.cose_endorsements[ccf::IdentityType::PQ] = pq_endorsements;
  REQUIRE(
    ccf::describe_cose_endorsements_v2(receipt, ccf::IdentityType::PQ) ==
    pq_endorsements);
  REQUIRE(
    ccf::describe_cose_endorsements_v1(receipt) == classical_endorsements);

  receipt.cose_signatures.erase(ccf::IdentityType::CLASSICAL);
  REQUIRE_FALSE(ccf::describe_cose_signature_v1(receipt).has_value());
  REQUIRE(
    ccf::describe_cose_signature_v2(receipt, ccf::IdentityType::PQ) ==
    pq_signature);
  REQUIRE_FALSE(
    ccf::historical::select_described_cose_signature(receipt.cose_signatures)
      .has_value());

  receipt.cose_signatures.erase(ccf::IdentityType::PQ);
  REQUIRE_FALSE(ccf::describe_cose_signature_v2(receipt, ccf::IdentityType::PQ)
                  .has_value());
}

TEST_CASE("Historical receipts carry a COSE receipt of each identity type")
{
  const auto pq_service_kp =
    ccf::crypto::make_mldsa_key_pair(ccf::crypto::MLDSAParameterSet::ML_DSA_65);
  auto state = create_and_init_state(true, pq_service_kp);
  auto& store = *state.kv_store;

  const auto seqno = write_transactions(store, 1);
  const auto signature_seqno = write_transactions_and_signature(store, 0);
  REQUIRE(signature_seqno == seqno + 1);

  auto ledger = construct_host_ledger(store.get_consensus());
  ccf::historical::StateCache cache(
    store,
    state.ledger_secrets,
    std::make_shared<consensus::test::StubLedgerReader>());
  REQUIRE(cache.get_state_range(0, seqno, signature_seqno).empty());
  cache.tick(std::chrono::milliseconds(0));
  REQUIRE(cache.handle_ledger_entry(seqno, ledger.at(seqno)));
  REQUIRE(
    cache.handle_ledger_entry(signature_seqno, ledger.at(signature_seqno)));
  const auto states = cache.get_state_range(0, seqno, signature_seqno);
  REQUIRE(states.size() == 2);
  REQUIRE(states[0]->receipt != nullptr);
  const auto& receipt = *states[0]->receipt;

  const auto classical_receipt = ccf::describe_cose_receipt_v1(receipt);
  const auto pq_receipt =
    ccf::describe_cose_receipt_v2(receipt, ccf::IdentityType::PQ);
  REQUIRE(classical_receipt.has_value());
  REQUIRE(pq_receipt.has_value());
  REQUIRE(
    ccf::describe_cose_receipt_v2(receipt, ccf::IdentityType::CLASSICAL) ==
    classical_receipt);

  INFO("Both receipts prove the transaction against the same signed root");
  const auto decoded_classical =
    ccf::cose::decode_ccf_receipt(classical_receipt.value(), true);
  const auto decoded_pq =
    ccf::cose::decode_ccf_receipt(pq_receipt.value(), true);
  REQUIRE(decoded_pq.merkle_root == decoded_classical.merkle_root);
  REQUIRE(decoded_pq.phdr.ccf.txid == decoded_classical.phdr.ccf.txid);
  REQUIRE(decoded_pq.phdr.alg == ccf::cose::alg::ML_DSA_65);
  REQUIRE(
    std::string(decoded_pq.phdr.kid.begin(), decoded_pq.phdr.kid.end()) ==
    ccf::crypto::kid_from_key(pq_service_kp->public_key_der()));

  INFO("Each receipt is signed by the service key of its identity type");
  const auto classical_verifier = ccf::crypto::make_cose_verifier_from_key(
    state.service_kp->public_key_pem());
  const auto pq_public_key = pq_service_kp->public_key_der();
  const auto pq_verifier = ccf::crypto::make_cose_verifier_from_key(
    std::span<const uint8_t>(pq_public_key.data(), pq_public_key.size()));
  REQUIRE(classical_verifier->verify_detached(
    classical_receipt.value(), decoded_classical.merkle_root));
  REQUIRE(
    pq_verifier->verify_detached(pq_receipt.value(), decoded_pq.merkle_root));
  REQUIRE_FALSE(pq_verifier->verify_detached(
    classical_receipt.value(), decoded_classical.merkle_root));
  REQUIRE_FALSE(classical_verifier->verify_detached(
    pq_receipt.value(), decoded_pq.merkle_root));

  INFO("The signature transaction has a COSE signature of each type");
  REQUIRE(states[1]->receipt != nullptr);
  REQUIRE(
    ccf::describe_cose_signature_v2(*states[1]->receipt, ccf::IdentityType::PQ)
      .has_value());
}

// Opt-in: run with --test-case="StateCache tick scaling benchmark" --no-skip
TEST_CASE("StateCache tick scaling benchmark" * doctest::skip())
{
  // Retained requests use seqnos well beyond the real ledger, and only their
  // wrapper metadata is populated, since tick never inspects payloads
  constexpr ccf::SeqNo retained_base = 1000;
  auto retained_range = [](size_t handle) {
    const ccf::SeqNo first = retained_base + 3 * handle;
    return std::make_pair(first, first + 2);
  };
  auto add_retained = [&](BenchmarkCache& cache, size_t count) {
    for (size_t handle = 0; handle < count; ++handle)
    {
      const auto [from, to] = retained_range(handle);
      cache.get_state_range(handle, from, to, 1800s);
    }
  };

  auto median_ns = [](std::vector<double> samples) {
    std::sort(samples.begin(), samples.end());
    return samples[samples.size() / 2];
  };
  using Clock = std::chrono::steady_clock;
  auto ns_since = [](Clock::time_point start) {
    return std::chrono::duration<double, std::nano>(Clock::now() - start)
      .count();
  };

  auto state = create_and_init_state(false);
  state.ledger_secrets->init();

  SUBCASE("Constant active work against growing retained state")
  {
    constexpr size_t pending = 8;
    constexpr size_t ticks_per_sample = 200;
    constexpr size_t sample_count = 7;
    std::cout << std::format(
      "retained_requests,retained_stores,pending_fetches,tick_ns,"
      "tick_and_mutations_ns,pending_visited,released_checked\n");
    for (size_t retained : {0, 7300, 14600, 29200})
    {
      auto reader = std::make_shared<consensus::test::StubLedgerReader>();
      BenchmarkCache cache(*state.kv_store, state.ledger_secrets, reader);
      add_retained(cache, retained);

      const ccf::SeqNo active_base = retained_base + 3 * retained;
      const size_t renewal_handle = retained + pending;
      const size_t retarget_handle = renewal_handle + 1;
      cache.get_state_range(
        renewal_handle, active_base, active_base + 2, 1800s);
      const ccf::SeqNo toggled = active_base + 3;
      cache.get_store_range(retarget_handle, toggled, toggled + 2, 1800s);
      cache.trust_all_stores();
      for (size_t i = 0; i < pending; ++i)
      {
        cache.get_store_at(retained + i, active_base + 10 + i, 1800s);
      }
      cache.tick(0ms);
      reader->writes.clear();

      std::vector<double> tick_samples;
      std::vector<double> total_samples;
      bool toggle = false;
      for (size_t sample = 0; sample < sample_count; ++sample)
      {
        double tick_ns = 0;
        const auto total_start = Clock::now();
        for (size_t tick = 0; tick < ticks_per_sample; ++tick)
        {
          cache.get_state_range(
            renewal_handle, active_base, active_base + 2, 1800s);
          toggle = !toggle;
          const ccf::SeqNo from = toggle ? toggled + 1 : toggled;
          cache.get_store_range(retarget_handle, from, from + 2, 1800s);

          const auto tick_start = Clock::now();
          cache.tick(10ms);
          tick_ns += ns_since(tick_start);
          reader->writes.clear();
        }
        total_samples.push_back(ns_since(total_start) / ticks_per_sample);
        tick_samples.push_back(tick_ns / ticks_per_sample);

        // Retargeting abandons one store and starts one fetch per tick
        const auto work = cache.tick_work();
        REQUIRE(work.pending_fetches_visited == pending + 1);
        REQUIRE(work.released_seqnos_checked == 1);
        REQUIRE(work.requests_expired == 0);
        REQUIRE(work.requests_evicted == 0);
      }
      cache.check_invariants();
      cache.check_no_expired_slots();
      REQUIRE(cache.request_count() == retained + pending + 2);
      REQUIRE(cache.store_slot_count() == 3 * retained + pending + 6);

      const auto work = cache.tick_work();
      std::cout << std::format(
        "{},{},{},{:.0f},{:.0f},{},{}\n",
        retained,
        3 * retained,
        pending,
        median_ns(tick_samples),
        median_ns(total_samples),
        work.pending_fetches_visited,
        work.released_seqnos_checked);
    }
  }

  SUBCASE("Growing pending fetches against fixed retained state")
  {
    constexpr size_t retained = 7300;
    constexpr size_t ticks_per_sample = 200;
    constexpr size_t sample_count = 7;
    std::cout << std::format(
      "retained_requests,pending_fetches,tick_ns,pending_visited\n");
    for (size_t pending : {1, 10, 100, 1000})
    {
      auto reader = std::make_shared<consensus::test::StubLedgerReader>();
      BenchmarkCache cache(*state.kv_store, state.ledger_secrets, reader);
      add_retained(cache, retained);
      cache.trust_all_stores();
      const ccf::SeqNo active_base = retained_base + 3 * retained;
      for (size_t i = 0; i < pending; ++i)
      {
        cache.get_store_at(retained + i, active_base + i, 1800s);
      }

      std::vector<double> tick_samples;
      for (size_t sample = 0; sample < sample_count; ++sample)
      {
        const auto start = Clock::now();
        for (size_t tick = 0; tick < ticks_per_sample; ++tick)
        {
          cache.tick(10ms);
        }
        tick_samples.push_back(ns_since(start) / ticks_per_sample);
        reader->writes.clear();
        REQUIRE(cache.tick_work().pending_fetches_visited == pending);
      }
      std::cout << std::format(
        "{},{},{:.0f},{}\n",
        retained,
        pending,
        median_ns(tick_samples),
        cache.tick_work().pending_fetches_visited);
    }
  }

  SUBCASE("Expiring many requests at once")
  {
    constexpr size_t retained = 7300;
    std::cout << std::format(
      "retained_requests,due_requests,tick_ns,expired,released\n");
    for (size_t due : {1, 100, 1000})
    {
      auto reader = std::make_shared<consensus::test::StubLedgerReader>();
      BenchmarkCache cache(*state.kv_store, state.ledger_secrets, reader);
      add_retained(cache, retained);
      const ccf::SeqNo active_base = retained_base + 3 * retained;
      for (size_t i = 0; i < due; ++i)
      {
        const ccf::SeqNo first = active_base + 3 * i;
        cache.get_state_range(retained + i, first, first + 2, 1s);
      }
      cache.trust_all_stores();
      cache.tick(0ms);

      const auto start = Clock::now();
      cache.tick(1000ms);
      const auto tick_ns = ns_since(start);
      const auto work = cache.tick_work();
      REQUIRE(work.requests_expired == due);
      REQUIRE(work.released_seqnos_checked == 3 * due);
      REQUIRE(cache.request_count() == retained);
      REQUIRE(cache.store_slot_count() == 3 * retained);
      cache.check_no_expired_slots();
      std::cout << std::format(
        "{},{},{:.0f},{},{}\n",
        retained,
        due,
        tick_ns,
        work.requests_expired,
        work.released_seqnos_checked);
    }
  }
}

// Opt-in: run with --test-case="StateCache reply routing scaling benchmark"
// --no-skip. Timings are descriptive; exact visited-handle counts are asserted.
TEST_CASE("StateCache reply routing scaling benchmark" * doctest::skip())
{
  using Clock = std::chrono::steady_clock;
  auto ns_since = [](Clock::time_point start) {
    return std::chrono::duration<double, std::nano>(Clock::now() - start)
      .count();
  };
  auto median_ns = [](std::vector<double> samples) {
    std::sort(samples.begin(), samples.end());
    return samples.at(samples.size() / 2);
  };
  auto rss_kb = []() {
    std::ifstream statm("/proc/self/statm");
    size_t virtual_pages = 0;
    size_t resident_pages = 0;
    const auto page_size = sysconf(_SC_PAGESIZE);
    if (!(statm >> virtual_pages >> resident_pages) || page_size <= 0)
    {
      throw std::logic_error("Cannot read current RSS");
    }
    return resident_pages * static_cast<size_t>(page_size) / 1024;
  };
  constexpr ccf::SeqNo retained_base = 1000;
  auto add_retained = [](BenchmarkCache& cache, size_t count) {
    for (size_t handle = 0; handle < count; ++handle)
    {
      const ccf::SeqNo from = retained_base + 3 * handle;
      REQUIRE(cache.get_state_range(handle, from, from + 2, 1800s).empty());
    }
    cache.trust_all_stores();
    cache.tick(0ms);
  };
  auto state = create_and_init_state();
  const auto signature = write_transactions_and_signature(*state.kv_store, 3);
  const auto target = signature - 1;
  auto ledger = construct_host_ledger(state.kv_store->get_consensus());
  constexpr size_t repetitions = 11;

  auto measure_replies =
    [&](BenchmarkCache& cache, size_t retained, size_t consumers) {
      std::vector<double> reply_samples;
      std::vector<double> signature_samples;
      std::vector<double> get_samples;
      for (size_t rep = 0; rep < repetitions; ++rep)
      {
        auto start = Clock::now();
        for (size_t i = 0; i < consumers; ++i)
        {
          REQUIRE(cache.get_state_at(retained + i, target, 1800s) == nullptr);
        }
        get_samples.push_back(ns_since(start) / consumers);
        start = Clock::now();
        REQUIRE(cache.handle_ledger_entry(target, ledger.at(target)));
        reply_samples.push_back(ns_since(start));
        REQUIRE(cache.reply_work().requests_visited == consumers);
        start = Clock::now();
        REQUIRE(cache.handle_ledger_entry(signature, ledger.at(signature)));
        signature_samples.push_back(ns_since(start));
        REQUIRE(cache.reply_work().requests_visited == consumers);
        validate_business_transaction(
          cache.get_state_at(retained, target, 1800s), target);
        for (size_t i = 0; i < consumers; ++i)
        {
          REQUIRE(cache.drop_cached_states(retained + i));
        }
        cache.tick(0ms);
      }
      cache.check_invariants();
      cache.check_no_expired_slots();
      return std::make_tuple(
        median_ns(reply_samples),
        median_ns(signature_samples),
        median_ns(get_samples));
    };

  SUBCASE("Fixed receipt consumers against growing retention")
  {
    constexpr size_t consumers = 4;
    std::cout << std::format(
      "retained,consumers,reply_ns,signature_reply_ns,new_get_ns,"
      "renew_get_ns,range_mutation_ns,index_buckets,index_handles,"
      "index_value_bytes,rss_kb,cache_rss_delta_kb,visited\n");
    for (size_t retained : {0, 7300, 14600, 29200})
    {
      auto reader = std::make_shared<consensus::test::StubLedgerReader>();
      BenchmarkCache cache(*state.kv_store, state.ledger_secrets, reader);
      const auto rss_before = rss_kb();
      add_retained(cache, retained);
      const auto metadata = cache.routing_size();
      const auto rss = rss_kb();
      REQUIRE(metadata.buckets == 3 * retained);
      REQUIRE(metadata.handles == 3 * retained);
      const auto [reply_ns, signature_ns, get_ns] =
        measure_replies(cache, retained, consumers);
      std::vector<double> renew_samples;
      std::vector<double> mutation_samples;
      const size_t mutation_handle = retained + consumers;
      const ccf::SeqNo from = retained_base + 3 * retained + 10;
      REQUIRE(
        cache.get_store_range(mutation_handle, from, from + 2, 1800s).empty());
      for (size_t rep = 0; rep < repetitions; ++rep)
      {
        if (retained != 0)
        {
          const size_t handle = rep % retained;
          const ccf::SeqNo retained_from = retained_base + 3 * handle;
          const auto start = Clock::now();
          cache.get_state_range(
            handle, retained_from, retained_from + 2, 1800s);
          renew_samples.push_back(ns_since(start));
        }
        const auto start = Clock::now();
        cache.get_store_range(mutation_handle, from + 1, from + 3, 1800s);
        cache.get_store_range(mutation_handle, from, from + 2, 1800s);
        mutation_samples.push_back(ns_since(start) / 2);
        cache.tick(0ms);
        reader->writes.clear();
      }
      REQUIRE(cache.drop_cached_states(mutation_handle));
      cache.tick(0ms);
      cache.check_invariants();
      std::cout << std::format(
        "{},{},{:.0f},{:.0f},{:.0f},{:.0f},{:.0f},{},{},{},{},{},{}\n",
        retained,
        consumers,
        reply_ns,
        signature_ns,
        get_ns,
        retained == 0 ? 0 : median_ns(renew_samples),
        median_ns(mutation_samples),
        metadata.buckets,
        metadata.handles,
        metadata.value_bytes,
        rss,
        static_cast<int64_t>(rss) - static_cast<int64_t>(rss_before),
        cache.reply_work().requests_visited);
    }
  }

  SUBCASE("Growing real receipt fan-out")
  {
    constexpr size_t retained = 7300;
    std::cout << std::format(
      "retained,consumers,reply_ns,signature_reply_ns,new_get_ns,visited\n");
    for (size_t consumers : {1, 10, 100, 1000})
    {
      auto reader = std::make_shared<consensus::test::StubLedgerReader>();
      BenchmarkCache cache(*state.kv_store, state.ledger_secrets, reader);
      add_retained(cache, retained);
      const auto [reply_ns, signature_ns, get_ns] =
        measure_replies(cache, retained, consumers);
      std::cout << std::format(
        "{},{},{:.0f},{:.0f},{:.0f},{}\n",
        retained,
        consumers,
        reply_ns,
        signature_ns,
        get_ns,
        cache.reply_work().requests_visited);
    }
  }

  SUBCASE("Secret consumers, fixed and growing fan-out")
  {
    write_transactions(*state.kv_store, 3);
    const auto first_rekey = rekey(*state.kv_store, state.ledger_secrets);
    write_transactions(*state.kv_store, 3);
    const auto second_rekey = rekey(*state.kv_store, state.ledger_secrets);
    write_transactions_and_signature(*state.kv_store, 1);
    const auto secret_ledger =
      construct_host_ledger(state.kv_store->get_consensus());
    auto recovered = create_and_init_state(false);
    auto tx = recovered.kv_store->create_read_only_tx();
    ccf::LedgerSecretsMap secrets;
    secrets.emplace(state.ledger_secrets->get_latest(tx));
    recovered.ledger_secrets->restore_historical(std::move(secrets));
    std::cout << std::format(
      "retained,secret_consumers,secret_reply_ns,visited\n");
    auto measure_secret = [&](size_t retained, size_t consumers) {
      auto reader = std::make_shared<consensus::test::StubLedgerReader>();
      BenchmarkCache cache(
        *recovered.kv_store, recovered.ledger_secrets, reader);
      add_retained(cache, retained);
      for (size_t i = 0; i < consumers; ++i)
      {
        REQUIRE(
          cache.get_store_at(retained + i, first_rekey - 1, 1800s) == nullptr);
      }
      REQUIRE(cache.secret_waiter_count(second_rekey) == consumers);
      const auto start = Clock::now();
      REQUIRE(cache.handle_ledger_entry(
        second_rekey, secret_ledger.at(second_rekey)));
      const auto reply_ns = ns_since(start);
      REQUIRE(cache.reply_work().requests_visited == consumers);
      REQUIRE(cache.secret_waiter_count(second_rekey) == 0);
      REQUIRE(cache.secret_waiter_count(first_rekey) == consumers);
      cache.check_invariants();
      std::cout << std::format(
        "{},{},{:.0f},{}\n",
        retained,
        consumers,
        reply_ns,
        cache.reply_work().requests_visited);
    };
    for (size_t retained : {0, 7300, 14600, 29200})
    {
      measure_secret(retained, 4);
    }
    for (size_t consumers : {1, 10, 100, 1000})
    {
      measure_secret(7300, consumers);
    }
  }
}

namespace
{
  struct StubNetworkIdentitySubsystem
    : public ccf::NetworkIdentitySubsystemInterface
  {
    std::unique_ptr<ccf::NetworkIdentity> identity;
    ccf::FetchStatus status = ccf::FetchStatus::Done;
    ccf::TrustedKeys trusted_keys;

    const std::unique_ptr<ccf::NetworkIdentity>& get() override
    {
      return identity;
    }

    [[nodiscard]] ccf::FetchStatus endorsements_fetching_status() const override
    {
      return status;
    }

    [[nodiscard]] std::optional<ccf::CoseEndorsementsChain>
    get_cose_endorsements_chain(ccf::SeqNo) const override
    {
      return std::nullopt;
    }

    [[nodiscard]] std::optional<ccf::CoseEndorsementsChain>
    get_cose_endorsements_chain_pq(ccf::SeqNo) const override
    {
      return std::nullopt;
    }

    [[nodiscard]] ccf::crypto::ECPublicKeyPtr get_trusted_identity_for(
      ccf::SeqNo seqno) const override
    {
      auto it = trusted_keys.upper_bound(seqno);
      if (it == trusted_keys.begin())
      {
        return nullptr;
      }
      return std::prev(it)->second;
    }

    [[nodiscard]] ccf::crypto::MLDSAPublicKeyPtr get_trusted_identity_for_pq(
      ccf::SeqNo) const override
    {
      return nullptr;
    }

    [[nodiscard]] ccf::TrustedKeys get_trusted_keys() const override
    {
      return trusted_keys;
    }

    [[nodiscard]] ccf::TrustedKeysPQ get_trusted_keys_pq() const override
    {
      return {};
    }
  };

  std::unique_ptr<ccf::NetworkIdentity> make_test_service_identity(
    const std::string& subject_name)
  {
    return std::make_unique<ccf::NetworkIdentity>(
      subject_name,
      ccf::crypto::CurveID::SECP384R1,
      ccf::crypto::MLDSAParameterSet::ML_DSA_65,
      valid_from,
      certificate_validity_period_days);
  }

  ccf::crypto::ECPublicKeyPtr public_key_of(const ccf::NetworkIdentity& id)
  {
    return ccf::crypto::make_ec_public_key(
      ccf::crypto::make_unique_verifier(id.cert)->public_key_pem());
  }
}

TEST_CASE("Service endorsements use the fetched identity history")
{
  // The receipt is signed by a node of a previous service, which was
  // followed by several recoveries
  constexpr ccf::SeqNo previous_service_from = 1;
  constexpr ccf::SeqNo target_seqno = 10;
  constexpr ccf::SeqNo later_service_from = 20;
  constexpr ccf::SeqNo current_service_from = 30;

  const auto previous = make_test_service_identity("CN=Previous Service");
  const auto later = make_test_service_identity("CN=Later Service");

  const auto node_cert = ccf::crypto::create_endorsed_cert(
    ccf::crypto::make_ec_key_pair(),
    "CN=Test node",
    {},
    valid_from,
    certificate_validity_period_days,
    previous->priv_key,
    previous->cert);

  auto subsystem = std::make_shared<StubNetworkIdentitySubsystem>();
  subsystem->identity = make_test_service_identity("CN=Current Service");
  subsystem->trusted_keys = {
    {previous_service_from, public_key_of(*previous)},
    {later_service_from, public_key_of(*later)},
    {current_service_from, public_key_of(*subsystem->identity)}};

  auto make_state = [&]() {
    auto receipt = std::make_shared<ccf::TxReceiptImpl>(
      std::nullopt,
      ccf::CoseSignatureMap{},
      std::nullopt,
      nullptr,
      ccf::NodeId(std::string("node_id")),
      node_cert);
    return std::make_shared<ccf::historical::State>(
      nullptr, receipt, ccf::TxID{2, target_seqno});
  };

  // Neither the service table nor the ledger describe the previous
  // services, so that any endorsement comes from the identity history
  auto state = create_and_init_state();
  auto reader = std::make_shared<consensus::test::StubLedgerReader>();
  ccf::historical::StateCache cache(
    *state.kv_store, state.ledger_secrets, reader);
  auto tx = state.kv_store->create_read_only_tx();

  auto node_verifier = ccf::crypto::make_unique_verifier(node_cert);

  {
    INFO("The endorsement is produced without fetching historical entries");
    auto historical_state = make_state();
    REQUIRE(ccf::historical::populate_service_endorsements(
      tx, historical_state, cache, subsystem));

    const auto& endorsements = historical_state->receipt->service_endorsements;
    REQUIRE(endorsements.has_value());
    REQUIRE(endorsements->size() == 1);
    const auto& endorsement = endorsements->front();

    auto endorsement_verifier = ccf::crypto::make_unique_verifier(endorsement);
    CHECK(
      endorsement_verifier->subject_der() ==
      ccf::crypto::make_unique_verifier(previous->cert)->subject_der());
    CHECK(
      endorsement_verifier->public_key_pem() ==
      public_key_of(*previous)->public_key_pem());
    CHECK(node_verifier->issuer_der() == endorsement_verifier->subject_der());
    CHECK(node_verifier->verify_certificate(
      {&subsystem->identity->cert}, {&endorsement}, true));
  }

  {
    INFO("Renewing the service certificate renews the endorsement");
    auto& identity = *subsystem->identity;
    const auto previous_validity =
      ccf::crypto::make_unique_verifier(identity.cert)->validity_period();
    identity.set_certificate(identity.renew_certificate(
      ccf::ds::to_x509_time_string(std::chrono::system_clock::now() - 48h),
      certificate_validity_period_days));
    const auto renewed_validity =
      ccf::crypto::make_unique_verifier(identity.cert)->validity_period();
    REQUIRE(renewed_validity != previous_validity);

    auto historical_state = make_state();
    REQUIRE(ccf::historical::populate_service_endorsements(
      tx, historical_state, cache, subsystem));

    const auto& endorsements = historical_state->receipt->service_endorsements;
    REQUIRE(endorsements.has_value());
    REQUIRE(endorsements->size() == 1);
    CHECK(
      ccf::crypto::make_unique_verifier(endorsements->front())
        ->validity_period() == renewed_validity);
  }

  {
    INFO("An identity which did not sign the node certificate is not used");
    subsystem->trusted_keys[previous_service_from] = public_key_of(*later);
    auto historical_state = make_state();
    REQUIRE(ccf::historical::populate_service_endorsements(
      tx, historical_state, cache, subsystem));
    CHECK_FALSE(historical_state->receipt->service_endorsements.has_value());
  }

  {
    INFO("An unsettled identity history is not used");
    subsystem->trusted_keys[previous_service_from] = public_key_of(*previous);
    subsystem->status = ccf::FetchStatus::Retry;
    auto historical_state = make_state();
    REQUIRE(ccf::historical::populate_service_endorsements(
      tx, historical_state, cache, subsystem));
    CHECK_FALSE(historical_state->receipt->service_endorsements.has_value());
  }
}

TEST_CASE("Service endorsement fallback walks the service table once")
{
  // Ledgers of the same shape, so that their services are created at the
  // same seqnos, but with different identities. What is remembered of one
  // must not be used for the other.
  for (const auto* ledger_name : {"first", "second"})
  {
    INFO("With the ", ledger_name, " ledger");
    auto state = create_and_init_state();
    auto& kv_store = *state.kv_store;

    const auto previous = make_test_service_identity("CN=Previous Service");
    const auto later = make_test_service_identity("CN=Later Service");

    // The identity history is not fetched, so that any endorsement comes
    // from the service table
    auto subsystem = std::make_shared<StubNetworkIdentitySubsystem>();
    subsystem->identity = make_test_service_identity("CN=Current Service");
    subsystem->status = ccf::FetchStatus::Retry;

    auto create_service = [&](
                            const ccf::crypto::Pem& cert,
                            ccf::kv::Version previous_service_from) {
      auto tx = kv_store.create_tx();
      ccf::ServiceInfo info;
      info.cert = cert;
      info.previous_service_identity_version = previous_service_from;
      tx.rw<ccf::Service>(ccf::Tables::SERVICE)->put(info);
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
      const auto created_at = tx.commit_version();
      write_transactions_and_signature(kv_store, 2);
      return created_at;
    };

    // The receipt is signed by a node of a previous service, which was
    // followed by two recoveries
    const auto previous_service_from = create_service(previous->cert, 1);
    const auto target_seqno = previous_service_from + 1;
    const auto later_service_from =
      create_service(later->cert, previous_service_from);
    create_service(subsystem->identity->cert, later_service_from);

    const auto ledger = construct_host_ledger(kv_store.get_consensus());

    const auto node_cert = ccf::crypto::create_endorsed_cert(
      ccf::crypto::make_ec_key_pair(),
      "CN=Test node",
      {},
      valid_from,
      certificate_validity_period_days,
      previous->priv_key,
      previous->cert);
    auto node_verifier = ccf::crypto::make_unique_verifier(node_cert);

    auto make_state = [&](ccf::SeqNo seqno) {
      auto receipt = std::make_shared<ccf::TxReceiptImpl>(
        std::nullopt,
        ccf::CoseSignatureMap{},
        std::nullopt,
        nullptr,
        ccf::NodeId(std::string("node_id")),
        node_cert);
      return std::make_shared<ccf::historical::State>(
        nullptr, receipt, ccf::TxID{2, seqno});
    };

    auto check_endorsed =
      [&](const ccf::historical::StatePtr& historical_state) {
        const auto& endorsements =
          historical_state->receipt->service_endorsements;
        REQUIRE(endorsements.has_value());
        REQUIRE(endorsements->size() == 1);
        CHECK(node_verifier->verify_certificate(
          {&subsystem->identity->cert}, {&endorsements->front()}, true));
      };

    auto tx = kv_store.create_read_only_tx();

    {
      INFO("The first request is deferred once per recovery");
      ccf::historical::StateCache cache(
        kv_store,
        state.ledger_secrets,
        std::make_shared<consensus::test::StubLedgerReader>());

      auto historical_state = make_state(target_seqno);
      size_t deferrals = 0;
      while (!ccf::historical::populate_service_endorsements(
        tx, historical_state, cache, subsystem))
      {
        REQUIRE(++deferrals <= 2);
        // Provides whichever entries were requested: the service table
        // written by a recovery, up to the signature which covers it
        for (const auto& [seqno, entry] : ledger)
        {
          cache.handle_ledger_entry(seqno, entry);
        }
      }
      CHECK(deferrals == 2);
      check_endorsed(historical_state);
    }

    {
      INFO("Later requests are not, even for another transaction");
      ccf::historical::StateCache cache(
        kv_store,
        state.ledger_secrets,
        std::make_shared<consensus::test::StubLedgerReader>());

      auto historical_state = make_state(target_seqno + 1);
      REQUIRE(ccf::historical::populate_service_endorsements(
        tx, historical_state, cache, subsystem));
      check_endorsed(historical_state);
    }
  }
}

int main(int argc, char** argv)
{
  doctest::Context context;
  context.applyCommandLine(argc, argv);
  int res = context.run();
  if (context.shouldExit())
    return res;
  return res;
}
