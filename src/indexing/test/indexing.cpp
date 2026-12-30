// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "ccf/ds/x509_time_fmt.h"
#include "ccf/indexing/strategies/seqnos_by_key_bucketed.h"
#include "ccf/indexing/strategies/seqnos_by_key_in_memory.h"
#include "consensus/aft/cft.h"
#include "consensus/aft/test/logging_stub.h"
#include "consensus/test/ledger_stub.h"
#include "crypto/openssl/hash.h"
#include "indexing/enclave_lfs_access.h"
#include "indexing/historical_transaction_fetcher.h"
#include "indexing/test/common.h"
#include "node/share_manager.h"

#include <format>
#include <future>
#include <thread>
#define DOCTEST_CONFIG_IMPLEMENT
#include <doctest/doctest.h>

using IndexA = ccf::indexing::strategies::SeqnosByKey_InMemory<decltype(map_a)>;
using LazyIndexA = ccf::indexing::LazyStrategy<IndexA>;

using IndexB = ccf::indexing::strategies::SeqnosByKey_InMemory<decltype(map_b)>;

constexpr size_t certificate_validity_period_days = 365;
using namespace std::literals;
auto valid_from =
  ccf::ds::to_x509_time_string(std::chrono::system_clock::now() - 24h);
auto valid_to = ccf::crypto::compute_cert_valid_to_string(
  valid_from, certificate_validity_period_days);

class StubCommitPoint : public ccf::AbstractCommitPoint
{
public:
  std::optional<ccf::TxID> committed;
  mutable size_t polls = 0;

  std::optional<ccf::TxID> get_committed_txid() const override
  {
    ++polls;
    return committed;
  }
};

// Inspect the commit point consumed by the real update path, including its
// view.
class ObservedIndexer : public ccf::indexing::Indexer
{
public:
  using Indexer::Indexer;

  ccf::TxID observed_commit() const
  {
    return committed;
  }
};

static std::vector<ActionDesc> create_actions(
  ExpectedSeqNos& seqnos_hello,
  ExpectedSeqNos& seqnos_saluton,
  ExpectedSeqNos& seqnos_1,
  ExpectedSeqNos& seqnos_2)
{
  std::vector<ActionDesc> actions;
  actions.push_back({seqnos_hello, [](size_t i, ccf::kv::Tx& tx) {
                       tx.wo(map_a)->put("hello", "value doesn't matter");
                       return true;
                     }});
  actions.push_back({seqnos_saluton, [](size_t i, ccf::kv::Tx& tx) {
                       if (i % 2 == 0)
                       {
                         tx.wo(map_a)->put("saluton", "value doesn't matter");
                         return true;
                       }
                       return false;
                     }});
  actions.push_back({seqnos_1, [](size_t i, ccf::kv::Tx& tx) {
                       if (i % 3 == 0)
                       {
                         tx.wo(map_b)->put(1, 42);
                         return true;
                       }
                       return false;
                     }});
  actions.push_back({seqnos_2, [](size_t i, ccf::kv::Tx& tx) {
                       if (i % 4 == 0)
                       {
                         tx.wo(map_b)->put(2, 42);
                         return true;
                       }
                       return false;
                     }});
  return actions;
}

template <typename AA>
void run_tests(
  const std::function<void()>& tick_until_caught_up,
  ccf::kv::Store& kv_store,
  ccf::indexing::Indexer& indexer,
  ExpectedSeqNos& seqnos_hello,
  ExpectedSeqNos& seqnos_saluton,
  ExpectedSeqNos& seqnos_1,
  ExpectedSeqNos& seqnos_2,
  const std::shared_ptr<AA> index_a,
  const std::shared_ptr<IndexB> index_b)
{
  REQUIRE(index_a != nullptr);
  REQUIRE(index_b != nullptr);

  if constexpr (std::is_same_v<AA, LazyIndexA>)
  {
    index_a->extend_index_to(kv_store.current_txid());
  }

  tick_until_caught_up();

  {
    REQUIRE(check_seqnos(seqnos_1, index_b->get_all_write_txs(1)));
    REQUIRE(check_seqnos(seqnos_2, index_b->get_all_write_txs(2)));
  }

  {
    INFO("Sub-ranges can be requested");
    const auto current_seqno = kv_store.current_version();
    const auto sub_range_start = current_seqno / 5;
    const auto sub_range_end = current_seqno / 3;
    const auto invalid_seqno_a = current_seqno + 1;
    const auto invalid_seqno_b = current_seqno * 2;

    const auto full_range_hello =
      index_a->get_write_txs_in_range("hello", 0, current_seqno);
    REQUIRE(full_range_hello.has_value());
    REQUIRE(check_seqnos(seqnos_hello, full_range_hello));

    const auto sub_range_saluton = index_a->get_write_txs_in_range(
      "saluton", sub_range_start, sub_range_end);
    REQUIRE(sub_range_saluton.has_value());
    REQUIRE(check_seqnos(seqnos_saluton, sub_range_saluton, false));

    const auto max_seqnos = 3;
    const auto truncated_sub_range_saluton = index_a->get_write_txs_in_range(
      "saluton", sub_range_start, sub_range_end, max_seqnos);
    REQUIRE(truncated_sub_range_saluton.has_value());
    REQUIRE(truncated_sub_range_saluton->size() == max_seqnos);
    REQUIRE(check_seqnos(seqnos_saluton, truncated_sub_range_saluton, false));

    REQUIRE(check_seqnos(
      seqnos_1, index_b->get_write_txs_in_range(1, 0, current_seqno)));

    REQUIRE(check_seqnos(
      seqnos_2,
      index_b->get_write_txs_in_range(2, sub_range_start, sub_range_end),
      false));

    REQUIRE_FALSE(
      index_a->get_write_txs_in_range("hello", 0, invalid_seqno_a).has_value());
    REQUIRE_FALSE(
      index_a
        ->get_write_txs_in_range("unused_key", sub_range_start, invalid_seqno_b)
        .has_value());
    REQUIRE_FALSE(
      index_b->get_write_txs_in_range(1, current_seqno, invalid_seqno_a)
        .has_value());
    REQUIRE_FALSE(
      index_b->get_write_txs_in_range(42, invalid_seqno_a, invalid_seqno_b)
        .has_value());
  }

  {
    INFO("Both indexes continue to be updated with new entries");
    REQUIRE(create_transactions(
      kv_store,
      create_actions(seqnos_hello, seqnos_saluton, seqnos_1, seqnos_2),
      100));

    if constexpr (std::is_same_v<AA, LazyIndexA>)
    {
      index_a->extend_index_to(kv_store.current_txid());
    }

    tick_until_caught_up();

    REQUIRE(check_seqnos(seqnos_hello, index_a->get_all_write_txs("hello")));
    REQUIRE(
      check_seqnos(seqnos_saluton, index_a->get_all_write_txs("saluton")));

    REQUIRE(check_seqnos(seqnos_1, index_b->get_all_write_txs(1)));
    REQUIRE(check_seqnos(seqnos_2, index_b->get_all_write_txs(2)));
  }
}

// Uses stub classes to test just indexing logic in isolation
TEST_CASE(
  "Periodic indexing uses the committed TxID" * doctest::test_suite("indexing"))
{
  ccf::tasks::JobBoard job_board;
  auto fetcher = std::make_shared<TestTransactionFetcher>();
  auto context = std::make_unique<ccf::AbstractNodeContext>();
  auto without_commit_point =
    std::make_shared<ccf::indexing::Indexer>(fetcher, *context);
  REQUIRE_THROWS_WITH(
    without_commit_point->register_periodic_tasks(job_board, 10ms),
    "Periodic indexing requires the CommitPoint subsystem");
  REQUIRE_THROWS_WITH(
    std::make_shared<ccf::indexing::Indexer>(fetcher)->register_periodic_tasks(
      job_board, 10ms),
    "Periodic indexing requires the CommitPoint subsystem");
  auto commit_point = std::make_shared<StubCommitPoint>();
  context->install_subsystem(commit_point);
  auto indexer = std::make_shared<ObservedIndexer>(fetcher, *context);
  indexer->register_periodic_tasks(job_board, 10ms);
  // Registry access is complete at construction; ticks do not need the context.
  context.reset();
  auto strategy = std::make_shared<IndexA>(map_a);
  indexer->install_strategy(strategy);
  const auto run_all = [&]() {
    while (auto task = job_board.get_task())
    {
      task->do_task();
    }
  };

  job_board.tick(9ms);
  run_all();
  REQUIRE(commit_point->polls == 0);
  job_board.tick(1ms);
  run_all();
  REQUIRE(commit_point->polls == 1);
  REQUIRE(fetcher->requested.empty());

  commit_point->committed = ccf::TxID{2, 3};
  job_board.tick(35ms);
  run_all();
  REQUIRE(commit_point->polls == 2);
  REQUIRE(check_seqnos({1, 2, 3}, fetcher->requested));
  REQUIRE(indexer->observed_commit() == ccf::TxID{2, 3});

  commit_point->committed = ccf::TxID{4, 5};
  job_board.tick(10ms);
  run_all();
  REQUIRE(check_seqnos({1, 2, 3, 4, 5}, fetcher->requested));
  REQUIRE(indexer->observed_commit() == ccf::TxID{4, 5});
  const auto before_stop = commit_point->polls;
  job_board.tick(10ms);

  SUBCASE("Board shutdown rejects already runnable updates")
  {
    job_board.shutdown();
  }
  SUBCASE("Destroyed indexer is not retained by the periodic task")
  {
    std::weak_ptr<ccf::indexing::Indexer> weak_indexer = indexer;
    indexer.reset();
    REQUIRE(weak_indexer.expired());
  }

  run_all();
  job_board.tick(100ms);
  run_all();
  REQUIRE(commit_point->polls == before_stop);
}

TEST_CASE(
  "Periodic indexing owns only its commit-point dependency" *
  doctest::test_suite("indexing"))
{
  ccf::tasks::JobBoard board;
  auto fetcher = std::make_shared<TestTransactionFetcher>();
  auto context = std::make_unique<ccf::AbstractNodeContext>();
  auto commit_point = std::make_shared<StubCommitPoint>();
  std::weak_ptr<StubCommitPoint> weak_commit_point = commit_point;
  context->install_subsystem(commit_point);
  auto indexer = std::make_shared<ccf::indexing::Indexer>(fetcher, *context);
  indexer->register_periodic_tasks(board, 10ms);
  commit_point.reset();
  context.reset();
  REQUIRE_FALSE(weak_commit_point.expired());
  indexer.reset();
  REQUIRE(weak_commit_point.expired());
  board.tick(10ms);
  REQUIRE(board.get_task() == nullptr);
}

TEST_CASE("basic indexing" * doctest::test_suite("indexing"))
{
  ccf::kv::Store kv_store;

  auto consensus = std::make_shared<AllCommittableConsensus>();
  kv_store.set_consensus(consensus);

  auto fetcher = std::make_shared<TestTransactionFetcher>();
  ccf::indexing::Indexer indexer(fetcher);

  auto encryptor = std::make_shared<ccf::kv::NullTxEncryptor>();
  kv_store.set_encryptor(encryptor);

  REQUIRE_THROWS(indexer.install_strategy(nullptr));

  auto index_a = std::make_shared<IndexA>(map_a);
  REQUIRE(indexer.install_strategy(index_a));
  REQUIRE_FALSE(indexer.install_strategy(index_a));

  ExpectedSeqNos seqnos_hello, seqnos_saluton, seqnos_1, seqnos_2;
  REQUIRE(create_transactions(
    kv_store,
    create_actions(seqnos_hello, seqnos_saluton, seqnos_1, seqnos_2)));

  auto tick_until_caught_up = [&]() {
    while (indexer.update_strategies(step_time, kv_store.current_txid()) ||
           !fetcher->requested.empty())
    {
      // Do the fetch, simulating an asynchronous fetch by the historical query
      // system
      for (auto seqno : fetcher->requested)
      {
        REQUIRE(consensus->replica.size() >= seqno);
        const auto& entry = std::get<1>(consensus->replica[seqno - 1]);
        fetcher->fetched_stores[seqno] =
          fetcher->deserialise_transaction(seqno, entry->data(), entry->size());
      }
      fetcher->requested.clear();
    }
  };

  tick_until_caught_up();

  {
    INFO("Confirm that pre-existing strategy was populated already");

    REQUIRE(check_seqnos(seqnos_hello, index_a->get_all_write_txs("hello")));
    REQUIRE(
      check_seqnos(seqnos_saluton, index_a->get_all_write_txs("saluton")));
  }

  INFO(
    "Indexes can be installed later, and will be populated after enough "
    "ticks");

  auto index_b = std::make_shared<IndexB>(map_b);
  REQUIRE(indexer.install_strategy(index_b));
  REQUIRE_FALSE(indexer.install_strategy(index_b));

  ccf::TxID current = kv_store.current_txid();
  REQUIRE(index_a->get_indexed_watermark() == current);
  REQUIRE(index_b->get_indexed_watermark() == ccf::TxID());

  tick_until_caught_up();

  REQUIRE(index_a->get_indexed_watermark() == current);
  REQUIRE(index_b->get_indexed_watermark() == current);

  run_tests(
    tick_until_caught_up,
    kv_store,
    indexer,
    seqnos_hello,
    seqnos_saluton,
    seqnos_1,
    seqnos_2,
    index_a,
    index_b);
}

ccf::kv::Version rekey(
  ccf::kv::Store& kv_store,
  const std::shared_ptr<ccf::LedgerSecrets>& ledger_secrets)
{
  ccf::ShareManager share_manager(ledger_secrets);

  auto tx = kv_store.create_tx();
  auto new_ledger_secret = ccf::make_ledger_secret();
  share_manager.issue_recovery_shares(tx, new_ledger_secret);
  REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);

  auto tx_version = tx.commit_version();

  ledger_secrets->set_secret(
    tx_version + 1,
    std::make_shared<ccf::LedgerSecret>(
      std::move(new_ledger_secret->raw_key), tx_version));

  return tx_version;
}

aft::LedgerStubProxy* add_cft_consensus(
  std::shared_ptr<ccf::kv::Store> kv_store,
  std::shared_ptr<ccf::indexing::Indexer> indexer)
{
  using TCft = aft::Aft<aft::LedgerStubProxy>;
  using AllCommittableCftConsensus = AllCommittableWrapper<TCft>;
  const std::string node_id = "Node 0";
  const ccf::consensus::Configuration settings{{"20ms"}, {"100ms"}};
  auto consensus = std::make_shared<AllCommittableCftConsensus>(
    settings,
    std::make_unique<aft::Adaptor<ccf::kv::Store>>(kv_store),
    std::make_unique<aft::LedgerStubProxy>(node_id),
    std::make_shared<aft::ChannelStubProxy>(),
    std::make_shared<aft::State>(node_id),
    nullptr);

  aft::Configuration::Nodes initial_config;
  initial_config[node_id] = {};
  consensus->add_configuration(0, initial_config);

  consensus->force_become_primary();

  kv_store->set_consensus(consensus);

  return consensus->ledger.get();
}

// Uses the real classes, to test their interaction with indexing
TEST_CASE_TEMPLATE(
  "integrated indexing" * doctest::test_suite("indexing"),
  AA,
  IndexA,
  LazyIndexA)
{
  auto kv_store_p = std::make_shared<ccf::kv::Store>();
  auto& kv_store = *kv_store_p;

  auto ledger_secrets = std::make_shared<ccf::LedgerSecrets>();
  kv_store.set_encryptor(std::make_shared<ccf::NodeEncryptor>(ledger_secrets));

  auto stub_writer = std::make_shared<consensus::test::StubLedgerReader>();
  auto cache = std::make_shared<ccf::historical::StateCacheImpl>(
    kv_store, ledger_secrets, stub_writer);

  auto fetcher =
    std::make_shared<ccf::indexing::HistoricalTransactionFetcher>(cache);
  auto indexer_p = std::make_shared<ccf::indexing::Indexer>(fetcher);
  auto& indexer = *indexer_p;

  auto index_a = std::make_shared<AA>(map_a);
  REQUIRE(indexer.install_strategy(index_a));

  auto ledger = add_cft_consensus(kv_store_p, indexer_p);

  ledger_secrets->init();
  {
    INFO("Store one recovery member");
    // This is necessary to rekey the ledger and issue recovery shares for the
    // new ledger secret
    auto tx = kv_store.create_tx();
    auto config = tx.rw<ccf::Configuration>(ccf::Tables::CONFIGURATION);
    constexpr size_t recovery_threshold = 1;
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

  ExpectedSeqNos seqnos_hello, seqnos_saluton, seqnos_1, seqnos_2;
  auto actions =
    create_actions(seqnos_hello, seqnos_saluton, seqnos_1, seqnos_2);
  for (size_t i = 0; i < 3; ++i)
  {
    REQUIRE(create_transactions(kv_store, actions, 10));
    rekey(kv_store, ledger_secrets);
  }

  REQUIRE(create_transactions(kv_store, actions));

  size_t handled_writes = 0;
  const auto& writes = stub_writer->writes;

  auto tick_until_caught_up = [&]() {
    size_t loops = 0;
    while (indexer.update_strategies(step_time, kv_store.current_txid()) ||
           handled_writes < writes.size())
    {
      cache->tick(ccf::historical::slow_fetch_threshold / 2);

      // Do the fetch, simulating an asynchronous fetch by the historical
      // query system
      for (auto it = writes.begin() + handled_writes; it != writes.end(); ++it)
      {
        const auto& write = *it;

        std::vector<uint8_t> combined;
        for (auto seqno = write.from; seqno <= write.to; ++seqno)
        {
          const auto entry = ledger->get_raw_entry_by_idx(seqno);
          REQUIRE(entry.has_value());
          combined.insert(combined.end(), entry->begin(), entry->end());
        }
        write.callback(
          {write.from,
           write.to,
           consensus::LedgerRangeStatus::Found,
           std::move(combined)});
      }

      handled_writes = writes.end() - writes.begin();

      if (loops++ > 100)
      {
        throw std::logic_error("Looks like a permanent loop");
      }
    }
  };

  tick_until_caught_up();

  if constexpr (std::is_same_v<AA, LazyIndexA>)
  {
    INFO("Lazy indexes require an additional prod to be populated");

    REQUIRE(index_a->get_all_write_txs("hello")->empty());
    REQUIRE(index_a->get_all_write_txs("saluton")->empty());

    index_a->extend_index_to(kv_store.current_txid());
    tick_until_caught_up();

    REQUIRE_FALSE(index_a->get_all_write_txs("hello")->empty());
    REQUIRE_FALSE(index_a->get_all_write_txs("saluton")->empty());
  }

  {
    INFO("Confirm that pre-existing strategy was populated already");

    REQUIRE(check_seqnos(seqnos_hello, index_a->get_all_write_txs("hello")));
    REQUIRE(
      check_seqnos(seqnos_saluton, index_a->get_all_write_txs("saluton")));
  }

  INFO(
    "Indexes can be installed later, and will be populated after enough "
    "ticks");

  auto index_b = std::make_shared<IndexB>(map_b);
  REQUIRE(indexer.install_strategy(index_b));

  run_tests(
    tick_until_caught_up,
    kv_store,
    indexer,
    seqnos_hello,
    seqnos_saluton,
    seqnos_1,
    seqnos_2,
    index_a,
    index_b);
}

using namespace std::chrono_literals;
// Generous bound: under Debug + _GLIBCXX_DEBUG this test can be ~10x slower
// than Release. The watchdog only exists to catch true deadlocks.
const auto max_multithread_run_time = 1500s;

// _GLIBCXX_DEBUG makes container ops on the indexing/cache pipeline so slow
// that the indexer cannot catch up to the writer in a reasonable time. The
// test exercises the same code paths with fewer iterations.
#ifdef _GLIBCXX_DEBUG
constexpr size_t multithread_tx_count = 100;
#else
constexpr size_t multithread_tx_count = 1'000;
#endif

// Readers pause between polls rather than spinning. std::mutex is not fair, so
// readers which immediately re-take a strategy's lock starve the indexing
// thread, most severely on many-core machines and under TSAN.
const auto reader_poll_interval = 1ms;

namespace
{
  // Do the fetch for each ledger request written since handled_writes,
  // simulating an asynchronous fetch by the historical query system
  void serve_ledger_requests(
    const std::vector<consensus::test::StubLedgerReader::Request>& writes,
    size_t& handled_writes,
    aft::LedgerStubProxy& ledger)
  {
    for (auto it = writes.begin() + handled_writes; it != writes.end(); ++it)
    {
      const auto& write = *it;

      std::vector<uint8_t> combined;
      for (auto seqno = write.from; seqno <= write.to; ++seqno)
      {
        auto entry = ledger.get_raw_entry_by_idx(seqno);
        if (!entry.has_value())
        {
          // Possible that this operation beat consensus to the ledger, so
          // pause and retry
          std::this_thread::sleep_for(std::chrono::milliseconds(50));
          entry = ledger.get_raw_entry_by_idx(seqno);
        }
        REQUIRE(entry.has_value());
        combined.insert(combined.end(), entry->begin(), entry->end());
      }
      write.callback(
        {write.from,
         write.to,
         consensus::LedgerRangeStatus::Found,
         std::move(combined)});
    }

    handled_writes = writes.end() - writes.begin();
  }
}

// Uses the real classes, and access + update them concurrently
TEST_CASE(
  "multi-threaded indexing - in memory" * doctest::test_suite("indexing"))
{
  auto kv_store_p = std::make_shared<ccf::kv::Store>();
  auto& kv_store = *kv_store_p;

  auto ledger_secrets = std::make_shared<ccf::LedgerSecrets>();
  kv_store.set_encryptor(std::make_shared<ccf::NodeEncryptor>(ledger_secrets));

  auto stub_writer = std::make_shared<consensus::test::StubLedgerReader>();
  auto cache = std::make_shared<ccf::historical::StateCacheImpl>(
    kv_store, ledger_secrets, stub_writer);

  auto fetcher =
    std::make_shared<ccf::indexing::HistoricalTransactionFetcher>(cache);
  auto indexer_p = std::make_shared<ccf::indexing::Indexer>(fetcher);
  auto& indexer = *indexer_p;

  auto index_a = std::make_shared<IndexA>(map_a);
  REQUIRE(indexer.install_strategy(index_a));

  auto index_b = std::make_shared<IndexB>(map_b);
  REQUIRE(indexer.install_strategy(index_b));

  auto ledger = add_cft_consensus(kv_store_p, indexer_p);

  ledger_secrets->init();
  {
    INFO("Store one recovery member");
    // This is necessary to rekey the ledger and issue recovery shares for the
    // new ledger secret
    auto tx = kv_store.create_tx();
    auto config = tx.rw<ccf::Configuration>(ccf::Tables::CONFIGURATION);
    constexpr size_t recovery_threshold = 1;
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

  std::atomic<bool> finished = false;
  std::atomic<size_t> writes_to_hello = 0;
  std::atomic<size_t> writes_to_saluton = 0;
  std::atomic<size_t> writes_to_42 = 0;

  auto tx_advancer = [&]() {
    size_t i = 0;
    while (i < multithread_tx_count)
    {
      auto tx = kv_store.create_tx();
      tx.wo(map_a)->put(std::format("hello"), std::format("Value {}", i));
      ++writes_to_hello;
      if (i % 2 == 0)
      {
        ++writes_to_saluton;
        tx.wo(map_a)->put(std::format("saluton"), std::format("Value2 {}", i));
      }
      if (i % 3 == 0)
      {
        ++writes_to_42;
        tx.wo(map_b)->put(42, i);
      }

      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
      ++i;
      std::this_thread::yield();
    }
    finished = true;
  };

  size_t handled_writes = 0;
  const auto& writes = stub_writer->writes;

  auto fetch_index_a = [&]() {
    while (true)
    {
      const auto hello = index_a->get_all_write_txs("hello");
      const auto saluton = index_a->get_all_write_txs("saluton");

      if (
        finished && hello.has_value() && hello->size() == writes_to_hello &&
        saluton.has_value() && saluton->size() == writes_to_saluton)
      {
        break;
      }
      std::this_thread::sleep_for(reader_poll_interval);
    }
  };

  auto fetch_index_b = [&]() {
    while (true)
    {
      const auto forty_two = index_b->get_all_write_txs(42);

      if (
        finished && forty_two.has_value() && forty_two->size() == writes_to_42)
      {
        break;
      }
      std::this_thread::sleep_for(reader_poll_interval);
    }
  };

  std::atomic<bool> work_done = false;

  std::thread index_ticker([&]() {
    while (!work_done)
    {
      size_t post_work_done_loops = 0;
      while (indexer.update_strategies(step_time, kv_store.current_txid()) ||
             handled_writes < writes.size())
      {
        cache->tick(ccf::historical::slow_fetch_threshold / 2);

        serve_ledger_requests(writes, handled_writes, *ledger);

        if (work_done)
        {
          if (post_work_done_loops++ > 100)
          {
            throw std::logic_error("Looks like a permanent loop");
          }
        }
        std::this_thread::yield();
      }
    }
  });

  std::vector<std::thread> threads;
  threads.emplace_back(tx_advancer);
  threads.emplace_back(fetch_index_a);
  threads.emplace_back(fetch_index_a);
  threads.emplace_back(fetch_index_a);
  threads.emplace_back(fetch_index_b);
  threads.emplace_back(fetch_index_b);

  std::thread watchdog([&]() {
    using Clock = std::chrono::system_clock;
    const auto start_time = Clock::now();

    while (!work_done)
    {
      const auto now = Clock::now();
      REQUIRE(now - start_time < max_multithread_run_time);
      std::this_thread::sleep_for(50ms);
    }
  });

  for (auto& thread : threads)
  {
    thread.join();
  }

  work_done = true;
  index_ticker.join();
  watchdog.join();
}

class MockTransactionFetcher : public ccf::indexing::TransactionFetcher
{
  std::shared_ptr<ccf::kv::AbstractTxEncryptor> encryptor;

public:
  aft::LedgerStubProxy* ledger;

  MockTransactionFetcher(
    const std::shared_ptr<ccf::kv::AbstractTxEncryptor>& e) :
    encryptor(e)
  {}

  ccf::kv::ReadOnlyStorePtr deserialise_transaction(
    ccf::SeqNo seqno, const uint8_t* data, size_t size) override
  {
    auto store = std::make_shared<ccf::kv::Store>(
      true /* Make use of historical secrets */);

    store->set_encryptor(encryptor);

    bool public_only = false;
    auto exec = store->deserialize({data, data + size}, public_only);
    if (exec == nullptr)
    {
      return nullptr;
    }

    auto result = exec->apply();
    if (result == ccf::kv::ApplyResult::FAIL)
    {
      return nullptr;
    }

    return store;
  }

  std::vector<ccf::kv::ReadOnlyStorePtr> fetch_transactions(
    const ccf::SeqNoCollection& seqnos) override
  {
    std::vector<ccf::kv::ReadOnlyStorePtr> ret;

    for (const auto& seqno : seqnos)
    {
      const auto entry = ledger->get_raw_entry_by_idx(seqno);
      if (!entry.has_value())
      {
        return {};
      }

      ret.push_back(
        deserialise_transaction(seqno, entry->data(), entry->size()));
    }

    return ret;
  }
};

using BucketedIndex =
  ccf::indexing::strategies::SeqnosByKey_Bucketed<decltype(map_a)>;

class ObservedBucketedIndex : public BucketedIndex
{
public:
  using BucketedIndex::BucketedIndex;
  using BucketedIndex::describe;
  std::function<void()> after_visit;

protected:
  void visit_entry(
    const ccf::TxID& tx_id,
    const ccf::ByteVector& k,
    const ccf::ByteVector& v) override
  {
    BucketedIndex::visit_entry(tx_id, k, v);
    if (after_visit)
    {
      after_visit();
    }
  }
};

class ObservedTransactionFetcher : public TestTransactionFetcher
{
public:
  std::function<void()> on_fetch;

  std::vector<ccf::kv::ReadOnlyStorePtr> fetch_transactions(
    const ccf::SeqNoCollection& seqnos) override
  {
    if (on_fetch)
    {
      on_fetch();
    }
    return TestTransactionFetcher::fetch_transactions(seqnos);
  }
};

class TestLFSAccess : public ccf::indexing::AbstractLFSAccess
{
public:
  std::map<ccf::indexing::LFSKey, ccf::indexing::LFSContents> files;
  ccf::indexing::FetchResultPtr last_fetch;

  void store(
    const ccf::indexing::LFSKey& key,
    ccf::indexing::LFSContents&& contents) override
  {
    files[key] = std::move(contents);
  }

  ccf::indexing::FetchResultPtr fetch(const ccf::indexing::LFSKey& key) override
  {
    last_fetch = std::make_shared<ccf::indexing::FetchResult>();
    last_fetch->key = key;
    last_fetch->fetch_result =
      ccf::indexing::FetchResult::FetchResultType::Fetching;
    return last_fetch;
  }

  void complete_fetch()
  {
    const auto it = files.find(last_fetch->key);
    if (it == files.end())
    {
      last_fetch->fetch_result =
        ccf::indexing::FetchResult::FetchResultType::NotFound;
    }
    else
    {
      last_fetch->contents = it->second;
      last_fetch->fetch_result =
        ccf::indexing::FetchResult::FetchResultType::Loaded;
    }
  }
};

template <typename Strategy>
void test_bucketed_rebuild(ccf::indexing::FetchResult::FetchResultType failure)
{
  using FetchState = ccf::indexing::FetchResult::FetchResultType;
  auto lfs = std::make_shared<TestLFSAccess>();
  ccf::AbstractNodeContext context;
  context.install_subsystem(lfs);
  auto strategy = std::make_shared<Strategy>(map_a, context, 2, 4);
  auto fetcher = std::make_shared<ObservedTransactionFetcher>();
  ccf::indexing::Indexer indexer(fetcher);
  REQUIRE(indexer.install_strategy(strategy));

  ccf::kv::Store store;
  store.set_encryptor(fetcher->encryptor);
  auto consensus = std::make_shared<AllCommittableConsensus>();
  store.set_consensus(consensus);
  ExpectedSeqNos expected;
  REQUIRE(create_transactions(
    store,
    {{expected,
      [](size_t, ccf::kv::Tx& tx) {
        tx.wo(map_a)->put("hello", "value");
        return true;
      }}},
    3));

  const auto supply = [&](ccf::SeqNo seqno) {
    const auto& entry = std::get<1>(consensus->replica[seqno - 1]);
    fetcher->fetched_stores[seqno] =
      fetcher->deserialise_transaction(seqno, entry->data(), entry->size());
  };
  const auto extend = [&](ccf::SeqNo seqno) {
    if constexpr (std::is_same_v<
                    Strategy,
                    ccf::indexing::LazyStrategy<ObservedBucketedIndex>>)
    {
      strategy->extend_index_to({store.current_txid().view, seqno});
    }
  };

  extend(2);
  supply(1);
  supply(2);
  const ccf::TxID initial{store.current_txid().view, 2};
  REQUIRE(indexer.update_strategies(step_time, initial));
  REQUIRE(strategy->get_indexed_watermark() == initial);
  REQUIRE(check_seqnos({2}, strategy->get_write_txs_in_range("hello", 2, 2)));
  REQUIRE_FALSE(strategy->get_write_txs_in_range("hello", 2, 3).has_value());
  REQUIRE(strategy->get_indexed_watermark() == initial);
  REQUIRE_FALSE(strategy->get_write_txs_in_range("hello", 1, 1).has_value());
  REQUIRE(lfs->last_fetch != nullptr);
  REQUIRE(lfs->last_fetch->contents.empty());

  const auto fail_query = [&]() {
    // Run a query on another thread while the serialized indexing update is
    // between its tick and watermark publication.
    struct Observations
    {
      bool failed_range_available;
      ccf::TxID watermark;
      bool cached_range_available;
      bool absent_key_available;
      bool zero_range_available;
    };
    auto query = std::async(std::launch::async, [&]() {
      return Observations{
        strategy->get_write_txs_in_range("hello", 1, 1).has_value(),
        strategy->get_indexed_watermark(),
        strategy->get_write_txs_in_range("hello", 2, 2).has_value(),
        strategy->get_write_txs_in_range("absent", 1, 1).has_value(),
        strategy->get_write_txs_in_range("absent", 0, 0).has_value()};
    });
    const auto observed = query.get();
    CHECK_FALSE(observed.failed_range_available);
    CHECK(observed.watermark == initial);
    CHECK_FALSE(observed.cached_range_available);
    CHECK_FALSE(observed.absent_key_available);
    CHECK_FALSE(observed.zero_range_available);
  };

  extend(3);
  supply(3);
  switch (failure)
  {
    case FetchState::NotFound:
    {
      lfs->files.erase(lfs->last_fetch->key);
      lfs->complete_fetch();
      break;
    }
    case FetchState::Loaded:
    {
      lfs->files.at(lfs->last_fetch->key).clear();
      lfs->complete_fetch();
      break;
    }
    case FetchState::Corrupt:
    {
      lfs->last_fetch->fetch_result = FetchState::Corrupt;
      break;
    }
    case FetchState::Fetching:
    {
      FAIL("A completed failed fetch is required");
    }
  }
  REQUIRE(lfs->last_fetch->fetch_result == failure);
  SUBCASE("Failure between final visit and watermark publication")
  {
    strategy->after_visit = fail_query;
  }
  SUBCASE("Failure after tick before fetched batch delivery")
  {
    fetcher->on_fetch = fail_query;
  }
  REQUIRE(indexer.update_strategies(step_time, store.current_txid()));
  strategy->after_visit = nullptr;
  fetcher->on_fetch = nullptr;

  REQUIRE(strategy->get_indexed_watermark() == store.current_txid());
  REQUIRE_FALSE(strategy->get_write_txs_in_range("hello", 2, 3).has_value());
  REQUIRE_FALSE(strategy->get_write_txs_in_range("absent", 1, 1).has_value());
  REQUIRE_FALSE(strategy->get_write_txs_in_range("absent", 0, 0).has_value());

  // Even a lazy strategy which has reached its limit must process the reset.
  REQUIRE(indexer.update_strategies(step_time, store.current_txid()));
  REQUIRE(strategy->get_indexed_watermark() == ccf::TxID{});
  REQUIRE(strategy->next_requested() == 1);
  REQUIRE(strategy->describe()["current_results_size"] == 0);
  REQUIRE(strategy->describe()["old_results_current_size"] == 0);
  REQUIRE_FALSE(strategy->get_write_txs_in_range("hello", 1, 3).has_value());

  supply(1);
  supply(2);
  supply(3);
  REQUIRE(indexer.update_strategies(step_time, store.current_txid()));
  REQUIRE_FALSE(indexer.update_strategies(step_time, store.current_txid()));
  REQUIRE(strategy->get_indexed_watermark() == store.current_txid());
  REQUIRE_FALSE(strategy->get_write_txs_in_range("hello", 1, 3).has_value());
  REQUIRE(lfs->last_fetch->fetch_result == FetchState::Fetching);
  REQUIRE(lfs->last_fetch->contents.empty());
  lfs->complete_fetch();
  REQUIRE(lfs->last_fetch->fetch_result == FetchState::Loaded);
  REQUIRE(
    check_seqnos(expected, strategy->get_write_txs_in_range("hello", 1, 3)));
  REQUIRE(check_seqnos({}, strategy->get_write_txs_in_range("absent", 1, 3)));
}

TEST_CASE_TEMPLATE(
  "Bucketed rebuild is deferred to the indexing tick",
  Strategy,
  ObservedBucketedIndex,
  ccf::indexing::LazyStrategy<ObservedBucketedIndex>)
{
  using FetchState = ccf::indexing::FetchResult::FetchResultType;
  SUBCASE("Missing file")
  {
    test_bucketed_rebuild<Strategy>(FetchState::NotFound);
  }
  SUBCASE("Corrupt file")
  {
    test_bucketed_rebuild<Strategy>(FetchState::Corrupt);
  }
  SUBCASE("Malformed loaded file")
  {
    test_bucketed_rebuild<Strategy>(FetchState::Loaded);
  }
}

TEST_CASE(
  "multi-threaded indexing - bucketed" * doctest::test_suite("indexing"))
{
  const auto seed = time(NULL);
  INFO("Using seed: ", seed);
  srand(seed);

  auto kv_store_p = std::make_shared<ccf::kv::Store>();
  auto& kv_store = *kv_store_p;

  auto ledger_secrets = std::make_shared<ccf::LedgerSecrets>();
  auto encryptor = std::make_shared<ccf::NodeEncryptor>(ledger_secrets);
  kv_store.set_encryptor(encryptor);

  auto stub_writer = std::make_shared<consensus::test::StubLedgerReader>();
  auto cache = std::make_shared<ccf::historical::StateCacheImpl>(
    kv_store, ledger_secrets, stub_writer);

  auto fetcher = std::make_shared<MockTransactionFetcher>(encryptor);
  auto indexer_p = std::make_shared<ccf::indexing::Indexer>(fetcher);
  auto& indexer = *indexer_p;

  ccf::tasks::JobBoard board;

  auto lfs_access = std::make_shared<ccf::indexing::EnclaveLFSAccess>(board);

  ccf::AbstractNodeContext node_context;
  node_context.install_subsystem(lfs_access);

  using IndexA_Bucketed =
    ccf::indexing::strategies::SeqnosByKey_Bucketed<decltype(map_a)>;
  auto index_a = std::make_shared<IndexA_Bucketed>(map_a, node_context, 100, 5);
  REQUIRE(indexer.install_strategy(index_a));

  auto index_b = std::make_shared<IndexB>(map_b);
  REQUIRE(indexer.install_strategy(index_b));

  auto ledger = add_cft_consensus(kv_store_p, indexer_p);
  fetcher->ledger = ledger;

  ledger_secrets->init();
  {
    INFO("Store one recovery member");
    // This is necessary to rekey the ledger and issue recovery shares for the
    // new ledger secret
    auto tx = kv_store.create_tx();
    auto config = tx.rw<ccf::Configuration>(ccf::Tables::CONFIGURATION);
    constexpr size_t recovery_threshold = 1;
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

  std::atomic<bool> all_submitted = false;
  std::atomic<size_t> writes_to_hello = 0;
  std::atomic<size_t> writes_to_saluton = 0;
  std::atomic<size_t> writes_to_42 = 0;

  auto tx_advancer = [&]() {
    size_t i = 0;
    constexpr auto tx_count =
#ifndef NDEBUG
      1'000;
#else
      100;
#endif

    while (i < tx_count)
    {
      auto tx = kv_store.create_tx();
      tx.wo(map_a)->put(std::format("hello"), std::format("Value {}", i));
      ++writes_to_hello;
      if (i % 2 == 0)
      {
        ++writes_to_saluton;
        tx.wo(map_a)->put(std::format("saluton"), std::format("Value2 {}", i));
      }
      if (i % 3 == 0)
      {
        ++writes_to_42;
        tx.wo(map_b)->put(42, i);
      }

      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
      ++i;
      std::this_thread::yield();
    }
    all_submitted = true;
  };

  auto get_all =
    [&](const std::string& key) -> std::optional<ccf::SeqNoCollection> {
    const auto max_range = index_a->max_requestable_range();
    auto range_start = 0;

    ccf::SeqNoCollection all_results;

    while (true)
    {
      const auto end_seqno = kv_store.current_txid().seqno;
      const auto range_end = std::min(end_seqno, range_start + max_range);

      auto results =
        index_a->get_write_txs_in_range(key, range_start, range_end);

      while (!results.has_value())
      {
        // May be contesting for limited cached buckets with other users of this
        // index (no handle for unique claims). Uniform random sleep to avoid
        // deadlock.
        const auto sleep_time = std::chrono::milliseconds(rand() % 100);
        std::this_thread::sleep_for(sleep_time);

        results = index_a->get_write_txs_in_range(key, range_start, range_end);
      }

      for (auto seqno : *results)
      {
        all_results.insert(seqno);
      }

      if (range_end == end_seqno)
      {
        return all_results;
      }
      else
      {
        range_start = range_end + 1;
      }
    }
  };

  auto fetch_index_a = [&]() {
    while (true)
    {
      const auto hello = get_all("hello");
      const auto saluton = get_all("saluton");

      if (
        all_submitted && hello.has_value() &&
        hello->size() == writes_to_hello && saluton.has_value() &&
        saluton->size() == writes_to_saluton)
      {
        break;
      }

      std::this_thread::sleep_for(reader_poll_interval);
    }
  };

  auto fetch_index_b = [&]() {
    while (true)
    {
      const auto forty_two = index_b->get_all_write_txs(42);

      if (
        all_submitted && forty_two.has_value() &&
        forty_two->size() == writes_to_42)
      {
        break;
      }

      std::this_thread::sleep_for(reader_poll_interval);
    }
  };

  std::vector<std::thread> threads;
  threads.emplace_back(tx_advancer);
  threads.emplace_back(fetch_index_a);
  threads.emplace_back(fetch_index_a);
  threads.emplace_back(fetch_index_a);
  threads.emplace_back(fetch_index_b);
  threads.emplace_back(fetch_index_b);

  std::atomic<bool> work_done = false;

  std::thread lfs_flusher([&]() {
    while (!work_done)
    {
      while (auto task = board.get_task())
      {
        task->do_task();
      }
      std::this_thread::yield();
    }
  });

  std::thread index_ticker([&]() {
    while (!work_done)
    {
      while (indexer.update_strategies(step_time, kv_store.current_txid()))
      {
        std::this_thread::yield();
      }
    }
  });

  std::thread watchdog([&]() {
    using Clock = std::chrono::system_clock;
    const auto start_time = Clock::now();

    while (!work_done)
    {
      const auto now = Clock::now();
      REQUIRE(now - start_time < max_multithread_run_time);
      std::this_thread::sleep_for(50ms);
    }
  });

  for (auto& thread : threads)
  {
    thread.join();
  }

  work_done = true;
  lfs_flusher.join();
  index_ticker.join();
  watchdog.join();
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