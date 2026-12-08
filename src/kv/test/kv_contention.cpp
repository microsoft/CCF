// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#include "crypto/openssl/hash.h"
#include "ds/internal_logger.h"
#include "kv/compacted_version_conflict.h"
#include "kv/kv_serialiser.h"
#include "kv/null_encryptor.h"
#include "kv/test/kv_test_store.h"
#include "kv/test/stub_consensus.h"
#include "service/tables/signatures.h"

#include <atomic>
#include <chrono>
#include <format>
#define DOCTEST_CONFIG_NO_SHORT_MACRO_NAMES

#include <doctest/doctest.h>
#include <string>
#include <thread>
#include <vector>

class SlowStubConsensus : public ccf::kv::test::StubConsensus
{
public:
  using ccf::kv::test::StubConsensus::StubConsensus;

  bool replicate(const ccf::kv::BatchVector& entries, ccf::View view) override
  {
    if (rand() % 2 == 0)
    {
      const auto delay = rand() % 5;
      std::this_thread::sleep_for(std::chrono::milliseconds(delay));
    }

    return ccf::kv::test::StubConsensus::replicate(entries, view);
  }
};

DOCTEST_TEST_CASE("Concurrent kv access" * doctest::test_suite("concurrency"))
{
  ccf::logger::config::level() = ccf::LoggerLevel::INFO;

  // Multiple threads write random entries into random tables, and attempt to
  // commit them. A single thread continually compacts the kv to the latest
  // entry. The goal is for these commits and compactions to avoid deadlock

  using MapType = ccf::kv::Map<size_t, size_t>;
  using BackendStore = ccf::kv::test::TestStoreBase;
  constexpr size_t max_k = 32;

  constexpr size_t thread_count = 16;
  std::thread tx_threads[thread_count] = {};

  constexpr size_t tx_count = 10;
  constexpr size_t tx_size = 100;

  struct ThreadArgs
  {
    std::vector<MapType> maps;
    BackendStore* kv_store;
    std::atomic<size_t>* counter;
  };

  ThreadArgs args[thread_count] = {};

  const auto seed = time(NULL);
  DOCTEST_INFO("Using seed: ", seed);
  srand(seed);

  constexpr size_t map_count = 8;
  for (size_t i = 0u; i < map_count; ++i)
  {
    const auto name = std::format("public:{}", i);
    MapType map(name);

    // Every thread gets the first map, and a random half of the others
    for (size_t j = 0u; j < thread_count; ++j)
    {
      if (i == 0u || rand() % 2)
      {
        args[j].maps.push_back(map);
      }
    }
  }

  auto thread_fn = [](void* a) {
    auto args = static_cast<ThreadArgs*>(a);

    for (size_t i = 0u; i < tx_count; ++i)
    {
      // Generate a set of random reads and writes across our maps
      std::vector<std::tuple<size_t, size_t, size_t, size_t>> writes;
      for (size_t j = 0u; j < tx_size; ++j)
      {
        writes.push_back(
          {rand() % args->maps.size(),
           rand() % max_k,
           rand() % args->maps.size(),
           rand() % max_k});
      }

      // Keep trying until you're able to commit it
      while (true)
      {
        try
        {
          // Start a transaction over selected maps
          auto tx = args->kv_store->create_tx();

          std::vector<decltype(tx.rw(args->maps.front()))> handles;
          for (const auto& map : args->maps)
          {
            handles.push_back(tx.rw(map));
          }

          for (const auto& [from_map, from_k, to_map, to_k] : writes)
          {
            auto from_handle = handles[from_map];
            const auto v = from_handle->get(from_k).value_or(from_k);

            auto to_handle = handles[to_map];
            to_handle->put(to_k, v);
          }

          // Yield now, to increase the chance of conflicts
          std::this_thread::yield();

          // Try to commit
          const auto result = tx.commit();
          if (result == ccf::kv::CommitResult::SUCCESS)
          {
            break;
          }
        }
        catch (const ccf::kv::CompactedVersionConflict& e)
        {
          // Retry on conflict
          continue;
        }
      }
    }

    // Notify that this thread has finished
    --*args->counter;
  };

  // Start a thread which continually compacts at the latest version, until all
  // tx_threads have finished
  std::thread compact_thread;

  enum CompacterState
  {
    NotStarted,
    Running,
    Done
  };

  struct CompactArgs
  {
    BackendStore* kv_store;
    std::atomic<size_t>* tx_counter;
    std::atomic<CompacterState>* compact_state;
  };

  static constexpr auto iterations = 20;
  for (auto i = 0; i < iterations; ++i)
  {
    BackendStore kv_store;
    auto consensus = std::make_shared<SlowStubConsensus>();
    kv_store.set_consensus(consensus);
    auto encryptor = std::make_shared<ccf::kv::NullTxEncryptor>();
    kv_store.set_encryptor(encryptor);

    // Keep atomic count of running threads
    std::atomic<size_t> active_tx_threads(thread_count);

    // Start compact thread
    std::atomic<CompacterState> compact_state(NotStarted);
    CompactArgs ca{&kv_store, &active_tx_threads, &compact_state};
    {
      compact_thread = std::thread(
        [](void* a) {
          auto ca = static_cast<CompactArgs*>(a);
          auto& store = *ca->kv_store;

          ca->compact_state->store(Running);

          while (ca->tx_counter->load() > 0)
          {
            store.compact(store.current_version());
          }

          // Ensure store is compacted one last time _after_ all threads have
          // finished
          store.compact(store.current_version());

          ca->compact_state->store(Done);
        },
        &ca);
    }

    const auto initial_version = kv_store.compacted_version();

    // Start tx threads
    for (size_t t = 0u; t < thread_count; ++t)
    {
      args[t].kv_store = &kv_store;
      args[t].counter = &active_tx_threads;

      tx_threads[t] = std::thread(thread_fn, &args[t]);
    }

    // Wait for the compact thread to start
    while (compact_state.load() == NotStarted)
    {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    // Wait for the compact thread to finish, with an overall timeout to detect
    // deadlock
    using Clock = std::chrono::system_clock;
    const auto start = Clock::now();
    const auto timeout = std::chrono::seconds(30);
    while (compact_state.load() == Running)
    {
      const auto elapsed = Clock::now() - start;
      DOCTEST_REQUIRE(elapsed < timeout);
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    DOCTEST_REQUIRE(compact_state.load() == Done);

    // Sanity check that all transactions were compacted
    const auto now_compacted = kv_store.compacted_version();
    DOCTEST_REQUIRE(now_compacted > initial_version);
    const auto expected = initial_version + (tx_count * thread_count);
    DOCTEST_REQUIRE(now_compacted == expected);

    // Check that all transactions were passed through to consensus
    DOCTEST_REQUIRE(consensus->number_of_replicas() == expected);

    // Wait for tx threads to complete
    for (size_t t = 0u; t < thread_count; ++t)
    {
      tx_threads[t].join();
    }

    // Wait for compact thread to complete
    {
      compact_thread.join();
    }
  }
}

DOCTEST_TEST_CASE(
  "get_version_of_previous_write ordering" * doctest::test_suite("concurrency"))
{
  ccf::logger::config::level() = ccf::LoggerLevel::INFO;

  // Many threads attempt to produce a chain of transactions pointing at the
  // previous write to a single key, at that key.
  ccf::kv::test::TestStoreBase kv_store;
  auto encryptor = std::make_shared<ccf::kv::NullTxEncryptor>();
  kv_store.set_encryptor(encryptor);
  constexpr auto store_commit_term = 2;
  kv_store.initialise_term(store_commit_term);

  using MapType = ccf::kv::Map<size_t, nlohmann::json>;
  MapType map("public:foo");

  constexpr size_t k = 42;

  std::atomic<size_t> conflict_count = 0;
  std::atomic<bool> stop = false;

  auto point_at_previous_write = [&]() {
    auto sleep_time = std::chrono::microseconds(5);
    while (true)
    {
      auto tx = kv_store.create_tx();
      auto h = tx.rw(map);

      auto ver = h->get_version_of_previous_write(k);

      std::string message;
      if (ver.has_value())
      {
        message = std::format("Key {} was previously modified at {}", k, *ver);
      }
      else
      {
        message = std::format("Key {} has never been written to before", k);
      }

      auto j = nlohmann::json::object();
      j["version"] = ver;
      j["message"] = message;
      h->put(k, j);

      const auto result = tx.commit();
      if (result == ccf::kv::CommitResult::SUCCESS)
      {
        // Succeeded
        break;
      }

      DOCTEST_REQUIRE(result == ccf::kv::CommitResult::FAIL_CONFLICT);
      ++conflict_count;

      // Sleep before retrying
      std::this_thread::sleep_for(sleep_time);

      // Increase sleep time next iteration
      const auto factor = 1.0f + ((float)rand() / (float)RAND_MAX);
      sleep_time =
        std::chrono::microseconds((size_t)(sleep_time.count() * factor));
    }
  };

  constexpr auto num_threads = 64;
  std::vector<std::thread> threads;
  std::atomic<size_t> ready_count = 0;
  std::atomic<bool> start = false;

  for (size_t i = 0; i < num_threads; ++i)
  {
    threads.emplace_back([&]() {
      ++ready_count;
      while (!start.load())
      {
        std::this_thread::yield();
      }

      while (!stop.load())
      {
        point_at_previous_write();
      }
    });
  }

  // Wait until all worker threads are ready, so contention begins together
  while (ready_count.load() < num_threads)
  {
    std::this_thread::yield();
  }
  start.store(true);

  // Wait until at least one conflict has been observed, or a deadline is
  // reached, then signal all workers to stop
  using Clock = std::chrono::steady_clock;
  const auto deadline = Clock::now() + std::chrono::seconds(5);
  bool conflict_seen_before_deadline = false;
  while (Clock::now() < deadline)
  {
    if (conflict_count.load() > 0)
    {
      conflict_seen_before_deadline = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }

  stop.store(true);

  for (auto& thread : threads)
  {
    thread.join();
  }

  LOG_INFO_FMT("Found {} conflicts", conflict_count.load());
  DOCTEST_REQUIRE(conflict_seen_before_deadline);
  const auto last_write_version = kv_store.current_version();

  {
    DOCTEST_INFO("Read final write from current state");
    auto tx = kv_store.create_tx();
    auto h = tx.ro(map);

    auto v = h->get(k);
    DOCTEST_REQUIRE(v.has_value());
    const auto j = v.value();
    DOCTEST_REQUIRE(j["version"] == last_write_version - 1);

    auto ver = h->get_version_of_previous_write(k);
    DOCTEST_REQUIRE(ver.has_value());
    DOCTEST_REQUIRE(ver.value() == last_write_version);
  }

  {
    DOCTEST_INFO("Read full chain of writes");

    // Pin ordinary transactions to each earlier revision of this map.
    for (size_t read_at = 1; read_at < last_write_version; ++read_at)
    {
      auto tx = kv_store.create_tx();
      tx.set_read_txid({store_commit_term, read_at}, store_commit_term);
      auto h = tx.ro(map);

      auto v = h->get(k);
      DOCTEST_REQUIRE(v.has_value());

      const auto j = v.value();
      const auto claimed_prev_v = j["version"];

      if (read_at == 1)
      {
        // First write indicates there was no previous version
        DOCTEST_REQUIRE(claimed_prev_v == nullptr);
      }
      else
      {
        DOCTEST_REQUIRE(claimed_prev_v == read_at - 1);
      }
    }
  }
}

DOCTEST_TEST_CASE(
  "Concurrent readers with reserved backfill and compaction" *
  doctest::test_suite("concurrency"))
{
  ccf::kv::test::TestStoreBase kv_store;
  auto encryptor = std::make_shared<ccf::kv::NullTxEncryptor>();
  kv_store.set_encryptor(encryptor);
  constexpr auto term = 2;
  kv_store.initialise_term(term);

  using DataMap = ccf::kv::Map<size_t, size_t>;
  DataMap data_map("public:data");
  ccf::SerialisedMerkleTree sig_map(ccf::Tables::SERIALISED_MERKLE_TREE);

  // Seed initial state.
  {
    auto tx = kv_store.create_tx();
    auto dh = tx.rw(data_map);
    for (size_t i = 0; i < 64; ++i)
    {
      dh->put(i, i);
    }
    DOCTEST_REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }

  std::atomic<bool> stop{false};
  std::atomic<size_t> reserved_commits{0};
  std::atomic<size_t> reads_done{0};

  // Reader threads hold read-only snapshots across concurrent reserved
  // backfills and compactions, stressing hazard-slot root liveness.
  std::vector<std::thread> readers;
  for (size_t r = 0; r < 4; ++r)
  {
    readers.emplace_back([&, r]() {
      while (!stop.load(std::memory_order_acquire))
      {
        try
        {
          auto rtx = kv_store.create_read_only_tx();
          auto dh = rtx.ro(data_map);
          auto v1 = dh->get(r % 64);
          DOCTEST_REQUIRE(v1.has_value());
          std::this_thread::yield();
          auto v2 = dh->get(r % 64);
          DOCTEST_REQUIRE(v2 == v1);
          reads_done.fetch_add(1, std::memory_order_relaxed);
        }
        catch (const ccf::kv::CompactedVersionConflict&)
        {
          // Expected when compaction advances past a reader's snapshot.
        }
      }
    });
  }

  // Normal writer threads advance the active branch concurrently with open
  // reservations so backfill has to rewrite multiple active frames.
  std::vector<std::thread> writers;
  for (size_t w = 0; w < 2; ++w)
  {
    writers.emplace_back([&, w]() {
      size_t iter = 0;
      while (!stop.load(std::memory_order_acquire))
      {
        try
        {
          auto tx = kv_store.create_tx();
          auto dh = tx.rw(data_map);
          dh->put((w * 32) + (iter % 32), iter + 1);
          tx.commit();
          ++iter;
        }
        catch (const ccf::kv::CompactedVersionConflict&)
        {
          // Expected when compaction advances past a writer's snapshot.
        }
      }
    });
  }

  // Reserved-slot writer reserves a version, lets normal commits and readers
  // run over it, commits the reserved backfill, and periodically compacts.
  for (size_t i = 0; i < 60; ++i)
  {
    const auto reserved_txid = kv_store.next_txid().value();
    std::this_thread::yield();
    auto rtx = kv_store.create_reserved_tx(reserved_txid);
    auto sh = rtx.wo(sig_map);
    sh->put({static_cast<uint8_t>(i + 1)});
    const auto res = rtx.commit_reserved().success;
    DOCTEST_REQUIRE(res == ccf::kv::CommitResult::SUCCESS);
    reserved_commits.fetch_add(1, std::memory_order_relaxed);
    if (i % 4 == 3)
    {
      kv_store.compact(reserved_txid.seqno);
    }
  }

  stop.store(true, std::memory_order_release);
  for (auto& t : writers)
  {
    t.join();
  }
  for (auto& t : readers)
  {
    t.join();
  }

  DOCTEST_REQUIRE(reserved_commits.load() == 60);
  DOCTEST_REQUIRE(reads_done.load() > 0);
}
