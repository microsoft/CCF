// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

// Harness driving a real ccf::kv::Store through a single-node aft::Aft, so
// CFT interleaves Store::commit() with replication and rollback as in
// production. Adapted from the harness in PR #8209.

#include "kv/null_encryptor.h"
#include "kv/store.h"
#include "service/tables/signatures.h"
#include "test_common.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <doctest/doctest.h>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

namespace straddling
{
  using TestMap = ccf::kv::Map<size_t, size_t>;

  class SignaturePendingTx : public ccf::kv::PendingTx
  {
    ccf::TxID txid;
    ccf::kv::Store& store;
    uint8_t marker;

  public:
    SignaturePendingTx(
      ccf::TxID txid_, ccf::kv::Store& store_, uint8_t marker_) :
      txid(txid_),
      store(store_),
      marker(marker_)
    {}

    ccf::kv::PendingTxInfo call() override
    {
      auto tx = store.create_reserved_tx(txid);
      tx.wo<ccf::Signatures>(ccf::Tables::SIGNATURES)
        ->put(ccf::PrimarySignature(ccf::kv::test::PrimaryNodeId, txid.seqno));
      tx.wo<ccf::CoseSignatures>(ccf::Tables::COSE_SIGNATURES)
        ->put(ccf::IdentityType::CLASSICAL, {marker});
      tx.wo<ccf::SerialisedMerkleTree>(ccf::Tables::SERIALISED_MERKLE_TREE)
        ->put({marker});
      return tx.commit_reserved();
    }
  };

  // Upper bound on how long the test thread waits for a worker to reach a
  // pause point. Generous, so that it never fires under sanitizers, but far
  // shorter than the test runner's own timeout.
  static constexpr std::chrono::seconds pause_timeout{10};

  struct CommitPause
  {
    std::mutex lock;
    std::condition_variable paused_cv;
    std::condition_variable resume_cv;
    bool paused = false;
    bool resume = false;

    void pause()
    {
      {
        std::lock_guard<std::mutex> guard(lock);
        paused = true;
      }
      paused_cv.notify_one();

      std::unique_lock<std::mutex> guard(lock);
      resume_cv.wait(guard, [this]() { return resume; });
    }

    // Returns false if no worker reached pause() in time, for instance because
    // Store::commit() returned without calling PendingTx::call(). Callers
    // REQUIRE the result, so that a broken interleaving fails the test rather
    // than hanging it.
    [[nodiscard]] bool wait_until_paused(
      std::chrono::milliseconds timeout = pause_timeout)
    {
      std::unique_lock<std::mutex> guard(lock);
      return paused_cv.wait_for(guard, timeout, [this]() { return paused; });
    }

    void release()
    {
      {
        std::lock_guard<std::mutex> guard(lock);
        resume = true;
      }
      resume_cv.notify_one();
    }
  };

  // Owns a worker thread which parks on one or more CommitPauses. On
  // destruction it releases them all and joins, so that a failed REQUIRE on
  // the test thread neither leaves a blocked worker behind nor terminates on
  // a joinable std::thread. Successful paths join explicitly.
  class Worker
  {
    std::vector<CommitPause*> pauses;
    std::thread thread;

  public:
    template <typename Fn>
    Worker(std::vector<CommitPause*> pauses_, Fn&& fn) :
      pauses(std::move(pauses_)),
      thread(std::forward<Fn>(fn))
    {}

    Worker(const Worker&) = delete;
    Worker& operator=(const Worker&) = delete;

    ~Worker()
    {
      for (auto* pause : pauses)
      {
        pause->release();
      }
      join();
    }

    void join()
    {
      if (thread.joinable())
      {
        thread.join();
      }
    }
  };

  // Behaves like ccf::kv::MovePendingTx, the PendingTx of every normal
  // transaction: hands over an already-serialised entry and cannot fail. If
  // given a pause, it pauses first, while Store::commit() holds the role lock
  // shared, modelling the committing thread being descheduled
  // while it publishes the entry.
  class ReadyPendingTx : public ccf::kv::PendingTx
  {
    ccf::kv::PendingTxInfo info;
    CommitPause* pause;

  public:
    ReadyPendingTx(
      ccf::kv::PendingTxInfo&& info_, CommitPause* pause_ = nullptr) :
      info(std::move(info_)),
      pause(pause_)
    {}

    ccf::kv::PendingTxInfo call() override
    {
      if (pause != nullptr)
      {
        pause->pause();
      }
      return std::move(info);
    }
  };

  // Pauses the next call to replicate() once armed, before it takes CFT's
  // lock. This models the committing thread being descheduled after
  // Store::commit() has published the entry locally and released the role
  // lock, but before it reaches CFT. In production this is the
  // thread blocking on aft::State::lock while an election holds it.
  class PausingCft : public aft::Aft<aft::LedgerStubProxy>
  {
    std::atomic<CommitPause*> next_pause = nullptr;

  public:
    using aft::Aft<aft::LedgerStubProxy>::Aft;

    void pause_next_replicate(CommitPause& pause)
    {
      next_pause.store(&pause);
    }

    bool replicate(const ccf::kv::BatchVector& entries, aft::Term term) override
    {
      auto* pause = next_pause.exchange(nullptr);
      if (pause != nullptr)
      {
        pause->pause();
      }
      return aft::Aft<aft::LedgerStubProxy>::replicate(entries, term);
    }
  };

  using Cft = PausingCft;

  static std::optional<size_t> read_value(
    ccf::kv::Store& store, TestMap& table, size_t key)
  {
    auto tx = store.create_read_only_tx();
    return tx.ro(table)->get(key);
  }

  static std::optional<ccf::SeqNo> read_signature_seqno(ccf::kv::Store& store)
  {
    auto tx = store.create_read_only_tx_at_replicated_state();
    const auto signature =
      tx.ro<ccf::Signatures>(ccf::Tables::SIGNATURES)->get();
    if (!signature.has_value())
    {
      return std::nullopt;
    }
    return signature->seqno;
  }

  struct Fixture
  {
    const ccf::NodeId node_id = ccf::kv::test::PrimaryNodeId;
    std::shared_ptr<ccf::kv::Store> store = std::make_shared<ccf::kv::Store>();
    TestMap table{"public:table"};
    std::shared_ptr<aft::State> state = std::make_shared<aft::State>(node_id);
    std::shared_ptr<Cft> cft;
    ccf::View initial_view = 0;

    Fixture()
    {
      store->set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
    }

    // Split from the constructor so that a derived fixture can install a
    // history before CFT is created and the baseline is committed.
    void start()
    {
      start_consensus();

      {
        auto tx = store->create_tx();
        tx.rw(table)->put(0, 1);
        REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
      }
      const auto baseline_txid = store->next_txid().value();
      REQUIRE(
        store->commit(
          baseline_txid,
          std::make_unique<SignaturePendingTx>(baseline_txid, *store, 1),
          true) == ccf::kv::CommitResult::SUCCESS);
      REQUIRE(store->current_txid() == ccf::TxID(initial_view, 2));
      REQUIRE(cft->get_committed_seqno() == 2);
      REQUIRE(cft->ledger->ledger.size() == 2);
    }

    // Creates CFT and makes this node primary, with nothing committed.
    void start_consensus()
    {
      cft = std::make_shared<Cft>(
        cft_settings,
        std::make_unique<aft::Adaptor<ccf::kv::Store>>(store),
        std::make_unique<aft::LedgerStubProxy>(node_id),
        std::make_shared<aft::ChannelStubProxy>(),
        state,
        nullptr);
      store->set_consensus(cft);

      ccf::kv::Configuration::Nodes configuration;
      configuration.try_emplace(node_id);
      cft->add_configuration(0, configuration);
      cft->force_become_primary();
      initial_view = cft->get_view();
    }

    // Lose leadership, discarding everything after CFT's last index once
    // in-flight local writers have finished publishing.
    void step_down()
    {
      cft->become_aware_of_new_term(cft->get_view() + 1);
    }

    // Lose leadership, then win a later election. become_leader() rolls the
    // Store back to the last committable index (2) under the new view.
    ccf::View reelect()
    {
      step_down();
      cft->force_become_primary();
      return cft->get_view();
    }
  };
}
