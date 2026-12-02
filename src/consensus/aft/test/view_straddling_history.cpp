// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

// A transaction which CFT is going to reject must not remain published in
// the ledger history. Readers of the history, for instance
// set_root_on_proposals(), take no Store lock, so a stale digest would give
// them a root which is in neither the KV nor the ledger. On a follower, a
// stale digest would also prevent the root signed by the primary from
// matching, and the follower would reject valid entries.
//
// Store::commit() publishes a local transaction to the history while it
// holds the Store's role lock shared, and CFT discards everything published
// after its last index once it has taken that lock exclusively, when the
// node stops being primary. A local writer therefore either finishes
// publishing before the node steps down, and is discarded, or is refused.
//
// Interleaving, from PR #8223:
//
// - Tx A is published locally by Store::commit(), which then releases its
//   locks before calling CFT.
// - An election rolls the Store and the ledger history back to seqno 1.
// - CFT rejects A, which must not reappear in the history.

#include "node/history.h"
#include "view_straddling_common.h"

#include <atomic>

using namespace straddling;

namespace
{
  struct HistoryFixture : public Fixture
  {
    ccf::crypto::ECKeyPairPtr node_kp = ccf::crypto::make_ec_key_pair();
    std::shared_ptr<ccf::MerkleTxHistory> history;

    HistoryFixture()
    {
      history =
        std::make_shared<ccf::MerkleTxHistory>(*store, node_id, *node_kp);
      store->set_history(history);
      start();
    }

    ccf::crypto::Sha256Hash root()
    {
      const auto [txid, root, term] =
        history->get_replicated_state_txid_and_root();
      return root;
    }

    ccf::SeqNo history_seqno()
    {
      const auto [txid, root, term] =
        history->get_replicated_state_txid_and_root();
      return txid.seqno;
    }

    // Applies a write at the next TxID, without committing it to the Store.
    std::pair<ccf::TxID, ccf::kv::PendingTxInfo> prepare(size_t key)
    {
      const auto txid = store->next_txid().value();
      auto tx = store->create_reserved_tx(txid);
      tx.rw(table)->put(key, key);
      return {txid, tx.commit_reserved()};
    }
  };
}

TEST_CASE(
  "Rolled-back stale transaction is not published to the ledger history" *
  doctest::test_suite("view_straddling_history"))
{
  HistoryFixture fixture;

  const auto baseline_root = fixture.root();
  REQUIRE(fixture.history_seqno() == 1);

  INFO("Apply and serialise A at seqno 2 in the initial view");
  auto [stale_txid, stale_info] = fixture.prepare(1);
  REQUIRE(stale_txid == ccf::TxID(fixture.initial_view, 2));
  REQUIRE(stale_info.success == ccf::kv::CommitResult::SUCCESS);

  INFO(
    "A is published locally by Store::commit, then is descheduled before "
    "reaching consensus");
  CommitPause replicate_pause;
  fixture.cft->pause_next_replicate(replicate_pause);
  std::optional<ccf::kv::CommitResult> stale_result;
  Worker stale_worker({&replicate_pause}, [&]() {
    stale_result = fixture.store->commit(
      stale_txid,
      std::make_unique<ReadyPendingTx>(std::move(stale_info)),
      false);
  });
  REQUIRE(replicate_pause.wait_until_paused());
  REQUIRE(fixture.history_seqno() == 2);

  INFO("Lose leadership and win a later election, rolling back to seqno 1");
  fixture.reelect();
  REQUIRE(fixture.history_seqno() == 1);
  REQUIRE(fixture.root() == baseline_root);

  INFO("Resume A: cft rejects it, and history, KV and ledger agree");
  replicate_pause.release();
  stale_worker.join();
  REQUIRE(stale_result.has_value());
  CHECK(stale_result.value() == ccf::kv::CommitResult::FAIL_NO_REPLICATE);
  CHECK(fixture.history_seqno() == 1);
  CHECK(fixture.root() == baseline_root);
  CHECK(fixture.store->current_txid().seqno == 1);
  CHECK(fixture.cft->get_last_idx() == 1);
  CHECK(fixture.cft->ledger->ledger.size() == 1);
}

TEST_CASE(
  "Stepping down waits for an in-flight local writer, then discards it" *
  doctest::test_suite("view_straddling_history"))
{
  HistoryFixture fixture;

  const auto baseline_root = fixture.root();

  INFO("A enters Store::commit and is descheduled while publishing");
  auto [txid, info] = fixture.prepare(1);
  CommitPause publish_pause;
  std::optional<ccf::kv::CommitResult> result;
  Worker writer({&publish_pause}, [&]() {
    result = fixture.store->commit(
      txid,
      std::make_unique<ReadyPendingTx>(std::move(info), &publish_pause),
      false);
  });
  REQUIRE(publish_pause.wait_until_paused());

  INFO(
    "Consensus starts stepping down, under its lock, but cannot complete "
    "while A is publishing");
  const auto view = fixture.cft->get_view();
  std::atomic<bool> holds_consensus_lock = false;
  std::atomic<bool> stepped_down = false;
  std::thread demoter([&]() {
    std::lock_guard<ccf::ds::Mutex> guard(fixture.state->lock);
    holds_consensus_lock.store(true);
    fixture.cft->become_aware_of_new_term(view + 1);
    stepped_down.store(true);
  });
  while (!holds_consensus_lock.load())
  {
    std::this_thread::yield();
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  CHECK_FALSE(stepped_down.load());

  INFO("Once A has published, stepping down discards it");
  publish_pause.release();
  writer.join();
  demoter.join();
  REQUIRE(stepped_down.load());
  REQUIRE(result.has_value());
  CHECK(result.value() == ccf::kv::CommitResult::FAIL_NO_REPLICATE);
  CHECK(fixture.history_seqno() == 1);
  CHECK(fixture.root() == baseline_root);
  CHECK(fixture.store->current_txid().seqno == 1);
  CHECK_FALSE(read_value(*fixture.store, fixture.table, 1).has_value());
  CHECK(fixture.cft->get_last_idx() == 1);
  CHECK(fixture.cft->ledger->ledger.size() == 1);
}

TEST_CASE(
  "A follower refuses local writes and signatures, but not reads" *
  doctest::test_suite("view_straddling_history"))
{
  HistoryFixture fixture;
  fixture.history->set_endorsed_certificate(fixture.node_kp->self_sign(
    "CN=Node",
    ccf::ds::to_x509_time_string(std::chrono::system_clock::now()),
    ccf::ds::to_x509_time_string(
      std::chrono::system_clock::now() + std::chrono::hours(24))));

  INFO("A transaction starts, and a TxID is reserved, while primary");
  auto stale_tx = fixture.store->create_tx();
  stale_tx.rw(fixture.table)->put(1, 1);
  const auto reserved_txid = fixture.store->next_txid();
  REQUIRE(reserved_txid.has_value());

  fixture.step_down();
  const auto baseline_root = fixture.root();
  const auto baseline_txid = fixture.store->current_txid();

  INFO("A signature, which is reserved directly, is not emitted");
  CHECK_FALSE(fixture.store->next_txid().has_value());
  fixture.history->emit_signature();
  CHECK(fixture.store->current_txid() == baseline_txid);
  CHECK(fixture.root() == baseline_root);

  INFO("A transaction reserved before stepping down cannot write");
  auto reserved_tx = fixture.store->create_reserved_tx(reserved_txid.value());
  reserved_tx.rw(fixture.table)->put(4, 4);
  CHECK(
    reserved_tx.commit_reserved().success ==
    ccf::kv::CommitResult::FAIL_NO_REPLICATE);
  CHECK_FALSE(read_value(*fixture.store, fixture.table, 4).has_value());

  INFO("Writes are refused, whether started before or after stepping down");
  CHECK(stale_tx.commit() == ccf::kv::CommitResult::FAIL_NO_REPLICATE);
  auto tx = fixture.store->create_tx();
  tx.rw(fixture.table)->put(2, 2);
  CHECK(tx.commit() == ccf::kv::CommitResult::FAIL_NO_REPLICATE);
  CHECK(fixture.store->current_txid() == baseline_txid);
  CHECK(fixture.root() == baseline_root);

  INFO("A read-only transaction still commits");
  auto ro_tx = fixture.store->create_tx();
  CHECK(ro_tx.rw(fixture.table)->get(0) == 1);
  CHECK(ro_tx.commit() == ccf::kv::CommitResult::SUCCESS);

  INFO("A snapshot cannot be requested");
  auto snapshot_tx = fixture.store->create_tx();
  CHECK(snapshot_tx.ro(fixture.table)->get(0) == 1);
  snapshot_tx.set_tx_flag(
    ccf::kv::CommittableTx::TxFlag::SNAPSHOT_AT_NEXT_SIGNATURE);
  CHECK(snapshot_tx.commit() == ccf::kv::CommitResult::FAIL_NO_REPLICATE);
  CHECK_FALSE(fixture.store->flag_enabled(
    ccf::kv::AbstractStore::StoreFlag::SNAPSHOT_AT_NEXT_SIGNATURE));
  auto empty_snapshot_tx = fixture.store->create_tx();
  empty_snapshot_tx.set_tx_flag(
    ccf::kv::CommittableTx::TxFlag::SNAPSHOT_AT_NEXT_SIGNATURE);
  CHECK(empty_snapshot_tx.commit() == ccf::kv::CommitResult::FAIL_NO_REPLICATE);

  INFO("Writes are accepted again once the node is re-elected");
  fixture.cft->force_become_primary();
  auto new_tx = fixture.store->create_tx();
  new_tx.rw(fixture.table)->put(3, 3);
  CHECK(new_tx.commit() == ccf::kv::CommitResult::SUCCESS);
  CHECK(fixture.store->next_txid().has_value());
}

TEST_CASE(
  "Completing retirement on global commit stops local writes" *
  doctest::test_suite("view_straddling_history"))
{
  HistoryFixture fixture;

  INFO(
    "As in production, a global hook run by compaction completes this "
    "node's retirement, under the Store's locks");
  TestMap retired{"public:retired"};
  fixture.store->set_global_hook(
    retired.get_name(),
    TestMap::wrap_commit_hook(
      [&fixture](ccf::kv::Version version, const TestMap::Write&) {
        fixture.cft->set_retired_committed(version, {fixture.node_id});
      }));

  // Retirement is otherwise driven by reconfiguration, which needs more
  // nodes, so start from its last phase before RetiredCommitted.
  fixture.state->membership_state = ccf::kv::MembershipState::Retired;
  fixture.state->retirement_phase = ccf::kv::RetirementPhase::Completed;
  fixture.state->retirement_idx = 1;
  fixture.state->retirement_committable_idx = 1;

  INFO("Committing the retirement completes it, without deadlocking");
  const auto txid = fixture.store->next_txid().value();
  auto tx = fixture.store->create_reserved_tx(txid);
  tx.rw(retired)->put(0, 0);
  REQUIRE(
    fixture.store->commit(
      txid, std::make_unique<ReadyPendingTx>(tx.commit_reserved()), true) ==
    ccf::kv::CommitResult::SUCCESS);
  REQUIRE(fixture.cft->get_committed_seqno() == 2);
  REQUIRE(fixture.cft->is_retired_committed());

  const auto baseline_root = fixture.root();
  const auto baseline_txid = fixture.store->current_txid();

  INFO("Local writes are refused");
  CHECK_FALSE(fixture.store->next_txid().has_value());
  auto write_tx = fixture.store->create_tx();
  write_tx.rw(fixture.table)->put(1, 1);
  CHECK(write_tx.commit() == ccf::kv::CommitResult::FAIL_NO_REPLICATE);

  INFO("And remain refused, since a retired node cannot become primary");
  fixture.cft->force_become_primary();
  CHECK_FALSE(fixture.store->next_txid().has_value());
  auto later_tx = fixture.store->create_tx();
  later_tx.rw(fixture.table)->put(2, 2);
  CHECK(later_tx.commit() == ccf::kv::CommitResult::FAIL_NO_REPLICATE);
  CHECK(fixture.store->current_txid() == baseline_txid);
  CHECK(fixture.root() == baseline_root);
}

TEST_CASE(
  "A node can be re-elected before anything is committed" *
  doctest::test_suite("view_straddling_history"))
{
  Fixture fixture;
  fixture.start_consensus();
  REQUIRE(fixture.cft->get_committed_seqno() == 0);

  INFO(
    "A transaction, such as the genesis transaction, is replicated but not "
    "committed in the first term");
  auto tx = fixture.store->create_tx();
  tx.rw(fixture.table)->put(1, 1);
  REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  REQUIRE(fixture.cft->get_last_idx() == 1);
  REQUIRE(fixture.cft->get_committed_seqno() == 0);

  INFO("Re-election keeps it, and moves the Store to the new term");
  fixture.step_down();
  REQUIRE_NOTHROW(fixture.cft->force_become_primary());
  const auto view = fixture.cft->get_view();
  REQUIRE(view > fixture.initial_view);
  CHECK(fixture.cft->get_last_idx() == 1);
  CHECK(read_value(*fixture.store, fixture.table, 1) == 1);

  auto next_tx = fixture.store->create_tx();
  next_tx.rw(fixture.table)->put(2, 2);
  CHECK(next_tx.commit() == ccf::kv::CommitResult::SUCCESS);
  CHECK(next_tx.get_txid() == ccf::TxID(view, 2));
  CHECK(fixture.cft->get_last_idx() == 2);
}
