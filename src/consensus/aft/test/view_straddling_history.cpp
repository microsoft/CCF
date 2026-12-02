// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

// A transaction which CFT is going to reject must never be published
// to the ledger history. Readers of the history, for instance
// set_root_on_proposals(), take no Store lock, so a transiently appended
// digest would give them a root which is in neither the KV nor the ledger.
//
// Store::commit() checks the transaction's view under version_lock, then
// releases that lock before appending to the history. A rollback can land in
// that window. The guard is the view captured under version_lock, which is
// passed to TxHistory::append_entry() and compared against the history's own
// view under the history lock, dropping the append if they differ.
//
// Interleaving, from PR #8223:
//
// - Tx A passes Store::commit()'s view check under version_lock, which is
//   then released.
// - An election rolls the Store and the ledger history back to seqno 1.
// - A appends its digest to the history, then CFT rejects it.

#include "ccf/ds/x509_time_fmt.h"
#include "ccf/service/tables/nodes.h"
#include "crypto/certs.h"
#include "node/history.h"
#include "service/tables/signatures.h"
#include "view_straddling_common.h"

#include <atomic>
#include <chrono>
#include <functional>

using namespace straddling;

namespace
{
  // A history which pauses once, on the next append_entry() call after it is
  // armed, after the base class has done its work and released its lock. What
  // it has published at that point is exactly what any concurrent reader of
  // the history would see.
  class PausableHistory : public ccf::MerkleTxHistory
  {
    std::atomic<bool> armed = false;

  public:
    using ccf::MerkleTxHistory::MerkleTxHistory;

    CommitPause pause;
    std::function<void(ccf::kv::Version)> before_verify_root_signatures;

    void arm()
    {
      armed.store(true);
    }

    void append_entry(
      const ccf::crypto::Sha256Hash& digest,
      std::optional<ccf::kv::Term> expected_term_of_next_version =
        std::nullopt) override
    {
      ccf::MerkleTxHistory::append_entry(digest, expected_term_of_next_version);

      if (armed.exchange(false))
      {
        pause.pause();
      }
    }

    bool verify_root_signatures(ccf::kv::Version version) override
    {
      if (before_verify_root_signatures)
      {
        auto cb = std::move(before_verify_root_signatures);
        cb(version);
      }
      return ccf::MerkleTxHistory::verify_root_signatures(version);
    }
  };

  class TermPreservingEncryptor : public ccf::kv::AbstractTxEncryptor
  {
  public:
    bool encrypt(
      const std::vector<uint8_t>& plain,
      const std::vector<uint8_t>&,
      std::vector<uint8_t>& serialised_header,
      std::vector<uint8_t>& cipher,
      const ccf::TxID& tx_id,
      ccf::kv::EntryType = ccf::kv::EntryType::WriteSet,
      bool = false) override
    {
      serialised_header.resize(sizeof(ccf::kv::Term));
      uint8_t* p = serialised_header.data();
      size_t s = serialised_header.size();
      serialized::write(p, s, tx_id.view);
      cipher = plain;
      return true;
    }

    bool decrypt(
      const std::vector<uint8_t>& cipher,
      const std::vector<uint8_t>&,
      const std::vector<uint8_t>& serialised_header,
      std::vector<uint8_t>& plain,
      ccf::kv::Version,
      ccf::kv::Term& term,
      bool = false) override
    {
      plain = cipher;
      term = get_term(serialised_header.data(), serialised_header.size());
      return true;
    }

    ccf::crypto::HashBytes get_commit_nonce(
      const ccf::TxID&, bool = false) override
    {
      return {};
    }

    size_t get_header_length() override
    {
      return sizeof(ccf::kv::Term);
    }

    uint64_t get_term(const uint8_t* data, size_t size) override
    {
      return serialized::read<ccf::kv::Term>(data, size);
    }

    void rollback(ccf::kv::Version) override {}
  };

  struct HistoryFixture : public Fixture
  {
    ccf::crypto::ECKeyPairPtr node_kp = ccf::crypto::make_ec_key_pair();
    std::shared_ptr<PausableHistory> history;

    explicit HistoryFixture(
      std::shared_ptr<ccf::kv::AbstractTxEncryptor> encryptor = nullptr)
    {
      if (encryptor)
      {
        store->set_encryptor(std::move(encryptor));
      }
      history = std::make_shared<PausableHistory>(*store, node_id, *node_kp);
      store->set_history(history);
      start();
    }
  };
}

TEST_CASE(
  "Rolled-back stale transaction is not published to the ledger history" *
  doctest::test_suite("view_straddling_history"))
{
  HistoryFixture fixture;

  const auto [baseline_txid, baseline_root, _] =
    fixture.history->get_replicated_state_txid_and_root();
  REQUIRE(baseline_txid.seqno == 1);

  INFO("Apply and serialise A at seqno 2 in the initial view");
  const auto stale_txid = fixture.store->next_txid();
  REQUIRE(stale_txid == ccf::TxID(fixture.initial_view, 2));
  auto stale_info = [&]() {
    auto tx = fixture.store->create_reserved_tx(stale_txid);
    tx.rw(fixture.table)->put(1, 2);
    return tx.commit_reserved();
  }();
  REQUIRE(stale_info.success == ccf::kv::CommitResult::SUCCESS);

  INFO("A enters Store::commit, passes its view check, then is descheduled");
  CommitPause commit_pause;
  std::optional<ccf::kv::CommitResult> stale_result;
  Worker stale_worker({&commit_pause, &fixture.history->pause}, [&]() {
    stale_result = fixture.store->commit(
      stale_txid,
      std::make_unique<PausingMovePendingTx>(
        std::move(stale_info), commit_pause),
      false);
  });
  REQUIRE(commit_pause.wait_until_paused());

  INFO("Lose leadership and win a later election, rolling back to seqno 1");
  fixture.reelect();
  {
    const auto [rolled_back_txid, rolled_back_root, rolled_back_term] =
      fixture.history->get_replicated_state_txid_and_root();
    REQUIRE(rolled_back_txid.seqno == 1);
    REQUIRE(rolled_back_root == baseline_root);
  }

  INFO("Resume A, and observe the history once its append has completed");
  fixture.history->arm();
  commit_pause.release();
  REQUIRE(fixture.history->pause.wait_until_paused());
  {
    const auto [observed_txid, observed_root, observed_term] =
      fixture.history->get_replicated_state_txid_and_root();
    CHECK(observed_txid.seqno == 1);
    CHECK(observed_root == baseline_root);
  }
  fixture.history->pause.release();
  stale_worker.join();

  INFO("cft rejects A, and history, KV and ledger agree");
  REQUIRE(stale_result.has_value());
  CHECK(stale_result.value() == ccf::kv::CommitResult::FAIL_NO_REPLICATE);
  {
    const auto [final_txid, final_root, final_term] =
      fixture.history->get_replicated_state_txid_and_root();
    CHECK(final_txid.seqno == 1);
    CHECK(final_root == baseline_root);
  }
  CHECK(fixture.store->current_txid().seqno == 1);
  CHECK(fixture.cft->get_last_idx() == 1);
  CHECK(fixture.cft->ledger->ledger.size() == 1);
}

TEST_CASE(
  "Stale commit on a stepped-down follower must not corrupt history during "
  "AppendEntries signature verification" *
  doctest::test_suite("view_straddling_history"))
{
  using namespace std::literals;

  auto encryptor = std::make_shared<TermPreservingEncryptor>();
  HistoryFixture fixture(encryptor);

  const auto new_leader_id = ccf::kv::test::FirstBackupNodeId;
  auto new_leader_kp = ccf::crypto::make_ec_key_pair();
  const auto valid_from =
    ccf::ds::to_x509_time_string(std::chrono::system_clock::now() - 24h);
  const auto valid_to =
    ccf::crypto::compute_cert_valid_to_string(valid_from, 365);
  const auto new_leader_cert =
    new_leader_kp->self_sign("CN=NewLeader", valid_from, valid_to);

  INFO("Commit new leader's endorsed cert at seqno 2");
  {
    const auto cert_txid = fixture.store->next_txid();
    REQUIRE(cert_txid == ccf::TxID(fixture.initial_view, 2));
    auto cert_info = [&]() {
      auto tx = fixture.store->create_reserved_tx(cert_txid);
      tx.wo<ccf::NodeEndorsedCertificates>(
          ccf::Tables::NODE_ENDORSED_CERTIFICATES)
        ->put(new_leader_id, new_leader_cert);
      return tx.commit_reserved();
    }();
    REQUIRE(cert_info.success == ccf::kv::CommitResult::SUCCESS);
    REQUIRE(
      fixture.store->commit(
        cert_txid,
        std::make_unique<ccf::kv::MovePendingTx>(
          std::move(cert_info.data),
          std::move(cert_info.claims_digest),
          std::move(cert_info.commit_evidence_digest),
          std::move(cert_info.hooks)),
        true) == ccf::kv::CommitResult::SUCCESS);
  }
  REQUIRE(fixture.store->current_txid() == ccf::TxID(fixture.initial_view, 2));
  REQUIRE(fixture.cft->get_committed_seqno() == 2);
  REQUIRE(fixture.cft->ledger->ledger.size() == 2);

  const auto [baseline_txid, baseline_root, _] =
    fixture.history->get_replicated_state_txid_and_root();
  REQUIRE(baseline_txid == ccf::TxID(fixture.initial_view, 2));

  const auto new_view = fixture.initial_view + 1;

  INFO("Build a valid signature entry from the new leader for (new_view, 3)");
  std::vector<uint8_t> sig_entry_data;
  {
    ccf::kv::Store peer_store;
    peer_store.set_encryptor(encryptor);
    auto peer_history = std::make_shared<ccf::MerkleTxHistory>(
      peer_store, new_leader_id, *new_leader_kp);
    peer_store.set_history(peer_history);
    peer_store.initialise_term(fixture.initial_view);

    for (size_t i = 1; i <= fixture.cft->ledger->ledger.size(); ++i)
    {
      const auto entry = fixture.cft->ledger->get_raw_entry_by_idx(i);
      REQUIRE(entry.has_value());
      REQUIRE(
        peer_store.deserialize(entry.value())->apply() !=
        ccf::kv::ApplyResult::FAIL);
    }
    REQUIRE(peer_history->get_replicated_state_root() == baseline_root);

    peer_store.rollback({fixture.initial_view, 2}, new_view);
    const ccf::TxID sig_txid{new_view, 3};
    auto tx = peer_store.create_reserved_tx(sig_txid);
    const auto sig =
      new_leader_kp->sign_hash(baseline_root.h.data(), baseline_root.h.size());
    tx.wo<ccf::Signatures>(ccf::Tables::SIGNATURES)
      ->put(ccf::PrimarySignature(
        new_leader_id,
        sig_txid.seqno,
        sig_txid.view,
        baseline_root,
        ccf::Nonce{},
        sig,
        new_leader_cert));
    tx.wo<ccf::SerialisedMerkleTree>(ccf::Tables::SERIALISED_MERKLE_TREE)
      ->put(peer_history->serialise_tree(2));
    auto sig_info = tx.commit_reserved();
    REQUIRE(sig_info.success == ccf::kv::CommitResult::SUCCESS);
    REQUIRE_FALSE(sig_info.data.empty());
    sig_entry_data = std::move(sig_info.data);
  }

  INFO("Apply and serialise stale tx A at (initial_view, 3)");
  const auto stale_txid = fixture.store->next_txid();
  REQUIRE(stale_txid == ccf::TxID(fixture.initial_view, 3));
  auto stale_info = [&]() {
    auto tx = fixture.store->create_reserved_tx(stale_txid);
    tx.rw(fixture.table)->put(1, 2);
    return tx.commit_reserved();
  }();
  REQUIRE(stale_info.success == ccf::kv::CommitResult::SUCCESS);

  INFO("A enters Store::commit, passes its view check, then pauses");
  CommitPause commit_pause;
  std::optional<ccf::kv::CommitResult> stale_result;
  Worker stale_worker({&commit_pause, &fixture.history->pause}, [&]() {
    stale_result = fixture.store->commit(
      stale_txid,
      std::make_unique<PausingMovePendingTx>(
        std::move(stale_info), commit_pause),
      false);
  });
  REQUIRE(commit_pause.wait_until_paused());

  INFO("Node steps down to follower in new_view (without becoming leader)");
  fixture.cft->become_aware_of_new_term(new_view);
  channel_stub_proxy(*fixture.cft)->messages.clear();

  INFO(
    "Deliver valid AppendEntries for (new_view, 3); let A's append_entry "
    "race between fill_maps rollback and verify_root_signatures");
  bool before_verify_called = false;
  fixture.history->before_verify_root_signatures = [&](ccf::kv::Version) {
    before_verify_called = true;
    fixture.history->arm();
    commit_pause.release();
    REQUIRE(fixture.history->pause.wait_until_paused());
    const auto [observed_txid, observed_root, observed_term] =
      fixture.history->get_replicated_state_txid_and_root();
    CHECK(observed_txid.seqno == baseline_txid.seqno);
    CHECK(observed_root == baseline_root);
  };

  aft::AppendEntries ae;
  ae.msg = aft::append_entries;
  ae.idx = 3;
  ae.term = new_view;
  ae.prev_idx = 2;
  ae.prev_term = fixture.initial_view;
  ae.leader_commit_idx = 2;
  ae.term_of_idx = new_view;
  ae.contains_new_view = true;

  std::vector<uint8_t> header(sizeof(aft::AppendEntries));
  {
    auto* hp = header.data();
    auto hsz = header.size();
    serialized::write(hp, hsz, ae);
  }

  std::vector<uint8_t> payload(sizeof(size_t) + sig_entry_data.size());
  {
    auto* p = payload.data();
    auto sz = payload.size();
    serialized::write(p, sz, sig_entry_data.size());
    serialized::write(p, sz, sig_entry_data.data(), sig_entry_data.size());
  }

  fixture.cft->recv_message(new_leader_id, header, payload);

  commit_pause.release();
  fixture.history->pause.release();
  stale_worker.join();

  REQUIRE(before_verify_called);

  REQUIRE(stale_result.has_value());
  CHECK(stale_result.value() == ccf::kv::CommitResult::FAIL_NO_REPLICATE);

  auto& messages = channel_stub_proxy(*fixture.cft)->messages;
  REQUIRE(messages.size() == 1);
  const auto& [tgt, raw_resp] = messages.front();
  CHECK(tgt == new_leader_id);
  REQUIRE(raw_resp.size() >= sizeof(aft::AppendEntriesResponse));
  const auto resp =
    *reinterpret_cast<const aft::AppendEntriesResponse*>(raw_resp.data());
  CHECK(resp.term == new_view);
  CHECK(resp.last_log_idx == 3);
  CHECK(resp.success == aft::AppendEntriesResponseType::OK);
}
