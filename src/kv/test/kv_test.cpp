// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#include "ccf/app_interface.h"
#include "ccf/crypto/ec_key_pair.h"
#include "ccf/kv/map.h"
#include "ccf/kv/set.h"
#include "ccf/kv/unit_value.h"
#include "ccf/kv/value.h"
#include "ccf/service/tables/nodes.h"
#include "crypto/openssl/hash.h"
#include "ds/internal_logger.h"
#include "kv/claims.h"
#include "kv/compacted_version_conflict.h"
#include "kv/kv_serialiser.h"
#include "kv/ledger_chunker.h"
#include "kv/map_access_denied.h"
#include "kv/null_encryptor.h"
#include "kv/store.h"
#include "kv/test/kv_test_store.h"
#include "kv/test/null_tx_history.h"
#include "kv/test/stub_consensus.h"

#include <format>

#define DOCTEST_CONFIG_IMPLEMENT
#include <doctest/doctest.h>
#undef FAIL
#include <functional>
#include <limits>
#include <random>
#include <set>
#include <stop_token>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

struct MapTypes
{
  using StringString = ccf::kv::Map<std::string, std::string>;
  using NumNum = ccf::kv::Map<size_t, size_t>;
  using NumString = ccf::kv::Map<size_t, std::string>;
  using StringNum = ccf::kv::Map<std::string, size_t>;
  using UntypedMap = ccf::kv::untyped::Map;
};

static ccf::kv::PendingTxInfo make_signature_entry(
  ccf::kv::Store& store, const ccf::TxID& txid, uint8_t marker)
{
  auto signature = store.create_reserved_tx(txid);
  signature.wo<ccf::Signatures>(ccf::Tables::SIGNATURES)
    ->put(ccf::PrimarySignature(ccf::kv::test::PrimaryNodeId, txid.seqno));
  signature.wo<ccf::CoseSignatures>(ccf::Tables::COSE_SIGNATURES)
    ->put(ccf::IdentityType::CLASSICAL, {marker});
  signature.wo<ccf::SerialisedMerkleTree>(ccf::Tables::SERIALISED_MERKLE_TREE)
    ->put({marker});
  return signature.commit_reserved();
}

static ccf::kv::CommitResult publish_signature_entry(
  ccf::kv::Store& store, const ccf::TxID& txid, uint8_t marker)
{
  auto info = make_signature_entry(store, txid, marker);
  if (info.success != ccf::kv::CommitResult::SUCCESS)
  {
    return info.success;
  }
  return store.commit(
    txid,
    std::make_unique<ccf::kv::MovePendingTx>(
      std::move(info.data),
      std::move(info.claims_digest),
      std::move(info.commit_evidence_digest),
      std::move(info.hooks)),
    true);
}

TEST_CASE("Map name parsing")
{
  using SD = ccf::kv::SecurityDomain;
  using AC = ccf::kv::AccessCategory;

  auto parse = ccf::kv::parse_map_name;
  auto mp = std::make_pair<SD, AC>;

  REQUIRE(parse("foo") == mp(SD::PRIVATE, AC::APPLICATION));
  REQUIRE(parse("public:foo") == mp(SD::PUBLIC, AC::APPLICATION));
  REQUIRE(parse("public:ccf.gov.foo") == mp(SD::PUBLIC, AC::GOVERNANCE));
  REQUIRE(parse("ccf.internal.foo") == mp(SD::PRIVATE, AC::INTERNAL));
  REQUIRE(parse("public:ccf.internal.foo") == mp(SD::PUBLIC, AC::INTERNAL));

  REQUIRE_THROWS(parse("ccf.foo"));
  REQUIRE_THROWS(parse("public:ccf.foo"));

  // Typos may lead to unexpected behaviour!
  REQUIRE(parse("publik:ccf.gov.foo") == mp(SD::PRIVATE, AC::APPLICATION));
  REQUIRE(parse("PUBLIC:ccf.gov.foo") == mp(SD::PRIVATE, AC::APPLICATION));
  REQUIRE(parse("public:Ccf.gov.foo") == mp(SD::PUBLIC, AC::APPLICATION));

  REQUIRE(parse("ccf_foo") == mp(SD::PRIVATE, AC::APPLICATION));
  REQUIRE(parse("public:ccf_foo") == mp(SD::PUBLIC, AC::APPLICATION));
}

TEST_CASE("Live transactions cannot acquire signature table handles")
{
  ccf::kv::Store store;
  store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
  auto consensus = std::make_shared<ccf::kv::test::PrimaryStubConsensus>();
  store.set_consensus(consensus);

  auto check_denied = [&store]() {
    for (const auto* name :
         {ccf::Tables::SIGNATURES,
          ccf::Tables::COSE_SIGNATURES,
          ccf::Tables::SERIALISED_MERKLE_TREE})
    {
      INFO("Restricted table: ", std::string_view(name));
      MapTypes::StringString typed_map(name);

      auto tx = store.create_tx();
      CHECK_THROWS_AS(tx.ro(typed_map), ccf::kv::MapAccessDenied);
      CHECK_THROWS_AS(tx.rw(typed_map), ccf::kv::MapAccessDenied);
      CHECK_THROWS_AS(tx.wo(typed_map), ccf::kv::MapAccessDenied);
      CHECK_THROWS_AS(
        tx.ro<MapTypes::UntypedMap>(name), ccf::kv::MapAccessDenied);
      CHECK_THROWS_AS(
        tx.rw<MapTypes::UntypedMap>(name), ccf::kv::MapAccessDenied);
      CHECK_THROWS_AS(
        tx.wo<MapTypes::UntypedMap>(name), ccf::kv::MapAccessDenied);

      auto ro = store.create_read_only_tx();
      CHECK_THROWS_AS(ro.ro(typed_map), ccf::kv::MapAccessDenied);
      CHECK_THROWS_AS(
        ro.ro<MapTypes::UntypedMap>(name), ccf::kv::MapAccessDenied);

      auto diff = store.create_tx_diff();
      CHECK_THROWS_AS(diff.diff(typed_map), ccf::kv::MapAccessDenied);
      CHECK_THROWS_AS(
        diff.diff<MapTypes::UntypedMap>(name), ccf::kv::MapAccessDenied);
    }
  };

  INFO("Denied before any signature exists, without creating maps or snapshot");
  auto deferred_tx = store.create_tx();
  auto deferred_ro = store.create_read_only_tx();
  CHECK_THROWS_AS(
    deferred_tx.ro<ccf::Signatures>(ccf::Tables::SIGNATURES),
    ccf::kv::MapAccessDenied);
  CHECK_THROWS_AS(
    deferred_ro.ro<ccf::Signatures>(ccf::Tables::SIGNATURES),
    ccf::kv::MapAccessDenied);
  check_denied();
  for (const auto* name :
       {ccf::Tables::SIGNATURES,
        ccf::Tables::COSE_SIGNATURES,
        ccf::Tables::SERIALISED_MERKLE_TREE})
  {
    CHECK_FALSE(ccf::kv::test::has_map_at(store, store.current_version(), name));
  }
  CHECK(store.current_version() == 0);

  INFO("Denied while a signature reservation is pending and after it commits");
  const auto signature_txid = store.next_txid().value();
  check_denied();
  MapTypes::StringString ordinary("public:ordinary");
  {
    auto writer = store.create_tx();
    writer.rw(ordinary)->put("key", "value");
    REQUIRE(writer.commit() == ccf::kv::CommitResult::SUCCESS);
  }
  REQUIRE(deferred_tx.ro(ordinary)->get("key") == "value");
  REQUIRE(deferred_ro.ro(ordinary)->get("key") == "value");
  REQUIRE(
    publish_signature_entry(store, signature_txid, 42) ==
    ccf::kv::CommitResult::SUCCESS);
  check_denied();

  INFO("Restrictions apply only to the exact three public signature tables");
  for (const auto* name :
       {"public:ccf.internal.signatures_extra",
        "public:ccf.internal.cose_signatures.extra",
        "public:ccf.internal.tree_extra",
        "ccf.internal.signatures",
        ccf::Tables::ENCRYPTED_PAST_LEDGER_SECRET})
  {
    INFO("Allowed table: ", std::string_view(name));
    MapTypes::StringString map(name);
    auto tx = store.create_tx();
    tx.wo(map)->put("key", "value");
    REQUIRE(tx.ro(map)->get("key") == "value");
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    auto read = store.create_read_only_tx();
    REQUIRE(read.ro(map)->get("key") == "value");
    auto diff = store.create_tx_diff();
    REQUIRE(diff.diff(map)->size() == 1);
  }
}

TEST_CASE("Historical signature entries remain readable")
{
  ccf::kv::Store source;
  source.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
  const auto txid = source.next_txid().value();
  auto info = make_signature_entry(source, txid, 42);
  REQUIRE(info.success == ccf::kv::CommitResult::SUCCESS);

  ccf::kv::Store historical(true);
  historical.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
  REQUIRE(
    historical.deserialize(info.data)->apply() ==
    ccf::kv::ApplyResult::PASS_SIGNATURE);

  auto tx = historical.create_read_only_tx();
  REQUIRE(
    tx.ro<ccf::Signatures>(ccf::Tables::SIGNATURES)->get()->seqno ==
    txid.seqno);
  REQUIRE(
    tx.ro<ccf::CoseSignatures>(ccf::Tables::COSE_SIGNATURES)
      ->get(ccf::IdentityType::CLASSICAL) == std::vector<uint8_t>{42});
  REQUIRE(
    tx.ro<ccf::SerialisedMerkleTree>(ccf::Tables::SERIALISED_MERKLE_TREE)
      ->get() == std::vector<uint8_t>{42});

  auto ptr = historical.create_read_only_tx_ptr();
  auto diff = historical.create_tx_diff();
  for (const auto* name :
       {ccf::Tables::SIGNATURES,
        ccf::Tables::COSE_SIGNATURES,
        ccf::Tables::SERIALISED_MERKLE_TREE})
  {
    INFO("Historical table: ", std::string_view(name));
    REQUIRE(ptr->ro<MapTypes::UntypedMap>(name)->size() == 1);
    REQUIRE(diff.diff<MapTypes::UntypedMap>(name)->size() == 1);

    auto ordinary = historical.create_tx();
    CHECK_THROWS_AS(
      ordinary.ro<MapTypes::UntypedMap>(name), ccf::kv::MapAccessDenied);
    CHECK_THROWS_AS(
      ordinary.wo<MapTypes::UntypedMap>(name), ccf::kv::MapAccessDenied);
  }
}

TEST_CASE("Reserved transactions are write-only on signature tables")
{
  ccf::kv::Store store;
  store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
  store.set_consensus(std::make_shared<ccf::kv::test::PrimaryStubConsensus>());

  INFO("Cannot access non-signature maps or upgrade signature handles");
  {
    auto reserved = store.create_reserved_tx(store.next_txid().value());
    CHECK_THROWS_AS(
      reserved.wo<MapTypes::StringString>("public:ordinary"),
      ccf::kv::MapAccessDenied);
    CHECK_THROWS_AS(
      reserved.rw<MapTypes::StringString>("public:ordinary"),
      ccf::kv::MapAccessDenied);
    CHECK_THROWS_AS(
      reserved.ro<MapTypes::StringString>("public:ordinary"),
      ccf::kv::MapAccessDenied);
    CHECK_FALSE(ccf::kv::test::has_map_at(
      store, store.current_version(), "public:ordinary"));

    for (const auto* name :
         {ccf::Tables::SIGNATURES,
          ccf::Tables::COSE_SIGNATURES,
          ccf::Tables::SERIALISED_MERKLE_TREE})
    {
      INFO("Reserved table: ", std::string_view(name));
      auto* handle = reserved.wo<MapTypes::UntypedMap>(name);
      CHECK(reserved.wo<MapTypes::UntypedMap>(name) == handle);
      CHECK_THROWS_AS(
        reserved.ro<MapTypes::UntypedMap>(name), ccf::kv::MapAccessDenied);
      CHECK_THROWS_AS(
        reserved.rw<MapTypes::UntypedMap>(name), ccf::kv::MapAccessDenied);
    }
  }

  INFO("Clear on an empty signature table records a read and is rejected");
  {
    auto reserved = store.create_reserved_tx(store.next_txid().value());
    auto* tree = reserved.wo<ccf::SerialisedMerkleTree>(
      ccf::Tables::SERIALISED_MERKLE_TREE);
    tree->clear();
    tree->put({1});
    CHECK_THROWS_AS(reserved.commit_reserved(), ccf::kv::MapAccessDenied);
  }

  INFO("Recorded read dependencies on populated signature tables are rejected");
  const auto baseline = store.next_txid().value();
  REQUIRE(
    publish_signature_entry(store, baseline, 1) ==
    ccf::kv::CommitResult::SUCCESS);
  store.compact(baseline.seqno);
  for (const std::string_view observation :
       {"get",
        "foreach",
        "clear",
        "get_globally_committed",
        "has_globally_committed"})
  {
    INFO("Reserved observation: ", observation);
    auto reserved = store.create_reserved_tx(store.next_txid().value());
    auto* handle =
      reserved.wo<MapTypes::UntypedMap>(ccf::Tables::SERIALISED_MERKLE_TREE);
    const auto key = ccf::SerialisedMerkleTree::create_unit();
    if (observation == "get")
    {
      REQUIRE(handle->get(key).has_value());
    }
    else if (observation == "foreach")
    {
      handle->foreach([](const auto&, const auto&) { return true; });
    }
    else if (observation == "clear")
    {
      reserved
        .wo<ccf::SerialisedMerkleTree>(ccf::Tables::SERIALISED_MERKLE_TREE)
        ->clear();
    }
    else if (observation == "get_globally_committed")
    {
      REQUIRE(handle->get_globally_committed(key).has_value());
    }
    else
    {
      REQUIRE(handle->has_globally_committed(key));
    }
    handle->put(key, {2});
    CHECK_THROWS_AS(reserved.commit_reserved(), ccf::kv::MapAccessDenied);
  }
}

TEST_CASE("Materialised reads exclude gaps and cannot tear signature state")
{
  ccf::kv::Store store;
  store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
  auto consensus = std::make_shared<ccf::kv::test::PrimaryStubConsensus>();
  store.set_consensus(consensus);
  MapTypes::StringString raw("public:raw");
  {
    auto tx = store.create_tx();
    tx.rw(raw)->put("key", "old");
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }
  const auto old_signature = store.next_txid().value();
  REQUIRE(
    publish_signature_entry(store, old_signature, 1) ==
    ccf::kv::CommitResult::SUCCESS);
  const auto pending_signature = store.next_txid().value();
  {
    auto tx = store.create_tx();
    tx.rw(raw)->put("key", "new");
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }
  REQUIRE(store.current_version() == pending_signature.seqno + 1);
  REQUIRE(consensus->number_of_replicas() == old_signature.seqno);

  auto cold = store.create_read_only_tx_at_replicated_state();
  auto warm = store.create_read_only_tx_at_replicated_state();
  REQUIRE(
    warm.ro<ccf::Signatures>(ccf::Tables::SIGNATURES)->get()->seqno ==
    old_signature.seqno);
  REQUIRE(warm.ro(raw)->get("key") == "old");
  REQUIRE(
    publish_signature_entry(store, pending_signature, 2) ==
    ccf::kv::CommitResult::SUCCESS);

  for (auto* read : {&cold, &warm})
  {
    REQUIRE(read->ro(raw)->get("key") == "old");
    REQUIRE(
      read->ro<ccf::Signatures>(ccf::Tables::SIGNATURES)->get()->seqno ==
      old_signature.seqno);
    REQUIRE(
      read->ro<ccf::CoseSignatures>(ccf::Tables::COSE_SIGNATURES)
        ->get(ccf::IdentityType::CLASSICAL) == std::vector<uint8_t>{1});
    REQUIRE(
      read->ro<ccf::SerialisedMerkleTree>(ccf::Tables::SERIALISED_MERKLE_TREE)
        ->get() == std::vector<uint8_t>{1});
  }

  auto current = store.create_read_only_tx_at_replicated_state();
  REQUIRE(current.ro(raw)->get("key") == "new");
  REQUIRE(
    current.ro<ccf::Signatures>(ccf::Tables::SIGNATURES)->get()->seqno ==
    pending_signature.seqno);
  REQUIRE(
    current.ro<ccf::CoseSignatures>(ccf::Tables::COSE_SIGNATURES)
      ->get(ccf::IdentityType::CLASSICAL) == std::vector<uint8_t>{2});
  REQUIRE(
    current.ro<ccf::SerialisedMerkleTree>(ccf::Tables::SERIALISED_MERKLE_TREE)
      ->get() == std::vector<uint8_t>{2});
}

TEST_CASE("Materialised reads reject rollback and see replication compaction")
{
  SUBCASE("Rollback before lookup invalidates live and historical views")
  {
    for (const bool is_historical : {false, true})
    {
      INFO("Historical store: ", is_historical);
      ccf::kv::Store store(is_historical);
      store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
      auto consensus = std::make_shared<ccf::kv::test::PrimaryStubConsensus>();
      store.set_consensus(consensus);
      constexpr ccf::View initial_view = 2;
      constexpr ccf::View replacement_view = 3;
      store.initialise_term(initial_view);
      MapTypes::StringString raw("public:raw");
      ccf::Signatures signatures(ccf::Tables::SIGNATURES);
      ccf::CoseSignatures cose_signatures(ccf::Tables::COSE_SIGNATURES);

      {
        auto tx = store.create_tx();
        tx.rw(raw)->put("key", "old");
        REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
      }
      const auto initial_signature = store.next_txid().value();
      REQUIRE(
        publish_signature_entry(store, initial_signature, 1) ==
        ccf::kv::CommitResult::SUCCESS);

      auto old = store.create_read_only_tx_at_replicated_state();
      REQUIRE(old.ro(signatures)->get()->seqno == initial_signature.seqno);
      auto diff = store.create_tx_diff();
      if (is_historical)
      {
        REQUIRE(diff.diff(cose_signatures)->size() == 1);
      }

      store.rollback({initial_view, 0}, replacement_view);
      consensus->view_history.rollback(0);
      consensus->flush();
      {
        auto tx = store.create_tx();
        tx.rw(raw)->put("key", "replacement");
        REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
      }
      const auto replacement_signature = store.next_txid().value();
      REQUIRE(replacement_signature.seqno == initial_signature.seqno);
      REQUIRE(
        publish_signature_entry(store, replacement_signature, 2) ==
        ccf::kv::CommitResult::SUCCESS);

      CHECK_THROWS_AS(old.ro(raw), ccf::kv::CompactedVersionConflict);
      CHECK_THROWS_AS(old.ro(signatures), ccf::kv::CompactedVersionConflict);
      if (is_historical)
      {
        CHECK_THROWS_AS(
          diff.diff(cose_signatures), ccf::kv::CompactedVersionConflict);
      }

      auto fresh = store.create_read_only_tx_at_replicated_state();
      REQUIRE(fresh.ro(raw)->get("key") == "replacement");
      REQUIRE(
        fresh.ro(cose_signatures)->get(ccf::IdentityType::CLASSICAL) ==
        std::vector<uint8_t>{2});
    }
  }

#ifndef CCF_USE_RUST_KV
  SUBCASE("Rollback during snapshot acquisition is detected")
  {
    class ReplacingStore : public ccf::kv::Store
    {
    public:
      std::function<void()> replace_during_lookup = nullptr;
      bool replacement_triggered = false;

      std::shared_ptr<ccf::kv::AbstractMap> get_map(
        ccf::kv::Version version, const std::string& name) override
      {
        if (
          name == ccf::Tables::COSE_SIGNATURES &&
          replace_during_lookup != nullptr)
        {
          auto replace = std::exchange(replace_during_lookup, nullptr);
          replacement_triggered = true;
          replace();
        }
        return ccf::kv::Store::get_map(version, name);
      }
    };

    ReplacingStore store;
    store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
    auto consensus = std::make_shared<ccf::kv::test::PrimaryStubConsensus>();
    store.set_consensus(consensus);
    store.initialise_term(2);
    ccf::CoseSignatures cose_signatures(ccf::Tables::COSE_SIGNATURES);
    const auto initial_signature = store.next_txid().value();
    REQUIRE(
      publish_signature_entry(store, initial_signature, 1) ==
      ccf::kv::CommitResult::SUCCESS);
    auto old = store.create_read_only_tx_at_replicated_state();

    store.replace_during_lookup = [&]() {
      store.rollback({2, 0}, 3);
      consensus->view_history.rollback(0);
      consensus->flush();
      REQUIRE(
        publish_signature_entry(store, store.next_txid().value(), 2) ==
        ccf::kv::CommitResult::SUCCESS);
    };

    CHECK_THROWS_AS(old.ro(cose_signatures), ccf::kv::CompactedVersionConflict);
    REQUIRE(store.replacement_triggered);
  }
#endif

  SUBCASE("Prefix compacted synchronously inside replication is visible")
  {
    class CompactingConsensus : public ccf::kv::test::PrimaryStubConsensus
    {
      ccf::kv::Store& store;

    public:
      std::optional<ccf::SeqNo> observed_signature;

      explicit CompactingConsensus(ccf::kv::Store& store_) : store(store_) {}

      bool replicate(
        const ccf::kv::BatchVector& entries, ccf::View view) override
      {
        const auto result = PrimaryStubConsensus::replicate(entries, view);
        store.compact(std::get<0>(entries.back()));
        auto read = store.create_read_only_tx_at_replicated_state();
        if (auto sig = read.ro<ccf::Signatures>(ccf::Tables::SIGNATURES)->get())
        {
          observed_signature = sig->seqno;
        }
        return result;
      }
    };

    ccf::kv::Store store;
    store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
    auto consensus = std::make_shared<CompactingConsensus>(store);
    store.set_consensus(consensus);
    const auto txid = store.next_txid().value();
    REQUIRE(
      publish_signature_entry(store, txid, 1) ==
      ccf::kv::CommitResult::SUCCESS);
    REQUIRE(consensus->observed_signature == txid.seqno);
  }
}

#ifndef CCF_USE_RUST_KV
namespace
{
  // A minimal AbstractMap which is not a ccf::kv::untyped::Map, used only to
  // exercise Store::add_dynamic_map's type check. None of the other virtuals
  // are expected to be called in that test.
  class FakeMap : public ccf::kv::AbstractMap
  {
  public:
    explicit FakeMap(const std::string& name_) : ccf::kv::AbstractMap(name_) {}

    std::unique_ptr<ccf::kv::AbstractCommitter> create_committer(
      ccf::kv::AbstractChangeSet*) override
    {
      throw std::logic_error("FakeMap::create_committer not implemented");
    }

    ccf::kv::AbstractStore* get_store() override
    {
      return nullptr;
    }

    void serialise_changes(
      const ccf::kv::AbstractChangeSet*, ccf::kv::KvStoreSerialiser&) override
    {}

    void compact(ccf::kv::Version) override {}

    std::unique_ptr<Snapshot> snapshot(ccf::kv::Version) override
    {
      return nullptr;
    }

    void post_compact() override {}

    void rollback(ccf::kv::Version) override {}

    void lock() override {}

    void unlock() override {}

    ccf::kv::SecurityDomain get_security_domain() override
    {
      return ccf::kv::SecurityDomain::PUBLIC;
    }

    void clear() override {}
  };
}
#endif

TEST_CASE("Store error handling")
{
  ccf::kv::Store kv_store;
  auto encryptor = std::make_shared<ccf::kv::NullTxEncryptor>();
  kv_store.set_encryptor(encryptor);
  MapTypes::StringString map("public:map");

  SUBCASE("Readiness defaults to Ready and can be set/reset")
  {
    REQUIRE(kv_store.get_readiness() == ccf::kv::StoreReadiness::Ready);
    REQUIRE(kv_store.is_ready());

    kv_store.set_readiness(ccf::kv::StoreReadiness::InstallingSnapshot);
    REQUIRE(
      kv_store.get_readiness() == ccf::kv::StoreReadiness::InstallingSnapshot);
    REQUIRE_FALSE(kv_store.is_ready());

    kv_store.set_readiness(ccf::kv::StoreReadiness::Ready);
    REQUIRE(kv_store.is_ready());
  }

#ifndef CCF_USE_RUST_KV
  SUBCASE("add_dynamic_map rejects a map of the wrong type")
  {
    auto fake = std::make_shared<FakeMap>("public:fake");
    REQUIRE_THROWS_WITH_AS(
      kv_store.add_dynamic_map(1, fake),
      "Can't add dynamic map - public:fake is not of expected type",
      std::logic_error);
  }

  SUBCASE("add_dynamic_map rejects a duplicate map name")
  {
    {
      auto tx = kv_store.create_tx();
      tx.rw(map)->put("k", "v");
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    }

    auto duplicate =
      std::make_shared<ccf::kv::untyped::Map>(&kv_store, map.get_name());
    REQUIRE_THROWS_WITH_AS(
      kv_store.add_dynamic_map(kv_store.current_version(), duplicate),
      "Can't add dynamic map - already have a map named public:map",
      std::logic_error);
  }
#endif

  SUBCASE("snapshot version must not be earlier than the compacted version")
  {
    {
      auto tx = kv_store.create_tx();
      tx.rw(map)->put("k", "v1");
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    }
    const auto v1 = kv_store.current_version();

    {
      auto tx = kv_store.create_tx();
      tx.rw(map)->put("k", "v2");
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    }
    kv_store.compact(kv_store.current_version());

    ccf::kv::ScopedStoreMapsLock maps_lock(&kv_store);
    REQUIRE_THROWS_WITH_AS(
      kv_store.snapshot_unsafe_maps(v1),
      doctest::Contains("earlier than last compacted version"),
      std::logic_error);
  }

  SUBCASE("snapshot version must not be later than the current version")
  {
    {
      auto tx = kv_store.create_tx();
      tx.rw(map)->put("k", "v1");
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    }

    ccf::kv::ScopedStoreMapsLock maps_lock(&kv_store);
    REQUIRE_THROWS_WITH_AS(
      kv_store.snapshot_unsafe_maps(kv_store.current_version() + 100),
      doctest::Contains("later than current version"),
      std::logic_error);
  }

  SUBCASE("rollback rejects a target earlier than the compacted version")
  {
    {
      auto tx = kv_store.create_tx();
      tx.rw(map)->put("k", "v1");
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    }
    kv_store.compact(kv_store.current_version());

    REQUIRE_THROWS_WITH_AS(
      kv_store.rollback({kv_store.commit_view(), 0}, kv_store.commit_view()),
      "Attempting rollback to 0, earlier than commit version 1",
      std::logic_error);
  }

  SUBCASE("initialise_term cannot be called twice")
  {
    kv_store.initialise_term(2);
    REQUIRE_THROWS_WITH_AS(
      kv_store.initialise_term(3),
      "term_of_next_version is already initialised",
      std::logic_error);
  }

  SUBCASE("start_map rejects a private map without an encryptor")
  {
    ccf::kv::RawKvStoreSerialiser serialiser(
      nullptr, ccf::TxID{0, 1}, ccf::kv::EntryType::WriteSet, 0);
    REQUIRE_THROWS_WITH_AS(
      serialiser.start_map("a_private_map", ccf::kv::SecurityDomain::PRIVATE),
      "Private map a_private_map cannot be serialised without an encryptor",
      ccf::kv::KvSerialiserException);
  }
}

std::string rand_string(size_t i)
{
  return std::format("{}: {}", i, rand());
}

#ifndef CCF_USE_RUST_KV
TEST_CASE("Store version wraps to 0 past INT64_MAX")
{
  ccf::kv::Store kv_store;
  auto encryptor = std::make_shared<ccf::kv::NullTxEncryptor>();
  kv_store.set_encryptor(encryptor);
  kv_store.initialise_term(2);

  constexpr auto max_signed_version =
    static_cast<ccf::kv::Version>(std::numeric_limits<int64_t>::max());
  ccf::kv::StoreSnapshot snapshot(max_signed_version);
  auto serialised = snapshot.serialise(encryptor);
  ccf::kv::ConsensusHookPtrs hooks;
  REQUIRE(
    kv_store.deserialise_snapshot(
      serialised.data(), serialised.size(), hooks) ==
    ccf::kv::ApplyResult::PASS);
  REQUIRE(kv_store.current_version() == max_signed_version);

  const auto wrapped_txid = kv_store.next_txid().value();
  REQUIRE(wrapped_txid.view == 2);
  REQUIRE(wrapped_txid.seqno == 0);
  REQUIRE(kv_store.current_version() == 0);

  const auto next_txid = kv_store.next_txid().value();
  REQUIRE(next_txid.view == 2);
  REQUIRE(next_txid.seqno == 1);
  REQUIRE(kv_store.current_version() == 1);
}
#endif

TEST_CASE("Store::commit edge cases")
{
  class FixedResultPendingTx : public ccf::kv::PendingTx
  {
    ccf::kv::CommitResult result;

  public:
    explicit FixedResultPendingTx(ccf::kv::CommitResult result_) :
      result(result_)
    {}

    ccf::kv::PendingTxInfo call() override
    {
      return {result, {}, ccf::empty_claims(), {}, {}};
    }
  };

  SUBCASE("Out-of-order committable commits do not regress last_committable")
  {
    ccf::kv::Store store;
    store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
    auto consensus = std::make_shared<ccf::kv::test::PrimaryStubConsensus>();
    store.set_consensus(consensus);
    store.initialise_term(1);

    const auto txid1 = store.next_txid().value();
    const auto txid2 = store.next_txid().value();
    REQUIRE(txid1.seqno == 1);
    REQUIRE(txid2.seqno == 2);

    // Commit seqno 2 first so last_committable advances to 2 while seqno 2
    // waits in pending_txs for seqno 1.
    REQUIRE(
      store.commit(
        txid2,
        std::make_unique<FixedResultPendingTx>(ccf::kv::CommitResult::SUCCESS),
        true) == ccf::kv::CommitResult::SUCCESS);
    REQUIRE(consensus->number_of_replicas() == 0);
    REQUIRE(store.committable_gap() == 0);

    // Committing an earlier committable seqno must not lower last_committable,
    // and should drain both queued entries in order.
    REQUIRE(
      store.commit(
        txid1,
        std::make_unique<FixedResultPendingTx>(ccf::kv::CommitResult::SUCCESS),
        true) == ccf::kv::CommitResult::SUCCESS);
    REQUIRE(consensus->number_of_replicas() == 2);
    REQUIRE(store.committable_gap() == 0);
  }

  SUBCASE("Unexpected non-SUCCESS PendingTx result is handled without aborting")
  {
    ccf::kv::Store store;
    store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
    auto consensus = std::make_shared<ccf::kv::test::PrimaryStubConsensus>();
    store.set_consensus(consensus);
    store.initialise_term(1);

    const auto txid = store.next_txid().value();
    REQUIRE(
      store.commit(
        txid,
        std::make_unique<FixedResultPendingTx>(
          ccf::kv::CommitResult::FAIL_CONFLICT),
        false) == ccf::kv::CommitResult::SUCCESS);
    REQUIRE(consensus->number_of_replicas() == 1);
  }
}

#ifndef CCF_USE_RUST_KV
TEST_CASE("untyped::Map::create_committer rejects unexpected AbstractChangeSet")
{
  class DummyChangeSet : public ccf::kv::AbstractChangeSet
  {
  public:
    [[nodiscard]] bool has_writes() const override
    {
      return false;
    }
  };

  ccf::kv::Store store;
  ccf::kv::untyped::Map map(&store, "public:map");
  DummyChangeSet dummy;

  REQUIRE_THROWS_WITH_AS(
    map.create_committer(&dummy), "Type confusion error", std::logic_error);
}

TEST_CASE("apply_changes ignores new_maps entries absent from changes")
{
  ccf::kv::Store store;
  store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());

  auto written_map =
    std::make_shared<ccf::kv::untyped::Map>(&store, "public:written");
  auto untracked_map =
    std::make_shared<ccf::kv::untyped::Map>(&store, "public:untracked");

  auto changeset = written_map->create_change_set(0, false);
  REQUIRE(changeset != nullptr);
  const auto key =
    ccf::kv::serialisers::JsonSerialiser<std::string>::to_serialised("k");
  const auto val =
    ccf::kv::serialisers::JsonSerialiser<std::string>::to_serialised("v");
  changeset->writes[key] = val;

  ccf::kv::OrderedChanges changes;
  changes.emplace(
    std::piecewise_construct,
    std::forward_as_tuple("public:written"),
    std::forward_as_tuple(written_map, std::move(changeset)));

  ccf::kv::MapCollection new_maps;
  new_maps["public:written"] = written_map;
  new_maps["public:untracked"] = untracked_map;

  ccf::kv::ConsensusHookPtrs hooks;
  store.lock_map_set();
  const auto committed_v = ccf::kv::apply_changes(
    changes,
    []() -> std::optional<ccf::kv::Version> { return 1; },
    hooks,
    new_maps,
    std::nullopt,
    false);
  store.unlock_map_set();

  REQUIRE(committed_v.has_value());
  REQUIRE(*committed_v == 1);
  REQUIRE(store.get_map(1, "public:written") == written_map);
  REQUIRE(store.get_map(1, "public:untracked") == nullptr);
}
#endif

TEST_CASE("BaseTx internal invariant guards")
{
  class TestBaseTx : public ccf::kv::BaseTx
  {
  public:
    using BaseTx::BaseTx;
    using BaseTx::compacted_version_conflict;
    using BaseTx::get_map_and_change_set_by_name;
    using BaseTx::retain_change_set;
  };

  ccf::kv::Store store;
  store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());

#ifndef CCF_USE_RUST_KV
  SUBCASE("retain_change_set rejects duplicate map name")
  {
    TestBaseTx tx(&store);
    auto mc = tx.get_map_and_change_set_by_name("public:dup", false);
    auto untyped_map = std::dynamic_pointer_cast<ccf::kv::untyped::Map>(mc.map);
    REQUIRE(untyped_map != nullptr);

    tx.retain_change_set("public:dup", std::move(mc.changeset), mc.map);

    auto duplicate_cs = untyped_map->create_change_set(0, false);
    REQUIRE_THROWS_WITH_AS(
      tx.retain_change_set("public:dup", std::move(duplicate_cs), mc.map),
      "Re-creating change set for map public:dup",
      std::logic_error);
  }

  SUBCASE(
    "get_map_and_change_set_by_name rejects duplicate created map without "
    "handle")
  {
    TestBaseTx tx(&store);
    auto mc = tx.get_map_and_change_set_by_name("public:unretained", false);
    REQUIRE(mc.map != nullptr);

    REQUIRE_THROWS_WITH_AS(
      tx.get_map_and_change_set_by_name("public:unretained", false),
      "Created map without creating handle over it",
      std::logic_error);
  }

  SUBCASE("get_map_and_change_set_by_name rejects non-untyped AbstractMap")
  {
    class WrongMapStore : public ccf::kv::Store
    {
    public:
      std::shared_ptr<ccf::kv::AbstractMap> get_map(
        ccf::kv::Version, const std::string& map_name) override
      {
        return std::make_shared<FakeMap>(map_name);
      }
    };

    WrongMapStore wrong_store;
    ccf::kv::ReadOnlyTx tx(&wrong_store);
    REQUIRE_THROWS_WITH_AS(
      tx.ro<MapTypes::StringString>("public:wrong_type"),
      "Map public:wrong_type has unexpected type",
      std::logic_error);
  }
#endif

  SUBCASE("compacted_version_conflict requires read_txid to be set")
  {
    TestBaseTx tx(&store);
    REQUIRE_THROWS_WITH_AS(
      tx.compacted_version_conflict("public:map"),
      "read_txid should have already been set",
      std::logic_error);
  }
}

int main(int argc, char** argv)
{
  ccf::logger::config::default_init();
  doctest::Context context;
  context.applyCommandLine(argc, argv);
  int res = context.run();
  if (context.shouldExit())
    return res;
  return res;
}
