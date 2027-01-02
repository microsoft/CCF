// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/locking.h"
#include "ccf/historical_queries_interface.h"
#include "consensus/ledger_enclave_types.h"
#include "ds/ccf_assert.h"
#include "kv/claims.h"
#include "kv/store.h"
#include "node/cose_common.h"
#include "node/encryptor.h"
#include "node/history.h"
#include "node/ledger_secrets.h"
#include "node/rpc/node_interface.h"
#include "node/tx_receipt_impl.h"
#include "service/tables/node_signature.h"
#include "tasks/periodic_task_owner.h"
#include "tasks/task_system.h"

#include <algorithm>
#include <format>
#include <list>
#include <map>
#include <memory>
#include <new>
#include <set>

namespace ccf::historical
{
  enum class RequestNamespace : uint8_t
  {
    Application,
    System,
    Deferred,
  };

  using CompoundHandle = std::pair<RequestNamespace, RequestHandle>;
};

template <>
// NOLINTNEXTLINE(cert-dcl58-cpp) - Specialization depends on a CCF type.
struct std::formatter<ccf::historical::CompoundHandle>
{
  template <typename ParseContext>
  constexpr auto parse(ParseContext& ctx)
  {
    return ctx.begin();
  }

  template <typename FormatContext>
  auto format(
    const ccf::historical::CompoundHandle& p, FormatContext& ctx) const
  {
    return std::format_to(
      ctx.out(),
      "[{}|{}]",
      std::get<0>(p) == ccf::historical::RequestNamespace::Application ?
        "APP" :
        std::get<0>(p) == ccf::historical::RequestNamespace::System ?
        "SYS" :
        "DEFERRED",
      std::get<1>(p));
  }
};

namespace ccf::historical
{
  static constexpr auto slow_fetch_threshold = std::chrono::milliseconds(1000);

  static std::optional<ccf::PrimarySignature> get_signature(
    const ccf::kv::StorePtr& sig_store)
  {
    auto tx = sig_store->create_read_only_tx();
    auto* signatures = tx.ro<ccf::Signatures>(ccf::Tables::SIGNATURES);
    return signatures->get();
  }

  static ccf::CoseSignatureMap get_cose_signatures(
    const ccf::kv::StorePtr& sig_store)
  {
    auto tx = sig_store->create_read_only_tx();
    auto* signatures = tx.ro<ccf::CoseSignatures>(ccf::Tables::COSE_SIGNATURES);
    ccf::CoseSignatureMap cose_signatures;
    signatures->foreach(
      [&cose_signatures](const auto& identity_type, const auto& signature) {
        cose_signatures.emplace(identity_type, signature);
        return true;
      });
    return cose_signatures;
  }

  // This historical API exposes a single COSE signature, so receipts are
  // described by the CLASSICAL one.
  static std::optional<ccf::CoseSignature> select_described_cose_signature(
    const ccf::CoseSignatureMap& cose_signatures)
  {
    const auto signature = cose_signatures.find(ccf::IdentityType::CLASSICAL);
    if (signature == cose_signatures.end())
    {
      return std::nullopt;
    }
    return signature->second;
  }

  static std::optional<std::vector<uint8_t>> get_tree(
    const ccf::kv::StorePtr& sig_store)
  {
    auto tx = sig_store->create_read_only_tx();
    auto* tree =
      tx.ro<ccf::SerialisedMerkleTree>(ccf::Tables::SERIALISED_MERKLE_TREE);
    return tree->get();
  }

  // The TxID which a signature transaction declares for itself, taken from
  // its raw signature where present, else from its described COSE signature.
  // Returns nullopt if the store contains neither.
  static std::optional<ccf::TxID> get_declared_signature_txid(
    const ccf::kv::StorePtr& sig_store)
  {
    const auto sig = get_signature(sig_store);
    if (sig.has_value())
    {
      return ccf::TxID{.view = sig->view, .seqno = sig->seqno};
    }

    const auto described_cose_sig =
      select_described_cose_signature(get_cose_signatures(sig_store));
    if (described_cose_sig.has_value())
    {
      const auto cose_receipt =
        ccf::cose::decode_ccf_receipt(described_cose_sig.value(), false);
      const auto& txid = cose_receipt.phdr.ccf.txid;
      const auto parsed_txid = ccf::TxID::from_str(txid);
      if (!parsed_txid.has_value())
      {
        throw std::logic_error(std::format("Cannot parse CCF TxID: {}", txid));
      }
      return parsed_txid;
    }

    return std::nullopt;
  }

  // A waiter can run after eviction. Keep only its verified result and the
  // time the receipt became available (or the time of failure).
  struct DeferredResult
  {
    std::optional<State> state;
    std::chrono::milliseconds completed_at{};
  };

  class StateCacheImpl
  {
  protected:
    ccf::kv::Store& source_store;
    std::shared_ptr<ccf::LedgerSecrets> source_ledger_secrets;
    std::shared_ptr<::consensus::AbstractLedgerReader> ledger_reader;

    std::shared_ptr<ccf::LedgerSecrets> historical_ledger_secrets;
    std::shared_ptr<ccf::NodeEncryptor> historical_encryptor;

    // whether to keep all the writes so that we can build a diff later
    bool track_deletes_on_missing_keys_v = false;

    enum class StoreStage : uint8_t
    {
      Fetching,
      Trusted,
    };

    using LedgerEntry = std::vector<uint8_t>;

    void update_earliest_known_ledger_secret()
    {
      if (earliest_secret_.secret == nullptr)
      {
        // Haven't worked out earliest known secret yet - work it out now
        if (historical_ledger_secrets->is_empty())
        {
          CCF_ASSERT_FMT(
            !source_ledger_secrets->is_empty(),
            "Source ledger secrets are empty");
          earliest_secret_ = source_ledger_secrets->get_first();
        }
        else
        {
          auto tx = source_store.create_read_only_tx();
          CCF_ASSERT_FMT(
            historical_ledger_secrets->get_latest(tx).first <
              source_ledger_secrets->get_first().first,
            "Historical ledger secrets are not older than main ledger secrets");

          earliest_secret_ = historical_ledger_secrets->get_first();
        }
      }
    }

    struct StoreDetails
    {
      StoreStage current_stage = StoreStage::Fetching;
      ccf::crypto::Sha256Hash entry_digest;
      ccf::crypto::Sha256Hash leaf;
      ccf::ClaimsDigest claims_digest;
      ccf::kv::StorePtr store = nullptr;
      size_t raw_size = 0;
      bool is_signature = false;
      TxReceiptImplPtr receipt = nullptr;
      std::chrono::milliseconds receipt_ready_at = {};
      ccf::TxID transaction_id;
      bool has_commit_evidence = false;

      std::optional<std::string> get_commit_evidence()
      {
        if (has_commit_evidence)
        {
          if (store == nullptr)
          {
            throw std::logic_error("Store pointer not set");
          }
          auto e = store->get_encryptor();
          return e->get_commit_evidence(
            {.view = transaction_id.view, .seqno = transaction_id.seqno}, true);
        }

        return std::nullopt;
      }
    };

    using StoreDetailsPtr = std::shared_ptr<StoreDetails>;
    using RequestedStores = std::map<ccf::SeqNo, StoreDetailsPtr>;

    using WeakStoreDetailsPtr = std::weak_ptr<StoreDetails>;
    using AllRequestedStores = std::map<ccf::SeqNo, WeakStoreDetailsPtr>;

    struct ReplyConsumerIndex
    {
      enum class Role : uint8_t
      {
        Direct = 0b001,
        SupportingSignature = 0b010,
        LedgerSecret = 0b100,
      };

      struct Consumers
      {
        std::map<CompoundHandle, uint8_t> roles;
        size_t secret_waiters = 0;
      };

      std::map<ccf::SeqNo, Consumers> entries;

      bool add(ccf::SeqNo seqno, const CompoundHandle& handle, Role role)
      {
        auto [it, _] = entries.try_emplace(seqno);
        auto& consumers = it->second;
        try
        {
          auto [consumer_it, inserted] = consumers.roles.try_emplace(handle, 0);
          auto& roles = consumer_it->second;
          const auto mask = static_cast<uint8_t>(role);
          if ((roles & mask) != 0)
          {
            return false;
          }
          roles |= mask;
          if (role == Role::LedgerSecret)
          {
            ++consumers.secret_waiters;
          }
          return true;
        }
        catch (const std::bad_alloc&)
        {
          if (consumers.roles.empty())
          {
            entries.erase(it);
          }
          throw;
        }
      }

      void remove(ccf::SeqNo seqno, const CompoundHandle& handle, Role role)
      {
        auto it = entries.find(seqno);
        if (it == entries.end())
        {
          throw std::logic_error("Missing historical reply consumer bucket");
        }
        auto& consumers = it->second;
        auto consumer_it = consumers.roles.find(handle);
        const auto mask = static_cast<uint8_t>(role);
        if (
          consumer_it == consumers.roles.end() ||
          (consumer_it->second & mask) == 0)
        {
          throw std::logic_error("Missing historical reply consumer role");
        }
        consumer_it->second &= ~mask;
        if (role == Role::LedgerSecret)
        {
          --consumers.secret_waiters;
        }
        if (consumer_it->second == 0)
        {
          consumers.roles.erase(consumer_it);
        }
        if (consumers.roles.empty())
        {
          entries.erase(it);
        }
      }

      [[nodiscard]] std::vector<CompoundHandle> snapshot(ccf::SeqNo seqno) const
      {
        std::vector<CompoundHandle> handles;
        const auto it = entries.find(seqno);
        if (it != entries.end())
        {
          handles.reserve(it->second.roles.size());
          for (const auto& [handle, _] : it->second.roles)
          {
            handles.push_back(handle);
          }
        }
        return handles;
      }

      [[nodiscard]] bool has_secret_waiters(ccf::SeqNo seqno) const
      {
        const auto it = entries.find(seqno);
        return it != entries.end() && it->second.secret_waiters != 0;
      }
    };

  private:
    // Non-owning routing, distinct from store_to_requests byte accounting.
    ReplyConsumerIndex reply_consumers;

  protected:
    const ReplyConsumerIndex& get_reply_consumer_index() const
    {
      return reply_consumers;
    }

    // Bookkeeping which lets tick visit only the stores which need work,
    // rather than every entry in all_stores. StatePtr owns payloads rather
    // than StoreDetails, so wrappers are only created and released under
    // requests_lock, by the cache itself.
    struct StoreMaintenance
    {
      // One retry timer per ledger entry, whether needed for a store, a
      // secret, or both. Secret recovery alone needs no StoreDetails.
      struct PendingFetch
      {
        WeakStoreDetailsPtr store;
        std::chrono::milliseconds time_until_fetch = {};
      };

      std::map<ccf::SeqNo, PendingFetch> pending_fetches;

      // Seqnos whose strong owner may have been released since the last tick.
      // That tick forgets any of these slots which have expired by then, after
      // temporaries held by the releasing call have been destroyed.
      std::set<ccf::SeqNo> released_seqnos;

      void track(ccf::SeqNo seqno, const StoreDetailsPtr& details)
      {
        pending_fetches[seqno].store = details;
      }

      void release(ccf::SeqNo seqno)
      {
        released_seqnos.insert(seqno);
      }
    };

    struct VersionedSecret
    {
      ccf::SeqNo valid_from = {};
      ccf::LedgerSecretPtr secret = nullptr;

      VersionedSecret() = default;

      // NB: Can't use VersionedLedgerSecret directly because the first element
      // is const, so the whole thing is non-copyable
      VersionedSecret(const ccf::VersionedLedgerSecret& vls) :
        valid_from(vls.first),
        secret(vls.second)
      {}
    };

    VersionedSecret earliest_secret_;

    // All requests walk the same chain, one secret at a time.
    std::optional<ccf::SeqNo> pending_secret;

    struct Request
    {
      AllRequestedStores& all_stores;
      StoreMaintenance& maintenance;
      ReplyConsumerIndex& reply_consumers;
      const CompoundHandle handle;

      RequestedStores my_stores;
      std::chrono::milliseconds expiry_at{};
      std::shared_ptr<DeferredResult> result_on_removal;

      bool include_receipts = false;

      // Entries from outside the requested range (such as the next signature)
      // may be needed to produce receipts. They are stored here, distinct from
      // user-requested stores.
      RequestedStores supporting_signatures;

      // Only set when recovering ledger secrets
      std::optional<ccf::SeqNo> awaiting_ledger_secrets = std::nullopt;

      Request(
        AllRequestedStores& all_stores_,
        StoreMaintenance& maintenance_,
        ReplyConsumerIndex& reply_consumers_,
        CompoundHandle handle_) :
        all_stores(all_stores_),
        maintenance(maintenance_),
        reply_consumers(reply_consumers_),
        handle(std::move(handle_))
      {}

      void set_awaiting_ledger_secrets(std::optional<ccf::SeqNo> seqno)
      {
        if (seqno == awaiting_ledger_secrets)
        {
          return;
        }
        if (seqno.has_value())
        {
          reply_consumers.add(
            *seqno, handle, ReplyConsumerIndex::Role::LedgerSecret);
        }
        const auto previous = awaiting_ledger_secrets;
        awaiting_ledger_secrets = seqno;
        if (previous.has_value())
        {
          reply_consumers.remove(
            *previous, handle, ReplyConsumerIndex::Role::LedgerSecret);
        }
      }

      [[nodiscard]] StoreDetailsPtr get_store_details(ccf::SeqNo seqno) const
      {
        auto it = all_stores.find(seqno);
        if (it != all_stores.end())
        {
          return it->second.lock();
        }

        return nullptr;
      }

      // True if this request cannot be completed without the entry at seqno:
      // it was requested directly, is being fetched as a potential supporting
      // signature, or stores the older ledger secret this request is waiting
      // for before its own entries can be fetched
      [[nodiscard]] bool is_interested_in(ccf::SeqNo seqno) const
      {
        return my_stores.contains(seqno) ||
          supporting_signatures.contains(seqno) ||
          (awaiting_ledger_secrets.has_value() &&
           awaiting_ledger_secrets.value() == seqno);
      }

      [[nodiscard]] ccf::SeqNo first_requested_seqno() const
      {
        if (!my_stores.empty())
        {
          return my_stores.begin()->first;
        }

        return {};
      }

      std::pair<std::vector<SeqNo>, std::vector<SeqNo>> adjust_ranges(
        const SeqNoCollection& new_seqnos,
        bool should_include_receipts,
        SeqNo earliest_ledger_secret_seqno)
      {
        std::vector<SeqNo> removed{};
        std::vector<SeqNo> added{};

        // If a seqno is earlier than the earliest known ledger secret, we will
        // store that it was requested with a nullptr in `my_stores`, but not
        // add it to `all_stores` to begin fetching until a sufficiently early
        // secret has been retrieved. To avoid awkwardly sharding requests (and
        // delaying the secret-fetch with a large request for a later range), we
        // extend that to say that if _any_ seqno is too early, then _all_
        // subsequent seqnos will be pending. This bool tracks that behaviour.
        bool any_too_early = false;

        {
          auto prev_it = my_stores.begin();
          auto new_it = new_seqnos.begin();
          while (new_it != new_seqnos.end())
          {
            if (prev_it != my_stores.end() && *new_it == prev_it->first)
            {
              // Asking for a seqno which was also requested previously - do
              // nothing and advance to compare next entries
              ++new_it;
              ++prev_it;
            }
            else if (prev_it != my_stores.end() && *new_it > prev_it->first)
            {
              // No longer looking for a seqno which was previously requested.
              if (!supporting_signatures.contains(prev_it->first))
              {
                removed.push_back(prev_it->first);
                reply_consumers.remove(
                  prev_it->first, handle, ReplyConsumerIndex::Role::Direct);
                prev_it = my_stores.erase(prev_it);
              }
              else
              {
                ++prev_it;
              }
            }
            else
            {
              // *new_it < prev_it->first
              // Asking for a seqno which was not previously being fetched =>
              // check if another request was fetching it, else create new
              // details to track it
              if (*new_it < earliest_ledger_secret_seqno || any_too_early)
              {
                // If this is too early for known secrets, just record that it
                // was requested but don't add it to all_stores yet
                added.push_back(*new_it);
                prev_it = set_store_dependency(
                  my_stores,
                  prev_it,
                  *new_it,
                  nullptr,
                  ReplyConsumerIndex::Role::Direct);
                any_too_early = true;
              }
              else
              {
                auto all_it = all_stores.find(*new_it);
                auto details =
                  all_it == all_stores.end() ? nullptr : all_it->second.lock();
                if (details == nullptr)
                {
                  details = std::make_shared<StoreDetails>();
                  all_stores.insert_or_assign(all_it, *new_it, details);
                  maintenance.track(*new_it, details);
                }
                added.push_back(*new_it);
                prev_it = set_store_dependency(
                  my_stores,
                  prev_it,
                  *new_it,
                  details,
                  ReplyConsumerIndex::Role::Direct);
              }
            }
          }

          if (prev_it != my_stores.end())
          {
            // If we have a suffix of seqnos previously requested, now
            // unrequested, purge them - but keep supporting signature entries
            auto it = prev_it;
            while (it != my_stores.end())
            {
              if (!supporting_signatures.contains(it->first))
              {
                removed.push_back(it->first);
                reply_consumers.remove(
                  it->first, handle, ReplyConsumerIndex::Role::Direct);
                it = my_stores.erase(it);
              }
              else
              {
                ++it;
              }
            }
          }
        }

        const bool any_diff = !removed.empty() || !added.empty();

        if (!any_diff && (should_include_receipts == include_receipts))
        {
          return {removed, added};
        }

        include_receipts = should_include_receipts;

        for (const auto& [seqno, _] : supporting_signatures)
        {
          maintenance.release(seqno);
        }
        for (const auto& [seqno, _] : supporting_signatures)
        {
          reply_consumers.remove(
            seqno, handle, ReplyConsumerIndex::Role::SupportingSignature);
        }
        supporting_signatures.clear();
        if (should_include_receipts)
        {
          // If requesting signatures, populate receipts for each entry that we
          // already have. Normally this would be done when each entry was
          // received, but in the case that we have the entries already and only
          // request signatures now, we delay that work to now.

          for (auto seqno : new_seqnos)
          {
            auto more_to_add = populate_receipts(seqno);
            std::ranges::sort(added);
            std::ranges::sort(more_to_add);

            std::vector<SeqNo> together;
            std::ranges::merge(
              added, more_to_add, std::back_inserter(together));

            if (more_to_add.size() + added.size() != together.size())
            {
              LOG_FAIL_FMT(
                "Invariant violation in adjust_ranges: more_to_add({}) + "
                "added({}) != together({})",
                more_to_add.size(),
                added.size(),
                together.size());
              assert(false);
            }

            std::swap(added, together);
          }
        }
        return {removed, added};
      }

      std::vector<ccf::SeqNo> populate_receipts(ccf::SeqNo new_seqno)
      {
        auto new_details = get_store_details(new_seqno);
        if (new_details != nullptr && new_details->store != nullptr)
        {
          if (new_details->is_signature)
          {
            fill_receipts_from_signature(new_details);
          }
          else
          {
            // This isn't a signature. To find the signature for this, we look
            // through every subsequent transaction, until we find either a gap
            // (a seqno that hasn't been fetched yet), or a signature. If it is
            // a signature, and we've found a contiguous range of seqnos to it,
            // then it must be a signature over this seqno. Else we find a gap
            // first, and fetch it in case it is the signature. It's possible
            // that we already have the later signature, and wastefully fill in
            // the gaps, but this reduces the cases we have to consider so makes
            // the code much simpler.

            const auto previous_supporting_it =
              supporting_signatures.find(new_seqno);
            if (previous_supporting_it != supporting_signatures.end())
            {
              // Earlier entries still need a signature even if another
              // request has already filled this entry's receipt.
              reply_consumers.remove(
                new_seqno,
                handle,
                ReplyConsumerIndex::Role::SupportingSignature);
              supporting_signatures.erase(previous_supporting_it);
              maintenance.release(new_seqno);
            }
            else if (new_details->receipt != nullptr)
            {
              return {};
            }

            std::vector<SeqNo> added;

            auto next_seqno = new_seqno + 1;
            while (true)
            {
              auto all_it = all_stores.find(next_seqno);
              auto details =
                all_it == all_stores.end() ? nullptr : all_it->second.lock();
              if (details == nullptr)
              {
                details = std::make_shared<StoreDetails>();
                auto my_it = my_stores.find(next_seqno);
                if (my_it == my_stores.end())
                {
                  LOG_TRACE_FMT(
                    "Tracking potential supporting signature for new seqno {} "
                    "at {}",
                    new_seqno,
                    next_seqno);
                  added.push_back(next_seqno);
                  set_store_dependency(
                    my_stores,
                    my_it,
                    next_seqno,
                    details,
                    ReplyConsumerIndex::Role::Direct);
                }

                all_stores.insert_or_assign(all_it, next_seqno, details);
                maintenance.track(next_seqno, details);
              }

              if (details->store == nullptr)
              {
                // Whether we just started fetching or someone else was already
                // looking for this, it's the first gap we've found so _may_ be
                // our signature
                const auto supporting_it =
                  supporting_signatures.find(next_seqno);
                if (
                  supporting_it != supporting_signatures.end() &&
                  supporting_it->second != nullptr &&
                  supporting_it->second != details)
                {
                  maintenance.release(next_seqno);
                }
                set_store_dependency(
                  supporting_signatures,
                  supporting_it,
                  next_seqno,
                  details,
                  ReplyConsumerIndex::Role::SupportingSignature);
                return added;
              }

              if (details->is_signature)
              {
                const auto filled_this =
                  fill_receipts_from_signature(details, new_seqno);

                if (!filled_this && my_stores.contains(new_seqno))
                {
                  throw std::logic_error(std::format(
                    "Unexpected: Found a signature at {}, and contiguous range "
                    "of transactions from {}, yet signature does not cover "
                    "this seqno!",
                    next_seqno,
                    new_seqno));
                }

                return added;
              }

              // This is a normal transaction, and its already fetched.
              // Nothing to do, consider the next.
              ++next_seqno;
            }

            return added;
          }
        }
        return {};
      }

    private:
      RequestedStores::iterator set_store_dependency(
        RequestedStores& stores,
        RequestedStores::const_iterator hint,
        ccf::SeqNo seqno,
        const StoreDetailsPtr& details,
        ReplyConsumerIndex::Role role)
      {
        // Register before publishing a dependency; roll back only the new
        // role if the forward map allocation fails.
        const bool added = reply_consumers.add(seqno, handle, role);
        try
        {
          return stores.insert_or_assign(hint, seqno, details);
        }
        catch (const std::bad_alloc&)
        {
          if (added)
          {
            reply_consumers.remove(seqno, handle, role);
          }
          throw;
        }
      }

      bool fill_receipts_from_signature(
        const std::shared_ptr<StoreDetails>& sig_details,
        std::optional<ccf::SeqNo> should_fill = std::nullopt)
      {
        // Iterate through earlier indices. If this signature covers them
        // then create a receipt for them
        const auto sig = get_signature(sig_details->store);
        const auto cose_sigs = get_cose_signatures(sig_details->store);
        const auto described_cose_sig =
          select_described_cose_signature(cose_sigs);
        if (!sig.has_value() && !described_cose_sig.has_value())
        {
          return false;
        }
        const auto serialised_tree = get_tree(sig_details->store);
        if (!serialised_tree.has_value())
        {
          return false;
        }
        ccf::MerkleTreeHistory tree(serialised_tree.value());

        // This is either pointing at the sig itself, or the closest larger
        // seqno we're holding
        auto sig_lower_bound_it =
          my_stores.lower_bound(sig_details->transaction_id.seqno);

        if (sig_lower_bound_it != my_stores.begin()) // Skip empty map edge case
        {
          // Construct reverse iterator to search backwards from here
          auto search_rit = std::reverse_iterator(sig_lower_bound_it);
          while (search_rit != my_stores.rend())
          {
            auto seqno = search_rit->first;
            if (tree.in_range(seqno))
            {
              // A request waiting for an earlier secret may not yet own the
              // shared store which populate_receipts found.
              auto details = search_rit->second != nullptr ?
                search_rit->second :
                get_store_details(seqno);
              if (details != nullptr && details->store != nullptr)
              {
                // Every receipt we construct is valid, so keep the first
                // one rather than letting later signatures replace it. This
                // keeps the receipt for a given seqno stable, regardless of
                // the order in which entries arrive or which other requests
                // share this store. In particular, signature transactions
                // keep the receipt formed from their own signature.
                if (
                  details->receipt == nullptr &&
                  tree.get_leaf(seqno) != details->leaf)
                {
                  // Never describe an entry with a proof for a different one.
                  // The request stays incomplete.
                  LOG_FAIL_FMT(
                    "Signature at {} covers a different entry at {}",
                    sig_details->transaction_id.seqno,
                    seqno);
                }
                else if (details->receipt == nullptr)
                {
                  auto proof = tree.get_proof(seqno);

                  if (sig.has_value())
                  {
                    details->receipt = std::make_shared<TxReceiptImpl>(
                      sig->sig,
                      cose_sigs,
                      proof.get_root(),
                      proof.get_path(),
                      sig->node,
                      sig->cert,
                      details->entry_digest,
                      details->get_commit_evidence(),
                      details->claims_digest);
                  }
                  else
                  {
                    details->receipt = std::make_shared<TxReceiptImpl>(
                      std::nullopt,
                      cose_sigs,
                      proof.get_root(),
                      proof.get_path(),
                      ccf::NodeId{},
                      std::nullopt,
                      details->entry_digest,
                      details->get_commit_evidence(),
                      details->claims_digest);
                  }
                  details->receipt_ready_at =
                    tasks::get_main_job_board().get_current_time();
                }

                if (should_fill.has_value() && seqno == *should_fill)
                {
                  should_fill.reset();
                }
              }

              ++search_rit;
            }
            else
            {
              // Found a seqno which this signature doesn't cover. It can't
              // cover anything else, so break here
              break;
            }
          }
        }

        return !should_fill.has_value();
      }
    };

    // Guard all access to internal state with this lock
    ccf::ds::Mutex requests_lock;

    // Track all things currently requested by external callers
    std::map<CompoundHandle, Request> requests;

    std::chrono::milliseconds cache_time{};

    // Requests ordered by deadline, so that tick visits only those which are
    // due. Request::expiry_at is the source of truth, and is used to erase the
    // exact entry on renewal or removal.
    std::set<std::pair<std::chrono::milliseconds, CompoundHandle>> expiry_order;

    // A map containing (weak pointers to) _all_ of the stores for active
    // requests, allowing distinct requests for the same seqnos to share the
    // same underlying state (and benefit from faster lookup)
    AllRequestedStores all_stores;
    StoreMaintenance maintenance;

    // Work done by the most recent tick, for tests and diagnostics. Each
    // counter is bounded by the corresponding pending work, never by the
    // number of retained requests or stores.
    struct TickWork
    {
      size_t requests_expired = 0;
      size_t requests_evicted = 0;
      size_t released_seqnos_checked = 0;
      size_t pending_fetches_visited = 0;
    };

    TickWork last_tick_work;

    // Reset for every handle_ledger_entry attempt, including rejected entries.
    // Count actual consumer handles, once each even with overlapping roles.
    struct ReplyWork
    {
      size_t requests_visited = 0;
    };

    ReplyWork last_reply_work;

    ExpiryDuration default_expiry_duration = std::chrono::seconds(1800);

    // These two combine into an effective O(log(N)) lookup/add/remove by
    // handle.
    std::list<CompoundHandle> lru_requests;
    std::map<CompoundHandle, std::list<CompoundHandle>::iterator> lru_lookup;

    // To maintain the estimated size consumed by all requests. Gets updated
    // when ledger entries are fetched, and when requests are dropped.
    std::unordered_map<SeqNo, std::set<CompoundHandle>> store_to_requests;
    std::unordered_map<ccf::SeqNo, size_t> raw_store_sizes;

    CacheSize soft_store_cache_limit{std::numeric_limits<size_t>::max()};
    CacheSize estimated_store_cache_size{0};

    static std::chrono::milliseconds add_cache_time(
      std::chrono::milliseconds time, std::chrono::milliseconds duration)
    {
      if (
        (duration.count() > 0 &&
         time > std::chrono::milliseconds::max() - duration) ||
        (duration.count() < 0 &&
         time < std::chrono::milliseconds::min() - duration))
      {
        throw std::overflow_error("Historical cache time overflow");
      }
      return time + duration;
    }

    void add_request_ref(SeqNo seq, CompoundHandle handle)
    {
      auto it = store_to_requests.find(seq);

      if (it == store_to_requests.end())
      {
        store_to_requests.insert({seq, {handle}});
        // A supporting consumer may have kept the store alive without an
        // accounting reference. Charge it when the first owner arrives.
        const auto details = requests.at(handle).get_store_details(seq);
        if (details != nullptr && details->raw_size != 0)
        {
          update_store_raw_size(seq, details->raw_size);
        }
      }
      else
      {
        it->second.insert(handle);
      }
    }

    void add_request_refs(CompoundHandle handle)
    {
      for (const auto& [seq, _] : requests.at(handle).my_stores)
      {
        add_request_ref(seq, handle);
      }
    }

    void remove_request_ref(SeqNo seq, CompoundHandle handle)
    {
      auto it = store_to_requests.find(seq);
      assert(it != store_to_requests.end());

      it->second.erase(handle);
      if (it->second.empty())
      {
        store_to_requests.erase(it);
        auto size = raw_store_sizes.find(seq);
        if (size != raw_store_sizes.end())
        {
          estimated_store_cache_size -= size->second;
          raw_store_sizes.erase(size);
        }
      }
    }

    void remove_request_refs(CompoundHandle handle)
    {
      for (const auto& [seq, _] : requests.at(handle).my_stores)
      {
        remove_request_ref(seq, handle);
      }
    }

    void lru_promote(CompoundHandle handle)
    {
      auto it = lru_lookup.find(handle);
      if (it != lru_lookup.end())
      {
        lru_requests.erase(it->second);
        it->second = lru_requests.insert(lru_requests.begin(), handle);
      }
      else
      {
        lru_lookup[handle] = lru_requests.insert(lru_requests.begin(), handle);
        add_request_refs(handle);
      }
    }

    void lru_shrink_to_fit(size_t threshold)
    {
      while (estimated_store_cache_size > threshold)
      {
        if (lru_requests.empty())
        {
          LOG_FAIL_FMT(
            "LRU shrink to {} requested but cache is already empty", threshold);
          return;
        }

        const auto handle = lru_requests.back();
        LOG_DEBUG_FMT(
          "Cache size shrinking (reached {} / {}). Dropping {}",
          estimated_store_cache_size,
          threshold,
          handle);

        if (!erase_request(handle))
        {
          throw std::logic_error(
            std::format("LRU entry {} has no matching request", handle));
        }
      }
    }

    void lru_evict(CompoundHandle handle)
    {
      auto it = lru_lookup.find(handle);
      if (it != lru_lookup.end())
      {
        remove_request_refs(handle);
        lru_requests.erase(it->second);
        lru_lookup.erase(it);
      }
    }

    // Removes a request and all of its bookkeeping. Any store it was the last
    // owner of is forgotten by the next tick.
    std::map<CompoundHandle, Request>::iterator erase_request(
      std::map<CompoundHandle, Request>::iterator it)
    {
      const auto& [handle, request] = *it;
      if (request.result_on_removal)
      {
        auto& result = *request.result_on_removal;
        // Deferred requests always target a single transaction.
        const auto details =
          request.get_store_details(request.my_stores.begin()->first);
        if (
          details && details->current_stage == StoreStage::Trusted &&
          details->receipt)
        {
          result.state.emplace(
            details->store, details->receipt, details->transaction_id);
          result.completed_at = details->receipt_ready_at;
        }
        else
        {
          result.completed_at = tasks::get_main_job_board().get_current_time();
        }
      }
      for (const auto& [seqno, _] : request.my_stores)
      {
        maintenance.release(seqno);
      }
      for (const auto& [seqno, _] : request.supporting_signatures)
      {
        maintenance.release(seqno);
      }
      expiry_order.erase({request.expiry_at, handle});
      lru_evict(handle);
      for (const auto& [seqno, _] : request.my_stores)
      {
        reply_consumers.remove(seqno, handle, ReplyConsumerIndex::Role::Direct);
      }
      for (const auto& [seqno, _] : request.supporting_signatures)
      {
        reply_consumers.remove(
          seqno, handle, ReplyConsumerIndex::Role::SupportingSignature);
      }
      if (request.awaiting_ledger_secrets.has_value())
      {
        reply_consumers.remove(
          *request.awaiting_ledger_secrets,
          handle,
          ReplyConsumerIndex::Role::LedgerSecret);
        // Polling requests may leave a secret fetch running between calls.
        // A deferred request has no next poll after its last waiter leaves.
        if (
          handle.first == RequestNamespace::Deferred &&
          pending_secret == request.awaiting_ledger_secrets &&
          !reply_consumers.has_secret_waiters(*request.awaiting_ledger_secrets))
        {
          pending_secret.reset();
          // A direct store read can share this retry timer.
          forget_pending_fetch_if_expired(*request.awaiting_ledger_secrets);
        }
      }
      return requests.erase(it);
    }

    bool erase_request(const CompoundHandle& handle)
    {
      auto it = requests.find(handle);
      if (it == requests.end())
      {
        return false;
      }
      erase_request(it);
      return true;
    }

    void forget_pending_fetch_if_expired(ccf::SeqNo seqno)
    {
      const auto it = maintenance.pending_fetches.find(seqno);
      if (
        seqno != pending_secret && it != maintenance.pending_fetches.end() &&
        it->second.store.expired())
      {
        maintenance.pending_fetches.erase(it);
      }
    }

    void update_store_raw_size(SeqNo seq, size_t new_size)
    {
      auto& stored_size = raw_store_sizes[seq];
      assert(!stored_size || stored_size == new_size);

      estimated_store_cache_size -= stored_size;
      estimated_store_cache_size += new_size;
      stored_size = new_size;
    }

    void fetch_entry_at(ccf::SeqNo seqno)
    {
      fetch_entries_range(seqno, seqno);
    }

    void fetch_entries_range(ccf::SeqNo from, ccf::SeqNo to)
    {
      LOG_TRACE_FMT("fetch_entries_range({}, {})", from, to);

      if (!ledger_reader->get_range(
            static_cast<::consensus::Index>(from),
            static_cast<::consensus::Index>(to),
            [this](::consensus::LedgerRangeResult&& result) {
              if (result.status == ::consensus::LedgerRangeStatus::NotFound)
              {
                handle_no_entry_range(result.from, result.to);
              }
              else if (
                result.status == ::consensus::LedgerRangeStatus::TooLarge)
              {
                LOG_FAIL_FMT(
                  "Ledger entry at {} exceeds the ledger range read budget "
                  "(ledger.max_read_size)",
                  result.from);
                handle_no_entry_range(result.from, result.to);
              }
              else
              {
                handle_ledger_entries(result.from, result.to, result.entries);
              }
            }))
      {
        LOG_FAIL_FMT(
          "Ledger rejected historical range read {} to {}", from, to);
      }
    }

    std::optional<ccf::SeqNo> fetch_supporting_secret_if_needed(
      ccf::SeqNo seqno)
    {
      auto [earliest_ledger_secret_seqno, earliest_ledger_secret] =
        earliest_secret_;
      CCF_ASSERT_FMT(
        earliest_ledger_secret != nullptr,
        "Can't fetch without knowing earliest");

      if (seqno >= earliest_ledger_secret_seqno)
      {
        return std::nullopt;
      }

      const auto previous =
        earliest_ledger_secret->previous_secret_stored_version;
      if (!previous.has_value())
      {
        throw std::logic_error(std::format(
          "Earliest known ledger secret at {} has no earlier secret stored "
          "version ({})",
          earliest_ledger_secret_seqno,
          seqno));
      }

      if (pending_secret != previous)
      {
        if (!maintenance.pending_fetches.contains(*previous))
        {
          fetch_entry_at(*previous);
          maintenance.pending_fetches[*previous].time_until_fetch =
            slow_fetch_threshold;
        }
        pending_secret = previous;
      }
      return pending_secret;
    }

    void process_deserialised_store(
      const StoreDetailsPtr& details,
      const ccf::kv::StorePtr& store,
      const ccf::crypto::Sha256Hash& entry_digest,
      ccf::SeqNo seqno,
      bool is_signature,
      ccf::ClaimsDigest&& claims_digest,
      const std::optional<ccf::crypto::Sha256Hash>& commit_evidence_digest)
    {
      const auto leaf =
        ccf::entry_leaf(entry_digest, commit_evidence_digest, claims_digest);

      // Only full deserialisation verifies the GCM tag and reads both domains.
      details->current_stage = StoreStage::Trusted;
      if (pending_secret == seqno)
      {
        // Keep retrying, but only for the secret
        maintenance.pending_fetches[seqno].store.reset();
      }
      else
      {
        maintenance.pending_fetches.erase(seqno);
      }
      details->has_commit_evidence = commit_evidence_digest.has_value();

      details->entry_digest = entry_digest;
      details->leaf = leaf;
      if (!claims_digest.empty())
      {
        details->claims_digest = std::move(claims_digest);
      }

      CCF_ASSERT_FMT(
        details->store == nullptr,
        "Cache already has store for seqno {}",
        seqno);
      details->store = store;

      // Every entry's TxID comes from the entry itself (validated against
      // this service's view history in handle_ledger_entry), including
      // signature transactions. Receipts and callers rely on this being the
      // view the transaction was committed in, not the view of whichever
      // signature later produced a receipt for it.
      details->transaction_id = store->current_txid();

      details->is_signature = is_signature;
      if (is_signature)
      {
        // Construct a signature receipt.
        // We do this whether it was requested or not, because we have all
        // the state to do so already, and it's simpler than constructing
        // the receipt _later_ for an already-fetched signature
        // transaction.
        const auto sig = get_signature(details->store);
        const auto cose_sigs = get_cose_signatures(details->store);
        const auto described_cose_sig =
          select_described_cose_signature(cose_sigs);
        if (sig.has_value())
        {
          details->receipt = std::make_shared<TxReceiptImpl>(
            sig->sig, cose_sigs, sig->root.h, nullptr, sig->node, sig->cert);
        }
        else if (described_cose_sig.has_value())
        {
          details->receipt = std::make_shared<TxReceiptImpl>(
            std::nullopt,
            cose_sigs,
            std::nullopt,
            nullptr,
            ccf::NodeId{},
            std::nullopt);
        }
        else
        {
          throw std::logic_error(
            std::format("Seqno {} is a signature of an unknown type", seqno));
        }
        details->receipt_ready_at =
          tasks::get_main_job_board().get_current_time();
      }
    }

    void update_awaited_secret(Request& request)
    {
      request.set_awaiting_ledger_secrets(
        fetch_supporting_secret_if_needed(request.first_requested_seqno()));
      if (request.awaiting_ledger_secrets.has_value())
      {
        return;
      }

      // All required secrets are known, so begin fetching any entries which
      // were waiting for them. The current reply may already contain one.
      for (auto& [seqno, details] : request.my_stores)
      {
        if (details != nullptr)
        {
          continue;
        }
        const auto it = all_stores.find(seqno);
        auto store_details =
          it == all_stores.end() ? nullptr : it->second.lock();
        if (store_details == nullptr)
        {
          store_details = std::make_shared<StoreDetails>();
          all_stores.insert_or_assign(it, seqno, store_details);
          maintenance.track(seqno, store_details);
        }
        details = store_details;
      }
    }

    void resume_secret_waiters(
      ccf::SeqNo seqno, const std::vector<CompoundHandle>& consumers)
    {
      for (const auto& handle : consumers)
      {
        ++last_reply_work.requests_visited;
        auto& request = requests.at(handle);

        // If this request was still waiting for a ledger secret, and this is
        // that secret
        if (
          request.awaiting_ledger_secrets.has_value() &&
          request.awaiting_ledger_secrets.value() == seqno)
        {
          LOG_TRACE_FMT(
            "{} is a ledger secret seqno this request was waiting for", seqno);

          update_awaited_secret(request);
        }
      }
    }

    void process_store_consumers(
      ccf::SeqNo seqno, const std::vector<CompoundHandle>& consumers)
    {
      for (const auto& handle : consumers)
      {
        auto& request = requests.at(handle);
        if (request.include_receipts)
        {
          const bool seqno_in_this_request =
            (request.my_stores.contains(seqno) ||
             request.supporting_signatures.contains(seqno));
          if (seqno_in_this_request)
          {
            auto added = request.populate_receipts(seqno);
            for (auto seq : added)
            {
              add_request_ref(seq, handle);
            }
          }
        }
      }
    }

    bool handle_encrypted_past_ledger_secret(
      const ccf::kv::StorePtr& store, LedgerSecretPtr encrypting_secret)
    {
      // Read encrypted secrets from store
      auto tx = store->create_read_only_tx();
      auto* encrypted_past_ledger_secret_handle =
        tx.ro<ccf::EncryptedLedgerSecretsInfo>(
          ccf::Tables::ENCRYPTED_PAST_LEDGER_SECRET);
      if (encrypted_past_ledger_secret_handle == nullptr)
      {
        return false;
      }

      auto encrypted_past_ledger_secret =
        encrypted_past_ledger_secret_handle->get();
      if (!encrypted_past_ledger_secret.has_value())
      {
        return false;
      }

      // Construct description and decrypted secret
      auto previous_ledger_secret =
        encrypted_past_ledger_secret->previous_ledger_secret;
      if (!previous_ledger_secret.has_value())
      {
        // The only write to this table that should not contain a previous
        // secret is the initial service open
        CCF_ASSERT_FMT(
          encrypted_past_ledger_secret->next_version.has_value() &&
            encrypted_past_ledger_secret->next_version.value() == 1,
          "Write to ledger secrets table at {} should contain a next_version "
          "of 1",
          store->current_version());
        return true;
      }

      if (previous_ledger_secret->version >= earliest_secret_.valid_from)
      {
        LOG_INFO_FMT(
          "Skipping redundant ledger secret with version of {} when the "
          "earliest known secret is from {}",
          previous_ledger_secret->version,
          earliest_secret_.valid_from);
        return true;
      }

      auto recovered_ledger_secret = std::make_shared<LedgerSecret>(
        ccf::decrypt_previous_ledger_secret_raw(
          encrypting_secret, previous_ledger_secret->encrypted_data),
        previous_ledger_secret->previous_secret_stored_version);

      // Add recovered secret to historical secrets
      historical_ledger_secrets->set_secret(
        previous_ledger_secret->version, std::move(recovered_ledger_secret));

      // Update earliest_secret
      CCF_ASSERT(
        previous_ledger_secret->version < earliest_secret_.valid_from, "");
      earliest_secret_ = historical_ledger_secrets->get_first();

      return true;
    }

    SeqNoCollection collection_from_single_range(
      ccf::SeqNo start_seqno, ccf::SeqNo end_seqno)
    {
      if (end_seqno < start_seqno)
      {
        throw std::logic_error(std::format(
          "Invalid range for historical query: end {} is before start {}",
          end_seqno,
          start_seqno));
      }

      SeqNoCollection c(start_seqno, end_seqno - start_seqno);
      return c;
    }

    std::vector<StatePtr> get_states_internal(
      const CompoundHandle& handle,
      const SeqNoCollection& seqnos,
      ExpiryDuration seconds_until_expiry,
      bool include_receipts)
    {
      std::scoped_lock guard(requests_lock);
      const auto& request =
        prepare_request(handle, seqnos, seconds_until_expiry, include_receipts);
      return get_trusted_states(request, seqnos);
    }

    Request& prepare_request(
      const CompoundHandle& handle,
      const SeqNoCollection& seqnos,
      ExpiryDuration seconds_until_expiry,
      bool include_receipts)
    {
      if (seqnos.empty())
      {
        throw std::logic_error(
          "Invalid range for historical query: Cannot request empty range");
      }

      // SeqNoCollection is ordered, so only the first can be 0
      if (seqnos.front() == ccf::SEQNO_UNKNOWN)
      {
        throw std::logic_error(std::format(
          "Invalid range for historical query: Cannot request seqno {}, the "
          "first transaction is at seqno 1",
          ccf::SEQNO_UNKNOWN));
      }

      if (
        seconds_until_expiry > std::chrono::duration_cast<ExpiryDuration>(
                                 std::chrono::milliseconds::max()) ||
        seconds_until_expiry < std::chrono::duration_cast<ExpiryDuration>(
                                 std::chrono::milliseconds::min()))
      {
        throw std::overflow_error(
          "Historical cache expiry duration is out of range");
      }
      const auto ms_until_expiry =
        std::chrono::duration_cast<std::chrono::milliseconds>(
          seconds_until_expiry);
      const auto expiry_at = add_cache_time(cache_time, ms_until_expiry);

      auto it = requests.find(handle);
      if (it == requests.end())
      {
        // This is a new handle - insert a newly created Request for it
        it = requests.emplace_hint(
          it,
          handle,
          Request(all_stores, maintenance, reply_consumers, handle));
      }
      else
      {
        expiry_order.erase({it->second.expiry_at, handle});
      }

      // Reset the expiry timer as this has just been requested
      it->second.expiry_at = expiry_at;
      expiry_order.insert({expiry_at, handle});

      lru_promote(handle);

      Request& request = it->second;

      update_earliest_known_ledger_secret();

      // Update this Request to represent the currently requested ranges
      auto [removed, added] = request.adjust_ranges(
        seqnos, include_receipts, earliest_secret_.valid_from);

      for (auto seq : removed)
      {
        remove_request_ref(seq, handle);
        maintenance.release(seq);
      }
      for (auto seq : added)
      {
        add_request_ref(seq, handle);
      }

      // If the earliest target entry cannot be deserialised with the earliest
      // known ledger secret, record the target seqno and begin fetching the
      // previous historical ledger secret.
      update_awaited_secret(request);

      return request;
    }

    std::vector<StatePtr> get_trusted_states(
      const Request& request, const SeqNoCollection& seqnos)
    {
      std::vector<StatePtr> trusted_states;

      for (auto seqno : seqnos)
      {
        auto target_details = request.get_store_details(seqno);
        if (
          target_details != nullptr &&
          target_details->current_stage == StoreStage::Trusted &&
          (!request.include_receipts || target_details->receipt != nullptr))
        {
          // Have this store, associated txid and receipt and trust it - add
          // it to return list
          StatePtr state = std::make_shared<State>(
            target_details->store,
            target_details->receipt,
            target_details->transaction_id);
          trusted_states.push_back(state);
        }
        else
        {
          // Still fetching this store or don't trust it yet, so range is
          // incomplete - return empty vector
          return {};
        }
      }

      return trusted_states;
    }

    std::vector<ccf::kv::ReadOnlyStorePtr> states_to_stores(
      const std::vector<StatePtr>& states)
    {
      std::vector<ccf::kv::ReadOnlyStorePtr> stores;
      stores.reserve(states.size());
      for (const auto& state : states)
      {
        stores.push_back(state->store);
      }
      return stores;
    }

  public:
    StateCacheImpl(
      ccf::kv::Store& store,
      const std::shared_ptr<ccf::LedgerSecrets>& secrets,
      std::shared_ptr<::consensus::AbstractLedgerReader> ledger_reader_) :
      source_store(store),
      source_ledger_secrets(secrets),
      ledger_reader(std::move(ledger_reader_)),
      historical_ledger_secrets(std::make_shared<ccf::LedgerSecrets>()),
      historical_encryptor(
        std::make_shared<ccf::NodeEncryptor>(historical_ledger_secrets))
    {}

    ccf::kv::ReadOnlyStorePtr get_store_at(
      const CompoundHandle& handle,
      ccf::SeqNo seqno,
      ExpiryDuration seconds_until_expiry)
    {
      auto range = get_store_range(handle, seqno, seqno, seconds_until_expiry);
      if (range.empty())
      {
        return nullptr;
      }

      return range[0];
    }

    ccf::kv::ReadOnlyStorePtr get_store_at(
      const CompoundHandle& handle, ccf::SeqNo seqno)
    {
      return get_store_at(handle, seqno, default_expiry_duration);
    }

    StatePtr get_state_at(
      const CompoundHandle& handle,
      ccf::SeqNo seqno,
      ExpiryDuration seconds_until_expiry)
    {
      auto range = get_state_range(handle, seqno, seqno, seconds_until_expiry);
      if (range.empty())
      {
        return nullptr;
      }

      return range[0];
    }

    StatePtr get_state_at(const CompoundHandle& handle, ccf::SeqNo seqno)
    {
      return get_state_at(handle, seqno, default_expiry_duration);
    }

    std::vector<ccf::kv::ReadOnlyStorePtr> get_store_range(
      const CompoundHandle& handle,
      ccf::SeqNo start_seqno,
      ccf::SeqNo end_seqno,
      ExpiryDuration seconds_until_expiry)
    {
      return states_to_stores(get_states_internal(
        handle,
        collection_from_single_range(start_seqno, end_seqno),
        seconds_until_expiry,
        false));
    }

    std::vector<ccf::kv::ReadOnlyStorePtr> get_store_range(
      const CompoundHandle& handle,
      ccf::SeqNo start_seqno,
      ccf::SeqNo end_seqno)
    {
      return get_store_range(
        handle, start_seqno, end_seqno, default_expiry_duration);
    }

    std::vector<StatePtr> get_state_range(
      const CompoundHandle& handle,
      ccf::SeqNo start_seqno,
      ccf::SeqNo end_seqno,
      ExpiryDuration seconds_until_expiry)
    {
      return get_states_internal(
        handle,
        collection_from_single_range(start_seqno, end_seqno),
        seconds_until_expiry,
        true);
    }

    std::vector<StatePtr> get_state_range(
      const CompoundHandle& handle,
      ccf::SeqNo start_seqno,
      ccf::SeqNo end_seqno)
    {
      return get_state_range(
        handle, start_seqno, end_seqno, default_expiry_duration);
    }

    std::vector<ccf::kv::ReadOnlyStorePtr> get_stores_for(
      const CompoundHandle& handle,
      const SeqNoCollection& seqnos,
      ExpiryDuration seconds_until_expiry)
    {
      return states_to_stores(
        get_states_internal(handle, seqnos, seconds_until_expiry, false));
    }

    std::vector<ccf::kv::ReadOnlyStorePtr> get_stores_for(
      const CompoundHandle& handle, const SeqNoCollection& seqnos)
    {
      return get_stores_for(handle, seqnos, default_expiry_duration);
    }

    std::vector<StatePtr> get_states_for(
      const CompoundHandle& handle,
      const SeqNoCollection& seqnos,
      ExpiryDuration seconds_until_expiry)
    {
      if (seqnos.empty())
      {
        throw std::runtime_error("Cannot request empty range");
      }
      return get_states_internal(handle, seqnos, seconds_until_expiry, true);
    }

    std::vector<StatePtr> get_states_for(
      const CompoundHandle& handle, const SeqNoCollection& seqnos)
    {
      return get_states_for(handle, seqnos, default_expiry_duration);
    }

    void set_default_expiry_duration(ExpiryDuration duration)
    {
      default_expiry_duration = duration;
    }

    void set_soft_cache_limit(CacheSize cache_limit)
    {
      soft_store_cache_limit = cache_limit;
    }

    void track_deletes_on_missing_keys(bool track)
    {
      track_deletes_on_missing_keys_v = track;
    }

    bool drop_cached_states(const CompoundHandle& handle)
    {
      std::scoped_lock guard(requests_lock);
      return erase_request(handle);
    }

    // Only the first lookup creates a request. Later checks must not renew
    // expiry or restart a failed/evicted request.
    // An empty optional means failure before the deadline. A null state
    // means no receipt was available in time (or we are still waiting).
    std::optional<StatePtr> poll_deferred(
      RequestHandle handle,
      SeqNo seqno,
      std::chrono::milliseconds deadline,
      std::shared_ptr<DeferredResult>& result_on_removal)
    {
      std::scoped_lock guard(requests_lock);
      const CompoundHandle key{RequestNamespace::Deferred, handle};
      const SeqNoCollection seqnos(seqno, 0);
      if (!result_on_removal)
      {
        auto& request =
          prepare_request(key, seqnos, std::chrono::minutes(2), true);
        result_on_removal = std::make_shared<DeferredResult>();
        request.result_on_removal = result_on_removal;
      }
      auto it = requests.find(key);
      if (it == requests.end())
      {
        if (result_on_removal->completed_at >= deadline)
        {
          return StatePtr{};
        }
        if (result_on_removal->state)
        {
          return std::make_shared<State>(*result_on_removal->state);
        }
        return std::nullopt;
      }
      const auto details = it->second.get_store_details(seqno);
      if (details && details->receipt && details->receipt_ready_at >= deadline)
      {
        // The deadline passed before the receipt was available.
        return StatePtr{};
      }
      auto states = get_trusted_states(it->second, seqnos);
      return states.empty() ? nullptr : states.front();
    }

    void fail_deferred_requests(SeqNo seqno)
    {
      for (const auto& handle : reply_consumers.snapshot(seqno))
      {
        if (handle.first == RequestNamespace::Deferred)
        {
          erase_request(handle);
        }
      }
    }

    bool handle_ledger_entry(ccf::SeqNo seqno, const std::vector<uint8_t>& data)
    {
      return handle_ledger_entry(seqno, data.data(), data.size());
    }

    bool handle_ledger_entry(ccf::SeqNo seqno, const uint8_t* data, size_t size)
    {
      std::scoped_lock guard(requests_lock);
      last_reply_work = {};
      const bool for_secret = pending_secret == seqno;
      std::vector<CompoundHandle> consumers;
      if (for_secret)
      {
        consumers = reply_consumers.snapshot(seqno);
        if (!deserialise_and_handle_secret_entry(seqno, data, size, consumers))
        {
          fail_deferred_requests(seqno);
          return false;
        }
      }

      // Recovering the key may just have unblocked a store for this seqno.
      // Reuse the reply bytes, never the temporary secret store.
      const auto it = all_stores.find(seqno);
      auto details = it == all_stores.end() ? nullptr : it->second.lock();
      if (details == nullptr || details->current_stage != StoreStage::Fetching)
      {
        // This reply is used up, so a later request must not wait for it
        forget_pending_fetch_if_expired(seqno);
        // Only a secret reply is expected without a fetching store.
        return for_secret;
      }

      ccf::kv::ApplyResult deserialise_result = ccf::kv::ApplyResult::FAIL;
      ccf::ClaimsDigest claims_digest;
      std::optional<ccf::crypto::Sha256Hash> commit_evidence_digest;
      auto store = deserialise_ledger_entry(
        seqno,
        data,
        size,
        deserialise_result,
        claims_digest,
        commit_evidence_digest);

      if (!validate_ledger_entry(seqno, store, deserialise_result))
      {
        fail_deferred_requests(seqno);
        return false;
      }

      if (!for_secret)
      {
        consumers = reply_consumers.snapshot(seqno);
        last_reply_work.requests_visited = consumers.size();
      }
      const auto entry_digest = ccf::crypto::Sha256Hash({data, size});
      process_deserialised_store(
        details,
        store,
        entry_digest,
        seqno,
        deserialise_result == ccf::kv::ApplyResult::PASS_SIGNATURE,
        std::move(claims_digest),
        commit_evidence_digest);
      details->raw_size = size;
      process_store_consumers(seqno, consumers);
      // A supporting reply can outlive its last accounting reference.
      if (store_to_requests.contains(seqno))
      {
        update_store_raw_size(seqno, size);
      }
      return true;
    }

  private:
    bool deserialise_and_handle_secret_entry(
      ccf::SeqNo seqno,
      const uint8_t* data,
      size_t size,
      const std::vector<CompoundHandle>& consumers)
    {
      ccf::kv::ApplyResult result = ccf::kv::ApplyResult::FAIL;
      ccf::ClaimsDigest claims_digest;
      std::optional<ccf::crypto::Sha256Hash> commit_evidence_digest;
      // A rekey stores the old secret in an entry encrypted with that same
      // secret, so we can't decrypt it yet. After a recovery, we already have
      // the entry's key, so authenticate it in full.
      const bool missing_entry_key = seqno < earliest_secret_.valid_from;
      const auto store = deserialise_ledger_entry(
        seqno,
        data,
        size,
        result,
        claims_digest,
        commit_evidence_digest,
        missing_entry_key);
      if (!validate_ledger_entry(seqno, store, result))
      {
        return false;
      }

      const auto& secret = earliest_secret_.secret;
      // A recovery opening may have rolled back since the fetch began.
      if (secret->previous_secret_stored_version == seqno)
      {
        handle_encrypted_past_ledger_secret(store, secret);
      }
      pending_secret.reset();
      resume_secret_waiters(seqno, consumers);
      return true;
    }

    bool validate_ledger_entry(
      ccf::SeqNo seqno,
      const ccf::kv::StorePtr& store,
      ccf::kv::ApplyResult result)
    {
      if (result == ccf::kv::ApplyResult::FAIL)
      {
        return false;
      }

      // Confirm this entry is from a precursor of the current state, and not
      // a fork
      const auto tx_id = store->current_txid();
      if (tx_id.seqno != seqno)
      {
        LOG_FAIL_FMT(
          "Corrupt ledger entry received - claims to be {} but is actually "
          "{}.{}",
          seqno,
          tx_id.view,
          tx_id.seqno);
        return false;
      }

      auto consensus = source_store.get_consensus();
      if (consensus == nullptr)
      {
        LOG_FAIL_FMT("No consensus on source store");
        return false;
      }

      const auto actual_view = consensus->get_view(seqno);
      if (actual_view != tx_id.view)
      {
        LOG_FAIL_FMT(
          "Ledger entry comes from fork - contains {}.{} but this service "
          "expected {}.{}",
          tx_id.view,
          tx_id.seqno,
          actual_view,
          seqno);
        return false;
      }

      if (result == ccf::kv::ApplyResult::PASS_SIGNATURE)
      {
        // Receipts are produced from the signature's tree, so the TxID a
        // signature declares for itself must be the TxID of the entry
        // which contains it
        const auto declared_txid = get_declared_signature_txid(store);
        if (declared_txid.has_value() && declared_txid.value() != tx_id)
        {
          LOG_FAIL_FMT(
            "Corrupt ledger entry received - signature at {}.{} declares "
            "itself to be {}",
            tx_id.view,
            tx_id.seqno,
            declared_txid->to_str());
          return false;
        }
      }
      return true;
    }

  public:
    bool handle_ledger_entries(
      ccf::SeqNo from_seqno, ccf::SeqNo to_seqno, const LedgerEntry& data)
    {
      return handle_ledger_entries(
        from_seqno, to_seqno, data.data(), data.size());
    }

    bool handle_ledger_entries(
      ccf::SeqNo from_seqno,
      ccf::SeqNo to_seqno,
      const uint8_t* data,
      size_t size)
    {
      LOG_TRACE_FMT("handle_ledger_entries({}, {})", from_seqno, to_seqno);

      auto seqno = from_seqno;
      bool all_accepted = true;
      while (size >= ccf::kv::serialised_entry_header_size && seqno <= to_seqno)
      {
        const auto header =
          serialized::peek<ccf::kv::SerialisedEntryHeader>(data, size);
        const auto whole_size =
          header.size + ccf::kv::serialised_entry_header_size;
        if (whole_size > size)
        {
          LOG_FAIL_FMT(
            "Corrupt ledger entry received at {} - claims to be {} bytes but "
            "only {} bytes remain",
            seqno,
            whole_size,
            size);
          break;
        }
        all_accepted &= handle_ledger_entry(seqno, data, whole_size);
        data += whole_size;
        size -= whole_size;
        ++seqno;
      }

      if (size != 0 || seqno != to_seqno + 1)
      {
        LOG_FAIL_FMT(
          "Claimed ledger entries: [{}, {}), actual [{}, {}]",
          from_seqno,
          to_seqno,
          from_seqno,
          seqno);
        // The prefix was processed normally. Only fail deferred callers
        // waiting on the unread suffix; polling callers can still retry.
        std::scoped_lock guard(requests_lock);
        auto& pending = maintenance.pending_fetches;
        auto it = pending.lower_bound(seqno);
        while (it != pending.end() && it->first <= to_seqno)
        {
          const auto failed = it->first;
          fail_deferred_requests(failed);
          it = pending.upper_bound(failed);
        }
        return false;
      }

      return all_accepted;
    }

    void handle_no_entry(ccf::SeqNo seqno)
    {
      handle_no_entry_range(seqno, seqno);
    }

    void handle_no_entry_range(ccf::SeqNo from_seqno, ccf::SeqNo to_seqno)
    {
      std::scoped_lock guard(requests_lock);

      LOG_TRACE_FMT("handle_no_entry_range({}, {})", from_seqno, to_seqno);

      for (auto seqno = from_seqno; seqno <= to_seqno; ++seqno)
      {
        const bool secret_missing = pending_secret == seqno;
        if (secret_missing || all_stores.contains(seqno))
        {
          // A late miss must not discard a completed deferred read. Polling
          // handles retain their existing invalidation behaviour.
          const bool pending = maintenance.pending_fetches.contains(seqno);
          for (const auto& handle : reply_consumers.snapshot(seqno))
          {
            if (pending || handle.first != RequestNamespace::Deferred)
            {
              erase_request(handle);
            }
          }
          if (secret_missing)
          {
            pending_secret.reset();
          }
          auto it = all_stores.find(seqno);
          if (it != all_stores.end() && it->second.expired())
          {
            all_stores.erase(it);
          }
          maintenance.pending_fetches.erase(seqno);
        }
      }
    }

    ccf::kv::StorePtr deserialise_ledger_entry(
      ccf::SeqNo seqno,
      const uint8_t* data,
      size_t size,
      ccf::kv::ApplyResult& result,
      ccf::ClaimsDigest& claims_digest,
      std::optional<ccf::crypto::Sha256Hash>& commit_evidence_digest,
      bool public_only = false)
    {
      // Create a new store and try to deserialise this entry into it
      ccf::kv::StorePtr store = std::make_shared<ccf::kv::Store>(
        true /* Make use of historical secrets */);

      // max_transaction_size is deliberately not set on this store. It is a
      // write-time limit, and historical queries must remain able to
      // reconstruct any entry which was validly written, including under a
      // previously larger or unset limit.

      // If this is older than the node's currently known ledger secrets, use
      // the historical encryptor (which should have older secrets)
      if (seqno < source_ledger_secrets->get_first().first)
      {
        store->set_encryptor(historical_encryptor);
      }
      else
      {
        store->set_encryptor(source_store.get_encryptor());
      }

      try
      {
        auto exec = store->deserialize({data, data + size}, public_only);
        if (exec == nullptr)
        {
          result = ccf::kv::ApplyResult::FAIL;
          return nullptr;
        }

        result = exec->apply(track_deletes_on_missing_keys_v);
        claims_digest = std::move(exec->consume_claims_digest());

        commit_evidence_digest =
          std::move(exec->consume_commit_evidence_digest());
      }
      catch (const std::exception& e)
      {
        LOG_FAIL_FMT(
          "Exception while attempting to deserialise entry {}: {}",
          seqno,
          e.what());
        result = ccf::kv::ApplyResult::FAIL;
      }

      return store;
    }

    size_t get_estimated_store_cache_size()
    {
      std::scoped_lock guard(requests_lock);
      return estimated_store_cache_size;
    }

    void tick(const std::chrono::milliseconds& elapsed_ms)
    {
      std::scoped_lock guard(requests_lock);

      cache_time = add_cache_time(cache_time, elapsed_ms);
      last_tick_work = {};

      // Drop requests whose deadline has passed, earliest first
      while (!expiry_order.empty() && cache_time >= expiry_order.begin()->first)
      {
        const auto entry = *expiry_order.begin();
        const auto& handle = entry.second;
        LOG_DEBUG_FMT(
          "Dropping expired historical query with handle {}", handle);
        if (!erase_request(handle))
        {
          LOG_FAIL_FMT("Expired handle {} has no matching request", handle);
        }
        // erase_request removes the entry for the request's own expiry_at.
        // Erasing the popped entry as well guarantees progress even if the
        // two ever disagree, rather than spinning on the dispatch thread.
        expiry_order.erase(entry);
        ++last_tick_work.requests_expired;
      }

      const auto requests_before_shrink = requests.size();
      lru_shrink_to_fit(soft_store_cache_limit);
      last_tick_work.requests_evicted =
        requests_before_shrink - requests.size();

      // Forget stores whose last owner was released since the previous tick.
      // A slot which has since been re-created for the same seqno is live, and
      // is left alone.
      for (const auto seqno : maintenance.released_seqnos)
      {
        ++last_tick_work.released_seqnos_checked;
        const auto it = all_stores.find(seqno);
        if (it != all_stores.end() && it->second.expired())
        {
          all_stores.erase(it);
          forget_pending_fetch_if_expired(seqno);
        }
      }
      maintenance.released_seqnos.clear();

      // Retry pending fetches, coalescing contiguous seqnos into ranges
      auto it = maintenance.pending_fetches.begin();
      std::optional<std::pair<ccf::SeqNo, ccf::SeqNo>> range_to_request =
        std::nullopt;
      while (it != maintenance.pending_fetches.end())
      {
        ++last_tick_work.pending_fetches_visited;
        auto& fetch = it->second;
        if (it->first != pending_secret && fetch.store.expired())
        {
          // Released while still being fetched
          const auto slot = all_stores.find(it->first);
          if (slot != all_stores.end() && slot->second.expired())
          {
            all_stores.erase(slot);
          }
          it = maintenance.pending_fetches.erase(it);
        }
        else
        {
          fetch.time_until_fetch -= elapsed_ms;
          if (fetch.time_until_fetch.count() <= 0)
          {
            fetch.time_until_fetch = slow_fetch_threshold;

            const auto seqno = it->first;
            if (auto range_val = range_to_request; range_val.has_value())
            {
              auto range = range_val.value();
              if (range.second + 1 == seqno)
              {
                range.second = seqno;
                range_to_request = range;
              }
              else
              {
                // Submit fetch for previously tracked range
                fetch_entries_range(range.first, range.second);
                // Track new range
                range_to_request = std::make_pair(seqno, seqno);
              }
            }
            else
            {
              // Track new range
              range_to_request = std::make_pair(seqno, seqno);
            }
          }

          ++it;
        }
      }

      if (auto range_val = range_to_request; range_val.has_value())
      {
        // Submit fetch for final tracked range
        auto range = range_val.value();
        fetch_entries_range(range.first, range.second);
      }
    }
  };

  class StateCache : public StateCacheImpl,
                     public AbstractStateCache,
                     public ccf::tasks::PeriodicTaskOwner
  {
  protected:
    CompoundHandle make_compound_handle(RequestHandle rh)
    {
      return {RequestNamespace::Application, rh};
    }

  public:
    template <typename... Ts>
    StateCache(Ts&&... ts) : StateCacheImpl(std::forward<Ts>(ts)...)
    {}

    void start_periodic_tick(
      ccf::tasks::JobBoard& job_board, std::chrono::milliseconds period)
    {
      schedule_periodic_task(
        job_board,
        period,
        [this](std::chrono::milliseconds elapsed) { tick(elapsed); },
        "Historical state cache tick");
    }

    ccf::kv::ReadOnlyStorePtr get_store_at(
      RequestHandle handle,
      ccf::SeqNo seqno,
      ExpiryDuration seconds_until_expiry) override
    {
      return StateCacheImpl::get_store_at(
        make_compound_handle(handle), seqno, seconds_until_expiry);
    }

    ccf::kv::ReadOnlyStorePtr get_store_at(
      RequestHandle handle, ccf::SeqNo seqno) override
    {
      return StateCacheImpl::get_store_at(make_compound_handle(handle), seqno);
    }

    StatePtr get_state_at(
      RequestHandle handle,
      ccf::SeqNo seqno,
      ExpiryDuration seconds_until_expiry) override
    {
      return StateCacheImpl::get_state_at(
        make_compound_handle(handle), seqno, seconds_until_expiry);
    }

    StatePtr get_state_at(RequestHandle handle, ccf::SeqNo seqno) override
    {
      return StateCacheImpl::get_state_at(make_compound_handle(handle), seqno);
    }

    std::vector<ccf::kv::ReadOnlyStorePtr> get_store_range(
      RequestHandle handle,
      ccf::SeqNo start_seqno,
      ccf::SeqNo end_seqno,
      ExpiryDuration seconds_until_expiry) override
    {
      return StateCacheImpl::get_store_range(
        make_compound_handle(handle),
        start_seqno,
        end_seqno,
        seconds_until_expiry);
    }

    std::vector<ccf::kv::ReadOnlyStorePtr> get_store_range(
      RequestHandle handle,
      ccf::SeqNo start_seqno,
      ccf::SeqNo end_seqno) override
    {
      return StateCacheImpl::get_store_range(
        make_compound_handle(handle), start_seqno, end_seqno);
    }

    std::vector<StatePtr> get_state_range(
      RequestHandle handle,
      ccf::SeqNo start_seqno,
      ccf::SeqNo end_seqno,
      ExpiryDuration seconds_until_expiry) override
    {
      return StateCacheImpl::get_state_range(
        make_compound_handle(handle),
        start_seqno,
        end_seqno,
        seconds_until_expiry);
    }

    std::vector<StatePtr> get_state_range(
      RequestHandle handle,
      ccf::SeqNo start_seqno,
      ccf::SeqNo end_seqno) override
    {
      return StateCacheImpl::get_state_range(
        make_compound_handle(handle), start_seqno, end_seqno);
    }

    std::vector<ccf::kv::ReadOnlyStorePtr> get_stores_for(
      RequestHandle handle,
      const SeqNoCollection& seqnos,
      ExpiryDuration seconds_until_expiry) override
    {
      return StateCacheImpl::get_stores_for(
        make_compound_handle(handle), seqnos, seconds_until_expiry);
    }

    std::vector<ccf::kv::ReadOnlyStorePtr> get_stores_for(
      RequestHandle handle, const SeqNoCollection& seqnos) override
    {
      return StateCacheImpl::get_stores_for(
        make_compound_handle(handle), seqnos);
    }

    std::vector<StatePtr> get_states_for(
      RequestHandle handle,
      const SeqNoCollection& seqnos,
      ExpiryDuration seconds_until_expiry) override
    {
      return StateCacheImpl::get_states_for(
        make_compound_handle(handle), seqnos, seconds_until_expiry);
    }

    std::vector<StatePtr> get_states_for(
      RequestHandle handle, const SeqNoCollection& seqnos) override
    {
      return StateCacheImpl::get_states_for(
        make_compound_handle(handle), seqnos);
    }

    void set_default_expiry_duration(ExpiryDuration duration) override
    {
      StateCacheImpl::set_default_expiry_duration(duration);
    }

    void set_soft_cache_limit(CacheSize cache_limit) override
    {
      StateCacheImpl::set_soft_cache_limit(cache_limit);
    }

    void track_deletes_on_missing_keys(bool track) override
    {
      StateCacheImpl::track_deletes_on_missing_keys(track);
    }

    bool drop_cached_states(RequestHandle handle) override
    {
      return StateCacheImpl::drop_cached_states(make_compound_handle(handle));
    }

    size_t get_estimated_store_cache_size() override
    {
      return StateCacheImpl::get_estimated_store_cache_size();
    }
  };
}
