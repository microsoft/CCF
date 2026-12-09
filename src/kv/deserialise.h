// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "apply_changes.h"
#include "ds/internal_logger.h"
#include "kv/claims.h"
#include "kv/committable_tx.h"
#include "kv/internal_table_names.h"
#include "kv/ledger_chunker_interface.h"
#include "kv_types.h"

#include <utility>
#include <vector>

namespace ccf::kv
{
  class ExecutionWrapperStore
  {
  public:
    virtual ~ExecutionWrapperStore() = default;

    virtual bool fill_maps(
      const std::vector<uint8_t>& data,
      bool public_only,
      ccf::kv::Version& v,
      ccf::kv::Term& view,
      ccf::kv::EntryFlags& entry_flags,
      ccf::kv::OrderedChanges& changes,
      ccf::kv::MapCollection& new_maps,
      ccf::ClaimsDigest& claims_digest,
      std::optional<ccf::crypto::Sha256Hash>& commit_evidence_digest) = 0;

    // committable is true when the entry is a signature, i.e. when applying
    // it yields ApplyResult::PASS_SIGNATURE
    virtual bool commit_deserialised(
      ccf::kv::OrderedChanges& changes,
      ccf::kv::Version v,
      ccf::kv::Term term,
      const MapCollection& new_maps,
      ccf::kv::ConsensusHookPtrs& hooks,
      bool track_deletes_on_missing_keys,
      bool committable) = 0;
  };

  class CFTExecutionWrapper : public AbstractExecutionWrapper
  {
  private:
    ExecutionWrapperStore* store;
    std::shared_ptr<TxHistory> history;
    std::shared_ptr<ILedgerChunker> chunker;
    const std::vector<uint8_t> data;
    bool public_only;
    ccf::kv::Version version{0};
    Term term{0};
    EntryFlags entry_flags{0};
    OrderedChanges changes;
    MapCollection new_maps;
    ccf::kv::ConsensusHookPtrs hooks;
    ccf::ClaimsDigest claims_digest;
    std::optional<ccf::crypto::Sha256Hash> commit_evidence_digest;

    const std::optional<TxID> expected_txid;

  public:
    CFTExecutionWrapper(
      ExecutionWrapperStore* store_,
      std::shared_ptr<TxHistory> history_,
      std::shared_ptr<ILedgerChunker> chunker_,
      const std::vector<uint8_t>& data_,
      bool public_only_,
      const std::optional<TxID>& expected_txid_) :
      store(store_),
      history(std::move(history_)),
      chunker(std::move(chunker_)),
      data(data_),
      public_only(public_only_),
      expected_txid(expected_txid_)
    {}

    ccf::ClaimsDigest&& consume_claims_digest() override
    {
      return std::move(claims_digest);
    }

    std::optional<ccf::crypto::Sha256Hash>&& consume_commit_evidence_digest()
      override
    {
      return std::move(commit_evidence_digest);
    }

    ApplyResult apply(bool track_deletes_on_missing_keys) override
    {
      if (!store->fill_maps(
            data,
            public_only,
            version,
            term,
            entry_flags,
            changes,
            new_maps,
            claims_digest,
            commit_evidence_digest))
      {
        return ApplyResult::FAIL;
      }

      if (expected_txid.has_value())
      {
        if (term != expected_txid->view || version != expected_txid->seqno)
        {
          LOG_FAIL_FMT(
            "TxID mismatch during deserialisation. Expected {}.{}, got {}.{}",
            expected_txid->view,
            expected_txid->seqno,
            term,
            version);
          return ApplyResult::FAIL;
        }
      }

      const bool signature_in = (changes.contains(ccf::Tables::SIGNATURES));
      const bool cose_signature_in =
        (changes.contains(ccf::Tables::COSE_SIGNATURES));
      const bool committable = signature_in || cose_signature_in;

      if (!store->commit_deserialised(
            changes,
            version,
            term,
            new_maps,
            hooks,
            track_deletes_on_missing_keys,
            committable))
      {
        return ApplyResult::FAIL;
      }
      auto success = ApplyResult::PASS;

      if (committable)
      {
        const bool merkle_tree_in =
          changes.contains(ccf::Tables::SERIALISED_MERKLE_TREE);
        switch (changes.size())
        {
          case 2:
          {
            if (merkle_tree_in && (cose_signature_in != signature_in))
            {
              break;
            }
          }
          case 3:
          {
            if (merkle_tree_in && cose_signature_in && signature_in)
            {
              break;
            }
          }
          default:
          {
            LOG_DEBUG_FMT(
              "Unexpected contents in signature transaction {}", version);
            return ApplyResult::FAIL;
          }
        }

        if (history)
        {
          if (!history->verify_root_signatures(version))
          {
            LOG_FAIL_FMT("Failed to deserialise");
            LOG_DEBUG_FMT(
              "Signature in transaction {} failed to verify", version);
            return ApplyResult::FAIL;
          }
        }
        success = ApplyResult::PASS_SIGNATURE;
      }

      auto search = changes.find(ccf::Tables::ENCRYPTED_PAST_LEDGER_SECRET);
      if (search != changes.end())
      {
        success = ApplyResult::PASS_ENCRYPTED_PAST_LEDGER_SECRET;
      }

      if (history)
      {
        history->append_entry(
          ccf::entry_leaf(data, commit_evidence_digest, claims_digest));
      }

      if (chunker)
      {
        chunker->append_entry_size(data.size());

        if (
          (std::to_underlying(entry_flags) &
           std::to_underlying(
             ccf::kv::EntryFlags::FORCE_LEDGER_CHUNK_BEFORE)) != 0)
        {
          chunker->produced_chunk_at(version - 1);
        }

        if (
          (std::to_underlying(entry_flags) &
           std::to_underlying(ccf::kv::EntryFlags::FORCE_LEDGER_CHUNK_AFTER)) !=
          0)
        {
          chunker->produced_chunk_at(version);
        }
      }

      return success;
    }

    ccf::kv::ConsensusHookPtrs& get_hooks() override
    {
      return hooks;
    }

    const std::vector<uint8_t>& get_entry() override
    {
      return data;
    }

    Term get_term() override
    {
      return term;
    }

    ccf::kv::Version get_index() override
    {
      return version;
    }
  };
}