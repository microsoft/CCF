// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/locking.h"
#include "ccf/entity_id.h"
#include "consensus/aft/cft.h"
#include "consensus/aft/cft_types.h"

#include <map>
#include <optional>
#include <vector>

namespace aft
{
  constexpr size_t ADDITIONAL_METADATA_SIZE = sizeof(bool) /* committable */ +
    sizeof(aft::Term) + sizeof(ccf::kv::Version);

  class LedgerStubProxy
  {
  protected:
    ccf::NodeId _id;

    ccf::ds::Mutex ledger_access;

  public:
    std::vector<std::vector<uint8_t>> ledger;
    uint64_t skip_count = 0;
    bool backlogged = false;

    bool is_backlogged() const
    {
      return backlogged;
    }

    LedgerStubProxy(const ccf::NodeId& id) : _id(id) {}

    virtual ~LedgerStubProxy() = default;

    virtual void init(Index idx, Index /* recovery_start_idx */)
    {
      ccf::ds::MutexGuard lock(ledger_access);

      // Entries up to idx were recovered from a snapshot, so are not held
      // here. Pad with empty entries so that later entries are stored at their
      // (1-based) index, as put_entry() expects.
      ledger.resize(idx);
    }

    virtual void put_entry(
      const std::vector<uint8_t>& original,
      bool globally_committable,
      ccf::kv::Term term,
      ccf::kv::Version index)
    {
      ccf::ds::MutexGuard lock(ledger_access);

      // The payload that we eventually deserialise must include the
      // ledger entry as well as the View and Index that identify it, and
      // whether this is committable. In the real entries, they are nested in
      // the payload and the IV. For test purposes, we just prefix them manually
      // (to mirror the deserialisation in LoggingStubStore::ExecutionWrapper).
      // We also size-prefix, so in a buffer of multiple of these messages we
      // can extract each with get_entry
      [[maybe_unused]] const size_t idx = ledger.size() + 1;
      assert(idx == index);
      auto additional_size =
        sizeof(size_t) /* size-prefix */ + ADDITIONAL_METADATA_SIZE;
      std::vector<uint8_t> combined(additional_size);
      {
        uint8_t* data = combined.data();
        serialized::write(
          data, additional_size, (ADDITIONAL_METADATA_SIZE + original.size()));
        serialized::write(data, additional_size, globally_committable);
        serialized::write(data, additional_size, term);
        serialized::write(data, additional_size, index);
      }

      combined.insert(combined.end(), original.begin(), original.end());

      ledger.push_back(combined);
    }

    void skip_entry(const uint8_t*& data, size_t& size)
    {
      get_entry(data, size);
      ++skip_count;
    }

    static std::vector<uint8_t> get_entry(const uint8_t*& data, size_t& size)
    {
      // Mirror the bounds-checking done by the real ledger
      // (consensus::LedgerEnclave::get_entry_size): malformed or truncated
      // entries must produce a std::logic_error, rather than reading out of
      // bounds, so that callers can distinguish this from a transport-level
      // truncation (serialized::InsufficientSpaceException).
      if (size < sizeof(size_t))
      {
        throw std::logic_error(std::format(
          "Cannot read ledger entry size: buffer contains {} bytes, but {} "
          "are required",
          size,
          sizeof(size_t)));
      }

      const auto entry_size = serialized::peek<size_t>(data, size);
      const auto available_size = size - sizeof(size_t);
      if (entry_size > available_size)
      {
        throw std::logic_error(std::format(
          "Cannot read ledger entry of size {} bytes from buffer containing "
          "{} bytes after the size prefix",
          entry_size,
          available_size));
      }

      serialized::skip(data, size, sizeof(size_t));
      std::vector<uint8_t> entry(data, data + entry_size);
      serialized::skip(data, size, entry_size);
      return entry;
    }

    std::optional<std::vector<uint8_t>> get_entry_by_idx(size_t idx)
    {
      ccf::ds::MutexGuard lock(ledger_access);

      // Ledger indices are 1-based, hence the -1
      if (idx > 0 && idx <= ledger.size())
      {
        return ledger[idx - 1];
      }

      return std::nullopt;
    }

    std::optional<std::vector<uint8_t>> get_raw_entry_by_idx(size_t idx)
    {
      auto data = get_entry_by_idx(idx);
      if (data.has_value())
      {
        // Remove the View and Index that were written during put_entry
        data->erase(
          data->begin(),
          data->begin() + sizeof(size_t) /* size prefix */ +
            ADDITIONAL_METADATA_SIZE);
      }

      return data;
    }

    std::optional<std::vector<uint8_t>> get_append_entries_payload(
      const aft::AppendEntries& ae)
    {
      std::vector<uint8_t> payload;

      for (auto idx = ae.prev_idx + 1; idx <= ae.idx; ++idx)
      {
        auto entry_opt = get_entry_by_idx(idx);
        if (!entry_opt.has_value())
        {
          return std::nullopt;
        }

        const auto& entry = *entry_opt;
        payload.insert(payload.end(), entry.begin(), entry.end());
      }

      return payload;
    }

    virtual void truncate(Index idx)
    {
      ledger.resize(idx);
    }

    void reset_skip_count()
    {
      skip_count = 0;
    }

    void commit(Index idx) {}
  };

  class ChannelStubProxy : public aft::ConsensusChannels
  {
  public:
    // Capture what is being sent out
    // Using a deque so we can both pop from the front and shuffle
    using MessageList =
      std::deque<std::pair<ccf::NodeId, std::vector<uint8_t>>>;
    MessageList messages;
    std::map<ccf::NodeId, std::pair<std::string, std::string>> node_addresses;

    // When set, send_consensus_message() reports failure (as channels permit)
    // and the message is not captured.
    bool fail_sends = false;

    ChannelStubProxy() {}

    size_t count_messages_with_type(CftMsgType type)
    {
      size_t count = 0;
      for (const auto& [nid, m] : messages)
      {
        const uint8_t* data = m.data();
        size_t size = m.size();

        if (serialized::peek<CftMsgType>(data, size) == type)
        {
          ++count;
        }
      }

      return count;
    }

    std::optional<std::vector<uint8_t>> pop_first(
      CftMsgType type, ccf::NodeId target)
    {
      for (auto it = messages.begin(); it != messages.end(); ++it)
      {
        const auto [nid, m] = *it;
        const uint8_t* data = m.data();
        size_t size = m.size();

        if (serialized::peek<CftMsgType>(data, size) == type)
        {
          if (target == nid)
          {
            messages.erase(it);
            return m;
          }
        }
      }

      return std::nullopt;
    }

    void associate_node_address(
      const ccf::NodeId& peer_id,
      const std::string& peer_hostname,
      const std::string& peer_service) override
    {
      node_addresses[peer_id] = {peer_hostname, peer_service};
    }

    bool send_consensus_message(
      const ccf::NodeId& to, const uint8_t* data, size_t size) override
    {
      if (fail_sends)
      {
        return false;
      }

      std::vector<uint8_t> m(data, data + size);
      messages.emplace_back(to, std::move(m));
      return true;
    }
  };

  enum class ReplicatedDataType
  {
    raw = 0,
    reconfiguration = 1,
    retired_committed = 2
  };
  DECLARE_JSON_ENUM(
    ReplicatedDataType,
    {{ReplicatedDataType::raw, "raw"},
     {ReplicatedDataType::reconfiguration, "reconfiguration"},
     {ReplicatedDataType::retired_committed, "retired_committed"}});

  struct ReplicatedData
  {
    ReplicatedDataType type;
    std::vector<uint8_t> data;
  };

  DECLARE_JSON_TYPE(ReplicatedData);
  DECLARE_JSON_REQUIRED_FIELDS(ReplicatedData, type, data);

  class ConfigurationChangeHook : public ccf::kv::ConsensusHook
  {
    ccf::kv::Configuration::Nodes
      new_configuration; // Absence of node means that node has been retired
    ccf::kv::Version version;

  public:
    ConfigurationChangeHook(
      ccf::kv::Configuration::Nodes new_configuration_,
      ccf::kv::Version version_) :
      new_configuration(new_configuration_),
      version(version_)
    {}

    void call(ccf::kv::ConfigurableConsensus* consensus) override
    {
      auto configuration = consensus->get_latest_configuration_unsafe();
      std::list<Configuration::Nodes::const_iterator> itrs;

      // Remove and track retired nodes
      for (auto it = configuration.begin(); it != configuration.end(); ++it)
      {
        if (new_configuration.find(it->first) == new_configuration.end())
        {
          itrs.push_back(it);
        }
      }
      for (auto it : itrs)
      {
        configuration.erase(it);
      }

      // Add new node to configuration
      for (const auto& [node_id, _] : new_configuration)
      {
        configuration[node_id] = {};
      }

      consensus->add_configuration(version, configuration);
    }
  };

  class RetiredCommittedHook : public ccf::kv::ConsensusHook
  {
    std::vector<ccf::kv::NodeId> node_ids;
    ccf::kv::Version version;

  public:
    RetiredCommittedHook(
      const ccf::kv::Configuration::Nodes& retired_committed,
      ccf::kv::Version version_) :
      version(version_)
    {
      for (const auto& [node_id, _] : retired_committed)
      {
        node_ids.push_back(node_id);
      }
    }

    void call(ccf::kv::ConfigurableConsensus* consensus) override
    {
      consensus->trace_retired_committed_tx(version, node_ids);
    }
  };

  using RCHook =
    std::function<void(Index, const std::vector<ccf::kv::NodeId>&)>;

  class LoggingStubStore
  {
  protected:
    ccf::NodeId _id;
    RCHook set_retired_committed_hook;

  public:
    LoggingStubStore(ccf::NodeId id) : _id(id) {}

    virtual ~LoggingStubStore() = default;

    virtual void set_set_retired_committed_hook(
      RCHook set_retired_committed_hook_)
    {
      set_retired_committed_hook = set_retired_committed_hook_;
    }

    virtual void compact(Index i) {}

    virtual void rollback(const ccf::TxID& tx_id, Term t) {}

    virtual void initialise_term(Term t) {}

    bool local_writes_enabled = true;

    virtual bool disable_local_writes()
    {
      return std::exchange(local_writes_enabled, false);
    }

    virtual void enable_local_writes()
    {
      local_writes_enabled = true;
    }

    ccf::kv::Version current_version()
    {
      return ccf::kv::NoVersion;
    }

    class ExecutionWrapper : public ccf::kv::AbstractExecutionWrapper
    {
    private:
      ccf::kv::ConsensusHookPtrs hooks;
      aft::Term term;
      ccf::kv::Version index;
      std::vector<uint8_t> entry;
      ccf::ClaimsDigest claims_digest;
      std::optional<ccf::crypto::Sha256Hash> commit_evidence_digest =
        std::nullopt;
      ccf::kv::ApplyResult result;

    public:
      ExecutionWrapper(
        const std::vector<uint8_t>& data_,
        const std::optional<ccf::TxID>& expected_txid,
        ccf::kv::ConsensusHookPtrs&& hooks_) :
        hooks(std::move(hooks_))
      {
        const uint8_t* data = data_.data();
        auto size = data_.size();

        const auto committable = serialized::read<bool>(data, size);
        term = serialized::read<aft::Term>(data, size);
        index = serialized::read<ccf::kv::Version>(data, size);
        entry = serialized::read(data, size, size);

        result = committable ? ccf::kv::ApplyResult::PASS_SIGNATURE :
                               ccf::kv::ApplyResult::PASS;

        if (expected_txid.has_value())
        {
          if (term != expected_txid->view || index != expected_txid->seqno)
          {
            result = ccf::kv::ApplyResult::FAIL;
          }
        }
      }

      ccf::ClaimsDigest&& consume_claims_digest() override
      {
        return std::move(claims_digest);
      }

      std::optional<ccf::crypto::Sha256Hash>&& consume_commit_evidence_digest()
        override
      {
        return std::move(commit_evidence_digest);
      }

      ccf::kv::ApplyResult apply(bool track_deletes_on_missing_keys) override
      {
        return result;
      }

      ccf::kv::ConsensusHookPtrs& get_hooks() override
      {
        return hooks;
      }

      const std::vector<uint8_t>& get_entry() override
      {
        return entry;
      }

      Term get_term() override
      {
        return term;
      }

      ccf::kv::Version get_index() override
      {
        return index;
      }
    };

    virtual std::unique_ptr<ccf::kv::AbstractExecutionWrapper> deserialize(
      const std::vector<uint8_t>& data,
      bool public_only = false,
      const std::optional<ccf::TxID>& expected_txid = std::nullopt)
    {
      ccf::kv::ConsensusHookPtrs hooks = {};
      return std::make_unique<ExecutionWrapper>(
        data, expected_txid, std::move(hooks));
    }

    bool flag_enabled(ccf::kv::AbstractStore::StoreFlag)
    {
      return false;
    }
  };

  class LoggingStubStoreConfig : public LoggingStubStore
  {
  public:
    std::vector<std::pair<Index, nlohmann::json>> retired_committed_entries =
      {};

    LoggingStubStoreConfig(ccf::NodeId id) : LoggingStubStore(id) {}

    // Emulate NodeState::on_nodes_global_commit with transaction versions.
    virtual void compact(Index i) override
    {
      for (auto& [version, configuration] : retired_committed_entries)
      {
        if (version <= i)
        {
          std::vector<ccf::kv::NodeId> retired_committed_node_ids;
          for (auto& [node_id, _] : configuration.items())
          {
            retired_committed_node_ids.push_back(node_id);
          }
          set_retired_committed_hook(version, retired_committed_node_ids);
        }
        else
        {
          break;
        }
      }
      retired_committed_entries.erase(
        std::remove_if(
          retired_committed_entries.begin(),
          retired_committed_entries.end(),
          [i](const auto& entry) { return entry.first <= i; }),
        retired_committed_entries.end());
    }

    virtual void rollback(const ccf::TxID& tx_id, Term t) override
    {
      retired_committed_entries.erase(
        std::remove_if(
          retired_committed_entries.begin(),
          retired_committed_entries.end(),
          [tx_id](const auto& entry) { return entry.first > tx_id.seqno; }),
        retired_committed_entries.end());
    }

    virtual std::unique_ptr<ccf::kv::AbstractExecutionWrapper> deserialize(
      const std::vector<uint8_t>& data,
      bool public_only = false,
      const std::optional<ccf::TxID>& expected_txid = std::nullopt) override
    {
      // Set reconfiguration hook if there are any new nodes
      // Read wrapping term and version
      auto data_ = data.data();
      auto size = data.size();
      serialized::read<bool>(data_, size);
      serialized::read<aft::Term>(data_, size);
      auto version = serialized::read<ccf::kv::Version>(data_, size);
      ReplicatedData r = nlohmann::json::parse(std::span{data_, size});
      ccf::kv::ConsensusHookPtrs hooks = {};
      if (r.type == ReplicatedDataType::reconfiguration)
      {
        ccf::kv::Configuration::Nodes configuration =
          nlohmann::json::parse(r.data);
        auto hook = std::make_unique<aft::ConfigurationChangeHook>(
          configuration, version);
        hooks.push_back(std::move(hook));
      }
      if (r.type == ReplicatedDataType::retired_committed)
      {
        ccf::kv::Configuration::Nodes configuration =
          nlohmann::json::parse(r.data);
        retired_committed_entries.emplace_back(version, configuration);
        hooks.push_back(
          std::make_unique<aft::RetiredCommittedHook>(configuration, version));
      }

      return std::make_unique<ExecutionWrapper>(
        data, expected_txid, std::move(hooks));
    }
  };

}