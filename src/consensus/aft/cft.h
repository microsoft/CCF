// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/locking.h"
#include "ccf/reconfiguration_type.h"
#include "ccf/tx_id.h"
#include "ccf/tx_status.h"
#include "cft_trace_msgpack.h"
#include "cft_types.h"
#include "consensus/aft/cft_types.h"
#include "consensus/aft/commit_observer.h"
#include "consensus/aft/consensus_channels.h"
#include "ds/ccf_assert.h"
#include "ds/internal_logger.h"
#include "ds/serialized.h"
#include "impl/state.h"
#include "kv/kv_types.h"
#include "service/tables/signatures.h"
#include "tasks/periodic_task_owner.h"

#include <algorithm>
#include <atomic>
#include <format>
#include <functional>
#include <list>
#include <map>
#include <random>
#include <shared_mutex>
#include <unordered_map>
#include <utility>
#include <vector>

#ifdef VERBOSE_CFT_LOGGING
#  define CFT_TRACE_FMT(s, ...) \
    CCF_LOG_FMT(TRACE, "cft") \
    ("{} | {} | {} | " s, \
     state->node_id, \
     state->leadership_state.load(), \
     state->membership_state __VA_OPT__(, ) __VA_ARGS__)
#  define CFT_DEBUG_FMT(s, ...) \
    CCF_LOG_FMT(DEBUG, "cft") \
    ("{} | {} | {} | " s, \
     state->node_id, \
     state->leadership_state.load(), \
     state->membership_state __VA_OPT__(, ) __VA_ARGS__)
#  define CFT_INFO_FMT(s, ...) \
    CCF_LOG_FMT(INFO, "cft") \
    ("{} | {} | {} | " s, \
     state->node_id, \
     state->leadership_state.load(), \
     state->membership_state __VA_OPT__(, ) __VA_ARGS__)
#  define CFT_FAIL_FMT(s, ...) \
    CCF_LOG_FMT(FAIL, "cft") \
    ("{} | {} | {} | " s, \
     state->node_id, \
     state->leadership_state.load(), \
     state->membership_state __VA_OPT__(, ) __VA_ARGS__)
#else
#  define CFT_TRACE_FMT LOG_TRACE_FMT
#  define CFT_DEBUG_FMT LOG_DEBUG_FMT
#  define CFT_INFO_FMT LOG_INFO_FMT
#  define CFT_FAIL_FMT LOG_FAIL_FMT
#endif

#define LOG_ROLLBACK_INFO_FMT CCF_LOG_FMT(INFO, "rollback")

namespace aft
{
  using Configuration = ccf::kv::Configuration;

  template <class LedgerProxy>
  class Aft : public ccf::kv::Consensus, public ccf::tasks::PeriodicTaskOwner
  {
  private:
    struct NodeState
    {
      Configuration::NodeInfo node_info;

      // the highest index sent to the node
      Index sent_idx = 0;

      // the highest matching index with the node that was confirmed
      Index match_idx = 0;

      // timeout tracking the last time an ack was received from the node
      std::chrono::milliseconds last_ack_timeout{0};

      NodeState() = default;

      NodeState(
        Configuration::NodeInfo node_info_,
        Index sent_idx_,
        Index match_idx_ = 0) :
        node_info(std::move(node_info_)),
        sent_idx(sent_idx_),
        match_idx(match_idx_),
        last_ack_timeout(0)
      {}
    };

    // Persistent
    std::unique_ptr<Store> store;

    // Volatile
    std::optional<ccf::NodeId> voted_for = std::nullopt;
    std::optional<ccf::NodeId> leader_id = std::nullopt;

    // Keep track of votes in each active configuration
    struct Votes
    {
      std::unordered_set<ccf::NodeId> votes;
      size_t quorum = 0;
    };

    std::map<Index, Votes> votes_for_me;

    std::chrono::milliseconds timeout_elapsed;

    // When this node receives append entries from a new primary, it may need to
    // roll back a committable but uncommitted suffix it holds. The
    // new primary dictates the index where this suffix begins. CFT
    // requires this to be at least as high as the highest
    // commit index reported by the previous primary. The window in which this
    // rollback could be accepted is minimised to avoid unnecessary
    // retransmissions - this node only executes this rollback instruction on
    // the first append entries after it became a follower. As with any append
    // entries, the initial index will not advance until this node acks.
    bool is_new_follower = false;

    // When this node becomes primary, they should produce a new signature in
    // the current view. This signature is the first thing they may commit, as
    // they cannot confirm commit of anything from a previous view (Raft paper
    // section 5.4.2). This bool is true from the point this node becomes
    // primary, until it sees a committable entry
    bool should_sign = false;

    std::shared_ptr<aft::State> state;

    // Timeouts
    std::chrono::milliseconds request_timeout;
    std::chrono::milliseconds election_timeout;
    size_t max_uncommitted_tx_count;
    bool ticking = false;

    // Configurations
    std::list<Configuration> configurations;
    // Union of other nodes (i.e. all nodes but us) in each active
    // configuration, plus those that are retired, but for which
    // the persistence of retirement knowledge is not yet established,
    // i.e. Completed but not RetiredCommitted, or deleted, but whose deletion
    // is not yet globally committed.
    // This should be used for diagnostic or broadcasting
    // messages but _not_ for counting quorums, which should be done for each
    // active configuration.
    // Ordered so that iteration, including successor selection in
    // find_successor(), is deterministic.
    std::map<ccf::NodeId, NodeState> all_other_nodes;

    // Called on the primary to remove retired nodes from the store
    std::function<void()> retired_node_cleanup;

    std::shared_ptr<CommitObserver> commit_observer;

    size_t entry_size_not_limited = 0;
    size_t entry_count = 0;
    Index entries_batch_size = 20;
    static constexpr int batch_window_size = 100;
    int batch_window_sum = 0;

    // When this is set, only public domain is deserialised when receiving
    // append entries
    bool public_only = false;

    // Whether this has set the Store's term, which can only be initialised
    // once, and must later be updated by rollback.
    bool store_term_initialised = false;

    // Fences local writers (CommittableTx::commit(), Store::next_txid() and
    // Store::commit()) against this node's role changing. Local writers hold
    // it shared, through a permit, while they apply writes to the KV, and
    // again, through a separate permit, while they publish them to the history.
    // update_local_writes() takes it exclusively, under state->lock. Lock
    // order: commit_lock -> state->lock -> role_rwlock -> maps_lock ->
    // version_lock -> history lock. It must never be held across a call that
    // takes state->lock, such as replicate(), nor acquired recursively.
    ccf::ds::SharedMutex role_rwlock;
    // std::shared_mutex may prefer readers, so a steady stream of local
    // writers could starve update_local_writes(), which waits for role_rwlock
    // while holding state->lock. It sets this before it waits, and local
    // writers which see it are refused without taking role_rwlock, so it only
    // waits for writers which checked the flag before it was set.
    std::atomic<bool> role_change_pending = false;
    // Whether local writes are accepted. Only modified by
    // update_local_writes(), with role_rwlock held exclusively.
    std::atomic<bool> local_writes_open = false;

    // Randomness
    std::uniform_int_distribution<int> distrib;
    std::default_random_engine rand;

    // AppendEntries messages are currently constrained to only contain entries
    // from a single term, so that the receiver can know the term of each entry
    // pre-deserialisation, without an additional header.
    static constexpr size_t max_terms_per_append_entries = 1;

  public:
    static constexpr size_t append_entries_size_limit = 20000;
    std::unique_ptr<LedgerProxy> ledger;
    std::shared_ptr<ConsensusChannels> channels;

    Aft(
      const ccf::consensus::Configuration& settings_,
      std::unique_ptr<Store> store_,
      std::unique_ptr<LedgerProxy> ledger_,
      std::shared_ptr<ConsensusChannels> channels_,
      std::shared_ptr<aft::State> state_,
      std::function<void()> retired_node_cleanup_,
      std::shared_ptr<CommitObserver> commit_observer_ = nullptr,
      bool public_only_ = false) :
      store(std::move(store_)),

      timeout_elapsed(0),

      state(std::move(state_)),

      request_timeout(settings_.message_timeout),
      election_timeout(settings_.election_timeout),
      max_uncommitted_tx_count(settings_.max_uncommitted_tx_count),

      retired_node_cleanup(std::move(retired_node_cleanup_)),
      commit_observer(std::move(commit_observer_)),

      public_only(public_only_),

      distrib(0, (int)election_timeout.count() / 2),
      rand((int)(uintptr_t)this),

      ledger(std::move(ledger_)),
      channels(std::move(channels_))
    {}

    ~Aft() override = default;

    void register_periodic_tasks(
      ccf::tasks::JobBoard& job_board, std::chrono::milliseconds period)
    {
      schedule_periodic_task(
        job_board,
        period,
        [this](std::chrono::milliseconds elapsed) { periodic(elapsed); },
        "Consensus maintenance");
    }

    std::optional<ccf::NodeId> primary() override
    {
      // leader_id is written under state->lock, and unlike is_primary() this
      // is not called from Store::commit() under the KV version lock, so it
      // can be read under the lock rather than made atomic. std::optional<
      // NodeId> could not be made atomic in any case.
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);
      return leader_id;
    }

    ccf::NodeId id() override
    {
      return state->node_id;
    }

    bool is_primary() override
    {
      return state->leadership_state.load() == ccf::kv::LeadershipState::Leader;
    }

    bool is_candidate() override
    {
      return state->leadership_state.load() ==
        ccf::kv::LeadershipState::Candidate;
    }

    bool can_replicate() override
    {
      std::unique_lock<ccf::ds::Mutex> guard(state->lock);
      return can_replicate_unsafe();
    }

    /**
     * Returns true if local ledger backlog or the uncommitted transaction
     * count reaches its configured threshold, regardless of the node's role.
     */
    bool should_apply_backpressure() override
    {
      if (ledger->is_backlogged())
      {
        return true;
      }
      if (max_uncommitted_tx_count == 0)
      {
        return false;
      }
      std::unique_lock<ccf::ds::Mutex> guard(state->lock);
      return state->last_idx - state->commit_idx >= max_uncommitted_tx_count;
    }

    Consensus::SignatureDisposition get_signature_disposition() override
    {
      std::unique_lock<ccf::ds::Mutex> guard(state->lock);
      if (can_sign_unsafe())
      {
        if (should_sign)
        {
          return Consensus::SignatureDisposition::SHOULD_SIGN;
        }
        return Consensus::SignatureDisposition::CAN_SIGN;
      }
      return Consensus::SignatureDisposition::CANT_REPLICATE;
    }

    bool is_backup() override
    {
      return state->leadership_state.load() ==
        ccf::kv::LeadershipState::Follower;
    }

    bool is_active() const
    {
      return state->membership_state == ccf::kv::MembershipState::Active;
    }

    bool is_retired() const
    {
      return state->membership_state == ccf::kv::MembershipState::Retired;
    }

    bool is_retired_committed() const
    {
      return state->membership_state == ccf::kv::MembershipState::Retired &&
        state->retirement_phase == ccf::kv::RetirementPhase::RetiredCommitted;
    }

    void trace_retired_committed_tx(
      ccf::SeqNo seqno, const std::vector<ccf::kv::NodeId>& node_ids) override
    {
      for (const auto& node_id : node_ids)
      {
        trace::retired_committed_tx(
          state->node_id.value(), seqno, node_id.value());
      }
    }

    ccf::kv::LocalWritePermit acquire_local_write_permit() override
    {
      if (role_change_pending.load())
      {
        return {};
      }
      std::shared_lock<ccf::ds::SharedMutex> guard(role_rwlock);
      const auto writable = local_writes_open.load();
      return {std::move(guard), writable};
    }

    bool local_writes_enabled() override
    {
      return local_writes_open.load();
    }

    void set_retired_committed(
      ccf::SeqNo seqno, const std::vector<ccf::kv::NodeId>& node_ids) override
    {
      bool self_retired_committed = false;
      for (const auto& node_id : node_ids)
      {
        if (id() == node_id)
        {
          self_retired_committed = true;
        }
        else
        {
          // Once a node's retired_committed status is itself committed, all
          // future primaries in the network must be aware its retirement is
          // committed, and so no longer need any communication with it to
          // advance commit. No further communication with this node is needed.
          all_other_nodes.erase(node_id);
          CFT_INFO_FMT("Removed {} from nodes known to consensus", node_id);
        }
      }

      // Forget the whole batch before nominating a successor.
      if (self_retired_committed)
      {
        CCF_ASSERT(
          state->membership_state == ccf::kv::MembershipState::Retired,
          "Node is not retired, cannot become retired committed");
        CCF_ASSERT(
          state->retirement_phase == ccf::kv::RetirementPhase::Completed,
          "Node is not retired, cannot become retired committed");
        state->retired_committed_idx = seqno;
        become_retired(seqno, ccf::kv::RetirementPhase::RetiredCommitted);
      }
    }

    void remove_deleted_nodes(
      ccf::SeqNo seqno, const std::vector<ccf::kv::NodeId>& node_ids) override
    {
      // Nodes deleted without being retired, such as the previous service's
      // nodes during a recovery.
      for (const auto& node_id : node_ids)
      {
        // A deleted node may have rejoined with the same identity and been
        // trusted again, in a configuration later than the deletion. It is
        // then an active peer, and must remain known to CFT.
        const auto in_later_configuration = std::any_of(
          configurations.begin(),
          configurations.end(),
          [&](const Configuration& c) {
            return c.idx > seqno && c.nodes.contains(node_id);
          });
        if (in_later_configuration)
        {
          CFT_INFO_FMT(
            "Node {} deleted at {} is present in a later configuration, "
            "keeping it known to consensus",
            node_id,
            seqno);
          continue;
        }

        if (all_other_nodes.erase(node_id) != 0)
        {
          CFT_INFO_FMT(
            "Removed deleted node {} from nodes known to consensus at {}",
            node_id,
            seqno);
        }
      }
    }

    Index last_committable_index() const
    {
      return state->committable_indices.empty() ?
        state->commit_idx :
        state->committable_indices.back();
    }

    // Returns the highest committable index which is not greater than the
    // given idx.
    std::optional<Index> find_highest_possible_committable_index(
      Index idx) const
    {
      const auto it = std::upper_bound(
        state->committable_indices.rbegin(),
        state->committable_indices.rend(),
        idx,
        [](const auto& l, const auto& r) { return l >= r; });
      if (it == state->committable_indices.rend())
      {
        return std::nullopt;
      }

      return *it;
    }

    void compact_committable_indices(Index idx)
    {
      while (!state->committable_indices.empty() &&
             (state->committable_indices.front() <= idx))
      {
        state->committable_indices.pop_front();
      }
    }

    void enable_all_domains() override
    {
      // When receiving append entries as a follower, all security domains will
      // be deserialised
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);
      public_only = false;
    }

    void force_become_primary() override
    {
      // This is unsafe and should only be called when the node is certain
      // there is no leader and no other node will attempt to force leadership.
      if (leader_id.has_value())
      {
        throw std::logic_error(
          "Can't force leadership if there is already a leader");
      }

      std::lock_guard<ccf::ds::Mutex> guard(state->lock);
      state->current_view += starting_view_change;
      become_leader();
    }

    void force_become_primary(
      Index index,
      Term term,
      const std::vector<Index>& terms,
      Index commit_idx_) override
    {
      // This is unsafe and should only be called when the node is certain
      // there is no leader and no other node will attempt to force leadership.
      if (leader_id.has_value())
      {
        throw std::logic_error(
          "Can't force leadership if there is already a leader");
      }

      std::lock_guard<ccf::ds::Mutex> guard(state->lock);
      state->current_view = term;
      state->last_idx = index;
      state->commit_idx = commit_idx_;
      state->view_history.initialise(terms);
      state->view_history.update(index, term);
      state->current_view += starting_view_change;
      become_leader();
    }

    void init_as_backup(
      Index index,
      Term term,
      const std::vector<Index>& term_history,
      Index recovery_start_index = 0) override
    {
      // This should only be called when the node resumes from a snapshot and
      // before it has received any append entries.
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);

      trace::init_as_backup(*state, index, term);

      state->last_idx = index;
      state->commit_idx = index;

      state->view_history.initialise(term_history);

      ledger->init(index, recovery_start_index);

      become_aware_of_new_term(term);
    }

    Index get_last_idx()
    {
      return state->last_idx;
    }

    Index get_committed_seqno() override
    {
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);
      return get_commit_idx_unsafe();
    }

    Term get_view() override
    {
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);
      return state->current_view;
    }

    std::pair<Term, Index> get_committed_txid() override
    {
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);
      ccf::SeqNo commit_idx = get_commit_idx_unsafe();
      return {get_term_internal(commit_idx), commit_idx};
    }

    Term get_view(Index idx) override
    {
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);
      return get_term_internal(idx);
    }

    std::vector<Index> get_view_history(Index idx) override
    {
      // This should only be called when the spin lock is held.
      return state->view_history.get_history_until(idx);
    }

    std::vector<Index> get_view_history_since(Index idx) override
    {
      // This should only be called when the spin lock is held.
      return state->view_history.get_history_since(idx);
    }

    bool has_signed_active_configs() const
    {
      const auto signed_idx = last_committable_index();
      return std::any_of(
        configurations.begin(),
        configurations.end(),
        [signed_idx](const Configuration& conf) {
          return conf.idx <= signed_idx;
        });
    }

    // Active-configuration peers eligible to vote in an election: only
    // configurations covered by a signature participate in election quorums.
    std::set<ccf::NodeId> other_nodes_in_signed_active_configs() const
    {
      std::set<ccf::NodeId> nodes;
      const auto signed_idx = last_committable_index();

      for (auto const& conf : configurations)
      {
        if (conf.idx <= signed_idx)
        {
          for (auto const& [node_id, _] : conf.nodes)
          {
            if (node_id != state->node_id)
            {
              nodes.insert(node_id);
            }
          }
        }
      }

      return nodes;
    }

    // Not to be confused with all_other_nodes, which includes retired completed
    // nodes. Used when becoming a leader to decide whether to advance commit,
    // and on rollback to clean up all_other_nodes.
    std::set<ccf::NodeId> other_nodes_in_active_configs() const
    {
      std::set<ccf::NodeId> nodes;

      for (auto const& conf : configurations)
      {
        for (auto const& [node_id, _] : conf.nodes)
        {
          if (node_id != state->node_id)
          {
            nodes.insert(node_id);
          }
        }
      }

      return nodes;
    }

    void add_configuration(
      Index idx, const ccf::kv::Configuration::Nodes& conf) override
    {
      CFT_DEBUG_FMT(
        "Configurations: add new configuration at {}: {{{}}}", idx, conf);

      // A configuration with no nodes has no quorum, so nothing could be
      // committed once it is active. Refuse it on any node, before appending
      // the entry or adopting it.
      if (conf.empty())
      {
        CFT_FAIL_FMT("Refusing configuration at {}: it has no nodes", idx);
        throw std::logic_error(
          std::format("Configuration at {} has no nodes", idx));
      }

      trace::add_configuration(*state, configurations, idx, conf, idx);

      // Detect when we are retired by observing a configuration
      // from which we are absent following a configuration in which
      // we were included. Note that this relies on retirement being
      // a final state, and node identities never being re-used.
      if (
        !configurations.empty() &&
        configurations.back().nodes.contains(state->node_id) &&
        !conf.contains(state->node_id))
      {
        become_retired(idx, ccf::kv::RetirementPhase::Ordered);
      }

      if (configurations.empty() || conf != configurations.back().nodes)
      {
        Configuration new_config = {idx, conf, idx};
        configurations.push_back(new_config);

        create_and_remove_node_state();
      }
    }

    void start_ticking()
    {
      ticking = true;
      using namespace std::chrono_literals;
      timeout_elapsed = 0ms;
      CFT_INFO_FMT("Election timer has become active");
    }

    void reset_last_ack_timeouts()
    {
      for (auto& node : all_other_nodes)
      {
        using namespace std::chrono_literals;
        node.second.last_ack_timeout = 0ms;
      }
    }

    Configuration::Nodes get_latest_configuration_unsafe() const override
    {
      if (configurations.empty())
      {
        return {};
      }

      return configurations.back().nodes;
    }

    Configuration::Nodes get_latest_configuration() override
    {
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);
      return get_latest_configuration_unsafe();
    }

    ccf::kv::ConsensusDetails get_details() override
    {
      ccf::kv::ConsensusDetails details;
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);
      details.primary_id = leader_id;
      details.current_view = state->current_view;
      details.ticking = ticking;
      details.leadership_state = state->leadership_state.load();
      details.membership_state = state->membership_state;
      if (is_retired())
      {
        details.retirement_phase = state->retirement_phase;
      }
      for (auto const& conf : configurations)
      {
        details.configs.push_back(conf);
      }
      for (auto& [k, v] : all_other_nodes)
      {
        details.acks[k] = {
          v.match_idx, static_cast<size_t>(v.last_ack_timeout.count())};
      }
      details.reconfiguration_type = ccf::ReconfigurationType::ONE_TRANSACTION;
      return details;
    }

    bool replicate(const ccf::kv::BatchVector& entries, Term term) override
    {
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);

      if (state->leadership_state.load() != ccf::kv::LeadershipState::Leader)
      {
        // Local writes were closed, and the speculative local state these
        // entries belong to discarded, when this node stopped being leader.
        // Entries from before a later re-election are refused by the term
        // check below, as every candidacy increments the view.
        CFT_DEBUG_FMT(
          "Failed to replicate {} items: not leader", entries.size());
        return false;
      }

      if (term != state->current_view)
      {
        CFT_DEBUG_FMT(
          "Failed to replicate {} items at term {}, current term is {}",
          entries.size(),
          term,
          state->current_view);
        return false;
      }

      if (is_retired_committed())
      {
        CFT_DEBUG_FMT(
          "Failed to replicate {} items: node retirement is complete",
          entries.size());
        return false;
      }

      CFT_DEBUG_FMT("Replicating {} entries", entries.size());

      // Starts this call's entry events, so that trace replay can append the
      // entries to the model as one batch
      trace::replicate(*state);

      // Check before applying the batch: a signature earlier in the batch only
      // needs configurations active at or before it, so a reconfiguration in
      // the same batch adding peers must not skip commit.
      const bool began_batch_solo = other_nodes_in_active_configs().empty();

      for (const auto& [index, data, is_globally_committable, hooks] : entries)
      {
        bool globally_committable = is_globally_committable;

        if (index != state->last_idx + 1)
        {
          return false;
        }

        CFT_DEBUG_FMT(
          "Replicated on leader {}: {}{} ({} hooks)",
          state->node_id,
          index,
          (globally_committable ? " committable" : ""),
          hooks->size());

        trace::replicate_entry(*state, term, index, globally_committable);

        for (auto& hook : *hooks)
        {
          hook->call(this);
        }

        if (globally_committable)
        {
          CFT_DEBUG_FMT(
            "membership: {} leadership: {}",
            state->membership_state,
            state->leadership_state.load());
          if (
            state->membership_state == ccf::kv::MembershipState::Retired &&
            state->retirement_phase == ccf::kv::RetirementPhase::Ordered)
          {
            become_retired(index, ccf::kv::RetirementPhase::Signed);
          }
          state->committable_indices.push_back(index);
          start_ticking_if_necessary();

          // Reset should_sign here - whenever we see a committable entry we
          // don't need to produce _another_ signature
          should_sign = false;
        }

        state->last_idx = index;
        ledger->put_entry(
          *data, globally_committable, state->current_view, index);
        entry_size_not_limited += data->size();
        entry_count++;

        state->view_history.update(index, state->current_view);
        if (entry_size_not_limited >= append_entries_size_limit)
        {
          update_batch_size();
          entry_count = 0;
          entry_size_not_limited = 0;
          trace::batch_flush(*state);
          for (const auto& it : all_other_nodes)
          {
            CFT_DEBUG_FMT("Sending updates to follower {}", it.first);
            send_append_entries(it.first, it.second.sent_idx + 1);
          }
        }
      }

      // Try to advance commit at once if there were no other nodes before the
      // batch.
      if (began_batch_solo)
      {
        update_commit();
      }

      return true;
    }

    void recv_message(
      const ccf::NodeId& from,
      std::span<const uint8_t> message,
      std::span<const uint8_t> payload = {}) override
    {
      const auto* data = message.data();
      auto size = message.size();
      auto type = serialized::peek<CftMsgType>(data, size);

      try
      {
        switch (type)
        {
          case append_entries:
          {
            const auto r = serialized::overlay<AppendEntries>(data, size);
            if (ledger->is_backlogged())
            {
              // Treat the whole message as lost. Check before term/log
              // processing so overload does not produce NACKs or reset
              // election timers, even ignoring heartbeats or potentially
              // useful leadership/term information, for simplicity. Expect
              // that normal periodic probes will repair any gap once ledger
              // IO catches up.
              CFT_DEBUG_FMT(
                "Dropping AppendEntries from {}: ledger write backlog", from);
              break;
            }
            recv_append_entries(from, r, payload.data(), payload.size());
            break;
          }

          case append_entries_response:
          {
            const auto r =
              serialized::overlay<AppendEntriesResponse>(data, size);
            recv_append_entries_response(from, r);
            break;
          }

          case request_pre_vote:
          {
            const auto r = serialized::overlay<RequestPreVote>(data, size);
            recv_request_pre_vote(from, r);
            break;
          }

          case request_vote:
          {
            const auto r = serialized::overlay<RequestVote>(data, size);
            recv_request_vote(from, r);
            break;
          }

          case request_pre_vote_response:
          {
            const auto r =
              serialized::overlay<RequestPreVoteResponse>(data, size);
            recv_request_pre_vote_response(from, r);
            break;
          }

          case request_vote_response:
          {
            const auto r = serialized::overlay<RequestVoteResponse>(data, size);
            recv_request_vote_response(from, r);
            break;
          }

          case propose_request_vote:
          {
            const auto r = serialized::overlay<ProposeRequestVote>(data, size);
            recv_propose_request_vote(from, r);
            break;
          }

          case append_entries_signed_response:
          default:
          {
            CFT_FAIL_FMT("Received unhandled AFT message type: {}", type);
            return;
          }
        }
      }
      catch (const serialized::InsufficientSpaceException& ise)
      {
        CFT_FAIL_FMT("Failed to parse message: {}", ise.what());
        return;
      }
      catch (const std::exception& e)
      {
        LOG_FAIL_FMT("Exception in {}", __PRETTY_FUNCTION__);
        LOG_DEBUG_FMT("Error: {}", e.what());
        return;
      }
    }

    void periodic(std::chrono::milliseconds elapsed) override
    {
      std::unique_lock<ccf::ds::Mutex> guard(state->lock);
      bool traced_tick = false;
      auto emit_tick = [&]() {
        if (!traced_tick)
        {
          trace::tick(*state);
          traced_tick = true;
        }
      };
      timeout_elapsed += elapsed;

      if (state->leadership_state.load() == ccf::kv::LeadershipState::Leader)
      {
        if (timeout_elapsed >= request_timeout)
        {
          using namespace std::chrono_literals;
          timeout_elapsed = 0ms;

          update_batch_size();
          // Send newly available entries to all other nodes.
          for (const auto& node : all_other_nodes)
          {
            if (
              !is_retired_committed() || node.second.sent_idx < state->last_idx)
            {
              emit_tick();
            }
            send_append_entries(node.first, node.second.sent_idx + 1);
          }
        }

        for (auto& node : all_other_nodes)
        {
          node.second.last_ack_timeout += elapsed;
        }

        bool every_active_config_has_a_quorum = std::all_of(
          configurations.begin(),
          configurations.end(),
          [this](const Configuration& conf) {
            size_t live_nodes_in_config = 0;
            for (auto const& node : conf.nodes)
            {
              auto search = all_other_nodes.find(node.first);
              if (
                // if a (non-self) node is in a configuration, then it is in
                // all_other_nodes. So if a node in a configuration is not found
                // in all_other_nodes, it must be self, and hence is live
                search == all_other_nodes.end() ||
                // Otherwise we use the most recent ack as a failure probe
                search->second.last_ack_timeout < election_timeout)
              {
                ++live_nodes_in_config;
              }
              else
              {
                CFT_DEBUG_FMT(
                  "No ack received from {} in last {}",
                  node.first,
                  election_timeout);
              }
            }
            return live_nodes_in_config >= get_quorum(conf.nodes.size());
          });

        if (!every_active_config_has_a_quorum)
        {
          // CheckQuorum: The primary automatically steps down if there are no
          // active configuration in which it has heard back from a majority of
          // backups within an election timeout.
          CFT_INFO_FMT(
            "Stepping down as leader {}: No ack received from a majority of "
            "backups in last {}",
            state->node_id,
            election_timeout);
          emit_tick();
          become_follower();
        }
      }
      else
      {
        if (
          !is_retired_committed() && ticking &&
          timeout_elapsed >= election_timeout)
        {
          // Start an election with pre-vote.
          become_pre_vote_candidate();
        }
      }
    }

  private:
    Index find_highest_possible_match(const ccf::TxID& tx_id)
    {
      // Find the highest TxID this node thinks exists, which is still
      // compatible with the given tx_id. That is, given T.n, find largest n'
      // such that n' <= n && term_of(n') == T' && T' <= T. This may be T.n
      // itself, if this node holds that index. Otherwise, examine the final
      // entry in each term, counting backwards, until we find one which is
      // still possible.
      Index probe_index = std::min(tx_id.seqno, state->last_idx);
      Term term_of_probe = state->view_history.view_at(probe_index);
      while (term_of_probe > tx_id.view)
      {
        // Next possible match is the end of the previous term, which is
        // 1-before the start of the currently considered term. Anything after
        // that must have a term which is still too high.
        probe_index = state->view_history.start_of_view(term_of_probe);
        if (probe_index > 0)
        {
          --probe_index;
        }
        term_of_probe = state->view_history.view_at(probe_index);
      }

      CFT_TRACE_FMT(
        "Looking for match with {}.{}, from {}.{}, best answer is {}",
        tx_id.view,
        tx_id.seqno,
        state->view_history.view_at(state->last_idx),
        state->last_idx,
        probe_index);
      return probe_index;
    }

    void update_batch_size()
    {
      auto avg_entry_size = (entry_count == 0) ?
        append_entries_size_limit :
        entry_size_not_limited / entry_count;

      auto batch_size = (avg_entry_size == 0) ?
        append_entries_size_limit / 2 :
        append_entries_size_limit / avg_entry_size;

      auto batch_avg = batch_window_sum / batch_window_size;
      // balance out total batch size across batch window
      batch_window_sum += (batch_size - batch_avg);
      entries_batch_size = std::max((batch_window_sum / batch_window_size), 1);
    }

    Term get_term_internal(Index idx)
    {
      if (idx > state->last_idx)
      {
        return ccf::VIEW_UNKNOWN;
      }

      return state->view_history.view_at(idx);
    }

    bool can_replicate_unsafe()
    {
      return state->leadership_state.load() ==
        ccf::kv::LeadershipState::Leader &&
        !is_retired_committed();
    }

    bool can_sign_unsafe()
    {
      return state->leadership_state.load() ==
        ccf::kv::LeadershipState::Leader &&
        !is_retired_committed();
    }

    Index get_commit_idx_unsafe()
    {
      return state->commit_idx;
    }

    void send_append_entries(const ccf::NodeId& to, Index start_idx)
    {
      CFT_TRACE_FMT(
        "Sending append entries to node {} in batches of {}, covering the "
        "range {} -> {}",
        to,
        entries_batch_size,
        start_idx,
        state->last_idx);

      auto calculate_end_index = [this](Index start) {
        // Cap the end index in 2 ways:
        // - Must contain no more than entries_batch_size entries
        // - Must contain entries from a single term
        static_assert(
          max_terms_per_append_entries == 1,
          "AppendEntries construction logic enforces single term");
        auto max_idx = state->last_idx;
        const auto term_of_ae = state->view_history.view_at(start);
        const auto index_at_end_of_term =
          state->view_history.end_of_view(term_of_ae);
        if (index_at_end_of_term != ccf::kv::NoVersion)
        {
          max_idx = index_at_end_of_term;
        }
        return std::min(start + entries_batch_size - 1, max_idx);
      };

      Index end_idx = 0;

      // We break _after_ sending, so that in the case where this is called
      // with start==last, we send a single empty heartbeat
      do
      {
        end_idx = calculate_end_index(start_idx);
        CFT_TRACE_FMT("Sending sub range {} -> {}", start_idx, end_idx);
        send_append_entries_range(to, start_idx, end_idx);
        start_idx = std::min(end_idx + 1, state->last_idx);
      } while (end_idx != state->last_idx);
    }

    void send_append_entries_range(
      const ccf::NodeId& to, Index start_idx, Index end_idx)
    {
      const auto prev_idx = start_idx - 1;

      if (is_retired_committed() && start_idx > end_idx)
      {
        // Continue to replicate, but do not send heartbeats if we know our
        // retirement is committed
        return;
      }

      const auto prev_term = get_term_internal(prev_idx);
      const auto term_of_idx = get_term_internal(end_idx);

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wc99-designator"
      AppendEntries ae{
        {},
        {.idx = end_idx, .prev_idx = prev_idx},
        .term = state->current_view,
        .prev_term = prev_term,
        .leader_commit_idx = state->commit_idx,
        .term_of_idx = term_of_idx,
      };
#pragma clang diagnostic pop

      CFT_DEBUG_FMT(
        "Send {} from {} to {}: ({}.{}, {}.{}] ({})",
        ae.msg,
        state->node_id,
        to,
        prev_term,
        prev_idx,
        term_of_idx,
        end_idx,
        state->commit_idx);

      auto& node = all_other_nodes.at(to);

      trace::send_append_entries(
        *state, ae, to.value(), node.match_idx, node.sent_idx);

      // The host will append log entries to this message when it is
      // sent to the destination node.
      if (!channels->send_consensus_message(to, ae))
      {
        return;
      }

      // Record the most recent index we have sent to this node.
      node.sent_idx = end_idx;
    }

    void recv_append_entries(
      const ccf::NodeId& from,
      AppendEntries r,
      const uint8_t* data,
      size_t size)
    {
      std::unique_lock<ccf::ds::Mutex> guard(state->lock);

      CFT_DEBUG_FMT(
        "Recv {} to {} from {}: {}.{} to {}.{} in term {}",
        r.msg,
        state->node_id,
        from,
        r.prev_term,
        r.prev_idx,
        r.term_of_idx,
        r.idx,
        r.term);

      trace::recv_append_entries(*state, r, from.value());

      // Don't check that the sender node ID is valid. Accept anything that
      // passes the integrity check. This way, entries containing dynamic
      // topology changes that include adding this new leader can be accepted.

      // First, check append entries term against our own term, becoming
      // follower if necessary
      if (
        state->current_view == r.term &&
        (state->leadership_state.load() ==
           ccf::kv::LeadershipState::Candidate ||
         state->leadership_state.load() ==
           ccf::kv::LeadershipState::PreVoteCandidate))
      {
        become_aware_of_new_term(r.term);
      }
      else if (state->current_view < r.term)
      {
        become_aware_of_new_term(r.term);
      }
      else if (state->current_view > r.term)
      {
        // Reply false, since our term is later than the received term.
        CFT_INFO_FMT(
          "Recv {} to {} from {} but our term is later ({} > {})",
          r.msg,
          state->node_id,
          from,
          state->current_view,
          r.term);
        send_append_entries_response_nack(from);
        return;
      }

      // Second, check term consistency with the entries we have so far
      const auto prev_term = get_term_internal(r.prev_idx);
      if (prev_term != r.prev_term)
      {
        CFT_DEBUG_FMT(
          "Previous term for {} should be {}", r.prev_idx, prev_term);

        // Reply false if the log doesn't contain an entry at r.prev_idx
        // whose term is r.prev_term. Rejects "future" entries.
        if (prev_term == ccf::VIEW_UNKNOWN)
        {
          CFT_DEBUG_FMT(
            "Recv {} to {} from {} but our log does not yet "
            "contain index {}",
            r.msg,
            state->node_id,
            from,
            r.prev_idx);
          send_append_entries_response_nack(from);
        }
        else
        {
          CFT_DEBUG_FMT(
            "Recv {} to {} from {} but our log at {} has the wrong "
            "previous term (ours: {}, theirs: {})",
            r.msg,
            state->node_id,
            from,
            r.prev_idx,
            prev_term,
            r.prev_term);
          const ccf::TxID rejected_tx{r.prev_term, r.prev_idx};
          send_append_entries_response_nack(from, rejected_tx);
        }
        return;
      }

      // If the terms match up, it is sufficient to convince us that the sender
      // is leader in our term
      restart_election_timeout();
      if (!leader_id.has_value() || leader_id.value() != from)
      {
        leader_id = from;
        CFT_DEBUG_FMT(
          "Node {} thinks leader is {}", state->node_id, leader_id.value());
      }

      // Third, check index consistency, making sure entries are not in the past
      if (r.prev_idx < state->commit_idx)
      {
        CFT_DEBUG_FMT(
          "Recv {} to {} from {} but prev_idx ({}) < commit_idx "
          "({})",
          r.msg,
          state->node_id,
          from,
          r.prev_idx,
          state->commit_idx);
        return;
      }
      // The prev_term check above rejects most AppendEntries whose prev_idx is
      // beyond our log, but not one which also claims prev_term ==
      // VIEW_UNKNOWN, since that is what get_term_internal() returns for
      // indices we do not hold. A correct primary sends such an AppendEntries
      // after its first send to a newly added node fails (that node's sent_idx
      // starts beyond the primary's log), and a malformed message could too.
      // Responding would acknowledge entries we do not hold, so it is ignored.
      if (r.prev_idx > state->last_idx)
      {
        CFT_FAIL_FMT(
          "Recv {} to {} from {} but prev_idx ({}) > last_idx ({})",
          r.msg,
          state->node_id,
          from,
          r.prev_idx,
          state->last_idx);
        return;
      }

      CFT_DEBUG_FMT(
        "Recv {} to {} from {} for index {} and previous index {}",
        r.msg,
        state->node_id,
        from,
        r.idx,
        r.prev_idx);

      std::vector<std::tuple<
        std::unique_ptr<ccf::kv::AbstractExecutionWrapper>,
        ccf::kv::Version>>
        append_entries;
      // Finally, deserialise each entry in the batch
      for (Index i = r.prev_idx + 1; i <= r.idx; i++)
      {
        if (i <= state->last_idx)
        {
          // NB: This is only safe as long as AppendEntries only contain a
          // single term. If they cover multiple terms, then we would need to at
          // least partially deserialise each entry to establish what term it is
          // in (or report the terms in the header)
          static_assert(
            max_terms_per_append_entries == 1,
            "AppendEntries rollback logic assumes single term");
          const auto incoming_term = r.term_of_idx;
          const auto local_term = state->view_history.view_at(i);
          if (incoming_term != local_term)
          {
            if (is_new_follower)
            {
              auto rollback_level = i - 1;
              CFT_DEBUG_FMT(
                "New follower received AppendEntries with conflict. Incoming "
                "entry {}.{} conflicts with local {}.{}. Rolling back to {}.",
                incoming_term,
                i,
                local_term,
                i,
                rollback_level);
              LOG_ROLLBACK_INFO_FMT(
                "Dropping conflicting branch. Rolling back {} entries, "
                "beginning with {}.{}.",
                state->last_idx - rollback_level,
                local_term,
                i);
              rollback(rollback_level);
              is_new_follower = false;
              // Then continue to process this AE as normal
            }
            else
            {
              // We have a node retaining a conflicting suffix, and refusing to
              // roll it back. It will remain divergent (not contributing to
              // commit) this term, and can only be brought in-sync in a future
              // term.
              // This log is emitted as a canary, for what we hope is an
              // unreachable branch. If it is ever seen we should revisit this.
              LOG_ROLLBACK_INFO_FMT(
                "Ignoring conflicting AppendEntries. Retaining {} entries, "
                "beginning with {}.{}.",
                state->last_idx - (i - 1),
                local_term,
                i);
              return;
            }
          }
          else
          {
            // If the current entry has already been deserialised, skip the
            // payload for that entry
            try
            {
              ledger->skip_entry(data, size);
            }
            catch (const std::logic_error& e)
            {
              // This should only fail if there is malformed data.
              CFT_FAIL_FMT(
                "Recv {} to {} from {} but the data is malformed: {}",
                r.msg,
                state->node_id,
                from,
                e.what());
              send_append_entries_response_nack(from);
              return;
            }
            continue;
          }
        }

        std::vector<uint8_t> entry;
        try
        {
          entry = LedgerProxy::get_entry(data, size);
        }
        catch (const std::logic_error& e)
        {
          // This should only fail if there is malformed data.
          CFT_FAIL_FMT(
            "Recv {} to {} from {} but the data is malformed: {}",
            r.msg,
            state->node_id,
            from,
            e.what());
          send_append_entries_response_nack(from);
          return;
        }

        ccf::TxID expected{r.term_of_idx, i};
        auto ds = store->deserialize(entry, public_only, expected);
        if (ds == nullptr)
        {
          CFT_FAIL_FMT(
            "Recv {} to {} from {} but the entry could not be "
            "deserialised",
            r.msg,
            state->node_id,
            from);
          send_append_entries_response_nack(from);
          return;
        }

        append_entries.emplace_back(std::move(ds), i);
      }

      execute_append_entries_sync(std::move(append_entries), from, r);
    }

    void execute_append_entries_sync(
      std::vector<std::tuple<
        std::unique_ptr<ccf::kv::AbstractExecutionWrapper>,
        ccf::kv::Version>>&& append_entries,
      const ccf::NodeId& from,
      const AppendEntries& r)
    {
      const auto initial_last_idx = state->last_idx;
      for (auto& ae : append_entries)
      {
        auto& [ds, i] = ae;
        CFT_DEBUG_FMT("Replicating on follower {}: {}", state->node_id, i);

        trace::execute_append_entries_sync(*state, from.value());

        bool track_deletes_on_missing_keys = false;
        ccf::kv::ApplyResult apply_success =
          ds->apply(track_deletes_on_missing_keys);
        if (apply_success == ccf::kv::ApplyResult::FAIL)
        {
          ledger->truncate(i - 1);
          send_append_entries_response_nack(from);
          return;
        }
        state->last_idx = i;

        try
        {
          for (auto& hook : ds->get_hooks())
          {
            hook->call(this);
          }
        }
        catch (const std::exception& e)
        {
          CFT_FAIL_FMT("Failed to run consensus hooks at {}: {}", i, e.what());
          rollback(std::max(initial_last_idx, last_committable_index()));
          send_append_entries_response_nack(from);
          return;
        }
        catch (...)
        {
          CFT_FAIL_FMT("Failed to run consensus hooks at {}: unknown error", i);
          rollback(std::max(initial_last_idx, last_committable_index()));
          send_append_entries_response_nack(from);
          return;
        }

        bool globally_committable =
          (apply_success == ccf::kv::ApplyResult::PASS_SIGNATURE);
        if (globally_committable)
        {
          start_ticking_if_necessary();
        }

        const auto& entry = ds->get_entry();

        ledger->put_entry(
          entry, globally_committable, ds->get_term(), ds->get_index());

        // ApplyResult::FAIL has already returned above, so the only remaining
        // distinction is whether this entry is a signature.
        if (globally_committable)
        {
          CFT_DEBUG_FMT("Deserialising signature at {}", i);
          if (
            state->membership_state == ccf::kv::MembershipState::Retired &&
            state->retirement_phase == ccf::kv::RetirementPhase::Ordered)
          {
            become_retired(i, ccf::kv::RetirementPhase::Signed);
          }
          state->committable_indices.push_back(i);

          if (ds->get_term() != 0u)
          {
            // A signature for sig_term tells us that all transactions from
            // the previous signature onwards (at least, if not further back)
            // happened in sig_term. We reflect this in the history.
            if (r.term_of_idx == aft::ViewHistory::InvalidView)
            {
              state->view_history.update(1, r.term);
            }
            else
            {
              // NB: This is only safe as long as AppendEntries only contain a
              // single term. If they cover multiple terms, then we need to
              // know our previous signature locally.
              static_assert(
                max_terms_per_append_entries == 1,
                "AppendEntries processing for term updates assumes single "
                "term");
              state->view_history.update(r.prev_idx + 1, ds->get_term());
            }

            commit_if_possible(std::min(r.leader_commit_idx, r.idx));
          }
        }
      }

      execute_append_entries_finish(r, from);
    }

    void execute_append_entries_finish(
      const AppendEntries& r, const ccf::NodeId& from)
    {
      // After entries have been deserialised, try to commit the leader's
      // commit index and update our term history accordingly
      commit_if_possible(std::min(r.leader_commit_idx, r.idx));

      // The term may have changed, and we have not have seen a signature yet.
      auto lci = last_committable_index();
      if (r.term_of_idx == aft::ViewHistory::InvalidView)
      {
        // If we don't yet have a term history, then this must be happening in
        // the current term. This can only happen before _any_ transactions have
        // occurred, when processing a heartbeat at index 0, which does not
        // happen in a real node (due to the genesis transaction executing
        // before ticks start), but may happen in tests.
        state->view_history.update(1, r.term);
      }
      else
      {
        // The end of this append entries (r.idx) was not a signature, but may
        // be in a new term. If we already know the term of r.idx, there is
        // nothing to record. We may then still hold entries of a later term
        // after r.idx, which the sender has yet to replace.
        // Otherwise the new term starts at the first entry of this append
        // entries, which holds entries of a single term, after an entry which
        // we hold in an earlier term. That is immediately after the previous
        // signature we saw (lci, last committable index), unless a primary
        // kept transactions after its last signature when it was elected,
        // which it only does if it has committed nothing.
        static_assert(
          max_terms_per_append_entries == 1,
          "AppendEntries processing for term updates assumes single term");
        if (r.idx > lci && get_term_internal(r.idx) != r.term_of_idx)
        {
          state->view_history.update(r.prev_idx + 1, r.term_of_idx);
        }
      }

      send_append_entries_response_ack(from, r);
    }

    void send_append_entries_response_ack(
      ccf::NodeId to, const AppendEntries& ae)
    {
      // If we get to here, we have applied up to r.idx in this AppendEntries.
      // We must only ACK this far, as we know nothing about the agreement of a
      // suffix we may still hold _after_ r.idx with the leader's log
      const auto response_idx = ae.idx;
      send_append_entries_response(
        to, AppendEntriesResponseType::OK, state->current_view, response_idx);
    }

    void send_append_entries_response_nack(
      ccf::NodeId to, const ccf::TxID& rejected)
    {
      const auto response_idx = find_highest_possible_match(rejected);
      const auto response_term = get_term_internal(response_idx);

      send_append_entries_response(
        to, AppendEntriesResponseType::FAIL, response_term, response_idx);
    }

    void send_append_entries_response_nack(ccf::NodeId to)
    {
      send_append_entries_response(
        to,
        AppendEntriesResponseType::FAIL,
        state->current_view,
        state->last_idx);
    }

    void send_append_entries_response(
      ccf::NodeId to,
      AppendEntriesResponseType answer,
      aft::Term response_term,
      aft::Index response_idx)
    {
      AppendEntriesResponse response{
        .term = response_term,
        .last_log_idx = response_idx,
        .success = answer,
      };

      CFT_DEBUG_FMT(
        "Send {} from {} to {} for index {}: {}",
        response.msg,
        state->node_id,
        to,
        response_idx,
        (answer == AppendEntriesResponseType::OK ? "ACK" : "NACK"));

      trace::send_append_entries_response(*state, response, to.value());

      channels->send_consensus_message(to, response);
    }

    void recv_append_entries_response(
      const ccf::NodeId& from, AppendEntriesResponse r)
    {
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);

      auto node = all_other_nodes.find(from);
      if (node == all_other_nodes.end())
      {
        // Ignore if we don't recognise the node.
        CFT_FAIL_FMT(
          "Recv append entries response to {} from {}: unknown node",
          state->node_id,
          from);
        return;
      }

      trace::recv_append_entries_response(
        *state, r, from.value(), node->second.match_idx, node->second.sent_idx);

      // Ignore if we're not the leader.
      if (state->leadership_state.load() != ccf::kv::LeadershipState::Leader)
      {
        CFT_INFO_FMT(
          "Recv {} to {} from {}: no longer leader",
          r.msg,
          state->node_id,
          from);
        return;
      }

      using namespace std::chrono_literals;
      node->second.last_ack_timeout = 0ms;

      if (state->current_view < r.term)
      {
        // We are behind, update our state.
        CFT_DEBUG_FMT(
          "Recv {} to {} from {}: more recent term ({} "
          "> {})",
          r.msg,
          state->node_id,
          from,
          r.term,
          state->current_view);
        become_aware_of_new_term(r.term);
        return;
      }
      if (state->current_view != r.term)
      {
        // Stale response, discard if success.
        // Otherwise reset sent_idx and try again.
        // NB: In NACKs the term may be that of an estimated matching index
        // in the log, rather than the current term, so it is correct for it to
        // be older in this case.
        if (r.success == AppendEntriesResponseType::OK)
        {
          CFT_DEBUG_FMT(
            "Recv {} to {} from {}: stale term ({} != {})",
            r.msg,
            state->node_id,
            from,
            r.term,
            state->current_view);
          return;
        }
      }
      else if (r.last_log_idx < node->second.match_idx)
      {
        // Response about past indices, discard if success.
        // Otherwise reset sent_idx and try again.
        // NB: It is correct for this index to move backwards during NACKs
        // which iteratively discover the last matching index of divergent logs
        // after an election.
        if (r.success == AppendEntriesResponseType::OK)
        {
          CFT_DEBUG_FMT(
            "Recv {} to {} from {}: stale idx", r.msg, state->node_id, from);
          return;
        }
      }

      // Update next or match for the responding node.
      if (r.success == AppendEntriesResponseType::FAIL)
      {
        // Failed due to log inconsistency. Reset sent_idx, and try again soon.
        CFT_DEBUG_FMT(
          "Recv {} to {} from {}: failed", r.msg, state->node_id, from);
        const auto this_match =
          find_highest_possible_match({r.term, r.last_log_idx});
        node->second.sent_idx = std::max(
          std::min(this_match, node->second.sent_idx), node->second.match_idx);
        return;
      }

      // max(...) because why would we ever want to go backwards on a success
      // response?!
      node->second.match_idx = std::max(node->second.match_idx, r.last_log_idx);

      CFT_DEBUG_FMT(
        "Recv {} to {} from {} for index {}: success",
        r.msg,
        state->node_id,
        from,
        r.last_log_idx);
      update_commit();
    }

    void send_request_pre_vote(const ccf::NodeId& to)
    {
      auto last_committable_idx = last_committable_index();
      CCF_ASSERT(last_committable_idx >= state->commit_idx, "lci < ci");

      RequestPreVote rpv{
        .term = state->current_view,
        .last_committable_idx = last_committable_idx,
        .term_of_last_committable_idx =
          get_term_internal(last_committable_idx)};

      trace::send_request_vote(*state, rpv, to.value());

      channels->send_consensus_message(to, rpv);
    }

    void send_request_vote(const ccf::NodeId& to)
    {
      auto last_committable_idx = last_committable_index();
      CCF_ASSERT(last_committable_idx >= state->commit_idx, "lci < ci");

      RequestVote rv{
        .term = state->current_view,
        .last_committable_idx = last_committable_idx,
        .term_of_last_committable_idx =
          get_term_internal(last_committable_idx)};

      trace::send_request_vote(*state, rv, to.value());

      channels->send_consensus_message(to, rv);
    }

    void recv_request_vote_unsafe(
      const ccf::NodeId& from, RequestVote r, ElectionType election_type)
    {
      // Do not check that from is a known node. It is possible to receive
      // RequestVotes from nodes that this node doesn't yet know, just as it
      // receives AppendEntries from those nodes. These should be obeyed just
      // like any other RequestVote - it is possible that this node is needed to
      // produce a primary in the new term, who will then help this node catch
      // up.

      if (state->current_view > r.term)
      {
        // Reply false, since our term is later than the received term.
        CFT_DEBUG_FMT(
          "Recv {} to {} from {}: our term is later ({} > {})",
          r.msg,
          state->node_id,
          from,
          state->current_view,
          r.term);
        send_request_vote_response(from, false, election_type);
        return;
      }
      if (state->current_view < r.term)
      {
        CFT_DEBUG_FMT(
          "Recv {} to {} from {}: their term is later ({} < {})",
          r.msg,
          state->node_id,
          from,
          state->current_view,
          r.term);

        // Even if ElectionType::PreVote, we should still update the term.
        // A pre-vote-candidate does not update its term until it becomes a
        // candidate. So a pre-vote request from a higher term indicates that we
        // should catch up to the term that had a candidate in it.
        become_aware_of_new_term(r.term);
      }

      bool grant_vote = true;

      if ((election_type == ElectionType::RegularVote) && leader_id.has_value())
      {
        // Reply false, since we already know the leader in the current term.
        CFT_DEBUG_FMT(
          "Recv {} to {} from {}: leader {} already known in term {}",
          r.msg,
          state->node_id,
          from,
          leader_id.value(),
          state->current_view);
        grant_vote = false;
      }

      auto voted_for_other =
        (voted_for.has_value()) && (voted_for.value() != from);
      if ((election_type == ElectionType::RegularVote) && voted_for_other)
      {
        // Reply false, since we already voted for someone else.
        CFT_DEBUG_FMT(
          "Recv {} to {} from {}: already voted for {}",
          r.msg,
          state->node_id,
          from,
          voted_for.value());
        grant_vote = false;
      }

      // If the candidate's committable log is at least as up-to-date as ours,
      // vote yes

      const auto last_committable_idx = last_committable_index();
      const auto term_of_last_committable_idx =
        get_term_internal(last_committable_idx);
      const auto log_up_to_date =
        (r.term_of_last_committable_idx > term_of_last_committable_idx) ||
        ((r.term_of_last_committable_idx == term_of_last_committable_idx) &&
         (r.last_committable_idx >= last_committable_idx));
      if (!log_up_to_date)
      {
        CFT_DEBUG_FMT(
          "Recv {} to {} from {}: candidate log {}.{} is not up-to-date "
          "with ours {}.{}",
          r.msg,
          state->node_id,
          from,
          r.term_of_last_committable_idx,
          r.last_committable_idx,
          term_of_last_committable_idx,
          last_committable_idx);
        grant_vote = false;
      }

      if (grant_vote && election_type == ElectionType::RegularVote)
      {
        // If we grant our vote to a candidate, then an election is in progress
        restart_election_timeout();
        leader_id.reset();
        voted_for = from;
      }

      CFT_INFO_FMT(
        "Recv {} to {} from {}: {} vote to candidate at {}.{} with "
        "local state at {}.{}",
        r.msg,
        state->node_id,
        from,
        grant_vote ? "granted" : "denied",
        r.term_of_last_committable_idx,
        r.last_committable_idx,
        term_of_last_committable_idx,
        last_committable_idx);

      send_request_vote_response(from, grant_vote, election_type);
    }

    void recv_request_vote(const ccf::NodeId& from, RequestVote r)
    {
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);

      trace::recv_request_vote(*state, r, from.value());

      recv_request_vote_unsafe(from, r, ElectionType::RegularVote);
    }

    void recv_request_pre_vote(const ccf::NodeId& from, RequestPreVote r)
    {
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);

      trace::recv_request_vote(*state, r, from.value());

      // A pre-vote is a speculative request vote, so we translate it back to a
      // RequestVote to avoid duplicating the logic.
      RequestVote rv{
        .term = r.term,
        .last_committable_idx = r.last_committable_idx,
        .term_of_last_committable_idx = r.term_of_last_committable_idx,
      };
      rv.msg = CftMsgType::request_pre_vote;
      recv_request_vote_unsafe(from, rv, ElectionType::PreVote);
    }

    void send_request_vote_response(
      const ccf::NodeId& to, bool answer, ElectionType election_type)
    {
      if (election_type == ElectionType::RegularVote)
      {
        RequestVoteResponse response{
          .term = state->current_view, .vote_granted = answer};

        trace::send_request_vote_response(*state, response, to.value());

        CFT_INFO_FMT(
          "Send {} from {} to {}: {}",
          response.msg,
          state->node_id,
          to,
          answer);

        channels->send_consensus_message(to, response);
      }
      else
      {
        RequestPreVoteResponse response{
          .term = state->current_view, .vote_granted = answer};

        trace::send_request_vote_response(*state, response, to.value());

        CFT_INFO_FMT(
          "Send {} from {} to {}: {}",
          response.msg,
          state->node_id,
          to,
          answer);

        channels->send_consensus_message(to, response);
      }
    }

    void recv_request_vote_response(
      const ccf::NodeId& from,
      RequestVoteResponse r,
      ElectionType election_type)
    {
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);

      trace::recv_request_vote_response(*state, r, from.value());

      // Ignore if we don't recognise the node.
      auto node = all_other_nodes.find(from);
      if (node == all_other_nodes.end())
      {
        CFT_INFO_FMT(
          "Recv {} to {} from {}: unknown node", r.msg, state->node_id, from);
        return;
      }

      if (state->current_view < r.term)
      {
        CFT_INFO_FMT(
          "Recv {} to {} from {}: their term is more recent "
          "({} < {})",
          r.msg,
          state->node_id,
          from,
          state->current_view,
          r.term);
        become_aware_of_new_term(r.term);
        return;
      }
      if (state->current_view != r.term)
      {
        // Ignore as it is stale.
        CFT_INFO_FMT(
          "Recv request vote response to {} from {}: stale ({} != {})",
          state->node_id,
          from,
          state->current_view,
          r.term);
        return;
      }

      if (
        state->leadership_state.load() !=
          ccf::kv::LeadershipState::PreVoteCandidate &&
        state->leadership_state.load() != ccf::kv::LeadershipState::Candidate)
      {
        CFT_INFO_FMT(
          "Recv {} to {} from: {}: we aren't a candidate",
          r.msg,
          state->node_id,
          from);
        return;
      }
      if (
        election_type == ElectionType::RegularVote &&
        state->leadership_state.load() != ccf::kv::LeadershipState::Candidate)
      {
        // Stale message from previous candidacy
        // Candidate(T) -> Follower(T) -> PreVoteCandidate(T)
        CFT_INFO_FMT(
          "Recv {} to {} from {}: no longer a candidate in {}",
          r.msg,
          state->node_id,
          from,
          r.term);
        return;
      }
      if (
        election_type == ElectionType::PreVote &&
        state->leadership_state.load() !=
          ccf::kv::LeadershipState::PreVoteCandidate)
      {
        // We sent our RequestPreVotes as a PreVoteCandidate in term T-1, and
        // have since become a Candidate in term T. A response carries the
        // responder's term rather than the term of the request, so a late
        // refusal from a node which had already moved to term T (for
        // instance, by voting for a competing candidate) arrives here. The
        // pre-vote is over, so the response is ignored. In particular, a
        // pre-vote grant (which a correct node sends in term T-1) must not be
        // counted as a vote in this election.
        CFT_FAIL_FMT(
          "Recv {} to {} from {}: unexpected message in {} when "
          "Candidate for {}",
          r.msg,
          state->node_id,
          from,
          r.term,
          state->current_view);
        return;
      }

      if (!r.vote_granted)
      {
        // Do nothing.
        CFT_INFO_FMT(
          "Recv request vote response to {} from {}: they voted no",
          state->node_id,
          from);
        return;
      }

      CFT_INFO_FMT(
        "Recv request vote response to {} from {}: they voted yes",
        state->node_id,
        from);

      add_vote_for_me(from);
    }

    void recv_request_vote_response(
      const ccf::NodeId& from, RequestVoteResponse r)
    {
      recv_request_vote_response(from, r, ElectionType::RegularVote);
    }

    void recv_request_pre_vote_response(
      const ccf::NodeId& from, RequestPreVoteResponse r)
    {
      RequestVoteResponse rvr{.term = r.term, .vote_granted = r.vote_granted};
      rvr.msg = CftMsgType::request_pre_vote_response;
      recv_request_vote_response(from, rvr, ElectionType::PreVote);
    }

    void recv_propose_request_vote(
      const ccf::NodeId& from, ProposeRequestVote r)
    {
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);

      trace::recv_propose_request_vote(*state, r, from.value());

      if (!is_retired_committed() && ticking && r.term == state->current_view)
      {
        CFT_INFO_FMT(
          "Becoming candidate early due to propose request vote from {}", from);
        become_candidate();
      }
      else
      {
        CFT_INFO_FMT("Ignoring propose request vote from {}", from);
      }
    }

    void restart_election_timeout()
    {
      // Randomise timeout_elapsed to get a random election timeout
      // between 0.5x and 1x the configured election timeout.
      timeout_elapsed = std::chrono::milliseconds(distrib(rand));
    }

    void reset_votes_for_me()
    {
      votes_for_me.clear();
      const auto signed_idx = last_committable_index();
      for (auto const& conf : configurations)
      {
        if (conf.idx <= signed_idx)
        {
          votes_for_me[conf.idx].quorum = get_quorum(conf.nodes.size());
          votes_for_me[conf.idx].votes.clear();
        }
      }
    }

    // Only a primary whose retirement is not complete accepts local writes.
    // Brings local_writes_open in line with that, waiting for local writers
    // holding a permit to release it. When local writes stop, discards the
    // speculative local state they wrote beyond last_idx (the end of Aft's
    // log, committed or not), which no further
    // local writer can add to. Must be called with state->lock held, and not
    // under any Store lock other than commit_lock.
    void update_local_writes()
    {
      const auto writable =
        state->leadership_state.load() == ccf::kv::LeadershipState::Leader &&
        !is_retired_committed();
      if (writable == local_writes_open.load())
      {
        return;
      }

      role_change_pending.store(true);
      {
        std::unique_lock<ccf::ds::SharedMutex> guard(role_rwlock);
        local_writes_open.store(writable);
      }
      role_change_pending.store(false);

      if (!writable)
      {
        rollback(state->last_idx);
      }
    }

    // Every change of leadership state goes through here, so that local
    // writes follow it. The one exception is completing retirement, which
    // runs under the Store's locks, and so is followed up by Aft's commit().
    // Any other transition made under the Store's locks must likewise leave
    // calling update_local_writes() until those locks are released.
    void set_leadership_state(ccf::kv::LeadershipState leadership_state)
    {
      state->leadership_state.store(leadership_state);
      update_local_writes();
    }

    void become_pre_vote_candidate()
    {
      if (!has_signed_active_configs())
      {
        LOG_INFO_FMT(
          "Not becoming pre-vote candidate {} due to lack of a signed "
          "configuration.",
          state->node_id);
        return;
      }

      trace::tick(*state);

      set_leadership_state(ccf::kv::LeadershipState::PreVoteCandidate);
      leader_id.reset();

      reset_votes_for_me();
      restart_election_timeout();

      CFT_INFO_FMT(
        "Becoming pre-vote candidate {}: {}",
        state->node_id,
        state->current_view);

      trace::become_pre_vote_candidate(*state, configurations);

      add_vote_for_me(state->node_id);

      // Request votes only go to nodes in signed configurations, since only
      // their votes can be tallied towards an election quorum.
      for (auto const& node_id : other_nodes_in_signed_active_configs())
      {
        // ccfraft!RequestVote
        send_request_pre_vote(node_id);
      }
    }

    // ccfraft!Timeout
    void become_candidate()
    {
      if (!has_signed_active_configs())
      {
        // ccfraft!Timeout:
        //  /\ \E c \in DOMAIN configurations[i] :
        //     /\ i \in configurations[i][c]
        LOG_INFO_FMT(
          "Not becoming candidate {} due to lack of a signed configuration.",
          state->node_id);
        return;
      }

      // The view moves on first, so that if this closes local writes,
      // discarding local state moves the Store to the new view too.
      state->current_view++;
      set_leadership_state(ccf::kv::LeadershipState::Candidate);
      leader_id.reset();

      voted_for = state->node_id;
      reset_votes_for_me();

      restart_election_timeout();
      reset_last_ack_timeouts();

      CFT_INFO_FMT(
        "Becoming candidate {}: {}", state->node_id, state->current_view);

      trace::become_candidate(*state, configurations);

      add_vote_for_me(state->node_id);

      // Request votes only go to nodes in signed configurations, since only
      // their votes can be tallied towards an election quorum.
      for (auto const& node_id : other_nodes_in_signed_active_configs())
      {
        // ccfraft!RequestVote
        send_request_vote(node_id);
      }
    }

    // Returns true if this node became leader, false if it declined to
    bool become_leader()
    {
      if (is_retired_committed())
      {
        return false;
      }

      const auto election_index = last_committable_index();

      CFT_DEBUG_FMT(
        "Election index is {} in term {}", election_index, state->current_view);
      // Discard any un-committable updates we may hold,
      // since we have no signature for them. Except at startup,
      // where we do not want to roll back the genesis transaction.
      if (state->commit_idx > 0)
      {
        rollback(election_index);
      }
      else if (!store_term_initialised)
      {
        // but we still want the KV to know which term we're in
        store->initialise_term(state->current_view);
        store_term_initialised = true;
      }
      else
      {
        // The KV's term was already set, by an earlier election or rollback,
        // so this only updates its term; nothing is past last_idx to discard.
        rollback(state->last_idx);
      }

      leader_id = state->node_id;
      should_sign = true;
      // The KV is now in this term, and holds no speculative state from an
      // earlier one, so local writes can start.
      set_leadership_state(ccf::kv::LeadershipState::Leader);

      using namespace std::chrono_literals;
      timeout_elapsed = 0ms;

      reset_last_ack_timeouts();

      CFT_INFO_FMT(
        "Becoming leader {}: {}", state->node_id, state->current_view);

      trace::become_leader(*state, configurations);

      // Try to advance commit at once if there are no other nodes.
      if (other_nodes_in_active_configs().size() == 0)
      {
        update_commit();
      }

      // Reset next, match, and sent indices for all nodes.
      auto next = state->last_idx + 1;

      for (auto& node : all_other_nodes)
      {
        node.second.match_idx = 0;
        node.second.sent_idx = next - 1;

        // Send an empty append_entries to all nodes.
        send_append_entries(node.first, next);
      }

      return true;
    }

  public:
    // Called when a replica becomes follower in the same term, e.g. when the
    // primary node has not received a majority of acks (CheckQuorum)
    void become_follower()
    {
      leader_id.reset();
      restart_election_timeout();
      reset_last_ack_timeouts();

      set_leadership_state(ccf::kv::LeadershipState::Follower);
      CFT_INFO_FMT(
        "Becoming follower {}: {}.{}",
        state->node_id,
        state->current_view,
        state->commit_idx);

      trace::become_follower(*state, configurations);
    }

    // Called when a replica becomes aware of the existence of a new term
    // If retired already, state remains unchanged, but the replica otherwise
    // becomes a follower in the new term.
    void become_aware_of_new_term(Term term)
    {
      CFT_DEBUG_FMT("Becoming aware of new term {}", term);

      if (state->current_view != term)
      {
        voted_for.reset();
      }
      state->current_view = term;
      reset_votes_for_me();
      become_follower();
      is_new_follower = true;
    }

  private:
    std::optional<ccf::NodeId> find_successor()
    {
      std::optional<ccf::NodeId> successor = std::nullopt;
      Index max_match_idx = 0;
      ccf::kv::ReconfigurationId reconf_id_of_max_match = 0;

      // Pick the node that has the highest match_idx, and break
      // ties by looking at the highest reconfiguration id they are
      // part of. This can lead to nudging a node that is
      // about to retire too, but that node will then nudge
      // a successor, and that seems preferable to nudging a node that
      // risks not being eligible if reconfiguration id is prioritised.
      // Alternatively, we could pick the node with the highest match idx
      // in the latest config, provided that match idx at least as high as a
      // majority. That would make them both eligible and unlikely to retire
      // soon.
      // Remaining ties go to the last candidate visited, which is the highest
      // node ID because all_other_nodes is ordered.
      for (auto& [node, node_state] : all_other_nodes)
      {
        if (node_state.match_idx >= max_match_idx)
        {
          ccf::kv::ReconfigurationId latest_reconf_id = 0;
          auto conf = configurations.rbegin();
          while (conf != configurations.rend())
          {
            if (conf->nodes.find(node) != conf->nodes.end())
            {
              latest_reconf_id = conf->idx;
              break;
            }
            conf++;
          }
          if (!(node_state.match_idx == max_match_idx &&
                latest_reconf_id < reconf_id_of_max_match))
          {
            reconf_id_of_max_match = latest_reconf_id;
            successor = node;
            max_match_idx = node_state.match_idx;
          }
        }
      }
      return successor;
    }

    void send_propose_request_vote(const ccf::NodeId& successor)
    {
      ProposeRequestVote prv{.term = state->current_view};
      CFT_INFO_FMT("Proposing that {} becomes candidate", successor);
      trace::send_propose_request_vote(*state, prv, successor.value());
      channels->send_consensus_message(successor, prv);
    }

    void become_retired(Index idx, ccf::kv::RetirementPhase phase)
    {
      CFT_INFO_FMT(
        "Becoming retired, phase {} (leadership {}): {}: {} at {}",
        std::to_underlying(phase),
        state->leadership_state.load(),
        state->node_id,
        state->current_view,
        idx);

      if (phase == ccf::kv::RetirementPhase::Ordered)
      {
        CCF_ASSERT_FMT(
          !state->retirement_idx.has_value(),
          "retirement_idx already set to {}",
          // NOLINTNEXTLINE(bugprone-unchecked-optional-access)
          state->retirement_idx.value());
        state->retirement_idx = idx;
        CFT_INFO_FMT("Node retiring at {}", idx);
      }
      else if (phase == ccf::kv::RetirementPhase::Signed)
      {
        assert(state->retirement_idx.has_value());
        CCF_ASSERT_FMT(
          // NOLINTNEXTLINE(bugprone-unchecked-optional-access)
          idx >= state->retirement_idx.value(),
          "Index {} unexpectedly lower than retirement_idx {}",
          idx,
          // NOLINTNEXTLINE(bugprone-unchecked-optional-access)
          state->retirement_idx.value());
        state->retirement_committable_idx = idx;
        CFT_INFO_FMT("Node retirement committable at {}", idx);
      }
      else if (phase == ccf::kv::RetirementPhase::RetiredCommitted)
      {
        nominate_successor_unsafe();

        leader_id.reset();
        // This runs under the Store's locks, from compaction, so it must not
        // wait for local writers. commit() stops them once compaction is done.
        state->leadership_state.store(ccf::kv::LeadershipState::None);
      }

      state->membership_state = ccf::kv::MembershipState::Retired;
      state->retirement_phase = phase;
    }

    void add_vote_for_me(const ccf::NodeId& from)
    {
      if (votes_for_me.empty())
      {
        LOG_INFO_FMT(
          "Not voting for myself {} due to lack of a signed configuration.",
          state->node_id);
        return;
      }

      // Add vote for from node in each signed configuration where it is present
      for (auto const& conf : configurations)
      {
        auto votes_it = votes_for_me.find(conf.idx);
        if (votes_it == votes_for_me.end())
        {
          continue;
        }
        auto const& nodes = conf.nodes;
        if (!nodes.contains(from))
        {
          // from node is no longer in this active configuration.
          continue;
        }

        votes_it->second.votes.insert(from);
        CFT_DEBUG_FMT(
          "Node {} voted for {} in configuration {} with quorum {}",
          from,
          state->node_id,
          conf.idx,
          votes_it->second.quorum);
      }

      // We need a quorum of votes in _all_ configurations
      bool is_elected = true;
      for (auto const& v : votes_for_me)
      {
        auto const& quorum = v.second.quorum;
        auto const& votes = v.second.votes;

        if (votes.size() < quorum)
        {
          is_elected = false;
          break;
        }
      }

      if (is_elected)
      {
        switch (state->leadership_state.load())
        {
          case ccf::kv::LeadershipState::PreVoteCandidate:
          {
            become_candidate();
            break;
          }
          case ccf::kv::LeadershipState::Candidate:
          {
            // Only elected primaries may have retired nodes to finalise.
            // Where leadership is forced instead, at service start and at
            // the end of public recovery, there are none, and the request to
            // this node would race with the create transaction.
            if (become_leader() && retired_node_cleanup)
            {
              retired_node_cleanup();
            }
            break;
          }
          case ccf::kv::LeadershipState::None:
          case ccf::kv::LeadershipState::Leader:
          case ccf::kv::LeadershipState::Follower:
          {
            throw std::logic_error(
              "add_vote_for_me() called while not a pre-vote candidate or "
              "candidate");
          }
        }
      }
    }

    // Commit the highest idx reachable by committing current-term signatures
    // in turn. Each needs a majority of every configuration still active at or
    // before it. Committing one retires the configurations before the last one
    // at or before it, so a later idx may then need fewer acknowledgements.
    // Configurations appended after idx do not need to replicate it: any log
    // containing such a configuration also contains idx.
    void update_commit()
    {
      if (state->leadership_state.load() != ccf::kv::LeadershipState::Leader)
      {
        throw std::logic_error(
          "update_commit() must only be called while this node is leader");
      }

      std::optional<Index> new_commit_idx = std::nullopt;
      auto first = configurations.cbegin();
      while (true)
      {
        const auto idx = highest_committable_idx(first);
        if (
          !idx.has_value() ||
          (new_commit_idx.has_value() && idx.value() <= new_commit_idx.value()))
        {
          break;
        }
        new_commit_idx = idx;
        while (std::next(first) != configurations.cend() &&
               std::next(first)->idx <= idx.value())
        {
          ++first;
        }
      }

      if (new_commit_idx.has_value())
      {
        commit(new_commit_idx.value());
      }
    }

    // The highest committable idx in the current term which a majority of every
    // configuration from first onwards, at or before idx, has replicated
    std::optional<Index> highest_committable_idx(
      std::list<Configuration>::const_iterator first)
    {
      // Configuration c applies to the idxs from c.idx up to the next
      // configuration's idx. Such an idx has a quorum if it is at most the
      // lowest majority watermark of c and every earlier configuration, so the
      // idxs with a quorum are those from first's idx up to
      // new_agreement_index.
      std::optional<Index> new_agreement_index = std::nullopt;
      auto lowest_confirmed = std::numeric_limits<Index>::max();
      for (auto c = first; c != configurations.cend(); ++c)
      {
        std::vector<Index> match;
        match.reserve(c->nodes.size());

        for (const auto& node : c->nodes)
        {
          if (node.first == state->node_id)
          {
            match.push_back(state->last_idx);
          }
          else
          {
            match.push_back(all_other_nodes.at(node.first).match_idx);
          }
        }

        std::ranges::sort(match);
        auto confirmed = match.at((match.size() - 1) / 2);

        lowest_confirmed = std::min(lowest_confirmed, confirmed);
        if (lowest_confirmed < c->idx)
        {
          break;
        }
        const auto next = std::next(c);
        new_agreement_index = next == configurations.cend() ?
          lowest_confirmed :
          std::min(lowest_confirmed, next->idx - 1);
      }

      if (!new_agreement_index.has_value())
      {
        return std::nullopt;
      }

      if (new_agreement_index.value() > state->last_idx)
      {
        throw std::logic_error(
          "Followers appear to have later match indices than leader");
      }

      const auto new_commit_idx =
        find_highest_possible_committable_index(new_agreement_index.value());
      if (!new_commit_idx.has_value() || new_commit_idx.value() < first->idx)
      {
        return std::nullopt;
      }

      CFT_DEBUG_FMT(
        "In update_commit, new_commit_idx: {}, last_idx: {}",
        new_commit_idx.value(),
        state->last_idx);

      // Terms do not decrease along the log, so if the highest committable idx
      // with a quorum is not in the current term, no lower one is
      const auto term_of_new = get_term_internal(new_commit_idx.value());
      if (term_of_new != state->current_view)
      {
        CFT_DEBUG_FMT(
          "Ack quorum at {} resulted in proposed commit index {}, which is in "
          "term {}. Waiting for agreement on committable entry in current "
          "term {} to update commit",
          new_agreement_index.value(),
          new_commit_idx.value(),
          term_of_new,
          state->current_view);
        return std::nullopt;
      }

      return new_commit_idx;
    }

    // Commits at the highest committable index which is not greater than the
    // given idx.
    void commit_if_possible(Index idx)
    {
      CFT_DEBUG_FMT(
        "Commit if possible {} (ci: {}) (ti {})",
        idx,
        state->commit_idx,
        get_term_internal(idx));
      if (
        (idx > state->commit_idx) &&
        (get_term_internal(idx) <= state->current_view))
      {
        const auto highest_committable =
          find_highest_possible_committable_index(idx);
        if (highest_committable.has_value())
        {
          commit(highest_committable.value());
        }
      }
    }

    size_t get_quorum(size_t n) const
    {
      return (n / 2) + 1;
    }

    void commit(Index idx)
    {
      if (idx > state->last_idx)
      {
        throw std::logic_error(std::format(
          "Tried to commit {} but last_idx is {}", idx, state->last_idx));
      }

      CFT_DEBUG_FMT("Starting commit");

      // This could happen if a follower becomes the leader when it
      // has committed fewer log entries, although it has them available.
      if (idx <= state->commit_idx)
      {
        return;
      }

      trace::commit(*state, idx, configurations);

      compact_committable_indices(idx);

      state->commit_idx = idx;
      if (
        is_retired() &&
        state->retirement_phase == ccf::kv::RetirementPhase::Signed &&
        state->retirement_committable_idx.has_value())
      {
        const auto retirement_committable =
          state // NOLINT(bugprone-unchecked-optional-access)
            ->retirement_committable_idx.value();
        if (idx >= retirement_committable)
        {
          become_retired(idx, ccf::kv::RetirementPhase::Completed);
        }
      }

      CFT_DEBUG_FMT("Compacting...");
      store->compact(idx);
      // Compaction may have run the hook that completes this node's
      // retirement, which cannot itself stop local writes because it runs
      // under the Store's locks. state->lock is still held, so nothing
      // published since can have been replicated, and this discards it.
      update_local_writes();
      ledger->commit(idx);

      if (commit_observer != nullptr)
      {
        const auto term = get_term_internal(idx);
        commit_observer->on_commit({term, idx}, state->view_history);
      }

      CFT_DEBUG_FMT("Commit on {}: {}", state->node_id, idx);

      // Examine each configuration that is followed by a globally committed
      // configuration.
      bool changed = false;

      while (true)
      {
        auto conf = configurations.begin();
        if (conf == configurations.end())
        {
          break;
        }

        auto next = std::next(conf);
        if (next == configurations.end())
        {
          break;
        }

        if (idx < next->idx)
        {
          break;
        }

        CFT_DEBUG_FMT(
          "Configurations: discard committed configuration at {}", conf->idx);
        configurations.pop_front();
        changed = true;
      }

      if (changed)
      {
        create_and_remove_node_state();
        if (retired_node_cleanup && is_primary())
        {
          retired_node_cleanup();
        }
      }
    }

    bool is_self_in_latest_config()
    {
      bool present = false;
      if (!configurations.empty())
      {
        auto current_nodes = configurations.back().nodes;
        present = current_nodes.contains(state->node_id);
      }
      return present;
    }

    void start_ticking_if_necessary()
    {
      if (!ticking && is_self_in_latest_config())
      {
        start_ticking();
      }
    }

  public:
    void rollback(Index idx)
    {
      if (idx < state->commit_idx)
      {
        CFT_FAIL_FMT(
          "Asked to rollback to idx:{} but committed to commit_idx:{} - "
          "ignoring rollback request",
          idx,
          state->commit_idx);
        return;
      }

      store->rollback({get_term_internal(idx), idx}, state->current_view);
      store_term_initialised = true;

      CFT_DEBUG_FMT("Setting term in store to: {}", state->current_view);
      ledger->truncate(idx);
      state->last_idx = idx;
      CFT_DEBUG_FMT("Rolled back at {}", idx);

      state->view_history.rollback(idx);

      while (!state->committable_indices.empty() &&
             (state->committable_indices.back() > idx))
      {
        state->committable_indices.pop_back();
      }

      if (
        state->membership_state == ccf::kv::MembershipState::Retired &&
        state->retirement_phase == ccf::kv::RetirementPhase::Signed)
      {
        assert(state->retirement_committable_idx.has_value());
        if (state->retirement_committable_idx.has_value())
        {
          const auto retirement_committable =
            state // NOLINT(bugprone-unchecked-optional-access)
              ->retirement_committable_idx.value();
          if (retirement_committable > idx)
          {
            state->retirement_committable_idx = std::nullopt;
            state->retirement_phase = ccf::kv::RetirementPhase::Ordered;
          }
        }
      }

      if (
        state->membership_state == ccf::kv::MembershipState::Retired &&
        state->retirement_phase == ccf::kv::RetirementPhase::Ordered)
      {
        assert(state->retirement_idx.has_value());
        if (state->retirement_idx.has_value())
        {
          const auto retirement =
            state // NOLINT(bugprone-unchecked-optional-access)
              ->retirement_idx.value();
          if (retirement > idx)
          {
            state->retirement_idx = std::nullopt;
            state->retirement_phase = std::nullopt;
            state->membership_state = ccf::kv::MembershipState::Active;
            CFT_DEBUG_FMT("Becoming Active after rollback");
          }
        }
      }

      // Rollback configurations.
      bool changed = false;
      std::set<ccf::NodeId> rolled_back_nodes;

      while (!configurations.empty() && (configurations.back().idx > idx))
      {
        CFT_DEBUG_FMT(
          "Configurations: rollback configuration at {}",
          configurations.back().idx);
        for (const auto& [node_id, _] : configurations.back().nodes)
        {
          rolled_back_nodes.insert(node_id);
        }
        configurations.pop_back();
        changed = true;
      }

      if (changed)
      {
        // Forget the nodes which only the configurations rolled back named:
        // no configuration is left to make them known. A node which retired
        // from an earlier configuration is never named again, so it is not
        // among them, and stays known until its retirement is confirmed.
        const auto remaining_nodes = other_nodes_in_active_configs();
        for (const auto& node_id : rolled_back_nodes)
        {
          if (
            !remaining_nodes.contains(node_id) &&
            all_other_nodes.erase(node_id) != 0)
          {
            CFT_INFO_FMT(
              "Removed {} from nodes known to consensus: the configuration "
              "which added it was rolled back",
              node_id);
          }
        }

        create_and_remove_node_state();
      }
    }

    const State& get_state_for_trace() const
    {
      return *state;
    }

  private:
    void nominate_successor_unsafe()
    {
      if (state->leadership_state.load() != ccf::kv::LeadershipState::Leader)
      {
        CFT_DEBUG_FMT(
          "Not proposing request vote from {} since not leader",
          state->node_id);
        return;
      }

      LOG_INFO_FMT("Nominating successor for {}", state->node_id);

      const auto successor = find_successor();

      if (successor.has_value())
      {
        trace::step_down_and_nominate_successor(
          *state, configurations, successor.value().value());

        send_propose_request_vote(successor.value());
      }
    }

  public:
    void nominate_successor() override
    {
      std::lock_guard<ccf::ds::Mutex> guard(state->lock);
      trace::nomination(*state);
      nominate_successor_unsafe();
    }

  private:
    void create_and_remove_node_state()
    {
      // Find all nodes present in any active configuration.
      Configuration::Nodes active_nodes;

      for (auto const& conf : configurations)
      {
        for (auto const& node : conf.nodes)
        {
          active_nodes.emplace(node.first, node.second);
        }
      }

      // Add all active nodes that are not already present in the node state.
      for (auto node_info : active_nodes)
      {
        if (node_info.first == state->node_id)
        {
          continue;
        }

        if (all_other_nodes.find(node_info.first) == all_other_nodes.end())
        {
          CFT_DEBUG_FMT(
            "Configurations: associate node address for {}", node_info.first);

          // An incoming channel may predate this configuration. The host still
          // needs the peer's address to reconnect after that channel closes.
          channels->associate_node_tls_address(
            node_info.first, node_info.second.tls_address);
          channels->associate_node_address(
            node_info.first, node_info.second.hostname, node_info.second.port);

          // A new node is sent only future entries initially. If it does not
          // have prior data, it will communicate that back to the leader.
          auto index = state->last_idx + 1;
          all_other_nodes.try_emplace(
            node_info.first, node_info.second, index, 0);

          if (
            state->leadership_state.load() == ccf::kv::LeadershipState::Leader)
          {
            send_append_entries(node_info.first, index);
          }

          CFT_INFO_FMT(
            "Added cft node {} ({}:{})",
            node_info.first,
            node_info.second.hostname,
            node_info.second.port);
        }
      }
    }
  };
}
