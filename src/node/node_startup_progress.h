// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/locking.h"
#include "ccf/node_startup_state.h"
#include "consensus/consensus_types.h"
#include "ds/ccf_assert.h"
#include "ds/state_machine.h"
#include "kv/kv_types.h"

#include <atomic>
#include <optional>
#include <set>
#include <string>
#include <utility>

namespace ccf
{
  // Tracks the node's startup state machine alongside the coupled recovery
  // progress fields polled by /node/state without acquiring NodeState::lock.
  class NodeStartupProgress
  {
  public:
    struct Snapshot
    {
      NodeStartupState state = NodeStartupState::uninitialized;
      std::optional<ccf::kv::Version> recovery_target_seqno = std::nullopt;
      std::optional<ccf::kv::Version> last_recovered_seqno = std::nullopt;
    };

  private:
    struct PublishedProgress
    {
      NodeStartupState state = NodeStartupState::uninitialized;
      ccf::kv::Version recovery_target_seqno = 0;
      ccf::kv::Version last_recovered_private_seqno = 0;
    };

    ::ds::StateMachine<NodeStartupState> sm;

    // Serializes state-machine transitions and progress publication so a
    // concurrent transition (e.g. join advancing to partOfPublicNetwork vs.
    // global commit hook starting private recovery) cannot publish an older
    // state over a newer one. Never acquires NodeState::lock or KV locks.
    ccf::ds::Mutex state_transition_lock;

    // Dedicated leaf mutex for the coupled state/private-recovery progress
    // fields polled by /node/state. Never held across snapshot deserialisation,
    // ledger replay, KV operations, logging, or NodeState::lock acquisition.
    mutable ccf::ds::Mutex progress_lock;
    PublishedProgress published_progress CCF_GUARDED_BY(progress_lock);

    std::atomic<::consensus::Index> last_recovered_signed_idx = 0;
    std::atomic<ccf::kv::Version> startup_seqno = 0;

  public:
    explicit NodeStartupProgress(
      std::string label = "NodeState",
      NodeStartupState initial_state = NodeStartupState::uninitialized) :
      sm(std::move(label), initial_state),
      published_progress{.state = initial_state}
    {}

    [[nodiscard]] const ::ds::StateMachine<NodeStartupState>& state_machine()
      const
    {
      return sm;
    }

    void expect(NodeStartupState expected) const
    {
      sm.expect(expected);
    }

    [[nodiscard]] bool check(NodeStartupState expected) const
    {
      return sm.check(expected);
    }

    [[nodiscard]] bool check_one_of(
      const std::set<NodeStartupState>& states) const
    {
      return sm.check_one_of(states);
    }

    [[nodiscard]] NodeStartupState value() const
    {
      return sm.value();
    }

    void advance(NodeStartupState next_state)
    {
      CCF_ASSERT_FMT(
        next_state != NodeStartupState::readingPrivateLedger,
        "Use advance_to_reading_private_ledger() to enter "
        "readingPrivateLedger");
      ccf::ds::MutexGuard transition_guard(state_transition_lock);
      sm.advance(next_state);
      ccf::ds::MutexGuard progress_guard(progress_lock);
      published_progress.state = next_state;
      published_progress.recovery_target_seqno = 0;
      published_progress.last_recovered_private_seqno = 0;
    }

    void advance_to_reading_private_ledger(
      ccf::kv::Version target_seqno, ccf::kv::Version recovered_seqno)
    {
      ccf::ds::MutexGuard transition_guard(state_transition_lock);
      sm.advance(NodeStartupState::readingPrivateLedger);
      ccf::ds::MutexGuard progress_guard(progress_lock);
      published_progress.state = NodeStartupState::readingPrivateLedger;
      published_progress.recovery_target_seqno = target_seqno;
      published_progress.last_recovered_private_seqno = recovered_seqno;
    }

    void publish_private_recovery_progress(ccf::kv::Version recovered_seqno)
    {
      ccf::ds::MutexGuard guard(progress_lock);
      published_progress.last_recovered_private_seqno = recovered_seqno;
    }

    [[nodiscard]] Snapshot snapshot() const
    {
      ccf::ds::MutexGuard guard(progress_lock);
      if (published_progress.state == NodeStartupState::readingPrivateLedger)
      {
        return {
          .state = published_progress.state,
          .recovery_target_seqno = published_progress.recovery_target_seqno,
          .last_recovered_seqno =
            published_progress.last_recovered_private_seqno};
      }

      return {
        .state = published_progress.state,
        .recovery_target_seqno = std::nullopt,
        .last_recovered_seqno = std::nullopt};
    }

    void set_startup_seqno(ccf::kv::Version seqno)
    {
      startup_seqno.store(seqno);
    }

    [[nodiscard]] ccf::kv::Version get_startup_seqno() const
    {
      return startup_seqno.load();
    }

    void set_last_recovered_signed_idx(::consensus::Index idx)
    {
      last_recovered_signed_idx.store(idx);
    }

    [[nodiscard]] ::consensus::Index get_last_recovered_signed_idx() const
    {
      return last_recovered_signed_idx.load();
    }
  };
}
