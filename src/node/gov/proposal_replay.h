// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/crypto/sha256_hash.h"
#include "ccf/kv/tx.h"
#include "ccf/service/map.h"
#include "service/tables/config.h"
#include "service/tables/governance_history.h"

#include <algorithm>
#include <format>
#include <set>
#include <span>
#include <vector>

namespace ccf::gov::endpoints::detail
{
  // The transition release uses DualIndex; 8.x initiates the cutover.
  enum class ReplayMode : uint8_t
  {
    DualIndex,
    Cutover
  };

  struct ProposalSubmissionResult
  {
    enum class Status : uint8_t
    {
      Acceptable,
      DuplicateInWindow,
      TooOld,
      TooOldForCutover
    } status;

    // Colliding proposal ID or timestamp bound, depending on status.
    std::string info;
  };

  inline ProposalSubmissionResult validate_proposal_submission_time(
    kv::Tx& tx,
    ReplayMode mode,
    const std::string& created_at,
    const crypto::Sha256Hash& tbs_digest,
    std::span<const uint8_t> signature,
    const ProposalId& proposal_id)
  {
    using Status = ProposalSubmissionResult::Status;
    auto* v2 = tx.rw<COSERecentProposals>(Tables::COSE_RECENT_PROPOSALS_V2);
    auto* legacy = tx.rw<COSERecentProposals>(Tables::COSE_RECENT_PROPOSALS);
    const auto tbs_key = std::format("{}:{}", created_at, tbs_digest.hex_str());
    // During cutover even a duplicate must report the strict timestamp bound.
    if (const auto id = v2->get(tbs_key); id.has_value() &&
        (mode == ReplayMode::DualIndex || legacy->size() == 0))
    {
      return {.status = Status::DuplicateInWindow, .info = *id};
    }

    std::vector<std::string> keys;
    const auto collect = [&keys](const std::string& key) {
      keys.push_back(key);
      return true;
    };
    legacy->foreach_key(collect);
    const auto timestamp = [](const std::string& key) {
      return key.substr(0, key.find(':'));
    };
    if (mode == ReplayMode::Cutover && !keys.empty())
    {
      // Seeding v2 above both maxima keeps every prior entry below the
      // new median, including requests for which we only have a signature.
      v2->foreach_key(collect);
      const auto latest = timestamp(*std::ranges::max_element(keys));
      if (created_at <= latest)
      {
        return {.status = Status::TooOldForCutover, .info = latest};
      }
      legacy->clear();
      v2->clear();
      v2->put(tbs_key, proposal_id);
      return {.status = Status::Acceptable, .info = {}};
    }

    // A 7.x primary must not recreate the legacy window after cutover.
    const bool dual =
      mode == ReplayMode::DualIndex && (!keys.empty() || v2->size() == 0);
    std::string sig_key;
    if (dual)
    {
      const crypto::Sha256Hash sig_digest(signature.data(), signature.size());
      sig_key = std::format("{}:{}", created_at, sig_digest.hex_str());
      if (const auto id = legacy->get(sig_key))
      {
        return {.status = Status::DuplicateInWindow, .info = *id};
      }
    }
    else
    {
      v2->foreach_key(collect);
    }

    std::ranges::sort(keys);
    if (!keys.empty())
    {
      const auto median = timestamp(keys[keys.size() / 2]);
      if (created_at < median)
      {
        return {.status = Status::TooOld, .info = median};
      }
    }

    const auto config = tx.ro<Configuration>(Tables::CONFIGURATION)->get();
    const auto window_size = config.value_or(ServiceConfiguration{})
                               .recent_cose_proposals_window_size.value_or(
                                 default_recent_cose_proposals_window_size);
    // Always reserve a slot for the incoming proposal.
    const auto retain = window_size > 0 ? window_size - 1 : 0;
    const auto evict = keys.size() - std::min(keys.size(), retain);
    auto* window = dual ? legacy : v2;
    for (size_t i = 0; i < evict; ++i)
    {
      window->remove(keys[i]);
    }
    if (dual)
    {
      // Older primaries only evict from legacy. Match by proposal ID, not
      // key order: the two digests break equal-timestamp ties differently.
      std::set<ProposalId> retained;
      legacy->foreach([&retained](const auto&, const auto& id) {
        retained.insert(id);
        return true;
      });
      v2->foreach([&](const auto& key, const auto& id) {
        if (!retained.contains(id))
        {
          v2->remove(key);
        }
        return true;
      });
      legacy->put(sig_key, proposal_id);
    }
    v2->put(tbs_key, proposal_id);
    return {.status = Status::Acceptable, .info = {}};
  }
}
