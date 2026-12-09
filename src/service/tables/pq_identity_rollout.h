// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/crypto/mldsa_parameter_set.h"
#include "ccf/ds/json.h"
#include "ccf/entity_id.h"
#include "ccf/service/map.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace ccf
{
  enum class PqIdentityRolloutState : uint8_t
  {
    Pending = 0,
    Distributing = 1,
    Active = 2,
    Aborted = 3
  };

  DECLARE_JSON_ENUM(
    PqIdentityRolloutState,
    {{PqIdentityRolloutState::Pending, "Pending"},
     {PqIdentityRolloutState::Distributing, "Distributing"},
     {PqIdentityRolloutState::Active, "Active"},
     {PqIdentityRolloutState::Aborted, "Aborted"}});

  struct PqIdentityRollout
  {
    PqIdentityRolloutState state = PqIdentityRolloutState::Pending;
    ccf::crypto::MLDSAParameterSet parameter_set =
      ccf::crypto::MLDSAParameterSet::ML_DSA_65;
    std::string valid_from;
    std::optional<size_t> validity_period_days = std::nullopt;
    std::optional<std::vector<uint8_t>> candidate_public_key_der = std::nullopt;
    std::set<ccf::NodeId> acknowledgements;

    bool operator==(const PqIdentityRollout&) const = default;
  };

  DECLARE_JSON_TYPE_WITH_OPTIONAL_FIELDS(PqIdentityRollout);
  DECLARE_JSON_REQUIRED_FIELDS(
    PqIdentityRollout, state, parameter_set, valid_from, acknowledgements);
  DECLARE_JSON_OPTIONAL_FIELDS(
    PqIdentityRollout, validity_period_days, candidate_public_key_der);

  using PqIdentityRolloutTable = ServiceValue<PqIdentityRollout>;

  namespace Tables
  {
    static constexpr auto PQ_IDENTITY_ROLLOUT =
      "public:ccf.gov.service.pq_identity_rollout";
  }
}
