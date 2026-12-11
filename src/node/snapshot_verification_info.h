// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/crypto/pem.h"
#include "ccf/ds/json.h"
#include "node/rpc/network_identity_chain_helpers.h"

namespace ccf
{
  struct SnapshotVerificationInfo
  {
    ccf::crypto::Pem trust_anchor;
    // Oldest endorsement first, as collected by recovery. The anchor is the
    // previous service identity, authenticated to joiners by the join response.
    std::vector<CollectedCoseEndorsement> endorsements;
    // As above for the PQ service identity. The anchor is set only if the
    // snapshot which the joining node starts from was written by a service
    // with a PQ identity which pq_endorsements reach back to: the snapshot
    // then has a PQ receipt, which the joining node requires.
    std::optional<ccf::crypto::Pem> pq_trust_anchor = std::nullopt;
    // Initialised so that aggregate initialisers may omit it
    // NOLINTNEXTLINE(readability-redundant-member-init)
    std::vector<CollectedCoseEndorsement> pq_endorsements = {};

    bool operator==(const SnapshotVerificationInfo&) const = default;
  };

  DECLARE_JSON_TYPE_WITH_OPTIONAL_FIELDS(SnapshotVerificationInfo);
  DECLARE_JSON_REQUIRED_FIELDS(
    SnapshotVerificationInfo, trust_anchor, endorsements);
  DECLARE_JSON_OPTIONAL_FIELDS(
    SnapshotVerificationInfo, pq_trust_anchor, pq_endorsements);

  // Drops the PQ identity unless the snapshot at startup_seqno is known to have
  // a PQ receipt, which snapshots do from pq_from
  inline std::optional<SnapshotVerificationInfo> snapshot_verification_info_at(
    std::optional<SnapshotVerificationInfo> info,
    std::optional<ccf::kv::Version> pq_from,
    std::optional<ccf::kv::Version> startup_seqno)
  {
    if (
      info.has_value() &&
      (!pq_from.has_value() || !startup_seqno.has_value() ||
       startup_seqno.value() < pq_from.value()))
    {
      info->pq_trust_anchor.reset();
      info->pq_endorsements.clear();
    }
    return info;
  }
}
