// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/crypto/pem.h"
#include "ccf/ds/json.h"
#include "node/rpc/network_identity_chain_helpers.h"

namespace ccf
{
  // A trusted service identity and the endorsements which lead from it back
  // to the identity which signed a snapshot
  struct SnapshotIdentityChain
  {
    ccf::crypto::Pem trust_anchor;
    // Oldest endorsement first
    std::vector<CollectedCoseEndorsement> endorsements;

    bool operator==(const SnapshotIdentityChain&) const = default;
  };

  DECLARE_JSON_TYPE(SnapshotIdentityChain);
  DECLARE_JSON_REQUIRED_FIELDS(
    SnapshotIdentityChain, trust_anchor, endorsements);

  struct SnapshotVerificationInfo
  {
    ccf::crypto::Pem trust_anchor;
    // Oldest endorsement first, as collected by recovery. The anchor is the
    // previous service identity, authenticated to joiners by the join response.
    std::vector<CollectedCoseEndorsement> endorsements;
    // As above for the PQ service identity. Set only if the snapshot which
    // the joining node starts from was written by a service with a PQ identity
    // which these endorsements reach back to: the snapshot then has a PQ
    // receipt, which the joining node requires.
    std::optional<SnapshotIdentityChain> pq = std::nullopt;

    bool operator==(const SnapshotVerificationInfo&) const = default;
  };

  DECLARE_JSON_TYPE_WITH_OPTIONAL_FIELDS(SnapshotVerificationInfo);
  DECLARE_JSON_REQUIRED_FIELDS(
    SnapshotVerificationInfo, trust_anchor, endorsements);
  DECLARE_JSON_OPTIONAL_FIELDS(SnapshotVerificationInfo, pq);

  // Drops the PQ chain unless the snapshot at startup_seqno is known to have a
  // PQ receipt, which snapshots do from pq_from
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
      info->pq.reset();
    }
    return info;
  }
}
