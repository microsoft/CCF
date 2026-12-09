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
    // As above for the PQ service identity. Unset if there is no trusted PQ
    // identity, or if its endorsements do not reach back to the snapshot.
    std::optional<SnapshotIdentityChain> pq = std::nullopt;

    bool operator==(const SnapshotVerificationInfo&) const = default;
  };

  DECLARE_JSON_TYPE_WITH_OPTIONAL_FIELDS(SnapshotVerificationInfo);
  DECLARE_JSON_REQUIRED_FIELDS(
    SnapshotVerificationInfo, trust_anchor, endorsements);
  DECLARE_JSON_OPTIONAL_FIELDS(SnapshotVerificationInfo, pq);
}
