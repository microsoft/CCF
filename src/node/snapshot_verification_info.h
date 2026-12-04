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

    bool operator==(const SnapshotVerificationInfo&) const = default;
  };

  DECLARE_JSON_TYPE(SnapshotVerificationInfo);
  DECLARE_JSON_REQUIRED_FIELDS(
    SnapshotVerificationInfo, trust_anchor, endorsements);
}
