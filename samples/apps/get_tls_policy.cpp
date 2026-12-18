// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "ccf/node/tls_policy.h"

namespace ccf
{
  TLSPolicy get_tls_policy()
  {
    return {.node_to_node = TLSMode::RequirePQ, .rpc = TLSMode::RequirePQ};
  }
}
