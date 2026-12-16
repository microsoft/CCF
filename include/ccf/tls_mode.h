// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/json.h"

namespace ccf
{
  enum class TLSMode
  {
    Compatible,
    RequirePQ
  };
  DECLARE_JSON_ENUM(
    TLSMode,
    {{TLSMode::Compatible, "Compatible"}, {TLSMode::RequirePQ, "RequirePQ"}});
}
