// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "kv/compacted_version_conflict.h"

#include <quickjs/quickjs.h>

namespace ccf::js::extensions
{
  // Return the JS exception from the callback. The frontend can retry once
  // QuickJS has returned and rethrow_trapped_exceptions() runs.
  [[nodiscard]] JSValue trap_compaction_conflict(
    JSContext* ctx, const ccf::kv::CompactedVersionConflict& e);
}
