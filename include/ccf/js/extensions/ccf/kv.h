// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/js/extensions/extension_interface.h"
#include "ccf/js/namespace_restrictions.h"

#include <memory>
#include <quickjs/quickjs.h>

namespace ccf::kv
{
  class CompactedVersionConflict;
  class Tx;
}

namespace ccf::js::extensions
{
  /**
   * Adds ccf.kv object, containing an index[] operator to return views over
   * single maps.
   *
   **/
  class KvExtension : public ExtensionInterface
  {
  public:
    struct Impl;

    std::unique_ptr<Impl> impl;

    ccf::js::NamespaceRestriction namespace_restriction;

    KvExtension(ccf::kv::Tx* t, ccf::js::NamespaceRestriction nr = {});
    ~KvExtension() override;

    void install(js::core::Context& ctx) override;

    // Return the JS exception from the callback. The frontend can retry once
    // QuickJS has returned and rethrow_trapped_exceptions() runs.
    [[nodiscard]] static JSValue trap_compaction_conflict(
      JSContext* ctx, const ccf::kv::CompactedVersionConflict& e);
    void rethrow_trapped_exceptions() const;
  };
}