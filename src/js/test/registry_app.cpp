// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "ccf/js/registry.h"
#include "ccf/service/tables/jsengine.h"
#include "ccf/service/tables/modules.h"

namespace
{
  class JSNoBuiltinsRegistry
    : public ccf::js::BaseDynamicJSEndpointRegistryT<ccf::BaseEndpointRegistry>
  {
  public:
    JSNoBuiltinsRegistry(ccf::AbstractNodeContext& context) :
      BaseDynamicJSEndpointRegistryT(context, "public:ccf.gov", "app")
    {
      metadata_map = ccf::endpoints::Tables::ENDPOINTS;
      interpreter_flush_map = ccf::Tables::INTERPRETER_FLUSH;
      runtime_options_map = ccf::Tables::JSENGINE;
    }
  };
}

namespace ccf
{
  std::unique_ptr<ccf::endpoints::EndpointRegistry> make_user_endpoints(
    ccf::AbstractNodeContext& context)
  {
    return std::make_unique<JSNoBuiltinsRegistry>(context);
  }
}
