// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "node/gov/extensions/node.h"

#include "ccf/crypto/mldsa_parameter_set.h"
#include "ccf/js/checks.h"
#include "ccf/js/core/context.h"
#include "ccf/service/tables/service.h"
#include "ds/gov_logging.h"

#include <nlohmann/json.hpp>
#include <quickjs/quickjs.h>

namespace ccf::js::extensions
{
  namespace
  {
    JSValue js_node_trigger_ledger_rekey(
      JSContext* ctx,
      [[maybe_unused]] JSValueConst this_val,
      int argc,
      [[maybe_unused]] JSValueConst* argv)
    {
      js::core::Context& jsctx =
        *reinterpret_cast<js::core::Context*>(JS_GetContextOpaque(ctx));
      if (argc != 0)
      {
        return JS_ThrowTypeError(
          ctx, "Passed %d arguments but expected none", argc);
      }

      auto* extension = jsctx.get_extension<NodeExtension>();
      if (extension == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get extension object");
      }

      auto* gov_effects = extension->gov_effects;
      if (gov_effects == nullptr)
      {
        return JS_ThrowInternalError(
          ctx, "Failed to get governance effects object");
      }

      auto* tx_ptr = extension->tx;
      if (tx_ptr == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get tx object");
      }

      const auto service = tx_ptr->ro<ccf::Service>(Tables::SERVICE)->get();
      if (!service.has_value())
      {
        return JS_ThrowInternalError(ctx, "Failed to get active service");
      }
      if (
        service->status == ServiceStatus::RECOVERING ||
        service->status == ServiceStatus::WAITING_FOR_RECOVERY_SHARES)
      {
        return JS_ThrowInternalError(
          ctx, "Cannot rekey ledger while the service is recovering");
      }

      try
      {
        bool result = gov_effects->rekey_ledger(*tx_ptr);
        if (!result)
        {
          return JS_ThrowInternalError(ctx, "Could not rekey ledger");
        }
      }
      catch (const std::exception& e)
      {
        GOV_FAIL_FMT("Failed to rekey ledger: {}", e.what());
        return JS_ThrowInternalError(
          ctx, "Failed to rekey ledger: %s", e.what());
      }

      return ccf::js::core::constants::Undefined;
    }

    JSValue js_node_transition_service_to_open(
      JSContext* ctx,
      [[maybe_unused]] JSValueConst this_val,
      int argc,
      [[maybe_unused]] JSValueConst* argv)
    {
      js::core::Context& jsctx =
        *reinterpret_cast<js::core::Context*>(JS_GetContextOpaque(ctx));

      if (argc != 2)
      {
        return JS_ThrowTypeError(
          ctx, "Passed %d arguments but expected two", argc);
      }

      auto* extension = jsctx.get_extension<NodeExtension>();
      if (extension == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get extension object");
      }

      auto* gov_effects = extension->gov_effects;
      if (gov_effects == nullptr)
      {
        return JS_ThrowInternalError(
          ctx, "Failed to get governance effects object");
      }

      auto* tx_ptr = extension->tx;
      if (tx_ptr == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get tx object");
      }

      try
      {
        AbstractGovernanceEffects::ServiceIdentities identities;

        size_t prev_bytes_sz = 0;
        uint8_t* prev_bytes = nullptr;
        if (JS_IsUndefined(argv[0]) == 0)
        {
          prev_bytes = JS_GetArrayBuffer(ctx, &prev_bytes_sz, argv[0]);
          if (prev_bytes == nullptr)
          {
            return JS_ThrowTypeError(
              ctx, "Previous service identity argument is not an array buffer");
          }
          identities.previous = ccf::crypto::Pem(prev_bytes, prev_bytes_sz);
          GOV_DEBUG_FMT(
            "previous service identity: {}", identities.previous->str());
        }

        if (JS_IsUndefined(argv[1]) != 0)
        {
          return JS_ThrowInternalError(
            ctx, "Proposal requires a service identity");
        }

        size_t next_bytes_sz = 0;
        uint8_t* next_bytes = JS_GetArrayBuffer(ctx, &next_bytes_sz, argv[1]);

        if (next_bytes == nullptr)
        {
          return JS_ThrowTypeError(
            ctx, "Next service identity argument is not an array buffer");
        }

        identities.next = ccf::crypto::Pem(next_bytes, next_bytes_sz);
        GOV_DEBUG_FMT("next service identity: {}", identities.next.str());

        gov_effects->transition_service_to_open(*tx_ptr, identities);
      }
      catch (const std::exception& e)
      {
        GOV_FAIL_FMT("Unable to open service: {}", e.what());
        return JS_ThrowInternalError(
          ctx, "Unable to open service: %s", e.what());
      }

      return ccf::js::core::constants::Undefined;
    }

    JSValue js_node_trigger_recovery_shares_refresh(
      JSContext* ctx,
      [[maybe_unused]] JSValueConst this_val,
      int argc,
      [[maybe_unused]] JSValueConst* argv)
    {
      js::core::Context& jsctx =
        *reinterpret_cast<js::core::Context*>(JS_GetContextOpaque(ctx));

      if (argc != 0)
      {
        return JS_ThrowTypeError(
          ctx, "Passed %d arguments but expected none", argc);
      }

      auto* extension = jsctx.get_extension<NodeExtension>();
      if (extension == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get extension object");
      }

      auto* gov_effects = extension->gov_effects;
      if (gov_effects == nullptr)
      {
        return JS_ThrowInternalError(
          ctx, "Failed to get governance effects object");
      }

      auto* tx_ptr = extension->tx;
      if (tx_ptr == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get tx object");
      }

      const auto service = tx_ptr->ro<ccf::Service>(Tables::SERVICE)->get();
      if (!service.has_value())
      {
        return JS_ThrowInternalError(ctx, "Failed to get active service");
      }
      if (
        service->status == ServiceStatus::RECOVERING ||
        service->status == ServiceStatus::WAITING_FOR_RECOVERY_SHARES)
      {
        return JS_ThrowInternalError(
          ctx,
          "Cannot refresh recovery shares while the service is recovering");
      }

      try
      {
        gov_effects->trigger_recovery_shares_refresh(*tx_ptr);
      }
      catch (const std::exception& e)
      {
        GOV_FAIL_FMT("Unable to trigger recovery shares refresh: {}", e.what());
        return JS_ThrowInternalError(
          ctx, "Unable to trigger recovery shares refresh: %s", e.what());
      }

      return ccf::js::core::constants::Undefined;
    }

    JSValue js_trigger_ledger_chunk(
      JSContext* ctx,
      [[maybe_unused]] JSValueConst this_val,
      [[maybe_unused]] int argc,
      [[maybe_unused]] JSValueConst* argv)
    {
      js::core::Context& jsctx =
        *reinterpret_cast<js::core::Context*>(JS_GetContextOpaque(ctx));

      auto* extension = jsctx.get_extension<NodeExtension>();
      if (extension == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get extension object");
      }

      auto* gov_effects = extension->gov_effects;
      if (gov_effects == nullptr)
      {
        return JS_ThrowInternalError(
          ctx, "Failed to get governance effects object");
      }

      auto* tx_ptr = extension->tx;
      if (tx_ptr == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get tx object");
      }

      try
      {
        gov_effects->trigger_ledger_chunk(*tx_ptr);
      }
      catch (const std::exception& e)
      {
        GOV_FAIL_FMT("Unable to force ledger chunk: {}", e.what());
        return JS_ThrowInternalError(
          ctx, "Unable to force ledger chunk: %s", e.what());
      }

      return ccf::js::core::constants::Undefined;
    }

    JSValue js_trigger_snapshot(
      JSContext* ctx,
      [[maybe_unused]] JSValueConst this_val,
      [[maybe_unused]] int argc,
      [[maybe_unused]] JSValueConst* argv)
    {
      js::core::Context& jsctx =
        *reinterpret_cast<js::core::Context*>(JS_GetContextOpaque(ctx));

      auto* extension = jsctx.get_extension<NodeExtension>();
      if (extension == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get extension object");
      }

      auto* gov_effects = extension->gov_effects;
      if (gov_effects == nullptr)
      {
        return JS_ThrowInternalError(
          ctx, "Failed to get governance effects object");
      }

      auto* tx_ptr = extension->tx;
      if (tx_ptr == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get tx object");
      }

      try
      {
        gov_effects->trigger_snapshot(*tx_ptr);
      }
      catch (const std::exception& e)
      {
        GOV_FAIL_FMT("Unable to request snapshot: {}", e.what());
        return JS_ThrowInternalError(
          ctx, "Unable to request snapshot: %s", e.what());
      }

      return ccf::js::core::constants::Undefined;
    }

    JSValue js_shuffle_sealed_shares(
      JSContext* ctx,
      [[maybe_unused]] JSValueConst this_val,
      [[maybe_unused]] int argc,
      [[maybe_unused]] JSValueConst* argv)
    {
      js::core::Context& jsctx =
        *reinterpret_cast<js::core::Context*>(JS_GetContextOpaque(ctx));

      auto* extension = jsctx.get_extension<NodeExtension>();
      if (extension == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get extension object");
      }

      auto* gov_effects = extension->gov_effects;
      if (gov_effects == nullptr)
      {
        return JS_ThrowInternalError(
          ctx, "Failed to get governance effects object");
      }

      auto* tx_ptr = extension->tx;
      if (tx_ptr == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get tx object");
      }

      try
      {
        gov_effects->shuffle_sealed_shares(*tx_ptr);
      }
      catch (const std::exception& e)
      {
        GOV_FAIL_FMT("Unable to shuffle sealed shares: {}", e.what());
        return JS_ThrowInternalError(
          ctx, "Unable to shuffle sealed shares: %s", e.what());
      }

      return ccf::js::core::constants::Undefined;
    }

    JSValue js_trigger_pq_service_identity_creation(
      JSContext* ctx,
      [[maybe_unused]] JSValueConst this_val,
      int argc,
      JSValueConst* argv)
    {
      js::core::Context& jsctx =
        *reinterpret_cast<js::core::Context*>(JS_GetContextOpaque(ctx));
      if (argc < 2 || argc > 3)
      {
        return JS_ThrowTypeError(
          ctx, "Passed %d arguments but expected 2 or 3", argc);
      }

      auto* extension = jsctx.get_extension<NodeExtension>();
      if (extension == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get extension object");
      }

      auto* gov_effects = extension->gov_effects;
      if (gov_effects == nullptr)
      {
        return JS_ThrowInternalError(
          ctx, "Failed to get governance effects object");
      }

      auto* tx_ptr = extension->tx;
      if (tx_ptr == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get tx object");
      }

      auto param_str = jsctx.to_str(argv[0]);
      if (!param_str.has_value())
      {
        return ccf::js::core::constants::Exception;
      }

      ccf::crypto::MLDSAParameterSet parameter_set{};
      try
      {
        parameter_set =
          nlohmann::json(*param_str).get<ccf::crypto::MLDSAParameterSet>();
      }
      catch (const std::exception& e)
      {
        return JS_ThrowTypeError(
          ctx, "Invalid ML-DSA parameter set: %s", e.what());
      }

      auto valid_from = jsctx.to_str(argv[1]);
      if (!valid_from.has_value())
      {
        return ccf::js::core::constants::Exception;
      }

      std::optional<size_t> validity_period_days = std::nullopt;
      if (argc >= 3 && !JS_IsUndefined(argv[2]) && !JS_IsNull(argv[2]))
      {
        int64_t days = 0;
        if (JS_ToInt64(ctx, &days, argv[2]) < 0)
        {
          return ccf::js::core::constants::Exception;
        }
        if (days < 1)
        {
          return JS_ThrowRangeError(
            ctx, "validity_period_days must be at least 1");
        }
        validity_period_days = static_cast<size_t>(days);
      }

      try
      {
        gov_effects->trigger_pq_service_identity_creation(
          *tx_ptr, parameter_set, *valid_from, validity_period_days);
      }
      catch (const std::exception& e)
      {
        GOV_FAIL_FMT(
          "Unable to trigger PQ service identity creation: {}", e.what());
        return JS_ThrowInternalError(
          ctx, "Unable to trigger PQ service identity creation: %s", e.what());
      }

      return ccf::js::core::constants::Undefined;
    }

    JSValue js_abort_pq_service_identity_creation(
      JSContext* ctx,
      [[maybe_unused]] JSValueConst this_val,
      int argc,
      [[maybe_unused]] JSValueConst* argv)
    {
      js::core::Context& jsctx =
        *reinterpret_cast<js::core::Context*>(JS_GetContextOpaque(ctx));
      if (argc != 0)
      {
        return JS_ThrowTypeError(
          ctx, "Passed %d arguments but expected none", argc);
      }

      auto* extension = jsctx.get_extension<NodeExtension>();
      if (extension == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get extension object");
      }

      auto* gov_effects = extension->gov_effects;
      if (gov_effects == nullptr)
      {
        return JS_ThrowInternalError(
          ctx, "Failed to get governance effects object");
      }

      auto* tx_ptr = extension->tx;
      if (tx_ptr == nullptr)
      {
        return JS_ThrowInternalError(ctx, "Failed to get tx object");
      }

      try
      {
        gov_effects->abort_pq_service_identity_creation(*tx_ptr);
      }
      catch (const std::exception& e)
      {
        GOV_FAIL_FMT(
          "Unable to abort PQ service identity creation: {}", e.what());
        return JS_ThrowInternalError(
          ctx, "Unable to abort PQ service identity creation: %s", e.what());
      }

      return ccf::js::core::constants::Undefined;
    }
  }

  void NodeExtension::install(js::core::Context& ctx)
  {
    auto node = ctx.new_obj();

    CCF_JS_CHECK_OR_THROW(node.set(
      "triggerLedgerRekey",
      ctx.new_c_function(
        js_node_trigger_ledger_rekey, "triggerLedgerRekey", 0)));
    CCF_JS_CHECK_OR_THROW(node.set(
      "transitionServiceToOpen",
      ctx.new_c_function(
        js_node_transition_service_to_open, "transitionServiceToOpen", 2)));
    CCF_JS_CHECK_OR_THROW(node.set(
      "triggerRecoverySharesRefresh",
      ctx.new_c_function(
        js_node_trigger_recovery_shares_refresh,
        "triggerRecoverySharesRefresh",
        0)));
    CCF_JS_CHECK_OR_THROW(node.set(
      "triggerLedgerChunk",
      ctx.new_c_function(js_trigger_ledger_chunk, "triggerLedgerChunk", 0)));
    CCF_JS_CHECK_OR_THROW(node.set(
      "triggerSnapshot",
      ctx.new_c_function(js_trigger_snapshot, "triggerSnapshot", 0)));
    CCF_JS_CHECK_OR_THROW(node.set(
      "shuffleSealedShares",
      ctx.new_c_function(js_shuffle_sealed_shares, "shuffleSealedShares", 0)));
    CCF_JS_CHECK_OR_THROW(node.set(
      "triggerPqServiceIdentityCreation",
      ctx.new_c_function(
        js_trigger_pq_service_identity_creation,
        "triggerPqServiceIdentityCreation",
        3)));
    CCF_JS_CHECK_OR_THROW(node.set(
      "abortPqServiceIdentityCreation",
      ctx.new_c_function(
        js_abort_pq_service_identity_creation,
        "abortPqServiceIdentityCreation",
        0)));

    auto ccf = ctx.get_or_create_global_property("ccf", ctx.new_obj());
    CCF_JS_CHECK_OR_THROW(ccf.set("node", std::move(node)));
  }
}