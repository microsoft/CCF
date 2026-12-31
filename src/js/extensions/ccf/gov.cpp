// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "ccf/js/extensions/ccf/gov.h"

#include "ccf/ds/join.h"
#include "ccf/js/checks.h"
#include "ccf/js/core/context.h"

#include <format>
#include <iostream>
#include <quickjs/quickjs.h>

namespace ccf::js::extensions
{
  namespace
  {
    JSValue js_validate_constitution(
      JSContext* ctx,
      [[maybe_unused]] JSValueConst this_val,
      int argc,
      JSValueConst* argv)
    {
      js::core::Context& jsctx =
        *reinterpret_cast<js::core::Context*>(JS_GetContextOpaque(ctx));

      if (argc != 1)
      {
        return JS_ThrowTypeError(
          ctx, "Passed %d arguments, but expected 1", argc);
      }

      auto arg = jsctx.wrap(argv[0]);
      if (!arg.is_str())
      {
        return JS_ThrowTypeError(ctx, "constitution is not a string");
      }

      auto constitution = jsctx.to_str(arg);
      if (!constitution.has_value())
      {
        return JS_ThrowTypeError(ctx, "constitution is not a string");
      }

      if (constitution->empty())
      {
        return JS_ThrowTypeError(ctx, "constitution is empty");
      }

      const std::string path("proposed constitution");

      struct ArgsSpec
      {
        std::vector<std::string> required_args;
        std::vector<std::string> optional_args;
      };

      std::map<std::string, ArgsSpec> funcs_to_args;
      funcs_to_args["validate"] = {
        .required_args = {"input"}, .optional_args = {}};
      funcs_to_args["resolve"] = {
        .required_args = {"proposal", "proposerId", "votes"},
        .optional_args = {"proposalId"}};
      funcs_to_args["apply"] = {
        .required_args = {"proposal", "proposerId"}, .optional_args = {}};
      for (const auto& [fn_name, args_spec] : funcs_to_args)
      {
        try
        {
          // Create a new context to lookup this function, since doing so
          // requires evaluating the module, and that must have no side effects
          // or write to the parent's global environment.
          ccf::js::core::Context sub_context(ccf::js::TxAccess::GOV_RO);

          // Evaluating the module executes member-supplied code, so it is
          // bounded by the calling context's heap, stack and execution time
          // limits. The caller's remaining execution time budget is inherited,
          // rather than a fresh window being opened.
          const ccf::js::core::RuntimeLimitsScope limits(
            sub_context,
            jsctx.runtime().get_current_options(),
            jsctx.runtime().get_current_policy(),
            jsctx.interrupt_data);
          JS_UpdateStackTop(sub_context.runtime());

          ccf::js::core::JSWrappedValue func;
          try
          {
            func = sub_context.get_exported_function(
              constitution.value(), fn_name, path);
          }
          catch (const std::exception&)
          {
            if (sub_context.interrupt_data.request_timed_out)
            {
              // The execution time budget shared with the calling context is
              // exhausted, so the caller must stop too. As with QuickJS's own
              // interrupt handling, this cannot be caught by the constitution.
              jsctx.interrupt_data.request_timed_out = true;
              JS_ThrowInternalError(
                ctx, "%s took too long to evaluate", path.c_str());
              JS_SetUncatchableException(ctx, 1);
              return ccf::js::core::constants::Exception;
            }
            throw;
          }

          auto length_val = sub_context.get_property(func.val, "length");
          uint32_t length = 0;
          if (
            length_val.is_exception() ||
            JS_ToUint32(sub_context, &length, length_val.val) < 0)
          {
            const auto reason = sub_context.error_message().first;

            if (sub_context.interrupt_data.request_timed_out)
            {
              jsctx.interrupt_data.request_timed_out = true;
              JS_ThrowInternalError(
                ctx, "%s took too long to evaluate", path.c_str());
              JS_SetUncatchableException(ctx, 1);
              return ccf::js::core::constants::Exception;
            }

            const auto err = std::format(
              "{} exports function {} with invalid length: {}",
              path,
              fn_name,
              reason);
            return JS_ThrowTypeError(ctx, "%s", err.c_str());
          }

          auto plural_arg = [](size_t n) { return n == 1 ? "arg" : "args"; };

          const auto actual = std::format(
            "{} exports function {} with {} {}",
            path,
            fn_name,
            length,
            plural_arg(length));

          if (args_spec.optional_args.empty())
          {
            const auto required_size = args_spec.required_args.size();
            if (length != required_size)
            {
              auto err = std::format(
                "{}, expected {} {} ({})",
                actual,
                required_size,
                plural_arg(required_size),
                ccf::ds::join(args_spec.required_args, ", "));
              return JS_ThrowTypeError(ctx, "%s", err.c_str());
            }
          }
          else
          {
            const auto min_size = args_spec.required_args.size();
            const auto max_size = min_size + args_spec.optional_args.size();

            if (length < min_size || length > max_size)
            {
              auto err = std::format(
                "{}, expected between {} and {} args ({}[, {}])",
                actual,
                min_size,
                max_size,
                ccf::ds::join(args_spec.required_args, ", "),
                ccf::ds::join(args_spec.optional_args, ", "));
              return JS_ThrowTypeError(ctx, "%s", err.c_str());
            }
          }
        }
        catch (const std::exception& e)
        {
          return JS_ThrowTypeError(
            ctx,
            "%s does not export a function named %s: %s",
            path.c_str(),
            fn_name.c_str(),
            e.what());
        }
      }

      return ccf::js::core::constants::True;
    }
  }

  void GovExtension::install(js::core::Context& ctx)
  {
    auto gov = ctx.new_obj();

    CCF_JS_CHECK_OR_THROW(gov.set(
      "validateConstitution",
      ctx.new_c_function(js_validate_constitution, "validateConstitution", 1)));

    auto ccf = ctx.get_or_create_global_property("ccf", ctx.new_obj());
    CCF_JS_CHECK_OR_THROW(ccf.set("gov", std::move(gov)));
  }
}
