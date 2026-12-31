// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#include "ccf/crypto/ec_key_pair.h"
#include "ccf/ds/x509_time_fmt.h"
#include "ccf/endpoints/common_auth_policies.h"
#include "ccf/js/common_context.h"
#include "ccf/js/core/wrapped_value.h"
#include "ccf/js/extensions/ccf/consensus.h"
#include "ccf/js/extensions/ccf/crypto.h"
#include "ccf/js/extensions/ccf/gov.h"
#include "ccf/js/extensions/ccf/historical.h"
#include "ccf/js/extensions/ccf/kv.h"
#include "ccf/js/extensions/snp_attestation.h"
#include "ccf/js/registry.h"
#include "ccf/js/samples/governance_driven_registry.h"
#include "ccf/pal/attestation_sev_snp.h"
#include "ccf/pal/sev_snp_cpuid.h"
#include "ccf/service/tables/modules.h"
#include "js/extensions/ccf/scoped_cleanse.h"
#include "js/global_class_ids.h"
#include "js/interpreter_cache.h"
#include "js/modules/kv_bytecode_module_loader.h"
#include "js/permissions_checks.h"
#include "kv/null_encryptor.h"
#include "kv/store.h"
#include "kv/untyped_map.h"
#include "node/rpc/http_rpc_context.h"
#include "node/rpc/test/node_stub.h"
#include "node/tx_receipt_impl.h"
#include "service/tables/signatures.h"

#include <format>

#define DOCTEST_CONFIG_IMPLEMENT
#include <algorithm>
#include <condition_variable>
#include <doctest/doctest.h>
#include <future>
#include <malloc.h>
#include <mutex>
#include <random>
#include <type_traits>

namespace registry_compatibility
{
  class BaseRegistry : public ccf::js::BaseDynamicJSEndpointRegistry
  {
  public:
    BaseRegistry(ccf::AbstractNodeContext& context) :
      BaseDynamicJSEndpointRegistry(context)
    {}
  };

  class AuditedRegistry : public ccf::js::DynamicJSEndpointRegistry
  {
  public:
    AuditedRegistry(ccf::AbstractNodeContext& context) :
      DynamicJSEndpointRegistry(context)
    {}
  };
}

using namespace ccf::js;

TEST_CASE("JS interpreters are constructed concurrently")
{
  using namespace std::chrono_literals;

  const auto run =
    [](const std::optional<ccf::endpoints::InterpreterReusePolicy>& reuse) {
      ccf::js::InterpreterCache cache(1);
      std::mutex lock;
      std::condition_variable cv;
      size_t active = 0;
      size_t max_active = 0;
      bool release = false;

      cache.set_interpreter_factory([&](TxAccess access) {
        {
          std::unique_lock guard(lock);
          ++active;
          max_active = std::max(max_active, active);
          if (active == 2)
          {
            release = true;
            cv.notify_all();
          }
          else
          {
            cv.wait_for(guard, 30s, [&] { return release; });
          }
          --active;
        }
        return std::make_shared<ccf::js::core::Context>(access);
      });

      auto first = std::async(std::launch::async, [&] {
        return cache.get_interpreter(TxAccess::APP_RW, reuse, 0);
      });
      auto second = std::async(std::launch::async, [&] {
        return cache.get_interpreter(TxAccess::APP_RW, reuse, 0);
      });

      const auto first_interpreter = first.get();
      const auto second_interpreter = second.get();
      REQUIRE(max_active == 2);
      if (reuse.has_value())
      {
        REQUIRE(first_interpreter == second_interpreter);
      }
      else
      {
        REQUIRE(first_interpreter != second_interpreter);
      }
    };

  run(std::optional<ccf::endpoints::InterpreterReusePolicy>{});
  run(ccf::endpoints::InterpreterReusePolicy{
    .kind = ccf::endpoints::InterpreterReusePolicy::Kind::KeyBased,
    .key = "test"});
}

TEST_CASE("Runtime limits cover top-level module evaluation")
{
  ccf::JSRuntimeOptions options;
  ccf::js::core::Context ctx(TxAccess::APP_RO);
  JS_UpdateStackTop(ctx.runtime());

  SUBCASE("Heap")
  {
    options.max_heap_bytes = 10 * 1024 * 1024;
    const ccf::js::core::RuntimeLimitsScope limits(
      ctx, options, ccf::js::core::RuntimeLimitsPolicy::NONE);
    CHECK_THROWS_WITH_AS(
      ctx.get_exported_function(
        "globalThis.largeAllocation = new Uint8Array(50 * 1024 * 1024);"
        "export function handler() {}",
        "handler",
        "heap.js"),
      doctest::Contains("out of memory"),
      std::runtime_error);
  }

  SUBCASE("Stack")
  {
    options.max_stack_bytes = 64 * 1024;
    const ccf::js::core::RuntimeLimitsScope limits(
      ctx, options, ccf::js::core::RuntimeLimitsPolicy::NONE);
    CHECK_THROWS_WITH_AS(
      ctx.get_exported_function(
        "function recurse() { recurse(); }"
        "recurse();"
        "export function handler() {}",
        "handler",
        "stack.js"),
      doctest::Contains("stack overflow"),
      std::runtime_error);
  }

  SUBCASE("Execution time")
  {
    options.max_execution_time_ms = 1;
    const ccf::js::core::RuntimeLimitsScope limits(
      ctx, options, ccf::js::core::RuntimeLimitsPolicy::NONE);
    CHECK_THROWS_AS(
      ctx.get_exported_function(
        "while (true) {}"
        "export function handler() {}",
        "handler",
        "time.js"),
      std::runtime_error);
    CHECK(ctx.interrupt_data.request_timed_out);
  }
}

TEST_CASE("Runtime limits reset timeout state for reused interpreters")
{
  ccf::js::core::Context ctx(TxAccess::APP_RO);
  JS_UpdateStackTop(ctx.runtime());

  auto handler = ctx.get_exported_function(
    "export function handler() { while (true) {} }", "handler", "timeout.js");
  ccf::JSRuntimeOptions options;
  options.max_execution_time_ms = 1;
  REQUIRE(ctx
            .call_with_rt_options(
              handler, {}, options, ccf::js::core::RuntimeLimitsPolicy::NONE)
            .is_exception());
  REQUIRE(ctx.interrupt_data.request_timed_out);
  ctx.error_message();

  const ccf::js::core::RuntimeLimitsScope limits(
    ctx, options, ccf::js::core::RuntimeLimitsPolicy::NONE);
  CHECK_FALSE(ctx.interrupt_data.request_timed_out);
}

namespace
{
  // Minimal test-only extension that either installs successfully or throws
  // std::runtime_error from install().
  class TestExtension : public ccf::js::extensions::ExtensionInterface
  {
  public:
    bool throw_on_install = false;
    bool installed = false;

    void install(ccf::js::core::Context& /*ctx*/) override
    {
      if (throw_on_install)
      {
        throw std::runtime_error("install failed");
      }
      installed = true;
    }
  };

  // Non-std::exception type, matching the shape of
  // ccf::kv::CompactedVersionConflict.
  struct NonStdException
  {};
}

TEST_CASE("Extension teardown runs for non-std::exception unwinds")
{
  ccf::js::core::Context ctx(TxAccess::APP_RO);
  JS_UpdateStackTop(ctx.runtime());

  auto ext = std::make_shared<TestExtension>();

  try
  {
    struct ExtensionScope
    {
      ccf::js::core::Context& ctx;
      ccf::js::extensions::Extensions installed;

      explicit ExtensionScope(ccf::js::core::Context& c) : ctx(c) {}

      void add(const ccf::js::extensions::ExtensionPtr& extension)
      {
        ctx.add_extension(extension);
        installed.push_back(extension);
      }

      ~ExtensionScope()
      {
        for (const auto& extension : installed)
        {
          ctx.remove_extension(extension);
        }
      }
    };

    ExtensionScope scope(ctx);
    scope.add(ext);
    REQUIRE(ctx.get_extension<TestExtension>() == ext.get());
    throw NonStdException{};
  }
  catch (const NonStdException&)
  {
    // Expected: destructor of the scope should have removed the extension.
  }

  CHECK(ctx.get_extension<TestExtension>() == nullptr);
}

TEST_CASE(
  "Extension teardown only removes successfully-installed extensions on "
  "partial failure")
{
  ccf::js::core::Context ctx(TxAccess::APP_RO);
  JS_UpdateStackTop(ctx.runtime());

  auto good = std::make_shared<TestExtension>();
  auto bad = std::make_shared<TestExtension>();
  bad->throw_on_install = true;
  auto never_added = std::make_shared<TestExtension>();

  bool caught = false;
  try
  {
    struct ExtensionScope
    {
      ccf::js::core::Context& ctx;
      ccf::js::extensions::Extensions installed;

      explicit ExtensionScope(ccf::js::core::Context& c) : ctx(c) {}

      void add(const ccf::js::extensions::ExtensionPtr& extension)
      {
        try
        {
          ctx.add_extension(extension);
        }
        catch (...)
        {
          ctx.remove_extension(extension);
          throw;
        }
        installed.push_back(extension);
      }

      ~ExtensionScope()
      {
        for (const auto& extension : installed)
        {
          ctx.remove_extension(extension);
        }
      }
    };

    ExtensionScope scope(ctx);
    scope.add(good);
    scope.add(bad); // throws from install()
    scope.add(never_added); // unreachable
  }
  catch (const std::runtime_error&)
  {
    caught = true;
  }

  REQUIRE(caught);
  // 'good' was installed and must have been removed.
  CHECK(ctx.get_extension<TestExtension>() == nullptr);
  // 'never_added' must not have been touched by install().
  CHECK_FALSE(never_added->installed);
}

TEST_CASE("error_message drains secondary exceptions raised during extraction")
{
  ccf::js::core::Context ctx(TxAccess::APP_RO);
  JS_UpdateStackTop(ctx.runtime());

  // First call: throw an Error whose 'stack' getter itself throws. Extracting
  // the stack property inside error_message() must not leave that secondary
  // exception behind on the context.
  auto stack_getter_throws = ctx.get_exported_function(
    "export function handler() {"
    "  const e = new Error('primary');"
    "  Object.defineProperty(e, 'stack', {"
    "    get() { throw new Error('secondary'); }"
    "  });"
    "  throw e;"
    "}",
    "handler",
    "stack_getter.js");

  ccf::JSRuntimeOptions options;
  const auto result = ctx.call_with_rt_options(
    stack_getter_throws, {}, options, ccf::js::core::RuntimeLimitsPolicy::NONE);
  REQUIRE(result.is_exception());

  const auto [reason, trace] = ctx.error_message();
  // The primary exception's toString reason is reported (Error{message}).
  CHECK(reason.find("primary") != std::string::npos);
  // The secondary exception raised while reading .stack must have been
  // drained; the interpreter must be safe to reuse.
  CHECK(JS_HasException(ctx) == 0);

  // Second call: a fresh, unrelated exception. error_message() must report
  // its own reason, not anything left over from the previous call.
  auto second = ctx.get_exported_function(
    "export function handler() { throw new Error('second'); }",
    "handler",
    "second.js");
  const auto second_result = ctx.call_with_rt_options(
    second, {}, options, ccf::js::core::RuntimeLimitsPolicy::NONE);
  REQUIRE(second_result.is_exception());
  const auto [second_reason, second_trace] = ctx.error_message();
  CHECK(second_reason.find("second") != std::string::npos);
  CHECK(second_reason.find("primary") == std::string::npos);
  CHECK(JS_HasException(ctx) == 0);
}

TEST_CASE("Check KV Map access")
{
  constexpr auto public_internal_table_name = "public:ccf.internal.table";
  constexpr auto private_internal_table_name = "ccf.internal.table";

  constexpr auto public_gov_table_name = "public:ccf.gov.table";
  constexpr auto private_gov_table_name = "ccf.gov.table";

  constexpr auto public_app_table_name = "public:table";
  constexpr auto private_app_table_name = "table";
  {
    INFO("In application context");
    {
      INFO("Public internal tables are read-only");
      REQUIRE(
        check_kv_map_access(TxAccess::APP_RW, public_internal_table_name) ==
        KVAccessPermissions::READ_ONLY);
    }

    {
      INFO("Private tables in internal namespace cannot even be read");
      REQUIRE(
        check_kv_map_access(TxAccess::APP_RW, private_internal_table_name) ==
        KVAccessPermissions::ILLEGAL);
    }

    {
      INFO("Governance tables are read-only");
      REQUIRE(
        check_kv_map_access(TxAccess::APP_RW, public_gov_table_name) ==
        KVAccessPermissions::READ_ONLY);
    }

    {
      INFO("Private tables in governance namespace cannot even be read");
      REQUIRE(
        check_kv_map_access(TxAccess::APP_RW, private_gov_table_name) ==
        KVAccessPermissions::ILLEGAL);
    }

    {
      INFO("Public application tables are read-write");
      REQUIRE(
        check_kv_map_access(TxAccess::APP_RW, public_app_table_name) ==
        KVAccessPermissions::READ_WRITE);

      {
        INFO(
          "Unless the operation is read-only, in which case they're read-only");
        REQUIRE(
          check_kv_map_access(TxAccess::APP_RO, public_app_table_name) ==
          KVAccessPermissions::READ_ONLY);
      }
    }

    {
      INFO("Private application tables are read-write");
      REQUIRE(
        check_kv_map_access(TxAccess::APP_RW, private_app_table_name) ==
        KVAccessPermissions::READ_WRITE);

      {
        INFO(
          "Unless the operation is read-only, in which case they're read-only");
        REQUIRE(
          check_kv_map_access(TxAccess::APP_RO, private_app_table_name) ==
          KVAccessPermissions::READ_ONLY);
      }
    }
  }

  {
    INFO("In read-only governance context (ballot, validate, resolve)");
    {
      INFO("Public internal tables are read-only");
      REQUIRE(
        check_kv_map_access(TxAccess::GOV_RO, public_internal_table_name) ==
        KVAccessPermissions::READ_ONLY);
    }

    {
      INFO("Private tables in internal namespace cannot even be read");
      REQUIRE(
        check_kv_map_access(TxAccess::GOV_RO, private_internal_table_name) ==
        KVAccessPermissions::ILLEGAL);
    }

    {
      INFO("Governance tables are read-only");
      REQUIRE(
        check_kv_map_access(TxAccess::GOV_RO, public_gov_table_name) ==
        KVAccessPermissions::READ_ONLY);
    }

    {
      INFO("Private tables in governance namespace cannot even be read");
      REQUIRE(
        check_kv_map_access(TxAccess::GOV_RO, private_gov_table_name) ==
        KVAccessPermissions::ILLEGAL);
    }

    {
      INFO("Public application cannot even be read");
      REQUIRE(
        check_kv_map_access(TxAccess::GOV_RO, public_app_table_name) ==
        KVAccessPermissions::ILLEGAL);
    }

    {
      INFO("Private application cannot even be read");
      REQUIRE(
        check_kv_map_access(TxAccess::GOV_RO, private_app_table_name) ==
        KVAccessPermissions::ILLEGAL);
    }
  }

  {
    INFO("In read-write governance context (apply)");

    {
      INFO("Public internal tables are read-only");
      REQUIRE(
        check_kv_map_access(TxAccess::GOV_RW, public_internal_table_name) ==
        KVAccessPermissions::READ_ONLY);
    }

    {
      INFO("Private tables in internal namespace cannot even be read");
      REQUIRE(
        check_kv_map_access(TxAccess::GOV_RW, private_internal_table_name) ==
        KVAccessPermissions::ILLEGAL);
    }

    {
      INFO("Governance tables are read-write");
      REQUIRE(
        check_kv_map_access(TxAccess::GOV_RW, public_gov_table_name) ==
        KVAccessPermissions::READ_WRITE);
    }

    {
      INFO("Private tables in governance namespace cannot even be read");
      REQUIRE(
        check_kv_map_access(TxAccess::GOV_RW, private_gov_table_name) ==
        KVAccessPermissions::ILLEGAL);
    }

    {
      INFO("Public applications tables cannot be read, but can be written to");
      REQUIRE(
        check_kv_map_access(TxAccess::GOV_RW, public_app_table_name) ==
        KVAccessPermissions::WRITE_ONLY);
    }

    {
      INFO("Private applications tables cannot even be read");
      REQUIRE(
        check_kv_map_access(TxAccess::GOV_RW, private_app_table_name) ==
        KVAccessPermissions::ILLEGAL);
    }
  }

  for (const auto access :
       {TxAccess::APP_RO, TxAccess::APP_RW, TxAccess::GOV_RO, TxAccess::GOV_RW})
  {
    CAPTURE(access);
    for (const auto* table :
         {ccf::Tables::SIGNATURES,
          ccf::Tables::COSE_SIGNATURES,
          ccf::Tables::SERIALISED_MERKLE_TREE})
    {
      CAPTURE(table);
      CHECK(check_kv_map_access(access, table) == KVAccessPermissions::ILLEGAL);
      CHECK(
        check_kv_map_access(
          access, table, extensions::kvhelpers::KVSource::CurrentTx) ==
        KVAccessPermissions::ILLEGAL);
      CHECK(
        check_kv_map_access(
          access, table, extensions::kvhelpers::KVSource::Historical) ==
        KVAccessPermissions::READ_ONLY);
    }

    for (const auto* table :
         {"public:ccf.internal.table",
          "public:ccf.internal.signatures_other",
          "public:ccf.internal.signatures.nested",
          "public:ccf.internal.cose_signatures_other",
          "public:ccf.internal.tree_other"})
    {
      CAPTURE(table);
      CHECK(
        check_kv_map_access(access, table) == KVAccessPermissions::READ_ONLY);
      CHECK(
        check_kv_map_access(
          access, table, extensions::kvhelpers::KVSource::Historical) ==
        KVAccessPermissions::READ_ONLY);
    }
  }

  {
    INFO("Every permission is described accurately");
    REQUIRE(
      explain_kv_map_access(KVAccessPermissions::READ_WRITE, TxAccess::APP_RW)
        .contains("read-write"));
    REQUIRE(
      explain_kv_map_access(KVAccessPermissions::READ_ONLY, TxAccess::APP_RW)
        .contains("read-only"));
    REQUIRE(
      explain_kv_map_access(KVAccessPermissions::WRITE_ONLY, TxAccess::GOV_RW)
        .contains("write-only"));
    REQUIRE(
      explain_kv_map_access(KVAccessPermissions::ILLEGAL, TxAccess::APP_RW)
        .contains("inaccessible"));

    {
      INFO("A permitted table is never described as inaccessible");
      REQUIRE(!explain_kv_map_access(
                 KVAccessPermissions::READ_WRITE, TxAccess::APP_RW)
                 .contains("inaccessible"));
    }

    for (const auto permission_value : {4, 5, 255})
    {
      INFO("Unexpected permission bits are rejected");
      CAPTURE(permission_value);
      REQUIRE_THROWS_WITH_AS(
        explain_kv_map_access(
          static_cast<KVAccessPermissions>(permission_value), TxAccess::APP_RW),
        std::format("Unexpected KV access permission: {}", permission_value),
        std::logic_error);
    }
  }
}

bool str_contains(const std::string& s, std::string_view sv)
{
  const auto b = s.contains(sv);
  if (!b)
  {
    std::cout << std::format("Didn't find\n {}\nin\n {}\n", sv, s);
  }
  return b;
}

bool str_contains(const std::optional<std::string>& s, std::string_view sv)
{
  return str_contains(s.value_or(""), sv);
}

TEST_CASE("Common contexts do not expose constitution validation")
{
  for (const auto access :
       {TxAccess::APP_RO, TxAccess::APP_RW, TxAccess::GOV_RO, TxAccess::GOV_RW})
  {
    INFO("Transaction access: ", static_cast<int>(access));
    ccf::js::CommonContext ctx(access);
    CHECK(ctx.get_extension<ccf::js::extensions::GovExtension>() == nullptr);
    CHECK(ctx.get_global_obj()["ccf"]["gov"].is_undefined());
  }
}

using KVMap = ccf::kv::untyped::Map;

// Returns an error message if the JS script throws.
std::optional<std::string> run_kv_script(
  ccf::kv::Tx& tx,
  TxAccess access,
  const std::string& body,
  ccf::js::NamespaceRestriction namespace_restriction = {})
{
  ccf::js::core::Context ctx(access);
  ctx.add_extension(std::make_shared<ccf::js::extensions::KvExtension>(
    &tx, std::move(namespace_restriction)));

  const auto module = std::format("export function run() {{\n{}\n}}", body);
  auto func = ctx.get_exported_function(module, "run", "/test/kv_script");

  const auto result = ctx.call_with_rt_options(
    func, {}, std::nullopt, ccf::js::core::RuntimeLimitsPolicy::NONE);
  if (!result.is_exception())
  {
    return std::nullopt;
  }

  auto [reason, trace] = ctx.error_message();
  return reason;
}

bool table_contains(ccf::kv::Tx& tx, const std::string& table_name)
{
  auto* handle = tx.ro<KVMap>(table_name);
  return handle->has({'k'});
}

TEST_CASE("Interpreter cache without a clearing override")
{
  class LegacyInterpreterCache : public AbstractInterpreterCache
  {
    InterpreterCache cache{1};

  public:
    std::shared_ptr<core::Context> get_interpreter(
      TxAccess access,
      const std::optional<ccf::endpoints::InterpreterReusePolicy>& reuse,
      size_t freshness_marker) override
    {
      return cache.get_interpreter(access, reuse, freshness_marker);
    }

    void set_max_cached_interpreters(size_t max) override
    {
      cache.set_max_cached_interpreters(max);
    }

    void set_interpreter_factory(const InterpreterFactory& factory) override
    {
      cache.set_interpreter_factory(factory);
    }
  };

  LegacyInterpreterCache cache;
  CHECK_THROWS_WITH_AS(
    cache.clear_cached_interpreters(),
    "Interpreter cache does not support clearing",
    std::logic_error);
}

TEST_CASE_TEMPLATE(
  "JS registry instantiations and legacy subclass constructors link",
  Registry,
  registry_compatibility::BaseRegistry,
  registry_compatibility::AuditedRegistry,
  BaseDynamicJSEndpointRegistryT<ccf::BaseEndpointRegistry>,
  DynamicJSEndpointRegistryT<ccf::BaseEndpointRegistry>,
  BaseDynamicJSEndpointRegistryT<ccf::CommonEndpointRegistry>,
  DynamicJSEndpointRegistryT<ccf::CommonEndpointRegistry>)
{
  ccf::AbstractNodeContext context;
  context.install_subsystem(std::make_shared<ccf::StubNodeStateCache>());
  context.install_subsystem(std::make_shared<InterpreterCache>(1));
  if constexpr (std::is_base_of_v<ccf::UserEndpointRegistry, Registry>)
  {
    [[maybe_unused]] Registry registry(context);
  }
  else
  {
    [[maybe_unused]] Registry registry(
      context, default_js_registry_kv_prefix, "app");
  }
}

TEST_CASE("JS registry without built-ins dispatches JS and native endpoints")
{
  ccf::AbstractNodeContext context;
  context.install_subsystem(std::make_shared<ccf::StubNodeStateCache>());
  context.install_subsystem(std::make_shared<InterpreterCache>(1));
  const std::string prefix = "custom";
  DynamicJSEndpointRegistryT<ccf::BaseEndpointRegistry> registry(
    context, "public:test", prefix);
  registry.init_handlers();
  registry
    .make_endpoint(
      "/native",
      HTTP_GET,
      [](auto& ctx) { ctx.rpc_ctx->set_response_status(HTTP_STATUS_ACCEPTED); },
      ccf::no_auth_required)
    .install();

  ccf::kv::Store store;
  Bundle bundle;
  auto& properties = bundle.metadata.endpoints["/js/{id}"]["GET"];
  properties.js_module = "/handler.js";
  properties.js_function = "handler";
  properties.mode = ccf::endpoints::Mode::ReadOnly;
  properties.authn_policies = {"no_auth"};
  bundle.modules.push_back(
    {"/handler.js",
     "export function handler(request) { return {body: request.params.id}; }"});
  auto tx = store.create_tx();
  REQUIRE(
    registry.install_custom_endpoints_v1(tx, bundle) == ccf::ApiResult::OK);

  auto make_rpc_context = [](const std::string& path) {
    return std::make_shared<http::HttpRpcContext>(
      std::make_shared<ccf::SessionContext>(0, std::vector<uint8_t>{}),
      HTTP_GET,
      path,
      ccf::http::HeaderMap{},
      std::vector<uint8_t>{});
  };
  for (const auto* path : {"/tx", "/commit", "/receipt", "/api"})
  {
    INFO(path);
    auto rpc_ctx = make_rpc_context(path);
    CHECK(registry.find_endpoint(tx, *rpc_ctx) == nullptr);
    CHECK(registry.get_allowed_verbs(tx, *rpc_ctx).empty());
  }

  for (const auto* path : {"/native", "/js/42"})
  {
    auto rpc_ctx = make_rpc_context(path);
    auto endpoint = registry.find_endpoint(tx, *rpc_ctx);
    REQUIRE(endpoint != nullptr);
    CHECK(
      endpoint->full_uri_path ==
      (std::string_view(path) == "/native" ? "/custom/native" :
                                             "/custom/js/{id}"));
    CHECK(registry.get_allowed_verbs(tx, *rpc_ctx).contains(HTTP_GET));
    ccf::endpoints::EndpointContext endpoint_ctx(rpc_ctx, tx);
    registry.execute_endpoint(endpoint, endpoint_ctx);
    if (std::string_view(path) == "/native")
    {
      CHECK(rpc_ctx->get_response_status() == HTTP_STATUS_ACCEPTED);
    }
    else
    {
      CHECK(rpc_ctx->get_response_status() == HTTP_STATUS_OK);
      CHECK(rpc_ctx->get_response_body() == std::vector<uint8_t>{'4', '2'});
    }
  }

  nlohmann::json document;
  REQUIRE(
    registry.generate_openapi_document_v1(
      tx, "Test", "Registry base selection", "1.0", document) ==
    ccf::ApiResult::OK);
  CHECK(document["paths"].contains("/custom/native"));
  CHECK(document["paths"].contains("/custom/js/{id}"));
  CHECK_FALSE(document["paths"].contains("/custom/tx"));
}

TEST_CASE("JS registry namespace restrictions")
{
  class ReassignedRegistry : public DynamicJSEndpointRegistry
  {
  public:
    ReassignedRegistry(ccf::AbstractNodeContext& context) :
      DynamicJSEndpointRegistry(context)
    {
      modules_map = "public:relocated.modules";
      metadata_map = "public:relocated.metadata";
      interpreter_flush_map = "public:relocated.interpreter_flush";
      modules_quickjs_version_map = "public:relocated.modules_quickjs_version";
      modules_quickjs_bytecode_map =
        "public:relocated.modules_quickjs_bytecode";
      runtime_options_map = "public:relocated.runtime_options";
      recent_actions_map = "public:relocated.recent_actions";
      audit_input_map = "public:relocated.audit.input";
      audit_info_map = "public:relocated.audit.info";
    }
  };

  ccf::AbstractNodeContext context;
  context.install_subsystem(std::make_shared<ccf::StubNodeStateCache>());
  context.install_subsystem(std::make_shared<InterpreterCache>(1));

  std::unique_ptr<BaseDynamicJSEndpointRegistry> registry =
    std::make_unique<DynamicJSEndpointRegistry>(context);
  const NamespaceRestriction app_restriction =
    [](const std::string& name, std::string& explanation) {
      if (
        name == "public:app_restricted" ||
        name == "public:custom_endpoints.app_restricted")
      {
        explanation = "Restricted by the application";
        return KVAccessPermissions::ILLEGAL;
      }
      return KVAccessPermissions::READ_WRITE;
    };

  bool protect_registry_tables = true;
  bool uses_default_namespace = true;
  bool restrict_app_table = false;
  bool reenable_after_execution = false;
  std::set<std::string> additional_managed_tables;
  auto mode = ccf::endpoints::Mode::ReadWrite;
  SUBCASE("Registry protection applies without calling the setter") {}
  SUBCASE("Governance registry protects its reassigned tables only")
  {
    registry = std::make_unique<GovernanceDrivenJSRegistry>(context);
    uses_default_namespace = false;
    additional_managed_tables = {
      ccf::Tables::MODULES,
      ccf::endpoints::Tables::ENDPOINTS,
      ccf::Tables::INTERPRETER_FLUSH,
      ccf::Tables::MODULES_QUICKJS_VERSION,
      ccf::Tables::MODULES_QUICKJS_BYTECODE,
      ccf::Tables::JSENGINE};
  }
  SUBCASE("Reassigned tables outside the registry namespace")
  {
    registry = std::make_unique<ReassignedRegistry>(context);
    additional_managed_tables = {
      "public:relocated.modules",
      "public:relocated.metadata",
      "public:relocated.interpreter_flush",
      "public:relocated.modules_quickjs_version",
      "public:relocated.modules_quickjs_bytecode",
      "public:relocated.runtime_options",
      "public:relocated.recent_actions",
      "public:relocated.audit.input",
      "public:relocated.audit.info"};
    SUBCASE("Reassigned tables are protected by default") {}
    SUBCASE("Reassigned table protection can be disabled")
    {
      registry->set_js_kv_namespace_restriction({}, false);
      protect_registry_tables = false;
    }
  }
  SUBCASE("Setter protects registry tables by default")
  {
    registry->set_js_kv_namespace_restriction(app_restriction);
    restrict_app_table = true;
  }
  SUBCASE("Empty callback preserves default registry protection")
  {
    registry->set_js_kv_namespace_restriction({});
  }
  SUBCASE("Opt-out preserves the app restriction")
  {
    registry->set_js_kv_namespace_restriction(app_restriction, false);
    protect_registry_tables = false;
    restrict_app_table = true;
  }
  SUBCASE("Empty callback and opt-out disable all namespace restrictions")
  {
    registry->set_js_kv_namespace_restriction({}, false);
    protect_registry_tables = false;
  }
  SUBCASE("Full opt-out preserves read-only execution")
  {
    registry->set_js_kv_namespace_restriction({}, false);
    protect_registry_tables = false;
    mode = ccf::endpoints::Mode::ReadOnly;
  }
  SUBCASE("One-argument setter re-enables registry protection")
  {
    registry->set_js_kv_namespace_restriction({}, false);
    protect_registry_tables = false;
    reenable_after_execution = true;
  }

  ccf::kv::Store store;
  store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
  Bundle bundle;
  auto& properties = bundle.metadata.endpoints["/write"]["POST"];
  properties.js_module = "/write.js";
  properties.js_function = "write";
  properties.mode = mode;
  properties.interpreter_reuse =
    ccf::endpoints::InterpreterReusePolicy{.key = "namespace-restrictions"};
  bundle.modules.push_back({"/write.js", R"JS(
const handles = new Map();
export function write(request) {
  try {
    const table = request.body.text();
    if (!handles.has(table)) {
      handles.set(table, ccf.kv[table]);
    }
    handles.get(table).set(
      new Uint8Array([107]).buffer, new Uint8Array([118]).buffer);
  } catch (e) {
    return {statusCode: 400, body: e.message};
  }
  return {statusCode: 200};
}
)JS"});
  {
    auto tx = store.create_tx();
    REQUIRE(
      registry->install_custom_endpoints_v1(tx, bundle) == ccf::ApiResult::OK);
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }

  auto check_write = [&](const std::string& table, bool permitted) {
    INFO(table);
    auto rpc_ctx = std::make_shared<http::HttpRpcContext>(
      std::make_shared<ccf::SessionContext>(0, std::vector<uint8_t>{}),
      HTTP_POST,
      "/write",
      ccf::http::HeaderMap{},
      std::vector<uint8_t>(table.begin(), table.end()));
    auto tx = store.create_tx();
    // Remove any earlier write so a rejected attempt must leave the key absent.
    tx.rw<KVMap>(table)->remove({'k'});
    auto endpoint = registry->find_endpoint(tx, *rpc_ctx);
    REQUIRE(endpoint != nullptr);
    ccf::endpoints::EndpointContext endpoint_ctx(rpc_ctx, tx);
    registry->execute_endpoint(endpoint, endpoint_ctx);
    CHECK(
      rpc_ctx->get_response_status() ==
      (permitted ? HTTP_STATUS_OK : HTTP_STATUS_BAD_REQUEST));
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    auto read_tx = store.create_tx();
    CHECK(table_contains(read_tx, table) == permitted);
  };

  const bool read_write = mode == ccf::endpoints::Mode::ReadWrite;
  for (const auto& table : additional_managed_tables)
  {
    check_write(table, !protect_registry_tables && read_write);
  }

  const bool can_write_default_namespace =
    (!protect_registry_tables || !uses_default_namespace) && read_write;
  for (const auto* suffix :
       {"modules",
        "modules_quickjs_bytecode",
        "modules_quickjs_version",
        "metadata",
        "interpreter_flush",
        "runtime_options",
        "recent_actions",
        "audit.input",
        "audit.info",
        "my_table"})
  {
    check_write(
      std::format("public:custom_endpoints.{}", suffix),
      can_write_default_namespace);
  }
  check_write(
    "public:custom_endpoints.app_restricted",
    can_write_default_namespace && !restrict_app_table);
  check_write("public:app_restricted", !restrict_app_table && read_write);
  check_write("public:ordinary_app_table", read_write);
  check_write("public:relocated.ordinary_app_table", read_write);
  check_write("public:ccf.gov.table", false);
  check_write("public:ccf.internal.table", false);
  check_write("ccf.gov.table", false);
  check_write("ccf.internal.table", false);

  if (reenable_after_execution)
  {
    registry->set_js_kv_namespace_restriction(app_restriction);
    check_write("public:custom_endpoints.my_table", false);
    check_write("public:app_restricted", false);
    check_write("public:ordinary_app_table", true);

    registry->set_js_kv_namespace_restriction({}, false);
    check_write("public:custom_endpoints.my_table", true);
    check_write("public:app_restricted", true);
  }
}

// Access is resolved once, when a handle is created. These cases confirm that
// decision cannot then be bypassed by re-targeting a method at another
// receiver, or by mutating the handle from JS.
TEST_CASE("KV handle permissions")
{
  constexpr auto app_table = "public:my_app_table";
  constexpr auto gov_table = "public:ccf.gov.my_custom_table";
  constexpr auto private_app_table = "my_app_table";

  // Every script below operates on a single key, and refers to tables by these
  // names rather than repeating the string literals
  const auto js_prelude = std::format(
    R"JS(
const key = new Uint8Array([107]).buffer;
const value = new Uint8Array([118]).buffer;
const appTable = "{}";
const govTable = "{}";
const privateAppTable = "{}";
)JS",
    app_table,
    gov_table,
    private_app_table);

  auto make_store = []() {
    auto store = std::make_unique<ccf::kv::Store>();
    store->set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
    return store;
  };

  {
    INFO("Permitted operations on a handle still work");

    auto store = make_store();
    auto tx = store->create_tx();

    const auto err = run_kv_script(tx, TxAccess::APP_RW, js_prelude + R"JS(
const t = ccf.kv[appTable];
t.set(key, value);
if (!t.has(key)) { throw new Error("has"); }
if (new Uint8Array(t.get(key))[0] !== 118) { throw new Error("get"); }
if (t.size !== 1) { throw new Error("size"); }
let seen = 0;
t.forEach(() => { seen++; });
if (seen !== 1) { throw new Error("forEach"); }
t.delete(key);
if (t.has(key)) { throw new Error("delete"); }
)JS");
    REQUIRE(!err.has_value());
  }

  {
    INFO("Restrictions are enforced on a directly-used handle");

    auto store = make_store();
    auto tx = store->create_tx();

    const auto err = run_kv_script(tx, TxAccess::APP_RW, js_prelude + R"JS(
ccf.kv[govTable].set(key, value);
)JS");
    REQUIRE(!table_contains(tx, gov_table));
    REQUIRE(str_contains(err, "Cannot call \"set\" on table named"));
    REQUIRE(str_contains(err, gov_table));
  }

  {
    INFO("A permitted method cannot be re-targeted at a forged receiver");

    auto store = make_store();
    auto tx = store->create_tx();

    const auto err = run_kv_script(tx, TxAccess::APP_RW, js_prelude + R"JS(
ccf.kv[appTable].set.call({ _map_name: govTable }, key, value);
)JS");
    REQUIRE(!table_contains(tx, gov_table));
    REQUIRE(str_contains(err, "KV Map Handle object expected"));
  }

  {
    INFO("A permitted method cannot be re-targeted at a restricted handle");

    auto store = make_store();
    auto tx = store->create_tx();

    const auto err = run_kv_script(tx, TxAccess::APP_RW, js_prelude + R"JS(
ccf.kv[appTable].set.call(ccf.kv[govTable], key, value);
)JS");
    REQUIRE(!table_contains(tx, gov_table));
    REQUIRE(str_contains(err, "Cannot perform this operation on table named"));
    REQUIRE(str_contains(err, gov_table));
  }

  {
    INFO("A handle method cannot be invoked via a derived object");

    auto store = make_store();
    auto tx = store->create_tx();

    const auto err = run_kv_script(tx, TxAccess::APP_RW, js_prelude + R"JS(
Object.create(ccf.kv[appTable]).set(key, value);
)JS");
    REQUIRE(!table_contains(tx, app_table));
    REQUIRE(str_contains(err, "KV Map Handle object expected"));
  }

  {
    INFO("A handle method cannot be invoked via a Proxy");

    auto store = make_store();
    auto tx = store->create_tx();

    const auto err = run_kv_script(tx, TxAccess::APP_RW, js_prelude + R"JS(
const p = new Proxy(ccf.kv[appTable], {
  get(target, prop) {
    return prop === "_map_name" ? govTable : Reflect.get(target, prop);
  }
});
p.set(key, value);
)JS");
    REQUIRE(!table_contains(tx, gov_table));
    REQUIRE(str_contains(err, "KV Map Handle object expected"));
  }

  {
    INFO("Copying a handle's properties does not copy its identity");

    auto store = make_store();
    auto tx = store->create_tx();

    // Spreading a handle onto a plain object was the original forgery
    // primitive, when the table name was a JS property
    const auto err = run_kv_script(tx, TxAccess::APP_RW, js_prelude + R"JS(
const copy = { ...ccf.kv[appTable], _map_name: govTable };
copy.set(key, value);
)JS");
    REQUIRE(!table_contains(tx, gov_table));
    REQUIRE(str_contains(err, "KV Map Handle object expected"));
  }

  {
    INFO("A handle method cannot be bound to a forged receiver");

    auto store = make_store();
    auto tx = store->create_tx();

    const auto err = run_kv_script(tx, TxAccess::APP_RW, js_prelude + R"JS(
ccf.kv[appTable].set.bind({ _map_name: govTable })(key, value);
)JS");
    REQUIRE(!table_contains(tx, gov_table));
    REQUIRE(str_contains(err, "KV Map Handle object expected"));
  }

  {
    INFO("A denied method does not describe an unrelated permitted table");

    auto store = make_store();
    auto tx = store->create_tx();

    // The denied stub reports the table of whatever receiver it is given, so
    // that description must remain true when the receiver is permitted
    const auto err = run_kv_script(tx, TxAccess::APP_RW, js_prelude + R"JS(
ccf.kv[govTable].set.call(ccf.kv[appTable], key, value);
)JS");
    REQUIRE(!table_contains(tx, gov_table));
    REQUIRE(str_contains(err, app_table));
    REQUIRE(str_contains(err, "read-write"));
    REQUIRE(!err.value().contains("inaccessible"));
  }

  {
    INFO("Setting _map_name on a permitted handle does not redirect it");

    auto store = make_store();
    auto tx = store->create_tx();

    const auto err = run_kv_script(tx, TxAccess::APP_RW, js_prelude + R"JS(
const t = ccf.kv[appTable];
t._map_name = govTable;
t.set(key, value);
)JS");
    REQUIRE(!err.has_value());
    REQUIRE(!table_contains(tx, gov_table));
    REQUIRE(table_contains(tx, app_table));
  }

  {
    INFO("Governance ballots cannot read private application tables");

    auto store = make_store();

    {
      auto tx = store->create_tx();
      tx.rw<KVMap>(private_app_table)->put({'k'}, {'v'});
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    }

    auto tx = store->create_tx();
    const auto err = run_kv_script(tx, TxAccess::GOV_RO, js_prelude + R"JS(
const gov = ccf.kv["public:ccf.gov.proposals_info"];
const leaked = gov.get.call({ _map_name: privateAppTable }, key);
if (leaked !== undefined) {
  throw new Error("Leaked " + new Uint8Array(leaked));
}
)JS");
    REQUIRE(err.has_value());
    REQUIRE(!err.value().contains("Leaked"));
    REQUIRE(str_contains(err, "KV Map Handle object expected"));
  }
}

// Handle state is owned by C++ and released by a class finalizer, so it is only
// freed if QuickJS destroys every handle. These cases are the ones plain
// reference counting would not cover. Leaks are detected by the ASAN build.
TEST_CASE("KV handle lifetime")
{
  constexpr auto js_prelude = R"JS(
const key = new Uint8Array([107]).buffer;
const value = new Uint8Array([118]).buffer;
)JS";

  auto run = [&](const std::string& body) {
    ccf::kv::Store store;
    store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
    auto tx = store.create_tx();
    return run_kv_script(tx, TxAccess::APP_RW, js_prelude + body);
  };

  {
    INFO("Handle in a reference cycle, which only the cycle collector breaks");
    REQUIRE(!run(R"JS(
const t = ccf.kv["tbl"];
t.self = t;
t.indirect = { back: t };
t.set(key, value);
)JS")
               .has_value());
  }

  {
    INFO("Handle still reachable when the interpreter is destroyed");
    REQUIRE(!run(R"JS(
globalThis.escaped = ccf.kv["tbl"];
globalThis.escaped.set(key, value);
)JS")
               .has_value());
  }

  {
    INFO("Handle live while an exception unwinds");
    REQUIRE(run(R"JS(
globalThis.escaped = ccf.kv["tbl"];
throw new Error("boom");
)JS")
              .has_value());
  }

  {
    INFO("Handle whose methods were all replaced by denied stubs");
    REQUIRE(run(R"JS(
ccf.kv["public:ccf.gov.tbl"].set(key, value);
)JS")
              .has_value());
  }
}

// Returns error string, or nullopt if validation succeeded
std::optional<std::string> call_validate_constitution(
  const std::string& constitution,
  ccf::js::extensions::ExtensionPtr extra_extension = nullptr,
  const std::string& module_suffix = "",
  const std::optional<ccf::JSRuntimeOptions>& runtime_options = std::nullopt,
  bool* request_timed_out = nullptr,
  const std::string& call_prefix = "")
{
  ccf::js::core::Context ctx(TxAccess::GOV_RO);

  ctx.add_extension(std::make_shared<ccf::js::extensions::GovExtension>());

  if (extra_extension != nullptr)
  {
    ctx.add_extension(extra_extension);
  }

  const auto path = "/path/to/constitution";

  auto module = std::format(
                  "export function call_validate () {{\n"
                  "  {}\n"
                  "  let constitution = {};\n"
                  "  return ccf.gov.validateConstitution(constitution);\n"
                  "}}",
                  call_prefix,
                  constitution) +
    module_suffix;

  auto func = ctx.get_exported_function(module, "call_validate", path);

  const auto result = ctx.call_with_rt_options(
    func, {}, runtime_options, ccf::js::core::RuntimeLimitsPolicy::NONE);
  if (request_timed_out != nullptr)
  {
    *request_timed_out = ctx.interrupt_data.request_timed_out;
  }
  if (result.is_true())
  {
    return std::nullopt;
  }

  auto [reason, trace] = ctx.error_message();
  return reason;
}

int64_t global_side_effect_value = 0;

JSValue js_side_effect(
  [[maybe_unused]] JSContext* ctx,
  [[maybe_unused]] JSValueConst this_val,
  [[maybe_unused]] int argc,
  [[maybe_unused]] JSValueConst* argv)
{
  if (argc != 1)
  {
    return JS_ThrowTypeError(ctx, "Passed %d arguments, but expected 1", argc);
  }

  if (JS_ToInt64(ctx, &global_side_effect_value, argv[0]) < 0)
  {
    return ccf::js::core::constants::Exception;
  }

  return ccf::js::core::constants::Undefined;
}

class SideEffectExtension : public ccf::js::extensions::ExtensionInterface
{
public:
  size_t n = 0;

  SideEffectExtension() = default;

  void install(ccf::js::core::Context& ctx) override
  {
    auto side_effect_func = ctx.new_c_function(js_side_effect, "setGlobal", 1);
    ctx.get_or_create_global_property("setGlobal", std::move(side_effect_func));
  }
};

TEST_CASE("Constitution length coercion stays in the sub-context")
{
  const auto constitution = R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}

const keys = [];
const sink = {};
for (let i = 0; i < 4096; ++i) {
  const key = "sub_runtime_atom_" + i;
  keys.push(key);
  sink[key] = i;
}

Object.defineProperty(apply, "length", {
  value: {
    valueOf() {
      const result = { [keys[4095]]: 1 };
      Object.defineProperty(result, keys[4095], { writable: false });
      return result;
    }
  }
});
`)!!!";

  const auto error = call_validate_constitution(constitution);
  REQUIRE(error.has_value());
  REQUIRE(str_contains(
    error,
    "exports function apply with 0 args, expected 2 args (proposal, "
    "proposerId)"));
}

TEST_CASE("Constitution length errors stay in the sub-context")
{
  SUBCASE("property getter exception")
  {
    const auto constitution = R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}

Object.defineProperty(apply, "length", {
  get() {
    throw new Error("length getter failed");
  }
});
`)!!!";

    const auto error = call_validate_constitution(constitution);
    REQUIRE(error.has_value());
    REQUIRE(str_contains(error, "invalid length"));
    REQUIRE(str_contains(error, "length getter failed"));
    REQUIRE_FALSE(str_contains(error, "[unsupported type]"));
  }

  SUBCASE("coercion exception")
  {
    const auto constitution = R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}

Object.defineProperty(apply, "length", {
  value: {
    valueOf() {
      throw new Error("length coercion failed");
    }
  }
});
`)!!!";

    const auto error = call_validate_constitution(constitution);
    REQUIRE(error.has_value());
    REQUIRE(str_contains(error, "invalid length"));
    REQUIRE(str_contains(error, "length coercion failed"));
    REQUIRE_FALSE(str_contains(error, "[unsupported type]"));
  }
}

TEST_CASE("Constitution validation")
{
  {
    INFO("not a string");
    for (const auto& c : {"1", "1 + 2", "{}", "true", "null"})
    {
      const auto error = call_validate_constitution(c);
      REQUIRE(error.has_value());
      REQUIRE(str_contains(error, "not a string"));
    }
  }

  {
    INFO("empty");
    for (const auto& c : {"``", "\"\""})
    {
      const auto error = call_validate_constitution(c);
      REQUIRE(error.has_value());
      REQUIRE(str_contains(error, "empty"));
    }
  }

  {
    INFO("does not compile");
    for (const auto& c : {"`this is not syntactically valid JavaScript`"})
    {
      const auto error = call_validate_constitution(c);
      REQUIRE(error.has_value());
      REQUIRE(str_contains(error, "Failed to compile"));
    }
  }

  {
    INFO("missing validate");
    for (const auto& c : {R"!!!(`
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}
`)!!!"})
    {
      const auto error = call_validate_constitution(c);
      REQUIRE(error.has_value());
      REQUIRE(str_contains(error, "Failed to find export 'validate'"));
    }
  }

  {
    INFO("missing resolve");
    for (const auto& c : {R"!!!(`
export function validate(input) {}
export function apply(proposal, proposerId) {}
`)!!!"})
    {
      const auto error = call_validate_constitution(c);
      REQUIRE(error.has_value());
      REQUIRE(str_contains(error, "Failed to find export 'resolve'"));
    }
  }

  {
    INFO("missing apply");
    for (const auto& c : {R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
`)!!!"})
    {
      const auto error = call_validate_constitution(c);
      REQUIRE(error.has_value());
      REQUIRE(str_contains(error, "Failed to find export 'apply'"));
    }
  }

  {
    INFO("valid");

    for (const auto& c :
         {R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}
`)!!!",
          // Alternate signature for resolve, taking additional proposalId arg
          R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes, proposalId) {}
export function apply(proposal, proposerId) {}
`)!!!"})
    {
      const auto error = call_validate_constitution(c);
      REQUIRE(!error.has_value());
    }
  }

  {
    INFO("sandboxing");

    {
      INFO(
        "code in outer module (existing constitution) may have side effects");
      const auto constitution = R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}
`)!!!";

      auto side_effect_extension = std::make_shared<SideEffectExtension>();
      REQUIRE(global_side_effect_value == 0);
      const auto error = call_validate_constitution(
        constitution, {side_effect_extension}, "\nsetGlobal(42);");
      REQUIRE(!error.has_value());
      REQUIRE(global_side_effect_value == 42);
    }

    {
      INFO("code inside proposed constitution has no side effects");
      const auto constitution = R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}
setGlobal(100)
`)!!!";

      auto side_effect_extension = std::make_shared<SideEffectExtension>();
      REQUIRE(global_side_effect_value == 42);
      auto error =
        call_validate_constitution(constitution, {side_effect_extension});
      REQUIRE(!error.has_value());
      REQUIRE(global_side_effect_value == 42); // No change
    }
  }

  {
    INFO("error detectability");

    {
      INFO("exceptions at module scope are not checked");
      // The proposed constitution is evaluated without the CCF APIs it may use
      // at module scope, so exceptions thrown there are not treated as
      // validation failures. Only failures of the interpreter itself are, see
      // "Constitution validation is bounded by runtime limits".
      for (const auto& c :
           {R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}

throw new Error("I'm not happy");
`)!!!",
            R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}

foo.bar.baz;
`)!!!"})
      {
        const auto error = call_validate_constitution(c);
        REQUIRE_FALSE(error.has_value());
      }
    }

    {
      INFO("incorrect signatures");

      {
        INFO("arg count is checked");

        {
          INFO("validate low");
          const auto constitution = R"!!!(`
export function validate() {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}
`)!!!";

          auto error = call_validate_constitution(constitution);
          REQUIRE(error.has_value());
          REQUIRE(str_contains(
            error,
            "exports function validate with 0 args, expected 1 arg (input)"));
        }

        {
          INFO("validate high");
          const auto constitution = R"!!!(`
export function validate(a, b) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}
`)!!!";

          auto error = call_validate_constitution(constitution);
          REQUIRE(error.has_value());
          REQUIRE(str_contains(
            error,
            "exports function validate with 2 args, expected 1 arg (input)"));
        }

        {
          INFO("resolve low");
          const auto constitution = R"!!!(`
export function validate(input) {}
export function resolve(a, b) {}
export function apply(proposal, proposerId) {}
`)!!!";

          auto error = call_validate_constitution(constitution);
          REQUIRE(error.has_value());
          REQUIRE(str_contains(
            error,
            "exports function resolve with 2 args, expected between 3 and 4 "
            "args (proposal, proposerId, votes[, proposalId])"));
        }

        {
          INFO("resolve high");
          const auto constitution = R"!!!(`
export function validate(input) {}
export function resolve(a, b, c, d, e) {}
export function apply(proposal, proposerId) {}
`)!!!";

          auto error = call_validate_constitution(constitution);
          REQUIRE(error.has_value());
          REQUIRE(str_contains(
            error,
            "exports function resolve with 5 args, expected between 3 and 4 "
            "args (proposal, proposerId, votes[, proposalId])"));
        }

        {
          INFO("apply low");
          const auto constitution = R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(a) {}
`)!!!";

          auto error = call_validate_constitution(constitution);
          REQUIRE(error.has_value());
          REQUIRE(str_contains(
            error,
            "exports function apply with 1 arg, expected 2 args (proposal, "
            "proposerId)"));
        }

        {
          INFO("apply high");
          const auto constitution = R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(a, b, c) {}
`)!!!";

          auto error = call_validate_constitution(constitution);
          REQUIRE(error.has_value());
          REQUIRE(str_contains(
            error,
            "exports function apply with 3 args, expected 2 args (proposal, "
            "proposerId)"));
        }
      }

      {
        INFO("arg names are not checked");
        const auto constitution = R"!!!(`
export function validate(a) {}
export function resolve(a, b, c) {}
export function apply(a, b) {}
`)!!!";

        auto error = call_validate_constitution(constitution);
        REQUIRE_FALSE(error.has_value());
      }
    }
  }
}

TEST_CASE("Constitution validation is bounded by runtime limits")
{
  // Deliberately small limits, well below the defaults, so that evaluation
  // being bounded by the inherited limits rather than the defaults is
  // observable
  ccf::JSRuntimeOptions options;
  options.max_execution_time_ms = 200;
  options.max_heap_bytes = 8 * 1024 * 1024;

  {
    INFO("valid constitution is accepted under the same limits");
    const auto constitution = R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}
`)!!!";

    bool timed_out = false;
    const auto error = call_validate_constitution(
      constitution, nullptr, "", options, &timed_out);
    REQUIRE_FALSE(error.has_value());
    REQUIRE_FALSE(timed_out);
  }

  {
    INFO("infinite loop at module scope is interrupted");
    const auto constitution = R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}
for (;;) {}
`)!!!";

    bool timed_out = false;
    const auto start = std::chrono::steady_clock::now();
    const auto error = call_validate_constitution(
      constitution, nullptr, "", options, &timed_out);
    const auto elapsed = std::chrono::steady_clock::now() - start;

    REQUIRE(error.has_value());
    REQUIRE(str_contains(error, "took too long to evaluate"));
    REQUIRE(timed_out);
    // Bounded by the caller's limit, not the default execution time
    REQUIRE(
      elapsed < std::chrono::milliseconds(
                  ccf::JSRuntimeOptions::Defaults::max_execution_time_ms / 2));
  }

  {
    INFO("timeout cannot be caught by the calling constitution");
    const auto check_uncatchable = [&](const std::string& constitution) {
      // Wrap the call in a try/catch which would otherwise swallow the error
      const auto module_suffix = R"!!!(
export function call_validate_catching () {
  try {
    return call_validate();
  } catch (e) {
    return true;
  }
}
)!!!";

      ccf::js::core::Context ctx(TxAccess::GOV_RO);
      ctx.add_extension(std::make_shared<ccf::js::extensions::GovExtension>());
      const auto module =
        std::format(
          "export function call_validate () {{\n"
          "  let constitution = {};\n"
          "  return ccf.gov.validateConstitution(constitution);\n"
          "}}",
          constitution) +
        module_suffix;
      auto func = ctx.get_exported_function(
        module, "call_validate_catching", "/path/to/constitution");
      const auto result = ctx.call_with_rt_options(
        func, {}, options, ccf::js::core::RuntimeLimitsPolicy::NONE);
      REQUIRE(result.is_exception());
      REQUIRE(ctx.interrupt_data.request_timed_out);
      const auto reason = ctx.error_message().first;
      REQUIRE(str_contains(reason, "took too long to evaluate"));
    };

    SUBCASE("module evaluation")
    {
      check_uncatchable(R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}
for (;;) {}
`)!!!");
    }

    SUBCASE("length coercion")
    {
      check_uncatchable(R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}

Object.defineProperty(apply, "length", {
  value: {
    valueOf() {
      for (;;) {}
    }
  }
});
`)!!!");
    }
  }

  {
    INFO("remaining budget is inherited, rather than a fresh window");
    // The constitution takes less than the full budget to evaluate, so would
    // succeed in a fresh window, but the caller has already consumed a large
    // part of the budget before evaluating it
    const auto constitution = R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}
const start = Date.now();
while (Date.now() - start < 150) {}
`)!!!";
    const auto call_prefix =
      "const start = Date.now(); while (Date.now() - start < 120) {}";

    bool timed_out = false;
    const auto error = call_validate_constitution(
      constitution, nullptr, "", options, &timed_out, call_prefix);
    REQUIRE(error.has_value());
    REQUIRE(str_contains(error, "took too long to evaluate"));
    REQUIRE(timed_out);
  }

  {
    INFO("unbounded allocation at module scope is rejected");
    const auto constitution = R"!!!(`
export function validate(input) {}
export function resolve(proposal, proposerId, votes) {}
export function apply(proposal, proposerId) {}
const buffers = [];
for (;;) { buffers.push(new ArrayBuffer(1024 * 1024)); }
`)!!!";

    bool timed_out = false;
    const auto error = call_validate_constitution(
      constitution, nullptr, "", options, &timed_out);
    REQUIRE(error.has_value());
    // QuickJS throws null if it cannot allocate the error object itself.
    REQUIRE(
      (error->contains("out of memory") ||
       error->ends_with("Failed to execute proposed constitution: null")));
    REQUIRE_FALSE(timed_out);
  }
}

static int get_ref_count(JSValue v)
{
  REQUIRE(JS_VALUE_HAS_REF_COUNT(v));
  auto* p = __js_rc(JS_VALUE_GET_PTR(v));
  return p->ref_count;
}

TEST_CASE("JSWrappedValue copy assignment frees old value")
{
  JSRuntime* rt = JS_NewRuntime();
  REQUIRE(rt != nullptr);
  JSContext* ctx = JS_NewContext(rt);
  REQUIRE(ctx != nullptr);

  // Create two distinct JS objects (heap-allocated, so ref-counted)
  JSValue obj_a = JS_NewObject(ctx); // ref_count == 1
  JSValue obj_b = JS_NewObject(ctx); // ref_count == 1

  // Keep raw copies so we can inspect ref counts after wrapping
  JSValue raw_a = JS_DupValue(ctx, obj_a); // ref_count(a) == 2
  JSValue raw_b = JS_DupValue(ctx, obj_b); // ref_count(b) == 2

  {
    // Wrap both via the rvalue constructor (takes ownership, no dup)
    ccf::js::core::JSWrappedValue wa(ctx, std::move(obj_a));
    ccf::js::core::JSWrappedValue wb(ctx, std::move(obj_b));

    // raw_a has ref 2 (raw_a + wa), raw_b has ref 2 (raw_b + wb)
    REQUIRE(get_ref_count(raw_a) == 2);
    REQUIRE(get_ref_count(raw_b) == 2);

    // Copy-assign: wa = wb.  This should free the old obj_a held by wa
    wa = wb;

    // obj_a should have been freed by the assignment, leaving only raw_a
    REQUIRE(get_ref_count(raw_a) == 1);
    // obj_b should now be referenced by wa, wb, and raw_b
    REQUIRE(get_ref_count(raw_b) == 3);
  }
  // After both wrappers are destroyed, only our raw refs should remain
  REQUIRE(get_ref_count(raw_a) == 1);
  REQUIRE(get_ref_count(raw_b) == 1);

  JS_FreeValue(ctx, raw_a);
  JS_FreeValue(ctx, raw_b);
  JS_FreeContext(ctx);
  JS_FreeRuntime(rt);
}

// QuickJS frees the value passed to JS_SetProperty* and JS_DefinePropertyValue*
// on every return path, so the wrapper must relinquish its reference even when
// the set fails. Script can make these fail by placing a setter or read-only
// property on the target's prototype chain, or by making the target
// non-extensible, before the C++ side populates an object.
TEST_CASE("JSWrappedValue setters release the value when the set fails")
{
  ccf::js::core::Context ctx(TxAccess::APP_RW);
  JS_UpdateStackTop(ctx.runtime());

  // Drain any pending exception and return its message
  auto pending_exception = [&]() {
    REQUIRE(JS_HasException(ctx) != 0);
    return ctx.error_message().first;
  };

  SUBCASE("Non-extensible target")
  {
    auto target = ctx.new_obj();
    REQUIRE(JS_PreventExtensions(ctx, target.val) == 1);

    auto value = ctx.new_obj();
    JSValue raw = JS_DupValue(ctx, value.val);
    REQUIRE(get_ref_count(raw) == 2);

    REQUIRE(target.set("x", std::move(value)) == -1);
    REQUIRE(get_ref_count(raw) == 1);
    CHECK(pending_exception() == "TypeError: object is not extensible");

    JS_FreeValue(ctx, raw);
  }

  SUBCASE("Inherited throwing setter which retains the value")
  {
    auto handler = ctx.get_exported_function(
      "Object.defineProperty(Object.prototype, 'headers', {"
      "  set(v) { globalThis.leaked = v; throw new Error('boom'); },"
      "  configurable: true });"
      "export function handler() { globalThis.leaked.tag = 'ok'; "
      "return JSON.stringify(globalThis.leaked); }",
      "handler",
      "/test/poisoned_setter");

    auto target = ctx.new_obj();
    JSValue raw = ctx.undefined().val;
    {
      auto value = ctx.new_obj();
      raw = JS_DupValue(ctx, value.val);
      REQUIRE(get_ref_count(raw) == 2);

      REQUIRE(target.set("headers", std::move(value)) == -1);
      CHECK(pending_exception() == "Error: boom");
    }
    // Held by raw and by globalThis.leaked
    REQUIRE(get_ref_count(raw) == 2);

    // The stashed value must still be a valid object
    auto result = ctx.inner_call(handler, {});
    REQUIRE_FALSE(result.is_exception());
    CHECK(ctx.to_str(result).value() == "{\"tag\":\"ok\"}");

    JS_FreeValue(ctx, raw);
  }

  SUBCASE("Inherited read-only data property")
  {
    ctx.get_exported_function(
      "Object.defineProperty(Object.prototype, 'headers', {"
      "  value: 1, writable: false, configurable: true });"
      "export function handler() {}",
      "handler",
      "/test/poisoned_readonly");

    auto target = ctx.new_obj();
    auto value = ctx.new_obj();
    JSValue raw = JS_DupValue(ctx, value.val);
    REQUIRE(get_ref_count(raw) == 2);

    REQUIRE(target.set("headers", std::move(value)) == -1);
    REQUIRE(get_ref_count(raw) == 1);
    CHECK(pending_exception() == "TypeError: 'headers' is read-only");

    JS_FreeValue(ctx, raw);
  }

  SUBCASE("set_at_index on a non-extensible array")
  {
    auto target = ctx.new_array();
    REQUIRE(JS_PreventExtensions(ctx, target.val) == 1);

    auto value = ctx.new_obj();
    JSValue raw = JS_DupValue(ctx, value.val);
    REQUIRE(get_ref_count(raw) == 2);

    // Define does not request JS_PROP_THROW, so this is a rejection (0)
    // rather than an exception (-1), but the value is consumed either way
    REQUIRE(target.set_at_index(0, std::move(value)) == 0);
    REQUIRE(get_ref_count(raw) == 1);
    CHECK(JS_HasException(ctx) == 0);

    JS_FreeValue(ctx, raw);
  }
}

TEST_CASE("QuickJS rejects arena allocations above a lowered heap limit")
{
  ccf::js::core::Context ctx(TxAccess::APP_RW);
  auto* rt = static_cast<JSRuntime*>(ctx.runtime());
  auto* allocation = js_malloc_rt(rt, 17);
  REQUIRE(allocation != nullptr);
  static_cast<uint8_t*>(allocation)[0] = 42;

  JSMemoryUsage usage;
  JS_ComputeMemoryUsage(rt, &usage);
  REQUIRE(usage.malloc_size > 100);
  for (const auto limit : {size_t{100}, size_t(usage.malloc_size - 1)})
  {
    INFO("Heap limit: ", limit);
    JS_SetMemoryLimit(rt, limit);
    auto* extra = js_malloc_rt(rt, 17);
    CHECK(extra == nullptr);
    js_free_rt(rt, extra);

    // Even a reallocation which fits the existing arena slot must check the
    // cap.
    auto* resized = js_realloc_rt(rt, allocation, 17);
    CHECK(resized == nullptr);
    if (resized != nullptr)
    {
      allocation = resized;
    }
    CHECK(static_cast<uint8_t*>(allocation)[0] == 42);
  }

  // Freeing remains possible after lowering the cap.
  CHECK(js_realloc_rt(rt, allocation, 0) == nullptr);
  JS_SetMemoryLimit(rt, size_t(-1));
  allocation = js_malloc_rt(rt, 17);
  REQUIRE(allocation != nullptr);
  js_free_rt(rt, allocation);
}

TEST_CASE("QuickJS commits the maximum length of growable SharedArrayBuffers")
{
  // Growing a SharedArrayBuffer only raises its length, so its maximum length
  // must be allocated, and counted against the heap limit, on construction.
  ccf::js::core::Context ctx(TxAccess::APP_RW);
  auto* rt = static_cast<JSRuntime*>(ctx.runtime());
  constexpr size_t max_length = 1 << 20;

  JSMemoryUsage before;
  JS_ComputeMemoryUsage(rt, &before);

  const auto script = std::format(
    R"(
globalThis.shared = new SharedArrayBuffer(8, {{maxByteLength: {0}}});
shared.grow({0});
const view = new Uint8Array(shared);
view[{0} - 1] = 0x41;
view[{0} - 1] + view[{0} >> 1];
)",
    max_length);
  JSValue result =
    JS_Eval(ctx, script.c_str(), script.size(), "grow.js", JS_EVAL_TYPE_GLOBAL);
  REQUIRE_FALSE(JS_IsException(result));
  int32_t value = 0;
  REQUIRE(JS_ToInt32(ctx, &value, result) == 0);
  CHECK(value == 0x41);
  JS_FreeValue(ctx, result);

  JSMemoryUsage after;
  JS_ComputeMemoryUsage(rt, &after);
  CHECK(after.malloc_size - before.malloc_size >= max_length);

  JS_SetMemoryLimit(rt, after.malloc_size + max_length / 2);
  const auto over_limit =
    std::format("new SharedArrayBuffer(8, {{maxByteLength: {}}});", max_length);
  result = JS_Eval(
    ctx,
    over_limit.c_str(),
    over_limit.size(),
    "limit.js",
    JS_EVAL_TYPE_GLOBAL);
  CHECK(JS_IsException(result));
  JS_FreeValue(ctx, result);
  JS_SetMemoryLimit(rt, size_t(-1));
  JS_FreeValue(ctx, JS_GetException(ctx));
}

TEST_CASE("QuickJS reports out of memory when compiling above the heap limit")
{
  // The compiler does not survive failed allocations, so it must reach the
  // heap limit only at points where it can stop. Compile under every limit
  // from too small to sufficient: each attempt must either succeed or fail
  // with an out of memory error, and must leave the limit in place.
  const std::string script = R"(
function sum(values) {
  let total = 0;
  for (const value of values) {
    total += value;
  }
  return total;
}
class Counter {
  #count = 0;
  static label = `counter ${1 + 1}`;
  get count() { return this.#count; }
  increment(by = 1) { this.#count += by; return this; }
}
const double = (x) => x * 2;
async function* generate(limit) {
  for (let i = 0; i < limit; ++i) {
    try {
      yield await double(i);
    } catch (e) {
      throw new Error(`failed at ${i}`, { cause: e });
    } finally {
      sum([i, i]);
    }
  }
}
const { a, b: [c, ...d], ...e } = { a: 1, b: [2, 3, 4], f: /x+(y|z)*/giu };
label: for (var i in e) { switch (i) { case "f": break label; default: continue; } }
)";

  for (const auto eval_type : {JS_EVAL_TYPE_GLOBAL, JS_EVAL_TYPE_MODULE})
  {
    INFO("Eval type: ", eval_type);
    ccf::js::core::Context ctx(TxAccess::APP_RW);
    auto* rt = static_cast<JSRuntime*>(ctx.runtime());

    size_t failures = 0;
    bool compiled = false;
    for (size_t extra = 0; !compiled; extra += 48)
    {
      INFO("Extra heap: ", extra);
      REQUIRE(extra < 16 * 1024 * 1024);

      JSMemoryUsage usage;
      JS_ComputeMemoryUsage(rt, &usage);
      const auto limit = usage.malloc_size + static_cast<int64_t>(extra);
      JS_SetMemoryLimit(rt, limit);
      JSValue result = JS_Eval(
        ctx,
        script.c_str(),
        script.size(),
        "limit.js",
        eval_type | JS_EVAL_FLAG_COMPILE_ONLY);
      JS_ComputeMemoryUsage(rt, &usage);
      CHECK(usage.malloc_limit == limit);
      JS_SetMemoryLimit(rt, size_t(-1));

      if (JS_IsException(result))
      {
        ++failures;
        JSValue exception = JS_GetException(ctx);
        // If even the error cannot be allocated, QuickJS throws null
        if (!JS_IsNull(exception))
        {
          const char* message = JS_ToCString(ctx, exception);
          REQUIRE(message != nullptr);
          CHECK(std::string(message).contains("out of memory"));
          JS_FreeCString(ctx, message);
        }
        JS_FreeValue(ctx, exception);
      }
      else
      {
        compiled = true;
      }
      JS_FreeValue(ctx, result);
    }
    CHECK(failures > 100);
  }
}

namespace
{
  // Enforces the heap limit as the default QuickJS allocator does, and
  // records the largest heap size reached in the runtime's opaque size_t.
  void record_peak(JSMallocState* state)
  {
    auto* peak = static_cast<size_t*>(state->opaque);
    *peak = std::max(*peak, state->malloc_size);
  }

  void* peak_tracking_malloc(JSMallocState* state, size_t size)
  {
    if (state->malloc_size + size > state->malloc_limit)
    {
      return nullptr;
    }
    void* ptr = malloc(size);
    if (ptr != nullptr)
    {
      state->malloc_count++;
      state->malloc_size += malloc_usable_size(ptr);
      record_peak(state);
    }
    return ptr;
  }

  void peak_tracking_free(JSMallocState* state, void* ptr)
  {
    if (ptr != nullptr)
    {
      state->malloc_count--;
      state->malloc_size -= malloc_usable_size(ptr);
      free(ptr);
    }
  }

  void* peak_tracking_realloc(JSMallocState* state, void* ptr, size_t size)
  {
    if (ptr == nullptr)
    {
      return size == 0 ? nullptr : peak_tracking_malloc(state, size);
    }
    if (size == 0)
    {
      peak_tracking_free(state, ptr);
      return nullptr;
    }
    const auto old_size = malloc_usable_size(ptr);
    if (state->malloc_size + size - old_size > state->malloc_limit)
    {
      return nullptr;
    }
    void* new_ptr = realloc(ptr, size);
    if (new_ptr != nullptr)
    {
      state->malloc_size += malloc_usable_size(new_ptr) - old_size;
      record_peak(state);
    }
    return new_ptr;
  }

  const JSMallocFunctions peak_tracking_malloc_functions = {
    peak_tracking_malloc, peak_tracking_free, peak_tracking_realloc, nullptr};
}

TEST_CASE("QuickJS bounds heap use when compiling nested arrow functions")
{
  // Nested arrow functions with expression bodies all end on the same token,
  // and each then keeps a copy of its source text. The heap limit is lifted
  // while compiling, so it must be tested between those copies: otherwise
  // this script would allocate one copy of its long tail per function.
  constexpr size_t depth = 200;
  constexpr size_t tail_size = 256 * 1024;
  std::string script;
  for (size_t i = 0; i < depth; ++i)
  {
    script += "x=>";
  }
  script += "0";
  for (size_t i = 0; i < tail_size / 2; ++i)
  {
    script += "+0";
  }

  size_t peak = 0;
  JSRuntime* rt = JS_NewRuntime2(&peak_tracking_malloc_functions, &peak);
  REQUIRE(rt != nullptr);
  JSContext* ctx = JS_NewContext(rt);
  REQUIRE(ctx != nullptr);

  // With no limit, compilation succeeds and needs a copy per function
  JSValue result = JS_Eval(
    ctx,
    script.c_str(),
    script.size(),
    "arrows.js",
    JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY);
  REQUIRE_FALSE(JS_IsException(result));
  JS_FreeValue(ctx, result);
  JS_RunGC(rt);

  JSMemoryUsage usage;
  JS_ComputeMemoryUsage(rt, &usage);
  const auto base = static_cast<size_t>(usage.malloc_size);
  REQUIRE(peak > base + (depth / 2) * tail_size);

  // Enough to parse the script, but only room for a few of the copies
  const size_t limit = base + 16 * tail_size;
  JS_SetMemoryLimit(rt, limit);
  peak = base;
  result = JS_Eval(
    ctx,
    script.c_str(),
    script.size(),
    "arrows.js",
    JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY);
  JS_SetMemoryLimit(rt, size_t(-1));

  REQUIRE(JS_IsException(result));
  JSValue exception = JS_GetException(ctx);
  const char* message = JS_ToCString(ctx, exception);
  REQUIRE(message != nullptr);
  CHECK(std::string(message).contains("out of memory"));
  JS_FreeCString(ctx, message);
  JS_FreeValue(ctx, exception);

  // At most one further copy is made once the limit is exceeded
  CHECK(peak > limit);
  CHECK(peak < limit + 2 * tail_size);

  JS_FreeContext(ctx);
  JS_FreeRuntime(rt);
}

TEST_CASE("QuickJS does not resume compiling after exceeding the heap limit")
{
  // The parser ignores errors raised while it looks ahead, for instance to
  // find whether a parameter list contains default values. If the heap limit
  // is exceeded during such a lookahead, and reporting that error triggers a
  // garbage collection which frees enough memory, compilation must still
  // fail rather than continue with an incomplete lookahead. Here it would
  // miss the default value of 'b', compile 'f' without a separate parameter
  // scope, and so make f() return "inner".
  constexpr size_t key_size = 64 * 1024;
  const std::string script = std::format(
    "var x = 'outer';"
    "function f({{\"{}\": a}}, b = () => x) {{ var x = 'inner'; return b(); }}"
    "f({{}});",
    std::string(key_size, 'k'));
  const std::string garbage =
    "(function() { const cycle = {}; cycle.self = cycle;"
    " cycle.data = new Uint8Array(4 << 20); })();";

  // Raise the limit until the script compiles. Without the fix, it first
  // "compiles" at a limit where the lookahead failed.
  bool compiled = false;
  size_t failed = 0;
  for (size_t extra = 0; !compiled; extra += 2048)
  {
    INFO("Extra heap: ", extra);
    REQUIRE(extra < 16 * 1024 * 1024);
    JSRuntime* rt = JS_NewRuntime();
    REQUIRE(rt != nullptr);
    JSContext* ctx = JS_NewContext(rt);
    REQUIRE(ctx != nullptr);

    // Leave unreachable memory behind, to be collected when the next object
    // is created: the out of memory error itself
    JS_SetGCThreshold(rt, size_t(-1));
    JS_FreeValue(
      ctx,
      JS_Eval(
        ctx,
        garbage.c_str(),
        garbage.size(),
        "garbage.js",
        JS_EVAL_TYPE_GLOBAL));
    JSMemoryUsage usage;
    JS_ComputeMemoryUsage(rt, &usage);
    JS_SetGCThreshold(rt, 0);

    JS_SetMemoryLimit(rt, usage.malloc_size + extra);
    JSValue function = JS_Eval(
      ctx,
      script.c_str(),
      script.size(),
      "lookahead.js",
      JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY);
    JS_SetMemoryLimit(rt, size_t(-1));

    if (JS_IsException(function))
    {
      ++failed;
      JSValue exception = JS_GetException(ctx);
      const char* message = JS_ToCString(ctx, exception);
      REQUIRE(message != nullptr);
      CHECK(std::string(message).contains("out of memory"));
      JS_FreeCString(ctx, message);
      JS_FreeValue(ctx, exception);
    }
    else
    {
      compiled = true;
      CHECK_FALSE(JS_HasException(ctx));
      JSValue result = JS_EvalFunction(ctx, function);
      const char* value = JS_ToCString(ctx, result);
      REQUIRE(value != nullptr);
      CHECK(std::string(value) == "outer");
      JS_FreeCString(ctx, value);
      JS_FreeValue(ctx, result);
    }

    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
  }
  CHECK(failed > 0);
}

namespace
{
  JSModuleDef* stub_module_loader(
    JSContext* ctx, const char* module_name, void* /*opaque*/)
  {
    const std::string stub = "export const a = 1;";
    JSValue module = JS_Eval(
      ctx,
      stub.c_str(),
      stub.size(),
      module_name,
      JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
    if (JS_IsException(module))
    {
      return nullptr;
    }
    auto* def = static_cast<JSModuleDef*>(JS_VALUE_GET_PTR(module));
    JS_FreeValue(ctx, module);
    return def;
  }

  // Compiles a module in a runtime of its own, resolving any import to a stub
  // module which exports 'a', and returns its bytecode.
  std::vector<uint8_t> compile_module_to_bytecode(
    const std::string& source, const char* module_name)
  {
    JSRuntime* rt = JS_NewRuntime();
    REQUIRE(rt != nullptr);
    JSContext* ctx = JS_NewContext(rt);
    REQUIRE(ctx != nullptr);
    JS_SetModuleLoaderFunc(rt, nullptr, stub_module_loader, nullptr);

    JSValue module = JS_Eval(
      ctx,
      source.c_str(),
      source.size(),
      module_name,
      JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
    REQUIRE_FALSE(JS_IsException(module));
    size_t size = 0;
    uint8_t* buffer = JS_WriteObject(ctx, &size, module, JS_WRITE_OBJ_BYTECODE);
    REQUIRE(buffer != nullptr);
    std::vector<uint8_t> bytecode(buffer, buffer + size);

    js_free(ctx, buffer);
    JS_FreeValue(ctx, module);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    return bytecode;
  }

  // Loads any module from the bytecode passed as opaque
  JSModuleDef* bytecode_module_loader(
    JSContext* ctx, const char* /*module_name*/, void* opaque)
  {
    const auto* bytecode = static_cast<const std::vector<uint8_t>*>(opaque);
    JSValue module = JS_ReadObject(
      ctx, bytecode->data(), bytecode->size(), JS_READ_OBJ_BYTECODE);
    if (JS_IsException(module))
    {
      return nullptr;
    }
    auto* def = static_cast<JSModuleDef*>(JS_VALUE_GET_PTR(module));
    JS_FreeValue(ctx, module);
    return def;
  }
}

TEST_CASE("QuickJS frees a module which could not be read from bytecode")
{
  // A module records the size of each of its import and export tables before
  // allocating it. If reading stops at that allocation, the module must still
  // be safe to free and to garbage collect. Read under every heap limit from
  // too small to sufficient, so that each of those allocations fails in turn.
  constexpr size_t entries = 48;
  std::string source;
  for (size_t i = 0; i < entries; ++i)
  {
    source += std::format(
      "import {{a as a{0}}} from 'dep{0}.js'; export const b{0} = a{0};\n", i);
  }
  const auto bytecode = compile_module_to_bytecode(source, "tables.js");

  size_t failures = 0;
  bool loaded = false;
  for (size_t extra = 0; !loaded; extra += 48)
  {
    INFO("Extra heap: ", extra);
    REQUIRE(extra < 16 * 1024 * 1024);
    JSRuntime* rt = JS_NewRuntime();
    REQUIRE(rt != nullptr);
    JSContext* ctx = JS_NewContext(rt);
    REQUIRE(ctx != nullptr);

    JSMemoryUsage usage;
    JS_ComputeMemoryUsage(rt, &usage);
    JS_SetMemoryLimit(rt, usage.malloc_size + extra);
    JSValue module = JS_ReadObject(
      ctx, bytecode.data(), bytecode.size(), JS_READ_OBJ_BYTECODE);
    JS_SetMemoryLimit(rt, size_t(-1));

    if (JS_IsException(module))
    {
      ++failures;
      JS_FreeValue(ctx, JS_GetException(ctx));
    }
    else
    {
      loaded = true;
    }
    JS_FreeValue(ctx, module);

    // As in an interpreter which is reused after the failure
    JS_RunGC(rt);
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
  }
  CHECK(failures > 100);
}

TEST_CASE("QuickJS reloads a module after failing to read it from bytecode")
{
  // A module which could not be read must not stay loaded in its context. A
  // later import of the same name would otherwise use it, incomplete, rather
  // than ask the loader for it again.
  auto bytecode = compile_module_to_bytecode(
    "export const a = 40; export function f() { return 2; }", "dep.js");
  const std::string importer =
    "import {a, f} from 'dep.js'; globalThis.result = a + f();";

  size_t failures = 0;
  bool loaded = false;
  for (size_t extra = 0; !loaded; extra += 48)
  {
    INFO("Extra heap: ", extra);
    REQUIRE(extra < 16 * 1024 * 1024);
    JSRuntime* rt = JS_NewRuntime();
    REQUIRE(rt != nullptr);
    JSContext* ctx = JS_NewContext(rt);
    REQUIRE(ctx != nullptr);
    JS_SetModuleLoaderFunc(rt, nullptr, bytecode_module_loader, &bytecode);

    JSMemoryUsage usage;
    JS_ComputeMemoryUsage(rt, &usage);
    JS_SetMemoryLimit(rt, usage.malloc_size + extra);
    JSValue module = JS_ReadObject(
      ctx, bytecode.data(), bytecode.size(), JS_READ_OBJ_BYTECODE);
    JS_SetMemoryLimit(rt, size_t(-1));

    if (JS_IsException(module))
    {
      ++failures;
      JS_FreeValue(ctx, JS_GetException(ctx));

      JSValue promise = JS_Eval(
        ctx,
        importer.c_str(),
        importer.size(),
        "importer.js",
        JS_EVAL_TYPE_MODULE);
      CHECK_FALSE(JS_IsException(promise));
      JS_FreeValue(ctx, promise);

      JSValue global = JS_GetGlobalObject(ctx);
      JSValue result = JS_GetPropertyStr(ctx, global, "result");
      int32_t value = 0;
      CHECK(JS_ToInt32(ctx, &value, result) == 0);
      CHECK(value == 42);
      JS_FreeValue(ctx, result);
      JS_FreeValue(ctx, global);
    }
    else
    {
      loaded = true;
    }
    JS_FreeValue(ctx, module);

    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
  }
  CHECK(failures > 100);
}

TEST_CASE("QuickJS bytecode cache distinguishes the previous release")
{
  REQUIRE(std::string(ccf::quickjs_version) != "2026-06-04");

  ccf::kv::Store store;
  auto tx = store.create_tx();
  auto* versions =
    tx.rw<ccf::ModulesQuickJsVersion>(ccf::Tables::MODULES_QUICKJS_VERSION);
  auto* bytecode =
    tx.rw<ccf::ModulesQuickJsBytecode>(ccf::Tables::MODULES_QUICKJS_BYTECODE);
  ccf::js::core::Context ctx(TxAccess::APP_RW);

  const std::string source = "export const value = 42;";
  auto module = ctx.eval(
    source.c_str(),
    source.size(),
    "/test.js",
    JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
  REQUIRE_FALSE(module.is_exception());
  size_t len = 0;
  auto* bytes = JS_WriteObject(ctx, &len, module.val, JS_WRITE_OBJ_BYTECODE);
  REQUIRE(bytes != nullptr);
  bytecode->put("/test.js", {bytes, bytes + len});
  js_free(ctx, bytes);

  versions->put("2026-06-04");
  ccf::js::modules::KvBytecodeModuleLoader old_loader(bytecode, versions);
  CHECK_FALSE(old_loader.get_module("/test.js", ctx).has_value());

  versions->put(ccf::quickjs_version);
  ccf::js::modules::KvBytecodeModuleLoader current_loader(bytecode, versions);
  REQUIRE(current_loader.get_module("/test.js", ctx).has_value());
}

TEST_CASE("QuickJS handles OOM while constructing a backtrace")
{
  ccf::js::core::Context ctx(TxAccess::APP_RW);
  const auto throw_bare_error =
    [](JSContext* js_ctx, JSValueConst, int, JSValueConst*) -> JSValue {
    JSValue error = JS_NewError(js_ctx);
    if (JS_IsException(error))
    {
      return error;
    }
    JSValue message = JS_NewString(js_ctx, "test");
    if (JS_IsException(message))
    {
      JS_FreeValue(js_ctx, error);
      return message;
    }
    if (JS_SetPropertyStr(js_ctx, error, "message", message) < 0)
    {
      JS_FreeValue(js_ctx, error);
      return JS_EXCEPTION;
    }
    return JS_Throw(js_ctx, error);
  };
  auto global = ctx.get_global_obj();
  JSValue thrower = JS_NewCFunction(ctx, throw_bare_error, "throwBareError", 0);
  REQUIRE_FALSE(JS_IsException(thrower));
  REQUIRE(JS_SetPropertyStr(ctx, global.val, "throwBareError", thrower) == 1);
  const auto func = ctx.get_exported_function(
    R"(
export function run() {
  throwBareError();
}
Object.defineProperty(run, "name", {value: "\u1234".repeat(128 * 1024)});
)",
    "run",
    "/heap-backtrace.js");

  // Converting the wide function name to a backtrace string must exhaust the
  // remaining heap while the pending exception owns the only error reference.
  JSMemoryUsage usage;
  JS_ComputeMemoryUsage(ctx.runtime(), &usage);
  ccf::JSRuntimeOptions options;
  options.max_heap_bytes = usage.malloc_size + 64 * 1024;
  const auto result = ctx.call_with_rt_options(
    func, {}, options, ccf::js::core::RuntimeLimitsPolicy::NONE);
  REQUIRE(result.is_exception());
  REQUIRE(ctx.error_message().first == "InternalError: out of memory");

  // The same interpreter must still report ordinary exceptions with a trace.
  const auto recovered = ctx.call_with_rt_options(
    func, {}, std::nullopt, ccf::js::core::RuntimeLimitsPolicy::NONE);
  REQUIRE(recovered.is_exception());
  const auto [message, trace] = ctx.error_message();
  REQUIRE(message == "Error: test");
  REQUIRE(trace.has_value());
  REQUIRE(trace->contains("/heap-backtrace.js:"));
}

TEST_CASE(
  "QuickJS checks the stack limit when calling built-in iterators directly")
{
  // next() on a chain of iterator helpers recurses through the path which calls
  // built-in iterators directly, so that path must check the stack limit as a
  // function call does. This chain fits on the native stack, but is far deeper
  // than a 64 KiB limit allows.
  ccf::js::core::Context ctx(TxAccess::APP_RO);
  JS_UpdateStackTop(ctx.runtime());
  const auto func = ctx.get_exported_function(
    R"(
export function run() {
  let iterator = [1].values();
  for (let i = 0; i < 2000; i++) {
    iterator = iterator.drop(0);
  }
  return JSON.stringify(iterator.next());
}
)",
    "run",
    "/iterator-chain.js");

  ccf::JSRuntimeOptions options;
  options.max_stack_bytes = 64 * 1024;
  const auto result = ctx.call_with_rt_options(
    func, {}, options, ccf::js::core::RuntimeLimitsPolicy::NONE);
  REQUIRE(result.is_exception());
  REQUIRE(ctx.error_message().first == "InternalError: stack overflow");
}

TEST_CASE("QuickJS array functions poll for interrupts on array-like objects")
{
  // CCF enforces the execution time limit through the interrupt handler, which
  // QuickJS calls once every 10,000 polls. These functions go through the
  // missing elements of an array-like object without calling a function, so
  // their loops must poll, including the loop in which reduce() and
  // reduceRight() look for a first element when they get no initial value.
  // The handler is first called when the script starts, so stopping on its
  // second call stops the loop.
  const auto stop_on_second_call = [](JSRuntime*, void* opaque) -> int {
    return ++*static_cast<size_t*>(opaque) >= 2 ? 1 : 0;
  };

  struct Call
  {
    std::string function;
    std::string arguments;
  };

  const Call calls[] = {
    {"every", "() => true"},
    {"some", "() => false"},
    {"forEach", "() => {}"},
    {"map", "(x) => x"},
    {"filter", "() => true"},
    {"reduce", "() => 0, 0"},
    {"reduce", "() => 0"},
    {"reduceRight", "() => 0, 0"},
    {"reduceRight", "() => 0"},
    {"includes", "1"},
    {"indexOf", "1"},
    {"lastIndexOf", "1"}};

  for (const auto& call : calls)
  {
    INFO("Call: ", call.function, "(", call.arguments, ")");
    size_t handler_calls = 0;
    JSRuntime* rt = JS_NewRuntime();
    REQUIRE(rt != nullptr);
    JSContext* ctx = JS_NewContext(rt);
    REQUIRE(ctx != nullptr);
    JS_SetInterruptHandler(rt, stop_on_second_call, &handler_calls);

    std::string script = "Array.prototype.";
    script += call.function;
    script += ".call({ length: 1000000 }, ";
    script += call.arguments;
    script += ");";
    JSValue result = JS_Eval(
      ctx, script.c_str(), script.size(), "interrupt.js", JS_EVAL_TYPE_GLOBAL);
    JS_SetInterruptHandler(rt, nullptr, nullptr);
    CHECK(JS_IsException(result));
    CHECK(handler_calls == 2);
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, JS_GetException(ctx));
    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
  }
}

TEST_CASE("QuickJS limits the variables that a direct eval can use")
{
  // A direct eval gets the variables of its calling function, and of the
  // functions and modules around it, through indexes stored on 16 bits. So
  // that it never uses the wrong variables, it throws when these variables
  // would need more than 65,534 indexes, the limit that QuickJS applies to the
  // variables of a function. The inner function sees its own parameters and,
  // through its closure, those of the outer function. Parameters compile
  // faster than declared variables, and capturing the outer ones is quadratic,
  // so the outer function has few. Calling the inner function puts its 60,000
  // parameters on the stack, about 940 KiB of the default 1 MiB stack limit.
  const auto parameters = [](char prefix, size_t count) {
    std::string list;
    for (size_t i = 0; i < count; ++i)
    {
      if (i > 0)
      {
        list += ",";
      }
      list += prefix;
      list += std::to_string(i);
    }
    return list;
  };
  const auto evaluate = [&](size_t outer_count, size_t inner_count) {
    ccf::js::core::Context ctx(TxAccess::APP_RW);
    const auto script = "(() => { const outer = function (" +
      parameters('o', outer_count) + ") { return function (" +
      parameters('v', inner_count) +
      ") { return eval('[o0, v0].join()'); }; };"
      "try { return outer('outer')('inner'); }"
      " catch (e) { return e.name + ': ' + e.message; } })()";
    JSValue result = JS_Eval(
      ctx, script.c_str(), script.size(), "eval.js", JS_EVAL_TYPE_GLOBAL);
    REQUIRE_FALSE(JS_IsException(result));
    const char* text = JS_ToCString(ctx, result);
    REQUIRE(text != nullptr);
    std::string outcome(text);
    JS_FreeCString(ctx, text);
    JS_FreeValue(ctx, result);
    return outcome;
  };

  CHECK(evaluate(5000, 60000) == "outer,inner");
  const std::string rejection = "SyntaxError: too many closure variables used";
  CHECK(evaluate(6000, 60000).substr(0, rejection.size()) == rejection);
}

TEST_CASE("Context::to_str preserves embedded NUL bytes")
{
  ccf::js::core::Context ctx(TxAccess::APP_RW);

  // JS strings are not NUL-terminated internally, and may contain arbitrary
  // embedded NUL bytes. Constructing a std::string from the NUL-terminated
  // buffer returned by JS_ToCString (rather than from the buffer and its
  // real length, as returned by JS_ToCStringLen) would silently truncate at
  // the first embedded NUL. Regression test for that.
  const std::string input("abc\0def", 7);
  REQUIRE(input.size() == 7);

  auto js_str = ctx.new_string_len(input.data(), input.size());
  REQUIRE(js_str.is_str());

  {
    INFO("to_str(const JSWrappedValue&)");
    auto result = ctx.to_str(js_str);
    REQUIRE(result.has_value());
    REQUIRE(*result == input);
  }

  {
    INFO("to_str(const JSValue&)");
    auto result = ctx.to_str(js_str.val);
    REQUIRE(result.has_value());
    REQUIRE(*result == input);
  }

  {
    INFO("to_str(const JSValue&, size_t&)");
    size_t len = 0;
    auto result = ctx.to_str(js_str.val, len);
    REQUIRE(result.has_value());
    REQUIRE(len == input.size());
    REQUIRE(*result == input);
  }

  {
    INFO("to_str(const JSAtom&)");
    JSAtom atom = JS_NewAtomLen(ctx, input.data(), input.size());
    auto result = ctx.to_str(atom);
    JS_FreeAtom(ctx, atom);
    REQUIRE(result.has_value());
    REQUIRE(*result == input);
  }
}

TEST_CASE(
  "ArrayBuffer arguments to crypto/attestation bindings are copied before "
  "re-entering JS")
{
  // Regression test for the QuickJS 2026-06-04 upgrade (see PR #8340).
  // ArrayBuffer.prototype.transfer / .resize() let JS free or reallocate an
  // ArrayBuffer's backing store. If the native bindings hold the raw
  // uint8_t* returned by JS_GetArrayBuffer across any call that can re-enter
  // JS (property getters, toString / Symbol.toPrimitive, JSON conversion,
  // JS_Call...), that pointer can be freed or moved from under them,
  // producing a use-after-free that ASAN catches. The bindings must instead
  // copy the bytes immediately.
  //
  // These tests exercise the previously-vulnerable paths with argument
  // objects whose getters/toString transfer or resize the target
  // ArrayBuffer. They must not crash or read freed memory: results must be
  // computed either from the pre-copy bytes (success case) or with a clean
  // JS-level exception (failure case). Under ASAN, unfixed code hits a
  // heap-use-after-free before returning.

  SUBCASE("wrapKey (AES-KWP): algorithm.name getter transfers the key buffer")
  {
    // Uses a 16-byte AES-128 wrapping key and a 1024-byte plaintext. The
    // plaintext is deliberately large enough (> 512 bytes) that QuickJS
    // routes its backing allocation to the system malloc rather than its
    // internal small-object arena, so ASAN can observe the transfer(0) as
    // a real free and the subsequent C++ read of the raw pointer as a
    // heap-use-after-free. With the fix, the wrap operates on the
    // pre-transfer copy and returns an ArrayBuffer of length 1032
    // (plaintext + 8 bytes of AES-KWP overhead).
    ccf::js::core::Context ctx(TxAccess::APP_RW);
    ctx.add_extension(std::make_shared<ccf::js::extensions::CryptoExtension>());
    const auto script = R"(
export function run() {
  const key = new Uint8Array(1024);
  for (let i = 0; i < 1024; ++i) key[i] = i & 0xff;
  const wrappingKey = new Uint8Array(16);
  for (let i = 0; i < 16; ++i) wrappingKey[i] = 0xa0 + i;
  const params = {
    get name() {
      // transfer(0) creates a fresh empty ArrayBuffer and then detaches
      // (and frees) the original backing store, so any raw pointer
      // captured earlier by JS_GetArrayBuffer is dangling. Without the
      // fix, the AES-KWP branch reads through that pointer.
      key.buffer.transfer(0);
      return "AES-KWP";
    }
  };
  const result = ccf.crypto.wrapKey(key.buffer, wrappingKey.buffer, params);
  return "" + result.byteLength;
}
)";
    auto func = ctx.get_exported_function(script, "run", "/reentry-wrap.js");
    const auto result = ctx.call_with_rt_options(
      func, {}, std::nullopt, ccf::js::core::RuntimeLimitsPolicy::NONE);
    REQUIRE_FALSE(result.is_exception());
    const auto s = ctx.to_str(result);
    REQUIRE(s.has_value());
    REQUIRE(*s == "1032");
  }

  SUBCASE(
    "unwrapKey (AES-KWP): algorithm.name getter transfers the wrapped key")
  {
    // Same > 512-byte allocation trick as the wrapKey test: a 1032-byte
    // wrapped payload routes through the system malloc so ASAN can see
    // the transfer(0) as a real free and catch the C++ read.
    // Valid ciphertext keeps this test about re-entry rather than rejection.
    ccf::js::core::Context ctx(TxAccess::APP_RW);
    ctx.add_extension(std::make_shared<ccf::js::extensions::CryptoExtension>());
    const auto script = R"(
export function run() {
  const key = new Uint8Array(1024);
  for (let i = 0; i < key.length; ++i) key[i] = i & 0xff;
  const unwrappingKey = new Uint8Array(16);
  for (let i = 0; i < 16; ++i) unwrappingKey[i] = 0xa0 + i;
  const wrapped = ccf.crypto.wrapKey(
    key.buffer, unwrappingKey.buffer, { name: "AES-KWP" });
  if (wrapped.byteLength !== 1032)
    throw new Error("Unexpected wrapped length");
  const params = {
    get name() {
      wrapped.transfer(0);
      return "AES-KWP";
    }
  };
  const unwrapped = new Uint8Array(
    ccf.crypto.unwrapKey(wrapped, unwrappingKey.buffer, params));
  if (wrapped.byteLength !== 0)
    throw new Error("Wrapped buffer was not detached");
  if (unwrapped.length !== key.length)
    throw new Error("Unexpected unwrapped length");
  for (let i = 0; i < key.length; ++i) {
    if (unwrapped[i] !== key[i])
      throw new Error("Unwrapped bytes differ from the original key");
  }
  return "ok";
}
)";
    auto func = ctx.get_exported_function(script, "run", "/reentry-unwrap.js");
    const auto result = ctx.call_with_rt_options(
      func, {}, std::nullopt, ccf::js::core::RuntimeLimitsPolicy::NONE);
    REQUIRE_FALSE(result.is_exception());
    const auto s = ctx.to_str(result);
    REQUIRE(s.has_value());
    REQUIRE(*s == "ok");
  }

  SUBCASE(
    "verifySignature: algorithm.name getter resizes the signature and data "
    "buffers")
  {
    // A resizable ArrayBuffer shrunk from inside the `name` getter is the
    // clearest way to demonstrate the bug: the raw pointer taken earlier
    // now covers memory past the current end of the backing store. With
    // the fix, the binding operates on the pre-resize copies and reports
    // the signature as invalid.
    ccf::js::core::Context ctx(TxAccess::APP_RW);
    ctx.add_extension(std::make_shared<ccf::js::extensions::CryptoExtension>());
    const auto script = R"(
const dummyKey = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAENUpsFqLPRhO3AZKB6CjMv3vc4dTL\n0O73/CjhcyBqZeqklKZyU+i6PYtOtj3iIzZTfHhF11eyxYuGh85wF13Q0Q==\n-----END PUBLIC KEY-----\n";

export function run() {
  // > 512 bytes routes through the system malloc so ASAN can see the
  // detach as a real free.
  const sigBuf = new ArrayBuffer(1024);
  new Uint8Array(sigBuf).fill(0xaa);
  const dataBuf = new ArrayBuffer(1024);
  new Uint8Array(dataBuf).fill(0xbb);
  const algorithm = {
    hash: "SHA-256",
    get name() {
      sigBuf.transfer(0);
      dataBuf.transfer(0);
      return "ECDSA";
    }
  };
  try {
    const ok = ccf.crypto.verifySignature(algorithm, dummyKey, sigBuf, dataBuf);
    return ok ? "valid" : "invalid";
  } catch (e) {
    return "threw";
  }
}
)";
    auto func = ctx.get_exported_function(script, "run", "/reentry-verify.js");
    const auto result = ctx.call_with_rt_options(
      func, {}, std::nullopt, ccf::js::core::RuntimeLimitsPolicy::NONE);
    REQUIRE_FALSE(result.is_exception());
    // A random signature over random data cannot verify against the fixed
    // key, so the outcome must be a clean "invalid" or a thrown error.
    const auto s = ctx.to_str(result);
    REQUIRE(s.has_value());
    REQUIRE((*s == "invalid" || *s == "threw"));
  }

  SUBCASE(
    "verifySnpAttestation: endorsed_tcb toString transfers evidence and "
    "endorsements")
  {
    // Attestation verification will fail on junk bytes, but the path from
    // JS_GetArrayBuffer -> to_str(argv[3]) was previously carrying raw
    // pointers across a re-entrant call. With the fix, the evidence and
    // endorsements copies survive the toString hook.
    ccf::js::core::Context ctx(TxAccess::APP_RW);
    ctx.add_extension(
      std::make_shared<ccf::js::extensions::SnpAttestationExtension>());
    const auto script = R"(
export function run() {
  // > 512 bytes so QuickJS routes to the system malloc; ASAN can then
  // observe transfer(0) as a real free.
  const evidence = new Uint8Array(1024);
  for (let i = 0; i < 1024; ++i) evidence[i] = i & 0xff;
  const endorsements = new Uint8Array(1024);
  for (let i = 0; i < 1024; ++i) endorsements[i] = (i + 1) & 0xff;
  const tcb = {
    toString() {
      evidence.buffer.transfer(0);
      endorsements.buffer.transfer(0);
      return "1234567890abcdef";
    }
  };
  try {
    snp_attestation.verifySnpAttestation(
      evidence.buffer, endorsements.buffer, undefined, tcb);
    return "no throw";
  } catch (e) {
    return "threw";
  }
}
)";
    auto func = ctx.get_exported_function(script, "run", "/reentry-snp.js");
    const auto result = ctx.call_with_rt_options(
      func, {}, std::nullopt, ccf::js::core::RuntimeLimitsPolicy::NONE);
    REQUIRE_FALSE(result.is_exception());
    const auto s = ctx.to_str(result);
    REQUIRE(s.has_value());
    REQUIRE(*s == "threw");
  }
}

TEST_CASE("Optional RSA-OAEP label in wrapKey/unwrapKey")
{
  // The "label" parameter of RSA-OAEP is optional. JS_GetArrayBuffer throws
  // a TypeError when handed a non-ArrayBuffer, so copying the label
  // unconditionally left that exception pending on the context even when the
  // operation itself succeeded. A label that is genuinely absent must be
  // ignored silently; one that is present but is not an ArrayBuffer is a
  // caller error and must be reported.
  ccf::js::core::Context ctx(TxAccess::APP_RW);
  ctx.add_extension(std::make_shared<ccf::js::extensions::CryptoExtension>());

  // Converts an ASCII PEM string to an ArrayBuffer without relying on the
  // converters extension, which this context does not install.
  const auto* const prelude = R"(
function strToBuf(s) {
  const b = new Uint8Array(s.length);
  for (let i = 0; i < s.length; ++i) b[i] = s.charCodeAt(i);
  return b.buffer;
}
function makePlaintext() {
  const p = new Uint8Array(32);
  for (let i = 0; i < 32; ++i) p[i] = i;
  return p;
}
)";

  SUBCASE("absent label round-trips and leaves no pending exception")
  {
    const auto script = std::string(prelude) + R"(
export function run() {
  const kp = ccf.crypto.generateRsaKeyPair(2048);
  const plaintext = makePlaintext();
  // Note: no "label" property at all.
  const wrapped = ccf.crypto.wrapKey(
    plaintext.buffer, strToBuf(kp.publicKey), { name: "RSA-OAEP" });
  const unwrapped = new Uint8Array(ccf.crypto.unwrapKey(
    wrapped, strToBuf(kp.privateKey), { name: "RSA-OAEP" }));
  if (unwrapped.length !== 32) return "bad-length";
  for (let i = 0; i < 32; ++i) {
    if (unwrapped[i] !== i) return "mismatch";
  }
  return "ok";
}
)";
    auto func = ctx.get_exported_function(script, "run", "/label-absent.js");
    const auto result = ctx.call_with_rt_options(
      func, {}, std::nullopt, ccf::js::core::RuntimeLimitsPolicy::NONE);
    REQUIRE_FALSE(result.is_exception());
    const auto s = ctx.to_str(result);
    REQUIRE(s.has_value());
    REQUIRE(*s == "ok");
    // The regression: wrapKey/unwrapKey succeeded, so nothing may be left
    // pending on the context.
    REQUIRE(JS_HasException(ctx) == 0);
  }

  SUBCASE("empty label is treated as no label")
  {
    const auto script = std::string(prelude) + R"(
export function run() {
  const kp = ccf.crypto.generateRsaKeyPair(2048);
  const plaintext = makePlaintext();
  // Wrapped without a label, unwrapped with a zero-length one: the two are
  // equivalent, so this must round-trip.
  const wrapped = ccf.crypto.wrapKey(
    plaintext.buffer, strToBuf(kp.publicKey), { name: "RSA-OAEP" });
  const unwrapped = new Uint8Array(ccf.crypto.unwrapKey(
    wrapped,
    strToBuf(kp.privateKey),
    { name: "RSA-OAEP", label: new ArrayBuffer(0) }));
  return unwrapped.length === 32 ? "ok" : "bad-length";
}
)";
    auto func = ctx.get_exported_function(script, "run", "/label-empty.js");
    const auto result = ctx.call_with_rt_options(
      func, {}, std::nullopt, ccf::js::core::RuntimeLimitsPolicy::NONE);
    REQUIRE_FALSE(result.is_exception());
    const auto s = ctx.to_str(result);
    REQUIRE(s.has_value());
    REQUIRE(*s == "ok");
    REQUIRE(JS_HasException(ctx) == 0);
  }

  SUBCASE("non-ArrayBuffer label is rejected")
  {
    const auto script = std::string(prelude) + R"(
export function run() {
  const kp = ccf.crypto.generateRsaKeyPair(2048);
  const plaintext = makePlaintext();
  let wrapThrew = false;
  try {
    ccf.crypto.wrapKey(plaintext.buffer, strToBuf(kp.publicKey),
      { name: "RSA-OAEP", label: 42 });
  } catch (e) {
    wrapThrew = true;
  }
  // Produce a genuinely wrapped blob so that the unwrap below fails on the
  // label rather than on malformed ciphertext.
  const wrapped = ccf.crypto.wrapKey(
    plaintext.buffer, strToBuf(kp.publicKey), { name: "RSA-OAEP" });
  let unwrapThrew = false;
  try {
    ccf.crypto.unwrapKey(wrapped, strToBuf(kp.privateKey),
      { name: "RSA-OAEP", label: 42 });
  } catch (e) {
    unwrapThrew = true;
  }
  return (wrapThrew ? "w" : "-") + (unwrapThrew ? "u" : "-");
}
)";
    auto func = ctx.get_exported_function(script, "run", "/label-bad.js");
    const auto result = ctx.call_with_rt_options(
      func, {}, std::nullopt, ccf::js::core::RuntimeLimitsPolicy::NONE);
    REQUIRE_FALSE(result.is_exception());
    const auto s = ctx.to_str(result);
    REQUIRE(s.has_value());
    REQUIRE(*s == "wu");
  }
}

namespace
{
  class CountingStore : public ccf::kv::Store
  {
  public:
    size_t tx_creations = 0;

    CountingStore() : ccf::kv::Store(true) {}

    std::unique_ptr<ccf::kv::ReadOnlyTx> create_read_only_tx_ptr() override
    {
      ++tx_creations;
      return ccf::kv::Store::create_read_only_tx_ptr();
    }
  };

  ccf::TxReceiptImplPtr make_test_receipt()
  {
    return std::make_shared<ccf::TxReceiptImpl>(
      std::vector<uint8_t>{1, 2, 3},
      ccf::CoseSignatureMap{},
      ccf::HistoryTree::Hash{},
      nullptr,
      ccf::NodeId("test-node"),
      std::nullopt);
  }

  std::vector<uint8_t> make_test_signature_transaction(ccf::kv::Store& store)
  {
    const auto txid = store.next_txid().value();
    auto tx = store.create_reserved_tx(txid);
    tx.wo<ccf::Signatures>(ccf::Tables::SIGNATURES)
      ->put(ccf::PrimarySignature(ccf::NodeId("test-node"), txid.seqno));
    tx.wo<ccf::CoseSignatures>(ccf::Tables::COSE_SIGNATURES)
      ->put(ccf::IdentityType::CLASSICAL, {1, 2, 3});
    tx.wo<ccf::SerialisedMerkleTree>(ccf::Tables::SERIALISED_MERKLE_TREE)
      ->put({4, 5, 6});
    auto info = tx.commit_reserved();
    REQUIRE(info.success == ccf::kv::CommitResult::SUCCESS);
    return std::move(info.data);
  }

  constexpr auto signature_table_test_prelude = R"JS(
const signatureTables = [
  "public:ccf.internal.signatures",
  "public:ccf.internal.cose_signatures",
  "public:ccf.internal.tree"
];
const key = new ArrayBuffer(8);
const value = new Uint8Array([118]).buffer;
function expectTypeError(operation, ...fragments) {
  try {
    operation();
  } catch (e) {
    if (!(e instanceof TypeError) ||
        fragments.some(fragment => !e.message.includes(fragment))) {
      throw new Error(`Unexpected error: ${e}`);
    }
    return;
  }
  throw new Error(`Operation was permitted: ${fragments.join(", ")}`);
}
function readOperations(donor) {
  return [
    ["get", target => donor.get.call(target, key)],
    ["has", target => donor.has.call(target, key)],
    ["getVersionOfPreviousWrite",
     target => donor.getVersionOfPreviousWrite.call(target, key)],
    ["forEach", target => donor.forEach.call(target, () => {})],
    ["size", target =>
      Object.getOwnPropertyDescriptor(donor, "size").get.call(target)]
  ];
}
function writeOperations(donor) {
  return [
    ["set", target => donor.set.call(target, key, value)],
    ["delete", target => donor.delete.call(target, key)],
    ["clear", target => donor.clear.call(target)]
  ];
}
)JS";
}

TEST_CASE("Current JS signature table handles deny every operation")
{
  NamespaceRestriction namespace_restriction;
  SUBCASE("Default namespace policy") {}
  SUBCASE("A namespace callback cannot grant signature table access")
  {
    namespace_restriction = [](const std::string&, std::string&) {
      return KVAccessPermissions::READ_WRITE;
    };
  }

  for (const bool populated : {false, true})
  {
    CAPTURE(populated);
    ccf::kv::Store store;
    store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
    if (populated)
    {
      make_test_signature_transaction(store);
    }

    for (const auto access :
         {TxAccess::APP_RO,
          TxAccess::APP_RW,
          TxAccess::GOV_RO,
          TxAccess::GOV_RW})
    {
      CAPTURE(access);
      auto tx = store.create_tx();
      const auto body = std::string(signature_table_test_prelude) + R"JS(
for (const table of signatureTables) {
  const handle = ccf.kv[table];
  for (const [, operation] of [
    ...readOperations(handle), ...writeOperations(handle)
  ]) {
    expectTypeError(() => operation(handle), table, "inaccessible");
  }
}
for (const table of [
  "public:ccf.internal.table",
  "public:ccf.internal.signatures_other",
  "public:ccf.internal.cose_signatures.nested",
  "public:ccf.internal.tree_other"
]) {
  const handle = ccf.kv[table];
  for (const [, operation] of readOperations(handle)) {
    operation(handle);
  }
  for (const [, operation] of writeOperations(handle)) {
    expectTypeError(() => operation(handle), table, "read-only");
  }
}
)JS";
      const auto error = run_kv_script(tx, access, body, namespace_restriction);
      CHECK_MESSAGE(!error.has_value(), error.value_or(""));
      for (const auto* table :
           {ccf::Tables::SIGNATURES,
            ccf::Tables::COSE_SIGNATURES,
            ccf::Tables::SERIALISED_MERKLE_TREE})
      {
        CHECK(
          (store.get_map(store.current_version(), table) != nullptr) ==
          populated);
      }
    }
  }
}

TEST_CASE("Historical JS signature table handles retain read-only access")
{
  bool restricted = false;
  SUBCASE("Permitted historical reads") {}
  SUBCASE("Namespace restrictions can deny historical signature reads")
  {
    restricted = true;
  }

  for (const bool populated : {false, true})
  {
    CAPTURE(populated);
    ccf::kv::Store source;
    source.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
    auto historical_store = std::make_shared<ccf::kv::Store>(true);
    historical_store->set_encryptor(
      std::make_shared<ccf::kv::NullTxEncryptor>());
    if (populated)
    {
      const auto data = make_test_signature_transaction(source);
      REQUIRE(
        historical_store->deserialize(data)->apply() ==
        ccf::kv::ApplyResult::PASS_SIGNATURE);
    }

    auto state = std::make_shared<ccf::historical::State>(
      historical_store, make_test_receipt(), ccf::TxID{1, 1});
    for (const auto access :
         {TxAccess::APP_RO,
          TxAccess::APP_RW,
          TxAccess::GOV_RO,
          TxAccess::GOV_RW})
    {
      CAPTURE(access);
      ccf::js::core::Context ctx(access);
      auto tx = source.create_tx();
      ctx.add_extension(std::make_shared<ccf::js::extensions::KvExtension>(
        &tx, [restricted](const std::string& name, std::string& explanation) {
          if (restricted && ccf::kv::is_signature_table(name))
          {
            explanation = "Restricted test signature table";
            return KVAccessPermissions::ILLEGAL;
          }
          return KVAccessPermissions::READ_WRITE;
        }));
      auto historical =
        std::make_shared<ccf::js::extensions::HistoricalExtension>(nullptr);
      ctx.add_extension(historical);
      auto js_state = historical->create_historical_state_object(ctx, state);
      REQUIRE_FALSE(js_state.is_exception());
      REQUIRE(ctx.get_global_obj().set("testState", std::move(js_state)) == 1);

      const auto script = std::format(
                            "const populated = {};\nconst restricted = {};\n",
                            populated,
                            restricted) +
        signature_table_test_prelude + R"JS(
export function run() {
  for (const table of signatureTables) {
    const handle = testState.kv[table];
    if (restricted) {
      for (const [name, operation] of [
        ...readOperations(handle), ...writeOperations(handle)
      ]) {
        expectTypeError(
          () => operation(handle), table, "Restricted test signature table");
      }
      continue;
    }
    if (handle.size !== (populated ? 1 : 0)) {
      throw new Error(`Unexpected size for ${table}`);
    }
    if (handle.has(key) !== populated ||
        (handle.get(key) !== undefined) !== populated ||
        (handle.getVersionOfPreviousWrite(key) !== undefined) !== populated) {
      throw new Error(`Unexpected singleton lookup for ${table}`);
    }
    let seen = 0;
    handle.forEach((value, entryKey) => {
      const storedValue = handle.get(entryKey);
      if (!handle.has(entryKey) || value.byteLength === 0 ||
          storedValue === undefined ||
          handle.getVersionOfPreviousWrite(entryKey) !== 1) {
        throw new Error(`Unreadable historical entry for ${table}`);
      }
      const bytes = new Uint8Array(value);
      const storedBytes = new Uint8Array(storedValue);
      if (bytes.length !== storedBytes.length ||
          !bytes.every((byte, i) => byte === storedBytes[i])) {
        throw new Error(`Mismatched historical value for ${table}`);
      }
      seen++;
    });
    if (seen !== handle.size) {
      throw new Error(`Unexpected iteration count for ${table}`);
    }
    for (const [, operation] of writeOperations(handle)) {
      expectTypeError(() => operation(handle), table, "read-only");
    }
  }
}
)JS";
      auto func = ctx.get_exported_function(
        script, "run", "/test/historical-signature-tables.js");
      const auto result = ctx.call_with_rt_options(
        func, {}, std::nullopt, ccf::js::core::RuntimeLimitsPolicy::NONE);
      if (result.is_exception())
      {
        const auto [reason, trace] = ctx.error_message();
        FAIL_CHECK(reason);
      }
      CHECK(JS_HasException(ctx) == 0);
    }
  }
}

TEST_CASE("Historical state")
{
  auto store = std::make_shared<CountingStore>();
  auto receipt = make_test_receipt();
  auto state =
    std::make_shared<ccf::historical::State>(store, receipt, ccf::TxID{1, 1});
  std::weak_ptr<ccf::historical::State> original_state = state;

  {
    ccf::js::core::Context ctx(TxAccess::APP_RO);
    auto extension =
      std::make_shared<ccf::js::extensions::HistoricalExtension>(nullptr);
    ctx.add_extension(extension);

    auto first = extension->create_historical_state_object(ctx, state);
    REQUIRE_FALSE(first.is_exception());
    REQUIRE(store->tx_creations == 1);
    auto map = first["kv"]["public:records"];
    REQUIRE_FALSE(map.is_exception());
    REQUIRE(ctx.to_str(map["size"]) == "0");

    SUBCASE("Repeated access to the same state")
    {
      auto second = extension->create_historical_state_object(ctx, state);
      REQUIRE_FALSE(second.is_exception());
      REQUIRE(store->tx_creations == 1);
    }

    SUBCASE("A newly retrieved state for the same sequence number")
    {
      auto duplicate = std::make_shared<ccf::historical::State>(*state);
      state.reset();
      auto second = extension->create_historical_state_object(ctx, duplicate);
      REQUIRE_FALSE(second.is_exception());
      REQUIRE_FALSE(original_state.expired());
      REQUIRE(store->tx_creations == 1);
    }

    auto next_state =
      std::make_shared<ccf::historical::State>(store, receipt, ccf::TxID{1, 2});
    auto next = extension->create_historical_state_object(ctx, next_state);
    REQUIRE_FALSE(next.is_exception());
    REQUIRE(ctx.to_str(next["transactionId"]) == "1.2");
    REQUIRE(store->tx_creations == 2);
    REQUIRE(ctx.to_str(map["size"]) == "0");

    state.reset();
    REQUIRE_FALSE(original_state.expired());
  }

  REQUIRE(original_state.expired());
}

TEST_CASE("Historical handles are scoped to their extension")
{
  ccf::js::core::Context ctx(TxAccess::APP_RO);
  auto receipt = make_test_receipt();

  auto run_request = [&](ccf::SeqNo seqno, const auto& during_request) {
    auto store = std::make_shared<CountingStore>();
    std::weak_ptr<ccf::kv::Store> weak_store = store;
    auto state = std::make_shared<ccf::historical::State>(
      store, receipt, ccf::TxID{1, seqno});
    std::weak_ptr<ccf::historical::State> weak_state = state;

    auto extension =
      std::make_shared<ccf::js::extensions::HistoricalExtension>(nullptr);
    ctx.add_extension(extension);

    auto js_state = extension->create_historical_state_object(ctx, state);
    REQUIRE_FALSE(js_state.is_exception());
    auto map = js_state["kv"]["public:records"];
    REQUIRE_FALSE(map.is_exception());
    REQUIRE(ctx.to_str(map["size"]) == "0");
    REQUIRE(store->tx_creations == 1);

    during_request();

    // End of request: the extension goes away, the interpreter and JS values
    // remain
    REQUIRE(ctx.remove_extension(extension));
    extension.reset();
    state.reset();
    store.reset();
    REQUIRE(weak_state.expired());
    REQUIRE(weak_store.expired());

    return map;
  };

  auto expect_unavailable = [&](const ccf::js::core::JSWrappedValue& map) {
    auto size = map["size"];
    REQUIRE(size.is_exception());
    auto [reason, trace] = ctx.error_message();
    REQUIRE(reason.find("Unable to access MapHandle") != std::string::npos);
  };

  auto stale_map = run_request(1, [] {});

  {
    INFO("A handle retained after its request completed fails gracefully");
    expect_unavailable(stale_map);
  }

  run_request(2, [&] {
    INFO("Handles from earlier requests are not visible to later ones");
    expect_unavailable(stale_map);
  });
}

TEST_CASE("JS registry does not share historical state between interpreters")
{
  ccf::AbstractNodeContext context;
  context.install_subsystem<ccf::historical::AbstractStateCache>(
    std::make_shared<ccf::StubNodeStateCache>());
  auto interpreter_cache = std::make_shared<ccf::js::InterpreterCache>(1);
  context.install_subsystem<ccf::js::AbstractInterpreterCache>(
    interpreter_cache);

  [[maybe_unused]] ccf::js::BaseDynamicJSEndpointRegistry registry(context);

  for (const auto access : {TxAccess::APP_RO, TxAccess::APP_RW})
  {
    auto interpreter =
      interpreter_cache->get_interpreter(access, std::nullopt, 0);
    REQUIRE(interpreter != nullptr);
    REQUIRE(
      interpreter->get_extension<ccf::js::extensions::ConsensusExtension>() !=
      nullptr);
    REQUIRE(
      interpreter->get_extension<ccf::js::extensions::HistoricalExtension>() ==
      nullptr);
  }
}

TEST_CASE("Historical response conversion preserves request isolation")
{
  class StateCache : public ccf::StubNodeStateCache
  {
  public:
    std::weak_ptr<ccf::historical::State> latest_state;

    std::vector<ccf::historical::StatePtr> get_state_range(
      ccf::historical::RequestHandle,
      ccf::SeqNo,
      ccf::SeqNo,
      ccf::historical::ExpiryDuration) override
    {
      auto state = std::make_shared<ccf::historical::State>(
        std::make_shared<CountingStore>(),
        make_test_receipt(),
        ccf::TxID{1, 1});
      latest_state = state;
      return {state};
    }
  };

  ccf::AbstractNodeContext context;
  auto state_cache = std::make_shared<StateCache>();
  context.install_subsystem<ccf::historical::AbstractStateCache>(state_cache);
  auto interpreter_cache = std::make_shared<ccf::js::InterpreterCache>(1);
  context.install_subsystem<ccf::js::AbstractInterpreterCache>(
    interpreter_cache);
  ccf::js::BaseDynamicJSEndpointRegistry registry(context, "public:test");
  registry.set_js_kv_namespace_restriction(
    [](const std::string& map_name, std::string& explanation) {
      explanation = "Restricted test table";
      return map_name == "public:restricted" ? KVAccessPermissions::ILLEGAL :
                                               KVAccessPermissions::READ_WRITE;
    });

  ccf::kv::Store store;
  store.set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
  {
    auto tx = store.create_tx();
    tx.rw<ccf::Modules>("public:test.modules")->put("/response.js", R"(
export function run(request) {
  const live = ccf.kv["public:records"];
  if (live.size !== 0) {
    throw new Error("Unexpected live state");
  }
  const state = ccf.historical.getStateRange(1, 1, 1, 1)[0];
  if (request.query === "handler_throw") {
    throw new Error("Handler failure");
  }
  return {
    body: {
      toJSON() {
        if (request.query === "restricted") {
          return state.kv["public:restricted"].size;
        }
        if (request.query === "live") {
          return live.size;
        }
        if (request.query === "throw") {
          throw new Error("Response failure");
        }
        return state.kv["public:records"].size;
      }
    }
  };
}
)");
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }

  auto endpoint = std::make_shared<ccf::js::CustomJSEndpoint>();
  endpoint->properties.js_module = "/response.js";
  endpoint->properties.js_function = "run";
  endpoint->properties.mode = ccf::endpoints::Mode::ReadWrite;
  endpoint->properties.interpreter_reuse =
    ccf::endpoints::InterpreterReusePolicy{.key = "historical"};

  for (const std::string query :
       {"ok", "restricted", "live", "throw", "handler_throw", "ok"})
  {
    INFO(query);
    auto rpc_ctx = std::make_shared<http::HttpRpcContext>(
      std::make_shared<ccf::SessionContext>(
        ccf::InvalidSessionId, std::vector<uint8_t>{}),
      HTTP_GET,
      "/response?" + query,
      ccf::http::HeaderMap{},
      std::vector<uint8_t>{});
    auto tx = store.create_tx();
    ccf::endpoints::EndpointContext endpoint_ctx(rpc_ctx, tx);
    registry.execute_endpoint(endpoint, endpoint_ctx);
    REQUIRE(
      rpc_ctx->get_response_status() ==
      (query == "ok" ? HTTP_STATUS_OK : HTTP_STATUS_INTERNAL_SERVER_ERROR));
    if (query == "ok")
    {
      REQUIRE(nlohmann::json::parse(rpc_ctx->get_response_body()) == 0);
    }
    REQUIRE(state_cache->latest_state.expired());
    auto interpreter = interpreter_cache->get_interpreter(
      TxAccess::APP_RW, endpoint->properties.interpreter_reuse, 0);
    REQUIRE(
      interpreter->get_extension<ccf::js::extensions::HistoricalExtension>() ==
      nullptr);
    REQUIRE(
      interpreter->get_extension<ccf::js::extensions::KvExtension>() ==
      nullptr);
  }
}

TEST_CASE("ScopedCleanse scrubs secret bytes on scope exit")
{
  SUBCASE("std::string")
  {
    std::string secret(32, 'A');
    {
      ccf::js::ScopedCleanse<std::string> guard(secret);
      REQUIRE(secret == std::string(32, 'A'));
    }
    // The guard destructor has zeroed the string's bytes in place. The
    // std::string object itself is still alive here so its buffer can be
    // safely inspected.
    for (char c : secret)
    {
      CHECK(c == '\0');
    }
  }

  SUBCASE("std::vector<uint8_t>")
  {
    std::vector<uint8_t> secret(32, 0xAB);
    {
      ccf::js::ScopedCleanse<std::vector<uint8_t>> guard(secret);
      REQUIRE(secret == std::vector<uint8_t>(32, 0xAB));
    }
    for (auto b : secret)
    {
      CHECK(b == 0);
    }
  }

  SUBCASE("ccf::crypto::Pem")
  {
    const std::string pem_text =
      "-----BEGIN FAKE-----\nabcdefghij\n-----END FAKE-----\n";
    ccf::crypto::Pem pem(pem_text);
    REQUIRE(pem.str() == pem_text);
    {
      ccf::js::ScopedCleanse<ccf::crypto::Pem> guard(pem);
    }
    for (size_t i = 0; i < pem.size(); ++i)
    {
      CHECK(pem.data()[i] == 0);
    }
  }

  SUBCASE("Scrubs on exception unwind")
  {
    std::string secret(16, 'S');
    try
    {
      ccf::js::ScopedCleanse<std::string> guard(secret);
      throw std::runtime_error("boom");
    }
    catch (const std::runtime_error&)
    {}
    for (char c : secret)
    {
      CHECK(c == '\0');
    }
  }

  SUBCASE("Empty target is a no-op")
  {
    std::string empty;
    ccf::js::ScopedCleanse<std::string> guard(empty);
    CHECK(empty.empty());
  }

  SUBCASE("Private JWK fields")
  {
    ccf::crypto::JsonWebKeyECPrivate ec;
    ccf::crypto::JsonWebKeyEdDSAPrivate eddsa;
    ccf::crypto::JsonWebKeyRSAPrivate rsa;
    ec.d = eddsa.d = "short secret";
    ec.x = eddsa.x = "public";
    rsa.n = "public";
    for (auto* field : {&rsa.d, &rsa.p, &rsa.q, &rsa.dp, &rsa.dq, &rsa.qi})
    {
      *field = std::string(64, 'S');
    }
    {
      ccf::js::ScopedCleanse ec_guard(ec);
      ccf::js::ScopedCleanse eddsa_guard(eddsa);
      ccf::js::ScopedCleanse rsa_guard(rsa);
    }
    CHECK(ec.d == std::string(12, '\0'));
    CHECK(eddsa.d == std::string(12, '\0'));
    CHECK(ec.x == "public");
    CHECK(eddsa.x == "public");
    CHECK(rsa.n == "public");
    for (const auto* field :
         {&rsa.d, &rsa.p, &rsa.q, &rsa.dp, &rsa.dq, &rsa.qi})
    {
      CHECK(*field == std::string(64, '\0'));
    }
  }

  SUBCASE("Partially deserialised JWK on exception unwind")
  {
    nlohmann::json json = {
      {"kty", "RSA"},
      {"n", "public"},
      {"e", "AQAB"},
      {"d", "secret"},
      {"p", "secret"}};
    ccf::crypto::JsonWebKeyRSAPrivate jwk;
    const auto parse = [&]() {
      ccf::js::ScopedCleanse json_guard(json);
      ccf::js::ScopedCleanse jwk_guard(jwk);
      json.get_to(jwk);
    };
    CHECK_THROWS_AS(parse(), std::exception);
    CHECK(jwk.d == std::string(6, '\0'));
    CHECK(jwk.p == std::string(6, '\0'));
    CHECK(jwk.q.empty());
    CHECK(json["d"] == std::string(6, '\0'));
    CHECK(json["p"] == std::string(6, '\0'));
  }

  SUBCASE("JSON strings in objects and arrays on early return")
  {
    nlohmann::json json = {
      {"d", "secret"},
      {"nested", nlohmann::json::array({"another", 42, nullptr, true})}};
    const auto leave_scope = [&]() {
      ccf::js::ScopedCleanse guard(json);
      return;
    };
    leave_scope();
    CHECK(json["d"] == std::string(6, '\0'));
    CHECK(json["nested"][0] == std::string(7, '\0'));
    CHECK(json["nested"][1] == 42);
    CHECK(json["nested"][2].is_null());
    CHECK(json["nested"][3] == true);
  }

  SUBCASE("JSON roots on exception unwind")
  {
    const auto check_unwind =
      [](nlohmann::json value, const nlohmann::json& expected) {
        const auto fail = [&]() {
          ccf::js::ScopedCleanse guard(value);
          throw std::runtime_error("boom");
        };
        CHECK_THROWS_AS(fail(), std::runtime_error);
        CHECK(value.type() == expected.type());
        CHECK(value == expected);
      };
    check_unwind("secret", std::string(6, '\0'));
    check_unwind(
      nlohmann::json::array({"secret", {{"d", "nested"}}}),
      nlohmann::json::array(
        {std::string(6, '\0'), {{"d", std::string(6, '\0')}}}));
    for (const auto& value :
         {nlohmann::json(),
          nlohmann::json(true),
          nlohmann::json(42),
          nlohmann::json(42u),
          nlohmann::json(3.5),
          nlohmann::json(""),
          nlohmann::json::array(),
          nlohmann::json::object(),
          nlohmann::json::binary({1, 2, 3})})
    {
      check_unwind(value, value);
    }
  }
}

namespace
{
  // Helper: run a JS snippet through a ccf.crypto-equipped context and assert
  // it returned without throwing. The snippet must define and return from a
  // handler() function.
  void run_crypto_handler(const std::string& body)
  {
    ccf::js::CommonContext ctx(TxAccess::APP_RW);
    JS_UpdateStackTop(ctx.runtime());
    const auto module =
      std::format("export function handler() {{\n{}\n}}", body);
    auto handler =
      ctx.get_exported_function(module, "handler", "/test/crypto.js");
    const auto result = ctx.call_with_rt_options(
      handler, {}, std::nullopt, ccf::js::core::RuntimeLimitsPolicy::NONE);
    if (result.is_exception())
    {
      const auto [reason, trace] = ctx.error_message();
      FAIL("JS threw: ", reason);
    }
  }

  // Safely embeds an arbitrary C++ string (eg - a PEM, with embedded
  // newlines) as a JS string literal.
  std::string js_string_literal(const std::string& s)
  {
    return nlohmann::json(s).dump();
  }

  // Shared by the argument-validation TEST_CASEs below. expectThrows()
  // pins both the error's type (TypeError/RangeError/InternalError) and a
  // substring of its message, so these tests break if the bindings' error
  // contract changes rather than merely if they stop throwing. runCases()
  // runs a table of [description, thunk, ErrorType, message substring]
  // entries, and reports which entry failed.
  const char* const validation_prelude = R"JS(
    function expectThrows(desc, fn, ErrorType, substr) {
      let caught = null;
      try {
        fn();
      } catch (e) {
        caught = e;
      }
      if (caught === null) {
        throw new Error(desc + ": expected to throw, but did not");
      }
      if (!(caught instanceof ErrorType)) {
        const actual = (caught && caught.constructor) ?
          caught.constructor.name : typeof caught;
        throw new Error(
          desc + ": expected " + ErrorType.name + " but got " + actual +
          ": " + caught);
      }
      const message = String(caught.message !== undefined ?
        caught.message : caught);
      if (!message.includes(substr)) {
        throw new Error(
          desc + ": message '" + message + "' does not include '" +
          substr + "'");
      }
    }
    function runCases(cases) {
      for (const [desc, fn, ErrorType, substr] of cases) {
        expectThrows(desc, fn, ErrorType, substr);
      }
    }
  )JS";
}

TEST_CASE("ccf.crypto private-key bindings still succeed after scrubbing")
{
  // These regression tests exercise the binding paths whose C++-side private
  // key copies are now guarded by ScopedCleanse. Direct assertion that
  // freed memory was scrubbed would be undefined behaviour; the unit tests
  // above cover the guard's scrubbing semantics.

  SUBCASE("generateRsaKeyPair")
  {
    run_crypto_handler(R"JS(
      const kp = ccf.crypto.generateRsaKeyPair(2048);
      if (typeof kp.privateKey !== "string" || kp.privateKey.length === 0)
        throw new Error("bad privateKey");
      if (typeof kp.publicKey !== "string" || kp.publicKey.length === 0)
        throw new Error("bad publicKey");
    )JS");
  }

  SUBCASE("generateEcdsaKeyPair")
  {
    run_crypto_handler(R"JS(
      const kp = ccf.crypto.generateEcdsaKeyPair("secp256r1");
      if (!kp.privateKey.includes("PRIVATE KEY"))
        throw new Error("bad privateKey");
      if (!kp.publicKey.includes("PUBLIC KEY"))
        throw new Error("bad publicKey");
    )JS");
  }

  SUBCASE("generateEddsaKeyPair")
  {
    run_crypto_handler(R"JS(
      const kp = ccf.crypto.generateEddsaKeyPair("curve25519");
      if (!kp.privateKey.includes("PRIVATE KEY"))
        throw new Error("bad privateKey");
      if (!kp.publicKey.includes("PUBLIC KEY"))
        throw new Error("bad publicKey");
    )JS");
  }

  SUBCASE("Private and public JWK conversions preserve caller-owned values")
  {
    run_crypto_handler(R"JS(
      const cases = [
        [ccf.crypto.generateEcdsaKeyPair("secp256r1"),
         ccf.crypto.pemToJwk, ccf.crypto.jwkToPem,
         ccf.crypto.pubPemToJwk, ccf.crypto.pubJwkToPem],
        [ccf.crypto.generateRsaKeyPair(2048),
         ccf.crypto.rsaPemToJwk, ccf.crypto.rsaJwkToPem,
         ccf.crypto.pubRsaPemToJwk, ccf.crypto.pubRsaJwkToPem],
        [ccf.crypto.generateEddsaKeyPair("curve25519"),
         ccf.crypto.eddsaPemToJwk, ccf.crypto.eddsaJwkToPem,
         ccf.crypto.pubEddsaPemToJwk, ccf.crypto.pubEddsaJwkToPem],
      ];
      for (const [kp, toJwk, toPem, pubToJwk, pubToPem] of cases) {
        for (const [pem, encode, decode] of [
          [kp.privateKey, toJwk, toPem],
          [kp.publicKey, pubToJwk, pubToPem],
        ]) {
          const jwk = encode(pem, "test-key");
          const original = JSON.stringify(jwk);
          const roundTrip = decode(jwk);
          if (JSON.stringify(encode(roundTrip, "test-key")) !== original)
            throw new Error("key round trip changed JWK");
          if (JSON.stringify(jwk) !== original ||
              JSON.stringify(encode(pem, "test-key")) !== original)
            throw new Error("caller-owned key was scrubbed");
        }
      }
    )JS");
  }

  SUBCASE("sign with ECDSA")
  {
    run_crypto_handler(R"JS(
      const kp = ccf.crypto.generateEcdsaKeyPair("secp256r1");
      const data = ccf.strToBuf("hello");
      const sig = ccf.crypto.sign(
        {name: "ECDSA", hash: "SHA-256"}, kp.privateKey, data);
      if (!(sig instanceof ArrayBuffer) || sig.byteLength === 0)
        throw new Error("bad signature");
      if (!ccf.crypto.verifySignature(
          {name: "ECDSA", hash: "SHA-256"}, kp.publicKey, sig, data))
        throw new Error("signature did not verify");
    )JS");
  }

  SUBCASE("sign with EdDSA")
  {
    run_crypto_handler(R"JS(
      const kp = ccf.crypto.generateEddsaKeyPair("curve25519");
      const data = ccf.strToBuf("hello");
      const sig = ccf.crypto.sign(
        {name: "EdDSA"}, kp.privateKey, data);
      if (!(sig instanceof ArrayBuffer) || sig.byteLength === 0)
        throw new Error("bad signature");
      if (!ccf.crypto.verifySignature(
          {name: "EdDSA"}, kp.publicKey, sig, data))
        throw new Error("signature did not verify");
    )JS");
  }

  SUBCASE("sign with RSA-PSS")
  {
    run_crypto_handler(R"JS(
      const kp = ccf.crypto.generateRsaKeyPair(2048);
      const data = ccf.strToBuf("hello");
      const algorithm = {name: "RSA-PSS", hash: "SHA-256", saltLength: 32};
      const sig = ccf.crypto.sign(algorithm, kp.privateKey, data);
      if (!ccf.crypto.verifySignature(algorithm, kp.publicKey, sig, data))
        throw new Error("signature did not verify");
    )JS");
  }

  SUBCASE("RSA-PSS saltLength conversion errors propagate")
  {
    // A failing property read or number conversion must surface as a JS
    // exception, rather than being swallowed and silently signing or
    // verifying with a salt length of 0.
    run_crypto_handler(R"JS(
      const kp = ccf.crypto.generateRsaKeyPair(2048);
      const data = ccf.strToBuf("hello");
      const good = {name: "RSA-PSS", hash: "SHA-256", saltLength: 32};
      const sig = ccf.crypto.sign(good, kp.privateKey, data);
      const poisoned = [
        {name: "RSA-PSS", hash: "SHA-256",
         get saltLength() { throw new Error("salt getter"); }},
        {name: "RSA-PSS", hash: "SHA-256",
         saltLength: {valueOf() { throw new Error("salt valueOf"); }}},
        {name: "RSA-PSS", hash: "SHA-256", saltLength: Symbol("salt")},
      ];
      for (const algorithm of poisoned) {
        for (const [label, thunk] of [
          ["sign", () => ccf.crypto.sign(algorithm, kp.privateKey, data)],
          ["verifySignature",
           () => ccf.crypto.verifySignature(algorithm, kp.publicKey, sig, data)],
        ]) {
          let threw = false;
          try { thunk(); } catch (e) { threw = true; }
          if (!threw)
            throw new Error(label + " swallowed a saltLength conversion error");
        }
      }
      // A later, unrelated operation must not see a stale pending exception.
      if (!ccf.crypto.verifySignature(good, kp.publicKey, sig, data))
        throw new Error("signature did not verify after poisoned calls");
    )JS");
  }

  SUBCASE("HMAC accepts a non-PEM key")
  {
    run_crypto_handler(R"JS(
      const key = String.fromCharCode(11).repeat(20);
      const sig = new Uint8Array(ccf.crypto.sign(
        {name: "HMAC", hash: "SHA-256"}, key, ccf.strToBuf("Hi There")));
      const hex = Array.from(sig, b => b.toString(16).padStart(2, "0")).join("");
      if (hex !== "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        throw new Error("bad HMAC");
      if (key !== String.fromCharCode(11).repeat(20))
        throw new Error("caller-owned HMAC key was scrubbed");
    )JS");
  }

  SUBCASE("Malformed PEMs and JWKs still throw")
  {
    run_crypto_handler(R"JS(
      function expectError(fn) {
        let threw = false;
        try { fn(); } catch (e) { threw = true; }
        if (!threw) throw new Error("malformed key was accepted");
      }
      for (const pem of ["not a PEM", "-----BEGIN PRIVATE KEY-----\ninvalid"]) {
        for (const toJwk of [
          ccf.crypto.pemToJwk, ccf.crypto.rsaPemToJwk, ccf.crypto.eddsaPemToJwk,
        ]) {
          expectError(() => toJwk(pem));
        }
        for (const name of ["ECDSA", "EdDSA", "RSA-PSS"]) {
          expectError(() => ccf.crypto.sign(
            {name, hash: "SHA-256", saltLength: 32}, pem, ccf.strToBuf("hello")));
        }
      }
      const jwks = [
        [ccf.crypto.pemToJwk(ccf.crypto.generateEcdsaKeyPair("secp256r1").privateKey),
         ccf.crypto.jwkToPem, "d"],
        [ccf.crypto.rsaPemToJwk(ccf.crypto.generateRsaKeyPair(2048).privateKey),
         ccf.crypto.rsaJwkToPem, "qi"],
        [ccf.crypto.eddsaPemToJwk(ccf.crypto.generateEddsaKeyPair("curve25519").privateKey),
         ccf.crypto.eddsaJwkToPem, "d"],
      ];
      for (const [jwk, toPem, field] of jwks) {
        jwk[field] = {};
        const original = JSON.stringify(jwk);
        expectError(() => toPem(jwk));
        if (JSON.stringify(jwk) !== original)
          throw new Error("caller-owned invalid JWK was scrubbed");
      }
    )JS");
  }
}

TEST_CASE("ccf.crypto bindings validate their arguments")
{
  // These cover the argc/type/range checks in src/js/extensions/ccf/crypto.cpp
  // that are not exercised by any other test: wrong arity, wrong argument
  // types (a Symbol where a string is expected, a non-ArrayBuffer where an
  // ArrayBuffer is expected), and unsupported algorithm/curve/size values.
  // Each case pins the thrown error's type and a substring of its message.

  SUBCASE("generateAesKey")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      const S = Symbol("s");
      runCases([
        ["argc 0", () => ccf.crypto.generateAesKey(),
          TypeError, "expected 1"],
        ["non-number size", () => ccf.crypto.generateAesKey(S),
          TypeError, "cannot convert symbol to number"],
        ["unsupported size", () => ccf.crypto.generateAesKey(64),
          RangeError, "invalid key size"],
      ]);
    )JS");
  }

  SUBCASE("generateRsaKeyPair")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      const S = Symbol("s");
      runCases([
        ["argc 0", () => ccf.crypto.generateRsaKeyPair(),
          TypeError, "expected 1 or 2"],
        ["non-number size", () => ccf.crypto.generateRsaKeyPair(S),
          TypeError, "cannot convert symbol to number"],
        ["non-number exponent", () => ccf.crypto.generateRsaKeyPair(2048, S),
          TypeError, "cannot convert symbol to number"],
        ["invalid size", () => ccf.crypto.generateRsaKeyPair(0),
          InternalError, "Failed to generate RSA key pair"],
      ]);
    )JS");
  }

  SUBCASE("generateEcdsaKeyPair")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      const S = Symbol("s");
      runCases([
        ["argc 0", () => ccf.crypto.generateEcdsaKeyPair(),
          TypeError, "expected 1"],
        ["non-string curve", () => ccf.crypto.generateEcdsaKeyPair(S),
          TypeError, "cannot convert symbol to string"],
        ["unsupported curve", () => ccf.crypto.generateEcdsaKeyPair("secp999"),
          RangeError, "Unsupported curve id"],
      ]);
    )JS");
  }

  SUBCASE("generateEddsaKeyPair")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      const S = Symbol("s");
      runCases([
        ["argc 0", () => ccf.crypto.generateEddsaKeyPair(),
          TypeError, "expected 1"],
        ["non-string curve", () => ccf.crypto.generateEddsaKeyPair(S),
          TypeError, "cannot convert symbol to string"],
        ["unsupported curve", () => ccf.crypto.generateEddsaKeyPair("foo"),
          RangeError, "Unsupported curve id"],
      ]);
    )JS");
  }

  SUBCASE("digest")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      const S = Symbol("s");
      runCases([
        ["argc 0", () => ccf.crypto.digest(),
          TypeError, "expected 2"],
        ["non-string algorithm",
          () => ccf.crypto.digest(S, ccf.strToBuf("x")),
          TypeError, "cannot convert symbol to string"],
        ["unsupported algorithm",
          () => ccf.crypto.digest("SHA-1", ccf.strToBuf("x")),
          RangeError, "unsupported digest algorithm"],
        ["non-ArrayBuffer data", () => ccf.crypto.digest("SHA-256", "x"),
          TypeError, "ArrayBuffer object expected"],
      ]);
    )JS");
  }

  SUBCASE("isValidX509RootCACert")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      const S = Symbol("s");
      runCases([
        ["argc 0", () => ccf.crypto.isValidX509RootCACert(),
          TypeError, "expected 1"],
        ["non-string pem", () => ccf.crypto.isValidX509RootCACert(S),
          TypeError, "cannot convert symbol to string"],
      ]);
      if (ccf.crypto.isValidX509RootCACert("not a pem") !== false)
        throw new Error("malformed PEM should be rejected, not thrown");
    )JS");
  }

  SUBCASE("isValidX509CertChain")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      const S = Symbol("s");
      runCases([
        ["argc 0", () => ccf.crypto.isValidX509CertChain(),
          TypeError, "expected 2"],
        ["non-string chain", () => ccf.crypto.isValidX509CertChain(S, "y"),
          TypeError, "cannot convert symbol to string"],
        ["non-string trusted", () => ccf.crypto.isValidX509CertChain("x", S),
          TypeError, "cannot convert symbol to string"],
      ]);
      if (ccf.crypto.isValidX509CertChain("", "") !== false)
        throw new Error("empty chain/trusted should be rejected, not thrown");
    )JS");
  }

  SUBCASE("isValidX509CertBundle")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      const S = Symbol("s");
      runCases([
        ["argc 0", () => ccf.crypto.isValidX509CertBundle(),
          TypeError, "expected 1"],
        ["non-string bundle", () => ccf.crypto.isValidX509CertBundle(S),
          TypeError, "cannot convert symbol to string"],
      ]);
    )JS");
  }

  SUBCASE("pemToJwk and jwkToPem")
  {
    // All six pem/jwk conversion bindings of each direction share one
    // template, so a single binding covers their argument validation.
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      const S = Symbol("s");
      runCases([
        ["pemToJwk argc 0", () => ccf.crypto.pemToJwk(),
          TypeError, "expected 1 or 2"],
        ["pemToJwk non-string pem", () => ccf.crypto.pemToJwk(S),
          TypeError, "cannot convert symbol to string"],
        ["pemToJwk non-string kid", () => ccf.crypto.pemToJwk("x", S),
          TypeError, "cannot convert symbol to string"],
        ["jwkToPem argc 0", () => ccf.crypto.jwkToPem(),
          TypeError, "expected 1"],
        ["jwkToPem non-object jwk", () => ccf.crypto.jwkToPem("not an object"),
          InternalError, "Failed to convert jwk to pem"],
      ]);
    )JS");
  }

  SUBCASE("wrapKey and unwrapKey")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      const buf16 = new ArrayBuffer(16);
      runCases([
        ["wrapKey argc 0", () => ccf.crypto.wrapKey(),
          TypeError, "expected 3"],
        ["wrapKey non-buffer key",
          () => ccf.crypto.wrapKey("x", buf16, {name: "AES-KWP"}),
          TypeError, "ArrayBuffer object expected"],
        ["wrapKey non-buffer wrapping key",
          () => ccf.crypto.wrapKey(buf16, "x", {name: "AES-KWP"}),
          TypeError, "ArrayBuffer object expected"],
        ["wrapKey unsupported name",
          () => ccf.crypto.wrapKey(buf16, buf16, {name: "foo"}),
          RangeError, "unsupported key wrapping algorithm"],
        ["wrapKey AES-KWP wrong key size",
          () => ccf.crypto.wrapKey(buf16, new ArrayBuffer(5), {name: "AES-KWP"}),
          InternalError, "Failed to wrap key"],

        ["unwrapKey argc 0", () => ccf.crypto.unwrapKey(),
          TypeError, "expected 3"],
        ["unwrapKey non-buffer key",
          () => ccf.crypto.unwrapKey("x", buf16, {name: "AES-KWP"}),
          TypeError, "ArrayBuffer object expected"],
        ["unwrapKey non-buffer unwrapping key",
          () => ccf.crypto.unwrapKey(buf16, "x", {name: "AES-KWP"}),
          TypeError, "ArrayBuffer object expected"],
        ["unwrapKey unsupported name",
          () => ccf.crypto.unwrapKey(buf16, buf16, {name: "foo"}),
          RangeError, "unsupported key unwrapping algorithm"],
        ["unwrapKey AES-KWP wrong key size",
          () => ccf.crypto.unwrapKey(
            buf16, new ArrayBuffer(5), {name: "AES-KWP"}),
          InternalError, "Failed to unwrap key"],
      ]);
    )JS");
  }

  SUBCASE("sign")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      const S = Symbol("s");
      const rsaKp = ccf.crypto.generateRsaKeyPair(2048);
      const data = ccf.strToBuf("hello");
      runCases([
        ["argc 0", () => ccf.crypto.sign(), TypeError, "expected 3"],
        ["missing hash",
          () => ccf.crypto.sign({name: "ECDSA"}, "key", data),
          RangeError, "Unsupported hash algorithm"],
        ["non-string key",
          () => ccf.crypto.sign({name: "ECDSA", hash: "SHA-256"}, S, data),
          TypeError, "cannot convert symbol to string"],
        ["non-ArrayBuffer data",
          () => ccf.crypto.sign({name: "ECDSA", hash: "SHA-256"}, "key", "x"),
          TypeError, "ArrayBuffer object expected"],
        ["unsupported name",
          () => ccf.crypto.sign({name: "foo", hash: "SHA-256"}, "key", data),
          RangeError, "Unsupported signing algorithm"],
        ["RSA-PSS bad saltLength",
          () => ccf.crypto.sign(
            {name: "RSA-PSS", hash: "SHA-256", saltLength: 100000},
            rsaKp.privateKey, data),
          InternalError, "Failed to sign"],
      ]);
    )JS");
  }

  SUBCASE("verifySignature")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      const S = Symbol("s");
      const sig = new ArrayBuffer(64);
      const data = ccf.strToBuf("hello");
      runCases([
        ["argc 0", () => ccf.crypto.verifySignature(),
          TypeError, "expected 4"],
        ["missing hash",
          () => ccf.crypto.verifySignature({name: "ECDSA"}, "key", sig, data),
          RangeError, "Unsupported hash algorithm"],
        ["non-string key",
          () => ccf.crypto.verifySignature(
            {name: "ECDSA", hash: "SHA-256"}, S, sig, data),
          TypeError, "cannot convert symbol to string"],
        ["non-ArrayBuffer signature",
          () => ccf.crypto.verifySignature(
            {name: "ECDSA", hash: "SHA-256"}, "key", "x", data),
          TypeError, "ArrayBuffer object expected"],
        ["non-ArrayBuffer data",
          () => ccf.crypto.verifySignature(
            {name: "ECDSA", hash: "SHA-256"}, "key", sig, "x"),
          TypeError, "ArrayBuffer object expected"],
        ["unsupported name",
          () => ccf.crypto.verifySignature(
            {name: "foo", hash: "SHA-256"}, "key", sig, data),
          RangeError, "Unsupported signing algorithm"],
        ["EdDSA bad key",
          () => ccf.crypto.verifySignature(
            {name: "EdDSA"}, "garbage", sig, data),
          RangeError, "Failed to verify EdDSA signature"],
      ]);
    )JS");
  }
}

TEST_CASE("ccf.crypto.unwrapKey rejects tampered ciphertext")
{
  // An unwrap that fails its integrity check must throw a catchable error and
  // leave the context usable. crypto_test checks the size of the buffer that
  // the unwrap passes to OpenSSL.
  run_crypto_handler(std::string(validation_prelude) + R"JS(
      const key = new Uint8Array(32).fill(0x42).buffer;
      const aesKey = ccf.crypto.generateAesKey(256);
      const rsaKp = ccf.crypto.generateRsaKeyPair(2048);
      const algorithms = [
        [{name: "AES-KWP"}, aesKey, aesKey],
        [{name: "RSA-OAEP-AES-KWP", aesKeySize: 256},
          ccf.strToBuf(rsaKp.publicKey), ccf.strToBuf(rsaKp.privateKey)],
      ];
      for (const [params, wrappingKey, unwrappingKey] of algorithms) {
        const wrapped = ccf.crypto.wrapKey(key, wrappingKey, params);
        const tampered = new Uint8Array(wrapped.slice(0));
        tampered[tampered.length - 1] ^= 1;
        expectThrows(params.name + " tampered",
          () => ccf.crypto.unwrapKey(tampered.buffer, unwrappingKey, params),
          InternalError, "Failed to unwrap key");
        const unwrapped = new Uint8Array(
          ccf.crypto.unwrapKey(wrapped, unwrappingKey, params));
        if (unwrapped.length !== 32 || unwrapped.some((b) => b !== 0x42))
          throw new Error(params.name + ": unwrap failed after a rejection");
      }
    )JS");
}

TEST_CASE("ccf.crypto key generation with non-default parameters")
{
  // Success paths of src/js/extensions/ccf/crypto.cpp that no other test
  // reaches: the secp521r1 curve, and an explicit RSA exponent. Signing with
  // a P-521 key is covered by crypto_test.
  SUBCASE("generateEcdsaKeyPair secp521r1")
  {
    run_crypto_handler(R"JS(
      const kp = ccf.crypto.generateEcdsaKeyPair("secp521r1");
      if (!kp.privateKey.includes("PRIVATE KEY"))
        throw new Error("bad privateKey");
    )JS");
  }

  SUBCASE("generateRsaKeyPair with explicit exponent")
  {
    run_crypto_handler(R"JS(
      const kp = ccf.crypto.generateRsaKeyPair(2048, 65537);
      if (!kp.privateKey.includes("PRIVATE KEY"))
        throw new Error("bad privateKey");
    )JS");
  }
}

TEST_CASE("ccf.crypto.verifySignature against an X.509 certificate")
{
  // js_verify_signature has two paths depending on whether the supplied key
  // parses as an X.509 certificate; this exercises the make_unique_verifier
  // path taken when the key looks like "-----BEGIN CERTIFICATE".
  using namespace std::literals;
  auto kp = ccf::crypto::make_ec_key_pair();
  auto valid_from =
    ccf::ds::to_x509_time_string(ccf::nonstd::SystemClock::now() - 24h);
  auto valid_to =
    ccf::ds::to_x509_time_string(ccf::nonstd::SystemClock::now() + 24h * 3650);
  auto cert_pem = kp->self_sign("CN=verify test", valid_from, valid_to);

  run_crypto_handler(std::format(
    R"JS(
      const cert = {};
      const privateKey = {};
      const data = ccf.strToBuf("hello");
      const sig = ccf.crypto.sign(
        {{name: "ECDSA", hash: "SHA-256"}}, privateKey, data);
      if (!ccf.crypto.verifySignature(
          {{name: "ECDSA", hash: "SHA-256"}}, cert, sig, data))
        throw new Error("certificate-based signature did not verify");
    )JS",
    js_string_literal(cert_pem.str()),
    js_string_literal(kp->private_key_pem().str())));
}

TEST_CASE("ccf converters validate their arguments")
{
  // These cover the argc/type checks in src/js/extensions/ccf/converters.cpp
  // that are not exercised elsewhere, plus the enableMetricsLogging toggle.

  SUBCASE("strToBuf and bufToStr")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      const S = Symbol("s");
      runCases([
        ["strToBuf argc 0", () => ccf.strToBuf(), TypeError, "expected 1"],
        ["strToBuf non-string", () => ccf.strToBuf(S),
          TypeError, "Argument must be a string"],

        ["bufToStr argc 0", () => ccf.bufToStr(), TypeError, "expected 1"],
      ]);
    )JS");
  }

  SUBCASE("jsonCompatibleToBuf and bufToJsonCompatible")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      runCases([
        ["jsonCompatibleToBuf argc 0", () => ccf.jsonCompatibleToBuf(),
          TypeError, "expected 1"],

        ["bufToJsonCompatible argc 0", () => ccf.bufToJsonCompatible(),
          TypeError, "expected 1"],
        ["bufToJsonCompatible non-buffer", () => ccf.bufToJsonCompatible("x"),
          TypeError, "Argument must be an ArrayBuffer"],
      ]);
    )JS");
  }

  SUBCASE("enableUntrustedDateTime")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      runCases([
        ["argc 0", () => ccf.enableUntrustedDateTime(),
          TypeError, "expected 1"],
      ]);
    )JS");
  }

  SUBCASE("enableMetricsLogging validates arguments and toggles")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      runCases([
        ["argc 0", () => ccf.enableMetricsLogging(),
          TypeError, "expected 1"],
        ["non-boolean", () => ccf.enableMetricsLogging(1),
          TypeError, "First argument must be a boolean"],
      ]);
      // log_execution_metrics defaults to true.
      const wasOn = ccf.enableMetricsLogging(false);
      if (wasOn !== true)
        throw new Error("expected previous value true, got " + wasOn);
      const wasOff = ccf.enableMetricsLogging(true);
      if (wasOff !== false)
        throw new Error("expected previous value false, got " + wasOff);
    )JS");
  }

  SUBCASE("pemToId validates arguments and rejects malformed PEMs")
  {
    run_crypto_handler(std::string(validation_prelude) + R"JS(
      const S = Symbol("s");
      runCases([
        ["argc 0", () => ccf.pemToId(), TypeError, "expected 1"],
        ["non-string", () => ccf.pemToId(S),
          TypeError, "cannot convert symbol to string"],
        ["malformed PEM", () => ccf.pemToId("not a pem"),
          InternalError, "Failed to parse PEM"],
      ]);
    )JS");
  }
}

TEST_CASE("ccf.tcbHexToPolicy")
{
  // Covers js_tcb_hex_to_policy's argument validation and, for Turin, its
  // success path, cross-checking the JS-visible object against
  // TcbVersionRaw::to_policy computed directly in C++.
  using ccf::pal::snp::ProductName;

  SUBCASE("argument validation")
  {
    run_crypto_handler(
      std::string(validation_prelude) + R"JS(
      const S = Symbol("s");
      const cpuid = ")JS" +
      ccf::pal::snp::get_cpuid_of_snp_sev_product(ProductName::Milan) +
      R"JS(";
      runCases([
        ["argc 0", () => ccf.tcbHexToPolicy(), TypeError, "expected 2"],
        ["non-string cpuid",
          () => ccf.tcbHexToPolicy(S, "d315000000000004"),
          TypeError, "CPUID could not be parsed"],
        ["non-string tcb", () => ccf.tcbHexToPolicy(cpuid, S),
          TypeError, "TCB could not be parsed"],
      ]);
    )JS");
  }

  const std::string tcb_hex = "d315000000000004";

  SUBCASE("success for Turin")
  {
    // Turin is the only SEV-SNP product whose to_policy() sets the extra
    // "fmc" field; Milan and Genoa exercise the same lines of
    // js_tcb_hex_to_policy that Turin does, so only Turin is checked here.
    const auto product = ProductName::Turin;
    const auto cpuid_hex = ccf::pal::snp::get_cpuid_of_snp_sev_product(product);
    const auto expected =
      ccf::pal::snp::TcbVersionRaw::from_hex(tcb_hex).to_policy(product);

    auto js_field = [](const char* field, auto opt) {
      if (!opt.has_value())
      {
        return std::format(
          "if (\"{}\" in policy) throw new Error(\"unexpected {}\");\n",
          field,
          field);
      }
      return std::format(
        "if (policy.{} !== {}) throw new Error(\"bad {}: \" + policy.{});\n",
        field,
        opt.value(),
        field,
        field);
    };

    std::string checks;
    checks += std::format(
      "if (policy.hexstring !== {}) throw new Error(\"bad hexstring: \" + "
      "policy.hexstring);\n",
      js_string_literal(expected.hexstring.value()));
    checks += js_field("microcode", expected.microcode);
    checks += js_field("snp", expected.snp);
    checks += js_field("tee", expected.tee);
    checks += js_field("boot_loader", expected.boot_loader);
    checks += js_field("fmc", expected.fmc);

    run_crypto_handler(std::format(
      R"JS(
        const policy = ccf.tcbHexToPolicy("{}", "{}");
        {}
      )JS",
      cpuid_hex,
      tcb_hex,
      checks));
  }
}

int main(int argc, char** argv)
{
  ccf::js::register_class_ids();

  doctest::Context context;
  context.applyCommandLine(argc, argv);
  int res = context.run();
  if (context.shouldExit())
    return res;
  return res;
}