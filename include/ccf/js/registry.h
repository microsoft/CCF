// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

// CCF
#include "ccf/app_interface.h"
#include "ccf/endpoints/endpoint.h"
#include "ccf/js/audit_format.h"
#include "ccf/js/bundle.h"
#include "ccf/js/core/context.h"
#include "ccf/js/interpreter_cache_interface.h"
#include "ccf/js/namespace_restrictions.h"
#include "ccf/kv/tx.h"
#include "ccf/tx_id.h"

#include <format>
#include <set>
#include <string>
#include <type_traits>
#include <utility>

namespace ccf::js
{
  static constexpr auto default_js_registry_kv_prefix =
    "public:custom_endpoints";

  struct CustomJSEndpoint : public ccf::endpoints::Endpoint
  {};

  // By subclassing BaseDynamicJSEndpointRegistryT, an application gains the
  // ability to execute custom JavaScript endpoints, and exposes the ability to
  // install them via install_custom_endpoints(). The JavaScript code for these
  // endpoints is stored in the internal KV store under a namespace configured
  // in the second argument to the constructor. Calling
  // install_custom_endpoints() is logically equivalent to passing a set_js_app
  // proposal in governance, and the payload format is currently identical,
  // except the controlling logic resides in the application space.
  //
  // Additional functionality compared to set_js_app:
  // - The KV namespace can be private, to keep the application confidential if
  // desired.
  template <typename Base>
  class BaseDynamicJSEndpointRegistryT : public Base
  {
    static_assert(
      std::is_same_v<Base, ccf::BaseEndpointRegistry> ||
        std::is_same_v<Base, ccf::CommonEndpointRegistry> ||
        std::is_same_v<Base, ccf::UserEndpointRegistry>,
      "JS registries support only BaseEndpointRegistry, "
      "CommonEndpointRegistry, and UserEndpointRegistry as bases");

  private:
    std::shared_ptr<ccf::js::AbstractInterpreterCache> interpreter_cache =
      nullptr;

    // App-provided restriction, see set_js_kv_namespace_restriction
    ccf::js::NamespaceRestriction namespace_restriction;

    const std::string registry_managed_prefix;
    bool registry_tables_protected = true;

    [[nodiscard]] ccf::js::NamespaceRestriction
    get_effective_namespace_restriction() const;

    using PreExecutionHook = std::function<void(ccf::js::core::Context&)>;

    void init_interpreter_cache(ccf::AbstractNodeContext& context);

    void do_execute_request(
      const CustomJSEndpoint* endpoint,
      ccf::endpoints::EndpointContext& endpoint_ctx,
      const std::optional<PreExecutionHook>& pre_exec_hook = std::nullopt);

    void execute_request(
      const CustomJSEndpoint* endpoint,
      ccf::endpoints::EndpointContext& endpoint_ctx);

  protected:
    std::string modules_map;
    std::string metadata_map;
    std::string interpreter_flush_map;
    std::string modules_quickjs_version_map;
    std::string modules_quickjs_bytecode_map;
    std::string runtime_options_map;

    /**
     * Registry-managed tables, resolved at request time. Subclasses should
     * extend this set for tables outside kv_prefix + ".".
     */
    [[nodiscard]] virtual std::set<std::string> get_registry_managed_tables()
      const;

  public:
    using BaseDynamicJSEndpointRegistry = BaseDynamicJSEndpointRegistryT<Base>;

    /**
     * Base must be ccf::BaseEndpointRegistry, ccf::CommonEndpointRegistry, or
     * ccf::UserEndpointRegistry. Additional arguments are forwarded to Base's
     * constructor, followed by context.
     */
    template <typename... Args>
    BaseDynamicJSEndpointRegistryT(
      ccf::AbstractNodeContext& context,
      const std::string& kv_prefix = default_js_registry_kv_prefix,
      Args&&... args) :
      Base(std::forward<Args>(args)..., context),
      registry_managed_prefix(std::format("{}.", kv_prefix)),
      modules_map(std::format("{}.modules", kv_prefix)),
      metadata_map(std::format("{}.metadata", kv_prefix)),
      interpreter_flush_map(std::format("{}.interpreter_flush", kv_prefix)),
      modules_quickjs_version_map(
        std::format("{}.modules_quickjs_version", kv_prefix)),
      modules_quickjs_bytecode_map(
        std::format("{}.modules_quickjs_bytecode", kv_prefix)),
      runtime_options_map(std::format("{}.runtime_options", kv_prefix))
    {
      init_interpreter_cache(context);
    }

    /**
     * Call this to populate the KV with JS endpoint definitions, so they can
     * later be dispatched to.
     */
    ccf::ApiResult install_custom_endpoints_v1(
      ccf::kv::Tx& tx, const ccf::js::Bundle& bundle);

    /**
     * Retrieve all endpoint definitions currently in-use. This returns the
     * same bundle written by a recent call to install_custom_endpoints. Note
     * that some values (module paths, casing of HTTP methods) may differ
     * slightly due to internal normalisation.
     */
    ccf::ApiResult get_custom_endpoints_v1(
      ccf::js::Bundle& bundle, ccf::kv::ReadOnlyTx& tx);

    /**
     * Retrieve property definition for a single JS endpoint.
     */
    ccf::ApiResult get_custom_endpoint_properties_v1(
      ccf::endpoints::EndpointProperties& properties,
      ccf::kv::ReadOnlyTx& tx,
      const ccf::RESTVerb& verb,
      const ccf::endpoints::URI& uri);

    /**
     * Retrieve content of a single JS module.
     */
    ccf::ApiResult get_custom_endpoint_module_v1(
      std::string& code,
      ccf::kv::ReadOnlyTx& tx,
      const std::string& module_name);

    /**
     * Set the JS KV restriction. By default, registry-managed tables and the
     * kv_prefix + "." namespace are also read-only.
     * Pass false to apply only restriction, or ({}, false) for no namespace
     * restrictions. Platform permissions still apply. Clears cached
     * interpreters.
     */
    void set_js_kv_namespace_restriction(
      const ccf::js::NamespaceRestriction& restriction,
      bool protect_registry_tables = true);

    /**
     * Set options to control JS execution. Some hard limits may be applied to
     * bound any values specified here.
     */
    ccf::ApiResult set_js_runtime_options_v1(
      ccf::kv::Tx& tx, const ccf::JSRuntimeOptions& options);

    /**
     * Get the options which currently control JS execution. If no value has
     * been populated in the KV, this will return the default runtime options
     * which will be applied instead.
     */
    ccf::ApiResult get_js_runtime_options_v1(
      ccf::JSRuntimeOptions& options, ccf::kv::ReadOnlyTx& tx);

    /// \defgroup Overrides for base EndpointRegistry functions, looking up JS
    /// endpoints before delegating to base implementation.
    ///@{
    ccf::endpoints::EndpointDefinitionPtr find_endpoint(
      ccf::kv::Tx& tx, ccf::RpcContext& rpc_ctx) override;

    void execute_endpoint(
      ccf::endpoints::EndpointDefinitionPtr e,
      ccf::endpoints::EndpointContext& endpoint_ctx) override;

    void execute_endpoint_locally_committed(
      ccf::endpoints::EndpointDefinitionPtr e,
      ccf::endpoints::CommandEndpointContext& endpoint_ctx,
      const ccf::TxID& tx_id) override;

    void build_api(nlohmann::json& document, ccf::kv::ReadOnlyTx& tx) override;

    std::set<RESTVerb> get_allowed_verbs(
      ccf::kv::Tx& tx, const ccf::RpcContext& rpc_ctx) override;

    ///@}

    virtual ccf::js::extensions::Extensions get_extensions(
      [[maybe_unused]] const ccf::endpoints::EndpointContext& endpoint_ctx)
    {
      return {};
    };
  };

  using BaseDynamicJSEndpointRegistry =
    BaseDynamicJSEndpointRegistryT<ccf::UserEndpointRegistry>;

  // Extends BaseDynamicJSEndpointRegistry with methods for making actions
  // auditable and preventing replay. These should be used if apps are not
  // deployed through governance, to ensure that app-modification is safely and
  // clearly tracked in the ledger history
  template <typename Base>
  class DynamicJSEndpointRegistryT : public BaseDynamicJSEndpointRegistryT<Base>
  {
  protected:
    std::string recent_actions_map;
    std::string audit_input_map;
    std::string audit_info_map;

    [[nodiscard]] std::set<std::string> get_registry_managed_tables()
      const override
    {
      auto tables =
        BaseDynamicJSEndpointRegistryT<Base>::get_registry_managed_tables();
      tables.insert(recent_actions_map);
      tables.insert(audit_input_map);
      tables.insert(audit_info_map);
      return tables;
    }

  public:
    using DynamicJSEndpointRegistry = DynamicJSEndpointRegistryT<Base>;

    template <typename... Args>
    DynamicJSEndpointRegistryT(
      ccf::AbstractNodeContext& context,
      const std::string& kv_prefix = default_js_registry_kv_prefix,
      Args&&... args) :
      BaseDynamicJSEndpointRegistryT<Base>(
        context, kv_prefix, std::forward<Args>(args)...),
      recent_actions_map(std::format("{}.recent_actions", kv_prefix)),
      audit_input_map(std::format("{}.audit.input", kv_prefix)),
      audit_info_map(std::format("{}.audit.info", kv_prefix))
    {}

    /**
     * Record action details by storing them in KV maps using a common format,
     * for the purposes of offline audit using the ledger.
     */
    ccf::ApiResult record_action_for_audit_v1(
      ccf::kv::Tx& tx,
      ccf::ActionFormat format,
      const std::string& user_id,
      const std::string& action_name,
      const std::vector<uint8_t>& action_body);

    /**
     * Check an action is not being replayed, by looking it up
     * in the history of recent actions. To place an upper bound on the
     * history size, an authenticated timestamp (@p created_at) is required.
     */
    ccf::ApiResult check_action_not_replayed_v1(
      ccf::kv::Tx& tx,
      uint64_t created_at,
      std::span<const uint8_t> action,
      ccf::InvalidArgsReason& reason);
  };

  using DynamicJSEndpointRegistry =
    DynamicJSEndpointRegistryT<ccf::UserEndpointRegistry>;

  extern template class BaseDynamicJSEndpointRegistryT<
    ccf::BaseEndpointRegistry>;
  extern template class BaseDynamicJSEndpointRegistryT<
    ccf::CommonEndpointRegistry>;
  extern template class BaseDynamicJSEndpointRegistryT<
    ccf::UserEndpointRegistry>;
  extern template class DynamicJSEndpointRegistryT<ccf::BaseEndpointRegistry>;
  extern template class DynamicJSEndpointRegistryT<ccf::CommonEndpointRegistry>;
  extern template class DynamicJSEndpointRegistryT<ccf::UserEndpointRegistry>;
}
