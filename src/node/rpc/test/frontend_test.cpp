// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "ccf/kv/tx.h"

#include <format>

#define DOCTEST_CONFIG_IMPLEMENT
#include "ccf/app_interface.h"
#include "ccf/crypto/ecdsa.h"
#include "ccf/ds/locking.h"
#include "ccf/json_handler.h"
#include "ccf/kv/map.h"
#include "crypto/certs.h"
#include "crypto/cose.h"
#include "crypto/openssl/hash.h"
#include "ds/files.h"
#include "ds/internal_logger.h"
#include "frontend_test_infra.h"
#include "kv/null_encryptor.h"
#include "kv/test/stub_consensus.h"
#include "node/internal_tables_access.h"
#include "node/network_state.h"
#include "node/node_to_node_channel_manager.h"
#include "node/rpc/member_frontend.h"
#include "node/rpc/node_frontend.h"
#include "node/test/channel_stub.h"
#include "node_stub.h"

#include <deque>
#include <doctest/doctest.h>
#include <iostream>
#include <latch>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>

using namespace ccf;
using namespace std;

TEST_CASE("Unknown client HTTP status codes remain usable in diagnostics")
{
  const auto status = static_cast<ccf::http_status>(471);

  CHECK(ccf::is_http_status_client_error(status));
  CHECK(
    std::format("HTTP status {}", std::to_underlying(status)) ==
    "HTTP status 471");
}

template <typename Registry>
class TSimpleFrontend : public RpcFrontend
{
public:
  Registry registry;

  TSimpleFrontend(ccf::kv::Store& tables, ccf::AbstractNodeContext& context) :
    RpcFrontend(tables, registry, context),
    registry(context)
  {}
};

using SimpleUserRpcFrontend = TSimpleFrontend<UserEndpointRegistry>;

class BaseTestFrontend : public SimpleUserRpcFrontend
{
public:
  ccf::StubNodeContext context;

  BaseTestFrontend(ccf::kv::Store& tables) :
    SimpleUserRpcFrontend(tables, context)
  {}

  // For testing only, we don't need to specify auth policies everywhere and
  // default to no auth
  ccf::endpoints::Endpoint make_endpoint(
    const std::string& method,
    RESTVerb verb,
    const ccf::endpoints::EndpointFunction& f,
    const ccf::AuthnPolicies& ap = no_auth_required)
  {
    return endpoints.make_endpoint(method, verb, f, ap);
  }
};

class TestUserFrontend : public BaseTestFrontend
{
public:
  TestUserFrontend(ccf::kv::Store& tables) : BaseTestFrontend(tables)
  {
    open();

    auto empty_function = [](auto& ctx) {
      ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
    };
    make_endpoint(
      "/empty_function", HTTP_POST, empty_function, {user_cert_auth_policy})
      .set_redirection_strategy(ccf::endpoints::RedirectionStrategy::ToPrimary)
      .install();

    auto empty_function_no_auth = [](auto& ctx) {
      ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
    };
    make_endpoint(
      "/empty_function_no_auth",
      HTTP_POST,
      empty_function_no_auth,
      no_auth_required)
      .set_redirection_strategy(ccf::endpoints::RedirectionStrategy::ToPrimary)
      .install();
  }
};

class TestJsonWrappedEndpointFunction : public BaseTestFrontend
{
public:
  TestJsonWrappedEndpointFunction(ccf::kv::Store& tables) :
    BaseTestFrontend(tables)
  {
    open();

    auto echo_function = [](auto& ctx, nlohmann::json&& params) {
      return make_success(std::move(params));
    };
    make_endpoint("/echo", HTTP_POST, json_adapter(echo_function)).install();

    auto echo_query_function = [](auto& ctx, nlohmann::json&&) {
      const auto parsed_query =
        ccf::http::parse_query(ctx.rpc_ctx->get_request_query());
      return make_success(std::move(parsed_query));
    };
    make_endpoint(
      "/echo_parsed_query", HTTP_POST, json_adapter(echo_query_function))
      .install();

    auto get_caller_function = [](auto& ctx, nlohmann::json&&) {
      const auto& ident = ctx.template get_caller<UserCertAuthnIdentity>();
      return make_success(ident.user_id);
    };
    make_endpoint(
      "/get_caller",
      HTTP_POST,
      json_adapter(get_caller_function),
      {user_cert_auth_policy})
      .install();

    auto failable_function = [](auto& ctx, nlohmann::json&& params) {
      const auto it = params.find("error");
      if (it != params.end())
      {
        const ccf::http_status error_code = (*it)["code"];
        const std::string error_msg = (*it)["message"];

        return make_error((ccf::http_status)error_code, "Error", error_msg);
      }

      return make_success(true);
    };
    make_endpoint("/failable", HTTP_POST, json_adapter(failable_function))
      .install();
  }
};

class TestRestrictedVerbsFrontend : public BaseTestFrontend
{
public:
  TestRestrictedVerbsFrontend(ccf::kv::Store& tables) : BaseTestFrontend(tables)
  {
    open();

    auto get_only = [](auto& ctx) {
      ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
    };
    make_endpoint("/get_only", HTTP_GET, get_only).install();

    auto post_only = [](auto& ctx) {
      ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
    };
    make_endpoint("/post_only", HTTP_POST, post_only).install();

    auto put_or_delete = [](auto& ctx) {
      ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
    };
    make_endpoint("/put_or_delete", HTTP_PUT, put_or_delete).install();
    make_endpoint("/put_or_delete", HTTP_DELETE, put_or_delete).install();
  }
};

class TestExplicitCommitability : public BaseTestFrontend
{
public:
  ccf::kv::Map<size_t, size_t> values;

  TestExplicitCommitability(ccf::kv::Store& tables) :
    BaseTestFrontend(tables),
    values("test_values")
  {
    open();

    auto maybe_commit = [this](ccf::endpoints::EndpointContext& ctx) {
      const auto parsed =
        nlohmann::json::parse(ctx.rpc_ctx->get_request_body());

      const auto new_value = parsed["value"].get<size_t>();
      auto vs = ctx.tx.rw(values);
      vs->put(0, new_value);

      const auto apply_it = parsed.find("apply");
      if (apply_it != parsed.end())
      {
        const auto should_apply = apply_it->get<bool>();
        ctx.rpc_ctx->set_apply_writes(should_apply);
      }

      const auto status = parsed["status"].get<http_status>();
      ctx.rpc_ctx->set_response_status(status);
    };
    make_endpoint("/maybe_commit", HTTP_POST, maybe_commit).install();
  }
};

class TestAlternativeHandlerTypes : public BaseTestFrontend
{
public:
  TestAlternativeHandlerTypes(ccf::kv::Store& tables) : BaseTestFrontend(tables)
  {
    open();

    auto command = [](auto& ctx) {
      ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
    };
    endpoints
      .make_command_endpoint("/command", HTTP_POST, command, no_auth_required)
      .set_redirection_strategy(ccf::endpoints::RedirectionStrategy::None)
      .install();

    auto read_only = [](auto& ctx) {
      ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
    };
    endpoints
      .make_read_only_endpoint(
        "/read_only", HTTP_POST, read_only, no_auth_required)
      .install();
    endpoints
      .make_read_only_endpoint(
        "/read_only", HTTP_GET, read_only, no_auth_required)
      .install();
  }
};

class TestTemplatedPaths : public BaseTestFrontend
{
public:
  TestTemplatedPaths(ccf::kv::Store& tables) : BaseTestFrontend(tables)
  {
    open();

    auto endpoint = [](auto& ctx) {
      nlohmann::json response_body = ctx.rpc_ctx->get_request_path_params();
      ctx.rpc_ctx->set_response_body(response_body.dump(2));
      ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
    };
    make_endpoint("/{foo}/{bar}/{baz}", HTTP_POST, endpoint).install();
  }
};

class TestDecodedTemplatedPaths : public BaseTestFrontend
{
public:
  TestDecodedTemplatedPaths(ccf::kv::Store& tables) : BaseTestFrontend(tables)
  {
    open();

    auto endpoint = [](auto& ctx) {
      nlohmann::json response_body =
        ctx.rpc_ctx->get_decoded_request_path_params();
      ctx.rpc_ctx->set_response_body(response_body.dump(2));
      ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
    };
    make_endpoint("/{foo}/{bar}/{baz}", HTTP_POST, endpoint).install();
  }
};

class TestMemberFrontend : public MemberRpcFrontend
{
public:
  TestMemberFrontend(
    ccf::NetworkState& network, ccf::StubNodeContext& context) :
    MemberRpcFrontend(network, context)
  {
    open();

    auto empty_function = [](auto& ctx) {
      ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
    };
    member_endpoints
      .make_endpoint(
        "/empty_function", HTTP_POST, empty_function, {member_cert_auth_policy})
      .set_redirection_strategy(endpoints::RedirectionStrategy::ToPrimary)
      .install();
  }
};

class TestNoCertsFrontend : public RpcFrontend
{
  ccf::StubNodeContext context;
  ccf::endpoints::EndpointRegistry endpoints;

public:
  TestNoCertsFrontend(ccf::kv::Store& tables) :
    RpcFrontend(tables, endpoints, context),
    endpoints("test")
  {
    open();

    auto empty_function = [](auto& ctx) {
      ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
    };
    endpoints
      .make_endpoint(
        "/empty_function", HTTP_POST, empty_function, no_auth_required)
      .set_redirection_strategy(endpoints::RedirectionStrategy::ToPrimary)
      .install();
  }
};

auto create_simple_request(const std::string& method = "/empty_function")
{
  ::http::Request request(method);
  request.set_header(
    ccf::http::headers::CONTENT_TYPE,
    ccf::http::headervalues::contenttype::JSON);
  return request;
}

::http::SimpleResponseProcessor::Response parse_response(
  const vector<uint8_t>& v)
{
  ::http::SimpleResponseProcessor processor;
  ::http::ResponseParser parser(processor);

  parser.execute(v.data(), v.size());
  REQUIRE(processor.received.size() == 1);

  return processor.received.front();
}

nlohmann::json parse_response_body(const vector<uint8_t>& body)
{
  return nlohmann::json::parse(body);
}

// callers used throughout
auto user_caller = kp->self_sign("CN=name", valid_from, valid_to);
auto user_caller_der = ccf::crypto::make_verifier(user_caller)->cert_der();

auto member_caller_der = ccf::crypto::make_verifier(member_cert)->cert_der();

auto node_caller = kp->self_sign("CN=node", valid_from, valid_to);
auto node_caller_der = ccf::crypto::make_verifier(node_caller)->cert_der();

auto kp_other = ccf::crypto::make_ec_key_pair();
auto invalid_caller = kp_other->self_sign("CN=name", valid_from, valid_to);
auto invalid_caller_der =
  ccf::crypto::make_verifier(invalid_caller)->cert_der();

auto anonymous_caller_der = std::vector<uint8_t>();

auto user_session =
  make_shared<ccf::SessionContext>(ccf::InvalidSessionId, user_caller_der);
auto invalid_session =
  make_shared<ccf::SessionContext>(ccf::InvalidSessionId, invalid_caller_der);
auto member_session =
  make_shared<ccf::SessionContext>(ccf::InvalidSessionId, member_caller_der);
auto anonymous_session =
  make_shared<ccf::SessionContext>(ccf::InvalidSessionId, anonymous_caller_der);

static_assert(
  std::is_const_v<decltype(user_session->caller_cert)>,
  "Session caller certificates must remain immutable");

UserId user_id;

MemberId member_id;
MemberId invalid_member_id;

class TestNodeConfiguration : public NodeConfigurationStateInterface
{
private:
  CCFConfig config;
  const nlohmann::json node_data = nullptr;
  NodeConfigurationState state;

public:
  TestNodeConfiguration(
    std::optional<NodeInfoNetwork_v2::NetInterface::Redirections> redirections =
      NodeInfoNetwork_v2::NetInterface::Redirections{}) :
    state{config, node_data, {}, true}
  {
    NodeInfoNetwork_v2::NetInterface interface;
    interface.redirections = std::move(redirections);
    config.network.rpc_interfaces.emplace("test_interface", interface);
  }

  const NodeConfigurationState& get() override
  {
    return state;
  }
};

class BlockingUserEndpointRegistry : public UserEndpointRegistry
{
  std::latch& init_started;
  std::latch& continue_init;

public:
  std::atomic<size_t> init_count{0};
  std::atomic<size_t> tick_count{0};

  BlockingUserEndpointRegistry(
    ccf::AbstractNodeContext& context,
    std::latch& init_started_,
    std::latch& continue_init_) :
    UserEndpointRegistry(context),
    init_started(init_started_),
    continue_init(continue_init_)
  {}

  void init_handlers() override
  {
    ++init_count;
    init_started.count_down();
    continue_init.wait();
    UserEndpointRegistry::init_handlers();
  }

  void tick(std::chrono::milliseconds) override
  {
    ++tick_count;
  }
};

void publish_frontend_state(RpcHandler& frontend, NetworkState& network)
{
  const auto consensus = network.tables->get_consensus();
  const auto history = network.tables->get_history();
  frontend.set_consensus_and_history(consensus.get(), history.get());
}

void prepare_callers(NetworkState& network)
{
  // It is necessary to set a consensus before committing the first transaction,
  // so that the KV batching done before calling into replicate() stays in
  // order.
  auto backup_consensus =
    std::make_shared<ccf::kv::test::PrimaryStubConsensus>();
  network.tables->set_consensus(backup_consensus);

  auto tx = network.tables->create_tx();
  network.tables->set_encryptor(encryptor);

  init_network(network);

  InternalTablesAccess::create_service(
    tx, network.identity->cert, network.identity->pq_cert, ccf::TxID{2, 1});
  user_id = InternalTablesAccess::add_user(tx, {user_caller});
  member_id = InternalTablesAccess::add_member(tx, member_cert);
  invalid_member_id = InternalTablesAccess::add_member(tx, invalid_caller);
  CHECK(tx.commit() == ccf::kv::CommitResult::SUCCESS);
}

TEST_CASE("Redirection policies infer legacy forwarding")
{
  using namespace ccf::endpoints;
  for (const auto strategy :
       {RedirectionStrategy::None,
        RedirectionStrategy::ToPrimary,
        RedirectionStrategy::ToBackup})
  {
    const auto expected = strategy == RedirectionStrategy::ToPrimary ?
      ForwardingRequired::Always :
      ForwardingRequired::Never;
    Endpoint endpoint;
    endpoint.set_redirection_strategy(strategy);
    CHECK(endpoint.properties.redirection_strategy == strategy);
    CHECK(endpoint.properties.forwarding_required == expected);

    for (const auto legacy :
         {ForwardingRequired::Never,
          ForwardingRequired::Sometimes,
          ForwardingRequired::Always})
    {
      Endpoint explicit_endpoint;
      explicit_endpoint.set_forwarding_required(legacy);
      explicit_endpoint.set_redirection_strategy(strategy);
      CHECK(explicit_endpoint.properties.forwarding_required == legacy);
      CHECK(explicit_endpoint.properties.redirection_strategy == strategy);

      auto copied_endpoint = explicit_endpoint;
      copied_endpoint.set_redirection_strategy(RedirectionStrategy::None);
      CHECK(copied_endpoint.properties.forwarding_required == legacy);
    }
  }
}

TEST_CASE("Frontend opens atomically")
{
  NetworkState network;
  prepare_callers(network);
  ccf::StubNodeContext context;
  std::latch init_started(1);
  std::latch continue_init(1);
  BlockingUserEndpointRegistry registry(context, init_started, continue_init);
  RpcFrontend frontend(*network.tables, registry, context);

  REQUIRE_FALSE(frontend.is_open());

  std::thread opener([&frontend]() { frontend.open(); });
  init_started.wait();
  CHECK_FALSE(frontend.is_open());
  frontend.tick(std::chrono::milliseconds(1));
  CHECK(registry.tick_count.load() == 0);
  continue_init.count_down();
  opener.join();

  REQUIRE(frontend.is_open());
  frontend.tick(std::chrono::milliseconds(1));
  frontend.open();
  REQUIRE(registry.init_count.load() == 1);
  REQUIRE(registry.tick_count.load() == 1);
}

TEST_CASE("Frontend owns its periodic tick")
{
  using namespace std::chrono_literals;

  NetworkState network;
  prepare_callers(network);
  ccf::StubNodeContext context;
  std::latch init_started(1);
  std::latch continue_init(1);
  BlockingUserEndpointRegistry registry(context, init_started, continue_init);
  auto frontend =
    std::make_shared<RpcFrontend>(*network.tables, registry, context);
  ccf::tasks::JobBoard job_board;

  frontend->start_periodic_tick(job_board, 1ms);
  job_board.tick(1ms);
  auto tick = job_board.get_task();
  REQUIRE(tick != nullptr);
  tick->do_task();
  REQUIRE(registry.tick_count.load() == 0);

  std::thread opener([frontend]() { frontend->open(); });
  init_started.wait();
  continue_init.count_down();
  opener.join();

  job_board.tick(1ms);
  tick = job_board.get_task();
  REQUIRE(tick != nullptr);
  tick->do_task();
  REQUIRE(registry.tick_count.load() == 1);

  frontend.reset();
  job_board.tick(1ms);
  REQUIRE(job_board.get_task() == nullptr);
}

TEST_CASE("Frontend state publication is thread-safe")
{
  NetworkState network;
  prepare_callers(network);
  TestUserFrontend frontend(*network.tables);

  auto first_consensus =
    std::make_shared<ccf::kv::test::PrimaryStubConsensus>();
  auto second_consensus =
    std::make_shared<ccf::kv::test::BackupStubConsensus>();
  const auto history = network.tables->get_history();

  constexpr size_t iterations = 1'000;
  std::latch start(2);
  std::thread publisher([&]() {
    start.arrive_and_wait();
    for (size_t i = 0; i < iterations; ++i)
    {
      ccf::kv::Consensus* current_consensus = first_consensus.get();
      if (i % 2 != 0)
      {
        current_consensus = second_consensus.get();
      }
      frontend.set_consensus_and_history(current_consensus, history.get());
      std::this_thread::yield();
    }
  });

  auto request = create_simple_request("/tx");
  request.set_method(HTTP_GET);
  request.set_query_param("transaction_id", "1.1");
  const auto serialised_request = request.build_request();
  auto session = std::make_shared<ccf::SessionContext>(
    ccf::InvalidSessionId, anonymous_caller_der);

  bool all_requests_succeeded = true;
  start.arrive_and_wait();
  for (size_t i = 0; i < iterations; ++i)
  {
    auto rpc_ctx = ccf::make_rpc_context(session, serialised_request);
    frontend.process(rpc_ctx);
    all_requests_succeeded &= rpc_ctx->get_response_status() == HTTP_STATUS_OK;
    std::this_thread::yield();
  }

  publisher.join();
  REQUIRE(all_requests_succeeded);
}

TEST_CASE("Redirect resolution handles unpublished consensus")
{
  NetworkState network;
  prepare_callers(network);
  TestUserFrontend frontend(*network.tables);
  frontend.context.install_subsystem(std::make_shared<TestNodeConfiguration>());

  const auto request = create_simple_request("/empty_function_no_auth");
  const auto serialised_request = request.build_request();
  auto session = std::make_shared<ccf::SessionContext>(
    ccf::InvalidSessionId, anonymous_caller_der, "test_interface");
  auto rpc_ctx = ccf::make_rpc_context(session, serialised_request);

  frontend.process(rpc_ctx);

  REQUIRE(!rpc_ctx->response_is_pending);
  REQUIRE(rpc_ctx->get_response_status() == HTTP_STATUS_SERVICE_UNAVAILABLE);
}

TEST_CASE("Explicit redirections use default resolvers and overrides")
{
  NetworkState network;
  prepare_callers(network);
  BaseTestFrontend frontend(*network.tables);
  std::shared_ptr<TestNodeConfiguration> config;
  std::string primary_address = "primary.example.test:8000";
  std::string backup_address = "backup.example.test:8000";
  SUBCASE("Default resolvers")
  {
    config = std::make_shared<TestNodeConfiguration>(
      nlohmann::json::object()
        .get<NodeInfoNetwork_v2::NetInterface::Redirections>());
  }
  SUBCASE("NodeByRole resolvers without target")
  {
    // A resolver which does not name a role targets the role of the field it
    // configures, so to_backup must resolve to a backup, not the primary
    const nlohmann::json j = {
      {"to_primary", {{"kind", "NodeByRole"}}},
      {"to_backup", {{"kind", "NodeByRole"}}}};
    const auto redirections =
      j.get<NodeInfoNetwork_v2::NetInterface::Redirections>();
    REQUIRE(redirections.to_backup.target.is_null());
    config = std::make_shared<TestNodeConfiguration>(redirections);
  }
  SUBCASE("NodeByRole resolvers with empty target")
  {
    const nlohmann::json j = {
      {"to_primary",
       {{"kind", "NodeByRole"}, {"target", nlohmann::json::object()}}},
      {"to_backup",
       {{"kind", "NodeByRole"}, {"target", nlohmann::json::object()}}}};
    const auto redirections =
      j.get<NodeInfoNetwork_v2::NetInterface::Redirections>();
    REQUIRE(redirections.to_backup.target.is_object());
    REQUIRE(redirections.to_backup.target.empty());
    config = std::make_shared<TestNodeConfiguration>(redirections);
  }
  SUBCASE("Explicit resolver overrides")
  {
    NodeInfoNetwork_v2::NetInterface::Redirections redirections;
    redirections.to_primary = {
      RedirectionResolutionKind::StaticAddress,
      {{"address", "primary.override.test:9000"}}};
    redirections.to_backup = {
      RedirectionResolutionKind::StaticAddress,
      {{"address", "backup.override.test:9000"}}};
    config = std::make_shared<TestNodeConfiguration>(redirections);
    primary_address = "primary.override.test:9000";
    backup_address = "backup.override.test:9000";
  }
  REQUIRE(config != nullptr);
  frontend.context.install_subsystem(config);

  size_t executions = 0;
  const auto handler = [&executions](auto& ctx) {
    ++executions;
    ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
  };
  frontend.make_endpoint("/write", HTTP_POST, handler).install();
  frontend.registry
    .make_read_only_endpoint("/read", HTTP_GET, handler, no_auth_required)
    .install();
  frontend.registry
    .make_read_only_endpoint("/backup", HTTP_GET, handler, no_auth_required)
    .set_redirection_strategy(endpoints::RedirectionStrategy::ToBackup)
    .install();
  frontend.open();

  {
    auto tx = network.tables->create_tx();
    auto nodes = tx.rw(network.nodes);
    NodeInfo primary_info;
    primary_info.status = NodeStatus::TRUSTED;
    primary_info.encryption_pub_key = kp->public_key_pem();
    primary_info.rpc_interfaces["test_interface"].published_address =
      "primary.example.test:8000";
    nodes->put(ccf::kv::test::PrimaryNodeId, primary_info);
    NodeInfo backup_info = primary_info;
    backup_info.rpc_interfaces["test_interface"].published_address =
      "backup.example.test:8000";
    nodes->put(ccf::kv::test::FirstBackupNodeId, backup_info);
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }

  auto consensus = std::make_shared<ccf::kv::test::StubConsensus>();
  network.tables->set_consensus(consensus);
  publish_frontend_state(frontend, network);
  auto session = std::make_shared<SessionContext>(
    InvalidSessionId, anonymous_caller_der, "test_interface");
  const auto call = [&](const std::string& path, llhttp_method verb) {
    auto ctx = std::make_shared<::http::HttpRpcContext>(
      session,
      verb,
      "/app" + path,
      ccf::http::HeaderMap{},
      std::vector<uint8_t>{});
    ::http::extract_actor(*ctx);
    frontend.process(ctx);
    return parse_response(ctx->serialise_response());
  };

  consensus->state = ccf::kv::test::StubConsensus::Backup;
  auto response = call("/write?key=a%26b", HTTP_POST);
  INFO(std::string(response.body.begin(), response.body.end()));
  REQUIRE(response.status == HTTP_STATUS_TEMPORARY_REDIRECT);
  CHECK(
    response.headers.at(ccf::http::headers::LOCATION) ==
    "https://" + primary_address + "/app/write?key=a%26b");
  CHECK(executions == 0);
  CHECK(call("/read", HTTP_GET).status == HTTP_STATUS_OK);
  CHECK(call("/backup", HTTP_GET).status == HTTP_STATUS_OK);
  CHECK(executions == 2);

  consensus->state = ccf::kv::test::StubConsensus::Primary;
  CHECK(call("/write", HTTP_POST).status == HTTP_STATUS_OK);
  response = call("/backup", HTTP_GET);
  REQUIRE(response.status == HTTP_STATUS_TEMPORARY_REDIRECT);
  CHECK(
    response.headers.at(ccf::http::headers::LOCATION) ==
    "https://" + backup_address + "/app/backup");
  CHECK(executions == 3);
}

TEST_CASE("Endpoints with disabled operator features look like unknown paths")
{
  NetworkState network;
  prepare_callers(network);
  BaseTestFrontend frontend(*network.tables);
  frontend.context.install_subsystem(std::make_shared<TestNodeConfiguration>());
  frontend
    .make_endpoint(
      "/gated",
      HTTP_GET,
      [](auto& ctx) { ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK); })
    .require_operator_feature(ccf::endpoints::OperatorFeature::SnapshotRead)
    .install();
  frontend.open();

  auto session = std::make_shared<ccf::SessionContext>(
    ccf::InvalidSessionId, anonymous_caller_der, "test_interface");
  for (const std::string path : {"/gated", "/unknown"})
  {
    INFO(path);
    ::http::Request request(path, HTTP_GET);
    auto rpc_ctx = ccf::make_rpc_context(session, request.build_request());
    frontend.process(rpc_ctx);
    const auto response = parse_response(rpc_ctx->serialise_response());
    CHECK(response.status == HTTP_STATUS_NOT_FOUND);
    CHECK(
      nlohmann::json::parse(response.body)["error"] ==
      nlohmann::json{
        {"code", ccf::errors::ResourceNotFound},
        {"message", std::format("Unknown path: {}.", path)}});
  }
}

TEST_CASE("Backpressure sheds reads and writes but exempts node endpoints")
{
  struct BackpressureConsensus : public ccf::kv::test::StubConsensus
  {
    bool backpressure_required = false;

    bool should_apply_backpressure() override
    {
      return backpressure_required;
    }
  };

  NetworkState network;
  prepare_callers(network);
  auto consensus = std::make_shared<BackpressureConsensus>();
  network.tables->set_consensus(consensus);
  StubNodeContext context;
  UserEndpointRegistry user_registry(context);
  NodeEndpoints node_registry(network, context);
  endpoints::EndpointRegistry* registry = &user_registry;
  bool exempt = false;
  SUBCASE("Application endpoints") {}
  SUBCASE("Node endpoints")
  {
    registry = &node_registry;
    exempt = true;
  }

  size_t executed = 0;
  auto handler = [&](auto& ctx) {
    ++executed;
    ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
  };
  registry
    ->make_read_only_endpoint("/read", HTTP_GET, handler, no_auth_required)
    .set_redirection_strategy(endpoints::RedirectionStrategy::None)
    .install();
  registry->make_endpoint("/write", HTTP_POST, handler, no_auth_required)
    .set_redirection_strategy(endpoints::RedirectionStrategy::None)
    .install();
  RpcFrontend frontend(*network.tables, *registry, context);
  frontend.open();
  publish_frontend_state(frontend, network);

  for (auto role :
       {BackpressureConsensus::Primary,
        BackpressureConsensus::Backup,
        BackpressureConsensus::Candidate})
  {
    consensus->state = role;
    for (bool overloaded : {false, true, false})
    {
      consensus->backpressure_required = overloaded;
      for (const auto& [path, verb] :
           {std::pair{"/read", HTTP_GET}, std::pair{"/write", HTTP_POST}})
      {
        INFO(role, overloaded, path);
        const auto before = executed;
        ::http::Request request(path, verb);
        auto ctx =
          ccf::make_rpc_context(anonymous_session, request.build_request());
        frontend.process(ctx);
        REQUIRE_FALSE(ctx->response_is_pending);
        const auto response = parse_response(ctx->serialise_response());
        if (overloaded && !exempt)
        {
          CHECK(response.status == HTTP_STATUS_SERVICE_UNAVAILABLE);
          CHECK(
            nlohmann::json::parse(response.body)["error"]["code"] ==
            ccf::errors::TooManyPendingTransactions);
          CHECK(executed == before);
        }
        else
        {
          CHECK(response.status == HTTP_STATUS_OK);
          CHECK(executed == before + 1);
        }
      }
    }
  }
}

TEST_CASE("SignedReq to and from json")
{
  SignedReq sr;
  REQUIRE(sr.sig.empty());
  REQUIRE(sr.req.empty());

  nlohmann::json j = sr;

  sr = j;
  REQUIRE(sr.sig.empty());
  REQUIRE(sr.req.empty());
}

TEST_CASE("process with caller")
{
  CHECK(
    user_session->caller_cert_sha256 ==
    ccf::crypto::Sha256Hash(user_caller_der).hex_str());
  CHECK(anonymous_session->caller_cert.empty());

  NetworkState network;
  prepare_callers(network);
  TestUserFrontend frontend(*network.tables);

  SUBCASE("endpoint does not require valid caller")
  {
    const auto simple_call = create_simple_request("/empty_function_no_auth");
    const auto serialized_simple_call = simple_call.build_request();
    auto authenticated_rpc_ctx =
      ccf::make_rpc_context(user_session, serialized_simple_call);
    auto invalid_rpc_ctx =
      ccf::make_rpc_context(invalid_session, serialized_simple_call);
    auto anonymous_rpc_ctx =
      ccf::make_rpc_context(anonymous_session, serialized_simple_call);

    INFO("Valid authentication");
    {
      frontend.process(authenticated_rpc_ctx);
      const auto serialized_response =
        authenticated_rpc_ctx->serialise_response();
      auto response = parse_response(serialized_response);

      // Even though the RPC does not require authenticated caller, an
      // authenticated RPC succeeds
      REQUIRE(response.status == HTTP_STATUS_OK);
    }

    INFO("Invalid authentication");
    {
      frontend.process(invalid_rpc_ctx);
      const auto serialized_response = invalid_rpc_ctx->serialise_response();
      auto response = parse_response(serialized_response);
      REQUIRE(response.status == HTTP_STATUS_OK);
    }

    INFO("Anonymous caller");
    {
      frontend.process(anonymous_rpc_ctx);
      const auto serialized_response = anonymous_rpc_ctx->serialise_response();
      auto response = parse_response(serialized_response);
      REQUIRE(response.status == HTTP_STATUS_OK);
    }
  }

  SUBCASE("endpoint requires valid caller")
  {
    const auto simple_call = create_simple_request("/empty_function");
    const auto serialized_simple_call = simple_call.build_request();
    auto authenticated_rpc_ctx =
      ccf::make_rpc_context(user_session, serialized_simple_call);
    auto invalid_rpc_ctx =
      ccf::make_rpc_context(invalid_session, serialized_simple_call);
    auto anonymous_rpc_ctx =
      ccf::make_rpc_context(anonymous_session, serialized_simple_call);

    INFO("Valid authentication");
    {
      frontend.process(authenticated_rpc_ctx);
      const auto serialized_response =
        authenticated_rpc_ctx->serialise_response();
      auto response = parse_response(serialized_response);
      REQUIRE(response.status == HTTP_STATUS_OK);
    }

    INFO("Invalid authentication");
    {
      frontend.process(invalid_rpc_ctx);
      const auto serialized_response = invalid_rpc_ctx->serialise_response();
      auto response = parse_response(serialized_response);
      REQUIRE(response.status == HTTP_STATUS_UNAUTHORIZED);
      const std::string error_msg(response.body.begin(), response.body.end());
      CHECK(error_msg.contains("Could not find matching user certificate"));
    }

    INFO("Anonymous caller");
    {
      frontend.process(anonymous_rpc_ctx);
      const auto serialized_response = anonymous_rpc_ctx->serialise_response();
      auto response = parse_response(serialized_response);
      REQUIRE(response.status == HTTP_STATUS_UNAUTHORIZED);
      const std::string error_msg(response.body.begin(), response.body.end());
      CHECK(error_msg.contains("No caller user certificate"));
    }
  }
}

TEST_CASE("DID COSE authentication needs no certificate")
{
  using namespace tav::cbor;
  using tav::cbor::make_signed;
  for (const auto member : {false, true})
  {
    CAPTURE(member);
    ccf::kv::Store store;
    auto tx = store.create_tx();
    const auto key =
      ccf::crypto::make_ec_key_pair(ccf::crypto::CurveID::SECP384R1);
    const auto did =
      ccf::crypto::did_key_from_public_key_der(key->public_key_der());
    if (member)
    {
      NewMember enrollment;
      enrollment.did_key = did;
      REQUIRE(InternalTablesAccess::add_member(tx, enrollment) == did);
      REQUIRE_FALSE(tx.ro<MemberCerts>(Tables::MEMBER_CERTS)->has(did));
    }
    else
    {
      tx.rw<UserPublicKeys>(Tables::USER_PUBLIC_KEYS)
        ->put(did, key->public_key_der());
    }

    const std::vector<uint8_t> payload = {'t', 'e', 's', 't'};
    const std::vector<uint8_t> kid(did.begin(), did.end());
    std::vector<std::pair<Value, Value>> headers;
    headers.emplace_back(
      make_signed(ccf::cose::header::iana::ALG), make_signed(-35));
    headers.emplace_back(
      make_signed(ccf::cose::header::iana::KID), make_bytes(kid));
    headers.emplace_back(make_string("ccf.gov.msg.created_at"), make_signed(1));
    const auto phdr = make_map(std::move(headers)).det_serialize();
    const auto tbs = ccf::cose::make_cose_sign1_tbs(phdr, payload);
    const auto signature =
      ccf::crypto::ecdsa_sig_der_to_p1363(key->sign(tbs), key->get_curve_id());
    const auto envelope =
      ccf::cose::make_cose_sign1_envelope(phdr, payload, signature, false);
    auto request = create_simple_request();
    request.set_header(
      ccf::http::headers::CONTENT_TYPE,
      ccf::http::headervalues::contenttype::COSE);
    request.set_body(&envelope);
    auto ctx =
      ccf::make_rpc_context(anonymous_session, request.build_request());
    std::unique_ptr<AuthnPolicy> policy;
    if (member)
    {
      policy = std::make_unique<MemberCOSESign1AuthnPolicy>();
    }
    else
    {
      policy = std::make_unique<UserCOSESign1AuthnPolicy>();
    }
    std::string error;
    auto caller = policy->authenticate(tx, ctx, error);
    REQUIRE(caller != nullptr);
    if (member)
    {
      const auto* identity =
        dynamic_cast<MemberCOSESign1AuthnIdentity*>(caller.get());
      REQUIRE(identity != nullptr);
      CHECK(identity->member_id == did);
      CHECK(identity->member_cert.empty());
      ActiveMemberCOSESign1AuthnPolicy active_policy;
      CHECK(active_policy.authenticate(tx, ctx, error) == nullptr);
      CHECK(error == "Signer is not an ACTIVE member");
    }
    else
    {
      const auto* identity =
        dynamic_cast<UserCOSESign1AuthnIdentity*>(caller.get());
      REQUIRE(identity != nullptr);
      CHECK(identity->user_id == did);
      CHECK(identity->user_cert.empty());
    }

    auto corrupted = envelope;
    corrupted.back() ^= 1;
    request.set_body(&corrupted);
    auto corrupt_ctx =
      ccf::make_rpc_context(anonymous_session, request.build_request());
    CHECK(policy->authenticate(tx, corrupt_ctx, error) == nullptr);
    CHECK(error == "Failed to validate COSE Sign1");

    const auto wrong_key = ccf::crypto::make_ec_key_pair()->public_key_der();
    if (member)
    {
      tx.rw<MemberPublicKeys>(Tables::MEMBER_PUBLIC_KEYS)->put(did, wrong_key);
    }
    else
    {
      tx.rw<UserPublicKeys>(Tables::USER_PUBLIC_KEYS)->put(did, wrong_key);
    }
    CHECK(policy->authenticate(tx, ctx, error) == nullptr);
    CHECK(error == "Enrolled did:key does not match its public key");

    if (member)
    {
      tx.rw<MemberPublicKeys>(Tables::MEMBER_PUBLIC_KEYS)->remove(did);
    }
    else
    {
      tx.rw<UserPublicKeys>(Tables::USER_PUBLIC_KEYS)->remove(did);
    }
    CHECK(policy->authenticate(tx, ctx, error) == nullptr);
    CHECK(
      error ==
      (member ? "Signer is not a known member" : "Signer is not a known user"));
  }
}

TEST_CASE("No certs table")
{
  NetworkState network;
  prepare_callers(network);
  TestNoCertsFrontend frontend(*network.tables);
  auto simple_call = create_simple_request();
  std::vector<uint8_t> serialized_call = simple_call.build_request();

  INFO("Authenticated caller");
  {
    auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_call);
    frontend.process(rpc_ctx);
    const auto serialized_response = rpc_ctx->serialise_response();
    auto response = parse_response(serialized_response);
    CHECK(response.status == HTTP_STATUS_OK);
  }

  INFO("Anonymous caller");
  {
    auto rpc_ctx = ccf::make_rpc_context(anonymous_session, serialized_call);
    frontend.process(rpc_ctx);
    const auto serialized_response = rpc_ctx->serialise_response();
    auto response = parse_response(serialized_response);
    CHECK(response.status == HTTP_STATUS_OK);
  }
}

TEST_CASE("Member caller")
{
  NetworkState network;
  prepare_callers(network);

  StubNodeContext context;

  auto simple_call = create_simple_request();
  std::vector<uint8_t> serialized_call = simple_call.build_request();
  TestMemberFrontend frontend(network, context);

  SUBCASE("valid caller")
  {
    auto member_rpc_ctx =
      ccf::make_rpc_context(member_session, serialized_call);
    frontend.process(member_rpc_ctx);
    const auto serialized_response = member_rpc_ctx->serialise_response();
    auto response = parse_response(serialized_response);
    CHECK(response.status == HTTP_STATUS_OK);
  }

  SUBCASE("invalid caller")
  {
    auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_call);
    frontend.process(rpc_ctx);
    const auto serialized_response = rpc_ctx->serialise_response();
    auto response = parse_response(serialized_response);
    CHECK(response.status == HTTP_STATUS_UNAUTHORIZED);
  }
}

TEST_CASE(
  "DID certificate authentication binds authorization to an enrolled key")
{
  NetworkState network;
  prepare_callers(network);
  TestJsonWrappedEndpointFunction frontend(*network.tables);
  const auto key = ccf::crypto::make_ec_key_pair();
  const auto cert = key->self_sign("CN=original", valid_from, valid_to);
  const auto replacement =
    key->self_sign("CN=replacement", valid_from, valid_to);
  const auto did =
    ccf::crypto::did_key_from_public_key_der(key->public_key_der());
  auto tx = network.tables->create_tx();
  tx.rw<UserPublicKeys>(Tables::USER_PUBLIC_KEYS)
    ->put(did, key->public_key_der());
  NewMember member;
  member.did_key = did;
  InternalTablesAccess::add_member(tx, member);
  REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);

  const auto session = make_shared<ccf::SessionContext>(
    ccf::InvalidSessionId, ccf::crypto::make_verifier(replacement)->cert_der());
  const auto request = create_simple_request("/get_caller").build_request();
  const auto call = [&]() {
    auto ctx = ccf::make_rpc_context(session, request);
    frontend.process(ctx);
    return parse_response(ctx->serialise_response());
  };

  auto response = call();
  REQUIRE(response.status == HTTP_STATUS_OK);
  CHECK(parse_response_body(response.body).get<std::string>() == did);

  SUBCASE("Removal revokes an existing TLS session")
  {
    auto removal = network.tables->create_tx();
    removal.rw<UserPublicKeys>(Tables::USER_PUBLIC_KEYS)->remove(did);
    REQUIRE(removal.commit() == ccf::kv::CommitResult::SUCCESS);
    CHECK(call().status == HTTP_STATUS_UNAUTHORIZED);
  }
  SUBCASE("DID authorization is independent of transport certificate validity")
  {
    const auto expired =
      key->self_sign("CN=expired", "20200101000000Z", "20201231235959Z");
    auto ctx = ccf::make_rpc_context(
      make_shared<ccf::SessionContext>(
        ccf::InvalidSessionId, ccf::crypto::make_verifier(expired)->cert_der()),
      request);
    frontend.process(ctx);
    CHECK(parse_response(ctx->serialise_response()).status == HTTP_STATUS_OK);
  }
  SUBCASE("Member authentication accepts a replacement certificate")
  {
    MemberCertAuthnPolicy policy;
    std::string error_reason;
    auto read = network.tables->create_read_only_tx();
    auto ctx = ccf::make_rpc_context(session, request);
    auto identity = policy.authenticate(read, ctx, error_reason);
    const auto* authenticated =
      dynamic_cast<MemberCertAuthnIdentity*>(identity.get());
    REQUIRE(authenticated != nullptr);
    CHECK(authenticated->member_id.value() == did);
    CHECK(error_reason.empty());
  }
}

TEST_CASE("JsonWrappedEndpointFunction")
{
  NetworkState network;
  prepare_callers(network);
  TestJsonWrappedEndpointFunction frontend(*network.tables);
  {
    {
      INFO("Calling echo, with params in body");
      auto echo_call = create_simple_request("/echo");
      const nlohmann::json j_body = {
        {"data", {"nested", "Some string"}}, {"other", "Another string"}};
      const auto serialized_body = j_body.dump();
      echo_call.set_body(serialized_body);
      const auto serialized_call = echo_call.build_request();

      auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_call);
      frontend.process(rpc_ctx);
      auto response = parse_response(rpc_ctx->serialise_response());
      CHECK(response.status == HTTP_STATUS_OK);

      const auto response_body = parse_response_body(response.body);
      CHECK(response_body == j_body);
    }

    {
      INFO("Calling echo_query, with params in query");
      auto echo_call = create_simple_request("/echo_parsed_query");
      const std::map<std::string, std::string> query_params = {
        {"foo", "helloworld"},
        {"bar", "1"},
        {"fooz", "\"2\""},
        {"baz", "\"awkward\"\"escapes"}};
      for (const auto& [k, v] : query_params)
      {
        echo_call.set_query_param(k, v);
      }

      const auto serialized_call = echo_call.build_request();

      auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_call);
      frontend.process(rpc_ctx);
      auto response = parse_response(rpc_ctx->serialise_response());
      CHECK(response.status == HTTP_STATUS_OK);

      const auto response_body = parse_response_body(response.body);
      const auto response_map = response_body.get<decltype(query_params)>();
      CHECK(response_map == query_params);
    }

    {
      INFO("Calling get_caller");
      const auto get_caller = create_simple_request("/get_caller");
      const auto serialized_call = get_caller.build_request();

      auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_call);
      frontend.process(rpc_ctx);
      auto response = parse_response(rpc_ctx->serialise_response());
      CHECK(response.status == HTTP_STATUS_OK);

      const UserId response_body = parse_response_body(response.body);
      CHECK(response_body == user_id);
    }
  }

  {
    INFO("Calling failable, without failing");
    auto dont_fail = create_simple_request("/failable");
    const auto serialized_call = dont_fail.build_request();

    auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_call);
    frontend.process(rpc_ctx);
    auto response = parse_response(rpc_ctx->serialise_response());
    CHECK(response.status == HTTP_STATUS_OK);
  }

  {
    for (const auto err : {
           HTTP_STATUS_INTERNAL_SERVER_ERROR,
           HTTP_STATUS_BAD_REQUEST,
           (ccf::http_status)418 // Teapot
         })
    {
      INFO("Calling failable, with error");
      const auto msg =
        std::format("An error message about {}", std::to_underlying(err));
      auto fail = create_simple_request("/failable");
      const nlohmann::json j_body = {
        {"error", {{"code", err}, {"message", msg}}}};
      const auto serialized_body = j_body.dump();
      fail.set_body(serialized_body);
      const auto serialized_call = fail.build_request();

      auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_call);
      frontend.process(rpc_ctx);
      auto response = parse_response(rpc_ctx->serialise_response());
      CHECK(response.status == err);
      CHECK(
        response.headers[ccf::http::headers::CONTENT_TYPE] ==
        ccf::http::headervalues::contenttype::JSON);
      const std::string body_s(response.body.begin(), response.body.end());
      auto body_j = nlohmann::json::parse(body_s);
      CHECK(body_j["error"]["message"] == msg);
    }
  }
}

TEST_CASE("Restricted verbs")
{
  NetworkState network;
  prepare_callers(network);
  TestRestrictedVerbsFrontend frontend(*network.tables);

  for (auto verb = HTTP_DELETE; verb <= HTTP_SOURCE;
       verb = (llhttp_method)(size_t(verb) + 1))
  {
    INFO(llhttp_method_name(verb));

    const auto other_verb_status = verb == HTTP_OPTIONS ?
      HTTP_STATUS_NO_CONTENT :
      HTTP_STATUS_METHOD_NOT_ALLOWED;

    {
      ::http::Request get("get_only", verb);
      const auto serialized_get = get.build_request();
      auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_get);
      frontend.process(rpc_ctx);
      const auto serialized_response = rpc_ctx->serialise_response();
      const auto response = parse_response(serialized_response);
      if (verb == HTTP_GET)
      {
        CHECK(response.status == HTTP_STATUS_OK);
      }
      else
      {
        CHECK(response.status == other_verb_status);
        const auto it = response.headers.find(ccf::http::headers::ALLOW);
        REQUIRE(it != response.headers.end());
        const auto v = it->second;
        CHECK(v.contains(llhttp_method_name(HTTP_GET)));
      }
    }

    {
      ::http::Request post("post_only", verb);
      const auto serialized_post = post.build_request();
      auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_post);
      frontend.process(rpc_ctx);
      const auto serialized_response = rpc_ctx->serialise_response();
      const auto response = parse_response(serialized_response);
      if (verb == HTTP_POST)
      {
        CHECK(response.status == HTTP_STATUS_OK);
      }
      else
      {
        CHECK(response.status == other_verb_status);
        const auto it = response.headers.find(ccf::http::headers::ALLOW);
        REQUIRE(it != response.headers.end());
        const auto v = it->second;
        CHECK(v.contains(llhttp_method_name(HTTP_POST)));
      }
    }

    {
      ::http::Request put_or_delete("put_or_delete", verb);
      const auto serialized_put_or_delete = put_or_delete.build_request();
      auto rpc_ctx =
        ccf::make_rpc_context(user_session, serialized_put_or_delete);
      frontend.process(rpc_ctx);
      const auto serialized_response = rpc_ctx->serialise_response();
      const auto response = parse_response(serialized_response);
      if (verb == HTTP_PUT || verb == HTTP_DELETE)
      {
        CHECK(response.status == HTTP_STATUS_OK);
      }
      else
      {
        CHECK(response.status == other_verb_status);
        const auto it = response.headers.find(ccf::http::headers::ALLOW);
        REQUIRE(it != response.headers.end());
        const auto v = it->second;
        CHECK(v.contains(llhttp_method_name(HTTP_PUT)));
        CHECK(v.contains(llhttp_method_name(HTTP_DELETE)));
        if (verb != HTTP_OPTIONS)
        {
          CHECK(!v.contains(llhttp_method_name(verb)));
        }
      }
    }
  }
}

TEST_CASE("Explicit commitability")
{
  NetworkState network;
  prepare_callers(network);
  TestExplicitCommitability frontend(*network.tables);

#define XX(num, name, string) HTTP_STATUS_##name,
  std::vector<http_status> all_statuses = {HTTP_STATUS_MAP(XX)};
#undef XX

  size_t next_value = 0;

  auto get_value = [&]() {
    auto tx = network.tables->create_tx();
    auto values = tx.rw(frontend.values);
    auto actual_v = values->get(0).value();
    return actual_v;
  };

  // Set initial value
  {
    auto tx = network.tables->create_tx();
    tx.rw(frontend.values)->put(0, next_value);
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }

  for (const auto status : all_statuses)
  {
    INFO(ccf::http_status_str(status));

    {
      INFO("Without override...");
      const auto new_value = ++next_value;

      ::http::Request request("maybe_commit", HTTP_POST);

      const nlohmann::json request_body = {
        {"value", new_value}, {"status", status}};
      const auto serialized_body = request_body.dump();
      request.set_body(serialized_body);

      const auto serialized_request = request.build_request();
      auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_request);
      frontend.process(rpc_ctx);
      const auto serialized_response = rpc_ctx->serialise_response();
      const auto response = parse_response(serialized_response);

      CHECK(response.status == status);

      const auto applied_value = get_value();

      if (status >= 200 && status < 300)
      {
        INFO("...2xx statuses are applied");
        CHECK(applied_value == new_value);
      }
      else
      {
        INFO("...error statuses are reverted");
        CHECK(applied_value != new_value);
      }
    }

    {
      INFO("With override...");

      for (bool apply : {false, true})
      {
        const auto new_value = ++next_value;

        ::http::Request request("maybe_commit", HTTP_POST);

        const nlohmann::json request_body = {
          {"value", new_value}, {"apply", apply}, {"status", status}};
        const auto serialized_body = request_body.dump();
        request.set_body(serialized_body);

        const auto serialized_request = request.build_request();
        auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_request);
        frontend.process(rpc_ctx);
        const auto serialized_response = rpc_ctx->serialise_response();
        const auto response = parse_response(serialized_response);

        CHECK(response.status == status);

        const auto applied_value = get_value();

        if (apply)
        {
          INFO("...a request can be applied regardless of status");
          CHECK(applied_value == new_value);
        }
        else
        {
          INFO("...a request can be reverted regardless of status");
          CHECK(applied_value != new_value);
        }
      }
    }
  }
}

TEST_CASE("Alternative endpoints")
{
  NetworkState network;
  prepare_callers(network);
  TestAlternativeHandlerTypes frontend(*network.tables);

  {
    auto command = create_simple_request("/command");
    const auto serialized_command = command.build_request();

    auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_command);
    frontend.process(rpc_ctx);
    auto response = parse_response(rpc_ctx->serialise_response());
    CHECK(response.status == HTTP_STATUS_OK);
  }

  for (auto verb : {HTTP_GET, HTTP_POST})
  {
    ::http::Request read_only("read_only", verb);
    const auto serialized_read_only = read_only.build_request();

    auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_read_only);
    frontend.process(rpc_ctx);
    auto response = parse_response(rpc_ctx->serialise_response());
    CHECK(response.status == HTTP_STATUS_OK);
  }
}

TEST_CASE("KV readiness gate")
{
  NetworkState network;
  prepare_callers(network);
  TestAlternativeHandlerTypes frontend(*network.tables);

  const auto call = [&frontend](const std::string& path, llhttp_method verb) {
    ::http::Request request(path, verb);
    auto rpc_ctx = ccf::make_rpc_context(user_session, request.build_request());
    frontend.process(rpc_ctx);
    return parse_response(rpc_ctx->serialise_response());
  };

  for (const auto readiness :
       {ccf::kv::StoreReadiness::Unavailable,
        ccf::kv::StoreReadiness::InstallingSnapshot,
        ccf::kv::StoreReadiness::Failed})
  {
    network.tables->set_readiness(readiness);

    INFO("Transactionless commands remain available");
    CHECK(call("/command", HTTP_POST).status == HTTP_STATUS_OK);

    INFO("KV-backed endpoints are unavailable");
    const auto response = call("/read_only", HTTP_GET);
    CHECK(response.status == HTTP_STATUS_SERVICE_UNAVAILABLE);
    CHECK(
      nlohmann::json::parse(response.body)["error"]["code"] ==
      ccf::errors::FrontendNotOpen);
  }

  network.tables->set_readiness(ccf::kv::StoreReadiness::Ready);

  INFO("KV-backed dispatch resumes when the Store is ready");
  CHECK(call("/read_only", HTTP_GET).status == HTTP_STATUS_OK);
}

TEST_CASE("Command errors are handled consistently with and without KV")
{
  struct RecordingRegistry : public UserEndpointRegistry
  {
    using UserEndpointRegistry::UserEndpointRegistry;
    std::vector<ccf::endpoints::RequestCompletedEvent> completed;

    void handle_event_request_completed(
      const ccf::endpoints::RequestCompletedEvent& event) override
    {
      completed.push_back(event);
    }
  };

  std::function<void()> fail;
  auto expected_status = HTTP_STATUS_BAD_REQUEST;
  std::string expected_code = ccf::errors::InvalidInput;
  std::string expected_message;

  SUBCASE("Map access denied")
  {
    fail = []() { throw ccf::kv::MapAccessDenied("Command access denied"); };
    expected_status = HTTP_STATUS_INTERNAL_SERVER_ERROR;
    expected_code = ccf::errors::InternalError;
    expected_message = "Command access denied";
  }
  SUBCASE("RPC exception")
  {
    fail = []() {
      throw ccf::RpcException(
        HTTP_STATUS_CONFLICT, "TestError", "Command rejected");
    };
    expected_status = HTTP_STATUS_CONFLICT;
    expected_code = "TestError";
    expected_message = "Command rejected";
  }
  SUBCASE("CCF JSON exception")
  {
    fail = []() { throw ccf::JsonParseError("Invalid command"); };
    expected_message = "At #/: Invalid command";
  }
  SUBCASE("JSON library exception")
  {
    fail = []() { (void)nlohmann::json::parse("{"); };
    expected_message = "[json.exception.parse_error.";
  }
  SUBCASE("Standard exception")
  {
    fail = []() { throw std::runtime_error("Command failed"); };
    expected_status = HTTP_STATUS_INTERNAL_SERVER_ERROR;
    expected_code = ccf::errors::InternalError;
    expected_message = "Command failed";
  }

  NetworkState network;
  prepare_callers(network);
  ccf::StubNodeContext context;
  RecordingRegistry registry(context);
  RpcFrontend frontend(*network.tables, registry, context);
  frontend.open();

  size_t executions = 0;
  registry
    .make_command_endpoint(
      "/fail",
      HTTP_POST,
      [&](auto& ctx) {
        ++executions;
        ctx.rpc_ctx->set_response_header("test-before-error", "true");
        fail();
      },
      no_auth_required)
    .set_redirection_strategy(ccf::endpoints::RedirectionStrategy::None)
    .install();

  for (const auto readiness :
       {ccf::kv::StoreReadiness::Ready,
        ccf::kv::StoreReadiness::Unavailable,
        ccf::kv::StoreReadiness::InstallingSnapshot,
        ccf::kv::StoreReadiness::Failed})
  {
    network.tables->set_readiness(readiness);
    auto rpc_ctx = ccf::make_rpc_context(
      user_session, create_simple_request("/fail").build_request());
    frontend.process(rpc_ctx);
    const auto response = parse_response(rpc_ctx->serialise_response());
    CHECK(response.status == expected_status);
    CHECK_FALSE(response.headers.contains("test-before-error"));
    const auto error = nlohmann::json::parse(response.body)["error"];
    INFO(error.dump());
    CHECK(error["code"] == expected_code);
    CHECK(error["message"].get<std::string>().starts_with(expected_message));
    REQUIRE(registry.completed.size() == executions);
    CHECK(registry.completed.back().status == expected_status);
    CHECK(registry.completed.back().attempts == 1);
  }
}

TEST_CASE("Templated paths")
{
  NetworkState network;
  prepare_callers(network);
  TestTemplatedPaths frontend(*network.tables);

  {
    auto request = create_simple_request("/fin%3A/fang/foom");
    const auto serialized_request = request.build_request();

    auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_request);
    frontend.process(rpc_ctx);
    auto response = parse_response(rpc_ctx->serialise_response());
    CHECK(response.status == HTTP_STATUS_OK);

    std::map<std::string, std::string> expected_mapping;
    expected_mapping["foo"] = "fin%3A";
    expected_mapping["bar"] = "fang";
    expected_mapping["baz"] = "foom";

    const auto response_json = nlohmann::json::parse(response.body);
    const auto actual_mapping = response_json.get<decltype(expected_mapping)>();

    CHECK(expected_mapping == actual_mapping);
  }

  {
    auto request = create_simple_request("/users/1/address");
    const auto serialized_request = request.build_request();

    auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_request);
    frontend.process(rpc_ctx);
    auto response = parse_response(rpc_ctx->serialise_response());
    CHECK(response.status == HTTP_STATUS_OK);

    std::map<std::string, std::string> expected_mapping;
    expected_mapping["foo"] = "users";
    expected_mapping["bar"] = "1";
    expected_mapping["baz"] = "address";

    const auto response_json = nlohmann::json::parse(response.body);
    const auto actual_mapping = response_json.get<decltype(expected_mapping)>();

    CHECK(expected_mapping == actual_mapping);
  }
}

TEST_CASE("Decoded Templated paths")
{
  NetworkState network;
  prepare_callers(network);
  TestDecodedTemplatedPaths frontend(*network.tables);

  {
    auto request = create_simple_request("/fin%3A/fang%2F/foom");
    const auto serialized_request = request.build_request();

    auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_request);
    frontend.process(rpc_ctx);
    auto response = parse_response(rpc_ctx->serialise_response());
    CHECK(response.status == HTTP_STATUS_OK);

    std::map<std::string, std::string> expected_mapping;
    expected_mapping["foo"] = "fin:";
    expected_mapping["bar"] = "fang/";
    expected_mapping["baz"] = "foom";

    const auto response_json = nlohmann::json::parse(response.body);
    const auto actual_mapping = response_json.get<decltype(expected_mapping)>();

    CHECK(expected_mapping == actual_mapping);
  }
}

TEST_CASE("Forwarding timeout" * doctest::test_suite("forwarding"))
{
  struct RecordingResponder : public ccf::AbstractRPCResponder
  {
    int64_t session_id = ccf::InvalidSessionId;
    bool terminate_session = true;
    std::vector<uint8_t> response;

    bool reply_async(
      int64_t id,
      bool terminate_after_reply,
      std::vector<uint8_t>&& data) override
    {
      session_id = id;
      terminate_session = terminate_after_reply;
      response = std::move(data);
      return true;
    }
  };

  auto responder = std::make_shared<RecordingResponder>();
  auto channel = std::make_shared<ChannelStubProxy>();
  Forwarder<ChannelStubProxy> forwarder(responder, channel, {});
  constexpr size_t session_id = 42;
  const NodeId primary_id{"primary"};
  const std::chrono::milliseconds timeout(50);
  auto session =
    std::make_shared<ccf::SessionContext>(session_id, std::vector<uint8_t>{});
  session->active_view = 1;
  auto ctx =
    ccf::make_rpc_context(session, create_simple_request().build_request());

  REQUIRE(forwarder.forward_command(ctx, primary_id, {}, timeout));
  REQUIRE(channel->size() == 1);
  CHECK(responder->response.empty());

  ccf::tasks::tick(timeout - std::chrono::milliseconds(1));
  CHECK(ccf::tasks::get_main_job_board().get_task() == nullptr);
  CHECK(responder->response.empty());

  ccf::tasks::tick(std::chrono::milliseconds(1));
  auto task = ccf::tasks::get_main_job_board().get_task();
  REQUIRE(task != nullptr);
  task->do_task();

  CHECK(responder->session_id == session_id);
  CHECK_FALSE(responder->terminate_session);
  const auto response = parse_response(responder->response);
  CHECK(response.status == HTTP_STATUS_GATEWAY_TIMEOUT);
  REQUIRE(
    response.headers.at(ccf::http::headers::CONTENT_TYPE) ==
    ccf::http::headervalues::contenttype::JSON);
  const auto body = nlohmann::json::parse(response.body);
  CHECK(body["error"]["code"] == "ForwardingTimeout");
  CHECK(
    body["error"]["message"] ==
    "Request was forwarded to node n[primary], but no response was received "
    "after 50ms");
}

TEST_CASE(
  "Dropped forwarded response after N2N hard message limit preserves "
  "forwarding timeout" *
  doctest::test_suite("forwarding"))
{
  struct RecordingResponder : public ccf::AbstractRPCResponder
  {
    int64_t session_id = ccf::InvalidSessionId;
    bool terminate_session = true;
    std::vector<uint8_t> response;
    size_t reply_count = 0;

    bool reply_async(
      int64_t id,
      bool terminate_after_reply,
      std::vector<uint8_t>&& data) override
    {
      session_id = id;
      terminate_session = terminate_after_reply;
      response = std::move(data);
      ++reply_count;
      return true;
    }
  };

  struct QueuedNodeTransport : public ccf::AbstractNodeTransport
  {
    struct Packet
    {
      ccf::NodeId to;
      ccf::NodeMsgType type;
      ccf::NodeId from;
      std::vector<uint8_t> payload;
    };

    std::deque<Packet> outbound;

    void associate_node_address(
      const ccf::NodeId&, const std::string&, const std::string&) override
    {}

    void send(
      const ccf::NodeId& to,
      ccf::NodeMsgType type,
      const ccf::NodeId& from,
      std::vector<uint8_t>&& payload) override
    {
      outbound.push_back({to, type, from, std::move(payload)});
    }

    void close(const ccf::NodeId&) override {}

    void set_inbound_handler(std::shared_ptr<ccf::NodeInboundHandler>) override
    {}

    Packet pop_front()
    {
      REQUIRE_FALSE(outbound.empty());
      auto pkt = std::move(outbound.front());
      outbound.pop_front();
      return pkt;
    }
  };

  struct CapturingLogger : public ccf::logger::AbstractLogger
  {
    std::shared_ptr<std::vector<std::string>> lines;

    explicit CapturingLogger(std::shared_ptr<std::vector<std::string>> dst) :
      lines(std::move(dst))
    {}

    void write(const ccf::logger::LogLine& ll) override
    {
      lines->push_back(std::format(
        "{}:{} [{}] {}",
        ll.file_name,
        ll.line_number,
        ccf::logger::to_string(ll.log_level),
        ll.msg));
    }
  };

  struct ScopedLogCapture
  {
    std::shared_ptr<std::vector<std::string>> lines =
      std::make_shared<std::vector<std::string>>();

    ScopedLogCapture()
    {
      ccf::logger::config::loggers().emplace_back(
        std::make_unique<CapturingLogger>(lines));
    }

    ~ScopedLogCapture()
    {
      ccf::logger::config::loggers().pop_back();
    }

    bool contains(std::string_view needle) const
    {
      for (const auto& line : *lines)
      {
        if (line.find(needle) != std::string::npos)
        {
          return true;
        }
      }
      return false;
    }
  };

  ScopedLogCapture logs;

  NetworkState network;
  prepare_callers(network);

  // nid1 > nid0 gives nid1 channel-initiation priority, matching the failing
  // CI run (dc6b... > 3865...).
  const NodeId nid0{"3865"};
  const NodeId nid1{"dc6b"};

  auto kp0 = ccf::crypto::make_ec_key_pair();
  auto cert0 = ccf::crypto::create_endorsed_cert(
    kp0->create_csr("CN=Node0"),
    valid_from,
    valid_to,
    network.identity->priv_key,
    network.identity->cert);

  auto kp1 = ccf::crypto::make_ec_key_pair();
  auto cert1 = ccf::crypto::create_endorsed_cert(
    kp1->create_csr("CN=Node1"),
    valid_from,
    valid_to,
    network.identity->priv_key,
    network.identity->cert);

  auto transport0 = std::make_shared<QueuedNodeTransport>();
  auto transport1 = std::make_shared<QueuedNodeTransport>();
  auto n2n_0 = std::make_shared<ccf::NodeToNodeChannelManager>(transport0);
  auto n2n_1 = std::make_shared<ccf::NodeToNodeChannelManager>(transport1);

  constexpr size_t message_limit = 40;
  n2n_0->initialize(nid0, network.identity->cert, kp0, cert0);
  n2n_0->set_message_limit(message_limit);
  n2n_1->initialize(nid1, network.identity->cert, kp1, cert1);
  n2n_1->set_message_limit(message_limit);

  // Configure Node 0 as an old primary that steps down before processing its
  // queued forwarded command, returning 503 RequestAlreadyForwarded.
  auto consensus0 = std::make_shared<ccf::kv::test::BackupStubConsensus>();
  consensus0->current_view = 3;
  network.tables->set_consensus(consensus0);

  auto frontend0 = std::make_shared<BaseTestFrontend>(*network.tables);
  frontend0
    ->make_endpoint(
      "/records/daisy",
      HTTP_PUT,
      [](auto& ctx) {
        ctx.rpc_ctx->set_response_status(HTTP_STATUS_NO_CONTENT);
      })
    .set_forwarding_required(endpoints::ForwardingRequired::Always)
    .install();
  frontend0->open();
  publish_frontend_state(*frontend0, network);

  auto rpc_map0 = std::make_shared<ccf::RPCMap>();
  rpc_map0->register_frontend<ccf::ActorsType::users>(frontend0);
  auto responder0 = std::make_shared<RecordingResponder>();
  auto forwarder0 =
    std::make_shared<Forwarder<ccf::NodeToNode>>(responder0, n2n_0, rpc_map0);
  frontend0->set_cmd_forwarder(forwarder0);

  auto responder1 = std::make_shared<RecordingResponder>();
  Forwarder<ccf::NodeToNode> forwarder1(responder1, n2n_1, {});

  std::array<uint8_t, 16> hb{};
  hb.fill(0xab);

  auto deliver_consensus = [&](
                             ccf::NodeToNodeChannelManager& dst,
                             const QueuedNodeTransport::Packet& pkt) {
    REQUIRE(pkt.type == ccf::NodeMsgType::consensus_msg);
    REQUIRE(pkt.payload.size() >= hb.size());
    const uint8_t* data = pkt.payload.data() + hb.size();
    size_t size = pkt.payload.size() - hb.size();
    return dst.recv_authenticated(
      pkt.from, {pkt.payload.data(), hb.size()}, data, size);
  };

  // 1. Establish initial N2N channel (K_old) between Node 1 and Node 0.
  REQUIRE(n2n_1->send_authenticated(
    nid0, ccf::NodeMsgType::consensus_msg, hb.data(), hb.size()));
  {
    auto init = transport1->pop_front();
    REQUIRE(init.type == ccf::NodeMsgType::channel_msg);
    REQUIRE(n2n_0->recv_channel_message(
      nid1, init.payload.data(), init.payload.size()));

    auto resp = transport0->pop_front();
    REQUIRE(resp.type == ccf::NodeMsgType::channel_msg);
    REQUIRE(n2n_1->recv_channel_message(
      nid0, resp.payload.data(), resp.payload.size()));

    auto fin = transport1->pop_front();
    REQUIRE(fin.type == ccf::NodeMsgType::channel_msg);
    REQUIRE(n2n_0->recv_channel_message(
      nid1, fin.payload.data(), fin.payload.size()));

    auto flushed = transport1->pop_front();
    REQUIRE(deliver_consensus(*n2n_0, flushed));
  }
  REQUIRE(n2n_1->channel_open(nid0));
  REQUIRE(n2n_0->channel_open(nid1));
  REQUIRE(transport0->outbound.empty());
  REQUIRE(transport1->outbound.empty());

  // 2. Suspend Node 0 (packets stay queued in transport1->outbound) and
  // forward PUT /records/daisy from Node 1 under K_old.
  constexpr size_t session_id = 77;
  const std::chrono::milliseconds timeout(50);
  auto session =
    std::make_shared<ccf::SessionContext>(session_id, std::vector<uint8_t>{});
  session->active_view = 2;
  const std::string req_body = "value";
  ::http::Request req("/app/records/daisy", HTTP_PUT);
  req.set_body(req_body);
  auto ctx = ccf::make_rpc_context(session, req.build_request());

  REQUIRE(forwarder1.forward_command(ctx, nid0, {}, timeout));
  REQUIRE(transport1->outbound.size() == 1);
  REQUIRE(transport1->outbound.front().type == ccf::NodeMsgType::forwarded_msg);

  // 3. Node 1 wins the election and sends heartbeats to suspended Node 0:
  //    - 17 heartbeats reach lower_limit (20), queueing KeyShare A init while
  //      keeping K_old active.
  //    - 18 more heartbeats advance send_nonce to 38 (< 40).
  for (size_t i = 0; i < 17; ++i)
  {
    REQUIRE(n2n_1->send_authenticated(
      nid0, ccf::NodeMsgType::consensus_msg, hb.data(), hb.size()));
  }
  CHECK(n2n_1->channel_open(nid0));
  REQUIRE(transport1->outbound.back().type == ccf::NodeMsgType::channel_msg);

  for (size_t i = 0; i < 18; ++i)
  {
    REQUIRE(n2n_1->send_authenticated(
      nid0, ccf::NodeMsgType::consensus_msg, hb.data(), hb.size()));
  }
  CHECK(n2n_1->channel_open(nid0));

  // 4. Node 0 resumes: emits a stale term-2 heartbeat on K_old, steps down,
  //    decrypts forwarded_cmd_v3 on K_old (replying with forwarded_response_v3
  //    on K_old), drains pre-rekey heartbeats, and responds to KeyShare A.
  REQUIRE(n2n_0->send_authenticated(
    nid1, ccf::NodeMsgType::consensus_msg, hb.data(), hb.size()));

  {
    auto fwd_cmd = transport1->pop_front();
    REQUIRE(fwd_cmd.type == ccf::NodeMsgType::forwarded_msg);
    forwarder0->recv_message(
      nid1, fwd_cmd.payload.data(), fwd_cmd.payload.size());
  }
  for (size_t i = 0; i < 17; ++i)
  {
    REQUIRE(deliver_consensus(*n2n_0, transport1->pop_front()));
  }
  {
    auto kex_init_a = transport1->pop_front();
    REQUIRE(kex_init_a.type == ccf::NodeMsgType::channel_msg);
    REQUIRE(n2n_0->recv_channel_message(
      nid1, kex_init_a.payload.data(), kex_init_a.payload.size()));
  }

  // 5. Deliver Node 0's frames to Node 1 in wire order:
  //    - Node 0's stale heartbeat + Node 1's reply push Node 1 to the hard
  //      message limit (40), dropping recv_key to nullptr and starting
  //      KeyShare B.
  //    - forwarded_response_v3 (encrypted under K_old) arrives with
  //      recv_key == nullptr and is dropped.
  //    - key_exchange_response for KeyShare A fails signature verification
  //      against KeyShare B.
  {
    auto stale_hb = transport0->pop_front();
    REQUIRE(deliver_consensus(*n2n_1, stale_hb));
    REQUIRE(n2n_1->send_authenticated(
      nid0, ccf::NodeMsgType::consensus_msg, hb.data(), hb.size()));
    CHECK_FALSE(n2n_1->channel_open(nid0));
  }

  {
    auto fwd_resp = transport0->pop_front();
    REQUIRE(fwd_resp.type == ccf::NodeMsgType::forwarded_msg);
    forwarder1.recv_message(
      nid0, fwd_resp.payload.data(), fwd_resp.payload.size());
    CHECK(responder1->response.empty());
  }

  bool saw_stale_kex_response_failure = false;
  while (!transport0->outbound.empty())
  {
    auto pkt = transport0->pop_front();
    REQUIRE(pkt.type == ccf::NodeMsgType::channel_msg);
    if (!n2n_1->recv_channel_message(
          nid0, pkt.payload.data(), pkt.payload.size()))
    {
      saw_stale_kex_response_failure = true;
    }
  }
  CHECK(saw_stale_kex_response_failure);

  // Drain Node 1's remaining post-KeyShare-A packets through Node 0 so the
  // KeyShare B handshake completes and the N2N channel recovers, just as in
  // the CI run, while the client HTTP session is still waiting on its reply.
  while (!transport1->outbound.empty() || !transport0->outbound.empty())
  {
    while (!transport1->outbound.empty())
    {
      auto pkt = transport1->pop_front();
      if (pkt.type == ccf::NodeMsgType::channel_msg)
      {
        n2n_0->recv_channel_message(
          nid1, pkt.payload.data(), pkt.payload.size());
      }
      else
      {
        deliver_consensus(*n2n_0, pkt);
      }
    }
    while (!transport0->outbound.empty())
    {
      auto pkt = transport0->pop_front();
      REQUIRE(pkt.type == ccf::NodeMsgType::channel_msg);
      n2n_1->recv_channel_message(nid0, pkt.payload.data(), pkt.payload.size());
    }
  }
  CHECK(n2n_1->channel_open(nid0));
  CHECK(n2n_0->channel_open(nid1));

  CHECK(logs.contains(
    "cannot receive encrypted message: not established a receive key, "
    "status=INITIATED"));
  CHECK(logs.contains("Dropping forwarded message from n[3865]"));
  CHECK(logs.contains(
    "Peer certificate verification failed - recv_key_exchange_response "
    "failed to verify signature"));

  // 6. Because forwarded_response_v3 was dropped unauthenticated before being
  //    delivered to the client, the forwarding timeout task must still fire
  //    and return 504 ForwardingTimeout rather than hanging the session.
  ccf::tasks::tick(timeout);
  while (auto task = ccf::tasks::get_main_job_board().get_task())
  {
    task->do_task();
  }

  CHECK(responder1->reply_count == 1);
  CHECK(responder1->session_id == session_id);
  CHECK_FALSE(responder1->terminate_session);
  REQUIRE_FALSE(responder1->response.empty());
  {
    const auto response = parse_response(responder1->response);
    CHECK(response.status == HTTP_STATUS_GATEWAY_TIMEOUT);
    const auto body = nlohmann::json::parse(response.body);
    CHECK(body["error"]["code"] == "ForwardingTimeout");
  }

  // 7. On the recovered channel, a corrupted forwarded_response_v3 carrying
  //    the unauthenticated cmd_id must not cancel the pending entry: the
  //    authentic response from Node 0 still succeeds and cancels the timeout.
  {
    auto ctx2 = ccf::make_rpc_context(session, req.build_request());
    REQUIRE(forwarder1.forward_command(ctx2, nid0, {}, timeout));
    auto fwd_cmd2 = transport1->pop_front();
    forwarder0->recv_message(
      nid1, fwd_cmd2.payload.data(), fwd_cmd2.payload.size());
    auto valid_resp = transport0->pop_front();
    REQUIRE(valid_resp.type == ccf::NodeMsgType::forwarded_msg);

    auto corrupted = valid_resp.payload;
    corrupted.back() ^= 0xff;
    forwarder1.recv_message(nid0, corrupted.data(), corrupted.size());
    CHECK(responder1->reply_count == 1);

    forwarder1.recv_message(
      nid0, valid_resp.payload.data(), valid_resp.payload.size());
    CHECK(responder1->reply_count == 2);
    const auto response = parse_response(responder1->response);
    CHECK(response.status == HTTP_STATUS_SERVICE_UNAVAILABLE);
    const auto body = nlohmann::json::parse(response.body);
    CHECK(body["error"]["code"] == "RequestAlreadyForwarded");

    ccf::tasks::tick(timeout);
    while (auto task = ccf::tasks::get_main_job_board().get_task())
    {
      task->do_task();
    }
    CHECK(responder1->reply_count == 2);
  }

  // 8. A late valid forwarded_response_v3 arriving after the timeout has
  //    already fired must be ignored rather than sending a duplicate reply.
  {
    auto ctx3 = ccf::make_rpc_context(session, req.build_request());
    REQUIRE(forwarder1.forward_command(ctx3, nid0, {}, timeout));
    auto fwd_cmd3 = transport1->pop_front();
    forwarder0->recv_message(
      nid1, fwd_cmd3.payload.data(), fwd_cmd3.payload.size());
    auto late_resp = transport0->pop_front();

    ccf::tasks::tick(timeout);
    while (auto task = ccf::tasks::get_main_job_board().get_task())
    {
      task->do_task();
    }
    CHECK(responder1->reply_count == 3);
    CHECK(
      parse_response(responder1->response).status ==
      HTTP_STATUS_GATEWAY_TIMEOUT);

    forwarder1.recv_message(
      nid0, late_resp.payload.data(), late_resp.payload.size());
    CHECK(responder1->reply_count == 3);
    CHECK(logs.contains(
      "Response for 2 received too late - already sent timeout error to "
      "client"));
  }

  // 9. If forward_command fails to send on the N2N channel, its timeout task
  //    is cancelled immediately rather than emitting a delayed 504 later.
  {
    struct RejectingChannelProxy
    {
      bool send_encrypted(
        const NodeId&,
        const NodeMsgType&,
        const std::vector<uint8_t>&,
        const ForwardedCommandHeader_v3&)
      {
        return false;
      }
    };

    Forwarder<RejectingChannelProxy> rejecting_forwarder(
      responder1, std::make_shared<RejectingChannelProxy>(), {});
    auto ctx4 = ccf::make_rpc_context(session, req.build_request());
    CHECK_FALSE(rejecting_forwarder.forward_command(ctx4, nid0, {}, timeout));

    ccf::tasks::tick(timeout);
    while (auto task = ccf::tasks::get_main_job_board().get_task())
    {
      task->do_task();
    }
    CHECK(responder1->reply_count == 3);
  }

  // 10. Destroying a forwarder with an outstanding timeout (both still queued
  //     and already dequeued for execution) cancels pending work and emits no
  //     reply when retained tasks execute.
  {
    struct AcceptingChannelProxy
    {
      bool send_encrypted(
        const NodeId&,
        const NodeMsgType&,
        const std::vector<uint8_t>&,
        const ForwardedCommandHeader_v3&)
      {
        return true;
      }
    };

    // Case A: timeout still queued when forwarder is destroyed.
    {
      Forwarder<AcceptingChannelProxy> queued_forwarder(
        responder1, std::make_shared<AcceptingChannelProxy>(), {});
      auto ctx5 = ccf::make_rpc_context(session, req.build_request());
      REQUIRE(queued_forwarder.forward_command(ctx5, nid0, {}, timeout));
    }
    ccf::tasks::tick(timeout);
    while (auto task = ccf::tasks::get_main_job_board().get_task())
    {
      task->do_task();
    }
    CHECK(responder1->reply_count == 3);

    // Case B: timeout already dequeued when forwarder is destroyed.
    auto dequeued_forwarder =
      std::make_unique<Forwarder<AcceptingChannelProxy>>(
        responder1,
        std::make_shared<AcceptingChannelProxy>(),
        std::weak_ptr<ccf::RPCMap>{});
    auto ctx6 = ccf::make_rpc_context(session, req.build_request());
    REQUIRE(dequeued_forwarder->forward_command(ctx6, nid0, {}, timeout));

    ccf::tasks::tick(timeout);
    auto dequeued_task = ccf::tasks::get_main_job_board().get_task();
    REQUIRE(dequeued_task != nullptr);

    dequeued_forwarder.reset();

    CHECK(dequeued_task->is_cancelled());
    dequeued_task->do_task();
    auto basic_task =
      std::dynamic_pointer_cast<ccf::tasks::BasicTask>(dequeued_task);
    REQUIRE(basic_task != nullptr);
    basic_task->do_task_implementation();
    CHECK(responder1->reply_count == 3);
  }
}

TEST_CASE(
  "Forwarding without an installed forwarder returns internal error" *
  doctest::test_suite("forwarding"))
{
  NetworkState network;
  prepare_callers(network);

  auto consensus = std::make_shared<ccf::kv::test::BackupStubConsensus>();
  consensus->current_view = 3;
  network.tables->set_consensus(consensus);

  BaseTestFrontend frontend(*network.tables);
  size_t executed = 0;
  frontend
    .make_endpoint(
      "/always",
      HTTP_POST,
      [&executed](auto& ctx) {
        ++executed;
        ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
      })
    .set_forwarding_required(endpoints::ForwardingRequired::Always)
    .install();
  frontend.open();
  publish_frontend_state(frontend, network);

  auto session = std::make_shared<ccf::SessionContext>(
    ccf::InvalidSessionId, anonymous_caller_der);
  ::http::Request req("/always", HTTP_POST);
  auto ctx = ccf::make_rpc_context(session, req.build_request());
  frontend.process(ctx);

  CHECK_FALSE(ctx->response_is_pending);
  CHECK_FALSE(session->is_forwarding);
  CHECK(executed == 0);
  const auto response = parse_response(ctx->serialise_response());
  CHECK(response.status == HTTP_STATUS_INTERNAL_SERVER_ERROR);
  CHECK(
    nlohmann::json::parse(response.body)["error"] ==
    nlohmann::json{
      {"code", ccf::errors::InternalError},
      {"message", "No consensus or forwarder to forward request."}});
}

TEST_CASE(
  "Forwarded RPC context invariants" * doctest::test_suite("forwarding"))
{
  NetworkState network;
  prepare_callers(network);

  BaseTestFrontend frontend(*network.tables);
  frontend
    .make_endpoint(
      "/ok",
      HTTP_POST,
      [](auto& ctx) { ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK); })
    .install();
  frontend
    .make_endpoint(
      "/pending",
      HTTP_POST,
      [](auto& ctx) {
        static_cast<ccf::RpcContextImpl*>(ctx.rpc_ctx.get())
          ->response_is_pending = true;
      })
    .install();
  frontend.open();
  publish_frontend_state(frontend, network);

  SUBCASE("Rejects non-forwarded session context")
  {
    auto session = std::make_shared<ccf::SessionContext>(
      ccf::InvalidSessionId, anonymous_caller_der);
    auto ctx = ccf::make_rpc_context(
      session, create_simple_request("/ok").build_request());
    // frontend_test_infra.h defines
    // DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS, which compiles out
    // CHECK_THROWS_AS, so catch explicitly.
    bool threw = false;
    try
    {
      frontend.process_forwarded(ctx);
    }
    catch (const std::logic_error& e)
    {
      threw = true;
      CHECK(
        std::string_view(e.what()) ==
        "Processing forwarded command with unitialised forwarded context");
    }
    CHECK(threw);
  }

  SUBCASE("Rejects forwarded request that leaves response pending")
  {
    auto session = std::make_shared<ccf::SessionContext>(
      ccf::InvalidSessionId, anonymous_caller_der);
    session->is_forwarded = true;
    auto ctx = ccf::make_rpc_context(
      session, create_simple_request("/pending").build_request());
    bool threw = false;
    try
    {
      frontend.process_forwarded(ctx);
    }
    catch (const std::logic_error& e)
    {
      threw = true;
      CHECK(std::string_view(e.what()) == "Forwarded RPC cannot be forwarded");
    }
    CHECK(threw);
  }
}

TEST_CASE("Frontend handles pending responses and stolen transactions")
{
  NetworkState network;
  prepare_callers(network);

  ccf::kv::Map<size_t, size_t> values("test_frontend_errors");
  BaseTestFrontend frontend(*network.tables);
  frontend
    .make_endpoint(
      "/pending",
      HTTP_POST,
      [&values](auto& ctx) {
        ctx.tx.rw(values)->put(0, 99);
        static_cast<ccf::RpcContextImpl*>(ctx.rpc_ctx.get())
          ->response_is_pending = true;
        ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
      })
    .install();
  frontend
    .make_endpoint(
      "/steal_tx",
      HTTP_POST,
      [](auto& ctx) {
        ctx.rpc_ctx->set_response_header("test-stolen", "true");
        auto* impl = dynamic_cast<ccf::EndpointContextImpl*>(&ctx);
        REQUIRE(impl != nullptr);
        auto stolen = std::move(impl->owned_tx);
        REQUIRE(stolen != nullptr);
        ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
      })
    .install();
  frontend.open();
  publish_frontend_state(frontend, network);

  auto session = std::make_shared<ccf::SessionContext>(
    ccf::InvalidSessionId, anonymous_caller_der);

  SUBCASE("Pending response skips transaction commit")
  {
    auto ctx = ccf::make_rpc_context(
      session, create_simple_request("/pending").build_request());
    frontend.process(ctx);
    CHECK(ctx->response_is_pending);

    auto tx = network.tables->create_read_only_tx();
    CHECK_FALSE(tx.ro(values)->get(0).has_value());
  }

  SUBCASE("Stolen owned_tx returns internal error and clears headers")
  {
    auto ctx = ccf::make_rpc_context(
      session, create_simple_request("/steal_tx").build_request());
    frontend.process(ctx);
    CHECK_FALSE(ctx->response_is_pending);

    const auto response = parse_response(ctx->serialise_response());
    CHECK(response.status == HTTP_STATUS_INTERNAL_SERVER_ERROR);
    CHECK_FALSE(response.headers.contains("test-stolen"));
    CHECK(
      nlohmann::json::parse(response.body)["error"] ==
      nlohmann::json{
        {"code", ccf::errors::InternalError},
        {"message", "Illegal endpoint implementation"}});
  }
}

TEST_CASE("GET /tx handles unpublished consensus and consensus errors")
{
  struct ThrowingStatusConsensus : public ccf::kv::test::PrimaryStubConsensus
  {
    ccf::View get_view(ccf::SeqNo) override
    {
      throw std::runtime_error("consensus status lookup failed");
    }
  };

  NetworkState network;
  prepare_callers(network);

  BaseTestFrontend frontend(*network.tables);
  frontend.open();

  auto session = std::make_shared<ccf::SessionContext>(
    ccf::InvalidSessionId, anonymous_caller_der);
  auto call_tx = [&](const std::string& tx_id) {
    ::http::Request req("/tx", HTTP_GET);
    req.set_query_param("transaction_id", tx_id);
    auto ctx = ccf::make_rpc_context(session, req.build_request());
    frontend.process(ctx);
    CHECK_FALSE(ctx->response_is_pending);
    return parse_response(ctx->serialise_response());
  };

  SUBCASE("Unpublished consensus reports TxStatus::Unknown")
  {
    frontend.set_consensus_and_history(nullptr, nullptr);
    const auto response = call_tx("1.1");
    CHECK(response.status == HTTP_STATUS_OK);
    const auto body = nlohmann::json::parse(response.body);
    CHECK(body["status"] == "Unknown");
    CHECK(body["transaction_id"] == "1.1");
  }

  SUBCASE("Exception in consensus status evaluation returns 500")
  {
    auto throwing_consensus = std::make_shared<ThrowingStatusConsensus>();
    frontend.set_consensus_and_history(throwing_consensus.get(), nullptr);

    const auto response = call_tx("1.1");
    CHECK(response.status == HTTP_STATUS_INTERNAL_SERVER_ERROR);
    CHECK(
      nlohmann::json::parse(response.body)["error"] ==
      nlohmann::json{
        {"code", ccf::errors::InternalError},
        {"message", "Error code: InternalError"}});
  }
}

class TestConflictFrontend : public BaseTestFrontend
{
public:
  using Values = ccf::kv::Map<size_t, size_t>;
  size_t execution_count = 0;

  TestConflictFrontend(ccf::kv::Store& tables) : BaseTestFrontend(tables)
  {
    open();

    auto conflict = [this](auto& ctx) {
      size_t retry_count =
        std::stoi(ctx.rpc_ctx->get_request_header("test-retry-count")
                    .value()); // This header only exists in the context of
                               // this test

      auto conflict_map = ctx.tx.template rw<Values>("test_values_conflict");
      conflict_map->get(0); // Record a read dependency

      if (execution_count++ < retry_count)
      {
        // Warning: Never do this in a real application!
        // Create another transaction that conflicts with the frontend one
        auto tx = this->tables.create_tx();
        auto conflicting_map = tx.template rw<Values>("test_values_conflict");
        conflicting_map->put(0, 42);
        REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);

        // Indicate that the execution conflicted
        ctx.rpc_ctx->set_response_header("test-has-conflicted", "true");
      }
      else
      {
        // No response header if no conflict
        execution_count = 0;
      }

      ctx.rpc_ctx->set_response_header("test-execution-count", execution_count);

      conflict_map->put(0, 0);

      ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
    };
    make_endpoint("/conflict", HTTP_POST, conflict).install();
  }
};

TEST_CASE("Retry on conflict")
{
  NetworkState network;
  prepare_callers(network);
  TestConflictFrontend frontend(*network.tables);

  auto req = create_simple_request("/conflict");

  constexpr size_t ccf_max_attempts = 30; // Defined by CCF (frontend.h)

  INFO("Does not reach execution limit");
  {
    frontend.execution_count = 0;
    size_t retry_count = ccf_max_attempts - 1;
    req.set_header("test-retry-count", std::format("{}", retry_count));
    auto serialized_call = req.build_request();
    auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_call);

    frontend.process(rpc_ctx);
    auto response = parse_response(rpc_ctx->serialise_response());
    CHECK(response.status == HTTP_STATUS_OK);

    // Response headers are cleared once conflict is resolved
    CHECK(
      response.headers.find("test-has-conflicted") == response.headers.end());
    CHECK(response.headers["test-execution-count"] == "0");
  }

  INFO("Reaches execution limit");
  {
    frontend.execution_count = 0;
    size_t retry_count = ccf_max_attempts + 1;
    req.set_header("test-retry-count", std::format("{}", retry_count));
    auto serialized_call = req.build_request();
    auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_call);

    frontend.process(rpc_ctx);
    auto response = parse_response(rpc_ctx->serialise_response());
    CHECK(response.status == HTTP_STATUS_SERVICE_UNAVAILABLE);

    // Response headers are cleared on error
    CHECK(
      response.headers.find("test-has-conflicted") == response.headers.end());
    CHECK(frontend.execution_count == ccf_max_attempts);
  }
}

class CompactingEndpointRegistry : public UserEndpointRegistry
{
  using Values = ccf::kv::Map<size_t, size_t>;
  ccf::kv::Store& tables;
  const Values snapshot{"public:lookup_snapshot"};
  const Values metadata{"public:lookup_metadata"};
  size_t conflicts;

public:
  size_t lookup_count = 0;
  size_t execution_count = 0;

  CompactingEndpointRegistry(
    ccf::AbstractNodeContext& context,
    ccf::kv::Store& tables_,
    size_t conflicts_) :
    UserEndpointRegistry(context),
    tables(tables_),
    conflicts(conflicts_)
  {
    auto tx = tables.create_tx();
    tx.rw(snapshot)->put(0, 0);
    tx.rw(metadata)->put(0, 0);
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);

    make_endpoint(
      "/lookup",
      HTTP_POST,
      [this](auto& ctx) {
        ++execution_count;
        ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
        ctx.rpc_ctx->set_response_body(
          std::to_string(ctx.tx.ro(metadata)->get(0).value()));
      },
      no_auth_required)
      .install();
  }

  ccf::endpoints::EndpointDefinitionPtr find_endpoint(
    ccf::kv::Tx& tx, ccf::RpcContext& ctx) override
  {
    ++lookup_count;
    // Pin the request's snapshot before compaction races metadata acquisition.
    tx.ro(snapshot)->get(0);
    if (lookup_count <= conflicts)
    {
      auto update = tables.create_tx();
      update.rw(metadata)->put(0, lookup_count);
      REQUIRE(update.commit() == ccf::kv::CommitResult::SUCCESS);
      tables.compact(tables.current_version());
      ctx.set_response_header("test-lookup-conflicted", "true");
    }

    // Acquiring this handle throws a real CompactedVersionConflict if the
    // request's snapshot has just been compacted away.
    tx.ro(metadata)->get(0);
    return UserEndpointRegistry::find_endpoint(tx, ctx);
  }
};

TEST_CASE("Retry endpoint lookup on compaction conflict")
{
  constexpr size_t max_attempts = 30;
  size_t conflicts = 1;
  SUBCASE("Lookup succeeds on a fresh transaction") {}
  SUBCASE("Lookup succeeds on the final attempt")
  {
    conflicts = max_attempts - 1;
  }
  SUBCASE("Lookup exhausts the retry limit")
  {
    conflicts = max_attempts;
  }

  NetworkState network;
  prepare_callers(network);
  ccf::StubNodeContext context;
  CompactingEndpointRegistry registry(context, *network.tables, conflicts);
  RpcFrontend frontend(*network.tables, registry, context);
  frontend.open();

  auto rpc_ctx = ccf::make_rpc_context(
    anonymous_session, create_simple_request("/lookup").build_request());
  frontend.process(rpc_ctx);
  CHECK_FALSE(rpc_ctx->response_is_pending);
  const auto response = parse_response(rpc_ctx->serialise_response());
  CHECK_FALSE(response.headers.contains("test-lookup-conflicted"));
  if (conflicts < max_attempts)
  {
    CHECK(response.status == HTTP_STATUS_OK);
    CHECK(parse_response_body(response) == std::to_string(conflicts));
    CHECK(registry.lookup_count == conflicts + 1);
    CHECK(registry.execution_count == 1);
  }
  else
  {
    CHECK(response.status == HTTP_STATUS_SERVICE_UNAVAILABLE);
    CHECK(
      parse_response_body<nlohmann::json>(response)["error"]["code"] ==
      ccf::errors::TransactionCommitAttemptsExceedLimit);
    CHECK(registry.lookup_count == max_attempts);
    CHECK(registry.execution_count == 0);
  }
}

TEST_CASE("MapAccessDenied bypasses std::exception and fails without retrying")
{
  class SignatureProbingRegistry : public ccf::UserEndpointRegistry
  {
  public:
    size_t executions = 0;
    bool caught_std_exception = false;

    explicit SignatureProbingRegistry(ccf::AbstractNodeContext& context) :
      ccf::UserEndpointRegistry(context)
    {}

    void init_handlers() override
    {
      ccf::UserEndpointRegistry::init_handlers();

      make_read_only_endpoint(
        "/probe_signature",
        HTTP_GET,
        [this](auto& ctx) {
          ++executions;
          try
          {
            (void)ctx.tx.template ro<ccf::Signatures>(ccf::Tables::SIGNATURES);
          }
          catch (const std::exception&)
          {
            caught_std_exception = true;
            ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
          }
        },
        no_auth_required)
        .install();
    }
  };

  NetworkState network;
  prepare_callers(network);
  ccf::StubNodeContext context;
  SignatureProbingRegistry registry(context);
  RpcFrontend frontend(*network.tables, registry, context);
  frontend.open();

  auto rpc_ctx = ccf::make_rpc_context(
    anonymous_session,
    ::http::Request("/probe_signature", HTTP_GET).build_request());
  frontend.process(rpc_ctx);
  CHECK_FALSE(rpc_ctx->response_is_pending);
  CHECK_FALSE(registry.caught_std_exception);
  CHECK(registry.executions == 1);

  const auto response = parse_response(rpc_ctx->serialise_response());
  CHECK(response.status == HTTP_STATUS_INTERNAL_SERVER_ERROR);
  CHECK(
    parse_response_body<nlohmann::json>(response)["error"]["code"] ==
    ccf::errors::InternalError);
}

class TestCommitHistory : public ccf::NullTxHistory
{
public:
  using ccf::NullTxHistory::NullTxHistory;

  std::function<void()> on_signature;

  void try_emit_signature() override
  {
    on_signature();
  }
};

TEST_CASE("Commit completion preserves callbacks and receipt details")
{
  bool wait_for_consensus = true;
  bool throw_standard_exception = false;
  bool throw_unknown_exception = false;
  SUBCASE("Successful local commit") {}
  SUBCASE("No consensus callback")
  {
    wait_for_consensus = false;
  }
  SUBCASE("Standard exception from local commit callback")
  {
    throw_standard_exception = true;
  }
  SUBCASE("Unknown exception from local commit callback")
  {
    throw_unknown_exception = true;
  }

  NetworkState network;
  prepare_callers(network);
  const auto consensus =
    std::dynamic_pointer_cast<ccf::kv::test::PrimaryStubConsensus>(
      network.tables->get_consensus());
  REQUIRE(consensus != nullptr);
  auto history = std::make_shared<TestCommitHistory>(
    *network.tables, ccf::kv::test::PrimaryNodeId, *kp);
  network.tables->set_history(history);
  BaseTestFrontend frontend(*network.tables);

  auto session = std::make_shared<ccf::SessionContext>(
    ccf::InvalidSessionId, anonymous_caller_der);
  auto request = create_simple_request("/commit");
  auto rpc_ctx = ccf::make_rpc_context(session, request.build_request());
  std::vector<std::string> events;
  std::optional<ccf::TxID> locally_committed_tx_id;
  size_t consensus_callback_count = 0;
  auto handler = [&](auto& ctx) {
    events.push_back("endpoint");
    ctx.tx.template rw<ccf::kv::Map<size_t, size_t>>("test_commit")->put(0, 42);
    ctx.rpc_ctx->set_claims_digest(ccf::crypto::Sha256Hash("test claims"));
    if (wait_for_consensus)
    {
      ctx.rpc_ctx->set_consensus_committed_function(
        [&](auto&) { ++consensus_callback_count; });
    }
    ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
  };
  auto locally_committed = [&](auto& ctx, const ccf::TxID& tx_id) {
    events.push_back("local");
    locally_committed_tx_id = tx_id;
    CHECK_FALSE(rpc_ctx->respond_on_commit.has_value());
    ctx.rpc_ctx->set_response_header("test-local", "true");
    if (throw_standard_exception)
    {
      throw std::runtime_error("test failure");
    }
    if (throw_unknown_exception)
    {
      throw 42;
    }
    ccf::endpoints::default_locally_committed_func(ctx, tx_id);
  };
  frontend.make_endpoint("/commit", HTTP_POST, handler)
    .set_locally_committed_function(locally_committed)
    .install();
  frontend.open();
  publish_frontend_state(frontend, network);

  history->on_signature = [&]() {
    const std::vector<std::string> before_signature = {"endpoint", "local"};
    CHECK(events == before_signature);
    CHECK(rpc_ctx->respond_on_commit.has_value() == wait_for_consensus);
    events.push_back("signature");
  };

  frontend.process(rpc_ctx);

  REQUIRE_FALSE(rpc_ctx->response_is_pending);
  REQUIRE(locally_committed_tx_id.has_value());
  const std::vector<std::string> expected_events = {
    "endpoint", "local", "signature"};
  CHECK(events == expected_events);
  CHECK(consensus_callback_count == 0);
  auto response = parse_response(rpc_ctx->serialise_response());
  CHECK(
    response.headers[ccf::http::headers::CCF_TX_ID] ==
    locally_committed_tx_id->to_str());
  if (throw_standard_exception || throw_unknown_exception)
  {
    CHECK(response.status == HTTP_STATUS_INTERNAL_SERVER_ERROR);
    CHECK(response.headers.find("test-local") == response.headers.end());
    const auto message = throw_standard_exception ?
      "Failed to execute local commit handler func: test failure" :
      "Failed to execute local commit handler func";
    CHECK(
      nlohmann::json::parse(response.body)["error"] ==
      nlohmann::json{
        {"code", ccf::errors::InternalError}, {"message", message}});
  }
  else
  {
    CHECK(response.status == HTTP_STATUS_OK);
    CHECK(response.headers["test-local"] == "true");
  }

  if (wait_for_consensus)
  {
    REQUIRE(rpc_ctx->respond_on_commit.has_value());
    const auto& committed = rpc_ctx->respond_on_commit.value();
    CHECK(committed.tx_id == locally_committed_tx_id.value());
    const auto serialised = consensus->get_latest_data();
    REQUIRE(serialised.has_value());
    const auto expected_digest =
      ccf::crypto::Sha256Hash({serialised->data(), serialised->size()});
    CHECK(committed.write_set_digest == expected_digest);
    CHECK(
      committed.commit_evidence ==
      encryptor->get_commit_evidence(committed.tx_id));
    CHECK(
      committed.claims_digest.value() ==
      ccf::crypto::Sha256Hash("test claims"));
    REQUIRE(committed.committed_func != nullptr);
    ccf::endpoints::CommittedTxInfo info{};
    committed.committed_func(info);
    CHECK(consensus_callback_count == 1);
  }
  else
  {
    CHECK_FALSE(rpc_ctx->respond_on_commit.has_value());
  }
}

TEST_CASE("Replication failure completes without retry or commit callbacks")
{
  struct FailingConsensus : public ccf::kv::test::PrimaryStubConsensus
  {
    bool replicate(const ccf::kv::BatchVector&, ccf::View) override
    {
      return false;
    }
  };

  NetworkState network;
  prepare_callers(network);
  network.tables->set_consensus(std::make_shared<FailingConsensus>());
  auto history = std::make_shared<TestCommitHistory>(
    *network.tables, ccf::kv::test::PrimaryNodeId, *kp);
  network.tables->set_history(history);
  BaseTestFrontend frontend(*network.tables);
  size_t execution_count = 0;
  size_t locally_committed_count = 0;
  size_t signature_count = 0;
  history->on_signature = [&]() { ++signature_count; };
  auto handler = [&](auto& ctx) {
    ++execution_count;
    ctx.tx.template rw<ccf::kv::Map<size_t, size_t>>("test_commit")->put(0, 42);
    ctx.rpc_ctx->set_consensus_committed_function([](auto&) {});
    ctx.rpc_ctx->set_response_header("test-execution", "true");
    ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
  };
  frontend.make_endpoint("/commit", HTTP_POST, handler)
    .set_locally_committed_function(
      [&](auto&, const ccf::TxID&) { ++locally_committed_count; })
    .install();
  frontend.open();
  publish_frontend_state(frontend, network);
  auto session = std::make_shared<ccf::SessionContext>(
    ccf::InvalidSessionId, anonymous_caller_der);
  auto request = create_simple_request("/commit");
  auto rpc_ctx = ccf::make_rpc_context(session, request.build_request());

  frontend.process(rpc_ctx);

  REQUIRE_FALSE(rpc_ctx->response_is_pending);
  CHECK(execution_count == 1);
  CHECK(locally_committed_count == 0);
  CHECK(signature_count == 0);
  CHECK_FALSE(rpc_ctx->respond_on_commit.has_value());
  const auto response = parse_response(rpc_ctx->serialise_response());
  CHECK(response.status == HTTP_STATUS_SERVICE_UNAVAILABLE);
  CHECK(response.headers.find("test-execution") == response.headers.end());
  CHECK(
    nlohmann::json::parse(response.body)["error"] ==
    nlohmann::json{
      {"code", ccf::errors::TransactionReplicationFailed},
      {"message", "Transaction failed to replicate."}});
}

class TestManualConflictsRegistry : public UserEndpointRegistry
{
public:
  using MyVals = ccf::kv::Map<size_t, size_t>;
  static constexpr auto SRC = "source";
  static constexpr auto DST = "destination";

  static constexpr size_t KEY = 42;

  struct WaitPoint
  {
    ccf::ds::Mutex m;
    ccf::ds::ConditionVariable cv;
    bool ready CCF_GUARDED_BY(m) = false;

    void wait()
    {
      ccf::ds::MutexGuard lock(m);
      cv.wait(lock, [this]() CCF_REQUIRES(m) { return ready; });
    }

    void notify()
    {
      {
        ccf::ds::MutexGuard lock(m);
        ready = true;
      }
      cv.notify_one();
    }

    void reset()
    {
      ccf::ds::MutexGuard lock(m);
      ready = false;
    }
  };

  WaitPoint before_read;
  WaitPoint after_read;
  WaitPoint before_write;
  WaitPoint after_write;

  struct Metrics
  {
    size_t calls = 0;
    size_t retries = 0;
    size_t errors = 0;
  };

  Metrics pausable_metrics;

  void handle_event_request_completed(
    const ccf::endpoints::RequestCompletedEvent& event) override
  {
    if (event.method == "POST" && event.dispatch_path == "/pausable")
    {
      pausable_metrics.calls += 1;
      pausable_metrics.retries += event.attempts - 1;

      if (event.status / 100 == 4)
      {
        pausable_metrics.errors += 1;
      }
    }
  }

  TestManualConflictsRegistry(ccf::AbstractNodeContext& context) :
    UserEndpointRegistry(context)
  {
    auto pausable = [this](auto& ctx) {
      auto src_handle = ctx.tx.template rw<MyVals>(SRC);
      auto dst_handle = ctx.tx.template rw<MyVals>(DST);

      before_read.wait();
      auto val = src_handle->get(KEY).value_or(0); // Record a read dependency
      after_read.notify();

      before_write.wait();
      dst_handle->put(KEY, val); // Create a write dependency
      after_write.notify();

      ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
    };
    make_endpoint("/pausable", HTTP_POST, pausable, {user_cert_auth_policy})
      .install();

    auto get_pausable_metrics = [this](auto& ctx) {
      auto j = nlohmann::json::object();
      j["calls"] = pausable_metrics.calls;
      j["retries"] = pausable_metrics.retries;
      j["errors"] = pausable_metrics.errors;

      ctx.rpc_ctx->set_response_body(j.dump(2));
      ctx.rpc_ctx->set_response_status(HTTP_STATUS_OK);
    };
    make_endpoint("/pausable/metrics", HTTP_GET, get_pausable_metrics, {})
      .install();
  }
};

class TestManualConflictsFrontend
  : public TSimpleFrontend<TestManualConflictsRegistry>
{
public:
  using MyVals = TestManualConflictsRegistry::MyVals;
  static constexpr auto SRC = TestManualConflictsRegistry::SRC;
  static constexpr auto DST = TestManualConflictsRegistry::DST;
  static constexpr auto KEY = TestManualConflictsRegistry::KEY;

  ccf::StubNodeContext context;

  TestManualConflictsFrontend(ccf::kv::Store& tables) :
    TSimpleFrontend<TestManualConflictsRegistry>(tables, context)
  {
    open();
  }
};

TEST_CASE("Manual conflicts")
{
  NetworkState network;
  prepare_callers(network);

  using TF = TestManualConflictsFrontend;
  TF frontend(*network.tables);

  auto call_pausable = [&](
                         std::shared_ptr<ccf::SessionContext> session,
                         ccf::http_status expected_status) {
    auto req = create_simple_request("/pausable");
    auto serialized_call = req.build_request();
    auto rpc_ctx = ccf::make_rpc_context(session, serialized_call);
    frontend.process(rpc_ctx);
    auto response = parse_response(rpc_ctx->serialise_response());
    CHECK(response.status == expected_status);
  };

  auto get_metrics = [&]() {
    auto req = create_simple_request("/pausable/metrics");
    req.set_method(HTTP_GET);
    auto serialized_call = req.build_request();
    auto rpc_ctx = ccf::make_rpc_context(user_session, serialized_call);
    frontend.process(rpc_ctx);
    auto response = parse_response(rpc_ctx->serialise_response());
    CHECK(response.status == HTTP_STATUS_OK);
    auto body = nlohmann::json::parse(response.body);
    TestManualConflictsRegistry::Metrics ret;
    ret.calls = body["calls"].get<size_t>();
    ret.retries = body["retries"].get<size_t>();
    ret.errors = body["errors"].get<size_t>();
    return ret;
  };

  auto get_value = [&](const std::string& table = TF::DST) {
    auto tx = network.tables->create_tx();
    auto handle = tx.ro<TF::MyVals>(table);
    auto ret = handle->get(TF::KEY);
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    return ret;
  };

  auto update_value =
    [&](size_t n, const std::string& table = TF::SRC, size_t key = TF::KEY) {
      auto tx = network.tables->create_tx();
      using LocalTF = TestManualConflictsFrontend;
      auto handle = tx.wo<LocalTF::MyVals>(table);
      handle->put(key, n);
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    };

  auto run_test = [&](
                    std::function<void()>&& read_write_op,
                    std::shared_ptr<ccf::SessionContext> session = user_session,
                    ccf::http_status expected_status = HTTP_STATUS_OK) {
    frontend.registry.before_read.reset();
    frontend.registry.after_read.reset();
    frontend.registry.before_write.reset();
    frontend.registry.after_write.reset();

    std::thread worker(call_pausable, session, expected_status);

    frontend.registry.before_read.notify();
    frontend.registry.after_read.wait();

    read_write_op();

    frontend.registry.before_write.notify();
    frontend.registry.after_write.wait();

    worker.join();
  };

  {
    INFO("No conflicts");

    const auto new_value = rand();
    update_value(new_value);

    const auto metrics_before = get_metrics();
    run_test([]() {});
    const auto metrics_after = get_metrics();

    const auto v = get_value();
    REQUIRE(v.has_value());
    REQUIRE(v.value() == new_value);

    REQUIRE(metrics_after.calls == metrics_before.calls + 1);
    REQUIRE(metrics_after.retries == metrics_before.retries);
  }

  {
    INFO("Unauth'd access");

    call_pausable(invalid_session, HTTP_STATUS_UNAUTHORIZED);
  }

  {
    INFO("Inserted post-read conflict");

    const auto new_value = rand();
    const auto metrics_before = get_metrics();
    run_test([&]() { update_value(new_value); });
    const auto metrics_after = get_metrics();

    const auto v = get_value();
    REQUIRE(v.has_value());
    REQUIRE(v.value() == new_value);

    REQUIRE(metrics_after.calls == metrics_before.calls + 1);
    REQUIRE(metrics_after.retries == metrics_before.retries + 1);
  }

  {
    INFO("Pure reads are not a conflict");

    const auto new_value = rand();
    update_value(new_value);
    const auto metrics_before = get_metrics();
    run_test([&]() {
      get_value(TF::SRC);
      get_value(TF::DST);
      get_value("Some other table");
    });
    const auto metrics_after = get_metrics();

    const auto v = get_value();
    REQUIRE(v.has_value());
    REQUIRE(v.value() == new_value);

    REQUIRE(metrics_after.calls == metrics_before.calls + 1);
    REQUIRE(metrics_after.retries == metrics_before.retries);
  }

  {
    INFO("Unrelated writes are not a conflict");

    const auto new_value = rand();
    update_value(new_value);
    const auto metrics_before = get_metrics();
    run_test([&]() {
      update_value(rand(), TF::SRC, TF::KEY + 1);
      update_value(rand(), TF::DST);
      update_value(rand(), "Some other table");
    });
    const auto metrics_after = get_metrics();

    const auto v = get_value();
    REQUIRE(v.has_value());
    REQUIRE(v.value() == new_value);

    REQUIRE(metrics_after.calls == metrics_before.calls + 1);
    REQUIRE(metrics_after.retries == metrics_before.retries);
  }

  {
    INFO("Inserted post-read delete");
    // Ensuring that a delete is not treated differently from a 'normal' write

    update_value(rand());
    const auto metrics_before = get_metrics();
    run_test([&]() {
      auto tx = network.tables->create_tx();
      using LocalTF = TestManualConflictsFrontend;
      auto handle = tx.wo<LocalTF::MyVals>(LocalTF::SRC);
      handle->remove(LocalTF::KEY);
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    });
    const auto metrics_after = get_metrics();

    const auto v = get_value();
    REQUIRE(v.has_value());
    REQUIRE(v.value() == 0);

    REQUIRE(metrics_after.calls == metrics_before.calls + 1);
    REQUIRE(metrics_after.retries == metrics_before.retries + 1);
  }

  {
    INFO("Inserted post-read clear");
    // Ensuring that a clear is not treated differently from a 'normal' write

    update_value(rand());
    const auto metrics_before = get_metrics();
    run_test([&]() {
      auto tx = network.tables->create_tx();
      using LocalTF = TestManualConflictsFrontend;
      auto handle = tx.wo<LocalTF::MyVals>(LocalTF::SRC);
      handle->clear();
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    });
    const auto metrics_after = get_metrics();

    const auto v = get_value();
    REQUIRE(v.has_value());
    REQUIRE(v.value() == 0);

    REQUIRE(metrics_after.calls == metrics_before.calls + 1);
    REQUIRE(metrics_after.retries == metrics_before.retries + 1);
  }

  {
    INFO("Removed caller ident post-read");

    const auto metrics_before = get_metrics();

    const auto old_value = get_value();
    update_value(rand());
    run_test(
      [&]() {
        auto tx = network.tables->create_tx();
        InternalTablesAccess::remove_user(tx, user_id);
        CHECK(tx.commit() == ccf::kv::CommitResult::SUCCESS);
      },
      user_session,
      HTTP_STATUS_UNAUTHORIZED);

    const auto v = get_value();
    REQUIRE(v.has_value());
    REQUIRE(v.value() == old_value);

    const auto metrics_after = get_metrics();
    REQUIRE(metrics_after.calls == metrics_before.calls + 1);
    REQUIRE(metrics_after.retries == metrics_before.retries + 1);
    REQUIRE(metrics_after.errors == metrics_before.errors + 1);
  }
}

int main(int argc, char** argv)
{
  doctest::Context context;
  context.applyCommandLine(argc, argv);
  int res = context.run();
  if (context.shouldExit())
    return res;
  return res;
}