// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "ccf/crypto/eddsa_key_pair.h"
#include "ccf/crypto/pem.h"
#include "ccf/crypto/verifier.h"
#include "crypto/certs.h"
#include "crypto/openssl/hash.h"
#include "ds/internal_logger.h"
#include "frontend_test_infra.h"
#include "kv/null_encryptor.h"
#include "nlohmann/json.hpp"
#include "node/http_node_client.h"
#include "node/internal_tables_access.h"
#include "node/node_configuration_state.h"
#include "node/rpc/network_identity_subsystem.h"
#include "node/rpc/node_frontend.h"
#include "node/rpc/self_cert_auth.h"
#include "node/startup_inputs.h"
#include "node_stub.h"

// Direct NodeState and NodeStartupProgress includes for /node/state tests
#include "crypto/cose.h"
#include "node/encryptor.h"
#include "node/history.h"
#include "node/node_startup_progress.h"
#include "node/node_state.h"
#include "node/rpc/node_operation.h"
#include "node/rpc/rpc_map.h"
#include "tasks/job_board.h"

#include <barrier>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <format>
#include <fstream>
#include <future>
#include <latch>
#include <limits>
#include <optional>
#include <thread>
#include <vector>

using namespace ccf;
using namespace nlohmann;

using TResponse = ::http::SimpleResponseProcessor::Response;

auto node_id = 0;

TResponse frontend_process(
  NodeRpcFrontend& frontend,
  const json& json_params,
  const std::string& path,
  const ccf::crypto::Pem& caller,
  llhttp_method method = HTTP_POST)
{
  ::http::Request r(path, method);
  const auto body = json_params.is_null() ? std::string() : json_params.dump();
  r.set_body(body);
  auto serialise_request = r.build_request();

  auto session =
    std::make_shared<ccf::SessionContext>(ccf::InvalidSessionId, caller.raw());
  auto rpc_ctx = ccf::make_rpc_context(session, serialise_request);
  frontend.process(rpc_ctx);

  CHECK(!rpc_ctx->response_is_pending);
  const auto serialised_response = rpc_ctx->serialise_response();

  ::http::SimpleResponseProcessor processor;
  ::http::ResponseParser parser(processor);

  parser.execute(serialised_response.data(), serialised_response.size());
  REQUIRE(processor.received.size() == 1);

  return processor.received.front();
}

class TestNodeRpcFrontend : public NodeRpcFrontend
{
public:
  using NodeRpcFrontend::NodeRpcFrontend;

  std::shared_ptr<ccf::RpcContextImpl> last_request;

  void process(std::shared_ptr<ccf::RpcContextImpl> ctx) override
  {
    NodeRpcFrontend::process(ctx);
    last_request = std::move(ctx);
  }

  ccf::endpoints::EndpointRegistry& get_node_endpoints()
  {
    return node_endpoints;
  }
};

class StubNodeConfiguration : public NodeConfigurationStateInterface
{
public:
  CCFConfig config = {};
  nlohmann::json node_data = nullptr;
  NodeConfigurationState state = {config, node_data, {}, true};

  const NodeConfigurationState& get() override
  {
    return state;
  }
};

void require_ledger_secrets_equal(
  const LedgerSecretsMap& first, const LedgerSecretsMap& second)
{
  REQUIRE(first.size() == second.size());
  REQUIRE(std::equal(
    first.begin(),
    first.end(),
    second.begin(),
    [](const auto& a, const auto& b) { return (*a.second == *b.second); }));
}

TEST_CASE("Node configuration retains operator file paths")
{
  const json input = {
    {"network", CCFConfig{}.network},
    {"node_certificate", {{"id_format", "did:key"}}},
    {"node_data_json_file", "not-loaded/node.json"},
    {"service_data_json_file", "not-loaded/service.json"},
    {"tick_interval", "25ms"},
    {"memory", {{"max_msg_size", "128MB"}}},
    {"snapshots", {{"tx_count", 42}}},
    {"command",
     {{"type", "Start"},
      {"service_certificate_file", "not-loaded/service.pem"},
      {"start",
       {{"members",
         {{{"certificate_file", "not-loaded/member.pem"},
           {"encryption_public_key_file", "not-loaded/member_enc.pem"},
           {"data_json_file", "not-loaded/member.json"},
           {"recovery_role", MemberRecoveryRole::Owner}}}},
        {"constitution_files", {"not-loaded/first.js", "not-loaded/second.js"}},
        {"initial_service_certificate_validity_days", 7},
        {"service_subject_name", "CN=Configured Service"},
        {"service_mldsa_parameter_set", "ML-DSA-87"}}},
      {"join",
       {{"target_rpc_address", "localhost:1234"},
        {"retry_timeout", "2s"},
        {"follow_redirect", false},
        {"fetch_recent_snapshot", false},
        {"fetch_snapshot_max_attempts", 5},
        {"fetch_snapshot_retry_interval", "3s"},
        {"fetch_snapshot_max_size", "20MB"},
        {"host_data_transparent_statement_path", "not-loaded/statement.cose"}}},
      {"recover",
       {{"previous_service_identity_file", "not-loaded/previous.pem"},
        {"previous_pq_service_identity_file", "not-loaded/previous_pq.pem"},
        {"initial_service_certificate_validity_days", 13},
        {"service_mldsa_parameter_set", "ML-DSA-44"}}}}}};

  auto config = input.get<CCFConfig>();
  CHECK(config.node_certificate.id_format == IdentityIdFormat::DIDKey);
  CHECK(config.command.type == StartType::Start);
  CHECK(
    config.command.start.members.front().certificate_file ==
    "not-loaded/member.pem");
  CHECK(
    config.command.start.members.front().recovery_role ==
    MemberRecoveryRole::Owner);
  CHECK(config.command.start.initial_service_certificate_validity_days == 7);
  CHECK(config.command.start.service_subject_name == "CN=Configured Service");
  CHECK(
    config.command.start.service_mldsa_parameter_set ==
    ccf::crypto::MLDSAParameterSet::ML_DSA_87);
  CHECK(config.snapshots.tx_count == 42);
  CHECK(config.memory.max_msg_size.count_bytes() == 128 * 1024 * 1024);
  CHECK(config.tick_interval.count_ms() == 25);

  const json runtime_node_data = {{"name", "runtime node data"}};
  const NodeConfigurationState state{config, runtime_node_data, {}, false};
  CHECK(state.node_data == runtime_node_data);
  CHECK(state.node_config.node_data_json_file == "not-loaded/node.json");
  CHECK(state.node_config.service_data_json_file == "not-loaded/service.json");

  for (const auto type :
       {StartType::Start, StartType::Join, StartType::Recover})
  {
    config.command.type = type;
    const auto encoded = json(config);
    const auto decoded = encoded.get<CCFConfig>();
    CHECK(decoded.command.type == type);
    CHECK(decoded.command.start == config.command.start);
    CHECK(decoded.command.join == config.command.join);
    CHECK(decoded.command.recover == config.command.recover);
    CHECK(json(decoded) == encoded);
    CHECK_FALSE(encoded.contains("startup_host_time"));
    CHECK_FALSE(encoded.contains("start"));
    CHECK_FALSE(encoded.contains("node_data"));
  }

  CHECK(config.command.join.target_rpc_address == "localhost:1234");
  CHECK(config.command.join.retry_timeout.count_ms() == 2000);
  CHECK_FALSE(config.command.join.follow_redirect);
  CHECK_FALSE(config.command.join.fetch_recent_snapshot);
  CHECK(config.command.join.fetch_snapshot_max_attempts == 5);
  CHECK(config.command.join.fetch_snapshot_retry_interval.count_ms() == 3000);
  CHECK(
    config.command.join.fetch_snapshot_max_size.count_bytes() ==
    20 * 1024 * 1024);
  CHECK(
    config.command.join.host_data_transparent_statement_path ==
    "not-loaded/statement.cose");
  CHECK(
    config.command.recover.previous_service_identity_file ==
    "not-loaded/previous.pem");
  CHECK(
    config.command.recover.previous_pq_service_identity_file ==
    "not-loaded/previous_pq.pem");
  CHECK(config.command.recover.initial_service_certificate_validity_days == 13);
  CHECK(
    config.command.recover.service_mldsa_parameter_set ==
    ccf::crypto::MLDSAParameterSet::ML_DSA_44);

  const auto defaults = json{
    {"network", CCFConfig{}.network},
    {"command",
     {{"type", "Join"}}}}.get<CCFConfig>();
  CHECK(defaults.command.join.retry_timeout.count_ms() == 1000);
  CHECK(defaults.command.join.follow_redirect);
  CHECK(defaults.node_certificate.id_format == IdentityIdFormat::SHA256);
  CHECK(defaults.command.join.fetch_recent_snapshot);
  CHECK(
    defaults.command.recover.initial_service_certificate_validity_days == 1);
  CHECK(
    defaults.command.start.service_mldsa_parameter_set ==
    ccf::crypto::MLDSAParameterSet::ML_DSA_65);
  CHECK(
    defaults.command.recover.service_mldsa_parameter_set ==
    ccf::crypto::MLDSAParameterSet::ML_DSA_65);
}

TEST_CASE("Node configuration resolves ringbuffer-era limit aliases")
{
  const json base = {
    {"network", CCFConfig{}.network}, {"command", {{"type", "Join"}}}};
  const auto check_limits = [&](
                              const json& settings,
                              size_t read_size,
                              size_t pending_bytes,
                              size_t frame_size) {
    auto input = base;
    input.update(settings);
    const auto config = input.get<CCFConfig>();
    const auto check = [&](const CCFConfig& parsed) {
      CHECK(parsed.get_max_ledger_read_size() == read_size);
      CHECK(parsed.get_max_pending_append_bytes() == pending_bytes);
      CHECK(parsed.get_node_to_node_max_message_size() == frame_size);
    };
    check(config);
    const auto encoded = json(config);
    const auto decoded = encoded.get<CCFConfig>();
    check(decoded);
    CHECK(json(decoded) == encoded);
    CHECK(decoded.ledger == config.ledger);
    CHECK(decoded.node_to_node == config.node_to_node);
  };

  constexpr size_t mb = 1024 * 1024;
  check_limits(json::object(), 64 * mb, 16 * mb, 64 * mb);
  check_limits(
    {{"memory",
      {{"circuit_size", "3MB"},
       {"max_msg_size", "128MB"},
       {"max_fragment_size", "256KB"}}}},
    128 * mb,
    3 * mb,
    128 * mb);
  check_limits(
    {{"ledger", {{"max_read_size", "96MB"}, {"max_pending_append_bytes", "0"}}},
     {"node_to_node", {{"max_message_size", "48MB"}}}},
    96 * mb,
    0,
    48 * mb);
  check_limits(
    {{"memory", {{"circuit_size", "3MB"}, {"max_msg_size", "128MB"}}},
     {"ledger",
      {{"max_read_size", "64MB"}, {"max_pending_append_bytes", "16MB"}}},
     {"node_to_node", {{"max_message_size", "64MB"}}}},
    64 * mb,
    16 * mb,
    64 * mb);
  check_limits(
    {{"memory", {{"max_msg_size", "128MB"}}},
     {"ledger", {{"max_read_size", "32MB"}}}},
    32 * mb,
    16 * mb,
    128 * mb);
  check_limits(
    {{"memory", {{"max_msg_size", "128MB"}}},
     {"node_to_node", {{"max_message_size", "32MB"}}}},
    128 * mb,
    16 * mb,
    32 * mb);
}

TEST_CASE("Genesis request retains resolved data on the wire")
{
  CreateNetworkNodeToNode::GenesisInfo genesis;
  genesis.members.emplace_back(member_cert);
  genesis.constitution = "export function validate() { return true; }";
  genesis.service_configuration.recovery_threshold = 1;

  const json encoded = genesis;
  CHECK(encoded.size() == 3);
  CHECK(encoded["members"] == json(genesis.members));
  CHECK(encoded["constitution"] == genesis.constitution);
  CHECK(
    encoded["service_configuration"] == json(genesis.service_configuration));
  CHECK(encoded.get<CreateNetworkNodeToNode::GenesisInfo>() == genesis);
}

namespace
{
  struct ScopedTempDir
  {
    std::filesystem::path path;

    ScopedTempDir()
    {
      auto pattern =
        (std::filesystem::temp_directory_path() / "ccf_startup_inputs_XXXXXX")
          .string();
      REQUIRE(mkdtemp(pattern.data()) != nullptr);
      path = pattern;
    }

    ~ScopedTempDir()
    {
      std::error_code ec;
      std::filesystem::remove_all(path, ec);
    }
  };

  std::string write_test_file(
    const ScopedTempDir& dir,
    const std::string& name,
    const std::string& contents)
  {
    const auto path = (dir.path / name).string();
    std::ofstream f(path, std::ios::binary);
    f << contents;
    f.close();
    REQUIRE(f.good());
    return path;
  }

  std::shared_ptr<::http::HttpRpcContext> file_range_response(
    const std::string& path,
    llhttp_method verb,
    const ccf::http::HeaderMap& headers)
  {
    ::http::Request request("/node/file", verb);
    for (const auto& [name, value] : headers)
    {
      request.set_header(name, value);
    }
    const auto session = std::make_shared<ccf::SessionContext>(
      ccf::InvalidSessionId, std::vector<uint8_t>{});
    auto rpc_ctx = ccf::make_rpc_context(session, request.build_request());
    ccf::endpoints::CommandEndpointContext ctx(rpc_ctx);
    std::ifstream f(path, std::ios::binary);
    REQUIRE(f.is_open());
    rpc_ctx->set_response_header("x-file", "test-file");
    ccf::node::fill_range_response_from_file(ctx, f);
    return rpc_ctx;
  }

  // This file is built with DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS,
  // which compiles out the CHECK_THROWS assertions, so catch explicitly.
  template <typename F>
  std::string logic_error_message(const F& f)
  {
    try
    {
      f();
    }
    catch (const std::logic_error& e)
    {
      return e.what();
    }
    return "";
  }
}

TEST_CASE("Startup inputs are read from files")
{
  const ScopedTempDir dir;
  const auto encryption_key =
    ccf::crypto::make_rsa_key_pair()->public_key_pem();

  CCFConfig::Command::Start start;
  start.members.push_back(
    {write_test_file(dir, "member0_cert.pem", member_cert.str()),
     write_test_file(dir, "member0_enc_pubk.pem", encryption_key.str()),
     write_test_file(dir, "member0_data.json", R"({"is_operator": true})"),
     MemberRecoveryRole::Owner});
  start.members.push_back(
    {write_test_file(dir, "member1_cert.pem", member_cert.str())});
  ParsedMemberInfo did_member;
  did_member.did_key = ccf::crypto::did_key_from_public_key_der(
    ccf::crypto::make_verifier(member_cert)->public_key_der());
  start.members.push_back(did_member);
  start.constitution_files = {
    write_test_file(dir, "first.js", "first"),
    write_test_file(dir, "second.js", "second")};
  start.service_configuration.recovery_threshold = 1;

  const auto genesis = resolve_genesis_info(start);
  REQUIRE(genesis.members.size() == 3);
  CHECK(genesis.members[0].cert == member_cert);
  CHECK(genesis.members[0].encryption_pub_key == encryption_key);
  CHECK(genesis.members[0].member_data == json{{"is_operator", true}});
  CHECK(genesis.members[0].recovery_role == MemberRecoveryRole::Owner);
  CHECK(genesis.members[1].cert == member_cert);
  CHECK_FALSE(genesis.members[1].encryption_pub_key.has_value());
  CHECK(genesis.members[1].member_data.is_null());
  CHECK_FALSE(genesis.members[1].recovery_role.has_value());
  CHECK(genesis.members[2].cert.empty());
  CHECK(genesis.members[2].did_key == did_member.did_key);
  auto conflicting = start;
  conflicting.members[2].certificate_file = "must-not-be-read.pem";
  CHECK_THROWS_AS(resolve_genesis_info(conflicting), std::logic_error);
  CHECK(genesis.constitution == "first\nsecond");
  CHECK(genesis.service_configuration == start.service_configuration);

  {
    INFO("Empty member data is rejected, empty node or service data is null");
    const auto empty_file = write_test_file(dir, "empty.json", "");
    CHECK(read_startup_json(empty_file, "service data", true).is_null());
    auto empty_member_data = start;
    empty_member_data.members[0].data_json_file = empty_file;
    CHECK(
      logic_error_message([&]() { resolve_genesis_info(empty_member_data); })
        .starts_with(
          std::format("Could not parse member data from {}:", empty_file)));
  }

  {
    INFO("Malformed JSON names the input");
    const auto malformed_file = write_test_file(dir, "malformed.json", "{");
    CHECK(logic_error_message(
            [&]() { read_startup_json(malformed_file, "node data", true); })
            .starts_with(std::format(
              "Could not parse node data from {}:", malformed_file)));
  }

  {
    INFO("Missing or unreadable files name the input");
    const auto missing_file = (dir.path / "missing.pem").string();
    CHECK(
      logic_error_message(
        [&]() { read_startup_file(missing_file, "service certificate"); }) ==
      std::format("Could not read service certificate from {}", missing_file));
    CHECK(
      logic_error_message(
        [&]() { read_startup_file(dir.path.string(), "constitution"); }) ==
      std::format("Could not read constitution from {}", dir.path.string()));
    auto missing_constitution = start;
    missing_constitution.constitution_files.push_back(missing_file);
    CHECK(
      logic_error_message([&]() {
        resolve_genesis_info(missing_constitution);
      }) == std::format("Could not read constitution from {}", missing_file));
  }
}

TEST_CASE("Startup inputs are resolved by start type")
{
  const ScopedTempDir dir;
  const auto missing_file = (dir.path / "missing").string();
  const auto bytes = [](const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
  };
  const auto resolve = [](const CCFConfig& config, StartType type) {
    StartupInputs inputs;
    const auto error = logic_error_message(
      [&]() { inputs = resolve_startup_inputs(config, type); });
    CHECK(error == "");
    return inputs;
  };

  CCFConfig config;
  config.node_data_json_file =
    write_test_file(dir, "node_data.json", R"({"node": 1})");
  config.service_data_json_file =
    write_test_file(dir, "service_data.json", R"({"service": 2})");
  config.command.service_certificate_file =
    write_test_file(dir, "service_cert.pem", "service certificate");
  config.command.start.members.push_back(
    {write_test_file(dir, "member_cert.pem", member_cert.str())});
  config.command.start.constitution_files = {
    write_test_file(dir, "constitution.js", "constitution")};
  config.command.recover.previous_service_identity_file =
    write_test_file(dir, "previous_identity.pem", "previous identity");

  {
    INFO("Start reads node data, service data and genesis inputs");
    const auto inputs = resolve(config, StartType::Start);
    CHECK(inputs.node_data == json{{"node", 1}});
    CHECK(inputs.service_data == json{{"service", 2}});
    REQUIRE(inputs.genesis_info.has_value());
    CHECK(inputs.genesis_info->members.size() == 1);
    CHECK(inputs.genesis_info->constitution == "constitution");
    CHECK(inputs.join_service_cert.empty());
    CHECK_FALSE(inputs.previous_service_identity.has_value());
  }

  {
    INFO("Recover reads node data, service data and the previous identity");
    const auto inputs = resolve(config, StartType::Recover);
    CHECK(inputs.node_data == json{{"node", 1}});
    CHECK(inputs.service_data == json{{"service", 2}});
    CHECK_FALSE(inputs.genesis_info.has_value());
    CHECK(inputs.join_service_cert.empty());
    CHECK(inputs.previous_service_identity == bytes("previous identity"));
    CHECK_FALSE(inputs.previous_pq_service_identity.has_value());

    auto pq_config = config;
    pq_config.command.recover.previous_pq_service_identity_file =
      write_test_file(dir, "previous_pq_identity.pem", "previous PQ identity");
    CHECK(
      resolve(pq_config, StartType::Recover).previous_pq_service_identity ==
      bytes("previous PQ identity"));
    CHECK_FALSE(resolve(pq_config, StartType::Join)
                  .previous_pq_service_identity.has_value());

    pq_config.command.recover.previous_pq_service_identity_file = missing_file;
    CHECK(
      logic_error_message(
        [&]() { resolve_startup_inputs(pq_config, StartType::Recover); }) ==
      std::format(
        "Could not read previous PQ service identity from {}", missing_file));
  }

  {
    INFO("Join reads node data and the service certificate only");
    auto join_config = config;
    join_config.service_data_json_file = missing_file;
    join_config.command.start.constitution_files = {missing_file};
    join_config.command.recover.previous_service_identity_file = missing_file;
    const auto inputs = resolve(join_config, StartType::Join);
    CHECK(inputs.node_data == json{{"node", 1}});
    CHECK(inputs.service_data.is_null());
    CHECK_FALSE(inputs.genesis_info.has_value());
    CHECK(inputs.join_service_cert == bytes("service certificate"));
    CHECK_FALSE(inputs.join_pq_service_cert.has_value());
    CHECK_FALSE(inputs.previous_service_identity.has_value());

    join_config.command.join.pq_service_certificate_file =
      write_test_file(dir, "pq_service_cert.pem", "PQ service certificate");
    CHECK(
      resolve(join_config, StartType::Join).join_pq_service_cert ==
      bytes("PQ service certificate"));
    join_config.command.join.pq_service_certificate_file = missing_file;
    CHECK(
      logic_error_message(
        [&]() { resolve_startup_inputs(join_config, StartType::Join); }) ==
      std::format(
        "Could not read ML-DSA service certificate from {}", missing_file));
  }

  {
    INFO("Inputs required by the start type must be readable");
    auto no_identity = config;
    no_identity.command.recover.previous_service_identity_file = "";
    CHECK(
      logic_error_message(
        [&]() { resolve_startup_inputs(no_identity, StartType::Recover); }) ==
      "Recovery requires the certificate of the previous service identity");

    auto no_service_cert = config;
    no_service_cert.command.service_certificate_file = missing_file;
    CHECK(
      logic_error_message(
        [&]() { resolve_startup_inputs(no_service_cert, StartType::Join); }) ==
      std::format("Could not read service certificate from {}", missing_file));

    auto no_service_data = config;
    no_service_data.service_data_json_file = missing_file;
    for (const auto type : {StartType::Start, StartType::Recover})
    {
      CHECK(
        logic_error_message([&]() {
          resolve_startup_inputs(no_service_data, type);
        }) == std::format("Could not read service data from {}", missing_file));
    }

    auto no_node_data = config;
    no_node_data.node_data_json_file = missing_file;
    for (const auto type :
         {StartType::Start, StartType::Join, StartType::Recover})
    {
      CHECK(
        logic_error_message([&]() {
          resolve_startup_inputs(no_node_data, type);
        }) == std::format("Could not read node data from {}", missing_file));
    }
  }
}

TEST_CASE("A joined service signs with the keys of the operator's certificates")
{
  const auto matches = [](
                         const NetworkIdentity& service,
                         const ccf::crypto::Pem& cert,
                         const std::optional<ccf::crypto::Pem>& pq_cert) {
    return received_identity_matches_configured(
      service,
      cert.raw(),
      pq_cert.has_value() ? std::make_optional(pq_cert->raw()) : std::nullopt);
  };

  const auto service = make_test_network_ident();
  const auto other_service = make_test_network_ident();
  REQUIRE(service->pq_cert.has_value());

  {
    INFO("The ML-DSA certificate is optional");
    CHECK(matches(*service, service->cert, std::nullopt));
    CHECK(matches(*service, service->cert, service->pq_cert));
  }

  {
    INFO("Renewed certificates have the same keys");
    const auto renewed_cert = service->renew_certificate(valid_from, 10);
    const auto renewed_pq_cert = service->renew_pq_certificate(valid_from, 10);
    REQUIRE(renewed_cert != service->cert);
    REQUIRE(renewed_pq_cert.has_value());
    REQUIRE(renewed_pq_cert != service->pq_cert);
    CHECK(matches(*service, renewed_cert, renewed_pq_cert));

    auto renewed_service = *service;
    renewed_service.cert = renewed_cert;
    renewed_service.pq_cert = renewed_pq_cert;
    CHECK(matches(renewed_service, service->cert, service->pq_cert));
  }

  {
    INFO("Either certificate of another service is a mismatch");
    CHECK_FALSE(matches(*service, other_service->cert, std::nullopt));
    CHECK_FALSE(matches(*service, other_service->cert, service->pq_cert));
    CHECK_FALSE(matches(*service, service->cert, other_service->pq_cert));
  }

  {
    INFO("An ML-DSA certificate requires an ML-DSA identity");
    auto classical_service = *service;
    classical_service.pq_priv_key.reset();
    classical_service.pq_cert.reset();
    CHECK(matches(classical_service, service->cert, std::nullopt));
    CHECK_FALSE(matches(classical_service, service->cert, service->pq_cert));
  }

  {
    INFO("A received certificate must be for the received key");
    auto other_cert = *service;
    other_cert.cert = other_service->cert;
    CHECK_FALSE(matches(other_cert, service->cert, std::nullopt));
    CHECK_FALSE(matches(other_cert, service->cert, service->pq_cert));

    auto other_pq_cert = *service;
    other_pq_cert.pq_cert = other_service->pq_cert;
    CHECK_FALSE(matches(other_pq_cert, service->cert, std::nullopt));
    CHECK_FALSE(matches(other_pq_cert, service->cert, service->pq_cert));
  }

  {
    INFO("An ML-DSA key and its certificate are received together");
    auto without_pq_cert = *service;
    without_pq_cert.pq_cert.reset();
    CHECK_FALSE(matches(without_pq_cert, service->cert, std::nullopt));
    CHECK_FALSE(matches(without_pq_cert, service->cert, service->pq_cert));

    auto without_pq_key = *service;
    without_pq_key.pq_priv_key.reset();
    CHECK_FALSE(matches(without_pq_key, service->cert, std::nullopt));
    CHECK_FALSE(matches(without_pq_key, service->cert, service->pq_cert));
  }
}

TEST_CASE("Self certificate authentication")
{
  NetworkState network;
  auto tx = network.tables->create_tx();
  StubNodeContext context;
  SelfCertAuthnPolicy policy(context);
  CHECK(policy.get_security_scheme_name() == "self_cert");

  const auto self_kp = ccf::crypto::make_ec_key_pair();
  const auto self_cert = self_kp->self_sign("CN=Self", valid_from, valid_to);
  const auto self_der = ccf::crypto::make_verifier(self_cert)->cert_der();
  std::string error_reason;
  const auto authenticate = [&](const std::vector<uint8_t>& cert) {
    error_reason.clear();
    auto session =
      std::make_shared<ccf::SessionContext>(ccf::InvalidSessionId, cert);
    ::http::Request request("/node/create", HTTP_POST);
    auto rpc_ctx = ccf::make_rpc_context(session, request.build_request());
    return policy.authenticate(tx, rpc_ctx, error_reason);
  };

  CHECK(authenticate(self_der) == nullptr);
  CHECK(error_reason == "Only the node itself can call this endpoint.");

  context.node_id = ccf::compute_node_id_from_kp(self_kp);
  CHECK(!tx.ro(network.nodes)->has(context.node_id));
  const auto identity = authenticate(self_der);
  REQUIRE(identity != nullptr);
  const auto* cert_identity =
    dynamic_cast<const AnyCertAuthnIdentity*>(identity.get());
  REQUIRE(cert_identity != nullptr);
  CHECK(cert_identity->cert == self_der);
  CHECK(error_reason.empty());

  CHECK(authenticate(self_cert.raw()) != nullptr);

  const auto issuer = make_test_network_ident();
  const auto endorsed_cert = ccf::crypto::create_endorsed_cert(
    self_kp->create_csr("CN=Self"),
    valid_from,
    valid_to,
    issuer->priv_key,
    issuer->cert);
  CHECK(authenticate(endorsed_cert.raw()) != nullptr);

  const auto other_kp = ccf::crypto::make_ec_key_pair();
  const auto other_cert = other_kp->self_sign("CN=Self", valid_from, valid_to);
  CHECK(authenticate(other_cert.raw()) == nullptr);
  CHECK(error_reason == "Only the node itself can call this endpoint.");

  NodeInfo other_node;
  other_node.status = NodeStatus::TRUSTED;
  tx.rw(network.nodes)->put(ccf::compute_node_id_from_kp(other_kp), other_node);
  CHECK(authenticate(other_cert.raw()) == nullptr);
  CHECK(error_reason == "Only the node itself can call this endpoint.");

  CHECK(authenticate({}) == nullptr);
  CHECK(error_reason == "No caller certificate");

  const auto expired_cert =
    self_kp->self_sign("CN=Self", "20200101000000Z", "20200102000000Z");
  CHECK(authenticate(expired_cert.raw()) == nullptr);
  CHECK(error_reason.contains("after certificate's Not After"));

  const auto future_from =
    ccf::ds::to_x509_time_string(std::chrono::system_clock::now() + 24h);
  const auto future_cert = self_kp->self_sign(
    "CN=Self",
    future_from,
    ccf::crypto::compute_cert_valid_to_string(future_from, 1));
  CHECK(authenticate(future_cert.raw()) == nullptr);
  CHECK(error_reason.contains("before certificate's Not Before"));
}

TEST_CASE("Node state is explicitly nontransactional metadata")
{
  class MinimalNodeState : public ccf::AbstractNodeState
  {
    ccf::CCFConfig config = {};
    nlohmann::json node_data = nullptr;

  public:
    void transition_service_to_open(
      ccf::kv::Tx&, AbstractGovernanceEffects::ServiceIdentities) override
    {
      throw std::logic_error("Unimplemented");
    }

    bool rekey_ledger(ccf::kv::Tx&) override
    {
      throw std::logic_error("Unimplemented");
    }

    void activate_pq_service_identity(
      ccf::kv::Tx&, const std::string&, size_t) override
    {
      throw std::logic_error("Unimplemented");
    }

    void trigger_recovery_shares_refresh(ccf::kv::Tx&) override
    {
      throw std::logic_error("Unimplemented");
    }

    void trigger_ledger_chunk(ccf::kv::Tx&) override
    {
      throw std::logic_error("Unimplemented");
    }

    void trigger_snapshot(ccf::kv::Tx&) override
    {
      throw std::logic_error("Unimplemented");
    }

    [[nodiscard]] bool is_in_initialised_state() const override
    {
      return false;
    }

    [[nodiscard]] bool is_part_of_public_network() const override
    {
      return false;
    }

    [[nodiscard]] bool is_primary() const override
    {
      return false;
    }

    bool can_replicate() override
    {
      return false;
    }

    std::optional<ccf::NodeId> get_primary() override
    {
      return std::nullopt;
    }

    [[nodiscard]] bool is_reading_public_ledger() const override
    {
      return false;
    }

    [[nodiscard]] bool is_reading_private_ledger() const override
    {
      return false;
    }

    [[nodiscard]] bool is_part_of_network() const override
    {
      return false;
    }

    ccf::kv::Version get_last_recovered_signed_idx() override
    {
      return 0;
    }

    void initiate_private_recovery(ccf::kv::Tx&) override
    {
      throw std::logic_error("Unimplemented");
    }

    ExtendedState state() override
    {
      return {NodeStartupState::uninitialized, std::nullopt, std::nullopt};
    }

    QuoteVerificationResult verify_quote(
      ccf::kv::ReadOnlyTx&,
      const QuoteInfo&,
      const std::vector<uint8_t>&,
      pal::PlatformAttestationMeasurement&,
      const std::optional<std::vector<uint8_t>>&,
      std::shared_ptr<NetworkIdentitySubsystemInterface>) override
    {
      throw std::logic_error("Unimplemented");
    }

    ccf::kv::Version get_startup_snapshot_seqno() override
    {
      return 0;
    }

    std::optional<SnapshotVerificationInfo>
    get_recovery_snapshot_verification_info(
      std::optional<ccf::kv::Version> /*startup_seqno*/) override
    {
      return std::nullopt;
    }

    SessionMetrics get_session_metrics() override
    {
      return {};
    }

    ccf::crypto::Pem get_self_signed_certificate() override
    {
      return {};
    }

    const ccf::COSESignaturesConfig& get_cose_signatures_config() override
    {
      throw std::logic_error("Unimplemented");
    }

    RecoveryDecisionProtocolSubsystem& get_recovery_decision_protocol() override
    {
      throw std::logic_error("Unimplemented");
    }

    void shuffle_sealed_shares(ccf::kv::Tx&) override
    {
      throw std::logic_error("Unimplemented");
    }

    [[nodiscard]] const ccf::CCFConfig& get_node_config() const override
    {
      return config;
    }

    [[nodiscard]] const nlohmann::json& get_node_data() const override
    {
      return node_data;
    }

    void stop_notice() override {}

    bool has_received_stop_notice() override
    {
      return false;
    }

    bool is_member_frontend_open() override
    {
      return false;
    }

    bool is_user_frontend_open() override
    {
      return false;
    }

    [[nodiscard]] bool is_accessible_to_members() const override
    {
      return false;
    }

    std::shared_ptr<ccf::kv::Store> get_store() override
    {
      return nullptr;
    }
  };

  class RollbackingStore : public ccf::kv::Store
  {
  public:
    std::function<void()> on_signature_lookup = nullptr;

    std::shared_ptr<ccf::kv::AbstractMap> get_map(
      ccf::kv::Version version, const std::string& name) override
    {
      if (name == Tables::SIGNATURES && on_signature_lookup != nullptr)
      {
        auto callback = std::exchange(on_signature_lookup, nullptr);
        callback();
      }
      return ccf::kv::Store::get_map(version, name);
    }
  };

  NetworkState network;
  auto store = std::make_shared<RollbackingStore>();
  network.tables = store;
  network.tables->set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
  auto consensus = std::make_shared<ccf::kv::test::PrimaryStubConsensus>();
  network.tables->set_consensus(consensus);
  network.tables->initialise_term(2);

  auto publish_signature = [&](ccf::kv::Version reported_seqno) {
    const auto txid = network.tables->next_txid().value();
    auto tx = network.tables->create_reserved_tx(txid);
    tx.wo<ccf::Signatures>(Tables::SIGNATURES)
      ->put(
        ccf::PrimarySignature(ccf::kv::test::PrimaryNodeId, reported_seqno));
    tx.wo<ccf::SerialisedMerkleTree>(Tables::SERIALISED_MERKLE_TREE)->put({});
    auto info = tx.commit_reserved();
    REQUIRE(info.success == ccf::kv::CommitResult::SUCCESS);
    REQUIRE(
      network.tables->commit(
        txid,
        std::make_unique<ccf::kv::MovePendingTx>(
          std::move(info.data),
          std::move(info.claims_digest),
          std::move(info.commit_evidence_digest),
          std::move(info.hooks)),
        true) == ccf::kv::CommitResult::SUCCESS);
  };

  // Record a higher signed seqno in the KV so pre-readiness checks fail if
  // they accidentally read from the store instead of node progress metadata.
  constexpr ccf::kv::Version kv_signed_seqno = 99;
  publish_signature(kv_signed_seqno);

  MinimalNodeState node_state;
  StubNodeContext context;
  context.install_subsystem(std::make_shared<NodeConfigurationSubsystem>(
    node_state, NodeConfigurationSubsystem::InterfaceRegexes{}));
  TestNodeRpcFrontend frontend(network, context);
  frontend.open();

  ::http::Request request("state", HTTP_GET);
  auto session = std::make_shared<ccf::SessionContext>(
    ccf::InvalidSessionId, std::vector<uint8_t>{});
  auto rpc_ctx = ccf::make_rpc_context(session, request.build_request());
  const auto endpoint =
    frontend.get_node_endpoints().find_endpoint_without_kv(*rpc_ctx);
  REQUIRE(endpoint != nullptr);
  CHECK(
    endpoint->execution_mode == ccf::endpoints::EndpointExecutionMode::Command);
  CHECK(
    endpoint->properties.forwarding_required ==
    ccf::endpoints::ForwardingRequired::Never);
  CHECK(endpoint->authn_policies.empty());

  for (const auto readiness :
       {ccf::kv::StoreReadiness::Unavailable,
        ccf::kv::StoreReadiness::InstallingSnapshot})
  {
    network.tables->set_readiness(readiness);
    context.node_operation->extended_state = {
      NodeStartupState::readingPublicLedger, std::nullopt, std::nullopt};

    for (const auto& [recovered, startup, expected] : std::vector<
           std::tuple<ccf::kv::Version, ccf::kv::Version, ccf::kv::Version>>{
           {25, 10, 25}, {10, 40, 40}})
    {
      context.node_operation->last_recovered_signed_idx = recovered;
      context.node_operation->startup_snapshot_seqno = startup;

      const auto response =
        frontend_process(frontend, nullptr, "state", {}, HTTP_GET);
      REQUIRE(response.status == HTTP_STATUS_OK);
      CHECK_FALSE(response.headers.contains(ccf::http::headers::CCF_TX_ID));

      const auto out = parse_response_body<GetState::Out>(response);
      CHECK(out.state == NodeStartupState::readingPublicLedger);
      CHECK(out.startup_seqno == startup);
      CHECK(out.last_signed_seqno == expected);
    }
  }

  network.tables->set_readiness(ccf::kv::StoreReadiness::Ready);
  context.node_operation->extended_state = {
    NodeStartupState::partOfNetwork, std::nullopt, std::nullopt};
  context.node_operation->last_recovered_signed_idx = 0;
  context.node_operation->startup_snapshot_seqno = 10;

  const auto response =
    frontend_process(frontend, nullptr, "state", {}, HTTP_GET);
  REQUIRE(response.status == HTTP_STATUS_OK);
  CHECK_FALSE(response.headers.contains(ccf::http::headers::CCF_TX_ID));
  const auto out = parse_response_body<GetState::Out>(response);
  CHECK(out.state == NodeStartupState::partOfNetwork);
  CHECK(out.startup_seqno == 10);
  CHECK(out.last_signed_seqno == kv_signed_seqno);

  // Regression: if readiness flips to Ready after RpcFrontend enters
  // process_command_without_kv(), a concurrent rollback during get_state()'s
  // signature lookup throws CompactedVersionConflict (not a std::exception).
  // The frontend must catch and retry it rather than terminating the node.
  constexpr ccf::kv::Version post_rollback_seqno = 105;
  bool transitioned_to_ready = false;
  bool rollback_triggered = false;
  network.tables->set_readiness(ccf::kv::StoreReadiness::Unavailable);
  context.node_operation->on_state = [&]() {
    transitioned_to_ready = true;
    network.tables->set_readiness(ccf::kv::StoreReadiness::Ready);
    context.node_operation->on_state = nullptr;
  };
  store->on_signature_lookup = [&]() {
    rollback_triggered = true;
    network.tables->rollback({2, 0}, 3);
    consensus->view_history.rollback(0);
    consensus->flush();
    publish_signature(post_rollback_seqno);
  };

  const auto raced_response =
    frontend_process(frontend, nullptr, "state", {}, HTTP_GET);
  CHECK(transitioned_to_ready);
  CHECK(rollback_triggered);
  REQUIRE(raced_response.status == HTTP_STATUS_OK);
  CHECK_FALSE(raced_response.headers.contains(ccf::http::headers::CCF_TX_ID));
  const auto raced_out = parse_response_body<GetState::Out>(raced_response);
  CHECK(raced_out.last_signed_seqno == post_rollback_seqno);
}

namespace
{
  class NoopRuntimeControl : public ccf::AbstractRuntimeControl
  {
  public:
    void report_stopped() override {}

    void report_fatal_error(const std::string&) override {}

    void request_restart() override {}
  };

  class NoopRPCSessions : public ccf::AbstractRPCSessions
  {
  public:
    bool reply_async(int64_t, bool, std::vector<uint8_t>&&) override
    {
      return true;
    }

    ccf::SessionMetrics get_session_metrics() override
    {
      return {};
    }

    void set_node_cert(
      const ccf::crypto::Pem&, const ccf::crypto::Pem&) override
    {}

    void set_network_cert(
      const ccf::crypto::Pem&, const ccf::crypto::Pem&) override
    {}

    void update_listening_interface_options(
      const ccf::NodeInfoNetwork&) override
    {}

    void set_custom_protocol_subsystem(
      std::shared_ptr<CustomProtocolSubsystem>) override
    {}

    void set_commit_callbacks_subsystem(
      std::shared_ptr<CommitCallbackSubsystem>) override
    {}
  };

  class RecordingLedgerSubsystem : public ccf::AbstractLedgerSubsystemInterface
  {
  public:
    std::atomic<::consensus::Index> last_get_range_from = 0;
    std::atomic<::consensus::Index> last_get_range_to = 0;

    bool init(::consensus::Index, ::consensus::Index) override
    {
      return true;
    }

    bool append(std::vector<uint8_t>&&, bool) override
    {
      return true;
    }

    bool truncate(::consensus::Index, bool) override
    {
      return true;
    }

    bool commit(::consensus::Index) override
    {
      return true;
    }

    bool open() override
    {
      return true;
    }

    bool get_range(
      ::consensus::Index from,
      ::consensus::Index to,
      ::consensus::LedgerRangeCallback&&) override
    {
      last_get_range_from.store(from);
      last_get_range_to.store(to);
      return true;
    }

    std::optional<std::filesystem::path> committed_ledger_path_with_idx(
      size_t) override
    {
      return std::nullopt;
    }

    std::optional<ccf::ledger::CommittedLedgerPrefixRange>
    committed_ledger_prefix_range_with_idx(size_t) override
    {
      return std::nullopt;
    }

    std::unique_ptr<ccf::AbstractCommittedLedgerPrefixReader>
    open_committed_ledger_prefix(size_t, size_t) override
    {
      return nullptr;
    }

    size_t get_init_idx() override
    {
      return 0;
    }

    void shutdown() override {}
  };

  class RealNodeStateContext : public ccf::AbstractNodeContext
  {
    ccf::NodeId node_id;

  public:
    explicit RealNodeStateContext(ccf::NodeState& node_state) :
      node_id(node_state.get_node_id())
    {
      install_subsystem(std::make_shared<ccf::NodeOperation>(node_state));
      install_subsystem(std::make_shared<StubGovernanceEffects>());
      install_subsystem(std::make_shared<StubNodeStateCache>());
      install_subsystem(std::make_shared<ccf::NodeConfigurationSubsystem>(
        node_state, NodeConfigurationSubsystem::InterfaceRegexes{}));
    }

    [[nodiscard]] ccf::NodeId get_node_id() const override
    {
      return node_id;
    }
  };

  class ProgressNodeOperation : public StubNodeOperation
  {
    const ccf::NodeStartupProgress& progress;

  public:
    explicit ProgressNodeOperation(const ccf::NodeStartupProgress& progress_) :
      progress(progress_)
    {}

    ExtendedState state() override
    {
      const auto snap = progress.snapshot();
      return {
        snap.state, snap.recovery_target_seqno, snap.last_recovered_seqno};
    }

    ccf::kv::Version get_startup_snapshot_seqno() override
    {
      return progress.get_startup_seqno();
    }

    ccf::kv::Version get_last_recovered_signed_idx() override
    {
      return progress.get_last_recovered_signed_idx();
    }
  };

  class ProgressNodeContext : public ccf::AbstractNodeContext
  {
    ccf::NodeId node_id;

  public:
    ProgressNodeContext(
      const ccf::NodeStartupProgress& progress, ccf::NodeState& node_state) :
      node_id(node_state.get_node_id())
    {
      install_subsystem(std::make_shared<ProgressNodeOperation>(progress));
      install_subsystem(std::make_shared<StubGovernanceEffects>());
      install_subsystem(std::make_shared<StubNodeStateCache>());
      install_subsystem(std::make_shared<ccf::NodeConfigurationSubsystem>(
        node_state, NodeConfigurationSubsystem::InterfaceRegexes{}));
    }

    [[nodiscard]] ccf::NodeId get_node_id() const override
    {
      return node_id;
    }
  };

  TResponse query_node_state_without_blocking(
    TestNodeRpcFrontend& frontend,
    const std::function<void()>& unblock_on_timeout)
  {
    std::packaged_task<TResponse()> task([&]() {
      return frontend_process(frontend, nullptr, "state", {}, HTTP_GET);
    });
    auto future = task.get_future();
    std::thread reader(std::move(task));

    const bool ready =
      future.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
    if (!ready)
    {
      unblock_on_timeout();
    }
    reader.join();
    REQUIRE(ready);
    return future.get();
  }

  struct SignedRecoverySnapshot
  {
    ccf::kv::Version seqno = ccf::kv::NoVersion;
    std::string service_cert_path;
  };

  SignedRecoverySnapshot write_signed_recovery_snapshot(
    const ScopedTempDir& dir)
  {
    auto service_kp = std::dynamic_pointer_cast<ccf::crypto::ECKeyPair_OpenSSL>(
      ccf::crypto::make_ec_key_pair());
    REQUIRE(service_kp != nullptr);
    const auto service_cert =
      service_kp->self_sign("CN=Previous service", valid_from, valid_to);

    ccf::kv::Store source_store;
    auto source_ledger_secrets = std::make_shared<ccf::LedgerSecrets>();
    source_ledger_secrets->init();
    source_store.set_encryptor(
      std::make_shared<ccf::NodeEncryptor>(source_ledger_secrets));
    source_store.set_consensus(
      std::make_shared<ccf::kv::test::PrimaryStubConsensus>());

    auto source_node_kp = ccf::crypto::make_ec_key_pair();
    auto source_history = std::make_shared<ccf::MerkleTxHistory>(
      source_store, ccf::kv::test::PrimaryNodeId, *source_node_kp);
    source_history->set_endorsed_certificate({});
    source_history->set_service_signing_identity(
      service_kp, nullptr, ccf::COSESignaturesConfig{});
    source_store.set_history(source_history);
    source_store.initialise_term(2);

    {
      auto tx = source_store.create_tx();
      tx.rw<ccf::kv::Map<std::string, std::string>>("public:test.snapshot")
        ->put("k", "v");
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    }

    source_history->emit_signature();
    const auto snapshot_seqno = source_store.current_version();
    REQUIRE(snapshot_seqno > 0);

    std::unique_ptr<ccf::kv::AbstractStore::AbstractSnapshot> snapshot =
      nullptr;
    {
      ccf::kv::ScopedStoreMapsLock maps_lock(&source_store);
      snapshot = source_store.snapshot_unsafe_maps(snapshot_seqno);
    }
    auto snapshot_bytes = source_store.serialise_snapshot(std::move(snapshot));

    const auto claims_digest =
      ccf::crypto::Sha256Hash(snapshot_bytes.data(), snapshot_bytes.size());
    const ccf::crypto::Sha256Hash write_set_digest(
      std::string("snapshot evidence write set"));
    const std::string commit_evidence =
      std::format("ce:2.{}:0123456789abcdef", snapshot_seqno + 1);
    const auto evidence_seqno = snapshot_seqno + 1;

    ccf::MerkleTreeHistory tree;
    for (ccf::kv::Version seqno = 1; seqno <= evidence_seqno + 1; ++seqno)
    {
      if (seqno == evidence_seqno)
      {
        tree.append(ccf::crypto::Sha256Hash(
          write_set_digest,
          ccf::crypto::Sha256Hash(commit_evidence),
          claims_digest));
      }
      else
      {
        tree.append(ccf::crypto::Sha256Hash(std::format("tx {}", seqno)));
      }
    }
    const auto root = tree.get_root();
    const std::vector<uint8_t> root_bytes(root.h.begin(), root.h.end());
    ccf::CoseSignatureMap cose_sigs;
    cose_sigs[ccf::IdentityType::CLASSICAL] = ccf::cose::sign_ledger(
      *service_kp,
      ccf::crypto::kid_from_key(service_kp->public_key_der()),
      0,
      "issuer",
      "subject",
      ccf::TxID{2, tree.end_index() + 1}.to_str(),
      root_bytes);

    const auto receipt = ccf::build_and_serialise_receipts(
      cose_sigs,
      tree.serialise(),
      evidence_seqno,
      write_set_digest,
      commit_evidence,
      claims_digest);
    snapshot_bytes.insert(snapshot_bytes.end(), receipt.begin(), receipt.end());

    const auto snapshot_path = dir.path /
      std::format("snapshot_{}_{}.committed", snapshot_seqno, evidence_seqno);
    std::ofstream out(snapshot_path, std::ios::binary);
    out.write(
      reinterpret_cast<const char*>(snapshot_bytes.data()),
      static_cast<std::streamsize>(snapshot_bytes.size()));
    out.close();
    REQUIRE(out.good());

    return {
      .seqno = snapshot_seqno,
      .service_cert_path =
        write_test_file(dir, "previous_service_cert.pem", service_cert.str())};
  }
}

TEST_CASE(
  "Node state does not block on NodeState::lock during snapshot installation")
{
  const ScopedTempDir dir;
  const auto recovery_snapshot = write_signed_recovery_snapshot(dir);

  ccf::pal::emit_virtual_measurement();

  struct VirtualAttestationCleanup
  {
    ~VirtualAttestationCleanup()
    {
      std::error_code ec;
      std::filesystem::remove(
        ccf::pal::virtual_attestation_path("measurement"), ec);
      std::filesystem::remove(
        ccf::pal::virtual_attestation_path("attestation"), ec);
    }
  } virtual_attestation_cleanup;

  NetworkState network;
  NoopRuntimeControl runtime_control;
  auto ledger_subsystem = std::make_shared<RecordingLedgerSubsystem>();
  auto rpc_sessions = std::make_shared<NoopRPCSessions>();
  NodeState node_state(
    nullptr,
    network,
    rpc_sessions,
    ccf::crypto::CurveID::SECP384R1,
    runtime_control,
    ledger_subsystem);

  RealNodeStateContext context(node_state);
  auto frontend = std::make_shared<TestNodeRpcFrontend>(network, context);
  auto rpc_map = std::make_shared<RPCMap>();
  rpc_map->register_frontend<ActorsType::nodes>(frontend);

  ccf::tasks::JobBoard job_board;
  node_state.initialize(
    ccf::consensus::Configuration{},
    rpc_map,
    rpc_sessions,
    nullptr,
    nullptr,
    100,
    1000,
    job_board,
    std::chrono::milliseconds(10));
  frontend->open();

  CCFConfig config;
  config.command.type = StartType::Recover;
  config.command.recover.previous_service_identity_file =
    recovery_snapshot.service_cert_path;
  config.snapshots.directory = dir.path.string();

  // Hold the store's maps_lock so NodeState::create(StartType::Recover) pauses
  // inside deserialise_public_snapshot_capturing() while holding
  // NodeState::lock and with StoreReadiness::InstallingSnapshot.
  std::optional<ccf::kv::ScopedStoreMapsLock<ccf::kv::Store*>> maps_lock;
  maps_lock.emplace(network.tables.get());

  std::atomic<bool> create_done = false;
  std::exception_ptr create_error;
  std::thread installer([&]() {
    try
    {
      std::ignore = node_state.create(StartType::Recover, config);
    }
    catch (...)
    {
      create_error = std::current_exception();
    }
    create_done.store(true, std::memory_order_release);
  });

  struct CleanupOnExit
  {
    std::optional<ccf::kv::ScopedStoreMapsLock<ccf::kv::Store*>>& maps_lock;
    std::thread& thread;
    NodeState& node_state;

    ~CleanupOnExit()
    {
      maps_lock.reset();
      if (thread.joinable())
      {
        thread.join();
      }
      node_state.shutdown();
    }
  } cleanup{
    .maps_lock = maps_lock, .thread = installer, .node_state = node_state};

  const auto deadline =
    std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (network.tables->get_readiness() !=
           ccf::kv::StoreReadiness::InstallingSnapshot &&
         !create_done.load(std::memory_order_acquire) &&
         std::chrono::steady_clock::now() < deadline)
  {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  REQUIRE_FALSE(create_done.load(std::memory_order_acquire));
  REQUIRE(
    network.tables->get_readiness() ==
    ccf::kv::StoreReadiness::InstallingSnapshot);

  // NodeState::lock is held by installer inside snapshot deserialisation;
  // GET /node/state must still return promptly with published progress.
  const auto response =
    query_node_state_without_blocking(*frontend, [&]() { maps_lock.reset(); });
  REQUIRE(response.status == HTTP_STATUS_OK);
  CHECK_FALSE(response.headers.contains(ccf::http::headers::CCF_TX_ID));

  const auto during_install = parse_response_body<GetState::Out>(response);
  CHECK(during_install.node_id == node_state.get_node_id());
  CHECK(during_install.state == NodeStartupState::initialized);
  CHECK(during_install.startup_seqno == recovery_snapshot.seqno);
  CHECK(during_install.last_signed_seqno == recovery_snapshot.seqno);
  CHECK_FALSE(during_install.recovery_target_seqno.has_value());
  CHECK_FALSE(during_install.last_recovered_seqno.has_value());

  maps_lock.reset();
  installer.join();
  REQUIRE(create_error == nullptr);

  CHECK(
    ledger_subsystem->last_get_range_from.load() ==
    recovery_snapshot.seqno + 1);

  const auto after_response =
    frontend_process(*frontend, nullptr, "state", {}, HTTP_GET);
  REQUIRE(after_response.status == HTTP_STATUS_OK);
  const auto after_install = parse_response_body<GetState::Out>(after_response);
  CHECK(after_install.state == NodeStartupState::readingPublicLedger);
  CHECK(after_install.startup_seqno == recovery_snapshot.seqno);
  CHECK(after_install.last_signed_seqno == recovery_snapshot.seqno);
}

TEST_CASE("NodeStartupProgress stays consistent across recovery transitions")
{
  NetworkState network;
  NoopRuntimeControl runtime_control;
  auto ledger_subsystem = std::make_shared<RecordingLedgerSubsystem>();
  NodeState node_state(
    nullptr,
    network,
    nullptr,
    ccf::crypto::CurveID::SECP384R1,
    runtime_control,
    ledger_subsystem);
  network.tables->set_readiness(ccf::kv::StoreReadiness::InstallingSnapshot);

  NodeStartupProgress progress("TestNode", NodeStartupState::uninitialized);
  ProgressNodeContext context(progress, node_state);
  TestNodeRpcFrontend frontend(network, context);
  frontend.open();

  // Joiner installing a snapshot.
  progress.advance(NodeStartupState::pending);
  progress.set_startup_seqno(30);
  progress.set_last_recovered_signed_idx(50);

  {
    const auto response =
      frontend_process(frontend, nullptr, "state", {}, HTTP_GET);
    REQUIRE(response.status == HTTP_STATUS_OK);
    const auto out = parse_response_body<GetState::Out>(response);
    CHECK(out.state == NodeStartupState::pending);
    CHECK(out.startup_seqno == 30);
    CHECK(out.last_signed_seqno == 50);
    CHECK_FALSE(out.recovery_target_seqno.has_value());
    CHECK_FALSE(out.last_recovered_seqno.has_value());
  }

  // Public ledger recovery advancing last_recovered_signed_idx.
  progress.advance(NodeStartupState::readingPublicLedger);
  progress.set_startup_seqno(60);
  progress.set_last_recovered_signed_idx(75);

  {
    const auto response =
      frontend_process(frontend, nullptr, "state", {}, HTTP_GET);
    REQUIRE(response.status == HTTP_STATUS_OK);
    const auto out = parse_response_body<GetState::Out>(response);
    CHECK(out.state == NodeStartupState::readingPublicLedger);
    CHECK(out.startup_seqno == 60);
    CHECK(out.last_signed_seqno == 75);
  }

  // Private ledger recovery reports consistent target and progress and
  // reflects rollback and completion.
  progress.advance_to_reading_private_ledger(120, 60);
  {
    const auto response =
      frontend_process(frontend, nullptr, "state", {}, HTTP_GET);
    REQUIRE(response.status == HTTP_STATUS_OK);
    const auto out = parse_response_body<GetState::Out>(response);
    CHECK(out.state == NodeStartupState::readingPrivateLedger);
    CHECK(out.recovery_target_seqno == 120);
    CHECK(out.last_recovered_seqno == 60);
  }

  progress.publish_private_recovery_progress(95);
  {
    const auto response =
      frontend_process(frontend, nullptr, "state", {}, HTTP_GET);
    REQUIRE(response.status == HTTP_STATUS_OK);
    const auto out = parse_response_body<GetState::Out>(response);
    CHECK(out.state == NodeStartupState::readingPrivateLedger);
    CHECK(out.recovery_target_seqno == 120);
    CHECK(out.last_recovered_seqno == 95);
  }

  // Rollback updates published private recovery progress downward.
  progress.publish_private_recovery_progress(90);
  {
    const auto response =
      frontend_process(frontend, nullptr, "state", {}, HTTP_GET);
    REQUIRE(response.status == HTTP_STATUS_OK);
    const auto out = parse_response_body<GetState::Out>(response);
    CHECK(out.state == NodeStartupState::readingPrivateLedger);
    CHECK(out.recovery_target_seqno == 120);
    CHECK(out.last_recovered_seqno == 90);
  }

  // Leaving readingPrivateLedger clears private recovery progress fields.
  progress.advance(NodeStartupState::partOfNetwork);
  {
    const auto response =
      frontend_process(frontend, nullptr, "state", {}, HTTP_GET);
    REQUIRE(response.status == HTTP_STATUS_OK);
    const auto out = parse_response_body<GetState::Out>(response);
    CHECK(out.state == NodeStartupState::partOfNetwork);
    CHECK_FALSE(out.recovery_target_seqno.has_value());
    CHECK_FALSE(out.last_recovered_seqno.has_value());
  }
}

TEST_CASE("Concurrent state transitions preserve private recovery publication")
{
  NodeStartupProgress progress("TestNode", NodeStartupState::uninitialized);

  constexpr size_t iterations = 1000;
  constexpr ccf::kv::Version target_seqno = 120;
  constexpr ccf::kv::Version initial_recovered_seqno = 60;

  std::atomic<bool> done = false;
  std::atomic<bool> invariant_violated = false;
  std::barrier start_barrier(3);
  std::barrier end_barrier(3);

  std::thread poller([&]() {
    while (!done.load(std::memory_order_acquire))
    {
      const auto snap = progress.snapshot();
      if (snap.state == NodeStartupState::readingPrivateLedger)
      {
        if (
          !snap.recovery_target_seqno.has_value() ||
          !snap.last_recovered_seqno.has_value() ||
          *snap.recovery_target_seqno != target_seqno ||
          *snap.last_recovered_seqno != initial_recovered_seqno)
        {
          invariant_violated.store(true, std::memory_order_relaxed);
        }
      }
      else if (
        snap.recovery_target_seqno.has_value() ||
        snap.last_recovered_seqno.has_value())
      {
        invariant_violated.store(true, std::memory_order_relaxed);
      }
      std::ignore = progress.get_startup_seqno();
      std::ignore = progress.get_last_recovered_signed_idx();
    }
  });

  std::thread join_thread([&]() {
    while (true)
    {
      start_barrier.arrive_and_wait();
      if (done.load(std::memory_order_acquire))
      {
        return;
      }
      progress.advance(NodeStartupState::partOfPublicNetwork);
      end_barrier.arrive_and_wait();
    }
  });

  std::thread commit_thread([&]() {
    while (true)
    {
      start_barrier.arrive_and_wait();
      if (done.load(std::memory_order_acquire))
      {
        return;
      }
      size_t spins = 0;
      while (!progress.check(NodeStartupState::partOfPublicNetwork))
      {
        if ((++spins & 0x3FFU) == 0)
        {
          std::this_thread::yield();
        }
      }
      progress.advance_to_reading_private_ledger(
        target_seqno, initial_recovered_seqno);
      end_barrier.arrive_and_wait();
    }
  });

  bool lost_private_recovery_state = false;
  for (size_t i = 0; i < iterations; ++i)
  {
    progress.advance(NodeStartupState::pending);
    progress.set_startup_seqno(i);
    progress.set_last_recovered_signed_idx(i);
    start_barrier.arrive_and_wait();
    end_barrier.arrive_and_wait();

    const auto final_snap = progress.snapshot();
    if (
      !progress.check(NodeStartupState::readingPrivateLedger) ||
      final_snap.state != NodeStartupState::readingPrivateLedger ||
      final_snap.recovery_target_seqno != target_seqno ||
      final_snap.last_recovered_seqno != initial_recovered_seqno)
    {
      lost_private_recovery_state = true;
      break;
    }
  }

  done.store(true, std::memory_order_release);
  start_barrier.arrive_and_wait();
  join_thread.join();
  commit_thread.join();
  poller.join();

  CHECK_FALSE(lost_private_recovery_state);
  CHECK_FALSE(invariant_violated.load());
}

TEST_CASE("Pending-node cleanup uses renewed client certificates")
{
  NetworkState network;
  network.tables->set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
  StubNodeContext context;
  context.install_subsystem(std::make_shared<StubNodeConfiguration>());

  const auto self_kp = ccf::crypto::make_ec_key_pair();
  context.node_id = ccf::compute_node_id_from_kp(self_kp);
  auto node_cert =
    self_kp->self_sign("CN=Self", "20200101000000Z", "20200102000000Z");

  const auto pending_node_id =
    ccf::compute_node_id_from_kp(ccf::crypto::make_ec_key_pair());
  {
    auto tx = network.tables->create_tx();
    NodeInfo pending_node;
    pending_node.encryption_pub_key = dummy_enc_pubk;
    pending_node.status = NodeStatus::PENDING;
    pending_node.pending_last_seen = 0;
    tx.rw(network.nodes)->put(pending_node_id, pending_node);
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }

  auto frontend = std::make_shared<TestNodeRpcFrontend>(network, context);
  frontend->open();
  auto rpc_map = std::make_shared<ccf::RPCMap>();
  rpc_map->register_frontend<ccf::ActorsType::nodes>(frontend);
  HTTPNodeClient client(rpc_map, [&]() { return node_cert; });

  ::http::Request request(
    "/node/network/nodes/remove_expired_pending", HTTP_POST);
  request.set_header(ccf::http::headers::CONTENT_LENGTH, "0");
  CHECK_FALSE(client.make_request(request));
  REQUIRE(frontend->last_request != nullptr);
  CHECK(
    frontend->last_request->get_response_status() == HTTP_STATUS_UNAUTHORIZED);
  {
    auto tx = network.tables->create_tx();
    CHECK(tx.ro(network.nodes)->has(pending_node_id));
  }

  node_cert = self_kp->self_sign("CN=Self", valid_from, valid_to);
  const auto success = client.make_request(request);
  const auto response = frontend->last_request->serialise_response();
  INFO(std::string(response.begin(), response.end()));
  REQUIRE(success);
  {
    auto tx = network.tables->create_tx();
    CHECK_FALSE(tx.ro(network.nodes)->has(pending_node_id));
  }
}

TEST_CASE("Add a node to an opening service")
{
  auto id_format = IdentityIdFormat::SHA256;
  SUBCASE("Legacy node ID") {}
  SUBCASE("DID node ID")
  {
    id_format = IdentityIdFormat::DIDKey;
  }

  NetworkState network;
  auto tx_encryptor = std::make_shared<ccf::kv::NullTxEncryptor>();
  network.tables->set_encryptor(tx_encryptor);
  auto gen_tx = network.tables->create_tx();
  InternalTablesAccess::init_configuration(
    gen_tx, {0, ConsensusType::CFT, std::nullopt});

  network.identity = make_test_network_ident();
  network.ledger_secrets = std::make_shared<ccf::LedgerSecrets>();
  network.ledger_secrets->init();

  StubNodeContext context;
  NodeRpcFrontend frontend(network, context);
  frontend.open();

  // New node should not be given ledger secret past this one via join request
  ccf::kv::Version up_to_ledger_secret_seqno = 4;
  network.ledger_secrets->set_secret(
    up_to_ledger_secret_seqno, make_ledger_secret());

  // Node certificate
  ccf::crypto::ECKeyPairPtr node_kp = ccf::crypto::make_ec_key_pair();
  const auto caller = node_kp->self_sign("CN=Joiner", valid_from, valid_to);
  const auto node_public_encryption_key =
    ccf::crypto::make_ec_key_pair()->public_key_pem();

  INFO("Add first node before a service exists");
  {
    JoinNetworkNodeToNode::In join_input;
    join_input.id_format = id_format;
    join_input.public_encryption_key = node_public_encryption_key;
    join_input.mldsa_supported = true;
    const auto response =
      frontend_process(frontend, join_input, "join", caller);

    check_error(response, HTTP_STATUS_INTERNAL_SERVER_ERROR);
    check_error_message(response, "No service is available to accept new node");
  }

  InternalTablesAccess::create_service(
    gen_tx, network.identity->cert, network.identity->pq_cert, ccf::TxID{2, 1});
  REQUIRE(gen_tx.commit() == ccf::kv::CommitResult::SUCCESS);
  auto tx = network.tables->create_tx();

  INFO("A service with an ML-DSA identity only admits ML-DSA capable nodes");
  REQUIRE(network.identity->pq_cert.has_value());
  SUBCASE("A service that activated ML-DSA after opening cannot admit nodes")
  {
    tx.wo<PreviousServiceIdentityEndorsement>(
        Tables::PREVIOUS_SERVICE_IDENTITY_ENDORSEMENT)
      ->put(IdentityType::PQ, CoseEndorsement{});
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    JoinNetworkNodeToNode::In in;
    in.public_encryption_key = node_public_encryption_key;
    in.mldsa_supported = true;
    const auto response = frontend_process(frontend, in, "join", caller);
    check_error(response, HTTP_STATUS_SERVICE_UNAVAILABLE);
    check_error_message(response, "Cannot join after live ML-DSA activation");
    return;
  }
  {
    auto pk_der = node_kp->public_key_der();
    const NodeId joiner_node_id = ccf::crypto::Sha256Hash(pk_der).hex_str();
    // Nodes that declare no ML-DSA support, and nodes that predate the field
    const std::vector<std::optional<bool>> incapable = {false, std::nullopt};
    for (const auto& declared : incapable)
    {
      JoinNetworkNodeToNode::In join_input;
      join_input.public_encryption_key = node_public_encryption_key;
      join_input.mldsa_supported = declared;
      auto http_response =
        frontend_process(frontend, join_input, "join", caller);
      check_error(http_response, HTTP_STATUS_BAD_REQUEST);
      check_error_message(http_response, "This service has an ML-DSA identity");
      // Rejected before anything is recorded
      auto check_tx = network.tables->create_tx();
      CHECK_FALSE(check_tx.rw(network.nodes)->get(joiner_node_id).has_value());
    }
  }

  const NodeId tls_peer{std::string(64, '1')};
  const std::map<NodeId, std::string> expected_tls_addresses{
    {tls_peer, "tls-peer.example:8082"}};
  {
    auto peers_tx = network.tables->create_tx();
    auto* peers = peers_tx.rw(network.nodes);
    const auto add_peer = [peers, &node_public_encryption_key](
                            const NodeId& id,
                            NodeStatus status,
                            const std::optional<std::string>& tls_address) {
      NodeInfo info;
      info.encryption_pub_key = node_public_encryption_key;
      info.status = status;
      info.node_to_node_interface.published_address =
        std::format("{}.example:8081", id.value());
      if (tls_address.has_value())
      {
        info.node_to_node_tls_interface = NodeInfoNetwork::NodeToNodeInterface{
          "localhost:8082", tls_address.value()};
      }
      peers->put(id, info);
    };
    add_peer(
      tls_peer, NodeStatus::TRUSTED, expected_tls_addresses.at(tls_peer));
    add_peer(NodeId{std::string(64, '2')}, NodeStatus::TRUSTED, std::nullopt);
    add_peer(
      NodeId{std::string(64, '3')},
      NodeStatus::PENDING,
      "pending-peer.example:8082");
    add_peer(
      NodeId{std::string(64, '4')},
      NodeStatus::RETIRED,
      "retired-peer.example:8082");
    REQUIRE(peers_tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }

  INFO("Add first node which should be trusted straight away");
  {
    JoinNetworkNodeToNode::In join_input;
    join_input.id_format = id_format;
    join_input.public_encryption_key = node_public_encryption_key;
    join_input.mldsa_supported = true;
    // Join input does not include CSR (1.x)
    join_input.certificate_signing_request = std::nullopt;

    auto http_response = frontend_process(frontend, join_input, "join", caller);
    CHECK(http_response.status == HTTP_STATUS_OK);

    const auto response =
      parse_response_body<JoinNetworkNodeToNode::Out>(http_response);

    CHECK(response.node_status == NodeStatus::TRUSTED);
    CHECK(response.network_info.has_value());
    CHECK(response.network_info->identity == *network.identity.get());
    CHECK(response.network_info->public_only == false);
    CHECK(
      response.network_info->node_to_node_tls_addresses ==
      expected_tls_addresses);
    // No endorsed certificate since no CSR was passed in
    CHECK(response.network_info->endorsed_certificate == std::nullopt);

    const auto joiner_node_id = compute_node_id_from_kp(node_kp, id_format);
    CHECK(response.node_id == joiner_node_id);
    auto nodes = tx.rw(network.nodes);
    auto node_info = nodes->get(joiner_node_id);

    CHECK(node_info.has_value());
    CHECK(node_info->status == NodeStatus::TRUSTED);
    CHECK(node_kp->public_key_pem() == node_info->public_key);
  }

  INFO("A key outside the did:key profile cannot request a DID node ID");
  {
    const auto eddsa_kp =
      ccf::crypto::make_eddsa_key_pair(ccf::crypto::CurveID::CURVE25519);
    const auto unsupported_caller = ccf::crypto::create_endorsed_cert(
      eddsa_kp->public_key_pem(),
      "CN=Unsupported Joiner",
      {},
      valid_from,
      valid_to,
      node_kp->private_key_pem(),
      caller);
    JoinNetworkNodeToNode::In join_input;
    join_input.id_format = IdentityIdFormat::DIDKey;
    join_input.public_encryption_key = node_public_encryption_key;
    const auto response =
      frontend_process(frontend, join_input, "join", unsupported_caller);
    check_error(response, HTTP_STATUS_BAD_REQUEST);
    check_error_message(
      response, "cannot be identified in the requested format");
    auto verify_tx = network.tables->create_tx();
    CHECK(verify_tx.ro(network.nodes)->size() == 5);
  }

  INFO("Adding the same node should return the same result");
  {
    // Even if rekey occurs in between, the same ledger secrets should be
    // returned
    network.ledger_secrets->set_secret(
      up_to_ledger_secret_seqno + 1, make_ledger_secret());

    JoinNetworkNodeToNode::In join_input;
    join_input.id_format = id_format;
    join_input.public_encryption_key = node_public_encryption_key;
    join_input.mldsa_supported = true;

    const auto replacement =
      node_kp->self_sign("CN=Replacement", valid_from, valid_to);
    auto http_response =
      frontend_process(frontend, join_input, "join", replacement);
    CHECK(http_response.status == HTTP_STATUS_OK);

    const auto response =
      parse_response_body<JoinNetworkNodeToNode::Out>(http_response);

    CHECK(response.node_status == NodeStatus::TRUSTED);
    CHECK(response.network_info.has_value());
    require_ledger_secrets_equal(
      response.network_info->ledger_secrets,
      network.ledger_secrets->get(tx, up_to_ledger_secret_seqno));
    CHECK(response.network_info->identity == *network.identity.get());
    CHECK(
      response.network_info->node_to_node_tls_addresses ==
      expected_tls_addresses);
  }

  INFO(
    "Adding a different node with the same node network details should fail");
  {
    ccf::crypto::ECKeyPairPtr other_kp = ccf::crypto::make_ec_key_pair();
    auto v = ccf::crypto::make_verifier(
      other_kp->self_sign("CN=Other Joiner", valid_from, valid_to));
    const auto new_caller = v->cert_pem();

    // Network node info is empty (same as before)
    JoinNetworkNodeToNode::In join_input;
    join_input.public_encryption_key = node_public_encryption_key;
    join_input.mldsa_supported = true;

    auto http_response =
      frontend_process(frontend, join_input, "join", new_caller);

    check_error(http_response, HTTP_STATUS_BAD_REQUEST);
    check_error_message(
      http_response, "A node with the same published node address");
  }
}

TEST_CASE("Historical snapshot joins wait for identity history")
{
  class TestIdentityHistory : public NetworkIdentitySubsystem
  {
  public:
    FetchStatus status = FetchStatus::Retry;
    CoseEndorsementsChain chain;
    std::optional<CoseEndorsementsChain> pq_chain = std::nullopt;

    TestIdentityHistory(const std::unique_ptr<NetworkIdentity>& identity) :
      NetworkIdentitySubsystem(nullptr, nullptr, identity, nullptr)
    {}

    FetchStatus endorsements_fetching_status() const override
    {
      return status;
    }

    std::optional<CoseEndorsementsChain> get_cose_endorsements_chain(
      ccf::SeqNo) const override
    {
      return chain;
    }

    std::optional<CoseEndorsementsChain> get_cose_endorsements_chain_pq(
      ccf::SeqNo) const override
    {
      return pq_chain;
    }
  };

  NetworkState network;
  network.tables->set_encryptor(std::make_shared<ccf::kv::NullTxEncryptor>());
  network.identity = make_test_network_ident();
  network.ledger_secrets = std::make_shared<ccf::LedgerSecrets>();
  network.ledger_secrets->init();
  {
    auto tx = network.tables->create_tx();
    InternalTablesAccess::init_configuration(
      tx, {0, ConsensusType::CFT, std::nullopt});
    InternalTablesAccess::create_service(
      tx, network.identity->cert, network.identity->pq_cert, ccf::TxID{4, 10});
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }

  StubNodeContext context;
  auto history = std::make_shared<TestIdentityHistory>(network.identity);
  context.install_subsystem(history);
  NodeRpcFrontend frontend(network, context);
  frontend.open();

  const auto node_kp = ccf::crypto::make_ec_key_pair();
  const auto caller = node_kp->self_sign("CN=Joiner", valid_from, valid_to);
  const auto joining_node_id = ccf::compute_node_id_from_kp(node_kp);
  JoinNetworkNodeToNode::In in;
  in.public_encryption_key = ccf::crypto::make_ec_key_pair()->public_key_pem();
  in.mldsa_supported = true;

  SUBCASE("Historical snapshot")
  {
    bool already_trusted = false;
    SUBCASE("New trusted node") {}
    SUBCASE("Previously trusted node")
    {
      REQUIRE(
        frontend_process(frontend, in, "join", caller).status ==
        HTTP_STATUS_OK);
      already_trusted = true;
    }

    in.startup_seqno = 5;
    const auto unavailable = frontend_process(frontend, in, "join", caller);
    check_error(unavailable, HTTP_STATUS_SERVICE_UNAVAILABLE);
    const auto error = json::parse(unavailable.body);
    CHECK(error["error"]["code"] == ccf::errors::NodeCannotHandleRequest);
    CHECK(
      error["error"]["message"] ==
      "Snapshot endorsement chain is still loading for seqno 5");
    {
      auto tx = network.tables->create_read_only_tx();
      CHECK(tx.ro(network.nodes)->has(joining_node_id) == already_trusted);
    }

    const auto previous_key = ccf::crypto::make_ec_key_pair();
    history->chain = {ccf::cose::sign_endorsement(
      *network.identity->get_key_pair(),
      0,
      "2.1",
      "2.9",
      {},
      previous_key->public_key_der())};
    history->status = FetchStatus::Done;
    const auto available = frontend_process(frontend, in, "join", caller);
    REQUIRE(available.status == HTTP_STATUS_OK);
    const auto out = parse_response_body<JoinNetworkNodeToNode::Out>(available);
    CHECK(out.node_status == NodeStatus::TRUSTED);
    REQUIRE(out.network_info.has_value());
    REQUIRE(out.network_info->snapshot_verification_info.has_value());
    const auto& info = *out.network_info->snapshot_verification_info;
    CHECK(info.trust_anchor == network.identity->cert);
    REQUIRE(info.endorsements.size() == 1);
    CHECK(
      info.endorsements.front().endorsement.endorsement ==
      history->chain.front());
    // The PQ endorsements do not reach back to the snapshot
    CHECK_FALSE(info.pq_trust_anchor.has_value());

    const auto pq_key = network.identity->get_pq_key_pair();
    const auto previous_pq_key = ccf::crypto::make_mldsa_key_pair(
      ccf::crypto::MLDSAParameterSet::ML_DSA_65);
    history->pq_chain = {ccf::cose::sign_endorsement(
      *pq_key, 0, "2.1", "2.9", {}, previous_pq_key->public_key_der())};
    const auto with_pq = frontend_process(frontend, in, "join", caller);
    REQUIRE(with_pq.status == HTTP_STATUS_OK);
    const auto pq_out =
      parse_response_body<JoinNetworkNodeToNode::Out>(with_pq);
    const auto& pq_info = *pq_out.network_info->snapshot_verification_info;
    CHECK(pq_info.pq_trust_anchor == network.identity->pq_cert);
    REQUIRE(pq_info.pq_endorsements.size() == 1);
    CHECK(
      pq_info.pq_endorsements.front().endorsement.endorsement ==
      history->pq_chain->front());
    CHECK(
      pq_info.pq_endorsements.front().endorsement.endorsing_key ==
      pq_key->public_key_der());

    // An endorsement which the PQ service key did not sign is not served
    history->pq_chain = {ccf::cose::sign_endorsement(
      *previous_pq_key, 0, "2.1", "2.9", {}, pq_key->public_key_der())};
    CHECK(
      frontend_process(frontend, in, "join", caller).status != HTTP_STATUS_OK);
  }

  SUBCASE("A current-identity snapshot needs no historical endorsements")
  {
    in.startup_seqno = 10;
    const auto response = frontend_process(frontend, in, "join", caller);
    REQUIRE(response.status == HTTP_STATUS_OK);
    const auto out = parse_response_body<JoinNetworkNodeToNode::Out>(response);
    REQUIRE(out.network_info.has_value());
    REQUIRE(out.network_info->snapshot_verification_info.has_value());
    const auto& info = *out.network_info->snapshot_verification_info;
    CHECK(info.endorsements.empty());
    CHECK(info.pq_trust_anchor == network.identity->pq_cert);
    CHECK(info.pq_endorsements.empty());
  }

  SUBCASE("Public recovery does not wait for live identity history")
  {
    context.node_operation->is_public = true;
    in.startup_seqno = 5;
    const auto response = frontend_process(frontend, in, "join", caller);
    REQUIRE(response.status == HTTP_STATUS_OK);
    const auto out = parse_response_body<JoinNetworkNodeToNode::Out>(response);
    REQUIRE(out.network_info.has_value());
    CHECK(out.network_info->public_only);
  }
}

TEST_CASE("JWT refresh metrics are thread-safe")
{
  NetworkState network;
  StubNodeContext context;
  TestNodeRpcFrontend frontend(network, context);
  frontend.open();

  constexpr size_t worker_count = 4;
  constexpr size_t iterations = 1'000;
  std::latch start(worker_count);
  std::vector<std::thread> workers;
  workers.reserve(worker_count);

  const ccf::endpoints::RequestCompletedEvent successful_refresh{
    "POST", "/jwt_keys/refresh", HTTP_STATUS_OK};
  const ccf::endpoints::RequestCompletedEvent failed_refresh{
    "POST", "/jwt_keys/refresh", HTTP_STATUS_INTERNAL_SERVER_ERROR};

  auto& node_endpoints = frontend.get_node_endpoints();
  for (size_t i = 0; i < worker_count; ++i)
  {
    workers.emplace_back([&]() {
      start.arrive_and_wait();
      for (size_t j = 0; j < iterations; ++j)
      {
        node_endpoints.handle_event_request_completed(successful_refresh);
        node_endpoints.handle_event_request_completed(failed_refresh);
      }
    });
  }

  for (auto& worker : workers)
  {
    worker.join();
  }

  const auto response = frontend_process(
    frontend, json(), "jwt_keys/refresh/metrics", member_cert, HTTP_GET);
  REQUIRE(response.status == HTTP_STATUS_OK);

  const auto metrics = parse_response_body<JWTRefreshMetrics>(response);
  CHECK(metrics.attempts == worker_count * iterations * 2);
  CHECK(metrics.successes == worker_count * iterations);
  CHECK(metrics.failures == worker_count * iterations);
}

TEST_CASE("Add a node to an open service")
{
  auto id_format = IdentityIdFormat::SHA256;
  SUBCASE("Legacy node ID") {}
  SUBCASE("DID node ID")
  {
    id_format = IdentityIdFormat::DIDKey;
  }

  NetworkState network;
  auto gen_tx = network.tables->create_tx();
  auto tx_encryptor = std::make_shared<ccf::kv::NullTxEncryptor>();
  network.tables->set_encryptor(tx_encryptor);

  network.identity = make_test_network_ident();
  network.ledger_secrets = std::make_shared<ccf::LedgerSecrets>();
  network.ledger_secrets->init();

  StubNodeContext context;
  context.node_operation->is_public = true;
  auto node_configuration = std::make_shared<StubNodeConfiguration>();
  context.install_subsystem(node_configuration);
  NodeRpcFrontend frontend(network, context);
  frontend.open();

  // New node should not be given ledger secret past this one via join request
  ccf::kv::Version up_to_ledger_secret_seqno = 4;
  network.ledger_secrets->set_secret(
    up_to_ledger_secret_seqno, make_ledger_secret());

  InternalTablesAccess::create_service(
    gen_tx, network.identity->cert, network.identity->pq_cert, ccf::TxID{2, 1});
  InternalTablesAccess::init_configuration(gen_tx, {1});
  InternalTablesAccess::activate_member(
    gen_tx,
    InternalTablesAccess::add_member(
      gen_tx,
      {member_cert, ccf::crypto::make_rsa_key_pair()->public_key_pem()}));
  REQUIRE(InternalTablesAccess::open_service(gen_tx));
  REQUIRE(InternalTablesAccess::endorse_previous_identity(
    gen_tx,
    *network.identity->get_key_pair(),
    network.identity->get_pq_key_pair()));
  REQUIRE(gen_tx.commit() == ccf::kv::CommitResult::SUCCESS);

  // Node certificate
  ccf::crypto::ECKeyPairPtr node_kp = ccf::crypto::make_ec_key_pair();
  const auto caller = node_kp->self_sign("CN=Joiner", valid_from, valid_to);

  const auto node_public_encryption_key =
    ccf::crypto::make_ec_key_pair()->public_key_pem();

  JoinNetworkNodeToNode::In join_input;
  join_input.id_format = id_format;
  join_input.public_encryption_key = node_public_encryption_key;
  join_input.mldsa_supported = true;
  join_input.certificate_signing_request = node_kp->create_csr("CN=Joiner");

  INFO("Add node once service is open");
  {
    auto tx = network.tables->create_tx();
    auto http_response = frontend_process(frontend, join_input, "join", caller);
    CHECK(http_response.status == HTTP_STATUS_OK);

    const auto response =
      parse_response_body<JoinNetworkNodeToNode::Out>(http_response);

    CHECK(!response.network_info.has_value());

    const auto joiner_node_id = compute_node_id_from_kp(node_kp, id_format);
    CHECK(response.node_id == joiner_node_id);
    auto nodes = tx.rw(network.nodes);
    auto node_info = nodes->get(joiner_node_id);
    CHECK(node_info.has_value());
    CHECK(node_info->status == NodeStatus::PENDING);
    CHECK(node_kp->public_key_pem() == node_info->public_key);
  }

  INFO(
    "Adding a different node with the same node network details should fail");
  {
    ccf::crypto::ECKeyPairPtr other_kp = ccf::crypto::make_ec_key_pair();
    auto v = ccf::crypto::make_verifier(
      other_kp->self_sign("CN=Joiner", valid_from, valid_to));
    const auto new_caller = v->cert_pem();

    // Network node info is empty (same as before)
    JoinNetworkNodeToNode::In other_join_input;
    other_join_input.public_encryption_key = node_public_encryption_key;
    other_join_input.mldsa_supported = true;

    auto http_response =
      frontend_process(frontend, other_join_input, "join", new_caller);

    check_error(http_response, HTTP_STATUS_BAD_REQUEST);
    check_error_message(
      http_response, "A node with the same published node address");
  }

  INFO("Try to join again without being trusted");
  {
    auto http_response = frontend_process(frontend, join_input, "join", caller);
    CHECK(http_response.status == HTTP_STATUS_OK);

    const auto response =
      parse_response_body<JoinNetworkNodeToNode::Out>(http_response);

    // The network secrets are still not available to the joining node
    CHECK(!response.network_info.has_value());
  }

  INFO("Trust node and attempt to join");
  {
    auto tx = network.tables->create_tx();
    // In a real scenario, nodes are trusted via member governance.
    auto joining_node_id = ccf::compute_node_id_from_kp(node_kp, id_format);
    InternalTablesAccess::trust_node(
      tx, joining_node_id, network.ledger_secrets->get_latest(tx).first);
    const auto dummy_endorsed_certificate =
      ccf::crypto::make_ec_key_pair()->self_sign(
        "CN=dummy endorsed certificate", valid_from, valid_to);
    auto endorsed_certificate = tx.rw(network.node_endorsed_certificates);
    endorsed_certificate->put(joining_node_id, {dummy_endorsed_certificate});
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);

    // In the meantime, a new ledger secret is added. The new ledger secret
    // should not be passed to the new joiner via the join
    network.ledger_secrets->set_secret(
      up_to_ledger_secret_seqno + 1, make_ledger_secret());

    auto http_response = frontend_process(frontend, join_input, "join", caller);
    CHECK(http_response.status == HTTP_STATUS_OK);

    const auto response =
      parse_response_body<JoinNetworkNodeToNode::Out>(http_response);

    auto verify_tx = network.tables->create_tx();
    CHECK(response.node_status == NodeStatus::TRUSTED);
    CHECK(response.network_info.has_value());
    require_ledger_secrets_equal(
      response.network_info->ledger_secrets,
      network.ledger_secrets->get(verify_tx, up_to_ledger_secret_seqno));
    CHECK(response.network_info->identity == *network.identity.get());
    CHECK(response.node_status == NodeStatus::TRUSTED);
    CHECK(response.network_info->public_only == true);
    CHECK(response.network_info->endorsed_certificate.has_value());
    CHECK(
      response.network_info->endorsed_certificate.value() ==
      dummy_endorsed_certificate);
  }

  INFO("Expired Pending nodes are removed");
  {
    const auto self_kp = ccf::crypto::make_ec_key_pair();
    const auto self_caller =
      self_kp->self_sign("CN=Self", valid_from, valid_to);
    context.node_id = ccf::compute_node_id_from_kp(self_kp);

    CHECK(
      std::chrono::milliseconds(CCFConfig{}.pending_node_timeout) ==
      std::chrono::hours(1));

    ccf::crypto::ECKeyPairPtr expired_node_kp = ccf::crypto::make_ec_key_pair();
    const auto expired_node_caller =
      expired_node_kp->self_sign("CN=Expired Joiner", valid_from, valid_to);
    const auto expired_node_id = ccf::compute_node_id_from_kp(expired_node_kp);

    JoinNetworkNodeToNode::In expired_join_input;
    expired_join_input.public_encryption_key =
      ccf::crypto::make_ec_key_pair()->public_key_pem();
    expired_join_input.mldsa_supported = true;
    expired_join_input.certificate_signing_request =
      expired_node_kp->create_csr("CN=Expired Joiner");
    expired_join_input.node_info_network.node_to_node_interface
      .published_address = "localhost:1234";
    expired_join_input.node_info_network.node_to_node_tls_interface =
      NodeInfoNetwork::NodeToNodeInterface{
        "localhost:8082", "peer.example:8082"};

    auto http_response = frontend_process(
      frontend, expired_join_input, "join", expired_node_caller);
    CHECK(http_response.status == HTTP_STATUS_OK);

    {
      auto verify_tx = network.tables->create_tx();
      auto nodes = verify_tx.ro(network.nodes);
      const auto node_info = nodes->get(expired_node_id);
      REQUIRE(node_info.has_value());
      REQUIRE(node_info->pending_last_seen.has_value());
      CHECK(
        node_info->node_to_node_tls_interface ==
        expired_join_input.node_info_network.node_to_node_tls_interface);

      nlohmann::json node_info_json = node_info.value();
      CHECK(
        node_info_json.get<NodeInfo>().pending_last_seen ==
        node_info->pending_last_seen);
      node_info_json.erase("pending_last_seen");
      CHECK(!node_info_json.get<NodeInfo>().pending_last_seen.has_value());
    }

    const auto get_node = [&](const NodeId& id) {
      auto verify_tx = network.tables->create_tx();
      const auto node_info = verify_tx.ro(network.nodes)->get(id);
      REQUIRE(node_info.has_value());
      return node_info.value();
    };
    const auto now_ms = []() {
      return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
    };
    const auto set_last_seen =
      [&](const NodeId& id, std::optional<int64_t> last_seen) {
        auto age_tx = network.tables->create_tx();
        auto nodes = age_tx.rw(network.nodes);
        auto node_info = nodes->get(id);
        REQUIRE(node_info.has_value());
        node_info->pending_last_seen = last_seen;
        nodes->put(id, node_info.value());
        REQUIRE(age_tx.commit() == ccf::kv::CommitResult::SUCCESS);
      };
    const auto cleanup = [&]() {
      const auto response = frontend_process(
        frontend, nullptr, "network/nodes/remove_expired_pending", self_caller);
      REQUIRE(response.status == HTTP_STATUS_OK);
      CHECK(!response.headers.contains(ccf::http::headers::LOCATION));
    };

    for (const auto timestamp :
         {std::optional<int64_t>{},
          std::optional<int64_t>{-1},
          std::optional<int64_t>{std::numeric_limits<int64_t>::max()}})
    {
      set_last_seen(expired_node_id, timestamp);
      const auto before = now_ms();
      cleanup();
      const auto last_seen = get_node(expired_node_id).pending_last_seen;
      REQUIRE(last_seen.has_value());
      CHECK(last_seen.value() >= before);
      CHECK(last_seen.value() <= now_ms());
      CHECK(
        get_node(expired_node_id).node_to_node_tls_interface ==
        expired_join_input.node_info_network.node_to_node_tls_interface);
    }

    const auto stale_pending_last_seen = now_ms() -
      std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::minutes(31))
        .count();
    set_last_seen(expired_node_id, stale_pending_last_seen);

    auto consensus = std::make_shared<ccf::kv::test::StubConsensus>();
    consensus->state = ccf::kv::test::StubConsensus::Backup;
    frontend.set_consensus_and_history(consensus.get(), nullptr);
    context.node_operation->can_replicate_result = false;

    http_response = frontend_process(
      frontend, expired_join_input, "join", expired_node_caller);
    CHECK(http_response.status != HTTP_STATUS_OK);
    CHECK(
      get_node(expired_node_id).pending_last_seen == stale_pending_last_seen);

    cleanup();
    CHECK(
      get_node(expired_node_id).pending_last_seen == stale_pending_last_seen);

    consensus->state = ccf::kv::test::StubConsensus::Primary;
    context.node_operation->can_replicate_result = true;
    const auto before_retry = now_ms();
    http_response = frontend_process(
      frontend, expired_join_input, "join", expired_node_caller);
    CHECK(http_response.status == HTTP_STATUS_OK);
    const auto refreshed = get_node(expired_node_id).pending_last_seen;
    REQUIRE(refreshed.has_value());
    CHECK(refreshed.value() >= before_retry);
    CHECK(refreshed.value() <= now_ms());
    cleanup();
    CHECK(get_node(expired_node_id).pending_last_seen == refreshed);

    const auto expired = now_ms() -
      std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::hours(2))
        .count();
    const auto trusted_node_id =
      ccf::compute_node_id_from_kp(node_kp, id_format);
    set_last_seen(expired_node_id, expired);
    set_last_seen(trusted_node_id, expired);

    for (const auto timeout : {"0s", "1h"})
    {
      node_configuration->config.pending_node_timeout = {timeout};
      for (const auto& other_caller : {caller, expired_node_caller})
      {
        const auto response = frontend_process(
          frontend,
          nullptr,
          "network/nodes/remove_expired_pending",
          other_caller);
        CHECK(response.status == HTTP_STATUS_UNAUTHORIZED);
        check_error_message(
          response, "Only the node itself can call this endpoint.");
        CHECK(get_node(expired_node_id).pending_last_seen == expired);
        CHECK(get_node(trusted_node_id).pending_last_seen == expired);
      }
    }

    node_configuration->config.pending_node_timeout = {"0s"};
    cleanup();
    CHECK(get_node(expired_node_id).pending_last_seen == expired);
    CHECK(get_node(expired_node_id).status == NodeStatus::PENDING);

    node_configuration->config.pending_node_timeout = {"1h"};
    cleanup();
    {
      auto verify_tx = network.tables->create_tx();
      CHECK(!verify_tx.ro(network.nodes)->has(expired_node_id));
    }
    CHECK(get_node(trusted_node_id).status == NodeStatus::TRUSTED);
    CHECK(get_node(trusted_node_id).pending_last_seen == expired);
  }
}

TEST_CASE("File range parsing preserves half-open bounds")
{
  struct Case
  {
    std::string header;
    size_t total_size;
    size_t start;
    size_t end;
  };

  const auto max = std::numeric_limits<size_t>::max();
  const std::vector<Case> cases = {
    {"bytes=0-0", 100, 0, 1},
    {"bytes=0-99", 100, 0, 100},
    {"bytes=10-19", 100, 10, 20},
    {"bytes=99-99", 100, 99, 100},
    {"bytes=0-100", 100, 0, 100},
    {"bytes=10-100", 100, 10, 100},
    {std::format("bytes=0-{}", max), 100, 0, 100},
    {"bytes=0-", 100, 0, 100},
    {"bytes=10-", 100, 10, 100},
    {"bytes=99-", 100, 99, 100},
    {"bytes=-1", 100, 99, 100},
    {"bytes=-20", 100, 80, 100},
    {"bytes=-100", 100, 0, 100},
    {"bytes=-101", 100, 0, 100},
    {std::format("bytes=-{}", max), 100, 0, 100},
    {"bytes=010-019", 100, 10, 20},
    {"bytes=10x-19y", 100, 10, 20},
    {"bytes=10 -19 ", 100, 10, 20},
    {"bytes=0x10-0x20", 100, 0, 1},
    {"bytes=0-9=ignored", 100, 0, 10},
    {"bytes=-20xyz", 100, 80, 100},
    {"bytes=10tail-", 100, 10, 100},
    {"bytes=-0", 100, 100, 100},
    {"bytes=50-49", 100, 50, 50},
    {"bytes=100-", 100, 100, 100},
    {"bytes=100-100", 100, 100, 100},
    {"bytes=0-0", 1, 0, 1},
    {"bytes=-1", 1, 0, 1},
    {std::format("bytes=0-{}", max), max, 0, max},
    {std::format("bytes={}-{}", max - 1, max), max, max - 1, max},
    {std::format("bytes={}-", max - 1), max, max - 1, max},
    {std::format("bytes=-{}", max), max, 0, max},
    {std::format("bytes={}-", max), max, max, max},
    {std::format("bytes={}-{}", max, max), max, max, max}};

  for (const auto& test : cases)
  {
    INFO(test.header, ", total_size=", test.total_size);
    const auto parsed =
      ccf::node::detail::parse_range_header(test.header, test.total_size);
    REQUIRE(std::holds_alternative<ccf::node::detail::FileRange>(parsed));
    const auto& range = std::get<ccf::node::detail::FileRange>(parsed);
    CHECK(range.start == test.start);
    CHECK(range.end == test.end);
  }
}

TEST_CASE("File range parsing preserves exact errors")
{
  struct Case
  {
    std::string header;
    std::string error;
  };

  const auto overflow =
    std::to_string(std::numeric_limits<size_t>::max()) + "0";
  const std::vector<Case> cases = {
    {"", "Only 'bytes' is supported as a Range header unit"},
    {"items=0-1", "Only 'bytes' is supported as a Range header unit"},
    {"Bytes=0-1", "Only 'bytes' is supported as a Range header unit"},
    {"bytes =0-1", "Only 'bytes' is supported as a Range header unit"},
    {" bytes=0-1", "Only 'bytes' is supported as a Range header unit"},
    {"bytes", "Invalid format, cannot parse range in bytes"},
    {"bytes=", "Invalid format, cannot parse range in bytes="},
    {"bytes=0", "Invalid format, cannot parse range in bytes=0"},
    {"bytes=0--1", "Invalid format, cannot parse range in bytes=0--1"},
    {"bytes=-1-5", "Invalid format, cannot parse range in bytes=-1-5"},
    {"bytes=0-1-2", "Invalid format, cannot parse range in bytes=0-1-2"},
    {"bytes=0-1,2-3", "Multiple ranges are not supported"},
    {"bytes=0-1,", "Multiple ranges are not supported"},
    {"bytes=foo,bar", "Multiple ranges are not supported"},
    {"bytes=-", "Invalid range: Must contain range-start or range-end"},
    {"bytes=foo-9", "Unable to parse start of range value foo in bytes=foo-9"},
    {"bytes=0-foo", "Unable to parse end of range value foo in bytes=0-foo"},
    {"bytes=-foo",
     "Unable to parse end of range offset value foo in bytes=-foo"},
    {"bytes= 1-2", "Unable to parse start of range value  1 in bytes= 1-2"},
    {"bytes=1- 2", "Unable to parse end of range value  2 in bytes=1- 2"},
    {"bytes=- 2", "Unable to parse end of range offset value  2 in bytes=- 2"},
    {"bytes=+1-2", "Unable to parse start of range value +1 in bytes=+1-2"},
    {"bytes=1-+2", "Unable to parse end of range value +2 in bytes=1-+2"},
    {"bytes=-+2", "Unable to parse end of range offset value +2 in bytes=-+2"},
    {"bytes==0-1", "Unable to parse start of range value =0 in bytes==0-1"},
    {"bytes=101-", "Start of range 101 is larger than total file size 100"},
    {"bytes=101-foo", "Start of range 101 is larger than total file size 100"},
    {"bytes=50-48", "Invalid range: Start (50) and end (49) out of order"},
    {"bytes=99-0", "Invalid range: Start (99) and end (1) out of order"},
    {std::format("bytes={}-", overflow),
     std::format(
       "Unable to parse start of range value {} in bytes={}-",
       overflow,
       overflow)},
    {std::format("bytes=0-{}", overflow),
     std::format(
       "Unable to parse end of range value {} in bytes=0-{}",
       overflow,
       overflow)},
    {std::format("bytes=-{}", overflow),
     std::format(
       "Unable to parse end of range offset value {} in bytes=-{}",
       overflow,
       overflow)}};

  for (const auto& test : cases)
  {
    INFO(test.header);
    const auto parsed = ccf::node::detail::parse_range_header(test.header, 100);
    REQUIRE(std::holds_alternative<std::string>(parsed));
    CHECK(std::get<std::string>(parsed) == test.error);
  }
}

TEST_CASE("File range responses preserve GET and HEAD metadata")
{
  const ScopedTempDir dir;
  std::string contents;
  for (size_t i = 0; i < 100; ++i)
  {
    contents.push_back(static_cast<char>(i));
  }
  const auto path = write_test_file(dir, "range.bin", contents);
  const std::vector<uint8_t> bytes(contents.begin(), contents.end());
  const auto full_digest = ccf::node::format_repr_digest(
    "sha-256", ccf::crypto::MDType::SHA256, bytes.data(), bytes.size());

  struct Case
  {
    std::optional<std::string> header;
    size_t start;
    size_t end;
  };

  const std::vector<Case> cases = {
    {std::nullopt, 0, 100},
    {"bytes=10-19", 10, 20},
    {"bytes=10-", 10, 100},
    {"bytes=-20", 80, 100},
    {"bytes=-101", 0, 100},
    {std::format("bytes=0-{}", std::numeric_limits<size_t>::max()), 0, 100},
    {"bytes=10junk-19junk", 10, 20}};

  for (const auto& test : cases)
  {
    for (const auto verb : {HTTP_GET, HTTP_HEAD})
    {
      for (const auto want_digest : {false, true})
      {
        INFO(
          test.header.value_or("<absent>"),
          ", verb=",
          verb,
          ", want_digest=",
          want_digest);
        ccf::http::HeaderMap request_headers;
        if (test.header.has_value())
        {
          request_headers[ccf::http::headers::RANGE] = test.header.value();
        }
        if (want_digest)
        {
          request_headers[ccf::http::headers::WANT_REPR_DIGEST] = "sha-256=1";
        }
        const auto response = file_range_response(path, verb, request_headers);
        const auto headers = response->get_response_headers();
        CHECK(
          response->get_response_status() ==
          (test.header.has_value() ? HTTP_STATUS_PARTIAL_CONTENT :
                                     HTTP_STATUS_OK));
        CHECK(headers.at("x-file") == "test-file");
        CHECK(headers.at("accept-ranges") == "bytes");
        CHECK(
          headers.at(ccf::http::headers::CONTENT_TYPE) ==
          ccf::http::headervalues::contenttype::OCTET_STREAM);
        if (test.header.has_value())
        {
          CHECK(
            headers.at(ccf::http::headers::CONTENT_RANGE) ==
            std::format("bytes {}-{}/100", test.start, test.end - 1));
        }
        else
        {
          CHECK_FALSE(headers.contains(ccf::http::headers::CONTENT_RANGE));
        }
        const std::vector<uint8_t> expected(
          bytes.begin() + test.start, bytes.begin() + test.end);
        CHECK(
          headers.at(ccf::http::headers::ETAG) ==
          std::format(
            "\"{}\"",
            ccf::node::format_repr_digest(
              "sha-256",
              ccf::crypto::MDType::SHA256,
              expected.data(),
              expected.size())));
        if (want_digest)
        {
          CHECK(headers.at(ccf::http::headers::REPR_DIGEST) == full_digest);
        }
        else
        {
          CHECK_FALSE(headers.contains(ccf::http::headers::REPR_DIGEST));
        }
        if (verb == HTTP_HEAD)
        {
          CHECK(response->get_response_body().empty());
          CHECK(
            headers.at(ccf::http::headers::CONTENT_LENGTH) ==
            std::to_string(expected.size()));
        }
        else
        {
          CHECK(response->get_response_body() == expected);
        }
      }
    }
  }
}

TEST_CASE("File range responses reject invalid and empty ranges before reading")
{
  const ScopedTempDir dir;
  const auto path = write_test_file(dir, "range.bin", std::string(100, 'x'));

  struct Case
  {
    std::string header;
    std::string error;
  };

  const std::vector<Case> cases = {
    {"items=0-1", "Only 'bytes' is supported as a Range header unit"},
    {"bytes=0-1,2-3", "Multiple ranges are not supported"},
    {"bytes=", "Invalid format, cannot parse range in bytes="},
    {"bytes=foo-9", "Unable to parse start of range value foo in bytes=foo-9"},
    {"bytes=0-foo", "Unable to parse end of range value foo in bytes=0-foo"},
    {"bytes=-foo",
     "Unable to parse end of range offset value foo in bytes=-foo"},
    {"bytes=101-", "Start of range 101 is larger than total file size 100"},
    {"bytes=-", "Invalid range: Must contain range-start or range-end"},
    {"bytes=50-48", "Invalid range: Start (50) and end (49) out of order"},
    {"bytes=-0", "Invalid range: Start (100) and end (100) out of order"},
    {"bytes=50-49", "Invalid range: Start (50) and end (50) out of order"},
    {"bytes=100-", "Invalid range: Start (100) and end (100) out of order"},
    {"bytes=100-100", "Invalid range: Start (100) and end (100) out of order"}};

  for (const auto& test : cases)
  {
    for (const auto verb : {HTTP_GET, HTTP_HEAD})
    {
      INFO(test.header, ", verb=", verb);
      const auto response = file_range_response(
        path,
        verb,
        {{ccf::http::headers::RANGE, test.header},
         {ccf::http::headers::WANT_REPR_DIGEST, "sha-256=1"},
         {ccf::http::headers::IF_NONE_MATCH, "*"}});
      CHECK(response->get_response_status() == HTTP_STATUS_BAD_REQUEST);
      const auto headers = response->get_response_headers();
      CHECK(headers.at("x-file") == "test-file");
      CHECK(headers.at("accept-ranges") == "bytes");
      CHECK_FALSE(headers.contains(ccf::http::headers::ETAG));
      CHECK_FALSE(headers.contains(ccf::http::headers::REPR_DIGEST));
      CHECK_FALSE(headers.contains(ccf::http::headers::CONTENT_RANGE));
      if (verb == HTTP_GET)
      {
        const auto body = json::parse(response->get_response_body());
        CHECK(body["error"]["code"] == ccf::errors::InvalidHeaderValue);
        CHECK(body["error"]["message"] == test.error);
      }
      else
      {
        CHECK(response->get_response_body().empty());
      }
    }
  }
}

TEST_CASE(
  "File range responses reject empty files before setting range headers")
{
  const ScopedTempDir dir;
  const auto path = write_test_file(dir, "empty.bin", "");
  for (const auto verb : {HTTP_GET, HTTP_HEAD})
  {
    const auto response = file_range_response(
      path,
      verb,
      {{ccf::http::headers::RANGE, "invalid"},
       {ccf::http::headers::WANT_REPR_DIGEST, "sha-256=1"},
       {ccf::http::headers::IF_NONE_MATCH, "*"}});
    CHECK(response->get_response_status() == HTTP_STATUS_INTERNAL_SERVER_ERROR);
    const auto headers = response->get_response_headers();
    CHECK(headers.at("x-file") == "test-file");
    CHECK_FALSE(headers.contains("accept-ranges"));
    CHECK_FALSE(headers.contains(ccf::http::headers::ETAG));
    CHECK_FALSE(headers.contains(ccf::http::headers::REPR_DIGEST));
    if (verb == HTTP_GET)
    {
      const auto body = json::parse(response->get_response_body());
      CHECK(body["error"]["code"] == ccf::errors::EmptyFile);
      CHECK(body["error"]["message"] == "Found empty file");
    }
    else
    {
      CHECK(response->get_response_body().empty());
    }
  }
}

TEST_CASE(
  "File range conditional responses preserve digest and header ordering")
{
  const ScopedTempDir dir;
  const std::string contents = "0123456789";
  const auto path = write_test_file(dir, "range.bin", contents);
  const std::vector<uint8_t> bytes(contents.begin(), contents.end());
  const auto full_digest = ccf::node::format_repr_digest(
    "sha-256", ccf::crypto::MDType::SHA256, bytes.data(), bytes.size());
  for (const auto with_range : {false, true})
  {
    ccf::http::HeaderMap request_headers;
    if (with_range)
    {
      request_headers[ccf::http::headers::RANGE] = "bytes=2-4";
    }
    const auto initial = file_range_response(path, HTTP_GET, request_headers);
    const auto etag =
      initial->get_response_headers().at(ccf::http::headers::ETAG);
    const auto& body = initial->get_response_body();
    const std::vector<std::string> matches = {
      "*",
      etag,
      std::format(
        "\"{}\"",
        ccf::node::format_repr_digest(
          "sha-384", ccf::crypto::MDType::SHA384, body.data(), body.size())),
      std::format(
        "\"{}\"",
        ccf::node::format_repr_digest(
          "sha-512", ccf::crypto::MDType::SHA512, body.data(), body.size()))};
    for (const auto verb : {HTTP_GET, HTTP_HEAD})
    {
      for (const auto want_digest : {false, true})
      {
        auto headers = request_headers;
        if (want_digest)
        {
          headers[ccf::http::headers::WANT_REPR_DIGEST] = "sha-256=1";
        }
        for (const auto& match : matches)
        {
          INFO(with_range, ", verb=", verb, ", If-None-Match=", match);
          headers[ccf::http::headers::IF_NONE_MATCH] = match;
          const auto response = file_range_response(path, verb, headers);
          CHECK(response->get_response_status() == HTTP_STATUS_NOT_MODIFIED);
          CHECK(response->get_response_body().empty());
          const auto response_headers = response->get_response_headers();
          CHECK(response_headers.at("x-file") == "test-file");
          CHECK(response_headers.at("accept-ranges") == "bytes");
          CHECK(response_headers.at(ccf::http::headers::ETAG) == etag);
          CHECK_FALSE(
            response_headers.contains(ccf::http::headers::CONTENT_TYPE));
          CHECK_FALSE(
            response_headers.contains(ccf::http::headers::CONTENT_RANGE));
          CHECK_FALSE(
            response_headers.contains(ccf::http::headers::CONTENT_LENGTH));
          if (want_digest)
          {
            CHECK(
              response_headers.at(ccf::http::headers::REPR_DIGEST) ==
              full_digest);
          }
          else
          {
            CHECK_FALSE(
              response_headers.contains(ccf::http::headers::REPR_DIGEST));
          }
        }
        headers[ccf::http::headers::IF_NONE_MATCH] = "\"different\"";
        const auto response = file_range_response(path, verb, headers);
        CHECK(
          response->get_response_status() ==
          (with_range ? HTTP_STATUS_PARTIAL_CONTENT : HTTP_STATUS_OK));
        CHECK(
          response->get_response_headers().at(ccf::http::headers::ETAG) ==
          etag);

        for (const auto& invalid_match :
             std::vector<std::string>{"not etags", std::format("W/{}", etag)})
        {
          headers[ccf::http::headers::IF_NONE_MATCH] = invalid_match;
          const auto invalid_response =
            file_range_response(path, verb, headers);
          CHECK(
            invalid_response->get_response_status() == HTTP_STATUS_BAD_REQUEST);
          CHECK(
            invalid_response->get_response_headers().at(
              ccf::http::headers::ETAG) == etag);
          if (verb == HTTP_GET)
          {
            const auto error =
              json::parse(invalid_response->get_response_body())["error"];
            CHECK(error["code"] == ccf::errors::InvalidHeaderValue);
            CHECK(error["message"] == "Invalid If-Match header");
          }
          else
          {
            CHECK(invalid_response->get_response_body().empty());
          }
        }
      }
    }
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
