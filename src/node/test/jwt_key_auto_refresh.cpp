// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "node/jwt_key_auto_refresh.h"

#include "kv/null_encryptor.h"
#include "kv/test/stub_consensus.h"

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>

using namespace std::chrono_literals;

namespace
{
  class RefreshEndpoint : public ccf::RpcHandler
  {
  public:
    bool accept_keys = true;
    size_t key_updates = 0;

    void set_cmd_forwarder(std::shared_ptr<ccf::AbstractForwarder>) override {}

    void open() override {}

    bool is_open() override
    {
      return true;
    }

    void set_consensus_and_history(
      ccf::kv::Consensus*, ccf::kv::TxHistory*) override
    {}

    void process(std::shared_ptr<ccf::RpcContextImpl> ctx) override
    {
      const auto body = ccf::parse_json_safe(ctx->get_request_body());
      if (body.is_object())
      {
        ++key_updates;
      }
      ctx->set_response_status(
        body.is_object() && accept_keys ? HTTP_STATUS_OK :
                                          HTTP_STATUS_INTERNAL_SERVER_ERROR);
    }
  };

  // Fails every outbound request synchronously, so that each refresh attempt
  // fails without wall-clock waits or external HTTP servers.
  class FailingTransportRefresh : public ccf::JwtKeyAutoRefresh
  {
  public:
    using ccf::JwtKeyAutoRefresh::JwtKeyAutoRefresh;

    struct RequestRecord
    {
      std::string url;
      std::optional<std::string> ca_bundle_pem;
    };

    std::vector<RequestRecord> requests;

  protected:
    void send_curl_get(
      const std::string& url,
      const std::optional<std::string>& ca_bundle_pem,
      ccf::http_client::CurlRequest::ResponseCallback) override
    {
      requests.push_back({url, ca_bundle_pem});
      // These tests only ever reach the OpenID metadata request, whose URL is
      // the issuer followed by the well-known suffix.
      static constexpr std::string_view suffix =
        "/.well-known/openid-configuration";
      if (url.ends_with(suffix))
      {
        send_refresh_jwt_keys_error(url.substr(0, url.size() - suffix.size()));
      }
    }
  };

  struct Fixture
  {
    ccf::NetworkState network;
    std::shared_ptr<ccf::kv::test::StubConsensus> consensus =
      std::make_shared<ccf::kv::test::StubConsensus>();
    std::shared_ptr<RefreshEndpoint> endpoint =
      std::make_shared<RefreshEndpoint>();
    std::shared_ptr<FailingTransportRefresh> refresh;
    const ccf::JwtIssuer issuer = "https://issuer.example";

    Fixture(
      size_t refresh_interval_s = 30,
      std::optional<std::map<std::string, std::string>> trust_store_certs =
        std::map<std::string, std::string>{})
    {
      network.tables->set_encryptor(
        std::make_shared<ccf::kv::NullTxEncryptor>());
      consensus->force_become_primary();
      auto rpc_map = std::make_shared<ccf::RPCMap>();
      rpc_map->register_frontend<ccf::ActorsType::nodes>(endpoint);
      refresh = std::make_shared<FailingTransportRefresh>(
        refresh_interval_s,
        network,
        consensus,
        rpc_map,
        nullptr,
        ccf::crypto::Pem{},
        4096,
        std::move(trust_store_certs));
      set_issuer(issuer);
    }

    ~Fixture()
    {
      refresh.reset();
      advance(1h);
    }

    void set_issuer(
      const ccf::JwtIssuer& name,
      bool auto_refresh = true,
      std::optional<std::vector<std::string>> ca_cert_fingerprints =
        std::nullopt)
    {
      auto tx = network.tables->create_tx();
      tx.rw(network.jwt_issuers)
        ->put(
          name,
          ccf::JwtIssuerMetadata{
            std::nullopt, auto_refresh, std::move(ca_cert_fingerprints)});
      REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
    }

    void advance(std::chrono::milliseconds elapsed)
    {
      ccf::tasks::tick(elapsed);
      auto& job_board = ccf::tasks::get_main_job_board();
      while (auto task = job_board.get_task())
      {
        task->do_task();
      }
    }

    void expect_attempt_after(std::chrono::milliseconds delay)
    {
      const auto attempts = refresh->get_attempts();
      CAPTURE(delay.count());
      CAPTURE(attempts);
      advance(delay - 1ms);
      REQUIRE(refresh->get_attempts() == attempts);
      advance(1ms);
      REQUIRE(refresh->get_attempts() == attempts + 1);
    }

    void respond_with_keys(const ccf::JwtIssuer& name)
    {
      const auto body = nlohmann::json(ccf::JsonWebKeySet{}).dump();
      refresh->handle_jwt_jwks_response(
        name,
        std::nullopt,
        HTTP_STATUS_OK,
        std::vector<uint8_t>(body.begin(), body.end()));
    }

    std::shared_ptr<ccf::tasks::BasicTask> take_ready_retry()
    {
      auto task = std::dynamic_pointer_cast<ccf::tasks::BasicTask>(
        ccf::tasks::get_main_job_board().get_task());
      REQUIRE(task != nullptr);
      return task;
    }
  };
}

TEST_CASE("JWT retries double their delay up to the configured maximum")
{
  Fixture f;
  f.refresh->refresh_jwt_keys(f.issuer);
  REQUIRE(f.refresh->get_attempts() == 1);
  for (const auto delay : {5s, 10s, 20s, 30s, 30s})
  {
    f.expect_attempt_after(delay);
  }
}

TEST_CASE("JWT retries respect a maximum below the initial retry delay")
{
  Fixture f(3);
  f.refresh->refresh_jwt_keys(f.issuer);
  f.expect_attempt_after(3s);
  f.expect_attempt_after(3s);
}

TEST_CASE("JWT refresh failures do not replace or advance a pending retry")
{
  Fixture f;
  f.refresh->schedule_once();
  f.advance(0ms);
  REQUIRE(f.refresh->get_attempts() == 1);
  f.advance(2s);
  f.refresh->schedule_once();
  f.advance(0ms);
  REQUIRE(f.refresh->get_attempts() == 2);
  f.expect_attempt_after(3s);
  f.expect_attempt_after(10s);
}

TEST_CASE("Periodic JWT refresh failures preserve the pending retry deadline")
{
  Fixture f(12);
  f.refresh->start();
  f.refresh->schedule_once();
  f.advance(0ms);
  REQUIRE(f.refresh->get_attempts() == 1);
  f.expect_attempt_after(5s);

  // The periodic failure at 12s must not replace the retry due at 15s.
  f.expect_attempt_after(7s);
  f.expect_attempt_after(3s);
  // The same holds at 24s, with the retry delay now capped at 12s.
  f.expect_attempt_after(9s);
  f.expect_attempt_after(3s);
}

TEST_CASE("JWT response failures schedule an initial retry")
{
  Fixture f;
  SUBCASE("Metadata HTTP error")
  {
    f.refresh->handle_jwt_metadata_response(
      f.issuer, std::nullopt, HTTP_STATUS_SERVICE_UNAVAILABLE, {});
  }
  SUBCASE("Malformed metadata")
  {
    f.refresh->handle_jwt_metadata_response(
      f.issuer, std::nullopt, HTTP_STATUS_OK, {});
  }
  SUBCASE("JWKS HTTP error")
  {
    f.refresh->handle_jwt_jwks_response(
      f.issuer, std::nullopt, HTTP_STATUS_SERVICE_UNAVAILABLE, {});
  }
  SUBCASE("Malformed JWKS")
  {
    f.refresh->handle_jwt_jwks_response(
      f.issuer, std::nullopt, HTTP_STATUS_OK, {});
  }

  REQUIRE(f.endpoint->key_updates == 0);
  REQUIRE(f.refresh->get_attempts() == 0);
  f.expect_attempt_after(5s);
  f.expect_attempt_after(10s);
}

TEST_CASE("A JWT key update schedules an initial retry only if rejected")
{
  Fixture f;
  SUBCASE("Accepted")
  {
    f.respond_with_keys(f.issuer);
    ccf::tasks::tick(30s);
    REQUIRE(f.refresh->get_attempts() == 0);
    REQUIRE(ccf::tasks::get_main_job_board().get_task() == nullptr);
  }
  SUBCASE("Rejected")
  {
    f.endpoint->accept_keys = false;
    f.respond_with_keys(f.issuer);
    REQUIRE(f.refresh->get_attempts() == 0);
    f.expect_attempt_after(5s);
    f.expect_attempt_after(10s);
  }
  REQUIRE(f.endpoint->key_updates == 1);
}

TEST_CASE("JWT retry backoff and successful resets are independent per issuer")
{
  Fixture f;
  const ccf::JwtIssuer other = "https://other.example";
  f.set_issuer(other);
  f.refresh->refresh_jwt_keys(f.issuer);
  f.expect_attempt_after(5s);

  f.refresh->refresh_jwt_keys(other);
  f.expect_attempt_after(5s);
  f.respond_with_keys(other);
  REQUIRE(f.endpoint->key_updates == 1);

  f.expect_attempt_after(5s);
  f.refresh->refresh_jwt_keys(other);
  f.expect_attempt_after(5s);
  f.respond_with_keys(other);
  f.expect_attempt_after(15s);
}

TEST_CASE("JWT retries reset only after the keys are accepted")
{
  Fixture f;
  f.refresh->refresh_jwt_keys(f.issuer);
  f.expect_attempt_after(5s);

  f.endpoint->accept_keys = false;
  f.respond_with_keys(f.issuer);
  f.expect_attempt_after(10s);

  f.endpoint->accept_keys = true;
  f.respond_with_keys(f.issuer);
  REQUIRE(f.endpoint->key_updates == 2);
  const auto attempts = f.refresh->get_attempts();
  f.advance(30s);
  REQUIRE(f.refresh->get_attempts() == attempts);

  f.refresh->refresh_jwt_keys(f.issuer);
  f.expect_attempt_after(5s);
}

TEST_CASE("Stale JWT retry callbacks cannot consume a newer retry")
{
  Fixture f;
  f.refresh->refresh_jwt_keys(f.issuer);
  ccf::tasks::tick(5s);
  auto stale = f.take_ready_retry();

  SUBCASE("A completed callback is invoked again")
  {
    stale->do_task();
    REQUIRE(f.refresh->get_attempts() == 2);
  }
  SUBCASE("Success cancels the callback and a later failure recreates state")
  {
    f.respond_with_keys(f.issuer);
    REQUIRE(stale->is_cancelled());
    f.refresh->refresh_jwt_keys(f.issuer);
  }

  const auto attempts = f.refresh->get_attempts();
  // Invoke the callback directly to model a worker that has already passed
  // BaseTask's cancellation check before the newer retry was scheduled.
  stale->fn();
  REQUIRE(f.refresh->get_attempts() == attempts);
  f.expect_attempt_after(stale->is_cancelled() ? 5s : 10s);
}

TEST_CASE("JWT retries stop when the issuer or primary role is lost")
{
  Fixture f;
  f.refresh->refresh_jwt_keys(f.issuer);

  SUBCASE("Issuer removed")
  {
    auto tx = f.network.tables->create_tx();
    tx.rw(f.network.jwt_issuers)->remove(f.issuer);
    REQUIRE(tx.commit() == ccf::kv::CommitResult::SUCCESS);
  }
  SUBCASE("Auto-refresh disabled")
  {
    f.set_issuer(f.issuer, false);
  }
  SUBCASE("Node is no longer primary")
  {
    f.consensus->state = ccf::kv::test::StubConsensus::Backup;
  }

  f.advance(5s);
  f.advance(30s);
  REQUIRE(f.refresh->get_attempts() == 1);

  f.set_issuer(f.issuer);
  f.consensus->force_become_primary();
  f.refresh->refresh_jwt_keys(f.issuer);
  f.expect_attempt_after(5s);
}

TEST_CASE("JWT issuer ca_cert_fingerprints restricts trust store roots")
{
  const std::string fp_a(64, 'a');
  const std::string fp_b(64, 'b');
  const std::string fp_missing(64, 'c');
  const std::string pem_a =
    "-----BEGIN CERTIFICATE-----\nCERT_A\n-----END CERTIFICATE-----\n";
  const std::string pem_b =
    "-----BEGIN CERTIFICATE-----\nCERT_B\n-----END CERTIFICATE-----\n";

  Fixture f(
    30, std::map<std::string, std::string>{{fp_a, pem_a}, {fp_b, pem_b}});

  SUBCASE("Unpinned issuer uses full node trust store")
  {
    f.refresh->refresh_jwt_keys(f.issuer);
    REQUIRE(f.refresh->requests.size() == 1);
    REQUIRE_FALSE(f.refresh->requests[0].ca_bundle_pem.has_value());
  }

  SUBCASE("Pinned issuer passes only matching root PEMs to metadata and JWKS")
  {
    f.set_issuer(f.issuer, true, std::vector<std::string>{fp_a, fp_missing});
    f.refresh->refresh_jwt_keys(f.issuer);
    REQUIRE(f.refresh->requests.size() == 1);
    REQUIRE(f.refresh->requests[0].ca_bundle_pem == pem_a);

    const std::string metadata_body =
      R"({"jwks_uri":"https://jwks.example/keys"})";
    f.refresh->handle_jwt_metadata_response(
      f.issuer,
      f.refresh->requests[0].ca_bundle_pem,
      HTTP_STATUS_OK,
      std::vector<uint8_t>(metadata_body.begin(), metadata_body.end()));
    REQUIRE(f.refresh->requests.size() == 2);
    REQUIRE(f.refresh->requests[1].url == "https://jwks.example/keys");
    REQUIRE(f.refresh->requests[1].ca_bundle_pem == pem_a);
  }

  SUBCASE("Missing pinned roots fail closed without outbound requests")
  {
    f.set_issuer(f.issuer, true, std::vector<std::string>{fp_missing});
    f.refresh->refresh_jwt_keys(f.issuer);
    REQUIRE(f.refresh->requests.empty());
    REQUIRE(f.refresh->get_attempts() == 1);
    f.expect_attempt_after(5s);
  }

  SUBCASE("Empty pinned root list fails closed without outbound requests")
  {
    f.set_issuer(f.issuer, true, std::vector<std::string>{});
    f.refresh->refresh_jwt_keys(f.issuer);
    REQUIRE(f.refresh->requests.empty());
    REQUIRE(f.refresh->get_attempts() == 1);
    f.expect_attempt_after(5s);
  }
}

TEST_CASE("Stopping JWT refresh cancels callbacks and prevents new retries")
{
  Fixture f;
  const ccf::JwtIssuer other = "https://other.example";
  f.set_issuer(other);
  f.refresh->start();
  f.refresh->refresh_jwt_keys();
  REQUIRE(f.refresh->get_attempts() == 2);
  ccf::tasks::tick(5s);
  auto retry = f.take_ready_retry();
  auto other_retry = f.take_ready_retry();
  f.refresh->stop();
  REQUIRE(retry->is_cancelled());
  REQUIRE(other_retry->is_cancelled());
  retry->fn();
  other_retry->fn();
  f.refresh->send_refresh_jwt_keys_error(f.issuer);
  f.refresh->send_refresh_jwt_keys_error(other);
  ccf::tasks::tick(30s);
  // Check the queue before running callbacks: their stopped checks could hide
  // an incorrectly scheduled task from the attempts counter.
  REQUIRE(ccf::tasks::get_main_job_board().get_task() == nullptr);
  REQUIRE(f.refresh->get_attempts() == 2);
}
