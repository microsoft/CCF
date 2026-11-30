// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "node/jwt_key_auto_refresh.h"

#include "ccf/crypto/ec_key_pair.h"
#include "kv/null_encryptor.h"
#include "kv/test/stub_consensus.h"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <unistd.h>

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>

using namespace std::chrono_literals;

namespace
{
  class ScopedEnvVar
  {
    std::string name;
    std::optional<std::string> previous;

  public:
    ScopedEnvVar(std::string name_, const char* value) : name(std::move(name_))
    {
      // NOLINTNEXTLINE(concurrency-mt-unsafe)
      if (const char* current = std::getenv(name.c_str()); current != nullptr)
      {
        previous = current;
      }
      if (value != nullptr)
      {
        // NOLINTNEXTLINE(concurrency-mt-unsafe)
        REQUIRE(setenv(name.c_str(), value, 1) == 0);
      }
      else
      {
        // NOLINTNEXTLINE(concurrency-mt-unsafe)
        REQUIRE(unsetenv(name.c_str()) == 0);
      }
    }

    ScopedEnvVar(const ScopedEnvVar&) = delete;
    ScopedEnvVar& operator=(const ScopedEnvVar&) = delete;

    ~ScopedEnvVar()
    {
      if (previous.has_value())
      {
        // NOLINTNEXTLINE(concurrency-mt-unsafe)
        setenv(name.c_str(), previous->c_str(), 1);
      }
      else
      {
        // NOLINTNEXTLINE(concurrency-mt-unsafe)
        unsetenv(name.c_str());
      }
    }
  };

  struct GeneratedTestCert
  {
    std::string pem;
    std::string sha256_fp;
    std::string subject_hash_hex;
  };

  GeneratedTestCert generate_test_ca(const std::string& cn)
  {
    auto kp = ccf::crypto::make_ec_key_pair();
    const auto pem = kp->self_sign(
      cn, "20240101000000Z", "20340101000000Z", std::nullopt, true);
    ccf::crypto::OpenSSL::Unique_BIO bio(pem);
    X509* raw = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    REQUIRE(raw != nullptr);
    ccf::crypto::OpenSSL::Unique_X509 cert(raw, true);

    std::array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_len = 0;
    ccf::crypto::OpenSSL::CHECK1(
      X509_digest(cert, EVP_sha256(), digest.data(), &digest_len));
    const auto fp =
      ccf::ds::to_hex(std::span<const uint8_t>(digest.data(), digest_len));

    int ok = 0;
    const auto subject_hash =
      X509_NAME_hash_ex(X509_get_subject_name(cert), nullptr, nullptr, &ok);
    REQUIRE(ok == 1);

    return {pem.str(), fp, std::format("{:08x}", subject_hash)};
  }

  class RefreshEndpoint : public ccf::RpcHandler
  {
  public:
    ccf::NetworkState& network;
    bool accept_keys = true;
    bool check_policy = false;
    size_t key_updates = 0;
    std::optional<ccf::SetJwtPublicSigningKeys> last_request;

    explicit RefreshEndpoint(ccf::NetworkState& network_) : network(network_) {}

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
      if (!body.is_object())
      {
        ctx->set_response_status(HTTP_STATUS_INTERNAL_SERVER_ERROR);
        return;
      }

      const auto parsed = body.get<ccf::SetJwtPublicSigningKeys>();
      last_request = parsed;

      if (check_policy)
      {
        auto tx = network.tables->create_read_only_tx();
        const auto metadata = tx.ro(network.jwt_issuers)->get(parsed.issuer);
        if (
          !metadata.has_value() || !metadata->auto_refresh ||
          metadata->ca_cert_fingerprints != parsed.ca_cert_fingerprints)
        {
          ctx->set_response_status(HTTP_STATUS_CONFLICT);
          return;
        }
      }

      ++key_updates;
      ctx->set_response_status(
        accept_keys ? HTTP_STATUS_OK : HTTP_STATUS_INTERNAL_SERVER_ERROR);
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
      std::make_shared<RefreshEndpoint>(network);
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

    void respond_with_keys(
      const ccf::JwtIssuer& name,
      const std::optional<std::vector<std::string>>& ca_cert_fingerprints =
        std::nullopt)
    {
      const auto body = nlohmann::json(ccf::JsonWebKeySet{}).dump();
      refresh->handle_jwt_jwks_response(
        name,
        std::nullopt,
        ca_cert_fingerprints,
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
      f.issuer,
      std::nullopt,
      std::nullopt,
      HTTP_STATUS_SERVICE_UNAVAILABLE,
      {});
  }
  SUBCASE("Malformed metadata")
  {
    f.refresh->handle_jwt_metadata_response(
      f.issuer, std::nullopt, std::nullopt, HTTP_STATUS_OK, {});
  }
  SUBCASE("JWKS HTTP error")
  {
    f.refresh->handle_jwt_jwks_response(
      f.issuer,
      std::nullopt,
      std::nullopt,
      HTTP_STATUS_SERVICE_UNAVAILABLE,
      {});
  }
  SUBCASE("Malformed JWKS")
  {
    f.refresh->handle_jwt_jwks_response(
      f.issuer, std::nullopt, std::nullopt, HTTP_STATUS_OK, {});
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
    const std::vector<std::string> pins{fp_a, fp_missing};
    f.set_issuer(f.issuer, true, pins);
    f.refresh->refresh_jwt_keys(f.issuer);
    REQUIRE(f.refresh->requests.size() == 1);
    REQUIRE(f.refresh->requests[0].ca_bundle_pem == pem_a);

    const std::string metadata_body =
      R"({"jwks_uri":"https://jwks.example/keys"})";
    f.refresh->handle_jwt_metadata_response(
      f.issuer,
      f.refresh->requests[0].ca_bundle_pem,
      pins,
      HTTP_STATUS_OK,
      std::vector<uint8_t>(metadata_body.begin(), metadata_body.end()));
    REQUIRE(f.refresh->requests.size() == 2);
    REQUIRE(f.refresh->requests[1].url == "https://jwks.example/keys");
    REQUIRE(f.refresh->requests[1].ca_bundle_pem == pem_a);
  }

  SUBCASE(
    "Stale in-flight refresh is rejected when ca_cert_fingerprints changes")
  {
    f.endpoint->check_policy = true;
    const std::vector<std::string> old_pins{fp_a};
    const std::vector<std::string> new_pins{fp_b};
    f.set_issuer(f.issuer, true, old_pins);

    // Policy changes while the JWKS fetch is in flight.
    f.set_issuer(f.issuer, true, new_pins);
    f.respond_with_keys(f.issuer, old_pins);
    REQUIRE(f.endpoint->key_updates == 0);
    REQUIRE(f.endpoint->last_request.has_value());
    REQUIRE(f.endpoint->last_request->ca_cert_fingerprints == old_pins);
    // Rejection schedules a retry under the new policy.
    f.expect_attempt_after(5s);
    REQUIRE(f.refresh->requests.size() == 1);
    REQUIRE(f.refresh->requests[0].ca_bundle_pem == pem_b);

    // A response matching the current policy is accepted.
    f.respond_with_keys(f.issuer, new_pins);
    REQUIRE(f.endpoint->key_updates == 1);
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

TEST_CASE("SSL_CERT_DIR indexing follows OpenSSL hashed lookup and colon paths")
{
  const auto root = std::filesystem::temp_directory_path() /
    std::format("ccf_jwt_trust_dir_test_{}", getpid());
  std::filesystem::remove_all(root);
  const auto dir1 = root / "dir1";
  const auto dir2 = root / "dir2";
  std::filesystem::create_directories(dir1);
  std::filesystem::create_directories(dir2);

  struct Cleanup
  {
    std::filesystem::path p;

    ~Cleanup()
    {
      std::error_code ec;
      std::filesystem::remove_all(p, ec);
    }
  } cleanup{root};

  auto write_file =
    [](const std::filesystem::path& p, const std::string& data) {
      std::ofstream out(p, std::ios::binary);
      REQUIRE(out.good());
      out << data;
      REQUIRE(out.good());
    };

  const auto unhashed_ca = generate_test_ca("CN=unhashed_ca");
  const auto gap_ca = generate_test_ca("CN=gap_ca");
  const auto wrong_hash_ca = generate_test_ca("CN=wrong_hash_ca");
  const auto dir1_ca = generate_test_ca("CN=dir1_ca");
  const auto dir2_ca = generate_test_ca("CN=dir2_ca");

  // Unhashed PEM in dir1: must NOT be indexed.
  write_file(dir1 / "unhashed.pem", unhashed_ca.pem);
  // Hashed index gap (.1 without .0): unreachable by OpenSSL, must NOT be
  // indexed.
  write_file(dir1 / (gap_ca.subject_hash_hex + ".1"), gap_ca.pem);
  // Filename hash mismatch: must NOT be indexed.
  const std::string bogus_hash =
    wrong_hash_ca.subject_hash_hex == "00000000" ? "11111111" : "00000000";
  write_file(dir1 / (bogus_hash + ".0"), wrong_hash_ca.pem);
  // Valid hashed symlink in dir1.
  write_file(dir1 / "dir1_ca.pem", dir1_ca.pem);
  std::filesystem::create_symlink(
    dir1 / "dir1_ca.pem", dir1 / (dir1_ca.subject_hash_hex + ".0"));
  // Valid hashed file in second colon-separated directory dir2.
  write_file(dir2 / (dir2_ca.subject_hash_hex + ".0"), dir2_ca.pem);

  const std::string combined_dir =
    std::format("{}:{}", dir1.string(), dir2.string());
  const ScopedEnvVar cert_file("SSL_CERT_FILE", nullptr);
  const ScopedEnvVar cert_dir("SSL_CERT_DIR", combined_dir.c_str());

  const auto indexed =
    ccf::jwt_trust_store_detail::load_system_trust_store_index();
  REQUIRE_FALSE(indexed.contains(unhashed_ca.sha256_fp));
  REQUIRE_FALSE(indexed.contains(gap_ca.sha256_fp));
  REQUIRE_FALSE(indexed.contains(wrong_hash_ca.sha256_fp));
  REQUIRE(indexed.contains(dir1_ca.sha256_fp));
  REQUIRE(indexed.contains(dir2_ca.sha256_fp));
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
