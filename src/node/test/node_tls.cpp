// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "node/node_tls.h"

#include "ccf/ds/x509_time_fmt.h"
#include "consensus/aft/cft_types.h"
#include "crypto/certs.h"
#include "host/node_transport.h"
#include "node/node_to_node.h"
#include "tasks/ordered_tasks.h"
#include "tasks/task_system.h"

#define DOCTEST_CONFIG_IMPLEMENT
#include <arpa/inet.h>
#include <array>
#include <condition_variable>
#include <csignal>
#include <doctest/doctest.h>
#include <filesystem>
#include <format>
#include <future>
#include <poll.h>
#include <set>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace std::chrono_literals;

namespace
{
  using ccf::crypto::OpenSSL::CHECK1;

  bool has_pq_key_exchange(SSL* ssl)
  {
    if (SSL_version(ssl) != TLS1_3_VERSION)
    {
      return false;
    }
    const auto* name = SSL_get0_group_name(ssl);
    if (name == nullptr)
    {
      return false;
    }
    const std::string_view group(name);
    return group == "SecP384r1MLKEM1024" || group == "SecP256r1MLKEM768" ||
      group == "X25519MLKEM768";
  }

  struct LoopRunner
  {
    uv_async_t stop{};
    std::thread thread;

    LoopRunner()
    {
      REQUIRE(uv_async_init(uv_default_loop(), &stop, [](uv_async_t* handle) {
                uv_stop(handle->loop);
              }) == 0);
      thread = std::thread([]() { uv_run(uv_default_loop(), UV_RUN_DEFAULT); });
    }

    ~LoopRunner()
    {
      uv_async_send(&stop);
      thread.join();
      uv_close(reinterpret_cast<uv_handle_t*>(&stop), nullptr);
      uv_run(uv_default_loop(), UV_RUN_NOWAIT);
    }
  };

  struct Identity
  {
    ccf::crypto::ECKeyPairPtr key = ccf::crypto::make_ec_key_pair();
    ccf::crypto::Pem cert;
    std::vector<ccf::crypto::Pem> chain;

    ccf::NodeId id(
      ccf::IdentityIdFormat format = ccf::IdentityIdFormat::SHA256) const
    {
      return ccf::compute_node_id_from_kp(key, format);
    }
  };

  struct Service
  {
    ccf::crypto::ECKeyPairPtr key = ccf::crypto::make_ec_key_pair();
    ccf::crypto::Pem cert = ccf::crypto::create_self_signed_cert(
      key,
      "CN=test service",
      {},
      ccf::ds::to_x509_time_string(std::chrono::system_clock::now() - 24h),
      365);

    void endorse(Identity& identity, bool expired = false)
    {
      identity.cert = ccf::crypto::create_endorsed_cert(
        identity.key,
        "CN=test node",
        {},
        ccf::ds::to_x509_time_string(
          std::chrono::system_clock::now() - (expired ? 72h : 24h)),
        expired ? 1 : 365,
        key->private_key_pem(),
        cert);
    }

    // As issued for receipts spanning a recovery: a CA certificate for the
    // previous service key, signed by this service.
    ccf::crypto::Pem endorse_historical(const Service& previous) const
    {
      return ccf::crypto::create_endorsed_cert(
        previous.key->public_key_pem(),
        ccf::crypto::make_unique_verifier(previous.cert)->subject_der(),
        {},
        ccf::crypto::make_unique_verifier(cert)->validity_period(),
        key->private_key_pem(),
        cert,
        true /* CA */);
    }
  };

  template <typename T>
  std::vector<uint8_t> bytes(const T& value)
  {
    const auto* begin = reinterpret_cast<const uint8_t*>(&value);
    return {begin, begin + sizeof(value)};
  }

  std::vector<uint8_t> consensus_payload()
  {
    aft::RequestVote vote{};
    vote.term = 3;
    vote.last_committable_idx = 42;
    vote.term_of_last_committable_idx = 2;
    return bytes(vote);
  }

  std::vector<uint8_t> forwarding_payload()
  {
    auto payload = bytes(ccf::ForwardedCommandHeader_v3{19, 3});
    const std::string request = "GET /app/log/private HTTP/1.1\r\n\r\n";
    payload.insert(payload.end(), request.begin(), request.end());
    return payload;
  }

  std::vector<uint8_t> frame(
    const ccf::NodeId& from,
    ccf::NodeMsgType purpose,
    const std::vector<uint8_t>& payload)
  {
    const auto size =
      sizeof(purpose) + sizeof(size_t) + from.size() + payload.size();
    std::vector<uint8_t> result(sizeof(uint32_t) + size);
    auto* out = result.data();
    auto remaining = result.size();
    serialized::write(out, remaining, static_cast<uint32_t>(size));
    serialized::write(out, remaining, purpose);
    serialized::write(out, remaining, from.value());
    serialized::write(out, remaining, payload.data(), payload.size());
    return result;
  }

  class TestNodeTLS : public ccf::NodeTLS
  {
    std::shared_ptr<ccf::tasks::OrderedTasks> frames =
      ccf::tasks::OrderedTasks::create(
        ccf::tasks::get_main_job_board(), "Test node frames");

  public:
    using NodeTLS::NodeTLS;

    ~TestNodeTLS()
    {
      stop();
      std::promise<void> drained;
      auto done = drained.get_future();
      frames->add_action(
        ccf::tasks::make_basic_action([&]() { drained.set_value(); }));
      done.wait();
    }

    // Match production: submission enqueues delivery without re-entering TLS.
    void submit_frame(::tcp::ConnID id, std::vector<uint8_t>&& framed)
    {
      frames->add_action(ccf::tasks::make_basic_action(
        [this, id, framed = std::move(framed)]() mutable {
          send_frame(id, std::move(framed));
        }));
    }
  };

  bool send_frame(
    TestNodeTLS& sender,
    const std::optional<std::string>& address,
    const ccf::NodeId& peer,
    ccf::NodeMsgType purpose,
    std::vector<uint8_t> framed,
    std::atomic<::tcp::ConnID>* captured_id = nullptr)
  {
    return sender.send(
      peer,
      purpose,
      address,
      [&sender, captured_id, framed = std::move(framed)](
        ::tcp::ConnID id) mutable {
        if (captured_id != nullptr)
        {
          *captured_id = id;
        }
        sender.submit_frame(id, std::move(framed));
      });
  }

  struct Receiver : ccf::NodeInboundHandler
  {
    struct Message
    {
      ccf::NodeMsgType purpose;
      ccf::NodeId from;
      std::vector<uint8_t> payload;
    };

    std::mutex mutex;
    std::condition_variable cv;
    std::vector<Message> messages;

    void recv_node_inbound(
      ccf::NodeMsgType purpose,
      const ccf::NodeId& from,
      std::vector<uint8_t>&& payload) override
    {
      std::lock_guard guard(mutex);
      messages.push_back({purpose, from, std::move(payload)});
      cv.notify_all();
    }

    bool wait(size_t count, std::chrono::milliseconds timeout = 3s)
    {
      std::unique_lock lock(mutex);
      return cv.wait_for(
        lock, timeout, [&]() { return messages.size() >= count; });
    }

    std::vector<Message> snapshot()
    {
      std::lock_guard guard(mutex);
      return messages;
    }
  };

  struct Fixture
  {
    static constexpr size_t MAX_FRAME_SIZE = 4096;
    Service service;
    Identity alice;
    Identity bob;
    std::shared_ptr<Receiver> received = std::make_shared<Receiver>();
    TestNodeTLS node{"127.0.0.1", 0, MAX_FRAME_SIZE, 10s};

    Fixture()
    {
      service.endorse(alice);
      service.endorse(bob);
      node.set_identity(service.cert, bob.key, bob.cert);
      node.set_handler(received);
      uv_run(uv_default_loop(), UV_RUN_NOWAIT);
    }

    ~Fixture()
    {
      node.stop();
      uv_run(uv_default_loop(), UV_RUN_NOWAIT);
    }
  };

  // Blocking test peer; the transport under test still uses the shared native
  // OpenSSL engine and real TCP. Socket timeouts bound negative assertions.
  std::vector<uint8_t> ssl_read_exact(SSL* ssl, size_t count)
  {
    std::vector<uint8_t> data(count);
    size_t offset = 0;
    while (offset < count)
    {
      const int n =
        SSL_read(ssl, data.data() + offset, static_cast<int>(count - offset));
      REQUIRE(n > 0);
      offset += static_cast<size_t>(n);
    }
    return data;
  }

  struct Peer
  {
    int fd = -1;
    ccf::crypto::OpenSSL::Unique_SSL_CTX context{TLS_client_method()};
    ccf::crypto::OpenSSL::Unique_SSL ssl{context};

    Peer(
      uint16_t port,
      const Service& service,
      const Identity* identity,
      std::string_view protocol = "ccf-consensus/1",
      int version = TLS1_3_VERSION,
      std::optional<int> recv_buf_size = std::nullopt,
      const std::string& groups = {})
    {
      CHECK1(SSL_CTX_set_min_proto_version(context, version));
      CHECK1(SSL_CTX_set_max_proto_version(context, version));
      if (!groups.empty())
      {
        CHECK1(SSL_CTX_set1_groups_list(context, groups.c_str()));
      }
      ccf::crypto::OpenSSL::Unique_BIO ca_bio(service.cert);
      ccf::crypto::OpenSSL::Unique_X509 ca(ca_bio, true);
      CHECK1(X509_STORE_add_cert(SSL_CTX_get_cert_store(context), ca));
      SSL_CTX_set_verify(context, SSL_VERIFY_PEER, nullptr);
      CHECK1(X509_VERIFY_PARAM_set_flags(
        SSL_CTX_get0_param(context), X509_V_FLAG_NO_CHECK_TIME));
      if (identity != nullptr)
      {
        ccf::crypto::OpenSSL::Unique_BIO cert_bio(identity->cert);
        ccf::crypto::OpenSSL::Unique_X509 cert(cert_bio, true);
        CHECK1(SSL_CTX_use_certificate(context, cert));
        for (const auto& pem : identity->chain)
        {
          ccf::crypto::OpenSSL::Unique_BIO chain_bio(pem);
          ccf::crypto::OpenSSL::Unique_X509 chain_cert(chain_bio, true);
          CHECK1(
            SSL_CTX_add1_chain_cert(context, static_cast<X509*>(chain_cert)));
        }
        const auto key_pem = identity->key->private_key_pem();
        ccf::crypto::OpenSSL::Unique_BIO key_bio(key_pem);
        ccf::crypto::OpenSSL::Unique_PKEY key(
          PEM_read_bio_PrivateKey(key_bio, nullptr, nullptr, nullptr),
          EVP_PKEY_free);
        CHECK1(SSL_CTX_use_PrivateKey(context, key));
      }
      if (!protocol.empty())
      {
        std::string wire(1, static_cast<char>(protocol.size()));
        wire += protocol;
        REQUIRE(
          SSL_CTX_set_alpn_protos(
            context,
            reinterpret_cast<const unsigned char*>(wire.data()),
            wire.size()) == 0);
      }
      fd = ::socket(AF_INET, SOCK_STREAM, 0);
      REQUIRE(fd >= 0);
      if (recv_buf_size.has_value())
      {
        const int size = *recv_buf_size;
        REQUIRE(
          setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) == 0);
      }
      timeval timeout{3, 0};
      REQUIRE(
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ==
        0);
      REQUIRE(
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ==
        0);
      sockaddr_in address{};
      address.sin_family = AF_INET;
      address.sin_port = htons(port);
      REQUIRE(inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) == 1);
      REQUIRE(
        ::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) ==
        0);
      ssl.reset(SSL_new(context));
      CHECK1(SSL_set_fd(ssl, fd));
    }

    ~Peer()
    {
      ssl.reset(nullptr);
      if (fd >= 0)
      {
        ::close(fd);
      }
    }

    bool connect()
    {
      return SSL_connect(ssl) == 1;
    }

    void send(const std::vector<uint8_t>& data)
    {
      size_t written = 0;
      REQUIRE(SSL_write_ex(ssl, data.data(), data.size(), &written) == 1);
      REQUIRE(written == data.size());
    }

    // For probing a stream the listener may already have rejected.
    void try_send(const std::vector<uint8_t>& data)
    {
      size_t written = 0;
      (void)SSL_write_ex(ssl, data.data(), data.size(), &written);
    }

    std::vector<uint8_t> read_exact(size_t count)
    {
      return ssl_read_exact(ssl, count);
    }

    bool closed()
    {
      uint8_t byte = 0;
      const auto result = SSL_read(ssl, &byte, 1);
      if (result > 0)
      {
        return false;
      }
      const auto error = SSL_get_error(ssl, result);
      return error == SSL_ERROR_ZERO_RETURN || error == SSL_ERROR_SSL ||
        (error == SSL_ERROR_SYSCALL && result == 0);
    }
  };

  std::vector<uint8_t> tagged_payload(ccf::NodeMsgType purpose, uint8_t tag)
  {
    auto payload = purpose == ccf::forwarded_msg ? forwarding_payload() :
                                                   consensus_payload();
    payload.push_back(tag);
    return payload;
  }

  std::vector<uint8_t> tagged_frame(
    const ccf::NodeId& from, ccf::NodeMsgType purpose, uint8_t tag)
  {
    return frame(from, purpose, tagged_payload(purpose, tag));
  }

  std::vector<uint8_t> stalled_batch(
    const ccf::NodeId& from, ccf::NodeMsgType purpose)
  {
    constexpr size_t frame_count = 64;
    const auto single =
      frame(from, purpose, std::vector<uint8_t>(512 * 1024, 0xab));
    std::vector<uint8_t> batch;
    batch.reserve(single.size() * frame_count);
    for (size_t i = 0; i < frame_count; ++i)
    {
      batch.insert(batch.end(), single.begin(), single.end());
    }
    return batch;
  }

  struct ListeningSocket
  {
    int fd = -1;
    uint16_t bound_port = 0;

    explicit ListeningSocket(std::optional<int> recv_buf_size = std::nullopt)
    {
      fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
      REQUIRE(fd >= 0);
      if (recv_buf_size.has_value())
      {
        const int size = *recv_buf_size;
        REQUIRE(
          setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) == 0);
      }
      timeval timeout{3, 0};
      REQUIRE(
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ==
        0);
      sockaddr_in addr{};
      addr.sin_family = AF_INET;
      REQUIRE(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
      REQUIRE(
        ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
      REQUIRE(::listen(fd, 16) == 0);
      socklen_t len = sizeof(addr);
      REQUIRE(getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
      bound_port = ntohs(addr.sin_port);
    }

    ~ListeningSocket()
    {
      if (fd >= 0)
      {
        ::close(fd);
      }
    }

    std::string address() const
    {
      return std::format("127.0.0.1:{}", bound_port);
    }
  };

  struct StalledServer
  {
    ListeningSocket listener{4096};
    std::string alpn_wire;
    ccf::crypto::OpenSSL::Unique_SSL_CTX context{TLS_server_method()};
    ccf::crypto::OpenSSL::Unique_SSL ssl{context};
    int client_fd = -1;

    StalledServer(
      const Identity& identity, std::string_view protocol = "ccf-consensus/1") :
      alpn_wire(1, static_cast<char>(protocol.size()))
    {
      alpn_wire += protocol;
      CHECK1(SSL_CTX_set_min_proto_version(context, TLS1_3_VERSION));
      CHECK1(SSL_CTX_set_max_proto_version(context, TLS1_3_VERSION));
      CHECK1(SSL_CTX_set_num_tickets(context, 0));
      ccf::crypto::OpenSSL::Unique_BIO cert_bio(identity.cert);
      ccf::crypto::OpenSSL::Unique_X509 cert(cert_bio, true);
      CHECK1(SSL_CTX_use_certificate(context, cert));
      const auto key_pem = identity.key->private_key_pem();
      ccf::crypto::OpenSSL::Unique_BIO key_bio(key_pem);
      ccf::crypto::OpenSSL::Unique_PKEY key(
        PEM_read_bio_PrivateKey(key_bio, nullptr, nullptr, nullptr),
        EVP_PKEY_free);
      CHECK1(SSL_CTX_use_PrivateKey(context, key));
      SSL_CTX_set_alpn_select_cb(
        context,
        [](
          SSL*,
          const unsigned char** out,
          unsigned char* outlen,
          const unsigned char* in,
          unsigned int inlen,
          void* arg) -> int {
          const auto* wire = static_cast<const std::string*>(arg);
          return SSL_select_next_proto(
                   const_cast<unsigned char**>(out),
                   outlen,
                   reinterpret_cast<const unsigned char*>(wire->data()),
                   static_cast<unsigned int>(wire->size()),
                   in,
                   inlen) == OPENSSL_NPN_NEGOTIATED ?
            SSL_TLSEXT_ERR_OK :
            SSL_TLSEXT_ERR_NOACK;
        },
        &alpn_wire);
    }

    ~StalledServer()
    {
      ssl.reset(nullptr);
      if (client_fd >= 0)
      {
        ::close(client_fd);
      }
    }

    std::string address() const
    {
      return listener.address();
    }

    void accept()
    {
      client_fd = ::accept(listener.fd, nullptr, nullptr);
      REQUIRE(client_fd >= 0);
      const int size = 4096;
      REQUIRE(
        setsockopt(client_fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size)) == 0);
      timeval timeout{3, 0};
      REQUIRE(
        setsockopt(
          client_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
      REQUIRE(
        setsockopt(
          client_fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0);
      ssl.reset(SSL_new(context));
      CHECK1(SSL_set_fd(ssl, client_fd));
      REQUIRE(SSL_accept(ssl) == 1);
    }

    std::vector<uint8_t> read_exact(size_t count)
    {
      return ssl_read_exact(ssl, count);
    }

    // Probe peer closure without draining unread backpressured bytes: once the
    // peer closes its socket, writing triggers a TCP reset.
    bool wait_closed_without_draining(std::chrono::milliseconds timeout = 3s)
    {
      const auto deadline = std::chrono::steady_clock::now() + timeout;
      while (std::chrono::steady_clock::now() < deadline)
      {
        const uint8_t probe = 0;
        if (SSL_write(ssl, &probe, 1) <= 0)
        {
          return true;
        }
        pollfd pfd{.fd = client_fd, .events = 0, .revents = 0};
        if (::poll(&pfd, 1, 20) > 0 && (pfd.revents & (POLLERR | POLLHUP)) != 0)
        {
          return true;
        }
      }
      return false;
    }
  };

  struct OrderedPair
  {
    Service service;
    Identity low_identity;
    Identity high_identity;
    ccf::NodeId low_id;
    ccf::NodeId high_id;
    std::shared_ptr<Receiver> low_received = std::make_shared<Receiver>();
    std::shared_ptr<Receiver> high_received = std::make_shared<Receiver>();
    TestNodeTLS low;
    TestNodeTLS high;

    explicit OrderedPair(
      ccf::IdentityIdFormat format = ccf::IdentityIdFormat::SHA256,
      size_t max_frame_size = Fixture::MAX_FRAME_SIZE,
      std::chrono::milliseconds low_idle_timeout = 10s) :
      low{"127.0.0.1", 0, max_frame_size, low_idle_timeout},
      high{"127.0.0.1", 0, max_frame_size, 10s}
    {
      service.endorse(low_identity);
      service.endorse(high_identity);
      if (high_identity.id() < low_identity.id())
      {
        std::swap(low_identity, high_identity);
      }
      REQUIRE(low_identity.id() < high_identity.id());
      low_id = low_identity.id(format);
      high_id = high_identity.id(format);
      low.set_identity(service.cert, low_identity.key, low_identity.cert);
      low.set_handler(low_received);
      high.set_identity(service.cert, high_identity.key, high_identity.cert);
      high.set_handler(high_received);
      uv_run(uv_default_loop(), UV_RUN_NOWAIT);
    }

    ~OrderedPair()
    {
      low.stop();
      high.stop();
      uv_run(uv_default_loop(), UV_RUN_NOWAIT);
    }

    bool send_low(
      ccf::NodeMsgType purpose,
      uint8_t tag,
      bool dial = false,
      std::atomic<::tcp::ConnID>* id = nullptr)
    {
      return send_frame(
        low,
        dial ? std::optional{std::format("127.0.0.1:{}", high.port())} :
               std::nullopt,
        high_id,
        purpose,
        tagged_frame(low_id, purpose, tag),
        id);
    }

    bool send_high(
      ccf::NodeMsgType purpose,
      uint8_t tag,
      bool dial = false,
      std::atomic<::tcp::ConnID>* id = nullptr)
    {
      return send_frame(
        high,
        dial ? std::optional{std::format("127.0.0.1:{}", low.port())} :
               std::nullopt,
        low_id,
        purpose,
        tagged_frame(high_id, purpose, tag),
        id);
    }
  };

  struct RecordingTransport : ccf::AbstractNodeTransport
  {
    std::optional<ccf::NodeId> enabled;
    std::vector<Receiver::Message> tls_messages;
    size_t identities = 0;
    size_t tls_stops = 0;
    bool tls_send_result = true;

    void stop_tls() override
    {
      ++tls_stops;
    }

    void set_inbound_handler(std::shared_ptr<ccf::NodeInboundHandler>) override
    {}

    void associate_tls_address(
      const ccf::NodeId& peer,
      const std::optional<std::string>& address) override
    {
      enabled = address ? std::optional(peer) : std::nullopt;
    }

    void set_tls_identity(
      const ccf::crypto::Pem&,
      ccf::crypto::ECKeyPairPtr,
      const ccf::crypto::Pem&) override
    {
      ++identities;
    }

    bool send_tls(
      const ccf::NodeId& to,
      ccf::NodeMsgType purpose,
      const ccf::NodeId& from,
      std::span<const uint8_t> header,
      std::span<const uint8_t> data) override
    {
      if (enabled != to)
      {
        return false;
      }
      std::vector<uint8_t> payload;
      payload.reserve(header.size() + data.size());
      payload.insert(payload.end(), header.begin(), header.end());
      payload.insert(payload.end(), data.begin(), data.end());
      tls_messages.push_back({purpose, from, std::move(payload)});
      return tls_send_result;
    }
  };
}

TEST_CASE("NodeTLS accepts endorsed identities on separate purpose streams")
{
  auto alice_format = ccf::IdentityIdFormat::SHA256;
  auto bob_format = ccf::IdentityIdFormat::SHA256;
  SUBCASE("SHA256 identities") {}
  SUBCASE("DID-key sender")
  {
    alice_format = ccf::IdentityIdFormat::DIDKey;
  }
  SUBCASE("DID-key receiver")
  {
    bob_format = ccf::IdentityIdFormat::DIDKey;
  }
  SUBCASE("DID-key identities")
  {
    alice_format = bob_format = ccf::IdentityIdFormat::DIDKey;
  }
  Fixture f;
  const auto alice_id = f.alice.id(alice_format);
  const auto bob_id = f.bob.id(bob_format);
  TestNodeTLS sender{"127.0.0.1", 0, Fixture::MAX_FRAME_SIZE, 10s};
  sender.set_identity(f.service.cert, f.alice.key, f.alice.cert);
  auto replies = std::make_shared<Receiver>();
  sender.set_handler(replies);
  const auto address = std::format("127.0.0.1:{}", f.node.port());
  LoopRunner loop;
  const auto consensus = consensus_payload();
  const auto forwarding = forwarding_payload();
  send_frame(
    sender,
    address,
    bob_id,
    ccf::consensus_msg,
    frame(alice_id, ccf::consensus_msg, consensus));
  send_frame(
    sender,
    address,
    bob_id,
    ccf::forwarded_msg,
    frame(alice_id, ccf::forwarded_msg, forwarding));
  REQUIRE(f.received->wait(2));
  const auto messages = f.received->snapshot();
  REQUIRE(messages.size() == 2);
  for (const auto& message : messages)
  {
    CHECK(message.from == alice_id);
    CHECK(
      message.payload ==
      (message.purpose == ccf::consensus_msg ? consensus : forwarding));
  }
  CHECK(messages[0].purpose != messages[1].purpose);
  for (const auto purpose : {ccf::consensus_msg, ccf::forwarded_msg})
  {
    const auto payload = purpose == ccf::consensus_msg ? consensus : forwarding;
    REQUIRE(f.node.send(
      alice_id,
      purpose,
      std::nullopt,
      [&, reply = frame(bob_id, purpose, payload)](::tcp::ConnID id) mutable {
        f.node.submit_frame(id, std::move(reply));
      }));
  }
  REQUIRE(replies->wait(2));
  for (const auto& reply : replies->snapshot())
  {
    CHECK(reply.from == bob_id);
    CHECK(
      reply.payload ==
      (reply.purpose == ccf::consensus_msg ? consensus : forwarding));
  }
}

TEST_CASE("NodeTLS bounds callbacks only while establishing a purpose stream")
{
  auto purpose = ccf::consensus_msg;
  SUBCASE("consensus keeps only its latest pending callback") {}
  SUBCASE("forwarding keeps its first ten pending callbacks in order")
  {
    purpose = ccf::forwarded_msg;
  }

  Fixture f;
  TestNodeTLS sender{"127.0.0.1", 0, Fixture::MAX_FRAME_SIZE, 10s};
  sender.set_identity(f.service.cert, f.alice.key, f.alice.cert);
  const auto address = std::format("127.0.0.1:{}", f.node.port());
  std::atomic<size_t> callbacks = 0;
  std::atomic<::tcp::ConnID> stream_id = 0;
  const auto payload = [&](uint8_t sequence) {
    auto result = purpose == ccf::consensus_msg ? consensus_payload() :
                                                  forwarding_payload();
    result.push_back(sequence);
    return result;
  };
  const auto queue = [&](uint8_t sequence) {
    return sender.send(
      f.bob.id(),
      purpose,
      address,
      [&, framed = frame(f.alice.id(), purpose, payload(sequence))](
        ::tcp::ConnID id) mutable {
        const auto previous = stream_id.exchange(id);
        if (previous != 0)
        {
          CHECK(id == previous);
        }
        ++callbacks;
        sender.submit_frame(id, std::move(framed));
      });
  };

  // Without running libuv, no TCP connection or TLS handshake can complete.
  for (uint8_t sequence = 0; sequence < 12; ++sequence)
  {
    CHECK(queue(sequence) == (purpose == ccf::consensus_msg || sequence < 10));
  }
  CHECK(callbacks == 0);
  CHECK(f.received->snapshot().empty());

  const size_t pending_count = purpose == ccf::consensus_msg ? 1 : 10;
  LoopRunner loop;
  REQUIRE(f.received->wait(pending_count));
  CHECK(callbacks == pending_count);
  const auto pending = f.received->snapshot();
  REQUIRE(pending.size() == pending_count);
  for (size_t i = 0; i < pending_count; ++i)
  {
    CHECK(pending[i].from == f.alice.id());
    CHECK(pending[i].purpose == purpose);
    CHECK(
      pending[i].payload == payload(purpose == ccf::consensus_msg ? 11 : i));
  }

  for (uint8_t sequence = 12; sequence < 27; ++sequence)
  {
    CHECK(queue(sequence));
    CHECK(callbacks == pending_count + sequence - 11);
  }
  REQUIRE(f.received->wait(pending_count + 15));
  CHECK_FALSE(f.received->wait(pending_count + 16, 50ms));
  const auto established = f.received->snapshot();
  REQUIRE(established.size() == pending_count + 15);
  for (size_t i = 0; i < 15; ++i)
  {
    CHECK(established[pending_count + i].from == f.alice.id());
    CHECK(established[pending_count + i].purpose == purpose);
    CHECK(established[pending_count + i].payload == payload(12 + i));
  }
}

TEST_CASE("NodeTLS serializes submission before accepting a newer send")
{
  bool established = false;
  SUBCASE("Establishment backlog") {}
  SUBCASE("Established stream")
  {
    established = true;
  }

  Fixture f;
  ccf::NodeTLS sender{"127.0.0.1", 0, Fixture::MAX_FRAME_SIZE, 10s};
  sender.set_identity(f.service.cert, f.alice.key, f.alice.cert);
  const auto address = std::format("127.0.0.1:{}", f.node.port());
  std::promise<void> entered;
  auto first_entered = entered.get_future();
  std::promise<void> release;
  auto released = release.get_future();
  std::vector<int> submitted;
  std::mutex submitted_mutex;
  const auto record = [&](int sequence) {
    std::lock_guard guard(submitted_mutex);
    submitted.push_back(sequence);
  };
  const auto first = [&](::tcp::ConnID) {
    entered.set_value();
    // Hold submission open to test exclusion, without timing the handshake.
    CHECK(released.wait_for(3s) == std::future_status::ready);
    record(1);
  };
  if (!established)
  {
    REQUIRE(sender.send(f.bob.id(), ccf::forwarded_msg, address, first));
  }
  LoopRunner loop;
  if (established)
  {
    std::promise<void> ready;
    auto authenticated = ready.get_future();
    REQUIRE(
      sender.send(f.bob.id(), ccf::forwarded_msg, address, [&](::tcp::ConnID) {
        ready.set_value();
      }));
    REQUIRE(authenticated.wait_for(3s) == std::future_status::ready);
  }
  auto earlier = std::async(std::launch::async, [&]() {
    return !established ||
      sender.send(f.bob.id(), ccf::forwarded_msg, address, first);
  });
  REQUIRE(first_entered.wait_for(3s) == std::future_status::ready);
  std::promise<void> attempted;
  auto newer_attempted = attempted.get_future();
  auto newer = std::async(std::launch::async, [&]() {
    attempted.set_value();
    return sender.send(
      f.bob.id(), ccf::forwarded_msg, address, [&](::tcp::ConnID) {
        record(2);
      });
  });
  REQUIRE(newer_attempted.wait_for(3s) == std::future_status::ready);
  CHECK(newer.wait_for(50ms) == std::future_status::timeout);
  release.set_value();
  CHECK(earlier.get());
  CHECK(newer.get());
  std::lock_guard guard(submitted_mutex);
  CHECK(submitted == std::vector<int>{1, 2});
}

TEST_CASE("NodeTLS discards pending callbacks on failed establishment")
{
  const auto check_discarded = [](ccf::NodeMsgType purpose) {
    Fixture f;
    Identity unexpected;
    f.service.endorse(unexpected);
    f.node.set_identity(f.service.cert, unexpected.key, unexpected.cert);
    TestNodeTLS sender{"127.0.0.1", 0, Fixture::MAX_FRAME_SIZE, 10s};
    sender.set_identity(f.service.cert, f.alice.key, f.alice.cert);
    const auto address = std::format("127.0.0.1:{}", f.node.port());
    std::atomic<size_t> callbacks = 0;
    std::vector<std::future<void>> discarded;
    const size_t count = purpose == ccf::consensus_msg ? 1 : 10;
    for (size_t i = 0; i < count; ++i)
    {
      auto pending = std::make_shared<std::promise<void>>();
      discarded.push_back(pending->get_future());
      REQUIRE(sender.send(
        f.bob.id(),
        purpose,
        address,
        [&, pending, framed = frame(f.alice.id(), purpose, {0xaa})](
          ::tcp::ConnID id) mutable {
          ++callbacks;
          pending->set_value();
          sender.submit_frame(id, std::move(framed));
        }));
    }
    CHECK(callbacks == 0);
    {
      LoopRunner loop;
      // A broken promise observes destruction, not just lack of delivery.
      for (auto& callback : discarded)
      {
        REQUIRE(callback.wait_for(3s) == std::future_status::ready);
        CHECK_THROWS_AS(callback.get(), std::future_error);
      }
      CHECK(callbacks == 0);
      CHECK(f.received->snapshot().empty());
    }

    f.node.set_identity(f.service.cert, f.bob.key, f.bob.cert);
    {
      LoopRunner loop;
      CHECK_FALSE(f.received->wait(1, 50ms));
      REQUIRE(send_frame(
        sender,
        address,
        f.bob.id(),
        purpose,
        frame(f.alice.id(), purpose, {0xbb})));
      REQUIRE(f.received->wait(1));
      CHECK_FALSE(f.received->wait(2, 50ms));
      const auto messages = f.received->snapshot();
      REQUIRE(messages.size() == 1);
      CHECK(messages[0].from == f.alice.id());
      CHECK(messages[0].purpose == purpose);
      CHECK(messages[0].payload == std::vector<uint8_t>{0xbb});
      CHECK(callbacks == 0);
    }
  };
  SUBCASE("consensus authentication failure")
  {
    check_discarded(ccf::consensus_msg);
  }
  SUBCASE("forwarding authentication failure")
  {
    check_discarded(ccf::forwarded_msg);
  }
}

TEST_CASE("NodeTLS requires PQ key exchange with existing service credentials")
{
  Fixture f;
  TestNodeTLS strict{
    "127.0.0.1",
    0,
    Fixture::MAX_FRAME_SIZE,
    10s,
    std::nullopt,
    "",
    ccf::tls::TrafficKeyPolicy{},
    ccf::TLSMode::RequirePQ};
  strict.set_identity(f.service.cert, f.bob.key, f.bob.cert);
  strict.set_handler(f.received);
  uv_run(uv_default_loop(), UV_RUN_NOWAIT);
  LoopRunner loop;

  SUBCASE("PQ peer delivers application data")
  {
    Peer peer(
      strict.port(),
      f.service,
      &f.alice,
      "ccf-consensus/1",
      TLS1_3_VERSION,
      std::nullopt,
      "X25519MLKEM768");
    REQUIRE(peer.connect());
    CHECK(has_pq_key_exchange(peer.ssl));
    peer.send(frame(f.alice.id(), ccf::consensus_msg, consensus_payload()));
    REQUIRE(f.received->wait(1));
  }
  SUBCASE("classical-only group is refused before application data")
  {
    Peer peer(
      strict.port(),
      f.service,
      &f.alice,
      "ccf-consensus/1",
      TLS1_3_VERSION,
      std::nullopt,
      "P-384");
    CHECK_FALSE(peer.connect());
    CHECK(f.received->snapshot().empty());
  }
  SUBCASE("outgoing ClientHello offers only approved hybrid groups")
  {
    StalledServer peer{f.alice};
    const auto message =
      frame(f.bob.id(), ccf::consensus_msg, consensus_payload());
    REQUIRE(send_frame(
      strict, peer.address(), f.alice.id(), ccf::consensus_msg, message));
    peer.accept();
    const auto group_count = SSL_get1_groups(peer.ssl, nullptr);
    REQUIRE(group_count == 3);
    std::vector<int> groups(static_cast<size_t>(group_count));
    REQUIRE(SSL_get1_groups(peer.ssl, groups.data()) == group_count);
    std::set<std::string> offered;
    for (const auto group : groups)
    {
      const auto* name = SSL_group_to_name(peer.ssl, group);
      REQUIRE(name != nullptr);
      offered.emplace(name);
    }
    const std::set<std::string> expected{
      "SecP384r1MLKEM1024", "SecP256r1MLKEM768", "X25519MLKEM768"};
    CHECK(offered == expected);
    CHECK(peer.read_exact(message.size()) == message);
  }
  strict.stop();
}

TEST_CASE("NodeTLS enforces mutual authentication and strict ALPN/TLS1.3")
{
  Fixture f;
  LoopRunner loop;
  SUBCASE("trusted peer negotiates TLS1.3 and consensus ALPN")
  {
    Peer peer(f.node.port(), f.service, &f.alice);
    REQUIRE(peer.connect());
    CHECK(SSL_version(peer.ssl) == TLS1_3_VERSION);
    const unsigned char* selected = nullptr;
    unsigned int length = 0;
    SSL_get0_alpn_selected(peer.ssl, &selected, &length);
    CHECK(
      std::string_view(reinterpret_cast<const char*>(selected), length) ==
      "ccf-consensus/1");
    peer.send(frame(f.alice.id(), ccf::consensus_msg, consensus_payload()));
    REQUIRE(f.received->wait(1));
  }
  SUBCASE("no client certificate")
  {
    Peer peer(f.node.port(), f.service, nullptr);
    peer.connect();
    CHECK(peer.closed());
  }
  SUBCASE("client signed by another service")
  {
    Service unrelated;
    Identity stranger;
    unrelated.endorse(stranger);
    Peer peer(f.node.port(), f.service, &stranger);
    peer.connect();
    CHECK(peer.closed());
  }
  SUBCASE("unsupported ALPN")
  {
    Peer peer(f.node.port(), f.service, &f.alice, "h2");
    CHECK_FALSE(peer.connect());
  }
  SUBCASE("missing ALPN")
  {
    Peer peer(f.node.port(), f.service, &f.alice, "");
    peer.connect();
    CHECK(peer.closed());
  }
  SUBCASE("TLS1.2")
  {
    Peer peer(
      f.node.port(), f.service, &f.alice, "ccf-consensus/1", TLS1_2_VERSION);
    CHECK_FALSE(peer.connect());
  }
}

TEST_CASE("NodeTLS rejects historical service endorsements as credentials")
{
  // Recovery preserves the service subject but replaces its key.
  Fixture f;
  Service previous;
  const auto endorsement = f.service.endorse_historical(previous);
  REQUIRE(ccf::crypto::make_unique_verifier(endorsement)
            ->verify_certificate({&f.service.cert}, {}, true));

  Identity old_node;
  previous.endorse(old_node);
  Identity old_service;
  old_service.key = previous.key;
  old_service.cert = endorsement;

  TestNodeTLS impostor{"127.0.0.1", 0, Fixture::MAX_FRAME_SIZE, 10s};
  impostor.set_identity(f.service.cert, old_service.key, old_service.cert);
  impostor.set_handler(f.received);
  TestNodeTLS sender{"127.0.0.1", 0, Fixture::MAX_FRAME_SIZE, 10s};
  sender.set_identity(f.service.cert, f.alice.key, f.alice.cert);
  uv_run(uv_default_loop(), UV_RUN_NOWAIT);
  LoopRunner loop;

  SUBCASE("historical node without endorsement")
  {
    Peer peer(f.node.port(), f.service, &old_node);
    peer.connect();
    peer.try_send(
      frame(old_node.id(), ccf::consensus_msg, consensus_payload()));
    CHECK(peer.closed());
  }
  SUBCASE("historical node chained through historical endorsement")
  {
    old_node.chain = {endorsement};
    Peer peer(f.node.port(), f.service, &old_node);
    peer.connect();
    peer.try_send(
      frame(old_node.id(), ccf::consensus_msg, consensus_payload()));
    CHECK(peer.closed());
  }
  SUBCASE("historical endorsement presented as peer certificate")
  {
    Peer peer(f.node.port(), f.service, &old_service);
    peer.connect();
    peer.try_send(
      frame(old_service.id(), ccf::consensus_msg, consensus_payload()));
    CHECK(peer.closed());
  }
  SUBCASE("outgoing to historical endorsement presented as peer certificate")
  {
    send_frame(
      sender,
      std::format("127.0.0.1:{}", impostor.port()),
      old_service.id(),
      ccf::consensus_msg,
      frame(f.alice.id(), ccf::consensus_msg, consensus_payload()));
    CHECK_FALSE(f.received->wait(1, 500ms));
  }
  CHECK(f.received->snapshot().empty());
}

TEST_CASE("NodeTLS rejects invalid frames without delivering their payload")
{
  Fixture f;
  LoopRunner loop;
  Peer peer(f.node.port(), f.service, &f.alice);
  REQUIRE(peer.connect());
  std::vector<uint8_t> invalid;
  SUBCASE("oversize length without body")
  {
    invalid = bytes(uint32_t{Fixture::MAX_FRAME_SIZE + 1});
  }
  SUBCASE("zero length")
  {
    invalid = bytes(uint32_t{0});
  }
  SUBCASE("truncated message type")
  {
    invalid = bytes(uint32_t{1});
    invalid.push_back(0);
  }
  SUBCASE("truncated sender")
  {
    invalid = bytes(uint32_t{sizeof(ccf::NodeMsgType)});
    const auto purpose = bytes(ccf::consensus_msg);
    invalid.insert(invalid.end(), purpose.begin(), purpose.end());
  }
  SUBCASE("claimed identity differs from authenticated key")
  {
    invalid = frame(f.bob.id(), ccf::consensus_msg, consensus_payload());
  }
  SUBCASE("claimed DID-key identity differs from authenticated key")
  {
    invalid = frame(
      f.bob.id(ccf::IdentityIdFormat::DIDKey),
      ccf::consensus_msg,
      consensus_payload());
  }
  SUBCASE("malformed DID-key identity")
  {
    invalid = frame(
      ccf::NodeId{"did:key:invalid"}, ccf::consensus_msg, consensus_payload());
  }
  SUBCASE("purpose differs from ALPN")
  {
    invalid = frame(f.alice.id(), ccf::forwarded_msg, forwarding_payload());
  }
  SUBCASE("removed channel purpose")
  {
    invalid = frame(
      f.alice.id(), static_cast<ccf::NodeMsgType>(0), consensus_payload());
  }
  peer.send(invalid);
  CHECK(peer.closed());
  CHECK(f.received->snapshot().empty());
  Peer replacement(f.node.port(), f.service, &f.alice);
  REQUIRE(replacement.connect());
  replacement.send(
    frame(f.alice.id(), ccf::consensus_msg, consensus_payload()));
  REQUIRE(f.received->wait(1));
}

TEST_CASE("NodeTLS buffers fragmented frames and splits coalesced frames")
{
  Fixture f;
  LoopRunner loop;
  Peer peer(f.node.port(), f.service, &f.alice);
  REQUIRE(peer.connect());
  const auto first =
    frame(f.alice.id(), ccf::consensus_msg, consensus_payload());
  peer.send({first.begin(), first.begin() + 2});
  CHECK_FALSE(f.received->wait(1, 50ms));
  std::vector<uint8_t> rest(first.begin() + 2, first.end());
  rest.insert(rest.end(), first.begin(), first.end());
  peer.send(rest);
  REQUIRE(f.received->wait(2));
  for (const auto& message : f.received->snapshot())
  {
    CHECK(message.from == f.alice.id());
    CHECK(message.payload == consensus_payload());
  }
}

TEST_CASE("NodeTLS authenticates the expected outgoing peer identity")
{
  Fixture f;
  TestNodeTLS sender{"127.0.0.1", 0, Fixture::MAX_FRAME_SIZE, 10s};
  sender.set_identity(f.service.cert, f.alice.key, f.alice.cert);
  ccf::NodeId wrong_peer{std::string(64, '0')};
  SUBCASE("wrong SHA256 peer") {}
  SUBCASE("wrong DID-key peer")
  {
    wrong_peer = f.alice.id(ccf::IdentityIdFormat::DIDKey);
  }
  const auto address = std::format("127.0.0.1:{}", f.node.port());
  LoopRunner loop;
  send_frame(
    sender,
    address,
    wrong_peer,
    ccf::consensus_msg,
    frame(f.alice.id(), ccf::consensus_msg, consensus_payload()));
  CHECK_FALSE(f.received->wait(1, 150ms));
  send_frame(
    sender,
    address,
    f.bob.id(),
    ccf::consensus_msg,
    frame(f.alice.id(), ccf::consensus_msg, consensus_payload()));
  REQUIRE(f.received->wait(1));
  CHECK_FALSE(f.received->wait(2, 50ms));
}

TEST_CASE("NodeTLS accepts expired endorsements and preserves renewed streams")
{
  auto format = ccf::IdentityIdFormat::SHA256;
  SUBCASE("SHA256 identity") {}
  SUBCASE("DID-key identity")
  {
    format = ccf::IdentityIdFormat::DIDKey;
  }
  Fixture f;
  const auto alice_id = f.alice.id(format);
  f.service.endorse(f.alice, true);
  f.service.endorse(f.bob, true);
  f.node.set_identity(f.service.cert, f.bob.key, f.bob.cert);
  LoopRunner loop;
  std::optional<Peer> peer;
  peer.emplace(f.node.port(), f.service, &f.alice);
  REQUIRE(peer->connect());
  const auto message = frame(alice_id, ccf::consensus_msg, consensus_payload());
  peer->send(message);
  REQUIRE(f.received->wait(1));
  const auto old_id = f.bob.id();
  const auto old_cert = f.bob.cert;
  f.service.endorse(f.bob);
  REQUIRE(f.bob.cert != old_cert);
  REQUIRE(f.bob.id() == old_id);
  f.node.set_identity(f.service.cert, f.bob.key, f.bob.cert);
  peer->send(message);
  REQUIRE(f.received->wait(2));
  peer.reset();
  Peer replacement(f.node.port(), f.service, &f.alice);
  REQUIRE(replacement.connect());
  CHECK_FALSE(f.received->wait(3, 50ms));
  replacement.send(message);
  REQUIRE(f.received->wait(3));
}

TEST_CASE("NodeTLS replaces only the incoming stream with the same purpose")
{
  auto format = ccf::IdentityIdFormat::SHA256;
  SUBCASE("SHA256 identity") {}
  SUBCASE("DID-key identity")
  {
    format = ccf::IdentityIdFormat::DIDKey;
  }
  Fixture f;
  const auto alice_id = f.alice.id(format);
  LoopRunner loop;
  Peer old(f.node.port(), f.service, &f.alice);
  REQUIRE(old.connect());
  const auto consensus =
    frame(alice_id, ccf::consensus_msg, consensus_payload());
  old.send(consensus);
  REQUIRE(f.received->wait(1));
  Peer forwarding(f.node.port(), f.service, &f.alice, "ccf-forwarding/1");
  REQUIRE(forwarding.connect());
  const auto forwarded =
    frame(alice_id, ccf::forwarded_msg, forwarding_payload());
  forwarding.send(forwarded);
  REQUIRE(f.received->wait(2));
  Peer replacement(f.node.port(), f.service, &f.alice);
  REQUIRE(replacement.connect());
  replacement.send(consensus);
  REQUIRE(f.received->wait(3));
  CHECK(old.closed());
  forwarding.send(forwarded);
  REQUIRE(f.received->wait(4));
  const auto messages = f.received->snapshot();
  REQUIRE(messages.size() == 4);
  CHECK(messages[0].purpose == ccf::consensus_msg);
  CHECK(messages[1].purpose == ccf::forwarded_msg);
  CHECK(messages[2].purpose == ccf::consensus_msg);
  CHECK(messages[3].purpose == ccf::forwarded_msg);
}

TEST_CASE(
  "NodeTLS handles remote close of outgoing streams without replaying queued "
  "frames")
{
  uint64_t record_budget = 2;
  auto format = ccf::IdentityIdFormat::SHA256;
  SUBCASE("SHA256 peer, budget 2") {}
  SUBCASE("DID-key peer, budget 3")
  {
    format = ccf::IdentityIdFormat::DIDKey;
    record_budget = 3;
  }
  Fixture f;
  const auto peer_id = f.bob.id(format);
  std::mutex mutex;
  std::condition_variable cv;
  std::vector<uint8_t> received;
  std::atomic<size_t> key_updates = 0;
  ::tcp::ConnID incoming_id = 0;
  size_t handshakes = 0;
  size_t closes = 0;
  ccf::tls::OpenSSLServer observer(
    {.host = "127.0.0.1",
     .cert_pem = f.bob.cert.str(),
     .key_pem = f.bob.key->private_key_pem().str(),
     .alpn = "ccf-consensus/1",
     .on_handshake =
       [&](::tcp::ConnID id, SSL* ssl, bool outgoing) {
         CHECK_FALSE(outgoing);
         CHECK(SSL_version(ssl) == TLS1_3_VERSION);
         SSL_set_msg_callback_arg(ssl, &key_updates);
         SSL_set_msg_callback(
           ssl,
           [](
             int writing,
             int,
             int type,
             const void* data,
             size_t size,
             SSL*,
             void* argument) {
             if (
               writing == 0 && type == SSL3_RT_HANDSHAKE && size == 5 &&
               *static_cast<const uint8_t*>(data) == SSL3_MT_KEY_UPDATE)
             {
               ++*static_cast<std::atomic<size_t>*>(argument);
             }
           });
         std::lock_guard guard(mutex);
         incoming_id = id;
         ++handshakes;
         cv.notify_all();
         return true;
       }},
    [&](
      ::tcp::ConnID,
      std::vector<uint8_t> data,
      const std::vector<uint8_t>& peer_cert,
      bool) {
      CHECK(ccf::compute_node_id_from_cert_der(peer_cert) == f.alice.id());
      std::lock_guard guard(mutex);
      received.insert(received.end(), data.begin(), data.end());
      cv.notify_all();
    },
    [&](::tcp::ConnID) {
      std::lock_guard guard(mutex);
      ++closes;
      cv.notify_all();
    });
  observer.start();
  TestNodeTLS sender{
    "127.0.0.1",
    0,
    Fixture::MAX_FRAME_SIZE,
    10s,
    std::nullopt,
    {},
    {.record_budget = record_budget}};
  sender.set_identity(f.service.cert, f.alice.key, f.alice.cert);
  const auto address = std::format("127.0.0.1:{}", observer.port());
  std::vector<uint8_t> initial;
  ::tcp::ConnID old_outgoing_id = 0;
  {
    LoopRunner loop;
    for (uint8_t sequence = 0; sequence < 8; ++sequence)
    {
      auto payload = consensus_payload();
      payload.push_back(sequence);
      const auto message = frame(f.alice.id(), ccf::consensus_msg, payload);
      initial.insert(initial.end(), message.begin(), message.end());
      send_frame(sender, address, peer_id, ccf::consensus_msg, message);
      std::unique_lock lock(mutex);
      REQUIRE(cv.wait_for(
        lock, 3s, [&]() { return received.size() == initial.size(); }));
      REQUIRE(handshakes == 1);
      REQUIRE(received == initial);
    }
    CHECK(key_updates >= 3);
    REQUIRE(
      sender.send(peer_id, ccf::consensus_msg, address, [&](::tcp::ConnID id) {
        old_outgoing_id = id;
      }));
    REQUIRE(old_outgoing_id != 0);
  }
  // With the loop paused, this frame is certainly queued rather than written.
  // FIFO processing may still deliver it before applying close, but must never
  // replay it on a replacement stream.
  auto abandoned_payload = consensus_payload();
  abandoned_payload.push_back(0xaa);
  const auto abandoned =
    frame(f.alice.id(), ccf::consensus_msg, abandoned_payload);
  send_frame(sender, address, peer_id, ccf::consensus_msg, abandoned);
  observer.close_connection(incoming_id);
  {
    LoopRunner loop;
    std::vector<uint8_t> before_reconnect;
    {
      std::unique_lock lock(mutex);
      REQUIRE(cv.wait_for(lock, 3s, [&]() { return closes == 1; }));
      auto with_abandoned = initial;
      with_abandoned.insert(
        with_abandoned.end(), abandoned.begin(), abandoned.end());
      REQUIRE((received == initial || received == with_abandoned));
      before_reconnect = received;
      CHECK_FALSE(cv.wait_for(lock, 150ms, [&]() {
        return handshakes != 1 || received != before_reconnect;
      }));
    }
    auto next_payload = consensus_payload();
    next_payload.push_back(0xbb);
    const auto next = frame(f.alice.id(), ccf::consensus_msg, next_payload);
    send_frame(sender, address, peer_id, ccf::consensus_msg, next);
    std::unique_lock lock(mutex);
    REQUIRE(cv.wait_for(lock, 3s, [&]() {
      return received.size() >= before_reconnect.size() + next.size();
    }));
    auto expected = before_reconnect;
    expected.insert(expected.end(), next.begin(), next.end());
    CHECK(received == expected);
    CHECK(handshakes == 2);
    lock.unlock();
    // Ledger-ordered assembly can finish after its original stream is gone.
    sender.send_frame(
      old_outgoing_id, frame(f.alice.id(), ccf::consensus_msg, {0xcc}));
    lock.lock();
    CHECK_FALSE(cv.wait_for(
      lock, 150ms, [&]() { return received != expected || handshakes != 2; }));
  }
}

TEST_CASE("NodeTLS breaks simultaneous-dial ties in favour of the lower key ID")
{
  auto format = ccf::IdentityIdFormat::SHA256;
  auto purpose = ccf::consensus_msg;
  SUBCASE("SHA256 consensus") {}
  SUBCASE("DID-key forwarding")
  {
    format = ccf::IdentityIdFormat::DIDKey;
    purpose = ccf::forwarded_msg;
  }

  OrderedPair p{format};
  const std::string_view protocol =
    purpose == ccf::forwarded_msg ? "ccf-forwarding/1" : "ccf-consensus/1";
  std::atomic<::tcp::ConnID> low_out_id = 0;
  std::atomic<::tcp::ConnID> high_out_id = 0;

  // Queue both dials before starting the loop so both peers race on handshake.
  REQUIRE(p.send_low(purpose, 1, true, &low_out_id));
  REQUIRE(p.send_high(purpose, 0xaa, true, &high_out_id));

  LoopRunner loop;
  REQUIRE(p.high_received->wait(1));
  const auto first = p.high_received->snapshot();
  REQUIRE(first.size() == 1);
  CHECK(first[0].from == p.low_id);
  CHECK(first[0].purpose == purpose);
  CHECK(first[0].payload == tagged_payload(purpose, 1));
  REQUIRE(low_out_id.load() != 0);
  CHECK_FALSE(p.low_received->wait(1, 150ms));

  // low keeps its outgoing stream and rejects a competing incoming dial.
  {
    Peer competing(p.low.port(), p.service, &p.high_identity, protocol);
    competing.connect();
    competing.try_send(tagged_frame(p.high_id, purpose, 0xbb));
    CHECK(competing.closed());
    CHECK_FALSE(p.low_received->wait(1, 100ms));
  }

  // Subsequent sends without an address prove high adopted low's incoming
  // stream and low kept its original outgoing ConnID.
  std::atomic<::tcp::ConnID> high_adopted_id = 0;
  REQUIRE(p.send_high(purpose, 2, false, &high_adopted_id));
  REQUIRE(p.low_received->wait(1));
  const auto low_messages = p.low_received->snapshot();
  REQUIRE(low_messages.size() == 1);
  CHECK(low_messages[0].from == p.high_id);
  CHECK(low_messages[0].purpose == purpose);
  CHECK(low_messages[0].payload == tagged_payload(purpose, 2));
  REQUIRE(high_adopted_id.load() != 0);
  if (const auto old_high_out = high_out_id.load(); old_high_out != 0)
  {
    CHECK(high_adopted_id.load() != old_high_out);
    p.high.send_frame(old_high_out, tagged_frame(p.high_id, purpose, 0xcc));
  }

  std::atomic<::tcp::ConnID> low_reused_id = 0;
  REQUIRE(p.send_low(purpose, 3, false, &low_reused_id));
  REQUIRE(p.high_received->wait(2));
  CHECK(low_reused_id.load() == low_out_id.load());
  CHECK(p.high_received->snapshot()[1].payload == tagged_payload(purpose, 3));
  CHECK_FALSE(p.low_received->wait(2, 100ms));
}

TEST_CASE(
  "NodeTLS force-closes high key ID competing outgoing stream without replay")
{
  auto format = ccf::IdentityIdFormat::SHA256;
  bool authenticated_outgoing = false;
  SUBCASE("pending outgoing callback discarded") {}
  SUBCASE("authenticated outgoing stream force-closed")
  {
    format = ccf::IdentityIdFormat::DIDKey;
    authenticated_outgoing = true;
  }

  OrderedPair p{format};
  if (!authenticated_outgoing)
  {
    // A silent listener holds high's competing outgoing dial open in streams so
    // low's incoming handshake deterministically replaces it.
    ListeningSocket stalled;
    std::atomic<size_t> pending_callbacks = 0;
    auto pending = std::make_shared<std::promise<void>>();
    auto discarded = pending->get_future();
    REQUIRE(p.high.send(
      p.low_id,
      ccf::consensus_msg,
      stalled.address(),
      [&, pending, framed = tagged_frame(p.high_id, ccf::consensus_msg, 0xaa)](
        ::tcp::ConnID id) mutable {
        ++pending_callbacks;
        pending->set_value();
        p.high.submit_frame(id, std::move(framed));
      }));
    pending.reset();

    LoopRunner loop;
    REQUIRE(p.send_low(ccf::consensus_msg, 1, true));
    REQUIRE(p.high_received->wait(1));
    REQUIRE(discarded.wait_for(3s) == std::future_status::ready);
    CHECK_THROWS_AS(discarded.get(), std::future_error);
    CHECK(pending_callbacks == 0);

    REQUIRE(p.send_high(ccf::consensus_msg, 2));
    REQUIRE(p.low_received->wait(1));
    CHECK(
      p.low_received->snapshot()[0].payload ==
      tagged_payload(ccf::consensus_msg, 2));
    return;
  }

  StalledServer observer{p.low_identity};

  LoopRunner loop;
  std::atomic<::tcp::ConnID> high_out_id = 0;
  const auto initial_frame = tagged_frame(p.high_id, ccf::consensus_msg, 0x10);
  REQUIRE(send_frame(
    p.high,
    observer.address(),
    p.low_id,
    ccf::consensus_msg,
    initial_frame,
    &high_out_id));
  observer.accept();
  REQUIRE(observer.read_exact(initial_frame.size()) == initial_frame);
  REQUIRE(high_out_id.load() != 0);

  // Backpressure high's outgoing stream before the competing dial arrives so
  // only a forced close can drop it without draining queued output.
  constexpr size_t prefix_size = 64;
  const auto stalled = stalled_batch(p.high_id, ccf::consensus_msg);
  REQUIRE(
    send_frame(p.high, std::nullopt, p.low_id, ccf::consensus_msg, stalled));
  REQUIRE(
    observer.read_exact(prefix_size) ==
    std::vector<uint8_t>(stalled.begin(), stalled.begin() + prefix_size));

  REQUIRE(p.send_low(ccf::consensus_msg, 1, true));
  REQUIRE(p.high_received->wait(1));
  REQUIRE(observer.wait_closed_without_draining());

  // Late frames targeting the force-closed outgoing ConnID must be dropped.
  p.high.send_frame(
    high_out_id.load(), tagged_frame(p.high_id, ccf::consensus_msg, 0xdd));

  std::atomic<::tcp::ConnID> adopted_id = 0;
  REQUIRE(p.send_high(ccf::consensus_msg, 2, false, &adopted_id));
  REQUIRE(p.low_received->wait(1));
  CHECK(adopted_id.load() != 0);
  CHECK(adopted_id.load() != high_out_id.load());
  CHECK(
    p.low_received->snapshot()[0].payload ==
    tagged_payload(ccf::consensus_msg, 2));
  CHECK_FALSE(p.low_received->wait(2, 50ms));
}

TEST_CASE("NodeTLS tie-breaks consensus and forwarding streams independently")
{
  auto existing_purpose = ccf::forwarded_msg;
  auto racing_purpose = ccf::consensus_msg;
  SUBCASE("consensus tie-break preserves high-to-low forwarding stream") {}
  SUBCASE("forwarding tie-break preserves high-to-low consensus stream")
  {
    existing_purpose = ccf::consensus_msg;
    racing_purpose = ccf::forwarded_msg;
  }

  OrderedPair p;
  std::atomic<::tcp::ConnID> high_existing_id = 0;
  std::atomic<::tcp::ConnID> low_existing_id = 0;
  {
    LoopRunner loop;
    REQUIRE(p.send_high(existing_purpose, 1, true, &high_existing_id));
    REQUIRE(p.low_received->wait(1));
    REQUIRE(p.send_low(existing_purpose, 2, false, &low_existing_id));
    REQUIRE(p.high_received->wait(1));
  }
  REQUIRE(high_existing_id.load() != 0);
  REQUIRE(low_existing_id.load() != 0);

  // Simultaneously dial the other purpose while leaving the established stream
  // untouched.
  std::atomic<::tcp::ConnID> low_racing_id = 0;
  REQUIRE(p.send_low(racing_purpose, 3, true, &low_racing_id));
  REQUIRE(p.send_high(racing_purpose, 0xaa, true));

  LoopRunner loop;
  REQUIRE(p.high_received->wait(2));
  CHECK(p.high_received->snapshot()[1].purpose == racing_purpose);
  CHECK_FALSE(p.low_received->wait(2, 150ms));

  std::atomic<::tcp::ConnID> high_racing_id = 0;
  REQUIRE(p.send_high(racing_purpose, 4, false, &high_racing_id));
  REQUIRE(p.low_received->wait(2));
  CHECK(high_racing_id.load() != high_existing_id.load());

  std::atomic<::tcp::ConnID> high_existing_after = 0;
  std::atomic<::tcp::ConnID> low_existing_after = 0;
  REQUIRE(p.send_high(existing_purpose, 5, false, &high_existing_after));
  REQUIRE(p.low_received->wait(3));
  CHECK(high_existing_after.load() == high_existing_id.load());
  CHECK(
    p.low_received->snapshot()[2].payload ==
    tagged_payload(existing_purpose, 5));

  REQUIRE(p.send_low(existing_purpose, 6, false, &low_existing_after));
  REQUIRE(p.high_received->wait(3));
  CHECK(low_existing_after.load() == low_existing_id.load());
  CHECK(low_racing_id.load() != low_existing_id.load());
  CHECK(
    p.high_received->snapshot()[2].payload ==
    tagged_payload(existing_purpose, 6));
}

TEST_CASE(
  "NodeTLS rejects sends before setup, invalid addresses, and stale ConnIDs")
{
  Fixture f;
  const auto address = std::format("127.0.0.1:{}", f.node.port());
  auto replies = std::make_shared<Receiver>();
  TestNodeTLS sender{"127.0.0.1", 0, Fixture::MAX_FRAME_SIZE, 10s};
  sender.set_handler(replies);

  bool called = false;
  const auto fail_cb = [&](::tcp::ConnID) { called = true; };
  const auto msg = [&](const ccf::NodeId& from, uint8_t tag) {
    return tagged_frame(from, ccf::consensus_msg, tag);
  };
  const auto send_msg = [&](
                          auto& s,
                          auto addr,
                          const auto& from,
                          const auto& to,
                          uint8_t tag,
                          auto* id) {
    return send_frame(s, addr, to, ccf::consensus_msg, msg(from, tag), id);
  };

  CHECK_FALSE(sender.send(f.bob.id(), ccf::consensus_msg, address, fail_cb));
  CHECK_FALSE(called);

  sender.set_identity(f.service.cert, f.alice.key, f.alice.cert);
  uv_run(uv_default_loop(), UV_RUN_NOWAIT);

  for (const auto& invalid : std::array<std::optional<std::string>, 4>{
         std::nullopt, "", "host:0", "127.0.0.1:notaport"})
  {
    CHECK_FALSE(sender.send(f.bob.id(), ccf::consensus_msg, invalid, fail_cb));
    CHECK_FALSE(called);
  }

  sender.send_frame(999999, msg(f.alice.id(), 1));

  std::atomic<::tcp::ConnID> outgoing_id = 0;
  std::atomic<::tcp::ConnID> incoming_id = 0;
  LoopRunner loop;
  REQUIRE(send_msg(sender, address, f.alice.id(), f.bob.id(), 2, &outgoing_id));
  REQUIRE(f.received->wait(1));
  REQUIRE(
    send_msg(f.node, std::nullopt, f.bob.id(), f.alice.id(), 3, &incoming_id));
  REQUIRE(replies->wait(1));
  REQUIRE(outgoing_id.load() != 0);
  REQUIRE(incoming_id.load() != 0);

  // An invalid frame triggers peer-side rejection and closes both ends.
  sender.send_frame(outgoing_id.load(), bytes(uint32_t{0}));
  const auto wait_closed = [](TestNodeTLS& tls, const ccf::NodeId& peer) {
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    while (tls.send(peer, ccf::consensus_msg, std::nullopt, [](::tcp::ConnID) {
    }) && std::chrono::steady_clock::now() < deadline)
    {
      std::this_thread::sleep_for(10ms);
    }
    return !tls.send(
      peer, ccf::consensus_msg, std::nullopt, [](::tcp::ConnID) {});
  };
  REQUIRE(wait_closed(f.node, f.alice.id()));
  REQUIRE(wait_closed(sender, f.bob.id()));
  CHECK_FALSE(
    sender.send(f.bob.id(), ccf::consensus_msg, std::nullopt, fail_cb));
  CHECK_FALSE(called);

  std::atomic<::tcp::ConnID> reconnected_id = 0;
  REQUIRE(
    send_msg(sender, address, f.alice.id(), f.bob.id(), 4, &reconnected_id));
  REQUIRE(f.received->wait(2));
  CHECK(reconnected_id.load() != outgoing_id.load());

  sender.send_frame(outgoing_id.load(), msg(f.alice.id(), 0xcc));
  f.node.send_frame(incoming_id.load(), msg(f.bob.id(), 0xdd));
  CHECK_FALSE(f.received->wait(3, 100ms));
  CHECK_FALSE(replies->wait(2, 100ms));
  CHECK(
    f.received->snapshot()[1].payload == tagged_payload(ccf::consensus_msg, 4));
}

TEST_CASE(
  "NodeTLS accepts an exact max_frame_size frame and rejects max_frame_size + "
  "1")
{
  Fixture f;
  LoopRunner loop;
  Peer peer(f.node.port(), f.service, &f.alice);
  REQUIRE(peer.connect());

  const size_t header_size =
    sizeof(ccf::NodeMsgType) + sizeof(size_t) + f.alice.id().size();
  const std::vector<uint8_t> exact_payload(
    Fixture::MAX_FRAME_SIZE - header_size, 0x5a);
  const auto exact = frame(f.alice.id(), ccf::consensus_msg, exact_payload);
  REQUIRE(exact.size() == sizeof(uint32_t) + Fixture::MAX_FRAME_SIZE);

  peer.send(exact);
  REQUIRE(f.received->wait(1));
  CHECK(f.received->snapshot()[0].payload == exact_payload);

  auto oversize_payload = exact_payload;
  oversize_payload.push_back(0x5b);
  const auto oversize =
    frame(f.alice.id(), ccf::consensus_msg, oversize_payload);
  REQUIRE(oversize.size() == sizeof(uint32_t) + Fixture::MAX_FRAME_SIZE + 1);

  peer.send(oversize);
  CHECK(peer.closed());
  CHECK_FALSE(f.received->wait(2, 100ms));

  Peer replacement(f.node.port(), f.service, &f.alice);
  REQUIRE(replacement.connect());
  replacement.send(exact);
  REQUIRE(f.received->wait(2));
  CHECK(f.received->snapshot()[1].payload == exact_payload);
}

TEST_CASE(
  "NodeTLS expires a backpressured stream on idle timeout and reconnects "
  "cleanly")
{
  constexpr size_t large_frame_limit = 1024 * 1024;
  constexpr size_t prefix_size = 64;
  OrderedPair p{ccf::IdentityIdFormat::SHA256, large_frame_limit, 100ms};

  LoopRunner loop;
  Peer stalled_client(
    p.low.port(),
    p.service,
    &p.high_identity,
    "ccf-consensus/1",
    TLS1_3_VERSION,
    4096);
  REQUIRE(stalled_client.connect());
  stalled_client.send(tagged_frame(p.high_id, ccf::consensus_msg, 1));
  REQUIRE(p.low_received->wait(1));

  const auto batch = stalled_batch(p.low_id, ccf::consensus_msg);
  REQUIRE(
    send_frame(p.low, std::nullopt, p.high_id, ccf::consensus_msg, batch));
  REQUIRE(
    stalled_client.read_exact(prefix_size) ==
    std::vector<uint8_t>(batch.begin(), batch.begin() + prefix_size));

  const auto deadline = std::chrono::steady_clock::now() + 10s;
  while (p.low.send(
           p.high_id, ccf::consensus_msg, std::nullopt, [](::tcp::ConnID) {}) &&
         std::chrono::steady_clock::now() < deadline)
  {
    std::this_thread::sleep_for(20ms);
  }
  REQUIRE_FALSE(p.low.send(
    p.high_id, ccf::consensus_msg, std::nullopt, [](::tcp::ConnID) {}));

  // Next send with peer's address reconnects cleanly without replaying any
  // stalled frames.
  REQUIRE(p.send_low(ccf::consensus_msg, 2, true));
  REQUIRE(p.high_received->wait(1));
  CHECK_FALSE(p.high_received->wait(2, 100ms));
  CHECK(
    p.high_received->snapshot()[0].payload ==
    tagged_payload(ccf::consensus_msg, 2));
}

TEST_CASE("NodeTransport retains immutable TLS endpoints across reconnects")
{
  auto tls = std::make_shared<ccf::NodeTLS>(
    "127.0.0.1", 0, Fixture::MAX_FRAME_SIZE, 10s);
  const std::filesystem::path directory =
    std::format("node_transport_test_{}_{}", getpid(), tls->port());

  struct Cleanup
  {
    std::filesystem::path directory;

    ~Cleanup()
    {
      std::filesystem::remove_all(directory);
    }
  } cleanup{directory};

  asynchost::Ledger ledger(directory.string());
  asynchost::LedgerSubsystem subsystem(ledger, 1024);
  asynchost::NodeTransport transport(ledger, subsystem, tls);
  const ccf::NodeId tls_peer{std::string(64, '1')};
  const ccf::NodeId no_endpoint_peer{std::string(64, '2')};
  SUBCASE("registered endpoints cannot change")
  {
    transport.associate_tls_address(tls_peer, "127.0.0.1:8082");
    transport.associate_tls_address(tls_peer, "127.0.0.1:8082");
    CHECK_FALSE(transport.send_tls(
      tls_peer, ccf::consensus_msg, no_endpoint_peer, {}, {}));
    CHECK_THROWS_AS(
      transport.associate_tls_address(tls_peer, std::nullopt),
      std::logic_error);
    CHECK_THROWS_AS(
      transport.associate_tls_address(tls_peer, "127.0.0.1:9999"),
      std::logic_error);
    CHECK_NOTHROW(transport.associate_tls_address(tls_peer, "127.0.0.1:8082"));
    transport.associate_tls_address(no_endpoint_peer, std::nullopt);
    transport.associate_tls_address(no_endpoint_peer, std::nullopt);
    CHECK_FALSE(transport.send_tls(
      no_endpoint_peer, ccf::consensus_msg, tls_peer, {}, {}));
    CHECK_THROWS_AS(
      transport.associate_tls_address(no_endpoint_peer, "127.0.0.1:8082"),
      std::logic_error);
  }
  SUBCASE("lookup misses do not register a peer")
  {
    CHECK_FALSE(transport.send_tls(
      tls_peer, ccf::consensus_msg, no_endpoint_peer, {}, {}));
    CHECK_NOTHROW(transport.associate_tls_address(tls_peer, "127.0.0.1:8082"));
    CHECK_FALSE(transport.send_tls(
      no_endpoint_peer, ccf::consensus_msg, tls_peer, {}, {}));
    transport.associate_tls_address(no_endpoint_peer, std::nullopt);
    CHECK_THROWS_AS(
      transport.associate_tls_address(no_endpoint_peer, "127.0.0.1:8082"),
      std::logic_error);
  }
  SUBCASE("registered endpoint reconnects using the same metadata")
  {
    Service service;
    Identity alice;
    Identity bob;
    service.endorse(alice);
    service.endorse(bob);
    auto received = std::make_shared<Receiver>();
    TestNodeTLS peer_node{"127.0.0.1", 0, Fixture::MAX_FRAME_SIZE, 100ms};
    peer_node.set_identity(service.cert, bob.key, bob.cert);
    peer_node.set_handler(received);
    uv_run(uv_default_loop(), UV_RUN_NOWAIT);
    transport.set_tls_identity(service.cert, alice.key, alice.cert);
    const auto address = std::format("127.0.0.1:{}", peer_node.port());
    transport.associate_tls_address(bob.id(), address);
    const auto consensus = consensus_payload();
    const auto forwarding = forwarding_payload();
    const auto send = [&](ccf::NodeMsgType purpose) {
      if (purpose == ccf::consensus_msg)
      {
        return transport.send_tls(bob.id(), purpose, alice.id(), {}, consensus);
      }
      const auto payload = std::span<const uint8_t>(forwarding);
      return transport.send_tls(
        bob.id(),
        purpose,
        alice.id(),
        payload.first(sizeof(ccf::ForwardedCommandHeader_v3)),
        payload.subspan(sizeof(ccf::ForwardedCommandHeader_v3)));
    };
    {
      LoopRunner loop;
      for (const auto purpose : {ccf::consensus_msg, ccf::forwarded_msg})
      {
        REQUIRE(send(purpose));
      }
      REQUIRE(received->wait(2));
      for (const auto purpose : {ccf::consensus_msg, ccf::forwarded_msg})
      {
        const auto deadline = std::chrono::steady_clock::now() + 3s;
        while (tls->send(bob.id(), purpose, std::nullopt, [](::tcp::ConnID) {
        }) && std::chrono::steady_clock::now() < deadline)
        {
          std::this_thread::sleep_for(10ms);
        }
        REQUIRE_FALSE(
          tls->send(bob.id(), purpose, std::nullopt, [](::tcp::ConnID) {}));
      }
      CHECK_NOTHROW(transport.associate_tls_address(bob.id(), address));
      CHECK_THROWS_AS(
        transport.associate_tls_address(bob.id(), std::nullopt),
        std::logic_error);
      for (const auto purpose : {ccf::consensus_msg, ccf::forwarded_msg})
      {
        REQUIRE(send(purpose));
      }
      REQUIRE(received->wait(4));
      for (const auto& message : received->snapshot())
      {
        CHECK(message.from == alice.id());
        CHECK(
          message.payload ==
          (message.purpose == ccf::consensus_msg ? consensus : forwarding));
      }
      transport.stop_tls();
    }
    peer_node.stop();
    uv_run(uv_default_loop(), UV_RUN_NOWAIT);
  }
  SUBCASE("authenticated streams allow replies before metadata arrives")
  {
    Service service;
    Identity local;
    Identity peer_identity;
    service.endorse(local);
    service.endorse(peer_identity);
    transport.set_tls_identity(service.cert, local.key, local.cert);
    auto received = std::make_shared<Receiver>();
    transport.set_inbound_handler(received);
    const auto peer_id = peer_identity.id(ccf::IdentityIdFormat::DIDKey);
    const auto payload = consensus_payload();
    CHECK_FALSE(
      transport.send_tls(peer_id, ccf::consensus_msg, local.id(), {}, payload));
    uv_run(uv_default_loop(), UV_RUN_NOWAIT);
    {
      LoopRunner loop;
      {
        Peer peer(tls->port(), service, &peer_identity);
        REQUIRE(peer.connect());
        peer.send(frame(peer_id, ccf::consensus_msg, consensus_payload()));
        REQUIRE(received->wait(1));
        const auto reply = frame(local.id(), ccf::consensus_msg, payload);
        REQUIRE(transport.send_tls(
          peer_id, ccf::consensus_msg, local.id(), {}, payload));
        CHECK(peer.read_exact(reply.size()) == reply);
        transport.associate_tls_address(peer_id, std::nullopt);
        REQUIRE(transport.send_tls(
          peer_id, ccf::consensus_msg, local.id(), {}, payload));
        CHECK(peer.read_exact(reply.size()) == reply);
        CHECK_FALSE(transport.send_tls(
          peer_id, ccf::forwarded_msg, local.id(), {}, forwarding_payload()));
      }
      const auto deadline = std::chrono::steady_clock::now() + 3s;
      while (
        tls->send(
          peer_id, ccf::consensus_msg, std::nullopt, [](::tcp::ConnID) {}) &&
        std::chrono::steady_clock::now() < deadline)
      {
        std::this_thread::sleep_for(10ms);
      }
      REQUIRE_FALSE(tls->send(
        peer_id, ccf::consensus_msg, std::nullopt, [](::tcp::ConnID) {}));
    }
    CHECK_FALSE(
      transport.send_tls(peer_id, ccf::consensus_msg, local.id(), {}, payload));
    CHECK_THROWS_AS(
      transport.associate_tls_address(peer_id, "127.0.0.1:8082"),
      std::logic_error);
  }
  transport.stop_tls();
  uv_run(uv_default_loop(), UV_RUN_NOWAIT);
}

TEST_CASE("NodeToNode sends consensus and forwarding exclusively over TLS")
{
  Service service;
  Identity alice;
  Identity bob;
  service.endorse(alice);
  service.endorse(bob);
  auto transport = std::make_shared<RecordingTransport>();
  ccf::NodeToNode channels(transport);
  SUBCASE("endorsement is available at initialization")
  {
    channels.initialize(alice.id(), service.cert, alice.key, alice.cert);
  }
  SUBCASE("endorsement arrives after initialization")
  {
    channels.initialize(alice.id(), service.cert, alice.key);
    REQUIRE(transport->identities == 0);
    channels.set_endorsed_node_cert(alice.cert);
  }
  REQUIRE(transport->identities == 1);
  const auto consensus = consensus_payload();
  const ccf::NodeId unknown_peer{std::string(64, '0')};
  CHECK_FALSE(channels.send_consensus_message(
    unknown_peer, consensus.data(), consensus.size()));
  CHECK(transport->tls_messages.empty());
  channels.associate_node_tls_address(bob.id(), "127.0.0.1:1");
  CHECK(channels.send_consensus_message(
    bob.id(), consensus.data(), consensus.size()));
  const ccf::ForwardedCommandHeader_v3 forwarding{19, 3};
  const std::vector<uint8_t> body{1, 2, 3};
  CHECK(
    channels.send_encrypted(bob.id(), ccf::forwarded_msg, body, forwarding));
  REQUIRE(transport->tls_messages.size() == 2);
  CHECK(transport->tls_messages[0].from == alice.id());
  CHECK(transport->tls_messages[0].purpose == ccf::consensus_msg);
  CHECK(transport->tls_messages[0].payload == consensus);
  auto expected = bytes(forwarding);
  expected.insert(expected.end(), body.begin(), body.end());
  CHECK(transport->tls_messages[1].from == alice.id());
  CHECK(transport->tls_messages[1].purpose == ccf::forwarded_msg);
  CHECK(transport->tls_messages[1].payload == expected);
  transport->tls_send_result = false;
  CHECK_FALSE(channels.send_consensus_message(
    bob.id(), consensus.data(), consensus.size()));
  CHECK_FALSE(
    channels.send_encrypted(bob.id(), ccf::forwarded_msg, body, forwarding));
  CHECK(transport->tls_messages.size() == 4);
  transport->tls_send_result = true;
  channels.set_endorsed_node_cert(alice.cert);
  CHECK(transport->identities == 2);
  channels.associate_node_tls_address(bob.id(), "127.0.0.1:1");
  CHECK(channels.send_consensus_message(
    bob.id(), consensus.data(), consensus.size()));
  CHECK(transport->tls_messages.size() == 5);
}

int main(int argc, char** argv)
{
  signal(SIGPIPE, SIG_IGN);
  ccf::tasks::set_task_threads(2);
  doctest::Context context;
  context.applyCommandLine(argc, argv);
  const auto result = context.run();
  ccf::tasks::set_task_threads(0);
  OPENSSL_cleanup();
  return result;
}
