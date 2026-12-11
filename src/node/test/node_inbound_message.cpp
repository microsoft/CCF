// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "../node_inbound_message.h"

#include "consensus/aft/cft_types.h"
#include "node/recovered_service_opening_task.h"
#include "tasks/job_board.h"
#include "tasks/worker.h"

#include <atomic>
#include <doctest/doctest.h>
#include <functional>
#include <latch>
#include <optional>
#include <span>
#include <stdexcept>
#include <thread>
#include <vector>

namespace
{
  // Records the most recent message passed to it, so a test can assert whether
  // (and with what arguments) a particular handler was invoked.
  struct StubHandler
  {
    std::optional<ccf::NodeId> last_from;
    std::vector<uint8_t> last_header;
    std::vector<uint8_t> last_payload;
    size_t call_count = 0;

    void recv_message(const ccf::NodeId& from, const uint8_t* data, size_t size)
    {
      last_from = from;
      last_payload.assign(data, data + size);
      ++call_count;
    }

    void recv_message(
      const ccf::NodeId& from,
      std::span<const uint8_t> message,
      std::span<const uint8_t> payload = {})
    {
      last_from = from;
      last_header.assign(message.begin(), message.end());
      last_payload.assign(payload.begin(), payload.end());
      ++call_count;
    }
  };

  std::vector<uint8_t> consensus_message(
    const std::vector<uint8_t>& payload = {})
  {
    aft::AppendEntries header{};
    header.idx = 2;
    header.prev_idx = 1;
    header.term = 3;
    const auto* begin = reinterpret_cast<const uint8_t*>(&header);
    std::vector<uint8_t> message(begin, begin + sizeof(header));
    message.insert(message.end(), payload.begin(), payload.end());
    return message;
  }

  // Exercises retry scheduling, not NodeState's opening/rollback policy,
  // which is covered by recovery e2e tests.
  struct StubRecoveryNode
  {
    std::function<bool()> attempt;

    bool open_recovered_service_if_primary()
    {
      return attempt();
    }
  };

  void run_all(ccf::tasks::JobBoard& job_board)
  {
    while (auto task = job_board.get_task())
    {
      task->do_task();
    }
  }
}

TEST_CASE(
  "Recovery opening delayed retry" * doctest::test_suite("recovery_retry"))
{
  using namespace std::chrono_literals;
  ccf::tasks::JobBoard board;
  auto node = std::make_shared<StubRecoveryNode>();
  bool retry = true;
  size_t calls = 0;
  node->attempt = [&]() {
    ++calls;
    return retry;
  };
  auto task =
    std::make_shared<ccf::RecoveredServiceOpeningTask<StubRecoveryNode>>(
      node, board, 10ms);
  std::weak_ptr<decltype(task)::element_type> weak_task = task;
  board.add_delayed_task(task, 10ms);
  task.reset();
  board.tick(9ms);
  run_all(board);
  REQUIRE(calls == 0);
  board.tick(1ms);
  run_all(board);
  REQUIRE(calls == 1);
  board.tick(37ms);
  run_all(board);
  REQUIRE(calls == 2);

  SUBCASE("Completion or inapplicable recovery stops and releases the task")
  {
    retry = false;
    board.tick(10ms);
    run_all(board);
    REQUIRE(calls == 3);
    REQUIRE(weak_task.expired());
  }
  SUBCASE("Owner destruction stops without accessing it")
  {
    std::weak_ptr<StubRecoveryNode> weak_node = node;
    node.reset();
    REQUIRE(weak_node.expired());
    board.tick(10ms);
    run_all(board);
    REQUIRE(calls == 2);
    REQUIRE(weak_task.expired());
  }
  SUBCASE("Shutdown discards the outstanding retry")
  {
    board.shutdown();
    REQUIRE(weak_task.expired());
  }
  board.tick(100ms);
  run_all(board);
  REQUIRE(board.get_summary().pending_tasks == 0);
}

TEST_CASE(
  "Recovery retry is scheduled after its running attempt" *
  doctest::test_suite("recovery_retry"))
{
  using namespace std::chrono_literals;
  ccf::tasks::JobBoard board;
  auto node = std::make_shared<StubRecoveryNode>();
  std::latch started{1}, release{1};
  size_t calls = 0;
  node->attempt = [&]() {
    ++calls;
    if (calls == 1)
    {
      started.count_down();
      release.wait();
      return true;
    }
    return false;
  };
  board.add_delayed_task(
    std::make_shared<ccf::RecoveredServiceOpeningTask<StubRecoveryNode>>(
      node, board, 10ms),
    10ms);
  board.tick(10ms);
  auto first = board.get_task();
  REQUIRE(first != nullptr);
  std::thread worker([&]() { first->do_task(); });
  started.wait();
  board.tick(100ms);
  const auto queued_while_running = board.get_task();
  release.count_down();
  worker.join();
  REQUIRE(queued_while_running == nullptr);
  REQUIRE(calls == 1);
  board.tick(9ms);
  run_all(board);
  REQUIRE(calls == 1);
  board.tick(1ms);
  run_all(board);
  REQUIRE(calls == 2);
  board.tick(100ms);
  REQUIRE(board.get_task() == nullptr);
}

TEST_CASE(
  "node inbound message gate and dispatch" *
  doctest::test_suite("node_inbound_message"))
{
  const ccf::NodeId from("0123456789abcdef");
  const std::vector<uint8_t> payload{1, 2, 3, 4, 5};

  const auto early_states = {
    ccf::NodeStartupState::uninitialized,
    ccf::NodeStartupState::initialized,
    ccf::NodeStartupState::pending,
    ccf::NodeStartupState::readingPublicLedger};

  const auto active_states = {
    ccf::NodeStartupState::partOfNetwork,
    ccf::NodeStartupState::partOfPublicNetwork,
    ccf::NodeStartupState::readingPrivateLedger};

  SUBCASE("Caller gate rejects early states")
  {
    for (const auto state : early_states)
    {
      INFO("Early state: ", state);
      ds::StateMachine<ccf::NodeStartupState> sm("test", state);
      REQUIRE(!ccf::can_process_node_inbound_message(sm));
    }
  }

  SUBCASE("Caller gate accepts active states")
  {
    for (const auto state : active_states)
    {
      INFO("Active state: ", state);
      ds::StateMachine<ccf::NodeStartupState> sm("test", state);
      REQUIRE(ccf::can_process_node_inbound_message(sm));
    }
  }

  SUBCASE("Forwarded commands dispatch to command forwarder")
  {
    StubHandler forwarder;
    StubHandler consensus;

    ccf::recv_node_inbound_message(
      ccf::forwarded_msg,
      from,
      payload.data(),
      payload.size(),
      &forwarder,
      &consensus);

    REQUIRE(forwarder.call_count == 1);
    REQUIRE(forwarder.last_from == from);
    REQUIRE(forwarder.last_payload == payload);
    REQUIRE(consensus.call_count == 0);
  }

  SUBCASE("Consensus receives the TLS header and payload separately")
  {
    StubHandler forwarder;
    StubHandler consensus;
    const auto message = consensus_message(payload);

    ccf::recv_node_inbound_message(
      ccf::consensus_msg,
      from,
      message.data(),
      message.size(),
      &forwarder,
      &consensus);

    REQUIRE(consensus.call_count == 1);
    REQUIRE(consensus.last_from == from);
    REQUIRE(consensus.last_header == consensus_message());
    REQUIRE(consensus.last_payload == payload);
    REQUIRE(forwarder.call_count == 0);
  }

  SUBCASE("Truncated consensus frames are rejected before dispatch")
  {
    StubHandler forwarder;
    StubHandler consensus;
    const auto message = consensus_message();

    for (const auto size :
         {size_t{0}, sizeof(aft::CftMsgType) - 1, message.size() - 1})
    {
      REQUIRE_THROWS(ccf::recv_node_inbound_message(
        ccf::consensus_msg,
        from,
        message.data(),
        size,
        &forwarder,
        &consensus));
    }
    REQUIRE(consensus.call_count == 0);
    REQUIRE(forwarder.call_count == 0);
  }

  SUBCASE("Unsupported consensus headers are rejected before dispatch")
  {
    StubHandler forwarder;
    StubHandler consensus;
    const auto unsupported = static_cast<aft::CftMsgType>(42);
    REQUIRE_THROWS(ccf::recv_node_inbound_message(
      ccf::consensus_msg,
      from,
      reinterpret_cast<const uint8_t*>(&unsupported),
      sizeof(unsupported),
      &forwarder,
      &consensus));
    REQUIRE(consensus.call_count == 0);
    REQUIRE(forwarder.call_count == 0);
  }

  SUBCASE("Missing consensus prevents dispatch")
  {
    StubHandler forwarder;
    StubHandler* consensus = nullptr;
    const auto message = consensus_message(payload);
    ccf::recv_node_inbound_message(
      ccf::consensus_msg,
      from,
      message.data(),
      message.size(),
      &forwarder,
      consensus);
    REQUIRE(forwarder.call_count == 0);
  }

  SUBCASE("Missing forwarder prevents dispatch")
  {
    StubHandler* forwarder = nullptr;
    StubHandler consensus;
    ccf::recv_node_inbound_message(
      ccf::forwarded_msg,
      from,
      payload.data(),
      payload.size(),
      forwarder,
      &consensus);
    REQUIRE(consensus.call_count == 0);
  }

  SUBCASE(
    "Unsupported purposes, including the removed channel type, are rejected")
  {
    StubHandler forwarder;
    StubHandler consensus;

    for (const auto purpose : {0, 42})
    {
      REQUIRE_THROWS_AS(
        ccf::recv_node_inbound_message(
          static_cast<ccf::NodeMsgType>(purpose),
          from,
          payload.data(),
          payload.size(),
          &forwarder,
          &consensus),
        std::logic_error);
    }
    REQUIRE(forwarder.call_count == 0);
    REQUIRE(consensus.call_count == 0);
  }
}

TEST_CASE("Node ingress lane" * doctest::test_suite("node_inbound_message"))
{
  const ccf::NodeId peer("0123456789abcdef");

  SUBCASE("Inbound messages and node work run in submission order")
  {
    ccf::tasks::JobBoard job_board;
    std::vector<std::string> seen;
    ccf::NodeIngress ingress(
      job_board,
      [&](ccf::NodeMsgType, const ccf::NodeId&, const uint8_t* d, size_t n) {
        seen.emplace_back(d, d + n);
      });

    ingress.recv_node_inbound(
      ccf::consensus_msg, peer, std::vector<uint8_t>{'a'});
    ingress.submit("tick", [&]() { seen.emplace_back("tick"); });
    ingress.recv_node_inbound(
      ccf::forwarded_msg, peer, std::vector<uint8_t>{'b'});

    REQUIRE(seen.empty());
    run_all(job_board);
    REQUIRE(seen == std::vector<std::string>{"a", "tick", "b"});
  }

  SUBCASE("Queued payloads are owned by the lane")
  {
    ccf::tasks::JobBoard job_board;
    std::vector<uint8_t> received;
    ccf::NodeIngress ingress(
      job_board,
      [&](ccf::NodeMsgType, const ccf::NodeId&, const uint8_t* d, size_t n) {
        received.assign(d, d + n);
      });

    {
      // Stands in for the transport's read buffer, reused after delivery
      std::vector<uint8_t> read_buffer{1, 2, 3, 4};
      ingress.recv_node_inbound(
        ccf::consensus_msg,
        peer,
        std::vector<uint8_t>(read_buffer.begin(), read_buffer.end()));
      std::fill(read_buffer.begin(), read_buffer.end(), 0xff);
    }

    run_all(job_board);
    REQUIRE(received == std::vector<uint8_t>{1, 2, 3, 4});
  }

  SUBCASE("A malformed message is dropped without affecting later ones")
  {
    ccf::tasks::JobBoard job_board;
    size_t processed = 0;
    ccf::NodeIngress ingress(
      job_board,
      [&](ccf::NodeMsgType, const ccf::NodeId&, const uint8_t* d, size_t n) {
        if (n == 0)
        {
          throw std::logic_error("Malformed");
        }
        ++processed;
      });

    ingress.recv_node_inbound(ccf::consensus_msg, peer, {});
    ingress.recv_node_inbound(
      ccf::consensus_msg, peer, std::vector<uint8_t>{1});

    // A task exception would abort here, as production workers do
    while (auto task = job_board.get_task())
    {
      ccf::tasks::try_do_task(*task);
    }
    REQUIRE(processed == 1);
  }

  SUBCASE("Invalid TLS payloads are dropped without blocking later dispatch")
  {
    ccf::tasks::JobBoard job_board;
    StubHandler forwarder;
    StubHandler consensus;
    ccf::NodeIngress ingress(
      job_board,
      [&](
        ccf::NodeMsgType type,
        const ccf::NodeId& from,
        const uint8_t* data,
        size_t size) {
        ccf::recv_node_inbound_message(
          type, from, data, size, &forwarder, &consensus);
      });
    auto truncated = consensus_message();
    truncated.pop_back();
    ingress.recv_node_inbound(ccf::consensus_msg, peer, std::move(truncated));
    ingress.recv_node_inbound(
      static_cast<ccf::NodeMsgType>(0), peer, consensus_message());
    bool intervening_work_ran = false;
    ingress.submit("tick", [&]() { intervening_work_ran = true; });
    ingress.recv_node_inbound(ccf::consensus_msg, peer, consensus_message({2}));
    ingress.recv_node_inbound(
      ccf::forwarded_msg, peer, std::vector<uint8_t>{3});
    REQUIRE(consensus.call_count == 0);
    REQUIRE(forwarder.call_count == 0);
    run_all(job_board);
    REQUIRE(intervening_work_ran);
    REQUIRE(consensus.call_count == 1);
    REQUIRE(consensus.last_from == peer);
    REQUIRE(consensus.last_header == consensus_message());
    REQUIRE(consensus.last_payload == std::vector<uint8_t>{2});
    REQUIRE(forwarder.call_count == 1);
    REQUIRE(forwarder.last_from == peer);
    REQUIRE(forwarder.last_payload == std::vector<uint8_t>{3});
  }

  SUBCASE("Work is rejected after stop and discarded at board shutdown")
  {
    ccf::tasks::JobBoard job_board;
    size_t received = 0;
    ccf::NodeIngress ingress(
      job_board,
      [&](ccf::NodeMsgType, const ccf::NodeId&, const uint8_t*, size_t) {
        ++received;
      });

    ingress.recv_node_inbound(ccf::consensus_msg, peer, {});
    ingress.stop();
    ingress.recv_node_inbound(ccf::consensus_msg, peer, {});
    bool submitted_ran = false;
    ingress.submit("tick", [&]() { submitted_ran = true; });

    job_board.shutdown();
    run_all(job_board);
    REQUIRE(received == 0);
    REQUIRE_FALSE(submitted_ran);
  }

  SUBCASE("Inbound messages and node work never run concurrently")
  {
    ccf::tasks::JobBoard job_board;
    std::atomic<size_t> active = 0;
    std::atomic<bool> overlapped = false;
    std::atomic<size_t> done = 0;
    const auto body = [&]() {
      if (active.fetch_add(1) != 0)
      {
        overlapped = true;
      }
      std::this_thread::yield();
      active.fetch_sub(1);
      done.fetch_add(1);
    };

    ccf::NodeIngress ingress(
      job_board,
      [&](ccf::NodeMsgType, const ccf::NodeId&, const uint8_t*, size_t) {
        body();
      });

    std::atomic<bool> stop = false;
    std::vector<std::thread> workers;
    for (size_t i = 0; i < 4; ++i)
    {
      workers.emplace_back(
        [&]() { ccf::tasks::task_worker_loop(job_board, stop); });
    }

    constexpr size_t each = 500;
    std::thread producer([&]() {
      for (size_t i = 0; i < each; ++i)
      {
        ingress.recv_node_inbound(ccf::consensus_msg, peer, {});
      }
    });
    for (size_t i = 0; i < each; ++i)
    {
      ingress.submit("tick", body);
    }
    producer.join();

    while (done.load() < 2 * each)
    {
      std::this_thread::yield();
    }
    stop = true;
    job_board.stop_waiters();
    for (auto& worker : workers)
    {
      worker.join();
    }

    REQUIRE_FALSE(overlapped.load());
  }
}
