// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "node/configuration.h"
#include "tracing/logger.h"
#include "tracing/test/events.h"

#include <arpa/inet.h>
#include <barrier>
#include <doctest/doctest.h>
#include <mutex>

namespace request_trace
{
  struct EncodingProbe
  {
    bool& encoded;
  };

  inline void write_msgpack(std::vector<uint8_t>&, const EncodingProbe& probe)
  {
    probe.encoded = true;
  }

  struct ReentrantProbe
  {
    int value;
  };

  inline void write_msgpack(
    std::vector<uint8_t>& out, const ReentrantProbe& probe)
  {
    ccf::tracing::emit("ccf.request", "nested_direct", 99);
    LOG_INFO_FMT("Nested log during msgpack encoding");
    ccf::tracing::emit("ccf.filtered", "ignored", true);
    ccf::msgpack::write_int(out, probe.value);
  }

  struct ThrowingProbe
  {
    size_t grow_bytes = 0;
  };

  inline void write_msgpack(
    std::vector<uint8_t>& out, const ThrowingProbe& probe)
  {
    out.insert(out.end(), probe.grow_bytes, uint8_t{'a'});
    throw std::runtime_error("encoding failed");
  }
}

template <typename... Args>
concept EmitArguments =
  requires(const Args&... args) { ccf::tracing::emit("ccf.test", args...); };

static_assert(EmitArguments<>);
static_assert(EmitArguments<char[4], int, std::string_view, bool>);
static_assert(!EmitArguments<char[4]>);
static_assert(!EmitArguments<int, int>);

namespace
{
  thread_local bool forbid_allocation = false;
  thread_local size_t allocations = 0;
  thread_local size_t allocation_failure = 0;
  std::atomic<bool> stalled = false;
  std::atomic<size_t> calls = 0;
  std::atomic<size_t> fail_at = 0;
  std::atomic<size_t> fail_connects = 0;
  std::atomic<size_t> fail_sends_remaining = 0;
  std::atomic<size_t> fail_after_sends_per_connection = 0;
  std::atomic<size_t> send_calls_on_connection = 0;
  std::atomic<size_t> close_calls = 0;
  std::atomic<bool> fail_next_close = false;
  std::atomic<bool> wrong_thread = false;
  std::thread::id producer;

  struct JsonCapture : ccf::logger::JsonConsoleLogger
  {
    std::string output;

    void emit(const std::string& value) override
    {
      output = value;
    }
  };

  struct GatedFluentdLogger : ccf::tracing::FluentdLogger
  {
    std::atomic<bool> enabled = false;

    void write(const ccf::logger::LogLine& line) override
    {
      if (enabled.load(std::memory_order_acquire))
      {
        ccf::tracing::FluentdLogger::write(line);
      }
    }
  };

  struct DropLogger : ccf::logger::AbstractLogger
  {
    std::atomic<size_t> reports = 0;
    std::atomic<size_t> close_errors = 0;
    size_t shutdown_reports = 0;
    std::vector<std::string> shutdown_messages;
    std::mutex mutex;
    std::vector<std::string> report_messages;

    void write(const ccf::logger::LogLine& line) override
    {
      if (line.msg.starts_with("Fluentd exporter dropped records: "))
      {
        {
          std::lock_guard<std::mutex> lock(mutex);
          report_messages.push_back(line.msg);
        }
        ++reports;
      }
      if (line.msg.find("Failed to close Fluentd socket") != std::string::npos)
        ++close_errors;
      if (line.msg.starts_with("Fluentd exporter shutdown:"))
      {
        ++shutdown_reports;
        shutdown_messages.push_back(line.msg);
      }
    }

    std::vector<std::string> snapshot_reports()
    {
      std::lock_guard<std::mutex> lock(mutex);
      return report_messages;
    }
  };
}

extern "C" ssize_t __real_send(int, const void*, size_t, int);
extern "C" int __real_connect(int, const sockaddr*, socklen_t);
extern "C" int __real_close(int);
extern "C" void* __real__Znwm(size_t);

extern "C" void* __wrap__Znwm(size_t size)
{
  ++allocations;
  if (forbid_allocation || allocations == allocation_failure)
    throw std::bad_alloc();
  return __real__Znwm(size);
}

extern "C" int __wrap_connect(int fd, const sockaddr* addr, socklen_t len)
{
  if (fail_connects > 0)
  {
    --fail_connects;
    errno = ECONNREFUSED;
    return -1;
  }
  send_calls_on_connection = 0;
  return __real_connect(fd, addr, len);
}

extern "C" ssize_t __wrap_send(int fd, const void* data, size_t size, int flags)
{
  const auto call = ++calls;
  const auto conn_call = ++send_calls_on_connection;
  if (call == fail_at)
  {
    errno = EPIPE;
    return -1;
  }
  if (fail_sends_remaining > 0 && conn_call > fail_after_sends_per_connection)
  {
    --fail_sends_remaining;
    errno = EPIPE;
    return -1;
  }
  if (std::this_thread::get_id() == producer)
    wrong_thread = true;
  if (stalled)
  {
    errno = EAGAIN;
    return -1;
  }
  // Every successful write is short, including the EventTime extension.
  return __real_send(fd, data, std::min(size, size_t(7)), flags);
}

extern "C" int __wrap_close(int fd)
{
  ++close_calls;
  const auto rc = __real_close(fd);
  if (rc == 0 && fail_next_close.exchange(false))
  {
    errno = EINTR;
    return -1;
  }
  return rc;
}

TEST_CASE("SPSC queue owns records, rejects before allocating and wraps")
{
  using Queue = ccf::tracing::SPSCQueue;
  CHECK_THROWS_AS(Queue(0), std::invalid_argument);
  CHECK_NOTHROW(Queue(size_t{1024} * 1024 + 1));
  Queue queue(3);
  CHECK(queue.size() == 0);
  CHECK(queue.pop() == nullptr);
  std::array<uint8_t, 37> payload = {};
  for (size_t round = 0; round < 64; ++round)
  {
    for (uint8_t i = 0; i < 3; ++i)
    {
      payload.fill(i);
      REQUIRE(queue.push(payload));
      CHECK(queue.size() == i + 1);
    }
    const auto before = allocations;
    const auto full = queue.push(payload);
    const auto after = allocations;
    CHECK_FALSE(full);
    CHECK(after == before);
    CHECK(queue.size() == 3);
    for (size_t expected = 0; expected < 3; ++expected)
    {
      const auto before_pop = allocations;
      auto record = queue.pop();
      const auto after_pop = allocations;
      CHECK(before_pop == after_pop);
      REQUIRE(record != nullptr);
      CHECK(queue.size() == 2 - expected);
      CHECK(record->size() == payload.size());
      for (auto byte : *record)
        CHECK(byte == expected);
    }
    CHECK(queue.size() == 0);
    CHECK(queue.pop() == nullptr);
  }
  for (size_t failure = 1; failure <= 2; ++failure)
  {
    allocation_failure = allocations + failure;
    CHECK_THROWS_AS(queue.push(payload), std::bad_alloc);
    allocation_failure = 0;
    CHECK(queue.pop() == nullptr);
    REQUIRE(queue.push(payload));
    CHECK(queue.pop() != nullptr);
  }
  // Records have no size limit of their own.
  std::vector<uint8_t> large(size_t{2} * 1024 * 1024);
  REQUIRE(queue.push(large));
  auto record = queue.pop();
  REQUIRE(record != nullptr);
  CHECK(record->size() == large.size());
  REQUIRE(queue.push({}));
  auto empty = queue.pop();
  REQUIRE(empty != nullptr);
  CHECK(empty->empty());
}

TEST_CASE("SPSC queue enforces hard byte and record size limits")
{
  using Queue = ccf::tracing::SPSCQueue;
  CHECK_THROWS_AS(Queue(8, 0, 1), std::invalid_argument);
  CHECK_THROWS_AS(Queue(8, 100, 0), std::invalid_argument);
  CHECK_THROWS_AS(Queue(8, 100, 50), std::invalid_argument);
  CHECK_THROWS_AS(Queue(8, 100, 51), std::invalid_argument);
  // Hard limit 200, max record 90 -> byte_threshold = 200 - 90 + 1 = 111.
  // Admitted while queued <= 110, so queued + record <= 200.
  Queue queue(8, 200, 90);
  std::vector<uint8_t> payload(60);
  for (size_t round = 0; round < 16; ++round)
  {
    // Admitted while queued bytes <= 110 (0, then 60); total 120 <= 200.
    auto usage = queue.usage();
    CHECK(usage.records == 0);
    CHECK(usage.bytes == 0);
    CHECK(queue.has_space());
    REQUIRE(queue.push(payload));
    usage = queue.usage();
    CHECK(usage.records == 1);
    CHECK(usage.bytes == 60);
    CHECK(queue.has_space());
    REQUIRE(queue.push(payload));
    usage = queue.usage();
    CHECK(usage.records == 2);
    CHECK(usage.bytes == 120);
    CHECK_FALSE(queue.has_space());
    const auto before = allocations;
    const auto full = queue.push({});
    const auto after = allocations;
    CHECK_FALSE(full);
    CHECK(after == before);
    CHECK(queue.size() == 2);
    usage = queue.usage();
    CHECK(usage.records == 2);
    CHECK(usage.bytes == 120);
    // 60 bytes remain queued (<= 110), so the next record is admitted again.
    REQUIRE(queue.pop() != nullptr);
    usage = queue.usage();
    CHECK(usage.records == 1);
    CHECK(usage.bytes == 60);
    CHECK(queue.has_space());
    REQUIRE(queue.push(payload));
    usage = queue.usage();
    CHECK(usage.records == 2);
    CHECK(usage.bytes == 120);
    CHECK_FALSE(queue.push(payload));
    for (size_t i = 0; i < 2; ++i)
      REQUIRE(queue.pop() != nullptr);
    usage = queue.usage();
    CHECK(usage.records == 0);
    CHECK(usage.bytes == 0);
    CHECK(queue.pop() == nullptr);
  }
  // Rejected and failed pushes are not charged.
  allocation_failure = allocations + 1;
  CHECK_THROWS_AS(queue.push(payload), std::bad_alloc);
  allocation_failure = 0;
  CHECK(queue.usage().bytes == 0);
  std::vector<uint8_t> oversized(91);
  const auto before_oversized = allocations;
  CHECK_FALSE(queue.push(oversized));
  CHECK(allocations == before_oversized);
  CHECK(queue.usage().bytes == 0);
  // Worst-case fill: 60 + 50 = 110 queued (still has space), then + 90 = 200.
  std::vector<uint8_t> fifty(50);
  std::vector<uint8_t> at_limit(90);
  REQUIRE(queue.push(payload));
  REQUIRE(queue.push(fifty));
  CHECK(queue.has_space());
  REQUIRE(queue.push(at_limit));
  CHECK_FALSE(queue.has_space());
  CHECK_FALSE(queue.push({}));
  for (size_t i = 0; i < 3; ++i)
    REQUIRE(queue.pop() != nullptr);
  // Smallest valid queue: max_bytes = 4, max_record_bytes = 1 -> threshold = 4.
  Queue tiny(4, 4, 1);
  std::vector<uint8_t> one_byte(1);
  std::vector<uint8_t> two_bytes(2);
  CHECK_FALSE(tiny.push(two_bytes));
  for (size_t i = 0; i < 4; ++i)
    REQUIRE(tiny.push(one_byte));
  CHECK_FALSE(tiny.push(one_byte));
  for (size_t i = 0; i < 4; ++i)
    REQUIRE(tiny.pop() != nullptr);
  // The record count still bounds records too small to reach the byte limit.
  for (size_t i = 0; i < 8; ++i)
    REQUIRE(queue.push({}));
  CHECK_FALSE(queue.push({}));
}

TEST_CASE("Nested object encoding does not allocate into a reserved buffer")
{
  std::vector<uint8_t> bytes;
  bytes.reserve(2048);
  const auto before = allocations;
  request_trace::write_msgpack(bytes, request_trace::Nested{7, false});
  const auto after = allocations;
  CHECK(after == before);
  CHECK(nlohmann::json::from_msgpack(bytes)["number"] == 7);
}

TEST_CASE("Trace configuration has no arbitrary producer or capacity ceiling")
{
  using Sink = ccf::tracing::FluentdSink;
  Sink::Endpoint endpoint{"127.0.0.1", "24224"};
  endpoint.max_queued_records = size_t{1024} * 1024 + 1;
  CHECK(Sink::validate(endpoint, 65536) == endpoint.max_queued_records);
  CHECK_THROWS_AS(Sink::validate(endpoint, 0), std::invalid_argument);
  endpoint.max_queued_records = 0;
  CHECK_THROWS_AS(Sink::validate(endpoint), std::invalid_argument);
  endpoint.max_queued_records = 1;
  CHECK_NOTHROW(Sink::validate(endpoint));
  endpoint.max_queued_bytes = "0";
  CHECK_THROWS_WITH_AS(
    Sink::validate(endpoint),
    "Trace max_queued_bytes must be greater than zero",
    std::invalid_argument);
  endpoint.max_queued_bytes = "10MB";
  endpoint.max_record_bytes = "0";
  CHECK_THROWS_WITH_AS(
    Sink::validate(endpoint),
    "Trace max_record_bytes must be greater than zero",
    std::invalid_argument);
  endpoint.max_record_bytes = "5MB";
  CHECK_THROWS_AS(Sink::validate(endpoint), std::invalid_argument);
  endpoint.max_queued_bytes = "2097153B";
  endpoint.max_record_bytes = "1048576B";
  CHECK_NOTHROW(Sink::validate(endpoint));
  endpoint.max_queued_bytes = "10MB";
  endpoint.max_record_bytes = "1MB";
  CHECK_NOTHROW(Sink::validate(endpoint));
  endpoint.drop_report_interval = ccf::ds::TimeString("0s");
  CHECK_THROWS_AS(Sink::validate(endpoint), std::invalid_argument);
  endpoint.drop_report_interval = ccf::ds::TimeString("1m30s");
  CHECK_THROWS_AS(Sink::validate(endpoint), std::invalid_argument);
  endpoint.drop_report_interval = ccf::ds::TimeString("1.5s");
  CHECK_THROWS_AS(Sink::validate(endpoint), std::invalid_argument);
  endpoint.drop_report_interval = ccf::ds::TimeString("3 ms");
  CHECK_NOTHROW(Sink::validate(endpoint));
  CHECK_THROWS_AS(
    ccf::ds::TimeString("307445734561825861min"), std::logic_error);
  CHECK_THROWS_AS(ccf::ds::TimeString("9300000000000000000"), std::logic_error);
}

TEST_CASE("Fluentd drop reports are rate-limited by time")
{
  using namespace std::chrono_literals;
  using Sink = ccf::tracing::FluentdSink;
  using Reporter = Sink::DropReporter;
  const auto start = std::chrono::steady_clock::time_point{} + 1h;
  Reporter reporter(1min, start);
  CHECK_FALSE(reporter.due(5, start + 1min - 1ns).has_value());
  const auto first = reporter.due(5, start + 1min);
  REQUIRE(first.has_value());
  CHECK(first->dropped == 5);
  CHECK(first->window == 1min);
  CHECK_FALSE(reporter.due(7, start + 1min + 30s).has_value());
  const auto second = reporter.due(7, start + 2min);
  REQUIRE(second.has_value());
  CHECK(second->dropped == 2);
  CHECK(second->window == 1min);
  CHECK_FALSE(reporter.due(7, start + 10min).has_value());
  const auto third = reporter.due(8, start + 10min);
  REQUIRE(third.has_value());
  CHECK(third->dropped == 1);
  CHECK(third->window == 8min);
  CHECK_FALSE(reporter.has_unreported(8));

  Reporter forever(std::chrono::microseconds::max(), start);
  CHECK_FALSE(forever.due(1, start + 1000h).has_value());
  Reporter clamped_negative(std::chrono::microseconds::min(), start);
  const auto immediate = clamped_negative.due(1, start);
  REQUIRE(immediate.has_value());
  CHECK(immediate->dropped == 1);

  CHECK(Reporter::format_duration(-5ms) == "0us");
  CHECK(Reporter::format_duration(0us) == "0us");
  CHECK(Reporter::format_duration(500us) == "500us");
  CHECK(Reporter::format_duration(1500us) == "1.5ms");
  CHECK(Reporter::format_duration(50ms) == "50ms");
  CHECK(Reporter::format_duration(1500ms) == "1.5s");
  CHECK(Reporter::format_duration(1999ms) == "1.999s");
  CHECK(Reporter::format_duration(60s) == "60s");
  CHECK(Reporter::format_duration(60s + 43ms) == "60.043s");
  CHECK(Reporter::format_duration(60s + 43ms + 219us) == "60.043219s");
  CHECK(Sink::format_tags({}) == "[]");
  CHECK(Sink::format_tags({""}) == "[\"\"]");
  CHECK(Sink::format_tags({"\"\""}) == "[\"\\\"\\\"\"]");
  CHECK(
    Sink::format_tags({"ccf.log", "ccf.cft"}) == "[\"ccf.log\",\"ccf.cft\"]");
  CHECK(Sink::format_tags({"ccf.log,ccf.cft"}) == "[\"ccf.log,ccf.cft\"]");
  CHECK(Sink::format_tags({"a\nb\rc\td\\e"}) == "[\"a\\nb\\rc\\td\\\\e\"]");
  CHECK(
    nlohmann::json::parse(
      Sink::format_tags({"", "\"\"", "a,b", "a\nb", "a b"})) ==
    nlohmann::json::array({"", "\"\"", "a,b", "a\nb", "a b"}));
  CHECK(ccf::make_net_address("::1", "24224") == "[::1]:24224");
  CHECK(ccf::make_net_address("127.0.0.1", "24224") == "127.0.0.1:24224");
}

TEST_CASE("Fluentd settings round-trip through the operator configuration")
{
  nlohmann::json config_json = ccf::CCFConfig{};
  config_json.erase("observability");
  CHECK(config_json.get<ccf::CCFConfig>().observability.fluentd.empty());

  config_json["observability"] = {
    {"fluentd",
     {{{"host", "127.0.0.1"}, {"port", "24224"}},
      {{"host", "127.0.0.2"},
       {"port", "24225"},
       {"delivery", "unbuffered-non-blocking"}}}}};
  auto config = config_json.get<ccf::CCFConfig>();
  REQUIRE(config.observability.fluentd.size() == 2);
  CHECK(config.observability.fluentd[0].host == "127.0.0.1");
  CHECK(config.observability.fluentd[0].port == "24224");
  CHECK(config.observability.fluentd[0].max_queued_records == 4096);
  CHECK(
    config.observability.fluentd[0].max_queued_bytes.count_bytes() ==
    size_t{10} * 1024 * 1024);
  CHECK(
    config.observability.fluentd[0].max_record_bytes.count_bytes() ==
    size_t{1} * 1024 * 1024);
  CHECK(config.observability.fluentd[0].drop_report_interval.count_s() == 60);
  CHECK(
    config.observability.fluentd[0].tag_prefix_allow_list ==
    std::vector<std::string>{"ccf.log"});
  CHECK(
    config.observability.fluentd[0].delivery ==
    ccf::FluentdConfig::Delivery::BUFFERED_BEST_EFFORT);
  CHECK(
    config.observability.fluentd[1].delivery ==
    ccf::FluentdConfig::Delivery::UNBUFFERED_NON_BLOCKING);

  config.observability.fluentd[0].max_queued_records = 17;
  config.observability.fluentd[0].max_queued_bytes = "4242B";
  config.observability.fluentd[0].max_record_bytes = "1024B";
  config.observability.fluentd[0].drop_report_interval =
    ccf::ds::TimeString("1h");
  config.observability.fluentd[0].tag_prefix_allow_list = {
    "ccf.cft", "ccf.sho"};
  config.observability.fluentd[1].tag_prefix_allow_list.clear();
  const nlohmann::json roundtrip = config;
  CHECK(
    roundtrip.at("observability").at("fluentd")[0].at("max_queued_records") ==
    17);
  CHECK(
    roundtrip.at("observability").at("fluentd")[0].at("max_queued_bytes") ==
    "4242B");
  CHECK(
    roundtrip.at("observability").at("fluentd")[0].at("max_record_bytes") ==
    "1024B");
  CHECK(
    roundtrip.at("observability").at("fluentd")[0].at("drop_report_interval") ==
    "1h");
  CHECK(
    roundtrip.at("observability")
      .at("fluentd")[0]
      .at("tag-prefix-allow-list") ==
    nlohmann::json::array({"ccf.cft", "ccf.sho"}));
  CHECK(
    roundtrip.at("observability")
      .at("fluentd")[1]
      .at("tag-prefix-allow-list") == nlohmann::json::array());
  CHECK(roundtrip.get<ccf::CCFConfig>().observability == config.observability);

  for (const auto& invalid :
       {nlohmann::json("ccf.cft"),
        nlohmann::json(nullptr),
        nlohmann::json::array({42}),
        nlohmann::json::object()})
  {
    config_json["observability"]["fluentd"][0]["tag-prefix-allow-list"] =
      invalid;
    CHECK_THROWS(config_json.get<ccf::CCFConfig>());
  }
  config_json["observability"]["fluentd"][0].erase("tag-prefix-allow-list");
  config_json["observability"]["fluentd"][1]["delivery"] = "reliable";
  CHECK_THROWS_AS(config_json.get<ccf::CCFConfig>(), ccf::JsonParseError);
}

TEST_CASE("SPSC concurrent FIFO records outlive reused slots and the queue")
{
  auto queue = std::make_unique<ccf::tracing::SPSCQueue>(3);
  constexpr uint64_t count = 10000;
  const auto deadline =
    std::chrono::steady_clock::now() + std::chrono::seconds(5);
  std::thread writer([&] {
    std::array<uint8_t, 37> payload;
    for (uint64_t i = 0; i < count; ++i)
    {
      payload.fill(i % 251);
      std::memcpy(payload.data(), &i, sizeof(i));
      while (!queue->push(payload))
      {
        if (std::chrono::steady_clock::now() >= deadline)
          return;
        std::this_thread::yield();
      }
      payload.fill(0xff);
    }
  });
  std::vector<std::unique_ptr<std::vector<uint8_t>>> retained;
  retained.reserve(50);
  uint64_t expected = 0;
  while (expected < count && std::chrono::steady_clock::now() < deadline)
  {
    auto record = queue->pop();
    if (record)
    {
      CHECK(record->size() == 37);
      if (record->size() != 37)
        break;
      uint64_t sequence;
      std::memcpy(&sequence, record->data(), sizeof(sequence));
      CHECK(sequence == expected);
      for (size_t i = sizeof(sequence); i < record->size(); ++i)
        CHECK((*record)[i] == expected % 251);
      if (retained.size() < 50)
        retained.push_back(std::move(record));
      ++expected;
    }
    else
      std::this_thread::yield();
  }
  writer.join();
  CHECK(expected == count);
  CHECK(queue->size() == 0);
  CHECK(queue->pop() == nullptr);
  queue.reset();
  CHECK(retained.size() == 50);
  for (size_t i = 0; i < retained.size(); ++i)
  {
    uint64_t sequence;
    std::memcpy(&sequence, retained[i]->data(), sizeof(sequence));
    CHECK(sequence == i);
    for (size_t j = sizeof(sequence); j < retained[i]->size(); ++j)
      CHECK((*retained[i])[j] == i % 251);
  }
}

TEST_CASE("SPSC concurrent byte limit blocks and resumes after draining")
{
  CHECK(ccf::tracing::SPSCQueue::byte_threshold_for(5, 2) == 4);
  CHECK(ccf::tracing::SPSCQueue::byte_threshold_for(4, 2) == 0);
  CHECK_NOTHROW(ccf::tracing::SPSCQueue(4, 5, 2));
  CHECK_THROWS_AS(ccf::tracing::SPSCQueue(4, 4, 2), std::invalid_argument);

  // 64 slots leave plenty of slot headroom so backpressure comes solely from
  // the 110-byte hard limit with 37-byte max record (threshold = 74 bytes =
  // 2 x 37-byte records).
  ccf::tracing::SPSCQueue queue(64, 110, 37);
  constexpr uint64_t count = 10000;
  const auto deadline =
    std::chrono::steady_clock::now() + std::chrono::seconds(5);
  std::atomic<bool> start_draining = false;
  std::atomic<bool> initial_backpressure_hit = false;
  std::thread writer([&] {
    std::array<uint8_t, 37> payload = {};
    for (uint64_t i = 0; i < count; ++i)
    {
      payload.fill(static_cast<uint8_t>(i % 251));
      std::memcpy(payload.data(), &i, sizeof(i));
      if (i == 2)
      {
        // Queue holds 2 x 37 = 74 bytes while consumer has not started, so
        // this push must fail on the byte limit before draining begins.
        const bool pushed = queue.push(payload);
        initial_backpressure_hit.store(!pushed, std::memory_order_relaxed);
        start_draining.store(true, std::memory_order_release);
        if (pushed)
          continue;
      }
      while (!queue.push(payload))
      {
        if (std::chrono::steady_clock::now() >= deadline)
          return;
        std::this_thread::yield();
      }
    }
  });
  while (!start_draining.load(std::memory_order_acquire) &&
         std::chrono::steady_clock::now() < deadline)
  {
    std::this_thread::yield();
  }
  uint64_t expected = 0;
  while (expected < count && std::chrono::steady_clock::now() < deadline)
  {
    auto record = queue.pop();
    if (record)
    {
      REQUIRE(record->size() == 37);
      uint64_t sequence = 0;
      std::memcpy(&sequence, record->data(), sizeof(sequence));
      CHECK(sequence == expected);
      for (size_t i = sizeof(sequence); i < record->size(); ++i)
        CHECK((*record)[i] == expected % 251);
      ++expected;
    }
    else
      std::this_thread::yield();
  }
  writer.join();
  CHECK(initial_backpressure_hit.load(std::memory_order_relaxed));
  CHECK(expected == count);
  CHECK(queue.size() == 0);
  CHECK(queue.pop() == nullptr);
}

TEST_CASE("SPSC export: framing, producer isolation, drops and shutdown")
{
  using Sink = ccf::tracing::FluentdSink;
  producer = std::this_thread::get_id();
  bool encoded = false;
  const auto before_unconfigured = allocations;
  ccf::tracing::emit(
    "ccf.request", "probe", request_trace::EncodingProbe{encoded});
  request_trace::single(request_trace::EncodingProbe{encoded});
  const auto after_unconfigured = allocations;
  CHECK(after_unconfigured == before_unconfigured);
  CHECK_FALSE(encoded);
  CHECK_FALSE(Sink::enqueue("ccf.request", {}));
  CHECK_FALSE(Sink::wait_for_connection(std::chrono::milliseconds(0)));
  CHECK_THROWS_AS(
    Sink::configure(Sink::Endpoint{"127.0.0.1", "0"}), std::invalid_argument);
  CHECK_THROWS_AS(
    Sink::configure(Sink::Endpoint{"127.0.0.1", "65536"}),
    std::invalid_argument);
  CHECK_THROWS_AS(
    Sink::configure(Sink::Endpoint{"127.0.0.1", "42extra"}),
    std::invalid_argument);
  auto invalid = Sink::Endpoint{"127.0.0.1", "24224"};
  invalid.max_queued_records = 0;
  CHECK_THROWS_AS(Sink::configure(invalid), std::invalid_argument);
  const int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  REQUIRE(listener >= 0);
  sockaddr_in address = {};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  REQUIRE(bind(listener, (sockaddr*)&address, sizeof(address)) == 0);
  socklen_t size = sizeof(address);
  REQUIRE(getsockname(listener, (sockaddr*)&address, &size) == 0);
  Sink::Endpoint endpoint{"127.0.0.1", std::to_string(ntohs(address.sin_port))};
  endpoint.max_queued_records = 3;
  endpoint.max_queued_bytes = "64KB";
  endpoint.max_record_bytes = "24KB";
  // Drop reports are exported too, so keep them out of this test's queues.
  endpoint.drop_report_interval = ccf::ds::TimeString("1h");
  endpoint.tag_prefix_allow_list = {
    "ccf.sho",
    "ccf.request",
    "ccf.request.child",
    "ccf.request",
    "ccf.log",
    "ccf.shared"};
  const int excluded_listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  REQUIRE(excluded_listener >= 0);
  address.sin_port = 0;
  REQUIRE(bind(excluded_listener, (sockaddr*)&address, sizeof(address)) == 0);
  REQUIRE(getsockname(excluded_listener, (sockaddr*)&address, &size) == 0);
  REQUIRE(listen(excluded_listener, 1) == 0);
  Sink::Endpoint excluded_endpoint{
    "127.0.0.1", std::to_string(ntohs(address.sin_port))};
  excluded_endpoint.tag_prefix_allow_list = {
    "ccf.kv", "ccf.unused", "ccf.shared"};
  const int drop_listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  REQUIRE(drop_listener >= 0);
  address.sin_port = 0;
  REQUIRE(bind(drop_listener, (sockaddr*)&address, sizeof(address)) == 0);
  REQUIRE(getsockname(drop_listener, (sockaddr*)&address, &size) == 0);
  const auto drop_port = std::to_string(ntohs(address.sin_port));
  Sink::Endpoint drop_endpoint{"127.0.0.1", drop_port};
  drop_endpoint.max_queued_records = 3;
  drop_endpoint.max_queued_bytes = "200B";
  drop_endpoint.max_record_bytes = "90B";
  drop_endpoint.tag_prefix_allow_list = {"ccf.drop_test", "ccf.drop_alt"};
  drop_endpoint.drop_report_interval = ccf::ds::TimeString("50ms");
  auto gated_fluentd = std::make_unique<GatedFluentdLogger>();
  auto* fluentd_logger = gated_fluentd.get();
  auto logger = std::make_unique<DropLogger>();
  auto* logs = logger.get();
  ccf::logger::config::loggers().push_back(std::move(gated_fluentd));
  ccf::logger::config::loggers().push_back(std::move(logger));
  Sink::configure(std::vector{endpoint, excluded_endpoint, drop_endpoint}, 3);
  Sink::bind_producer(0);
  CHECK_THROWS_AS(Sink::bind_producer(3), std::out_of_range);
  const auto waiting = std::chrono::steady_clock::now();
  CHECK_FALSE(Sink::wait_for_connection(std::chrono::milliseconds(150)));
  CHECK(std::chrono::steady_clock::now() - waiting < std::chrono::seconds(1));
  CHECK(calls == 0);

  auto wait_drop_reports = [&](size_t count) {
    const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (logs->reports.load() < count &&
           std::chrono::steady_clock::now() < deadline)
    {
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    REQUIRE(logs->reports.load() >= count);
    return logs->snapshot_reports();
  };
  const auto drop_report_prefix = std::format(
    "Fluentd exporter dropped records: endpoint=127.0.0.1:{} "
    "tags=[\"ccf.drop_test\",\"ccf.drop_alt\"] ",
    drop_port);
  // Disconnected and full on record limit: 3 x 25B queued across 4 queues
  // (3 bound + 1 unbound -> max 12 records / 800 bytes). One drop per
  // checkpoint avoids any race with consumer wakeups splitting a batch.
  {
    const std::vector<uint8_t> small(25, 'a');
    for (size_t i = 0; i < 3; ++i)
      REQUIRE(Sink::enqueue("ccf.drop_test", small));
    CHECK_FALSE(Sink::enqueue("ccf.drop_test", small));
    const auto reports = wait_drop_reports(1);
    CHECK(reports[0].starts_with(
      drop_report_prefix +
      "state=disconnected queued_records=3/12 queued_bytes=75/800 dropped=1 "
      "window="));
    // Quiet interval without new drops emits no second report.
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    CHECK(logs->reports.load() == 1);
    // One more drop -> next report counts only the new window (1, not 2).
    CHECK_FALSE(Sink::enqueue("ccf.drop_alt", small));
    const auto next_reports = wait_drop_reports(2);
    CHECK(next_reports[1].starts_with(
      drop_report_prefix +
      "state=disconnected queued_records=3/12 queued_bytes=75/800 dropped=1 "
      "window="));
  }
  size_t drop_endpoint_drops = 2;
  CHECK(Sink::dropped_count() == drop_endpoint_drops);

  fluentd_logger->enabled.store(true, std::memory_order_release);
  REQUIRE(listen(listener, 1) == 0);
  REQUIRE(listen(drop_listener, 1) == 0);
  REQUIRE(Sink::wait_for_connection(std::chrono::seconds(2)));
  int peer = accept(listener, nullptr, nullptr);
  REQUIRE(peer >= 0);
  int drop_peer = accept(drop_listener, nullptr, nullptr);
  REQUIRE(drop_peer >= 0);
  auto drain_bytes = [](int fd, size_t expected) {
    size_t drained = 0;
    std::array<uint8_t, 256> buf = {};
    const auto deadline =
      std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (drained < expected && std::chrono::steady_clock::now() < deadline)
    {
      const auto n = recv(fd, buf.data(), buf.size(), MSG_DONTWAIT);
      if (n > 0)
        drained += static_cast<size_t>(n);
      else
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    REQUIRE(drained == expected);
  };
  drain_bytes(drop_peer, 75);
  CHECK(Sink::dropped_count() == drop_endpoint_drops);
  const auto before_matching = allocations;
  const auto accepts_request = Sink::accepts("ccf.request");
  const auto accepts_sho = Sink::accepts("ccf.sho");
  const auto after_matching = allocations;
  CHECK(accepts_request);
  CHECK(accepts_sho);
  CHECK(after_matching == before_matching);
  CHECK(Sink::accepts("ccf.request.child"));
  CHECK(Sink::accepts("ccf.requests"));
  CHECK_FALSE(Sink::accepts("ccf"));
  CHECK_FALSE(Sink::accepts("CCF.request"));
  CHECK_FALSE(Sink::accepts("prefix.ccf.request"));
  CHECK_FALSE(Sink::accepts(""));
  const auto drops_before_filtering = Sink::dropped_count();
  const auto calls_before_filtering = calls.load();
  const auto before_filtering = allocations;
  for (const auto tag : {"ccf.cft", "ccf.recovery", "ccf.reques", "ccf.*"})
  {
    ccf::tracing::emit(tag, "probe", request_trace::EncodingProbe{encoded});
  }
  const auto after_filtering = allocations;
  CHECK(after_filtering == before_filtering);
  REQUIRE_FALSE(encoded);
  CHECK(Sink::dropped_count() == drops_before_filtering);
  CHECK(calls == calls_before_filtering);
  // Each thread reports its first allocation failure straight to stderr.
  std::array<int, 2> stderr_pipe = {};
  REQUIRE(pipe(stderr_pipe.data()) == 0);
  const int saved_stderr = dup(STDERR_FILENO);
  REQUIRE(saved_stderr >= 0);
  REQUIRE(dup2(stderr_pipe[1], STDERR_FILENO) >= 0);
  // Fail the first buffer reserve, then process identity initialization.
  for (size_t failure = 1; failure <= 2; ++failure)
  {
    const auto before = Sink::dropped_count();
    allocation_failure = allocations + failure;
    CHECK_NOTHROW(ccf::tracing::emit("ccf.request", "status", 200));
    allocation_failure = 0;
    CHECK(Sink::dropped_count() == before + 1);
  }
  REQUIRE(dup2(saved_stderr, STDERR_FILENO) >= 0);
  __real_close(saved_stderr);
  __real_close(stderr_pipe[1]);
  std::string reported(256, '\0');
  const auto reported_size =
    read(stderr_pipe[0], reported.data(), reported.size());
  __real_close(stderr_pipe[0]);
  REQUIRE(reported_size >= 0);
  reported.resize(reported_size);
  CHECK(
    reported == "Fluentd exporter is dropping records: allocation failed\n");
  ccf::tracing::emit(
    "ccf.request", "path", "/app/log", "status", 200, "cached", false);
  const auto typed_frame =
    nlohmann::json::from_msgpack(ccf::tracing::event_buffer());
  CHECK(
    typed_frame[2]["msg"] ==
    nlohmann::json{{"path", "/app/log"}, {"status", 200}, {"cached", false}});
  std::vector<uint8_t> bytes;
  std::array<uint8_t, 256> chunk;
  nlohmann::json frame;
  while (frame.is_null())
  {
    const auto n = recv(peer, chunk.data(), chunk.size(), 0);
    REQUIRE(n > 0);
    bytes.insert(bytes.end(), chunk.begin(), chunk.begin() + n);
    auto decoded = nlohmann::json::from_msgpack(bytes, true, false);
    if (!decoded.is_discarded())
      frame = std::move(decoded);
  }
  CHECK(frame[0] == "ccf.request");
  CHECK(frame[1].is_binary());
  CHECK(frame[1].get_binary().subtype() == 0);
  CHECK(frame[1].get_binary().size() == 8);
  CHECK(
    frame[2]["msg"] ==
    nlohmann::json{{"path", "/app/log"}, {"status", 200}, {"cached", false}});
  CHECK(frame[2]["m_ts"] == 1);
  CHECK(frame[2]["pid"].is_string());
  CHECK_FALSE(wrong_thread);

  const auto check_event =
    [&](auto emit, const nlohmann::ordered_json& expected) {
      emit();
      const auto& buffer = ccf::tracing::event_buffer();
      const auto event = nlohmann::ordered_json::from_msgpack(buffer);
      CHECK(
        nlohmann::ordered_json::to_msgpack(event[2]["msg"]) ==
        nlohmann::ordered_json::to_msgpack(expected));
      std::vector<uint8_t> actual(buffer.size());
      REQUIRE(
        recv(peer, actual.data(), actual.size(), MSG_WAITALL) ==
        static_cast<ssize_t>(actual.size()));
      CHECK(actual == buffer);
    };
  check_event([] { request_trace::empty(); }, {{"function", "empty"}});
  check_event(
    request_trace::empty_from_other_translation_unit, {{"function", "empty"}});
  check_event(
    [] { request_trace::single(request_trace::Nested{7, false}); },
    {{"function", "single"}, {"value", {{"number", 7}, {"flag", false}}}});
  check_event(
    request_trace::single_from_other_translation_unit,
    {{"function", "single"}, {"value", {{"number", 7}, {"flag", false}}}});
  int evaluations = 0;
  check_event(
    [&] { request_trace::request("/app/log", ++evaluations, false); },
    {{"function", "request"},
     {"path", "/app/log"},
     {"status", 1},
     {"cached", false}});
  CHECK(evaluations == 1);
  check_event(
    [] { ccf::tracing::emit("ccf.request.child", "nested", true); },
    {{"nested", true}});
  check_event(
    [] { ccf::tracing::emit("ccf.sho", "recovery", true); },
    {{"recovery", true}});
  const auto sequence_before_filtering =
    nlohmann::json::from_msgpack(ccf::tracing::event_buffer())[2]["m_ts"]
      .get<uint64_t>();
  const auto buffer_before_filtering = ccf::tracing::event_buffer();
  ccf::tracing::emit("ccf.cft", "probe", request_trace::EncodingProbe{encoded});
  CHECK_FALSE(encoded);
  CHECK(ccf::tracing::event_buffer() == buffer_before_filtering);
  check_event([] { request_trace::empty(); }, {{"function", "empty"}});
  CHECK(
    nlohmann::json::from_msgpack(ccf::tracing::event_buffer())[2]["m_ts"] ==
    sequence_before_filtering + 1);

  for (const auto level :
       {ccf::LoggerLevel::TRACE,
        ccf::LoggerLevel::DEBUG,
        ccf::LoggerLevel::INFO,
        ccf::LoggerLevel::FAIL,
        ccf::LoggerLevel::FATAL})
  {
    ccf::logger::LogLine line(level, "app", "file.cpp", 42);
    line << "message with \"quotes\", a newline\nand backslash\\";
    line.finalize();
    ccf::tracing::FluentdLogger fluentd;
    fluentd.write(line);
    const auto& buffer = ccf::tracing::event_buffer();
    const auto event = nlohmann::json::from_msgpack(buffer);
    CHECK(event[0] == "ccf.log");
    CHECK(event[2]["msg"]["h_ts"].is_string());
    CHECK(event[2]["msg"]["h_ts"].get<std::string>().ends_with("Z"));
    const nlohmann::json expected = {
      {"h_ts", event[2]["msg"]["h_ts"]},
      {"thread_id", std::format("{}", line.thread_id)},
      {"level", ccf::logger::to_string(level)},
      {"tag", "app"},
      {"file", "file.cpp"},
      {"number", "42"},
      {"msg", "message with \"quotes\", a newline\nand backslash\\"}};
    CHECK(event[2]["msg"] == expected);
    JsonCapture console;
    console.write(line);
    auto console_record = nlohmann::json::parse(console.output);
    auto forwarded_record = event[2]["msg"];
    console_record.erase("h_ts");
    forwarded_record.erase("h_ts");
    CHECK(console_record == forwarded_record);
    std::vector<uint8_t> actual(buffer.size());
    REQUIRE(
      recv(peer, actual.data(), actual.size(), MSG_WAITALL) ==
      static_cast<ssize_t>(actual.size()));
    CHECK(actual == buffer);
  }
  for (auto log :
       {+[] { LOG_TRACE_FMT("Trace exported"); },
        +[] { LOG_DEBUG_FMT("Debug exported"); },
        +[] { LOG_INFO_FMT("Info exported"); },
        +[] { LOG_FAIL_FMT("Failure exported"); },
        +[] { LOG_FATAL_FMT("Fatal exported"); }})
  {
    log();
    const auto& buffer = ccf::tracing::event_buffer();
    CHECK(nlohmann::json::from_msgpack(buffer)[0] == "ccf.log");
    std::vector<uint8_t> actual(buffer.size());
    REQUIRE(
      recv(peer, actual.data(), actual.size(), MSG_WAITALL) ==
      static_cast<ssize_t>(actual.size()));
    CHECK(actual == buffer);
  }
  ccf::logger::config::level() = ccf::LoggerLevel::FATAL;
  const auto before_level_filtering = ccf::tracing::event_buffer();
  LOG_INFO_FMT("Filtered info");
  LOG_FAIL_FMT("Filtered failure");
  CHECK(ccf::tracing::event_buffer() == before_level_filtering);
  ccf::logger::config::level() = ccf::logger::MOST_VERBOSE;
  const auto drops_before_unbound_log = Sink::dropped_count();
  std::array<std::vector<uint8_t>, 2> unbound_bytes;
  std::barrier start_unbound(2);
  std::thread unbound_logger([&] {
    start_unbound.arrive_and_wait();
    LOG_FAIL_FMT("Unbound logger output");
    unbound_bytes[0] = ccf::tracing::event_buffer();
  });
  std::thread unbound_trace([&] {
    start_unbound.arrive_and_wait();
    ccf::tracing::emit("ccf.request", "unbound", true);
    unbound_bytes[1] = ccf::tracing::event_buffer();
  });
  unbound_logger.join();
  unbound_trace.join();
  CHECK(Sink::dropped_count() == drops_before_unbound_log);
  std::vector<uint8_t> unbound_received(
    unbound_bytes[0].size() + unbound_bytes[1].size());
  REQUIRE(
    recv(peer, unbound_received.data(), unbound_received.size(), MSG_WAITALL) ==
    static_cast<ssize_t>(unbound_received.size()));
  auto expected_unbound = unbound_bytes[0];
  expected_unbound.insert(
    expected_unbound.end(), unbound_bytes[1].begin(), unbound_bytes[1].end());
  if (unbound_received != expected_unbound)
  {
    expected_unbound = unbound_bytes[1];
    expected_unbound.insert(
      expected_unbound.end(), unbound_bytes[0].begin(), unbound_bytes[0].end());
  }
  CHECK(unbound_received == expected_unbound);
  CHECK(
    nlohmann::json::from_msgpack(unbound_bytes[0])[2]["msg"]["msg"] ==
    "Unbound logger output");
  CHECK(
    nlohmann::json::from_msgpack(unbound_bytes[1])[2]["msg"]["unbound"] ==
    true);

  const auto drops_before_reentrant = Sink::dropped_count();
  check_event(
    [] { request_trace::single(request_trace::ReentrantProbe{42}); },
    {{"function", "single"}, {"value", 42}});
  CHECK(Sink::dropped_count() == drops_before_reentrant + 2);
  CHECK_THROWS_AS(
    request_trace::single(request_trace::ThrowingProbe{
      ccf::tracing::MAX_RETAINED_EVENT_BUFFER_CAPACITY + 1024}),
    std::runtime_error);
  CHECK(ccf::tracing::event_buffer().capacity() == 0);
  check_event([] { request_trace::empty(); }, {{"function", "empty"}});
  CHECK(
    ccf::tracing::event_buffer().capacity() >=
    ccf::tracing::INITIAL_EVENT_BUFFER_CAPACITY);

  const std::string large_valid_value(
    ccf::tracing::MAX_RETAINED_EVENT_BUFFER_CAPACITY + 1024, 'v');
  request_trace::single(large_valid_value);
  CHECK(ccf::tracing::event_buffer().capacity() == 0);
  {
    std::vector<uint8_t> large_bytes;
    std::array<uint8_t, 4096> large_chunk;
    nlohmann::json large_frame;
    while (large_frame.is_null())
    {
      const auto n = recv(peer, large_chunk.data(), large_chunk.size(), 0);
      REQUIRE(n > 0);
      large_bytes.insert(
        large_bytes.end(), large_chunk.begin(), large_chunk.begin() + n);
      auto decoded = nlohmann::json::from_msgpack(large_bytes, true, false);
      if (!decoded.is_discarded())
        large_frame = std::move(decoded);
    }
    CHECK(large_frame[2]["msg"]["value"] == large_valid_value);
  }
  check_event([] { request_trace::empty(); }, {{"function", "empty"}});

  // Oversized encoded records submitted via emit()/submit() are dropped and
  // their oversized event_buffer() is released.
  const std::string oversized_value(
    endpoint.max_record_bytes.count_bytes(), 'o');
  const auto before_oversized_emit = Sink::dropped_count();
  request_trace::single(oversized_value);
  CHECK(Sink::dropped_count() == before_oversized_emit + 1);
  CHECK(ccf::tracing::event_buffer().capacity() == 0);
  check_event([] { request_trace::empty(); }, {{"function", "empty"}});

  const std::string large_value(
    ccf::tracing::event_buffer().capacity() + 1, 'x');
  const auto before_encoding_failure = Sink::dropped_count();
  allocation_failure = allocations + 1;
  CHECK_NOTHROW(request_trace::single(large_value));
  allocation_failure = 0;
  CHECK(Sink::dropped_count() == before_encoding_failure + 1);
  check_event([] { request_trace::empty(); }, {{"function", "empty"}});

  const auto* stable_data = ccf::tracing::event_buffer().data();
  const auto stable_capacity = ccf::tracing::event_buffer().capacity();
  check_event([] { request_trace::empty(); }, {{"function", "empty"}});
  CHECK(ccf::tracing::event_buffer().data() == stable_data);
  CHECK(ccf::tracing::event_buffer().capacity() == stable_capacity);

  std::thread second([&] {
    Sink::bind_producer(1);
    CHECK(Sink::enqueue("ccf.request", bytes));
  });
  second.join();
  std::vector<uint8_t> received(bytes.size());
  REQUIRE(
    recv(peer, received.data(), received.size(), MSG_WAITALL) ==
    static_cast<ssize_t>(received.size()));
  CHECK(received == bytes);

  // Unbound submit() must not hold unbound_producer_mutex while serialising,
  // so a serializer acquiring an application lock cannot deadlock with another
  // unbound thread emitting while holding that lock.
  {
    std::mutex app_mutex;
    std::atomic<bool> b_locked = false;
    std::atomic<bool> in_serialise = false;
    bool a_pushed = false;
    bool b_pushed = false;
    std::thread unbound_b([&] {
      std::lock_guard<std::mutex> lock(app_mutex);
      b_locked.store(true, std::memory_order_release);
      while (!in_serialise.load(std::memory_order_acquire))
      {
        std::this_thread::yield();
      }
      b_pushed = Sink::enqueue("ccf.request", bytes);
    });
    std::thread unbound_a([&] {
      a_pushed = Sink::submit("ccf.request", [&](std::vector<uint8_t>& out) {
        in_serialise.store(true, std::memory_order_release);
        while (!b_locked.load(std::memory_order_acquire))
        {
          std::this_thread::yield();
        }
        std::lock_guard<std::mutex> lock(app_mutex);
        out.assign(bytes.begin(), bytes.end());
      });
    });
    unbound_a.join();
    unbound_b.join();
    CHECK(a_pushed);
    CHECK(b_pushed);
    for (int i = 0; i < 2; ++i)
    {
      REQUIRE(
        recv(peer, received.data(), received.size(), MSG_WAITALL) ==
        static_cast<ssize_t>(received.size()));
      CHECK(received == bytes);
    }
  }

  for (size_t failure = 1; failure <= 2; ++failure)
  {
    const auto drops_before_disconnect = Sink::dropped_count();
    fail_at = calls + failure;
    REQUIRE(Sink::enqueue("ccf.request", bytes));
    if (failure == 2)
    {
      REQUIRE(recv(peer, chunk.data(), 7, MSG_WAITALL) == 7);
    }
    CHECK(recv(peer, chunk.data(), chunk.size(), 0) == 0);
    close(peer);
    peer = accept(listener, nullptr, nullptr);
    REQUIRE(peer >= 0);
    REQUIRE(
      recv(peer, received.data(), received.size(), MSG_WAITALL) ==
      static_cast<ssize_t>(received.size()));
    CHECK(received == bytes);
    CHECK(Sink::dropped_count() == drops_before_disconnect);
    check_event([] { request_trace::empty(); }, {{"function", "empty"}});
  }

  // Repeated connect() failures during an outage do not consume the pending
  // record's send-retry budget, and transient send failures below the limit
  // still deliver the record.
  {
    const auto drops_before_outage = Sink::dropped_count();
    fail_after_sends_per_connection = 0;
    fail_sends_remaining = Sink::MAX_PENDING_SEND_FAILURES - 1;
    fail_connects = Sink::MAX_PENDING_SEND_FAILURES + 1;
    REQUIRE(Sink::enqueue("ccf.request", bytes));
    for (size_t attempt = 0; attempt < Sink::MAX_PENDING_SEND_FAILURES - 1;
         ++attempt)
    {
      if (attempt > 0)
      {
        peer = accept(listener, nullptr, nullptr);
        REQUIRE(peer >= 0);
      }
      CHECK(recv(peer, chunk.data(), chunk.size(), 0) == 0);
      close(peer);
    }
    peer = accept(listener, nullptr, nullptr);
    REQUIRE(peer >= 0);
    REQUIRE(
      recv(peer, received.data(), received.size(), MSG_WAITALL) ==
      static_cast<ssize_t>(received.size()));
    CHECK(received == bytes);
    CHECK(fail_connects == 0);
    CHECK(fail_sends_remaining == 0);
    CHECK(Sink::dropped_count() == drops_before_outage);
    check_event([] { request_trace::empty(); }, {{"function", "empty"}});
  }

  // Repeated post-connect send failures on the same record (both immediate
  // and after a partial send) drop that record and unblock queued records.
  const std::vector<uint8_t> follow_up = {
    'f', 'o', 'l', 'l', 'o', 'w', '-', 'u', 'p'};
  for (size_t partial_sends : {size_t{0}, size_t{1}})
  {
    const auto drops_before_poison = Sink::dropped_count();
    send_calls_on_connection = 0;
    fail_after_sends_per_connection = partial_sends;
    fail_sends_remaining = Sink::MAX_PENDING_SEND_FAILURES;
    REQUIRE(Sink::enqueue("ccf.request", bytes));
    REQUIRE(Sink::enqueue("ccf.request", follow_up));
    for (size_t attempt = 0; attempt < Sink::MAX_PENDING_SEND_FAILURES;
         ++attempt)
    {
      if (attempt > 0)
      {
        peer = accept(listener, nullptr, nullptr);
        REQUIRE(peer >= 0);
      }
      if (partial_sends > 0)
      {
        REQUIRE(recv(peer, chunk.data(), 7, MSG_WAITALL) == 7);
      }
      CHECK(recv(peer, chunk.data(), chunk.size(), 0) == 0);
      close(peer);
    }
    fail_after_sends_per_connection = 0;
    peer = accept(listener, nullptr, nullptr);
    REQUIRE(peer >= 0);
    std::vector<uint8_t> received_follow_up(follow_up.size());
    REQUIRE(
      recv(
        peer,
        received_follow_up.data(),
        received_follow_up.size(),
        MSG_WAITALL) == static_cast<ssize_t>(received_follow_up.size()));
    CHECK(received_follow_up == follow_up);
    CHECK(fail_sends_remaining == 0);
    CHECK(Sink::dropped_count() == drops_before_poison + 1);
    check_event([] { request_trace::empty(); }, {{"function", "empty"}});
  }

  const auto drops_before_allocation_failures = Sink::dropped_count();
  for (size_t failure = 1; failure <= 2; ++failure)
  {
    allocation_failure = allocations + failure;
    const auto pushed = Sink::enqueue("ccf.request", bytes);
    allocation_failure = 0;
    CHECK_FALSE(pushed);
  }
  CHECK(Sink::dropped_count() == drops_before_allocation_failures + 2);

  const auto drops_before_emission_failures = Sink::dropped_count();
  for (size_t failure = 1; failure <= 2; ++failure)
  {
    allocation_failure = allocations + failure;
    CHECK_NOTHROW(request_trace::empty());
    allocation_failure = 0;
  }
  CHECK(Sink::dropped_count() == drops_before_emission_failures + 2);
  check_event([] { request_trace::empty(); }, {{"function", "empty"}});

  // Connected and full on byte threshold (111B for max_queued_bytes=200B,
  // max_record_bytes=90B): 10B record stays in-flight on stalled send, 2 x 60B
  // queued (120B >= 111B), 1 dropped.
  {
    stalled = true;
    const auto send_calls_before = calls.load();
    const std::vector<uint8_t> inflight(10, 'p');
    REQUIRE(Sink::enqueue("ccf.drop_test", inflight));
    while (calls.load() == send_calls_before)
      std::this_thread::yield();
    const std::vector<uint8_t> medium(60, 'm');
    REQUIRE(Sink::enqueue("ccf.drop_test", medium));
    REQUIRE(Sink::enqueue("ccf.drop_test", medium));
    CHECK_FALSE(Sink::enqueue("ccf.drop_test", medium));
    ++drop_endpoint_drops;
    const auto reports = wait_drop_reports(3);
    CHECK(reports[2].starts_with(
      drop_report_prefix +
      "state=connected queued_records=2/12 queued_bytes=120/800 dropped=1 "
      "window="));
    stalled = false;
    drain_bytes(drop_peer, 130);
    // Drain the drop report itself, which FluentdLogger forwarded to endpoint.
    std::vector<uint8_t> report_bytes;
    std::array<uint8_t, 256> report_chunk = {};
    nlohmann::json exported_report;
    while (exported_report.is_null())
    {
      const auto n = recv(peer, report_chunk.data(), report_chunk.size(), 0);
      REQUIRE(n > 0);
      report_bytes.insert(
        report_bytes.end(), report_chunk.begin(), report_chunk.begin() + n);
      auto decoded = nlohmann::json::from_msgpack(report_bytes, true, false);
      if (!decoded.is_discarded())
        exported_report = std::move(decoded);
    }
    CHECK(exported_report[0] == "ccf.log");
    CHECK(exported_report[2]["msg"]["msg"] == reports[2]);
  }

  stalled = true;
  std::array<uint8_t, 128> payload = {};
  const auto previous = calls.load();
  REQUIRE(Sink::enqueue("ccf.request", payload));
  while (calls == previous)
    std::this_thread::yield();
  REQUIRE(Sink::enqueue("ccf.request", payload));
  REQUIRE(Sink::enqueue("ccf.request", payload));
  REQUIRE(Sink::enqueue("ccf.request", payload));
  const auto full_before = allocations;
  const auto full = Sink::enqueue("ccf.request", payload);
  const auto full_after = allocations;
  CHECK_FALSE(full);
  CHECK(full_before == full_after);
  const auto drops_before_bound_log = Sink::dropped_count();
  LOG_INFO_FMT("Bound logs share their producer queue");
  CHECK(Sink::dropped_count() == drops_before_bound_log + 1);
  // Records for a full queue are dropped before they are formatted or encoded.
  ccf::tracing::emit(
    "ccf.request", "probe", request_trace::EncodingProbe{encoded});
  CHECK_FALSE(encoded);
  CHECK(Sink::dropped_count() == drops_before_bound_log + 2);
  {
    ccf::logger::LogLine line(ccf::LoggerLevel::INFO, "app", "file.cpp", 42);
    line << "dropped";
    line.finalize();
    ccf::tracing::FluentdLogger fluentd;
    const auto before = allocations;
    fluentd.write(line);
    const auto after = allocations;
    CHECK(after == before);
    CHECK(Sink::dropped_count() == drops_before_bound_log + 3);
  }
  // Partial space: endpoint's queue is full while excluded_endpoint has space.
  {
    size_t partial_serialisations = 0;
    const auto drops_before_partial = Sink::dropped_count();
    const auto partial =
      Sink::submit("ccf.shared", [&](std::vector<uint8_t>& out) {
        ++partial_serialisations;
        out = {'p', 'a', 'r', 't', 'i', 'a', 'l'};
      });
    CHECK_FALSE(partial);
    CHECK(partial_serialisations == 1);
    CHECK(Sink::dropped_count() == drops_before_partial + 1);
  }
  // A queue with free slots rejects records larger than max_record_bytes
  // and is full once queued bytes reach the admission threshold.
  std::thread third([&] {
    Sink::bind_producer(2);
    const auto max_record = endpoint.max_record_bytes.count_bytes();
    const std::vector<uint8_t> oversized(max_record + 1);
    const auto before_oversized = allocations;
    CHECK_FALSE(Sink::enqueue("ccf.request", oversized));
    CHECK(allocations == before_oversized);
    const std::vector<uint8_t> large(max_record);
    // 24 KiB + 24 KiB = 48 KiB >= threshold (64 KiB - 24 KiB + 1 = 40 KiB + 1).
    CHECK(Sink::enqueue("ccf.request", large));
    CHECK(Sink::enqueue("ccf.request", large));
    CHECK_FALSE(Sink::enqueue("ccf.request", {}));
  });
  third.join();
  CHECK(Sink::dropped_count() == drops_before_bound_log + 6);
  forbid_allocation = true;
  bool allocation_failed = false;
  try
  {
    for (size_t i = 0; i < 2 * 65536; ++i)
      Sink::enqueue("ccf.request", payload);
    for (size_t i = 0; i < 32; ++i)
      Sink::enqueue("ccf.request", payload);
  }
  catch (...)
  {
    allocation_failed = true;
  }
  forbid_allocation = false;
  CHECK_FALSE(allocation_failed);
  CHECK(Sink::dropped_count() >= 2 * 65536);
  // Reporting is time-based, so even many drops on endpoint are not reported.
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  CHECK(logs->reports == 3);
  const auto drops_before_unbound = Sink::dropped_count();
  bool unbound_pushed = false;
  bool unbound_full_pushed = true;
  bool unbound_reentrant_enqueue = true;
  size_t unbound_allocations = 0;
  std::thread unbound([&] {
    unbound_pushed =
      Sink::submit("ccf.request", [&](std::vector<uint8_t>& out) {
        unbound_reentrant_enqueue = Sink::enqueue("ccf.request", payload);
        out.assign(payload.begin(), payload.end());
      });
    // Fill the unbound queue, whatever else the consumer has logged to it.
    size_t before = 0;
    for (size_t i = 0; i < endpoint.max_queued_records && unbound_full_pushed;
         ++i)
    {
      before = allocations;
      unbound_full_pushed = Sink::enqueue("ccf.request", payload);
    }
    unbound_allocations = allocations - before;
  });
  unbound.join();
  CHECK(unbound_pushed);
  CHECK_FALSE(unbound_reentrant_enqueue);
  CHECK_FALSE(unbound_full_pushed);
  CHECK(unbound_allocations == 0);
  CHECK(Sink::dropped_count() == drops_before_unbound + 2);
  // Enqueue one record on drop_endpoint while sends are stalled so
  // finish_if_done() discards it at the shutdown deadline after
  // drop_report_interval has elapsed; shutdown must not log a post-finish
  // interval report (only the shutdown summary).
  const std::vector<uint8_t> shutdown_record(10, 's');
  REQUIRE(Sink::enqueue("ccf.drop_test", shutdown_record));
  const auto drops_before_shutdown = Sink::dropped_count();
  const auto closes_before_shutdown = close_calls.load();
  fail_next_close = true;
  const auto start = std::chrono::steady_clock::now();
  Sink::shutdown();
  CHECK_FALSE(fail_next_close);
  CHECK(close_calls == closes_before_shutdown + 3);
  CHECK(logs->close_errors == 1);
  CHECK_FALSE(Sink::wait_for_connection(std::chrono::seconds(1)));
  CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(3));
  CHECK(Sink::dropped_count() == drops_before_shutdown + 11);
  CHECK(logs->shutdown_reports == 3);
  CHECK(
    logs->shutdown_messages[0] ==
    std::format(
      "Fluentd exporter shutdown: {} dropped events",
      drops_before_shutdown - drop_endpoint_drops + 9));
  CHECK(
    logs->shutdown_messages[1] ==
    "Fluentd exporter shutdown: 1 dropped events");
  CHECK(
    logs->shutdown_messages[2] ==
    std::format(
      "Fluentd exporter shutdown: {} dropped events", drop_endpoint_drops + 1));
  Sink::shutdown();
  CHECK(logs->shutdown_reports == 3);
  // Use the empty queue so a full queue cannot mask shutdown rejection.
  Sink::bind_producer(1);
  const auto allocations_before_shutdown_enqueue = allocations;
  const auto shutdown_pushed = Sink::enqueue("ccf.request", payload);
  const auto allocations_after_shutdown_enqueue = allocations;
  CHECK_FALSE(shutdown_pushed);
  CHECK(
    allocations_after_shutdown_enqueue == allocations_before_shutdown_enqueue);
  CHECK(Sink::dropped_count() == drops_before_shutdown + 12);
  CHECK(logs->reports == 3);
  CHECK_FALSE(wrong_thread);
  close(drop_peer);
  close(drop_listener);
  close(peer);
  close(listener);
  close(excluded_listener);
}
