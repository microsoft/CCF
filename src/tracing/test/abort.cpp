// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "tracing/logger.h"

#include <arpa/inet.h>
#include <csignal>
#include <doctest/doctest.h>
#include <fcntl.h>
#include <format>
#include <fstream>
#include <iterator>
#include <sstream>
#include <string>
#include <sys/resource.h>
#include <sys/wait.h>

namespace
{
  using Sink = ccf::tracing::FluentdSink;

  enum class Collector : uint8_t
  {
    // Reads until the process has gone.
    READING,
    // Accepts the connection, but reads nothing until the process has gone.
    STALLED,
    // Refuses the connection.
    ABSENT
  };

  enum class Ending : uint8_t
  {
    ABORT,
    UNCAUGHT_EXCEPTION,
    // The consumer reports drops through a logger that aborts or throws.
    CONSUMER_ABORT,
    CONSUMER_EXCEPTION
  };

  struct FailingLogger : ccf::logger::AbstractLogger
  {
    Ending ending;
    std::atomic<bool> failed = false;

    explicit FailingLogger(Ending ending_) : ending(ending_) {}

    void write(const ccf::logger::LogLine& line) override
    {
      if (!line.msg.starts_with("Fluentd exporter dropped records"))
      {
        return;
      }
      if (ending == Ending::CONSUMER_ABORT)
      {
        std::abort();
      }
      if (ending == Ending::CONSUMER_EXCEPTION)
      {
        failed = true;
        throw std::runtime_error("cannot log");
      }
    }
  };

  struct Scenario
  {
    Collector collector;
    Ending ending;
    size_t records;
    size_t padding;
    size_t endpoints = 1;
  };

  [[noreturn]] void child(
    uint16_t port, const Scenario& scenario, const std::string& directory)
  {
    ccf::logger::config::loggers().clear();
    ccf::logger::config::loggers().emplace_back(
      std::make_unique<ccf::tracing::FluentdLogger>());
    auto failing = std::make_unique<FailingLogger>(scenario.ending);
    const auto& failed = failing->failed;
    ccf::logger::config::loggers().push_back(std::move(failing));
    Sink::Endpoint endpoint{.host = "127.0.0.1", .port = std::to_string(port)};
    endpoint.drop_report_interval = {"1ms"};
    // Room for the stalled scenario, which queues more than sockets buffer.
    endpoint.max_queued_bytes = {"64MB"};
    const auto on_consumer = scenario.ending == Ending::CONSUMER_ABORT ||
      scenario.ending == Ending::CONSUMER_EXCEPTION;
    if (on_consumer)
    {
      // One record more than this is logged, so the consumer reports a drop.
      endpoint.max_queued_records = scenario.records;
    }
    Sink::configure(
      std::vector<Sink::Endpoint>(scenario.endpoints, endpoint), 1, directory);
    Sink::bind_producer(0);
    if (
      scenario.collector != Collector::ABSENT &&
      !Sink::wait_for_connection(std::chrono::seconds(5)))
    {
      _exit(EXIT_FAILURE);
    }
    const std::string padding(scenario.padding, 'x');
    for (size_t i = 0; i < scenario.records; ++i)
    {
      LOG_INFO_FMT("{}record {}", padding, i);
    }
    if (on_consumer)
    {
      LOG_INFO_FMT("dropped");
      while (!failed)
      {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
      }
      // Long enough for an exception that escaped the consumer to have ended
      // the process.
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
      _exit(EXIT_SUCCESS);
    }
    if (scenario.ending == Ending::UNCAUGHT_EXCEPTION)
    {
      std::thread([] { throw std::logic_error("escaped a thread"); }).join();
    }
    std::abort();
  }

  struct Outcome
  {
    std::string wire;
    std::vector<std::string> files;
    int status = 0;
  };

  Outcome run(const Scenario& scenario)
  {
    char directory[] = "/tmp/tracing_abort_test.XXXXXX";
    REQUIRE(mkdtemp(directory) != nullptr);

    const auto listener = socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(listener >= 0);
    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE(
      bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) ==
      0);
    socklen_t size = sizeof(address);
    REQUIRE(
      getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size) == 0);
    if (scenario.collector != Collector::ABSENT)
    {
      REQUIRE(listen(listener, 1) == 0);
    }

    const auto pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0)
    {
      // Redirected rather than closed: the next descriptor opened would
      // receive what the runtime prints on terminate.
      const auto null = open("/dev/null", O_WRONLY);
      dup2(null, STDERR_FILENO);
      close(null);
      const rlimit no_core{0, 0};
      setrlimit(RLIMIT_CORE, &no_core);
      child(ntohs(address.sin_port), scenario, directory);
    }

    Outcome outcome;
    const auto wait = [&]() {
      REQUIRE(waitpid(pid, &outcome.status, 0) == pid);
    };
    if (scenario.collector == Collector::ABSENT)
    {
      wait();
    }
    else
    {
      const auto peer = accept(listener, nullptr, nullptr);
      REQUIRE(peer >= 0);
      if (scenario.collector == Collector::STALLED)
      {
        wait();
      }
      char buffer[65536];
      ssize_t count = 0;
      while ((count = recv(peer, buffer, sizeof(buffer), 0)) > 0)
      {
        outcome.wire.append(buffer, static_cast<size_t>(count));
      }
      close(peer);
      if (scenario.collector == Collector::READING)
      {
        wait();
      }
    }
    close(listener);

    for (size_t i = 1; i <= scenario.endpoints; ++i)
    {
      const auto path =
        std::filesystem::path(directory) / std::format("{}.err.msgpack", i);
      std::ifstream file(path, std::ios::binary);
      REQUIRE(file.good());
      outcome.files.emplace_back(
        std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
    }
    std::filesystem::remove_all(directory);
    return outcome;
  }

  // Decodes Forward messages, counting each numbered record. False unless
  // the input is a sequence of whole messages.
  bool count_records(const std::string& in, std::vector<size_t>& counts)
  {
    static const std::string prefix = "record ";
    std::istringstream stream(in);
    while (stream.peek() != std::char_traits<char>::eof())
    {
      const auto frame = nlohmann::json::from_msgpack(stream, false, false);
      if (!frame.is_array() || frame.size() != 3 || !frame[2].is_object())
      {
        return false;
      }
      const auto text = frame[2]["msg"]["msg"].get<std::string>();
      if (const auto at = text.find(prefix); at != std::string::npos)
      {
        ++counts.at(std::stoul(text.substr(at + prefix.size())));
      }
    }
    return true;
  }

  // Each record must be whole exactly once across the two places, and the
  // file must hold only whole messages. Returns how many are in the file.
  size_t check_each_record_once(
    const Scenario& scenario, const std::string& wire, const std::string& file)
  {
    std::vector<size_t> on_wire(scenario.records);
    std::vector<size_t> in_file(scenario.records);
    // A stalled collector may be left with part of a message.
    CHECK(
      (count_records(wire, on_wire) ||
       scenario.collector == Collector::STALLED));
    CHECK(count_records(file, in_file));
    size_t wrong = 0;
    size_t file_records = 0;
    for (size_t i = 0; i < scenario.records; ++i)
    {
      wrong += on_wire[i] + in_file[i] == 1 ? 0 : 1;
      file_records += in_file[i];
    }
    CHECK(wrong == 0);
    return file_records;
  }
}

TEST_CASE("Abort passes queued records to a collector that is reading")
{
  for (const auto ending : {Ending::ABORT, Ending::UNCAUGHT_EXCEPTION})
  {
    const Scenario scenario{Collector::READING, ending, 200, 0};
    const auto outcome = run(scenario);
    REQUIRE(WIFSIGNALED(outcome.status));
    CHECK(WTERMSIG(outcome.status) == SIGABRT);
    check_each_record_once(scenario, outcome.wire, outcome.files[0]);
    CHECK(outcome.files[0].empty());
    // std::terminate logs the exception before aborting.
    CHECK(
      (outcome.wire.find("Terminating: escaped a thread") !=
       std::string::npos) == (ending == Ending::UNCAUGHT_EXCEPTION));
  }
}

TEST_CASE("Abort writes to the file what a stalled collector cannot take")
{
  // More than the socket buffers hold.
  const Scenario scenario{Collector::STALLED, Ending::ABORT, 2000, 16384};
  const auto outcome = run(scenario);
  REQUIRE(WIFSIGNALED(outcome.status));
  CHECK(WTERMSIG(outcome.status) == SIGABRT);
  const auto file_records =
    check_each_record_once(scenario, outcome.wire, outcome.files[0]);
  CHECK(!outcome.wire.empty());
  CHECK(file_records != 0);
}

TEST_CASE("Abort writes a file per endpoint when no collector is connected")
{
  const Scenario scenario{Collector::ABSENT, Ending::ABORT, 200, 0, 2};
  const auto outcome = run(scenario);
  REQUIRE(WIFSIGNALED(outcome.status));
  CHECK(WTERMSIG(outcome.status) == SIGABRT);
  for (const auto& file : outcome.files)
  {
    check_each_record_once(scenario, {}, file);
  }
}

TEST_CASE("Abort on the consumer thread writes the queued records")
{
  const Scenario scenario{Collector::ABSENT, Ending::CONSUMER_ABORT, 200, 0};
  const auto outcome = run(scenario);
  REQUIRE(WIFSIGNALED(outcome.status));
  CHECK(WTERMSIG(outcome.status) == SIGABRT);
  check_each_record_once(scenario, {}, outcome.files[0]);
}

TEST_CASE("A logger that throws on the consumer thread does not end the node")
{
  const auto outcome =
    run({Collector::ABSENT, Ending::CONSUMER_EXCEPTION, 200, 0});
  REQUIRE(WIFEXITED(outcome.status));
  CHECK(WEXITSTATUS(outcome.status) == EXIT_SUCCESS);
}
