// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/locking.h"
#include "ccf/ds/net_address.h"
#include "ccf/ds/nonstd.h"
#include "ccf/fluentd_config.h"
#include "ds/internal_logger.h"
#include "tracing/spsc_queue.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <concepts>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <filesystem>
#include <format>
#include <limits>
#include <memory>
#include <netdb.h>
#include <nlohmann/json.hpp>
#include <optional>
#include <poll.h>
#include <pthread.h>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace ccf::tracing
{
  inline constexpr size_t INITIAL_EVENT_BUFFER_CAPACITY = 2048;
  inline constexpr size_t MAX_RETAINED_EVENT_BUFFER_CAPACITY =
    size_t{16} * 1024;

  inline std::vector<uint8_t>& event_buffer()
  {
    thread_local auto buffer = [] {
      std::vector<uint8_t> buffer;
      buffer.reserve(INITIAL_EVENT_BUFFER_CAPACITY);
      return buffer;
    }();
    return buffer;
  }

  inline bool& emitting()
  {
    thread_local bool in_progress = false;
    return in_progress;
  }

  // Configure before producers start; stop producers before shutdown.
  class FluentdSink
  {
    static_assert(std::atomic<uint64_t>::is_always_lock_free);

  public:
    using Endpoint = ccf::FluentdConfig;
    static constexpr size_t MAX_PENDING_SEND_FAILURES = 3;

    // Rate-limits drop reports to at most one per interval. Only the consumer
    // uses this, so producers count drops without reading the clock.
    class DropReporter
    {
      std::chrono::steady_clock::duration interval;
      std::chrono::steady_clock::time_point last_report;
      uint64_t reported = 0;

    public:
      struct Report
      {
        uint64_t dropped = 0;
        std::chrono::steady_clock::duration window{};
      };

      DropReporter(
        std::chrono::microseconds interval,
        std::chrono::steady_clock::time_point now) :
        // Clamp both ends so negative or very long intervals cannot overflow
        // the clock.
        interval(
          std::chrono::duration_cast<std::chrono::steady_clock::duration>(
            std::clamp<std::chrono::microseconds>(
              interval,
              std::chrono::microseconds{0},
              std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::duration::max())))),
        last_report(now)
      {}

      [[nodiscard]] bool has_unreported(uint64_t total) const
      {
        return total != reported;
      }

      // Returns the drops and elapsed window since the previous report if a
      // report is due.
      std::optional<Report> due(
        uint64_t total, std::chrono::steady_clock::time_point now)
      {
        if (!has_unreported(total) || now - last_report < interval)
        {
          return std::nullopt;
        }
        const Report report{
          .dropped = total - reported,
          .window = now - last_report,
        };
        reported = total;
        last_report = now;
        return report;
      }
    };

    static size_t validate(const Endpoint& endpoint, size_t producers = 1)
    {
      const auto size = endpoint.max_queued_records;
      const auto max_bytes = endpoint.max_queued_bytes.count_bytes();
      const auto max_record = endpoint.max_record_bytes.count_bytes();
      if (producers == 0 || size == 0)
      {
        throw std::invalid_argument(
          "Trace queue capacity and producer count must be greater than zero");
      }
      if (max_bytes == 0)
      {
        throw std::invalid_argument(
          "Trace max_queued_bytes must be greater than zero");
      }
      if (max_record == 0)
      {
        throw std::invalid_argument(
          "Trace max_record_bytes must be greater than zero");
      }
      if (max_record > (max_bytes - 1) / 2)
      {
        throw std::invalid_argument(
          "Trace max_record_bytes must be less than half of max_queued_bytes");
      }
      if (std::chrono::microseconds(endpoint.drop_report_interval).count() <= 0)
      {
        throw std::invalid_argument(
          "Fluentd drop_report_interval must be greater than zero");
      }
      unsigned port = 0;
      const auto* end = endpoint.port.data() + endpoint.port.size();
      auto result = std::from_chars(endpoint.port.data(), end, port);
      if (
        endpoint.host.empty() ||
        endpoint.host.find('\0') != std::string::npos ||
        result.ec != std::errc{} || result.ptr != end || port == 0 ||
        port > 65535)
      {
        throw std::invalid_argument("Invalid Fluentd host or TCP port");
      }
      return size;
    }

  private:
    struct Transport
    {
      static constexpr size_t TURN_BUDGET = 256;

      class QueueReader
      {
        static constexpr size_t QUEUE_QUOTA = 64;

        const std::vector<std::unique_ptr<SPSCQueue>>& queues;
        size_t next_queue = 0;
        size_t queue_records = 0;

      public:
        explicit QueueReader(
          const std::vector<std::unique_ptr<SPSCQueue>>& queues) :
          queues(queues)
        {}

        std::unique_ptr<std::vector<uint8_t>> next()
        {
          for (size_t q = 0; q < queues.size(); ++q)
          {
            if (queue_records == QUEUE_QUOTA)
            {
              next_queue = (next_queue + 1) % queues.size();
              queue_records = 0;
            }
            auto record = queues[next_queue]->pop();
            if (record)
            {
              ++queue_records;
              return record;
            }
            next_queue = (next_queue + 1) % queues.size();
            queue_records = 0;
          }
          return nullptr;
        }
      };

      const Endpoint config;
      sockaddr_storage address = {};
      socklen_t address_size = 0;
      std::vector<std::unique_ptr<SPSCQueue>> queues;
      std::atomic<uint64_t> dropped = 0;
      ccf::ds::Mutex mutex;
      // Producers observe shutdown without taking the transport mutex.
      std::atomic<bool> stopping = false;
      // Receives what dump_on_abort cannot send.
      int abort_fd = -1;
      bool connected CCF_GUARDED_BY(mutex) = false;
      std::chrono::steady_clock::time_point deadline CCF_GUARDED_BY(mutex);
      std::chrono::steady_clock::time_point retry_after CCF_GUARDED_BY(mutex);
      // Consumer-only.
      DropReporter drop_reporter;
      // Set while the consumer sleeps and this transport can drain, so
      // producers must wake it. Like io_uring's IORING_SQ_NEED_WAKEUP.
      std::atomic<bool> needs_wakeup = false;
      int fd CCF_GUARDED_BY(mutex) = -1;
      std::unique_ptr<std::vector<uint8_t>> pending CCF_GUARDED_BY(mutex);
      size_t write_offset CCF_GUARDED_BY(mutex) = 0;
      size_t pending_send_failures CCF_GUARDED_BY(mutex) = 0;
      QueueReader reader CCF_GUARDED_BY(mutex);
      bool finished CCF_GUARDED_BY(mutex) = false;

      Transport(const Endpoint& endpoint, size_t producers) :
        Transport(endpoint, producers, validate(endpoint, producers))
      {}

      Transport(const Endpoint& endpoint, size_t producers, size_t size) :
        config(endpoint),
        drop_reporter(
          std::chrono::microseconds(endpoint.drop_report_interval),
          std::chrono::steady_clock::now()),
        reader(queues)
      {
        addrinfo hints = {};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = AI_NUMERICSERV;
        addrinfo* addresses = nullptr;
        const auto rc = getaddrinfo(
          endpoint.host.c_str(), endpoint.port.c_str(), &hints, &addresses);
        if (rc != 0)
        {
          throw std::invalid_argument(
            std::format("Cannot resolve Fluentd host: {}", gai_strerror(rc)));
        }
        std::memcpy(&address, addresses->ai_addr, addresses->ai_addrlen);
        address_size = addresses->ai_addrlen;
        freeaddrinfo(addresses);
        const auto max_bytes = endpoint.max_queued_bytes.count_bytes();
        const auto max_record = endpoint.max_record_bytes.count_bytes();
        for (size_t i = 0; i < producers; ++i)
        {
          queues.push_back(
            std::make_unique<SPSCQueue>(size, max_bytes, max_record));
        }
        // Unbound producers share one queue, under unbound_producer_mutex.
        queues.push_back(
          std::make_unique<SPSCQueue>(size, max_bytes, max_record));
      }

      [[nodiscard]] bool accepts(std::string_view tag) const
      {
        return std::any_of(
          config.tag_prefix_allow_list.begin(),
          config.tag_prefix_allow_list.end(),
          [tag](const auto& prefix) { return tag.starts_with(prefix); });
      }

      // The next step would send a new record or, when unbuffered, discard
      // it. Must be false whenever queued records would stay queued, or the
      // consumer would spin.
      [[nodiscard]] bool can_drain() const CCF_REQUIRES(mutex)
      {
        return !stopping.load(std::memory_order_relaxed) &&
          ((connected && !pending) ||
           config.delivery == Endpoint::Delivery::UNBUFFERED_NON_BLOCKING);
      }

      // Waiting to connect, for a blocked send, or to finish shutting down.
      // Nothing signals when these can progress, so the consumer polls them.
      [[nodiscard]] bool needs_polling() const CCF_REQUIRES(mutex)
      {
        return !finished &&
          (!connected || pending || stopping.load(std::memory_order_relaxed));
      }

      [[nodiscard]] bool has_queued_records() const
      {
        return std::any_of(queues.begin(), queues.end(), [](const auto& queue) {
          return queue->size() != 0;
        });
      }

      // Producer-only, for the producer that owns this slot.
      [[nodiscard]] bool has_space(size_t slot) const
      {
        return slot < queues.size() &&
          !stopping.load(std::memory_order_relaxed) &&
          queues[slot]->has_space();
      }

      [[nodiscard]] bool expired() const CCF_REQUIRES(mutex)
      {
        return stopping.load(std::memory_order_relaxed) &&
          std::chrono::steady_clock::now() >= deadline;
      }

      void report_drops(bool is_connected)
      {
        const auto total = dropped.load(std::memory_order_relaxed);
        // Only read the clock when there is something to report.
        if (!drop_reporter.has_unreported(total))
        {
          return;
        }
        const auto report =
          drop_reporter.due(total, std::chrono::steady_clock::now());
        if (!report.has_value())
        {
          return;
        }
        size_t queued_records = 0;
        for (const auto& queue : queues)
        {
          queued_records += queue->size();
        }
        LOG_FAIL_FMT(
          "Fluentd exporter dropped records: endpoint={} tags={} state={} "
          "queued_records={} dropped={} window={:.2f}s",
          ccf::make_net_address(config.host, config.port),
          nlohmann::json(config.tag_prefix_allow_list)
            .dump(-1, ' ', false, nlohmann::json::error_handler_t::replace),
          is_connected ? "connected" : "disconnected",
          queued_records,
          report->dropped,
          std::chrono::duration<double>(report->window).count());
      }

      void disconnect() CCF_REQUIRES(mutex)
      {
        connected = false;
        write_offset = 0;
        if (fd >= 0)
        {
          // Do not retry close, even on EINTR: the descriptor may be reused.
          if (::close(fd) != 0)
          {
            const auto err = errno;
            LOG_FAIL_FMT(
              "Failed to close Fluentd socket {}: {}",
              fd,
              ccf::nonstd::strerror(err));
          }
          fd = -1;
        }
        retry_after =
          std::chrono::steady_clock::now() + std::chrono::milliseconds(100);
      }

      void connect() CCF_REQUIRES(mutex)
      {
        if (connected)
        {
          return;
        }
        if (fd < 0)
        {
          if (std::chrono::steady_clock::now() < retry_after)
          {
            return;
          }
          fd = ::socket(
            address.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
          if (fd < 0)
          {
            disconnect();
            return;
          }
          if (
            ::connect(
              fd, reinterpret_cast<const sockaddr*>(&address), address_size) ==
            0)
          {
            connected = true;
            return;
          }
          if (errno != EINPROGRESS)
          {
            disconnect();
            return;
          }
        }
        pollfd descriptor{fd, POLLOUT, 0};
        const auto rc = ::poll(&descriptor, 1, 0);
        if (rc == 0 || (rc < 0 && errno == EINTR))
        {
          return;
        }
        if (
          rc > 0 && (descriptor.revents & POLLOUT) != 0 &&
          (descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) == 0)
        {
          int error = 0;
          socklen_t size = sizeof(error);
          if (
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0 &&
            error == 0)
          {
            connected = true;
            return;
          }
        }
        disconnect();
      }

      struct SendResult
      {
        bool progress = false;
        bool blocked = false;
      };

      SendResult send_turn() CCF_REQUIRES(mutex)
      {
        SendResult result{.blocked = !connected};
        // Bound syscalls as well as messages so a busy sink cannot monopolise
        // the shared worker, including when writes are short or interrupted.
        for (size_t i = 0; i < TURN_BUDGET && connected && !expired(); ++i)
        {
          if (!pending)
          {
            pending = reader.next();
            if (!pending)
            {
              break;
            }
            pending_send_failures = 0;
            result.progress = true;
          }
          if (write_offset == pending->size())
          {
            pending.reset();
            write_offset = 0;
            pending_send_failures = 0;
            continue;
          }
          const auto sent = ::send(
            fd,
            pending->data() + write_offset,
            pending->size() - write_offset,
            MSG_NOSIGNAL | MSG_DONTWAIT);
          if (sent > 0)
          {
            result.progress = true;
            write_offset += static_cast<size_t>(sent);
            if (write_offset == pending->size())
            {
              pending.reset();
              write_offset = 0;
              pending_send_failures = 0;
            }
            continue;
          }
          if (sent < 0 && errno == EINTR)
          {
            continue;
          }
          if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
          {
            result.blocked = true;
            break;
          }
          // Count only post-connect send failures so collector outages that
          // fail connect() do not consume the record's retry budget.
          ++pending_send_failures;
          if (pending_send_failures >= MAX_PENDING_SEND_FAILURES)
          {
            pending.reset();
            pending_send_failures = 0;
            dropped.fetch_add(1, std::memory_order_relaxed);
          }
          disconnect();
          result.blocked = true;
          break;
        }
        return result;
      }

      bool discard_queued() CCF_REQUIRES(mutex)
      {
        size_t discarded = 0;
        for (const auto& queue : queues)
        {
          const auto count = queue->size();
          for (size_t i = 0; i < count; ++i)
          {
            std::ignore = queue->pop();
          }
          discarded += count;
        }
        dropped.fetch_add(discarded, std::memory_order_relaxed);
        return discarded != 0;
      }

      void finish_if_done() CCF_REQUIRES(mutex)
      {
        if (!stopping.load(std::memory_order_relaxed))
        {
          return;
        }
        size_t remaining = pending ? 1 : 0;
        for (const auto& queue : queues)
        {
          remaining += queue->size();
        }
        if (expired() || remaining == 0)
        {
          dropped.fetch_add(remaining, std::memory_order_relaxed);
          pending.reset();
          pending_send_failures = 0;
          disconnect();
          finished = true;
        }
      }

      bool step() CCF_REQUIRES(mutex)
      {
        if (finished)
        {
          return false;
        }
        bool progress = false;
        if (!expired())
        {
          connect();
          const auto sent = send_turn();
          progress = sent.progress;
          if (
            config.delivery == Endpoint::Delivery::UNBUFFERED_NON_BLOCKING &&
            sent.blocked)
          {
            progress |= discard_queued();
          }
        }
        finish_if_done();
        return progress;
      }

      void stop(std::chrono::steady_clock::time_point shutdown_deadline)
      {
        ccf::ds::MutexGuard lock(mutex);
        if (!stopping.load(std::memory_order_relaxed))
        {
          deadline = shutdown_deadline;
          stopping.store(true, std::memory_order_relaxed);
        }
      }

      // For the thread handling SIGABRT. Takes over from the consumer by
      // acquiring the mutex without releasing it, then passes each queued
      // record to the socket, or to abort_fd once the socket cannot take one
      // whole. Records are leaked rather than freed, as the abort may come
      // from the allocator.
      void dump_on_abort() noexcept CCF_NO_THREAD_SAFETY_ANALYSIS
      {
        // Bounded, as the interrupted thread may itself hold the mutex, or
        // hold a lock its holder needs. This transport is then skipped.
        // pthread_mutex_trylock is defined for a mutex the caller holds, which
        // std::mutex::try_lock is not. POSIX does not make it
        // async-signal-safe: this assumes glibc, where it neither blocks nor
        // allocates.
        for (size_t attempt = 0;
             ::pthread_mutex_trylock(mutex.native_handle()) != 0;
             ++attempt)
        {
          if (attempt == 100)
          {
            return;
          }
          ::poll(nullptr, 0, 1);
        }
        // Each descriptor is abandoned at its first failure, so that neither
        // stream continues after a partial record.
        auto wire_fd = connected ? fd : -1;
        auto file_fd = abort_fd;
        const auto dump = [&](const std::vector<uint8_t>& record, size_t sent) {
          while (wire_fd >= 0 && sent < record.size())
          {
            const auto rc = ::send(
              wire_fd,
              record.data() + sent,
              record.size() - sent,
              MSG_NOSIGNAL | MSG_DONTWAIT);
            if (rc > 0)
            {
              sent += static_cast<size_t>(rc);
            }
            else if (rc == 0 || errno != EINTR)
            {
              wire_fd = -1;
            }
          }
          // The collector discards a partial record once the socket closes,
          // so the file takes the whole record.
          size_t written = 0;
          while (wire_fd < 0 && file_fd >= 0 && written < record.size())
          {
            const auto rc = ::write(
              file_fd, record.data() + written, record.size() - written);
            if (rc > 0)
            {
              written += static_cast<size_t>(rc);
            }
            else if (rc == 0 || errno != EINTR)
            {
              file_fd = -1;
            }
          }
        };
        if (pending)
        {
          dump(*pending, write_offset);
        }
        // Indexed, here and in the handler: debug-mode iterators take a
        // lock that the interrupted thread may hold.
        // NOLINTNEXTLINE(modernize-loop-convert)
        for (size_t q = 0; q < queues.size(); ++q)
        {
          // Producers are still running, so bound this to what is queued now.
          const auto count = queues[q]->size();
          for (size_t i = 0; i < count; ++i)
          {
            dump(*queues[q]->pop().release(), 0);
          }
        }
      }

      ~Transport()
      {
        ccf::ds::MutexGuard lock(mutex);
        disconnect();
        if (abort_fd >= 0)
        {
          std::ignore = ::close(abort_fd);
        }
      }
    };

    // The consumer sleeps like io_uring's SQPOLL thread: when out of work, it
    // sets needs_wakeup on each transport that can drain, rechecks their
    // queues, then sleeps. Producers check needs_wakeup after pushing, so they
    // only pay for a wake-up when the consumer sleeps. Unlike SQPOLL, the
    // consumer sleeps rather than spins through its idle period (LINGER), and
    // its sleep times out to poll stalled transports and report drops.
    struct Worker
    {
      // Longest wait between passes, which bounds how long drop reports can be
      // delayed.
      static constexpr auto MAX_IDLE_WAIT = std::chrono::milliseconds(100);
      // An idle consumer checks once more after this delay before blocking, so
      // records closer together than this never make producers wake it.
      static constexpr auto LINGER = std::chrono::milliseconds(1);
      // Polls wait 2 ms, doubling to at most 2^6 = 64 ms.
      static constexpr size_t MAX_POLL_BACKOFF_SHIFT = 6;

      std::vector<std::unique_ptr<Transport>> transports;
      ccf::ds::Mutex unbound_producer_mutex;
      ccf::ds::Mutex wake_mutex;
      ccf::ds::ConditionVariable wake_condition;
      bool wake_pending CCF_GUARDED_BY(wake_mutex) = false;
      std::thread consumer;

      explicit Worker(std::vector<std::unique_ptr<Transport>> instances) :
        transports(std::move(instances)),
        consumer([this] { run(); })
      {}

      void run()
      {
        size_t idle_passes = 0;
        while (true)
        {
          bool progress = false;
          bool finished = true;
          bool poll = false;
          for (const auto& t : transports)
          {
            bool is_connected = false;
            bool transport_finished = false;
            {
              ccf::ds::MutexGuard lock(t->mutex);
              progress |= t->step();
              transport_finished = t->finished;
              finished &= transport_finished;
              poll |= t->needs_polling();
              is_connected = t->connected;
            }
            try
            {
              // Skip once finished so shutdown does not emit a spurious report
              // after finish_if_done() disconnects and accounts for leftovers.
              if (!transport_finished)
              {
                t->report_drops(is_connected);
              }
            }
            catch (...) // NOLINT(bugprone-empty-catch)
            {
              // A logger that throws must not end the node.
            }
          }
          if (finished)
          {
            break;
          }
          if (progress)
          {
            idle_passes = 0;
            continue;
          }
          ++idle_passes;
          if (idle_passes == 1)
          {
            wait(LINGER, false);
            continue;
          }
          const auto poll_wait = std::chrono::milliseconds(
            int64_t{1} << std::min(idle_passes - 1, MAX_POLL_BACKOFF_SHIFT));
          wait(poll ? poll_wait : MAX_IDLE_WAIT, true);
        }
      }

      // Returns on timeout, on wake(), or, if wake_on_records, when a producer
      // pushes a record that a transport can drain.
      void wait(std::chrono::milliseconds timeout, bool wake_on_records)
      {
        bool queued = false;
        if (wake_on_records)
        {
          for (const auto& t : transports)
          {
            {
              ccf::ds::MutexGuard lock(t->mutex);
              if (!t->can_drain())
              {
                continue;
              }
            }
            t->needs_wakeup.store(true, std::memory_order_relaxed);
            // Pairs with the fence in push_at_slot(): either the producer
            // observes needs_wakeup, or this observes the producer's record.
            std::atomic_thread_fence(std::memory_order_seq_cst);
            if (t->has_queued_records())
            {
              queued = true;
              break;
            }
          }
        }
        {
          ccf::ds::MutexGuard lock(wake_mutex);
          if (!queued)
          {
            wake_condition.wait_for(
              lock, timeout, [this]() CCF_REQUIRES(wake_mutex) {
                return wake_pending;
              });
          }
          wake_pending = false;
        }
        for (const auto& t : transports)
        {
          t->needs_wakeup.store(false, std::memory_order_relaxed);
        }
      }

      void wake()
      {
        {
          ccf::ds::MutexGuard lock(wake_mutex);
          wake_pending = true;
        }
        wake_condition.notify_one();
      }

      void shutdown()
      {
        if (consumer.joinable())
        {
          const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(2);
          for (const auto& t : transports)
          {
            t->stop(deadline);
          }
          wake();
          consumer.join();
          for (const auto& t : transports)
          {
            LOG_INFO_FMT(
              "Fluentd exporter shutdown: {} dropped events",
              t->dropped.load());
          }
        }
      }

      ~Worker()
      {
        shutdown();
        // The handlers installed by configure must not outlive the worker.
        static_cast<void>(std::signal(SIGABRT, SIG_DFL));
        std::set_terminate(nullptr);
      }
    };

    static std::unique_ptr<Worker>& worker()
    {
      static std::unique_ptr<Worker> instance;
      return instance;
    }

    static size_t& bound_slot()
    {
      thread_local size_t slot = std::numeric_limits<size_t>::max();
      return slot;
    }

  public:
    // With abort_directory, a process ending in abort first tries to pass its
    // queued records to the collectors, or to <n>.err.msgpack in that directory
    // for the n-th endpoint, and std::terminate logs its reason before
    // aborting.
    static void configure(
      const std::vector<Endpoint>& endpoints,
      size_t producers = 1,
      const std::optional<std::filesystem::path>& abort_directory =
        std::nullopt)
    {
      if (is_configured())
      {
        throw std::logic_error("Trace exporter already configured");
      }
      std::vector<std::unique_ptr<Transport>> instances;
      instances.reserve(endpoints.size());
      for (const auto& endpoint : endpoints)
      {
        instances.push_back(std::make_unique<Transport>(endpoint, producers));
      }
      if (instances.empty())
      {
        return;
      }
      if (abort_directory)
      {
        size_t index = 0;
        for (const auto& t : instances)
        {
          const auto path =
            *abort_directory / std::format("{}.err.msgpack", ++index);
          t->abort_fd = ::open(
            path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
          if (t->abort_fd < 0)
          {
            const auto err = errno;
            LOG_FAIL_FMT(
              "Cannot open {}: {}", path.string(), ccf::nonstd::strerror(err));
          }
        }
      }
      worker() = std::make_unique<Worker>(std::move(instances));
      if (abort_directory)
      {
        struct sigaction action = {};
        action.sa_handler = [](int signum) {
          const auto& transports = worker()->transports;
          // NOLINTNEXTLINE(modernize-loop-convert)
          for (size_t i = 0; i < transports.size(); ++i)
          {
            transports[i]->dump_on_abort();
          }
          // SA_RESETHAND restored the default action, so this ends the
          // process once the handler returns, as does an abort on another
          // thread before then.
          std::ignore = ::raise(signum);
        };
        action.sa_flags = SA_RESETHAND;
        sigemptyset(&action.sa_mask);
        // A write beyond the file size limit then fails, rather than ending
        // the process before the remaining transports are dumped.
        sigaddset(&action.sa_mask, SIGXFSZ);
        if (::sigaction(SIGABRT, &action, nullptr) != 0)
        {
          LOG_FAIL_FMT("Failed to install SIGABRT handler");
        }
        std::set_terminate([]() {
          // A terminate while reporting this one, such as from another
          // thread, aborts directly.
          std::set_terminate(std::abort);
          std::string reason = "no active exception";
          try
          {
            if (const auto exception = std::current_exception())
            {
              std::rethrow_exception(exception);
            }
          }
          catch (const std::exception& e)
          {
            reason = e.what();
          }
          catch (...)
          {
            reason = "unknown exception";
          }
          const auto message = std::format("Terminating: {}", reason);
          ccf::logger::write_fatal_diagnostic(message);
          LOG_FATAL_FMT("{}", message);
          std::abort();
        });
      }
    }

    static void configure(
      std::optional<Endpoint> endpoint, size_t producers = 1)
    {
      configure(
        endpoint ? std::vector{*endpoint} : std::vector<Endpoint>{}, producers);
    }

    static bool is_configured()
    {
      return worker() != nullptr;
    }

    static bool is_running()
    {
      return is_configured() &&
        !worker()->transports.front()->stopping.load(std::memory_order_relaxed);
    }

    static bool accepts(std::string_view tag)
    {
      if (!is_configured())
      {
        return false;
      }
      for (const auto& t : worker()->transports)
      {
        if (t->accepts(tag))
        {
          return true;
        }
      }
      return false;
    }

    // Startup only: a connection observed here does not guarantee delivery.
    static bool wait_for_connection(std::chrono::milliseconds timeout)
    {
      if (!is_configured())
      {
        return false;
      }
      const auto deadline = std::chrono::steady_clock::now() + timeout;
      while (true)
      {
        bool connected = true;
        for (const auto& t : worker()->transports)
        {
          ccf::ds::MutexGuard lock(t->mutex);
          if (t->stopping.load(std::memory_order_relaxed))
          {
            return false;
          }
          connected &= t->connected;
        }
        if (connected)
        {
          return true;
        }
        if (std::chrono::steady_clock::now() >= deadline)
        {
          return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
      }
    }

    static void bind_producer(size_t slot)
    {
      if (is_configured())
      {
        if (slot >= worker()->transports.front()->queues.size() - 1)
        {
          throw std::out_of_range("Trace producer slot out of range");
        }
        bound_slot() = slot;
      }
    }

  private:
    static void record_drop(std::string_view tag)
    {
      for (const auto& t : worker()->transports)
      {
        if (t->accepts(tag))
        {
          t->dropped.fetch_add(1, std::memory_order_relaxed);
        }
      }
    }

    static void report_allocation_failure()
    {
      // Logging here would allocate, and re-enter this exporter.
      thread_local bool reported = false;
      if (!reported)
      {
        reported = true;
        static_cast<void>(std::fputs(
          "Fluentd exporter is dropping records: allocation failed\n", stderr));
      }
    }

    static bool has_any_space(std::string_view tag, size_t slot)
    {
      for (const auto& t : worker()->transports)
      {
        if (t->accepts(tag) && t->has_space(slot))
        {
          return true;
        }
      }
      return false;
    }

    static bool push_at_slot(
      std::string_view tag,
      std::span<const uint8_t> bytes,
      size_t slot,
      bool& allocation_failed)
    {
      bool enqueued = true;
      for (const auto& t : worker()->transports)
      {
        if (!t->accepts(tag))
        {
          continue;
        }
        bool pushed = false;
        try
        {
          pushed = t->has_space(slot) && t->queues[slot]->push(bytes);
        }
        catch (const std::bad_alloc&)
        {
          allocation_failed = true;
        }
        if (!pushed)
        {
          t->dropped.fetch_add(1, std::memory_order_relaxed);
          enqueued = false;
          continue;
        }
        // Pairs with the fence in Worker::wait().
        std::atomic_thread_fence(std::memory_order_seq_cst);
        if (t->needs_wakeup.load(std::memory_order_relaxed))
        {
          worker()->wake();
        }
      }
      return enqueued;
    }

    template <typename F>
    static bool with_slot(F&& fn)
    {
      if (!is_configured())
      {
        return false;
      }
      const auto slot = bound_slot();
      if (slot == std::numeric_limits<size_t>::max())
      {
        ccf::ds::MutexGuard lock(worker()->unbound_producer_mutex);
        return std::forward<F>(fn)(
          worker()->transports.front()->queues.size() - 1);
      }
      return std::forward<F>(fn)(slot);
    }

  public:
    // Calls serialise(buffer) only if a sink that selects tag has space for
    // a record; otherwise the record is counted as dropped without being
    // built. max_queued_bytes is a hard limit enforced by stopping admission
    // once queued bytes reach the queue's headroom threshold and dropping
    // encoded records larger than max_record_bytes without allocating a queue
    // entry. False may mean partial acceptance: other sinks still receive the
    // record.
    template <typename F>
      requires std::invocable<F, std::vector<uint8_t>&>
    static bool submit(std::string_view tag, F&& serialise)
    {
      if (!is_configured())
      {
        return false;
      }
      if (!accepts(tag))
      {
        return true;
      }
      auto& active = emitting();
      if (active)
      {
        record_drop(tag);
        return false;
      }

      struct Scope
      {
        bool& active;
        std::vector<uint8_t>* buffer = nullptr;

        ~Scope()
        {
          if (buffer && buffer->capacity() > MAX_RETAINED_EVENT_BUFFER_CAPACITY)
          {
            std::vector<uint8_t>().swap(*buffer);
          }
          active = false;
        }
      };

      active = true;
      Scope scope{active};

      if (!with_slot([&](size_t slot) { return has_any_space(tag, slot); }))
      {
        record_drop(tag);
        return false;
      }

      std::vector<uint8_t>* buffer = nullptr;
      try
      {
        buffer = &event_buffer();
        scope.buffer = buffer;
        buffer->clear();
        if (buffer->capacity() < INITIAL_EVENT_BUFFER_CAPACITY)
        {
          buffer->reserve(INITIAL_EVENT_BUFFER_CAPACITY);
        }
        std::forward<F>(serialise)(*buffer);
      }
      catch (const std::bad_alloc&)
      {
        report_allocation_failure();
        record_drop(tag);
        return false;
      }
      bool allocation_failed = false;
      const bool enqueued = with_slot([&](size_t slot) {
        return push_at_slot(tag, *buffer, slot, allocation_failed);
      });
      if (allocation_failed)
      {
        report_allocation_failure();
      }
      return enqueued;
    }

    static bool enqueue(std::string_view tag, std::span<const uint8_t> bytes)
    {
      if (!is_configured())
      {
        return false;
      }
      if (!accepts(tag))
      {
        return true;
      }
      if (emitting())
      {
        record_drop(tag);
        return false;
      }
      bool allocation_failed = false;
      const bool enqueued = with_slot([&](size_t slot) {
        return push_at_slot(tag, bytes, slot, allocation_failed);
      });
      if (allocation_failed)
      {
        report_allocation_failure();
      }
      return enqueued;
    }

    static uint64_t dropped_count()
    {
      if (!is_configured())
      {
        return 0;
      }
      uint64_t total = 0;
      for (const auto& t : worker()->transports)
      {
        total += t->dropped.load();
      }
      return total;
    }

    // Producers must stop enqueueing before shutdown begins.
    static void shutdown()
    {
      if (is_configured())
      {
        worker()->shutdown();
      }
    }

    struct Lifetime
    {
      ~Lifetime()
      {
        shutdown();
      }
    };
  };
}
