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
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <concepts>
#include <cstdio>
#include <cstring>
#include <format>
#include <limits>
#include <memory>
#include <netdb.h>
#include <optional>
#include <poll.h>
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

      static std::string format_duration(
        std::chrono::steady_clock::duration duration)
      {
        const auto us = std::max<int64_t>(
          0,
          std::chrono::duration_cast<std::chrono::microseconds>(duration)
            .count());
        auto format_scaled =
          [](int64_t value, int64_t scale, int width, const char* unit) {
            const auto whole = value / scale;
            const auto frac = value % scale;
            if (frac == 0)
            {
              return std::format("{}{}", whole, unit);
            }
            auto frac_str = std::format("{:0{}}", frac, width);
            while (!frac_str.empty() && frac_str.back() == '0')
            {
              frac_str.pop_back();
            }
            return std::format("{}.{}{}", whole, frac_str, unit);
          };
        if (us >= 1'000'000)
        {
          return format_scaled(us, 1'000'000, 6, "s");
        }
        if (us >= 1'000)
        {
          return format_scaled(us, 1'000, 3, "ms");
        }
        return std::format("{}us", us);
      }
    };

    static std::string format_tags(const std::vector<std::string>& tags)
    {
      std::string formatted = "[";
      for (size_t i = 0; i < tags.size(); ++i)
      {
        if (i != 0)
        {
          formatted += ',';
        }
        formatted += '"';
        for (const unsigned char ch : tags[i])
        {
          switch (ch)
          {
            case '"':
            {
              formatted += "\\\"";
              break;
            }
            case '\\':
            {
              formatted += "\\\\";
              break;
            }
            case '\b':
            {
              formatted += "\\b";
              break;
            }
            case '\f':
            {
              formatted += "\\f";
              break;
            }
            case '\n':
            {
              formatted += "\\n";
              break;
            }
            case '\r':
            {
              formatted += "\\r";
              break;
            }
            case '\t':
            {
              formatted += "\\t";
              break;
            }
            default:
            {
              if (ch < 0x20 || ch == 0x7f)
              {
                formatted += std::format("\\u{:04x}", ch);
              }
              else
              {
                formatted += static_cast<char>(ch);
              }
              break;
            }
          }
        }
        formatted += '"';
      }
      formatted += ']';
      return formatted;
    }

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
      {
        const std::string_view raw = endpoint.drop_report_interval.str;
        const auto* unit_begin = raw.data() + raw.size();
        while (unit_begin > raw.data() &&
               std::isalpha(static_cast<unsigned char>(*(unit_begin - 1))) != 0)
        {
          --unit_begin;
        }
        std::string_view digits(
          raw.data(), static_cast<size_t>(unit_begin - raw.data()));
        while (!digits.empty() && digits.back() == ' ')
        {
          digits.remove_suffix(1);
        }
        size_t parsed = 0;
        const auto* digits_end = digits.data() + digits.size();
        const auto digits_res =
          std::from_chars(digits.data(), digits_end, parsed);
        if (
          digits.empty() || digits_res.ec != std::errc{} ||
          digits_res.ptr != digits_end)
        {
          throw std::invalid_argument(
            "Fluentd drop_report_interval must be a positive duration");
        }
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

      const std::vector<std::string> tag_prefix_allow_list;
      const std::string name;
      const std::string tags;
      sockaddr_storage address = {};
      socklen_t address_size = 0;
      Endpoint::Delivery delivery;
      std::vector<std::unique_ptr<SPSCQueue>> queues;
      uint64_t total_max_records = 0;
      uint64_t total_max_bytes = 0;
      std::atomic<uint64_t> dropped = 0;
      ccf::ds::Mutex mutex;
      // Producers observe shutdown without taking the transport mutex.
      std::atomic<bool> stopping = false;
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

      static uint64_t saturating_mul(uint64_t a, uint64_t b)
      {
        if (a != 0 && b > std::numeric_limits<uint64_t>::max() / a)
        {
          return std::numeric_limits<uint64_t>::max();
        }
        return a * b;
      }

      Transport(const Endpoint& endpoint, size_t producers) :
        Transport(endpoint, producers, validate(endpoint, producers))
      {}

      Transport(const Endpoint& endpoint, size_t producers, size_t size) :
        tag_prefix_allow_list(endpoint.tag_prefix_allow_list),
        name(ccf::make_net_address(endpoint.host, endpoint.port)),
        tags(format_tags(endpoint.tag_prefix_allow_list)),
        delivery(endpoint.delivery),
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
        total_max_records = saturating_mul(queues.size(), size);
        total_max_bytes = saturating_mul(queues.size(), max_bytes);
      }

      [[nodiscard]] bool accepts(std::string_view tag) const
      {
        return std::any_of(
          tag_prefix_allow_list.begin(),
          tag_prefix_allow_list.end(),
          [tag](const auto& prefix) { return tag.starts_with(prefix); });
      }

      // The next step would send a new record or, when unbuffered, discard
      // it. Must be false whenever queued records would stay queued, or the
      // consumer would spin.
      [[nodiscard]] bool can_drain() const CCF_REQUIRES(mutex)
      {
        return !stopping.load(std::memory_order_relaxed) &&
          ((connected && !pending) ||
           delivery == Endpoint::Delivery::UNBUFFERED_NON_BLOCKING);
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
        uint64_t queued_records = 0;
        uint64_t queued_bytes = 0;
        for (const auto& queue : queues)
        {
          const auto queue_usage = queue->usage();
          queued_records += queue_usage.records;
          queued_bytes += queue_usage.bytes;
        }
        LOG_FAIL_FMT(
          "Fluentd exporter dropped records: endpoint={} tags={} state={} "
          "queued_records={}/{} queued_bytes={}/{} dropped={} window={}",
          name,
          tags,
          is_connected ? "connected" : "disconnected",
          queued_records,
          total_max_records,
          queued_bytes,
          total_max_bytes,
          report->dropped,
          DropReporter::format_duration(report->window));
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
            delivery == Endpoint::Delivery::UNBUFFERED_NON_BLOCKING &&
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

      ~Transport()
      {
        ccf::ds::MutexGuard lock(mutex);
        disconnect();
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
            if (!transport_finished)
            {
              t->report_drops(is_connected);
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
    static void configure(
      const std::vector<Endpoint>& endpoints, size_t producers = 1)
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
      if (!instances.empty())
      {
        worker() = std::make_unique<Worker>(std::move(instances));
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
