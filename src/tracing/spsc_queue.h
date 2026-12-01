// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include <atomic>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace ccf::tracing
{
  // One producer and one consumer. Stop both before destruction.
  // Cache-line padding separates consumer and producer state.
  class SPSCQueue // NOLINT(clang-analyzer-optin.performance.Padding)
  {
    using Record = std::vector<uint8_t>;
    static constexpr size_t CACHE_LINE_SIZE = 64;

    std::vector<std::unique_ptr<Record>> slots;
    // Derived from the hard byte limit as max_bytes - max_record_bytes + 1:
    // a record up to max_record_bytes is admitted only while fewer than
    // byte_threshold bytes are queued, so total queued bytes never exceed
    // max_bytes.
    const uint64_t byte_threshold;
    const uint64_t max_record_bytes;

    // Written by the consumer only. popped_bytes is a monotonic total, so a
    // stale read by the producer only overestimates the queued bytes.
    alignas(CACHE_LINE_SIZE) std::atomic<size_t> head = 0;
    std::atomic<uint64_t> popped_bytes = 0;
    // Separate indices also support non-power-of-two capacities when counters
    // wrap around.
    size_t read_index = 0;

    // Written by the producer only. The producer works from its last view of
    // the consumer's counters, and reads the consumer's cache line again only
    // when that view says the queue is full.
    alignas(CACHE_LINE_SIZE) std::atomic<size_t> tail = 0;
    size_t write_index = 0;
    uint64_t pushed_bytes = 0;
    size_t cached_head = 0;
    uint64_t cached_popped_bytes = 0;

    static_assert(std::atomic<size_t>::is_always_lock_free);
    static_assert(std::atomic<uint64_t>::is_always_lock_free);

    [[nodiscard]] bool is_full(size_t end) const
    {
      // Unsigned differences stay correct when the totals wrap around.
      return end - cached_head >= slots.size() ||
        pushed_bytes - cached_popped_bytes >= byte_threshold;
    }

  public:
    struct Usage
    {
      size_t records = 0;
      uint64_t bytes = 0;
    };

    static constexpr uint64_t UNLIMITED_BYTES =
      std::numeric_limits<uint64_t>::max();

    static constexpr uint64_t byte_threshold_for(
      uint64_t max_bytes, uint64_t max_record_bytes)
    {
      if (max_bytes == UNLIMITED_BYTES)
      {
        return UNLIMITED_BYTES;
      }
      if (max_bytes == 0 || max_record_bytes > (max_bytes - 1) / 2)
      {
        return 0;
      }
      return max_bytes - max_record_bytes + 1;
    }

    // Record count, total queued bytes, and single-record size are all hard
    // limits. To let a producer test for space before sizing a record without
    // exceeding max_bytes, admission stops once queued bytes reach
    // max_bytes - max_record_bytes + 1 (so queued <= max_bytes -
    // max_record_bytes, and adding a record <= max_record_bytes stays <=
    // max_bytes).
    explicit SPSCQueue(
      size_t capacity = 4096,
      uint64_t max_bytes = UNLIMITED_BYTES,
      uint64_t max_record_bytes_ = UNLIMITED_BYTES) :
      byte_threshold(byte_threshold_for(max_bytes, max_record_bytes_)),
      max_record_bytes(max_record_bytes_)
    {
      if (capacity == 0 || max_bytes == 0 || max_record_bytes == 0)
      {
        throw std::invalid_argument(
          "Trace queue capacity must be greater than zero");
      }
      if (
        max_bytes != UNLIMITED_BYTES && max_record_bytes > (max_bytes - 1) / 2)
      {
        throw std::invalid_argument(
          "Trace max_record_bytes must be less than half of max_queued_bytes");
      }
      slots.resize(capacity);
    }

    // Producer-only. Once true, it stays true until this producer pushes: the
    // consumer only frees space.
    [[nodiscard]] bool has_space()
    {
      const auto end = tail.load(std::memory_order_relaxed);
      if (is_full(end))
      {
        // Acquire: the consumer has emptied every slot before this head.
        cached_head = head.load(std::memory_order_acquire);
        cached_popped_bytes = popped_bytes.load(std::memory_order_relaxed);
        return !is_full(end);
      }
      return true;
    }

    // Throws std::bad_alloc, leaving the queue unchanged, if the record
    // cannot be allocated.
    bool push(std::span<const uint8_t> bytes)
    {
      if (bytes.size() > max_record_bytes || !has_space())
      {
        return false;
      }
      slots[write_index] = std::make_unique<Record>(bytes.begin(), bytes.end());
      write_index = (write_index + 1) % slots.size();
      tail.store(
        tail.load(std::memory_order_relaxed) + 1, std::memory_order_release);
      pushed_bytes += bytes.size();
      return true;
    }

    // Consumer-only observation; exact once the producer has stopped.
    // Counts queued records only, not records already popped by the consumer.
    [[nodiscard]] size_t size() const
    {
      return tail.load(std::memory_order_acquire) -
        head.load(std::memory_order_relaxed);
    }

    // Consumer-only snapshot of queued records and their total encoded bytes
    // taken from a single published tail. Counts queued records only, not
    // records already popped by the consumer.
    [[nodiscard]] Usage usage() const
    {
      const auto begin = head.load(std::memory_order_relaxed);
      const auto end = tail.load(std::memory_order_acquire);
      const auto count = end - begin;
      uint64_t bytes = 0;
      const auto capacity = slots.size();
      for (size_t i = 0; i < count; ++i)
      {
        bytes += slots[(read_index + i) % capacity]->size();
      }
      return Usage{.records = count, .bytes = bytes};
    }

    [[nodiscard]] std::unique_ptr<Record> pop()
    {
      const auto begin = head.load(std::memory_order_relaxed);
      if (begin == tail.load(std::memory_order_acquire))
      {
        return nullptr;
      }
      auto record = std::move(slots[read_index]);
      read_index = (read_index + 1) % slots.size();
      // Single writer, so no atomic read-modify-write is needed.
      popped_bytes.store(
        popped_bytes.load(std::memory_order_relaxed) + record->size(),
        std::memory_order_relaxed);
      head.store(begin + 1, std::memory_order_release);
      return record;
    }
  };
}
