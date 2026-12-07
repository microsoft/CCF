// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

#include "tasks/worker.h"

#include <cstdlib>
#include <dlfcn.h>
#include <new>
#include <sstream>
#include <stacktrace>
#include <type_traits>
#include <typeinfo>
#include <utility>

namespace ccf::tasks
{
  // Maximum number of frames to capture at the throw-point
  static constexpr int throw_trace_max_frames = 128;

  struct ThrowTrace
  {
    std::stacktrace frames;
  };

  namespace
  {
    // Initialise the guard before touching the trace's non-trivial TLS object.
    // An allocator may throw while current() is capturing the original throw.
    thread_local bool suppress_throw_capture = false;
    thread_local ThrowTrace current_throw_trace = {};

    struct SuppressThrowCapture
    {
      bool previous = std::exchange(suppress_throw_capture, true);

      ~SuppressThrowCapture()
      {
        suppress_throw_capture = previous;
      }
    };

    static_assert(
      noexcept(std::stacktrace::current(0, throw_trace_max_frames)));
    static_assert(std::is_nothrow_move_assignable_v<ThrowTrace>);

    std::string format_stacktrace(const std::stacktrace& frames)
    {
      std::ostringstream oss;
      size_t i = 0;
      for (const auto& entry : frames)
      {
        oss << "  #" << i++ << ": ";
        try
        {
          const auto description = entry.description();
          const auto filename = entry.source_file();
          const auto line = entry.source_line();
          if (!description.empty() || !filename.empty())
          {
            oss << (description.empty() ? "<unknown>" : description);
            if (!filename.empty())
            {
              oss << " at " << filename << ":" << line;
            }
            oss << "\n";
            continue;
          }
        }
        // NOLINTNEXTLINE(bugprone-empty-catch)
        catch (const std::bad_alloc&)
        {
          // Symbolization is best-effort; retain the captured native handle.
        }
        oss << "<unavailable> (native handle: " << std::hex
            << entry.native_handle() << std::dec << ")\n";
      }
      return oss.str();
    }
  }

  void dump_stacktrace(const std::string& msg)
  {
    // Consume before logging, so a symbolization/logging failure cannot leave
    // a stale trace or replace it with an exception from the diagnostics.
    const SuppressThrowCapture guard;
    auto throw_trace = std::exchange(current_throw_trace, {});
    LOG_FATAL_FMT("{}", msg);

    if (!throw_trace.frames.empty())
    {
      LOG_FATAL_FMT("Stack trace:\n{}", format_stacktrace(throw_trace.frames));
    }
    else
    {
      LOG_FATAL_FMT("No throw-point stack trace available");
    }
  }
}

// Interpose __cxa_throw to capture a backtrace at each throw-point.
// This is called by the C++ runtime whenever `throw` is executed.
extern "C"
{
  using CxaThrowFn = void (*)(void*, std::type_info*, void (*)(void*));

  void __cxa_throw(
    void* thrown_exception, std::type_info* tinfo, void (*dest)(void*))
  {
    // Resolve before capturing: a reentrant throw must be able to forward
    // without entering a partially initialised function-local static.
    static auto real_cxa_throw =
      reinterpret_cast<CxaThrowFn>(dlsym(RTLD_NEXT, "__cxa_throw"));
    if (real_cxa_throw == nullptr)
    {
      ccf::logger::write_fatal_diagnostic(
        "Failed to resolve the C++ exception runtime handler");
      std::abort();
    }

    if (!ccf::tasks::suppress_throw_capture)
    {
      const ccf::tasks::SuppressThrowCapture guard;
      auto& trace = ccf::tasks::current_throw_trace;
      // current() is noexcept and returns an empty trace on allocation failure.
      // Its allocator can still throw internally; the guard lets that exception
      // reach the library's handler without overwriting this throw's trace.
      trace.frames =
        std::stacktrace::current(0, ccf::tasks::throw_trace_max_frames);
    }

    // Forward to the real __cxa_throw
    real_cxa_throw(thrown_exception, tinfo, dest);
    std::unreachable();
  }
}
