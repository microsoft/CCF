# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

include(CheckCXXSourceCompiles)

# Function scope restores the caller's probe settings on return.
function(ccf_detect_stacktrace)
  # A static-library probe would incorrectly accept missing support symbols.
  set(CMAKE_TRY_COMPILE_TARGET_TYPE EXECUTABLE)
  set(required_libraries ${CMAKE_REQUIRED_LIBRARIES})
  set(support_library "")
  set(stacktrace_links FALSE)

  set(
    std_source
    [=[
#include <stacktrace>
#if !defined(__cpp_lib_stacktrace) || __cpp_lib_stacktrace < 202011L
#  error C++23 std::stacktrace is not available
#endif
int main()
{
  const auto trace = std::stacktrace::current(0, 128);
  for (const auto& entry : trace)
  {
    if (!entry.description().empty() || !entry.source_file().empty() ||
        entry.source_line() != 0 || entry.native_handle() != 0)
      return 0;
  }
  return 0;
}
]=]
  )
  foreach(candidate IN ITEMS default stdc++exp stdc++_libbacktrace)
    set(CMAKE_REQUIRED_LIBRARIES ${required_libraries})
    if(NOT candidate STREQUAL "default")
      list(APPEND CMAKE_REQUIRED_LIBRARIES "${candidate}")
    endif()
    # Match ccf_tasks' link order, with loader libraries after the archive.
    list(APPEND CMAKE_REQUIRED_LIBRARIES ${CMAKE_DL_LIBS})
    # Recheck on reconfigure.
    unset(CCF_STACKTRACE_STD_LINKS CACHE)
    check_cxx_source_compiles("${std_source}" CCF_STACKTRACE_STD_LINKS)
    if(CCF_STACKTRACE_STD_LINKS)
      set(stacktrace_links TRUE)
      if(NOT candidate STREQUAL "default")
        set(support_library "${candidate}")
      endif()
      break()
    endif()
  endforeach()
  unset(CCF_STACKTRACE_STD_LINKS CACHE)

  if(NOT stacktrace_links)
    message(
      FATAL_ERROR
      "CCF requires usable C++23 std::stacktrace with the active compiler and standard library. "
      "Executable compile-and-link probes failed with default libraries, stdc++exp, and stdc++_libbacktrace. "
      "Install the matching standard-library development package (libstdc++-devel on Azure Linux). See CMake's configure log."
    )
  endif()

  set(
    CCF_STACKTRACE_SUPPORT_LIBRARY
    "${support_library}"
    CACHE INTERNAL
    "Task stacktrace support link library (empty for default libraries)"
    FORCE
  )
  if(support_library)
    message(STATUS "CCF stacktrace support library: ${support_library}")
  else()
    message(STATUS "CCF stacktrace support library: none (default libraries)")
  endif()
endfunction()

ccf_detect_stacktrace()
