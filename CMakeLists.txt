# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
cmake_minimum_required(VERSION 3.21)

set(CCF_DIR ${CMAKE_CURRENT_SOURCE_DIR})
include(${CCF_DIR}/cmake/preproject.cmake)
include(${CCF_DIR}/cmake/version.cmake)

project(
  ${CCF_PROJECT}
  VERSION ${CCF_RELEASE_VERSION}
  DESCRIPTION
    "Build confidential, highly-available distributed systems on top of secure hardware"
  HOMEPAGE_URL "https://github.com/Microsoft/CCF"
  LANGUAGES C CXX
)

message(STATUS "CCF version = ${CCF_VERSION}")
message(STATUS "CCF release version = ${CCF_RELEASE_VERSION}")
message(STATUS "CCF version suffix = ${CCF_VERSION_SUFFIX}")

string(
  REGEX MATCH "^[0-9]+"
  CCF_CXX_COMPILER_MAJOR_VERSION
  "${CMAKE_CXX_COMPILER_VERSION}"
)
if(
  CMAKE_CXX_COMPILER_ID STREQUAL "Clang"
  AND CCF_CXX_COMPILER_MAJOR_VERSION STREQUAL "21"
)
  set(
    CCF_WARNING_ERROR_EXCEPTIONS
    "$<$<COMPILE_LANGUAGE:CXX>:-Wno-error=deprecated-declarations>"
    "$<$<COMPILE_LANGUAGE:CXX>:-Wno-error=#warnings>"
  )
  message(
    STATUS
    "Disabling -Werror for deprecated-declarations and #warnings with Clang ${CMAKE_CXX_COMPILER_VERSION}"
  )
endif()

set(CCF_ENABLE_RELEASE_HARDENING_DEFAULT ON)
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
  set(CCF_ENABLE_RELEASE_HARDENING_DEFAULT OFF)
endif()

option(
  CCF_ENABLE_RELEASE_HARDENING
  "Enable supported compiler and linker hardening options for release configurations"
  ${CCF_ENABLE_RELEASE_HARDENING_DEFAULT}
)

# Enable common release-build hardening where the active toolchain supports it:
# -fstack-protector-strong adds canary checks to functions with vulnerable stack
# objects, -D_FORTIFY_SOURCE=2 enables fortified libc wrappers when optimisation
# is enabled, -fstack-clash-protection probes large stack allocations, and
# -z relro/-z now make dynamic relocation metadata read-only after eager binding.
# See GCC's instrumentation options
# (https://gcc.gnu.org/onlinedocs/gcc/Instrumentation-Options.html), glibc's
# fortification documentation
# (https://sourceware.org/glibc/wiki/Source_Fortification), and GNU ld's options
# (https://sourceware.org/binutils/docs/ld/Options.html).
# This defaults to OFF only for Debug builds, and ON for other CMAKE_BUILD_TYPE
# values unless explicitly overridden.

# Set the default install prefix for CCF. Users may override this value with the
# cmake command. For example:
#
# $ cmake -DCMAKE_INSTALL_PREFIX=/opt/myplace ..
#
if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
  set(
    CMAKE_INSTALL_PREFIX
    "/opt/${CCF_PROJECT}"
    CACHE PATH
    "Default install prefix"
    FORCE
  )
endif()

include(${CCF_DIR}/cmake/stacktrace.cmake)
include(${CCF_DIR}/cmake/cpack_settings.cmake)

message(STATUS "CMAKE_INSTALL_PREFIX is '${CMAKE_INSTALL_PREFIX}'")

install(
  FILES ${CMAKE_CURRENT_SOURCE_DIR}/cmake/preproject.cmake
  DESTINATION cmake
)

include(GNUInstallDirs)

# Use fixed name instead of absolute path for reproducible builds
add_compile_options("-ffile-prefix-map=${CCF_DIR}=CCF")

# In Debug builds preserve frame pointers so that backtrace() can walk the full call stack.
add_compile_options($<$<CONFIG:Debug>:-fno-omit-frame-pointer>)

set(CMAKE_MODULE_PATH "${CCF_DIR}/cmake;${CMAKE_MODULE_PATH}")

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(Threads REQUIRED)

if("$ENV{CI}" STREQUAL "")
  set(PYTHON unbuffer python3)
else()
  set(PYTHON python3)
endif()

option(
  VERBOSE_LOGGING
  "Enable verbose, potentially unsafe logging of enclave code. Affects logging level passed at run-time to end-to-end-tests."
  OFF
)
set(TEST_LOGGING_LEVEL "info")
if(VERBOSE_LOGGING)
  set(TEST_LOGGING_LEVEL "trace")
endif()

option(
  USE_NULL_ENCRYPTOR
  "Turn off encryption of ledger updates - debug only"
  OFF
)
if(USE_NULL_ENCRYPTOR)
  add_compile_definitions(USE_NULL_ENCRYPTOR)
endif()

option(SAN "Enable Address and Undefined Behavior Sanitizers" OFF)
option(BUILD_END_TO_END_TESTS "Build end to end tests" ON)
option(COVERAGE "Enable coverage mapping" OFF)
option(SHUFFLE_SUITE "Shuffle end to end test suite" OFF)
option(LONG_TESTS "Enable long end-to-end tests" OFF)
option(USE_SNMALLOC "Link against snmalloc" ON)
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/snmalloc.cmake)

option(CLANG_TIDY "Run clang-tidy on the codebase" OFF)

option(GLIBCXX_DEBUG "Enable libstdc++ debug mode (_GLIBCXX_DEBUG)." OFF)
if(GLIBCXX_DEBUG)
  add_compile_definitions(_GLIBCXX_DEBUG)
endif()

# Must happen before tools.cmake is included
if(CLANG_TIDY)
  find_program(CLANG_TIDY_EXE NAMES "clang-tidy-18" "clang-tidy" REQUIRED)
  message(STATUS "Using clang-tidy from: ${CLANG_TIDY_EXE}")
endif()

if(SAN OR TSAN)
  find_program(LLVM_SYMBOLIZER NAMES "llvm-symbolizer")
  message(STATUS "Using llvm symbolizer: ${LLVM_SYMBOLIZER}")

  if(USE_SNMALLOC)
    message(FATAL_ERROR "snmalloc cannot be used with SAN or TSAN")
  endif()
endif()

enable_language(ASM)

set(CCF_GENERATED_DIR ${CMAKE_CURRENT_BINARY_DIR}/generated)
include_directories(${CCF_DIR}/include)
include_directories(${CCF_DIR}/src)

set(CCF_3RD_PARTY_EXPORTED_DIR "${CCF_DIR}/3rdparty/exported")
set(CCF_3RD_PARTY_INTERNAL_DIR "${CCF_DIR}/3rdparty/internal")
set(
  TAV_INCLUDE_DIR
  "${CCF_3RD_PARTY_INTERNAL_DIR}/tee-attestation-verification/ffi/include"
)

include_directories(SYSTEM ${CCF_3RD_PARTY_EXPORTED_DIR})
include_directories(SYSTEM ${CCF_3RD_PARTY_INTERNAL_DIR})
include_directories(SYSTEM ${TAV_INCLUDE_DIR})

include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/tools.cmake)

install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/cmake/tools.cmake DESTINATION cmake)

include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/ccf_app.cmake)
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/cmake/ccf_app.cmake DESTINATION cmake)
install(
  DIRECTORY ${CCF_DIR}/src/rust/ccf-app/
  DESTINATION share/ccf/src/rust/ccf-app
  PATTERN target EXCLUDE
)
install(
  FILES ${CCF_DIR}/samples/apps/main.cpp
  DESTINATION share/ccf/rust
  RENAME app_main.cpp
)

add_library(ccf_rust_app_bridge OBJECT ${CCF_DIR}/src/rust/app_bridge.cpp)
set_property(TARGET ccf_rust_app_bridge PROPERTY POSITION_INDEPENDENT_CODE ON)
add_san(ccf_rust_app_bridge)
add_hardening(ccf_rust_app_bridge)
add_tidy(ccf_rust_app_bridge)
add_warning_checks(ccf_rust_app_bridge)
enable_coverage(ccf_rust_app_bridge)
install(
  TARGETS ccf_rust_app_bridge
  EXPORT ccf
  OBJECTS DESTINATION lib/ccf/objects
)

# Copy and install CCF utilities
set(CCF_UTILITIES keygenerator.sh submit_recovery_share.sh)
foreach(UTILITY ${CCF_UTILITIES})
  configure_file(
    ${CCF_DIR}/python/utils/${UTILITY}
    ${CMAKE_CURRENT_BINARY_DIR}
    COPYONLY
  )
  install(PROGRAMS ${CCF_DIR}/python/utils/${UTILITY} DESTINATION bin)
endforeach()

# Copy utilities from tests directory
set(
  CCF_TEST_UTILITIES
  tests.sh
  convert_pico_to_bencher.py
  test_install.sh
  docker_wrap.sh
  config.jinja
  recovery_benchmark.sh
)
foreach(UTILITY ${CCF_TEST_UTILITIES})
  configure_file(
    ${CCF_DIR}/tests/${UTILITY}
    ${CMAKE_CURRENT_BINARY_DIR}
    COPYONLY
  )
endforeach()

# Install additional utilities
install(PROGRAMS ${CCF_DIR}/samples/scripts/snpinfo.sh DESTINATION bin)
install(FILES ${CCF_DIR}/tests/config.jinja DESTINATION bin)

if(SAN)
  install(FILES ${CCF_DIR}/src/san_common.suppressions DESTINATION bin)
endif()

set(
  HTTP_PARSER_SOURCES
  ${CCF_3RD_PARTY_EXPORTED_DIR}/llhttp/api.c
  ${CCF_3RD_PARTY_EXPORTED_DIR}/llhttp/http.c
  ${CCF_3RD_PARTY_EXPORTED_DIR}/llhttp/llhttp.c
)

include(${CCF_DIR}/cmake/ccf_rs.cmake)
include(${CCF_DIR}/cmake/threading.cmake)
include(${CCF_DIR}/cmake/crypto.cmake)
include(${CCF_DIR}/cmake/quickjs.cmake)

# Launcher library
list(APPEND CCF_LAUNCHER_SOURCES ${CCF_DIR}/src/host/run.cpp)

add_ccf_static_library(
  ccf_launcher
  SRCS ${CCF_LAUNCHER_SOURCES}
  LINK_LIBS
    uv
    ${TLS_LIBRARY}
    ${CMAKE_DL_LIBS}
    ${CMAKE_THREAD_LIBS_INIT}
    ccfcrypto
    curl
    http_parser
)

target_include_directories(ccf_launcher PRIVATE ${CCF_GENERATED_DIR})

# HTTP parser
add_library(http_parser "${HTTP_PARSER_SOURCES}")
set_property(TARGET http_parser PROPERTY POSITION_INDEPENDENT_CODE ON)
add_hardening(http_parser)
install(TARGETS http_parser EXPORT ccf DESTINATION lib)

# CCF platform agnostic library
add_ccf_static_library(
  ccf_pal
  SRCS ${CCF_DIR}/src/pal/attestation.cpp
  LINK_LIBS ccfcrypto
)
target_include_directories(
  ccf_pal
  PRIVATE ${CCF_DIR}/3rdparty/internal/tee-attestation-verification/ffi/include
)

# CCF js lib
add_ccf_static_library(
  ccf_js
  SRCS
    ${CCF_DIR}/src/js/global_class_ids.cpp
    ${CCF_DIR}/src/js/core/wrapped_value.cpp
    ${CCF_DIR}/src/js/core/runtime.cpp
    ${CCF_DIR}/src/js/core/context.cpp
    ${CCF_DIR}/src/js/extensions/console.cpp
    ${CCF_DIR}/src/js/extensions/math/random.cpp
    ${CCF_DIR}/src/js/extensions/snp_attestation.cpp
    ${CCF_DIR}/src/js/extensions/ccf/consensus.cpp
    ${CCF_DIR}/src/js/extensions/ccf/converters.cpp
    ${CCF_DIR}/src/js/extensions/ccf/crypto.cpp
    ${CCF_DIR}/src/js/extensions/ccf/gov.cpp
    ${CCF_DIR}/src/js/extensions/ccf/historical.cpp
    ${CCF_DIR}/src/js/extensions/ccf/kv.cpp
    ${CCF_DIR}/src/js/extensions/ccf/rpc.cpp
    ${CCF_DIR}/src/js/extensions/ccf/request.cpp
    ${CCF_DIR}/src/js/registry.cpp
    ${CCF_DIR}/src/node/gov/extensions/gov_effects.cpp
    ${CCF_DIR}/src/node/gov/extensions/network.cpp
    ${CCF_DIR}/src/node/gov/extensions/node.cpp
    ${CCF_DIR}/src/pal/uvm_endorsements.cpp
  LINK_LIBS ccfcrypto quickjs ccf_pal
)

# CCF kv lib
option(CCF_KV_TRACING "Enable test-only KV semantic trace capture" OFF)
option(BUILD_RUST_KV_TESTS "Build the test-only Rust KV adapter" OFF)
option(USE_RUST_KV "Use the Rust KV engine for ccf_kv" OFF)
set(
  CCF_KV_TRACE_CHECKER
  ""
  CACHE FILEPATH
  "Existing Lean KV trace checker executable"
)
set(
  CCF_KV_TRACE_TIMEOUT
  "900"
  CACHE STRING
  "Timeout in seconds for each KV trace capture or replay subprocess"
)
set(
  CCF_KV_FUZZ_SEEDS
  "8"
  CACHE STRING
  "Number of bounded concurrent KV fuzz seeds checked by trace replay"
)
set(CCF_KV_FUZZ_SEED_START "0" CACHE STRING "First concurrent KV fuzz seed")
if(CCF_KV_TRACING)
  # Tracing changes the layout of internal KV types, so every target in the
  # build must agree on it.
  add_compile_definitions(CCF_KV_TRACING)
endif()

if(USE_RUST_KV)
  # Rust KV changes the layout of internal KV types, so every target in the
  # build must agree on it.
  add_compile_definitions(CCF_USE_RUST_KV)
  set(CCF_KV_RUST_CRATE "${CCF_DIR}/src/rust/ccf-kv/cpp-test")
  set(CCF_KV_RUST_CARGO_DIR "${CMAKE_CURRENT_BINARY_DIR}/cargo/ccf-kv-rust")
  set(
    CCF_KV_RUST_CARGO_LIB
    "${CCF_KV_RUST_CARGO_DIR}/release/libccf_kv_cpp_test.a"
  )
  set(
    CCF_KV_RUST_COMBINED_OBJECT
    "${CCF_KV_RUST_CARGO_DIR}/ccf_kv_rust_combined.o"
  )
  set(CCF_KV_RUST_LIBRARY "${CMAKE_CURRENT_BINARY_DIR}/libccf_kv_rust.a")
  add_custom_target(
    cargo-build_ccf_kv_rust
    BYPRODUCTS "${CCF_KV_RUST_LIBRARY}" "${CCF_KV_RUST_COMBINED_OBJECT}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${CCF_KV_RUST_CARGO_DIR}"
    COMMAND
      "${CMAKE_COMMAND}" -E env --unset=CARGO_BUILD_TARGET
      "RUSTFLAGS=-C relocation-model=pic" "${CARGO}" build --locked --offline
      --release --target-dir "${CCF_KV_RUST_CARGO_DIR}"
    COMMAND
      "${CMAKE_CXX_COMPILER}" -r -nostdlib -Wl,--whole-archive
      "${CCF_KV_RUST_CARGO_LIB}" -Wl,--no-whole-archive -o
      "${CCF_KV_RUST_COMBINED_OBJECT}"
    COMMAND
      "${CMAKE_OBJCOPY}" --wildcard "--keep-global-symbol=ccf_rust_kv_*"
      "${CCF_KV_RUST_COMBINED_OBJECT}"
    COMMAND "${CMAKE_COMMAND}" -E rm -f "${CCF_KV_RUST_LIBRARY}"
    COMMAND
      "${CMAKE_AR}" qc "${CCF_KV_RUST_LIBRARY}" "${CCF_KV_RUST_COMBINED_OBJECT}"
    COMMAND "${CMAKE_RANLIB}" "${CCF_KV_RUST_LIBRARY}"
    WORKING_DIRECTORY "${CCF_KV_RUST_CRATE}"
    COMMENT "Building the Rust KV engine library"
    VERBATIM
  )
endif()

add_ccf_static_library(
  ccf_kv
  SRCS
    ${CCF_DIR}/src/kv/tx.cpp
    ${CCF_DIR}/src/kv/untyped_map_handle.cpp
    ${CCF_DIR}/src/kv/untyped_map_diff.cpp
  LINK_LIBS ccf_threading
)
if(CCF_KV_TRACING)
  target_sources(ccf_kv PRIVATE ${CCF_DIR}/src/kv/trace.cpp)
endif()
if(USE_RUST_KV)
  target_sources(ccf_kv PRIVATE ${CCF_DIR}/src/kv/rust_kv_backend.cpp)
  target_link_libraries(
    ccf_kv
    PUBLIC ccfcrypto "${CCF_KV_RUST_LIBRARY}" ${CMAKE_DL_LIBS} m
  )
  add_dependencies(ccf_kv cargo-build_ccf_kv_rust)
endif()

# CCF endpoints lib
add_ccf_static_library(
  ccf_endpoints
  SRCS
    ${CCF_DIR}/src/endpoints/endpoint.cpp
    ${CCF_DIR}/src/endpoints/endpoint_registry.cpp
    ${CCF_DIR}/src/endpoints/base_endpoint_registry.cpp
    ${CCF_DIR}/src/endpoints/common_endpoint_registry.cpp
    ${CCF_DIR}/src/endpoints/user_endpoint_registry.cpp
    ${CCF_DIR}/src/endpoints/json_handler.cpp
    ${CCF_DIR}/src/endpoints/authentication/cose_auth.cpp
    ${CCF_DIR}/src/endpoints/authentication/cert_auth.cpp
    ${CCF_DIR}/src/endpoints/authentication/empty_auth.cpp
    ${CCF_DIR}/src/endpoints/authentication/jwt_auth.cpp
    ${CCF_DIR}/src/endpoints/authentication/all_of_auth.cpp
    ${CCF_DIR}/src/endpoints/endpoint_utils.cpp
    ${CCF_DIR}/src/indexing/strategies/seqnos_by_key_bucketed.cpp
    ${CCF_DIR}/src/indexing/strategies/seqnos_by_key_in_memory.cpp
    ${CCF_DIR}/src/indexing/strategies/visit_each_entry_in_map.cpp
    ${CCF_DIR}/src/node/historical_queries_adapter.cpp
    ${CCF_DIR}/src/node/historical_queries_utils.cpp
    ${CCF_DIR}/src/node/receipt.cpp
    ${CCF_DIR}/src/node/local_sealing.cpp
  LINK_LIBS http_parser ccfcrypto ccf_kv
)

# CCF task system library
add_ccf_static_library(
  ccf_tasks
  SRCS
    ${CCF_DIR}/src/tasks/task_system.cpp
    ${CCF_DIR}/src/tasks/job_board.cpp
    ${CCF_DIR}/src/tasks/ordered_tasks.cpp
    ${CCF_DIR}/src/tasks/fan_in_tasks.cpp
    ${CCF_DIR}/src/tasks/thread_manager.cpp
    ${CCF_DIR}/src/tasks/worker.cpp
  LINK_LIBS ccf_threading
)

target_link_libraries(ccf_tasks PRIVATE ${CCF_STACKTRACE_SUPPORT_LIBRARY})
# Static-library private dependencies remain transitive link requirements.
target_link_libraries(ccf_tasks PRIVATE ${CMAKE_DL_LIBS})

# Common test args for Python scripts starting up CCF networks
set(
  WORKER_THREADS
  1
  CACHE STRING
  "Configured worker_threads value; each CCF node starts one additional worker"
)

set(
  CCF_NETWORK_TEST_DEFAULT_CONSTITUTION
  --constitution
  ${CCF_DIR}/samples/constitutions/default/actions.js
  --constitution
  ${CCF_DIR}/samples/constitutions/default/validate.js
  --constitution
  ${CCF_DIR}/samples/constitutions/default/resolve.js
  --constitution
  ${CCF_DIR}/samples/constitutions/default/apply.js
)
set(
  CCF_NETWORK_TEST_ARGS
  --log-level
  ${TEST_LOGGING_LEVEL}
  --worker-threads
  ${WORKER_THREADS}
)

# SNIPPET_START: JS generic application
add_ccf_app(
  js_generic
  SRCS
    ${CCF_DIR}/src/apps/js_generic/js_generic.cpp
    ${CCF_DIR}/samples/apps/main.cpp
  INSTALL_LIBS ON
)
# SNIPPET_END: JS generic application

install(
  DIRECTORY ${CCF_DIR}/samples/apps/logging/js
  DESTINATION samples/logging
)

include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/common.cmake)

set(
  CMAKE_GENERATED_COMMENT
  "This file was auto-generated by CMake from a corresponding *.in file. DO NOT EDIT"
)

configure_file(
  ${CCF_DIR}/src/common/version.h.in
  ${CCF_DIR}/include/ccf/version.h
  @ONLY
)
install(FILES ${CCF_DIR}/include/ccf/version.h DESTINATION include/ccf)

file(READ ${CCF_DIR}/doc/host_config_schema/host_config.json HOST_CONFIG_SCHEMA)
set_property(
  DIRECTORY
  APPEND
  PROPERTY
    CMAKE_CONFIGURE_DEPENDS ${CCF_DIR}/doc/host_config_schema/host_config.json
)
configure_file(
  ${CCF_DIR}/src/host/config_schema.h.in
  ${CCF_DIR}/src/host/config_schema.h
  @ONLY
)

file(
  READ ${CCF_DIR}/doc/schemas/gov/2023-06-01-preview/gov.json
  GOV_API_SCHEMA_2023_06_01_PREVIEW
)
set_property(
  DIRECTORY
  APPEND
  PROPERTY
    CMAKE_CONFIGURE_DEPENDS
      ${CCF_DIR}/doc/schemas/gov/2023-06-01-preview/gov.json
)
file(
  READ ${CCF_DIR}/doc/schemas/gov/2024-07-01/gov.json
  GOV_API_SCHEMA_2024_07_01
)
set_property(
  DIRECTORY
  APPEND
  PROPERTY
    CMAKE_CONFIGURE_DEPENDS ${CCF_DIR}/doc/schemas/gov/2024-07-01/gov.json
)
configure_file(
  ${CCF_DIR}/src/node/gov/api_schema.h.in
  ${CCF_DIR}/src/node/gov/api_schema.h
  @ONLY
)

option(BUILD_TESTS "Build tests" ON)
option(BUILD_UNIT_TESTS "Build unit tests" ON)
option(CLIENT_PROTOCOLS_TEST "Test client TLS configuration" OFF)

# Build common library for CCF enclaves
set(
  CCF_IMPL_SOURCE
  ${CCF_DIR}/src/node/env.cpp
  ${CCF_DIR}/src/node/quote.cpp
  ${CCF_DIR}/src/pal/uvm_endorsements.cpp
  ${CCF_DIR}/src/node/recovery_decision_protocol.cpp
)

add_ccf_static_library(
  ccf
  SRCS ${CCF_IMPL_SOURCE}
  LINK_LIBS
    http_parser
    ccf_js
    ccf_endpoints
    ccfcrypto
    ccf_kv
    ccf_tasks
    ${CMAKE_THREAD_LIBS_INIT}
    curl
    ccf_pal
)

target_include_directories(
  ccf
  SYSTEM
  PUBLIC
    $<BUILD_INTERFACE:${CCF_GENERATED_DIR}>
    $<INSTALL_INTERFACE:include/>
    $<INSTALL_INTERFACE:include/3rdparty/>
)

add_dependencies(ccf ccf)

install(EXPORT ccf DESTINATION cmake FILE ccf-targets.cmake)

# Install exported 3rd-party library includes
install(
  DIRECTORY 3rdparty/exported/
  DESTINATION include/3rdparty
  FILES_MATCHING
  PATTERN "*.h"
  PATTERN "*.hpp"
  PATTERN "*.inc"
)

install(
  FILES
    ${TAV_INCLUDE_DIR}/tav/byte_buffer.h
    ${TAV_INCLUDE_DIR}/tav/byte_buffer.hpp
    ${TAV_INCLUDE_DIR}/tav/cbor.h
    ${TAV_INCLUDE_DIR}/tav/cbor.hpp
    ${TAV_INCLUDE_DIR}/tav/errors.h
    ${TAV_INCLUDE_DIR}/tav/errors.hpp
    ${TAV_INCLUDE_DIR}/tav/snp.h
    ${TAV_INCLUDE_DIR}/tav/utils.h
  DESTINATION include/3rdparty/tav
)

# Install all public CCF headers
install(DIRECTORY include/ DESTINATION include FILES_MATCHING PATTERN "*.h")

# Install CCF Python infrastructure
install(
  DIRECTORY tests/infra/
  DESTINATION bin/infra
  FILES_MATCHING
  PATTERN "*.py"
  PATTERN "*/__pycache__*" EXCLUDE
)
install(
  FILES ${CCF_DIR}/doc/host_config_schema/host_config.json
  DESTINATION bin/infra
)

install(PROGRAMS tests/sandbox/sandbox.sh DESTINATION bin)
install(PROGRAMS tests/docker_wrap.sh DESTINATION bin)
install(PROGRAMS scripts/ensure-snmalloc.sh DESTINATION bin)
install(PROGRAMS scripts/install_uv.sh DESTINATION bin)
install(FILES samples/constitutions/default/actions.js DESTINATION bin)
install(FILES samples/constitutions/default/validate.js DESTINATION bin)
install(FILES samples/constitutions/sandbox/resolve.js DESTINATION bin)
install(FILES samples/constitutions/default/apply.js DESTINATION bin)
install(FILES tests/start_network.py DESTINATION bin)
install(FILES tests/requirements.txt DESTINATION bin)

# Add sample apps
add_subdirectory(${CCF_DIR}/samples)

# UVM canary executable
add_test_bin(
  verify_uvm_attestation_and_endorsements
  ${CMAKE_CURRENT_SOURCE_DIR}/src/pal/test/verify_uvm_attestation_and_endorsements.cpp
)
target_link_libraries(
  verify_uvm_attestation_and_endorsements
  PRIVATE ccf_pal ccf
)
add_hardening(verify_uvm_attestation_and_endorsements)
install(TARGETS verify_uvm_attestation_and_endorsements DESTINATION bin)

# SNP attestation fetching and verification binary
add_test_bin(
  verify_attestation
  ${CMAKE_CURRENT_SOURCE_DIR}/src/pal/test/verify_attestation.cpp
)
target_link_libraries(
  verify_attestation
  PRIVATE ccf_pal ccf_tasks uv curl http_parser
)
add_hardening(verify_attestation)
install(TARGETS verify_attestation DESTINATION bin)

if(BUILD_TESTS)
  enable_testing()

  # Unit tests
  if(BUILD_UNIT_TESTS)
    add_test(
      NAME ccf_app_rust_test
      COMMAND
        ${CMAKE_COMMAND} -E env --unset=CARGO_BUILD_TARGET "CARGO_NET_RETRY=10"
        "CARGO_HTTP_TIMEOUT=60" "CARGO_BUILD_RUSTC=${RUSTC}" ${CARGO} test
        --manifest-path ${CCF_DIR}/src/rust/ccf-app/Cargo.toml --target-dir
        ${CMAKE_BINARY_DIR}/cargo/ccf-app-test --locked
      WORKING_DIRECTORY ${CCF_DIR}/src/rust/ccf-app
    )
    add_test_target(ccf_app_rust_test)
    add_test_label(ccf_app_rust_test unit)

    add_test(
      NAME verify_uvm_attestation_and_endorsements
      COMMAND
        bash
        ${CMAKE_SOURCE_DIR}/tests/run_verify_uvm_attestation_and_endorsements.sh
        $<TARGET_FILE:verify_uvm_attestation_and_endorsements>
    )
    add_test_label(verify_uvm_attestation_and_endorsements unit)
    add_san_test_properties(verify_uvm_attestation_and_endorsements)

    add_unit_test(
      snp_ioctl_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/pal/test/snp_ioctl_test.cpp
      LABELS snp
    )
    target_link_libraries(snp_ioctl_test PRIVATE ccf_pal)

    add_unit_test(
      snp_attestation_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/pal/test/snp_attestation_validation.cpp
      LABELS snp
    )
    target_link_libraries(snp_attestation_test PRIVATE ccf_pal ccfcrypto)

    add_unit_test(map_test ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/map_test.cpp)

    add_unit_test(
      env_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/env.cpp
      ${CCF_DIR}/src/node/env.cpp
    )

    add_unit_test(
      json_schema
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/json_schema.cpp
    )

    add_unit_test(
      parse_json_safe_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/parse_json_safe.cpp
    )

    add_unit_test(
      public_header_helpers_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/public_header_helpers.cpp
    )
    target_link_libraries(public_header_helpers_test PRIVATE http_parser)

    add_unit_test(
      state_machine_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/state_machine.cpp
    )

    add_unit_test(
      logger_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/logger.cpp
    )

    add_unit_test(
      openapi_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/openapi.cpp
    )
    target_link_libraries(openapi_test PRIVATE http_parser)

    add_unit_test(
      logger_json_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/logger_json_test.cpp
    )

    add_unit_test(
      kv_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/kv/test/kv_test.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/kv/test/kv_contract.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/kv/test/kv_ledger_contract.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/kv/test/kv_contention.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/kv/test/kv_serialisation.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/kv/test/raw_writer.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/kv/test/kv_snapshot.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/kv/test/kv_snapshot_contract.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/kv/test/kv_dynamic_tables.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/kv/test/kv_trace.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/kv/test/kv_fuzzer.cpp
    )
    target_link_libraries(
      kv_test
      PRIVATE ${CMAKE_THREAD_LIBS_INIT} http_parser ccf_kv
    )
    if(BUILD_RUST_KV_TESTS)
      include(${CCF_DIR}/cmake/kv_rust_tests.cmake)
    endif()
    if(CCF_KV_TRACING AND CCF_KV_TRACE_CHECKER)
      add_test(
        NAME kv_trace_validation
        COMMAND
          ${CMAKE_CURRENT_SOURCE_DIR}/tests/kv_trace_validation.py --binary
          $<TARGET_FILE:kv_test> --checker ${CCF_KV_TRACE_CHECKER} --output
          ${CMAKE_CURRENT_BINARY_DIR}/kv-traces --seeds ${CCF_KV_FUZZ_SEEDS}
          --seed-start ${CCF_KV_FUZZ_SEED_START} --timeout
          ${CCF_KV_TRACE_TIMEOUT}
      )
      # The Lean checker is built outside CMake and passed in by path.
      add_test_target(kv_trace_validation kv_test)
      add_test_label(kv_trace_validation kv_trace)
    endif()

    add_unit_test(
      byte_storage_allocation_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/kv/test/byte_storage_allocation.cpp
    )
    target_link_options(
      byte_storage_allocation_test
      PRIVATE -Wl,--wrap=malloc -Wl,--wrap=realloc -Wl,--wrap=calloc
    )

    add_unit_test(
      ds_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/serialized.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/hash.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/byte_vector.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/lru.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/hex.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/contiguous_set.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/unit_strings.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/dl_list.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/nonstd.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/work_beacon.cpp
    )
    target_link_libraries(ds_test PRIVATE ${CMAKE_THREAD_LIBS_INIT})

    add_unit_test(
      task_system_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/tasks/test/basic_tasks.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/tasks/test/ordered_tasks.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/tasks/test/delayed_tasks.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/tasks/test/fan_in_tasks.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/tasks/test/tasks_api.cpp
    )
    target_link_libraries(task_system_test PRIVATE ccf_tasks)

    add_unit_test(
      task_system_demo
      ${CMAKE_CURRENT_SOURCE_DIR}/src/tasks/test/demo/main.cpp
    )
    target_link_libraries(task_system_demo PRIVATE ccf_tasks)

    add_unit_test(
      ledger_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/host/test/ledger.cpp
    )
    target_link_libraries(ledger_test PRIVATE ccf_tasks)

    add_unit_test(
      worker_shutdown_gate_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/ds/test/worker_shutdown_gate_test.cpp
    )

    add_unit_test(
      files_cleanup_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/host/test/files_cleanup_test.cpp
    )

    add_unit_test(
      runtime_control_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/host/test/runtime_control.cpp
    )
    target_link_libraries(runtime_control_test PRIVATE uv)

    add_unit_test(
      openssl_server_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/tls/test/openssl_server_test.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/tls/test/traffic_keys_test.cpp
    )
    target_link_libraries(openssl_server_test PRIVATE ccf_tasks http_parser uv)
    target_link_options(
      openssl_server_test
      PRIVATE
        "LINKER:--wrap=uv_async_send"
        "LINKER:--wrap=uv_poll_start"
        "LINKER:--wrap=uv_getaddrinfo"
        "LINKER:--wrap=uv_freeaddrinfo"
        "LINKER:--wrap=socket"
        "LINKER:--wrap=SSL_do_handshake"
        "LINKER:--wrap=SSL_shutdown"
    )
    add_unit_test(
      node_connections_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/host/test/node_connections.cpp
    )
    target_link_libraries(node_connections_test PRIVATE ccf_tasks uv)

    add_unit_test(
      node_tls_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/node_tls.cpp
    )
    target_link_libraries(node_tls_test PRIVATE ccf_tasks uv)

    add_unit_test(
      tcp_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/host/test/tcp_test.cpp
    )
    target_link_libraries(tcp_test PRIVATE uv)

    add_unit_test(
      cft_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/consensus/aft/test/main.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/consensus/aft/test/view_history.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/consensus/aft/test/committable_suffix.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/consensus/aft/test/view_straddling_rollback.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/consensus/aft/test/view_straddling_history.cpp
    )
    target_link_libraries(cft_test PRIVATE ccfcrypto ccf_kv ccf_tasks)

    add_unit_test(
      tracing_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/tracing/test/fluentd.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/tracing/test/events.cpp
    )
    target_link_options(
      tracing_test
      PRIVATE
        "LINKER:--wrap=send"
        "LINKER:--wrap=connect"
        "LINKER:--wrap=close"
        "LINKER:--wrap=_Znwm"
    )
    set_tests_properties(tracing_test PROPERTIES TIMEOUT 30)

    add_unit_test(
      cft_enclave_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/consensus/aft/test/enclave.cpp
    )
    target_include_directories(cft_enclave_test PRIVATE ${CCFCRYPTO_INC})
    target_link_libraries(cft_enclave_test PRIVATE ccfcrypto)

    add_unit_test(
      crypto_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto/test/crypto.cpp
    )
    target_sources(
      crypto_test
      PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto/test/mldsa.cpp
    )
    target_include_directories(crypto_test PRIVATE ${CCFCRYPTO_INC})
    target_link_libraries(crypto_test PRIVATE ccfcrypto)

    add_unit_test(
      cbor_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto/test/cbor.cpp
    )
    target_include_directories(cbor_test PRIVATE ${CCFCRYPTO_INC})
    target_link_libraries(cbor_test PRIVATE ccfcrypto)

    if(FUZZING)
      add_fuzz_test(
        cbor_fuzz_test
        ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto/test/cbor_fuzz.cpp
      )
      target_link_libraries(cbor_fuzz_test PRIVATE ccfcrypto)
    endif()

    add_unit_test(
      msgpack_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/msgpack/test/msgpack_unit.cpp
    )

    if(FUZZING)
      add_fuzz_test(
        msgpack_fuzz_test
        ${CMAKE_CURRENT_SOURCE_DIR}/src/msgpack/test/msgpack_fuzz.cpp
      )
    endif()

    add_unit_test(
      sharing_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto/test/secret_sharing.cpp
    )
    target_include_directories(sharing_test PRIVATE ${CCFCRYPTO_INC})
    target_link_libraries(sharing_test PRIVATE ccfcrypto)

    add_unit_test(
      key_exchange_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto/test/key_exchange.cpp
    )
    target_link_libraries(key_exchange_test PRIVATE)

    add_unit_test(
      history_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/history.cpp
    )
    target_link_libraries(
      history_test
      PRIVATE ccfcrypto http_parser ccf_kv ccf_tasks
    )

    add_unit_test(
      encryptor_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/encryptor.cpp
    )
    target_link_libraries(encryptor_test PRIVATE ccfcrypto ccf_kv)

    add_unit_test(
      ledger_secrets_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/ledger_secrets.cpp
      DETECT_DEADLOCKS
    )
    target_link_libraries(ledger_secrets_test PRIVATE ccf_kv)

    add_unit_test(
      node_client_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/node_client.cpp
    )

    add_unit_test(
      js_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/js/test/js.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/pal/uvm_endorsements.cpp
    )
    target_link_libraries(
      js_test
      PRIVATE ccf_js ccf_kv ccf_endpoints ccfcrypto http_parser
    )

    add_unit_test(
      js_policy_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/js_policy.cpp
    )
    target_link_libraries(
      js_policy_test
      PRIVATE ccf_js ccf_kv ccf_endpoints ccfcrypto
    )

    add_unit_test(
      endorsements_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/endorsements.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/pal/uvm_endorsements.cpp
    )
    set_property(
      TEST endorsements_test
      APPEND
      PROPERTY
        ENVIRONMENT
          "TEST_ENDORSEMENTS_PATH=${CMAKE_CURRENT_SOURCE_DIR}/tests/uvm_endorsements"
    )

    add_unit_test(
      historical_queries_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/historical_queries.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/receipt.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/receipt.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/local_sealing.cpp
    )
    target_link_libraries(
      historical_queries_test
      PRIVATE http_parser ccf_kv ccf_endpoints ccf_tasks
    )
    add_unit_test(
      open_service_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/open_service.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/local_sealing.cpp
    )
    target_link_libraries(open_service_test PRIVATE ccf_kv)
    add_unit_test(
      recovery_decision_protocol_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/recovery_decision_protocol.cpp
      ${CCF_DIR}/src/node/quote.cpp
      ${CCF_DIR}/src/pal/uvm_endorsements.cpp
      ${CCF_DIR}/src/node/recovery_decision_protocol.cpp
    )
    target_link_libraries(
      recovery_decision_protocol_test
      PRIVATE
        ${CMAKE_THREAD_LIBS_INIT}
        http_parser
        ccf_js
        ccf_endpoints
        ccfcrypto
        ccf_kv
        ccf_pal
        uv
        curl
        ccf_tasks
    )
    set(
      CCF_DISASTER_RECOVERY_TRACE_CHECKER
      ""
      CACHE FILEPATH
      "Existing Lean disaster-recovery-replay trace checker executable"
    )
    if(CCF_DISASTER_RECOVERY_TRACE_CHECKER)
      add_test(
        NAME disaster_recovery_trace_validation
        COMMAND
          ${PYTHON}
          ${CMAKE_CURRENT_SOURCE_DIR}/tests/disaster_recovery_trace_validation.py
          --binary $<TARGET_FILE:recovery_decision_protocol_test> --checker
          ${CCF_DISASTER_RECOVERY_TRACE_CHECKER} --output
          ${CMAKE_CURRENT_BINARY_DIR}/disaster-recovery-traces
      )
      add_test_target(
        disaster_recovery_trace_validation
        recovery_decision_protocol_test
      )
      add_test_label(disaster_recovery_trace_validation disaster_recovery_trace)
    endif()
    add_unit_test(
      network_identity_subsystem_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/network_identity_subsystem.cpp
    )
    target_link_libraries(
      network_identity_subsystem_test
      PRIVATE ccf_kv ccf_endpoints ccf_tasks
    )

    add_unit_test(
      node_inbound_message_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/node_inbound_message.cpp
    )
    target_link_libraries(node_inbound_message_test PRIVATE ccf_tasks)

    add_unit_test(
      indexing_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/indexing/test/indexing.cpp
      ${CMAKE_CURRENT_SOURCE_DIR}/src/indexing/test/lfs.cpp
    )
    target_link_libraries(indexing_test PRIVATE ccf_endpoints ccf_kv ccf_tasks)

    add_unit_test(
      snapshot_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/snapshot.cpp
    )
    target_link_libraries(snapshot_test PRIVATE ccf_kv ccf_tasks)

    add_unit_test(
      snapshotter_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/snapshotter.cpp
    )
    target_link_libraries(
      snapshotter_test
      PRIVATE ccf_kv ccf_endpoints ccf_tasks
    )

    add_unit_test(
      node_info_json_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/node_info_json.cpp
    )

    add_unit_test(
      identity_types_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/identity_types.cpp
    )

    add_unit_test(
      base64_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto/test/base64.cpp
    )
    target_link_libraries(base64_test PRIVATE ${CMAKE_THREAD_LIBS_INIT})

    add_unit_test(
      cose_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto/test/cose.cpp
    )
    target_link_libraries(cose_test PRIVATE ${CMAKE_THREAD_LIBS_INIT} ccfcrypto)

    add_unit_test(pem_test ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto/test/pem.cpp)
    target_link_libraries(pem_test PRIVATE ${CMAKE_THREAD_LIBS_INIT})

    add_test_bin(
      kp_cert_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto/test/kp_cert.cpp
    )
    target_link_libraries(kp_cert_test PRIVATE ${CMAKE_THREAD_LIBS_INIT})

    add_test_bin(pqtest ${CMAKE_CURRENT_SOURCE_DIR}/src/crypto/test/pqtest.cpp)
    target_link_libraries(pqtest PRIVATE ${CMAKE_THREAD_LIBS_INIT})

    add_unit_test(
      channels_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/channels.cpp
    )
    target_link_libraries(channels_test PRIVATE ccf_tasks)

    add_unit_test(
      http_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/http/test/http_test.cpp
    )
    target_link_libraries(http_test PRIVATE http_parser)

    add_unit_test(
      http_etag_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/http/test/http_etag_test.cpp
    )

    add_unit_test(
      frontend_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/rpc/test/frontend_test.cpp
      ${CCF_DIR}/src/node/quote.cpp
      ${CCF_DIR}/src/pal/uvm_endorsements.cpp
      ${CCF_DIR}/src/node/recovery_decision_protocol.cpp
      DETECT_DEADLOCKS
    )
    target_link_libraries(
      frontend_test
      PRIVATE
        ${CMAKE_THREAD_LIBS_INIT}
        http_parser
        ccf_js
        ccf_endpoints
        ccfcrypto
        ccf_kv
        ccf_tasks
        curl
        uv
    )

    add_unit_test(
      endpoint_registry_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/endpoints/test/endpoint_registry.cpp
    )
    target_include_directories(
      endpoint_registry_test
      PRIVATE ${CCF_DIR}/src/endpoints
    )
    target_link_libraries(endpoint_registry_test PRIVATE ccf_endpoints)

    add_unit_test(
      jwt_auth_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/endpoints/test/test_jwt_auth.cpp
    )
    target_link_libraries(jwt_auth_test PRIVATE ccf_endpoints)

    add_unit_test(
      jwt_key_auto_refresh_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/jwt_key_auto_refresh.cpp
    )
    target_link_libraries(
      jwt_key_auto_refresh_test
      PRIVATE http_parser ccf_endpoints ccf_kv ccf_tasks curl uv
    )

    add_unit_test(
      retry_on_compacted_version_conflict_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/retry_on_compacted_version_conflict.cpp
    )
    target_link_libraries(
      retry_on_compacted_version_conflict_test
      PRIVATE ccf_kv
    )

    add_unit_test(
      tx_status_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/rpc/test/tx_status_test.cpp
    )

    add_unit_test(
      node_frontend_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/rpc/test/node_frontend_test.cpp
      ${CCF_DIR}/src/node/quote.cpp
      ${CCF_DIR}/src/pal/uvm_endorsements.cpp
      ${CCF_DIR}/src/node/recovery_decision_protocol.cpp
    )
    target_link_libraries(
      node_frontend_test
      PRIVATE
        ${CMAKE_THREAD_LIBS_INIT}
        http_parser
        ccf_js
        ccf_endpoints
        ccfcrypto
        ccf_kv
        uv
        curl
        ccf_tasks
    )

    add_unit_test(
      internal_tables_access_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/rpc/test/internal_tables_access_test.cpp
      ${CCF_DIR}/src/pal/uvm_endorsements.cpp
    )
    target_link_libraries(internal_tables_access_test PRIVATE ccfcrypto ccf_kv)

    add_unit_test(
      merkle_test
      ${CMAKE_CURRENT_SOURCE_DIR}/src/node/test/merkle_test.cpp
    )

    # Merkle Tree memory test
    add_executable(merkle_mem src/node/test/merkle_mem.cpp)
    add_warning_checks(merkle_mem)
    target_link_libraries(
      merkle_mem
      PRIVATE ${CMAKE_THREAD_LIBS_INIT} ccfcrypto
    )

    # Consensus driver and scenario test. The scenarios are Lean programs,
    # which lake compiles to a static library defining main. The driver binds
    # the commands they call, so it can only be built with Lean installed.
    set(CFT_SCENARIOS_DIR ${CMAKE_SOURCE_DIR}/tests/cft_scenarios)
    find_program(LAKE lake HINTS $ENV{HOME}/.elan/bin)
    if(LAKE)
      execute_process(
        COMMAND ${LAKE} env printenv LEAN_SYSROOT
        WORKING_DIRECTORY ${CFT_SCENARIOS_DIR}
        OUTPUT_VARIABLE LEAN_SYSROOT
        OUTPUT_STRIP_TRAILING_WHITESPACE
        COMMAND_ERROR_IS_FATAL ANY
      )
      set_property(
        DIRECTORY
        APPEND
        PROPERTY CMAKE_CONFIGURE_DEPENDS ${CMAKE_SOURCE_DIR}/lean/lean-toolchain
      )

      # lake tracks the scenario sources itself, so always run it
      set(
        CFT_SCENARIOS_LIBRARY
        ${CFT_SCENARIOS_DIR}/.lake/build/lib/libcft_Scenarios.a
      )
      add_custom_target(
        cft_scenarios
        COMMAND ${LAKE} build Scenarios:static
        WORKING_DIRECTORY ${CFT_SCENARIOS_DIR}
        BYPRODUCTS ${CFT_SCENARIOS_LIBRARY}
        COMMENT "Building consensus scenarios"
        VERBATIM
      )

      add_executable(
        cft_driver
        ${CMAKE_CURRENT_SOURCE_DIR}/src/consensus/aft/test/driver.cpp
      )
      add_dependencies(cft_driver cft_scenarios)
      add_san(cft_driver)
      add_warning_checks(cft_driver)
      enable_coverage(cft_driver)
      # The Lean runtime exports its own unwinder. Unless libgcc_s precedes
      # it, the C++ exceptions thrown by the driver terminate the process.
      target_link_libraries(
        cft_driver
        PRIVATE
          ${CFT_SCENARIOS_LIBRARY}
          ccfcrypto
          ccf_tasks
          gcc_s
          ${LEAN_SYSROOT}/lib/lean/libleanshared.so
      )
      target_include_directories(cft_driver PRIVATE src/consensus/aft)
      target_include_directories(
        cft_driver
        SYSTEM
        PRIVATE ${LEAN_SYSROOT}/include
      )
    else()
      message(
        WARNING
        "lake not found: cft_driver will not be built, and cft_scenario_test is disabled. Install Lean (https://lean-lang.org/install/) to enable them."
      )
    endif()

    add_test(
      NAME cft_scenario_test
      COMMAND
        ${PYTHON} ${CMAKE_SOURCE_DIR}/tests/cft_scenarios_runner.py ./cft_driver
        ${CFT_SCENARIOS_DIR}/Scenarios/
    )
    if(LAKE)
      add_test_target(cft_scenario_test cft_driver)
    else()
      add_test_target(cft_scenario_test)
      set_tests_properties(cft_scenario_test PROPERTIES DISABLED TRUE)
    endif()
    add_test_label(cft_scenario_test cft_scenario bucket_c)

    if(COVERAGE)
      # The scenario runner spawns cft_driver once per scenario file; give
      # each process a uniquely-named .profraw (by PID) in the build directory
      # so scripts/coverage.sh discovers them and the scenarios contribute to
      # the aggregated coverage report.
      set_property(
        TEST cft_scenario_test
        APPEND
        PROPERTY ENVIRONMENT "LLVM_PROFILE_FILE=cft_scenario-%p.profraw"
      )
    endif()

    # Consensus model driver: the consensus scenarios, with their commands bound
    # to the Lean model of the protocol, and so without the implementation.
    # Opt-in, because lake then builds the model, and fetches the formatter
    # which the package of the model requires.
    option(
      CFT_MODEL_DRIVER
      "Build cft_model_driver, which runs consensus scenarios on the Lean model"
      OFF
    )
    if(CFT_MODEL_DRIVER)
      if(NOT LAKE)
        message(
          FATAL_ERROR
          "CFT_MODEL_DRIVER needs lake. Install Lean (https://lean-lang.org/install/)."
        )
      endif()

      set(CFT_MODEL_DIR ${CMAKE_SOURCE_DIR}/tests/cft_model)
      set(
        CFT_MODEL_LIBRARIES
        ${CFT_MODEL_DIR}/.lake/build/lib/libcft__model_ModelDriver.a
        ${CMAKE_SOURCE_DIR}/lean/consensus/.lake/build/lib/libconsensus_Consensus.a
        ${CMAKE_SOURCE_DIR}/lean/common/.lake/build/lib/libccf__common_CCF.a
      )
      add_custom_target(
        cft_model
        COMMAND
          ${LAKE} build ModelDriver:static @consensus/Consensus:static
          @ccf_common/CCF:static
        WORKING_DIRECTORY ${CFT_MODEL_DIR}
        BYPRODUCTS ${CFT_MODEL_LIBRARIES}
        COMMENT "Building consensus model driver"
        VERBATIM
      )
      # lake builds the scenarios for this package too, so never at once
      add_dependencies(cft_model cft_scenarios)

      add_executable(cft_model_driver ${CFT_MODEL_DIR}/shim.c)
      add_dependencies(cft_model_driver cft_model)
      # The model driver library comes first, so that its main is linked, and
      # not that of the scenario library.
      target_link_libraries(
        cft_model_driver
        PRIVATE
          ${CFT_MODEL_LIBRARIES}
          ${CFT_SCENARIOS_LIBRARY}
          ${LEAN_SYSROOT}/lib/lean/libleanshared.so
      )
      target_include_directories(
        cft_model_driver
        SYSTEM
        PRIVATE ${LEAN_SYSROOT}/include
      )

      # Writes the trace of each scenario to consensus/model/
      add_test(
        NAME cft_model_test
        COMMAND cft_model_driver --all consensus/model
      )
      add_test_target(cft_model_test cft_model_driver)
    endif()

    add_test(
      NAME csr_test
      COMMAND ${PYTHON} ${CMAKE_SOURCE_DIR}/tests/certs.py ./kp_cert_test
    )
    add_test_target(csr_test kp_cert_test)
    add_test_label(csr_test unit)

    add_test(
      NAME pq_tls_test
      COMMAND ${PYTHON} ${CMAKE_SOURCE_DIR}/tests/pqtest.py ./pqtest
    )
    add_test_target(pq_tls_test pqtest)
    add_test_label(pq_tls_test unit)

    add_test(
      NAME versionifier_test
      COMMAND ${PYTHON} ${CMAKE_SOURCE_DIR}/python/src/ccf/_versionifier.py
    )
    add_test_target(versionifier_test)
    add_test_label(versionifier_test bucket_c)

    add_test(
      NAME github_version_lts_test
      COMMAND ${PYTHON} ${CMAKE_SOURCE_DIR}/tests/infra/github.py
    )
    add_test_target(github_version_lts_test)
    add_test_label(github_version_lts_test bucket_c)

    add_test(
      NAME lts_compatibility_report_test
      COMMAND
        ${PYTHON} ${CMAKE_SOURCE_DIR}/tests/lts_compatibility_report_test.py
    )
    add_test_target(lts_compatibility_report_test)
    add_test_label(lts_compatibility_report_test unit)
  endif()

  if(NOT TSAN)
    # Picobench benchmarks
    add_picobench(map_bench SRCS src/ds/test/map_bench.cpp)
    add_picobench(logger_bench SRCS src/ds/test/logger_bench.cpp)
    add_picobench(json_bench SRCS src/ds/test/json_bench.cpp)
    add_picobench(msgpack_bench SRCS src/msgpack/test/msgpack_bench.cpp)
    add_picobench(ledger_bench SRCS src/host/test/ledger_bench.cpp)
    add_picobench(crypto_bench SRCS src/crypto/test/bench.cpp LINK_LIBS)
    add_picobench(cose_bench SRCS src/crypto/test/cose_bench.cpp LINK_LIBS)
    add_picobench(
      history_bench
      SRCS src/node/test/history_bench.cpp
      LINK_LIBS ccf_kv ccf_tasks
    )

    add_picobench(kv_bench SRCS src/kv/test/kv_bench.cpp LINK_LIBS ccf_kv)
    add_picobench(merkle_bench SRCS src/node/test/merkle_bench.cpp)
    add_picobench(hash_bench SRCS src/ds/test/hash_bench.cpp)
    add_picobench(
      http_bench
      SRCS src/http/test/http_bench.cpp
      LINK_LIBS http_parser
    )
    add_picobench(
      js_interpreter_bench
      SRCS src/js/test/interpreter_bench.cpp
      LINK_LIBS ccf_js ccf_kv ccf_endpoints http_parser
    )

    add_picobench(
      task_bench
      SRCS
        ${CMAKE_CURRENT_SOURCE_DIR}/src/tasks/test/bench/merge_bench.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/src/tasks/test/bench/sleep_bench.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/src/tasks/test/bench/contention_bench.cpp
      LINK_LIBS ccf_tasks
    )
  endif()

  if(LONG_TESTS)
    set(ADDITIONAL_RECOVERY_ARGS --with-election --with-unsigned-suffix)
    if(NOT TSAN)
      set(ADDITIONAL_RECOVERY_ARGS ${ADDITIONAL_RECOVERY_ARGS} --with-load)
    endif()
  endif()

  add_e2e_test(
    NAME n2n_tls_test
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/n2n_tls.py
    BUCKET bucket_a
    BUILD_DEPENDS logging
  )

  add_e2e_test(
    NAME n2n_transport_bridge_test
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/n2n_transport_bridge.py
    BUCKET bucket_a
    BUILD_DEPENDS logging
  )

  add_e2e_test(
    NAME recovery_test
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/recovery.py
    BUCKET bucket_b
    BUILD_DEPENDS
      logging
      logging_cose_only
      logging_cose_only_allow_join_dual
      js_generic
    ADDITIONAL_ARGS
      ${ADDITIONAL_RECOVERY_ARGS}
      --constitution
      ${CMAKE_SOURCE_DIR}/samples/constitutions/virtual/virtual_attestation_actions.js
  )

  add_e2e_test(
    NAME recovery_stale_snapshot_join_test
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/identity_recovery_snapshot.py
    BUCKET bucket_b
    BUILD_DEPENDS logging
    ADDITIONAL_ARGS --regex ^recovery_stale_snapshot_join$
  )

  add_e2e_test(
    NAME recovery_intermediate_snapshot_join_test
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/identity_recovery_snapshot.py
    BUCKET bucket_b
    BUILD_DEPENDS logging
    ADDITIONAL_ARGS --regex ^recovery_intermediate_snapshot_join$
  )

  add_e2e_test(
    NAME recovery_snapshot_endorsements_test
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/recovery_snapshot_endorsements.py
    BUCKET bucket_b
    BUILD_DEPENDS logging
  )

  add_e2e_test(
    NAME recovery_test_suite
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/e2e_suite.py
    LABEL suite
    BUILD_DEPENDS logging
    ADDITIONAL_ARGS
      --test-duration
      300
      --test-suite
      rekey_recovery
      --test-suite
      membership_recovery
      --jinja-templates-path
      ${CMAKE_SOURCE_DIR}/samples/templates
  )

  add_e2e_test(
    NAME reconfiguration_test_suite
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/e2e_suite.py
    LABEL suite
    BUILD_DEPENDS logging
    ADDITIONAL_ARGS
      --test-duration
      300
      --test-suite
      reconfiguration
      --jinja-templates-path
      ${CMAKE_SOURCE_DIR}/samples/templates
  )

  if(LONG_TESTS)
    add_e2e_test(
      NAME regression_test_suite
      PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/e2e_suite.py
      LABEL suite
      BUILD_DEPENDS logging
      ADDITIONAL_ARGS --test-duration 300 --test-suite regression_5236
    )
  endif()

  add_e2e_test(
    NAME full_test_suite
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/e2e_suite.py
    LABEL suite
    BUILD_DEPENDS logging js_generic
    ADDITIONAL_ARGS
      --ledger-recovery-timeout
      20
      --test-duration
      300
      --test-suite
      all
      --jinja-templates-path
      ${CMAKE_SOURCE_DIR}/samples/templates
  )

  add_e2e_test(
    NAME js_batched_stress_test
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/e2e_batched.py
    BUCKET bucket_c
    BUILD_DEPENDS js_generic
    ADDITIONAL_ARGS
      --js-app-bundle
      ${CMAKE_SOURCE_DIR}/src/apps/batched
      --election-timeout-ms
      10000 # Larger election timeout as recording large JS applications may
    # trigger leadership changes
  )

  add_e2e_test(
    NAME modules_test
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/js-modules/modules.py
    BUCKET bucket_c
    BUILD_DEPENDS js_generic
    ADDITIONAL_ARGS
      --package
      js_generic
      --election-timeout-ms
      10000 # Larger election
    # timeout as recording # large JS applications may trigger leadership
    # changes
  )

  add_e2e_test(
    NAME auth
    PYTHON_SCRIPT
      ${CMAKE_SOURCE_DIR}/tests/js-custom-authorization/custom_authorization.py
    BUCKET bucket_c
    BUILD_DEPENDS js_generic
    ADDITIONAL_ARGS
      --package
      js_generic
      --js-app-bundle
      ${CMAKE_SOURCE_DIR}/tests
  )

  set(
    CONSTITUTION_ARGS
    --constitution
    ${CCF_DIR}/samples/constitutions/default/actions.js
    --constitution
    ${CCF_DIR}/samples/constitutions/test/test_actions.js
    --constitution
    ${CCF_DIR}/samples/constitutions/default/validate.js
    --constitution
    ${CCF_DIR}/samples/constitutions/test/resolve.js
    --constitution
    ${CCF_DIR}/samples/constitutions/default/apply.js
  )

  add_e2e_test(
    NAME governance_test
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/governance.py
    CONSTITUTION ${CONSTITUTION_ARGS}
    BUCKET bucket_c
    BUILD_DEPENDS logging js_generic
    DETECT_DEADLOCKS
    ADDITIONAL_ARGS
      --initial-operator-count
      1
      --jinja-templates-path
      ${CMAKE_SOURCE_DIR}/samples/templates
  )

  add_e2e_test(
    NAME code_update_test
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/code_update.py
    BUCKET bucket_c
    BUILD_DEPENDS logging js_generic
    ADDITIONAL_ARGS
      --js-app-bundle
      ${CMAKE_SOURCE_DIR}/samples/apps/logging/js
      --constitution
      ${CMAKE_SOURCE_DIR}/samples/constitutions/virtual/virtual_attestation_actions.js
  )

  if(CLIENT_PROTOCOLS_TEST)
    add_custom_command(
      OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/testssl/testssl.sh
      COMMAND
        rm -rf ${CMAKE_CURRENT_BINARY_DIR}/testssl && git clone --depth 1
        --branch v3.2.5 --single-branch -c advice.detachedHead=false
        https://github.com/testssl/testssl.sh
        ${CMAKE_CURRENT_BINARY_DIR}/testssl
    )
    add_custom_target(
      testssl
      ALL
      DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/testssl/testssl.sh
    )
  endif()

  add_e2e_test(
    NAME e2e_logging
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/e2e_logging.py
    BUCKET bucket_c
    BUILD_DEPENDS logging logging_cose_only programmability js_generic
    DETECT_DEADLOCKS
    TSAN_SUPPRESSIONS ${CCF_DIR}/tsan_e2e_logging_suppressions
    ADDITIONAL_ARGS --js-app-bundle ${CMAKE_SOURCE_DIR}/samples/apps/logging/js
  )

  add_e2e_test(
    NAME sandbox_test
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/start_network.py
    BUCKET bucket_c
    BUILD_DEPENDS js_generic
    ADDITIONAL_ARGS
      --use-defaults-from-host-config
      --package
      js_generic
      --js-app-bundle
      ${CMAKE_SOURCE_DIR}/samples/apps/logging/js
      --node
      local://127.0.0.1:0
      --auto-shutdown
  )

  find_program(FLUENTD_EXECUTABLE fluentd)
  set(FLUENTD_TEST_ARGS)
  if(FLUENTD_EXECUTABLE)
    list(APPEND FLUENTD_TEST_ARGS --fluentd ${FLUENTD_EXECUTABLE})
  endif()
  add_e2e_test(
    NAME cft_trace_e2e
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/cft_trace_e2e.py
    BUCKET bucket_c
    BUILD_DEPENDS logging
    # Tests exact sink configurations, including none
    NO_TRACE_CAPTURE
    ADDITIONAL_ARGS --package samples/apps/logging/logging ${FLUENTD_TEST_ARGS}
  )

  add_e2e_test(
    NAME e2e_forwarding_smoke
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/forwarding.py
    BUCKET bucket_c
    BUILD_DEPENDS logging
    ADDITIONAL_ARGS --package samples/apps/logging/logging
  )

  add_e2e_test(
    NAME e2e_basic_rust
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/basic_rust.py
    BUCKET bucket_c
    BUILD_DEPENDS basic_rust
    ADDITIONAL_ARGS --package samples/apps/basic_rust/basic_rust
  )

  set(
    RBAC_CONSTITUTION_ARGS
    --constitution
    ${CCF_DIR}/samples/constitutions/default/actions.js
    --constitution
    ${CCF_DIR}/samples/constitutions/roles/set_role_definition.js
    --constitution
    ${CCF_DIR}/samples/constitutions/default/validate.js
    --constitution
    ${CCF_DIR}/samples/constitutions/default/resolve.js
    --constitution
    ${CCF_DIR}/samples/constitutions/default/apply.js
  )

  add_e2e_test(
    NAME programmability_and_jwt
    CONSTITUTION ${RBAC_CONSTITUTION_ARGS}
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/programmability.py
    LABEL snp
    BUCKET bucket_c
    BUILD_DEPENDS programmability logging js_generic
  )

  # This test uses large requests (so too slow for SAN)
  if(NOT SAN)
    add_e2e_test(
      NAME e2e_limits
      PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/limits.py
      BUCKET bucket_c
      BUILD_DEPENDS logging
    )
  endif()

  add_e2e_test(
    NAME e2e_redirects
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/redirects.py
    BUCKET bucket_c
    BUILD_DEPENDS logging js_generic
    ADDITIONAL_ARGS --js-app-bundle ${CMAKE_SOURCE_DIR}/samples/apps/logging/js
  )

  add_e2e_test(
    NAME partitions_consistency_tests
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/partitions_test.py
    LABEL partitions
    BUILD_DEPENDS logging
    DETECT_DEADLOCKS
    CONFIGURATIONS partitions
    ADDITIONAL_ARGS --group-subset consistency-traced --node-to-node-tls
  )

  add_e2e_test(
    NAME partitions_ledger_tests
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/partitions_test.py
    LABEL partitions
    BUILD_DEPENDS logging
    DETECT_DEADLOCKS
    CONFIGURATIONS partitions
    ADDITIONAL_ARGS --group-subset untraced --node-to-node-tls
  )

  add_e2e_test(
    NAME tls_stress_test
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/connections.py
    BUCKET bucket_c
    BUILD_DEPENDS logging
  )

  add_e2e_test(
    NAME tls_groups_test
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/tls_groups.py
    BUCKET bucket_a
    BUILD_DEPENDS logging
  )

  if(CLIENT_PROTOCOLS_TEST)
    add_e2e_test(
      NAME client_protocols
      PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/client_protocols.py
      LABEL protocolstest
      BUCKET bucket_c
      BUILD_DEPENDS logging testssl
    )
  endif()

  add_ccf_app(
    js_nobuiltins
    SRCS
      ${CCF_DIR}/src/js/test/registry_app.cpp
      ${CCF_DIR}/samples/apps/main.cpp
  )

  add_e2e_test(
    NAME schema_test
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/schema.py
    BUCKET bucket_b
    BUILD_DEPENDS
      logging
      logging_cose_only
      logging_cose_only_allow_join_dual
      nobuiltins
      js_nobuiltins
    ADDITIONAL_ARGS
      --constitution
      ${CMAKE_SOURCE_DIR}/samples/constitutions/virtual/virtual_attestation_actions.js
      --schema-dir
      ${CMAKE_SOURCE_DIR}/doc/schemas
      --ledger-tutorial
      ${CMAKE_SOURCE_DIR}/python/ledger_tutorial.py
      --config-samples-dir
      ${CMAKE_SOURCE_DIR}/samples/config
      --historical-testdata
      ${CMAKE_SOURCE_DIR}/tests/testdata
  )
  set_tests_properties(schema_test PROPERTIES TIMEOUT 900)

  add_e2e_test(
    NAME snp_platform_tests
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/amd_snp.py
    LABEL snp
    BUILD_DEPENDS logging
    CONFIGURATIONS snp
    ADDITIONAL_ARGS --regex ^platform$
  )

  add_e2e_test(
    NAME snp_recovery_decision_protocol_tests
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/amd_snp.py
    LABEL snp
    BUILD_DEPENDS logging
    CONFIGURATIONS snp
    ADDITIONAL_ARGS --regex ^recovery_decision_protocol$
  )

  list(APPEND LTS_TEST_ARGS --ccf-version ${CCF_VERSION})

  if(NOT SAN)
    add_e2e_test(
      NAME lts_compatibility
      PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/lts_compatibility.py
      LABEL e2e
      BUCKET bucket_a
      BUILD_DEPENDS js_generic
      # Released nodes do not support the trace capture sink
      NO_TRACE_CAPTURE
      ADDITIONAL_ARGS
        ${LTS_TEST_ARGS}
        --node-to-node-tls
        --constitution
        ${CMAKE_SOURCE_DIR}/samples/constitutions/virtual/virtual_attestation_actions.js
    )
    set_property(
      TEST lts_compatibility
      APPEND
      PROPERTY ENVIRONMENT "LTS_COMPAT_GOV_CLIENT=1"
    )
    add_test_label(lts_compatibility lts_compatibility)
  endif()

  if(LONG_TESTS)
    set(ROTATION_TEST_ARGS --rotation-retirements 10)
  endif()

  set(RECONFIG_TEST_ARGS --ccf-version ${CCF_VERSION})
  add_e2e_test(
    NAME nodes_test
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/nodes.py
    BUCKET bucket_b
    BUILD_DEPENDS logging
    ADDITIONAL_ARGS ${RECONFIG_TEST_ARGS} ${ROTATION_TEST_ARGS}
  )

  # Certificate-authenticated blocking logging workload, driven by locust so
  # that the number of concurrent clients can be varied.
  add_e2e_test(
    NAME logging_cert_blocking_locust
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/logging_cert_locust.py
    LABEL perf
    CONFIGURATIONS perf
    BUILD_DEPENDS logging
    ADDITIONAL_ARGS
      --package
      "samples/apps/logging/logging"
      --perf-label
      "Logging Certificate Blocking"
      --snapshot-tx-interval
      10000
      --users
      640
      --spawn-rate
      640
      --locust-processes
      10
      --measure-time-s
      20
      --sig-ms-intervals
      20
  )

  # JavaScript write workload driven by locust so that the number of
  # concurrent clients can be varied.
  add_e2e_test(
    NAME basic_js_locust
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/basicperf_locust.py
    LABEL perf
    CONFIGURATIONS perf
    BUILD_DEPENDS js_generic
    ADDITIONAL_ARGS
      --js-app-bundle
      ${CMAKE_SOURCE_DIR}/samples/apps/basic/js
      --perf-label
      "Basic JS"
      --endpoint
      "/records/{key}"
      --snapshot-tx-interval
      10000
      --users
      320
      --spawn-rate
      320
      --locust-processes
      10
      --measure-time-s
      20
      --sig-ms-intervals
      100
  )

  # Blocking commit benchmark driven by locust. Its concurrent connections
  # exercise every configured worker thread, so this also covers the
  # multi-threaded basic workload.
  add_e2e_test(
    NAME basic_blocking_locust
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/basicperf_locust.py
    LABEL perf
    CONFIGURATIONS perf
    BUILD_DEPENDS basic
    ADDITIONAL_ARGS
      --package
      "samples/apps/basic/basic"
      --perf-label
      "Basic Blocking"
      # Keep snapshot disk activity out of the measurement.
      --snapshot-tx-interval
      10000
      --users
      320
      --spawn-rate
      320
      --locust-processes
      10
      --measure-time-s
      20
      # Blocking writes return on commit, and commit cannot outpace the
      # signature interval, so this sweeps from latency-bound to capacity-bound.
      --sig-ms-intervals
      2
      20
      100
  )

  add_e2e_test(
    NAME fluentd
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/basicperf_locust.py
    LABEL perf
    CONFIGURATIONS perf
    BUILD_DEPENDS basic
    ADDITIONAL_ARGS
      --package
      "samples/apps/basic/basic"
      --perf-label
      "FluentD"
      --snapshot-tx-interval
      10000
      --users
      320
      --spawn-rate
      320
      --locust-processes
      10
      --measure-time-s
      20
      --sig-ms-intervals
      20
  )
  if(BUILD_END_TO_END_TESTS)
    set_property(
      TEST fluentd
      APPEND
      PROPERTY ENVIRONMENT "CCF_BENCHMARK_FLUENTD=1"
    )
  endif()

  # JWT-authenticated blocking logging workload, driven by locust so that the
  # number of concurrent clients can be varied.
  add_e2e_test(
    NAME logging_jwt_blocking_locust
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/logging_jwt_locust.py
    LABEL perf
    CONFIGURATIONS perf
    BUILD_DEPENDS logging
    ADDITIONAL_ARGS
      --package
      "samples/apps/logging/logging"
      --perf-label
      "Logging JWT Blocking"
      --snapshot-tx-interval
      10000
      --users
      320
      --spawn-rate
      320
      --locust-processes
      10
      --measure-time-s
      20
      --sig-ms-intervals
      20
  )

  # Historical range query benchmark driven by locust against a backup.
  add_e2e_test(
    NAME historical_query_locust
    PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/historical_query_locust.py
    LABEL perf
    CONFIGURATIONS perf
    BUILD_DEPENDS logging
    ADDITIONAL_ARGS
      --package
      "samples/apps/logging/logging"
      --perf-label
      "Historical Queries"
      --snapshot-tx-interval
      10000
      --entry-count
      30000
      --users
      3
      --spawn-rate
      3
      --locust-processes
      3
      --measure-time-s
      20
      --sig-ms-intervals
      1000
  )

  add_test_bin(
    curl_test
    ${CMAKE_CURRENT_SOURCE_DIR}/src/http_client/test/curl_header_test.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/http_client/test/curl_test.cpp
  )
  target_link_libraries(curl_test PRIVATE curl uv http_parser)

  if(LONG_TESTS)
    add_e2e_test(
      NAME e2e_curl
      PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/e2e_curl.py
      BUCKET bucket_c
      BUILD_DEPENDS curl_test
    )

    add_e2e_test(
      NAME historical_query_cache_test
      PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/historical_query_cache.py
      BUCKET bucket_c
      BUILD_DEPENDS logging
    )

    add_e2e_test(
      NAME consistency_trace_validation
      PYTHON_SCRIPT ${CMAKE_SOURCE_DIR}/tests/consistency_trace_validation.py
      BUCKET bucket_c
      BUILD_DEPENDS js_generic
    )
  endif()

  if(COVERAGE)
    # Generate a list of coverage-instrumented binaries for scripts/coverage.sh
    get_property(_cov_targets GLOBAL PROPERTY CCF_COVERAGE_TARGETS)
    set(_cov_binaries "")
    foreach(_target ${_cov_targets})
      list(APPEND _cov_binaries "$<TARGET_FILE:${_target}>")
    endforeach()
    string(REPLACE ";" "\n" _cov_binaries_nl "${_cov_binaries}")
    file(
      GENERATE OUTPUT "${CMAKE_BINARY_DIR}/coverage_binaries.txt"
      CONTENT "${_cov_binaries_nl}\n"
    )
  endif()
endif()

# Generate and install CMake export file for consumers using CMake
include(CMakePackageConfigHelpers)
configure_package_config_file(
  ${CMAKE_CURRENT_SOURCE_DIR}/cmake/${CCF_PROJECT}-config.cmake.in
  ${CMAKE_BINARY_DIR}/cmake/${CCF_PROJECT}-config.cmake
  INSTALL_DESTINATION ${CMAKE_INSTALL_PREFIX}/cmake
  PATH_VARS CMAKE_INSTALL_LIBDIR CMAKE_INSTALL_BINDIR CMAKE_INSTALL_INCLUDEDIR
)
write_basic_package_version_file(
  ${CMAKE_BINARY_DIR}/cmake/${CCF_PROJECT}-config-version.cmake
  COMPATIBILITY SameMajorVersion
)
install(
  FILES
    ${CMAKE_BINARY_DIR}/cmake/${CCF_PROJECT}-config.cmake
    ${CMAKE_BINARY_DIR}/cmake/${CCF_PROJECT}-config-version.cmake
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/cpack_ccfapp.cmake
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/cpack_versions_pin.cmake
  DESTINATION ${CMAKE_INSTALL_PREFIX}/cmake
)
