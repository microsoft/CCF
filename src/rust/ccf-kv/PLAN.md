# Rust KV Drop-In Replacement Plan

This document tracks the remaining work for `src/rust/ccf-kv` alongside CCF's C++ KV engine (selected at build time via `-DUSE_RUST_KV=ON`, defaulting to `OFF`).
All implementation, formal verification, memory/operational hardening, and locally runnable validation suites (66/66 unit tests, `cft_scenario_test`, 25/25 e2e tests including `lts_compatibility`, full-node TSAN, and `test_install.sh`) are complete.

## 1. CI-Only Validation Checks (`USE_RUST_KV=ON`)

- Run `partitions` (`-C partitions -L partitions`) on a runner with `CAP_NET_ADMIN` / `iptables` privileges.
- Run an ARM64 (`aarch64`) concurrency CI pass.
- Verify RPM package generation (`cpack -G RPM`) on an RPM-capable Linux runner.

## 2. Future Default Flip / C++ KV Retirement (Optional, Post-Rollout)

- Once `-DUSE_RUST_KV=ON` has soaked in production, decide whether to flip `USE_RUST_KV` default to `ON`, retire C++-only `AbstractMap` virtuals (`get_map`, `get_map_unsafe`, `add_dynamic_map`), and remove the legacy C++ KV implementation.
