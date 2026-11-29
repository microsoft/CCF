Added an opt-in, formally verified Rust KV engine selectable at build time with `-DUSE_RUST_KV=ON` (default `OFF`), together with a direct `ccf-app` FFI path (`ccf_rust_kv_direct_access` in `include/ccf/rust_ffi.h`).
See [Rust KV verification](lean/kv-rust/README.md) for details on the Aeneas/Lean proofs, build options, and benchmarks.
