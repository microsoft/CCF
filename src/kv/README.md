# Transactional Key Value Store

This directory implements CCF's transactional key value store.
The default backend is the C++ CHAMP/Map implementation; an opt-in, formally verified Rust KV backend can be selected at build time with `-DUSE_RUST_KV=ON` (see [the Rust KV architecture and verification guide](../rust/ccf-kv/README.md)).
The other components it may depend on are listed in `scripts/source-dependencies.json`, which `scripts/check-source-dependencies.py` enforces.
