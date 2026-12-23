`ccf::crypto::make_eddsa_key_pair` now rejects PEM private keys that are neither Ed25519 nor X25519, and JWK private keys whose `x` does not match `d`, as do the `ccf.crypto` JavaScript functions built on it (`sign` with `EdDSA`, `eddsaPemToJwk`, `eddsaJwkToPem`).
See [importing private keys](doc/build_apps/crypto.rst#importing-private-keys) for what is checked for each key type.
