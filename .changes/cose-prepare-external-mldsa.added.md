Added `ccf.cose.create_cose_sign1_prepare_external` to prepare external COSE Sign1 signing payloads for both elliptic curve and ML-DSA keys (using FIPS 204 Section 6.2 `external_mu`), and extended `ccf.cose.create_cose_sign1_finish` to support ML-DSA keys and unpadded base64url signatures.
See [Identity IDs](doc/architecture/cryptography.rst#identity-ids) for details.
