Users can authenticate over TLS with ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys, enrolled either with their certificate or with the `did:key` of their public key, which `ccf.identity` now encodes and decodes; `keygenerator.sh --ml-dsa` generates such identities.
See [Identity IDs](doc/architecture/cryptography.rst#identity-ids) for details, including the limitations of ML-DSA identities.
