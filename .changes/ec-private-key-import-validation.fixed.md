`ccf::crypto::make_ec_key_pair` now rejects PEM and JWK private keys whose public and private components do not belong together, rather than returning an inconsistent key pair.
