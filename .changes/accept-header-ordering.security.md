`ccf::http::parse_accept_header()` no longer accesses memory out of bounds when sorting an `Accept` header that mixes wildcard and specific media types.
It now rejects quality-values that are not plain decimals between 0 and 1 with `400 Bad Request`.
