X.509 `service_endorsements` of historical receipts are now built from the identity history already fetched by the node, rather than by one asynchronous lookup of the service table in the ledger per recovery since the transaction.
`ccf::crypto::Verifier` gains `issuer_der()` and `is_signed_by()`.
