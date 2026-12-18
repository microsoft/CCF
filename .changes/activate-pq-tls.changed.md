The supplied CCF applications now enforce PQ TLS for all incoming RPC handshakes, so using these applications requires a PQ-capable client supporting TLS 1.3 with hybrid ML-KEM key exchange (see [RPC TLS policy](doc/operations/configuration.rst#rpc-tls-policy)).
Use the `logging_compatible` sample application when testing classical-only clients.
