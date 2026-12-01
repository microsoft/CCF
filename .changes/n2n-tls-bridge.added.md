Nodes can opt into mutually authenticated TLS 1.3 for consensus and request forwarding while interoperating with legacy-only peers.
The `client_connection_timeout` setting now requires at least 1ms for both transports; see [node-to-node configuration](doc/operations/configuration.rst#node-to-node-tls) and the [upgrade preparation guide](doc/releases/migration_7_x_to_8_x.rst#node-to-node-tls).
