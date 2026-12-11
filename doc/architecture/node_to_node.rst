Node-to-Node Channels
=====================

CCF nodes communicate over mutually authenticated TLS 1.3 channels whose cryptographic endpoints are inside each node's TEE.
Channels carry consensus messages for ledger replication and elections, and forwarded client requests and responses.
Legacy non-TLS channels are not supported.

TLS Transport
~~~~~~~~~~~~~

Configure the required ``network.node_to_node_tls_interface`` to enable the TLS listener and outbound connections.
The obsolete ``network.node_to_node_interface`` configuration field is ignored without parsing its value.
Peers' recorded TLS endpoints are retained across connection expiry and reconnects.
Repeated registration must agree with the original endpoint.
A missing TLS endpoint or a TLS connection failure never permits a non-TLS connection.
See :doc:`/operations/configuration` for configuration and :doc:`/releases/migration_7_x_to_8_x` for upgrade preparation.

TLS authenticates service-endorsed node certificates and binds the peer node ID to the certificate's public key.
Certificate expiry is deliberately ignored.
Peer certificates must be non-CA certificates endorsed directly by the current service identity; intermediate CAs are rejected, so endorsements of previous service identities included in historical receipts cannot authenticate peers.
Peers may use either SHA-256 or ``did:key`` node IDs in the same TLS network.
Certificate renewal with unchanged keys updates future handshakes without reconnecting established streams.
Consensus receives authenticated, normalized headers and ledger payloads only after TLS admission.
Ledger encryption and integrity checks remain independent and unchanged.
AppendEntries frames are assembled, including ledger bytes, on the ledger-mutation lane after the preceding ledger writes, using :ccf_repo:`send_node_frame </src/host/node_frame.h>`.

:ccf_repo:`NodeTransport </src/host/node_transport.h>` connects ledger-ordered frame assembly to :ccf_repo:`NodeTLS </src/node/node_tls.h>`, which owns authentication, framing, and connection lifecycle.
:ccf_repo:`TLS tests </tests/n2n_tls.py>` cover the network lifecycle.

Consensus and forwarded requests/responses use separate TLS connections on one listener.
ALPN identifiers ``ccf-consensus/1`` and ``ccf-forwarding/1`` distinguish their protocols; other or absent ALPN is rejected.
Each peer pair uses one duplex stream per purpose, allowing replies to authenticated unknown peers before their endpoint metadata has replicated.
When both nodes dial, competing connections keep the connection initiated by the lower SHA-256 public-key ID, regardless of connection age or node ID representation.
The losing connection is closed without flushing queued output; its pending sends and late assembled frames are discarded, and subsequent sends use the surviving stream.
There is no ordering between forwarding and consensus streams.
Forwarding remains supported without a separate enablement flag.

The shared :doc:`tls_internals` engine enforces the TLS 1.3 AES-GCM sending-key policy.
If blocked control output aborts a connection, later sends establish a fresh authenticated connection.
Consensus retries replication through its existing protocol; forwarded calls are never automatically replayed and may return the existing forwarding timeout.
Idle streams expire after four election timeouts.
If a peer has not yet detected a connection's closure, a rejected reconnect can retry after the old connection closes or expires.

This transport connects trusted service nodes; operators must restrict network access to the node-to-node port to those nodes.
It is not a general-purpose listener with aggregate memory-exhaustion protection.
While establishing each outgoing TLS stream, the owner retains only the latest consensus message or up to ten forwarded messages in arrival order.
Additional forwarding sends report failure to the caller.
Ledger frame assembly is deferred until the stream is authenticated, so replaced consensus messages do not trigger ledger reads.
The transport serializes submission of frame assembly under its mutex, including pending sends at authentication, so newer sends cannot overtake previously accepted work.
Failed establishment discards queued messages rather than replaying them on another connection.
Once established, streams use the shared engine's existing buffering and backpressure without an aggregate memory budget.
The configured ``node_to_node.max_message_size`` limits individual incoming frames.
Invalid frames force the stream closed without flushing pending output.
