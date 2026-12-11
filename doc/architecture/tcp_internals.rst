TCP Internals
=============

CCF's client-facing and node-to-node connections use OpenSSL over asynchronous :term:`TCP` sockets managed by `libuv <https://libuv.org/>`_.
See :doc:`tls_internals` for the shared connection engine and :doc:`node_to_node` for node authentication, framing, and lifecycle.
The legacy non-TLS node socket transport has been removed.

Inbound and outbound node messages
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Node connections carry length-prefixed frames, not HTTP requests.
:ccf_repo:`NodeTLS </src/node/node_tls.h>` buffers partial frames, checks the configured maximum frame size, and verifies that the frame's sender and purpose match the authenticated peer and negotiated ALPN.
Complete payloads are passed to :ccf_repo:`NodeIngress </src/node/node_inbound_message.h>`, which queues their processing on an ordered task lane.

The consensus receive API takes a ``message`` span containing only the message struct and an optional ``payload`` span containing appended ledger bytes.
Neither view copies or modifies the owned inbound buffer.
TLS authenticates the complete frame, while ledger bytes retain their independent ledger validation.
Consensus consumes these views synchronously while the inbound handler retains ownership.

Outbound sends may be submitted from any thread.
Once the stream is authenticated, :ccf_repo:`send_node_frame </src/host/node_frame.h>` assembles frames after preceding ledger mutations.
This ensures that an ``AppendEntries`` message reads ledger entries only after preceding appends have been applied.
The shared TLS engine queues encrypted writes on the libuv thread.

An outgoing connection may specify a source address independently of its destination.
Tests use this to give connections distinct source addresses so that packet filters such as ``iptables`` can selectively restrict traffic.
