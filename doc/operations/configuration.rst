Configuration
=============

The configuration for each CCF node must be contained in a single JSON configuration file specified to the executable via the ``--config /path/to/config/file`` argument.

.. tip::

    JSON configuration samples:

    - Minimal configuration: :ccf_repo:`minimal_config.json </samples/config/minimal_config.json>`
    - Complete ``start`` configuration: :ccf_repo:`start_config.json </samples/config/start_config.json>`
    - Complete ``join`` configuration: :ccf_repo:`join_config.json </samples/config/join_config.json>`
    - Complete ``recover`` configuration: :ccf_repo:`recover_config.json </samples/config/recover_config.json>`

    A single configuration file can be verified using the executable, but without launching a node, using the ``--check`` option:

    .. code-block:: bash

        $ /opt/ccf/bin/js_generic --config /path/to/config/file --check

Command-Line Interface
^^^^^^^^^^^^^^^^^^^^^^

Each CCF executable exposes the following command-line interface (CLI) options:

.. code-block:: bash

    $ /opt/ccf/bin/js_generic --help

        Run a single CCF node, based on the given configuration file.
        Some parameters are marked "(security critical)" - these must be passed on the CLI rather than within a configuration file, so that (on relevant platforms) their value is captured in an attestation even if the configuration file itself is unattested.

        Usage: /opt/ccf/bin/js_generic [OPTIONS]

        Options:
        -h,--help                   Print this help message and exit
        -c,--config TEXT REQUIRED   Path to JSON configuration file
        --config-timeout TEXT       Configuration file read timeout, for example 5s or 1min
        --check                     Verify configuration file and exit
        -v,--version                Display CCF version and exit
        --log-level ENUM:value in {debug->1,fail->3,fatal->4,info->2,trace->0} OR {1,3,4,2,0}
                                    Logging level for the node (security critical)

Note that the ``--log-level`` option is security critical.
It must be passed on the command line rather than in a configuration file, so that its value is captured in an attestation even if the configuration file itself is not attested, for example because it is mounted from an external, un-attested, filesystem.

The ``--config-timeout`` option specifies how long to wait for the configuration file to be available before giving up.
This is useful when running CCF in a container, where the configuration file may not be immediately available.

.. include:: generated_config.rst

Node-to-Node TLS
----------------

The optional ``network.node_to_node_tls_interface`` enables mutually authenticated TLS for consensus and forwarded requests.
It accepts ``bind_address`` and an optional ``published_address`` used by peers when different from the bind address.
An omitted or zero port in ``published_address`` uses the listener's resolved port while preserving the published hostname.
For example:

.. code-block:: json

    {
      "network": {
        "node_to_node_interface": {"bind_address": "10.0.0.4:8081"},
        "node_to_node_tls_interface": {"bind_address": "10.0.0.4:8082"},
        "rpc_interfaces": {}
      }
    }

Keep the legacy ``node_to_node_interface`` configured and reachable for mixed networks.
Restrict network access to both node-to-node ports to the trusted service nodes.
TLS is selected only when both the local node and the recorded peer endpoint support it, never as a failure-triggered fallback.
Omitting the TLS interface disables incoming and outgoing N2N TLS on that node.
When port zero is requested, ``output_files.node_to_node_address_file`` includes the resolved TLS address alongside the legacy address.
The existing ``node_to_node.max_message_size`` bounds both transports' frames.
``node_to_node_message_limit`` limits key usage for both transports, counting messages for legacy channels and outgoing encrypted records for TLS.
The default is 23,726,566; with TLS enabled, values must be between 2 and 23,726,566.
``client_connection_timeout`` controls the TCP user timeout for both transports and must be at least 1ms.
With TLS enabled, it must also fit an unsigned 32-bit millisecond value.
Omitting it retains the two-second default.
See :doc:`/architecture/node_to_node` for authentication, connection lifetime, and resource limits.

Identity ID Format
------------------

Set ``node_certificate.id_format`` to ``"did:key"`` before starting a new node to use its public-key ``did:key`` as the node ID.
This applies to start, join, and recovery nodes.
Each initial member can independently supply ``"did_key": "<did:key>"`` instead of ``certificate_file`` in its ``command.start.members`` entry.
Node IDs default to ``"sha256"``, and members enrolled with a certificate retain the legacy certificate fingerprint.

These settings only select IDs for new identities; they do not rename existing ledger entries or change attestation hashes.
A DID joiner requires the accepting node to confirm its ``did:key`` ID, and rejects a response that silently uses the legacy format.
See :ref:`architecture/cryptography:Identity IDs` for upgrade prerequisites and migration limitations.


For migration from deprecated ringbuffer-era configuration, see :doc:`/releases/migration_7_x_to_8_x`.

.. _observability_export:

Observability Export
--------------------

To export logs and consensus protocol traces, add the experimental ``observability.fluentd`` array to your node configuration and restart the node.
Use trusted Fluentd ``in_forward`` TCP listeners: connections are unauthenticated and unencrypted.
Startup logs can contain configuration and environment values, so collectors must be trusted to receive those values.

.. code-block:: json

    {
      "observability": {
        "fluentd": [
          { "host": "127.0.0.1", "port": "24224", "delivery": "buffered-best-effort", "tag-prefix-allow-list": ["ccf.log"] },
          { "host": "127.0.0.1", "port": "24225", "delivery": "unbuffered-non-blocking", "tag-prefix-allow-list": ["ccf.cft"] }
        ]
      }
    }

Set ``tag-prefix-allow-list`` per collector to a list of literal, case-sensitive prefixes; an event is selected if its tag starts with any listed prefix.

.. list-table:: Common tags
   :header-rows: 1

   * - Prefix
     - Selected records
   * - ``ccf.log``
     - Node logger records (default).
   * - ``ccf.cft``
     - Consensus protocol traces.
   * - ``ccf``
     - All CCF records, including logs and consensus traces.

Omitting ``tag-prefix-allow-list`` defaults to ``["ccf.log"]``; an empty string anywhere in the list selects every tag, while ``[]`` selects none.
Existing collectors that omit this field must set ``["ccf"]`` explicitly to keep receiving consensus traces as well as logs.
Prefixes have no dot-boundary requirement and do not support wildcards or regular expressions.
Matching multiple prefixes within one collector entry does not duplicate events; an event matching multiple collectors is sent to each.
Excluded events do not count as dropped for that collector.
Omit the array or leave it empty to disable export.

When selected by the allow-list, all records passing the node's logger are eligible for best-effort export under ``ccf.log``, regardless of console format.
This includes enabled TRACE/DEBUG records and runtime exporter drop diagnostics, from startup through final host cleanup.
Messages emitted while logging or the exporter is being initialised or shut down may remain console-only, including the exporter's final shutdown summary.
Raw stdout writes and stderr are not captured.
Configuration checks (``--check``) do not initialise the exporter.

The Forward record uses the trace envelope (process identifier ``pid``, sequence number ``m_ts``, and ``msg``).
Its ``msg`` uses the JSON console schema, with string-valued fields: ``h_ts`` (UTC timestamp), ``thread_id``, ``level``, ``tag``, ``file``, ``number`` and ``msg`` (message text).
Console and Fluentd timestamps are sampled separately and need not match; record ordering can also differ.

Choose a ``delivery`` policy per collector:

- ``buffered-best-effort`` (default): retain queued records while the collector is unavailable or cannot accept data.
- ``unbuffered-non-blocking``: drop queued records when the collector is unavailable or cannot accept data.

Each producer thread has one queue per array entry, shared by that thread's logs and traces.
Optional ``max_queued_records`` limits the records in each queue and defaults to 4096.
Optional ``max_queued_bytes`` limits the encoded record bytes in each queue (size string) and defaults to ``"10MB"``.
Optional ``max_record_bytes`` limits the size of a single encoded record (size string) and defaults to ``"1MB"``.
All three limits must be greater than zero, and ``max_record_bytes`` must be less than half of ``max_queued_bytes``; the node rejects invalid values at startup.
Unbound producers share one additional queue with the same limits.
A queue that has reached either queue limit drops new records under either policy, without formatting or encoding them; encoded records exceeding ``max_record_bytes`` are also dropped; larger limits use more memory.

Optional ``drop_report_interval`` (time string, default ``1min``) sets the minimum time between drop reports per collector and must be greater than zero.
When drops occur, each collector logs at most one failure-level ``key=value`` report per interval (``Fluentd exporter dropped records: endpoint=... tags=[...] state=... queued_records=N dropped=N window=...``), summing queued records across that collector's queues with ``dropped`` covering the elapsed ``window``.
Shutdown does not force a final interval report (though one falling due during drain can still log) and instead logs each collector's total dropped count.

Both policies retain one in-flight record for bounded send retries after disconnect, dropping it if repeated sends after reconnecting fail so subsequent records are not blocked; delivery is not guaranteed and retries can produce duplicates.
Shutdown attempts to drain all collectors for up to two seconds, then drops remaining records; blocked console output can delay shutdown.

If the node aborts, it first makes a best-effort attempt to hand each collector's queued records to that collector's socket, without waiting for the socket.
Records the socket cannot accept immediately, or all of them if the collector is not connected, are appended to ``<n>.err.msgpack`` in the directory of ``output_files.pid_file``, where ``<n>`` is the collector's position in the ``observability.fluentd`` array, counting from 1.
Each file is a sequence of Forward messages, not necessarily in timestamp order, and can be replayed into a collector; if a write to the file fails, its last message can be incomplete.
A collector whose exporter state stays in use for about 100 ms, such as by the aborting thread, is skipped, and its queued records are lost.
The files are opened at node startup, created readable only by the node's user, and stay empty unless such an abort occurs; they are appended to across restarts, so collect and remove them after an abort, before restarting the node.
Nodes whose PID files share a directory share these files, so give each node its own directory.
If a file cannot be opened, the node logs the failure and starts without it, so on an abort the records that collector's socket cannot accept are lost.
A node ending in ``std::terminate``, such as after an uncaught exception, logs the reason at fatal level and then aborts, so that record is handled like any other queued record.
Other fatal signals, such as ``SIGSEGV`` and ``SIGKILL``, are not covered, and ``unbuffered-non-blocking`` collectors may already have dropped their queued records.


IPv6 Addresses
--------------

.. note:: IPv6 support is currently **experimental**.

Every address field accepts an IPv4 address, an IPv6 address, or a fully qualified domain name. IPv6 literals must be written in bracketed form, ``[host]:port``, so that the colons in the address are not mistaken for the host/port separator. This applies to all address fields, including:

- ``network.node_to_node_interface.bind_address`` and ``published_address``
- ``network.rpc_interfaces.[name].bind_address`` and ``published_address``
- ``command.join.target_rpc_address``

For example, to bind a node's interfaces to the IPv6 loopback address ``::1`` and publish an address on a different IPv6 host:

.. code-block:: json

    {
      "network": {
        "node_to_node_interface": { "bind_address": "[::1]:8081" },
        "rpc_interfaces": {
          "primary_rpc_interface": {
            "bind_address": "[::1]:8080",
            "published_address": "[2001:db8::1]:12345"
          }
        }
      }
    }

A node joining over IPv6 sets ``command.join.target_rpc_address`` to the bracketed address of an existing node:

.. code-block:: json

    {
      "command": {
        "join": { "target_rpc_address": "[2001:db8::1]:12345" }
      }
    }

When a node is identified by an IPv6 literal, the matching ``node_certificate.subject_alt_names`` entry uses the ``iPAddress:`` prefix with the **unbracketed** address, for example ``"iPAddress:2001:db8::1"``.

.. note:: ``published_address`` defaults to ``bind_address`` when omitted, and is the address embedded in redirect URLs returned to clients. Brackets are added automatically where required, so a published IPv6 address appears in a redirect as ``https://[2001:db8::1]:12345/...``.


HTTP Interfaces
---------------

All built-in HTTP RPC interfaces for a given node (see :ref:`operations/configuration:``network.rpc_interfaces```) support HTTP/1.1.

Operators can cap the size of client HTTP requests (body and header) for each RPC interface in the :ref:`operations/configuration:``network.rpc_interfaces.[name].http_configuration``` configuration section.
These configuration entries are optional and have sensible default values.

If a client HTTP request breaches any of these values, the client is returned a `413 <https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status/413>`_ or `431 <https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status/431>`_ HTTP error and the session is automatically closed by the CCF node.

Operator Features
-----------------

The `enabled_operator_features` configuration field allows enabling or disabling specific operator features on a per-interface basis.

Currently supported features are:

1. 'SnapshotRead': gates access to endpoints used to fetch snapshots directly from nodes (:http:GET:`/node/snapshot`, :http:HEAD:`/node/snapshot`, :http:GET:`/node/snapshot/{snapshot_name}` and :http:HEAD:`/node/snapshot/{snapshot_name}`).
2. 'LedgerChunkRead': gates access to endpoints used to retrieve ledger chunks (:http:GET:`/node/ledger_chunk`, :http:HEAD:`/node/ledger_chunk`, :http:GET:`/node/ledger_chunk/{chunk_name}`, :http:HEAD:`/node/ledger_chunk/{chunk_name}`, :http:GET:`/node/ledger_chunk/committed_prefix/{chunk_name}` and :http:HEAD:`/node/ledger_chunk/committed_prefix/{chunk_name}`).
3. 'SnapshotCreate': gates access to the operator endpoint used to create a snapshot on the next signature transaction (:http:POST:`/node/snapshot:create`).

Since these operations may require disk IO and produce large responses, these features should not be enabled on interfaces with public access, and instead restricted to interfaces with local connectivity for node-to-node and operator access.


.. note::

    - Size strings are expressed as the value suffixed with the size in bytes (``B``, ``KB``, ``MB``, ``GB``, ``TB``, as factors of 1024), e.g. ``"20MB"``, ``"100KB"`` or ``"2048"`` (bytes).

    - Time strings are expressed as the value suffixed with the duration (``us``, ``ms``, ``s``, ``min``, ``h``), e.g. ``"1000ms"``, ``"10s"`` or ``"30min"``.


Upgrading to COSE-Only Ledger Signatures
-----------------------------------------

By default, CCF nodes emit **dual** ledger signatures: a traditional node signature and a COSE Sign1 signature. Applications control this via the ``ccf::get_ledger_sign_mode()`` weak-symbol callback declared in ``ccf/node/ledger_sign_mode.h``, which returns one of three modes:

- ``Dual`` (default) — emit both signature types, accept all joiners.
- ``CoseAllowDualJoin`` — emit only COSE signatures, but still accept join requests from ``Dual``-mode nodes. Use during rolling upgrades.
- ``CoseOnly`` — emit only COSE signatures, reject ``Dual``-mode joiners. Final state after upgrade.

The mode is set at link time by providing a strong definition in the application binary. Joining nodes advertise their signing mode in the join request.

A rolling upgrade from ``Dual`` to ``CoseOnly`` is a two-step process:

1. **CoseAllowDualJoin.** Deploy a binary that returns ``CoseAllowDualJoin``. Replace nodes one at a time. During this phase, new nodes running the old ``Dual`` binary can still join as replacements.

2. **CoseOnly.** Once all nodes are upgraded, deploy a binary that returns ``CoseOnly``. Replace nodes again. After this, ``Dual`` joiners are rejected.
