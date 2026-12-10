Ledger and Snapshots
====================

The ledger and snapshot files written by CCF nodes to disk should be managed by operators to allow for safe backup of the service and application state as well as fast join and recovery procedures. This section describes how these files are generated and how operators should manage them effectively.

.. note:: See the :doc:`/audit/index` section to read about offline ledger auditability.

Ledger
------

The ledger is the persistent replicated append-only record of the transactions that have been executed by the CCF service. It is written by the primary node when a transaction is executed and replicated to all backups which maintain their own duplicated copy. Each node in a network creates and maintains its own local copy of the ledger. Committed entries are byte identical on all up-to-date nodes, but a node may be more or less up to date, and uncommitted entries may differ.

On each node, the ledger is written to disk in a directory specified by the ``ledger.directory`` configuration entry.

It is also possible to specify optional `read-only` ledger directories ``ledger.read_only_directories``. This enables CCF to have access to historical transactions, for example after joining from a snapshot (see :ref:`operations/ledger_snapshot:Historical Transactions`). Note that only committed ledger files (those whose name ends with ``.committed``) can be read from this directory. This option can be used to specify a shared directory that all nodes in the network can access to serve historical ledger entries.

File Layout
~~~~~~~~~~~

The ledger grows as transactions mutate CCF's key-value store. The ledger is split into multiple files (or chunks) written by a node in the directory specified by the ``ledger.directory`` configuration entry. Even though there are multiple ledger files on disk, there is only one unique `logical` ledger file for the lifetime of a CCF service (and across recoveries). The `logical` ledger can be reconstituted by parsing the ledger files in sequence, based on the sequence number included in their file names.

.. note:: The size of each ledger file is controlled by the ``ledger.chunk_size`` configuration entry.

Ledger files containing only committed entries are named ``ledger_<start_seqno>-<end_seqno>.committed``, with ``<start_seqno>`` and ``<end_seqno>`` the sequence number of the first and last transaction in the ledger, respectively. These files are closed and immutable and it is safe to replicate them to backup storage. They are identical across nodes, provided ``ledger.chunk_size`` has been set to the same value.

Ledger files that still contain some uncommitted entries are named ``ledger_<start_seqno>-<end_seqno>`` or ``ledger_<start_seqno>`` for the most recent one. These files are typically held open by the node process, which may modify their content, or even erase them completely. Uncommitted ledger files may differ arbitrarily across nodes.

.. warning:: Removing `uncommitted` ledger files from the ``ledger.directory`` directory may cause a node to crash. It is however safe to move `committed` ledger files to another directory, accessible to a CCF node via the ``ledger.read_only_directories`` configuration entry.

.. note:: The ``files_cleanup.max_committed_ledger_chunks`` configuration entry can be used to limit the number of committed ledger chunk files retained in the main ledger directory. When the number of committed chunks exceeds this value, the oldest chunks (by sequence number) are automatically deleted, but only after verifying that an identical copy (by SHA-256 digest) exists in at least one ``ledger.read_only_directories`` entry. At least one read-only ledger directory must be configured when this option is set; the node will refuse to start otherwise. Committed ledger chunks that contain entries at or beyond the sequence number of the newest committed snapshot are never deleted, regardless of the retention limit - this guarantees that a complete ledger history exists from the newest snapshot onwards, which is required for disaster recovery. Ledger chunk cleanup runs as part of the same periodic cleanup cycle as snapshot cleanup (see :ref:`operations/ledger_snapshot:Periodic File Cleanup`).

It is important to note that while all entries stored in ledger files ending in ``.committed`` are committed, not all committed entries are stored in such a file at any given time. A number of them are typically in the in-progress files, waiting to be flushed to a ``.committed`` file once the size threshold (``ledger.chunk_size``) is met.

The listing below is an example of what a ledger directory may look like:

.. code-block:: bash

    $ ls -la $LEDGER_DIR
    -rw-rw-r-- 1 user user 1.6M Jan 31 14:00 ledger_1-7501.committed
    ...
    -rw-rw-r-- 1 user user 1.1M Jan 31 14:00 ledger_92502-97520.committed
    -rw-rw-r-- 1 user user 553K Jan 31 14:00 ledger_97521 # File still in progress

.. note::

    - While the :doc:`/operations/recovery` procedure is in progress, new ledger files are suffixed with ``.recovery``. These files are automatically renamed (i.e. recovery suffix removed) once the recovery procedure is complete. ``.recovery`` files are automatically discarded on node startup so that a failed recovery attempt does not prevent further recoveries.
    - A new ledger chunk can also be created by the ``trigger_ledger_chunk`` governance action, which will automatically produce a new chunk at the following signature transaction.

Download Endpoints
~~~~~~~~~~~~~~~~~~

In order to facilitate long term backup of the ledger files (also called chunks), nodes can enable HTTP endpoints that allow a client to download committed ledger files.
The `LedgerChunkRead` feature must be added to `enabled_operator_features` on the relevant `rpc_interfaces` entries in the node configuration.

1. :http:GET:`/node/ledger_chunk` and :http:HEAD:`/node/ledger_chunk`, both taking a `since=<seqno>` query parameter.

These endpoints can be used by a client to download the next ledger chunk including a given sequence number `<seqno>`.
They redirect to the appropriate chunk if it exists, using the endpoints described below, or return a `404 Not Found` response if no such chunk is available.
The required ``since`` value must be an unsigned 64-bit decimal sequence number. Missing or malformed values return ``400 Bad Request`` with the ``InvalidQueryParameterValue`` error code.

In the typical case, a requesting client will first hit a Backup, and will eventually work its way to chunks recent enough that only the primary can provide them:

.. mermaid::

    sequenceDiagram
        Note over Client: Client asks for chunk starting at index
        Client->>+Backup: GET /node/ledger_chunk?since=index
        Backup->>-Client: 308 Location: /node/ledger_chunk/ledger_startIndex_endIndex.committed
        Note over Backup: Backup node has that chunk
        Client->>+Backup: GET /node/ledger_chunk/ledger_startIndex_endIndex.committed
        Backup->>-Client: 200 <Chunk Contents>
        Client->>+Backup: GET /node/ledger_chunk?since=endIndex+1
        Note over Backup: Backup node does not yet have a committed chunk starting at endIndex+1
        Backup->>-Client: 308 Location: https://primary/node/ledger_chunk?since=endIndex+1
        Client->>+Primary: GET /node/ledger_chunk?since=endIndex+1
        Primary->>-Client: 308 Location: /node/ledger_chunk/ledger_endIndex+1_nextEndIndex.committed
        Client->>+Primary: GET /node/ledger_chunk/ledger_endIndex+1_nextEndIndex.committed
        Note over Primary: But the Primary node has the most recent chunk already
        Primary->>-Client: 200 <Chunk Contents>

But it is also possible for a client to first hit a node that has recently started from a snapshot, and does not have some past chunks as a result.
If the Primary started from `snapshot_100.committed` and locally has:

.. code-block:: bash

    ledger_1-50.committed
    ledger_101-150.committed

and Backup has:

.. code-block:: bash

    ledger_1-50.committed
    ledger_51-100.committed

then the following sequence can occur:

.. mermaid::

    sequenceDiagram
        Client->>+Primary: GET /node/ledger_chunk?since=51
        Primary->>-Client: 308 Location: https://backup/node/ledger_chunk?since=51
        Client->>+Backup: GET /node/ledger_chunk?since=51
        Backup->>-Client: 308 Location: /node/ledger_chunk/ledger_51-100.committed
        Client->>+Backup: GET /node/ledger_chunk/ledger_51-100.committed
        Backup->>-Client: 200 <Chunk Contents>
        Client->>+Backup: GET /node/ledger_chunk?since=101
        Note over Backup: Backup node does not have 101-150
        Backup->>-Client: 308 Location: https://primary/node/ledger_chunk?since=101
        Client->>+Primary: GET /node/ledger_chunk?since=101

2. :http:GET:`/node/ledger_chunk/{chunk_name}` and :http:HEAD:`/node/ledger_chunk/{chunk_name}`

These endpoints allow downloading a specific ledger chunk by name, where `<chunk-name>` is of the form `ledger_<start_seqno>-<end_seqno>.committed`.
They support the HTTP `Range` header for partial downloads, and the `HEAD` method for clients to query metadata such as the total size without downloading the full chunk.
They also populate the `x-ms-ccf-ledger-chunk-name` response header with the name of the chunk being served.

Committed Prefixes
^^^^^^^^^^^^^^^^^^

By default, the ledger chunk locator endpoints expose only canonical ``.committed`` files.
A client that also needs recent committed entries from an in-progress file can opt in with ``include_committed_prefix=true``:

.. code-block:: http

    GET /node/ledger_chunk?since=101&include_committed_prefix=true HTTP/1.1

The node still prefers a canonical ``.committed`` file when one covers the requested sequence number.
Otherwise, if the sequence number is locally available and committed, it returns a ``307 Temporary Redirect`` to a resource such as:

.. code-block:: text

    /node/ledger_chunk/committed_prefix/ledger_101-140.committed_prefix

This resource covers the committed entries from the requested sequence number up to the commit watermark, or to the end of the physical file containing that sequence number if it comes first.
A committed prefix therefore starts at ``since`` rather than at the start of its physical file: for the same file, ``since=120`` would select ``ledger_120-140.committed_prefix``.

The ``.committed_prefix`` suffix distinguishes this synthetic resource from a canonical physical ledger file.
The response contains a normal completed ledger representation - header, unchanged transaction bytes, and positions table - but only for the selected committed range.
It can be read directly with :py:class:`ccf.ledger.LedgerChunk`.

The response includes ``x-ms-ccf-ledger-chunk-kind: committed-prefix``.
Clients must not archive, install, or use this resource for recovery as though it were a canonical ``.committed`` file.
In particular, committed-prefix files are ignored by ledger directory discovery, both by nodes and by :py:class:`ccf.ledger.Ledger`, and can only be read individually with :py:class:`ccf.ledger.LedgerChunk`.

Committed prefixes give clients such as auditors timely access to recent committed entries, but do not replace canonical files in backups.
A client which tracks its progress with ``since`` must not advance it past a committed prefix: having received ``ledger_101-140.committed_prefix`` for ``since=101``, it should keep requesting ``since=101`` until it receives a canonical file, such as ``ledger_101-150.committed``.
Committed prefixes are best stored apart from canonical files, for example in a separate directory, and discarded once a canonical file covering their range has been obtained.

The ``307`` redirect intentionally differs from the ``308 Permanent Redirect`` used for canonical ``.committed`` files.
A physical chunk's name and range are final, while the committed-prefix range selected for the same ``since`` value may grow as the commit watermark advances.
The exact ``.committed_prefix`` URL is immutable once returned, so it remains suitable for retrying or resuming that specific download.

Committed-prefix URLs are not immutable across a recovery from a ledger which is missing some of their transactions, for example from canonical backups alone: these transactions are not part of the recovered service's history, and the same URL may then serve different content.
Operators should avoid this by recovering from the most recent ledger files available.
Should it happen, receipts for the missing transactions can be used to :ref:`denounce the recovery <audit/receipts:Denounce an invalid recovery>`.

More than one contiguous committed prefix can be available.
For example, physical chunking may have produced unsuffixed files ``ledger_101-150`` and ``ledger_151-200`` before the commit watermark catches up to 200.
The API preserves these physical boundaries and can expose ``ledger_101-150.committed_prefix`` followed by ``ledger_151-200.committed_prefix``.

Want-Repr-Digest and Repr-Digest
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

The canonical and committed-prefix chunk endpoints also support the ``Want-Repr-Digest`` request header (`RFC 9530 <https://www.rfc-editor.org/rfc/rfc9530>`_).
When set, the response will include a ``Repr-Digest`` header containing the digest of the full representation of the file.
Supported algorithms are ``sha-256``, ``sha-384``, and ``sha-512``. If the header contains only unsupported or invalid algorithms, the server defaults to ``sha-256`` (as permitted by `RFC 9530 Appendix C.2 <https://www.rfc-editor.org/rfc/rfc9530#appendix-C.2>`_).
For example, a client sending ``Want-Repr-Digest: sha-256=1`` will receive a header such as ``Repr-Digest: sha-256=:AEGPTgUMw5e96wxZuDtpfm23RBU3nFwtgY5fw4NYORo=:`` in the response.
This allows clients to verify the integrity of downloaded files and avoid re-downloading files they already hold by comparing digests.

.. note:: The ``Want-Repr-Digest`` / ``Repr-Digest`` support also applies to the snapshot download endpoints (:http:GET:`/node/snapshot/{snapshot_name}` and :http:HEAD:`/node/snapshot/{snapshot_name}`).

ETag and If-None-Match
^^^^^^^^^^^^^^^^^^^^^^

``GET`` and ``HEAD /node/ledger_chunk/{chunk_name}`` support ``ETag`` and ``If-None-Match`` headers, allowing clients to atomically check whether a chunk (or a range of a chunk) has changed and re-download it in a single request, without needing a separate metadata query first.
Every successful ``GET`` response includes an ``ETag`` header whose value uses the `RFC 9530 <https://www.rfc-editor.org/rfc/rfc9530>`_ digest format: ``"sha-256=:<base64_digest>:"``, where ``<base64_digest>`` is the base64-encoded SHA-256 digest of the returned content (which may be a sub-range when the ``Range`` header is used).

.. note:: ETag values must be surrounded by double quotes, as per `RFC 7232 <https://www.rfc-editor.org/rfc/rfc7232.html#section-2.3>`_.

Clients can send an ``If-None-Match`` request header containing one or more ETags. If the content matches any of the provided ETags, the server responds with ``304 Not Modified`` instead of re-sending the body. The supported digest algorithms are ``sha-256``, ``sha-384``, and ``sha-512``.
When the client already holds a chunk and wants to check if it has changed, it sends the previously received ETag in ``If-None-Match``. If the content has not changed, the server responds with ``304 Not Modified``, saving bandwidth:

.. note:: The node currently defaults to ``sha-256`` for ETags, but clients can also send other supported digest algorithms in the ``If-None-Match`` header, and the server will use the first supported one it finds. For example, if the client sends ``If-None-Match: "sha-384=:AAAA...=:", "sha-256=:47DEQpj8HBSa+/TImW...=:"``, the server will use the ``sha-384`` digest if it supports it, and fall back to ``sha-256`` otherwise.

.. mermaid::

    sequenceDiagram
        Note over Client: Client already has chunk with known ETag
        Client->>+Node: GET /node/ledger_chunk/ledger_1-100.committed If-None-Match: "sha-256=:47DEQpj8HBSa+/TImW...=:"
        Note over Node: Computes digest, matches If-None-Match
        Node->>-Client: 304 Not Modified ETag: "sha-256=:47DEQpj8HBSa+/TImW...=:"
        Note over Client: No body transferred, client keeps existing copy

If the ``If-None-Match`` ETag does not match the current content (e.g. the client has an outdated copy, or is checking a different chunk), the server returns the full content as a fresh download:

.. mermaid::

    sequenceDiagram
        Note over Client: Client sends an ETag that does not match
        Client->>+Node: GET /node/ledger_chunk/ledger_1-100.committed If-None-Match: "sha-256=:AAAA...=:"
        Note over Node: Computes digest, does not match If-None-Match
        Node->>-Client: 200 OK ETag: "sha-256=:47DEQpj8HBSa+/TImW...=:" <Chunk Contents>
        Note over Client: Client stores chunk and new ETag for future requests

Snapshots
---------

When a node is added to an existing service, the entire transaction history is automatically replicated to this new node. Similarly, on recovery, the transaction history since the creation of the service has to be replayed. Depending on the number of historical transactions, adding a node/recovering a service can take some non-negligible period of time, preventing the new node to quickly take part in the consensus and compromising the availability of the service.

To avoid this, it is possible for a new node to be added (or a service to be recovered) from an existing snapshot of the recent CCF state. In this case, only historical transactions between the sequence number at which the snapshot was taken and the latest state will be replicated.

Snapshot Generation
~~~~~~~~~~~~~~~~~~~

Snapshots are generated at regular intervals by the current primary node and stored under the directory specified via the ``snapshots.directory`` configuration entry (defaults to ``snapshots/``). The transaction interval at which snapshots are generated is specified via the ``snapshots.tx_count`` configuration entry (defaults to a new snapshot generated every ``10,000`` committed transactions). Snapshots can also be explicitly requested, we recommend doing so via :http:POST:`/node/snapshot:create` on an interface with the ``SnapshotCreate`` operator feature enabled. Some constitutions may instead use ``trigger_snapshot`` however the endpoint avoids the complex and costly governance flow. In both cases, the snapshot is generated at the next signature transaction.

Time-based snapshotting can also be enabled with ``snapshots.time_interval``. When this is set, a snapshot is eligible once more than ``snapshots.min_tx_count`` transactions have elapsed since the last snapshot. These transactions include CCF internal signature and snapshot bookkeeping transactions as well as application writes.

.. warning:: Setting ``snapshots.min_tx_count`` lower than ``2`` while ``snapshots.time_interval`` is greater than ``0s`` can lead to repeated time-based snapshots even when there are no new application writes. This is because the snapshot itself generates two transactions.

To guarantee that the identity of the primary node that generated the snapshot can be verified offline, the SHA-256 digest of the snapshot (i.e. evidence) is recorded in the :ref:`audit/builtin_maps:``snapshot_evidence``` table.
The snapshot evidence will be signed by the primary node on the next signature transaction (see :ref:`operations/configuration:``ledger_signatures```).
The COSE receipts of that signature, one per service signing identity, are appended to the snapshot file as a CBOR map from identity type (``0`` for ``CLASSICAL``, ``1`` for ``PQ``) to a byte string containing the COSE receipt:

.. code-block:: text

    snapshot-receipts = {
      0 => bstr .cbor COSE_Sign1_Tagged,   ; CLASSICAL
      ? 1 => bstr .cbor COSE_Sign1_Tagged, ; PQ
    }

The ``CLASSICAL`` receipt is always present, and the ``PQ`` receipt is present when the service has an ML-DSA identity.
A node verifies the ``CLASSICAL`` receipt before it joins or recovers from the snapshot, and requires any ``PQ`` receipt to be a receipt of the same snapshot evidence under the same signed root.
A joining node also verifies the ``PQ`` receipt, against the ML-DSA service identity and endorsements in the join response.
The join response only includes them if the service which wrote the snapshot had that ML-DSA identity, and the joining node then rejects a snapshot without a ``PQ`` receipt (see :ref:`operations/ledger_snapshot:Join or Recover From Snapshot`).
A recovering node verifies the ``PQ`` receipt against the previous ML-DSA service identity in ``command.recover.previous_pq_service_identity_file``, if that is configured, and accepts a snapshot without a ``PQ`` receipt.
The signature of the ``PQ`` receipt is otherwise not verified.
``ccf.ledger.Snapshot`` in the Python package verifies every receipt against the service certificates recorded in the snapshot.
These certificates are part of the snapshot and not an independent trust anchor, and the map itself is not signed: a verifier which requires ``PQ`` evidence must check that the ``PQ`` receipt is present, and establish trust in the service identity separately.
Snapshots written by 7.x releases carry a single COSE receipt of the ``CLASSICAL`` identity rather than a map, and are still accepted; 7.x nodes and Python packages do not accept snapshots written by this release.
Snapshots written by 6.x and earlier releases carry a JSON receipt instead; these releases are out of support and nodes reject their snapshots, as do ``ccf.ledger.Snapshot`` and ``read_ledger.py --snapshot`` in the Python package.

.. warning:: A service running 6.x reaches this release through a 7.0 release up to 7.0.24, which accepts JSON receipts and writes COSE receipts.
    Upgrade the service to that release, or recover the 6.x ledger with it, and make sure it has written a snapshot, requesting one with :http:POST:`/node/snapshot:create` if needed.
    Then remove the older snapshots from every ``snapshots.directory`` and from the snapshot backups before upgrading further (see :ref:`operations/ledger_snapshot:Join or Recover From Snapshot`).

Committed snapshot files are named ``snapshot_<seqno>_<evidence_seqno>.committed``, with ``<seqno>`` the sequence number of the state of the key-value store at which they were generated and ``<evidence_seqno>`` the sequence number at which the snapshot evidence was recorded.

Uncommitted snapshot files, i.e. those whose evidence has not yet been committed, are named ``snapshot_<seqno>_<evidence_seqno>``. These files will be ignored by CCF when joining or recovering a service as no evidence can attest of their validity.

.. note:: The ``files_cleanup.max_snapshots`` configuration entry can be used to limit the number of committed snapshot files retained on disk. When the number of committed snapshots exceeds this value, the oldest snapshots (by sequence number) are automatically deleted. This is useful to control the local persistent storage footprint of a node. The value must be at least 1 if set. Snapshot cleanup runs as part of the same periodic cleanup cycle as ledger chunk cleanup (see :ref:`operations/ledger_snapshot:Periodic File Cleanup`).

Backup Snapshot Fetching
~~~~~~~~~~~~~~~~~~~~~~~~

Since snapshots are only generated by the primary node, the ``snapshots.directory`` of backup nodes does not otherwise contain recent snapshots.
Backup nodes can be configured to fetch a copy of each new snapshot from the primary by setting ``snapshots.backup_fetch.enabled`` to ``true`` (disabled by default).
This keeps recent snapshots available on every node, so that operators can back up or recover from snapshots taken from any node, rather than only from the node that was primary when each snapshot was generated.

When enabled, a backup node schedules a fetch whenever it observes a committed write to the :ref:`audit/builtin_maps:``snapshot_evidence``` table.
It looks up the current primary's address from the RPC interface named by ``snapshots.backup_fetch.target_rpc_interface`` (defaults to ``primary_rpc_interface``) in the primary's entry in the :ref:`audit/builtin_maps:``nodes.info``` table, and downloads the corresponding committed snapshot from the primary via :http:GET:`/node/snapshot`, as joining nodes do.
This interface must have the ``SnapshotRead`` operator feature enabled (see :ref:`operations/configuration:Operator Features`).
The downloaded snapshot is written to the node's ``snapshots.directory``, unless a file with the same name already exists there.
Only one fetch is in progress on a node at any time.

The following options control the fetch:

- ``snapshots.backup_fetch.max_attempts``: maximum number of download attempts before giving up on this snapshot (defaults to ``3``).
- ``snapshots.backup_fetch.retry_interval``: delay between download attempts (defaults to ``1000ms``).
- ``snapshots.backup_fetch.max_size``: maximum size of snapshot the node is willing to fetch (defaults to ``200MB``).

The full set of configuration options is listed in :doc:`/operations/configuration`.

Join or Recover From Snapshot
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Joining nodes will request a snapshot from the target service to accelerate their join. This behaviour is controlled by the ``command.join.fetch_recent_snapshot`` configuration option, and enabled by default. This removes the need for a shared read-only snapshot mount, and corresponding operator actions to keep it up-to-date. Instead, if the joiner is told by the network that the snapshot they have locally is too old, the joiner will send a sequence of HTTP requests, potentially following redirect responses to find the current primary and request a specific snapshot, to download a recent snapshot which should allow them to join rapidly. Any suffix after a snapshot (including the entire ledger, in the rare cases where no snapshot can be found) will be replicated to that node via the consensus protocol.

Snapshot discovery via :http:GET:`/node/snapshot` or :http:HEAD:`/node/snapshot` accepts an optional ``since`` selector with the same numeric requirements as ledger chunk discovery. Malformed values return ``400 Bad Request`` with ``InvalidQueryParameterValue``; omitting the selector allows the latest committed snapshot to be selected.

The legacy behaviour without ``fetch_recent_snapshot`` relies on a shared read-only directory. On start-up, the new node will search both ``snapshots.directory`` and ``snapshots.read_only_directory`` to find the latest committed snapshot file. Operators are responsible for populating these with recent snapshots emitted by the service, and making this available (such as via a shared read-only mount) on joining nodes.

.. warning:: ``snapshots.read_only_directory`` is deprecated and will be removed in a future release.
    Use ``command.join.fetch_recent_snapshot`` (enabled by default) to have joining nodes fetch a recent snapshot from the service, and ``snapshots.backup_fetch.enabled`` to have backup nodes keep a copy of recent snapshots in their own ``snapshots.directory`` (see :ref:`operations/ledger_snapshot:Backup Snapshot Fetching`).

In particular, there is a hard lower bound on the age of the snapshot that a joining node can start from. It must be at least as recent as the snapshot that the primary node started from, otherwise the primary will return a ``StartupSeqnoIsOld`` error to the joining node.

The join response includes snapshot verification material when available: a trusted service identity and its COSE endorsement chain to historical snapshot signers.
The joiner uses this material to authenticate the receipt of its local or fetched snapshot before installing any snapshot state, and checks that the snapshot's sequence number matches the one advertised during join.
During public recovery, the trust anchor is the configured previous service identity, not the recovering service's new identity: the authenticated join response conveys that anchor, while the endorsements connect it to older identities.
The recovering node retains the endorsements needed for its startup snapshot and the recovered suffix, and public-only joiners retain the supplied material so that they can serve it if elected primary.
The joiner does not need its own copy of the historical ledger to verify these endorsements.
For live joins from historical snapshots, the joinee returns HTTP 503 while its identity history is still loading, and the joiner retries using its configured join retry interval.
Downloaded snapshots remain in memory until their receipts have been authenticated, and are only then written to the snapshots directory.

The receipts of a snapshot are not signed as a whole, so its ``PQ`` receipt can be removed without invalidating the ``CLASSICAL`` one.
The join response therefore includes the ML-DSA service identity and its endorsement chain only if the service which wrote the snapshot at the joiner's sequence number had an ML-DSA identity which that chain reaches back to, and the joiner then requires the ``PQ`` receipt:

.. mermaid::

    sequenceDiagram
        participant Joiner
        participant Joinee

        Joiner->>Joinee: Join request (startup_seqno of its snapshot)
        alt the service had an ML-DSA identity at startup_seqno
            Joinee-->>Joiner: CLASSICAL identity and endorsements, PQ identity and endorsements
            Note over Joiner: Verify the CLASSICAL receipt
            Note over Joiner: Reject the snapshot if it has no PQ receipt
            Note over Joiner: Verify the PQ receipt
        else it had none, or the joinee does not know
            Joinee-->>Joiner: CLASSICAL identity and endorsements
            Note over Joiner: Verify the CLASSICAL receipt
            Note over Joiner: A PQ receipt, if any, is not verified
        end

A service has its ML-DSA identity from the transaction which created it, so the joinee of an open service knows whether the snapshot has a ``PQ`` receipt.
A recovering node only knows from the start of the oldest service that the ``PQ`` endorsements it retained reach back to, or from its own startup snapshot if the previous service signed that directly; it does not include the ML-DSA identity for older snapshots, and never does without ``command.recover.previous_pq_service_identity_file``.
A public-only joiner which is elected primary includes it from its own startup snapshot.

This verification material is optional for compatibility with older joinees.
If it is absent, a fetched snapshot's receipt must be signed directly by the configured service identity, while local snapshots retain the legacy validation path.
Private-state deserialisation additionally authenticates the snapshot using AEAD once the required ledger secrets are available.

.. warning:: The primary serves its newest committed snapshot without verifying it, and a joining node discards a fetched snapshot which fails verification and requests it again on its next join attempt.
    A snapshot written by a 6.x or earlier release in the primary's ``snapshots.directory`` therefore prevents nodes from joining until a newer snapshot exists.
    Remove such snapshots before upgrading, or create a new one with :http:POST:`/node/snapshot:create`.
    A recovering node skips such snapshots and recovers from an older one or from the ledger.

The following flowchart summarises the join procedure when ``command.join.fetch_recent_snapshot`` is enabled:

.. mermaid::

  flowchart TD
        startup["Startup"]
    
        select.init_assign("startup_seqno = 0")
        select.next_local["Choose highest local snapshot file A-B.committed"]
        select.verify{"Validate snapshot"}
        select.valid("startup_seqno = A")
        select.delete("Delete invalid snapshot")
    
        test_mode{"mode?"}
    
        join.complete("Joined")
        join.failure["Join failure"]
        join.redirect("target_rpc_address = response.headers['Location']")
        join.response{"Response type?"}
        join.send("Send join request to target_rpc_address, including startup_seqno")
        join.timeout("Timeout")
        
        fetch.apply("startup_seqno = A")
        fetch.begin("peer_address = target_rpc_address")
        fetch.redirect("peer_address = response.headers['Location']")
        fetch.response{"Response type?"}
        fetch.send("{peer_address} GET /snapshot?since={startup_seqno}")
        fetch.fetch("{peer_address} GET /snapshot/{snapshot_name}")
        fetch.verify{"Validate snapshot"}
    
        recovery.process("Complete recovery")
        recovery.public("Deserialise snapshot public state")
    
        postjoin.service_open{"Service open?"}
        postjoin.public("Deserialise snapshot public state")
    
        wait_for_open("Wait for service to open")
        secrets_available("Deserialise snapshot private state")
        done["Done"]
    
        startup --> select.init_assign
        subgraph Select local snapshot
            select.init_assign --> select.next_local
            select.next_local --> select.verify
            select.verify -->|Valid| select.valid
            select.verify -->|Invalid| select.delete
            select.delete --> select.next_local
        end
        select.valid --> test_mode
        select.next_local -->|No more snapshots| test_mode
    
        test_mode -->|mode == Join| join.send
        subgraph Join
            join.timeout -.-> join.send
            join.send -->|Response received| join.response
            join.response -->|200 OK| join.complete
            join.response -->|30x Redirect| join.redirect
            join.redirect --> join.send
    
            join.response -->|StartupSeqnoIsOld| fetch.begin
            subgraph FetchSnapshot
                fetch.begin --> fetch.send
                fetch.send -->|Response received| fetch.response
                fetch.response -->|2xx Success| fetch.fetch
                fetch.fetch --> fetch.verify
                fetch.verify -->|Valid| fetch.apply
                fetch.response -->|30x Redirect| fetch.redirect
                fetch.redirect --> fetch.send
            end
            fetch.apply --> join.timeout
            fetch.verify -->|Invalid| join.timeout
            fetch.send -.-> join.timeout
            fetch.response -->|Other error| join.timeout
    
            join.response -.->|Timeout| join.timeout
        end
        join.response -->|Other error| join.failure
    
        join.complete --> postjoin.service_open
    
        subgraph PostJoin
            postjoin.service_open -->|No| postjoin.public
        end
        postjoin.service_open -->|Yes| secrets_available
        postjoin.public --> wait_for_open
    
        test_mode -->|mode == Recovery| recovery.public
        subgraph Recovery
            recovery.public -.-> recovery.process
        end
        recovery.process -.-> wait_for_open
    
        wait_for_open --> secrets_available
        secrets_available --> done

Historical Transactions
~~~~~~~~~~~~~~~~~~~~~~~

Nodes that started from a snapshot can still process historical queries if the historical ledger files (i.e. the ledger files preceding the snapshot) are made accessible to the node via the ``ledger.read_only_directories`` configuration option. Although the read-only ledger directory must be specified to the node on start-up, the historical ledger file contents can be copied to this directory `after` the node is started (see :ref:`operations/data_persistence:Data Persistence`).

Before these ledger files are present the node will be functional, participating in consensus and able to accept new transactions, but historical queries targeting the missing entries will permanently stall. Calls to the historical query APIs will return loading responses, as these APIs do not currently distinguish between temporarily missing and permanently missing files. It is the responsibility of the operator to ensure that the ledger files visible to all nodes are complete, including back-filling missing files when required.

Invariants
----------

1. To facilitate audit and verification of the integrity of the ledger, completed ledger files always end on a signature transaction.

2. For operator convenience, all committed ledger files (``.committed`` suffix) are the same on all up-to-date nodes. More precisely, among up-to-date nodes:

- Committed ledger files start and end at the same ``seqno``.
- Committed ledger files with the same name are byte-identical.

3. Snapshots are always generated for the ``seqno`` of a signature transaction (but not all signature transactions trigger the generation of snapshot).

4. When a snapshot is generated, it must coincide with the end of a ledger file. Since a node can join using solely a snapshot, the first ledger file on that node will start just after the ``seqno`` of the snapshot. By 2., all nodes must have the same ledger files, so the generation of that snapshot on the primary must trigger the creation of a new ledger file starting at the next ``seqno`` to ensure the primary's ledger files are consistent with the joining node's files.

Periodic File Cleanup
---------------------

Both snapshot and committed ledger chunk retention are managed by a single periodic cleanup cycle, controlled by the ``files_cleanup`` configuration section. The cleanup interval is set by ``files_cleanup.interval`` (default: ``30s``). On each cycle, the node checks whether committed snapshots or committed ledger chunks exceed their configured retention limits (``files_cleanup.max_snapshots`` and ``files_cleanup.max_committed_ledger_chunks`` respectively) and deletes the oldest files that qualify for removal.

Snapshots qualify for removal if their number is in excess of the limit, starting from the ones with the lowest sequence numbers.

Ledger chunks qualify for removal if their number is in excess of the limit, and if two other conditions apply. First, there must be at least one identical file in a read only ledger directory (contents are captured in a SHA-256 digest and compared). Second, as a safety measure, ledger chunks whose entries extend to or beyond the sequence number of the newest committed snapshot never qualify. This ensures that a complete ledger history is always available from the newest snapshot onwards, which is required for disaster recovery.

If no committed snapshots exist, no ledger chunks are protected by this rule, but the existing backup-verification requirement still applies.

Only one cleanup cycle can run at a time. If a cleanup task is still in progress when the next timer fires, the new cycle is skipped and a failure-level log message is emitted. This prevents overlapping cleanup operations, which could be wasteful, cause contention on the filesystem and produce spurious failures in the log. Under normal conditions each cleanup cycle completes well within the configured interval, so skipped cycles indicate that the interval may be too short or the node has an unusually large number of files to process.
