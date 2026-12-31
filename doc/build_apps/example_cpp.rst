C++ Application
===============

The repository contains a C++ implementation of a simple example application for logging, located in the :ccf_repo:`samples/apps/logging/` folder.
It is meant to serve as a template for building more useful applications and to showcase core features.
This page walks through that sample, and describes how to build and package a C++ application.

Logging Sample Overview
~~~~~~~~~~~~~~~~~~~~~~~

The logging application stores log messages, identified by an integer ``id``, in two key-value maps: a private ``records`` map, whose contents are encrypted on the ledger, and a public ``public:records`` map, whose contents are written to the ledger in the clear.

The core of the application is made up of the following endpoints:

- :http:POST:`/app/log/private` and :http:POST:`/app/log/public`, which write a private or public log message with a given ``id``, for example:

  .. code-block:: json

      {
          "id": 42,
          "msg": "A sample private log message"
      }

  Private messages are encrypted on the ledger, and are only readable by nodes on the network.
  Public messages are not encrypted, and are readable by anyone with access to the ledger.

- :http:GET:`/app/log/private` and :http:GET:`/app/log/public`, which retrieve the log message with the ``id`` given as a query parameter (for example ``/app/log/private?id=42``), as written by a previous ``POST`` call.

- :http:DELETE:`/app/log/private` and :http:DELETE:`/app/log/public`, which remove the log message with the ``id`` given as a query parameter.

- :http:GET:`/app/log/private/count` and :http:GET:`/app/log/public/count`, which return the number of messages currently stored in each map.

Most of these endpoints also accept an optional ``scope`` query parameter, which stores and reads messages in a separate map (for example ``records-<scope>``) instead of the default one.

The application also contains further endpoints which demonstrate other CCF features, such as historical queries, receipts, indexing, custom authentication policies, and COSE signed statements.
These are described in the sections below, and the full API is listed in :doc:`example_rpc_api`.

.. toctree::
   :hidden:

   example_rpc_api

Application Interface
~~~~~~~~~~~~~~~~~~~~~

A C++ application exposes itself to CCF by implementing:

.. literalinclude:: ../../include/ccf/app_interface.h
    :language: cpp
    :start-after: SNIPPET_START: app_interface
    :end-before: SNIPPET_END: app_interface
    :dedent:

The Logging example application simply has:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: app_interface
    :end-before: SNIPPET_END: app_interface
    :dedent:

.. note::

    :cpp:type:`ccf::kv::Map` tables are the only interface between CCF and the replicated application, and the sole mechanism for it to have distributed state.

    The Logging application keeps its state in a pair of tables, one containing private encrypted logs and the other containing public unencrypted logs. Their type is defined as:

    .. literalinclude:: ../../samples/apps/logging/logging.cpp
        :language: cpp
        :start-after: SNIPPET: table_definition
        :lines: 1
        :dedent:

    These tables are then accessed by type and name:

    .. literalinclude:: ../../samples/apps/logging/logging.cpp
        :language: cpp
        :start-after: SNIPPET: public_table_access
        :end-before: SNIPPET_END: public_table_access
        :dedent:

    .. literalinclude:: ../../samples/apps/logging/logging.cpp
        :language: cpp
        :start-after: SNIPPET: private_table_access
        :end-before: SNIPPET_END: private_table_access
        :dedent:

Custom HTTP errors
~~~~~~~~~~~~~~~~~~

Override ``EndpointRegistry::get_error_encoder`` to select an error format by RPC interface name at startup, before ``init_handlers()`` runs.
On the ``cbor_errors`` interface, the logging sample returns Concise Problem Details as required by `RFC 10103 Section 2 <https://www.rfc-editor.org/rfc/rfc10103.html#section-2>`_ and keeps the defaults on other interfaces.
It uses ``<tav/cbor.hpp>`` to encode the error code as the title (integer key ``-1``) and the message as the detail (integer key ``-2``), both as CBOR text strings:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: error_encoder
    :end-before: SNIPPET_END: error_encoder
    :dedent:

The encoder receives the HTTP status, error code and message, and returns only a content type and body.
It can run concurrently and before authentication or even request parsing completes, so it must not rely on a request context or transaction.
CCF preserves the status and other headers, such as ``WWW-Authenticate`` and ``Retry-After``.
If the encoder throws, CCF logs the failure and returns the original error as OData JSON.
The choice applies to request limits and local ``RpcContext::set_error`` calls, including those on node and governance endpoints, so use a dedicated interface when clients require different formats.
Responses explicitly constructed by an application and responses already encoded by a forwarding target are not rewritten.
Return ``nullptr`` for the existing defaults, including OData JSON with authentication details.

Application Endpoints
~~~~~~~~~~~~~~~~~~~~~

The implementation of :cpp:func:`ccf::make_user_endpoints()` should return a subclass of :cpp:class:`ccf::endpoints::EndpointRegistry`, containing the endpoints that constitute the app.

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET: inherit_frontend
    :lines: 1
    :dedent:

The logging app defines :cpp:class:`ccf::LoggerHandlers`, which creates and installs handler functions or lambdas for several different HTTP endpoints. Each of these functions takes as input the details of the current request (such as the URI which was called, the query string, the request body), interacts with the KV tables using the given :cpp:class:`ccf::kv::Tx` object, and returns a result:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: record
    :end-before: SNIPPET_END: record
    :dedent:

This example uses the ``json_adapter`` wrapper function, which handles parsing of a JSON params object from the HTTP request body.

Each function is installed as the handler for a specific HTTP resource, defined by a verb and URI:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: install_record
    :end-before: SNIPPET_END: install_record
    :dedent:

This example installs at ``"/app/log/private", HTTP_POST``, so will be invoked for HTTP requests beginning :http:POST:`/app/log/private`.

The return value from ``make_endpoint`` is an ``Endpoint&`` object which can be used to alter how the handler is executed. For example, the handler for :http:POST:`/app/log/private` shown above sets a `schema` declaring the types of its request and response bodies. These will be used in calls to the :http:GET:`/app/api` endpoint to populate the relevant parts of the OpenAPI document. That OpenAPI document in turn is used to generate the entries in this documentation describing :http:POST:`/app/log/private`.

There are other endpoints installed for the URI path ``/app/log/private`` with different verbs, to handle :http:GET:`GET </app/log/private>` and :http:DELETE:`DELETE </app/log/private>` requests. Requests with those verbs will be executed by the appropriate handler. Any other verbs, without an installed endpoint, will not be accepted - the framework will return a ``405 Method Not Allowed`` response.

To process the raw body directly, a handler should use the general lambda signature which takes a single ``EndpointContext&`` parameter. Examples of this are also included in the logging sample app. For instance the ``log_record_text`` handler takes a raw string as the request body:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: log_record_text
    :end-before: SNIPPET_END: log_record_text
    :dedent:

Rather than parsing the request body as JSON and extracting the message from it, in this case `the entire body` is the message to be logged, and the ID to associate it with is passed as a request header. This requires some additional code in the handler, but provides complete control of the request and response formats.

This general signature also allows a handler to see additional caller context. An example of this is the ``log_record_prefix_cert`` handler:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: log_record_prefix_cert
    :end-before: SNIPPET_END: log_record_prefix_cert
    :dedent:

This parses the caller's TLS certificate, and prefixes the logged message with the ``Subject`` field extracted from this certificate.

If a handler makes no writes to the KV, it may be installed as read-only:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: install_get
    :end-before: SNIPPET_END: install_get
    :dedent:

This offers some additional type safety (accidental ``put``\s or ``remove``\s will be caught at compile-time) and also enables performance scaling since read-only operations can be executed on any receiving node, whereas writes must always be executed on the primary node.

API Schema
~~~~~~~~~~

Instead of taking and returning `nlohmann::json` objects directly, the endpoint handlers use a macro-generated schema and parser converting compliant requests into a PoD C++ object:

.. literalinclude:: ../../samples/apps/logging/logging_schema.h
    :language: cpp
    :start-after: SNIPPET_START: macro_validation_macros
    :end-before: SNIPPET_END: macro_validation_macros
    :dedent:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: macro_validation_record
    :end-before: SNIPPET_END: macro_validation_record
    :dedent:

This produces validation error messages with a low performance overhead, and ensures the schema and parsing logic stay in sync, but is only suitable for simple schema - an object with some required and some optional fields, each of a supported type.

Applications that explicitly validate JSON Schema can also use the exported `Valijson <https://github.com/tristanpenman/valijson>`_ headers.
Valijson 1.1.5 adds ``json-pointer``, ``relative-json-pointer``, and ``regex`` formats, fixes nested ``propertyNames``, and rejects non-four-digit years in ``date``/``date-time`` and leading zeros in IPv4 addresses embedded in ``ipv6``.
The ``regex`` format is enforced only when ``VALIJSON_USE_EXCEPTIONS=1`` is defined before including Valijson headers; otherwise it remains permissive.

Authentication
~~~~~~~~~~~~~~

Each endpoint must provide a list of associated authentication policies in the call to ``make_endpoint``.
Inside the handler, the caller identity that was constructed by the accepting policy check can be retrieved with ``get_caller`` or ``try_get_caller``.
The latter should be used when multiple policies are present, to detect which policy accepted the request.
When multiple policies are listed, they are tested in-order, essentially saying that `any` of policy A `or` policy B `or` ... is acceptable.
To instead form a `conjunction` of policies, such that `all` policies must pass, you may combine them with the ``ccf::AllOfAuthnPolicy`` built-in policy.

For example in the ``/log/private`` endpoint above there is a single policy stating that requests must come from a known user cert, over mutually authenticated TLS.
This is one of several built-in policies provided by CCF.
These built-in policies will check that the caller's TLS cert is a known user or member identity, or that the request is HTTP signed by a known user or member identity, or that the request contains a JWT signed by a known issuer.
Additionally, there is an empty policy which accepts all requests, which should be used as the final policy to declare that the endpoint is optionally authenticated (either an earlier-listed policy passes providing a real caller identity, or the empty policy passes and the endpoint is invoked with no caller identity). 
To declare that an endpoint has no authentication requirements and should be accessible by any caller, use the special value ``no_auth_required``.

Applications can extend this system by writing their own authentication policies. There is an example of this in the C++ logging app. First it defines a type describing the identity details it aims to find in an acceptable request:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: custom_identity
    :end-before: SNIPPET_END: custom_identity
    :dedent:

Next it defines the policy itself. The core functionality is the implementation of the ``authenticate()`` method, which looks at each request and returns either a valid new identity if it accepts the request, or ``nullptr`` if it does not. In this demo case it is looking for a pair of headers and doing some validation of their values:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: custom_auth_policy
    :end-before: SNIPPET_END: custom_auth_policy
    :dedent:

Note that ``authenticate()`` is also passed a ``ReadOnlyTx`` object, so more complex authentication decisions can depend on the current state of the KV. For instance the built-in TLS cert auth policies are looking up the currently known user/member certs stored in the KV, which will change over the life of the service.

The final piece is the definition of the endpoint itself, which uses an instance of this new policy when it is constructed and then retrieves the custom identity inside the handler:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: custom_auth_endpoint
    :end-before: SNIPPET_END: custom_auth_endpoint
    :dedent:

Default Endpoints
~~~~~~~~~~~~~~~~~

The logging app sample exposes several built-in endpoints which are provided by the framework for convenience, such as :http:GET:`/app/tx`, :http:GET:`/app/commit`, and :http:GET:`/app/receipt`. It is also possible to write an app which does not expose these endpoints, either to build a minimal user-facing API or to re-wrap this common functionality in your own format or authentication. A sample of this is provided in ``samples/apps/nobuiltins``. Whereas the logging app declares a registry inheriting from :cpp:class:`ccf::CommonEndpointRegistry`, this app inherits from :cpp:class:`ccf::BaseEndpointRegistry` which does not install any default endpoints:

.. literalinclude:: ../../samples/apps/nobuiltins/nobuiltins.cpp
    :language: cpp
    :start-after: SNIPPET: registry_inheritance
    :lines: 1
    :dedent:

This app can then define its own endpoints from a blank slate. If it wants to provide similar functionality to the default endpoints, it does so using the APIs provided by :cpp:class:`ccf::BaseEndpointRegistry`. For instance to retrieve the hardware quote of the executing node:

.. literalinclude:: ../../samples/apps/nobuiltins/nobuiltins.cpp
    :language: cpp
    :start-after: SNIPPET_START: get_quote_api_v1
    :end-before: SNIPPET_END: get_quote_api_v1
    :dedent:

For JavaScript applications hosted by a custom C++ registry, see :ref:`build_apps/js_app_bundle:Custom C++ Registries` for selecting which default endpoints to expose.

Historical Queries
~~~~~~~~~~~~~~~~~~

This sample demonstrates how to define a historical query endpoint with the help of :cpp:func:`ccf::historical::read_only_adapter_v5`.
Most endpoints operate over the `current` state of the KV, but these historical queries operate over `old` state, specifically over the writes made by a previous transaction.
The adapter handles extracting the target :term:`Transaction ID` from the user's request, and interacting with the :ref:`Historical Queries API <build_apps/api:Historical Queries>` to asynchronously fetch this entry from the ledger.
The deserialised and verified transaction is then presented to the handler code below, which performs reads and constructs a response like any other handler.

To avoid client retries, the logging app uses :cpp:func:`ccf::historical::deferred_read_only_adapter` for ``GET /app/log/public/cose_receipt?wait=true``.
The default remains polling.
On a cache miss the node pauses only the requesting HTTP session and releases the transaction.
CCF ignores HTTP ``Upgrade`` requests and continues to process subsequent HTTP requests on the same connection.
While a reply is pending, CCF closes the connection if buffering further pipelined input would exceed 1 MiB on that connection or half the node's inbound budget across all waiting connections (8 MiB of 16 MiB).
Once the state and receipt are ready, the node authenticates the request again and invokes the handler with a fresh read-only transaction.
The timeout applies to receipt availability, not the time it takes to schedule the handler or wait for a subsequent consensus callback.
Retrieval failures before the deadline remain failures even if the handler runs later; failures at or after the deadline count as timeouts.
The transaction ID extractor runs again and must identify the same transaction.
The adapter does not fetch additional service identity endorsements and requires forwarding to be disabled.
The default error handler returns HTTP 504 on timeout and HTTP 500 on retrieval failure.

The handler passed to the adapter is very similar to a read-only endpoint definition, but receives a read-only :cpp:struct:`ccf::historical::State` rather than a transaction.

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: get_historical
    :end-before: SNIPPET_END: get_historical
    :dedent:

Indexing
~~~~~~~~

The historical endpoint described above must process each target transaction on a specific node, asynchronously, before the result can be served.
For some use cases, in particular where the response is repeated often rather than dynamically constructed, this may be extremely inefficient.
Instead, we would prefer to pre-process all committed transactions and construct an efficient index of their contents, geared towards responding to a known pattern of user queries.

For instance, if we want to list every value written to a specific key but know that writes are relatively rare, we could build an index of such writes.
When this historical query comes in, rather than fetching every transaction - to extract useful writes from a small fraction - the historical query endpoint can first ask the index which transactions should be processed and fetch only those.
If the response format is known, the index could even pre-construct the response itself.

In CCF, this is achieved by implementing an indexing :cpp:type:`ccf::indexing::Strategy`.
This is constructed on each node, inside its TEE, by processing every committed transaction in-order in the implementation of :cpp:func:`ccf::indexing::Strategy::handle_committed_transaction`.
The strategy can then return its aggregated results to the calling endpoint in whatever format is appropriate.
A :cpp:type:`ccf::indexing::Strategy` may offload partial results to disk to avoid infinite memory growth, via the automatically encrypted LFS (Large File Storage) system.
Since the indexing system and all the strategies it manages run entirely inside the node's TEE, this has the same trust guarantees as any other code running in the node - users can trust that the results are accurate and complete, and the query may process private data.

An example :cpp:type:`ccf::indexing::Strategy` is included in the logging app, to accelerate historical range queries.
This :cpp:type:`strategy <ccf::indexing::strategies::SeqnosByKey_Bucketed_Untyped>` records writes to keys in public tables and offloads completed non-empty buckets to authenticated disk storage.
Late first writes and gaps between writes do not create empty bucket files.

When using this strategy:

- Memory still grows with the number of distinct keys: each retains a current bucket and bucket manifest metadata, including up to 2 KiB of bucket numbers.
- Disk storage includes one manifest page per 256 completed non-empty buckets; queries for empty ranges may need additional metadata reads.
- Queries use inclusive ranges, limited by ``max_requestable_range()``.
  Retry ``nullopt`` results: fetching is asynchronous, and missing or corrupt required files trigger rebuilding rather than partial answers.
- Each node builds its own index and rebuilds it after restart.

In the endpoint handler, rather than requesting every transaction in the requested range, the node relies on its index to fetch only the `interesting` transactions; those which write to the target key:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: indexing_strategy_use
    :end-before: SNIPPET_END: indexing_strategy_use
    :dedent:

See the sample app for full details of how this strategy is installed and used, and :doc:`/architecture/indexing` for a description of the indexing system and the built-in strategies.

Receipts
~~~~~~~~

Historical state always contains a receipt. Users wishing to implement a receipt endpoint may return it directly, or include it along with other historical state in the response.

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: get_historical_with_receipt
    :end-before: SNIPPET_END: get_historical_with_receipt
    :dedent:

User-Defined Claims in Receipts
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A user wanting to tie transaction-specific values to a receipt can do so by attaching a claims digest to their transaction.
This is conceptually equivalent to getting a signature from the service for claims made by the application logic.

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: set_claims_digest
    :end-before: SNIPPET_END: set_claims_digest
    :dedent:

CCF will record this transaction as a leaf in the Merkle tree constructed from the combined digest of the write set, this ``claims_digest``, and the :term:`Commit Evidence`.

This ``claims_digest`` will be exposed in receipts under ``leaf_components``. It can then be revealed externally, or by the endpoint directly if it has been stored in the ledger. The receipt object deliberately makes the ``claims_digest`` optional, to allow the endpoint to remove it when the claims themselves are revealed.

Receipt verification can then only succeed if the revealed claims are digested and their digest combined into a ``leaf`` that correctly combines with the ``proof`` to form the ``root`` that the signature covers. Receipt verification therefore establishes the authenticity of the claims.

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: claims_digest_in_receipt
    :end-before: SNIPPET_END: claims_digest_in_receipt
    :dedent:

A client consuming the output of this endpoint must digest the claims themselves, combine the digest with the other leaf components (``write_set_digest`` and ``hash(commit_evidence)``) to obtain the equivalent ``leaf``. See :ref:`use_apps/verify_tx:Receipt Verification` for the full set of steps.

As an example, a logging application may register the contents being logged as a claim:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: record_public
    :end-before: SNIPPET_END: record_public
    :dedent:

And expose an endpoint returning receipts, with that claim expanded:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: get_historical_with_receipt
    :end-before: SNIPPET_END: get_historical_with_receipt
    :dedent:

Receipts from this endpoint will then look like:

.. code-block:: python

    {'msg': 'Public message at idx 5 [0]',
     'receipt': {'cert': '-----BEGIN CERTIFICATE-----\n'
                         'MIIBzzCCAVWgAwIBAgIRANKoegKBViucMxSPzftnDB4wCgYIKoZIzj0EAwMwFjEU\n'
                         'MBIGA1UEAwwLQ0NGIE5ldHdvcmswHhcNMjIwMzE1MjExODIwWhcNMjIwMzE2MjEx\n'
                         'ODE5WjATMREwDwYDVQQDDAhDQ0YgTm9kZTB2MBAGByqGSM49AgEGBSuBBAAiA2IA\n'
                         'BG+RJ5qNPOga8shCF3w64yija/ShW46JxrE0n9kDybyRf+L3810GjCvjxSpzTQhX\n'
                         '5WEF2dou1dG2ppI/KSNQsSfk081lbaB50NADWw+jDCtrq/fKuZ+w9wQSaoSvE5+0\n'
                         '1qNqMGgwCQYDVR0TBAIwADAdBgNVHQ4EFgQU7tFQR91U1EDhup1XPS3u0w5+R2Yw\n'
                         'HwYDVR0jBBgwFoAU3aI0vfJMBdWckvv9dKK2UzNCLU0wGwYDVR0RBBQwEocEfwAA\n'
                         'AYcEfxoNCocEfwAAAjAKBggqhkjOPQQDAwNoADBlAjAiOmvGpatg4Uq8phQkwj/p\n'
                         'Wj33fih6SUtRHOpdsIKvbV8TDNHRdSo1RKPArDd1w1wCMQDnw9zziS5G8qwvucP3\n'
                         'gn3htz+2ZPBJRr98AqmRNmgflhgqLQp+jAVPrJaWtD3fDpw=\n'
                         '-----END CERTIFICATE-----\n',
                 'leaf_components': {'commit_evidence': 'ce:2.25:54571ec6d0540b364d8343b74dff055932981fd72a24c1399c39ca9c74d2f713',
                                     'write_set_digest': '08b044fc5b0e9cd03c68d77c949bb815e3d70bd24ad339519df48758430ac0f7'},
                 'node_id': '95baf92969b4c9e52b4f8fcde830dea9fa0286a8c3a92cda4cffcf8251c06b39',
                 'proof': [{'left': '50a1a35a50bd2c5a4725907e77f3b1f96f1f9f37482aa18f8e7292e0542d9d23'},
                           {'left': 'e2184154ac72b304639b923b3c7a0bc04cecbd305de4f103a174a90210cae0dc'},
                           {'left': 'abc9bcbeff670930c34ebdab0f2d57b56e9d393e4dccdccf2db59b5e34507422'}],
                 'signature': 'MGUCMHYBgZ3gySdkJ+STUL13EURVBd8354ULC11l/kjx20IwpXrg/aDYLWYf7tsGwqUxPwIxAMH2wJDd9wpwbQrULpaAx5XEifpUfOriKtYo7XiFr05J+BV10U39xa9GBS49OK47QA=='}}
                 
Note that the ``claims_digest`` is deliberately omitted from ``leaf_components``, and must be re-computed by digesting the ``msg``.

Client-side Concurrency Control
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Clients of a CCF application submit transactions concurrently.
Single transactions are always handled atomically by the service, transparently for clients and for application writers. But some clients may wish to submit sequences of multiple, dependent transactions. For example:

1. Client reads value at key ``K``
2. Performs some client-side processing
3. Writes a new value at key ``K``, but only if the server-side value has not changed

Implementing `If-Match` and `If-None-Match` HTTP headers in endpoint logic is a common pattern for this use case. The following endpoints of the C++ logging app demonstrate this:

POST /app/log/public
~~~~~~~~~~~~~~~~~~~~

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: public_table_post_match
    :end-before: SNIPPET_END: public_table_post_match
    :dedent:

And before returning ``200 OK``:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: public_table_post_etag
    :end-before: SNIPPET_END: public_table_post_etag
    :dedent:

GET /app/log/public/{idx}
~~~~~~~~~~~~~~~~~~~~~~~~~

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: public_table_get_match
    :end-before: SNIPPET_END: public_table_get_match
    :dedent:

DELETE /app/log/public/{idx}
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: public_table_delete_match
    :end-before: SNIPPET_END: public_table_delete_match
    :dedent:

The framework provides a :cpp:class:`ccf::http::Matcher` class, which can be used to evaluate these conditions.

Deferring Response Until Commit
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

By default, CCF sends the HTTP response as soon as a transaction is locally committed (assigned a :term:`Transaction ID`), without waiting for it to be globally committed by consensus. This means a successful response indicates the transaction has been `accepted` but not yet `durably replicated` across the network. Clients that need stronger guarantees — for example, to know a write is durable before proceeding — can poll the ``/commit`` endpoint or the transaction status API.

CCF also supports deferring the HTTP response until the transaction reaches a terminal consensus state: either globally committed, or invalidated (e.g. due to a view change).
This is controlled per-request from within the endpoint handler by calling ``set_consensus_committed_function()`` on the RPC context, passing a callback that will be invoked once the transaction's fate is known.
Uncommitted transactions lost in an election are reported as invalid once the node observes a commit in a later view, even if that commit's sequence number is lower than the lost transaction's.
A local rollback alone is not sufficient to establish invalidation.

The simplest use is to unconditionally block:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: blocking_record
    :end-before: SNIPPET_END: blocking_record
    :dedent:

The ``default_respond_on_commit`` callback used here is defined in the sample apps (``samples/apps/common/default_on_commit.h``), not in the CCF public API. It simply returns the original response on commit, or replaces it with an error if the transaction was invalidated. The same file also contains ``make_respond_with_receipt_on_commit``, which constructs an inline COSE receipt at commit time. Applications should use these as reference implementations and write their own callbacks to suit their needs.

Because this is a runtime decision made inside the handler, the `same` endpoint can conditionally block based on query parameters, headers, or other request state. This is useful for APIs where some callers want the convenience of fire-and-forget while others need commit confirmation:

.. literalinclude:: ../../samples/apps/logging/logging.cpp
    :language: cpp
    :start-after: SNIPPET_START: optional_commit
    :end-before: SNIPPET_END: optional_commit
    :dedent:

The callback receives a ``CommittedTxInfo`` struct containing the ``TxID``, ``FinalTxStatus`` (``Committed`` or ``Invalid``), and — for write transactions — the ``write_set_digest``, ``commit_evidence``, and ``claims_digest`` needed to construct a receipt.

.. note::

    Read-only endpoints may also use this mechanism to confirm that their response reflects committed state. However, attempting to construct a receipt for a read-only transaction will fail with a ``500 Internal Server Error``, since read-only transactions do not produce the write set digest or commit evidence required for receipt construction.

Building
~~~~~~~~

.. note:: Before building a CCF application, make sure that CCF is installed (see :doc:`/build_apps/install_bin`).

Native applications are built into executables using the ``add_ccf_app`` function provided by CCF's ``cmake/ccf_app.cmake``; Rust applications use ``add_ccf_rust_app``, described in :doc:`example_rust`.

For example, for the ``js_generic`` JavaScript application:

.. literalinclude:: ../../CMakeLists.txt
    :language: cmake
    :start-after: SNIPPET_START: JS generic application
    :end-before: SNIPPET_END: JS generic application

A minimal standalone project which builds a C++ application against an installed CCF package is available in :ccf_repo:`tests/ccfapp/CMakeLists.txt`.
The `ccf-app-template <https://github.com/microsoft/ccf-app-template>`__ repository also contains a C++ sample app in its `cpp/ <https://github.com/microsoft/ccf-app-template/tree/main/cpp>`__ directory, with instructions to `build <https://github.com/microsoft/ccf-app-template#build-c-app>`__ and `run <https://github.com/microsoft/ccf-app-template#run-c-app>`__ it.

The resulting executable can be run in a local sandbox as described in :doc:`run_app`.
Unlike JavaScript applications, deploying a new version of a C++ application requires a :doc:`code upgrade </operations/code_upgrade>` of the nodes running it.

Packaging
~~~~~~~~~

To create distributable packages for your CCF application, create a ``cpack.cmake`` file that includes CCF's packaging configuration and add it to your ``CMakeLists.txt``.
See :ccf_repo:`tests/ccfapp/CMakeLists.txt` and :ccf_repo:`tests/ccfapp/cpack.cmake` for a complete working example.
