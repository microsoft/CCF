7.x to 8.x Migration Guide
========================================

This page describes how application developers and operators can prepare for the transition from CCF 7.x to 8.x.

.. note::

    This guide is being developed ahead of 8.0. The removals described below are planned for 8.0; deprecated features remain available in 7.x.

Request Forwarding
------------------

Removal of request forwarding between nodes is planned for 8.0. Migrate applications and deployments to HTTP redirection while still running 7.x.

This requires changes to RPC interface configuration, endpoint definitions, and client redirect handling. See :doc:`fwd_to_redirect` for configuration examples, endpoint strategy mappings, and authentication considerations.

Ringbuffer-Era Configuration
----------------------------------------

The ringbuffer has been removed. Replace its legacy configuration names with settings for the remaining ledger and node-to-node limits:

.. list-table::
   :header-rows: 1

   * - Legacy setting
     - Replacement
   * - ``memory.circuit_size``
     - ``ledger.max_pending_append_bytes``
   * - ``memory.max_msg_size``
     - ``ledger.max_read_size`` and ``node_to_node.max_message_size``
   * - ``memory.max_fragment_size``
     - None; this setting is ignored and should be removed.

The defaults remain 16MB for pending ledger appends and 64MB for each size limit. Configure the ledger read and node-to-node message limits independently.
See :doc:`/operations/configuration` for the setting descriptions and :doc:`/operations/resource_usage` for backlog threshold behavior.

Legacy fields remain accepted in 7.x and produce INFO deprecation notices at startup and with ``--check``. For each limit, an explicitly supplied new setting takes precedence over its legacy alias; otherwise the alias supplies the value, falling back to the default when neither is supplied.
Removal of the entire ``memory`` section is planned for 8.0. Migrate to the new settings on a 7.x release that supports them, then remove the ``memory`` section before upgrading to 8.x.

``ledger.max_read_size`` limits ledger-entry data bytes, including entry framing. No ringbuffer response metadata allowance is subtracted, even when using the legacy alias.
This increases the effective read budget by 2048 bytes compared with previous releases at the same configured size.
``ledger.max_transaction_size`` must not exceed this budget. The independent node-to-node limit includes message headers but excludes the 4-byte length prefix.

Outbound TLS Trust
------------------

CCF 8.x uses the node's system trust store for JWT key auto-refresh and verifies HTTPS connections to SEV-SNP endorsement servers using the same store.
An 8.x node ignores governance-managed CA bundles even if the service still uses a 7.x constitution.
If an issuer's private CA is trusted only through governance, refresh will fail when the first 8.x node becomes primary, and clients may lose access when the issuer rotates its signing keys.

1. Before the rolling upgrade, identify the CAs needed by your auto-refreshing issuers and any private HTTPS endorsement servers.
   Install them in every new node's trust store before starting the node, or use the ``SSL_CERT_FILE`` and ``SSL_CERT_DIR`` overrides described in :ref:`build_apps/auth/jwt:Setting up a token issuer with automatic key refresh`.
   Check from the new node environment that TLS verification succeeds for issuer discovery, JWKS and any configured HTTPS endorsement endpoints.
   On SEV-SNP, follow the :ref:`snp-outbound-tls-trust` guidance to restrict the overrides in the attested execution policy and protect the CA material from the untrusted host.
2. If your service relies on separate per-issuer CA bundles to isolate private CAs, update each affected issuer *before* joining the first 8.x node by passing both its existing ``ca_cert_bundle_name`` and ``ca_cert_fingerprints`` (a list of 64-character lowercase hex SHA-256 digests of the allowed root certificates from the node trust store) in ``set_jwt_issuer``.
   The default 7.x constitution preserves ``ca_cert_fingerprints`` in ``public:ccf.gov.jwt.issuers`` while 7.x nodes continue to verify against ``ca_cert_bundle_name``, and the first 8.x node immediately enforces ``ca_cert_fingerprints`` without an unpinned transition window.
   Custom 7.x constitutions that filter ``set_jwt_issuer`` arguments should pass ``ca_cert_fingerprints`` through before starting the rollout, or private CAs should enforce X.509 Name Constraints.
3. Keep the existing CA bundles and issuer ``ca_cert_bundle_name`` values while any 7.x node can still become primary.
   During the mixed-version rollout, continue to include the legacy bundle name (and ``ca_cert_fingerprints``, where used) when creating or updating auto-refreshing issuers.
   During this window, :http:GET:`/gov/service/jwk` returns ``caCertBundleName`` and ``caCertBundles`` from 7.x nodes, while 8.x nodes omit ``caCertBundleName`` and return an empty ``caCertBundles`` object even while legacy entries remain in the KV.
4. After retiring the 7.x nodes and confirming that an 8.x primary can refresh the issuers' keys, update the constitution and stop sending ``ca_cert_bundle_name`` in issuer proposals.
   If you also want to clear legacy entries from ``public:ccf.gov.tls.ca_cert_bundles``, run ``remove_ca_cert_bundle`` after retiring the 7.x nodes and before updating the constitution.

The same trust-store preparation applies to disaster recovery from a 7.x ledger or snapshot onto 8.x nodes: 8.x nodes ignore the recovered governance CA bundles even while the recovered 7.x constitution is still installed, so every recovering node must trust the required CAs at startup.

The public C++ header ``ccf/service/tables/cert_bundles.h`` (``ccf::CACertBundlePEMs`` and ``ccf::Tables::CA_CERT_BUNDLE_PEMS``) has been removed.

Public C++ Headers
------------------

Public header components (top-level directories and standalone headers under ``include/ccf/``) no longer depend on each other cyclically.
Several headers and functions moved to the component that owns them, without forwarding headers or aliases, so C++ applications must update their includes:

.. list-table::
   :header-rows: 1

   * - 7.x
     - 8.x
   * - ``ccf/tx.h``
     - ``ccf/kv/tx.h``
   * - ``ccf/endpoint.h``
     - ``ccf/endpoints/endpoint.h``
   * - ``ccf/endpoint_context.h``
     - ``ccf/endpoints/endpoint_context.h``
   * - ``ccf/common_auth_policies.h``
     - ``ccf/endpoints/common_auth_policies.h``
   * - ``ccf/crypto/base64.h``
     - ``ccf/ds/base64.h``
   * - ``ccf::crypto::b64_from_raw``, ``ccf::crypto::b64url_from_raw``, ``ccf::crypto::raw_from_b64`` and ``ccf::crypto::raw_from_b64url``
     - The same functions in ``ccf::ds``

Class and function names are otherwise unchanged.
``ccf/app_interface.h`` still provides the endpoint registry, authentication policies and transaction types.

Some headers no longer provide declarations that they did not use themselves.
Include the header that declares them instead:

.. list-table::
   :header-rows: 1

   * - Declarations
     - No longer provided by
     - Include
   * - ``ccf::kv::Map``, ``ccf::kv::Set``, ``ccf::kv::Value`` and their ``ccf::Service*`` aliases
     - ``ccf/kv/tx.h`` and ``ccf/crypto/sha256_hash.h``, and headers which obtained them from these, such as ``ccf/claims_digest.h``
     - ``ccf/service/map.h`` or the matching ``ccf/kv/`` header
   * - ``ccf::AbstractNodeContext``
     - ``ccf/indexing/strategies/seqnos_by_key_bucketed.h``
     - ``ccf/node_context.h``
   * - ``ccf::DID``, ``ccf::Feed`` and the UVM endorsements tables
     - ``ccf/pal/uvm_endorsements.h``
     - ``ccf/service/tables/uvm_endorsements.h``

The ``BlitSerialiser<ccf::crypto::Sha256Hash>`` specialisation now lives with its primary template in ``ccf/kv/serialisers/blit_serialiser.h``.
Applications that use it should include that header directly.

Applications can now include ``ccf/research/create_tx_claims_digest.h`` using only the installed SDK.

CCF's private headers are no longer installed under ``include/ccf/_private``, and the ``ccf`` CMake target no longer adds ``include/ccf`` to the include path.
Includes such as ``"ccf/_private/kv/kv_types.h"`` and ``"_private/kv/kv_types.h"`` therefore no longer resolve.
Replace ``ccf/_private/js/checks.h`` (or ``_private/js/checks.h``) with ``ccf/js/checks.h``.
Rename ``JS_CHECK_EXC``, ``JS_CHECK_SET`` and ``JS_CHECK_OR_THROW`` to ``CCF_JS_CHECK_EXC``, ``CCF_JS_CHECK_SET`` and ``CCF_JS_CHECK_OR_THROW`` respectively.

Public headers do not depend on private headers.
If your application or its tests still need a declaration that is only available in a private header, migrate to a public API or open an issue to request a supported replacement.

ML-DSA Service Identity
-----------------------

A service started or recovered by a node built with ML-DSA support (OpenSSL 3.5 or newer, the Azure Linux 4 builds of 8.x) gets an ML-DSA service identity in addition to its classical one: an ML-DSA service certificate, stored as ``pq_cert`` in ``public:ccf.gov.service.info`` and returned by :http:GET:`/node/network`, with the parameter set chosen by ``command.start.service_mldsa_parameter_set`` or ``command.recover.service_mldsa_parameter_set`` (default ``ML-DSA-65``).
Its public key is published in the same transaction as the ``PQ`` entry of :ref:`audit/builtin_maps:``service.signing_identities```.
Nodes that join a service never create one.

- A live code upgrade does not create it. Joining nodes only receive the identity the service already has, so a 7.x service upgraded to 8.x nodes keeps its classical identity only.
- Starting a new service or recovering an existing one on such a node always creates it. Recovery of a classical-only ledger is the way to give an existing service an ML-DSA identity.
- 7.x runs on Azure Linux 3 with OpenSSL 3.3 and never creates an ML-DSA identity; Azure Linux 4 with OpenSSL 3.5 is 8.x only, and running 7.x on OpenSSL 3.5 is unsupported.
- Once a service has an ML-DSA identity, every node must be able to hold it.
  Join requests from nodes built without ML-DSA support, including all 7.x nodes, are rejected with ``400 Bad Request`` before the node is recorded, and an 8.x node built without ML-DSA support aborts the recovery of a ledger whose service has one at the end of the public ledger.
  Rolling such a service back to 7.x nodes is therefore impossible by joining and unsupported by disaster recovery: 7.x nodes recover the ledger, and the recovered service silently loses its ML-DSA identity.
  Plan the recovery that introduces the identity for after the live upgrade has completed and been validated.
- Every signature transaction of a service with an ML-DSA identity carries an ML-DSA COSE signature next to the classical one, and nodes verify both when they replay the ledger (see :ref:`audit/builtin_maps:``cose_signatures```).
- The ML-DSA service certificate is renewed by the ``set_pq_service_certificate_validity`` proposal of the 8.x default constitution (see :ref:`governance/common_member_operations:Renewing ML-DSA Service Certificate`).
  A recovery keeps the constitution stored in the ledger, so under a 7.x or custom constitution the ML-DSA certificate expires after ``initial_service_certificate_validity_days``.
  After the recovery that introduces the identity and before the first renewal, install the 8.x default constitution with ``set_constitution``, or port its ``set_pq_service_certificate_validity`` action into the custom constitution.
- When a service with an ML-DSA identity opens, it endorses the ML-DSA identity of the previous service with its own, as it does for the classical identity (see :ref:`audit/builtin_maps:``previous_service_identity_endorsement```).
  A service whose previous service had no ML-DSA identity, such as the one that introduces it, endorses its own ML-DSA identity, which starts the chain.
- Nodes fetch and validate the ML-DSA endorsement chain with the classical one, and applications read it and the trusted ML-DSA keys through the ``_pq`` getters of :cpp:class:`ccf::NetworkIdentitySubsystemInterface`.
