7.x to 8.x Migration Guide
========================================

This page describes how application developers and operators can prepare for the transition from CCF 7.x to 8.x.

.. note::

    This guide is being developed ahead of 8.0. The removals described below are planned for 8.0; deprecated features remain available in 7.x.

Proposal replay protection
--------------------------

Before introducing an 8.x primary, ensure every remaining 7.x node runs a release with the proposal replay bridge.
Node-to-node TLS support alone does not satisfy this requirement.

Before upgrading or recovering, check ``ledger.max_transaction_size``.
The per-key deletions from both replay windows and all writes for the new proposal must fit in one transaction.

If the legacy replay window is non-empty, the first successful proposal submission on an 8.x primary must have a ``ccf.gov.msg.created_at`` strictly greater than every timestamp in both replay windows.
If the request returns ``ProposalCreatedTooLongAgo``, sign it again with a timestamp greater than the bound in the error message.

That submission clears both windows and records only the new proposal in ``public:ccf.gov.cose_recent_proposals_v2`` in the same transaction.
No governance action is required and existing proposal IDs remain valid.
Subsequent proposals use only the v2 window, even if a transition 7.x node becomes primary again.
The normal timestamp rule applies: the timestamp must be greater than or equal to the median of the v2 window.

Request Forwarding
------------------

Removal of request forwarding between nodes is planned for 8.0. Migrate applications and deployments to HTTP redirection while still running 7.x.

This requires changes to RPC interface configuration, endpoint definitions, and client redirect handling. See :doc:`fwd_to_redirect` for configuration examples, endpoint strategy mappings, and authentication considerations.

Snapshot Verification on Join
-----------------------------

New joiners require snapshot verification material in trusted join responses, including when joining without a snapshot.
They cannot complete a join to older joinees that omit this material; disabling snapshot fetching or supplying a local snapshot does not restore compatibility.
Consequently, a direct rolling upgrade from such versions is not supported.
A compatible intermediate release must supply the material before introducing new joiners, or operators must use :doc:`disaster recovery </operations/recovery>` instead.
This receiving-side requirement does not change whether an older joiner is accepted by a newer joinee.
See :ref:`operations/ledger_snapshot:Join or Recover From Snapshot` for the required fields and verification procedure.

Node-to-Node TLS
----------------

CCF 7.0.31 and later 7.x releases support opt-in TLS alongside legacy channels.
CCF 8.0 requires TLS and removes legacy non-TLS channels and their listener.
``network.node_to_node_tls_interface`` is required; the obsolete ``network.node_to_node_interface`` field is ignored without parsing its value.
First upgrade every node to a TLS-capable bridge release.
TLS endpoint metadata alone does not establish support: 7.0.30 and earlier 7.x releases may preserve the field without creating a TLS listener.
Only TLS-capable nodes should advertise TLS endpoints: do not configure ``node_to_node_tls_interface`` on pre-bridge releases, which preserve the field but do not open a TLS listener.
Then replace nodes with the TLS-capable bridge release, explicitly configuring both endpoints and permitting network access to both.
TLS is exercised between dual-enabled nodes while pairs involving legacy-only nodes continue using legacy channels.

Before upgrading to 8.0, inspect each trusted node's recorded network information through ``GET /node/network/nodes`` and verify its TLS published endpoint is present and reachable.
An older primary may have dropped the TLS field from a joining node's metadata.
Upgrading that primary or changing local configuration alone does not repair previously recorded metadata: replace the affected node through a metadata-aware primary.
Do not introduce 8.0 nodes until all required peers advertise usable TLS endpoints.
On 8.0 nodes, configure only the TLS endpoint and permit access to its port.
The resolved node address file contains only ``node_to_node_tls_interface``; update consumers that read the former ``node_to_node_interface`` key.
See :doc:`/operations/configuration` for the opt-in configuration.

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

Removed Deprecated C++ Headers and APIs
---------------------------------------

The following public C++ headers and compatibility APIs, deprecated in 7.x or earlier, have been removed in 8.0:

.. list-table::
   :header-rows: 1

   * - Removed in 8.0
     - Replacement
   * - ``ccf/node/cose_signatures_config.h``
     - ``ccf/cose_signatures_config.h``
   * - ``ccf/service/reconfiguration_type.h``
     - ``ccf/reconfiguration_type.h``
   * - ``ccf/pal/locking.h`` (``ccf::pal::Mutex``, ``MutexGuard``, ``ConditionVariable``)
     - ``ccf/ds/locking.h`` (``ccf::ds::Mutex``, ``MutexGuard``, ``ConditionVariable``)
   * - ``ccf/pal/mem.h`` (``ccf::pal::safe_memcpy``)
     - ``std::memcpy`` from ``<cstring>``
   * - ``ccf/endpoints/authentication/js.h`` (``auth_policies_by_name``, ``get_policy_by_name``, ``get_policy_name_from_ident``, ``instantiate_authn_policies``)
     - Extensible registries in ``ccf/js/registry.h``
   * - ``ccf::BaseEndpointRegistry::get_untrusted_host_time_v1()``
     - Standard C/C++ time APIs (such as ``std::chrono::system_clock::now()`` or ``std::timespec_get()``)
   * - ``ccf::AttestationProvider::get_snp_attestation()``
     - ``ccf::AttestationProvider::get_snp_attestation_report()``
   * - ``ccf::pal::snp::Attestation``, its wire-layout sub-structs (``Signature``, ``SignatureAlgorithm``, ``GuestPolicy``, ``Flags``, ``PlatformInfo``), ``make_endorsement_endpoint_configuration(const Attestation&, ...)``, ``AttestationInterface::get()``, and ``ccf::pal::snp::ioctl6::{AttestationResp, PaddedAttestationResp, GuestRequestAttestation}``
     - ``ccf::pal::snp::AttestationReport``, ``ccf::pal::snp::parse_attestation_report_unverified()``, ``ccf::pal::snp::AttestationInterface::get_raw()``, and ``make_endorsement_endpoint_configuration(const AttestationReport&, ...)``
   * - ``ccf::pal::snp::amd_root_signing_keys``, ``AmdRootSigningKey``, and ``amd_{milan,genoa,turin}_root_signing_public_key``
     - TAV verifies AMD root signing keys internally during ``ccf::pal::verify_snp_attestation_report()`` and ``ccf::pal::verify_snp_attestation_report_and_get()``
   * - Unused legacy aliases ``ccf::historical::CheckAvailability``, ``ccf::OpenIDJWKMetadataLegacy``, and ``ccf::JwtPublicSigningKeysMetadataLegacy``
     - ``ccf::historical::CheckHistoricalTxStatus``, ``ccf::OpenIDJWKMetadata``, and ``ccf::JwtPublicSigningKeysMetadata``
   * - Unused SGX symbols ``ccf::pal::sgx_attestation_report_data_size``, ``ccf::pal::SgxAttestationReportData``, ``ccf::pal::schema_name(const SgxAttestationMeasurement*)``, ``ccf::pal::Platform::SGX``, and ``ccf::JwtIssuerKeyFilter``
     - None; Intel SGX is no longer supported. Use SNP or Virtual attestation types instead.
   * - ``ccf::crypto::ECKeyPair::derive_shared_secret()``
     - None; use OpenSSL ``EVP_PKEY_derive()`` directly if ECDH shared-secret derivation is needed.

Removed Deprecated Python SDK Compatibility APIs
------------------------------------------------

The deprecated ``ccf.cose.verify_receipt`` function has been removed.
Use :py:func:`ccf.receipt.verify_cose` instead.

The deprecated compatibility re-exports on ``ccf.ledger`` (``COSE_SIGNATURE_TX_TABLE_NAME``, ``SIGNATURE_TX_TABLE_NAME``, ``WELL_KNOWN_SINGLETON_TABLE_KEY``, ``InvalidRootException``, ``InvalidRootSignatureException``, ``InvalidRootCoseSignatureException``, ``UntrustedNodeException``, and ``spki_from_cert``) have also been removed.
Import them from :py:mod:`ccf.signatures` instead.

The unused ``ccf.ledger.CommitIdRangeException`` exception class (which was never raised) and ``ccf.read_ledger.fmt_hex`` helper function have been removed.
Use ``bytes.hex()`` directly in place of ``ccf.read_ledger.fmt_hex``.

ML-DSA Service Identity
-----------------------

A service started or recovered by an 8.x node gets an ML-DSA service identity in addition to its classical one: an ML-DSA service certificate, stored as ``pq_cert`` in ``public:ccf.gov.service.info`` and returned by :http:GET:`/node/network`, with the parameter set chosen by ``command.start.service_mldsa_parameter_set`` or ``command.recover.service_mldsa_parameter_set`` (default ``ML-DSA-65``).
Its public key is published in the same transaction as the ``PQ`` entry of :ref:`audit/builtin_maps:``service.signing_identities```.
Nodes that join a service never create one.

- A live code upgrade does not create it.
  Joining nodes only receive the identity the service already has, so a 7.x service upgraded to 8.x nodes remains classical-only.
  The experimental ``activate_pq_service_identity`` proposal tests ML-DSA-65 activation after upgrading to a single 8.x node.
  Do not use it in production: nodes cannot join after activation and recovery does not continue the new endorsement chain.
- Starting a new service or recovering an existing one on an 8.x node always creates it.
  Recovery remains the supported way to give an existing service an ML-DSA identity.
- 7.x runs on Azure Linux 3 with OpenSSL 3.3 and never creates an ML-DSA identity; 8.x requires OpenSSL 3.5 or newer and is built for Azure Linux 4 only, and running 7.x on OpenSSL 3.5 is unsupported.
- Once a service has an ML-DSA identity, every node must be able to hold it.
  Join requests from 7.x nodes are rejected with ``400 Bad Request`` before the node is recorded.
  Rolling such a service back to 7.x nodes is therefore impossible by joining and unsupported by disaster recovery: 7.x nodes recover the ledger, and the recovered service silently loses its ML-DSA identity.
  Plan the recovery that introduces the identity for after the live upgrade has completed and been validated.
- Every signature transaction of a service with an ML-DSA identity carries an ML-DSA COSE signature next to the classical one, and nodes verify both when they replay the ledger (see :ref:`audit/builtin_maps:``cose_signatures```).
- The ML-DSA service certificate is renewed by the ``set_pq_service_certificate_validity`` proposal of the 8.x default constitution (see :ref:`governance/common_member_operations:Renewing ML-DSA Service Certificate`).
  A recovery keeps the constitution stored in the ledger, so under a 7.x or custom constitution the ML-DSA certificate expires after ``initial_service_certificate_validity_days``.
  After the recovery that introduces the identity and before the first renewal, install the 8.x default constitution with ``set_constitution``, or port its ``set_pq_service_certificate_validity`` action into the custom constitution.
- When a service with an ML-DSA identity opens, it endorses the ML-DSA identity of the previous service with its own, as it does for the classical identity (see :ref:`audit/builtin_maps:``previous_service_identity_endorsement```).
  A service whose previous service had no ML-DSA identity, such as the one that introduces it, endorses its own ML-DSA identity, which starts the chain.
- Nodes fetch and validate the ML-DSA endorsement chain with the classical one, and applications read the endorsement chain and trusted keys of either identity type through :cpp:class:`ccf::NetworkIdentitySubsystemInterface`.
- Each transaction signed by a service with an ML-DSA identity also has an ML-DSA COSE receipt, returned by ``GET /node/receipt/cose`` with ``identity_type=PQ``, which is trusted across recoveries through the chain of ML-DSA endorsements (see :ref:`use_apps/verify_tx:COSE Receipt Verification`).
  Without ``identity_type`` the endpoint returns the classical receipt, but this default may change in a future release.
  Clients should set ``identity_type=CLASSICAL`` or ``identity_type=PQ`` explicitly.

Signature-Transaction Tables
----------------------------

From CCF 8.0, ``public:ccf.internal.signatures``, ``public:ccf.internal.cose_signatures`` and ``public:ccf.internal.tree`` are inaccessible in live transactions across C++, Rust and JavaScript application and governance contexts.
Use historical KV views, :doc:`receipt APIs </use_apps/rpc_api>` or :doc:`offline ledger parsing </audit/python_library>` instead; see :ref:`audit/read_write_restrictions:Signature-Transaction Tables` and :ref:`build_apps/kv/kv_how_to:Signature Metadata`.

- Custom constitutions based on releases before 7.0.17 that read ``public:ccf.internal.signatures`` or ``public:ccf.internal.cose_signatures`` when adding or resetting a member must remove those reads and use the :ref:`state-digest update and acknowledgement workflow <governance/adding_member:Activating a New Member>`.
- :http:GET:`/node/state` is now non-transactional: it no longer returns the ``x-ms-ccf-transaction-id`` header, and it is served before the KV store is ready, including throughout public ledger recovery and snapshot installation.
