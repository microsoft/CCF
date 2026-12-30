#!/usr/bin/env python3
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
import base64
import copy
import datetime
import http
import json
import os
import platform
import re
import shutil
from pathlib import Path

import cbor2
import ccf.cose
import ccf.ledger
import ccf.signatures
import infra.clients
import infra.crypto
import infra.e2e_args
import infra.github
import infra.interfaces
import infra.jwt_issuer
import infra.logging_app as app
import infra.network
import infra.node
import infra.platform_detection
import infra.proc
import infra.proposal
import infra.utils
import suite.test_requirements as reqs
from ccf.tx_id import TxID
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from e2e_logging import fetch_cose_receipt, test_random_receipts
from governance import (
    test_all_nodes_cert_renewal,
    test_pq_service_cert_renewal,
    test_service_cert_renewal,
)
from loguru import logger as LOG
from packaging.version import Version
from recovery import (
    PQ_IDENTITY_KEY,
    PREVIOUS_SERVICE_IDENTITY_ENDORSEMENT_TABLE,
    verify_cose_receipt_of_txid,
    verify_pq_endorsement_chain,
)

# Assumption:
# By default, this assumes that the local checkout is not a non-release branch (e.g. main)
# that is older than the latest release branch. This is to simplify the test, and assume
# that the latest release to test compatibility with is the latest available one.
# Use the CCF_LATEST_RELEASE_BRANCH_SUFFIX envvar below if this isn't the case.
ENV_VAR_LATEST_LTS_BRANCH_NAME = (
    "CCF_LATEST_RELEASE_BRANCH_SUFFIX"  # e.g. "release/1.x"
)

LOCAL_CHECKOUT_DIRECTORY = "."
FINAL_RELEASE_TAG = re.compile(r"^ccf-(\d+)\.0\.(\d+)$")

DEFAULT_NODE_CERTIFICATE_VALIDITY_DAYS = 365

# Releases before 7.0 write snapshots with JSON receipts, which later releases
# reject
FIRST_RELEASE_WITH_COSE_SNAPSHOT_RECEIPTS = "ccf-7.0.0"


# Releases before 8.0 are built without ML-DSA support
FIRST_MAJOR_VERSION_WITH_ML_DSA = 8
# Public key parameter of an AKP COSE_Key (RFC 9964)
COSE_KEY_AKP_PUB = -1
RECEIPT_TIMEOUT_S = 30

# Releases before 8.0 are only built for Azure Linux 3. They cannot run directly
# on later Azure Linux versions, where the cross-platform LTS workflow runs them
# in a matching container instead.
FIRST_MAJOR_VERSION_BUILT_FOR_AZURE_LINUX_4 = 8


def is_azure_linux_4_or_later():
    try:
        os_release = platform.freedesktop_os_release()
    except OSError:
        return False
    if os_release.get("ID") != "azurelinux":
        return False
    major_version = os_release.get("VERSION_ID", "").split(".")[0]
    return major_version.isdigit() and int(major_version) >= 4


def can_run_release_natively(tag, on_azure_linux_4=None):
    """
    Whether the published binaries of release `tag` can be executed directly on
    the distribution this test runs on, rather than in a container.
    """
    if on_azure_linux_4 is None:
        on_azure_linux_4 = is_azure_linux_4_or_later()
    if not on_azure_linux_4:
        return True
    return (
        infra.github.get_version_from_tag_name(tag).major
        >= FIRST_MAJOR_VERSION_BUILT_FOR_AZURE_LINUX_4
    )


def writes_cose_snapshot_receipts(version):
    return not infra.node.CCFVersion(version) < infra.node.CCFVersion(
        FIRST_RELEASE_WITH_COSE_SNAPSHOT_RECEIPTS
    )


def creates_pq_service_identity(version):
    """
    Whether nodes of `version`, None for the local checkout, give the services
    they start or recover an ML-DSA identity. Earlier releases are built
    without ML-DSA support, and joining nodes never create one, so a service
    only gets its ML-DSA identity when a later release starts or recovers it.
    """
    return (
        version is None
        or Version(infra.node.strip_version(version)).release[0]
        >= FIRST_MAJOR_VERSION_WITH_ML_DSA
    )


def public_key_der(cert_pem):
    return (
        x509.load_pem_x509_certificate(cert_pem.encode("ascii"))
        .public_key()
        .public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    )


def check_pq_service_identity(network, expected):
    """
    Check that the service has an ML-DSA identity if and only if `expected`:
    its certificate, published signing identity, ledger signature and
    endorsement are either all present or all absent. If present, the
    certificate, signing identity and endorsement are for the same key; the
    ledger signature is only verified by verify_ledger_pq_signatures.
    Returns the certificate of that identity, or None.
    """
    primary, _ = network.find_primary()
    pq_cert = network.get_pq_service_certificate(primary)
    assert (pq_cert is not None) == expected, (
        f"Expected the service to have an ML-DSA identity: {expected}, "
        f"got certificate: {pq_cert}"
    )
    for node in network.get_joined_nodes():
        assert (
            network.get_pq_service_certificate(node) == pq_cert
        ), f"Node {node.local_node_id} has another ML-DSA service certificate"

    public_state, _ = network.get_latest_ledger_public_state()
    service_info = json.loads(
        public_state[ccf.ledger.SERVICE_INFO_TABLE_NAME][
            ccf.signatures.WELL_KNOWN_SINGLETON_TABLE_KEY
        ]
    )
    assert service_info.get("pq_cert") == pq_cert, service_info
    # These tables are keyed by identity type, and nodes only ever write
    # their entries, never remove them, so the service never had an ML-DSA
    # identity if they have none
    pq_entries = {
        table: public_state.get(table, {}).get(PQ_IDENTITY_KEY)
        for table in (
            ccf.signatures.SIGNING_IDENTITIES_TABLE_NAME,
            ccf.signatures.COSE_SIGNATURE_TX_TABLE_NAME,
            PREVIOUS_SERVICE_IDENTITY_ENDORSEMENT_TABLE,
        )
    }
    for table, entry in pq_entries.items():
        assert (
            entry is not None
        ) == expected, f"Expected a PQ entry in {table}: {expected}, got: {entry}"
    if not expected:
        return None

    pq_key = x509.load_pem_x509_certificate(pq_cert.encode("ascii")).public_key()
    signing_identity = json.loads(
        pq_entries[ccf.signatures.SIGNING_IDENTITIES_TABLE_NAME]
    )
    assert signing_identity["kind"] == "COSE_KEY", signing_identity
    cose_key = cbor2.loads(base64.b64decode(signing_identity["value"]))
    assert cose_key[COSE_KEY_AKP_PUB] == pq_key.public_bytes_raw(), cose_key
    endorsement = json.loads(pq_entries[PREVIOUS_SERVICE_IDENTITY_ENDORSEMENT_TABLE])
    assert base64.b64decode(endorsement["endorsing_key"]) == public_key_der(
        pq_cert
    ), endorsement
    return pq_cert


def check_pq_receipt(network, txid, pq_cert):
    """
    Check the PQ COSE receipt of a transaction, given the ML-DSA certificate
    `pq_cert` of the service which signed it, the current or a previous one,
    or None if that service had no ML-DSA identity. Without an identity, the
    transaction has a CLASSICAL receipt but no PQ one. With one, its PQ
    receipt names the transaction and verifies with the key of `pq_cert`.
    """
    primary, _ = network.find_primary()
    with primary.client("user0") as c:
        # The transaction has a receipt, so that a missing PQ receipt is due
        # to the identity type. Nodes fetch the transactions and endorsements
        # of previous services from the ledger first.
        # Responses are not validated against the OpenAPI schema, which is
        # loaded once from the first nodes of the service: for an upgrade,
        # nodes of the old release, which do not document identity_type.
        r = fetch_cose_receipt(
            c, txid, "CLASSICAL", timeout=RECEIPT_TIMEOUT_S, validate_openapi=False
        )
        assert r.status_code == http.HTTPStatus.OK, r
        r = fetch_cose_receipt(
            c, txid, "PQ", timeout=RECEIPT_TIMEOUT_S, validate_openapi=False
        )
        LOG.info(f"PQ receipt of {txid}: {r.status_code}")
        if pq_cert is None:
            assert r.status_code == http.HTTPStatus.NOT_FOUND, r
            return
        assert r.status_code == http.HTTPStatus.OK, r
        verify_cose_receipt_of_txid(
            r.body.data(),
            txid,
            x509.load_pem_x509_certificate(pq_cert.encode("ascii")).public_key(),
        )


def check_snapshot_receipts(snapshots_dir, from_seqno, pq_cert):
    """
    Check that there are snapshots taken at or after `from_seqno`, and that
    each carries a CLASSICAL receipt, and a PQ receipt if and only if the
    service has an ML-DSA identity, of certificate `pq_cert`. The PQ receipt
    verifies with the key of `pq_cert`, and a snapshot without a PQ receipt
    has no ML-DSA service certificate.
    """
    checked = 0
    for f in os.listdir(snapshots_dir):
        if infra.node.get_snapshot_seqnos(f)[0] < from_seqno:
            continue
        # Verifies every receipt against the certificates in the snapshot
        with ccf.ledger.Snapshot(os.path.join(snapshots_dir, f)) as snapshot:
            receipts = snapshot.get_receipts()
            tables = snapshot.get_public_domain().get_tables()
        assert ccf.signatures.IdentityType.CLASSICAL in receipts, (f, receipts)
        assert (ccf.signatures.IdentityType.PQ in receipts) == (
            pq_cert is not None
        ), f"Snapshot {f} has receipts of identity types {list(receipts)}"
        service_info = json.loads(
            tables[ccf.ledger.SERVICE_INFO_TABLE_NAME][
                ccf.signatures.WELL_KNOWN_SINGLETON_TABLE_KEY
            ]
        )
        snapshot_pq_cert = service_info.get("pq_cert")
        if pq_cert is None:
            assert snapshot_pq_cert is None, (f, snapshot_pq_cert)
        else:
            # A renewal gives the service another certificate for the same key
            snapshot_pq_key = public_key_der(snapshot_pq_cert)
            assert snapshot_pq_key == public_key_der(pq_cert), (f, snapshot_pq_cert)
        checked += 1
    assert checked > 0, f"No snapshot at or after {from_seqno} in {snapshots_dir}"


def verify_ledger_pq_signatures(ledger_dirs, pq_cert, expected_pq_endorsements):
    """
    Verify the whole ledger offline, as an auditor would, which requires each
    signature transaction to carry a valid signature of every service signing
    identity published at that point, and no PQ signature without a published
    PQ identity. Also check that the ledger has PQ signatures if and only if
    `expected_pq_endorsements` is not 0, and that many endorsements of ML-DSA
    service identities, one per service with an ML-DSA identity: the first one
    a self-endorsement, the last one signed by the key of `pq_cert`.
    """
    validator = ccf.ledger.LedgerValidator()
    # By default, the ledger does not validate the offset table of each chunk
    ledger = ccf.ledger.Ledger(
        ledger_dirs,
        committed_only=False,
        contiguous_suffix=True,
        verification_level=ccf.ledger.VerificationLevel.FULL,
    )
    first_seqno = None
    pq_signatures = 0
    for tx in ledger.transactions():
        public_domain = tx.get_public_domain()
        if first_seqno is None:
            first_seqno = public_domain.get_seqno()
        validator.add_transaction(tx)
        cose_signatures = public_domain.get_tables().get(
            ccf.signatures.COSE_SIGNATURE_TX_TABLE_NAME, {}
        )
        if PQ_IDENTITY_KEY in cose_signatures:
            pq_signatures += 1
    assert first_seqno == 1, f"Ledger starts at {first_seqno}: {ledger_dirs}"
    assert validator.signature_count > 0, ledger_dirs
    LOG.info(
        f"Verified {validator.signature_count} signature transactions up to "
        f"{validator.last_verified_txid()}, {pq_signatures} with a PQ signature"
    )
    assert (pq_signatures > 0) == (expected_pq_endorsements > 0), pq_signatures

    pq_endorsements = verify_pq_endorsement_chain(ledger_dirs, pq_cert)
    assert pq_endorsements == expected_pq_endorsements, (
        pq_endorsements,
        expected_pq_endorsements,
    )


def validate_tls_upgrade(
    network, args, binary_dir, library_dir, version=None, node_container_image=None
):
    """Repair metadata stripped by old primaries, then exercise TLS traffic."""
    primary, _ = network.find_primary()
    with primary.client() as client:
        recorded = {
            entry["node_id"]: entry
            for entry in client.get("/node/network/nodes").body.json()["nodes"]
        }
    for node in list(network.get_joined_nodes()):
        if recorded[node.node_id].get("node_to_node_tls_interface") is not None:
            continue
        LOG.info(
            f"Replacing {node.node_id}: its old primary did not preserve TLS metadata"
        )
        replacement = create_and_join_node(
            network,
            args,
            binary_dir,
            library_dir,
            version,
            node_container_image=node_container_image,
        )
        network.trust_node(replacement, args)
        network.retire_node(primary, node)
        if node == primary:
            primary, _ = network.wait_for_new_primary(primary)
        node.stop()
    network.txs.issue(network, number_txs=2, on_backup=True, repeat=True)
    primary, _ = network.find_primary()
    _, backups = network.find_nodes()
    observed = False
    for backup in backups:
        stdout, _ = backup.get_logs()
        with open(stdout, encoding="utf-8") as logs:
            text = logs.read()
        observed |= (
            f"authenticated n[{primary.node_id}] (ccf-consensus/1)" in text
            and f"authenticated n[{primary.node_id}] (ccf-forwarding/1)" in text
        )
    assert observed, "No backup established TLS consensus and forwarding streams"


def validate_compatibility_report(report, branch, previous_lts_skipped=False):
    # A development branch can still point at a final release tag, but discovery
    # uses development-branch targets rather than release-validation targets.
    if not infra.github.is_release_branch(infra.github.sanitise_branch_name(branch)):
        return

    current_tag = report["version"]
    current_match = FINAL_RELEASE_TAG.fullmatch(current_tag)
    if current_match is None:
        return

    current_major, current_patch = (int(group) for group in current_match.groups())
    live_compatibility = report["live compatibility"]

    previous_lts = live_compatibility["with previous LTS"]
    if current_major == 1 or previous_lts_skipped:
        assert previous_lts is None, f"Expected no previous LTS, got {previous_lts}"
    else:
        previous_lts_match = FINAL_RELEASE_TAG.fullmatch(previous_lts or "")
        assert (
            previous_lts_match is not None
            and int(previous_lts_match.group(1)) == current_major - 1
        ), f"Expected previous LTS from major {current_major - 1}, got {previous_lts}"

    same_lts = live_compatibility["with same LTS"]
    expected_same_lts = (
        None if current_patch == 0 else f"ccf-{current_major}.0.{current_patch - 1}"
    )
    assert (
        same_lts == expected_same_lts
    ), f"Expected same LTS {expected_same_lts}, got {same_lts}"

    data_compatibility = report.get("data compatibility")
    if data_compatibility is not None:
        ledger_versions = data_compatibility["with previous ledger"]
        snapshot_versions = data_compatibility["with previous snapshots"]
        # The snapshot pass covers the releases whose snapshots later steps
        # start from
        expected_snapshot_versions = [
            version
            for version in ledger_versions
            if writes_cose_snapshot_receipts(version)
        ]
        assert (
            snapshot_versions == expected_snapshot_versions
        ), f"Ledger and snapshot compatibility covered different releases: expected snapshots of {expected_snapshot_versions}, got {snapshot_versions}"
        expected_versions = set()
        if previous_lts is not None:
            expected_versions.add(previous_lts)
        if same_lts is not None:
            expected_versions.add(same_lts)
        missing_versions = expected_versions.difference(ledger_versions)
        assert (
            not missing_versions
        ), f"Data compatibility did not cover releases {missing_versions}"


def disable_openapi_validation(network):
    def skip_openapi_validation(_node):
        pass

    network._start_openapi_validation = skip_openapi_validation
    return network


def issue_activity_on_live_service(network, args):
    log_capture = []
    network.txs.issue(
        network, number_txs=args.snapshot_tx_interval * 2, log_capture=log_capture
    )

    # At least one transaction that will require historical fetching
    network.txs.issue(network, number_txs=1, repeat=True)

    # At least one transaction that will require forwarding
    network.txs.issue(network, number_txs=1, on_backup=True)


def get_new_constitution_for_install(args, install_path):
    constitution_directory = os.path.join(
        install_path,
        (
            "../samples/constitutions/default"
            if install_path == LOCAL_CHECKOUT_DIRECTORY
            else "bin"
        ),
    )

    def replace_constitution_fragment(args, fragment_name):
        args.constitution[:] = [
            (
                os.path.join(constitution_directory, fragment_name)
                if os.path.basename(f) == fragment_name
                else f
            )
            for f in args.constitution
        ]

    # Note: Use resolve.js script from local checkout as only the trivial sandbox
    # version is included in installation
    replace_constitution_fragment(args, "actions.js")
    replace_constitution_fragment(args, "apply.js")
    replace_constitution_fragment(args, "validate.js")

    return args.constitution


def test_pq_service_cert_renewal_or_rejection(network, args):
    """
    Renew the ML-DSA service certificate of a service with an ML-DSA identity,
    which gives it another certificate for the same key. A service without one
    cannot be given one by renewal: the constitutions of releases with ML-DSA
    support fail to apply the proposal, and the earlier ones have no such
    action.
    """
    primary, _ = network.find_primary()
    pq_cert = network.get_pq_service_certificate(primary)
    if pq_cert is None:
        action = "set_pq_service_certificate_validity"
        has_action = any(
            action in Path(f).read_text(encoding="utf-8")
            for f in args.constitution
            if os.path.basename(f) == "actions.js"
        )
        LOG.info(
            "Proposal to renew the ML-DSA service certificate is rejected, "
            f"by a constitution with the action: {has_action}"
        )
        try:
            network.consortium.set_pq_service_certificate_validity(
                primary,
                valid_from=str(datetime.datetime.now(datetime.UTC)),
                validity_period_days=1,
            )
        except infra.proposal.ProposalNotCreated as e:
            assert not has_action, e.response.body.text()
            assert e.response.status_code == http.HTTPStatus.BAD_REQUEST, e.response
            error = e.response.body.json()["error"]
            assert error["code"] == "ProposalFailedToValidate", error
            assert f"{action}: no such action" in error["message"], error
        except infra.proposal.ProposalNotAccepted as e:
            assert has_action, e.response.body.text()
            assert (
                "Service has no ML-DSA identity" in e.response.body.text()
            ), e.response.body.text()
        else:
            raise AssertionError(
                "ML-DSA certificate renewed for a service without an ML-DSA identity"
            )
        assert network.get_pq_service_certificate(primary) is None
        return

    LOG.info("Renew ML-DSA service certificate")
    test_pq_service_cert_renewal(network, args)
    renewed_pq_cert = network.get_pq_service_certificate(primary)
    assert renewed_pq_cert is not None
    assert renewed_pq_cert != pq_cert
    assert public_key_der(renewed_pq_cert) == public_key_der(pq_cert)


def test_new_service(
    network,
    args,
    install_path,
    binary_dir,
    library_dir,
    version,
    expected_subject_name=None,
    test_jwt_cleanup=False,
    node_container_image=None,
):
    if infra.platform_detection.is_snp():
        LOG.info("Skipping SNP live upgrade compatibility test")
        return

    LOG.info("Update constitution")
    primary, _ = network.find_primary()
    new_constitution = get_new_constitution_for_install(args, install_path)
    network.consortium.set_constitution(primary, new_constitution)

    if install_path == args.local_install_path:
        public_state, _ = network.get_latest_ledger_public_state()
        assert not public_state.get("public:ccf.gov.cose_recent_proposals")
        assert public_state.get("public:ccf.gov.cose_recent_proposals_v2")

    all_nodes = network.get_joined_nodes()

    # Note: Changes to constitution between versions should be tested here

    LOG.info("Update JS app")
    js_app_directory = (
        "../samples/apps/logging/js"
        if install_path == LOCAL_CHECKOUT_DIRECTORY
        else os.path.join(install_path, "samples/logging/js")
    )
    network.consortium.set_js_app_from_dir(primary, js_app_directory)

    LOG.info("Add node to new service")

    valid_from = str(
        infra.crypto.datetime_to_X509time(datetime.datetime.now(datetime.UTC))
    )

    kwargs = {}
    kwargs["reconfiguration_type"] = "OneTransaction"
    kwargs["from_snapshot"] = False
    kwargs["fetch_recent_snapshot"] = True

    new_node = create_and_join_node(
        network,
        args,
        binary_dir,
        library_dir,
        version,
        node_container_image=node_container_image,
        **kwargs,
    )
    network.trust_node(
        new_node,
        args,
        valid_from=valid_from,
    )
    new_node.verify_certificate_validity_period(
        expected_validity_period_days=DEFAULT_NODE_CERTIFICATE_VALIDITY_DAYS
    )
    all_nodes.append(new_node)

    test_all_nodes_cert_renewal(network, args, valid_from=valid_from)
    test_service_cert_renewal(network, args, valid_from=valid_from)
    test_pq_service_cert_renewal_or_rejection(network, args)

    if expected_subject_name:
        LOG.info(f"Confirming subject name == {expected_subject_name}")
        with primary.client() as c:
            r = c.get("/node/network")
            assert r.status_code == 200, r
            cert_pem = r.body.json()["service_certificate"]
            cert = x509.load_pem_x509_certificate(cert_pem.encode(), default_backend())
            assert cert.subject.rfc4514_string() == expected_subject_name, cert

    LOG.info("Apply transactions to new nodes only")
    issue_activity_on_live_service(network, args)
    test_random_receipts(network, args, lts=True, log_capture=[])
    # Setting from_seqno=1 as open ranges do not work with older ledgers
    # that did not record the now-deprecated "public:first_write_version" table
    network.txs.verify_range(log_capture=[], from_seqno=1)

    if test_jwt_cleanup:

        def get_fresh_public_state():
            public_state, _ = network.get_latest_ledger_public_state()
            return public_state

        def table_has_entries(table_name, public_state):
            rows = public_state.get(table_name, None)
            return rows is not None and len(rows) > 0

        legacy_tables = [
            "public:ccf.gov.jwt.public_signing_keys",
            "public:ccf.gov.jwt.public_signing_keys_metadata",
            "public:ccf.gov.jwt.public_signing_key_issuer",
        ]
        new_table = "public:ccf.gov.jwt.public_signing_keys_metadata_v2"

        public_state = get_fresh_public_state()
        assert all(table_has_entries(table, public_state) for table in legacy_tables)
        assert table_has_entries(new_table, public_state)

        network.consortium.cleanup_legacy_jwt_records(
            primary, ensure_new_records_exist=True
        )

        public_state = get_fresh_public_state()
        assert all(
            not table_has_entries(table, public_state) for table in legacy_tables
        )

        # Cannot remove legacy if the current table is not populated but required to be.
        # Stored end-of-life files also carry the issuers of the runs which wrote them.
        for issuer in public_state.get("public:ccf.gov.jwt.issuers", {}):
            network.consortium.remove_jwt_issuer(primary, issuer.decode())
        public_state = get_fresh_public_state()
        assert not table_has_entries(new_table, public_state)
        try:
            network.consortium.cleanup_legacy_jwt_records(
                primary, ensure_new_records_exist=True
            )
        except infra.proposal.ProposalNotAccepted:
            pass

        # Although can remove it if not ensuring explicitly new records exist
        network.consortium.cleanup_legacy_jwt_records(
            primary, ensure_new_records_exist=False
        )


def test_proposal_replay_across_primary_changes(network, args, old_nodes, new_nodes):
    """Cut over on 8.x, then submit proposals on a real 7.x bridge primary."""
    path = "/gov/members/proposals:create"
    member = network.identity("member0")
    key = Path(member.key).read_text()
    cert = Path(member.cert).read_text()
    clock = infra.clients.get_clock()

    def sign(action):
        payload = json.dumps({"actions": [{"name": action}]}).encode()
        phdr = infra.clients.cose_protected_headers_api_v1(
            path, int(clock.moment().timestamp())
        )
        return ccf.cose.create_cose_sign1(payload, key, cert, phdr)

    def submit(primary, envelope, expected_error=None):
        # A backup could forward the request and mask a change of primary.
        assert network.find_primary()[0] == primary
        with primary.api_versioned_client(api_version=args.gov_api_version) as client:
            response = client.post(
                path,
                envelope,
                headers={"content-type": infra.clients.CONTENT_TYPE_COSE},
            )
            if expected_error is not None:
                assert response.status_code == 400, response
                error = response.body.json()["error"]
                assert error["code"] == expected_error, error
                return error["message"]
            assert response.status_code == 200, response
            client.wait_for_commit(response)
            return response.body.json()["proposalId"]

    def windows():
        state, _ = network.get_latest_ledger_public_state()
        return (
            state.get("public:ccf.gov.cose_recent_proposals", {}),
            state.get("public:ccf.gov.cose_recent_proposals_v2", {}),
        )

    def elect(candidates):
        # Suspending only the primary preserves quorum and, unlike retirement,
        # does not submit another proposal. A same-version backup may win.
        primary = network.wait_for_primary_unanimity()
        if primary in candidates:
            return primary
        for _ in range(12):
            network.wait_for_all_nodes_to_commit(primary=primary)
            backups = network.find_backups(primary)
            primary.suspend()
            try:
                _, view = network.wait_for_new_primary(primary, nodes=backups)
            finally:
                primary.resume()
            primary = network.wait_for_primary_unanimity(min_view=view)
            if primary in candidates:
                return primary
        raise AssertionError(f"Failed to elect a primary from {candidates}")

    bridge = elect(old_nodes)
    clock.advance()
    original = sign("trigger_ledger_chunk")
    original_id = submit(bridge, original)
    legacy, v2 = windows()
    for window in (legacy, v2):
        assert original_id in map(json.loads, window.values()), window

    upgraded = elect(new_nodes)
    bound = int(clock.moment().timestamp())
    message = submit(upgraded, sign("trigger_snapshot"), "ProposalCreatedTooLongAgo")
    assert f"greater than {bound}" in message, message
    assert windows() == (legacy, v2)

    clock.advance()
    cutover = sign("trigger_snapshot")
    cutover_id = submit(upgraded, cutover)
    legacy, v2 = windows()
    assert not legacy, legacy
    assert list(map(json.loads, v2.values())) == [cutover_id], v2

    bridge = elect(old_nodes)
    submit(bridge, original, "ProposalCreatedTooLongAgo")
    message = submit(bridge, cutover, "ProposalReplay")
    assert cutover_id in message, message

    # A distinct proposal may match the new median, even after failback.
    distinct_id = submit(bridge, sign("trigger_ledger_chunk"))
    legacy, v2 = windows()
    assert not legacy, legacy
    assert len(v2) == 2 and set(map(json.loads, v2.values())) == {
        cutover_id,
        distinct_id,
    }, v2


# Local build and install bin/ and lib/ directories differ
def get_bin_and_lib_dirs_for_install_path(install_path):
    return (
        [LOCAL_CHECKOUT_DIRECTORY] * 2
        if install_path == LOCAL_CHECKOUT_DIRECTORY
        else (os.path.join(install_path, "bin"), os.path.join(install_path, "lib"))
    )


def create_and_join_node(
    network,
    args,
    binary_dir,
    library_dir,
    version,
    node_container_image=None,
    **join_kwargs,
):
    host = (
        infra.interfaces.HostSpec().with_args(args)
        if version is None
        else infra.interfaces.HostSpec()
    )
    if infra.node.CCFVersion(version) >= infra.node.CCFVersion(
        infra.node.FIRST_RELEASE_WITH_N2N_TLS
    ):
        for interface in host.rpc_interfaces.values():
            interface.redirections = None
    node = network.create_node(
        host=host,
        binary_dir=binary_dir,
        library_dir=library_dir,
        version=version,
    )
    network.join_node(
        node,
        args.package,
        args,
        node_container_image=node_container_image,
        **join_kwargs,
    )
    return node


def set_js_args(args, from_install_path, to_install_path=None):
    # Use from_version's app and constitution as new JS features may not be available
    # on older versions, but upgrade to the new constitution and JS app once the new network is ready
    js_app_directory = (
        "../samples/apps/logging/js"
        if from_install_path == LOCAL_CHECKOUT_DIRECTORY
        else "samples/logging/js"
    )
    args.js_app_bundle = os.path.join(from_install_path, js_app_directory)
    if to_install_path:
        new_js_app_directory = (
            "../samples/apps/logging/js"
            if to_install_path == LOCAL_CHECKOUT_DIRECTORY
            else "samples/logging/js"
        )
        args.new_js_app_bundle = os.path.join(to_install_path, new_js_app_directory)

    get_new_constitution_for_install(args, from_install_path)


def test_old_node_joins_from_new_snapshot(
    network,
    args,
    binary_dir,
    library_dir,
    version,
    pq_cert,
    node_container_image=None,
):
    """
    Until the trusted values of the old code are removed, an upgrade can be rolled
    back by adding nodes of the old version. Nodes of the new service started from
    snapshots, so those nodes have to join from a snapshot written by the new version.
    `pq_cert` is the ML-DSA certificate the service had before the upgrade, or None.
    """
    primary, _ = network.find_primary()
    with primary.client() as c:
        commit_seqno = TxID.from_str(
            c.get("/node/commit").body.json()["transaction_id"]
        ).seqno
    snapshots_dir = network.get_committed_snapshots(primary, target_seqno=commit_seqno)
    # Only offer snapshots written since the service is made of new nodes
    for f in os.listdir(snapshots_dir):
        if infra.node.get_snapshot_seqnos(f)[0] < commit_seqno:
            os.remove(os.path.join(snapshots_dir, f))
    # The upgrade left the service with the ML-DSA identity it had, so its new
    # nodes write snapshots with a PQ receipt if and only if it had one: none
    # for a service started by a release without ML-DSA
    assert network.get_pq_service_certificate(primary) == pq_cert
    check_snapshot_receipts(snapshots_dir, commit_seqno, pq_cert)

    LOG.info(f"Add {version} node from a snapshot of the new service")
    error = f"{version} node did not start from a snapshot of the new service at or after {commit_seqno}"
    try:
        old_node = create_and_join_node(
            network,
            args,
            binary_dir,
            library_dir,
            version,
            node_container_image=node_container_image,
            from_snapshot=True,
            snapshots_dir=snapshots_dir,
            fetch_recent_snapshot=False,
        )
    except infra.network.StartupSeqnoIsOld as e:
        # Without a usable snapshot, the node asks to join from the start of the ledger
        raise AssertionError(error) from e
    network.trust_node(old_node, args)
    with old_node.client() as c:
        startup_seqno = c.get("/node/state").body.json()["startup_seqno"]
        LOG.info(f"{version} node started at {startup_seqno}")
        assert startup_seqno >= commit_seqno, error

    network.retire_node(primary, old_node)
    old_node.stop()


def run_code_upgrade_from(
    args,
    from_install_path,
    to_install_path,
    from_version=None,
    to_version=None,
    from_container_image=None,
    to_container_image=None,
):
    if infra.platform_detection.is_snp():
        LOG.info("Skipping SNP live upgrade compatibility test")
        return

    from_binary_dir, from_library_dir = get_bin_and_lib_dirs_for_install_path(
        from_install_path
    )
    to_binary_dir, to_library_dir = get_bin_and_lib_dirs_for_install_path(
        to_install_path
    )

    set_js_args(args, from_install_path, to_install_path)

    service_subject_name = "CN=LTS custom service name"

    jwt_issuer = infra.jwt_issuer.JwtIssuer(
        "https://localhost", refresh_interval=args.jwt_key_refresh_interval_s
    )

    with jwt_issuer.start_openid_server():
        txs = app.LoggingTxs(jwt_issuer=jwt_issuer)
        hosts = copy.deepcopy(args.nodes)

        with infra.network.network(
            hosts,
            binary_directory=from_binary_dir,
            library_directory=from_library_dir,
            pdb=args.pdb,
            txs=txs,
            jwt_issuer=jwt_issuer,
            version=from_version,
        ) as network:
            disable_openapi_validation(network)
            network.start_and_open(
                args,
                node_container_image=from_container_image,
                service_subject_name=service_subject_name,
            )
            old_nodes = network.get_joined_nodes()
            primary, _ = network.find_primary()

            # A live upgrade leaves the service with the ML-DSA identity it
            # was started with, which is none for a release without ML-DSA
            has_pq_identity = creates_pq_service_identity(from_version)
            pq_cert = network.get_pq_service_certificate(primary)
            assert (pq_cert is not None) == has_pq_identity, (from_version, pq_cert)

            LOG.info("Apply transactions to old service")
            issue_activity_on_live_service(network, args)
            # A transaction signed by the old nodes
            old_nodes_txid = network.txs.issue(network, number_txs=1)

            LOG.info("Update constitution")
            new_constitution = get_new_constitution_for_install(args, to_install_path)
            network.consortium.set_constitution(primary, new_constitution)

            LOG.info("Legacy enrollment still works on the old primary")
            upgrade_user = network.create_user(
                "upgrade_user", args.participants_key_params
            )
            network.consortium.add_user(primary, upgrade_user.local_id)

            new_measurement = infra.utils.get_measurement(
                infra.platform_detection.get_platform(),
                args.package,
                library_dir=to_library_dir,
            )
            network.consortium.add_measurement(
                primary, infra.platform_detection.get_platform(), new_measurement
            )

            new_host_data = None
            try:
                new_host_data, new_security_policy = (
                    infra.utils.get_host_data_and_security_policy(
                        infra.platform_detection.get_platform(),
                        args.package,
                        binary_dir=to_binary_dir,
                    )
                )
                network.consortium.add_host_data(
                    primary,
                    infra.platform_detection.get_platform(),
                    new_host_data,
                    new_security_policy,
                )
            except ValueError as e:
                LOG.warning(f"Not setting host data/security policy for new nodes: {e}")

            # Note: alternate between joining from snapshot and replaying entire ledger
            new_nodes = []
            fetch_recent_snapshot = True
            for _ in range(len(old_nodes)):
                kwargs = {}
                kwargs["fetch_recent_snapshot"] = fetch_recent_snapshot
                if not fetch_recent_snapshot:
                    kwargs["copy_ledger"] = True

                new_node = create_and_join_node(
                    network,
                    args,
                    to_binary_dir,
                    to_library_dir,
                    to_version,
                    node_container_image=to_container_image,
                    from_snapshot=False,
                    **kwargs,
                )
                network.trust_node(
                    new_node,
                    args,
                    valid_from=str(
                        infra.crypto.datetime_to_X509time(
                            datetime.datetime.now(datetime.UTC)
                        )
                    ),
                )
                new_node.verify_certificate_validity_period(
                    expected_validity_period_days=DEFAULT_NODE_CERTIFICATE_VALIDITY_DAYS,
                )
                fetch_recent_snapshot = not fetch_recent_snapshot
                new_nodes.append(new_node)

                # Only a 7.x primary could have trusted the first 8.x node.
                # Once it can lead, trusting another node could trigger cutover.
                if (
                    len(new_nodes) == 1
                    and old_nodes[0].major_version == 7
                    and new_node.major_version in (None, 8)
                ):
                    test_proposal_replay_across_primary_changes(
                        network, args, old_nodes, new_nodes
                    )

            # Verify that all nodes run the expected CCF version
            for node in network.get_joined_nodes():
                with node.client() as c:
                    r = c.get("/node/version")
                    expected_version = node.version or args.ccf_version
                    version = r.body.json()["ccf_version"]
                    assert (
                        version == expected_version
                    ), f"For node {node.local_node_id}, expect version {expected_version}, got {version}"

            # Verify that the custom service_subject_name was applied.
            primary, _ = network.find_primary()
            with primary.client() as c:
                r = c.get("/node/network")
                assert r.status_code == 200, r
                cert_pem = r.body.json()["service_certificate"]
                cert = x509.load_pem_x509_certificate(
                    cert_pem.encode(), default_backend()
                )
                assert cert.subject.rfc4514_string() == service_subject_name, cert

            LOG.info("Apply transactions to hybrid network, with primary as old node")
            issue_activity_on_live_service(network, args)

            primary, _ = network.find_primary()

            for node in old_nodes:
                network.retire_node(primary, node)
                if primary == node:
                    primary, _ = network.wait_for_new_primary(primary)
                    # Submit tx and wait for commit after node retirement. See
                    # https://github.com/microsoft/CCF/issues/1713 for more detail.
                    network.txs.issue(network, number_txs=1, repeat=True)
                node.stop()

            LOG.info("Service is now made of new nodes only")
            primary, _ = network.find_nodes()

            LOG.info(f"Service has an ML-DSA identity: {has_pq_identity}")
            assert check_pq_service_identity(network, has_pq_identity) == pq_cert
            # Transactions signed by the old and by the new nodes have PQ
            # receipts if and only if the service has an ML-DSA identity
            check_pq_receipt(network, old_nodes_txid, pq_cert)
            check_pq_receipt(network, network.txs.issue(network, number_txs=1), pq_cert)

            # Only for a cross-platform upgrade, which starts from the previous LTS
            if from_container_image:
                test_old_node_joins_from_new_snapshot(
                    network,
                    args,
                    from_binary_dir,
                    from_library_dir,
                    from_version,
                    pq_cert,
                    node_container_image=from_container_image,
                )

            old_measurement = infra.utils.get_measurement(
                infra.platform_detection.get_platform(),
                args.package,
                library_dir=from_library_dir,
            )
            if old_measurement != new_measurement:
                network.consortium.remove_measurement(
                    primary, infra.platform_detection.get_platform(), old_measurement
                )

            # If host_data was found for original nodes, check if it's different on new nodes, in which case old should be removed
            if new_host_data is not None:
                old_host_data, _old_security_policy = (
                    infra.utils.get_host_data_and_security_policy(
                        infra.platform_detection.get_platform(),
                        args.package,
                        binary_dir=from_binary_dir,
                    )
                )

                if old_host_data != new_host_data:
                    network.consortium.remove_host_data(
                        primary, infra.platform_detection.get_platform(), old_host_data
                    )

            # Rollover JWKS so that new primary must read historical CA bundle table
            # and retrieve new keys via auto refresh
            jwt_issuer.refresh_keys()
            jwt_issuer.wait_for_refresh(network, args)

            test_new_service(
                network,
                args,
                to_install_path,
                to_binary_dir,
                to_library_dir,
                to_version,
                expected_subject_name=service_subject_name,
                node_container_image=to_container_image,
            )
            if infra.node.CCFVersion(to_version) >= infra.node.CCFVersion(
                infra.node.FIRST_RELEASE_WITH_N2N_TLS
            ):
                validate_tls_upgrade(
                    network,
                    args,
                    to_binary_dir,
                    to_library_dir,
                    to_version,
                    node_container_image=to_container_image,
                )
            if not primary.major_version:
                # test_new_service installs the new bundle only after every old
                # node has left, so old nodes retain their version-matched app.
                LOG.info("Run transaction with additional claim")
                primary, _ = network.find_primary()
                msg_idx = network.txs.idx + 1
                txid = network.txs.issue(
                    network, number_txs=1, record_claim=True, wait_for_sync=True
                )
                assert len(network.txs.pub[msg_idx]) == 1
                claims = network.txs.pub[msg_idx][-1]["msg"]
                test_random_receipts(
                    network,
                    args,
                    lts=True,
                    additional_seqnos={txid.seqno: claims.encode()},
                    log_capture=[],
                )
            # Neither the new constitution, certificate renewals nor new nodes
            # change whether the service has an ML-DSA identity, or its key
            final_pq_cert = check_pq_service_identity(network, has_pq_identity)
            if has_pq_identity:
                assert public_key_der(final_pq_cert) == public_key_der(pq_cert)
            network.create_and_wait_for_ledger_chunk()


@reqs.description("Run live compatibility with latest LTS")
def run_live_compatibility_with_latest(
    args,
    repo,
    local_branch,
    this_release_branch_only=False,
    lts_install_path=None,
    lts_container_image=None,
    local_install_path=LOCAL_CHECKOUT_DIRECTORY,
    local_container_image=None,
):
    """
    Tests that a service from the latest LTS can be safely upgraded to the version of
    the local checkout.
    """
    if lts_install_path is None:
        lts_branch = os.getenv(ENV_VAR_LATEST_LTS_BRANCH_NAME, local_branch)
        lts_tag = repo.get_latest_released_tag_for_branch(
            lts_branch, this_release_branch_only
        )
        if lts_tag and not can_run_release_natively(lts_tag):
            LOG.warning(
                f"Skipping live compatibility with {lts_tag}: it is not built for this distribution, and is covered by the cross-platform LTS workflow instead"
            )
            return None
        lts_version, lts_install_path = repo.install_latest_lts_for_branch(
            lts_branch,
            this_release_branch_only,
        )
    else:
        lts_version = infra.github.get_version_from_install(lts_install_path)

    if lts_version is None:
        LOG.warning(
            f"Latest LTS not found for {local_branch} branch (this_release_branch_only: {this_release_branch_only})"
        )
        return None

    LOG.info(f"From LTS {lts_version} to local {local_branch} branch")
    if not args.dry_run:
        local_version = (
            None
            if local_install_path == LOCAL_CHECKOUT_DIRECTORY
            else infra.github.get_version_from_install(local_install_path)
        )
        run_code_upgrade_from(
            args,
            from_install_path=lts_install_path,
            to_install_path=local_install_path,
            from_version=lts_version,
            to_version=local_version,
            from_container_image=lts_container_image,
            to_container_image=local_container_image,
        )
    return lts_version


@reqs.description("Run ledger compatibility since first LTS")
def run_ledger_compatibility_since_first(
    args,
    releases,
    use_snapshot,
    test_jwt_cleanup,
    local_install_path=LOCAL_CHECKOUT_DIRECTORY,
    local_container_image=None,
):
    """
    Tests that a service from the very first LTS can be recovered
    to the next LTS, and so forth, until the version of the local checkout.

    `releases` lists the version, install path and node container image of each
    release, oldest first. Nodes without an image run directly on the host.
    The supplied release selection is shared between the ledger and snapshot passes.
    Snapshots are used if `use_snapshot` is True. Otherwise, the entire historical
    ledger is used.

    Returns the releases whose data later steps recovered from: every release for
    the ledger and snapshot passes.
    """

    LOG.info("Use snapshot: {}", use_snapshot)
    LOG.info(f"LTS releases: {[version for version, _, _ in releases]}")

    lts_versions = []

    # These variables are the previous service's info
    ledger_dir = None
    committed_ledger_dirs = None
    snapshots_dir = None
    previous_version = None
    # A transaction of the previous service, the certificate of its ML-DSA
    # identity if it had one, and the number of services with one so far
    previous_service_txid = None
    previous_pq_cert = None
    pq_services = 0

    jwt_issuer = infra.jwt_issuer.JwtIssuer(
        "https://localhost", refresh_interval=args.jwt_key_refresh_interval_s
    )
    with jwt_issuer.start_openid_server():
        txs = app.LoggingTxs(jwt_issuer=jwt_issuer)
        # None is the final local-checkout step.
        for idx, lts_release in enumerate([*releases, None]):
            if lts_release:
                version, install_path, container_image = lts_release
                lts_versions.append(version)
                set_js_args(args, install_path)
            else:
                version = args.ccf_version
                install_path = local_install_path
                get_new_constitution_for_install(args, install_path)
                container_image = local_container_image
            # Recovering a service gives it an ML-DSA identity, on releases
            # with ML-DSA support
            has_pq_identity = creates_pq_service_identity(
                lts_release[0] if lts_release else None
            )

            binary_dir, library_dir = get_bin_and_lib_dirs_for_install_path(
                install_path
            )

            if not args.dry_run:
                network_args = {
                    "hosts": args.nodes,
                    "binary_dir": binary_dir,
                    "library_dir": library_dir,
                    "txs": txs,
                    "jwt_issuer": jwt_issuer,
                    "version": version,
                    "skip_verify_chunking": True,  # Old ledger files will have incorrect chunking
                }
                started_from_snapshots = snapshots_dir is not None

                if idx == 0:
                    LOG.info(
                        f"Recovering end-of-life service from files (version: {version})"
                    )
                    # First, recover end-of-life services from files
                    expected_recovery_count = len(
                        infra.github.END_OF_LIFE_MAJOR_VERSIONS
                    )
                    service_dir = os.path.join(
                        os.path.dirname(os.path.realpath(__file__)),
                        "testdata",
                        "eol_service",
                    )
                    new_common = infra.network.get_common_folder_name(
                        args.workspace, args.label
                    )
                    shutil.copytree(
                        os.path.join(service_dir, "common"),
                        new_common,
                        dirs_exist_ok=True,
                    )

                    new_ledger = os.path.join(new_common, "ledger")
                    shutil.copytree(
                        os.path.join(service_dir, "ledger"),
                        new_ledger,
                        dirs_exist_ok=True,
                    )

                    network = disable_openapi_validation(
                        infra.network.Network(**network_args)
                    )

                    args.previous_service_identity_file = os.path.join(
                        service_dir, "common", "service_cert.pem"
                    )

                    network.start_in_recovery(
                        args,
                        committed_ledger_dirs=[new_ledger],
                        # EOL snapshots have JSON receipts, rejected by 7.x+.
                        snapshots_dir=None,
                        common_dir=new_common,
                        node_container_image=container_image,
                    )

                    network.recover(
                        args, expected_recovery_count=expected_recovery_count
                    )

                    primary, _ = network.find_primary()
                    jwt_issuer.register(network)
                else:
                    LOG.info(f"Recovering service (new version: {version})")
                    network = disable_openapi_validation(
                        infra.network.Network(**network_args, existing_network=network)
                    )

                    network.start_in_recovery(
                        args,
                        ledger_dir,
                        committed_ledger_dirs,
                        snapshots_dir=snapshots_dir,
                        set_authenticate_session="COSE",
                        node_container_image=container_image,
                    )
                    network.recover(args)

                nodes = network.get_joined_nodes()
                primary, _ = network.find_primary()

                # Verify that all nodes run the expected CCF version
                for node in nodes:
                    with node.client() as c:
                        r = c.get("/node/version")
                        expected_version = node.version or args.ccf_version
                        version = r.body.json()["ccf_version"]
                        assert (
                            r.body.json()["ccf_version"] == expected_version
                        ), f"Node version is not {expected_version}"
                    node.verify_certificate_validity_period()

                # Rollover JWKS so that new primary must read historical CA bundle table
                # and retrieve new keys via auto refresh
                jwt_issuer.refresh_keys()
                primary, _ = network.find_nodes()
                jwt_issuer.wait_for_refresh(network, args)

                issue_activity_on_live_service(network, args)

                LOG.info(f"Service has an ML-DSA identity: {has_pq_identity}")
                service_txid = network.txs.issue(network, number_txs=1)
                if has_pq_identity:
                    pq_services += 1
                    pq_cert = check_pq_service_identity(network, True)
                    # A transaction of the previous service has a PQ receipt
                    # if and only if that service had an ML-DSA identity, in
                    # which case its key signed the receipt
                    if previous_service_txid is not None:
                        check_pq_receipt(
                            network, previous_service_txid, previous_pq_cert
                        )
                    check_pq_receipt(network, service_txid, pq_cert)
                else:
                    # Releases without ML-DSA support report no certificate.
                    # That their ledger has no PQ signature nor endorsement
                    # is checked offline by verify_ledger_pq_signatures.
                    assert network.get_pq_service_certificate(primary) is None
                previous_service_txid = service_txid

                # Keep the issuer and legacy JWT records for subsequent recoveries.
                # Destructive cleanup must only run on the final, local version.
                run_jwt_cleanup = test_jwt_cleanup and lts_release is None
                if idx > 0:
                    test_new_service(
                        network,
                        args,
                        install_path,
                        binary_dir,
                        library_dir,
                        version,
                        test_jwt_cleanup=run_jwt_cleanup,
                        node_container_image=container_image,
                    )

                # test_new_service may have renewed the ML-DSA certificate,
                # but neither gives nor takes an ML-DSA identity
                previous_pq_cert = network.get_pq_service_certificate(primary)
                assert (previous_pq_cert is not None) == has_pq_identity

                if use_snapshot:
                    snapshots_dir = network.get_committed_snapshots(primary)
                    with primary.client() as c:
                        service_create_seqno = TxID.from_str(
                            c.get("/node/network").body.json()[
                                "current_service_create_txid"
                            ]
                        ).seqno
                    # Snapshots written by this service
                    check_snapshot_receipts(
                        snapshots_dir, service_create_seqno, previous_pq_cert
                    )
                else:
                    snapshots_dir = None

                network.save_service_identity(args)

                # Ledger file chunking changed from 1.x to 2.x and if it does not join from a snapshot the eol ledger files will be re-chunked differently on the joining node
                check_file_invariants = started_from_snapshots

                LOG.info(
                    f"Stopping network recovering from version {previous_version} to {version}"
                )
                network.stop_all_nodes(
                    check_file_invariants=check_file_invariants,
                    skip_verification=run_jwt_cleanup,
                )

                ledger_dir, committed_ledger_dirs = primary.get_ledger()

                # Check that ledger and snapshots can be parsed
                ccf.ledger.Ledger(
                    committed_ledger_dirs, contiguous_suffix=True
                ).get_latest_public_state()
                if snapshots_dir:
                    for s in os.listdir(snapshots_dir):
                        with ccf.ledger.Snapshot(
                            os.path.join(snapshots_dir, s)
                        ) as snapshot:
                            snapshot.get_public_domain()

                # One PQ endorsement for each service with an ML-DSA identity
                # so far, the last by the key of this service if it has one
                verify_ledger_pq_signatures(
                    [*committed_ledger_dirs, ledger_dir], previous_pq_cert, pq_services
                )

                previous_version = version

    return lts_versions


if __name__ == "__main__":

    def add(parser):
        parser.set_defaults(gov_api_version=infra.clients.API_VERSION_01)
        parser.add_argument("--check-ledger-compatibility", action="store_true")
        parser.add_argument(
            "--compatibility-report-file", type=str, default="compatibility_report.json"
        )
        # It is only possible to test compatibility with past releases since only the local infra
        # is able to spawn old nodes
        parser.add_argument(
            "--release-install-path",
            type=str,
            help='Absolute path to existing CCF release, e.g. "/opt/ccf"',
            default=None,
        )
        parser.add_argument(
            "--release-install-image",
            help="Container image used to run nodes from --release-install-path",
        )
        parser.add_argument(
            "--local-install-path",
            type=str,
            help="Path to a pre-built local CCF install tree",
            default=LOCAL_CHECKOUT_DIRECTORY,
        )
        parser.add_argument(
            "--local-install-image",
            help="Container image used to run nodes from --local-install-path",
        )
        parser.add_argument("--dry-run", action="store_true")

    args = infra.e2e_args.cli_args(add)

    # JS generic is the only app included in CCF install
    args.package = "js_generic"
    args.nodes = infra.e2e_args.max_nodes(args, f=0)
    args.jwt_key_refresh_interval_s = 3
    args.sig_ms_interval = 1000  # Set to node default value

    # Hardcoded because host only accepts info log on release builds
    args.log_level = "info"

    local_branch = infra.github.GitEnv.local_branch()

    if args.dry_run:
        LOG.warning("Dry run: no compatibility check")
    if args.release_install_image and not args.release_install_path:
        raise ValueError(
            "--release-install-image requires an explicit --release-install-path"
        )
    if args.local_install_image and args.local_install_path == LOCAL_CHECKOUT_DIRECTORY:
        raise ValueError(
            "--local-install-image requires an explicit --local-install-path"
        )

    compatibility_report = {}
    compatibility_report["version"] = args.ccf_version
    compatibility_report["live compatibility"] = {}
    if args.release_install_path:
        version = run_live_compatibility_with_latest(
            args,
            None,
            local_branch,
            lts_install_path=args.release_install_path,
            lts_container_image=args.release_install_image,
            local_install_path=args.local_install_path,
            local_container_image=args.local_install_image,
        )
        compatibility_report["live compatibility"].update(
            {f"with release ({args.release_install_path})": version}
        )
    else:
        repo = infra.github.Repository()
        # Compatibility with previous LTS
        # (e.g. when releasing 2.0.1, check compatibility with existing 1.0.17)
        latest_lts_version = run_live_compatibility_with_latest(
            args,
            repo,
            local_branch,
            this_release_branch_only=False,
            local_install_path=args.local_install_path,
            local_container_image=args.local_install_image,
        )
        compatibility_report["live compatibility"].update(
            {"with previous LTS": latest_lts_version}
        )

        # Compatibility with latest LTS on the same release branch
        # (e.g. when releasing 2.0.1, check compatibility with existing 2.0.0)
        latest_lts_version = run_live_compatibility_with_latest(
            args,
            repo,
            local_branch,
            this_release_branch_only=True,
            local_install_path=args.local_install_path,
            local_container_image=args.local_install_image,
        )
        compatibility_report["live compatibility"].update(
            {"with same LTS": latest_lts_version}
        )

    if args.check_ledger_compatibility:
        if args.release_install_path:
            releases = [
                (
                    infra.github.get_version_from_install(args.release_install_path),
                    args.release_install_path,
                    args.release_install_image,
                )
            ]
        else:
            releases = [
                (
                    *repo.install_release(tag),
                    None,
                )
                for tag in repo.get_supported_lts_releases(local_branch).values()
            ]
        compatibility_report["data compatibility"] = {}
        for use_snapshot, report_key in (
            (False, "with previous ledger"),
            (True, "with previous snapshots"),
        ):
            lts_versions = run_ledger_compatibility_since_first(
                args,
                releases,
                use_snapshot=use_snapshot,
                # Destructive, so only once the ledger pass is done
                test_jwt_cleanup=use_snapshot,
                local_install_path=args.local_install_path,
                local_container_image=args.local_install_image,
            )
            compatibility_report["data compatibility"].update(
                {report_key: lts_versions}
            )

    if not args.dry_run:
        with open(args.compatibility_report_file, "w", encoding="utf-8") as f:
            json.dump(compatibility_report, f, indent=2)
            LOG.info(
                f"Compatibility report written to {args.compatibility_report_file}"
            )
        # An explicit release path emits "with release (<path>)" rather than
        # exercising the automatic previous- and same-LTS discovery checked here.
        if not args.release_install_path:
            with open(
                args.compatibility_report_file, encoding="utf-8"
            ) as compatibility_report_file:
                lts_branch = os.getenv(ENV_VAR_LATEST_LTS_BRANCH_NAME, local_branch)
                previous_lts_tag = repo.get_latest_released_tag_for_branch(
                    lts_branch, this_release_branch_only=False
                )
                validate_compatibility_report(
                    json.load(compatibility_report_file),
                    lts_branch,
                    previous_lts_skipped=previous_lts_tag is not None
                    and not can_run_release_natively(previous_lts_tag),
                )

    LOG.success(f"Compatibility report:\n {json.dumps(compatibility_report, indent=2)}")
