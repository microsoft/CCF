#!/usr/bin/env python3
# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
import copy
import datetime
import json
import os
import platform
import re
import shutil
import time
from contextlib import ExitStack

import ccf.ledger
import infra.crypto
import infra.e2e_args
import infra.github
import infra.jwt_issuer
import infra.logging_app as app
import infra.network
import infra.node
import infra.platform_detection
import infra.proc
import infra.utils
import suite.test_requirements as reqs
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from e2e_logging import test_random_receipts
from governance import test_all_nodes_cert_renewal, test_service_cert_renewal
from loguru import logger as LOG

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

# When a 2.x node joins a 1.x service, the node has to self-endorse
# its certificate, using a default value for the validity period
# hardcoded in CCF.
DEFAULT_NODE_CERTIFICATE_VALIDITY_DAYS = 365

# Releases before 7.0 write snapshots with JSON receipts, which later releases
# reject
FIRST_RELEASE_WITH_COSE_SNAPSHOT_RECEIPTS = "ccf-7.0.0"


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


def update_gov_authn(version):
    rv = None
    if not infra.node.CCFVersion(version) > infra.node.CCFVersion("ccf-3.0.0"):
        rv = False
    if infra.node.CCFVersion(version) > infra.node.CCFVersion("ccf-4.0.0-rc0"):
        rv = "COSE"
    LOG.info(f"Setting gov authn to {rv} because version is {version}")
    return rv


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
    env=None,
):
    if infra.platform_detection.is_snp():
        LOG.info(
            "Skipping backwards compatibility test for AMD nodes until either we patch 2.x or we confirm that we don't need to do a live upgrade"
        )
        return

    LOG.info("Update constitution")
    primary, _ = network.find_primary()
    new_constitution = get_new_constitution_for_install(args, install_path)
    network.consortium.set_constitution(primary, new_constitution)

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

    if infra.node.CCFVersion(version) < infra.node.CCFVersion("ccf-6.0.0"):
        primary, _ = network.find_primary()
        snapshots_dir = network.get_committed_snapshots(primary)
        kwargs["from_snapshot"] = True
        kwargs["snapshots_dir"] = snapshots_dir
    else:
        kwargs["from_snapshot"] = False
        kwargs["fetch_recent_snapshot"] = True

    if env:
        kwargs["env"] = env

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
    node = network.create_node(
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


def run_code_upgrade_from(
    args,
    from_install_path,
    to_install_path,
    from_version=None,
    to_version=None,
    from_container_image=None,
    to_container_image=None,
    update_constitution_before_upgrade=True,
):
    if infra.platform_detection.is_snp():
        LOG.info(
            "Skipping backwards compatibility test for AMD nodes until either we patch 2.x or we confirm that we don't need to do a live upgrade"
        )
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

    # pre 6.0.21 nodes may not always set the chunking flags in the ledger
    # This arrived in #7640, the backport of #7097
    ccf621 = infra.node.CCFVersion("ccf-6.0.21")
    fv_skip_verify_chunking = infra.node.CCFVersion(from_version) < ccf621
    tv_skip_verify_chunking = infra.node.CCFVersion(to_version) < ccf621

    with ExitStack() as cleanup:
        from_uses_node_trust = jwt_issuer.uses_node_trust_store(from_version)
        to_uses_node_trust = jwt_issuer.uses_node_trust_store(to_version)
        trust_env = {}
        trust_store = None
        secondary_ca_fp = None
        if from_uses_node_trust or to_uses_node_trust:
            # This virtual-only test fetches JWT keys from its local provider.
            trust_store = cleanup.enter_context(
                infra.jwt_issuer.NodeTrustStore(include_system_roots=False)
            )
            trust_store.trust(jwt_issuer)
            secondary_ca_fp = trust_store.add_ca()
            trust_env = trust_store.env
        cleanup.enter_context(jwt_issuer.start_openid_server())
        txs = app.LoggingTxs(jwt_issuer=jwt_issuer)
        with infra.network.network(
            args.nodes,
            binary_directory=from_binary_dir,
            library_directory=from_library_dir,
            pdb=args.pdb,
            txs=txs,
            jwt_issuer=jwt_issuer,
            version=from_version,
            skip_verify_chunking=fv_skip_verify_chunking or tv_skip_verify_chunking,
        ) as network:
            disable_openapi_validation(network)
            kwargs = {"env": trust_env} if from_uses_node_trust else {}
            if not infra.node.CCFVersion(from_version) > infra.node.CCFVersion(
                "ccf-4.0.0-rc1"
            ):
                kwargs["reconfiguration_type"] = "OneTransaction"

            network.start_and_open(
                args,
                node_container_image=from_container_image,
                service_subject_name=service_subject_name,
                **kwargs,
            )

            old_nodes = network.get_joined_nodes()
            primary, _ = network.find_primary()

            LOG.info("Apply transactions to old service")
            issue_activity_on_live_service(network, args)

            if update_constitution_before_upgrade:
                LOG.info("Update constitution")
                new_constitution = get_new_constitution_for_install(
                    args, to_install_path
                )
                network.consortium.set_constitution(primary, new_constitution)

                LOG.info("Legacy enrollment still works on the old primary")
                upgrade_user = network.create_user(
                    "upgrade_user", args.participants_curve
                )
                network.consortium.add_user(primary, upgrade_user.local_id)
            elif not from_uses_node_trust and to_uses_node_trust:
                LOG.info(
                    "Pin ca_cert_fingerprints alongside ca_cert_bundle_name "
                    "before joining upgraded nodes"
                )
                jwt_issuer.register(
                    network,
                    ca_cert_fingerprints=[trust_store.ca_cert_fingerprint],
                )
                jwt_issuer.refresh_keys()
                jwt_issuer.wait_for_refresh(network, args)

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
                        library_dir=to_library_dir,
                        binary_dir=to_binary_dir,
                        version=to_version,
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
                kwargs = {"fetch_recent_snapshot": fetch_recent_snapshot}
                if to_uses_node_trust:
                    kwargs["env"] = trust_env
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
                    valid_from=str(  # Pre-2.0 nodes require X509 time format
                        infra.crypto.datetime_to_X509time(
                            datetime.datetime.now(datetime.UTC)
                        )
                    ),
                )
                # For 2.x nodes joining a 1.x service before the constitution is updated,
                # the node certificate validity period is set by the joining node itself
                # as [node startup time, node startup time + 365 days]
                new_node.verify_certificate_validity_period(
                    expected_validity_period_days=DEFAULT_NODE_CERTIFICATE_VALIDITY_DAYS,
                    ignore_proposal_valid_from=True,
                )
                fetch_recent_snapshot = not fetch_recent_snapshot
                new_nodes.append(new_node)

            # Verify that all nodes run the expected CCF version
            for node in network.get_joined_nodes():
                with node.client() as c:
                    r = c.get("/node/version")
                    expected_version = node.version or args.ccf_version
                    version = r.body.json()["ccf_version"]
                    assert (
                        version == expected_version
                    ), f"For node {node.local_node_id}, expect version {expected_version}, got {version}"

            # Verify that either custom service_subject_name was applied,
            # or that a default name is used
            primary, _ = network.find_primary()
            with primary.client() as c:
                r = c.get("/node/network")
                assert r.status_code == 200, r
                cert_pem = r.body.json()["service_certificate"]
                cert = x509.load_pem_x509_certificate(
                    cert_pem.encode(), default_backend()
                )
                version = primary.version or args.ccf_version
                if not infra.node.CCFVersion(version) > infra.node.CCFVersion(
                    "ccf-5.0.0-dev14"
                ):
                    service_subject_name = cert.subject.rfc4514_string()
                    LOG.info(
                        f"Custom subject name not supported on {version}, so falling back to default {service_subject_name}"
                    )
                else:
                    LOG.info(f"Custom subject name should be supported on {version}")
                    assert cert.subject.rfc4514_string() == service_subject_name, cert

            LOG.info("Apply transactions to hybrid network, with primary as old node")
            issue_activity_on_live_service(network, args)

            if (
                not update_constitution_before_upgrade
                and not from_uses_node_trust
                and to_uses_node_trust
            ):
                LOG.info(
                    "Verify mixed-version /gov/service/jwk and old-primary JWT refresh"
                )
                with old_nodes[0].api_versioned_client(
                    api_version=args.gov_api_version
                ) as c:
                    r = c.get("/gov/service/jwk")
                    assert r.status_code == 200, r
                    old_jwk = r.body.json()
                    assert (
                        old_jwk["issuers"][jwt_issuer.issuer_url]["caCertBundleName"]
                        == jwt_issuer.TEST_CA_BUNDLE_NAME
                    ), old_jwk
                    assert (
                        jwt_issuer.TEST_CA_BUNDLE_NAME in old_jwk["caCertBundles"]
                    ), old_jwk

                with new_nodes[0].api_versioned_client(
                    api_version=args.gov_api_version
                ) as c:
                    r = c.get("/gov/service/jwk")
                    assert r.status_code == 200, r
                    new_jwk = r.body.json()
                    assert (
                        "caCertBundleName"
                        not in new_jwk["issuers"][jwt_issuer.issuer_url]
                    ), new_jwk
                    assert new_jwk["caCertBundles"] == {}, new_jwk

                jwt_issuer.refresh_keys()
                jwt_issuer.wait_for_refresh(network, args)

            primary, _ = network.find_primary()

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
                        library_dir=from_library_dir,
                        binary_dir=from_binary_dir,
                        version=from_version,
                    )
                )

                if old_host_data != new_host_data:
                    network.consortium.remove_host_data(
                        primary, infra.platform_detection.get_platform(), old_host_data
                    )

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

            # Rollover JWKS so the new primary refreshes keys via auto-refresh
            jwt_issuer.refresh_keys()
            jwt_issuer.wait_for_refresh(network, args)

            if (
                not update_constitution_before_upgrade
                and not from_uses_node_trust
                and to_uses_node_trust
            ):
                LOG.info(
                    "Register a new auto-refreshing issuer on the new primary "
                    "while the old constitution is still active, verifying "
                    "pre-rollout ca_cert_fingerprints enforcement"
                )
                pre_update_issuer = infra.jwt_issuer.JwtIssuer(
                    "https://localhost",
                    refresh_interval=args.jwt_key_refresh_interval_s,
                )
                trust_store.trust(pre_update_issuer)
                with pre_update_issuer.start_openid_server():
                    # Pin to another CA present in the shared node trust store
                    # to prove the upgraded primary enforces pins before the
                    # constitution update.
                    with primary.client() as c:
                        r = c.get("/node/jwt_keys/refresh/metrics")
                        assert r.status_code == 200, r
                        failures_before = r.body.json()["failures"]
                    pre_update_issuer.register(
                        network, ca_cert_fingerprints=[secondary_ca_fp]
                    )
                    end_time = datetime.datetime.now(datetime.UTC) + datetime.timedelta(
                        seconds=args.jwt_key_refresh_interval_s * 3
                    )
                    while True:
                        with primary.client() as c:
                            r = c.get("/node/jwt_keys/refresh/metrics")
                            assert r.status_code == 200, r
                            if r.body.json()["failures"] > failures_before:
                                break
                        assert (
                            datetime.datetime.now(datetime.UTC) < end_time
                        ), "Expected refresh failure for mismatched ca_cert_fingerprints"
                        time.sleep(0.1)

                    pre_update_issuer.register(
                        network,
                        ca_cert_fingerprints=[trust_store.ca_cert_fingerprint],
                    )
                    pre_update_issuer.refresh_keys()
                    pre_update_issuer.wait_for_refresh(network, args)
                    network.consortium.remove_jwt_issuer(
                        primary, pre_update_issuer.issuer_url
                    )

                LOG.info(
                    "Remove legacy CA bundle before updating to the new constitution"
                )
                network.consortium.remove_ca_cert_bundle(
                    primary, jwt_issuer.TEST_CA_BUNDLE_NAME
                )

            test_new_service(
                network,
                args,
                to_install_path,
                to_binary_dir,
                to_library_dir,
                to_version,
                expected_subject_name=service_subject_name,
                node_container_image=to_container_image,
                env=trust_env if to_uses_node_trust else None,
            )

            if not update_constitution_before_upgrade:
                LOG.info(
                    "Verify JWT auto-refresh continues after updating constitution"
                )
                jwt_issuer.refresh_keys()
                jwt_issuer.wait_for_refresh(network, args)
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
            platform=infra.platform_detection.get_platform(),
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
        if not infra.jwt_issuer.JwtIssuer.uses_node_trust_store(
            lts_version
        ) and infra.jwt_issuer.JwtIssuer.uses_node_trust_store(local_version):
            LOG.info(
                f"From LTS {lts_version} to local {local_branch} branch (deferred constitution update)"
            )
            deferred_args = copy.deepcopy(args)
            deferred_args.label = f"{args.label}_deferred_constitution"
            run_code_upgrade_from(
                deferred_args,
                from_install_path=lts_install_path,
                to_install_path=local_install_path,
                from_version=lts_version,
                to_version=local_version,
                from_container_image=lts_container_image,
                to_container_image=local_container_image,
                update_constitution_before_upgrade=False,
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
    the ledger pass, and the releases which write COSE snapshot receipts for the
    snapshot pass.
    """

    LOG.info("Use snapshot: {}", use_snapshot)
    LOG.info(f"LTS releases: {[version for version, _, _ in releases]}")

    lts_versions = []

    # These variables are the previous service's info
    ledger_dir = None
    committed_ledger_dirs = None
    snapshots_dir = None
    previous_version = None

    jwt_issuer = infra.jwt_issuer.JwtIssuer(
        "https://localhost", refresh_interval=args.jwt_key_refresh_interval_s
    )
    with ExitStack() as cleanup:
        trust_store = cleanup.enter_context(infra.jwt_issuer.NodeTrustStore())
        # CCF 8 and local builds verify the OpenID server's certificate against
        # their trust store rather than a governance-managed CA bundle.
        trust_store.trust(jwt_issuer)
        cleanup.enter_context(jwt_issuer.start_openid_server())
        txs = app.LoggingTxs(jwt_issuer=jwt_issuer)
        # None is the final local-checkout step.
        for idx, lts_release in enumerate([*releases, None]):
            if lts_release:
                version, install_path, container_image = lts_release
                if not use_snapshot or writes_cose_snapshot_receipts(version):
                    lts_versions.append(version)
                set_js_args(args, install_path)
            else:
                version = args.ccf_version
                install_path = local_install_path
                get_new_constitution_for_install(args, install_path)
                container_image = local_container_image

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
                kwargs = (
                    {"env": trust_store.env}
                    if jwt_issuer.uses_node_trust_store(version)
                    else {}
                )
                if not infra.node.CCFVersion(version) > infra.node.CCFVersion(
                    "ccf-4.0.0-rc1"
                ):
                    kwargs["reconfiguration_type"] = "OneTransaction"

                # The eol snapshots carry JSON receipts, which releases writing
                # COSE receipts reject, so those recover from the eol ledger alone
                use_eol_snapshots = use_snapshot and not writes_cose_snapshot_receipts(
                    version
                )
                # The nodes of this step start from the eol snapshots, or from
                # the snapshots handed over by the previous step
                started_from_snapshots = (
                    use_eol_snapshots if idx == 0 else snapshots_dir is not None
                )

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

                    if use_eol_snapshots:
                        new_snapshots = os.path.join(new_common, "snapshots")
                        shutil.copytree(
                            os.path.join(service_dir, "snapshots"),
                            new_snapshots,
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
                        snapshots_dir=new_snapshots if use_eol_snapshots else None,
                        common_dir=new_common,
                        node_container_image=container_image,
                        **kwargs,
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
                        set_authenticate_session=update_gov_authn(version),
                        node_container_image=container_image,
                        **kwargs,
                    )
                    # Recovery count is not stored in pre-2.0.3 ledgers
                    network.recover(
                        args,
                        expected_recovery_count=(
                            1
                            if not infra.node.CCFVersion(previous_version)
                            > infra.node.CCFVersion("ccf-2.0.3")
                            else None
                        ),
                    )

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

                # Rollover JWKS so the new primary refreshes keys via auto-refresh
                jwt_issuer.refresh_keys()
                primary, _ = network.find_nodes()
                jwt_issuer.wait_for_refresh(network, args)

                issue_activity_on_live_service(network, args)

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
                        env=(
                            trust_store.env
                            if jwt_issuer.uses_node_trust_store(version)
                            else None
                        ),
                    )

                # Snapshots written by releases before 7.0 carry JSON receipts,
                # which later releases reject. Operators remove them before
                # upgrading, so the next step recovers from the ledger alone.
                if use_snapshot and writes_cose_snapshot_receipts(version):
                    snapshots_dir = network.get_committed_snapshots(primary)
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
                    *repo.install_release(
                        tag, platform=infra.platform_detection.get_platform()
                    ),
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
