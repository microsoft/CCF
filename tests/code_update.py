# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
import copy
import http
import json
import os
import shutil
import tempfile
import time
from base64 import b64decode, b64encode
from datetime import UTC, datetime, timedelta
from hashlib import sha256

import infra.clients
import infra.commit
import infra.crypto
import infra.e2e_args
import infra.network
import infra.path
import infra.platform_detection
import infra.proc
import infra.utils
import suite.test_requirements as reqs
from infra import snp
from infra.checker import Checker, check_can_progress
from infra.crypto import create_signed_statement
from infra.runner import ConcurrentRunner
from loguru import logger as LOG

CERTIFICATE_VALID_FROM_OFFSET = timedelta(seconds=1)


@reqs.description("Verify node evidence")
def test_verify_quotes(network, args):
    LOG.info("Check the network is stable")
    primary, _ = network.find_primary()
    check_can_progress(primary)

    with primary.api_versioned_client(api_version=args.gov_api_version) as uc:
        r = uc.get("/gov/service/join-policy")
        assert r.status_code == http.HTTPStatus.OK, r

        policy = r.body.json()

        trusted_virtual_measurements = policy["virtual"]["measurements"]
        trusted_virtual_host_data = policy["virtual"]["hostData"]

    with primary.client() as c:
        r = c.get("/node/attestations")
        assert r.status_code == http.HTTPStatus.OK, r
        all_attestations = r.body.json()["attestations"]

        r = c.get("/node/quotes")
        assert r.status_code == http.HTTPStatus.OK, r
        all_quotes = r.body.json()["quotes"]

        quotes_by_node = {quote["node_id"]: quote for quote in all_quotes}
        attestations_by_node = {
            attestation["node_id"]: attestation for attestation in all_attestations
        }
        assert quotes_by_node == attestations_by_node
        assert len(all_quotes) >= len(
            network.get_joined_nodes()
        ), f"There are {len(network.get_joined_nodes())} joined nodes, yet got only {len(all_quotes)} quotes: {json.dumps(all_quotes, indent=2)}"

    for node in network.get_joined_nodes():
        LOG.info(f"Verifying quote for node {node.node_id}")
        with node.client() as c:
            r = c.get("/node/attestations/self")
            assert r.status_code == http.HTTPStatus.OK, r

            j = r.body.json()
            if j["format"] == "Insecure_Virtual":
                # A virtual attestation makes 3 claims:
                # - The measurement (same on any virtual node) is a hard-coded string, currently unmodifiable
                claimed_measurement = j["measurement"]
                # For consistency with other platforms, this endpoint always returns a hex-string.
                # But for virtual, it's encoding some ASCII string, not a digest, so decode it for readability
                claimed_measurement = bytes.fromhex(claimed_measurement).decode()
                expected_measurement = infra.utils.get_measurement(
                    infra.platform_detection.get_platform(), args.package
                )
                assert (
                    claimed_measurement == expected_measurement
                ), f"{claimed_measurement} != {expected_measurement}"

                raw = json.loads(b64decode(j["raw"]))
                assert raw["measurement"] == claimed_measurement

                # - The host_data (equal to any equivalent node) is the sha256 of the package (library) it loaded
                host_data = raw["host_data"]
                expected_host_data, _ = infra.utils.get_host_data_and_security_policy(
                    infra.platform_detection.get_platform(), args.package
                )
                assert (
                    host_data == expected_host_data
                ), f"{host_data} != {expected_host_data}"

                # - The report_data (unique to this node) is the sha256 of the node's public key, in DER encoding
                # That is the same value we use as the node's ID, though that is usually represented as a hex string
                report_data = b64decode(raw["report_data"])
                assert report_data.hex() == node.node_id

                # Additionally, we check that the measurement and host_data are in the service's currently trusted values.
                # Note this might not always be true - a node may be added while it was trusted, and persist past the point its values become untrusted!
                # But it _is_ true in this test, and a sensible thing to check most of the time
                assert (
                    claimed_measurement in trusted_virtual_measurements
                ), f"This node's measurement ({claimed_measurement}) is not one of the currently trusted measurements ({trusted_virtual_measurements})"
                assert (
                    host_data in trusted_virtual_host_data
                ), f"This node's host data ({host_data}) is not one of the currently trusted values ({trusted_virtual_host_data})"

            elif j["format"] == "AMD_SEV_SNP_v1":
                LOG.warning(
                    "Skipping client-side verification of SNP node's quote until there is a separate utility to verify SNP quotes"
                )

            # Quick API validation - confirm that all of these /quotes/self entries match the collection returned from /quotes
            assert (
                j in all_quotes
            ), f"Didn't find {node.node_id}'s quote in collection\n{j}\n{json.dumps(all_quotes)}"

    return network


def get_trusted_uvm_endorsements(node, gov_api_version):
    with node.api_versioned_client(api_version=gov_api_version) as client:
        r = client.get("/gov/service/join-policy")
        assert r.status_code == http.HTTPStatus.OK, r
        return r.body.json()["snp"]["uvmEndorsements"]


@reqs.description("Test the measurements tables")
def test_measurements_tables(network, args):
    primary, _ = network.find_nodes()

    def get_trusted_measurements(node):
        with node.api_versioned_client(api_version=args.gov_api_version) as client:
            r = client.get("/gov/service/join-policy")
            assert r.status_code == http.HTTPStatus.OK, r
            return sorted(
                r.body.json()[infra.platform_detection.get_platform()]["measurements"]
            )

    original_measurements = get_trusted_measurements(primary)

    if infra.platform_detection.is_snp():
        assert (
            len(original_measurements) == 0
        ), "Expected no measurement as UVM endorsements are used by default"

    LOG.debug("Add dummy measurement")
    measurement_length = 96 if infra.platform_detection.is_snp() else 64
    dummy_measurement = "a" * measurement_length
    network.consortium.add_measurement(
        primary, infra.platform_detection.get_platform(), dummy_measurement
    )
    measurements = get_trusted_measurements(primary)
    expected_measurements = sorted(original_measurements + [dummy_measurement])
    assert (
        measurements == expected_measurements
    ), f"One of the measurements should match the dummy that was populated, expected={expected_measurements}, actual={measurements}"

    LOG.debug("Remove dummy measurement")
    network.consortium.remove_measurement(
        primary, infra.platform_detection.get_platform(), dummy_measurement
    )
    measurements = get_trusted_measurements(primary)
    assert (
        measurements == original_measurements
    ), f"Did not restore original measurements after removing dummy, expected={original_measurements}, actual={measurements}"

    return network


@reqs.description("Test the endorsements tables")
@reqs.snp_only()
def test_endorsements_tables(network, args):
    primary, _ = network.find_nodes()

    LOG.info("SNP UVM endorsement table")

    uvm_endorsements = get_trusted_uvm_endorsements(primary, args.gov_api_version)
    assert (
        len(uvm_endorsements) == 1
    ), f"Expected one UVM endorsement, {uvm_endorsements}"
    did, value = next(iter(uvm_endorsements.items()))
    feed, data = next(iter(value.items()))
    svn = data["svn"]
    assert feed == "ContainerPlat-AMD-UVM"

    LOG.debug("Add new feed for same DID")
    new_feed = "New feed"
    network.consortium.add_snp_uvm_endorsement(primary, did=did, feed=new_feed, svn=svn)
    uvm_endorsements = get_trusted_uvm_endorsements(primary, args.gov_api_version)
    did, value = next(iter(uvm_endorsements.items()))
    assert len(value) == 2
    assert value[new_feed]["svn"] == svn

    LOG.debug("Change SVN for new feed")
    new_svn = f"{svn}_2"
    network.consortium.add_snp_uvm_endorsement(
        primary, did=did, feed=new_feed, svn=new_svn
    )
    uvm_endorsements = get_trusted_uvm_endorsements(primary, args.gov_api_version)
    assert (
        len(uvm_endorsements) == 1
    ), f"Expected one UVM endorsement, {uvm_endorsements}"
    did, value = next(iter(uvm_endorsements.items()))
    assert value[new_feed]["svn"] == new_svn

    LOG.debug("Add new DID")
    new_did = "did:x509:newdid"
    network.consortium.add_snp_uvm_endorsement(
        primary, did=new_did, feed=new_feed, svn=svn
    )
    uvm_endorsements = get_trusted_uvm_endorsements(primary, args.gov_api_version)
    assert len(uvm_endorsements) == 2
    assert new_did in uvm_endorsements
    assert new_feed in uvm_endorsements[new_did]

    LOG.debug("Remove new DID")
    network.consortium.remove_snp_uvm_endorsement(primary, did=new_did, feed=new_feed)
    uvm_endorsements = get_trusted_uvm_endorsements(primary, args.gov_api_version)
    assert len(uvm_endorsements) == 1
    assert new_did not in uvm_endorsements
    assert did in uvm_endorsements

    LOG.debug("Remove new issuer for original DID")
    network.consortium.remove_snp_uvm_endorsement(primary, did=did, feed=new_feed)
    uvm_endorsements = get_trusted_uvm_endorsements(primary, args.gov_api_version)
    assert len(uvm_endorsements) == 1
    _, value = next(iter(uvm_endorsements.items()))
    assert new_feed not in value
    assert feed in value

    return network


@reqs.description("Test that the host data tables are correctly populated")
def test_host_data_tables(network, args):
    primary, _ = network.find_nodes()

    def get_trusted_host_data(node):
        with node.api_versioned_client(api_version=args.gov_api_version) as client:
            r = client.get("/gov/service/join-policy")
            assert r.status_code == http.HTTPStatus.OK, r
            return r.body.json()[infra.platform_detection.get_platform()]["hostData"]

    original_host_data = get_trusted_host_data(primary)

    host_data, security_policy = infra.utils.get_host_data_and_security_policy(
        infra.platform_detection.get_platform(), args.package
    )

    if infra.platform_detection.is_snp():
        expected = {host_data: security_policy}
    elif infra.platform_detection.is_virtual():
        expected = [host_data]
    else:
        raise ValueError(
            f"Unsupported platform: {infra.platform_detection.get_platform()}"
        )

    assert original_host_data == expected, f"{original_host_data} != {expected}"

    LOG.debug("Add dummy host data")
    dummy_host_data_value = "Open Season"
    # For SNP compatibility, the host_data key must be the digest of the content/metadata
    dummy_host_data_key = sha256(dummy_host_data_value.encode()).hexdigest()
    network.consortium.add_host_data(
        primary,
        infra.platform_detection.get_platform(),
        dummy_host_data_key,
        dummy_host_data_value,
    )
    host_data = get_trusted_host_data(primary)
    if infra.platform_detection.is_snp():
        expected_host_data = {
            **original_host_data,
            dummy_host_data_key: dummy_host_data_value,
        }
    elif infra.platform_detection.is_virtual():
        host_data = sorted(host_data)
        expected_host_data = sorted([*original_host_data, dummy_host_data_key])
    else:
        raise ValueError(
            f"Unsupported platform: {infra.platform_detection.get_platform()}"
        )

    assert host_data == expected_host_data, f"{host_data} != {expected_host_data}"

    LOG.debug("Remove dummy host data")
    network.consortium.remove_host_data(
        primary, infra.platform_detection.get_platform(), dummy_host_data_key
    )
    host_data = get_trusted_host_data(primary)
    assert (
        host_data == original_host_data
    ), f"Did not restore original host data after removing dummy, expected={original_host_data}, actual={host_data}"

    return network


@reqs.description("Test tcb version tables")
@reqs.snp_only()
def test_tcb_version_tables(network, args):
    primary, _ = network.find_nodes()

    permissive_tcb_version_json = {"boot_loader": 0, "microcode": 0, "snp": 0, "tee": 0}
    permissive_tcb_version_raw = "0000000000000000"

    LOG.info("Checking that the cpuid is correctly validated")
    for invalid_cpuid in (
        "",  # Too short
        "0",  # Not a multiple of 2
        "000000",  # Too short
        "0000000000",  # Too long
        "0000000g",  # Non-hex character
        "0000000A",  # Not lower-case
    ):
        try:
            network.consortium.set_snp_minimum_tcb_version(
                primary, invalid_cpuid, permissive_tcb_version_json
            )
        except infra.proposal.ProposalNotCreated:
            LOG.success("Failed as expected")
        else:
            assert (
                False
            ), f"Expected cpuid '{invalid_cpuid}' to be refused by validation code"

    for invalid_tcb_version in (
        "",
        permissive_tcb_version_raw + "00",
        permissive_tcb_version_raw + "0",
        permissive_tcb_version_raw + "g",
        permissive_tcb_version_raw + "AA",
    ):
        try:
            network.consortium.set_snp_minimum_tcb_version(
                primary, "0000000000000000", invalid_tcb_version
            )
        except infra.proposal.ProposalNotCreated:
            LOG.success("Failed as expected")
        else:
            assert (
                False
            ), f"Expected TCB version '{invalid_tcb_version}' to be refused by validation code"

    LOG.info("Checking that the TCB versions are initially populated correctly")
    cpuid, tcb_version = None, None
    with primary.api_versioned_client(api_version=args.gov_api_version) as client:
        r = client.get("/gov/service/join-policy")
        assert r.status_code == http.HTTPStatus.OK, r
        versions = r.body.json()["snp"]["tcbVersions"]
        assert len(versions) == 1, f"Expected one TCB version, {versions}"
        cpuid, tcb_version = next(iter(versions.items()))

    LOG.info("CPUID should be lowercase")
    assert cpuid.lower() == cpuid, f"Expected lowercase CPUID, {cpuid}"

    assert (
        "hexstring" in tcb_version
    ), "Prepopulated TCB version should include the orginal hex tcb"
    assert (
        tcb_version["hexstring"] == tcb_version["hexstring"].lower()
    ), f"Expected lowercase TCB version, {tcb_version['hexstring']}"
    assert (
        len(tcb_version["hexstring"]) == 16
    ), f"Expected TCB version to be 8 bytes long (16 chars), {tcb_version['hexstring']}"
    assert all(
        tcb_version["hexstring"][i] in "0123456789abcdef" for i in range(16)
    ), f"Expected TCB version to be a hexstring, {tcb_version['hexstring']}"

    LOG.info("Removing current cpuid's TCB version")
    network.consortium.remove_snp_minimum_tcb_version(primary, cpuid)
    with primary.api_versioned_client(api_version=args.gov_api_version) as client:
        r = client.get("/gov/service/join-policy")
        assert r.status_code == http.HTTPStatus.OK, r
        versions = r.body.json()["snp"]["tcbVersions"]
        assert len(versions) == 0, f"Expected no TCB versions, {versions}"

    LOG.info("Checking new nodes are prevented from joining")
    thrown_exception = None
    try:
        new_node = network.create_node()
        network.join_node(new_node, args.package, args, timeout=3, from_snapshot=False)
        network.trust_node(new_node, args)
    except TimeoutError as e:
        thrown_exception = e
    assert thrown_exception is not None, "New node should not have been able to join"

    LOG.info("Change the current cpuid's TCB version using the old API")
    network.consortium.set_snp_minimum_tcb_version(
        primary, cpuid, permissive_tcb_version_json
    )
    with primary.api_versioned_client(api_version=args.gov_api_version) as client:
        r = client.get("/gov/service/join-policy")
        assert r.status_code == http.HTTPStatus.OK, r
        versions = r.body.json()["snp"]["tcbVersions"]
        assert cpuid in versions, f"Expected {cpuid} in TCB versions, {versions}"
        assert (
            "hexstring" not in versions[cpuid]
        ), "TCB version should not include the hexstring tcb if set with the old API"

    LOG.info("Checking new nodes are allowed to join using expanded api")
    new_node = network.create_node()
    network.join_node(new_node, args.package, args, timeout=3, from_snapshot=False)
    network.trust_node(new_node, args)

    LOG.info("Change the current cpuid's TCB version using the new API")
    network.consortium.set_snp_minimum_tcb_version_hex(
        primary, cpuid, permissive_tcb_version_raw
    )
    with primary.api_versioned_client(api_version=args.gov_api_version) as client:
        r = client.get("/gov/service/join-policy")
        assert r.status_code == http.HTTPStatus.OK, r
        versions = r.body.json()["snp"]["tcbVersions"]
        assert cpuid in versions, f"Expected {cpuid} in TCB versions, {versions}"
        assert (
            "hexstring" in versions[cpuid]
        ), "TCB version should include the orginal hexstring tcb"
        assert (
            versions[cpuid]["hexstring"] == permissive_tcb_version_raw
        ), f"TCB version does not match, {versions[cpuid]['hexstring']} != {permissive_tcb_version_raw}"

    LOG.info("Checking new nodes are allowed to join using hexstring api")
    new_node = network.create_node()
    network.join_node(new_node, args.package, args, timeout=3, from_snapshot=False)
    network.trust_node(new_node, args)


@reqs.description("Join node with no security policy")
@reqs.snp_only()
def test_add_node_without_security_policy(network, args):
    security_context_dir = snp.get_security_context_dir()
    with tempfile.TemporaryDirectory() as snp_dir:
        if security_context_dir is not None:
            shutil.copytree(security_context_dir, snp_dir, dirs_exist_ok=True)
            os.remove(os.path.join(snp_dir, snp.ACI_SEV_SNP_FILENAME_SECURITY_POLICY))

        new_node = network.create_node()
        network.join_node(
            new_node,
            args.package,
            args,
            timeout=3,
            snp_uvm_security_context_dir=snp_dir if security_context_dir else None,
            from_snapshot=False,
        )
        network.trust_node(new_node, args)
        return network


@reqs.description("Remove raw security policy from trusted host data and join new node")
def test_add_node_with_stubbed_security_policy(network, args):
    LOG.info("Remove raw security policy from trusted host data")
    primary, _ = network.find_nodes()

    host_data, security_policy = infra.utils.get_host_data_and_security_policy(
        infra.platform_detection.get_platform(), args.package
    )

    network.consortium.remove_host_data(
        primary, infra.platform_detection.get_platform(), host_data
    )
    network.consortium.add_host_data(
        primary,
        infra.platform_detection.get_platform(),
        host_data,
        "",  # Remove the raw security policy metadata, while retaining the host_data key
    )

    # If we don't throw an exception, joining was successful
    new_node = network.create_node()
    network.join_node(new_node, args.package, args, timeout=3, from_snapshot=False)
    network.trust_node(new_node, args)

    # Revert to original state
    network.consortium.remove_host_data(
        primary, infra.platform_detection.get_platform(), host_data
    )
    network.consortium.add_host_data(
        primary, infra.platform_detection.get_platform(), host_data, security_policy
    )
    return network


@reqs.description("Start node with mismatching security policy")
@reqs.snp_only()
def test_start_node_with_mismatched_host_data(network, args):
    try:
        security_context_dir = snp.get_security_context_dir()
        with tempfile.TemporaryDirectory() as snp_dir:
            if security_context_dir is not None:
                shutil.copytree(security_context_dir, snp_dir, dirs_exist_ok=True)
                with open(
                    os.path.join(snp_dir, snp.ACI_SEV_SNP_FILENAME_SECURITY_POLICY),
                    "w",
                    encoding="utf-8",
                ) as f:
                    f.write(b64encode(b"invalid_security_policy").decode())

            new_node = network.create_node()
            network.join_node(
                new_node,
                args.package,
                args,
                timeout=3,
                snp_uvm_security_context_dir=snp_dir if security_context_dir else None,
                from_snapshot=False,
            )
    except (TimeoutError, RuntimeError):
        LOG.info("As expected, node with invalid security policy failed to startup")
        network.ignore_error_pattern_on_shutdown(
            "Fatal error: Node startup failed; see stdout logs for details"
        )
    else:
        raise AssertionError("Node startup unexpectedly succeeded")

    return network


@reqs.description("Node with untrusted measurement fails to join")
def test_add_node_with_untrusted_measurement(network, args):
    primary, _ = network.find_nodes()

    measurement = infra.utils.get_measurement(
        infra.platform_detection.get_platform(), args.package
    )

    LOG.info("Removing this measurement so that a new joiner is refused")
    network.consortium.remove_measurement(
        primary, infra.platform_detection.get_platform(), measurement
    )

    new_node = network.create_node()
    try:
        network.join_node(new_node, args.package, args, timeout=3, from_snapshot=False)
    except infra.network.MeasurementNotFound:
        LOG.info("As expected, node with untrusted measurement failed to join")
    else:
        raise AssertionError("Node join unexpectedly succeeded")

    network.consortium.add_measurement(
        primary,
        infra.platform_detection.get_platform(),
        measurement,
    )
    return network


def register_signed_statement(node, signed_statement):
    with node.client("user0") as client:
        r = client.post(
            "/app/log/signed_statement",
            body=signed_statement,
            headers={"Content-Type": "application/cose"},
        )
        assert (
            r.status_code == http.HTTPStatus.OK
        ), f"Failed to register signed statement: {r.status_code} {r.body.text()}"
        txid = r.headers["x-ms-ccf-transaction-id"]
        LOG.info(f"Registered signed statement at txid {txid}")

        infra.commit.wait_for_commit(
            client,
            seqno=int(txid.split(".")[1]),
            view=int(txid.split(".")[0]),
            timeout=10,
        )

        max_retries = 30
        transparent_statement = None

        for attempt in range(max_retries):
            r = client.get(
                "/app/log/transparent_statement",
                headers={infra.clients.CCF_TX_ID_HEADER: txid},
                log_capture=[],
            )
            if r.status_code == http.HTTPStatus.OK:
                transparent_statement = r.body.data()
                LOG.info(
                    f"Got transparent statement of {len(transparent_statement)} bytes"
                )
                break
            elif r.status_code == http.HTTPStatus.ACCEPTED:
                LOG.debug(
                    f"Historical state not yet available, retrying ({attempt + 1}/{max_retries})"
                )
                time.sleep(0.1)
            else:
                raise AssertionError(
                    f"Unexpected response {r.status_code}: {r.body.text()}"
                )
        assert (
            transparent_statement is not None
        ), f"Failed to get transparent statement for txid {txid} after {max_retries} retries"
        return transparent_statement


def check_join_failure_diagnostic(join_error):
    """Check that a rejected joiner reported a fatal stderr diagnostic that
    does not include the join response body."""
    _, err_path = join_error.node.get_logs()
    with open(err_path, "r", encoding="utf-8") as f:
        err = f.read()
    assert "Fatal error: Join request to" in err, err
    assert "host data is not authorised" not in err, err


def assert_node_join_fails(network, args):
    """Create a node and assert that joining the network raises HostDataNotFound."""
    new_node = network.create_node()
    try:
        network.join_node(new_node, args.package, args, timeout=3, from_snapshot=False)
    except infra.network.HostDataNotFound as e:
        LOG.info(f"As expected, node join failed: {e.error_line}")
        assert (
            "host data is not authorised" in e.error_line
        ), f"Expected 'host data is not authorised' in error, got: {e.error_line}"
        check_join_failure_diagnostic(e)
    else:
        raise AssertionError("Node join unexpectedly succeeded")


def get_cose_signatures_config(node):
    """Read the COSE signatures issuer and subject from a node's config file."""
    config_path = os.path.join(node.common_dir, f"{node.local_node_id}.config.json")
    with open(config_path, encoding="utf-8") as f:
        config = json.load(f)
    cose_sigs = config["command"]["start"]["cose_signatures"]
    return cose_sigs["issuer"], cose_sigs["subject"]


def make_node_join_policy(issuer, min_svn, receipt_issuer, receipt_subject):
    """Return a JS code-update policy that validates statement issuer, SVN,
    and CCF receipt issuer/subject"""

    return f"""export function apply(transparent_statements) {{
  for (const ts of transparent_statements) {{
    if (ts.phdr.cwt.iss !== "{issuer}") {{
      return "Invalid issuer";
    }}
    if (ts.phdr.cwt.svn < {min_svn}) {{
      return "SVN too low";
    }}
    for (const r of ts.receipts) {{
      if (r.cwt.iss !== "{receipt_issuer}") {{
        return "Invalid receipt issuer";
      }}
      if (r.cwt.sub !== "{receipt_subject}") {{
        return "Invalid receipt subject";
      }}
    }}
  }}
  return true;
}}"""


def prepare_joiner_with_statement(args, network, transparent_statement):
    """Write a transparent statement to disk and return deep-copied args pointing to it."""
    statement_path = os.path.join(network.common_dir, "transparent_statement.cose")
    with open(statement_path, "wb") as f:
        f.write(transparent_statement)
    joiner_args = copy.deepcopy(args)
    joiner_args.host_data_transparent_statement_path = statement_path
    return joiner_args


@reqs.description("Node with untrusted host data fails to join")
def test_add_node_via_code_policy(network, args):
    primary, _ = network.find_nodes()

    host_data, security_policy = infra.utils.get_host_data_and_security_policy(
        infra.platform_detection.get_platform(), args.package
    )

    # Make sure host_data isn't explicitly allowed.
    network.consortium.remove_host_data(
        primary, infra.platform_detection.get_platform(), host_data
    )

    # Join must fail without trusted host_data or code update policy.
    assert_node_join_fails(network, args)

    receipt_issuer, receipt_subject = get_cose_signatures_config(primary)

    # Register a signed statement with SVN=500 and remember the issuer.
    signed_statement, issuer = create_signed_statement(
        payload=bytes.fromhex(host_data), sub="Some feed", svn=500, eku="2.999"
    )
    transparent_statement = register_signed_statement(primary, signed_statement)

    # Join with valid evidence first, while the primary may still be fetching
    # identity history. The same joiner must retry rather than shut down.
    network.consortium.set_node_join_policy(
        primary,
        make_node_join_policy(
            issuer,
            min_svn=500,
            receipt_issuer=receipt_issuer,
            receipt_subject=receipt_subject,
        ),
    )
    joiner_args = prepare_joiner_with_statement(args, network, transparent_statement)
    new_node = network.create_node()
    network.join_node(
        new_node, joiner_args.package, joiner_args, timeout=20, from_snapshot=False
    )
    network.trust_node(new_node, joiner_args)

    # --- Statement IAT is outside the signing certificate validity period ---
    invalid_iat_statement, invalid_iat_issuer = create_signed_statement(
        payload=bytes.fromhex(host_data),
        sub="Some feed",
        svn=500,
        eku="2.999",
        iat=1,
    )
    invalid_iat_transparent_statement = register_signed_statement(
        primary, invalid_iat_statement
    )
    invalid_iat_joiner_args = prepare_joiner_with_statement(
        args, network, invalid_iat_transparent_statement
    )
    network.consortium.set_node_join_policy(
        primary,
        make_node_join_policy(
            invalid_iat_issuer,
            min_svn=500,
            receipt_issuer=receipt_issuer,
            receipt_subject=receipt_subject,
        ),
    )
    assert_node_join_fails(network, invalid_iat_joiner_args)

    joiner_args = prepare_joiner_with_statement(args, network, transparent_statement)

    # --- Policy 1: SVN too low (requires >= 501, statement has 500) ---
    network.consortium.set_node_join_policy(
        primary,
        make_node_join_policy(
            issuer,
            min_svn=501,
            receipt_issuer=receipt_issuer,
            receipt_subject=receipt_subject,
        ),
    )
    assert_node_join_fails(network, joiner_args)

    # --- Policy 2: wrong transparent statement issuer ---
    network.consortium.set_node_join_policy(
        primary,
        make_node_join_policy(
            "did:x509:different-issuer",
            min_svn=500,
            receipt_issuer=receipt_issuer,
            receipt_subject=receipt_subject,
        ),
    )
    assert_node_join_fails(network, joiner_args)

    # --- Policy 3: wrong CCF receipt issuer ---
    network.consortium.set_node_join_policy(
        primary,
        make_node_join_policy(
            issuer,
            min_svn=500,
            receipt_issuer="different.issuer.com",
            receipt_subject=receipt_subject,
        ),
    )
    assert_node_join_fails(network, joiner_args)

    # --- Policy 4: wrong CCF receipt subject ---
    network.consortium.set_node_join_policy(
        primary,
        make_node_join_policy(
            issuer,
            min_svn=500,
            receipt_issuer=receipt_issuer,
            receipt_subject="different.subject",
        ),
    )
    assert_node_join_fails(network, joiner_args)

    # Cleanup: restore host data and remove code update policy.
    network.consortium.add_host_data(
        primary,
        infra.platform_detection.get_platform(),
        host_data,
        security_policy,
    )
    network.consortium.remove_node_join_policy(primary)

    return network


@reqs.description("Node with untrusted host data fails to join")
def test_add_node_with_untrusted_host_data(network, args):
    primary, _ = network.find_nodes()

    host_data, security_policy = infra.utils.get_host_data_and_security_policy(
        infra.platform_detection.get_platform(), args.package
    )

    LOG.info("Removing this host data value so that a new joiner is refused")
    network.consortium.remove_host_data(
        primary, infra.platform_detection.get_platform(), host_data
    )

    new_node = network.create_node()
    try:
        network.join_node(new_node, args.package, args, timeout=3, from_snapshot=False)
    except infra.network.HostDataNotFound as e:
        LOG.info("As expected, node with untrusted host data failed to join")
        check_join_failure_diagnostic(e)
    else:
        raise AssertionError("Node join unexpectedly succeeded")

    network.consortium.add_host_data(
        primary,
        infra.platform_detection.get_platform(),
        host_data,
        security_policy,
    )
    return network


@reqs.description("Node with no UVM endorsements fails to join")
@reqs.snp_only()
def test_add_node_with_no_uvm_endorsements(network, args):
    LOG.info("Add new node without UVM endorsements (expect failure)")

    security_context_dir = snp.get_security_context_dir()
    with tempfile.TemporaryDirectory() as snp_dir:
        if security_context_dir is not None:
            shutil.copytree(security_context_dir, snp_dir, dirs_exist_ok=True)
            os.remove(os.path.join(snp_dir, snp.ACI_SEV_SNP_FILENAME_UVM_ENDORSEMENTS))

        try:
            new_node = network.create_node()
            network.join_node(
                new_node,
                args.package,
                args,
                timeout=3,
                snp_uvm_security_context_dir=snp_dir if security_context_dir else None,
                from_snapshot=False,
            )
        except infra.network.MeasurementNotFound:
            LOG.info("As expected, node with no UVM endorsements failed to join")
        else:
            raise AssertionError("Node join unexpectedly succeeded")

        LOG.info("Add trusted measurement")
        primary, _ = network.find_nodes()
        with primary.client() as client:
            r = client.get("/node/quotes/self")
            measurement = r.body.json()["measurement"]
        network.consortium.add_snp_measurement(primary, measurement)

        LOG.info("Add new node without UVM endorsements (expect success)")
        # This succeeds because node measurement are now trusted
        new_node = network.create_node()
        network.join_node(
            new_node,
            args.package,
            args,
            timeout=3,
            snp_uvm_security_context_dir=snp_dir if security_context_dir else None,
            from_snapshot=False,
        )
        new_node.stop()

        network.consortium.remove_snp_measurement(primary, measurement)

    return network


@reqs.description("Node running other package (binary) fails to join")
@reqs.not_snp(
    "Not yet supported as all nodes run the same measurement AND security policy in SNP CI"
)
def test_add_node_with_different_package(network, args):
    if infra.platform_detection.is_snp():
        LOG.warning(
            "Skipping test_add_node_with_different_package with SNP - policy does not currently restrict packages"
        )
        return network

    replacement_package = get_replacement_package(args)

    LOG.info(f"Adding unsupported node running {replacement_package}")
    exception_thrown = None
    try:
        new_node = network.create_node()
        network.join_node(
            new_node,
            replacement_package,
            args,
            timeout=3,
            from_snapshot=False,
        )

    except (infra.network.MeasurementNotFound, infra.network.HostDataNotFound) as err:
        exception_thrown = err

    assert (
        exception_thrown is not None
    ), f"Adding a node with {replacement_package} should fail"
    if infra.platform_detection.is_virtual():
        assert isinstance(
            exception_thrown, infra.network.HostDataNotFound
        ), "Virtual node package should affect host data"
    else:
        raise ValueError("Unchecked platform")

    return network


def get_replacement_package(args):
    return (
        "samples/apps/logging/logging" if args.package == "js_generic" else "js_generic"
    )


def remove_retired_nodes(network, primary, nodes, timeout):
    """
    Wait for retired nodes to become removable, delete them from the service,
    then stop them and remove them from local network tracking.

    :param network: Network object tracking the node locally.
    :param primary: Current primary used to query and delete the retired nodes.
    :param nodes: Retired nodes to remove.
    :param timeout: Maximum time to wait for the nodes to become removable.
    :raises TimeoutError: If any node is not listed as removable before timeout.
    """
    pending_nodes = {node.node_id: node for node in nodes}
    end_time = time.time() + timeout
    removable_nodes = None
    node_statuses = {}
    while pending_nodes and time.time() < end_time:
        try:
            with primary.client(connection_timeout=timeout) as c:
                removable_nodes = c.get("/node/network/removable_nodes").body.json()
                removable_node_ids = {n["node_id"] for n in removable_nodes["nodes"]}
                check_commit = Checker(c)
                for node_id, node in list(pending_nodes.items()):
                    if node_id in removable_node_ids:
                        r = c.delete(f"/node/network/nodes/{node_id}")
                        check_commit(r)
                        node.stop()
                        del pending_nodes[node_id]
                    else:
                        node_statuses[node_id] = c.get(
                            f"/node/network/nodes/{node_id}"
                        ).body.json()
        except ConnectionRefusedError:
            pass
        time.sleep(0.1)
    if pending_nodes:
        raise TimeoutError(
            "Timed out waiting for nodes to become removable: "
            f"pending_nodes={list(pending_nodes)}, "
            f"removable_nodes={removable_nodes}, node_statuses={node_statuses}"
        )


def _test_update_all_nodes(network, args, atomic_reconfiguration=False):
    """
    Update every node to the replacement package.

    By default, fresh nodes are trusted first and old nodes are retired one by
    one. When atomic_reconfiguration is true, all fresh nodes are trusted and
    all old nodes are retired in a single governance proposal.

    :param network: Network to update.
    :param args: Test arguments, including current package and timeouts.
    :param atomic_reconfiguration: Whether to use one reconfiguration proposal.
    :return: The updated network.
    """
    replacement_package = get_replacement_package(args)

    primary, _ = network.find_nodes()

    initial_measurement = infra.utils.get_measurement(
        infra.platform_detection.get_platform(), args.package
    )
    initial_host_data, initial_security_policy = (
        infra.utils.get_host_data_and_security_policy(
            infra.platform_detection.get_platform(), args.package
        )
    )
    new_measurement = infra.utils.get_measurement(
        infra.platform_detection.get_platform(), replacement_package
    )
    new_host_data, new_security_policy = infra.utils.get_host_data_and_security_policy(
        infra.platform_detection.get_platform(), replacement_package
    )

    measurement_changed = initial_measurement != new_measurement
    host_data_changed = initial_host_data != new_host_data
    assert (
        measurement_changed or host_data_changed
    ), "Cannot test code update, as new package produced identical measurement and host_data as original"

    LOG.info("Add new measurement and host_data")
    network.consortium.add_measurement(
        primary, infra.platform_detection.get_platform(), new_measurement
    )
    network.consortium.add_host_data(
        primary,
        infra.platform_detection.get_platform(),
        new_host_data,
        new_security_policy,
    )

    with primary.api_versioned_client(api_version=args.gov_api_version) as uc:
        r = uc.get("/gov/service/join-policy")
        assert r.status_code == http.HTTPStatus.OK, r
        platform_policy = r.body.json()[infra.platform_detection.get_platform()]

        if measurement_changed:
            LOG.info("Check reported trusted measurements")
            actual_measurements: list = platform_policy["measurements"]

            expected_measurements = [initial_measurement, new_measurement]

            actual_measurements.sort()
            expected_measurements.sort()
            assert (
                actual_measurements == expected_measurements
            ), f"{actual_measurements} != {expected_measurements}"

            LOG.info("Remove old measurement")
            network.consortium.remove_measurement(
                primary, infra.platform_detection.get_platform(), initial_measurement
            )

            r = uc.get("/gov/service/join-policy")
            assert r.status_code == http.HTTPStatus.OK, r
            actual_measurements = r.body.json()[
                infra.platform_detection.get_platform()
            ]["measurements"]

            expected_measurements.remove(initial_measurement)

            actual_measurements.sort()
            expected_measurements.sort()
            assert (
                actual_measurements == expected_measurements
            ), f"{actual_measurements} != {expected_measurements}"

        if initial_host_data != new_host_data:

            def format_expected_host_data(entries):
                if infra.platform_detection.is_snp():
                    return {
                        host_data: security_policy
                        for host_data, security_policy in entries
                    }
                elif infra.platform_detection.is_virtual():
                    return {host_data for host_data, _ in entries}
                else:
                    raise ValueError(
                        f"Unsupported platform: {infra.platform_detection.get_platform()}"
                    )

            LOG.info("Check reported trusted host datas")
            actual_host_datas = platform_policy["hostData"]
            if infra.platform_detection.is_virtual():
                actual_host_datas = set(actual_host_datas)
            expected_host_datas = format_expected_host_data(
                [
                    (initial_host_data, initial_security_policy),
                    (new_host_data, new_security_policy),
                ]
            )
            assert (
                actual_host_datas == expected_host_datas
            ), f"{actual_host_datas} != {expected_host_datas}"

            LOG.info("Remove old host_data")
            network.consortium.remove_host_data(
                primary, infra.platform_detection.get_platform(), initial_host_data
            )

            r = uc.get("/gov/service/join-policy")
            assert r.status_code == http.HTTPStatus.OK, r
            actual_host_datas = r.body.json()[infra.platform_detection.get_platform()][
                "hostData"
            ]
            if infra.platform_detection.is_virtual():
                actual_host_datas = set(actual_host_datas)
            expected_host_datas = format_expected_host_data(
                [(new_host_data, new_security_policy)]
            )
            assert (
                actual_host_datas == expected_host_datas
            ), f"{actual_host_datas} != {expected_host_datas}"

    old_nodes = network.get_joined_nodes().copy()
    new_nodes = []

    LOG.info("Start fresh nodes running new code")
    for _ in range(len(old_nodes)):
        new_node = network.create_node()
        network.join_node(new_node, replacement_package, args, from_snapshot=False)
        new_nodes.append(new_node)

    if atomic_reconfiguration:
        LOG.info("Trust fresh nodes and retire original nodes in one proposal")
        valid_from = datetime.now(UTC) - CERTIFICATE_VALID_FROM_OFFSET
        network.consortium.replace_nodes(
            primary,
            old_nodes,
            new_nodes,
            valid_from=valid_from,
            timeout=args.ledger_recovery_timeout,
        )
        # The accepted proposal retires every old node, so only the new nodes
        # can elect the next primary.
        new_primary, _ = network.wait_for_new_primary_in(new_nodes, nodes=new_nodes)
        primary = new_primary
        for new_node in new_nodes:
            new_node.wait_for_node_to_join(timeout=args.ledger_recovery_timeout)
            new_node.set_certificate_validity_period(
                valid_from, args.maximum_node_certificate_validity_days
            )
        check_can_progress(new_primary)
        remove_retired_nodes(
            network, new_primary, old_nodes, args.ledger_recovery_timeout
        )
    else:
        LOG.info("Trust fresh nodes")
        for new_node in new_nodes:
            network.trust_node(new_node, args)

        LOG.info("Retire original nodes running old code")
        for node in old_nodes:
            primary, _ = network.find_nodes()
            network.retire_node(primary, node)
            # Elections take (much) longer than a backup removal which is just
            # a commit, so we need to adjust our timeout accordingly, hence this branch
            if node.node_id == primary.node_id:
                new_primary, _ = network.wait_for_new_primary(primary)
                primary = new_primary
                check_can_progress(new_primary)
            node.stop()

    args.package = replacement_package

    LOG.info("Check the network is still functional")
    check_can_progress(new_node)
    return network


@reqs.description("Update all nodes code")
@reqs.not_snp(
    "Not yet supported as all nodes run the same measurement AND security policy in SNP CI"
)
def test_update_all_nodes(network, args):
    return _test_update_all_nodes(network, args)


@reqs.description("Update all nodes code with atomic reconfiguration")
@reqs.not_snp(
    "Not yet supported as all nodes run the same measurement AND security policy in SNP CI"
)
def test_update_all_nodes_atomically(network, args):
    return _test_update_all_nodes(network, args, atomic_reconfiguration=True)


@reqs.description("Adding a new measurement invalidates open proposals")
@reqs.not_snp("Cannot produce alternative measurement on SNP")
def test_proposal_invalidation(network, args):
    primary, _ = network.find_nodes()

    LOG.info("Create an open proposal")
    pending_proposals = []
    with primary.client(None, "member0") as c:
        new_member_proposal, _, _ = network.consortium.generate_and_propose_new_member(
            primary, key_params=args.participants_key_params
        )
        pending_proposals.append(new_member_proposal.proposal_id)

    LOG.info("Add temporary measurement")
    temporary_measurement = infra.utils.get_measurement(
        infra.platform_detection.get_platform(),
        get_replacement_package(args),
    )
    network.consortium.add_measurement(
        primary, infra.platform_detection.get_platform(), temporary_measurement
    )

    LOG.info("Confirm open proposals are dropped")
    with primary.api_versioned_client(
        None, "member0", api_version=args.gov_api_version
    ) as c:
        for proposal_id in pending_proposals:
            r = c.get(f"/gov/members/proposals/{proposal_id}")
            assert r.status_code == 200, r.body.text()
            assert r.body.json()["proposalState"] == "Dropped", r.body.json()

    LOG.info("Remove temporary measurement")
    network.consortium.remove_measurement(
        primary, infra.platform_detection.get_platform(), temporary_measurement
    )

    return network


@reqs.description(
    "Node fails to join if KV contains no UVM endorsements roots of trust"
)
@reqs.snp_only()
def test_add_node_with_no_uvm_endorsements_in_kv(network, args):
    LOG.info("Remove KV endorsements roots of trust (expect failure)")
    primary, _ = network.find_nodes()

    uvm_endorsements = get_trusted_uvm_endorsements(primary, args.gov_api_version)
    assert (
        len(uvm_endorsements) == 1
    ), f"Expected one UVM endorsement, {uvm_endorsements}"
    did, value = next(iter(uvm_endorsements.items()))
    feed, _data = next(iter(value.items()))

    network.consortium.remove_snp_uvm_endorsement(primary, did, feed)

    try:
        new_node = network.create_node()
        network.join_node(new_node, args.package, args, timeout=3, from_snapshot=False)
    except infra.network.UVMEndorsementsNotAuthorised:
        LOG.info("As expected, node with no UVM endorsements failed to join")
    else:
        raise AssertionError("Node join unexpectedly succeeded")

    return network


def run_attestation_checks(args):
    with infra.network.network(
        args.nodes, args.binary_dir, args.debug_nodes, pdb=args.pdb
    ) as network:
        network.start_and_open(args)

        test_verify_quotes(network, args)

        # Measurements
        test_measurements_tables(network, args)
        if not infra.platform_detection.is_snp():
            test_add_node_with_untrusted_measurement(network, args)

        # Host data/security policy
        test_host_data_tables(network, args)
        test_add_node_with_untrusted_host_data(network, args)

        if infra.platform_detection.is_snp():
            test_add_node_via_code_policy(network, args)

            # Virtual has no security policy, _only_ host data (unassociated with anything)
            test_add_node_with_stubbed_security_policy(network, args)
            test_start_node_with_mismatched_host_data(network, args)
            test_add_node_without_security_policy(network, args)
            test_tcb_version_tables(network, args)

            # Endorsements
            test_endorsements_tables(network, args)
            test_add_node_with_no_uvm_endorsements(network, args)

            test_verify_quotes(network, args)
            test_add_node_with_no_uvm_endorsements_in_kv(network, args)


def run_node_join_policy(args):
    with infra.network.network(
        args.nodes, args.binary_dir, args.debug_nodes, pdb=args.pdb
    ) as network:
        # Delay the first bootstrap retry so receipt verification can race it.
        network.start_and_open(args, identity_history_fetch_retry_interval="10s")

        test_add_node_via_code_policy(network, args)


def run_code_updates(args):
    with infra.network.network(
        args.nodes, args.binary_dir, args.debug_nodes, pdb=args.pdb
    ) as network:
        network.start_and_open(args)

        # NB: Assumes the current nodes are still using args.package, so must run before test_update_all_nodes
        test_proposal_invalidation(network, args)

        # This is in practice equivalent to either "unknown measurement" or "unknown host data", but is explicitly
        # testing that (without artifically removing/corrupting those values) a replacement package differs
        # in one of these values
        test_add_node_with_different_package(network, args)
        test_update_all_nodes_atomically(network, args)
        # Upgrade back to the original package to keep sequential coverage
        # and exercise consecutive full-network upgrades.
        test_update_all_nodes(network, args)

        test_verify_quotes(network, args)


if __name__ == "__main__":
    cr = ConcurrentRunner()

    targets = [("attestation", run_attestation_checks)]
    if not infra.platform_detection.is_snp():
        targets.extend(
            [
                ("join-policy", run_node_join_policy),
                ("code-updates", run_code_updates),
            ]
        )

    for name, target in targets:
        cr.add(
            name,
            target,
            package="samples/apps/logging/logging",
            nodes=infra.e2e_args.min_nodes(cr.args, f=1),
        )

    cr.run()
