# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
import http
import json
import os
import pathlib
import random
import re
import tempfile
import time
from contextlib import ExitStack
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from shutil import copy, rmtree

import ccf.ledger
import ccf.signatures
import infra.clients
import infra.commit
import infra.crypto
import infra.e2e_args
import infra.interfaces
import infra.logging_app as app
import infra.net
import infra.network
import infra.proc
import infra.proposal
import infra.utils
import suite.test_requirements as reqs
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from governance_history import check_signatures
from infra.checker import check_can_progress
from infra.snp import SNP_SUPPORT
from infra.tx_status import TxStatus
from loguru import logger as LOG

# Matches an IPv4 dotted-quad with each octet in 0-255. Used to assert that an
# IPv6-only network never wrote an IPv4 literal into any node configuration.
IPV4_ADDRESS_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
)


def _find_ipv4_values(obj, path="$"):
    # Recursively yield (json_path, value) for every string leaf that contains an
    # IPv4 literal anywhere in the given JSON-like object. Catches IPv4-mapped
    # IPv6 forms (e.g. ::ffff:127.0.0.1) too, which are not pure IPv6.
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _find_ipv4_values(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _find_ipv4_values(v, f"{path}[{i}]")
    elif isinstance(obj, str) and IPV4_ADDRESS_RE.search(obj):
        yield path, obj


def assert_no_ipv4_in_node_configs(network):
    # Post-shutdown sanity check for IPv6-only runs: every node configuration
    # written during the test (all of them are kept in the network common dir)
    # must be free of IPv4 literals, confirming no code path fell back to IPv4.
    config_files = sorted(pathlib.Path(network.common_dir).glob("*.config.json"))
    assert config_files, f"No node config files found in {network.common_dir}"
    offending = {}
    for config_file in config_files:
        with open(config_file, encoding="utf-8") as f:
            config = json.load(f)
        hits = list(_find_ipv4_values(config))
        if hits:
            offending[config_file.name] = hits
    assert not offending, f"IPv4 addresses found in IPv6-only node configs: {offending}"
    LOG.info(
        f"Confirmed {len(config_files)} node config(s) in {network.common_dir} "
        "contain no IPv4 addresses"
    )


def node_configs(network):
    configs = {}
    for node in network.get_joined_nodes():
        try:
            with node.client() as nc:
                configs[node.node_id] = nc.get("/node/config").body.json()
        except Exception as config_error:
            LOG.debug(f"Ignoring node config fetch failure: {config_error}")
    return configs


def count_nodes(configs, network):
    nodes = {str(k) for k in configs}
    stopped = {str(n.node_id) for n in network.nodes if n.is_stopped()}
    for node_id, node_config in configs.items():
        nodes_in_config = set(node_config.keys()) - stopped
        assert nodes == nodes_in_config, f"{nodes} {nodes_in_config} {node_id}"
    return len(nodes)


def wait_for_reconfiguration_to_complete(network, timeout=10):
    max_num_configs = 0
    max_rid = 0
    all_same_rid = False
    end_time = time.time() + timeout
    while max_num_configs > 1 or not all_same_rid:
        max_num_configs = 0
        all_same_rid = True
        for node in network.get_joined_nodes():
            with node.client(verify_ca=False) as c:
                try:
                    r = c.get("/node/consensus")
                    rj = r.body.json()
                    cfgs = rj["details"]["configs"]
                    num_configs = len(cfgs)
                    max_num_configs = max(max_num_configs, num_configs)
                    if num_configs == 1 and cfgs[0]["rid"] != max_rid:
                        max_rid = max(max_rid, cfgs[0]["rid"])
                        all_same_rid = False
                except Exception as ex:
                    # OK, retiring node may be gone or a joining node may not be ready yet
                    LOG.info(f"expected RPC failure because of: {ex}")
        time.sleep(0.5)
        LOG.info(f"max num configs: {max_num_configs}, max rid: {max_rid}")
        assert time.time() <= end_time, "Reconfiguration did not complete in time"


@reqs.description("Preserve node-to-node TLS endpoint metadata when joining")
def test_node_to_node_tls_metadata(network, args):
    primary, _ = network.find_primary()
    for published_address in (
        "peer.example:8082",
        "peer.example:0",
        "peer.example",
        "[2001:db8::1]:0",
    ):
        new_node = network.create_node()
        interface = infra.interfaces.NodeToNodeInterface(
            host=new_node.n2n_interface.host, published_address=published_address
        )
        new_node.host.node_to_node_tls_interface = interface
        network.join_node(
            new_node,
            args.package,
            args,
            from_snapshot=False,
        )
        new_node.stop()
        with primary.client() as c:
            r = c.get(f"/node/network/nodes/{new_node.node_id}")
            assert r.status_code == http.HTTPStatus.OK, r
            join_seqno = r.body.json()["last_written"]

        network.retire_node(primary, new_node)
        network.create_and_wait_for_ledger_chunk(primary)
        published_host, published_port = infra.interfaces.split_netloc(
            published_address
        )
        expected = deepcopy(interface)
        assert interface.port != 0
        expected.published_address = infra.interfaces.make_address(
            published_host, published_port or interface.port
        )
        with primary.get_ledger_chunk_from_api(join_seqno) as ledger:
            tables = ledger.get_transaction(join_seqno).get_public_domain().get_tables()
            info = json.loads(
                tables[ccf.ledger.NODES_TABLE_NAME][new_node.node_id.encode()]
            )
            assert info["node_to_node_tls_interface"] == (
                infra.interfaces.NodeToNodeInterface.to_json(expected)
            ), info
            assert (
                info["node_to_node_interface"]["bind_address"]
                == info["node_to_node_tls_interface"]["bind_address"]
            ), info
            assert (
                info["node_to_node_interface"]["published_address"]
                == info["node_to_node_tls_interface"]["published_address"]
            ), info
    return network


@reqs.description("Adding a node with the certificates of another service")
def test_add_node_other_service_certs(network, args):
    def other_service_cert(key, algorithm):
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Other service")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC))
            .not_valid_after(datetime.now(UTC) + timedelta(days=1))
            .sign(key, algorithm)
        )
        return cert.public_bytes(Encoding.PEM)

    # TLS trusts every certificate in the file, so the node reaches the
    # service, whose identity is then compared to the first certificate
    other_cert_path = os.path.join(network.common_dir, "other_service_cert.pem")
    with open(network.cert_path, "rb") as f:
        service_cert = f.read()
    with open(other_cert_path, "wb") as f:
        key = ec.generate_private_key(ec.SECP384R1())
        f.write(other_service_cert(key, hashes.SHA384()))
        f.write(service_cert)

    other_pq_cert_path = os.path.join(network.common_dir, "other_pq_service_cert.pem")
    with open(other_pq_cert_path, "wb") as f:
        f.write(other_service_cert(mldsa.MLDSA65PrivateKey.generate(), None))

    def join_other_service(error, **other_certs):
        # The node learns the identity of the service once it is trusted
        primary, _ = network.find_primary()
        new_node = network.create_node()
        network.join_node(
            new_node, args.package, args, from_snapshot=False, **other_certs
        )
        network.consortium.trust_node(
            primary,
            new_node.node_id,
            valid_from=datetime.now(UTC),
            timeout=args.ledger_recovery_timeout,
        )
        assert new_node.remote.check_done(
            timeout=args.ledger_recovery_timeout
        ), f"Node joined a service with another identity: {other_certs}"
        assert new_node.check_log_for_error_message(error), error
        network.retire_node(primary, new_node)
        new_node.stop()

    join_other_service(
        "Service does not match the configured service certificate: "
        "the service has another identity",
        service_cert_file=other_cert_path,
    )
    join_other_service(
        "Service does not match the configured ML-DSA service certificate: "
        "the service has another ML-DSA identity",
        join_pq_service_certificate_file=other_pq_cert_path,
    )

    new_node = network.create_node()
    network.join_node(
        new_node,
        args.package,
        args,
        join_pq_service_certificate_file=network.pq_cert_path,
    )
    network.trust_node(new_node, args)
    return network


@reqs.description("Adding a node with invalid target service certificate")
def test_add_node_invalid_service_cert(network, args):
    primary, _ = network.find_primary()

    # Incorrect target service certificate file, in this case the primary's node
    # identity
    service_cert_file = os.path.join(primary.common_dir, f"{primary.local_node_id}.pem")
    new_node = network.create_node()
    try:
        network.join_node(
            new_node,
            args.package,
            args,
            service_cert_file=service_cert_file,
            timeout=3,
            stop_on_error=True,
            from_snapshot=False,
        )
    except infra.network.ServiceCertificateInvalid:
        LOG.info(
            f"Node {new_node.local_node_id} with invalid service certificate failed to start, as expected"
        )
    else:
        assert (
            False
        ), f"Node {new_node.local_node_id} with invalid service certificate unexpectedly started"

    return network


@reqs.description("Adding a valid node")
def test_add_node(network, args, copy_snapshot=False, fetch_recent_snapshot=True):
    # Add an operator interface for early access/validation
    operator_rpc_interface = "operator_rpc_interface"

    extra_interface = infra.interfaces.RPCInterface()
    extra_interface.endorsement.authority = infra.interfaces.EndorsementAuthority.Node

    host_spec = infra.interfaces.HostSpec()
    host_spec.rpc_interfaces[operator_rpc_interface] = extra_interface
    host_spec.with_args(args)

    new_node = network.create_node(host_spec)

    snapshots_dir = None
    if copy_snapshot:
        snapshots_dir = network.get_committed_snapshots()
    network.join_node(
        new_node,
        args.package,
        args,
        snapshots_dir=snapshots_dir,
        from_snapshot=snapshots_dir is not None,
        fetch_recent_snapshot=fetch_recent_snapshot,
    )

    # Verify self-signed node certificate validity period
    new_node.verify_certificate_validity_period(interface_name=operator_rpc_interface)

    network.trust_node(
        new_node,
        args,
        validity_period_days=args.maximum_node_certificate_validity_days // 2,
    )

    if not (copy_snapshot or fetch_recent_snapshot):
        with new_node.client() as c:
            s = c.get("/node/state")
            body = s.body.json()
            assert body["node_id"] == new_node.node_id
            assert (
                body["startup_seqno"] == 0
            ), "Node started without snapshot but reports startup seqno != 0"

    # Now that the node is trusted, verify endorsed certificate validity period
    new_node.verify_certificate_validity_period()

    return network


@reqs.description("Adding a node with corrupted ledger file")
def test_add_node_with_corrupted_ledger(network, args):
    # Reproduce issue #6612: when joining from a recent snapshot, an older
    # corrupted/truncated uncommitted ledger file should not prevent startup.
    primary, _ = network.find_primary()
    snapshot_trigger_txid = primary.trigger_snapshot()
    snapshots_dir = network.get_committed_snapshots(
        primary,
        target_seqno=snapshot_trigger_txid.seqno,
        wait_for_target_seqno=True,
    )

    new_node = network.create_node()

    # Set up the join node (copies ledger and snapshots) but do not start it yet
    network.setup_join_node(
        new_node,
        args.package,
        args,
        from_snapshot=True,
        snapshots_dir=snapshots_dir,
        fetch_recent_snapshot=False,
    )

    # Find an uncommitted ledger file in the node's main ledger directory,
    # skipping any chunk which the target node had already marked as ignored
    ledger_dir = new_node.remote.get_main_ledger_dir()
    ledger_files = sorted(
        [
            f
            for f in os.listdir(ledger_dir)
            if f.startswith("ledger_")
            and not f.endswith(ccf.ledger.COMMITTED_FILE_SUFFIX)
            and not f.endswith(ccf.ledger.IGNORED_FILE_SUFFIX)
        ],
        key=lambda f: ccf.ledger.range_from_filename(f)[0],
    )
    assert ledger_files, "Expected to find uncommitted ledger files for corruption test"
    ledger_ranges = {
        ledger_file: ccf.ledger.range_from_filename(ledger_file)
        for ledger_file in ledger_files
    }

    # Prefer a chunk whose range is older than the snapshot we are joining from.
    corrupted_ledger_file = next(
        (
            f
            for f in ledger_files
            if (
                ledger_ranges[f][1] is not None
                and ledger_ranges[f][1] < snapshot_trigger_txid.seqno
            )
        ),
        ledger_files[-1],
    )

    # Corrupt the chosen uncommitted ledger file by truncating it in the middle
    # of a transaction.
    ledger = ccf.ledger.Ledger([ledger_dir], committed_only=False)
    chunk_filename = None
    target_seqno = None
    truncate_offset = None
    minimum_truncated_tx_size = (
        ccf.ledger.TransactionHeader.get_size() + ccf.ledger.GcmHeader.size() + 1
    )
    for chunk in ledger:
        if os.path.basename(chunk.filename()) != corrupted_ledger_file:
            continue

        for tx in chunk:
            offset, _ = tx.get_offsets()
            tx_size = tx.get_len()
            if tx_size <= minimum_truncated_tx_size:
                continue

            chunk_filename = chunk.filename()
            target_seqno = tx.get_txid().seqno
            truncate_offset = offset + max(
                tx_size // 2,
                minimum_truncated_tx_size,
            )
            # Corrupting a single transaction in the selected chunk is
            # sufficient to make the file malformed at this seqno.
            break

        if truncate_offset is not None:
            break

    assert truncate_offset is not None, "Should always find a transaction to corrupt"
    assert target_seqno is not None

    LOG.info(
        f"Corrupting ledger file {chunk_filename} by truncating at offset {truncate_offset}"
    )
    with open(chunk_filename, "rb+") as f:
        f.truncate(truncate_offset)

    network.run_join_node(new_node)
    network.trust_node(new_node, args)

    with new_node.client() as c:
        r = c.get("/node/state")
        assert (
            r.body.json()["startup_seqno"] != 0
        ), f"Node {new_node.local_node_id} should have started from snapshot"

    out_path, err_path = new_node.get_logs()
    assert out_path is not None and err_path is not None
    with open(out_path, encoding="utf-8") as out:
        out_logs = out.read()
    with open(err_path, encoding="utf-8") as err:
        err_logs = err.read()

    combined_logs = out_logs + err_logs
    matching_lines = [
        line
        for line in combined_logs.splitlines()
        if "Malformed incomplete ledger file" in line
        and os.path.basename(chunk_filename) in line
        and f"at seqno {target_seqno}" in line
    ]
    assert (
        matching_lines
    ), f"Expected malformed ledger log line for seqno {target_seqno}\n{combined_logs}"
    LOG.info(f"Observed malformed ledger handling: {matching_lines[0]}")

    primary, _ = network.find_primary()
    network.retire_node(primary, new_node)
    new_node.stop()
    return network


@reqs.description("Test ignore_first_sigterm")
def test_ignore_first_sigterm(network, args):
    # Note: host is supplied explicitly to avoid having differently
    # assigned IPs for the interfaces, something which the test infra doesn't
    # support widely yet.
    new_node = network.create_node()
    network.join_node(
        new_node, args.package, args, ignore_first_sigterm=True, from_snapshot=False
    )
    network.trust_node(new_node, args)

    with new_node.client() as c:
        r = c.get("/node/state")
        assert r.body.json()["stop_notice"] is False, r

    new_node.sigterm()

    with new_node.client() as c:
        r = c.get("/node/ready/app")
        assert r.status_code == http.HTTPStatus.SERVICE_UNAVAILABLE.value, r
        r = c.get("/node/ready/gov")
        assert r.status_code == http.HTTPStatus.SERVICE_UNAVAILABLE.value, r

    with new_node.client() as c:
        r = c.get("/node/state")
        assert r.body.json()["stop_notice"] is True, r

    primary, _ = network.find_primary()
    network.retire_node(primary, new_node)
    new_node.stop()
    check_can_progress(primary)
    wait_for_reconfiguration_to_complete(network)
    return network


@reqs.description("Adding a node with an invalid certificate validity period")
def test_add_node_invalid_validity_period(network, args):
    new_node = network.create_node()
    network.join_node(new_node, args.package, args, from_snapshot=False)
    try:
        network.trust_node(
            new_node,
            args,
            validity_period_days=args.maximum_node_certificate_validity_days + 1,
        )
    except infra.proposal.ProposalNotAccepted:
        LOG.info(
            "As expected, node could not be trusted since its certificate validity period is invalid"
        )
    else:
        raise AssertionError(
            "Node should not be trusted if its certificate validity period is invalid"
        )
    return network


def test_add_node_on_other_curve(network, args):
    original_curve = args.curve_id
    args.curve_id = (
        infra.network.EllipticCurve.secp256r1
        if original_curve is None
        else original_curve.next()
    )
    network = test_add_node(network, args)
    args.curve_id = original_curve
    return network


@reqs.description("Changing curve used for identity of new nodes and new services")
def test_change_curve(network, args):
    # NB: This doesn't actually test things, it just changes the configuration
    # for future tests. Expects to be part of an interesting suite
    original_curve = args.curve_id
    args.curve_id = (
        infra.network.EllipticCurve.secp256r1
        if original_curve is None
        else original_curve.next()
    )
    return network


@reqs.description("Adding a valid node from a backup")
@reqs.at_least_n_nodes(2)
def test_add_node_from_backup(network, args):
    new_node = network.create_node()
    network.join_node(
        new_node,
        args.package,
        args,
        target_node=network.find_any_backup(),
        from_snapshot=False,
    )
    network.trust_node(new_node, args)
    return network


@reqs.description("Adding a node with endorsements retrieved from remote server")
def test_add_node_endorsements_endpoints(network, args):
    # By default, SEV-SNP endorsements are retrieved from the environment on ACI.
    # However, we still want to support fetching those from a remote server, which is
    # tested here
    primary, _ = network.find_primary()
    if not SNP_SUPPORT:
        LOG.warning("Skipping test as running on non SEV-SNP")
        return network

    args_copy = deepcopy(args)
    # The public Azure cache returns 404 for the Genoa chip/TCB pairs used in CI.
    test_vectors = [
        (["Azure:invalid.azure.net:443"], False),
        (["AMD:kdsintf.amd.com"], True),
        (["AMD:invalid.amd.com"], False),
        (["THIM:$Fabric_NodeIPOrFQDN:2377"], True),
        (["THIM:invalid:2377"], False),
        (["Azure:invalid.azure.com", "AMD:kdsintf.amd.com"], True),  # Fallback server
        (["Azure:invalid.azure.com", "AMD:invalid.amd.com"], False),
    ]

    for servers, expected_result in test_vectors:
        LOG.info(
            f"Joining new node with endorsement server {servers} (expect success: {expected_result})"
        )
        new_node = network.create_node()
        args_copy.snp_endorsements_servers = servers
        # Ensure these nodes go to the specified server, and do not get their endorsements from file
        args_copy.snp_endorsements_file = "/dev/null"
        try:
            per_request_retry_timeout = 3
            if "AMD:kdsintf.amd.com" in servers:
                # Allow for AMD's 10s Retry-After plus the 3s request timeout.
                per_request_retry_timeout += 10
            network.join_node(
                new_node,
                args.package,
                args_copy,
                timeout=per_request_retry_timeout * 4 * len(servers) + 5,
                from_snapshot=False,
            )
        except infra.network.CollateralFetchTimeout as e:
            LOG.info(
                f"Node with invalid quote endorsement servers {servers} could not join as expected"
            )
            assert not expected_result

            assert (
                e.has_stopped
            ), f"Expected node to stop after timing out on fetching collateral ({e.error_line})"
            expected_retries = 4 * len(servers)
            assert (
                e.retries == expected_retries
            ), f"Expected {expected_retries} retry attempts ({e.error_line})"
        else:
            assert (
                expected_result
            ), f"Node with invalid quote endorsement servers joined unexpectedly: {servers}"
            network.retire_node(primary, new_node)
        new_node.stop()

    return network


@reqs.description("Adding a valid node from snapshot")
@reqs.at_least_n_nodes(2)
def test_add_node_from_snapshot(network, args, copy_ledger=True, from_backup=False):
    # Before adding the node from a snapshot, override at least one app entry
    # and wait for a new committed snapshot covering that entry, so that there
    # is at least one historical entry to verify.
    network.txs.issue(network, number_txs=1)
    idx, historical_entry = network.txs.get_last_tx(priv=True)
    network.txs.issue(network, number_txs=1, repeat=True)

    new_node = network.create_node()
    snapshots_dir = network.get_committed_snapshots()
    network.join_node(
        new_node,
        args.package,
        args,
        copy_ledger=copy_ledger,
        target_node=network.find_any_backup() if from_backup else None,
        snapshots_dir=snapshots_dir,
        from_snapshot=True,
    )
    network.trust_node(new_node, args)

    with new_node.client() as c:
        r = c.get("/node/state")
        assert (
            r.body.json()["startup_seqno"] != 0
        ), "Node started from snapshot but reports startup seqno of 0"

    # Finally, verify all app entries on the new node, including historical ones
    # from the historical ledger and skip historical entries if ledger
    # was not copied to node.
    network.txs.verify(node=new_node, include_historical=copy_ledger)

    # Check that historical entry can be retrieved (or not, if new node does not
    # have access to historical ledger files).
    try:
        network.txs.verify_tx(
            node=new_node,
            idx=idx,
            msg=historical_entry["msg"],
            seqno=historical_entry["seqno"],
            view=historical_entry["view"],
            historical=True,
        )
    except infra.logging_app.LoggingTxsVerifyException:
        assert (
            not copy_ledger
        ), f"New node {new_node.local_node_id} without ledger should not be able to serve historical entries"
    else:
        assert (
            copy_ledger
        ), f"New node {new_node.local_node_id} with ledger should be able to serve historical entries"

    if not copy_ledger:
        # Pick some sequence numbers before the snapshot the new node started from, and for which
        # the new node does not have corresponding ledger chunks
        missing_txids = []
        with new_node.client("user0") as c:
            r = c.get("/node/state")
            assert r.status_code == http.HTTPStatus.OK, r
            startup_seqno = r.body.json()["startup_seqno"]
            assert startup_seqno != 0, startup_seqno
            possible_seqno_range = range(1, startup_seqno)
            num_samples = min(len(possible_seqno_range), 5)
            missing_seqnos = sorted(random.sample(possible_seqno_range, num_samples))
            LOG.info(f"Verifying status of transactions at seqnos: {missing_seqnos}")
            view = 2
            for seqno in missing_seqnos:
                assert seqno != 0, "0 is not a valid seqno"
                status = TxStatus.Invalid
                while status == TxStatus.Invalid:
                    r = c.get(f"/node/tx?transaction_id={view}.{seqno}")
                    assert r.status_code == http.HTTPStatus.OK, r
                    status = TxStatus(r.body.json()["status"])
                    if status == TxStatus.Committed:
                        missing_txids.append(f"{view}.{seqno}")
                    else:
                        # Should never happen, because we're looking at seqnos for which there
                        # is a committed snapshot, and so are definitely committed.
                        assert status != TxStatus.Pending, status
                        view += 1
                        # Not likely to happen on purpose
                        assert view < 10, view

        LOG.info("Check historical queries return ACCEPTED")
        with new_node.client("user0") as c:
            for txid in missing_txids:
                # New node knows transactions are committed
                rc = c.get(f"/node/tx?transaction_id={txid}")
                status = TxStatus(r.body.json()["status"])
                assert status == TxStatus.Committed
                # But can't read their contents
                rc = c.get(f"/app/receipt?transaction_id={txid}")
                assert rc.status_code == http.HTTPStatus.ACCEPTED, rc
                time.sleep(3)
                # Not even after giving the host enough time
                rc = c.get(f"/app/receipt?transaction_id={txid}")
                assert rc.status_code == http.HTTPStatus.ACCEPTED, rc

    primary, _ = network.find_primary()
    network.retire_node(primary, new_node)
    new_node.stop()
    return network


@reqs.description("Adding as many pending nodes as current number of nodes")
@reqs.supports_methods("/app/log/private")
def test_add_as_many_pending_nodes(network, args):
    # Killing pending nodes should not change the CCF consensus protocol rules.
    primary, _ = network.find_primary()
    number_new_nodes = len(network.nodes)
    LOG.info(
        f"Adding {number_new_nodes} pending nodes - consensus rules should not change"
    )

    new_nodes = []
    for _ in range(number_new_nodes):
        new_node = network.create_node()
        network.join_node(new_node, args.package, args, from_snapshot=False)
        new_nodes.append(new_node)

    for new_node in new_nodes:
        new_node.stop()

    # Even though pending nodes (half the number of nodes) are stopped,
    # service can still make progress
    check_can_progress(primary)

    # Cleanup killed pending nodes
    for new_node in new_nodes:
        network.retire_node(primary, new_node)
        new_node.stop()

    wait_for_reconfiguration_to_complete(network)

    return network


@reqs.description("Retiring a backup")
@reqs.at_least_n_nodes(2)
@reqs.can_kill_n_nodes(1)
def test_retire_backup(network, args):
    primary, _ = network.find_primary()
    backup_to_retire = network.find_any_backup()
    network.retire_node(primary, backup_to_retire)
    backup_to_retire.stop()
    check_can_progress(primary)
    wait_for_reconfiguration_to_complete(network)
    return network


@reqs.description("Retiring the primary")
@reqs.can_kill_n_nodes(1)
def test_retire_primary(network, args):
    pre_count = count_nodes(node_configs(network), network)

    primary, backup = network.find_primary_and_any_backup()
    network.retire_node(primary, primary, timeout=15)
    primary.stop()
    # Query this backup to find the new primary. If we ask any other
    # node, then this backup may not know the new primary by the
    # time we call check_can_progress.
    new_primary, _ = network.wait_for_new_primary(primary, nodes=[backup])
    # See https://github.com/microsoft/CCF/issues/1713
    check_can_progress(new_primary)
    check_can_progress(backup)
    post_count = count_nodes(node_configs(network), network)
    assert pre_count == post_count + 1
    primary.stop()
    wait_for_reconfiguration_to_complete(network)
    return network


@reqs.description("Test node filtering by status")
def test_node_filter(network, args):
    primary, _ = network.find_primary_and_any_backup()
    with primary.client() as c:

        def get_nodes(status):
            r = c.get(f"/node/network/nodes?status={status}")
            nodes = r.body.json()["nodes"]
            # Primary may change during operation, so do not check for primary equality
            for node in nodes:
                del node["primary"]
            return sorted(nodes, key=lambda node: node["node_id"])

        trusted_before = get_nodes("Trusted")
        pending_before = get_nodes("Pending")
        retired_before = get_nodes("Retired")
        new_node = network.create_node()
        network.join_node(
            new_node, args.package, args, target_node=primary, from_snapshot=False
        )
        trusted_after = get_nodes("Trusted")
        pending_after = get_nodes("Pending")
        retired_after = get_nodes("Retired")
        assert trusted_before == trusted_after, (trusted_before, trusted_after)
        assert len(pending_before) + 1 == len(pending_after), (
            pending_before,
            pending_after,
        )
        assert retired_before == retired_after, (retired_before, retired_after)

        assert all(info["status"] == "Trusted" for info in trusted_after), trusted_after
        assert all(info["status"] == "Pending" for info in pending_after), pending_after
        assert all(info["status"] == "Retired" for info in retired_after), retired_after
    return network


@reqs.description("Get node CCF version")
def test_version(network, args):
    if args.ccf_version is None:
        LOG.warning(
            "Skipping network version check as no expected version is specified"
        )
        return

    nodes = network.get_joined_nodes()

    for node in nodes:
        with node.client() as c:
            r = c.get("/node/version")
            assert r.body.json()["ccf_version"] == args.ccf_version
            assert r.body.json()["unsafe"] == os.path.exists(
                os.path.join(args.binary_dir, "UNSAFE")
            )


def _join_request_with_target_quote(network, client):
    r = client.get("/node/quotes/self")
    assert r.status_code == http.HTTPStatus.OK, r
    quote = r.body.json()
    quote_info = {
        "format": quote["format"],
        "quote": quote["raw"],
        "endorsements": quote["endorsements"],
    }
    if "uvm_endorsements" in quote:
        quote_info["uvm_endorsements"] = quote["uvm_endorsements"]

    net = {"bind_address": "0:0"}
    with open(
        os.path.join(network.common_dir, "member0_enc_pubk.pem"), "r", encoding="utf-8"
    ) as f:
        return {
            "node_info_network": {
                "node_to_node_interface": net,
                "rpc_interfaces": {"name": net},
            },
            "consensus_type": "CFT",
            "startup_seqno": 0,
            "public_encryption_key": f.read(),
            "quote_info": quote_info,
        }


@reqs.description("Reject a join quote bound to a different TLS key")
def test_join_rejects_quote_for_different_tls_key(network, args):
    primary, _ = network.find_primary()
    with primary.client(identity="user0") as c:
        req = _join_request_with_target_quote(network, c)
        req["mldsa_supported"] = True

        def pending_node_ids():
            r = c.get("/node/network/nodes?status=Pending")
            assert r.status_code == http.HTTPStatus.OK, r
            return {node["node_id"] for node in r.body.json()["nodes"]}

        before = pending_node_ids()
        r = c.post("/node/join", body=req, validate_openapi=False)
        assert r.status_code == http.HTTPStatus.UNAUTHORIZED, r
        error = r.body.json()["error"]
        assert error["code"] == "InvalidQuote", r
        assert (
            error["message"]
            == "Quote report data does not match the hash of the public key for this node"
        ), r
        added = pending_node_ids() - before
        assert not added, added

    return network


@reqs.description("Require joiners to declare ML-DSA support for an ML-DSA service")
def test_join_without_mldsa_support(network, args):
    primary, _ = network.find_primary()
    with primary.client(identity="user0") as c:
        req = _join_request_with_target_quote(network, c)
        r = c.post("/node/join", body=req, validate_openapi=False)
        assert r.status_code == http.HTTPStatus.BAD_REQUEST, r
        error = r.body.json()["error"]
        assert error["code"] == "InvalidInput", r
        assert "ML-DSA" in error["message"], r

    return network


@reqs.description("Replace a node on the same addresses")
@reqs.can_kill_n_nodes(1)
def test_node_replacement(network, args):
    primary, backups = network.find_nodes()

    node_to_replace = backups[-1]
    LOG.info(f"Retiring node {node_to_replace.local_node_id}")
    network.retire_node(primary, node_to_replace)
    node_to_replace.stop()
    check_can_progress(primary)

    LOG.info("Adding one node on same address as retired node")
    replacement_node = network.create_node(
        f"local://{node_to_replace.get_public_rpc_address()}",
        node_port=node_to_replace.n2n_interface.port,
    )
    network.join_node(replacement_node, args.package, args, from_snapshot=False)
    network.trust_node(replacement_node, args)

    assert replacement_node.node_id != node_to_replace.node_id
    assert (
        replacement_node.get_public_rpc_host() == node_to_replace.get_public_rpc_host()
    )
    assert replacement_node.n2n_interface.port == node_to_replace.n2n_interface.port
    assert (
        replacement_node.get_public_rpc_port() == node_to_replace.get_public_rpc_port()
    )

    allowed_to_suspend_count = network.get_f() - len(network.get_stopped_nodes())
    backups_to_suspend = backups[:allowed_to_suspend_count]
    LOG.info(
        f"Suspending {len(backups_to_suspend)} other nodes to make progress depend on the replacement"
    )
    for other_backup in backups_to_suspend:
        other_backup.suspend()
    # Confirm the network can make progress
    check_can_progress(primary)
    for other_backup in backups_to_suspend:
        other_backup.resume()

    return network


@reqs.description("Join straddling a primary retirement")
@reqs.at_least_n_nodes(3)
def test_join_straddling_primary_replacement(network, args):
    # We need a fourth node before we attempt the replacement, otherwise
    # we will reach a situation where two out four nodes in the voting quorum
    # are unable to participate (one retired and one not yet joined).
    test_add_node(network, args)
    primary, _ = network.find_primary()
    new_node = network.create_node()
    network.join_node(new_node, args.package, args, from_snapshot=False)
    proposal_body = {
        "actions": [
            {
                "name": "transition_node_to_trusted",
                "args": {
                    "node_id": new_node.node_id,
                    "valid_from": str(datetime.now(UTC)),
                },
            },
            {
                "name": "remove_node",
                "args": {"node_id": primary.node_id},
            },
        ]
    }

    proposal = network.consortium.get_any_active_member().propose(
        primary, proposal_body
    )
    network.consortium.vote_using_majority(
        primary,
        proposal,
        {"ballot": "export function vote (proposal, proposer_id) { return true }"},
        timeout=10,
    )

    network.wait_for_new_primary(primary)
    new_node.wait_for_node_to_join(timeout=10)

    primary.stop()
    network.nodes.remove(primary)
    wait_for_reconfiguration_to_complete(network)
    return network


@reqs.description(
    "Test retired nodes stop signing once retired_committed is globally committed"
)
def test_retired_nodes_stop_signing_after_retired_committed(network, args):
    primary, _ = network.find_primary()

    target_seqno = network.create_and_wait_for_ledger_chunk(primary)
    # Only read the range this node replicated itself. Asking for earlier
    # seqnos would be redirected to other nodes, which may since have been
    # retired and stopped.
    # True once a subsequent signature has committed the retired_committed tx
    # itself: rc is then globally committed and the node's retired_committed
    # hook must have fired, so any further signature from that node is a
    # violation. Presence in this dict means rc has been observed for the node.
    rc_globally_committed: dict[str, bool] = {}

    with primary.get_ledger_from_api(target_seqno, local_only=True) as ledger:
        for chunk in ledger:
            for tr in chunk:
                tables = tr.get_public_domain().get_tables()

                if ccf.ledger.NODES_TABLE_NAME in tables:
                    for nid_bytes, info_ in tables[ccf.ledger.NODES_TABLE_NAME].items():
                        if info_ is None:
                            continue
                        info = json.loads(info_)
                        nid = nid_bytes.decode()
                        if (
                            info.get("retired_committed")
                            and nid not in rc_globally_committed
                        ):
                            rc_globally_committed[nid] = False

                if ccf.signatures.SIGNATURE_TX_TABLE_NAME in tables:
                    sig = ccf.signatures.parse_raw_signature_from_tx(tables)
                    assert sig is not None, tables
                    signing_node = sig.signing_node
                    sig_seqno = sig.seqno

                    # Check BEFORE marking. A node may legally emit exactly one
                    # signature past its rc tx (the chain-closer that commits it).
                    # Once that chain-closer has been seen, the node's
                    # retired_committed hook must have fired, so any further
                    # signature from that node is a violation.
                    assert not rc_globally_committed.get(signing_node, False), (
                        f"Node {signing_node} signed at seqno {sig_seqno} after "
                        f"its retired_committed was already globally committed"
                    )

                    # Ledger iteration is seqno-ordered, so any tracked rc was
                    # written at a lower seqno than this sig; the sig commits it.
                    for nid in rc_globally_committed:
                        rc_globally_committed[nid] = True

    LOG.info(
        "{} nodes had retired_committed observed throughout test",
        len(rc_globally_committed),
    )

    wait_for_reconfiguration_to_complete(network)

    return network


@reqs.description("Test node certificates validity period")
def test_node_certificates_validity_period(network, args):
    for node in network.get_joined_nodes():
        node.verify_certificate_validity_period()
    return network


@reqs.description("Add a new node without a snapshot but with the historical ledger")
def test_add_node_with_read_only_ledger(network, args):
    network.txs.issue(network, number_txs=10)
    network.txs.issue(network, number_txs=2, repeat=True)

    new_node = network.create_node()
    network.join_node(
        new_node,
        args.package,
        args,
        from_snapshot=False,
        copy_ledger=True,
        fetch_recent_snapshot=False,
    )
    network.trust_node(new_node, args)
    return network


@reqs.description("Confirm ledger contains expected entries")
def test_ledger_invariants(network, args):
    target_seqno = network.create_and_wait_for_ledger_chunk()

    for node in network.nodes:
        LOG.info(f"Examining ledger on node {node.local_node_id}")
        with ExitStack() as stack:
            if node.is_stopped():
                ledger = ccf.ledger.Ledger(
                    node.remote.ledger_paths(),
                    contiguous_suffix=True,
                )
            else:
                try:
                    ledger = stack.enter_context(
                        node.get_ledger_from_api(target_seqno, local_only=True)
                    )
                except (
                    infra.clients.CCFConnectionException,
                    infra.clients.CCFIOException,
                    TimeoutError,
                ):
                    LOG.warning(
                        "Node {} is no longer reachable; reading its ledger files "
                        "directly",
                        node.local_node_id,
                    )
                    ledger = ccf.ledger.Ledger(
                        node.remote.ledger_paths(),
                        contiguous_suffix=True,
                    )
            check_signatures(ledger)

    return network


@reqs.description("Join nodes with snapshot and ledger offsets")
def test_joining_nodes_snapshot_ledger_offset(network, args):
    primary, _ = network.find_primary()

    network.create_and_wait_for_ledger_chunk(primary)

    network.txs.issue(network, number_txs=5, send_private=False, send_public=True)
    network.txs.issue(network, number_txs=5, send_private=False, send_public=True)

    snapshot_trigger_txid = primary.trigger_snapshot()
    committed_snapshots_dir = network.get_committed_snapshots(
        primary,
        target_seqno=snapshot_trigger_txid.seqno,
        wait_for_target_seqno=True,
    )
    committed_snapshots = sorted(
        [
            f
            for f in os.listdir(committed_snapshots_dir)
            if f.startswith("snapshot_") and ccf.ledger.is_snapshot_file_committed(f)
        ],
        key=lambda f: ccf.ledger.snapshot_index_from_filename(f)[0],
    )
    assert (
        committed_snapshots
    ), f"Expected committed snapshots in {committed_snapshots_dir}"
    snapshot_file = committed_snapshots[-1]
    snapshot_seqno, _ = ccf.ledger.snapshot_index_from_filename(snapshot_file)

    snapshot_dir = os.path.join(
        network.common_dir, "joining_nodes_snapshot_ledger_offset.snapshots"
    )
    rmtree(snapshot_dir, ignore_errors=True)
    os.makedirs(snapshot_dir)
    copy(os.path.join(committed_snapshots_dir, snapshot_file), snapshot_dir)

    rest_txid = network.txs.issue(
        network, number_txs=5, send_private=False, send_public=True
    )

    assert snapshot_trigger_txid.seqno < snapshot_seqno < rest_txid.seqno, (
        snapshot_trigger_txid,
        snapshot_seqno,
        rest_txid,
    )

    target_seqno = network.create_and_wait_for_ledger_chunk(primary)
    # Only read the range this node replicated itself. Asking for earlier
    # seqnos would be redirected to other nodes, which may since have been
    # retired and stopped.
    snapshot_chunk_start = None
    snapshot_chunk_entries = None
    post_snapshot_entries = []
    base_dir = os.path.join(network.common_dir, "joining_nodes_snapshot_ledger_offset")
    rmtree(base_dir, ignore_errors=True)
    os.makedirs(base_dir)
    prefix_source_dir = os.path.join(base_dir, "ledger.prefix")
    os.makedirs(prefix_source_dir)
    prefix_ledger_paths = []
    with primary.download_ledger(target_seqno, local_only=True) as ledger_paths:
        ledger = ccf.ledger.Ledger(ledger_paths)
        for chunk in ledger:
            entries = [
                (tx.get_public_domain().get_seqno(), tx.get_raw_tx()) for tx in chunk
            ]
            if not entries:
                continue

            chunk_start = entries[0][0]
            chunk_end = entries[-1][0]
            if chunk_start <= snapshot_seqno <= chunk_end:
                snapshot_chunk_start = chunk_start
                snapshot_chunk_entries = entries
                assert (
                    chunk_end == snapshot_seqno
                ), f"Expected snapshot seqno {snapshot_seqno} at chunk boundary, got chunk {chunk_start}-{chunk_end}"

            post_snapshot_entries.extend(
                (seqno, raw_tx)
                for seqno, raw_tx in entries
                if snapshot_seqno < seqno <= rest_txid.seqno
            )

        assert (
            snapshot_chunk_start is not None
        ), f"Could not find ledger chunk ending at snapshot seqno {snapshot_seqno}"
        for source_path in ledger_paths:
            _, range_end = ccf.ledger.range_from_filename(source_path)
            if range_end is not None and range_end < snapshot_chunk_start:
                prefix_ledger_paths.append(copy(source_path, prefix_source_dir))

    assert (
        snapshot_chunk_start is not None
    ), f"Could not find ledger chunk ending at snapshot seqno {snapshot_seqno}"
    assert snapshot_chunk_entries is not None
    if snapshot_chunk_start <= snapshot_trigger_txid.seqno < snapshot_seqno:
        mid_chunk_seqno = snapshot_trigger_txid.seqno
    else:
        mid_chunk_seqno = next(
            seqno
            for seqno, _ in reversed(snapshot_chunk_entries)
            if seqno < snapshot_seqno
        )
    assert (
        post_snapshot_entries
    ), f"Expected ledger entries after snapshot {snapshot_seqno}"
    assert post_snapshot_entries[0][0] == snapshot_seqno + 1, post_snapshot_entries[0]

    variants = [
        (
            "incomplete_mid_chunk",
            [(snapshot_chunk_entries, mid_chunk_seqno, False)],
        ),
        ("complete_mid_chunk", [(snapshot_chunk_entries, mid_chunk_seqno, True)]),
        ("incomplete_snapshot", [(snapshot_chunk_entries, snapshot_seqno, False)]),
        ("complete_snapshot", [(snapshot_chunk_entries, snapshot_seqno, True)]),
        (
            "incomplete_rest",
            [
                (snapshot_chunk_entries, snapshot_seqno, True),
                (post_snapshot_entries, rest_txid.seqno, False),
            ],
        ),
    ]

    for variant_name, chunks_to_write in variants:
        variant_dir = os.path.join(base_dir, variant_name)
        current_dir = os.path.join(variant_dir, "ledger.current")
        prefix_dir = os.path.join(variant_dir, "ledger.committed")
        os.makedirs(current_dir)
        os.makedirs(prefix_dir)

        for source_path in prefix_ledger_paths:
            copy(source_path, prefix_dir)

        for entries, end_seqno, complete in chunks_to_write:
            infra.utils.write_ledger_chunk(current_dir, entries, end_seqno, complete)

        LOG.info(
            "Joining node with {} ledger variant from snapshot {}",
            variant_name,
            snapshot_file,
        )
        new_node = network.create_node()
        try:
            network.join_node(
                new_node,
                args.package,
                args,
                target_node=primary,
                ledger_dir=current_dir,
                read_only_ledger_dirs=[prefix_dir],
                from_snapshot=True,
                snapshots_dir=snapshot_dir,
                copy_ledger=False,
                fetch_recent_snapshot=False,
                timeout=10,
            )

            out_path, _ = new_node.get_logs()
            with open(out_path, encoding="utf-8") as out:
                assert f"snapshot_{snapshot_seqno}_" in out.read()

            network.retire_node(primary, new_node)
            new_node.stop()
        finally:
            if not new_node.is_stopped():
                new_node.stop()
            if new_node in network.nodes:
                network.nodes.remove(new_node)

    return network


def run_all(args, ipv6=False):
    txs = app.LoggingTxs("user0")
    with infra.network.network(
        args.nodes,
        args.binary_dir,
        args.debug_nodes,
        pdb=args.pdb,
        txs=txs,
        ipv6=ipv6,
    ) as network:
        network.start_and_open(args)

        if ipv6:
            primary, _ = network.find_primary()
            primary_host = primary.get_public_rpc_host()
            assert (
                ":" in primary_host
            ), f"Expected IPv6 primary host, got {primary_host}"
            LOG.info(f"Confirmed reconfiguration network is using IPv6: {primary_host}")

        test_version(network, args)
        test_join_rejects_quote_for_different_tls_key(network, args)
        test_join_without_mldsa_support(network, args)

        test_ignore_first_sigterm(network, args)

        test_add_as_many_pending_nodes(network, args)
        test_add_node_invalid_service_cert(network, args)
        test_add_node_other_service_certs(network, args)
        test_add_node(network, args, copy_snapshot=False, fetch_recent_snapshot=False)
        test_add_node(network, args, copy_snapshot=False, fetch_recent_snapshot=True)
        test_add_node(network, args, copy_snapshot=True, fetch_recent_snapshot=False)
        test_add_node(network, args, copy_snapshot=True, fetch_recent_snapshot=True)
        test_add_node_with_read_only_ledger(network, args)
        test_add_node_with_corrupted_ledger(network, args)
        test_join_straddling_primary_replacement(network, args)
        test_node_replacement(network, args)
        test_add_node_from_backup(network, args)
        test_add_node_endorsements_endpoints(network, args)
        test_add_node_on_other_curve(network, args)
        test_retire_backup(network, args)
        test_retire_primary(network, args)
        test_node_to_node_tls_metadata(network, args)

        test_add_node_from_snapshot(network, args)
        test_add_node_from_snapshot(network, args, from_backup=True)
        test_add_node_from_snapshot(network, args, copy_ledger=False)
        test_joining_nodes_snapshot_ledger_offset(network, args)

        test_node_filter(network, args)
        test_retired_nodes_stop_signing_after_retired_committed(network, args)

        test_node_certificates_validity_period(network, args)
        test_add_node_invalid_validity_period(network, args)

        test_ledger_invariants(network, args)

    if ipv6:
        assert_no_ipv4_in_node_configs(network)


def run_join_old_snapshot(const_args, ipv6=False):
    txs = app.LoggingTxs("user0")
    args = deepcopy(const_args)
    args.nodes = infra.e2e_args.nodes(args, 1)
    args.label += "_old_snapshot"

    with tempfile.TemporaryDirectory() as tmp_dir, infra.network.network(
        args.nodes,
        args.binary_dir,
        args.debug_nodes,
        pdb=args.pdb,
        txs=txs,
        ipv6=ipv6,
    ) as network:
        network.start_and_open(args)
        primary, _ = network.find_primary()

        # First, retrieve and save one committed snapshot
        txs.issue(network, number_txs=args.snapshot_tx_interval)
        old_committed_snapshots = network.get_committed_snapshots(primary)
        copy(
            os.path.join(
                old_committed_snapshots, os.listdir(old_committed_snapshots)[0]
            ),
            tmp_dir,
        )

        # Then generate another newer snapshot, and add two more nodes from it
        txs.issue(network, number_txs=args.snapshot_tx_interval)

        for _ in range(2):
            new_node = network.create_node()
            snapshots_dir = network.get_committed_snapshots()
            network.join_node(
                new_node,
                args.package,
                args,
                snapshots_dir=snapshots_dir,
                from_snapshot=True,
            )
            network.trust_node(new_node, args)

        # Kill primary and wait for a new one: new primary is
        # guaranteed to have started from the new snapshot
        network.retire_node(remote_node=new_node, node_to_retire=primary)
        primary.stop()
        network.wait_for_new_primary(primary)

        # Start new node from the old snapshot
        try:
            new_node = network.create_node()
            network.join_node(
                new_node,
                args.package,
                args,
                from_snapshot=True,
                snapshots_dir=tmp_dir,
                fetch_recent_snapshot=False,
                timeout=3,
            )
        except infra.network.StartupSeqnoIsOld as e:
            LOG.info(
                f"Node {new_node.local_node_id} started from old snapshot could not join the service, as expected"
            )
            assert e.has_stopped, "Expected node to stop on receiving StartupSeqnoIsOld"
        else:
            raise RuntimeError(
                f"Node {new_node.local_node_id} started from old snapshot unexpectedly joined the service"
            )

        # Start new node from no snapshot
        try:
            new_node = network.create_node()
            network.join_node(
                new_node,
                args.package,
                args,
                from_snapshot=False,
                fetch_recent_snapshot=False,
                timeout=3,
            )
        except infra.network.StartupSeqnoIsOld as e:
            LOG.info(
                f"Node {new_node.local_node_id} started without snapshot could not join the service, as expected"
            )
            assert e.has_stopped, "Expected node to stop on receiving StartupSeqnoIsOld"
        else:
            raise RuntimeError(
                f"Node {new_node.local_node_id} started without snapshot unexpectedly joined the service successfully"
            )

        # Find latest primary
        primary, backups = network.find_nodes()
        backup = backups[0]

        # Remove backup's snapshots, so that they need to redirect during snapshot-discovery
        snapshot_dir = os.path.join(
            backup.remote.remote.root, backup.remote.snapshots_dir_name
        )
        rmtree(snapshot_dir)
        pathlib.Path(snapshot_dir).mkdir(parents=True, exist_ok=True)

        # Start new node with no snapshot dir, but fetching recent snapshot on startup - this should only pass if snapshot fetch works correctly
        new_node = network.create_node()
        network.join_node(
            new_node,
            args.package,
            args,
            target_node=backup,
            from_snapshot=False,
            fetch_recent_snapshot=True,
            timeout=3,
        )


def run_join_no_snapshot_against_original_primary(const_args, ipv6=False):
    # Regression test.
    # Previously a node which should fetch a snapshot, would not as the lower limit for this was the startup snapshot of the node.
    # This test ensures that the startup seqno of a joining node is higher than the startup snapshot of the primary
    txs = app.LoggingTxs("user0")
    args = deepcopy(const_args)
    args.nodes = infra.e2e_args.nodes(args, 1)
    args.label += "_no_snapshot_against_original_primary"

    with infra.network.network(
        args.nodes,
        args.binary_dir,
        args.debug_nodes,
        pdb=args.pdb,
        txs=txs,
        ipv6=ipv6,
    ) as network:
        network.start_and_open(args)
        primary, _ = network.find_primary()

        # The original primary started without a snapshot; sanity-check this.
        with primary.client() as c:
            body = c.get("/node/state").body.json()
            assert (
                body["startup_seqno"] == 0
            ), f"Original primary should have startup_seqno == 0, got {body['startup_seqno']}"

        # Issue enough transactions for the primary to generate and commit a
        # snapshot. Wait until that snapshot is on disk.
        txs.issue(network, number_txs=args.snapshot_tx_interval)
        committed_snapshots_dir = network.get_committed_snapshots(primary)
        assert os.listdir(
            committed_snapshots_dir
        ), f"Expected committed snapshot in {committed_snapshots_dir}"

        # Assert that fetch_recent_snapshot fetches a snapshot and starts from it
        new_node = network.create_node()
        network.join_node(
            new_node,
            args.package,
            args,
            from_snapshot=False,
            fetch_recent_snapshot=True,
            timeout=10,
        )
        network.trust_node(new_node, args)
        with new_node.client() as c:
            body = c.get("/node/state").body.json()
            assert (
                body["startup_seqno"] > 0
            ), f"Joiner should have started from a fetched snapshot, got startup_seqno={body['startup_seqno']}"


def run_remove_last_node(const_args):
    # A service which removed its last trusted node could commit nothing
    # afterwards. The primary refuses the transaction which does so before it
    # writes it to its ledger, and stops, as it does for any transaction which
    # it has applied and cannot replicate.
    args = deepcopy(const_args)
    args.nodes = infra.e2e_args.nodes(args, 1)
    args.label += "_remove_last_node"

    with infra.network.network(
        args.nodes,
        args.binary_dir,
        args.debug_nodes,
        pdb=args.pdb,
    ) as network:
        network.start_and_open(args)
        primary, backups = network.find_nodes()
        assert not backups, backups

        proposal_body, careful_vote = network.consortium.make_proposal(
            "remove_node",
            node_id=primary.node_id,
        )
        active_members = network.consortium.get_active_members()
        majority_count = len(active_members) // 2 + 1
        proposal = active_members[0].propose(primary, proposal_body)
        assert (
            proposal.state == infra.proposal.ProposalState.OPEN
        ), f"Expected open proposal before votes, got {proposal.state}"
        last_view, last_seqno = proposal.view, proposal.seqno

        for member in active_members[: majority_count - 1]:
            response = member.vote(primary, proposal, careful_vote)
            assert response.status_code == http.HTTPStatus.OK.value, response
            body = response.body.json()
            proposal_state = infra.proposal.ProposalState(
                body.get("state", body.get("proposalState"))
            )
            assert (
                proposal_state == infra.proposal.ProposalState.OPEN
            ), f"Expected open proposal before deciding vote, got {proposal_state}"
            last_view, last_seqno = response.view, response.seqno

        # Wait for the proposal and non-deciding votes to commit and be
        # flushed to disk via their covering signature before the deciding
        # vote aborts the process. Otherwise buffered non-committable entries
        # may be left truncated on disk after abort().
        with primary.client() as c:
            infra.commit.wait_for_commit(c, last_seqno, last_view)
        primary.get_receipt(last_view, last_seqno, timeout=10)

        # The node reports a fatal error as it stops
        deciding_voter = active_members[majority_count - 1]
        network.ignore_errors_on_shutdown()
        try:
            deciding_voter.vote(primary, proposal, careful_vote)
        except (
            infra.clients.CCFConnectionException,
            infra.clients.CCFIOException,
            TimeoutError,
        ):
            LOG.info("The node did not answer the vote which removes it")
        else:
            raise AssertionError("The last trusted node of the service was removed")

        assert primary.remote.check_done(timeout=30), "The node is still running"

        out_path, _ = primary.get_logs()
        refusal_re = re.compile(r"Refusing configuration at (\d+): it has no nodes")
        refused_seqno = None
        with open(out_path, encoding="utf-8") as out:
            for line in out:
                if match := refusal_re.search(line):
                    refused_seqno = int(match.group(1))
                    break
        assert (
            refused_seqno is not None
        ), f"Expected configuration refusal log in {out_path}"

        ledger_paths = primary.remote.ledger_paths()
        assert ledger_paths, "Expected persisted ledger directory"
        ledger = ccf.ledger.Ledger(
            ledger_paths,
            committed_only=False,
            verification_level=ccf.ledger.VerificationLevel.OFFSETS,
        )
        seqnos = [
            tx.get_public_domain().get_seqno() for chunk in ledger for tx in chunk
        ]
        assert seqnos, "Expected persisted ledger entries before refusal"
        assert (
            max(seqnos) < refused_seqno
        ), f"Persisted ledger contains seqno {max(seqnos)} >= refused {refused_seqno}"


def _assert_ipv6_available():
    assert infra.net.ipv6_loopback_available(), (
        "IPv6 loopback (::1) is not available; CI enables IPv6 via the "
        "container --sysctl net.ipv6.conf.*.disable_ipv6=0 (see .github/workflows)"
    )


def run_ipv6(args):
    _assert_ipv6_available()

    run_all(args, ipv6=True)


# Each of these builds its own single-node network and shares no state with
# run_all, so they are registered as their own sub-tests and run concurrently
# to minimise end-to-end test duration.
def run_join_old_snapshot_ipv6(args):
    _assert_ipv6_available()

    run_join_old_snapshot(args, ipv6=True)


def run_join_no_snapshot_against_original_primary_ipv6(args):
    _assert_ipv6_available()

    run_join_no_snapshot_against_original_primary(args, ipv6=True)
