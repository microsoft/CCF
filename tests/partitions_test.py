# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

import contextlib
import copy
import http
import os
import pprint
import socket
import subprocess
import threading
import time
from collections import defaultdict
from datetime import UTC, datetime, timedelta

import ccf.ledger
import infra.concurrency
import infra.consistency_trace
import infra.e2e_args
import infra.interfaces
import infra.logging_app as app
import infra.net
import infra.network
import infra.partitions
import suite.test_requirements as reqs
from ccf.tx_id import TxID
from e2e_logging import verify_receipt
from infra.checker import check_can_progress, check_does_not_progress
from infra.log_capture import flush_info
from infra.runner import ConcurrentRunner
from infra.tx_status import TxStatus
from loguru import logger as LOG
from reconfiguration import test_ledger_invariants

# Arbitrary high record id, chosen to avoid clashing with ids used by other
# tests sharing the same network/ledger.
UNCOMMITTABLE_RECORD_ID_START = 420000
COMMITTED_RECORD_ID = UNCOMMITTABLE_RECORD_ID_START - 1
# Each uncommittable record repeats the test message this many times, so that
# a handful of records comfortably exceed the small chunk size below and
# reliably force a new ledger chunk to be written to disk while isolated.
UNCOMMITTABLE_MESSAGE_REPEAT = 1024
# Small chunk size so that the writes made while the primary is isolated are
# guaranteed to roll over into new (uncommitted) ledger chunks quickly.
UNCOMMITTABLE_TEST_LEDGER_CHUNK_BYTES = "16KB"


@reqs.description("Invalid partitions are not allowed")
def test_invalid_partitions(network, args):
    nodes = network.get_joined_nodes()

    try:
        network.partitioner.partition(
            [nodes[0], nodes[2]],
            [nodes[1], nodes[2]],
        )
        assert False, "Node should not appear in two or more partitions"
    except ValueError:
        pass

    try:
        network.partitioner.partition()
        assert False, "At least one partition should be specified"
    except ValueError:
        pass

    invalid_local_node_id = -1
    new_node = infra.node.Node(
        invalid_local_node_id, infra.interfaces.HostSpec().with_args(args)
    )
    try:
        network.partitioner.partition([new_node])
        assert False, "All nodes should belong to network"
    except ValueError:
        pass

    return network


@reqs.description("Partitions cover every node-to-node listener")
def test_partitioned_node_connections(network, args):
    node, other = network.get_joined_nodes()[:2]
    interfaces = [node.n2n_interface]
    if node.host.node_to_node_tls_interface is not None:
        interfaces.append(node.host.node_to_node_tls_interface)

    def connect(interface):
        return socket.create_connection(
            (interface.host, interface.port),
            timeout=0.5,
            source_address=(other.node_client_host, 0),
        )

    for interface in interfaces:
        with connect(interface):
            pass

    with network.partitioner.isolate_node(
        node, other, infra.partitions.IsolationDir.INBOUND_REQUESTS
    ):
        for interface in interfaces:
            try:
                with connect(interface):
                    pass
            except TimeoutError:
                continue
            raise AssertionError(
                f"Partition did not block node listener {interface.host}:{interface.port}"
            )

    for interface in interfaces:
        with connect(interface):
            pass

    return network


@reqs.description("Partition primary + f nodes")
def test_partition_majority(network, args):
    primary, backups = network.find_nodes()

    # Create a partition with primary + half remaining nodes (i.e. majority)
    partition = [primary]
    partition.extend(backups[len(backups) // 2 :])

    # Wait for all nodes to be have reached the same level of commit, so that
    # nodes outside of partition can become primary after this one is dropped
    network.wait_for_all_nodes_to_commit(primary=primary)

    # The primary should remain stable while the partition is active
    # Note: Context manager
    initial_view = None
    with network.partitioner.partition(partition):
        try:
            network.wait_for_new_primary(
                primary,
                timeout_multiplier=3,
            )
            assert False, "No new primary should be elected when partitioning majority"
        except TimeoutError:
            LOG.info("No new primary, as expected")
            with primary.client() as c:
                res = c.get("/node/network")  # Well-known read-only endpoint
                body = res.body.json()
                initial_view = body["current_view"]

    # The partitioned nodes will have called elections, but due to not having a majority, will be unable to increase their view.
    # When the partition is lifted, this may cause a new election.
    network.wait_for_primary_unanimity(min_view=initial_view)

    return network


@reqs.description("Isolate primary from one backup")
@reqs.exactly_n_nodes(3)
def test_isolate_primary_from_one_backup(network, args):
    p, backups = network.find_nodes()
    b_0, _b_1 = backups

    # Issue one transaction, waiting for all nodes to be have reached
    # the same level of commit, so that nodes outside of partition can
    # become primary after this one is dropped
    # Note: Because of https://github.com/microsoft/CCF/issues/2224, we need to
    # issue a write transaction instead of just reading the TxID of the latest entry
    initial_txid = network.txs.issue(network, send_private=False)

    # Isolate first backup from primary so that first backup becomes candidate
    # in a new term and wins the election
    # Note: Managed manually
    rules = network.partitioner.isolate_node(p, b_0)

    # This is what we expect to happen:
    # - b_0 first times out and calls an election
    # - As it is up to date with b_1, it will win that election,
    #   and after being elected emit a signature.
    # - p will then step down via CheckQuorum
    # - p will then try to call multiple elections but at most become a PreVoteCandidate,
    #   and not disrupt the cluster, as it cannot pass pre-vote due to missing the signature
    #   from b_0's leadership election

    LOG.info(
        f"Check that primary {p.local_node_id} reports increasing last ack time for partitioned backup {b_0.local_node_id} and the partitioned backup's election timeout also increases"
    )

    last_ack = 0
    timeout = time.time() + 2 * network.args.election_timeout_ms / 1000
    while True:
        with p.client() as c:
            r = c.get("/node/consensus", log_capture=[]).body.json()["details"]
            ack = r["acks"][b_0.node_id]["last_received_ms"]
            has_stepped_down = r["leadership_state"] in {"Follower", "PreVoteCandidate"}
            if not has_stepped_down:
                assert (
                    ack >= last_ack
                ), f"Nodes {p.local_node_id} and {b_0.local_node_id} are no longer partitioned"
                last_ack = ack
        with b_0.client() as c:
            r = c.get("/node/consensus", log_capture=[]).body.json()["details"]
            if r["leadership_state"] == "Leader":
                LOG.info(
                    f"Backup {b_0.local_node_id} has become primary in new view {r['current_view']}"
                )
                new_view = r["current_view"]
                break
        if time.time() > timeout:
            raise RuntimeError(
                f"Backup {b_0.local_node_id} did not become primary within timeout"
            )

        time.sleep(0.1)

    p.wait_for_leadership_state(
        initial_txid.view,
        ["Follower", "PreVoteCandidate"],
        timeout=4 * network.args.election_timeout_ms / 1000,
    )

    # Verify that b_0 is stably the primary, and that p is a Follower/PreVoteCandidate
    timeout = time.time() + 2 * network.args.election_timeout_ms / 1000
    while time.time() < timeout:
        with b_0.client() as c:
            r = c.get("/node/consensus", log_capture=[]).body.json()["details"]
            assert (
                r["leadership_state"] == "Leader" and r["current_view"] == new_view
            ), f"Backup {b_0.local_node_id} is no longer primary for {new_view}"
        with p.client() as c:
            r = c.get("/node/consensus", log_capture=[]).body.json()["details"]
            assert r["leadership_state"] in {
                "Follower",
                "PreVoteCandidate",
            }, f"Primary {p.local_node_id} is no longer follower"
        time.sleep(0.1)

    LOG.info("A stable majority is not enough while a backup is still isolated")
    try:
        network.wait_for_stability(timeout_multiplier=3)
    except TimeoutError:
        pass
    else:
        assert False, "Partitioned network reported full stability"

    # Explicitly drop rules before continuing
    rules.drop()

    # primary should now observe partitioned backup as primary
    network.wait_for_new_primary_in({b_0}, nodes=[p])

    network.wait_for_stability()

    return network


@reqs.description("Isolate and reconnect primary")
def test_isolate_and_reconnect_primary(network, args, **kwargs):
    primary, backups = network.find_nodes()

    with primary.client() as c:
        primary_view = c.get("/node/consensus").body.json()["details"]["current_view"]

    with network.partitioner.partition(backups):
        lost_tx_resp = check_does_not_progress(primary)

        new_primary, _ = network.wait_for_new_primary(primary, nodes=backups)
        new_tx_resp = check_can_progress(new_primary)

        # CheckQuorum: the primary node should automatically step
        # down if it has not heard back from a majority of backups.
        # However, it is not guaranteed that the transient follower state
        # will be observed, so wait for candidate state instead.
        # The isolated primary will stay in follower state once Pre-Vote
        # is implemented. https://github.com/microsoft/CCF/issues/2577
        primary.wait_for_leadership_state(
            # We want view >= primary_view, but comparison is > so subtract 1
            primary_view - 1,
            ["Follower", "PreVoteCandidate"],
            timeout=2 * args.election_timeout_ms / 1000,
        )

    # Check reconnected former primary has caught up
    with primary.client() as c:
        try:
            # There will be at least one full election cycle for nothing, where the
            # re-joining node fails to get elected but causes others to rev up their
            # term. After that, a successful election needs to take place, and we
            # arbitrarily allow 3 time periods to avoid being too brittle when
            # CCF consensus protocol timeouts line up badly.
            c.wait_for_commit(new_tx_resp, timeout=(network.election_duration * 4))
        except TimeoutError:
            details = c.get("/node/consensus").body.json()
            assert (
                False
            ), f"Stuck before {new_tx_resp.view}.{new_tx_resp.seqno}: {pprint.pformat(details)}"

        # Check it has dropped anything submitted while partitioned
        r = c.get(f"/node/tx?transaction_id={lost_tx_resp.view}.{lost_tx_resp.seqno}")
        status = TxStatus(r.body.json()["status"])
        assert status == TxStatus.Invalid, r
        infra.consistency_trace.tx_status(r.body.json())


@reqs.description("New joiner helps liveness")
@reqs.exactly_n_nodes(3)
def test_new_joiner_helps_liveness(network, args):
    primary, backups = network.find_nodes()

    # Issue some transactions, so there is a ledger history that a new node must receive
    network.txs.issue(network, number_txs=10, send_private=False)

    # Remove a node, leaving the network frail
    network.retire_node(primary, backups[-1])
    backups[-1].stop()

    primary, backups = network.find_nodes()

    with contextlib.ExitStack() as stack:
        # Add a new node, but partition them before trusting them
        new_node = network.create_node(args.nodes[0])
        network.join_node(
            new_node,
            args.package,
            args,
            from_snapshot=False,
            fetch_recent_snapshot=True,
        )
        new_joiner_partition = [new_node]
        new_joiner_rules = stack.enter_context(
            network.partitioner.partition([primary, *backups], new_joiner_partition)
        )

        # Trust the new node, and wait for commit of this (but don't ask the new node itself, which doesn't know this yet)
        network.trust_node(new_node, args, no_wait=True)
        check_can_progress(primary)

        # Partition the primary, temporarily creating a minority service that cannot make progress
        minority_partition = backups[len(backups) // 2 :] + new_joiner_partition
        minority_rules = stack.enter_context(
            network.partitioner.partition(minority_partition)
        )
        # This is an unusual situation, where we've actually produced a dead partitioned node.
        # Initially writes may redirect to the old primary, and then
        # the node transitions to a candidate with nobody to talk to. Rather than trying to
        # catch the errors of these states quickly, we just sleep until the latter state is
        # reached, and then confirm it was reached.
        time.sleep(network.observed_election_duration)
        with backups[0].client("user0") as c:
            r = c.post("/app/log/public", {"id": 42, "msg": "Hello world"})
            assert r.status_code == http.HTTPStatus.SERVICE_UNAVAILABLE

        # Restore the new node to the service
        new_joiner_rules.drop()

        # Confirm that the new node catches up, and progress can be made in this majority partition
        network.wait_for_new_primary(primary, minority_partition)
        check_can_progress(new_node)

        # Explicitly drop rules before continuing
        minority_rules.drop()

        network.wait_for_primary_unanimity()
        primary, _ = network.find_nodes()
        network.wait_for_all_nodes_to_commit(primary=primary)


@reqs.description("Test node-to-node channel behaviour once certs have expired")
@reqs.exactly_n_nodes(3)
def test_expired_certs(network, args):
    primary, (backup_a, backup_b) = network.find_nodes()

    def set_certs(from_days_diff, validity_period_days, nodes):
        valid_from = str(
            infra.crypto.datetime_to_X509time(
                datetime.now(UTC) + timedelta(days=from_days_diff)
            )
        )
        for node in nodes:
            network.consortium.set_node_certificate_validity(
                primary,
                node,
                valid_from=valid_from,
                validity_period_days=validity_period_days,
            )
            node.set_certificate_validity_period(
                valid_from,
                validity_period_days,
            )
            # Wait for this node to receive this updated cert, and start advertising it
            timeout = 2
            end_time = time.time() + timeout
            while True:
                try:
                    node.verify_certificate_validity_period()
                    LOG.info("Successfully updated cert")
                    break
                except ValueError as ve:
                    LOG.warning(f"Cert is still old value: {ve}")
                    assert (
                        time.time() < end_time
                    ), f"Cert has not been updated after {timeout}s"
                    time.sleep(0.2)

    # Expired cert is only an issue on channel creation.
    # Force channel creation by partitioning to cause controlled election.
    with contextlib.ExitStack() as stack:
        # Partition backup_b from others
        with network.partitioner.partition([backup_b]):
            # Advance state, committed by presence on primary and backup_a
            with primary.client("user0") as c:
                r = c.post("/app/log/public", {"id": 42, "msg": "hello world"})
                assert r.status_code == http.HTTPStatus.OK, r
                c.wait_for_commit(r)

            # Expire the certs of primary and backup_a - these are the only viable
            # candidates due to the newly committed suffix
            # NB: Once we start doing this, speaking to these nodes is tricky, because
            # client auth will also fail => disable ca verification
            primary.verify_ca_by_default = False
            backup_a.verify_ca_by_default = False
            set_certs(
                from_days_diff=-30, validity_period_days=7, nodes=(primary, backup_a)
            )

            # Partition primary, so that backup_a is only viable candidate, and must try
            # to create channels to backup_b
            stack.enter_context(network.partitioner.partition([primary]))

        # Restore connectivity between backups and wait for election
        network.wait_for_primary_unanimity(
            nodes=[backup_a, backup_b], min_view=r.view + 1
        )

        # Should now be able to make progress
        check_can_progress(backup_a)

    # Restore connectivity with primary, an election may or may not happen
    network.wait_for_stability(min_view=r.view + 1)

    # Set valid node certs so that future clients can speak to these nodes
    set_certs(from_days_diff=-1, validity_period_days=7, nodes=(primary, backup_a))

    # Can now speak to these again
    primary.verify_ca_by_default = True
    backup_a.verify_ca_by_default = True

    return network


@reqs.description("A node can use a rolled-back certificate renewal")
@reqs.exactly_n_nodes(3)
def test_rolled_back_node_certificate(network, args):
    renewed_node, backups = network.find_nodes()
    network.wait_for_all_nodes_to_commit(primary=renewed_node)

    def get_stored_certificate(remote_node):
        with remote_node.api_versioned_client(api_version=args.gov_api_version) as c:
            r = c.get(f"/gov/service/nodes/{renewed_node.node_id}")
            assert r.status_code == http.HTTPStatus.OK, r
            return r.body.json()["certificate"]

    original_cert = get_stored_certificate(renewed_node)

    LOG.info("Renew the primary's certificate while it is isolated")
    with network.partitioner.partition(
        [renewed_node], name="isolate primary during certificate renewal"
    ):
        renewal = network.consortium.set_node_certificate_validity(
            renewed_node,
            renewed_node,
            valid_from=str(
                infra.crypto.datetime_to_X509time(datetime.now(UTC) - timedelta(days=1))
            ),
            validity_period_days=args.maximum_node_certificate_validity_days - 1,
            wait_for_commit=False,
        )

        uncommitted_cert = get_stored_certificate(renewed_node)
        assert uncommitted_cert != original_cert
        assert (
            infra.crypto.compute_public_key_der_hash_hex_from_pem(uncommitted_cert)
            == renewed_node.node_id
        )

        new_primary, _ = network.wait_for_new_primary(renewed_node, nodes=backups)
        rollback_tx = check_can_progress(new_primary)

    LOG.info("Confirm the certificate renewal was rolled back")
    new_primary = network.wait_for_primary_unanimity(nodes=backups)
    with renewed_node.client() as c:
        c.wait_for_commit(
            rollback_tx,
            timeout=network.election_duration * 4,
        )
    network.wait_for_node_commit_sync(timeout=network.election_duration * 4)
    assert get_stored_certificate(renewed_node) == original_cert

    with new_primary.client() as c:
        r = c.get(
            f"/node/tx?transaction_id="
            f"{renewal.completed_view}.{renewal.completed_seqno}"
        )
        assert TxStatus(r.body.json()["status"]) == TxStatus.Invalid, r
        infra.consistency_trace.tx_status(r.body.json())

    LOG.info("Confirm the re-elected node can use the rolled-back certificate")
    force_become_primary(network, args, renewed_node)
    with renewed_node.client("user0") as c:
        r = c.post(
            "/app/log/public",
            {"id": 7059, "msg": "Signed after certificate renewal rollback"},
        )
        assert r.status_code == http.HTTPStatus.OK, r
        c.wait_for_commit(r)

    receipt = renewed_node.get_receipt(
        view=r.view,
        seqno=r.seqno,
    ).json()
    assert receipt["node_id"] == renewed_node.node_id
    assert receipt["cert"] == uncommitted_cert
    verify_receipt(receipt, network.cert)

    return network


@reqs.description("Test election while reconfiguration is in flight")
@reqs.at_least_n_nodes(3)
def test_election_reconfiguration(network, args):
    # Test for issue described in https://github.com/microsoft/CCF/issues/3948
    # Note: this test makes use of node-endorsed secondary RPC interface since
    # new nodes never observe commit of their configuration and thus never
    # open their service-endorsed primary RPC interface.
    LOG.info("Join new nodes without trusting them just yet")
    new_nodes = []
    # Start N+1 new nodes to make sure they cannot elect one of them as a primary
    # without approval from the original configuration
    for _ in range(len(network.nodes) + 1):
        rpc_interfaces = {
            infra.interfaces.PRIMARY_RPC_INTERFACE: infra.interfaces.RPCInterface(
                host="localhost"
            )
        }
        rpc_interfaces.update(infra.interfaces.make_secondary_interface())
        new_node = network.create_node(
            infra.interfaces.HostSpec(rpc_interfaces).with_args(args)
        )
        network.join_node(new_node, args.package, args, from_snapshot=False)
        new_nodes.append(new_node)

    # Wait until all backups know about these joins, so they have an equal chance of
    # becoming primary afterwards
    network.wait_for_node_commit_sync()

    # An election may have occurred while the new nodes were joining. Use the
    # current roles so the partition does not isolate the actual primary.
    primary = network.wait_for_primary_unanimity()
    backups = network.find_backups(primary=primary)

    LOG.info("Isolate original backups and issue reconfiguration of another quorum")
    # Partition backups _from each other_
    with network.partitioner.partitions([backup] for backup in backups):
        LOG.info("Trust all new nodes in one single proposal")
        # Note: Commit is stuck since a majority of backups in initial configuration
        # are isolated
        network.consortium.trust_nodes(
            primary,
            [n.node_id for n in new_nodes],
            valid_from=datetime.now(UTC),
            wait_for_commit=False,
        )

        for node in new_nodes:
            node.wait_for_node_to_join(
                interface_name=infra.interfaces.SECONDARY_RPC_INTERFACE
            )
            # Wait for configuration tx to be replicated to new node
            network.wait_for_node_in_store(
                node,
                node.node_id,
                ccf.ledger.NodeStatus.TRUSTED,
                interface_name=infra.interfaces.SECONDARY_RPC_INTERFACE,
            )

        LOG.info(f"Stop primary node {primary.local_node_id} to trigger election")
        primary.stop()

        LOG.info(
            "Make sure that new nodes cannot elect a primary node among themselves"
        )
        try:
            network.wait_for_new_primary(
                primary,
                nodes=new_nodes,
                interface_name=infra.interfaces.SECONDARY_RPC_INTERFACE,
                timeout_multiplier=3,
            )
        except infra.network.PrimaryNotFound:
            LOG.info(
                "As expected, new primary could not be elected as old configuration could not make progress"
            )
        else:
            assert False, "No new primary should be elected while partition is up"

        LOG.info("Stop all new nodes")
        for node in new_nodes:
            node.stop()

    LOG.info(
        "As partition is lifted, check that isolated original backups elect primary"
    )
    network.wait_for_primary_unanimity(nodes=backups)

    LOG.info("Retire former primary and add new node")
    network.retire_node(backups[0], primary)
    new_node = network.create_node(args.nodes[0])
    network.join_node(new_node, args.package, args, from_snapshot=False)
    network.trust_node(new_node, args)

    return network


@reqs.description("Join rollback after primary isolation")
@reqs.exactly_n_nodes(3)
def test_join_rollback_on_primary_isolation(network, args):
    primary, backups = network.find_nodes()
    network.wait_for_all_nodes_to_commit(primary=primary)

    LOG.info("Join a pending node on an isolated primary")
    with network.partitioner.partition([primary], name="isolate primary during join"):
        pending_node = network.create_node(args.nodes[0])
        network.setup_join_node(
            pending_node,
            args.package,
            args,
            target_node=primary,
            from_snapshot=False,
        )
        pending_node.complete_join()
        # This deliberately checks the isolated primary's local state: the
        # pending join has been accepted there, but cannot be committed and must
        # be rolled back once the backups elect a new primary.
        network.wait_for_node_in_store(
            primary, pending_node.node_id, ccf.ledger.NodeStatus.PENDING
        )

        network.wait_for_new_primary(primary, nodes=backups)

    LOG.info("Check the pending join is retried after rollback")
    primary = network.wait_for_stability()
    network.wait_for_node_in_store(
        primary,
        pending_node.node_id,
        ccf.ledger.NodeStatus.PENDING,
        timeout=args.ledger_recovery_timeout,
    )
    valid_from = datetime.now(UTC)
    network.consortium.trust_node(
        primary,
        pending_node.node_id,
        valid_from=valid_from,
        timeout=args.ledger_recovery_timeout,
    )
    pending_node.wait_for_node_to_join(timeout=args.ledger_recovery_timeout)
    pending_node.set_certificate_validity_period(
        valid_from, args.maximum_node_certificate_validity_days
    )
    network.wait_for_all_nodes_to_commit(primary=primary)
    check_can_progress(primary)

    LOG.info("Trust a pending node on an isolated primary")
    primary = network.wait_for_stability()
    backups = network.find_backups(primary=primary)
    host_spec = infra.interfaces.HostSpec().with_args(args)
    host_spec.rpc_interfaces.update(infra.interfaces.make_secondary_interface())
    trusted_node = network.create_node(host_spec)
    network.join_node(
        trusted_node,
        args.package,
        args,
        target_node=primary,
        from_snapshot=False,
    )
    network.wait_for_all_nodes_to_commit(primary=primary)

    cluster_nodes = [primary, *backups]
    isolated_primary = network.wait_for_primary_unanimity(nodes=cluster_nodes)
    backups = [n for n in cluster_nodes if n.node_id != isolated_primary.node_id]

    with network.partitioner.partition(
        [isolated_primary, trusted_node], name="isolate primary and joiner during trust"
    ):
        network.consortium.trust_node(
            isolated_primary,
            trusted_node.node_id,
            valid_from=datetime.now(UTC),
            wait_for_commit=False,
        )
        trusted_node.wait_for_node_to_join(
            interface_name=infra.interfaces.SECONDARY_RPC_INTERFACE,
            timeout=args.ledger_recovery_timeout,
        )
        # This deliberately checks the isolated primary's local state: the
        # trusted transition has been observed by the joiner, but cannot be
        # committed and must be rolled back once the backups elect a new primary.
        network.wait_for_node_in_store(
            isolated_primary, trusted_node.node_id, ccf.ledger.NodeStatus.TRUSTED
        )
        with isolated_primary.client() as c:
            r = c.get("/node/consensus")
            assert r.status_code == http.HTTPStatus.OK, r
            assert trusted_node.node_id in r.body.json()["details"]["acks"], r

        _, new_term = network.wait_for_new_primary(isolated_primary, nodes=backups)
        new_primary = network.wait_for_primary_unanimity(
            nodes=backups, min_view=new_term
        )
        rollback_tx = check_can_progress(
            new_primary, timeout=args.ledger_recovery_timeout
        )

    LOG.info("Check the trusted transition is rolled back and can be retried")
    # The rolled-back joiner is not yet a member of the stable configuration.
    primary = network.wait_for_stability(nodes=[isolated_primary, *backups])
    with isolated_primary.client() as c:
        c.wait_for_commit(rollback_tx, timeout=args.ledger_recovery_timeout)
    network.wait_for_node_in_store(
        isolated_primary,
        trusted_node.node_id,
        ccf.ledger.NodeStatus.PENDING,
        timeout=args.ledger_recovery_timeout,
    )
    with isolated_primary.client() as c:
        r = c.get("/node/consensus")
        assert r.status_code == http.HTTPStatus.OK, r
        details = r.body.json()["details"]
        assert trusted_node.node_id not in details["acks"], details
        assert {b.node_id for b in backups}.issubset(details["acks"].keys()), details
    network.wait_for_node_in_store(
        primary,
        trusted_node.node_id,
        ccf.ledger.NodeStatus.PENDING,
        timeout=args.ledger_recovery_timeout,
    )
    valid_from = datetime.now(UTC)
    network.consortium.trust_node(
        primary,
        trusted_node.node_id,
        valid_from=valid_from,
        timeout=args.ledger_recovery_timeout,
    )
    trusted_node.wait_for_node_to_join(timeout=args.ledger_recovery_timeout)
    trusted_node.set_certificate_validity_period(
        valid_from, args.maximum_node_certificate_validity_days
    )
    network.wait_for_all_nodes_to_commit(primary=primary)
    check_can_progress(primary)
    network.wait_for_stability()

    return network


@reqs.description(
    "Respond-on-commit requests get an error response if the operation is lost in an election"
)
@reqs.at_least_n_nodes(3)
def test_invalidated_blocking_calls(network, args):
    for path in ["/app/log/blocking/private", "/app/log/blocking/private/receipt"]:
        _test_invalidated_blocking_call(network, args, path)


def _test_invalidated_blocking_call(network, args, blocking_path):
    primary, backups = network.find_nodes()
    network.wait_for_all_nodes_to_commit(primary=primary)
    key = 42
    val_a = "Hello"

    ready_to_go = threading.Event()
    partition_created = threading.Event()

    def blocking_send():
        LOG.info(
            f"Make a blocking respond-on-commit call to {blocking_path} on a partitioned primary"
        )
        with primary.client("user0") as c:
            ready_to_go.set()
            partition_created.wait()
            # Keep the blocking transaction beyond the new primary's first commit.
            for i in range(5):
                r = c.post("/app/log/private", {"id": key, "msg": f"{val_a} {i}"})
                assert r.status_code == http.HTTPStatus.OK, r

            r = c.post(blocking_path, {"id": key, "msg": val_a}, timeout=10)
            assert r.status_code == http.HTTPStatus.INTERNAL_SERVER_ERROR
            tx_id = r.headers[infra.clients.CCF_TX_ID_HEADER]
            body = r.body.json()
            assert body["error"]["code"] == "TransactionInvalid"
            assert (
                body["error"]["message"]
                == f"While waiting for TxID {tx_id} to commit, it was invalidated"
            )

        with primary.client() as c:
            r = c.get("/node/commit")
            assert r.status_code == http.HTTPStatus.OK, r
            committed_tx_id = TxID.from_str(r.body.json()["transaction_id"])
            assert committed_tx_id.seqno < TxID.from_str(tx_id).seqno, (
                f"Expected invalidation of {tx_id} before the commit sequence "
                f"number caught up, but commit point is {committed_tx_id}"
            )

    send_thread = infra.concurrency.Thread(target=blocking_send, name="blocking")
    send_thread.start()

    with network.partitioner.partition(backups):
        ready_to_go.wait()
        partition_created.set()

        new_primary, new_term = network.wait_for_new_primary(
            old_primary=primary, nodes=backups
        )

        LOG.info(f"Polling for commit in {new_term}")
        with new_primary.client() as c:
            timeout = 3
            end_time = time.time() + timeout
            while True:
                logs = []
                r = c.get("/node/commit", log_capture=logs)
                assert r.status_code == http.HTTPStatus.OK, r

                commit_tx_id = TxID.from_str(r.body.json()["transaction_id"])
                if commit_tx_id.view >= new_term:
                    flush_info(logs)
                    break

                if time.time() > end_time:
                    flush_info(logs)
                    raise AssertionError(
                        f"New primary made no commit progress after {timeout}s"
                    )

    LOG.info("Drop partition and wait for reunification")
    send_thread.join()
    network.wait_for_primary_unanimity()


@reqs.description(
    "Direct sessions return an error and close when the consensus view changes"
)
@reqs.supports_methods("/app/log/public")
def test_direct_session_view_changes(network, args):
    primary, backups = network.find_nodes()
    backup = backups[0]

    with contextlib.ExitStack() as stack:
        client_primary_A = stack.enter_context(
            primary.client(
                "user0",
                description_suffix="A",
                impl_type=infra.clients.RawSocketClient,
            )
        )
        client_primary_B = stack.enter_context(
            primary.client(
                "user0",
                description_suffix="B",
                impl_type=infra.clients.RawSocketClient,
            )
        )
        client_backup_C = stack.enter_context(
            backup.client(
                "user0",
                description_suffix="C",
                impl_type=infra.clients.RawSocketClient,
            )
        )
        # Create some new state
        msg_id = 42
        msg_a = "First write, to primary"
        r = client_primary_A.post(
            "/app/log/public",
            {
                "id": msg_id,
                "msg": msg_a,
            },
            allow_redirects=False,
        )
        assert r.status_code == http.HTTPStatus.OK, r

        # Read this state on a second session
        r = client_primary_B.get(f"/app/log/public?id={msg_id}", allow_redirects=False)
        assert r.status_code == http.HTTPStatus.OK, r
        assert r.body.json()["msg"] == msg_a, r

        # Wait for that to be committed on all backups
        network.wait_for_all_nodes_to_commit(primary)

        r = client_backup_C.get(f"/app/log/public?id={msg_id}", allow_redirects=False)
        assert r.status_code == http.HTTPStatus.OK, r
        assert r.body.json()["msg"] == msg_a, r

        def check_sessions_alive(sessions):
            for client in sessions:
                try:
                    r = client.get(
                        f"/app/log/public?id={msg_id}", allow_redirects=False
                    )
                    assert r.status_code == http.HTTPStatus.OK, r
                except ConnectionResetError as e:
                    raise AssertionError(
                        f"Session {client.description} was killed unexpectedly: {e}"
                    ) from e

        def check_sessions_dead(
            sessions,
        ):
            for client in sessions:
                try:
                    r = client.get(
                        f"/app/log/public?id={msg_id}", allow_redirects=False
                    )
                    assert r.status_code == http.HTTPStatus.INTERNAL_SERVER_ERROR, r
                    assert r.body.json()["error"]["code"] == "SessionConsistencyLost", r
                except ConnectionResetError as e:
                    raise AssertionError(
                        f"Session {client.description} was killed without first returning an error: {e}"
                    ) from e

                # After returning error, session should be terminated, so all subsequent requests should fail
                try:
                    client.get("/node/commit", allow_redirects=False)
                    raise AssertionError(
                        f"Session {client.description} survived unexpectedly"
                    )
                except ConnectionResetError:
                    LOG.info(f"Session {client.description} was terminated as expected")

        with network.partitioner.partition([primary]):
            # Write on partitioned primary
            msg0 = "Hello world"
            r0 = client_primary_A.post(
                "/app/log/public",
                {
                    "id": msg_id,
                    "msg": msg0,
                },
                allow_redirects=False,
            )
            assert r0.status_code == http.HTTPStatus.OK, r0

            # The direct primary connection reads its own uncommitted write.
            r1 = client_primary_A.get(
                f"/app/log/public?id={msg_id}", allow_redirects=False
            )
            assert r1.status_code == http.HTTPStatus.OK, r1
            assert r1.body.json()["msg"] == msg0, r1

            # Despite partition, these sessions remain live
            check_sessions_alive((client_primary_A, client_primary_B))

            # Once CheckQuorum takes effect and the primary stands down, all sessions
            # on the primary report a risk of inconsistency
            primary.wait_for_leadership_state(
                r0.view - 1,
                ["Follower", "PreVoteCandidate", "Candidate"],
                timeout=2 * args.election_timeout_ms / 1000,
            )

        # Once we remove the network partition, a new primary will be elected in a higher term,
        network.wait_for_primary_unanimity(min_view=r0.view + 1)

        # This will break all of the previous sessions
        check_sessions_dead(
            (
                # This session wrote state to the partitioned primary which was at risk of being lost
                client_primary_A,
                # These sessions only read old state which is still valid
                client_primary_B,
                client_backup_C,
            )
        )

    return network


@reqs.supports_methods("/app/log/public")
def test_recovery_elections(orig_network, args):
    # Ensure we have 3 nodes
    original_size = orig_network.resize(3, args)

    old_primary, _ = orig_network.find_nodes()
    with old_primary.client("user0") as c:
        LOG.warning("Writing some initial state")
        for _ in range(300):
            r = c.post(
                "/app/log/public",
                {
                    "id": 42,
                    "msg": "Uninteresting recoverable transactions",
                },
            )
            assert r.status_code == 200, r

        r = c.get("/node/network")
        assert r.status_code == 200, r
        previous_identity = orig_network.save_service_identity(args)
        c.wait_for_commit(
            orig_network.consortium.set_recovery_threshold(old_primary, 1)
        )
    orig_network.stop_all_nodes(skip_verification=True)
    current_ledger_dir, committed_ledger_dirs = old_primary.get_ledger()

    # Create a recovery network, where we will manually take the recovery steps (transition to open and submit share)
    network = infra.network.Network(
        args.nodes,
        args.binary_dir,
        args.debug_nodes,
        existing_network=orig_network,
    )
    # Make the backup which is not stalled below an unlikely election winner.
    network.per_node_args_override[2] = {
        "election_timeout_ms": args.election_timeout_ms * 10
    }
    network.start_in_recovery(
        args,
        ledger_dir=current_ledger_dir,
        committed_ledger_dirs=committed_ledger_dirs,
    )
    new_primary, new_backups = network.find_nodes()
    network.consortium.transition_service_to_open(
        new_primary, previous_service_identity=previous_identity
    )

    with new_primary.client("user0") as c:
        previous_identity = network.save_service_identity(args)

    member = network.consortium.get_active_recovery_participants()[0]

    # We need to delay a backup's private recovery process until:
    # - The primary has completed its private recovery, and fully opened the network
    # - The backup has called and won an election
    # So that the backup node _is primary_ at the point it completes private recovery.
    # We force the delay by injecting a delay into the file operations of the backup,
    # and force an election (after the primary has completed its recovery) by killing
    # the original primary node.
    backup = new_backups[0]
    LOG.info(f"Using strace to inject delays in file IO of {backup}")
    assert not backup.remote.check_done(timeout=0)

    strace_command = [
        "strace",
        f"--attach={backup.remote.remote.proc.pid}",
        "--inject=lseek:delay_exit=10s",
        "-tt",
        "--trace=lseek,read,open,openat",
        "--decode-fds=all",
        "--output=strace_output.txt",
    ]
    LOG.warning(f"About to run strace: {strace_command}")
    strace_process = subprocess.Popen(
        strace_command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    member.get_and_submit_recovery_share(new_primary)
    network.recovery_count += 1

    LOG.info("Confirming that primary completes private recovery")
    network.wait_for_state(
        new_primary,
        infra.node.State.PART_OF_NETWORK.value,
        timeout=30,
    )

    election_s = args.election_timeout_ms / 1000
    LOG.info(
        f"Holding backup stalled via strace for {election_s}, to trigger an election"
    )
    time.sleep(election_s)

    # If strace failed to stall the node, the rest of the test is meaningless.
    try:
        strace_process.communicate(timeout=1)
    except subprocess.TimeoutExpired:
        assert strace_process.returncode is None, strace_process.returncode
    else:
        assert (
            False
        ), f"strace must not have been completed yet (retcode: {strace_process.returncode})"

    LOG.info("Ending strace, and terminating primary node")
    strace_process.terminate()
    strace_process.communicate()

    new_primary.stop()

    LOG.info(
        f"Give {backup} time to finish its recovery (including becoming primary), and confirm that it dies in the process"
    )
    time.sleep(election_s)
    # The result of all of that is that this node, which had become primary while it
    # completed its private recovery, crashed at the end of recovery (rather than)
    # producing an invalid ledger).
    done_timeout_s = 15
    done = backup.remote.check_done(timeout=done_timeout_s)
    if not done:
        LOG.error(
            f"Backup node {backup} did not terminate within {done_timeout_s}s after recovery/election"
        )
        try:
            LOG.error(f"Backup node output path: {backup.remote.out}")
        except Exception as e:
            LOG.warning(f"Could not retrieve backup output path: {e}")
        try:
            network.log_stack_traces()
        except Exception as e:
            LOG.warning(f"Failed to log stack traces: {e}")
        try:
            backup.stop()
        except Exception as e:
            LOG.warning(f"Failed to stop backup node: {e}")
    assert backup.remote.check_done(
        timeout=0
    ), f"Backup node {backup} did not terminate after recovery/election period"

    network.ignore_errors_on_shutdown()
    network.stop_all_nodes(skip_verification=True)
    current_ledger_dir, committed_ledger_dirs = backup.get_ledger()

    LOG.info(
        "Trying a further recovery, to confirm that the ledger is in a recoverable state"
    )
    recovery_network = infra.network.Network(
        args.nodes,
        args.binary_dir,
        args.debug_nodes,
        existing_network=network,
    )
    recovery_network.start_in_recovery(
        args,
        ledger_dir=current_ledger_dir,
        committed_ledger_dirs=committed_ledger_dirs,
    )
    recovery_network.recover(args)

    # Restore original network size
    recovery_network.resize(original_size, args)

    return recovery_network


def force_become_primary(network, args, target_node):
    network.wait_for_node_commit_sync()
    primary, backups = network.find_nodes()

    if primary != target_node:
        # In a fully sync'd cluster this will cause the following:
        # target times out
        # target starts election and wins
        # target becomes primary and emits signature
        # target replicates signature
        # then we can remove the partition
        timeout = 4 * network.observed_election_duration
        with network.partitioner.isolate_node(primary, target_node):
            target_node.wait_for_leadership_state(0, "Leader", timeout=timeout)
            network.wait_for_node_commit_sync(nodes=backups, timeout=timeout)
        # Wait for the old primary to observe the new one
        network.wait_for_new_primary_in({target_node}, nodes=[primary])
        network.wait_for_primary_unanimity()
        primary = target_node

    # Ensure a signature has been produced in the new term
    with target_node.client("user0") as c:
        r = c.get("/node/consensus", log_capture=[]).body.json()["details"]
        assert (
            r["leadership_state"] == "Leader"
        ), f"Node {target_node.node_id} is not leader: {r}"
        sig_interval = args.sig_ms_interval / 1000
        t0 = time.time()
        timeout = 3 * sig_interval
        while time.time() - t0 < timeout:
            r = c.get("/node/commit")
            assert r.status_code == http.HTTPStatus.OK, r
            tx_id = TxID.from_str(r.body.json()["transaction_id"])
            receipt = target_node.get_receipt(view=tx_id.view, seqno=tx_id.seqno)
            receipt_issuer = receipt.json()["node_id"]
            if receipt_issuer == target_node.node_id:
                return tx_id
            time.sleep(sig_interval / 2)
        raise TimeoutError(
            f"Node {target_node.node_id} did not produce signature (and receipt) in current term after {timeout}s"
        )


def _uncommitted_ledger_files(node):
    ledger_dir = node.remote.current_ledger_path()
    return {
        f
        for f in os.listdir(ledger_dir)
        if f.startswith("ledger_")
        and not f.endswith(ccf.ledger.COMMITTED_FILE_SUFFIX)
        and not f.endswith(ccf.ledger.IGNORED_FILE_SUFFIX)
    }


def _wait_for_new_uncommitted_ledger_files(node, previous_files, timeout=10):
    end_time = time.time() + timeout
    while time.time() < end_time:
        uncommitted_files = _uncommitted_ledger_files(node)
        new_uncommitted_files = uncommitted_files - previous_files
        if new_uncommitted_files:
            LOG.info(
                f"Found new uncommitted ledger file(s) on {node.local_node_id}: {sorted(new_uncommitted_files)}"
            )
            return new_uncommitted_files
        time.sleep(0.1)

    raise TimeoutError(
        f"Node {node.local_node_id} did not write a new uncommitted ledger file"
    )


def _assert_ledger_files_contain_payload(ledger_dir, ledger_files, payload):
    for ledger_file in ledger_files:
        with open(os.path.join(ledger_dir, ledger_file), "rb") as f:
            if payload in f.read():
                return

    raise AssertionError(
        f"Expected to find payload in {sorted(ledger_files)} under {ledger_dir}"
    )


@reqs.description(
    "Restart a retired primary in place with uncommitted and uncommittable ledger files"
)
@reqs.exactly_n_nodes(3)
def test_in_place_restart_with_uncommittable_ledger(network, args):
    old_primary, backups = network.find_nodes()

    committed_msg = "Committed before primary isolation"
    with old_primary.client("user0") as c:
        r = c.post(
            "/app/log/public",
            {"id": COMMITTED_RECORD_ID, "msg": committed_msg},
        )
        assert r.status_code == http.HTTPStatus.OK, r
        c.wait_for_commit(r)

    network.consortium.force_ledger_chunk(old_primary)
    network.wait_for_all_nodes_to_commit(primary=old_primary)
    previous_uncommitted_files = _uncommitted_ledger_files(old_primary)

    uncommitted_records = [UNCOMMITTABLE_RECORD_ID_START + i for i in range(3)]
    uncommitted_msg = "Uncommittable while primary is isolated"
    uncommitted_payload = (uncommitted_msg * UNCOMMITTABLE_MESSAGE_REPEAT).encode()

    with network.partitioner.partition([old_primary]):
        with old_primary.client("user0") as c:
            for record_id in uncommitted_records:
                r = c.post(
                    "/app/log/public",
                    {
                        "id": record_id,
                        "msg": uncommitted_payload.decode(),
                    },
                )
                assert r.status_code == http.HTTPStatus.OK, r

        new_uncommitted_files = _wait_for_new_uncommitted_ledger_files(
            old_primary, previous_uncommitted_files
        )
        _assert_ledger_files_contain_payload(
            old_primary.remote.current_ledger_path(),
            new_uncommitted_files,
            uncommitted_payload,
        )

        new_primary, _ = network.wait_for_new_primary(old_primary, nodes=backups)
        network.retire_node(new_primary, old_primary)
        old_node_id = old_primary.node_id
        old_primary.stop()

    ledger_dir, read_only_ledger_dirs = old_primary.remote.get_ledger(
        f"{old_primary.local_node_id}.ledger_in_place"
    )
    assert _uncommitted_ledger_files(old_primary), (
        "Expected the stopped primary's persisted ledger to contain "
        "uncommitted files before restart"
    )
    _assert_ledger_files_contain_payload(
        ledger_dir,
        new_uncommitted_files,
        uncommitted_payload,
    )

    network.join_node(
        old_primary,
        args.package,
        args,
        target_node=new_primary,
        ledger_dir=ledger_dir,
        read_only_ledger_dirs=read_only_ledger_dirs,
        copy_ledger=False,
        from_snapshot=False,
        timeout=args.ledger_recovery_timeout,
    )
    assert old_primary.node_id != old_node_id

    # Confirm that the infra has not deleted (or otherwise lost) the
    # uncommitted ledger files that were present before the in-place restart.
    restarted_uncommitted_files = _uncommitted_ledger_files(old_primary)
    missing_uncommitted_files = new_uncommitted_files - restarted_uncommitted_files
    assert not missing_uncommitted_files, (
        "Uncommitted ledger files were unexpectedly missing after the "
        f"in-place restart: {sorted(missing_uncommitted_files)}"
    )
    _assert_ledger_files_contain_payload(
        old_primary.remote.current_ledger_path(),
        new_uncommitted_files,
        uncommitted_payload,
    )

    network.trust_node(old_primary, args)

    new_primary, _ = network.find_primary()
    with new_primary.client("user0") as c:
        r = c.get(f"/app/log/public?id={COMMITTED_RECORD_ID}")
        assert r.status_code == http.HTTPStatus.OK, r
        assert r.body.json() == {"msg": committed_msg}, r

        for record_id in uncommitted_records:
            r = c.get(f"/app/log/public?id={record_id}")
            assert r.status_code == http.HTTPStatus.NOT_FOUND, r

    check_can_progress(new_primary)
    network.stop_all_nodes(check_file_invariants=True)

    return network


def run_in_place_restart_uncommittable_ledger_check(const_args):
    LOG.info(
        "Confirm that in-place restart ignores uncommitted and uncommittable ledger files"
    )
    args = copy.deepcopy(const_args)
    args.label += "_in_place_restart_uncommitted"
    args.nodes = infra.e2e_args.nodes(args, 3)

    with infra.network.network(
        args.nodes,
        args.binary_dir,
        args.debug_nodes,
        pdb=args.pdb,
        txs=app.LoggingTxs("user0"),
        init_partitioner=True,
    ) as network:
        # Keep chunks small so isolated writes quickly create uncommitted files.
        for i in range(3):
            network.per_node_args_override[i] = {
                "ledger_chunk_bytes": UNCOMMITTABLE_TEST_LEDGER_CHUNK_BYTES
            }

        network.start_and_open(args)
        test_in_place_restart_with_uncommittable_ledger(network, args)


def run_ledger_chunk_bytes_check(const_args):
    LOG.info("Confirm that ledger chunks are determined by the primary")
    args = copy.deepcopy(const_args)

    args.label += "_ledger_chunks"

    # Don't emit snapshots
    args.snapshot_tx_interval = 10000000

    # Don't sign too-often; give time to store many entries in a single chunk
    args.sig_ms_interval = 1000

    args.nodes = infra.e2e_args.nodes(args, 3)

    with infra.network.network(
        args.nodes, args.binary_dir, init_partitioner=True
    ) as network:
        # Start each node with a different chunk size
        unit_size = 16384
        size_0 = unit_size
        size_1 = unit_size * 3
        size_2 = unit_size * 9

        def overhead(num_transactions, num_signatures):
            # From checking a sample run, the overhead consists of:
            # - 24 bytes of header + footer
            # - 202 bytes of framing/encoding for each of our transactions
            #   - Comes from
            #      16384 content
            #      + table name
            #      + JSON quoting
            #      + size prefixes
            #      + transaction header
            #      = 16586
            # - ~2100 bytes per signature transaction
            #   - Some variation from cert sizes
            #   - Increasing over time as the mini-tree grows
            #   - Adding 2400 bytes here to be safe
            # - ~4600 further bytes per signature transaction of a service
            #   with an ML-DSA-65 identity, for its second COSE signature
            #   - Adding 4800 bytes here to be safe
            ml_dsa_65_signature_overhead = 4800
            signature_size = 2400 + (
                ml_dsa_65_signature_overhead if has_pq_identity else 0
            )
            return 24 + (202 * num_transactions) + (signature_size * num_signatures)

        network.per_node_args_override[0] = {"ledger_chunk_bytes": f"{size_0}B"}
        network.per_node_args_override[1] = {"ledger_chunk_bytes": f"{size_1}B"}
        network.per_node_args_override[2] = {"ledger_chunk_bytes": f"{size_2}B"}

        network.start_and_open(args)

        primary, backups = network.find_nodes()

        has_pq_identity = network.get_pq_service_certificate(primary) is not None

        nodes_and_sizes = [
            (primary, size_0),
            (backups[0], size_1),
            (backups[1], size_2),
        ]

        chunks_per_node = 2

        chunk_ends_by_size = defaultdict(list)

        for node, chunk_size in nodes_and_sizes:
            force_become_primary(network, args, node)
            with node.client("user0") as c:
                for _ in range(chunks_per_node):
                    written = 0
                    while written < chunk_size:
                        r = c.post(
                            "/app/log/public",
                            {"id": chunk_size, "msg": "X" * unit_size},
                        )
                        assert r.status_code == http.HTTPStatus.OK, r
                        written += unit_size
                    c.wait_for_commit(r)
                    r = c.get("/node/commit")
                    assert r.status_code == http.HTTPStatus.OK, r
                    chunk_ends_by_size[chunk_size].append(
                        TxID.from_str(r.body.json()["transaction_id"])
                    )

        # When a node becomes primary, it may discover the current chunk is already over
        # the local chunk threshold, and should immediately terminate this chunk.
        # Confirm it has been correctly tracking chunk sizes while it was backup in this case.
        smallest_node, _smallest_size = nodes_and_sizes[0]
        for node, chunk_size in nodes_and_sizes[1:]:
            force_become_primary(network, args, node)
            with node.client("user0") as c:
                written = 0
                # Stop just before this node completes the chunk
                target_chunk_size = chunk_size - unit_size
                while written < target_chunk_size:
                    r = c.post(
                        "/app/log/public",
                        {"id": chunk_size, "msg": "X" * unit_size},
                    )
                    assert r.status_code == http.HTTPStatus.OK, r
                    written += unit_size
                c.wait_for_commit(r)

            force_become_primary(network, args, smallest_node)
            # Sleep long enough that this new primary node can produce a new time-based signature,
            # if they want to, to ensure they're tracking chunk sizes accurately
            time.sleep(args.sig_ms_interval / 1000)
            with smallest_node.client("user0") as c:
                r = c.get("/node/commit")
                assert r.status_code == http.HTTPStatus.OK, r
                chunk_ends_by_size[target_chunk_size].append(
                    TxID.from_str(r.body.json()["transaction_id"])
                )

        # Add a further write to trigger .committed rename of all chunks above
        with primary.client("user0") as c:
            r = c.post(
                "/app/log/public",
                {"id": 42, "msg": "Make a new chunk"},
            )
            assert r.status_code == http.HTTPStatus.OK, r
            c.wait_for_commit(r)

        # This explicitly checks that ledger chunks match on each node, which is the critical property
        network.stop_all_nodes(check_file_invariants=True)

        # Confirm that at least one ledger chunk of each expected size was produced
        current, committeds = primary.get_ledger()
        chunks = [
            os.path.join(ledger_dir, basename)
            for ledger_dir in (current, *committeds)
            for basename in os.listdir(ledger_dir)
        ]
        actual_chunk_sizes = {chunk: os.path.getsize(chunk) for chunk in chunks}

        chunk_ends_to_expected_size = {
            tx_id.seqno: size
            for size, tx_ids in chunk_ends_by_size.items()
            for tx_id in tx_ids
        }

        for path, actual_size in actual_chunk_sizes.items():
            start, end = ccf.ledger.range_from_filename(path)
            if end in chunk_ends_to_expected_size:
                chunk_size = chunk_ends_to_expected_size[end]
                num_transactions = 1 + end - start
                min_expected = chunk_size + overhead(num_transactions, num_signatures=0)
                max_expected = chunk_size + overhead(num_transactions, num_signatures=4)

                r = range(min_expected, max_expected)
                if actual_size not in r:
                    LOG.warning("About to fail. Giving some verbose logging output")
                    for ledger_dir in (current, *committeds):
                        cmd = f"ls -alv {ledger_dir}"
                        LOG.warning(f"{cmd}")
                        subprocess.run(cmd.split(" "), check=False)

                    ccf.read_ledger.run(
                        paths=[path],
                        print_mode=ccf.read_ledger.PrintMode.Contents,
                        insecure_skip_verification=True,
                    )

                assert (
                    actual_size in r
                ), f"Expected {os.path.basename(path)} (produced by a node with chunk-size {chunk_size:,}) to be between {min_expected:,} and {max_expected:,} bytes. It is actually {actual_size:,} bytes"

                del chunk_ends_to_expected_size[end]

        # Confirm we've seen all expected chunk ends
        assert len(chunk_ends_to_expected_size) == 0


@contextlib.contextmanager
def partitioned_network(args):
    """A fresh partitioned network for one group of tests.

    Each group runs on its own network so that groups can run concurrently.
    Every Partitioner owns a private iptables chain whose rules only match its
    own nodes' addresses and ports, so co-existing groups do not interfere.
    """
    with infra.consistency_trace.recording(args), infra.network.network(
        args.nodes,
        args.binary_dir,
        args.debug_nodes,
        pdb=args.pdb,
        txs=app.LoggingTxs("user0"),
        init_partitioner=True,
    ) as network:
        network.start_and_open(args)
        yield network


@reqs.description("A partitioned replica catches up from an unknown primary")
@reqs.exactly_n_nodes(3)
def test_catch_up_from_unknown_primary(network, args):
    primary, backups = network.find_nodes()
    lagging = backups[0]
    network.wait_for_all_nodes_to_commit(primary=primary)

    with contextlib.ExitStack() as partitions:
        for peer in (primary, backups[1]):
            partitions.enter_context(network.partitioner.isolate_node(lagging, peer))

        replacements = []
        for _ in range(2):
            replacement = network.create_node(args.nodes[0])
            network.join_node(replacement, args.package, args, from_snapshot=False)
            partitions.enter_context(
                network.partitioner.isolate_node(lagging, replacement)
            )
            network.trust_node(replacement, args, no_wait=True)
            replacement.wait_for_node_to_join()
            replacements.append(replacement)

        for retired in (backups[1], primary):
            network.retire_node(primary, retired)
            retired.stop()
        primary, _ = network.find_primary(nodes=replacements)

        assert primary in replacements
        check_can_progress(primary)
        with lagging.client() as client:
            for replacement in replacements:
                response = client.get(f"/node/network/nodes/{replacement.node_id}")
                assert response.status_code == http.HTTPStatus.NOT_FOUND, response
        LOG.info(
            f"Restore replica {lagging.local_node_id}, which has no metadata for "
            f"primary {primary.local_node_id} or its other replica"
        )

    network.wait_for_all_nodes_to_commit(primary=primary)
    check_can_progress(lagging)


def run_unknown_primary_catch_up(args):
    with partitioned_network(args) as network:
        test_catch_up_from_unknown_primary(network, args)


def run_basic_partitions(args):
    with partitioned_network(args) as network:
        test_invalid_partitions(network, args)
        test_partitioned_node_connections(network, args)
        test_partition_majority(network, args)
        test_isolate_primary_from_one_backup(network, args)
        test_new_joiner_helps_liveness(network, args)


def run_certificate_partitions(args):
    with partitioned_network(args) as network:
        test_expired_certs(network, args)
        test_rolled_back_node_certificate(network, args)


def run_isolate_and_reconnect(args):
    with partitioned_network(args) as network:
        for n in range(5):
            test_isolate_and_reconnect_primary(network, args, iteration=n)


def run_reconfiguration_partitions(args):
    with partitioned_network(args) as network:
        test_join_rollback_on_primary_isolation(network, args)
        test_election_reconfiguration(network, args)


def run_sessions(args):
    with partitioned_network(args) as network:
        test_invalidated_blocking_calls(network, args)
        test_direct_session_view_changes(network, args)


def run_recovery_elections(args):
    with partitioned_network(args) as network:
        # test_recovery_elections stops this network and recovers into a new
        # one, which the context manager does not own: it still holds the
        # original. Stop the returned network here, or its nodes outlive the
        # test.
        recovery_network = test_recovery_elections(network, args)
        try:
            test_ledger_invariants(recovery_network, args)
        finally:
            if recovery_network is not network:
                recovery_network.stop_all_nodes(skip_verification=True)


if __name__ == "__main__":

    def add_options(parser):
        parser.add_argument(
            "--group-subset",
            choices=("all", "consistency-traced", "untraced"),
            default="all",
            help="Select all groups, only consistency-traced groups, or only untraced groups",
        )

    cr = ConcurrentRunner(add_options=add_options)
    cr.args.snapshot_tx_interval = (
        20  # Increase snapshot frequency for faster reconfigurations
    )

    # Groups that wrap their network in partitioned_network() (which records
    # traces for lean/consistency) vs groups that construct raw networks.
    consistency_traced_groups = (
        ("basic", run_basic_partitions),
        ("unknown-primary", run_unknown_primary_catch_up),
        ("certs", run_certificate_partitions),
        ("isolate-reconnect", run_isolate_and_reconnect),
        ("reconfiguration", run_reconfiguration_partitions),
        ("sessions", run_sessions),
        ("recovery-elections", run_recovery_elections),
    )
    untraced_groups = (
        ("ledger-chunks", run_ledger_chunk_bytes_check),
        ("in-place-restart", run_in_place_restart_uncommittable_ledger_check),
    )

    if cr.args.group_subset == "consistency-traced":
        selected_groups = consistency_traced_groups
    elif cr.args.group_subset == "untraced":
        selected_groups = untraced_groups
    else:
        selected_groups = consistency_traced_groups + untraced_groups

    # Each group below runs on its own network, concurrently, and preserves the
    # relative order of the tests it contains.
    for name, target in selected_groups:
        cr.add(
            name,
            target,
            package="samples/apps/logging/logging",
            nodes=infra.e2e_args.min_nodes(cr.args, f=1),
        )

    # These groups deliberately isolate nodes and wait for elections, so they
    # are the most sensitive in the suite both to not getting CPU promptly and
    # to contention on the shared iptables table: a starved or still-partitioned
    # node looks like a failed election. Run few at once.
    cr.run(max_concurrent=2)
