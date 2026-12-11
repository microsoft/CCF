# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
import copy
import http
import importlib.util
import json
import os
import random
import re
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from hashlib import sha256

import cbor2
import ccf.receipt
import e2e_logging
import governance_api
import governance_history
import governance_js
import infra.clients
import infra.consistency_trace
import infra.crypto
import infra.e2e_args
import infra.interfaces
import infra.log_capture
import infra.logging_app as app
import infra.member
import infra.net
import infra.network
import infra.path
import infra.proc
import infra.proposal
import jinja2
import js_compaction_conflict
import memberclient
import membership
import suite.test_requirements as reqs
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from infra.runner import ConcurrentRunner
from loguru import logger as LOG


@reqs.description("Test create endpoint is not available")
def test_create_endpoint(network, args):
    primary, _ = network.find_nodes()
    with primary.client("user0") as c:
        r = c.post("/node/create", validate_openapi=False)
        # Callers other than the node itself are rejected by the self_cert
        # authentication policy before the handler runs
        assert r.status_code == http.HTTPStatus.UNAUTHORIZED.value
        error = r.body.json()["error"]
        assert error["code"] == "InvalidAuthenticationInfo"
        assert error["details"][0]["auth_policy"] == "self_cert"
        assert (
            error["details"][0]["message"]
            == "Only the node itself can call this endpoint."
        )
    return network


@reqs.description("Test consensus status")
def test_consensus_status(network, args):
    primary, _ = network.find_nodes()
    with primary.client() as c:
        r = c.get("/node/consensus")
        assert r.status_code == http.HTTPStatus.OK.value
        assert r.body.json()["details"]["leadership_state"] == "Leader"
    return network


@reqs.description("Add user, remove user")
@reqs.supports_methods("/app/log/private")
def test_user(network, args, verify=True):
    # Note: This test should not be chained in the test suite as it creates
    # a new user and uses its own LoggingTxs
    primary, _ = network.find_nodes()
    new_user_local_id = "user3"
    new_user = network.create_user(new_user_local_id, args.participants_key_params)
    user_data = {"lifetime": "temporary"}
    network.consortium.add_user(primary, new_user.local_id, user_data)
    txs = app.LoggingTxs(user_id=new_user.local_id)
    txs.issue(
        network=network,
        number_txs=1,
    )
    if verify:
        txs.verify()
    network.consortium.remove_user(primary, new_user.service_id)
    with primary.client(new_user_local_id) as c:
        r = c.get("/app/log/private")
        assert r.status_code == http.HTTPStatus.UNAUTHORIZED.value
    return network


@reqs.description("Validate sample Jinja templates")
@reqs.supports_methods("/app/log/private")
def test_jinja_templates(network, args, verify=True):
    primary, _ = network.find_primary()

    new_user_local_id = "bob"
    new_user = network.create_user(new_user_local_id, args.participants_key_params)

    with primary.client(new_user_local_id) as c:
        r = c.post("/app/log/private", {"id": 42, "msg": "New user test"})
        assert r.status_code == http.HTTPStatus.UNAUTHORIZED.value

    template_loader = jinja2.ChoiceLoader(
        [
            jinja2.FileSystemLoader(args.jinja_templates_path),
            jinja2.FileSystemLoader(os.path.dirname(new_user.cert_path)),
        ]
    )
    template_env = jinja2.Environment(
        loader=template_loader, undefined=jinja2.StrictUndefined
    )

    proposal_template = template_env.get_template("set_user_proposal.json.jinja")
    proposal_body = proposal_template.render(cert=os.path.basename(new_user.cert_path))
    proposal = network.consortium.get_any_active_member().propose(
        primary, proposal_body
    )

    ballot_template = template_env.get_template("ballot.json.jinja")
    ballot_body = ballot_template.render(**json.loads(proposal_body))
    network.consortium.vote_using_majority(primary, proposal, ballot_body)

    with primary.client(new_user_local_id) as c:
        r = c.post("/app/log/private", {"id": 42, "msg": "New user test"})
        assert r.status_code == http.HTTPStatus.OK.value

    network.consortium.remove_user(primary, new_user.service_id)
    with primary.client(new_user_local_id) as c:
        r = c.get("/app/log/private")
        assert r.status_code == http.HTTPStatus.UNAUTHORIZED.value

    return network


@reqs.description("Add untrusted node, check no quote is returned")
def test_no_quote(network, args):
    untrusted_node = network.create_node(
        infra.interfaces.HostSpec(
            rpc_interfaces={
                infra.interfaces.PRIMARY_RPC_INTERFACE: infra.interfaces.RPCInterface(
                    endorsement=infra.interfaces.Endorsement(
                        authority=infra.interfaces.EndorsementAuthority.Node
                    )
                )
            }
        )
    )
    network.join_node(untrusted_node, args.package, args, from_snapshot=False)
    with untrusted_node.client(
        ca=os.path.join(
            untrusted_node.common_dir, f"{untrusted_node.local_node_id}.pem"
        )
    ) as uc:
        r = uc.get("/node/quotes/self")
        assert r.status_code == http.HTTPStatus.SERVICE_UNAVAILABLE, r
        assert r.body.json()["error"]["code"] == "FrontendNotOpen"
    return network


@reqs.description("Test node data set at node construction, and updated by governance")
def test_node_data(network, args):
    with tempfile.NamedTemporaryFile(mode="w+") as ntf:
        primary, _ = network.find_primary()
        with primary.client() as c:

            def get_nodes():
                r = c.get("/node/network/nodes")
                assert r.status_code == 200, (r.status_code, r.body.text())
                return {
                    node_info["node_id"]: node_info
                    for node_info in r.body.json()["nodes"]
                }

            new_node_data = {"my_id": "0xdeadbeef", "location": "The Moon"}
            json.dump(new_node_data, ntf)
            ntf.flush()
            untrusted_node = network.create_node(
                infra.interfaces.HostSpec(
                    rpc_interfaces={
                        infra.interfaces.PRIMARY_RPC_INTERFACE: infra.interfaces.RPCInterface(
                            endorsement=infra.interfaces.Endorsement(
                                authority=infra.interfaces.EndorsementAuthority.Node
                            )
                        )
                    }
                ),
                node_data_json_file=ntf.name,
            )

            # NB: This new node joins but is never trusted
            network.join_node(untrusted_node, args.package, args, from_snapshot=False)

            nodes = get_nodes()
            assert untrusted_node.node_id in nodes, nodes
            new_node_info = nodes[untrusted_node.node_id]
            assert new_node_info["node_data"] == new_node_data, new_node_info

            # The node data file is read once, when the node is created, so
            # removing it must not stop a pending node from retrying its join.
            # Each accepted retry rewrites the pending entry on the primary
            # (advancing last_written), so wait for one and check that the node
            # is still running. The primary keeps the node data from the first
            # join request, so retries cannot change the recorded data.
            ntf.close()
            previous_write = new_node_info["last_written"]
            deadline = time.time() + 10 * args.join_timer_s
            while True:
                nodes = get_nodes()
                assert untrusted_node.node_id in nodes, nodes
                new_node_info = nodes[untrusted_node.node_id]
                if new_node_info["last_written"] > previous_write:
                    break
                assert time.time() < deadline, new_node_info
                time.sleep(0.1)
            assert not untrusted_node.remote.check_done(timeout=0)
            assert new_node_info["status"] == "Pending", new_node_info

            # Set modified node data
            new_node_data["previous_locations"] = [new_node_data["location"]]
            new_node_data["location"] = "Secret Base"

            network.consortium.set_node_data(
                primary, untrusted_node.node_id, new_node_data
            )

            nodes = get_nodes()
            assert untrusted_node.node_id in nodes, nodes
            new_node_info = nodes[untrusted_node.node_id]
            assert new_node_info["node_data"] == new_node_data, new_node_info

            # Set modified node data on trusted primary
            primary_node_data = "Some plain JSON string"
            network.consortium.set_node_data(
                primary, primary.node_id, primary_node_data
            )

            nodes = get_nodes()
            assert primary.node_id in nodes, nodes
            primary_node_info = nodes[primary.node_id]
            assert (
                primary_node_info["node_data"] == primary_node_data
            ), primary_node_info

    return network


@reqs.description("Check member data")
def test_member_data(network, args):
    assert args.initial_operator_count > 0
    latest_public_tables, _ = network.get_latest_ledger_public_state()
    members_info = latest_public_tables["public:ccf.gov.members.info"]

    md_count = 0
    for member in network.get_members():
        stored_member_info = json.loads(members_info[member.service_id.encode()])
        if member.member_data:
            assert (
                stored_member_info["member_data"] == member.member_data
            ), f'stored member data "{stored_member_info["member_data"]}" != expected "{member.member_data} "'
            md_count += 1
        else:
            assert "member_data" not in stored_member_info

    assert md_count == args.initial_operator_count

    return network


@reqs.description("Check node encryption key size")
def test_node_encryption_keys(network, args):
    latest_public_tables, _ = network.get_latest_ledger_public_state()
    nodes_info = latest_public_tables["public:ccf.gov.nodes.info"]

    for node in network.get_joined_nodes():
        node_info = json.loads(nodes_info[node.node_id.encode()])
        encryption_key = load_pem_public_key(node_info["encryption_pub_key"].encode())
        assert isinstance(encryption_key, rsa.RSAPublicKey), node_info
        assert encryption_key.key_size == 3072, encryption_key.key_size

    return network


@reqs.description("Check /gov/service/members endpoint")
def check_all_members(network, args):
    primary, _ = network.find_primary()
    with primary.api_versioned_client(api_version=args.gov_api_version) as c:
        r = c.get("/gov/service/members")
        assert r.status_code == http.HTTPStatus.OK.value
        m_body = r.body.json()["value"]
        response_members = {m["memberId"]: m for m in m_body}

    network_members = network.get_members()
    assert len(network_members) == len(response_members)

    for member in network_members:
        assert member.service_id in response_members
        response_member = response_members[member.service_id]

        response_cert = response_member["certificate"]
        assert response_cert == member.cert

        response_status = infra.member.MemberStatus(response_member["status"])
        assert response_status == member.status

        response_data = response_member.get("memberData")
        assert response_data == member.member_data

        response_pub_enc_key = response_member.get("publicEncryptionKey")
        if member.recovery_role != infra.member.RecoveryRole.NonParticipant:
            enc_pub_key_file = os.path.join(
                primary.common_dir, member.member_info["encryption_public_key_file"]
            )
            with open(enc_pub_key_file, encoding="utf-8") as enc_pub_key:
                recovery_enc_key = enc_pub_key.read()
            assert response_pub_enc_key == recovery_enc_key
        else:
            assert response_pub_enc_key is None

        response_recovery_role = response_member.get("recoveryRole")
        if member.recovery_role == infra.member.RecoveryRole.Owner:
            assert response_recovery_role == "Owner"
        elif member.recovery_role == infra.member.RecoveryRole.Participant:
            assert response_recovery_role == "Participant"
        else:
            assert response_recovery_role == "NonParticipant"


@reqs.description("Test ack state digest updates")
def test_ack_state_digest_update(network, args):
    for node in network.get_joined_nodes():
        with node.client() as c:
            state = c.get("/node/state")
            assert state.status_code == http.HTTPStatus.OK, state
            assert infra.clients.CCF_TX_ID_HEADER not in state.headers, state.headers
            assert state.body.json()["last_signed_seqno"] > 0, state.body.json()

        member = network.consortium.get_any_active_member()
        updated = member.update_ack_state_digest(node)
        updated_digest = updated.body.json()
        assert updated_digest["memberId"] == member.service_id
        assert len(bytes.fromhex(updated_digest["stateDigest"])) == 32

        with node.client() as c:
            c.wait_for_commit(updated)
        with node.api_versioned_client(api_version=args.gov_api_version) as c:
            r = c.get(f"/gov/members/state-digests/{member.service_id}")
            assert r.status_code == http.HTTPStatus.OK, r
            assert r.body.json() == updated_digest

        for invalid_body in ({}, {"stateDigest": 42}):
            with node.api_versioned_client(
                *member.auth(write=True), api_version=args.gov_api_version
            ) as c:
                r = c.post(
                    f"/gov/members/state-digests/{member.service_id}:ack",
                    body=invalid_body,
                )
                assert r.status_code == http.HTTPStatus.BAD_REQUEST, r
                assert r.body.json()["error"]["code"] == "InvalidInput", r
    return network


@reqs.description("Renew certificates of all nodes, one by one")
def test_each_node_cert_renewal(network, args):
    primary, _ = network.find_primary()
    now = datetime.now(UTC)
    validity_period_allowed = args.maximum_node_certificate_validity_days - 1
    validity_period_forbidden = args.maximum_node_certificate_validity_days + 1

    test_vectors = [
        (now, validity_period_allowed, None),
        (now, None, None),  # Omit validity period (deduced from service configuration)
        (now, -1, infra.proposal.ProposalNotCreated),
        (now, validity_period_forbidden, infra.proposal.ProposalNotAccepted),
    ]

    for valid_from, validity_period_days, expected_exception in test_vectors:
        for node in network.get_joined_nodes():
            LOG.info(f"Renewing certificate for node {node.local_node_id}")
            for interface_name, rpc_interface in node.host.rpc_interfaces.items():
                LOG.debug(f"On interface {interface_name}")
                with node.client(interface_name=interface_name) as c:
                    c.get("/node/network/nodes")

                    node_cert_tls_before = node.get_tls_certificate_pem(
                        interface_name=interface_name
                    )

                    # Verify that presented self-signed certificate matches the one returned by
                    # operator endpoint
                    self_signed_cert = node.retrieve_self_signed_cert(
                        interface_name=interface_name
                    )
                    if (
                        rpc_interface.endorsement.authority
                        == infra.interfaces.EndorsementAuthority.Node
                    ):
                        assert node_cert_tls_before == self_signed_cert

                    assert (
                        infra.crypto.node_id_from_cert(
                            node_cert_tls_before, node.remote.node_id_format
                        )
                        == node.node_id
                    )

                    try:
                        network.consortium.set_node_certificate_validity(
                            primary,
                            node,
                            valid_from=valid_from,
                            validity_period_days=validity_period_days,
                        )
                        node.set_certificate_validity_period(
                            valid_from,
                            validity_period_days
                            or args.maximum_node_certificate_validity_days,
                        )
                    except Exception as e:
                        if expected_exception is None:
                            raise
                        assert isinstance(e, expected_exception)
                        continue
                    else:
                        assert (
                            expected_exception is None
                        ), "Proposal should have not succeeded"

                    # Node certificate is updated on global commit hook
                    network.wait_for_all_nodes_to_commit(primary)

                    node_cert_tls_after = node.get_tls_certificate_pem(
                        interface_name=interface_name
                    )
                    assert (
                        node_cert_tls_before != node_cert_tls_after
                    ), f"Node {node.local_node_id} certificate was not renewed"

                    # verify_ca is false since the certificate has been renewed and
                    # it needs to be retrieved from the node
                    self_signed_cert = node.retrieve_self_signed_cert(
                        interface_name=interface_name,
                        verify_ca=rpc_interface.endorsement.authority
                        != infra.interfaces.EndorsementAuthority.Node,
                    )
                    if (
                        rpc_interface.endorsement.authority
                        == infra.interfaces.EndorsementAuthority.Node
                    ):
                        assert node_cert_tls_after == self_signed_cert

                    # Once the self-signed certificate has been retrieved and stored
                    # on disk, it can be used to verify the server identity
                    node.retrieve_self_signed_cert(
                        interface_name=interface_name, verify_ca=True
                    )

                    node.verify_certificate_validity_period(
                        interface_name=interface_name
                    )
                    LOG.info(
                        f"Certificate for node {node.local_node_id} has successfully been renewed"
                    )

                    # Long-connected client is still connected after certificate renewal
                    c.get("/node/network/nodes")

    return network


def renew_service_certificate(network, args, valid_from, validity_period_days):
    primary, _ = network.find_primary()
    valid_from_x509 = str(valid_from)
    network.consortium.set_service_certificate_validity(
        primary,
        valid_from=valid_from_x509,
        validity_period_days=validity_period_days,
    )
    network.verify_service_certificate_validity_period(
        validity_period_days or args.maximum_service_certificate_validity_days
    )
    return network


@reqs.description("Renew service certificate")
def test_service_cert_renewal(network, args, valid_from=None):
    return renew_service_certificate(
        network,
        args,
        valid_from=valid_from or datetime.now(UTC),
        validity_period_days=args.maximum_service_certificate_validity_days - 1,
    )


@reqs.description("Renew service certificate - extended")
def test_service_cert_renewal_extended(network, args):
    validity_period_forbidden = args.maximum_service_certificate_validity_days + 1

    now = datetime.now(UTC)
    test_vectors = [
        (now, None, None),  # Omit validity period (deduced from service configuration)
        (now, -1, infra.proposal.ProposalNotCreated),
        (now, validity_period_forbidden, infra.proposal.ProposalNotAccepted),
    ]

    for valid_from, validity_period_days, expected_exception in test_vectors:
        try:
            renew_service_certificate(network, args, valid_from, validity_period_days)
        except Exception as e:
            assert isinstance(e, expected_exception)
            continue
        else:
            assert expected_exception is None, "Proposal should have not succeeded"

    # Confirm that we can renew the service certificate multiple times
    # without issue
    for _ in range(5):
        new_duration = random.randint(1, 100)
        LOG.info(f"Renewing service certificate for {new_duration} days")
        renew_service_certificate(network, args, now, new_duration)
        # Old cert still valid
        primary, _ = network.find_primary()
        with primary.client() as c:
            c.get("/node/network/nodes")
        # Update service identity used by clients to connect to the network
        network.refresh_service_identity_file(args)
        # Using new cert also works
        with primary.client() as c:
            c.get("/node/network/nodes")

    return network


def check_gov_pq_service_certificate(network, args):
    # GET /gov/service/info must report the same ML-DSA certificate as
    # GET /node/network, and omit it when the service has none
    pq_cert = network.get_pq_service_certificate()
    primary, _ = network.find_primary()
    with primary.api_versioned_client(api_version=args.gov_api_version) as c:
        r = c.get("/gov/service/info")
        assert r.status_code == http.HTTPStatus.OK, r
        assert r.body.json().get("pqCertificate") == pq_cert, r.body.json()
    return pq_cert


@reqs.description("Renew ML-DSA service certificate independently")
def test_pq_service_cert_renewal(network, args):
    primary, _ = network.find_primary()
    pq_cert_before = check_gov_pq_service_certificate(network, args)
    now = datetime.now(UTC)
    service_validity_days = args.maximum_service_certificate_validity_days
    pq_validity_days = service_validity_days // 2
    assert pq_validity_days not in (0, service_validity_days)

    renew_service_certificate(network, args, now, service_validity_days)

    # Each certificate keeps its own validity period when the other is renewed
    network.consortium.set_pq_service_certificate_validity(
        primary,
        valid_from=str(now),
        validity_period_days=pq_validity_days,
    )
    network.verify_pq_service_certificate_validity_period(pq_validity_days)
    network.verify_service_certificate_validity_period(service_validity_days)

    renew_service_certificate(network, args, now, service_validity_days - 1)
    network.verify_pq_service_certificate_validity_period(pq_validity_days)

    # Omitting the period defaults to the service-wide maximum
    network.consortium.set_pq_service_certificate_validity(
        primary, valid_from=str(now), validity_period_days=None
    )
    network.verify_pq_service_certificate_validity_period(service_validity_days)
    assert check_gov_pq_service_certificate(network, args) != pq_cert_before

    return network


@reqs.description("Renew ML-DSA service certificate - rejected proposals")
def test_pq_service_cert_renewal_rejected(network, args):
    primary, _ = network.find_primary()
    service_cert_before = network.get_service_identity()
    pq_cert_before = network.get_pq_service_certificate()

    test_vectors = [
        (-1, infra.proposal.ProposalNotCreated),
        (
            args.maximum_service_certificate_validity_days + 1,
            infra.proposal.ProposalNotAccepted,
        ),
    ]

    for validity_period_days, expected_exception in test_vectors:
        try:
            network.consortium.set_pq_service_certificate_validity(
                primary,
                valid_from=str(datetime.now(UTC)),
                validity_period_days=validity_period_days,
            )
        except expected_exception:
            continue
        raise AssertionError("Proposal should have not succeeded")

    # Rejected proposals leave both certificates unchanged
    assert network.get_service_identity() == service_cert_before
    assert network.get_pq_service_certificate() == pq_cert_before
    assert check_gov_pq_service_certificate(network, args) == pq_cert_before

    return network


def get_pq_receipt_status(network, node, txid):
    """Status of the PQ COSE receipt for txid, verified when it is issued"""
    with node.client("user0") as client:
        r = e2e_logging.get_historical(
            client, "/log/public/cose_receipt?identity_type=PQ", txid
        )
    if r.status_code == http.HTTPStatus.OK:
        ccf.receipt.verify_cose(
            r.body.data(), e2e_logging.get_pq_service_key(network), b"\0" * 32
        )
    return r.status_code


def committed_txid(network, node):
    """A new committed transaction without application claims"""
    r = network.consortium.get_any_active_member().update_ack_state_digest(node)
    with node.client() as c:
        c.wait_for_commit(r)
    return r.headers[infra.clients.CCF_TX_ID_HEADER]


def pq_service_identity_activation(args):
    with infra.network.network(
        args.nodes, args.binary_dir, args.debug_nodes, pdb=args.pdb
    ) as network:
        network.start_and_open(args, without_pq_service_identity=True)
        primary, _ = network.find_primary()
        assert network.get_pq_service_certificate() is None
        check_gov_pq_service_certificate(network, args)
        classical_txid = committed_txid(network, primary)
        assert get_pq_receipt_status(network, primary, classical_txid) == (
            http.HTTPStatus.NOT_FOUND
        )

        validity_days = args.maximum_service_certificate_validity_days // 2

        def check_activation_rejected(reason, pq_cert=None):
            try:
                network.consortium.activate_pq_service_identity(
                    primary,
                    valid_from=str(datetime.now(UTC)),
                    validity_period_days=validity_days,
                )
            except infra.proposal.ProposalNotAccepted as e:
                assert reason in e.response.body.text(), e.response
            else:
                raise AssertionError("Activation should be rejected")
            assert network.get_pq_service_certificate() == pq_cert

        LOG.info("Activation is rejected while another node is pending or trusted")
        new_node = network.create_node()
        network.join_node(new_node, args.package, args, from_snapshot=False)
        check_activation_rejected("pending nodes")
        network.trust_node(new_node, args)
        check_activation_rejected("2 trusted nodes")
        network.retire_node(primary, new_node)
        new_node.stop()

        LOG.info("Activation publishes the PQ identity on a single node")
        network.consortium.activate_pq_service_identity(
            primary,
            valid_from=str(datetime.now(UTC)),
            validity_period_days=validity_days,
        )
        network.verify_pq_service_certificate_validity_period(validity_days)
        pq_cert = check_gov_pq_service_certificate(network, args)
        assert pq_cert is not None

        # Signatures after the activation are also signed with ML-DSA
        pq_txid = committed_txid(network, primary)
        assert get_pq_receipt_status(network, primary, pq_txid) == (http.HTTPStatus.OK)
        assert get_pq_receipt_status(network, primary, classical_txid) == (
            http.HTTPStatus.NOT_FOUND
        )

        LOG.info("Activation is additive only")
        check_activation_rejected("already has a PQ identity", pq_cert)

        LOG.info("A node joining after the activation holds the PQ identity")
        new_node = network.create_node()
        network.join_node(new_node, args.package, args, from_snapshot=False)
        network.trust_node(new_node, args)
        assert network.get_pq_service_certificate(new_node) == pq_cert
        pq_txid = committed_txid(network, primary)
        network.wait_for_all_nodes_to_commit(primary=primary)
        assert get_pq_receipt_status(network, new_node, pq_txid) == (http.HTTPStatus.OK)
        # The joiner starts its PQ endorsement chain from the activation
        assert new_node.check_log_for_error_message("Got PQ self-endorsement at")


@reqs.description("Binding proposal to service identity")
def test_binding_proposal_to_service_identity(network, args):
    primary, _ = network.find_primary()
    network.consortium.assert_service_identity(primary, network.cert_path)
    created = True
    try:
        network.consortium.assert_service_identity(primary, network.users[0].cert_path)
    except infra.proposal.ProposalNotCreated as pe:
        assert (
            pe.response.status_code == 400
            and pe.response.body.json()["error"]["code"] == "ProposalFailedToValidate"
        ), pe.response.body.text()
        created = False
    assert not created
    return network


@reqs.description("Update certificates of all nodes at once")
def test_all_nodes_cert_renewal(network, args, valid_from=None):
    primary, _ = network.find_primary()

    valid_from = valid_from or datetime.now(UTC)
    validity_period_days = args.maximum_node_certificate_validity_days

    self_signed_node_certs_before = {}
    for node in network.get_joined_nodes():
        self_signed_node_certs_before[node.local_node_id] = (
            node.retrieve_self_signed_cert()
        )

    network.consortium.set_all_nodes_certificate_validity(
        primary,
        valid_from=valid_from,
        validity_period_days=validity_period_days,
    )

    # Node certificates are updated on global commit hook
    network.wait_for_all_nodes_to_commit(primary)

    for node in network.get_joined_nodes():
        node.set_certificate_validity_period(valid_from, validity_period_days)
        assert (
            self_signed_node_certs_before[node.local_node_id]
            != node.retrieve_self_signed_cert()
        ), f"Self-signed node certificate for node {node.local_node_id} was not renewed"


@reqs.description("Change authentication method used for governance")
def test_change_authenticate_session(network, args):
    # NB: This doesn't actually test things, it just changes the configuration
    # for future tests. Expects to be part of an interesting suite
    if network.consortium.authenticate_session != "COSE":
        network.consortium.set_authenticate_session(False)
    else:
        network.consortium.set_authenticate_session("COSE")
    return network


def gov(args):
    for node in args.nodes:
        node.rpc_interfaces.update(infra.interfaces.make_secondary_interface())

    with infra.consistency_trace.recording(args), infra.network.network(
        args.nodes, args.binary_dir, args.debug_nodes, pdb=args.pdb
    ) as network:
        network.start_and_open(args)
        network.consortium.set_authenticate_session(args.authenticate_session)
        test_create_endpoint(network, args)
        test_consensus_status(network, args)
        test_member_data(network, args)
        test_node_encryption_keys(network, args)
        test_ack_state_digest_update(network, args)
        check_all_members(network, args)
        network.save_service_identity(args)
        primary, _ = network.find_primary()
        network.stop_all_nodes()
        current_ledger_dir, committed_ledger_dirs = primary.get_ledger()

    # Disaster recovery is outside the consistency model, so the recovered
    # network runs outside consistency_trace.recording(). Stop it explicitly so
    # its nodes (including deliberately untrusted nodes from test_no_quote and
    # test_node_data) do not outlive the test.
    # NB: Don't try to get snapshots, since there may not be any committed,
    # and we cannot wait for commit now that the node is stopped.
    recovered_network = infra.network.Network(
        args.nodes,
        args.binary_dir,
        args.debug_nodes,
        existing_network=network,
    )
    try:
        recovered_network.start_in_recovery(
            args,
            ledger_dir=current_ledger_dir,
            committed_ledger_dirs=committed_ledger_dirs,
        )
        check_all_members(recovered_network, args)
        recovered_network.recover(args)
        test_user(recovered_network, args)
        test_jinja_templates(recovered_network, args)
        test_no_quote(recovered_network, args)
        test_node_data(recovered_network, args)
        test_each_node_cert_renewal(recovered_network, args)
        test_binding_proposal_to_service_identity(recovered_network, args)
        test_all_nodes_cert_renewal(recovered_network, args)
        test_service_cert_renewal(recovered_network, args)
        test_service_cert_renewal_extended(recovered_network, args)
        test_pq_service_cert_renewal(recovered_network, args)
        test_pq_service_cert_renewal_rejected(recovered_network, args)
    finally:
        recovered_network.stop_all_nodes(skip_verification=True)


# These tests requiring starting up + shutting down a node with specific
# requirements, so are run in a standalone network
def single_node(args):
    def test_desc(s):
        LOG.info(f"Test: {s}")

    test_desc("File-backed node, service, and constitution data on start node")
    with tempfile.NamedTemporaryFile(mode="w+") as ntf:
        start_node_data = {"on_start": "some_node_data"}
        json.dump(start_node_data, ntf)
        ntf.flush()

        with infra.consistency_trace.recording(args), infra.network.network(
            args.nodes,
            args.binary_dir,
            args.debug_nodes,
            pdb=args.pdb,
            node_data_json_file=ntf.name,
        ) as network:
            network.start_and_open(args, service_data_json_file=ntf.name)
            primary, _ = network.find_primary()
            with primary.client() as c:
                r = c.get("/node/network/nodes")
                assert r.status_code == 200, (r.status_code, r.body.text())
                assert (
                    r.body.json()["nodes"][0]["node_data"] == start_node_data
                ), r.body.json()["nodes"][0]["node_data"]
                r = c.get("/node/network")
                assert r.status_code == http.HTTPStatus.OK, r
                assert r.body.json()["service_data"] == start_node_data

            constitution_parts = []
            for path in args.constitution:
                with open(path, encoding="utf-8") as f:
                    constitution_parts.append(f.read())
            with primary.api_versioned_client(api_version=args.gov_api_version) as c:
                r = c.get("/gov/service/constitution")
                assert r.status_code == http.HTTPStatus.OK, r
                assert r.body.text() == "\n".join(constitution_parts)

            test_desc("Logging levels of governance operations")
            consortium = network.consortium

            def rand_hex():
                return sha256(random.getrandbits(32).to_bytes(4, "big")).hexdigest()

            validate_info = f"Logged at info during validate: {rand_hex()}"
            validate_warn = f"Logged at warn during validate: {rand_hex()}"
            validate_js = (
                f"console.info('{validate_info}'); console.warn('{validate_warn}')"
            )
            apply_info = f"Logged at info during apply: {rand_hex()}"
            apply_warn = f"Logged at warn during apply: {rand_hex()}"
            apply_js = f"console.info('{apply_info}'); console.warn('{apply_warn}')"
            eval_info = f"Logged during constitution evaluation: {rand_hex()}"
            eval_js = f"\nconsole.info('{eval_info}')\n"
            with governance_js.temporary_constitution(
                network,
                args,
                governance_js.make_action_snippet(
                    "just_log",
                    validate=validate_js,
                    apply=apply_js,
                )
                + eval_js,
            ):
                proposal_body, vote = consortium.make_proposal("just_log")
                proposal = consortium.get_any_active_member().propose(
                    primary, proposal_body
                )
                consortium.vote_using_majority(primary, proposal, vote)

            test_desc("Logging governance error responses")
            validate_error = f"Error thrown during validate: {rand_hex()}"
            validate_js = f"throw new Error('{validate_error}')"
            with governance_js.temporary_constitution(
                network,
                args,
                governance_js.make_action_snippet(
                    "throw_in_validate",
                    validate=validate_js,
                ),
            ):
                proposal_body, vote = consortium.make_proposal("throw_in_validate")
                try:
                    proposal = consortium.get_any_active_member().propose(
                        primary, proposal_body
                    )
                except infra.proposal.ProposalNotCreated as e:
                    assert validate_error in e.response.body.text()
                else:
                    assert False, "Expected to throw"

            apply_error = f"Error thrown during apply: {rand_hex()}"
            apply_js = f"throw new Error('{apply_error}')"
            with governance_js.temporary_constitution(
                network,
                args,
                governance_js.make_action_snippet(
                    "throw_in_apply",
                    apply=apply_js,
                ),
            ):
                proposal_body, vote = consortium.make_proposal("throw_in_apply")
                proposal = consortium.get_any_active_member().propose(
                    primary, proposal_body
                )
                try:
                    consortium.vote_using_majority(primary, proposal, vote)
                except infra.proposal.ProposalNotAccepted as e:
                    assert apply_error in e.response.body.text()
                else:
                    assert False, "Expected to throw"

            # Stalls the node for the default JS execution time limit, which
            # would trigger an election in a multi-node network
            test_desc("Execution time limit on evaluation of proposed constitution")
            governance_js.test_set_constitution_evaluation_timeout(network, args)

            # Same reasoning: module-scope loop in a ballot stalls the primary
            # for at least the default execution time limit.
            test_desc("Module-scope runtime limits on ballots")
            governance_js.test_ballot_module_scope_restrictions(network, args)

            LOG.info("Stopping network to read node logs")

    test_desc("Checking logging after node shutdown")
    info_counts = {
        k: 0
        for k in {validate_info, apply_info, eval_info, validate_error, apply_error}
    }
    warn_counts = {k: 0 for k in {validate_warn, apply_warn}}
    out_path, _ = primary.get_logs()
    with open(out_path, "r", encoding="utf-8") as output:
        for line in output:
            for k in info_counts:
                if k in line and "[info ]" in line:
                    info_counts[k] += 1

            for k in warn_counts:
                if k in line and "[fail ]" in line:
                    warn_counts[k] += 1

    LOG.debug("Found following info line occurrences in node output:")
    for k, v in info_counts.items():
        LOG.debug(f"  '{k}': {v}")

    LOG.debug("Found following warn line occurrences in node output:")
    for k, v in warn_counts.items():
        LOG.debug(f"  '{k}': {v}")

    assert info_counts[validate_info] == 1, info_counts
    assert warn_counts[validate_warn] == 1, info_counts
    assert info_counts[apply_info] == 1, info_counts
    assert warn_counts[apply_warn] == 1, info_counts

    # We eval a lot!
    # Each proposal results in 5 separate evaluations for strict sandboxing:
    # - Proposal validation (in initial request)
    # - 3 separate ballot submissions (1 per member)
    # - Proposal application
    # And we approve 2 proposals while this proposal is active ("just_log", and "set_constitution" to the original)
    assert info_counts[eval_info] == 10, info_counts

    assert info_counts[validate_error] == 1, info_counts
    assert info_counts[apply_error] == 1, info_counts


def js_gov(args):
    with infra.consistency_trace.recording(args), infra.network.network(
        args.nodes, args.binary_dir, args.debug_nodes, pdb=args.pdb
    ) as network:
        network.start_and_open(args)
        network.consortium.set_authenticate_session(args.authenticate_session)
        governance_js.test_all_open_proposals(network, args)
        governance_js.test_proposal_validation(network, args)
        governance_js.test_proposal_storage(network, args)
        governance_js.test_proposal_withdrawal(network, args)
        governance_js.test_ballot_storage(network, args)
        governance_js.test_pure_proposals(network, args)
        governance_js.test_set_constitution(network, args)
        governance_js.test_set_constitution_validation(network, args)
        governance_js.test_proposals_with_votes(network, args)
        governance_js.test_check_proposal_id_is_set_correctly(network, args)
        governance_js.test_vote_failure_reporting(network, args)
        governance_js.test_operator_proposals_and_votes(network, args)
        governance_js.test_operator_provisioner_proposals_and_votes(network, args)
        governance_js.test_apply(network, args)
        governance_js.test_read_write_restrictions(network, args)
        governance_js.test_final_proposal_visibility(network, args)

        network.stop_all_nodes()
        # Should come last, requires stopped network
        governance_js.test_ledger_governance_invariants(network, args)


def gov_replay(args):
    with infra.consistency_trace.recording(args), infra.network.network(
        args.nodes, args.binary_dir, args.debug_nodes, pdb=args.pdb
    ) as network:
        network.start_and_open(args)
        network.consortium.set_authenticate_session(args.authenticate_session)
        governance_js.test_proposal_replay_protection(network, args)
        governance_js.test_cose_msg_type_validation(network, args)


def did_key_identities(args):
    with infra.consistency_trace.recording(args), infra.network.network(
        args.nodes, args.binary_dir, args.debug_nodes, pdb=args.pdb
    ) as network:
        initial_format = getattr(args, "identity_id_format", "sha256")
        network.start_and_open(
            args, node_id_format=initial_format, member_id_format=initial_format
        )
        assert all(
            node.node_id.startswith("did:key:") == (initial_format == "did:key")
            for node in network.get_joined_nodes()
        )
        primary, _ = network.find_primary()
        if initial_format == "did:key":
            for initial_member in network.consortium.members:
                assert initial_member.cert is None
                assert not os.path.exists(
                    os.path.join(
                        network.common_dir, f"{initial_member.local_id}_cert.pem"
                    )
                )

        member = network.consortium.generate_and_add_new_member(
            primary,
            args.participants_key_params,
            recovery_role=infra.member.RecoveryRole.Owner,
            id_format="sha256",
        )
        member.ack(primary)
        member.get_and_decrypt_recovery_share(primary)
        legacy_member_id = member.service_id
        with open(
            os.path.join(network.common_dir, f"{member.local_id}_privk.pem"),
            encoding="ascii",
        ) as f:
            did_member_id = infra.crypto.did_key_from_private_key(f.read())
        with open(
            os.path.join(network.common_dir, f"{member.local_id}_enc_pubk.pem"),
            encoding="ascii",
        ) as f:
            encryption_key = f.read()
        migration = {
            "actions": [
                {"name": "remove_member", "args": {"member_id": legacy_member_id}},
                {
                    "name": "set_member",
                    "args": {
                        "did_key": did_member_id,
                        "encryption_pub_key": encryption_key,
                        "recovery_role": "Owner",
                        "member_data": {"format": "did:key"},
                    },
                },
            ]
        }
        migration_ballot = {
            "ballot": "export function vote(rawProposal, proposerId) { return true; }"
        }
        network.consortium.vote_using_majority(
            primary,
            network.consortium.get_any_active_member().propose(primary, migration),
            migration_ballot,
        )
        member.service_id = did_member_id
        member.id_format = "did:key"
        member.status = infra.member.MemberStatus.ACCEPTED
        member.member_info.pop("certificate_file", None)
        member.member_info["did_key"] = did_member_id
        with primary.api_versioned_client(api_version=args.gov_api_version) as c:
            assert (
                c.get(f"/gov/service/members/{legacy_member_id}").status_code
                == http.HTTPStatus.NOT_FOUND
            )
            body = c.get(f"/gov/service/members/{did_member_id}").body.json()
            assert "certificate" not in body, body
            assert body["status"] == "Accepted", body
        assert member.service_id.startswith("did:key:z")
        proposal, ballot = network.consortium.make_proposal(
            "set_member_data",
            member_id=member.service_id,
            member_data={"format": "did:key"},
        )
        with primary.api_versioned_client(
            *member.auth(write=True), api_version=args.gov_api_version
        ) as c:
            r = c.post("/gov/members/proposals:create", proposal)
            assert r.status_code == http.HTTPStatus.UNAUTHORIZED, r
            other_id = network.consortium.get_any_active_member().service_id
            r = c.post(f"/gov/members/state-digests/{other_id}:update")
            assert r.status_code == http.HTTPStatus.BAD_REQUEST, r
            r = c.get(f"/gov/members/proposals/{member.service_id}")
            assert r.status_code == http.HTTPStatus.BAD_REQUEST, r
        member.ack(primary)
        member.get_and_decrypt_recovery_share(primary)
        network.consortium.vote_using_majority(
            primary, member.propose(primary, proposal), ballot
        )
        # Re-enrolling an existing DID member follows legacy set_member semantics:
        # the stored public key, encryption key and data are replaced, and the
        # member must ack again before regaining its active role.
        with open(
            os.path.join(network.common_dir, f"{member.local_id}_enc_pubk.pem"),
            encoding="ascii",
        ) as f:
            enc_pubk = f.read()
        proposal, ballot = network.consortium.make_proposal(
            "set_member",
            did_key=member.service_id,
            encryption_pub_key=enc_pubk,
            member_data={"format": "did:key", "rotated": True},
            recovery_role="Owner",
        )
        network.consortium.vote_using_majority(
            primary,
            network.consortium.get_any_active_member().propose(primary, proposal),
            ballot,
        )
        with primary.api_versioned_client(api_version=args.gov_api_version) as c:
            r = c.get(f"/gov/service/members/{member.service_id}")
            assert r.status_code == http.HTTPStatus.OK, r
            body = r.body.json()
            assert body["memberId"] == member.service_id, body
            assert "certificate" not in body, body
            assert body["memberData"] == {"format": "did:key", "rotated": True}, body
            assert body["recoveryRole"] == "Owner", body
            assert body["status"] == "Accepted", body
        with primary.api_versioned_client(
            *member.auth(write=True), api_version=args.gov_api_version
        ) as c:
            r = c.post("/gov/members/proposals:create", proposal)
            assert r.status_code == http.HTTPStatus.UNAUTHORIZED, r
            assert "not an ACTIVE member" in r.body.text(), r
        # Reactivation uses only the original private key and the enrolled DID.
        member.ack(primary)
        assert member.get_and_decrypt_recovery_share(primary)
        with primary.api_versioned_client(api_version=args.gov_api_version) as c:
            r = c.get(f"/gov/service/members/{member.service_id}")
            assert r.body.json()["status"] == "Active", r

        fresh_member = network.consortium.generate_and_add_new_member(
            primary,
            args.participants_key_params,
            recovery_role=infra.member.RecoveryRole.NonParticipant,
            id_format="did:key",
        )
        assert fresh_member.cert is None
        assert not os.path.exists(
            os.path.join(network.common_dir, f"{fresh_member.local_id}_cert.pem")
        )
        fresh_member.ack(primary)

        fresh_user = network.create_user(
            "key_only_user", args.participants_key_params, id_format="did:key"
        )
        assert not os.path.exists(fresh_user.cert_path)
        network.consortium.add_user(primary, fresh_user.local_id, id_format="did:key")
        with primary.client(
            cose_signing_identity=infra.clients.Identity(
                fresh_user.key_path,
                None,
                "key-only user",
                did_key=fresh_user.service_id,
            )
        ) as c:
            r = c.post("/app/multi_auth", {"msg": "No certificate was generated"})
            assert r.status_code == http.HTTPStatus.OK, r
            assert fresh_user.service_id in r.body.text(), r

        user = network.create_user("did_user", args.participants_key_params)
        network.consortium.add_user(
            primary, user.local_id, user_data={"migrated": True}
        )
        legacy_user_id = user.service_id
        with open(user.key_path, encoding="ascii") as f:
            did_user_id = infra.crypto.did_key_from_private_key(f.read())

        # Enrollment arguments are validated when a proposal is submitted
        with open(user.cert_path, encoding="ascii") as f:
            user_cert = f.read()
        for invalid_args in (
            {"did_key": did_user_id, "cert": user_cert},
            {"did_key": "did:key:zinvalid"},
            {"did_key": did_user_id + "#fragment"},
        ):
            invalid = {"actions": [{"name": "set_user", "args": invalid_args}]}
            try:
                network.consortium.get_any_active_member().propose(primary, invalid)
            except infra.proposal.ProposalNotCreated as e:
                assert e.response.status_code == http.HTTPStatus.BAD_REQUEST, e.response
                assert (
                    e.response.body.json()["error"]["code"]
                    == "ProposalFailedToValidate"
                ), e.response
            else:
                raise AssertionError(f"Invalid enrollment accepted: {invalid_args}")
        migration = {
            "actions": [
                {"name": "remove_user", "args": {"user_id": legacy_user_id}},
                {
                    "name": "set_user",
                    "args": {
                        "did_key": did_user_id,
                        "user_data": {"migrated": True},
                    },
                },
            ]
        }
        network.consortium.vote_using_majority(
            primary,
            network.consortium.get_any_active_member().propose(primary, migration),
            migration_ballot,
        )
        user.service_id = did_user_id
        with primary.api_versioned_client(api_version=args.gov_api_version) as c:
            assert (
                c.get(f"/gov/service/users/{legacy_user_id}").status_code
                == http.HTTPStatus.NOT_FOUND
            )
            body = c.get(f"/gov/service/users/{did_user_id}").body.json()
            assert "certificate" not in body, body
            assert body["userData"] == {"migrated": True}, body
            # Unauthenticated lookups only check the syntax of an ID, without
            # decoding or validating the key in a did:key
            r = c.get("/gov/service/users/did:key:z0")
            assert r.status_code == http.HTTPStatus.BAD_REQUEST, r
            r = c.get(f"/gov/service/users/{did_user_id}1")
            assert r.status_code == http.HTTPStatus.NOT_FOUND, r
        with primary.client(user.local_id) as c:
            r = c.post("/app/log/private", {"id": 1, "msg": "DID user"})
            assert r.status_code == http.HTTPStatus.OK, r

        # The same key can also be enrolled under its legacy ID. The two
        # enrollments are independent identities, and TLS client authentication
        # with the enrolled certificate resolves to the legacy ID first.
        network.consortium.add_user(primary, user.local_id)
        with primary.client(user.local_id) as c:
            r = c.post("/app/multi_auth", {"msg": "Legacy and DID user"})
            assert r.status_code == http.HTTPStatus.OK, r
            assert f"user with ID: u[{legacy_user_id}]" in r.body.text(), r
        network.consortium.remove_user(primary, legacy_user_id)
        with primary.client(user.local_id) as c:
            r = c.post("/app/multi_auth", {"msg": "DID user only"})
            assert r.status_code == http.HTTPStatus.OK, r
            assert f"user with ID: u[{did_user_id}]" in r.body.text(), r

        with open(user.key_path, encoding="ascii") as f:
            replacement = infra.crypto.generate_cert(f.read(), cn="replacement")
        replacement_path = os.path.join(network.common_dir, "replacement_cert.pem")
        with open(replacement_path, "w", encoding="ascii") as f:
            f.write(replacement)
        replacement_identity = infra.clients.Identity(
            user.key_path, replacement_path, "replacement"
        )
        with primary.client(replacement_identity) as c:
            r = c.get("/app/log/private?id=1")
            assert r.status_code == http.HTTPStatus.OK, r
        certificate_free_identity = infra.clients.Identity(
            user.key_path, None, "certificate-free", did_key=did_user_id
        )
        with primary.client(cose_signing_identity=certificate_free_identity) as c:
            r = c.post("/app/multi_auth", {"msg": "DID COSE user"})
            assert r.status_code == http.HTTPStatus.OK, r
            assert r.body.text().startswith("User COSE Sign1"), r
            assert user.service_id in r.body.text(), r
        with primary.client(cose_signing_identity=certificate_free_identity) as c:
            c.client_impl._corrupt_signature = True
            r = c.post("/app/log/private", {"id": 4, "msg": "Corrupted signature"})
            assert r.status_code == http.HTTPStatus.UNAUTHORIZED, r
            assert "Failed to validate COSE Sign1" in r.body.text(), r

        node = network.create_node()
        network.join_node(node, args.package, args, node_id_format="did:key")
        assert node.node_id.startswith("did:key:z")
        network.trust_node(node, args)
        node.verify_certificate_validity_period()
        with primary.client() as c:
            r = c.get(f"/node/network/nodes/{node.node_id}")
            assert r.status_code == http.HTTPStatus.OK, r
            assert r.body.json()["node_id"] == node.node_id, r
        with node.client(replacement_identity) as c:
            r = c.post("/app/log/private", {"id": 2, "msg": "Mixed node IDs"})
            assert r.status_code == http.HTTPStatus.OK, r
            c.wait_for_commit(r)
        e2e_logging.verify_receipt(
            node.get_receipt(r.view, r.seqno).json(), network.cert
        )
        test_each_node_cert_renewal(network, args)
        primary, _ = network.find_primary()
        network.retire_node(primary, node)
        node.stop()
        primary, _ = network.find_primary()
        with primary.client() as c:
            r = c.get(f"/node/network/nodes/{node.node_id}")
            assert r.status_code == http.HTTPStatus.NOT_FOUND, r

        network.consortium.remove_user(primary, user.service_id)
        with primary.client(replacement_identity) as c:
            r = c.get("/app/log/private?id=1")
            assert r.status_code == http.HTTPStatus.UNAUTHORIZED, r
        with primary.client(cose_signing_identity=certificate_free_identity) as c:
            r = c.post("/app/log/private", {"id": 5, "msg": "Removed key"})
            assert r.status_code == http.HTTPStatus.UNAUTHORIZED, r
            assert "Signer is not a known user" in r.body.text(), r
        primary.stop()
        primary, _ = network.wait_for_new_primary(primary)
        network.wait_for_all_nodes_to_commit(primary=primary)
        snapshot = primary.trigger_snapshot()
        snapshots_dir = network.get_committed_snapshots(
            primary, target_seqno=snapshot.seqno, wait_for_target_seqno=True
        )
        with primary.api_versioned_client(api_version=args.gov_api_version) as c:
            r = c.get("/gov/service/members")
            assert r.status_code == http.HTTPStatus.OK, r
            members_before_recovery = {
                info["memberId"]: info for info in r.body.json()["value"]
            }
        network.save_service_identity(args)
        network.stop_all_nodes()
        ledger_dir, committed_ledger_dirs = primary.get_ledger()

    # Disaster recovery is outside the consistency model.
    recovery_args = copy.deepcopy(args)
    recovery_args.label = f"{args.label}_disk_recovery"
    with infra.network.network(
        args.nodes,
        args.binary_dir,
        args.debug_nodes,
    ) as recovered:
        recovered.start_in_recovery(
            recovery_args,
            ledger_dir=ledger_dir,
            committed_ledger_dirs=committed_ledger_dirs,
            snapshots_dir=snapshots_dir,
            common_dir=network.common_dir,
            node_id_format="did:key",
        )
        for original in network.consortium.members:
            restored = recovered.consortium.get_member_by_local_id(original.local_id)
            assert restored is not None, original.local_id
            assert restored.service_id == original.service_id
            assert restored.id_format == original.id_format
            assert restored.recovery_role == original.recovery_role
            assert (
                restored.member_data
                == members_before_recovery[original.service_id]["memberData"]
            )
            assert restored.status == original.status
        recovered.recover(recovery_args, via_recovery_owner=True)
        recovered_primary, _ = recovered.find_primary()
        assert recovered_primary.node_id.startswith("did:key:z")
        with recovered_primary.client(replacement_identity) as c:
            r = c.get("/app/log/private?id=1")
            assert r.status_code == http.HTTPStatus.UNAUTHORIZED, r


# COSE algorithms of pure ML-DSA (RFC 9964), by parameter set
MLDSA_COSE_ALGS = {
    infra.crypto.MLDSAParameterSet.ML_DSA_44: -48,
    infra.crypto.MLDSAParameterSet.ML_DSA_65: -49,
    infra.crypto.MLDSAParameterSet.ML_DSA_87: -50,
}
# TLS 1.3 SignatureScheme code points of ML-DSA, by parameter set
MLDSA_TLS_SIGNATURE_SCHEMES = {
    infra.crypto.MLDSAParameterSet.ML_DSA_44: 0x0904,
    infra.crypto.MLDSAParameterSet.ML_DSA_65: 0x0905,
    infra.crypto.MLDSAParameterSet.ML_DSA_87: 0x0906,
}
COSE_ALG_ES256 = -7


def sdk_supports_mldsa_did_key():
    try:
        from ccf.identity import did_key_from_public_key
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        return False
    try:
        did_key_from_public_key(mldsa.MLDSA44PrivateKey.generate().public_key())
    except (TypeError, UnsupportedAlgorithm):
        return False
    return True


def sdk_supports_mldsa_cose():
    try:
        import ccf.cose
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        return False
    try:
        ccf.cose.default_algorithm_for_key(
            mldsa.MLDSA44PrivateKey.generate().public_key()
        )
    except (NotImplementedError, UnsupportedAlgorithm):
        return False
    return True


def _make_dummy_cose_sign1(
    alg: int,
    kid: str,
    payload: bytes,
    extra_headers: dict | None = None,
) -> bytes:
    phdr = cbor2.dumps({1: alg, 4: kid.encode("ascii"), **(extra_headers or {})})
    return cbor2.dumps(cbor2.CBORTag(18, [phdr, {}, payload, bytes(64)]))


def test_mldsa_user_authentication(network, args, parameter_set):
    primary, _ = network.find_primary()
    prefix = parameter_set.lower().replace("-", "_")
    unknown_caller = "Could not find matching user certificate"

    def new_cert_identity(user, name, **cert_args):
        cert_path = os.path.join(network.common_dir, f"{user.local_id}_{name}_cert.pem")
        with open(user.key_path, encoding="ascii") as f:
            priv_key_pem = f.read()
        with open(cert_path, "w", encoding="ascii") as f:
            f.write(infra.crypto.generate_cert(priv_key_pem, cn=name, **cert_args))
        return infra.clients.Identity(user.key_path, cert_path, name)

    def set_user(**enrollment):
        proposal, vote = network.consortium.make_proposal("set_user", **enrollment)
        network.consortium.vote_using_majority(
            primary,
            network.consortium.get_any_active_member().propose(primary, proposal),
            vote,
        )

    def expect_user(identity, user_id, **client_args):
        with primary.client(identity, **client_args) as c:
            r = c.post("/app/multi_auth", {"msg": "ML-DSA user"})
            assert r.status_code == http.HTTPStatus.OK, r
            assert r.body.text().startswith("User TLS cert"), r
            assert f"user with ID: u[{user_id}]" in r.body.text(), r

    def expect_mldsa_handshake(identity):
        # The handshake trace of the openssl CLI shows the signature scheme of
        # the CertificateVerify with which the client proves possession of the
        # key in its certificate
        identity = primary.identity(identity)
        completed = subprocess.run(
            [
                "openssl",
                "s_client",
                "-connect",
                primary.get_public_rpc_address(),
                "-CAfile",
                os.path.join(network.common_dir, "service_cert.pem"),
                "-cert",
                identity.cert,
                "-key",
                identity.key,
                "-trace",
            ],
            input=b"",
            capture_output=True,
            timeout=60,
            check=False,
        )
        trace = completed.stdout.decode(errors="replace")
        assert completed.returncode == 0, f"Handshake failed:\n{trace}"
        sent = re.findall(
            r"^Sent TLS Record$(?:(?!TLS Record$).)*?"
            r"CertificateVerify, Length=\d+\s+"
            r"Signature Algorithm: \S+ \((0x[0-9a-fA-F]+)\)",
            trace,
            flags=re.MULTILINE | re.DOTALL,
        )
        assert [int(scheme, 16) for scheme in sent] == [
            MLDSA_TLS_SIGNATURE_SCHEMES[parameter_set]
        ], f"Unexpected client CertificateVerify: {sent}\n{trace}"

    def expect_user_on_backup(identity):
        # A backup authenticates the user itself to serve a read, from the
        # enrollment that it replicated
        with primary.client(identity) as c:
            r = c.post("/app/log/private", {"id": 1, "msg": "ML-DSA user"})
            assert r.status_code == http.HTTPStatus.OK, r
        network.wait_for_all_nodes_to_commit(primary=primary)
        with network.find_any_backup(primary=primary).client(identity) as c:
            r = c.get("/app/log/private?id=1", allow_redirects=False)
            assert r.status_code == http.HTTPStatus.OK, r
            assert r.body.json()["msg"] == "ML-DSA user", r

    def expect_unauthorized(identity, reason):
        with primary.client(identity) as c:
            r = c.post("/app/log/private", {"id": 1, "msg": "Unauthorized"})
            assert r.status_code == http.HTTPStatus.UNAUTHORIZED, r
            assert reason in r.body.text(), r

    LOG.info(f"{parameter_set} user enrolled with its certificate")
    key_params = infra.crypto.MLDSAKeyParams(parameter_set)
    cert_user = network.create_user(
        f"{prefix}_cert_user",
        key_params=key_params,
    )
    expect_unauthorized(cert_user.local_id, unknown_caller)
    network.consortium.add_user(primary, cert_user.local_id)
    expect_user(cert_user.local_id, cert_user.service_id)
    expect_user(
        cert_user.local_id, cert_user.service_id, impl_type=infra.clients.CurlClient
    )
    expect_mldsa_handshake(cert_user.local_id)
    expect_user_on_backup(cert_user.local_id)
    # Only the enrolled certificate identifies the user, not its key
    expect_unauthorized(new_cert_identity(cert_user, "other"), unknown_caller)
    # An enrolled certificate must be within its validity period
    expired = new_cert_identity(
        cert_user,
        "expired",
        valid_from=datetime(2020, 1, 1, tzinfo=UTC),
        validity_days=10,
    )
    with open(expired.cert, encoding="ascii") as f:
        expired_cert = f.read()
    set_user(cert=expired_cert)
    expect_unauthorized(expired, "is after certificate's Not After validity period")
    network.consortium.remove_user(
        primary, infra.crypto.compute_cert_der_hash_hex_from_pem(expired_cert)
    )

    LOG.info(f"{parameter_set} user enrolled with its did:key")
    did_user = network.create_user(
        f"{prefix}_did_user",
        key_params=key_params,
        id_format="did:key",
    )
    assert not os.path.exists(did_user.cert_path)
    first = new_cert_identity(did_user, "first")
    second = new_cert_identity(did_user, "second")
    expect_unauthorized(first, unknown_caller)
    network.consortium.add_user(primary, did_user.local_id, id_format="did:key")
    with primary.api_versioned_client(api_version=args.gov_api_version) as c:
        r = c.get(f"/gov/service/users/{did_user.service_id}")
        assert r.status_code == http.HTTPStatus.OK, r
        assert r.body.json()["userId"] == did_user.service_id, r
        assert "certificate" not in r.body.json(), r
    # Any certificate carrying the enrolled key identifies the user
    expect_user(first, did_user.service_id)
    expect_user(second, did_user.service_id, impl_type=infra.clients.CurlClient)
    expect_mldsa_handshake(first)
    expect_user_on_backup(first)

    # A certificate enrolled for the same key is an independent identity, which
    # takes precedence over the did:key
    with open(first.cert, encoding="ascii") as f:
        first_cert = f.read()
    first_cert_id = infra.crypto.compute_cert_der_hash_hex_from_pem(first_cert)
    set_user(cert=first_cert)
    expect_user(first, first_cert_id)
    expect_user(second, did_user.service_id)
    network.consortium.remove_user(primary, first_cert_id)
    expect_user(first, did_user.service_id)

    # ML-DSA COSE Sign1 user authentication works for both certificate and
    # did:key identities, while corrupted signatures, mismatched ML-DSA
    # parameter sets, and ECDSA algorithm headers are rejected.
    did_cose_identity = infra.clients.Identity(
        did_user.key_path, None, did_user.local_id, did_key=did_user.service_id
    )
    if sdk_supports_mldsa_cose():
        for cose_identity, expected_id in (
            (cert_user.local_id, cert_user.service_id),
            (did_cose_identity, did_user.service_id),
        ):
            with primary.client(cose_signing_identity=cose_identity) as c:
                r = c.post("/app/multi_auth", {"msg": f"ML-DSA COSE {parameter_set}"})
                assert r.status_code == http.HTTPStatus.OK, r
                assert r.body.text().startswith("User COSE Sign1"), r
                assert expected_id in r.body.text(), r
            with primary.client(cose_signing_identity=cose_identity) as c:
                c.client_impl._corrupt_signature = True
                r = c.post("/app/log/private", {"id": 3, "msg": "Corrupted ML-DSA"})
                assert r.status_code == http.HTTPStatus.UNAUTHORIZED, r
                assert "Failed to validate COSE Sign1" in r.body.text(), r

    wrong_mldsa_alg = MLDSA_COSE_ALGS[parameter_set.next()]
    payload = json.dumps({"id": 1, "msg": "ML-DSA COSE"}).encode()
    for alg in (MLDSA_COSE_ALGS[parameter_set], wrong_mldsa_alg, COSE_ALG_ES256):
        request = _make_dummy_cose_sign1(alg, did_user.service_id, payload)
        with primary.client() as c:
            r = c.post(
                "/app/log/private",
                body=request,
                headers={"content-type": "application/cose"},
            )
            assert r.status_code == http.HTTPStatus.UNAUTHORIZED, r
            assert "Failed to validate COSE Sign1" in r.body.text(), r

    LOG.info(f"Removed {parameter_set} users no longer authenticate")
    network.consortium.remove_user(primary, did_user.service_id)
    expect_unauthorized(first, unknown_caller)
    network.consortium.remove_user(primary, cert_user.service_id)
    expect_unauthorized(cert_user.local_id, unknown_caller)
    if sdk_supports_mldsa_cose():
        for cose_identity in (did_cose_identity, cert_user.local_id):
            with primary.client(cose_signing_identity=cose_identity) as c:
                r = c.post("/app/log/private", {"id": 4, "msg": "Removed ML-DSA user"})
                assert r.status_code == http.HTTPStatus.UNAUTHORIZED, r
                assert "Signer is not a known user" in r.body.text(), r


def mldsa_user_authentication(args):
    with infra.network.network(
        args.nodes, args.binary_dir, args.debug_nodes, pdb=args.pdb
    ) as network:
        network.start_and_open(args)
        for parameter_set in MLDSA_COSE_ALGS:
            test_mldsa_user_authentication(network, args, parameter_set)


def mldsa_member_authentication(args):
    import ccf.ledger

    operations = set()

    with infra.network.network(
        args.nodes, args.binary_dir, args.debug_nodes, pdb=args.pdb
    ) as network:
        # Genesis ML-DSA-65 did:key recovery members open the network via
        # COSE Sign1 ack and transition_service_to_open.
        network.start_and_open(args, member_id_format="did:key")
        primary, _ = network.find_primary()
        for initial_member in network.consortium.members:
            assert initial_member.service_id.startswith("did:key:z")
            assert initial_member.cert is None
            assert not os.path.exists(
                os.path.join(network.common_dir, f"{initial_member.local_id}_cert.pem")
            )

        # Enroll additional ML-DSA members across all parameter sets and both
        # identity formats (certificate fingerprint and did:key).
        enrolled_members = []
        for param_set, id_format, role in (
            (
                infra.crypto.MLDSAParameterSet.ML_DSA_44,
                "sha256",
                infra.member.RecoveryRole.Participant,
            ),
            (
                infra.crypto.MLDSAParameterSet.ML_DSA_65,
                "sha256",
                infra.member.RecoveryRole.Participant,
            ),
            (
                infra.crypto.MLDSAParameterSet.ML_DSA_87,
                "did:key",
                infra.member.RecoveryRole.Participant,
            ),
            (
                infra.crypto.MLDSAParameterSet.ML_DSA_87,
                "sha256",
                infra.member.RecoveryRole.NonParticipant,
            ),
        ):
            member = network.consortium.generate_and_add_new_member(
                primary,
                key_params=infra.crypto.MLDSAKeyParams(param_set),
                recovery_role=role,
                id_format=id_format,
            )
            # ACCEPTED (un-activated) ML-DSA member cannot propose.
            dummy_prop, _ = network.consortium.make_proposal(
                "set_member_data",
                member_id=member.service_id,
                member_data={"pending": True},
            )
            with primary.api_versioned_client(
                *member.auth(write=True), api_version=args.gov_api_version
            ) as c:
                r = c.post("/gov/members/proposals:create", dummy_prop)
                assert r.status_code == http.HTTPStatus.UNAUTHORIZED, r
                assert "Signer is not an ACTIVE member" in r.body.text(), r

            member.ack(primary)
            enrolled_members.append((param_set, member))

        genesis_member = network.consortium.members[0]
        mldsa44_cert_member = enrolled_members[0][1]
        mldsa87_did_member = enrolled_members[2][1]
        mldsa87_cert_member = enrolled_members[3][1]

        # Propose and accept a user via ML-DSA members (both did:key and cert).
        test_user = network.create_user(
            "mldsa_member_test_user",
            key_params=args.participants_key_params,
            id_format="did:key",
        )
        add_user_prop, add_user_ballot = network.consortium.make_proposal(
            "set_user", did_key=test_user.service_id
        )
        proposal = mldsa44_cert_member.propose(primary, add_user_prop)
        operations.add(
            (proposal.proposal_id, mldsa44_cert_member.service_id, "propose")
        )
        for voter in network.consortium.get_active_members():
            if proposal.state == infra.proposal.ProposalState.ACCEPTED:
                break
            r = voter.vote(primary, proposal, add_user_ballot)
            assert r.status_code == http.HTTPStatus.OK, r
            operations.add((proposal.proposal_id, voter.service_id, "vote"))
            proposal.state = infra.proposal.ProposalState(
                r.body.json()["proposalState"]
            )
        assert proposal.state == infra.proposal.ProposalState.ACCEPTED, proposal

        # Propose and withdraw using an ML-DSA-87 did:key member.
        withdraw_prop, _ = network.consortium.make_proposal(
            "set_member_data",
            member_id=mldsa87_did_member.service_id,
            member_data={"withdrawn": True},
        )
        w_proposal = mldsa87_did_member.propose(primary, withdraw_prop)
        operations.add(
            (w_proposal.proposal_id, mldsa87_did_member.service_id, "propose")
        )
        r = mldsa87_did_member.withdraw(primary, w_proposal)
        assert r.status_code == http.HTTPStatus.OK, r
        assert w_proposal.state == infra.proposal.ProposalState.WITHDRAWN
        operations.add(
            (w_proposal.proposal_id, mldsa87_did_member.service_id, "withdraw")
        )

        # Negative member COSE cases: corrupted signature, wrong ML-DSA alg,
        # and ECDSA alg header with an ML-DSA key.
        with primary.api_versioned_client(
            *genesis_member.auth(write=True), api_version=args.gov_api_version
        ) as c:
            c.client_impl._corrupt_signature = True
            r = c.post("/gov/members/proposals:create", withdraw_prop)
            assert r.status_code == http.HTTPStatus.UNAUTHORIZED, r
            assert "Failed to validate COSE Sign1" in r.body.text(), r

        for alg in (
            MLDSA_COSE_ALGS[infra.crypto.MLDSAParameterSet.ML_DSA_44],
            COSE_ALG_ES256,
        ):
            bad_cose = _make_dummy_cose_sign1(
                alg,
                genesis_member.service_id,
                b'{"actions": []}',
                {
                    "ccf.gov.msg.type": "proposal",
                    "ccf.gov.msg.created_at": int(time.time()),
                },
            )
            with primary.api_versioned_client(api_version=args.gov_api_version) as c:
                r = c.post(
                    "/gov/members/proposals:create",
                    body=bad_cose,
                    headers={"content-type": "application/cose"},
                    validate_openapi=False,
                )
                assert r.status_code == http.HTTPStatus.UNAUTHORIZED, r
                assert "Failed to validate COSE Sign1" in r.body.text(), r

        # Write a private log entry and authenticate the ML-DSA user via COSE
        # so we can verify both ledger state and identities across recovery.
        test_user_cose = infra.clients.Identity(
            test_user.key_path, None, test_user.local_id, did_key=test_user.service_id
        )
        with primary.client(cose_signing_identity=test_user_cose) as c:
            r = c.post("/app/multi_auth", {"msg": "Pre-recovery ML-DSA"})
            assert r.status_code == http.HTTPStatus.OK, r
            assert r.body.text().startswith("User COSE Sign1"), r
            assert test_user.service_id in r.body.text(), r
        with primary.client() as c:
            r = c.post(
                "/app/log/private/anonymous",
                {"id": 42, "msg": "ML-DSA member recovery"},
            )
            assert r.status_code == http.HTTPStatus.OK, r
            c.wait_for_commit(r)

        network.wait_for_all_nodes_to_commit(primary=primary)
        snapshot = primary.trigger_snapshot()
        snapshots_dir = network.get_committed_snapshots(
            primary, target_seqno=snapshot.seqno, wait_for_target_seqno=True
        )
        network.save_service_identity(args)
        network.stop_all_nodes()
        ledger_dir, committed_ledger_dirs = primary.get_ledger()

    # Audit governance history ledger for ML-DSA cert and did:key COSE entries.
    ledger = ccf.ledger.Ledger(committed_ledger_dirs)
    governance_history.check_operations(ledger, operations)

    # Recover the service using ML-DSA members' recovery shares (including
    # submit_recovery_share.sh + ccf_cose_sign1).
    recovery_args = copy.deepcopy(args)
    recovery_args.label = f"{args.label}_recovery"
    with infra.network.network(
        args.nodes,
        args.binary_dir,
        args.debug_nodes,
    ) as recovered:
        recovered.start_in_recovery(
            recovery_args,
            ledger_dir=ledger_dir,
            committed_ledger_dirs=committed_ledger_dirs,
            snapshots_dir=snapshots_dir,
            common_dir=network.common_dir,
        )
        recovered.recover(recovery_args)
        recovered_primary, _ = recovered.find_primary()
        with recovered_primary.client(cose_signing_identity=test_user_cose) as c:
            r = c.post("/app/multi_auth", {"msg": "Post-recovery ML-DSA"})
            assert r.status_code == http.HTTPStatus.OK, r
            assert test_user.service_id in r.body.text(), r

        # Remove a member on the recovered service and verify it can no longer
        # authenticate.
        recovered_mldsa87_cert = recovered.consortium.get_member_by_local_id(
            mldsa87_cert_member.local_id
        )
        assert recovered_mldsa87_cert is not None
        recovered.consortium.remove_member(recovered_primary, recovered_mldsa87_cert)
        with recovered_primary.api_versioned_client(
            *recovered_mldsa87_cert.auth(write=True),
            api_version=args.gov_api_version,
        ) as c:
            r = c.post("/gov/members/proposals:create", withdraw_prop)
            assert r.status_code == http.HTTPStatus.UNAUTHORIZED, r
            assert "Signer is not a known member" in r.body.text(), r


if __name__ == "__main__":

    def add(parser):
        parser.add_argument(
            "--jinja-templates-path",
            help="Path to directory containing sample Jinja templates",
            required=True,
        )

    cr = ConcurrentRunner(add)

    if importlib.util.find_spec("ccf.identity") is not None:
        cr.add(
            "did_key",
            did_key_identities,
            package="samples/apps/logging/logging",
            nodes=infra.e2e_args.min_nodes(cr.args, f=1),
            authenticate_session="COSE",
        )
        cr.add(
            "did_key_genesis",
            did_key_identities,
            package="samples/apps/logging/logging",
            nodes=infra.e2e_args.min_nodes(cr.args, f=1),
            authenticate_session="COSE",
            identity_id_format="did:key",
        )
    else:
        LOG.warning(
            "Skipping did:key regressions: the installed SDK lacks did:key support"
        )

    if sdk_supports_mldsa_did_key():
        cr.add(
            "mldsa_users",
            mldsa_user_authentication,
            package="samples/apps/logging/logging",
            nodes=infra.e2e_args.min_nodes(cr.args, f=1),
        )
    else:
        assert (
            os.environ.get("CCF_USE_RELEASED_PYTHON_PACKAGE") == "1"
        ), "The installed SDK lacks ML-DSA did:key support"
        LOG.warning(
            "Skipping ML-DSA user regressions: the released SDK lacks ML-DSA did:key support"
        )

    if sdk_supports_mldsa_cose():
        cr.add(
            "mldsa_members",
            mldsa_member_authentication,
            package="samples/apps/logging/logging",
            nodes=infra.e2e_args.min_nodes(cr.args, f=1),
            authenticate_session="COSE",
            participants_key_params=infra.crypto.MLDSAKeyParams(
                infra.crypto.MLDSAParameterSet.ML_DSA_65
            ),
        )
    else:
        assert (
            os.environ.get("CCF_USE_RELEASED_PYTHON_PACKAGE") == "1"
        ), "The installed SDK lacks ML-DSA COSE support"
        LOG.warning(
            "Skipping ML-DSA member regressions: the released SDK lacks ML-DSA COSE support"
        )

    cr.add(
        "single_node",
        single_node,
        package="samples/apps/logging/logging",
        nodes=infra.e2e_args.min_nodes(cr.args, f=0),
        authenticate_session="COSE",
    )

    cr.add(
        "pq_activation",
        pq_service_identity_activation,
        package="samples/apps/logging/logging",
        nodes=infra.e2e_args.min_nodes(cr.args, f=0),
    )

    cr.add(
        "session_coseauth",
        gov,
        package="samples/apps/logging/logging",
        nodes=infra.e2e_args.max_nodes(cr.args, f=0),
        initial_user_count=3,
        authenticate_session="COSE",
    )

    cr.add(
        "js",
        js_gov,
        package="samples/apps/logging/logging",
        nodes=infra.e2e_args.max_nodes(cr.args, f=0),
        initial_user_count=3,
        authenticate_session="COSE",
    )

    cr.add(
        "replay",
        gov_replay,
        package="samples/apps/logging/logging",
        nodes=infra.e2e_args.max_nodes(cr.args, f=0),
        initial_user_count=3,
        authenticate_session="COSE",
    )

    cr.add(
        "history",
        governance_history.run,
        package="samples/apps/logging/logging",
        nodes=infra.e2e_args.max_nodes(cr.args, f=0),
        authenticate_session="COSE",
    )

    cr.add(
        "gov_api",
        governance_api.run,
        package="samples/apps/logging/logging",
        nodes=infra.e2e_args.max_nodes(cr.args, f=0),
    )

    cr.add(
        "membership",
        membership.run,
        package="samples/apps/logging/logging",
        nodes=infra.e2e_args.max_nodes(cr.args, f=0),
        initial_user_count=0,
    )

    cr.add(
        "member_client",
        memberclient.run,
        package="samples/apps/logging/logging",
        nodes=infra.e2e_args.max_nodes(cr.args, f=1),
    )

    cr.add(
        "js_compaction_conflict",
        js_compaction_conflict.run,
        package="js_generic",
        js_app_bundle=None,
        nodes=infra.e2e_args.min_nodes(cr.args, f=0),
        # The endpoint under test occupies one thread for as long as it
        # executes, so others are needed to serve the concurrent writes.
        worker_threads=2,
    )

    cr.run()
