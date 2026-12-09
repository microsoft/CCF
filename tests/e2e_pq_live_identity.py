# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
import http
import json
import time

import infra.e2e_args
import infra.network
import suite.test_requirements as reqs
from loguru import logger as LOG


def wait_for_pq_cert(network, timeout_s=30):
    primary, _ = network.find_primary()
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        with primary.client() as c:
            r = c.get("/node/network")
            assert r.status_code == http.HTTPStatus.OK.value
            body = r.body.json()
            if body.get("pq_service_certificate"):
                return body
        time.sleep(0.5)
    raise TimeoutError("Timed out waiting for pq_service_certificate activation")


@reqs.description("Abort and complete live ML-DSA service identity creation")
def test_live_pq_identity_creation(network, args):
    primary, _ = network.find_primary()

    LOG.info("Proposing abortable live PQ service identity creation")
    proposal_args = {
        "parameter_set": "ML-DSA-65",
        "valid_from": "20260101000000Z",
        "validity_period_days": 365,
    }
    network.consortium.propose_and_pass(
        primary,
        "trigger_pq_service_identity_creation",
        proposal_args,
    )

    LOG.info("Aborting live PQ service identity rollout")
    network.consortium.propose_and_pass(
        primary,
        "abort_pq_service_identity_creation",
        {},
    )

    LOG.info("Re-triggering live PQ service identity creation")
    network.consortium.propose_and_pass(
        primary,
        "trigger_pq_service_identity_creation",
        proposal_args,
    )

    net_info = wait_for_pq_cert(network)
    assert net_info["pq_service_certificate"], "Expected activated PQ service cert"

    LOG.info("Verifying dual-signed transaction receipt after activation")
    with primary.client("user0") as c:
        r = c.post("/app/log/private", {"id": 42, "msg": "post-pq-activation"})
        assert r.status_code == http.HTTPStatus.OK.value
        tx_id = r.headers["x-ms-ccf-transaction-id"]
        c.wait_for_commit(r)

        receipt = c.get(f"/node/receipt/cose?transaction_id={tx_id}&identity_type=PQ")
        assert receipt.status_code == http.HTTPStatus.OK.value

    LOG.info("Joining a new node after live PQ identity activation")
    new_node = network.create_node("local://localhost")
    network.join_node(new_node, args.package, args)
    network.trust_node(new_node, args)

    return network


def run(args):
    with infra.network.network(
        args.nodes, args.binary_dir, args.debug_nodes, args.perf_nodes, pdb=args.pdb
    ) as network:
        network.start_and_open(args)
        test_live_pq_identity_creation(network, args)


if __name__ == "__main__":
    args = infra.e2e_args.cli_args()
    args.package = "samples/apps/logging/liblogging"
    args.nodes = infra.e2e_args.min_nodes(args, f=1)
    run(args)
