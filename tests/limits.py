# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.
import copy
import http

import cbor2
import infra.checker
import infra.clients
import infra.consistency_trace
import infra.crypto
import infra.e2e_args
import infra.interfaces
import infra.jwt_issuer
import infra.network
import infra.proc
import suite.test_requirements as reqs
from infra.runner import ConcurrentRunner


@reqs.description("Transactions larger than ledger.max_transaction_size are rejected")
@reqs.supports_methods("/app/log/private")
def test_transaction_size_limit(network, args):
    primary, _ = network.find_primary()

    with primary.client("user0") as c:
        r = c.post("/app/log/private", {"id": 1, "msg": "small"})
        assert r.status_code == http.HTTPStatus.OK.value, r

        # Comfortably under the interface's max_http_body_size, so this is
        # rejected by the ledger transaction size limit rather than by the HTTP
        # request parser, which reports RequestBodyTooLarge and closes the
        # session.
        msg = "A" * 600 * 1024
        r = c.post("/app/log/private", {"id": 2, "msg": msg})
        assert r.status_code == http.HTTPStatus.REQUEST_ENTITY_TOO_LARGE.value, r
        assert r.body.json()["error"]["code"] == "TransactionTooLarge", r

        # The rejected transaction was never applied, so it neither wrote a
        # value nor prevented later transactions from being processed
        r = c.get("/app/log/private?id=2")
        assert r.status_code == http.HTTPStatus.NOT_FOUND.value, r

        r = c.post("/app/log/private", {"id": 3, "msg": "still processing"})
        assert r.status_code == http.HTTPStatus.OK.value, r

        r = c.get("/app/log/private?id=3")
        assert r.status_code == http.HTTPStatus.OK.value, r
        assert r.body.json()["msg"] == "still processing", r


@reqs.description("Interface-specific errors before and after HTTP dispatch")
def test_error_encoders(network, args):
    primary, _ = network.find_primary()
    path = "/app/log/private"

    for interface in ("json_errors", "cbor_errors"):

        def check_response(r, status, code, interface=interface):
            assert r.status_code == status, r
            if interface == "cbor_errors":
                assert (
                    r.headers["content-type"]
                    == "application/concise-problem-details+cbor"
                )
                error = cbor2.loads(r.body.data())
                assert set(error) == {-1, -2}
                assert error[-1] == code
                assert isinstance(error[-2], str) and error[-2]
                if status == http.HTTPStatus.UNAUTHORIZED:
                    assert error[-2] == "Invalid authentication credentials."
                if status == http.HTTPStatus.REQUEST_ENTITY_TOO_LARGE:
                    assert "1025" in error[-2] and "1024" in error[-2]
            else:
                assert r.headers["content-type"] == "application/json"
                error = r.body.json()["error"]
                assert error["code"] == code
                assert error["message"]
                if status == http.HTTPStatus.UNAUTHORIZED:
                    assert error["details"]

        with primary.client(interface_name=interface) as c:
            r = c.get("/node/metrics", validate_openapi=False)
            if interface == "cbor_errors":
                check_response(
                    r, http.HTTPStatus.SERVICE_UNAVAILABLE, "EndpointNotAvailable"
                )
            else:
                assert r.status_code == http.HTTPStatus.SERVICE_UNAVAILABLE
                assert not r.body.data()
            r = c.post(path, {})
            check_response(r, http.HTTPStatus.UNAUTHORIZED, "InvalidAuthenticationInfo")
            assert (
                r.headers["www-authenticate"]
                == 'COSE-SIGN1 realm="Signed request access"'
            )
            check_response(
                c.get("/app/missing"), http.HTTPStatus.NOT_FOUND, "ResourceNotFound"
            )
            check_response(
                c.post(path, b"x" * 1025),
                http.HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                "RequestBodyTooLarge",
            )
        with primary.client(interface_name=interface) as c:
            check_response(
                c.get("/" + "x" * 1024),
                http.HTTPStatus.REQUEST_URI_TOO_LONG,
                "RequestTargetTooLong",
            )
        with primary.client(interface_name=interface) as c:
            check_response(
                c.get(path, headers={"x-large": "x" * 1025}),
                http.HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE,
                "RequestHeaderTooLarge",
            )


def run_transaction_size_limit_checks(args):
    new_args = copy.copy(args)
    # Larger than the constitution scripts written to the KV store as part of
    # service creation, and than any governance transaction, but smaller than
    # the oversized request used by the test
    new_args.ledger_max_transaction_bytes = "512KB"
    for host in new_args.nodes:
        for name in ("json_errors", "cbor_errors"):
            host.rpc_interfaces[name] = infra.interfaces.RPCInterface(
                accepted_endpoints=["/app/.*"],
                max_http_body_size=1024,
                max_http_header_size=1024,
                max_http_request_target_size=1024,
            )
    with infra.consistency_trace.recording(new_args), infra.network.network(
        new_args.nodes,
        new_args.binary_dir,
        new_args.debug_nodes,
        pdb=args.pdb,
    ) as network:
        network.start_and_open(new_args)

        test_transaction_size_limit(network, new_args)
        test_error_encoders(network, new_args)


if __name__ == "__main__":
    cr = ConcurrentRunner()

    cr.add(
        "transaction_size_limit",
        run_transaction_size_limit_checks,
        package="samples/apps/logging/logging",
        nodes=infra.e2e_args.max_nodes(cr.args, f=0),
    )

    cr.run()
