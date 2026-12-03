# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

import http
import pprint
import time

import infra.consistency_trace
from infra.log_capture import flush_info
from infra.tx_status import TxStatus


def wait_for_commit(
    client,
    seqno: int,
    view: int,
    timeout: int | None = None,
    log_capture: list | None = None,
) -> None:
    """
    Waits for a specific seqno/view pair to be committed by the network,
    as per the node to which client is connected to.

    :param client: Instance of :py:class:`infra.clients.CCFClient`
    :param int seqno: Transaction sequence number.
    :param int view: Consensus view.
    :param str timeout: Maximum time to wait for this seqno/view pair to be committed before giving up.
        Defaults to the election timeout configured on the client.
    :param list log_capture: Rather than emit to default handler, capture log lines to list (optional).

    A TimeoutError exception is raised if the commit index is not committed within the given timeout.
    """
    if timeout is None:
        timeout = (
            client.election_timeout_ms // 1000
            if client.election_timeout_ms is not None
            else 5
        )
    if view is None or seqno is None:
        raise ValueError(f"{view}.{seqno} is not a valid transaction ID")

    logs: list[str] = []
    end_time = time.time() + timeout
    while time.time() < end_time:
        logs = []
        r = client.get(f"/node/tx?transaction_id={view}.{seqno}", log_capture=logs)

        # May see consistency breaks while polling for commit, depending on the
        # client used. Assume it will reconnect silently, and retry
        if r.status_code == http.HTTPStatus.INTERNAL_SERVER_ERROR:
            assert r.body.json()["error"]["code"] == "SessionConsistencyLost", r
            continue

        assert (
            r.status_code == http.HTTPStatus.OK
        ), f"tx request returned HTTP status {r.status_code}"
        body = r.body.json()
        status = TxStatus(body["status"])
        if status == TxStatus.Committed:
            infra.consistency_trace.tx_status(body)
            flush_info(logs, log_capture, 1)
            return
        elif status == TxStatus.Invalid:
            infra.consistency_trace.tx_status(body)
            raise RuntimeError(
                f"Transaction ID {view}.{seqno} is marked invalid and will never be committed"
            )
        else:
            time.sleep(0.1)
    flush_info(logs, log_capture, 1)
    raise TimeoutError(
        f'Timed out waiting {timeout}s for commit: {pprint.pformat(client.get("/node/commit").body.json())}\n{pprint.pformat(client.get("/node/consensus").body.json())}'
    )
