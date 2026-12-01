# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

"""
End-to-end reproduction of torn multi-map reads in an ordinary read-only
transaction across a concurrent consensus rollback.

Scenario 1 (rollback tearing -> (1, 0)):
  1. Commit (A[k]="0", B[k]="0") in view V on all 3 nodes.
  2. Suspend both backups so the old primary in view V cannot commit further
     entries, and write uncommitted (A[k]="1", B[k]="1") in view V.
  3. On a new TLS session to the old primary (so session_ctx->active_view is
     unset), invoke a read-only JS endpoint that reads A[k] ("1"), logs a
     marker, and spins waiting for consensus to mark the uncommitted view-V
     transaction Invalid.
  4. Once the log marker confirms A[k] has been read (without touching B),
     suspend the old primary, resume the two backups, and let them elect a new
     primary in view W > V.
  5. Resume the old primary. Its main thread rolls back the uncommitted view-V
     suffix (popping (1, 1) from both A and B). The spinning worker thread then
     reads B[k] ("0") at the stale read_txid.seqno and finishes with 200 OK.

Scenario 2 (cross-view overwrite tearing -> (1, 2)):
  Same as Scenario 1, except view V appends uncommitted padding entries after
  (1, 1) so read_txid.seqno >= the seqno at which view W commits (2, 2). After
  the old primary rolls back and applies view W's (2, 2), the spinning worker
  reads B[k] ("2") and finishes with 200 OK and torn pair ("1", "2").
"""

import threading
import time
import urllib.parse
from http import HTTPStatus

import infra.e2e_args
import infra.network
from loguru import logger as LOG

MODULE_NAME = "rollback_tearing.js"
MAP_A = "tearing_map_a"
MAP_B = "tearing_map_b"
MAP_PAD = "tearing_map_pad"

MAX_JS_EXECUTION_TIME_MS = 30000
MAX_SPIN_WAIT_MS = 20000
REQUEST_TIMEOUT_S = 30

MODULE = f"""
function parseQuery(query) {{
  const out = {{}};
  if (!query) {{
    return out;
  }}
  for (const part of query.split("&")) {{
    const idx = part.indexOf("=");
    if (idx === -1) {{
      out[decodeURIComponent(part)] = "";
    }} else {{
      out[decodeURIComponent(part.slice(0, idx))] = decodeURIComponent(
        part.slice(idx + 1)
      );
    }}
  }}
  return out;
}}

export function write_pair(request) {{
  const body = request.body.json();
  const key = ccf.strToBuf(body.key);
  const val = ccf.strToBuf(body.value);
  ccf.kv["{MAP_A}"].set(key, val);
  ccf.kv["{MAP_B}"].set(key, val);
  return {{
    statusCode: 200,
    body: {{ key: body.key, value: body.value }},
  }};
}}

export function write_pad(request) {{
  const body = request.body.json();
  ccf.kv["{MAP_PAD}"].set(ccf.strToBuf(body.key), ccf.strToBuf(body.value));
  return {{ statusCode: 204 }};
}}

export function torn_read(request) {{
  const params = parseQuery(request.query);
  const key = ccf.strToBuf(params.key);
  const marker = params.marker;
  const uncommittedView = Number(params.uncommitted_view);
  const uncommittedSeqno = Number(params.uncommitted_seqno);
  const minCommittedSeqno = Number(params.min_committed_seqno || "0");
  const maxWaitMs = Number(params.max_wait_ms || "{MAX_SPIN_WAIT_MS}");

  // First map access: snapshots map_a at the uncommitted view-V read_txid.
  const aBuf = ccf.kv["{MAP_A}"].get(key);
  const a = aBuf === undefined ? null : ccf.bufToStr(aBuf);

  // Notify the test harness that map_a has been read and map_b has not yet
  // been accessed in this transaction.
  console.log(`${{marker}} a=${{a}}`);

  // Spin on the worker thread until consensus on this node has rolled back the
  // uncommitted view-V transaction (and, when requested, committed through
  // minCommittedSeqno in the new view).
  const deadline = Date.now() + maxWaitMs;
  let rolledBack = false;
  let status = null;
  let lastCommitted = null;
  while (Date.now() < deadline) {{
    status = ccf.consensus.getStatusForTxId(uncommittedView, uncommittedSeqno);
    lastCommitted = ccf.consensus.getLastCommittedTxId();
    if (
      status === "Invalid" &&
      lastCommitted.view > uncommittedView &&
      lastCommitted.seqno >= minCommittedSeqno
    ) {{
      rolledBack = true;
      break;
    }}
  }}

  // Second map access: map_b was not touched before the rollback, so
  // create_change_set(read_txid.seqno) reads from the rolled-back (or new-view
  // overwritten) map_b state.
  const bBuf = ccf.kv["{MAP_B}"].get(key);
  const b = bBuf === undefined ? null : ccf.bufToStr(bBuf);

  return {{
    statusCode: 200,
    body: {{
      a,
      b,
      rolled_back: rolledBack,
      observed_tx_status: status,
      last_committed: lastCommitted,
    }},
  }};
}}
"""


def make_endpoint(method, js_function, mode):
    return {
        method: {
            "js_module": MODULE_NAME,
            "js_function": js_function,
            "forwarding_required": "never",
            "redirection_strategy": "none",
            "authn_policies": ["no_auth"],
            "mode": mode,
            "openapi": {},
        }
    }


def make_bundle():
    return {
        "metadata": {
            "endpoints": {
                "/write": make_endpoint("post", "write_pair", "readwrite"),
                "/pad": make_endpoint("post", "write_pad", "readwrite"),
                "/torn_read": make_endpoint("get", "torn_read", "readonly"),
            }
        },
        "modules": [{"name": MODULE_NAME, "module": MODULE}],
    }


def wait_for_log_marker(node, marker, timeout_s=10):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if node.check_log_for_error_message(marker):
            return
        time.sleep(0.02)
    raise TimeoutError(
        f"Timed out waiting for marker '{marker}' in node {node.local_node_id} log"
    )


def get_committed_seqno(node):
    with node.client() as c:
        r = c.get("/node/commit")
        assert r.status_code == HTTPStatus.OK, r
        tx_id = r.body.json()["transaction_id"]
        view_s, seqno_s = tx_id.split(".")
        return int(view_s), int(seqno_s)


def run_tearing_scenario(network, key, overwrite_in_new_view):
    primary, backups = network.find_nodes()
    assert len(backups) == 2, f"Expected 3-node network, got {1 + len(backups)} nodes"

    # 1. Commit (A[k]="0", B[k]="0") across all 3 nodes in view V.
    with primary.client() as c:
        r = c.post("/app/write", {"key": key, "value": "0"})
        assert r.status_code == HTTPStatus.OK, r
        c.wait_for_commit(r)
    network.wait_for_all_nodes_to_commit(primary=primary)
    committed_view, committed_seqno = get_committed_seqno(primary)
    LOG.info(
        f"[{key}] Committed initial pair (0, 0); cluster at {committed_view}.{committed_seqno}"
    )

    marker = f"TORN_READ_ENTERED_SPIN_{key}"
    read_result = {}
    suspended = []

    def suspend_node(node):
        node.suspend()
        suspended.append(node)

    def resume_node(node):
        node.resume()
        if node in suspended:
            suspended.remove(node)

    try:
        # 2. Suspend both backups so the old primary in view V cannot commit
        # further transactions.
        for b in backups:
            suspend_node(b)

        # Write uncommitted (A[k]="1", B[k]="1") on the old primary in view V.
        with primary.client() as c:
            r = c.post("/app/write", {"key": key, "value": "1"})
            assert r.status_code == HTTPStatus.OK, r
            uncommitted_view = r.view
            uncommitted_seqno = r.seqno
            LOG.info(
                f"[{key}] Wrote uncommitted (1, 1) at {uncommitted_view}.{uncommitted_seqno}"
            )

            pad_seqno = uncommitted_seqno
            if overwrite_in_new_view:
                # Advance read_txid.seqno in view V past the seqno where view W
                # will commit (2, 2), so map_b->create_change_set(read_txid.seqno)
                # does not hit CompactedVersionConflict after view W commits.
                for i in range(10):
                    pr = c.post("/app/pad", {"key": f"{key}_pad_{i}", "value": str(i)})
                    assert pr.status_code == HTTPStatus.NO_CONTENT, pr
                    pad_seqno = pr.seqno
                LOG.info(
                    f"[{key}] Padded uncommitted view-V suffix up to {uncommitted_view}.{pad_seqno}"
                )

        # For overwrite_in_new_view, view W will append at least:
        #   committed_seqno + 1 (view-change signature)
        #   committed_seqno + 2 (write (2, 2))
        #   committed_seqno + 3 (commit signature for write (2, 2))
        min_committed_seqno = (committed_seqno + 3) if overwrite_in_new_view else 0

        query = urllib.parse.urlencode(
            {
                "key": key,
                "marker": marker,
                "uncommitted_view": uncommitted_view,
                "uncommitted_seqno": uncommitted_seqno,
                "min_committed_seqno": min_committed_seqno,
                "max_wait_ms": MAX_SPIN_WAIT_MS,
            }
        )

        # 3. Start the read-only request on a fresh TLS session to the old primary.
        def do_torn_read():
            try:
                with primary.client() as c:
                    read_result["response"] = c.get(
                        f"/app/torn_read?{query}", timeout=REQUEST_TIMEOUT_S
                    )
            except Exception as e:
                read_result["error"] = e

        reader = threading.Thread(target=do_torn_read)
        reader.start()

        # Wait until the worker thread has read map_a ("1") and entered the spin
        # loop, before touching map_b.
        wait_for_log_marker(primary, f"{marker} a=1")
        LOG.info(f"[{key}] Reader confirmed map_a='1' and is spinning before map_b")

        # 4. Freeze the old primary so it cannot replicate its uncommitted suffix,
        # then resume both backups so they elect a new primary in view W > V.
        suspend_node(primary)
        for b in backups:
            resume_node(b)

        new_primary, new_view = network.wait_for_new_primary(primary, nodes=backups)
        assert new_view > uncommitted_view, (
            f"Expected new view > {uncommitted_view}, got {new_view}"
        )
        LOG.info(
            f"[{key}] Elected new primary node {new_primary.local_node_id} in view {new_view}"
        )

        if overwrite_in_new_view:
            with new_primary.client() as c:
                r2 = c.post("/app/write", {"key": key, "value": "2"})
                assert r2.status_code == HTTPStatus.OK, r2
                c.wait_for_commit(r2)
                LOG.info(
                    f"[{key}] Committed (2, 2) in view {r2.view} at seqno {r2.seqno} "
                    f"(view-V pad_seqno was {pad_seqno})"
                )
                assert r2.seqno <= pad_seqno, (
                    f"New view write seqno {r2.seqno} exceeded view-V pad_seqno {pad_seqno}"
                )
        else:
            # Ensure the new primary has committed its view-change signature in
            # view W before resuming the old primary.
            with new_primary.client() as c:
                deadline = time.time() + 10
                while time.time() < deadline:
                    v, s = get_committed_seqno(new_primary)
                    if v > uncommitted_view:
                        LOG.info(
                            f"[{key}] New primary committed in view {v} at seqno {s}"
                        )
                        break
                    time.sleep(0.05)

        # 5. Resume the old primary. It receives AppendEntries from new_primary,
        # rolls back its uncommitted view-V suffix (and applies view W's entries),
        # unblocking the spinning read-only handler which then reads map_b.
        resume_node(primary)
        reader.join(timeout=REQUEST_TIMEOUT_S)
        assert not reader.is_alive(), "Reader thread did not finish within timeout"
    finally:
        for node in suspended:
            try:
                node.resume()
            except Exception as e:
                LOG.warning(f"Failed to resume node {node.local_node_id}: {e}")

    if "error" in read_result:
        raise AssertionError(f"Reader raised exception: {read_result['error']}")

    r = read_result["response"]
    tx_id_header = r.headers.get("x-ms-ccf-transaction-id")
    body = r.body.json() if r.status_code == HTTPStatus.OK else r.body.text()
    LOG.info(
        f"[{key}] Client received HTTP {r.status_code}, "
        f"x-ms-ccf-transaction-id={tx_id_header}, body={body}"
    )

    network.wait_for_all_nodes_to_commit(primary=new_primary)

    if r.status_code == HTTPStatus.OK:
        assert body["rolled_back"], f"Rollback did not occur during spin: {body}"
        assert body["a"] == body["b"], (
            f"Torn read-only transaction returned 200 OK with inconsistent pair "
            f"(A[{key}]={body['a']!r}, B[{key}]={body['b']!r}), "
            f"x-ms-ccf-transaction-id={tx_id_header}, body={body}"
        )

    return r, body


def setup_network(network):
    primary, _ = network.find_primary()
    network.consortium.set_js_app_from_bundle(primary, make_bundle())
    network.consortium.set_js_runtime_options(
        primary,
        max_heap_bytes=100 * 1024 * 1024,
        max_stack_bytes=1024 * 1024,
        max_execution_time_ms=MAX_JS_EXECUTION_TIME_MS,
        log_exception_details=True,
        return_exception_details=True,
    )
    network.wait_for_all_nodes_to_commit(primary=primary)


def test_read_only_rollback_tearing(network, args):
    return run_tearing_scenario(network, key="rollback_only", overwrite_in_new_view=False)


def test_read_only_cross_view_overwrite_tearing(network, args):
    return run_tearing_scenario(
        network, key="cross_view_overwrite", overwrite_in_new_view=True
    )


def run(args):
    hosts = infra.e2e_args.nodes(args, 3)
    with infra.network.network(
        hosts, args.binary_dir, args.debug_nodes, pdb=args.pdb
    ) as network:
        network.start_and_open(args)
        setup_network(network)

        failures = []
        for name, fn in (
            ("rollback_only (1, 0)", test_read_only_rollback_tearing),
            (
                "cross_view_overwrite (1, 2)",
                test_read_only_cross_view_overwrite_tearing,
            ),
        ):
            try:
                fn(network, args)
            except AssertionError as e:
                LOG.error(f"Scenario {name} failed invariant check: {e}")
                failures.append((name, str(e)))

        if failures:
            summary = "\n".join(f"  - {name}: {msg}" for name, msg in failures)
            raise AssertionError(
                f"Observed torn multi-map read-only state across rollback:\n{summary}"
            )


if __name__ == "__main__":
    args = infra.e2e_args.cli_args()
    args.package = "js_generic"
    args.js_app_bundle = None
    args.nodes = infra.e2e_args.nodes(args, 3)
    args.worker_threads = 2
    args.election_timeout_ms = 2000
    args.sig_ms_interval = 100
    run(args)
