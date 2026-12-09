# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

"""Legacy interoperability coverage intended for removal with the N2N bridge."""

import contextlib
import copy
import datetime
import http
import socket
import threading
import time

import infra.e2e_args
import infra.interfaces
import infra.net
import infra.network
import infra.node
from infra.runner import ConcurrentRunner
from n2n_tls import assert_tls_streams, exercise_traffic, run

LEGACY_N2N_LOG_MARKERS = (
    "Added node connection with ",
    "Accepted new incoming node connection (",
    "Node incoming connection (",
)


class ToggleableTCPProxy:
    """TCP proxy for a published TLS endpoint that can reject or relay traffic."""

    def __init__(self, host="127.0.0.1"):
        self.host = host
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._listener = socket.socket(family, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind((host, 0))
        self.port = self._listener.getsockname()[1]
        self._listener.listen(64)
        self._listener.settimeout(0.1)
        self._lock = threading.Lock()
        self._target: tuple[str, int] | None = None
        self._closed = False
        self._sockets: set[socket.socket] = set()
        self._threads: list[threading.Thread] = []
        self.blocked_attempts = 0
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    @property
    def address(self) -> str:
        return infra.interfaces.make_address(self.host, self.port)

    @staticmethod
    def _close_sock(sock: socket.socket):
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)
        with contextlib.suppress(OSError):
            sock.close()

    def allow(self, host: str, port: int):
        with self._lock:
            self._target = (host, port)

    def block(self):
        with self._lock:
            self._target = None
            sockets = list(self._sockets)
        for sock in sockets:
            self._close_sock(sock)

    def close(self):
        with self._lock:
            self._closed = True
        with contextlib.suppress(OSError):
            self._listener.close()
        self.block()
        self._accept_thread.join(timeout=2)
        for thread in self._threads:
            thread.join(timeout=2)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def _accept_loop(self):
        while not self._closed:
            try:
                client_sock, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with self._lock:
                target = None if self._closed else self._target
                if target is None:
                    self.blocked_attempts += 1
            if target is None:
                client_sock.close()
                continue
            try:
                upstream_sock = socket.create_connection(target, timeout=2)
            except OSError:
                client_sock.close()
                continue
            upstream_sock.settimeout(None)
            client_sock.settimeout(None)
            with self._lock:
                if self._closed or self._target is None:
                    client_sock.close()
                    upstream_sock.close()
                    continue
                self._sockets.update((client_sock, upstream_sock))
                pair = (
                    threading.Thread(
                        target=self._pipe,
                        args=(client_sock, upstream_sock),
                        daemon=True,
                    ),
                    threading.Thread(
                        target=self._pipe,
                        args=(upstream_sock, client_sock),
                        daemon=True,
                    ),
                )
                self._threads.extend(pair)
            for thread in pair:
                thread.start()

    def _pipe(self, src: socket.socket, dst: socket.socket):
        try:
            while data := src.recv(65536):
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for sock in (dst, src):
                self._close_sock(sock)
                with self._lock:
                    self._sockets.discard(sock)


def assert_no_legacy_n2n_connections(nodes):
    for node in nodes:
        with open(node.get_logs()[0], encoding="utf-8") as logs:
            text = logs.read()
        for marker in LEGACY_N2N_LOG_MARKERS:
            assert (
                marker not in text
            ), f"Unexpected {marker!r} on node {node.local_node_id}"


def wait_for_blocked_attempts(proxies, baseline, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if sum(proxy.blocked_attempts for proxy in proxies) > baseline:
            return
        time.sleep(0.05)
    raise AssertionError(f"Expected blocked TLS attempts above {baseline}")


def run_no_downgrade_on_tls_failure(args):
    """Verify dual-enabled peers never fall back to legacy channels when TLS fails."""
    host_ip = args.nodes[0].get_primary_interface().host
    if host_ip == "localhost":
        host_ip = infra.net.expand_localhost(ipv6=getattr(args, "ipv6", False))

    for host in args.nodes:
        for interface in host.rpc_interfaces.values():
            interface.redirections = None
            interface.forwarding_timeout_ms = args.forwarding_timeout_ms

    with (
        ToggleableTCPProxy(host=host_ip) as proxy0,
        ToggleableTCPProxy(host=host_ip) as proxy1,
    ):
        args.nodes[0].node_to_node_tls_interface = infra.interfaces.NodeToNodeInterface(
            host=host_ip, published_address=proxy0.address
        )
        host1 = copy.deepcopy(args.nodes[0])
        host1.node_to_node_tls_interface = infra.interfaces.NodeToNodeInterface(
            host=host_ip, published_address=proxy1.address
        )

        with infra.network.network(
            args.nodes, args.binary_dir, args.debug_nodes, pdb=args.pdb
        ) as network:
            network.start_and_open(args)
            node0 = network.get_joined_nodes()[0]
            node1 = network.create_node(host1)
            network.join_node(node1, args.package, args, from_snapshot=False)
            assert node0.n2n_interface.port > 0 and node1.n2n_interface.port > 0

            def allow_proxies():
                for proxy, node in ((proxy0, node0), (proxy1, node1)):
                    tls = node.host.node_to_node_tls_interface
                    proxy.allow(tls.host, tls.port)

            def verify_tls_recovery(first_id):
                primary, _ = network.find_primary()
                network.wait_for_all_nodes_to_commit(primary=primary)
                exercise_traffic(network, first_id)
                assert_tls_streams(network)
                assert_no_legacy_n2n_connections((node0, node1))

            def assert_write_blocked(node, record_id, msg):
                with node.client("user0") as client:
                    response = client.post(
                        "/app/log/private",
                        {"id": record_id, "msg": msg},
                        allow_redirects=False,
                    )
                    if response.status_code == http.HTTPStatus.OK:
                        try:
                            client.wait_for_commit(response, timeout=2)
                        except TimeoutError:
                            return
                        raise AssertionError(
                            f"Write {record_id} committed while TLS was blocked"
                        )

            # Phase 1: trust node1 while TLS proxies reject and legacy ports are open.
            network.consortium.trust_node(
                node0,
                node1.node_id,
                valid_from=datetime.datetime.now(datetime.UTC),
                wait_for_commit=False,
            )
            wait_for_blocked_attempts((proxy0, proxy1), baseline=0)
            assert_write_blocked(node0, 700, "blocked-tls-write")
            try:
                node1.wait_for_node_to_join(timeout=1)
            except TimeoutError:
                pass
            else:
                raise AssertionError("Node1 joined while TLS was blocked")
            assert_no_legacy_n2n_connections((node0, node1))
            for node in (node0, node1):
                with open(node.get_logs()[0], encoding="utf-8") as logs:
                    assert "authenticated n[" not in logs.read()

            # Phase 2: unblock TLS and verify join + traffic succeed over TLS.
            allow_proxies()
            node1.wait_for_node_to_join(timeout=args.ledger_recovery_timeout)
            node1.network_state = infra.node.NodeNetworkState.joined
            verify_tls_recovery(800)

            # Phase 3: sever active TLS relays; verify no legacy fallback and recovery.
            primary, backups = network.find_nodes()
            backup = backups[0]
            blocked_before = proxy0.blocked_attempts + proxy1.blocked_attempts
            proxy0.block()
            proxy1.block()

            assert_write_blocked(primary, 900, "midflight-blocked-primary")
            with backup.client("user0") as client:
                response = client.post(
                    "/app/log/private",
                    {"id": 901, "msg": "midflight-blocked-forwarded"},
                    allow_redirects=False,
                    timeout=10,
                )
                assert response.status_code != http.HTTPStatus.OK
            wait_for_blocked_attempts((proxy0, proxy1), baseline=blocked_before)
            assert_no_legacy_n2n_connections((node0, node1))

            allow_proxies()
            verify_tls_recovery(1000)


if __name__ == "__main__":
    runner = ConcurrentRunner()
    runner.args.package = "samples/apps/logging/logging"
    for name, enabled in (
        ("legacy", (False, False, False)),
        ("mixed", (True, True, False, False)),
    ):
        hosts = infra.e2e_args.nodes(runner.args, len(enabled))
        for host, tls in zip(hosts, enabled):
            host.node_to_node_tls_interface = (
                infra.interfaces.NodeToNodeInterface(
                    host=host.get_primary_interface().host
                )
                if tls
                else None
            )
        runner.add(
            name,
            run,
            nodes=hosts,
            snapshot_tx_interval=100,
        )
    no_downgrade_hosts = infra.e2e_args.nodes(runner.args, 1)
    runner.add(
        "no_downgrade",
        run_no_downgrade_on_tls_failure,
        nodes=no_downgrade_hosts,
        snapshot_tx_interval=100,
        forwarding_timeout_ms=1000,
    )
    runner.run()
