# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

import copy
import functools
import http
import ipaddress
import json
import os
import re
import socket
import ssl
import tempfile
import time
import urllib.parse
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from enum import Enum, auto

import ccf._versionifier
import ccf.ledger
from ccf.tx_id import TxID
from loguru import logger as LOG
from packaging.version import Version  # type: ignore

import infra.clients
import infra.crypto
import infra.interfaces
import infra.net
import infra.path
import infra.remote

BASE_NODE_CLIENT_HOST = "127.100.0.0"

NODE_STARTUP_RETRY_COUNT = 5
FIRST_RELEASE_WITH_N2N_TLS = "ccf-7.0.31"

COMMITTED_PREFIX_FILE_SUFFIX = getattr(
    ccf.ledger,
    "COMMITTED_PREFIX_FILE_SUFFIX",
    # BEGIN SDK 7.0.18 compatibility (remove for 7.0.19).
    # Once release tests use ccf >= 7.0.19, delete all compatibility blocks.
    # Then run the usual Ruff and Black automatic fixes.
    ".committed_prefix",
    # END SDK 7.0.18 compatibility.
)


class NodeNetworkState(Enum):
    stopped = auto()
    started = auto()
    joined = auto()
    setup = auto()


class State(Enum):
    UNINITIALIZED = "Uninitialized"
    INITIALIZED = "Initialized"
    PENDING = "Pending"
    PART_OF_PUBLIC_NETWORK = "PartOfPublicNetwork"
    PART_OF_NETWORK = "PartOfNetwork"
    READING_PUBLIC_LEDGER = "ReadingPublicLedger"
    READING_PRIVATE_LEDGER = "ReadingPrivateLedger"
    VERIFYING_SNAPSHOT = "VerifyingSnapshot"  # < 3.x nodes only


def is_addr_local(host, port):
    with closing(socket.socket()) as s:
        try:
            s.bind((host, port or 0))
            return True
        except OSError:
            return False


def is_file_committed(file_name):
    return ".committed" in file_name


def is_ledger_file(file_name):
    return file_name.startswith("ledger_")


def get_committed_ledger_end_seqno(file_name):
    if not is_ledger_file(file_name) or not is_file_committed(file_name):
        raise ValueError(f"{file_name} ledger file is not a committed ledger file")
    return int(re.findall(r"\d+", file_name)[1])


def get_snapshot_seqnos(file_name):
    # Returns the tuple (snapshot_seqno, evidence_seqno)
    seqnos = re.findall(r"\d+", file_name)
    return int(seqnos[0]), int(seqnos[1])


def strip_version(full_version):
    if full_version is None:
        return None
    dash_offset = 1 if full_version.startswith("ccf-") else 0
    return full_version.split("-")[dash_offset]


def version_rc(full_version):
    if full_version is not None:
        tokens = full_version.split("-")
        if len(tokens) > 2 and "rc" in tokens[2]:
            rc_tkn = tokens[2]
            return (int(rc_tkn[2:]), len(tokens))
    return (None, 0)


def version_after(version, cmp_version):
    if version is None and cmp_version is not None:
        # It is assumed that version is None for latest development
        # branch (i.e. main)
        return True

    return ccf._versionifier.to_python_version(
        version
    ) > ccf._versionifier.to_python_version(cmp_version)


@functools.total_ordering
class CCFVersion:
    # None is assumed to be the latest development version
    # so None > any specific version, and None == None
    def __init__(self, version_str):
        self.version_str = version_str
        if version_str is not None:
            self.parsed_version = ccf._versionifier.to_python_version(version_str)
        else:
            self.parsed_version = None

    def __eq__(self, other):
        return self.parsed_version == other.parsed_version

    def __lt__(self, other):
        if self.parsed_version is None:
            return False
        if other.parsed_version is None:
            return True
        return self.parsed_version < other.parsed_version


class Node:
    @property
    def uses_legacy_n2n(self):
        return CCFVersion(self.version) < CCFVersion(FIRST_RELEASE_WITH_N2N_TLS)

    @property
    def n2n_interface(self):
        if self.uses_legacy_n2n:
            return self._legacy_n2n_interface
        return self.host.node_to_node_tls_interface

    @property
    def n2n_interfaces(self):
        interfaces = [self.n2n_interface]
        if self.uses_legacy_n2n and self.host.node_to_node_tls_interface is not None:
            interfaces.append(self.host.node_to_node_tls_interface)
        return interfaces

    def __init__(
        self,
        local_node_id,
        host,
        binary_dir=".",
        library_dir=".",
        debug=False,
        perf=False,
        node_port=0,
        version=None,
        node_data_json_file=None,
        ipv6=False,
    ):
        self.local_node_id = local_node_id
        self.binary_dir = binary_dir
        self.library_dir = library_dir
        self.debug = debug
        self.perf = perf
        self.ipv6 = ipv6
        self.remote = None
        self.network_state = NodeNetworkState.stopped
        self.common_dir = None
        self.suspended = False
        self.node_id = None
        self.sealing_recovery_location = None
        self.node_client_host = None
        # Note: Do not modify host argument as it may be passed to multiple
        # nodes or networks
        self.host = copy.deepcopy(host)
        self.version = version
        self.major_version = (
            Version(strip_version(self.version)).release[0]
            if self.version is not None
            else None
        )
        self.certificate_valid_from = None
        self.certificate_validity_days = None
        self.initial_node_data_json_file = node_data_json_file
        self.label = None
        self.verify_ca_by_default = True

        if isinstance(self.host, str):
            raise TypeError("Translate host to HostSpec before you get here")

        for interface_name, rpc_interface in self.host.rpc_interfaces.items():
            # Expand "localhost" to a concrete address first, so the IPv6
            # detection below sees the effective host (when this node is
            # running in IPv6 mode, expand_localhost() returns the "::1"
            # loopback address).
            if rpc_interface.host == "localhost":
                rpc_interface.host = infra.net.expand_localhost(ipv6=self.ipv6)

            # Main RPC interface determines remote implementation
            if interface_name == infra.interfaces.PRIMARY_RPC_INTERFACE:
                if rpc_interface.protocol == "local":
                    if not self.major_version or self.major_version > 1:
                        if ":" in rpc_interface.host:
                            # IPv6 addresses (e.g. ::1 from expand_localhost())
                            # are not compatible with the IPv4-based client
                            # interface used for partition simulation. Skip
                            # client interface binding for IPv6.
                            self.node_client_host = None
                        else:
                            self.node_client_host = str(
                                ipaddress.ip_address(BASE_NODE_CLIENT_HOST)
                                + self.local_node_id
                            )
                else:
                    assert False, f"{rpc_interface.protocol} is not 'local://'"

            if rpc_interface.public_host is None:
                rpc_interface.public_host = rpc_interface.host
                rpc_interface.public_port = rpc_interface.port

            # Default node address host to same host as main RPC interface
            if interface_name == infra.interfaces.PRIMARY_RPC_INTERFACE:
                if self.uses_legacy_n2n:
                    self._legacy_n2n_interface = infra.interfaces.Interface(
                        host=rpc_interface.host, port=node_port
                    )
                if (
                    not self.uses_legacy_n2n
                    and self.host.node_to_node_tls_interface is None
                ):
                    self.host.node_to_node_tls_interface = (
                        infra.interfaces.NodeToNodeInterface(host=rpc_interface.host)
                    )
                tls_interface = self.host.node_to_node_tls_interface
                if tls_interface is not None and tls_interface.host == "localhost":
                    tls_interface.host = rpc_interface.host
                if not self.uses_legacy_n2n and node_port:
                    tls_interface.port = node_port

            # These helpers use the underscored ledger chunk endpoint, which is
            # only supported from 7.0.0-dev13 onwards.
            if (
                self.version is not None
                and Version(strip_version(self.version)) <= Version("7.0.0-dev12")
                and rpc_interface.enabled_operator_features
                and "LedgerChunkRead" in rpc_interface.enabled_operator_features
            ):
                rpc_interface.enabled_operator_features.remove("LedgerChunkRead")

            # SnapshotCreate operator feature is only supported from 7.0.0-dev14 onwards
            if (
                self.version is not None
                and Version(strip_version(self.version)) <= Version("7.0.0-dev13")
                and rpc_interface.enabled_operator_features
                and "SnapshotCreate" in rpc_interface.enabled_operator_features
            ):
                rpc_interface.enabled_operator_features.remove("SnapshotCreate")

    def __hash__(self):
        return self.local_node_id

    def __eq__(self, other):
        return self.local_node_id == other.local_node_id

    def start(
        self,
        lib_name,
        workspace,
        label,
        common_dir,
        members_info,
        **kwargs,
    ):
        self._setup(
            infra.remote.StartType.start,
            lib_name,
            workspace,
            label,
            common_dir,
            members_info=members_info,
            **kwargs,
        )
        self._start()
        self.network_state = NodeNetworkState.joined

    def join(
        self,
        lib_name,
        workspace,
        label,
        common_dir,
        **kwargs,
    ):
        self._setup(
            infra.remote.StartType.join,
            lib_name,
            workspace,
            label,
            common_dir,
            **kwargs,
        )
        self._start()

    def prepare_join(
        self,
        lib_name,
        workspace,
        label,
        common_dir,
        **kwargs,
    ):
        self._setup(
            infra.remote.StartType.join,
            lib_name,
            workspace,
            label,
            common_dir,
            **kwargs,
        )

    def complete_join(self):
        self._start()

    def recover(self, lib_name, workspace, label, common_dir, **kwargs):
        self._setup(
            infra.remote.StartType.recover,
            lib_name,
            workspace,
            label,
            common_dir,
            **kwargs,
        )
        self._start()
        self.network_state = NodeNetworkState.joined

    def _setup(
        self,
        start_type,
        lib_name,
        workspace,
        label,
        common_dir,
        members_info=None,
        host_data_transparent_statement_path=None,
        **kwargs,
    ):
        """
        Creates a CCFRemote instance, sets it up (connects, creates the directory
        and ships over the files)
        """
        if self.version is None or Version(strip_version(self.version)) > Version(
            "7.0.0-dev1"
        ):
            lib_path = infra.path.build_bin_path(lib_name, binary_dir=self.binary_dir)
        else:
            lib_path = infra.path.build_lib_path(
                lib_name,
                library_dir=self.library_dir,
                version=self.version,
            )
        self.common_dir = common_dir
        members_info = members_info or []
        self.label = label

        self.host_data_transparent_statement_path = host_data_transparent_statement_path
        self.certificate_validity_days = kwargs.get("initial_node_cert_validity_days")
        self.election_timeout_ms = kwargs.get("election_timeout_ms")
        if CCFVersion(self.version) < CCFVersion(FIRST_RELEASE_WITH_N2N_TLS):
            self.host.node_to_node_tls_interface = None
        interface = self.host.node_to_node_tls_interface
        if interface is not None:
            kwargs["node_to_node_tls_interface"] = (
                infra.interfaces.NodeToNodeInterface.to_json(interface)
            )
        self.remote = infra.remote.CCFRemote(
            start_type,
            lib_path,
            workspace,
            common_dir,
            binary_name=(
                "cchost"
                if self.major_version is not None and self.major_version < 7
                else None
            ),
            binary_dir=self.binary_dir,
            label=label,
            local_node_id=self.local_node_id,
            host=self.host,
            node_address=infra.interfaces.make_address(
                self.n2n_interface.host, self.n2n_interface.port
            ),
            node_address_port=self.n2n_interface.port,
            node_client_interface=self.node_client_host,
            members_info=members_info,
            version=self.version,
            major_version=self.major_version,
            node_data_json_file=self.initial_node_data_json_file,
            host_data_transparent_statement_path=self.host_data_transparent_statement_path,
            **kwargs,
        )
        self.remote.setup()
        self.network_state = NodeNetworkState.setup

    def _start(self):
        """
        (optionally) starts the node by executing the appropriate command.
        If self.debug is set, it will not actually start up the node, but will
        prompt the user to do so manually.
        """
        assert self.network_state == NodeNetworkState.setup
        self.network_state = NodeNetworkState.started
        if self.debug:
            with open("/tmp/vscode-gdb.sh", "a", encoding="utf-8") as f:
                f.write(f"if [ $1 -eq {self.remote.local_node_id} ]; then\n")
                f.write(f"cd {self.remote.remote.root}\n")
                f.write(f"exec {' '.join(self.remote.remote.cmd)}\n")
                f.write("fi\n")

            print()
            print(
                "================= Please run the below command on "
                + self.get_public_rpc_host()
                + " and press enter to continue ================="
            )
            print()
            print(self.remote.debug_node_cmd())
            print()
            input("Press Enter to continue...")
        else:
            self.remote.start()

        # Detect whether node started up successfully
        for _ in range(NODE_STARTUP_RETRY_COUNT):
            try:
                if self.remote.check_done(timeout=0):
                    raise RuntimeError("Node crashed at startup")
                self.remote.get_startup_files(self.common_dir)
                break
            except Exception as e:
                if self.remote.check_done(timeout=0):
                    raise RuntimeError(
                        f"Error starting node {self.local_node_id}"
                    ) from e

        timeout = 5
        start_time = time.time()
        while time.time() < start_time + timeout:
            try:
                pem_path = os.path.join(self.common_dir, self.remote.pem)
                with open(pem_path, encoding="utf-8") as f:
                    contents = f.read()
                    LOG.info(f"Read {len(contents)} bytes from ({pem_path})")
                    LOG.info(
                        f"Full contents of ({pem_path}): \n<START>\n {contents}\n<END>"
                    )
                    self.node_id = infra.crypto.node_id_from_cert(
                        contents, self.remote.node_id_format
                    )
                    break
            except ValueError as ve:
                LOG.info(f"Failed to parse node certificate file ({pem_path}) : {ve}")
            time.sleep(0.1)

        self._read_ports()

        self.sealing_recovery_location = self.get_sealing_recovery_location()

        start_msg = f"Node {self.local_node_id} started: {self.node_id}"
        if self.version is not None:
            start_msg += f" [version: {self.version}]"
        LOG.info(start_msg)

    def _resolve_address(self, address_file_path, interfaces):
        with open(address_file_path, "r", encoding="utf-8") as f:
            addresses = json.load(f)

        for interface_name, interface in interfaces.items():
            resolved_address = addresses[interface_name]
            _, port = infra.interfaces.split_netloc(resolved_address)
            if interface.port != 0:
                assert (
                    port == interface.port
                ), f"Unexpected change in node port from {interface.port} to {port} in {address_file_path}"
            interface.port = port

    def _read_ports(self):
        if self.major_version is None or self.major_version > 1:
            if self.remote.node_address_file is not None:
                node_address_file = os.path.join(
                    self.common_dir, self.remote.node_address_file
                )
                node_interfaces = {}
                if self.uses_legacy_n2n:
                    node_interfaces[infra.interfaces.NODE_TO_NODE_INTERFACE_NAME] = (
                        self.n2n_interface
                    )
                tls_interface = self.host.node_to_node_tls_interface
                if tls_interface is not None:
                    node_interfaces["node_to_node_tls_interface"] = tls_interface
                self._resolve_address(node_address_file, node_interfaces)

            if self.remote.rpc_addresses_file is not None:
                rpc_address_file = os.path.join(
                    self.common_dir, self.remote.rpc_addresses_file
                )
                self._resolve_address(rpc_address_file, self.host.rpc_interfaces)
                #  In the infra, public RPC port is always the same as local RPC port
                for interface in self.host.rpc_interfaces.values():
                    interface.public_port = interface.port
        else:
            # Legacy 1.x nodes
            if self.remote.node_address_file is not None:
                node_address_file = os.path.join(
                    self.common_dir, self.remote.node_address_file
                )
                with open(node_address_file, "r", encoding="utf-8") as f:
                    _, node_port = f.read().splitlines()
                    node_port = int(node_port)
                    if self.n2n_interface.port != 0:
                        assert (
                            node_port == self.n2n_interface.port
                        ), f"Unexpected change in node port from {self.n2n_interface.port} to {node_port}"
                    self.n2n_interface.port = node_port

            if self.remote.rpc_addresses_file is not None:
                rpc_address_file = os.path.join(
                    self.common_dir, self.remote.rpc_addresses_file
                )
                with open(rpc_address_file, "r", encoding="utf-8") as f:
                    lines = f.read().splitlines()
                    it = [iter(lines)] * 2
                for (_, rpc_port), rpc_interface in zip(
                    zip(*it), self.host.rpc_interfaces.values()
                ):
                    rpc_port = int(rpc_port)
                    if rpc_interface.port != 0:
                        assert (
                            rpc_port == rpc_interface.port
                        ), f"Unexpected change in RPC port from {rpc_interface.port} to {rpc_port}"
                    rpc_interface.port = int(rpc_port)
                    # In the infra, public RPC port is always the same as local RPC port
                    rpc_interface.public_port = rpc_interface.port

    def stop(self):
        if self.remote and self.network_state is not NodeNetworkState.stopped:
            if self.suspended:
                self.resume()
            self.network_state = NodeNetworkState.stopped
            LOG.info(f"Stopping node {self.local_node_id}")
            self.remote.stop()

    def get_logs(self):
        if self.remote is not None:
            return self.remote.get_logs()
        return None, None

    def sigterm(self):
        self.remote.sigterm()

    def sigkill(self):
        self.remote.sigkill()

    def is_stopped(self):
        return self.network_state == NodeNetworkState.stopped

    def is_joined(self):
        return self.network_state == NodeNetworkState.joined

    def wait_for_node_to_join(self, *args, timeout=3, **kwargs):
        """
        This function can be used to check that a node has successfully
        joined a network and that it is part of the consensus.
        """
        start_time = time.time()
        while time.time() < start_time + timeout:
            try:
                with self.client(*args, connection_timeout=timeout, **kwargs) as nc:
                    rep = nc.get("/node/commit")
                    if rep.status_code == 200:
                        self.network_state = infra.node.NodeNetworkState.joined
                        return
                    time.sleep(0.1)
            except infra.clients.CCFConnectionException as e:
                raise TimeoutError(
                    f"Node {self.local_node_id} failed to join the network"
                ) from e

        raise TimeoutError(f"Node {self.local_node_id} failed to join the network")

    def get_ledger_public_tables_at(self, seqno):
        if not self.is_stopped():
            LOG.warning(
                "Parsing ledger files directly from live node {}",
                self.local_node_id,
            )
        ledger = ccf.ledger.Ledger(self.remote.ledger_paths())
        assert ledger.last_committed_chunk_range[1] >= seqno
        tx = ledger.get_transaction(seqno)
        return tx.get_public_domain().get_tables()

    def wait_for_ledger_chunk(self, seqno, timeout=5):
        end_time = time.time() + timeout
        with self.client(
            interface_name=infra.interfaces.FILE_SERVING_RPC_INTERFACE
        ) as c:
            while time.time() < end_time:
                r = c.head(
                    f"/node/ledger_chunk?since={seqno}",
                    allow_redirects=True,
                )
                if r.status_code == http.HTTPStatus.OK:
                    chunk_name = os.path.basename(
                        r.headers["x-ms-ccf-ledger-chunk-name"]
                    )
                    start_seqno, end_seqno = ccf.ledger.range_from_filename(chunk_name)
                    assert (
                        end_seqno is not None and start_seqno <= seqno <= end_seqno
                    ), f"Ledger chunk {chunk_name} does not cover seqno {seqno}"
                    return chunk_name

                if r.status_code != http.HTTPStatus.NOT_FOUND:
                    raise RuntimeError(
                        f"Unexpected response while waiting for ledger chunk "
                        f"covering seqno {seqno}: {r}"
                    )
                time.sleep(0.1)

        raise TimeoutError(
            f"Could not download ledger chunk covering seqno {seqno} from "
            f"node {self.local_node_id} after {timeout}s"
        )

    def _get_local_ledger_start_seqno(self):
        with self.client() as c:
            # Recovery input may not be locally served, even after a startup snapshot.
            if self.remote.start_type == infra.remote.StartType.recover:
                r = c.get("/node/network")
                assert r.status_code == http.HTTPStatus.OK, r
                return TxID.from_str(r.body.json()["current_service_create_txid"]).seqno

            r = c.get("/node/state")
            assert r.status_code == http.HTTPStatus.OK, r
            startup_seqno = r.body.json()["startup_seqno"]
            if startup_seqno != 0:
                return startup_seqno + 1

            return 1

    def _download_ledger(
        self,
        ledger_dir,
        target_seqno,
        timeout=5,
        local_only=False,
        start_seqno=None,
        include_committed_prefix=False,
    ):
        ledger_paths = []

        def save_chunk(response, requested_seqno):
            chunk_name = os.path.basename(
                response.headers["x-ms-ccf-ledger-chunk-name"]
            )
            start_seqno, end_seqno = ccf.ledger.range_from_filename(
                chunk_name
                # BEGIN SDK 7.0.18 compatibility (remove for 7.0.19).
                .removesuffix(COMMITTED_PREFIX_FILE_SUFFIX)
                # END SDK 7.0.18 compatibility.
            )
            assert (
                end_seqno is not None and start_seqno <= requested_seqno <= end_seqno
            ), f"Ledger chunk {chunk_name} does not cover seqno {requested_seqno}"

            chunk_path = os.path.join(ledger_dir, chunk_name)
            with open(chunk_path, "wb") as chunk_file:
                chunk_file.write(response.body.data())
            # A canonical chunk may replace prefixes downloaded before its
            # promotion. Keep only the new, complete representation.
            while (
                ledger_paths
                and ledger_paths[-1].endswith(COMMITTED_PREFIX_FILE_SUFFIX)
                and ccf.ledger.range_from_filename(
                    ledger_paths[-1]
                    # BEGIN SDK 7.0.18 compatibility (remove for 7.0.19).
                    .removesuffix(COMMITTED_PREFIX_FILE_SUFFIX)
                    # END SDK 7.0.18 compatibility.
                )[0]
                >= start_seqno
            ):
                ledger_paths.pop()
            ledger_paths.append(chunk_path)
            return end_seqno

        if start_seqno is not None:
            next_seqno = start_seqno
        elif local_only:
            next_seqno = self._get_local_ledger_start_seqno()
        else:
            next_seqno = 1
        end_time = time.time() + timeout

        with self.client(
            interface_name=infra.interfaces.FILE_SERVING_RPC_INTERFACE
        ) as c:

            def get_chunk(seqno, allow_redirects):
                locator = f"/node/ledger_chunk?since={seqno}"
                if include_committed_prefix:
                    locator += "&include_committed_prefix=true"
                try:
                    return c.get(
                        locator,
                        allow_redirects=allow_redirects,
                    )
                except (
                    infra.clients.CCFConnectionException,
                    infra.clients.CCFIOException,
                ):
                    # A node which does not hold a chunk redirects to another
                    # node, which may since have been retired and stopped.
                    # Treat that as the chunk being unavailable.
                    return None

            while next_seqno <= target_seqno:
                r = get_chunk(next_seqno, not local_only)
                if (
                    local_only
                    and r is not None
                    and r.status_code
                    in (
                        http.HTTPStatus.PERMANENT_REDIRECT,
                        http.HTTPStatus.TEMPORARY_REDIRECT,
                    )
                ):
                    chunk_url = urllib.parse.urlparse(r.headers["Location"])
                    if chunk_url.query:
                        if time.time() >= end_time:
                            raise TimeoutError(
                                f"Could not download local ledger through seqno "
                                f"{target_seqno} from node {self.local_node_id} "
                                f"after {timeout}s"
                            )
                        time.sleep(0.1)
                        continue
                    r = c.get(chunk_url.path, allow_redirects=False)

                if r is None or r.status_code == http.HTTPStatus.NOT_FOUND:
                    if (
                        not local_only
                        and not ledger_paths
                        and start_seqno is None
                        and next_seqno < target_seqno
                    ):
                        r = get_chunk(target_seqno, True)
                        if r is not None and r.status_code == http.HTTPStatus.OK:
                            save_chunk(r, target_seqno)
                            return ledger_paths

                    if time.time() >= end_time:
                        raise TimeoutError(
                            f"Could not download ledger through seqno "
                            f"{target_seqno} from node {self.local_node_id} "
                            f"after {timeout}s"
                        )
                    time.sleep(0.1)
                    continue

                if r.status_code != http.HTTPStatus.OK:
                    raise RuntimeError(
                        f"Unexpected response while downloading ledger chunk "
                        f"covering seqno {next_seqno}: {r}"
                    )

                end_seqno = save_chunk(r, next_seqno)
                next_seqno = end_seqno + 1
                end_time = time.time() + timeout

        return ledger_paths

    @contextmanager
    def download_ledger(
        self,
        target_seqno,
        timeout=5,
        local_only=False,
        start_seqno=None,
        include_committed_prefix=False,
    ):
        with tempfile.TemporaryDirectory(
            prefix=f"{self.local_node_id}.ledger.downloaded.",
            dir=self.common_dir,
        ) as ledger_dir:
            yield self._download_ledger(
                ledger_dir,
                target_seqno,
                timeout=timeout,
                local_only=local_only,
                start_seqno=start_seqno,
                include_committed_prefix=include_committed_prefix,
            )

    @contextmanager
    def get_ledger_from_api(
        self,
        target_seqno,
        timeout=5,
        local_only=False,
        start_seqno=None,
        **kwargs,
    ):
        kwargs.setdefault("committed_only", True)
        with self.download_ledger(
            target_seqno,
            timeout=timeout,
            local_only=local_only,
            start_seqno=start_seqno,
        ) as ledger_paths:
            yield ccf.ledger.Ledger(ledger_paths, **kwargs)

    @contextmanager
    def get_ledger_chunk_from_api(self, seqno, timeout=5):
        with self.get_ledger_from_api(
            seqno,
            timeout=timeout,
            start_seqno=seqno,
        ) as ledger:
            yield ledger

    def _download_snapshot(self, snapshot_dir, timeout):
        end_time = time.time() + timeout
        with self.client(
            interface_name=infra.interfaces.FILE_SERVING_RPC_INTERFACE
        ) as c:
            while True:
                r = c.get("/node/snapshot", allow_redirects=True)
                if r.status_code == http.HTTPStatus.OK:
                    break
                if (
                    r.status_code != http.HTTPStatus.NOT_FOUND
                    and r.status_code < http.HTTPStatus.INTERNAL_SERVER_ERROR
                ):
                    raise RuntimeError(
                        f"Unexpected response while downloading latest snapshot: {r}"
                    )
                if time.time() >= end_time:
                    raise TimeoutError(
                        f"Could not download latest snapshot from node "
                        f"{self.local_node_id} after {timeout}s; last response: {r}"
                    )
                time.sleep(0.1)

            snapshot_name = os.path.basename(r.headers["x-ms-ccf-snapshot-name"])
            snapshot_path = os.path.join(snapshot_dir, snapshot_name)
            with open(snapshot_path, "wb") as snapshot_file:
                snapshot_file.write(r.body.data())

        return snapshot_path

    def get_public_state_from_api(self, target_seqno, timeout=5):
        with tempfile.TemporaryDirectory(
            prefix=f"{self.local_node_id}.snapshot.downloaded.",
            dir=self.common_dir,
        ) as snapshot_dir:
            snapshot_path = self._download_snapshot(snapshot_dir, timeout)
            with ccf.ledger.Snapshot(snapshot_path) as snapshot:
                public_domain = snapshot.get_public_domain()
                public_tables = public_domain.get_tables()
                latest_seqno = public_domain.get_seqno()

        if latest_seqno >= target_seqno:
            return public_tables, latest_seqno

        with self.get_ledger_from_api(
            target_seqno,
            timeout=timeout,
            local_only=False,
            start_seqno=latest_seqno + 1,
            committed_only=True,
        ) as ledger:
            for transaction in ledger.transactions():
                public_domain = transaction.get_public_domain()
                if public_domain.get_seqno() <= latest_seqno:
                    continue
                latest_seqno = public_domain.get_seqno()
                for table_name, records in public_domain.get_tables().items():
                    table = public_tables.setdefault(table_name, {})
                    table.update(records)
                    public_tables[table_name] = {
                        key: value for key, value in table.items() if value is not None
                    }

        return public_tables, latest_seqno

    def get_main_ledger_dir(self):
        """
        Get the main ledger directory
        """
        return self.remote.get_main_ledger_dir()

    def get_ledger(self):
        """
        Triage committed and un-committed (i.e. current) ledger files
        """
        if not self.is_stopped():
            LOG.warning(
                "Copying ledger files directly from live node {}",
                self.local_node_id,
            )
        main_ledger_dir, read_only_ledger_dirs = self.remote.get_ledger(
            f"{self.local_node_id}.ledger"
        )

        current_ledger_dir = os.path.join(
            self.common_dir, f"{self.local_node_id}.ledger.current"
        )
        committed_ledger_dir = os.path.join(
            self.common_dir, f"{self.local_node_id}.ledger.committed"
        )
        infra.path.create_dir(current_ledger_dir)
        infra.path.create_dir(committed_ledger_dir)

        for f in os.listdir(main_ledger_dir):
            infra.path.copy_dir(
                os.path.join(main_ledger_dir, f),
                committed_ledger_dir if is_file_committed(f) else current_ledger_dir,
            )

        for ro_dir in read_only_ledger_dirs:
            for f in os.listdir(ro_dir):
                # Uncommitted ledger files from r/o ledger directory are ignored by CCF
                if is_file_committed(f):
                    infra.path.copy_dir(os.path.join(ro_dir, f), committed_ledger_dir)

        return current_ledger_dir, [committed_ledger_dir]

    def get_snapshots(self, *, include_read_only=False) -> list[str]:
        """List committed snapshot paths on this node, ordered by snapshot seqno.

        Paths are node-owned: copy them before modifying them or relying on them
        surviving cleanup. Read-only startup snapshots are excluded by default.
        """
        directories = [self.remote.snapshots_dir_name]
        if include_read_only and self.remote.read_only_snapshots_dir_name is not None:
            directories.append(self.remote.read_only_snapshots_dir_name)

        snapshots = []
        for directory in directories:
            path = os.path.join(self.remote.remote.root, directory)
            try:
                with os.scandir(path) as entries:
                    snapshots.extend(
                        entry.path
                        for entry in entries
                        if entry.name.startswith("snapshot_")
                        and ccf.ledger.is_snapshot_file_committed(entry.name)
                        and entry.is_file()
                    )
            except FileNotFoundError:
                LOG.debug(f"Snapshot directory does not exist yet: {path}")

        return sorted(snapshots, key=ccf.ledger.snapshot_index_from_filename)

    def wait_for_snapshot(self, target_seqno, timeout=20) -> str:
        """Wait for a committed snapshot in this node's writable directory.

        The snapshot state must include target_seqno. This does not emit
        transactions, trigger snapshots, or copy files.
        """
        LOG.info(
            f"Waiting for node {self.local_node_id} snapshot including seqno {target_seqno}"
        )
        end_time = time.monotonic() + timeout
        while True:
            snapshots = self.get_snapshots()
            for snapshot in snapshots:
                if ccf.ledger.snapshot_index_from_filename(snapshot)[0] >= target_seqno:
                    LOG.info(f"Found committed snapshot {snapshot}")
                    return snapshot

            remaining = end_time - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"Could not find committed snapshot on node {self.local_node_id} "
                    f"including seqno {target_seqno} after {timeout}s; "
                    f"snapshot files: {snapshots}"
                )
            time.sleep(min(0.1, remaining))

    def get_committed_snapshots(self, pre_condition_func=lambda src_dir, _: True):
        (
            main_snapshots_dir,
            read_only_snapshots_dir,
        ) = self.remote.get_committed_snapshots(pre_condition_func)

        snapshots_dir = os.path.join(
            self.common_dir, f"{self.local_node_id}.snapshots.committed"
        )
        infra.path.create_dir(snapshots_dir)

        for f in os.listdir(main_snapshots_dir):
            if is_file_committed(f):
                infra.path.copy_dir(
                    os.path.join(main_snapshots_dir, f),
                    snapshots_dir,
                )

        for f in os.listdir(read_only_snapshots_dir):
            if is_file_committed(f):
                infra.path.copy_dir(
                    os.path.join(read_only_snapshots_dir, f),
                    snapshots_dir,
                )

        return snapshots_dir

    def identity(self, name=None):
        if isinstance(name, infra.clients.Identity):
            return name
        if name is not None:
            return infra.clients.Identity(
                os.path.join(self.common_dir, f"{name}_privk.pem"),
                os.path.join(self.common_dir, f"{name}_cert.pem"),
                name,
            )

    def session_auth(self, name=None):
        return {"session_auth": self.identity(name)}

    def signing_auth(self, name=None):
        return {"signing_auth": self.identity(name)}

    def cose_signing_auth(self, name=None):
        return {"cose_signing_auth": self.identity(name)}

    def get_public_rpc_host(
        self, interface_name=infra.interfaces.PRIMARY_RPC_INTERFACE
    ):
        return self.host.rpc_interfaces[interface_name].public_host

    def get_public_rpc_port(
        self, interface_name=infra.interfaces.PRIMARY_RPC_INTERFACE
    ):
        return self.host.rpc_interfaces[interface_name].public_port

    def get_public_rpc_address(
        self, interface_name=infra.interfaces.PRIMARY_RPC_INTERFACE
    ):
        interface = self.host.rpc_interfaces.get(interface_name, None)
        assert (
            interface is not None
        ), f"Missing interface {interface_name} on {self} ({self.local_node_id}, {self.node_id})"
        return infra.interfaces.make_address(
            interface.public_host, interface.public_port
        )

    def get_sealing_recovery_location(self):
        if self.sealing_recovery_location is not None:
            return dict(self.sealing_recovery_location)

        self.sealing_recovery_location = {
            "name": self.local_node_id,
            "address": self.get_public_rpc_address(),
        }
        return dict(self.sealing_recovery_location)

    def retrieve_self_signed_cert(self, *args, **kwargs):
        # Retrieve and overwrite node self-signed certificate in common directory
        with self.client(*args, **kwargs) as c:
            new_self_signed_cert = c.get("/node/self_signed_certificate").body.json()[
                "self_signed_certificate"
            ]
            with open(
                os.path.join(self.common_dir, f"{self.local_node_id}.pem"),
                "w",
                encoding="utf-8",
            ) as self_signed_cert_file:
                self_signed_cert_file.write(new_self_signed_cert)
            return new_self_signed_cert

    def session_ca(self, self_signed=False, verify_ca=None):
        if verify_ca is None:
            verify_ca = self.verify_ca_by_default

        if not verify_ca:
            return {"ca": None}

        if self_signed:
            return {"ca": os.path.join(self.common_dir, f"{self.local_node_id}.pem")}
        else:
            return {"ca": os.path.join(self.common_dir, "service_cert.pem")}

    def _client(
        self,
        identity=None,
        signing_identity=None,
        cose_signing_identity=None,
        interface_name=infra.interfaces.PRIMARY_RPC_INTERFACE,
        verify_ca=None,
        description_suffix=None,
        cls=infra.clients.client,
        **kwargs,
    ):
        if self.network_state == NodeNetworkState.stopped:
            raise RuntimeError(
                f"Cannot create client for node {self.local_node_id} as node is stopped"
            )

        try:
            rpc_interface = self.host.rpc_interfaces[interface_name]
        except KeyError:
            LOG.error(
                f'Cannot create client on interface "{interface_name}" - available interfaces: {self.host.rpc_interfaces.keys()}'
            )
            raise

        akwargs = self.session_ca(
            self_signed=rpc_interface.endorsement.authority
            == infra.interfaces.EndorsementAuthority.Node,
            verify_ca=verify_ca,
        )
        akwargs["protocol"] = (
            kwargs.get("protocol") if "protocol" in kwargs else "https"
        )
        akwargs.update(self.session_auth(identity))
        akwargs.update(self.signing_auth(signing_identity))
        akwargs.update(self.cose_signing_auth(cose_signing_identity))

        description = f"{self.local_node_id}"
        if identity is not None:
            description += f"|tls={identity}"
        if signing_identity is not None:
            description += f"|sig={signing_identity}"
        if cose_signing_identity is not None:
            description += f"|cose={cose_signing_identity}"
        if description_suffix is not None:
            description += f"|{description_suffix}"
        akwargs["description"] = f"[{description}]"
        if self.election_timeout_ms is not None:
            akwargs.setdefault("election_timeout_ms", self.election_timeout_ms)
        akwargs.update(kwargs)

        if hasattr(self, "client_impl"):
            akwargs["impl_type"] = self.client_impl
        if hasattr(self, "openapi_validator"):
            akwargs["openapi_validator"] = self.openapi_validator

        return cls(rpc_interface.public_host, rpc_interface.public_port, **akwargs)

    def client(self, *args, **kwargs):
        return self._client(*args, **kwargs)

    def api_versioned_client(self, *args, api_version=None, **kwargs):
        return self._client(
            *args,
            cls=infra.clients.api_versioned_client,
            api_version=api_version,
            **kwargs,
        )

    def get_tls_certificate_pem(
        self, interface_name=infra.interfaces.PRIMARY_RPC_INTERFACE
    ):
        return ssl.get_server_certificate(
            (
                self.get_public_rpc_host(interface_name=interface_name),
                self.get_public_rpc_port(interface_name=interface_name),
            )
        )

    def suspend(self):
        assert not self.suspended
        self.suspended = True
        self.remote.suspend()
        LOG.info(f"Node {self.local_node_id} suspended...")

    def resume(self):
        assert self.suspended
        self.suspended = False
        self.remote.resume()
        LOG.info(f"Node {self.local_node_id} has resumed from suspension.")

    def set_certificate_validity_period(self, valid_from, validity_period_days):
        self.certificate_valid_from = valid_from
        self.certificate_validity_days = validity_period_days

    def verify_certificate_validity_period(
        self,
        expected_validity_period_days=None,
        ignore_proposal_valid_from=False,
        interface_name=infra.interfaces.PRIMARY_RPC_INTERFACE,
    ):
        node_tls_cert = self.get_tls_certificate_pem(interface_name=interface_name)
        assert (
            infra.crypto.node_id_from_cert(node_tls_cert, self.remote.node_id_format)
            == self.node_id
        )

        valid_from, valid_to = infra.crypto.get_validity_period_from_pem_cert(
            node_tls_cert
        )

        if ignore_proposal_valid_from or self.certificate_valid_from is None:
            # If the node certificate has not been renewed, assume that certificate has
            # been issued within this test run
            expected_valid_from = datetime.now(UTC) - timedelta(hours=1)
            if valid_from < expected_valid_from:
                raise ValueError(
                    f'Node {self.local_node_id} certificate is too old: valid from "{valid_from}" older than expected "{expected_valid_from}"'
                )
        else:
            # Does this check provide any more precision than the check for valid+from + timedelta below?
            normalized_from = infra.crypto.datetime_to_X509time(valid_from)
            normalized_expected = (
                self.certificate_valid_from
                if isinstance(self.certificate_valid_from, str)
                else infra.crypto.datetime_to_X509time(self.certificate_valid_from)
            )

            if normalized_from != normalized_expected:
                raise ValueError(
                    f'Validity period for node {self.local_node_id} certificate is not as expected: valid from "{normalized_from}", but expected "{normalized_expected}"'
                )

        # Note: CCF substracts one second from validity period since x509 specifies
        # that validity dates are inclusive.
        expected_valid_to = valid_from + timedelta(
            days=expected_validity_period_days or self.certificate_validity_days,
            seconds=-1,
        )
        if valid_to != expected_valid_to:
            raise ValueError(
                f'Validity period for node {self.local_node_id} certificate is not as expected: valid to "{valid_to}" but expected "{expected_valid_to}"'
            )

        validity_period = valid_to - valid_from + timedelta(seconds=1)
        LOG.info(
            f"Certificate validity period for node {self.local_node_id} successfully verified: {valid_from} - {valid_to} (for {validity_period})"
        )

    def check_log_for_error_message(self, msg):
        if self.remote is not None:
            with open(self.remote.remote.out, encoding="utf-8") as f:
                for line in f:
                    if msg in line:
                        return True
        return False

    def version_after(self, version):
        return CCFVersion(self.version) > CCFVersion(version)

    def get_receipt(self, view, seqno, timeout=3):
        found = False
        start_time = time.time()
        while time.time() < (start_time + timeout):
            with self.client() as c:
                rep = c.get(f"/node/receipt?transaction_id={view}.{seqno}")
                if rep.status_code == http.HTTPStatus.OK:
                    return rep.body
                elif rep.status_code == http.HTTPStatus.NOT_FOUND:
                    LOG.warning("Frontend is not yet open")
                    continue

                if rep.status_code == http.HTTPStatus.ACCEPTED:
                    retry_after = rep.headers.get("retry-after")
                    if retry_after is None:
                        raise ValueError(
                            f"Response with status {rep.status_code} is missing 'retry-after' header"
                        )
                else:
                    raise ValueError(
                        f"Unexpected response status code {rep.status_code}: {rep.body}"
                    )

                time.sleep(0.1)

        if not found:
            raise ValueError(
                f"Unable to retrieve entry at TxID {view}.{seqno} on node {self.local_node_id} after {timeout}s"
            )

    def wait_for_leadership_state(self, min_view, leadership_states, timeout=3):
        end_time = time.time() + timeout
        while time.time() < end_time:
            with self.client() as c:
                r = c.get("/node/consensus").body.json()["details"]
                if (
                    r["current_view"] > min_view
                    and r["leadership_state"] in leadership_states
                ):
                    return
            time.sleep(0.1)
        raise TimeoutError(
            f"Node {self.local_node_id} was not in leadership states {leadership_states} in view > {min_view} after {timeout}s: {r}"
        )

    def refresh_network_state(self, **client_kwargs):
        try:
            with self.client(**client_kwargs) as c:
                LOG.info(f"Trying to refresh using {c}")
                r = c.get(f"/node/network/nodes/{self.node_id}").body.json()
                LOG.info(r)

                if r["status"] == "Pending":
                    self.network_state = NodeNetworkState.started
                elif r["status"] == "Trusted":
                    self.network_state = NodeNetworkState.joined
        except Exception as e:
            LOG.debug(f"Failed to connect {e}")
            self.network_state = NodeNetworkState.stopped

    def trigger_snapshot(self) -> TxID:
        LOG.info(f"Triggering snapshot on {self.local_node_id}")
        with self.client(
            interface_name=infra.interfaces.FILE_SERVING_RPC_INTERFACE
        ) as c:
            r = c.post("/node/snapshot:create")
            assert r.status_code == http.HTTPStatus.NO_CONTENT, r
        return TxID(r.view, r.seqno)

    def log_stack_trace(self, timeout=20):
        if self.remote and self.network_state is not NodeNetworkState.stopped:
            self.remote.log_stack_trace(timeout=timeout)


@contextmanager
def node(
    local_node_id,
    host,
    binary_directory,
    library_directory,
    debug=False,
    perf=False,
    pdb=False,
):
    """
    Context manager for Node class.
    :param local_node_id: infra-specific unique ID
    :param binary_directory: the directory where CCF's binaries are located
    :param library_directory: the directory where CCF's libraries are located
    :param host: node's hostname
    :param debug: default: False. If set, node will not start (user is prompted to start them manually)
    :param perf: default: False. If set, node will run under perf record
    :return: a Node instance that can be used to build a CCF network
    """
    this_node = Node(
        local_node_id=local_node_id,
        host=host,
        binary_dir=binary_directory,
        library_dir=library_directory,
        debug=debug,
        perf=perf,
    )
    try:
        yield this_node
    except Exception:
        if pdb:
            import pdb

            pdb.set_trace()
        else:
            raise
    finally:
        this_node.stop()
