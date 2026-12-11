# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

import unittest
from unittest.mock import mock_open, patch

import infra.interfaces
import infra.node
import infra.remote
from lts_compatibility import (
    can_run_release_natively,
    validate_compatibility_report,
)


class NodeTransportCompatibilityTest(unittest.TestCase):
    def test_released_transport_capabilities(self):
        for version, legacy, tls in (
            ("ccf-7.0.30", True, False),
            ("ccf-7.0.31", False, True),
            ("ccf-7.0.32", False, True),
            ("ccf-8.0.0", False, True),
            ("ccf-8.0.1", False, True),
            (None, False, True),
        ):
            with self.subTest(version=version):
                host = infra.interfaces.HostSpec(
                    node_to_node_tls_interface=infra.interfaces.NodeToNodeInterface(
                        port=8001
                    )
                )
                node = infra.node.Node(0, host, version=version)
                with patch("infra.remote.CCFRemote") as remote:
                    node._setup(
                        infra.remote.StartType.start,
                        "logging",
                        "workspace",
                        "transport-compatibility",
                        "common",
                    )
                self.assertEqual(node.uses_legacy_n2n, legacy)
                self.assertEqual(
                    "node_to_node_tls_interface" in remote.call_args.kwargs, tls
                )
                self.assertEqual(len(node.n2n_interfaces), 2 if legacy and tls else 1)
                config = remote.call_args.kwargs
                _, legacy_port = infra.interfaces.split_netloc(config["node_address"])
                self.assertEqual(legacy_port, 0)
                if tls:
                    _, configured_tls_port = infra.interfaces.split_netloc(
                        config["node_to_node_tls_interface"]["bind_address"]
                    )
                    self.assertEqual(configured_tls_port, 8001)

    def test_resolves_only_selected_addresses(self):
        node = infra.node.Node(0, infra.interfaces.HostSpec(), version="ccf-7.0.31")
        node.remote = unittest.mock.Mock(
            node_address_file="node_addresses.json", rpc_addresses_file=None
        )
        node.common_dir = "common"
        with patch(
            "builtins.open",
            mock_open(
                read_data='{"node_to_node_interface": "127.0.0.1:8000", '
                '"node_to_node_tls_interface": "127.0.0.1:8001"}'
            ),
        ):
            node._read_ports()
        self.assertEqual(node.n2n_interface.port, 8001)

    def test_rejects_missing_selected_address(self):
        node = infra.node.Node(0, infra.interfaces.HostSpec())
        with (
            patch("builtins.open", mock_open(read_data="{}")),
            self.assertRaises(KeyError),
        ):
            node._resolve_address("addresses.json", {"tls": node.n2n_interface})

    def test_rejects_changed_selected_port(self):
        node = infra.node.Node(0, infra.interfaces.HostSpec(), node_port=8001)
        with (
            patch(
                "builtins.open",
                mock_open(read_data='{"tls": "127.0.0.1:8002"}'),
            ),
            self.assertRaisesRegex(AssertionError, "Unexpected change in node port"),
        ):
            node._resolve_address("addresses.json", {"tls": node.n2n_interface})


class CompatibilityReportTest(unittest.TestCase):
    def setUp(self):
        self.report = {
            "version": "ccf-7.0.20",
            "live compatibility": {
                "with previous LTS": "ccf-6.0.14",
                "with same LTS": "ccf-7.0.19",
            },
        }

    def test_tagged_development_branch(self):
        self.report["live compatibility"] = {
            "with previous LTS": "ccf-7.0.20",
            "with same LTS": None,
        }
        for branch in ("main", "feature", "ccf-8.0.0-dev0"):
            with self.subTest(branch=branch):
                validate_compatibility_report(self.report, branch)

    def test_development_version(self):
        self.report["version"] = "ccf-7.0.20-1-gabcdef"
        self.report["live compatibility"] = {}
        for branch in ("main", "release/7.x"):
            with self.subTest(branch=branch):
                validate_compatibility_report(self.report, branch)

    def test_release_context(self):
        for branch in ("release/7.x", "ccf-7.0.20"):
            with self.subTest(branch=branch):
                validate_compatibility_report(self.report, branch)

    def test_release_context_rejects_current_major_as_previous_lts(self):
        self.report["live compatibility"]["with previous LTS"] = "ccf-7.0.20"
        for branch in ("release/7.x", "ccf-7.0.20"):
            with (
                self.subTest(branch=branch),
                self.assertRaisesRegex(
                    AssertionError, "Expected previous LTS from major 6"
                ),
            ):
                validate_compatibility_report(self.report, branch)

    def test_release_context_accepts_skipped_previous_lts(self):
        self.report["live compatibility"]["with previous LTS"] = None
        validate_compatibility_report(
            self.report, "release/7.x", previous_lts_skipped=True
        )
        with self.assertRaisesRegex(
            AssertionError, "Expected previous LTS from major 6"
        ):
            validate_compatibility_report(self.report, "release/7.x")

    def test_can_run_release_natively(self):
        for tag in ("ccf-6.0.14", "ccf-7.0.20", "ccf-8.0.0-dev0", "ccf-8.0.1"):
            with self.subTest(tag=tag):
                self.assertTrue(can_run_release_natively(tag, on_azure_linux_4=False))
        for tag in ("ccf-6.0.14", "ccf-7.0.20"):
            with self.subTest(tag=tag):
                self.assertFalse(can_run_release_natively(tag, on_azure_linux_4=True))
        for tag in ("ccf-8.0.0-dev0", "ccf-8.0.0-rc1", "ccf-8.0.1"):
            with self.subTest(tag=tag):
                self.assertTrue(can_run_release_natively(tag, on_azure_linux_4=True))

    def test_release_context_requires_previous_patch(self):
        for same_lts in (None, "ccf-7.0.20"):
            with self.subTest(same_lts=same_lts):
                self.report["live compatibility"]["with same LTS"] = same_lts
                with self.assertRaisesRegex(
                    AssertionError, "Expected same LTS ccf-7.0.19"
                ):
                    validate_compatibility_report(self.report, "release/7.x")

    def test_release_context_requires_data_coverage(self):
        self.report["data compatibility"] = {
            "with previous ledger": ["ccf-6.0.14"],
            "with previous snapshots": [],
        }
        with self.assertRaisesRegex(
            AssertionError, "Data compatibility did not cover releases"
        ):
            validate_compatibility_report(self.report, "release/7.x")

    def test_release_context_accepts_data_coverage(self):
        # 6.x snapshots carry JSON receipts, so later steps start from none
        self.report["data compatibility"] = {
            "with previous ledger": ["ccf-6.0.14", "ccf-7.0.19"],
            "with previous snapshots": ["ccf-7.0.19"],
        }
        validate_compatibility_report(self.report, "release/7.x")

    def test_release_context_requires_matching_snapshot_coverage(self):
        for snapshot_versions in (["ccf-6.0.14", "ccf-7.0.19"], []):
            with self.subTest(snapshot_versions=snapshot_versions):
                self.report["data compatibility"] = {
                    "with previous ledger": ["ccf-6.0.14", "ccf-7.0.19"],
                    "with previous snapshots": snapshot_versions,
                }
                with self.assertRaisesRegex(
                    AssertionError,
                    "Ledger and snapshot compatibility covered different releases",
                ):
                    validate_compatibility_report(self.report, "release/7.x")


if __name__ == "__main__":
    unittest.main()
