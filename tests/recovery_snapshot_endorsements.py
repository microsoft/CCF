# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

import copy
import hashlib
import os
import re
import shutil
import time

import ccf.ledger
import ccf.signatures
import infra.e2e_args
import infra.logging_app as app
import infra.network
import infra.node
from infra.runner import ConcurrentRunner
from loguru import logger as LOG


def _logs(node):
    out_path, _ = node.get_logs()
    assert out_path is not None
    with open(out_path, encoding="utf-8") as output:
        return output.read()


def _stop_incomplete_recovery(network):
    network.stop_all_nodes(
        skip_verification=True,
        skip_verify_chunking=True,
        check_file_invariants=False,
    )


def _recover_and_open(network, args, label):
    recovery_args = copy.deepcopy(args)
    recovery_args.label = label
    network.save_service_identity(recovery_args)
    primary, _ = network.find_primary()
    network.stop_all_nodes()
    current_ledger_dir, committed_ledger_dirs = primary.get_ledger()

    recovered = infra.network.Network(
        recovery_args.nodes,
        recovery_args.binary_dir,
        recovery_args.debug_nodes,
        existing_network=network,
    )
    recovered.start_in_recovery(
        recovery_args,
        ledger_dir=current_ledger_dir,
        committed_ledger_dirs=committed_ledger_dirs,
    )
    recovered.recover(recovery_args)

    app.LoggingTxs("user0").issue(
        recovered,
        number_txs=2,
        send_private=False,
        send_public=True,
        wait_for_sync=True,
    )
    recovered.get_latest_ledger_public_state()
    return recovered, recovery_args


def _start_recovery_attempt(
    base_network,
    args,
    label,
    ledger_dir,
    committed_ledger_dirs,
    snapshots_dir,
    previous_service_identity_file,
    next_node_id,
    previous_pq_service_identity_file=None,
):
    attempt_args = copy.deepcopy(args)
    attempt_args.label = label
    attempt_args.previous_service_identity_file = previous_service_identity_file
    if previous_pq_service_identity_file is not None:
        attempt_args.previous_pq_service_identity_file = (
            previous_pq_service_identity_file
        )
    attempt = infra.network.Network(
        attempt_args.nodes,
        attempt_args.binary_dir,
        attempt_args.debug_nodes,
        existing_network=base_network,
        next_node_id=next_node_id,
    )
    attempt.ignore_errors_on_shutdown()
    attempt.start_in_recovery(
        attempt_args,
        ledger_dir=ledger_dir,
        committed_ledger_dirs=committed_ledger_dirs,
        snapshots_dir=snapshots_dir,
        common_dir=base_network.common_dir,
    )
    return attempt


def _recovery_stop_logs(
    base_network,
    args,
    label,
    ledger_dir,
    committed_ledger_dirs,
    snapshots_dir,
    previous_service_identity_file,
    previous_pq_service_identity_file,
    next_node_id,
):
    attempt_args = copy.deepcopy(args)
    attempt_args.label = label
    attempt_args.previous_service_identity_file = previous_service_identity_file
    attempt_args.previous_pq_service_identity_file = previous_pq_service_identity_file
    attempt = infra.network.Network(
        attempt_args.nodes,
        attempt_args.binary_dir,
        attempt_args.debug_nodes,
        existing_network=base_network,
        next_node_id=next_node_id,
    )
    attempt.ignore_errors_on_shutdown()
    try:
        try:
            attempt.start_in_recovery(
                attempt_args,
                ledger_dir=ledger_dir,
                committed_ledger_dirs=committed_ledger_dirs,
                snapshots_dir=snapshots_dir,
                common_dir=base_network.common_dir,
            )
        except Exception as e:
            LOG.info(f"Recovery stopped as expected: {e}")
        else:
            raise AssertionError(f"Recovery {label} did not stop")
        return _logs(attempt.nodes[0])
    finally:
        _stop_incomplete_recovery(attempt)


def _copy_ledger_prefix(source_dirs, destination, first_excluded_seqno):
    shutil.rmtree(destination, ignore_errors=True)
    os.makedirs(destination)
    copied = 0
    for source_dir in source_dirs:
        for name in os.listdir(source_dir):
            if not ccf.ledger.is_ledger_chunk_committed(name):
                continue
            _, end_seqno = ccf.ledger.range_from_filename(name)
            if end_seqno is None or end_seqno >= first_excluded_seqno:
                continue
            destination_path = os.path.join(destination, name)
            if not os.path.exists(destination_path):
                shutil.copy(os.path.join(source_dir, name), destination_path)
                copied += 1
    assert copied > 0


def _assert_node_snapshot_unchanged(node, snapshot_name, expected_snapshot_digest):
    snapshot_paths = [
        path
        for path in node.get_snapshots(include_read_only=True)
        if os.path.basename(path) == snapshot_name
    ]
    assert (
        snapshot_paths
    ), f"Snapshot {snapshot_name} not found on node {node.local_node_id}"
    for snapshot_path in snapshot_paths:
        with open(snapshot_path, "rb") as snapshot_file:
            assert (
                hashlib.sha256(snapshot_file.read()).digest()
                == expected_snapshot_digest
            ), snapshot_path


def run_recovery_snapshot_endorsements(args):
    with infra.network.network(
        args.nodes,
        args.binary_dir,
        args.debug_nodes,
        pdb=args.pdb,
    ) as initial_network:
        initial_network.start_and_open(args)
        primary, _ = initial_network.find_primary()

        target = app.LoggingTxs("user0").issue(
            initial_network,
            number_txs=2,
            send_private=False,
            send_public=True,
            wait_for_sync=True,
        )
        primary.trigger_snapshot()
        primary.wait_for_snapshot(target.seqno)
        app.LoggingTxs("user0").issue(
            initial_network,
            number_txs=2,
            send_private=False,
            send_public=True,
            wait_for_sync=True,
        )
        snapshot_trigger = primary.trigger_snapshot()
        committed_snapshots_dir = initial_network.get_committed_snapshots(
            primary,
            target_seqno=snapshot_trigger.seqno,
            wait_for_target_seqno=True,
        )
        snapshots = sorted(
            (
                name
                for name in os.listdir(committed_snapshots_dir)
                if name.startswith("snapshot_")
                and ccf.ledger.is_snapshot_file_committed(name)
            ),
            key=lambda name: infra.node.get_snapshot_seqnos(name)[0],
        )
        assert len(snapshots) >= 2
        snapshot_name = snapshots[-2]
        malformed_snapshot_name = snapshots[-1]

        source_snapshots_dir = os.path.join(
            initial_network.common_dir, "recovery_snapshot_endorsements_source"
        )
        shutil.rmtree(source_snapshots_dir, ignore_errors=True)
        os.makedirs(source_snapshots_dir)
        source_snapshot_path = shutil.copy(
            os.path.join(committed_snapshots_dir, snapshot_name), source_snapshots_dir
        )
        malformed_snapshot_path = shutil.copy(
            os.path.join(committed_snapshots_dir, malformed_snapshot_name),
            source_snapshots_dir,
        )
        with open(malformed_snapshot_path, "r+b") as malformed_snapshot:
            malformed_snapshot.seek(0, os.SEEK_END)
            malformed_snapshot.truncate(malformed_snapshot.tell() - 1)
        with open(source_snapshot_path, "rb") as snapshot_file:
            source_snapshot_bytes = snapshot_file.read()
        snapshot_digest = hashlib.sha256(source_snapshot_bytes).digest()

        newest_seqno = infra.node.get_snapshot_seqnos(malformed_snapshot_name)[0] + 1
        corrupt_body = bytearray(source_snapshot_bytes)
        corrupt_body[ccf.ledger.LEDGER_HEADER_SIZE] ^= 1
        with open(
            os.path.join(
                source_snapshots_dir,
                f"snapshot_{newest_seqno}_{newest_seqno + 1}.committed",
            ),
            "wb",
        ) as snapshot_file:
            snapshot_file.write(corrupt_body)

        # Preserve the signature and body, but claim a different snapshot seqno.
        wrong_seqno = infra.node.get_snapshot_seqnos(snapshot_name)[0] + 1
        assert wrong_seqno < infra.node.get_snapshot_seqnos(malformed_snapshot_name)[0]
        shutil.copy(
            source_snapshot_path,
            os.path.join(
                source_snapshots_dir,
                f"snapshot_{wrong_seqno}_{wrong_seqno + 1}.committed",
            ),
        )

        # Nodes authenticate a snapshot by its CLASSICAL receipt, whose final
        # COSE_Sign1 array element is the signature byte string.
        with ccf.ledger.Snapshot(source_snapshot_path) as source_snapshot:
            source_receipts = source_snapshot.get_receipts()
        classical_receipt = source_receipts[ccf.signatures.IdentityType.CLASSICAL]
        classical_receipt_offset = source_snapshot_bytes.rindex(classical_receipt)
        invalid_signature = bytearray(source_snapshot_bytes)
        invalid_signature[classical_receipt_offset + len(classical_receipt) - 1] ^= 1
        with open(
            os.path.join(
                source_snapshots_dir,
                f"snapshot_{newest_seqno}_{newest_seqno + 2}.committed",
            ),
            "wb",
        ) as snapshot_file:
            snapshot_file.write(invalid_signature)

        # The PQ receipt is last in the file, and ends with its signature.
        assert ccf.signatures.IdentityType.PQ in source_receipts
        invalid_pq_signature = bytearray(source_snapshot_bytes)
        invalid_pq_signature[-1] ^= 1
        with open(
            os.path.join(
                source_snapshots_dir,
                f"snapshot_{newest_seqno}_{newest_seqno + 3}.committed",
            ),
            "wb",
        ) as snapshot_file:
            snapshot_file.write(invalid_pq_signature)

        # The receipts are a CBOR map which is not signed as a whole, so the PQ
        # entry can be removed: a map of two entries, whose first key is 0
        # (CLASSICAL), followed by its byte string.
        receipts_offset = source_snapshot_bytes.rindex(
            b"\xa2\x00", 0, classical_receipt_offset
        )
        assert classical_receipt_offset - receipts_offset <= 7
        without_pq_receipt = (
            source_snapshot_bytes[:receipts_offset]
            + b"\xa1"
            + source_snapshot_bytes[
                receipts_offset + 1 : classical_receipt_offset + len(classical_receipt)
            ]
        )
        without_pq_receipt_dir = os.path.join(
            initial_network.common_dir, "snapshot_without_pq_receipt"
        )
        os.makedirs(without_pq_receipt_dir, exist_ok=True)
        without_pq_receipt_path = os.path.join(without_pq_receipt_dir, snapshot_name)
        with open(without_pq_receipt_path, "wb") as snapshot_file:
            snapshot_file.write(without_pq_receipt)
        with ccf.ledger.Snapshot(without_pq_receipt_path) as snapshot:
            assert set(snapshot.get_receipts()) == {
                ccf.signatures.IdentityType.CLASSICAL
            }
        shutil.copy(
            without_pq_receipt_path,
            os.path.join(
                source_snapshots_dir,
                f"snapshot_{newest_seqno}_{newest_seqno + 4}.committed",
            ),
        )

        # No recovery has occurred: the current service signs these snapshots
        # directly, so the join response carries an empty endorsement chain.
        for snapshots_dir in (committed_snapshots_dir, None):
            node = initial_network.create_node()
            initial_network.join_node(
                node,
                args.package,
                args,
                copy_ledger=False,
                from_snapshot=snapshots_dir is not None,
                snapshots_dir=snapshots_dir,
            )
            initial_network.trust_node(node, args)
            logs = _logs(node)
            assert "using join response endorsements" in logs
            assert ("Snapshot verified - now writing to" in logs) == (
                snapshots_dir is None
            )

        first_recovery, first_args = _recover_and_open(
            initial_network, args, f"{args.label}_identity_1"
        )
        second_recovery, second_args = _recover_and_open(
            first_recovery, first_args, f"{args.label}_identity_2"
        )

        # The ML-DSA identity of the first recovered service, which a ledger
        # truncated before the second one ends in
        first_recovery_pq_identity_file = second_args.previous_pq_service_identity_file
        second_recovery.save_service_identity(second_args)
        target_identity_file = second_args.previous_service_identity_file
        primary, _ = second_recovery.find_primary()
        with primary.client() as client:
            service_create_txid = client.get("/node/network").body.json()[
                "current_service_create_txid"
            ]
        service_create_seqno = int(service_create_txid.split(".")[1])
        second_recovery.stop_all_nodes()
        current_ledger_dir, committed_ledger_dirs = primary.get_ledger()

        valid_attempt = _start_recovery_attempt(
            second_recovery,
            second_args,
            f"{args.label}_in_memory_chain",
            current_ledger_dir,
            committed_ledger_dirs,
            source_snapshots_dir,
            target_identity_file,
            100,
        )
        try:
            valid_primary, _ = valid_attempt.find_primary()
            logs = _logs(valid_primary)
            expected_seqno = infra.node.get_snapshot_seqnos(snapshot_name)[0]
            startup_seqnos = [
                int(seqno)
                for seqno in re.findall(
                    r"Setting startup snapshot seqno to (\d+)", logs
                )
            ]
            assert startup_seqnos == [expected_seqno], startup_seqnos
            assert (
                f"Selected recovery snapshot recovery_snapshot_endorsements_source/"
                f"{snapshot_name} at seqno {expected_seqno}"
            ) in logs
            assert "does not match receipt claim" in logs
            assert "Snapshot has no PQ receipt" in logs
            assert f"{malformed_snapshot_name} cannot be verified" in logs
            for identity_type in ("CLASSICAL", "PQ"):
                assert (
                    f"{identity_type} snapshot receipt signature verification "
                    "failed under the endorsed snapshot service identity"
                ) in logs, identity_type
                assert (
                    f"recovery snapshot {identity_type} endorsement(s) in memory"
                ) in logs, identity_type
            assert "but its file name claims" in logs
            _assert_node_snapshot_unchanged(
                valid_primary, snapshot_name, snapshot_digest
            )

            # Keep only the valid candidate for joins and snapshot downloads.
            join_snapshots_dir = os.path.join(
                valid_attempt.common_dir, "join_snapshot_endorsements"
            )
            os.makedirs(join_snapshots_dir)
            shutil.copy(source_snapshot_path, join_snapshots_dir)
            for path in valid_primary.get_snapshots():
                if os.path.basename(path) != snapshot_name:
                    os.remove(path)

            def join(network, snapshots_dir):
                node = network.create_node()
                network.join_node(
                    node,
                    args.package,
                    args,
                    recovery=True,
                    copy_ledger=False,
                    from_snapshot=snapshots_dir is not None,
                    snapshots_dir=snapshots_dir,
                )
                node.wait_for_node_to_join(timeout=args.ledger_recovery_timeout)
                logs = _logs(node)
                assert "using join response endorsements" in logs
                assert "PQ receipt signature is not verified" not in logs

            join(valid_attempt, join_snapshots_dir)
            join(valid_attempt, None)

            served_snapshot_path = next(
                path
                for path in valid_primary.get_snapshots()
                if os.path.basename(path) == snapshot_name
            )
            retrying_joiner = valid_attempt.create_node()
            valid_attempt.setup_join_node(
                retrying_joiner,
                args.package,
                args,
                recovery=True,
                copy_ledger=False,
                from_snapshot=False,
            )
            try:
                with open(served_snapshot_path, "wb") as snapshot_file:
                    snapshot_file.write(invalid_signature)
                retrying_joiner.complete_join()
                deadline = time.monotonic() + args.ledger_recovery_timeout
                while "Failed to verify startup snapshot" not in _logs(retrying_joiner):
                    assert time.monotonic() < deadline, "Download was not rejected"
                    time.sleep(0.1)
                assert not retrying_joiner.get_snapshots()
            finally:
                shutil.copy(source_snapshot_path, served_snapshot_path)
            retrying_joiner.wait_for_node_to_join(timeout=args.ledger_recovery_timeout)
            assert "using join response endorsements" in _logs(retrying_joiner)
            _assert_node_snapshot_unchanged(
                retrying_joiner, snapshot_name, snapshot_digest
            )

            # An elected public-only joiner must supply the chain too.
            valid_primary.suspend()
            try:
                valid_attempt.wait_for_new_primary(valid_primary)
                join(valid_attempt, join_snapshots_dir)
            finally:
                valid_primary.resume()

            corrupt_snapshots_dir = os.path.join(
                valid_attempt.common_dir, "join_snapshot_invalid_signature"
            )
            os.makedirs(corrupt_snapshots_dir)
            with open(os.path.join(corrupt_snapshots_dir, snapshot_name), "wb") as f:
                f.write(invalid_signature)
            invalid_joiner = valid_attempt.create_node()
            valid_attempt.setup_join_node(
                invalid_joiner,
                args.package,
                args,
                recovery=True,
                copy_ledger=False,
                from_snapshot=True,
                snapshots_dir=corrupt_snapshots_dir,
            )
            invalid_joiner.complete_join()
            assert invalid_joiner.remote.check_done(
                timeout=args.ledger_recovery_timeout
            )
            logs = _logs(invalid_joiner)
            assert "Failed to verify startup snapshot" in logs
            assert "Node has now joined the network" not in logs

            # The join response tells the joiner that its snapshot was written
            # by a service with a PQ identity
            snapshot_seqno = infra.node.get_snapshot_seqnos(snapshot_name)[0]
            for name, contents, error in (
                (
                    "invalid_pq_signature",
                    invalid_pq_signature,
                    "PQ snapshot receipt signature verification failed",
                ),
                (
                    "without_pq_receipt",
                    without_pq_receipt,
                    f"Snapshot at {snapshot_seqno} has no PQ receipt",
                ),
            ):
                rejected_snapshots_dir = os.path.join(
                    valid_attempt.common_dir, f"join_snapshot_{name}"
                )
                os.makedirs(rejected_snapshots_dir)
                with open(
                    os.path.join(rejected_snapshots_dir, snapshot_name), "wb"
                ) as f:
                    f.write(contents)
                rejected_joiner = valid_attempt.create_node()
                valid_attempt.setup_join_node(
                    rejected_joiner,
                    args.package,
                    args,
                    recovery=True,
                    copy_ledger=False,
                    from_snapshot=True,
                    snapshots_dir=rejected_snapshots_dir,
                )
                rejected_joiner.complete_join()
                assert rejected_joiner.remote.check_done(
                    timeout=args.ledger_recovery_timeout
                ), name
                logs = _logs(rejected_joiner)
                assert f"Failed to verify startup snapshot: {error}" in logs, name
                assert "Node has now joined the network" not in logs, name
        finally:
            _stop_incomplete_recovery(valid_attempt)

        ledger_only_attempt = _start_recovery_attempt(
            second_recovery,
            second_args,
            f"{args.label}_ledger_only_chain",
            current_ledger_dir,
            committed_ledger_dirs,
            None,
            target_identity_file,
            102,
        )
        try:
            ledger_only_primary, _ = ledger_only_attempt.find_primary()
            assert "Setting startup snapshot seqno" not in _logs(ledger_only_primary)
            join(ledger_only_attempt, join_snapshots_dir)
        finally:
            _stop_incomplete_recovery(ledger_only_attempt)

        incomplete_ledger_dir = os.path.join(
            second_recovery.common_dir, "recovery_snapshot_incomplete_ledger"
        )
        shutil.rmtree(incomplete_ledger_dir, ignore_errors=True)
        os.makedirs(incomplete_ledger_dir)
        incomplete_committed_ledger_dir = os.path.join(
            second_recovery.common_dir,
            "recovery_snapshot_incomplete_committed_ledger",
        )
        _copy_ledger_prefix(
            [current_ledger_dir, *committed_ledger_dirs],
            incomplete_committed_ledger_dir,
            service_create_seqno,
        )
        fallback_attempt = _start_recovery_attempt(
            second_recovery,
            second_args,
            f"{args.label}_incomplete_suffix",
            incomplete_ledger_dir,
            [incomplete_committed_ledger_dir],
            source_snapshots_dir,
            target_identity_file,
            101,
            previous_pq_service_identity_file=first_recovery_pq_identity_file,
        )
        try:
            fallback_primary, _ = fallback_attempt.find_primary()
            logs = _logs(fallback_primary)
            assert "No usable local snapshot found" in logs
            assert "Setting startup snapshot seqno" not in logs
            assert "Selected recovery snapshot" not in logs
            _assert_node_snapshot_unchanged(
                fallback_primary, snapshot_name, snapshot_digest
            )
        finally:
            _stop_incomplete_recovery(fallback_attempt)

        # The newest snapshot has a PQ receipt, which cannot be verified
        # without the previous ML-DSA certificate. Recovery stops rather than
        # falling back to the older snapshot, which has no PQ receipt.
        missing_pq_snapshots_dir = os.path.join(
            second_recovery.common_dir, "recovery_snapshot_missing_pq_certificate"
        )
        shutil.rmtree(missing_pq_snapshots_dir, ignore_errors=True)
        os.makedirs(missing_pq_snapshots_dir)
        shutil.copy(
            os.path.join(committed_snapshots_dir, malformed_snapshot_name),
            missing_pq_snapshots_dir,
        )
        shutil.copy(without_pq_receipt_path, missing_pq_snapshots_dir)
        logs = _recovery_stop_logs(
            second_recovery,
            second_args,
            f"{args.label}_missing_pq_certificate",
            current_ledger_dir,
            committed_ledger_dirs,
            missing_pq_snapshots_dir,
            target_identity_file,
            None,
            103,
        )
        seqno, _ = infra.node.get_snapshot_seqnos(malformed_snapshot_name)
        assert (
            f"The recovery snapshot at {seqno} has a PQ receipt, which "
            "cannot be verified"
        ) in logs
        assert "Selected recovery snapshot" not in logs
        assert "Setting startup snapshot seqno" not in logs

        # The previous ML-DSA certificate must be that of the recovered
        # service, even when no snapshot is verified with it
        logs = _recovery_stop_logs(
            second_recovery,
            second_args,
            f"{args.label}_other_pq_certificate",
            current_ledger_dir,
            committed_ledger_dirs,
            None,
            target_identity_file,
            first_args.previous_pq_service_identity_file,
            104,
        )
        assert (
            "The recovered service does not have the ML-DSA identity of "
            "command.recover.previous_pq_service_identity_file"
        ) in logs

        LOG.success(
            "In-memory recovery snapshot endorsement validation and "
            "incomplete-suffix fallback succeeded"
        )


if __name__ == "__main__":

    def add(parser):
        parser.description = (
            "Verify in-memory recovery snapshot endorsement chains across multiple "
            "disaster recoveries."
        )

    cr = ConcurrentRunner(add)
    cr.add(
        "recovery_snapshot_endorsements",
        run_recovery_snapshot_endorsements,
        package="samples/apps/logging/logging",
        nodes=infra.e2e_args.min_nodes(cr.args, f=0),
        ledger_chunk_bytes="50KB",
        snapshot_tx_interval=10,
        sig_tx_interval=1,
    )
    cr.run()
