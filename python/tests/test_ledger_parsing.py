# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

"""Regression tests for ledger and snapshot public domain parsing."""

import base64
import datetime
import glob
import json
import os
import re
import runpy
import struct
from hashlib import sha256
from unittest.mock import patch

import cbor2
import ccf.cose
import ccf.ledger
import ccf.ledger_viz
import ccf.merkletree
import ccf.read_ledger
import ccf.signatures
import ccf.split_ledger
import pytest
from ccf.signatures import WELL_KNOWN_SINGLETON_TABLE_KEY, IdentityType
from ccf.tx_id import TxID
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, utils
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

TABLE = "public:test"
TESTDATA_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "tests", "testdata")
# Snapshots written by releases before 7.0 carry JSON receipts, which
# ccf.ledger.Snapshot rejects
LEGACY_RECEIPT_SNAPSHOT_SERVICES = {"eol_service", "expired_service", "sgx_service"}
# Written by a node of a service with an ML-DSA identity, during
# recovery_snapshot_endorsements_test
NODE_SNAPSHOT_WITH_RECEIPTS_MAP = os.path.join(
    os.path.dirname(__file__),
    "testdata",
    "snapshot_receipts_map",
    "snapshot_10_11.committed",
)


def length_prefixed(data: bytes) -> bytes:
    return struct.pack("<Q", len(data)) + data


def public_domain_prefix(entry_type: ccf.ledger.EntryType, version: int = 1) -> bytes:
    # entry type, version, max conflict version
    return bytes([entry_type.value]) + struct.pack("<qq", version, 0)


def table_write_set(
    table: str, writes: dict[bytes, bytes], removals: list[bytes]
) -> bytes:
    body = struct.pack("<qQQ", 0, 0, len(writes))  # read version, reads, writes
    for key, value in writes.items():
        body += length_prefixed(key) + length_prefixed(value)
    body += struct.pack("<Q", len(removals))
    for key in removals:
        body += length_prefixed(key)
    return length_prefixed(table.encode()) + body


def write_set_domain(
    writes: dict[bytes, bytes],
    removals: list[bytes],
    table: str = TABLE,
    version: int = 1,
) -> bytes:
    return public_domain_prefix(
        ccf.ledger.EntryType.WRITE_SET, version
    ) + table_write_set(table, writes, removals)


def padded(data: bytes) -> bytes:
    return data + b"\x00" * (-len(data) % 8)


def snapshot_prefix() -> bytes:
    return (
        public_domain_prefix(ccf.ledger.EntryType.SNAPSHOT)
        + length_prefixed(b"\x00" * ccf.ledger.SHA256_DIGEST_SIZE)
        + length_prefixed(b"")  # view history
    )


def snapshot_domain(entries: dict[bytes, tuple[int, bytes]]) -> bytes:
    body = b""
    for key, (version, value) in entries.items():
        body += padded(length_prefixed(key))
        body += padded(length_prefixed(struct.pack("<q", version) + value))
    return (
        snapshot_prefix()
        + length_prefixed(TABLE.encode())
        + struct.pack("<qQ", 1, len(body))  # map version, map size
        + body
    )


def tables(domain: bytes) -> dict:
    return ccf.ledger.PublicDomain(domain).get_tables()


class TestTruncatedDomain:
    def test_complete_write_set_parses(self):
        domain = write_set_domain({b"k1": b"v1"}, [b"k2"])
        assert tables(domain) == {TABLE: {b"k1": b"v1", b"k2": None}}

    @pytest.mark.parametrize("missing", [1, 2, 3])
    def test_truncated_removal_key_rejected(self, missing: int):
        domain = write_set_domain({}, [b"key"])[:-missing]
        with pytest.raises(ValueError, match="Insufficient public domain data"):
            ccf.ledger.PublicDomain(domain)

    @pytest.mark.parametrize("missing", [1, 5])
    def test_truncated_write_value_rejected(self, missing: int):
        domain = write_set_domain({b"key": b"value"}, [])[:-missing]
        with pytest.raises(ValueError, match="Insufficient public domain data"):
            ccf.ledger.PublicDomain(domain)

    def test_oversized_declared_length_rejected(self):
        # One removal whose declared key length far exceeds the remaining bytes
        domain = write_set_domain({}, [])[:-8] + struct.pack("<QQ", 1, 2**40) + b"k"
        with pytest.raises(ValueError, match="Insufficient public domain data"):
            ccf.ledger.PublicDomain(domain)

    def test_truncated_snapshot_padding_rejected(self):
        domain = snapshot_domain({b"key": (1, b"v")})
        # Drop the trailing padding of the last value
        with pytest.raises(ValueError, match="Insufficient public domain data"):
            ccf.ledger.PublicDomain(domain[:-1])

    def test_truncated_table_name_rejected(self):
        domain = public_domain_prefix(ccf.ledger.EntryType.WRITE_SET)
        domain += struct.pack("<Q", 20) + b"public:short"
        with pytest.raises(ValueError, match="Insufficient public domain data"):
            ccf.ledger.PublicDomain(domain)


class TestSnapshotTombstone:
    def test_values_parse(self):
        domain = snapshot_domain({b"a": (1, b"x"), b"bb": (2**40, b"yyyyyyyyy")})
        assert tables(domain) == {TABLE: {b"a": b"x", b"bb": b"yyyyyyyyy"}}

    @pytest.mark.parametrize(
        ("version", "payload"),
        [(-1, b""), (-(2**40), b""), (-(2**63), b""), (-1, b"stale")],
    )
    def test_negative_version_not_retained(self, version: int, payload: bytes):
        # The node drops the entry without inspecting its payload
        domain = snapshot_domain({b"gone": (version, payload), b"kept": (3, b"v")})
        assert tables(domain) == {TABLE: {b"kept": b"v"}}

    def test_zero_version_is_a_value(self):
        assert tables(snapshot_domain({b"k": (0, b"")})) == {TABLE: {b"k": b""}}


# Serialised KV snapshots from the "Old snapshots" test case in
# src/kv/test/kv_snapshot.cpp. "Tombstone deletions" records the deletion of
# "baz" as an entry with version -2; "True deletions" omits the key.
LEGACY_KV_SNAPSHOTS = {
    "tombstone_deletions": (
        "AQDYAAAAAADQAAAAAAAAAAECAAAAAAAAAAAAAAAAAAAADgAAAAAAAABwdWJsaWM6bnVtX21h"
        "cAIAAAAAAAAAKAAAAAAAAAACAAAAAAAAADQyAAAAAAAACwAAAAAAAAACAAAAAAAAADEyMwAA"
        "AAAAEQAAAAAAAABwdWJsaWM6c3RyaW5nX21hcAIAAAAAAAAASAAAAAAAAAAFAAAAAAAAACJi"
        "YXoiAAAACAAAAAAAAAD+/////////"
        "wUAAAAAAAAAImZvbyIAAAANAAAAAAAAAAEAAAAAAAAAImJhciIAAAA="
    ),
    "true_deletions": (
        "AQC4AAAAAACwAAAAAAAAAAECAAAAAAAAAAAAAAAAAAAADgAAAAAAAABwdWJsaWM6bnVtX21h"
        "cAIAAAAAAAAAKAAAAAAAAAACAAAAAAAAADQyAAAAAAAACwAAAAAAAAACAAAAAAAAADEyMwAA"
        "AAAAEQAAAAAAAABwdWJsaWM6c3RyaW5nX21hcAIAAAAAAAAAKAAAAAAAAAAFAAAAAAAAACJm"
        "b28iAAAADQAAAAAAAAABAAAAAAAAACJiYXIiAAAA"
    ),
}


def legacy_kv_snapshot_maps(raw_b64: str) -> bytes:
    # These were serialised without an encryptor or history, so hold no GCM
    # header, hash at snapshot, or view history. Keep only the serialised
    # maps, which follow the entry type, version and max conflict version.
    raw = base64.b64decode(raw_b64)
    header = ccf.ledger.TransactionHeader(
        raw[: ccf.ledger.TransactionHeader.get_size()]
    )
    assert len(raw) == ccf.ledger.TransactionHeader.get_size() + header.size
    (public_domain_size,) = struct.unpack_from("<Q", raw, 8)
    public_domain = raw[16 : 16 + public_domain_size]
    assert len(public_domain) == public_domain_size
    assert ccf.ledger.EntryType(public_domain[0]) == ccf.ledger.EntryType.SNAPSHOT
    return public_domain[1 + 8 + 8 :]


@pytest.mark.parametrize("name", sorted(LEGACY_KV_SNAPSHOTS))
def test_legacy_kv_snapshot_matches_node(name: str):
    maps = legacy_kv_snapshot_maps(LEGACY_KV_SNAPSHOTS[name])
    assert (struct.pack("<q", -2) in maps) == (name == "tombstone_deletions")
    # Same outcome as the C++ test: "foo" is present, "baz" is not
    assert tables(snapshot_prefix() + maps) == {
        "public:num_map": {b"42": b"123"},
        "public:string_map": {b'"foo"': b'"bar"'},
    }


class TestPeek:
    def test_peek_restores_cursor(self):
        buffer = ccf.ledger.SimpleBuffer("test", b"0123456789", at_loc=3)
        assert ccf.ledger._peek(buffer, 2, pos=7) == b"78"
        assert buffer.tell() == 3
        assert ccf.ledger._peek(buffer, 2) == b"34"
        assert buffer.tell() == 3

    @pytest.mark.parametrize(("pos", "size"), [(7, 4), (10, 1), (None, 8)])
    def test_failed_peek_restores_cursor(self, pos: int | None, size: int):
        buffer = ccf.ledger.SimpleBuffer("test", b"0123456789", at_loc=3)
        with pytest.raises(ValueError, match="Failed to read precise number"):
            ccf.ledger._peek(buffer, size, pos=pos)
        assert buffer.tell() == 3

    def test_peek_all_restores_cursor(self):
        buffer = ccf.ledger.SimpleBuffer("test", b"0123456789", at_loc=3)
        assert ccf.ledger._peek_all(buffer, pos=8) == b"89"
        assert buffer.tell() == 3
        assert ccf.ledger._peek_all(buffer) == b"3456789"
        assert buffer.tell() == 3


def ledger_from_domains(directory: str, domains: list[bytes]) -> ccf.ledger.Ledger:
    """Write a real ledger chunk containing the supplied public domains."""
    entries = [
        entry(seqno, {}, domain=domain) for seqno, domain in enumerate(domains, start=1)
    ]
    path = write_chunk(directory, "ledger_1", entries)
    return ccf.ledger.Ledger([path], committed_only=False)


class TestLatestPublicState:
    def test_first_write_with_deletion(self, tmp_path):
        ledger = ledger_from_domains(
            str(tmp_path), [write_set_domain({b"a": b"1"}, [b"b"])]
        )
        assert ledger.get_latest_public_state() == ({TABLE: {b"a": b"1"}}, 1)

    def test_deletion_only_first_write(self, tmp_path):
        ledger = ledger_from_domains(str(tmp_path), [write_set_domain({}, [b"b"])])
        assert ledger.get_latest_public_state() == ({TABLE: {}}, 1)

    def test_write_then_delete(self, tmp_path):
        ledger = ledger_from_domains(
            str(tmp_path),
            [
                write_set_domain({b"a": b"1", b"b": b"2"}, []),
                write_set_domain({b"c": b"3"}, [b"a"], version=2),
            ],
        )
        assert ledger.get_latest_public_state() == (
            {TABLE: {b"b": b"2", b"c": b"3"}},
            2,
        )

    def test_delete_then_rewrite(self, tmp_path):
        ledger = ledger_from_domains(
            str(tmp_path),
            [
                write_set_domain({b"a": b"1"}, []),
                write_set_domain({}, [b"a"], version=2),
                write_set_domain({b"a": b"2"}, [], version=3),
            ],
        )
        assert ledger.get_latest_public_state() == ({TABLE: {b"a": b"2"}}, 3)

    def test_transaction_tables_not_mutated(self):
        transactions = [
            transaction(entry(1, {}, domain=write_set_domain({b"a": b"1"}, []))),
            transaction(
                entry(2, {}, domain=write_set_domain({b"b": b"2"}, [b"a"], version=2))
            ),
        ]
        ledger = ccf.ledger.Ledger([])
        with patch.object(
            ccf.ledger.Ledger, "__iter__", return_value=iter([transactions])
        ):
            state, _ = ledger.get_latest_public_state()
        assert state == {TABLE: {b"b": b"2"}}
        assert transactions[0].get_public_domain().get_tables() == {TABLE: {b"a": b"1"}}


def gcm_header(seqno: int, view: int = 2) -> bytes:
    return b"\x00" * ccf.ledger.GCM_SIZE_TAG + struct.pack("<QI", seqno, view)


def entry(
    seqno: int,
    writes: dict[bytes, bytes],
    private: bytes = b"",
    declared_size: int | None = None,
    declared_domain_size: int | None = None,
    version: int = ccf.ledger.ENTRY_FORMAT_V1,
    domain: bytes | None = None,
) -> bytes:
    if domain is None:
        domain = write_set_domain(writes, [], version=seqno)
    if declared_domain_size is None:
        declared_domain_size = len(domain)
    body = (
        gcm_header(seqno) + struct.pack("<Q", declared_domain_size) + domain + private
    )
    if declared_size is None:
        declared_size = len(body)
    return bytes([version, 0]) + declared_size.to_bytes(6, "little") + body


def transaction(data: bytes) -> ccf.ledger.Transaction:
    return ccf.ledger.Transaction(ccf.ledger.SimpleBuffer("test", data))


def header(
    size: int, version: int = ccf.ledger.ENTRY_FORMAT_V1, flags: int = 0
) -> ccf.ledger.TransactionHeader:
    return ccf.ledger.TransactionHeader(
        bytes([version, flags]) + size.to_bytes(6, "little")
    )


class TestEntryFraming:
    def test_well_formed_entry(self):
        tx = transaction(entry(1, {b"a": b"1"}, private=b"\x01" * 5))
        assert tx.get_public_domain().get_tables() == {TABLE: {b"a": b"1"}}
        assert tx.get_private_domain_size() == 5

    @pytest.mark.parametrize("size", [0, 1, ccf.ledger.MIN_ENTRY_SIZE - 1])
    def test_entry_smaller_than_fixed_fields_rejected(self, size: int):
        # Data for a full entry is present, only the declared size is too small
        data = entry(1, {b"a": b"1"}, declared_size=size)
        with pytest.raises(ValueError, match="smaller than the minimum entry size"):
            transaction(data)

    @pytest.mark.parametrize("short_by", [1, 8])
    def test_public_domain_exceeding_entry_rejected(self, short_by: int):
        domain_size = len(write_set_domain({b"a": b"1"}, []))
        data = entry(
            1,
            {b"a": b"1"},
            declared_size=ccf.ledger.MIN_ENTRY_SIZE + domain_size - short_by,
        )
        # Bytes from a following entry must not be read as the public domain
        data += entry(2, {b"b": b"2"})
        with pytest.raises(ValueError, match="exceeds remaining entry size"):
            transaction(data)

    @pytest.mark.parametrize("missing", [1, 8, 40])
    def test_entry_beyond_end_of_data_rejected(self, missing: int):
        data = entry(1, {b"a": b"1"}, private=b"\x01" * 40)
        with pytest.raises(ValueError, match="bytes are available"):
            transaction(data[:-missing])


class TestTransactionHeaderValidation:
    validate = staticmethod(ccf.ledger.LedgerValidator.validate_transaction_header)

    def test_valid_header(self):
        self.validate(header(ccf.ledger.MIN_ENTRY_SIZE))

    @pytest.mark.parametrize("version", [0, 2, 3, 4, 5, 255])
    def test_only_format_version_1_accepted(self, version: int):
        # The node only deserialises entry_format_v1 (src/kv/serialised_entry_format.h)
        with pytest.raises(ValueError, match="Invalid transaction version"):
            self.validate(header(ccf.ledger.MIN_ENTRY_SIZE, version=version))

    @pytest.mark.parametrize("size", [0, 1, ccf.ledger.MIN_ENTRY_SIZE - 1])
    def test_size_below_fixed_fields_rejected(self, size: int):
        with pytest.raises(ValueError, match="smaller than the minimum entry size"):
            self.validate(header(size))

    def test_unknown_flags_rejected(self):
        with pytest.raises(ValueError, match="Invalid transaction flags"):
            self.validate(header(ccf.ledger.MIN_ENTRY_SIZE, flags=0x80))


NODES_TABLE = ccf.ledger.NODES_TABLE_NAME
ENDORSED_CERTIFICATES_TABLE = ccf.ledger.ENDORSED_NODE_CERTIFICATES_TABLE_NAME


def node_info(status: str) -> bytes:
    return json.dumps({"status": status}).encode()


def governance_transaction(seqno: int, *write_sets: bytes) -> ccf.ledger.Transaction:
    domain = public_domain_prefix(ccf.ledger.EntryType.WRITE_SET, seqno) + b"".join(
        write_sets
    )
    return transaction(entry(seqno, {}, domain=domain))


def node_removal(seqno: int, node_id: bytes) -> ccf.ledger.Transaction:
    # InternalTablesAccess::remove_nodes (src/node/internal_tables_access.h)
    # removes the node's endorsed certificate alongside its node info
    return governance_transaction(
        seqno,
        table_write_set(NODES_TABLE, {}, [node_id]),
        table_write_set(ENDORSED_CERTIFICATES_TABLE, {}, [node_id]),
    )


class TestNodeRemoval:
    """
    Full verification must accept every node removal the service writes.
    """

    @staticmethod
    def full_validator() -> ccf.ledger.LedgerValidator:
        return ccf.ledger.LedgerValidator(
            verification_level=ccf.ledger.VerificationLevel.FULL
        )

    def test_trusted_node_removal(self):
        validator = self.full_validator()
        validator.add_transaction(
            governance_transaction(
                1,
                table_write_set(NODES_TABLE, {b"n1": node_info("Trusted")}, []),
                table_write_set(ENDORSED_CERTIFICATES_TABLE, {b"n1": b"cert"}, []),
            )
        )
        assert validator.node_certificates == {"n1": b"cert"}
        validator.add_transaction(node_removal(2, b"n1"))
        assert validator.node_certificates == {}
        assert "n1" not in validator.node_activity_status

    def test_pending_node_removal(self):
        # Pending nodes are removed when they expire (pending_node_timeout) and
        # by disaster recovery, but never had an endorsed certificate written.
        # The KV serialises the removal of the absent key regardless.
        validator = self.full_validator()
        validator.add_transaction(
            governance_transaction(
                1, table_write_set(NODES_TABLE, {b"n1": node_info("Pending")}, [])
            )
        )
        validator.add_transaction(node_removal(2, b"n1"))
        assert validator.node_certificates == {}
        assert "n1" not in validator.node_activity_status


def test_merkle_level_accepts_empty_first_embedded_tree():
    # MERKLE trusts the first signature's embedded tree, even an empty one
    key = ccf.signatures.WELL_KNOWN_SINGLETON_TABLE_KEY
    validator = ccf.ledger.LedgerValidator(
        verification_level=ccf.ledger.VerificationLevel.MERKLE
    )
    validator.add_transaction(
        governance_transaction(
            1,
            table_write_set(ccf.signatures.SIGNATURE_TX_TABLE_NAME, {key: b"{}"}, []),
            table_write_set(
                ccf.ledger.TREE_TABLE_NAME, {key: struct.pack(">QQ", 0, 0)}, []
            ),
        )
    )
    assert validator.first_signature_seen
    assert validator.merkle.get_leaf_count() == 1


@pytest.mark.parametrize("removed", [False, True])
def test_service_info_requires_a_non_null_value(removed: bool):
    key = ccf.signatures.WELL_KNOWN_SINGLETON_TABLE_KEY
    tx = governance_transaction(
        1,
        table_write_set(
            ccf.ledger.SERVICE_INFO_TABLE_NAME, {}, [key] if removed else []
        ),
    )
    validator = ccf.ledger.LedgerValidator()
    with pytest.raises(TypeError, match="non-null singleton"):
        validator.add_transaction(tx)


def test_merkle_tree_requires_a_non_null_value():
    tx = governance_transaction(
        1,
        table_write_set(
            ccf.ledger.TREE_TABLE_NAME,
            {},
            [ccf.signatures.WELL_KNOWN_SINGLETON_TABLE_KEY],
        ),
        table_write_set(ccf.signatures.SIGNATURE_TX_TABLE_NAME, {}, []),
    )
    validator = ccf.ledger.LedgerValidator(
        verification_level=ccf.ledger.VerificationLevel.MERKLE
    )
    with pytest.raises(TypeError, match="non-null value"):
        validator.add_transaction(tx)


def test_visualiser_service_info():
    assert ccf.ledger_viz.try_get_service_info({}) is None
    key = ccf.signatures.WELL_KNOWN_SINGLETON_TABLE_KEY
    assert ccf.ledger_viz.try_get_service_info(
        {ccf.ledger.SERVICE_INFO_TABLE_NAME: {key: b'{"status": "Open"}'}}
    ) == {"status": "Open"}
    with pytest.raises(TypeError, match="non-null singleton"):
        ccf.ledger_viz.try_get_service_info(
            {ccf.ledger.SERVICE_INFO_TABLE_NAME: {key: None}}
        )


@pytest.mark.parametrize(
    ("value", "expected"), [(b'{"v": 1}', '"v": 1'), (b"\xff", "b'\\xff'")]
)
def test_dump_entry_formats_values_and_preserves_binary_fallback(
    capsys, value: bytes, expected: str
):
    tx = governance_transaction(1, table_write_set(TABLE, {b"kept": value}, [b"gone"]))
    rules: ccf.read_ledger.CompiledTablesFormatRules = [
        (
            re.compile(".*"),
            {"key": ccf.read_ledger.fmt_str, "value": ccf.read_ledger.fmt_json},
        )
    ]
    ccf.read_ledger.dump_entry(tx, None, rules)
    output = capsys.readouterr().out
    assert expected in output
    assert "Removed gone" in output


def test_tutorial_handles_node_deletions(tmp_path, capsys):
    ledger_from_domains(
        str(tmp_path),
        [
            write_set_domain(
                {b"n1": node_info("Trusted")}, [], table=NODES_TABLE, version=1
            ),
            write_set_domain(
                {b"n2": node_info("Trusted")}, [], table=NODES_TABLE, version=2
            ),
            write_set_domain({}, [b"n1"], table=NODES_TABLE, version=3),
        ],
    )
    tutorial = os.path.join(os.path.dirname(__file__), "..", "ledger_tutorial.py")
    with patch("sys.argv", [tutorial, str(tmp_path)]):
        runpy.run_path(tutorial, run_name="__main__")
    assert "n1 : <removed>" in capsys.readouterr().out


def write_chunk(directory: str, name: str, entries: list[bytes], cut: int = 0) -> str:
    # An uncommitted chunk: zero positions-table offset, no positions table
    data = (0).to_bytes(ccf.ledger.LEDGER_HEADER_SIZE, "little") + b"".join(entries)
    if cut:
        data = data[:-cut]
    path = os.path.join(directory, name)
    with open(path, "wb") as f:
        f.write(data)
    return path


class TestSplitLedger:
    @pytest.mark.parametrize("entries", [[], [entry(1, {b"a": b"1"})]])
    def test_missing_target_cleans_up(self, tmp_path, entries: list[bytes]):
        path = write_chunk(str(tmp_path), "ledger_1", entries)
        output = tmp_path / "output"
        with pytest.raises(ValueError, match="Could not find seqno 2"):
            ccf.split_ledger.run([path, "2", "--output-dir", str(output)])
        assert list(output.iterdir()) == []

    def test_non_signature_target_cleans_up(self, tmp_path):
        signature_domain = write_set_domain(
            {b"signature": b"value"},
            [],
            table=ccf.signatures.SIGNATURE_TX_TABLE_NAME,
            version=2,
        )
        path = write_chunk(
            str(tmp_path),
            "ledger_1",
            [entry(1, {}), entry(2, {}, domain=signature_domain)],
        )
        output = tmp_path / "output"
        with pytest.raises(ValueError, match="Next signature is at seqno 2"):
            ccf.split_ledger.run([path, "1", "--output-dir", str(output)])
        assert list(output.iterdir()) == []

    @pytest.mark.parametrize("target", [1, 2])
    def test_split_preserves_entries(self, tmp_path, target: int):
        entries = [entry(1, {b"a": b"1"}), entry(2, {b"b": b"2"})]
        path = write_chunk(str(tmp_path), "ledger_1", entries)
        output = tmp_path / "output"
        did_split = ccf.split_ledger.run(
            [path, str(target), "--output-dir", str(output), "--allow-non-signature"]
        )
        assert did_split == (target == 1)
        chunks = [
            chunk for chunk in ccf.ledger.Ledger([str(output)], committed_only=False)
        ]
        assert len(chunks) == (2 if did_split else 1)
        assert [tx.get_raw_tx() for chunk in chunks for tx in chunk] == entries
        assert not (output / ccf.split_ledger.TEMPORARY_LEDGER_FILE_NAME).exists()


def test_chunk_index_and_slice(tmp_path):
    entries = [entry(1, {b"a": b"1"}), entry(2, {b"b": b"2"})]
    path = write_chunk(str(tmp_path), "ledger_1", entries)
    chunk = ccf.ledger.LedgerChunk(path)
    assert chunk[0].get_raw_tx() == entries[0]
    assert chunk[-1].get_raw_tx() == entries[-1]
    assert [tx.get_raw_tx() for tx in chunk[:]] == entries
    assert [tx.get_raw_tx() for tx in chunk[::-1]] == entries[::-1]


def test_ledger_iterators(tmp_path):
    ledger = ledger_from_domains(str(tmp_path), [write_set_domain({b"a": b"1"}, [])])
    chunks = iter(ledger)
    assert iter(chunks) is chunks
    chunk = next(chunks)
    assert ledger[0].filename() == chunk.filename()
    assert [c.filename() for c in ledger[:]] == [chunk.filename()]
    transactions = iter(chunk)
    assert iter(transactions) is transactions
    assert [tx.get_public_domain().get_seqno() for tx in transactions] == [1]
    assert [tx.get_public_domain().get_seqno() for tx in ledger.transactions()] == [1]


class TestTornChunkTail:
    """
    An uncommitted chunk whose last entry was only partially written.

    The node drops such an entry when it opens the chunk (LedgerFile in
    src/host/ledger.h) and the public state must not include it.
    """

    first = entry(1, {b"a": b"1"}, private=b"\x01" * 16)
    second = entry(2, {b"b": b"2"}, private=b"\x02" * 32)

    def test_complete_chunk(self, tmp_path):
        write_chunk(tmp_path, "ledger_1", [self.first, self.second])
        ledger = ccf.ledger.Ledger([str(tmp_path)], committed_only=False)
        assert ledger.get_latest_public_state() == (
            {TABLE: {b"a": b"1", b"b": b"2"}},
            2,
        )

    @pytest.mark.parametrize("cut", [1, 16, 32])
    def test_torn_private_domain_rejected(self, tmp_path, cut: int):
        path = write_chunk(tmp_path, "ledger_1", [self.first, self.second], cut=cut)
        chunk = ccf.ledger.LedgerChunk(path)
        assert chunk[0].get_public_domain().get_tables() == {TABLE: {b"a": b"1"}}
        with pytest.raises(ValueError, match="bytes are available"):
            chunk[1]

    @pytest.mark.parametrize("cut", [1, 32, 33, 60, len(second) - 8])
    def test_torn_entry_excluded_from_public_state(self, tmp_path, cut: int):
        write_chunk(tmp_path, "ledger_1", [self.first, self.second], cut=cut)
        ledger = ccf.ledger.Ledger([str(tmp_path)], committed_only=False)
        assert ledger.get_latest_public_state() == ({TABLE: {b"a": b"1"}}, 1)


def fixture_services() -> list[str]:
    if not os.path.isdir(TESTDATA_DIR):
        return []
    return sorted(
        service
        for service in os.listdir(TESTDATA_DIR)
        if os.path.isdir(os.path.join(TESTDATA_DIR, service, "ledger"))
    )


@pytest.mark.parametrize(
    "level", [ccf.ledger.VerificationLevel.FULL, ccf.ledger.VerificationLevel.MERKLE]
)
def test_failed_signature_does_not_flush_tree(level: ccf.ledger.VerificationLevel):
    validator = ccf.ledger.LedgerValidator(verification_level=level)
    ledger_dir = os.path.join(TESTDATA_DIR, "cose_upgraded_service", "ledger")
    ledger = ccf.ledger.Ledger([ledger_dir], committed_only=False)
    corrupted = False
    for chunk in ledger:
        for tx in chunk:
            if corrupted and ccf.signatures.is_signature_transaction(
                tx.get_public_domain().get_tables()
            ):
                leaves = validator.merkle.leaves
                count = validator.merkle.get_leaf_count()
                with pytest.raises(ccf.signatures.InvalidRootException):
                    validator.add_transaction(tx)
                assert validator.merkle.leaves == leaves
                assert validator.merkle.get_leaf_count() == count
                return
            validator.add_transaction(tx)
            if validator.last_verified_seqno == tx.get_txid().seqno:
                # Insert an extra leaf so the next signature cannot match.
                validator.merkle.add_leaf(bytes(32), do_hash=False)
                corrupted = True
    pytest.fail("Fixture must contain at least two signature transactions")


@pytest.mark.parametrize("service", fixture_services())
@pytest.mark.parametrize(
    "level", [ccf.ledger.VerificationLevel.FULL, ccf.ledger.VerificationLevel.MERKLE]
)
def test_fixture_service_parses(service: str, level: ccf.ledger.VerificationLevel):
    ledger_dir = os.path.join(TESTDATA_DIR, service, "ledger")
    validator = ccf.ledger.LedgerValidator(verification_level=level)
    reference = ccf.merkletree.MerkleTree()
    reference.add_leaf(bytes(ccf.ledger.SHA256_DIGEST_SIZE), do_hash=False)
    transactions = 0
    for chunk in ccf.ledger.Ledger(
        [ledger_dir],
        committed_only=False,
        verification_level=level,
    ):
        for transaction in chunk:
            validator.add_transaction(transaction)
            reference.add_leaf(transaction.get_tx_digest(), do_hash=False)
            transaction.get_public_domain().get_tables()
            transactions += 1
    assert transactions > 0
    assert validator.signature_count > 0
    assert validator.last_verified_seqno > 0
    assert validator.merkle.get_merkle_root() == reference.get_merkle_root()
    assert validator.merkle.get_leaf_count() == reference.get_leaf_count()
    assert len(validator.merkle.leaves) < validator.merkle.get_leaf_count()

    state, seqno = ccf.ledger.Ledger(
        [ledger_dir], committed_only=False
    ).get_latest_public_state()
    assert seqno == transactions
    assert all(
        value is not None for table in state.values() for value in table.values()
    )

    for path in glob.glob(os.path.join(TESTDATA_DIR, service, "snapshots", "*")):
        if service in LEGACY_RECEIPT_SNAPSHOT_SERVICES:
            with pytest.raises(
                ccf.ledger.InvalidSnapshotException,
                match="Snapshot receipt is not a COSE_Sign1 receipt",
            ):
                ccf.ledger.Snapshot(path)
            continue
        with ccf.ledger.Snapshot(path) as snapshot:
            assert len(snapshot.get_public_domain().get_tables()) > 0


def write_complete_chunk(directory: str, name: str, entries: list[bytes]) -> str:
    """Write a chunk with an offsets table, as the node does on completion."""
    body = b"".join(entries)
    positions = []
    position = ccf.ledger.LEDGER_HEADER_SIZE
    for e in entries:
        positions.append(position)
        position += len(e)
    table_offset = ccf.ledger.LEDGER_HEADER_SIZE + len(body)
    path = os.path.join(directory, name)
    with open(path, "wb") as f:
        f.write(table_offset.to_bytes(ccf.ledger.LEDGER_HEADER_SIZE, "little"))
        f.write(body)
        f.write(b"".join(p.to_bytes(4, "little") for p in positions))
    return path


@pytest.mark.parametrize("committed_first", [True, False])
def test_chunk_committed_in_one_directory_only(tmp_path, committed_first: bool):
    entries = [entry(1, {b"a": b"1"})]
    committed = tmp_path / "committed"
    uncommitted = tmp_path / "uncommitted"
    committed.mkdir()
    uncommitted.mkdir()
    write_complete_chunk(str(committed), "ledger_1-1.committed", entries)
    write_complete_chunk(str(uncommitted), "ledger_1-1", entries)
    paths = [str(committed), str(uncommitted)]
    if not committed_first:
        paths.reverse()
    ledger = ccf.ledger.Ledger(paths, committed_only=False)
    assert [chunk.filename() for chunk in ledger] == [
        str(committed / "ledger_1-1.committed")
    ]


@pytest.mark.parametrize("committed_first", [True, False])
def test_open_chunk_replaced_by_committed_chunk(tmp_path, committed_first: bool):
    entries = [entry(1, {b"a": b"1"})]
    committed = tmp_path / "committed"
    uncommitted = tmp_path / "uncommitted"
    committed.mkdir()
    uncommitted.mkdir()
    write_complete_chunk(str(committed), "ledger_1-1.committed", entries)
    write_chunk(str(uncommitted), "ledger_1", entries)
    paths = [str(committed), str(uncommitted)]
    if not committed_first:
        paths.reverse()
    ledger = ccf.ledger.Ledger(paths, committed_only=False)
    assert [chunk.filename() for chunk in ledger] == [
        str(committed / "ledger_1-1.committed")
    ]


@pytest.mark.parametrize("committed_first", [True, False])
def test_conflicting_committed_chunk_ranges_rejected(tmp_path, committed_first: bool):
    committed = tmp_path / "committed"
    conflicting = tmp_path / "conflicting"
    committed.mkdir()
    conflicting.mkdir()
    write_complete_chunk(
        str(committed),
        "ledger_1-5.committed",
        [entry(seqno, {b"a": b"1"}) for seqno in range(1, 6)],
    )
    write_complete_chunk(
        str(conflicting),
        "ledger_1-10.committed",
        [entry(seqno, {b"a": b"1"}) for seqno in range(1, 11)],
    )
    paths = [str(committed), str(conflicting)]
    if not committed_first:
        paths.reverse()

    with pytest.raises(ValueError, match="Conflicting ledger chunk ranges"):
        ccf.ledger.Ledger(paths)


@pytest.mark.parametrize("committed_first", [True, False])
def test_committed_recovery_chunk_preferred_over_open_copy(
    tmp_path, committed_first: bool
):
    committed = tmp_path / "committed"
    open_copy = tmp_path / "open"
    following = tmp_path / "following"
    committed.mkdir()
    open_copy.mkdir()
    following.mkdir()
    write_complete_chunk(
        str(committed),
        "ledger_1-5.committed.recovery",
        [entry(seqno, {b"a": b"1"}) for seqno in range(1, 6)],
    )
    write_chunk(
        str(open_copy),
        "ledger_1.recovery",
        [entry(seqno, {b"a": b"1"}) for seqno in range(1, 6)],
    )
    write_complete_chunk(
        str(following),
        "ledger_6-6.committed.recovery",
        [entry(6, {b"a": b"1"})],
    )
    paths = [str(committed), str(open_copy), str(following)]
    if not committed_first:
        paths.reverse()

    ledger = ccf.ledger.Ledger(paths, committed_only=False, read_recovery_files=True)
    assert [chunk.filename() for chunk in ledger] == [
        str(committed / "ledger_1-5.committed.recovery"),
        str(following / "ledger_6-6.committed.recovery"),
    ]


@pytest.mark.parametrize("suffix", ["", ".recovery"])
@pytest.mark.parametrize("complete_first", [True, False])
def test_complete_chunk_preferred_over_open_copy(
    tmp_path, complete_first: bool, suffix: str
):
    complete = tmp_path / "complete"
    open_copy = tmp_path / "open"
    complete.mkdir()
    open_copy.mkdir()
    write_complete_chunk(
        str(complete),
        f"ledger_1-5{suffix}",
        [entry(seqno, {b"a": b"1"}) for seqno in range(1, 6)],
    )
    write_chunk(
        str(open_copy),
        f"ledger_1{suffix}",
        [entry(seqno, {b"a": b"1"}) for seqno in range(1, 4)],
    )
    write_chunk(str(open_copy), f"ledger_6{suffix}", [entry(6, {b"a": b"1"})])
    paths = [str(complete), str(open_copy)]
    if not complete_first:
        paths.reverse()

    ledger = ccf.ledger.Ledger(
        paths, committed_only=False, read_recovery_files=bool(suffix)
    )
    assert [chunk.filename() for chunk in ledger] == [
        str(complete / f"ledger_1-5{suffix}"),
        str(open_copy / f"ledger_6{suffix}"),
    ]


def write_conflicting_committed_chunks(tmp_path, following_start: int) -> list[str]:
    short = tmp_path / "short"
    long = tmp_path / "long"
    following = tmp_path / "following"
    for d in (short, long, following):
        d.mkdir()
    write_complete_chunk(
        str(short),
        "ledger_1-5.committed",
        [entry(seqno, {b"a": b"1"}) for seqno in range(1, 6)],
    )
    write_complete_chunk(
        str(long),
        "ledger_1-10.committed",
        [entry(seqno, {b"a": b"1"}) for seqno in range(1, 11)],
    )
    write_complete_chunk(
        str(following),
        f"ledger_{following_start}-{following_start}.committed",
        [entry(following_start, {b"a": b"1"})],
    )
    return [str(short), str(long), str(following)]


@pytest.mark.parametrize("short_first", [True, False])
def test_conflict_outside_contiguous_suffix_ignored(tmp_path, short_first: bool):
    paths = write_conflicting_committed_chunks(tmp_path, 20)
    if not short_first:
        paths.reverse()

    with pytest.raises(ValueError, match="Conflicting ledger chunk ranges"):
        ccf.ledger.Ledger(paths)

    ledger = ccf.ledger.Ledger(paths, contiguous_suffix=True)
    assert [chunk.filename() for chunk in ledger] == [
        str(tmp_path / "following" / "ledger_20-20.committed")
    ]


@pytest.mark.parametrize("following_start", [6, 11])
@pytest.mark.parametrize("short_first", [True, False])
def test_conflict_inside_contiguous_suffix_rejected(
    tmp_path, short_first: bool, following_start: int
):
    paths = write_conflicting_committed_chunks(tmp_path, following_start)
    if not short_first:
        paths.reverse()

    with pytest.raises(ValueError, match="Conflicting ledger chunk ranges"):
        ccf.ledger.Ledger(paths, contiguous_suffix=True)


def test_visualiser_has_a_tile_per_transaction():
    key = ccf.signatures.WELL_KNOWN_SINGLETON_TABLE_KEY

    def service_status(seqno: int, status: str, cert: str):
        info = json.dumps({"status": status, "cert": cert}).encode()
        return governance_transaction(
            seqno,
            table_write_set(ccf.ledger.SERVICE_INFO_TABLE_NAME, {key: info}, []),
        )

    transactions = [
        service_status(1, "Opening", "a"),
        service_status(2, "Open", "a"),
        service_status(3, "Recovering", "b"),
        service_status(4, "WaitingForRecoveryShares", "b"),
        service_status(5, "Open", "b"),
        # Open under an identity whose creation is not in the ledger
        service_status(6, "Open", "c"),
    ]

    class Recorder:
        def __init__(self) -> None:
            self.tiles: list[tuple[str, int]] = []

        def entry(self, category: str, view: int, seqno: int) -> None:
            self.tiles.append((category, seqno))

        def flush(self) -> None:
            pass

    recorder = Recorder()
    ccf.ledger_viz.visualise([transactions], recorder)
    assert recorder.tiles == [
        ("New Service", 1),
        ("Service Open", 2),
        ("Recovering Service", 3),
        ("Governance", 4),
        ("Service Open", 5),
        ("Governance", 6),
    ]


class TestSnapshotMapFraming:
    @pytest.mark.parametrize("map_size_delta", [-8, -1, 1])
    def test_snapshot_entries_must_fill_map(self, map_size_delta: int):
        domain = snapshot_domain({b"key": (1, b"value")})
        # Shrink or grow the declared map size, following the map version
        offset = len(snapshot_prefix()) + len(length_prefixed(TABLE.encode())) + 8
        (map_size,) = struct.unpack("<Q", domain[offset : offset + 8])
        domain = (
            domain[:offset]
            + struct.pack("<Q", map_size + map_size_delta)
            + domain[offset + 8 :]
        )
        with pytest.raises(ValueError):
            ccf.ledger.PublicDomain(domain)


class TestOffsetsCoverChunk:
    first = entry(1, {b"a": b"1"})

    def chunk(self, tmp_path, body: bytes, positions: list[int]):
        path = tmp_path / "ledger_1-1.committed"
        table_offset = ccf.ledger.LEDGER_HEADER_SIZE + len(body)
        path.write_bytes(
            table_offset.to_bytes(ccf.ledger.LEDGER_HEADER_SIZE, "little")
            + body
            + b"".join(p.to_bytes(4, "little") for p in positions)
        )
        return ccf.ledger.LedgerChunk(str(path), ccf.ledger.VerificationLevel.OFFSETS)

    def test_contiguous_entries(self, tmp_path):
        assert len(self.chunk(tmp_path, self.first, [8])) == 1

    def test_bytes_before_first_entry_rejected(self, tmp_path):
        with pytest.raises(ValueError, match="does not immediately follow"):
            self.chunk(tmp_path, b"junk" + self.first, [12])

    def test_bytes_after_last_entry_rejected(self, tmp_path):
        with pytest.raises(ValueError, match="unaccounted bytes"):
            self.chunk(tmp_path, self.first + b"junk", [8])

    def test_bytes_without_entries_rejected(self, tmp_path):
        with pytest.raises(ValueError, match="No offsets"):
            self.chunk(tmp_path, self.first, [])


class TestSnapshotFileName:
    @staticmethod
    def write_snapshot(directory, name: str, receipt: bytes = b"") -> str:
        directory.mkdir(exist_ok=True)
        path = directory / name
        path.write_bytes(
            entry(1, {}, domain=snapshot_domain({b"k": (1, b"v")})) + receipt
        )
        return str(path)

    def test_directory_name_does_not_commit_snapshot(self, tmp_path):
        path = self.write_snapshot(tmp_path / "x.committed", "snapshot_1_2")
        with ccf.ledger.Snapshot(path) as snapshot:
            assert not snapshot.is_committed()

    def test_directory_name_does_not_skip_receipt_verification(self, tmp_path):
        # A committed 1.x snapshot name has a suffix after ".committed", and
        # has no receipt to verify. A directory name must not be mistaken for
        # such a suffix.
        path = self.write_snapshot(
            tmp_path / "x.committed", "snapshot_1_2.committed", b"bad receipt"
        )
        with pytest.raises(
            ccf.ledger.InvalidSnapshotException,
            match="Snapshot receipt is not a COSE_Sign1 receipt",
        ):
            ccf.ledger.Snapshot(path)

    def test_1_x_snapshot_name_rejected(self, tmp_path):
        path = self.write_snapshot(tmp_path / "x", "snapshot_1_2.committed_3")
        with pytest.raises(
            ccf.ledger.InvalidSnapshotException, match="Snapshot has a 1.x file name"
        ):
            ccf.ledger.Snapshot(path)

    def test_snapshot_with_ignored_suffix_has_receipt_verified(self, tmp_path):
        # Nodes rename a snapshot which fails verification to <name>.ignored
        path = self.write_snapshot(
            tmp_path / "x", "snapshot_1_2.committed.ignored", b"bad receipt"
        )
        with pytest.raises(
            ccf.ledger.InvalidSnapshotException,
            match="Snapshot receipt is not a COSE_Sign1 receipt",
        ):
            ccf.ledger.Snapshot(path)


def test_read_ledger_does_not_modify_rules(tmp_path):
    write_chunk(str(tmp_path), "ledger_1", [entry(1, {b"a": b"1"})])
    rule: ccf.read_ledger.FormatRule = {
        "key": ccf.read_ledger.fmt_raw,
        "value": ccf.read_ledger.fmt_raw,
    }
    rules: ccf.read_ledger.TablesFormatRules = [("^public:test$", rule)]
    for _ in range(2):
        assert ccf.read_ledger.run(
            [str(tmp_path)],
            ccf.read_ledger.PrintMode.Contents,
            uncommitted=True,
            verification_level=ccf.ledger.VerificationLevel.NONE,
            tables_format_rules=rules,
        )
    assert rules == [("^public:test$", rule)]


def _self_signed_cert_pem(key) -> str:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Snapshot service")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(
            key,
            hashes.SHA384() if isinstance(key, ec.EllipticCurvePrivateKey) else None,
        )
    )
    return cert.public_bytes(Encoding.PEM).decode("ascii")


@pytest.fixture(scope="module")
def keys():
    return {
        IdentityType.CLASSICAL: ec.generate_private_key(ec.SECP384R1()),
        IdentityType.PQ: mldsa.MLDSA65PrivateKey.generate(),
    }


class TestSnapshotReceipts:
    WRITE_SET_DIGEST = sha256(b"write set").digest()
    COMMIT_EVIDENCE = "ce:2.42"

    @staticmethod
    def snapshot_body(keys, with_pq_cert: bool = True) -> bytes:
        info = {"cert": _self_signed_cert_pem(keys[IdentityType.CLASSICAL])}
        if with_pq_cert:
            info["pq_cert"] = _self_signed_cert_pem(keys[IdentityType.PQ])
        body = padded(length_prefixed(WELL_KNOWN_SINGLETON_TABLE_KEY))
        body += padded(
            length_prefixed(struct.pack("<q", 1) + json.dumps(info).encode())
        )
        domain = (
            snapshot_prefix()
            + length_prefixed(ccf.ledger.SERVICE_INFO_TABLE_NAME.encode())
            + struct.pack("<qQ", 1, len(body))
            + body
        )
        return entry(1, {}, domain=domain)

    def receipt(
        self, key, snapshot: bytes, write_set_digest=WRITE_SET_DIGEST, txid="2.42"
    ) -> bytes:
        spki = key.public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo
        )
        classical = isinstance(key, ec.EllipticCurvePrivateKey)
        protected = cbor2.dumps(
            {
                1: -35 if classical else ccf.cose.COSE_ALG_ML_DSA_65,
                4: sha256(spki).hexdigest().encode("ascii"),
                ccf.cose.COSE_PHDR_VDS_LABEL: ccf.cose.COSE_PHDR_VDS_CCF_LEDGER_SHA256,
            }
            | ({} if txid is None else {"ccf.v1": {"txid": txid}})
        )
        claim = sha256(snapshot).digest()
        root = sha256(
            write_set_digest + sha256(self.COMMIT_EVIDENCE.encode()).digest() + claim
        ).digest()
        to_sign = cbor2.dumps(["Signature1", protected, b"", root])
        if classical:
            r, s = utils.decode_dss_signature(
                key.sign(to_sign, ec.ECDSA(hashes.SHA384()))
            )
            signature = r.to_bytes(48, "big") + s.to_bytes(48, "big")
        else:
            signature = key.sign(to_sign)
        proof = {1: [write_set_digest, self.COMMIT_EVIDENCE, claim], 2: []}
        return cbor2.dumps(
            cbor2.CBORTag(
                18, [protected, {396: {-1: [cbor2.dumps(proof)]}}, None, signature]
            )
        )

    def receipts(self, keys, snapshot: bytes) -> dict[int, bytes]:
        return {
            int(identity_type): self.receipt(key, snapshot)
            for identity_type, key in keys.items()
        }

    @staticmethod
    def open_snapshot(tmp_path, snapshot: bytes, receipt: bytes):
        path = tmp_path / "snapshot_1_2.committed"
        path.write_bytes(snapshot + receipt)
        return ccf.ledger.Snapshot(str(path))

    def test_accepted_receipts(self, tmp_path, keys):
        snapshot = self.snapshot_body(keys)
        r = self.receipts(keys, snapshot)
        both = list(IdentityType)
        for receipt, expected in [
            (cbor2.dumps(r), both),
            # Not deterministically encoded
            (b"\xa2" + b"".join(cbor2.dumps([k, r[k]])[1:] for k in (1, 0)), both),
            (cbor2.dumps({0: r[0]}), both[:1]),
            # As written by 7.x
            (r[0], both[:1]),
        ]:
            with self.open_snapshot(tmp_path, snapshot, receipt) as s:
                assert s.get_receipts() == {k: r[k] for k in expected}
                assert list(s.get_receipts()) == expected

    @pytest.mark.parametrize("identity_type", list(IdentityType))
    def test_every_receipt_is_verified(self, tmp_path, keys, identity_type):
        snapshot = self.snapshot_body(keys)
        key = keys[identity_type]
        other_root = sha256(b"other").digest()
        invalid = ccf.ledger.InvalidSnapshotException
        for receipt, error in [
            (self.receipt(key, snapshot + b"x"), ValueError),
            (self.receipt(key, snapshot, write_set_digest=other_root), invalid),
            # Of another transaction
            (self.receipt(key, snapshot, txid="2.43"), invalid),
        ]:
            receipts = self.receipts(keys, snapshot) | {int(identity_type): receipt}
            with pytest.raises(error):
                self.open_snapshot(tmp_path, snapshot, cbor2.dumps(receipts))

    @pytest.mark.parametrize("txid", [None, 42])
    def test_receipts_require_a_transaction_id(self, tmp_path, keys, txid):
        snapshot = self.snapshot_body(keys)
        r = {int(t): self.receipt(k, snapshot, txid=txid) for t, k in keys.items()}
        for receipt in [cbor2.dumps(r), r[0]]:
            with pytest.raises(
                ccf.ledger.InvalidSnapshotException, match="no transaction ID"
            ):
                self.open_snapshot(tmp_path, snapshot, receipt)

    def test_pq_receipt_requires_mldsa_pq_cert(self, tmp_path, keys):
        ec_as_pq = keys | {IdentityType.PQ: ec.generate_private_key(ec.SECP384R1())}
        for signers, with_pq_cert, match in [
            (ec_as_pq, True, "pq_cert is not a PQ service certificate"),
            (keys, False, "missing the PQ service certificate"),
        ]:
            snapshot = self.snapshot_body(signers, with_pq_cert)
            receipts = cbor2.dumps(self.receipts(signers, snapshot))
            with pytest.raises(ccf.ledger.InvalidSnapshotException, match=match):
                self.open_snapshot(tmp_path, snapshot, receipts)

    def test_malformed_receipt_maps_rejected(self, tmp_path, keys):
        snapshot = self.snapshot_body(keys)
        classical, pq = self.receipts(keys, snapshot).values()
        valid = cbor2.dumps({0: classical, 1: pq})
        for receipt in [
            b"\xa0",
            cbor2.dumps({1: pq}),
            cbor2.dumps({0: classical, 2: pq}),
            cbor2.dumps({"0": classical}),
            cbor2.dumps({0: classical, True: pq}),
            cbor2.dumps({False: classical}),
            cbor2.dumps({0.0: classical}),
            # Receipt not in a byte string
            b"\xa1\x00" + classical,
            # Duplicate key
            b"\xa4" + valid[1:] + valid[1:],
            valid + b"\x00",
            valid[:-1],
        ]:
            with pytest.raises(ccf.ledger.InvalidSnapshotException):
                self.open_snapshot(tmp_path, snapshot, receipt)

    def test_node_snapshot_receipts_verified(self, tmp_path):
        with ccf.ledger.Snapshot(NODE_SNAPSHOT_WITH_RECEIPTS_MAP) as s:
            receipts = s.get_receipts()
            assert s.get_public_domain().get_seqno() == 10
        assert list(receipts) == list(IdentityType)

        with open(NODE_SNAPSHOT_WITH_RECEIPTS_MAP, "rb") as f:
            raw = f.read()
        path = tmp_path / "snapshot_10_11.committed"
        for receipt in receipts.values():
            # The final COSE_Sign1 array element is the signature byte string
            forged = bytearray(raw)
            forged[raw.rindex(receipt) + len(receipt) - 1] ^= 1
            path.write_bytes(forged)
            with pytest.raises(ccf.signatures.InvalidRootCoseSignatureException):
                ccf.ledger.Snapshot(str(path))


# COSE algorithm and digest of ECDSA, by curve
ECDSA_ALGORITHMS = {
    "secp256r1": (-7, hashes.SHA256()),
    "secp384r1": (-35, hashes.SHA384()),
    "secp521r1": (-36, hashes.SHA512()),
}


def root_cose_sign1(key, root: bytes, txid: str = "2.2") -> bytes:
    spki = key.public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    classical = isinstance(key, ec.EllipticCurvePrivateKey)
    alg, digest = (
        ECDSA_ALGORITHMS[key.curve.name]
        if classical
        else (ccf.cose.COSE_ALG_ML_DSA_65, None)
    )
    protected = cbor2.dumps(
        {
            1: alg,
            4: sha256(spki).hexdigest().encode("ascii"),
            "ccf.v1": {"txid": txid},
        }
    )
    to_sign = cbor2.dumps(["Signature1", protected, b"", root])
    if classical:
        assert digest is not None
        r, s = utils.decode_dss_signature(key.sign(to_sign, ec.ECDSA(digest)))
        size = (key.curve.key_size + 7) // 8
        signature = r.to_bytes(size, "big") + s.to_bytes(size, "big")
    else:
        signature = key.sign(to_sign)
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, None, signature]))


def identity_type_key(identity_type: IdentityType) -> bytes:
    return int(identity_type).to_bytes(8, "little")


def public_key_pem(key) -> bytes:
    return key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )


def signing_identity(kind: str, value: bytes) -> bytes:
    identity = {"kind": kind, "value": base64.b64encode(value).decode()}
    return json.dumps(identity).encode()


def spki_signing_identity(key) -> bytes:
    return signing_identity(
        "X509_SPKI_DER",
        key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo),
    )


def cose_signatures_table(keys, root: bytes, identity_types) -> dict[bytes, bytes]:
    return {
        identity_type_key(t): json.dumps(
            base64.b64encode(root_cose_sign1(keys[t], root)).decode()
        ).encode()
        for t in identity_types
    }


CLASSICAL_ONLY = [IdentityType.CLASSICAL]
BOTH_IDENTITIES = list(IdentityType)


class TestRootSignatureIdentities:
    ROOT = sha256(b"root").digest()

    def tables(self, keys, identity_types=BOTH_IDENTITIES) -> dict:
        return {
            ccf.signatures.COSE_SIGNATURE_TX_TABLE_NAME: cose_signatures_table(
                keys, self.ROOT, identity_types
            )
        }

    @staticmethod
    def collateral(keys, identity_types, with_cert: bool = True):
        cert = None
        if with_cert:
            cert = _self_signed_cert_pem(keys[IdentityType.CLASSICAL])
        return ccf.signatures.RootSignatureCollateral(
            service_cert_pem=cert,
            signing_keys={t: public_key_pem(keys[t]) for t in identity_types},
        )

    @pytest.mark.parametrize(
        "identity_types, with_cert, expected",
        [
            # A PQ signature is only verified with a PQ key
            ([], True, ["COSE_EC384"]),
            ([IdentityType.PQ], True, ["COSE_EC384", "COSE_MLDSA65"]),
            (BOTH_IDENTITIES, False, ["COSE_EC384", "COSE_MLDSA65"]),
        ],
    )
    def test_collateral_selects_verified_signatures(
        self, keys, identity_types, with_cert, expected
    ):
        schemes, txid = ccf.signatures.verify_all_root_signatures(
            self.tables(keys),
            self.ROOT,
            self.collateral(keys, identity_types, with_cert),
        )
        assert [scheme.name for scheme in schemes] == expected
        assert txid == TxID(2, 2)

    @pytest.mark.parametrize(
        "curve, scheme",
        [(ec.SECP256R1(), "COSE_EC256"), (ec.SECP521R1(), "COSE_EC521")],
    )
    def test_classical_scheme_follows_the_curve(self, keys, curve, scheme):
        curve_keys = keys | {IdentityType.CLASSICAL: ec.generate_private_key(curve)}
        schemes, _ = ccf.signatures.verify_all_root_signatures(
            self.tables(curve_keys, CLASSICAL_ONLY),
            self.ROOT,
            self.collateral(curve_keys, CLASSICAL_ONLY, with_cert=False),
        )
        assert [s.name for s in schemes] == [scheme]

    def test_signing_keys_must_have_signed(self, keys):
        pq = [IdentityType.PQ]
        other = keys | {IdentityType.PQ: mldsa.MLDSA65PrivateKey.generate()}
        ec_as_pq = keys | {IdentityType.PQ: ec.generate_private_key(ec.SECP384R1())}
        mldsa_as_classical = keys | {IdentityType.CLASSICAL: keys[IdentityType.PQ]}
        unknown_type = self.tables(keys)
        cose_table = unknown_type[ccf.signatures.COSE_SIGNATURE_TX_TABLE_NAME]
        cose_table[(2).to_bytes(8, "little")] = b'""'
        invalid_signature = ccf.signatures.InvalidRootCoseSignatureException
        for tables, collateral, error, match in [
            (
                self.tables(keys, CLASSICAL_ONLY),
                self.collateral(keys, pq),
                ValueError,
                "no PQ COSE root signature",
            ),
            (self.tables(keys), self.collateral(other, pq), invalid_signature, None),
            (
                self.tables(ec_as_pq),
                self.collateral(ec_as_pq, pq),
                ValueError,
                "unexpected algorithm",
            ),
            (
                self.tables(mldsa_as_classical, CLASSICAL_ONLY),
                self.collateral(mldsa_as_classical, CLASSICAL_ONLY, with_cert=False),
                ValueError,
                "unexpected algorithm",
            ),
            (unknown_type, self.collateral(keys, []), ValueError, "IdentityType"),
        ]:
            with pytest.raises(error, match=match):
                ccf.signatures.verify_all_root_signatures(tables, self.ROOT, collateral)

    @staticmethod
    def cose_key(key) -> dict:
        public_key = key.public_key()
        if isinstance(key, ec.EllipticCurvePrivateKey):
            numbers = public_key.public_numbers()
            return {
                1: 2,
                3: -35,
                -1: 2,
                -2: numbers.x.to_bytes(48, "big"),
                -3: numbers.y.to_bytes(48, "big"),
            }
        return {
            1: 7,
            3: ccf.cose.COSE_ALG_ML_DSA_65,
            -1: public_key.public_bytes_raw(),
        }

    @pytest.mark.parametrize("identity_type", BOTH_IDENTITIES)
    def test_cose_key_restrictions(self, keys, identity_type):
        key = keys[identity_type]
        cose_key = self.cose_key(key)
        classical = identity_type == IdentityType.CLASSICAL
        # ES512 or ML-DSA-87, neither of which is the algorithm of the key
        other_alg = {3: -36 if classical else -50}
        for restriction, match in [
            ({4: [1, 2]}, None),
            ({4: [1]}, "key_ops does not allow verify"),
            ({4: 2}, "key_ops does not allow verify"),
            ({4: None}, "key_ops does not allow verify"),
            ({4: [2.0]}, "key_ops does not allow verify"),
            (other_alg, "COSE_Key alg" if classical else "bytes long"),
        ]:
            identity = signing_identity("COSE_KEY", cbor2.dumps(cose_key | restriction))
            if match is None:
                pem = ccf.signatures.public_key_from_signing_identity(identity)
                assert pem == public_key_pem(key)
            else:
                with pytest.raises(ValueError, match=match):
                    ccf.signatures.public_key_from_signing_identity(identity)

    @pytest.mark.parametrize("identity_type", BOTH_IDENTITIES)
    def test_signing_identity_encodings(self, keys, identity_type):
        key = keys[identity_type]
        cose_key = self.cose_key(key)
        cert_der = x509.load_pem_x509_certificate(
            _self_signed_cert_pem(key).encode("ascii")
        ).public_bytes(Encoding.DER)
        for identity in [
            signing_identity("COSE_KEY", cbor2.dumps(cose_key)),
            signing_identity("X509_CERT_DER", cert_der),
            spki_signing_identity(key),
        ]:
            pem = ccf.signatures.public_key_from_signing_identity(identity)
            assert pem == public_key_pem(key)

    def test_pq_signing_identity_must_be_a_cose_key(self, keys):
        table = ccf.signatures.SIGNING_IDENTITIES_TABLE_NAME
        for identity_type in BOTH_IDENTITIES:
            identity = spki_signing_identity(keys[identity_type])
            tables = {table: {identity_type_key(identity_type): identity}}
            if identity_type == IdentityType.CLASSICAL:
                assert ccf.signatures.parse_signing_identities_from_tx(tables) == {
                    identity_type: public_key_pem(keys[identity_type])
                }
            else:
                with pytest.raises(ValueError, match="ML-DSA COSE_Key"):
                    ccf.signatures.parse_signing_identities_from_tx(tables)

    @pytest.mark.parametrize(
        "published, pq_cert, signed, mismatched, error",
        [
            (BOTH_IDENTITIES, True, BOTH_IDENTITIES, [], None),
            (CLASSICAL_ONLY, False, CLASSICAL_ONLY, [], None),
            # As written before the signing identities table existed
            ([], False, CLASSICAL_ONLY, [], None),
            (BOTH_IDENTITIES, True, CLASSICAL_ONLY, [], "no PQ COSE root signature"),
            (CLASSICAL_ONLY, False, BOTH_IDENTITIES, [], "no PQ signing identity"),
            (CLASSICAL_ONLY, True, CLASSICAL_ONLY, [], "both be present or absent"),
            (BOTH_IDENTITIES, False, BOTH_IDENTITIES, [], "both be present or absent"),
            (
                BOTH_IDENTITIES,
                True,
                BOTH_IDENTITIES,
                [IdentityType.CLASSICAL],
                "CLASSICAL signing identity does not match",
            ),
            (
                BOTH_IDENTITIES,
                True,
                BOTH_IDENTITIES,
                [IdentityType.PQ],
                "PQ signing identity does not match",
            ),
        ],
    )
    def test_full_verification_follows_published_identities(
        self, keys, published, pq_cert, signed, mismatched, error
    ):
        other = {
            IdentityType.CLASSICAL: ec.generate_private_key(ec.SECP384R1()),
            IdentityType.PQ: mldsa.MLDSA65PrivateKey.generate(),
        }
        published_keys = keys | {t: other[t] for t in mismatched}
        info = {
            "status": "Opening",
            "cert": _self_signed_cert_pem(keys[IdentityType.CLASSICAL]),
        }
        if pq_cert:
            info["pq_cert"] = _self_signed_cert_pem(keys[IdentityType.PQ])
        validator = ccf.ledger.LedgerValidator()
        validator.add_transaction(
            governance_transaction(
                1,
                table_write_set(
                    ccf.ledger.SERVICE_INFO_TABLE_NAME,
                    {WELL_KNOWN_SINGLETON_TABLE_KEY: json.dumps(info).encode()},
                    [],
                ),
                table_write_set(
                    ccf.signatures.SIGNING_IDENTITIES_TABLE_NAME,
                    {
                        identity_type_key(t): signing_identity(
                            "COSE_KEY", cbor2.dumps(self.cose_key(published_keys[t]))
                        )
                        for t in published
                    },
                    [],
                ),
            )
        )
        root = validator.merkle.get_merkle_root()
        signature = governance_transaction(
            2,
            table_write_set(
                ccf.signatures.COSE_SIGNATURE_TX_TABLE_NAME,
                cose_signatures_table(keys, root, signed),
                [],
            ),
        )
        if error is None:
            validator.add_transaction(signature)
            assert validator.last_verified_seqno == 2
        else:
            with pytest.raises(ValueError, match=error):
                validator.add_transaction(signature)
