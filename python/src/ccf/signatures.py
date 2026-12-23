# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

import base64
import functools
import json
from collections.abc import Callable, Container, Mapping
from dataclasses import dataclass
from enum import Enum, IntEnum
from typing import Any, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, utils
from cryptography.x509 import load_der_x509_certificate, load_pem_x509_certificate

import ccf.cose
from ccf.merkletree import MerkleTree
from ccf.tx_id import TxID

# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


SIGNATURE_TX_TABLE_NAME: str = "public:ccf.internal.signatures"
"""KV table carrying the raw ECDSA signature over the Merkle root."""

COSE_SIGNATURE_TX_TABLE_NAME: str = "public:ccf.internal.cose_signatures"
"""KV table carrying the COSE Sign1 signature over the Merkle root."""

SIGNING_IDENTITIES_TABLE_NAME: str = "public:ccf.gov.service.signing_identities"
"""KV table carrying the service signing public keys, by identity type."""

WELL_KNOWN_SINGLETON_TABLE_KEY: bytes = bytes(bytearray(8))
"""Key used by CCF to record entries in single-row KV tables."""

_IDENTITY_TYPE_KEY_SIZE = 8


class IdentityType(IntEnum):
    """Cryptographic family of a service signing identity."""

    CLASSICAL = 0
    PQ = 1


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class InvalidRootException(Exception):
    """MerkleTree root doesn't match with the root reported in the signature's table"""


class InvalidRootSignatureException(Exception):
    """Signature of the MerkleRoot doesn't match with the signature that's reported in the signature's table"""


class InvalidRootCoseSignatureException(Exception):
    """COSE signature of the MerkleRoot doesn't pass COSE verification"""


class UntrustedNodeException(Exception):
    """The signing node wasn't part of the network when it issued a signature."""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


@functools.lru_cache(maxsize=64)
def spki_from_cert(cert: bytes) -> bytes:
    """Return the DER-encoded SubjectPublicKeyInfo for a PEM certificate."""
    cert_obj = load_pem_x509_certificate(cert)
    return cert_obj.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


@functools.lru_cache(maxsize=64)
def public_key_from_cert(cert: bytes) -> bytes:
    """Return the PEM public key of a PEM certificate."""
    public_key = load_pem_x509_certificate(cert).public_key()
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


# ---------------------------------------------------------------------------
# Parsers: pure tx -> structured data, no validator state
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RawSignaturePayload:
    """A single raw-signature entry parsed from a signature transaction.

    Every field is derived from the per-tx contents of
    :data:`SIGNATURE_TX_TABLE_NAME`; nothing here depends on validator state.
    """

    seqno: int
    view: int
    signing_node: str
    root: bytes
    signature: bytes
    embedded_cert: bytes | None
    """PEM bytes of the signing node's certificate as embedded in the
    signature entry (``"cert"`` field), or ``None`` if absent."""


def parse_raw_signature_from_tx(
    tx_tables: Mapping[str, Any],
) -> RawSignaturePayload | None:
    """Return the raw signature payload in this tx, or ``None`` if absent.

    The signature table is a singleton (one entry per tx, keyed by
    :data:`WELL_KNOWN_SINGLETON_TABLE_KEY`), so at most one payload exists.
    """
    signature_table = tx_tables.get(SIGNATURE_TX_TABLE_NAME)
    if signature_table is None:
        return None

    encoded = signature_table.get(WELL_KNOWN_SINGLETON_TABLE_KEY)
    if encoded is None:
        return None

    sig = json.loads(encoded)
    embedded_cert = sig["cert"].encode("utf-8") if "cert" in sig else None
    return RawSignaturePayload(
        seqno=sig["seqno"],
        view=sig["view"],
        signing_node=sig["node"],
        root=bytes.fromhex(sig["root"]),
        signature=base64.b64decode(sig["sig"]),
        embedded_cert=embedded_cert,
    )


def parse_cose_signature_from_tx(tx_tables: Mapping[str, Any]) -> bytes | None:
    """Return the COSE Sign1 bytes from this tx, or ``None`` if absent.

    Strips the JSON-string + base64 wrapper used in the KV table and returns
    the decoded COSE Sign1 bytes ready for :func:`verify_cose_root_signature`.
    """
    cose_table = tx_tables.get(COSE_SIGNATURE_TX_TABLE_NAME)
    if cose_table is None:
        return None
    encoded = cose_table.get(WELL_KNOWN_SINGLETON_TABLE_KEY)
    if encoded is None:
        return None
    return base64.b64decode(json.loads(encoded))


def _identity_type_from_table_key(key: bytes) -> IdentityType:
    if len(key) != _IDENTITY_TYPE_KEY_SIZE:
        raise ValueError(f"Invalid identity type table key: {key.hex()}")
    return IdentityType(int.from_bytes(key, "little"))


def _by_identity_type(table: Mapping[bytes, Any] | None) -> dict[IdentityType, Any]:
    entries = {
        _identity_type_from_table_key(key): value
        for key, value in (table or {}).items()
    }
    return dict(sorted(entries.items()))


def parse_cose_signatures_from_tx(
    tx_tables: Mapping[str, Any],
) -> dict[IdentityType, bytes]:
    """Return the COSE Sign1 bytes written by this tx, by identity type."""
    table = _by_identity_type(tx_tables.get(COSE_SIGNATURE_TX_TABLE_NAME))
    return {
        identity_type: base64.b64decode(json.loads(encoded))
        for identity_type, encoded in table.items()
        if encoded is not None
    }


_COSE_KEY_KTY, _COSE_KEY_ALG, _COSE_KEY_OPS = 1, 3, 4
_COSE_KEY_OP_VERIFY = 2
_COSE_KTY_EC2, _COSE_KTY_AKP = 2, 7
_COSE_EC2_CRV, _COSE_EC2_X, _COSE_EC2_Y = -1, -2, -3
_COSE_AKP_PUB = -1
# Curve and ECDSA algorithm (RFC 9053) of each COSE elliptic curve
_COSE_EC2_CURVES: dict[int, tuple[type[ec.EllipticCurve], int]] = {
    1: (ec.SECP256R1, -7),
    2: (ec.SECP384R1, -35),
    3: (ec.SECP521R1, -36),
}
_COSE_AKP_KEYS: dict[int, Any] = {
    ccf.cose.COSE_ALG_ML_DSA_44: mldsa.MLDSA44PublicKey,
    ccf.cose.COSE_ALG_ML_DSA_65: mldsa.MLDSA65PublicKey,
    ccf.cose.COSE_ALG_ML_DSA_87: mldsa.MLDSA87PublicKey,
}


def _public_key_from_cose_key(cose_key: bytes) -> Any:
    decoded = ccf.cose.decode_cbor(cose_key, name="COSE_Key")
    if type(decoded) is not dict:
        raise ValueError("COSE_Key must be a map")
    key = cast(dict[Any, Any], decoded)
    # A null key_ops is not an absent one, and 2.0 is not the verify operation
    if _COSE_KEY_OPS in key:
        key_ops = key[_COSE_KEY_OPS]
        if type(key_ops) is not list or not any(
            type(op) is int and op == _COSE_KEY_OP_VERIFY
            for op in cast(list[Any], key_ops)
        ):
            raise ValueError("COSE_Key key_ops does not allow verify")
    kty = key.get(_COSE_KEY_KTY)
    try:
        if kty == _COSE_KTY_EC2:
            curve, alg = _COSE_EC2_CURVES[key[_COSE_EC2_CRV]]
            if key.get(_COSE_KEY_ALG, alg) != alg:
                raise ValueError("COSE_Key alg is not the ECDSA algorithm of its curve")
            return ec.EllipticCurvePublicNumbers(
                int.from_bytes(key[_COSE_EC2_X], "big"),
                int.from_bytes(key[_COSE_EC2_Y], "big"),
                curve(),
            ).public_key()
        if kty == _COSE_KTY_AKP:
            return _COSE_AKP_KEYS[key[_COSE_KEY_ALG]].from_public_bytes(
                key[_COSE_AKP_PUB]
            )
    except (KeyError, TypeError) as exc:
        raise ValueError("Malformed COSE_Key") from exc
    raise ValueError(f"Unsupported COSE_Key kty: {kty!r}")


def public_key_from_signing_identity(encoded: bytes) -> bytes:
    """Return the PEM public key of a service signing identity table value."""
    identity = json.loads(encoded)
    kind = identity["kind"]
    value = base64.b64decode(identity["value"], validate=True)
    if kind == "X509_CERT_DER":
        key = load_der_x509_certificate(value).public_key()
    elif kind == "X509_SPKI_DER":
        key = serialization.load_der_public_key(value)
    elif kind == "COSE_KEY":
        key = _public_key_from_cose_key(value)
    else:
        raise ValueError(f"Unknown signing identity kind: {kind!r}")
    return key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def parse_signing_identities_from_tx(
    tx_tables: Mapping[str, Any],
) -> dict[IdentityType, bytes | None]:
    """Return the PEM service public keys written by this tx, by identity type.

    A removed identity maps to ``None``. Raises if the PQ identity is not
    encoded as a COSE_Key.
    """
    table = _by_identity_type(tx_tables.get(SIGNING_IDENTITIES_TABLE_NAME))
    keys: dict[IdentityType, bytes | None] = {}
    for identity_type, encoded in table.items():
        if encoded is None:
            keys[identity_type] = None
            continue
        if (
            identity_type == IdentityType.PQ
            and json.loads(encoded)["kind"] != "COSE_KEY"
        ):
            raise ValueError("PQ signing identity must be an ML-DSA COSE_Key")
        keys[identity_type] = public_key_from_signing_identity(encoded)
    return keys


# ---------------------------------------------------------------------------
# Primitive verifiers: pure crypto / comparison, take direct inputs
# ---------------------------------------------------------------------------


def verify_raw_root_signature(node_cert: bytes, root: bytes, signature: bytes) -> None:
    """Verify a raw ECDSA signature over a (prehashed) Merkle root.

    Raises :class:`InvalidRootSignatureException` if verification fails.
    """
    try:
        cert = load_pem_x509_certificate(node_cert)
        pub_key = cert.public_key()

        assert isinstance(pub_key, ec.EllipticCurvePublicKey)
        pub_key.verify(
            signature,
            root,
            ec.ECDSA(utils.Prehashed(hashes.SHA256())),
        )
    except InvalidSignature as exc:
        raise InvalidRootSignatureException(
            "Signature verification failed:"
            + f"\nCertificate: {node_cert.decode()}"
            + f"\nSignature: {base64.b64encode(signature).decode()}"
            + f"\nRoot: {root.hex()}"
        ) from exc


def verify_cose_root_signature(service_cert: str, root: bytes, cose_sign1: bytes):
    """Verify a COSE Sign1 signature over a Merkle root against the service cert.

    Returns the decoded COSE headers. Raises
    :class:`InvalidRootCoseSignatureException` if verification fails.
    """
    try:
        return ccf.cose.verify_cose_sign1_with_cert(
            certificate=service_cert.encode("ascii"),
            cose_sign1=cose_sign1,
            use_key=True,
            payload=root,
        )
    except Exception as exc:
        raise InvalidRootCoseSignatureException(
            "Signature verification failed:"
            + f"\nCertificate: {service_cert}"
            + f"\nRoot: {root!r}"
        ) from exc


def verify_cose_root_signature_with_key(
    service_key_pem: bytes, root: bytes, cose_sign1: bytes
) -> tuple[dict[str | int, Any], dict[str | int, Any], bytes]:
    """Verify a COSE Sign1 signature over a Merkle root against the service key.

    The key-taking counterpart of :func:`verify_cose_root_signature`, for callers
    holding the service public key rather than its certificate. Returns the
    decoded protected headers, unprotected headers, and payload, and raises
    :class:`InvalidRootCoseSignatureException` if verification fails.
    """
    try:
        return ccf.cose.verify_cose_sign1_with_key(
            service_key_pem, cose_sign1, payload=root
        )
    except Exception as exc:
        raise InvalidRootCoseSignatureException(
            "Signature verification failed:"
            + f"\nKey: {service_key_pem.decode()}"
            + f"\nRoot: {root!r}"
        ) from exc


# Retain the former internal name for existing callers.
_verify_cose_root_signature_with_key = verify_cose_root_signature_with_key


def _verify_root(computed_root: bytes, existing_root: bytes) -> None:
    """Raise :class:`InvalidRootException` if the two roots differ."""
    if computed_root != existing_root:
        raise InvalidRootException(
            f"\nComputed root: {computed_root.hex()} \nExisting root from ledger: {existing_root.hex()}"
        )


def verify_merkle_root(merkle_tree: MerkleTree, existing_root: bytes) -> None:
    """Raise :class:`InvalidRootException` if the tree's root differs from ``existing_root``."""
    _verify_root(merkle_tree.get_merkle_root(), existing_root)


# ---------------------------------------------------------------------------
# Root signature verifiers: one per scheme
# ---------------------------------------------------------------------------


@dataclass
class RootSignatureCollateral:
    """Signing identities needed to verify a transaction's root signatures."""

    service_cert_pem: str | None = None
    """PEM service certificate, verifying the CLASSICAL COSE signature when
    ``signing_keys`` has no CLASSICAL key."""

    node_certificates: Mapping[str, bytes] | None = None
    """PEM certificates of known nodes, by node id."""

    check_signing_node: Callable[[str], None] | None = None
    """Raises if the given node was not entitled to sign."""

    signing_keys: Mapping[IdentityType, bytes] | None = None
    """PEM service public keys by identity type. The transaction must carry a
    COSE signature of each. A PQ signature with no key is not verified, while
    the CLASSICAL signature is always verified, with its key or else
    ``service_cert_pem``."""


class RootSignature(Enum):
    """A root signature scheme."""

    RAW = "raw"
    COSE_EC256 = "cose_ec256"
    COSE_EC384 = "cose_ec384"
    COSE_EC521 = "cose_ec521"
    COSE_MLDSA44 = "cose_mldsa44"
    COSE_MLDSA65 = "cose_mldsa65"
    COSE_MLDSA87 = "cose_mldsa87"


_COSE_HEADER_ALG = 1
# Scheme of each algorithm an identity type may sign roots with: ECDSA
# (RFC 9053) for CLASSICAL, and ML-DSA (RFC 9964) for PQ
_COSE_SCHEMES: dict[IdentityType, dict[int, RootSignature]] = {
    IdentityType.CLASSICAL: {
        -7: RootSignature.COSE_EC256,
        -35: RootSignature.COSE_EC384,
        -36: RootSignature.COSE_EC521,
    },
    IdentityType.PQ: {
        ccf.cose.COSE_ALG_ML_DSA_44: RootSignature.COSE_MLDSA44,
        ccf.cose.COSE_ALG_ML_DSA_65: RootSignature.COSE_MLDSA65,
        ccf.cose.COSE_ALG_ML_DSA_87: RootSignature.COSE_MLDSA87,
    },
}


def _verify_raw_root(
    tx_tables: Mapping[str, Any],
    computed_root: bytes,
    collateral: RootSignatureCollateral,
) -> tuple[RootSignature, TxID] | None:
    """Verify the raw ECDSA root signature, and return the scheme and the
    transaction it attests, or ``None`` if absent."""
    payload = parse_raw_signature_from_tx(tx_tables)
    if payload is None:
        return None

    if collateral.node_certificates is None or collateral.check_signing_node is None:
        raise ValueError(
            "Cannot verify raw root signature without known node certificates "
            "and a signing node check"
        )

    collateral.check_signing_node(payload.signing_node)
    cert = collateral.node_certificates[payload.signing_node]
    if payload.embedded_cert is not None and spki_from_cert(cert) != spki_from_cert(
        payload.embedded_cert
    ):
        raise UntrustedNodeException(
            f"Mismatch in public key for node {payload.signing_node}"
        )
    verify_raw_root_signature(cert, payload.root, payload.signature)
    _verify_root(computed_root, payload.root)
    return RootSignature.RAW, TxID(payload.view, payload.seqno)


def _verify_cose_roots(
    tx_tables: Mapping[str, Any],
    computed_root: bytes,
    collateral: RootSignatureCollateral,
) -> list[tuple[RootSignature, TxID]]:
    """Verify the COSE Sign1 root signatures, and return the scheme and the
    attested transaction of each one verified."""
    cose_signatures = parse_cose_signatures_from_tx(tx_tables)
    signing_keys = collateral.signing_keys or {}
    for identity_type in signing_keys:
        if identity_type not in cose_signatures:
            raise ValueError(
                f"Transaction has no {identity_type.name} COSE root signature"
            )

    verified: list[tuple[RootSignature, TxID]] = []
    for identity_type, cose_sign1 in cose_signatures.items():
        signing_key = signing_keys.get(identity_type)
        if signing_key is not None:
            phdr, _, _ = verify_cose_root_signature_with_key(
                signing_key, computed_root, cose_sign1
            )
        elif identity_type == IdentityType.CLASSICAL:
            if collateral.service_cert_pem is None:
                raise ValueError(
                    "Cannot verify COSE root signature without a known service certificate"
                )
            phdr, _, _ = verify_cose_root_signature(
                collateral.service_cert_pem, computed_root, cose_sign1
            )
        else:
            continue

        alg: Any = phdr.get(_COSE_HEADER_ALG)
        scheme = _COSE_SCHEMES[identity_type].get(alg)
        if scheme is None:
            raise ValueError(
                f"{identity_type.name} COSE root signature has an unexpected algorithm"
            )
        verified.append((scheme, TxID.from_str(phdr["ccf.v1"]["txid"])))
    return verified


SIGNATURE_TABLE_NAMES: frozenset[str] = frozenset(
    {SIGNATURE_TX_TABLE_NAME, COSE_SIGNATURE_TX_TABLE_NAME}
)
"""All KV table names that carry a ledger-transaction signature."""


def is_signature_transaction(tx_tables: Container[str]) -> bool:
    """Return ``True`` if ``tx_tables`` contains any signature table.

    ``tx_tables`` is any object supporting ``in`` over table names. Typical
    callers pass the dict returned by
    ``transaction.get_public_domain().get_tables()``.
    """
    return any(name in tx_tables for name in SIGNATURE_TABLE_NAMES)


def verify_all_root_signatures(
    tx_tables: Mapping[str, Any],
    computed_root: bytes,
    collateral: RootSignatureCollateral,
) -> tuple[list[RootSignature], TxID]:
    """Verify the root signatures of this transaction which the collateral
    covers, and return the schemes verified and the transaction they attest.

    Raises if a signature fails to verify, if there is none to verify, if a key
    in ``collateral.signing_keys`` has no signature, or if the signatures
    disagree on which transaction they cover.
    """
    raw = _verify_raw_root(tx_tables, computed_root, collateral)
    verified = [] if raw is None else [raw]
    verified += _verify_cose_roots(tx_tables, computed_root, collateral)
    if not verified:
        raise ValueError("Transaction contained no verifiable signature blob")

    schemes = [scheme for scheme, _ in verified]
    txids = [txid for _, txid in verified]
    if any(txid != txids[0] for txid in txids):
        raise ValueError(
            "Root signatures disagree on the transaction they cover: "
            + ", ".join(f"{s.value}={t}" for s, t in verified)
        )
    return schemes, txids[0]


# Retain the former internal name for existing callers.
_verify_all_root_signatures = verify_all_root_signatures
