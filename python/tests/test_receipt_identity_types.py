# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

"""Unit tests for COSE receipts of CLASSICAL (EC) and PQ (ML-DSA) service
identities."""

from hashlib import sha256
from typing import Any

import cbor2
import ccf.cose
import ccf.receipt
import ccf.signatures
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, utils
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CLAIM = sha256(b"test claim").digest()
LEAF: list[Any] = [sha256(b"write set").digest(), "ce:2.42", CLAIM]
LEAF_ROOT = sha256(LEAF[0] + sha256(LEAF[1].encode()).digest() + CLAIM).digest()
IAT = 1700000000
COSE_SIGN1_TAG = 18


def _ec_key():
    return ec.generate_private_key(ec.SECP384R1())


def _mldsa_key():
    return mldsa.MLDSA65PrivateKey.generate()


KEY_FACTORIES = {"CLASSICAL": _ec_key, "PQ": _mldsa_key}


@pytest.fixture(params=list(KEY_FACTORIES))
def make_key(request):
    return KEY_FACTORIES[request.param]


def _alg(private_key) -> int:
    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        return -35
    return ccf.cose.COSE_ALG_ML_DSA_65


def _sign(private_key, to_be_signed: bytes) -> bytes:
    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        r, s = utils.decode_dss_signature(
            private_key.sign(to_be_signed, ec.ECDSA(hashes.SHA384()))
        )
        return r.to_bytes(48, "big") + s.to_bytes(48, "big")
    return private_key.sign(to_be_signed)


def _spki(public_key) -> bytes:
    return public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def _sign1(private_key, protected, unprotected, payload, detached=True) -> bytes:
    protected_bytes = cbor2.dumps(protected)
    signature = _sign(
        private_key, cbor2.dumps(["Signature1", protected_bytes, b"", payload])
    )
    return cbor2.dumps(
        cbor2.CBORTag(
            COSE_SIGN1_TAG,
            [protected_bytes, unprotected, None if detached else payload, signature],
        )
    )


def _receipt(private_key, txid="2.150", alg=None) -> bytes:
    """Receipt of the transaction with LEAF, signed at txid"""
    protected = {
        1: _alg(private_key) if alg is None else alg,
        4: sha256(_spki(private_key.public_key())).hexdigest().encode("ascii"),
        15: {1: "service.example.com", 2: "ledger.signature", 6: IAT},
        ccf.cose.COSE_PHDR_VDS_LABEL: ccf.cose.COSE_PHDR_VDS_CCF_LEDGER_SHA256,
        "ccf.v1": {"txid": txid},
    }
    unprotected = {
        ccf.cose.COSE_PHDR_VDP_LABEL: {
            ccf.cose.COSE_RECEIPT_INCLUSION_PROOF_LABEL: [cbor2.dumps({1: LEAF, 2: []})]
        }
    }
    return _sign1(private_key, protected, unprotected, LEAF_ROOT)


def test_receipt_verifies_with_the_key_of_its_identity_type(make_key):
    key = make_key()
    phdr = ccf.receipt.verify_cose(_receipt(key), key.public_key(), CLAIM)
    assert phdr["ccf.v1"]["txid"] == "2.150"


def test_receipt_rejects_keys_of_another_identity_type():
    ec_key = _ec_key()
    mldsa_key = _mldsa_key()
    for receipt, key in (
        (_receipt(mldsa_key), ec_key),
        (_receipt(ec_key), mldsa_key),
        (_receipt(mldsa_key), _mldsa_key()),
    ):
        with pytest.raises(ValueError, match="expected key"):
            ccf.receipt.verify_cose(receipt, key.public_key(), CLAIM)


def test_mldsa_receipt_rejects_invalid_signatures():
    key = _mldsa_key()
    receipt = _receipt(key)
    tampered = receipt[:-1] + bytes([receipt[-1] ^ 1])
    with pytest.raises(ccf.signatures.InvalidRootCoseSignatureException):
        ccf.receipt.verify_cose(tampered, key.public_key(), CLAIM)
    # Not the algorithm of the key's parameter set
    with pytest.raises(ccf.signatures.InvalidRootCoseSignatureException):
        ccf.receipt.verify_cose(
            _receipt(key, alg=ccf.cose.COSE_ALG_ML_DSA_44), key.public_key(), CLAIM
        )
    with pytest.raises(ValueError, match="Claim digest mismatch"):
        ccf.receipt.verify_cose(receipt, key.public_key(), b"x" * 32)


def test_verify_cose_sign1_mldsa():
    key = _mldsa_key()
    spki = _spki(key.public_key())
    protected = {1: ccf.cose.COSE_ALG_ML_DSA_65}
    embedded = _sign1(key, protected, {}, b"payload", detached=False)
    assert ccf.cose.verify_cose_sign1_mldsa(spki, embedded) == (
        protected,
        {},
        b"payload",
    )
    detached = _sign1(key, protected, {}, b"payload")
    assert ccf.cose.verify_cose_sign1_mldsa(spki, detached, b"payload")[2] == (
        b"payload"
    )
    with pytest.raises(ValueError, match="detached"):
        ccf.cose.verify_cose_sign1_mldsa(spki, detached)
    with pytest.raises(ValueError, match="must be detached"):
        ccf.cose.verify_cose_sign1_mldsa(spki, embedded, b"payload")
    with pytest.raises(ValueError, match="verification failed"):
        ccf.cose.verify_cose_sign1_mldsa(spki, detached, b"other payload")
    with pytest.raises(ValueError, match="alg"):
        ccf.cose.verify_cose_sign1_mldsa(
            spki, _sign1(key, {1: ccf.cose.COSE_ALG_ML_DSA_87}, {}, b"payload")
        )
    with pytest.raises(ValueError, match="expected key"):
        ccf.cose.verify_cose_sign1_mldsa(
            spki, _sign1(key, {**protected, 4: b"other"}, {}, b"payload"), b"payload"
        )
    with pytest.raises(TypeError):
        ccf.cose.verify_cose_sign1_mldsa(_spki(_ec_key().public_key()), embedded)

    pem = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    assert ccf.cose.verify_cose_sign1_with_key(pem, embedded)[2] == b"payload"


def test_verify_cose_sign1_mldsa_rejects_malformed_cbor():
    key = _mldsa_key()
    spki = _spki(key.public_key())
    message = _sign1(key, {1: ccf.cose.COSE_ALG_ML_DSA_65}, {}, b"payload", False)
    with pytest.raises(ValueError, match="Invalid COSE Sign1 CBOR"):
        ccf.cose.verify_cose_sign1_mldsa(spki, message[:-1])
    truncated_protected = cbor2.dumps(
        cbor2.CBORTag(COSE_SIGN1_TAG, [b"\xa1", {}, b"payload", b"signature"])
    )
    with pytest.raises(ValueError, match="Invalid protected header CBOR"):
        ccf.cose.verify_cose_sign1_mldsa(spki, truncated_protected)


def test_mldsa_verification_does_not_need_cbor2_frozendict(monkeypatch):
    # cbor2 exports frozendict only before Python 3.15, which has a built-in one
    monkeypatch.delattr(cbor2, "frozendict", raising=False)
    keys = [_mldsa_key()]
    spki = _spki(keys[0].public_key())
    protected = {1: ccf.cose.COSE_ALG_ML_DSA_65}
    unprotected = {"note": {"nested": b"map"}}
    message = _sign1(keys[0], protected, unprotected, b"payload", False)
    assert ccf.cose.verify_cose_sign1_mldsa(spki, message) == (
        protected,
        unprotected,
        b"payload",
    )
    ccf.receipt.verify_cose(_receipt(keys[0]), keys[0].public_key(), CLAIM)
