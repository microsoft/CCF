# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

import base64
import datetime
import hashlib
import json
import subprocess
import sys

import cbor2
import ccf.cose
import ccf.identity
import cwt
import cwt.utils
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, utils
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)


def make_private_key(curve: ec.EllipticCurve):
    return ec.generate_private_key(curve=curve)


def make_pem_pair(priv) -> tuple[str, str]:
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
    ).decode("ascii")
    pub_pem = pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode(
        "ascii"
    )
    return priv_pem, pub_pem


def i2osp(x: int, x_len: int) -> bytes:
    """
    cwt.algs.ec2.i2osp
    """
    if x >= 256**x_len:
        raise ValueError("integer too large")
    digits = []
    while x:
        digits.append(int(x % 256))
        x //= 256
    for _ in range(x_len - len(digits)):
        digits.append(0)
    return bytes.fromhex("".join(f"{x:02x}" for x in digits[::-1]))


def hash_algo(priv: ec.EllipticCurvePrivateKey):
    return {
        256: hashes.SHA256(),
        384: hashes.SHA384(),
        521: hashes.SHA512(),
    }[priv.key_size]


def make_self_signed_cert(
    priv, subject_name: str, cert_hash: hashes.SHA256 | hashes.SHA384 | None = None
):
    subject = issuer = x509.Name(
        [x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, subject_name)]
    )
    sign_hash = (
        cert_hash or hash_algo(priv)
        if isinstance(priv, ec.EllipticCurvePrivateKey)
        else None
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC))
        .not_valid_after(
            datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=30)
        )
        .sign(priv, sign_hash)
    )
    return cert.public_bytes(Encoding.PEM).decode("ascii")


@pytest.mark.parametrize("curve", [ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1()])
@pytest.mark.parametrize("signature_as_text", [False, True])
def test_create_cose_sign1_finish(curve, signature_as_text: bool):
    """
    Check create_cose_sign1_finish() produces the same output when passed
    a signature as create_cose_sign1().
    """
    priv = make_private_key(curve)
    priv_pem, _pub_pem = make_pem_pair(priv)
    cert = make_self_signed_cert(priv, "example.com")

    payload = b"Hello World"

    cose_sign1 = ccf.cose.create_cose_sign1(payload, priv_pem, cert)

    _, _, _, sig = cbor2.loads(cose_sign1).value
    b64_sig: str | bytes = base64.urlsafe_b64encode(sig)
    if signature_as_text:
        b64_sig = b64_sig.decode("ascii")

    ccf.cose.verify_cose_sign1_with_cert(cert.encode(), cose_sign1, use_key=False)
    finished_cose_sign1 = ccf.cose.create_cose_sign1_finish(payload, cert, b64_sig)
    assert cose_sign1 == finished_cose_sign1


@pytest.mark.parametrize(
    ("curve", "alg_name"),
    [(ec.SECP256R1(), "ES256"), (ec.SECP384R1(), "ES384"), (ec.SECP521R1(), "ES512")],
)
# The certificate's own signature hash must not affect the signing algorithm
@pytest.mark.parametrize("cert_hash", [None, hashes.SHA256(), hashes.SHA384()])
def test_create_cose_sign1_prepare_and_finish(
    curve, alg_name: str, cert_hash: hashes.SHA256 | hashes.SHA384 | None
):
    """
    Check adding performing a signature externally on the output of
    cose.create_cose_sign1_prepare() and packaging it with
    cose.create_cose_sign1_finish() produces a valid COSE_Sign1.
    """
    priv = make_private_key(curve)
    cert = make_self_signed_cert(priv, "example.com", cert_hash)
    payload = b"Hello"

    tbs = ccf.cose.create_cose_sign1_prepare(payload, cert)

    assert "alg" in tbs
    alg = tbs["alg"]
    raw_value = base64.b64decode(tbs["value"])

    # Azure Key Vault expects a JSON Web Algorithm name
    assert alg == alg_name
    assert len(raw_value) == hash_algo(priv).digest_size
    signature = priv.sign(raw_value, ec.ECDSA(utils.Prehashed(hash_algo(priv))))
    r, s = utils.decode_dss_signature(signature)
    num_bytes = (priv.key_size + 7) // 8
    raw_signature = i2osp(r, num_bytes) + i2osp(s, num_bytes)

    b64_sig = base64.urlsafe_b64encode(raw_signature)
    finished_cose_sign1 = ccf.cose.create_cose_sign1_finish(payload, cert, b64_sig)
    ccf.cose.verify_cose_sign1_with_cert(
        cert.encode(), finished_cose_sign1, use_key=False
    )


@pytest.mark.parametrize("curve", [ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1()])
def test_certificate_free_signing(curve):
    private_key = make_private_key(curve)
    private_pem, _ = make_pem_pair(private_key)
    did = ccf.identity.did_key_from_public_key(private_key.public_key())
    payload = b"Certificate-free governance"
    signed = ccf.cose.create_cose_sign1(payload, private_pem, did_key=did)
    protected, _, verified = ccf.cose.verify_cose_sign1_with_did_key(did, signed)
    assert protected[int(cwt.COSEHeaders.KID)] == did.encode("ascii")
    assert verified == payload

    prepared = ccf.cose.create_cose_sign1_prepare(payload, did_key=did)
    assert "value" in prepared
    digest = base64.b64decode(prepared["value"])
    signature = private_key.sign(
        digest, ec.ECDSA(utils.Prehashed(hash_algo(private_key)))
    )
    r, s = utils.decode_dss_signature(signature)
    size = (private_key.key_size + 7) // 8
    raw = i2osp(r, size) + i2osp(s, size)
    finished = ccf.cose.create_cose_sign1_finish(
        payload, signature=base64.urlsafe_b64encode(raw), did_key=did
    )
    assert ccf.cose.verify_cose_sign1_with_did_key(did, finished)[2] == payload

    wrong_private_pem, _ = make_pem_pair(make_private_key(curve))
    with pytest.raises(ValueError, match="does not match"):
        ccf.cose.create_cose_sign1(payload, wrong_private_pem, did_key=did)
    with pytest.raises(ValueError, match="must not be combined"):
        ccf.cose.create_cose_sign1(
            payload,
            private_pem,
            make_self_signed_cert(private_key, "test"),
            did_key=did,
        )
    cert = make_self_signed_cert(private_key, "test")
    with pytest.raises(ValueError, match="must not be combined"):
        ccf.cose.create_cose_sign1_prepare(payload, cert, did_key=did)
    with pytest.raises(ValueError, match="must not be combined"):
        ccf.cose.create_cose_sign1_finish(
            payload, cert, base64.urlsafe_b64encode(raw), did_key=did
        )


@pytest.mark.parametrize("curve", [ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1()])
def test_certificate_free_signing_cli(curve, tmp_path):
    private_key = make_private_key(curve)
    private_pem, _ = make_pem_pair(private_key)
    did = ccf.identity.did_key_from_public_key(private_key.public_key())
    key_file = tmp_path / "identity_key.pem"
    key_file.write_text(private_pem, encoding="ascii")
    payload = b"Certificate-free CLI request"
    common_args = [
        "--signing-did-key",
        did,
        "--content",
        "-",
        "--ccf-gov-msg-type",
        "proposal",
        "--ccf-gov-msg-created_at",
        "2025-01-01T00:00:00+00:00",
    ]

    def run_cli(command, *extra_args):
        return subprocess.run(
            [
                sys.executable,
                "-c",
                f"from ccf.cose import {command}_cli; {command}_cli()",
                *common_args,
                *extra_args,
            ],
            input=payload,
            capture_output=True,
            check=True,
        )

    result = run_cli("sign", "--signing-key", str(key_file))
    protected, _, verified = ccf.cose.verify_cose_sign1_with_did_key(did, result.stdout)
    assert protected[int(cwt.COSEHeaders.KID)] == did.encode("ascii")
    assert protected["ccf.gov.msg.type"] == "proposal"
    assert verified == payload
    prepared = json.loads(run_cli("prepare").stdout)
    signature = private_key.sign(
        base64.b64decode(prepared["value"]),
        ec.ECDSA(utils.Prehashed(hash_algo(private_key))),
    )
    r, s = utils.decode_dss_signature(signature)
    size = (private_key.key_size + 7) // 8
    raw = i2osp(r, size) + i2osp(s, size)
    signature_file = tmp_path / "signature.json"
    signature_file.write_text(
        json.dumps({"value": base64.urlsafe_b64encode(raw).decode("ascii")}),
        encoding="ascii",
    )
    finished = run_cli("finish", "--signature", str(signature_file))
    protected, _, verified = ccf.cose.verify_cose_sign1_with_did_key(
        did, finished.stdout
    )
    assert protected[int(cwt.COSEHeaders.KID)] == did.encode("ascii")
    assert verified == payload


def test_verify_cose_sign1_mldsa():
    key = mldsa.MLDSA65PrivateKey.generate()
    spki = key.public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    protected = {1: ccf.cose.COSE_ALG_ML_DSA_65}

    def sign1(headers, detached, protected_bytes=None):
        phdr = cbor2.dumps(headers) if protected_bytes is None else protected_bytes
        signature = key.sign(cbor2.dumps(["Signature1", phdr, b"", b"payload"]))
        payload = None if detached else b"payload"
        return cbor2.dumps(cbor2.CBORTag(18, [phdr, {}, payload, signature]))

    embedded = sign1(protected, detached=False)
    detached = sign1(protected, detached=True)
    verify = ccf.cose.verify_cose_sign1_mldsa
    assert verify(spki, embedded) == (protected, {}, b"payload")
    assert verify(spki, detached, b"payload") == (protected, {}, b"payload")

    for message, payload, error in (
        (detached, None, "detached"),
        (embedded, b"payload", "must be detached"),
        (detached, b"other", "verification failed"),
        (sign1({**protected, 4: b"other"}, False), None, "expected key"),
        (embedded[:-1], None, "Invalid COSE Sign1 CBOR"),
        (sign1({}, False, b"\xa1"), None, "Invalid protected header CBOR"),
    ):
        with pytest.raises(ValueError, match=error):
            verify(spki, message, payload)

    ec_spki = (
        make_private_key(ec.SECP384R1())
        .public_key()
        .public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    )
    with pytest.raises(TypeError):
        verify(ec_spki, embedded)


@pytest.mark.parametrize("location", ["protected", "unprotected"])
@pytest.mark.parametrize(
    "extension,error",
    [
        (b"\xa2\x01\x00\x18\x01\x00", "Duplicate map key"),
        (b"\xa1\x81\xf9\x7e\x00\x00", "NaN map key"),
        (b"\x81" * 401 + b"\x00", "depth"),
    ],
)
def test_mldsa_rejects_invalid_cbor_extensions(location, extension, error):
    key = mldsa.MLDSA65PrivateKey.generate()
    spki = key.public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    protected = b"\xa2\x01\x38\x30\x61x" + extension
    unprotected = b"\xa1\x61x" + extension
    phdr = protected if location == "protected" else b"\xa1\x01\x38\x30"
    uhdr = unprotected if location == "unprotected" else b"\xa0"
    signature = key.sign(cbor2.dumps(["Signature1", phdr, b"", b"payload"]))
    message = (
        b"\xd2\x84"
        + cbor2.dumps(phdr)
        + uhdr
        + cbor2.dumps(b"payload")
        + cbor2.dumps(signature)
    )
    with pytest.raises(ValueError, match=error):
        ccf.cose.verify_cose_sign1_mldsa(spki, message)


@pytest.mark.parametrize("location", ["outer", "protected"])
def test_mldsa_rejects_trailing_cbor(location):
    key = mldsa.MLDSA65PrivateKey.generate()
    spki = key.public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    phdr = cbor2.dumps({1: ccf.cose.COSE_ALG_ML_DSA_65})
    if location == "protected":
        phdr += b"\x00"
    signature = key.sign(cbor2.dumps(["Signature1", phdr, b"", b"payload"]))
    message = cbor2.dumps(cbor2.CBORTag(18, [phdr, {}, b"payload", signature]))
    if location == "outer":
        message += b"\x00"
    with pytest.raises(ValueError, match="Trailing data"):
        ccf.cose.verify_cose_sign1_mldsa(spki, message)


@pytest.mark.parametrize("location", ["protected", "unprotected"])
def test_mldsa_rejects_duplicate_header_labels(location):
    key = mldsa.MLDSA65PrivateKey.generate()
    spki = key.public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    phdr = b"\xa1\x01\x38\x30"
    uhdr = b"\xa0"
    if location == "protected":
        phdr = b"\xa2\x01\x38\x30\x18\x01\x38\x30"
    else:
        uhdr = b"\xa2\x04\x41x\x18\x04\x41x"
    signature = key.sign(cbor2.dumps(["Signature1", phdr, b"", b"payload"]))
    message = (
        b"\xd2\x84"
        + cbor2.dumps(phdr)
        + uhdr
        + cbor2.dumps(b"payload")
        + cbor2.dumps(signature)
    )
    with pytest.raises(ValueError, match="Duplicate map key"):
        ccf.cose.verify_cose_sign1_mldsa(spki, message)


def test_mldsa_preserves_semantic_tags():
    key = mldsa.MLDSA65PrivateKey.generate()
    spki = key.public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    tagged = cbor2.CBORTag(55799, [1, 2])
    protected = {1: ccf.cose.COSE_ALG_ML_DSA_65, "extension": tagged}
    phdr = cbor2.dumps(protected)
    signature = key.sign(cbor2.dumps(["Signature1", phdr, b"", b"payload"]))
    message = cbor2.dumps(
        cbor2.CBORTag(18, [phdr, {"extension": tagged}, b"payload", signature])
    )
    assert ccf.cose.verify_cose_sign1_mldsa(spki, message) == (
        protected,
        {"extension": tagged},
        b"payload",
    )

    phdr = b"\xa1\x01\xc3\x41\x30"
    signature = key.sign(cbor2.dumps(["Signature1", phdr, b"", b"payload"]))
    message = cbor2.dumps(cbor2.CBORTag(18, [phdr, {}, b"payload", signature]))
    with pytest.raises(ValueError, match="Protected alg"):
        ccf.cose.verify_cose_sign1_mldsa(spki, message)


@pytest.mark.parametrize(
    "key_cls,expected_alg",
    [
        (mldsa.MLDSA44PrivateKey, ccf.cose.COSE_ALG_ML_DSA_44),
        (mldsa.MLDSA65PrivateKey, ccf.cose.COSE_ALG_ML_DSA_65),
        (mldsa.MLDSA87PrivateKey, ccf.cose.COSE_ALG_ML_DSA_87),
    ],
)
def test_mldsa_create_and_verify_cose_sign1(key_cls, expected_alg: int):
    priv = key_cls.generate()
    priv_pem, _ = make_pem_pair(priv)
    cert_pem = make_self_signed_cert(priv, "mldsa-member")
    did = ccf.identity.did_key_from_public_key(priv.public_key())
    payload = b'{"actions": []}'
    extra_headers = {"ccf.gov.msg.type": "proposal", "ccf.gov.msg.created_at": 42}

    assert ccf.cose.default_algorithm_for_key(priv.public_key()) == expected_alg

    # Certificate identity
    cert_signed = ccf.cose.create_cose_sign1(
        payload, priv_pem, cert_pem, additional_protected_header=extra_headers
    )
    phdr, uhdr, verified = ccf.cose.verify_cose_sign1_with_cert(
        cert_pem.encode("ascii"), cert_signed, use_key=False
    )
    assert phdr[int(cwt.COSEHeaders.ALG)] == expected_alg
    assert phdr[int(cwt.COSEHeaders.KID)] == ccf.cose.cert_fingerprint(cert_pem)
    assert phdr["ccf.gov.msg.type"] == "proposal"
    assert phdr["ccf.gov.msg.created_at"] == 42
    assert uhdr == {}
    assert verified == payload

    # Mismatched kid (use_key=True expects SPKI fingerprint, not cert fingerprint)
    with pytest.raises(ValueError, match="expected key"):
        ccf.cose.verify_cose_sign1_with_cert(
            cert_pem.encode("ascii"), cert_signed, use_key=True
        )

    # did:key identity
    did_signed = ccf.cose.create_cose_sign1(
        payload, priv_pem, additional_protected_header=extra_headers, did_key=did
    )
    phdr, uhdr, verified = ccf.cose.verify_cose_sign1_with_did_key(did, did_signed)
    assert phdr[int(cwt.COSEHeaders.ALG)] == expected_alg
    assert phdr[int(cwt.COSEHeaders.KID)] == did.encode("ascii")
    assert phdr["ccf.gov.msg.type"] == "proposal"
    assert verified == payload

    # Detached payload verification for both cert and did:key
    tag = cbor2.loads(did_signed)
    detached_did = cbor2.dumps(
        cbor2.CBORTag(tag.tag, [tag.value[0], tag.value[1], None, tag.value[3]])
    )
    assert (
        ccf.cose.verify_cose_sign1_with_did_key(did, detached_did, payload=payload)[2]
        == payload
    )

    # Mismatched did_key rejected at signing time
    other_priv_pem, _ = make_pem_pair(key_cls.generate())
    with pytest.raises(ValueError, match="does not match"):
        ccf.cose.create_cose_sign1(payload, other_priv_pem, did_key=did)


@pytest.mark.parametrize(
    ("curve", "alg_name"),
    [(ec.SECP256R1(), "ES256"), (ec.SECP384R1(), "ES384"), (ec.SECP521R1(), "ES512")],
)
def test_create_cose_sign1_prepare_finish_ecdsa_unpadded(curve, alg_name: str):
    priv = make_private_key(curve)
    cert = make_self_signed_cert(priv, "ecdsa-external")
    did = ccf.identity.did_key_from_public_key(priv.public_key())
    payload = b'{"actions": []}'
    extra_headers = {"ccf.gov.msg.type": "proposal", "ccf.gov.msg.created_at": 123}

    for cert_arg, did_arg in ((cert, None), (None, did)):
        prepared = ccf.cose.create_cose_sign1_prepare(
            payload,
            cert_arg,
            additional_protected_header=extra_headers,
            did_key=did_arg,
        )
        assert "alg" in prepared and prepared["alg"] == alg_name

        digest = base64.b64decode(prepared["value"])
        der_sig = priv.sign(digest, ec.ECDSA(utils.Prehashed(hash_algo(priv))))
        r, s = utils.decode_dss_signature(der_sig)
        num_bytes = (priv.key_size + 7) // 8
        raw_sig = i2osp(r, num_bytes) + i2osp(s, num_bytes)

        # Unpadded base64url as returned by Azure Key Vault
        unpadded_b64 = base64.urlsafe_b64encode(raw_sig).rstrip(b"=").decode("ascii")
        finished = ccf.cose.create_cose_sign1_finish(
            payload,
            cert_arg,
            unpadded_b64,
            additional_protected_header=extra_headers,
            did_key=did_arg,
        )
        if did_arg is not None:
            _, _, verified = ccf.cose.verify_cose_sign1_with_did_key(did_arg, finished)
        else:
            assert cert_arg is not None
            _, _, verified = ccf.cose.verify_cose_sign1_with_cert(
                cert_arg.encode("ascii"), finished, use_key=False
            )
        assert verified == payload


@pytest.mark.parametrize(
    ("key_cls", "expected_alg"),
    [
        (mldsa.MLDSA44PrivateKey, ccf.cose.COSE_ALG_ML_DSA_44),
        (mldsa.MLDSA65PrivateKey, ccf.cose.COSE_ALG_ML_DSA_65),
        (mldsa.MLDSA87PrivateKey, ccf.cose.COSE_ALG_ML_DSA_87),
    ],
)
@pytest.mark.parametrize("padded", [False, True])
@pytest.mark.parametrize("signature_as_text", [False, True])
def test_create_cose_sign1_prepare_finish_mldsa(
    key_cls, expected_alg: int, padded: bool, signature_as_text: bool
):
    priv = key_cls.generate()
    pub = priv.public_key()
    cert_pem = make_self_signed_cert(priv, "mldsa-external")
    did = ccf.identity.did_key_from_public_key(pub)
    payload = b'{"actions": []}'
    extra_headers = {"ccf.gov.msg.type": "proposal", "ccf.gov.msg.created_at": 42}

    for cert_arg, did_arg, expected_kid in (
        (cert_pem, None, ccf.cose.cert_fingerprint(cert_pem)),
        (None, did, did.encode("ascii")),
    ):
        prepared = ccf.cose.create_cose_sign1_prepare(
            payload,
            cert_arg,
            additional_protected_header=extra_headers,
            did_key=did_arg,
        )
        assert set(prepared.keys()) == {"external_mu"}
        assert "external_mu" in prepared
        mu_b64 = prepared["external_mu"]
        assert "=" not in mu_b64
        assert "+" not in mu_b64 and "/" not in mu_b64
        mu = base64.urlsafe_b64decode(mu_b64 + "=" * (-len(mu_b64) % 4))
        assert len(mu) == 64

        # Independently verify FIPS 204 Section 6.2 mu for pure ML-DSA (empty ctx)
        phdr_encoded = cbor2.dumps(
            cwt.utils.sort_keys_for_deterministic_encoding(
                {
                    int(cwt.COSEHeaders.ALG): expected_alg,
                    int(cwt.COSEHeaders.KID): expected_kid,
                    **extra_headers,
                }
            )
        )
        tbs = cbor2.dumps(["Signature1", phdr_encoded, b"", payload])
        expected_tr = hashlib.shake_256(pub.public_bytes_raw()).digest(64)
        expected_mu = hashlib.shake_256(expected_tr + b"\x00\x00" + tbs).digest(64)
        assert mu == expected_mu

        raw_sig = priv.sign(tbs)
        encoded_sig: bytes | str = base64.urlsafe_b64encode(raw_sig)
        if not padded:
            encoded_sig = encoded_sig.rstrip(b"=")
        if signature_as_text:
            encoded_sig = encoded_sig.decode("ascii")

        finished = ccf.cose.create_cose_sign1_finish(
            payload,
            cert_arg,
            encoded_sig,
            additional_protected_header=extra_headers,
            did_key=did_arg,
        )
        if did_arg is not None:
            phdr, uhdr, verified = ccf.cose.verify_cose_sign1_with_did_key(
                did_arg, finished
            )
        else:
            assert cert_arg is not None
            phdr, uhdr, verified = ccf.cose.verify_cose_sign1_with_cert(
                cert_arg.encode("ascii"), finished, use_key=False
            )
        assert phdr[int(cwt.COSEHeaders.ALG)] == expected_alg
        assert phdr[int(cwt.COSEHeaders.KID)] == expected_kid
        assert phdr["ccf.gov.msg.type"] == "proposal"
        assert phdr["ccf.gov.msg.created_at"] == 42
        assert uhdr == {}
        assert verified == payload

    with pytest.raises(ValueError, match="must not be combined"):
        ccf.cose.create_cose_sign1_prepare(payload, cert_pem, did_key=did)
    with pytest.raises(ValueError, match="signature is required"):
        ccf.cose.create_cose_sign1_finish(payload, cert_pem, signature=None)


def test_mldsa_sign_cli(tmp_path):
    priv = mldsa.MLDSA65PrivateKey.generate()
    priv_pem, _ = make_pem_pair(priv)
    cert_pem = make_self_signed_cert(priv, "mldsa-cli")
    did = ccf.identity.did_key_from_public_key(priv.public_key())

    key_file = tmp_path / "mldsa_privk.pem"
    cert_file = tmp_path / "mldsa_cert.pem"
    key_file.write_text(priv_pem, encoding="ascii")
    cert_file.write_text(cert_pem, encoding="ascii")
    payload = b'{"actions": []}'
    created_at = "2026-01-01T00:00:00Z"

    def run_cli(command: str, *extra_args: str) -> bytes:
        return subprocess.run(
            [
                sys.executable,
                "-c",
                f"from ccf.cose import {command}_cli; {command}_cli()",
                "--content",
                "-",
                "--ccf-gov-msg-type",
                "proposal",
                "--ccf-gov-msg-created-at",
                created_at,
                *extra_args,
            ],
            input=payload,
            capture_output=True,
            check=True,
        ).stdout

    cert_out = run_cli(
        "sign", "--signing-key", str(key_file), "--signing-cert", str(cert_file)
    )
    phdr, _, verified = ccf.cose.verify_cose_sign1_with_cert(
        cert_pem.encode("ascii"), cert_out, use_key=False
    )
    assert phdr[int(cwt.COSEHeaders.ALG)] == ccf.cose.COSE_ALG_ML_DSA_65
    assert verified == payload

    did_out = run_cli("sign", "--signing-key", str(key_file), "--signing-did-key", did)
    phdr, _, verified = ccf.cose.verify_cose_sign1_with_did_key(did, did_out)
    assert phdr[int(cwt.COSEHeaders.ALG)] == ccf.cose.COSE_ALG_ML_DSA_65
    assert phdr[int(cwt.COSEHeaders.KID)] == did.encode("ascii")
    assert verified == payload

    for identity_args, sign_out, verify_fn in (
        (
            ("--signing-cert", str(cert_file)),
            cert_out,
            lambda msg: ccf.cose.verify_cose_sign1_with_cert(
                cert_pem.encode("ascii"), msg, use_key=False
            ),
        ),
        (
            ("--signing-did-key", did),
            did_out,
            lambda msg: ccf.cose.verify_cose_sign1_with_did_key(did, msg),
        ),
    ):
        prepared = json.loads(run_cli("prepare", *identity_args))
        assert set(prepared.keys()) == {"external_mu"}
        mu_b64 = prepared["external_mu"]
        mu = base64.urlsafe_b64decode(mu_b64 + "=" * (-len(mu_b64) % 4))
        assert len(mu) == 64

        _, _, _, raw_sig = cbor2.loads(sign_out).value
        sig_file = tmp_path / "mldsa_sig.json"
        sig_file.write_text(
            json.dumps(
                {
                    "value": base64.urlsafe_b64encode(raw_sig)
                    .rstrip(b"=")
                    .decode("ascii")
                }
            ),
            encoding="ascii",
        )
        finished = run_cli("finish", "--signature", str(sig_file), *identity_args)
        phdr, _, verified = verify_fn(finished)
        assert phdr[int(cwt.COSEHeaders.ALG)] == ccf.cose.COSE_ALG_ML_DSA_65
        assert verified == payload
