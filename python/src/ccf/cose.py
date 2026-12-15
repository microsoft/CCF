# Copyright (c) Microsoft Corporation. All rights reserved.
# Licensed under the Apache 2.0 License.

import argparse
import base64
import hashlib
import json
import sys
from collections.abc import Mapping
from datetime import datetime
from io import BytesIO
from math import isnan
from typing import Any, TypedDict, TypeGuard, cast

import cbor2
import cwt
import cwt.const
import cwt.enums
import cwt.utils
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.types import (
    CertificatePublicKeyTypes,
    PublicKeyTypes,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_der_public_key,
    load_pem_private_key,
    load_pem_public_key,
)
from cryptography.x509 import load_pem_x509_certificate

from ccf.identity import did_key_from_public_key, public_key_from_did_key

Pem = str


class PreparedCoseSign1(TypedDict):
    """Algorithm and base64-encoded digest to send to an external signer.

    The algorithm is a JSON Web Algorithm name, such as ``"ES384"``, as
    expected by the Azure Key Vault sign operation.
    """

    alg: str
    value: str


class PreparedCoseSign1ExternalMu(TypedDict):
    """Pre-computed FIPS 204 Section 6.2 external_mu payload for an external signer.

    Contains the unpadded base64url-encoded 64-byte mu value expected by the
    Azure Key Vault ML-DSA sign operation.
    """

    external_mu: str


PreparedCoseSign1External = PreparedCoseSign1 | PreparedCoseSign1ExternalMu


GOV_MSG_TYPES_WITH_PROPOSAL_ID = ["ballot", "withdrawal"]

GOV_MSG_TYPES = [
    "proposal",
    "ack",
    "state_digest",
    "recovery_share",
    "encrypted_recovery_share",
] + GOV_MSG_TYPES_WITH_PROPOSAL_ID

# See https://datatracker.ietf.org/doc/draft-ietf-cose-merkle-tree-proofs/

COSE_PHDR_VDP_LABEL = 396
COSE_PHDR_VDS_LABEL = 395
COSE_PHDR_VDS_CCF_LEDGER_SHA256 = 2
COSE_RECEIPT_INCLUSION_PROOF_LABEL = -1
COSE_RECEIPT_CONSISTENCY_PROOF_LABEL = -2

# See https://datatracker.ietf.org/doc/draft-birkholz-cose-receipts-ccf-profile/

CCF_PROOF_LEAF_LABEL = 1
CCF_PROOF_PATH_LABEL = 2

# See https://datatracker.ietf.org/doc/draft-ietf-scitt-receipts-ccf-profile/

CCF_CONSISTENCY_PROOF_ANCHOR_LABEL = 1
CCF_CONSISTENCY_PROOF_PATH_LABEL = 2
CCF_MAX_COMMIT_EVIDENCE_SIZE = 1024

# Pure ML-DSA COSE algorithms, see https://www.rfc-editor.org/rfc/rfc9964.html

COSE_ALG_ML_DSA_44 = -48
COSE_ALG_ML_DSA_65 = -49
COSE_ALG_ML_DSA_87 = -50

_MLDSA_PRIVATE_KEYS = (
    mldsa.MLDSA44PrivateKey,
    mldsa.MLDSA65PrivateKey,
    mldsa.MLDSA87PrivateKey,
)
_MLDSA_PUBLIC_KEYS = (
    mldsa.MLDSA44PublicKey,
    mldsa.MLDSA65PublicKey,
    mldsa.MLDSA87PublicKey,
)
_MLDSAPublicKey = (
    mldsa.MLDSA44PublicKey | mldsa.MLDSA65PublicKey | mldsa.MLDSA87PublicKey
)

# Digest algorithm and JSON Web Algorithm name for each supported COSE
# signature algorithm (RFC 9053, section 2.1).
_COSE_ALG_HASHES: dict[int, type[hashes.HashAlgorithm]] = {
    cwt.enums.COSEAlgs.ES256: hashes.SHA256,
    cwt.enums.COSEAlgs.ES384: hashes.SHA384,
    cwt.enums.COSEAlgs.ES512: hashes.SHA512,
}
_COSE_ALG_NAMES: dict[int, str] = {
    cwt.enums.COSEAlgs.ES256: "ES256",
    cwt.enums.COSEAlgs.ES384: "ES384",
    cwt.enums.COSEAlgs.ES512: "ES512",
}

_MAX_CBOR_DEPTH = 400
_COSE_SIGN1_TAG = cwt.const.COSE_TYPE_TO_TAG[cwt.COSETypes.SIGN1]

# Keep cbor2's semantic tags as tags rather than converting their values.
_CBOR2_SEMANTIC_TAGS = (
    *range(6),
    25,
    28,
    29,
    30,
    35,
    36,
    37,
    52,
    54,
    100,
    256,
    258,
    260,
    261,
    1004,
    43000,
    55799,
)


def _keep_tag(tag: int):
    def decode(value: Any, _immutable: bool) -> cbor2.CBORTag:
        return cbor2.CBORTag(tag, value)

    return decode


# Also keep COSE_Sign1 contents mutable instead of cbor2's immutable default.
_KEEP_TAGS = {tag: _keep_tag(tag) for tag in (*_CBOR2_SEMANTIC_TAGS, _COSE_SIGN1_TAG)}


def _contains_nan(value: Any) -> bool:
    """Return whether value is, or contains, a NaN."""
    if type(value) is float:
        return isnan(value)
    if type(value) is tuple:
        return any(_contains_nan(item) for item in cast(tuple[Any, ...], value))
    if isinstance(value, Mapping):
        items = cast(Mapping[Any, Any], value).items()
        return any(_contains_nan(k) or _contains_nan(v) for k, v in items)
    if type(value) is cbor2.CBORTag:
        return _contains_nan(value.value)
    return False


def _reject_nan_keys(value: Mapping[Any, Any], _immutable: bool) -> Mapping[Any, Any]:
    """Reject NaN map keys, which cbor2 does not compare as RFC 8949 requires.

    NaNs never compare equal in Python, and cbor2 quiets signaling NaNs when
    widening half and single precision floats, so the encoded significands
    needed to detect duplicate NaN keys are unavailable.
    """
    if any(_contains_nan(key) for key in value):
        raise ValueError("NaN map key")
    return value


def decode_cbor(encoded: bytes, *, name: str = "CBOR") -> Any:
    """Decode one complete CBOR item with a depth limit and preserved tags.

    Duplicate map keys and NaN keys are rejected. name identifies the input
    in decoding errors.
    """
    if type(encoded) is not bytes:
        raise ValueError("Encoded CBOR data must be bstr")
    stream = BytesIO(encoded)
    try:
        result = cbor2.CBORDecoder(
            stream,
            object_hook=_reject_nan_keys,
            semantic_decoders=_KEEP_TAGS,
            max_depth=_MAX_CBOR_DEPTH,
            allow_duplicate_keys=False,
        ).decode()
    except cbor2.CBORDecodeError as exc:
        cause = f" ({exc.__cause__})" if exc.__cause__ else ""
        raise ValueError(f"Invalid {name}: {exc}{cause}") from exc
    if stream.read(1):
        raise ValueError(f"Trailing data after {name}")
    return result


def default_algorithm_for_key(key: PublicKeyTypes) -> int:
    """
    Get the default algorithm for a given key, based on its
    type and parameters.
    """
    if isinstance(key, EllipticCurvePublicKey):
        if isinstance(key.curve, ec.SECP256R1):
            return cwt.enums.COSEAlgs.ES256
        elif isinstance(key.curve, ec.SECP384R1):
            return cwt.enums.COSEAlgs.ES384
        elif isinstance(key.curve, ec.SECP521R1):
            return cwt.enums.COSEAlgs.ES512
        else:
            raise NotImplementedError("unsupported curve")
    elif isinstance(key, mldsa.MLDSA44PublicKey):
        return COSE_ALG_ML_DSA_44
    elif isinstance(key, mldsa.MLDSA65PublicKey):
        return COSE_ALG_ML_DSA_65
    elif isinstance(key, mldsa.MLDSA87PublicKey):
        return COSE_ALG_ML_DSA_87
    else:
        raise NotImplementedError("unsupported key type")


def cert_fingerprint(cert_pem: Pem) -> bytes:
    """Return the hexadecimal SHA-256 certificate fingerprint as UTF-8 bytes."""
    cert = load_pem_x509_certificate(cert_pem.encode("ascii"))
    return cert.fingerprint(hashes.SHA256()).hex().encode("utf-8")


def key_fingerprint_from_cert(cert_pem: Pem) -> str:
    """Return the hexadecimal SHA-256 fingerprint of a certificate's public key."""
    cert = load_pem_x509_certificate(cert_pem.encode("ascii"))
    pub_key = cert.public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(pub_key).hexdigest()


def key_fingerprint_from_key(key_pem: Pem) -> str:
    """Return the hexadecimal SHA-256 fingerprint of a PEM public key."""
    key = load_pem_public_key(key_pem.encode("ascii"))
    pub_key = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(pub_key).hexdigest()


def _encode_protected_header(
    alg: int,
    kid: bytes,
    additional_protected_header: Mapping[Any, Any] | None = None,
) -> bytes:
    protected_header: dict[Any, Any] = {
        int(cwt.COSEHeaders.ALG): alg,
        int(cwt.COSEHeaders.KID): kid,
    }
    protected_header.update(additional_protected_header or {})
    protected_header = cwt.utils.sort_keys_for_deterministic_encoding(protected_header)
    return cbor2.dumps(protected_header)


def create_cose_sign1(
    payload: bytes,
    key_priv_pem: Pem,
    cert_pem: Pem | None = None,
    additional_protected_header: Mapping[Any, Any] | None = None,
    *,
    did_key: str | None = None,
) -> bytes:
    """Sign a request using its enrolled identity format for the protected kid."""
    _, kid = _signing_identity(cert_pem, did_key)
    priv_key = load_pem_private_key(key_priv_pem.encode("ascii"), password=None)
    if (
        did_key is not None
        and did_key_from_public_key(priv_key.public_key()) != did_key
    ):
        raise ValueError("Signing key does not match did_key")
    if isinstance(priv_key, _MLDSA_PRIVATE_KEYS):
        alg = default_algorithm_for_key(priv_key.public_key())
        phdr_encoded = _encode_protected_header(alg, kid, additional_protected_header)
        tbs = cbor2.dumps(["Signature1", phdr_encoded, b"", payload])
        sig = priv_key.sign(tbs)
        msg = cbor2.CBORTag(_COSE_SIGN1_TAG, [phdr_encoded, {}, payload, sig])
        return cbor2.dumps(msg)
    cose_ctx = cwt.COSE.new(alg_auto_inclusion=True, deterministic_header=True)
    cose_key = cwt.COSEKey.from_pem(key_priv_pem, kid=kid)
    # kid is passed explicitly in the protected header, because kid_auto_inclusion
    # sets the kid in the unprotected header
    phdr: dict[Any, Any] = {int(cwt.COSEHeaders.KID): kid}
    additional_header = additional_protected_header or {}
    phdr.update(additional_header)
    encoded = cose_ctx.encode_and_sign(
        payload, cose_key, protected=cwt.utils.ResolvedHeader(phdr)
    )
    if not isinstance(encoded, bytes):
        raise TypeError("Expected an encoded COSE Sign1 byte string")
    return encoded


def _signing_identity(
    cert_pem: Pem | None,
    did_key: str | None,
) -> tuple[CertificatePublicKeyTypes, bytes]:
    """Resolve a legacy certificate or a certificate-free enrolled DID."""
    if did_key is not None:
        if cert_pem is not None:
            raise ValueError("did_key must not be combined with cert_pem")
        return public_key_from_did_key(did_key), did_key.encode("ascii")
    if cert_pem is None:
        raise ValueError("A signing certificate or did_key is required")
    return (
        load_pem_x509_certificate(cert_pem.encode("ascii")).public_key(),
        cert_fingerprint(cert_pem),
    )


def _decode_base64url(data: str | bytes) -> bytes:
    """Decode padded or unpadded base64url data."""
    raw = data.encode("ascii") if isinstance(data, str) else data
    padding = b"=" * (-len(raw) % 4)
    return base64.urlsafe_b64decode(raw + padding)


def _compute_mldsa_external_mu(public_key: _MLDSAPublicKey, tbs: bytes) -> bytes:
    """Compute the 64-byte FIPS 204 Section 6.2 external mu for pure ML-DSA."""
    tr = hashlib.shake_256(public_key.public_bytes_raw()).digest(64)
    # FIPS 204 Section 5.2 pure ML-DSA domain separator (0x00) and empty
    # context length (0x00), as required by RFC 9964 COSE ML-DSA.
    return hashlib.shake_256(tr + b"\x00\x00" + tbs).digest(64)


def _prepare_ecdsa_sign1(alg: int, tbs: bytes) -> PreparedCoseSign1:
    digester = hashes.Hash(_COSE_ALG_HASHES[alg]())
    digester.update(tbs)
    digest = digester.finalize()
    return {"alg": _COSE_ALG_NAMES[alg], "value": base64.b64encode(digest).decode()}


def create_cose_sign1_prepare(
    payload: bytes,
    cert_pem: Pem | None = None,
    additional_protected_header: Mapping[Any, Any] | None = None,
    *,
    did_key: str | None = None,
) -> PreparedCoseSign1:
    """Prepare a digest and algorithm identifier for an external signer.

    Select the same identity, a certificate or a did_key, as the finish step.
    The digest is computed with the hash function of the signing algorithm
    implied by the identity's public key. Only ECDSA keys are supported; use
    ``create_cose_sign1_prepare_external`` for ML-DSA keys.
    """
    public_key, kid = _signing_identity(cert_pem, did_key)
    if _is_mldsa_key(public_key):
        raise NotImplementedError(
            "create_cose_sign1_prepare is not supported for ML-DSA keys; "
            "use create_cose_sign1_prepare_external instead"
        )
    alg = default_algorithm_for_key(public_key)
    phdr_encoded = _encode_protected_header(alg, kid, additional_protected_header)
    tbs = cbor2.dumps(["Signature1", phdr_encoded, b"", payload])
    return _prepare_ecdsa_sign1(alg, tbs)


def create_cose_sign1_prepare_external(
    payload: bytes,
    cert_pem: Pem | None = None,
    additional_protected_header: Mapping[Any, Any] | None = None,
    *,
    did_key: str | None = None,
) -> PreparedCoseSign1External:
    """Prepare an external-signer request payload for ECDSA or ML-DSA keys.

    Select the same identity, a certificate or a did_key, as the finish step.
    For ECDSA keys, returns ``{"alg": ..., "value": ...}`` containing the
    pre-hashed COSE Sig_structure digest. For ML-DSA keys, returns
    ``{"external_mu": ...}`` containing the unpadded base64url-encoded 64-byte
    FIPS 204 Section 6.2 mu value for pure ML-DSA (empty context, RFC 9964).
    """
    public_key, kid = _signing_identity(cert_pem, did_key)
    alg = default_algorithm_for_key(public_key)
    phdr_encoded = _encode_protected_header(alg, kid, additional_protected_header)
    tbs = cbor2.dumps(["Signature1", phdr_encoded, b"", payload])

    if _is_mldsa_key(public_key):
        mu = _compute_mldsa_external_mu(public_key, tbs)
        return {
            "external_mu": base64.urlsafe_b64encode(mu).rstrip(b"=").decode("ascii")
        }
    return _prepare_ecdsa_sign1(alg, tbs)


def create_cose_sign1_finish(
    payload: bytes,
    cert_pem: Pem | None = None,
    signature: str | bytes | None = None,
    additional_protected_header: Mapping[Any, Any] | None = None,
    *,
    did_key: str | None = None,
) -> bytes:
    """Assemble an externally signed request with its enrolled identity format.

    Supports both ECDSA and ML-DSA keys, and accepts padded or unpadded
    base64url-encoded raw signatures.
    """
    public_key, kid = _signing_identity(cert_pem, did_key)
    alg = default_algorithm_for_key(public_key)
    if signature is None:
        raise ValueError("A signature is required")
    phdr_encoded = _encode_protected_header(alg, kid, additional_protected_header)

    sig = _decode_base64url(signature)
    msg = cbor2.CBORTag(
        _COSE_SIGN1_TAG,
        [phdr_encoded, {}, payload, sig],
    )
    return cbor2.dumps(msg)


def _verify_cose_sign1_with_public_key(
    public_key: PublicKeyTypes,
    kid: bytes,
    cose_sign1: bytes,
    payload: bytes | None = None,
) -> tuple[dict[str | int, Any], dict[str | int, Any], bytes]:
    if _is_mldsa_key(public_key):
        return verify_cose_sign1_mldsa(
            public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo),
            cose_sign1,
            payload,
            expected_kid=kid,
        )
    cose_ctx = cwt.COSE.new()
    key_pem = public_key.public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    cose_key = cwt.COSEKey.from_pem(key_pem, kid=kid)
    return cose_ctx.decode_with_headers(cose_sign1, cose_key, detached_payload=payload)


def verify_cose_sign1_with_cert(
    certificate: bytes,
    cose_sign1: bytes,
    use_key: bool = True,
    payload: bytes | None = None,
) -> tuple[dict[str | int, Any], dict[str | int, Any], bytes]:
    """Verify a COSE Sign1 message and return its headers and payload."""
    cert_pem = certificate.decode()
    public_key = load_pem_x509_certificate(cert_pem.encode("ascii")).public_key()
    kid = (
        key_fingerprint_from_cert(cert_pem).encode("ascii")
        if use_key
        else cert_fingerprint(cert_pem)
    )
    return _verify_cose_sign1_with_public_key(public_key, kid, cose_sign1, payload)


def _is_mldsa_key(key: PublicKeyTypes) -> TypeGuard[_MLDSAPublicKey]:
    """Return whether key is an ML-DSA public key."""
    return isinstance(key, _MLDSA_PUBLIC_KEYS)


def verify_cose_sign1_mldsa(
    spki_der: bytes,
    cose_sign1: bytes,
    payload: bytes | None = None,
    *,
    expected_kid: bytes | None = None,
) -> tuple[dict[str | int, Any], dict[str | int, Any], bytes]:
    """Verify an ML-DSA (RFC 9964) COSE Sign1 message with a DER public key,
    and return its headers and payload.

    When ``expected_kid`` is omitted, any present ``kid`` header must match
    the SHA-256 hex digest of ``spki_der`` (ASCII-encoded).
    """
    key = load_der_public_key(spki_der)
    if not isinstance(key, _MLDSA_PUBLIC_KEYS):
        raise TypeError("Key is not an ML-DSA public key")
    alg = default_algorithm_for_key(key)

    message = decode_cbor(cose_sign1, name="COSE Sign1 CBOR")
    if type(message) is not cbor2.CBORTag or message.tag != _COSE_SIGN1_TAG:
        raise ValueError("Message must be a tagged four-element COSE Sign1 message")
    elements = cast(list[Any], message.value)
    if type(elements) is not list or len(elements) != 4:
        raise ValueError("Message must be a tagged four-element COSE Sign1 message")
    phdr_bytes, uhdr, message_payload, signature = elements
    if type(phdr_bytes) is not bytes or type(signature) is not bytes:
        raise ValueError("Protected header and signature must be bstr")
    protected = cast(
        dict[str | int, Any], decode_cbor(phdr_bytes, name="protected header CBOR")
    )
    if type(protected) is not dict:
        raise ValueError("Protected header must be a map")
    unprotected = cast(dict[str | int, Any], uhdr)
    if type(unprotected) is not dict:
        raise ValueError("Unprotected header must be a map")

    if protected.get(int(cwt.COSEHeaders.ALG)) != alg:
        raise ValueError(f"Protected alg must be {alg} for this ML-DSA key")
    kid = protected.get(
        int(cwt.COSEHeaders.KID), unprotected.get(int(cwt.COSEHeaders.KID))
    )
    if expected_kid is None:
        expected_kid = (
            hashlib.sha256(
                key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
            )
            .hexdigest()
            .encode("ascii")
        )
    if kid is not None and kid != expected_kid:
        raise ValueError(f"Message is not signed by the expected key {expected_kid!r}")

    if payload is None:
        if type(message_payload) is not bytes:
            raise ValueError("Payload is detached")
        payload = message_payload
    elif message_payload is not None:
        raise ValueError("Payload must be detached (nil)")

    to_be_signed = cbor2.dumps(["Signature1", phdr_bytes, b"", payload])
    try:
        key.verify(signature, to_be_signed)
    except InvalidSignature as exc:
        raise ValueError("ML-DSA signature verification failed") from exc
    return protected, unprotected, payload


def verify_cose_sign1_with_key(
    key: bytes, cose_sign1: bytes, payload: bytes | None = None
) -> tuple[dict[str | int, Any], dict[str | int, Any], bytes]:
    """Verify a COSE Sign1 message using a PEM public key."""
    public_key = load_pem_public_key(key)
    kid = key_fingerprint_from_key(key.decode()).encode("ascii")
    return _verify_cose_sign1_with_public_key(public_key, kid, cose_sign1, payload)


def verify_cose_sign1_with_did_key(
    did_key: str,
    cose_sign1: bytes,
    payload: bytes | None = None,
) -> tuple[dict[str | int, Any], dict[str | int, Any], bytes]:
    """Verify a COSE Sign1 message signed by a did:key identity."""
    public_key = public_key_from_did_key(did_key)
    return _verify_cose_sign1_with_public_key(
        public_key, did_key.encode("ascii"), cose_sign1, payload
    )


_SIGN_DESCRIPTION = """Create and sign a COSE Sign1 message for CCF governance

Note that this tool writes binary COSE Sign1 to standard output.

This is done intentionally to facilitate passing the output directly to curl,
without having to create and read a temporary file on disk. For example:

ccf_cose_sign1 --content ... | curl http://... -H 'Content-Type: application/cose' --data-binary @-
"""

_PREPARE_DESCRIPTION = """Create the pre-hashed, to-be-signed digest for a CCF governance COSE Sign1 message.

This is a partial version of ccf_cose_sign1, modified for the purposes of offline signing, for example with AKV.

Unlike ccf_cose_sign1, this does not take a signing key, but returns a JSON object containing a signing algorithm,
and a base64-encoded digest. This can be passed directly to AKV for signing. Only ECDSA keys are supported.
"""

_FINISH_DESCRIPTION = """Create a COSE Sign1 message for CCF governance with an externally provided signature.

Note that this tool writes binary COSE Sign1 to standard output.

This is done intentionally to facilitate passing the output directly to curl,
without having to create and read a temporary file on disk. For example:

ccf_cose_sign1_finish --content ... | curl http://... -H 'Content-Type: application/cose' --data-binary @-

Only ECDSA keys are supported.
"""


def _common_parser(description: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=description,
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        "--content",
        help="Path to content file, or '-' for stdin",
        type=str,
        required=True,
    )
    identity = parser.add_mutually_exclusive_group(required=True)
    identity.add_argument(
        "--signing-cert",
        help="Path to legacy signing certificate, PEM-encoded",
        type=str,
    )
    identity.add_argument("--signing-did-key", help="Enrolled base58-btc did:key")
    parser.add_argument(
        "--ccf-gov-msg-type",
        help="ccf.gov.msg.type protected header",
        choices=GOV_MSG_TYPES,
        type=str,
        required=True,
    )
    parser.add_argument(
        "--ccf-gov-msg-proposal-id",
        "--ccf-gov-msg-proposal_id",
        help="ccf.gov.msg.proposal_id protected header",
        type=str,
    )
    parser.add_argument(
        "--ccf-gov-msg-created-at",
        "--ccf-gov-msg-created_at",
        help="ccf.gov.msg.created_at protected header",
        required=True,
    )
    return parser


def _sign_parser():
    parser = _common_parser(_SIGN_DESCRIPTION)
    parser.add_argument(
        "--signing-key",
        help="Path to signing key, PEM-encoded",
        type=str,
        required=True,
    )
    return parser


def _finish_parser():
    parser = _common_parser(_FINISH_DESCRIPTION)
    parser.add_argument(
        "--signature",
        help='Path to JSON file with a "value" field containing a raw signature, base64-encoded',
        type=str,
        required=True,
    )
    return parser


def _prepare_parser():
    return _common_parser(_PREPARE_DESCRIPTION)


def sign_cli():
    args = _sign_parser().parse_args()

    if args.ccf_gov_msg_type in GOV_MSG_TYPES_WITH_PROPOSAL_ID:
        assert (
            args.ccf_gov_msg_proposal_id is not None
        ), f"Message type {args.ccf_gov_msg_type} requires a proposal id"

    with (
        open(args.content, "rb") if args.content != "-" else sys.stdin.buffer
    ) as content_:
        content = content_.read()

    with open(args.signing_key, "r", encoding="utf-8") as signing_key_:
        signing_key = signing_key_.read()

    signing_cert = None
    if args.signing_cert:
        with open(args.signing_cert, "r", encoding="utf-8") as signing_cert_:
            signing_cert = signing_cert_.read()

    protected_header = {"ccf.gov.msg.type": args.ccf_gov_msg_type}
    if args.ccf_gov_msg_proposal_id:
        protected_header["ccf.gov.msg.proposal_id"] = args.ccf_gov_msg_proposal_id

    created_at = datetime.fromisoformat(args.ccf_gov_msg_created_at)
    protected_header["ccf.gov.msg.created_at"] = int(created_at.timestamp())

    cose_sign1 = create_cose_sign1(
        content,
        signing_key,
        signing_cert,
        protected_header,
        did_key=args.signing_did_key,
    )
    sys.stdout.buffer.write(cose_sign1)


def prepare_cli():
    args = _prepare_parser().parse_args()

    if args.ccf_gov_msg_type in GOV_MSG_TYPES_WITH_PROPOSAL_ID:
        assert (
            args.ccf_gov_msg_proposal_id is not None
        ), f"Message type {args.ccf_gov_msg_type} requires a proposal id"

    with (
        open(args.content, "rb") if args.content != "-" else sys.stdin.buffer
    ) as content_:
        content = content_.read()

    signing_cert = None
    if args.signing_cert:
        with open(args.signing_cert, "r", encoding="utf-8") as signing_cert_:
            signing_cert = signing_cert_.read()

    protected_header = {"ccf.gov.msg.type": args.ccf_gov_msg_type}
    if args.ccf_gov_msg_proposal_id:
        protected_header["ccf.gov.msg.proposal_id"] = args.ccf_gov_msg_proposal_id

    created_at = datetime.fromisoformat(args.ccf_gov_msg_created_at)
    protected_header["ccf.gov.msg.created_at"] = int(created_at.timestamp())

    digest = create_cose_sign1_prepare(
        content,
        signing_cert,
        protected_header,
        did_key=args.signing_did_key,
    )
    json.dump(digest, sys.stdout)


def finish_cli():
    args = _finish_parser().parse_args()

    if args.ccf_gov_msg_type in GOV_MSG_TYPES_WITH_PROPOSAL_ID:
        assert (
            args.ccf_gov_msg_proposal_id is not None
        ), f"Message type {args.ccf_gov_msg_type} requires a proposal id"

    with (
        open(args.content, "rb") if args.content != "-" else sys.stdin.buffer
    ) as content_:
        content = content_.read()

    signing_cert = None
    if args.signing_cert:
        with open(args.signing_cert, "r", encoding="utf-8") as signing_cert_:
            signing_cert = signing_cert_.read()

    with open(args.signature, "r", encoding="utf-8") as signature_:
        signature = json.load(signature_)["value"]

    protected_header = {"ccf.gov.msg.type": args.ccf_gov_msg_type}
    if args.ccf_gov_msg_proposal_id:
        protected_header["ccf.gov.msg.proposal_id"] = args.ccf_gov_msg_proposal_id

    created_at = datetime.fromisoformat(args.ccf_gov_msg_created_at)
    protected_header["ccf.gov.msg.created_at"] = int(created_at.timestamp())

    cose_sign1 = create_cose_sign1_finish(
        content,
        signing_cert,
        signature,
        protected_header,
        did_key=args.signing_did_key,
    )
    sys.stdout.buffer.write(cose_sign1)
