Cryptography API
================

For convenience, CCF provides access to commonly used cryptographic primitives to applications.

.. note:: This page describes the C++ API. For the API for TypeScript/JavaScript applications, see :typedoc-module:`ccf-app/crypto` .

Hashing
-------

.. doxygenfunction:: ccf::crypto::sha256(const std::vector<uint8_t> &data)
  :project: CCF

.. doxygenfunction:: ccf::crypto::hmac(MDType, const std::span<const uint8_t>&, const std::span<const uint8_t>&)
  :project: CCF

.. doxygenClass:: ccf::crypto::HashProvider
  :project: CCF
  :members:

.. doxygenfunction:: ccf::crypto::make_hash_provider
  :project: CCF


Asymmetric Keys
-----------------------

CCF supports EC, RSA, Ed25519, X25519 and ML-DSA keys.
To generate a new EC or RSA key pair, use :cpp:func:`ECKeyPairPtr ccf::crypto::make_ec_key_pair(CurveID)` or :cpp:func:`RSAKeyPairPtr ccf::crypto::make_rsa_key_pair(size_t, size_t)`.

.. doxygenclass:: ccf::crypto::ECPublicKey
  :project: CCF
  :members:

.. doxygenclass:: ccf::crypto::ECKeyPair
  :project: CCF
  :members:

.. doxygenclass:: ccf::crypto::RSAPublicKey
  :project: CCF
  :members:

.. doxygenclass:: ccf::crypto::RSAKeyPair
  :project: CCF
  :members:

.. doxygenenum:: ccf::crypto::CurveID
  :project: CCF

.. doxygenfunction:: ccf::crypto::make_ec_key_pair(CurveID)
  :project: CCF

.. doxygenfunction:: ccf::crypto::make_ec_key_pair(const Pem&)
  :project: CCF

.. doxygenfunction:: ccf::crypto::make_rsa_key_pair(size_t, size_t)
  :project: CCF

Importing private keys
~~~~~~~~~~~~~~~~~~~~~~

The following checks apply when importing private keys from PEM or JWK, including through the corresponding ``ccf.crypto`` JavaScript functions.

- EC public and private components must match.
- ``make_eddsa_key_pair`` and ``make_eddsa_public_key`` accept only Ed25519 and X25519 keys.
  A private JWK's ``x`` must match the public key derived from ``d``.
  Only Ed25519 supports signing and signature verification.
- ``make_rsa_key_pair`` requires the two-factor RSA form and a modulus ``n`` of at most 16384 bits.
  Each JWK component is limited to 2732 base64url characters, the padded length of a 16384-bit integer.
  The remaining components must be positive and less than ``n``.
  The factors ``p`` and ``q`` and the public exponent ``e`` must be odd and greater than one.
  The product of the factors must equal ``n``, and the private exponent ``d`` and CRT parameters ``dp``, ``dq`` and ``qi`` must be consistent with the factors and ``e``.

RSA import checks component consistency, not the primality of the factors.
For signatures, prefer EC or ML-DSA keys to RSA keys.

ML-DSA Signing Keys
~~~~~~~~~~~~~~~~~~~

CCF supports ML-DSA (FIPS 204) keys with OpenSSL 3.5 or newer; public keys are held in MLDSAPublicKey objects and private keys in MLDSAKeyPair objects. Signatures are pure ML-DSA over the message, with an optional context string of at most 255 bytes.
Private keys are exported in plaintext, so callers are responsible for protecting the returned buffers.

.. doxygenclass:: ccf::crypto::MLDSAPublicKey
  :project: CCF
  :members:

.. doxygenclass:: ccf::crypto::MLDSAKeyPair
  :project: CCF
  :members:

.. doxygenenum:: ccf::crypto::MLDSAParameterSet
  :project: CCF

.. doxygenfunction:: ccf::crypto::make_mldsa_key_pair(MLDSAParameterSet)
  :project: CCF

.. doxygenfunction:: ccf::crypto::make_mldsa_key_pair(const Pem&, MLDSAParameterSet)
  :project: CCF

.. doxygenfunction:: ccf::crypto::make_mldsa_public_key(const Pem&, MLDSAParameterSet)
  :project: CCF

.. doxygenfunction:: ccf::crypto::make_mldsa_public_key_from_raw
  :project: CCF

Symmetric Keys
--------------------

Currently, only AES-GCM is supported for symmetric encryption. New keys are generated via :cpp:func:`ccf::crypto::Entropy::random`

.. doxygenclass:: ccf::crypto::Entropy
  :project: CCF
  :members:

Signatures
------------

Verification of signatures is supported via the :cpp:class:`Verifier` class.

.. doxygenclass:: ccf::crypto::Verifier
  :project: CCF
  :members:

COSE Keys
---------

EC2 (P-256, P-384 or P-521), OKP (Ed25519), RSA and AKP (ML-DSA, RFC 9964) public keys can be held as COSE_Keys (RFC 9052), which are parsed, validated and encoded by :cpp:class:`ccf::crypto::COSEKey`, and verify COSE_Sign1 signatures through a verifier made by :cpp:func:`ccf::crypto::make_cose_verifier_from_key`.

.. doxygenclass:: ccf::crypto::COSEKey
  :project: CCF
  :members:

.. doxygenenum:: ccf::crypto::COSEKeyType
  :project: CCF

.. doxygenfunction:: ccf::crypto::make_cose_verifier_from_key(const COSEKey&)
  :project: CCF

An application that has already parsed a certificate with OpenSSL, for example to validate its chain, can take its key without parsing the certificate again.

.. doxygenfunction:: ccf::crypto::OpenSSL::cose_key_from_x509
  :project: CCF


Key Wrapping
------------

PKCS11 2.1.8 CKM_RSA_PKCS_OAEP

.. doxygenfunction:: ccf::crypto::ckm_rsa_pkcs_oaep_wrap(RSAPublicKeyPtr, const std::vector<uint8_t>&, const std::optional<std::vector<uint8_t>>&)
  :project: CCF

.. doxygenfunction:: ccf::crypto::ckm_rsa_pkcs_oaep_wrap(const Pem&, const std::vector<uint8_t>&, const std::optional<std::vector<uint8_t>>&)
  :project: CCF

.. doxygenfunction:: ccf::crypto::ckm_rsa_pkcs_oaep_unwrap(RSAKeyPairPtr, const std::vector<uint8_t>&, const std::optional<std::vector<uint8_t>>&)
  :project: CCF

.. doxygenfunction:: ccf::crypto::ckm_rsa_pkcs_oaep_unwrap(const Pem&, const std::vector<uint8_t>&, const std::optional<std::vector<uint8_t>>&)
  :project: CCF

PKCS11 2.14.3 CKM_AES_KEY_WRAP_PAD (RFC 5649)

.. doxygenfunction:: ccf::crypto::ckm_aes_key_wrap_pad
  :project: CCF

.. doxygenfunction:: ccf::crypto::ckm_aes_key_unwrap_pad
  :project: CCF

PKCS11 2.1.21 CKM_RSA_AES_KEY_WRAP

.. doxygenfunction:: ccf::crypto::ckm_rsa_aes_key_wrap(size_t, RSAPublicKeyPtr, const std::vector<uint8_t>&, const std::optional<std::vector<uint8_t>>&)
  :project: CCF

.. doxygenfunction:: ccf::crypto::ckm_rsa_aes_key_wrap(size_t, const Pem&, const std::vector<uint8_t>&, const std::optional<std::vector<uint8_t>>&)
  :project: CCF

.. doxygenfunction:: ccf::crypto::ckm_rsa_aes_key_unwrap(RSAKeyPairPtr, const std::vector<uint8_t>&, const std::optional<std::vector<uint8_t>>&)
  :project: CCF

.. doxygenfunction:: ccf::crypto::ckm_rsa_aes_key_unwrap(const Pem&, const std::vector<uint8_t>&, const std::optional<std::vector<uint8_t>>&)
  :project: CCF