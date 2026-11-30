JWT Authentication
==================

JWT (`JSON Web Token <https://datatracker.ietf.org/doc/html/rfc7519>`_) bearer authentication allows to use an external identity provider (IdP) such as the `Microsoft Identity Platform <https://aka.ms/IdentityPlatform>`_ for user authentication in CCF.

Once the user has acquired a token from an IdP supported by the app, they can include it in HTTP requests in the ``Authorization`` header as `bearer token <https://datatracker.ietf.org/doc/html/rfc6750>`_.
The CCF app validates the token and can then use the user identity and other claims embedded in the token. Tokens must contain a valid Expiration Time (exp) claim and may contain a Not Before (nbf) claim. If ``exp`` is missing, or the current time (set on the executing node by the untrusted host) is outside the range expressed by the time claims that are present, then CCF will return an error and not allow this token to be used for authentication.

CCF provides support for managing public token signing keys and using those to validate tokens.

Setting up a token issuer with manual key refresh
-------------------------------------------------

Before adding public token signing keys to a running CCF network, the IdP has to be stored as token issuer with a ``set_jwt_issuer`` proposal:

.. code-block:: json

    {
      "actions": [
        {
          "name": "set_jwt_issuer",
          "args": {
            "issuer": "https://my.issuer",
            "auto_refresh": false
          }
        }
      ]
    }

The ``issuer`` field is an arbitrary identifier and should be used during token validation to differentiate between multiple issuers.

After this proposal is accepted, signing keys for an issuer can be updated with a ``set_jwt_public_signing_keys`` proposal:

.. code-block:: bash

    {
      "actions": [
        {
          "name": "set_jwt_public_signing_keys",
          "args": {
            "issuer": "https://my.issuer",
            "jwks": {
              "keys": [
                {
                  "kty": "RSA",
                  "kid": "my_kid",
                  "x5c": [
                    "MIICrDCCAZSgAwIBAgIUcj2cyqhj1U8XzZ0gvV1sF4e4vtowDQYJKoZIhvcNAQELBQAwEDEOMAwGA1UEAwwFZHVtbXkwHhcNMjIwMTEyMTM0MzMzWhcNMjIwMTIyMTM0MzMzWjAQMQ4wDAYDVQQDDAVkdW1teTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAK/RrDSau3y4uI0AMKRfeC/aflZ7LfqFeaWOrj3WrDd1lWIJNJfXw4yrjyLq/NxDPF/3Rk4JBA4FPxUuQ2gwiLaZr9/OJjG2e+1sT9Sj243IC4tKvm8ilUtbgx9f9GvyoP5UhnZHa3GQ2MnRpTtzOq2u+XhjrQBfadGEVjUCpbwRaV7vTUr2WZQ/e1HbLFg0vdApP/U2Z/p5LUyRooLIu12mgMFZAd8zYWXsHGx+D4F8DeRpuPDrF5CKOeA2HvhIeYy+kKMhSuE2wBn3lHtTstZfoJoJJuDPwr5F58jlBHBdRL7BtfB2O8jK5iPNb3bZnyAgQ4xJVr/4wUcbeI7SA28CAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAXlso7E6vqH0W9w3jMrtIWJiZWZi1O+JQ3TkcVX0qTHHQRSjFyY+wjjL11ERZqz2XnrfQZDQdlpB4g7EXh24lN7QE5XuxN6gfRVDPVrY8+mg5qXBW6yz70Kgt7iuy5QjTOMU3GjqYBjObcXBqp+/p6mU0cTFHSt7xQjK2XI1AdOuxeAtUsko6+pvMwZus2RARzJurSAuWh4mU2ozALmUlAD+looOsvqui4s6CNUUakfSUlDj5drnYOHqqrRXDVonzDCDJgN/ZJubwFkTmZ1Urr5OTR5/WdC9G69RU27eqyRFuWlCafy8+hwyo6sZykDJpa6FBbeXWfm7s8Sj77y0Gdg=="
                  ]
                }
              ]
            }
          }
        }
      ]
    }

The ``"jwks"`` field contains the signing keys as a JWKS (`JSON Web Key Set <https://datatracker.ietf.org/doc/html/rfc7517>`_) document.

Setting up a token issuer with automatic key refresh
----------------------------------------------------

Most IdPs follow the OpenID Connect Discovery specification and publish their public token signing keys at a well-known location.
In such cases, token issuers in CCF can be configured to automatically refresh their keys.

The following extra conditions must be true compared to setting up an issuer with manual key refresh:

- The ``issuer`` must be an OpenID Connect issuer URL, for example ``https://login.microsoftonline.com/common/v2.0``. During auto-refresh, the keys are fetched from that URL by appending ``/.well-known/openid-configuration``.
- The certificate presented by the issuer URL must be trusted by the system trust store used by the CCF node so that the TLS connection to the IdP can be validated during key refresh.

The issuer can be created with auto-refresh enabled:

.. code-block:: json

    {
      "actions": [
        {
          "name": "set_jwt_issuer",
          "args": {
            "issuer": "https://login.microsoftonline.com/common/v2.0",
            "auto_refresh": true
          }
        }
      ]
    }

.. note::

    The key refresh interval is set via the ``jwt.key_refresh_interval`` configuration entry, where the default is 30 min (1800 seconds).
    Failed refreshes are retried after the lesser of 5 seconds and the configured interval, with exponential backoff capped at the configured interval.
    The maximum response body size accepted when fetching OpenID metadata and JWKS is set via ``jwt.key_refresh_max_response_size``, where the default is 1 MB.
    If auto-refresh fails with a TLS certificate verification error, make sure the IdP's issuing root CA is installed in the trust store used by the CCF node.
    Alternatively, point the node process at a PEM bundle with the ``SSL_CERT_FILE`` environment variable, or at a directory of hashed certificates with ``SSL_CERT_DIR``.
    Setting either variable replaces the compiled-in default trust store and disables the unset counterpart, so the configured file or directory (or both, if both are set) must contain all roots the node needs.

    To restrict an issuer to a subset of the roots in the node's trust store (for example, to isolate private CAs across issuers), pass ``ca_cert_fingerprints`` in ``set_jwt_issuer`` as a non-empty list of 64-character lowercase hex SHA-256 certificate fingerprints.
    Only matching roots loaded from the node's trust store at startup are trusted for that issuer's OpenID discovery and JWKS requests; if none match, refresh fails closed.
    Note that any issuer without ``ca_cert_fingerprints`` trusts all roots in the node's trust store, so when private CAs are added alongside public roots, either pin other issuers with ``ca_cert_fingerprints`` as well or constrain private CAs with X.509 Name Constraints.

    Set these overrides only at node startup, and keep the configured paths and the CA material they point to immutable for the lifetime of the node process.
    CCF does not guarantee that a running node will reload its trust store.
    To change the trusted roots, restart the node with the updated trust store.

    For confidential containers, follow the :ref:`snp-outbound-tls-trust` guidance before allowing either override.
    For existing services, see :ref:`releases/migration_7_x_to_8_x:Outbound TLS Trust` before starting the rolling upgrade.

Removing a token issuer
-----------------------

If an issuer should not be used anymore, then a ``remove_jwt_issuer`` proposal can be used to remove both the issuer and its signing keys:

.. code-block:: bash

    {
      "actions": [
        {
          "name": "remove_jwt_issuer",
          "args": {
            "issuer": "https://login.microsoftonline.com/common/v2.0"
          }
        }
      ]
    }

Validating tokens
-----------------

Validating a token means checking its format, signature, and IdP- and app-specific claims. See :ccf_repo:`tests/js-authentication/src/endpoints.js` for an example on how to do this in TypeScript.

Token signing keys are stored in the ``public:ccf.gov.jwt.public_signing_keys_metadata_v2`` kv map. The key is the key ID, matching the ``kid`` field in the token header, and the value is a list of metadata objects containing the public key, issuer, and optional constraint.

Parsed signing keys are cached per thread, shared across JWT authentication policies on that thread, with at most 10 keys per thread.
Signature verification does not take a shared cache lock.
The cache is keyed by the public key DER read from the transaction, so key rotation and removal still take effect even if an old key remains cached.

Extracting JWT metrics
----------------------

CCF tracks JWT key auto-refresh attempts and successes.
This can be used to identify errors, for example when the number of attempts doesn't match the number of successes.
For each issuer that has auto-refresh enabled, CCF tracks an attempt for each try, and eventually a success, if the update completes.

Operators can query those numbers via the :http:GET:`/node/jwt_keys/refresh/metrics` endpoint.
