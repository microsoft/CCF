Governance proposal IDs and replay checks now use the COSE Sign1 bytes to be signed rather than the signature, so re-signing an identical request no longer makes it distinct.
See [proposal replay protection](doc/releases/migration_7_x_to_8_x.rst#proposal-replay-protection) for the first proposal after an upgrade.
