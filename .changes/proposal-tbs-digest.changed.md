Governance proposal IDs and [replay checks](doc/use_apps/issue_commands.rst#idempotence) now use the COSE Sign1 bytes to be signed, so re-signing an identical request no longer makes it distinct.
This replay protection does not cover re-signed requests for which an older primary recorded only the signature digest.
