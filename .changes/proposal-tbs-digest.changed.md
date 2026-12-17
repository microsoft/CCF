Governance proposal IDs and replay checks now use the COSE Sign1 bytes to be signed rather than the signature, so re-signing an identical request no longer makes it distinct.
See [governance command idempotence](doc/use_apps/issue_commands.rst#idempotence) for how to intentionally repeat a proposal.
