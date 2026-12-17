Governance proposal IDs now use the COSE Sign1 bytes to be signed, and upgraded primaries [reject re-signed requests](doc/use_apps/issue_commands.rst#idempotence) when the v2 replay window contains the corresponding digest.
Older primaries check and record only signature digests, so they ignore v2 entries and leave no v2 record for upgraded primaries to check.
