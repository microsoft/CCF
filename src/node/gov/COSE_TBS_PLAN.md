# Implementation plan: COSE TBS for proposal IDs and replay protection

Use the exact bytes signed by a member, rather than the signature bytes, to identify a proposal request ([#4407](https://github.com/microsoft/CCF/issues/4407)).
Two independently generated signatures over the same COSE Sign1 to-be-signed (TBS) bytes should count as one request within the replay window.
Changing the protected headers or payload changes the request, even if the proposal JSON is semantically equivalent.

## Digest and storage

Compute `request_digest = SHA256(TBS)` and `proposal_id = hex(SHA256(root_at_read || request_digest))`, concatenating the raw digest bytes.
Keep the existing binding to ledger state and leave previously issued proposal IDs unchanged.

Both public maps store proposal IDs as values and use the same key format: a 10-digit, zero-padded `created_at` timestamp, a colon and a hex-encoded digest.

- `public:ccf.gov.cose_recent_proposals` (legacy): `created_at:SHA256(signature)`
- `public:ccf.gov.cose_recent_proposals_v2` (v2): `created_at:SHA256(TBS)`

Never store signature digests in v2 or reconstruct historical TBS bytes.
Infer the operating mode from the contents of the two maps, not their physical existence.

## Rollout

| State before proposal creation | Transition 7.0.x primary | 8.0 primary        |
| ------------------------------ | ------------------------ | ------------------ |
| Both empty                     | Initialise both          | Initialise v2 only |
| Legacy populated, v2 empty     | Maintain both            | Cut over           |
| Both populated                 | Maintain both            | Cut over           |
| Legacy empty, v2 populated     | Use v2 only              | Use v2 only        |

### 7.0.x: introduce dual indexing

Use the TBS digest for new proposal IDs in both modes.
While maintaining both maps, check both digests for duplicates and write both entries atomically with the same proposal ID.
Keep the legacy window authoritative for the median, membership and eviction so that each proposal counts once.
Earlier 7.0.x primaries update only the legacy map, so ignore stale v2 entries before duplicate checks and prune them by proposal ID on successful writes.
Remove corresponding v2 entries when evicting legacy entries, including when timestamps tie.

Once only v2 is populated, use it for all replay checks and eviction.
A transition 7.0.x primary must never recreate the legacy window after cutover.

### 8.0: cut over on the first successful proposal

If the legacy window is non-empty, perform the following in the proposal creation transaction:

1. Find the maximum `created_at` across both windows before changing either map.
2. Require the incoming `created_at` to be **strictly greater** than this maximum.
   Otherwise return `ProposalCreatedTooLongAgo` and report the exclusive lower bound.
3. Clear both maps and insert only the incoming proposal into v2.

Commit the reset only if proposal creation succeeds.
Rejection or rollback must leave both windows unchanged, so the next attempt still performs the cutover.
Do not wait for complete v2 coverage.

The sole v2 entry sets the new median above every timestamp in either previous window.
This rules out replays of those requests even when their TBS digests were never recorded.
Equality at cutover would not suffice because normal validation accepts timestamps equal to the median.
Resume the existing median rule and configured window size immediately after cutover.

No governance action, migration marker or additional version check is required.
Rely on the [release policy](../../../doc/releases/release_policy.rst) for compatibility between the final 7.0.x patch and 8.0.0.
Members are responsible for sensible timestamps and operators for sufficient transaction capacity.

## Implementation sequence

1. **Main, then backport to 7.x:** Reuse the TBS already built in [COSE verification](../../crypto/openssl/cose_verifier.cpp) from the original protected header bytes, empty external AAD and payload.
   Pass its SHA-256 digest through [member authentication](../../endpoints/authentication/cose_auth.cpp) only after successful verification, without breaking existing verifier callers or hashing unrelated requests.
2. **Main, then backport to 7.x:** Define v2 alongside the [legacy map](../../service/tables/governance_history.h) and update [proposal creation and replay checks](handlers/proposals.h) to support both 7.0.x modes.
3. **Main only:** Implement the 8.0 cutover and v2-only initialisation for new services.
4. **With each release:** Update the [audit map reference](../../../doc/audit/builtin_maps.rst), [request signing documentation](../../../doc/use_apps/issue_commands.rst), [ledger reader](../../../python/src/ccf/read_ledger.py) and release notes.
   Explain the one-time timestamp requirement in the [8.0 migration guide](../../../doc/releases/migration_7_x_to_8_x.rst).

## Acceptance tests

- **Digest and identity:** Check the exact TBS against independent fixtures, including non-canonical protected header bytes.
  Verify that different valid signatures over the same TBS yield the same ID at a fixed root, while changing the root changes the ID.
  Cover ECDSA and ML-DSA where supported.
- **[Governance replay](../../../tests/governance_js.py):** Test exact retries and independently signed duplicates, distinct proposers or timestamps, equal timestamps, eviction and window resizing.
  Include window sizes 1, 100 and 10,000.
- **[Live upgrades](../../../tests/lts_compatibility.py):** Exercise an older 7.0.x primary evicting entries during dual indexing, incomplete v2 coverage at cutover and leadership returning to transition 7.0.x afterwards.
  Verify that the legacy window stays empty after cutover.
- **Cutover boundary:** Put the maximum timestamp in each map in turn.
  Reject timestamps below or equal to it without changing either map, then accept a proposal one second later and verify that only its v2 entry remains.
  Confirm that pre-cutover requests are too old and a distinct request at the new median is accepted.
- **Recovery and rollback:** Test fresh services, legacy-only and dual-index snapshots, rollback of the cutover transaction and recovery after cutover.
  Verify that the recovered map contents select the correct mode without a separate marker.
