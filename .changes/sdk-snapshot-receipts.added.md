`ccf.ledger.Snapshot` now also accepts snapshots carrying one COSE receipt per service signing identity, as a CBOR map from identity type to COSE receipt, verifies each of them, and returns them from the new `get_receipts()`.
`ccf.signatures.IdentityType` and `ccf.receipt.verify_cose_with_root`, which also returns the signed root of a receipt, are added.
