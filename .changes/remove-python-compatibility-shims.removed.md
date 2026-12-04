Removed the deprecated `ccf.cose.verify_receipt` function and `ccf.ledger` signature compatibility re-exports.
Use [`ccf.receipt.verify_cose`](doc/use_apps/verify_tx.rst#cose-receipt-verification) and `ccf.signatures` for the replacements; see the [7.x to 8.x migration guide](doc/releases/migration_7_x_to_8_x.rst#removed-deprecated-python-sdk-compatibility-apis).
