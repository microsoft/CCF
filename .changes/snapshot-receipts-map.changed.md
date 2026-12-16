Nodes now accept snapshots whose receipts are a CBOR map from identity type to COSE receipt, as written by 8.x: they verify the `CLASSICAL` receipt (key `0`) as before and ignore any other.
