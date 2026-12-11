Nodes, `ccf.ledger.Snapshot` and `read_ledger.py --snapshot` now also accept snapshots whose receipt segment is a CBOR map from service identity type to COSE receipt, as written by later releases, verifying its receipt of the classical service identity.
See [snapshot generation](doc/operations/ledger_snapshot.rst#snapshot-generation) for details.
