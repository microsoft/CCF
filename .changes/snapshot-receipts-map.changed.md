Snapshots now carry one COSE receipt per service signing identity, as a CBOR map from identity type to COSE receipt, adding the `PQ` receipt of a service with an ML-DSA identity.
Snapshots written by 7.x are still accepted, but 7.x nodes and Python packages reject snapshots written by this release; see [Snapshot Generation](doc/operations/ledger_snapshot.rst#snapshot-generation).
