Where a recovered node previously delayed serving ledger chunks committed during recovery until a subsequent chunk was committed, `GET` and `HEAD` requests to `/node/ledger_chunk?since=<seqno>` now correctly serve them as soon as the recovered service opens.
See [Ledger download endpoints](doc/operations/ledger_snapshot.rst#download-endpoints) for details.
