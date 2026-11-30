`GET` and `HEAD` requests to `/node/ledger_chunk?since=<seqno>` now serve ledger chunks committed during recovery immediately after the recovered service opens, without waiting for a subsequent chunk commit.
See [Ledger download endpoints](doc/operations/ledger_snapshot.rst#download-endpoints) for details.
