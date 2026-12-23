Historical queries which include seqno 0, which is never assigned to a transaction, now always fail immediately with a clear error.
Previously, on a service recovered from a snapshot, they could stay pending instead of failing.
