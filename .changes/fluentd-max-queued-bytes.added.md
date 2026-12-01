Fluentd sinks now accept `max_queued_bytes`, a hard size-string limit on the encoded record bytes queued per node thread (default `"4MB"`), and `queue_capacity` has been renamed to `max_queued_records`.
New records are admitted while queued bytes are below half of `max_queued_bytes` and each encoded record is capped at half of `max_queued_bytes` (replacing the previous 1 MiB cap), so total queued bytes never exceed `max_queued_bytes`.
Records for a full queue are now dropped before they are formatted or encoded; see [node configuration](doc/operations/configuration.rst#observability-export).
