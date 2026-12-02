Renamed the experimental Fluentd sink configuration option `observability.fluentd[].queue_capacity` to `max_queued_records` (and `ccf::FluentdConfig::queue_capacity` to `max_queued_records`).
The old `queue_capacity` key is ignored; replace it with `max_queued_records` when upgrading (see [node configuration](doc/operations/configuration.rst#observability-export)).
