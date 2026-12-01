Renamed the experimental Fluentd sink configuration option `observability.fluentd[].queue_capacity` to `max_queued_records` (and `ccf::FluentdConfig::queue_capacity` to `max_queued_records`).
Configurations using the old `queue_capacity` key are now rejected at startup and by `--check`; see the [7.x to 8.x migration guide](doc/releases/migration_7_x_to_8_x.rst#observability-configuration).
