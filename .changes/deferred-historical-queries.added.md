The [C++ historical query API](doc/build_apps/api.rst#historical-queries) adds `ccf::historical::deferred_read_only_adapter` to wait for a committed transaction and its receipt on the original HTTP request without holding a KV transaction or blocking a worker.
HTTP connections waiting for replies can buffer up to 1 MiB each and collectively up to half the node's inbound budget.
