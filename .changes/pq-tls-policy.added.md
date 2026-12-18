Application code can set independent, static TLS policies for RPC and node-to-node traffic through `ccf::get_tls_policy()`, while startup configuration can strengthen the RPC policy on individual interfaces with `tls_mode: "RequirePQ"`.
See [application TLS policy](doc/architecture/tls_internals.rst#application-tls-policy).
