Forwarded RPC requests now preserve their `forwarding_timeout_ms` timer when an inbound `forwarded_response_v3` message fails node-to-node channel authentication or decryption, returning `504 Gateway Timeout` (`ForwardingTimeout`) instead of leaving the client connection waiting indefinitely.
See [forwarding flow](doc/architecture/request_flow.rst#forwarding-flow).
