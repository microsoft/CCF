Added the `activate_pq_service_identity` proposal to the default constitution, which publishes the ML-DSA service identity of a single-node service started with the testing-only `command.start.without_pq_service_identity` option.
The key becomes available for certificate renewal on commit; nodes cannot join the service after activation.
