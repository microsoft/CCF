Added the experimental `activate_pq_service_identity` proposal to test ML-DSA ledger signing after a [live upgrade from 7.x to a single 8.x node](doc/releases/migration_7_x_to_8_x.rst#ml-dsa-service-identity).
Once activation commits, ML-DSA-capable nodes can join and the [PQ endorsement history](doc/audit/builtin_maps.rst#previous-service-identity-endorsement) survives recovery.
