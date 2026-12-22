After an upgrade or recovery with a non-empty legacy replay window, the first governance proposal must have a `ccf.gov.msg.created_at` newer than every timestamp in both replay windows.
See [proposal replay protection](doc/releases/migration_7_x_to_8_x.rst#proposal-replay-protection) for the one-time transition to v2.
