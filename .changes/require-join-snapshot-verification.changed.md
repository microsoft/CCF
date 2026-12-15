Joining nodes now require snapshot verification material in trusted join responses and always authenticate local and fetched snapshots before installing their state.
This deliberately prevents joins to older joinees that omit the material, including ledger-only joins; see [upgrade implications](doc/releases/migration_7_x_to_8_x.rst#snapshot-verification-on-join).
