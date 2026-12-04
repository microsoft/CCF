The [consensus trace replayer](lean/consensus/replay/README.md#cross-node-checks) now checks nodes against each other: every received packet must have a traced send, and nodes holding the same signature must hold the same entries behind it.
With `--lenient`, receives with no traced send are counted in the new `unsent` field of the result rather than rejected.
