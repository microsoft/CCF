Historical queries for a transaction which stores an older ledger secret now always read that transaction in full, rather than reusing the partial read made to recover the secret.
