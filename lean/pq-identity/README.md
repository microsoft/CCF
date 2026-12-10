# ML-DSA service identity rollout model

An executable Lean model of a live rollout of an ML-DSA service identity, the subject of [#8972](https://github.com/microsoft/CCF/issues/8972).
It models a design that is not implemented, so there is no trace validation and no mapping to C++ sources.

## Source map

| Area                                        | Lean source                                                   |
| ------------------------------------------- | ------------------------------------------------------------- |
| State, ledger entries, messages and actions | [`Model/Types.lean`](PqIdentity/Model/Types.lean)             |
| Guarded actions                             | [`Model/Transitions.lean`](PqIdentity/Model/Transitions.lean) |
| Initialization and transition system        | [`Model.lean`](PqIdentity/Model.lean)                         |
| Property statements and proof links         | [`Properties.lean`](PqIdentity/Properties.lean)               |
| Weak fairness, used to state progress       | [`Properties/`](PqIdentity/Properties)                        |
| Supporting proofs                           | [`Proofs/`](PqIdentity/Proofs)                                |

Shared transition systems and executions come from [`ccf_common`](../common/README.md).

## Model

The protocol has four rules.

1. The primary generates the key and commits its public key.
   From then on the rollout cannot be abandoned, and every node starts a timer.
2. Nodes that hold the private key send it to the other nodes of the configuration whose attestation satisfies the policy, over sessions that use a hybrid key-exchange group.
   A node that joins from then on only starts once it has been sent the key.
3. A node that does not hold the private key when its timer fires shuts down.
4. The primary, once its own timer has fired, activates the identity and signs with it.
   A node that sees a transaction signed with the identity without holding the private key shuts down instead of acknowledging it.
   The activation therefore commits only if a majority of the configuration holds the key.

The configuration is not changed, and reconfiguration and elections follow their usual rules.
If too few nodes receive the key before their timers fire, the service loses its quorum and needs a disaster recovery.

`Model.transitionSystem` has no clock: a timer may fire at any point after the commitment.
Every node acts on the committed state, so replication lag and uncommitted transactions are not modelled.
Only the activation needs acknowledgements; every other transaction only needs the signature of the primary.
Nodes can fail at any time, losing the key they held.
Retiring a node is not modelled.

## Requirements

[`Properties.lean`](PqIdentity/Properties.lean) groups its theorems by these requirements, each with an adjacent non-vacuity witness.

1. No disaster recovery is needed to create the identity.
   The model has no recovery action, so this is not a theorem.
2. The private key is never persisted to the ledger.
3. The private key only crosses the network over a hybrid group.
4. The private key is only released to members of the configuration whose attestation satisfies the policy.
5. A node that does not hold the private key shuts down, and the identity is only activated with a majority that holds it.
6. There is one identity, and no signature transaction after its activation lacks the ML-DSA signature.

Its progress section states when the rollout completes, and its last section states what the rollout can cost.

## Validation

Install Lean through [elan](https://lean-lang.org/install/), then run from this package directory:

```sh
lake check --inadvisably-no-sandbox
lake exe check-imports
lake lint
../../scripts/lean-format-checks.sh pq-identity
```

`lake check` checks proofs against the kernel and standard axiom allowlist, without allowing unfinished proofs.
`lake exe check-imports` checks module coverage and dependency direction.
The unsandboxed check executes build-time code, which must be trusted.
