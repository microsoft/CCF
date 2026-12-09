# ML-DSA service identity rollout model

An executable Lean model of the live rollout of an ML-DSA service identity proposed in [#8972](https://github.com/microsoft/CCF/issues/8972).
It models the variant that activates the identity once a majority of the configuration has acknowledged holding the private key, and retires every other node of the configuration in the activation transaction.
It models a design that is not implemented, so there is no trace validation and no mapping to C++ sources.

## Source map

| Area                                        | Lean source                                                   |
| ------------------------------------------- | ------------------------------------------------------------- |
| State, ledger entries, messages and actions | [`Model/Types.lean`](PqIdentity/Model/Types.lean)             |
| Guarded actions                             | [`Model/Transitions.lean`](PqIdentity/Model/Transitions.lean) |
| Initialization and transition system        | [`Model.lean`](PqIdentity/Model.lean)                         |
| Property statements and proof links         | [`Properties.lean`](PqIdentity/Properties.lean)               |
| Supporting proofs                           | [`Proofs/`](PqIdentity/Proofs)                                |

Shared transition systems and executions come from [`ccf_common`](../common/README.md).

## Model

`Model.transitionSystem` takes a `Config`: the initial configuration.
The state holds the committed service state, the set of nodes holding the private key in memory, and everything an observer can record: the ledger and every private-key message ever sent.

- The primary generates a key, commits its public key, and holders send the private key to other members of the configuration.
- The environment chooses the key-exchange group of each session, and a node only sends or accepts the private key over a hybrid group.
- A node that holds the key records an acknowledgement on the ledger.
- The primary activates the identity once a majority of the configuration has acknowledged, and the activation transaction retires every node of the configuration that has not.
- Committing any transaction needs a signature from the latest elected primary, which after activation must hold the private key.
- A retired node keeps voting and can still be elected until its retirement is committed, as in the [CCF consensus protocol](../../doc/architecture/consensus/index.rst).
- A primary that finds the identity active without holding the private key steps down.
- A node that joins the configuration cannot vote or be elected until it starts.
  From the commitment of a key, whether it is still being distributed or is the identity, it only starts once it has been sent the private key.
- Nodes can stop at any time, losing the key they held.
- Governance can retire nodes, and the attestation policy can stop accepting a node.

The model is deliberately abstract.
Every node acts on the committed state, so replication lag and uncommitted transactions, including the rollback of an uncommitted activation, are not modelled.
An election needs the votes of a majority of the current configuration, but not of the earlier configurations that are still active, so the model permits more elections than the implementation would.
The model covers safety and deadlock freedom, and that the actions a primary needs are enabled, but not eventual progress.

## Requirements

[`Properties.lean`](PqIdentity/Properties.lean) groups its theorems by these requirements, each with an adjacent non-vacuity witness.

1. No disaster recovery.
   The model has no recovery action, so this is not a theorem.
2. The private key is never persisted to the ledger.
   No ledger entry can carry a private key; the theorems show where a holder obtained it instead.
3. The private key only crosses the network over a hybrid group.
4. The private key is only released to members of the configuration whose attestation satisfies the policy.
5. After activation, a primary can produce the ML-DSA signature.
6. There is one identity, and no signature transaction after its activation lacks the ML-DSA signature.

Requirements 2, 3, 4 and 6 hold unconditionally.
Requirement 5 holds for every node of the configuration, without any rule on later configuration changes.
It relies on joining nodes only starting once they hold the key.
A node retired by the activation can still be elected before its retirement is committed, without the private key.
The last section of `Properties.lean` states that this is reachable, that such a primary cannot commit any transaction, and that it can step down so that its voters elect a node that can sign.
The model shows that the step-down and the election are enabled, not that they happen.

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
