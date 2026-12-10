# ML-DSA service identity rollout model

An executable Lean model of a live rollout of an ML-DSA service identity, the subject of [#8972](https://github.com/microsoft/CCF/issues/8972).
Once the public key is committed the rollout cannot be abandoned, and every node starts a timer.
A node that does not hold the private key when its timer fires shuts down, and the primary then activates the identity.
The configuration is not changed.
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
The state holds the committed service state, the set of nodes holding the private key in memory, the nodes whose timer has fired, and everything an observer can record: the ledger and every private-key message ever sent.

- The primary generates a key, commits its public key, and holders send the private key to other members of the configuration.
- The environment chooses the key-exchange group of each session, and a node only sends or accepts the private key over a hybrid group.
- Each started node has a timer, which fires at some point while the key is being distributed.
  A node that does not hold the private key when its timer fires shuts down.
- The primary, once its own timer has fired and if it holds the private key, activates the identity.
  The activation does not change the configuration.
- Committing any transaction needs a signature from the latest elected primary, which after the activation must hold the private key.
- After the activation, a started node that does not hold the private key shuts down, whether or not its timer has fired.
- A node that joins the configuration cannot vote or be elected until it starts.
  From the commitment of a key, whether it is still being distributed or is the identity, it only starts once it has been sent the private key.
- A service runs at most one rollout.
  Once the public key is committed, governance cannot abandon it.
- Governance can retire nodes, and the attestation policy can stop accepting a node.
- Nodes can also fail at any time, losing the key they held.

The model is deliberately abstract.
It has no clock: a timer may fire at any point after the commitment, so the length of the timeout is not modelled.
Every node acts on the committed state, so replication lag and uncommitted transactions are not modelled.
In the design, a node without the key shuts down as soon as it sees a transaction signed with the identity, even one that is later rolled back; the design accepts losing that node, and the model cannot express it.
Committing does not need acknowledgements from a quorum, and an election needs the votes of a majority of the current configuration only, so the model permits more commits and elections than the implementation would.
Eventual progress is stated for behaviours of the model, which can be infinite, under explicit assumptions: a primary that stays primary, and weak fairness of its timer and of the activation.
Because the model has no clock, "in time" means before the timer of a node fires, and no bound on the time to activate is proved.

## Requirements

[`Properties.lean`](PqIdentity/Properties.lean) groups its theorems by these requirements, each with an adjacent non-vacuity witness.

1. No disaster recovery is needed to create the identity.
   The model has no recovery action, so this is not a theorem.
2. The private key is never persisted to the ledger.
   No ledger entry can carry a private key; the theorems show where a holder obtained it instead.
3. The private key only crosses the network over a hybrid group.
4. The private key is only released to members of the configuration whose attestation satisfies the policy.
5. A node that does not hold the private key shuts down, at its timeout or when it sees the identity active, and a primary that holds it signs with it.
6. There is one identity, and no signature transaction after its activation lacks the ML-DSA signature.

Requirements 2, 3, 4 and 6 hold unconditionally.
For requirement 5, the theorems state exactly which nodes shut down, that every node still running after its timeout holds the key, and that a running majority of the configuration that holds the key can elect a node that can sign.
The rollout does not guarantee that such a majority exists.
The progress section of `Properties.lean` states what happens when it does: the majority can activate the identity in at most three steps, and a primary that holds the key and stays primary eventually activates it.
The last section of `Properties.lean` states the cost: a node without the key can be elected before it shuts down and cannot commit anything, the timeouts can leave the service without a quorum, and a key that is lost before it is sent is never activated.
The last two need a disaster recovery.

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
