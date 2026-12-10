module

public import PqIdentity.Model
public import PqIdentity.Properties.Fairness
public import CCF.Execution

import PqIdentity.Proofs.Deadlock
import PqIdentity.Proofs.Liveness
import PqIdentity.Proofs.Safety
import PqIdentity.Proofs.Witnesses

@[expose] public section

/-!
The requirements of the live ML-DSA service identity rollout as theorems over
`Model.transitionSystem`.

Once the public key is committed, the rollout cannot be abandoned and every node starts a
timer. A node that does not hold the private key when its timer fires shuts down. The
primary, once its own timer has fired, activates the identity. A node that does not hold
the private key shuts down instead of acknowledging the activation, so the activation
needs a majority that holds the key. The configuration is not changed.

Requirement numbers refer to the README.
-/

namespace PqIdentity.Properties

open Model

abbrev Behaviour (config : Config) := CCF.Execution.Behaviour (transitionSystem config)

/-! ## Requirement 3: the private key only crosses the network over hybrid groups -/

/-- Every private-key message an eavesdropper recorded used a hybrid group. -/
theorem private_key_only_sent_over_hybrid_groups
    : forall (config : Config) (behaviour : Behaviour config) (state : State),
        (state ∈ behaviour) -> ∀ transfer ∈ state.wire, transfer.group = .hybrid := by
  exact Proofs.private_key_only_sent_over_hybrid_groups

/-- Witness: a behaviour in which a private-key message was sent. -/
theorem private_key_only_sent_over_hybrid_groups_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State)
        (transfer : Transfer),
        state ∈ behaviour ∧ transfer ∈ state.wire := by
  exact Proofs.Witnesses.private_key_only_sent_over_hybrid_groups_witness

/-! ## Requirement 4: the private key is only released to attested members -/

/-- Every recipient of a private-key message was recorded on the ledger as a member of
the configuration. -/
theorem private_key_only_sent_to_configuration_members
    : forall (config : Config) (behaviour : Behaviour config) (state : State),
        (state ∈ behaviour)
        -> ∀ transfer ∈ state.wire, Entry.trust transfer.target ∈ state.ledger := by
  exact Proofs.private_key_only_sent_to_configuration_members

/-- Witness: a behaviour in which a private-key message was sent. -/
theorem private_key_only_sent_to_configuration_members_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State)
        (transfer : Transfer),
        state ∈ behaviour ∧ transfer ∈ state.wire := by
  exact Proofs.Witnesses.private_key_only_sent_over_hybrid_groups_witness

/-- A node sends the private key only if it holds it and is in the configuration, the
recipient is in the configuration with an attestation that satisfies the policy, and the
session uses a hybrid group. -/
theorem private_key_release_checks
    : forall (state next : State) (source target : NodeId) (group : Group),
        step state (.send source target group) = some next
        -> source ∈ state.holders
            ∧ source ∈ state.trusted
            ∧ target ∈ state.trusted
            ∧ target ∉ state.revoked
            ∧ group = .hybrid := by
  exact Proofs.private_key_release_checks

/-- Witness: a behaviour with a state in which a node may send the private key. -/
theorem private_key_release_checks_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state next : State)
        (source target : NodeId) (group : Group),
        state ∈ behaviour ∧ step state (.send source target group) = some next := by
  exact Proofs.Witnesses.private_key_release_checks_witness

/-! ## Requirement 2: the private key is never obtained from the ledger -/

/-- A node holding the private key generated it, or received it in a message sent over a
hybrid group. -/
theorem key_holders_generated_or_received_key
    : forall (config : Config) (behaviour : Behaviour config) (state : State),
        (state ∈ behaviour)
        -> ∀ node ∈ state.holders,
            Entry.commitment node ∈ state.ledger
            ∨ ∃ transfer ∈ state.wire,
                transfer.target = node ∧ transfer.group = .hybrid := by
  exact Proofs.key_holders_generated_or_received_key

/-- Witness: a behaviour in which a node holds a private key it received. -/
theorem key_holders_generated_or_received_key_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (node : NodeId)
        (transfer : Transfer),
        state ∈ behaviour
        ∧ node ∈ state.holders
        ∧ transfer ∈ state.wire
        ∧ transfer.target = node := by
  exact Proofs.Witnesses.key_holders_generated_or_received_key_witness

/-! ## Requirement 6: one identity, and no classical-only signature after it -/

/-- The rollout only moves forward: once the public key is committed the rollout is never
abandoned, and once the key is the identity it stays the identity. -/
theorem rollout_only_moves_forward
    : forall (config : Config) (state later : State) (actions : List Action),
        CCF.Execution.Run (transitionSystem config) state actions later
        -> (state.phase ≠ .idle -> later.phase ≠ .idle)
            ∧ (state.phase = .active -> later.phase = .active) := by
  exact Proofs.rollout_only_moves_forward

/-- Witness: a behaviour that continues after activating the identity. -/
theorem rollout_only_moves_forward_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state later : State)
        (action : Action),
        state ∈ behaviour
        ∧ state.phase = .active
        ∧ CCF.Execution.Run (transitionSystem config) state [action] later := by
  exact Proofs.Witnesses.rollout_only_moves_forward_witness

/-- Every signature transaction after the activation also carries an ML-DSA signature. -/
theorem signatures_after_activation_are_dual
    : forall (config : Config) (behaviour : Behaviour config) (state : State),
        (state ∈ behaviour)
        -> ∀ (first second : Nat) (dual : Bool),
            first < second
            -> state.ledger[first]? = some .activation
            -> state.ledger[second]? = some (.signature dual)
            -> dual = true := by
  exact Proofs.signatures_after_activation_are_dual

/-- Witness: a behaviour whose ledger has a signature after the activation. -/
theorem signatures_after_activation_are_dual_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State)
        (first second : Nat) (dual : Bool),
        state ∈ behaviour
        ∧ first < second
        ∧ state.ledger[first]? = some .activation
        ∧ state.ledger[second]? = some (.signature dual) := by
  exact Proofs.Witnesses.signatures_after_activation_are_dual_witness

/-! ## Requirement 5: nodes without the private key shut down, and the others sign -/

/-- When the timer of a node fires, the node shuts down exactly if it does not hold the
private key. -/
theorem timeout_shuts_down_exactly_keyless_nodes
    : forall (state next : State) (node : NodeId),
        step state (.timeout node) = some next
        -> (node ∈ state.holders -> node ∈ next.expired ∧ next.crashed = state.crashed)
            ∧ (node ∉ state.holders -> node ∈ next.crashed) := by
  exact Proofs.timeout_shuts_down_exactly_keyless_nodes

/-- Witness: a behaviour with a state in which the timer of a node that holds the key
and the timer of a node that does not can fire. -/
theorem timeout_shuts_down_exactly_keyless_nodes_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state kept stopped : State)
        (holder keyless : NodeId),
        state ∈ behaviour
        ∧ holder ∈ state.holders
        ∧ keyless ∉ state.holders
        ∧ step state (.timeout holder) = some kept
        ∧ step state (.timeout keyless) = some stopped := by
  exact Proofs.Witnesses.timeout_shuts_down_exactly_keyless_nodes_witness

/-- Every node that is still running after its timer fired holds the private key. -/
theorem timeout_survivors_hold_key
    : forall (config : Config) (behaviour : Behaviour config) (state : State),
        (state ∈ behaviour)
        -> ∀ node ∈ state.expired, node ∉ state.crashed -> node ∈ state.holders := by
  exact Proofs.timeout_survivors_hold_key

/-- Witness: a behaviour in which a node is still running after its timer fired. -/
theorem timeout_survivors_hold_key_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (node : NodeId),
        state ∈ behaviour ∧ node ∈ state.expired ∧ node ∉ state.crashed := by
  exact Proofs.Witnesses.timeout_survivors_hold_key_witness

/-- The identity is only activated by a primary whose timer has fired, with the
acknowledgements of a quorum that includes it and holds the private key. The activation
does not change the configuration. -/
theorem activation_needs_key_holding_majority
    : forall (state next : State) (ackers : List NodeId),
        step state (.activate ackers) = some next
        -> ∃ primary,
            state.primary = some primary
            ∧ state.phase = .distributing
            ∧ primary ∈ state.expired
            ∧ primary ∈ ackers
            ∧ Quorum state ackers
            ∧ (∀ acker ∈ ackers, acker ∈ state.holders)
            ∧ next.phase = .active
            ∧ next.trusted = state.trusted := by
  exact Proofs.activation_needs_key_holding_majority

/-- Witness: a behaviour with a state in which the primary can activate the identity. -/
theorem activation_needs_key_holding_majority_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state next : State)
        (ackers : List NodeId),
        state ∈ behaviour ∧ step state (.activate ackers) = some next := by
  exact Proofs.Witnesses.activation_needs_key_holding_majority_witness

/-- Once the identity is active, the nodes that can shut down for lack of the private key
are exactly the started, running nodes of the configuration that do not hold it. -/
theorem keyless_nodes_shut_down_after_activation
    : forall (state : State) (node : NodeId),
        (∃ next, step state (.shutDown node) = some next ∧ node ∈ next.crashed)
        ↔ (state.phase = .active
            ∧ node ∈ state.trusted
            ∧ node ∉ state.unstarted
            ∧ node ∉ state.crashed
            ∧ node ∉ state.holders) := by
  exact Proofs.keyless_nodes_shut_down_after_activation

/-- Witness: a behaviour in which, after the activation, a started node is running
without the private key. -/
theorem keyless_nodes_shut_down_after_activation_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (node : NodeId),
        state ∈ behaviour
        ∧ state.phase = .active
        ∧ node ∈ state.trusted
        ∧ node ∉ state.unstarted
        ∧ node ∉ state.crashed
        ∧ node ∉ state.holders := by
  exact Proofs.Witnesses.keyless_nodes_shut_down_after_activation_witness

/-- Once the public key is committed, a node that joined the configuration only starts
after it has received the private key. -/
theorem joiner_starts_with_key
    : forall (state next : State) (node : NodeId),
        (state.phase ≠ .idle /\ step state (.start node) = some next)
        -> node ∈ state.holders := by
  exact Proofs.joiner_starts_with_key

/-- Witness: a behaviour in which, during the distribution, a node that joined can
start. -/
theorem joiner_starts_with_key_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state next : State)
        (node : NodeId),
        state ∈ behaviour
        ∧ state.phase ≠ .idle
        ∧ step state (.start node) = some next := by
  exact Proofs.Witnesses.joiner_starts_with_key_witness

/-- A quorum that holds the private key can elect one of its nodes, and that node can
sign. The quorum that acknowledged the activation is one. -/
theorem key_holding_majority_elects_signer
    : forall (state : State) (node : NodeId) (voters : List NodeId),
        (node ∈ voters
          /\ Quorum state voters
          /\ (∀ voter ∈ voters, voter ∈ state.holders))
        -> ∃ next, step state (.elect node voters) = some next ∧ CanSign next node := by
  exact Proofs.key_holding_majority_elects_signer

/-- Witness: a behaviour in which, after the activation, such a quorum exists. -/
theorem key_holding_majority_elects_signer_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (node : NodeId)
        (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase = .active
        ∧ node ∈ voters
        ∧ Quorum state voters
        ∧ (∀ voter ∈ voters, voter ∈ state.holders) := by
  exact Proofs.Witnesses.key_holding_majority_elects_signer_witness

/-! ## Progress: the rollout completes when the private key reached a majority in time -/

/-- While the key is being distributed, a quorum that holds the private key can complete
the rollout in at most three steps: it elects one of its nodes, the timer of that node
fires if it has not yet, and the node activates the identity and can sign with it. -/
theorem key_holding_majority_can_activate
    : forall (config : Config) (state : State) (node : NodeId) (voters : List NodeId),
        (state.phase = .distributing
          /\ node ∈ voters
          /\ Quorum state voters
          /\ (∀ voter ∈ voters, voter ∈ state.holders))
        -> ∃ actions later,
            actions.length ≤ 3
            ∧ CCF.Execution.Run (transitionSystem config) state actions later
            ∧ later.phase = .active
            ∧ later.primary = some node
            ∧ CanSign later node := by
  exact Proofs.key_holding_majority_can_activate

/-- Witness: a behaviour in which, while the key is being distributed, such a quorum
exists. -/
theorem key_holding_majority_can_activate_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (node : NodeId)
        (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase = .distributing
        ∧ node ∈ voters
        ∧ Quorum state voters
        ∧ (∀ voter ∈ voters, voter ∈ state.holders) := by
  exact Proofs.Witnesses.key_holding_majority_can_activate_witness

/-- Eventual activation. Take a behaviour, finite or infinite, that reaches a state in
which the key is being distributed and the primary is part of a quorum that holds the
private key. Assume that from then on no election takes place, no node of the quorum
stops, no node joins, and the timer of the primary and the activation are weakly fair.
Then the behaviour reaches a state in which the key is the identity. -/
theorem stable_quorum_eventually_activates
    : forall (config : Config) (behaviour : Behaviour config) (start : Nat)
              (state : State) (primary : NodeId) (quorum : List NodeId),
        (behaviour.stateAt start = some state
          /\ state.phase = .distributing
          /\ state.primary = some primary
          /\ primary ∈ quorum
          /\ Quorum state quorum
          /\ (∀ node ∈ quorum, node ∈ state.holders)
          /\ (∀ index action,
                start ≤ index
                -> behaviour.actionAt index = some action
                -> (∀ node voters, action ≠ .elect node voters)
                    ∧ (∀ node ∈ quorum, action ≠ .crash node)
                    ∧ (∀ node, action ≠ .trust node))
          /\ WeaklyFair behaviour start (.timeout primary)
          /\ WeaklyFair behaviour start (.activate quorum))
        -> ∃ index active,
            start ≤ index
            ∧ behaviour.stateAt index = some active
            ∧ active.phase = .active := by
  exact Proofs.stable_quorum_eventually_activates

/-- Witness: a behaviour that satisfies every assumption of the eventual activation. -/
theorem stable_quorum_eventually_activates_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (start : Nat) (state : State)
        (primary : NodeId) (quorum : List NodeId),
        behaviour.stateAt start = some state
        ∧ state.phase = .distributing
        ∧ state.primary = some primary
        ∧ primary ∈ quorum
        ∧ Quorum state quorum
        ∧ (∀ node ∈ quorum, node ∈ state.holders)
        ∧ (∀ index action,
            start ≤ index
            -> behaviour.actionAt index = some action
            -> (∀ node voters, action ≠ .elect node voters)
                ∧ (∀ node ∈ quorum, action ≠ .crash node)
                ∧ (∀ node, action ≠ .trust node))
        ∧ WeaklyFair behaviour start (.timeout primary)
        ∧ WeaklyFair behaviour start (.activate quorum) := by
  exact Proofs.Witnesses.stable_quorum_eventually_activates_witness

/-! ## What the rollout can cost -/

/-- Once the identity is active, a primary that does not hold the private key cannot
commit any transaction. Such a primary can be elected if its timer has not fired. -/
theorem keyless_primary_cannot_commit
    : forall (state : State) (primary : NodeId),
        (state.phase = .active /\ state.primary = some primary /\ primary ∉ state.holders)
        -> step state .sign = none
            ∧ step state .propose = none
            ∧ (∀ ackers, step state (.activate ackers) = none)
            ∧ ∀ node,
                step state (.trust node) = none ∧ step state (.revoke node) = none := by
  exact Proofs.keyless_primary_cannot_commit

/-- Witness: a behaviour in which such a primary was elected. -/
theorem keyless_primary_cannot_commit_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State)
        (primary : NodeId),
        state ∈ behaviour
        ∧ state.phase = .active
        ∧ state.primary = some primary
        ∧ primary ∉ state.holders := by
  exact Proofs.Witnesses.keyless_primary_cannot_commit_witness

/-- The timers of a majority of the configuration can fire before those nodes receive
the private key. They shut down, and no election is possible any more: the service needs
a disaster recovery. -/
theorem timeouts_can_leave_no_quorum
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State),
        state ∈ behaviour
        ∧ state.phase = .distributing
        ∧ (∀ node voters, step state (.elect node voters) = none) := by
  exact Proofs.Witnesses.timeouts_can_leave_no_quorum

/-! ## Deadlock freedom -/

/-- Every reachable state has an enabled action. -/
theorem deadlock_free
    : forall (config : Config), (transitionSystem config).DeadlockFree := by
  exact Proofs.deadlock_free

/-- Witness: a configuration with a reachable state. -/
theorem deadlock_free_witness
    : ∃ (config : Config) (state : State), (transitionSystem config).Reachable state := by
  exact Proofs.deadlock_free_witness

end PqIdentity.Properties
