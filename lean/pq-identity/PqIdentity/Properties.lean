module

public import PqIdentity.Model
public import CCF.Execution

import PqIdentity.Proofs.Deadlock
import PqIdentity.Proofs.Liveness
import PqIdentity.Proofs.Safety
import PqIdentity.Proofs.Witnesses

@[expose] public section

/-!
The requirements of the live ML-DSA service identity rollout as theorems over
`Model.transitionSystem`. Once the public key is committed the rollout cannot be
abandoned, and every node starts a timer. A node that does not hold the private key when
its timer fires shuts down, and the primary, once its own timer has fired, activates the
identity. The configuration is not changed.

Requirement numbers refer to the README. The progress section states when the rollout
completes: a majority that holds the key can activate the identity, and a primary that
holds the key and stays primary eventually does. The section after it states what the rollout can
cost: a node that does not hold the key can still be elected before it shuts down, the
timeouts can leave the service without a quorum, and a rollout whose key is lost cannot
be abandoned.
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
            ∀ key,
              state.phase.key? = some key
              -> Entry.commitment key node ∈ state.ledger
                  ∨ ∃ transfer ∈ state.wire,
                      transfer.target = node
                      ∧ transfer.key = key
                      ∧ transfer.group = .hybrid := by
  exact Proofs.key_holders_generated_or_received_key

/-- Witness: a behaviour in which a node holds a private key it received. -/
theorem key_holders_generated_or_received_key_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (node : NodeId)
        (key : KeyId) (transfer : Transfer),
        state ∈ behaviour
        ∧ node ∈ state.holders
        ∧ state.phase.key? = some key
        ∧ transfer ∈ state.wire
        ∧ transfer.target = node
        ∧ transfer.key = key := by
  exact Proofs.Witnesses.key_holders_generated_or_received_key_witness

/-! ## Requirement 6: one identity, and no classical-only signature after it -/

/-- Once a key is the ML-DSA service identity, it stays the identity. -/
theorem active_identity_never_changes
    : forall (config : Config) (state later : State) (key : KeyId)
              (actions : List Action),
        (state.phase = .active key
          /\ CCF.Execution.Run (transitionSystem config) state actions later)
        -> later.phase = .active key := by
  exact Proofs.active_identity_never_changes

/-- Witness: a behaviour that continues after activating an identity. -/
theorem active_identity_never_changes_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state later : State)
        (key : KeyId) (action : Action),
        state ∈ behaviour
        ∧ state.phase = .active key
        ∧ CCF.Execution.Run (transitionSystem config) state [action] later := by
  exact Proofs.Witnesses.active_identity_never_changes_witness

/-- Every activation recorded on the ledger is of the current identity. -/
theorem activated_identity_is_current
    : forall (config : Config) (behaviour : Behaviour config) (state : State),
        (state ∈ behaviour)
        -> ∀ key, Entry.activation key ∈ state.ledger -> state.phase = .active key := by
  exact Proofs.activated_identity_is_current

/-- Witness: a behaviour whose ledger records an activation. -/
theorem activated_identity_is_current_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (key : KeyId),
        state ∈ behaviour ∧ Entry.activation key ∈ state.ledger := by
  exact Proofs.Witnesses.activated_identity_is_current_witness

/-- Once a public key is committed the rollout cannot be abandoned or restarted: that key
is the one being distributed, or the identity. -/
theorem committed_key_stays_current
    : forall (config : Config) (behaviour : Behaviour config) (state : State),
        (state ∈ behaviour)
        -> ∀ key generator,
            Entry.commitment key generator ∈ state.ledger
            -> state.phase.key? = some key := by
  exact Proofs.committed_key_stays_current

/-- Witness: a behaviour whose ledger records the commitment of a public key. -/
theorem committed_key_stays_current_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (key : KeyId)
        (generator : NodeId),
        state ∈ behaviour ∧ Entry.commitment key generator ∈ state.ledger := by
  exact Proofs.Witnesses.committed_key_stays_current_witness

/-- Every signature transaction after the activation is also signed with the activated
key. -/
theorem signatures_after_activation_are_dual
    : forall (config : Config) (behaviour : Behaviour config) (state : State),
        (state ∈ behaviour)
        -> ∀ (first second : Nat) (key : KeyId) (pq : Option KeyId),
            first < second
            -> state.ledger[first]? = some (.activation key)
            -> state.ledger[second]? = some (.signature pq)
            -> pq = some key := by
  exact Proofs.signatures_after_activation_are_dual

/-- Witness: a behaviour whose ledger has a signature after an activation. -/
theorem signatures_after_activation_are_dual_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State)
        (first second : Nat) (key : KeyId) (pq : Option KeyId),
        state ∈ behaviour
        ∧ first < second
        ∧ state.ledger[first]? = some (.activation key)
        ∧ state.ledger[second]? = some (.signature pq) := by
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

/-- The identity is only activated by a primary whose timer has fired and which holds the
private key, and the activation does not change the configuration. -/
theorem activation_only_after_timeout_by_key_holder
    : forall (state next : State),
        step state .activate = some next
        -> ∃ primary voters key,
            state.primary = some (primary, voters)
            ∧ state.phase = .distributing key
            ∧ primary ∈ state.expired
            ∧ primary ∈ state.holders
            ∧ next.phase = .active key
            ∧ next.trusted = state.trusted
            ∧ next.retiring = state.retiring := by
  exact Proofs.activation_only_after_timeout_by_key_holder

/-- Witness: a behaviour with a state in which the primary can activate the identity. -/
theorem activation_only_after_timeout_by_key_holder_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state next : State),
        state ∈ behaviour ∧ step state .activate = some next := by
  exact Proofs.Witnesses.activation_only_after_timeout_by_key_holder_witness

/-- After the activation, a node only shuts down for lack of the private key if it does
not hold it. -/
theorem shutdown_only_without_key
    : forall (state next : State) (node : NodeId),
        step state (.shutDown node) = some next
        -> state.phase.isActive = true ∧ node ∉ state.holders ∧ node ∈ next.crashed := by
  exact Proofs.shutdown_only_without_key

/-- Witness: a behaviour with a state in which a node shuts down after the activation. -/
theorem shutdown_only_without_key_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state next : State)
        (node : NodeId),
        state ∈ behaviour ∧ step state (.shutDown node) = some next := by
  exact Proofs.Witnesses.shutdown_only_without_key_witness

/-- Once the identity is active, a started, running node that does not hold the private
key can shut down, whether or not its timer has fired. -/
theorem keyless_node_can_shut_down
    : forall (state : State) (node : NodeId),
        (state.phase.isActive = true
          /\ (node ∈ state.trusted ∨ node ∈ state.retiring)
          /\ node ∉ state.unstarted
          /\ node ∉ state.crashed
          /\ node ∉ state.holders)
        -> ∃ next, step state (.shutDown node) = some next ∧ node ∈ next.crashed := by
  exact Proofs.keyless_node_can_shut_down

/-- Witness: a behaviour in which, after the activation, a started node is running
without the private key. -/
theorem keyless_node_can_shut_down_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (node : NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ (node ∈ state.trusted ∨ node ∈ state.retiring)
        ∧ node ∉ state.unstarted
        ∧ node ∉ state.crashed
        ∧ node ∉ state.holders := by
  exact Proofs.Witnesses.keyless_node_can_shut_down_witness

/-- From the commitment of a key, whether it is still being distributed or is the
identity, a node that joined the configuration only starts after it has received the
private key. -/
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

/-- A live, started node of the configuration that joined after the commitment of the
current key holds its private key. -/
theorem nodes_joined_during_rollout_hold_key
    : forall (config : Config) (behaviour : Behaviour config) (state : State),
        (state ∈ behaviour)
        -> ∀ (first second : Nat) (key : KeyId) (generator node : NodeId),
            first < second
            -> state.ledger[first]? = some (.commitment key generator)
            -> state.ledger[second]? = some (.trust node)
            -> state.phase.key? = some key
            -> node ∈ state.trusted
            -> node ∉ state.unstarted
            -> node ∉ state.crashed
            -> node ∈ state.holders := by
  exact Proofs.nodes_joined_during_rollout_hold_key

/-- Witness: a behaviour in which a node joined during the distribution and started. -/
theorem nodes_joined_during_rollout_hold_key_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State)
        (first second : Nat) (key : KeyId) (generator node : NodeId),
        state ∈ behaviour
        ∧ first < second
        ∧ state.ledger[first]? = some (.commitment key generator)
        ∧ state.ledger[second]? = some (.trust node)
        ∧ state.phase.key? = some key
        ∧ node ∈ state.trusted
        ∧ node ∉ state.unstarted
        ∧ node ∉ state.crashed := by
  exact Proofs.Witnesses.nodes_joined_during_rollout_hold_key_witness

/-- A running, started majority of the configuration that holds the private key can
elect one of its nodes, and that node can sign. -/
theorem key_holding_majority_elects_signer
    : forall (state : State) (node : NodeId) (voters : List NodeId),
        (node ∈ voters
          /\ voters.Nodup
          /\ (∀ voter ∈ voters,
                voter ∈ state.trusted
                ∧ voter ∉ state.crashed
                ∧ voter ∉ state.unstarted
                ∧ voter ∈ state.holders)
          /\ state.trusted.length < 2 * configurationVotes state.trusted voters)
        -> ∃ next, step state (.elect node voters) = some next ∧ CanSign next node := by
  exact Proofs.key_holding_majority_elects_signer

/-- Witness: a behaviour in which, after the activation, such a majority exists while the
current primary cannot sign. -/
theorem key_holding_majority_elects_signer_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (node : NodeId)
        (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ node ∈ voters
        ∧ voters.Nodup
        ∧ (∀ voter ∈ voters,
            voter ∈ state.trusted
            ∧ voter ∉ state.crashed
            ∧ voter ∉ state.unstarted
            ∧ voter ∈ state.holders)
        ∧ state.trusted.length < 2 * configurationVotes state.trusted voters
        ∧ step state .sign = none := by
  exact Proofs.Witnesses.key_holding_majority_elects_signer_witness

/-! ## Progress: the rollout completes when the private key reached a majority in time -/

/-- While the key is being distributed, a running, started majority of the configuration
that holds the private key can complete the rollout in at most three steps: it elects one
of its nodes, the timer of that node fires if it has not yet, and the node activates the
identity and can sign with it. -/
theorem key_holding_majority_can_activate
    : forall (config : Config) (state : State) (key : KeyId) (node : NodeId)
              (voters : List NodeId),
        (state.phase = .distributing key
          /\ node ∈ voters
          /\ voters.Nodup
          /\ (∀ voter ∈ voters,
                voter ∈ state.trusted
                ∧ voter ∉ state.crashed
                ∧ voter ∉ state.unstarted
                ∧ voter ∈ state.holders)
          /\ state.trusted.length < 2 * configurationVotes state.trusted voters)
        -> ∃ actions later,
            actions.length ≤ 3
            ∧ CCF.Execution.Run (transitionSystem config) state actions later
            ∧ later.phase = .active key
            ∧ later.primary = some (node, voters)
            ∧ CanSign later node := by
  exact Proofs.key_holding_majority_can_activate

/-- Witness: a behaviour in which, while the key is being distributed, such a majority
exists. -/
theorem key_holding_majority_can_activate_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (key : KeyId)
        (node : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase = .distributing key
        ∧ node ∈ voters
        ∧ voters.Nodup
        ∧ (∀ voter ∈ voters,
            voter ∈ state.trusted
            ∧ voter ∉ state.crashed
            ∧ voter ∉ state.unstarted
            ∧ voter ∈ state.holders)
        ∧ state.trusted.length < 2 * configurationVotes state.trusted voters := by
  exact Proofs.Witnesses.key_holding_majority_can_activate_witness

/-- Eventual activation. Take a behaviour, finite or infinite, that reaches a state in
which the key is being distributed and the primary is started, can sign and holds the
private key. Assume that from then on:

- the primary stays: no election takes place, the primary does not stop, and its
  retirement is not committed;
- the timer of the primary is weakly fair: it fires, unless it cannot;
- the activation is weakly fair: it happens, unless it is disabled.

Then the behaviour reaches a state in which that key is the identity. -/
theorem stable_key_holding_primary_eventually_activates
    : forall (config : Config) (behaviour : Behaviour config) (start : Nat)
              (state : State) (key : KeyId) (primary : NodeId) (voters : List NodeId),
        (behaviour.stateAt start = some state
          /\ state.phase = .distributing key
          /\ state.primary = some (primary, voters)
          /\ primary ∈ state.holders
          /\ CanSign state primary
          /\ primary ∉ state.unstarted
          /\ (∀ index action,
                start ≤ index
                -> behaviour.actionAt index = some action
                -> (∀ node electors, action ≠ .elect node electors)
                    ∧ action ≠ .crash primary
                    ∧ action ≠ .completeRetirement primary)
          /\ (∀ index current,
                start ≤ index
                -> behaviour.stateAt index = some current
                -> ∃ later,
                    index ≤ later
                    ∧ (behaviour.actionAt later = some (.timeout primary)
                        ∨ ∃ reached,
                            behaviour.stateAt later = some reached
                            ∧ step reached (.timeout primary) = none))
          /\ (∀ index current,
                start ≤ index
                -> behaviour.stateAt index = some current
                -> ∃ later,
                    index ≤ later
                    ∧ (behaviour.actionAt later = some .activate
                        ∨ ∃ reached,
                            behaviour.stateAt later = some reached
                            ∧ step reached .activate = none)))
        -> ∃ index active,
            start ≤ index
            ∧ behaviour.stateAt index = some active
            ∧ active.phase = .active key := by
  exact Proofs.stable_key_holding_primary_eventually_activates

/-- Witness: a behaviour that satisfies every assumption of the eventual activation. -/
theorem stable_key_holding_primary_eventually_activates_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (start : Nat) (state : State)
        (key : KeyId) (primary : NodeId) (voters : List NodeId),
        behaviour.stateAt start = some state
        ∧ state.phase = .distributing key
        ∧ state.primary = some (primary, voters)
        ∧ primary ∈ state.holders
        ∧ CanSign state primary
        ∧ primary ∉ state.unstarted
        ∧ (∀ index action,
            start ≤ index
            -> behaviour.actionAt index = some action
            -> (∀ node electors, action ≠ .elect node electors)
                ∧ action ≠ .crash primary
                ∧ action ≠ .completeRetirement primary)
        ∧ (∀ index current,
            start ≤ index
            -> behaviour.stateAt index = some current
            -> ∃ later,
                index ≤ later
                ∧ (behaviour.actionAt later = some (.timeout primary)
                    ∨ ∃ reached,
                        behaviour.stateAt later = some reached
                        ∧ step reached (.timeout primary) = none))
        ∧ (∀ index current,
            start ≤ index
            -> behaviour.stateAt index = some current
            -> ∃ later,
                index ≤ later
                ∧ (behaviour.actionAt later = some .activate
                    ∨ ∃ reached,
                        behaviour.stateAt later = some reached
                        ∧ step reached .activate = none)) := by
  exact Proofs.Witnesses.stable_key_holding_primary_eventually_activates_witness

/-! ## What the rollout can cost -/

/-- A node of the configuration whose timer has not fired can be elected after the
activation without holding the private key, by a majority of the configuration. -/
theorem keyless_node_elected_after_activation
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State)
        (primary : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ state.primary = some (primary, voters)
        ∧ primary ∈ state.trusted
        ∧ primary ∉ state.crashed
        ∧ primary ∉ state.holders
        ∧ (∀ voter ∈ voters, voter ∉ state.crashed)
        ∧ state.trusted.length < 2 * configurationVotes state.trusted voters := by
  exact Proofs.Witnesses.keyless_node_elected_after_activation

/-- Once the identity is active, a primary that does not hold the private key cannot
commit any transaction. -/
theorem keyless_primary_cannot_commit
    : forall (state : State) (primary : NodeId) (voters : List NodeId),
        (state.phase.isActive = true
          /\ state.primary = some (primary, voters)
          /\ primary ∉ state.holders)
        -> step state .sign = none
            ∧ step state .activate = none
            ∧ (∀ key, step state (.propose key) = none)
            ∧ ∀ node,
                step state (.trust node) = none
                ∧ step state (.retire node) = none
                ∧ step state (.completeRetirement node) = none
                ∧ step state (.revoke node) = none := by
  exact Proofs.keyless_primary_cannot_commit

/-- Witness: a behaviour in which such a primary was elected. -/
theorem keyless_primary_cannot_commit_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State)
        (primary : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ state.primary = some (primary, voters)
        ∧ primary ∉ state.holders := by
  exact Proofs.Witnesses.keyless_primary_cannot_commit_witness

/-- The timers of a majority of the configuration can fire before those nodes receive
the private key. They shut down, and no election is possible any more. -/
theorem timeouts_can_leave_no_quorum
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (key : KeyId),
        state ∈ behaviour
        ∧ state.phase = .distributing key
        ∧ (∀ node voters, step state (.elect node voters) = none) := by
  exact Proofs.Witnesses.timeouts_can_leave_no_quorum

/-- If every node that held the private key stops before any message carrying it was
sent, the key is lost. The rollout cannot be abandoned, so the identity is never
activated and no node ever holds the key again. -/
theorem lost_key_is_never_activated
    : forall (config : Config) (state later : State) (key : KeyId)
              (actions : List Action),
        (state.phase = .distributing key
          /\ state.holders = []
          /\ state.wire = []
          /\ CCF.Execution.Run (transitionSystem config) state actions later)
        -> later.phase = .distributing key ∧ later.holders = [] := by
  exact Proofs.lost_key_is_never_activated

/-- Witness: a behaviour in which the node that generated the key stops before sending
it, and the service continues. -/
theorem lost_key_is_never_activated_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state later : State)
        (key : KeyId) (action : Action),
        state ∈ behaviour
        ∧ state.phase = .distributing key
        ∧ state.holders = []
        ∧ state.wire = []
        ∧ CCF.Execution.Run (transitionSystem config) state [action] later := by
  exact Proofs.Witnesses.lost_key_is_never_activated_witness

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
