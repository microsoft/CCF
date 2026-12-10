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

Once the public key is committed, the rollout cannot be abandoned. Nodes that hold the
private key tell the primary, off the ledger. Once its timer has fired, the primary waits
until every node of the configuration has told it, and then activates the identity. No
node is ever shut down, so a rollout that cannot complete yet simply waits. The
configuration is not changed.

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

/-! ## Requirement 5: the identity is only activated once every node holds the private key -/

/-- A node only tells the primary that it holds the private key if it does, and it then
holds the key for as long as it runs. -/
theorem reported_nodes_hold_key
    : forall (config : Config) (behaviour : Behaviour config) (state : State),
        (state ∈ behaviour)
        -> ∀ node ∈ state.reported, node ∉ state.crashed -> node ∈ state.holders := by
  exact Proofs.reported_nodes_hold_key

/-- Witness: a behaviour in which a running node told the primary that it holds the key. -/
theorem reported_nodes_hold_key_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (node : NodeId),
        state ∈ behaviour ∧ node ∈ state.reported ∧ node ∉ state.crashed := by
  exact Proofs.Witnesses.reported_nodes_hold_key_witness

/-- The identity is only activated by a primary whose timer has fired and which every
started node of the configuration has told that it holds the private key. The activation
does not change the configuration. -/
theorem activation_needs_unanimous_reports
    : forall (state next : State),
        step state .activate = some next
        -> ∃ primary,
            state.primary = some primary
            ∧ state.phase = .distributing
            ∧ primary ∈ state.expired
            ∧ (∀ node ∈ state.trusted, node ∉ state.unstarted -> node ∈ state.reported)
            ∧ next.phase = .active
            ∧ next.trusted = state.trusted := by
  exact Proofs.activation_needs_unanimous_reports

/-- Witness: a behaviour with a state in which the primary can activate the identity. -/
theorem activation_needs_unanimous_reports_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state next : State),
        state ∈ behaviour ∧ step state .activate = some next := by
  exact Proofs.Witnesses.activation_needs_unanimous_reports_witness

/-- Once the identity is active, every started, running node of the configuration holds
the private key. No node ever sees a transaction signed with the identity without holding
the private key. -/
theorem running_nodes_hold_key_after_activation
    : forall (config : Config) (behaviour : Behaviour config) (state : State),
        (state ∈ behaviour)
        -> state.phase = .active
        -> ∀ node ∈ state.trusted,
            node ∉ state.unstarted -> node ∉ state.crashed -> node ∈ state.holders := by
  exact Proofs.running_nodes_hold_key_after_activation

/-- Witness: a behaviour in which, after the activation, a started node of the
configuration is running. -/
theorem running_nodes_hold_key_after_activation_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (node : NodeId),
        state ∈ behaviour
        ∧ state.phase = .active
        ∧ node ∈ state.trusted
        ∧ node ∉ state.unstarted
        ∧ node ∉ state.crashed := by
  exact Proofs.Witnesses.running_nodes_hold_key_after_activation_witness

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

/-! ## Requirement 1: the rollout cannot cause a disaster recovery -/

/-- The rollout never stops a node: a node only stops when it fails. -/
theorem rollout_stops_no_node
    : forall (state next : State) (action : Action),
        step state action = some next
        -> next.crashed = state.crashed ∨ ∃ node, action = .crash node := by
  exact Proofs.rollout_stops_no_node

/-- Witness: a behaviour with a state in which, during the distribution, the timer of a
node that does not hold the private key can fire. -/
theorem rollout_stops_no_node_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state next : State)
        (action : Action),
        state ∈ behaviour
        ∧ state.phase = .distributing
        ∧ step state action = some next := by
  exact Proofs.Witnesses.rollout_stops_no_node_witness

/-- Whatever the state of the rollout, a node that wins an election can sign. No primary
is ever unable to sign for lack of the private key. -/
theorem elected_node_can_sign
    : forall (config : Config) (behaviour : Behaviour config) (state : State),
        (state ∈ behaviour)
        -> ∀ node voters next,
            step state (.elect node voters) = some next -> CanSign next node := by
  exact Proofs.elected_node_can_sign

/-- Witness: a behaviour in which, after the activation, a node can win an election. -/
theorem elected_node_can_sign_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state next : State)
        (node : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase = .active
        ∧ step state (.elect node voters) = some next := by
  exact Proofs.Witnesses.elected_node_can_sign_witness

/-! ## Progress: the rollout completes once every node holds the private key -/

/-- While the key is being distributed, if every started node of the configuration holds
the private key, a quorum can complete the rollout: it elects one of its nodes, the timer
of that node fires if it has not yet, every node tells it that it holds the key, and it
activates the identity and can sign with it. -/
theorem key_holding_configuration_can_activate
    : forall (config : Config) (state : State) (node : NodeId) (voters : List NodeId),
        (state.phase = .distributing
          /\ node ∈ voters
          /\ Quorum state voters
          /\ (∀ other ∈ state.trusted, other ∉ state.unstarted -> other ∈ state.holders))
        -> ∃ actions later,
            CCF.Execution.Run (transitionSystem config) state actions later
            ∧ later.phase = .active
            ∧ later.primary = some node
            ∧ CanSign later node := by
  exact Proofs.key_holding_configuration_can_activate

/-- Witness: a behaviour in which a node stopped before it received the key and was
retired, and every node of the remaining configuration holds the key. -/
theorem key_holding_configuration_can_activate_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (node : NodeId)
        (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase = .distributing
        ∧ node ∈ voters
        ∧ Quorum state voters
        ∧ (∀ other ∈ state.trusted, other ∉ state.unstarted -> other ∈ state.holders)
        ∧ Entry.retire 5 ∈ state.ledger := by
  exact Proofs.Witnesses.key_holding_configuration_can_activate_witness

/-- Eventual activation. Take a behaviour, finite or infinite, that reaches a state in
which the key is being distributed, there is a primary, and every node of the
configuration has started, is running and holds the private key. Assume that from then on
no election takes place, no node of the configuration stops, no node joins or is retired,
and the timer of the primary, the reports of the nodes of the configuration and the
activation are weakly fair. Then the behaviour reaches a state in which the key is the
identity. -/
theorem stable_configuration_eventually_activates
    : forall (config : Config) (behaviour : Behaviour config) (start : Nat)
              (state : State) (primary : NodeId),
        (behaviour.stateAt start = some state
          /\ state.phase = .distributing
          /\ state.primary = some primary
          /\ primary ∈ state.trusted
          /\ state.unstarted = []
          /\ (∀ node ∈ state.trusted, node ∉ state.crashed ∧ node ∈ state.holders)
          /\ (∀ index action,
                start ≤ index
                -> behaviour.actionAt index = some action
                -> (∀ node voters, action ≠ .elect node voters)
                    ∧ (∀ node ∈ state.trusted, action ≠ .crash node)
                    ∧ (∀ node, action ≠ .trust node)
                    ∧ (∀ node, action ≠ .retire node))
          /\ WeaklyFair behaviour start (.timeout primary)
          /\ (∀ node ∈ state.trusted, WeaklyFair behaviour start (.report node))
          /\ WeaklyFair behaviour start .activate)
        -> ∃ index active,
            start ≤ index
            ∧ behaviour.stateAt index = some active
            ∧ active.phase = .active := by
  exact Proofs.stable_configuration_eventually_activates

/-- Witness: a behaviour that satisfies every assumption of the eventual activation. -/
theorem stable_configuration_eventually_activates_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (start : Nat) (state : State)
        (primary : NodeId),
        behaviour.stateAt start = some state
        ∧ state.phase = .distributing
        ∧ state.primary = some primary
        ∧ primary ∈ state.trusted
        ∧ state.unstarted = []
        ∧ (∀ node ∈ state.trusted, node ∉ state.crashed ∧ node ∈ state.holders)
        ∧ (∀ index action,
            start ≤ index
            -> behaviour.actionAt index = some action
            -> (∀ node voters, action ≠ .elect node voters)
                ∧ (∀ node ∈ state.trusted, action ≠ .crash node)
                ∧ (∀ node, action ≠ .trust node)
                ∧ (∀ node, action ≠ .retire node))
        ∧ WeaklyFair behaviour start (.timeout primary)
        ∧ (∀ node ∈ state.trusted, WeaklyFair behaviour start (.report node))
        ∧ WeaklyFair behaviour start .activate := by
  exact Proofs.Witnesses.stable_configuration_eventually_activates_witness

/-! ## What the rollout can cost -/

/-- A started node of the configuration that stopped before it told the primary that it
holds the private key blocks the activation until governance retires it. -/
theorem stopped_node_blocks_activation_until_retired
    : forall (config : Config) (state later : State) (node : NodeId)
              (actions : List Action),
        (state.phase = .distributing
          /\ node ∈ state.trusted
          /\ node ∉ state.unstarted
          /\ node ∈ state.crashed
          /\ node ∉ state.holders
          /\ node ∉ state.reported
          /\ Action.retire node ∉ actions
          /\ CCF.Execution.Run (transitionSystem config) state actions later)
        -> later.phase = .distributing := by
  exact Proofs.stopped_node_blocks_activation_until_retired

/-- Witness: a behaviour in which a node stopped before it received the key, and the
service continues. -/
theorem stopped_node_blocks_activation_until_retired_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state later : State)
        (node : NodeId) (actions : List Action),
        state ∈ behaviour
        ∧ state.phase = .distributing
        ∧ node ∈ state.trusted
        ∧ node ∉ state.unstarted
        ∧ node ∈ state.crashed
        ∧ node ∉ state.holders
        ∧ node ∉ state.reported
        ∧ Action.retire node ∉ actions
        ∧ CCF.Execution.Run (transitionSystem config) state actions later := by
  exact Proofs.Witnesses.stopped_node_blocks_activation_until_retired_witness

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
