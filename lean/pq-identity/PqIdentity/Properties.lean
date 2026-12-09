module

public import PqIdentity.Model
public import CCF.Execution

import PqIdentity.Proofs.Deadlock
import PqIdentity.Proofs.Safety
import PqIdentity.Proofs.Witnesses

@[expose] public section

/-!
The requirements of the live ML-DSA service identity rollout as theorems over
`Model.transitionSystem`. The identity is activated on a majority of acknowledgements,
and the activation transaction retires every node of the configuration that did not
acknowledge.

Requirement numbers refer to the README. The last section covers the time during which
the retirement of those nodes is not committed yet: one of them can be elected without
the private key, cannot commit anything, and steps down.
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
        -> ∀ key retired,
            Entry.activation key retired ∈ state.ledger -> state.phase = .active key := by
  exact Proofs.activated_identity_is_current

/-- Witness: a behaviour whose ledger records an activation. -/
theorem activated_identity_is_current_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (key : KeyId)
        (retired : List NodeId),
        state ∈ behaviour ∧ Entry.activation key retired ∈ state.ledger := by
  exact Proofs.Witnesses.activated_identity_is_current_witness

/-- The key of an abandoned rollout is never distributed or activated again. -/
theorem abandoned_key_never_returns
    : forall (config : Config) (behaviour : Behaviour config) (state : State),
        (state ∈ behaviour)
        -> ∀ key, Entry.abandon key ∈ state.ledger -> state.phase.key? ≠ some key := by
  exact Proofs.abandoned_key_never_returns

/-- Witness: a behaviour that abandons a rollout and starts another. -/
theorem abandoned_key_never_returns_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State)
        (abandoned current : KeyId),
        state ∈ behaviour
        ∧ Entry.abandon abandoned ∈ state.ledger
        ∧ state.phase.key? = some current := by
  exact Proofs.Witnesses.abandoned_key_never_returns_witness

/-- Every signature transaction after the activation is also signed with the activated
key. -/
theorem signatures_after_activation_are_dual
    : forall (config : Config) (behaviour : Behaviour config) (state : State),
        (state ∈ behaviour)
        -> ∀ (first second : Nat) (key : KeyId) (retired : List NodeId)
              (pq : Option KeyId),
            first < second
            -> state.ledger[first]? = some (.activation key retired)
            -> state.ledger[second]? = some (.signature pq)
            -> pq = some key := by
  exact Proofs.signatures_after_activation_are_dual

/-- Witness: a behaviour whose ledger has a signature after an activation. -/
theorem signatures_after_activation_are_dual_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State)
        (first second : Nat) (key : KeyId) (retired : List NodeId) (pq : Option KeyId),
        state ∈ behaviour
        ∧ first < second
        ∧ state.ledger[first]? = some (.activation key retired)
        ∧ state.ledger[second]? = some (.signature pq) := by
  exact Proofs.Witnesses.signatures_after_activation_are_dual_witness

/-! ## Requirement 5: after activation, a primary can produce the ML-DSA signature -/

/-- The activation leaves in the configuration only nodes that acknowledged, and retires
every other node of the configuration. -/
theorem activation_retires_unacknowledged_nodes
    : forall (state next : State),
        step state .activate = some next
        -> (∀ node ∈ next.trusted, node ∈ state.trusted ∧ node ∈ state.acks)
            ∧ (∀ node ∈ state.trusted,
                node ∉ state.acks -> node ∈ next.retiring ∧ node ∉ next.trusted) := by
  exact Proofs.activation_retires_unacknowledged_nodes

/-- Witness: a behaviour in which an activation is enabled while a node of the
configuration has not acknowledged. -/
theorem activation_retires_unacknowledged_nodes_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state next : State)
        (node : NodeId),
        state ∈ behaviour
        ∧ step state .activate = some next
        ∧ node ∈ state.trusted
        ∧ node ∉ state.acks := by
  exact Proofs.Witnesses.activation_retires_unacknowledged_nodes_witness

/-- Once the identity is active, every live node of the configuration that has started
holds the private key. -/
theorem configuration_members_hold_key
    : forall (config : Config) (behaviour : Behaviour config) (state : State),
        (state ∈ behaviour /\ state.phase.isActive = true)
        -> ∀ node ∈ state.trusted,
            node ∉ state.unstarted -> node ∉ state.crashed -> node ∈ state.holders := by
  exact Proofs.configuration_members_hold_key

/-- Witness: a behaviour in which, after activation, a live node of the configuration
has started. -/
theorem configuration_members_hold_key_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (node : NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ node ∈ state.trusted
        ∧ node ∉ state.unstarted
        ∧ node ∉ state.crashed := by
  exact Proofs.Witnesses.configuration_members_hold_key_witness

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

/-- Once the identity is active, a node of the configuration that wins an election can
sign. -/
theorem elected_configuration_member_can_sign
    : forall (config : Config) (behaviour : Behaviour config) (state next : State)
              (node : NodeId) (voters : List NodeId),
        (state ∈ behaviour
          /\ state.phase.isActive = true
          /\ node ∈ state.trusted
          /\ step state (.elect node voters) = some next)
        -> CanSign next node := by
  exact Proofs.elected_configuration_member_can_sign

/-- Witness: a behaviour in which, after activation, a node of the configuration can win
an election. -/
theorem elected_configuration_member_can_sign_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state next : State)
        (node : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ node ∈ state.trusted
        ∧ step state (.elect node voters) = some next := by
  exact Proofs.Witnesses.elected_configuration_member_can_sign_witness

/-- Once the identity is active, any live and started majority of the configuration can
elect one of its nodes, and that node can sign. -/
theorem configuration_majority_elects_signer
    : forall (config : Config) (behaviour : Behaviour config) (state : State)
              (node : NodeId) (voters : List NodeId),
        (state ∈ behaviour
          /\ state.phase.isActive = true
          /\ node ∈ voters
          /\ voters.Nodup
          /\ (∀ voter ∈ voters,
                voter ∈ state.trusted ∧ voter ∉ state.crashed ∧ voter ∉ state.unstarted)
          /\ state.trusted.length < 2 * configurationVotes state.trusted voters)
        -> ∃ next, step state (.elect node voters) = some next ∧ CanSign next node := by
  exact Proofs.configuration_majority_elects_signer

/-- Witness: a behaviour in which such a majority exists while the current primary
cannot sign. -/
theorem configuration_majority_elects_signer_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State) (node : NodeId)
        (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ node ∈ voters
        ∧ voters.Nodup
        ∧ (∀ voter ∈ voters,
            voter ∈ state.trusted ∧ voter ∉ state.crashed ∧ voter ∉ state.unstarted)
        ∧ state.trusted.length < 2 * configurationVotes state.trusted voters
        ∧ step state .sign = none := by
  exact Proofs.Witnesses.configuration_majority_elects_signer_witness

/-! ## Until the retirements are committed -/

/-- A node retired by the activation can be elected, before its retirement is committed,
by majorities of both the configuration and the configuration that preceded the
activation. It does not hold the private key, and no node may send it the key. -/
theorem retiring_node_elected_without_key
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State)
        (primary : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ state.primary = some (primary, voters)
        ∧ primary ∈ state.retiring
        ∧ primary ∉ state.crashed
        ∧ (∀ voter ∈ voters, voter ∉ state.crashed)
        ∧ state.trusted.length < 2 * configurationVotes state.trusted voters
        ∧ (state.trusted ++ state.retiring).length < 2 * voters.length
        ∧ (∃ voter ∈ voters, voter ∈ state.holders)
        ∧ primary ∉ state.holders
        ∧ (∀ source group, step state (.send source primary group) = none) := by
  exact Proofs.Witnesses.retiring_node_elected_without_key

/-- Once the identity is active, a primary that does not hold the private key cannot
commit any transaction. -/
theorem keyless_primary_cannot_commit
    : forall (state : State) (primary : NodeId) (voters : List NodeId),
        (state.phase.isActive = true
          /\ state.primary = some (primary, voters)
          /\ primary ∉ state.holders)
        -> step state .sign = none
            ∧ step state .propose = none
            ∧ step state .activate = none
            ∧ step state .abandon = none
            ∧ ∀ node,
                step state (.trust node) = none
                ∧ step state (.retire node) = none
                ∧ step state (.completeRetirement node) = none
                ∧ step state (.revoke node) = none
                ∧ step state (.ack node) = none := by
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

/-- Once the identity is active, a live primary that does not hold the private key can
step down, and if its voters are live they can then elect one of themselves that can
sign. -/
theorem keyless_primary_steps_down_for_signer
    : forall (config : Config) (behaviour : Behaviour config) (state : State)
              (primary : NodeId) (voters : List NodeId),
        (state ∈ behaviour
          /\ state.phase.isActive = true
          /\ state.primary = some (primary, voters)
          /\ primary ∉ state.crashed
          /\ primary ∉ state.holders
          /\ (∀ voter ∈ voters, voter ∉ state.crashed))
        -> ∃ stepped,
            step state .stepDown = some stepped
            ∧ ∃ node ∈ voters,
                ∃ next,
                  step stepped (.elect node voters) = some next ∧ CanSign next node := by
  exact Proofs.keyless_primary_steps_down_for_signer

/-- Witness: a behaviour in which such a primary was elected by live voters. -/
theorem keyless_primary_steps_down_for_signer_witness
    : ∃ (config : Config) (behaviour : Behaviour config) (state : State)
        (primary : NodeId) (voters : List NodeId),
        state ∈ behaviour
        ∧ state.phase.isActive = true
        ∧ state.primary = some (primary, voters)
        ∧ primary ∉ state.crashed
        ∧ primary ∉ state.holders
        ∧ (∀ voter ∈ voters, voter ∉ state.crashed) := by
  exact Proofs.Witnesses.keyless_primary_steps_down_for_signer_witness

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
