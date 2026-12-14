module

public import PqIdentity.Model
public import Consensus.Properties.Bootstrap

@[expose] public section

namespace PqIdentity.Properties

open Model

/-- Some node has committed a signature. -/
abbrev Bootstrapped (state : State) : Prop :=
  Consensus.Properties.Bootstrapped state.toConsensusState

/-- Every logged configuration names only nodes present in the model. -/
abbrev AllConfigsInNodes (state : State) : Prop :=
  Consensus.Properties.AllConfigsInNodes state.toConsensusState

/-- A node is live when it is running and its own log lets it stand for election
(`Consensus.Model.Node.canStartElection`, minus the role).
A running node whose own configuration entry was rolled back counts as failed: in
`learnerBlocksElection` such a node vetoes every candidate in a signed configuration
containing it but can never become primary itself. -/
def Live (state : State) (node : NodeID) : Prop :=
  ∃ ns,
    nodeState state node = some ns
    ∧ ns.lifecycle = .running
    ∧ (node ∈ ns.consensus.signedActiveMembers
        ∨ node ∈ ns.consensus.retirementCompletedNodes)
    ∧ ¬ns.consensus.isRetiredCommitted node

open Classical in
/-- Some node is live, and every configuration active in any node's log has a strict
majority of live members.
Including crashed nodes' logs excludes `strandedEmptyJoiner`, where the only node with a
configuration is crashed; requiring live rather than running members excludes
`learnerBlocksElection`. -/
def QuorumLive (state : State) : Prop :=
  (∃ node, Live state node)
  ∧ ∀ node ns,
      (node, ns) ∈ state.nodes
      -> ∀ configuration ∈ ns.consensus.activeConfigurations,
          configuration.nodes.card
          < 2 * (configuration.nodes.filter fun member => Live state member).card

/-- All members have committed the same configuration, with no later
configuration in their logs. Their transaction and signature tails may differ. -/
def StableConfiguration (state : State) (members : CCF.Finset NodeID) : Prop :=
  members.Nonempty
  ∧ ∃ c : Consensus.Model.Node.Configuration,
      c.nodes = members
      ∧ ∀ n ∈ members,
          ∃ ns,
            nodeState state n = some ns
            ∧ ns.consensus.activeConfigurations = [c]
            ∧ c.index ≤ ns.consensus.commitIndex

/-- Only an external consensus append can issue a configuration transaction.
Delivering an existing consensus packet is not issuing a new transaction. -/
def NoReconfiguration : Action → Prop
  | .consensus (.local _ (.append entries)) =>
      ∀ entry ∈ entries, entry.content.metadata.configuration = none
  | _ => True

end PqIdentity.Properties
