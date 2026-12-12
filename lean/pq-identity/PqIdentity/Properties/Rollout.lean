module

public import PqIdentity.Model

@[expose] public section

namespace PqIdentity.Properties

open Model

/-- Every running node has the primary's fully committed log. The primary is running,
trusted, and not retired-committed, so consensus can accept an ordinary append. -/
def Settled (state : State) (primary : NodeID) : Prop :=
  ∃ ps,
    nodeState state primary = some ps
    ∧ ps.lifecycle = .running
    ∧ ps.consensus.role = .primary
    ∧ ¬ ps.consensus.isRetiredCommitted primary
    ∧ primary ∈ (speculativeView state primary).trusted
    ∧ ∀ node ns,
        nodeState state node = some ns
        -> ns.lifecycle = .running
        -> ns.consensus.log = ps.consensus.log
            ∧ ns.consensus.commitIndex = ns.consensus.log.length

/-- No rollout hook or timer is enabled on any node, and no node has a new report to
make. -/
def Quiescent (state : State) : Prop :=
  ∀ node,
    step state (.startRolloutTimer node) = none
    ∧ step state (.rolloutTimeout node) = none
    ∧ step state (.writeActivation node) = none
    ∧ step state (.updateSigningIdentity node) = none
    ∧ step state (.applyCommittedActivation node) = none
    ∧ ∀ receiver, step state (.report node receiver) = none

end PqIdentity.Properties
