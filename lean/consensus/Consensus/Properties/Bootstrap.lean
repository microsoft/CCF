module

public import Consensus.Model

@[expose] public section

namespace Consensus.Properties

open Model.Node

/-- Bootstrapping has completed: some node has committed a signature. -/
def Bootstrapped (state : Model.State) : Prop :=
  exists (node : NodeID) (local_ : NodeState),
    (node, local_) ∈ state.nodes /\ 0 < local_.commitIndex

/-- Every configuration logged by any node in `state` only names nodes present in `state.nodes`. -/
def AllConfigsInNodes (state : Model.State) : Prop :=
  forall node local_,
    (node, local_) ∈ state.nodes
    -> forall c,
        c ∈ configurationHistory local_.log
        -> forall n, n ∈ c.nodes -> n ∈ state.nodes.map Prod.fst

end Consensus.Properties
