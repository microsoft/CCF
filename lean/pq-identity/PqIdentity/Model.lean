module

public import PqIdentity.Model.Transitions

@[expose] public section

namespace PqIdentity.Model

/-- A classical-only service: the initial configuration is trusted and nothing else
has happened. -/
def initialState (config : Config) : State :=
  { trusted := config.nodes, ledger := config.nodes.map .trust }

/-- The live rollout of an ML-DSA service identity. Nodes that do not hold the private
key when their timer fires shut down, and the primary then activates the identity with
the acknowledgements of a majority that holds it. -/
abbrev transitionSystem (config : Config) : CCF.TransitionSystem where
  State := State
  Action := Action
  init state := config.nodes.Nodup ∧ state = initialState config
  step := step

end PqIdentity.Model
