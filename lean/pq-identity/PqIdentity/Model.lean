module

public import PqIdentity.Model.Transitions

@[expose] public section

namespace PqIdentity.Model

/-- A classical-only service: the initial configuration is trusted and nothing else
has happened. -/
def initialState (config : Config) : State :=
  { trusted := config.nodes, ledger := config.nodes.map .trust }

/-- The live rollout of an ML-DSA service identity. Nodes that hold the private key tell
the primary, which activates the identity once every node of the configuration has. -/
abbrev transitionSystem (config : Config) : CCF.TransitionSystem where
  State := State
  Action := Action
  init state := config.nodes.Nodup ∧ state = initialState config
  step := step

end PqIdentity.Model
