module

public import PqIdentity.Model
public import CCF.Execution

@[expose] public section

namespace PqIdentity.Properties

open Model

/-- From index `start` on, `action` is weakly fair in `behaviour`: after every point of
the behaviour there is a point at which the action is taken or is disabled. A behaviour
cannot end, or continue forever, with the action enabled and never taken. -/
def WeaklyFair {config : Config}
    (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (start : Nat)
    (action : Action)
    : Prop :=
  ∀ index current,
    start ≤ index
    -> behaviour.stateAt index = some current
    -> ∃ later,
        index ≤ later
        ∧ (behaviour.actionAt later = some action
            ∨ ∃ reached,
                behaviour.stateAt later = some reached ∧ step reached action = none)

end PqIdentity.Properties
