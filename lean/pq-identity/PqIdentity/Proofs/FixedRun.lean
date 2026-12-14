module

public import PqIdentity.Properties.Recoverability
public import CCF.Execution

import Consensus.Proofs.Liveness.Invariants

@[expose] public section

namespace PqIdentity.Proofs

open Model Properties

/-- Carry the action restriction alongside the ordinary model execution. -/
structure FixedRun (config : Config) (state : State) (actions : List Action)
    (final : State)
    : Prop where
  run : CCF.Execution.Run (transitionSystem config) state actions final
  allowed : ∀ a ∈ actions, NoReconfiguration a

namespace FixedRun

variable {config : Config} {s m t : State} {xs ys : List Action}

theorem nil (s : State) : FixedRun config s [] s := ⟨.nil _, by simp⟩

theorem cons {action : Action} (first : step s action = some m)
    (rest : FixedRun config m xs t) (ok : NoReconfiguration action := by trivial)
    : FixedRun config s (action :: xs) t := by
  refine ⟨.cons first rest.run, fun a mem => ?_⟩
  rcases List.mem_cons.mp mem with rfl | later
  · exact ok
  · exact rest.allowed a later

theorem trans (first : FixedRun config s xs m) (rest : FixedRun config m ys t)
    : FixedRun config s (xs ++ ys) t :=
  ⟨
    Consensus.Proofs.Liveness.Run.trans first.run rest.run,
    fun a mem => (List.mem_append.mp mem).elim (first.allowed a) (rest.allowed a)
  ⟩

theorem reachable (reach : (transitionSystem config).Reachable s)
    (trace : FixedRun config s xs t)
    : (transitionSystem config).Reachable t :=
  Consensus.Proofs.Liveness.Run.reachable reach trace.run

end FixedRun
end PqIdentity.Proofs
