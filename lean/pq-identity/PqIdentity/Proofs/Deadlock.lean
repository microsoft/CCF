module

public import PqIdentity.Model

@[expose] public section

namespace PqIdentity.Proofs

open Model

theorem deadlock_free (config : Config) : (transitionSystem config).DeadlockFree := by
  intro state _
  exact ⟨.crash 0, _, rfl⟩

theorem deadlock_free_witness
    : ∃ (config : Config) (state : State), (transitionSystem config).Reachable state :=
  ⟨{ nodes := [] }, initialState { nodes := [] }, .initial ⟨List.nodup_nil, rfl⟩⟩

end PqIdentity.Proofs
