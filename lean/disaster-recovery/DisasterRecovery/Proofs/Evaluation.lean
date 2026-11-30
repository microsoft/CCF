module

public import DisasterRecovery.Properties.Utils
public import CCF.Proofs.Capabilities
public import CCF.Proofs.Execution

import all Init.Control.State

@[expose] public section

namespace DisasterRecovery.Proofs.Evaluation

open CCF Model.Local

/-- Effects of handing the transaction's ordered outputs to the recording host. -/
abbrev recordOutputs := @Capabilities.recordOutputs Location Message Notification

theorem release_record (node : Location) (outputs : Outputs Location Message Notification)
    (items : List Output)
    : ((Capabilities.record node).release items).run outputs
      = some ((), recordOutputs node outputs items) :=
  Capabilities.release_record node outputs items

theorem timeout_enabled (node : Location) (config : Config) (recovered : TxID)
    (state : NodeState)
    : ∃ after effects,
        (perform (Capabilities.record node) config recovered state (.run .timeout)).run {}
        = some (after, effects) := by
  simp only [perform, CCF.OCC.Store.start]
  cases h : ((transaction config .timeout).exec state.db.committed).result with
  | error reason => exact ⟨_, _, rfl⟩
  | ok result =>
      cases result
      exact ⟨_, _, rfl⟩

end DisasterRecovery.Proofs.Evaluation
