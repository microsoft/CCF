module

public import DisasterRecovery.Properties.Utils
public import CCF.Proofs.Execution

import all Init.Control.State

@[expose] public section

namespace DisasterRecovery.Proofs.Evaluation

open CCF Model.Local

/-- Effects of handing the transaction's ordered outputs to the recording host. -/
def recordOutputs (node : Location) (outputs : Outputs Location Message Notification)
    : List Output → Outputs Location Message Notification
  | [] => outputs
  | .notify n :: rest =>
      recordOutputs node { outputs with notifications := outputs.notifications ++ [n] }
        rest
  | .send message target :: rest =>
      recordOutputs node
        {
          outputs with
            outgoing :=
              outputs.outgoing ++ [{ source := node, target, payload := message }]
        } rest

theorem release_record (node : Location) (outputs : Outputs Location Message Notification)
    (items : List Output)
    : (release (Capabilities.record node) items).run outputs
      = some ((), recordOutputs node outputs items) := by
  induction items generalizing outputs with
  | nil => rfl
  | cons item rest ih =>
      cases item <;> apply ih

theorem timeout_enabled (node : Location) (config : Config) (recovered : TxID)
    (state : NodeState)
    : ∃ after effects,
        (perform (Capabilities.record node) config recovered state (.run .timeout)).run {}
        = some (after, effects) := by
  simp only [perform, start]
  cases h : ((transaction config .timeout).exec state.store).result with
  | error reason => exact ⟨_, _, rfl⟩
  | ok result =>
      cases result
      exact ⟨_, _, rfl⟩

end DisasterRecovery.Proofs.Evaluation
