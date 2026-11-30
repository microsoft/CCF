module

public import CCF.Capabilities

import all Init.Control.State

@[expose] public section

namespace CCF.Capabilities

/-- Effects of handing deferred outputs to `Capabilities.record node`, in order. -/
def recordOutputs {Node Message Notification : Type} (node : Node)
    (outputs : Outputs Node Message Notification)
    : List (Output Node Message Notification) → Outputs Node Message Notification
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

/-- Releasing deferred outputs to `Capabilities.record node` always succeeds and appends
them in order. -/
theorem release_record {Node Message Notification : Type} (node : Node)
    (outputs : Outputs Node Message Notification)
    (items : List (Output Node Message Notification))
    : ((Capabilities.record node).release items).run outputs
      = some ((), recordOutputs node outputs items) := by
  induction items generalizing outputs with
  | nil => rfl
  | cons item rest ih =>
      cases item <;> apply ih

end CCF.Capabilities
