module

@[expose] public section

namespace CCF

/-!
A protocol node cannot see the network. It gets a `Capabilities` record with
two output-only callbacks, `send` and `notify`, and runs in the `Effect` monad,
which accumulates those outputs or disables the entire step. The host that runs the node decides what
the callbacks do. `Capabilities.record` is the canonical host: it appends each
send and notification to an `Outputs` record, which the network and the
property statements then read.
-/

/-- A message in flight from `source` to `target`. -/
structure Envelope (Node Message : Type) where
  /-- The node that emitted the message. -/
  source : Node
  /-- The node to which the message can be delivered. -/
  target : Node
  /-- The protocol-specific message content. -/
  payload : Message
deriving Repr, BEq, ReflBEq, LawfulBEq

/-- Everything a local step emitted, in emission order per list. -/
structure Outputs (Node Message Notification : Type) where
  /-- Messages emitted by the local computation, in send order. -/
  outgoing : List (Envelope Node Message) := []
  /-- Host notifications emitted by the local computation, in emission order. -/
  notifications : List Notification := []
deriving Repr, BEq

/-- A local computation whose failure discards both its result and all outputs. -/
abbrev Effect (Node Message Notification : Type) :=
  StateT (Outputs Node Message Notification) Option

/-- A deferred host output: either a message send or a host notification. -/
inductive Output (Node Message Notification : Type) where
  /-- Send `message` to `target`. -/
  | send (message : Message) (target : Node)
  /-- Emit `notification` to the host. -/
  | notify (notification : Notification)
deriving Repr, DecidableEq

/-- The callbacks a host lends to a node for one step. Both return `Unit`. -/
structure Capabilities (Node Message Notification : Type) where
  /-- Appends a message addressed to the given node. -/
  send : Message -> Node -> Effect Node Message Notification Unit
  /-- Appends a host-visible protocol notification. -/
  notify : Notification -> Effect Node Message Notification Unit

/-- Passes deferred outputs to the host, in order. -/
def Capabilities.release {Node Message Notification : Type}
    (host : Capabilities Node Message Notification)
    : List (Output Node Message Notification) → Effect Node Message Notification Unit
  | [] => pure ()
  | .send message target :: rest => do
      host.send message target
      host.release rest
  | .notify notification :: rest => do
      host.notify notification
      host.release rest

/-- The recording host: sends become envelopes from `source`, notifications are kept. -/
def Capabilities.record {Node Message Notification : Type} (source : Node)
    : Capabilities Node Message Notification where
  send message target :=
    modify
      fun outputs =>
        {
          outputs with
            outgoing := outputs.outgoing ++ [{ source, target, payload := message }]
        }
  notify notification :=
    modify
      fun outputs =>
        { outputs with notifications := outputs.notifications ++ [notification] }

end CCF
