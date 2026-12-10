module

public import PqIdentity.Model.Types

@[expose] public section

namespace PqIdentity.Model

/-- A node can sign a transaction when it is running, is in the configuration and, once
the identity is active, holds its private key. -/
def CanSign (state : State) (node : NodeId) : Prop :=
  node ∈ state.trusted
  ∧ node ∉ state.crashed
  ∧ (state.phase = .active -> node ∈ state.holders)

instance (state : State) (node : NodeId) : Decidable (CanSign state node) :=
  inferInstanceAs
    (Decidable
      (node ∈ state.trusted
        ∧ node ∉ state.crashed
        ∧ (state.phase = .active -> node ∈ state.holders)))

/-- `nodes` are a running, started majority of the configuration. -/
def Quorum (state : State) (nodes : List NodeId) : Prop :=
  nodes.Nodup
  ∧ (∀ node ∈ nodes, node ∈ state.trusted ∧ node ∉ state.crashed ∧ node ∉ state.unstarted)
  ∧ state.trusted.length < 2 * nodes.length

instance (state : State) (nodes : List NodeId) : Decidable (Quorum state nodes) :=
  inferInstanceAs
    (Decidable
      (nodes.Nodup
        ∧ (∀ node ∈ nodes,
            node ∈ state.trusted ∧ node ∉ state.crashed ∧ node ∉ state.unstarted)
        ∧ state.trusted.length < 2 * nodes.length))

/-- Run a transition that commits a transaction. Committing needs a signature from the
latest elected primary, so the transition is disabled unless that primary can sign. Only
the activation also needs acknowledgements. -/
def withCommitter (state : State) (body : NodeId -> Option State) : Option State :=
  match state.primary with
  | some node => if CanSign state node then body node else none
  | none => none

/-- A node wins an election with the votes of a quorum that includes it. -/
def elect (state : State) (node : NodeId) (voters : List NodeId) : Option State :=
  if node ∈ voters ∧ Quorum state voters then
    some { state with primary := some node }
  else
    none

/-- A node stops and loses the private key it held. -/
def crash (state : State) (node : NodeId) : Option State :=
  some
    {
      state with
        crashed := node :: state.crashed
        holders := state.holders.filter (· != node)
    }

/-- A node joins the configuration. It has not started and does not hold the private key
yet. -/
def trust (state : State) (node : NodeId) : Option State :=
  withCommitter state
    fun _ =>
      if node ∉ state.trusted then
        some
          {
            state with
              trusted := node :: state.trusted
              unstarted := node :: state.unstarted
              ledger := state.ledger ++ [.trust node]
          }
      else
        none

/-- A node that joined the configuration starts. Once the public key is committed, the
node only starts after it has received the private key. -/
def start (state : State) (node : NodeId) : Option State :=
  if node ∈ state.unstarted
      ∧ node ∉ state.crashed
      ∧ (state.phase = .idle ∨ node ∈ state.holders) then
    some { state with unstarted := state.unstarted.filter (· != node) }
  else
    none

/-- The attestation policy stops accepting a node. -/
def revoke (state : State) (node : NodeId) : Option State :=
  withCommitter state
    fun _ =>
      if node ∉ state.revoked then
        some
          {
            state with
              revoked := node :: state.revoked
              ledger := state.ledger ++ [.revoke node]
          }
      else
        none

/-- The primary generates the key, keeps the private key and commits the public key. This
starts the only rollout of the service: there is no transition back to `idle`. -/
def propose (state : State) : Option State :=
  withCommitter state
    fun primary =>
      if state.phase = .idle then
        some
          {
            state with
              phase := .distributing
              holders := [primary]
              ledger := state.ledger ++ [.commitment primary]
          }
      else
        none

/-- A key holder in the configuration sends the private key to a configuration member
whose attestation satisfies the policy, and only over a session using a hybrid group. -/
def send (state : State) (source target : NodeId) (group : Group) : Option State :=
  if source ∈ state.holders
      ∧ source ∈ state.trusted
      ∧ target ∈ state.trusted
      ∧ target ∉ state.revoked
      ∧ group = .hybrid then
    some { state with wire := state.wire ++ [⟨target, group⟩] }
  else
    none

/-- A running node accepts a recorded message sent to it over a hybrid session. -/
def deliver (state : State) (transfer : Transfer) : Option State :=
  if transfer ∈ state.wire
      ∧ transfer.group = .hybrid
      ∧ transfer.target ∉ state.crashed
      ∧ transfer.target ∉ state.holders then
    some { state with holders := transfer.target :: state.holders }
  else
    none

/-- The rollout timer of a started node fires while the key is being distributed. The
node shuts down unless it holds the private key. -/
def timeout (state : State) (node : NodeId) : Option State :=
  if state.phase = .distributing
      ∧ node ∈ state.trusted
      ∧ node ∉ state.unstarted
      ∧ node ∉ state.crashed
      ∧ node ∉ state.expired then
    some
      (if node ∈ state.holders then
          { state with expired := node :: state.expired }
        else
          { state with crashed := node :: state.crashed })
  else
    none

/-- The primary, whose timer has fired and which holds the private key, activates the
identity. The transaction is the first one signed with the identity, so only nodes that
hold the private key acknowledge it: it commits when a quorum of them, including the
primary, has. The configuration is not changed. -/
def activate (state : State) (ackers : List NodeId) : Option State :=
  withCommitter state
    fun primary =>
      if state.phase = .distributing
          ∧ primary ∈ state.expired
          ∧ primary ∈ ackers
          ∧ Quorum state ackers
          ∧ (∀ acker ∈ ackers, acker ∈ state.holders) then
        some
          {
            state with
              phase := .active
              ledger := state.ledger ++ [.activation]
          }
      else
        none

/-- The primary emits a signature transaction, also signed with the ML-DSA key exactly
when the identity is active. -/
def sign (state : State) : Option State :=
  withCommitter state
    fun _ =>
      some
        {
          state with
            ledger := state.ledger ++ [.signature (decide (state.phase = .active))]
        }

/-- A started node that sees the identity active, and so transactions signed with it,
without holding its private key shuts down. -/
def shutDown (state : State) (node : NodeId) : Option State :=
  if state.phase = .active
      ∧ node ∈ state.trusted
      ∧ node ∉ state.unstarted
      ∧ node ∉ state.crashed
      ∧ node ∉ state.holders then
    some { state with crashed := node :: state.crashed }
  else
    none

/-- Dispatch an action to its guarded transition; `none` means the action is disabled. -/
def step (state : State) (action : Action) : Option State :=
  match action with
  | .elect node voters => elect state node voters
  | .crash node => crash state node
  | .trust node => trust state node
  | .start node => start state node
  | .revoke node => revoke state node
  | .propose => propose state
  | .send source target group => send state source target group
  | .deliver transfer => deliver state transfer
  | .timeout node => timeout state node
  | .activate ackers => activate state ackers
  | .sign => sign state
  | .shutDown node => shutDown state node

end PqIdentity.Model
