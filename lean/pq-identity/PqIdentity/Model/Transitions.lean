module

public import PqIdentity.Model.Types

@[expose] public section

namespace PqIdentity.Model

/-- A node can sign a transaction when it is live, is in the configuration or retired
without its retirement being committed and, once the identity is active, holds its
private key. -/
def CanSign (state : State) (node : NodeId) : Prop :=
  (node ∈ state.trusted ∨ node ∈ state.retiring)
  ∧ node ∉ state.crashed
  ∧ (state.phase.isActive = true -> node ∈ state.holders)

instance (state : State) (node : NodeId) : Decidable (CanSign state node) :=
  inferInstanceAs
    (Decidable
      ((node ∈ state.trusted ∨ node ∈ state.retiring)
        ∧ node ∉ state.crashed
        ∧ (state.phase.isActive = true -> node ∈ state.holders)))

/-- Run a transition that commits a transaction. Committing needs a signature from the
latest elected primary, so the transition is disabled unless that primary can sign. -/
def withCommitter (state : State) (body : NodeId -> Option State) : Option State :=
  match state.primary with
  | some (node, _) => if CanSign state node then body node else none
  | none => none

/-- The number of nodes of `trusted` that acknowledged holding the key. -/
def ackedCount (acks trusted : List NodeId) : Nat :=
  trusted.countP fun node => decide (node ∈ acks)

/-- The nodes of the configuration that acknowledged holding the key. -/
def acknowledged (state : State) : List NodeId :=
  state.trusted.filter fun node => decide (node ∈ state.acks)

/-- The nodes of the configuration that did not acknowledge holding the key. -/
def unacknowledged (state : State) : List NodeId :=
  state.trusted.filter fun node => !decide (node ∈ state.acks)

/-- The number of `voters` that are in the configuration. -/
def configurationVotes (trusted voters : List NodeId) : Nat :=
  voters.countP fun voter => decide (voter ∈ trusted)

/-- A node may be sent the private key when it is in the configuration or, if the
service releases the key to retiring nodes, retired without its retirement being
committed. -/
def MayReceive (config : Config) (state : State) (node : NodeId) : Prop :=
  node ∈ state.trusted ∨ (config.releaseToRetiring = true ∧ node ∈ state.retiring)

instance (config : Config) (state : State) (node : NodeId)
    : Decidable (MayReceive config state node) :=
  inferInstanceAs
    (Decidable
      (node ∈ state.trusted ∨ (config.releaseToRetiring = true ∧ node ∈ state.retiring)))

/-- A node wins an election. Its voters are live, started, and in the configuration or
retired without their retirement being committed. They include a majority of the
configuration. The implementation also needs a majority of each earlier configuration
that is still active, which the model does not require: it permits more elections. -/
def elect (state : State) (node : NodeId) (voters : List NodeId) : Option State :=
  if node ∈ voters
      ∧ voters.Nodup
      ∧ (∀ voter ∈ voters,
          (voter ∈ state.trusted ∨ voter ∈ state.retiring)
          ∧ voter ∉ state.crashed
          ∧ voter ∉ state.unstarted)
      ∧ state.trusted.length < 2 * configurationVotes state.trusted voters then
    some { state with primary := some (node, voters) }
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

/-- A node that was never part of the service joins the configuration. It has not
started and does not hold the private key yet. -/
def trust (state : State) (node : NodeId) : Option State :=
  withCommitter state
    fun _ =>
      if node ∉ state.trusted ∧ Entry.trust node ∉ state.ledger then
        some
          {
            state with
              trusted := node :: state.trusted
              unstarted := node :: state.unstarted
              ledger := state.ledger ++ [.trust node]
          }
      else
        none

/-- A node that joined the configuration starts. Once the identity is active, it only
starts after it has received the private key. -/
def start (state : State) (node : NodeId) : Option State :=
  if node ∈ state.unstarted
      ∧ node ∉ state.crashed
      ∧ (state.phase.isActive = true -> node ∈ state.holders) then
    some { state with unstarted := state.unstarted.filter (· != node) }
  else
    none

/-- Governance retires a node from the configuration. The node keeps voting and can
still be elected until its retirement is committed. -/
def retire (state : State) (node : NodeId) : Option State :=
  withCommitter state
    fun _ =>
      if node ∈ state.trusted then
        some
          {
            state with
              trusted := state.trusted.filter (· != node)
              retiring := node :: state.retiring
              ledger := state.ledger ++ [.retire node]
          }
      else
        none

/-- The retirement of a node is committed: it no longer votes and cannot be elected. -/
def completeRetirement (state : State) (node : NodeId) : Option State :=
  withCommitter state
    fun _ =>
      if node ∈ state.retiring then
        some
          {
            state with
              retiring := state.retiring.filter (· != node)
              ledger := state.ledger ++ [.retirementCommitted node]
          }
      else
        none

/-- The attestation policy changes and no longer accepts a node. The node keeps its
status until it is retired. -/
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

/-- The primary generates a fresh key, keeps the private key and commits the public key. -/
def propose (state : State) : Option State :=
  withCommitter state
    fun primary =>
      if state.phase = .idle then
        some
          {
            state with
              phase := .distributing state.nextKey
              nextKey := state.nextKey + 1
              holders := [primary]
              acks := []
              ledger := state.ledger ++ [.commitment state.nextKey primary]
          }
      else
        none

/-- A key holder in the configuration sends the private key to a node that may receive
it and whose attestation satisfies the policy, and only over a session using a hybrid
group. -/
def send (config : Config) (state : State) (source target : NodeId) (group : Group)
    : Option State :=
  match state.phase.key? with
  | some key =>
      if source ∈ state.holders
          ∧ source ∈ state.trusted
          ∧ MayReceive config state target
          ∧ target ∉ state.revoked
          ∧ group = .hybrid then
        some { state with wire := state.wire ++ [⟨source, target, key, group⟩] }
      else
        none
  | none => none

/-- A live node accepts a recorded message when it carries the committed key over a
hybrid session and its sender is in the configuration. -/
def deliver (state : State) (transfer : Transfer) : Option State :=
  if transfer ∈ state.wire
      ∧ state.phase.key? = some transfer.key
      ∧ transfer.group = .hybrid
      ∧ transfer.source ∈ state.trusted
      ∧ transfer.target ∉ state.crashed
      ∧ transfer.target ∉ state.holders then
    some { state with holders := transfer.target :: state.holders }
  else
    none

/-- A configuration member holding the private key records that on the ledger. -/
def ack (state : State) (node : NodeId) : Option State :=
  withCommitter state
    fun _ =>
      match state.phase.key? with
      | some key =>
          if node ∈ state.holders ∧ node ∈ state.trusted ∧ node ∉ state.acks then
            some
              {
                state with
                  acks := node :: state.acks
                  ledger := state.ledger ++ [.ack key node]
              }
          else
            none
      | none => none

/-- The primary, holding the private key, activates the identity once a majority of the
configuration has acknowledged. The same transaction retires every node of the
configuration that did not acknowledge. -/
def activate (state : State) : Option State :=
  withCommitter state
    fun primary =>
      match state.phase with
      | .distributing key =>
          if primary ∈ state.holders
              ∧ state.trusted.length < 2 * ackedCount state.acks state.trusted then
            some
              {
                state with
                  phase := .active key
                  trusted := acknowledged state
                  retiring := state.retiring ++ unacknowledged state
                  ledger := state.ledger ++ [.activation key (unacknowledged state)]
              }
          else
            none
      | _ => none

/-- The rollout in progress is abandoned and its key is never used. -/
def abandon (state : State) : Option State :=
  withCommitter state
    fun _ =>
      match state.phase with
      | .distributing key =>
          some
            {
              state with
                phase := .idle
                holders := []
                acks := []
                ledger := state.ledger ++ [.abandon key]
            }
      | _ => none

/-- The primary emits a signature transaction, signed with the ML-DSA key exactly when
the identity is active. -/
def sign (state : State) : Option State :=
  withCommitter state
    fun _ =>
      some
        {
          state with
            ledger :=
              state.ledger
              ++ [.signature (if state.phase.isActive then state.phase.key? else none)]
        }

/-- Dispatch an action to its guarded transition; `none` means the action is disabled. -/
def step (config : Config) (state : State) (action : Action) : Option State :=
  match action with
  | .elect node voters => elect state node voters
  | .crash node => crash state node
  | .trust node => trust state node
  | .start node => start state node
  | .retire node => retire state node
  | .completeRetirement node => completeRetirement state node
  | .revoke node => revoke state node
  | .propose => propose state
  | .send source target group => send config state source target group
  | .deliver transfer => deliver state transfer
  | .ack node => ack state node
  | .activate => activate state
  | .abandon => abandon state
  | .sign => sign state

end PqIdentity.Model
