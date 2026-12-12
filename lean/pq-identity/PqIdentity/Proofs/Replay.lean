module

public import PqIdentity.Model
public import CCF.Proofs.Execution

/-!
Script runner, reachability soundness, and rollout checkpoints for kernel witnesses
(`Witnesses.lean`).
-/

@[expose] public section

namespace PqIdentity.Proofs.Replay

open Model
open Consensus.Model.Node (Entry termAt)

/-- A model action, or a consensus replication exchange resolved against the current
state. -/
inductive Script where
  | act (action : Action)
  /-- `primary` replicates its log and commit index to `follower`, one term per message. -/
  | sync (primary follower : NodeID)

/-- The model action delivering the latest queued message from `source` to `target`. -/
def latestDelivery (state : State) (source target : NodeID) : Option Action :=
  (state.consensusNetwork.reverse.find?
    fun envelope => envelope.source == source && envelope.target == target).map
    fun envelope => .consensus (.deliver envelope)

def pending (state : State) (source target : NodeID) : Nat :=
  state.consensusNetwork.countP
    fun envelope => envelope.source == source && envelope.target == target

/-- The end of the single-term batch after `previous`, or `previous` for a heartbeat. -/
def batchEnd (log : List Entry) (previous : Nat) : Nat :=
  let term := termAt log (previous + 1)
  previous + ((log.drop previous).takeWhile (·.term == term)).length

def syncLoop (primary follower : NodeID) : Nat -> State -> Option State
  | 0, _ => none
  | fuel + 1, state => do
      let leader <- nodeState state primary
      let replica <- nodeState state follower
      if leader.consensus.matchIndex follower == leader.consensus.log.length
          && replica.consensus.commitIndex == leader.consensus.commitIndex then
        some state
      else
        let endIndex :=
          batchEnd leader.consensus.log (leader.consensus.sentIndex follower)
        let state <- step state
                      (.consensus (.local primary (.sendEntries follower endIndex)))
        let responses := pending state follower primary
        let deliverReq <- latestDelivery state primary follower
        let state <- step state deliverReq
        let state <-  if pending state follower primary > responses then do
                        let deliverResp <- latestDelivery state follower primary
                        step state deliverResp
                      else
                        some state
        syncLoop primary follower fuel state

def runStep (state : State) : Script -> Option State
  | .act action => step state action
  | .sync primary follower => syncLoop primary follower 10 state

def runScript (state : State) : List Script -> Option State
  | [] => some state
  | script :: rest => (runStep state script).bind (runScript · rest)

private theorem syncLoop_reachable {config : Config} (primary follower : NodeID)
    (fuel : Nat) {before after : State}
    (reachable : (transitionSystem config).Reachable before)
    (ran : syncLoop primary follower fuel before = some after)
    : (transitionSystem config).Reachable after := by
  induction fuel generalizing before with
  | zero => simp [syncLoop] at ran
  | succ fuel ih =>
      simp only [syncLoop, Bind.bind, Option.bind_eq_some_iff] at ran
      obtain ⟨leader, _, replica, _, ran⟩ := ran
      split at ran
      · cases ran
        exact reachable
      · simp only [Option.bind_eq_some_iff] at ran
        obtain ⟨s1, h1, _, _, s2, h2, ran⟩ := ran
        have r2 : (transitionSystem config).Reachable s2 :=
          .step (action := _)
            (.step (action := .consensus (.local primary (.sendEntries follower _))) reachable h1)
            h2
        split at ran
        · simp only [Option.bind_eq_some_iff] at ran
          obtain ⟨_, _, s3, h3, hRest⟩ := ran
          exact ih (.step (action := _) r2 h3) hRest
        · exact ih r2 ran

theorem runStep_reachable {config : Config} (script : Script) {before after : State}
    (reachable : (transitionSystem config).Reachable before)
    (ran : runStep before script = some after)
    : (transitionSystem config).Reachable after := by
  cases script with
  | act action => exact .step (action := action) reachable ran
  | sync primary follower => exact syncLoop_reachable primary follower 10 reachable ran

theorem runScript_reachable {config : Config} (scripts : List Script)
    {before after : State} (reachable : (transitionSystem config).Reachable before)
    (ran : runScript before scripts = some after)
    : (transitionSystem config).Reachable after := by
  induction scripts generalizing before with
  | nil =>
      cases ran
      exact reachable
  | cons script rest ih =>
      simp only [runScript, Option.bind_eq_some_iff] at ran
      obtain ⟨next, stepped, ran⟩ := ran
      exact ih (runStep_reachable script reachable stepped) ran

/-- A state satisfying `property` at the end of a script is in some behaviour. -/
theorem script_witness (config : Config) (scripts : List Script)
    (property : State -> Prop) [DecidablePred property]
    (valid
      : config.initialConfiguration.Nonempty
        ∧ config.nodes.Nodup
        ∧ ∀ node ∈ config.initialConfiguration, node ∈ config.nodes)
    (holds
      : (runScript (initialState config) scripts).map (decide <| property ·) = some true)
    : ∃ (behaviour : CCF.Execution.Behaviour (transitionSystem config)) (state : State),
        state ∈ behaviour ∧ property state := by
  obtain ⟨final, ran, satisfied⟩ := Option.map_eq_some_iff.mp holds
  obtain ⟨nonempty, distinct, subset⟩ := valid
  have initialized : (transitionSystem config).init (initialState config) :=
    ⟨rfl, subset, nonempty, by simp [initialState, State.toConsensusState, Function.comp_def],
      by simpa [initialState, State.toConsensusState, Function.comp_def] using distinct, rfl,
      by simp [initialState, State.toConsensusState, Consensus.Model.protocol]⟩
  obtain ⟨behaviour, member⟩ := CCF.Execution.reachable_iff_behaviour.mp
    (runScript_reachable scripts (.initial initialized) ran)
  exact ⟨behaviour, final, member, of_decide_eq_true satisfied⟩

/-! ## Shared configurations and checkpoints -/

def twoNodes : Config := { initialConfiguration := {1, 2}, nodes := [1, 2, 3] }

/-- Replicate twice, so followers also learn the commit index. -/
def commitAll (primary : NodeID) (followers : List NodeID) : List Script :=
  (followers ++ followers).map (.sync primary ·)

def bootstrap (followers : List NodeID) : List Script :=
  .act (.sign 1) :: commitAll 1 followers

def distribute (holder : NodeID) (targets : List NodeID) (key : KeyId) : List Script :=
  targets.flatMap
    fun target =>
      [.act (.pull target holder .hybrid), .act (.deliver ⟨holder, target, key, .hybrid⟩)]

/-- Node 1 has committed key `(1, 0)`; node 2 is ready to pull it, and keeps running if its
timer expires first. -/
def pullReady : List Script :=
  bootstrap [2]
  ++ [.act (.commitKey 1), .act (.sign 1)]
  ++ commitAll 1 [2]
  ++ [.act (.startRolloutTimer 1), .act (.startRolloutTimer 2)]

/-- Node 2 receives key `(1, 0)`, committed by node 1. -/
def keyReceived : List Script :=
  pullReady ++ distribute 1 [2] (1, 0)

/-- Both timers expire and node 2 reports holding the key, so node 1 can append the
activation. -/
def activationReady : List Script :=
  keyReceived ++ [.act (.rolloutTimeout 1), .act (.rolloutTimeout 2), .act (.report 2 1)]

/-- Node 1 adopts the speculative ledger identity before signing its activation. -/
def jointSigning : List Script :=
  activationReady ++ [.act (.writeActivation 1), .act (.updateSigningIdentity 1)]

def activationCommitted : List Script :=
  jointSigning ++ [.act (.sign 1)] ++ commitAll 1 [2]

def rolloutDone : List Script :=
  activationCommitted
  ++ [
    .act (.updateSigningIdentity 2),
    .act (.applyCommittedActivation 1),
    .act (.applyCommittedActivation 2)
  ]

end PqIdentity.Proofs.Replay
