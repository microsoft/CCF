module

public import PqIdentity.Model

import Consensus.Proofs.Liveness.Invariants
import CCF.Proofs.Finset

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (Effects Input NodeState)
open Consensus.Model.Node (configurationHistory latestConfigurationMembers)

theorem nodeState_updateNode_eq {state : State} {node : NodeID}
    {before after : NodeState} {outgoing : List Consensus.Model.Envelope}
    (found : nodeState state node = some before)
    : nodeState (state.updateNode node after outgoing) node = some after := by
  have aux (xs : List (NodeID × NodeState))
      (h : (xs.find? fun entry => entry.1 == node).map Prod.snd = some before)
      : ((xs.map fun entry => if entry.1 == node then (node, after) else entry).find?
          fun entry => entry.1 == node).map Prod.snd = some after := by
    induction xs with
    | nil => simp at h
    | cons hd tl ih =>
        cases he : (hd.1 == node)
        · simp only [List.find?_cons, he, List.map_cons, Bool.false_eq_true, ↓reduceIte] at h ⊢
          exact ih h
        · simp [beq_iff_eq.mp he]
  exact aux state.nodes found

theorem nodeState_updateNode_ne {state : State} {node other : NodeID}
    {after : NodeState} {outgoing : List Consensus.Model.Envelope}
    (hNe : other ≠ node)
    : nodeState (state.updateNode node after outgoing) other = nodeState state other := by
  have aux (xs : List (NodeID × NodeState))
      : ((xs.map fun entry => if entry.1 == node then (node, after) else entry).find?
          fun entry => entry.1 == other).map Prod.snd
        = (xs.find? fun entry => entry.1 == other).map Prod.snd := by
    induction xs with
    | nil => rfl
    | cons hd tl ih =>
        cases he : (hd.1 == node)
        · simp only [List.map_cons, List.find?_cons, he, Bool.false_eq_true, ↓reduceIte]
          split <;> first | rfl | exact ih
        · have e := beq_iff_eq.mp he
          simpa [he, e, beq_false_of_ne hNe.symm] using ih
  exact aux state.nodes

theorem nodes_keys_updateNode (state : State) (node : NodeID) (after : NodeState)
    (outgoing : List Consensus.Model.Envelope)
    : (state.updateNode node after outgoing).nodes.map Prod.fst
      = state.nodes.map Prod.fst := by
  simp only [State.updateNode, List.map_map]
  refine List.map_congr_left ?_
  intro entry _
  simp only [Function.comp_def]
  split <;> simp_all

theorem stepNode_eq_some {state next : State} {node : NodeID} {input : Input}
    {effects : Effects} (h : stepNode state node input = some (next, effects))
    : ∃ before after,
        nodeState state node = some before
        ∧ Node.step state.rolloutTxs node before input = some (after, effects)
        ∧ next = state.applyNodeStep node after effects := by
  simp only [stepNode, Bind.bind, Option.bind_eq_some_iff, pure, Option.some.injEq,
    Prod.mk.injEq, Prod.exists] at h
  obtain ⟨before, found, after, _, ran, rfl, rfl⟩ := h
  exact ⟨before, after, found, ran, rfl⟩

theorem stepNode_map_eq_some {state next : State} {node : NodeID} {input : Input}
    (h : (stepNode state node input).map Prod.fst = some next)
    : ∃ before after effects,
        nodeState state node = some before
        ∧ Node.step state.rolloutTxs node before input = some (after, effects)
        ∧ next = state.applyNodeStep node after effects := by
  obtain ⟨⟨_, effects⟩, ran, rfl⟩ := Option.map_eq_some_iff.mp h
  obtain ⟨before, after, found, ran, eq⟩ := stepNode_eq_some ran
  exact ⟨before, after, effects, found, ran, eq⟩

theorem nodeState_applyNodeStep_eq {state : State} {node : NodeID}
    {before after : NodeState} {effects : Effects}
    (found : nodeState state node = some before)
    : nodeState (state.applyNodeStep node after effects) node = some after :=
  nodeState_updateNode_eq
    (state := { state with rolloutTxs := _, messages := _ }) (before := before) found

theorem nodeState_applyNodeStep_ne {state : State} {node other : NodeID}
    {after : NodeState} {effects : Effects} (hne : other ≠ node)
    : nodeState (state.applyNodeStep node after effects) other = nodeState state other :=
  nodeState_updateNode_ne (state := { state with rolloutTxs := _, messages := _ }) hne

theorem committedView_found {state : State} {node : NodeID} {ns : NodeState}
    (found : nodeState state node = some ns)
    : committedView state node = ns.committedView state.rolloutTxs := by
  simp [committedView, found, Node.NodeState.committedView]

theorem speculativeView_found {state : State} {node : NodeID} {ns : NodeState}
    (found : nodeState state node = some ns)
    : speculativeView state node = ns.speculativeView state.rolloutTxs := by
  simp [speculativeView, found, Node.NodeState.speculativeView]

theorem requestKey_unchanged {txs : List TxPayload} {self : NodeID}
    {before after : NodeState} {effects : Effects}
    (ran : Node.step txs self before .requestKey = some (after, effects))
    : after = before ∧ effects = {} := by
  cases hp : Node.rolloutKey (before.committedView txs).phase <;>
    simp [Node.step, Node.requestKey, hp, guard, Bind.bind, failure, pure] at ran
  grind

theorem sendAck_unchanged {txs : List TxPayload} {self : NodeID}
    {before after : NodeState} {effects : Effects} {key : KeyId}
    (ran : Node.step txs self before .sendAck = some (after, effects))
    (ack : effects.ackKey = some key)
    : after = before ∧ effects = { ackKey := some key } ∧ key ∈ before.heldKeys := by
  cases phase : (before.committedView txs).phase <;>
    simp [Node.step, Node.sendAck, phase, guard, Bind.bind, failure, pure] at ran
  grind

theorem serveJoin_snapshot {txs : List TxPayload} {self joiner : NodeID}
    {group : Node.KeyExchangeGroup} {idx : Nat} {before after : NodeState}
    {effects : Effects}
    (ran
      : Node.step txs self before (.serveJoin joiner group idx) = some (after, effects))
    : after = before
      ∧ effects.outgoing = []
      ∧ effects.rolloutTx = none
      ∧ effects.snapshot = some (before.consensus.log.take idx)
      ∧ idx ≤ before.consensus.commitIndex := by
  cases hk : Node.rolloutKey (before.committedView txs).phase <;>
    simp [Node.step, Node.serveJoin, hk, guard, Bind.bind, failure, pure] at ran
  all_goals grind

theorem servePull_unchanged {txs : List TxPayload} {self requester : NodeID}
    {group : Node.KeyExchangeGroup} {before after : NodeState} {effects : Effects}
    (ran : Node.step txs self before (.servePull requester group) = some (after, effects))
    : after = before ∧ effects.outgoing = [] ∧ effects.rolloutTx = none := by
  cases hk : Node.rolloutKey (before.committedView txs).phase <;>
    simp [Node.step, Node.servePull, hk, guard, Bind.bind, failure, pure] at ran
  grind

theorem localConsensus_eq_some {self : NodeID} {before after : NodeState}
    {event : Consensus.Model.Node.Event} {effects : Effects}
    (h : Node.runLocalConsensus self before event = some (after, effects))
    : ∃ cs eff,
        (Consensus.Model.Node.step (CCF.Capabilities.record self)
            self before.consensus event).run
            {}
          = some (cs, eff)
        ∧ after = { before with consensus := cs }
        ∧ effects = { outgoing := eff.outgoing } := by
  simp only [Node.runLocalConsensus, Bind.bind, Option.bind_eq_some_iff,
    guard, failure, pure, Option.some.injEq, Prod.mk.injEq, Prod.exists] at h
  split at h
  · obtain ⟨_, _, cs, eff, h, rfl, rfl⟩ := h
    exact ⟨cs, eff, h, rfl, rfl⟩
  · simp at h

private theorem localConsensus_running {self : NodeID} {before after : NodeState}
    {event : Consensus.Model.Node.Event} {effects : Effects}
    (h : Node.runLocalConsensus self before event = some (after, effects))
    : before.lifecycle = .running := by
  by_cases running : before.lifecycle = .running
  · exact running
  · simp [Node.runLocalConsensus, Bind.bind, guard, pure, failure, running] at h

theorem appendRolloutTx_effects {self : NodeID} {before after : NodeState}
    {req : Consensus.Model.Node.ReqID} {payload : TxPayload} {effects : Effects}
    (ran : Node.appendRolloutTx self before req payload = some (after, effects))
    : effects.rolloutTx = some payload ∧ effects.keyMessage = none := by
  simp [Node.appendRolloutTx, guard, failure, pure, Bind.bind, Option.bind_eq_some_iff] at ran
  obtain ⟨_, _, base, h, rfl, rfl⟩ := ran
  obtain ⟨_, _, _, _, rfl⟩ := localConsensus_eq_some h
  exact ⟨rfl, rfl⟩

theorem initAsJoiner_noMessage {txs : List TxPayload} {self : NodeID}
    {entries : List Consensus.Model.Node.Entry} {key : Option KeyId}
    {before after : NodeState} {effects : Effects}
    (ran : Node.step txs self before (.initAsJoiner entries key) = some (after, effects))
    : effects.keyMessage = none := by
  simp [Node.step, Node.initAsJoiner, guard, failure, Bind.bind, Option.bind_eq_some_iff] at ran
  obtain ⟨_, base, h, _, rfl⟩ := ran
  obtain ⟨_, _, _, _, rfl⟩ := localConsensus_eq_some (after := base) h
  rfl

theorem recordAck_effects {txs : List TxPayload} {self node : NodeID}
    {before after : NodeState} {key : KeyId} {req : Consensus.Model.Node.ReqID}
    {effects : Effects}
    (ran : Node.step txs self before (.recordAck node key req) = some (after, effects))
    : effects.rolloutTx = some (.ack node key) ∧ effects.keyMessage = none := by
  simp only [Node.step, Node.recordAck, Bind.bind, guard, pure, failure] at ran
  split at ran
  · exact appendRolloutTx_effects ran
  · contradiction

/-- Evidence carried by a local transition, independent of the global action. -/
structure LocalFrame {txs : List TxPayload} {self : NodeID} {before : NodeState}
    {input : Input} {after : NodeState} {effects : Effects}
    : Prop where
  keySource
    : ∀ key ∈ after.heldKeys,
        key ∈ before.heldKeys
        ∨ effects.rolloutTx = some (.commitment key self)
        ∨ (∃ msg,
            input = .receiveKey msg
            ∧ msg.key = key
            ∧ msg.group = .hybrid
            ∧ msg.target = self)
        ∨ (∃ entries, input = .initAsJoiner entries (some key))
  signingKey
    : ∀ key,
        after.signingIdentity = .joint key
        -> after.signingIdentity = before.signingIdentity
              ∧ (key ∈ before.heldKeys -> key ∈ after.heldKeys)
            ∨ key ∈ after.heldKeys
  preservesCustody
    : after.lifecycle = .crashed
      ∨ (before.lifecycle ≠ .crashed ∧ ∀ key ∈ before.heldKeys, key ∈ after.heldKeys)
  ackSource
    : ∀ node key,
        effects.rolloutTx = some (.ack node key) -> ∃ req, input = .recordAck node key req
  activationSource
    : ∀ key,
        effects.rolloutTx = some (.activation key) -> ∃ req, input = .writeActivation req
  nonce
    : before.keyNonce ≤ after.keyNonce
      ∧ ∀ key generator,
          effects.rolloutTx = some (.commitment key generator)
          → key = (self, before.keyNonce) ∧ before.keyNonce < after.keyNonce
  newServing
    : ∀ key,
        before.servingIdentity ≠ .joint key
        -> after.servingIdentity = .joint key
        -> (before.committedView txs).phase = .active key ∧ key ∈ before.heldKeys
  keyMessage
    : ∀ msg,
        effects.keyMessage = some msg
        -> msg.source = self
            ∧ msg.group = .hybrid
            ∧ msg.target ∈ before.consensus.activeMembers
            ∧ (before.speculativeView txs).validAttestation msg.target = true
  joinTarget
    : ∀ target group idx msg,
        input = .serveJoin target group idx
        -> effects.keyMessage = some msg
        -> msg.target = target
  consensusTrace
    : (after.consensus = before.consensus ∧ effects.outgoing = [])
      ∨ ∃ event cs eff,
          (Consensus.Model.Node.step (CCF.Capabilities.record self)
              self before.consensus event).run
              {}
            = some (cs, eff)
          ∧ after.consensus = cs
          ∧ effects.outgoing = eff.outgoing
          ∧ (∀ entries,
              event = .internal (.initAsBackup entries)
              -> ∃ key, input = .initAsJoiner entries key)
          ∧ (∀ source msg,
              event = .receive source msg -> input = .consensus (.receive source msg))

theorem consensus_eq_some {txs : List TxPayload} {self : NodeID} {before : NodeState}
    {event : Consensus.Model.Node.Event} {result : NodeState × Effects}
    (h : Node.consensus txs self before event = some result)
    : (∀ input, event = .internal input -> Node.isExternalConsensusInput input = true)
      ∧ Node.runLocalConsensus self before event = some result := by
  obtain ⟨after, effects⟩ := result
  cases event with
  | internal input =>
      by_cases g : Node.isExternalConsensusInput input = true
      · simp_all [Node.consensus, Bind.bind, guard, pure, Option.bind_eq_some_iff]
      · simp_all [Node.consensus, Bind.bind, guard, pure, failure]
  | receive source msg =>
      refine ⟨by simp, ?_⟩
      cases msg <;>
        simp [Node.consensus, Bind.bind, guard, pure, failure, Option.bind_eq_some_iff] at h <;>
        grind

private theorem trusted_mem_active {txs : List TxPayload} {ns : NodeState} {node : NodeID}
    (trusted : node ∈ (ns.speculativeView txs).trusted)
    : node ∈ ns.consensus.activeMembers := by
  let history := configurationHistory ns.consensus.log
  change node ∈ latestConfigurationMembers history at trusted
  cases last : history.getLast? with
  | none => simp [latestConfigurationMembers, last, CCF.Finset.notMem_empty] at trusted
  | some configuration =>
      have nonempty : history ≠ [] := by
        intro empty
        simp [empty] at last
      have dropLt : (history.filter (·.index ≤ ns.consensus.commitIndex)).length - 1
          < history.length := by
        have le := List.length_filter_le (·.index ≤ ns.consensus.commitIndex) history
        have pos := List.length_pos_iff.mpr nonempty
        omega
      apply Consensus.Proofs.Liveness.mem_configurationMembers_iff.mpr
      refine ⟨configuration, List.mem_of_getLast? ?_, ?_⟩
      · change (history.drop
          ((history.filter (·.index ≤ ns.consensus.commitIndex)).length - 1)).getLast? =
          some configuration
        simp [List.getLast?_drop, Nat.not_le.mpr dropLt, last]
      · simpa [latestConfigurationMembers, last] using trusted

theorem localFrame {txs : List TxPayload} {self : NodeID} {before after : NodeState}
    {input : Input} {effects : Effects}
    (ran : Node.step txs self before input = some (after, effects))
    : @LocalFrame txs self before input after effects := by
  cases input <;> simp only [Node.step] at ran
  case' consensus => obtain ⟨_, ran⟩ := consensus_eq_some ran
  all_goals
    try simp only [Node.sign, Node.commitKey, Node.setAttestationPolicy,
      Node.appendRolloutTx, Node.requestKey, Node.servePull,
      Node.receiveKey, Node.sendAck, Node.recordAck, Node.writeActivation,
      Node.updateSigningIdentity, Node.applyCommittedActivation, Node.serveJoin,
      Node.initAsJoiner, Node.crash, Bind.bind, Option.bind_eq_some_iff, guard,
      failure, pure, Option.some.injEq, Prod.mk.injEq, Prod.exists] at ran
  all_goals
    repeat first
      | simp (config := { failIfUnchanged := true }) only [Option.bind_eq_some_iff] at ran
      | simp (config := { failIfUnchanged := true }) at ran
      | split at ran
      | rcases ran with ⟨_, ran⟩
  all_goals try contradiction
  all_goals
    try
      have running := localConsensus_running
        (by assumption : Node.runLocalConsensus _ _ _ = some (_, _))
      have hc := localConsensus_eq_some
        (by assumption : Node.runLocalConsensus _ _ _ = some (_, _))
      obtain ⟨cs, eff, hStep, hAfter, hEffects⟩ := hc
    subst_vars
    constructor <;> (try simp_all) <;> try grind [trusted_mem_active]
  all_goals
    right
    refine ⟨_, _, _, hStep, rfl, rfl, ?_, ?_⟩
    · intro entries eq
      try simp only [Consensus.Model.Node.Event.internal.injEq] at eq
      subst_vars
      simp_all [Node.isExternalConsensusInput]
    · simp

def FreshInput (slots : Nat) : Input → Prop
  | .commitKey req
  | .setAttestationPolicy req _
  | .recordAck _ _ req
  | .writeActivation req =>
      req = rolloutReqId slots
  | _ => True

/-- Every global transition is one local update, a delivery, or a two-node exchange. -/
inductive StepTrace (state : State) : State -> Prop where
  | atomic {node input next effects}
    (ran : stepNode state node input = some (next, effects))
    (received : ∀ msg, input = .receiveKey msg -> msg ∈ state.messages)
    (noJoin : ∀ entries key, input ≠ .initAsJoiner entries key)
    (noReceive : ∀ source msg, input ≠ .consensus (.receive source msg))
    (noAck : ∀ node key req, input ≠ .recordAck node key req)
    (fresh : FreshInput state.rolloutTxs.length input)
    : StepTrace state next
  | consensusDelivery {envelope next effects}
    (queued : state.consensusNetwork.contains envelope = true)
    (ran
      : stepNode
          {
            state with
              consensusNetwork :=
                CCF.MultiNodeTransitionSystem.removeOne envelope state.consensusNetwork
          }
          envelope.target (.consensus (.receive envelope.source envelope.payload))
        = some (next, effects))
    : StepTrace state next
  | pull {requester responder group mid next request response}
    (asked : stepNode state requester .requestKey = some (mid, request))
    (sent : stepNode mid responder (.servePull requester group) = some (next, response))
    : StepTrace state next
  | ack {node primary key mid next request response}
    (sent : stepNode state node .sendAck = some (mid, request))
    (ackKey : request.ackKey = some key)
    (recorded
      : stepNode mid primary (.recordAck node key (rolloutReqId mid.rolloutTxs.length))
        = some (next, response))
    : StepTrace state next
  | join {joiner responder group idx mid next response initialized entries}
    (sent : stepNode state responder (.serveJoin joiner group idx) = some (mid, response))
    (snapshot : response.snapshot = some entries)
    (joined
      : stepNode mid joiner (.initAsJoiner entries (response.keyMessage.map (·.key)))
        = some (next, initialized))
    : StepTrace state next

theorem stepTrace {state next : State} {action : Action}
    (ran : step state action = some next)
    : StepTrace state next := by
  cases action with
  | consensus action =>
      cases action with
      | «local» node input =>
          obtain ⟨⟨_, _⟩, h, rfl⟩ := Option.map_eq_some_iff.mp ran
          exact .atomic h (by simp) (by simp) (by simp) (by simp) (by simp [FreshInput])
      | deliver env =>
          simp only [step, Bind.bind, Option.bind_eq_some_iff, guard, pure, failure] at ran
          split at ran
          · obtain ⟨_, _, mapped⟩ := ran
            obtain ⟨⟨_, _⟩, h, rfl⟩ := Option.map_eq_some_iff.mp mapped
            exact .consensusDelivery (by assumption) h
          · simp at ran
  | deliver msg =>
      simp only [step, Bind.bind, Option.bind_eq_some_iff, guard, pure, failure] at ran
      split at ran
      · obtain ⟨_, _, mapped⟩ := ran
        obtain ⟨⟨_, _⟩, h, rfl⟩ := Option.map_eq_some_iff.mp mapped
        exact .atomic h (by intro _ eq; cases eq; assumption) (by simp) (by simp) (by simp)
          (by simp [FreshInput])
      · simp at ran
  | pull requester responder group =>
      simp only [step, Bind.bind, Option.bind_eq_some_iff, Prod.exists] at ran
      obtain ⟨_, _, asked, mapped⟩ := ran
      obtain ⟨⟨_, _⟩, sent, rfl⟩ := Option.map_eq_some_iff.mp mapped
      exact .pull asked sent
  | ack node primary =>
      simp only [step, Bind.bind, Option.bind_eq_some_iff, Prod.exists] at ran
      obtain ⟨_, _, sent, _, _, key, mapped⟩ := ran
      obtain ⟨⟨_, _⟩, recorded, rfl⟩ := Option.map_eq_some_iff.mp mapped
      exact .ack sent key recorded
  | join joiner responder group idx =>
      simp only [step, Bind.bind, Option.bind_eq_some_iff, Prod.exists] at ran
      obtain ⟨_, _, sent, _, snapshot, mapped⟩ := ran
      obtain ⟨⟨_, _⟩, joined, rfl⟩ := Option.map_eq_some_iff.mp mapped
      exact .join sent snapshot joined
  | _ =>
      obtain ⟨⟨_, _⟩, h, rfl⟩ := Option.map_eq_some_iff.mp ran
      exact .atomic h (by simp) (by simp) (by simp) (by simp) (by simp [FreshInput])

end PqIdentity.Proofs
