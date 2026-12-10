module

public import PqIdentity.Model

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (Effects Input NodeState)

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
  cases hp : (before.committedView txs).phase <;>
    simp [Node.step, Node.requestKey, hp, guard, Bind.bind, failure, pure] at ran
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

theorem sendReport_unchanged {txs : List TxPayload} {self : NodeID}
    {before after : NodeState} {effects : Effects}
    (ran : Node.step txs self before .sendReport = some (after, effects))
    : after = before
      ∧ effects.outgoing = []
      ∧ effects.rolloutTx = none
      ∧ effects.keyMessage = none
      ∧ ∃ key,
          effects.report = some key
          ∧ before.lifecycle = .running
          ∧ key ∈ before.heldKeys := by
  cases hp : (before.committedView txs).phase <;>
    simp [Node.step, Node.sendReport, hp, guard, Bind.bind, failure, pure] at ran
  grind

theorem receiveReport_recorded {txs : List TxPayload} {self reporter : NodeID}
    {key : KeyId} {before after : NodeState} {effects : Effects}
    (ran
      : Node.step txs self before (.receiveReport reporter key) = some (after, effects))
    : after = { before with reports := (reporter, key) :: before.reports }
      ∧ effects = {} := by
  simp [Node.step, Node.receiveReport, guard, Bind.bind, failure, pure] at ran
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

theorem initAsJoiner_noMessage {txs : List TxPayload} {self : NodeID}
    {entries : List Consensus.Model.Node.Entry} {key : Option KeyId}
    {before after : NodeState} {effects : Effects}
    (ran : Node.step txs self before (.initAsJoiner entries key) = some (after, effects))
    : effects.keyMessage = none := by
  simp [Node.step, Node.initAsJoiner, guard, failure, Bind.bind, Option.bind_eq_some_iff] at ran
  obtain ⟨_, base, h, _, rfl⟩ := ran
  obtain ⟨_, _, _, _, rfl⟩ := localConsensus_eq_some (after := base) h
  rfl

def Allocates (input : Input) (req : Consensus.Model.Node.ReqID) : Prop :=
  input = .commitKey req
  ∨ (∃ valid, input = .setAttestationPolicy req valid)
  ∨ input = .writeActivation req

def AppendFrame (input : Input) (effects : Effects)
    (entries : List Consensus.Model.Node.AppendEntryInput)
    : Prop :=
  (∀ entry ∈ entries,
    entry.content = .signature ∨ Node.isExternalAppendEntry entry = true)
  ∨ ∃ req payload,
      entries = [{ content := .transaction req {} }]
      ∧ effects.rolloutTx = some payload
      ∧ Allocates input req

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
  custody
    : before.lifecycle ≠ .unstarted
      -> after.lifecycle ≠ .unstarted
          ∧ (after.lifecycle = .running
              -> before.lifecycle = .running
                  ∧ ∀ key ∈ before.heldKeys, key ∈ after.heldKeys)
  reportSource
    : ∀ entry ∈ after.reports,
        entry ∈ before.reports ∨ input = .receiveReport entry.1 entry.2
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
            ∧ msg.target ∈ (before.speculativeView txs).trusted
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
          ∧ (∀ entries,
              event = .internal (.append entries) -> AppendFrame input effects entries)

theorem localFrame {txs : List TxPayload} {self : NodeID} {before after : NodeState}
    {input : Input} {effects : Effects}
    (ran : Node.step txs self before input = some (after, effects))
    : @LocalFrame txs self before input after effects := by
  cases input <;> simp only [Node.step] at ran
  all_goals
    simp only [Node.consensus, Node.sign, Node.commitKey, Node.setAttestationPolicy,
      Node.appendRolloutTx, Node.startRolloutTimer, Node.requestKey, Node.servePull,
      Node.receiveKey, Node.rolloutTimeout, Node.sendReport, Node.receiveReport,
      Node.writeActivation,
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
      have hc := localConsensus_eq_some
        (by assumption : Node.runLocalConsensus _ _ _ = some (_, _))
      obtain ⟨cs, eff, hStep, hAfter, hEffects⟩ := hc
    subst_vars
    constructor <;> (try simp_all [Node.shutdown]) <;> try grind
  all_goals
    right
    refine ⟨_, _, _, hStep, rfl, rfl, ?_, ?_, ?_⟩
    · intro entries eq
      simp only [Consensus.Model.Node.Event.internal.injEq] at eq
      subst_vars
      simp_all [Node.isExternalConsensusInput]
    · simp
    · intro entries eq
      simp only [Consensus.Model.Node.Event.internal.injEq,
        Consensus.Model.Node.Input.append.injEq] at eq
      subst_vars
      first
      | exact Or.inr ⟨_, _, rfl, rfl, by simp [Allocates]⟩
      | left
        first
        | have h : Node.isExternalConsensusInput (.append entries) = true := by assumption
          exact fun e he => Or.inr (List.all_eq_true.mp h e he)
        | simp

/-- Every global transition is one local update, a delivery, or a two-node exchange. -/
inductive StepTrace (state : State) : State -> Prop where
  | atomic {node input next effects}
    (ran : stepNode state node input = some (next, effects))
    (received : ∀ msg, input = .receiveKey msg -> msg ∈ state.messages)
    (noJoin : ∀ entries key, input ≠ .initAsJoiner entries key)
    (noReceive : ∀ source msg, input ≠ .consensus (.receive source msg))
    (allocation
      : ∀ req, Allocates input req -> req = rolloutReqId state.rolloutTxs.length)
    (noReport : ∀ reporter key, input ≠ .receiveReport reporter key)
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
  | report {reporter receiver mid next sent key recorded}
    (told : stepNode state reporter .sendReport = some (mid, sent))
    (carried : sent.report = some key)
    (heard : stepNode mid receiver (.receiveReport reporter key) = some (next, recorded))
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
          exact .atomic h (by simp) (by simp) (by simp) (by simp [Allocates]) (by simp)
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
        exact .atomic h (by intro _ eq; cases eq; assumption) (by simp) (by simp)
          (by simp [Allocates]) (by simp)
      · simp at ran
  | pull requester responder group =>
      simp only [step, Bind.bind, Option.bind_eq_some_iff, Prod.exists] at ran
      obtain ⟨_, _, asked, mapped⟩ := ran
      obtain ⟨⟨_, _⟩, sent, rfl⟩ := Option.map_eq_some_iff.mp mapped
      exact .pull asked sent
  | report reporter receiver =>
      simp only [step, Bind.bind, Option.bind_eq_some_iff, Prod.exists] at ran
      obtain ⟨_, _, told, _, _, carried, mapped⟩ := ran
      obtain ⟨⟨_, _⟩, heard, rfl⟩ := Option.map_eq_some_iff.mp mapped
      exact .report told carried heard
  | join joiner responder group idx =>
      simp only [step, Bind.bind, Option.bind_eq_some_iff, Prod.exists] at ran
      obtain ⟨_, _, sent, _, snapshot, mapped⟩ := ran
      obtain ⟨⟨_, _⟩, joined, rfl⟩ := Option.map_eq_some_iff.mp mapped
      exact .join sent snapshot joined
  | _ =>
      obtain ⟨⟨_, _⟩, h, rfl⟩ := Option.map_eq_some_iff.mp ran
      exact .atomic h (by simp) (by simp) (by simp) (by simp [Allocates]) (by simp)

end PqIdentity.Proofs
