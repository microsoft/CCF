module

public import PqIdentity.Proofs.Contents
public import PqIdentity.Proofs.Projection

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (Effects Input NodeState)
open Consensus.Model.Node (Entry EntryContent)
open Contents (LogOK MessageOK EventOK OutputOK)
open CCF.MultiNodeTransitionSystem (removeOne)

/-- Every odd request identifier refers to an already recorded rollout payload. -/
def InBounds (length : Nat) : EntryContent -> Prop
  | .signature => True
  | .transaction req _ => isRolloutReqId req = true -> rolloutSlot req < length

private theorem InBounds.mono {m n : Nat} (le : m ≤ n) {content : EntryContent}
    (ok : InBounds m content)
    : InBounds n content := by
  cases content with
  | signature => trivial
  | transaction req metadata => exact fun odd => Nat.lt_of_lt_of_le (ok odd) le

private theorem inBounds_external {n : Nat} {content : EntryContent}
    (even : Node.isExternalAppendEntry { content := content } = true)
    : InBounds n content := by
  cases content with
  | signature => trivial
  | transaction req metadata =>
      intro odd
      have hEven : req % 2 = 0 := beq_iff_eq.mp even
      have hOdd : req % 2 = 1 := beq_iff_eq.mp odd
      exact (Nat.zero_ne_one (hEven.symm.trans hOdd)).elim

private theorem message_mono {m n : Nat} (le : m ≤ n) {msg : Consensus.Model.Node.Message}
    (ok : MessageOK (InBounds m) msg)
    : MessageOK (InBounds n) msg := by
  cases msg <;> first | trivial | exact fun e he => InBounds.mono le (ok e he)

def PayloadsBounded (state : State) : Prop :=
  (∀ entry ∈ state.nodes, LogOK (InBounds state.rolloutTxs.length) entry.2.consensus.log)
  ∧ ∀ envelope ∈ state.consensusNetwork,
      MessageOK (InBounds state.rolloutTxs.length) envelope.payload

private theorem applyBounded {state : State} {node : NodeID} {after : NodeState}
    {effects : Effects} (ok : PayloadsBounded state)
    (localLog
      : LogOK (InBounds (state.rolloutTxs ++ effects.rolloutTx.toList).length)
          after.consensus.log)
    (localOut
      : ∀ env ∈ effects.outgoing,
          MessageOK (InBounds (state.rolloutTxs ++ effects.rolloutTx.toList).length)
            env.payload)
    : PayloadsBounded (state.applyNodeStep node after effects) := by
  have le : state.rolloutTxs.length ≤ (state.rolloutTxs ++ effects.rolloutTx.toList).length := by
    rw [List.length_append]
    omega
  constructor
  · intro entry member
    change entry ∈ state.nodes.map (fun old => if old.1 == node then (node, after) else old)
      at member
    obtain ⟨prior, present, rfl⟩ := List.mem_map.mp member
    split
    · exact localLog
    · exact fun e he => InBounds.mono le (ok.1 prior present e he)
  · intro env mem
    change env ∈ state.consensusNetwork ++ effects.outgoing at mem
    rcases List.mem_append.mp mem with old | new
    · exact message_mono le (ok.2 env old)
    · exact localOut env new

private theorem localEventBounded {state : State} {node : NodeID}
    {before after : NodeState} {input : Input} {effects : Effects}
    (ok : PayloadsBounded state) (found : nodeState state node = some before)
    (ran : Node.step state.rolloutTxs node before input = some (after, effects))
    (allocation
      : ∀ req, Allocates input req -> req = rolloutReqId state.rolloutTxs.length)
    (receive
      : ∀ src msg,
          input = .consensus (.receive src msg)
          -> MessageOK (InBounds state.rolloutTxs.length) msg)
    (join
      : ∀ entries key,
          input = .initAsJoiner entries key
          -> LogOK (InBounds state.rolloutTxs.length) entries)
    : PayloadsBounded (state.applyNodeStep node after effects) := by
  have le : state.rolloutTxs.length ≤ (state.rolloutTxs ++ effects.rolloutTx.toList).length := by
    rw [List.length_append]
    omega
  have localLog := ok.1 _ (nodeState_member found)
  rcases LocalFrame.consensusTrace (localFrame ran) with ⟨same, out⟩
    | ⟨event, cs, eff, h, csEq, out, isJoin, isReceive, appends⟩
  · apply applyBounded ok
    · rw [same]
      exact fun e he => InBounds.mono le (localLog e he)
    · simp [out]
  · subst cs
    have eventOk : EventOK (InBounds (state.rolloutTxs ++ effects.rolloutTx.toList).length)
        event := by
      cases event with
      | receive source msg =>
          exact message_mono le (receive source msg (isReceive _ _ rfl))
      | internal action =>
          cases action with
          | initAsBackup entries =>
              obtain ⟨key, he⟩ := isJoin entries rfl
              exact fun e h => InBounds.mono le (join entries key he e h)
          | append entries =>
              intro e member
              rcases appends entries rfl with valid | ⟨req, payload, rfl, tx, allocated⟩
              · rcases valid e member with signature | external
                · rw [signature]
                  trivial
                · exact inBounds_external (by exact external)
              · obtain rfl := List.mem_singleton.mp member
                have id := allocation req allocated
                subst req
                intro _
                rw [tx]
                simp only [rolloutReqId, rolloutSlot, List.length_append,
                  Option.toList_some, List.length_cons, List.length_nil]
                omega
          | _ => trivial
    obtain ⟨log, net⟩ := Contents.step_ok (fun e he => InBounds.mono le (localLog e he)) eventOk h
    apply applyBounded ok log
    rw [out]
    exact net

private theorem boundedStepNode {state next : State} {node : NodeID} {input : Input}
    {effects : Effects} (ran : stepNode state node input = some (next, effects))
    (ok : PayloadsBounded state)
    (allocation
      : ∀ req, Allocates input req -> req = rolloutReqId state.rolloutTxs.length)
    (receive
      : ∀ src msg,
          input = .consensus (.receive src msg)
          -> MessageOK (InBounds state.rolloutTxs.length) msg)
    (join
      : ∀ entries key,
          input = .initAsJoiner entries key
          -> LogOK (InBounds state.rolloutTxs.length) entries)
    : PayloadsBounded next := by
  obtain ⟨_, _, found, localRan, rfl⟩ := stepNode_eq_some ran
  exact localEventBounded ok found localRan allocation receive join

private theorem mem_removeOne {α : Type} [BEq α] {value item : α} {items : List α}
    (mem : item ∈ removeOne value items)
    : item ∈ items := by
  induction items with
  | nil => cases mem
  | cons hd tl ih =>
      simp only [removeOne] at mem
      split at mem
      · exact List.mem_cons_of_mem _ mem
      · rcases List.mem_cons.mp mem with eq | inTail
        · exact List.mem_cons.mpr (Or.inl eq)
        · exact List.mem_cons_of_mem _ (ih inTail)

theorem step_payloads_bounded {state next : State} {action : Action}
    (ok : PayloadsBounded state) (ran : step state action = some next)
    : PayloadsBounded next := by
  cases stepTrace ran with
  | atomic h _ noJoin noReceive allocate =>
      exact boundedStepNode h ok allocate (fun src msg eq => (noReceive src msg eq).elim)
        (fun entries key eq => (noJoin entries key eq).elim)
  | consensusDelivery queued h =>
      exact boundedStepNode h ⟨ok.1, fun env mem => ok.2 env (mem_removeOne mem)⟩
        (by simp [Allocates])
        (fun _ _ eq => by cases eq; exact ok.2 _ (List.contains_iff_mem.mp queued))
        (by simp)
  | pull asked sent =>
      have middle := boundedStepNode asked ok (by simp [Allocates]) (by simp) (by simp)
      exact boundedStepNode sent middle (by simp [Allocates]) (by simp) (by simp)
  | join sent snap joined =>
      have middle := boundedStepNode sent ok (by simp [Allocates]) (by simp) (by simp)
      obtain ⟨before, after, found, localSent, rfl⟩ := stepNode_eq_some sent
      obtain ⟨_, _, noTx, entriesEq, _⟩ := serveJoin_snapshot localSent
      refine boundedStepNode joined middle (by simp [Allocates]) (by simp) ?_
      intro entries key eq
      have hEntries := (Node.Input.initAsJoiner.inj eq).1
      subst entries
      rw [Option.some.inj (snap.symm.trans entriesEq)]
      have bound := ok.1 _ (nodeState_member found)
      change LogOK (InBounds (state.rolloutTxs ++ _).length) _
      simp only [noTx, Option.toList_none, List.append_nil]
      exact fun e he => bound e (List.mem_of_mem_take he)

theorem reachable_payloads_bounded {config : Config} {state : State}
    (reachable : (transitionSystem config).Reachable state)
    : PayloadsBounded state := by
  induction reachable
    using @CCF.TransitionSystem.Reachable.rec (transitionSystem config) with
  | initial initialized =>
      obtain ⟨rfl, _⟩ := initialized
      constructor
      · intro entry member
        obtain ⟨node, _, rfl⟩ := List.mem_map.mp member
        intro e
        simp only [initialState, Consensus.Model.initialNodeState]
        split
        · simp only [List.mem_singleton]
          rintro rfl odd
          contradiction
        · simp
      · simp [initialState]
  | step _ ran ih => exact step_payloads_bounded ih ran

end PqIdentity.Proofs
