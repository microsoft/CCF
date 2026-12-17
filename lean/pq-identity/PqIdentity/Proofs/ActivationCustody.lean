module

public import PqIdentity.Proofs.Recoverability

import PqIdentity.Proofs.LedgerFrame

@[expose] public section

namespace PqIdentity.Proofs

open Model
open Model.Node (Effects Input NodeState)
open Consensus.Model.Node (Entry ReqID)

def EntryBacked (slots : Nat) (entry : Entry) : Prop :=
  match entry.content with
  | .signature => True
  | .transaction req _ => isRolloutReqId req = true → rolloutSlot req < slots

/-- Every rollout transaction referred to by this ledger already has a payload. -/
def LogBacked (slots : Nat) (log : List Entry) : Prop :=
  ∀ entry ∈ log, EntryBacked slots entry

private theorem EntryBacked.mono {a b : Nat} {entry : Entry}
    (backed : EntryBacked a entry) (le : a ≤ b)
    : EntryBacked b entry := by
  cases content : entry.content with
  | signature => simp [EntryBacked, content]
  | transaction req metadata =>
      simp only [EntryBacked, content] at backed ⊢
      exact fun odd => Nat.lt_of_lt_of_le (backed odd) le

private theorem LogBacked.mono {a b : Nat} {log : List Entry}
    (backed : LogBacked a log) (le : a ≤ b)
    : LogBacked b log :=
  fun _ member => (backed _ member).mono le

private theorem LogBacked.prefix {slots : Nat} {small large : List Entry}
    (backed : LogBacked slots large) (prefixOf : small <+: large)
    : LogBacked slots small :=
  fun _ member => backed _ (prefixOf.mem member)

/-- Publishing more payloads leaves the interpretation of a backed sequence of entries
unchanged. This applies equally to logs, snapshot prefixes, and queued packets. -/
theorem backed_view_append {txs : List TxPayload} {log : List Entry}
    (backed : LogBacked txs.length log) (suffix : List TxPayload)
    : viewOfLog (txs ++ suffix) log = viewOfLog txs log := by
  have foldEq (entries : List Entry) (tables : RolloutTables)
      (backed : LogBacked txs.length entries) :
      entries.foldl
          (fun tables entry => match entry.content with
            | .transaction req _ => if isRolloutReqId req then
                ((txs ++ suffix)[rolloutSlot req]?.bind tables.apply).getD tables else tables
            | .signature => tables)
          tables =
      entries.foldl
          (fun tables entry => match entry.content with
            | .transaction req _ => if isRolloutReqId req then
                (txs[rolloutSlot req]?.bind tables.apply).getD tables else tables
            | .signature => tables)
          tables := by
    induction entries generalizing tables with
    | nil => rfl
    | cons entry rest ih =>
        have tail : LogBacked txs.length rest := fun e he => backed e (List.mem_cons_of_mem _ he)
        have head := backed entry List.mem_cons_self
        simp only [List.foldl_cons]
        obtain ⟨_, content⟩ := entry
        cases content with
        | signature => exact ih _ tail
        | transaction req metadata =>
            change EntryBacked _ { term := _, content := .transaction req metadata } at head
            by_cases odd : isRolloutReqId req = true
            · have bound : rolloutSlot req < txs.length := head odd
              simp only [odd, ite_true, List.getElem?_append_left bound]
              exact ih _ tail
            · simp only [odd]
              exact ih _ tail
  have tables : tablesOfLog (txs ++ suffix) log = tablesOfLog txs log := foldEq log {} backed
  simp only [viewOfLog, tables]

/-- Precisely the ledger changes needed for slot backing and activation custody. -/
private inductive LedgerDelta (txs : List TxPayload) (before after : NodeState)
    : Input → Option TxPayload → Prop where
  | retain {input} (pref : after.consensus.log <+: before.consensus.log)
    (running : after.lifecycle = .running → before.lifecycle = .running)
    : LedgerDelta txs before after input none
  | ordinary {input} (entries : List Entry)
    (log : after.consensus.log = before.consensus.log ++ entries)
    (ordinary : LogBacked 0 entries)
    (running : after.lifecycle = .running → before.lifecycle = .running)
    : LedgerDelta txs before after input none
  | receive {source : NodeID} {request : Consensus.Model.Node.AppendEntriesRequest}
    (origin
      : ∀ entry ∈ after.consensus.log,
          entry ∈ before.consensus.log ∨ entry ∈ request.entries)
    (holds
      : ∀ key, (after.speculativeView txs).phase = .active key → key ∈ after.heldKeys)
    : LedgerDelta txs before after
        (.consensus (.receive source (.appendEntriesRequest request))) none
  | snapshot {entries exported} (log : after.consensus.log = entries)
    : LedgerDelta txs before after (.initAsJoiner entries exported) none
  | publish {input payload} (term : Nat)
    (log
      : after.consensus.log
        = before.consensus.log ++ [⟨term, .transaction (rolloutReqId txs.length) {}⟩])
    (running : after.lifecycle = .running → before.lifecycle = .running)
    (holds : ∀ key, payload = .activation key → key ∈ after.heldKeys)
    : LedgerDelta txs before after input (some payload)

private theorem consensusDelta {txs : List TxPayload} {self : NodeID}
    {before after : NodeState} {event : Consensus.Model.Node.Event} {effects : Effects}
    (ran : Node.consensus txs self before event = some (after, effects))
    : LedgerDelta txs before after (.consensus event) effects.rolloutTx := by
  obtain ⟨external, localRan⟩ := consensus_eq_some ran
  obtain ⟨_, _, raw, rfl, rfl⟩ := localConsensus_eq_some localRan
  have log := LedgerFrame.logChange _ _ raw
  cases event with
  | internal input =>
      have allowed := external input rfl
      cases input with
      | append entries =>
          refine .ordinary _ log ?_ id
          intro entry member
          obtain ⟨item, inEntries, rfl⟩ := List.mem_map.mp member
          have even := List.all_eq_true.mp allowed item inEntries
          cases content : item.content with
          | signature => simp [EntryBacked]
          | transaction req metadata =>
              simp only [Node.isExternalAppendEntry, content, isExternalReqId, beq_iff_eq] at even
              simp only [EntryBacked, isRolloutReqId, beq_iff_eq]
              change req % 2 = 0 at even
              intro odd
              change req % 2 = 1 at odd
              rw [even] at odd
              contradiction
      | initAsBackup => simp [Node.isExternalConsensusInput] at allowed
      | _ => exact .retain log id
  | receive source msg =>
      cases msg with
      | appendEntriesRequest request =>
          exact .receive log ((appendEntries_enabled_iff localRan).mp ran)
      | _ => exact .retain log id

private theorem publishDelta {txs : List TxPayload} {self : NodeID}
    {before base after : NodeState} {req : ReqID} {payload : TxPayload}
    {input : Input} {effects : Effects}
    (ran : Node.appendRolloutTx self base req payload = some (after, effects))
    (fresh : req = rolloutReqId txs.length)
    (log : base.consensus.log = before.consensus.log)
    (life : base.lifecycle = before.lifecycle)
    (holds : ∀ key, payload = .activation key → key ∈ base.heldKeys)
    : LedgerDelta txs before after input effects.rolloutTx := by
  simp [Node.appendRolloutTx, Bind.bind, Option.bind_eq_some_iff, guard, failure, pure] at ran
  obtain ⟨_, _, _, h, rfl, rfl⟩ := ran
  obtain ⟨_, _, raw, rfl, rfl⟩ := localConsensus_eq_some h
  exact .publish base.consensus.currentTerm
    (by simpa [LedgerFrame.LogChange, fresh, log] using LedgerFrame.logChange _ _ raw)
    (fun h => life ▸ h) holds

private theorem localDelta {txs : List TxPayload} {self : NodeID}
    {before after : NodeState} {input : Input} {effects : Effects}
    (fresh : FreshInput txs.length input)
    (ran : Node.step txs self before input = some (after, effects))
    : LedgerDelta txs before after input effects.rolloutTx := by
  cases input <;> simp only [Node.step] at ran
  case consensus => exact consensusDelta ran
  case sign =>
    simp [Node.sign, Bind.bind, Option.bind_eq_some_iff, guard, failure, pure] at ran
    obtain ⟨_, ran⟩ := ran
    obtain ⟨_, _, raw, rfl, rfl⟩ := localConsensus_eq_some ran
    exact .ordinary _ (LedgerFrame.logChange _ _ raw)
      (by simp [LogBacked, EntryBacked]) id
  case commitKey req =>
    simp [Node.commitKey, Bind.bind, Option.bind_eq_some_iff, guard, failure, pure] at ran
    exact publishDelta ran.2.2 fresh rfl rfl (by simp)
  case setAttestationPolicy req valid =>
    simp [Node.setAttestationPolicy, Bind.bind, Option.bind_eq_some_iff, guard, failure,
      pure] at ran
    exact publishDelta ran.2.2 fresh rfl rfl (by simp)
  case recordAck node key req =>
    simp [Node.recordAck, Bind.bind, Option.bind_eq_some_iff, guard, failure, pure] at ran
    exact publishDelta ran.2 fresh rfl rfl (by simp)
  case writeActivation req =>
    cases phase : (before.speculativeView txs).phase <;>
      simp [Node.writeActivation, phase, Bind.bind, Option.bind_eq_some_iff, guard, failure,
        pure] at ran
    exact publishDelta ran.2 fresh rfl rfl (by grind)
  case initAsJoiner entries exported =>
    simp [Node.initAsJoiner, Bind.bind, Option.bind_eq_some_iff, guard, failure, pure] at ran
    obtain ⟨_, _, inner, rfl⟩ := ran
    obtain ⟨_, _, raw, rfl, rfl⟩ := localConsensus_eq_some inner
    exact .snapshot (LedgerFrame.logChange _ _ raw)
  all_goals
    simp only [Node.requestKey, Node.servePull, Node.receiveKey, Node.sendAck,
      Node.updateSigningIdentity, Node.applyCommittedActivation, Node.serveJoin, Node.crash,
      Bind.bind, Option.bind_eq_some_iff, guard, failure, pure, Option.some.injEq, Prod.mk.injEq,
      Prod.exists] at ran
    repeat first
      | simp (config := { failIfUnchanged := true }) only [Option.bind_eq_some_iff] at ran
      | simp (config := { failIfUnchanged := true }) at ran
      | split at ran
      | rcases ran with ⟨_, ran⟩
    all_goals (repeat (rcases ran with ⟨_, ran⟩))
    all_goals (subst_vars <;> exact .retain (List.prefix_refl _) (by simp))

private theorem freshOdd (slots : Nat) : isRolloutReqId (rolloutReqId slots) = true := by
  unfold isRolloutReqId rolloutReqId
  apply beq_iff_eq.mpr
  change (2 * slots + 1) % 2 = 1
  omega

private theorem freshSlot (slots : Nat) : rolloutSlot (rolloutReqId slots) = slots := by
  unfold rolloutSlot rolloutReqId
  omega

private theorem ordinary_phase {txs : List TxPayload} {log entries : List Entry}
    (ordinary : LogBacked 0 entries)
    : (viewOfLog txs (log ++ entries)).phase = (viewOfLog txs log).phase := by
  change (tablesOfLog txs (log ++ entries)).phase = (tablesOfLog txs log).phase
  unfold tablesOfLog
  rw [List.foldl_append]
  generalize List.foldl _ _ log = table
  induction entries generalizing table with
  | nil => rfl
  | cons entry rest ih =>
      have tail : LogBacked 0 rest := fun e he => ordinary e (List.mem_cons_of_mem _ he)
      have zero := ordinary entry List.mem_cons_self
      obtain ⟨_, content⟩ := entry
      cases content with
      | signature => exact ih tail table
      | transaction req metadata =>
          simp only [EntryBacked] at zero
          have even : isRolloutReqId req ≠ true := fun h => Nat.not_lt_zero _ (zero h)
          simpa only [List.foldl_cons, even, Bool.false_eq_true, ite_false] using ih tail table

private theorem published_tables {txs : List TxPayload} {log : List Entry}
    (backed : LogBacked txs.length log) (term : Nat) (payload : TxPayload)
    : tablesOfLog (txs ++ [payload])
        (log ++ [⟨term, .transaction (rolloutReqId txs.length) {}⟩])
      = ((tablesOfLog txs log).apply payload).getD (tablesOfLog txs log) := by
  have old := congrArg ServiceView.toRolloutTables (backed_view_append backed [payload])
  change tablesOfLog (txs ++ [payload]) log = tablesOfLog txs log at old
  have lookup : (txs ++ [payload])[txs.length]? = some payload := by
    rw [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self]
    rfl
  unfold tablesOfLog at old ⊢
  simp only [List.foldl_append, List.foldl_cons, List.foldl_nil, freshOdd, ite_true,
    freshSlot, lookup, Option.bind_some, old]

private theorem published_phase {txs : List TxPayload} {log : List Entry}
    (backed : LogBacked txs.length log) (term : Nat) (payload : TxPayload)
    : (viewOfLog (txs ++ [payload])
        (log ++ [⟨term, .transaction (rolloutReqId txs.length) {}⟩])).phase
      = (((tablesOfLog txs log).apply payload).getD (tablesOfLog txs log)).phase :=
  congrArg RolloutTables.phase (published_tables backed term payload)

private theorem active_after_payload {table : RolloutTables} {payload : TxPayload}
    {key : KeyId} (active : ((table.apply payload).getD table).phase = .active key)
    : table.phase = .active key ∨ payload = .activation key := by
  cases h : table.phase <;> cases payload <;>
    simp [RolloutTables.apply, h, Bind.bind, guard, pure, failure] at active ⊢ <;> grind

/-- Every AppendEntries packet's rollout references are backed by the payload table. -/
def PacketBacked (slots : Nat) (envelope : Consensus.Model.Envelope) : Prop :=
  match envelope.payload with
  | .appendEntriesRequest request => LogBacked slots request.entries
  | _ => True

private theorem PacketBacked.mono {a b : Nat} {envelope : Consensus.Model.Envelope}
    (backed : PacketBacked a envelope) (le : a ≤ b)
    : PacketBacked b envelope := by
  cases payload : envelope.payload <;> simp only [PacketBacked, payload] at backed ⊢
  all_goals first | trivial | exact LogBacked.mono backed le

private def KeySafe (txs : List TxPayload) (ns : NodeState) : Prop :=
  ns.lifecycle = .running
  → ∀ key, (ns.speculativeView txs).phase = .active key → key ∈ ns.heldKeys

private structure SafeState (state : State) : Prop where
  logs
    : ∀ node ns,
        nodeState state node = some ns
        → LogBacked state.rolloutTxs.length ns.consensus.log
  packets
    : ∀ envelope ∈ state.consensusNetwork, PacketBacked state.rolloutTxs.length envelope
  custody : ∀ node ns, nodeState state node = some ns → KeySafe state.rolloutTxs ns

private theorem localPreserves {txs : List TxPayload} {self : NodeID} {input : Input}
    {before after : NodeState} {effects : Effects} (fresh : FreshInput txs.length input)
    (ran : Node.step txs self before input = some (after, effects))
    (backed : LogBacked txs.length before.consensus.log) (safe : KeySafe txs before)
    (incoming
      : ∀ source request,
          input = .consensus (.receive source (.appendEntriesRequest request))
          → LogBacked txs.length request.entries)
    (snapshot
      : ∀ entries exported,
          input = .initAsJoiner entries exported
          → LogBacked txs.length entries
            ∧ ∀ key, (viewOfLog txs entries).phase = .active key → key ∈ after.heldKeys)
    : LogBacked (txs ++ effects.rolloutTx.toList).length after.consensus.log
      ∧ KeySafe (txs ++ effects.rolloutTx.toList) after := by
  have keep (running : after.lifecycle = .running) :
      ∀ key ∈ before.heldKeys, key ∈ after.heldKeys := by
    rcases LocalFrame.preservesCustody (localFrame ran) with crashed | kept
    · rw [running] at crashed
      contradiction
    · exact kept.2
  generalize he : effects.rolloutTx = published at *
  have delta := localDelta fresh ran
  rw [he] at delta
  cases delta with
  | retain pref lifecycle =>
      simp only [Option.toList_none, List.append_nil]
      exact ⟨backed.prefix pref, fun h key active =>
        keep h key (safe (lifecycle h) key (active_phase_of_prefix pref active))⟩
  | ordinary entries log ordinary lifecycle =>
      simp only [Option.toList_none, List.append_nil]
      refine ⟨?_, fun h key active => keep h key (safe (lifecycle h) key ?_)⟩
      · intro entry member
        rw [log] at member
        exact (List.mem_append.mp member).elim (backed entry)
          (ordinary.mono (Nat.zero_le _) entry)
      · simpa only [Node.NodeState.speculativeView, log, ordinary_phase ordinary] using active
  | receive origin holds =>
      simp only [Option.toList_none, List.append_nil]
      exact ⟨fun e he => (origin e he).elim (backed e) (incoming _ _ rfl e), fun _ => holds⟩
  | @snapshot entries exported log =>
      obtain ⟨entryBacked, held⟩ := snapshot entries exported rfl
      simpa only [Option.toList_none, List.append_nil, log, KeySafe,
        Node.NodeState.speculativeView] using And.intro entryBacked (fun _ => held)
  | @publish _ payload term log lifecycle holds =>
      simp only [Option.toList_some]
      refine ⟨?_, fun h key active => ?_⟩
      · intro entry member
        rw [log] at member
        rcases List.mem_append.mp member with left | right
        · exact (backed entry left).mono (by simp)
        · obtain rfl := List.mem_singleton.mp right
          simp [EntryBacked, freshSlot]
      · change (viewOfLog (txs ++ [payload]) after.consensus.log).phase = .active key at active
        rw [log, published_phase backed] at active
        have phase := active_after_payload active
        exact phase.elim (fun old => keep h key (safe (lifecycle h) key old)) (holds key)

private theorem applySafe {state : State} {self : NodeID} {input : Input}
    {before after : NodeState} {effects : Effects}
    (safe : SafeState state) (fresh : FreshInput state.rolloutTxs.length input)
    (found : nodeState state self = some before)
    (ran : Node.step state.rolloutTxs self before input = some (after, effects))
    (incoming
      : ∀ source request,
          input = .consensus (.receive source (.appendEntriesRequest request))
          → LogBacked state.rolloutTxs.length request.entries)
    (snapshot
      : ∀ entries exported,
          input = .initAsJoiner entries exported
          → LogBacked state.rolloutTxs.length entries
            ∧ ∀ key,
                (viewOfLog state.rolloutTxs entries).phase = .active key
                → key ∈ after.heldKeys)
    : SafeState (state.applyNodeStep self after effects) := by
  obtain ⟨updatedLog, updatedCustody⟩ :=
    localPreserves fresh ran (safe.logs _ _ found) (safe.custody _ _ found) incoming snapshot
  have le : state.rolloutTxs.length ≤ (state.rolloutTxs ++ effects.rolloutTx.toList).length := by
    simp
  refine ⟨?_, ?_, ?_⟩
  · intro node ns h
    by_cases eq : node = self
    · subst node
      rw [nodeState_applyNodeStep_eq found] at h
      cases h
      exact updatedLog
    · rw [nodeState_applyNodeStep_ne eq] at h
      exact (safe.logs _ _ h).mono le
  · intro envelope h
    change envelope ∈ state.consensusNetwork ++ effects.outgoing at h
    rcases List.mem_append.mp h with old | new
    · exact (safe.packets _ old).mono le
    · rcases LocalFrame.consensusTrace (localFrame ran) with
        ⟨_, none⟩ | ⟨_, _, _, raw, eq, sent, _⟩
      · simp [none] at new
      · cases packet : envelope.payload <;> simp only [PacketBacked, packet] <;> try trivial
        intro e he
        exact updatedLog e (eq ▸ LedgerFrame.outgoingLog raw (sent ▸ new) packet e he)
  · intro node ns h
    by_cases eq : node = self
    · subst node
      rw [nodeState_applyNodeStep_eq found] at h
      cases h
      exact updatedCustody
    · rw [nodeState_applyNodeStep_ne eq] at h
      intro running key phase
      have preserved := backed_view_append (safe.logs _ _ h) effects.rolloutTx.toList
      change (viewOfLog (state.rolloutTxs ++ effects.rolloutTx.toList) ns.consensus.log).phase =
        .active key at phase
      rw [preserved] at phase
      exact safe.custody _ _ h running key phase

private theorem liftSafe {state next : State} {self : NodeID} {input : Input}
    {effects : Effects} (safe : SafeState state)
    (fresh : FreshInput state.rolloutTxs.length input)
    (ran : stepNode state self input = some (next, effects))
    (incoming
      : ∀ source request,
          input = .consensus (.receive source (.appendEntriesRequest request))
          → LogBacked state.rolloutTxs.length request.entries)
    (noJoin : ∀ entries key, input ≠ .initAsJoiner entries key)
    : SafeState next := by
  obtain ⟨_, _, found, localRan, rfl⟩ := stepNode_eq_some ran
  refine applySafe safe fresh found localRan incoming ?_
  exact fun entries key eq => (noJoin entries key eq).elim

private theorem mem_removeOne {α : Type} [BEq α] {item value : α} {items : List α}
    (member : item ∈ CCF.MultiNodeTransitionSystem.removeOne value items)
    : item ∈ items := by
  induction items with
  | nil => simp [CCF.MultiNodeTransitionSystem.removeOne] at member
  | cons head tail ih =>
      simp only [CCF.MultiNodeTransitionSystem.removeOne] at member
      split at member
      · exact List.mem_cons_of_mem _ member
      · exact (List.mem_cons.mp member).elim (fun eq => eq ▸ List.mem_cons_self)
          (fun m => List.mem_cons_of_mem _ (ih m))

private theorem stepSafe {state next : State} {action : Action}
    (safe : SafeState state) (ran : step state action = some next)
    : SafeState next := by
  cases stepTrace ran with
  | atomic h _ noJoin noReceive _ fresh =>
      exact liftSafe safe fresh h (fun source request eq => (noReceive source _ eq).elim) noJoin
  | @consensusDelivery envelope _ _ queued h =>
      have dequeued : SafeState
          { state with consensusNetwork :=
            CCF.MultiNodeTransitionSystem.removeOne envelope state.consensusNetwork } :=
        ⟨safe.logs, fun _ member => safe.packets _ (mem_removeOne member), safe.custody⟩
      refine liftSafe dequeued (by simp [FreshInput]) h ?_ (by simp)
      intro source request eq
      have packet := safe.packets _ (List.contains_iff_mem.mp queued)
      have payload := (Consensus.Model.Node.Event.receive.inj
        (Node.Input.consensus.inj eq)).2
      simpa only [PacketBacked, payload] using packet
  | pull asked sent =>
      exact liftSafe (liftSafe safe (by simp [FreshInput]) asked (by simp) (by simp))
        (by simp [FreshInput]) sent (by simp) (by simp)
  | ack sent _ recorded =>
      exact liftSafe (liftSafe safe (by simp [FreshInput]) sent (by simp) (by simp))
        (by simp [FreshInput]) recorded (by simp) (by simp)
  | @join _ responder _ _ _ _ _ _ _ sent snapshot joined =>
      have mid := liftSafe safe (by simp [FreshInput]) sent (by simp) (by simp)
      obtain ⟨before, afterServe, found, localServe, rfl⟩ := stepNode_eq_some sent
      obtain ⟨sameNode, _, noTx, snap, _⟩ := serveJoin_snapshot localServe
      subst afterServe
      obtain ⟨_, _, joinerFound, localJoin, rfl⟩ := stepNode_eq_some joined
      have same := unchanged_rolloutTxs (state := state) (node := responder) (after := before) noTx
      have responderRunning : before.lifecycle = .running := by
        cases h : before.lifecycle <;>
          simp_all [Node.step, Node.serveJoin, Bind.bind, Option.bind_eq_some_iff, guard,
            failure, pure]
      refine applySafe mid (by simp [FreshInput]) joinerFound localJoin (by simp) ?_
      intro entries exported eq
      cases eq
      rw [same] at localJoin ⊢
      refine ⟨(safe.logs _ _ found).prefix ?_, ?_⟩
      · rw [Option.some.inj (snapshot.symm.trans snap)]
        exact List.take_prefix _ _
      · intro key phase
        exact join_installs_active_snapshot_key localServe snapshot localJoin phase
          (safe.custody _ _ found responderRunning)

private theorem initialSafe (config : Config) : SafeState (initialState config) := by
  have initialRaw (node : NodeID) :
      LogBacked 0 (Consensus.Model.initialNodeState config.initialConfiguration node).log ∧
      (viewOfLog [] (Consensus.Model.initialNodeState config.initialConfiguration node).log).phase =
        .idle := by
    simp only [Consensus.Model.initialNodeState]
    split <;> simp [LogBacked, EntryBacked, isRolloutReqId, viewOfLog, tablesOfLog]
  constructor
  · intro node ns found
    simp only [nodeState, Option.map_eq_some_iff] at found
    obtain ⟨entry, found, rfl⟩ := found
    obtain ⟨id, _, rfl⟩ := List.mem_map.mp (List.mem_of_find?_eq_some found)
    exact (initialRaw id).1
  · simp [initialState]
  · intro node ns found _ key phase
    simp only [nodeState, Option.map_eq_some_iff] at found
    obtain ⟨entry, found, rfl⟩ := found
    obtain ⟨id, _, rfl⟩ := List.mem_map.mp (List.mem_of_find?_eq_some found)
    have idle := (initialRaw id).2
    cases idle.symm.trans phase

private theorem reachableSafe {config : Config} {state : State}
    (reachable : (transitionSystem config).Reachable state)
    : SafeState state := by
  induction reachable
    using @CCF.TransitionSystem.Reachable.rec (transitionSystem config) with
  | initial initialized =>
      obtain ⟨rfl, _⟩ := initialized
      exact initialSafe _
  | step _ ran ih => exact stepSafe ih ran

private theorem stepNode_payload_prefix {state next : State} {node : NodeID}
    {input : Input} {effects : Effects}
    (ran : stepNode state node input = some (next, effects))
    : state.rolloutTxs <+: next.rolloutTxs := by
  obtain ⟨_, _, _, _, rfl⟩ := stepNode_eq_some ran
  exact List.prefix_append _ _

theorem rollout_payloads_append_only {state next : State} {action : Action}
    (ran : step state action = some next)
    : state.rolloutTxs <+: next.rolloutTxs := by
  cases stepTrace ran with
  | atomic ran => exact stepNode_payload_prefix ran
  | consensusDelivery _ ran =>
      have pref := stepNode_payload_prefix ran
      exact pref
  | pull first second | ack first _ second | join first _ second =>
      exact (stepNode_payload_prefix first).trans (stepNode_payload_prefix second)

theorem reachable_rollout_slots {config : Config} {state : State}
    (reachable : (transitionSystem config).Reachable state)
    : (∀ node ns,
        nodeState state node = some ns
        → LogBacked state.rolloutTxs.length ns.consensus.log)
      ∧ ∀ packet ∈ state.consensusNetwork, PacketBacked state.rolloutTxs.length packet :=
  ⟨(reachableSafe reachable).logs, (reachableSafe reachable).packets⟩

theorem reachable_rollout_slot_stability {config : Config} {state : State}
    (reachable : (transitionSystem config).Reachable state) (suffix : List TxPayload)
    : (∀ node ns,
        nodeState state node = some ns
        → ∀ idx,
            viewOfLog (state.rolloutTxs ++ suffix) (ns.consensus.log.take idx)
            = viewOfLog state.rolloutTxs (ns.consensus.log.take idx))
      ∧ ∀ packet ∈ state.consensusNetwork,
          ∀ request,
            (packet : Consensus.Model.Envelope).payload = .appendEntriesRequest request
            → viewOfLog (state.rolloutTxs ++ suffix) request.entries
              = viewOfLog state.rolloutTxs request.entries := by
  obtain ⟨logs, packets⟩ := reachable_rollout_slots reachable
  refine ⟨fun node ns found idx =>
    backed_view_append ((logs node ns found).prefix (List.take_prefix idx _)) suffix, ?_⟩
  intro packet member request eq
  have backed := packets packet member
  simp only [PacketBacked, eq] at backed
  exact backed_view_append backed suffix

theorem running_holds_activated_key {config : Config} {state : State} {node : NodeID}
    {key : KeyId} (reachable : (transitionSystem config).Reachable state)
    (running : nodeLifecycle state node = some .running)
    (active : (speculativeView state node).phase = .active key)
    : key ∈ nodeHeldKeys state node := by
  cases found : nodeState state node with
  | none => simp [nodeLifecycle, found] at running
  | some ns =>
      have safe := (reachableSafe reachable).custody _ _ found
      simp only [nodeLifecycle, found, Option.map_some, Option.some.injEq] at running
      rw [speculativeView_found found] at active
      have held := safe running key active
      simpa only [nodeHeldKeys, found, Option.map_some, Option.getD_some] using held

theorem committed_activation_can_serve {config : Config} {state : State} {node : NodeID}
    {key : KeyId} (reachable : (transitionSystem config).Reachable state)
    (running : nodeLifecycle state node = some .running)
    (active : (committedView state node).phase = .active key)
    : nodeServingIdentity state node = some (.joint key)
      ∨ ∃ next,
          step state (.applyCommittedActivation node) = some next
          ∧ nodeServingIdentity next node = some (.joint key) := by
  cases found : nodeState state node with
  | none => simp [nodeLifecycle, found] at running
  | some ns =>
      simp only [nodeLifecycle, found, Option.map_some, Option.some.injEq] at running
      rw [committedView_found found] at active
      have speculative : (ns.speculativeView state.rolloutTxs).phase = .active key :=
        active_phase_of_prefix (List.take_prefix _ _) active
      have held := (reachableSafe reachable).custody _ _ found running key speculative
      by_cases serving : ns.servingIdentity = .joint key
      · exact Or.inl (by simp [nodeServingIdentity, found, serving])
      · let after := { ns with servingIdentity := .joint key }
        have localRan : Node.step state.rolloutTxs node ns .applyCommittedActivation =
            some (after, {}) := by
          simp [Node.step, Node.applyCommittedActivation, Bind.bind, guard, pure, after,
            running, active, held, serving]
        refine Or.inr ⟨state.applyNodeStep node after {}, ?_, ?_⟩
        · simp [step, stepNode, found, localRan, Bind.bind, pure]
        · simp [nodeServingIdentity, nodeState_applyNodeStep_eq found, after]

end PqIdentity.Proofs
