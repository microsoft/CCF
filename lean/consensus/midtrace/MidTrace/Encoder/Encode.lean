module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import Consensus.Replay.Interpreter
public import MidTrace.Encoder.Compress
public import MidTrace.Encoder.GenLower
public import MidTrace.Encoder.InitInvariant
public import MidTrace.Encoder.Stretch
public import MidTrace.Model.SmtAst

@[expose] public section

/-!
# Pure mid-trace SMT encoder

Compresses untouched log gaps, validates reducer-shaped input invariants, builds
the symbolic IR over `s0`, and lowers it to a flat QF_LIA `SmtAst.Cmd` script.
Contains no solver IO and no runtime concrete replay.
-/

namespace Consensus.MidTrace.Gen

open Replay (Group Packet StateSnapshot)
open Model.Node (Entry EntryContent Input Message NodeState)

/-- Pure encoding configuration (bounds and initial-invariant toggle). -/
structure Config where
  Q : Nat := 4
  slack : Nat := 4
  invariant : Bool := true

/-- Entry metadata node IDs stay within the declared universe `n`. -/
def EntryWithin (n : Nat) (e : Entry) : Prop :=
  ∀ id,
    id
      ∈ e.content.metadata.configuration.getD ∅
        ∪ e.content.metadata.retirementConfirmations
    → id < n

/-- A compressed node state lies within universe `n` and log/index bound `L`. -/
def NodeWithin (n L : Nat) (s : NodeState) : Prop :=
  s.log.length ≤ L
  ∧ s.commitIndex ≤ L
  ∧ (∀ p, p < n → s.sentIndex p ≤ L + 1 ∧ s.matchIndex p ≤ L)
  ∧ (∀ v, s.votedFor = some v → v < n)
  ∧ (∀ v, v ∈ s.votesGranted → v < n)
  ∧ (∀ v, v ∈ s.preVotesGranted → v < n)
  ∧ (∀ i, s.retiredCommittedIndex = some i → i ≤ L)
  ∧ (∀ e ∈ s.log, EntryWithin n e)

/-- A compressed protocol message lies within universe `n` and log/index bound `L`. -/
def MessageWithin (n L : Nat) : Message → Prop
  | .appendEntriesRequest r =>
      r.prevLogIndex ≤ L
      ∧ r.entries.length ≤ L
      ∧ r.primaryCommit ≤ L
      ∧ ∀ e ∈ r.entries, EntryWithin n e
  | .appendEntriesResponse r => r.lastLogIndex ≤ L
  | .requestVoteRequest r => r.lastCommittableIndex ≤ L
  | .requestPreVoteRequest r => r.lastCommittableIndex ≤ L
  | .requestVoteResponse _ | .requestPreVoteResponse _ | .proposeRequestVoteRequest _ =>
      True

/-- A compressed cut state lies within `(n, Q, L)`. -/
def StateWithin (n Q L : Nat) (s0 : Model.State) : Prop :=
  s0.nodes.map Prod.fst = List.range n
  ∧ (∀ p ∈ s0.nodes, NodeWithin n L p.2)
  ∧ (∀ e ∈ s0.network, e.source < n ∧ e.target < n ∧ MessageWithin n L e.payload)
  ∧ ∀ a b, (s0.network.filter fun e => e.source == a && e.target == b).length ≤ Q

/--
Bounds and compression seams produced by `encode`.
Lives in `MidTrace.Encoder` so SAT soundness need not expose it on the reviewable spec.
-/
structure Bounds where
  n : Nat
  Q : Nat
  L : Nat
  seams : List (Nat × Nat) := []
  compressed : Array Group := #[]

/-- Whether an original-coordinate starting state `s0` falls within these bounds. -/
def Bounds.holds (b : Bounds) (s0 : Model.State) : Prop :=
  ∃ s0c, s0 = Properties.stretchStateSeams b.seams s0c ∧ StateWithin b.n b.Q b.L s0c

structure Env where
  header : Replay.Header
  c : Ctx
  L : Nat
  cfg : Config

/-! Only log indices and lengths bound `L`; terms, request IDs and node IDs are not indices. -/

private def packetPoints : Packet → List Nat
  | .appendEntries p => [p.prev_idx, p.idx, p.leader_commit_idx]
  | .appendEntriesResponse p => [p.last_log_idx]
  | .requestVote p | .requestPreVote p => [p.last_committable_idx]
  | .requestVoteResponse _ | .requestPreVoteResponse _ | .proposeRequestVote _ => []

private def points : Replay.Instruction → List Nat
  | .observeNodeState _ s _ =>
      [
        s.last_idx,
        s.commit_idx,
        s.retirement_idx,
        s.retirement_committable_idx,
        s.retired_committed_idx
      ].reduceOption
      ++ s.committable_indices.getD []
  | .observeSends sends _ => sends.flatMap fun s => packetPoints s.packet
  | .action (.receive _ _ p) _ => packetPoints p
  | .action (.initAsBackup _ k _) _ => [k]
  | .action (.local _ (.append es)) _ =>
      es.length :: es.flatMap fun e => e.flushes.map Prod.snd
  | .action (.local _ (.sendEntries _ k)) _ => [k]
  | .action (.local _ (.initAsBackup es)) _ => [es.length]
  | .action (.local ..) _ => []

/--
Check the three structural preconditions required for exact correspondence with
`Replay.replayFrom` and `InitInvariant.check`:
1. Every bootstrap node ID lies in the declared node universe `0..n-1`.
2. Every action inside group `g` acts on `g.node`.
3. No `receive` executes while earlier sends in the same group remain unobserved.
-/
def validateInputs (header : Replay.Header) (groups : Array Group)
    : Except String Unit := do
  let n := header.declared.length
  for id in header.bootstrap.sort do
    unless id < n do
      throw s!"undeclared bootstrap node id {id}"
  for g in groups do
    let mut hasPendingActions := false
    for inst in g.instructions do
      match inst with
      | .action step _ =>
          let actor :=
            match step with
            | .local node _ => node
            | .receive _ dst _ => dst
            | .initAsBackup node _ _ => node
          unless actor == g.node do
            throw s!"action on '{actor}' inside group for '{g.node}'"
          if step matches .receive .. && hasPendingActions then
            throw s!"receive after unobserved action in group for '{g.node}'"
          hasPendingActions := true
      | .observeSends .. => hasPendingActions := false
      | .observeNodeState .. => pure ()

@[no_expose]
def makeEnv (header : Replay.Header) (suffix : Array Group) (cfg : Config) : Env :=
  let nums := suffix.flatMap fun g => g.instructions.flatMap fun i => (points i).toArray
  { header, c := ⟨header.declared.length⟩, cfg, L := nums.foldl max 0 + cfg.slack }

/-- The backing arrays are retained separately from the masked arrays used by the model.
When `canon` is supplied (`invariant = true` with `n > 1`), cells below `ci` read directly
from the shared committed log so `committed_logs_comparable` holds by construction. -/
private def freshNode (e : Env) (canon : Option SList) : GM (SNode × Array Tm) := do
  let index (hi : Nat) := declare false (some 0) (some hi)
  let (privLog, bases) ← declareLogWithBases e.c (← index e.L)
  let ci ← index e.L
  let log ←
    match canon with
    | none => pure privLog
    | some cLog => do
        let arrs ←
          (privLog.arrs.zip cLog.arrs).mapM
            fun (priv, shared) => do
              let elem := (← srtOf priv).elem
              lam elem fun k => do iteT (← lt k ci) (← select shared k) (← select priv k)
        pure { privLog with arrs }
  let tab (m : GM Tm) := (Array.range e.c.n).mapM fun _ => m
  let st : SNode :=
    {
      role := ← declare false (some ROLE_NONE) (some ROLE_PRIMARY),
      ct := ← declareNat,
      log,
      ci,
      sent := ← tab (index (e.L + 1)),
      mi := ← tab (index e.L),
      nf := ← declareBool,
      vf := ← declare false (some (-1)) (some (e.c.n - 1 : Nat)),
      pk := ← declareBool,
      votes := ← tab declareBool,
      pv := ← tab declareBool,
      rci := ← declare false (some (-1)) (some e.L)
    }
  return (st, bases)

private def freshMsg (e : Env) : GM (SMsg × Array Tm) := do
  let index := declare false (some 0) (some e.L)
  let (log, bases) ← declareLogWithBases e.c (← index)
  let prev ← index
  let msg ←
    mkMsg e.c TAG_AE (← declareNat)
      [
        (M_PREV, prev),
        (M_PREV_TERM, ← declareNat),
        (M_PRIMARY_COMMIT, ← index),
        (M_SUCCESS, ← declareBool),
        (M_LAST_LOG, ← index),
        (M_LC_TERM, ← declareNat),
        (M_LC_INDEX, ← index),
        (M_GRANTED, ← declareBool)
      ] (some { log with off := prev })
  return (msg.set! M_TAG (← declare false (some TAG_AE) (some TAG_PROPOSE)), bases)

/-- Only AE has payload not determined by the native packet. -/
private def packetFields (p : Packet) : Int × Nat × List (Nat × Tm) :=
  match p with
  | .appendEntries r =>
      (
        TAG_AE,
        r.term,
        [
          (M_PREV, .int r.prev_idx),
          (M_PREV_TERM, .int r.prev_term),
          (M_PRIMARY_COMMIT, .int r.leader_commit_idx)
        ]
      )
  | .appendEntriesResponse r =>
      (
        TAG_AER,
        r.term,
        [(M_LAST_LOG, .int r.last_log_idx), (M_SUCCESS, .bool (r.success == "OK"))]
      )
  | .requestVote r | .requestPreVote r =>
      (
        if p matches .requestVote _ then TAG_RV else TAG_RPV,
        r.term,
        [
          (M_LC_TERM, .int r.term_of_last_committable_idx),
          (M_LC_INDEX, .int r.last_committable_idx)
        ]
      )
  | .requestVoteResponse r | .requestPreVoteResponse r =>
      (
        if p matches .requestVoteResponse _ then TAG_RVR else TAG_RPVR,
        r.term,
        [(M_GRANTED, .bool r.vote_granted)]
      )
  | .proposeRequestVote r => (TAG_PROPOSE, r.term, [])

private def packetMatches (m : SMsg) (p : Packet) : GM Tm := do
  let (tag, term, fields) := packetFields p
  let mut parts := [← eqK m[M_TAG]! tag, ← eqK m[M_TERM]! term]
  for (i, v) in fields do
    parts := (← eqT m[i]! v) :: parts
  match p with
  | .appendEntries r =>
      if r.contains_new_view || r.idx < r.prev_idx then return .bool false
      let len := r.idx - r.prev_idx
      let last ←
        if len == 0 then
          pure m[M_PREV_TERM]!
        else
          -- Nonempty sends slice the zero-based node log at prev; initial slots use prev directly.
          select m[M_ENTS + E_TERM]! (.int (r.idx - 1))
      parts := (← eqK m[M_ENT_LEN]! len) :: (← eqK last r.term_of_idx) :: parts
  | .appendEntriesResponse r =>
      if r.success != "OK" && r.success != "FAIL" then return .bool false
  | _ => pure ()
  andL parts

private def committableIs (st : SNode) (indices : List Nat) : GM Tm := do
  let lo ← addK st.ci 1
  let empty (a b : Tm) := foldAll a b fun k => do notT (← isSignatureAt st.log k)
  let ends (f l : Nat) := do
    andL
      [
        ← le lo (.int f),
        ← isSignatureAt st.log (.int f),
        ← isSignatureAt st.log (.int l),
        ← empty lo (.int ((f : Int) - 1)),
        ← empty (.int (l + 1)) st.log.len
      ]
  match indices with
  | [] => empty lo st.log.len
  | [f] => ends f f
  | [f, l] => if f < l then ends f l else pure (.bool false)
  | _ => return .bool false

private def observeNodeState (c : Ctx) (self : Nat) (name : String) (st : SNode)
    (s : StateSnapshot)
    : GM Unit := do
  let ck t field := require t s!"state {name}.{field}"
  ck (.bool (s.node_id == name)) "node_id"
  if let some role := s.leadership_state then
    let codes :=
      [
        ("None", ROLE_NONE),
        ("Follower", ROLE_FOLLOWER),
        ("PreVoteCandidate", ROLE_PREVOTE),
        ("Candidate", ROLE_CANDIDATE),
        ("Leader", ROLE_PRIMARY)
      ]
    ck (← eqK st.role ((codes.lookup role).getD (-1))) "leadership_state"
  for (field, observed, t)
      in [
        ("current_view", s.current_view, st.ct),
        ("last_idx", s.last_idx, st.log.len),
        ("commit_idx", s.commit_idx, st.ci),
        ("retired_committed_idx", s.retired_committed_idx, st.rci)
      ] do
    if let some v := observed then ck (← eqK t v) field
  if let some indices := s.committable_indices then
    ck (← committableIs st indices) "committable_indices"
  if s.membership_state.isNone
      && s.retirement_phase.isNone
      && s.retirement_idx.isNone
      && s.retirement_committable_idx.isNone then
    return
  let r ← st.retirement c self
  if let some membership := s.membership_state then
    let active ← eqK r.phase PHASE_ACTIVE
    ck
      (← match membership with
          | "Active" => pure active
          | "Retired" => notT active
          | _ => pure (.bool false))
      "membership_state"
  if let some phase := s.retirement_phase then
    let codes :=
      [
        ("Ordered", PHASE_ORDERED),
        ("Signed", PHASE_SIGNED),
        ("Completed", PHASE_COMPLETED),
        ("RetiredCommitted", PHASE_RETIRED_COMMITTED)
      ]
    ck (← eqK r.phase ((codes.lookup phase).getD (-1))) "retirement_phase"
  for (field, observed, opt)
      in [
        ("retirement_idx", s.retirement_idx, r.index),
        ("retirement_committable_idx", s.retirement_committable_idx, r.committableIndex)
      ] do
    if let some v := observed then ck (← andL [opt.isSome, ← eqK opt.val v]) field

structure Slot where
  msg : SMsg
  alive : Tm
  /-- Known for observed sends; absent for pre-cut envelopes. -/
  packet : Option Packet := none
deriving Inhabited

abbrev Channel := Nat × Nat

/-- Lexicographic order on `(source, target)`. -/
def Channel.lt (a b : Channel) : Bool :=
  a.1 < b.1 || (a.1 == b.1 && a.2 < b.2)

structure InitialSlot where
  channel : Channel
  present : Tm
  msg : SMsg
  bases : Array Tm

structure Sys where
  nodes : Array SNode := #[]
  initial : Array (SNode × Array Tm) := #[]
  canonBases : Option (Array Tm) := none
  initialSlots : Array InitialSlot := #[]
  pool : Std.HashMap Channel (Array Slot) := {}
  queued : Array (Tm × Nat × SMsg) := #[]

private abbrev DM := ReaderT Env (StateT Sys GM)

private def nodeId (name : String) : DM Nat := do
  match (← read).header.nodeId name with
  | .ok i => return i
  | .error why => falsify why; return 0

private def setPool (ch : Channel) (slots : Array Slot) : DM Unit :=
  modifyThe Sys fun s => { s with pool := s.pool.insert ch slots }

private def choose (n : Nat) : GM Tm :=
  if n <= 1 then pure (.int 0) else declare false (some 0) (some (n - 1 : Nat))

private def mux {α : Type} [Merge α] [Inhabited α] (values : Array α) (sel : Tm)
    : GM α := do
  let mut result := values[0]!
  for i in [1:values.size] do
    result ← Merge.merge (← eqK sel i) values[i]! result
  return result

private def observeSends (actor : Nat) (sends : List Replay.NativeSend) : DM Unit := do
  let expected ← sends.mapM fun s => do return (← nodeId s.target, s.packet)
  let queued := (← getThe Sys).queued
  for dst in (← read).c.nodes do
    let ps := expected.filterMap fun (d, p) => if d == dst then some p else none
    let qs := queued.filter fun (_, d, _) => d == dst
    if qs.size < ps.length then falsify "native send not queued"; return
    let mut slots := (← getThe Sys).pool.getD (actor, dst) #[]
    let mut picks : Array Tm := #[]
    for p in ps do
      let sel ← choose qs.size
      for prev in picks do
        require (← neT sel prev) "send used twice"
      picks := picks.push sel
      let msg ← mux (qs.map fun (_, _, m) => m) sel
      require (← packetMatches msg p) "send packet mismatch"
      slots := slots.push ⟨msg, .bool true, some p⟩
    for h : i in [:qs.size] do
      let used ← orL (← picks.toList.mapM (eqK · i))
      require (← eqT qs[i].1 used) "send multiplicity"
    setPool (actor, dst) slots
  modifyThe Sys fun s => { s with queued := #[] }

private def runStep (self : Nat) (step : SNode → EM SNode) (name : String) : DM Unit := do
  let st := (← getThe Sys).nodes[self]!
  let (next, eff) ← ((step st).run {} : GM (SNode × Eff))
  require eff.ok s!"disabled model action '{name}'"
  modifyThe Sys
    fun s => { s with nodes := s.nodes.set! self next, queued := s.queued ++ eff.sends }

private def deliver (src dst : Nat) (p : Packet) : DM Unit := do
  let c := (← read).c
  let ch := (src, dst)
  let mut slots := (← getThe Sys).pool.getD ch #[]
  let candidates :=
    slots.zipIdx.filter fun (s, _) => s.packet.all (· == p) && s.alive != .bool false
  if candidates.isEmpty then falsify "no pending packet"; return
  let sel ← choose candidates.size
  let (tag, term, fields) := packetFields p
  let entries ←
    match p with
    | .appendEntries r => do
        let arrs ← mux (candidates.map fun (s, _) => (msgEntries s.msg).arrs) sel
        pure
          (some
            { arrs, off := .int r.prev_idx, len := .int (r.idx - r.prev_idx) : SList })
    | _ => pure none
  let delivered ← mkMsg c tag (.int term) fields entries
  let mut fromInitial := #[]
  for h : j in [:candidates.size] do
    let (s, i) := candidates[j]
    let chosen ← eqK sel j
    if s.packet.isNone then fromInitial := fromInitial.push chosen
    let matchesPacket ←
      if s.packet.isSome then pure (.bool true) else packetMatches s.msg p
    let ready ← andL [s.alive, matchesPacket]
    require (← impliesT chosen ready) "no matching pending packet"
    -- Initial slots on a channel are interchangeable (`s0.network` is a multiset),
    -- so break symmetry: consume them in index order. `ready`, not this, decides ambiguity.
    if s.packet.isNone && i > 0 then
      require (← impliesT chosen (← notT slots[i - 1]!.alive)) "initial slot order"
    -- Replay rejects ambiguity even if one choice would replay successfully.
    if let .appendEntries r := p then
      if candidates.size > 1 && r.prev_idx < r.idx then
        let same ←
          foldAll (.int r.prev_idx) (.int (r.idx - 1))
            fun k => do
              SSet.eqS (← (msgEntries delivered).arrs.mapM (select · k))
                (← (msgEntries s.msg).arrs.mapM (select · k))
        require (← impliesT ready same) "ambiguous delivery"
    slots := slots.set! i { s with alive := ← andL [s.alive, ← notT chosen] }
  -- Every present initial slot must be consumed. Check it here with the concrete
  -- packet window, but against its sender and target at the cut, not at delivery.
  if (← read).cfg.invariant && !fromInitial.isEmpty then
    let initial := (← getThe Sys).initial
    InitInvariant.constrainMessage src dst (fun i => initial[i]!.1)
      (← orL fromInitial.toList) delivered
  setPool ch slots
  runStep dst (fun st => receive c dst src st delivered) "receive"

private def initFrom (self k view : Nat) : DM Unit := do
  let c := (← read).c
  let nodes := (← getThe Sys).nodes
  let log ←
    if k == 0 then do
      require (.bool (view == 0)) "nonzero empty prefix view"
      literalLog c []
    else do
      let sel ← choose nodes.size
      let mut prior : Tm := .bool false
      for h : i in [:nodes.size] do
        let s := nodes[i]
        let ok ←
          andL
            [
              ← le (.int k) s.ci,
              ← isSignatureAt s.log (.int k),
              ← eqK (← termAt s.log (.int k)) view
            ]
        -- With the invariant disabled eligible sources may disagree: replay takes the first.
        require (← impliesT (← eqK sel i) (← andL [ok, ← notT prior]))
          "no committed source"
        prior ← orL [prior, ok]
      mux (← nodes.mapM fun s => s.log.take (.int k)) sel
  runStep self (initAsBackup · log) "initAsBackup"

private def localStep (self : Nat) (input : Input) : DM Unit := do
  let c := (← read).c
  match input with
  | .sendEntries dst _ => if dst >= c.n then falsify "undeclared destination"; return
  | .append es =>
      for e in es do
        let m := e.content.metadata
        unless (m.configuration.getD ∅ ∪ m.retirementConfirmations).sort.all (· < c.n)
                && e.flushes.all (·.1 < c.n) do
          falsify "undeclared node in append"; return
  | .initAsBackup es =>
      unless es.all
              (fun e =>
                let m := e.content.metadata
                (m.configuration.getD ∅ ∪ m.retirementConfirmations).sort.all
                  (· < c.n)) do
        falsify "snapshot prefix names an undeclared node"; return
      let log ← literalLog c es
      let ok ←
        (← getThe Sys).nodes.mapM
          fun s => do
            let same ←
              foldAll (.int 0) (.int ((es.length : Int) - 1))
                fun k => do
                  SSet.eqS (← log.get k) (← s.log.get k)
            andL [← le log.len s.ci, ← le log.len s.log.len, same]
      require (← orL ok.toList) "not a committed prefix"
  | _ => pure ()
  runStep self (act c self · input) (Replay.Step.local "" input).name

@[no_expose]
def build (e : Env) (suffix : Array Group) : Ir × Sys :=
  Id.run do
    let run : DM Unit := do
      if e.c.n == 0 && !suffix.isEmpty then falsify "no declared nodes"; return
      let (canon, canonBases) ←
        if e.cfg.invariant && 1 < e.c.n then
          let (cLog, cBases) ← declareLogWithBases e.c (.int 0)
          pure (some cLog, some cBases)
        else
          pure (none, none)
      let initial ← (Array.range e.c.n).mapM fun _ => freshNode e canon
      let nodes := initial.map Prod.fst
      let mut counts : Std.HashMap Channel Nat := {}
      for g in suffix do
        for i in g.instructions do
          if let .action (.receive a b _) _ := i then
            let ch := (← nodeId a, ← nodeId b)
            counts := counts.insert ch (counts.getD ch 0 + 1)
      let mut initialSlots := #[]
      -- Sorted channels make the script and witness deterministic.
      for (ch, count) in counts.toArray.qsort (fun a b => Channel.lt a.1 b.1) do
        let mut slots := #[]
        for _ in [:min count e.cfg.Q] do
          let present ← declareBool
          if let some prev := slots.back? then
            require (← impliesT present prev.alive) "initial slot order"
          let (msg, bases) ← freshMsg e
          slots := slots.push ⟨msg, present, none⟩
          initialSlots := initialSlots.push (⟨ch, present, msg, bases⟩ : InitialSlot)
        setPool ch slots
      modifyThe Sys fun s => { s with nodes, initial, canonBases, initialSlots }
      let mut idx := 0
      for g in suffix do
        let actor ← nodeId g.node
        for i in g.instructions do
          setInstruction idx
          idx := idx + 1
          match i with
          | .action (.receive a b p) _ => deliver (← nodeId a) (← nodeId b) p
          | .action (.initAsBackup n k t) _ => initFrom (← nodeId n) k t
          | .action (.local n input) _ => localStep (← nodeId n) input
          | .observeNodeState n expected _ =>
              let self ← nodeId n
              observeNodeState e.c self n (← getThe Sys).nodes[self]! expected
          | .observeSends sends _ => observeSends actor sends
          if (← getThe Ir).falsified.isSome then return
      for (_, slots)
          in (← getThe Sys).pool.toArray.qsort (fun a b => Channel.lt a.1 b.1) do
        for s in slots do
          if s.packet.isNone then require (← notT s.alive) "unused initial packet"
      if e.cfg.invariant then
        InitInvariant.constrain e.c e.header.bootstrap (initial.map Prod.fst)
          (sharedCommitted := canon.isSome)
    let ((_, sys), ir) := ((run.run e).run {}).run {}
    return (ir, sys)

/-- Complete pure encoding artifact (retaining IR/lowerer state for witness decoding). -/
structure Encoded where
  bounds : Bounds
  ir : Ir
  sys : Sys
  ls : LState
  enc : Smt.Enc
  script : Array SmtAst.Cmd

/--
Purely validate, compress, build IR, and lower `original` into a structured QF_LIA script.
Fails only on invalid input shape (the three preconditions in `validateInputs`).
-/
def encodeFull (header : Replay.Header) (cfg : Config) (original : Array Group)
    : Except String Encoded := do
  validateInputs header original
  let (compressed, seams) := compressGroups original cfg.slack
  let e := makeEnv header compressed cfg
  let (ir, sys) := build e compressed
  let bounds : Bounds :=
    { n := header.declared.length, Q := cfg.Q, L := e.L, seams, compressed }
  if ir.falsified.isSome || ir.unsupported.isSome then
    let enc : Smt.Enc := { falsified := ir.falsified, unsupported := ir.unsupported }
    let script := if ir.falsified.isSome then #[.assert (.atom (.bool false))] else #[]
    return { bounds, ir, sys, ls := {}, enc, script }
  let (ls, enc) := lower ir {}
  let script :=
    if enc.falsified.isSome then
      enc.cmds.push (.assert (.atom (.bool false)))
    else
      enc.cmds
  return { bounds, ir, sys, ls, enc, script }

/--
Spec-facing pure entry point: returns `.ok (bounds, script)` unless input preconditions fail
or lowering hits an unsupported construct.
-/
def encode (header : Replay.Header) (cfg : Config) (original : Array Group)
    : Except String (Bounds × Array SmtAst.Cmd) := do
  let encoded ← encodeFull header cfg original
  if let some (_, why) := encoded.enc.unsupported then
    throw why
  return (encoded.bounds, encoded.script)

end Consensus.MidTrace.Gen
