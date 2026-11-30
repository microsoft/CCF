module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Encoder.InitInvariant
public import MidTrace.Proofs.GenLib

import all MidTrace.Encoder.GenIr
import all MidTrace.Model.InitInvariant
import all MidTrace.Proofs.GenLib

public section

/-!
# Initial invariant semantics

Decode the cut representation and relate pairwise prefix comparison to a shared
witness log.
-/

namespace Consensus.MidTrace.Proofs.InitInvariant

open Gen IrSem Model.Node
open CCF (Finset)

private def decodeSet (n : Nat) (bit : Nat → Bool) : Finset NodeID :=
  Finset.ofList ((List.range n).filter bit)

def decodeEntry (n : Nat) (fields : Array IrVal) : Entry :=
  {
    term := fields[E_TERM]!.asInt.toNat
    content :=
      if fields[E_SIG]!.asBool then
        .signature
      else
        .transaction fields[E_REQ]!.asInt.toNat
          {
            configuration :=
              if fields[E_HAS_CFG]!.asBool then
                some (decodeSet n fun i => fields[E_CFG_START + i]!.asBool)
              else
                none
            retirementConfirmations :=
              decodeSet n fun i => fields[E_RC_START n + i]!.asBool
          }
  }

private def entryFields (n : Nat) (e : Entry) : Array IrVal :=
  let m := e.content.metadata
  let req :=
    match e.content with
    | .signature => 0
    | .transaction req _ => req
  #[.int e.term, .bool e.content.isSignature, .int req, .bool m.configuration.isSome]
  ++ (Array.range n).map (fun i => .bool (decide (i ∈ m.configuration.getD ∅)))
  ++ (Array.range n).map (fun i => .bool (decide (i ∈ m.retirementConfirmations)))

/-- Canonical entry records: integer fields are naturals, a signature has no transaction
fields, and absent configurations have zero membership bits. -/
def EntryMasked (n : Nat) (fields : Array IrVal) : Prop :=
  entryFields n (decodeEntry n fields) = fields

theorem entryMasked_eq_iff {n : Nat} {a b : Array IrVal} (ha : EntryMasked n a)
    (hb : EntryMasked n b)
    : a = b ↔ decodeEntry n a = decodeEntry n b := by
  constructor
  · exact congrArg _
  · intro h
    exact ha.symm.trans ((congrArg (entryFields n) h).trans hb)

def logFields (ir : Ir) (assign : Nat → IrVal) (l : SList) (i : Nat) : Array IrVal :=
  let k := (evalClosed ir assign l.off).asInt + i
  l.arrs.map fun a => (evalClosed ir assign a).apply k

def decodeLog (ir : Ir) (assign : Nat → IrVal) (n : Nat) (l : SList) : List Entry :=
  List.ofFn (n := (evalClosed ir assign l.len).asInt.toNat)
    fun i => decodeEntry n (logFields ir assign l i)

theorem decodeLog_length (ir : Ir) (assign : Nat → IrVal) (n : Nat) (l : SList)
    : (decodeLog ir assign n l).length = (evalClosed ir assign l.len).asInt.toNat := by
  simp [decodeLog]

private def decodeRole : Int → Role
  | 1 => .follower
  | 2 => .preVoteCandidate
  | 3 => .candidate
  | 4 => .primary
  | _ => .none

def decodeNode (ir : Ir) (assign : Nat → IrVal) (n : Nat) (s : SNode) : NodeState :=
  let ev := evalClosed ir assign
  let nat t := (ev t).asInt.toNat
  let opt t := if (ev t).asInt < 0 then none else some (nat t)
  let set (xs : SSet) := decodeSet n fun i => (ev xs[i]!).asBool
  let peer (xs : Array Tm) (i : Nat) := (xs[i]?.map nat).getD 0
  {
    role := decodeRole (ev s.role).asInt
    currentTerm := nat s.ct
    log := decodeLog ir assign n s.log
    commitIndex := nat s.ci
    sentIndex := peer s.sent
    matchIndex := peer s.mi
    isNewFollower := (ev s.nf).asBool
    votedFor := opt s.vf
    primaryKnown := (ev s.pk).asBool
    votesGranted := set s.votes
    preVotesGranted := set s.pv
    retiredCommittedIndex := opt s.rci
  }

def decodeMessage (ir : Ir) (assign : Nat → IrVal) (n : Nat) (m : SMsg) : Message :=
  let ev i := evalClosed ir assign m[i]!
  let nat i := (ev i).asInt.toNat
  let term := nat M_TERM
  let vote : RequestVoteRequest := ⟨term, nat M_LC_TERM, nat M_LC_INDEX⟩
  let response : RequestVoteResponse := ⟨term, (ev M_GRANTED).asBool⟩
  match nat M_TAG with
  | 0 =>
      .appendEntriesRequest
        {
          term
          prevLogIndex := nat M_PREV
          prevLogTerm := nat M_PREV_TERM
          primaryCommit := nat M_PRIMARY_COMMIT
          entries := decodeLog ir assign n (msgEntries m)
        }
  | 1 => .appendEntriesResponse ⟨term, (ev M_SUCCESS).asBool, nat M_LAST_LOG⟩
  | 2 => .requestVoteRequest vote
  | 3 => .requestVoteResponse response
  | 4 => .requestPreVoteRequest vote
  | 5 => .requestPreVoteResponse response
  | _ => .proposeRequestVoteRequest term

def IntAtLeast (lo : Int) (v : IrVal) : Prop :=
  ∃ k : Int, v = .int k ∧ lo ≤ k

def IntIn (lo hi : Int) (v : IrVal) : Prop :=
  ∃ k : Int, v = .int k ∧ lo ≤ k ∧ k ≤ hi

structure LogEncodedWell (ir : Ir) (assign : Nat → IrVal) (n : Nat) (l : SList)
    : Prop where
  off : IntAtLeast 0 (evalClosed ir assign l.off)
  len : IntAtLeast 0 (evalClosed ir assign l.len)
  size : l.arrs.size = E_RC_START n + n
  entries
    : ∀ i < (evalClosed ir assign l.len).asInt.toNat,
        EntryMasked n (logFields ir assign l i)

/-- The scalar and list representation expected for a node at the cut. -/
structure NodeEncodedWell (ir : Ir) (assign : Nat → IrVal) (n : Nat) (s : SNode)
    : Prop where
  role : IntIn ROLE_NONE ROLE_PRIMARY (evalClosed ir assign s.role)
  ct : IntAtLeast 0 (evalClosed ir assign s.ct)
  log : LogEncodedWell ir assign n s.log
  ci : IntAtLeast 0 (evalClosed ir assign s.ci)
  vf : IntIn (-1) ((n - 1 : Nat) : Int) (evalClosed ir assign s.vf)
  rci : IntAtLeast (-1) (evalClosed ir assign s.rci)
  nf : (evalClosed ir assign s.nf).hasSort .bool
  pk : (evalClosed ir assign s.pk).hasSort .bool
  sentSize : s.sent.size = n
  miSize : s.mi.size = n
  votesSize : s.votes.size = n
  pvSize : s.pv.size = n
  sent : ∀ i < n, IntAtLeast 0 (evalClosed ir assign s.sent[i]!)
  mi : ∀ i < n, IntAtLeast 0 (evalClosed ir assign s.mi[i]!)
  votes : ∀ i < n, (evalClosed ir assign s.votes[i]!).hasSort .bool
  pv : ∀ i < n, (evalClosed ir assign s.pv[i]!).hasSort .bool

/-- The scalar and list representation expected for an initial packet slot. -/
structure MsgEncodedWell (ir : Ir) (assign : Nat → IrVal) (n : Nat) (m : SMsg)
    : Prop where
  tag : IntIn TAG_AE TAG_PROPOSE (evalClosed ir assign m[M_TAG]!)
  term : IntAtLeast 0 (evalClosed ir assign m[M_TERM]!)
  prev : IntAtLeast 0 (evalClosed ir assign m[M_PREV]!)
  prevTerm : IntAtLeast 0 (evalClosed ir assign m[M_PREV_TERM]!)
  primaryCommit : IntAtLeast 0 (evalClosed ir assign m[M_PRIMARY_COMMIT]!)
  success : (evalClosed ir assign m[M_SUCCESS]!).hasSort .bool
  lastLog : IntAtLeast 0 (evalClosed ir assign m[M_LAST_LOG]!)
  lcTerm : IntAtLeast 0 (evalClosed ir assign m[M_LC_TERM]!)
  lcIndex : IntAtLeast 0 (evalClosed ir assign m[M_LC_INDEX]!)
  granted : (evalClosed ir assign m[M_GRANTED]!).hasSort .bool
  entries : LogEncodedWell ir assign n (msgEntries m)

private theorem maxCommitNode (head : NodeState) (tail : List NodeState)
    : ∃ node ∈ head :: tail, ∀ s ∈ head :: tail, s.commitIndex ≤ node.commitIndex := by
  induction tail generalizing head with
  | nil => exact ⟨head, by simp, by simp⟩
  | cons next rest ih =>
      obtain ⟨node, hm, hmax⟩ := ih next
      by_cases h : head.commitIndex ≤ node.commitIndex
      · refine ⟨node, List.mem_cons.mpr (.inr hm), ?_⟩
        intro s hs
        rcases List.mem_cons.mp hs with rfl | hs
        · exact h
        · exact hmax s hs
      · refine ⟨head, List.mem_cons_self, ?_⟩
        intro s hs
        rcases List.mem_cons.mp hs with rfl | hs
        · exact Nat.le_refl _
        · exact Nat.le_trans (hmax s hs) (Nat.le_of_lt (Nat.lt_of_not_ge h))

/-- The pairwise committed-prefix test is equivalent to using a single shared witness log.
The witness can be the log of a node with maximal commit index. -/
theorem commonCommittedPrefix_iff (nodes : List NodeState)
    : (∃ canon : List Entry,
        ∀ s ∈ nodes, s.log.take s.commitIndex = canon.take s.commitIndex)
      ↔ (∀ a ∈ nodes,
          ∀ b ∈ nodes,
            a.log.take (min a.commitIndex b.commitIndex)
            = b.log.take (min a.commitIndex b.commitIndex)) := by
  constructor
  · rintro ⟨canon, hcanon⟩ a ha b hb
    let k := min a.commitIndex b.commitIndex
    change a.log.take k = b.log.take k
    have ha' := congrArg (List.take k) (hcanon a ha)
    have hb' := congrArg (List.take k) (hcanon b hb)
    have hka : k ≤ a.commitIndex := Nat.min_le_left _ _
    have hkb : k ≤ b.commitIndex := Nat.min_le_right _ _
    simp only [List.take_take, Nat.min_eq_left hka] at ha'
    simp only [List.take_take, Nat.min_eq_left hkb] at hb'
    exact ha'.trans hb'.symm
  · intro h
    cases nodes with
    | nil => exact ⟨[], by simp⟩
    | cons head tail =>
        obtain ⟨node, hm, hmax⟩ := maxCommitNode head tail
        refine ⟨node.log, fun s hs => ?_⟩
        simpa only [Nat.min_eq_left (hmax s hs)] using h s hs node hm

/-- A set `falsified` flag must be backed by a false requirement. `IrWF` does not track this. -/
def FalsifiedConsistent (ir : Ir) : Prop :=
  ir.falsified.isSome → ∃ desc, Cmd.require (.bool false) desc ∈ ir.cmds.toList

def CommandsClosed (ir : Ir) : Prop :=
  ∀ t desc, Cmd.require t desc ∈ ir.cmds.toList → TmBelow ir.nodes.size t

/-- Requirements already in the IR cannot refer to nodes appended by subsequent builders. -/
abbrev CmdsScoped := CommandsClosed

/-- In addition to DAG order, later builders must be able to preserve evaluation of old commands
and rely on the falsification marker being backed by a command. -/
structure CutIrWF (ir : Ir) : Prop where
  dag : IrWF ir
  falsified : FalsifiedConsistent ir
  commands : CommandsClosed ir

theorem CutIrWF.empty : CutIrWF ({} : Ir) :=
  ⟨IrWF_empty, GenLib.FalsificationRecorded.empty, by simp [CommandsClosed]⟩

def AgreeOn (bound : Nat) (assign assign' : Nat → IrVal) : Prop :=
  ∀ i < bound, assign i = assign' i

private theorem tmBelow_mono {a b : Nat} (h : a ≤ b) {t : Tm} (ht : TmBelow a t)
    : TmBelow b t := by
  cases t with
  | int _ | bool _ => trivial
  | ref i => exact Nat.lt_of_lt_of_le ht h

theorem evalTm_agreeOn {ir : Ir} {assign assign' : Nat → IrVal}
    (h : AgreeOn ir.nodes.size assign assign') (benv : Nat → IrVal) (t : Tm)
    (ht : TmBelow ir.nodes.size t)
    : evalTm ir assign benv t = evalTm ir assign' benv t := by
  cases hterm : t with
  | int _ | bool _ => simp [evalTm]
  | ref i =>
      have hi : i < ir.nodes.size := by
        rw [hterm] at ht
        exact ht
      have unfoldRef (f : Nat → IrVal) : evalTm ir f benv (.ref i) =
          match ir.nodes[i]? with
          | none => .int 0
          | some node =>
              evalOp f benv i node fun env c =>
                if _ : tmAge c ≤ i then evalTm ir f env c else .int 0 := by
        rw [evalTm.eq_def]
        rfl
      rw [unfoldRef assign, unfoldRef assign']
      cases hn : ir.nodes[i]? with
      | none => rfl
      | some node =>
          dsimp only
          have hchild (env : Nat → IrVal) (c : Tm) :
              (if _ : tmAge c ≤ i then evalTm ir assign env c else .int 0) =
                (if _ : tmAge c ≤ i then evalTm ir assign' env c else .int 0) := by
            by_cases hc : tmAge c ≤ i
            · rw [dite_eq_left hc, dite_eq_left hc]
              have hb : TmBelow ir.nodes.size c := by
                cases c with
                | int _ | bool _ => trivial
                | ref j => exact Nat.lt_trans (Nat.lt_of_succ_le hc) hi
              exact evalTm_agreeOn h env c hb
            · rw [dite_eq_right hc, dite_eq_right hc]
          rw [funext fun env => funext (hchild env)]
          cases hop : node.op <;> simp [evalOp, hop, h i hi]
termination_by tmAge t
decreasing_by
  simpa only [hterm, tmAge] using Nat.lt_succ_of_le hc

theorem IrModels.agreeOn {ir : Ir} {assign assign' : Nat → IrVal}
    (hc : CommandsClosed ir) (ha : AgreeOn ir.nodes.size assign assign')
    : IrModels ir assign ↔ IrModels ir assign' := by
  have hdecl : AssignOK ir assign ↔ AssignOK ir assign' := by
    constructor <;> intro ok i hi
    · have h := ok i hi
      rw [ha i hi] at h
      exact h
    · rw [ha i hi]
      exact ok i hi
  have hcmd (cmd : Cmd) (inIr : cmd ∈ ir.cmds.toList) :
      (match cmd with
        | .instr _ => True
        | .require t _ => evalClosed ir assign t = .bool true) ↔
      (match cmd with
        | .instr _ => True
        | .require t _ => evalClosed ir assign' t = .bool true) := by
    cases cmd with
    | instr _ => rfl
    | require t desc =>
        unfold evalClosed
        change (evalTm ir assign _ t = _) ↔ (evalTm ir assign' _ t = _)
        rw [evalTm_agreeOn ha _ t (hc t desc inIr)]
  exact and_congr hdecl ⟨fun h cmd hm => by cases cmd <;> exact (hcmd _ hm).mp (h _ hm),
    fun h cmd hm => by cases cmd <;> exact (hcmd _ hm).mpr (h _ hm)⟩

theorem IrModels.restrict {ir out : Ir} {assign assign' : Nat → IrVal}
    (ext : IrExtends ir out) (hc : CommandsClosed ir)
    (hcmds : ∀ cmd ∈ ir.cmds.toList, cmd ∈ out.cmds.toList)
    (ha : AgreeOn ir.nodes.size assign assign') (hm : IrModels out assign')
    : IrModels ir assign := by
  apply (IrModels.agreeOn hc ha).mpr
  constructor
  · intro i hi
    have hi' := Nat.lt_of_lt_of_le hi ext.1
    have hn : out.nodes[i]'hi' = ir.nodes[i] :=
      Option.some.inj (by simpa only [Array.getElem?_eq_getElem hi',
        Array.getElem?_eq_getElem hi] using ext.2 i hi)
    simpa only [hn] using hm.1 i hi'
  · intro cmd hcmd
    have h := hm.2 cmd (hcmds cmd hcmd)
    cases cmd with
    | instr _ => trivial
    | require t desc =>
        exact (evalTm_extends ext assign' _ t (hc t desc hcmd)).symm.trans h

private def logTerms (l : SList) : List Tm :=
  l.off :: l.len :: l.arrs.toList

private def nodeTerms (s : SNode) : List Tm :=
  [s.role, s.ct, s.ci, s.nf, s.vf, s.pk, s.rci]
  ++ logTerms s.log
  ++ s.sent.toList
  ++ s.mi.toList
  ++ s.votes.toList
  ++ s.pv.toList

def NodeClosed (ir : Ir) (s : SNode) : Prop :=
  ∀ t ∈ nodeTerms s, TmBelow ir.nodes.size t

def LogClosed (ir : Ir) (l : SList) : Prop :=
  ∀ t ∈ logTerms l, TmBelow ir.nodes.size t

def MsgClosed (ir : Ir) (m : SMsg) : Prop :=
  ∀ t ∈ m.toList, TmBelow ir.nodes.size t

/-- DAG order alone does not prevent a memoized binder in a new fold from
capturing a reference in an input term. -/
def BinderClosed (ir : Ir) (assign : Nat → IrVal) (t : Tm) : Prop :=
  TmClosed ir t ∧ ∀ benv, evalTm ir assign benv t = evalClosed ir assign t

theorem BinderClosed.extends {ir out : Ir} {assign : Nat → IrVal} {t : Tm}
    (h : BinderClosed ir assign t) (ext : IrExtends ir out)
    : BinderClosed out assign t :=
  ⟨
    h.1.mono ext.1,
    fun env =>
      (evalTm_extends ext assign env t h.1).trans
        ((h.2 env).trans (evalTm_extends ext assign _ t h.1).symm)
  ⟩

def NodeScoped (ir : Ir) (assign : Nat → IrVal) (s : SNode) : Prop :=
  ∀ t ∈ nodeTerms s, BinderClosed ir assign t

def MessageScoped (ir : Ir) (assign : Nat → IrVal) (m : SMsg) : Prop :=
  ∀ t ∈ m.toList, BinderClosed ir assign t

theorem NodeScoped.extends {ir out : Ir} {assign : Nat → IrVal} {s : SNode}
    (h : NodeScoped ir assign s) (ext : IrExtends ir out)
    : NodeScoped out assign s :=
  fun t ht => (h t ht).extends ext

theorem MessageScoped.extends {ir out : Ir} {assign : Nat → IrVal} {m : SMsg}
    (h : MessageScoped ir assign m) (ext : IrExtends ir out)
    : MessageScoped out assign m :=
  fun t ht => (h t ht).extends ext

/-- Presence is a Boolean wire, not an integer interpreted as a truth value. -/
def PresenceWell (ir : Ir) (assign : Nat → IrVal) (present : Tm) : Prop :=
  TmBelow ir.nodes.size present ∧ (evalClosed ir assign present).hasSort .bool

private theorem evalClosed_extend_assign {ir out : Ir} {assign assign' : Nat → IrVal}
    (ext : IrExtends ir out) (ha : AgreeOn ir.nodes.size assign assign')
    (t : Tm) (ht : TmBelow ir.nodes.size t)
    : evalClosed out assign' t = evalClosed ir assign t :=
  (evalTm_extends ext assign' _ t ht).trans (evalTm_agreeOn ha _ t ht).symm

theorem decodeLog_extend_assign {ir out : Ir} {assign assign' : Nat → IrVal}
    (ext : IrExtends ir out) (ha : AgreeOn ir.nodes.size assign assign')
    (n : Nat) (l : SList) (closed : LogClosed ir l)
    : decodeLog out assign' n l = decodeLog ir assign n l := by
  have changeEval (t : Tm) (ht : t ∈ logTerms l) :
      evalClosed out assign' t = evalClosed ir assign t :=
    evalClosed_extend_assign ext ha t (closed t ht)
  have voff := changeEval l.off (by simp [logTerms])
  have vlen := changeEval l.len (by simp [logTerms])
  have fields (i : Nat) : logFields out assign' l i = logFields ir assign l i := by
    unfold logFields
    simp only [voff]
    apply Array.map_congr_left
    intro a ha'
    rw [changeEval a (by simp [logTerms, ha'])]
  apply List.ext_getElem
  · simp [decodeLog_length, vlen]
  · intro i hi hj
    simp only [decodeLog, List.getElem_ofFn, fields]

private theorem ensure_ok_iff (b : Bool) (reason : String)
    : Consensus.MidTrace.InitInvariant.ensure b reason = .ok () ↔ b = true := by
  cases b <;> simp [Consensus.MidTrace.InitInvariant.ensure, throw, pure, Except.pure]

private theorem exceptUnit_bind_ok_iff {p q : Except String Unit}
    : (p >>= fun _ => q) = .ok () ↔ p = .ok () ∧ q = .ok () := by
  cases p with
  | error _ => simp [Bind.bind, Except.bind]
  | ok x => cases x; simp [Bind.bind, Except.bind]

private theorem exceptUnit_then_ok_iff (p : Prop) [Decidable p] (x y : Except String Unit)
    : (if p then do
        x; y
        else
          y)
        = .ok ()
      ↔ (p → x = .ok ()) ∧ y = .ok () := by
  by_cases hp : p <;> simp [hp, exceptUnit_bind_ok_iff]

def Rooted (bootstrap : Finset NodeID) (log : List Entry) : Prop :=
  match log with
  | [] => True
  | root :: _ =>
      match root.content with
      | .signature => False
      | .transaction req m =>
          root.term = Model.BOOTSTRAP_TERM
          ∧ m.configuration.isSome = true
          ∧ m.retirementConfirmations = ∅
          ∧ (bootstrap.Nonempty → req = 0 ∧ m.configuration = some bootstrap)

/-- Local conditions, in the order emitted by `constrainNode`. -/
structure NodeChecks (bootstrap : Finset NodeID) (self : NodeID) (s : NodeState)
    : Prop where
  frontier
    : s.commitIndex ≤ s.log.length
      ∧ (s.commitIndex = 0 ∨ isSignatureAt s.log s.commitIndex = true)
  bounded : ∀ a ∈ s.log, a.term ≤ s.currentTerm
  sorted : ∀ (a b : Entry), (a, b) ∈ s.log.zip s.log.tail → a.term ≤ b.term
  active
    : s.role ≠ .none → ¬(s.role = .follower ∧ s.currentTerm = 0 ∧ s.log = [])
      → Model.BOOTSTRAP_TERM ≤ s.currentTerm
  candidate
    : s.role = .candidate
      → 3 ≤ s.currentTerm
        ∧ s.votedFor = some self
        ∧ self ∈ s.votesGranted
        ∧ ∀ a ∈ s.log, a.term < s.currentTerm
  leader : s.role = .primary → s.log ≠ [] ∧ s.primaryKnown = true
  root : Rooted bootstrap s.log

/-- The model's node check, exposed here because the original checker is private. -/
def checkNode (bootstrap : Finset NodeID) (self : NodeID) (s : NodeState)
    : Except String Unit :=
  Consensus.MidTrace.InitInvariant.checkNode bootstrap self s

theorem checkNode_iff (bootstrap : Finset NodeID) (self : NodeID) (s : NodeState)
    : checkNode bootstrap self s = .ok () ↔ NodeChecks bootstrap self s := by
  have root :
      (do
        if let e :: _ := s.log then
          let .transaction req m := e.content | throw s!"node {self}: rooted_logs"
          Consensus.MidTrace.InitInvariant.ensure
            (e.term == Model.BOOTSTRAP_TERM && m.configuration.isSome &&
              m.retirementConfirmations == ∅ && (!decide bootstrap.Nonempty ||
                (req == 0 && m.configuration == some bootstrap)))
            s!"node {self}: {"rooted_logs"}" : Except String Unit) = .ok () ↔
          Rooted bootstrap s.log := by
    cases s.log with
    | nil => simp [Rooted, pure, Except.pure]
    | cons e tail =>
        cases he : e.content <;>
          simp [Rooted, he, ensure_ok_iff, and_assoc, Bool.or_eq_true, Decidable.imp_iff_not_or,
            throw, throwThe]
  unfold checkNode Consensus.MidTrace.InitInvariant.checkNode
  simp [exceptUnit_bind_ok_iff, exceptUnit_then_ok_iff, ensure_ok_iff, List.all_eq_true,
    and_assoc, Bool.or_eq_true]
  have active :
      ((¬s.role = .follower ∨ ¬s.currentTerm = 0) ∨ s.log ≠ []) ↔
        ¬(s.role = .follower ∧ s.currentTerm = 0 ∧ s.log = []) := by
    grind
  constructor
  · intro h
    rcases h with ⟨hle, hsig, hbounded, hsorted, hactive, hcand, hlead, hroot⟩
    exact ⟨⟨hle, hsig⟩, hbounded, hsorted, fun h h' => hactive h (active.mpr h'),
      hcand, hlead, root.mp hroot⟩
  · intro h
    rcases h with ⟨hfrontier, hbounded, hsorted, hactive, hcand, hlead, hroot⟩
    exact ⟨hfrontier.1, hfrontier.2, hbounded, hsorted,
      fun h h' => hactive h (active.mp h'), hcand, hlead, root.mpr hroot⟩

def PayloadChecks (target : Option NodeState) : Message → Prop
  | .appendEntriesRequest r =>
      2 ≤ r.term
      ∧ r.prevLogTerm ≤ r.term
      ∧ (r.prevLogIndex = 0 → r.prevLogTerm = 0)
      ∧ ∀ x ∈ r.entries,
          r.prevLogTerm ≤ x.term
          ∧ x.term ≤ r.term
          ∧ ∀ head, r.entries.head? = some head → head.term = x.term
  | .appendEntriesResponse r => r.success = true → 2 ≤ r.term
  | .requestVoteRequest r => 3 ≤ r.term ∧ r.lastCommittableTerm < r.term
  | .requestPreVoteRequest r => 2 ≤ r.term ∧ r.lastCommittableTerm ≤ r.term
  | .requestVoteResponse r =>
      r.voteGranted = true
      → 3 ≤ r.term ∧ ∃ recv, target = some recv ∧ r.term ≤ recv.currentTerm
  | .requestPreVoteResponse _ => True
  | .proposeRequestVoteRequest t => 2 ≤ t

/-- The model's message check, exposed here because the original checker is private. -/
def checkMessage (state : Model.State) (e : Model.Envelope) : Except String Unit :=
  Consensus.MidTrace.InitInvariant.checkMessage state e

theorem checkMessage_iff (state : Model.State) (e : Model.Envelope)
    : checkMessage state e = .ok ()
      ↔ ∃ sender,
          state.nodes.lookup e.source = some sender
          ∧ e.source ≠ e.target
          ∧ e.payload.term ≤ sender.currentTerm
          ∧ PayloadChecks (state.nodes.lookup e.target) e.payload := by
  unfold checkMessage Consensus.MidTrace.InitInvariant.checkMessage
  cases h : state.nodes.lookup e.source with
  | none => simp [throw, throwThe]
  | some sender =>
      simp only [Option.some.injEq, exists_eq_left', exceptUnit_bind_ok_iff, ensure_ok_iff,
        Bool.and_eq_true, bne_iff_ne, decide_eq_true_eq, and_assoc]
      apply and_congr_right
      intro _
      apply and_congr_right
      intro _
      cases e.payload with
      | appendEntriesRequest r =>
          simp [PayloadChecks, ensure_ok_iff, List.all_eq_true, Option.all_eq_true,
            and_assoc, Bool.or_eq_true, Decidable.imp_iff_not_or]
      | appendEntriesResponse r =>
          simp [PayloadChecks, ensure_ok_iff, Bool.or_eq_true, Decidable.imp_iff_not_or]
      | requestVoteRequest r => simp [PayloadChecks, ensure_ok_iff]
      | requestPreVoteRequest r => simp [PayloadChecks, ensure_ok_iff]
      | requestVoteResponse r =>
          cases r.voteGranted <;>
            simp [PayloadChecks, ensure_ok_iff, Option.any_eq_true, pure, Except.pure]
      | requestPreVoteResponse r => simp [PayloadChecks, pure, Except.pure]
      | proposeRequestVoteRequest t => simp [PayloadChecks, ensure_ok_iff]

private theorem forIn_ok_iff {α : Type} (xs : List α) (f : α → Except String Unit)
    : (forIn xs () fun x _ => do f x; pure (.yield ())) = .ok ()
      ↔ ∀ x ∈ xs, f x = .ok () := by
  induction xs with
  | nil => simp [pure, Except.pure]
  | cons x xs ih =>
      rw [List.forIn_cons]
      cases h : f x with
      | error _ => simp [h, Bind.bind, Except.bind]
      | ok u =>
          cases u
          simpa [h, Bind.bind, Except.bind, pure, Except.pure] using ih

private theorem forM_ok_iff {α : Type} (xs : List α) (f : α → Except String Unit)
    : xs.forM f = .ok () ↔ ∀ x ∈ xs, f x = .ok () := by
  induction xs with
  | nil => simp [pure, Except.pure]
  | cons x xs ih =>
      change (forM (x :: xs) f) = _ ↔ _
      rw [List.forM_cons, exceptUnit_bind_ok_iff]
      change (_ ∧ xs.forM f = _) ↔ _
      rw [ih]
      simp

def PairChecks (i : NodeID) (a : NodeState) (j : NodeID) (b : NodeState) : Prop :=
  i < j
  → ¬(a.role = .primary ∧ b.role = .primary ∧ a.currentTerm = b.currentTerm)
    ∧ a.log.take (min a.commitIndex b.commitIndex)
      = b.log.take (min a.commitIndex b.commitIndex)

private def checkPair (i : NodeID) (a : NodeState) (j : NodeID) (b : NodeState)
    : Except String Unit := do
  if i < j then
    Consensus.MidTrace.InitInvariant.ensure
      (!(a.role == .primary && b.role == .primary && a.currentTerm == b.currentTerm))
      s!"nodes {i}, {j}: election_safety"
    let k := min a.commitIndex b.commitIndex
    Consensus.MidTrace.InitInvariant.ensure (a.log.take k == b.log.take k)
      s!"nodes {i}, {j}: committed_logs_comparable"

private theorem checkPair_iff (i : NodeID) (a : NodeState) (j : NodeID) (b : NodeState)
    : checkPair i a j b = .ok () ↔ PairChecks i a j b := by
  by_cases h : i < j <;>
    simp [checkPair, PairChecks, h, exceptUnit_bind_ok_iff, ensure_ok_iff, pure, Except.pure] <;>
    grind

/-- Local checks, pair checks and network checks characterize a successful concrete cut check. -/
theorem check_iff (bootstrap : Finset NodeID) (state : Model.State)
    : Consensus.MidTrace.InitInvariant.check bootstrap state = .ok ()
      ↔ (∀ (i : NodeID) (a : NodeState),
          (i, a) ∈ state.nodes
          → NodeChecks bootstrap i a
            ∧ ∀ (j : NodeID) (b : NodeState), (j, b) ∈ state.nodes → PairChecks i a j b)
        ∧ (∀ e ∈ state.network, checkMessage state e = .ok ()) := by
  have hr : Consensus.MidTrace.InitInvariant.check bootstrap state =
      (do
        let _ ← forIn state.nodes () fun (i, a) _ => do
          checkNode bootstrap i a
          let _ ← forIn state.nodes () fun (j, b) _ => do
            checkPair i a j b
            pure (.yield ())
          pure (.yield ())
        state.network.forM (checkMessage state) : Except String Unit) := by
    unfold Consensus.MidTrace.InitInvariant.check
    change (do let _ ← _; state.network.forM (checkMessage state)) = _
    congr 1
    apply congrArg (forIn state.nodes ())
    funext x acc
    rcases x with ⟨i, a⟩
    unfold checkNode
    apply congrArg (Bind.bind (Consensus.MidTrace.InitInvariant.checkNode bootstrap i a))
    funext u
    congr 1
    apply congrArg (forIn state.nodes ())
    funext x'
    rcases x' with ⟨j, b⟩
    funext y
    by_cases h : i < j <;> simp [h, checkPair]
  rw [hr, exceptUnit_bind_ok_iff, forM_ok_iff]
  have houter :
      (forIn state.nodes () fun (i, a) _ => do
        checkNode bootstrap i a
        let _ ← forIn state.nodes () fun (j, b) _ => do
          checkPair i a j b
          pure (ForInStep.yield ())
        pure (ForInStep.yield ())) =
      (forIn state.nodes () fun (x : NodeID × NodeState) _ => do
        (do
          checkNode bootstrap x.1 x.2
          forIn state.nodes () fun (y : NodeID × NodeState) _ => do
            checkPair x.1 x.2 y.1 y.2
            pure (ForInStep.yield ()))
        pure (ForInStep.yield ())) := by
    apply congrArg (forIn state.nodes ())
    funext x acc
    rcases x with ⟨i, a⟩
    simp only [bind_assoc]
  rw [houter, forIn_ok_iff]
  simp only [Prod.forall, exceptUnit_bind_ok_iff, checkNode_iff, forIn_ok_iff, checkPair_iff]

/-- On a cut with unique node IDs, the concrete committed-prefix checks can use a single
witness log instead of pairwise comparisons. -/
theorem check_emptyNetwork_iff (bootstrap : Finset NodeID)
    (nodes : List (NodeID × NodeState))
    (unique : ∀ i a b, (i, a) ∈ nodes → (i, b) ∈ nodes → a = b)
    : Consensus.MidTrace.InitInvariant.check bootstrap { nodes, network := [] } = .ok ()
      ↔ (∀ i a, (i, a) ∈ nodes → NodeChecks bootstrap i a)
        ∧ (∀ i a j b,
            (i, a) ∈ nodes
            → (j, b) ∈ nodes
            → i < j
            → ¬(a.role = .primary ∧ b.role = .primary ∧ a.currentTerm = b.currentTerm))
        ∧ (∃ canon : List Entry,
            ∀ i a,
              (i, a) ∈ nodes → a.log.take a.commitIndex = canon.take a.commitIndex) := by
  rw [check_iff]
  simp only [List.not_mem_nil, false_implies, implies_true, and_true]
  constructor
  · intro h
    refine ⟨fun i a ha => (h i a ha).1, fun i a j b ha hb lt => ((h i a ha).2 j b hb lt).1, ?_⟩
    have hh := (commonCommittedPrefix_iff (nodes.map Prod.snd)).mpr (by
      intro a ha b hb
      obtain ⟨⟨i, a'⟩, hna, ea⟩ := List.mem_map.mp ha
      obtain ⟨⟨j, b'⟩, hnb, eb⟩ := List.mem_map.mp hb
      change a' = a at ea
      change b' = b at eb
      subst a
      subst b
      rcases Nat.lt_trichotomy i j with hij | hij | hij
      · exact ((h i a' hna).2 j b' hnb hij).2
      · subst j
        have he := unique i a' b' hna hnb
        rw [he]
      · rw [Nat.min_comm]
        exact ((h j b' hnb).2 i a' hna hij).2.symm)
    obtain ⟨canon, hp⟩ := hh
    exact ⟨canon, fun i a ha => hp a (List.mem_map.mpr ⟨(i, a), ha, rfl⟩)⟩
  · rintro ⟨localOk, elections, canon, common⟩ i a ha
    refine ⟨localOk i a ha, fun j b hb hij => ⟨elections i a j b ha hb hij, ?_⟩⟩
    have hcanon : ∀ s ∈ nodes.map Prod.snd, s.log.take s.commitIndex = canon.take s.commitIndex := by
      intro s hs
      obtain ⟨⟨k, s'⟩, hk, rfl⟩ := List.mem_map.mp hs
      exact common k s' hk
    exact (commonCommittedPrefix_iff _).mp ⟨canon, hcanon⟩ a
      (List.mem_map.mpr ⟨(i, a), ha, rfl⟩) b (List.mem_map.mpr ⟨(j, b), hb, rfl⟩)

private theorem models_pushRequire (ir : Ir) (assign : Nat → IrVal) (t : Tm)
    (desc : String) (falsified : Option (Nat × String))
    : IrModels { ir with cmds := ir.cmds.push (.require t desc), falsified } assign
      ↔ IrModels ir assign ∧ evalClosed ir assign t = .bool true := by
  have hev (u : Tm) :
      evalClosed { ir with cmds := ir.cmds.push (.require t desc), falsified } assign u =
        evalClosed ir assign u := by
    have hext : IrExtends ir { ir with cmds := ir.cmds.push (.require t desc), falsified } :=
      ⟨Nat.le_refl _, fun _ _ => rfl⟩
    by_cases h : TmBelow ir.nodes.size u
    · exact evalTm_extends hext assign _ u h
    cases u with
    | bool _ | int _ => exact False.elim (h trivial)
    | ref i =>
        have hn : ir.nodes[i]? = none := Array.getElem?_eq_none (Nat.le_of_not_gt h)
        simp only [evalClosed, evalTm.eq_def, hn]
  simp only [IrModels, Array.toList_push, List.forall_mem_append, List.mem_singleton, forall_eq,
    hev]
  exact and_assoc.symm

private theorem require_false_run (ir : Ir) (desc : String)
    : ((require (.bool false) desc).run ir).2
      = if ir.falsified.isSome then
          ir
        else
          {
            ir with
              falsified := some (ir.instruction, desc)
              cmds := ir.cmds.push (.require (.bool false) desc)
          } := by
  unfold require falsify
  split <;> (try contradiction)
  split <;> (try contradiction)
  rfl

/-- `require` is semantically exact when the pre-existing falsification marker is consistent. -/
theorem require_iff (ir : Ir) (assign : Nat → IrVal) (t : Tm) (desc : String)
    (hflag : FalsifiedConsistent ir)
    : IrModels ((require t desc).run ir).2 assign
      ↔ IrModels ir assign ∧ evalClosed ir assign t = .bool true := by
  have trueLit : evalClosed ir assign (.bool true) = .bool true := by cbv
  have falseLit : evalClosed ir assign (.bool false) = .bool false := by cbv
  have hpush (u : Tm) :
      IrModels
        ((modify (fun s : Ir => { s with cmds := s.cmds.push (.require u desc) }) : GM Unit).run
          ir).2 assign ↔ IrModels ir assign ∧ evalClosed ir assign u = .bool true :=
    models_pushRequire ir assign u desc ir.falsified
  cases t with
  | int k =>
      exact hpush (.int k)
  | ref id =>
      exact hpush (.ref id)
  | bool b =>
      cases b
      · rw [require_false_run]
        by_cases hs : ir.falsified.isSome = true
        · obtain ⟨prior, hprior⟩ := hflag hs
          have hbad : ¬ IrModels ir assign := by
            intro hm
            have hfalse : evalClosed ir assign (.bool false) = .bool true := hm.2 _ hprior
            rw [falseLit] at hfalse
            nomatch hfalse
          simp [hs, falseLit, hbad]
        · simp only [hs]
          apply models_pushRequire
      · change IrModels ir assign ↔ _
        simp [trueLit]

theorem require_preserves (ir : Ir) (t : Tm) (desc : String)
    (wf : CutIrWF ir) (ht : TmBelow ir.nodes.size t)
    : CutIrWF ((require t desc).run ir).2 ∧ IrExtends ir ((require t desc).run ir).2 := by
  have push (u : Tm) (hu : TmBelow ir.nodes.size u) (flag : Option (Nat × String))
      (hf : FalsifiedConsistent { ir with
        cmds := ir.cmds.push (.require u desc)
        falsified := flag }) :
      CutIrWF { ir with
        cmds := ir.cmds.push (.require u desc)
        falsified := flag } ∧
      IrExtends ir { ir with
        cmds := ir.cmds.push (.require u desc)
        falsified := flag } := by
    refine ⟨⟨wf.dag, hf, ?_⟩, Nat.le_refl _, fun _ _ => rfl⟩
    intro r d hr
    rw [Array.toList_push, List.mem_append, List.mem_singleton] at hr
    rcases hr with hr | hr
    · exact wf.commands r d hr
    · cases hr
      exact hu
  have plain (u : Tm) (hu : TmBelow ir.nodes.size u) :
      CutIrWF { ir with cmds := ir.cmds.push (.require u desc) } ∧
        IrExtends ir { ir with cmds := ir.cmds.push (.require u desc) } := by
    apply push u hu ir.falsified
    intro h
    obtain ⟨old, ho⟩ := wf.falsified h
    exact ⟨old, by simp [ho]⟩
  have unchanged : CutIrWF ir ∧ IrExtends ir ir :=
    ⟨wf, Nat.le_refl _, fun _ _ => rfl⟩
  cases t with
  | int k => exact plain (.int k) ht
  | ref i => exact plain (.ref i) ht
  | bool b =>
      cases b
      · rw [require_false_run]
        split
        · exact unchanged
        · apply push (.bool false) trivial
          exact fun _ => ⟨desc, by simp⟩
      · exact unchanged

/-! Expression construction extends the DAG without imposing new requirements. -/

private def isUnknown : Op → Bool
  | .var .. | .arrVar .. => true
  | _ => false

private theorem ext_refl (ir : Ir) : IrExtends ir ir :=
  ⟨Nat.le_refl _, fun _ _ => rfl⟩

private theorem ext_trans {a b c : Ir} (ab : IrExtends a b) (bc : IrExtends b c)
    : IrExtends a c :=
  ⟨
    Nat.le_trans ab.1 bc.1,
    fun i hi => (bc.2 i (Nat.lt_of_lt_of_le hi ab.1)).trans (ab.2 i hi)
  ⟩

private theorem ext_node {a b : Ir} (ext : IrExtends a b) {i : Nat} (h : i < a.nodes.size)
    : b.nodes[i]'(Nat.lt_of_lt_of_le h ext.1) = a.nodes[i] :=
  Option.some.inj
    (by
      simpa only [Array.getElem?_eq_getElem h,
        Array.getElem?_eq_getElem (Nat.lt_of_lt_of_le h ext.1)]
        using ext.2 i h)

private structure ReadOnly (ir out : Ir) : Prop where
  commands : out.cmds = ir.cmds
  falsified : out.falsified = ir.falsified
  unknowns : ∀ i (hi : i < out.nodes.size), isUnknown out.nodes[i].op → i < ir.nodes.size

private theorem ReadOnly.same {ir out : Ir} (hc : out.cmds = ir.cmds)
    (hf : out.falsified = ir.falsified) (hn : out.nodes.size = ir.nodes.size)
    : ReadOnly ir out :=
  ⟨hc, hf, fun _ hi _ => hn ▸ hi⟩

private theorem ReadOnly.trans {a b c : Ir} (ab : ReadOnly a b) (bc : ReadOnly b c)
    (ext : IrExtends b c)
    : ReadOnly a c := by
  refine ⟨bc.commands.trans ab.commands, bc.falsified.trans ab.falsified, ?_⟩
  intro i hi hu
  have hb := bc.unknowns i hi hu
  exact ab.unknowns i hb (by rw [← ext_node ext hb]; exact hu)

private theorem ReadOnly.models {ir out : Ir} {assign : Nat → IrVal}
    (h : ReadOnly ir out) (ext : IrExtends ir out) (hc : CommandsClosed ir)
    : IrModels out assign ↔ IrModels ir assign := by
  constructor
  · intro hm
    exact IrModels.restrict ext hc (fun _ hm => h.commands ▸ hm) (fun _ _ => rfl) hm
  · intro hm
    constructor
    · intro i hi
      by_cases hu : isUnknown out.nodes[i].op = true
      · have hb := h.unknowns i hi hu
        have hn := ext_node ext hb
        simpa only [hn] using hm.1 i hb
      · cases hop : out.nodes[i].op <;> simp_all [isUnknown]
    · intro cmd hcmd
      rw [h.commands] at hcmd
      cases cmd with
      | instr _ => trivial
      | require t desc =>
          exact (evalTm_extends ext assign _ t (hc t desc hcmd)).trans (hm.2 _ hcmd)

private theorem ReadOnly.cutWF {ir out : Ir}
    (h : ReadOnly ir out) (ext : IrExtends ir out) (wf : CutIrWF ir) (wo : IrWF out)
    : CutIrWF out := by
  refine ⟨wo, ?_, ?_⟩
  · intro hf
    rw [h.falsified] at hf
    rw [h.commands]
    exact wf.falsified hf
  · intro t desc ht
    rw [h.commands] at ht
    exact tmBelow_mono ext.1 (wf.commands t desc ht)

/-- Track the side effects ignored by `GenLib.Builds`. -/
private def Framed {α : Type} (m : GM α) : Prop :=
  ∀ ir, IrExtends ir (m.run ir).2 ∧ ReadOnly ir (m.run ir).2

private theorem Framed.pure {α : Type} (a : α) : Framed (pure a : GM α) :=
  fun ir => ⟨ext_refl ir, ReadOnly.same rfl rfl rfl⟩

private theorem Framed.bind {α β : Type} {m : GM α} {f : α → GM β}
    (hm : Framed m) (hf : ∀ a, Framed (f a))
    : Framed (m >>= f) := by
  intro ir
  have h₁ := hm ir
  have h₂ := hf (m.run ir).1 (m.run ir).2
  exact ⟨ext_trans h₁.1 h₂.1, h₁.2.trans h₂.2 h₂.1⟩

private theorem Framed.get : Framed (get : GM Ir) :=
  fun ir => ⟨ext_refl ir, ReadOnly.same rfl rfl rfl⟩

private theorem Framed.forList {α β : Type} (xs : List α) (init : β)
    (step : α → β → GM (ForInStep β)) (h : ∀ x b, Framed (step x b))
    : Framed (forIn xs init step) := by
  induction xs generalizing init with
  | nil => exact Framed.pure init
  | cons x xs ih =>
      rw [List.forIn_cons]
      apply (h x init).bind
      intro s
      cases s with
      | done b => exact Framed.pure b
      | yield b => exact ih b

private theorem Framed.forArray {α β : Type} (xs : Array α) (init : β)
    (step : α → β → GM (ForInStep β)) (h : ∀ x b, Framed (step x b))
    : Framed (forIn xs init step) := by
  rw [← Array.forIn_toList]
  exact Framed.forList _ _ _ h

private theorem Framed.mapList {α β : Type} (xs : List α) (f : α → GM β)
    (h : ∀ x, Framed (f x))
    : Framed (xs.mapM f) := by
  induction xs with
  | nil => exact Framed.pure []
  | cons x xs ih =>
      rw [List.mapM_cons]
      exact (h x).bind fun _ => ih.bind fun _ => Framed.pure _

private theorem Framed.mapArray {α β : Type} (xs : Array α) (f : α → GM β)
    (h : ∀ x, Framed (f x))
    : Framed (xs.mapM f) := by
  rw [← Array.toArray_toList (xs := xs), List.mapM_toArray]
  exact (Framed.mapList _ _ h).bind fun _ => Framed.pure _

private theorem Framed.mk (op : Op) (args : Array Tm) (srt : Srt) (bound : Array Nat)
    (h : isUnknown op = false)
    : Framed (mk op args srt bound) := by
  have deps (t : Tm) : Framed (bvsOf t) := by
    cases t with
    | int _ | bool _ => exact Framed.pure _
    | ref i => exact Framed.get.bind fun ir => Framed.pure ir.nodes[i]!.bvs
  unfold Gen.mk
  apply Framed.get.bind
  intro before
  split
  · apply Framed.pure
  · apply (Framed.forArray _ _ _ (fun t _ => (deps t).bind fun _ => Framed.pure _)).bind
    intro bvs ir
    let nd : Node := {
      op := op
      args := args
      srt := srt
      bvs := if op == .bvar then #[ir.nodes.size] else bvs.filter (fun b => !bound.contains b)
      instr := ir.instruction
    }
    let out := { ir with
      nodes := ir.nodes.push nd
      cons := ir.cons.insert (op, args) ir.nodes.size }
    change IrExtends ir out ∧ ReadOnly ir out
    refine ⟨⟨by simp [out], ?_⟩, rfl, rfl, ?_⟩
    · intro i hi
      simp [out, Array.getElem?_push, Nat.ne_of_lt hi]
    · intro i hi hu
      by_cases hl : i < ir.nodes.size
      · exact hl
      have he : i = ir.nodes.size := by
        change i < (ir.nodes.push nd).size at hi
        rw [Array.size_push] at hi
        omega
      subst i
      change isUnknown ((ir.nodes.push nd)[ir.nodes.size]).op = true at hu
      rw [Array.getElem_push_eq] at hu
      change isUnknown op = true at hu
      simp [h] at hu

private theorem Framed.srtOf (t : Tm) : Framed (Gen.srtOf t) := by
  intro ir
  cases t <;> exact ⟨ext_refl ir, ReadOnly.same rfl rfl rfl⟩

private theorem Framed.addK (t : Tm) (k : Int) : Framed (Gen.addK t k) := by
  unfold Gen.addK
  split
  · exact Framed.pure _
  · cases t
    · exact Framed.pure _
    all_goals exact Framed.mk _ _ _ _ rfl

private theorem Framed.addT (a b : Tm) : Framed (Gen.addT a b) := by
  unfold Gen.addT
  cases a <;> cases b <;> first | apply Framed.addK | exact Framed.mk _ _ _ _ rfl

private theorem Framed.le (a b : Tm) : Framed (Gen.le a b) := by
  unfold Gen.le
  split
  · exact Framed.pure _
  · cases a <;> cases b <;> first | apply Framed.pure | exact Framed.mk _ _ _ _ rfl

private theorem Framed.notT (a : Tm) : Framed (Gen.notT a) := by
  unfold Gen.notT
  cases a
  · exact Framed.pure _
  · exact Framed.pure _
  · apply Framed.get.bind
    intro ir
    dsimp only
    split
    · exact Framed.pure _
    · exact Framed.mk _ _ _ _ rfl

private theorem Framed.lt (a b : Tm) : Framed (Gen.lt a b) :=
  (Framed.le b a).bind Framed.notT

private theorem Framed.eqT (a b : Tm) : Framed (Gen.eqT a b) := by
  unfold Gen.eqT
  split
  · exact Framed.pure _
  · cases a <;> cases b <;> dsimp only
    all_goals
      repeat first
        | exact Framed.pure _
        | exact Framed.notT _
        | exact Framed.mk .eq _ _ _ rfl
        | split

private theorem Framed.andL (xs : List Tm) : Framed (Gen.andL xs) := by
  unfold Gen.andL
  apply Framed.bind (Framed.forList xs _ _ ?_)
  · rintro ⟨o, ps⟩
    cases o with
    | some _ => exact Framed.pure _
    | none =>
        dsimp only
        split <;> first | apply Framed.pure | exact Framed.mk _ _ _ _ rfl
  · intro t acc
    cases t with
    | bool b => cases b <;> exact Framed.pure _
    | int _ | ref _ => dsimp only; split <;> exact Framed.pure _

private theorem Framed.orL (xs : List Tm) : Framed (Gen.orL xs) := by
  unfold Gen.orL
  apply Framed.bind (Framed.forList xs _ _ ?_)
  · rintro ⟨o, ps⟩
    cases o with
    | some _ => exact Framed.pure _
    | none =>
        dsimp only
        split <;> first | apply Framed.pure | exact Framed.mk _ _ _ _ rfl
  · intro t acc
    cases t with
    | bool b => cases b <;> exact Framed.pure _
    | int _ | ref _ => dsimp only; split <;> exact Framed.pure _

private theorem Framed.impliesT (a b : Tm) : Framed (Gen.impliesT a b) :=
  (Framed.notT a).bind fun c => Framed.orL [c, b]

private theorem Framed.select (a i : Tm) : Framed (Gen.select a i) :=
  (Framed.srtOf a).bind fun _ => Framed.mk _ _ _ _ rfl

private theorem Framed.getF (l : SList) (i : Tm) (f : Nat) : Framed (l.getF i f) :=
  (Framed.addT l.off i).bind fun k => Framed.select l.arrs[f]! k

private theorem Framed.forList' {α β : Type} (xs : List α) (init : β)
    (step : (x : α) → x ∈ xs → β → GM (ForInStep β))
    (h : ∀ x mem b, Framed (step x mem b))
    : Framed (forIn' xs init step) := by
  induction xs generalizing init with
  | nil => exact Framed.pure init
  | cons x xs ih =>
      rw [List.forIn'_cons]
      apply (h x _ init).bind
      intro s
      cases s with
      | done b => exact Framed.pure b
      | yield b => exact ih b _ (fun a mem z => h a _ z)

private theorem Framed.forRange {β : Type} (r : Std.Legacy.Range) (init : β)
    (step : (x : Nat) → x ∈ r → β → GM (ForInStep β))
    (h : ∀ x mem b, Framed (step x mem b))
    : Framed (forIn' r init step) := by
  rw [Std.Legacy.Range.forIn'_eq_forIn'_range']
  exact Framed.forList' _ _ _ (fun x _ b => h x _ b)

private theorem Framed.depth (d : Nat)
    : Framed (modify fun ir : Ir => { ir with depth := d }) :=
  fun ir => ⟨ext_refl ir, ReadOnly.same rfl rfl rfl⟩

private theorem Framed.binders {α : Type} (srts : Array Srt) (body : Array Tm → GM α)
    (h : ∀ k, Framed (body k))
    : Framed (Gen.binders srts body) := by
  unfold Gen.binders
  apply Framed.get.bind
  intro ir
  apply Framed.bind (Framed.forRange _ _ _ ?_)
  · intro vs
    exact (Framed.depth _).bind fun _ =>
      (h vs).bind fun _ => (Framed.depth _).bind fun _ => Framed.pure _
  · intro i hi vs
    exact (Framed.mk _ _ _ _ rfl).bind fun _ => Framed.pure _

private theorem Framed.foldAll (lo hi : Tm) (cond : Tm → GM Tm) (h : ∀ k, Framed (cond k))
    : Framed (Gen.foldAll lo hi cond) := by
  unfold Gen.foldAll Gen.foldWith
  apply (Framed.binders _ _ (fun vs => (h vs[0]!).bind fun _ => Framed.pure _)).bind
  intro x
  rcases x with ⟨k, c, v⟩
  exact (Framed.pure _).bind fun _ => Framed.mk _ _ _ _ rfl

private theorem Framed.allRows (l : SList) (cond : Array Tm → GM Tm)
    (h : ∀ r, Framed (cond r))
    : Framed (l.all cond) := by
  unfold SList.all
  apply (Framed.addT _ _).bind
  intro k
  apply (Framed.addK k (-1)).bind
  intro hi
  apply Framed.foldAll
  intro j
  exact (Framed.mapArray _ _ (fun a => Framed.select a j)).bind h

private theorem Framed.requireAbsent (t : Tm) (desc : String)
    : Framed
        (do
          require (← Gen.impliesT (.bool false) t) desc) := by
  intro ir
  exact ⟨ext_refl ir, ReadOnly.same rfl rfl rfl⟩

private theorem Framed.messageAbsent (src dst : Nat) (atCut : Nat → SNode) (m : SMsg)
    : Framed
        (Consensus.MidTrace.InitInvariant.constrainMessage src dst atCut (.bool false)
          m) := by
  let term := m[M_TERM]!
  let tag := m[M_TAG]!
  let prevTerm := m[M_PREV_TERM]!
  have eqK (t : Tm) (k : Int) : Framed (Gen.eqK t k) := Framed.eqT t (.int k)
  have rows (firstTerm : Tm) :
      Framed ((msgEntries m).all fun e => do
        let low ← Gen.le prevTerm e[E_TERM]!
        let high ← Gen.le e[E_TERM]! term
        let first ← Gen.eqT e[E_TERM]! firstTerm
        Gen.andL [low, high, first]) :=
    Framed.allRows _ _ fun _ =>
      (Framed.le _ _).bind fun low => (Framed.le _ _).bind fun high =>
        (Framed.eqT _ _).bind fun first => Framed.andL [low, high, first]
  unfold Consensus.MidTrace.InitInvariant.constrainMessage
  dsimp only
  refine (Framed.le term (atCut src).ct).bind fun senderTerm => ?_
  refine (Framed.andL [.bool (src != dst), senderTerm]).bind fun common => ?_
  refine (Framed.requireAbsent common _).bind fun _ => ?_
  refine (Framed.getF (msgEntries m) (.int 0) E_TERM).bind fun firstTerm => ?_
  refine (eqK tag TAG_AE).bind fun isAE => ?_
  refine (Framed.le (.int 2) term).bind fun aeTerm => ?_
  refine (Framed.le prevTerm term).bind fun prevBound => ?_
  refine (eqK m[M_PREV]! 0).bind fun atZero => ?_
  refine (eqK prevTerm 0).bind fun zeroTerm => ?_
  refine (Framed.impliesT atZero zeroTerm).bind fun prevZero => ?_
  refine (rows firstTerm).bind fun entriesOk => ?_
  refine (Framed.andL [aeTerm, prevBound, prevZero, entriesOk]).bind fun aeOk => ?_
  refine (Framed.impliesT isAE aeOk).bind fun ae => ?_
  refine (Framed.requireAbsent ae _).bind fun _ => ?_
  refine (eqK tag TAG_AER).bind fun isAER => ?_
  refine (Framed.andL [isAER, m[M_SUCCESS]!]).bind fun success => ?_
  refine (Framed.le (.int 2) term).bind fun aerTerm => ?_
  refine (Framed.impliesT success aerTerm).bind fun aer => ?_
  refine (Framed.requireAbsent aer _).bind fun _ => ?_
  refine (eqK tag TAG_RV).bind fun isRV => ?_
  refine (Framed.le (.int 3) term).bind fun rvTerm => ?_
  refine (Framed.lt m[M_LC_TERM]! term).bind fun rvCommittable => ?_
  refine (Framed.andL [rvTerm, rvCommittable]).bind fun rvOk => ?_
  refine (Framed.impliesT isRV rvOk).bind fun rv => ?_
  refine (Framed.requireAbsent rv _).bind fun _ => ?_
  refine (eqK tag TAG_RPV).bind fun isRPV => ?_
  refine (Framed.le (.int 2) term).bind fun rpvTerm => ?_
  refine (Framed.le m[M_LC_TERM]! term).bind fun rpvCommittable => ?_
  refine (Framed.andL [rpvTerm, rpvCommittable]).bind fun rpvOk => ?_
  refine (Framed.impliesT isRPV rpvOk).bind fun rpv => ?_
  refine (Framed.requireAbsent rpv _).bind fun _ => ?_
  refine (eqK tag TAG_RVR).bind fun isRVR => ?_
  refine (Framed.andL [isRVR, m[M_GRANTED]!]).bind fun granted => ?_
  refine (Framed.le (.int 3) term).bind fun rvrTerm => ?_
  refine (Framed.le term (atCut dst).ct).bind fun rvTarget => ?_
  refine (Framed.andL [rvrTerm, rvTarget]).bind fun rvrOk => ?_
  refine (Framed.impliesT granted rvrOk).bind fun rvr => ?_
  refine (Framed.requireAbsent rvr _).bind fun _ => ?_
  refine (eqK tag TAG_PROPOSE).bind fun isPropose => ?_
  refine (Framed.le (.int 2) term).bind fun proposeTerm => ?_
  refine (Framed.impliesT isPropose proposeTerm).bind fun propose => ?_
  exact Framed.requireAbsent propose _

/-- Inactive literal slots emit no requirements and introduce no unknowns. -/
theorem constrainMessage_absent_iff (ir : Ir) (assign : Nat → IrVal) (src dst : Nat)
    (atCut : Nat → SNode) (m : SMsg) (hc : CommandsClosed ir)
    : let out :=
        ((Consensus.MidTrace.InitInvariant.constrainMessage src dst atCut (.bool false)
            m).run
          ir).2
      IrExtends ir out ∧ (IrModels out assign ↔ IrModels ir assign) := by
  obtain ⟨ext, frame⟩ := Framed.messageAbsent src dst atCut m ir
  exact ⟨ext, frame.models ext hc⟩

open GenLib

private abbrev env0 : Nat → IrVal := fun _ => .int 0

private def nodeDesc (self : Nat) (clause : String) : String := s!"node {self}: {clause}"

private def Wire (assign : Nat → IrVal) (value : (Nat → IrVal) → IrVal) (ir : Ir) (t : Tm)
    : Prop :=
  TmClosed ir t ∧ ∀ env, evalTm ir assign env t = value env

private theorem Wire.atEnv {assign : Nat → IrVal} {v : (Nat → IrVal) → IrVal}
    {ir : Ir} {t : Tm} (h : Wire assign v ir t) (env : Nat → IrVal)
    : Denotes assign env (v env) ir t :=
  ⟨h.1, h.2 env⟩

private theorem Wire.extends {assign : Nat → IrVal} {v : (Nat → IrVal) → IrVal}
    {ir out : Ir} {t : Tm} (h : Wire assign v ir t) (ext : IrExtends ir out)
    : Wire assign v out t :=
  ⟨h.1.mono ext.1, fun env => ((h.atEnv env).extends ext).2⟩

private theorem BinderClosed.wire {ir : Ir} {assign : Nat → IrVal} {t : Tm} {v : IrVal}
    (h : BinderClosed ir assign t) (hv : evalClosed ir assign t = v)
    : Wire assign (fun _ => v) ir t :=
  ⟨h.1, fun env => (h.2 env).trans hv⟩

private theorem wireBuilds {ir : Ir} {assign : Nat → IrVal} {m : GM Tm}
    {v : (Nat → IrVal) → IrVal}
    (h : ∀ env, Builds ir m (Denotes assign env (v env)))
    : Builds ir m (Wire assign v) :=
  ⟨(h env0).1, (h env0).2.1, (h env0).2.2.1, fun env => (h env).2.2.2⟩

private theorem wireInt (ir : Ir) (assign : Nat → IrVal) (k : Int)
    : Wire assign (fun _ => .int k) ir (.int k) :=
  ⟨trivial, fun env => (Denotes.int ir assign env k).2⟩

private theorem wireBool (ir : Ir) (assign : Nat → IrVal) (b : Bool)
    : Wire assign (fun _ => .bool b) ir (.bool b) :=
  ⟨trivial, fun env => (Denotes.bool ir assign env b).2⟩

private theorem buildAddK {ir : Ir} {assign : Nat → IrVal} {t : Tm}
    {v : (Nat → IrVal) → Int} (wf : IrWF ir)
    (ht : Wire assign (fun env => .int (v env)) ir t) (k : Int)
    : Builds ir (addK t k) (Wire assign fun env => .int (v env + k)) :=
  wireBuilds fun env => addK_spec wf assign env (ht.atEnv env) k

private theorem buildAdd {ir : Ir} {assign : Nat → IrVal} {a b : Tm}
    {x y : (Nat → IrVal) → Int}
    (wf : IrWF ir) (ha : Wire assign (fun e => .int (x e)) ir a)
    (hb : Wire assign (fun e => .int (y e)) ir b)
    : Builds ir (addT a b) (Wire assign fun e => .int (x e + y e)) :=
  wireBuilds fun env => addT_spec wf assign env (ha.atEnv env) (hb.atEnv env)

private theorem buildSelect {ir : Ir} {assign : Nat → IrVal} {a k : Tm}
    {v : (Nat → IrVal) → IrVal} {x : (Nat → IrVal) → Int}
    (wf : IrWF ir) (ha : Wire assign v ir a)
    (hk : Wire assign (fun e => .int (x e)) ir k)
    : Builds ir (select a k) (Wire assign fun e => (v e).apply (x e)) := by
  apply wireBuilds
  intro env
  simpa only [ha.2 env, hk.2 env, IrVal.asInt] using select_denotes wf ha.1 hk.1 assign env

private theorem buildLe {ir : Ir} {assign : Nat → IrVal} {a b : Tm}
    {x y : (Nat → IrVal) → Int}
    (wf : IrWF ir) (ha : Wire assign (fun e => .int (x e)) ir a)
    (hb : Wire assign (fun e => .int (y e)) ir b)
    : Builds ir (le a b) (Wire assign fun e => .bool (decide (x e ≤ y e))) := by
  apply wireBuilds
  intro env
  simpa only [ha.2 env, hb.2 env, IrVal.asInt] using le_spec wf ha.1 hb.1 assign env

private theorem buildEq {ir : Ir} {assign : Nat → IrVal} {a b : Tm}
    {x y : (Nat → IrVal) → Int}
    (wf : IrWF ir) (ha : Wire assign (fun e => .int (x e)) ir a)
    (hb : Wire assign (fun e => .int (y e)) ir b)
    : Builds ir (eqT a b) (Wire assign fun e => .bool (x e == y e)) :=
  wireBuilds fun env => eqT_int_spec wf assign env (ha.atEnv env) (hb.atEnv env)

private theorem buildAnd {ir : Ir} {assign : Nat → IrVal} {a b : Tm}
    {x y : (Nat → IrVal) → Bool}
    (wf : IrWF ir) (ha : Wire assign (fun e => .bool (x e)) ir a)
    (hb : Wire assign (fun e => .bool (y e)) ir b)
    : Builds ir (andL [a, b]) (Wire assign fun e => .bool (x e && y e)) :=
  wireBuilds fun env => and2_spec wf assign env (ha.atEnv env) (hb.atEnv env)

private theorem buildOr {ir : Ir} {assign : Nat → IrVal} {a b : Tm}
    {x y : (Nat → IrVal) → Bool}
    (wf : IrWF ir) (ha : Wire assign (fun e => .bool (x e)) ir a)
    (hb : Wire assign (fun e => .bool (y e)) ir b)
    : Builds ir (orL [a, b]) (Wire assign fun e => .bool (x e || y e)) :=
  wireBuilds fun env => or2_spec wf assign env (ha.atEnv env) (hb.atEnv env)

private theorem buildEqK {ir : Ir} {assign : Nat → IrVal} {a : Tm}
    {x : (Nat → IrVal) → Int}
    (wf : IrWF ir) (ha : Wire assign (fun e => .int (x e)) ir a) (k : Int)
    : Builds ir (eqK a k) (Wire assign fun e => .bool (x e == k)) :=
  buildEq wf ha (wireInt ir assign k)

private def HasOp (op : Op) (ir : Ir) (t : Tm) : Prop :=
  ∀ i (hi : i < ir.nodes.size), t = .ref i → ir.nodes[i].op = op

private theorem HasOp.notInput {op : Op} {ir : Ir} {t : Tm}
    (h : HasOp op ir t) (hne : op ≠ .not) (assign benv : Nat → IrVal)
    : NotInput ir assign benv t := by
  cases t with
  | bool _ | int _ => trivial
  | ref i => intro hi e; exact (hne ((h i hi rfl).symm.trans e)).elim

private theorem HasOp.extends {op : Op} {ir out : Ir} {t : Tm}
    (h : HasOp op ir t) (ht : TmClosed ir t) (ext : IrExtends ir out)
    : HasOp op out t := by
  rintro i hi rfl
  exact (congrArg Node.op (ext.node ht)).trans (h i ht rfl)

private theorem mk_hasOp {ir : Ir} (wf : IrWF ir) (op : Op) (args : Array Tm) (srt : Srt)
    (closed : ∀ t ∈ args.toList, TmClosed ir t)
    : Builds ir (mk op args srt) (HasOp op) :=
  (mk_builds wf op args srt #[] closed).mono
    (by rintro _ _ _ _ ⟨i, _, rfl, hop, _, _⟩; rintro _ _ ⟨⟩; exact hop)

private theorem le_hasOp {ir : Ir} (wf : IrWF ir) {a b : Tm}
    (ha : TmClosed ir a) (hb : TmClosed ir b)
    : Builds ir (le a b) (HasOp .le) := by
  unfold le
  split
  · exact Builds.pure wf (by intro i hi h; cases h)
  · have hm := mk_hasOp wf .le #[a, b] .bool (by simp [ha, hb])
    cases a <;> cases b <;> first | exact hm | apply Builds.pure wf; intro i hi h; cases h

private theorem eq_hasOp {ir : Ir} {assign benv : Nat → IrVal} {x y : Int} {a b : Tm}
    (wf : IrWF ir) (ha : Denotes assign benv (.int x) ir a)
    (hb : Denotes assign benv (.int y) ir b)
    : Builds ir (eqT a b) (HasOp .eq) := by
  have hm := mk_hasOp wf .eq #[a, b] .bool (by simp [ha.1, hb.1])
  have hr := mk_hasOp wf .eq #[b, a] .bool (by simp [ha.1, hb.1])
  have casesAB : Builds ir
      ((if Smt.Tm.lt b a then (b, a) else (a, b)) |> fun (a, b) => mk .eq #[a, b] .bool)
      (HasOp .eq) := by split <;> assumption
  unfold eqT
  split
  · exact Builds.pure wf (by intro i hi h; cases h)
  · cases a with
    | bool _ => have h := ha.2; simp [evalTm] at h
    | int _ =>
        cases b with
        | bool _ => have h := hb.2; simp [evalTm] at h
        | int _ => exact Builds.pure wf (by intro i hi h; cases h)
        | ref _ => exact casesAB
    | ref _ =>
        cases b with
        | bool _ => have h := hb.2; simp [evalTm] at h
        | int _ | ref _ => exact casesAB

private theorem buildLt {ir : Ir} {assign : Nat → IrVal} {a b : Tm}
    {x y : (Nat → IrVal) → Int}
    (wf : IrWF ir) (ha : Wire assign (fun e => .int (x e)) ir a)
    (hb : Wire assign (fun e => .int (y e)) ir b)
    : Builds ir (lt a b) (Wire assign fun e => .bool (decide (x e < y e))) := by
  apply wireBuilds
  intro env
  have good := (le_hasOp wf hb.1 ha.1).2.2.notInput (show Op.le ≠ .not from nofun) assign env
  simpa only [ha.2 env, hb.2 env, IrVal.asInt] using lt_spec wf ha.1 hb.1 assign env good

private theorem buildGetF {ir : Ir} {assign : Nat → IrVal} {l : SList} {i : Tm}
    {off f : (Nat → IrVal) → Int} {v : (Nat → IrVal) → IrVal}
    (wf : IrWF ir) (ho : Wire assign (fun env => .int (off env)) ir l.off)
    (hi : Wire assign (fun env => .int (f env)) ir i)
    (k : Nat) (ha : Wire assign v ir l.arrs[k]!)
    : Builds ir (l.getF i k)
        (Wire assign fun env => (v env).apply (off env + f env)) := by
  exact (buildAdd wf ho hi).bind fun mid _ wm ext hk => buildSelect wm (ha.extends ext) hk

private theorem buildImplies {ir : Ir} {assign : Nat → IrVal} {a b : Tm}
    {x y : (Nat → IrVal) → Bool}
    (wf : IrWF ir) (ha : Wire assign (fun e => .bool (x e)) ir a)
    (hb : Wire assign (fun e => .bool (y e)) ir b)
    (good : ∀ env, NotInput ir assign env a)
    : Builds ir (impliesT a b) (Wire assign fun e => .bool (!x e || y e)) :=
  wireBuilds
    fun env => impliesT_spec wf assign env (ha.atEnv env) (hb.atEnv env) (good env)

private theorem buildNot {ir : Ir} {assign : Nat → IrVal} {a : Tm}
    {x : (Nat → IrVal) → Bool}
    (wf : IrWF ir) (ha : Wire assign (fun e => .bool (x e)) ir a)
    (good : ∀ env, NotInput ir assign env a)
    : Builds ir (notT a) (Wire assign fun e => .bool (!x e)) :=
  wireBuilds fun env => notT_spec wf assign env (ha.atEnv env) (good env)

private theorem newNotInput {ir : Ir} {assign env : Nat → IrVal} {a : Tm} {x : Bool}
    {op : Op} (wf : IrWF ir) (ha : Denotes assign env (.bool x) ir a)
    (hop : HasOp op ir a) (hn : op ≠ .not)
    : Builds ir (notT a) (fun out t => NotInput out assign env t) := by
  cases a with
  | int _ => have h := ha.2; simp [evalTm] at h
  | bool b => exact Builds.pure wf trivial
  | ref i =>
      have hi : i < ir.nodes.size := ha.1
      have hne : ir.nodes[i].op ≠ .not := by rwa [hop i hi rfl]
      have run : (notT (.ref i)).run ir = (mk .not #[.ref i] .bool).run ir := by
        simp [notT, getElem!_pos, hi, hne]
      rw [Builds.congr run]
      apply (mk_builds wf .not #[.ref i] .bool #[] (by simp [ha.1])).mono
      rintro out t _ ext ⟨id, hId, rfl, _, hargs, _⟩
      intro hj _
      have hz : 0 < out.nodes[id].args.size := by simp [hargs]
      refine ⟨hz, x, ?_⟩
      have he : out.nodes[id].args[0] = .ref i := by
        have h := congrArg (fun args : Array Tm => args[0]!) hargs
        simpa only [getElem!_pos out.nodes[id].args 0 hz,
          getElem!_pos (#[.ref i] : Array Tm) 0 (by simp), Array.getElem_singleton] using h
      rw [he]
      exact (ha.extends ext).2

private theorem lt_notInput {ir : Ir} {assign env : Nat → IrVal} {a b : Tm}
    (wf : IrWF ir) (ha : TmClosed ir a) (hb : TmClosed ir b)
    : Builds ir (lt a b) (fun out t => NotInput out assign env t) := by
  have h := le_spec wf hb ha assign env
  have hop := le_hasOp wf hb ha
  have hh : Builds ir (le b a) (fun out t => _ ∧ HasOp .le out t) :=
    ⟨h.1, h.2.1, h.2.2, hop.2.2⟩
  exact hh.bind (fun _ _ wm _ ⟨v, op⟩ => newNotInput wm v op (show Op.le ≠ .not from nofun))

private theorem select_hasOp {ir : Ir} (wf : IrWF ir) {a k : Tm}
    (ha : TmClosed ir a) (hk : TmClosed ir k)
    : Builds ir (select a k) (HasOp .select) := by
  unfold select
  cases a <;> exact mk_hasOp wf .select _ _ (by simp [ha, hk])

private theorem getF_hasOp {ir : Ir} (wf : IrWF ir) {l : SList} {i : Tm}
    {assign : Nat → IrVal} {offset idx : (Nat → IrVal) → Int}
    (ho : Wire assign (fun env => .int (offset env)) ir l.off)
    (hi : Wire assign (fun env => .int (idx env)) ir i)
    (k : Nat) (ha : TmClosed ir l.arrs[k]!)
    : Builds ir (l.getF i k) (HasOp .select) :=
  (buildAdd wf ho hi).bind fun _ _ wm ext ht => select_hasOp wm (ha.mono ext.1) ht.1

private theorem BinderClosed.natWire {ir : Ir} {assign : Nat → IrVal} {t : Tm}
    (hc : BinderClosed ir assign t) (hn : IntAtLeast 0 (evalClosed ir assign t))
    : Wire assign (fun _ => .int (evalClosed ir assign t).asInt.toNat) ir t := by
  obtain ⟨k, hk, hpos⟩ := hn
  apply hc.wire
  rw [hk, IrVal.asInt, Int.toNat_of_nonneg hpos]

private theorem BinderClosed.boolWire {ir : Ir} {assign : Nat → IrVal} {t : Tm}
    (hc : BinderClosed ir assign t) (hs : (evalClosed ir assign t).hasSort .bool)
    : Wire assign (fun _ => .bool (evalClosed ir assign t).asBool) ir t := by
  apply hc.wire
  cases h : evalClosed ir assign t <;> simp [h, IrVal.hasSort, IrVal.asBool] at hs ⊢

private theorem NodeScoped.logOff {ir : Ir} {assign : Nat → IrVal} {s : SNode}
    (h : NodeScoped ir assign s)
    : BinderClosed ir assign s.log.off :=
  h _ (by simp [nodeTerms, logTerms])

private theorem NodeScoped.logLen {ir : Ir} {assign : Nat → IrVal} {s : SNode}
    (h : NodeScoped ir assign s)
    : BinderClosed ir assign s.log.len :=
  h _ (by simp [nodeTerms, logTerms])

private theorem NodeScoped.logArr {ir : Ir} {assign : Nat → IrVal} {s : SNode}
    (h : NodeScoped ir assign s) {t : Tm} (ht : t ∈ s.log.arrs)
    : BinderClosed ir assign t :=
  h _ (by simp [nodeTerms, logTerms, ht])

private theorem NodeScoped.ct {ir : Ir} {assign : Nat → IrVal} {s : SNode}
    (h : NodeScoped ir assign s)
    : BinderClosed ir assign s.ct :=
  h _ (by simp [nodeTerms])

private theorem MessageScoped.get {ir : Ir} {assign : Nat → IrVal} {m : SMsg}
    (h : MessageScoped ir assign m) (i : Nat)
    : BinderClosed ir assign m[i]! := by
  by_cases hi : i < m.size
  · rw [getElem!_pos m i hi]
    exact h _ (Array.getElem_mem_toList hi)
  · rw [getElem!_neg m i hi]
    change BinderClosed ir assign (.int 0)
    exact ⟨trivial, fun env => (Denotes.int ir assign env 0).2.trans
      (Denotes.int ir assign env0 0).2.symm⟩

private theorem buildAnds {ir : Ir} {assign : Nat → IrVal} (wf : IrWF ir)
    (xs : List (Tm × ((Nat → IrVal) → Bool)))
    (h : ∀ q ∈ xs, Wire assign (fun env => .bool (q.2 env)) ir q.1)
    : Builds ir (andL (xs.map Prod.fst))
        (Wire assign fun env => .bool (xs.all fun q => q.2 env)) := by
  apply wireBuilds
  intro env
  have closed : BoolTerms ir assign env (xs.map Prod.fst) := by
    rintro t ht
    obtain ⟨q, hq, rfl⟩ := List.mem_map.mp ht
    exact ⟨(h q hq).1, q.2 env, (h q hq).2 env⟩
  have he : (xs.map Prod.fst).all (fun t => (evalTm ir assign env t).asBool) =
      xs.all (fun q => q.2 env) := by
    rw [List.all_map]
    apply Bool.eq_iff_iff.mpr
    simp only [List.all_eq_true, Function.comp_apply]
    exact ⟨fun h' q hq => by simpa only [(h q hq).2 env, IrVal.asBool] using h' q hq,
      fun h' q hq => by simpa only [(h q hq).2 env, IrVal.asBool] using h' q hq⟩
  simpa only [he] using andL_spec wf _ assign env closed

private theorem buildFold {ir : Ir} {assign : Nat → IrVal} {lo hi : Tm}
    {a b : Int} (wf : IrWF ir)
    (hlo : Wire assign (fun _ => .int a) ir lo)
    (hhi : Wire assign (fun _ => .int b) ir hi)
    (body : Tm → GM Tm) (p : Int → Bool)
    (hbody
      : ∀ env mid k,
          IrWF mid
          → IrExtends ir mid
          → TmClosed mid k
          → ∀ x : Int,
              let inner := bindValue env (bvarId k) (.int x)
              Denotes assign inner (.int x) mid k
              → Builds mid (body k) (Denotes assign inner (.bool (p x))))
    : Builds ir (foldAll lo hi body)
        (Wire assign fun _ => .bool ((foldIndices a b).all p)) := by
  apply wireBuilds
  intro env
  have hr :=
    foldAll_spec lo hi body assign env p hlo.1 hhi.1
  rw [hlo.2 env, hhi.2 env] at hr
  apply hr
  let post (out : Ir) (r : Tm × Tm × Tm) :=
    TmClosed out r.1 ∧ TmClosed out r.2.1 ∧ r.2.2 = .bool true ∧
      ∀ x : Int,
        (evalTm out assign (bindValue env (bvarId r.1) (.int x)) r.2.1).asBool = p x
  apply (binders_spec wf #[.int] _ post ?_).mono (by intro _ _ _ _ h; exact h.2)
  intro mid vs wm ext hvars hsize _
  let k := vs[0]!
  have hm : k ∈ vs := by
    have h : 0 < vs.size := by simp [hsize]
    change vs[0]! ∈ vs
    rw [getElem!_pos vs 0 h]
    exact Array.getElem_mem h
  obtain ⟨id, hId, hk, hop⟩ := hvars k hm
  have closed : TmClosed mid k := hk ▸ hId
  have evalK (x : Int) : Denotes assign (bindValue env (bvarId k) (.int x)) (.int x) mid k := by
    refine ⟨closed, ?_⟩
    rw [hk, evalTm_ref_node wm assign _ hId]
    simp [evalOp, hop, bvarId, bindValue]
  have hb (x : Int) := hbody env mid k wm ext closed x (evalK x)
  have hrs : Builds mid (body k) (fun out t =>
      TmClosed out t ∧ ∀ x : Int, evalTm out assign (bindValue env (bvarId k) (.int x)) t =
        .bool (p x)) :=
    ⟨(hb 0).1, (hb 0).2.1, (hb 0).2.2.1, fun x => (hb x).2.2.2⟩
  apply hrs.bind
  intro out t wo eo ⟨ht, hv⟩
  apply Builds.pure wo
  refine ⟨closed.mono eo.1, ht, rfl, ?_⟩
  intro x
  change (evalTm { out with depth := ir.depth } assign (bindValue env (bvarId k) (.int x)) t).asBool =
    p x
  rw [evalTm_same_nodes (a := { out with depth := ir.depth }) (b := out) rfl]
  exact congrArg IrVal.asBool (hv x)

private theorem buildReadRow {ir : Ir} {assign env : Nat → IrVal} {l : SList} {k : Tm}
    {x : Int} (wf : IrWF ir) (hk : Denotes assign env (.int x) ir k)
    (ha : ∀ a ∈ l.arrs, BinderClosed ir assign a)
    : Builds ir (l.arrs.mapM fun a => select a k)
        (fun out ts =>
          ts.size = l.arrs.size
          ∧ ∀ i (hi : i < l.arrs.size),
              Denotes assign env ((evalClosed ir assign l.arrs[i]).apply x) out
                ts[i]!) := by
  let rel (out : Ir) (a t : Tm) := Denotes assign env ((evalClosed ir assign a).apply x) out t
  apply (Builds.mapArray wf l.arrs (select · k) rel
    (fun _ _ _ _ ext ht => ht.extends ext) ?_).mono
  · intro out ts _ _ ⟨hs, hp⟩
    refine ⟨hs, fun i hi => ?_⟩
    rw [getElem!_pos ts i (hs ▸ hi)]
    exact hp i (hs ▸ hi)
  · intro mid t wm ext hm
    have hc := ha t hm
    have he := (hc.extends ext).2 env
    rw [show evalClosed mid assign t = evalClosed ir assign t from
      evalTm_extends ext assign env0 t hc.1] at he
    simpa only [rel, he, (hk.extends ext).2, IrVal.asInt]
      using select_denotes wm (hc.1.mono ext.1) (hk.1.mono ext.1) assign env

private theorem buildReadRow_ops {ir : Ir} {l : SList} {k : Tm}
    (wf : IrWF ir) (hk : TmClosed ir k) (ha : ∀ a ∈ l.arrs, TmClosed ir a)
    : Builds ir (l.arrs.mapM fun a => select a k)
        (fun out ts => ∀ i (hi : i < ts.size), HasOp .select out ts[i]) := by
  let rel (out : Ir) (_ : Tm) (t : Tm) := TmClosed out t ∧ HasOp .select out t
  apply (Builds.mapArray wf l.arrs (select · k) rel
    (fun _ _ _ _ ext ht => ⟨ht.1.mono ext.1, ht.2.extends ht.1 ext⟩) ?_).mono
  · intro _ _ _ _ ⟨_, hp⟩ i hi
    exact (hp i hi).2
  · intro mid a wm em hm
    have hs := select_denotes wm ((ha a hm).mono em.1) (hk.mono em.1) (fun _ => .int 0) env0
    have ho := select_hasOp wm ((ha a hm).mono em.1) (hk.mono em.1)
    exact ⟨hs.1, hs.2.1, hs.2.2.1, ho.2.2⟩

private theorem buildGetRow {ir : Ir} {assign : Nat → IrVal} {l : SList} {k : Tm}
    {off idx : Int} (wf : IrWF ir)
    (hoff : Wire assign (fun _ => .int off) ir l.off)
    (hk : Wire assign (fun _ => .int idx) ir k)
    (ha : ∀ a ∈ l.arrs, BinderClosed ir assign a)
    : Builds ir (l.get k)
        (fun out ts =>
          ts.size = l.arrs.size
          ∧ ∀ i (hi : i < l.arrs.size),
              Wire assign (fun _ => (evalClosed ir assign l.arrs[i]).apply (off + idx))
                out ts[i]!
              ∧ HasOp .select out ts[i]!) := by
  apply (buildAdd wf hoff hk).bind
  intro mid k wm em hv
  have hr (env : Nat → IrVal) :=
    buildReadRow wm (l := l) (hv.atEnv env) (fun a h => (ha a h).extends em)
  have hops := buildReadRow_ops (l := l) wm hv.1 (fun a h => (ha a h).1.mono em.1)
  refine ⟨(hr env0).1, (hr env0).2.1, (hr env0).2.2.1, ?_⟩
  intro i hi
  refine ⟨⟨((hr env0).2.2.2 i hi).1, ?_⟩, ?_⟩
  · intro env
    have he := ((hr env).2.2.2 i hi).2
    rw [show evalClosed mid assign l.arrs[i] = evalClosed ir assign l.arrs[i] from
      evalTm_extends em assign env0 _ (ha _ (Array.getElem_mem hi)).1] at he
    exact he
  · have hsize := (hr env0).2.2.1
    rw [getElem!_pos _ i (hsize ▸ hi)]
    exact hops.2.2 i (hsize ▸ hi)

private theorem orL_notInput {ir : Ir} (wf : IrWF ir) (xs : List Tm)
    (assign env : Nat → IrVal) (hc : BoolTerms ir assign env xs)
    (good : ∀ t ∈ xs, NotInput ir assign env t)
    : Builds ir (orL xs) (fun out t => NotInput out assign env t) := by
  have ho : (orL xs).run ir = (buildLogic false xs).run ir := by
    have hs : orStep = logicStep false := by
      funext t ps
      cases t with
      | bool b => cases b <;> rfl
      | _ => simp only [orStep, logicStep]; congr 1 <;> split <;> rfl
    unfold orL buildLogic logicTail
    apply congrArg (fun m : GM Tm => m.run ir)
    apply GenLib.bind_congr
    · apply congrArg (fun f => forIn xs (none, #[]) f)
      rw [← hs]
      funext t ps
      cases t with
      | bool b => cases b <;> rfl
      | _ => rfl
    · funext r
      obtain ⟨o, ps⟩ := r
      cases o <;> rfl
  rw [Builds.congr ho]
  have step (ys : List Tm) (acc : Array Tm)
      (ha : ∀ t ∈ acc, t ∈ xs) (hy : ∀ t ∈ ys, t ∈ xs) :
      (∀ t, (collectLogic false ys acc).1 = some t → ∃ b, t = .bool b)
      ∧ (∀ t ∈ (collectLogic false ys acc).2, t ∈ xs) := by
    induction ys generalizing acc with
    | nil =>
        refine ⟨by simp [collectLogic], ?_⟩
        exact ha
    | cons t ts ih =>
        have hts : ∀ t ∈ ts, t ∈ xs := fun t ht => hy t (List.mem_cons_of_mem _ ht)
        cases t with
        | bool b =>
            cases b
            · exact ih acc ha hts
            · refine ⟨?_, ha⟩
              intro t ht
              have he : .bool true = t := Option.some.inj ht
              exact ⟨true, he.symm⟩
        | int n | ref n =>
            apply ih _ _ hts
            intro t ht
            split at ht
            · exact ha t ht
            · rcases Array.mem_push.mp ht with h | rfl
              · exact ha t h
              · exact hy _ List.mem_cons_self
  have hr : (buildLogic false xs).run ir =
      (match (collectLogic false xs #[]).1 with
        | some t => pure t
        | none => logicTail false (collectLogic false xs #[]).2 : GM Tm).run ir := by
    rw [buildLogic, GenLib.run_bind, collectLogic_run]
    generalize (collectLogic false xs #[]) = r
    cases r
    rfl
  rw [Builds.congr hr]
  have h := step xs #[] (by simp) (fun _ h => h)
  generalize collectLogic false xs #[] = res at h ⊢
  obtain ⟨o, ps⟩ := res
  cases o with
  | some t =>
      obtain ⟨b, rfl⟩ := h.1 t rfl
      exact Builds.pure wf trivial
  | none =>
      change Builds ir (logicTail false ps) _
      unfold logicTail
      split
      · exact Builds.pure wf trivial
      · rename_i hsize
        have hpos : 0 < ps.size := by omega
        rw [getElem!_pos ps 0 hpos]
        exact Builds.pure wf (good _ (h.2 _ (Array.getElem_mem hpos)))
      · exact (mk_hasOp wf .or ps .bool (fun t ht =>
          (hc t (h.2 t (Array.mem_toList_iff.mp ht))).1)).mono
          (fun _ _ _ _ hv => hv.notInput (show Op.or ≠ .not from nofun) assign env)

private theorem Framed.eqFields (a b : SSet) : Framed (a.eqS b) := by
  unfold SSet.eqS
  exact (Framed.mapArray (a.zip b) (fun (t, u) => Gen.eqT t u)
    (fun (t, u) => Framed.eqT t u)).bind fun xs => Framed.andL xs.toList

private theorem boolOfSort {v : IrVal} (h : v.hasSort .bool) : v = .bool v.asBool := by
  cases v <;> simp [IrVal.hasSort, IrVal.asBool] at h ⊢

private theorem intOfSort {v : IrVal} (h : v.hasSort .int) : v = .int v.asInt := by
  cases v <;> simp [IrVal.hasSort, IrVal.asInt] at h ⊢

private theorem buildEqFields {ir : Ir} {assign env : Nat → IrVal} {a b : SSet}
    {x y : Array IrVal} (wf : IrWF ir) (ha : a.size = x.size) (hb : b.size = y.size)
    (hs : x.size = y.size)
    (left
      : ∀ i (hi : i < a.size),
          Denotes assign env (x[i]'(ha ▸ hi)) ir a[i] ∧ NotInput ir assign env a[i])
    (right
      : ∀ i (hi : i < b.size),
          Denotes assign env (y[i]'(hb ▸ hi)) ir b[i] ∧ NotInput ir assign env b[i])
    (typed
      : ∀ i (hi : i < x.size),
          ∃ s, (s = .bool ∨ s = .int) ∧ x[i].hasSort s ∧ (y[i]'(hs ▸ hi)).hasSort s)
    (p : Bool) (hp : p = true ↔ x = y)
    : Builds ir (a.eqS b) (Denotes assign env (.bool p)) := by
  let rel (out : Ir) (pair : Tm × Tm) (t : Tm) :=
    Denotes assign env (.bool ((evalTm ir assign env pair.1).eqScalar
      (evalTm ir assign env pair.2))) out t
  unfold SSet.eqS
  apply (Builds.mapArray wf (a.zip b) (fun (t, u) => eqT t u) rel
    (fun _ _ _ _ ext ht => ht.extends ext) ?_).bind
  · intro mid ts wm em ⟨size, vals⟩
    have st : ts.size = x.size := by simp [size, ha, hb, hs]
    have huniv : ∀ i (hi : i < ts.size), Denotes assign env
        (.bool ((x[i]'(st ▸ hi)).eqScalar (y[i]'(hs ▸ (st ▸ hi))))) mid ts[i] := by
      intro i hi
      have h := (vals i hi).2
      rw [Array.getElem_zip] at h
      have ia : i < a.size := by omega
      have ib : i < b.size := by omega
      exact ⟨(vals i hi).1, by simpa only [(left i ia).1.2, (right i ib).1.2] using h⟩
    have hc : BoolTerms mid assign env ts.toList := by
      intro t ht
      obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp ht
      have hi' : i < ts.size := by simpa using hi
      exact ⟨(huniv i hi').1, _, (huniv i hi').2⟩
    have he : (ts.toList.all fun t => (evalTm mid assign env t).asBool) = p := by
      apply Bool.eq_iff_iff.mpr
      rw [hp, List.all_eq_true]
      have evalEQ (i : Nat) (hi : i < ts.size) :
          (evalTm mid assign env ts[i]).asBool = true ↔
          x[i]'(st ▸ hi) = y[i]'(hs ▸ (st ▸ hi)) := by
        rw [(huniv i hi).2, IrVal.asBool]
        obtain ⟨s, hs, hx, hy⟩ := typed i (st ▸ hi)
        rcases hs with rfl | rfl
        · rw [boolOfSort hx, boolOfSort hy]
          simp [IrVal.eqScalar]
        · rw [intOfSort hx, intOfSort hy]
          simp [IrVal.eqScalar]
      constructor
      · intro h
        apply Array.ext
        · exact hs
        · intro i ix _
          exact (evalEQ i (st.symm ▸ ix)).mp
            (h ts[i] (Array.getElem_mem_toList (st.symm ▸ ix)))
      · intro h t ht
        obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp ht
        have hi' : i < ts.size := by simpa using hi
        exact (evalEQ i hi').mpr (by simp [h])
    simpa only [he] using andL_spec wm ts.toList assign env hc
  · intro mid pair wm ext hm
    obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp hm
    rw [Array.getElem_zip]
    have ib : i < b.size := (Array.size_zip ▸ hi) |> fun h => (Nat.lt_min.mp h).2
    have ia : i < a.size := (Array.size_zip ▸ hi) |> fun h => (Nat.lt_min.mp h).1
    obtain ⟨hl, gl⟩ := left i ia
    obtain ⟨hr, gr⟩ := right i ib
    have he := eqT_spec wm assign env (hl.extends ext) (hr.extends ext)
      (typed i (ha ▸ ia)) (gl.extends wf ext hl.1) (gr.extends wf ext hr.1)
    simpa only [rel, hl.2, hr.2] using he

private theorem buildAllRows {ir : Ir} {assign : Nat → IrVal} {l : SList} {len : Nat}
    {off : Int} (wf : IrWF ir)
    (hoff : Wire assign (fun _ => .int off) ir l.off)
    (hlen : Wire assign (fun _ => .int len) ir l.len)
    (harr : ∀ a ∈ l.arrs, BinderClosed ir assign a)
    (q : Array Tm → GM Tm) (p : Array IrVal → Bool)
    (body
      : ∀ env mid ts (x : Int),
          IrWF mid
          → IrExtends ir mid
          → ts.size = l.arrs.size
          → (∀ i (hi : i < l.arrs.size),
              Denotes assign env ((evalClosed ir assign l.arrs[i]).apply x) mid ts[i]!)
          → Builds mid (q ts)
              (Denotes assign env
                (.bool (p (l.arrs.map fun a => (evalClosed ir assign a).apply x)))))
    : Builds ir (l.all q)
        (Wire assign fun _ => .bool ((evalSList ir assign l).all p)) := by
  apply wireBuilds
  intro env
  unfold SList.all
  apply (buildAdd wf hoff hlen).bind
  intro rm sum wm em vsum
  apply (buildAddK wm vsum (-1)).bind
  intro rb hi wb eb vhi
  have ext := em.trans eb
  have h :=
    buildFold wb (hoff.extends ext) vhi
      (fun k => do q (← l.arrs.mapM (select · k)))
      (fun x => p (l.arrs.map fun a => (evalClosed ir assign a).apply x)) ?_
  · apply h.mono
    intro out t _ _ hv
    have hr : foldIndices off (off + (len : Int) + (-1)) =
        (List.range len).map fun (i : Nat) => off + (i : Int) := by
      unfold foldIndices
      have hlen : (off + (len : Int) + (-1) - off + 1).toNat = len := by omega
      simp only [hlen, Int.ofNat_eq_natCast]
    have he : evalSList ir assign l =
        (List.range len).map
          (fun (i : Nat) => l.arrs.map fun a => (evalClosed ir assign a).apply (off + (i : Int))) := by
      unfold evalSList evalClosed
      rw [hlen.2 env0, hoff.2 env0]
      simp [IrVal.asInt]
    rw [he, List.all_map]
    have hv := hv.atEnv env
    rw [hr, List.all_map] at hv
    exact hv
  · intro benv mid k wm ext2 _ x inner hk
    have eim := ext.trans ext2
    apply (buildReadRow wm (env := inner) (l := l) hk
      (fun a ha => (harr a ha).extends eim)).bind
    intro fin ts wfin ef ⟨hs, hv⟩
    apply body inner fin ts x wfin (eim.trans ef) hs
    intro i hi
    have h := hv i hi
    have hclosed := harr _ (Array.getElem_mem hi)
    simpa only [show evalClosed mid assign l.arrs[i] = evalClosed ir assign l.arrs[i] from
      evalTm_extends eim assign env0 _ hclosed.1] using h

private theorem Framed.eqK (t : Tm) (k : Int) : Framed (Gen.eqK t k) :=
  Framed.eqT t (.int k)

private theorem Framed.sig (l : SList) (t : Tm) : Framed (Gen.isSignatureAt l t) :=
  (Framed.le _ _).bind
    fun lo =>
      (Framed.le _ _).bind
        fun hi =>
          (Framed.addK _ _).bind
            fun _ =>
              (Framed.getF _ _ _).bind fun b => Framed.andL [lo, hi, b]

private theorem masked_sig {n : Nat} {row : Array IrVal} (h : EntryMasked n row)
    : row[E_SIG]! = .bool (decodeEntry n row).content.isSignature := by
  refine (congrArg (fun r : Array IrVal => r[E_SIG]!) h.symm).trans ?_
  unfold entryFields
  rw [getElem!_pos _ _ (by simp [E_SIG]; omega),
    Array.getElem_append_left (by simp [E_SIG]; omega),
    Array.getElem_append_left (by simp [E_SIG])]
  rfl

private theorem signatureAt_eval {ir : Ir} {assign : Nat → IrVal} {n : Nat} {l : SList}
    (hlog : LogEncodedWell ir assign n l) {ci : Nat}
    (hpos : 0 < ci) (hci : ci ≤ (decodeLog ir assign n l).length)
    : isSignatureAt (decodeLog ir assign n l) ci
      = (logFields ir assign l (ci - 1))[E_SIG]!.asBool := by
  have hj : ci - 1 < (decodeLog ir assign n l).length := by omega
  have hm := masked_sig (hlog.entries (ci - 1) (by rwa [decodeLog_length] at hj))
  rw [Model.Node.isSignatureAt, entryAt?, ite_eq_right (Nat.ne_of_gt hpos),
    List.getElem?_eq_getElem hj]
  simp only [decodeLog, List.getElem_ofFn, hm, IrVal.asBool]

private def Checks {α : Type} (ir : Ir) (_assign : Nat → IrVal) (m : GM α)
    (post : Ir → α → Prop)
    : Prop :=
  let out := m.run ir
  CutIrWF out.2 ∧ IrExtends ir out.2 ∧ post out.2 out.1

private theorem Checks.bind {α β : Type} {ir : Ir} {assign : Nat → IrVal} {m : GM α}
    {f : α → GM β} {p : Ir → α → Prop} {q : Ir → β → Prop}
    (h : Checks ir assign m p)
    (k : ∀ mid a, CutIrWF mid → IrExtends ir mid → p mid a → Checks mid assign (f a) q)
    : Checks ir assign (m >>= f) q := by
  obtain ⟨hm, em, hp⟩ := h
  obtain ⟨ho, eo, hq⟩ := k _ _ hm em hp
  exact ⟨ho, em.trans eo, hq⟩

private theorem Checks.expr {α : Type} {ir : Ir} {assign : Nat → IrVal} {m : GM α}
    {p : Ir → α → Prop} (wf : CutIrWF ir) (frame : Framed m) (h : Builds ir m p)
    : Checks ir assign m
        (fun out a => (IrModels out assign ↔ IrModels ir assign) ∧ p out a) :=
  let ⟨wo, ext, hp⟩ := h
  ⟨(frame ir).2.cutWF ext wf wo, ext, (frame ir).2.models ext wf.commands, hp⟩

private theorem Checks.require {ir : Ir} {assign : Nat → IrVal} {t : Tm}
    (wf : CutIrWF ir) (ht : TmClosed ir t) (desc : String)
    : Checks ir assign (require t desc)
        (fun out _ =>
          IrModels out assign
          ↔ IrModels ir assign ∧ evalClosed ir assign t = .bool true) :=
  let ⟨wo, ext⟩ := InitInvariant.require_preserves ir t desc wf ht
  ⟨wo, ext, require_iff ir assign t desc wf.falsified⟩

private def Exact (ir : Ir) (assign : Nat → IrVal) (m : GM Unit) (p : Prop) : Prop :=
  Checks ir assign m (fun out _ => IrModels out assign ↔ IrModels ir assign ∧ p)

private theorem Exact.then {ir : Ir} {assign : Nat → IrVal} {m k : GM Unit} {p q : Prop}
    (h : Exact ir assign m p)
    (hk : ∀ mid, CutIrWF mid → IrExtends ir mid → Exact mid assign k q)
    : Exact ir assign (m >>= fun _ => k) (p ∧ q) := by
  apply h.bind
  intro mid _ wf ext he
  obtain ⟨wo, eo, hq⟩ := hk mid wf ext
  exact ⟨wo, eo, hq.trans ((and_congr_left (fun _ => he)).trans and_assoc)⟩

private theorem Exact.iff {ir : Ir} {assign : Nat → IrVal} {m : GM Unit} {p q : Prop}
    (h : Exact ir assign m p) (e : p ↔ q)
    : Exact ir assign m q :=
  ⟨h.1, h.2.1, h.2.2.trans (and_congr_right (fun _ => e))⟩

private theorem Exact.require {ir : Ir} {assign : Nat → IrVal} {m : GM Tm} {p : Prop}
    (wf : CutIrWF ir) (frame : Framed m)
    (h
      : Builds ir m
          fun out t => TmClosed out t ∧ (evalClosed out assign t = .bool true ↔ p))
    (desc : String)
    : Exact ir assign (m >>= fun t => require t desc) p := by
  apply (Checks.expr wf frame h).bind
  intro mid t wm _ ⟨hm, ht, he⟩
  obtain ⟨wo, ext, hr⟩ := Checks.require (assign := assign) wm ht desc
  exact ⟨wo, ext, hr.trans (and_congr hm he)⟩

private theorem Exact.requireWire {ir : Ir} {assign : Nat → IrVal} {m : GM Tm} {b : Bool}
    (wf : CutIrWF ir) (frame : Framed m)
    (h : Builds ir m (Wire assign fun _ => .bool b)) (desc : String)
    : Exact ir assign (m >>= fun t => Gen.require t desc) (b = true) :=
  Exact.require wf frame
    (h.mono
      fun _ _ _ _ hw =>
        ⟨
          hw.1,
          by
            change (evalTm _ assign env0 _ = .bool true) ↔ _
            rw [hw.2 env0, IrVal.bool.injEq]
        ⟩)
    desc

/-- Backing arrays are typed at every index, including cells outside a slice.
The generator eagerly builds selects even when a guard makes the value irrelevant. -/
def LogBackingSorted (ir : Ir) (assign : Nat → IrVal) (l : SList) : Prop :=
  ∀ i < l.arrs.size,
    (evalClosed ir assign l.arrs[i]!).hasSort
      (.arr (if i = E_TERM ∨ i = E_REQ then .int else .bool))

private theorem logArray_bangClosed {ir : Ir} {l : SList}
    (ha : ∀ t ∈ l.arrs, TmClosed ir t) (i : Nat) (hi : i < l.arrs.size)
    : TmClosed ir l.arrs[i]! := by
  rw [getElem!_pos l.arrs i hi]
  exact ha _ (Array.getElem_mem hi)

theorem LogBackingSorted.extends {ir out : Ir} {assign : Nat → IrVal} {l : SList}
    (h : LogBackingSorted ir assign l) (ext : IrExtends ir out)
    (ha : ∀ t ∈ l.arrs, TmClosed ir t)
    : LogBackingSorted out assign l := by
  intro i hi
  change (evalTm out assign env0 l.arrs[i]!).hasSort _
  rw [evalTm_extends ext assign env0 _ (logArray_bangClosed ha i hi)]
  exact h i hi

theorem LogEncodedWell.extends {ir out : Ir} {assign : Nat → IrVal} {n : Nat} {l : SList}
    (h : LogEncodedWell ir assign n l) (ext : IrExtends ir out)
    (hoff : TmClosed ir l.off) (hlen : TmClosed ir l.len)
    (ha : ∀ t ∈ l.arrs, TmClosed ir t)
    : LogEncodedWell out assign n l := by
  have ho : evalClosed out assign l.off = evalClosed ir assign l.off :=
    evalTm_extends ext assign env0 _ hoff
  have hl : evalClosed out assign l.len = evalClosed ir assign l.len :=
    evalTm_extends ext assign env0 _ hlen
  refine ⟨ho.symm ▸ h.off, hl.symm ▸ h.len, h.size, ?_⟩
  intro i hi
  rw [hl] at hi
  have hr : logFields out assign l i = logFields ir assign l i := by
    unfold logFields
    rw [ho]
    apply Array.map_congr_left
    intro a hm
    rw [show evalClosed out assign a = evalClosed ir assign a from
      evalTm_extends ext assign env0 _ (ha _ hm)]
  exact hr.symm ▸ h.entries i hi

private theorem sort_apply {v : IrVal} {s : Srt} (h : v.hasSort (.arr s)) (k : Int)
    : (v.apply k).hasSort s := by
  cases v <;> simp_all [IrVal.hasSort, IrVal.apply]

private theorem buildSignature {ir : Ir} {assign : Nat → IrVal} {l : SList} {ci : Tm}
    {i len : Nat} {off : Int} {v : IrVal}
    (wf : IrWF ir) (hc : Wire assign (fun _ => .int i) ir ci)
    (hl : Wire assign (fun _ => .int len) ir l.len)
    (ho : Wire assign (fun _ => .int off) ir l.off)
    (ha : Wire assign (fun _ => v) ir l.arrs[E_SIG]!) (hs : v.hasSort (.arr .bool))
    : Builds ir (Gen.isSignatureAt l ci)
        (Wire assign
          fun _ =>
            .bool
              (decide ((1 : Int) ≤ i)
                && decide ((i : Int) ≤ len)
                && (v.apply (off + ((i : Int) + (-1)))).asBool)) := by
  unfold Gen.isSignatureAt
  apply (buildLe wf (wireInt ir assign 1) hc).bind
  intro rlo lo wlo elo vlo
  apply (buildLe wlo (hc.extends elo) (hl.extends elo)).bind
  intro rhi hi whi ehi vhi
  apply (buildAddK whi (hc.extends (elo.trans ehi)) (-1)).bind
  intro ridx idx widx eidx vidx
  apply (buildGetF widx (ho.extends (elo.trans (ehi.trans eidx))) vidx E_SIG
    (ha.extends (elo.trans (ehi.trans eidx)))).bind
  intro rout sig wout eout vsig
  have hsig := boolOfSort (sort_apply hs (off + ((i : Int) + (-1))))
  rw [hsig] at vsig
  apply (buildAnds wout
          [
            (lo, fun _ => decide ((1 : Int) ≤ i)),
            (hi, fun _ => decide ((i : Int) ≤ len)),
            (sig, fun _ => (v.apply (off + ((i : Int) + (-1)))).asBool)
          ]
          (by
            intro p hp
            simp only [List.mem_cons, List.not_mem_nil, or_false] at hp
            rcases hp with rfl | rfl | rfl
            · exact vlo.extends (ehi.trans (eidx.trans eout))
            · exact vhi.extends (eidx.trans eout)
            · exact vsig)).mono
  intro out t _ _ h
  simpa only [List.all_cons, List.all_nil, Bool.and_true, Bool.and_assoc] using h

private def frontierExpr (s : SNode) : GM Tm := do
  andL [← le s.ci s.log.len, ← orL [← eqK s.ci 0, ← Gen.isSignatureAt s.log s.ci]]

private theorem frontierExpr_framed (s : SNode) : Framed (frontierExpr s) :=
  (Framed.le _ _).bind
    fun f =>
      (Framed.eqK _ _).bind
        fun z =>
          (Framed.sig _ _).bind
            fun st =>
              (Framed.orL [z, st]).bind fun g => Framed.andL [f, g]

private theorem frontier_exact {ir : Ir} {assign : Nat → IrVal} {n self : Nat} {s : SNode}
    (wf : CutIrWF ir) (scope : NodeScoped ir assign s)
    (enc : NodeEncodedWell ir assign n s) (storage : LogBackingSorted ir assign s.log)
    : Exact ir assign
        (frontierExpr s >>= fun t => Gen.require t (nodeDesc self "commit_frontier"))
        ((decodeNode ir assign n s).commitIndex ≤ (decodeNode ir assign n s).log.length
          ∧ ((decodeNode ir assign n s).commitIndex = 0
              ∨ Model.Node.isSignatureAt (decodeNode ir assign n s).log
                  (decodeNode ir assign n s).commitIndex
                = true)) := by
  let l := s.log
  let i := (evalClosed ir assign s.ci).asInt.toNat
  let len := (evalClosed ir assign l.len).asInt.toNat
  let off := (evalClosed ir assign l.off).asInt
  let a := l.arrs[E_SIG]!
  let v := evalClosed ir assign a
  have hci : Wire assign (fun _ => .int i) ir s.ci :=
    (scope _ (by simp [nodeTerms])).natWire enc.ci
  have hlen : Wire assign (fun _ => .int len) ir l.len := scope.logLen.natWire enc.log.len
  have hoff : Wire assign (fun _ => .int off) ir l.off := by
    obtain ⟨k, hk, _⟩ := enc.log.off
    change evalClosed ir assign l.off = .int k at hk
    have hv : off = k := by
      show (evalClosed ir assign l.off).asInt = k
      rw [hk]
      rfl
    exact scope.logOff.wire (hv.symm ▸ hk)
  have hf : E_SIG < l.arrs.size := by
    change E_SIG < s.log.arrs.size
    rw [enc.log.size]
    simp only [E_SIG, E_RC_START, E_CFG_START]
    omega
  have ha : Wire assign (fun _ => v) ir a := by
    apply (scope.logArr (t := a) ?_).wire rfl
    change l.arrs[E_SIG]! ∈ l.arrs
    rw [getElem!_pos l.arrs E_SIG hf]
    exact Array.getElem_mem hf
  have hv : v.hasSort (.arr .bool) := by
    change (evalClosed ir assign s.log.arrs[E_SIG]!).hasSort (.arr .bool)
    simpa [E_SIG, E_TERM, E_REQ] using storage E_SIG hf
  let sig := (v.apply (off + ((i : Int) + (-1)))).asBool
  let p := decide ((i : Int) ≤ len) &&
    (((i : Int) == 0) || (decide ((1 : Int) ≤ i) && decide ((i : Int) ≤ len) && sig))
  have expr : Builds ir (frontierExpr s)
      (Wire assign fun _ => .bool p) := by
    unfold frontierExpr
    apply (buildLe wf.dag hci hlen).bind
    intro rcb cb wcb ecb vcb
    apply (buildEqK wcb (hci.extends ecb) 0).bind
    intro rz z wz ez vz
    have e := ecb.trans ez
    apply (buildSignature wz (hci.extends e) (hlen.extends e) (hoff.extends e) (ha.extends e) hv).bind
    intro rs b ws es vs
    apply (buildOr ws (vz.extends es) vs).bind
    intro ro o wo eo vo
    apply (buildAnd wo (vcb.extends (ez.trans (es.trans eo))) vo).mono
    intro out t _ _ ht
    exact ht
  let desc := nodeDesc self "commit_frontier"
  have he (bit : Bool) (term : Builds ir (frontierExpr s)
      (Wire assign fun _ => .bool bit)) :
      Exact ir assign (frontierExpr s >>= fun t => Gen.require t desc) (bit = true) := by
    with_reducible exact
      @Exact.requireWire ir assign (frontierExpr s) bit wf (frontierExpr_framed s) term desc
  have hc : p = true ↔ i ≤ (decodeLog ir assign n l).length ∧
      (i = 0 ∨ Model.Node.isSignatureAt (decodeLog ir assign n l) i = true) := by
    rw [decodeLog_length]
    change p = true ↔ i ≤ len ∧ _
    by_cases hb : i ≤ len
    · by_cases hz : i = 0
      · simp [p, hz]
      · have hpos : 0 < i := Nat.pos_of_ne_zero hz
        have hs := signatureAt_eval (l := l) enc.log hpos (by simpa only [decodeLog_length] using hb)
        have hk : ((i : Int) + (-1)) = (i - 1 : Nat) := by omega
        have hfields : (logFields ir assign l (i - 1))[E_SIG]! =
            v.apply (off + (i - 1 : Nat)) := by
          have hrow : E_SIG < (logFields ir assign l (i - 1)).size := by
            simpa [logFields] using hf
          rw [getElem!_pos (logFields ir assign l (i - 1)) E_SIG hrow]
          unfold logFields
          simp only [v, a, off, getElem!_pos l.arrs E_SIG hf]
          exact Array.getElem_map _ hrow
        rw [hs, hfields]
        have hlo : (1 : Int) ≤ (i : Int) := by omega
        simp [p, sig, hb, hz, hk, hlo]
    · simp [p, hb]
  change Exact ir assign (frontierExpr s >>= fun t => Gen.require t desc)
    (i ≤ (decodeLog ir assign n l).length ∧
      (i = 0 ∨ Model.Node.isSignatureAt (decodeLog ir assign n l) i = true))
  with_reducible exact @Exact.iff ir assign _ _ _ (he p expr) hc

private theorem decodeLog_eq_map (ir : Ir) (assign : Nat → IrVal) (n : Nat) (l : SList)
    : decodeLog ir assign n l = (evalSList ir assign l).map (decodeEntry n) := by
  unfold decodeLog evalSList
  apply List.ext_getElem
  · simp
  · intro i hi hj
    simp only [List.getElem_ofFn, List.getElem_map, List.getElem_range, logFields,
      Int.ofNat_eq_natCast]

private theorem fields_index (ir : Ir) (assign : Nat → IrVal) (l : SList) (x : Int)
    (i : Nat) (hi : i < l.arrs.size)
    : (l.arrs.map fun t => (evalClosed ir assign t).apply x)[i]!
      = (evalClosed ir assign l.arrs[i]).apply x := by
  rw [getElem!_pos (l.arrs.map fun t => (evalClosed ir assign t).apply x) i (by simpa using hi)]
  exact Array.getElem_map _ _

private theorem LogBackingSorted.intTerm {ir : Ir} {assign : Nat → IrVal} {n : Nat}
    {l : SList} (st : LogBackingSorted ir assign l) (h : LogEncodedWell ir assign n l)
    : ∀ x : Int,
        let v := (evalClosed ir assign l.arrs[E_TERM]!).apply x;
        v = .int v.asInt := by
  intro x v
  apply intOfSort
  apply sort_apply
  have hi : E_TERM < l.arrs.size := by
    rw [h.size]
    simp only [E_TERM, E_RC_START, E_CFG_START]
    omega
  have h := st E_TERM hi
  rwa [ite_eq_left (.inl rfl)] at h

private theorem masked_term {n : Nat} {row : Array IrVal} (h : EntryMasked n row)
    : row[E_TERM]! = .int (decodeEntry n row).term := by
  refine (congrArg (fun r : Array IrVal => r[E_TERM]!) h.symm).trans ?_
  unfold entryFields
  rw [getElem!_pos _ _ (by simp [E_TERM]; omega),
    Array.getElem_append_left (by simp [E_TERM]; omega),
    Array.getElem_append_left (by simp [E_TERM])]
  rfl

private theorem allTerms_nat {ir : Ir} {assign : Nat → IrVal} {n : Nat} {l : SList}
    (en : LogEncodedWell ir assign n l) (f : Int → Bool)
    : (evalSList ir assign l).all (fun r => f r[E_TERM]!.asInt) = true
      ↔ ∀ e ∈ decodeLog ir assign n l, f e.term = true := by
  rw [decodeLog_eq_map]
  simp only [List.all_eq_true, List.forall_mem_map]
  apply forall₂_congr
  intro row hrow
  obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp hrow
  have hj : i < (evalClosed ir assign l.len).asInt.toNat := by
    simpa only [evalSList_length] using hi
  rw [evalSList_getElem]
  have hm := masked_term (en.entries i hj)
  change (f (logFields ir assign l i)[E_TERM]!.asInt = true ↔ _)
  rw [hm, IrVal.asInt]
  rfl

private theorem buildLogCmp {ir : Ir} {assign : Nat → IrVal} {n : Nat} {l : SList}
    {ct : Tm} {term len : Nat} {off : Int} (wf : IrWF ir)
    (hlog : LogEncodedWell ir assign n l) (st : LogBackingSorted ir assign l)
    (hoff : Wire assign (fun _ => .int off) ir l.off)
    (hlen : Wire assign (fun _ => .int len) ir l.len)
    (harr : ∀ a ∈ l.arrs, BinderClosed ir assign a)
    (hct : Wire assign (fun _ => .int term) ir ct) (strict : Bool)
    : Builds ir
        (l.all fun r => if strict then lt r[E_TERM]! ct else le r[E_TERM]! ct)
        (Wire assign
          fun _ =>
            .bool
              ((evalSList ir assign l).all
                fun r =>
                  if strict then
                    decide (r[E_TERM]!.asInt < (term : Int))
                  else
                    decide (r[E_TERM]!.asInt ≤ (term : Int)))) := by
  apply buildAllRows wf hoff hlen harr
  intro env mid ts x wm ext _ ht
  have hi : E_TERM < l.arrs.size := by rw [hlog.size]; simp only [E_TERM, E_RC_START, E_CFG_START]; omega
  have hv := ht E_TERM hi
  let v := (evalClosed ir assign l.arrs[E_TERM]).apply x
  have he : v = .int v.asInt := by
    simpa only [getElem!_pos l.arrs E_TERM hi] using st.intTerm hlog x
  change Denotes assign env v mid ts[E_TERM]! at hv
  rw [he] at hv
  have hc := (hct.extends ext).atEnv env
  rw [fields_index ir assign l x E_TERM hi]
  change Builds mid _ (Denotes assign env
    (.bool (if strict then decide (v.asInt < (term : Int)) else decide (v.asInt ≤ (term : Int)))))
  cases strict
  · change Builds mid (le ts[E_TERM]! ct) (Denotes assign env (.bool (decide (v.asInt ≤ (term : Int)))))
    have h := le_spec wm hv.1 hc.1 assign env
    have lhs : (evalTm mid assign env ts[E_TERM]!).asInt = v.asInt :=
      congrArg IrVal.asInt (hv.2.trans he.symm)
    have rhs : (evalTm mid assign env ct).asInt = (term : Int) :=
      congrArg IrVal.asInt hc.2
    rw [lhs, rhs] at h
    exact h
  · have good := (le_hasOp wm hc.1 hv.1).2.2.notInput (show Op.le ≠ .not from nofun) assign env
    change Builds mid (lt ts[E_TERM]! ct) (Denotes assign env (.bool (decide (v.asInt < (term : Int)))))
    have h := lt_spec wm hv.1 hc.1 assign env good
    have lhs : (evalTm mid assign env ts[E_TERM]!).asInt = v.asInt :=
      congrArg IrVal.asInt (hv.2.trans he.symm)
    have rhs : (evalTm mid assign env ct).asInt = (term : Int) :=
      congrArg IrVal.asInt hc.2
    rw [lhs, rhs] at h
    exact h

private theorem bounded_exact {ir : Ir} {assign : Nat → IrVal} {n self : Nat} {s : SNode}
    (wf : CutIrWF ir) (scope : NodeScoped ir assign s)
    (enc : NodeEncodedWell ir assign n s) (storage : LogBackingSorted ir assign s.log)
    : Exact ir assign
        (s.log.all (fun e => le e[E_TERM]! s.ct)
          >>= fun t =>
                Gen.require t (nodeDesc self "terms_bounded"))
        (∀ e ∈ (decodeNode ir assign n s).log,
          e.term ≤ (decodeNode ir assign n s).currentTerm) := by
  obtain ⟨off, offEq, _⟩ := enc.log.off
  let term := (evalClosed ir assign s.ct).asInt.toNat
  let f : Int → Bool := fun x => decide (x ≤ (term : Int))
  let bit := (evalSList ir assign s.log).all (fun r => f r[E_TERM]!.asInt)
  let action := s.log.all fun e => le e[E_TERM]! s.ct
  have h : Builds ir action (Wire assign fun _ => .bool bit) :=
    buildLogCmp wf.dag enc.log storage (scope.logOff.wire offEq) (scope.logLen.natWire enc.log.len)
      (fun a ha => scope.logArr ha) (scope.ct.natWire enc.ct) false
  have hframe : Framed action := Framed.allRows _ _ fun _ => Framed.le _ _
  have hp : bit = true ↔ ∀ e ∈ decodeLog ir assign n s.log, e.term ≤ term := by
    change (evalSList ir assign s.log).all (fun r => f r[E_TERM]!.asInt) = true ↔ _
    rw [allTerms_nat enc.log f]
    simp only [f, decide_eq_true_eq, Int.ofNat_le]
  change Exact ir assign (action >>= fun t => Gen.require t (nodeDesc self "terms_bounded"))
    (∀ e ∈ decodeLog ir assign n s.log, e.term ≤ term)
  with_reducible exact (@Exact.requireWire ir assign action bit wf hframe h _).iff hp

private def sortedExpr (l : SList) : GM Tm := do
  let hi ← addK l.len (-1)
  foldAll (.int 1) hi
    fun k => do
      le (← l.getF (← addK k (-1)) E_TERM) (← l.getF k E_TERM)

private theorem Framed.sorted (l : SList) : Framed (sortedExpr l) :=
  (Framed.addK _ _).bind
    fun hi =>
      Framed.foldAll _ hi _
        fun k =>
          (Framed.addK k (-1)).bind
            fun j =>
              (Framed.getF l j E_TERM).bind
                fun a =>
                  (Framed.getF l k E_TERM).bind fun b => Framed.le a b

private theorem sortedPairs_iff (log : List Entry)
    : (∀ a b, (a, b) ∈ log.zip log.tail → a.term ≤ b.term)
      ↔ ∀ i (hi : i + 1 < log.length), (log[i]'(by omega)).term ≤ log[i + 1].term := by
  cases log with
  | nil => simp
  | cons a log =>
      constructor
      · intro h i hi
        have hj : i < ((a :: log).zip (a :: log).tail).length := by simp at hi ⊢; omega
        have hz := List.getElem_mem hj
        rw [List.getElem_zip] at hz
        exact h _ _ hz
      · intro h x y hxy
        obtain ⟨i, hi, he⟩ := List.mem_iff_getElem.mp hxy
        have hj : i + 1 < (a :: log).length := by simp at hi ⊢; omega
        rw [List.getElem_zip] at he
        cases he
        exact h i hj

private theorem sorted_exact {ir : Ir} {assign : Nat → IrVal} {n self : Nat} {s : SNode}
    (wf : CutIrWF ir) (scope : NodeScoped ir assign s)
    (enc : NodeEncodedWell ir assign n s) (storage : LogBackingSorted ir assign s.log)
    : Exact ir assign
        (sortedExpr s.log >>= fun t => Gen.require t (nodeDesc self "terms_sorted"))
        (∀ (a b : Entry),
          (a, b) ∈ (decodeNode ir assign n s).log.zip (decodeNode ir assign n s).log.tail
          → a.term ≤ b.term) := by
  let l := s.log
  let len := (evalClosed ir assign l.len).asInt.toNat
  obtain ⟨off, offEq, _⟩ := enc.log.off
  let termArray := evalClosed ir assign l.arrs[E_TERM]!
  have hi : E_TERM < l.arrs.size := by
    change E_TERM < s.log.arrs.size
    rw [enc.log.size]
    simp only [E_TERM, E_RC_START, E_CFG_START]
    omega
  have hoff := scope.logOff.wire offEq
  have hlen := scope.logLen.natWire enc.log.len
  have harr : Wire assign (fun _ => termArray) ir l.arrs[E_TERM]! := by
    apply (scope.logArr (t := l.arrs[E_TERM]!) ?_).wire rfl
    rw [getElem!_pos l.arrs E_TERM hi]
    exact Array.getElem_mem hi
  let term (j : Int) := (termArray.apply (off + j)).asInt
  let p : Int → Bool := fun k => decide (term (k + (-1)) ≤ term k)
  let bit := (foldIndices 1 ((len : Int) + (-1))).all p
  have hb : Builds ir (sortedExpr l) (Wire assign fun _ => .bool bit) := by
    unfold sortedExpr
    apply (buildAddK wf.dag hlen (-1)).bind
    intro mid top wm ext ht
    apply buildFold wm (wireInt mid assign 1) ht _ p
    intro _ base k wb eb _ x inner hk
    apply (addK_spec wb assign inner hk (-1)).bind
    intro ma prev wa ea ha
    have ee := (ext.trans eb).trans ea
    have getF (state : Ir) (idx : Tm) (y : Int) (ws : IrWF state)
        (es : IrExtends ir state) (hy : Denotes assign inner (.int y) state idx) :
        Builds state (l.getF idx E_TERM) (Denotes assign inner (.int (term y))) := by
      have ho := (hoff.extends es).atEnv inner
      have hs := (harr.extends es).atEnv inner
      apply (addT_spec ws assign inner ho hy).bind
      intro step idx' wi ei hv
      have h := select_denotes wi (hs.1.mono ei.1) hv.1 assign inner
      have hvs : termArray.apply (off + y) = .int (term y) :=
        storage.intTerm enc.log (off + y)
      simp only [(hs.extends ei).2, hv.2, IrVal.asInt, hvs] at h
      exact h
    apply (getF ma prev (x + (-1)) wa ee ha).bind
    intro mb a wmb eab va
    apply (getF mb k x wmb (ee.trans eab) (hk.extends (ea.trans eab))).bind
    intro mc b wmc ebc vb
    have h := le_spec wmc (va.1.mono ebc.1) vb.1 assign inner
    simpa only [p, (va.extends ebc).2, vb.2, IrVal.asInt] using h
  have lenEq : (decodeLog ir assign n l).length = len := decodeLog_length _ _ _ _
  have getTerm (j : Nat) (hj : j < (decodeLog ir assign n l).length) :
      term (j : Int) = ((decodeLog ir assign n l)[j]).term := by
    have hj' : j < len := lenEq ▸ hj
    have h := masked_term (enc.log.entries j hj')
    have hfields : (logFields ir assign l j)[E_TERM]! = termArray.apply (off + (j : Int)) := by
      unfold logFields
      rw [fields_index ir assign l _ E_TERM hi]
      simp only [termArray, getElem!_pos l.arrs E_TERM hi]
      rw [show evalClosed ir assign l.off = .int off from offEq]
      rfl
    change (logFields ir assign l j)[E_TERM]! =
      .int (decodeEntry n (logFields ir assign l j)).term at h
    rw [hfields] at h
    simp only [decodeLog, List.getElem_ofFn]
    exact congrArg IrVal.asInt h
  have hp : bit = true ↔ ∀ a b, (a, b) ∈ (decodeLog ir assign n l).zip
      (decodeLog ir assign n l).tail → a.term ≤ b.term := by
    rw [sortedPairs_iff]
    have hiLen : ((len : Int) + (-1) - 1 + 1).toNat = len - 1 := by omega
    simp only [bit, foldIndices, hiLen, List.all_eq_true, List.forall_mem_map,
      List.mem_range, p, decide_eq_true_eq]
    constructor
    · intro h j hj
      have hj' : j < len - 1 := by omega
      have he := h j hj'
      have h0 : (1 + Int.ofNat j + (-1)) = (j : Int) := by rw [Int.ofNat_eq_natCast]; omega
      have h1 : (1 + Int.ofNat j) = ((j + 1 : Nat) : Int) := by rw [Int.ofNat_eq_natCast]; omega
      rw [h0, h1, getTerm j (by omega), getTerm (j + 1) hj, Int.ofNat_le] at he
      exact he
    · intro h j hj
      have hj' : j + 1 < (decodeLog ir assign n l).length := by omega
      have h0 : (1 + Int.ofNat j + (-1)) = (j : Int) := by rw [Int.ofNat_eq_natCast]; omega
      have h1 : (1 + Int.ofNat j) = ((j + 1 : Nat) : Int) := by rw [Int.ofNat_eq_natCast]; omega
      rw [h0, h1, getTerm j (by omega), getTerm (j + 1) hj', Int.ofNat_le]
      exact h j hj'
  change Exact ir assign (sortedExpr l >>= fun t => Gen.require t (nodeDesc self "terms_sorted"))
    (∀ a b, (a, b) ∈ (decodeLog ir assign n l).zip (decodeLog ir assign n l).tail → a.term ≤ b.term)
  with_reducible exact (@Exact.requireWire ir assign (sortedExpr l) bit wf (Framed.sorted l) hb _).iff hp

private theorem buildAnd3 {ir : Ir} {assign : Nat → IrVal} {a b c : Tm}
    {x y z : Bool} (wf : IrWF ir)
    (ha : Wire assign (fun _ => .bool x) ir a) (hb : Wire assign (fun _ => .bool y) ir b)
    (hc : Wire assign (fun _ => .bool z) ir c)
    : Builds ir (andL [a, b, c]) (Wire assign fun _ => .bool (x && y && z)) := by
  have h := buildAnds wf (assign := assign)
    [(a, fun _ => x), (b, fun _ => y), (c, fun _ => z)] (by
      intro q hq
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
      rcases hq with rfl | rfl | rfl
      · exact ha
      · exact hb
      · exact hc)
  simpa only [List.map_cons, List.map_nil, List.all_cons, List.all_nil, Bool.and_true,
    Bool.and_assoc]
    using h

private theorem buildAnd4 {ir : Ir} {assign : Nat → IrVal} {a b c d : Tm}
    {w x y z : Bool} (wf : IrWF ir)
    (ha : Wire assign (fun _ => .bool w) ir a) (hb : Wire assign (fun _ => .bool x) ir b)
    (hc : Wire assign (fun _ => .bool y) ir c) (hd : Wire assign (fun _ => .bool z) ir d)
    : Builds ir (andL [a, b, c, d]) (Wire assign fun _ => .bool (w && x && y && z)) := by
  have h := buildAnds wf (assign := assign)
    [(a, fun _ => w), (b, fun _ => x), (c, fun _ => y), (d, fun _ => z)] (by
      intro q hq
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hq
      rcases hq with rfl | rfl | rfl | rfl
      · exact ha
      · exact hb
      · exact hc
      · exact hd)
  simpa only [List.map_cons, List.map_nil, List.all_cons, List.all_nil, Bool.and_true,
    Bool.and_assoc]
    using h

private theorem buildOr3 {ir : Ir} {assign : Nat → IrVal} {a b c : Tm}
    {x y z : Bool} (wf : IrWF ir)
    (ha : Wire assign (fun _ => .bool x) ir a) (hb : Wire assign (fun _ => .bool y) ir b)
    (hc : Wire assign (fun _ => .bool z) ir c)
    : Builds ir (orL [a, b, c]) (Wire assign fun _ => .bool (x || y || z)) := by
  apply wireBuilds
  intro env
  have h := orL_spec wf [a,b,c] assign env (by
    intro t ht
    simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
    rcases ht with rfl | rfl | rfl
    · exact ⟨ha.1, x, ha.2 env⟩
    · exact ⟨hb.1, y, hb.2 env⟩
    · exact ⟨hc.1, z, hc.2 env⟩)
  simpa only [List.any_cons, List.any_nil, ha.2 env, hb.2 env, hc.2 env, IrVal.asBool,
    Bool.or_false, Bool.or_assoc]
    using h

private theorem buildEqGuard {ir : Ir} {assign : Nat → IrVal} {a : Tm}
    {x : Int} (wf : IrWF ir) (ha : Wire assign (fun _ => .int x) ir a) (k : Int)
    : Builds ir (eqK a k)
        (fun out t => Wire assign (fun _ => .bool (x == k)) out t ∧ HasOp .eq out t) :=
  have h := buildEqK wf ha k
  have op := eq_hasOp wf (ha.atEnv env0) (Denotes.int ir assign env0 k)
  ⟨h.1, h.2.1, h.2.2, op.2.2⟩

private theorem role_wire {ir : Ir} {assign : Nat → IrVal} {n : Nat} {s : SNode}
    (scope : NodeScoped ir assign s) (enc : NodeEncodedWell ir assign n s)
    : ∃ k : Int, Wire assign (fun _ => .int k) ir s.role ∧ 0 ≤ k ∧ k ≤ 4 := by
  obtain ⟨k, he, hlo, hhi⟩ := enc.role
  exact ⟨k, (scope _ (by simp [nodeTerms])).wire he, hlo, hhi⟩

private theorem role_codes (k : Int) (hlo : 0 ≤ k) (hhi : k ≤ 4)
    : (k = ROLE_NONE ↔ decodeRole k = .none)
      ∧ (k = ROLE_FOLLOWER ↔ decodeRole k = .follower)
      ∧ (k = ROLE_CANDIDATE ↔ decodeRole k = .candidate)
      ∧ (k = ROLE_PRIMARY ↔ decodeRole k = .primary) := by
  have h : k = 0 ∨ k = 1 ∨ k = 2 ∨ k = 3 ∨ k = 4 := by omega
  rcases h with rfl | rfl | rfl | rfl | rfl <;> decide

private def activeExpr (idle : Tm) (s : SNode) : GM Tm := do
  orL [← eqK s.role ROLE_NONE, idle, ← le (.int Model.BOOTSTRAP_TERM) s.ct]

private def idleExpr (s : SNode) : GM Tm := do
  andL [← eqK s.role ROLE_FOLLOWER, ← eqK s.ct 0, ← s.log.isEmpty]

private theorem active_exact {ir : Ir} {assign : Nat → IrVal} {n self : Nat} {s : SNode}
    (wf : CutIrWF ir) (scope : NodeScoped ir assign s)
    (enc : NodeEncodedWell ir assign n s)
    : Exact ir assign
        (do
          let idle ← idleExpr s
          Gen.require (← activeExpr idle s) (nodeDesc self "active_term"))
        ((decodeNode ir assign n s).role ≠ .none
          → ¬((decodeNode ir assign n s).role = .follower
              ∧ (decodeNode ir assign n s).currentTerm = 0
              ∧ (decodeNode ir assign n s).log = [])
          → Model.BOOTSTRAP_TERM ≤ (decodeNode ir assign n s).currentTerm) := by
  obtain ⟨k, rk, rlo, rhi⟩ := role_wire scope enc
  let term := (evalClosed ir assign s.ct).asInt.toNat
  let len := (evalClosed ir assign s.log.len).asInt.toNat
  let idle := (k == ROLE_FOLLOWER) && ((term : Int) == 0) && ((len : Int) == 0)
  let bit := (k == ROLE_NONE) || idle || decide ((Model.BOOTSTRAP_TERM : Int) ≤ term)
  have tc : Wire assign (fun _ => .int term) ir s.ct := scope.ct.natWire enc.ct
  have lc : Wire assign (fun _ => .int len) ir s.log.len := scope.logLen.natWire enc.log.len
  let action : GM Tm := idleExpr s >>= fun x => activeExpr x s
  have frame : Framed action :=
    ((Framed.eqK _ _).bind fun f =>
      (Framed.eqK _ _).bind fun z =>
        (Framed.eqK _ _).bind fun e => Framed.andL [f, z, e]).bind fun idl =>
          (Framed.eqK _ _).bind fun r =>
            (Framed.le _ _).bind fun t => Framed.orL [r, idl, t]
  have hv : Builds ir action (Wire assign fun _ => .bool bit) := by
    change Builds ir (idleExpr s >>= fun x => activeExpr x s) _
    have hidle : Builds ir (idleExpr s) (Wire assign fun _ => .bool idle) := by
      unfold idleExpr SList.isEmpty
      apply (buildEqK wf.dag rk ROLE_FOLLOWER).bind
      intro rf f wF eF vF
      apply (buildEqK wF (tc.extends eF) 0).bind
      intro rz z wZ eZ vZ
      apply (buildEqK wZ (lc.extends (eF.trans eZ)) 0).bind
      intro re e wE eE vE
      exact buildAnd3 wE (vF.extends (eZ.trans eE)) (vZ.extends eE) vE
    apply hidle.bind
    intro ri idl wi ei vi
    unfold activeExpr
    apply (buildEqK wi (rk.extends ei) ROLE_NONE).bind
    intro rr r wr er vr
    apply (buildLe wr (wireInt rr assign _) (tc.extends (ei.trans er))).bind
    intro rt t wt et vt
    exact buildOr3 wt (vr.extends et) (vi.extends (er.trans et)) vt
  have kEv : (evalClosed ir assign s.role).asInt = k := congrArg IrVal.asInt (rk.2 env0)
  have hp : bit = true ↔
      decodeRole k ≠ .none → ¬(decodeRole k = .follower ∧ term = 0 ∧
        decodeLog ir assign n s.log = []) → Model.BOOTSTRAP_TERM ≤ term := by
    have empty : decodeLog ir assign n s.log = [] ↔ len = 0 := by
      rw [← List.length_eq_zero_iff, decodeLog_length]
    have h := role_codes k rlo rhi
    simp only [bit, idle, Bool.or_eq_true, Bool.and_eq_true, beq_iff_eq,
      ← Int.natCast_zero, Int.ofNat_inj, decide_eq_true_eq, Int.ofNat_le, h.1, h.2.1, empty]
    grind
  have hact := @Exact.requireWire ir assign action bit wf frame hv (nodeDesc self "active_term")
  simp only [action, bind_assoc] at hact
  refine hact.iff ?_
  change bit = true ↔ decodeRole (evalClosed ir assign s.role).asInt ≠ .none → _
  simpa only [decodeNode, kEv] using hp

private def leaderExpr (s : SNode) : GM Tm := do
  impliesT (← eqK s.role ROLE_PRIMARY) (← andL [← lt (.int 0) s.log.len, s.pk])

private theorem leader_exact {ir : Ir} {assign : Nat → IrVal} {n self : Nat} {s : SNode}
    (wf : CutIrWF ir) (scope : NodeScoped ir assign s)
    (enc : NodeEncodedWell ir assign n s)
    : Exact ir assign
        (leaderExpr s >>= fun t => Gen.require t (nodeDesc self "leader_invariants"))
        ((decodeNode ir assign n s).role = .primary
          → (decodeNode ir assign n s).log ≠ []
            ∧ (decodeNode ir assign n s).primaryKnown = true) := by
  obtain ⟨k, rk, rlo, rhi⟩ := role_wire scope enc
  let len := (evalClosed ir assign s.log.len).asInt.toNat
  let known := (evalClosed ir assign s.pk).asBool
  let bit := !(k == ROLE_PRIMARY) || (decide ((0 : Int) < len) && known)
  have hl : Wire assign (fun _ => .int len) ir s.log.len := scope.logLen.natWire enc.log.len
  have hk : Wire assign (fun _ => .bool known) ir s.pk :=
    (scope _ (by simp [nodeTerms])).boolWire enc.pk
  have frame : Framed (leaderExpr s) :=
    (Framed.eqK _ _).bind fun r =>
      (Framed.lt _ _).bind fun nonempty =>
        (Framed.andL [nonempty, s.pk]).bind fun facts => Framed.impliesT r facts
  have hv : Builds ir (leaderExpr s) (Wire assign fun _ => .bool bit) := by
    unfold leaderExpr
    apply (buildEqGuard wf.dag rk ROLE_PRIMARY).bind
    intro rrole role wrole erole ⟨vrole, op⟩
    apply (buildLt wrole (wireInt rrole assign 0) (hl.extends erole)).bind
    intro rne ne wne ene vne
    apply (buildAnd wne vne (hk.extends (erole.trans ene))).bind
    intro rbody body wbody ebody vbody
    have ext := ene.trans ebody
    exact buildImplies wbody (vrole.extends ext) vbody
      ((op.extends vrole.1 ext).notInput (show Op.eq ≠ .not from nofun) assign)
  have kEv : (evalClosed ir assign s.role).asInt = k := congrArg IrVal.asInt (rk.2 env0)
  have hp : bit = true ↔ decodeRole k = .primary → decodeLog ir assign n s.log ≠ [] ∧
      known = true := by
    have empty : decodeLog ir assign n s.log = [] ↔ len = 0 := by
      rw [← List.length_eq_zero_iff, decodeLog_length]
    have h := (role_codes k rlo rhi).2.2.2
    simp only [bit, Bool.or_eq_true, Bool.not_eq_true', Bool.and_eq_true, beq_eq_false_iff_ne,
      not_congr h, decide_eq_true_eq]
    have pos : (0 : Int) < len ↔ len ≠ 0 := by omega
    rw [pos, show decodeLog ir assign n s.log ≠ [] ↔ len ≠ 0 from not_congr empty]
    grind
  have he := @Exact.requireWire ir assign (leaderExpr s) bit wf frame hv (nodeDesc self "leader_invariants")
  refine he.iff ?_
  simpa only [decodeNode, kEv] using hp

@[irreducible]
private def candidateExpr (self : Nat) (s : SNode) : GM Tm := do
  impliesT (← eqK s.role ROLE_CANDIDATE)
    (← andL
        [
          ← le (.int 3) s.ct,
          ← eqK s.vf self,
          s.votes[self]!,
          ← s.log.all fun e => lt e[E_TERM]! s.ct
        ])

section
set_option maxHeartbeats 600000
private theorem candidate_exact {ir : Ir} {assign : Nat → IrVal} {n self : Nat}
    {s : SNode} (wf : CutIrWF ir) (scope : NodeScoped ir assign s)
    (enc : NodeEncodedWell ir assign n s) (storage : LogBackingSorted ir assign s.log)
    (hself : self < n)
    : Exact ir assign
        (candidateExpr self s
          >>= fun t => Gen.require t (nodeDesc self "candidate_invariants"))
        ((decodeNode ir assign n s).role = .candidate
          → 3 ≤ (decodeNode ir assign n s).currentTerm
            ∧ (decodeNode ir assign n s).votedFor = some self
            ∧ self ∈ (decodeNode ir assign n s).votesGranted
            ∧ ∀ e ∈ (decodeNode ir assign n s).log,
                e.term < (decodeNode ir assign n s).currentTerm) := by
  with_reducible obtain ⟨k, rk, rlo, rhi⟩ := role_wire scope enc
  have hv := enc.vf
  unfold IntIn at hv
  with_reducible obtain ⟨vote, evVote, _, _⟩ := hv
  have hoff := enc.log.off
  unfold IntAtLeast at hoff
  with_reducible obtain ⟨off, evOff, _⟩ := hoff
  let term := (evalClosed ir assign s.ct).asInt.toNat
  let voteBit := (evalClosed ir assign s.votes[self]!).asBool
  let f : Int → Bool := fun x => decide (x < (term : Int))
  let cmp := (evalSList ir assign s.log).all (fun r => f r[E_TERM]!.asInt)
  let bit := !(k == ROLE_CANDIDATE) ||
    (decide ((3 : Int) ≤ term) && (vote == (self : Int)) && voteBit && cmp)
  have hct : Wire assign (fun _ => .int term) ir s.ct := scope.ct.natWire enc.ct
  have hvf : Wire assign (fun _ => .int vote) ir s.vf := (scope _ (by simp [nodeTerms])).wire evVote
  have hbit : Wire assign (fun _ => .bool voteBit) ir s.votes[self]! := by
    have hi : self < s.votes.size := by rwa [enc.votesSize]
    apply (scope _ ?_).boolWire (enc.votes self hself)
    rw [getElem!_pos s.votes self hi]
    exact List.mem_append.mpr (.inl (List.mem_append.mpr
      (.inr (Array.getElem_mem_toList hi))))
  have frame : Framed (candidateExpr self s) := by
    unfold candidateExpr
    exact (Framed.eqK _ _).bind fun r =>
      (Framed.le _ _).bind fun lo =>
        (Framed.eqK _ _).bind fun v =>
          (Framed.allRows _ _ (fun _ => Framed.lt _ _)).bind fun terms =>
            (Framed.andL [lo, v, s.votes[self]!, terms]).bind fun facts => Framed.impliesT r facts
  have hv : Builds ir (candidateExpr self s) (Wire assign fun _ => .bool bit) := by
    unfold candidateExpr
    with_reducible
      refine Builds.bind (m := eqK s.role ROLE_CANDIDATE)
        (buildEqGuard wf.dag rk ROLE_CANDIDATE) ?_
    intro mr r wr er ⟨vr, op⟩
    with_reducible
      refine Builds.bind (m := le (.int 3) s.ct)
        (buildLe wr (wireInt mr assign 3) (hct.extends er)) ?_
    intro ml lo wl el vlo
    with_reducible
      refine Builds.bind (m := eqK s.vf self) (buildEqK wl (hvf.extends (er.trans el)) self) ?_
    intro mv v wv ee vv
    have ex := er.trans (el.trans ee)
    have hlog :
        Builds mv (s.log.all fun e => lt e[E_TERM]! s.ct) (Wire assign fun _ => .bool cmp) := by
      have hclosed (t : Tm) (ht : t ∈ s.log.arrs) := (scope.logArr ht).extends ex
      have ha (t : Tm) (ht : t ∈ s.log.arrs) := (scope.logArr ht).1
      have hb := buildLogCmp wv
        (n := n) (l := s.log) (ct := s.ct)
        (enc.log.extends ex scope.logOff.1 scope.logLen.1 ha)
        (storage.extends ex ha) ((scope.logOff.wire evOff).extends ex)
        ((scope.logLen.natWire enc.log.len).extends ex) hclosed (hct.extends ex) true
      rw [evalSList_extends ex assign s.log scope.logLen.1 scope.logOff.1 ha] at hb
      exact hb
    with_reducible refine Builds.bind (m := s.log.all fun e => lt e[E_TERM]! s.ct) hlog ?_
    intro ma a wa ea va
    with_reducible
      refine Builds.bind (m := andL [lo, v, s.votes[self]!, a])
        (buildAnd4 wa (vlo.extends (ee.trans ea)) (vv.extends ea)
          (hbit.extends (ex.trans ea)) va) ?_
    intro mb b wb eb vb
    have ext := el.trans (ee.trans (ea.trans eb))
    have good := (op.extends vr.1 ext).notInput (show Op.eq ≠ .not from nofun) assign
    with_reducible exact buildImplies wb (vr.extends ext) vb good
  have kEv : (evalClosed ir assign s.role).asInt = k := congrArg IrVal.asInt (rk.2 env0)
  have opt : (if vote < 0 then none else some vote.toNat) = some self ↔ vote = (self : Int) := by
    split <;> rename_i hh
    · simp
      omega
    · simp only [Option.some.injEq]
      omega
  have mem : self ∈ decodeSet n (fun i => (evalClosed ir assign s.votes[i]!).asBool) ↔
      voteBit = true := by
    simp [decodeSet, CCF.Finset.mem_ofList, hself, voteBit]
  have terms : cmp = true ↔ ∀ e ∈ decodeLog ir assign n s.log, e.term < term := by
    change (evalSList ir assign s.log).all (fun r => f r[E_TERM]!.asInt) = true ↔ _
    rw [allTerms_nat enc.log f]
    simp only [f, decide_eq_true_eq, Int.ofNat_lt]
  have hp : bit = true ↔ decodeRole k = .candidate → 3 ≤ term ∧
      (if vote < 0 then none else some vote.toNat) = some self ∧
      self ∈ decodeSet n (fun i => (evalClosed ir assign s.votes[i]!).asBool) ∧
      ∀ e ∈ decodeLog ir assign n s.log, e.term < term := by
    have h := (role_codes k rlo rhi).2.2.1
    rw [opt, mem, ← terms]
    simp only [bit, Bool.or_eq_true, Bool.not_eq_true', Bool.and_eq_true, beq_eq_false_iff_ne,
      not_congr h, beq_iff_eq, decide_eq_true_eq]
    have hcast : ((3 : Int) ≤ term) ↔ 3 ≤ term := by omega
    rw [hcast]
    grind
  have hp' : bit = true ↔ (decodeNode ir assign n s).role = .candidate →
      3 ≤ (decodeNode ir assign n s).currentTerm ∧
      (decodeNode ir assign n s).votedFor = some self ∧
      self ∈ (decodeNode ir assign n s).votesGranted ∧
      ∀ e ∈ (decodeNode ir assign n s).log, e.term < (decodeNode ir assign n s).currentTerm := by
    change bit = true ↔ decodeRole (evalClosed ir assign s.role).asInt = .candidate →
      3 ≤ term ∧
      (if (evalClosed ir assign s.vf).asInt < 0 then none
        else some (evalClosed ir assign s.vf).asInt.toNat) = some self ∧ _
    rw [kEv, evVote]
    exact hp
  with_reducible
    exact @Exact.iff ir assign _ _ _
      (@Exact.requireWire ir assign (candidateExpr self s) bit wf frame hv
        (nodeDesc self "candidate_invariants")) hp'
end

private def RowWires (assign : Nat → IrVal) (row : Array IrVal) (ir : Ir) (ts : Array Tm)
    : Prop :=
  ∃ hsize : ts.size = row.size,
    ∀ i (hi : i < ts.size),
      Wire assign (fun _ => row[i]'(hsize ▸ hi)) ir ts[i] ∧ HasOp .select ir ts[i]

private theorem RowWires.extends {assign : Nat → IrVal} {row : Array IrVal} {ir out : Ir}
    {ts : Array Tm} (h : RowWires assign row ir ts) (ext : IrExtends ir out)
    : RowWires assign row out ts := by
  obtain ⟨size, h⟩ := h
  exact ⟨size, fun i hi => ⟨(h i hi).1.extends ext, (h i hi).2.extends (h i hi).1.1 ext⟩⟩

private theorem RowWires.extract {assign : Nat → IrVal} {row : Array IrVal} {ir : Ir}
    {ts : Array Tm} (h : RowWires assign row ir ts) (a b : Nat)
    : RowWires assign (row.extract a b) ir (ts.extract a b) := by
  obtain ⟨size, h⟩ := h
  refine ⟨by simp [Array.size_extract, size], ?_⟩
  intro i hi
  have hj : a + i < ts.size := by simp only [Array.size_extract] at hi; omega
  simpa only [Array.getElem_extract] using h (a + i) hj

private theorem RowWires.bang {assign : Nat → IrVal} {row : Array IrVal} {ir : Ir}
    {ts : Array Tm} (h : RowWires assign row ir ts) (i : Nat) (hi : i < row.size)
    : Wire assign (fun _ => row[i]!) ir ts[i]! ∧ HasOp .select ir ts[i]! := by
  obtain ⟨size, hp⟩ := h
  have hidx : i < ts.size := size.symm ▸ hi
  simpa only [getElem!_pos row i hi, getElem!_pos ts i hidx] using hp i hidx

private theorem buildLogGet {ir : Ir} {assign : Nat → IrVal} {l : SList} {k : Tm}
    {idx : Nat} (wf : IrWF ir) (hoff : BinderClosed ir assign l.off)
    {off : Int} (offEq : evalClosed ir assign l.off = .int off)
    (hk : Wire assign (fun _ => .int idx) ir k)
    (ha : ∀ a ∈ l.arrs, BinderClosed ir assign a)
    : Builds ir (l.get k) (RowWires assign (logFields ir assign l idx)) := by
  apply (buildGetRow wf (hoff.wire offEq) hk ha).mono
  intro out ts _ _ ⟨size, h⟩
  refine ⟨by simpa [logFields] using size, ?_⟩
  intro i hi
  have hidx : i < l.arrs.size := size ▸ hi
  have hj := h i hidx
  rw [getElem!_pos ts i hi] at hj
  simpa only [logFields, offEq, IrVal.asInt, Array.getElem_map] using hj

private theorem Framed.logGet (l : SList) (k : Tm) : Framed (l.get k) :=
  (Framed.addT _ _).bind fun i => Framed.mapArray _ _ (fun t => Framed.select t i)

private theorem configBits_size (c : Ctx) (bootstrap : Finset NodeID)
    : (c.bitsOf bootstrap).size = c.n := by simp [Ctx.bitsOf, Ctx.nodes]

private theorem configBits_get (c : Ctx) (bootstrap : Finset NodeID) (i : Nat)
    (hi : i < (c.bitsOf bootstrap).size)
    : (c.bitsOf bootstrap)[i] = .bool (decide (i ∈ bootstrap)) := by
  simp [Ctx.bitsOf, Ctx.nodes]

private theorem RowWires.orBits {ir : Ir} {assign : Nat → IrVal} {ts : SSet}
    {row : Array IrVal} (wf : IrWF ir) (h : RowWires assign row ir ts)
    (typed : ∀ i (hi : i < row.size), row[i].hasSort .bool)
    : Builds ir ts.nonempty
        (fun out t =>
          Wire assign (fun _ => .bool (row.any IrVal.asBool)) out t
          ∧ ∀ env, NotInput out assign env t) := by
  rcases h with ⟨size, vals⟩
  have hc (env : Nat → IrVal) : BoolTerms ir assign env ts.toList := by
    intro t ht
    obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp ht
    have hidx : i < ts.size := by simpa using hi
    have hw := (vals i hidx).1.atEnv env
    rw [boolOfSort (typed i (size ▸ hidx))] at hw
    exact ⟨hw.1, _, hw.2⟩
  have hb (env : Nat → IrVal) :=
    orL_notInput wf ts.toList assign env (hc env) (by
      intro t ht
      obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp ht
      have hidx : i < ts.size := by simpa using hi
      exact (vals i hidx).2.notInput (show Op.select ≠ .not from nofun) assign env)
  have hr : Builds ir ts.nonempty (Wire assign fun _ => .bool (row.any IrVal.asBool)) := by
    apply wireBuilds
    intro env
    have hv := orL_spec wf ts.toList assign env (hc env)
    have he : (ts.toList.any fun t => (evalTm ir assign env t).asBool) =
        row.any IrVal.asBool := by
      apply Bool.eq_iff_iff.mpr
      rw [List.any_eq_true, Array.any_eq_true]
      constructor
      · rintro ⟨t, hmem, hval⟩
        obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp hmem
        have hidx : i < ts.size := by simpa using hi
        have he := (vals i hidx).1.2 env
        exact ⟨i, size ▸ hidx, by simpa only [Array.getElem_toList, he] using hval⟩
      · rintro ⟨i, hi, hval⟩
        have hidx : i < ts.size := size.symm ▸ hi
        exact ⟨ts[i], Array.getElem_mem_toList hidx, by simpa only [(vals i hidx).1.2 env] using hval⟩
    rw [he] at hv
    exact hv
  exact ⟨hr.1, hr.2.1, hr.2.2, fun env => (hb env).2.2⟩

private theorem RowWires.matches {ir : Ir} {assign : Nat → IrVal} {ts : SSet}
    {row : Array IrVal} (wf : IrWF ir) (h : RowWires assign row ir ts)
    (typed : ∀ i (hi : i < row.size), row[i].hasSort .bool) (c : Ctx)
    (bootstrap : Finset NodeID) (hrow : row.size = c.n)
    : Builds ir (ts.eqS (c.bitsOf bootstrap))
        (Wire assign
          fun _ =>
            .bool
              ((List.range c.n).all
                fun i => row[i]!.asBool == decide (i ∈ bootstrap))) := by
  obtain ⟨size, vals⟩ := h
  let base : Array IrVal := (Array.range c.n).map fun i => .bool (decide (i ∈ bootstrap))
  have bsize : base.size = c.n := by simp [base]
  have hb (i : Nat) (hi : i < base.size) : base[i] = .bool (decide (i ∈ bootstrap)) := by
    simp [base]
  have he : row.size = base.size := hrow.trans bsize.symm
  apply wireBuilds
  intro env
  apply buildEqFields wf size ((configBits_size c bootstrap).trans bsize.symm) he
  · intro i hi
    exact ⟨(vals i hi).1.atEnv env, (vals i hi).2.notInput (show Op.select ≠ .not from nofun) assign env⟩
  · intro i hi
    rw [hb, configBits_get]
    exact ⟨Denotes.bool ir assign env _, trivial⟩
  · intro i hi
    refine ⟨.bool, .inl rfl, typed i hi, ?_⟩
    rw [hb]
    trivial
  · simp only [List.all_eq_true, List.mem_range, beq_iff_eq]
    constructor
    · intro h
      apply Array.ext he
      intro i hi hj
      rw [hb]
      have e := h i (hrow ▸ hi)
      rw [getElem!_pos row i hi] at e
      exact (boolOfSort (typed i hi)).trans (congrArg IrVal.bool e)
    · intro h i hi
      have hi' : i < base.size := bsize.symm ▸ hi
      have e : base[i]! = base[i] := getElem!_pos base i hi'
      simp only [h, e, hb, IrVal.asBool]

private def rootKnown (c : Ctx) (bootstrap : Finset NodeID) (root : SSet) : GM Tm := do
  if bootstrap.Nonempty then
    andL
      [
        ← eqK root[E_REQ]! 0,
        ← SSet.eqS (root.extract E_CFG_START (E_RC_START c.n)) (c.bitsOf bootstrap)
      ]
  else
    pure (.bool true)

private def rootBody (c : Ctx) (l : SList) (root : SSet) (known : Tm) : GM Tm := do
  impliesT (← lt (.int 0) l.len)
    (← andL
        [
          ← eqK root[E_TERM]! Model.BOOTSTRAP_TERM,
          ← notT root[E_SIG]!,
          root[E_HAS_CFG]!,
          ← notT (← SSet.nonempty (root.extract (E_RC_START c.n) root.size)),
          known
        ])

private def rootExpr (c : Ctx) (bootstrap : Finset NodeID) (l : SList) : GM Tm := do
  let root ← l.get (.int 0)
  let known ← rootKnown c bootstrap root
  rootBody c l root known

private def knownBit (c : Ctx) (bootstrap : Finset NodeID) (row : Array IrVal) : Bool :=
  if bootstrap.Nonempty then
    row[E_REQ]!.asInt == 0
    && ((List.range c.n).all
          fun i =>
            (row.extract E_CFG_START (E_RC_START c.n))[i]!.asBool
            == decide (i ∈ bootstrap))
  else
    true

private theorem buildRootKnown {ir : Ir} {assign : Nat → IrVal} {ts : SSet}
    {row : Array IrVal} (wf : IrWF ir) (c : Ctx) (bootstrap : Finset NodeID)
    (h : RowWires assign row ir ts) (sz : row.size = E_RC_START c.n + c.n)
    (typed
      : ∀ i (hi : i < row.size),
          row[i].hasSort (if i = E_TERM ∨ i = E_REQ then .int else .bool))
    : Builds ir (rootKnown c bootstrap ts)
        (Wire assign fun _ => .bool (knownBit c bootstrap row)) := by
  unfold rootKnown knownBit
  split
  · have hreq : E_REQ < row.size := by rw [sz]; simp only [E_REQ, E_RC_START, E_CFG_START]; omega
    have v := (h.bang E_REQ hreq).1
    have vt : row[E_REQ]!.hasSort .int := by
      rw [getElem!_pos row E_REQ hreq]
      simpa [E_REQ, E_TERM] using typed E_REQ hreq
    rw [intOfSort vt] at v
    refine Builds.bind (m := eqK ts[E_REQ]! 0) (buildEqK wf v 0) ?_
    intro mid req wm em vreq
    have hcfg := (h.extract E_CFG_START (E_RC_START c.n)).extends em
    have hsz : (row.extract E_CFG_START (E_RC_START c.n)).size = c.n := by
      simp [Array.size_extract, sz, E_RC_START]
    have ht (i : Nat) (hi : i < (row.extract E_CFG_START (E_RC_START c.n)).size) :
        (row.extract E_CFG_START (E_RC_START c.n))[i].hasSort .bool := by
      rw [Array.getElem_extract]
      have h := typed (E_CFG_START + i) (by
        rw [hsz] at hi
        rw [sz]
        simp only [E_RC_START]
        omega)
      have diff : ¬(E_CFG_START + i = E_TERM ∨ E_CFG_START + i = E_REQ) := by
        simp only [E_CFG_START, E_TERM, E_REQ]
        omega
      rwa [ite_eq_right diff] at h
    refine Builds.bind (m := SSet.eqS (ts.extract E_CFG_START (E_RC_START c.n)) (c.bitsOf bootstrap))
      (RowWires.matches wm hcfg ht c bootstrap hsz) ?_
    intro out cfg wo eo vcfg
    exact buildAnd wo (vreq.extends eo) vcfg
  · exact Builds.pure wf (wireBool ir assign true)

private def rootBit (c : Ctx) (bootstrap : Finset NodeID) (row : Array IrVal) (len : Nat)
    : Bool :=
  !decide ((0 : Int) < len)
  || (row[E_TERM]!.asInt == (Model.BOOTSTRAP_TERM : Int)
      && !row[E_SIG]!.asBool
      && row[E_HAS_CFG]!.asBool
      && !(row.extract (E_RC_START c.n) row.size).any IrVal.asBool
      && knownBit c bootstrap row)

private theorem buildRootBody {ir : Ir} {assign : Nat → IrVal} {ts : SSet}
    {row : Array IrVal} {l : SList} {known : Tm} {len : Nat} (wf : IrWF ir) (c : Ctx)
    (bootstrap : Finset NodeID) (h : RowWires assign row ir ts)
    (sz : row.size = E_RC_START c.n + c.n)
    (typ
      : ∀ i (hi : i < row.size),
          row[i].hasSort (if i = E_TERM ∨ i = E_REQ then .int else .bool))
    (hl : Wire assign (fun _ => .int len) ir l.len)
    (hk : Wire assign (fun _ => .bool (knownBit c bootstrap row)) ir known)
    : Builds ir (rootBody c l ts known)
        (Wire assign fun _ => .bool (rootBit c bootstrap row len)) := by
  unfold rootBody
  have hne := buildLt wf (wireInt ir assign 0) hl
  have hn (env : Nat → IrVal) :=
    lt_notInput (assign := assign) (env := env) (a := .int 0) wf trivial hl.1
  have hg : Builds ir (lt (.int 0) l.len) (fun out t =>
      Wire assign (fun _ => .bool (decide ((0 : Int) < len))) out t ∧
      ∀ env, NotInput out assign env t) :=
    ⟨hne.1, hne.2.1, hne.2.2, fun env => (hn env).2.2⟩
  refine Builds.bind (m := lt (.int 0) l.len) hg ?_
  intro rne bne wne ene ⟨vne, good⟩
  have field (i : Nat) (hi : i < row.size) :
      row[i]!.hasSort (if i = E_TERM ∨ i = E_REQ then .int else .bool) := by
    rw [getElem!_pos row i hi]
    exact typ i hi
  have hterm : E_TERM < row.size := by rw [sz]; simp only [E_TERM, E_RC_START, E_CFG_START]; omega
  have hsig : E_SIG < row.size := by rw [sz]; simp only [E_SIG, E_RC_START, E_CFG_START]; omega
  have hcfg : E_HAS_CFG < row.size := by rw [sz]; simp only [E_HAS_CFG, E_RC_START, E_CFG_START]; omega
  have vt := ((h.extends ene).bang E_TERM hterm).1
  have hs : row[E_TERM]!.hasSort .int := by simpa [E_TERM, E_REQ] using field E_TERM hterm
  rw [intOfSort hs] at vt
  refine Builds.bind (m := eqK ts[E_TERM]! Model.BOOTSTRAP_TERM)
    (buildEqK wne vt Model.BOOTSTRAP_TERM) ?_
  intro rt bt wt et bterm
  have e := ene.trans et
  obtain ⟨vsig, osig⟩ := (h.extends e).bang E_SIG hsig
  have ss : row[E_SIG]!.hasSort .bool := by simpa [E_SIG, E_TERM, E_REQ] using field E_SIG hsig
  rw [boolOfSort ss] at vsig
  refine Builds.bind (m := notT ts[E_SIG]!) (buildNot wt vsig
    (osig.notInput (show Op.select ≠ .not from nofun) assign)) ?_
  intro rs bs ws es bsig
  have sr : ts.size = row.size := h.choose
  let rcs : SSet := ts.extract (E_RC_START c.n) ts.size
  let rc := row.extract (E_RC_START c.n) row.size
  have href : RowWires assign rc rs rcs := by
    change RowWires assign rc rs (ts.extract (E_RC_START c.n) ts.size)
    rw [sr]
    exact ((h.extends (e.trans es)).extract _ _)
  have rcSort (i : Nat) (hi : i < rc.size) : rc[i].hasSort .bool := by
    change (row.extract (E_RC_START c.n) row.size)[i].hasSort .bool
    rw [Array.getElem_extract]
    have hs := typ (E_RC_START c.n + i) (by
      change i < (row.extract (E_RC_START c.n) row.size).size at hi
      simp only [Array.size_extract, Nat.min_self] at hi
      omega)
    have hd : ¬(E_RC_START c.n + i = E_TERM ∨ E_RC_START c.n + i = E_REQ) := by
      simp only [E_RC_START, E_CFG_START, E_TERM, E_REQ]
      omega
    rwa [ite_eq_right hd] at hs
  refine Builds.bind (m := rcs.nonempty) (RowWires.orBits ws href rcSort) ?_
  intro rn empty wn en ⟨vr, gr⟩
  refine Builds.bind (m := notT empty) (buildNot wn vr gr) ?_
  intro rr br wr er vrc
  have last := es.trans (en.trans er)
  have total := e.trans last
  have vcfg := ((h.extends total).bang E_HAS_CFG hcfg).1
  have sc : row[E_HAS_CFG]!.hasSort .bool := by
    simpa [E_HAS_CFG, E_TERM, E_REQ] using field E_HAS_CFG hcfg
  rw [boolOfSort sc] at vcfg
  let bits := [(bt, fun _ : Nat → IrVal => row[E_TERM]!.asInt == (Model.BOOTSTRAP_TERM : Int)),
    (bs, fun _ => !row[E_SIG]!.asBool), (ts[E_HAS_CFG]!, fun _ => row[E_HAS_CFG]!.asBool),
    (br, fun _ => !rc.any IrVal.asBool), (known, fun _ => knownBit c bootstrap row)]
  have hbits : ∀ q ∈ bits, Wire assign (fun env => .bool (q.2 env)) rr q.1 := by
    intro q hq
    simp only [bits, List.mem_cons, List.not_mem_nil, or_false] at hq
    rcases hq with rfl | rfl | rfl | rfl | rfl
    · exact bterm.extends last
    · exact bsig.extends (en.trans er)
    · exact vcfg
    · exact vrc
    · exact hk.extends total
  refine Builds.bind (m := andL [bt, bs, ts[E_HAS_CFG]!, br, known])
    (buildAnds wr bits hbits) ?_
  intro ro body wo eo vb
  let tail := et.trans (last.trans eo)
  have g : ∀ env, NotInput ro assign env bne := fun env => (good env).extends wne tail vne.1
  have hv := buildImplies wo (vne.extends tail) vb g
  simpa only [rootBit, rc, bits, List.all_cons, List.all_nil, Bool.and_true,
    Bool.and_assoc]
    using hv

private theorem mem_decodeSet (n : Nat) (bit : Nat → Bool) (i : Nat)
    : i ∈ decodeSet n bit ↔ i < n ∧ bit i = true := by
  simp [decodeSet, CCF.Finset.mem_ofList]

private theorem rootSlices (n : Nat) (row : Array IrVal)
    (sz : row.size = E_RC_START n + n)
    : ((row.extract (E_RC_START n) row.size).any IrVal.asBool = false
        ↔ decodeSet n (fun i => row[E_RC_START n + i]!.asBool) = ∅)
      ∧ ∀ bootstrap : Finset NodeID,
          (∀ i ∈ bootstrap, i < n)
          → ((List.range n).all
                  (fun i =>
                    (row.extract E_CFG_START (E_RC_START n))[i]!.asBool
                    == decide (i ∈ bootstrap))
                = true
              ↔ decodeSet n (fun i => row[E_CFG_START + i]!.asBool) = bootstrap) := by
  constructor
  · have hs : (row.extract (E_RC_START n) row.size).size = n := by simp [Array.size_extract, sz]
    have vals (i : Nat) (hi : i < n) :
        (row.extract (E_RC_START n) row.size)[i]'(hs.symm ▸ hi) = row[E_RC_START n + i]! := by
      rw [Array.getElem_extract, getElem!_pos row _ (by omega)]
    have any : (row.extract (E_RC_START n) row.size).any IrVal.asBool = true ↔
        ∃ i, i ∈ decodeSet n (fun i => row[E_RC_START n + i]!.asBool) := by
      simp only [Array.any_eq_true, mem_decodeSet]
      exact ⟨fun ⟨i, hi, h⟩ => ⟨i, hs ▸ hi, by simpa only [vals i (hs ▸ hi)] using h⟩,
        fun ⟨i, hi, h⟩ => ⟨i, hs.symm ▸ hi, by simpa only [vals i hi] using h⟩⟩
    rw [← Bool.not_eq_true, not_congr any]
    constructor
    · intro h
      apply CCF.Finset.ext
      intro i
      have h' : i ∉ decodeSet n (fun i => row[E_RC_START n + i]!.asBool) :=
        fun hi => h ⟨i, hi⟩
      simp [h']
    · intro h
      rw [h]
      simp
  · intro bootstrap hb
    have ss : (row.extract E_CFG_START (E_RC_START n)).size = n := by
      simp [Array.size_extract, sz, E_RC_START]
    have vals (i : Nat) (hi : i < n) :
        (row.extract E_CFG_START (E_RC_START n))[i]! = row[E_CFG_START + i]! := by
      have hrow : E_CFG_START + i < row.size := by
        simp only [sz, E_RC_START]
        omega
      rw [getElem!_pos (row.extract E_CFG_START (E_RC_START n)) i (ss.symm ▸ hi),
        Array.getElem_extract, getElem!_pos row _ hrow]
    simp only [List.all_eq_true, List.mem_range, beq_iff_eq]
    constructor
    · intro h
      apply CCF.Finset.ext
      intro i
      rw [mem_decodeSet]
      by_cases hi : i < n
      · simpa only [hi, true_and, vals i hi, decide_eq_true_eq]
          using (show (row[E_CFG_START + i]!).asBool = true ↔ i ∈ bootstrap by
            rw [← decide_eq_true_eq (p := i ∈ bootstrap), ← vals i hi, h i hi])
      · have hn : i ∉ bootstrap := fun hmem => hi (hb i hmem)
        simp [hi, hn]
    · intro h i hi
      rw [vals i hi]
      apply Bool.eq_iff_iff.mpr
      rw [decide_eq_true_eq, ← h, mem_decodeSet, and_iff_right hi]

private theorem masked_request {n : Nat} {row : Array IrVal} (h : EntryMasked n row)
    : row[E_REQ]!
      = .int
          (match (decodeEntry n row).content with
            | .signature => 0
            | .transaction id _ => id) := by
  refine (congrArg (fun r : Array IrVal => r[E_REQ]!) h.symm).trans ?_
  unfold entryFields
  rw [getElem!_pos _ _ (by simp [E_REQ]; omega),
    Array.getElem_append_left (by simp [E_REQ]; omega),
    Array.getElem_append_left (by simp [E_REQ])]
  cases (decodeEntry n row).content <;> rfl

private theorem rooted_cons_iff (n : Nat) (bootstrap : Finset NodeID) (row : Array IrVal)
    (tail : List Entry) (sz : row.size = E_RC_START n + n) (hm : EntryMasked n row)
    (hb : ∀ i ∈ bootstrap, i < n) {len : Nat} (hlen : 0 < len)
    : rootBit ⟨n⟩ bootstrap row len = true
      ↔ Rooted bootstrap (decodeEntry n row :: tail) := by
  have hr := rootSlices n row sz
  have ht := congrArg IrVal.asInt (masked_term hm)
  have nz : (0 : Int) < (len : Int) := by omega
  let cfg := decodeSet n (fun i => row[E_CFG_START + i]!.asBool)
  let rc := decodeSet n (fun i => row[E_RC_START n + i]!.asBool)
  have hbCfg := hr.2 bootstrap hb
  cases hsig : row[E_SIG]!.asBool
  · have hcnt : (decodeEntry n row).content =
        .transaction row[E_REQ]!.asInt.toNat
          ⟨if row[E_HAS_CFG]!.asBool then some cfg else none, rc⟩ := by
      simp [decodeEntry, hsig, cfg, rc]
    have hv := congrArg IrVal.asInt (masked_request hm)
    rw [hcnt] at hv
    have hn : row[E_REQ]!.asInt = 0 ↔ row[E_REQ]!.asInt.toNat = 0 := by
      change row[E_REQ]!.asInt = (row[E_REQ]!.asInt.toNat : Int) at hv
      omega
    change (rootBit ⟨n⟩ bootstrap row len = true ↔ match (decodeEntry n row).content with
      | .signature => False
      | .transaction req m =>
        (decodeEntry n row).term = Model.BOOTSTRAP_TERM ∧
        m.configuration.isSome = true ∧ m.retirementConfirmations = ∅ ∧
        (bootstrap.Nonempty → req = 0 ∧ m.configuration = some bootstrap))
    rw [hcnt]
    change (rootBit ⟨n⟩ bootstrap row len = true ↔
      (decodeEntry n row).term = Model.BOOTSTRAP_TERM ∧
      (if row[E_HAS_CFG]!.asBool then some cfg else none).isSome = true ∧
      rc = ∅ ∧ (bootstrap.Nonempty →
        row[E_REQ]!.asInt.toNat = 0 ∧
        (if row[E_HAS_CFG]!.asBool then some cfg else none) = some bootstrap))
    have term : (row[E_TERM]!.asInt == (Model.BOOTSTRAP_TERM : Int)) = true ↔
        (decodeEntry n row).term = Model.BOOTSTRAP_TERM := by
      rw [beq_iff_eq]
      change row[E_TERM]!.asInt = (_ : Int) at ht
      rw [ht, IrVal.asInt, Int.ofNat_inj]
    cases hcfg : row[E_HAS_CFG]!.asBool
    · simp [rootBit, hsig, hcfg, Nat.ne_of_gt hlen]
    · by_cases h : bootstrap.Nonempty
      · simp only [rootBit, knownBit, h, ite_true, nz, decide_true, Bool.not_true, Bool.false_or,
          hsig, Bool.not_false, Bool.and_true, hcfg, Bool.and_eq_true, term, Bool.not_eq_true',
          hr.1, hn, beq_iff_eq, hbCfg, Option.isSome_some, Option.some.injEq, true_and,
          forall_const, and_assoc]
        rfl
      · simp only [rootBit, knownBit, h, ite_false, nz, decide_true, Bool.not_true, Bool.false_or,
          hsig, Bool.not_false, Bool.and_true, hcfg, ite_true, Bool.and_eq_true, term, Bool.not_eq_true',
          hr.1, Option.isSome_some, Option.some.injEq, true_and, false_implies, and_true]
        rfl
  · have hcnt : (decodeEntry n row).content = .signature := by simp [decodeEntry, hsig]
    change (rootBit ⟨n⟩ bootstrap row len = true ↔ match (decodeEntry n row).content with
      | .signature => False
      | .transaction req m =>
        (decodeEntry n row).term = Model.BOOTSTRAP_TERM ∧
        m.configuration.isSome = true ∧ m.retirementConfirmations = ∅ ∧
        (bootstrap.Nonempty → req = 0 ∧ m.configuration = some bootstrap))
    rw [hcnt]
    simp [rootBit, hsig, Nat.ne_of_gt hlen]

private theorem root_exact {ir : Ir} {assign : Nat → IrVal} {n self : Nat} {s : SNode}
    (wf : CutIrWF ir) (scope : NodeScoped ir assign s)
    (enc : NodeEncodedWell ir assign n s) (storage : LogBackingSorted ir assign s.log)
    (bootstrap : Finset NodeID) (hb : ∀ i ∈ bootstrap, i < n)
    : Exact ir assign
        (rootExpr ⟨n⟩ bootstrap s.log
          >>= fun t => Gen.require t (nodeDesc self "rooted_logs"))
        (Rooted bootstrap (decodeNode ir assign n s).log) := by
  let c : Ctx := ⟨n⟩
  let row := logFields ir assign s.log 0
  let len := (evalClosed ir assign s.log.len).asInt.toNat
  let bit := rootBit c bootstrap row len
  have hs : row.size = E_RC_START n + n := by simpa [row, logFields] using enc.log.size
  have htype (i : Nat) (hi : i < row.size) :
      row[i].hasSort (if i = E_TERM ∨ i = E_REQ then .int else .bool) := by
    have hidx : i < s.log.arrs.size := by simpa [row, logFields] using hi
    have h := storage i hidx
    have eq : row[i] = (evalClosed ir assign s.log.arrs[i]).apply
        ((evalClosed ir assign s.log.off).asInt + (0 : Nat)) := by
      rw [← getElem!_pos row i hi]
      exact fields_index ir assign s.log _ i hidx
    rw [eq]
    rw [getElem!_pos s.log.arrs i hidx] at h
    exact sort_apply h _
  have hv : Builds ir (rootExpr c bootstrap s.log) (Wire assign fun _ => .bool bit) := by
    unfold rootExpr
    have hoff := enc.log.off
    unfold IntAtLeast at hoff
    obtain ⟨off, he, _⟩ := hoff
    refine Builds.bind (m := s.log.get (.int 0))
      (buildLogGet wf.dag scope.logOff he (wireInt ir assign 0) (fun _ ha => scope.logArr ha)) ?_
    intro rrow ts wrow erow hrow
    refine Builds.bind (m := rootKnown c bootstrap ts)
      (buildRootKnown wrow c bootstrap hrow hs htype) ?_
    intro rknown known wknown eknown hknown
    exact buildRootBody wknown c bootstrap (hrow.extends eknown) hs htype
      ((scope.logLen.natWire enc.log.len).extends (erow.trans eknown)) hknown
  have frame : Framed (rootExpr c bootstrap s.log) := by
    unfold rootExpr
    refine (Framed.logGet _ _).bind fun root => Framed.bind (m := rootKnown c bootstrap root) ?_ ?_
    · unfold rootKnown
      split
      · exact (Framed.eqK _ _).bind fun req =>
          (Framed.eqFields _ _).bind fun cfg => Framed.andL [req, cfg]
      · exact Framed.pure _
    · intro known
      unfold rootBody
      exact (Framed.lt _ _).bind fun p =>
        (Framed.eqK _ _).bind fun term =>
          (Framed.notT _).bind fun sig =>
            (Framed.orL (root.extract (E_RC_START n) root.size).toList).bind fun rc =>
              (Framed.notT rc).bind fun empty =>
                (Framed.andL [term, sig, root[E_HAS_CFG]!, empty, known]).bind
                  (Framed.impliesT p)
  have hp : bit = true ↔ Rooted bootstrap (decodeLog ir assign n s.log) := by
    have lenEq : (decodeLog ir assign n s.log).length = len := decodeLog_length _ _ _ _
    cases he : decodeLog ir assign n s.log with
    | nil =>
        have hlen : len = 0 := by
          rw [he] at lenEq
          exact lenEq.symm
        simp [bit, rootBit, Rooted, hlen]
    | cons hd tail =>
        have hlen : 0 < len := by rw [he] at lenEq; rw [← lenEq]; simp
        have hh := congrArg (fun log : List Entry => log[0]?) he
        have hlen' : 0 < (decodeLog ir assign n s.log).length := by
          simpa only [decodeLog_length] using hlen
        have hhd : decodeEntry n row = hd := by
          rw [List.getElem?_eq_getElem hlen'] at hh
          simpa [decodeLog, row] using hh
        rw [← hhd]
        exact rooted_cons_iff n bootstrap row tail hs (enc.log.entries 0 hlen) hb hlen
  change Exact ir assign (rootExpr c bootstrap s.log >>= fun t => Gen.require t (nodeDesc self "rooted_logs"))
    (Rooted bootstrap (decodeLog ir assign n s.log))
  with_reducible exact (@Exact.requireWire ir assign _ bit wf frame hv _).iff hp

private theorem NodeScoped.eval_eq {ir out : Ir} {assign : Nat → IrVal} {s : SNode}
    (h : NodeScoped ir assign s) (ext : IrExtends ir out) (t : Tm) (ht : t ∈ nodeTerms s)
    : evalClosed out assign t = evalClosed ir assign t :=
  evalTm_extends ext assign env0 t (h _ ht).1

private theorem scopedArray {ir : Ir} {assign : Nat → IrVal} {s : SNode} {arr : Array Tm}
    (scope : NodeScoped ir assign s) (h : ∀ t ∈ arr, t ∈ nodeTerms s) (i : Nat)
    : BinderClosed ir assign arr[i]! := by
  by_cases hi : i < arr.size
  · rw [getElem!_pos arr i hi]
    exact scope _ (h _ (Array.getElem_mem hi))
  · rw [getElem!_neg arr i hi]
    change BinderClosed ir assign (.int 0)
    exact ⟨trivial, fun env =>
      (Denotes.int ir assign env 0).2.trans (Denotes.int ir assign env0 0).2.symm⟩

theorem NodeEncodedWell.extends {ir out : Ir} {assign : Nat → IrVal} {n : Nat} {s : SNode}
    (h : NodeEncodedWell ir assign n s) (scope : NodeScoped ir assign s)
    (ext : IrExtends ir out)
    : NodeEncodedWell out assign n s := by
  have he := scope.eval_eq ext
  have array (arr : Array Tm) (h : ∀ t ∈ arr, t ∈ nodeTerms s) (i : Nat) :
      evalClosed out assign arr[i]! = evalClosed ir assign arr[i]! :=
    evalTm_extends ext assign env0 _ (scopedArray scope h i).1
  refine ⟨?_, ?_, h.log.extends ext scope.logOff.1 scope.logLen.1
    (fun _ hm => (scope.logArr hm).1), ?_, ?_, ?_, ?_, ?_,
    h.sentSize, h.miSize, h.votesSize, h.pvSize, ?_, ?_, ?_, ?_⟩
  · rw [he s.role (by simp [nodeTerms])]; exact h.role
  · rw [he s.ct (by simp [nodeTerms])]; exact h.ct
  · rw [he s.ci (by simp [nodeTerms])]; exact h.ci
  · rw [he s.vf (by simp [nodeTerms])]; exact h.vf
  · rw [he s.rci (by simp [nodeTerms])]; exact h.rci
  · rw [he s.nf (by simp [nodeTerms])]; exact h.nf
  · rw [he s.pk (by simp [nodeTerms])]; exact h.pk
  · intro i hi; rw [array s.sent (by intro t hm; simp [nodeTerms, hm]) i]; exact h.sent i hi
  · intro i hi; rw [array s.mi (by intro t hm; simp [nodeTerms, hm]) i]; exact h.mi i hi
  · intro i hi; rw [array s.votes (by intro t hm; simp [nodeTerms, hm]) i]; exact h.votes i hi
  · intro i hi; rw [array s.pv (by intro t hm; simp [nodeTerms, hm]) i]; exact h.pv i hi

theorem decodeNode_extends {ir out : Ir} {assign : Nat → IrVal} {n : Nat} {s : SNode}
    (h : NodeScoped ir assign s) (ext : IrExtends ir out)
    : decodeNode out assign n s = decodeNode ir assign n s := by
  have he := h.eval_eq ext
  have vote (arr : Array Tm) (hm : ∀ t ∈ arr, t ∈ nodeTerms s) (i : Nat) :
      (evalClosed out assign arr[i]!).asBool = (evalClosed ir assign arr[i]!).asBool :=
    congrArg IrVal.asBool (evalTm_extends ext assign env0 _ (scopedArray h hm i).1)
  have peer (arr : Array Tm) (hm : ∀ t ∈ arr, t ∈ nodeTerms s) (i : Nat) :
      (arr[i]?.map fun t => (evalClosed out assign t).asInt.toNat).getD 0 =
      (arr[i]?.map fun t => (evalClosed ir assign t).asInt.toNat).getD 0 := by
    by_cases hi : i < arr.size
    · simp [Array.getElem?_eq_getElem hi, he _ (hm _ (Array.getElem_mem hi))]
    · simp [Array.getElem?_eq_none (Nat.le_of_not_gt hi)]
  have vl : LogClosed ir s.log := by
    intro t ht
    exact (h t (by simp [nodeTerms, ht])).1
  have hl := decodeLog_extend_assign (assign := assign) (assign' := assign) ext
    (fun _ _ => rfl) n s.log vl
  unfold decodeNode
  simp only [he s.role (by simp [nodeTerms]), he s.ct (by simp [nodeTerms]),
    he s.ci (by simp [nodeTerms]), he s.nf (by simp [nodeTerms]),
    he s.vf (by simp [nodeTerms]), he s.pk (by simp [nodeTerms]), he s.rci (by simp [nodeTerms]), hl,
    funext (peer s.sent (by intro t hm; simp [nodeTerms, hm])),
    funext (peer s.mi (by intro t hm; simp [nodeTerms, hm])),
    funext (vote s.votes (by intro t hm; simp [nodeTerms, hm])),
    funext (vote s.pv (by intro t hm; simp [nodeTerms, hm]))]

private def nodeParts (n : Nat) (bootstrap : Finset NodeID) (self : Nat) (s : SNode)
    : List (GM Unit) :=
  [
    frontierExpr s >>= fun t => Gen.require t (nodeDesc self "commit_frontier"),
    s.log.all (fun e => le e[E_TERM]! s.ct)
    >>= fun t => Gen.require t (nodeDesc self "terms_bounded"),
    sortedExpr s.log >>= fun t => Gen.require t (nodeDesc self "terms_sorted"),
    (do
      let idle ← idleExpr s
      Gen.require (← activeExpr idle s) (nodeDesc self "active_term")),
    candidateExpr self s
    >>= fun t => Gen.require t (nodeDesc self "candidate_invariants"),
    leaderExpr s >>= fun t => Gen.require t (nodeDesc self "leader_invariants"),
    rootExpr ⟨n⟩ bootstrap s.log >>= fun t => Gen.require t (nodeDesc self "rooted_logs")
  ]

private def nodePredicates (bootstrap : Finset NodeID) (self : Nat) (s : NodeState)
    : List Prop :=
  [
    s.commitIndex ≤ s.log.length
    ∧ (s.commitIndex = 0 ∨ Model.Node.isSignatureAt s.log s.commitIndex = true),
    ∀ e ∈ s.log, e.term ≤ s.currentTerm,
    ∀ (a b : Entry), (a, b) ∈ s.log.zip s.log.tail → a.term ≤ b.term,
    s.role ≠ .none
    → ¬(s.role = .follower ∧ s.currentTerm = 0 ∧ s.log = [])
    → Model.BOOTSTRAP_TERM ≤ s.currentTerm,
    s.role = .candidate
    → 3 ≤ s.currentTerm
      ∧ s.votedFor = some self
      ∧ self ∈ s.votesGranted
      ∧ ∀ e ∈ s.log, e.term < s.currentTerm,
    s.role = .primary → s.log ≠ [] ∧ s.primaryKnown = true,
    Rooted bootstrap s.log
  ]

private inductive ExactParts (ir : Ir) (assign : Nat → IrVal)
    : List (GM Unit) → List Prop → Prop
  | nil : ExactParts ir assign [] []
  | cons {m : GM Unit} {p : Prop} {ms : List (GM Unit)} {ps : List Prop}
    (head : ∀ mid, CutIrWF mid → IrExtends ir mid → Exact mid assign m p)
    (tail : ExactParts ir assign ms ps)
    : ExactParts ir assign (m :: ms) (p :: ps)

private def joinParts : List (GM Unit) → GM Unit
  | [] => pure ()
  | m :: ms => m >>= fun _ => joinParts ms

private def joinPredicates : List Prop → Prop
  | [] => True
  | p :: ps => p ∧ joinPredicates ps

private theorem ExactParts.build {ir : Ir} {assign : Nat → IrVal} {ms : List (GM Unit)}
    {ps : List Prop} (h : ExactParts ir assign ms ps) (mid : Ir) (wf : CutIrWF mid)
    (ext : IrExtends ir mid)
    : Exact mid assign (joinParts ms) (joinPredicates ps) := by
  induction h generalizing mid with
  | nil =>
      exact ⟨wf, IrExtends.refl mid, ⟨fun h => ⟨h, trivial⟩, And.left⟩⟩
  | cons h _ ih => exact (h mid wf ext).then fun out wo eo => ih out wo (ext.trans eo)

set_option maxHeartbeats 600000 in
private theorem nodeParts_eq (n : Nat) (bootstrap : Finset NodeID) (self : Nat)
    (s : SNode)
    : joinParts (nodeParts n bootstrap self s)
      = Consensus.MidTrace.InitInvariant.constrainNode ⟨n⟩ bootstrap self s := by
  have last (m : GM Unit) : (m >>= fun _ => pure ()) = m := by
    have h : (fun _ : Unit => pure () : Unit → GM Unit) = pure := by funext u; cases u; rfl
    rw [h, bind_pure]
  by_cases hb : bootstrap.Nonempty <;>
    simp only [joinParts, nodeParts, frontierExpr, sortedExpr, idleExpr, activeExpr, candidateExpr,
      leaderExpr, rootExpr, rootKnown, rootBody, Consensus.MidTrace.InitInvariant.constrainNode,
      last, hb, ite_true, ite_false, bind_assoc, nodeDesc]

private theorem nodePredicates_iff (bootstrap : Finset NodeID) (self : Nat)
    (s : NodeState)
    : joinPredicates (nodePredicates bootstrap self s) ↔ NodeChecks bootstrap self s := by
  simp only [nodePredicates, joinPredicates, and_true]
  exact ⟨fun ⟨a,b,c,d,e,f,g⟩ => ⟨a,b,c,d,e,f,g⟩,
    fun ⟨a,b,c,d,e,f,g⟩ => ⟨a,b,c,d,e,f,g⟩⟩

/-- Every generated node requirement, including the guarded genesis fields,
matches its concrete check. Existing commands remain scoped. -/
theorem constrainNode_iff (ir : Ir) (assign : Nat → IrVal) (n self : Nat)
    (bootstrap : Finset NodeID) (s : SNode)
    (wf : CutIrWF ir) (scope : NodeScoped ir assign s)
    (encoded : NodeEncodedWell ir assign n s) (backing : LogBackingSorted ir assign s.log)
    (hself : self < n) (hb : ∀ i ∈ bootstrap, i < n)
    : let out :=
        ((Consensus.MidTrace.InitInvariant.constrainNode ⟨n⟩ bootstrap self s).run ir).2
      CutIrWF out
      ∧ IrExtends ir out
      ∧ (IrModels out assign
          ↔ IrModels ir assign
            ∧ checkNode bootstrap self (decodeNode ir assign n s) = .ok ()) := by
  change Exact ir assign
    (Consensus.MidTrace.InitInvariant.constrainNode ⟨n⟩ bootstrap self s)
    (checkNode bootstrap self (decodeNode ir assign n s) = .ok ())
  let state : NodeState := decodeNode ir assign n s
  have h : ExactParts ir assign (nodeParts n bootstrap self s) (nodePredicates bootstrap self state) := by
    unfold nodeParts nodePredicates
    have hs (r : Ir) (ext : IrExtends ir r) := scope.extends ext
    have he (r : Ir) (ext : IrExtends ir r) := encoded.extends scope ext
    have hr (r : Ir) (ext : IrExtends ir r) := backing.extends ext (fun _ hm => (scope.logArr hm).1)
    have hd (r : Ir) (ext : IrExtends ir r) : decodeNode r assign n s = state := decodeNode_extends scope ext
    refine .cons ?_ (.cons ?_ (.cons ?_ (.cons ?_ (.cons ?_ (.cons ?_ (.cons ?_ .nil))))))
    · intro r wr ext; rw [← hd r ext]; exact frontier_exact wr (hs r ext) (he r ext) (hr r ext)
    · intro r wr ext; rw [← hd r ext]; exact bounded_exact wr (hs r ext) (he r ext) (hr r ext)
    · intro r wr ext; rw [← hd r ext]; exact sorted_exact wr (hs r ext) (he r ext) (hr r ext)
    · intro r wr ext; rw [← hd r ext]; exact active_exact wr (hs r ext) (he r ext)
    · intro r wr ext; rw [← hd r ext]; exact candidate_exact wr (hs r ext) (he r ext) (hr r ext) hself
    · intro r wr ext; rw [← hd r ext]; exact leader_exact wr (hs r ext) (he r ext)
    · intro r wr ext; rw [← hd r ext]; exact root_exact wr (hs r ext) (he r ext) (hr r ext) bootstrap hb
  have he := h.build ir wf (IrExtends.refl ir)
  rw [nodeParts_eq] at he
  with_reducible
    exact he.iff
      ((nodePredicates_iff bootstrap self state).trans (checkNode_iff bootstrap self state).symm)

private def messageClause (src dst : Nat) (present : Tm) (action : GM Tm) : GM Unit := do
  let t ← action
  Gen.require (← impliesT present t) s!"message_invariants: {src} -> {dst}"

private theorem messageClause_exact {ir : Ir} {assign : Nat → IrVal} {present : Tm}
    {action : GM Tm} {src dst : Nat} {has b : Bool} (wf : CutIrWF ir)
    (hp : Wire assign (fun _ => .bool has) ir present)
    (gp : ∀ env, NotInput ir assign env present)
    (frame : Framed action) (ex : Builds ir action (Wire assign fun _ => .bool b))
    : Exact ir assign (messageClause src dst present action) (has = true → b = true) := by
  unfold messageClause
  let act : GM Tm := action >>= impliesT present
  have f : Framed act := frame.bind (Framed.impliesT present)
  have h : Builds ir act (Wire assign fun _ => .bool (!has || b)) := by
    change Builds ir (action >>= impliesT present) _
    exact ex.bind fun mid _ wm ext v =>
      buildImplies wm (hp.extends ext) v (fun env => (gp env).extends wf.dag ext hp.1)
  have hr := @Exact.requireWire ir assign act (!has || b) wf f h
    s!"message_invariants: {src} -> {dst}"
  have hb : (!has || b) = true ↔ has = true → b = true := by cases has <;> simp
  simpa only [act, bind_assoc] using hr.iff hb

private def electionExpr (a b : SNode) : GM Tm := do
  notT (← andL [← eqK a.role ROLE_PRIMARY, ← eqK b.role ROLE_PRIMARY, ← eqT a.ct b.ct])

private theorem andL_notInput {ir : Ir} (wf : IrWF ir) (xs : List Tm)
    (assign env : Nat → IrVal) (hc : BoolTerms ir assign env xs)
    (good : ∀ t ∈ xs, NotInput ir assign env t)
    : Builds ir (andL xs) (fun out t => NotInput out assign env t) := by
  have ho : (andL xs).run ir = (buildLogic true xs).run ir := by
    have hs : andStep = logicStep true := by
      funext t ps
      cases t with
      | bool b => cases b <;> rfl
      | _ => simp only [andStep, logicStep]; congr 1 <;> split <;> rfl
    unfold andL buildLogic logicTail
    apply congrArg (fun m : GM Tm => m.run ir)
    apply GenLib.bind_congr
    · apply congrArg (fun f => forIn xs (none, #[]) f)
      rw [← hs]
      funext t ps
      cases t with
      | bool b => cases b <;> rfl
      | _ => rfl
    · funext r
      obtain ⟨o, ps⟩ := r
      cases o <;> rfl
  rw [Builds.congr ho]
  have step (ys : List Tm) (acc : Array Tm)
      (ha : ∀ t ∈ acc, t ∈ xs) (hy : ∀ t ∈ ys, t ∈ xs) :
      (∀ t, (collectLogic true ys acc).1 = some t → ∃ b, t = .bool b)
      ∧ (∀ t ∈ (collectLogic true ys acc).2, t ∈ xs) := by
    induction ys generalizing acc with
    | nil =>
        refine ⟨by simp [collectLogic], ?_⟩
        exact ha
    | cons t ts ih =>
        have hts : ∀ t ∈ ts, t ∈ xs := fun t ht => hy t (List.mem_cons_of_mem _ ht)
        cases t with
        | bool b =>
            cases b
            · refine ⟨?_, ha⟩
              intro t ht
              have he : .bool false = t := Option.some.inj ht
              exact ⟨false, he.symm⟩
            · exact ih acc ha hts
        | int n | ref n =>
            apply ih _ _ hts
            intro t ht
            split at ht
            · exact ha t ht
            · rcases Array.mem_push.mp ht with h | rfl
              · exact ha t h
              · exact hy _ List.mem_cons_self
  have hr : (buildLogic true xs).run ir =
      (match (collectLogic true xs #[]).1 with
        | some t => pure t
        | none => logicTail true (collectLogic true xs #[]).2 : GM Tm).run ir := by
    rw [buildLogic, GenLib.run_bind, collectLogic_run]
    generalize (collectLogic true xs #[]) = r
    cases r
    rfl
  rw [Builds.congr hr]
  have h := step xs #[] (by simp) (fun _ h => h)
  generalize collectLogic true xs #[] = res at h ⊢
  obtain ⟨o, ps⟩ := res
  cases o with
  | some t =>
      obtain ⟨b, rfl⟩ := h.1 t rfl
      exact Builds.pure wf trivial
  | none =>
      change Builds ir (logicTail true ps) _
      unfold logicTail
      split
      · exact Builds.pure wf trivial
      · rename_i hsize
        have hpos : 0 < ps.size := by omega
        rw [getElem!_pos ps 0 hpos]
        exact Builds.pure wf (good _ (h.2 _ (Array.getElem_mem hpos)))
      · exact (mk_hasOp wf .and ps .bool (fun t ht =>
          (hc t (h.2 t (Array.mem_toList_iff.mp ht))).1)).mono
          (fun _ _ _ _ hv => hv.notInput (show Op.and ≠ .not from nofun) assign env)

private theorem eqGuard {ir : Ir} {assign : Nat → IrVal} {a b : Tm}
    {x y : Int} (wf : IrWF ir)
    (ha : Wire assign (fun _ => .int x) ir a) (hb : Wire assign (fun _ => .int y) ir b)
    : Builds ir (eqT a b)
        (fun out t => Wire assign (fun _ => .bool (x == y)) out t ∧ HasOp .eq out t) :=
  have h := buildEq wf ha hb
  have op := eq_hasOp wf (ha.atEnv env0) (hb.atEnv env0)
  ⟨h.1, h.2.1, h.2.2, op.2.2⟩

private theorem election_exact {ir : Ir} {assign : Nat → IrVal} {n i j : Nat}
    {a b : SNode} (wf : CutIrWF ir) (as : NodeScoped ir assign a)
    (bs : NodeScoped ir assign b) (ae : NodeEncodedWell ir assign n a)
    (be : NodeEncodedWell ir assign n b)
    : Exact ir assign
        (electionExpr a b >>= fun t => Gen.require t s!"nodes {i}, {j}: election_safety")
        (¬((decodeNode ir assign n a).role = .primary
            ∧ (decodeNode ir assign n b).role = .primary
            ∧ (decodeNode ir assign n a).currentTerm
              = (decodeNode ir assign n b).currentTerm)) := by
  obtain ⟨ar, har, alo, ahi⟩ := role_wire as ae
  obtain ⟨br, hbr, blo, bhi⟩ := role_wire bs be
  let aTerm := (evalClosed ir assign a.ct).asInt.toNat
  let bt := (evalClosed ir assign b.ct).asInt.toNat
  let bit := !((ar == ROLE_PRIMARY) && (br == ROLE_PRIMARY) && ((aTerm : Int) == (bt : Int)))
  have hat : Wire assign (fun _ => .int aTerm) ir a.ct := as.ct.natWire ae.ct
  have hbt : Wire assign (fun _ => .int bt) ir b.ct := bs.ct.natWire be.ct
  have hex : Builds ir (electionExpr a b) (Wire assign fun _ => .bool bit) := by
    unfold electionExpr
    refine Builds.bind (m := eqK a.role ROLE_PRIMARY) (buildEqGuard wf.dag har ROLE_PRIMARY) ?_
    intro r1 t1 w1 e1 ⟨v1, o1⟩
    refine Builds.bind (m := eqK b.role ROLE_PRIMARY)
      (buildEqGuard w1 (hbr.extends e1) ROLE_PRIMARY) ?_
    intro r2 t2 w2 e2 ⟨v2, o2⟩
    have total := e1.trans e2
    refine Builds.bind (m := eqT a.ct b.ct) (eqGuard w2 (hat.extends total) (hbt.extends total)) ?_
    intro r3 t3 w3 e3 ⟨v3, o3⟩
    have e13 := e2.trans e3
    have v1' := v1.extends e13
    have v2' := v2.extends e3
    have hx := buildAnd3 w3 v1' v2' v3
    have hy (env : Nat → IrVal) := andL_notInput w3 [t1,t2,t3] assign env (by
      intro t ht
      simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
      rcases ht with rfl | rfl | rfl
      · exact ⟨v1'.1, _, v1'.2 env⟩
      · exact ⟨v2'.1, _, v2'.2 env⟩
      · exact ⟨v3.1, _, v3.2 env⟩) (by
      intro t ht
      simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
      rcases ht with rfl | rfl | rfl
      · exact (o1.extends v1.1 e13).notInput (show Op.eq ≠ .not from nofun) assign env
      · exact (o2.extends v2.1 e3).notInput (show Op.eq ≠ .not from nofun) assign env
      · exact o3.notInput (show Op.eq ≠ .not from nofun) assign env)
    have hh : Builds r3 (andL [t1,t2,t3]) (fun out t =>
      Wire assign (fun _ => .bool ((ar == ROLE_PRIMARY) && (br == ROLE_PRIMARY) &&
        ((aTerm : Int) == (bt : Int)))) out t ∧ ∀ env, NotInput out assign env t) :=
      ⟨hx.1, hx.2.1, hx.2.2, fun env => (hy env).2.2⟩
    exact hh.bind (fun _ _ wo _ ⟨v, g⟩ => buildNot wo v g)
  have frame : Framed (electionExpr a b) :=
    (Framed.eqK _ _).bind fun x =>
      (Framed.eqK _ _).bind fun y =>
        (Framed.eqT _ _).bind fun z => (Framed.andL [x,y,z]).bind Framed.notT
  have har' : (evalClosed ir assign a.role).asInt = ar := congrArg IrVal.asInt (har.2 env0)
  have hbr' : (evalClosed ir assign b.role).asInt = br := congrArg IrVal.asInt (hbr.2 env0)
  have hp : bit = true ↔ ¬((decodeNode ir assign n a).role = .primary ∧
      (decodeNode ir assign n b).role = .primary ∧
      (decodeNode ir assign n a).currentTerm = (decodeNode ir assign n b).currentTerm) := by
    change bit = true ↔ ¬(decodeRole (evalClosed ir assign a.role).asInt = .primary ∧
      decodeRole (evalClosed ir assign b.role).asInt = .primary ∧ aTerm = bt)
    rw [har', hbr']
    simp only [bit, Bool.not_eq_true', ← Bool.not_eq_true, Bool.and_eq_true, beq_iff_eq,
      (role_codes ar alo ahi).2.2.2, (role_codes br blo bhi).2.2.2, Int.ofNat_inj, and_assoc]
  with_reducible exact (@Exact.requireWire ir assign _ bit wf frame hex _).iff hp

private def election (nodes : Array SNode) (i j : Nat) : GM Unit :=
  electionExpr nodes[i]! nodes[j]!
  >>= fun t => Gen.require t s!"nodes {i}, {j}: election_safety"

private theorem exactFor {ir : Ir} {assign : Nat → IrVal} (xs : List Nat)
    {f : Nat → GM Unit} (p : Nat → Prop)
    (wf : CutIrWF ir)
    (h : ∀ i ∈ xs, ∀ mid, CutIrWF mid → IrExtends ir mid → Exact mid assign (f i) (p i))
    : Exact ir assign (forIn xs () fun i _ => do f i; pure (.yield ()))
        (∀ i ∈ xs, p i) := by
  induction xs generalizing ir with
  | nil =>
      exact ⟨wf, IrExtends.refl ir, ⟨fun hm => ⟨hm, by simp⟩, And.left⟩⟩
  | cons i is ih =>
      rw [List.forIn_cons]
      simp only [bind_assoc, pure_bind]
      have hx := (h i List.mem_cons_self ir wf (IrExtends.refl ir)).then fun mid wm ext =>
        ih (ir := mid) wm (fun j hj out wo eo =>
          h j (List.mem_cons_of_mem _ hj) out wo (ext.trans eo))
      exact hx.iff (by simp only [List.forall_mem_cons])

private theorem sharedLoop_eq (n : Nat) (bootstrap : Finset NodeID) (nodes : Array SNode)
    : Consensus.MidTrace.InitInvariant.constrain ⟨n⟩ bootstrap nodes true
      = (forIn (List.range n) ()
          fun i _ => do
            Consensus.MidTrace.InitInvariant.constrainNode ⟨n⟩ bootstrap i nodes[i]!
            forIn (List.range' (i + 1) (n - (i + 1))) ()
              fun j _ => do
                election nodes i j
                pure (.yield ())
            pure (.yield ())) := by
  unfold Consensus.MidTrace.InitInvariant.constrain
  have hl (m : GM Unit) : (m >>= fun _ => pure ()) = m := by
    have h : (fun _ : Unit => pure () : Unit → GM Unit) = pure := by funext u; cases u; rfl
    rw [h, bind_pure]
  simp only [Bool.not_true, Bool.false_and, Bool.false_eq_true, ite_false, pure_bind, Ctx.nodes, hl]
  apply congrArg (forIn (List.range n) ())
  funext i acc
  apply congrArg
    (Bind.bind (Consensus.MidTrace.InitInvariant.constrainNode ⟨n⟩ bootstrap i nodes[i]!))
  funext u
  have rr : [i + 1:n] = (⟨i + 1, n, 1, by decide⟩ : Std.Legacy.Range) := rfl
  rw [rr]
  simp only [Std.Legacy.Range.forIn_eq_forIn_range', Std.Legacy.Range.size,
    Nat.div_one, Nat.add_sub_cancel, election, electionExpr, bind_assoc]

def concreteNodes (ir : Ir) (assign : Nat → IrVal) (n : Nat) (ns : Array SNode)
    : List (NodeID × NodeState) :=
  (List.range n).map fun i => (i, decodeNode ir assign n ns[i]!)

private theorem mem_concreteNodes {ir : Ir} {assign : Nat → IrVal} {n i : Nat}
    {nodes : Array SNode} {s : NodeState}
    : (i, s) ∈ concreteNodes ir assign n nodes
      ↔ i < n ∧ s = decodeNode ir assign n nodes[i]! := by
  simp only [concreteNodes, List.mem_map, List.mem_range, Prod.mk.injEq]
  constructor
  · rintro ⟨j, hj, rfl, rfl⟩
    exact ⟨hj, rfl⟩
  · rintro ⟨hi, rfl⟩
    exact ⟨i, hi, rfl, rfl⟩

/-- In the shared backing layout no new array unknowns are needed. -/
theorem constrain_shared_iff (ir : Ir) (assign : Nat → IrVal) (n : Nat)
    (bootstrap : Finset NodeID) (nodes : Array SNode) (wf : CutIrWF ir)
    (scope : ∀ i < n, NodeScoped ir assign nodes[i]!)
    (enc : ∀ i < n, NodeEncodedWell ir assign n nodes[i]!)
    (backing : ∀ i < n, LogBackingSorted ir assign nodes[i]!.log)
    (hb : ∀ i ∈ bootstrap, i < n)
    (shared
      : ∀ i < n,
        ∀ j < n,
          let a := decodeNode ir assign n nodes[i]!
          let b := decodeNode ir assign n nodes[j]!
          a.log.take (min a.commitIndex b.commitIndex)
          = b.log.take (min a.commitIndex b.commitIndex))
    : let out :=
        ((Consensus.MidTrace.InitInvariant.constrain ⟨n⟩ bootstrap nodes true).run ir).2
      CutIrWF out
      ∧ IrExtends ir out
      ∧ (IrModels out assign
          ↔ IrModels ir assign
            ∧ Consensus.MidTrace.InitInvariant.check bootstrap
                { nodes := concreteNodes ir assign n nodes, network := [] }
              = .ok ()) := by
  let state (i : Nat) := decodeNode ir assign n nodes[i]!
  let safe (i j : Nat) := ¬((state i).role = .primary ∧ (state j).role = .primary ∧
    (state i).currentTerm = (state j).currentTerm)
  let p (i : Nat) := checkNode bootstrap i (state i) = .ok () ∧
    ∀ j ∈ List.range' (i + 1) (n - (i + 1)), safe i j
  let campaign (i : Nat) : GM Unit := do
    Consensus.MidTrace.InitInvariant.constrainNode ⟨n⟩ bootstrap i nodes[i]!
    forIn (List.range' (i + 1) (n - (i + 1))) () fun j _ => do
      election nodes i j
      pure (.yield ())
  have ho : Exact ir assign
      (forIn (List.range n) () fun i _ => do campaign i; pure (.yield ()))
      (∀ i ∈ List.range n, p i) := by
    apply exactFor (f := campaign) _ p wf
    intro i hi mid wm em
    have hi := List.mem_range.mp hi
    have hs (j : Nat) (hj : j < n) (r : Ir) (ext : IrExtends ir r) := (scope j hj).extends ext
    have he (j : Nat) (hj : j < n) (r : Ir) (ext : IrExtends ir r) := (enc j hj).extends (scope j hj) ext
    have hd (j : Nat) (hj : j < n) (r : Ir) (ext : IrExtends ir r) :
        decodeNode r assign n nodes[j]! = state j := decodeNode_extends (scope j hj) ext
    have hback := (backing i hi).extends em (fun _ hm => ((scope i hi).logArr hm).1)
    have hnode : Exact mid assign (Consensus.MidTrace.InitInvariant.constrainNode ⟨n⟩ bootstrap i nodes[i]!)
        (checkNode bootstrap i (state i) = .ok ()) := by
      rw [← hd i hi mid em]
      exact constrainNode_iff mid assign n i bootstrap nodes[i]! wm
        (hs i hi mid em) (he i hi mid em) hback hi hb
    have hnext (out : Ir) (wo : CutIrWF out) (eo : IrExtends mid out) :
        Exact out assign (forIn (List.range' (i + 1) (n - (i + 1))) () fun j _ => do
          election nodes i j
          pure (.yield ())) (∀ j ∈ List.range' (i + 1) (n - (i + 1)), safe i j) := by
      apply exactFor _ (safe i) wo
      intro j hj r wr ex
      obtain ⟨lo, upper⟩ := List.mem_range'_1.mp hj
      have hj' : j < n := by omega
      have e := em.trans (eo.trans ex)
      unfold election safe
      rw [← hd i hi r e, ← hd j hj' r e]
      exact election_exact wr (hs i hi r e) (hs j hj' r e) (he i hi r e) (he j hj' r e)
    exact hnode.then hnext
  have hp : (∀ i ∈ List.range n, p i) ↔
      Consensus.MidTrace.InitInvariant.check bootstrap
        { nodes := concreteNodes ir assign n nodes, network := [] } = .ok () := by
    rw [check_iff]
    simp only [List.not_mem_nil, false_implies, implies_true, and_true, mem_concreteNodes]
    constructor
    · intro h i a ⟨hi, ha⟩
      subst a
      refine ⟨(checkNode_iff _ _ _).mp (h i (List.mem_range.mpr hi)).1, ?_⟩
      intro j b ⟨hj, hb'⟩ hij
      subst b
      change i < j at hij
      change i < n at hi
      change j < n at hj
      have hj' : j ∈ List.range' (i + 1) (n - (i + 1)) := by
        have hlo : i + 1 ≤ j := Nat.succ_le_of_lt hij
        have hhi : j < (i + 1) + (n - (i + 1)) := by
          rw [Nat.add_comm, Nat.sub_add_cancel (Nat.succ_le_of_lt hi)]
          exact hj
        exact List.mem_range'_1.mpr ⟨hlo, hhi⟩
      exact ⟨(h i (List.mem_range.mpr hi)).2 j hj', shared i hi j hj⟩
    · intro h i hi
      have hi' := List.mem_range.mp hi
      have hn := h i (state i) ⟨hi', rfl⟩
      refine ⟨(checkNode_iff _ _ _).mpr hn.1, ?_⟩
      intro j hj
      obtain ⟨lo, hi⟩ := List.mem_range'_1.mp hj
      have hj' : j < n := by omega
      have hlt : i < j := by omega
      exact (hn.2 j (state j) ⟨hj', rfl⟩ hlt).1
  have exactLoop := ho.iff hp
  rw [sharedLoop_eq]
  simpa only [Exact, Checks, campaign, bind_assoc] using exactLoop

private def messageTagGuard (tag : Tm) (code : Int) (flag : Option Tm) (body : GM Tm)
    : GM Tm := do
  let tagged ← eqK tag code
  let guard ←
    (match flag with
      | none => pure tagged
      | some flag => andL [tagged, flag]
      : GM Tm)
  impliesT guard (← body)

private theorem Framed.tagGuard (tag : Tm) (code : Int) (flag : Option Tm)
    (body : GM Tm) (h : Framed body)
    : Framed (messageTagGuard tag code flag body) := by
  unfold messageTagGuard
  apply (Framed.eqK tag code).bind
  intro t
  apply Framed.bind (m := match flag with | none => Pure.pure t | some flag => Gen.andL [t, flag])
  · cases flag
    · exact Framed.pure t
    · exact Framed.andL _
  · intro guard
    exact h.bind (Framed.impliesT guard)

private theorem buildTagGuard {ir : Ir} {assign : Nat → IrVal} {tag : Tm}
    {code value : Int} {flag : Option Tm} {fb b : Bool} {body : GM Tm}
    (wf : IrWF ir) (ht : Wire assign (fun _ => .int value) ir tag)
    (hf
      : match flag with
        | none => fb = true
        | some t =>
            Wire assign (fun _ => .bool fb) ir t ∧ ∀ env, NotInput ir assign env t)
    (hb
      : ∀ mid,
          IrWF mid → IrExtends ir mid → Builds mid body (Wire assign fun _ => .bool b))
    : Builds ir (messageTagGuard tag code flag body)
        (Wire assign fun _ => .bool (!(value == code && fb) || b)) := by
  unfold messageTagGuard
  refine Builds.bind (m := eqK tag code) (buildEqGuard wf ht code) ?_
  intro rtag tagged wt et ⟨vt, ot⟩
  have gt := ot.notInput (show Op.eq ≠ .not from nofun) assign
  have guard : Builds rtag
      (match flag with | none => pure tagged | some flag => andL [tagged, flag])
      (fun out t => Wire assign (fun _ => .bool (value == code && fb)) out t ∧
        ∀ env, NotInput out assign env t) := by
    cases flag with
    | none =>
        have h : fb = true := hf
        subst fb
        exact Builds.pure wt ⟨by simpa only [Bool.and_true] using vt, gt⟩
    | some t =>
        obtain ⟨htf, gtf⟩ := hf
        have htf' := htf.extends et
        have hv := buildAnd wt vt htf'
        have hn (env : Nat → IrVal) := andL_notInput wt [tagged,t] assign env (by
          intro u hu
          simp only [List.mem_cons, List.not_mem_nil, or_false] at hu
          rcases hu with rfl | rfl
          · exact ⟨vt.1, _, vt.2 env⟩
          · exact ⟨htf'.1, _, htf'.2 env⟩) (by
          intro u hu
          simp only [List.mem_cons, List.not_mem_nil, or_false] at hu
          rcases hu with rfl | rfl
          · exact gt env
          · exact (gtf env).extends wf et htf.1)
        exact ⟨hv.1, hv.2.1, hv.2.2, fun env => (hn env).2.2⟩
  refine guard.bind ?_
  intro mid t wm em ⟨hv, hg⟩
  exact (hb mid wm (et.trans em)).bind fun _ _ wo eo vb =>
    buildImplies wo (hv.extends eo) vb (fun env => (hg env).extends wm eo hv.1)

private def boundedTerm (term : Tm) (low : Int) (upper : Option (Bool × Tm)) : GM Tm := do
  let lower ← le (.int low) term
  match upper with
  | none => pure lower
  | some (strict, t) =>
      let b ← (if strict then lt t term else le t term : GM Tm)
      andL [lower, b]

private theorem boundedTerm_framed (term : Tm) (low : Int) (upper : Option (Bool × Tm))
    : Framed (boundedTerm term low upper) := by
  unfold boundedTerm
  apply (Framed.le (.int low) term).bind
  intro t
  cases upper with
  | none => exact Framed.pure t
  | some opt =>
      obtain ⟨strict, x⟩ := opt
      apply Framed.bind (m := if strict then lt x term else le x term)
      · cases strict
        · exact Framed.le _ _
        · exact Framed.lt _ _
      · intro u; exact Framed.andL [t,u]

private theorem buildBoundedTerm {ir : Ir} {assign : Nat → IrVal} {term : Tm}
    {v low x : Int} {upper : Option (Bool × Tm)} {ok : Bool} (wf : IrWF ir)
    (ht : Wire assign (fun _ => .int v) ir term)
    (hb
      : match upper with
        | none => ok = true
        | some (strict, t) =>
            Wire assign (fun _ => .int x) ir t
            ∧ ok = (if strict then decide (x < v) else decide (x ≤ v)))
    : Builds ir (boundedTerm term low upper)
        (Wire assign fun _ => .bool (decide (low ≤ v) && ok)) := by
  unfold boundedTerm
  refine Builds.bind (m := le (.int low) term) (buildLe wf (wireInt ir assign low) ht) ?_
  intro mid lo wm em vlo
  cases upper with
  | none =>
      have h : ok = true := hb
      subst ok
      exact Builds.pure wm (by simpa only [Bool.and_true] using vlo)
  | some opt =>
      obtain ⟨strict, t⟩ := opt
      obtain ⟨ht', h⟩ := hb
      have hr : Builds mid (if strict then lt t term else le t term)
          (Wire assign fun _ => .bool ok) := by
        rw [h]
        cases strict
        · exact buildLe wm (ht'.extends em) (ht.extends em)
        · exact buildLt wm (ht'.extends em) (ht.extends em)
      exact hr.bind fun _ _ wo eo vr => buildAnd wo (vlo.extends eo) vr

private theorem termField {ir : Ir} {assign : Nat → IrVal} {m : SMsg} {i : Nat}
    (scope : MessageScoped ir assign m) (h : IntAtLeast 0 (evalClosed ir assign m[i]!))
    : Wire assign (fun _ => .int (evalClosed ir assign m[i]!).asInt.toNat) ir m[i]! :=
  (scope.get i).natWire h

private theorem MessageScoped.off {ir : Ir} {assign : Nat → IrVal} {m : SMsg}
    (h : MessageScoped ir assign m)
    : BinderClosed ir assign (msgEntries m).off :=
  h.get M_ENT_OFF

private theorem MessageScoped.len {ir : Ir} {assign : Nat → IrVal} {m : SMsg}
    (h : MessageScoped ir assign m)
    : BinderClosed ir assign (msgEntries m).len :=
  h.get M_ENT_LEN

private theorem MessageScoped.arrs {ir : Ir} {assign : Nat → IrVal} {m : SMsg}
    (h : MessageScoped ir assign m) (t : Tm) (ht : t ∈ (msgEntries m).arrs)
    : BinderClosed ir assign t := by
  obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp ht
  have hi' : i < (m.extract M_ENTS m.size).size := hi
  have eq := Array.getElem_extract (xs := m) (start := M_ENTS) (stop := m.size) hi'
  exact eq.symm ▸ h _ (Array.getElem_mem_toList _)

private def appendRows (l : SList) (prev term first : Tm) : GM Tm :=
  l.all
    fun e => do
      andL [← le prev e[E_TERM]!, ← le e[E_TERM]! term, ← eqT e[E_TERM]! first]

private theorem Framed.appendRows (l : SList) (prev term first : Tm)
    : Framed (appendRows l prev term first) :=
  Framed.allRows l _
    fun e =>
      (Framed.le prev e[E_TERM]!).bind
        fun low =>
          (Framed.le e[E_TERM]! term).bind
            fun high =>
              (Framed.eqT e[E_TERM]! first).bind fun eq => Framed.andL [low,high,eq]

private theorem buildAppendRows {ir : Ir} {assign : Nat → IrVal} {n len : Nat} {l : SList}
    {prev term first : Tm} {lo hi fst off : Int} (wf : IrWF ir)
    (enc : LogEncodedWell ir assign n l) (storage : LogBackingSorted ir assign l)
    (harr : ∀ a ∈ l.arrs, BinderClosed ir assign a)
    (hoff : Wire assign (fun _ => .int off) ir l.off)
    (hlen : Wire assign (fun _ => .int len) ir l.len)
    (hp : Wire assign (fun _ => .int lo) ir prev)
    (ht : Wire assign (fun _ => .int hi) ir term)
    (hf : Wire assign (fun _ => .int fst) ir first)
    : Builds ir (appendRows l prev term first)
        (Wire assign
          fun _ =>
            .bool
              ((evalSList ir assign l).all
                fun r =>
                  decide (lo ≤ r[E_TERM]!.asInt)
                  && decide (r[E_TERM]!.asInt ≤ hi)
                  && (r[E_TERM]!.asInt == fst))) := by
  unfold appendRows
  apply buildAllRows wf hoff hlen harr
  intro env mid ts x wm em _ hr
  have hidx : E_TERM < l.arrs.size := by
    rw [enc.size]
    simp only [E_TERM, E_RC_START, E_CFG_START]
    omega
  have hrow := hr E_TERM hidx
  let v := (evalClosed ir assign l.arrs[E_TERM]).apply x
  have hv : v = .int v.asInt := by
    simpa only [getElem!_pos l.arrs E_TERM hidx] using storage.intTerm enc x
  change Denotes assign env v mid ts[E_TERM]! at hrow
  rw [hv] at hrow
  rw [fields_index ir assign l x E_TERM hidx]
  have ap := (hp.extends em).atEnv env
  have at' := (ht.extends em).atEnv env
  have af := (hf.extends em).atEnv env
  have lc := le_spec wm ap.1 hrow.1 assign env
  have hv' : (evalTm mid assign env ts[E_TERM]!).asInt = v.asInt :=
    congrArg IrVal.asInt (hrow.2.trans hv.symm)
  have lp : (evalTm mid assign env prev).asInt = lo := congrArg IrVal.asInt ap.2
  rw [hv', lp] at lc
  refine Builds.bind (m := le prev ts[E_TERM]!) lc ?_
  intro rl low wl el vl
  have hc := le_spec wl (hrow.1.mono el.1) (at'.1.mono el.1) assign env
  have h0 : (evalTm rl assign env ts[E_TERM]!).asInt = v.asInt :=
    congrArg IrVal.asInt (((hrow.extends el).2).trans hv.symm)
  have h1 : (evalTm rl assign env term).asInt = hi := congrArg IrVal.asInt (at'.extends el).2
  rw [h0, h1] at hc
  refine Builds.bind (m := le ts[E_TERM]! term) hc ?_
  intro rh high wh eh vh
  refine Builds.bind (m := eqT ts[E_TERM]! first)
    (eqT_int_spec wh assign env (hrow.extends (el.trans eh)) (af.extends (el.trans eh)))
    ?_
  intro re eq we ee ve
  have vl' := vl.extends (eh.trans ee)
  have vh' := vh.extends ee
  have t := andL_spec we [low,high,eq] assign env (by
    intro a ha
    simp only [List.mem_cons, List.not_mem_nil, or_false] at ha
    rcases ha with rfl | rfl | rfl
    · exact ⟨vl'.1, _, vl'.2⟩
    · exact ⟨vh'.1, _, vh'.2⟩
    · exact ⟨ve.1, _, ve.2⟩)
  simp only [List.all_cons, List.all_nil, vl'.2, vh'.2, ve.2, IrVal.asBool,
    Bool.and_true] at t
  simpa only [Bool.and_assoc] using t

@[irreducible]
private def appendBody (m : SMsg) (first : Tm) : GM Tm := do
  let term := m[M_TERM]!
  let prev := m[M_PREV_TERM]!
  andL
    [
      ← le (.int 2) term,
      ← le prev term,
      ← impliesT (← eqK m[M_PREV]! 0) (← eqK prev 0),
      ← appendRows (msgEntries m) prev term first
    ]

private theorem Framed.appendBody (m : SMsg) (first : Tm)
    : Framed (InitInvariant.appendBody m first) := by
  unfold InitInvariant.appendBody
  exact (Framed.le _ _).bind fun low =>
    (Framed.le _ _).bind fun prev =>
      (Framed.eqK _ _).bind fun atZero =>
        (Framed.eqK _ _).bind fun zero =>
          (Framed.impliesT atZero zero).bind fun zp =>
            (Framed.appendRows _ _ _ _).bind fun rs => Framed.andL [low,prev,zp,rs]

private def appendBit (ir : Ir) (assign : Nat → IrVal) (m : SMsg) (first : Int) : Bool :=
  let term := (evalClosed ir assign m[M_TERM]!).asInt
  let prev := (evalClosed ir assign m[M_PREV_TERM]!).asInt
  decide (2 ≤ term)
  && decide (prev ≤ term)
  && (!((evalClosed ir assign m[M_PREV]!).asInt == 0) || (prev == 0))
  && ((evalSList ir assign (msgEntries m)).all
        fun r =>
          decide (prev ≤ r[E_TERM]!.asInt)
          && decide (r[E_TERM]!.asInt ≤ term)
          && (r[E_TERM]!.asInt == first))

private theorem MessageScoped.eval_eq {ir out : Ir} {assign : Nat → IrVal} {m : SMsg}
    (scope : MessageScoped ir assign m) (ext : IrExtends ir out) (i : Nat)
    : evalClosed out assign m[i]! = evalClosed ir assign m[i]! :=
  evalTm_extends ext assign env0 _ (scope.get i).1

set_option maxHeartbeats 450000 in
private theorem buildAppendBody {ir : Ir} {assign : Nat → IrVal} {n : Nat} {m : SMsg}
    {first : Tm} {fst : Int} (wf : IrWF ir) (scope : MessageScoped ir assign m)
    (enc : MsgEncodedWell ir assign n m)
    (storage : LogBackingSorted ir assign (msgEntries m))
    (hf : Wire assign (fun _ => .int fst) ir first)
    : Builds ir (appendBody m first)
        (Wire assign fun _ => .bool (appendBit ir assign m fst)) := by
  let l := msgEntries m
  have termInt (i : Nat) (hh : IntAtLeast 0 (evalClosed ir assign m[i]!)) :
      Wire assign (fun _ => .int (evalClosed ir assign m[i]!).asInt) ir m[i]! := by
    obtain ⟨x, ev, _⟩ := hh
    exact (scope.get i).wire (by rw [ev]; rfl)
  have ht := termInt M_TERM enc.term
  have hp := termInt M_PREV_TERM enc.prevTerm
  have hz := termInt M_PREV enc.prev
  have ho := enc.entries.off
  unfold IntAtLeast at ho
  with_reducible obtain ⟨off, he, _⟩ := ho
  unfold appendBody
  with_reducible
    refine Builds.bind (m := le (.int 2) m[M_TERM]!) (buildLe wf (wireInt ir assign 2) ht) ?_
  intro r1 t1 w1 e1 v1
  with_reducible
    refine Builds.bind (m := le m[M_PREV_TERM]! m[M_TERM]!) (buildLe w1 (hp.extends e1) (ht.extends e1)) ?_
  intro r2 t2 w2 e2 v2
  have e12 := e1.trans e2
  with_reducible refine Builds.bind (m := eqK m[M_PREV]! 0) (buildEqGuard w2 (hz.extends e12) 0) ?_
  intro r3 t3 w3 e3 ⟨v3, o3⟩
  with_reducible
    refine Builds.bind (m := eqK m[M_PREV_TERM]! 0) (buildEqK w3 (hp.extends (e12.trans e3)) 0) ?_
  intro r4 t4 w4 e4 v4
  have g3 := (o3.extends v3.1 e4).notInput (show Op.eq ≠ .not from nofun) assign
  with_reducible refine Builds.bind (m := impliesT t3 t4) (buildImplies w4 (v3.extends e4) v4 g3) ?_
  intro r5 t5 w5 e5 v5
  have total := e12.trans (e3.trans (e4.trans e5))
  have ha (a : Tm) (ha : a ∈ l.arrs) := (scope.arrs a ha).1
  have rr := buildAppendRows w5 (enc.entries.extends total scope.off.1 scope.len.1 ha)
    (storage.extends total ha) (fun a h => (scope.arrs a h).extends total)
    ((scope.off.wire he).extends total) ((scope.len.natWire enc.entries.len).extends total)
    (hp.extends total) (ht.extends total) (hf.extends total)
  rw [evalSList_extends total assign l scope.len.1 scope.off.1 ha] at rr
  with_reducible refine Builds.bind (m := appendRows l m[M_PREV_TERM]! m[M_TERM]! first) rr ?_
  intro r6 t6 w6 e6 v6
  have h := buildAnd4 w6 (v1.extends (e2.trans (e3.trans (e4.trans (e5.trans e6)))))
    (v2.extends (e3.trans (e4.trans (e5.trans e6)))) (v5.extends e6) v6
  exact h

private theorem buildFirst {ir : Ir} {assign : Nat → IrVal} {n : Nat} {m : SMsg}
    (wf : IrWF ir) (scope : MessageScoped ir assign m)
    (enc : MsgEncodedWell ir assign n m)
    (storage : LogBackingSorted ir assign (msgEntries m))
    : Builds ir ((msgEntries m).getF (.int 0) E_TERM)
        (Wire assign
          fun _ =>
            .int (logFields ir assign (msgEntries m) 0)[E_TERM]!.asInt) := by
  let l := msgEntries m
  have hoff := enc.entries.off
  unfold IntAtLeast at hoff
  obtain ⟨off, he, _⟩ := hoff
  have hi : E_TERM < l.arrs.size := by
    change E_TERM < (msgEntries m).arrs.size
    rw [enc.entries.size]
    simp only [E_TERM, E_RC_START, E_CFG_START]
    omega
  have ha : Wire assign (fun _ => evalClosed ir assign l.arrs[E_TERM]!) ir l.arrs[E_TERM]! := by
    apply (scope.arrs _ ?_).wire rfl
    change l.arrs[E_TERM]! ∈ l.arrs
    rw [getElem!_pos l.arrs E_TERM hi]
    exact Array.getElem_mem hi
  have h := buildGetF wf (scope.off.wire he) (wireInt ir assign 0) E_TERM ha
  have heq : (logFields ir assign l 0)[E_TERM]! =
      (evalClosed ir assign l.arrs[E_TERM]!).apply (off + 0) := by
    unfold logFields
    rw [fields_index ir assign l _ E_TERM hi, getElem!_pos l.arrs E_TERM hi]
    rw [show evalClosed ir assign l.off = .int off from he]
    rfl
  rw [storage.intTerm enc.entries (off + 0), ← heq] at h
  exact h

private theorem appendBit_iff (ir : Ir) (assign : Nat → IrVal) (n : Nat) (m : SMsg)
    (enc : MsgEncodedWell ir assign n m)
    : appendBit ir assign m (logFields ir assign (msgEntries m) 0)[E_TERM]!.asInt = true
      ↔ PayloadChecks none
          (.appendEntriesRequest
            {
              term := (evalClosed ir assign m[M_TERM]!).asInt.toNat
              prevLogIndex := (evalClosed ir assign m[M_PREV]!).asInt.toNat
              prevLogTerm := (evalClosed ir assign m[M_PREV_TERM]!).asInt.toNat
              primaryCommit := (evalClosed ir assign m[M_PRIMARY_COMMIT]!).asInt.toNat
              entries := decodeLog ir assign n (msgEntries m)
            }) := by
  let l := msgEntries m
  let log := decodeLog ir assign n l
  let fst := (logFields ir assign l 0)[E_TERM]!.asInt
  have natField {i : Nat} (h : IntAtLeast 0 (evalClosed ir assign m[i]!)) :
      (evalClosed ir assign m[i]!).asInt = (evalClosed ir assign m[i]!).asInt.toNat := by
    obtain ⟨x, ev, pos⟩ := h
    rw [ev, IrVal.asInt, Int.toNat_of_nonneg pos]
  unfold appendBit PayloadChecks
  rw [natField enc.term, natField enc.prevTerm, natField enc.prev]
  simp only [Bool.and_eq_true, decide_eq_true_eq, Int.ofNat_le, Bool.or_eq_true,
    Bool.not_eq_true', beq_eq_false_iff_ne, beq_iff_eq, ← Int.natCast_zero, Int.ofNat_inj,
    Int.toNat_natCast]
  let f : Int → Bool := fun x => decide (((evalClosed ir assign m[M_PREV_TERM]!).asInt.toNat : Int) ≤ x) &&
    decide (x ≤ ((evalClosed ir assign m[M_TERM]!).asInt.toNat : Int)) && (x == fst)
  rw [allTerms_nat enc.entries f]
  have hall (entry : Entry) (hm : entry ∈ log) :
      (entry.term : Int) = fst ↔ ∀ head, log.head? = some head → head.term = entry.term := by
    cases he : log with
    | nil => simp [he] at hm
    | cons hd tail =>
        have hlen : 0 < log.length := by simp [he]
        have hf : fst = (hd.term : Int) := by
          have hmask :=
            masked_term
              (enc.entries.entries 0 (by simpa only [log, decodeLog_length] using hlen))
          have h := congrArg (fun (xs : List Entry) => xs[0]?) he
          rw [List.getElem?_eq_getElem hlen] at h
          have hdEq : decodeEntry n (logFields ir assign l 0) = hd := by
            simpa [log, decodeLog] using h
          change (logFields ir assign l 0)[E_TERM]! = .int (decodeEntry n (logFields ir assign l 0)).term at hmask
          rw [hdEq] at hmask
          exact congrArg IrVal.asInt hmask
        rw [hf, Int.ofNat_inj]
        simp only [List.head?_cons, Option.some.injEq, forall_eq']
        exact eq_comm
  have hlo : (2 : Int) ≤ (evalClosed ir assign m[M_TERM]!).asInt.toNat ↔
      2 ≤ (evalClosed ir assign m[M_TERM]!).asInt.toNat := by omega
  rw [hlo]
  simp only [f, Bool.and_eq_true, decide_eq_true_eq, Int.ofNat_le, beq_iff_eq, and_assoc]
  apply and_congr_right
  intro _
  apply and_congr_right
  intro _
  apply and_congr
  · grind
  · apply forall₂_congr
    intro e he
    exact and_congr_right fun _ => and_congr_right fun _ => hall e he

private def messageSender (m : SMsg) (src dst : Nat) (sender : SNode) : GM Tm := do
  andL [.bool (src != dst), ← le m[M_TERM]! sender.ct]

private theorem messageSender_exact {ir : Ir} {assign : Nat → IrVal} {n src dst : Nat}
    {present : Tm} {m : SMsg} {sender : SNode} {has : Bool}
    (wf : CutIrWF ir) (hp : Wire assign (fun _ => .bool has) ir present)
    (gp : ∀ env, NotInput ir assign env present)
    (sm : MessageScoped ir assign m) (em : MsgEncodedWell ir assign n m)
    (ss : NodeScoped ir assign sender) (es : NodeEncodedWell ir assign n sender)
    : Exact ir assign (messageClause src dst present (messageSender m src dst sender))
        (has = true
          → src ≠ dst
            ∧ (evalClosed ir assign m[M_TERM]!).asInt.toNat
              ≤ (decodeNode ir assign n sender).currentTerm) := by
  let term := (evalClosed ir assign m[M_TERM]!).asInt.toNat
  let ct := (evalClosed ir assign sender.ct).asInt.toNat
  let bit := (src != dst) && decide ((term : Int) ≤ ct)
  have hr : Builds ir (messageSender m src dst sender) (Wire assign fun _ => .bool bit) := by
    unfold messageSender
    refine Builds.bind (m := le m[M_TERM]! sender.ct)
      (buildLe wf.dag (termField sm em.term) (ss.ct.natWire es.ct)) ?_
    intro mid _ wm _ v
    exact buildAnd wm (wireBool mid assign _) v
  have f : Framed (messageSender m src dst sender) :=
    (Framed.le _ _).bind fun b => Framed.andL [.bool (src != dst), b]
  have h := @messageClause_exact ir assign present _ src dst has bit wf hp gp f hr
  apply h.iff
  change (has = true → bit = true) ↔ (has = true → src ≠ dst ∧ term ≤ ct)
  simp only [bit, Bool.and_eq_true, bne_iff_ne, decide_eq_true_eq, Int.ofNat_le]

private theorem simpleTag_exact {ir : Ir} {assign : Nat → IrVal} {src dst : Nat}
    {tag present : Tm} {code value : Int} {flag : Option Tm} {fb b has : Bool}
    {body : GM Tm} (wf : CutIrWF ir) (ht : Wire assign (fun _ => .int value) ir tag)
    (hp : Wire assign (fun _ => .bool has) ir present)
    (gp : ∀ env, NotInput ir assign env present)
    (hf
      : match flag with
        | none => fb = true
        | some t =>
            Wire assign (fun _ => .bool fb) ir t ∧ ∀ env, NotInput ir assign env t)
    (hframe : Framed body)
    (hb
      : ∀ mid,
          IrWF mid → IrExtends ir mid → Builds mid body (Wire assign fun _ => .bool b))
    : Exact ir assign (messageClause src dst present (messageTagGuard tag code flag body))
        (has = true → value = code → fb = true → b = true) := by
  have h := @messageClause_exact ir assign present (messageTagGuard tag code flag body)
    src dst has (!(value == code && fb) || b) wf hp gp
    (Framed.tagGuard tag code flag body hframe) (buildTagGuard wf.dag ht hf hb)
  apply h.iff
  simp only [Bool.or_eq_true, Bool.not_eq_true', ← Bool.not_eq_true,
    Bool.and_eq_true, beq_iff_eq]
  grind

private def messageAE (m : SMsg) (first : Tm) : GM Tm :=
  messageTagGuard m[M_TAG]! TAG_AE none (appendBody m first)

private def messageAER (m : SMsg) : GM Tm :=
  messageTagGuard m[M_TAG]! TAG_AER (some m[M_SUCCESS]!) (boundedTerm m[M_TERM]! 2 none)

private def messageRV (m : SMsg) : GM Tm :=
  messageTagGuard m[M_TAG]! TAG_RV none
    (boundedTerm m[M_TERM]! 3 (some (true, m[M_LC_TERM]!)))

private def messageRPV (m : SMsg) : GM Tm :=
  messageTagGuard m[M_TAG]! TAG_RPV none
    (boundedTerm m[M_TERM]! 2 (some (false, m[M_LC_TERM]!)))

private def messageRVR (m : SMsg) (recv : SNode) : GM Tm :=
  messageTagGuard m[M_TAG]! TAG_RVR (some m[M_GRANTED]!)
    (do
      andL [← le (.int 3) m[M_TERM]!, ← le m[M_TERM]! recv.ct])

private def messagePropose (m : SMsg) : GM Tm :=
  messageTagGuard m[M_TAG]! TAG_PROPOSE none (boundedTerm m[M_TERM]! 2 none)

private def messageRest (m : SMsg) (recv : SNode) (first : Tm) (src dst : Nat)
    (present : Tm)
    : List (GM Unit) :=
  [
    messageClause src dst present (messageAE m first),
    messageClause src dst present (messageAER m),
    messageClause src dst present (messageRV m),
    messageClause src dst present (messageRPV m),
    messageClause src dst present (messageRVR m recv),
    messageClause src dst present (messagePropose m)
  ]

private theorem messageParts_eq (m : SMsg) (atCut : Nat → SNode) (src dst : Nat)
    (present : Tm)
    : Consensus.MidTrace.InitInvariant.constrainMessage src dst atCut present m
      = (do
          messageClause src dst present (messageSender m src dst (atCut src))
          let first ← (msgEntries m).getF (.int 0) E_TERM
          joinParts (messageRest m (atCut dst) first src dst present)) := by
  have last (m : GM Unit) : (m >>= fun _ => pure ()) = m := by
    have h : (fun _ : Unit => pure () : Unit → GM Unit) = pure := by funext u; cases u; rfl
    rw [h, bind_pure]
  simp only [Consensus.MidTrace.InitInvariant.constrainMessage, messageSender, messageClause,
    messageRest, joinParts, messageAE, messageAER, messageRV, messageRPV, messageRVR,
    messagePropose, messageTagGuard, appendBody, appendRows, boundedTerm, last,
    bind_assoc, pure_bind, ite_true, ite_false, Bool.false_eq_true]

private def packetPredicates (ir : Ir) (assign : Nat → IrVal) (n : Nat)
    (m : SMsg) (recv : SNode) (tag : Int) (has : Bool)
    : List Prop :=
  let nat i := (evalClosed ir assign m[i]!).asInt.toNat
  let bit i := (evalClosed ir assign m[i]!).asBool
  let ct := (decodeNode ir assign n recv).currentTerm
  let au :=
    PayloadChecks none
      (.appendEntriesRequest
        {
          term := nat M_TERM,
          prevLogIndex := nat M_PREV,
          prevLogTerm := nat M_PREV_TERM,
          primaryCommit := nat M_PRIMARY_COMMIT,
          entries := decodeLog ir assign n (msgEntries m)
        })
  [
    has = true → tag = TAG_AE → au,
    has = true → tag = TAG_AER → bit M_SUCCESS = true → 2 ≤ nat M_TERM,
    has = true → tag = TAG_RV → 3 ≤ nat M_TERM ∧ nat M_LC_TERM < nat M_TERM,
    has = true → tag = TAG_RPV → 2 ≤ nat M_TERM ∧ nat M_LC_TERM ≤ nat M_TERM,
    has = true → tag = TAG_RVR → bit M_GRANTED = true → 3 ≤ nat M_TERM ∧ nat M_TERM ≤ ct,
    has = true → tag = TAG_PROPOSE → 2 ≤ nat M_TERM
  ]

private theorem packetPredicates_iff (ir : Ir) (assign : Nat → IrVal) (n : Nat)
    (m : SMsg) (recv : SNode) (tag : Int) (has : Bool)
    (ev : evalClosed ir assign m[M_TAG]! = .int tag)
    (lo : TAG_AE ≤ tag) (hi : tag ≤ TAG_PROPOSE)
    : joinPredicates (packetPredicates ir assign n m recv tag has)
      ↔ (has = true
          → PayloadChecks (some (decodeNode ir assign n recv))
              (decodeMessage ir assign n m)) := by
  simp only [TAG_AE, TAG_PROPOSE] at lo hi
  have h : tag = 0 ∨ tag = 1 ∨ tag = 2 ∨ tag = 3 ∨ tag = 4 ∨ tag = 5 ∨ tag = 6 := by omega
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    simp [packetPredicates, decodeMessage, PayloadChecks, ev, IrVal.asInt, joinPredicates,
      TAG_AE, TAG_AER, TAG_RV, TAG_RPV, TAG_RVR, TAG_PROPOSE]

theorem MsgEncodedWell.extends {ir out : Ir} {assign : Nat → IrVal} {n : Nat} {m : SMsg}
    (h : MsgEncodedWell ir assign n m) (scope : MessageScoped ir assign m)
    (ext : IrExtends ir out)
    : MsgEncodedWell out assign n m := by
  have he := scope.eval_eq ext
  exact ⟨(he M_TAG).symm ▸ h.tag, (he M_TERM).symm ▸ h.term,
    (he M_PREV).symm ▸ h.prev, (he M_PREV_TERM).symm ▸ h.prevTerm,
    (he M_PRIMARY_COMMIT).symm ▸ h.primaryCommit, (he M_SUCCESS).symm ▸ h.success,
    (he M_LAST_LOG).symm ▸ h.lastLog, (he M_LC_TERM).symm ▸ h.lcTerm,
    (he M_LC_INDEX).symm ▸ h.lcIndex, (he M_GRANTED).symm ▸ h.granted,
    h.entries.extends ext scope.off.1 scope.len.1 (fun t ht => (scope.arrs t ht).1)⟩

private theorem appendBit_extends {ir out : Ir} {assign : Nat → IrVal} {m : SMsg}
    (h : MessageScoped ir assign m) (ext : IrExtends ir out) (fst : Int)
    : appendBit out assign m fst = appendBit ir assign m fst := by
  unfold appendBit
  rw [h.eval_eq ext M_TERM, h.eval_eq ext M_PREV_TERM, h.eval_eq ext M_PREV,
    evalSList_extends ext assign _ h.len.1 h.off.1 (fun t ht => (h.arrs t ht).1)]

private theorem firstValue_extends {ir out : Ir} {assign : Nat → IrVal} {m : SMsg}
    (h : MessageScoped ir assign m) (ext : IrExtends ir out)
    : logFields out assign (msgEntries m) 0 = logFields ir assign (msgEntries m) 0 := by
  unfold logFields
  rw [show evalClosed out assign (msgEntries m).off = evalClosed ir assign (msgEntries m).off from
    evalTm_extends ext assign env0 _ h.off.1]
  apply Array.map_congr_left
  intro t ht
  rw [show evalClosed out assign t = evalClosed ir assign t from
    evalTm_extends ext assign env0 t (h.arrs t ht).1]

private theorem packetTerm_eq (ir : Ir) (assign : Nat → IrVal) (n : Nat) (m : SMsg)
    (enc : MsgEncodedWell ir assign n m)
    : (decodeMessage ir assign n m).term
      = (evalClosed ir assign m[M_TERM]!).asInt.toNat := by
  have h := enc.tag
  unfold IntIn at h
  obtain ⟨tag, ev, lo, hi⟩ := h
  simp only [TAG_AE, TAG_PROPOSE] at lo hi
  have h : tag = 0 ∨ tag = 1 ∨ tag = 2 ∨ tag = 3 ∨ tag = 4 ∨ tag = 5 ∨ tag = 6 := by omega
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
    simp [decodeMessage, ev, IrVal.asInt, Message.term]

/-- A guard whose simplified double-negation operand is itself Boolean. -/
def GuardInput (ir : Ir) (assign : Nat → IrVal) (t : Tm) : Prop :=
  ∀ env, NotInput ir assign env t

private theorem GuardInput.extends {ir out : Ir} {assign : Nat → IrVal} {t : Tm}
    (h : GuardInput ir assign t) (wf : IrWF ir) (ext : IrExtends ir out)
    (hc : TmClosed ir t)
    : GuardInput out assign t :=
  fun env => (h env).extends wf ext hc

private theorem messageRest_exact {ir mid : Ir} {assign : Nat → IrVal} {n src dst : Nat}
    {p first : Tm} {m : SMsg} {recv : SNode} {tag : Int} {has : Bool} (orig : IrWF ir)
    (wf : CutIrWF mid) (ext : IrExtends ir mid) (ms : MessageScoped ir assign m)
    (me : MsgEncodedWell ir assign n m)
    (backing : LogBackingSorted ir assign (msgEntries m)) (rs : NodeScoped ir assign recv)
    (re : NodeEncodedWell ir assign n recv) (hp : Wire assign (fun _ => .bool has) ir p)
    (gp : GuardInput ir assign p) (success : GuardInput ir assign m[M_SUCCESS]!)
    (granted : GuardInput ir assign m[M_GRANTED]!)
    (tagWire : Wire assign (fun _ => .int tag) ir m[M_TAG]!)
    (firstWire
      : Wire assign (fun _ => .int (logFields ir assign (msgEntries m) 0)[E_TERM]!.asInt)
          mid first)
    : Exact mid assign (joinParts (messageRest m recv first src dst p))
        (joinPredicates (packetPredicates ir assign n m recv tag has)) := by
  let term := (evalClosed ir assign m[M_TERM]!).asInt.toNat
  let lc := (evalClosed ir assign m[M_LC_TERM]!).asInt.toNat
  let ct := (evalClosed ir assign recv.ct).asInt.toNat
  have tw : Wire assign (fun _ => .int term) ir m[M_TERM]! := termField ms me.term
  have lw : Wire assign (fun _ => .int lc) ir m[M_LC_TERM]! := termField ms me.lcTerm
  have cw : Wire assign (fun _ => .int ct) ir recv.ct := rs.ct.natWire re.ct
  have c2 : (2 : Int) ≤ term ↔ 2 ≤ term := by omega
  have c3 : (3 : Int) ≤ term ↔ 3 ≤ term := by omega
  have h : ExactParts mid assign (messageRest m recv first src dst p)
      (packetPredicates ir assign n m recv tag has) := by
    unfold messageRest packetPredicates
    refine .cons ?_ (.cons ?_ (.cons ?_ (.cons ?_ (.cons ?_ (.cons ?_ .nil)))))
    · intro r wr er
      have ex := ext.trans er
      have hex : ∀ fin, IrWF fin → IrExtends r fin →
          Builds fin (appendBody m first) (Wire assign fun _ => .bool
            (appendBit ir assign m (logFields ir assign (msgEntries m) 0)[E_TERM]!.asInt)) := by
        intro fin wfin efin
        have et := ex.trans efin
        have arr (t : Tm) (ht : t ∈ (msgEntries m).arrs) := (ms.arrs t ht).1
        have h := buildAppendBody wfin (ms.extends et) (me.extends ms et)
          (backing.extends et arr) (firstWire.extends (er.trans efin))
        rw [appendBit_extends ms et] at h
        exact h
      have h := simpleTag_exact (src := src) (dst := dst) (code := TAG_AE) (flag := none)
        wr (tagWire.extends ex) (hp.extends ex) (gp.extends orig ex hp.1) rfl
        (Framed.appendBody m first) hex
      change Exact r assign (messageClause src dst p (messageAE m first)) _
      exact h.iff (by simp only [forall_const, appendBit_iff ir assign n m me])
    · intro r wr er
      have ex := ext.trans er
      have hw := (ms.get M_SUCCESS).boolWire me.success
      have h := simpleTag_exact (src := src) (dst := dst) (code := TAG_AER)
        (flag := some m[M_SUCCESS]!) wr (tagWire.extends ex) (hp.extends ex)
        (gp.extends orig ex hp.1) ⟨hw.extends ex, success.extends orig ex hw.1⟩
        (boundedTerm_framed m[M_TERM]! 2 none) (fun _ wo eo =>
          buildBoundedTerm (x := 0) (ok := true) wo (tw.extends (ex.trans eo)) rfl)
      change Exact r assign (messageClause src dst p (messageAER m)) _
      exact h.iff (by simp only [Bool.and_true, decide_eq_true_eq, c2]; rfl)
    · intro r wr er
      have ex := ext.trans er
      have h := simpleTag_exact (src := src) (dst := dst) (code := TAG_RV) (flag := none)
        wr (tagWire.extends ex) (hp.extends ex) (gp.extends orig ex hp.1) rfl
        (boundedTerm_framed m[M_TERM]! 3 (some (true, m[M_LC_TERM]!))) (fun _ wo eo =>
          buildBoundedTerm wo (tw.extends (ex.trans eo)) ⟨lw.extends (ex.trans eo), rfl⟩)
      change Exact r assign (messageClause src dst p (messageRV m)) _
      exact h.iff (by
        simp only [forall_const, ite_true, Bool.and_eq_true, decide_eq_true_eq, c3, Int.ofNat_lt]
        rfl)
    · intro r wr er
      have ex := ext.trans er
      have h := simpleTag_exact (src := src) (dst := dst) (code := TAG_RPV) (flag := none)
        wr (tagWire.extends ex) (hp.extends ex) (gp.extends orig ex hp.1) rfl
        (boundedTerm_framed m[M_TERM]! 2 (some (false, m[M_LC_TERM]!))) (fun _ wo eo =>
          buildBoundedTerm wo (tw.extends (ex.trans eo)) ⟨lw.extends (ex.trans eo), rfl⟩)
      change Exact r assign (messageClause src dst p (messageRPV m)) _
      exact h.iff (by
        simp only [forall_const, Bool.false_eq_true, ite_false, Bool.and_eq_true,
          decide_eq_true_eq, c2, Int.ofNat_le]
        rfl)
    · intro r wr er
      have ex := ext.trans er
      have hw := (ms.get M_GRANTED).boolWire me.granted
      let action : GM Tm := do andL [← le (.int 3) m[M_TERM]!, ← le m[M_TERM]! recv.ct]
      have frame : Framed action := (Framed.le _ _).bind fun l =>
        (Framed.le _ _).bind fun u => Framed.andL [l,u]
      have hex (fin : Ir) (wo : IrWF fin) (eo : IrExtends r fin) :
          Builds fin action (Wire assign fun _ => .bool
            (decide ((3 : Int) ≤ term) && decide ((term : Int) ≤ ct))) := by
        have et := ex.trans eo
        refine Builds.bind (m := le (.int 3) m[M_TERM]!)
          (buildLe wo (wireInt fin assign 3) (tw.extends et)) ?_
        intro a _ wa ea va
        refine Builds.bind (m := le m[M_TERM]! recv.ct)
          (buildLe wa (tw.extends (et.trans ea)) (cw.extends (et.trans ea))) ?_
        intro b _ wb eb vb
        exact buildAnd wb (va.extends eb) vb
      have h := simpleTag_exact (src := src) (dst := dst) (code := TAG_RVR)
        (flag := some m[M_GRANTED]!) wr (tagWire.extends ex) (hp.extends ex)
        (gp.extends orig ex hp.1) ⟨hw.extends ex, granted.extends orig ex hw.1⟩ frame hex
      change Exact r assign (messageClause src dst p (messageRVR m recv)) _
      exact h.iff (by simp only [Bool.and_eq_true, decide_eq_true_eq, c3, Int.ofNat_le]; rfl)
    · intro r wr er
      have ex := ext.trans er
      have h := simpleTag_exact (src := src) (dst := dst) (code := TAG_PROPOSE) (flag := none)
        wr (tagWire.extends ex) (hp.extends ex) (gp.extends orig ex hp.1) rfl
        (boundedTerm_framed m[M_TERM]! 2 none) (fun _ wo eo =>
          buildBoundedTerm (x := 0) (ok := true) wo (tw.extends (ex.trans eo)) rfl)
      change Exact r assign (messageClause src dst p (messagePropose m)) _
      exact h.iff (by simp only [forall_const, Bool.and_true, decide_eq_true_eq, c2]; rfl)
  exact h.build mid wf (IrExtends.refl mid)

/-- A present packet slot satisfies exactly the concrete packet checks. The
sender and receiver lookups identify the same cut nodes used by the encoder. -/
theorem constrainMessage_iff (ir : Ir) (assign : Nat → IrVal) (n src dst : Nat)
    (atCut : Nat → SNode) (present : Tm) (m : SMsg) (state : Model.State)
    (wf : CutIrWF ir) (ms : MessageScoped ir assign m) (me : MsgEncodedWell ir assign n m)
    (backing : LogBackingSorted ir assign (msgEntries m))
    (ss : NodeScoped ir assign (atCut src)) (se : NodeEncodedWell ir assign n (atCut src))
    (rs : NodeScoped ir assign (atCut dst)) (re : NodeEncodedWell ir assign n (atCut dst))
    (hs : state.nodes.lookup src = some (decodeNode ir assign n (atCut src)))
    (hr : state.nodes.lookup dst = some (decodeNode ir assign n (atCut dst)))
    (hp : BinderClosed ir assign present)
    (presentBool : (evalClosed ir assign present).hasSort .bool)
    (gp : GuardInput ir assign present) (gs : GuardInput ir assign m[M_SUCCESS]!)
    (gr : GuardInput ir assign m[M_GRANTED]!)
    : let out :=
        ((Consensus.MidTrace.InitInvariant.constrainMessage src dst atCut present m).run
          ir).2
      CutIrWF out
      ∧ IrExtends ir out
      ∧ (IrModels out assign
          ↔ IrModels ir assign
            ∧ (evalClosed ir assign present = .bool true
                → checkMessage state ⟨src, dst, decodeMessage ir assign n m⟩
                  = .ok ())) := by
  let has := (evalClosed ir assign present).asBool
  let term := (evalClosed ir assign m[M_TERM]!).asInt.toNat
  let sender := decodeNode ir assign n (atCut src)
  let recv := decodeNode ir assign n (atCut dst)
  have htag := me.tag
  unfold IntIn at htag
  obtain ⟨tag, ev, lo, hi⟩ := htag
  have pw : Wire assign (fun _ => .bool has) ir present := hp.boolWire presentBool
  have tw := (ms.get M_TAG).wire ev
  let p := (has = true → src ≠ dst ∧ term ≤ sender.currentTerm)
  let q := joinPredicates (packetPredicates ir assign n m (atCut dst) tag has)
  let rest : GM Unit := do
    let first ← (msgEntries m).getF (.int 0) E_TERM
    joinParts (messageRest m (atCut dst) first src dst present)
  have h1 : Exact ir assign (messageClause src dst present (messageSender m src dst (atCut src))) p :=
    messageSender_exact wf pw gp ms me ss se
  have h2 (mid : Ir) (wm : CutIrWF mid) (em : IrExtends ir mid) :
      Exact mid assign rest q := by
    have ha (a : Tm) (ha : a ∈ (msgEntries m).arrs) := (ms.arrs a ha).1
    have v := buildFirst wm.dag (ms.extends em) (me.extends ms em) (backing.extends em ha)
    rw [firstValue_extends ms em] at v
    have h := Checks.expr (assign := assign) wm (Framed.getF _ _ _) v
    refine Checks.bind h ?_
    intro r first wr er ⟨model, hfirst⟩
    have he := messageRest_exact (src := src) (dst := dst)
      wf.dag wr (em.trans er) ms me backing rs re pw gp gs gr tw hfirst
    exact ⟨he.1, he.2.1, he.2.2.trans (and_congr_left (fun _ => model))⟩
  have both := h1.then h2
  have hc : p ∧ q ↔ (evalClosed ir assign present = .bool true →
      checkMessage state ⟨src, dst, decodeMessage ir assign n m⟩ = .ok ()) := by
    rw [show evalClosed ir assign present = .bool has from (pw.2 env0),
      IrVal.bool.injEq, checkMessage_iff]
    have h := packetPredicates_iff ir assign n m (atCut dst) tag has ev lo hi
    change p ∧ q ↔ (has = true → ∃ sender',
      state.nodes.lookup src = some sender' ∧ src ≠ dst ∧
      (decodeMessage ir assign n m).term ≤ sender'.currentTerm ∧
      PayloadChecks (state.nodes.lookup dst) (decodeMessage ir assign n m))
    rw [show q ↔ (has = true → PayloadChecks (some recv) (decodeMessage ir assign n m)) from h]
    simp only [hs, hr, packetTerm_eq ir assign n m me, Option.some.injEq, exists_eq_left', p, term, sender, recv]
    grind
  rw [messageParts_eq]
  exact both.iff hc

private theorem constrain_small (n : Nat) (bootstrap : Finset NodeID)
    (nodes : Array SNode) (hn : n ≤ 1)
    : Consensus.MidTrace.InitInvariant.constrain ⟨n⟩ bootstrap nodes false
      = Consensus.MidTrace.InitInvariant.constrain ⟨n⟩ bootstrap nodes true := by
  have h : ¬1 < n := Nat.not_lt_of_ge hn
  simp [Consensus.MidTrace.InitInvariant.constrain, h]

private theorem BinderClosed.agreeOn {ir : Ir} {assign assign' : Nat → IrVal} {t : Tm}
    (h : BinderClosed ir assign t) (ha : AgreeOn ir.nodes.size assign assign')
    : BinderClosed ir assign' t :=
  ⟨
    h.1,
    fun env =>
      (evalTm_agreeOn ha env _ h.1).symm.trans
        ((h.2 env).trans (evalTm_agreeOn ha env0 _ h.1))
  ⟩

private theorem NodeScoped.agreeOn {ir : Ir} {assign assign' : Nat → IrVal} {s : SNode}
    (h : NodeScoped ir assign s) (ha : AgreeOn ir.nodes.size assign assign')
    : NodeScoped ir assign' s :=
  fun t ht => (h t ht).agreeOn ha

private theorem nodeScopeEval {ir : Ir} {assign assign' : Nat → IrVal} {s : SNode}
    (scope : NodeScoped ir assign s) (ha : AgreeOn ir.nodes.size assign assign') (t : Tm)
    (ht : t ∈ nodeTerms s)
    : evalClosed ir assign' t = evalClosed ir assign t :=
  (evalTm_agreeOn ha env0 t (scope t ht).1).symm

private theorem logScopeEncoded {ir : Ir} {assign assign' : Nat → IrVal} {n : Nat}
    {l : SList} (h : LogEncodedWell ir assign n l) (scope : LogClosed ir l)
    (ha : AgreeOn ir.nodes.size assign assign')
    : LogEncodedWell ir assign' n l := by
  have eq (t : Tm) (ht : t ∈ logTerms l) : evalClosed ir assign' t = evalClosed ir assign t :=
    (evalTm_agreeOn ha env0 t (scope t ht)).symm
  have eo := eq l.off (by simp [logTerms])
  have el := eq l.len (by simp [logTerms])
  refine ⟨eo.symm ▸ h.off, el.symm ▸ h.len, h.size, ?_⟩
  intro i hi
  rw [el] at hi
  have hr : logFields ir assign' l i = logFields ir assign l i := by
    unfold logFields
    rw [eo]
    exact Array.map_congr_left (fun _ hm => by rw [eq _ (by simp [logTerms, hm])])
  exact hr.symm ▸ h.entries i hi

private theorem NodeEncodedWell.agreeOn {ir : Ir} {assign assign' : Nat → IrVal} {n : Nat}
    {s : SNode} (h : NodeEncodedWell ir assign n s) (scope : NodeScoped ir assign s)
    (ha : AgreeOn ir.nodes.size assign assign')
    : NodeEncodedWell ir assign' n s := by
  have he := nodeScopeEval scope ha
  have array (arr : Array Tm) (h : ∀ t ∈ arr, t ∈ nodeTerms s) (i : Nat) :
      evalClosed ir assign' arr[i]! = evalClosed ir assign arr[i]! :=
    (evalTm_agreeOn ha env0 _ (scopedArray scope h i).1).symm
  have cl : LogClosed ir s.log := fun t ht => (scope t (by simp [nodeTerms, ht])).1
  refine ⟨?_, ?_, logScopeEncoded h.log cl ha, ?_, ?_, ?_, ?_, ?_,
    h.sentSize, h.miSize, h.votesSize, h.pvSize, ?_, ?_, ?_, ?_⟩
  · rw [he s.role (by simp [nodeTerms])]; exact h.role
  · rw [he s.ct (by simp [nodeTerms])]; exact h.ct
  · rw [he s.ci (by simp [nodeTerms])]; exact h.ci
  · rw [he s.vf (by simp [nodeTerms])]; exact h.vf
  · rw [he s.rci (by simp [nodeTerms])]; exact h.rci
  · rw [he s.nf (by simp [nodeTerms])]; exact h.nf
  · rw [he s.pk (by simp [nodeTerms])]; exact h.pk
  · intro i hi; rw [array s.sent (by intro t hm; simp [nodeTerms, hm]) i]; exact h.sent i hi
  · intro i hi; rw [array s.mi (by intro t hm; simp [nodeTerms, hm]) i]; exact h.mi i hi
  · intro i hi; rw [array s.votes (by intro t hm; simp [nodeTerms, hm]) i]; exact h.votes i hi
  · intro i hi; rw [array s.pv (by intro t hm; simp [nodeTerms, hm]) i]; exact h.pv i hi

private theorem LogBackingSorted.agreeOn {ir : Ir} {assign assign' : Nat → IrVal}
    {l : SList} (h : LogBackingSorted ir assign l) (closed : ∀ t ∈ l.arrs, TmClosed ir t)
    (ha : AgreeOn ir.nodes.size assign assign')
    : LogBackingSorted ir assign' l := by
  intro i hi
  change (evalTm ir assign' env0 l.arrs[i]!).hasSort _
  rw [← evalTm_agreeOn ha env0 _ (logArray_bangClosed closed i hi)]
  exact h i hi

private theorem decodeNode_agreeOn {ir : Ir} {assign assign' : Nat → IrVal} {n : Nat}
    {s : SNode} (scope : NodeScoped ir assign s)
    (ha : AgreeOn ir.nodes.size assign assign')
    : decodeNode ir assign' n s = decodeNode ir assign n s := by
  have he := nodeScopeEval scope ha
  have vote (arr : Array Tm) (hm : ∀ t ∈ arr, t ∈ nodeTerms s) (i : Nat) :
      (evalClosed ir assign' arr[i]!).asBool = (evalClosed ir assign arr[i]!).asBool :=
    congrArg IrVal.asBool ((evalTm_agreeOn ha env0 _ (scopedArray scope hm i).1).symm)
  have peer (arr : Array Tm) (hm : ∀ t ∈ arr, t ∈ nodeTerms s) (i : Nat) :
      (arr[i]?.map fun t => (evalClosed ir assign' t).asInt.toNat).getD 0 =
      (arr[i]?.map fun t => (evalClosed ir assign t).asInt.toNat).getD 0 := by
    by_cases hi : i < arr.size
    · simp [Array.getElem?_eq_getElem hi, he _ (hm _ (Array.getElem_mem hi))]
    · simp [Array.getElem?_eq_none (Nat.le_of_not_gt hi)]
  have vl : LogClosed ir s.log := fun t ht => (scope t (by simp [nodeTerms, ht])).1
  have hl := decodeLog_extend_assign (IrExtends.refl ir) ha n s.log vl
  unfold decodeNode
  simp only [he s.role (by simp [nodeTerms]), he s.ct (by simp [nodeTerms]),
    he s.ci (by simp [nodeTerms]), he s.nf (by simp [nodeTerms]),
    he s.vf (by simp [nodeTerms]), he s.pk (by simp [nodeTerms]), he s.rci (by simp [nodeTerms]), hl,
    funext (peer s.sent (by intro t hm; simp [nodeTerms, hm])),
    funext (peer s.mi (by intro t hm; simp [nodeTerms, hm])),
    funext (vote s.votes (by intro t hm; simp [nodeTerms, hm])),
    funext (vote s.pv (by intro t hm; simp [nodeTerms, hm]))]

/-- In a cut with at most one node, the unshared path needs no new witness arrays,
so any satisfying extension can be restricted to the given assignment. -/
theorem constrain_unshared_small_iff (ir : Ir) (assign : Nat → IrVal) (n : Nat)
    (bootstrap : Finset NodeID) (nodes : Array SNode) (wf : CutIrWF ir)
    (scope : ∀ i < n, NodeScoped ir assign nodes[i]!)
    (enc : ∀ i < n, NodeEncodedWell ir assign n nodes[i]!)
    (backing : ∀ i < n, LogBackingSorted ir assign nodes[i]!.log)
    (hb : ∀ i ∈ bootstrap, i < n) (hn : n ≤ 1)
    : let out :=
        ((Consensus.MidTrace.InitInvariant.constrain ⟨n⟩ bootstrap nodes false).run ir).2
      CutIrWF out
      ∧ IrExtends ir out
      ∧ ((∃ assign', AgreeOn ir.nodes.size assign assign' ∧ IrModels out assign')
          ↔ IrModels ir assign
            ∧ Consensus.MidTrace.InitInvariant.check bootstrap
                { nodes := concreteNodes ir assign n nodes, network := [] }
              = .ok ()) := by
  rw [constrain_small n bootstrap nodes hn]
  have shared (a : Nat → IrVal) (i : Nat) (hi : i < n) (j : Nat) (hj : j < n) :
      let x := decodeNode ir a n nodes[i]!
      let y := decodeNode ir a n nodes[j]!
      x.log.take (min x.commitIndex y.commitIndex) = y.log.take (min x.commitIndex y.commitIndex) := by
    have eq : i = j := by omega
    subst j
    rfl
  have h := constrain_shared_iff ir assign n bootstrap nodes wf scope enc backing hb (shared assign)
  refine ⟨h.1, h.2.1, ?_⟩
  constructor
  · rintro ⟨a, ha, hm⟩
    have w := constrain_shared_iff ir a n bootstrap nodes wf
      (fun i hi => (scope i hi).agreeOn ha) (fun i hi => (enc i hi).agreeOn (scope i hi) ha)
      (fun i hi => (backing i hi).agreeOn (fun _ h => ((scope i hi).logArr h).1) ha) hb (shared a)
    obtain ⟨hw, hc⟩ := w.2.2.mp hm
    have hn' : concreteNodes ir a n nodes = concreteNodes ir assign n nodes := by
      unfold concreteNodes
      apply List.map_congr_left
      intro i hi
      rw [decodeNode_agreeOn (scope i (List.mem_range.mp hi)) ha]
    exact ⟨(IrModels.agreeOn wf.commands ha).mpr hw, hn' ▸ hc⟩
  · intro hv
    exact ⟨assign, (fun _ _ => rfl), h.2.2.mpr hv⟩

private def recordAt (ir : Ir) (assign : Nat → IrVal) (l : SList) (index : Int)
    : Array IrVal :=
  l.arrs.map
    fun t => (evalClosed ir assign t).apply ((evalClosed ir assign l.off).asInt + index)

private theorem recordAt_eq {ir : Ir} {assign : Nat → IrVal} {l : SList} (i : Nat)
    : recordAt ir assign l i = logFields ir assign l i :=
  rfl

private theorem recordAt_sorted {ir : Ir} {assign : Nat → IrVal} {l : SList}
    (h : LogBackingSorted ir assign l) (x : Int) (i : Nat)
    (hi : i < (recordAt ir assign l x).size)
    : (recordAt ir assign l x)[i].hasSort
        (if i = E_TERM ∨ i = E_REQ then .int else .bool) := by
  have hl : i < l.arrs.size := by simpa [recordAt] using hi
  have hv := h i hl
  rw [getElem!_pos l.arrs i hl] at hv
  exact (Array.getElem_map _ hi).symm ▸ sort_apply hv _

private theorem recordAt_extends {ir out : Ir} {assign : Nat → IrVal} {l : SList}
    (ext : IrExtends ir out) (hoff : TmClosed ir l.off)
    (harr : ∀ t ∈ l.arrs, TmClosed ir t) (x : Int)
    : recordAt out assign l x = recordAt ir assign l x := by
  unfold recordAt
  rw [show evalClosed out assign l.off = evalClosed ir assign l.off from
    evalTm_extends ext assign env0 _ hoff]
  apply Array.map_congr_left
  intro a ha
  rw [show evalClosed out assign a = evalClosed ir assign a from evalTm_extends ext assign env0 _ (harr a ha)]

private def EvalRow (assign benv : Nat → IrVal) (row : Array IrVal) (ir : Ir) (ts : SSet)
    : Prop :=
  ∃ hsize : ts.size = row.size,
    ∀ i (hi : i < ts.size),
      Denotes assign benv (row[i]'(hsize ▸ hi)) ir ts[i] ∧ HasOp .select ir ts[i]

private theorem EvalRow.extends {assign benv : Nat → IrVal} {row : Array IrVal}
    {ir out : Ir} {ts : SSet} (h : EvalRow assign benv row ir ts) (ext : IrExtends ir out)
    : EvalRow assign benv row out ts := by
  obtain ⟨size, h⟩ := h
  exact ⟨size, fun i hi => ⟨(h i hi).1.extends ext, (h i hi).2.extends (h i hi).1.1 ext⟩⟩

private theorem buildReadAt {ir : Ir} {assign env : Nat → IrVal} {l : SList} {k : Tm}
    {idx off : Int} (wf : IrWF ir) (hoff : BinderClosed ir assign l.off)
    (hOff : evalClosed ir assign l.off = .int off)
    (hk : Denotes assign env (.int idx) ir k)
    (ha : ∀ a ∈ l.arrs, BinderClosed ir assign a)
    : Builds ir (l.get k) (EvalRow assign env (recordAt ir assign l idx)) := by
  apply (addT_spec wf assign env ((hoff.wire hOff).atEnv env) hk).bind
  intro mid k wm em hv
  have hr := buildReadRow wm (l := l) hv (fun a h => (ha a h).extends em)
  have ho := buildReadRow_ops (l := l) wm hv.1 (fun a h => (ha a h).1.mono em.1)
  refine ⟨hr.1, hr.2.1, ?_⟩
  obtain ⟨size, hvals⟩ := hr.2.2
  refine ⟨by simpa [recordAt] using size, ?_⟩
  intro i hi
  have hidx : i < l.arrs.size := size ▸ hi
  have hv := hvals i hidx
  rw [getElem!_pos _ i hi] at hv
  have he : evalClosed mid assign l.arrs[i] = evalClosed ir assign l.arrs[i] :=
    evalTm_extends em assign env0 _ (ha _ (Array.getElem_mem hidx)).1
  rw [he] at hv
  have eq : (recordAt ir assign l idx)[i]'(by simpa [recordAt] using hidx) =
      (evalClosed ir assign l.arrs[i]).apply (off + idx) := by
    unfold recordAt
    rw [hOff]
    exact Array.getElem_map _ _
  exact ⟨eq.symm ▸ hv, ho.2.2 i hi⟩

private def prefixExpr (l canon : SList) (ci : Tm) : GM Tm := do
  let hi ← addK ci (-1)
  foldAll (.int 0) hi fun k => do SSet.eqS (← l.get k) (← canon.get k)

private theorem prefixExpr_framed (l canon : SList) (ci : Tm)
    : Framed (prefixExpr l canon ci) :=
  (Framed.addK _ _).bind
    fun hi =>
      Framed.foldAll _ hi _
        fun k =>
          (Framed.logGet _ k).bind
            fun a =>
              (Framed.logGet _ k).bind fun b => Framed.eqFields a b

private def compareRow (a b : Array IrVal) : Bool :=
  (a.zip b).all fun p => p.1.eqScalar p.2

private theorem compareRow_iff {a b : Array IrVal} (hs : a.size = b.size)
    (well
      : ∀ i (hi : i < a.size),
          ∃ s, (s = .bool ∨ s = .int) ∧ a[i].hasSort s ∧ (b[i]'(hs ▸ hi)).hasSort s)
    : compareRow a b = true ↔ a = b := by
  unfold compareRow
  rw [Array.all_eq_true]
  have hz : (a.zip b).size = a.size := by simp [← hs]
  have he (i : Nat) (hi : i < (a.zip b).size) :
      ((a.zip b)[i].1.eqScalar (a.zip b)[i].2) = true ↔
      a[i]'(hz ▸ hi) = b[i]'(hs ▸ (hz ▸ hi)) := by
    rw [Array.getElem_zip]
    obtain ⟨s, h, ha, hb⟩ := well i (hz ▸ hi)
    rcases h with rfl | rfl
    · rw [boolOfSort ha, boolOfSort hb]; simp [IrVal.eqScalar]
    · rw [intOfSort ha, intOfSort hb]; simp [IrVal.eqScalar]
  constructor
  · intro h
    apply Array.ext hs
    intro i hi _
    exact (he i (hz.symm ▸ hi)).mp (h i (hz.symm ▸ hi))
  · intro h i hi
    exact (he i hi).mpr (by simp [h])

/-- Closed backing columns, including indices outside a logical list slice. -/
structure ScopedBacking (ir : Ir) (assign : Nat → IrVal) (n : Nat) (l : SList)
    : Prop where
  off : BinderClosed ir assign l.off
  offInt : IntAtLeast 0 (evalClosed ir assign l.off)
  arrs : ∀ t ∈ l.arrs, BinderClosed ir assign t
  sorted : LogBackingSorted ir assign l
  width : l.arrs.size = E_RC_START n + n

theorem ScopedBacking.extends {ir out : Ir} {assign : Nat → IrVal} {n : Nat} {l : SList}
    (h : ScopedBacking ir assign n l) (ext : IrExtends ir out)
    : ScopedBacking out assign n l := by
  have he : evalClosed out assign l.off = evalClosed ir assign l.off :=
    evalTm_extends ext assign env0 _ h.off.1
  exact ⟨h.off.extends ext, he.symm ▸ h.offInt,
    fun _ ht => (h.arrs _ ht).extends ext, h.sorted.extends ext (fun _ ht => (h.arrs _ ht).1), h.width⟩

private theorem ScopedBacking.record_eq {ir out : Ir} {assign : Nat → IrVal} {n : Nat}
    {l : SList} (h : ScopedBacking ir assign n l) (ext : IrExtends ir out) (x : Int)
    : recordAt out assign l x = recordAt ir assign l x :=
  recordAt_extends ext h.off.1 (fun _ hmem => (h.arrs _ hmem).1) x

private theorem ScopedBacking.rowSort {ir : Ir} {assign : Nat → IrVal} {n : Nat}
    {l canon : SList} (lenc : ScopedBacking ir assign n l)
    (cenc : ScopedBacking ir assign n canon) (x : Int)
    : ∃ hs : (recordAt ir assign l x).size = (recordAt ir assign canon x).size,
        ∀ i (hi : i < (recordAt ir assign l x).size),
          ∃ s,
            (s = .bool ∨ s = .int)
            ∧ (recordAt ir assign l x)[i].hasSort s
            ∧ ((recordAt ir assign canon x)[i]'(hs ▸ hi)).hasSort s := by
  have hs : (recordAt ir assign l x).size = (recordAt ir assign canon x).size := by
    simp [recordAt, lenc.width, cenc.width]
  refine ⟨
    hs,
    fun i hi =>
      ⟨
        _,
        ?_,
        recordAt_sorted lenc.sorted x i hi,
        recordAt_sorted cenc.sorted x i (hs ▸ hi)
      ⟩
  ⟩
  split <;> simp

private theorem buildPrefix {ir : Ir} {assign : Nat → IrVal} {n commit : Nat}
    {l canon : SList} {ci : Tm} (wf : IrWF ir) (lenc : ScopedBacking ir assign n l)
    (cenc : ScopedBacking ir assign n canon)
    (hi : Wire assign (fun _ => .int commit) ir ci)
    : Builds ir (prefixExpr l canon ci)
        (Wire assign
          fun _ =>
            .bool
              ((foldIndices 0 ((commit : Int) + (-1))).all
                fun k =>
                  compareRow (recordAt ir assign l k) (recordAt ir assign canon k))) := by
  unfold prefixExpr
  apply (buildAddK wf hi (-1)).bind
  intro mid top wm em vm
  apply buildFold wm (wireInt mid assign 0) vm _
    (fun k => compareRow (recordAt ir assign l k) (recordAt ir assign canon k))
  intro _ base k wb eb _ x inner hv
  have ex := em.trans eb
  have kl := (lenc.extends ex).offInt
  unfold IntAtLeast at kl
  obtain ⟨off, ofl, _⟩ := kl
  have hl := buildReadAt wb (lenc.off.extends ex) ofl hv (fun _ ht => (lenc.arrs _ ht).extends ex)
  rw [lenc.record_eq ex x] at hl
  refine Builds.bind (m := l.get k) hl ?_
  intro ra a wa ea va
  have et := ex.trans ea
  have kc := (cenc.extends et).offInt
  unfold IntAtLeast at kc
  obtain ⟨offc, ofc, _⟩ := kc
  have hc := buildReadAt wa (cenc.off.extends et) ofc (hv.extends ea)
    (fun _ ht => (cenc.arrs _ ht).extends et)
  rw [cenc.record_eq et x] at hc
  refine Builds.bind (m := canon.get k) hc ?_
  intro rb b wr er vb
  obtain ⟨sa, va⟩ := va.extends er
  obtain ⟨sb, vb⟩ := vb
  obtain ⟨size, hs⟩ := lenc.rowSort cenc x
  have ha (i : Nat) (hi : i < a.size) :
      Denotes assign inner ((recordAt ir assign l x)[i]'(sa ▸ hi)) rb a[i] ∧
        NotInput rb assign inner a[i] :=
    ⟨(va i hi).1, (va i hi).2.notInput (show Op.select ≠ .not from nofun) assign inner⟩
  have hb (i : Nat) (hi : i < b.size) :
      Denotes assign inner ((recordAt ir assign canon x)[i]'(sb ▸ hi)) rb b[i] ∧
        NotInput rb assign inner b[i] :=
    ⟨(vb i hi).1, (vb i hi).2.notInput (show Op.select ≠ .not from nofun) assign inner⟩
  exact buildEqFields wr sa sb size ha hb hs _ (compareRow_iff size hs)

private theorem prefix_exact {ir : Ir} {assign : Nat → IrVal} {n commit : Nat}
    {l canon : SList} {ci : Tm} (wf : CutIrWF ir)
    (lenc : ScopedBacking ir assign n l) (cenc : ScopedBacking ir assign n canon)
    (hi : Wire assign (fun _ => .int commit) ir ci) (desc : String)
    : Exact ir assign (prefixExpr l canon ci >>= fun t => Gen.require t desc)
        (∀ k < commit, logFields ir assign l k = logFields ir assign canon k) := by
  let bit := (foldIndices 0 ((commit : Int) + (-1))).all fun k =>
    compareRow (recordAt ir assign l k) (recordAt ir assign canon k)
  have h := @Exact.requireWire ir assign _ bit wf (prefixExpr_framed l canon ci)
    (buildPrefix wf.dag lenc cenc hi) desc
  have hp : bit = true ↔ ∀ k < commit, logFields ir assign l k = logFields ir assign canon k := by
    have hlen : ((commit : Int) + (-1) - 0 + 1).toNat = commit := by omega
    simp only [bit, foldIndices, hlen, List.all_eq_true, List.forall_mem_map, List.mem_range, Int.zero_add,
      Int.ofNat_eq_natCast, recordAt_eq]
    apply forall₂_congr
    intro k hk
    obtain ⟨size, sortable⟩ := lenc.rowSort cenc (k : Int)
    exact compareRow_iff size sortable
  with_reducible exact h.iff hp

private def prefixCheck (i : Nat) (node : SNode) (canon : SList) : GM Unit :=
  prefixExpr node.log canon node.ci
  >>= fun t => Gen.require t s!"node {i}: committed_logs_comparable"

private def checkedCutWithCanon (n : Nat) (bootstrap : Finset NodeID)
    (nodes : Array SNode) (canon : SList)
    : GM Unit :=
  forIn (List.range n) ()
    fun i _ => do
      Consensus.MidTrace.InitInvariant.constrainNode ⟨n⟩ bootstrap i nodes[i]!
      forIn (List.range' (i + 1) (n - (i + 1))) ()
        fun j _ => do
          election nodes i j
          pure (.yield ())
      prefixCheck i nodes[i]! canon
      pure (.yield ())

private theorem constrain_canon_eq (n : Nat) (bootstrap : Finset NodeID)
    (nodes : Array SNode) (hn : 1 < n)
    : Consensus.MidTrace.InitInvariant.constrain ⟨n⟩ bootstrap nodes false
      = (declareLog ⟨n⟩ (.int 0) >>= checkedCutWithCanon n bootstrap nodes) := by
  have hl (m : GM Unit) : (m >>= fun _ => pure ()) = m := by
    have h : (fun _ : Unit => pure () : Unit → GM Unit) = pure := by funext u; cases u; rfl
    rw [h, bind_pure]
  unfold Consensus.MidTrace.InitInvariant.constrain
  simp only [Bool.not_false, Bool.true_and, decide_eq_true_eq, hn, ite_true, Ctx.nodes,
    map_eq_pure_bind, bind_assoc, pure_bind, hl]
  apply congrArg (Bind.bind (declareLog ⟨n⟩ (.int 0)))
  funext canon
  unfold checkedCutWithCanon
  apply congrArg (forIn (List.range n) ())
  funext i acc
  apply congrArg
    (Bind.bind (Consensus.MidTrace.InitInvariant.constrainNode ⟨n⟩ bootstrap i nodes[i]!))
  funext _
  simp only [Std.Legacy.Range.forIn_eq_forIn_range', Std.Legacy.Range.size,
    Nat.div_one, Nat.add_sub_cancel, election, electionExpr, prefixCheck, prefixExpr, bind_assoc]

private theorem NodeScoped.backing {ir : Ir} {assign : Nat → IrVal} {n : Nat} {s : SNode}
    (scope : NodeScoped ir assign s) (enc : NodeEncodedWell ir assign n s)
    (storage : LogBackingSorted ir assign s.log)
    : ScopedBacking ir assign n s.log :=
  ⟨scope.logOff, enc.log.off, fun _ ht => scope.logArr ht, storage, enc.log.size⟩

private def LocalElections (bootstrap : Finset NodeID) (nodes : List (NodeID × NodeState))
    : Prop :=
  (∀ i a, (i, a) ∈ nodes → NodeChecks bootstrap i a)
  ∧ (∀ i a j b,
      (i, a) ∈ nodes
      → (j, b) ∈ nodes
      → i < j
      → ¬(a.role = .primary ∧ b.role = .primary ∧ a.currentTerm = b.currentTerm))

private def CommittedRows (ir : Ir) (assign : Nat → IrVal) (n : Nat)
    (nodes : Array SNode) (rows : Nat → Array IrVal)
    : Prop :=
  ∀ i < n,
  ∀ k < (decodeNode ir assign n nodes[i]!).commitIndex,
    logFields ir assign nodes[i]!.log k = rows k

private theorem checkedCutWithCanon_exact (ir : Ir) (assign : Nat → IrVal) (n : Nat)
    (bootstrap : Finset NodeID) (nodes : Array SNode) (canon : SList) (wf : CutIrWF ir)
    (scope : ∀ i < n, NodeScoped ir assign nodes[i]!)
    (enc : ∀ i < n, NodeEncodedWell ir assign n nodes[i]!)
    (backing : ∀ i < n, LogBackingSorted ir assign nodes[i]!.log)
    (canonEnc : ScopedBacking ir assign n canon) (hb : ∀ i ∈ bootstrap, i < n)
    : Exact ir assign (checkedCutWithCanon n bootstrap nodes canon)
        (LocalElections bootstrap (concreteNodes ir assign n nodes)
          ∧ CommittedRows ir assign n nodes (logFields ir assign canon)) := by
  let state (i : Nat) := decodeNode ir assign n nodes[i]!
  let safe (i j : Nat) := ¬((state i).role = .primary ∧ (state j).role = .primary ∧
    (state i).currentTerm = (state j).currentTerm)
  let rows (i : Nat) := ∀ k < (state i).commitIndex,
    logFields ir assign nodes[i]!.log k = logFields ir assign canon k
  let p (i : Nat) := checkNode bootstrap i (state i) = .ok () ∧
    ((∀ j ∈ List.range' (i + 1) (n - (i + 1)), safe i j) ∧ rows i)
  let action (i : Nat) : GM Unit := do
    Consensus.MidTrace.InitInvariant.constrainNode ⟨n⟩ bootstrap i nodes[i]!
    forIn (List.range' (i + 1) (n - (i + 1))) () fun j _ => do
      election nodes i j
      pure (.yield ())
    prefixCheck i nodes[i]! canon
  have he : Exact ir assign
      (forIn (List.range n) () fun i _ => do action i; pure (.yield ()))
      (∀ i ∈ List.range n, p i) := by
    apply exactFor (f := action) _ p wf
    intro i hi mid wm em
    have hi := List.mem_range.mp hi
    have hs (j : Nat) (hj : j < n) (r : Ir) (ext : IrExtends ir r) := (scope j hj).extends ext
    have he (j : Nat) (hj : j < n) (r : Ir) (ext : IrExtends ir r) :=
      (enc j hj).extends (scope j hj) ext
    have hd (j : Nat) (hj : j < n) (r : Ir) (ext : IrExtends ir r) :
        decodeNode r assign n nodes[j]! = state j := decodeNode_extends (scope j hj) ext
    have hback (r : Ir) (ext : IrExtends ir r) :=
      (backing i hi).extends ext (fun _ hm => ((scope i hi).logArr hm).1)
    have hnode : Exact mid assign (Consensus.MidTrace.InitInvariant.constrainNode ⟨n⟩ bootstrap i nodes[i]!)
        (checkNode bootstrap i (state i) = .ok ()) := by
      rw [← hd i hi mid em]
      exact constrainNode_iff mid assign n i bootstrap nodes[i]! wm
        (hs i hi mid em) (he i hi mid em) (hback mid em) hi hb
    refine hnode.then ?_
    intro mid2 wm2 em2
    let tail := (List.range' (i + 1) (n - (i + 1)))
    have hel : Exact mid2 assign (forIn tail () fun j _ => do election nodes i j; pure (.yield ()))
        (∀ j ∈ tail, safe i j) := by
      apply exactFor _ (safe i) wm2
      intro j hj r wr ex
      obtain ⟨lo, upper⟩ := List.mem_range'_1.mp hj
      have hj' : j < n := by omega
      have e := em.trans (em2.trans ex)
      unfold election safe
      rw [← hd i hi r e, ← hd j hj' r e]
      exact election_exact wr (hs i hi r e) (hs j hj' r e) (he i hi r e) (he j hj' r e)
    refine hel.then ?_
    intro r wr er
    have e := em.trans (em2.trans er)
    let s := nodes[i]!
    have src := (scope i hi).backing (enc i hi) (backing i hi)
    have ci := ((scope i hi) s.ci (by simp [s, nodeTerms])).natWire (enc i hi).ci
    have h := prefix_exact wr (src.extends e) (canonEnc.extends e) (ci.extends e)
      s!"node {i}: committed_logs_comparable"
    apply h.iff
    change (∀ k < (state i).commitIndex,
      logFields r assign s.log k = logFields r assign canon k) ↔ rows i
    apply forall₂_congr
    intro k hk
    rw [← recordAt_eq k, ← recordAt_eq k, src.record_eq e k, canonEnc.record_eq e k]
    rfl
  have hp : (∀ i ∈ List.range n, p i) ↔
      LocalElections bootstrap (concreteNodes ir assign n nodes) ∧
        CommittedRows ir assign n nodes (logFields ir assign canon) := by
    unfold LocalElections CommittedRows
    simp only [mem_concreteNodes]
    constructor
    · intro h
      refine ⟨⟨?_, ?_⟩, fun i hi => (h i (List.mem_range.mpr hi)).2.2⟩
      · rintro i a ⟨hi, ha⟩
        subst a
        exact (checkNode_iff _ _ _).mp (h i (List.mem_range.mpr hi)).1
      · rintro i a j b ⟨hi, ha⟩ ⟨hj, hb⟩ hij
        subst a b
        have hlo : i + 1 ≤ j := Nat.succ_le_of_lt hij
        have hhi : j < (i + 1) + (n - (i + 1)) := by
          rw [Nat.add_comm, Nat.sub_add_cancel (Nat.succ_le_of_lt hi)]
          exact hj
        exact (h i (List.mem_range.mpr hi)).2.1 j (List.mem_range'_1.mpr ⟨hlo, hhi⟩)
    · rintro ⟨⟨hn, safe⟩, hr⟩ i hi
      have h := List.mem_range.mp hi
      refine ⟨(checkNode_iff _ _ _).mpr (hn i (state i) ⟨h, rfl⟩), ?_, hr i h⟩
      intro j hj
      obtain ⟨lo, upper⟩ := List.mem_range'_1.mp hj
      exact safe i (state i) j (state j) ⟨h, rfl⟩ ⟨by omega, rfl⟩ (Nat.lt_of_succ_le lo)
  simpa only [checkedCutWithCanon, action, bind_assoc] using he.iff hp

private def arrDeclaration (instruction : Nat) (s : Srt) : Node :=
  ⟨.arrVar (some 0) none, #[], .arr s, #[], instruction⟩

private theorem declareCols_list (srts : List Srt) (ir : Ir)
    : (srts.mapM fun s => declareArr (.arr s) (some 0)).run ir
      = (
        (List.range srts.length).map fun i => .ref (ir.nodes.size + i),
        {
          ir with
            nodes := ir.nodes ++ (srts.map (arrDeclaration ir.instruction)).toArray
        }
      ) := by
  induction srts generalizing ir with
  | nil => simp [List.mapM_nil, pure, StateT.pure, StateT.run]
  | cons s ss ih =>
      rw [List.mapM_cons, GenLib.run_bind]
      let mid := { ir with nodes := ir.nodes.push (arrDeclaration ir.instruction s) }
      change (do
          let ts ← ss.mapM fun s => declareArr (.arr s) (some 0)
          pure (.ref ir.nodes.size :: ts) : GM (List Tm)).run mid = _
      rw [GenLib.run_bind, ih]
      have hList
          : (List.range (ss.length + 1)).map (fun i => (.ref (ir.nodes.size + i) : Tm))
            = .ref ir.nodes.size
              :: (List.range ss.length).map (fun i => .ref (mid.nodes.size + i)) := by
        rw [List.range_succ_eq_map]
        simp [List.map_map, Function.comp_def, mid, Nat.add_comm, Nat.add_left_comm]
      simp only [List.length_cons, hList]
      have eq : mid.nodes ++ (ss.map (arrDeclaration ir.instruction)).toArray =
          ir.nodes ++ ((s :: ss).map (arrDeclaration ir.instruction)).toArray := by
        simp [mid]
      simp only [StateT.run, StateT.pure, Pure.pure, mid] at *
      rw [eq]

private theorem declareCols (srts : Array Srt) (ir : Ir)
    : (srts.mapM fun s => declareArr (.arr s) (some 0)).run ir
      = (
        (Array.range srts.size).map fun i => .ref (ir.nodes.size + i),
        { ir with nodes := ir.nodes ++ srts.map (arrDeclaration ir.instruction) }
      ) := by
  rw [← Array.toArray_toList (xs := srts), List.mapM_toArray, map_eq_pure_bind, GenLib.run_bind,
    declareCols_list]
  simp [StateT.run, StateT.pure, Pure.pure]
  have mapEq {α β : Type} (f : α → β) (xs : Array α) :
      (xs.toList.map f).toArray = xs.map f := by
    rw [← Array.toList_map, Array.toArray_toList]
  rw [mapEq, ← Array.toList_range, mapEq]

private theorem declareCols_specs (srts : Array Srt) (ir : Ir) (wf : IrWF ir)
    : let (a, out) := (srts.mapM fun s => declareArr (.arr s) (some 0)).run ir
      IrWF out
      ∧ IrExtends ir out
      ∧ out.cmds = ir.cmds
      ∧ out.falsified = ir.falsified
      ∧ out.nodes.size = ir.nodes.size + srts.size
      ∧ a.size = srts.size
      ∧ ∀ i,
          i < srts.size
          → a[i]! = .ref (ir.nodes.size + i)
            ∧ out.nodes[ir.nodes.size + i]! = arrDeclaration ir.instruction srts[i]! := by
  have h := Builds.mapArray wf srts (fun s => declareArr (.arr s) (some 0))
    (fun out s t => TmHasSort out (.arr s) t)
    (fun _ _ _ _ ext ht => ht.extends ext)
    (fun mid s wm _ _ =>
      (declareArr_spec wm (.arr s) (some 0) none (fun _ => .int 0) env0).mono
        (fun _ _ _ _ h => h.2.1))
  unfold Builds at h
  rw [declareCols] at h ⊢
  refine ⟨h.1, h.2.1, rfl, rfl, by simp, by simp, fun i hi => ⟨?_, ?_⟩⟩
  · rw [getElem!_pos _ i (by simp; exact hi), Array.getElem_map, Array.getElem_range]
  · rw [getElem!_pos _ _ (by simpa using hi), Array.getElem_append_right (by omega)]
    simp [getElem!_pos srts i hi]

private theorem indexedMap {α β : Type} (xs : Array α) (f : Nat → α → GM β)
    : xs.mapIdxM f = (xs.zipIdx).mapM (fun (a, i) => f i a) := by
  have hl (ys : List α) (acc : Array β) :
      List.mapIdxM.go f ys acc =
        (do
          let bs ← (ys.zipIdx acc.size).mapM (fun (a, i) => f i a)
          pure (acc.toList ++ bs)) := by
    induction ys generalizing acc with
    | nil => simp [List.mapIdxM.go]
    | cons a ys ih =>
        simp only [List.mapIdxM.go, List.zipIdx_cons, List.mapM_cons, bind_assoc,
          pure_bind]
        apply congrArg (Bind.bind (f acc.size a))
        funext b
        simp [ih, Array.size_push]
  rw [← Array.toArray_toList (xs := xs), List.mapIdxM_toArray]
  have hz : (xs.toList.toArray.zipIdx).toList = xs.toList.zipIdx := by simp
  rw [← Array.toArray_toList (xs := xs.toList.toArray.zipIdx), hz, List.mapM_toArray]
  unfold List.mapIdxM
  simp [hl, bind_pure]

private theorem Framed.ite (c a b : Tm) : Framed (iteT c a b) := by
  cases c with
  | bool k => cases k <;> exact Framed.pure _
  | int _ => exact Framed.pure _
  | ref j =>
      simp only [iteT]
      split
      · exact Framed.pure _
      · apply (Framed.srtOf a).bind
        intro s
        split
        · split
          · exact Framed.pure _
          · exact Framed.notT _
          · exact Framed.orL _
          · exact (Framed.notT _).bind fun _ => Framed.andL _
          · exact (Framed.notT _).bind fun _ => Framed.orL _
          · exact Framed.andL _
          · exact Framed.mk _ _ _ _ rfl
        · exact Framed.mk _ _ _ _ rfl

private theorem Framed.lam (elem : Srt) (body : Tm → GM Tm) (h : ∀ t, Framed (body t))
    : Framed (lam elem body) :=
  (Framed.binders _ _ (fun vs => (h vs[0]!).bind fun _ => Framed.pure _)).bind
    fun _ =>
      Framed.mk _ _ _ _ rfl

private theorem buildLambda {ir : Ir} {assign : Nat → IrVal} (wf : IrWF ir)
    (elem : Srt) (body : Tm → GM Tm) (v : Int → IrVal)
    (hbody
      : ∀ env mid k,
          IrWF mid
          → IrExtends ir mid
          → TmClosed mid k
          → ∀ x : Int,
              let inner := bindValue env (bvarId k) (.int x)
              Denotes assign inner (.int x) mid k
              → Builds mid (body k) (Denotes assign inner (v x)))
    : Builds ir (lam elem body) (Wire assign fun _ => .arr v) := by
  apply wireBuilds
  intro env
  apply GenLib.lam_spec elem body assign env v
  let post (out : Ir) (r : Tm × Tm) :=
    TmClosed out r.1 ∧ TmClosed out r.2 ∧
      ∀ x : Int, evalTm out assign (bindValue env (bvarId r.1) (.int x)) r.2 = v x
  apply (binders_spec wf #[.int] _ post ?_).mono (by intro _ _ _ _ h; exact h.2)
  intro mid vs wm ext hvars hsize _
  let k := vs[0]!
  have hm : k ∈ vs := by
    have h : 0 < vs.size := by simp [hsize]
    change vs[0]! ∈ vs
    rw [getElem!_pos vs 0 h]
    exact Array.getElem_mem h
  obtain ⟨id, hId, hk, hop⟩ := hvars k hm
  have closed : TmClosed mid k := hk ▸ hId
  have evalK (x : Int) : Denotes assign (bindValue env (bvarId k) (.int x)) (.int x) mid k := by
    refine ⟨closed, ?_⟩
    rw [hk, evalTm_ref_node wm assign _ hId]
    simp [evalOp, hop, bvarId, bindValue]
  have hb (x : Int) := hbody env mid k wm ext closed x (evalK x)
  have hrs : Builds mid (body k) (fun out t =>
      TmClosed out t ∧ ∀ x : Int, evalTm out assign (bindValue env (bvarId k) (.int x)) t = v x) :=
    ⟨(hb 0).1, (hb 0).2.1, (hb 0).2.2.1, fun x => (hb x).2.2.2⟩
  apply hrs.bind
  intro out t wo eo ⟨ht, hv⟩
  apply Builds.pure wo
  refine ⟨closed.mono eo.1, ht, ?_⟩
  intro x
  change evalTm { out with depth := ir.depth } assign (bindValue env (bvarId k) (.int x)) t = v x
  rw [evalTm_same_nodes (a := { out with depth := ir.depth }) (b := out) rfl]
  exact hv x

private def canonDefault (i : Nat) : Tm := if i == E_REQ then .int 0 else .bool false

private theorem maskIte {ir : Ir} {assign env : Nat → IrVal} {c a : Tm}
    {bit : Bool} {value : IrVal} {i : Nat} (wf : IrWF ir)
    (hc : Denotes assign env (.bool bit) ir c) (nc : NotInput ir assign env c)
    (ha : Denotes assign env value ir a)
    (hs : value.hasSort (if i = E_REQ then .int else .bool))
    : Builds ir (iteT c a (canonDefault i))
        (Denotes assign env
          (if bit then
              value
            else
              IrVal.default (if i = E_REQ then .int else .bool))) := by
  have emit {t : Tm} (srt : Srt) (v : IrVal)
      (hv : Denotes assign env v ir t) :
      Builds ir (mk .ite #[c, a, t] srt) (Denotes assign env (if bit then value else v)) :=
    mk_denotes wf .ite _ _ _ (by simp [hc.1, ha.1, hv.1]) assign env _
      (fun _ => by simp [evalOp, hc.2, ha.2, hv.2, IrVal.asBool])
  have dt0 := Denotes.int ir assign env 0
  have df := Denotes.bool ir assign env false
  have one (s : Srt) (ht : TmHasSort ir s a) (hs' : s ≠ .bool) :
      Builds ir (iteT c a (canonDefault i)) (Denotes assign env
        (if bit then value else IrVal.default (if i = E_REQ then .int else .bool))) := by
    by_cases h : i = E_REQ
    · have h' := iteT_nonBool_spec wf hs' hc.1 ht dt0.1 assign env
      simpa only [canonDefault, beq_iff_eq, h, ite_true, hc.2, ha.2, dt0.2,
        IrVal.asBool, IrVal.default] using h'
    · have h' := iteT_nonBool_spec wf hs' hc.1 ht df.1 assign env
      simpa only [canonDefault, beq_iff_eq, h, ite_false, hc.2, ha.2, df.2,
        IrVal.asBool, IrVal.default] using h'
  have haSort : ∃ s, TmHasSort ir s a := by
    cases a with
    | int _ => exact ⟨.int, rfl⟩
    | bool _ => exact ⟨.bool, rfl⟩
    | ref i => exact ⟨_, ha.1, rfl⟩
  obtain ⟨s, ht⟩ := haSort
  by_cases hb : s = .bool
  · subst s
    by_cases h : i = E_REQ
    · have bad : evalTm ir assign env (.int 0) = .int 0 := dt0.2
      simp only [canonDefault, beq_iff_eq, h, ite_true, IrVal.default]
      cases c with
      | bool b =>
          have he : b = bit := by simpa [evalTm] using hc.2
          subst b
          cases bit
          · exact Builds.pure wf dt0
          · exact Builds.pure wf ha
      | int _ => have h := hc.2; simp [evalTm] at h
      | ref j =>
          have hr : a ≠ .int 0 := by
            intro h
            subst a
            change Srt.bool = .int at ht
            cases ht
          simp only [iteT, beq_iff_eq, hr, ite_false]
          apply Builds.readSort ht
          simp only [ite_true]
          cases a with
          | int _ => contradiction
          | bool b =>
              have hx := ha.2
              rw [← hx] at hs
              simp [h, evalTm, IrVal.hasSort] at hs
          | ref k => exact emit .bool (.int 0) dt0
    · have hs' : value.hasSort .bool := by simpa [h] using hs
      have ha' := ha
      rw [boolOfSort hs'] at ha'
      have h' := iteT_bool_spec wf assign env hc ha' df ht nc
      simp only [canonDefault, beq_iff_eq, h, ite_false, IrVal.default]
      rw [boolOfSort hs']
      cases bit <;> exact h'
  · exact one s ht hb

private def canonMaskBody (n i : Nat) (sig has a k : Tm) : GM Tm := do
  let tx ← notT (← select sig k)
  let present ←
    if E_CFG_START <= i && i < E_RC_START n then
      andL [tx, ← select has k]
    else
      pure tx
  iteT present (← select a k) (canonDefault i)

private def canonMaskVal (n i : Nat) (sig has a : IrVal) : IrVal :=
  if !sig.asBool
      && (if E_CFG_START <= i && i < E_RC_START n then has.asBool else true) then
    a
  else
    IrVal.default (if i = E_REQ then .int else .bool)

private theorem canonMaskBody_framed (n i : Nat) (sig has a k : Tm)
    : Framed (canonMaskBody n i sig has a k) := by
  unfold canonMaskBody
  apply (Framed.select _ _).bind
  intro s
  apply (Framed.notT _).bind
  intro tx
  split
  · exact (Framed.select _ _).bind fun h =>
      (Framed.andL [tx,h]).bind fun p => (Framed.select a k).bind fun v =>
        Framed.ite p v (canonDefault i)
  · exact (Framed.pure tx).bind fun p => (Framed.select a k).bind fun v =>
      Framed.ite p v (canonDefault i)

private theorem buildSelectAt {ir : Ir} {assign env : Nat → IrVal} {a k : Tm} {x : Int}
    (wf : IrWF ir) (ha : BinderClosed ir assign a) (hk : Denotes assign env (.int x) ir k)
    : Builds ir (select a k)
        (fun out t =>
          Denotes assign env ((evalClosed ir assign a).apply x) out t
          ∧ HasOp .select out t) := by
  have hr := select_denotes wf ha.1 hk.1 assign env
  rw [ha.2 env, hk.2] at hr
  have hop := select_hasOp wf ha.1 hk.1
  exact ⟨hr.1, hr.2.1, hr.2.2, hop.2.2⟩

private theorem buildCanonMaskBody {ir : Ir} {assign env : Nat → IrVal} {sig has a k : Tm}
    {x : Int} (wf : IrWF ir) (n i : Nat) (hs : BinderClosed ir assign sig)
    (hh : BinderClosed ir assign has) (ha : BinderClosed ir assign a)
    (bs : (evalClosed ir assign sig).hasSort (.arr .bool))
    (bh : (evalClosed ir assign has).hasSort (.arr .bool))
    (ba : (evalClosed ir assign a).hasSort (.arr (if i = E_REQ then .int else .bool)))
    (hk : Denotes assign env (.int x) ir k)
    : Builds ir (canonMaskBody n i sig has a k)
        (Denotes assign env
          (canonMaskVal n i ((evalClosed ir assign sig).apply x)
            ((evalClosed ir assign has).apply x)
            ((evalClosed ir assign a).apply x))) := by
  let sv := (evalClosed ir assign sig).apply x
  let hv := (evalClosed ir assign has).apply x
  let av := (evalClosed ir assign a).apply x
  unfold canonMaskBody
  have hsel := buildSelectAt wf hs hk
  have hvb : sv = .bool sv.asBool := boolOfSort (sort_apply bs x)
  change Builds ir (select sig k) _ at hsel
  refine Builds.bind (m := select sig k) hsel ?_
  intro r1 s1 w1 e1 ⟨vs, os⟩
  change Denotes assign env sv r1 s1 at vs
  rw [hvb] at vs
  have hn := notT_spec w1 assign env vs (os.notInput (show Op.select ≠ .not from nofun) assign env)
  have ng := newNotInput w1 vs os (show Op.select ≠ .not from nofun)
  have hnt : Builds r1 (notT s1) (fun out t =>
      Denotes assign env (.bool !sv.asBool) out t ∧ NotInput out assign env t) :=
    ⟨hn.1, hn.2.1, hn.2.2, ng.2.2⟩
  refine Builds.bind (m := notT s1) hnt ?_
  intro r2 tx w2 e2 ⟨vtx, gtx⟩
  have e12 := e1.trans e2
  by_cases hcfg : E_CFG_START ≤ i ∧ i < E_RC_START n
  · simp only [decide_eq_true_eq, Bool.and_eq_true, hcfg]
    have hHas := buildSelectAt w2 (hh.extends e12) (hk.extends e12)
    have oldHas : evalClosed r2 assign has = evalClosed ir assign has :=
      evalTm_extends e12 assign env0 _ hh.1
    rw [oldHas] at hHas
    refine Builds.bind (m := select has k) hHas ?_
    intro r3 has3 w3 e3 ⟨v3, o3⟩
    have known : hv = .bool hv.asBool := boolOfSort (sort_apply bh x)
    change Denotes assign env hv r3 has3 at v3
    rw [known] at v3
    have vtx' := vtx.extends e3
    have ha3 := and2_spec w3 assign env vtx' v3
    have ga3 := andL_notInput w3 [tx, has3] assign env (by
      intro t ht
      simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
      rcases ht with rfl | rfl
      · exact ⟨vtx'.1, _, vtx'.2⟩
      · exact ⟨v3.1, _, v3.2⟩) (by
      intro t ht
      simp only [List.mem_cons, List.not_mem_nil, or_false] at ht
      rcases ht with rfl | rfl
      · exact gtx.extends w2 e3 vtx.1
      · exact o3.notInput (show Op.select ≠ .not from nofun) assign env)
    have h := show Builds r3 (andL [tx,has3]) (fun out t =>
        Denotes assign env (.bool (!sv.asBool && hv.asBool)) out t ∧ NotInput out assign env t) from
      ⟨ha3.1, ha3.2.1, ha3.2.2, ga3.2.2⟩
    refine Builds.bind (m := andL [tx,has3]) h ?_
    intro mid guard wm em ⟨vg, gg⟩
    have ext := e12.trans (e3.trans em)
    have hac := buildSelectAt wm (ha.extends ext) (hk.extends ext)
    rw [show evalClosed mid assign a = evalClosed ir assign a from evalTm_extends ext assign env0 _ ha.1] at hac
    refine Builds.bind (m := select a k) hac ?_
    intro out v wo eo ⟨v, _⟩
    have h := maskIte (i := i) wo (vg.extends eo) (gg.extends wm eo vg.1) v (sort_apply ba x)
    simpa only [canonMaskVal, hcfg, Bool.and_eq_true, decide_eq_true_eq, true_and, ite_true] using h
  · simp only [decide_eq_true_eq, Bool.and_eq_true, hcfg, ite_false, pure_bind]
    have hac := buildSelectAt w2 (ha.extends e12) (hk.extends e12)
    rw [show evalClosed r2 assign a = evalClosed ir assign a from evalTm_extends e12 assign env0 _ ha.1] at hac
    refine Builds.bind (m := select a k) hac ?_
    intro out v wo eo ⟨vv, _⟩
    have h := maskIte (i := i) wo (vtx.extends eo) (gtx.extends w2 eo vtx.1) vv (sort_apply ba x)
    simpa only [canonMaskVal, hcfg, Bool.and_eq_true, decide_eq_true_eq, ite_false, Bool.and_true] using h

private def colSort (i : Nat) : Srt := if i = E_TERM ∨ i = E_REQ then .int else .bool

private theorem entrySrts_size (n : Nat)
    : (Ctx.entrySrts ⟨n⟩).size = E_RC_START n + n := by
  simp [Ctx.entrySrts, E_RC_START, E_CFG_START]
  omega

private theorem entrySrts_get (n i : Nat) (hi : i < (Ctx.entrySrts ⟨n⟩).size)
    : (Ctx.entrySrts ⟨n⟩)[i]! = colSort i := by
  rw [getElem!_pos (Ctx.entrySrts ⟨n⟩) i hi]
  unfold Ctx.entrySrts at *
  change (#[Srt.int, .bool, .int, .bool] ++ Array.replicate (2 * n) .bool)[i] = _
  by_cases small : i < 4
  · rw [Array.getElem_append_left (by exact small)]
    have h : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by omega
    rcases h with rfl | rfl | rfl | rfl <;> rfl
  · rw [Array.getElem_append_right (by change 4 ≤ i; omega), Array.getElem_replicate]
    have h : ¬(i = E_TERM ∨ i = E_REQ) := by simp only [E_TERM, E_REQ]; omega
    simp [colSort, h]

private def declareBase (n : Nat) : GM (Array Tm) :=
  (Ctx.entrySrts ⟨n⟩).mapM fun s => declareArr (.arr s) (some 0)

private def maskColumn (n : Nat) (fields : Array Tm) (i : Nat) (a : Tm) : GM Tm := do
  if i == E_TERM || i == E_SIG then return a
  lam (Ctx.entrySrts ⟨n⟩)[i]! (canonMaskBody n i fields[E_SIG]! fields[E_HAS_CFG]! a)

private def packedColumn (n : Nat) (columns : Nat → Int → IrVal) (i : Nat) (k : Int)
    : IrVal :=
  if i = E_TERM ∨ i = E_SIG then
    columns i k
  else
    canonMaskVal n i (columns E_SIG k) (columns E_HAS_CFG k) (columns i k)

private theorem packedColumn_sort (n : Nat) (columns : Nat → Int → IrVal) (i : Nat)
    (hs : ∀ i < E_RC_START n + n, ∀ k, (columns i k).hasSort (colSort i))
    (hi : i < E_RC_START n + n) (k : Int)
    : (packedColumn n columns i k).hasSort (colSort i) := by
  unfold packedColumn
  split
  · exact hs i hi k
  · rename_i h
    have hn : i ≠ E_TERM := fun e => h (.inl e)
    unfold canonMaskVal
    let b := !(columns E_SIG k).asBool &&
      (if E_CFG_START <= i && i < E_RC_START n then (columns E_HAS_CFG k).asBool else true)
    change (if b then columns i k else IrVal.default (if i = E_REQ then .int else .bool)).hasSort _
    split
    · exact hs i hi k
    · have he : colSort i = (if i = E_REQ then Srt.int else .bool) := by simp [colSort, hn]
      rw [← he]
      unfold colSort
      split <;> trivial

private theorem buildMaskColumn {ir : Ir} {assign : Nat → IrVal} {n i : Nat} {a : Tm}
    {fields : Array Tm} {columns : Nat → Int → IrVal}
    (wf : IrWF ir) (hi : i < fields.size) (sz : fields.size = E_RC_START n + n)
    (ha : a = fields[i]!)
    (hc : ∀ j < fields.size, Wire assign (fun _ => .arr (columns j)) ir fields[j]!)
    (ht : ∀ j < fields.size, ∀ k, (columns j k).hasSort (colSort j))
    : Builds ir (maskColumn n fields i a)
        (Wire assign fun _ => .arr (packedColumn n columns i)) := by
  subst a
  unfold maskColumn packedColumn
  simp only [Bool.or_eq_true, beq_iff_eq]
  by_cases hs : i = E_TERM ∨ i = E_SIG
  · simp only [hs, ite_true]
    exact Builds.pure wf (hc i hi)
  · simp only [hs, ite_false]
    have hsidx : E_SIG < fields.size := by rw [sz]; simp only [E_SIG, E_RC_START, E_CFG_START]; omega
    have hhidx : E_HAS_CFG < fields.size := by rw [sz]; simp only [E_HAS_CFG, E_RC_START, E_CFG_START]; omega
    have ins (j : Nat) (hj : j < fields.size) : BinderClosed ir assign fields[j]! :=
      ⟨(hc j hj).1, fun env => ((hc j hj).2 env).trans ((hc j hj).2 env0).symm⟩
    have hf (j : Nat) (hj : j < fields.size) :
        (evalClosed ir assign fields[j]!).hasSort (.arr (colSort j)) := by
      change (evalTm ir assign env0 fields[j]!).hasSort _
      rw [(hc j hj).2 env0]
      exact ht j hj
    have v1 : (evalClosed ir assign fields[E_SIG]!).hasSort (.arr .bool) := by
      simpa [colSort, E_SIG, E_TERM, E_REQ] using hf E_SIG hsidx
    have v2 : (evalClosed ir assign fields[E_HAS_CFG]!).hasSort (.arr .bool) := by
      simpa [colSort, E_HAS_CFG, E_TERM, E_REQ] using hf E_HAS_CFG hhidx
    have v3 : (evalClosed ir assign fields[i]!).hasSort (.arr (if i = E_REQ then .int else .bool)) := by
      simpa [colSort, show i ≠ E_TERM from fun h => hs (.inl h)] using hf i hi
    apply buildLambda wf
    intro _ mid k wm ext _ x inner hk
    have ev (j : Nat) (hj : j < fields.size) :
        evalClosed mid assign fields[j]! = .arr (columns j) :=
      ((hc j hj).extends ext).2 env0
    have sc (j : Nat) (hj : j < fields.size) :
        evalClosed mid assign fields[j]! = evalClosed ir assign fields[j]! :=
      evalTm_extends ext assign env0 _ (hc j hj).1
    have h := buildCanonMaskBody wm n i ((ins E_SIG hsidx).extends ext)
      ((ins E_HAS_CFG hhidx).extends ext) ((ins i hi).extends ext)
      (by rw [sc E_SIG hsidx]; exact v1) (by rw [sc E_HAS_CFG hhidx]; exact v2)
      (by rw [sc i hi]; exact v3) hk
    rw [ev E_SIG hsidx, ev E_HAS_CFG hhidx, ev i hi] at h
    exact h

private theorem maskColumns_framed (n : Nat) (fields : Array Tm)
    : Framed (fields.mapIdxM (maskColumn n fields)) := by
  rw [indexedMap]
  apply Framed.mapArray fields.zipIdx (fun (t, i) => maskColumn n fields i t)
  rintro ⟨a, i⟩
  change Framed (maskColumn n fields i a)
  unfold maskColumn
  split
  · exact Framed.pure a
  · exact Framed.lam _ _ (canonMaskBody_framed n i fields[E_SIG]! fields[E_HAS_CFG]! a)

private theorem buildMaskColumns {ir : Ir} {assign : Nat → IrVal} {n : Nat}
    {fields : Array Tm} {columns : Nat → Int → IrVal}
    (wf : IrWF ir) (sz : fields.size = E_RC_START n + n)
    (hc : ∀ j < fields.size, Wire assign (fun _ => .arr (columns j)) ir fields[j]!)
    (ht : ∀ j < fields.size, ∀ k, (columns j k).hasSort (colSort j))
    : Builds ir (fields.mapIdxM (maskColumn n fields))
        (fun out arrs =>
          arrs.size = fields.size
          ∧ ∀ i (hi : i < arrs.size),
              Wire assign (fun _ => .arr (packedColumn n columns i)) out arrs[i]) := by
  rw [indexedMap]
  let rel (out : Ir) (p : Tm × Nat) (t : Tm) :=
    Wire assign (fun _ => .arr (packedColumn n columns p.2)) out t
  apply (Builds.mapArray wf fields.zipIdx (fun (t, i) => maskColumn n fields i t) rel
    (fun _ _ _ _ ext ht => ht.extends ext) ?_).mono
  · intro out arrs _ _ ⟨hl, hv⟩
    refine ⟨hl.trans Array.size_zipIdx, fun i hi => ?_⟩
    simpa only [rel, Array.getElem_zipIdx, Nat.zero_add] using hv i hi
  · intro mid p wm ext hm
    obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp hm
    have hf : i < fields.size := by simpa using hi
    simp only [Array.getElem_zipIdx, Nat.zero_add, rel]
    exact buildMaskColumn wm hf sz (getElem!_pos fields i hf).symm
      (fun j hj => (hc j hj).extends ext) ht

private def rawCols (_n : Nat) (ir : Ir) (assign : Nat → IrVal) : Nat → Int → IrVal :=
  fun i k => (assign (ir.nodes.size + i)).apply k

private theorem declareBase_models {n : Nat} {ir : Ir} {assign : Nat → IrVal}
    (wf : CutIrWF ir)
    (cols
      : ∀ i < E_RC_START n + n,
          (assign (ir.nodes.size + i)).hasSort (.arr (colSort i))
          ∧ (assign (ir.nodes.size + i)).inBounds (some 0) none)
    : IrModels ((declareBase n).run ir).2 assign ↔ IrModels ir assign := by
  have specs := declareCols_specs (Ctx.entrySrts ⟨n⟩) ir wf.dag
  let mid := ((declareBase n).run ir).2
  have ex : IrExtends ir mid := specs.2.1
  have cf : mid.cmds = ir.cmds := specs.2.2.1
  have sz : mid.nodes.size = ir.nodes.size + (E_RC_START n + n) :=
    specs.2.2.2.2.1.trans (congrArg (ir.nodes.size + ·) (entrySrts_size n))
  change IrModels mid assign ↔ IrModels ir assign
  constructor
  · intro hm
    exact IrModels.restrict ex wf.commands (fun _ hc => cf.symm ▸ hc) (fun _ _ => rfl) hm
  · intro hm
    constructor
    · intro i hi
      by_cases h : i < ir.nodes.size
      · simpa only [ex.node h] using hm.1 i h
      · have idx : i - ir.nodes.size < E_RC_START n + n := by omega
        have hidx : i - ir.nodes.size < (Ctx.entrySrts ⟨n⟩).size := (entrySrts_size n).symm ▸ idx
        have jEq : ir.nodes.size + (i - ir.nodes.size) = i := by omega
        have hn := (specs.2.2.2.2.2.2 _ hidx).2
        change mid.nodes[ir.nodes.size + (i - ir.nodes.size)]! =
          arrDeclaration ir.instruction (Ctx.entrySrts ⟨n⟩)[i - ir.nodes.size]! at hn
        have hn' : mid.nodes[i]! = arrDeclaration ir.instruction (colSort (i - ir.nodes.size)) := by
          simpa only [jEq, entrySrts_get n _ hidx] using hn
        rw [getElem!_pos mid.nodes i hi] at hn'
        rw [hn']
        have hv := cols _ idx
        rw [jEq] at hv
        exact hv
    · intro cmd hcmd
      rw [cf] at hcmd
      cases cmd with
      | instr _ => trivial
      | require t d =>
          exact (evalTm_extends ex assign env0 t (wf.commands t d hcmd)).trans
            (hm.2 _ hcmd)

private theorem declareBase_wf {n : Nat} {ir : Ir} (wf : CutIrWF ir)
    : CutIrWF ((declareBase n).run ir).2 ∧ IrExtends ir ((declareBase n).run ir).2 := by
  have specs := declareCols_specs (Ctx.entrySrts ⟨n⟩) ir wf.dag
  let mid := ((declareBase n).run ir).2
  have h : IrWF mid := specs.1
  have ex : IrExtends ir mid := specs.2.1
  have hc : mid.cmds = ir.cmds := specs.2.2.1
  have hf : mid.falsified = ir.falsified := specs.2.2.2.1
  refine ⟨⟨h, ?_, ?_⟩, ex⟩
  · intro hh
    exact hc.symm ▸ wf.falsified (hf ▸ hh)
  · intro t d hm
    exact (wf.commands t d (hc ▸ hm)).mono ex.1

private theorem declareBase_wires {n : Nat} {ir : Ir} {assign : Nat → IrVal}
    (wf : IrWF ir)
    (ha : ∀ i < E_RC_START n + n, (assign (ir.nodes.size + i)).hasSort (.arr (colSort i)))
    : let (a, out) := (declareBase n).run ir
      a.size = E_RC_START n + n
      ∧ ∀ i < a.size, Wire assign (fun _ => .arr (rawCols n ir assign i)) out a[i]! := by
  let a := ((declareBase n).run ir).1
  let out := ((declareBase n).run ir).2
  have specs := declareCols_specs (Ctx.entrySrts ⟨n⟩) ir wf
  have sa : a.size = (Ctx.entrySrts ⟨n⟩).size := specs.2.2.2.2.2.1
  have sz : out.nodes.size = ir.nodes.size + (Ctx.entrySrts ⟨n⟩).size := specs.2.2.2.2.1
  refine ⟨sa.trans (entrySrts_size n), ?_⟩
  intro i hi
  change i < a.size at hi
  change Wire assign (fun _ => .arr (rawCols n ir assign i)) out a[i]!
  have hi' : i < (Ctx.entrySrts ⟨n⟩).size := sa ▸ hi
  have idIn : ir.nodes.size + i < out.nodes.size := by omega
  have he : a[i]! = .ref (ir.nodes.size + i) := (specs.2.2.2.2.2.2 i hi').1
  have hn : out.nodes[ir.nodes.size + i] = arrDeclaration ir.instruction (colSort i) := by
    have h : out.nodes[ir.nodes.size + i]! = arrDeclaration ir.instruction (Ctx.entrySrts ⟨n⟩)[i]! :=
      (specs.2.2.2.2.2.2 i hi').2
    simpa only [getElem!_pos out.nodes (ir.nodes.size + i) idIn, entrySrts_get n i hi'] using h
  rw [he]
  refine ⟨idIn, fun env => ?_⟩
  have owf : IrWF out := specs.1
  rw [evalTm_ref_node owf assign _ idIn, hn]
  have v := ha i ((entrySrts_size n) ▸ hi')
  cases he : assign (ir.nodes.size + i) with
  | arr f =>
      simp only [evalOp, arrDeclaration, he, IrVal.arr.injEq]
      funext k
      change f k = (assign (ir.nodes.size + i)).apply k
      rw [he]
      rfl
  | int _ | bool _ => simp [he, IrVal.hasSort] at v

private theorem declareCanon_eq (n : Nat)
    : declareLog ⟨n⟩ (.int 0)
      = (do
          let a ← declareBase n
          let arrs ← a.mapIdxM (maskColumn n a)
          pure ⟨arrs, .int 0, .int 0⟩) := by
  unfold declareLog declareLogWithBases declareBase maskColumn canonMaskBody canonDefault
  simp only [map_eq_pure_bind, bind_assoc, pure_bind]

private theorem canon_generated {ir : Ir} {assign : Nat → IrVal} {n : Nat}
    (wf : CutIrWF ir)
    (ha : ∀ i < E_RC_START n + n, (assign (ir.nodes.size + i)).hasSort (.arr (colSort i)))
    : let (l, out) := (declareLog ⟨n⟩ (.int 0)).run ir
      CutIrWF out
      ∧ IrExtends ((declareBase n).run ir).2 out
      ∧ ScopedBacking out assign n l
      ∧ (∀ k (i : Nat) (hi : i < l.arrs.size),
          (logFields out assign l k)[i]'(by simpa [logFields] using hi)
          = packedColumn n (rawCols n ir assign) i k)
      ∧ (IrModels out assign ↔ IrModels ((declareBase n).run ir).2 assign) := by
  rw [declareCanon_eq]
  let a := ((declareBase n).run ir).1
  let mid := ((declareBase n).run ir).2
  have wm := (declareBase_wf (n := n) wf).1
  have hbase := declareBase_wires (n := n) wf.dag ha
  have hsz : a.size = E_RC_START n + n := hbase.1
  have hbuild := buildMaskColumns (n := n) (columns := rawCols n ir assign) wm.dag hsz hbase.2
    (fun i hi k => sort_apply (ha i (hsz ▸ hi)) k)
  have ht := Checks.expr (assign := assign) wm (maskColumns_framed n a) hbuild
  have h (out : Ir) (arrs : Array Tm) (hw : CutIrWF out) (ext : IrExtends mid out)
      (model : IrModels out assign ↔ IrModels mid assign)
      (sz : arrs.size = a.size)
      (wire : ∀ i (hi : i < arrs.size),
        Wire assign (fun _ => .arr (packedColumn n (rawCols n ir assign) i)) out arrs[i]) :
      let l : SList := ⟨arrs, .int 0, .int 0⟩
      CutIrWF out ∧ IrExtends mid out ∧ ScopedBacking out assign n l ∧
        (∀ k (i : Nat) (hi : i < l.arrs.size),
          (logFields out assign l k)[i]'(by simpa [logFields] using hi) =
            packedColumn n (rawCols n ir assign) i k) ∧ (IrModels out assign ↔ IrModels mid assign) := by
    refine ⟨hw, ext, ?_, ?_, model⟩
    · refine ⟨⟨trivial, fun env => (Denotes.int out assign env 0).2.trans
        (Denotes.int out assign env0 0).2.symm⟩, ⟨0, (Denotes.int out assign env0 0).2, by omega⟩,
        ?_, ?_, sz.trans hsz⟩
      · intro t hm
        obtain ⟨i, hi, rfl⟩ := Array.mem_iff_getElem.mp hm
        exact ⟨(wire i hi).1, fun env => ((wire i hi).2 env).trans ((wire i hi).2 env0).symm⟩
      · intro i hi
        change (evalTm out assign env0 arrs[i]!).hasSort _
        rw [getElem!_pos arrs i hi, (wire i hi).2 env0]
        exact packedColumn_sort n _ _ (fun j hj k => sort_apply (ha j hj) k) ((sz.trans hsz) ▸ hi)
    · intro k i hi
      have h0 : evalClosed out assign (.int 0) = .int 0 := (Denotes.int out assign env0 0).2
      let l : SList := ⟨arrs, .int 0, .int 0⟩
      let kk := (evalClosed out assign (.int 0)).asInt + (k : Int)
      have hsz' : i < (logFields out assign l k).size := by simpa [logFields, l] using hi
      have h' : (logFields out assign l k)[i]! = (evalClosed out assign arrs[i]).apply kk :=
        fields_index out assign l kk i hi
      change (logFields out assign l k)[i] = _
      rw [← getElem!_pos (logFields out assign l k) i hsz', h',
        show evalClosed out assign arrs[i] = _ from (wire i hi).2 env0]
      simp [kk, h0, IrVal.asInt, IrVal.apply]
  exact h _ _ ht.1 ht.2.1 ht.2.2.1 ht.2.2.2.1 ht.2.2.2.2

private theorem entryFields_size (n : Nat) (e : Entry)
    : (entryFields n e).size = E_RC_START n + n := by
  simp [entryFields, E_RC_START, E_CFG_START, Nat.add_assoc]

private theorem entryFields_bits (n : Nat) (e : Entry)
    : (entryFields n e)[E_SIG]! = .bool e.content.isSignature
      ∧ (entryFields n e)[E_HAS_CFG]! = .bool e.content.metadata.configuration.isSome
      ∧ (entryFields n e)[E_REQ]!
        = .int
            (match e.content with
              | .signature => 0
              | .transaction req _ => (req : Int)) := by
  constructor
  · unfold entryFields
    rw [getElem!_pos _ _ (by simp [E_SIG]; omega),
      Array.getElem_append_left (by simp [E_SIG]; omega), Array.getElem_append_left (by simp [E_SIG])]
    rfl
  · constructor
    · unfold entryFields
      rw [getElem!_pos _ _ (by simp [E_HAS_CFG]; omega),
        Array.getElem_append_left (by simp [E_HAS_CFG]; omega), Array.getElem_append_left (by simp [E_HAS_CFG])]
      rfl
    · unfold entryFields
      rw [getElem!_pos _ _ (by simp [E_REQ]; omega),
        Array.getElem_append_left (by simp [E_REQ]; omega), Array.getElem_append_left (by simp [E_REQ])]
      cases e.content <;> rfl

private theorem entryFields_cfg (n : Nat) (e : Entry) (i : Nat)
    (lo : E_CFG_START ≤ i) (hi : i < E_RC_START n)
    : (entryFields n e)[i]!
      = .bool (decide (i - E_CFG_START ∈ e.content.metadata.configuration.getD ∅)) := by
  have size := entryFields_size n e
  rw [getElem!_pos (entryFields n e) i (by omega)]
  unfold entryFields
  dsimp only
  rw [Array.getElem_append_left (by
    simp only [Array.size_append, Array.size_map, Array.size_range]
    change i < 4 + n
    exact hi), Array.getElem_append_right (by exact lo), Array.getElem_map, Array.getElem_range]
  rfl

private theorem entryFields_rc (n : Nat) (e : Entry) (i : Nat)
    (lo : E_RC_START n ≤ i) (hi : i < E_RC_START n + n)
    : (entryFields n e)[i]!
      = .bool
          (decide (i - E_RC_START n ∈ e.content.metadata.retirementConfirmations)) := by
  rw [getElem!_pos (entryFields n e) i (by rw [entryFields_size]; exact hi)]
  unfold entryFields
  dsimp only
  rw [Array.getElem_append_right (by
    simp only [Array.size_append, Array.size_map, Array.size_range]
    exact lo), Array.getElem_map, Array.getElem_range]
  simp [E_RC_START, E_CFG_START]
  rfl

private theorem entryFields_column (n : Nat) (e : Entry) (i : Nat)
    (hi : i < E_RC_START n + n)
    : ((entryFields n e)[i]!).hasSort (colSort i)
      ∧ ((entryFields n e)[i]!).inBounds (some 0) none := by
  have hbits := entryFields_bits n e
  by_cases small : i < E_CFG_START
  · have h : i = E_TERM ∨ i = E_SIG ∨ i = E_REQ ∨ i = E_HAS_CFG := by
      simp only [E_TERM, E_SIG, E_REQ, E_HAS_CFG, E_CFG_START] at *
      omega
    rcases h with rfl | rfl | rfl | rfl
    · unfold entryFields
      rw [getElem!_pos _ _ (by simp [E_TERM]; omega),
        Array.getElem_append_left (by simp [E_TERM]; omega), Array.getElem_append_left (by simp [E_TERM])]
      simp [colSort, IrVal.hasSort, IrVal.inBounds, E_TERM]
    · rw [hbits.1]
      simp [colSort, IrVal.hasSort, IrVal.inBounds, E_SIG, E_TERM, E_REQ]
      split <;> omega
    · rw [hbits.2.2]
      cases e.content <;> simp [colSort, IrVal.hasSort, IrVal.inBounds, E_REQ]
    · rw [hbits.2.1]
      simp [colSort, IrVal.hasSort, IrVal.inBounds, E_HAS_CFG, E_TERM, E_REQ]
      split <;> omega
  · have hn : ¬(i = E_TERM ∨ i = E_REQ) := by
      simp only [E_TERM, E_REQ, E_CFG_START] at *
      omega
    by_cases inCfg : i < E_RC_START n
    · rw [entryFields_cfg n e i (Nat.le_of_not_gt small) inCfg]
      simp [colSort, hn, IrVal.hasSort, IrVal.inBounds]
      split <;> omega
    · rw [entryFields_rc n e i (Nat.le_of_not_gt inCfg) hi]
      simp [colSort, hn, IrVal.hasSort, IrVal.inBounds]
      split <;> omega

private theorem packedColumn_entry (n : Nat) (entry : Int → Entry) (i : Nat)
    (hi : i < E_RC_START n + n) (x : Int)
    : packedColumn n (fun i k => (entryFields n (entry k))[i]!) i x
      = (entryFields n (entry x))[i]! := by
  let e := entry x
  have hbits := entryFields_bits n e
  by_cases skip : i = E_TERM ∨ i = E_SIG
  · simp [packedColumn, skip]
  · simp only [packedColumn, skip, ite_false, canonMaskVal]
    change (if !(entryFields n e)[E_SIG]!.asBool &&
        (if E_CFG_START <= i && i < E_RC_START n then (entryFields n e)[E_HAS_CFG]!.asBool else true)
      then (entryFields n e)[i]!
      else IrVal.default (if i = E_REQ then .int else .bool)) = (entryFields n e)[i]!
    rw [hbits.1, hbits.2.1]
    by_cases inCfg : E_CFG_START ≤ i ∧ i < E_RC_START n
    · have hreq : i ≠ E_REQ := by simp only [E_REQ, E_CFG_START] at *; omega
      rw [entryFields_cfg n e i inCfg.1 inCfg.2]
      have hh : (decide (E_CFG_START ≤ i) && decide (i < E_RC_START n)) = true := by simp [inCfg.1, inCfg.2]
      rw [ite_eq_left hh]
      cases ec : e.content with
      | signature =>
          simp [EntryContent.isSignature, EntryContent.metadata, hreq, IrVal.default, IrVal.asBool]
      | transaction req metadata =>
          cases hm : metadata.configuration <;>
            simp [hm, EntryContent.isSignature, EntryContent.metadata, hreq, IrVal.default, IrVal.asBool]
    · have hh : ¬(decide (E_CFG_START ≤ i) && decide (i < E_RC_START n)) = true := by simpa using inCfg
      rw [ite_eq_right hh]
      cases ec : e.content with
      | transaction req metadata =>
          simp [EntryContent.isSignature, IrVal.asBool]
      | signature =>
          simp only [EntryContent.isSignature, IrVal.asBool, Bool.not_true,
            Bool.false_and, Bool.false_eq_true, ite_false]
          by_cases small : i < E_CFG_START
          · have h : i = E_REQ ∨ i = E_HAS_CFG := by
              simp only [E_TERM, E_SIG, E_REQ, E_HAS_CFG, E_CFG_START] at *
              omega
            rcases h with rfl | rfl
            · simp [hbits.2.2, ec, IrVal.default]
            · rw [hbits.2.1, ec]
              rfl
          · have hrc : E_RC_START n ≤ i := by omega
            have hreq : i ≠ E_REQ := by simp only [E_REQ, E_CFG_START] at *; omega
            rw [entryFields_rc n e i hrc hi]
            simp [ec, EntryContent.metadata, hreq, IrVal.default]

private theorem comparePrefix_at {a b : List Entry} {k i : Nat}
    (ha : i < a.length) (hb : i < b.length) (hi : i < k)
    (h : a.take k = b.take k)
    : a[i] = b[i] := by
  have hia : i < (a.take k).length := by simp only [List.length_take]; omega
  have hib : i < (b.take k).length := by simp only [List.length_take]; omega
  have ht := congrArg (fun l : List Entry => l[i]?) h
  rwa [List.getElem?_eq_getElem hia, List.getElem?_eq_getElem hib, Option.some.injEq,
    List.getElem_take, List.getElem_take]
    at ht

private theorem comparePrefix_of {a b : List Entry} {k : Nat}
    (ha : k ≤ a.length) (hb : k ≤ b.length)
    (h
      : ∀ i (hi : i < k),
          a[i]'(Nat.lt_of_lt_of_le hi ha) = b[i]'(Nat.lt_of_lt_of_le hi hb))
    : a.take k = b.take k := by
  apply List.ext_getElem
  · simp [List.length_take, Nat.min_eq_left ha, Nat.min_eq_left hb]
  · intro i hi _
    rw [List.getElem_take, List.getElem_take]
    exact h i (by simpa [List.length_take, Nat.min_eq_left ha] using hi)

private theorem cutRows_check {ir : Ir} {assign : Nat → IrVal} {n : Nat}
    {nodes : Array SNode} {bootstrap : Finset NodeID} {rows : Nat → Array IrVal}
    (loc : LocalElections bootstrap (concreteNodes ir assign n nodes))
    (common : CommittedRows ir assign n nodes rows)
    : Consensus.MidTrace.InitInvariant.check bootstrap
        { nodes := concreteNodes ir assign n nodes, network := [] }
      = .ok () := by
  rw [check_iff]
  simp only [List.not_mem_nil, false_implies, implies_true, and_true]
  intro i a ha
  refine ⟨loc.1 i a ha, ?_⟩
  intro j b hb hij
  refine ⟨loc.2 i a j b ha hb hij, ?_⟩
  have ha0 := (NodeChecks.frontier (loc.1 i a ha)).1
  have hb0 := (NodeChecks.frontier (loc.1 j b hb)).1
  obtain ⟨hia, ea⟩ := mem_concreteNodes.mp ha
  obtain ⟨hib, eb⟩ := mem_concreteNodes.mp hb
  subst a b
  apply comparePrefix_of (Nat.le_trans (Nat.min_le_left _ _) ha0) (Nat.le_trans (Nat.min_le_right _ _) hb0)
  intro k hk
  have kl := Nat.lt_of_lt_of_le hk (Nat.min_le_left _ _)
  have kr := Nat.lt_of_lt_of_le hk (Nat.min_le_right _ _)
  have il : k < (decodeLog ir assign n nodes[i]!.log).length := Nat.lt_of_lt_of_le kl ha0
  have jl : k < (decodeLog ir assign n nodes[j]!.log).length := Nat.lt_of_lt_of_le kr hb0
  change ((decodeLog ir assign n nodes[i]!.log)[k]'il) = ((decodeLog ir assign n nodes[j]!.log)[k]'jl)
  simp only [decodeLog, List.getElem_ofFn]
  rw [common i hia k kl, common j hib k kr]

private theorem entriesWitness {ir : Ir} {assign : Nat → IrVal} {n : Nat}
    {nodes : Array SNode} {bootstrap : Finset NodeID}
    (en : ∀ i < n, NodeEncodedWell ir assign n nodes[i]!)
    (check
      : Consensus.MidTrace.InitInvariant.check bootstrap
          { nodes := concreteNodes ir assign n nodes, network := [] }
        = .ok ())
    : LocalElections bootstrap (concreteNodes ir assign n nodes)
      ∧ ∃ entries : Int → Entry,
          CommittedRows ir assign n nodes (fun k => entryFields n (entries k)) := by
  classical
  have hc := (check_iff _ _).mp check
  refine ⟨⟨fun i a h => (hc.1 i a h).1,
    fun i a j b ha hb h => ((hc.1 i a ha).2 j b hb h).1⟩, ?_⟩
  let state (i : Nat) := decodeNode ir assign n nodes[i]!
  have mem (i : Nat) (hi : i < n) :
      (i, state i) ∈ concreteNodes ir assign n nodes := mem_concreteNodes.mpr ⟨hi, rfl⟩
  have len (i : Nat) (hi : i < n) : (state i).commitIndex ≤ (state i).log.length :=
    (NodeChecks.frontier (hc.1 i (state i) (mem i hi)).1).1
  have pair (i j : Nat) (hi : i < n) (hj : j < n) :
      (state i).log.take (min (state i).commitIndex (state j).commitIndex) =
        (state j).log.take (min (state i).commitIndex (state j).commitIndex) := by
    rcases Nat.lt_trichotomy i j with hij | rfl | hij
    · exact ((hc.1 i (state i) (mem i hi)).2 j (state j) (mem j hj) hij).2
    · rfl
    · rw [Nat.min_comm]
      exact (((hc.1 j (state j) (mem j hj)).2 i (state i) (mem i hi) hij).2).symm
  let covers (k : Int) := ∃ i, i < n ∧ k.toNat < (state i).commitIndex
  let entries (k : Int) : Entry :=
    if h : covers k then
      let a := Classical.choose h
      (state a).log[k.toNat]'(Nat.lt_of_lt_of_le (Classical.choose_spec h).2 (len a (Classical.choose_spec h).1))
    else ⟨0, .signature⟩
  refine ⟨entries, fun i hi k hk => ?_⟩
  have coverage : covers (k : Int) := ⟨i, hi, by simpa only [Int.toNat_natCast] using hk⟩
  let a := Classical.choose coverage
  have ha : a < n := (Classical.choose_spec coverage).1
  have kA : k < (state a).commitIndex := by
    simpa only [Int.toNat_natCast] using (Classical.choose_spec coverage).2
  have kI : k < (state i).log.length := Nat.lt_of_lt_of_le hk (len i hi)
  have kAL : k < (state a).log.length := Nat.lt_of_lt_of_le kA (len a ha)
  have eq := comparePrefix_at kI kAL (Nat.lt_min.mpr ⟨hk, kA⟩) (pair i a hi ha)
  have kRow : k < (evalClosed ir assign nodes[i]!.log.len).asInt.toNat := by
    change k < (decodeLog ir assign n nodes[i]!.log).length at kI
    rwa [decodeLog_length] at kI
  have h := (en i hi).log.entries k kRow
  change entryFields n (decodeEntry n (logFields ir assign nodes[i]!.log k)) =
    logFields ir assign nodes[i]!.log k at h
  rw [← h]
  apply congrArg (entryFields n)
  unfold entries
  rw [dite_eq_left coverage]
  change decodeEntry n (logFields ir assign nodes[i]!.log k) =
    (state a).log[(k : Int).toNat]'_
  simp only [Int.toNat_natCast]
  change (decodeLog ir assign n nodes[i]!.log)[k] = _ at eq
  simpa only [decodeLog, List.getElem_ofFn] using eq

private def allocateEntries (n : Nat) (ir : Ir) (assign : Nat → IrVal)
    (entries : Int → Entry) (id : Nat)
    : IrVal :=
  if id < ir.nodes.size then
    assign id
  else
    .arr fun k => (entryFields n (entries k))[id - ir.nodes.size]!

private theorem allocateEntries_cols (n : Nat) (ir : Ir) (assign : Nat → IrVal)
    (entries : Int → Entry) (i : Nat)
    : allocateEntries n ir assign entries (ir.nodes.size + i)
      = .arr fun k => (entryFields n (entries k))[i]! := by
  have hi : ¬ir.nodes.size + i < ir.nodes.size := by omega
  simp [allocateEntries, hi]

private theorem allocateEntries_agree (n : Nat) (ir : Ir) (assign : Nat → IrVal)
    (entries : Int → Entry)
    : AgreeOn ir.nodes.size assign (allocateEntries n ir assign entries) := by
  intro i hi
  simp [allocateEntries, hi]

private theorem allocateEntries_sorted (n : Nat) (ir : Ir) (assign : Nat → IrVal)
    (entries : Int → Entry)
    : ∀ i < E_RC_START n + n,
        (allocateEntries n ir assign entries (ir.nodes.size + i)).hasSort
          (.arr (colSort i))
        ∧ (allocateEntries n ir assign entries (ir.nodes.size + i)).inBounds (some 0)
            none := by
  intro i hi
  rw [allocateEntries_cols]
  exact ⟨fun k => (entryFields_column n (entries k) i hi).1,
    fun k => (entryFields_column n (entries k) i hi).2⟩

private theorem newCols_model {n : Nat} {ir out : Ir} {assign : Nat → IrVal}
    (wf : IrWF ir) (ext : IrExtends ((declareBase n).run ir).2 out)
    (model : AssignOK out assign)
    : ∀ i < E_RC_START n + n,
        (assign (ir.nodes.size + i)).hasSort (.arr (colSort i))
        ∧ (assign (ir.nodes.size + i)).inBounds (some 0) none := by
  intro i hi
  let base := ((declareBase n).run ir).2
  have specs := declareCols_specs (Ctx.entrySrts ⟨n⟩) ir wf
  have hi' : i < (Ctx.entrySrts ⟨n⟩).size := (entrySrts_size n).symm ▸ hi
  have sz : base.nodes.size = ir.nodes.size + (Ctx.entrySrts ⟨n⟩).size := specs.2.2.2.2.1
  have hv : ir.nodes.size + i < base.nodes.size := by omega
  have ho : ir.nodes.size + i < out.nodes.size := Nat.lt_of_lt_of_le hv ext.1
  have h := model _ ho
  have hn := ext.node hv
  rw [hn]
    at h
  have hNode := (specs.2.2.2.2.2.2 i hi').2
  change base.nodes[ir.nodes.size + i]! = arrDeclaration ir.instruction (Ctx.entrySrts ⟨n⟩)[i]! at hNode
  rw [getElem!_pos base.nodes (ir.nodes.size + i) hv, entrySrts_get n i hi'] at hNode
  rw [hNode] at h
  exact h

private theorem logRow_transport {ir out : Ir} {assign assign' : Nat → IrVal} {n : Nat}
    {l : SList} (scope : ScopedBacking ir assign n l) (ext : IrExtends ir out)
    (ag : AgreeOn ir.nodes.size assign assign') (k : Nat)
    : logFields out assign' l k = logFields ir assign l k := by
  unfold logFields
  rw [evalClosed_extend_assign ext ag _ scope.off.1]
  apply Array.map_congr_left
  intro t ht
  rw [evalClosed_extend_assign ext ag t (scope.arrs t ht).1]

private theorem constrainLarge_fixed {ir : Ir} {assign assign' : Nat → IrVal} {n : Nat}
    {bootstrap : Finset NodeID} {nodes : Array SNode} (wf : CutIrWF ir)
    (scope : ∀ i < n, NodeScoped ir assign nodes[i]!)
    (enc : ∀ i < n, NodeEncodedWell ir assign n nodes[i]!)
    (backing : ∀ i < n, LogBackingSorted ir assign nodes[i]!.log)
    (hb : ∀ i ∈ bootstrap, i < n) (hn : 1 < n) (ag : AgreeOn ir.nodes.size assign assign')
    (cols
      : ∀ i < E_RC_START n + n,
          (assign' (ir.nodes.size + i)).hasSort (.arr (colSort i))
          ∧ (assign' (ir.nodes.size + i)).inBounds (some 0) none)
    : let (canon, mid) := (declareLog ⟨n⟩ (.int 0)).run ir
      let out :=
        ((Consensus.MidTrace.InitInvariant.constrain ⟨n⟩ bootstrap nodes false).run ir).2
      CutIrWF out
      ∧ IrExtends ((declareBase n).run ir).2 out
      ∧ (IrModels out assign'
          ↔ IrModels ir assign
            ∧ LocalElections bootstrap (concreteNodes ir assign n nodes)
            ∧ CommittedRows ir assign n nodes (logFields mid assign' canon)) := by
  let canon := ((declareLog ⟨n⟩ (.int 0)).run ir).1
  let mid := ((declareLog ⟨n⟩ (.int 0)).run ir).2
  let base := ((declareBase n).run ir).2
  rw [constrain_canon_eq n bootstrap nodes hn]
  change CutIrWF _ ∧ IrExtends base _ ∧ (IrModels _ assign' ↔
    IrModels ir assign ∧ LocalElections bootstrap (concreteNodes ir assign n nodes) ∧
      CommittedRows ir assign n nodes (logFields mid assign' canon))
  have hc := canon_generated wf (fun i hi => (cols i hi).1)
  have wfMid : CutIrWF mid := hc.1
  have ext : IrExtends ir mid := (declareBase_wf (n := n) wf).2.trans hc.2.1
  have scope' (i : Nat) (hi : i < n) := (scope i hi).agreeOn ag
  have hs (i : Nat) (hi : i < n) := (scope' i hi).extends ext
  have he (i : Nat) (hi : i < n) := ((enc i hi).agreeOn (scope i hi) ag).extends (scope' i hi) ext
  have hk (i : Nat) (hi : i < n) :=
    ((backing i hi).agreeOn (fun _ hm => ((scope i hi).logArr hm).1) ag).extends ext
      (fun _ hm => ((scope' i hi).logArr hm).1)
  have hp := checkedCutWithCanon_exact mid assign' n bootstrap nodes canon wfMid hs he hk hc.2.2.1 hb
  have hModel : IrModels mid assign' ↔ IrModels ir assign :=
    hc.2.2.2.2.trans ((declareBase_models wf cols).trans (IrModels.agreeOn wf.commands ag).symm)
  have decodeEq (i : Nat) (hi : i < n) :
      decodeNode mid assign' n nodes[i]! = decodeNode ir assign n nodes[i]! :=
    (decodeNode_extends (scope' i hi) ext).trans (decodeNode_agreeOn (scope i hi) ag)
  have hnEq : concreteNodes mid assign' n nodes = concreteNodes ir assign n nodes := by
    unfold concreteNodes
    apply List.map_congr_left
    intro i hi
    rw [decodeEq i (List.mem_range.mp hi)]
  have hr : CommittedRows mid assign' n nodes (logFields mid assign' canon) ↔
      CommittedRows ir assign n nodes (logFields mid assign' canon) := by
    unfold CommittedRows
    apply forall₂_congr
    intro i hi
    rw [decodeEq i hi]
    apply forall₂_congr
    intro k hk'
    rw [logRow_transport ((scope i hi).backing (enc i hi) (backing i hi)) ext ag k]
  have hv : IrModels ((checkedCutWithCanon n bootstrap nodes canon).run mid).2 assign' ↔
      IrModels mid assign' ∧ LocalElections bootstrap (concreteNodes mid assign' n nodes) ∧
      CommittedRows mid assign' n nodes (logFields mid assign' canon) := hp.2.2
  rw [hModel, hnEq, hr] at hv
  exact ⟨hp.1, hc.2.1.trans hp.2.1, hv⟩

private theorem allocateEntries_realizes {ir : Ir} {assign : Nat → IrVal} {n : Nat}
    (wf : CutIrWF ir) (entries : Int → Entry)
    : let (canon, mid) := (declareLog ⟨n⟩ (.int 0)).run ir
      ∀ k : Nat,
        logFields mid (allocateEntries n ir assign entries) canon k
        = entryFields n (entries k) := by
  let a := allocateEntries n ir assign entries
  let canon := ((declareLog ⟨n⟩ (.int 0)).run ir).1
  let mid := ((declareLog ⟨n⟩ (.int 0)).run ir).2
  have generated := canon_generated (n := n) (assign := a) wf
    (fun i hi => (allocateEntries_sorted n ir assign entries i hi).1)
  have sz : canon.arrs.size = E_RC_START n + n := generated.2.2.1.width
  intro k
  change logFields mid a canon k = _
  apply Array.ext
  · simp [logFields, sz, entryFields_size]
  · intro i hi hj
    have hidx : i < canon.arrs.size := by simpa [logFields] using hi
    have h := generated.2.2.2.1 k i hidx
    change (logFields mid a canon k)[i] = packedColumn n (rawCols n ir a) i (k : Int) at h
    rw [h]
    have eq : rawCols n ir a = fun j x => (entryFields n (entries x))[j]! := by
      funext j x
      change (allocateEntries n ir assign entries (ir.nodes.size + j)).apply x = _
      rw [allocateEntries_cols]
      rfl
    rw [eq, packedColumn_entry n entries i (sz ▸ hidx)]
    exact getElem!_pos (entryFields n (entries k)) i hj

private theorem constrain_unshared_large_iff (ir : Ir) (assign : Nat → IrVal) (n : Nat)
    (bootstrap : Finset NodeID) (nodes : Array SNode) (wf : CutIrWF ir)
    (scope : ∀ i < n, NodeScoped ir assign nodes[i]!)
    (enc : ∀ i < n, NodeEncodedWell ir assign n nodes[i]!)
    (backing : ∀ i < n, LogBackingSorted ir assign nodes[i]!.log)
    (hb : ∀ i ∈ bootstrap, i < n) (hn : 1 < n)
    : let out :=
        ((Consensus.MidTrace.InitInvariant.constrain ⟨n⟩ bootstrap nodes false).run ir).2
      CutIrWF out
      ∧ IrExtends ir out
      ∧ ((∃ assign', AgreeOn ir.nodes.size assign assign' ∧ IrModels out assign')
          ↔ IrModels ir assign
            ∧ Consensus.MidTrace.InitInvariant.check bootstrap
                { nodes := concreteNodes ir assign n nodes, network := [] }
              = .ok ()) := by
  let entries : Int → Entry := fun _ => ⟨0, .signature⟩
  let d := allocateEntries n ir assign entries
  have h := constrainLarge_fixed wf scope enc backing hb hn (allocateEntries_agree n ir assign entries)
    (allocateEntries_sorted n ir assign entries)
  refine ⟨h.1, (declareBase_wf (n := n) wf).2.trans h.2.1, ?_⟩
  constructor
  · rintro ⟨a, ha, model⟩
    have cols := newCols_model (n := n) wf.dag h.2.1 model.1
    have he := (constrainLarge_fixed wf scope enc backing hb hn ha cols).2.2
    obtain ⟨initial, localOk, same⟩ := he.mp model
    exact ⟨initial, cutRows_check localOk same⟩
  · rintro ⟨hi, check⟩
    obtain ⟨localOk, entries, rows⟩ := entriesWitness enc check
    refine ⟨allocateEntries n ir assign entries, allocateEntries_agree n ir assign entries, ?_⟩
    have he := (constrainLarge_fixed wf scope enc backing hb hn
      (allocateEntries_agree n ir assign entries) (allocateEntries_sorted n ir assign entries)).2.2
    apply he.mpr
    refine ⟨hi, localOk, fun i hidx k hk => ?_⟩
    exact (rows i hidx k hk).trans ((allocateEntries_realizes wf entries k).symm)

/-- The shared layout adds only constraints; the unshared layout may also
allocate a canonical log. In the latter case the satisfying valuation extends
the input valuation without changing any old declaration. -/
theorem constrain_iff (ir : Ir) (assign : Nat → IrVal) (n : Nat)
    (bootstrap : Finset NodeID) (nodes : Array SNode) (sharedCommitted : Bool)
    (wf : CutIrWF ir)
    (scope : ∀ i < n, NodeScoped ir assign nodes[i]!)
    (enc : ∀ i < n, NodeEncodedWell ir assign n nodes[i]!)
    (backing : ∀ i < n, LogBackingSorted ir assign nodes[i]!.log)
    (hb : ∀ i ∈ bootstrap, i < n)
    (shared
      : sharedCommitted = true
        → ∀ i < n,
          ∀ j < n,
            let a := decodeNode ir assign n nodes[i]!
            let b := decodeNode ir assign n nodes[j]!
            a.log.take (min a.commitIndex b.commitIndex)
            = b.log.take (min a.commitIndex b.commitIndex))
    : let out :=
        ((Consensus.MidTrace.InitInvariant.constrain ⟨n⟩ bootstrap nodes
            sharedCommitted).run
          ir).2
      CutIrWF out
      ∧ IrExtends ir out
      ∧ ((if sharedCommitted then
            IrModels out assign
          else
            ∃ assign', AgreeOn ir.nodes.size assign assign' ∧ IrModels out assign')
          ↔ IrModels ir assign
            ∧ Consensus.MidTrace.InitInvariant.check bootstrap
                { nodes := concreteNodes ir assign n nodes, network := [] }
              = .ok ()) := by
  cases sharedCommitted with
  | true =>
      exact constrain_shared_iff ir assign n bootstrap nodes wf scope enc backing hb
        (shared rfl)
  | false =>
      by_cases hn : n ≤ 1
      · exact constrain_unshared_small_iff ir assign n bootstrap nodes wf scope enc
          backing hb hn
      · exact constrain_unshared_large_iff ir assign n bootstrap nodes wf scope enc
          backing hb (by omega)

end Consensus.MidTrace.Proofs.InitInvariant
