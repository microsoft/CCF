module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Proofs.PureLists
public import MidTrace.Encoder.Encode

import all MidTrace.Proofs.PureLists
import all MidTrace.Encoder.Encode
import all Consensus.Replay.Interpreter
import all MidTrace.Model.InitInvariant
import all Init.Control.Do
import all Init.Control.State
import all Init.Data.Array.QSort.Basic
import Std.Data.HashMap.Lemmas

@[expose] public section

/-!
# Pure trace encoder correspondence

The allocation frame covers every path through `Gen.build`, including early
failure. `packetMatches_spec` and `committableIs_spec` interpret the two wire
predicates. `validateInputs_spec` supplies the cross-group ownership invariant;
`replayFrom_trim` constructs a replay-equivalent bounded cut with no unused
initial envelopes. `build_exact_empty` handles the degenerate universe without
any node-model or invariant hypotheses. `build_exact_noGroups` covers the full
initializer on an arbitrary declared universe. `build_sound` interprets a model
of the entire instruction loop as a bounded replay. Conversely, `build_complete`
constructs selector witnesses in order; `build_exact` combines both directions.
-/

namespace Consensus.MidTrace.Proofs.PureEncode

open Gen PureAst PureLists

def leafSort : Srt → Srt
  | .arr s => leafSort s
  | s => s

def BoolBounds (s : Srt) (lo hi : Option Int) : Prop :=
  leafSort s = .bool → lo.all (· ≤ 0) ∧ hi.all (1 ≤ ·)

def InputOK (op : Op) (s : Srt) : Prop :=
  (∃ lo hi,
    op = .var lo hi
    ∧ (s = .bool ∨ s = .int)
    ∧ BoolBounds s lo hi
    ∧ ∃ v, Value.hasSort s v ∧ v.inBounds lo hi)
  ∨ (∃ lo hi,
      op = .arrVar lo hi
      ∧ (∃ e, s = .arr e)
      ∧ BoolBounds s lo hi
      ∧ ∃ v, Value.hasSort s v ∧ v.inBounds lo hi)

def ProgramModels (p : Program) (σ : Assignment) : Prop :=
  (∀ i (h : i < p.inputs.size),
    match p.inputs[i].1 with
    | .var lo hi | .arrVar lo hi => (σ i).hasSort p.inputs[i].2 ∧ (σ i).inBounds lo hi
    | _ => True)
  ∧ (∀ t why, .require t why ∈ p.cmds.toList → t.eval σ (fun _ => .int 0) = .bool true)

def InputsOK (p : Program) : Prop :=
  ∀ i (h : i < p.inputs.size), InputOK p.inputs[i].1 p.inputs[i].2

theorem inputOK_bool : InputOK (.var (some 0) (some 1)) .bool :=
  .inl ⟨_, _, rfl, .inl rfl, fun _ => ⟨rfl, rfl⟩, .bool false, trivial, ⟨rfl, rfl⟩⟩

theorem inputOK_int {lo hi : Option Int} (k : Int) (hk : lo.all (· ≤ k) ∧ hi.all (k ≤ ·))
    : InputOK (.var lo hi) .int :=
  .inl ⟨lo, hi, rfl, .inr rfl, by intro h; contradiction, .int k, trivial, hk⟩

private theorem zero_sorted (s : Srt) : (Value.zero s).hasSort s := by
  induction s with
  | int | bool => trivial
  | arr _ ih => exact fun _ => ih

private theorem zero_nonnegative (s : Srt) : (Value.zero s).inBounds (some 0) none := by
  induction s with
  | int | bool => exact ⟨rfl, rfl⟩
  | arr _ ih => exact fun _ => ih

theorem inputOK_array (s : Srt) : InputOK (.arrVar (some 0) none) (.arr s) :=
  .inr
    ⟨
      _,
      _,
      rfl,
      ⟨_, rfl⟩,
      fun _ => by decide,
      Value.zero (.arr s),
      zero_sorted _,
      zero_nonnegative _
    ⟩

/-- Every constructor used by symbolic execution preserves its old input declarations. -/
theorem inputsOK_input {p : Program} {op s} (hp : InputsOK p) (h : InputOK op s) (d : Nat)
    : InputsOK (input op s p d).2 := by
  intro i hi
  change i < (p.inputs.push (op,s)).size at hi
  change InputOK (p.inputs.push (op,s))[i].1 (p.inputs.push (op,s))[i].2
  by_cases old : i < p.inputs.size
  · simpa [Array.getElem_push_lt old] using hp i old
  · have eq : i = p.inputs.size := by simp at hi; omega
    subst i
    simpa using h

theorem inputsOK_require {p : Program} (hp : InputsOK p) (t : Tm) (why : String) (d : Nat)
    : InputsOK (require t why p d).2 := by
  unfold require
  split
  · exact hp
  split
  · unfold falsify
    change InputsOK (if p.falsified.isSome then p else _)
    split <;> exact hp
  exact hp

/-! ## Frame rule for input allocation -/

class Frame (m : Type → Type) [Monad m] where
  good {α : Type} : m α → Prop
  ret {α : Type} (x : α) : good (pure x)
  seq {α β : Type} {x : m α} {f : α → m β} : good x → (∀ a, good (f a)) → good (x >>= f)

private instance : Frame BuildM where
  good x := ∀ p d, InputsOK p → InputsOK (x p d).2
  ret _ _ _ hp := hp
  seq hx hf p d hp := hf _ _ _ (hx p d hp)

private instance {m : Type → Type} [Monad m] [Frame m] {ρ : Type}
    : Frame (ReaderT ρ m) where
  good x := ∀ r, Frame.good (x r)
  ret x _ := Frame.ret x
  seq hx hf r := Frame.seq (hx r) (fun a => hf a r)

private instance {m : Type → Type} [Monad m] [Frame m] {s : Type}
    : Frame (StateT s m) where
  good x := ∀ st, Frame.good (x st)
  ret x st := Frame.ret (x, st)
  seq hx hf st := Frame.seq (hx st) (fun (a, st') => hf a st')

section
variable {m : Type → Type} [Monad m] [Frame m]
variable {α β : Type}

private theorem frame_map [LawfulMonad m] (f : α → β) {x : m α} (h : Frame.good x)
    : Frame.good (f <$> x) := by
  rw [map_eq_pure_bind]
  exact Frame.seq h (fun _ => Frame.ret _)

private theorem frame_list_mapM [LawfulMonad m] (xs : List α) (f : α → m β)
    (h : ∀ a ∈ xs, Frame.good (f a))
    : Frame.good (xs.mapM f) := by
  induction xs with
  | nil => exact Frame.ret _
  | cons a xs ih =>
      rw [List.mapM_cons]
      exact Frame.seq (h a (by simp))
        (fun _ => Frame.seq (ih (fun a ha => h a (by simp [ha]))) (fun _ => Frame.ret _))

private theorem frame_array_mapM [LawfulMonad m] (xs : Array α) (f : α → m β)
    (h : ∀ a ∈ xs, Frame.good (f a))
    : Frame.good (xs.mapM f) := by
  rcases xs with ⟨xs⟩
  rw [List.mapM_toArray]
  exact frame_map _ (frame_list_mapM xs f (by simpa using h))

private theorem frame_list_forIn' (xs : List α) (b : β)
    (f : (a : α) → a ∈ xs → β → m (ForInStep β))
    (h : ∀ a ha b, Frame.good (f a ha b))
    : Frame.good (forIn' xs b f) := by
  induction xs generalizing b with
  | nil => exact Frame.ret _
  | cons a xs ih =>
      rw [List.forIn'_cons]
      apply Frame.seq (h _ _ _)
      intro r
      cases r with
      | done => exact Frame.ret _
      | yield => exact ih _ _ (fun _ _ _ => h _ _ _)

private theorem frame_list_forIn (xs : List α) (b : β) (f : α → β → m (ForInStep β))
    (h : ∀ a ∈ xs, ∀ b, Frame.good (f a b))
    : Frame.good (forIn xs b f) :=
  frame_list_forIn' xs b (fun a _ => f a) h

private theorem frame_array_forIn (xs : Array α) (b : β) (f : α → β → m (ForInStep β))
    (h : ∀ a ∈ xs, ∀ b, Frame.good (f a b))
    : Frame.good (forIn xs b f) := by
  rw [← Array.forIn_toList]
  exact frame_list_forIn _ _ _ (by simpa using h)

private theorem frame_range_forIn' (xs : Std.Legacy.Range) (b : β)
    (f : (i : Nat) → i ∈ xs → β → m (ForInStep β)) (h : ∀ i hi b, Frame.good (f i hi b))
    : Frame.good (forIn' xs b f) := by
  rw [Std.Legacy.Range.forIn'_eq_forIn'_range']
  exact frame_list_forIn' _ _ _ (fun _ _ _ => h _ _ _)

private theorem frame_range_forIn (xs : Std.Legacy.Range) (b : β)
    (f : Nat → β → m (ForInStep β)) (h : ∀ i ∈ xs, ∀ b, Frame.good (f i b))
    : Frame.good (forIn xs b f) :=
  frame_range_forIn' xs b (fun i _ => f i) h
end

private theorem frame_index (lo hi : Int) (h : lo ≤ hi)
    : Frame.good (declare false (some lo) (some hi)) := by
  intro p d hp
  apply inputsOK_input hp (inputOK_int lo ⟨by simp, by simpa using h⟩)

private theorem frame_nat : Frame.good declareNat := by
  intro p d hp
  exact inputsOK_input hp (inputOK_int 0 ⟨rfl, rfl⟩) d

private theorem frame_bool : Frame.good declareBool := by
  intro p d hp
  exact inputsOK_input hp inputOK_bool d

private theorem frame_array (s : Srt) : Frame.good (declareArr (.arr s) (some 0)) := by
  intro p d hp
  exact inputsOK_input hp (inputOK_array s) d

private theorem frame_gm {α : Type} (x : GM α) : Frame.good (m := BuildM) (liftM x) :=
  fun _ _ hp => hp

private theorem frame_lift {α : Type} {x : BuildM α} (h : Frame.good x)
    : Frame.good (m := Gen.DM) (liftM x) :=
  fun _ _ p d hp => h p d hp

private theorem frame_gm_dm {α : Type} (x : GM α) : Frame.good (m := Gen.DM) (liftM x) :=
  fun _ _ _ _ hp => hp

private theorem frame_false (why : String) : Frame.good (falsify why) := by
  intro p d hp
  change InputsOK (if p.falsified.isSome then p else _)
  split <;> exact hp

private theorem frame_require (t : Tm) (why : String) : Frame.good (require t why) :=
  fun _ d hp => inputsOK_require hp t why d

private theorem frame_setInstruction (i : Nat) : Frame.good (setInstruction i) :=
  fun _ _ hp => hp

private theorem frame_read : Frame.good (m := Gen.DM) (read : Gen.DM Env) :=
  fun _ _ _ _ hp => hp

private theorem frame_sys : Frame.good (m := Gen.DM) (getThe Sys) :=
  fun _ _ _ _ hp => hp

private theorem frame_prog : Frame.good (m := Gen.DM) (getThe Program) :=
  fun _ _ _ _ hp => hp

private theorem frame_modify (f : Sys → Sys)
    : Frame.good (m := Gen.DM) (modifyThe Sys f) :=
  fun _ _ _ _ hp => hp

private theorem frame_break {m : Type → Type} [Monad m] [Frame m] {α β : Type}
    (x : Option α) (f : Unit → m β) (g : α → m β) (hf : Frame.good (f ()))
    (hg : ∀ a, Frame.good (g a))
    : Frame.good (Break.runK x f g) := by
  cases x <;> first | exact hf | apply hg

local macro "frame_step" : tactic =>
  `(tactic|
    with_reducible first
      | assumption
      | apply Frame.ret
      | apply Frame.seq
      | apply frame_array_mapM
      | apply frame_list_mapM
      | apply frame_array_forIn
      | apply frame_range_forIn'
      | apply frame_range_forIn
      | apply frame_list_forIn
      | apply frame_map
      | apply frame_break
      | exact frame_read | exact frame_sys | exact frame_prog | exact frame_modify _
      | exact frame_require _ _ | exact frame_false _ | exact frame_setInstruction _
      | exact frame_bool | exact frame_nat | exact frame_array _
      | apply frame_index <;> (first | omega | decide)
      | exact frame_gm _ | exact frame_gm_dm _ | apply frame_lift
      | dsimp only
      | intro _
      | split)

private theorem frame_log (c : Ctx) (len : Tm)
    : Frame.good (Gen.declareLogWithBases c len) := by
  unfold Gen.declareLogWithBases
  repeat' frame_step

private theorem frame_freshNode (e : Env) (canon : Option SList)
    : Frame.good (Gen.freshNode e canon) := by
  unfold Gen.freshNode
  repeat' first | with_reducible exact frame_log _ _ | frame_step

private theorem frame_freshMsg (e : Env) : Frame.good (Gen.freshMsg e) := by
  unfold Gen.freshMsg
  repeat' first | with_reducible exact frame_log _ _ | frame_step

private theorem frame_choose (n : Nat) : Frame.good (Gen.choose n) := by
  unfold Gen.choose
  repeat' frame_step

private theorem frame_setPool (ch : Channel) (slots : Array Slot)
    : Frame.good (Gen.setPool ch slots) := by
  unfold Gen.setPool
  exact frame_modify _

private theorem frame_nodeId (name : String) : Frame.good (Gen.nodeId name) := by
  unfold Gen.nodeId
  repeat' frame_step

private theorem frame_runStep (self : Nat) (k : SNode → EM SNode) (name : String)
    : Frame.good (Gen.runStep self k name) := by
  unfold Gen.runStep
  repeat' frame_step

private theorem frame_if {m : Type → Type} [Monad m] [Frame m] {α : Type}
    (p : Prop) [Decidable p] (x y : m α) (hx : Frame.good x) (hy : Frame.good y)
    : Frame.good (if p then x else y) := by split <;> assumption

private theorem frame_some {m : Type → Type} [Monad m] [Frame m] {α β : Type}
    (o : Option α) (x : m β) (f : α → m β) (hx : Frame.good x)
    (hf : ∀ a, Frame.good (f a))
    : Frame.good
        (match o with
          | some a => f a
          | none => x) := by cases o <;> first | exact hx | apply hf

private theorem frame_snapshot (c : Ctx) (self : Nat) (name : String) (s : SNode)
    (snap : Replay.StateSnapshot)
    : Frame.good (Gen.observeNodeState c self name s snap) := by
  unfold Gen.observeNodeState
  repeat' first | with_reducible apply frame_if | frame_step

local macro "channel_step" : tactic =>
  `(tactic|
    first
      | with_reducible apply frame_if
      | with_reducible exact frame_nodeId _
      | with_reducible exact frame_choose _
      | with_reducible exact frame_runStep _ _ _
      | with_reducible exact frame_setPool _ _
      | frame_step)

private theorem frame_observeSends (actor : Nat) (sends : List Replay.NativeSend)
    : Frame.good (Gen.observeSends actor sends) := by
  unfold Gen.observeSends
  repeat' channel_step

private theorem frame_deliver (src dst : Nat) (packet : Replay.Packet)
    : Frame.good (Gen.deliver src dst packet) := by
  unfold Gen.deliver
  repeat' channel_step

private theorem frame_initFrom (self k view : Nat)
    : Frame.good (Gen.initFrom self k view) := by
  unfold Gen.initFrom
  repeat' channel_step

private theorem frame_localStep (self : Nat) (input : Model.Node.Input)
    : Frame.good (Gen.localStep self input) := by
  unfold Gen.localStep
  repeat' channel_step

/-- Every input allocated by the complete encoder has consistent sort and bounds.
This holds even on an early failure and does not require successful validation. -/
theorem build_inputsOK (env : Env) (suffix : Array Replay.Group)
    : InputsOK (build env suffix).1 := by
  unfold build
  extract_lets counts initialSlots slots idx continueRun run
  change InputsOK (((run env {}).run {} 0).2)
  suffices h : Frame.good run from h env {} {} 0 (by simp [InputsOK])
  dsimp only [run, continueRun]
  repeat' first
    | with_reducible exact frame_localStep _ _
    | with_reducible exact frame_initFrom _ _ _
    | with_reducible exact frame_deliver _ _ _
    | with_reducible exact frame_observeSends _ _
    | with_reducible exact frame_snapshot _ _ _ _ _
    | with_reducible exact frame_freshNode _ _
    | with_reducible exact frame_freshMsg _
    | with_reducible exact frame_log _ _
    | channel_step

/-- Removing envelopes can only decrease each per-channel multiplicity. -/
theorem stateWithin_trim_network {n Q L} {s : Model.State} {net : List Model.Envelope}
    (h : StateWithin n Q L s) (sub : net.Sublist s.network)
    : StateWithin n Q L {s with network := net} :=
  ⟨
    h.1,
    h.2.1,
    fun env hm => h.2.2.1 env (sub.subset hm),
    fun a b => Nat.le_trans (sub.filter _).length_le (h.2.2.2 a b)
  ⟩

private theorem forM_ok_iff {α : Type} (f : α → Except String Unit) (xs : List α)
    : xs.forM f = .ok () ↔ ∀ x ∈ xs, f x = .ok () := by
  induction xs with
  | nil => simp [List.forM, Pure.pure, Except.pure]
  | cons x xs ih =>
      change (f x >>= fun _ => xs.forM f) = .ok () ↔ _
      cases hx : f x with
      | error err => simp [Bind.bind, Except.bind, hx]
      | ok u => cases u; simpa [Bind.bind, Except.bind, hx] using ih

/-- Every message clause reads only the nodes at the cut. In particular trimming
cannot invalidate the initial invariant, even when an envelope is duplicated. -/
theorem check_trim_network {bootstrap} {s : Model.State} {net : List Model.Envelope}
    (h : InitInvariant.check bootstrap s = .ok ()) (sub : net.Sublist s.network)
    : InitInvariant.check bootstrap {s with network := net} = .ok () := by
  unfold InitInvariant.check at h ⊢
  generalize (forIn s.nodes () _ : Except String Unit) = nodesChecked at h
  cases hn : nodesChecked with
  | error why => simp [hn, Bind.bind, Except.bind] at h
  | ok u =>
      cases u
      rw [hn] at h
      change net.forM (InitInvariant.checkMessage s) = _
      exact (forM_ok_iff _ _).mpr (fun x hx => (forM_ok_iff _ _).mp h x (sub.subset hx))

section
variable {I B : SortEnv} {d n L : Nat} {σ e : Assignment}

private theorem log_entries_within (n : Nat) (l : SList)
    : ∀ x ∈ decodeLog σ e n l, Gen.EntryWithin n x := by
  intro x hx
  obtain ⟨i, _, rfl⟩ := List.mem_map.mp hx
  exact decodeEntry_within _ _

private theorem peer_at (xs : Array Tm) {p : Nat} (hp : p < xs.size)
    : decodePeer (evalFields σ e xs) p = (num σ e xs[p]).toNat := by
  simp [decodePeer, evalFields, num, hp]

/-- The two peer functions need only satisfy the bound on declared IDs. -/
theorem nodeEnc_within {s : SNode} (h : NodeEnc I B d σ e n L s)
    : NodeWithin n L (decodeNode σ e n s) := by
  have toNat_le {k : Int} {r : Nat} (h : k ≤ r) : k.toNat ≤ r := by omega
  refine ⟨?_, toNat_le h.indices.2, ?_, ?_, ?_, ?_, ?_, log_entries_within n s.log⟩
  · simpa [decodeNode, decodeLog] using toNat_le h.indices.1
  · intro p hp
    have hs : p < s.sent.size := (h.peers s.sent (by simp)).1.1.symm ▸ hp
    have hm : p < s.mi.size := (h.peers s.mi (by simp)).1.1.symm ▸ hp
    change decodePeer _ _ ≤ _ ∧ decodePeer _ _ ≤ _
    rw [peer_at s.sent hs, peer_at s.mi hm]
    have sent := h.sentBound s.sent[p] (Array.getElem_mem hs)
    exact ⟨by omega, toNat_le (h.matchBound s.mi[p] (Array.getElem_mem hm))⟩
  · intro v hv
    change decodeOpt _ = some v at hv
    unfold decodeOpt at hv
    split at hv
    · contradiction
    rw [← Option.some.inj hv, ← Int.ofNat_lt, Int.toNat_of_nonneg (by omega)]
    exact h.votedFor.2
  · intro v hv
    have sz := (h.votes s.votes (by simp)).1
    exact sz ▸ ((mem_decodeSet σ e).mp hv).1
  · intro v hv
    have sz := (h.votes s.pv (by simp)).1
    exact sz ▸ ((mem_decodeSet σ e).mp hv).1
  · intro i hi
    change decodeOpt _ = some i at hi
    unfold decodeOpt at hi
    split at hi <;> simp_all only [Option.some.injEq, reduceCtorEq]
    have := h.retired
    omega

theorem msgEnc_within {m : SMsg} (h : MsgEnc I B d σ e n L m)
    : MessageWithin n L (decodeMessage σ e n m) := by
  have idx (j : Nat) (hj : j ∈ [M_PREV, M_PRIMARY_COMMIT, M_LAST_LOG, M_LC_INDEX, M_ENT_LEN]) :
      (num σ e m[j]!).toNat ≤ L := by
    have := h.indices j hj
    omega
  have len : (decodeLog σ e n (msgEntries m)).length ≤ L := by
    simpa [decodeLog, msgEntries] using idx M_ENT_LEN (by simp)
  unfold decodeMessage
  split
  · exact ⟨idx _ (by simp), len, idx _ (by simp), log_entries_within n (msgEntries m)⟩
  · exact idx _ (by simp)
  · exact idx _ (by simp)
  · trivial
  · exact idx _ (by simp)
  · trivial
  · trivial
end

/-! ## Empty node universe -/

private def emptyAccepts (i : Replay.Instruction) : Bool :=
  i matches .observeSends [] _

private abbrev LoopFlag := Option Unit × Unit

private def emptyFail : Gen.DM Unit := liftM (falsify "no declared nodes")

private def emptyInstruction (i : Replay.Instruction) (_ : LoopFlag)
    : Gen.DM (ForInStep LoopFlag) :=
  if emptyAccepts i then
    pure (.yield (none, ()))
  else do
    emptyFail; pure (.done (some (), ()))

private theorem empty_loop {α : Type} (xs : List α) (test : α → Bool)
    (f : α → LoopFlag → Gen.DM (ForInStep LoopFlag))
    (step
      : ∀ a,
          f a (none, ())
          = (if test a then
                pure (.yield (none, ()))
              else
                emptyFail *> pure (.done (some (), ()))))
    : forIn xs (none, ()) f
      = (if xs.all test then pure (none, ()) else emptyFail *> pure (some (), ())) := by
  induction xs with
  | nil => rfl
  | cons a xs ih =>
      rw [List.forIn_cons, step]
      cases h : test a <;> simp [h, ih, seqRight_eq]

private def emptyGroup (g : Replay.Group) (_ : LoopFlag)
    : Gen.DM (ForInStep LoopFlag) := do
  let r ← forIn g.instructions (none, ()) emptyInstruction
  Break.runK r.1 (fun _ => pure (.yield (none, ()))) (fun v => pure (.done (some v, ())))

private theorem emptyGroup_eq (g : Replay.Group)
    : emptyGroup g (none, ())
      = (if g.instructions.all emptyAccepts then
            pure (.yield (none, ()))
          else
            emptyFail *> pure (.done (some (), ()))) := by
  unfold emptyGroup
  rw [← Array.forIn_toList, empty_loop _ emptyAccepts _ (fun _ => rfl), Array.all_toList]
  split <;> simp [seqRight_eq]

private theorem build_empty_eq (env : Env) (hn : env.c.n = 0)
    (suffix : Array Replay.Group)
    : (build env suffix).1
      = if suffix.all (fun g => g.instructions.all emptyAccepts) then
          {}
        else
          (falsify "no declared nodes" {} 0).2 := by
  unfold build
  simp only [hn, BEq.rfl, ite_true]
  let run : Gen.DM Unit := do
    let r ← forIn suffix (none, ()) emptyGroup
    Break.runK r.1 (fun _ => pure ()) pure
  have hr : run = (if suffix.all (fun g => g.instructions.all emptyAccepts) then pure () else emptyFail) := by
    dsimp only [run]
    rw [← Array.forIn_toList, empty_loop _ _ _ emptyGroup_eq, Array.all_toList]
    split <;> simp [seqRight_eq]
  conv =>
    lhs
    pattern ReaderT.run _ env
    arg 1
    change run
    rw [hr]
  cases h : suffix.all (fun g => g.instructions.all emptyAccepts) <;> rfl

theorem build_programWF_empty {env : Env} (hn : env.c.n = 0) (suffix : Array Replay.Group)
    : ProgramWF (build env suffix).1 ∧ InputsOK (build env suffix).1 := by
  refine ⟨?_, build_inputsOK _ _⟩
  rw [build_empty_eq env hn]
  have emp : ProgramWF {} := by intro cmd h; change cmd ∈ (#[] : Array Command) at h; simp at h
  split
  · exact emp
  · exact wf_falsify 0 emp _

private def emptyState : Model.State := { nodes := [] }

private def emptyReplay : Replay.ReplayState := { state := emptyState }

private theorem within_zero {s : Model.State} {Q L : Nat}
    : StateWithin 0 Q L s ↔ s = emptyState := by
  constructor
  · intro h
    have hn : s.nodes = [] := List.map_eq_nil_iff.mp h.1
    have hm : s.network = [] := by
      cases eq : s.network with
      | nil => rfl
      | cons a xs => exact (Nat.not_lt_zero _ (h.2.2.1 a (by simp [eq])).1).elim
    cases s; simp_all [emptyState]
  · rintro rfl
    simp [StateWithin, emptyState]

private theorem empty_replay_instruction {header : Replay.Header}
    (hn : header.declared = []) (i : Replay.Instruction)
    : (Replay.runInstruction header emptyReplay i).toOption
      = if emptyAccepts i then some emptyReplay else none := by
  cases header with
  | mk bootstrap declared =>
      change declared = [] at hn
      subst declared
      cases i with
      | action step o =>
          cases step <;> rfl
      | observeNodeState => rfl
      | observeSends sends o =>
          cases sends <;> rfl

private theorem fold_empty {α β : Type} (xs : List α) (init : β)
    (f : β → α → Except String β) (test : α → Bool)
    (step : ∀ a, (f init a).toOption = if test a then some init else none)
    : (xs.foldlM f init).toOption = if xs.all test then some init else none := by
  induction xs with
  | nil => rfl
  | cons a xs ih =>
      obtain h := step a
      cases ht : test a <;> cases he : f init a <;>
        simp [ht, he, Except.toOption] at h
      · simp [ht, he, List.foldlM_cons, Bind.bind, Except.bind, Except.toOption]
      · subst_vars
        simpa [ht, he, List.foldlM_cons, Bind.bind, Except.bind] using ih

private theorem empty_replay {header : Replay.Header} (hn : header.declared = [])
    (suffix : Array Replay.Group)
    : (Replay.replayFrom header emptyReplay suffix).isOk
      = suffix.all (fun g => g.instructions.all emptyAccepts) := by
  have group (g : Replay.Group) : (Replay.runGroup header emptyReplay g).toOption =
      if g.instructions.all emptyAccepts then some emptyReplay else none := by
    unfold Replay.runGroup
    rw [← Array.foldlM_toList, ← Array.all_toList]
    apply fold_empty
    intro a
    rw [← empty_replay_instruction hn a]
    cases Replay.runInstruction header emptyReplay a <;> rfl
  have total := fold_empty suffix.toList _ _ _ group
  rw [Array.foldlM_toList, Array.all_toList] at total
  change (Replay.replayFrom header emptyReplay suffix).toOption = _ at total
  cases ht : suffix.all (fun g => g.instructions.all emptyAccepts) <;>
    cases hr : Replay.replayFrom header emptyReplay suffix <;> simp_all [Except.toOption, Except.isOk, Except.toBool]

/-- In the empty universe, the sole bounded cut has no envelopes, and both
interpreters accept exactly the empty send observations. -/
theorem build_exact_empty (header : Replay.Header) (cfg : Config)
    (suffix : Array Replay.Group) (hn : header.declared = [])
    : let env := makeEnv header suffix cfg
      let p := (build env suffix).1
      (p.falsified = none ∧ ∃ σ, ProgramModels p σ)
      ↔ ∃ s,
          StateWithin header.declared.length cfg.Q env.L s
          ∧ (cfg.invariant = true → InitInvariant.check header.bootstrap s = .ok ())
          ∧ (Replay.replayFrom header {state := s} suffix).isOk := by
  dsimp only
  have n : (makeEnv header suffix cfg).c.n = 0 := by simp [makeEnv, hn]
  rw [build_empty_eq _ n, hn, List.length_nil]
  simp only [within_zero, exists_eq_left, show InitInvariant.check header.bootstrap emptyState = .ok () from rfl,
    implies_true, true_and]
  change _ ↔ (Replay.replayFrom header emptyReplay suffix).isOk = true
  rw [empty_replay hn]
  cases ht : suffix.all (fun g => g.instructions.all emptyAccepts)
  · refine iff_of_false (fun h => ?_) (by decide)
    have bad : some (0, "no declared nodes") = (none : Option (Nat × String)) := h.1
    contradiction
  · exact iff_of_true ⟨rfl, fun _ => .int 0, by simp [ProgramModels]⟩ rfl

/-! ## Model interfaces

Only the operations below belong to the separate node and invariant proofs.
No trace-encoder operation occurs as a hypothesis.
-/

def InputWithin (n : Nat) : Model.Node.Input → Prop
  | .initAsBackup xs => ∀ x ∈ xs, Gen.EntryWithin n x
  | .append xs => ∀ x ∈ xs, Gen.EntryWithin n ⟨0, x.content⟩ ∧ ∀ p ∈ x.flushes, p.1 < n
  | .sendEntries dst _ => dst < n
  | .timeout _ | .nominateSuccessor => True

structure StepSpec (I B : SortEnv) (d : Nat) (σ e : Assignment) (n bound : Nat)
    (symbolic : EM SNode) (concrete : Model.Node.NodeEffect Model.Node.NodeState)
    : Prop where
  guardExact : (((symbolic {} d).2.ok.eval σ e).b) = (concrete {}).isSome
  success
    : ∀ s out,
        concrete {} = some (s,out)
        → NodeStateEqOn n (decodeNode σ e n (symbolic {} d).1) s
          ∧ decodeSends σ e n (symbolic {} d).2.sends
            = out.outgoing.map (fun env => (env.target,env.payload))
  stateEnc : NodeEnc I B d σ e n bound (symbolic {} d).1
  effectsWF
    : EffWF I B d (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) (symbolic {} d).2
  messages : ∀ pc dst m, (pc,dst,m) ∈ (symbolic {} d).2.sends → MsgEnc I B d σ e n bound m

def phaseCode : Model.Node.MembershipState → Int
  | .noRetirementObserved => PHASE_ACTIVE
  | .retirementOrdered => PHASE_ORDERED
  | .retirementSigned => PHASE_SIGNED
  | .retirementCompleted => PHASE_COMPLETED
  | .retiredCommitted => PHASE_RETIRED_COMMITTED

structure RetirementSpec (I B : SortEnv) (d : Nat) (σ e : Assignment) (r : SRetirement)
    (info : Model.Node.RetirementInfo)
    : Prop where
  index : optionValue σ e r.index = info.index.map (fun i : Nat => Value.int i)
  committable
    : optionValue σ e r.committableIndex
      = info.committableIndex.map (fun i : Nat => Value.int i)
  phase : r.phase.eval σ e = .int (phaseCode info.phase)
  wfIdx : OptWF I B d .int r.index
  wfCommit : OptWF I B d .int r.committableIndex
  wfPhase : TmWF I B d r.phase .int

def packetHeader (tag : Int) (term : Tm) (fields : List (Nat × Tm)) :=
  fields.foldl (fun (h : Array Tm) p => h.set! p.1 p.2)
    #[
      .int tag,
      term,
      .int 0,
      .int 0,
      .int 0,
      .bool false,
      .int 0,
      .int 0,
      .int 0,
      .bool false,
      .int 0,
      .int 0
    ]

def headerMessage (σ e : Assignment) (h : Array Tm) (entries : List Model.Node.Entry)
    : Model.Node.Message :=
  let atN (j : Nat) := (num σ e h[j]!).toNat
  let bit (j : Nat) := (h[j]!.eval σ e).b
  match num σ e h[M_TAG]! with
  | 0 =>
      .appendEntriesRequest
        ⟨atN M_TERM, atN M_PREV, atN M_PREV_TERM, entries, atN M_PRIMARY_COMMIT⟩
  | 1 => .appendEntriesResponse ⟨atN M_TERM, bit M_SUCCESS, atN M_LAST_LOG⟩
  | 2 => .requestVoteRequest ⟨atN M_TERM, atN M_LC_TERM, atN M_LC_INDEX⟩
  | 3 => .requestVoteResponse ⟨atN M_TERM, bit M_GRANTED⟩
  | 4 => .requestPreVoteRequest ⟨atN M_TERM, atN M_LC_TERM, atN M_LC_INDEX⟩
  | 5 => .requestPreVoteResponse ⟨atN M_TERM, bit M_GRANTED⟩
  | _ => .proposeRequestVoteRequest (atN M_TERM)

structure NodeModelSpecs : Prop where
  literalLog
    : ∀ {I B d σ e n} (xs : List Model.Node.Entry),
        (∀ x ∈ xs, Gen.EntryWithin n x)
        → let l := Gen.literalLog ⟨n⟩ xs d
          decodeLog σ e n l = xs ∧ LogEnc I B d σ e n l
  mkMsg
    : ∀ {I B d σ e n} {L : Nat} {term tag} (fields : List (Nat × Tm)) (es : Option SList),
        TermEnc I B d σ e .int term
        → 0 ≤ num σ e term
        → 0 ≤ tag ∧ tag ≤ TAG_PROPOSE
        → (∀ p ∈ fields,
            M_TERM < p.1
            ∧ p.1 < M_ENT_OFF
            ∧ TermEnc I B d σ e msgHeaderSorts[p.1]! p.2
            ∧ (msgHeaderSorts[p.1]! = .int → 0 ≤ num σ e p.2)
            ∧ (p.1 ∈ [M_PREV,M_PRIMARY_COMMIT,M_LAST_LOG,M_LC_INDEX,M_ENT_LEN]
                → num σ e p.2 ≤ L))
        → (∀ l, es = some l → LogEnc I B d σ e n l ∧ num σ e l.len ≤ L)
        → let m := Gen.mkMsg ⟨n⟩ tag term fields es d
          decodeMessage σ e n m
            = headerMessage σ e (packetHeader tag term fields)
                ((es.map (decodeLog σ e n)).getD [])
          ∧ MsgEnc I B d σ e n L m
  retirement
    : ∀ {I B d σ e n L self s},
        NodeEnc I B d σ e n L s
        → self < n
        → RetirementSpec I B d σ e (s.retirement ⟨n⟩ self d)
            ((decodeNode σ e n s).retirement self)
  initAsBackup
    : ∀ {I B d σ e n L bound s l},
        NodeEnc I B d σ e n L s
        → LogEnc I B d σ e n l
        → L ≤ bound
        → num σ e l.len ≤ bound
        → StepSpec I B d σ e n bound (Gen.initAsBackup s l)
            (Model.Node.initAsBackup (decodeNode σ e n s) (decodeLog σ e n l))
  act
    : ∀ {I B d σ e n L self s} (i : Model.Node.Input),
        self < n
        → InputWithin n i
        → NodeEnc I B d σ e n L s
        → ∃ bound,
            StepSpec I B d σ e n bound (Gen.act ⟨n⟩ self s i)
              (Model.Node.act (CCF.Capabilities.record self) self (decodeNode σ e n s) i)
  receive
    : ∀ {I B d σ e n L self src s m},
        self < n
        → src < n
        → NodeEnc I B d σ e n L s
        → MsgEnc I B d σ e n L m
        → ∃ bound,
            StepSpec I B d σ e n bound (Gen.receive ⟨n⟩ self src s m)
              (Model.Node.receive (CCF.Capabilities.record self) self src
                (decodeNode σ e n s) (decodeMessage σ e n m))
  step_congr
    : ∀ {n L self a b} (ev : Model.Node.Event),
        self < n
        → NodeWithin n L a
        → NodeStateEqOn n a b
        → (match ev with
            | .internal input => InputWithin n input
            | .receive src msg => src < n ∧ Gen.MessageWithin n L msg)
        → let step := fun s => Model.Node.step (CCF.Capabilities.record self) self s ev {}
          Option.Rel (fun x y => NodeStateEqOn n x.1 y.1 ∧ x.2.outgoing = y.2.outgoing)
            (step a) (step b)
  /-- Native AE coordinates are absolute; `MsgEnc` alone does not impose an origin. -/
  act_coordinates
    : ∀ (σ e : Assignment) (d : Nat) (c : Ctx) (st : SNode) (self : Nat)
        (i : Model.Node.Input),
        num σ e st.log.off = 0
        → let out := Gen.act c self st i {} d
          num σ e out.1.log.off = 0
          ∧ ∀ pc dst m,(pc,dst,m) ∈ out.2.sends
                        → num σ e m[M_TAG]! = TAG_AE
                        → 0 < num σ e m[M_ENT_LEN]!
                        → num σ e m[M_ENT_OFF]! = num σ e m[M_PREV]!
  receive_coordinates
    : ∀ (σ e : Assignment) (d : Nat) (c : Ctx) (st : SNode) (self src : Nat)
        (incoming : SMsg),
        num σ e st.log.off = 0
        → let out := Gen.receive c self src st incoming {} d
          num σ e out.1.log.off = 0
          ∧ ∀ pc dst m,(pc,dst,m) ∈ out.2.sends
                        → num σ e m[M_TAG]! = TAG_AE
                        → 0 < num σ e m[M_ENT_LEN]!
                        → num σ e m[M_ENT_OFF]! = num σ e m[M_PREV]!

def clauses (P : Tm → Prop) (xs : Array (Tm × String)) := ∀ p ∈ xs, P p.1

def cutNodes (σ e : Assignment) (n : Nat) (atCut : Nat → SNode) :=
  (List.range n).map fun i => (i, decodeNode σ e n (atCut i))

def sharedPrefix (n : Nat) (states : Nat → Model.Node.NodeState)
    (canon : Nat → Model.Node.Entry) :=
  ∀ i < n,
    ∀ k,
      k < (states i).commitIndex
      → ∀ hk : k < (states i).log.length, (states i).log[k] = canon k

@[no_expose] def messageCheck := InitInvariant.checkMessage

structure InvariantSpecs : Prop where
  messageWF
    : ∀ {I B d n src dst present m} {atCut : Nat → SNode},
        src < n
        → dst < n
        → (∀ i < n, NodeWF I B d n (atCut i))
        → TmWF I B d present .bool
        → (∀ j < msgHeaderSorts.size, TmWF I B d m[j]! msgHeaderSorts[j]!)
        → ListWF I B d (Ctx.entrySrts ⟨n⟩) (msgEntries m)
        → clauses (fun t => TmWF I B d t .bool)
            (InitInvariant.constrainMessage src dst atCut present m d)
  messageIff
    : ∀ {I B d σ e n L src dst present m} {atCut : Nat → SNode} (s : Model.State),
        src < n
        → dst < n
        → (∀ i < n, NodeEnc I B d σ e n L (atCut i))
        → MsgEnc I B d σ e n L m
        → (present.eval σ e).hasSort .bool
        → s.nodes = cutNodes σ e n atCut
        → (clauses (fun x => (x.eval σ e).b = true)
              (InitInvariant.constrainMessage src dst atCut present m d)
            ↔ ((present.eval σ e).b = true
                → messageCheck s ⟨src,dst,decodeMessage σ e n m⟩ = .ok ()))
  nodesWF
    : ∀ {I B d n} (xs : Array SNode) boot shared,
        (∀ i < n, NodeWF I B d n xs[i]!)
        → clauses (fun t => TmWF I B d t .bool)
            (InitInvariant.constrain ⟨n⟩ boot xs shared d)
  nodesIff
    : ∀ {I B d σ e n L} (xs : Array SNode) boot shared,
        (∀ i < n, NodeEnc I B d σ e n L xs[i]!)
        → (∀ i ∈ boot, i < n)
        → ((clauses (fun t => (t.eval σ e).b = true)
                (InitInvariant.constrain ⟨n⟩ boot xs shared d)
              ∧ (shared = true
                  → ∃ canon, sharedPrefix n (fun i => decodeNode σ e n xs[i]!) canon))
            ↔ InitInvariant.check boot
                { nodes := cutNodes σ e n (fun i => xs[i]!), network := [] }
              = .ok ())
  check_decompose
    : ∀ boot (s : Model.State),
        InitInvariant.check boot s = .ok ()
        ↔ InitInvariant.check boot {s with network := []} = .ok ()
          ∧ ∀ msg ∈ s.network, messageCheck s msg = .ok ()

/-! ## Native packet fields -/

@[no_expose] def matchesPacket := Gen.packetMatches

private theorem wf_packetField {I B d n m}
    (hm : FieldsWF I B d (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) m)
    {i : Nat} (hi : i < msgHeaderSorts.size)
    : TmWF I B d m[i]! msgHeaderSorts[i]! := by
  have lt : i < (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr).size := by simp; omega
  have w := hm.field i lt
  rw [getElem!_pos (msgHeaderSorts ++ _) i lt, Array.getElem_append_left hi] at w
  simpa only [getElem!_pos msgHeaderSorts i hi] using w

private theorem wf_packetTermColumn {I B d n m}
    (hm : FieldsWF I B d (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) m)
    : TmWF I B d m[M_ENTS + E_TERM]! (.arr .int) := by
  have lt : M_ENTS + E_TERM < (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr).size := by
    simp [M_ENTS, E_TERM, msgHeaderSorts, Ctx.entrySrts]; omega
  have w := hm.field _ lt
  rw [getElem!_pos (msgHeaderSorts ++ _) _ lt, Array.getElem_append_right (by decide)] at w
  simpa [msgHeaderSorts, M_ENTS, E_TERM, Ctx.entrySrts, Array.getElem_append] using w

theorem packetMatches_wf {I B d n m}
    (hm : FieldsWF I B d (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) m)
    (p : Replay.Packet)
    : TmWF I B d (matchesPacket m p d) .bool := by
  have hdr (i : Nat) (s : Srt) (hi : i < msgHeaderSorts.size) (hs : msgHeaderSorts[i]! = s) :
      TmWF I B d m[i]! s := hs ▸ wf_packetField hm hi
  have ints (i : Nat) (hi : i < msgHeaderSorts.size) (hs : msgHeaderSorts[i]! = .int) (k : Int) :
      TmWF I B d (eqK m[i]! k d) .bool := wf_eqK (hdr i _ hi hs) _
  have flags (i : Nat) (hi : i < msgHeaderSorts.size) (hs : msgHeaderSorts[i]! = .bool) (x : Bool) :
      TmWF I B d (eqT m[i]! (.bool x) d) .bool := wf_eq (.inr rfl) (hdr i _ hi hs) .bool
  cases p <;> simp only [matchesPacket, Gen.packetMatches, Gen.packetFields, List.forIn_cons, List.forIn_nil,
    reader_bind, pure_apply]
  case' appendEntries =>
    split <;> first | exact .bool | split <;> simp only [reader_bind, pure_apply]
  case' appendEntriesResponse => split <;> try exact .bool
  all_goals
    apply wf_andL
    simp only [List.forall_mem_cons, List.not_mem_nil, false_implies, implies_true, and_true]
    repeat' apply And.intro
    all_goals first
      | exact ints _ (by decide) rfl _
      | exact flags _ (by decide) rfl _
      | exact wf_eqK (wf_select (wf_packetTermColumn hm) .int) _

private theorem actual_nat {v : Value} (hs : v.hasSort .int) (hn : 0 ≤ v.i)
    : v = .int v.i.toNat := by
  cases v <;> first | contradiction | (simp_all; omega)

private theorem actual_bool {v : Value} (hs : v.hasSort .bool) : v = .bool v.b := by
  cases v <;> first | contradiction | rfl

private theorem masked_term (n : Nat) (r : Array Value) (h : EntryMasked n r)
    : r[E_TERM]! = .int (decodeEntry n r).term := by
  calc
    r[E_TERM]! = (entryFields n (decodeEntry n r))[E_TERM]! :=
      congrArg (fun row : Array Value => row[E_TERM]!) h
    _ = _ := by
      have lt : E_TERM < (entryFields n (decodeEntry n r)).size := by
        simp [entryFields, E_TERM, E_RC_START, E_CFG_START]; omega
      rw [getElem!_pos (entryFields n (decodeEntry n r)) E_TERM lt]
      simp [entryFields]

private theorem msg_term_cell {I B d σ e n L m} (h : MsgEnc I B d σ e n L m)
    {i : Nat} (hi : i < (num σ e m[M_ENT_LEN]!).toNat)
    : (m[M_ENTS + E_TERM]!.eval σ e).atIdx (num σ e m[M_ENT_OFF]! + i)
      = .int (decodeEntry n (rowAt σ e (msgEntries m) i)).term := by
  let l := msgEntries m
  have hw : E_TERM < l.arrs.size := by
    rw [h.entries.wf.width]
    simp [Ctx.entrySrts,E_TERM]; omega
  have ha : M_ENTS + E_TERM < m.size := by
    rw [h.wf.width]
    simp [Ctx.entrySrts, M_ENTS, E_TERM, msgHeaderSorts]; omega
  have col : l.arrs[E_TERM]! = m[M_ENTS + E_TERM]! := by
    rw [getElem!_pos l.arrs _ hw, getElem!_pos m _ ha]
    apply Array.getElem_extract
  have r := masked_term n (rowAt σ e l i) (h.entries.masked i hi)
  rw [rowAt_field σ e l i hw] at r
  simp only [cell, col] at r
  exact r

private theorem packet_last {I B d σ e n L m} (h : MsgEnc I B d σ e n L m)
    {p : Replay.Packet.AppendEntries}
    (hn : p.prev_idx < p.idx)
    (hlen : (num σ e m[M_ENT_LEN]!).toNat = p.idx - p.prev_idx)
    (hp : (num σ e m[M_PREV]!).toNat = p.prev_idx)
    (hoff : num σ e m[M_ENT_OFF]! = num σ e m[M_PREV]!)
    : (m[M_ENTS + E_TERM]!.eval σ e).atIdx (p.idx - 1)
      = .int
          (((decodeLog σ e n (msgEntries m)).getLast?.map Model.Node.Entry.term).getD
            (num σ e m[M_PREV_TERM]!).toNat) := by
  let k := (num σ e m[M_ENT_LEN]!).toNat
  have pos : 0 < k := by dsimp only [k]; omega
  have prev := h.naturals M_PREV (by decide) rfl
  have coord : num σ e m[M_ENT_OFF]! + (↑(k - 1) : Int) = p.idx - 1 := by
    dsimp only [k]
    omega
  rw [← coord, msg_term_cell h (i := k - 1) (by change k - 1 < k; omega)]
  simp [decodeLog, List.getLast?_range, msgEntries, k, Nat.ne_of_gt pos]

private def packetCode : Replay.Packet → Int
  | .appendEntries _ => TAG_AE
  | .appendEntriesResponse _ => TAG_AER
  | .requestVote _ => TAG_RV
  | .requestVoteResponse _ => TAG_RVR
  | .requestPreVote _ => TAG_RPV
  | .requestPreVoteResponse _ => TAG_RPVR
  | .proposeRequestVote _ => TAG_PROPOSE

private theorem decodedCode {I B d σ e n L m} (h : MsgEnc I B d σ e n L m)
    : packetCode (Replay.Packet.ofMessage (decodeMessage σ e n m))
      = num σ e m[M_TAG]! := by
  have lo := h.naturals M_TAG (by decide) rfl
  have hi := h.tag
  change num σ e m[M_TAG]! ≤ 6 at hi
  have cases7 : ∀ i : Int, 0 ≤ i → i ≤ 6 →
      i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 := by omega
  unfold decodeMessage
  rcases cases7 _ lo hi with ht|ht|ht|ht|ht|ht|ht <;> rw [ht] <;> rfl

private theorem checkPacket_iff (p : Replay.Packet) (m : Model.Node.Message)
    : (Replay.checkPacket p m).isOk = true ↔ p = Replay.Packet.ofMessage m := by
  unfold Replay.checkPacket
  dsimp only
  by_cases eq : p = Replay.Packet.ofMessage m
  · simp [eq]; rfl
  · simp [eq]; rfl

private theorem packetMatches_tag (σ e : Assignment) (d : Nat) (m : SMsg)
    (p : Replay.Packet) (ev : m[M_TAG]!.eval σ e = .int (num σ e m[M_TAG]!))
    (no : num σ e m[M_TAG]! ≠ packetCode p)
    : ((matchesPacket m p d).eval σ e).b = false := by
  cases p <;> simp only [matchesPacket, Gen.packetMatches, Gen.packetFields, List.forIn_cons, List.forIn_nil,
    reader_bind, pure_apply] <;> simp only [packetCode] at no
  case' appendEntries => split <;> first | rfl | split <;> simp only [reader_bind, pure_apply]
  case' appendEntriesResponse => split <;> try rfl
  all_goals rw [eval_and]; simp [eval_eqK, ev, Value.eqScalar, Value.b, no]

@[no_expose] def checkWire := Replay.checkPacket

/-- For a nonempty AE batch, `packetMatches` uses the physical `idx-1` cell.
The offset premise identifies that coordinate with the last logical entry.
No offset alignment is needed for an empty batch. -/
theorem packetMatches_spec {I B d σ e n L m} (h : MsgEnc I B d σ e n L m)
    (p : Replay.Packet)
    (offset
      : num σ e m[M_TAG]! = TAG_AE
        → 0 < num σ e m[M_ENT_LEN]!
        → num σ e m[M_ENT_OFF]! = num σ e m[M_PREV]!)
    : TmWF I B d (matchesPacket m p d) .bool
      ∧ (((matchesPacket m p d).eval σ e).b = true
          ↔ (checkWire p (decodeMessage σ e n m)).isOk = true) := by
  refine ⟨packetMatches_wf h.wf p, ?_⟩
  rw [checkWire, checkPacket_iff]
  let N (i : Nat) := (num σ e m[i]!).toNat
  let F (i : Nat) := (m[i]!.eval σ e).b
  have hdr (i : Nat) (hi : i < msgHeaderSorts.size) (hs : msgHeaderSorts[i]! = .int) :
      m[i]!.eval σ e = .int (N i) := actual_nat (hs ▸ h.header i hi) (h.naturals i hi hs)
  have flag (i : Nat) (hi : i < msgHeaderSorts.size) (hs : msgHeaderSorts[i]! = .bool) :
      m[i]!.eval σ e = .bool (F i) := actual_bool (hs ▸ h.header i hi)
  have et : m[M_TAG]!.eval σ e = .int (num σ e m[M_TAG]!) := by
    rw [hdr M_TAG (by decide) rfl]
    exact congrArg Value.int (Int.toNat_of_nonneg (h.naturals M_TAG (by decide) rfl))
  by_cases tag : num σ e m[M_TAG]! = packetCode p
  · have nt := hdr M_TERM (by decide) rfl
    have np := hdr M_PREV (by decide) rfl
    have pt := hdr M_PREV_TERM (by decide) rfl
    have ci := hdr M_PRIMARY_COMMIT (by decide) rfl
    have en := hdr M_ENT_LEN (by decide) rfl
    have ll := hdr M_LAST_LOG (by decide) rfl
    have lt := hdr M_LC_TERM (by decide) rfl
    have li := hdr M_LC_INDEX (by decide) rfl
    have succ := flag M_SUCCESS (by decide) rfl
    have grant := flag M_GRANTED (by decide) rfl
    let xs := decodeLog σ e n (msgEntries m)
    have xl : xs.length = N M_ENT_LEN := by simp [xs, decodeLog, msgEntries, N]
    have hn (i : Nat) : (num σ e m[i]!).toNat = N i := rfl
    have hx : decodeLog σ e n (msgEntries m) = xs := rfl
    cases p <;> simp only [packetCode, TAG_AE, TAG_AER, TAG_RV, TAG_RPV, TAG_RVR, TAG_RPVR, TAG_PROPOSE] at tag
    all_goals
      simp only [decodeMessage, tag, matchesPacket, Gen.packetMatches, Gen.packetFields,
        List.forIn_cons, List.forIn_nil, reader_bind, pure_apply, ite_true, Bool.false_eq_true, ite_false]
    case' appendEntries r =>
      have last (a : r.prev_idx < r.idx) (b : N M_ENT_LEN = r.idx - r.prev_idx)
          (c : N M_PREV = r.prev_idx) :
          (m[M_ENTS + E_TERM]!.eval σ e).atIdx (r.idx - 1) =
            .int ((xs.getLast?.map Model.Node.Entry.term).getD (N M_PREV_TERM)) := by
        apply packet_last h a b c (offset tag ?_)
        dsimp only [N] at b
        omega
      obtain ⟨term, prev, prevTerm, idx, ci', termIdx, view⟩ := r
      split <;> first | split <;> simp only [reader_bind, pure_apply] | skip
    case' appendEntriesResponse r =>
      rcases r with ⟨_,_,_⟩
      split
    case' requestVote r => cases r
    case' requestPreVote r => cases r
    case' requestVoteResponse r => cases r
    case' requestPreVoteResponse r => cases r
    case' proposeRequestVote r => cases r
    all_goals
      try rw [eval_and]
      simp only [List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
        eval_eqK, eval_eq, eval_int, eval_bool, nt, np, pt, ci, en, ll, lt, li, succ, grant,
        et, tag, Value.eqScalar, Value.b, beq_iff_eq, Int.ofNat_inj, Replay.Packet.ofMessage,
        TAG_AE, TAG_AER, TAG_RV, TAG_RPV, TAG_RVR, TAG_RPVR, TAG_PROPOSE,
        Replay.Packet.ofMessage.vote, hn, hx, xl, pure_apply, reduceCtorEq,
        true_and, false_iff, Replay.Packet.appendEntries.injEq, Replay.Packet.AppendEntries.mk.injEq,
        Replay.Packet.appendEntriesResponse.injEq, Replay.Packet.AppendEntriesResponse.mk.injEq,
        Replay.Packet.requestVote.injEq, Replay.Packet.requestPreVote.injEq, Replay.Packet.RequestVote.mk.injEq,
        Replay.Packet.requestVoteResponse.injEq, Replay.Packet.requestPreVoteResponse.injEq,
        Replay.Packet.RequestVoteResponse.mk.injEq, Replay.Packet.proposeRequestVote.injEq,
        Replay.Packet.ProposeRequestVote.mk.injEq]
      try solve | grind only
    case appendEntries.isFalse.isTrue =>
      have fallback (z : N M_ENT_LEN = 0) : xs = [] :=
        List.length_eq_zero_iff.mp (xl.trans z)
      constructor <;> intro ok <;> have z : N M_ENT_LEN = 0 := by grind only
      all_goals rw [fallback z] at *; grind only [List.getLast?_nil, Option.map_none, Option.getD_none]
    case appendEntries.isFalse.isFalse =>
      constructor <;> intro ok
      all_goals
        have hv : prev < idx := by grind only
        have hl : N M_ENT_LEN = idx - prev := by grind only
        have hp : N M_PREV = prev := by grind only
        have eq := last hv hl hp
        dsimp only at eq
        simp only [eval_select, eval_int, Value.i, eq, beq_iff_eq, Int.ofNat_inj] at *
        grind only
  · rw [packetMatches_tag σ e d m p et tag]
    refine iff_of_false (by decide) (fun he => ?_)
    exact tag ((decodedCode h).symm.trans (congrArg packetCode he.symm))

/-! ## Carry validated pending-send ownership across group boundaries -/

def actionActor : Replay.Step → String
  | .local n _ | .initAsBackup n .. | .receive _ n _ => n

def ValidInstruction (groupNode : String) (pending : Option String)
    : Replay.Instruction → Option String → Prop
  | .action step _, next =>
      actionActor step = groupNode
      ∧ ((step matches .receive ..) = true → pending = none)
      ∧ (∀ a, pending = some a → a = groupNode)
      ∧ next = some groupNode
  | .observeSends _ _, next => (∀ a, pending = some a → a = groupNode) ∧ next = none
  | .observeNodeState .., next => next = pending

inductive Walk {α β : Type} (R : β → α → β → Prop) : β → List α → β → Prop
  | nil (s : β) : Walk R s [] s
  | cons {s t u x xs} : R s x t → Walk R t xs u → Walk R s (x :: xs) u

def ValidGroup (before : Option String) (g : Replay.Group) (after : Option String) :=
  Walk (ValidInstruction g.node) before g.instructions.toList after

private theorem bind_ok {α β : Type} {x : Except String α} {f : α → Except String β}
    {v : β}
    : (x >>= f) = .ok v ↔ ∃ a, x = .ok a ∧ f a = .ok v := by
  cases x <;> simp [Bind.bind, Except.bind]

private theorem walk_ok {α β : Type} {R : β → α → β → Prop}
    (f : α → β → Except String (ForInStep β))
    (step : ∀ a s z, f a s = .ok z → ∃ t, z = .yield t ∧ R s a t)
    {xs : List α} {s u} (h : forIn xs s f = .ok u)
    : Walk R s xs u := by
  induction xs generalizing s with
  | nil => cases h; exact .nil _
  | cons a xs ih =>
      rw [List.forIn_cons] at h
      obtain ⟨z, hz, tail⟩ := bind_ok.mp h
      obtain ⟨t, rfl, head⟩ := step a s z hz
      exact .cons head (ih tail)

private theorem walk_all {α : Type} {P : α → Prop} {xs : List α} {a b : Unit}
    (w : Walk (fun _ x _ => P x) a xs b)
    : ∀ x ∈ xs, P x := by
  induction w <;> simp_all

/-- Structural guarantees of the actual validator, not assumptions about trace producers.
The output owner of each group is the input owner of the next group. -/
theorem validateInputs_spec {header : Replay.Header} {suffix : Array Replay.Group}
    (ok : validateInputs header suffix = .ok ())
    : (∀ i ∈ header.bootstrap, i < header.declared.length)
      ∧ ∃ last, Walk ValidGroup none suffix.toList last := by
  unfold validateInputs at ok
  obtain ⟨_, bootstrap, rest⟩ := bind_ok.mp ok
  obtain ⟨last, groups, _⟩ := bind_ok.mp rest
  clear ok rest
  constructor
  · have w := walk_ok (R := fun _ i _ => i < header.declared.length) _ (by
      intro i s z hz
      split at hz
      · cases hz; exact ⟨(), rfl, by assumption⟩
      · contradiction) bootstrap
    exact fun i hi => walk_all w i hi
  · rw [← Array.forIn_toList] at groups
    refine ⟨last, walk_ok _ ?_ groups⟩
    intro g before z hz
    obtain ⟨after, body, hz⟩ := bind_ok.mp hz
    cases hz
    rw [← Array.forIn_toList] at body
    refine ⟨after, rfl, walk_ok _ ?_ body⟩
    intro inst pending r hr
    cases inst with
    | observeNodeState => cases hr; exact ⟨_, rfl, rfl⟩
    | observeSends =>
        cases pending <;> dsimp only at hr
        · cases hr; exact ⟨_, rfl, by simp [ValidInstruction]⟩
        split at hr
        · cases hr; exact ⟨_, rfl, by simp [ValidInstruction]; grind only⟩
        · contradiction
    | action step o =>
        cases step <;> cases pending <;> dsimp only at hr
        all_goals repeat' first | split at hr | contradiction | cases hr
        all_goals refine ⟨_, rfl, ?_⟩; simp [ValidInstruction, actionActor] <;> grind

/-! ## Packet selection and trimming -/

def Ready (src dst : Nat) (p : Replay.Packet) (env : Model.Envelope) :=
  env.source = src ∧ env.target = dst ∧ Replay.Packet.ofMessage env.payload = p

@[no_expose] def selectWire := Replay.selectPacket

private theorem pick_mem {α : Type} (xs : List α) (p approx : α → Bool) {x : α}
    (h : ((xs.find? p <|> xs.find? approx) <|> xs.head?) = some x)
    : x ∈ xs := by
  cases a : xs.find? p with
  | some y =>
      have eq : y = x := Option.some.inj (by simpa [a] using h)
      exact eq ▸ List.mem_of_find?_eq_some a
  | none =>
      cases b : xs.find? approx with
      | some y =>
          have eq : y = x := Option.some.inj (by simpa [a,b] using h)
          exact eq ▸ List.mem_of_find?_eq_some b
      | none =>
          obtain ⟨_, rfl⟩ := List.head?_eq_some_iff.mp (by simpa [a,b] using h)
          simp

private theorem checkWire_ok_iff (p : Replay.Packet) (env : Model.Envelope)
    : Replay.checkPacket p env.payload = .ok ()
      ↔ Replay.Packet.ofMessage env.payload = p := by
  rw [eq_comm (a := Replay.Packet.ofMessage env.payload), ← checkPacket_iff]
  cases Replay.checkPacket p env.payload <;> simp [Except.isOk, Except.toBool]

/-- Replay accepts any multiplicity of identical envelopes, but no two different
matching payloads. Its diagnostic fallback cannot convert a mismatch into success. -/
theorem selectWire_iff (r : Replay.ReplayState) (src dst : Nat) (p : Replay.Packet)
    (x : Model.Envelope)
    : selectWire r src dst p = .ok x
      ↔ x ∈ r.state.network
        ∧ Ready src dst p x
        ∧ ∀ y ∈ r.state.network, Ready src dst p y → y = x := by
  let pending := Replay.pendingBetween r src dst
  let hit (z : Model.Envelope) := (Replay.checkPacket p z.payload).isOk
  have hit_iff (z : Model.Envelope) : hit z = true ↔ Replay.Packet.ofMessage z.payload = p :=
    (checkPacket_iff _ _).trans eq_comm
  have pm (z : Model.Envelope) : z ∈ pending ↔ z ∈ r.state.network ∧ z.source = src ∧ z.target = dst := by
    simp [pending, Replay.pendingBetween]
  have ids {a b : Model.Envelope} (ha : a ∈ pending) (hb : b ∈ pending) :
      a.payload = b.payload → a = b := by
    obtain ⟨_, asrc, adst⟩ := (pm a).1 ha
    obtain ⟨_, bsrc, bdst⟩ := (pm b).1 hb
    cases a; cases b; simp_all
  have selected (a : Model.Envelope) (found : (Replay.closest p pending <|> pending.head?) = some a) :
      selectWire r src dst p = .ok x ↔
        Replay.Packet.ofMessage a.payload = p ∧
        (∀ y ∈ pending, hit y = true → y.payload = a.payload) ∧ a = x := by
    unfold selectWire Replay.selectPacket
    dsimp only
    change (Replay.closest p (Replay.pendingBetween r src dst) <|> _) = some a at found
    rw [found]
    rw [bind_ok]
    cases chk : Replay.checkPacket p a.payload with
    | error err =>
        have no : Replay.Packet.ofMessage a.payload ≠ p := by
          intro he; have := (checkWire_ok_iff p a).2 he; simp [chk] at this
        simp [no]
    | ok u =>
        cases u
        have ok := (checkWire_ok_iff p a).1 chk
        simp only [ok, true_and]
        split
        · rename_i all
          have unique (y : Model.Envelope) (hy : y ∈ pending) (yes : hit y = true)
              : y.payload = a.payload := by
            change (Replay.checkPacket p y.payload).isOk = true at yes
            simpa [yes] using List.all_eq_true.mp all y hy
          simp [Pure.pure, Except.pure]
          exact fun _ => unique
        · rename_i bad
          have no : ¬∀ y ∈ pending, hit y = true → y.payload = a.payload := by
            intro u; apply bad; apply List.all_eq_true.mpr; intro y hy
            change (!hit y || y.payload == a.payload) = true
            by_cases h : hit y = true <;> simp [h, u y hy]
          simp [no, Bind.bind, Except.bind, throw, throwThe, MonadExceptOf.throw]
  constructor
  · intro ok
    cases he : (Replay.closest p pending <|> pending.head?) with
    | none =>
        unfold selectWire Replay.selectPacket at ok
        dsimp only at ok
        change (Replay.closest p (Replay.pendingBetween r src dst) <|> _) = none at he
        rw [he] at ok; contradiction
    | some a =>
        obtain ⟨actual, uq, rfl⟩ := (selected a he).mp ok
        have ha := pick_mem pending hit _ he
        obtain ⟨hm,hs,ht⟩ := (pm a).1 ha
        refine ⟨hm, ⟨hs,ht,actual⟩, ?_⟩
        rintro y hy ⟨ys,yt,yp⟩
        have yp' := (pm y).2 ⟨hy,ys,yt⟩
        exact ids yp' ha (uq _ yp' ((hit_iff y).2 yp))
  · rintro ⟨hx, ready, unique⟩
    have hp := (pm x).2 ⟨hx,ready.1,ready.2.1⟩
    cases he : pending.find? hit with
    | none => exact ((List.find?_eq_none.mp he x hp) ((hit_iff x).2 ready.2.2)).elim
    | some a =>
        have ha := List.mem_of_find?_eq_some he
        obtain ⟨am,asrc,adst⟩ := (pm a).1 ha
        have hhit := (hit_iff a).1 (List.find?_some he)
        have eq := unique a am ⟨asrc,adst,hhit⟩
        have found : (Replay.closest p pending <|> pending.head?) = some a := by
          change ((pending.find? hit <|> pending.find? _) <|> _) = _
          rw [he]; rfl
        refine (selected a found).2 ⟨hhit, ?_, eq⟩
        intro y hy yes
        obtain ⟨ym,ys,yt⟩ := (pm y).1 hy
        exact congrArg CCF.Envelope.payload
          ((unique y ym ⟨ys,yt,(hit_iff y).1 yes⟩).trans eq.symm)

theorem selectWire_trim {r : Replay.ReplayState} {src dst p x} {net : List Model.Envelope}
    (ok : selectWire r src dst p = .ok x) (sub : net.Sublist r.state.network)
    (kept : x ∈ net)
    : selectWire {r with state.network := net} src dst p = .ok x := by
  obtain ⟨_,ready,uniq⟩ := (selectWire_iff ..).1 ok
  exact (selectWire_iff ..).2 ⟨kept,ready,fun y hy => uniq y (sub.subset hy)⟩

/-! ## Committable cache observations -/

@[no_expose] def committable := Gen.committableIs

private theorem sig_width (n : Nat) : E_SIG < (Ctx.entrySrts ⟨n⟩).size := by
  simp [E_SIG, Ctx.entrySrts]; omega

private theorem sig_sort (n : Nat) : (Ctx.entrySrts ⟨n⟩)[E_SIG]! = .bool := by
  rw [getElem!_pos (Ctx.entrySrts ⟨n⟩) E_SIG (sig_width n)]
  simp [Ctx.entrySrts, E_SIG]

private theorem signature_wf {I B d n l k}
    (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l) (hk : TmWF I B d k .int)
    : TmWF I B d (Gen.isSignatureAt l k d) .bool := by
  apply wf_andL
  simp only [List.forall_mem_cons, List.not_mem_nil, false_implies, implies_true, and_true]
  exact ⟨wf_le .int hk, wf_le hk hl.len, sig_sort n ▸ wf_getF hl (wf_addK hk (-1)) (sig_width n)⟩

private def noSig (l : SList) (a b : Tm) : GM Tm :=
  foldAll a b fun k => do notT (← Gen.isSignatureAt l k)

private theorem noSig_wf {I B d n l a b} (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    (ha : TmWF I B d a .int) (hb : TmWF I B d b .int)
    : TmWF I B d (noSig l a b d) .bool := by
  apply wf_foldAll ha hb
  rw [reader_bind]
  apply wf_not
  apply signature_wf (n := n) _ (wf_fresh _)
  exact ⟨hl.off.underBinder _, hl.len.underBinder _, hl.arrays.width, fun i hi => (hl.arrays.field i hi).underBinder _⟩

private def ends (s : SNode) (f l : Nat) : GM Tm := do
  let lo ← addK s.ci 1
  andL
    [
      ← le lo (.int f),
      ← Gen.isSignatureAt s.log (.int f),
      ← Gen.isSignatureAt s.log (.int l),
      ← noSig s.log lo (.int ((f : Int) - 1)),
      ← noSig s.log (.int (l + 1)) s.log.len
    ]

private theorem ends_wf {I B d n s} (hs : NodeWF I B d n s) (f l : Nat)
    : TmWF I B d (ends s f l d) .bool := by
  have lo := wf_addK (hs.ints s.ci (by simp)) 1
  apply wf_andL
  simp only [List.forall_mem_cons, List.not_mem_nil, false_implies, implies_true, and_true]
  exact ⟨wf_le lo .int, signature_wf hs.log .int, signature_wf hs.log .int,
    noSig_wf hs.log lo .int, noSig_wf hs.log .int hs.log.len⟩

theorem committableIs_wf {I B d n s} (hs : NodeWF I B d n s) (ids : List Nat)
    : TmWF I B d (committable s ids d) .bool := by
  match ids with
  | [] => exact noSig_wf hs.log (wf_addK (hs.ints _ (by simp)) 1) hs.log.len
  | [f] => exact ends_wf hs f f
  | [f,l] =>
      by_cases h : f < l
      · simpa only [committable, Gen.committableIs, reader_bind, h, ite_true, ends, noSig] using ends_wf hs f l
      · simp only [committable, Gen.committableIs, h, reader_bind, ite_false, pure_apply]; exact .bool
  | _ :: _ :: _ :: _ => exact .bool

def cacheIndices (xs : List Model.Node.Entry) (ci : Nat) :=
  (xs.zipIdx 1).filterMap
    fun (entry, i) =>
      if i > ci && entry.content.isSignature then some i else none

def endpoints : List Nat → List Nat
  | [] => []
  | first :: rest => first :: rest.getLast?.toList

private theorem mem_cache (xs : List Model.Node.Entry) (ci i : Nat)
    : i ∈ cacheIndices xs ci ↔ ci < i ∧ Model.Node.isSignatureAt xs i = true := by
  simp only [cacheIndices, List.mem_filterMap, Prod.exists, List.mk_mem_zipIdx_iff_le_and_getElem?_sub]
  cases i with
  | zero =>
      simp [Model.Node.isSignatureAt, Model.Node.entryAt?]
  | succ i =>
      simp [Model.Node.isSignatureAt, Model.Node.entryAt?]
      cases hg : xs[i]? <;> simp <;> grind

private theorem cache_sorted (xs : List Model.Node.Entry) (ci : Nat)
    : (cacheIndices xs ci).Pairwise (· < ·) := by
  have sorted (start : Nat) : (xs.zipIdx start).Pairwise (fun a b => a.2 < b.2) := by
    induction xs generalizing start with
    | nil => simp
    | cons x xs ih =>
        simp only [List.zipIdx_cons, List.pairwise_cons]
        exact ⟨fun _ h => Nat.lt_of_lt_of_le (Nat.lt_succ_self start) (List.le_snd_of_mem_zipIdx h), ih _⟩
  apply List.pairwise_filterMap.mpr ((sorted 1).imp ?_)
  rintro ⟨a,i⟩ ⟨b,j⟩ hij
  simp <;> grind

private def spans (ids : List Nat) (f l : Nat) :=
  f ∈ ids ∧ l ∈ ids ∧ ∀ k ∈ ids, f ≤ k ∧ k ≤ l

private theorem spans_unique {xs : List Nat} {a b : Nat} (h : spans xs a b) (f l : Nat)
    : spans xs f l ↔ f = a ∧ l = b := by
  constructor
  · intro w
    have := h.2.2 _ w.1; have := h.2.2 _ w.2.1
    have := w.2.2 _ h.1; have := w.2.2 _ h.2.1
    omega
  · rintro ⟨rfl,rfl⟩; exact h

private def fits (xs : List Nat) : List Nat → Prop
  | [] => xs = []
  | [f] => spans xs f f
  | [f,l] => f < l ∧ spans xs f l
  | _ => False

private theorem fits_iff {xs ids : List Nat} (sorted : xs.Pairwise (· < ·))
    : fits xs ids ↔ endpoints xs = ids := by
  cases xs with
  | nil =>
      match ids with
      | [] | [_] | [_,_] | _ :: _ :: _ :: _ => simp [fits, spans, endpoints]
  | cons a rest =>
      by_cases empty : rest = []
      · subst rest
        have w : spans [a] a a := by simp [spans]
        match ids with
        | [] | [_] | [_,_] | _ :: _ :: _ :: _ =>
            simp [fits, endpoints, spans_unique w] <;> grind
      · obtain ⟨mid, eq⟩ :=
          List.getLast?_eq_some_iff.mp (List.getLast?_eq_some_getLast empty)
        generalize hlast : rest.getLast empty = b at eq
        subst rest
        have ab : a < b := (List.pairwise_cons.mp sorted).1 b (by simp)
        have w : spans (a :: (mid ++ [b])) a b := by
          refine ⟨by simp, by simp, ?_⟩
          intro k hk
          have first := (List.pairwise_cons.mp sorted).1 k
          have final := (List.pairwise_append.mp (List.pairwise_cons.mp sorted).2).2.2
          simp at hk
          grind
        match ids with
        | [] | [_] | [_,_] | _ :: _ :: _ :: _ =>
            simp [fits, endpoints, spans_unique w] <;> grind

private theorem sig_cell {I B d σ e n l} (hl : LogEnc I B d σ e n l) {i : Nat}
    (hi : i < (decodeLog σ e n l).length)
    : cell σ e l E_SIG i = .bool (decodeLog σ e n l)[i].content.isSignature := by
  rw [← rowAt_field σ e l _ (hl.wf.width ▸ sig_width n)]
  have hm := hl.masked i (by simpa [decodeLog] using hi)
  have field := congrArg (fun r : Array Value => r[E_SIG]!) hm
  have read (x : Model.Node.Entry) : (entryFields n x)[E_SIG]! = .bool x.content.isSignature := by
    have sz : E_SIG < (entryFields n x).size := by simp [entryFields, E_SIG, E_RC_START, E_CFG_START]; omega
    rw [getElem!_pos (entryFields n x) _ sz]
    simp [entryFields, E_SIG, E_TERM]
  simpa [read, decodeLog] using field

private theorem signature_eval {I B d σ e n l} (hl : LogEnc I B d σ e n l)
    {k : Tm} {i : Nat} (hk : num σ e k = i)
    : ((Gen.isSignatureAt l k d).eval σ e).b
      = Model.Node.isSignatureAt (decodeLog σ e n l) i := by
  have len : num σ e l.len = (decodeLog σ e n l).length := by
    simp [decodeLog, Int.toNat_of_nonneg hl.length.2]
  rw [signature_at, hk, len]
  cases i with
  | zero => simp [Model.Node.isSignatureAt, Model.Node.entryAt?]
  | succ i =>
      by_cases hi : i < (decodeLog σ e n l).length
      · simp [show (i : Int) + 1 ≤ (decodeLog σ e n l).length by omega,
          show (1 : Int) ≤ (i : Int) + 1 by omega, sig_cell hl hi,
          Model.Node.isSignatureAt, Model.Node.entryAt?,
          getElem?_pos (decodeLog σ e n l) i hi, Value.b]
      · simp [show ¬(i : Int) + 1 ≤ (decodeLog σ e n l).length by omega,
          Model.Node.isSignatureAt, Model.Node.entryAt?, getElem?_neg (decodeLog σ e n l) i hi]

private theorem noSig_eval {I B d σ e n l} (hl : LogEnc I B d σ e n l)
    (a b : Tm) (ha : 0 ≤ num σ e a)
    : ((noSig l a b d).eval σ e).b = true
      ↔ ∀ i : Nat,
          num σ e a ≤ i
          → i ≤ num σ e b
          → Model.Node.isSignatureAt (decodeLog σ e n l) i = false := by
  let xs := decodeLog σ e n l
  have width := sig_width n
  have sort := sig_sort n
  have len := hl.wf.len
  have off := hl.wf.off
  have arr := hl.wf.array width
  let slot (i : Int) := assign e d (.int i)
  have localSig (i : Nat) : ((Gen.isSignatureAt l (boundVar d .int) (d+1)).eval σ (slot i)).b =
      Model.Node.isSignatureAt xs i := by
    rw [← signature_eval hl (k := .int i) (i := i) rfl]
    simp only [signature_at, num, cell, slot, eval_boundVar, assign_here, int_i, eval_int,
      eval_assign_unused σ e len (Nat.le_refl d), eval_assign_unused σ e off (Nat.le_refl d),
      eval_assign_unused σ e arr (Nat.le_refl d)]
    rfl
  have sorted (i : Int) :
      ((Gen.isSignatureAt l (boundVar d .int) (d+1)).eval σ (slot i)).hasSort .bool := by
    unfold Gen.isSignatureAt
    simp only [reader_bind]
    rw [eval_and_bool]
    · trivial
    · simp only [List.forall_mem_cons, List.not_mem_nil, false_implies, implies_true, and_true]
      refine ⟨?_, ?_, ?_⟩
      · rw [eval_le]; trivial
      · rw [eval_le]; trivial
      · rw [eval_getF]
        unfold cell slot
        rw [eval_assign_unused σ e arr (Nat.le_refl d)]
        have typed : (l.arrs[E_SIG]!.eval σ e).hasSort (.arr .bool) := sort ▸ hl.sorted _ width
        cases hv : l.arrs[E_SIG]!.eval σ e <;> rw [hv] at typed <;> first | contradiction | exact typed _
  unfold noSig
  rw [eval_foldAll]
  change ((List.range _).map _).all _ = true ↔ _
  simp only [List.all_map, List.all_eq_true, List.mem_range, Function.comp_apply,
    reader_bind, eval_not, Value.b]
  constructor
  · intro empty i lo hi
    let j := ((i : Int) - num σ e a).toNat
    have jlt : j < (num σ e b - num σ e a + 1).toNat := by dsimp [j]; omega
    specialize empty j jlt
    have heq : num σ e a + j = i := by dsimp [j]; omega
    change ((_ : Tm).eval σ (slot (num σ e a + j))).neg = true at empty
    rw [heq, actual_bool (sorted i), localSig] at empty
    simpa [Value.neg] using empty
  · intro empty j hj
    let k := num σ e a + (j : Int)
    have heq : k = (k.toNat : Int) := by dsimp [k]; omega
    have lo : num σ e a ≤ k.toNat := by dsimp [k]; omega
    have hi : (k.toNat : Int) ≤ num σ e b := by change j < (num σ e b - num σ e a + 1).toNat at hj; dsimp [k]; omega
    change ((_ : Tm).eval σ (slot k)).neg = true
    rw [heq, actual_bool (sorted k.toNat), localSig, empty _ lo hi]
    rfl

private theorem sig_bound {xs : List Model.Node.Entry} {k : Nat}
    (h : Model.Node.isSignatureAt xs k = true)
    : k ≤ xs.length := by
  apply Nat.le_of_not_gt
  intro bad
  cases k with
  | zero => omega
  | succ k =>
      have out : ¬ k < xs.length := by omega
      simp [Model.Node.isSignatureAt, Model.Node.entryAt?, getElem?_neg xs k out] at h

private theorem spans_iff (xs : List Model.Node.Entry) (ci f l : Nat) (fl : f ≤ l)
    : spans (cacheIndices xs ci) f l
      ↔ ci < f
        ∧ Model.Node.isSignatureAt xs f = true
        ∧ Model.Node.isSignatureAt xs l = true
        ∧ (∀ k, ci < k → k < f → Model.Node.isSignatureAt xs k = false)
        ∧ (∀ k, l < k → k ≤ xs.length → Model.Node.isSignatureAt xs k = false) := by
  simp only [spans, mem_cache]
  constructor
  · intro ⟨⟨fc,fs⟩,⟨_,ls⟩,bound⟩
    refine ⟨fc,fs,ls,?_,?_⟩
    · intro k ck kf
      cases sig : Model.Node.isSignatureAt xs k <;> first | rfl | exact False.elim (Nat.not_lt.mpr (bound k ⟨ck,sig⟩).1 kf)
    · intro k lk _
      cases sig : Model.Node.isSignatureAt xs k <;> first | rfl | exact False.elim (Nat.not_lt.mpr (bound k ⟨by omega,sig⟩).2 lk)
  · rintro ⟨fc,fs,ls,below,above⟩
    refine ⟨⟨fc,fs⟩,⟨by omega,ls⟩,?_⟩
    rintro k ⟨ck,sk⟩
    have hk := sig_bound sk
    by_cases low : k < f
    · have := below k ck low; grind only
    by_cases high : l < k
    · have := above k high hk; grind only
    omega

private theorem ends_eval {I B d σ e n L s} (h : NodeEnc I B d σ e n L s) (f l : Nat)
    (fl : f ≤ l)
    : ((ends s f l d).eval σ e).b = true
      ↔ spans (cacheIndices (decodeNode σ e n s).log (decodeNode σ e n s).commitIndex) f
          l := by
  let ci := (num σ e s.ci).toNat
  let xs := decodeLog σ e n s.log
  have len : num σ e s.log.len = xs.length := by
    simp [xs, decodeLog, Int.toNat_of_nonneg h.log.length.2]
  have nci : num σ e s.ci = (ci : Int) := (Int.toNat_of_nonneg h.naturals.2).symm
  have lo : num σ e (addK s.ci 1 d) = (ci : Int) + 1 := by rw [← nci]; apply eval_addK
  change _ ↔ spans (cacheIndices xs ci) f l
  rw [spans_iff _ _ _ _ fl]
  simp only [ends, reader_bind, eval_and, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true]
  rw [signature_eval h.log (i := f) rfl, signature_eval h.log (i := l) rfl,
    noSig_eval h.log _ _ (by rw [lo]; omega), noSig_eval h.log _ _ (by simp [num]; omega)]
  simp only [eval_le, eval_int, Value.b, int_i]
  change ((decide (num σ e (addK s.ci 1 d) ≤ f) = true) ∧ Model.Node.isSignatureAt xs f = true ∧
    Model.Node.isSignatureAt xs l = true ∧
    (∀ i : Nat, num σ e (addK s.ci 1 d) ≤ i → (i : Int) ≤ f - 1 → Model.Node.isSignatureAt xs i = false) ∧
    (∀ i : Nat, (l : Int) + 1 ≤ i → (i : Int) ≤ num σ e s.log.len → Model.Node.isSignatureAt xs i = false)) ↔ _
  rw [decide_eq_true_eq, lo, len]
  have lt1 (a b : Nat) : ((a : Int) + 1 ≤ b) ↔ a < b := by omega
  have lt2 (a b : Nat) : ((a : Int) ≤ b - 1) ↔ a < b := by omega
  simp only [lt1, lt2, Int.ofNat_le]

theorem committableIs_spec {I B d σ e n L s} (h : NodeEnc I B d σ e n L s)
    (ids : List Nat)
    : TmWF I B d (committable s ids d) .bool
      ∧ (((committable s ids d).eval σ e).b = true
          ↔ endpoints
              (cacheIndices (decodeNode σ e n s).log (decodeNode σ e n s).commitIndex)
            = ids) := by
  refine ⟨committableIs_wf h.wf ids, ?_⟩
  rw [← fits_iff (cache_sorted ..)]
  match ids with
  | [] =>
      let xs := decodeLog σ e n s.log
      let ci := (num σ e s.ci).toNat
      have len : num σ e s.log.len = xs.length := by
        simp [xs, decodeLog, Int.toNat_of_nonneg h.log.length.2]
      have lo : num σ e (addK s.ci 1 d) = (ci : Int) + 1 := by
        dsimp [ci]; rw [Int.toNat_of_nonneg h.naturals.2]; apply eval_addK
      change ((noSig s.log (addK s.ci 1 d) s.log.len d).eval σ e).b = true ↔ cacheIndices xs ci = []
      rw [noSig_eval h.log _ _ (by rw [lo]; omega), List.eq_nil_iff_forall_not_mem, lo,
        len]
      simp only [mem_cache]
      constructor
      · intro emp k ⟨ck,sk⟩
        have := emp k (by omega) (by exact_mod_cast sig_bound sk)
        simp_all [xs]
      · intro emp k lo _
        have no := emp k
        change Model.Node.isSignatureAt xs k = false
        cases sig : Model.Node.isSignatureAt xs k <;> first | rfl | exact (no ⟨by omega, sig⟩).elim
  | [f] => exact ends_eval h f f (Nat.le_refl _)
  | [f,l] =>
      by_cases fl : f < l
      · simpa only [fits, committable, Gen.committableIs, ends, noSig, reader_bind, fl,
          ite_true, true_and]
          using ends_eval h f l (Nat.le_of_lt fl)
      · simp [committable, Gen.committableIs, reader_bind, fits, fl, Value.b]
  | _ :: _ :: _ :: _ => exact iff_of_false (by intro h; contradiction) id

/-! ## Separating pre-cut packets from packets emitted during replay -/

private abbrev Network := List Model.Envelope
private abbrev Nodes := List (Nat × Model.Node.NodeState)

private def withNet (r : Replay.ReplayState) (net : Network) : Replay.ReplayState :=
  {r with state.network := net}

private def effects (nodes : Nodes) (self : Nat) (ev : Model.Node.Event)
    : Option (Nodes × Network) := do
  let before ← CCF.MultiNodeTransitionSystem.nodeState ({nodes} : Model.State) self
  let (after, out) ← Model.Node.step (CCF.Capabilities.record self) self before ev {}
  return (nodes.map (fun p => if p.1 == self then (self, after) else p), out.outgoing)

private def localEffects (nodes : Nodes) (self : Nat) (i : Model.Node.Input)
    : Option (Nodes × Network) :=
  match i with
  | .initAsBackup xs =>
      if Model.committedPrefixOf {nodes} xs then
        effects nodes self (.internal i)
      else
        none
  | _ => effects nodes self (.internal i)

private theorem runEffects (s : Model.State) (self : Nat) (ev : Model.Node.Event)
    (net : Network)
    : (do
        let before ← CCF.MultiNodeTransitionSystem.nodeState s self
        let pair ← Model.Node.step (CCF.Capabilities.record self) self before ev {}
        return (⟨
                  s.nodes.map (fun p => if p.1 == self then (self,pair.1) else p),
                  net ++ pair.2.outgoing
                ⟩
                : Model.State))
      = (effects s.nodes self ev).map
          (fun z => {nodes := z.1, network := net ++ z.2}) := by
  unfold effects
  have node : CCF.MultiNodeTransitionSystem.nodeState ({nodes := s.nodes} : Model.State) self =
      CCF.MultiNodeTransitionSystem.nodeState s self := rfl
  rw [node]
  cases CCF.MultiNodeTransitionSystem.nodeState s self with
  | none => rfl
  | some before =>
      cases h : Model.Node.step (CCF.Capabilities.record self) self before ev {} <;>
        simp [Bind.bind, Option.bind, Pure.pure, h]

private theorem network_local (h : Replay.Header) (s : Model.State) (self : Nat)
    (i : Model.Node.Input)
    : Model.networkStep h.bootstrap s (.local self i)
      = (localEffects s.nodes self i).map
          (fun (ns,out) => {nodes := ns, network := s.network ++ out}) := by
  cases i <;> simp only [Model.networkStep, localEffects, CCF.MultiNodeTransitionSystem.next, pure_bind,
    Model.protocol, StateT.run]
  all_goals try exact runEffects s _ _ _
  rename_i xs
  have eq : Model.committedPrefixOf {nodes := s.nodes} xs = Model.committedPrefixOf s xs := rfl
  rw [eq]; split <;> first | exact runEffects s _ _ _ | rfl

private theorem removeOne_erase (x : Model.Envelope) (net : Network)
    : CCF.MultiNodeTransitionSystem.removeOne x net = net.erase x := by
  induction net with
  | nil => rfl
  | cons a xs ih => simp [CCF.MultiNodeTransitionSystem.removeOne, List.erase_cons, ih]

private theorem network_deliver (h : Replay.Header) (s : Model.State) (x : Model.Envelope)
    (hx : x ∈ s.network)
    : Model.networkStep h.bootstrap s (.deliver x)
      = (effects s.nodes x.target (.receive x.source x.payload)).map
          (fun (ns,out) => {nodes := ns, network := s.network.erase x ++ out}) := by
  simp only [Model.networkStep, CCF.MultiNodeTransitionSystem.next, List.contains_iff_mem.mpr hx,
    guard, ite_true, pure_bind, removeOne_erase, Model.protocol, StateT.run]
  exact runEffects s x.target (.receive x.source x.payload) (s.network.erase x)

private theorem local_run (h : Replay.Header) (r : Replay.ReplayState) (self : Nat)
    (i : Model.Node.Input) (name : String) (r' : Replay.ReplayState)
    (ok : Replay.ReplayState.run r h (.local self i) name = .ok r')
    : ∃ out,
        r'.state.network = r.state.network ++ out
        ∧ ∀ net,
            Replay.ReplayState.run (withNet r net) h (.local self i) name
            = .ok (withNet r' (net ++ out)) := by
  unfold Replay.ReplayState.run at ok ⊢
  rw [network_local] at ok
  cases e : localEffects r.state.nodes self i with
  | none => rw [e] at ok; contradiction
  | some z =>
      rcases z with ⟨ns,out⟩
      rw [e] at ok
      dsimp only [Option.map] at ok
      cases ok
      refine ⟨out,rfl,fun net => ?_⟩
      rw [network_local]
      simp [withNet, e, Pure.pure, Except.pure]

private theorem delivery_run (h : Replay.Header) (r : Replay.ReplayState)
    (x : Model.Envelope) (hx : x ∈ r.state.network) (r' : Replay.ReplayState)
    (ok : Replay.ReplayState.run r h (.deliver x) "receive" = .ok r')
    : ∃ out,
        r'.state.network = r.state.network.erase x ++ out
        ∧ ∀ net,
            x ∈ net
            → Replay.ReplayState.run (withNet r net) h (.deliver x) "receive"
              = .ok (withNet r' (net.erase x ++ out)) := by
  unfold Replay.ReplayState.run at ok ⊢
  rw [network_deliver h _ _ hx] at ok
  cases e : effects r.state.nodes x.target (.receive x.source x.payload) with
  | none => rw [e] at ok; contradiction
  | some z =>
      rcases z with ⟨ns,out⟩
      rw [e] at ok
      dsimp only [Option.map] at ok
      cases ok
      refine ⟨out,rfl,fun net hn => ?_⟩
      rw [network_deliver h _ _ hn]
      simp [withNet, e, ← List.length_erase_of_mem hn, ← List.length_erase_of_mem hx, Pure.pure, Except.pure]

private def Appends (r r' : Replay.ReplayState)
    (run : Replay.ReplayState → Except String Replay.ReplayState) :=
  ∃ out,
    r'.state.network = r.state.network ++ out
    ∧ ∀ net, run (withNet r net) = .ok (withNet r' (net ++ out))

private theorem appends_pre {α : Type} {r r' : Replay.ReplayState}
    (guard : Except String α)
    (k : α → Replay.ReplayState → Except String Replay.ReplayState)
    (step : ∀ a, k a r = .ok r' → Appends r r' (k a))
    (ok : (guard >>= fun a => k a r) = .ok r')
    : Appends r r' (fun state => guard >>= fun a => k a state) := by
  cases guard with
  | error => contradiction
  | ok a => exact step a ok

def receiveChannel (h : Replay.Header) : Replay.Instruction → Option Channel
  | .action (.receive a b _) _ => do
      return (← (h.nodeId a).toOption, ← (h.nodeId b).toOption)
  | _ => none

def chOf (x : Model.Envelope) : Channel := (x.source, x.target)

def selectedEnvelope (h : Replay.Header) (r : Replay.ReplayState)
    : Replay.Instruction → Option Model.Envelope
  | .action (.receive a b p) _ => do
      let src ← (h.nodeId a).toOption
      let dst ← (h.nodeId b).toOption
      (selectWire r src dst p).toOption
  | _ => none

private inductive NetStep (h : Replay.Header) (i : Replay.Instruction)
    (r r' : Replay.ReplayState)
    : Prop
  | keep
    : (∀ state, selectedEnvelope h state i = none)
      → Appends r r' (fun state => Replay.runInstruction h state i) → NetStep h i r r'
  | take (x : Model.Envelope) (out : Network)
    : receiveChannel h i = some (chOf x) → x ∈ r.state.network
      → r'.state.network = r.state.network.erase x ++ out
      → (∀ net,
          net ⊆ r.state.network
          → x ∈ net
          → selectedEnvelope h (withNet r net) i = some x
            ∧ Replay.runInstruction h (withNet r net) i
              = .ok (withNet r' (net.erase x ++ out)))
      → NetStep h i r r'

private theorem netStep_of_instruction {h : Replay.Header} {r r' i}
    (ok : Replay.runInstruction h r i = .ok r')
    : NetStep h i r r' := by
  cases i with
  | observeNodeState node snap o =>
      apply NetStep.keep (fun _ => rfl)
      obtain ⟨u, checked, he⟩ := bind_ok.mp ok
      cases u
      cases he
      refine ⟨[], by simp, fun net => ?_⟩
      have same
          : Replay.observeState h node snap (withNet r net)
            = Replay.observeState h node snap r :=
        rfl
      simp [Replay.runInstruction, same, checked]; rfl
  | observeSends sends o =>
      apply NetStep.keep (fun _ => rfl)
      unfold Replay.runInstruction at ok ⊢
      obtain ⟨q,hq,res⟩ := bind_ok.mp ok
      dsimp only at res
      cases qt : q.head? with
      | some env => rw [qt] at res; contradiction
      | none =>
          rw [qt] at res; cases res
          refine ⟨[], by simp, fun net => ?_⟩
          dsimp only [withNet]
          rw [hq]
          simp [Bind.bind, Except.bind, qt, Pure.pure, Except.pure]
  | action step o =>
      cases step with
      | «local» name input =>
          apply NetStep.keep (fun _ => rfl)
          unfold Replay.runInstruction at ok ⊢
          apply appends_pre (h.nodeId name) _ _ ok
          intro self run
          cases input with
          | append es =>
              apply appends_pre _ _ _ run
              exact fun _ => local_run h r self _ _ r'
          | sendEntries dst last =>
              by_cases dest : dst < h.declared.length
              · simp only [dest, ite_true]
                simp only [dest, ite_true] at run
                exact local_run h r self _ _ r' run
              · simp [dest, Bind.bind, Except.bind, throw, throwThe, MonadExceptOf.throw]
                  at run
          | timeout | nominateSuccessor | initAsBackup =>
              exact local_run h r self _ _ r' run
      | initAsBackup name k view =>
          apply NetStep.keep (fun _ => rfl)
          unfold Replay.runInstruction at ok ⊢
          obtain ⟨self,hn,rest⟩ := bind_ok.mp ok
          obtain ⟨st,hs,hstep⟩ := bind_ok.mp rest
          obtain ⟨out,netEq,stable⟩ := local_run h r self _ _ r' hstep
          refine ⟨out,netEq,fun net => ?_⟩
          have eq
              : Replay.initSource (withNet r net) k view = Replay.initSource r k view :=
            rfl
          simp [hn, hs, eq, Bind.bind, Except.bind, stable]
      | receive src dst p =>
          obtain ⟨a,hs,rest⟩ := bind_ok.mp ok
          obtain ⟨b,ht,rest⟩ := bind_ok.mp rest
          obtain ⟨x,sel,run⟩ := bind_ok.mp rest
          obtain ⟨mem,ready,uniq⟩ := (selectWire_iff r a b p x).mp sel
          obtain ⟨out,netEq,stable⟩ := delivery_run h r x mem r' run
          apply NetStep.take x out _ mem netEq
          · intro net sub keep
            have smaller :=
              (selectWire_iff (withNet r net) a b p x).2
                ⟨keep,ready,fun y hy => uniq y (sub hy)⟩
            constructor
            · simp [selectedEnvelope, hs, ht, Except.toOption, smaller]
            · change Replay.selectPacket _ _ _ _ = _ at smaller
              simp [Replay.runInstruction, hs, ht, smaller, Bind.bind, Except.bind, stable net keep]
          · simp [chOf, receiveChannel, hs, ht, Except.toOption, ready.1, ready.2.1]

abbrev Instructions (suffix : Array Replay.Group) :=
  suffix.toList.flatMap (fun g => g.instructions.toList)

def CutAdvance (h : Replay.Header) (before : Replay.ReplayState × List Model.Envelope)
    (i : Replay.Instruction) (after : Replay.ReplayState × List Model.Envelope) :=
  Replay.runInstruction h before.1 i = .ok after.1
  ∧ after.2 = ((selectedEnvelope h before.1 i).map before.2.erase).getD before.2
  ∧ ∀ x, selectedEnvelope h before.1 i = some x → x ∈ before.2 → before.2 = x :: after.2

private theorem trim_walk {h : Replay.Header} {r final : Replay.ReplayState} {is}
    (w : Walk (fun a i b => Replay.runInstruction h a i = .ok b) r is final)
    : ∀ pre post : Network,
        r.state.network = pre ++ post
        → ∃ kept dropped result,
            (kept ++ dropped).Perm pre
            ∧ (kept.map chOf).Sublist (is.filterMap (receiveChannel h))
            ∧ Walk (CutAdvance h) (withNet r (kept ++ post), kept) is (result, []) := by
  induction w with
  | nil r =>
      intro pre post _
      exact ⟨[], pre, _, .refl _, List.nil_sublist _, .nil _⟩
  | @cons r mid fin i rest first _ ih =>
      intro pre post net
      cases netStep_of_instruction first with
      | keep absent step =>
          obtain ⟨out, afterNet, stable⟩ := step
          obtain ⟨kept,drop,result,perm,chs,tail⟩ :=
            ih pre (post ++ out) (by rw [afterNet, net, List.append_assoc])
          refine ⟨kept,drop,result,perm,?_, .cons ⟨?_,?_,?_⟩ tail⟩
          · simp only [List.filterMap_cons]; cases receiveChannel h i <;> first | exact chs | exact chs.cons _
          · simpa only [List.append_assoc] using stable (kept ++ post)
          · simp [absent]
          · simp [absent]
      | take x out channel mem afterNet stable =>
          have subset {kept drop : Network} (perm : (kept ++ drop).Perm pre) :
              kept ++ post ⊆ r.state.network := by
            rw [net]; intro y hy; rcases List.mem_append.mp hy with hk|hp
            · exact List.mem_append_left _ (perm.mem_iff.mp (List.mem_append_left _ hk))
            · exact List.mem_append_right _ hp
          by_cases was : x ∈ pre
          · have next : mid.state.network = pre.erase x ++ (post ++ out) := by
              rw [afterNet, net, List.erase_append_left _ was, List.append_assoc]
            obtain ⟨kept,drop,result,perm,chs,tail⟩ := ih _ _ next
            have full : ((x :: kept) ++ drop).Perm pre :=
              (perm.cons x).trans (List.perm_cons_erase was).symm
            obtain ⟨picked, run⟩ := stable ((x :: kept) ++ post) (subset full) (by simp)
            refine ⟨x :: kept,drop,result,full,?_,.cons ⟨?_,?_,?_⟩ tail⟩
            · simpa [channel] using chs.cons_cons (chOf x)
            · simpa only [List.cons_append, List.erase_cons_head, List.append_assoc] using run
            · dsimp only
              rw [picked]
              simp
            · dsimp only; rw [picked]; rintro _ h _; cases h; rfl
          · have sent : x ∈ post := (List.mem_append.mp (net ▸ mem)).resolve_left was
            have next : mid.state.network = pre ++ (post.erase x ++ out) := by
              rw [afterNet, net, List.erase_append_right _ was, List.append_assoc]
            obtain ⟨kept,drop,result,perm,chs,tail⟩ := ih _ _ next
            have notKept : x ∉ kept :=
              fun hmem => was (perm.mem_iff.mp (List.mem_append_left _ hmem))
            obtain ⟨picked,run⟩ :=
              stable (kept ++ post) (subset perm) (List.mem_append_right _ sent)
            refine ⟨kept,drop,result,perm,?_,.cons ⟨?_,?_,?_⟩ tail⟩
            · simpa [channel] using chs.cons (chOf x)
            · simpa only [List.erase_append_right _ notKept, List.append_assoc] using run
            · simp [picked, List.erase_of_not_mem notKept]
            · dsimp only; rw [picked]; rintro _ h mem; cases h; contradiction

private theorem walk_split {α β} {R : β → α → β → Prop} (xs ys : List α) (a c : β)
    : Walk R a (xs ++ ys) c ↔ ∃ mid, Walk R a xs mid ∧ Walk R mid ys c := by
  induction xs generalizing a with
  | nil =>
      constructor
      · exact fun h => ⟨a,.nil _,h⟩
      · rintro ⟨_,h,t⟩; cases h; exact t
  | cons x xs ih =>
      constructor
      · intro w; cases w with
        | cons h t => obtain ⟨mid,f,b⟩ := (ih _).1 t; exact ⟨mid,.cons h f,b⟩
      · rintro ⟨mid,head,tail⟩; cases head with
        | cons h t => exact .cons h ((ih _).2 ⟨_,t,tail⟩)

private theorem fold_walk {α β : Type} (f : β → α → Except String β) (xs : List α)
    (a b : β)
    : xs.foldlM f a = .ok b ↔ Walk (fun p x q => f p x = .ok q) a xs b := by
  induction xs generalizing a with
  | nil =>
      constructor
      · intro h; cases h; exact .nil _
      · intro h; cases h; rfl
  | cons x xs ih =>
      rw [List.foldlM_cons, bind_ok]
      constructor
      · rintro ⟨mid,fst,snd⟩; exact .cons fst ((ih _).1 snd)
      · intro w; cases w with
        | cons h t => exact ⟨_,h,(ih _).2 t⟩

private theorem replay_walk (h : Replay.Header) (gs : Array Replay.Group)
    (a b : Replay.ReplayState)
    : Replay.replayFrom h a gs = .ok b
      ↔ Walk (fun p i q => Replay.runInstruction h p i = .ok q) a (Instructions gs)
          b := by
  let R (p : Replay.ReplayState) (i : Replay.Instruction) (q : Replay.ReplayState) :=
    Replay.runInstruction h p i = .ok q
  have group (g : Replay.Group) (r s : Replay.ReplayState) :
      Replay.runGroup h r g = .ok s ↔ Walk R r g.instructions.toList s := by
    unfold Replay.runGroup
    rw [← Array.foldlM_toList,fold_walk]
    have eq (p : Replay.ReplayState) (i : Replay.Instruction) (q : Replay.ReplayState) :
        (Replay.runInstruction h p i).mapError (fun e => s!"{i.origin.label}: " ++ e) = .ok q ↔ R p i q := by
      unfold R; cases Replay.runInstruction h p i <;> simp [Except.mapError]
    simp only [eq]
  unfold Replay.replayFrom
  rw [← Array.foldlM_toList]
  unfold Instructions
  induction gs.toList generalizing a with
  | nil =>
      constructor
      · intro eq; cases eq; exact .nil _
      · intro w; cases w; rfl
  | cons g gs ih =>
      rw [List.foldlM_cons,bind_ok,List.flatMap_cons,walk_split]
      exact exists_congr fun mid => and_congr (group g a mid) (ih mid)

private theorem forget_cut {h : Replay.Header} {r r' : Replay.ReplayState × Network} {is}
    (w : Walk (CutAdvance h) r is r')
    : Walk (fun a i b => Replay.runInstruction h a i = .ok b) r.1 is r'.1 := by
  induction w with
  | nil => exact .nil _
  | cons step _ ih => exact .cons step.1 ih

/-- Normalize a successful concrete witness to the order in which the initial
packets are consumed. Each retained occurrence is charged to a receive on its own
channel, duplicate envelopes keep their multiplicity, and the last pre-cut pool is
empty. No shape or reachability assumption is needed for this normalization. -/
theorem replayFrom_trim {h : Replay.Header} {gs : Array Replay.Group} {s : Model.State}
    {n Q L} (bounded : StateWithin n Q L s)
    (success : (Replay.replayFrom h {state := s} gs).isOk)
    : ∃ (kept dropped : List Model.Envelope) (r : Replay.ReplayState),
        (kept ++ dropped).Perm s.network
        ∧ (kept.map chOf).Sublist ((Instructions gs).filterMap (receiveChannel h))
        ∧ StateWithin n Q L {s with network := kept}
        ∧ (InitInvariant.check h.bootstrap s = .ok ()
            → InitInvariant.check h.bootstrap {s with network := kept} = .ok ())
        ∧ Replay.replayFrom h {state := {s with network := kept}} gs = .ok r
        ∧ Walk (CutAdvance h) (⟨{s with network := kept},[]⟩,kept) (Instructions gs)
            (r,[]) := by
  cases he : Replay.replayFrom h {state := s} gs with
  | error err => rw [he] at success; contradiction
  | ok final =>
      have original := (replay_walk ..).1 he
      obtain ⟨kept,drop,r,perm,chs,w⟩ := trim_walk original s.network [] (by simp)
      simp only [List.append_nil] at w
      have sup : StateWithin n Q L {s with network := kept ++ drop} := by
        refine ⟨bounded.1,bounded.2.1,fun x hx => bounded.2.2.1 x (perm.mem_iff.mp hx),?_⟩
        exact fun a b => (perm.filter _).length_eq ▸ bounded.2.2.2 a b
      refine ⟨
        kept,
        drop,
        r,
        perm,
        chs,
        stateWithin_trim_network (s := {s with network := kept ++ drop}) sup
          (List.sublist_append_left ..),?_,
        (replay_walk ..).2 (forget_cut w),
        w
      ⟩
      intro ok
      unfold InitInvariant.check at ok ⊢
      generalize (forIn s.nodes () _ : Except String Unit) = checked at ok
      cases hc : checked with
      | error err => simp [hc,Bind.bind,Except.bind] at ok
      | ok u =>
          cases u; rw [hc] at ok
          change kept.forM (InitInvariant.checkMessage s) = _
          exact (forM_ok_iff ..).2 fun x hx => (forM_ok_iff ..).1 ok x (perm.mem_iff.mp (List.mem_append_left _ hx))

/-! ## Interpreting the command builder -/

def Accepts (p : Program) (σ : Assignment) := p.falsified = none ∧ ProgramModels p σ

theorem require_accepts_iff (p : Program) (t : Tm) (why : String) (σ : Assignment)
    (d : Nat)
    : Accepts (require t why p d).2 σ
      ↔ Accepts p σ ∧ t.eval σ (fun _ => .int 0) = .bool true := by
  unfold require
  split
  · rename_i yes
    obtain rfl := eq_of_beq yes
    exact ⟨fun h => ⟨h,rfl⟩, And.left⟩
  split
  · rename_i no
    obtain rfl := eq_of_beq no
    unfold falsify
    change Accepts (if p.falsified.isSome then p else _) σ ↔ _
    cases h : p.falsified <;> simp [Accepts, h, eval_bool]
  · change Accepts {p with cmds := p.cmds.push (.require t why)} σ ↔ _
    simp only [Accepts, ProgramModels, Array.toList_push, List.mem_append, List.mem_singleton,
      or_imp, forall_and, Command.require.injEq]
    constructor
    · rintro ⟨nf,iv,cs,ce⟩
      exact ⟨⟨nf,iv,cs⟩,ce t why ⟨rfl,rfl⟩⟩
    · rintro ⟨⟨nf,iv,cs⟩,ce⟩
      exact ⟨nf,iv,cs,fun _ _ ⟨rfl,rfl⟩ => ce⟩

theorem setInstruction_accepts_iff (p : Program) (i : Nat) (σ : Assignment) (d : Nat)
    : Accepts (setInstruction i p d).2 σ ↔ Accepts p σ := by
  change Accepts {p with cmds := p.cmds.push (.instr i), instruction := i} σ ↔ _
  simp [Accepts, ProgramModels]

private def Asserts (σ : Assignment) (m : BuildM Unit) (P : Prop) :=
  ∀ p, Accepts (m p 0).2 σ ↔ Accepts p σ ∧ P

private theorem asserts_require (σ : Assignment) (t : Tm) (why : String)
    : Asserts σ (require t why) (t.eval σ (fun _ => .int 0) = .bool true) :=
  fun p => require_accepts_iff p t why σ 0

private theorem asserts_seq {σ : Assignment} {a b : BuildM Unit} {P Q : Prop}
    (ha : Asserts σ a P) (hb : Asserts σ b Q)
    : Asserts σ (a >>= fun _ => b) (P ∧ Q) := by
  intro p
  change Accepts (b (a p 0).2 0).2 σ ↔ _
  rw [hb,ha,and_assoc]

private theorem asserts_congr {σ m P Q} (h : Asserts σ m P) (pq : P ↔ Q)
    : Asserts σ m Q :=
  fun p => (h p).trans (and_congr_right (fun _ => pq))

private theorem asserts_pure (σ : Assignment) : Asserts σ (pure ()) True :=
  fun _ => ⟨fun h => ⟨h,trivial⟩, And.left⟩

private def seqList {α : Type} (xs : List α) (f : α → BuildM Unit) :=
  forIn xs () (fun a _ => do f a; pure (.yield ()))

private theorem asserts_list {α : Type} {σ} {f : α → BuildM Unit} {P : α → Prop}
    (xs : List α) (spec : ∀ a ∈ xs, Asserts σ (f a) (P a))
    : Asserts σ (seqList xs f) (∀ a ∈ xs, P a) := by
  induction xs with
  | nil => exact asserts_congr (asserts_pure σ) (by simp)
  | cons a xs ih =>
      have eq : seqList (a :: xs) f = (f a >>= fun _ => seqList xs f) := by
        simp [seqList]
      rw [eq]
      exact asserts_congr
        (asserts_seq (spec a (by simp)) (ih fun a ha => spec a (by simp [ha]))) (by simp)

theorem require_clauses_iff (xs : Array (Tm × String)) (p : Program) (σ : Assignment)
    : let m : BuildM Unit := do
        for (t,why) in xs do
          require t why
      Accepts (m p 0).2 σ
      ↔ Accepts p σ ∧ clauses (fun t => t.eval σ (fun _ => .int 0) = .bool true) xs := by
  have h := asserts_list (σ := σ) (f := fun x : Tm × String => require x.1 x.2)
    (P := fun x => x.1.eval σ (fun _ => .int 0) = .bool true)
    xs.toList (fun x _ => asserts_require σ x.1 x.2) p
  have f : (fun _ : Unit => (pure () : BuildM Unit)) = pure := by funext u; cases u; rfl
  simpa only [seqList, Array.forIn_toList, Array.mem_toList_iff, clauses, f, bind_pure]
    using h

/-! ## Decoding the initial cut -/

def decodeSlot (σ e : Assignment) (n : Nat) (s : InitialSlot) : Option Model.Envelope :=
  if (s.present.eval σ e).b then
    some ⟨s.channel.1,s.channel.2,decodeMessage σ e n s.msg⟩
  else
    none

def decodeCut (σ e : Assignment) (n : Nat) (sys : Sys) : Model.State :=
  {
    nodes := cutNodes σ e n (fun i => sys.initial[i]!.1),
    network := sys.initialSlots.toList.filterMap (decodeSlot σ e n)
  }

theorem decodeCut_within {I B d σ e n Q L sys}
    (nodes : ∀ i < n, NodeEnc I B d σ e n L sys.initial[i]!.1)
    (messages
      : ∀ s ∈ sys.initialSlots,
          s.channel.1 < n ∧ s.channel.2 < n ∧ MsgEnc I B d σ e n L s.msg)
    (count
      : ∀ a b, (sys.initialSlots.toList.filter fun s => s.channel == (a,b)).length ≤ Q)
    : StateWithin n Q L (decodeCut σ e n sys) := by
  constructor
  · simp [decodeCut, cutNodes, List.map_map, Function.comp_def]
  refine ⟨?_,?_,?_⟩
  · intro p hp
    obtain ⟨i,hi,rfl⟩ := List.mem_map.mp hp
    exact nodeEnc_within (nodes i (List.mem_range.mp hi))
  · intro env he
    obtain ⟨s,hs,eq⟩ := List.mem_filterMap.mp he
    obtain ⟨src,dst,w⟩ := messages _ (Array.mem_toList_iff.mp hs)
    unfold decodeSlot at eq
    split at eq <;> try contradiction
    cases eq
    exact ⟨src,dst,msgEnc_within w⟩
  · intro a b
    refine Nat.le_trans ?_ (count a b)
    change (((sys.initialSlots.toList.filterMap _).filter _).length) ≤ _
    induction sys.initialSlots.toList with
    | nil => exact Nat.le_refl 0
    | cons s ss ih =>
        simp only [List.filterMap_cons, decodeSlot]
        cases hb : (s.present.eval σ e).b <;> cases hc : (s.channel == (a,b)) <;>
          have eq : (s.channel.1 == a && s.channel.2 == b) = (s.channel == (a,b)) := rfl
          <;> simp [hb, hc, eq] at * <;> omega

theorem decodeCut_invariant_iff (spec : InvariantSpecs) {I B d σ e n L sys}
    (boot : CCF.Finset Nat) (hb : ∀ i ∈ boot, i < n) (shared : Bool)
    (nodes : ∀ i < n, NodeEnc I B d σ e n L sys.initial[i]!.1)
    (messages
      : ∀ s ∈ sys.initialSlots,
          s.channel.1 < n
          ∧ s.channel.2 < n
          ∧ MsgEnc I B d σ e n L s.msg
          ∧ (s.present.eval σ e).hasSort .bool)
    : let xs := sys.initial.map Prod.fst
      let holds := fun t : Tm => (t.eval σ e).b = true
      let atCut := fun i : Nat => sys.initial[i]!.1
      InitInvariant.check boot (decodeCut σ e n sys) = .ok ()
      ↔ (clauses holds (InitInvariant.constrain ⟨n⟩ boot xs shared d)
          ∧ (shared = true
              → ∃ canon, sharedPrefix n (fun i => decodeNode σ e n (atCut i)) canon))
        ∧ ∀ s ∈ sys.initialSlots,
            clauses holds
              (InitInvariant.constrainMessage s.channel.1 s.channel.2 atCut s.present
                s.msg d) := by
  dsimp only
  have elem (i : Nat) : (sys.initial.map Prod.fst)[i]! = sys.initial[i]!.1 := by
    by_cases h : i < sys.initial.size
    · simp [getElem!_pos, h]
    · have h' : ¬ i < (sys.initial.map Prod.fst).size := by simpa using h
      rw [getElem!_neg sys.initial _ h, getElem!_neg _ i h']
      rfl
  have localChecks := spec.nodesIff (sys.initial.map Prod.fst) boot shared
    (I := I) (B := B) (d := d) (σ := σ) (e := e) (n := n) (L := L)
    (by simpa only [elem] using nodes) hb
  simp only [elem] at localChecks
  rw [spec.check_decompose, localChecks]
  apply and_congr_right
  intro _
  constructor
  · intro all s hs
    obtain ⟨src,dst,hm,hp⟩ := messages s hs
    apply (spec.messageIff (decodeCut σ e n sys) src dst nodes hm hp rfl).2
    intro yes
    exact all _ (List.mem_filterMap.mpr ⟨s,Array.mem_toList_iff.mpr hs,by simp [decodeSlot,yes]⟩)
  · intro all env henv
    obtain ⟨s, hs, eq⟩ := List.mem_filterMap.mp henv
    have mem := Array.mem_toList_iff.mp hs
    obtain ⟨src,dst,hm,hp⟩ := messages s mem
    have clause := (spec.messageIff (decodeCut σ e n sys) src dst nodes hm hp rfl).1 (all s mem)
    unfold decodeSlot at eq
    split at eq <;> try contradiction
    cases eq
    exact clause (by assumption)

/-! ## Fresh input blocks and masked entry columns -/

private abbrev Decl := Op × Srt

private def pushDecls (p : Program) (xs : Array Decl) : Program :=
  {p with inputs := p.inputs ++ xs}

private def refsFrom {α : Type} (f : α → Decl) (start : Nat) (xs : Array α) :=
  xs.mapIdx (fun i a => Tm.ref (start + i) (f a).2)

private theorem run_declarations {α : Type} (xs : Array α) (f : α → Decl) (p : Program)
    (d : Nat)
    : xs.mapM (fun a => input (f a).1 (f a).2) p d
      = (refsFrom f p.inputs.size xs, pushDecls p (xs.map f)) := by
  have loop (ys : List α) (p : Program) :
      ys.mapM (fun a => input (f a).1 (f a).2) p d =
        (ys.mapIdx (fun i a => Tm.ref (p.inputs.size + i) (f a).2),
          pushDecls p (ys.map f).toArray) := by
    induction ys generalizing p with
    | nil => simp [pushDecls]; rfl
    | cons a ys ih =>
        rw [List.mapM_cons]
        change (let ⟨ts,q⟩ := ys.mapM (fun x => input (f x).1 (f x).2) {p with inputs := p.inputs.push (f a)} d
                (Tm.ref p.inputs.size (f a).2 :: ts,q)) = _
        rw [ih]
        simp [pushDecls, List.mapIdx_cons, Nat.add_assoc, Nat.add_comm 1]
  cases xs with
  | mk ys =>
      rw [List.mapM_toArray]
      change (let ⟨ts,q⟩ := ys.mapM (fun x => input (f x).1 (f x).2) p d; (ts.toArray,q)) = _
      rw [loop]
      simp [refsFrom, List.mapIdx_toArray, pushDecls]

private theorem reader_indexed {α β : Type} (xs : Array α) (f : Nat → α → GM β) (d : Nat)
    : xs.mapIdxM f d = xs.mapIdx (fun i x => f i x d) := by
  have loop (ys : List α) (acc : Array β) : List.mapIdxM.go f ys acc d =
      List.append acc.toList (List.mapIdx (β := β) (fun i x => f (acc.size+i) x d) ys) := by
    induction ys generalizing acc with
    | nil => simp [List.mapIdxM.go]
    | cons a ys ih =>
        simp [List.mapIdxM.go, ih, List.mapIdx_cons, Nat.add_assoc, Nat.add_comm 1, List.append_assoc]
  cases xs with
  | mk ys =>
      rw [List.mapIdxM_toArray]
      change (List.mapIdxM.go f ys #[] d).toArray = _
      rw [loop]
      apply Array.toList_inj.mp
      simp

private def columnMask (c : Ctx) (fields : Array Tm) (j : Nat) (a : Tm) : GM Tm := do
  if j == E_TERM || j == E_SIG then return a
  lam c.entrySrts[j]!
    fun k => do
      let tx ← notT (← select fields[E_SIG]! k)
      let use ←
        if E_CFG_START ≤ j && j < E_RC_START c.n then
          andL [tx, ← select fields[E_HAS_CFG]! k]
        else
          pure tx
      iteT use (← select a k) (if j == E_REQ then .int 0 else .bool false)

private theorem mask_fields (c : Ctx) (len : Tm) (fields : Array Tm) (d : Nat)
    : maskLogFields c len fields d
      = {
        off := .int 0, len, arrs := fields.mapIdx fun j a => columnMask c fields j a d
      } := by
  change {off := _, len, arrs := fields.mapIdxM (columnMask c fields) d : SList} = _
  rw [reader_indexed]

private abbrev entrySort (n j : Nat) := (Ctx.entrySrts ⟨n⟩)[j]!

private theorem entrySort_at {n j : Nat} (hj : j < (Ctx.entrySrts ⟨n⟩).size)
    : entrySort n j = if j = E_TERM ∨ j = E_REQ then .int else .bool := by
  rw [entrySort, getElem!_pos (Ctx.entrySrts ⟨n⟩) j hj]
  simp only [Ctx.entrySrts, Array.getElem_append]
  split
  · rename_i h; change j < 4 at h
    rcases (show j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 by omega) with h|h|h|h <;> subst j <;> rfl
  · rename_i h; change ¬j < 4 at h
    simp [E_TERM,E_REQ,show j ≠ 0 by omega,show j ≠ 2 by omega]

private theorem get_mapIdx! {α β : Type} [Inhabited α] [Inhabited β] (xs : Array α)
    (f : Nat → α → β) {j : Nat} (hj : j < xs.size)
    : (xs.mapIdx f)[j]! = f j xs[j]! := by simp [getElem!_pos,hj]

private abbrev ColWF (I B : SortEnv) (d n : Nat) (cols : Array Tm) :=
  FieldsWF I B d ((Ctx.entrySrts ⟨n⟩).map Srt.arr) cols

private theorem colWF_width {I B d n cols} (w : ColWF I B d n cols)
    : cols.size = (Ctx.entrySrts ⟨n⟩).size := by simpa using w.width

private theorem colWF_at {I B d n cols} (w : ColWF I B d n cols) {j : Nat}
    (hj : j < (Ctx.entrySrts ⟨n⟩).size)
    : TmWF I B d cols[j]! (.arr (entrySort n j)) := by
  have hit := w.field j (by simpa using hj)
  simpa [entrySort, hj, getElem!_pos] using hit

private theorem esSig (n : Nat) : E_SIG < (Ctx.entrySrts ⟨n⟩).size := by
  simp [E_SIG,Ctx.entrySrts]; omega

private theorem esHas (n : Nat) : E_HAS_CFG < (Ctx.entrySrts ⟨n⟩).size := by
  simp [E_HAS_CFG,Ctx.entrySrts]; omega

private theorem wf_maskCol {I B d n cols} (w : ColWF I B d n cols) {j : Nat}
    (hj : j < (Ctx.entrySrts ⟨n⟩).size)
    : TmWF I B d (columnMask ⟨n⟩ cols j cols[j]! d) (.arr (entrySort n j)) := by
  have x := colWF_at w hj
  have sig := colWF_at w (esSig n)
  have cfg := colWF_at w (esHas n)
  rw [entrySort_at (esSig n)] at sig
  rw [entrySort_at (esHas n)] at cfg
  change TmWF I B d _ (.arr .bool) at sig cfg
  have k := wf_fresh (inputs := I) (b := B) (depth := d) .int
  unfold columnMask
  split
  · exact x
  · rename_i keep
    apply wf_lam
    dsimp only [reader_bind]
    split
    all_goals
      simp only [reader_bind, pure_apply]
      apply wf_ite
      first
      | apply wf_andL
        simp only [List.forall_mem_cons, List.not_mem_nil, false_implies, implies_true, and_true]
        exact ⟨wf_not (wf_select (sig.underBinder _) k),wf_select (cfg.underBinder _) k⟩
      | exact wf_not (wf_select (sig.underBinder _) k)
      · exact wf_select (x.underBinder _) k
      · change TmWF _ _ _ _ (entrySort n j)
        rw [entrySort_at hj]
        by_cases req : j = E_REQ
        · simp [req]; exact .int
        · have nt : j ≠ E_TERM := by intro eq; simp [eq] at keep
          simp [req,nt]; exact .bool

theorem maskLogFields_wf {I B d n cols len}
    (w : FieldsWF I B d ((Ctx.entrySrts ⟨n⟩).map Srt.arr) cols)
    (hlen : TmWF I B d len .int)
    : ListWF I B d (Ctx.entrySrts ⟨n⟩) (maskLogFields ⟨n⟩ len cols d) := by
  rw [mask_fields]
  refine ⟨.int,hlen,by simpa using w.width,?_⟩
  intro j hj
  have lt : j < (Ctx.entrySrts ⟨n⟩).size := by simpa using hj
  rw [get_mapIdx! _ _ (colWF_width w ▸ lt)]
  simpa [entrySort, getElem!_pos, lt] using wf_maskCol w lt

private def absRow (σ e : Assignment) (cols : Array Tm) (k : Int) :=
  cols.map (fun t => (t.eval σ e).atIdx k)

private theorem abs_at {σ e cols k j} (hj : j < (cols : Array Tm).size)
    : (absRow σ e cols k)[j]! = (cols[j]!.eval σ e).atIdx k := by
  simp [absRow, getElem!_pos, hj]

private def maskedCell (n j : Nat) (sig cfg : Bool) (x : Value) :=
  if j = E_TERM ∨ j = E_SIG then
    x
  else if !sig && (!(decide (E_CFG_START ≤ j ∧ j < E_RC_START n)) || cfg) then
    x
  else if j = E_REQ then
    Value.int 0
  else
    .bool false

private theorem colMask_eval {I B d n cols} (w : ColWF I B d n cols)
    (σ e : Assignment) (k : Int) {j : Nat} (hj : j < (Ctx.entrySrts ⟨n⟩).size)
    (sig cfg : Bool)
    (hs : (cols[E_SIG]!.eval σ e).atIdx k = .bool sig)
    (hc : (cols[E_HAS_CFG]!.eval σ e).atIdx k = .bool cfg)
    : ((columnMask ⟨n⟩ cols j cols[j]! d).eval σ e).atIdx k
      = maskedCell n j sig cfg ((cols[j]!.eval σ e).atIdx k) := by
  have fixed (i : Nat) (hi : i < (Ctx.entrySrts ⟨n⟩).size) :=
    eval_assign_unused σ e (colWF_at w hi) (Nat.le_refl d) (.int k)
  let slot := assign e d (.int k)
  let key := boundVar d .int
  have fetch (i : Nat) (hi : i < (Ctx.entrySrts ⟨n⟩).size) :
      (select cols[i]! key (d+1)).eval σ slot = (cols[i]!.eval σ e).atIdx k := by
    rw [eval_select, show key.eval σ slot = .int k by simp [key,slot], int_i, fixed i hi]
  have tx : (notT (select cols[E_SIG]! key (d+1)) (d+1)).eval σ slot = .bool (!sig) := by
    rw [eval_not, fetch _ (esSig n), hs]; rfl
  have flag := (fetch _ (esHas n)).trans hc
  have both : ((andL [notT (select cols[E_SIG]! key (d+1)) (d+1),
      select cols[E_HAS_CFG]! key (d+1)] (d+1)).eval σ slot).b = (!sig && cfg) := by
    rw [eval_and]
    simp only [List.all_cons, List.all_nil, tx, flag, Bool.and_true]; rfl
  dsimp only [key,slot] at both tx fetch
  by_cases id : j = E_TERM ∨ j = E_SIG
  · rcases id with rfl | rfl <;> simp [columnMask, maskedCell]
  have skip : (j == E_TERM || j == E_SIG) = false := by simpa using id
  have fb : ((if j == E_REQ then Tm.int 0 else .bool false).eval σ slot) =
      (if j = E_REQ then Value.int 0 else .bool false) := by
    by_cases req : j = E_REQ <;> simp [req]
  dsimp only [slot] at fb
  simp only [columnMask, skip, Bool.false_eq_true, ite_false, eval_lam, reader_bind, maskedCell, id]
  split
  · rename_i h
    have bit : E_CFG_START ≤ j ∧ j < E_RC_START n := by simpa using h
    simp only [reader_bind, eval_ite, both, fetch j hj, fb, show decide (E_CFG_START ≤ j ∧ j < E_RC_START n) = true from decide_eq_true bit]
    rfl
  · rename_i h
    have bit : ¬ (E_CFG_START ≤ j ∧ j < E_RC_START n) := by simpa using h
    simp only [reader_bind, pure_apply, eval_ite, tx, fetch j hj, fb, decide_eq_false bit]
    cases sig <;> rfl

private def LegalRow (n : Nat) (r : Array Value) :=
  r.size = (Ctx.entrySrts ⟨n⟩).size
  ∧ ∀ j < (Ctx.entrySrts ⟨n⟩).size,
      r[j]!.hasSort (entrySort n j) ∧ r[j]!.inBounds (some 0) none

private theorem scalar_nat {x : Value} (hs : x.hasSort .int)
    (bound : x.inBounds (some 0) none)
    : x = .int x.i.toNat := by
  cases x <;> first | contradiction | skip
  rename_i i
  have : 0 ≤ i := of_decide_eq_true bound.1
  simp [Value.i, Int.toNat_of_nonneg this]

private theorem scalar_flag {x : Value} (hs : x.hasSort .bool) : x = .bool x.b := by
  cases x <;> first | contradiction | rfl

private theorem es_size (n : Nat) : (Ctx.entrySrts ⟨n⟩).size = 4 + 2 * n := by
  simp [Ctx.entrySrts]

private theorem maskedCell_entry {n : Nat} {r : Array Value} (raw : LegalRow n r)
    {j : Nat} (hj : j < (Ctx.entrySrts ⟨n⟩).size)
    : maskedCell n j r[E_SIG]!.b r[E_HAS_CFG]!.b r[j]!
      = (entryFields n (decodeEntry n r))[j]! := by
  have sf := (raw.2 j hj).1
  rw [entrySort_at hj] at sf
  rw [es_size] at hj
  have lt : j < (entryFields n (decodeEntry n r)).size := by
    simp [entryFields,E_RC_START,E_CFG_START]; omega
  rw [getElem!_pos (entryFields n _) j lt]
  by_cases term : j = E_TERM
  · subst j
    have v := scalar_nat (x := r[E_TERM]!) (by simpa using sf) (raw.2 E_TERM (by rw [es_size]; omega)).2
    simpa [maskedCell,entryFields,decodeEntry] using v
  by_cases sig : j = E_SIG
  · subst j
    have v := scalar_flag (x := r[E_SIG]!) (by simpa [E_SIG,E_TERM,E_REQ] using sf)
    cases hs : r[1]!.b <;> simpa [maskedCell,entryFields,decodeEntry,hs,E_SIG,E_TERM,
      Model.Node.EntryContent.isSignature] using v
  by_cases req : j = E_REQ
  · subst j
    have v := scalar_nat (x := r[E_REQ]!) (by simpa using sf) (raw.2 E_REQ (by rw [es_size]; omega)).2
    cases hs : r[1]!.b <;> simp [maskedCell,entryFields,decodeEntry,hs,E_REQ,E_SIG,E_TERM,E_CFG_START] <;> simpa [E_REQ] using v
  have v := scalar_flag (x := r[j]!) (by simpa [term,req] using sf)
  by_cases has : j = E_HAS_CFG
  · subst j
    cases hs : r[1]!.b <;> cases hc : r[3]!.b <;>
      simp [maskedCell,entryFields,decodeEntry,hs,hc,E_HAS_CFG,E_CFG_START,E_SIG,E_TERM,E_REQ,
        Model.Node.EntryContent.metadata] <;> simpa [E_HAS_CFG,hc] using v
  have lo : E_CFG_START ≤ j := by simp only [E_TERM,E_SIG,E_REQ,E_HAS_CFG,E_CFG_START] at *; omega
  by_cases cfg : j < E_RC_START n
  · have off : j - E_CFG_START < n := by unfold E_RC_START at cfg; omega
    have back : E_CFG_START + (j-E_CFG_START) = j := by omega
    cases hs : r[E_SIG]!.b <;> cases hc : r[E_HAS_CFG]!.b <;>
      simp [maskedCell,entryFields,decodeEntry,hs,hc,term,sig,req,has,lo,cfg,
        Model.Node.EntryContent.metadata, mem_decodeBits,off,back] <;> exact v
  · have off : j - E_RC_START n < n := by unfold E_RC_START E_CFG_START at cfg ⊢; omega
    have back : E_RC_START n + (j-E_RC_START n) = j := by omega
    cases hs : r[E_SIG]!.b <;> cases hc : r[E_HAS_CFG]!.b <;>
      simp [maskedCell,entryFields,decodeEntry,hs,hc,term,sig,req,has,lo,cfg,
        Model.Node.EntryContent.metadata, mem_decodeBits,off,back] <;> exact v

theorem maskLogFields_row {I B d σ e n cols}
    (w : FieldsWF I B d ((Ctx.entrySrts ⟨n⟩).map Srt.arr) cols)
    (legal
      : ∀ k : Int,
          ∀ j < (Ctx.entrySrts ⟨n⟩).size,
            ((cols[j]!.eval σ e).atIdx k).hasSort (Ctx.entrySrts ⟨n⟩)[j]!
            ∧ ((cols[j]!.eval σ e).atIdx k).inBounds (some 0) none)
    (len : Tm) (k : Int)
    : rowAt σ e (maskLogFields ⟨n⟩ len cols d) k
      = entryFields n (decodeEntry n (cols.map fun t => (t.eval σ e).atIdx k)) := by
  let r := absRow σ e cols k
  have raw : LegalRow n r := by
    refine ⟨by simp [r, absRow, colWF_width w],?_⟩
    intro j hj
    simpa only [r, abs_at (colWF_width w ▸ hj)] using legal k j hj
  have bit (j : Nat) (hj : j < (Ctx.entrySrts ⟨n⟩).size) (b : entrySort n j = .bool) :
      (cols[j]!.eval σ e).atIdx k = .bool r[j]!.b := by
    have t := scalar_flag (b ▸ (raw.2 j hj).1)
    rw [← abs_at (colWF_width w ▸ hj)]
    exact t
  rw [mask_fields]
  change _ = entryFields n (decodeEntry n r)
  apply Array.ext
  · simp [rowAt, evalFields, entryFields, colWF_width w, E_RC_START, E_CFG_START, es_size]; omega
  · intro j hj _
    have hj' : j < (Ctx.entrySrts ⟨n⟩).size := by simpa [rowAt,evalFields,colWF_width w] using hj
    have hw : j < (cols.mapIdx (fun j a => columnMask ⟨n⟩ cols j a d)).size := by simpa [colWF_width w] using hj'
    rw [← getElem!_pos (rowAt σ e _ k) j hj, ← getElem!_pos (entryFields n _) j (by assumption)]
    rw [rowAt_field σ e _ k hw]
    simp only [cell, num, eval_int, int_i, Int.zero_add, get_mapIdx! _ _ (colWF_width w ▸ hj')]
    rw [colMask_eval w σ e k hj'
      _ _ (bit E_SIG (esSig n) (by rw [entrySort_at (esSig n)]; decide))
      (bit E_HAS_CFG (esHas n) (by rw [entrySort_at (esHas n)]; decide))]
    exact (abs_at (σ := σ) (e := e) (k := k) (colWF_width w ▸ hj')) ▸ maskedCell_entry raw hj'

/-- Stronger than `LogEnc`: the canonical shared log is allocated with length zero,
but *every* backing row, including those outside its logical length, must be legal. -/
structure EntryColumns (I B : SortEnv) (d : Nat) (σ e : Assignment) (n : Nat)
    (cols : Array Tm)
    : Prop where
  wf : FieldsWF I B d ((Ctx.entrySrts ⟨n⟩).map Srt.arr) cols
  sorted
    : ∀ j < (Ctx.entrySrts ⟨n⟩).size,
        (cols[j]!.eval σ e).hasSort (.arr (Ctx.entrySrts ⟨n⟩)[j]!)
  rows : ∀ k : Int, EntryMasked n (cols.map fun t => (t.eval σ e).atIdx k)

private theorem rowAt_abs (σ e : Assignment) (l : SList) (k : Int)
    : rowAt σ e l k = absRow σ e l.arrs (num σ e l.off + k) := by
  simp [rowAt,absRow,evalFields,Array.map_map,Function.comp_def]

theorem EntryColumns.logEnc {I B d σ e n l} (h : EntryColumns I B d σ e n l.arrs)
    (off : TermEnc I B d σ e .int l.off) (len : TermEnc I B d σ e .int l.len)
    (ho : 0 ≤ num σ e l.off) (hl : 0 ≤ num σ e l.len)
    : LogEnc I B d σ e n l :=
  ⟨
    ⟨off.wf,len.wf,h.wf⟩,
    ⟨off.sorted,ho⟩,
    ⟨len.sorted,hl⟩,
    h.sorted,
    fun i _ => rowAt_abs σ e l i ▸ h.rows _
  ⟩

private theorem maskedColumns {I B d σ e n cols len} (w : ColWF I B d n cols)
    (hw : TmWF I B d len .int)
    (typed : ∀ i s, I i = some s → (σ i).hasSort s) (bt : HasSorts e B d)
    (legal
      : ∀ k : Int,
          ∀ j < (Ctx.entrySrts ⟨n⟩).size,
            ((cols[j]!.eval σ e).atIdx k).hasSort (entrySort n j)
            ∧ ((cols[j]!.eval σ e).atIdx k).inBounds (some 0) none)
    : EntryColumns I B d σ e n (maskLogFields ⟨n⟩ len cols d).arrs := by
  have wf := (maskLogFields_wf w hw).arrays
  refine ⟨wf,fun j hj => (colWF_at wf hj).eval_hasSort σ e typed bt,?_⟩
  intro k
  have eq := maskLogFields_row w legal len k
  rw [rowAt_abs] at eq
  have off : num σ e (maskLogFields ⟨n⟩ len cols d).off = 0 := by rw [mask_fields]; rfl
  rw [off, Int.zero_add] at eq
  change EntryMasked n (absRow σ e _ k)
  rw [eq]
  exact entryFields_masked (decodeEntry_within n _)

private def overlayCell (ci x y : Tm) : GM Tm := do
  let elem := (← srtOf x).elem
  lam elem fun k => do iteT (← lt k ci) (← select y k) (← select x k)

private def overlay (ci : Tm) (a b : Array Tm) : GM (Array Tm) :=
  (a.zip b).mapM fun (x,y) => overlayCell ci x y

private theorem overlay_at (ci : Tm) (a b : Array Tm) (d : Nat) {j : Nat}
    (ha : j < a.size) (hb : j < b.size)
    : getElem! (coll := Array Tm) (overlay ci a b d) j
      = overlayCell ci a[j]! b[j]! d := by
  have lt : j < (overlay ci a b d : Array Tm).size := by simp [overlay,reader_arrayMap]; omega
  rw [getElem!_pos (cont := Array Tm) (overlay ci a b d) j lt]
  simp [overlay,reader_arrayMap,getElem!_pos,ha,hb]

private theorem overlay_wf {I B d n ci a b} (wa : ColWF I B d n a) (wb : ColWF I B d n b)
    (wc : TmWF I B d ci .int)
    : ColWF I B d n (overlay ci a b d) := by
  refine ⟨by simp [overlay,reader_arrayMap,colWF_width wa,colWF_width wb],?_⟩
  intro j hj
  have h : j < (Ctx.entrySrts ⟨n⟩).size := by simpa using hj
  have x := colWF_at wa h
  have y := colWF_at wb h
  rw [overlay_at _ _ _ _ (colWF_width wa ▸ h) (colWF_width wb ▸ h)]
  have sort : ((Ctx.entrySrts ⟨n⟩).map Srt.arr)[j]! = .arr (entrySort n j) := by simp [entrySort,h,getElem!_pos]
  rw [sort]
  simp only [overlayCell, reader_bind, srtOf_eq, x.sort_eq, Srt.elem]
  apply wf_lam
  dsimp only [reader_bind]
  have key := wf_fresh (inputs := I) (b := B) (depth := d) .int
  exact wf_ite (wf_lt key (wc.underBinder _)) (wf_select (y.underBinder _) key)
    (wf_select (x.underBinder _) key)

private theorem overlay_row {I B d n ci a b} (wa : ColWF I B d n a) (wb : ColWF I B d n b)
    (wc : TmWF I B d ci .int) (σ e : Assignment) (k : Int)
    : absRow σ e (overlay ci a b d) k
      = if k < num σ e ci then absRow σ e b k else absRow σ e a k := by
  have w := overlay_wf wa wb wc
  have size (ts : Array Tm) : (absRow σ e ts k).size = ts.size := by simp [absRow]
  have atCell (j : Nat) (h : j < (Ctx.entrySrts ⟨n⟩).size) :
      (absRow σ e (overlay ci a b d) k)[j]! =
        if k < num σ e ci then (absRow σ e b k)[j]! else (absRow σ e a k)[j]! := by
    rw [abs_at (colWF_width w ▸ h), overlay_at _ _ _ _ (colWF_width wa ▸ h) (colWF_width wb ▸ h)]
    rw [abs_at (cols := a) (colWF_width wa ▸ h),abs_at (cols := b) (colWF_width wb ▸ h)]
    simp only [overlayCell, reader_bind, eval_lam, eval_ite, eval_lt, eval_select, eval_boundVar,
      assign_here, int_i, eval_assign_unused σ e wc (Nat.le_refl d),
      eval_assign_unused σ e (colWF_at wa h) (Nat.le_refl d), eval_assign_unused σ e (colWF_at wb h) (Nat.le_refl d),
      Value.b, num, decide_eq_true_eq]
  split <;> rename_i cond
  all_goals
    apply Array.ext
    · simp [size, colWF_width wa, colWF_width wb, colWF_width w]
    · intro j hj hj'
      have h : j < (Ctx.entrySrts ⟨n⟩).size := by simpa [size,colWF_width w] using hj
      simpa [cond,getElem!_pos, hj,hj'] using atCell j h

private theorem overlay_columns {I B d σ e n ci a b} (ha : EntryColumns I B d σ e n a)
    (hb : EntryColumns I B d σ e n b) (wc : TmWF I B d ci .int)
    (typed : ∀ i s, I i = some s → (σ i).hasSort s) (bt : HasSorts e B d)
    : EntryColumns I B d σ e n (overlay ci a b d) := by
  have w := overlay_wf ha.wf hb.wf wc
  refine ⟨w,fun j hj => (colWF_at w hj).eval_hasSort σ e typed bt,?_⟩
  intro k
  change EntryMasked n (absRow σ e _ k)
  rw [overlay_row ha.wf hb.wf wc]; split <;> first | apply ha.rows | apply hb.rows

/-! A fresh block records declarations together with one legal value for each.
Arbitrary legal assignments give the soundness postcondition; loading the recorded
values gives the completeness postcondition for the *same* symbolic result. -/

@[ext]
structure InputWorld where
  I : SortEnv
  σ : Assignment
  seeded : Bool
  typed : ∀ i s, I i = some s → (σ i).hasSort s

abbrev emptySlots : SortEnv := fun _ => none
abbrev closedEnv : Assignment := fun _ => .int 0

def InputFits (decl : Op × Srt) (v : Value) :=
  v.hasSort decl.2
  ∧ match decl.1 with
    | .var lo hi | .arrVar lo hi => v.inBounds lo hi
    | _ => False

abbrev SeedBlock := List ((Op × Srt) × Value)

def SeedBlock.Loaded (xs : SeedBlock) (w : InputWorld) (start : Nat) :=
  ∀ i (hi : i < xs.length),
    w.I (start + i) = some xs[i].1.2
    ∧ InputFits xs[i].1 (w.σ (start + i))
    ∧ (w.seeded = true → w.σ (start + i) = xs[i].2)

private theorem SeedBlock.loaded_append {xs ys : SeedBlock} {w k}
    : (xs ++ ys).Loaded w k ↔ xs.Loaded w k ∧ ys.Loaded w (k + xs.length) := by
  constructor
  · intro h
    constructor
    · intro i hi
      have v := h i (by simp; omega)
      rw [List.getElem_append_left (as := xs) (bs := ys) hi] at v
      exact v
    · intro i hi
      have v := h (xs.length+i) (by simp [hi])
      simpa only [List.getElem_append_right (Nat.le_add_right ..), Nat.add_sub_cancel_left, Nat.add_assoc] using v
  · rintro ⟨x,y⟩ i hi
    by_cases small : i < xs.length
    · simpa only [List.getElem_append_left small] using x i small
    · have eq : k+i = (k+xs.length)+(i-xs.length) := by omega
      have lt : i-xs.length < ys.length := by simp at hi; omega
      simpa only [List.getElem_append_right (Nat.le_of_not_gt small),eq] using y (i-xs.length) lt

def AllocSpec {α : Type} (m : BuildM α) (P : α → InputWorld → Prop) : Prop :=
  ∀ p : Program,
    ∃ xs : SeedBlock,
      (m p 0).2 = {p with inputs := p.inputs ++ (xs.map Prod.fst).toArray}
      ∧ (∀ v ∈ xs, InputFits v.1 v.2)
      ∧ ∀ w, xs.Loaded w p.inputs.size → P (m p 0).1 w

private theorem alloc_pure {α : Type} (a : α) {P} (h : ∀ w, P a w)
    : AllocSpec (pure a) P := by
  intro p
  exact ⟨[],by simp; rfl,by simp,fun w _ => h w⟩

private theorem alloc_gm {α : Type} (a : GM α) {P} (h : ∀ w, P (a 0) w)
    : AllocSpec (liftM a) P := by
  intro p
  exact ⟨[],by simp; rfl,by simp,fun w _ => h w⟩

private theorem alloc_weaken {α : Type} {m : BuildM α} {P Q : α → InputWorld → Prop}
    (h : AllocSpec m P) (imp : ∀ a w, P a w → Q a w)
    : AllocSpec m Q := by
  intro p
  obtain ⟨xs, eq, fit, result⟩ := h p
  exact ⟨xs,eq,fit,fun w load => imp _ _ (result w load)⟩

private theorem alloc_bind {α β : Type} {m : BuildM α} {f : α → BuildM β}
    {P : α → InputWorld → Prop} {Q : β → InputWorld → Prop}
    (x : AllocSpec m P) (rest : ∀ a, AllocSpec (f a) (fun b w => P a w → Q b w))
    : AllocSpec (m >>= f) Q := by
  intro p
  obtain ⟨xs,hx,fx,postx⟩ := x p
  obtain ⟨ys,hy,fy,posty⟩ := rest (m p 0).1 (m p 0).2
  refine ⟨
    xs ++ ys,?_,
    by simpa only [List.mem_append, or_imp, forall_and] using And.intro fx fy,?_
  ⟩
  · change (f _ _ 0).2 = _
    rw [hy,hx]
    simp [Array.append_assoc]
  · intro w load
    obtain ⟨a,b⟩ := SeedBlock.loaded_append.mp load
    apply posty w _ (postx w a)
    simpa [hx] using b

structure FreshTerm (w : InputWorld) (s : Srt) (lo hi : Option Int) (value : Value)
    (t : Tm)
    : Prop where
  term : TermEnc w.I emptySlots 0 w.σ closedEnv s t
  bounds : (t.eval w.σ closedEnv).inBounds lo hi
  chosen : w.seeded = true → t.eval w.σ closedEnv = value

private theorem alloc_input {op s lo hi} (val : Value)
    (eq : op = .var lo hi ∨ op = .arrVar lo hi) (fit : InputFits (op,s) val)
    : AllocSpec (input op s) (fun t w => FreshTerm w s lo hi val t) := by
  intro p
  refine ⟨[((op,s),val)], by simp, by simpa using fit, ?_⟩
  intro w loaded
  obtain ⟨lk,typed,chosen⟩ := loaded 0 (by simp)
  have bnd : (w.σ p.inputs.size).inBounds lo hi := by
    rcases eq with rfl|rfl <;> exact typed.2
  exact ⟨⟨.ref (by simpa using lk),typed.1⟩,bnd,chosen⟩

private def asInt (x : Nat) := Value.int x

private theorem alloc_index (x high : Nat) (hx : x ≤ high)
    : AllocSpec (declare false (some 0) (some high))
        (fun t w => FreshTerm w .int (some 0) (some high) (.int x) t) := by
  apply alloc_input _ (.inl rfl)
  exact ⟨trivial,by simp [Value.inBounds,hx]⟩

private theorem alloc_bool (b : Bool)
    : AllocSpec declareBool
        (fun t w => FreshTerm w .bool (some 0) (some 1) (.bool b) t) := by
  apply alloc_input _ (.inl rfl)
  exact ⟨trivial,by cases b <;> exact ⟨rfl,rfl⟩⟩

private theorem alloc_nat (x : Nat)
    : AllocSpec declareNat (fun t w => FreshTerm w .int (some 0) none (.int x) t) := by
  apply alloc_input _ (.inl rfl)
  exact ⟨trivial,by simp [Value.inBounds]⟩

private theorem alloc_vec {α β : Type} (xs : Array α) (f : α → BuildM β)
    {P : α → β → InputWorld → Prop} (h : ∀ a ∈ xs, AllocSpec (f a) (P a))
    : AllocSpec (xs.mapM f)
        (fun ys w =>
          ys.size = xs.size
          ∧ ∀ i (hi : i < xs.size) (hy : i < ys.size), P xs[i] ys[i] w) := by
  have loop (as : List α) (h : ∀ a ∈ as, AllocSpec (f a) (P a)) :
      AllocSpec (as.mapM f) (fun ys w => ys.length = as.length ∧ ∀ i (hi : i < as.length) (hy : i < ys.length), P as[i] ys[i] w) := by
    induction as with
    | nil => exact alloc_pure [] (by simp)
    | cons a as ih =>
        rw [List.mapM_cons]
        apply alloc_bind (h a (by simp)); intro b
        apply alloc_bind (ih fun a ha => h a (by simp [ha])); intro bs
        apply alloc_pure
        rintro w ⟨len,tail⟩ head
        refine ⟨by simp [len],?_⟩
        intro i hi hy
        cases i with
        | zero => exact head
        | succ j => exact tail j (by simpa using hi) (by simpa using hy)
  cases xs with
  | mk as =>
      rw [List.mapM_toArray, map_eq_pure_bind]
      apply alloc_bind (loop as (by simpa using h)); intro bs
      apply alloc_pure; rintro _ ⟨size,fields⟩; exact ⟨size,fields⟩

private theorem alloc_declarations {α : Type} (xs : Array α) (f : α → Decl)
    (want : Nat → Value) (legal : ∀ i (hi : i < xs.size), InputFits (f xs[i]) (want i))
    : AllocSpec (xs.mapM fun a => input (f a).1 (f a).2)
        (fun ts w =>
          ts.size = xs.size
          ∧ ∀ i (hi : i < xs.size) (ht : i < ts.size),
              TmWF w.I emptySlots 0 ts[i] (f xs[i]).2
              ∧ InputFits (f xs[i]) (ts[i].eval w.σ closedEnv)
              ∧ (w.seeded = true → ts[i].eval w.σ closedEnv = want i)) := by
  intro p
  let block : SeedBlock := xs.toList.mapIdx (fun i a => (f a, want i))
  have size : block.length = xs.size := by simp [block]
  have atI (i : Nat) (hi : i < xs.size) :
      block[i]'(size ▸ hi) = (f xs[i], want i) := by simp [block]
  have decls : (block.map Prod.fst).toArray = xs.map f := by
    apply Array.ext
    · simp [size]
    · intro i _ hi
      have h : i < xs.size := by simpa using hi
      simp [block]
  rw [run_declarations]
  refine ⟨block,by rw [decls]; rfl,?_,?_⟩
  · intro v hv
    obtain ⟨i,hi,eq⟩ := List.getElem_of_mem hv
    rw [atI _ (size ▸ hi)] at eq
    exact eq ▸ legal i (size ▸ hi)
  · intro w load
    refine ⟨by simp [refsFrom],?_⟩
    intro i hi ht
    have v := load i (size ▸ hi)
    rw [atI _ hi] at v
    simp only [refsFrom, Array.getElem_mapIdx]
    exact ⟨.ref v.1,v.2⟩

private theorem row_legal (n : Nat) (entry : Model.Node.Entry)
    : LegalRow n (entryFields n entry) := by
  refine ⟨by simp [entryFields,es_size,E_RC_START,E_CFG_START]; omega,?_⟩
  intro j hj
  have lt : j < (entryFields n entry).size := by
    rw [es_size] at hj; simp [entryFields,E_RC_START,E_CFG_START]; omega
  have boolFit (b : Bool) : (Value.bool b).hasSort .bool ∧ (Value.bool b).inBounds (some 0) none :=
    ⟨trivial,by cases b <;> exact ⟨rfl,rfl⟩⟩
  have natFit (v : Nat) : (Value.int v).hasSort .int ∧ (Value.int v).inBounds (some 0) none :=
    ⟨trivial,by simp [Value.inBounds]⟩
  rw [entrySort_at hj, getElem!_pos (entryFields n entry) j lt]
  simp only [entryFields,Array.getElem_ofFn]
  by_cases a : j = E_TERM
  · simp only [a, true_or, ite_true]; exact natFit _
  by_cases b : j = E_SIG
  · subst j; exact boolFit _
  by_cases c : j = E_REQ
  · simp only [c,or_true,ite_true]
    cases entry.content <;> first | exact natFit _ | exact natFit 0
  simp only [a,b,c,or_false,ite_false]
  split <;> first | exact boolFit _ | split <;> exact boolFit _

private def colDecl (s : Srt) : Decl := (.arrVar (some 0) none,.arr s)

private theorem arr_point {s v lo hi} (h : Value.hasSort (.arr s) v ∧ v.inBounds lo hi)
    (i : Int)
    : (v.atIdx i).hasSort s ∧ (v.atIdx i).inBounds lo hi := by
  cases v with
  | arr f => exact ⟨h.1 i,h.2 i⟩
  | int | bool => exact False.elim h.1

private def entryColumn (n : Nat) (rows : Int → Model.Node.Entry) (j : Nat) : Value :=
  .arr fun k => (entryFields n (rows k))[j]!

private structure RawBlock (n : Nat) (rows : Int → Model.Node.Entry) (ts : Array Tm)
    (w : InputWorld)
    : Prop where
  wf : ColWF w.I emptySlots 0 n ts
  legal
    : ∀ k j,
        j < (Ctx.entrySrts ⟨n⟩).size
        → ((ts[j]!.eval w.σ closedEnv).atIdx k).hasSort (entrySort n j)
          ∧ ((ts[j]!.eval w.σ closedEnv).atIdx k).inBounds (some 0) none
  seeded : w.seeded = true → ∀ k, absRow w.σ closedEnv ts k = entryFields n (rows k)

private theorem alloc_raw (n : Nat) (rows : Int → Model.Node.Entry)
    : AllocSpec ((Ctx.entrySrts ⟨n⟩).mapM fun s => declareArr (.arr s) (some 0))
        (RawBlock n rows) := by
  let ss := Ctx.entrySrts ⟨n⟩
  have legal (i : Nat) (hi : i < ss.size) : InputFits (colDecl ss[i]) (entryColumn n rows i) := by
    have row (k : Int) := (row_legal n (rows k)).2 i hi
    refine ⟨fun k => ?_,fun k => (row k).2⟩
    simpa [entrySort,getElem!_pos,hi,ss] using (row k).1
  apply alloc_weaken (alloc_declarations ss colDecl (entryColumn n rows) legal)
  rintro ts w ⟨sz,atI⟩
  have hw (i : Nat) (hi : i < ss.size) := atI i hi (sz ▸ hi)
  have get (i : Nat) (hi : i < ss.size) :
      TmWF w.I emptySlots 0 ts[i]! (.arr (entrySort n i)) ∧ InputFits (colDecl ss[i]) (ts[i]!.eval w.σ closedEnv) ∧
        (w.seeded = true → ts[i]!.eval w.σ closedEnv = entryColumn n rows i) := by
    simpa only [getElem!_pos ts i (sz ▸ hi), entrySort,
      getElem!_pos (Ctx.entrySrts ⟨n⟩) i hi,colDecl]
      using hw i hi
  refine ⟨⟨by simpa using sz,?_⟩,?_,?_⟩
  · intro j hj
    have h : j < ss.size := by simpa [ss] using hj
    simpa [entrySort,ss,getElem!_pos,h] using (get j h).1
  · intro k j hj
    have v := arr_point (s := ss[j]) (lo := some 0) (hi := none) (get j hj).2.1 k
    simpa only [entrySort, getElem!_pos (Ctx.entrySrts ⟨n⟩) j hj] using v
  · intro seeded k
    apply Array.ext
    · simp [absRow,sz,ss,es_size,entryFields,E_RC_START,E_CFG_START]; omega
    · intro j h h'
      have hj : j < ss.size := by simpa [absRow,sz] using h
      rw [← getElem!_pos (absRow _ _ _ _) j h, abs_at (sz ▸ hj), (get j hj).2.2 seeded]
      exact getElem!_pos (entryFields n (rows k)) j h'

private structure AllocLog (n : Nat) (rows : Int → Model.Node.Entry)
    (x : SList × Array Tm) (w : InputWorld)
    : Prop where
  cols : EntryColumns w.I emptySlots 0 w.σ closedEnv n x.1.arrs
  seeded : w.seeded = true → ∀ k, absRow w.σ closedEnv x.1.arrs k = entryFields n (rows k)

private theorem alloc_log (n : Nat) (rows : Int → Model.Node.Entry) (len : Tm)
    (within : ∀ k, Gen.EntryWithin n (rows k))
    : AllocSpec (Gen.declareLogWithBases ⟨n⟩ len)
        (fun x w =>
          x.1.len = len
          ∧ x.1.off = .int 0
          ∧ (TmWF w.I emptySlots 0 len .int → AllocLog n rows x w)) := by
  unfold Gen.declareLogWithBases
  apply alloc_bind (alloc_raw n rows)
  intro cols
  apply alloc_bind
    (alloc_gm (maskLogFields ⟨n⟩ len cols)
      (P := fun l _ => l = maskLogFields ⟨n⟩ len cols 0) (fun _ => rfl))
  intro l
  apply alloc_pure
  rintro w rfl raw
  have eq := mask_fields ⟨n⟩ len cols 0
  refine ⟨congrArg SList.len eq,congrArg SList.off eq,fun hw => ?_⟩
  refine ⟨maskedColumns raw.wf hw w.typed (by intro i _ hi; omega) raw.legal,?_⟩
  intro seeded k
  have row := maskLogFields_row raw.wf raw.legal len k
  rw [rowAt_abs, show num w.σ closedEnv (maskLogFields ⟨n⟩ len cols 0).off = 0 by rw [eq]; rfl, Int.zero_add] at row
  rw [row, show (cols.map fun t => (t.eval w.σ closedEnv).atIdx k) = entryFields n (rows k) from raw.seeded seeded k,
    decodeEntry_entryFields n (rows k) (within k)]

private def padEntry : Model.Node.Entry := ⟨0,.signature⟩

private def entriesAt (xs : List Model.Node.Entry) (base : Nat) (k : Int) :=
  xs[(k - base).toNat]?.getD padEntry

private theorem entriesAt_within {n xs base k} (legal : ∀ x ∈ xs, Gen.EntryWithin n x)
    : Gen.EntryWithin n (entriesAt xs base k) := by
  unfold entriesAt
  cases eq : xs[(k - base).toNat]? with
  | none => simp [padEntry, Gen.EntryWithin, Model.Node.EntryContent.metadata]
  | some a => exact legal a (List.mem_of_getElem? eq)

private theorem entriesAt_get {xs base} (i : Nat)
    (hi : i < (xs : List Model.Node.Entry).length)
    : entriesAt xs base ((base : Int) + i) = xs[i] := by
  unfold entriesAt
  rw [show (((base : Int)+i)-base).toNat = i by omega, getElem?_pos xs i hi]; rfl

private theorem read_entries {w : InputWorld} {n l xs base}
    (len : num w.σ closedEnv l.len = (xs : List Model.Node.Entry).length)
    (off : num w.σ closedEnv l.off = (base : Nat))
    (cells
      : ∀ i (hi : i < xs.length),
          absRow w.σ closedEnv l.arrs ((base : Int) + i) = entryFields n xs[i])
    (legal : ∀ x ∈ xs, Gen.EntryWithin n x)
    : decodeLog w.σ closedEnv n l = xs := by
  apply List.ext_getElem
  · simp [decodeLog,len]
  · intro j _ hj
    simp [decodeLog, rowAt_abs, off, cells _ hj, decodeEntry_entryFields n _ (legal _ (List.getElem_mem ..))]

private structure Canon (n : Nat) (l : SList) (s : Model.Node.NodeState) (w : InputWorld)
    : Prop where
  cols : EntryColumns w.I emptySlots 0 w.σ closedEnv n l.arrs
  cells
    : w.seeded = true
      → ∀ i (hi : i < s.log.length),
          i < s.commitIndex → absRow w.σ closedEnv l.arrs i = entryFields n s.log[i]

private def CanonOK (n : Nat) (o : Option SList) (s : Model.Node.NodeState)
    (w : InputWorld) :=
  ∀ c, o = some c → Canon n c s w

private structure NodeLog (n : Nat) (canon : Option SList) (s : Model.Node.NodeState)
    (ci : Tm) (log : SList) (w : InputWorld)
    : Prop where
  cols : EntryColumns w.I emptySlots 0 w.σ closedEnv n log.arrs
  off : log.off = .int 0
  cells
    : w.seeded = true
      → ∀ i (hi : i < s.log.length),
          absRow w.σ closedEnv log.arrs i = entryFields n s.log[i]
  shared
    : ∀ c,
        canon = some c
        → ∀ k : Int,
            k < num w.σ closedEnv ci
            → absRow w.σ closedEnv log.arrs k = absRow w.σ closedEnv c.arrs k

private def nodeLog (canon : Option SList) (l : SList) (ci : Tm) (d : Nat) : SList :=
  match canon with
  | none => l
  | some c => {l with arrs := overlay ci l.arrs c.arrs d}

private theorem nodeLog_spec {n canon} {s : Model.Node.NodeState} {ci l w bases}
    (raw : AllocLog n (entriesAt s.log 0) (l,bases) w)
    (off : l.off = .int 0) (wc : TmWF w.I emptySlots 0 ci .int)
    (chosen : w.seeded = true → ci.eval w.σ closedEnv = .int s.commitIndex)
    (canonOK : CanonOK n canon s w)
    : NodeLog n canon s ci (nodeLog canon l ci 0) w := by
  have priv (seeded : w.seeded = true) (i : Nat) (hi : i < s.log.length) :
      absRow w.σ closedEnv l.arrs i = entryFields n s.log[i] := by
    rw [raw.seeded seeded]
    exact congrArg (entryFields n) (by simpa using entriesAt_get (base := 0) i hi)
  cases canon with
  | none => exact ⟨raw.cols,off,priv,by simp⟩
  | some c =>
      have shared := canonOK c rfl
      have mixed :=
        overlay_columns raw.cols shared.cols wc w.typed (by intro i _ z; omega)
      refine ⟨mixed,off,?_,?_⟩
      · intro yes i hi
        change absRow _ _ (overlay ..) _ = _
        rw [overlay_row raw.cols.wf shared.cols.wf wc, num, chosen yes]
        split
        · exact shared.cells yes i hi
            (by rename_i cond; simp only [int_i,Int.ofNat_lt] at cond; exact cond)
        · exact priv yes i hi
      · intro other eq k hk
        cases Option.some.inj eq
        change absRow _ _ (overlay ..) _ = _
        rw [overlay_row raw.cols.wf shared.cols.wf wc, ite_eq_left hk]

private def roleCode : Model.Node.Role → Int
  | .none => ROLE_NONE
  | .follower => ROLE_FOLLOWER
  | .preVoteCandidate => ROLE_PREVOTE
  | .candidate => ROLE_CANDIDATE
  | .primary => ROLE_PRIMARY

private def optCode (o : Option Nat) : Int := (o.map Int.ofNat).getD (-1)

private theorem alloc_bounded (v lo hi : Int) (lower : lo ≤ v) (upper : v ≤ hi)
    : AllocSpec (declare false (some lo) (some hi))
        (fun t w => FreshTerm w .int (some lo) (some hi) (.int v) t) := by
  apply alloc_input _ (.inl rfl)
  exact ⟨trivial,by simp [Value.inBounds,lower,upper]⟩

private theorem alloc_role (r : Model.Node.Role)
    : AllocSpec (declare false (some ROLE_NONE) (some ROLE_PRIMARY))
        (fun t w =>
          FreshTerm w .int (some ROLE_NONE) (some ROLE_PRIMARY) (.int (roleCode r))
            t) := by
  apply alloc_bounded <;> cases r <;> decide

private theorem alloc_opt (o : Option Nat) (hi : Nat) (within : ∀ v, o = some v → v ≤ hi)
    : AllocSpec (declare false (some (-1)) (some hi))
        (fun t w => FreshTerm w .int (some (-1)) (some hi) (.int (optCode o)) t) := by
  apply alloc_bounded
  · cases o <;> simp [optCode] <;> omega
  · cases o with
    | none => simp [optCode]
    | some v => change (v : Int) ≤ hi; exact_mod_cast within v rfl

private def AllTerms (w : InputWorld) (n : Nat) (s : Srt) (lo hi : Option Int)
    (values : Nat → Value) (ts : Array Tm) :=
  ts.size = n ∧ ∀ j < n, FreshTerm w s lo hi (values j) ts[j]!

private theorem tab_index (n high : Nat) (values : Nat → Nat)
    (within : ∀ j < n, values j ≤ high)
    : AllocSpec ((Array.range n).mapM fun _ => declare false (some 0) (some high))
        (fun ts w =>
          AllTerms w n .int (some 0) (some high) (fun i => .int (values i)) ts) := by
  let decl : Nat → Decl := fun _ => (.var (some 0) (some high),.int)
  apply alloc_weaken
    (alloc_declarations (Array.range n) decl (fun i => .int (values i))
      (by
        intro j h; exact ⟨
          trivial,
          by simp [decl,Value.inBounds,within j (by simpa using h)]
        ⟩))
  · intro ts w ⟨len,good⟩
    simp only [Array.size_range] at len good
    refine ⟨len,fun j hj => ?_⟩
    obtain ⟨wf,fit,seed⟩ := good j hj (len ▸ hj)
    rw [getElem!_pos ts j (len ▸ hj)]
    exact ⟨⟨wf,fit.1⟩,fit.2,seed⟩

private theorem tab_bool (n : Nat) (values : Nat → Bool)
    : AllocSpec ((Array.range n).mapM fun _ => declareBool)
        (fun ts w =>
          AllTerms w n .bool (some 0) (some 1) (fun i => .bool (values i)) ts) := by
  let decl : Nat → Decl := fun _ => (.var (some 0) (some 1),.bool)
  apply alloc_weaken
    (alloc_declarations (Array.range n) decl (fun i => .bool (values i))
      (by
        intro i _; exact ⟨trivial,by cases values i <;> exact ⟨rfl,rfl⟩⟩))
  · intro ts w ⟨len,good⟩
    simp only [Array.size_range] at len good
    refine ⟨len,fun j hj => ?_⟩
    obtain ⟨wf,fit,seed⟩ := good j hj (len ▸ hj)
    rw [getElem!_pos ts j (len ▸ hj)]
    exact ⟨⟨wf,fit.1⟩,fit.2,seed⟩

private def chooseLog (canon : Option SList) (l : SList) (ci : Tm) : BuildM SList := do
  match canon with
  | none => pure l
  | some c =>
      let arrs ←
        (l.arrs.zip c.arrs).mapM
          fun (x,y) => do
            let elem := (← srtOf x).elem
            lam elem fun k => do iteT (← lt k ci) (← select y k) (← select x k)
      pure {l with arrs}

private theorem run_const_map {α β} (xs : Array α) (f : α → BuildM β) (g : α → β)
    (same : ∀ a p, f a p 0 = (g a,p)) (p : Program)
    : xs.mapM f p 0 = (xs.map g,p) := by
  have loop (ys : List α) (p : Program) : ys.mapM f p 0 = (ys.map g,p) := by
    induction ys with
    | nil => rfl
    | cons a ys ih =>
        rw [List.mapM_cons]
        change (let ⟨b,q⟩ := f a p 0; let ⟨bs,r⟩ := ys.mapM f q 0; (b::bs,r)) = _
        simp only [same,ih]; rfl
  cases xs with
  | mk ys =>
      rw [List.mapM_toArray]
      change (let ⟨bs,r⟩ := ys.mapM f p 0; (bs.toArray,r)) = _
      rw [loop]; simp

private theorem alloc_chooseLog (o : Option SList) (l : SList) (ci : Tm)
    : AllocSpec (chooseLog o l ci) (fun log _ => log = nodeLog o l ci 0) := by
  intro p
  have eq : chooseLog o l ci p 0 = (nodeLog o l ci 0,p) := by
    cases o with
    | none => rfl
    | some c =>
        let f : Tm × Tm → BuildM Tm := fun (x,y) => do
          let elem := (← srtOf x).elem
          lam elem fun k => do iteT (← lt k ci) (← select y k) (← select x k)
        change (let ⟨ts,q⟩ := (l.arrs.zip c.arrs).mapM f p 0; ({l with arrs := ts},q)) = _
        rw [run_const_map _ f (fun pair => overlayCell ci pair.1 pair.2 0) (by intro ⟨x,y⟩ q; rfl)]
        simp [nodeLog,overlay,reader_arrayMap]
  exact ⟨[],by simp [eq],by simp,fun _ _ => congrArg Prod.fst eq⟩

private theorem int_bounds {w a b v t} (h : FreshTerm w .int (some a) (some b) v t)
    : a ≤ num w.σ closedEnv t ∧ num w.σ closedEnv t ≤ b := by
  have hb := h.bounds
  have ht := h.term.sorted
  cases eq : t.eval w.σ closedEnv with
  | bool | arr => rw [eq] at ht; contradiction
  | int i =>
      rw [eq] at hb; change _ ≤ (t.eval w.σ closedEnv).i ∧ (t.eval w.σ closedEnv).i ≤ _
      rw [eq]; exact ⟨of_decide_eq_true hb.1,of_decide_eq_true hb.2⟩

private theorem nat_lower {w v t} (h : FreshTerm w .int (some 0) none v t)
    : 0 ≤ num w.σ closedEnv t := by
  have hb := h.bounds
  have ht := h.term.sorted
  cases eq : t.eval w.σ closedEnv with
  | bool | arr => rw [eq] at ht; contradiction
  | int i =>
      rw [eq] at hb; change 0 ≤ (t.eval w.σ closedEnv).i; rw [eq]; exact of_decide_eq_true hb.1

private theorem all_mem {w n s lo hi f xs} (h : AllTerms w n s lo hi f xs) {t : Tm}
    (ht : t ∈ xs)
    : ∃ j, j < n ∧ FreshTerm w s lo hi (f j) t := by
  obtain ⟨j,hj,eq⟩ := Array.getElem_of_mem ht
  have fit := h.2 j (h.1 ▸ hj)
  rw [getElem!_pos xs j hj,eq] at fit
  exact ⟨_,h.1 ▸ hj,fit⟩

private theorem all_vec {w n s lo hi f xs} (h : AllTerms w n s lo hi f xs)
    : VecEnc w.I emptySlots 0 w.σ closedEnv n s xs :=
  ⟨h.1,fun t ht => by obtain ⟨_,_,p⟩ := all_mem h ht; exact p.term⟩

private theorem chosenPeer {w n lo hi xs} {f : Nat → Nat}
    (h : AllTerms w n .int lo hi (fun j => .int (f j)) xs) (yes : w.seeded = true)
    {j : Nat} (hj : j < n)
    : decodePeer (evalFields w.σ closedEnv xs) j = f j := by
  have lt := h.1 ▸ hj
  have eq := (h.2 _ hj).chosen yes
  rw [getElem!_pos xs j lt] at eq
  simp [decodePeer,evalFields,lt,eq,Value.i]

private theorem chosenSet {w n xs} (set : CCF.Finset Nat)
    (h : AllTerms w n .bool (some 0) (some 1) (fun j => .bool (decide (j ∈ set))) xs)
    (yes : w.seeded = true) (within : ∀ j ∈ set, j < n)
    : decodeSet w.σ closedEnv xs = set := by
  ext i
  rw [mem_decodeSet,h.1]
  by_cases hi : i < n
  · simp [hi,(h.2 i hi).chosen yes, Value.b]
  · simp [hi,show i ∉ set from fun m => hi (within _ m)]

private theorem role_round (r : Model.Node.Role) : decodeRole (roleCode r) = r := by
  cases r <;> rfl

private theorem opt_round (o : Option Nat) : decodeOpt (optCode o) = o := by
  cases o <;> simp [optCode,decodeOpt,Int.not_lt.mpr (Int.natCast_nonneg _)]

@[no_expose] def allocNode := Gen.freshNode

def CompatiblePrefix (n : Nat) (o : Option SList) (s : Model.Node.NodeState)
    (w : InputWorld)
    : Prop :=
  ∀ c,
    o = some c
    → EntryColumns w.I emptySlots 0 w.σ closedEnv n c.arrs
      ∧ (w.seeded = true
          → ∀ i (hi : i < s.log.length),
              i < s.commitIndex
              → (c.arrs.map fun t => (t.eval w.σ closedEnv).atIdx i)
                = entryFields n s.log[i])

/-- Every admissible cut node can be encoded, respecting the supplied shared prefix.
Without loading the witness, every legal assignment still gives a bounded node. -/
theorem freshNode_spec (env : Env) (o : Option SList) (s : Model.Node.NodeState)
    (hn : 0 < env.c.n) (within : NodeWithin env.c.n env.L s)
    : AllocSpec (allocNode env o)
        (fun (t,_) w =>
          CompatiblePrefix env.c.n o s w
          → NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L t
            ∧ t.log.off = .int 0
            ∧ (w.seeded = true
                → NodeStateEqOn env.c.n (decodeNode w.σ closedEnv env.c.n t) s)
            ∧ ∀ c,
                o = some c
                → ∀ k : Int,
                    k < num w.σ closedEnv t.ci
                    → (t.log.arrs.map fun a => (a.eval w.σ closedEnv).atIdx k)
                      = (c.arrs.map fun a => (a.eval w.σ closedEnv).atIdx k)) := by
  obtain ⟨lenB,ciB,peers,vfB,votesB,pvB,retB,logB⟩ := within
  unfold allocNode Gen.freshNode
  apply alloc_bind (alloc_index _ _ lenB); intro len
  apply alloc_bind (alloc_log _ (entriesAt s.log 0) len (fun _ => entriesAt_within logB))
  rintro ⟨log,bases⟩
  apply alloc_bind (alloc_index _ _ ciB); intro ci
  have choose (log' : SList) := alloc_chooseLog o log' ci
  suffices rest :
    ∀ merged,
      AllocSpec
        (do
          let role ← declare false (some ROLE_NONE) (some ROLE_PRIMARY)
          let ct ← declareNat
          let sent ←
            (Array.range env.c.n).mapM
              fun _ => declare false (some 0) (some (↑(env.L + 1 : Nat)))
          let mi ←
            (Array.range env.c.n).mapM fun _ => declare false (some 0) (some (↑env.L))
          let nf ← declareBool
          let vf ← declare false (some (-1)) (some (↑(env.c.n - 1 : Nat)))
          let pk ← declareBool
          let votes ← (Array.range env.c.n).mapM fun _ => declareBool
          let pv ← (Array.range env.c.n).mapM fun _ => declareBool
          let rci ← declare false (some (-1)) (some (↑env.L))
          pure (⟨role,ct,merged,ci,sent,mi,nf,vf,pk,votes,pv,rci⟩,bases))
        (fun (t,_) w =>
          merged = nodeLog o log ci 0
          → FreshTerm w .int (some 0) (some env.L) (.int s.commitIndex) ci
          → (log.len = len
              ∧ log.off = .int 0
              ∧ (TmWF w.I emptySlots 0 len .int
                  → AllocLog env.c.n (entriesAt s.log 0) (log,bases) w))
          → FreshTerm w .int (some 0) (some env.L) (.int s.log.length) len
          → CompatiblePrefix env.c.n o s w
          → NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L t
            ∧ t.log.off = .int 0
            ∧ (w.seeded = true
                → NodeStateEqOn env.c.n (decodeNode w.σ closedEnv env.c.n t) s)
            ∧ ∀ c,
                o = some c
                → ∀ k : Int,
                    k < num w.σ closedEnv t.ci
                    → (t.log.arrs.map fun a => (a.eval w.σ closedEnv).atIdx k)
                      = (c.arrs.map fun a => (a.eval w.σ closedEnv).atIdx k)) by
    cases o with
    | none => exact alloc_bind (choose log) rest
    | some c =>
        dsimp only
        have bindEq {α β γ : Type} (x : BuildM α) (f : α → BuildM β) (g : β → BuildM γ) :
            ((x >>= f) >>= g) = (x >>= fun a => f a >>= g) := bind_assoc ..
        simpa only [chooseLog,bindEq,pure_bind] using alloc_bind (choose log) rest
  intro merged
  apply alloc_bind (alloc_role s.role); intro role
  apply alloc_bind (alloc_nat s.currentTerm); intro ct
  apply alloc_bind (tab_index _ _ s.sentIndex (fun j hj => (peers j hj).1)); intro sent
  apply alloc_bind (tab_index _ _ s.matchIndex (fun j hj => (peers j hj).2)); intro mi
  apply alloc_bind (alloc_bool s.isNewFollower); intro nf
  have voteLimit : ∀ v, s.votedFor = some v → v ≤ env.c.n-1 := by
    intro v hv
    exact Nat.le_sub_one_of_lt (vfB v hv)
  apply alloc_bind (alloc_opt s.votedFor (env.c.n-1) voteLimit); intro vf
  apply alloc_bind (alloc_bool s.primaryKnown); intro pk
  apply alloc_bind (tab_bool _ (fun j => decide (j ∈ s.votesGranted))); intro votes
  apply alloc_bind (tab_bool _ (fun j => decide (j ∈ s.preVotesGranted))); intro pv
  apply alloc_bind (alloc_opt s.retiredCommittedIndex env.L retB); intro rci
  apply alloc_pure
  rintro w rciE pvE votesE pkE vfE nfE miE sentE ctE roleE rfl ciE ⟨hl,ho,raw⟩ lenE canonOK
  have raw' := raw lenE.term.wf
  have comp : CanonOK env.c.n o s w := fun c eq => ⟨(canonOK c eq).1,(canonOK c eq).2⟩
  have logE := nodeLog_spec raw' ho ciE.term.wf ciE.chosen comp
  let l := nodeLog o log ci 0
  have ll : l.len = len := by cases o <;> exact hl
  have enc : LogEnc w.I emptySlots 0 w.σ closedEnv env.c.n l := by
    apply logE.cols.logEnc
    · rw [logE.off]; exact ⟨.int,trivial⟩
    · rw [ll]; exact lenE.term
    · rw [logE.off]; exact Int.le_refl _
    · rw [ll]; exact (int_bounds lenE).1
  refine ⟨?_,logE.off,?_,logE.shared⟩
  · constructor
    · exact enc
    · intro t h
      simp only [List.mem_cons, List.not_mem_nil, or_false] at h
      rcases h with rfl|rfl|rfl|rfl|rfl <;> first | exact roleE.term | exact ctE.term | exact ciE.term | exact vfE.term | exact rciE.term
    · intro t h; simp only [List.mem_cons,List.not_mem_nil,or_false] at h
      rcases h with rfl|rfl <;> first | exact nfE.term | exact pkE.term
    · intro x hx; simp only [List.mem_cons,List.not_mem_nil,or_false] at hx
      rcases hx with rfl|rfl
      · exact ⟨all_vec sentE, fun t ht => by obtain ⟨_,_,v⟩ := all_mem sentE ht; exact (int_bounds v).1⟩
      · exact ⟨all_vec miE, fun t ht => by obtain ⟨_,_,v⟩ := all_mem miE ht; exact (int_bounds v).1⟩
    · intro x hx; simp only [List.mem_cons,List.not_mem_nil,or_false] at hx
      rcases hx with rfl|rfl <;> first | exact all_vec votesE | exact all_vec pvE
    · exact int_bounds roleE
    · exact ⟨nat_lower ctE,(int_bounds ciE).1⟩
    · change -1 ≤ num w.σ closedEnv vf ∧ num w.σ closedEnv vf < (env.c.n : Int)
      have h := int_bounds vfE
      have lt : env.c.n-1 < env.c.n := Nat.sub_lt hn (by decide)
      exact ⟨h.1,Int.lt_of_le_of_lt h.2 (Int.ofNat_lt.mpr lt)⟩
    · exact int_bounds rciE
    · exact ⟨ll ▸ (int_bounds lenE).2,(int_bounds ciE).2⟩
    · intro t ht; obtain ⟨_,_,v⟩ := all_mem sentE ht; exact_mod_cast (int_bounds v).2
    · intro t ht; obtain ⟨_,_,v⟩ := all_mem miE ht; exact (int_bounds v).2
  · intro yes
    have logVal : decodeLog w.σ closedEnv env.c.n l = s.log := by
      apply read_entries (w := w) (base := 0)
      · rw [ll,num,lenE.chosen yes]; rfl
      · rw [logE.off]; rfl
      · simpa only [Int.ofNat_zero,Int.zero_add] using logE.cells yes
      · exact logB
    have vec (f g : Nat → Nat) (hg : ∀ j < env.c.n, f j = g j) :
        (fun j => if j < env.c.n then f j else 0) = (fun j => if j < env.c.n then g j else (0 : Nat)) := by
      funext j; split <;> first | apply hg _ (by assumption) | rfl
    have sentV := vec _ _ (fun j hj => chosenPeer sentE yes (j := j) hj)
    have miV := vec _ _ (fun j hj => chosenPeer miE yes (j := j) hj)
    have votesV := chosenSet s.votesGranted votesE yes votesB
    have pvV := chosenSet s.preVotesGranted pvE yes pvB
    dsimp only [l] at logVal
    unfold NodeStateEqOn
    simp only [decodeNode,num,roleE.chosen yes,ctE.chosen yes,ciE.chosen yes,nfE.chosen yes,
      vfE.chosen yes,pkE.chosen yes,rciE.chosen yes,int_i,Value.b,role_round,opt_round,
      Int.toNat_natCast, logVal, votesV, pvV,sentV,miV]

private structure MsgParts where
  tag : Int
  term : Nat
  prev : Nat := 0
  prevTerm : Nat := 0
  commit : Nat := 0
  success : Bool := false
  last : Nat := 0
  lcTerm : Nat := 0
  lc : Nat := 0
  granted : Bool := false
  entries : List Model.Node.Entry := []

private def parts : Model.Node.Message → MsgParts
  | .appendEntriesRequest r =>
      {
        tag := TAG_AE,
        term := r.term,
        prev := r.prevLogIndex,
        prevTerm := r.prevLogTerm,
        commit := r.primaryCommit,
        entries := r.entries
      }
  | .appendEntriesResponse r =>
      {tag := TAG_AER,term := r.term,success := r.success,last := r.lastLogIndex}
  | .requestVoteRequest r =>
      {
        tag := TAG_RV,
        term := r.term,
        lcTerm := r.lastCommittableTerm,
        lc := r.lastCommittableIndex
      }
  | .requestVoteResponse r => {tag := TAG_RVR,term := r.term,granted := r.voteGranted}
  | .requestPreVoteRequest r =>
      {
        tag := TAG_RPV,
        term := r.term,
        lcTerm := r.lastCommittableTerm,
        lc := r.lastCommittableIndex
      }
  | .requestPreVoteResponse r => {tag := TAG_RPVR,term := r.term,granted := r.voteGranted}
  | .proposeRequestVoteRequest t => {tag := TAG_PROPOSE,term := t}

private theorem parts_within {n L m} (h : Gen.MessageWithin n L m)
    : let a := parts m
      a.entries.length ≤ L
      ∧ a.prev ≤ L
      ∧ a.commit ≤ L
      ∧ a.last ≤ L
      ∧ a.lc ≤ L
      ∧ (∀ x ∈ a.entries, Gen.EntryWithin n x)
      ∧ TAG_AE ≤ a.tag
      ∧ a.tag ≤ TAG_PROPOSE := by
  cases m <;> simp_all [Gen.MessageWithin,parts,TAG_AE,TAG_AER,TAG_RV,TAG_RVR,TAG_RPV,TAG_RPVR,TAG_PROPOSE] <;> omega

private def msgHeads (tag term prev pt ci succ last lt li vote off len : Tm) : Array Tm :=
  #[tag,term,prev,pt,ci,succ,last,lt,li,vote,off,len]

private theorem run_msgHeads (c : Ctx) (term prev pt ci succ last lt li vote tag : Tm)
    (l : SList)
    : (Gen.mkMsg c TAG_AE term
        [
          (M_PREV,prev),(M_PREV_TERM,pt),(M_PRIMARY_COMMIT,ci),(M_SUCCESS,succ),
          (M_LAST_LOG,last),(M_LC_TERM,lt),(M_LC_INDEX,li),(M_GRANTED,vote)
        ]
        (some {l with off := prev}) 0).set!
        M_TAG tag
      = msgHeads tag term prev pt ci succ last lt li vote prev l.len ++ l.arrs := by
  simp only [Gen.mkMsg, List.forIn_cons, List.forIn_nil, reader_bind, pure_apply]
  simp only [Array.set!_eq_setIfInBounds,List.setIfInBounds_toArray,M_TAG,M_PREV,M_PREV_TERM,M_PRIMARY_COMMIT,
    M_SUCCESS,M_LAST_LOG,M_LC_TERM,M_LC_INDEX,M_GRANTED,M_ENT_OFF,M_ENT_LEN,List.set_cons_succ,List.set_cons_zero]
  rw [Array.setIfInBounds_append_left (by simp)]
  rfl

private theorem parts_round (m : Model.Node.Message)
    : let a := parts m
      (match a.tag with
        | 0 =>
            Model.Node.Message.appendEntriesRequest
              ⟨a.term,a.prev,a.prevTerm,a.entries,a.commit⟩
        | 1 => .appendEntriesResponse ⟨a.term,a.success,a.last⟩
        | 2 => .requestVoteRequest ⟨a.term,a.lcTerm,a.lc⟩
        | 3 => .requestVoteResponse ⟨a.term,a.granted⟩
        | 4 => .requestPreVoteRequest ⟨a.term,a.lcTerm,a.lc⟩
        | 5 => .requestPreVoteResponse ⟨a.term,a.granted⟩
        | _ => .proposeRequestVoteRequest a.term)
      = m := by cases m <;> rfl

@[no_expose] def allocMessage := Gen.freshMsg

/-- Every message can be placed in a fresh slot. Its representation keeps the backing
offset equal to `prevLogIndex`, including when the AE payload is empty. -/
theorem freshMsg_spec (env : Env) (msg : Model.Node.Message)
    (bounded : Gen.MessageWithin env.c.n env.L msg)
    : AllocSpec (allocMessage env)
        (fun (m,_) w =>
          MsgEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L m
          ∧ m[M_ENT_OFF]! = m[M_PREV]!
          ∧ (w.seeded = true → decodeMessage w.σ closedEnv env.c.n m = msg)) := by
  let a := parts msg
  obtain ⟨enB,prevB,ciB,lastB,liB,entriesB,tagLo,tagHi⟩ := parts_within bounded
  unfold allocMessage Gen.freshMsg
  apply alloc_bind (alloc_index a.entries.length env.L enB); intro len
  apply alloc_bind
    (alloc_log _ (entriesAt a.entries a.prev) len
      (fun _ => entriesAt_within entriesB)); rintro ⟨log,bases⟩
  apply alloc_bind (alloc_index a.prev env.L prevB); intro prev
  apply alloc_bind (alloc_nat a.term); intro term
  apply alloc_bind (alloc_nat a.prevTerm); intro pt
  apply alloc_bind (alloc_index a.commit env.L ciB); intro ci
  apply alloc_bind (alloc_bool a.success); intro succ
  apply alloc_bind (alloc_index a.last env.L lastB); intro last
  apply alloc_bind (alloc_nat a.lcTerm); intro lt
  apply alloc_bind (alloc_index a.lc env.L liB); intro li
  apply alloc_bind (alloc_bool a.granted); intro vote
  apply alloc_bind
    (alloc_gm _ (P := fun m _ => m = Gen.mkMsg _ _ _ _ _ 0) (fun _ => rfl)); intro m
  apply alloc_bind (alloc_bounded a.tag TAG_AE TAG_PROPOSE tagLo tagHi); intro tag
  apply alloc_pure
  rintro w tagE rfl voteE liE ltE lastE succE ciE ptE termE prevE ⟨ll,_,raw⟩ lenE
  dsimp only [Prod.fst,Prod.snd] at *
  rw [run_msgHeads, ll]
  have cl := (raw lenE.term.wf).cols
  let hs := msgHeads tag term prev pt ci succ last lt li vote prev len
  let m := hs ++ log.arrs
  have hw : hs.size = M_ENTS := rfl
  have head {j : Nat} (h : j < M_ENTS) : m[j]! = hs[j]! := by
    have a : j < hs.size := hw ▸ h
    have b : j < m.size := by simp [m]; omega
    rw [getElem!_pos m j b,getElem!_pos hs j a]
    exact Array.getElem_append_left a
  have tail : m.extract M_ENTS m.size = log.arrs := by
    simp [m, ← hw, Array.extract_append]
  have off : m[M_ENT_OFF]! = prev := head (by decide)
  have plen : m[M_ENT_LEN]! = len := head (by decide)
  have pp : m[M_PREV]! = prev := head (by decide)
  have te : m[M_TERM]! = term := head (by decide)
  have tg : m[M_TAG]! = tag := head (by decide)
  have entries : msgEntries m = ⟨log.arrs,prev,len⟩ := by simp [msgEntries,tail,off,plen]
  let l : SList := ⟨log.arrs,prev,len⟩
  have enc : LogEnc w.I emptySlots 0 w.σ closedEnv env.c.n l :=
    cl.logEnc (l := l) prevE.term lenE.term (int_bounds prevE).1 (int_bounds lenE).1
  have table (j : Nat) (hj : j < msgHeaderSorts.size) :
      TermEnc w.I emptySlots 0 w.σ closedEnv msgHeaderSorts[j]! hs[j]! ∧
        (msgHeaderSorts[j]! = .int → 0 ≤ num w.σ closedEnv hs[j]!) := by
    let hNat {t x} (v : FreshTerm w .int (some 0) none x t) := And.intro v.term (fun _ : Srt.int = .int => nat_lower v)
    let hIdx {t x} (v : FreshTerm w .int (some 0) (some env.L) x t) := And.intro v.term (fun _ : Srt.int = .int => (int_bounds v).1)
    have hBit {t x} (v : FreshTerm w .bool (some 0) (some 1) x t) :
        TermEnc w.I emptySlots 0 w.σ closedEnv .bool t ∧ (Srt.bool = .int → 0 ≤ num w.σ closedEnv t) :=
      ⟨v.term,fun no => False.elim (by contradiction)⟩
    have htag := And.intro tagE.term (fun _ : Srt.int = .int => (int_bounds tagE).1)
    change j < 12 at hj
    rcases (show j = 0 ∨ j = 1 ∨ j = 2 ∨ j = 3 ∨ j = 4 ∨ j = 5 ∨ j = 6 ∨ j = 7 ∨ j = 8 ∨ j = 9 ∨ j = 10 ∨ j = 11 by omega) with
      rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl|rfl
    all_goals first | exact htag | exact hNat termE | exact hIdx prevE | exact hNat ptE | exact hIdx ciE |
      exact hBit succE | exact hIdx lastE | exact hNat ltE | exact hIdx liE | exact hBit voteE | exact hIdx lenE
  have headerWF : FieldsWF w.I emptySlots 0 msgHeaderSorts hs :=
    ⟨rfl,fun j hj => (table j hj).1.wf⟩
  change MsgEnc _ _ _ _ _ _ _ m ∧ _ ∧ _
  refine ⟨⟨headerWF.append cl.wf,entries ▸ enc,?_,?_,?_,?_⟩,off.trans pp.symm,?_⟩
  · intro j hj; rw [head hj]; exact (table j hj).1.sorted
  · intro j hj; rw [head hj]; exact (table j hj).2
  · rw [tg]; exact (int_bounds tagE).2
  · intro j hj
    simp only [List.mem_cons,List.not_mem_nil,or_false] at hj
    rcases hj with rfl|rfl|rfl|rfl|rfl <;> rw [head (by decide)]
    all_goals first | exact (int_bounds prevE).2 | exact (int_bounds ciE).2 | exact (int_bounds lastE).2 |
      exact (int_bounds liE).2 | exact (int_bounds lenE).2
  · intro yes
    change decodeMessage w.σ closedEnv env.c.n m = msg
    have read : decodeLog w.σ closedEnv env.c.n l = a.entries := by
      apply read_entries (w := w) (base := a.prev)
      · change (len.eval w.σ closedEnv).i = _; rw [lenE.chosen yes]; rfl
      · change (prev.eval w.σ closedEnv).i = _; rw [prevE.chosen yes]; rfl
      · intro i hi
        rw [(raw lenE.term.wf).seeded yes,entriesAt_get _ hi]
      · exact entriesB
    change decodeLog w.σ closedEnv env.c.n ⟨log.arrs,prev,len⟩ = a.entries at read
    apply Eq.trans _ (parts_round msg)
    unfold decodeMessage
    simp only [entries,read, tg,te,pp, head (j := M_PREV_TERM) (by decide),head (j := M_PRIMARY_COMMIT) (by decide),
      head (j := M_SUCCESS) (by decide),head (j := M_GRANTED) (by decide),head (j := M_LAST_LOG) (by decide),
      head (j := M_LC_TERM) (by decide),head (j := M_LC_INDEX) (by decide),num]
    have hpt : hs[M_PREV_TERM]! = pt := rfl
    have hci : hs[M_PRIMARY_COMMIT]! = ci := rfl
    have hsuccess : hs[M_SUCCESS]! = succ := rfl
    have hgrant : hs[M_GRANTED]! = vote := rfl
    have hlast : hs[M_LAST_LOG]! = last := rfl
    have hlt : hs[M_LC_TERM]! = lt := rfl
    have hli : hs[M_LC_INDEX]! = li := rfl
    simp only [hpt,hci,hsuccess,hgrant,hlast,hlt,hli,tagE.chosen yes,termE.chosen yes,prevE.chosen yes,ptE.chosen yes,
      ciE.chosen yes,voteE.chosen yes,succE.chosen yes,lastE.chosen yes,ltE.chosen yes,liE.chosen yes,int_i,Value.b,Int.toNat_natCast]
    rfl

/-- Evaluation never reads an input outside the declared sort environment. In
particular, assigning fresh IDs cannot invalidate previously emitted assertions. -/
theorem eval_inputs_agree {I B d t s} (w : TmWF I B d t s) {σ τ : Assignment}
    (agree : ∀ i r, I i = some r → σ i = τ i)
    : t.eval σ = t.eval τ := by
  have bv (i s) : (boundVar i s).eval σ = (boundVar i s).eval τ := by funext b; simp only [eval_boundVar]
  induction w with
  | ref h => funext b; exact agree _ _ h
  | int | bool | zero => rfl
  | bound => exact bv _ _
  | weaken _ _ _ ih => exact ih
  | @nary b d op r xs _ _ ih =>
      funext e; simp only [eval_make]
      rw [List.map_congr_left ih]
  | not _ ih | double _ ih =>
      funext e; simp only [eval_make,List.map_cons,List.map_nil,ih]
  | binary _ _ _ hx hy | select _ _ hx hy =>
      funext e; simp only [eval_make,List.map_cons,List.map_nil,hx,hy]
  | ite _ _ _ hx hy hz | store _ _ _ hx hy hz =>
      funext e; simp only [eval_make,List.map_cons,List.map_nil,hx,hy,hz]
  | lam _ ih => funext e; simp only [eval_make,List.map_cons,List.map_nil,bv,ih]
  | scan _ _ hi hs => funext e; simp only [eval_make,List.map_cons,List.map_nil,bv,hi,hs]
  | fold _ _ _ _ _ _ ha hb hc hv hf =>
      funext e; simp only [eval_make,List.map_cons,List.map_nil,bv,ha,hb,hc,hv,hf]

private theorem actual_fits {p : Program} {σ : Assignment} (ok : InputsOK p)
    (h : ProgramModels p σ) {i} (hi : i < p.inputs.size)
    : InputFits p.inputs[i] (σ i) := by
  have v := h.1 i hi
  rcases ok i hi with ⟨lo,up,op,_⟩|⟨lo,up,op,_⟩ <;> unfold InputFits <;> rw [op] at v ⊢ <;> exact v

private theorem models_from_fits {p : Program} {σ : Assignment}
    (fits : ∀ i (hi : i < p.inputs.size), InputFits p.inputs[i] (σ i))
    (cmds : ∀ t why, .require t why ∈ p.cmds.toList → t.eval σ closedEnv = .bool true)
    : ProgramModels p σ := by
  refine ⟨fun i hi => ?_,cmds⟩
  have f := fits i hi
  cases op : p.inputs[i].1 <;> simp [InputFits,op] at f ⊢ <;> assumption

def actualWorld {p : Program} {σ : Assignment} (ok : InputsOK p)
    (model : ProgramModels p σ) (seed : Bool)
    : InputWorld :=
  {
    I := inputSorts p,
    σ,
    seeded := seed,
    typed := by
      intro i r ref
      by_cases h : i < p.inputs.size
      · have eq : p.inputs[i].2 = r := by
          simpa [inputSorts,getElem?_pos p.inputs i h] using ref
        exact eq ▸ (actual_fits ok model h).1
      · simp [inputSorts,getElem?_neg p.inputs i h] at ref
  }

private theorem sort_frame (p : Program) (xs : SeedBlock) {i r}
    (h : inputSorts p i = some r)
    : inputSorts (pushDecls p (xs.map Prod.fst).toArray) i = some r := by
  by_cases lt : i < p.inputs.size
  · simpa [inputSorts,pushDecls,Array.getElem?_append,lt] using h
  · simp [inputSorts,getElem?_neg p.inputs i lt] at h

private theorem wf_block {p : Program} (hp : ProgramWF p) (xs : SeedBlock)
    : ProgramWF (pushDecls p (xs.map Prod.fst).toArray) := by
  intro cmd hc
  have old := hp cmd hc
  cases cmd with
  | instr => trivial
  | require t why => exact (show TmWF .. from old).monoInputs (fun _ _ => sort_frame p xs)

private def seedAssignment (p : Program) (xs : SeedBlock) (σ : Assignment) : Assignment :=
  fun i =>
    if i < p.inputs.size then σ i else (xs[i - p.inputs.size]?.map Prod.snd).getD (.int 0)

private theorem seed_old {p : Program} {xs : SeedBlock} {σ : Assignment} {i}
    (hi : i < p.inputs.size)
    : seedAssignment p xs σ i = σ i := by simp [seedAssignment,hi]

private theorem seed_fresh (p : Program) (xs : SeedBlock) (σ : Assignment) {i}
    (hi : i < xs.length)
    : seedAssignment p xs σ (p.inputs.size + i) = xs[i].2 := by
  simp [seedAssignment,hi,getElem?_pos,show ¬ p.inputs.size + i < p.inputs.size by omega]

private theorem seed_models {p : Program} (valid : ProgramWF p) (ok : InputsOK p)
    {σ : Assignment} (hp : ProgramModels p σ) (xs : SeedBlock)
    (fit : ∀ x ∈ xs, InputFits x.1 x.2)
    : ProgramModels (pushDecls p (xs.map Prod.fst).toArray) (seedAssignment p xs σ) := by
  apply models_from_fits
  · intro i hi
    by_cases lt : i < p.inputs.size
    · rw [seed_old lt]
      simpa [pushDecls,Array.getElem_append_left lt] using actual_fits ok hp lt
    · have j : i-p.inputs.size < xs.length := by simp [pushDecls] at hi; omega
      have v := fit xs[i-p.inputs.size] (List.getElem_mem ..)
      simp [pushDecls,Array.getElem_append_right (Nat.le_of_not_gt lt),seedAssignment,lt,getElem?_pos xs (i-p.inputs.size) j]
      exact v
  · intro t why h
    have old := hp.2 t why h
    have w : TmWF (inputSorts p) emptySlots 0 t .bool := valid (.require t why) (Array.mem_toList_iff.mp h)
    rw [eval_inputs_agree w (σ := seedAssignment p xs σ) (τ := σ) (by
      intro i s h
      by_cases hi : i < p.inputs.size
      · exact seed_old hi
      · simp [inputSorts,getElem?_neg p.inputs i hi] at h)]
    exact old

private theorem loaded_block {p : Program} {xs : SeedBlock} {σ : Assignment} {q : Program}
    (hq : q = pushDecls p (xs.map Prod.fst).toArray) (ok : InputsOK q)
    (m : ProgramModels q σ) (seed : Bool)
    (set : seed = true → ∀ i (hi : i < xs.length), σ (p.inputs.size + i) = xs[i].2)
    : xs.Loaded (actualWorld ok m seed) p.inputs.size := by
  subst q; intro i hi
  have h : p.inputs.size+i < (pushDecls p (xs.map Prod.fst).toArray).inputs.size := by simp [pushDecls,hi]
  have elem : (pushDecls p (xs.map Prod.fst).toArray).inputs[p.inputs.size+i] = xs[i].1 := by
    simp [pushDecls,Array.getElem_append_right]
  refine ⟨?_,elem ▸ actual_fits ok m h,fun b => set b i hi⟩
  change inputSorts _ _ = _
  simp [inputSorts, getElem?_pos (pushDecls p (xs.map Prod.fst).toArray).inputs (p.inputs.size+i) h, elem]

/-- Instantiate the allocation relation in actual models of the resulting program. -/
theorem AllocSpec.models {α} {m : BuildM α} {P} (spec : AllocSpec m P) (p : Program)
    (σ : Assignment) (ok : InputsOK (m p 0).2) (h : ProgramModels (m p 0).2 σ)
    : P (m p 0).1 (actualWorld ok h false) := by
  obtain ⟨xs,eq,_,post⟩ := spec p
  exact post _ (loaded_block eq ok h false (by simp))

/-- Load a witness without changing earlier inputs, earlier assertions, or falsification. -/
theorem AllocSpec.realize {α} {m : BuildM α} {P} (spec : AllocSpec m P) (p : Program)
    (wf : ProgramWF p) (ok : InputsOK p) (σ : Assignment) (model : ProgramModels p σ)
    (ok' : InputsOK (m p 0).2)
    : ∃ (τ : Assignment) (h : ProgramModels (m p 0).2 τ),
        (∀ i < p.inputs.size, τ i = σ i)
        ∧ (m p 0).2.falsified = p.falsified
        ∧ ProgramWF (m p 0).2
        ∧ P (m p 0).1 (actualWorld ok' h true) := by
  obtain ⟨xs,eq,fit,post⟩ := spec p
  let τ := seedAssignment p xs σ
  have h : ProgramModels (m p 0).2 τ := eq ▸ seed_models wf ok model xs fit
  refine ⟨τ,h,fun _ hi => seed_old hi,by rw [eq],eq ▸ wf_block wf xs,?_⟩
  apply post
  exact loaded_block eq ok' h true (fun _ _ hi => seed_fresh p xs σ hi)

/-! ## Allocating the initial node vector jointly -/

private theorem all_checked {α : Type} (xs : List α)
    (step : α → Unit → Except String (ForInStep Unit)) {P : α → Prop}
    (head : ∀ a z, step a () = .ok z → z = .yield () ∧ P a)
    (ok : forIn xs () step = .ok ())
    : ∀ a ∈ xs, P a := by
  have walk := walk_ok (R := fun _ a _ => P a) step (fun a s z hz => by
    cases s; have ⟨eq,h⟩ := head a z hz; exact ⟨(),eq,h⟩) ok
  exact walk_all walk

private theorem checked_prefixes {boot} {s : Model.State}
    (ok : InitInvariant.check boot s = .ok ()) {i j a b} (ha : (i,a) ∈ s.nodes)
    (hb : (j,b) ∈ s.nodes) (ij : i < j)
    : a.log.take (min a.commitIndex b.commitIndex)
      = b.log.take (min a.commitIndex b.commitIndex) := by
  unfold InitInvariant.check at ok
  obtain ⟨u,nodes,_⟩ := bind_ok.mp ok; cases u
  apply all_checked _ _ (P := fun p : Nat × Model.Node.NodeState =>
    ∀ q ∈ s.nodes, p.1 < q.1 → p.2.log.take (min p.2.commitIndex q.2.commitIndex) =
      q.2.log.take (min p.2.commitIndex q.2.commitIndex)) _ nodes _ ha _ hb ij
  rintro ⟨k,x⟩ z ok
  obtain ⟨u,_,rest⟩ := bind_ok.mp ok; cases u
  obtain ⟨u,pairs,endStep⟩ := bind_ok.mp rest; cases u; cases endStep
  refine ⟨rfl,all_checked _ _ ?_ pairs⟩
  rintro ⟨l,y⟩ z ok
  dsimp only at ok
  split at ok
  · obtain ⟨u,_,rest⟩ := bind_ok.mp ok; cases u
    obtain ⟨u,cmp,done⟩ := bind_ok.mp rest; cases u; cases done
    refine ⟨rfl,fun _ => ?_⟩
    unfold InitInvariant.ensure at cmp
    split at cmp <;> first | contradiction | exact eq_of_beq (by assumption)
  · cases ok
    exact ⟨rfl,fun h => False.elim (by contradiction)⟩

private theorem seedState {n Q L} {s : Model.State} (bound : StateWithin n Q L s)
    : ∃ state : Nat → Model.Node.NodeState,
        (∀ i < n, NodeWithin n L (state i))
        ∧ s.nodes = (List.range n).map (fun i => (i,state i)) := by
  have len : s.nodes.length = n := by simpa using congrArg List.length bound.1
  let state (i : Nat) := (s.nodes[i]?.map Prod.snd).getD (Model.initialNodeState ∅ i)
  have atI {i : Nat} (hi : i < n) :
      s.nodes[i]'(len ▸ hi) = (i,state i) := by
    have eq := congrArg (·[i]?) bound.1
    have lt := len ▸ hi
    simp [getElem?_pos,hi,lt] at eq
    apply Prod.ext
    · exact eq
    · simp [state,getElem?_pos,lt]
  refine ⟨state,fun i hi => ?_,?_⟩
  · exact bound.2.1 (i,state i) ((atI hi) ▸ List.getElem_mem ..)
  · apply List.ext_getElem (by simp [len])
    intro i hi _
    simpa using atI (len ▸ hi)

private theorem canon_of_checked {boot n} {state : Nat → Model.Node.NodeState}
    {s : Model.State} (order : s.nodes = (List.range n).map fun i => (i,state i))
    (ok : InitInvariant.check boot s = .ok ())
    : ∃ canon : Nat → Model.Node.Entry,
        sharedPrefix n state canon
        ∧ ∀ k, canon k = padEntry ∨ ∃ i < n, canon k ∈ (state i).log := by
  classical
  let live (i k : Nat) := i < n ∧ k < (state i).commitIndex ∧ k < (state i).log.length
  let canon (k : Nat) := if h : ∃ i, live i k then (state h.choose).log[k]'h.choose_spec.2.2 else padEntry
  have mem (i : Nat) (hi : i < n) : (i,state i) ∈ s.nodes := by rw [order]; exact List.mem_map.mpr ⟨i,List.mem_range.mpr hi,rfl⟩
  have cells {i j k : Nat} (hi : live i k) (hj : live j k) (lt : i < j) :
      (state i).log[k] = (state j).log[k] := by
    have p := checked_prefixes ok (mem i hi.1) (mem j hj.1) lt
    have below : k < min (state i).commitIndex (state j).commitIndex := by exact Nat.lt_min.mpr ⟨hi.2.1,hj.2.1⟩
    have eq := congrArg (·[k]?) p
    simpa only [List.getElem?_take,below,ite_true,getElem?_pos (state i).log k hi.2.2,
      getElem?_pos (state j).log k hj.2.2,Option.some.injEq] using eq
  refine ⟨canon,?_,?_⟩
  · intro i hi k ci len
    have hl : live i k := ⟨hi,ci,len⟩
    have ex : ∃ i, live i k := ⟨i,hl⟩
    dsimp only [canon]; rw [dite_eq_left ex]
    rcases Nat.lt_trichotomy i ex.choose with h|h|h
    · exact cells hl ex.choose_spec h
    · simp [h]
    · exact (cells ex.choose_spec hl h).symm
  · intro k; dsimp only [canon]; split
    · rename_i h; exact Or.inr ⟨_,h.choose_spec.1,List.getElem_mem ..⟩
    · exact Or.inl rfl

@[no_expose]
def allocInitialNodes (env : Env) : BuildM (Option SList × Array (SNode × Array Tm)) := do
  let (canon, _) ←
    if env.cfg.invariant && 1 < env.c.n then
      let (l, bases) ← Gen.declareLogWithBases env.c (.int 0)
      pure (some l,some bases)
    else
      pure (none,none)
  return (canon, ← (Array.range env.c.n).mapM fun _ => Gen.freshNode env canon)

def InitialNodesOK (env : Env) (s : Model.State)
    (result : Option SList × Array (SNode × Array Tm)) (w : InputWorld) :=
  let atCut (i : Nat) := result.2[i]!.1
  result.2.size = env.c.n
  ∧ (∀ i < env.c.n,
      NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L (atCut i)
      ∧ (atCut i).log.off = .int 0)
  ∧ (result.1.isSome = true
      → ∃ canon,
          sharedPrefix env.c.n (fun i => decodeNode w.σ closedEnv env.c.n (atCut i))
            canon)
  ∧ (w.seeded = true
      → ∃ state : Nat → Model.Node.NodeState,
          s.nodes = (List.range env.c.n).map (fun i => (i,state i))
          ∧ ∀ i < env.c.n,
              NodeStateEqOn env.c.n (decodeNode w.σ closedEnv env.c.n (atCut i))
                (state i))

private theorem all_initial_nodes (env : Env) (s : Model.State)
    (state : Nat → Model.Node.NodeState)
    (order : s.nodes = (List.range env.c.n).map fun i => (i,state i))
    (bound : ∀ i < env.c.n, NodeWithin env.c.n env.L (state i)) (hn : 0 < env.c.n)
    (o : Option SList)
    : AllocSpec ((Array.range env.c.n).mapM fun _ => Gen.freshNode env o)
        (fun result w =>
          (∀ i < env.c.n, CompatiblePrefix env.c.n o (state i) w)
          → InitialNodesOK env s (o,result) w) := by
  apply alloc_weaken
    (alloc_vec (Array.range env.c.n) (fun _ => allocNode env o)
      (P :=
        fun i (t,_) w =>
          CompatiblePrefix env.c.n o (state i) w
          → NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L t
            ∧ t.log.off = .int 0
            ∧ (w.seeded = true
                → NodeStateEqOn env.c.n (decodeNode w.σ closedEnv env.c.n t) (state i))
            ∧ ∀ c,
                o = some c
                → ∀ k : Int,
                    k < num w.σ closedEnv t.ci
                    → (t.log.arrs.map fun a => (a.eval w.σ closedEnv).atIdx k)
                      = (c.arrs.map fun a => (a.eval w.σ closedEnv).atIdx k))
      (fun i hi => freshNode_spec env o (state i) hn (bound i (by simpa using hi))))
  intro ts w ⟨len,good⟩ compatible
  simp only [Array.size_range,Array.getElem_range] at len good
  have each (i : Nat) (hi : i < env.c.n) := good i hi (len ▸ hi) (compatible i hi)
  dsimp only [InitialNodesOK]
  refine ⟨len,?_,?_,?_⟩
  · intro i hi; rw [getElem!_pos ts i (len ▸ hi)]; exact ⟨(each i hi).1,(each i hi).2.1⟩
  · intro present
    cases eq : o with
    | none => simp [eq] at present
    | some c =>
        refine ⟨fun k => decodeEntry env.c.n (absRow w.σ closedEnv c.arrs k),?_⟩
        intro i hi k hk mem
        simp only [getElem!_pos ts i (len ▸ hi)] at hk mem ⊢
        let st := ts[i]'(len ▸ hi)
        have ci := (each i hi).1.naturals.2
        change k < (num w.σ closedEnv st.1.ci).toNat at hk
        have below : (k : Int) < num w.σ closedEnv st.1.ci := by omega
        have row := (each i hi).2.2.2 c eq k below
        change (decodeLog w.σ closedEnv env.c.n st.1.log)[k] = _
        dsimp only [st]
        simp [decodeLog,rowAt_abs,(each i hi).2.1,num,Value.i]
        exact congrArg (decodeEntry env.c.n) row
  · intro yes; refine ⟨state,order,?_⟩
    intro i hi; rw [getElem!_pos ts i (len ▸ hi)]; exact (each i hi).2.2.1 yes

theorem initialNodes_spec {nQ : Nat} (env : Env) (s : Model.State) (hn : 0 < env.c.n)
    (bound : StateWithin env.c.n nQ env.L s)
    (inv : env.cfg.invariant = true → InitInvariant.check env.header.bootstrap s = .ok ())
    : AllocSpec (allocInitialNodes env) (InitialNodesOK env s) := by
  obtain ⟨state,legal,order⟩ := seedState bound
  unfold allocInitialNodes
  split
  · rename_i enabled
    have on := (Bool.and_eq_true_iff.mp enabled).1
    obtain ⟨canon,common,src⟩ := canon_of_checked order (inv on)
    let rows (k : Int) := canon k.toNat
    have canonWithin (k : Int) : Gen.EntryWithin env.c.n (rows k) := by
      cases src k.toNat with
      | inl pad =>
          simp [rows,pad,padEntry,Gen.EntryWithin,Model.Node.EntryContent.metadata]
      | inr witness =>
          obtain ⟨i,hi,mem⟩ := witness; exact (legal _ hi).2.2.2.2.2.2.2 _ mem
    apply alloc_bind (alloc_log _ rows (.int 0) canonWithin)
    rintro ⟨c,bases⟩
    simp only [pure_bind]
    apply alloc_bind (all_initial_nodes env s state order legal hn (some c)); intro ts
    apply alloc_pure
    rintro w all ⟨_,_,raw⟩
    apply all
    intro i hi l eq
    cases Option.some.inj eq
    have h := raw TmWF.int
    refine ⟨h.cols,?_⟩
    intro yes k hk ci
    have row := h.seeded yes k
    change absRow w.σ closedEnv c.arrs k = _
    simpa only [rows,Int.toNat_natCast,← common i hi k ci hk] using row
  · simp only [pure_bind]
    apply alloc_bind (all_initial_nodes env s state order legal hn none); intro ts
    apply alloc_pure
    intro w all
    exact all (by simp [CompatiblePrefix])

/-! Packet slots introduce both fresh inputs and prefix-presence assertions. -/

def CommandsWF (I : SortEnv) (p : Program) := ∀ c ∈ p.cmds, CmdWF I c

def CommandsHold (σ : Assignment) (p : Program) :=
  p.falsified = none
  ∧ ∀ t why, .require t why ∈ p.cmds.toList → t.eval σ closedEnv = .bool true

private theorem require_cmds (σ : Assignment) (p : Program) (t : Tm) (why : String)
    : CommandsHold σ (require t why p 0).2
      ↔ CommandsHold σ p ∧ t.eval σ closedEnv = .bool true := by
  unfold require
  split
  · rename_i yes; cases eq_of_beq yes; exact ⟨fun h => ⟨h,rfl⟩,And.left⟩
  split
  · rename_i no; cases eq_of_beq no; unfold falsify
    change CommandsHold σ (if p.falsified.isSome then p else _) ↔ _
    cases h : p.falsified <;> simp [CommandsHold,h,eval_bool]
  · change CommandsHold σ {p with cmds := p.cmds.push (.require t why)} ↔ _
    simp only [CommandsHold,Array.toList_push,List.mem_append,List.mem_singleton,or_imp,forall_and,Command.require.injEq]
    constructor
    · rintro ⟨nf,cs,q⟩; exact ⟨⟨nf,cs⟩,q _ _ ⟨rfl,rfl⟩⟩
    · rintro ⟨⟨nf,cs⟩,q⟩; exact ⟨nf,cs,fun _ _ ⟨rfl,rfl⟩ => q⟩

private theorem require_wfAt {I p t} (hf : CommandsWF I p)
    (ht : TmWF I emptySlots 0 t .bool) (why : String)
    : CommandsWF I (require t why p 0).2 := by
  unfold require; split; exact hf; split
  · unfold falsify; change CommandsWF I (if p.falsified.isSome then p else _); split; exact hf
    intro c hc; rcases Array.mem_push.mp hc with hm|rfl; exact hf _ hm; exact TmWF.bool
  · intro c hc; rcases Array.mem_push.mp hc with hm|rfl; exact hf _ hm; exact ht

private theorem require_inputs (p : Program) (t why)
    : (require t why p 0).2.inputs = p.inputs := by
  unfold require; split; rfl; split
  · unfold falsify; change (if p.falsified.isSome then p else _).inputs = _; split <;> rfl
  · rfl

/-- Unlike `AllocSpec`, a slot constructor can emit commands. The seeded path
must preserve all previous assertions, while a non-seeded path can only strengthen them. -/
def GuardedAlloc {α : Type} (m : BuildM α) (R : InputWorld → Prop)
    (P : α → InputWorld → Prop) :=
  ∀ p : Program,
    ∃ xs : SeedBlock,
      (m p 0).2.inputs = p.inputs ++ (xs.map Prod.fst).toArray
      ∧ (∀ v ∈ xs, InputFits v.1 v.2)
      ∧ ∀ w,
          xs.Loaded w p.inputs.size
          → R w
          → P (m p 0).1 w
            ∧ (CommandsWF w.I p → CommandsWF w.I (m p 0).2)
            ∧ (CommandsHold w.σ (m p 0).2 → CommandsHold w.σ p)
            ∧ (w.seeded = true → CommandsHold w.σ p → CommandsHold w.σ (m p 0).2)

private theorem guarded_of_alloc {α : Type} {m : BuildM α} {P R} (h : AllocSpec m P)
    : GuardedAlloc m R (fun a w => P a w ∧ R w) := by
  intro p
  obtain ⟨xs,eq,fit,post⟩ := h p
  exact ⟨xs,congrArg Program.inputs eq,fit,fun w load pre => ⟨⟨post w load,pre⟩,eq ▸ id,eq ▸ id,fun _ => eq ▸ id⟩⟩

private theorem guarded_map {α : Type} {m : BuildM α} {P Q : α → InputWorld → Prop} {R R'}
    (h : GuardedAlloc m R P) (pre : ∀ w, R' w → R w) (post : ∀ a w, R' w → P a w → Q a w)
    : GuardedAlloc m R' Q := by
  intro p; obtain ⟨xs,eq,fit,h⟩ := h p
  refine ⟨xs,eq,fit,?_⟩
  intro w load hR
  have v := h w load (pre w hR)
  exact ⟨post _ _ hR v.1,v.2⟩

private theorem guarded_bind {α β} {m : BuildM α} {f : α → BuildM β} {R P Q}
    (h : GuardedAlloc m R P) (rest : ∀ a, GuardedAlloc (f a) (P a) Q)
    : GuardedAlloc (m >>= f) R Q := by
  intro p
  obtain ⟨xs,xe,fx,postx⟩ := h p
  obtain ⟨ys,ye,fy,posty⟩ := rest (m p 0).1 (m p 0).2
  refine ⟨
    xs ++ ys,?_,
    by simpa only [List.mem_append,or_imp,forall_and] using And.intro fx fy,?_
  ⟩
  · change (f _ _ 0).2.inputs = _
    simp [ye,xe,Array.append_assoc]
  · intro w load pre
    have ⟨xl,yl⟩ := SeedBlock.loaded_append.mp load
    have v := postx w xl pre
    have u := posty w (by simpa [xe] using yl) v.1
    exact ⟨u.1,u.2.1 ∘ v.2.1,v.2.2.1 ∘ u.2.2.1,fun b => u.2.2.2 b ∘ v.2.2.2 b⟩

private theorem guarded_require (t : Tm) (why : String) {R : InputWorld → Prop}
    (wf : ∀ w, R w → TmWF w.I emptySlots 0 t .bool)
    (holds : ∀ w, R w → w.seeded = true → t.eval w.σ closedEnv = .bool true)
    : GuardedAlloc (require t why) R (fun _ => R) := by
  intro p
  refine ⟨[],by simp [require_inputs],by simp,?_⟩
  intro w _ pre
  have rel := require_cmds w.σ p t why
  exact ⟨pre,fun h => require_wfAt h (wf w pre) why,fun h => (rel.1 h).1,
    fun b h => rel.2 ⟨h,holds w pre b⟩⟩

private theorem guarded_pure {α} (a : α) {R P} (post : ∀ w, R w → P a w)
    : GuardedAlloc (pure a) R P := by
  intro p; exact ⟨[],by simp; rfl,by simp,fun w _ pre => ⟨post w pre,id,id,fun _ => id⟩⟩

private theorem guarded_one {α β} {m : BuildM α} {f : α → BuildM β} {R P Q}
    (h : AllocSpec m P) (rest : ∀ a, GuardedAlloc (f a) (fun w => P a w ∧ R w) Q)
    : GuardedAlloc (m >>= f) R Q :=
  guarded_bind (guarded_of_alloc h) rest

private def channelMsgs (env : Env) (ch : Channel) (count : Nat)
    : BuildM (Array InitialSlot × Array Slot) := do
  let mut initial := #[]
  let mut slots : Array Slot := #[]
  for _ in [:count] do
    let present ← declareBool
    if let some prev := slots.back? then
      require (← impliesT present prev.alive) "initial slot order"
    let (msg,bases) ← Gen.freshMsg env
    slots := slots.push ⟨msg,present,none⟩
    initial := initial.push ⟨ch,present,msg,bases⟩
  return (initial,slots)

private def slotAppend (env : Env) (ch : Channel) (prev : Array InitialSlot × Array Slot)
    : BuildM (Array InitialSlot × Array Slot) := do
  let present ← declareBool
  if let some prev := prev.2.back? then
    require (← impliesT present prev.alive) "initial slot order"
  let (msg,bases) ← Gen.freshMsg env
  return (prev.1.push ⟨ch,present,msg,bases⟩,prev.2.push ⟨msg,present,none⟩)

private def slotLoop (env : Env) (ch : Channel)
    : Nat → BuildM (Array InitialSlot × Array Slot)
  | 0 => pure (#[],#[])
  | i + 1 => slotLoop env ch i >>= slotAppend env ch

private theorem channelMsgs_eq (env : Env) (ch : Channel) (count : Nat)
    : channelMsgs env ch count = slotLoop env ch count := by
  have congr (xs : List Nat) (a : Array InitialSlot × Array Slot) :
      (forIn xs a fun _ acc => do return ForInStep.yield (← slotAppend env ch acc)) =
      xs.foldlM (fun acc _ => slotAppend env ch acc) a := by
    induction xs generalizing a with
    | nil => rfl
    | cons i xs ih => simp [List.foldlM_cons]
  unfold channelMsgs
  simp only [Std.Legacy.Range.forIn_eq_forIn_range',Std.Legacy.Range.size]
  simp only [Nat.sub_zero,Nat.add_sub_cancel,Nat.div_one, ← List.range_eq_range']
  have iteration : forIn (List.range count) (#[],#[]) (fun i acc => do return ForInStep.yield (← slotAppend env ch acc)) =
      (List.range count).foldlM (fun acc _ => slotAppend env ch acc) (#[],#[]) := congr _ _
  apply Eq.trans
    (b := (List.range count).foldlM (fun acc _ => slotAppend env ch acc) (#[],#[]))
  · rw [← iteration]
    have eta : (fun s : Array InitialSlot × Array Slot => (pure (s.1,s.2) : BuildM _)) = pure := rfl
    rw [eta, bind_pure]
    congr 1
    funext i acc
    unfold slotAppend
    simp
    congr 1; funext present
    cases acc.2.back? <;> simp
  clear iteration
  induction count with
  | zero => rfl
  | succ k ih => simp [List.range_succ, List.foldlM_append,slotLoop,ih]

def messageAt (xs : List Model.Node.Message) (i : Nat) :=
  xs[i]?.getD (.proposeRequestVoteRequest 0)

private theorem messageAt_within {n L xs} (h : ∀ m ∈ xs, Gen.MessageWithin n L m)
    (i : Nat)
    : Gen.MessageWithin n L (messageAt xs i) := by
  unfold messageAt; cases eq : xs[i]? with
  | none => trivial
  | some _ => exact h _ (List.mem_of_getElem? eq)

structure ChannelBlock (env : Env) (ch : Channel) (messages : List Model.Node.Message)
    (count : Nat) (initial : Array InitialSlot) (pool : Array Slot) (w : InputWorld)
    : Prop where
  initialSize : initial.size = count
  poolSize : pool.size = count
  slot
    : ∀ i (hi : i < count),
        let s := initial[i]'(initialSize ▸ hi)
        s.channel = ch
        ∧ pool[i]'(poolSize ▸ hi) = ⟨s.msg,s.present,none⟩
        ∧ TermEnc w.I emptySlots 0 w.σ closedEnv .bool s.present
        ∧ MsgEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L s.msg
        ∧ s.msg[M_ENT_OFF]! = s.msg[M_PREV]!
        ∧ (w.seeded = true
            → s.present.eval w.σ closedEnv = .bool (decide (i < messages.length))
              ∧ decodeMessage w.σ closedEnv env.c.n s.msg = messageAt messages i)

private def prefixCheck (p : Tm) (pool : Array Slot) : BuildM Unit := do
  if let some prev := pool.back? then
    require (← impliesT p prev.alive) "initial slot order"

private theorem prefix_spec {env ch msgs count init pool t}
    : GuardedAlloc (prefixCheck t pool)
        (fun w =>
          FreshTerm w .bool (some 0) (some 1) (.bool (decide (count < msgs.length))) t
          ∧ ChannelBlock env ch msgs count init pool w)
        (fun _ w =>
          FreshTerm w .bool (some 0) (some 1) (.bool (decide (count < msgs.length))) t
          ∧ ChannelBlock env ch msgs count init pool w) := by
  unfold prefixCheck
  cases eq : pool.back? with
  | none => apply guarded_pure; exact fun _ h => h
  | some prev =>
      let T w :=
        FreshTerm w .bool (some 0) (some 1) (.bool (decide (count < msgs.length))) t
        ∧ ChannelBlock env ch msgs count init pool w
      have last (w : InputWorld) (h : T w)
          : TermEnc w.I emptySlots 0 w.σ closedEnv .bool prev.alive
            ∧ (w.seeded = true
                → prev.alive.eval w.σ closedEnv
                  = .bool (decide (count - 1 < msgs.length))) := by
        have size := h.2.poolSize
        have zero : 0 < pool.size := by
          by_cases no : pool.size = 0
          · have empty := Array.eq_empty_of_size_eq_zero no
            simp [empty] at eq
          · omega
        have idx : count-1 < count := by omega
        have back : pool[count-1]'(size ▸ idx) = prev := by
          rw [Array.back?_eq_getElem?] at eq
          simpa [size,getElem?_pos pool (count-1) (size ▸ idx)] using eq
        have v := h.2.slot _ idx
        rw [← back,v.2.1]
        exact ⟨v.2.2.1,fun b => (v.2.2.2.2.2 b).1⟩
      change GuardedAlloc (liftM (impliesT t prev.alive) >>= fun q => require q _) T _
      apply guarded_one
        (alloc_gm _ (P := fun q _ => q = impliesT t prev.alive 0) (fun _ => rfl))
      intro q
      apply guarded_map
        (guarded_require q _ (R := fun w => q = impliesT t prev.alive 0 ∧ T w) ?_ ?_)
        (fun _ h => h) (fun _ _ h _ => h.2)
      · rintro w ⟨rfl,h⟩; exact wf_implies h.1.term.wf (last _ h).1.wf
      · rintro w ⟨rfl,h⟩ yes
        have a := h.1.chosen yes
        have b := (last _ h).2 yes
        have typed : ((impliesT t prev.alive 0).eval w.σ closedEnv).hasSort .bool :=
          (wf_implies h.1.term.wf (last _ h).1.wf).eval_hasSort _ _ w.typed (by intro i _ z; omega)
        rw [actual_bool typed, eval_implies, a, b]
        by_cases small : count < msgs.length
        · simp [small,show count-1 < msgs.length by omega, Value.b]
        · simp [small,Value.b,Value.neg]

private theorem slotAppend_spec (env : Env) (ch : Channel)
    (msgs : List Model.Node.Message) (count : Nat)
    (legal : ∀ m ∈ msgs, Gen.MessageWithin env.c.n env.L m)
    (prev : Array InitialSlot × Array Slot)
    : GuardedAlloc (slotAppend env ch prev) (ChannelBlock env ch msgs count prev.1 prev.2)
        (fun result => ChannelBlock env ch msgs (count + 1) result.1 result.2) := by
  let rest (p : Tm) : BuildM (Array InitialSlot × Array Slot) := do
    let (msg,bases) ← Gen.freshMsg env
    return (prev.1.push ⟨ch,p,msg,bases⟩,prev.2.push ⟨msg,p,none⟩)
  have eq : slotAppend env ch prev = (do let p ← declareBool; prefixCheck p prev.2; rest p) := by
    unfold slotAppend prefixCheck; congr 1; funext p
    cases prev.2.back? <;> simp [bind_assoc,rest]
  rw [eq]
  apply guarded_one (alloc_bool (decide (count < msgs.length))); intro t
  apply guarded_bind (prefix_spec (init := prev.1)); intro _
  apply guarded_one
    (freshMsg_spec env (messageAt msgs count)
      (messageAt_within legal _)); rintro ⟨msg,bases⟩
  apply guarded_pure; rintro w ⟨⟨enc,off,dec⟩,pt,old⟩
  refine ⟨by simp [old.initialSize],by simp [old.poolSize],?_⟩
  intro i hi
  by_cases lt : i < count
  · rw [Array.getElem_push_lt (old.initialSize ▸ lt),Array.getElem_push_lt (old.poolSize ▸ lt)]
    exact old.slot i lt
  · have eq : i = count := by omega
    subst i
    have atEnd {α : Type} (xs : Array α) (a : α) (sz : xs.size = count) : (xs.push a)[count]'(by simp [sz]) = a := by
      subst count; simp
    rw [atEnd _ _ old.initialSize,atEnd _ _ old.poolSize]
    exact ⟨rfl,rfl,pt.term,enc,off,fun b => ⟨pt.chosen b,dec b⟩⟩

@[no_expose]
def allocChannel (env : Env) (ch : Channel) (count : Nat) := channelMsgs env ch count

theorem initialChannel_spec (env : Env) (ch : Channel) (msgs : List Model.Node.Message)
    (count : Nat) (legal : ∀ m ∈ msgs, Gen.MessageWithin env.c.n env.L m)
    : GuardedAlloc (allocChannel env ch count) (fun _ => True)
        (fun result => ChannelBlock env ch msgs count result.1 result.2) := by
  rw [allocChannel,channelMsgs_eq]
  induction count with
  | zero => apply guarded_pure; exact fun _ _ => ⟨rfl,rfl,by intro i hi; contradiction⟩
  | succ k ih => exact guarded_bind ih (slotAppend_spec env ch msgs k legal)

/-- Input declarations are monotone during encoding; the final world can therefore
be used when checking commands at intermediate program points. -/
def ExtendsInputs (p q : Program) := p.inputs.toList.IsPrefix q.inputs.toList

private structure CheckedWorld (w : InputWorld) (p : Program) : Prop where
  sort : ∀ i (hi : i < p.inputs.size), w.I i = some p.inputs[i].2
  fits : ∀ i (hi : i < p.inputs.size), InputFits p.inputs[i] (w.σ i)

private theorem CheckedWorld.prefix {w p q} (h : CheckedWorld w q) (e : ExtendsInputs p q)
    : CheckedWorld w p := by
  obtain ⟨suffix,eq⟩ := e
  have size := congrArg List.length eq
  simp at size
  have prev (i : Nat) (hi : i < p.inputs.size) : q.inputs[i]'(by omega) = p.inputs[i] := by
    have same := congrArg (·[i]?) eq
    simp [List.getElem?_append_left,hi,getElem?_pos q.inputs i (by omega)] at same
    exact same.symm
  exact ⟨
    fun i hi => (prev i hi) ▸ h.sort i (by omega),
    fun i hi => (prev i hi) ▸ h.fits i (by omega)
  ⟩

private theorem loaded_checked {p q : Program} {xs : SeedBlock} {w}
    (eq : q.inputs = p.inputs ++ (xs.map Prod.fst).toArray) (h : CheckedWorld w q)
    (arbitrary : w.seeded = false)
    : SeedBlock.Loaded xs w p.inputs.size := by
  intro i hi
  have idx : p.inputs.size+i < q.inputs.size := by simp [eq,hi]
  have atI : q.inputs[p.inputs.size+i] = xs[i].1 := by simp [eq,Array.getElem_append_right]
  exact ⟨atI ▸ h.sort _ idx,atI ▸ h.fits _ idx,by simp [arbitrary]⟩

private def Typed {α : Type} (w : InputWorld) (m : BuildM α) (R : Prop) (P : α → Prop)
    : Prop :=
  ∀ p : Program,
    ExtendsInputs p (m p 0).2
    ∧ (CheckedWorld w (m p 0).2
        → R
        → CommandsWF w.I p
        → CommandsWF w.I (m p 0).2 ∧ P (m p 0).1)

private theorem typed_alloc {α : Type} {m : BuildM α} {R P} {w : InputWorld}
    (h : GuardedAlloc m R P) (arbitrary : w.seeded = false)
    : Typed w m (R w) (fun a => P a w) := by
  intro p
  obtain ⟨xs,eq,_,use⟩ := h p
  refine ⟨⟨xs.map Prod.fst,by simp [eq]⟩,?_⟩
  intro valid pre cmds
  have z := use w (loaded_checked eq valid arbitrary) pre
  exact ⟨z.2.1 cmds,z.1⟩

private theorem typed_pure {α : Type} {w a R P} (h : R → P (a : α))
    : Typed w (pure a) R P :=
  fun _ => ⟨List.prefix_refl _,fun _ pre wf => ⟨wf,h pre⟩⟩

private theorem typed_bind {α β} {m : BuildM α} {f : α → BuildM β} {w R P Q}
    (h : Typed w m R P) (next : ∀ a, Typed w (f a) (P a) Q)
    : Typed w (m >>= f) R Q := by
  intro p
  have hx := h p
  have hy := next (m p 0).1 (m p 0).2
  exact ⟨hx.1.trans hy.1,fun v pre cmds =>
    let mid := hx.2 (v.prefix hy.1) pre cmds
    hy.2 v mid.2 mid.1⟩

private theorem typed_map {α} {m : BuildM α} {w R S P Q}
    (h : Typed w m R P) (pre : S → R) (post : S → ∀ a, P a → Q a)
    : Typed w m S Q := by
  intro p; have x := h p
  exact ⟨x.1,fun v hs cmds =>
    let r := x.2 v (pre hs) cmds
    ⟨r.1,post hs _ r.2⟩⟩

private theorem typed_gm {α : Type} (w : InputWorld) (m : GM α)
    : Typed w (liftM m) True (fun x => x = m 0) :=
  fun _ => ⟨List.prefix_refl _,fun _ _ cmds => ⟨cmds,rfl⟩⟩

private theorem typed_require (w : InputWorld) (t : Tm) (why : String)
    : Typed w (require t why) (TmWF w.I emptySlots 0 t .bool) (fun _ => True) :=
  fun p =>
    ⟨
      by unfold ExtendsInputs; rw [require_inputs]; exact List.prefix_refl _,
      fun _ pre wf => ⟨require_wfAt wf pre why,trivial⟩
    ⟩

private theorem typed_halt (w : InputWorld) (why : String)
    : Typed w (falsify why) True (fun _ => True) := by
  intro p
  unfold falsify
  let bad := {p with cmds := p.cmds.push (.require (.bool false) why), falsified := some (p.instruction,why)}
  change ExtendsInputs p (if p.falsified.isSome then p else bad) ∧
    (CheckedWorld w (if p.falsified.isSome then p else bad) → True → CommandsWF w.I p →
      CommandsWF w.I (if p.falsified.isSome then p else bad) ∧ True)
  split <;> rename_i eq
  · exact ⟨List.prefix_refl _,fun _ _ wf => ⟨wf,trivial⟩⟩
  · refine ⟨List.prefix_refl _,fun _ _ wf => ⟨?_,trivial⟩⟩
    intro c hc; rcases Array.mem_push.mp hc with hm|rfl; exact wf _ hm; exact TmWF.bool

private theorem typed_seq {α β} {x : BuildM α} {f : α → BuildM β} {w P Q}
    (h : Typed w x True P) (next : ∀ a, P a → Typed w (f a) True Q)
    (frame : ∀ a, ∀ p, ExtendsInputs p (f a p 0).2)
    : Typed w (x >>= f) True Q := by
  intro p
  let mid := x p 0
  have ex := (h p).1
  have more := frame mid.1 mid.2
  refine ⟨ex.trans more,fun valid _ wf => ?_⟩
  have res := (h p).2 (valid.prefix more) trivial wf
  exact (next mid.1 res.2 mid.2).2 valid trivial res.1

/-! ## Lifting a model-step certificate to the encoder's actual state update -/

@[no_expose]
def executeNode (env : Env) (sys : Sys) (self : Nat) (step : SNode → EM SNode)
    (name : String)
    : BuildM Sys := do
  return (← Gen.runStep self step name env sys).2

def StateFields (w : InputWorld) (n : Nat) (sys : Sys) :=
  sys.nodes.size = n
  ∧ (∀ i < n, ∃ L, NodeEnc w.I emptySlots 0 w.σ closedEnv n L sys.nodes[i]!)
  ∧ ∀ c dst m,
      (c,dst,m) ∈ sys.queued
      → TmWF w.I emptySlots 0 c .bool ∧ ∃ L, MsgEnc w.I emptySlots 0 w.σ closedEnv n L m

private theorem runStep_eq (env : Env) (sys : Sys) (self : Nat) (step : SNode → EM SNode)
    (name : String) (p : Program)
    : let (next,eff) := step sys.nodes[self]! {} 0
      executeNode env sys self step name p 0
      = (
        {sys with nodes := sys.nodes.set! self next, queued := sys.queued ++ eff.sends},
        (require eff.ok s!"disabled model action '{name}'" p 0).2
      ) :=
  rfl

@[simp]
private theorem decodeSends_append (σ e : Assignment) (n : Nat)
    (a b : Array (Tm × Nat × SMsg))
    : decodeSends σ e n (a ++ b) = decodeSends σ e n a ++ decodeSends σ e n b := by
  simp [decodeSends]

/-- The wrapper asserts precisely the transition guard, replaces just the acting
node, and appends the enabled sends in order. Other pool and cut fields are untouched. -/
theorem runStep_spec (env : Env) (sys : Sys) (self : Nat) (step : SNode → EM SNode)
    (name : String) (p : Program) (w : InputWorld) (within : self < env.c.n)
    (fields : StateFields w env.c.n sys)
    (concrete : Model.Node.NodeEffect Model.Node.NodeState) {outBound}
    (model
      : StepSpec w.I emptySlots 0 w.σ closedEnv env.c.n outBound (step sys.nodes[self]!)
          concrete)
    : let (result,q) := executeNode env sys self step name p 0
      (CommandsWF w.I p → CommandsWF w.I q)
      ∧ StateFields w env.c.n result
      ∧ (Accepts q w.σ ↔ Accepts p w.σ ∧ (concrete {}).isSome = true)
      ∧ (∀ s out,
          concrete {} = some (s,out)
          → NodeStateEqOn env.c.n (decodeNode w.σ closedEnv env.c.n result.nodes[self]!) s
            ∧ decodeSends w.σ closedEnv env.c.n result.queued
              = decodeSends w.σ closedEnv env.c.n sys.queued
                ++ out.outgoing.map (fun env => (env.target,env.payload)))
      ∧ (∀ j < env.c.n, j ≠ self → result.nodes[j]! = sys.nodes[j]!)
      ∧ result.pool = sys.pool
      ∧ result.initial = sys.initial
      ∧ result.initialSlots = sys.initialSlots := by
  rw [runStep_eq]
  let r := step sys.nodes[self]! {} 0
  let ns := sys.nodes.set! self r.1
  have size := fields.1
  have si : self < sys.nodes.size := size ▸ within
  have keep (j : Nat) (hj : j < env.c.n) (diff : j ≠ self) : ns[j]! = sys.nodes[j]! := by
    simp [ns, Array.set!_eq_setIfInBounds, getElem!_pos, size, hj, Ne.symm diff]
  have changed : ns[self]! = r.1 := by
    simp [ns,Array.set!_eq_setIfInBounds,getElem!_pos,si]
  have wf := model.effectsWF.ok
  have typed := wf.eval_hasSort w.σ closedEnv w.typed (by intro i _ z; omega)
  have ok : r.2.ok.eval w.σ closedEnv = .bool (concrete {}).isSome :=
    (actual_bool typed).trans (congrArg Value.bool model.guardExact)
  dsimp only
  refine ⟨fun cmds => require_wfAt cmds wf _,⟨?_,?_,?_⟩,?_,?_,keep,rfl,rfl,rfl⟩
  · simp [Array.set!_eq_setIfInBounds,size]
  · intro j hj
    by_cases eq : j = self
    · subst j; change ∃ _, NodeEnc _ _ _ _ _ _ _ ns[self]!
      rw [changed]; exact ⟨_,model.stateEnc⟩
    · change ∃ _, NodeEnc _ _ _ _ _ _ _ ns[j]!
      rw [keep j hj eq]; exact fields.2.1 j hj
  · intro c dst m hm
    rcases Array.mem_append.mp hm with old|new
    · exact fields.2.2 _ _ _ old
    · exact ⟨(model.effectsWF.send c dst m new).1,_,model.messages c dst m new⟩
  · rw [require_accepts_iff]
    apply and_congr_right
    intro _
    change r.2.ok.eval w.σ closedEnv = .bool true ↔ _
    simp only [ok,Value.bool.injEq]
  · intro s out done
    have ⟨next,sends⟩ := model.success s out done
    change NodeStateEqOn _ (decodeNode _ _ _ ns[self]!) s ∧ _
    rw [changed,decodeSends_append,sends]; exact ⟨next,rfl⟩

/-! ## Snapshot observations -/

private def roleLabel : Model.Node.Role → String
  | .none => "None"
  | .follower => "Follower"
  | .preVoteCandidate => "PreVoteCandidate"
  | .candidate => "Candidate"
  | .primary => "Leader"

private def phaseLabel : Model.Node.MembershipState → Option String
  | .noRetirementObserved => none
  | .retirementOrdered => some "Ordered"
  | .retirementSigned => some "Signed"
  | .retirementCompleted => some "Completed"
  | .retiredCommitted => some "RetiredCommitted"

private def membershipLabel (phase : Model.Node.MembershipState) :=
  if phase == .noRetirementObserved then "Active" else "Retired"

private def observed {α : Type} (x : Option α) (expected : α → Prop) :=
  ∀ v, x = some v → expected v

private def SnapshotFits (self : Nat) (s : Model.Node.NodeState) (name : String)
    (snap : Replay.StateSnapshot) :=
  let r := s.retirement self
  snap.node_id = name
  ∧ observed snap.leadership_state (· = roleLabel s.role)
  ∧ observed snap.current_view (· = s.currentTerm)
  ∧ observed snap.last_idx (· = s.log.length)
  ∧ observed snap.commit_idx (· = s.commitIndex)
  ∧ observed snap.committable_indices (· = endpoints (cacheIndices s.log s.commitIndex))
  ∧ observed snap.membership_state (· = membershipLabel r.phase)
  ∧ observed snap.retirement_phase (fun v => some v = phaseLabel r.phase)
  ∧ observed snap.retirement_idx (fun v => some v = r.index)
  ∧ observed snap.retirement_committable_idx (fun v => some v = r.committableIndex)
  ∧ observed snap.retired_committed_idx (fun v => some v = s.retiredCommittedIndex)

private theorem replay_field {α : Type} [BEq α] [LawfulBEq α] [Repr α] (why : String)
    (x : Option α) (f : Unit → α)
    : Replay.check why x f = .ok () ↔ observed x (· = f ()) := by
  cases x with
  | none => exact iff_of_true rfl (by simp [observed])
  | some a =>
      unfold Replay.check
      by_cases h : a = f ()
      · simp [h,observed]; rfl
      · simp [h,observed]

private theorem check_seq (a b : Except String Unit)
    : (a >>= fun _ => b) = .ok () ↔ a = .ok () ∧ b = .ok () := by
  cases a <;> simp [Bind.bind, Except.bind]

private theorem observed_some {α : Type} (o : Option α) (v : Option α)
    : observed (o.map some) (· = v) ↔ observed o (fun x => some x = v) := by
  cases o <;> simp [observed]

private theorem replay_snapshot (header : Replay.Header) (r : Replay.ReplayState)
    (self : Nat) (s : Model.Node.NodeState) (name : String) (snap : Replay.StateSnapshot)
    (id : header.nodeId name = .ok self)
    (look : CCF.MultiNodeTransitionSystem.nodeState r.state self = some s)
    : Replay.observeState header name snap r = .ok ()
      ↔ SnapshotFits self s name snap := by
  have node : Replay.lookup header r name = .ok s := by simp [Replay.lookup,id, Bind.bind,Except.bind,look]; rfl
  unfold Replay.observeState
  rw [node]
  change (do let self ← header.nodeId name; _) = _ ↔ _
  rw [id]
  change (Replay.check "node_id" (some snap.node_id) _ >>= fun _ => _) = .ok () ↔ _
  simp only [check_seq,replay_field,observed_some]
  unfold SnapshotFits
  simp only [observed,Option.some.injEq,forall_eq']
  rfl

private def roleTable : List (String × Int) :=
  [
    ("None",ROLE_NONE),("Follower",ROLE_FOLLOWER),("PreVoteCandidate",ROLE_PREVOTE),(
      "Candidate",
      ROLE_CANDIDATE
    ),("Leader",ROLE_PRIMARY)
  ]

private def phaseTable : List (String × Int) :=
  [
    ("Ordered",PHASE_ORDERED),("Signed",PHASE_SIGNED),("Completed",PHASE_COMPLETED),(
      "RetiredCommitted",
      PHASE_RETIRED_COMMITTED
    )
  ]

private theorem role_lookup (s : String) (i : Int) (lo : 0 ≤ i) (hi : i ≤ ROLE_PRIMARY)
    : i = (roleTable.lookup s).getD (-1) ↔ s = roleLabel (decodeRole i) := by
  have cases5 : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 := by unfold ROLE_PRIMARY at hi; omega
  have known : s = "None" ∨ s = "Follower" ∨ s = "PreVoteCandidate" ∨ s = "Candidate" ∨ s = "Leader" ∨
      (s ≠ "None" ∧ s ≠ "Follower" ∧ s ≠ "PreVoteCandidate" ∧ s ≠ "Candidate" ∧ s ≠ "Leader") := by grind only
  rcases known with rfl|rfl|rfl|rfl|rfl|⟨a,b,c,d,e⟩ <;> rcases cases5 with rfl|rfl|rfl|rfl|rfl
  all_goals first | decide | simp_all [roleTable,List.lookup_cons,roleLabel,decodeRole,Bool.beq_eq_decide_eq]

private theorem phase_lookup (s : String) (phase : Model.Node.MembershipState)
    : phaseCode phase = (phaseTable.lookup s).getD (-1) ↔ some s = phaseLabel phase := by
  have known : s = "Ordered" ∨ s = "Signed" ∨ s = "Completed" ∨ s = "RetiredCommitted" ∨
      (s ≠ "Ordered" ∧ s ≠ "Signed" ∧ s ≠ "Completed" ∧ s ≠ "RetiredCommitted") := by grind only
  rcases known with rfl|rfl|rfl|rfl|⟨a,b,c,d⟩ <;> cases phase
  all_goals first | decide | simp_all [phaseTable,List.lookup_cons,phaseCode,phaseLabel,Bool.beq_eq_decide_eq,PHASE_ACTIVE,PHASE_ORDERED,
    PHASE_SIGNED,PHASE_COMPLETED,PHASE_RETIRED_COMMITTED]

private theorem check_opt_int (w : InputWorld) (o : SOpt Tm) (code : Option Nat) (v : Nat)
    (wf : OptWF w.I emptySlots 0 .int o)
    (ev : optionValue w.σ closedEnv o = code.map (fun k : Nat => Value.int k))
    : (andL [o.isSome,eqK o.val v 0] 0).eval w.σ closedEnv = .bool true
      ↔ some v = code := by
  have key := wf_eqK wf.val (v : Int)
  have guard : TmWF w.I emptySlots 0 (andL [o.isSome,eqK o.val v 0] 0) .bool :=
    wf_andL (by simp only [List.forall_mem_cons,List.not_mem_nil,false_implies,implies_true,and_true]; exact ⟨wf.flag,key⟩)
  rw [actual_bool (guard.eval_hasSort _ _ w.typed (by intro i _ z; omega)),Value.bool.injEq,eval_and]
  unfold optionValue at ev
  cases b : (o.isSome.eval w.σ closedEnv).b <;> cases code <;>
    simp only [b,Bool.false_eq_true,ite_true,ite_false,List.all_cons,List.all_nil,Bool.and_true,Bool.false_and,
      Bool.true_and,Option.map_none,Option.map_some,Option.some.injEq,reduceCtorEq] at ev ⊢
  rw [eval_eqK,ev]
  simp only [Value.eqScalar,Value.b,beq_iff_eq,Int.ofNat_inj]
  exact eq_comm

private def emitRoots (name : String) (ts : List (String × Tm)) : BuildM Unit :=
  seqList ts (fun (field,t) => require t s!"state {name}.{field}")

private theorem emit_append (name : String) (xs ys : List (String × Tm))
    : emitRoots name (xs ++ ys) = (emitRoots name xs >>= fun _ => emitRoots name ys) := by
  induction xs with
  | nil => simp [emitRoots,seqList]
  | cons a xs ih =>
      have cons (zs : List (String × Tm))
          : emitRoots name (a :: zs)
            = (require a.2 s!"state {name}.{a.1}" >>= fun _ => emitRoots name zs) := by
        rcases a with ⟨f,t⟩; simp [emitRoots,seqList]
      rw [List.cons_append,cons,cons,ih,bind_assoc]

private def ifObserved {α : Type} (field : String) (x : Option α) (f : α → Tm) :=
  (x.map fun v => (field,f v)).toList

private theorem emit_option {α} (name field : String) (x : Option α) (f : α → Tm)
    : emitRoots name (ifObserved field x f)
      = match x with
        | some a => require (f a) s!"state {name}.{field}"
        | none => pure () := by
  cases x <;> simp [emitRoots,seqList,ifObserved]

private def obsI (field : String) (o : Option Nat) (t : Tm) :=
  ifObserved field o fun v => eqK t v 0

private def obsOpt (field : String) (o : Option Nat) (opt : SOpt Tm) :=
  ifObserved field o fun v => andL [opt.isSome,eqK opt.val v 0] 0

private def scalarObservations (xs : List (String × Option Nat × Tm)) :=
  xs.flatMap fun x => obsI x.1 x.2.1 x.2.2

private def optObservations (xs : List (String × Option Nat × SOpt Tm)) :=
  xs.flatMap fun x => obsOpt x.1 x.2.1 x.2.2

private theorem emit_scalars (name : String) (xs : List (String × Option Nat × Tm))
    : emitRoots name (scalarObservations xs)
      = forIn xs ()
          (fun (field,o,t) _ => do
            if let some v := o then require (← eqK t v) s!"state {name}.{field}"
            return .yield ()) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
      rcases x with ⟨f,o,t⟩
      rw [scalarObservations, List.flatMap_cons, emit_append, List.forIn_cons]
      cases o <;> simp [obsI,emit_option,scalarObservations] at ih ⊢
      all_goals first | exact ih | rw [← ih]; cases t <;> rfl

private theorem emit_options (name : String) (xs : List (String × Option Nat × SOpt Tm))
    (p : Program)
    : emitRoots name (optObservations xs) p 0
      = (forIn xs ()
            (fun (field,o,opt) _ => do
              if let some v := o then
                require (← andL [opt.isSome, ← eqK opt.val v]) s!"state {name}.{field}"
              return .yield ())
          : BuildM Unit)
          p 0 := by
  induction xs generalizing p with
  | nil => rfl
  | cons x xs ih =>
      rcases x with ⟨f,o,opt⟩
      rw [optObservations, List.flatMap_cons, emit_append, List.forIn_cons]
      cases o <;> simp [obsOpt,emit_option,optObservations] at ih ⊢
      · exact ih p
      · apply ih

private def memberTerm (phase : Tm) (name : String) : Tm :=
  let active := eqK phase PHASE_ACTIVE 0
  match name with
  | "Active" => active
  | "Retired" => notT active 0
  | _ => .bool false

private def retirementRoots (r : SRetirement) (s : Replay.StateSnapshot) :=
  ifObserved "membership_state" s.membership_state (memberTerm r.phase)
  ++ ifObserved "retirement_phase" s.retirement_phase
      (fun name => eqK r.phase ((phaseTable.lookup name).getD (-1)) 0)
  ++ optObservations
      [
        ("retirement_idx",s.retirement_idx,r.index),
        ("retirement_committable_idx",s.retirement_committable_idx,r.committableIndex)
      ]

private def noRetire (s : Replay.StateSnapshot) :=
  s.membership_state.isNone
  && s.retirement_phase.isNone
  && s.retirement_idx.isNone
  && s.retirement_committable_idx.isNone

private def snapshotRoots (c : Ctx) (self : Nat) (name : String) (st : SNode)
    (s : Replay.StateSnapshot) :=
  [("node_id", Tm.bool (s.node_id == name))]
  ++ ifObserved "leadership_state" s.leadership_state
      (fun role => eqK st.role ((roleTable.lookup role).getD (-1)) 0)
  ++ scalarObservations
      [
        ("current_view",s.current_view,st.ct),("last_idx",s.last_idx,st.log.len),
        ("commit_idx",s.commit_idx,st.ci),(
          "retired_committed_idx",
          s.retired_committed_idx,
          st.rci
        )
      ]
  ++ ifObserved "committable_indices" s.committable_indices
      (fun ids => committable st ids 0)
  ++ (if noRetire s then [] else retirementRoots (st.retirement c self 0) s)

private theorem reader_lift_bind {α β} (m : GM α) (f : α → BuildM β) (p : Program)
    : (liftM m >>= f) p 0 = f (m 0) p 0 :=
  rfl

private theorem obsProgram_eq (c : Ctx) (self : Nat) (name : String) (st : SNode)
    (s : Replay.StateSnapshot) (p : Program)
    : Gen.observeNodeState c self name st s p 0
      = emitRoots name (snapshotRoots c self name st s) p 0 := by
  unfold Gen.observeNodeState snapshotRoots
  rw [emit_append,emit_append,emit_append,emit_append]
  rw [emit_scalars,emit_option,emit_option]
  have seq (a b : BuildM Unit) (p : Program) : (a >>= fun _ => b) p 0 = b (a p 0).2 0 := rfl
  dsimp only [seq]
  cases he : s.leadership_state <;> cases hc : s.committable_indices <;>
    simp only [seq,reader_lift_bind]
  all_goals
    by_cases h : noRetire s
    · simp [noRetire] at h
      obtain ⟨⟨⟨e₁,e₂⟩,e₃⟩,e₄⟩ := h
      simp [noRetire,e₁,e₂,e₃,e₄,emitRoots,seqList]; rfl
    · have h' := h
      unfold noRetire at h'
      simp only [h,h',Bool.false_eq_true,ite_false,retirementRoots,emit_append,emit_option,seq,reader_lift_bind]
      cases hm : s.membership_state with
      | none => cases hr : s.retirement_phase <;> simp only [emit_options,Bind.bind,StateT.bind,ReaderT.bind] <;> rfl
      | some membership =>
        by_cases active : membership = "Active"
        · subst membership; cases hr : s.retirement_phase <;> simp only [emit_options,Bind.bind,StateT.bind,ReaderT.bind] <;> rfl
        by_cases retired : membership = "Retired"
        · subst membership; cases hr : s.retirement_phase <;> simp only [emit_options,Bind.bind,StateT.bind,ReaderT.bind] <;> rfl
        · cases hr : s.retirement_phase <;> simp [memberTerm,emit_options,Bind.bind,StateT.bind,ReaderT.bind] <;> rfl

private def RootSpec (w : InputWorld) (t : Tm) (P : Prop) :=
  TmWF w.I emptySlots 0 t .bool ∧ (t.eval w.σ closedEnv = .bool true ↔ P)

private def RootsSpec (w : InputWorld) (xs : List (String × Tm)) (P : Prop) :=
  (∀ a ∈ xs, TmWF w.I emptySlots 0 a.2 .bool)
  ∧ ((∀ a ∈ xs, a.2.eval w.σ closedEnv = .bool true) ↔ P)

private theorem root_single {w name t P} (h : RootSpec w t P)
    : RootsSpec w [(name,t)] P := by simpa [RootsSpec,RootSpec] using h

private theorem root_option {α} {w name x} {f : α → Tm} {P : α → Prop}
    (h : ∀ a, RootSpec w (f a) (P a))
    : RootsSpec w (ifObserved name x f) (observed x P) := by
  cases x with
  | none => simp [RootsSpec,ifObserved,observed]
  | some a => simpa [RootsSpec,RootSpec,ifObserved,observed] using h a

private theorem roots_append {w xs ys P Q} (h : RootsSpec w xs P) (k : RootsSpec w ys Q)
    : RootsSpec w (xs ++ ys) (P ∧ Q) := by
  simp only [RootsSpec,List.forall_mem_append] at h k ⊢
  exact ⟨⟨h.1,k.1⟩,and_congr h.2 k.2⟩

private theorem eq_root {w : InputWorld} {t : Tm} (wf : TmWF w.I emptySlots 0 t .int)
    {i : Int} (ev : t.eval w.σ closedEnv = .int i) (j : Int)
    : RootSpec w (eqK t j 0) (i = j) := by
  refine ⟨wf_eqK wf j,?_⟩
  rw [eval_eqK,ev]; simp [Value.eqScalar]

private theorem RootSpec.congr {w t P Q} (h : RootSpec w t P) (eq : P ↔ Q)
    : RootSpec w t Q :=
  ⟨h.1,h.2.trans eq⟩

private theorem root_opt (w : InputWorld) (opt : SOpt Tm) (code : Option Nat) (v : Nat)
    (wf : OptWF w.I emptySlots 0 .int opt)
    (ev : optionValue w.σ closedEnv opt = code.map (fun k : Nat => Value.int k))
    : RootSpec w (andL [opt.isSome,eqK opt.val v 0] 0) (some v = code) :=
  ⟨
    wf_andL
      (by
        simp only [List.forall_mem_cons,List.not_mem_nil,false_implies,implies_true,and_true]; exact ⟨wf.flag,wf_eqK wf.val _⟩),
    check_opt_int w opt code v wf ev
  ⟩

private theorem member_spec {w : InputWorld} {t phase} (wf : TmWF w.I emptySlots 0 t .int)
    (ht : t.eval w.σ closedEnv = .int (phaseCode phase)) (label : String)
    : RootSpec w (memberTerm t label) (label = membershipLabel phase) := by
  have active := wf_eqK wf PHASE_ACTIVE
  by_cases a : label = "Active"
  · subst label
    change RootSpec _ (eqK ..) _
    apply (eq_root wf ht _).congr
    cases phase <;> decide
  by_cases r : label = "Retired"
  · subst label
    change RootSpec _ (notT _ 0) _
    refine ⟨wf_not active,?_⟩
    rw [eval_not,eval_eqK,ht,Value.bool.injEq]; cases phase <;> decide
  · have eq : memberTerm t label = .bool false := by unfold memberTerm; split <;> grind
    rw [eq]; exact ⟨.bool,iff_of_false (by rw [eval_bool]; intro bad; cases bad) (by unfold membershipLabel; split <;> assumption)⟩

private theorem root_numeric {w : InputWorld} {t : Tm} (wf : TmWF w.I emptySlots 0 t .int)
    {v : Nat} (h : t.eval w.σ closedEnv = .int v) (x : Nat)
    : RootSpec w (eqK t x 0) (x = v) :=
  (eq_root wf h _).congr (by omega)

private theorem snapshot_roots (spec : NodeModelSpecs) (w : InputWorld) {n L st self}
    (h : NodeEnc w.I emptySlots 0 w.σ closedEnv n L st) (hs : self < n) (name : String)
    (s : Replay.StateSnapshot)
    : RootsSpec w (snapshotRoots ⟨n⟩ self name st s)
        (SnapshotFits self (decodeNode w.σ closedEnv n st) name s) := by
  let state := decodeNode w.σ closedEnv n st
  let r : SRetirement := st.retirement ⟨n⟩ self 0
  let info := state.retirement self
  have rr := spec.retirement h hs
  have ints (t : Tm) (ht : t ∈ [st.role,st.ct,st.ci,st.vf,st.rci]) := h.integers t ht
  have ival (t : Tm) (ht : t ∈ [st.role,st.ct,st.ci,st.vf,st.rci]) :
      t.eval w.σ closedEnv = .int (num w.σ closedEnv t) := by
    have v := (ints t ht).sorted
    cases eq : t.eval w.σ closedEnv <;> rw [eq] at v <;> first | contradiction | simp [num,eq]
  have role (label : String) : RootSpec w (eqK st.role ((roleTable.lookup label).getD (-1)) 0) (label = roleLabel state.role) :=
    (eq_root (ints _ (by simp)).wf (ival _ (by simp)) _).congr (role_lookup _ _ h.role.1 h.role.2)
  have clock : st.ct.eval w.σ closedEnv = .int state.currentTerm := actual_nat (ints _ (by simp)).sorted h.naturals.1
  have commit : st.ci.eval w.σ closedEnv = .int state.commitIndex := actual_nat (ints _ (by simp)).sorted h.naturals.2
  have len : st.log.len.eval w.σ closedEnv = .int state.log.length := by simpa [state,decodeNode,decodeLog] using actual_nat h.log.length.1 h.log.length.2
  have retired (v : Nat) : RootSpec w (eqK st.rci v 0) (some v = state.retiredCommittedIndex) := by
    apply (eq_root (ints _ (by simp)).wf (ival _ (by simp)) _).congr
    change _ ↔ some v = decodeOpt _
    unfold decodeOpt; split <;> simp <;> omega
  have cache (ids : List Nat) : RootSpec w (committable st ids 0) (ids = endpoints (cacheIndices state.log state.commitIndex)) := by
    have row := committableIs_spec h ids
    refine ⟨row.1,?_⟩
    rw [actual_bool (row.1.eval_hasSort _ _ w.typed (by intro i _ z; omega)),Value.bool.injEq]
    exact row.2.trans eq_comm
  have localPart := roots_append (root_single (name := "node_id") (w := w) (t := .bool (s.node_id == name))
    (P := s.node_id = name) ⟨.bool,by simp⟩) (root_option (name := "leadership_state") (x := s.leadership_state) role)
  have leaves := roots_append (root_option (name := "current_view") (x := s.current_view) (root_numeric (ints _ (by simp)).wf clock))
    (roots_append (root_option (name := "last_idx") (x := s.last_idx) (root_numeric h.log.wf.len len))
    (roots_append (root_option (name := "commit_idx") (x := s.commit_idx) (root_numeric (ints _ (by simp)).wf commit))
      (root_option (name := "retired_committed_idx") (x := s.retired_committed_idx) retired)))
  have prologue := roots_append (roots_append localPart leaves) (root_option (name := "committable_indices") (x := s.committable_indices) cache)
  have ret := roots_append (roots_append (root_option (name := "membership_state") (x := s.membership_state)
    (member_spec (w := w) rr.wfPhase rr.phase)) (root_option (name := "retirement_phase") (x := s.retirement_phase)
    (fun label => (eq_root rr.wfPhase rr.phase ((phaseTable.lookup label).getD (-1))).congr (phase_lookup label info.phase))))
    (roots_append (root_option (name := "retirement_idx") (x := s.retirement_idx) (root_opt w r.index info.index · rr.wfIdx rr.index))
      (root_option (name := "retirement_committable_idx") (x := s.retirement_committable_idx)
        (root_opt w r.committableIndex info.committableIndex · rr.wfCommit rr.committable)))
  have same : (if noRetire s then [] else retirementRoots r s) = retirementRoots r s := by
    split
    · rename_i h; simp [noRetire] at h; obtain ⟨⟨⟨a,b⟩,c⟩,d⟩ := h
      simp [retirementRoots,ifObserved,optObservations,obsOpt,a,b,c,d]
    · rfl
  unfold snapshotRoots; rw [same]
  have both := roots_append prologue ret
  change RootsSpec w _ _
  simp only [RootsSpec,SnapshotFits,state,info,r,scalarObservations,optObservations,retirementRoots,
    obsI,obsOpt,List.flatMap_cons,List.flatMap_nil,List.append_nil] at both ⊢
  exact ⟨both.1,both.2.trans (by grind only)⟩

@[no_expose] def snapshot := Gen.observeNodeState

theorem observeNodeState_spec (spec : NodeModelSpecs) (w : InputWorld) {n L st self}
    (h : NodeEnc w.I emptySlots 0 w.σ closedEnv n L st) (hs : self < n)
    (header : Replay.Header) (r : Replay.ReplayState) (name : String)
    (s : Replay.StateSnapshot) (id : header.nodeId name = .ok self)
    (look
      : CCF.MultiNodeTransitionSystem.nodeState r.state self
        = some (decodeNode w.σ closedEnv n st))
    (p : Program)
    : let q := (snapshot ⟨n⟩ self name st s p 0).2
      (CommandsWF w.I p → CommandsWF w.I q)
      ∧ q.inputs = p.inputs
      ∧ (Accepts q w.σ
          ↔ Accepts p w.σ ∧ Replay.observeState header name s r = .ok ()) := by
  rw [snapshot,obsProgram_eq]
  dsimp only
  let xs := snapshotRoots ⟨n⟩ self name st s
  have guards : RootsSpec w xs _ := snapshot_roots spec w h hs name s
  have preserved (ys : List (String × Tm)) (good : ∀ a ∈ ys, TmWF w.I emptySlots 0 a.2 .bool) (p : Program) :
      (CommandsWF w.I p → CommandsWF w.I (emitRoots name ys p 0).2) ∧ (emitRoots name ys p 0).2.inputs = p.inputs := by
    induction ys generalizing p with
    | nil => exact ⟨fun wf => wf,rfl⟩
    | cons a ys ih =>
        have eq
            : emitRoots name (a :: ys)
              = (require a.2 s!"state {name}.{a.1}" >>= fun _ => emitRoots name ys) := by
          rcases a with ⟨f,t⟩; simp [emitRoots,seqList]
        rw [eq]
        have next :=
          ih (fun a ha => good a (by simp [ha]))
            (require a.2 s!"state {name}.{a.1}" p 0).2
        exact ⟨
          fun wf => next.1 (require_wfAt wf (good a (by simp)) _),
          next.2.trans (require_inputs ..)
        ⟩
  have pre := preserved xs guards.1 p
  refine ⟨pre.1,pre.2,?_⟩
  rw [replay_snapshot header r self _ name s id look]
  have eval := asserts_list (σ := w.σ) (f := fun a : String × Tm => require a.2 s!"state {name}.{a.1}") xs
    (P := fun a => a.2.eval w.σ closedEnv = .bool true) (fun a _ => asserts_require _ _ _) p
  exact eval.trans (and_congr_right (fun _ => guards.2))

/-! ## Selection of sends, deliveries, and backup sources -/

@[no_expose] def choice := Gen.choose
@[no_expose] def chooseValue {α : Type} [Merge α] [Inhabited α] := @Gen.mux α _ _

theorem choice_spec (n wanted : Nat) (hw : wanted < n)
    : AllocSpec (choice n)
        (fun sel w =>
          TmWF w.I emptySlots 0 sel .int
          ∧ ∃ j < n,
              sel.eval w.σ closedEnv = .int j ∧ (w.seeded = true → j = wanted)) := by
  unfold choice Gen.choose
  split
  · have eq : wanted = 0 := by omega
    exact alloc_pure _ (fun _ => ⟨.int,0,by omega,rfl,fun _ => eq.symm⟩)
  · apply alloc_weaken (alloc_index wanted (n-1) (Nat.le_sub_one_of_lt hw))
    intro sel w f
    have b := int_bounds f
    have v := actual_nat f.term.sorted b.1
    refine ⟨f.term.wf,_,?_,v,fun yes => ?_⟩
    · have lt := Nat.sub_lt (Nat.zero_lt_of_lt hw) (by decide : 0 < 1)
      exact Int.ofNat_lt.mp ((Int.toNat_of_nonneg b.1).symm ▸ Int.lt_of_le_of_lt b.2 (Int.ofNat_lt.mpr lt))
    · exact Int.ofNat_inj.mp (Value.int.inj (v.symm.trans (f.chosen yes)))

private theorem mux_fold {α} [Merge α] [Inhabited α] (xs : Array α) (sel : Tm) (d : Nat)
    : chooseValue xs sel d
      = (List.range' 1 (xs.size - 1)).foldl
          (fun acc (i : Nat) => Merge.merge (eqK sel i d) xs[i]! acc d) xs[0]! := by
  let g (i : Nat) (acc : α) : GM (ForInStep α) := do
    let b ← eqK sel i
    let a ← Merge.merge b xs[i]! acc
    pure (.yield a)
  have loop (is : List Nat) (acc : α)
      : forIn is acc g d
        = is.foldl (fun acc (i : Nat) => Merge.merge (eqK sel i d) xs[i]! acc d) acc := by
    induction is generalizing acc with
    | nil => rfl
    | cons i rest ih => rw [List.forIn_cons]; exact ih _
  unfold chooseValue Gen.mux
  rw [Std.Legacy.Range.forIn_eq_forIn_range']
  simpa only [reader_bind,pure_apply,Std.Legacy.Range.size,Nat.add_sub_cancel,Nat.div_one]
    using loop (List.range' 1 (xs.size - 1)) xs[0]!

theorem mux_spec {α β : Type} [Merge α] [Inhabited α] (xs : Array α) (sel : Tm) (d : Nat)
    {j : Nat} (hj : j < xs.size) (P : α → Prop) (read : α → β)
    (items : ∀ a ∈ xs, P a)
    (merge
      : ∀ i (hi : i < xs.size) a,
          P a
          → let next := Merge.merge (eqK sel i d) xs[i] a d
            P next ∧ read next = if i = j then read xs[i] else read a)
    : P (chooseValue xs sel d) ∧ read (chooseValue xs sel d) = read xs[j] := by
  rw [mux_fold]
  let f (a : α) (i : Nat) := Merge.merge (eqK sel i d) xs[i]! a d
  have loop (is : List Nat) (legal : ∀ i ∈ is, i < xs.size) (a : α) (ha : P a) :
      P (is.foldl f a) ∧ read (is.foldl f a) = if j ∈ is then read xs[j] else read a := by
    induction is generalizing a with
    | nil => simpa using ha
    | cons i rest ih =>
        have hi := legal i (by simp)
        have h := merge i hi a ha
        have mid : P (f a i) ∧ read (f a i) = if i = j then read xs[i] else read a := by
          simpa [f,getElem!_pos,hi] using h
        obtain ⟨holds,eq⟩ := ih (fun i him => legal i (by simp [him])) _ mid.1
        refine ⟨holds,?_⟩
        rw [List.foldl_cons,eq, mid.2]
        by_cases ji : j = i <;> by_cases there : j ∈ rest <;> simp_all [eq_comm (a := i) (b := j)]
  have zero : 0 < xs.size := by omega
  have val := loop (List.range' 1 (xs.size-1)) (by intro i hi; simp at hi; omega) xs[0]! (by
    rw [getElem!_pos xs 0 zero]; exact items _ (Array.getElem_mem ..))
  refine ⟨val.1,?_⟩
  apply val.2.trans
  by_cases z : j = 0
  · subst j; simp [getElem!_pos,zero]
  · have mem : j ∈ List.range' 1 (xs.size-1) := by simp; omega
    simp [mem]

private theorem scalar_eq_iff {x y : Value} {s : Srt} (sort : s = .int ∨ s = .bool)
    (hx : x.hasSort s) (hy : y.hasSort s)
    : x.eqScalar y = true ↔ x = y := by
  rcases sort with rfl|rfl <;> cases x <;> cases y <;> first | contradiction | simp [Value.eqScalar]

private theorem eqRows {w : InputWorld} {B d e n} (typed : HasSorts e B d)
    {x y : Array Tm} (hx : FieldsWF w.I B d (Ctx.entrySrts ⟨n⟩) x)
    (hy : FieldsWF w.I B d (Ctx.entrySrts ⟨n⟩) y)
    : TmWF w.I B d (SSet.eqS x y d) .bool
      ∧ (((SSet.eqS x y d).eval w.σ e).b = true
          ↔ evalFields w.σ e x = evalFields w.σ e y) := by
  let ss := Ctx.entrySrts ⟨n⟩
  have size := hx.width.trans hy.width.symm
  have sorts (i : Nat) (hi : i < ss.size) : entrySort n i = .int ∨ entrySort n i = .bool := by
    rw [entrySort_at hi]; split <;> simp
  have hidx (i : Nat) (hi : i < x.size) : TmWF w.I B d (eqT x[i] (y[i]'(size ▸ hi)) d) .bool ∧
      (((eqT x[i] (y[i]'(size ▸ hi)) d).eval w.σ e).b = true ↔ x[i].eval w.σ e = y[i].eval w.σ e) := by
    have hs := hx.width ▸ hi
    have a := hx.field i hs
    have b := hy.field i hs
    rw [getElem!_pos x i hi] at a
    rw [getElem!_pos y i (size ▸ hi)] at b
    refine ⟨wf_eq (sorts _ hs) a b,?_⟩
    rw [eval_eq]
    exact scalar_eq_iff (sorts _ hs) (a.eval_hasSort _ _ w.typed typed) (b.eval_hasSort _ _ w.typed typed)
  let terms : Array Tm := (x.zip y).map (fun (a,b) => eqT a b d)
  have len : terms.size = x.size := by simp [terms,size]
  have idx (i : Nat) (hi : i < terms.size) : terms[i] = eqT (x[i]'(len ▸ hi)) (y[i]'(size ▸ len ▸ hi)) d := by simp [terms]
  change TmWF _ _ _ (andL _ _) _ ∧ _
  simp only [SSet.eqS,reader_bind,reader_arrayMap]
  change TmWF _ _ _ (andL terms.toList d) _ ∧ _
  refine ⟨
    wf_andL
      (by
        intro t ht; obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem (Array.mem_toList_iff.mp ht)
        rw [idx i hi]; exact (hidx _ (len ▸ hi)).1),?_
  ⟩
  rw [eval_and,List.all_eq_true]
  constructor
  · intro all
    apply Array.ext (by simp [evalFields,size])
    intro i hi _
    have h : i < x.size := by simpa [evalFields] using hi
    have ht := all (terms[i]'(len ▸ h)) (Array.getElem_mem_toList (len ▸ h))
    rw [idx i _] at ht
    simpa [evalFields] using (hidx _ h).2.1 ht
  · intro eq t ht
    obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem (Array.mem_toList_iff.mp ht)
    change i < terms.size at hi
    change ((terms[i]).eval w.σ e).b = true
    rw [idx i hi]
    apply (hidx i (len ▸ hi)).2.2
    have same := congrArg (fun vs : Array Value => vs[i]!) eq
    rw [evalFields_getBang,evalFields_getBang,getElem!_pos x i (len ▸ hi),getElem!_pos y i (size ▸ len ▸ hi)] at same
    exact same

private def sameWindow (a b : SList) (len : Nat) : GM Tm :=
  foldAll (.int 0) (.int ((len : Int) - 1)) (fun k => do SSet.eqS (← a.get k) (← b.get k))

private theorem under_list {I d B n l} (hl : ListWF I B d (Ctx.entrySrts ⟨n⟩) l)
    : ListWF I (bind B d .int) (d + 1) (Ctx.entrySrts ⟨n⟩) l :=
  ⟨
    hl.off.underBinder _,
    hl.len.underBinder _,
    hl.arrays.width,
    fun i hi => (hl.arrays.field i hi).underBinder _
  ⟩

private theorem window_spec {w : InputWorld} {n a b}
    (ha : LogEnc w.I emptySlots 0 w.σ closedEnv n a)
    (hb : LogEnc w.I emptySlots 0 w.σ closedEnv n b) (len : Nat)
    : TmWF w.I emptySlots 0 (sameWindow a b len 0) .bool
      ∧ (((sameWindow a b len 0).eval w.σ closedEnv).b = true
          ↔ ∀ i < len, rowAt w.σ closedEnv a i = rowAt w.σ closedEnv b i) := by
  let key := boundVar 0 .int
  let slot (k : Int) := assign closedEnv 0 (.int k)
  have typed (k : Int) : HasSorts (slot k) (bind emptySlots 0 .int) 1 := by
    intro i s hi eq
    have z : i = 0 := by omega
    subst i
    have same : Srt.int = s := Option.some.inj eq
    subst s; change ((assign closedEnv 0 (.int k)) 0).hasSort .int
    rw [assign_here]; trivial
  have pred (k : Int) := eqRows (w := w) (typed k) (wf_get (under_list ha.wf) (wf_fresh .int)) (wf_get (under_list hb.wf) (wf_fresh .int))
  have row (l : SList) (h : ListWF w.I emptySlots 0 (Ctx.entrySrts ⟨n⟩) l) (k : Int) :
      evalFields w.σ (slot k) (l.get key 1) = rowAt w.σ closedEnv l k := by
    rw [eval_get]
    have ext := (Under.refl closedEnv 0).child (.int k)
    simp only [rowAt,h.arrays.eval_under w.σ closedEnv 0 ext,num,ext.eval w.σ h.off,key,slot,
      eval_boundVar,assign_here,int_i]
  have cell (k : Int) : ((SSet.eqS (a.get key 1) (b.get key 1) 1).eval w.σ (slot k)).b = true ↔
      rowAt w.σ closedEnv a k = rowAt w.σ closedEnv b k := by
    rw [← row a ha.wf,← row b hb.wf]; exact (pred k).2
  unfold sameWindow
  constructor
  · apply wf_foldAll .int .int; simp only [reader_bind]; exact (pred 0).1
  · rw [eval_foldAll]
    simp only [eval_int,int_i,Int.sub_zero,Int.zero_add,Value.b,List.all_map,List.all_eq_true,List.mem_range,
      Function.comp_apply,reader_bind, Int.sub_add_cancel,Int.toNat_natCast]
    exact forall_congr' (fun i => imp_congr_right (fun _ => cell i))

private def prefixCheckNode (es : List Model.Node.Entry) (l : SList) (s : SNode)
    : GM Tm := do
  let same ← sameWindow l s.log es.length
  andL [← le l.len s.ci, ← le l.len s.log.len, same]

private theorem prefixCheck_spec {w : InputWorld} {n L st log es}
    (hs : NodeEnc w.I emptySlots 0 w.σ closedEnv n L st)
    (hl : LogEnc w.I emptySlots 0 w.σ closedEnv n log)
    (same : decodeLog w.σ closedEnv n log = es)
    : RootSpec w (prefixCheckNode es log st 0)
        (es.length ≤ (decodeNode w.σ closedEnv n st).commitIndex
          ∧ (decodeNode w.σ closedEnv n st).log.take es.length = es) := by
  let out := decodeNode w.σ closedEnv n st
  have lenL : num w.σ closedEnv log.len = (es.length : Int) := by
    rw [← same]; simp [decodeLog,Int.toNat_of_nonneg hl.length.2]
  have lenS : num w.σ closedEnv st.log.len = (out.log.length : Int) := by
    simp [out,decodeNode,decodeLog,Int.toNat_of_nonneg hs.log.length.2]
  have ci : num w.σ closedEnv st.ci = (out.commitIndex : Int) := (Int.toNat_of_nonneg hs.naturals.2).symm
  have ⟨winW, win⟩ := window_spec hl hs.log es.length
  have wf : TmWF w.I emptySlots 0 (prefixCheckNode es log st 0) .bool := by
    apply wf_andL
    simp only [List.forall_mem_cons,List.not_mem_nil,false_implies,implies_true,and_true]
    exact ⟨wf_le hl.wf.len (hs.integers st.ci (by simp)).wf,wf_le hl.wf.len hs.log.wf.len,winW⟩
  refine ⟨wf,?_⟩
  rw [actual_bool (wf.eval_hasSort _ _ w.typed (by intro i _ z; omega)), Value.bool.injEq]
  simp only [prefixCheckNode,reader_bind]
  rw [eval_and]
  simp only [List.all_cons,List.all_nil,Bool.and_true,Bool.and_eq_true,win,eval_le]
  change (decide (num w.σ closedEnv log.len ≤ num w.σ closedEnv st.ci) = true ∧
    decide (num w.σ closedEnv log.len ≤ num w.σ closedEnv st.log.len) = true ∧ _) ↔
      es.length ≤ out.commitIndex ∧ out.log.take es.length = es
  rw [lenL,ci,lenS]
  simp only [decide_eq_true_eq,Int.ofNat_le]
  have cell {i : Nat} (hi : i < es.length) : es[i] = decodeEntry n (rowAt w.σ closedEnv log i) := by
    subst es; simp [decodeLog]
  have nodeCell {i : Nat} (hi : i < out.log.length) : out.log[i] = decodeEntry n (rowAt w.σ closedEnv st.log i) := by
    simp [out,decodeNode,decodeLog]
  constructor
  · rintro ⟨comm,limit,rows⟩
    refine ⟨comm,List.ext_getElem (by simp [Nat.min_eq_left limit]) ?_⟩
    intro i _ hi
    rw [List.getElem_take, nodeCell (Nat.lt_of_lt_of_le hi limit),cell hi, rows i hi]
  · rintro ⟨comm,eq⟩
    have length := congrArg List.length eq
    have limit : es.length ≤ out.log.length := by rw [List.length_take] at length; omega
    refine ⟨comm,limit,?_⟩
    intro i hi
    have hbe : i < out.log.length := Nat.lt_of_lt_of_le hi limit
    have ea := hl.masked i (by rw [lenL]; simpa using hi)
    have eb := hs.log.masked i (by rw [lenS]; simpa using hbe)
    have sameEntry : out.log[i] = es[i] := by
      have ex := congrArg (·[i]?) eq
      simpa [List.getElem?_take,hi,getElem?_pos out.log i hbe,getElem?_pos es i hi] using ex
    change rowAt _ _ _ _ = _
    exact ea.trans ((congrArg (entryFields n) ((cell hi).symm.trans (sameEntry.symm.trans (nodeCell hbe)))).trans eb.symm)

private def committedGuard (c : Ctx) (sys : Sys) (es : List Model.Node.Entry)
    : GM Tm := do
  let l ← literalLog c es
  orL (← sys.nodes.mapM (prefixCheckNode es l)).toList

def currentNodes (w : InputWorld) (env : Env) (sys : Sys) :=
  cutNodes w.σ closedEnv env.c.n (fun i => sys.nodes[i]!)

private theorem committed_guard_spec (spec : NodeModelSpecs) (w : InputWorld) (env : Env)
    (sys : Sys) (fields : StateFields w env.c.n sys) (es : List Model.Node.Entry)
    (within : ∀ x ∈ es, Gen.EntryWithin env.c.n x)
    : RootSpec w (committedGuard env.c sys es 0)
        ((Model.committedPrefixOf {nodes := currentNodes w env sys} es) = true) := by
  let log : SList := literalLog env.c es 0
  have hl := spec.literalLog (I := w.I) (B := emptySlots) (d := 0) (σ := w.σ) (e := closedEnv) es within
  have each (i : Nat) (hi : i < env.c.n) : RootSpec w (prefixCheckNode es log sys.nodes[i]! 0)
      (es.length ≤ (decodeNode w.σ closedEnv env.c.n sys.nodes[i]!).commitIndex ∧
        (decodeNode w.σ closedEnv env.c.n sys.nodes[i]!).log.take es.length = es) := by
    obtain ⟨L,h⟩ := fields.2.1 i hi
    exact prefixCheck_spec (w := w) h hl.2 hl.1
  let roots : Array Tm := sys.nodes.map (fun s => prefixCheckNode es log s 0)
  have gen : committedGuard env.c sys es 0 = orL roots.toList 0 := by
    simp [committedGuard,roots,log]
  have ix (i : Nat) (hi : i < env.c.n) : roots[i]! = prefixCheckNode es log sys.nodes[i]! 0 := by
    simp [roots,getElem!_pos,fields.1,hi]
  rw [gen]
  have wf : TmWF w.I emptySlots 0 (orL roots.toList 0) .bool := by
    apply wf_orL
    intro t ht; obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem (Array.mem_toList_iff.mp ht)
    have size : i < env.c.n := by simpa [roots,fields.1] using hi
    have v := (each i size).1
    rw [← ix _ size,getElem!_pos roots i hi] at v; exact v
  refine ⟨wf,?_⟩
  rw [actual_bool (wf.eval_hasSort _ _ w.typed (by intro i _ z; omega)),Value.bool.injEq,eval_or]
  simp only [List.any_eq_true,Model.committedPrefixOf,currentNodes,cutNodes,
    Bool.and_eq_true,decide_eq_true_eq, beq_iff_eq]
  constructor
  · rintro ⟨t,ht,yes⟩; obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem (Array.mem_toList_iff.mp ht)
    have lt : i < env.c.n := by simpa [roots,fields.1] using hi
    have v := each i lt
    rw [← ix _ lt,getElem!_pos roots i hi] at v
    exact ⟨_,List.mem_map.mpr ⟨i,List.mem_range.mpr lt,rfl⟩,v.2.1 ((actual_bool (v.1.eval_hasSort _ _ w.typed (by intro j _ z; omega))).trans (congrArg Value.bool yes))⟩
  · rintro ⟨_,mem,yes⟩
    obtain ⟨i,hi,rfl⟩ := List.mem_map.mp mem
    rw [List.mem_range] at hi
    have lt : i < roots.size := by simpa [roots,fields.1] using hi
    refine ⟨roots[i],Array.getElem_mem_toList lt,?_⟩
    have ev := (each i hi).2.2 yes
    rw [← ix _ hi,getElem!_pos roots i lt] at ev
    rw [ev]; rfl

private def localRoots (env : Env) (sys : Sys) : Model.Node.Input → List (String × Tm)
  | .initAsBackup es => [("not a committed prefix",committedGuard env.c sys es 0)]
  | _ => []

private def emitLocal (env : Env) (sys : Sys) (input : Model.Node.Input) : BuildM Unit :=
  seqList (localRoots env sys input) (fun (why,t) => require t why)

private def appendOK (n : Nat) (xs : List Model.Node.AppendEntryInput) :=
  xs.all
    fun e =>
      let m := e.content.metadata
      (m.configuration.getD ∅ ∪ m.retirementConfirmations).sort.all (· < n)
      && e.flushes.all (·.1 < n)

private theorem appendOK_iff (n : Nat) (xs : List Model.Node.AppendEntryInput)
    : appendOK n xs = true ↔ InputWithin n (.append xs) := by
  simp [appendOK,InputWithin,Gen.EntryWithin, List.all_eq_true,CCF.Finset.mem_sort]

private theorem run_read {α} (f : Env → Gen.DM α) (env : Env) (sys : Sys) (p : Program)
    : ((read : Gen.DM Env) >>= f) env sys p 0 = f env env sys p 0 :=
  rfl

private theorem dm_gm_map {α β} (xs : Array α) (f : α → GM β)
    : xs.mapM (fun x => liftM (f x) : α → Gen.DM β) = liftM (xs.mapM f) := by
  have loop (ys : List α)
      : ys.mapM (fun x => liftM (f x) : α → Gen.DM β) = liftM (ys.mapM f) := by
    induction ys with
    | nil => rfl
    | cons a ys ih => rw [List.mapM_cons,List.mapM_cons,ih]; rfl
  cases xs; rw [List.mapM_toArray,List.mapM_toArray,loop]; rfl

private theorem local_eq (env : Env) (sys : Sys) (self : Nat) (input : Model.Node.Input)
    (within : InputWithin env.c.n input) (p : Program)
    : Gen.localStep self input env sys p 0
      = Gen.runStep self (fun st => Gen.act env.c self st input)
          (Replay.Step.local "" input).name env sys (emitLocal env sys input p 0).2
          0 := by
  cases input with
  | nominateSuccessor | timeout => rfl
  | sendEntries dst last =>
      have small : dst < env.c.n := within
      simp only [Gen.localStep,run_read,ite_eq_right (Nat.not_le_of_lt small)]; rfl
  | initAsBackup es =>
      have ok
          : es.all
              (fun e =>
                (e.content.metadata.configuration.getD ∅
                  ∪ e.content.metadata.retirementConfirmations).sort.all
                  (· < env.c.n)) := by
        simpa [List.all_eq_true,CCF.Finset.mem_sort,InputWithin,Gen.EntryWithin]
          using within
      simp only [Gen.localStep,run_read,ok,ite_true]
      let l := literalLog env.c es 0
      change (do
        let ok ← sys.nodes.mapM (fun s => liftM (prefixCheckNode es l s) : SNode → Gen.DM Tm)
        let q ← liftM (orL ok.toList)
        liftM (require q "not a committed prefix")
        Gen.runStep self (fun st => Gen.act env.c self st (.initAsBackup es)) _) env sys p 0 = _
      rw [dm_gm_map]; rfl
  | append es =>
      have all := (appendOK_iff _ _).2 within
      have loop (xs : List Model.Node.AppendEntryInput) (ok : appendOK env.c.n xs) :
          (forIn xs (none,()) (fun e (_ : Option Unit × Unit) => do
            let m := e.content.metadata
            if (m.configuration.getD ∅ ∪ m.retirementConfirmations).sort.all (· < env.c.n) && e.flushes.all (·.1 < env.c.n) then
              pure (.yield (none,()))
            else do liftM (falsify "undeclared node in append"); pure (.done (some (),())) ) : Gen.DM _) = pure (none,()) := by
        induction xs with
        | nil => rfl
        | cons a xs ih =>
            have hh := Bool.and_eq_true_iff.mp ok
            rw [List.forIn_cons]; simp [hh.1]; exact ih hh.2
      simp only [Gen.localStep,run_read]
      rw [loop es all]; rfl

private def ConcreteGate (nodes : List (Nat × Model.Node.NodeState))
    : Model.Node.Input → Prop
  | .initAsBackup es => Model.committedPrefixOf {nodes} es = true
  | _ => True

private theorem emitLocal_spec (spec : NodeModelSpecs) (w : InputWorld) (env : Env)
    (sys : Sys) (fields : StateFields w env.c.n sys) (input : Model.Node.Input)
    (within : InputWithin env.c.n input) (p : Program)
    : let q := (emitLocal env sys input p 0).2
      (CommandsWF w.I p → CommandsWF w.I q)
      ∧ (Accepts q w.σ
          ↔ Accepts p w.σ ∧ ConcreteGate (currentNodes w env sys) input) := by
  cases input <;> first | exact ⟨fun h => h,⟨fun h => ⟨h,trivial⟩,And.left⟩⟩ | skip
  rename_i xs
  have root := committed_guard_spec spec w env sys fields xs within
  have eq : (emitLocal env sys (.initAsBackup xs) p 0).2 = (require (committedGuard env.c sys xs 0) "not a committed prefix" p 0).2 := rfl
  dsimp only
  rw [eq,require_accepts_iff]
  exact ⟨fun wf => require_wfAt wf root.1 _,and_congr_right (fun _ => root.2)⟩

def concreteAct (env : Env) (w : InputWorld) (sys : Sys) (self : Nat)
    (i : Model.Node.Input) :=
  Model.Node.act (CCF.Capabilities.record self) self
    (decodeNode w.σ closedEnv env.c.n sys.nodes[self]!) i {}

private theorem run_exists (header : Replay.Header) (r : Replay.ReplayState)
    (a : Model.Action) (name : String)
    : (r.run header a name).isOk = true
      ↔ ∃ z, Model.networkStep header.bootstrap r.state a = some z := by
  unfold Replay.ReplayState.run
  cases Model.networkStep header.bootstrap r.state a <;> simp [Except.isOk,Except.toBool,Pure.pure,Except.pure,
    throw,throwThe,MonadExceptOf.throw]

private theorem lookup_current (w : InputWorld) (env : Env) (sys : Sys)
    {r : Replay.ReplayState} (nodes : r.state.nodes = currentNodes w env sys) (self : Nat)
    (hs : self < env.c.n)
    : CCF.MultiNodeTransitionSystem.nodeState r.state self
      = some (decodeNode w.σ closedEnv env.c.n sys.nodes[self]!) := by
  unfold CCF.MultiNodeTransitionSystem.nodeState
  rw [nodes]
  change (((List.range env.c.n).map _).find? _).map _ = _
  rw [List.find?_map]
  simp [Function.comp_def]
  exact ⟨self,⟨rfl,hs,fun j lt => Nat.ne_of_lt lt⟩,rfl⟩

private theorem local_run_iff (env : Env) (sys : Sys) (w : InputWorld)
    (r : Replay.ReplayState) (self : Nat) (hs : self < env.c.n)
    (nodes : r.state.nodes = currentNodes w env sys) (input : Model.Node.Input)
    (name : String)
    : (r.run env.header (.local self input) name).isOk = true
      ↔ ConcreteGate (currentNodes w env sys) input
        ∧ (concreteAct env w sys self input).isSome = true := by
  rw [run_exists,network_local]
  have node : CCF.MultiNodeTransitionSystem.nodeState ({nodes := r.state.nodes} : Model.State) self =
      some (decodeNode w.σ closedEnv env.c.n sys.nodes[self]!) := lookup_current w env sys nodes self hs
  have mapExists {α β} (opt : Option α) (f : α → β) : (∃ b, opt.map f = some b) ↔ ∃ a, opt = some a := by cases opt <;> simp
  rw [mapExists]
  have eff : (∃ z, effects r.state.nodes self (.internal input) = some z) ↔
      (concreteAct env w sys self input).isSome = true := by
    unfold effects
    rw [node]
    change (∃ z, (concreteAct env w sys self input >>= fun m => pure _) = some z) ↔ _
    cases concreteAct env w sys self input <;> simp [Bind.bind,Option.bind,Pure.pure]
  cases input <;> first | simpa only [localEffects,ConcreteGate,true_and] using eff | skip
  case initAsBackup xs =>
    have cmp : Model.committedPrefixOf {nodes := r.state.nodes} xs =
        Model.committedPrefixOf {nodes := currentNodes w env sys} xs := by rw [nodes]
    simp only [localEffects,ConcreteGate,cmp]
    split <;> simp_all

private theorem local_checks_skip (header : Replay.Header) (r : Replay.ReplayState)
    (name : String) (self : Nat) (id : header.nodeId name = .ok self)
    (i : Model.Node.Input) (within : InputWithin header.declared.length i)
    (o : Replay.Origin)
    : Replay.runInstruction header r (.action (.local name i) o)
      = r.run header (.local self i) (Replay.Step.local name i).name := by
  simp only [Replay.runInstruction,id]
  cases i with
  | sendEntries dst last => simp [show dst < header.declared.length from within]; rfl
  | nominateSuccessor | timeout | initAsBackup => rfl
  | append es =>
      have all (xs : List Model.Node.AppendEntryInput)
          (within : InputWithin header.declared.length (.append xs))
          : (forIn xs ()
                (fun entry _ => do
                  for k
                      in (entry.content.metadata.configuration.getD ∅
                          ∪ entry.content.metadata.retirementConfirmations).sort do
                    unless k < header.declared.length do
                      throw s!"undeclared model node {k}"
                  for pair in entry.flushes do
                    unless pair.1 < header.declared.length do
                      throw s!"undeclared model node {pair.1}"
                  pure (.yield ()))
              : Except String Unit)
            = .ok () := by
        have checked {α : Type} (ls : List α) (get : α → Nat)
            (good : ∀ a ∈ ls, get a < header.declared.length)
            : (forIn ls ()
                  (fun a _ =>
                    if get a < header.declared.length then
                      pure (.yield ())
                    else do
                      throw s!"undeclared model node {get a}"; pure (.yield ()))
                : Except String Unit)
              = .ok () := by
          induction ls with
          | nil => rfl
          | cons a xs ih =>
              simp [List.forIn_cons,good a (by simp)]; exact ih
                (by intro j hj; exact good j (by simp [hj]))
        induction xs with
        | nil => rfl
        | cons a xs ih =>
            have ha := within a (by simp)
            rw [List.forIn_cons]
            rw [checked _ (fun k => k) (fun k hk => ha.1 k (CCF.Finset.mem_sort.mp hk))]
            rw [checked _ Prod.fst ha.2]
            apply ih
            exact fun j hj => within j (by simp [hj])
      dsimp only
      rw [all _ within]; rfl

@[no_expose]
def executeLocal (env : Env) (sys : Sys) (self : Nat) (i : Model.Node.Input)
    : BuildM Sys := do
  return (← Gen.localStep self i env sys).2

/-- Local steps include the input ID checks and the model's committed-prefix guard.
`StateFields` includes all queued guarded sends, not only the active sends. -/
theorem localStep_spec (spec : NodeModelSpecs) (w : InputWorld) (env : Env) (sys : Sys)
    (r : Replay.ReplayState) (fields : StateFields w env.c.n sys)
    (n : env.header.declared.length = env.c.n) (self : Nat) (hs : self < env.c.n)
    (name : String) (id : env.header.nodeId name = .ok self)
    (nodes : r.state.nodes = currentNodes w env sys) (i : Model.Node.Input)
    (o : Replay.Origin) (p : Program) (within : InputWithin env.c.n i)
    : let (result,q) := executeLocal env sys self i p 0
      (CommandsWF w.I p → CommandsWF w.I q)
      ∧ StateFields w env.c.n result
      ∧ (Accepts q w.σ
          ↔ Accepts p w.σ
            ∧ (Replay.runInstruction env.header r (.action (.local name i) o)).isOk)
      ∧ (∀ j < env.c.n, j ≠ self → result.nodes[j]! = sys.nodes[j]!)
      ∧ (∀ s out,
          concreteAct env w sys self i = some (s,out)
          → NodeStateEqOn env.c.n (decodeNode w.σ closedEnv env.c.n result.nodes[self]!) s
            ∧ decodeSends w.σ closedEnv env.c.n result.queued
              = decodeSends w.σ closedEnv env.c.n sys.queued
                ++ out.outgoing.map (fun env => (env.target,env.payload))) := by
  have eq := local_eq env sys self i within p
  obtain ⟨_,h⟩ := fields.2.1 self hs
  obtain ⟨_,sim⟩ := spec.act i hs within h
  let pre := (emitLocal env sys i p 0).2
  have gate := emitLocal_spec spec w env sys fields i within p
  have run := runStep_spec env sys self (fun st => Gen.act env.c self st i) (Replay.Step.local "" i).name pre w hs fields _ sim
  have normalized : executeLocal env sys self i p 0 =
      executeNode env sys self (fun st => Gen.act env.c self st i) (Replay.Step.local "" i).name pre 0 :=
    congrArg (fun z : (Unit × Sys) × Program => (z.1.2,z.2)) eq
  rw [normalized]
  refine ⟨run.1 ∘ gate.1,run.2.1,?_,run.2.2.2.2.1,run.2.2.2.1⟩
  rw [local_checks_skip env.header r name self id i (n ▸ within) o,local_run_iff env sys w r self hs nodes i,
    ← and_assoc,← gate.2]
  exact run.2.2.1

/-! ## Observed sends as an occurrence-sensitive multiset -/

def wireImage (env : Model.Envelope) := (env.target,Replay.Packet.ofMessage env.payload)

def nativeImages (header : Replay.Header) (sends : List Replay.NativeSend)
    : Option (List (Nat × Replay.Packet)) :=
  sends.mapM
    fun s => do
      return (← (header.nodeId s.target).toOption,s.packet)

private theorem images_cons (h : Replay.Header) (s : Replay.NativeSend)
    (ss : List Replay.NativeSend)
    : nativeImages h (s :: ss)
      = (do
          let dest ← (h.nodeId s.target).toOption
          let tail ← nativeImages h ss
          pure ((dest,s.packet) :: tail)) := by
  simp [nativeImages,List.mapM_cons]; cases (h.nodeId s.target).toOption <;> rfl

private def matchSent (header : Replay.Header) (s : Replay.NativeSend)
    (q : List Model.Envelope)
    : Except String (ForInStep (List Model.Envelope)) := do
  let context := s!"{s.origin.label}: send to '{s.target}'"
  let dest ← (header.nodeId s.target).mapError (s!"{context}: " ++ ·)
  let some env := Replay.closest s.packet (q.filter (·.target == dest))
  | throw s!"{context}: not queued by the model: {Replay.render s.packet}"
  (Replay.checkPacket s.packet env.payload).mapError (s!"{context}: " ++ ·)
  return .yield (CCF.MultiNodeTransitionSystem.removeOne env q)

private theorem pick_send {p : Replay.Packet} {q : List Model.Envelope} {x}
    (eq : Replay.closest p q = some x) (ok : Replay.checkPacket p x.payload = .ok ())
    : x ∈ q ∧ Replay.Packet.ofMessage x.payload = p := by
  have choice : (Replay.closest p q <|> q.head?) = some x := by rw [eq]; rfl
  exact ⟨pick_mem q _ _ choice,(checkWire_ok_iff ..).1 ok⟩

private theorem matchSent_ok {h : Replay.Header} {s : Replay.NativeSend} {q z}
    (ok : matchSent h s q = .ok z)
    : ∃ dest x,
        h.nodeId s.target = .ok dest
        ∧ x ∈ q
        ∧ wireImage x = (dest,s.packet)
        ∧ z = .yield (q.erase x) := by
  unfold matchSent at ok
  cases d : h.nodeId s.target with
  | error err => simp [d,Except.mapError,Bind.bind,Except.bind] at ok
  | ok dest =>
      simp only [d,Except.mapError,Bind.bind,Except.bind] at ok
      cases pick : Replay.closest s.packet (q.filter (·.target == dest)) with
      | none => rw [pick] at ok; contradiction
      | some x =>
          rw [pick] at ok
          cases chk : Replay.checkPacket s.packet x.payload with
          | error err => simp [chk] at ok
          | ok u =>
              cases u; simp [chk,Pure.pure,Except.pure,removeOne_erase] at ok
              have ⟨mem,ready⟩ := pick_send pick chk
              have ⟨inQ,target⟩ := List.mem_filter.mp mem
              exact ⟨dest,x,rfl,inQ,Prod.ext (eq_of_beq target) ready,ok.symm⟩

private theorem matchSent_exists {h : Replay.Header} {s : Replay.NativeSend}
    {q : List Model.Envelope} {d} (dest : h.nodeId s.target = .ok d)
    (available : (d,s.packet) ∈ q.map wireImage)
    : ∃ z, matchSent h s q = .ok z := by
  obtain ⟨a,ma,eq⟩ := List.mem_map.mp available
  have ht := congrArg Prod.fst eq
  have hp := congrArg Prod.snd eq
  change a.target = d at ht; change Replay.Packet.ofMessage a.payload = s.packet at hp
  let pool := q.filter (·.target == d)
  have mem : a ∈ pool := List.mem_filter.mpr ⟨ma,by simp [ht]⟩
  let pred (x : Model.Envelope) := (Replay.checkPacket s.packet x.payload).isOk
  cases hit : pool.find? pred with
  | none =>
      exact ((List.find?_eq_none.mp hit a mem) ((checkPacket_iff ..).2 hp.symm)).elim
  | some x =>
      have valid : pred x = true := List.find?_some hit
      have yes := (checkPacket_iff s.packet x.payload).1 valid
      have chk := (checkWire_ok_iff s.packet x).2 yes.symm
      have close : Replay.closest s.packet pool = some x := by
        change (pool.find? pred <|> _) = _
        rw [hit]; rfl
      unfold matchSent
      simp only [dest,Except.mapError,Bind.bind,Except.bind]
      rw [close]
      simp [chk,Pure.pure,Except.pure]

private theorem sent_loop {h : Replay.Header} (sends : List Replay.NativeSend)
    (q : List Model.Envelope)
    : forIn sends q (matchSent h) = .ok []
      ↔ ∃ expected,
          nativeImages h sends = some expected ∧ expected.Perm (q.map wireImage) := by
  induction sends generalizing q with
  | nil => simp [nativeImages,Pure.pure,Except.pure]
  | cons s ss ih =>
      rw [List.forIn_cons,bind_ok]
      constructor
      · rintro ⟨z,ok,rest⟩
        obtain ⟨d,x,hd,mem,im,rfl⟩ := matchSent_ok ok
        obtain ⟨tail,vals,perm⟩ := (ih _).1 rest
        refine ⟨(d,s.packet)::tail,?_,?_⟩
        · rw [images_cons,hd,vals]; rfl
        · rw [← im]
          exact (perm.cons _).trans ((List.perm_cons_erase mem).map wireImage).symm
      · rintro ⟨want,vals,perm⟩
        cases hd : h.nodeId s.target with
        | error => rw [images_cons,hd] at vals; contradiction
        | ok d =>
            cases ht : nativeImages h ss with
            | none =>
                rw [images_cons,hd,ht] at vals; contradiction
            | some tail =>
                have eq : (d,s.packet)::tail = want := Option.some.inj (by
                  rw [images_cons,hd,ht] at vals; exact vals)
                subst want
                obtain ⟨z,ok⟩ := matchSent_exists hd (perm.mem_iff.mp List.mem_cons_self)
                obtain ⟨d',x,hd',mem,im,rfl⟩ := matchSent_ok ok
                have deq := Except.ok.inj (hd.symm.trans hd'); subst d'
                refine ⟨_,ok,(ih _).2 ⟨tail,ht,?_⟩⟩
                apply List.Perm.cons_inv (a := wireImage x)
                rw [im]
                exact perm.trans
                  (by simpa [im] using (List.perm_cons_erase mem).map wireImage)

theorem replay_observeSends_iff (h : Replay.Header) (r : Replay.ReplayState)
    (sends : List Replay.NativeSend) (o : Replay.Origin)
    : Replay.runInstruction h r (.observeSends sends o) = .ok {r with queued := []}
      ↔ ∃ expected,
          nativeImages h sends = some expected
          ∧ expected.Perm (r.queued.map wireImage) := by
  rw [← sent_loop]
  unfold Replay.runInstruction
  change ((forIn sends r.queued (matchSent h)) >>= fun q => _) = _ ↔ _
  cases eq : forIn sends r.queued (matchSent h) with
  | error => simp [Bind.bind,Except.bind]
  | ok q =>
      cases q <;> simp [Bind.bind,Except.bind,Pure.pure,Except.pure,throw,throwThe,MonadExceptOf.throw]

private theorem lift_permutation {α β} [BEq α] [LawfulBEq α] (f : α → β) (xs : List α)
    (ys : List β) (p : ys.Perm (xs.map f))
    : ∃ picks : List α, picks.Perm xs ∧ picks.map f = ys := by
  induction ys generalizing xs with
  | nil => cases xs <;> simp_all
  | cons y ys ih =>
      obtain ⟨x,mem,im⟩ := List.mem_map.mp (p.mem_iff.mp List.mem_cons_self)
      have moved := (List.perm_cons_erase mem).map f
      rw [List.map_cons,im] at moved
      obtain ⟨picks,sub,eq⟩ := ih (xs.erase x) (p.trans moved).cons_inv
      exact ⟨
        x :: picks,(sub.cons x).trans (List.perm_cons_erase mem).symm,
        by simp [im,eq]
      ⟩

/-- Every active queued occurrence must be selected precisely once. Native packets
may repeat; it is their queue indices, not their wire images, that must be distinct. -/
theorem matchPicks_iff {α : Type} (n : Nat) (active : Nat → Bool) (image : Nat → α)
    (expected : List α)
    : expected.Perm (((List.range n).filter active).map image)
      ↔ ∃ picks : List Nat,
          picks.Nodup
          ∧ (∀ i ∈ picks, i < n)
          ∧ (∀ i < n, active i = true ↔ i ∈ picks)
          ∧ picks.map image = expected := by
  let live := (List.range n).filter active
  have noDup : live.Nodup := List.nodup_range.filter active
  have mem (i : Nat) : i ∈ live ↔ i < n ∧ active i := by simp [live]
  constructor
  · intro p
    obtain ⟨picks,pm,eq⟩ := lift_permutation image live expected p
    refine ⟨picks,pm.nodup_iff.mpr noDup, fun i h => ((mem i).1 (pm.mem_iff.mp h)).1,?_,eq⟩
    intro i hi; rw [pm.mem_iff, mem]; simp [hi]
  · rintro ⟨picks,nodup,bound,covered,rfl⟩
    have perm : picks.Perm live := (List.perm_ext_iff_of_nodup nodup noDup).2 (by
      intro i; rw [mem]; constructor
      · intro h; exact ⟨bound _ h,(covered _ (bound _ h)).2 h⟩
      · rintro ⟨hi,active'⟩; exact (covered _ hi).1 active')
    exact perm.map _

private theorem selected_index {w : InputWorld} {sel : Tm} {j : Nat}
    (hs : sel.eval w.σ closedEnv = .int j) (i : Nat)
    : ((eqK sel i 0).eval w.σ closedEnv).b = decide (i = j) := by
  rw [eval_eqK,hs]
  apply Bool.eq_iff_iff.mpr
  simp only [Value.eqScalar, Value.b, beq_iff_eq, Int.ofNat_inj, decide_eq_true_eq]
  exact eq_comm

theorem mux_message_spec (w : InputWorld) {n : Nat} (xs : Array SMsg) {sel : Tm} {j : Nat}
    (ij : j < xs.size) (wf : TmWF w.I emptySlots 0 sel .int)
    (hs : sel.eval w.σ closedEnv = .int j)
    (msgs : ∀ a ∈ xs, ∃ L, MsgEnc w.I emptySlots 0 w.σ closedEnv n L a)
    : let m := chooseValue xs sel 0
      FieldsWF w.I emptySlots 0 (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) m
      ∧ evalFields w.σ closedEnv m = evalFields w.σ closedEnv xs[j] := by
  apply mux_spec xs sel 0 ij _ (evalFields w.σ closedEnv) (fun a mem => by obtain ⟨_,h⟩ := msgs a mem; exact h.wf)
  intro i hi a wa
  obtain ⟨_,h⟩ := msgs xs[i] (Array.getElem_mem ..)
  refine ⟨wf_mergeArray (wf_eqK wf _) h.wf wa,?_⟩
  rw [eval_mergeArray w.σ closedEnv 0 _ _ _ (h.wf.width.trans wa.width.symm),selected_index hs]
  simp

private theorem msg_from_values {w : InputWorld} {n L a b}
    (hb : MsgEnc w.I emptySlots 0 w.σ closedEnv n L b)
    (wa : FieldsWF w.I emptySlots 0 (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) a)
    (eq : evalFields w.σ closedEnv a = evalFields w.σ closedEnv b)
    : MsgEnc w.I emptySlots 0 w.σ closedEnv n L a
      ∧ decodeMessage w.σ closedEnv n a = decodeMessage w.σ closedEnv n b := by
  have same (i : Nat) : a[i]!.eval w.σ closedEnv = b[i]!.eval w.σ closedEnv := by
    simpa only [evalFields_getBang] using congrArg (fun vs : Array Value => vs[i]!) eq
  have equal (t : Nat) : num w.σ closedEnv a[t]! = num w.σ closedEnv b[t]! := congrArg Value.i (same _)
  have size := wa.width.trans hb.wf.width.symm
  have ar : evalFields w.σ closedEnv (msgEntries a).arrs = evalFields w.σ closedEnv (msgEntries b).arrs := by
    simp only [evalFields,msgEntries,Array.map_extract]
    rw [size]
    exact congrArg (fun (ts : Array Value) => ts.extract M_ENTS b.size) eq
  have ln : num w.σ closedEnv (msgEntries a).len = num w.σ closedEnv (msgEntries b).len := equal _
  have row (i : Int) : rowAt w.σ closedEnv (msgEntries a) i = rowAt w.σ closedEnv (msgEntries b) i := by
    simp only [rowAt,ar,show num w.σ closedEnv (msgEntries a).off = num w.σ closedEnv (msgEntries b).off from equal _]
  have logs : decodeLog w.σ closedEnv n (msgEntries a) = decodeLog w.σ closedEnv n (msgEntries b) := by
    simp only [decodeLog,ln,row]
  refine ⟨?_,?_⟩
  · have aw (j : Nat) (hj : j < msgHeaderSorts.size) : TmWF w.I emptySlots 0 a[j]! msgHeaderSorts[j]! := wf_packetField wa hj
    have la : ListWF w.I emptySlots 0 (Ctx.entrySrts ⟨n⟩) (msgEntries a) := by
      refine ⟨aw _ (by decide),aw _ (by decide),⟨?_,?_⟩⟩
      · simp [msgEntries,wa.width,M_ENTS,msgHeaderSorts]
      · intro i hi
        have full := wa.field (M_ENTS+i) (by change M_ENTS+i < _; simp [M_ENTS,msgHeaderSorts] at *; omega)
        have ia : i < (msgEntries a).arrs.size := by simpa [msgEntries,M_ENTS,wa.width,msgHeaderSorts] using hi
        have ia' : M_ENTS+i < a.size := by simp [wa.width,M_ENTS,msgHeaderSorts]; simpa using hi
        have col : (msgEntries a).arrs[i]! = a[M_ENTS+i]! := by
          rw [getElem!_pos (msgEntries a).arrs i ia, getElem!_pos a (M_ENTS+i) ia']
          exact Array.getElem_extract ia
        rw [col]
        have hsz : M_ENTS + i < (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr).size := wa.width ▸ ia'
        rw [getElem!_pos (msgHeaderSorts ++ _) (M_ENTS+i) hsz,
          Array.getElem_append_right (show msgHeaderSorts.size ≤ M_ENTS+i by change 12 ≤ 12+i; omega)] at full
        simpa only [show M_ENTS+i-msgHeaderSorts.size = i by change 12+i-12=i; omega,
          getElem!_pos ((Ctx.entrySrts ⟨n⟩).map Srt.arr) i hi] using full
    refine ⟨wa,⟨la,?_,?_,?_,?_⟩,?_,?_,?_,?_⟩
    · change (a[M_ENT_OFF]!.eval _ _).hasSort _ ∧ 0 ≤ num _ _ a[M_ENT_OFF]!
      rw [same, equal]; exact hb.entries.offset
    · change (a[M_ENT_LEN]!.eval _ _).hasSort _ ∧ 0 ≤ num _ _ a[M_ENT_LEN]!
      rw [same, equal]; exact hb.entries.length
    · intro i hi; exact (la.array hi).eval_hasSort _ _ w.typed (by intro i _ z; omega)
    · intro i hi; rw [row]; exact hb.entries.masked i (ln ▸ hi)
    · intro i hi; rw [same]; exact hb.header i hi
    · intro i hi sort; rw [equal]; exact hb.naturals i hi sort
    · rw [equal]; exact hb.tag
    · intro i hi; rw [equal]; exact hb.indices i hi
  · simp only [decodeMessage,equal,same,logs]

/-! ## Initialization from the first eligible committed source -/

private theorem termAt_query (w : InputWorld) {n l}
    (hl : LogEnc w.I emptySlots 0 w.σ closedEnv n l) (k : Nat)
    : let t := Gen.termAt l (.int k) 0
      TmWF w.I emptySlots 0 t .int
      ∧ t.eval w.σ closedEnv
        = .int (Model.Node.termAt (decodeLog w.σ closedEnv n l) k) := by
  have lt : E_TERM < (Ctx.entrySrts ⟨n⟩).size := by simp [E_TERM,Ctx.entrySrts]; omega
  have sort : entrySort n E_TERM = .int := by rw [entrySort_at lt]; simp
  have width := hl.wf.width ▸ lt
  have cellAt (i : Nat) (hi : i < (decodeLog w.σ closedEnv n l).length) :
      cell w.σ closedEnv l E_TERM i = .int (decodeLog w.σ closedEnv n l)[i].term := by
    rw [← rowAt_field w.σ closedEnv l _ width]
    have row := masked_term n _ (hl.masked i (by simpa [decodeLog] using hi))
    simpa [decodeLog] using row
  have len : num w.σ closedEnv l.len = (decodeLog w.σ closedEnv n l).length := by simp [decodeLog,Int.toNat_of_nonneg hl.length.2]
  unfold Gen.termAt
  dsimp only [reader_bind]
  refine ⟨wf_ite (wf_andL ?_) (sort ▸ wf_getF hl.wf (wf_addK TmWF.int (-1)) lt) .int,?_⟩
  · simp only [List.forall_mem_cons,List.not_mem_nil,false_implies,implies_true,and_true]
    exact ⟨wf_le .int .int,wf_le .int hl.wf.len⟩
  · rw [eval_ite,eval_and]
    simp only [List.all_cons,List.all_nil,Bool.and_true,eval_le,eval_int,int_i,Value.b,eval_getF]
    change (if decide (1 ≤ (k : Int)) && decide ((k : Int) ≤ num w.σ closedEnv l.len) then
      cell w.σ closedEnv l E_TERM (num w.σ closedEnv (addK (.int k) (-1) 0)) else .int 0) = _
    rw [len]
    have pos : num w.σ closedEnv (addK (.int k) (-1) 0) = (k : Int)-1 := by rw [num,eval_addK]; rfl
    rw [pos]
    cases k with
    | zero => simp [Model.Node.termAt,Model.Node.entryAt?]
    | succ i =>
        by_cases h : i < (decodeLog w.σ closedEnv n l).length
        · simp [show (1:Int) ≤ i+1 by omega,show (i:Int)+1 ≤ (decodeLog w.σ closedEnv n l).length by omega,
            cellAt i h, Model.Node.termAt,Model.Node.entryAt?, getElem?_pos (decodeLog w.σ closedEnv n l) i h]
        · simp [show ¬(i:Int)+1 ≤ (decodeLog w.σ closedEnv n l).length by omega, Model.Node.termAt,Model.Node.entryAt?,
            getElem?_neg (decodeLog w.σ closedEnv n l) i h]

def sourceReady (k v : Nat) (s : Model.Node.NodeState) :=
  decide (k ≤ s.commitIndex)
  && (k == 0 || Model.Node.isSignatureAt s.log k)
  && (Model.Node.termAt s.log k == v)

private def sourceTerm (k v : Nat) (s : SNode) : GM Tm := do
  andL
    [
      ← le (.int k) s.ci,
      ← Gen.isSignatureAt s.log (.int k),
      ← eqK (← Gen.termAt s.log (.int k)) v
    ]

private theorem sourceTerm_spec (w : InputWorld) {n L st}
    (h : NodeEnc w.I emptySlots 0 w.σ closedEnv n L st) {k : Nat} (nonempty : k ≠ 0)
    (v : Nat)
    : RootSpec w (sourceTerm k v st 0)
        (sourceReady k v (decodeNode w.σ closedEnv n st) = true) := by
  have ⟨termW,term⟩ := termAt_query w h.log k
  have wf : TmWF w.I emptySlots 0 (sourceTerm k v st 0) .bool := by
    apply wf_andL
    simp only [List.forall_mem_cons,List.not_mem_nil,false_implies,implies_true,and_true]
    exact ⟨wf_le .int (h.integers st.ci (by simp)).wf,signature_wf h.log.wf .int,wf_eqK termW _⟩
  refine ⟨wf,?_⟩
  rw [actual_bool (wf.eval_hasSort _ _ w.typed (by intro i _ z; omega)),Value.bool.injEq]
  unfold sourceTerm; dsimp only [reader_bind]; rw [eval_and]
  have sig := signature_eval h.log (k := .int k) (i := k) rfl
  have ci : st.ci.eval w.σ closedEnv = .int (decodeNode w.σ closedEnv n st).commitIndex :=
    actual_nat (h.integers st.ci (by simp)).sorted h.naturals.2
  simp only [List.all_cons,List.all_nil,Bool.and_true,sig]
  simp [sourceReady,nonempty,eval_eqK,term,eval_le,ci,Value.eqScalar,Value.b,Bool.and_assoc]
  intro _; exact and_congr_right (fun _ => Int.ofNat_inj)

private def choicePrefix (src : Nat → Tm) : Nat → Tm
  | 0 => .bool false
  | k + 1 => orL [choicePrefix src k, src k] 0

private def firstGuard (sel : Tm) (src : Nat → Tm) (i : Nat) : Tm :=
  impliesT (eqK sel i 0) (andL [src i, notT (choicePrefix src i) 0] 0) 0

private theorem firstGuard_spec (w : InputWorld) (src : Nat → Tm) (ok : Nat → Bool)
    (n i : Nat) (hi : i < n) (terms : ∀ k < n, RootSpec w (src k) (ok k = true))
    {sel : Tm} {j : Nat} (wanted : sel.eval w.σ closedEnv = .int j)
    (selW : TmWF w.I emptySlots 0 sel .int)
    : RootSpec w (firstGuard sel src i)
        (j = i → ok i = true ∧ ∀ k < i, ok k = false) := by
  have shape (k : Nat) (hk : k ≤ n) : RootSpec w (choicePrefix src k) (∃ h < k, ok h = true) := by
    induction k with
    | zero => exact ⟨.bool,by simp [choicePrefix]⟩
    | succ k ih =>
        have prev := ih (by omega)
        have this := terms k (by omega)
        have wf : TmWF w.I emptySlots 0 (choicePrefix src (k+1)) .bool :=
          wf_orL (by simp only [List.forall_mem_cons,List.not_mem_nil,false_implies,implies_true,and_true]; exact ⟨prev.1,this.1⟩)
        refine ⟨wf,?_⟩
        rw [actual_bool (wf.eval_hasSort _ _ w.typed (by intro i _ z; omega)),Value.bool.injEq]
        change ((orL _ 0).eval _ _).b = true ↔ _
        rw [eval_or]; simp only [List.any_cons,List.any_nil,Bool.or_false,Bool.or_eq_true]
        have conv (t : Tm) (P : Prop) (h : RootSpec w t P)
            : (t.eval w.σ closedEnv).b = true ↔ P := by
          have eq :=
            actual_bool (h.1.eval_hasSort w.σ closedEnv w.typed (by intro i _ z; omega))
          exact (iff_of_eq (Value.bool.injEq ..)).symm.trans
            ((iff_of_eq (congrArg (· = .bool true) eq)).symm.trans h.2)
        rw [conv _ _ prev,conv _ _ this]; grind only
  have history := shape i (Nat.le_of_lt hi)
  have mark := wf_eqK selW (i : Int)
  have before := wf_not history.1
  have ready := terms i hi
  have both : TmWF w.I emptySlots 0 (andL [src i,notT (choicePrefix src i) 0] 0) .bool :=
    wf_andL (by simp only [List.forall_mem_cons,List.not_mem_nil,false_implies,implies_true,and_true]; exact ⟨ready.1,before⟩)
  have wf := wf_implies mark both
  refine ⟨wf,?_⟩
  have typed {t : Tm} (hw : TmWF w.I emptySlots 0 t .bool) := hw.eval_hasSort w.σ closedEnv w.typed (by intro i _ z; omega)
  unfold firstGuard
  rw [actual_bool (typed wf),Value.bool.injEq,eval_implies,bool_neg_of_hasSort (typed mark), selected_index wanted]
  rw [eval_and]; simp only [List.all_cons,List.all_nil,Bool.and_true,eval_not,Value.b]
  have prev := history.2
  have enabled := ready.2
  cases a : (src i).eval w.σ closedEnv <;> cases b : (choicePrefix src i).eval w.σ closedEnv <;>
    have t₁ := typed ready.1 <;> have t₂ := typed history.1 <;> rw [a] at t₁ enabled <;> rw [b] at t₂ prev <;>
    first | contradiction | simp [Value.neg] <;> grind

private def sourceTrial (sel : Tm) (nodes : Array SNode) (k v : Nat) (i : Nat)
    (prior : Tm)
    : BuildM Tm := do
  let ok ← sourceTerm k v nodes[i]!
  require (← impliesT (← eqK sel i) (← andL [ok, ← notT prior])) "no committed source"
  orL [prior,ok]

private def firstSearch (sel : Tm) (nodes : Array SNode) (k v : Nat) : BuildM Tm := do
  let mut prior : Tm := .bool false
  for i in [:nodes.size] do
    prior ← sourceTrial sel nodes k v i prior
  return prior

private def sourceGuards (sel : Tm) (nodes : Array SNode) (k v : Nat) :=
  (List.range nodes.size).map
    (fun i => firstGuard sel (fun j => sourceTerm k v nodes[j]! 0) i)

private theorem firstSearch_eq (sel : Tm) (nodes : Array SNode) (k v : Nat) (p : Program)
    : (firstSearch sel nodes k v p 0).2
      = (seqList (sourceGuards sel nodes k v) (fun t => require t "no committed source") p
          0).2 := by
  let src (j : Nat) := sourceTerm k v nodes[j]! 0
  let run (m : Nat) : BuildM Tm := (List.range m).foldlM (fun prior i => sourceTrial sel nodes k v i prior) (.bool false)
  let emit (m : Nat) := seqList ((List.range m).map (firstGuard sel src)) (fun t => require t "no committed source")
  have characterize (m : Nat) :
      run m p 0 = (choicePrefix src m,(emit m p 0).2) := by
    induction m with
    | zero => rfl
    | succ m ih =>
        simp only [run,List.range_succ,List.foldlM_append,List.foldlM_cons,List.foldlM_nil,bind_pure]
        have step (x : BuildM Tm) (f : Tm → BuildM Tm)
            : (x >>= f) p 0 = f (x p 0).1 (x p 0).2 0 :=
          rfl
        rw [step]
        change sourceTrial _ _ _ _ _ (run m p 0).1 (run m p 0).2 0 = _
        rw [ih]
        simp [emit,seqList,List.range_succ,List.foldlM_append,choicePrefix,firstGuard,sourceTrial,src]
        rfl
  have eq : firstSearch sel nodes k v = run nodes.size := by
    unfold firstSearch run
    simp [Std.Legacy.Range.size,← List.range_eq_range']
  rw [eq,characterize]; rfl

private theorem takeLog_spec (w : InputWorld) {n l}
    (hl : LogEnc w.I emptySlots 0 w.σ closedEnv n l) (k : Nat)
    : LogEnc w.I emptySlots 0 w.σ closedEnv n (l.take (.int k) 0)
      ∧ decodeLog w.σ closedEnv n (l.take (.int k) 0)
        = (decodeLog w.σ closedEnv n l).take k := by
  have len := hl.length.2
  have lenS : num w.σ closedEnv l.len = ((decodeLog w.σ closedEnv n l).length : Int) := by simp [decodeLog,Int.toNat_of_nonneg len]
  have wf := wf_take hl.wf (k := .int k) .int
  have lengthEq : num w.σ closedEnv (l.take (.int k) 0).len = min (k : Int) (num w.σ closedEnv l.len) := take_len ..
  have le : (num w.σ closedEnv (l.take (.int k) 0).len).toNat = min k (decodeLog w.σ closedEnv n l).length := by rw [lengthEq,lenS]; omega
  have enc : LogEnc w.I emptySlots 0 w.σ closedEnv n (l.take (.int k) 0) :=
    ⟨wf,hl.offset,⟨wf.len.eval_hasSort _ _ w.typed (by intro i _ z; omega),by rw [lengthEq]; omega⟩,
      hl.sorted,fun i hi => hl.masked i (by rw [lengthEq] at hi; omega)⟩
  refine ⟨
    enc,
    List.ext_getElem
      (by
        simp only [decodeLog,List.length_map,List.length_range,List.length_take] at le ⊢; exact le)
      ?_
  ⟩
  intro i _ hi
  rw [List.getElem_take]; simp [decodeLog]
  rfl

private theorem log_from_values (w : InputWorld) {n a b}
    (wa : ListWF w.I emptySlots 0 (Ctx.entrySrts ⟨n⟩) a)
    (hb : LogEnc w.I emptySlots 0 w.σ closedEnv n b)
    (eq : listValues w.σ closedEnv a = listValues w.σ closedEnv b)
    : LogEnc w.I emptySlots 0 w.σ closedEnv n a
      ∧ decodeLog w.σ closedEnv n a = decodeLog w.σ closedEnv n b := by
  obtain ⟨arr,off,len⟩ := (by simpa only [listValues,Prod.mk.injEq] using eq :
    evalFields w.σ closedEnv a.arrs = evalFields w.σ closedEnv b.arrs ∧
    a.off.eval w.σ closedEnv = b.off.eval w.σ closedEnv ∧ a.len.eval w.σ closedEnv = b.len.eval w.σ closedEnv)
  have row (i : Int) : rowAt w.σ closedEnv a i = rowAt w.σ closedEnv b i := by simp only [rowAt,arr,off,num]
  refine ⟨⟨wa,?_,?_,?_,?_⟩,by simp only [decodeLog,num,len,row]⟩
  · simpa only [num,off] using hb.offset
  · simpa only [num,len] using hb.length
  · intro j hj; exact (wa.array hj).eval_hasSort _ _ w.typed (by intro i _ z; omega)
  · intro i hi; rw [row]; exact hb.masked _ (by simpa only [num,len] using hi)

def firstOK (ok : Nat → Bool) (j : Nat) := ok j = true ∧ ∀ i < j, ok i = false

private theorem first_range {n j : Nat} (hi : j < n) (ok : Nat → Bool)
    : (List.range n).find? ok = some j ↔ firstOK ok j := by
  rw [List.find?_eq_some_iff_getElem]
  simp [firstOK,hi]

private theorem sourceSearch_spec (w : InputWorld) (env : Env) (sys : Sys)
    (fields : StateFields w env.c.n sys) {sel : Tm} {j : Nat} (hj : j < sys.nodes.size)
    (wc : TmWF w.I emptySlots 0 sel .int) (hs : sel.eval w.σ closedEnv = .int j) {k : Nat}
    (nonempty : k ≠ 0) (v : Nat) (p : Program)
    : let q := (firstSearch sel sys.nodes k v p 0).2
      (CommandsWF w.I p → CommandsWF w.I q)
      ∧ q.inputs = p.inputs
      ∧ (Accepts q w.σ
          ↔ Accepts p w.σ
            ∧ firstOK
                (fun i =>
                  sourceReady k v (decodeNode w.σ closedEnv env.c.n sys.nodes[i]!))
                j) := by
  rw [firstSearch_eq]; dsimp only
  let ok (i : Nat) := sourceReady k v (decodeNode w.σ closedEnv env.c.n sys.nodes[i]!)
  let term (i : Nat) := sourceTerm k v sys.nodes[i]! 0
  let guards := sourceGuards sel sys.nodes k v
  have src (i : Nat) (hi : i < sys.nodes.size) : RootSpec w (term i) (ok i = true) := by
    obtain ⟨L,h⟩ := fields.2.1 i (fields.1 ▸ hi)
    exact sourceTerm_spec w h nonempty v
  have spec (i : Nat) (hi : i < sys.nodes.size) := firstGuard_spec w term ok _ i hi src hs wc
  have every (t : Tm) (ht : t ∈ guards) : TmWF w.I emptySlots 0 t .bool := by
    obtain ⟨i,hi,rfl⟩ := List.mem_map.mp ht
    exact (spec i (List.mem_range.mp hi)).1
  have frame (xs : List Tm) (p : Program) (h : ∀ t ∈ xs,TmWF w.I emptySlots 0 t .bool) :
      let out := (seqList xs (fun t => require t "no committed source") p 0).2
      (CommandsWF w.I p → CommandsWF w.I out) ∧ out.inputs = p.inputs := by
    induction xs generalizing p with
    | nil => exact ⟨id,rfl⟩
    | cons t xs ih =>
        have eq : seqList (t::xs) (fun t => require t "no committed source") =
            (require t "no committed source" >>= fun _ => seqList xs (fun t => require t "no committed source")) := by simp [seqList]
        rw [eq]
        have next :=
          ih (require t "no committed source" p 0).2 (fun t ht => h t (by simp [ht]))
        exact ⟨
          fun cmds => next.1 (require_wfAt cmds (h t (by simp)) _),
          next.2.trans (require_inputs ..)
        ⟩
  have law := asserts_list (σ := w.σ) (f := fun t => require t "no committed source") (P := fun t => t.eval w.σ closedEnv = .bool true)
    guards (fun t _ => asserts_require _ _ _) p
  refine ⟨
    (frame _ p every).1,(frame _ p every).2,
    law.trans (and_congr_right (fun _ => ?_))
  ⟩
  constructor
  · intro all
    exact (spec j hj).2.1 (all _ (List.mem_map.mpr ⟨_,List.mem_range.mpr hj,rfl⟩)) rfl
  · intro first t ht
    obtain ⟨i,hi,rfl⟩ := List.mem_map.mp ht
    apply (spec i (List.mem_range.mp hi)).2.2
    rintro rfl; exact first

private def chosenLog (nodes : Array SNode) (sel : Tm) (k : Nat) : GM SList := do
  Gen.mux (← nodes.mapM fun s => s.log.take (.int k)) sel

private theorem chosenLog_spec (w : InputWorld) (env : Env) (sys : Sys)
    (fields : StateFields w env.c.n sys) {sel : Tm} {j : Nat} (hj : j < sys.nodes.size)
    (wc : TmWF w.I emptySlots 0 sel .int) (hs : sel.eval w.σ closedEnv = .int j) (k : Nat)
    : let l := chosenLog sys.nodes sel k 0
      LogEnc w.I emptySlots 0 w.σ closedEnv env.c.n l
      ∧ decodeLog w.σ closedEnv env.c.n l
        = (decodeNode w.σ closedEnv env.c.n sys.nodes[j]).log.take k := by
  let vals : Array SList := sys.nodes.map (fun s => s.log.take (.int k) 0)
  have hidx : j < vals.size := by simpa [vals] using hj
  have candidates (i : Nat) (hi : i < vals.size) :
      LogEnc w.I emptySlots 0 w.σ closedEnv env.c.n vals[i] ∧ decodeLog w.σ closedEnv env.c.n vals[i] =
        (decodeNode w.σ closedEnv env.c.n sys.nodes[i]!).log.take k := by
    have ni : i < sys.nodes.size := by simpa [vals] using hi
    obtain ⟨_,h⟩ := fields.2.1 i (fields.1 ▸ ni)
    simpa [vals,getElem!_pos,ni,decodeNode] using takeLog_spec w h.log k
  have result := mux_spec vals sel 0 hidx (fun l => ListWF w.I emptySlots 0 (Ctx.entrySrts ⟨env.c.n⟩) l) (listValues w.σ closedEnv)
    (fun a mem => by obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem mem; exact (candidates i hi).1.wf)
    (by intro i hi a wa; have b := (candidates i hi).1.wf
        refine ⟨wf_mergeList (wf_eqK wc _) b wa,?_⟩
        rw [eval_mergeList w.σ closedEnv 0 _ _ _ (b.width.trans wa.width.symm),selected_index hs]; simp)
  have eq : chosenLog sys.nodes sel k 0 = chooseValue vals sel 0 := by simp [chosenLog,vals,chooseValue,reader_arrayMap]
  rw [eq]
  have out := log_from_values w result.1 (candidates j hidx).1 result.2
  exact ⟨out.1,by simpa [getElem!_pos,hj] using out.2.trans (candidates j hidx).2⟩

private theorem run_dm_loop {α β} (xs : List α) (start : β)
    (f : α → β → BuildM (ForInStep β)) (g : (a : α) → a ∈ xs → β → Gen.DM (ForInStep β))
    (same : ∀ a ha b, g a ha b = liftM (f a b))
    : forIn' xs start g = liftM (forIn xs start f) := by
  induction xs generalizing start with
  | nil => rfl
  | cons a xs ih =>
      rw [List.forIn'_cons,List.forIn_cons,same]
      have liftBind {A B : Type} (x : BuildM A) (f : A → BuildM B) :
          (liftM (x >>= f) : Gen.DM B) = (liftM x >>= fun a => liftM (f a)) := rfl
      rw [liftBind]
      congr 1; funext z; cases z with
      | done => rfl
      | yield b => exact ih b _ (fun x hx r => same x (List.mem_cons_of_mem _ hx) r)

private theorem run_search (nodes : Array SNode) (sel : Tm) (k v : Nat)
    : (forIn' [:nodes.size] (.bool false : Tm)
          (fun i (h : i ∈ [:nodes.size]) prior => do
            let s := nodes[i]
            let a ← liftM (le (.int k) s.ci)
            let b ← liftM (Gen.isSignatureAt s.log (.int k))
            let t ← liftM (Gen.termAt s.log (.int k))
            let q ← liftM (eqK t v)
            let ok ← liftM (andL [a,b,q])
            let chosen ← liftM (eqK sel i)
            let np ← liftM (notT prior)
            let valid ← liftM (andL [ok,np])
            let cond ← liftM (impliesT chosen valid)
            liftM (require cond "no committed source")
            let p ← liftM (orL [prior,ok])
            pure (.yield p))
        : Gen.DM Tm)
      = liftM (firstSearch sel nodes k v) := by
  unfold firstSearch
  have eta : (fun x : Tm => (pure x : BuildM Tm)) = pure := rfl
  simp only [eta,bind_pure,Std.Legacy.Range.forIn'_eq_forIn'_range',Std.Legacy.Range.forIn_eq_forIn_range']
  apply run_dm_loop
  intro i hi prior
  have lt : i < nodes.size := by simp [Std.Legacy.Range.size] at hi; omega
  rw [← getElem!_pos nodes i lt]
  rfl

@[no_expose]
def executeInit (env : Env) (sys : Sys) (self k view : Nat) : BuildM Sys := do
  return (← Gen.initFrom self k view env sys).2

private def chooseBackup (env : Env) (sys : Sys) (k view : Nat) : BuildM SList := do
  if k == 0 then
    require (.bool (view == 0)) "nonzero empty prefix view"
    literalLog env.c []
  else
    let sel ← Gen.choose sys.nodes.size
    let _ ← firstSearch sel sys.nodes k view
    chosenLog sys.nodes sel k

private theorem executeInit_eq (env : Env) (sys : Sys) (self k view : Nat) (p : Program)
    : let (log,q) := chooseBackup env sys k view p 0
      executeInit env sys self k view p 0
      = executeNode env sys self (fun st => Gen.initAsBackup st log) "initAsBackup" q
          0 := by
  unfold executeInit chooseBackup
  cases k with
  | zero => rfl
  | succ k =>
      have eq : Gen.initFrom self (k+1) view env sys p 0 = (do
          let sel ← liftM (Gen.choose sys.nodes.size)
          let _ ← liftM (firstSearch sel sys.nodes (k+1) view)
          let l ← liftM (chosenLog sys.nodes sel (k+1))
          Gen.runStep self (fun st => Gen.initAsBackup st l) "initAsBackup") env sys p 0 := by
        have sysRead {α} (f : Sys → Gen.DM α) :
            ((getThe Sys : Gen.DM Sys) >>= f) env sys p 0 = f sys env sys p 0 := rfl
        simp only [Gen.initFrom,run_read,sysRead,show ((k+1 == 0) = true) = False by simp,ite_false]
        simp only [run_search,dm_gm_map]
        rfl
      change (((Gen.initFrom self (k+1) view env sys p 0).1.2),(Gen.initFrom self (k+1) view env sys p 0).2) = _
      rw [eq]; rfl

private theorem guard_alloc_models {α} {m : BuildM α} {R P} (spec : GuardedAlloc m R P)
    (p : Program) (σ : Assignment) (ok : InputsOK (m p 0).2)
    (h : ProgramModels (m p 0).2 σ) (pre : R (actualWorld ok h false))
    : P (m p 0).1 (actualWorld ok h false) := by
  obtain ⟨xs,eq,_,post⟩ := spec p
  let w := actualWorld ok h false
  have load : xs.Loaded w p.inputs.size := loaded_checked eq
    (w := w) (show CheckedWorld w (m p 0).2 from ⟨fun i hi => by simp [w,actualWorld,inputSorts,hi,getElem?_pos],
      fun i hi => actual_fits ok h hi⟩) rfl
  exact (post w load pre).1

theorem GuardedAlloc.realize {α} {m : BuildM α} {P}
    (spec : GuardedAlloc m (fun _ => True) P) (p : Program) (wf : ProgramWF p)
    (ok : InputsOK p) (σ : Assignment) (model : Accepts p σ) (ok' : InputsOK (m p 0).2)
    : ∃ (τ : Assignment) (h : ProgramModels (m p 0).2 τ),
        (∀ i < p.inputs.size, τ i = σ i)
        ∧ (m p 0).2.falsified = none
        ∧ ProgramWF (m p 0).2
        ∧ P (m p 0).1 (actualWorld ok' h true) := by
  obtain ⟨xs,eq,fit,post⟩ := spec p
  let q := pushDecls p (xs.map Prod.fst).toArray
  let τ := seedAssignment p xs σ
  have old := seed_models wf ok model.2 xs fit
  have inp : (m p 0).2.inputs = q.inputs := eq
  have ins : InputsOK q := by intro i hi; have h := ok' i (inp ▸ hi); simpa only [inp] using h
  let w := actualWorld ins old true
  have load : xs.Loaded w p.inputs.size := loaded_block (q := q) rfl ins old true (fun _ _ hi => seed_fresh p xs σ hi)
  have eqI : inputSorts (m p 0).2 = inputSorts q := by funext i; simp [inputSorts,eq,q,pushDecls]
  have use := post w load trivial
  have hold := use.2.2.2 rfl (show CommandsHold w.σ p from ⟨model.1,old.2⟩)
  have cmd : CommandsWF w.I p := by
    intro c hc; exact wf_block wf xs c hc
  have hp : ProgramModels (m p 0).2 τ := by
    apply models_from_fits _ hold.2
    intro i hi
    have v := actual_fits ins old (i := i) (inp ▸ hi)
    change InputFits (m p 0).2.inputs[i] (τ i)
    simpa only [inp] using v
  refine ⟨τ,hp,fun _ hi => seed_old hi,hold.1,?_,?_⟩
  · intro c hc
    have a := use.2.1 cmd c hc
    change CmdWF (inputSorts q) c at a
    simpa only [eqI] using a
  · have eqW : actualWorld ok' hp true = w := InputWorld.ext eqI rfl rfl
    exact eqW ▸ use.1

/-! Packet count normalization for allocating a channel of a trimmed cut. -/

theorem trim_channel_capacity {s : Model.State} {n Q L} (bounded : StateWithin n Q L s)
    {gs : Array Replay.Group} {h : Replay.Header}
    (trimmed
      : (s.network.map chOf).Sublist
          ((Instructions gs).filterMap (receiveChannel h))) (ch : Channel)
    : (s.network.filter (fun m => chOf m == ch)).length
      ≤ min Q (((Instructions gs).filterMap (receiveChannel h)).count ch) := by
  rcases ch with ⟨a,b⟩
  apply Nat.le_min.mpr
  constructor
  · exact bounded.2.2.2 a b
  · have sub := (trimmed.filter (fun x => x == (a,b))).length_le
    simpa only [← List.countP_eq_length_filter, List.countP_map,List.count_eq_countP,Function.comp_def] using sub

theorem channel_decode_seeded {env ch msgs count init pool w}
    (block : ChannelBlock env ch msgs count init pool w) (fits : msgs.length ≤ count)
    (set : w.seeded = true)
    : init.toList.filterMap (decodeSlot w.σ closedEnv env.c.n)
      = msgs.map (fun m => (⟨ch.1,ch.2,m⟩ : Model.Envelope)) := by
  letI : Inhabited InitialSlot := ⟨⟨ch,.bool false,#[],#[]⟩⟩
  let envOf (m : Model.Node.Message) : Model.Envelope := ⟨ch.1,ch.2,m⟩
  have get (i : Nat) (hi : i < count) :
      decodeSlot w.σ closedEnv env.c.n init[i]! = (msgs[i]?.map envOf) := by
    obtain ⟨c,_,_,_,_,chosen⟩ := block.slot i hi
    have xi := block.initialSize ▸ hi
    unfold decodeSlot
    rw [getElem!_pos init i xi, c, (chosen set).1]
    by_cases inMsg : i < msgs.length
    · simp [inMsg, Value.b, (chosen set).2,messageAt,envOf]
    · simp [inMsg,Value.b]
  have positions : init.toList = (List.range count).map (fun i => init[i]!) := by
    apply List.ext_getElem (by simp [block.initialSize])
    intro i hi _; simp [getElem!_pos,show i < init.size by simpa using hi]
  rw [positions,List.filterMap_map]
  have items : ∀ i ∈ List.range count, (decodeSlot w.σ closedEnv env.c.n ∘ fun i => init[i]!) i = msgs[i]?.map envOf := by
    intro i hi; exact get i (List.mem_range.mp hi)
  have congr {α β} {f g : α → Option β} (ls : List α) (h : ∀ a ∈ ls,f a = g a) : ls.filterMap f = ls.filterMap g := by
    induction ls with
    | nil => rfl
    | cons a xs ih =>
        have tail := ih (fun a ha => h a (by simp [ha]))
        rw [List.filterMap_cons,List.filterMap_cons,h a (by simp),tail]
  rw [congr _ items]
  have result (k : Nat) : (List.range k).filterMap (fun i => msgs[i]?.map envOf) = (msgs.take k).map envOf := by
    induction k with
    | zero => simp
    | succ k ih =>
        rw [List.range_succ,List.filterMap_append,ih]
        by_cases hk : k < msgs.length
        · rw [List.take_succ_eq_append_getElem hk]
          simp only [getElem?_pos msgs k hk,List.filterMap_cons,List.filterMap_nil,
            Option.map_some,List.map_append,List.map_cons,List.map_nil]
        · rw [List.take_of_length_le (by omega : msgs.length ≤ k+1),List.take_of_length_le (Nat.le_of_not_gt hk)]
          simp [hk]
  rw [result,List.take_of_length_le fits]

private theorem run_initFirst (h : Replay.Header) (r : Replay.ReplayState) (self : Nat)
    (name : String) (id : h.nodeId name = .ok self) (k v : Nat) (o : Replay.Origin)
    (s : Model.Node.NodeState)
    (hit : ∃ source, r.state.nodes.find? (fun p => sourceReady k v p.2) = some (source,s))
    : Replay.runInstruction h r (.action (.initAsBackup name k v) o)
      = Replay.runInstruction h r
          (.action (.local name (.initAsBackup (s.log.take k))) o) := by
  obtain ⟨source,hit⟩ := hit
  have ok : Replay.initSource r k v = .ok s := by
    unfold Replay.initSource
    conv => lhs; pattern List.find? _ _; change r.state.nodes.find? (fun p => sourceReady k v p.2); rw [hit]
    rfl
  simp [Replay.runInstruction,id,ok,Bind.bind,Except.bind,Replay.Step.name]

private theorem prefix_of_source {s : Model.State} {i a} (mem : (i,a) ∈ s.nodes) {k v}
    (ok : sourceReady k v a = true)
    : Model.committedPrefixOf s (a.log.take k) = true := by
  have bound : k ≤ a.commitIndex := by simpa [sourceReady] using (Bool.and_eq_true_iff.mp (Bool.and_eq_true_iff.mp ok).1).1
  apply List.any_eq_true.mpr
  refine ⟨(i,a),mem,?_⟩
  change (decide ((a.log.take k).length ≤ a.commitIndex) && (a.log.take (a.log.take k).length == a.log.take k)) = true
  simp [List.length_take,Nat.le_trans (Nat.min_le_left ..) bound]

private theorem find_source {w env sys} {r : Replay.ReplayState} {k v j : Nat}
    (nodes : r.state.nodes = currentNodes w env sys) (within : j < env.c.n)
    (first
      : firstOK
          (fun i => sourceReady k v (decodeNode w.σ closedEnv env.c.n sys.nodes[i]!)) j)
    : r.state.nodes.find? (fun p => sourceReady k v p.2)
      = some (j,decodeNode w.σ closedEnv env.c.n sys.nodes[j]!) := by
  rw [nodes]
  unfold currentNodes cutNodes
  rw [List.find?_map]
  have hit := (first_range within _).2 first
  dsimp only [Function.comp_def]
  rw [hit]; rfl

private theorem backup_reference (h : Replay.Header) (r : Replay.ReplayState)
    (name : String) (self k v : Nat) (o : Replay.Origin)
    (id : h.nodeId name = .ok self) (me : Model.Node.NodeState)
    (lookup : CCF.MultiNodeTransitionSystem.nodeState r.state self = some me)
    : (Replay.runInstruction h r (.action (.initAsBackup name k v) o)).isOk = true
      ↔ ∃ pair,
          r.state.nodes.find? (fun p => sourceReady k v p.2) = some pair
          ∧ (Model.Node.initAsBackup me (pair.2.log.take k) {}).isSome = true := by
  let candidates := r.state.nodes.find? (fun p => sourceReady k v p.2)
  cases src : candidates with
  | none =>
      have no : (Replay.initSource r k v).isOk = false := by
        unfold Replay.initSource
        conv => lhs; pattern List.find? _ _; change candidates; rw [src]
        rfl
      have notFound := src
      change r.state.nodes.find? _ = none at notFound
      rw [notFound]; simp
      cases bad : Replay.initSource r k v with
      | ok found => rw [bad] at no; contradiction
      | error err => simp [Replay.runInstruction,id,Bind.bind,Except.bind,bad]; rfl
  | some z =>
      rcases z with ⟨i,s⟩
      change r.state.nodes.find? _ = some (i,s) at src
      have yes :=
        List.find?_some (p := fun p : Nat × Model.Node.NodeState => sourceReady k v p.2)
          src
      have incl := prefix_of_source (List.mem_of_find?_eq_some src) yes
      rw [run_initFirst h r self name id k v o s ⟨i,src⟩, src]
      simp only [Option.some.injEq,exists_eq_left']
      simp only [Replay.runInstruction,id]
      change (r.run _ (.local self (.initAsBackup (s.log.take k))) _).isOk = true ↔ _
      rw [run_exists,network_local]
      have yes : Model.committedPrefixOf {nodes := r.state.nodes} (s.log.take k) = true :=
        incl
      have here
          : CCF.MultiNodeTransitionSystem.nodeState
              ({nodes := r.state.nodes} : Model.State) self
            = some me :=
        lookup
      simp only [localEffects,yes,ite_true,effects,here,Bind.bind,Option.bind,Model.Node.step,Model.Node.act]
      cases Model.Node.initAsBackup me (s.log.take k) {} <;> simp [Pure.pure]

private def runBackup (env : Env) (sys : Sys) (self : Nat) (l : SList) :=
  executeNode env sys self (fun st => Gen.initAsBackup st l) "initAsBackup"

private def CorrectSource (r : Replay.ReplayState) (k v : Nat)
    (entries : List Model.Node.Entry) :=
  ∃ pair,
    r.state.nodes.find? (fun p => sourceReady k v p.2) = some pair
    ∧ entries = pair.2.log.take k

/-- Once the selected input (if needed) has chosen a source, the constraints
enforce the *first* eligible node in declared order, not merely some eligible
node with the same terminal signature. -/
private theorem backup_log_choice (w : InputWorld) (env : Env) (sys : Sys)
    (r : Replay.ReplayState) (fields : StateFields w env.c.n sys)
    (order : r.state.nodes = currentNodes w env sys) {k : Nat} (kn : k ≠ 0) (v : Nat)
    {sel : Tm} {j : Nat} (hj : j < sys.nodes.size) (wf : TmWF w.I emptySlots 0 sel .int)
    (val : sel.eval w.σ closedEnv = .int j) (p : Program)
    : let q := (firstSearch sel sys.nodes k v p 0).2
      let l := chosenLog sys.nodes sel k 0
      (CommandsWF w.I p → CommandsWF w.I q)
      ∧ LogEnc w.I emptySlots 0 w.σ closedEnv env.c.n l
      ∧ (Accepts q w.σ
          ↔ Accepts p w.σ
            ∧ firstOK
                (fun i =>
                  sourceReady k v (decodeNode w.σ closedEnv env.c.n sys.nodes[i]!))
                j)
      ∧ (Accepts q w.σ → CorrectSource r k v (decodeLog w.σ closedEnv env.c.n l)) := by
  have guard := sourceSearch_spec w env sys fields hj wf val kn v p
  have chosen := chosenLog_spec w env sys fields hj wf val k
  refine ⟨guard.1,chosen.1,guard.2.2,?_⟩
  intro ok
  have first := (guard.2.2.1 ok).2
  have selected := find_source order (fields.1 ▸ hj) first
  refine ⟨_,selected,?_⟩
  simpa only [getElem!_pos sys.nodes j hj] using chosen.2

private theorem source_unique {r k v xs} (source : CorrectSource r k v xs)
    (me : Model.Node.NodeState)
    : (Model.Node.initAsBackup me xs {}).isSome = true
      ↔ ∃ pair,
          r.state.nodes.find? (fun p => sourceReady k v p.2) = some pair
          ∧ (Model.Node.initAsBackup me (pair.2.log.take k) {}).isSome = true := by
  obtain ⟨pair,found,rfl⟩ := source
  simp [found]

private theorem zero_source {env sys w} {r : Replay.ReplayState}
    (order : r.state.nodes = currentNodes w env sys) {self : Nat} (hs : self < env.c.n)
    : CorrectSource r 0 0 [] := by
  have size : 0 < env.c.n := Nat.zero_lt_of_lt hs
  have ready (i : Nat) : sourceReady 0 0 (decodeNode w.σ closedEnv env.c.n sys.nodes[i]!) = true := rfl
  have first : firstOK (fun i => sourceReady 0 0 (decodeNode w.σ closedEnv env.c.n sys.nodes[i]!)) 0 :=
    ⟨ready 0,by intro i lt; omega⟩
  exact ⟨_,find_source order size first,rfl⟩

def InputWorld.Covers (w : InputWorld) (p : Program) :=
  (∀ i (hi : i < p.inputs.size),
    w.I i = some p.inputs[i].2 ∧ InputFits p.inputs[i] (w.σ i))

private theorem covers_checked {w p} (h : InputWorld.Covers w p) : CheckedWorld w p :=
  ⟨fun i hi => (h i hi).1,fun i hi => (h i hi).2⟩

private theorem choice_actual (w : InputWorld) (n : Nat) (nonzero : 0 < n) (p : Program)
    (covers : w.Covers (choice n p 0).2)
    : let (sel,q) := choice n p 0
      ∃ j < n,
        sel.eval w.σ closedEnv = .int j
        ∧ TmWF w.I emptySlots 0 sel .int
        ∧ (Accepts q w.σ ↔ Accepts p w.σ)
        ∧ (CommandsWF w.I p → CommandsWF w.I q) := by
  obtain ⟨xs,eq,_,post⟩ := choice_spec n 0 nonzero p
  let w' := {w with seeded := false}
  have h' : CheckedWorld w' (choice n p 0).2 := covers_checked covers
  have load : xs.Loaded w' p.inputs.size := loaded_checked (q := (choice n p 0).2) (congrArg Program.inputs eq) h' rfl
  obtain ⟨wf,j,ij,ev,_⟩ := post w' load
  have nf : (choice n p 0).2.falsified = p.falsified := by rw [eq]
  have cs : (choice n p 0).2.cmds = p.cmds := by rw [eq]
  refine ⟨j,ij,ev,wf,?_,?_⟩
  · have old := h'.prefix (p := p) (by rw [eq]; exact ⟨xs.map Prod.fst,by simp⟩)
    change Accepts (choice n p 0).2 w.σ ↔ Accepts p w.σ
    constructor
    · rintro ⟨ok,_,cmds⟩
      exact ⟨nf.symm.trans ok,models_from_fits old.fits (by simpa only [cs] using cmds)⟩
    · rintro ⟨ok,_,cmds⟩
      exact ⟨nf.trans ok,models_from_fits h'.fits (by simpa only [cs] using cmds)⟩
  · change CommandsWF w.I p → CommandsWF w.I (choice n p 0).2
    rw [eq]; exact fun h => h

def sourceSelection (env : Env) (sys : Sys) (w : InputWorld) (k v : Nat) (p : Program) :=
  if k = 0 then
    v = 0
  else
    let sel := (choice sys.nodes.size p 0).1
    firstOK (fun i => sourceReady k v (decodeNode w.σ closedEnv env.c.n sys.nodes[i]!))
      (num w.σ closedEnv sel).toNat

private theorem backupChoice_spec (spec : NodeModelSpecs) (env : Env) (sys : Sys)
    (w : InputWorld) (fields : StateFields w env.c.n sys) (r : Replay.ReplayState)
    (order : r.state.nodes = currentNodes w env sys) {self : Nat} (hs : self < env.c.n)
    (k v : Nat) (p : Program) (covers : k ≠ 0 → w.Covers (choice sys.nodes.size p 0).2)
    : let (l,q) := chooseBackup env sys k v p 0
      LogEnc w.I emptySlots 0 w.σ closedEnv env.c.n l
      ∧ (CommandsWF w.I p → CommandsWF w.I q)
      ∧ (Accepts q w.σ ↔ Accepts p w.σ ∧ sourceSelection env sys w k v p)
      ∧ (sourceSelection env sys w k v p
          → CorrectSource r k v (decodeLog w.σ closedEnv env.c.n l)) := by
  cases k with
  | zero =>
      have lit :=
        spec.literalLog (I := w.I) (B := emptySlots) (d := 0) (σ := w.σ) (e := closedEnv)
          (n := env.c.n) [] (by simp)
      refine ⟨lit.2,fun hf => require_wfAt hf .bool _,?_,?_⟩
      · change Accepts (require _ _ p 0).2 _ ↔ _
        rw [require_accepts_iff]; simp [sourceSelection]
      · intro selected
        change (if 0 = 0 then v = 0 else _) at selected
        have view : v = 0 := selected; subst v
        change CorrectSource r 0 0 (decodeLog w.σ closedEnv env.c.n (literalLog ⟨env.c.n⟩ [] 0))
        rw [lit.1]
        exact zero_source order hs
  | succ k =>
      have nk : k+1 ≠ 0 := Nat.succ_ne_zero _
      have size : 0 < sys.nodes.size := fields.1 ▸ Nat.zero_lt_of_lt hs
      have ⟨j,ij,eq,wf,accept,cmds⟩ := choice_actual w sys.nodes.size size p (covers nk)
      let sel := (choice sys.nodes.size p 0).1
      let mid := (choice sys.nodes.size p 0).2
      change sel.eval w.σ closedEnv = .int j at eq
      change TmWF w.I emptySlots 0 sel .int at wf
      have chosen := sourceSearch_spec w env sys fields ij wf eq nk v mid
      have log := chosenLog_spec w env sys fields ij wf eq (k+1)
      have selected : sourceSelection env sys w (k+1) v p ↔ firstOK
          (fun i => sourceReady (k+1) v (decodeNode w.σ closedEnv env.c.n sys.nodes[i]!)) j := by
        simp only [sourceSelection,nk,ite_false]
        change firstOK _ (num w.σ closedEnv sel).toNat ↔ _
        rw [num,eq]; rfl
      let l := chosenLog sys.nodes sel (k+1) 0
      let q := (firstSearch sel sys.nodes (k+1) v mid 0).2
      change LogEnc _ _ _ _ _ _ l ∧ (CommandsWF _ p → CommandsWF _ q) ∧ (Accepts q _ ↔ _) ∧ _
      refine ⟨log.1,chosen.1 ∘ cmds,chosen.2.2.trans (and_congr accept selected.symm),?_⟩
      intro pass
      have find := find_source order (fields.1 ▸ ij) (selected.1 pass)
      change CorrectSource r (k+1) v (decodeLog w.σ closedEnv env.c.n l)
      exact ⟨_,find,by simpa only [getElem!_pos sys.nodes j ij] using log.2⟩

/-- In a model, backup initialization accepts exactly when replay succeeds *and*
the auxiliary source choice denotes the first eligible node. This last conjunct
does not assume that eligible nodes have identical prefixes. -/
theorem initFrom_spec (spec : NodeModelSpecs) (env : Env) (sys : Sys) (w : InputWorld)
    (fields : StateFields w env.c.n sys) (r : Replay.ReplayState)
    (order : r.state.nodes = currentNodes w env sys) (self k v : Nat)
    (hs : self < env.c.n) (name : String) (id : env.header.nodeId name = .ok self)
    (o : Replay.Origin) (p : Program)
    (covers : k ≠ 0 → w.Covers (choice sys.nodes.size p 0).2)
    : let (result,q) := executeInit env sys self k v p 0
      (CommandsWF w.I p → CommandsWF w.I q)
      ∧ StateFields w env.c.n result
      ∧ (Accepts q w.σ
          ↔ Accepts p w.σ
            ∧ sourceSelection env sys w k v p
            ∧ (Replay.runInstruction env.header r
                (.action (.initAsBackup name k v) o)).isOk)
      ∧ (∀ j < env.c.n, j ≠ self → result.nodes[j]! = sys.nodes[j]!) := by
  let l : SList := (chooseBackup env sys k v p 0).1
  let pre : Program := (chooseBackup env sys k v p 0).2
  have ⟨le,emit,acc,source⟩ := backupChoice_spec spec env sys w fields r order hs k v p covers
  obtain ⟨L,st⟩ := fields.2.1 self hs
  let bound := max L (num w.σ closedEnv l.len).toNat
  have hi : num w.σ closedEnv l.len ≤ bound := by dsimp [bound]; omega
  have h := spec.initAsBackup st le (Nat.le_max_left L _) hi
  let step := fun st => Gen.initAsBackup st l
  have run := runStep_spec env sys self step "initAsBackup" pre w hs fields _ h
  have eq : executeInit env sys self k v p 0 = executeNode env sys self step "initAsBackup" pre 0 := executeInit_eq ..
  rw [eq]
  refine ⟨run.1 ∘ emit,run.2.1,?_,run.2.2.2.2.1⟩
  change Accepts (executeNode env sys self step "initAsBackup" pre 0).2 w.σ ↔ _
  apply run.2.2.1.trans
  change (Accepts pre w.σ ∧ _) ↔ _
  change Accepts pre w.σ ↔ Accepts p w.σ ∧ sourceSelection env sys w k v p at acc
  rw [acc,backup_reference env.header r name self k v o id _ (lookup_current w env sys order self hs)]
  constructor
  · rintro ⟨⟨old,chosen⟩,enabled⟩
    exact ⟨old,chosen,(source_unique (source chosen) _).1 enabled⟩
  · rintro ⟨old,chosen,enabled⟩
    exact ⟨⟨old,chosen⟩,(source_unique (source chosen) _).2 enabled⟩

/-! ## Initialization in the complete program -/

private theorem require_batch_wf {I} (xs : Array (Tm × String))
    (h : ∀ t ∈ xs,TmWF I emptySlots 0 t.1 .bool) {p : Program} (old : CommandsWF I p)
    : let m : BuildM Unit := do
        for (t,why) in xs do
          require t why
      CommandsWF I (m p 0).2 ∧ (m p 0).2.inputs = p.inputs := by
  have loop (ys : List (Tm × String)) (good : ∀ a ∈ ys,TmWF I emptySlots 0 a.1 .bool) (p : Program) (wf : CommandsWF I p) :
      let out := (seqList ys (fun a => require a.1 a.2) p 0).2
      CommandsWF I out ∧ out.inputs = p.inputs := by
    induction ys generalizing p with
    | nil => exact ⟨wf,rfl⟩
    | cons a ys ih =>
        have eq
            : seqList (a :: ys) (fun a => require a.1 a.2)
              = (require a.1 a.2 >>= fun _ => seqList ys (fun a => require a.1 a.2)) := by
          simp [seqList]
        rw [eq]
        have next :=
          ih (fun a ha => good a (by simp [ha])) (require a.1 a.2 p 0).2
            (require_wfAt wf (good a (by simp)) a.2)
        exact ⟨next.1,next.2.trans (require_inputs ..)⟩
  have out := loop xs.toList (by simpa using h) p old
  have f : (fun _ : Unit => (pure () : BuildM Unit)) = pure := by funext u; cases u; rfl
  simpa only [seqList,Array.forIn_toList,f,bind_pure] using out

private def idleNode : Model.Node.NodeState := Model.initialNodeState ∅ 0

private def idleCut (n : Nat) : Model.State :=
  {nodes := (List.range n).map fun i => (i,idleNode)}

private theorem idle_within (n Q L : Nat) : StateWithin n Q L (idleCut n) := by
  have node : NodeWithin n L idleNode := by
    simp [NodeWithin,idleNode,Model.initialNodeState,show (∅ : CCF.Finset Nat).min? = none from rfl]
  refine ⟨by simp [idleCut,List.map_map,Function.comp_def],?_,?_,?_⟩
  · intro p hp; obtain ⟨i,_,rfl⟩ := List.mem_map.mp hp; exact node
  · simp [idleCut]
  · simp [idleCut]

private theorem idle_check (n : Nat) (boot : CCF.Finset Nat)
    : InitInvariant.check boot (idleCut n) = .ok () := by
  have forAll {α} (ys : List α) (f : α → Unit → Except String (ForInStep Unit))
      (h : ∀ x ∈ ys, f x () = .ok (.yield ())) : forIn ys () f = .ok () := by
    induction ys with
    | nil => rfl
    | cons a ys ih =>
        rw [List.forIn_cons,h _ (by simp)]; exact ih (fun x hx => h x (by simp [hx]))
  have node (i : Nat) : InitInvariant.checkNode boot i idleNode = .ok () := rfl
  unfold InitInvariant.check
  apply bind_ok.mpr
  refine ⟨(),forAll _ _ ?_,rfl⟩
  rintro _ mem
  obtain ⟨i,_,rfl⟩ := List.mem_map.mp mem
  apply bind_ok.mpr; refine ⟨(),node _,?_⟩
  apply bind_ok.mpr; refine ⟨(),forAll _ _ ?_,rfl⟩
  rintro _ mem; obtain ⟨j,_,rfl⟩ := List.mem_map.mp mem
  dsimp only
  split <;> rfl

private def noGroups (env : Env) : BuildM Unit := do
  let (canon,initial) ← allocInitialNodes env
  if env.cfg.invariant then
    for (t,why)
        in ← InitInvariant.constrain env.c env.header.bootstrap (initial.map Prod.fst)
              canon.isSome do
      require t why

private theorem map_empty {α β} [BEq α] [Hashable α]
    : (∅ : Std.HashMap α β).toArray = #[] := by
  change (Std.HashMap.emptyWithCapacity 8 : Std.HashMap α β).toArray = #[]
  rw [← Std.HashMap.toArray_toList,Std.HashMap.toList_emptyWithCapacity]

private theorem sort_empty {α} (lt : α → α → Bool) : (#[] : Array α).qsort lt = #[] := by
  simp [Array.qsort]

private theorem build_noGroups (env : Env) (hn : 0 < env.c.n)
    : (build env #[]).1 = (noGroups env {} 0).2 := by
  have emp {α β : Type} {m : Type → Type} [Monad m] (b : β) (f : α → β → m (ForInStep β)) :
      forIn (#[] : Array α) b f = pure b := rfl
  unfold build noGroups allocInitialNodes
  let generate (canon : Option SList) : BuildM (Array (SNode × Array Tm)) :=
    (Array.range env.c.n).mapM fun _ => Gen.freshNode env canon
  have lift_table (canon : Option SList)
      : ((Array.range env.c.n).mapM (fun _ => liftM (Gen.freshNode env canon)) : Gen.DM _)
        = liftM (generate canon) := by
    have list {α β} (xs : List α) (f : α → BuildM β)
        : (xs.mapM (fun a => liftM (f a)) : Gen.DM _) = liftM (xs.mapM f) := by
      induction xs with
      | nil => rfl
      | cons a xs ih => rw [List.mapM_cons,List.mapM_cons,ih]; rfl
    unfold generate
    generalize Array.range env.c.n = xs
    rcases xs with ⟨ys⟩
    rw [List.mapM_toArray,List.mapM_toArray,list]; rfl
  have empFold {α β : Type} (xs : Array α) (f : β → α → BuildM β) (b : β)
      : (xs.foldlM (fun acc a => liftM (f acc a)) b : Gen.DM β)
        = liftM (xs.foldlM f b) := by
    rw [← Array.foldlM_toList,← Array.foldlM_toList]
    induction xs.toList generalizing b with
    | nil => rfl
    | cons a xs ih => rw [List.foldlM_cons,List.foldlM_cons]; simp only [ih]; rfl
  have hzero : (env.c.n == 0) = false := by simp; omega
  simp only [hzero,Bool.false_eq_true,ite_false,pure_bind]
  have eqGet (s : Sys) (p : Program) : (getThe Sys : Gen.DM Sys) env s p 0 = ((s,s),p) := rfl
  have eqMod (s : Sys) (p : Program) (f : Sys → Sys) : (modifyThe Sys f : Gen.DM Unit) env s p 0 = (((),f s),p) := rfl
  have eqPure {α : Type} (a : α) (s : Sys) (p : Program) : (pure a : Gen.DM α) env s p 0 = ((a,s),p) := rfl
  have emptySort {α : Type} : ((∅ : Std.HashMap Channel α).toArray.qsort (fun a b => Channel.lt a.1 b.1) 0 0) = #[] := by
    rw [map_empty]; exact sort_empty _
  by_cases shared : (env.cfg.invariant && decide (1 < env.c.n)) = true
  all_goals
    simp [shared,lift_table]
    simp only [ReaderT.run,StateT.run,empFold]
    rw [emptySort (α := Nat)]
    rw [emp (m := Gen.DM) (α := Channel × Nat) (β := Array InitialSlot) #[]]
    rw [eqMod,eqGet]
    dsimp only
    rw [eqPure]
    dsimp only
    have poolSize : ({} : Sys).pool.size = 0 := Std.HashMap.size_emptyWithCapacity
    rw [poolSize]
    rw [emptySort (α := Array Slot)]
    simp only [Array.foldlM_empty]
    cases env.cfg.invariant <;> rfl

private theorem nodeEqIdle {w : InputWorld} {n L st}
    (h : NodeEnc w.I emptySlots 0 w.σ closedEnv n L st)
    (eq : NodeStateEqOn n (decodeNode w.σ closedEnv n st) idleNode)
    : decodeNode w.σ closedEnv n st = idleNode := by
  have zeroes (xs : Array Tm) (len : xs.size = n) :
      (fun i => if i < n then decodePeer (evalFields w.σ closedEnv xs) i else 0) = decodePeer (evalFields w.σ closedEnv xs) := by
    funext i; split
    · rfl
    · rename_i out; simp [decodePeer,evalFields,len,out,getElem?_neg]
  unfold NodeStateEqOn at eq
  dsimp only [decodeNode] at eq
  rw [zeroes st.sent (h.peers _ (by simp)).1.1,zeroes st.mi (h.peers _ (by simp)).1.1] at eq
  simpa only [decodeNode,idleNode,Model.initialNodeState,ite_self] using eq

private theorem idle_nodes_table (n : Nat) (s : Nat → Model.Node.NodeState)
    (order : (idleCut n).nodes = (List.range n).map fun i => (i,s i))
    : ∀ i < n, s i = idleNode := by
  intro i hi
  have v := congrArg (·[i]?) order
  simpa [idleCut,hi,getElem?_pos]
    using (Option.some.inj
            (show some (i,s i) = some (i,idleNode) by simpa [idleCut,hi,getElem?_pos] using v.symm))

private def requireBatch (ts : Array (Tm × String)) : BuildM Unit := do
  for (t,why) in ts do
    require t why

private theorem requireBatch_eq (ts : Array (Tm × String))
    : requireBatch ts = seqList ts.toList (fun a => require a.1 a.2) := by
  have f : (fun _ : Unit => (pure () : BuildM Unit)) = pure := by funext u; cases u; rfl
  simp only [requireBatch,seqList,Array.forIn_toList,f,bind_pure]

private theorem requireBatch_inputs (ts : Array (Tm × String)) (p : Program)
    : (requireBatch ts p 0).2.inputs = p.inputs := by
  have loop (xs : List (Tm × String)) (ir : Program) : (seqList xs (fun x => require x.1 x.2) ir 0).2.inputs = ir.inputs := by
    induction xs generalizing ir with
    | nil => rfl
    | cons a xs ih =>
        simp only [seqList,List.forIn_cons] at *; exact (ih (require a.1 a.2 ir 0).2).trans (require_inputs ..)
  rw [requireBatch_eq]; exact loop ..

private theorem noGroups_alloc (spec : InvariantSpecs) (env : Env) (hn : 0 < env.c.n)
    (bootstrap : ∀ i ∈ env.header.bootstrap,i < env.c.n)
    : GuardedAlloc (noGroups env) (fun _ => True) (fun _ _ => True) := by
  let seed := idleCut env.c.n
  have nodes := initialNodes_spec env seed hn (idle_within env.c.n env.cfg.Q env.L) (fun _ => idle_check ..)
  unfold noGroups
  apply guarded_one nodes; rintro ⟨c,initial⟩
  by_cases on : env.cfg.invariant = true
  · simp only [on,ite_true]
    let xs := initial.map Prod.fst
    let terms : Array (Tm × String) := InitInvariant.constrain env.c env.header.bootstrap xs c.isSome 0
    have atI (i : Nat) : xs[i]! = initial[i]!.1 := by
      by_cases hi : i < initial.size
      · simp [xs,getElem!_pos,hi]
      · simp [xs,getElem!_neg,hi]; rfl
    have check (w : InputWorld) (v : InitialNodesOK env seed (c,initial) w) :
        clauses (fun t => TmWF w.I emptySlots 0 t .bool) terms := by
      apply spec.nodesWF
      intro i hi; rw [atI]; exact (v.2.1 i hi).1.wf
    have holds (w : InputWorld) (v : InitialNodesOK env seed (c,initial) w) (yes : w.seeded = true) :
        clauses (fun t => t.eval w.σ closedEnv = .bool true) terms := by
      obtain ⟨s,order,same⟩ := v.2.2.2 yes
      have idle (i : Nat) (hi : i < env.c.n) : decodeNode w.σ closedEnv env.c.n xs[i]! = idleNode := by
        rw [atI]; apply nodeEqIdle (v.2.1 i hi).1
        exact (idle_nodes_table _ _ order i hi) ▸ same i hi
      have eq : cutNodes w.σ closedEnv env.c.n (fun i => xs[i]!) = (idleCut env.c.n).nodes := by
        exact List.map_congr_left (fun i hi => congrArg (i,·) (idle i (List.mem_range.mp hi)))
      have valid := spec.nodesIff (I := w.I) (B := emptySlots) (d := 0) (σ := w.σ) (e := closedEnv)
        xs env.header.bootstrap c.isSome (fun i hi => by rw [atI]; exact (v.2.1 i hi).1) bootstrap
      have bits := (valid.2 (by rw [eq]; exact idle_check ..)).1
      intro pair hm
      have wf := check w v pair hm
      exact (actual_bool (wf.eval_hasSort w.σ closedEnv w.typed (by intro i _ z; omega))).trans (congrArg Value.bool (bits pair hm))
    intro p
    let m := requireBatch terms
    change ∃ ys : SeedBlock, (m p 0).2.inputs = _ ∧ _ ∧ _
    have inputEq : (m p 0).2.inputs = p.inputs := requireBatch_inputs terms p
    refine ⟨[],by simpa using inputEq,by simp,?_⟩
    intro w _ pre
    have hw := check w pre.1
    have predicate :
        CommandsHold w.σ (m p 0).2 ↔ CommandsHold w.σ p ∧ clauses (fun t => t.eval w.σ closedEnv = .bool true) terms := by
      have xs_eq (ys : List (Tm × String)) (p : Program) :
          CommandsHold w.σ (seqList ys (fun pair => require pair.1 pair.2) p 0).2 ↔
          CommandsHold w.σ p ∧ ∀ pair ∈ ys,pair.1.eval w.σ closedEnv = .bool true := by
        induction ys generalizing p with
        | nil => simp [seqList]; rfl
        | cons a ys ih =>
            have eq
                : seqList (a :: ys) (fun pair => require pair.1 pair.2)
                  = (require a.1 a.2
                      >>= fun _ => seqList ys (fun pair => require pair.1 pair.2)) := by
              simp [seqList]
            rw [eq]; change CommandsHold w.σ (seqList ys _ (require a.1 a.2 p 0).2 0).2 ↔ _
            rw [ih,require_cmds]; simp [and_assoc]
      exact (by
        simpa only [m,requireBatch_eq,clauses,Array.mem_toList_iff]
          using xs_eq terms.toList p)
    exact ⟨
      trivial,
      fun old => (require_batch_wf terms hw old).1,
      fun h => (predicate.1 h).1,
      fun yes h => predicate.2 ⟨h,holds w pre.1 yes⟩
    ⟩
  · simp only [on]; exact guarded_pure _ (fun _ _ => trivial)

theorem build_noGroups_model (spec : InvariantSpecs) (env : Env) (hn : 0 < env.c.n)
    (boot : ∀ i ∈ env.header.bootstrap,i < env.c.n)
    : let prog := (build env #[]).1
      ProgramWF prog
      ∧ InputsOK prog
      ∧ prog.falsified = none
      ∧ ∃ σ, ProgramModels prog σ := by
  have valid := build_inputsOK env #[]
  rw [build_noGroups env hn] at valid ⊢
  have init : ProgramWF {} := by simp [ProgramWF]
  have model : Accepts {} (fun _ => .int 0) := by simp [Accepts,ProgramModels]
  obtain ⟨σ,holds,_,nf,wf,_⟩ := (noGroups_alloc spec env hn boot).realize {} init (by simp [InputsOK]) _ model valid
  exact ⟨wf,valid,nf,σ,holds⟩

/-- The complete initialization path, including the shared log, has a model and
agrees with replay even when no instruction consumes or observes any node. -/
theorem build_exact_noGroups (spec : InvariantSpecs) (header : Replay.Header)
    (cfg : Config) (valid : validateInputs header #[] = .ok ())
    : let e := makeEnv header #[] cfg
      let p := (build e #[]).1
      (ProgramWF p ∧ InputsOK p)
      ∧ ((p.falsified = none ∧ ∃ σ, ProgramModels p σ)
          ↔ ∃ s,
              StateWithin header.declared.length cfg.Q e.L s
              ∧ (cfg.invariant = true → InitInvariant.check header.bootstrap s = .ok ())
              ∧ (Replay.replayFrom header {state := s} #[]).isOk) := by
  let e := makeEnv header #[] cfg
  have n : e.c.n = header.declared.length := rfl
  by_cases zero : header.declared = []
  · exact ⟨build_programWF_empty (env := e) (by rw [n,zero]; rfl) #[],build_exact_empty header cfg #[] zero⟩
  · have positive : 0 < e.c.n := by rw [n]; exact List.length_pos_iff.mpr zero
    obtain ⟨wf,ins,nf,sat⟩ := build_noGroups_model spec e positive (validateInputs_spec valid).1
    exact ⟨⟨wf,ins⟩,iff_of_true ⟨nf,sat⟩ ⟨idleCut e.c.n,idle_within ..,fun _ => idle_check ..,rfl⟩⟩

/-! ## Hidden payloads and delivery ambiguity -/

/-- This is the absolute-index fold in `deliver`, not an equality test on the
native packet. Two requests with the same native image can carry different entries. -/
def comparePayload (a b : SList) (prev last : Nat) : GM Tm :=
  foldAll (.int prev) (.int ((last : Int) - 1))
    fun k => do
      SSet.eqS (← a.arrs.mapM (select · k)) (← b.arrs.mapM (select · k))

theorem comparePayload_spec {w : InputWorld} {n a b}
    (ha : LogEnc w.I emptySlots 0 w.σ closedEnv n a)
    (hb : LogEnc w.I emptySlots 0 w.σ closedEnv n b) (prev last : Nat)
    (oa : num w.σ closedEnv a.off = prev) (ob : num w.σ closedEnv b.off = prev)
    (la : num w.σ closedEnv a.len = (last : Int) - prev)
    (lb : num w.σ closedEnv b.len = (last : Int) - prev)
    : TmWF w.I emptySlots 0 (comparePayload a b prev last 0) .bool
      ∧ ((comparePayload a b prev last 0).eval w.σ closedEnv = .bool true
          ↔ decodeLog w.σ closedEnv n a = decodeLog w.σ closedEnv n b) := by
  let key := boundVar 0 .int
  let slot (k : Int) := assign closedEnv 0 (.int k)
  let fields (l : SList) := l.arrs.mapM (select · key) 1
  have typed (k : Int) : HasSorts (slot k) (bind emptySlots 0 .int) 1 := by
    intro i s hi eq
    have z : i = 0 := by omega
    subst i
    cases Option.some.inj eq
    change ((assign closedEnv 0 (.int k)) 0).hasSort .int
    rw [assign_here]; trivial
  have fw (l : SList) (h : ListWF w.I emptySlots 0 (Ctx.entrySrts ⟨n⟩) l) :
      FieldsWF w.I (bind emptySlots 0 .int) 1 (Ctx.entrySrts ⟨n⟩) (fields l) := by
    let z := { l with off := .int 0 }
    have hz : ListWF w.I (bind emptySlots 0 .int) 1 (Ctx.entrySrts ⟨n⟩) z := ⟨.int,(under_list h).len,(under_list h).arrays⟩
    exact wf_get hz (wf_fresh .int)
  have term (k : Int) := eqRows (w := w) (typed k) (fw a ha.wf) (fw b hb.wf)
  have row (l : SList) (h : ListWF w.I emptySlots 0 (Ctx.entrySrts ⟨n⟩) l)
      (o : num w.σ closedEnv l.off = prev) (i : Nat) :
      evalFields w.σ (slot (prev+i)) (fields l) = rowAt w.σ closedEnv l i := by
    have ext := (Under.refl closedEnv 0).child (.int ((prev : Int)+i))
    have stable := h.arrays.eval_under w.σ closedEnv 0 ext
    change evalFields w.σ (slot ((prev : Int)+i)) l.arrs = _ at stable
    simp only [fields,reader_arrayMap,evalFields,Array.map_map,Function.comp_def,eval_select,key,
      eval_boundVar,slot,assign_here,int_i,rowAt,o]
    simpa only [evalFields,Array.map_map,Function.comp_def,slot] using congrArg (Array.map (fun v => v.atIdx ((prev : Int)+i))) stable
  have eqAt (i : Nat) :
      ((SSet.eqS (fields a) (fields b) 1).eval w.σ (slot ((prev : Int)+i))).b = true ↔
      rowAt w.σ closedEnv a i = rowAt w.σ closedEnv b i := by
    rw [← row a ha.wf oa i,← row b hb.wf ob i]
    exact (term _).2
  have length : ((last : Int)-1-prev+1).toNat = last-prev := by omega
  have sameLength : (num w.σ closedEnv a.len).toNat = last-prev ∧ (num w.σ closedEnv b.len).toNat = last-prev := by rw [la,lb]; omega
  refine ⟨wf_foldAll .int .int (term 0).1,?_⟩
  unfold comparePayload
  rw [eval_foldAll]
  simp only [eval_int,int_i,length,List.all_map,List.all_eq_true,List.mem_range,Function.comp_apply,reader_bind,Value.bool.injEq]
  change (∀ i < last-prev, ((SSet.eqS (fields a) (fields b) 1).eval w.σ (slot ((prev : Int)+i))).b = true) ↔ _
  simp only [eqAt]
  constructor
  · intro rows
    simp only [decodeLog,sameLength.1,sameLength.2]
    exact List.map_congr_left (fun i hi => congrArg (decodeEntry n) (rows i (List.mem_range.mp hi)))
  · intro eq i hi
    have cell := congrArg (·[i]?) eq
    have da : decodeEntry n (rowAt w.σ closedEnv a i) = decodeEntry n (rowAt w.σ closedEnv b i) := by
      simpa [decodeLog,sameLength.1,sameLength.2,hi] using cell
    exact (ha.masked i (sameLength.1 ▸ hi)).trans
      ((congrArg (entryFields n) da).trans (hb.masked i (sameLength.2 ▸ hi)).symm)

def payloadEntries : Model.Node.Message → List Model.Node.Entry
  | .appendEntriesRequest a => a.entries
  | _ => []

theorem payload_eq_iff (a b : Model.Node.Message)
    : a = b
      ↔ Replay.Packet.ofMessage a = Replay.Packet.ofMessage b
        ∧ payloadEntries a = payloadEntries b := by
  constructor
  · rintro rfl; exact ⟨rfl,rfl⟩
  · rintro ⟨image,es⟩
    cases a <;> cases b <;> try contradiction
    all_goals
      first
      | (rename_i x y; cases x; cases y; simp_all [Replay.Packet.ofMessage,Replay.Packet.ofMessage.vote,payloadEntries]; done)
      | (rename_i x y; cases x with | mk t u l => cases y with | mk t' u' l' => cases u <;> cases u' <;> simp_all [Replay.Packet.ofMessage]; done)
      | exact congrArg _ (Replay.Packet.ProposeRequestVote.mk.inj (Replay.Packet.proposeRequestVote.inj image))

def WireOrigin (w : InputWorld) (m : SMsg) :=
  num w.σ closedEnv m[M_TAG]! = TAG_AE → 0 < num w.σ closedEnv m[M_ENT_LEN]!
  → num w.σ closedEnv m[M_ENT_OFF]! = num w.σ closedEnv m[M_PREV]!

def SlotRep (w : InputWorld) (n : Nat) (s : Slot) :=
  TmWF w.I emptySlots 0 s.alive .bool
  ∧ (∃ L, MsgEnc w.I emptySlots 0 w.σ closedEnv n L s.msg)
  ∧ WireOrigin w s.msg
  ∧ ∀ p,
      s.packet = some p
      → Replay.Packet.ofMessage (decodeMessage w.σ closedEnv n s.msg) = p

def channelPayloads (w : InputWorld) (n : Nat) (slots : Array Slot) :=
  (slots.toList.filter (fun s => (s.alive.eval w.σ closedEnv).b)).map
    (fun s => decodeMessage w.σ closedEnv n s.msg)

def channelCandidates (slots : Array Slot) (p : Replay.Packet) :=
  slots.zipIdx.filter fun (s,_) => s.packet.all (· == p) && s.alive != .bool false

def slotReady (s : Slot) (p : Replay.Packet) : GM Tm := do
  let matchesPacket ← if s.packet.isSome then pure (.bool true) else matchesPacket s.msg p
  andL [s.alive,matchesPacket]

private theorem slotReady_spec {w : InputWorld} {n s} (rep : SlotRep w n s)
    (p : Replay.Packet) (filter : s.packet.all (· == p) = true)
    : RootSpec w (slotReady s p 0)
        ((s.alive.eval w.σ closedEnv).b = true
          ∧ Replay.Packet.ofMessage (decodeMessage w.σ closedEnv n s.msg) = p) := by
  obtain ⟨alive,⟨_,m⟩,origin,shown⟩ := rep
  obtain ⟨wp,matched⟩ := packetMatches_spec m p origin
  have mEq := (checkPacket_iff p (decodeMessage w.σ closedEnv n s.msg)).trans eq_comm
  let term := if s.packet.isSome then Tm.bool true else matchesPacket s.msg p 0
  have wf : TmWF w.I emptySlots 0 term .bool := by unfold term; split; exact .bool; exact wp
  have ok : (term.eval w.σ closedEnv).b = true ↔ Replay.Packet.ofMessage (decodeMessage w.σ closedEnv n s.msg) = p := by
    cases eq : s.packet with
    | none => exact (by simpa [term,eq] using matched.trans mEq)
    | some q =>
        have h : q = p := by simpa [eq] using filter
        simp [term,eq,shown q eq,h,Value.b]
  have actual : (slotReady s p 0) = andL [s.alive,term] 0 := by cases eq : s.packet <;> simp [slotReady,term,eq]
  rw [actual]
  have wt : TmWF w.I emptySlots 0 (andL [s.alive,term] 0) .bool := by
    apply wf_andL; simpa using And.intro alive wf
  refine ⟨wt,?_⟩
  rw [actual_bool (wt.eval_hasSort _ _ w.typed (by intro i _ z; omega)),Value.bool.injEq,eval_and]
  simp [ok]

private theorem ready_candidates {w : InputWorld} {n slots}
    (rep : ∀ s ∈ slots, SlotRep w n s) (p : Replay.Packet) (m : Model.Node.Message)
    : (m ∈ channelPayloads w n slots ∧ Replay.Packet.ofMessage m = p)
      ↔ ∃ s i,
          (s,i) ∈ channelCandidates slots p
          ∧ (slotReady s p 0).eval w.σ closedEnv = .bool true
          ∧ decodeMessage w.σ closedEnv n s.msg = m := by
  constructor
  · rintro ⟨mem,im⟩
    obtain ⟨s,h,eq⟩ := List.mem_map.mp mem
    obtain ⟨mem,live⟩ := List.mem_filter.mp h
    have hs := rep s (Array.mem_toList_iff.mp mem)
    have fil : s.packet.all (· == p) = true := by
      cases id : s.packet with
      | none => rfl
      | some q => simp [← hs.2.2.2 q id,eq,im]
    have alive : s.alive ≠ .bool false := by intro e; rw [e] at live; contradiction
    obtain ⟨i,hi,eqs⟩ := Array.getElem_of_mem (Array.mem_toList_iff.mp mem)
    refine ⟨
      s,
      i,
      Array.mem_filter.mpr
        ⟨
          Array.mk_mem_zipIdx_iff_getElem?.mpr (by simp [getElem?_pos,hi,eqs]),
          by simp [fil,alive]
        ⟩,
      (slotReady_spec hs p fil).2.2 ⟨live,(congrArg Replay.Packet.ofMessage eq).trans im⟩,
      eq
    ⟩
  · rintro ⟨s,i,mem,ready,rfl⟩
    obtain ⟨atSlot,filt⟩ := Array.mem_filter.mp mem
    have hs := Array.fst_mem_of_mem_zipIdx atSlot
    have fil : s.packet.all (· == p) = true := (Bool.and_eq_true_iff.mp filt).1
    obtain ⟨live,im⟩ := (slotReady_spec (rep s hs) p fil).2.1 ready
    exact ⟨List.mem_map.mpr ⟨s,List.mem_filter.mpr ⟨Array.mem_toList_iff.mpr hs,live⟩,rfl⟩,im⟩

/-- The receive-time channel contains every live envelope from that sender to that
target. Slot order may differ from network order; multiplicity is not discarded. -/
def ChannelRep (w : InputWorld) (n src dst : Nat) (r : Replay.ReplayState)
    (slots : Array Slot) :=
  (channelPayloads w n slots).Perm
    ((r.state.network.filter fun z => z.source == src && z.target == dst).map (·.payload))

theorem delivery_selection_iff {w : InputWorld} {n src dst slots r}
    (pool : ChannelRep w n src dst r slots) (rep : ∀ s ∈ slots, SlotRep w n s)
    (p : Replay.Packet) (m : Model.Node.Message)
    : selectWire r src dst p = .ok ⟨src,dst,m⟩
      ↔ (∃ s i,
          (s,i) ∈ channelCandidates slots p
          ∧ (slotReady s p 0).eval w.σ closedEnv = .bool true
          ∧ decodeMessage w.σ closedEnv n s.msg = m)
        ∧ (∀ s i,
            (s,i) ∈ channelCandidates slots p
            → (slotReady s p 0).eval w.σ closedEnv = .bool true
            → payloadEntries (decodeMessage w.σ closedEnv n s.msg)
              = payloadEntries m) := by
  have present (x : Model.Node.Message) : x ∈ channelPayloads w n slots ↔ (⟨src,dst,x⟩ : Model.Envelope) ∈ r.state.network := by
    rw [pool.mem_iff,List.mem_map]
    constructor
    · rintro ⟨⟨a,b,c⟩,mem,rfl⟩
      simp only [List.mem_filter,Bool.and_eq_true,beq_iff_eq] at mem
      obtain ⟨h,rfl,rfl⟩ := mem; exact h
    · intro h; exact ⟨_,List.mem_filter.mpr ⟨h,by simp⟩,rfl⟩
  rw [selectWire_iff,← ready_candidates rep]
  change (_ ∧ (_ ∧ _ ∧ _) ∧ _) ↔ _
  constructor
  · rintro ⟨h,⟨_,_,image⟩,unique⟩
    refine ⟨⟨(present m).2 h,image⟩,?_⟩
    intro s i mem ready
    obtain ⟨enabled,same⟩ := (ready_candidates rep p _).2 ⟨s,i,mem,ready,rfl⟩
    exact congrArg (fun z : Model.Envelope => payloadEntries z.payload)
      (unique _ ((present _).1 enabled) ⟨rfl,rfl,same⟩)
  · rintro ⟨⟨h,image⟩,unique⟩
    refine ⟨(present m).1 h,⟨rfl,rfl,image⟩,?_⟩
    rintro ⟨a,b,c⟩ mem ⟨rfl,rfl,wire⟩
    obtain ⟨s,i,mem,ready,eq⟩ := (ready_candidates rep p c).1 ⟨(present c).2 mem,wire⟩
    exact congrArg (fun x => (⟨a,b,x⟩ : Model.Envelope)) ((payload_eq_iff _ _).2 ⟨wire.trans image.symm,eq ▸ unique s i mem ready⟩)

@[no_expose]
def executeDelivery (env : Env) (sys : Sys) (src dst : Nat) (p : Replay.Packet)
    : BuildM Sys := do
  return (← Gen.deliver src dst p env sys).2

/-- Dead or statically mismatching slots can be skipped before any selector
allocation. This also covers a channel that never had an initial slot. -/
theorem deliver_noCandidates (w : InputWorld) (env : Env) (sys : Sys)
    (r : Replay.ReplayState) (src dst : Nat) (source target : String) (p : Replay.Packet)
    (o : Replay.Origin) (ir : Program) (ids : env.header.nodeId source = .ok src)
    (idt : env.header.nodeId target = .ok dst)
    (pool : ChannelRep w env.c.n src dst r (sys.pool.getD (src,dst) #[]))
    (reps : ∀ s ∈ sys.pool.getD (src,dst) #[], SlotRep w env.c.n s)
    (empty : (channelCandidates (sys.pool.getD (src,dst) #[]) p).isEmpty)
    : executeDelivery env sys src dst p ir 0 = (sys,(falsify "no pending packet" ir 0).2)
      ∧ (Replay.runInstruction env.header r (.action (.receive source target p) o)).isOk
        = false := by
  have no : ∀ x, selectWire r src dst p ≠ .ok x := by
    rintro ⟨a,b,m⟩ yes
    obtain ⟨_,⟨rfl,rfl,_⟩,_⟩ := (selectWire_iff ..).1 yes
    obtain ⟨⟨s,i,mem,_,_⟩,_⟩ := (delivery_selection_iff pool reps p m).1 yes
    rw [Array.isEmpty_iff.mp empty] at mem
    simp at mem
  constructor
  · let failed : Gen.DM Unit := do falsify "no pending packet"; return
    have shape : ∃ rest : Gen.DM Unit, Gen.deliver src dst p env sys ir 0 =
        (if (channelCandidates (sys.pool.getD (src,dst) #[]) p).isEmpty then failed else rest) env sys ir 0 := by
      refine ⟨_,rfl⟩
    obtain ⟨rest,eq⟩ := shape
    simp only [empty,ite_true] at eq
    exact congrArg (fun z : (Unit × Sys) × Program => (z.1.2,z.2)) eq
  · cases h : Replay.selectPacket r src dst p with
    | error err =>
        simp [Replay.runInstruction,ids,idt,h,Bind.bind,Except.bind,Except.isOk,Except.toBool]
    | ok x => exact False.elim (no _ h)

/-! ## Send selectors and multiplicity guards -/

private abbrev Queue := Array (Tm × Nat × SMsg)
private abbrev Picks := Array Slot × Array Tm

private def distinctPicks (sel : Tm) (picks : Array Tm) : BuildM Unit := do
  for prev in picks do
    require (← neT sel prev) "send used twice"

@[no_expose]
def pickSend (qs : Array (Tm × Nat × SMsg)) (acc : Array Slot × Array Tm)
    (p : Replay.Packet)
    : BuildM (Array Slot × Array Tm) := do
  let sel ← Gen.choose qs.size
  distinctPicks sel acc.2
  let msg ← Gen.mux (qs.map (·.2.2)) sel
  require (← Gen.packetMatches msg p) "send packet mismatch"
  return (acc.1.push ⟨msg,.bool true,some p⟩,acc.2.push sel)

private def wireGuards (qs : Queue) (picks : Array Tm) : Gen.DM Unit := do
  for h : i in [:qs.size] do
    let used ← orL (← picks.toList.mapM fun t => liftM (eqK t i))
    require (← eqT qs[i].1 used) "send multiplicity"

private def pickSendDM (qs : Queue) (p : Replay.Packet) (acc : Picks)
    : Gen.DM (ForInStep Picks) := do
  let sel ← Gen.choose qs.size
  for prev in acc.2 do
    require (← neT sel prev) "send used twice"
  let msg ← Gen.mux (qs.map (·.2.2)) sel
  require (← Gen.packetMatches msg p) "send packet mismatch"
  return .yield (acc.1.push ⟨msg,.bool true,some p⟩,acc.2.push sel)

private def sendChannel (actor : Nat) (expected : List (Nat × Replay.Packet))
    (queued : Queue) (dst : Nat) (_ : Option Unit × Unit)
    : Gen.DM (ForInStep (Option Unit × Unit)) := do
  let ps := expected.filterMap fun (d,p) => if d == dst then some p else none
  let qs := queued.filter fun (_,d,_) => d == dst
  if qs.size < ps.length then
    falsify "native send not queued"
    return .done (some (),())
  let slots := (← getThe Sys).pool.getD (actor,dst) #[]
  let (slots,picks) ← forIn ps (slots,#[]) (fun p st => pickSendDM qs p st)
  wireGuards qs picks
  Gen.setPool (actor,dst) slots
  return .yield (none,())

private def sendStage (actor : Nat) (sends : List Replay.NativeSend) : Gen.DM Unit := do
  let expected ← sends.mapM fun s => do return (← Gen.nodeId s.target,s.packet)
  let queued := (← getThe Sys).queued
  let state ←
    forIn (← read).c.nodes (none,())
      (fun dst st => sendChannel actor expected queued dst st)
  match state.1 with
  | some x => pure x
  | none => modifyThe Sys fun s => {s with queued := #[]}

private theorem sendStage_eq (actor : Nat) (sends : List Replay.NativeSend)
    : Gen.observeSends actor sends = sendStage actor sends := by
  simp only [Gen.observeSends,sendStage,sendChannel,pickSendDM,wireGuards,bind_assoc,pure_bind]
  have bind₂ {α β : Type} {x y : Gen.DM α} {f g : α → Gen.DM β} (h : x = y) (k : ∀ a, f a = g a) :
      (x >>= f) = (y >>= g) := h ▸ congrArg (Bind.bind x) (funext k)
  repeat' (apply bind₂ rfl; intro)
  split <;> rename_i eq <;> rw [eq]

private theorem distinctPicks_spec (w : InputWorld) (p : Program) (ts : Array Tm)
    (sel : Tm) (ws : TmWF w.I emptySlots 0 sel .int)
    (wt : ∀ t ∈ ts, TmWF w.I emptySlots 0 t .int)
    : let q := (distinctPicks sel ts p 0).2
      (CommandsWF w.I p → CommandsWF w.I q)
      ∧ q.inputs = p.inputs
      ∧ (Accepts q w.σ
          ↔ Accepts p w.σ ∧ ∀ t ∈ ts, sel.eval w.σ closedEnv ≠ t.eval w.σ closedEnv) := by
  let roots := ts.map (fun t => (neT sel t 0,"send used twice"))
  have emit : (distinctPicks sel ts p 0).2 = (requireBatch roots p 0).2 := by
    let go (xs : List Tm) := seqList xs (fun t => do require (← neT sel t) "send used twice")
    have eq (xs : List Tm) (p : Program) : (go xs p 0).2 =
        (seqList (xs.map (fun t => (neT sel t 0,"send used twice"))) (fun a => require a.1 a.2) p 0).2 := by
      induction xs generalizing p with
      | nil => rfl
      | cons t xs ih =>
          simp only [go,seqList,List.forIn_cons,List.map_cons] at *
          exact ih (require (neT sel t 0) "send used twice" p 0).2
    have f : (fun _ : Unit => (pure () : BuildM Unit)) = pure := by funext u; cases u; rfl
    have h := eq ts.toList p
    simp only [distinctPicks,go,requireBatch_eq,roots,Array.toList_map,seqList,Array.forIn_toList,f,bind_pure,bind_assoc] at h ⊢
    exact h
  have wf : clauses (fun t => TmWF w.I emptySlots 0 t .bool) roots := by
    intro a ha; obtain ⟨t,mt,rfl⟩ := Array.mem_map.mp ha; exact wf_ne (.inl rfl) ws (wt t mt)
  have sorted {t : Tm} (h : TmWF w.I emptySlots 0 t .int) := h.eval_hasSort w.σ closedEnv w.typed (by intro i _ z; omega)
  have sem : clauses (fun t => t.eval w.σ closedEnv = .bool true) roots ↔ ∀ t ∈ ts, sel.eval w.σ closedEnv ≠ t.eval w.σ closedEnv := by
    simp only [clauses,roots,Array.forall_mem_map,eval_ne,Value.bool.injEq,Bool.not_eq_true',Bool.eq_false_iff]
    exact forall_congr' fun t => imp_congr_right (fun mem => not_congr (scalar_eq_iff (.inl rfl) (sorted ws) (sorted (wt t mem))))
  dsimp only; rw [emit]
  have frame := require_batch_wf (p := p) roots wf
  have law := require_clauses_iff roots p w.σ
  exact ⟨
    fun old => (frame old).1,
    requireBatch_inputs roots p,
    law.trans (and_congr_right (fun _ => sem))
  ⟩

private theorem pickSendDM_eq (qs : Queue) (p : Replay.Packet) (acc : Picks)
    : pickSendDM qs p acc
      = (fun a => ForInStep.yield a) <$> (liftM (pickSend qs acc p) : Gen.DM Picks) := by
  have loops (sel : Tm) (ts : Array Tm) :
      (do for t in ts do require (← neT sel t) "send used twice" : Gen.DM Unit) = liftM (distinctPicks sel ts) := by
    let b (t : Tm) : BuildM Unit := do require (← neT sel t) "send used twice"
    have go (xs : List Tm) :
        (forIn xs () (fun t _ => do
          let k ← liftM (neT sel t); liftM (require k "send used twice"); pure (.yield ())) : Gen.DM Unit) =
          liftM (seqList xs b) := by
      induction xs with
      | nil => rfl
      | cons t xs ih =>
          simp only [seqList,List.forIn_cons,bind_assoc,pure_bind] at *
          change (do
            let k ← liftM (neT sel t); liftM (require k "send used twice"); forIn xs () _ : Gen.DM Unit) = _
          rw [ih]; rfl
    have f {m : Type → Type} [Monad m] : (fun _ : Unit => (pure () : m Unit)) = pure := by funext u; cases u; rfl
    have h := go ts.toList
    simp only [seqList,b,distinctPicks,Array.forIn_toList,f,bind_pure,bind_assoc] at h ⊢
    exact h
  have eq (sel : Tm) : (forIn acc.2 PUnit.unit (fun prev _ => do
        let k ← liftM (neT sel prev); liftM (require k "send used twice"); pure (.yield PUnit.unit)) : Gen.DM Unit) =
        liftM (distinctPicks sel acc.2) := by
    have f : (fun _ : Unit => (pure () : Gen.DM Unit)) = pure := by funext u; cases u; rfl
    simpa only [f,bind_pure] using loops sel acc.2
  unfold pickSendDM
  simp only [eq]
  rfl

theorem selected_send_spec (w : InputWorld) {n : Nat} (qs : Array (Tm × Nat × SMsg))
    (acc : Array Slot × Array Tm) (p : Replay.Packet) (ir : Program) (j : Nat)
    (hj : j < qs.size)
    (msgs
      : ∀ a ∈ qs,
          (∃ L, MsgEnc w.I emptySlots 0 w.σ closedEnv n L a.2.2) ∧ WireOrigin w a.2.2)
    (picks : ∀ t ∈ acc.2, TmWF w.I emptySlots 0 t .int)
    (swf : TmWF w.I emptySlots 0 (choice qs.size ir 0).1 .int)
    (index : (choice qs.size ir 0).1.eval w.σ closedEnv = .int j)
    : let (sel,q) := choice qs.size ir 0
      let (result,out) := pickSend qs acc p ir 0
      (CommandsWF w.I q → CommandsWF w.I out)
      ∧ out.inputs = q.inputs
      ∧ (Accepts out w.σ
          ↔ Accepts q w.σ
            ∧ (∀ t ∈ acc.2, t.eval w.σ closedEnv ≠ .int j)
            ∧ Replay.Packet.ofMessage (decodeMessage w.σ closedEnv n qs[j].2.2) = p)
      ∧ ∃ msg,
          result = (acc.1.push ⟨msg,.bool true,some p⟩,acc.2.push sel)
          ∧ (∃ L, MsgEnc w.I emptySlots 0 w.σ closedEnv n L msg)
          ∧ WireOrigin w msg
          ∧ decodeMessage w.σ closedEnv n msg
            = decodeMessage w.σ closedEnv n qs[j].2.2 := by
  let sel := (choice qs.size ir 0).1
  let pre := (choice qs.size ir 0).2
  let post := (distinctPicks sel acc.2 pre 0).2
  let arr := qs.map (·.2.2)
  let m : SMsg := chooseValue arr sel 0
  have hj' : j < arr.size := by simpa [arr] using hj
  have ⟨wf,values⟩ := mux_message_spec (n := n) w arr hj' swf index (fun a ha => by
    obtain ⟨s,hs,rfl⟩ := Array.mem_map.mp ha; exact (msgs s hs).1)
  have eq : evalFields w.σ closedEnv m = evalFields w.σ closedEnv qs[j].2.2 := by simpa [arr,m] using values
  obtain ⟨bound,enc⟩ := (msgs qs[j] (Array.getElem_mem ..)).1
  obtain ⟨em,dm⟩ := msg_from_values enc wf eq
  have same (i : Nat) : num w.σ closedEnv m[i]! = num w.σ closedEnv qs[j].2.2[i]! := by
    exact congrArg Value.i (by simpa only [evalFields_getBang] using congrArg (fun vs : Array Value => vs[i]!) eq)
  have origin : WireOrigin w m := by
    unfold WireOrigin; simp only [same]; exact (msgs qs[j] (Array.getElem_mem ..)).2
  obtain ⟨wmatch,yes⟩ := packetMatches_spec em p origin
  have guard : (matchesPacket m p 0).eval w.σ closedEnv = .bool true ↔ Replay.Packet.ofMessage (decodeMessage w.σ closedEnv n qs[j].2.2) = p := by
    rw [actual_bool (wmatch.eval_hasSort _ _ w.typed (by intro i _ z; omega)),Value.bool.injEq,yes]
    rw [checkWire,checkPacket_iff,dm,eq_comm]
  have shape : pickSend qs acc p ir 0 =
      ((acc.1.push ⟨m,.bool true,some p⟩,acc.2.push sel),(require (matchesPacket m p 0) "send packet mismatch" post 0).2) := rfl
  rw [shape]
  have f := distinctPicks_spec w pre acc.2 sel swf picks
  refine ⟨
    fun old => require_wfAt (f.1 old) wmatch _,(require_inputs ..).trans f.2.1,?_,
    m,
    rfl,
    ⟨bound,em⟩,
    origin,
    dm
  ⟩
  rw [require_accepts_iff,guard,f.2.2,and_assoc]
  exact and_congr_right
    (fun _ =>
      and_congr_left
        (fun _ =>
          forall_congr'
            (fun t =>
              imp_congr_right
                (fun _ => by
                  rw [show sel.eval w.σ closedEnv = .int j from index,ne_comm]))))

def sendMultiplicity (alive : Tm) (ts : Array Tm) (i : Nat) : GM Tm := do
  let used ← orL (← ts.toList.mapM (eqK · i))
  eqT alive used

theorem sendMultiplicity_spec (w : InputWorld) (alive : Tm) (ts : Array Tm) (i : Nat)
    (wa : TmWF w.I emptySlots 0 alive .bool) (wt : ∀ t ∈ ts, TmWF w.I emptySlots 0 t .int)
    : TmWF w.I emptySlots 0 (sendMultiplicity alive ts i 0) .bool
      ∧ ((sendMultiplicity alive ts i 0).eval w.σ closedEnv = .bool true
          ↔ ((alive.eval w.σ closedEnv).b = true
              ↔ ∃ t ∈ ts, t.eval w.σ closedEnv = .int i)) := by
  let roots : List Tm := ts.toList.map (fun t => eqK t i 0)
  let used : Tm := orL roots 0
  have wu : TmWF w.I emptySlots 0 used .bool := wf_orL (by
    intro a ha; obtain ⟨t,mt,rfl⟩ := List.mem_map.mp ha; exact wf_eqK (wt t (Array.mem_toList_iff.mp mt)) _)
  have eq : sendMultiplicity alive ts i 0 = eqT alive used 0 := by simp [sendMultiplicity,used,roots]
  have cast {t : Tm} {s : Srt} (h : TmWF w.I emptySlots 0 t s) := h.eval_hasSort w.σ closedEnv w.typed (by intro i _ z; omega)
  have yes : (used.eval w.σ closedEnv).b = true ↔ ∃ t ∈ ts, t.eval w.σ closedEnv = .int i := by
    change ((orL roots 0).eval w.σ closedEnv).b = true ↔ _
    rw [eval_or]
    simp only [roots,List.any_map,List.any_eq_true,Function.comp_apply,eval_eqK,Value.b,Array.mem_toList_iff]
    exact exists_congr fun t => and_congr_right (fun mem => scalar_eq_iff (y := .int i) (.inl rfl) (cast (wt t mem)) trivial)
  rw [eq]
  refine ⟨wf_eq (.inr rfl) wa wu,?_⟩
  rw [eval_eq,Value.bool.injEq,scalar_eq_iff (.inr rfl) (cast wa) (cast wu)]
  rw [actual_bool (cast wa),actual_bool (cast wu),Value.bool.injEq]
  rw [Bool.eq_iff_iff,← yes]; rfl

private def emitMultiplicity (qs : Queue) (ts : Array Tm) : BuildM Unit := do
  for i in [:qs.size] do
    require (← sendMultiplicity qs[i]!.1 ts i) "send multiplicity"

private theorem wireGuards_eq (qs : Queue) (ts : Array Tm)
    : wireGuards qs ts = liftM (emitMultiplicity qs ts) := by
  have lmap {α β} (ys : List α) (f : α → GM β) :
      ys.mapM (fun x => liftM (f x) : α → Gen.DM β) = liftM (ys.mapM f) := by
    induction ys with
    | nil => rfl
    | cons a ys ih => rw [List.mapM_cons,List.mapM_cons,ih]; rfl
  have eta {m : Type → Type} [Monad m] : (fun _ : Unit => (pure () : m Unit)) = pure := by funext u; cases u; rfl
  simp only [wireGuards,emitMultiplicity,eta,bind_pure,Std.Legacy.Range.forIn'_eq_forIn'_range',Std.Legacy.Range.forIn_eq_forIn_range']
  apply run_dm_loop
  intro i hi _
  have lt : i < qs.size := by simp [Std.Legacy.Range.size] at hi; omega
  rw [← getElem!_pos qs i lt,lmap]
  rfl

theorem sendMultiplicity_batch (w : InputWorld) (qs : Array (Tm × Nat × SMsg))
    (ts : Array Tm) (p : Program) (wt : ∀ t ∈ ts, TmWF w.I emptySlots 0 t .int)
    (wq : ∀ q ∈ qs, TmWF w.I emptySlots 0 q.1 .bool)
    : let m : BuildM Unit := do
        for i in [:qs.size] do
          require (← sendMultiplicity qs[i]!.1 ts i) "send multiplicity"
      let out := (m p 0).2
      (CommandsWF w.I p → CommandsWF w.I out)
      ∧ out.inputs = p.inputs
      ∧ (Accepts out w.σ
          ↔ Accepts p w.σ
            ∧ (∀ i < qs.size,
                ((qs[i]!.1.eval w.σ closedEnv).b = true
                  ↔ ∃ t ∈ ts, t.eval w.σ closedEnv = .int i))) := by
  let step (i : Nat) : BuildM Unit := do require (← sendMultiplicity qs[i]!.1 ts i) "send multiplicity"
  let term (i : Nat) := sendMultiplicity qs[i]!.1 ts i 0
  let condition (i : Nat) := (qs[i]!.1.eval w.σ closedEnv).b = true ↔ ∃ t ∈ ts, t.eval w.σ closedEnv = .int i
  have spec (i : Nat) (hi : i < qs.size) := sendMultiplicity_spec w qs[i]!.1 ts i
    (wq _ (by rw [getElem!_pos qs i hi]; exact Array.getElem_mem ..)) wt
  have batch (is : List Nat) (valid : ∀ i ∈ is, i < qs.size) (p : Program) :
      let out := (seqList is step p 0).2
      (CommandsWF w.I p → CommandsWF w.I out) ∧ out.inputs = p.inputs ∧
        (Accepts out w.σ ↔ Accepts p w.σ ∧ ∀ i ∈ is, condition i) := by
    induction is generalizing p with
    | nil => exact ⟨id,rfl,by simp [seqList]; rfl⟩
    | cons i is ih =>
        have emit : seqList (i :: is) step = (step i >>= fun _ => seqList is step) := by
          simp [seqList]
        have hi := valid i (by simp)
        let q := (require (term i) "send multiplicity" p 0).2
        have after := ih (fun j hj => valid j (by simp [hj])) q
        have next : (step i p 0).2 = q := rfl
        rw [emit]
        change (CommandsWF w.I p → CommandsWF w.I (seqList is step q 0).2) ∧ _ ∧ _
        refine ⟨
          fun h => after.1 (require_wfAt h (spec i hi).1 _),
          after.2.1.trans (require_inputs ..),?_
        ⟩
        change Accepts (seqList is step q 0).2 w.σ ↔ _
        rw [after.2.2,show Accepts q w.σ ↔ Accepts p w.σ ∧ condition i from (require_accepts_iff ..).trans (and_congr_right (fun _ => (spec i hi).2))]
        simp [and_assoc]
  have eq := batch (List.range qs.size) (fun _ hi => List.mem_range.mp hi) p
  have eta : (fun _ : Unit => (pure () : BuildM Unit)) = pure := by funext u; cases u; rfl
  simp only [seqList,step,Std.Legacy.Range.forIn_eq_forIn_range',Std.Legacy.Range.size,Nat.sub_zero,Nat.add_sub_cancel,
    Nat.div_one,← List.range_eq_range',eta,bind_pure,bind_assoc,List.mem_range,condition] at eq ⊢
  exact eq

private def atTarget {α : Type} (dst : Nat) (xs : List (Nat × α)) :=
  xs.filterMap fun (d,a) => if d == dst then some a else none

private theorem target_perm_iff {α : Type} [BEq α] [LawfulBEq α] {xs ys : List (Nat × α)}
    (n : Nat) (xb : ∀ a ∈ xs, a.1 < n) (yb : ∀ a ∈ ys, a.1 < n)
    : xs.Perm ys ↔ ∀ d < n, (atTarget d xs).Perm (atTarget d ys) := by
  have counts (d : Nat) (v : α) (zs : List (Nat × α)) :
      (atTarget d zs).count v = zs.count (d,v) := by
    induction zs with
    | nil => rfl
    | cons h zs ih =>
        rcases h with ⟨k,a⟩
        by_cases kd : k = d <;> by_cases av : a = v <;> simpa [atTarget,List.count_cons,kd,av] using ih
  constructor
  · intro p d _; exact p.filterMap _
  · intro ps; apply List.perm_iff_count.mpr
    rintro ⟨d,a⟩
    by_cases valid : d < n
    · rw [← counts,← counts]; exact (ps d valid).count_eq a
    · have nom (zs : List (Nat × α)) (bounded : ∀ a ∈ zs, a.1 < n) : (d,a) ∉ zs := fun h => valid (bounded _ h)
      simp [List.count_eq_zero.mpr (nom xs xb),List.count_eq_zero.mpr (nom ys yb)]

def targetQueue (dst : Nat) (qs : Array (Tm × Nat × SMsg)) :=
  qs.filter fun (_,d,_) => d == dst

private def queuedImages (w : InputWorld) (n : Nat) (qs : Queue) :=
  (decodeSends w.σ closedEnv n qs).map fun (d,m) => (d,Replay.Packet.ofMessage m)

private theorem targetQueue_images (w : InputWorld) (n dst : Nat) (qs : Queue)
    : let rows := targetQueue dst qs
      atTarget dst (queuedImages w n qs)
      = (((List.range rows.size).filter (fun i => (rows[i]!.1.eval w.σ closedEnv).b)).map
          (fun i =>
            Replay.Packet.ofMessage (decodeMessage w.σ closedEnv n rows[i]!.2.2))) := by
  let live (x : Tm × Nat × SMsg) := (x.1.eval w.σ closedEnv).b
  let image (x : Tm × Nat × SMsg) := Replay.Packet.ofMessage (decodeMessage w.σ closedEnv n x.2.2)
  let rows := targetQueue dst qs
  have lhs (zs : List (Tm × Nat × SMsg)) :
      atTarget dst (queuedImages w n zs.toArray) = ((zs.filter fun x => x.2.1 == dst).filter live).map image := by
    induction zs with
    | nil => rfl
    | cons a zs ih =>
        rcases a with ⟨t,d,m⟩
        cases v : (t.eval w.σ closedEnv).b <;> by_cases deq : d = dst <;>
          simp_all [atTarget,queuedImages,decodeSends,live,image]
  have ord : rows.toList = (List.range rows.size).map (fun i => rows[i]!) := by
    apply List.ext_getElem (by simp)
    intro i hi _
    simp [getElem!_pos,show i < rows.size by simpa using hi]
  have result : atTarget dst (queuedImages w n qs) = (rows.toList.filter live).map image := by
    simpa [rows,targetQueue] using lhs qs.toList
  rw [result,ord,List.filter_map,List.map_map]; rfl

/-- Selector witnesses for all destinations exist exactly when replay accepts the
observation. Repeated native packets may select different guarded occurrences. -/
theorem observeSends_choices_iff (w : InputWorld) (n : Nat) (qs : Array (Tm × Nat × SMsg))
    (header : Replay.Header) (r : Replay.ReplayState) (sends : List Replay.NativeSend)
    (origin : Replay.Origin) (expected : List (Nat × Replay.Packet))
    (resolved : nativeImages header sends = some expected)
    (targets : ∀ a ∈ expected, a.1 < n)
    (queued
      : r.queued.map wireImage
        = (decodeSends w.σ closedEnv n qs).map fun (d,m) => (d,Replay.Packet.ofMessage m))
    (bounded : ∀ a ∈ r.queued, a.target < n)
    : Replay.runInstruction header r (.observeSends sends origin)
        = .ok {r with queued := []}
      ↔ ∀ d < n,
          let rows := targetQueue d qs
          ∃ is : List Nat,
            is.Nodup
            ∧ (∀ i ∈ is, i < rows.size)
            ∧ (∀ i < rows.size, (rows[i]!.1.eval w.σ closedEnv).b = true ↔ i ∈ is)
            ∧ is.map
                (fun i =>
                  Replay.Packet.ofMessage (decodeMessage w.σ closedEnv n rows[i]!.2.2))
              = expected.filterMap (fun (k,v) => if k == d then some v else none) := by
  rw [replay_observeSends_iff,resolved]; simp only [Option.some.injEq,exists_eq_left']
  have h := target_perm_iff (ys := r.queued.map wireImage) n targets (by
    intro a ha; obtain ⟨msg,hm,rfl⟩ := List.mem_map.mp ha; exact bounded msg hm)
  rw [h,queued]
  refine forall_congr' (fun d => imp_congr_right (fun _ => ?_))
  rw [show (decodeSends w.σ closedEnv n qs).map (fun (d,m) => (d,Replay.Packet.ofMessage m)) = queuedImages w n qs from rfl,
    targetQueue_images]
  exact matchPicks_iff ..

private def pickBatch (qs : Queue) (acc : Picks) (ps : List Replay.Packet) :=
  ps.foldlM (fun acc p => pickSend qs acc p) acc

private theorem pickBatch_lift (qs : Queue) (acc : Picks) (ps : List Replay.Packet)
    : (forIn ps acc (fun p st => pickSendDM qs p st)) = liftM (pickBatch qs acc ps) := by
  induction ps generalizing acc with
  | nil => rfl
  | cons p ps ih =>
      simp only [pickBatch,List.forIn_cons,List.foldlM_cons,pickSendDM_eq,map_eq_pure_bind,bind_assoc,pure_bind] at *
      have liftBind {α β} (m : BuildM α) (f : α → BuildM β) :
          (liftM (m >>= f) : Gen.DM β) = (liftM m >>= fun a => liftM (f a)) := rfl
      rw [liftBind]; congr 1; funext next; exact ih next

private theorem distinctPicks_inputs (sel : Tm) (ts : Array Tm) (p : Program)
    : (distinctPicks sel ts p 0).2.inputs = p.inputs := by
  let step (t : Tm) (_ : Unit) : BuildM (ForInStep Unit) := do
    require (← neT sel t) "send used twice"; pure (.yield ())
  have f : (fun _ : Unit => (pure () : BuildM Unit)) = pure := by funext u; cases u; rfl
  have sub (xs : List Tm) (p : Program) : (forIn xs () step p 0).2.inputs = p.inputs := by
    induction xs generalizing p with
    | nil => rfl
    | cons t xs ih =>
        rw [List.forIn_cons]; exact (ih (require (neT sel t 0) "send used twice" p 0).2).trans (require_inputs ..)
  have h := sub ts.toList p
  simp only [distinctPicks,Array.forIn_toList,step,f,bind_pure] at h ⊢
  exact h

private theorem pickSend_inputs (qs : Queue) (acc : Picks) (p : Replay.Packet)
    (ir : Program)
    : (pickSend qs acc p ir 0).2.inputs = (choice qs.size ir 0).2.inputs := by
  let st := choice qs.size ir 0
  let mid := (distinctPicks st.1 acc.2 st.2 0).2
  let msg := chooseValue (qs.map (·.2.2)) st.1 0
  exact (require_inputs mid (matchesPacket msg p 0) "send packet mismatch").trans (distinctPicks_inputs ..)

private theorem pickBatch_extends (qs : Queue) (acc : Picks) (ps : List Replay.Packet)
    (ir : Program)
    : ExtendsInputs ir (pickBatch qs acc ps ir 0).2 := by
  induction ps generalizing acc ir with
  | nil => exact List.prefix_refl _
  | cons p ps ih =>
      let mid := pickSend qs acc p ir 0
      have ex : ExtendsInputs ir mid.2 := by
        unfold ExtendsInputs; rw [pickSend_inputs]
        unfold choice Gen.choose
        split
        · exact List.prefix_refl _
        · exact ⟨[_],Array.toList_push.symm⟩
      exact ex.trans (ih mid.1 mid.2)

private structure Selected where
  index : Nat
  sel : Tm
  msg : SMsg
  packet : Replay.Packet

private def Selected.slot (a : Selected) : Slot := ⟨a.msg,.bool true,some a.packet⟩

private def Selected.fields (a : Selected) (w : InputWorld) (n : Nat) (qs : Queue) :=
  a.index < qs.size
  ∧ TmWF w.I emptySlots 0 a.sel .int
  ∧ a.sel.eval w.σ closedEnv = .int a.index
  ∧ (∃ L, MsgEnc w.I emptySlots 0 w.σ closedEnv n L a.msg)
  ∧ WireOrigin w a.msg
  ∧ decodeMessage w.σ closedEnv n a.msg = decodeMessage w.σ closedEnv n qs[a.index]!.2.2

private def distinctFrom (w : InputWorld) (prev : Array Tm) : List Selected → Prop
  | [] => True
  | a :: xs =>
      (∀ t ∈ prev, t.eval w.σ closedEnv ≠ .int a.index)
      ∧ distinctFrom w (prev.push a.sel) xs

private def Selected.matches (w : InputWorld) (n : Nat) (a : Selected) :=
  Replay.Packet.ofMessage (decodeMessage w.σ closedEnv n a.msg) = a.packet

private theorem pickBatch_spec (w : InputWorld) {n : Nat} (qs : Queue)
    (positive : 0 < qs.size) (acc : Picks) (ps : List Replay.Packet) (ir : Program)
    (msgs
      : ∀ a ∈ qs,
          (∃ L, MsgEnc w.I emptySlots 0 w.σ closedEnv n L a.2.2) ∧ WireOrigin w a.2.2)
    (picks : ∀ t ∈ acc.2, TmWF w.I emptySlots 0 t .int)
    (covers : w.Covers (pickBatch qs acc ps ir 0).2)
    : let (result,out) := pickBatch qs acc ps ir 0
      (CommandsWF w.I ir → CommandsWF w.I out)
      ∧ ∃ trace : List Selected,
          trace.map (·.packet) = ps
          ∧ (∀ a ∈ trace, a.fields w n qs)
          ∧ result
            = (
              acc.1 ++ (trace.map Selected.slot).toArray,
              acc.2 ++ (trace.map (·.sel)).toArray
            )
          ∧ (Accepts out w.σ
              ↔ Accepts ir w.σ
                ∧ distinctFrom w acc.2 trace
                ∧ ∀ a ∈ trace, a.matches w n) := by
  induction ps generalizing acc ir with
  | nil => exact ⟨id,[],rfl,by simp,by simp,by simp [distinctFrom]⟩
  | cons p ps ih =>
      let mid := pickSend qs acc p ir 0
      have extending := pickBatch_extends qs mid.1 ps mid.2
      have ch := (covers_checked covers).prefix extending
      have cov : w.Covers (choice qs.size ir 0).2 := by
        intro i hi
        have eq : mid.2.inputs = (choice qs.size ir 0).2.inputs :=
          pickSend_inputs qs acc p ir
        have old : i < mid.2.inputs.size := eq ▸ hi
        simpa only [eq] using And.intro (ch.sort i old) (ch.fits i old)
      obtain ⟨j,hj,ev,typed,before,wfC⟩ := choice_actual w qs.size positive ir cov
      obtain ⟨wf,_,models,msg,changeAcc,bm,origin,read⟩ :=
        selected_send_spec w qs acc p ir j hj msgs picks typed ev
      let a : Selected := ⟨j,(choice qs.size ir 0).1,msg,p⟩
      have newAcc : mid.1 = (acc.1.push a.slot,acc.2.push a.sel) := changeAcc
      have af : a.fields w n qs :=
        ⟨hj,typed,ev,bm,origin,by simpa [a,getElem!_pos,hj] using read⟩
      have nxt : ∀ t ∈ mid.1.2,TmWF w.I emptySlots 0 t .int := by
        rw [newAcc]; intro t ht; rcases Array.mem_push.mp ht with h|h
        · exact picks t h
        · exact h ▸ typed
      obtain ⟨wf',tail,psEq,all,accEq,endModels⟩ := ih mid.1 mid.2 nxt covers
      refine ⟨
        wf' ∘ wf ∘ wfC,
        a :: tail,
        by simp [a,psEq],
        by simpa using And.intro af all,?_,?_
      ⟩
      · apply accEq.trans
        rw [newAcc]; simp only [List.map_cons,List.push_append_toArray]
      · apply endModels.trans
        have single
            : Accepts mid.2 w.σ
              ↔ Accepts ir w.σ
                ∧ (∀ t ∈ acc.2, t.eval w.σ closedEnv ≠ .int j)
                ∧ a.matches w n := by
          apply models.trans
          apply and_congr before
          apply and_congr Iff.rfl
          simp only [Selected.matches,a,read]
        rw [single,newAcc]
        simp only [distinctFrom,List.forall_mem_cons]
        grind

private theorem distinctFrom_iff (w : InputWorld) (rs : List Selected) (prev : Array Tm)
    (ev : ∀ r ∈ rs, r.sel.eval w.σ closedEnv = .int r.index)
    : distinctFrom w prev rs
      ↔ (rs.map (·.index)).Nodup
        ∧ ∀ a ∈ rs, ∀ t ∈ prev, t.eval w.σ closedEnv ≠ .int a.index := by
  induction rs generalizing prev with
  | nil => simp [distinctFrom]
  | cons a rs ih =>
      have v := ev a (by simp)
      have rest := ih (prev.push a.sel) (fun x hx => ev x (by simp [hx]))
      simp only [distinctFrom,rest,List.map_cons,List.nodup_cons,List.mem_map,List.forall_mem_cons,Array.mem_push,or_imp,forall_and]
      constructor
      · rintro ⟨avoid,nd,all⟩
        refine And.intro (And.intro ?_ nd) (And.intro avoid all.1)
        rintro ⟨x,mem,eq⟩
        exact all.2 x mem a.sel rfl (eq ▸ v)
      · rintro ⟨⟨fresh,nd⟩,avoid,older⟩
        refine ⟨avoid,nd,older,?_⟩
        rintro x mem _ rfl same
        exact fresh ⟨x,mem,Int.ofNat_inj.mp (Value.int.inj (same.symm.trans v))⟩

private theorem runChannel_eq (env : Env) (sys : Sys) (actor dst : Nat)
    (expected : List (Nat × Replay.Packet)) (queued : Queue) (ir : Program)
    (fits : (atTarget dst expected).length ≤ (targetQueue dst queued).size)
    : let rows := targetQueue dst queued
      let input := sys.pool.getD (actor,dst) #[]
      let (acc,chosen) := pickBatch rows (input,#[]) (atTarget dst expected) ir 0
      (sendChannel actor expected queued dst (none,()) env sys ir 0)
      = (
        (
          .yield (none,()),
          {sys with pool := sys.pool.insert (actor,dst) acc.1}
        ),(emitMultiplicity rows acc.2 chosen 0).2
      ) := by
  have f : ¬ (queued.filter (fun (_,d,_) => d == dst)).size < (expected.filterMap fun (d,p) => if d == dst then some p else none).length :=
    Nat.not_lt_of_ge fits
  simp only [sendChannel,ite_eq_right f,pickBatch_lift,wireGuards_eq]
  rfl

@[no_expose]
def checkSendChannel (env : Env) (sys : Sys) (actor dst : Nat)
    (expected : List (Nat × Replay.Packet)) (ir : Program)
    : Sys × Program :=
  let (result,out) := sendChannel actor expected sys.queued dst (none,()) env sys ir 0
  (result.2,out)

@[no_expose]
def channelChoices (sys : Sys) (actor dst : Nat)
    (expected : List (Nat × Replay.Packet)) (ir : Program)
    : Array Tm :=
  let rows := targetQueue dst sys.queued
  let slots := sys.pool.getD (actor,dst) #[]
  (pickBatch rows (slots,#[]) (atTarget dst expected) ir 0).1.2

theorem sendChannel_spec (w : InputWorld) (env : Env) (sys : Sys) (actor dst : Nat)
    (expected : List (Nat × Replay.Packet)) (ir : Program)
    (positive : 0 < (targetQueue dst sys.queued).size)
    (fits
      : (expected.filterMap fun (k,p) => if k == dst then some p else none).length
        ≤ (targetQueue dst sys.queued).size)
    (good
      : ∀ a ∈ sys.queued,
          TmWF w.I emptySlots 0 a.1 .bool
          ∧ (∃ L, MsgEnc w.I emptySlots 0 w.σ closedEnv env.c.n L a.2.2)
          ∧ WireOrigin w a.2.2)
    (covers : w.Covers (checkSendChannel env sys actor dst expected ir).2)
    : let (result,out) := checkSendChannel env sys actor dst expected ir
      let rows := targetQueue dst sys.queued
      let input := sys.pool.getD (actor,dst) #[]
      (CommandsWF w.I ir → CommandsWF w.I out)
      ∧ ∃ (is : List Nat) (added : List Slot),
          is
            = (channelChoices sys actor dst expected ir).toList.map
                (fun t => (num w.σ closedEnv t).toNat)
          ∧ (∀ i ∈ is, i < rows.size)
          ∧ result
            = {sys with pool := sys.pool.insert (actor,dst) (input ++ added.toArray)}
          ∧ added.map (fun s => decodeMessage w.σ closedEnv env.c.n s.msg)
            = is.map (fun i => decodeMessage w.σ closedEnv env.c.n rows[i]!.2.2)
          ∧ (Accepts out w.σ → ∀ s ∈ added, SlotRep w env.c.n s)
          ∧ (∀ s ∈ added, s.alive = .bool true ∧ s.packet.isSome)
          ∧ (Accepts out w.σ
              ↔ Accepts ir w.σ
                ∧ is.Nodup
                ∧ (∀ i < rows.size, (rows[i]!.1.eval w.σ closedEnv).b = true ↔ i ∈ is)
                ∧ is.map
                    (fun i =>
                      Replay.Packet.ofMessage
                        (decodeMessage w.σ closedEnv env.c.n rows[i]!.2.2))
                  = expected.filterMap
                      (fun (k,v) => if k == dst then some v else none)) := by
  let rows := targetQueue dst sys.queued
  let input := sys.pool.getD (actor,dst) #[]
  let want := atTarget dst expected
  let mid := pickBatch rows (input,#[]) want ir 0
  let out := (emitMultiplicity rows mid.1.2 mid.2 0).2
  have actual : checkSendChannel env sys actor dst expected ir =
      ({sys with pool := sys.pool.insert (actor,dst) mid.1.1},out) :=
    congrArg (fun z : (ForInStep (Option Unit × Unit) × Sys) × Program => (z.1.2,z.2)) (runChannel_eq env sys actor dst expected sys.queued ir fits)
  have rowGood (x) (hx : x ∈ rows) := good x (Array.mem_filter.mp hx).1
  have covered : w.Covers mid.2 := by
    have equal : out.inputs = mid.2.inputs := by
      let step (i : Nat) : BuildM Unit := do require (← sendMultiplicity rows[i]!.1 mid.1.2 i) "send multiplicity"
      have frame (is : List Nat) (p : Program) : (seqList is step p 0).2.inputs = p.inputs := by
        induction is generalizing p with
        | nil => rfl
        | cons i is ih =>
            simp only [seqList,List.forIn_cons] at *
            exact (ih (step i p 0).2).trans (require_inputs ..)
      have eta : (fun _ : Unit => (pure () : BuildM Unit)) = pure := by funext u; cases u; rfl
      have h := frame (List.range rows.size) mid.2
      simp only [out,emitMultiplicity,step,seqList,Std.Legacy.Range.forIn_eq_forIn_range',Std.Legacy.Range.size,
        Nat.sub_zero,Nat.add_sub_cancel,Nat.div_one,← List.range_eq_range',eta,bind_pure,bind_assoc] at h ⊢
      exact h
    have v : w.Covers out := by rw [actual] at covers; exact covers
    simpa only [InputWorld.Covers,equal] using v
  obtain ⟨wf,trace,ps,fields,acc,hs⟩ := pickBatch_spec w rows positive (input,#[]) want ir (fun x hx => (rowGood x hx).2) (by simp) covered
  let is := trace.map Selected.index
  let added := trace.map Selected.slot
  have oe : mid.1 = (input ++ added.toArray,(trace.map Selected.sel).toArray) := by
    simp only [Array.empty_append] at acc; exact acc
  have eval (a : Selected) (h : a ∈ trace) := (fields a h).2.2.1
  have wp (a : Tm) (ha : a ∈ mid.1.2) : TmWF w.I emptySlots 0 a .int := by
    rw [oe] at ha
    obtain ⟨r,mem,rfl⟩ := List.mem_map.mp (Array.mem_toList_iff.mpr ha)
    exact (fields r mem).2.1
  have mult := sendMultiplicity_batch w rows mid.1.2 mid.2 wp (fun x hx => (rowGood x hx).1)
  have use (i : Nat) : (∃ t ∈ mid.1.2, t.eval w.σ closedEnv = .int i) ↔ i ∈ is := by
    rw [oe]; simp only [List.mem_toArray,List.mem_map,is]
    constructor
    · rintro ⟨t,⟨a,ma,rfl⟩,eq⟩; exact ⟨a,ma,Int.ofNat_inj.mp (Value.int.inj ((eval a ma).symm.trans eq))⟩
    · rintro ⟨a,ma,rfl⟩; exact ⟨a.sel,⟨a,ma,rfl⟩,eval a ma⟩
  have dup : distinctFrom w #[] trace ↔ is.Nodup := by simpa [is] using distinctFrom_iff w trace #[] eval
  have deq : added.map (fun s => decodeMessage w.σ closedEnv env.c.n s.msg) =
      is.map (fun i => decodeMessage w.σ closedEnv env.c.n rows[i]!.2.2) := by
    simp only [added,is,List.map_map]; exact List.map_congr_left (fun a h => (fields a h).2.2.2.2.2)
  have packets :
      (∀ a ∈ trace, a.matches w env.c.n) ↔
      is.map (fun i => Replay.Packet.ofMessage (decodeMessage w.σ closedEnv env.c.n rows[i]!.2.2)) = want := by
    rw [← ps]; simp only [is,List.map_map,List.map_inj_left]
    exact forall_congr' (fun a => imp_congr_right (fun ha => by
      dsimp only [Selected.matches,Function.comp_def]; rw [(fields a ha).2.2.2.2.2]))
  have model : Accepts out w.σ ↔ Accepts ir w.σ ∧ is.Nodup ∧
      (∀ i < rows.size, (rows[i]!.1.eval w.σ closedEnv).b = true ↔ i ∈ is) ∧
      is.map (fun i => Replay.Packet.ofMessage (decodeMessage w.σ closedEnv env.c.n rows[i]!.2.2)) = want := by
    apply mult.2.2.trans
    change (Accepts mid.2 w.σ ∧ _) ↔ _
    have pre : Accepts mid.2 w.σ ↔ _ := hs
    rw [pre,dup,packets]
    simp only [use]; grind
  rw [actual]
  refine ⟨fun old => mult.1 (wf old),is,added,?_,?_,?_,deq,?_,?_,model⟩
  · change is = mid.1.2.toList.map _
    rw [oe]; simp only [is,List.map_map,List.map_inj_left]
    intro a ha; simp [num,eval a ha]
  · intro i hi; obtain ⟨a,ma,rfl⟩ := List.mem_map.mp hi; exact (fields a ma).1
  · exact congrArg (fun a : Picks => ({sys with pool := sys.pool.insert (actor,dst) a.1} : Sys)) oe
  · intro accepted s mem
    obtain ⟨a,ma,rfl⟩ := List.mem_map.mp mem
    have m := packets.2 (model.1 accepted).2.2.2 a ma
    exact ⟨.bool,(fields a ma).2.2.2.1,(fields a ma).2.2.2.2.1,fun p he => Option.some.inj he ▸ m⟩
  · intro s hs; obtain ⟨a,_,rfl⟩ := List.mem_map.mp hs; exact ⟨rfl,rfl⟩

private theorem emitMultiplicity_inputs (qs : Queue) (ts : Array Tm) (ir : Program)
    : (emitMultiplicity qs ts ir 0).2.inputs = ir.inputs := by
  let step (i : Nat) : BuildM Unit := do require (← sendMultiplicity qs[i]!.1 ts i) "send multiplicity"
  have frame (is : List Nat) (p : Program) : (seqList is step p 0).2.inputs = p.inputs := by
    induction is generalizing p with
    | nil => rfl
    | cons i is ih =>
        simp only [seqList,List.forIn_cons] at *
        exact (ih (step i p 0).2).trans (require_inputs ..)
  have eta : (fun _ : Unit => (pure () : BuildM Unit)) = pure := by funext u; cases u; rfl
  have h := frame (List.range qs.size) ir
  simp only [emitMultiplicity,step,seqList,Std.Legacy.Range.forIn_eq_forIn_range',Std.Legacy.Range.size,
    Nat.sub_zero,Nat.add_sub_cancel,Nat.div_one,← List.range_eq_range',eta,bind_pure,bind_assoc] at h ⊢
  exact h

private abbrev ChanAcc := Option Unit × Unit

private def channelRun (env : Env) (sys : Sys) (actor : Nat)
    (expected : List (Nat × Replay.Packet)) (queue : Queue) (idx : List Nat)
    (ir : Program) :=
  forIn idx (none,()) (sendChannel actor expected queue) env sys ir 0

private theorem runChannel_bad (env : Env) (sys : Sys) (actor dst : Nat)
    (expected : List (Nat × Replay.Packet)) (queue : Queue) (ir : Program)
    (bad : (targetQueue dst queue).size < (atTarget dst expected).length)
    : sendChannel actor expected queue dst (none,()) env sys ir 0
      = ((.done (some (),()),sys),(falsify "native send not queued" ir 0).2) := by
  have yes : (queue.filter (fun (_,d,_) => d == dst)).size < (expected.filterMap fun (d,p) => if d == dst then some p else none).length := bad
  simp only [sendChannel,ite_eq_left yes]; rfl

private theorem channelRun_cons (env : Env) (sys : Sys) (actor dst : Nat)
    (expected : List (Nat × Replay.Packet)) (queue : Queue) (idx : List Nat)
    (ir : Program)
    : channelRun env sys actor expected queue (dst :: idx) ir
      = match sendChannel actor expected queue dst (none,()) env sys ir 0 with
        | ((.done s,sys'),q) => ((s,sys'),q)
        | ((.yield _,sys'),q) => channelRun env sys' actor expected queue idx q := by
  unfold channelRun; rw [List.forIn_cons]
  generalize he : sendChannel actor expected queue dst (none,()) env sys ir 0 = val
  rcases val with ⟨⟨step,s⟩,q⟩
  have bindDM {α β} (m : Gen.DM α) (f : α → Gen.DM β) :
      (m >>= f) env sys ir 0 = f (m env sys ir 0).1.1 env (m env sys ir 0).1.2 (m env sys ir 0).2 0 := rfl
  rw [bindDM,he]
  cases step with
  | done => rfl
  | yield acc =>
      have ignore (idx : List Nat) (acc : ChanAcc)
          : idx ≠ []
            → forIn idx acc (sendChannel actor expected queue)
              = forIn idx (none,()) (sendChannel actor expected queue) := by
        cases idx with
        | nil => simp
        | cons => intro _; rw [List.forIn_cons,List.forIn_cons]; rfl
      cases idx with
      | cons d ds =>
          change forIn (d::ds) acc (sendChannel actor expected queue) env s q 0 = _
          rw [ignore (d::ds) acc (by simp)]
      | nil =>
          by_cases good : (atTarget dst expected).length ≤ (targetQueue dst queue).size
          · rw [runChannel_eq env sys actor dst expected queue ir good] at he
            have eq := congrArg (fun z : (ForInStep ChanAcc × Sys) × Program => z.1.1) he
            cases ForInStep.yield.inj eq; rfl
          · rw [runChannel_bad env sys actor dst expected queue ir (Nat.lt_of_not_ge good)] at he
            cases he

private theorem falsify_program (p : Program) (s : String)
    : let q := (falsify s p 0).2
      q.inputs = p.inputs ∧ q.falsified ≠ none := by
  unfold falsify
  change (let q := if p.falsified.isSome then p else _; q.inputs = _ ∧ q.falsified ≠ none)
  cases h : p.falsified <;> simp [h]

private theorem channelRun_extends (env : Env) (sys : Sys) (actor : Nat)
    (expected : List (Nat × Replay.Packet)) (queue : Queue) (idx : List Nat)
    (ir : Program)
    : ExtendsInputs ir (channelRun env sys actor expected queue idx ir).2 := by
  induction idx generalizing sys ir with
  | nil => exact List.prefix_refl _
  | cons dst idx ih =>
      rw [channelRun_cons]
      by_cases small : (targetQueue dst queue).size < (atTarget dst expected).length
      · rw [runChannel_bad env sys actor dst expected queue ir small]; unfold ExtendsInputs
        rw [(falsify_program ..).1]; exact List.prefix_refl _
      · rw [runChannel_eq env sys actor dst expected queue ir (Nat.le_of_not_gt small)]
        let mid :=
          pickBatch (targetQueue dst queue) (sys.pool.getD (actor,dst) #[],#[])
            (atTarget dst expected) ir 0
        have ex :=
          pickBatch_extends (targetQueue dst queue) (sys.pool.getD (actor,dst) #[],#[])
            (atTarget dst expected) ir
        apply List.IsPrefix.trans _ (ih _ _)
        change ir.inputs.toList.IsPrefix (emitMultiplicity (targetQueue dst queue) mid.1.2 mid.2 0).2.inputs.toList
        rw [emitMultiplicity_inputs]; exact ex

private def QueueGood (w : InputWorld) (n : Nat) (queue : Queue) :=
  ∀ a ∈ queue,
    TmWF w.I emptySlots 0 a.1 .bool
    ∧ (∃ L, MsgEnc w.I emptySlots 0 w.σ closedEnv n L a.2.2)
    ∧ WireOrigin w a.2.2

private theorem sendChannel_sound (w : InputWorld) (env : Env) (sys : Sys)
    (actor dst : Nat) (expected : List (Nat × Replay.Packet)) (ir : Program)
    (good : QueueGood w env.c.n sys.queued)
    (fits : (atTarget dst expected).length ≤ (targetQueue dst sys.queued).size)
    (covers : w.Covers (checkSendChannel env sys actor dst expected ir).2)
    : let (result,out) := checkSendChannel env sys actor dst expected ir
      (CommandsWF w.I ir → CommandsWF w.I out)
      ∧ result.queued = sys.queued
      ∧ (Accepts out w.σ
          → Accepts ir w.σ
            ∧ (atTarget dst expected).Perm
                (atTarget dst (queuedImages w env.c.n sys.queued))) := by
  by_cases pos : 0 < (targetQueue dst sys.queued).size
  · obtain ⟨wf,is,added,_,_,eq,_,_,_,law⟩ := sendChannel_spec w env sys actor dst expected ir pos fits good covers
    have same := congrArg Sys.queued eq
    refine ⟨wf,same,?_⟩
    intro sat; obtain ⟨old,nd,cov,im⟩ := law.1 sat
    refine ⟨old,?_⟩
    rw [targetQueue_images,matchPicks_iff]
    exact ⟨is,nd,by assumption,cov,im⟩
  · have size : (targetQueue dst sys.queued).size = 0 := by omega
    have rows : targetQueue dst sys.queued = #[] := Array.size_eq_zero_iff.mp size
    have ps : atTarget dst expected = [] := List.length_eq_zero_iff.mp (by omega)
    have shape := runChannel_eq env sys actor dst expected sys.queued ir fits
    simp only [ps,rows,pickBatch,List.foldlM_nil] at shape
    have skip : (emitMultiplicity #[] #[] ir 0).2 = ir := by
      simp [emitMultiplicity,Std.Legacy.Range.size]; rfl
    change sendChannel actor expected sys.queued dst (none,()) env sys ir 0 =
      ((.yield (none,()),{sys with pool := sys.pool.insert (actor,dst) (sys.pool.getD (actor,dst) #[])}),(emitMultiplicity #[] #[] ir 0).2) at shape
    rw [skip] at shape
    have run : checkSendChannel env sys actor dst expected ir =
        ({sys with pool := sys.pool.insert (actor,dst) (sys.pool.getD (actor,dst) #[])},ir) :=
      congrArg (fun z : (ForInStep ChanAcc × Sys) × Program => (z.1.2,z.2)) shape
    rw [run,ps,targetQueue_images,rows]
    exact ⟨id,rfl,fun h => ⟨h,List.Perm.nil⟩⟩

private theorem false_frame (I : SortEnv) (ir : Program) (s : String)
    : CommandsWF I ir → CommandsWF I (falsify s ir 0).2 := by
  intro wf
  change CommandsWF I (if ir.falsified.isSome then ir else _)
  split
  · exact wf
  · intro cmd mem; rcases Array.mem_push.mp mem with old|rfl; exact wf cmd old; exact TmWF.bool

private theorem channelRun_sound (w : InputWorld) (env : Env) (actor : Nat)
    (expected : List (Nat × Replay.Packet)) (queue : Queue) (idx : List Nat) (sys : Sys)
    (ir : Program) (good : QueueGood w env.c.n queue) (same : sys.queued = queue)
    (covered : w.Covers (channelRun env sys actor expected queue idx ir).2)
    : let out := (channelRun env sys actor expected queue idx ir).2
      (CommandsWF w.I ir → CommandsWF w.I out)
      ∧ (Accepts out w.σ
          → Accepts ir w.σ
            ∧ ∀ dst ∈ idx,
                (atTarget dst expected).Perm
                  (atTarget dst (queuedImages w env.c.n queue))) := by
  induction idx generalizing sys ir with
  | nil => exact ⟨id,fun h => ⟨h,by simp⟩⟩
  | cons dst idx ih =>
      rw [channelRun_cons] at covered ⊢
      by_cases small : (targetQueue dst queue).size < (atTarget dst expected).length
      · rw [runChannel_bad env sys actor dst expected queue ir small]
        exact ⟨false_frame w.I ir _,fun h => ((falsify_program ir _).2 h.1).elim⟩
      · have fits := Nat.le_of_not_gt small
        let next := checkSendChannel env sys actor dst expected ir
        have step : sendChannel actor expected queue dst (none,()) env sys ir 0 =
            ((.yield (none,()),next.1),next.2) := by
          unfold next checkSendChannel; rw [same,runChannel_eq env sys actor dst expected queue ir fits]
        rw [step] at covered ⊢
        have ex := channelRun_extends env next.1 actor expected queue idx next.2
        have mid := (covers_checked covered).prefix ex
        obtain ⟨wf,qEq,current⟩ :=
          sendChannel_sound w env sys actor dst expected ir (same ▸ good)
            (by simpa only [same] using fits) (fun i hi => ⟨mid.sort i hi,mid.fits i hi⟩)
        obtain ⟨endWF,after⟩ := ih next.1 next.2 (qEq.trans same) covered
        refine ⟨endWF ∘ wf,?_⟩
        intro accept; obtain ⟨older,rest⟩ := after accept
        obtain ⟨before,now⟩ := current older
        exact ⟨before,by simpa only [List.forall_mem_cons,same] using And.intro now rest⟩

@[no_expose]
def executeSends (env : Env) (sys : Sys) (actor : Nat) (sends : List Replay.NativeSend)
    : BuildM Sys := do
  return (← Gen.observeSends actor sends env sys).2

private theorem resolveTargets (header : Replay.Header) (sends : List Replay.NativeSend)
    (expected : List (Nat × Replay.Packet))
    (resolved : nativeImages header sends = some expected) (env : Env)
    (he : env.header = header)
    : ∀ sys ir,
        (sends.mapM (fun s => do return (← Gen.nodeId s.target,s.packet)) : Gen.DM _) env
          sys ir 0
        = ((expected,sys),ir) := by
  induction sends generalizing expected with
  | nil =>
      cases resolved; intro _ _; rfl
  | cons s ss ih =>
      rw [images_cons] at resolved
      cases hd : header.nodeId s.target <;> rw [hd] at resolved
      · contradiction
      rename_i dst
      cases ht : nativeImages header ss <;> rw [ht] at resolved
      · contradiction
      rename_i tail
      cases resolved; intro sys ir
      rw [List.mapM_cons]
      have id : Gen.nodeId s.target env sys ir 0 = ((dst,sys),ir) := by
        unfold Gen.nodeId; simp only [run_read,he,hd]; rfl
      have bindDM {α β} (m : Gen.DM α) (f : α → Gen.DM β) (sys : Sys) (ir : Program) :
          (m >>= f) env sys ir 0 = f (m env sys ir 0).1.1 env (m env sys ir 0).1.2 (m env sys ir 0).2 0 := rfl
      simp only [bindDM,id,ih _ ht]; rfl

theorem observeSends_sound (w : InputWorld) (env : Env) (sys : Sys) (actor : Nat)
    (sends : List Replay.NativeSend) (r : Replay.ReplayState) (o : Replay.Origin)
    (expected : List (Nat × Replay.Packet)) (ir : Program)
    (resolved : nativeImages env.header sends = some expected)
    (targets : ∀ a ∈ expected, a.1 < env.c.n)
    (bounded : ∀ e ∈ r.queued, e.target < env.c.n)
    (queued
      : r.queued.map wireImage
        = (decodeSends w.σ closedEnv env.c.n sys.queued).map
            fun (d,m) => (d,Replay.Packet.ofMessage m))
    (rep
      : ∀ a ∈ sys.queued,
          TmWF w.I emptySlots 0 a.1 .bool
          ∧ (∃ L, MsgEnc w.I emptySlots 0 w.σ closedEnv env.c.n L a.2.2)
          ∧ WireOrigin w a.2.2)
    (covers : w.Covers (executeSends env sys actor sends ir 0).2)
    : let out := (executeSends env sys actor sends ir 0).2
      (CommandsWF w.I ir → CommandsWF w.I out)
      ∧ (Accepts out w.σ
          → Accepts ir w.σ
            ∧ Replay.runInstruction env.header r (.observeSends sends o)
              = .ok {r with queued := []}) := by
  have target := resolveTargets env.header sends expected resolved env rfl sys ir
  have bindDM {α β} (m : Gen.DM α) (f : α → Gen.DM β) (s : Sys) (p : Program) :
      (m >>= f) env s p 0 = f (m env s p 0).1.1 env (m env s p 0).1.2 (m env s p 0).2 0 := rfl
  let run := channelRun env sys actor expected sys.queued env.c.nodes ir
  have programs : (executeSends env sys actor sends ir 0).2 = run.2 := by
    change (Gen.observeSends actor sends env sys ir 0).2 = _
    rw [sendStage_eq]
    simp only [sendStage,bindDM,target]
    change ((match run.1.1.1 with
      | some x => pure x
      | none => modifyThe Sys (fun s => {s with queued := #[]}) : Gen.DM Unit) env run.1.2 run.2 0).2 = _
    cases run.1.1.1 <;> rfl
  rw [programs] at covers ⊢
  obtain ⟨wf,sound⟩ := channelRun_sound w env actor expected sys.queued env.c.nodes sys ir rep rfl covers
  refine ⟨wf,?_⟩; intro accepted
  obtain ⟨old,destinations⟩ := sound accepted
  refine ⟨old,(replay_observeSends_iff ..).2 ⟨expected,resolved,?_⟩⟩
  apply (target_perm_iff env.c.n targets
          (by
            intro a ha; obtain ⟨e,he,rfl⟩ := List.mem_map.mp ha; exact bounded e he)).2
  intro d hd; rw [queued]
  exact destinations d (List.mem_range.mpr hd)

/-! ## Reconstructing the selected receive payload -/

def nativeWindow (candidates : Array (Slot × Nat)) (sel : Tm)
    (r : Replay.Packet.AppendEntries)
    : GM SList := do
  let arrs ← chooseValue (candidates.map fun (s,_) => (msgEntries s.msg).arrs) sel
  return {arrs,off := .int r.prev_idx,len := .int (r.idx - r.prev_idx)}

private theorem appendNative {w : InputWorld} {n L m}
    (h : MsgEnc w.I emptySlots 0 w.σ closedEnv n L m) {r : Replay.Packet.AppendEntries}
    (wire : Replay.Packet.ofMessage (decodeMessage w.σ closedEnv n m) = .appendEntries r)
    : num w.σ closedEnv m[M_TAG]! = TAG_AE
      ∧ num w.σ closedEnv m[M_PREV]! = r.prev_idx
      ∧ num w.σ closedEnv (msgEntries m).len = (r.idx : Int) - r.prev_idx
      ∧ payloadEntries (decodeMessage w.σ closedEnv n m)
        = decodeLog w.σ closedEnv n (msgEntries m) := by
  have code := decodedCode h
  rw [wire] at code
  have tag : num w.σ closedEnv m[M_TAG]! = TAG_AE := code.symm
  have z : num w.σ closedEnv m[M_TAG]! = 0 := tag
  simp only [decodeMessage,z,Replay.Packet.ofMessage,Replay.Packet.appendEntries.injEq] at wire
  have hp := congrArg Replay.Packet.AppendEntries.prev_idx wire
  have hi := congrArg Replay.Packet.AppendEntries.idx wire
  dsimp only at hp hi
  have ln := h.entries.length.2
  have prev := h.naturals M_PREV (by decide) rfl
  simp only [decodeLog,List.length_map,List.length_range] at hi
  refine ⟨tag,by omega,by omega,?_⟩
  simp only [decodeMessage,z,payloadEntries]

theorem nativeWindow_spec (w : InputWorld) {n : Nat} (cs : Array (Slot × Nat)) (sel : Tm)
    (r : Replay.Packet.AppendEntries) (j : Nat) (hj : j < cs.size)
    (valid : ∀ a ∈ cs, SlotRep w n a.1) (ws : TmWF w.I emptySlots 0 sel .int)
    (picked : sel.eval w.σ closedEnv = .int j)
    (wire
      : Replay.Packet.ofMessage (decodeMessage w.σ closedEnv n cs[j].1.msg)
        = .appendEntries r)
    : let l := nativeWindow cs sel r 0
      LogEnc w.I emptySlots 0 w.σ closedEnv n l
      ∧ decodeLog w.σ closedEnv n l
        = payloadEntries (decodeMessage w.σ closedEnv n cs[j].1.msg)
      ∧ num w.σ closedEnv l.off = r.prev_idx
      ∧ num w.σ closedEnv l.len = (r.idx : Int) - r.prev_idx := by
  let m := cs[j].1.msg
  let src := msgEntries m
  let xs := cs.map (fun x => (msgEntries x.1.msg).arrs)
  let l := nativeWindow cs sel r 0
  have h := valid cs[j] (Array.getElem_mem ..)
  obtain ⟨L,enc⟩ := h.2.1
  obtain ⟨tag,prev,len,payload⟩ := appendNative enc wire
  have wf (x : Array Tm) (mem : x ∈ xs) : ColWF w.I emptySlots 0 n x := by
    obtain ⟨a,ma,rfl⟩ := Array.mem_map.mp mem
    obtain ⟨_,e⟩ := (valid a ma).2.1; exact e.entries.wf.arrays
  have muxed := mux_spec xs sel 0 (j := j) (by simpa [xs] using hj) _ (evalFields w.σ closedEnv) wf (by
    intro i hi a wa; have b := wf xs[i] (Array.getElem_mem ..)
    refine ⟨wf_mergeArray (wf_eqK ws _) b wa,?_⟩
    rw [eval_mergeArray w.σ closedEnv 0 _ _ _ (b.width.trans wa.width.symm),selected_index picked]; simp)
  have values : evalFields w.σ closedEnv l.arrs = evalFields w.σ closedEnv src.arrs := by
    change evalFields w.σ closedEnv (chooseValue xs sel 0) = _
    have last : xs[j]'(by simpa [xs] using hj) = src.arrs := Array.getElem_map ..
    exact muxed.2.trans (congrArg (evalFields w.σ closedEnv) last)
  have off : num w.σ closedEnv l.off = r.prev_idx := rfl
  have length : num w.σ closedEnv l.len = (r.idx : Int)-r.prev_idx := rfl
  have lens : num w.σ closedEnv l.len = num w.σ closedEnv src.len := length.trans len.symm
  have nonneg : 0 ≤ num w.σ closedEnv l.len := lens ▸ enc.entries.length.2
  have row (i : Nat) (hi : i < (num w.σ closedEnv l.len).toNat) :
      rowAt w.σ closedEnv l i = rowAt w.σ closedEnv src i := by
    have pos : 0 < num w.σ closedEnv src.len := by omega
    have coord : num w.σ closedEnv src.off = r.prev_idx := (h.2.2.1 tag pos).trans prev
    simp only [rowAt,values,off,coord]
  have cols := muxed.1
  have sorted (f : Nat) := congrArg (fun vs : Array Value => vs[f]!) values
  refine ⟨
    ⟨⟨.int,.int,cols⟩,⟨trivial,by rw [off]; omega⟩,⟨trivial,nonneg⟩,?_,?_⟩,?_,
    off,
    length
  ⟩
  · intro f hf; have eq := sorted f
    simp only [evalFields_getBang] at eq
    exact eq ▸ enc.entries.sorted f hf
  · intro i hi; rw [row i hi]; exact enc.entries.masked i (lens ▸ hi)
  · rw [payload]; change decodeLog w.σ closedEnv n l = decodeLog w.σ closedEnv n src
    unfold decodeLog; rw [← lens]; exact List.map_congr_left (fun i hi => congrArg (decodeEntry n) (row i (List.mem_range.mp hi)))

private def FieldForm (w : InputWorld) (f : Nat × Tm) :=
  M_TERM < f.1
  ∧ f.1 < M_ENT_OFF
  ∧ TermEnc w.I emptySlots 0 w.σ closedEnv msgHeaderSorts[f.1]! f.2
  ∧ (msgHeaderSorts[f.1]! = .int → 0 ≤ num w.σ closedEnv f.2)

private theorem fieldForm (w : InputWorld) (p : Replay.Packet)
    : ∀ x ∈ (Gen.packetFields p).2.2, FieldForm w x := by
  have natField (i k : Nat) (lo : M_TERM < i) (hi : i < M_ENT_OFF) (s : msgHeaderSorts[i]! = .int) :
      FieldForm w (i,.int k) := ⟨lo,hi,s ▸ ⟨.int,trivial⟩,fun _ => Int.natCast_nonneg k⟩
  have boolField (i : Nat) (b : Bool) (lo : M_TERM < i) (hi : i < M_ENT_OFF) (s : msgHeaderSorts[i]! = .bool) :
      FieldForm w (i,.bool b) := ⟨lo,hi,s ▸ ⟨.bool,trivial⟩,fun z => by rw [s] at z; contradiction⟩
  cases p <;> simp only [Gen.packetFields,List.forall_mem_cons,List.not_mem_nil,false_implies,implies_true,and_true,ite_true,Bool.false_eq_true,ite_false]
  all_goals repeat' first | exact natField _ _ (by decide) (by decide) rfl | exact boolField _ _ (by decide) (by decide) rfl | constructor

private theorem header_reconstruct (w : InputWorld) (m : Model.Node.Message)
    : let f := Gen.packetFields (Replay.Packet.ofMessage m)
      headerMessage w.σ closedEnv (packetHeader f.1 (.int f.2.1) f.2.2) (payloadEntries m)
      = m := by
  cases m with
  | appendEntriesRequest r => cases r; rfl
  | appendEntriesResponse r => rcases r with ⟨t,b,k⟩; cases b <;> rfl
  | requestVoteRequest r | requestPreVoteRequest r => cases r; rfl
  | requestVoteResponse r | requestPreVoteResponse r => cases r; rfl
  | proposeRequestVoteRequest t => rfl

private def receiveWindow (cs : Array (Slot × Nat)) (sel : Tm) (p : Replay.Packet)
    : GM (Option SList) :=
  match p with
  | .appendEntries r => some <$> nativeWindow cs sel r
  | _ => pure none

@[no_expose]
def rebuildMessage (c : Ctx) (cs : Array (Slot × Nat)) (sel : Tm) (p : Replay.Packet)
    : GM SMsg := do
  let (tag,t,fields) := Gen.packetFields p
  Gen.mkMsg c tag (.int t) fields (← receiveWindow cs sel p)

theorem rebuildMessage_spec (spec : NodeModelSpecs) (w : InputWorld) {n : Nat}
    (cs : Array (Slot × Nat)) (sel : Tm) (p : Replay.Packet) (j : Nat) (hj : j < cs.size)
    (valid : ∀ a ∈ cs, SlotRep w n a.1) (ws : TmWF w.I emptySlots 0 sel .int)
    (picked : sel.eval w.σ closedEnv = .int j)
    (wire : Replay.Packet.ofMessage (decodeMessage w.σ closedEnv n cs[j].1.msg) = p)
    : let m := rebuildMessage ⟨n⟩ cs sel p 0
      (∃ limit, MsgEnc w.I emptySlots 0 w.σ closedEnv n limit m)
      ∧ decodeMessage w.σ closedEnv n m = decodeMessage w.σ closedEnv n cs[j].1.msg := by
  let src := decodeMessage w.σ closedEnv n cs[j].1.msg
  let es : Option SList := receiveWindow cs sel p 0
  have wlog : (∀ l, es = some l → LogEnc w.I emptySlots 0 w.σ closedEnv n l) ∧
      (es.map (decodeLog w.σ closedEnv n)).getD [] = payloadEntries src := by
    cases p with
    | appendEntries r =>
        have h := nativeWindow_spec w cs sel r j hj valid ws picked wire
        exact ⟨fun l same => Option.some.inj same ▸ h.1,h.2.1⟩
    | _ =>
        all_goals
          have empty : payloadEntries src = [] := by
            change Replay.Packet.ofMessage src = _ at wire
            cases val : src <;> first | rfl | rw [val] at wire; contradiction
          exact ⟨by intro l eq; contradiction,empty.symm⟩
  let fs := (Gen.packetFields p).2.2
  let size (x : Nat × Tm) := (num w.σ closedEnv x.2).toNat
  let numEntries := (es.map (fun l => (num w.σ closedEnv l.len).toNat)).getD 0
  let L := (fs.map size).sum + numEntries
  have bounded (xs : List (Nat × Tm)) (x : Nat × Tm) (mem : x ∈ xs) : size x ≤ (xs.map size).sum := by
    induction xs with
    | nil => contradiction
    | cons hd tl ih =>
        simp only [List.map_cons,List.sum_cons]; rcases List.mem_cons.mp mem with rfl|sub
        · omega
        · exact Nat.le_add_left_of_le (ih sub)
  have tag : 0 ≤ (Gen.packetFields p).1 ∧ (Gen.packetFields p).1 ≤ TAG_PROPOSE := by
    cases p <;> simp only [Gen.packetFields,ite_true,Bool.false_eq_true,ite_false] <;> decide
  have h := spec.mkMsg (n := n) (L := L) fs es (term := .int (Gen.packetFields p).2.1)
    (I := w.I) (B := emptySlots) (d := 0) (σ := w.σ) (e := closedEnv) ⟨.int,trivial⟩ (Int.natCast_nonneg _) tag
    (fun x mem => by
      obtain ⟨lo,hi,typed,nonneg⟩ := fieldForm w p x mem
      refine ⟨lo,hi,typed,nonneg,fun _ => ?_⟩
      have k := bounded fs x mem; dsimp only [L,size] at *; omega)
    (fun l eq => by
      refine ⟨wlog.1 l eq,?_⟩
      have len : numEntries = (num w.σ closedEnv l.len).toNat := by simp [numEntries,eq]
      dsimp only [L]; omega)
  have round := header_reconstruct w src
  change Replay.Packet.ofMessage src = p at wire
  rw [wire] at round
  dsimp only at h round
  refine ⟨⟨L,h.2⟩,h.1.trans ?_⟩
  rw [wlog.2]; exact round

private theorem rebuildWindow (n : Nat) (cs : Array (Slot × Nat)) (sel : Tm)
    (r : Replay.Packet.AppendEntries)
    : msgEntries (rebuildMessage ⟨n⟩ cs sel (.appendEntries r) 0)
      = nativeWindow cs sel r 0 := by
  let l : SList := nativeWindow cs sel r 0
  let h : Array Tm := #[.int TAG_AE,.int r.term,.int r.prev_idx,.int r.prev_term,.int r.leader_commit_idx,
    .bool false,.int 0,.int 0,.int 0,.bool false,l.off,l.len]
  have size : h.size = M_ENTS := rfl
  have eq : rebuildMessage ⟨n⟩ cs sel (.appendEntries r) 0 = h ++ l.arrs := rfl
  rw [eq]; unfold msgEntries
  have head (i : Nat) (b : i < h.size) : (h++l.arrs)[i]! = h[i]! := by
    rw [getElem!_pos h i b,getElem!_pos (h++l.arrs) i (by simp; omega),Array.getElem_append_left b]
  simp only [head _ (size ▸ (by decide : M_ENT_OFF < M_ENTS)),head _ (size ▸ (by decide : M_ENT_LEN < M_ENTS)),Array.size_append,
    ← size,Array.extract_append_right,Array.extract_size]; rfl

private theorem comparePayload_wf {w : InputWorld} {n a b}
    (ha : ListWF w.I emptySlots 0 (Ctx.entrySrts ⟨n⟩) a)
    (hb : ListWF w.I emptySlots 0 (Ctx.entrySrts ⟨n⟩) b) (prev last : Nat)
    : TmWF w.I emptySlots 0 (comparePayload a b prev last 0) .bool := by
  have typed : HasSorts (assign closedEnv 0 (.int 0)) (bind emptySlots 0 .int) 1 := by
    intro i s hi eq
    have z : i = 0 := by omega
    subst i
    cases Option.some.inj eq
    rw [assign_here]; trivial
  have cols {l : SList} (h : ListWF w.I emptySlots 0 (Ctx.entrySrts ⟨n⟩) l) :
      FieldsWF w.I (bind emptySlots 0 .int) 1 (Ctx.entrySrts ⟨n⟩) (l.arrs.mapM (select · (boundVar 0 .int)) 1) := by
    have hz : ListWF w.I (bind emptySlots 0 .int) 1 (Ctx.entrySrts ⟨n⟩) {l with off := .int 0} :=
      ⟨.int,(under_list h).len,(under_list h).arrays⟩
    exact wf_get hz (wf_fresh .int)
  exact wf_foldAll .int .int (eqRows (w := w) typed (cols ha) (cols hb)).1

def ambiguityGuard (p : Replay.Packet) (count : Nat) (delivered : SMsg) (s : Slot)
    : GM Tm := do
  if let .appendEntries r := p then
    if count > 1 && r.prev_idx < r.idx then
      return ← impliesT (← slotReady s p)
                (← comparePayload (msgEntries delivered) (msgEntries s.msg) r.prev_idx
                    r.idx)
  return .bool true

/-- Every candidate is checked, not just the selected one. Absent and mismatching
slots are harmless; an empty payload or singleton candidate cannot be ambiguous. -/
theorem ambiguityGuard_spec (w : InputWorld) {n : Nat} (cs : Array (Slot × Nat))
    (sel : Tm) (p : Replay.Packet) (j : Nat) (hj : j < cs.size)
    (valid : ∀ a ∈ cs, SlotRep w n a.1)
    (filters : ∀ a ∈ cs, a.1.packet.all (· == p) = true)
    (ws : TmWF w.I emptySlots 0 sel .int) (picked : sel.eval w.σ closedEnv = .int j)
    (wire : Replay.Packet.ofMessage (decodeMessage w.σ closedEnv n cs[j].1.msg) = p)
    (s : Slot × Nat) (hs : s ∈ cs)
    : let m := rebuildMessage ⟨n⟩ cs sel p 0
      let guard := ambiguityGuard p cs.size m s.1 0
      TmWF w.I emptySlots 0 guard .bool
      ∧ (guard.eval w.σ closedEnv = .bool true
          ↔ ((slotReady s.1 p 0).eval w.σ closedEnv = .bool true
              → payloadEntries (decodeMessage w.σ closedEnv n s.1.msg)
                = payloadEntries (decodeMessage w.σ closedEnv n cs[j].1.msg))) := by
  have slot := valid s hs
  have ready := slotReady_spec slot p (filters s hs)
  obtain ⟨L,enc⟩ := slot.2.1
  let src := decodeMessage w.σ closedEnv n cs[j].1.msg
  have nonappend {q : Replay.Packet} (notAE : ∀ r,q ≠ .appendEntries r) (msg : Model.Node.Message)
      (im : Replay.Packet.ofMessage msg = q) : payloadEntries msg = [] := by
    cases msg <;> first | rfl | exact False.elim (notAE _ im.symm)
  cases p with
  | appendEntries r =>
      have win := nativeWindow_spec w cs sel r j hj valid ws picked wire
      change (TmWF _ _ _ (ambiguityGuard _ _ _ _ _) .bool ∧ _)
      by_cases needs : cs.size > 1 && r.prev_idx < r.idx
      · have range := (Bool.and_eq_true_iff.mp needs).2
        have wt := comparePayload_wf win.1.wf enc.entries.wf r.prev_idx r.idx
        let same :=
          comparePayload (nativeWindow cs sel r 0) (msgEntries s.1.msg) r.prev_idx r.idx 0
        let ok := slotReady s.1 (.appendEntries r) 0
        have shape
            : ambiguityGuard (.appendEntries r) cs.size
                (rebuildMessage ⟨n⟩ cs sel (.appendEntries r) 0) s.1 0
              = impliesT ok same 0 := by simp [ambiguityGuard,needs,rebuildWindow,ok,same]
        rw [shape]
        have wf := wf_implies ready.1 wt
        refine ⟨wf,?_⟩
        have sorted {t : Tm} (h : TmWF w.I emptySlots 0 t .bool) :=
          actual_bool (h.eval_hasSort w.σ closedEnv w.typed (by intro i _ z; omega))
        rw [sorted wf,Value.bool.injEq,eval_implies]
        cases live : (ok.eval w.σ closedEnv).b with
        | false =>
            have val := (sorted ready.1).trans (congrArg Value.bool live)
            change ((ok.eval w.σ closedEnv).neg || _) = true ↔ ok.eval w.σ closedEnv = .bool true → _
            rw [show ok.eval w.σ closedEnv = .bool false from val]; simp [Value.neg]
        | true =>
            have val : ok.eval w.σ closedEnv = .bool true :=
              (sorted ready.1).trans (congrArg Value.bool live)
            have images := (ready.2.1 val).2
            have ⟨tag,prev,len,payload⟩ := appendNative enc images
            have pos : 0 < num w.σ closedEnv (msgEntries s.1.msg).len := by
              have ineq := decide_eq_true_eq.mp range; omega
            have origin : num w.σ closedEnv (msgEntries s.1.msg).off = r.prev_idx :=
              (slot.2.2.1 tag pos).trans prev
            have cmp :=
              comparePayload_spec win.1 enc.entries r.prev_idx r.idx win.2.2.1 origin
                win.2.2.2 len
            change ((ok.eval w.σ closedEnv).neg || (same.eval w.σ closedEnv).b) = true ↔ ok.eval w.σ closedEnv = .bool true → _
            rw [val]; simp only [Value.neg,Bool.not_true,Bool.false_or,true_implies]
            change ((comparePayload (nativeWindow cs sel r 0) (msgEntries s.1.msg) r.prev_idx r.idx 0).eval w.σ closedEnv).b = true ↔ _
            rw [← Value.bool.injEq,← sorted wt,cmp.2,win.2.1,← payload]; exact eq_comm
      · simp only [ambiguityGuard,needs]
        refine ⟨.bool,iff_of_true rfl ?_⟩
        intro checked
        by_cases multiple : 1 < cs.size
        · have stop : r.idx ≤ r.prev_idx := by simpa [multiple] using needs
          have left := appendNative enc (ready.2.1 checked).2
          obtain ⟨_,chosen⟩ := (valid cs[j] (Array.getElem_mem ..)).2.1
          have right := appendNative chosen wire
          have empty {l : SList}
              (len : num w.σ closedEnv l.len = (r.idx : Int) - r.prev_idx)
              : decodeLog w.σ closedEnv n l = [] := by
            simp [decodeLog,len,show ((r.idx : Int)-r.prev_idx).toNat = 0 by omega]
          rw [left.2.2.2,right.2.2.2,empty left.2.2.1,empty right.2.2.1]
        · obtain ⟨k,hk,rfl⟩ := Array.getElem_of_mem hs
          have eq : k = j := by omega
          cases eq; rfl
  | _ =>
      all_goals
        refine ⟨.bool,iff_of_true rfl ?_⟩
        intro live
        exact (nonappend (fun r h => by contradiction) _ (ready.2.1 live).2).trans
          (nonappend (fun r h => by contradiction) _ wire).symm

private theorem pickReady_spec (w : InputWorld) {n : Nat} {s : Slot} (rep : SlotRep w n s)
    (p : Replay.Packet) (fil : s.packet.all (· == p) = true) {sel : Tm} {j : Nat}
    (wf : TmWF w.I emptySlots 0 sel .int) (index : sel.eval w.σ closedEnv = .int j)
    (i : Nat)
    : RootSpec w (impliesT (eqK sel i 0) (slotReady s p 0) 0)
        (i = j → (slotReady s p 0).eval w.σ closedEnv = .bool true) := by
  have root := slotReady_spec rep p fil
  have wa := wf_eqK wf i
  have wt := wf_implies wa root.1
  have sorted {t : Tm} (tpe : TmWF w.I emptySlots 0 t .bool) := actual_bool (tpe.eval_hasSort w.σ closedEnv w.typed (by intro i _ z; omega))
  refine ⟨wt,?_⟩
  rw [sorted wt,Value.bool.injEq,eval_implies,sorted wa,selected_index index]
  cases eq : (slotReady s p 0).eval w.σ closedEnv with
  | bool b => cases b <;> by_cases i = j <;> simp [*,Value.neg,Value.b]
  | _ => have bad := sorted root.1; rw [eq] at bad; contradiction

/-- Taken together, the chosen-ready and all-candidate ambiguity guards express
the concrete selector exactly, with the additional obligation that this particular
choice is ready (equal duplicate envelopes can have different slot indices). -/
theorem deliveryGuards_iff (w : InputWorld) {n src dst : Nat} (slots : Array Slot)
    (r : Replay.ReplayState) (rep : ∀ s ∈ slots, SlotRep w n s)
    (pool : ChannelRep w n src dst r slots) (p : Replay.Packet) (sel : Tm) (j : Nat)
    (hj : j < (channelCandidates slots p).size) (ws : TmWF w.I emptySlots 0 sel .int)
    (index : sel.eval w.σ closedEnv = .int j)
    : let cs := channelCandidates slots p
      let delivered := rebuildMessage ⟨n⟩ cs sel p 0
      let chosen := decodeMessage w.σ closedEnv n cs[j].1.msg
      ((∀ i (hi : i < cs.size),
          (impliesT (eqK sel i 0) (slotReady cs[i].1 p 0) 0).eval w.σ closedEnv
          = .bool true)
        ∧ ∀ a ∈ cs,
            (ambiguityGuard p cs.size delivered a.1 0).eval w.σ closedEnv = .bool true)
      ↔ (slotReady cs[j].1 p 0).eval w.σ closedEnv = .bool true
        ∧ selectWire r src dst p = .ok ⟨src,dst,chosen⟩ := by
  let cs := channelCandidates slots p
  let chosen := decodeMessage w.σ closedEnv n cs[j].1.msg
  have slot (a : Slot × Nat) (ha : a ∈ cs) : SlotRep w n a.1 :=
    rep a.1 (Array.fst_mem_of_mem_zipIdx (Array.mem_filter.mp ha).1)
  have fil (a : Slot × Nat) (ha : a ∈ cs) : a.1.packet.all (· == p) = true :=
    (Bool.and_eq_true_iff.mp (Array.mem_filter.mp ha).2).1
  have ready := slotReady_spec (slot cs[j] (Array.getElem_mem ..)) p (fil cs[j] (Array.getElem_mem ..))
  have gates (i : Nat) (hi : i < cs.size) :=
    pickReady_spec w (slot cs[i] (Array.getElem_mem ..)) p (fil cs[i] (Array.getElem_mem ..)) ws index i
  have selection := delivery_selection_iff pool rep p chosen
  constructor
  · rintro ⟨yes,all⟩
    have live := (gates j hj).2.1 (yes j hj) rfl
    have im := (ready.2.1 live).2
    refine ⟨live,selection.2 ⟨⟨cs[j].1,cs[j].2,Array.getElem_mem ..,live,rfl⟩,?_⟩⟩
    intro s i mem hit
    exact (ambiguityGuard_spec w cs sel p j hj slot fil ws index im (s,i) mem).2.1 (all _ mem) hit
  · rintro ⟨live,picked⟩
    constructor
    · intro i hi; apply (gates i hi).2.2; rintro rfl; exact live
    · intro a ha
      have im := (ready.2.1 live).2
      apply (ambiguityGuard_spec w cs sel p j hj slot fil ws index im a ha).2.2
      exact (selection.1 picked).2 a.1 a.2 ha

def initialSelectors (cs : Array (Slot × Nat)) (sel : Tm) (d : Nat) : List Tm :=
  (List.range cs.size).filterMap
    (fun i => if cs[i]!.1.packet.isNone then some (eqK sel i d) else none)

theorem selectedInitial_iff (w : InputWorld) (cs : Array (Slot × Nat)) (sel : Tm)
    {j : Nat} (hj : j < cs.size) (ws : TmWF w.I emptySlots 0 sel .int)
    (index : sel.eval w.σ closedEnv = .int j)
    : let active := orL (initialSelectors cs sel 0) 0
      TmWF w.I emptySlots 0 active .bool
      ∧ ((active.eval w.σ closedEnv).b = true ↔ cs[j].1.packet = none) := by
  have mem (t : Tm) : t ∈ initialSelectors cs sel 0 ↔
      ∃ (i : Nat) (hi : i < cs.size), cs[i].1.packet = none ∧ eqK sel i 0 = t := by
    simp only [initialSelectors,List.mem_filterMap,List.mem_range]
    apply exists_congr; intro i; constructor
    · rintro ⟨hi,v⟩; rw [getElem!_pos cs i hi] at v; split at v
      · exact ⟨hi,Option.isNone_iff_eq_none.mp (by assumption),Option.some.inj v⟩
      · contradiction
    · rintro ⟨hi,none,rfl⟩; simp [hi,getElem!_pos,none]
  refine ⟨
    wf_orL (fun t ht => by obtain ⟨i,_,_,rfl⟩ := (mem t).1 ht; exact wf_eqK ws i),?_
  ⟩
  rw [eval_or,List.any_eq_true]
  constructor
  · rintro ⟨t,mt,yes⟩; obtain ⟨i,hi,ini,rfl⟩ := (mem t).1 mt
    rw [selected_index index,decide_eq_true_eq] at yes
    exact yes ▸ ini
  · intro ini; exact ⟨_,(mem _).2 ⟨j,hj,ini,rfl⟩,by rw [selected_index index]; simp⟩

private theorem nodeEnc_widen {I B d σ e n l k s} (h : NodeEnc I B d σ e n l s)
    (larger : l ≤ k)
    : NodeEnc I B d σ e n k s := by
  have le : (l : Int) ≤ k := Int.ofNat_le.mpr larger
  exact {h with retired := ⟨h.retired.1,Int.le_trans h.retired.2 le⟩
                indices := ⟨Int.le_trans h.indices.1 le,Int.le_trans h.indices.2 le⟩
                sentBound := fun t mt => Int.le_trans (h.sentBound t mt) (Int.add_le_add_right le _)
                matchBound := fun t mt => Int.le_trans (h.matchBound t mt) le}

private theorem msgEnc_widen {I B d σ e n l k m} (h : MsgEnc I B d σ e n l m)
    (larger : l ≤ k)
    : MsgEnc I B d σ e n k m :=
  {h with indices := fun j hj => Int.le_trans (h.indices j hj) (Int.ofNat_le.mpr larger)}

@[no_expose]
def checkDeliveryCut (on : Bool) (src dst : Nat) (atCut : Nat → SNode) (flags : Array Tm)
    (delivered : SMsg)
    : BuildM Unit := do
  if on && !flags.isEmpty then
    let enabled ← orL flags.toList
    for (t,why) in ← InitInvariant.constrainMessage src dst atCut enabled delivered do
      require t why

theorem checkDeliveryCut_spec (spec : InvariantSpecs) (w : InputWorld) {n bound L : Nat}
    (on : Bool) (src dst : Nat) (hs : src < n) (hd : dst < n) (atCut : Nat → SNode)
    (nodes : ∀ i < n, NodeEnc w.I emptySlots 0 w.σ closedEnv n bound (atCut i))
    (cut : Model.State) (order : cut.nodes = cutNodes w.σ closedEnv n atCut) (m : SMsg)
    (msg : MsgEnc w.I emptySlots 0 w.σ closedEnv n L m) (cs : Array (Slot × Nat))
    (sel : Tm) (j : Nat) (hj : j < cs.size) (ws : TmWF w.I emptySlots 0 sel .int)
    (index : sel.eval w.σ closedEnv = .int j) (p : Program)
    : let flags := (initialSelectors cs sel 0).toArray
      let out := (checkDeliveryCut on src dst atCut flags m p 0).2
      (CommandsWF w.I p → CommandsWF w.I out)
      ∧ out.inputs = p.inputs
      ∧ (Accepts out w.σ
          ↔ Accepts p w.σ
            ∧ (on = true
                → cs[j].1.packet = none
                → messageCheck cut ⟨src,dst,decodeMessage w.σ closedEnv n m⟩
                  = .ok ())) := by
  dsimp only
  let flags : Array Tm := (initialSelectors cs sel 0).toArray
  let g : Tm := orL flags.toList 0
  have ⟨wf,ini⟩ := selectedInitial_iff w cs sel hj ws index
  have wg : TmWF w.I emptySlots 0 g .bool := by simpa [g,flags] using wf
  have select : (g.eval w.σ closedEnv).b = true ↔ cs[j].1.packet = none := by simpa [g,flags] using ini
  by_cases run : (on && !flags.isEmpty) = true
  · have enabled := (Bool.and_eq_true_iff.mp run).1
    let terms : Array (Tm × String) := InitInvariant.constrainMessage src dst atCut g m 0
    have shape : (checkDeliveryCut on src dst atCut flags m p 0).2 = (requireBatch terms p 0).2 := by
      simp only [checkDeliveryCut,run,ite_true]; rfl
    have types := spec.messageWF hs hd (fun i hi => (nodes i hi).wf) wg (fun j hj => wf_packetField msg.wf hj) msg.entries.wf
    have law := spec.messageIff (L := max bound L) (atCut := atCut) cut hs hd (fun i hi => nodeEnc_widen (nodes i hi) (Nat.le_max_left ..))
      (msgEnc_widen msg (Nat.le_max_right ..)) (wg.eval_hasSort _ _ w.typed (by intro i _ z; omega)) order
    have bits : clauses (fun t => t.eval w.σ closedEnv = .bool true) terms ↔
        clauses (fun t => (t.eval w.σ closedEnv).b = true) terms := by
      refine forall_congr' (fun a => imp_congr_right (fun mem => ?_))
      have wt := types a mem
      change a.1.eval w.σ closedEnv = .bool true ↔ (a.1.eval w.σ closedEnv).b = true
      rw [actual_bool (wt.eval_hasSort _ closedEnv w.typed (by intro i _ z; omega)),Value.bool.injEq]; rfl
    rw [shape]
    refine ⟨
      fun old => (require_batch_wf terms types old).1,
      requireBatch_inputs terms p,(require_clauses_iff terms p w.σ).trans (and_congr_right (fun _ => ?_))
    ⟩
    rw [bits]; exact law.trans (by rw [select,enabled]; simp)
  · have skip : (checkDeliveryCut on src dst atCut flags m p 0).2 = p := by simp only [checkDeliveryCut,run]; rfl
    rw [skip]; refine ⟨id,rfl,iff_self_and.mpr (fun _ enabled cutSlot => ?_)⟩
    have no : flags.isEmpty = true := by simpa [enabled] using run
    have none : (g.eval w.σ closedEnv).b = false := by simp [g,Array.isEmpty_iff.mp no]
    rw [none] at select; exact False.elim (Bool.noConfusion (select.2 cutSlot))

def concreteReceive (w : InputWorld) (env : Env) (sys : Sys) (src dst : Nat)
    (m : Model.Node.Message) :=
  Model.Node.receive (CCF.Capabilities.record dst) dst src
    (decodeNode w.σ closedEnv env.c.n sys.nodes[dst]!) m {}

private theorem run_selected_receive (w : InputWorld) (env : Env) (sys : Sys)
    (r : Replay.ReplayState) {src dst : Nat} {p : Replay.Packet} (hs : dst < env.c.n)
    (nodes : r.state.nodes = currentNodes w env sys) (source target : String)
    (ids : env.header.nodeId source = .ok src) (idt : env.header.nodeId target = .ok dst)
    (o : Replay.Origin) (m : Model.Node.Message)
    (picked : selectWire r src dst p = .ok ⟨src,dst,m⟩)
    : (Replay.runInstruction env.header r (.action (.receive source target p) o)).isOk
      = (concreteReceive w env sys src dst m).isSome := by
  have hit : Replay.selectPacket r src dst p = .ok ⟨src,dst,m⟩ := picked
  simp only [Replay.runInstruction,ids,idt,Bind.bind,Except.bind,hit]
  apply Bool.eq_iff_iff.mpr
  rw [run_exists,network_deliver _ _ _ ((selectWire_iff ..).1 picked).1]
  have node : CCF.MultiNodeTransitionSystem.nodeState ({nodes := r.state.nodes} : Model.State) dst =
      some (decodeNode w.σ closedEnv env.c.n sys.nodes[dst]!) := lookup_current w env sys nodes dst hs
  unfold effects
  rw [node]
  change (∃ z, ((concreteReceive w env sys src dst m >>= fun ns => pure _) : Option (Nodes × Network)).map _ = some z) ↔ _
  cases concreteReceive w env sys src dst m <;> simp [Bind.bind,Option.bind,Pure.pure]

theorem receiveStep_spec (spec : NodeModelSpecs) (w : InputWorld) (env : Env) (sys : Sys)
    (r : Replay.ReplayState) (src dst : Nat) (hs : src < env.c.n) (hd : dst < env.c.n)
    (source target : String) (p : Replay.Packet)
    (ids : env.header.nodeId source = .ok src) (idt : env.header.nodeId target = .ok dst)
    (o : Replay.Origin) (fields : StateFields w env.c.n sys)
    (order : r.state.nodes = currentNodes w env sys) (msg : SMsg) {bound}
    (bounded : MsgEnc w.I emptySlots 0 w.σ closedEnv env.c.n bound msg)
    (picked
      : selectWire r src dst p = .ok ⟨src,dst,decodeMessage w.σ closedEnv env.c.n msg⟩)
    (ir : Program)
    : let concrete :=
        concreteReceive w env sys src dst (decodeMessage w.σ closedEnv env.c.n msg)
      let (result,out) :=
        executeNode env sys dst (fun st => Gen.receive env.c dst src st msg) "receive" ir
          0
      (CommandsWF w.I ir → CommandsWF w.I out)
      ∧ StateFields w env.c.n result
      ∧ (Accepts out w.σ
          ↔ Accepts ir w.σ
            ∧ (Replay.runInstruction env.header r
                (.action (.receive source target p) o)).isOk)
      ∧ (∀ s effects,
          concrete = some (s,effects)
          → NodeStateEqOn env.c.n (decodeNode w.σ closedEnv env.c.n result.nodes[dst]!) s
            ∧ decodeSends w.σ closedEnv env.c.n result.queued
              = decodeSends w.σ closedEnv env.c.n sys.queued
                ++ effects.outgoing.map (fun x => (x.target,x.payload)))
      ∧ (∀ j < env.c.n, j ≠ dst → result.nodes[j]! = sys.nodes[j]!) := by
  obtain ⟨L,st⟩ := fields.2.1 dst hd
  obtain ⟨_,step⟩ := spec.receive hd hs (nodeEnc_widen st (Nat.le_max_left L bound)) (msgEnc_widen bounded (Nat.le_max_right ..))
  have run := runStep_spec env sys dst (fun st => Gen.receive env.c dst src st msg) "receive" ir w hd fields _ step
  have eq := run_selected_receive w env sys r hd order source target ids idt o _ picked
  exact ⟨run.1,run.2.1,run.2.2.1.trans (and_congr_right (fun _ => eq.symm ▸ Iff.rfl)),run.2.2.2.1,run.2.2.2.2.1⟩

private theorem literalHeaderWF (I B : SortEnv) (d : Nat)
    (tag term prev pt ci last lt li off len : Int) (success granted : Bool)
    : FieldsWF I B d msgHeaderSorts
        #[
          .int tag,
          .int term,
          .int prev,
          .int pt,
          .int ci,
          .bool success,
          .int last,
          .int lt,
          .int li,
          .bool granted,
          .int off,
          .int len
        ] := by
  refine ⟨rfl,?_⟩
  intro i hi; change i < 12 at hi
  have cases : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨ i = 8 ∨ i = 9 ∨ i = 10 ∨ i = 11 := by omega
  rcases cases with h|h|h|h|h|h|h|h|h|h|h|h <;> subst i <;> first | exact .int | exact .bool

private theorem zeroColumnsWF (I B : SortEnv) (d n : Nat)
    : ColWF I B d n (Gen.zeroEntries ⟨n⟩ d) := by
  simp only [Gen.zeroEntries,reader_arrayMap]
  refine ⟨by simp,?_⟩
  intro i hi
  have lt : i < (Ctx.entrySrts ⟨n⟩).size := by simpa using hi
  simpa [lt,getElem!_pos]
    using wf_zeroArr (inputs := I) (b := B) (depth := d) (.arr ((Ctx.entrySrts ⟨n⟩)[i]))

/-- Typing does not depend on a matching packet, a live selector, or a valid
AppendEntries range. A rejected packet may reconstruct a negative length, and
therefore cannot be typed by first assuming semantic `MsgEnc`. -/
theorem rebuildMessage_wf {I B : SortEnv} {d n : Nat} {cs : Array (Slot × Nat)} {sel : Tm}
    (nonempty : 0 < cs.size) (ws : TmWF I B d sel .int)
    (columns
      : ∀ a ∈ cs,
          FieldsWF I B d ((Ctx.entrySrts ⟨n⟩).map Srt.arr) (msgEntries a.1.msg).arrs)
    (p : Replay.Packet)
    : FieldsWF I B d (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr)
        (rebuildMessage ⟨n⟩ cs sel p d) := by
  let xs := cs.map fun a => (msgEntries a.1.msg).arrs
  have col (a : Array Tm) (ha : a ∈ xs) : ColWF I B d n a := by
    obtain ⟨z,hz,rfl⟩ := Array.mem_map.mp ha; exact columns z hz
  have muxed := mux_spec xs sel d (j := 0) (by simpa [xs] using nonempty) _ (fun _ => ()) col (by
    intro i hi a wa; exact ⟨wf_mergeArray (wf_eqK ws _) (col xs[i] (Array.getElem_mem ..)) wa,by split <;> rfl⟩)
  have zero := zeroColumnsWF I B d n
  cases p with
  | appendEntries r =>
      exact (literalHeaderWF I B d TAG_AE r.term r.prev_idx r.prev_term r.leader_commit_idx 0 0 0 r.prev_idx
        ((r.idx : Int)-r.prev_idx) false false).append muxed.1
  | appendEntriesResponse r =>
      exact (literalHeaderWF I B d TAG_AER r.term 0 0 0 r.last_log_idx 0 0 0 0 (r.success == "OK") false).append zero
  | requestVote r =>
      exact (literalHeaderWF I B d TAG_RV r.term 0 0 0 0 r.term_of_last_committable_idx r.last_committable_idx 0 0 false false).append zero
  | requestPreVote r =>
      exact (literalHeaderWF I B d TAG_RPV r.term 0 0 0 0 r.term_of_last_committable_idx r.last_committable_idx 0 0 false false).append zero
  | requestVoteResponse r =>
      exact (literalHeaderWF I B d TAG_RVR r.term 0 0 0 0 0 0 0 0 false r.vote_granted).append zero
  | requestPreVoteResponse r =>
      exact (literalHeaderWF I B d TAG_RPVR r.term 0 0 0 0 0 0 0 0 false r.vote_granted).append zero
  | proposeRequestVote r =>
      exact (literalHeaderWF I B d TAG_PROPOSE r.term 0 0 0 0 0 0 0 0 false false).append zero

/-! ## The mutable slot scan -/

private def slotTrial (cs : Array (Slot × Nat)) (sel : Tm) (p : Replay.Packet) (m : SMsg)
    (j : Nat) (acc : Picks)
    : BuildM Picks := do
  let (s,i) := cs[j]!
  let chosen ← eqK sel j
  let flags := if s.packet.isNone then acc.2.push chosen else acc.2
  let ready ← slotReady s p
  require (← impliesT chosen ready) "no matching pending packet"
  if s.packet.isNone && i > 0 then
    require (← impliesT chosen (← notT acc.1[i - 1]!.alive)) "initial slot order"
  if let .appendEntries a := p then
    if cs.size > 1 && a.prev_idx < a.idx then
      require
        (← impliesT ready
            (← comparePayload (msgEntries m) (msgEntries s.msg) a.prev_idx a.idx))
        "ambiguous delivery"
  let alive ← andL [s.alive,← notT chosen]
  return (acc.1.set! i {s with alive},flags)

private def slotScan (cs : Array (Slot × Nat)) (sel : Tm) (p : Replay.Packet) (m : SMsg)
    (slots : Array Slot)
    : BuildM Picks := do
  let mut acc := (slots,#[])
  for j in [:cs.size] do
    acc ← slotTrial cs sel p m j acc
  return acc

private def afterTrial (cs : Array (Slot × Nat)) (sel : Tm) (j : Nat) (acc : Picks)
    : Picks :=
  let (s,i) := cs[j]!
  let chosen := eqK sel j 0
  let alive := andL [s.alive,notT chosen 0] 0
  (acc.1.set! i {s with alive},if s.packet.isNone then acc.2.push chosen else acc.2)

private def trialGuards (cs : Array (Slot × Nat)) (sel : Tm) (p : Replay.Packet)
    (m : SMsg) (j : Nat) (acc : Picks)
    : List (Tm × String) :=
  let (s,i) := cs[j]!
  let chosen := eqK sel j 0
  let g := impliesT chosen (slotReady s p 0) 0
  let sym :=
    if s.packet.isNone && i > 0 then
      impliesT chosen (notT acc.1[i - 1]!.alive 0) 0
    else
      .bool true
  [
    (g,"no matching pending packet"),(sym,"initial slot order"),(
      ambiguityGuard p cs.size m s 0,
      "ambiguous delivery"
    )
  ]

private theorem run_slotTrial (cs : Array (Slot × Nat)) (sel : Tm) (p : Replay.Packet)
    (m : SMsg) (j : Nat) (acc : Picks) (ir : Program)
    : slotTrial cs sel p m j acc ir 0
      = (
        afterTrial cs sel j acc,(requireBatch (trialGuards cs sel p m j acc).toArray ir
                                  0).2
      ) := by
  unfold slotTrial trialGuards afterTrial
  generalize cs[j]! = atJ
  rcases atJ with ⟨s,i⟩
  rw [requireBatch_eq]; simp only [seqList,List.forIn_cons,List.forIn_nil,bind_assoc,pure_bind]
  cases s.packet.isNone <;> cases decide (i > 0) <;> cases p
  all_goals simp only [Bool.and_false,Bool.and_true,Bool.false_eq_true,ite_true,ite_false,ambiguityGuard]
  all_goals first | rfl | (split <;> rfl)

private def scanAlong (cs : Array (Slot × Nat)) (sel : Tm) (p : Replay.Packet) (m : SMsg)
    (acc : Picks)
    : List Nat → Picks × List (Tm × String)
  | [] => (acc,[])
  | j :: rest =>
      let tail := scanAlong cs sel p m (afterTrial cs sel j acc) rest
      (tail.1,trialGuards cs sel p m j acc ++ tail.2)

private theorem run_slotScan (cs : Array (Slot × Nat)) (sel : Tm) (p : Replay.Packet)
    (m : SMsg) (slots : Array Slot) (ir : Program)
    : let (result,terms) := scanAlong cs sel p m (slots,#[]) (List.range cs.size)
      slotScan cs sel p m slots ir 0 = (result,(requireBatch terms.toArray ir 0).2) := by
  have run (xs : List Nat) (acc : Picks) (ir : Program) :
      xs.foldlM (fun acc j => slotTrial cs sel p m j acc) acc ir 0 =
        ((scanAlong cs sel p m acc xs).1,(requireBatch (scanAlong cs sel p m acc xs).2.toArray ir 0).2) := by
    induction xs generalizing acc ir with
    | nil => rfl
    | cons j xs ih =>
        have bindRun {α β} (z : BuildM α) (k : α → BuildM β)
            : (z >>= k) ir 0 = k (z ir 0).1 (z ir 0).2 0 :=
          rfl
        rw [List.foldlM_cons,bindRun,run_slotTrial,ih]
        simp only [scanAlong,requireBatch_eq,seqList]
        generalize h : trialGuards cs sel p m j acc = gs
        have compose (gs ts : List (Tm × String)) (ir : Program) :
            (seqList (gs++ts) (fun a => require a.1 a.2) ir 0).2 =
              (seqList ts (fun a => require a.1 a.2) (seqList gs (fun a => require a.1 a.2) ir 0).2 0).2 := by
          induction gs generalizing ir with
          | nil => rfl
          | cons a gs ih =>
              simp only [List.cons_append,seqList,List.forIn_cons,bind_assoc,pure_bind]
                at *
              exact ih (require a.1 a.2 ir 0).2
        exact congrArg (fun q => (_,q)) (compose gs _ ir).symm
  have eq : slotScan cs sel p m slots = (List.range cs.size).foldlM (fun a j => slotTrial cs sel p m j a) (slots,#[]) := by
    simp [slotScan,Std.Legacy.Range.size,← List.range_eq_range']
  rw [eq]; exact run ..

private def trialDM (cs : Array (Slot × Nat)) (sel : Tm) (p : Replay.Packet) (m : SMsg)
    (j : Nat) (hj : j < cs.size) (acc : Picks)
    : Gen.DM (ForInStep Picks) := do
  let (s,i) := cs[j]
  let mut flags := acc.2
  let chosen ← eqK sel j
  if s.packet.isNone then flags := flags.push chosen
  let matched ← if s.packet.isSome then pure (.bool true) else Gen.packetMatches s.msg p
  let ready ← andL [s.alive,matched]
  require (← impliesT chosen ready) "no matching pending packet"
  if s.packet.isNone && i > 0 then
    require (← impliesT chosen (← notT acc.1[i - 1]!.alive)) "initial slot order"
  if let .appendEntries a := p then
    if cs.size > 1 && a.prev_idx < a.idx then
      let same ←
        foldAll (.int a.prev_idx) (.int (a.idx - 1))
          fun k => do
            SSet.eqS (← (msgEntries m).arrs.mapM (select · k))
              (← (msgEntries s.msg).arrs.mapM (select · k))
      require (← impliesT ready same) "ambiguous delivery"
  let alive ← andL [s.alive,← notT chosen]
  return .yield (acc.1.set! i {s with alive},flags)

private theorem trialDM_eq (cs : Array (Slot × Nat)) (sel : Tm) (p : Replay.Packet)
    (m : SMsg) (j : Nat) (hj : j < cs.size) (acc : Picks)
    : trialDM cs sel p m j hj acc
      = liftM ((fun a => ForInStep.yield a) <$> slotTrial cs sel p m j acc) := by
  unfold trialDM slotTrial
  rw [getElem!_pos cs j hj]
  generalize cs[j] = a
  rcases a with ⟨s,i⟩
  cases p
  all_goals try (rename_i r; cases amb : (cs.size > 1 && r.prev_idx < r.idx))
  all_goals cases pkt : s.packet <;> cases pos : decide (i > 0)
  all_goals simp only [slotReady,pkt,Option.isNone_none,Option.isNone_some,Option.isSome_none,Option.isSome_some,
    Bool.false_and,Bool.true_and,Bool.false_eq_true,ite_true,ite_false,pure_bind]
  all_goals try rw [pos]
  all_goals try rw [amb]
  all_goals rfl

private theorem trials_lift (cs : Array (Slot × Nat)) (sel : Tm) (p : Replay.Packet)
    (m : SMsg) (slots : Array Slot)
    : forIn' [:cs.size] (slots,(#[] : Array Tm))
        (fun j (h : j ∈ [:cs.size]) acc => trialDM cs sel p m j h.2.1 acc)
      = liftM (slotScan cs sel p m slots) := by
  simp only [slotScan,show (fun x : Picks => (pure x : BuildM Picks)) = pure from rfl,bind_pure,
    Std.Legacy.Range.forIn'_eq_forIn'_range',Std.Legacy.Range.forIn_eq_forIn_range']
  apply run_dm_loop; intro i hi acc
  rw [trialDM_eq]; rfl

private def stageScanDM (cs : Array (Slot × Nat)) (sel : Tm) (p : Replay.Packet)
    (m : SMsg) (slots : Array Slot)
    : Gen.DM Picks :=
  forIn' [:cs.size] (slots,#[])
    fun j (h : j ∈ [:cs.size]) acc => trialDM cs sel p m j h.2.1 acc

private def postScanDM (src dst : Nat) (c : Ctx) (m : SMsg) (acc : Picks)
    : Gen.DM Unit := do
  if (← read).cfg.invariant && !acc.2.isEmpty then
    let initial := (← getThe Sys).initial
    for (t,why)
        in ← InitInvariant.constrainMessage src dst (fun i => initial[i]!.1)
              (← orL acc.2.toList) m do
      require t why
  Gen.setPool (src,dst) acc.1
  Gen.runStep dst (fun st => Gen.receive c dst src st m) "receive"

private def deliverStage (src dst : Nat) (p : Replay.Packet) : Gen.DM Unit := do
  let c := (← read).c
  let slots := (← getThe Sys).pool.getD (src,dst) #[]
  let cs := channelCandidates slots p
  if cs.isEmpty then falsify "no pending packet"; return
  let sel ← Gen.choose cs.size
  let (tag,t,fields) := Gen.packetFields p
  let entries ←
    match p with
    | .appendEntries r => do
        let arrs ← Gen.mux (cs.map fun (s,_) => (msgEntries s.msg).arrs) sel
        pure (some {arrs,off := .int r.prev_idx,len := .int (r.idx - r.prev_idx) : SList})
    | _ => pure none
  let m ← Gen.mkMsg c tag (.int t) fields entries
  let result ← stageScanDM cs sel p m slots
  postScanDM src dst c m result

private theorem deliverStage_eq (src dst : Nat) (p : Replay.Packet)
    : Gen.deliver src dst p = deliverStage src dst p :=
  rfl

private theorem run_requireArray (xs : Array (Tm × String))
    : (forIn xs PUnit.unit
          (fun (t,why) _ => do liftM (require t why); pure (.yield PUnit.unit))
        : Gen.DM Unit)
      = liftM (requireBatch xs) := by
  have loop (ys : List (Tm × String)) :
      (forIn ys () (fun (t,why) _ => do liftM (require t why); pure (.yield ())) : Gen.DM Unit) =
        liftM (seqList ys (fun a => require a.1 a.2)) := by
    induction ys with
    | nil => rfl
    | cons a ys ih =>
        simp only [seqList,List.forIn_cons,bind_assoc,pure_bind] at *
        rw [ih]; rfl
  rw [requireBatch_eq,← Array.forIn_toList]; exact loop _

private theorem postScan_eq (env : Env) (sys : Sys) (src dst : Nat) (m : SMsg)
    (acc : Picks) (ir : Program)
    : postScanDM src dst env.c m acc env sys ir 0
      = Gen.runStep dst (fun st => Gen.receive env.c dst src st m) "receive"
          env {sys with pool := sys.pool.insert (src,dst) acc.1}
          (checkDeliveryCut env.cfg.invariant src dst (fun i => sys.initial[i]!.1) acc.2 m
            ir 0).2 0 := by
  unfold postScanDM
  rw [run_read]
  have get {α} (f : Sys → Gen.DM α) :
      ((getThe Sys : Gen.DM Sys) >>= f) env sys ir 0 = f sys env sys ir 0 := rfl
  have gm {α β} (x : GM α) (f : α → Gen.DM β) :
      (liftM x >>= f) env sys ir 0 = f (x 0) env sys ir 0 := rfl
  have gb {α β} (x : GM α) (f : α → BuildM β) :
      (liftM x >>= f) ir 0 = f (x 0) ir 0 := rfl
  have build {α β} (x : BuildM α) (f : α → Gen.DM β) :
      (liftM x >>= f) env sys ir 0 = f (x ir 0).1 env sys (x ir 0).2 0 := rfl
  have pool {α} (f : Unit → Gen.DM α) (q : Program) :
      (Gen.setPool (src,dst) acc.1 >>= f) env sys q 0 = f () env {sys with pool := sys.pool.insert (src,dst) acc.1} q 0 := rfl
  by_cases enabled : (env.cfg.invariant && !acc.2.isEmpty) = true
  · simp only [enabled,ite_true,checkDeliveryCut,run_requireArray,get,gm,gb,build,pool]
    apply congrArg (fun q => Gen.runStep dst (fun st => Gen.receive env.c dst src st m) "receive"
      env {sys with pool := sys.pool.insert (src,dst) acc.1} q 0)
    generalize InitInvariant.constrainMessage src dst (fun i => sys.initial[i]!.1) (orL acc.2.toList 0) m 0 = terms
    rfl
  · simp only [enabled,checkDeliveryCut]; rfl

private theorem run_delivery_stages (env : Env) (sys : Sys) (src dst : Nat)
    (p : Replay.Packet) (ir : Program)
    (nonempty : (channelCandidates (sys.pool.getD (src,dst) #[]) p).isEmpty = false)
    : let slots := sys.pool.getD (src,dst) #[]
      let cs := channelCandidates slots p
      let (sel,q) := choice cs.size ir 0
      let msg := rebuildMessage env.c cs sel p 0
      let (acc,q') := slotScan cs sel p msg slots q 0
      executeDelivery env sys src dst p ir 0
      = executeNode env {sys with pool := sys.pool.insert (src,dst) acc.1} dst
          (fun st => Gen.receive env.c dst src st msg) "receive"
          (checkDeliveryCut env.cfg.invariant src dst (fun i => sys.initial[i]!.1) acc.2
            msg q' 0).2
          0 := by
  let slots := sys.pool.getD (src,dst) #[]
  let cs := channelCandidates slots p
  let sel := (choice cs.size ir 0).1
  let q := (choice cs.size ir 0).2
  let msg := rebuildMessage env.c cs sel p 0
  let after := slotScan cs sel p msg slots q 0
  have sysRead {α} (f : Sys → Gen.DM α) :
      ((getThe Sys : Gen.DM Sys) >>= f) env sys ir 0 = f sys env sys ir 0 := rfl
  have eq : Gen.deliver src dst p env sys ir 0 = postScanDM src dst env.c msg after.1 env sys after.2 0 := by
    rw [deliverStage_eq]
    simp only [deliverStage,run_read,sysRead,nonempty,Bool.false_eq_true,ite_false,stageScanDM,trials_lift]
    cases p <;> rfl
  rw [postScan_eq] at eq
  exact congrArg (fun z : (Unit × Sys) × Program => (z.1.2,z.2)) eq

private theorem scan_flags (cs : Array (Slot × Nat)) (sel : Tm) (p : Replay.Packet)
    (m : SMsg) (idx : List Nat) (acc : Picks)
    : (scanAlong cs sel p m acc idx).1.2.toList
      = acc.2.toList
        ++ idx.filterMap (β := Tm)
            (fun i => if cs[i]!.1.packet.isNone then some (eqK sel i 0) else none) := by
  induction idx generalizing acc with
  | nil => simp [scanAlong]
  | cons i idx ih =>
      simp only [scanAlong,ih,List.filterMap_cons,afterTrial]
      generalize cs[i]! = a; cases a with
      | mk s k =>
          cases s.packet.isNone <;> simp

private theorem scan_accepts {w : InputWorld} (cs : Array (Slot × Nat)) (sel : Tm)
    (p : Replay.Packet) (m : SMsg) (slots : Array Slot) (ir : Program)
    (sat : Accepts (slotScan cs sel p m slots ir 0).2 w.σ)
    : Accepts ir w.σ
      ∧ (∀ i (hi : i < cs.size),
          (impliesT (eqK sel i 0) (slotReady cs[i].1 p 0) 0).eval w.σ closedEnv
          = .bool true)
      ∧ ∀ a ∈ cs, (ambiguityGuard p cs.size m a.1 0).eval w.σ closedEnv = .bool true := by
  let state := scanAlong cs sel p m (slots,#[]) (List.range cs.size)
  have normalized : (slotScan cs sel p m slots ir 0).2 = (requireBatch state.2.toArray ir 0).2 :=
    congrArg Prod.snd (run_slotScan ..)
  rw [normalized] at sat
  obtain ⟨old,roots⟩ := (require_clauses_iff state.2.toArray ir w.σ).1 sat
  have emit (idx : List Nat) (acc : Picks) (i : Nat) (hi : i ∈ idx) :
      let a := cs[i]!
      (impliesT (eqK sel i 0) (slotReady a.1 p 0) 0,"no matching pending packet") ∈ (scanAlong cs sel p m acc idx).2 ∧
        (ambiguityGuard p cs.size m a.1 0,"ambiguous delivery") ∈ (scanAlong cs sel p m acc idx).2 := by
    induction idx generalizing acc with
    | nil => contradiction
    | cons h is ih =>
        rcases List.mem_cons.mp hi with rfl|sub
        · simp [scanAlong,trialGuards]
        · obtain ⟨x,y⟩ := ih (afterTrial cs sel h acc) sub
          exact ⟨List.mem_append_right _ x,List.mem_append_right _ y⟩
  refine ⟨old,?_,?_⟩
  · intro i hi
    have v := roots _ (List.mem_toArray.mpr (emit _ (slots,#[]) i (List.mem_range.mpr hi)).1)
    simpa only [getElem!_pos cs i hi] using v
  · intro a ha; obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem ha
    have v := roots _ (List.mem_toArray.mpr (emit _ (slots,#[]) i (List.mem_range.mpr hi)).2)
    simpa only [getElem!_pos cs i hi] using v

private theorem cut_before (on : Bool) (src dst : Nat) (atCut : Nat → SNode)
    (flags : Array Tm) (m : SMsg) (p : Program) (σ : Assignment)
    : Accepts (checkDeliveryCut on src dst atCut flags m p 0).2 σ → Accepts p σ := by
  unfold checkDeliveryCut; split
  · let terms : Array (Tm × String) := InitInvariant.constrainMessage src dst atCut (orL flags.toList 0) m 0
    exact fun h => ((require_clauses_iff terms p σ).1 h).1
  · exact id

theorem deliver_sound (spec : NodeModelSpecs) (inv : InvariantSpecs) (w : InputWorld)
    (env : Env) (sys : Sys) (src dst : Nat) (hs : src < env.c.n) (hd : dst < env.c.n)
    (source target : String) (p : Replay.Packet)
    (ids : env.header.nodeId source = .ok src) (idt : env.header.nodeId target = .ok dst)
    (o : Replay.Origin) (r : Replay.ReplayState)
    (order : r.state.nodes = currentNodes w env sys) (state : StateFields w env.c.n sys)
    (cut : Model.State)
    (cutOrder : cut.nodes = cutNodes w.σ closedEnv env.c.n (fun i => sys.initial[i]!.1))
    (initial
      : ∀ i < env.c.n,
          NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L sys.initial[i]!.1)
    (ir : Program) (pool : ChannelRep w env.c.n src dst r (sys.pool.getD (src,dst) #[]))
    (slots : ∀ s ∈ sys.pool.getD (src,dst) #[], SlotRep w env.c.n s)
    (covers
      : w.Covers (choice (channelCandidates (sys.pool.getD (src,dst) #[]) p).size ir 0).2)
    : Accepts (executeDelivery env sys src dst p ir 0).2 w.σ
      → Accepts ir w.σ
        ∧ (Replay.runInstruction env.header r (.action (.receive source target p) o)).isOk
        ∧ ∃ (j : Nat) (hi : j < (channelCandidates (sys.pool.getD (src,dst) #[]) p).size),
            let s := (channelCandidates (sys.pool.getD (src,dst) #[]) p)[j].1
            ((choice (channelCandidates (sys.pool.getD (src,dst) #[]) p).size ir 0).1.eval
                w.σ closedEnv
              = .int j)
            ∧ (slotReady s p 0).eval w.σ closedEnv = .bool true
            ∧ selectWire r src dst p
              = .ok ⟨src,dst,decodeMessage w.σ closedEnv env.c.n s.msg⟩
            ∧ (env.cfg.invariant = true
                → s.packet = none
                → messageCheck cut ⟨src,dst,decodeMessage w.σ closedEnv env.c.n s.msg⟩
                  = .ok ()) := by
  let input := sys.pool.getD (src,dst) #[]
  let cs := channelCandidates input p
  by_cases empty : cs.isEmpty = true
  · obtain ⟨eq,_⟩ := deliver_noCandidates w env sys r src dst source target p o ir ids idt pool slots empty
    rw [eq]; exact fun h => ((falsify_program ir _).2 h.1).elim
  · have existsSlot : 0 < cs.size := by
      exact Nat.pos_of_ne_zero (fun z => empty (Array.isEmpty_iff.mpr (Array.size_eq_zero_iff.mp z)))
    let sel := (choice cs.size ir 0).1
    let q := (choice cs.size ir 0).2
    let m := rebuildMessage env.c cs sel p 0
    let after := slotScan cs sel p m input q 0
    let cutIR := (checkDeliveryCut env.cfg.invariant src dst (fun i => sys.initial[i]!.1) after.1.2 m after.2 0).2
    let next := {sys with pool := sys.pool.insert (src,dst) after.1.1}
    have run : executeDelivery env sys src dst p ir 0 = executeNode env next dst (fun st => Gen.receive env.c dst src st m) "receive" cutIR 0 :=
      run_delivery_stages env sys src dst p ir (Bool.eq_false_iff.mpr empty)
    intro sat; rw [run] at sat
    have beforeCut : Accepts cutIR w.σ := by
      rw [runStep_eq] at sat
      exact ((require_accepts_iff ..).1 sat).1
    have scanned : Accepts after.2 w.σ := cut_before env.cfg.invariant src dst _ after.1.2 m after.2 w.σ beforeCut
    obtain ⟨old,roots,clashes⟩ := scan_accepts (w := w) cs sel p m input q scanned
    obtain ⟨j,hj,val,wf,oldEq,_⟩ := choice_actual w cs.size existsSlot ir covers
    have select := (deliveryGuards_iff w input r slots pool p _ j hj wf val).1 ⟨roots,clashes⟩
    have good (a : Slot × Nat) (mem : a ∈ cs) : SlotRep w env.c.n a.1 := slots _ (Array.fst_mem_of_mem_zipIdx (Array.mem_filter.mp mem).1)
    have im := ((selectWire_iff ..).1 select.2).2.1.2.2
    obtain ⟨⟨L,enc⟩,read⟩ := rebuildMessage_spec spec w cs sel p j hj good wf val im
    have selected : selectWire r src dst p = .ok ⟨src,dst,decodeMessage w.σ closedEnv env.c.n m⟩ := by rw [show decodeMessage w.σ closedEnv env.c.n m = _ from read]; exact select.2
    have result := receiveStep_spec spec w env next r src dst hs hd source target p ids idt o state order m enc selected cutIR
    have flags : after.1.2 = (initialSelectors cs sel 0).toArray := by
      have ex := congrArg (fun z : Picks × Program => z.1.2.toList) (run_slotScan cs sel p m input q)
      apply Array.toList_inj.mp
      exact ex.trans (by simp [scan_flags,initialSelectors])
    have checked : Accepts (checkDeliveryCut env.cfg.invariant src dst (fun i => sys.initial[i]!.1)
        (initialSelectors cs sel 0).toArray m after.2 0).2 w.σ := by rw [← flags]; exact beforeCut
    have initGood := ((checkDeliveryCut_spec inv w env.cfg.invariant src dst hs hd _ initial cut cutOrder m enc cs sel j hj wf val after.2).2.2.1 checked).2
    refine ⟨oldEq.1 old,(result.2.2.1.1 sat).2,j,hj,val,select.1,select.2,?_⟩
    simpa only [show decodeMessage w.σ closedEnv env.c.n m = _ from read] using initGood

/-- Initial slots are consumed in index order; reported sends have no such constraint. -/
def InSlotOrder (w : InputWorld) (slots : Array Slot) (a : Slot × Nat) :=
  a.1.packet = none → 0 < a.2 → (slots[a.2 - 1]!.alive.eval w.σ closedEnv).b = false

private theorem scan_complete (w : InputWorld) (slots : Array Slot) (p : Replay.Packet)
    (m : SMsg) (sel : Tm) (j : Nat) (idx : j < (channelCandidates slots p).size)
    (ws : TmWF w.I emptySlots 0 sel .int) (ev : sel.eval w.σ closedEnv = .int j)
    (order : InSlotOrder w slots (channelCandidates slots p)[j])
    (ready
      : ∀ i (hi : i < (channelCandidates slots p).size),
          (impliesT (eqK sel i 0) (slotReady (channelCandidates slots p)[i].1 p 0) 0).eval
            w.σ closedEnv
          = .bool true)
    (uni
      : ∀ a ∈ channelCandidates slots p,(ambiguityGuard p (channelCandidates slots p).size
                                          m a.1 0).eval
                                          w.σ closedEnv
                                        = .bool true)
    (aliveWF : ∀ s ∈ slots, TmWF w.I emptySlots 0 s.alive .bool) (ir : Program)
    (old : Accepts ir w.σ)
    : Accepts (slotScan (channelCandidates slots p) sel p m slots ir 0).2 w.σ := by
  let cs := channelCandidates slots p
  let consistent (acc : Picks) := acc.1.size = slots.size ∧ ∀ k (hk : k < slots.size),
    TmWF w.I emptySlots 0 acc.1[k]!.alive .bool ∧
      ((slots[k].alive.eval w.σ closedEnv).b = false → (acc.1[k]!.alive.eval w.σ closedEnv).b = false)
  have chosen (i : Nat) : (eqK sel i 0).eval w.σ closedEnv = .bool (decide (i = j)) := by
    exact (actual_bool ((wf_eqK ws i).eval_hasSort _ _ w.typed (by intro i _ z; omega))).trans (congrArg Value.bool (selected_index ev i))
  have stable (i : Nat) (hi : i < cs.size) (acc : Picks) (good : consistent acc) :
      consistent (afterTrial cs sel i acc) := by
    let a := cs[i]
    have src := Array.mem_zipIdx' (Array.mem_filter.mp (Array.getElem_mem (xs := cs) hi)).1
    have ok : a.2 < slots.size := src.1
    have atSlot : a.1 = slots[a.2] := src.2
    let v := andL [a.1.alive,notT (eqK sel i 0) 0] 0
    let old := a.1
    have next : (afterTrial cs sel i acc).1 = acc.1.set! a.2 {old with alive := v} := by
      simp [afterTrial,getElem!_pos,hi,a,v,old]
    have rep : ∀ k (hk : k < slots.size), TmWF w.I emptySlots 0 acc.1[k]!.alive .bool ∧
        ((slots[k].alive.eval w.σ closedEnv).b = false → (acc.1[k]!.alive.eval w.σ closedEnv).b = false) := good.2
    refine ⟨by rw [next]; simp [Array.set!_eq_setIfInBounds,good.1],?_⟩
    intro k hk; rw [next]
    rw [Array.set!_eq_setIfInBounds,getElem!_pos _ k (by simp [good.1,hk]),Array.getElem_setIfInBounds]
    split
    · rename_i eq; subst k
      have g : TmWF w.I emptySlots 0 a.1.alive .bool := by rw [atSlot]; exact aliveWF _ (Array.getElem_mem ..)
      refine ⟨wf_andL (by simpa using And.intro g (wf_not (wf_eqK ws i))),?_⟩
      intro dead
      change ((andL [a.1.alive,notT (eqK sel i 0) 0] 0).eval w.σ closedEnv).b = false
      rw [eval_and,atSlot]; simp [dead]
    · simpa only [getElem!_pos acc.1 k (good.1 ▸ hk)] using rep k hk
  have trial (i : Nat) (hi : i < cs.size) (acc : Picks) (good : consistent acc) :
      ∀ pair ∈ trialGuards cs sel p m i acc,pair.1.eval w.σ closedEnv = .bool true := by
    let a := cs[i]
    have src := Array.mem_zipIdx' (Array.mem_filter.mp (Array.getElem_mem (xs := cs) hi)).1
    have sym : (if a.1.packet.isNone && a.2 > 0 then impliesT (eqK sel i 0) (notT acc.1[a.2-1]!.alive 0) 0 else .bool true).eval w.σ closedEnv = .bool true := by
      split
      · rename_i cond
        obtain ⟨none,pos⟩ := Bool.and_eq_true_iff.mp cond
        have k : a.2-1 < slots.size := Nat.lt_of_le_of_lt (Nat.sub_le ..) src.1
        have pred := good.2 (a.2-1) k
        have selB : TmWF w.I emptySlots 0 (eqK sel i 0) .bool := wf_eqK (by assumption) _
        have root := wf_implies selB (wf_not pred.1)
        rw [actual_bool (root.eval_hasSort _ _ w.typed (by intro i _ z; omega)),Value.bool.injEq,eval_implies,chosen]
        by_cases ij : i = j
        · subst i
          have no := order (Option.isNone_iff_eq_none.mp none) (decide_eq_true_eq.mp pos)
          change (slots[a.2-1]!.alive.eval w.σ closedEnv).b = false at no
          have dead := pred.2 (by simpa only [getElem!_pos slots (a.2-1) k] using no)
          have value := actual_bool (pred.1.eval_hasSort w.σ closedEnv w.typed (by intro i _ z; omega))
          simp [eval_not,Value.neg,show acc.1[a.2-1]!.alive.eval w.σ closedEnv = .bool false from value.trans (congrArg Value.bool dead),Value.b]
        · simp [ij,Value.neg]
      · rfl
    simp only [trialGuards,getElem!_pos cs i hi,List.forall_mem_cons,List.not_mem_nil,false_implies,implies_true,and_true]
    exact ⟨ready i hi,sym,uni a (Array.getElem_mem ..)⟩
  have all (is : List Nat) (acc : Picks) (valid : ∀ i ∈ is,i < cs.size) (good : consistent acc) :
      ∀ pair ∈ (scanAlong cs sel p m acc is).2, pair.1.eval w.σ closedEnv = .bool true := by
    induction is generalizing acc with
    | nil => simp [scanAlong]
    | cons h is ih =>
        have hi := valid h (by simp)
        simp only [scanAlong,List.forall_mem_append]
        exact ⟨
          trial h hi acc good,
          ih _ (fun i a => valid i (by simp [a])) (stable h hi acc good)
        ⟩
  have good : consistent (slots,#[]) := ⟨rfl,fun k hk => by rw [getElem!_pos slots k hk]; exact ⟨aliveWF _ (Array.getElem_mem ..),id⟩⟩
  let res := scanAlong cs sel p m (slots,#[]) (List.range cs.size)
  have norm : (slotScan cs sel p m slots ir 0).2 = (requireBatch res.2.toArray ir 0).2 := congrArg Prod.snd (run_slotScan cs sel p m slots ir)
  rw [norm]; exact (require_clauses_iff res.2.toArray ir w.σ).2
    ⟨
      old,
      fun a ma =>
        all _ _ (fun _ hm => List.mem_range.mp hm) good a (List.mem_toArray.mp ma)
    ⟩

/-- Completeness for one actual delivery using the chosen occurrence. The
ordering premise is needed only for initial slots and is about the incoming pool,
not any intermediate symbolic state of the candidate scan. -/
theorem deliver_complete_at (spec : NodeModelSpecs) (inv : InvariantSpecs)
    (w : InputWorld) (env : Env) (sys : Sys) (src dst : Nat) (hs : src < env.c.n)
    (hd : dst < env.c.n) (source target : String) (p : Replay.Packet)
    (ids : env.header.nodeId source = .ok src) (idt : env.header.nodeId target = .ok dst)
    (o : Replay.Origin) (r : Replay.ReplayState)
    (order : r.state.nodes = currentNodes w env sys) (state : StateFields w env.c.n sys)
    (cut : Model.State)
    (cutOrder : cut.nodes = cutNodes w.σ closedEnv env.c.n (fun i => sys.initial[i]!.1))
    (initial
      : ∀ i < env.c.n,
          NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L sys.initial[i]!.1)
    (ir : Program) (pool : ChannelRep w env.c.n src dst r (sys.pool.getD (src,dst) #[]))
    (slots : ∀ s ∈ sys.pool.getD (src,dst) #[], SlotRep w env.c.n s)
    : let input := sys.pool.getD (src,dst) #[]
      let cs := channelCandidates input p
      let (sel,q) := choice cs.size ir 0
      ∀ j (hj : j < cs.size),
        TmWF w.I emptySlots 0 sel .int
        → sel.eval w.σ closedEnv = .int j
        → Accepts q w.σ
        → InSlotOrder w input cs[j]
        → (slotReady cs[j].1 p 0).eval w.σ closedEnv = .bool true
        → selectWire r src dst p
          = .ok ⟨src,dst,decodeMessage w.σ closedEnv env.c.n cs[j].1.msg⟩
        → (env.cfg.invariant = true
            → cs[j].1.packet = none
            → messageCheck cut ⟨src,dst,decodeMessage w.σ closedEnv env.c.n cs[j].1.msg⟩
              = .ok ())
        → (Replay.runInstruction env.header r (.action (.receive source target p) o)).isOk
        → Accepts (executeDelivery env sys src dst p ir 0).2 w.σ := by
  let input := sys.pool.getD (src,dst) #[]
  let cs := channelCandidates input p
  let sel := (choice cs.size ir 0).1
  let q := (choice cs.size ir 0).2
  dsimp only
  intro j hj ws ev old ordered live selected msgValid success
  let m := rebuildMessage env.c cs sel p 0
  let after := slotScan cs sel p m input q 0
  let cutIR := (checkDeliveryCut env.cfg.invariant src dst (fun i => sys.initial[i]!.1) after.1.2 m after.2 0).2
  let next := {sys with pool := sys.pool.insert (src,dst) after.1.1}
  have enough : j < cs.size := hj
  have nonempty : cs.isEmpty = false := Bool.eq_false_iff.mpr (fun bad => by
    have size := congrArg Array.size (Array.isEmpty_iff.mp bad); change cs.size = 0 at size; omega)
  have run : executeDelivery env sys src dst p ir 0 = executeNode env next dst (fun st => Gen.receive env.c dst src st m) "receive" cutIR 0 :=
    run_delivery_stages env sys src dst p ir nonempty
  rw [run]
  obtain ⟨gates,uni⟩ := (deliveryGuards_iff w input r slots pool p sel j hj ws ev).2 ⟨live,selected⟩
  have scanned : Accepts after.2 w.σ := scan_complete w input p m sel j hj ws ev ordered gates uni (fun s mem => (slots s mem).1) q old
  have good (a : Slot × Nat) (mem : a ∈ cs) : SlotRep w env.c.n a.1 := slots _ (Array.fst_mem_of_mem_zipIdx (Array.mem_filter.mp mem).1)
  have im := ((selectWire_iff ..).1 selected).2.1.2.2
  obtain ⟨⟨L,enc⟩,read⟩ := rebuildMessage_spec spec w cs sel p j hj good ws ev im
  have flags : after.1.2 = (initialSelectors cs sel 0).toArray := by
    have ex := congrArg (fun z : Picks × Program => z.1.2.toList) (run_slotScan cs sel p m input q)
    apply Array.toList_inj.mp; exact ex.trans (by simp [scan_flags,initialSelectors])
  have checked : Accepts cutIR w.σ := by
    unfold cutIR; rw [flags]
    apply (checkDeliveryCut_spec inv w env.cfg.invariant src dst hs hd _ initial cut cutOrder m enc cs sel j hj ws ev after.2).2.2.2
    exact ⟨scanned,by simpa only [show decodeMessage w.σ closedEnv env.c.n m = _ from read] using msgValid⟩
  have hit : selectWire r src dst p = .ok ⟨src,dst,decodeMessage w.σ closedEnv env.c.n m⟩ := by rw [show decodeMessage w.σ closedEnv env.c.n m = _ from read]; exact selected
  have result := receiveStep_spec spec w env next r src dst hs hd source target p ids idt o state order m enc hit cutIR
  exact result.2.2.1.2 ⟨checked,success⟩

/-! ## Constructing send-selector witnesses -/

/-- A subprogram contributes a consecutive block of legal inputs. Its witness
can be placed in any final assignment; it never prescribes earlier or later inputs. -/
def Supplies (p q : Program) (post : InputWorld → Prop) :=
  ∃ block : SeedBlock,
    q.inputs = p.inputs ++ (block.map Prod.fst).toArray
    ∧ (∀ v ∈ block, InputFits v.1 v.2)
    ∧ ∀ w, block.Loaded w p.inputs.size → w.seeded = true → post w

private theorem Supplies.refl (p : Program) {P : InputWorld → Prop} (h : ∀ w, P w)
    : Supplies p p P :=
  ⟨[],by simp,by simp,fun w _ _ => h w⟩

private theorem Supplies.map {p q P Q} (h : Supplies p q P) (f : ∀ w, P w → Q w)
    : Supplies p q Q := by
  obtain ⟨b,eq,valid,ok⟩ := h
  exact ⟨b,eq,valid,fun w load seed => f w (ok w load seed)⟩

private theorem Supplies.seq {p q r P Q R} (a : Supplies p q P) (b : Supplies q r Q)
    (f : ∀ w, P w → Q w → R w)
    : Supplies p r R := by
  obtain ⟨x,xe,xv,xp⟩ := a
  obtain ⟨y,ye,yv,yp⟩ := b
  refine ⟨
    x ++ y,
    by simp [ye,xe,Array.append_assoc],
    by simpa only [List.mem_append,or_imp,forall_and] using And.intro xv yv,?_
  ⟩
  intro w load seed
  obtain ⟨lx,ly⟩ := SeedBlock.loaded_append.mp load
  exact f w (xp w lx seed) (yp w (by simpa [xe] using ly) seed)

private theorem choice_supplies (n k : Nat) (hk : k < n) (p : Program)
    : Supplies p (choice n p 0).2
        (fun w => (choice n p 0).1.eval w.σ closedEnv = .int k) := by
  obtain ⟨b,eq,valid,ok⟩ := choice_spec n k hk p
  refine ⟨b,congrArg Program.inputs eq,valid,?_⟩
  intro w load seed
  obtain ⟨_,i,_,v,atK⟩ := ok w load
  exact (atK seed) ▸ v

private def pickValues (w : InputWorld) (picks : Array Tm) :=
  picks.toList.map (fun t => (num w.σ closedEnv t).toNat)

private theorem supply_picks (qs : Queue) (ps : List Replay.Packet) (want : List Nat)
    (len : want.length = ps.length) (bounds : ∀ i ∈ want, i < qs.size) (acc : Picks)
    (p : Program)
    : let out := pickBatch qs acc ps p 0
      Supplies p out.2 (fun w => pickValues w out.1.2 = pickValues w acc.2 ++ want) := by
  induction ps generalizing want acc p with
  | nil =>
      cases want <;> first | contradiction | exact Supplies.refl p (fun _ => (List.append_nil _).symm)
  | cons pkt ps ih =>
      cases want with
      | nil => contradiction
      | cons k ks =>
          let step := pickSend qs acc pkt p 0
          let sel := (choice qs.size p 0).1
          have one : Supplies p step.2 (fun w => sel.eval w.σ closedEnv = .int k) := by
            unfold Supplies; change ∃ b : SeedBlock, (pickSend qs acc pkt p 0).2.inputs = _ ∧ _ ∧ _
            rw [pickSend_inputs]; exact choice_supplies qs.size k (bounds k (by simp)) p
          have rest :=
            ih ks (by simpa using len) (fun i hi => bounds i (by simp [hi])) step.1 step.2
          apply Supplies.seq one rest
          intro w head tail
          have sels : step.1.2 = acc.2.push sel := rfl
          change pickValues w (pickBatch qs step.1 ps step.2 0).1.2 = _
          rw [tail,sels]; simp [pickValues,num,head]

/-- Sufficient, finite conditions on the already-allocated queue. Only the
indices, not concrete messages or requests, become new inputs. -/
def PicksMatch (w : InputWorld) (n : Nat) (rows : Array (Tm × Nat × SMsg)) (is : List Nat)
    (packets : List Replay.Packet) :=
  is.Nodup
  ∧ (∀ i ∈ is, i < rows.size)
  ∧ (∀ i < rows.size, (rows[i]!.1.eval w.σ closedEnv).b = true ↔ i ∈ is)
  ∧ is.map (fun i => Replay.Packet.ofMessage (decodeMessage w.σ closedEnv n rows[i]!.2.2))
    = packets

private theorem supplied_channel (env : Env) (sys : Sys) (actor dst : Nat)
    (expected : List (Nat × Replay.Packet)) (p : Program) (is : List Nat)
    (length : is.length = (atTarget dst expected).length)
    (bounds : ∀ i ∈ is,i < (targetQueue dst sys.queued).size)
    (fits : (atTarget dst expected).length ≤ (targetQueue dst sys.queued).size)
    : let out := (checkSendChannel env sys actor dst expected p).2
      Supplies p out
        (fun w =>
          w.Covers out
          → QueueGood w env.c.n sys.queued
          → PicksMatch w env.c.n (targetQueue dst sys.queued) is (atTarget dst expected)
          → Accepts p w.σ
          → Accepts out w.σ) := by
  let rows := targetQueue dst sys.queued
  let s := sys.pool.getD (actor,dst) #[]
  let want := atTarget dst expected
  let mid := pickBatch rows (s,#[]) want p 0
  let out := (checkSendChannel env sys actor dst expected p).2
  have eq : out = (emitMultiplicity rows mid.1.2 mid.2 0).2 := congrArg Prod.snd
    (runChannel_eq env sys actor dst expected sys.queued p fits)
  have h := supply_picks rows want is length bounds (s,#[]) p
  have sameInputs : out.inputs = mid.2.inputs := eq ▸ emitMultiplicity_inputs rows mid.1.2 mid.2
  have supply : Supplies p out (fun w => pickValues w (channelChoices sys actor dst expected p) = is) := by
    obtain ⟨b,bEq,valid,assign⟩ := h
    refine ⟨b,sameInputs.trans bEq,valid,fun w load seeded => ?_⟩
    have v := assign w load seeded
    change pickValues w mid.1.2 = is
    simpa only [pickValues,Array.toList_empty,List.map_nil,List.nil_append] using v
  apply supply.map; intro w v cov good matchP sat
  by_cases positive : 0 < rows.size
  · obtain ⟨_,used,_,indices,_,_,_,_,_,iff⟩ := sendChannel_spec w env sys actor dst expected p positive fits good cov
    have identity : used = is := indices.trans v
    rw [identity] at iff
    exact iff.2 ⟨sat,matchP.1,matchP.2.2⟩
  · have zero : rows = #[] := Array.size_eq_zero_iff.mp (by omega)
    have empty : want = [] := List.length_eq_zero_iff.mp (by change want.length ≤ rows.size at fits; omega)
    have skip : (emitMultiplicity #[] #[] p 0).2 = p := by simp [emitMultiplicity,Std.Legacy.Range.size]; rfl
    change Accepts out w.σ; rw [eq]; unfold mid; rw [empty,zero]
    change Accepts (emitMultiplicity #[] #[] p 0).2 w.σ; rw [skip]; exact sat

private theorem runChannel_good (env : Env) (sys : Sys) (actor dst : Nat)
    (expected : List (Nat × Replay.Packet)) (queue : Queue) (ir : Program)
    (same : sys.queued = queue)
    (fits : (atTarget dst expected).length ≤ (targetQueue dst queue).size)
    : let next := checkSendChannel env sys actor dst expected ir
      sendChannel actor expected queue dst (none,()) env sys ir 0
        = ((.yield (none,()),next.1),next.2)
      ∧ next.1.queued = queue := by
  have step := runChannel_eq env sys actor dst expected queue ir fits
  unfold checkSendChannel; rw [same,step]; exact ⟨rfl,same⟩

private theorem supplied_channels (env : Env) (actor : Nat) (queue : Queue)
    (expected : List (Nat × Replay.Packet)) (picks : Nat → List Nat) (idx : List Nat)
    (sys : Sys) (ir : Program) (same : sys.queued = queue)
    (shape
      : ∀ d ∈ idx,
          (picks d).length = (atTarget d expected).length
          ∧ (∀ i ∈ picks d, i < (targetQueue d queue).size)
          ∧ (atTarget d expected).length ≤ (targetQueue d queue).size)
    : let out := (channelRun env sys actor expected queue idx ir).2
      Supplies ir out
        (fun w =>
          w.Covers out
          → QueueGood w env.c.n queue
          → (∀ d ∈ idx,PicksMatch w env.c.n (targetQueue d queue) (picks d)
                        (atTarget d expected))
          → Accepts ir w.σ
          → Accepts out w.σ) := by
  induction idx generalizing sys ir with
  | nil => exact Supplies.refl ir (fun _ _ _ _ => id)
  | cons d idx ih =>
      obtain ⟨length,bounds,fits⟩ := shape d (by simp)
      let next := checkSendChannel env sys actor d expected ir
      have ⟨step,nextQ⟩ := runChannel_good env sys actor d expected queue ir same fits
      have first :=
        supplied_channel env sys actor d expected ir (picks d) length
          (by simpa only [same] using bounds) (by simpa only [same] using fits)
      have tail := ih next.1 next.2 nextQ (fun i hi => shape i (by simp [hi]))
      rw [channelRun_cons,step]
      apply Supplies.seq first tail
      intro w head rest cov good checked pre
      have mc :=
        (covers_checked cov).prefix
          (channelRun_extends env next.1 actor expected queue idx next.2)
      have accept : Accepts next.2 w.σ :=
        head (fun i hi => ⟨mc.sort i hi,mc.fits i hi⟩) (same ▸ good)
          (by simpa only [same] using checked d (by simp)) pre
      exact rest cov good (fun i hi => checked i (by simp [hi])) accept

private theorem sends_channel_program (env : Env) (sys : Sys) (actor : Nat)
    (sends : List Replay.NativeSend) (expected : List (Nat × Replay.Packet))
    (resolved : nativeImages env.header sends = some expected) (ir : Program)
    : (executeSends env sys actor sends ir 0).2
      = (channelRun env sys actor expected sys.queued env.c.nodes ir).2 := by
  have target := resolveTargets env.header sends expected resolved env rfl sys ir
  have bindDM {α β} (m : Gen.DM α) (f : α → Gen.DM β) (s : Sys) (p : Program) :
      (m >>= f) env s p 0 = f (m env s p 0).1.1 env (m env s p 0).1.2 (m env s p 0).2 0 := rfl
  let run := channelRun env sys actor expected sys.queued env.c.nodes ir
  change (Gen.observeSends actor sends env sys ir 0).2 = _
  rw [sendStage_eq]; simp only [sendStage,bindDM,target]
  change ((match run.1.1.1 with
      | some x => pure x
      | none => modifyThe Sys (fun s => {s with queued := #[]}) : Gen.DM Unit) env run.1.2 run.2 0).2 = _
  cases run.1.1.1 <;> rfl

private theorem observeSends_inputsOK (env : Env) (sys : Sys) (actor : Nat)
    (sends : List Replay.NativeSend) (ir : Program) (ok : InputsOK ir)
    : InputsOK (executeSends env sys actor sends ir 0).2 :=
  frame_observeSends actor sends env sys ir 0 ok

def ExtendsWorld (old new : InputWorld) :=
  ∀ i s, old.I i = some s → new.I i = some s ∧ new.σ i = old.σ i

/-- Allocate the selected witness without changing any input visible to an old
typed term. The new input world is constructed before proving any new assertions. -/
theorem Supplies.realize {p q : Program} {P} (h : Supplies p q P) (wf : ProgramWF p)
    (ok : InputsOK p) (ok' : InputsOK q) (σ : Assignment) (model : Accepts p σ)
    : let w := actualWorld ok model.2 false
      ∃ new : InputWorld,
        new.I = inputSorts q
        ∧ new.Covers q
        ∧ ExtendsWorld w new
        ∧ Accepts p new.σ
        ∧ P new := by
  obtain ⟨block,eq,valid,post⟩ := h
  let staged := pushDecls p (block.map Prod.fst).toArray
  let τ := seedAssignment p block σ
  have m : ProgramModels staged τ := seed_models wf ok model.2 block valid
  have si : q.inputs = staged.inputs := eq
  have os : InputsOK staged := by intro i hi; have v := ok' i (si ▸ hi); simpa only [si] using v
  let new := actualWorld os m true
  have cv : new.Covers q := by
    intro i hi; have h : i < staged.inputs.size := si ▸ hi
    have s : new.I i = some staged.inputs[i].2 := by simp [new,actualWorld,inputSorts,h,getElem?_pos]
    have legal : InputFits staged.inputs[i] (new.σ i) := actual_fits os m h
    simpa only [si] using And.intro s legal
  have load : block.Loaded new p.inputs.size := loaded_block (q := staged) rfl os m true (fun _ _ hi => seed_fresh p block σ hi)
  refine ⟨
    new,
    funext (fun i => by simp [new,actualWorld,inputSorts,si]),
    cv,?_,?_,
    post new load rfl
  ⟩
  · intro i s cur; change inputSorts p i = some s at cur
    refine ⟨sort_frame p block cur,?_⟩
    by_cases small : i < p.inputs.size
    · exact seed_old small
    · simp [inputSorts,getElem?_neg p.inputs i small] at cur
  · refine ⟨model.1,models_from_fits (fun i hi => ?_) m.2⟩
    exact (show new.σ i = σ i from seed_old hi) ▸ actual_fits ok model.2 hi

private theorem ExtendsWorld.term {a b : InputWorld} (h : ExtendsWorld a b) {B d t s}
    (w : TmWF a.I B d t s)
    : TmWF b.I B d t s ∧ t.eval b.σ = t.eval a.σ :=
  ⟨
    w.monoInputs (fun i s hi => (h i s hi).1),
    (eval_inputs_agree w (fun i s hi => (h i s hi).2.symm)).symm
  ⟩

private theorem ExtendsWorld.fields {a b : InputWorld} (h : ExtendsWorld a b) {B d ss ts}
    (w : FieldsWF a.I B d ss ts) (e : Assignment)
    : FieldsWF b.I B d ss ts ∧ evalFields b.σ e ts = evalFields a.σ e ts := by
  refine ⟨⟨w.width,fun i hi => (h.term (w.field i hi)).1⟩,?_⟩
  apply Array.ext (by simp [evalFields]); intro i hi _
  have lt : i < ts.size := by simpa [evalFields] using hi
  have v := congrFun (h.term (w.field i (w.width ▸ lt))).2 e
  simpa only [evalFields,Array.getElem_map,getElem!_pos ts i lt] using v

private theorem ExtendsWorld.log {a b : InputWorld} (h : ExtendsWorld a b) {B d e n l}
    (w : LogEnc a.I B d a.σ e n l)
    : LogEnc b.I B d b.σ e n l ∧ decodeLog b.σ e n l = decodeLog a.σ e n l := by
  have wa := h.fields w.wf.arrays e
  have off := congrFun (h.term w.wf.off).2 e
  have len := congrFun (h.term w.wf.len).2 e
  have length : num b.σ e l.len = num a.σ e l.len := congrArg Value.i len
  have row (i : Int) : rowAt b.σ e l i = rowAt a.σ e l i := by simp only [rowAt,wa.2,num,off]
  refine ⟨
    ⟨⟨(h.term w.wf.off).1,(h.term w.wf.len).1,wa.1⟩,?_,?_,?_,?_⟩,
    by simp only [decodeLog,length,row]
  ⟩
  · simpa only [num,off] using w.offset
  · simpa only [num,len] using w.length
  · intro j hj
    rw [congrFun (h.term (w.wf.array hj)).2 e]; exact w.sorted j hj
  · intro i hi; rw [row]; exact w.masked i (length ▸ hi)

private theorem ExtendsWorld.message {a b : InputWorld} (h : ExtendsWorld a b) {n L m}
    (w : MsgEnc a.I emptySlots 0 a.σ closedEnv n L m)
    : MsgEnc b.I emptySlots 0 b.σ closedEnv n L m
      ∧ decodeMessage b.σ closedEnv n m = decodeMessage a.σ closedEnv n m
      ∧ (WireOrigin a m → WireOrigin b m) := by
  let e := closedEnv
  have log := h.log w.entries
  have values := (h.fields w.wf e).2
  have ev (j : Nat) : m[j]!.eval b.σ e = m[j]!.eval a.σ e := by
    simpa only [evalFields_getBang] using congrArg (fun vs : Array Value => vs[j]!) values
  have nums (j : Nat) : num b.σ e m[j]! = num a.σ e m[j]! := congrArg Value.i (ev _)
  refine ⟨
    ⟨(h.fields w.wf e).1,log.1,fun j hj => ?_,fun j hj ht => ?_,?_,fun j hj => ?_⟩,?_,?_
  ⟩
  · exact ev j ▸ w.header j hj
  · exact nums j ▸ w.naturals j hj ht
  · exact nums _ ▸ w.tag
  · exact nums _ ▸ w.indices j hj
  · change decodeMessage b.σ e n m = decodeMessage a.σ e n m
    simp only [decodeMessage,nums,ev,show decodeLog b.σ e n (msgEntries m) = decodeLog a.σ e n (msgEntries m) from log.2]
  · intro org tag pos
    change num b.σ e m[M_ENT_OFF]! = num b.σ e m[M_PREV]!
    rw [nums,nums]; exact org (nums _ ▸ tag) (nums _ ▸ pos)

private theorem queue_extends {a b : InputWorld} (h : ExtendsWorld a b) {n qs}
    (q : QueueGood a n qs)
    : QueueGood b n qs
      ∧ ∀ x ∈ qs,
          x.1.eval b.σ closedEnv = x.1.eval a.σ closedEnv
          ∧ decodeMessage b.σ closedEnv n x.2.2
            = decodeMessage a.σ closedEnv n x.2.2 := by
  have one (x : Tm × Nat × SMsg) (hx : x ∈ qs) := q x hx
  constructor
  · intro x hx; obtain ⟨wt,⟨L,enc⟩,org⟩ := one x hx
    have v := h.message enc; exact ⟨(h.term wt).1,⟨L,v.1⟩,v.2.2 org⟩
  · intro x hx; obtain ⟨wt,⟨_,enc⟩,_⟩ := one x hx
    exact ⟨congrFun (h.term wt).2 _,(h.message enc).2.1⟩

theorem observeSends_complete (env : Env) (sys : Sys) (actor : Nat)
    (sends : List Replay.NativeSend) (r : Replay.ReplayState) (o : Replay.Origin)
    (expected : List (Nat × Replay.Packet))
    (resolved : nativeImages env.header sends = some expected)
    (targets : ∀ a ∈ expected, a.1 < env.c.n)
    (bounded : ∀ e ∈ r.queued, e.target < env.c.n) (ir : Program) (wf : ProgramWF ir)
    (ok : InputsOK ir) (σ : Assignment) (model : Accepts ir σ)
    : let old := actualWorld ok model.2 false
      (∀ a ∈ sys.queued,
        TmWF old.I emptySlots 0 a.1 .bool
        ∧ (∃ L, MsgEnc old.I emptySlots 0 old.σ closedEnv env.c.n L a.2.2)
        ∧ WireOrigin old a.2.2)
      → r.queued.map wireImage
        = (decodeSends σ closedEnv env.c.n sys.queued).map
            (fun (d,m) => (d,Replay.Packet.ofMessage m))
      → Replay.runInstruction env.header r (.observeSends sends o)
        = .ok {r with queued := []}
      → let out := (executeSends env sys actor sends ir 0).2
        ∃ new : InputWorld,
          new.I = inputSorts out
          ∧ ExtendsWorld old new
          ∧ Accepts out new.σ
          ∧ ProgramWF out := by
  classical
  let old := actualWorld ok model.2 false
  let out := (executeSends env sys actor sends ir 0).2
  dsimp only; intro good queued success
  have witnesses := (observeSends_choices_iff old env.c.n sys.queued env.header r sends o expected resolved targets queued bounded).1 success
  let picks (d : Nat) := if hd : d < env.c.n then (witnesses d hd).choose else []
  have source (d : Nat) (hd : d < env.c.n) : PicksMatch old env.c.n (targetQueue d sys.queued) (picks d) (atTarget d expected) := by
    simp only [picks,dite_eq_left hd]; exact (witnesses d hd).choose_spec
  have shape (d) (hd : d < env.c.n) :
      (picks d).length = (atTarget d expected).length ∧
      (∀ i ∈ picks d, i < (targetQueue d sys.queued).size) ∧ (atTarget d expected).length ≤ (targetQueue d sys.queued).size := by
    let rows := targetQueue d sys.queued
    obtain ⟨nd,bds,_,im⟩ := source d hd
    have len : (picks d).length = (atTarget d expected).length := by simpa only [List.length_map] using congrArg List.length im
    have incl : picks d ⊆ List.range rows.size := fun i hi => List.mem_range.mpr (bds _ hi)
    exact ⟨len,bds,by simpa only [List.length_range,len] using nd.length_le_of_subset incl⟩
  have eq : out = _ := sends_channel_program env sys actor sends expected resolved ir
  have seed := supplied_channels env actor sys.queued expected picks env.c.nodes sys ir rfl (fun d hd => shape d (List.mem_range.mp hd))
  rw [← eq] at seed
  obtain ⟨new,sorts,covers,ext,pre,proved⟩ := seed.realize wf ok (observeSends_inputsOK env sys actor sends ir ok) σ model
  obtain ⟨newGood,same⟩ := queue_extends ext good
  have matchNow (d : Nat) (hd : d ∈ env.c.nodes) : PicksMatch new env.c.n (targetQueue d sys.queued) (picks d) (atTarget d expected) := by
    let rows := targetQueue d sys.queued
    have atI (i : Nat) (hi : i < rows.size) := same rows[i] (Array.mem_filter.mp (Array.getElem_mem ..)).1
    obtain ⟨nd,bds,active,im⟩ := source d (List.mem_range.mp hd)
    refine ⟨nd,bds,?_,?_⟩
    · intro i hi; specialize active i hi
      change (rows[i]!.1.eval new.σ closedEnv).b = true ↔ _
      change (rows[i]!.1.eval old.σ closedEnv).b = true ↔ _ at active
      rw [getElem!_pos rows i hi] at active ⊢
      rw [(atI i hi).1]; exact active
    · apply Eq.trans _ im
      apply List.map_congr_left; intro i hi
      have small := bds i hi
      change Replay.Packet.ofMessage (decodeMessage new.σ closedEnv env.c.n rows[i]!.2.2) = _
      rw [getElem!_pos rows i small,(atI i small).2]
  have accepted := proved covers newGood matchNow pre
  have wfOld : CommandsWF new.I ir := by
    intro cmd mem; have oldWF := wf cmd mem
    cases cmd with
    | instr => trivial
    | require t why =>
        exact (ext.term (show TmWF old.I emptySlots 0 t .bool from oldWF)).1
  have generated : decodeSends new.σ closedEnv env.c.n sys.queued = decodeSends σ closedEnv env.c.n sys.queued := by
    unfold decodeSends
    generalize h : sys.queued.toList = xs
    have v (x) (hx : x ∈ xs) := same x (Array.mem_toList_iff.mp (h ▸ hx))
    clear h; induction xs with
    | nil => rfl
    | cons hd tl ih =>
        rcases hd with ⟨pc,d,m⟩; have ⟨ev,im⟩ := v (pc,d,m) (by simp)
        change pc.eval new.σ closedEnv = pc.eval σ closedEnv at ev
        change decodeMessage new.σ closedEnv env.c.n m = decodeMessage σ closedEnv env.c.n m at im
        simp only [List.filterMap_cons,ev,im,ih (fun x mem => v x (by simp [mem]))]
  have wfOut := (observeSends_sound new env sys actor sends r o expected ir resolved targets bounded (by rw [generated]; exact queued) newGood covers).1 wfOld
  refine ⟨new,sorts,ext,accepted,?_⟩
  change CommandsWF (inputSorts out) out; rw [← sorts]; exact wfOut

private theorem ExtendsWorld.scalar {a b : InputWorld} (h : ExtendsWorld a b) {s t}
    (w : TermEnc a.I emptySlots 0 a.σ closedEnv s t)
    : TermEnc b.I emptySlots 0 b.σ closedEnv s t :=
  ⟨(h.term w.wf).1,congrFun (h.term w.wf).2 closedEnv ▸ w.sorted⟩

private theorem ExtendsWorld.vector {a b : InputWorld} (h : ExtendsWorld a b) {n s ts}
    (w : VecEnc a.I emptySlots 0 a.σ closedEnv n s ts)
    : VecEnc b.I emptySlots 0 b.σ closedEnv n s ts
      ∧ evalFields b.σ closedEnv ts = evalFields a.σ closedEnv ts := by
  refine ⟨⟨w.1,fun t mem => h.scalar (w.2 t mem)⟩,?_⟩
  apply Array.ext (by simp [evalFields]); intro i hi _
  have lt : i < ts.size := by simpa [evalFields] using hi
  simpa only [evalFields,Array.getElem_map]
    using congrFun (h.term (w.2 ts[i] (Array.getElem_mem ..)).wf).2 closedEnv

private theorem ExtendsWorld.node {a b : InputWorld} (h : ExtendsWorld a b) {n L st}
    (w : NodeEnc a.I emptySlots 0 a.σ closedEnv n L st)
    : NodeEnc b.I emptySlots 0 b.σ closedEnv n L st
      ∧ decodeNode b.σ closedEnv n st = decodeNode a.σ closedEnv n st := by
  have log := h.log w.log
  have nums (t) (ht : t ∈ [st.role,st.ct,st.ci,st.vf,st.rci]) :
      num b.σ closedEnv t = num a.σ closedEnv t := congrArg Value.i (congrFun (h.term (w.integers t ht).wf).2 closedEnv)
  have bits (t) (ht : t ∈ [st.nf,st.pk]) := congrFun (h.term (w.flags t ht).wf).2 closedEnv
  have tab (ts) (mem : ts ∈ [st.sent,st.mi]) (t) (mt : t ∈ ts) :
      num b.σ closedEnv t = num a.σ closedEnv t := congrArg Value.i (congrFun (h.term ((w.peers ts mem).1.2 t mt).wf).2 closedEnv)
  have setEq (ts) (mem : ts ∈ [st.votes,st.pv]) : decodeSet b.σ closedEnv ts = decodeSet a.σ closedEnv ts := by
    ext i; simp only [mem_decodeSet]
    apply and_congr_right; intro hi
    have mt : ts[i]! ∈ ts := by rw [getElem!_pos ts i hi]; exact Array.getElem_mem ..
    rw [congrFun (h.term ((w.votes ts mem).2 _ mt).wf).2 closedEnv]
  have ln := congrArg Value.i (congrFun (h.term w.log.wf.len).2 closedEnv)
  change num b.σ closedEnv st.log.len = num a.σ closedEnv st.log.len at ln
  constructor
  · refine ⟨log.1,fun t mem => h.scalar (w.integers t mem),fun t mem => h.scalar (w.flags t mem),?_,
      fun ts mt => (h.vector (w.votes ts mt)).1,?_,?_,?_,?_,?_,?_,?_⟩
    · intro ts mt; exact ⟨(h.vector (w.peers ts mt).1).1,fun t mem => tab ts mt t mem ▸ (w.peers ts mt).2 _ mem⟩
    · exact nums st.role (by simp) ▸ w.role
    · exact ⟨nums st.ct (by simp) ▸ w.naturals.1,nums st.ci (by simp) ▸ w.naturals.2⟩
    · exact nums st.vf (by simp) ▸ w.votedFor
    · exact nums st.rci (by simp) ▸ w.retired
    · exact ⟨ln ▸ w.indices.1,nums st.ci (by simp) ▸ w.indices.2⟩
    · exact fun t mt => tab st.sent (by simp) t mt ▸ w.sentBound t mt
    · exact fun t mt => tab st.mi (by simp) t mt ▸ w.matchBound t mt
  · simp only [decodeNode,log.2,nums st.role (by simp),nums st.vf (by simp),nums st.rci (by simp),nums st.ct (by simp),nums st.ci (by simp),bits st.nf (by simp),bits st.pk (by simp),
      (h.vector (w.peers st.sent (by simp)).1).2,(h.vector (w.peers st.mi (by simp)).1).2,setEq st.votes (by simp),setEq st.pv (by simp)]

private theorem stepFields_extend {a b : InputWorld} (ext : ExtendsWorld a b) {env sys}
    (fields : StateFields a env.c.n sys)
    : StateFields b env.c.n sys ∧ currentNodes b env sys = currentNodes a env sys := by
  have st (i : Nat) (hi : i < env.c.n) := fields.2.1 i hi
  refine ⟨⟨fields.1,?_,?_⟩,?_⟩
  · intro i hi; obtain ⟨limit,x⟩ := st i hi; exact ⟨limit,(ext.node x).1⟩
  · intro pc d m mem; obtain ⟨wf,lim,x⟩ := fields.2.2 _ _ _ mem; exact ⟨(ext.term wf).1,lim,(ext.message x).1⟩
  · apply List.map_congr_left; intro i hi
    obtain ⟨_,x⟩ := st i (List.mem_range.mp hi); exact congrArg (i,·) (ext.node x).2

private theorem first_from_replay (w : InputWorld) (env : Env) (sys : Sys)
    (r : Replay.ReplayState) {self k v : Nat} {name : String} {o : Replay.Origin}
    (hs : self < env.c.n) (id : env.header.nodeId name = .ok self)
    (order : r.state.nodes = currentNodes w env sys)
    (ok : (Replay.runInstruction env.header r (.action (.initAsBackup name k v) o)).isOk)
    : ∃ j < env.c.n,
        firstOK
          (fun i => sourceReady k v (decodeNode w.σ closedEnv env.c.n sys.nodes[i]!))
          j := by
  obtain ⟨pair,found,_⟩ := (backup_reference env.header r name self k v o id _ (lookup_current w env sys order self hs)).1 ok
  let ready (i : Nat) := sourceReady k v (decodeNode w.σ closedEnv env.c.n sys.nodes[i]!)
  rw [order] at found
  unfold currentNodes cutNodes at found; rw [List.find?_map] at found
  change ((List.range env.c.n).find? ready).map _ = some pair at found
  cases pick : (List.range env.c.n).find? ready with
  | none => rw [pick] at found; contradiction
  | some j =>
      have bound := List.mem_range.mp (List.mem_of_find?_eq_some pick)
      exact ⟨j,bound,(first_range bound ready).1 pick⟩

private theorem wf_iff_raw {q : Program} {new : InputWorld} (h : new.I = inputSorts q)
    (w : CommandsWF new.I q)
    : ProgramWF q :=
  show CommandsWF (inputSorts q) q from h ▸ w

private theorem same_initialWorld {p} {σ : Assignment} (ok : InputsOK p)
    (m : ProgramModels p σ)
    : (actualWorld ok m false).Covers p := by
  intro i hi
  exact ⟨by simp [actualWorld,inputSorts,hi,getElem?_pos],actual_fits ok m hi⟩

theorem initFrom_complete (spec : NodeModelSpecs) (env : Env) (sys : Sys)
    (r : Replay.ReplayState) (self k v : Nat) (hs : self < env.c.n) (name : String)
    (id : env.header.nodeId name = .ok self) (o : Replay.Origin) (p : Program)
    (wf : ProgramWF p) (ok : InputsOK p) (σ : Assignment) (model : Accepts p σ)
    : let old := actualWorld ok model.2 false
      StateFields old env.c.n sys
      → r.state.nodes = currentNodes old env sys
      → (Replay.runInstruction env.header r (.action (.initAsBackup name k v) o)).isOk
      → let out := (executeInit env sys self k v p 0).2
        ∃ new : InputWorld, ExtendsWorld old new ∧ Accepts out new.σ ∧ ProgramWF out := by
  let old := actualWorld ok model.2 false
  dsimp only; intro fields order success
  obtain ⟨j,jIn,ready⟩ := first_from_replay old env sys r hs id order success
  let q := (choice sys.nodes.size p 0).2
  have jq : j < sys.nodes.size := fields.1 ▸ jIn
  have qOK : InputsOK q := frame_choose _ p 0 ok
  obtain ⟨new,sorts,covers,ext,pre,sel⟩ := (choice_supplies sys.nodes.size j jq p).realize wf ok qOK σ model
  have ⟨fs,eq⟩ := stepFields_extend ext (env := env) fields
  have choiceAt : sourceSelection env sys new k v p := by
    by_cases zero : k = 0
    · subst k
      have atJ := ready.1
      change (if 0 = 0 then v = 0 else _)
      simp [sourceReady,Model.Node.termAt,Model.Node.entryAt?] at atJ; simpa using atJ.symm
    · rw [sourceSelection,ite_eq_right zero]
      have index : (num new.σ closedEnv (choice sys.nodes.size p 0).1).toNat = j := by simp [num,sel]
      dsimp only; rw [index]
      have atI (i : Nat) (hi : i < env.c.n) : decodeNode new.σ closedEnv env.c.n sys.nodes[i]! = decodeNode old.σ closedEnv env.c.n sys.nodes[i]! := by
        obtain ⟨_,x⟩ := fields.2.1 i hi
        exact (ext.node x).2
      exact ⟨(congrArg (sourceReady k v) (atI j jIn)).trans ready.1,fun i lt =>
        (congrArg (sourceReady k v) (atI i (Nat.lt_trans lt jIn))).trans (ready.2 i lt)⟩
  have sim := initFrom_spec spec env sys new fs r (order.trans eq.symm) self k v hs name id o p (fun _ => covers)
  let out := (executeInit env sys self k v p 0).2
  have wfOld : CommandsWF new.I p := by
    intro c mem; cases c with
    | instr => trivial
    | require t why =>
        exact (ext.term (show TmWF old.I emptySlots 0 t .bool from wf _ mem)).1
  have outWF : CommandsWF new.I out := sim.1 wfOld
  have fromChoice (nonzero : k ≠ 0) : out.inputs = q.inputs := by
    have h := sourceSearch_spec new env sys fs (j := j) jq
      ((choice_actual new sys.nodes.size (Nat.zero_lt_of_lt jq) p covers).choose_spec.2.2.1) sel nonzero v q
    have eq := executeInit_eq env sys self k v p
    change (executeInit env sys self k v p 0).2.inputs = _
    rw [eq,runStep_eq,require_inputs]
    change (chooseBackup env sys k v p 0).2.inputs = q.inputs
    unfold chooseBackup; simp only [beq_iff_eq,nonzero,ite_false]; exact h.2.1
  have sat := sim.2.2.1.2 ⟨pre,choiceAt,success⟩
  refine ⟨new,ext,sat,?_⟩
  by_cases z : k = 0
  · subst k
    have here := initFrom_spec spec env sys old fields r order self 0 v hs name id o p (by simp)
    have eq : (executeInit env sys self 0 v p 0).2.inputs = p.inputs := by
      rw [executeInit_eq,runStep_eq,require_inputs]
      exact require_inputs p _ _
    exact wf_iff_raw (new := old) (funext fun i => by simp [old,actualWorld,inputSorts,eq]) (here.1 wf)
  · have eq : inputSorts q = inputSorts out := by
      funext i; simp only [inputSorts,fromChoice z]
    exact wf_iff_raw (sorts.trans eq) outWF

private theorem rejected_local (env : Env) (sys : Sys) (self : Nat) (i : Model.Node.Input)
    (bad : ¬ InputWithin env.c.n i) (ir : Program)
    : ∃ reason, executeLocal env sys self i ir 0 = (sys,(falsify reason ir 0).2) := by
  have f {A : Type} (ls : List A) (valid : A → Bool) (why : String) (failed : ls.all valid ≠ true) :
      (forIn ls (none,()) (fun a (_ : Option Unit × Unit) =>
        if valid a then pure (.yield (none,())) else do liftM (falsify why); pure (.done (some (),()))) : Gen.DM _) =
        (do liftM (falsify why); pure (some (),())) := by
    induction ls with
    | nil => contradiction
    | cons a ls ih =>
        rw [List.forIn_cons]; cases go : valid a <;> simp only [go,Bool.false_eq_true,ite_true,ite_false,List.all_cons,
          Bool.true_and,bind_assoc,pure_bind] at *
        exact ih failed
  cases i with
  | append es =>
      have failed := fun h => bad ((appendOK_iff _ _).1 h)
      refine ⟨"undeclared node in append",?_⟩
      change (fun z : (Unit × Sys) × Program => (z.1.2,z.2)) (Gen.localStep self (.append es) env sys ir 0) = _
      simp only [Gen.localStep,run_read,f es _ _ failed]; rfl
  | sendEntries d k =>
      have reject : env.c.n ≤ d := Nat.le_of_not_gt bad
      refine ⟨"undeclared destination",?_⟩
      change (fun z : (Unit × Sys) × Program => (z.1.2,z.2)) (Gen.localStep self (.sendEntries d k) env sys ir 0) = _
      simp only [Gen.localStep,run_read,ite_eq_left reject]; rfl
  | initAsBackup xs =>
      have invalid
          : ¬ xs.all
                (fun e =>
                  (e.content.metadata.configuration.getD ∅
                    ∪ e.content.metadata.retirementConfirmations).sort.all
                    (· < env.c.n)) := by
        simpa only [List.all_eq_true,decide_eq_true_eq,CCF.Finset.mem_sort,InputWithin,
          Gen.EntryWithin]
          using bad
      refine ⟨"snapshot prefix names an undeclared node",?_⟩
      change (fun z : (Unit × Sys) × Program => (z.1.2,z.2)) (Gen.localStep self (.initAsBackup xs) env sys ir 0) = _
      simp only [Gen.localStep,run_read,invalid]; rfl
  | timeout | nominateSuccessor => exact (bad trivial).elim

private theorem local_run_ids (env : Env) (r : Replay.ReplayState) (self : Nat)
    (name : String) (id : env.header.nodeId name = .ok self)
    (u : env.c.n = env.header.declared.length)
    (entryIds : ∀ a ∈ r.state.nodes,∀ x ∈ a.2.log,Gen.EntryWithin env.c.n x)
    (i : Model.Node.Input) (o : Replay.Origin)
    (ok : (Replay.runInstruction env.header r (.action (.local name i) o)).isOk)
    : InputWithin env.c.n i := by
  cases i with
  | initAsBackup xs =>
      have gate
          : (r.run env.header (.local self (.initAsBackup xs))
              (Replay.Step.local name (.initAsBackup xs)).name).isOk := by
        simpa only [Replay.runInstruction,id,Bind.bind,Except.bind,Pure.pure,Except.pure]
          using ok
      have permitted : Model.committedPrefixOf r.state xs = true := by
        by_cases good : Model.committedPrefixOf r.state xs = true;exact good
        obtain ⟨next,step⟩ := (run_exists ..).1 gate
        simp [Model.networkStep,good] at step
      change r.state.nodes.any _ = true at permitted
      obtain ⟨⟨j,node⟩,mem,ready⟩ := List.any_eq_true.mp permitted
      have prefixEq := eq_of_beq (Bool.and_eq_true_iff.mp ready).2
      intro a ha; rw [← prefixEq] at ha
      exact entryIds _ mem a (List.mem_of_mem_take ha)
  | sendEntries d k =>
      by_cases valid : d < env.header.declared.length
      · exact u ▸ valid
      · simp [Replay.runInstruction,id,valid,Bind.bind,Except.bind,throw,throwThe,MonadExceptOf.throw,Except.isOk,Except.toBool] at ok
  | append es =>
      have existsResult {α} (z : Except String α) (h : z.isOk) : ∃ a,z = .ok a := by
        cases z with
        | error => contradiction
        | ok a => exact ⟨a,rfl⟩
      obtain ⟨after,success⟩ := existsResult _ ok
      simp only [Replay.runInstruction,id] at success
      change (Bind.bind (forIn es () _) _ : Except String Replay.ReplayState) = .ok _ at success
      obtain ⟨⟨⟩,run,_⟩ := bind_ok.mp success
      rw [u]
      apply all_checked _ _
        (P :=
          fun x : Model.Node.AppendEntryInput =>
            Gen.EntryWithin env.header.declared.length ⟨0,x.content⟩
            ∧ ∀ pair ∈ x.flushes, pair.1 < env.header.declared.length)
        _ run
      intro x z checked
      have ids {α : Type} (ls : List α) (get : α → Nat) (v : Unit)
          (h : forIn ls () (fun a _ => (if get a < env.header.declared.length then pure (.yield ()) else do
            throw s!"undeclared model node {get a}"; pure (.yield ())) : α → Unit → Except String (ForInStep Unit)) = .ok v) :
          ∀ a ∈ ls, get a < env.header.declared.length := by
        cases v; refine all_checked _ _ (P := fun a => get a < env.header.declared.length) ?_ h
        intro a z checked; split at checked
        · cases checked; exact ⟨rfl,by assumption⟩
        · contradiction
      obtain ⟨v,members,rest⟩ := bind_ok.mp checked
      obtain ⟨u,flushed,last⟩ := bind_ok.mp rest
      cases last
      exact ⟨
        rfl,
        fun j hm => ids _ (fun x => x) v members j (CCF.Finset.mem_sort.mpr hm),
        ids _ Prod.fst u flushed
      ⟩
  | timeout | nominateSuccessor => trivial

private theorem local_run_within (env : Env) (sys : Sys) (w : InputWorld)
    (r : Replay.ReplayState) (self : Nat) (_hs : self < env.c.n) (name : String)
    (id : env.header.nodeId name = .ok self) (u : env.c.n = env.header.declared.length)
    (order : r.state.nodes = currentNodes w env sys) (i : Model.Node.Input)
    (o : Replay.Origin)
    (ok : (Replay.runInstruction env.header r (.action (.local name i) o)).isOk)
    : InputWithin env.c.n i := by
  apply local_run_ids env r self name id u _ i o ok
  intro a mem x hx;rw [order] at mem; obtain ⟨j,_,rfl⟩ := List.mem_map.mp mem
  exact log_entries_within _ _ x hx

theorem localStep_exact (spec : NodeModelSpecs) (w : InputWorld) (env : Env) (sys : Sys)
    (r : Replay.ReplayState) (fields : StateFields w env.c.n sys)
    (order : r.state.nodes = currentNodes w env sys)
    (u : env.header.declared.length = env.c.n) (self : Nat) (hs : self < env.c.n)
    (name : String) (id : env.header.nodeId name = .ok self) (i : Model.Node.Input)
    (o : Replay.Origin) (p : Program)
    : let (result,out) := executeLocal env sys self i p 0
      (CommandsWF w.I p → CommandsWF w.I out)
      ∧ out.inputs = p.inputs
      ∧ StateFields w env.c.n result
      ∧ (Accepts out w.σ
          ↔ Accepts p w.σ
            ∧ (Replay.runInstruction env.header r (.action (.local name i) o)).isOk) := by
  by_cases valid : InputWithin env.c.n i
  · have sim := localStep_spec spec w env sys r fields u self hs name id order i o p valid
    refine ⟨sim.1,?_,sim.2.1,sim.2.2.1⟩
    change (Gen.localStep self i env sys p 0).2.inputs = _
    rw [local_eq _ _ _ _ valid]
    change (executeNode env sys self (fun st => Gen.act env.c self st i) (Replay.Step.local "" i).name (emitLocal env sys i p 0).2 0).2.inputs = _
    rw [runStep_eq,require_inputs]
    cases i <;> first | rfl | exact require_inputs p _ _
  · obtain ⟨reason,bad⟩ := rejected_local env sys self i valid p
    rw [bad]
    exact ⟨false_frame w.I p reason,(falsify_program p reason).1,fields,iff_of_false
      (fun a => (falsify_program p reason).2 a.1) (fun z => valid (local_run_within env sys w r self hs name id u.symm order i o z.2))⟩

private theorem declared_index {h : Replay.Header} {name i} (id : h.nodeId name = .ok i)
    : i < h.declared.length := by
  unfold Replay.Header.nodeId at id
  cases eq : h.declared.findIdx? (· == name) with
  | none => rw [eq] at id; contradiction
  | some j =>
      rw [eq] at id; cases id
      exact (List.findIdx?_eq_some_iff_getElem.mp eq).choose

@[no_expose]
def executeSnapshot (env : Env) (sys : Sys) (name : String) (s : Replay.StateSnapshot)
    (ir : Program)
    : Program :=
  let action : Gen.DM Unit := do
    let self ← Gen.nodeId name
    Gen.observeNodeState env.c self name (← getThe Sys).nodes[self]! s
  (action env sys ir 0).2

theorem observeNodeState_exact (spec : NodeModelSpecs) (w : InputWorld) (env : Env)
    (sys : Sys) (r : Replay.ReplayState) (fields : StateFields w env.c.n sys)
    (order : r.state.nodes = currentNodes w env sys)
    (n : env.header.declared.length = env.c.n) (positive : 0 < env.c.n) (name : String)
    (s : Replay.StateSnapshot) (o : Replay.Origin) (ir : Program)
    : let out := executeSnapshot env sys name s ir
      (CommandsWF w.I ir → CommandsWF w.I out)
      ∧ out.inputs = ir.inputs
      ∧ (Accepts out w.σ
          ↔ Accepts ir w.σ
            ∧ Replay.runInstruction env.header r (.observeNodeState name s o)
              = .ok r) := by
  have emit (a : Gen.DM Nat) (i : Nat) (pre : Program) (h : a env sys ir 0 = ((i,sys),pre)) :
      ((a >>= fun self => do
        let current ← getThe Sys
        liftM (snapshot env.c self name current.nodes[self]! s) : Gen.DM Unit) env sys ir 0).2 =
        (snapshot env.c i name sys.nodes[i]! s pre 0).2 := by
    change (snapshot env.c (a env sys ir 0).1.1 name (a env sys ir 0).1.2.nodes[(a env sys ir 0).1.1]! s (a env sys ir 0).2 0).2 = _
    rw [h]
  cases id : env.header.nodeId name with
  | ok self =>
      have hs : self < env.c.n := n ▸ declared_index id
      have id' : Gen.nodeId name env sys ir 0 = ((self,sys),ir) := by
        simp only [Gen.nodeId,run_read,id]; rfl
      have shape : executeSnapshot env sys name s ir = _ := emit _ _ _ id'
      obtain ⟨_,node⟩ := fields.2.1 self hs
      have h :=
        observeNodeState_spec spec w node hs env.header r name s id
          (lookup_current w env sys order self hs) ir
      dsimp only; rw [shape]
      refine ⟨h.1,h.2.1,h.2.2.trans (and_congr_right (fun _ => ?_))⟩
      change (Replay.observeState env.header name s r = .ok ()) ↔
        ((Replay.observeState env.header name s r >>= fun _ => pure r) : Except String Replay.ReplayState) = .ok r
      cases Replay.observeState env.header name s r with
      | error => simp [Bind.bind,Except.bind]
      | ok u => cases u; exact iff_of_true rfl rfl
  | error why =>
      let pre := (falsify why ir 0).2
      have id' : Gen.nodeId name env sys ir 0 = ((0,sys),pre) := by
        simp only [Gen.nodeId,run_read,id]; rfl
      have shape : executeSnapshot env sys name s ir = _ := emit _ _ _ id'
      obtain ⟨_,st⟩ := fields.2.1 0 positive
      let mock : Replay.Header := {env.header with declared := [name]}
      have at0 : mock.nodeId name = .ok 0 := by simp [mock,Replay.Header.nodeId]; rfl
      have h :=
        observeNodeState_spec spec w st positive mock r name s at0
          (lookup_current w env sys order 0 positive) pre
      have notFound : Replay.observeState env.header name s r = .error why := by
        simp [Replay.observeState,Replay.lookup,id,Bind.bind,Except.bind]
      dsimp only; rw [shape]
      refine ⟨
        h.1 ∘ false_frame w.I ir why,
        h.2.1.trans (falsify_program ir why).1,
        iff_of_false (fun a => (falsify_program ir why).2 (h.2.2.1 a).1.1) ?_
      ⟩
      rintro ⟨_,observed⟩; simp [Replay.runInstruction,notFound,Bind.bind,Except.bind] at observed

/-! ## Composing the actual initialization, instruction, and finalization loops -/

private def sortedChannels {α : Type} (table : Std.HashMap Channel α) :=
  table.toArray.qsort (fun a b => Channel.lt a.1 b.1)

private theorem sortedChannels_perm {α : Type} (table : Std.HashMap Channel α)
    : (sortedChannels table).Perm table.toArray := by
  have partition {n : Nat} (lt : (Channel × α) → (Channel × α) → Bool) (lo hi : Nat) (hhi : hi < n)
      (pivot : Channel × α) (as : Vector (Channel × α) n) (i k : Nat) (ilo : lo ≤ i) (ik : i ≤ k) (w : k ≤ hi) :
      (Array.qpartition.loop lt lo hi hhi pivot as i k ilo ik w).2.Perm as := by
    fun_induction Array.qpartition.loop lt lo hi hhi pivot as i k ilo ik w <;>
      first | assumption | apply Vector.Perm.trans ‹_› (Vector.swap_perm _ _) | exact Vector.swap_perm (by omega) (by omega)
  have pivot {n : Nat} (as : Vector (Channel × α) n) (lt : (Channel × α) → (Channel × α) → Bool)
      (lo hi : Nat) (w : lo ≤ hi) (hlo : lo < n) (hhi : hi < n) : (Array.qpartition as lt lo hi w hlo hhi).2.Perm as := by
    unfold Array.qpartition; apply (partition ..).trans; repeat' split
    all_goals repeat' apply (Vector.swap_perm _ _).trans
    all_goals rfl
  have loop {n : Nat} (lt : (Channel × α) → (Channel × α) → Bool) (as : Vector (Channel × α) n)
      (lo hi : Nat) (w : lo ≤ hi) (hlo : lo < n) (hhi : hi < n) : (Array.qsort.sort lt as lo hi w hlo hhi).Perm as := by
    fun_induction Array.qsort.sort lt as lo hi w hlo hhi <;> first | rfl | grind [Vector.Perm.trans]
  unfold sortedChannels Array.qsort; split
  · rfl
  · exact (loop ..).toArray

private def finishTrace (env : Env) (initial : Array (SNode × Array Tm)) (shared : Bool)
    : Gen.DM Unit := do
  for (_,slots) in sortedChannels (← getThe Sys).pool do
    for s in slots do
      if s.packet.isNone then require (← notT s.alive) "unused initial packet"
  if env.cfg.invariant then
    for (t,why)
        in ← InitInvariant.constrain env.c env.header.bootstrap (initial.map Prod.fst)
              shared do
      require t why

private def traceLoop (env : Env) (suffix : Array Replay.Group) (finish : Gen.DM Unit)
    : Gen.DM Unit := do
  let mut idx := 0
  for g in suffix do
    for i in g.instructions do
      setInstruction idx
      idx := idx + 1
      match i with
      | .action (.receive a b p) _ => Gen.deliver (← Gen.nodeId a) (← Gen.nodeId b) p
      | .action (.initAsBackup n k t) _ => Gen.initFrom (← Gen.nodeId n) k t
      | .action (.local n input) _ => Gen.localStep (← Gen.nodeId n) input
      | .observeNodeState n expected _ =>
          let self ← Gen.nodeId n
          Gen.observeNodeState env.c self n (← getThe Sys).nodes[self]! expected
      | .observeSends sends _ =>
          let actor ← if sends.isEmpty then pure 0 else Gen.nodeId g.node
          Gen.observeSends actor sends
      if (← getThe Program).falsified.isSome then return
  finish

private def countReceives (suffix : Array Replay.Group)
    : Gen.DM (Std.HashMap Channel Nat) := do
  let mut counts := ∅
  for g in suffix do
    for i in g.instructions do
      if let .action (.receive a b _) _ := i then
        let ch := (← Gen.nodeId a,← Gen.nodeId b)
        counts := counts.insert ch (counts.getD ch 0 + 1)
  return counts

private def freshChannels (env : Env) (counts : Std.HashMap Channel Nat)
    : Gen.DM (Array InitialSlot) := do
  let mut initialSlots := #[]
  for (ch,count) in sortedChannels counts do
    let mut slots := #[]
    for _ in [:min count env.cfg.Q] do
      let present ← declareBool
      if let some prev := slots.back? then
        require (← impliesT present prev.alive) "initial slot order"
      let (msg,bases) ← Gen.freshMsg env
      slots := slots.push ⟨msg,present,none⟩
      initialSlots := initialSlots.push (⟨ch,present,msg,bases⟩ : InitialSlot)
    Gen.setPool ch slots
  return initialSlots

private def withCut (env : Env) (suffix : Array Replay.Group)
    (work : Array (SNode × Array Tm) → Bool → Gen.DM Unit)
    : Gen.DM Unit := do
  let (canon,canonBases) ←
    if env.cfg.invariant && 1 < env.c.n then
      let (log,bases) ← Gen.declareLogWithBases env.c (.int 0); pure (some log,some bases)
    else
      pure (none,none)
  let initial ← (Array.range env.c.n).mapM fun _ => Gen.freshNode env canon
  let slots ← freshChannels env (← countReceives suffix)
  modifyThe Sys
    fun s =>
      {s with nodes := initial.map Prod.fst,initial,canonBases,initialSlots := slots}
  work initial canon.isSome

private theorem build_stages (env : Env) (suffix : Array Replay.Group) (n : 0 < env.c.n)
    : build env suffix
      = (let res :=
            withCut env suffix
              (fun init shared => traceLoop env suffix (finishTrace env init shared)) env
              {} {} 0;
          (res.2,res.1.2)) := by
  have h : (env.c.n == 0) = false := by simp; omega
  unfold build; simp only [h,Bool.false_eq_true,ite_false]
  have pureId {α : Type} {m : Type → Type} [Monad m] : (fun a : α => (pure a : m α)) = pure := rfl
  simp only [withCut,countReceives,freshChannels,sortedChannels,pureId,bind_pure,pure_bind]
  rfl

private abbrev Clause := Tm × String

private theorem requireBatch_cat (xs ys : List Clause) (p : Program)
    : (requireBatch (xs ++ ys).toArray p 0).2
      = (requireBatch ys.toArray (requireBatch xs.toArray p 0).2 0).2 := by
  simp only [requireBatch_eq]
  induction xs generalizing p with
  | nil => rfl
  | cons a xs ih =>
      simp only [List.cons_append,seqList,List.forIn_cons,bind_assoc,pure_bind] at *
      exact ih (require a.1 a.2 p 0).2

private def Enumerates (a : Gen.DM Unit) (terms : List Clause) :=
  ∀ env sys p, a env sys p 0 = (((),sys),(requireBatch terms.toArray p 0).2)

private theorem enumerate_array {α : Type} (xs : Array α) (step : α → Gen.DM Unit)
    (terms : α → List Clause) (one : ∀ a ∈ xs, Enumerates (step a) (terms a))
    : Enumerates
        (do
          for a in xs do
            step a)
        (xs.toList.flatMap terms) := by
  have loop (ys : List α) (spec : ∀ a ∈ ys, Enumerates (step a) (terms a)) (env : Env) (sys : Sys) (p : Program) :
      (forIn ys () (fun a _ => do step a; pure (.yield ())) : Gen.DM Unit) env sys p 0 =
        (((),sys),(requireBatch (ys.flatMap terms).toArray p 0).2) := by
    induction ys generalizing p with
    | nil => rfl
    | cons a ys ih =>
        have bindat {γ δ} (m : Gen.DM γ) (f : γ → Gen.DM δ) (p : Program) :
            (m >>= f) env sys p 0 = f (m env sys p 0).1.1 env (m env sys p 0).1.2 (m env sys p 0).2 0 := rfl
        simp only [List.forIn_cons,bind_assoc,pure_bind,List.flatMap_cons]
        rw [bindat,spec a (by simp),requireBatch_cat]
        exact ih (fun x mem => spec x (by simp [mem])) _
  intro env sys p
  have eta : (fun _ : Unit => (pure () : Gen.DM Unit)) = pure := by funext u; cases u; rfl
  simpa only [Array.forIn_toList,eta,bind_pure]
    using loop xs.toList (by simpa using one) env sys p

private def unusedCheck (s : Slot) : Gen.DM Unit := do
  if s.packet.isNone then require (← notT s.alive) "unused initial packet"

private def unusedTerms (s : Slot) : List Clause :=
  if s.packet.isNone then [(notT s.alive 0,"unused initial packet")] else []

private def unusedPool (pool : Std.HashMap Channel (Array Slot)) : List Clause :=
  (sortedChannels pool).toList.flatMap (fun x => x.2.toList.flatMap unusedTerms)

private def unusedPoolDM (pool : Std.HashMap Channel (Array Slot)) : Gen.DM Unit := do
  for (_,slots) in sortedChannels pool do
    for s in slots do
      unusedCheck s

private theorem unusedPool_emits (pool : Std.HashMap Channel (Array Slot))
    : Enumerates (unusedPoolDM pool) (unusedPool pool) := by
  have slot (s : Slot) : Enumerates (unusedCheck s) (unusedTerms s) := by
    intro env sys p; unfold unusedCheck unusedTerms; cases s.packet.isNone <;> rfl
  have group (as : Array Slot) : Enumerates (do for s in as do unusedCheck s) (as.toList.flatMap unusedTerms) :=
    enumerate_array as _ _ (fun s _ => slot s)
  exact enumerate_array (sortedChannels pool)
    (fun x => do
      for s in x.2 do
        unusedCheck s)
    _ (fun a _ => group a.2)

private def finishTerms (env : Env) (initial : Array (SNode × Array Tm)) (shared : Bool)
    (sys : Sys)
    : List Clause :=
  unusedPool sys.pool
  ++ (if env.cfg.invariant then
        (InitInvariant.constrain env.c env.header.bootstrap (initial.map Prod.fst) shared
          0).toList
      else
        [])

private theorem finishTrace_eq (env : Env) (initial : Array (SNode × Array Tm))
    (shared : Bool) (sys : Sys) (ir : Program)
    : finishTrace env initial shared env sys ir 0
      = (
        ((),sys),(requireBatch (finishTerms env initial shared sys).toArray ir 0).2
      ) := by
  have go : finishTrace env initial shared = (do
      let sys ← getThe Sys
      unusedPoolDM sys.pool
      if env.cfg.invariant then
        let terms ← liftM (InitInvariant.constrain env.c env.header.bootstrap (initial.map Prod.fst) shared)
        liftM (requireBatch terms) : Gen.DM Unit) := by
    have branch {α β} (b : Prop) [Decidable b] (x y : Gen.DM α) (f : α → Gen.DM β) :
        ((if b then x else y) >>= f) = (if b then x >>= f else y >>= f) := by split <;> rfl
    have eta : (fun _ : Unit => (pure () : Gen.DM Unit)) = pure := by funext u; cases u; rfl
    unfold finishTrace unusedPoolDM unusedCheck
    simp only [bind_assoc,branch,pure_bind,run_requireArray,eta,bind_pure]
  rw [go]; unfold finishTerms; rw [requireBatch_cat]
  have run (a : Gen.DM Unit) (k : Unit → Gen.DM Unit) :
      (a >>= k) env sys ir 0 = k () env (a env sys ir 0).1.2 (a env sys ir 0).2 0 := by
    change k (a env sys ir 0).1.1 env _ _ 0 = _; congr 1
  change ((unusedPoolDM sys.pool >>= fun _ => _) : Gen.DM Unit) env sys ir 0 = _
  rw [run,unusedPool_emits sys.pool env sys ir]
  cases env.cfg.invariant <;> rfl

def NoUnused (w : InputWorld) (sys : Sys) :=
  ∀ (ch : Channel) (slots : Array Slot),
    sys.pool[ch]? = some slots
    → ∀ s ∈ slots, s.packet = none → (s.alive.eval w.σ closedEnv).b = false

private theorem unusedPool_spec (w : InputWorld) (sys : Sys)
    (typed
      : ∀ (ch : Channel) (slots : Array Slot),
          sys.pool[ch]? = some slots → ∀ s ∈ slots, TmWF w.I emptySlots 0 s.alive .bool)
    : (∀ a ∈ unusedPool sys.pool,TmWF w.I emptySlots 0 a.1 .bool)
      ∧ ((∀ a ∈ unusedPool sys.pool,a.1.eval w.σ closedEnv = .bool true)
          ↔ NoUnused w sys) := by
  have channel (ch : Channel) (ss : Array Slot) :
      (ch,ss) ∈ (sortedChannels sys.pool).toList ↔ sys.pool[ch]? = some ss :=
    Array.mem_toList_iff.trans ((sortedChannels_perm sys.pool).mem_iff.trans Std.HashMap.mem_toArray_iff_getElem?_eq_some)
  have mem (x : Clause) : x ∈ unusedPool sys.pool ↔ ∃ (ch : Channel) (ss : Array Slot), sys.pool[ch]? = some ss ∧ ∃ s ∈ ss,s.packet = none ∧ (notT s.alive 0,"unused initial packet") = x := by
    simp only [unusedPool,List.mem_flatMap,Array.mem_toList_iff]
    constructor
    · rintro ⟨⟨ch,ss⟩,hc,s,hs,h⟩; refine ⟨ch,ss,(channel ch ss).1 (Array.mem_toList_iff.mpr hc),s,hs,?_⟩
      cases id : s.packet <;> simp [unusedTerms,id] at h ⊢
      exact h.symm
    · rintro ⟨ch,ss,hc,s,hs,id,rfl⟩; exact ⟨(ch,ss),Array.mem_toList_iff.mp ((channel ch ss).2 hc),s,hs,by simp [unusedTerms,id]⟩
  have bit (s : Slot) (wf : TmWF w.I emptySlots 0 s.alive .bool) :
      (notT s.alive 0).eval w.σ closedEnv = .bool true ↔ (s.alive.eval w.σ closedEnv).b = false := by
    rw [eval_not,actual_bool (wf.eval_hasSort w.σ closedEnv w.typed (by intro i _ z; omega))]; simp [Value.neg,Value.b]
  refine ⟨?_,?_⟩
  · intro a ha; obtain ⟨ch,ss,h,s,hs,_,rfl⟩ := (mem a).1 ha; exact wf_not (typed ch ss h s hs)
  · constructor
    · intro yes ch ss hc s hs id
      exact (bit s (typed ch ss hc s hs)).1 (yes _ ((mem _).2 ⟨ch,ss,hc,s,hs,id,rfl⟩))
    · intro good a ha; obtain ⟨ch,ss,hc,s,hs,id,rfl⟩ := (mem a).1 ha
      exact (bit s (typed ch ss hc s hs)).2 (good ch ss hc s hs id)

@[no_expose]
def finishProgram (env : Env) (sys : Sys) (initial : Array (SNode × Array Tm))
    (shared : Bool) (ir : Program) :=
  (finishTrace env initial shared env sys ir 0).2

theorem finishProgram_exact (inv : InvariantSpecs) (w : InputWorld) (env : Env)
    (sys : Sys) (initial : Array (SNode × Array Tm)) (shared : Bool) (ir : Program)
    (boot : ∀ i ∈ env.header.bootstrap,i < env.c.n)
    (typed
      : ∀ (ch : Channel) (slots : Array Slot),
          sys.pool[ch]? = some slots → ∀ s ∈ slots,TmWF w.I emptySlots 0 s.alive .bool)
    (nodes
      : ∀ i < env.c.n,NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L initial[i]!.1)
    (canonical
      : shared = true
        → ∃ canon,
            sharedPrefix env.c.n (fun i => decodeNode w.σ closedEnv env.c.n initial[i]!.1)
              canon)
    : let out := finishProgram env sys initial shared ir
      let ns := cutNodes w.σ closedEnv env.c.n (fun i => initial[i]!.1)
      (CommandsWF w.I ir → CommandsWF w.I out)
      ∧ out.inputs = ir.inputs
      ∧ (Accepts out w.σ
          ↔ Accepts ir w.σ
            ∧ NoUnused w sys
            ∧ (env.cfg.invariant = true
                → InitInvariant.check env.header.bootstrap {nodes := ns} = .ok ())) := by
  let terms := finishTerms env initial shared sys
  let localChecks : Array Clause := InitInvariant.constrain env.c env.header.bootstrap (initial.map Prod.fst) shared 0
  let ns := cutNodes w.σ closedEnv env.c.n (fun i => initial[i]!.1)
  have atI (i : Nat) : (initial.map Prod.fst)[i]! = initial[i]!.1 := by
    by_cases h : i < initial.size
    · simp [getElem!_pos,h]
    · simp [getElem!_neg,h];rfl
  have nw : clauses (fun t => TmWF w.I emptySlots 0 t .bool) localChecks := inv.nodesWF _ _ _ (by simpa only [atI] using (fun i hi => (nodes i hi).wf))
  have nc := inv.nodesIff (I := w.I) (B := emptySlots) (d := 0) (σ := w.σ) (e := closedEnv)
    (initial.map Prod.fst) env.header.bootstrap shared (by simpa only [atI] using nodes) boot
  simp only [atI] at nc
  have localLaw : (∀ a ∈ localChecks,a.1.eval w.σ closedEnv = .bool true) ↔
      InitInvariant.check env.header.bootstrap {nodes := ns} = .ok () := by
    rw [← nc]; constructor
    · intro all; exact ⟨fun a h => congrArg Value.b (all a h),canonical⟩
    · intro h a mem; exact (actual_bool ((nw a mem).eval_hasSort _ _ w.typed (by intro i _ z;omega))).trans (congrArg Value.bool (h.1 a mem))
  have extra := unusedPool_spec w sys typed
  have types : ∀ a ∈ terms,TmWF w.I emptySlots 0 a.1 .bool := by
    unfold terms finishTerms; cases env.cfg.invariant <;> simp only [Bool.false_eq_true,ite_false,List.append_nil,ite_true,List.forall_mem_append,Array.mem_toList_iff]
    · exact extra.1
    · exact ⟨extra.1,nw⟩
  have exactTerms : (∀ a ∈ terms,a.1.eval w.σ closedEnv = .bool true) ↔ NoUnused w sys ∧
      (env.cfg.invariant = true → InitInvariant.check env.header.bootstrap {nodes := ns} = .ok ()) := by
    unfold terms finishTerms; cases env.cfg.invariant <;> simp only [Bool.false_eq_true,ite_false,List.append_nil,ite_true,List.forall_mem_append,Array.mem_toList_iff,
      extra.2,false_implies,and_true,true_implies]
    · exact and_congr_right (fun _ => localLaw)
  have result : finishProgram env sys initial shared ir = (requireBatch terms.toArray ir 0).2 := congrArg Prod.snd (finishTrace_eq ..)
  dsimp only; rw [result]
  refine ⟨
    fun old => (require_batch_wf terms.toArray (by simpa using types) old).1,
    requireBatch_inputs ..,
    (require_clauses_iff terms.toArray ir w.σ).trans (and_congr_right (fun _ => ?_))
  ⟩
  exact (by simpa only [clauses,List.mem_toArray] using exactTerms)

private def dispatch (env : Env) (owner : String) : Replay.Instruction → Gen.DM Unit
  | .action (.receive a b p) _ => do Gen.deliver (← Gen.nodeId a) (← Gen.nodeId b) p
  | .action (.initAsBackup n k v) _ => do Gen.initFrom (← Gen.nodeId n) k v
  | .action (.local n i) _ => do Gen.localStep (← Gen.nodeId n) i
  | .observeNodeState n snap _ => do
      let self ← Gen.nodeId n
      Gen.observeNodeState env.c self n (← getThe Sys).nodes[self]! snap
  | .observeSends ss _ => do
      let actor ← if ss.isEmpty then pure 0 else Gen.nodeId owner
      Gen.observeSends actor ss

abbrev Located := String × Replay.Instruction
abbrev Machine := Sys × Program

@[no_expose]
def advance (env : Env) (idx : Nat) (instruction : Located) (m : Machine) : Machine :=
  let pre := (Gen.setInstruction idx m.2 0).2
  let res := dispatch env instruction.1 instruction.2 env m.1 pre 0
  (res.1.2,res.2)

def flattenSuffix (suffix : Array Replay.Group) : List Located :=
  suffix.toList.flatMap (fun g => g.instructions.toList.map (g.node,·))

private abbrev Cursor := Option Unit × Nat

private def runLocated (env : Env) (owner : String) (i : Replay.Instruction)
    (cursor : Cursor)
    : Gen.DM (ForInStep Cursor) := do
  setInstruction cursor.2
  let idx := cursor.2 + 1
  dispatch env owner i
  if (← getThe Program).falsified.isSome then return .done (some (),idx)
  return .yield (none,idx)

private def groupCursor (env : Env) (g : Replay.Group) (cursor : Cursor)
    : Gen.DM (ForInStep Cursor) := do
  let (stop,idx) ←
    forIn g.instructions (none,cursor.2) (fun i pos => runLocated env g.node i pos)
  match stop with
  | some r => return .done (some r,idx)
  | none => return .yield (none,idx)

private def loopCursor (env : Env) (suffix : Array Replay.Group) (finish : Gen.DM Unit)
    : Gen.DM Unit := do
  let state ← forIn suffix (none,0) (fun g pos => groupCursor env g pos)
  match state.1 with
  | some r => pure r
  | none => finish

private theorem runLocated_eq (env : Env) (owner : String) (i : Replay.Instruction)
    (cursor : Cursor)
    : runLocated env owner i cursor
      = (do
          setInstruction cursor.2
          let idx := cursor.2 + 1
          match i with
          | .action (.receive a b p) _ => Gen.deliver (← Gen.nodeId a) (← Gen.nodeId b) p
          | .action (.initAsBackup n k t) _ => Gen.initFrom (← Gen.nodeId n) k t
          | .action (.local n input) _ => Gen.localStep (← Gen.nodeId n) input
          | .observeNodeState n e _ =>
              let self ← Gen.nodeId n
              Gen.observeNodeState env.c self n (← getThe Sys).nodes[self]! e
          | .observeSends ss _ =>
              let actor ← if ss.isEmpty then pure 0 else Gen.nodeId owner
              Gen.observeSends actor ss
          if (← getThe Program).falsified.isSome then return .done (some (),idx)
          return .yield (none,idx)) := by
  cases i with
  | action step o => cases step <;> simp only [runLocated,dispatch,bind_assoc]
  | observeNodeState => simp only [runLocated,dispatch,bind_assoc]
  | observeSends ss o =>
      cases b : ss.isEmpty <;> simp only [runLocated,dispatch,b,ite_true,Bool.false_eq_true,ite_false,pure_bind,bind_assoc]

private theorem traceLoop_eq (env : Env) (suffix : Array Replay.Group)
    (finish : Gen.DM Unit)
    : traceLoop env suffix finish = loopCursor env suffix finish := by
  simp only [traceLoop,loopCursor,groupCursor,runLocated_eq]
  have bind₂ {α β} {x y : Gen.DM α} {f g : α → Gen.DM β} (eq : x = y) (body : ∀ a, f a = g a) :
      (x >>= f) = (y >>= g) := eq ▸ congrArg (Bind.bind x) (funext body)
  have array {α β} (xs : Array α) (init : β) {f g : α → β → Gen.DM (ForInStep β)} (body : ∀ i st,f i st = g i st) :
      forIn xs init f = forIn xs init g := congrArg (forIn xs init) (funext fun i => funext (body i))
  apply bind₂
  · apply array; intro group cursor; apply bind₂
    · apply array; intro i st
      cases i with
      | action step o => cases step <;> rfl
      | observeNodeState => rfl
      | observeSends ss o => cases ss <;> rfl
    · rintro ⟨o,n⟩; cases o <;> rfl
  · rintro ⟨o,n⟩; cases o <;> rfl

private def walkMachine (env : Env) (idx : Nat) (m : Machine)
    : List Located → Cursor × Machine
  | [] => ((none,idx),m)
  | a :: rest =>
      let next := advance env idx a m
      if next.2.falsified.isSome then
        ((some (),idx + 1),next)
      else
        walkMachine env (idx + 1) next rest

private theorem walkMachine_append (env : Env) (ls rs : List Located) (idx : Nat)
    (m : Machine)
    : walkMachine env idx m (ls ++ rs)
      = let (status,next) := walkMachine env idx m ls
        if status.1.isSome then (status,next) else walkMachine env status.2 next rs := by
  induction ls generalizing idx m with
  | nil => rfl
  | cons a ls ih =>
      simp only [List.cons_append,walkMachine]
      split
      · rfl
      · exact ih ..

private def runState {α : Type} (env : Env) (m : Machine) (a : Gen.DM α) : α × Machine :=
  let ((v,s),p) := a env m.1 m.2 0
  (v,s,p)

private theorem runState_bind {α β} (env : Env) (m : Machine) (a : Gen.DM α)
    (f : α → Gen.DM β)
    : runState env m (a >>= f)
      = runState env (runState env m a).2 (f (runState env m a).1) :=
  rfl

private theorem runLocated_step (env : Env) (g : String) (i : Replay.Instruction)
    (m : Machine) (idx : Nat)
    : let next := advance env idx (g,i) m
      runState env m (runLocated env g i (none,idx))
      = (
        if next.2.falsified.isSome then
          .done (some (),idx + 1)
        else
          .yield (none,idx + 1),
        next
      ) := by
  let next := advance env idx (g,i) m
  change runState env m (runLocated env g i (none,idx)) = (_,next)
  unfold runLocated
  rw [runState_bind,runState_bind,runState_bind]
  change runState (α := ForInStep Cursor) env next (if next.2.falsified.isSome then pure (.done (some (),idx+1)) else pure (.yield (none,idx+1))) = _
  split <;> rfl

private theorem runGroupCursor (env : Env) (g : Replay.Group) (idx : Nat) (m : Machine)
    : let (state,next) := walkMachine env idx m (g.instructions.toList.map (g.node,·))
      runState env m (groupCursor env g (none,idx))
      = (if state.1.isSome then .done state else .yield state,next) := by
  have loop (xs : List Replay.Instruction) (idx : Nat) (m : Machine) :
      runState env m (forIn xs (none,idx) (runLocated env g.node)) =
        walkMachine env idx m (xs.map (g.node,·)) := by
    induction xs generalizing idx m with
    | nil => rfl
    | cons x xs ih =>
        rw [List.forIn_cons,runState_bind,runLocated_step,List.map_cons,walkMachine]
        split
        · rfl
        · exact ih ..
  unfold groupCursor
  rw [← Array.forIn_toList,runState_bind,loop]
  generalize walkMachine env idx m (g.instructions.toList.map (g.node,·)) = result
  rcases result with ⟨⟨flag,n⟩,s⟩; cases flag <;> rfl

private theorem runTraceLoop (env : Env) (suffix : Array Replay.Group)
    (finish : Gen.DM Unit) (m : Machine)
    : let (status,next) := walkMachine env 0 m (flattenSuffix suffix)
      runState env m (traceLoop env suffix finish)
      = if status.1.isSome then ((),next) else runState env next finish := by
  let xs (groups : List Replay.Group) := groups.flatMap (fun g => g.instructions.toList.map (g.node,·))
  have groups (ls : List Replay.Group) (idx : Nat) (m : Machine) :
      runState env m (forIn ls (none,idx) (groupCursor env)) = walkMachine env idx m (xs ls) := by
    induction ls generalizing idx m with
    | nil => rfl
    | cons g ls ih =>
        simp only [xs,List.flatMap_cons]
        rw [List.forIn_cons,runState_bind,runGroupCursor,walkMachine_append]
        generalize walkMachine env idx m (g.instructions.toList.map (g.node,·)) = result
        rcases result with ⟨⟨flag,n⟩,s⟩; cases flag
        · exact ih ..
        · rfl
  rw [traceLoop_eq]; unfold loopCursor
  rw [← Array.forIn_toList,runState_bind,groups]
  change (match walkMachine env 0 m (xs suffix.toList) with
    | (status,next) => runState env next (match status.1 with | some r => pure r | none => finish) = if status.1.isSome then ((),next) else runState env next finish)
  generalize walkMachine env 0 m (xs suffix.toList) = result
  rcases result with ⟨⟨flag,n⟩,s⟩; cases flag <;> rfl

@[no_expose]
def buildMachine (env : Env) (suffix : Array Replay.Group) (m : Machine) : Machine :=
  let idx := walkMachine env 0 m (flattenSuffix suffix)
  if idx.1.1.isSome then
    idx.2
  else
    (idx.2.1,finishProgram env idx.2.1 m.1.initial m.1.canonBases.isSome idx.2.2)

private theorem replay_located (header : Replay.Header) (suffix : Array Replay.Group)
    (initial final : Replay.ReplayState)
    : Replay.replayFrom header initial suffix = .ok final
      ↔ Walk (fun r a s => Replay.runInstruction header r a.2 = .ok s) initial
          (flattenSuffix suffix) final := by
  have seq {α β γ} (f : α → β) (R : γ → β → γ → Prop) (xs : List α) (s t : γ) :
      Walk R s (xs.map f) t ↔ Walk (fun a x b => R a (f x) b) s xs t := by
    induction xs generalizing s with
    | nil => constructor <;> intro w <;> cases w <;> exact .nil _
    | cons x xs ih =>
        constructor
        <;> intro w
        <;> cases w with
        | cons a rest =>
            first | exact .cons a ((ih _).1 rest) | exact .cons a ((ih _).2 rest)
  have eq : (flattenSuffix suffix).map Prod.snd = Instructions suffix := by simp [flattenSuffix,Instructions,List.map_flatMap,Function.comp_def]
  rw [replay_walk,← eq,seq]

private def allocateCut (env : Env) (suffix : Array Replay.Group) : Gen.DM Unit :=
  withCut env suffix (fun _ _ => pure ())

@[no_expose]
def preparedMachine (env : Env) (suffix : Array Replay.Group) : Machine :=
  (runState env ({},{}) (allocateCut env suffix)).2

private theorem withCut_eq (env : Env) (suffix : Array Replay.Group)
    (k : Array (SNode × Array Tm) → Bool → Gen.DM Unit)
    : withCut env suffix k
      = (do
          allocateCut env suffix
          let sys ← getThe Sys
          k sys.initial sys.canonBases.isSome) := by
  have bind₂ {α β} {x : Gen.DM α} {f g : α → Gen.DM β} (body : ∀ a,f a = g a) : (x >>= f) = (x >>= g) :=
    congrArg (Bind.bind x) (funext body)
  have install (nodes : Array (SNode × Array Tm)) (slots : Array InitialSlot) (bases : Option (Array Tm)) (shared : Bool) (eq : bases.isSome = shared) :
      let set := fun s : Sys => {s with nodes := nodes.map Prod.fst,initial := nodes,canonBases := bases,initialSlots := slots}
      (modifyThe Sys set *> k nodes shared : Gen.DM Unit) = (do
        modifyThe Sys set; let s ← getThe Sys; k s.initial s.canonBases.isSome : Gen.DM Unit) := by
    rw [← eq]; rfl
  unfold allocateCut withCut
  split
  all_goals simp only [bind_assoc,pure_bind]
  · apply bind₂; rintro ⟨log,bases⟩
    apply bind₂; intro nodes; apply bind₂; intro counts; apply bind₂; intro slots
    exact install _ slots (some bases) true rfl
  · apply bind₂; intro nodes; apply bind₂; intro counts; apply bind₂; intro slots
    exact install _ slots none false rfl

/-- This equation applies to every suffix, not just successful executions. It
retains both the IR and symbolic state, and skips final assertions on early failure. -/
theorem build_as_machine (env : Env) (suffix : Array Replay.Group) (n : 0 < env.c.n)
    : let m := buildMachine env suffix (preparedMachine env suffix)
      build env suffix = (m.2,m.1) := by
  rw [build_stages env suffix n,withCut_eq]
  let initial := preparedMachine env suffix
  let finish := finishTrace env initial.1.initial initial.1.canonBases.isSome
  have eq := runTraceLoop env suffix finish initial
  change ((runState env initial (traceLoop env suffix finish)).2.2,(runState env initial (traceLoop env suffix finish)).2.1) = _
  rw [eq]
  unfold buildMachine
  change _ = (let start := initial; _)
  generalize walkMachine env 0 initial (flattenSuffix suffix) = result
  rcases result with ⟨⟨flag,idx⟩,s,p⟩
  cases flag with
  | some => rfl
  | none =>
      change ((finish env s p 0).2,(finish env s p 0).1.2) = ((finish env s p 0).2,s)
      have fin := finishTrace_eq env initial.1.initial initial.1.canonBases.isSome s p
      change finish env s p 0 = _ at fin
      rw [fin]

private abbrev Counts := Std.HashMap Channel Nat

private def resolvedAt (header : Replay.Header) : Replay.Instruction → Prop
  | .action (.receive a b _) _ => ∃ x y, header.nodeId a = .ok x ∧ header.nodeId b = .ok y
  | _ => True

private def bump (counts : Counts) (ch : Channel) :=
  counts.insert ch (counts.getD ch 0 + 1)

private def countInst (i : Replay.Instruction) (counts : Counts)
    : Gen.DM (ForInStep Counts) := do
  if let .action (.receive a b _) _ := i then
    return .yield (bump counts (← Gen.nodeId a,← Gen.nodeId b))
  return .yield counts

private def countGroup (g : Replay.Group) (c : Counts) : Gen.DM (ForInStep Counts) := do
  let c ← forIn g.instructions c (fun i acc => countInst i acc)
  return .yield c

private theorem countReceives_eq (gs : Array Replay.Group)
    : countReceives gs = forIn gs (∅ : Counts) (fun g acc => countGroup g acc) := by
  unfold countReceives countGroup countInst
  have η : (fun c : Counts => (pure c : Gen.DM Counts)) = pure := rfl
  simp only [η,bind_pure]
  congr 1

private theorem nodeId_resolves (env : Env) (name : String) (self : Nat)
    (id : env.header.nodeId name = .ok self)
    : ∀ m : Machine,runState env m (Gen.nodeId name) = (self,m) := by
  rintro ⟨sys,ir⟩; unfold runState Gen.nodeId; simp only [run_read,id]; rfl

private theorem countInst_eq (env : Env) (c : Counts) (m : Machine)
    (i : Replay.Instruction) (ok : resolvedAt env.header i)
    : runState env m (countInst i c)
      = (.yield ((receiveChannel env.header i).elim c (bump c)),m) := by
  cases i with
  | observeNodeState | observeSends => rfl
  | action step o =>
      cases step with
      | «local» | initAsBackup => rfl
      | receive a b p =>
          obtain ⟨x,y,hx,hy⟩ := ok
          simp only [countInst,runState_bind,nodeId_resolves env a x hx,nodeId_resolves env b y hy,receiveChannel,hx,hy]; rfl

private def channelCounts (h : Replay.Header) (is : List Replay.Instruction)
    (start : Counts := ∅) :=
  (is.filterMap (receiveChannel h)).foldl bump start

private theorem countScan (env : Env) (gs : Array Replay.Group) (m : Machine)
    (valid : ∀ i ∈ Instructions gs, resolvedAt env.header i)
    : runState env m (countReceives gs)
      = (channelCounts env.header (Instructions gs),m) := by
  have body (xs : List Replay.Instruction) (c : Counts) (good : ∀ i ∈ xs, resolvedAt env.header i) :
      runState env m (forIn xs c countInst) = (channelCounts env.header xs c,m) := by
    induction xs generalizing c with
    | nil => rfl
    | cons i xs ih =>
        rw [List.forIn_cons,runState_bind,countInst_eq env c m i (good i (by simp))]
        let next := (receiveChannel env.header i).elim c (bump c)
        change runState env m (forIn xs next countInst) = _
        rw [ih next (fun a ha => good a (by simp [ha]))]
        simp only [channelCounts,List.filterMap_cons,next]
        cases receiveChannel env.header i <;> rfl
  have groups (ls : List Replay.Group) (c : Counts) (good : ∀ i ∈ ls.flatMap (fun g => g.instructions.toList), resolvedAt env.header i) :
      runState env m (forIn ls c countGroup) = (channelCounts env.header (ls.flatMap (fun g => g.instructions.toList)) c,m) := by
    induction ls generalizing c with
    | nil => rfl
    | cons g ls ih =>
        have all :=
          List.forall_mem_append.mp
            (show ∀ i ∈
                    g.instructions.toList ++ ls.flatMap (fun g => g.instructions.toList),_
              from good)
        have eq
            : runState env m (countGroup g c)
              = (.yield (channelCounts env.header g.instructions.toList c),m) := by
          unfold countGroup; rw [runState_bind,← Array.forIn_toList,body g.instructions.toList c all.1]; rfl
        rw [List.forIn_cons,runState_bind,eq]
        change runState env m (forIn ls _ countGroup) = _
        rw [ih _ all.2]; simp [channelCounts,List.filterMap_append,List.foldl_append]
  rw [countReceives_eq,← Array.forIn_toList]; exact groups gs.toList ∅ valid

theorem replay_resolves_receives {h : Replay.Header} {gs : Array Replay.Group}
    {r : Replay.ReplayState} (ok : (Replay.replayFrom h r gs).isOk)
    : ∀ i ∈ Instructions gs,
        match i with
        | .action (.receive a b _) _ => ∃ x y, h.nodeId a = .ok x ∧ h.nodeId b = .ok y
        | _ => True := by
  cases eq : Replay.replayFrom h r gs with
  | error err => rw [eq] at ok; contradiction
  | ok final =>
      have all (r z : Replay.ReplayState) (xs : List Replay.Instruction)
          (w : Walk (fun a i b => Replay.runInstruction h a i = .ok b) r xs z) :
          ∀ i ∈ xs,resolvedAt h i := by
        induction w with
        | nil => simp
        | @cons a next z i xs step rest ih =>
            simp only [List.forall_mem_cons]; refine ⟨?_,ih⟩
            cases i with
            | observeSends | observeNodeState => trivial
            | action s o =>
                cases s with
                | initAsBackup | «local» => trivial
                | receive src dst p =>
                    cases hx : h.nodeId src <;> cases hy : h.nodeId dst <;>
                      first | exact ⟨_,_,hx,hy⟩ | simp [Replay.runInstruction,hx,hy,Bind.bind,Except.bind] at step
      exact all r final _ ((replay_walk ..).1 eq)

private theorem count_value (xs : List Channel) (c : Counts) (ch : Channel)
    : (xs.foldl bump c).getD ch 0 = c.getD ch 0 + xs.count ch := by
  induction xs generalizing c with
  | nil => simp
  | cons a xs ih =>
      simp only [List.foldl_cons,ih,bump,Std.HashMap.getD_insert,List.count_cons]
      by_cases same : a = ch <;> simp [same] <;> omega

@[no_expose]
def countedChannels (env : Env) (gs : Array Replay.Group) (sys : Sys) (ir : Program)
    : Std.HashMap Channel Nat :=
  (runState env (sys,ir) (countReceives gs)).1

theorem cut_channel_count (env : Env) (gs : Array Replay.Group) (sys : Sys) (ir : Program)
    (r : Replay.ReplayState) (replay : (Replay.replayFrom env.header r gs).isOk)
    (ch : Channel)
    : (countedChannels env gs sys ir).getD ch 0
      = ((Instructions gs).filterMap (receiveChannel env.header)).count ch := by
  have good := replay_resolves_receives replay
  have pre := countScan env gs (sys,ir) good
  unfold countedChannels; rw [pre]; simp only [channelCounts,count_value,Std.HashMap.getD_empty,Nat.zero_add]

private abbrev SlotBlock := Array InitialSlot × Array Slot

private def allocateRow (env : Env) (ch : Channel) (acc : SlotBlock)
    : Gen.DM (ForInStep SlotBlock) := do
  let present ← declareBool
  if let some prev := acc.2.back? then
    require (← impliesT present prev.alive) "initial slot order"
  let (msg,bases) ← Gen.freshMsg env
  return .yield (acc.1.push ⟨ch,present,msg,bases⟩,acc.2.push ⟨msg,present,none⟩)

private def prependSlots (xs : Array InitialSlot) (block : SlotBlock) : SlotBlock :=
  (xs ++ block.1,block.2)

private theorem allocateRow_lift (env : Env) (ch : Channel) (xs : Array InitialSlot)
    (a : SlotBlock)
    : allocateRow env ch (prependSlots xs a)
      = (fun r => ForInStep.yield (prependSlots xs r))
        <$> (liftM (slotAppend env ch a) : Gen.DM SlotBlock) := by
  unfold allocateRow slotAppend prependSlots
  have bind₂ {α β} {x : Gen.DM α} {f g : α → Gen.DM β} (body : ∀ a,f a = g a) : (x >>= f) = (x >>= g) :=
    congrArg (Bind.bind x) (funext body)
  have liftBind {α β} (x : BuildM α) (f : α → BuildM β) :
      (liftM (x >>= f) : Gen.DM β) = (liftM x >>= fun a => liftM (f a)) := rfl
  simp only [map_eq_pure_bind,liftBind,bind_assoc]
  apply bind₂; intro present
  cases a.2.back? <;> simp only [liftBind,bind_assoc] <;> repeat' (apply bind₂; intro)
  all_goals simp only [Array.push_append]; rfl

private theorem allocate_rows (env : Env) (ch : Channel) (count : Nat)
    (xs : Array InitialSlot)
    : (forIn [:count] (xs,#[]) (fun _ acc => allocateRow env ch acc) : Gen.DM SlotBlock)
      = prependSlots xs <$> (liftM (allocChannel env ch count) : Gen.DM SlotBlock) := by
  have list (ls : List Nat) (acc : SlotBlock) :
      forIn ls (prependSlots xs acc) (fun _ st => allocateRow env ch st) =
        prependSlots xs <$> (liftM (ls.foldlM (fun st _ => slotAppend env ch st) acc) : Gen.DM SlotBlock) := by
    induction ls generalizing acc with
    | nil => rfl
    | cons i ls ih =>
        have liftBind {α β} (x : BuildM α) (f : α → BuildM β) :
            (liftM (x >>= f) : Gen.DM β) = (liftM x >>= fun a => liftM (f a)) := rfl
        simp only [List.forIn_cons,allocateRow_lift,List.foldlM_cons,liftBind,map_eq_pure_bind,bind_assoc,pure_bind]
        apply congrArg (Bind.bind (liftM (slotAppend env ch acc) : Gen.DM SlotBlock))
        funext a; exact ih a
  have loop (k : Nat)
      : (List.range k).foldlM (fun st _ => slotAppend env ch st) (#[],#[])
        = slotLoop env ch k := by
    induction k with
    | zero => rfl
    | succ k ih => simp [List.range_succ,List.foldlM_append,slotLoop,ih]
  have start : prependSlots xs (#[],#[]) = (xs,#[]) := by simp [prependSlots]
  rw [allocChannel,channelMsgs_eq,← loop,Std.Legacy.Range.forIn_eq_forIn_range']
  simp only [Std.Legacy.Range.size,Nat.sub_zero,Nat.add_sub_cancel,Nat.div_one,← List.range_eq_range']
  rw [← start]; exact list _ _

private def channelGroup (env : Env) (item : Channel × Nat) (xs : Array InitialSlot)
    : Gen.DM (ForInStep (Array InitialSlot)) := do
  let block ← forIn [:min item.2 env.cfg.Q] (xs,#[]) fun _ a => allocateRow env item.1 a
  Gen.setPool item.1 block.2
  return .yield block.1

private theorem freshChannels_eq (env : Env) (counts : Counts)
    : freshChannels env counts
      = forIn (sortedChannels counts) #[] (fun p a => channelGroup env p a) := by
  unfold freshChannels channelGroup allocateRow
  have eta : (fun a : Array InitialSlot => (pure a : Gen.DM (Array InitialSlot))) = pure := rfl
  simp only [eta,bind_pure]

private abbrev BlockResult := Channel × Nat × SlotBlock

private def blocksFor (env : Env) (items : List (Channel × Nat))
    : BuildM (List BlockResult) :=
  items.mapM
    (fun (ch,count) => do
      return (ch,min count env.cfg.Q,← allocChannel env ch (min count env.cfg.Q)))

private def joinedInitial (xs : Array InitialSlot) (bs : List BlockResult) :=
  xs ++ (bs.flatMap (fun x => x.2.2.1.toList)).toArray

private def installPools (sys : Sys) (bs : List BlockResult) :=
  {
    sys with
      pool :=
        bs.foldl
          (fun (pool : Std.HashMap Channel (Array Slot)) (b : BlockResult) =>
            pool.insert b.1 b.2.2.2)
          sys.pool
  }

private theorem run_freshChannels (env : Env) (counts : Counts) (sys : Sys) (ir : Program)
    : let (blocks,out) := blocksFor env (sortedChannels counts).toList ir 0
      freshChannels env counts env sys ir 0
      = ((joinedInitial #[] blocks, installPools sys blocks),out) := by
  have loop (items : List (Channel × Nat)) (xs : Array InitialSlot) (sys : Sys) (ir : Program) :
      let bs := blocksFor env items ir 0
      forIn items xs (channelGroup env) env sys ir 0 = ((joinedInitial xs bs.1,installPools sys bs.1),bs.2) := by
    induction items generalizing xs sys ir with
    | nil => simp [joinedInitial,blocksFor,installPools]; rfl
    | cons item rest ih =>
        rcases item with ⟨ch,count⟩
        let q := allocChannel env ch (min count env.cfg.Q) ir 0
        let sys' := {sys with pool := sys.pool.insert ch q.1.2}
        have run
            : channelGroup env (ch,count) xs env sys ir 0
              = ((.yield (xs ++ q.1.1),sys'),q.2) := by
          unfold channelGroup; rw [allocate_rows]; rfl
        have bindDM {α β} (a : Gen.DM α) (f : α → Gen.DM β) :
            (a >>= f) env sys ir 0 = f (a env sys ir 0).1.1 env (a env sys ir 0).1.2 (a env sys ir 0).2 0 := rfl
        have bs : blocksFor env ((ch,count)::rest) ir 0 =
            ((ch,min count env.cfg.Q,q.1)::(blocksFor env rest q.2 0).1,(blocksFor env rest q.2 0).2) := by
          simp only [blocksFor,List.mapM_cons,bind_assoc,pure_bind]; rfl
        rw [List.forIn_cons,bindDM,run,bs]
        change forIn rest _ (channelGroup env) env sys' q.2 0 = _
        rw [ih]
        simp [joinedInitial,installPools,Array.append_assoc,sys']
        rw [← List.append_toArray,Array.toArray_toList]
  rw [freshChannels_eq,← Array.forIn_toList]; exact loop _ _ _ _

private def BlocksOK (w : InputWorld) (env : Env)
    (msgs : Channel → List Model.Node.Message) (items : List (Channel × Nat))
    (bs : List BlockResult) :=
  bs.map (fun b => (b.1,b.2.1)) = items.map (fun (ch,count) => (ch,min count env.cfg.Q))
  ∧ ∀ b ∈ bs, ChannelBlock env b.1 (msgs b.1) b.2.1 b.2.2.1 b.2.2.2 w

private theorem allBlocks (env : Env) (items : List (Channel × Nat))
    (msgs : Channel → List Model.Node.Message)
    (legal : ∀ ch, ∀ m ∈ msgs ch, MessageWithin env.c.n env.L m)
    : GuardedAlloc (blocksFor env items) (fun _ => True)
        (fun bs w => BlocksOK w env msgs items bs) := by
  induction items with
  | nil => exact guarded_pure [] (fun _ _ => ⟨rfl,by simp⟩)
  | cons item items ih =>
      rcases item with ⟨ch,count⟩
      simp only [blocksFor,List.mapM_cons,bind_assoc,pure_bind]
      apply guarded_bind
        (initialChannel_spec env ch (msgs ch) (min count env.cfg.Q) (legal ch))
      intro block
      apply guarded_bind
        (guarded_map ih
          (R' :=
            fun w =>
              ChannelBlock env ch (msgs ch) (min count env.cfg.Q) block.1 block.2 w)
          (Q :=
            fun bs w =>
              ChannelBlock env ch (msgs ch) (min count env.cfg.Q) block.1 block.2 w
              ∧ BlocksOK w env msgs items bs)
          (fun _ _ => trivial) (fun _ _ b rest => ⟨b,rest⟩))
      intro bs; apply guarded_pure; intro w post
      refine ⟨
        by
          simpa only [List.map_cons]
            using congrArg ((ch,min count env.cfg.Q) :: ·) post.2.1,?_
      ⟩
      exact List.forall_mem_cons.mpr ⟨post.1,post.2.2⟩

private abbrev NodeTable := Array (SNode × Array Tm)
private abbrev Head := Option (Array Tm) × Option SList × NodeTable

private def allocateHead (env : Env) : BuildM Head := do
  let (canon,bases) ←
    if env.cfg.invariant && 1 < env.c.n then
      let (log,bs) ← Gen.declareLogWithBases env.c (.int 0); pure (some log,some bs)
    else
      pure (none,none)
  let ns ← (Array.range env.c.n).mapM (fun _ => Gen.freshNode env canon)
  return (bases,canon,ns)

private theorem head_project (env : Env) (ir : Program)
    : let h := allocateHead env ir 0
      allocInitialNodes env ir 0 = (h.1.2,h.2) ∧ h.1.1.isSome = h.1.2.1.isSome := by
  unfold allocateHead allocInitialNodes; split <;> exact ⟨rfl,rfl⟩

private theorem headSpec (env : Env) (s : Model.State) (positive : 0 < env.c.n)
    (bound : StateWithin env.c.n env.cfg.Q env.L s)
    (inv : env.cfg.invariant = true → InitInvariant.check env.header.bootstrap s = .ok ())
    : AllocSpec (allocateHead env)
        (fun h w => InitialNodesOK env s h.2 w ∧ h.1.isSome = h.2.1.isSome) := by
  intro ir
  have v := initialNodes_spec env s positive bound inv ir
  obtain ⟨bs,eq,valid,ok⟩ := v
  have ⟨same,flag⟩ := head_project env ir
  rw [same] at eq ok
  exact ⟨bs,eq,valid,fun w load => ⟨ok w load,flag⟩⟩

private def initMachine (env : Env) (items : List (Channel × Nat)) : BuildM Sys := do
  let (canon,_,ns) ← allocateHead env
  let bs ← blocksFor env items
  return {
    installPools {} bs with
      nodes := ns.map Prod.fst,
      initial := ns,
      canonBases := canon,
      initialSlots := joinedInitial #[] bs
  }

private def receiveTable (env : Env) (suffix : Array Replay.Group) :=
  channelCounts env.header (Instructions suffix)

private theorem preparedMachine_eq (env : Env) (gs : Array Replay.Group)
    (good : ∀ i ∈ Instructions gs, resolvedAt env.header i)
    : preparedMachine env gs
      = initMachine env (sortedChannels (receiveTable env gs)).toList {} 0 := by
  have arrayMap {α β} (as : Array α) (f : α → BuildM β) :
      (as.mapM (fun x => liftM (f x)) : Gen.DM (Array β)) = liftM (as.mapM f) := by
    have list (ls : List α)
        : (ls.mapM (fun x => liftM (f x)) : Gen.DM _) = liftM (ls.mapM f) := by
      induction ls with
      | nil => rfl
      | cons a ls ih => rw [List.mapM_cons,List.mapM_cons,ih]; rfl
    cases as; rw [List.mapM_toArray,List.mapM_toArray,list]; rfl
  have count (s : Sys) (ir : Program) : countReceives gs env s ir 0 = ((receiveTable env gs,s),ir) := by
    have h := countScan env gs (s,ir) good
    exact congrArg (fun (v : Counts × Machine) => ((v.1,v.2.1),v.2.2)) h
  have bindDM {α β} (a : Gen.DM α) (f : α → Gen.DM β) (s : Sys) (p : Program) :
      (a >>= f) env s p 0 = f (a env s p 0).1.1 env (a env s p 0).1.2 (a env s p 0).2 0 := rfl
  have liftDM {α} (m : BuildM α) (s : Sys) (p : Program) : (liftM m : Gen.DM α) env s p 0 = (((m p 0).1,s),(m p 0).2) := rfl
  have pureDM {α} (x : α) (s : Sys) (p : Program) : (pure x : Gen.DM α) env s p 0 = ((x,s),p) := rfl
  have runMod (f : Sys → Sys) (s : Sys) (p : Program) : (modifyThe Sys f : Gen.DM Unit) env s p 0 = (((),f s),p) := rfl
  have nodeTable (canon : Option SList) : ((Array.range env.c.n).mapM (fun _ => liftM (Gen.freshNode env canon)) : Gen.DM NodeTable) =
      liftM ((Array.range env.c.n).mapM (fun _ => Gen.freshNode env canon)) := arrayMap _ _
  let blocks := blocksFor env (sortedChannels (receiveTable env gs)).toList
  have generated (s : Sys) (p : Program) : freshChannels env (receiveTable env gs) env s p 0 =
      ((joinedInitial #[] (blocks p 0).1,installPools s (blocks p 0).1),(blocks p 0).2) := run_freshChannels env _ s p
  unfold preparedMachine runState allocateCut withCut initMachine allocateHead
  by_cases on : (env.cfg.invariant && decide (1 < env.c.n)) = true
  all_goals
    simp only [on,Bool.false_eq_true,ite_true,ite_false,nodeTable,bindDM,liftDM,pureDM,runMod,count,generated,pure_bind]
    rfl

private def AtCut (env : Env) (s : Model.State) (msgs : Channel → List Model.Node.Message)
    (items : List (Channel × Nat)) (sys : Sys) (w : InputWorld) :=
  ∃ (canon : Option SList) (bs : List BlockResult),
    InitialNodesOK env s (canon,sys.initial) w
    ∧ canon.isSome = sys.canonBases.isSome
    ∧ sys.nodes = sys.initial.map Prod.fst
    ∧ sys.queued = #[]
    ∧ BlocksOK w env msgs items bs
    ∧ sys.initialSlots = joinedInitial #[] bs
    ∧ sys.pool = (installPools {} bs).pool

private theorem initMachine_spec (env : Env) (items : List (Channel × Nat))
    (s : Model.State) (msgs : Channel → List Model.Node.Message) (positive : 0 < env.c.n)
    (bound : StateWithin env.c.n env.cfg.Q env.L s)
    (inv : env.cfg.invariant = true → InitInvariant.check env.header.bootstrap s = .ok ())
    (legal : ∀ ch, ∀ m ∈ msgs ch, MessageWithin env.c.n env.L m)
    : GuardedAlloc (initMachine env items) (fun _ => True) (AtCut env s msgs items) := by
  unfold initMachine; apply guarded_one (headSpec env s positive bound inv)
  rintro ⟨bases,canon,ns⟩
  apply guarded_bind (guarded_map (allBlocks env items msgs legal)
    (R' := fun w => (InitialNodesOK env s (canon,ns) w ∧ bases.isSome = canon.isSome) ∧ True)
    (Q := fun bs w => InitialNodesOK env s (canon,ns) w ∧ bases.isSome = canon.isSome ∧ BlocksOK w env msgs items bs)
    (fun _ _ => trivial) (fun _ _ pre blocks => ⟨pre.1.1,pre.1.2,blocks⟩))
  intro bs; apply guarded_pure; intro w v
  exact ⟨canon,bs,v.1,v.2.1.symm,rfl,rfl,v.2.2,rfl,rfl⟩

private def channelNet (net : Network) (ch : Channel) :=
  net.filter (fun m => chOf m == ch)

private def cutMessages (s : Model.State) (ch : Channel) :=
  (channelNet s.network ch).map (·.payload)

private theorem flatMap_eq {α β} {xs : List α} {f g : α → List β}
    (h : ∀ a ∈ xs, f a = g a)
    : xs.flatMap f = xs.flatMap g := by
  induction xs with
  | nil => rfl
  | cons a xs ih =>
      simp only [List.flatMap_cons,h a (by simp),ih (fun x mem => h x (by simp [mem]))]

private theorem grouped_network (chs : List Channel) (net : Network) (nd : chs.Nodup)
    (all : ∀ x ∈ net, chOf x ∈ chs)
    : (chs.flatMap (channelNet net)).Perm net := by
  induction chs generalizing net with
  | nil =>
      cases net with
      | nil => rfl
      | cons a xs => exact (List.not_mem_nil (all a (by simp))).elim
  | cons ch chs ih =>
      let tail := net.filter (fun m => !(chOf m == ch))
      have covered (x : Model.Envelope) (hx : x ∈ tail) : chOf x ∈ chs := by
        obtain ⟨hm,ne⟩ := List.mem_filter.mp hx
        exact (List.mem_cons.mp (all x hm)).resolve_left (by simpa using ne)
      have keep (d) (hd : d ∈ chs) : channelNet tail d = channelNet net d := by
        have ne := (List.nodup_cons.mp nd).1
        unfold channelNet tail; rw [List.filter_filter]
        apply List.filter_congr; intro m _
        by_cases eq : chOf m = d
        · have diff : d ≠ ch := fun z => ne (z ▸ hd)
          simp [eq,diff]
        · simp [eq]
      have same := flatMap_eq keep
      rw [List.flatMap_cons,← same]
      exact ((ih tail (List.nodup_cons.mp nd).2 covered).append_left _).trans
        (List.filter_append_perm _ net)

private theorem countedKeys {env gs} {bs : List BlockResult} {msgs w}
    (blocks : BlocksOK w env msgs (sortedChannels (receiveTable env gs)).toList bs)
    : (bs.map (·.1)).Perm (receiveTable env gs).keys := by
  have keys := congrArg (List.map Prod.fst) blocks.1
  simp only [List.map_map,Function.comp_def] at keys
  have perm := ((sortedChannels_perm (receiveTable env gs)).toList.map Prod.fst)
  rw [← Std.HashMap.toArray_toList,List.toList_toArray,Std.HashMap.map_fst_toList_eq_keys] at perm
  exact keys ▸ perm

private theorem cutReadback {env gs s sys w}
    (v : AtCut env s (cutMessages s) (sortedChannels (receiveTable env gs)).toList sys w)
    (set : w.seeded = true)
    (fit
      : ∀ ch,(channelNet s.network ch).length
              ≤ min ((receiveTable env gs).getD ch 0) env.cfg.Q)
    : (decodeCut w.σ closedEnv env.c.n sys).network.Perm s.network
      ∧ ∃ f : Nat → Model.Node.NodeState,s.nodes
                                            = (List.range env.c.n).map (fun i => (i,f i))
                                          ∧ ∀ i < env.c.n,
                                              NodeStateEqOn env.c.n
                                                (decodeNode w.σ closedEnv env.c.n
                                                  sys.initial[i]!.1)
                                                (f i) := by
  obtain ⟨canon,bs,nodes,_,_,_,blocks,initial,_⟩ := v
  refine ⟨?_,nodes.2.2.2 set⟩
  have keys := countedKeys blocks
  have mapping (b : BlockResult) (hb : b ∈ bs) :
      b.2.2.1.toList.filterMap (decodeSlot w.σ closedEnv env.c.n) = channelNet s.network b.1 := by
    have atKey : (b.1,b.2.1) ∈ bs.map (fun x => (x.1,x.2.1)) := List.mem_map.mpr ⟨b,hb,rfl⟩
    rw [blocks.1] at atKey
    obtain ⟨⟨c,k⟩,member,eq⟩ := List.mem_map.mp atKey
    have same := Prod.mk.inj eq
    have counted : (receiveTable env gs)[c]? = some k := Std.HashMap.mem_toArray_iff_getElem?_eq_some.mp
      ((sortedChannels_perm _).mem_iff.mp (Array.mem_toList_iff.mp member))
    have get : (receiveTable env gs).getD c 0 = k := by simp [Std.HashMap.getD_eq_getD_getElem?,counted]
    have size : (cutMessages s b.1).length ≤ b.2.1 := by
      have cap := fit c; rw [get,same.1,same.2] at cap; simpa [cutMessages] using cap
    rw [channel_decode_seeded (blocks.2 b hb) size set]
    unfold cutMessages; rw [List.map_map]
    refine List.map_congr_left (g := id) (fun x mem => ?_) |>.trans (List.map_id _)
    have c := eq_of_beq (List.mem_filter.mp mem).2
    cases x; simp [chOf] at c; rw [← c]; rfl
  have active (x : Model.Envelope) (hx : x ∈ s.network) : chOf x ∈ bs.map (·.1) := by
    apply keys.mem_iff.mpr
    have belongs : x ∈ channelNet s.network (chOf x) := List.mem_filter.mpr ⟨hx,by simp⟩
    have nz := List.length_pos_of_mem belongs
    have cap := fit (chOf x)
    by_cases inMap : chOf x ∈ receiveTable env gs
    · simpa using inMap
    · rw [Std.HashMap.getD_eq_fallback inMap] at cap; omega
  have all := grouped_network (bs.map (·.1)) s.network (keys.nodup_iff.mpr Std.HashMap.nodup_keys) active
  change (sys.initialSlots.toList.filterMap _).Perm _
  rw [initial]
  simp only [joinedInitial,Array.empty_append,List.toList_toArray,List.filterMap_flatMap]
  have eq := flatMap_eq mapping
  rw [eq]; exact (by simpa [List.flatMap_map,Function.comp_def] using all)

private theorem init_inputs (env : Env) (items : List (Channel × Nat))
    : Frame.good (initMachine env items) := by
  have one (ch k) : Frame.good (allocChannel env ch k) := by
    unfold allocChannel channelMsgs
    repeat' first | with_reducible exact frame_freshMsg _ | frame_step
  have bs : Frame.good (blocksFor env items) := by
    unfold blocksFor; apply frame_list_mapM; rintro ⟨ch,k⟩ _
    repeat' first | with_reducible exact one .. | frame_step
  have head : Frame.good (allocateHead env) := by
    unfold allocateHead
    repeat' first | with_reducible exact frame_freshNode _ _ | with_reducible exact frame_log _ _ | frame_step
  unfold initMachine; repeat' frame_step

/-- Realize the actual joint initializer from a trimmed replay witness. The new
cut preserves every in-universe node field and the entire network multiset. -/
theorem preparedMachine_realize (env : Env) (gs : Array Replay.Group) (s : Model.State)
    (positive : 0 < env.c.n) (bound : StateWithin env.c.n env.cfg.Q env.L s)
    (inv : env.cfg.invariant = true → InitInvariant.check env.header.bootstrap s = .ok ())
    (success : (Replay.replayFrom env.header {state := s} gs).isOk)
    (budget
      : (s.network.map chOf).Sublist
          ((Instructions gs).filterMap (receiveChannel env.header)))
    : let (sys,p) := preparedMachine env gs
      ∃ (w : InputWorld),
        w.I = inputSorts p
        ∧ w.Covers p
        ∧ Accepts p w.σ
        ∧ ProgramWF p
        ∧ (decodeCut w.σ closedEnv env.c.n sys).network.Perm s.network
        ∧ ∃ f : Nat → Model.Node.NodeState,s.nodes
                                              = (List.range env.c.n).map
                                                  (fun i => (i,f i))
                                            ∧ ∀ i < env.c.n,
                                                NodeStateEqOn env.c.n
                                                  (decodeNode w.σ closedEnv env.c.n
                                                    sys.initial[i]!.1)
                                                  (f i) := by
  let items := (sortedChannels (receiveTable env gs)).toList
  have actual := preparedMachine_eq env gs (replay_resolves_receives success)
  have legal (ch : Channel) (m) (mem : m ∈ cutMessages s ch) : MessageWithin env.c.n env.L m := by
    obtain ⟨env,hm,rfl⟩ := List.mem_map.mp mem; exact (bound.2.2.1 env (List.mem_filter.mp hm).1).2.2
  have frame := initMachine_spec env items s (cutMessages s) positive bound inv legal
  have ok : InputsOK (initMachine env items {} 0).2 := init_inputs env items {} 0 (by simp [InputsOK])
  have base : Accepts {} (fun _ => .int 0) := by simp [Accepts,ProgramModels]
  obtain ⟨τ,h,_,nf,wf,atCut⟩ := frame.realize {} (by simp [ProgramWF]) (by simp [InputsOK]) _ base ok
  let w := actualWorld ok h true
  have cap (ch : Channel) : (channelNet s.network ch).length ≤ min ((receiveTable env gs).getD ch 0) env.cfg.Q := by
    have v := trim_channel_capacity bound budget ch
    simpa [receiveTable,channelCounts,count_value,Nat.min_comm,channelNet] using v
  have read := cutReadback atCut rfl cap
  have cov : w.Covers (initMachine env items {} 0).2 := by
    intro i hi; exact ⟨by simp [w,actualWorld,inputSorts,hi,getElem?_pos],actual_fits ok h hi⟩
  rw [actual]
  exact ⟨w,rfl,cov,⟨nf,h⟩,wf,read⟩

/-! Every instruction only adds constraints. This frame is independent of
whether a trace is replayable, and therefore also covers failed name resolution. -/

structure ProgramPrefix (p q : Program) : Prop where
  inputs : ExtendsInputs p q
  cmds : p.cmds.toList.IsPrefix q.cmds.toList
  live : q.falsified = none → p.falsified = none

theorem ProgramPrefix.refl (p : Program) : ProgramPrefix p p :=
  ⟨List.prefix_refl _,List.prefix_refl _,id⟩

theorem ProgramPrefix.trans {p q r} (a : ProgramPrefix p q) (b : ProgramPrefix q r)
    : ProgramPrefix p r :=
  ⟨a.inputs.trans b.inputs,a.cmds.trans b.cmds,a.live ∘ b.live⟩

theorem ProgramPrefix.accepts {p q} (h : ProgramPrefix p q) {σ : Assignment}
    (sat : Accepts q σ)
    : Accepts p σ := by
  obtain ⟨added,e⟩ := h.inputs
  have size := congrArg List.length e; simp only [List.length_append,Array.length_toList] at size
  refine ⟨h.live sat.1,fun i hi => ?_,fun t why mem => sat.2.2 t why (h.cmds.subset mem)⟩
  have jq : i < q.inputs.size := by omega
  have entries := congrArg (·[i]?) e
  simp only [List.getElem?_append_left (show i < p.inputs.toList.length from hi),Array.getElem?_toList,
    getElem?_pos p.inputs i hi,getElem?_pos q.inputs i jq,Option.some.injEq] at entries
  exact entries ▸ sat.2.1 i jq

private theorem ProgramPrefix.covers {w p q} (h : ProgramPrefix p q)
    (valid : InputWorld.Covers w q)
    : w.Covers p := by
  have v := (covers_checked valid).prefix h.inputs; exact fun i hi => ⟨v.sort i hi,v.fits i hi⟩

namespace Forward

local instance (priority := high) : Frame BuildM where
  good m := ∀ p d, ProgramPrefix p (m p d).2
  ret _ p _ := .refl p
  seq a f p d := (a p d).trans (f _ _ d)

private theorem inp (op : Op) (s : Srt) : Frame.good (input op s) :=
  fun _ _ =>
    ⟨⟨[(op,s)],Array.toList_push.symm⟩,List.prefix_refl _,id⟩

private theorem declareAny (b : Bool) (lo hi : Option Int)
    : Frame.good (declare b lo hi) := by
  cases b <;> exact inp _ _

private theorem nat : Frame.good declareNat := declareAny false (some 0) none
private theorem bool : Frame.good declareBool := declareAny true none none

private theorem arr (s : Srt) (lo hi : Option Int) : Frame.good (declareArr s lo hi) :=
  inp _ _

private theorem falseOp (why : String) : Frame.good (falsify why) := by
  intro p d; change ProgramPrefix p (if p.falsified.isSome then p else _); split
  · exact .refl p
  · exact ⟨List.prefix_refl _,⟨[_],Array.toList_push.symm⟩,fun h => by contradiction⟩

private theorem assertion (t : Tm) (why : String) : Frame.good (require t why) := by
  unfold require; split; exact Frame.ret _; split
  · exact falseOp _
  · exact fun p _ => ⟨List.prefix_refl _,⟨[_],Array.toList_push.symm⟩,id⟩

private theorem position (i : Nat) : Frame.good (setInstruction i) :=
  fun _ _ => ⟨List.prefix_refl _,⟨[_],Array.toList_push.symm⟩,id⟩

private theorem gm {α} (m : GM α) : Frame.good (m := BuildM) (liftM m) :=
  fun p _ => .refl p

private theorem lift {α} {x : BuildM α} (g : Frame.good x)
    : Frame.good (m := Gen.DM) (liftM x) :=
  fun _ _ p d => g p d

private theorem gmDM {α} (x : GM α) : Frame.good (m := Gen.DM) (liftM x) :=
  fun _ _ p _ => .refl p

private theorem readEnv : Frame.good (m := Gen.DM) (read : Gen.DM Env) :=
  fun _ _ p _ => .refl p

private theorem sys : Frame.good (m := Gen.DM) (getThe Sys) := fun _ _ p _ => .refl p
private theorem prog : Frame.good (m := Gen.DM) (getThe Program) := fun _ _ p _ => .refl p

private theorem modSys (f : Sys → Sys) : Frame.good (m := Gen.DM) (modifyThe Sys f) :=
  fun _ _ p _ => .refl p

local macro "fw_atom" : tactic =>
  `(tactic| with_reducible first
    | assumption | apply Frame.ret | apply Frame.seq | apply frame_array_mapM | apply frame_list_mapM
    | apply frame_array_forIn | apply frame_range_forIn' | apply frame_range_forIn | apply frame_list_forIn
    | apply frame_map | apply frame_if | apply frame_break
    | exact readEnv | exact sys | exact prog | exact modSys _
    | exact assertion _ _ | exact falseOp _ | exact position _
    | exact nat | exact bool | exact arr _ _ _ | exact declareAny _ _ _ | exact inp _ _ | exact gm _ | exact gmDM _ | apply lift
    | dsimp only | intro _ | split)

private theorem log (c : Ctx) (len : Tm)
    : Frame.good (Gen.declareLogWithBases c len) := by
  unfold Gen.declareLogWithBases; repeat' fw_atom

private theorem node (env : Env) (canon : Option SList)
    : Frame.good (Gen.freshNode env canon) := by
  unfold Gen.freshNode; repeat' first | with_reducible exact log _ _ | fw_atom

private theorem msg (env : Env) : Frame.good (Gen.freshMsg env) := by
  unfold Gen.freshMsg; repeat' first | with_reducible exact log _ _ | fw_atom

private theorem choose (n : Nat) : Frame.good (Gen.choose n) := by
  unfold Gen.choose; repeat' fw_atom

private theorem setPool (c : Channel) (ss : Array Slot) : Frame.good (Gen.setPool c ss) :=
  modSys _

private theorem name (s : String) : Frame.good (Gen.nodeId s) := by
  unfold Gen.nodeId; repeat' fw_atom

private theorem step (self : Nat) (k : SNode → EM SNode) (why : String)
    : Frame.good (Gen.runStep self k why) := by
  unfold Gen.runStep; repeat' fw_atom

private theorem snap (c : Ctx) (self : Nat) (name : String) (s : SNode)
    (o : Replay.StateSnapshot)
    : Frame.good (Gen.observeNodeState c self name s o) := by
  unfold Gen.observeNodeState; repeat' fw_atom

local macro "fw_channel" : tactic =>
  `(tactic| first
    | with_reducible exact name _
    | with_reducible exact choose _
    | with_reducible exact step _ _ _
    | with_reducible exact setPool _ _
    | fw_atom)

private theorem obs (act : Nat) (ss : List Replay.NativeSend)
    : Frame.good (Gen.observeSends act ss) := by
  unfold Gen.observeSends; repeat' fw_channel

private theorem deliver (src dst : Nat) (p : Replay.Packet)
    : Frame.good (Gen.deliver src dst p) := by
  unfold Gen.deliver; repeat' fw_channel

private theorem init (self k v : Nat) : Frame.good (Gen.initFrom self k v) := by
  unfold Gen.initFrom; repeat' fw_channel

private theorem action (self : Nat) (i : Model.Node.Input)
    : Frame.good (Gen.localStep self i) := by unfold Gen.localStep; repeat' fw_channel

private theorem one (env : Env) (owner : String) (i : Replay.Instruction)
    : Frame.good (dispatch env owner i) := by
  unfold dispatch
  repeat' first | with_reducible exact obs _ _ | with_reducible exact deliver _ _ _ | with_reducible exact init _ _ _
                | with_reducible exact action _ _ | with_reducible exact snap _ _ _ _ _ | fw_channel

end Forward

theorem advance_prefix (env : Env) (idx : Nat) (a : Located) (m : Machine)
    : ProgramPrefix m.2 (advance env idx a m).2 :=
  (Forward.position idx m.2 0).trans (Forward.one env a.1 a.2 env m.1 _ 0)

private theorem walkMachine_prefix (env : Env) (idx : Nat) (m : Machine)
    (xs : List Located)
    : ProgramPrefix m.2 (walkMachine env idx m xs).2.2 := by
  induction xs generalizing idx m with
  | nil => exact .refl _
  | cons a xs ih =>
      unfold walkMachine; dsimp only; split
      · exact advance_prefix ..
      · exact (advance_prefix ..).trans (ih _ _)

private theorem walkMachine_stopped (env : Env) (idx : Nat) (m : Machine)
    (xs : List Located)
    : (walkMachine env idx m xs).1.1.isSome
      → (walkMachine env idx m xs).2.2.falsified.isSome := by
  induction xs generalizing idx m with
  | nil => intro h; contradiction
  | cons a xs ih =>
      unfold walkMachine; dsimp only; split
      · intro _; assumption
      · exact ih _ _

theorem prepared_accepts_of_build {env : Env} {gs : Array Replay.Group} {σ : Assignment}
    (pos : 0 < env.c.n) (h : Accepts (build env gs).1 σ)
    : Accepts (preparedMachine env gs).2 σ := by
  rw [build_as_machine env gs pos] at h
  let start := preparedMachine env gs
  let final := walkMachine env 0 start (flattenSuffix gs)
  have old := walkMachine_prefix env 0 start (flattenSuffix gs)
  apply old.accepts
  change Accepts (if final.1.1.isSome then final.2 else (final.2.1,finishProgram env final.2.1 start.1.initial start.1.canonBases.isSome final.2.2)).2 σ at h
  split at h
  · exact h
  · have eq : finishProgram env final.2.1 start.1.initial start.1.canonBases.isSome final.2.2 =
        (requireBatch (finishTerms env start.1.initial start.1.canonBases.isSome final.2.1).toArray final.2.2 0).2 :=
      congrArg Prod.snd (finishTrace_eq ..)
    dsimp only at h; rw [eq] at h; exact ((require_clauses_iff ..).1 h).1

private theorem final_prefix (env : Env) (sys : Sys) (initial : NodeTable) (shared : Bool)
    (ir : Program)
    : ProgramPrefix ir (finishProgram env sys initial shared ir) := by
  have emit (ls : List Clause) (p : Program) : ProgramPrefix p (requireBatch ls.toArray p 0).2 := by
    rw [requireBatch_eq]
    induction ls generalizing p with
    | nil => exact .refl _
    | cons h ls ih =>
        simp only [seqList,List.forIn_cons] at *
        exact (Forward.assertion h.1 h.2 p 0).trans (ih (require h.1 h.2 p 0).2)
  have eq : finishProgram env sys initial shared ir = (requireBatch (finishTerms env initial shared sys).toArray ir 0).2 :=
    congrArg Prod.snd (finishTrace_eq env initial shared sys ir)
  rw [eq]; exact emit _ ir

private theorem prepared_prefix (env : Env) (gs : Array Replay.Group) (pos : 0 < env.c.n)
    : ProgramPrefix (preparedMachine env gs).2 (build env gs).1 := by
  rw [build_as_machine env gs pos]; unfold buildMachine; dsimp only
  split
  · exact walkMachine_prefix ..
  · exact (walkMachine_prefix ..).trans (final_prefix ..)

/-- Induction rule for a fixed accepting assignment. A step is checked against
the *post*-instruction program; this supplies every newly allocated selector.
An early exit cannot be hidden behind accepted later commands. -/
private theorem walkMachine_forward (env : Env) (σ : Assignment)
    (R : Machine → Replay.ReplayState → Prop) (idx : Nat) (m : Machine)
    (r : Replay.ReplayState) (xs : List Located) (related : R m r)
    (one
      : ∀ a ∈ xs,∀ idx m r,
                  R m r
                  → Accepts (advance env idx a m).2 σ
                  → ∃ s,
                      Replay.runInstruction env.header r a.2 = .ok s
                      ∧ R (advance env idx a m) s)
    (accept : Accepts (walkMachine env idx m xs).2.2 σ)
    : (walkMachine env idx m xs).1.1 = none
      ∧ ∃ result,Walk (fun r a s => Replay.runInstruction env.header r a.2 = .ok s) r xs
                    result
                  ∧ R (walkMachine env idx m xs).2 result := by
  induction xs generalizing idx m r with
  | nil => exact ⟨rfl,r,.nil _,related⟩
  | cons a xs ih =>
      let mid := advance env idx a m
      have keep : mid.2.falsified.isSome = false := by
        cases stopped : mid.2.falsified.isSome
        · rfl
        · have dead : walkMachine env idx m (a::xs) = ((some (),idx+1),mid) := by
            change (if mid.2.falsified.isSome then _ else _) = _; rw [stopped]; rfl
          rw [dead] at accept
          rw [show mid.2.falsified = none from accept.1] at stopped; contradiction
      have next : walkMachine env idx m (a::xs) = walkMachine env (idx+1) mid xs := by
        change (if mid.2.falsified.isSome then _ else _) = _; rw [keep]; rfl
      rw [next] at accept ⊢
      obtain ⟨s,step,rs⟩ :=
        one a (by simp) idx m r related ((walkMachine_prefix env _ mid xs).accepts accept)
      obtain ⟨done,result,tail,endR⟩ :=
        ih _ mid s rs (fun x mem => one x (by simp [mem])) accept
      exact ⟨done,result,.cons step tail,endR⟩

private theorem walkMachine_backward (env : Env)
    (R : Machine → Replay.ReplayState → InputWorld → Prop) (idx : Nat) (m : Machine)
    (r s : Replay.ReplayState) (xs : List Located) (w : InputWorld) (related : R m r w)
    (replay : Walk (fun r a s => Replay.runInstruction env.header r a.2 = .ok s) r xs s)
    (old : Accepts m.2 w.σ)
    (one
      : ∀ a ∈ xs,∀ n m r s w,
                  R m r w
                  → Accepts m.2 w.σ
                  → Replay.runInstruction env.header r a.2 = .ok s
                  → ∃ v,
                      ExtendsWorld w v
                      ∧ R (advance env n a m) s v
                      ∧ Accepts (advance env n a m).2 v.σ)
    : let fin := walkMachine env idx m xs
      fin.1.1 = none ∧ ∃ v,ExtendsWorld w v ∧ R fin.2 s v ∧ Accepts fin.2.2 v.σ := by
  induction replay generalizing idx m w with
  | nil =>
      exact ⟨rfl,w,fun _ _ h => ⟨h,rfl⟩,related,old⟩
  | @cons r u s a xs step tail ih =>
      let next := advance env idx a m
      obtain ⟨v,larger,nextR,yes⟩ := one a (by simp) idx m r u w related old step
      have cont : walkMachine env idx m (a::xs) = walkMachine env (idx+1) next xs := by
        change (if next.2.falsified.isSome then _ else _) = _; rw [show next.2.falsified = none from yes.1]; rfl
      rw [cont]
      obtain ⟨no,res,ext,final,ok⟩ :=
        ih (idx + 1) next v nextR yes (fun i hi => one i (by simp [hi]))
      refine ⟨no,res,?_,final,ok⟩
      intro i s h; have middle := larger i s h; have last := ext i s middle.1
      exact ⟨last.1,last.2.trans middle.2⟩

private theorem count_keys (xs : List Channel) (c : Counts) (ch : Channel)
    : ch ∈ xs.foldl bump c ↔ ch ∈ c ∨ ch ∈ xs := by
  induction xs generalizing c with
  | nil => simp
  | cons a xs ih =>
      simp only [List.foldl_cons,ih,bump,Std.HashMap.mem_insert,beq_iff_eq,List.mem_cons]; grind

private theorem receive_endpoints {h : Replay.Header} {i : Replay.Instruction}
    {ch : Channel} (eq : receiveChannel h i = some ch)
    : ch.1 < h.declared.length ∧ ch.2 < h.declared.length := by
  cases i with
  | observeNodeState | observeSends => contradiction
  | action st o =>
      cases st with
      | «local» | initAsBackup => contradiction
      | receive src dst p =>
          unfold receiveChannel at eq
          cases a : h.nodeId src <;> cases b : h.nodeId dst <;> simp only [a,b] at eq
          all_goals first | contradiction | cases eq; exact ⟨declared_index a,declared_index b⟩

private theorem slot_in_block {env ch msgs count init pool w}
    (b : ChannelBlock env ch msgs count init pool w) {z : InitialSlot} (m : z ∈ init)
    : z.channel = ch ∧ MsgEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L z.msg := by
  obtain ⟨j,hj,rfl⟩ := Array.getElem_of_mem m
  have f := b.slot j (b.initialSize ▸ hj)
  exact ⟨f.1,f.2.2.2.1⟩

private theorem bound_flat_blocks {bs : List BlockResult} {w env}
    {msgs : Channel → List Model.Node.Message} (bounds : ∀ b ∈ bs, b.2.1 ≤ env.cfg.Q)
    (distinct : (bs.map (·.1)).Nodup)
    (valid : ∀ b ∈ bs, ChannelBlock env b.1 (msgs b.1) b.2.1 b.2.2.1 b.2.2.2 w)
    (ch : Channel)
    : (((joinedInitial #[] bs).toList).filter (fun s => s.channel == ch)).length
      ≤ env.cfg.Q := by
  have absent (xs : List BlockResult) (all : ∀ b ∈ xs, ChannelBlock env b.1 (msgs b.1) b.2.1 b.2.2.1 b.2.2.2 w)
      (c) (none : c ∉ xs.map (·.1)) :
      ((xs.flatMap (fun b => b.2.2.1.toList)).filter (fun s => s.channel == c)) = [] := by
    rw [List.filter_eq_nil_iff]; intro x mx
    obtain ⟨b,mb,member⟩ := List.mem_flatMap.mp mx
    have eq := (slot_in_block (all b mb) (Array.mem_toList_iff.mp member)).1
    simp only [eq,beq_iff_eq]; exact fun hc => none (List.mem_map.mpr ⟨b,mb,hc⟩)
  simp only [joinedInitial,Array.empty_append,List.toList_toArray]
  induction bs with
  | nil => simp
  | cons b bs ih =>
      have head := valid b (by simp)
      have rest := fun a ma => valid a (List.mem_cons_of_mem _ ma)
      have nd := List.nodup_cons.mp distinct
      rw [List.flatMap_cons,List.filter_append,List.length_append]
      by_cases same : b.1 = ch
      · have zero := absent bs rest ch (same ▸ nd.1)
        rw [zero,List.length_nil,Nat.add_zero]
        exact Nat.le_trans (List.length_filter_le ..)
          (by simpa only [Array.length_toList,head.initialSize] using bounds b (by simp))
      · have none : (b.2.2.1.toList.filter (fun s => s.channel == ch)) = [] := by
          rw [List.filter_eq_nil_iff]; intro a ma
          simp only [(slot_in_block head (Array.mem_toList_iff.mp ma)).1,beq_iff_eq]; exact same
        rw [none,List.length_nil,Nat.zero_add]
        exact ih (fun a ma => bounds a (by simp [ma])) nd.2 rest

private theorem decoded_initial_bounded {env gs s msgs sys w}
    (order : env.header.declared.length = env.c.n)
    (cut : AtCut env s msgs (sortedChannels (receiveTable env gs)).toList sys w)
    : StateWithin env.c.n env.cfg.Q env.L (decodeCut w.σ closedEnv env.c.n sys) := by
  obtain ⟨canon,bs,nodes,_,_,_,blocks,initial,_⟩ := cut
  have keys := countedKeys blocks
  have valid (b : BlockResult) (hb : b ∈ bs) : b.1.1 < env.c.n ∧ b.1.2 < env.c.n ∧ b.2.1 ≤ env.cfg.Q := by
    have key := keys.mem_iff.mp (List.mem_map.mpr ⟨b,hb,rfl⟩)
    have inMap : b.1 ∈ receiveTable env gs := by simpa using key
    have mem : b.1 ∈ (Instructions gs).filterMap (receiveChannel env.header) := by
      simpa only [receiveTable,channelCounts,count_keys,Std.HashMap.not_mem_empty,
        false_or]
        using inMap
    obtain ⟨i,_,recv⟩ := List.mem_filterMap.mp mem
    have ends := receive_endpoints recv
    have declared : (b.1,b.2.1) ∈ bs.map (fun x => (x.1,x.2.1)) := List.mem_map.mpr ⟨b,hb,rfl⟩
    rw [blocks.1] at declared
    obtain ⟨⟨ch,num⟩,_,eq⟩ := List.mem_map.mp declared
    exact ⟨
      order ▸ ends.1,
      order ▸ ends.2,(Prod.mk.inj eq).2 ▸ Nat.min_le_right num env.cfg.Q
    ⟩
  apply decodeCut_within (fun i hi => (nodes.2.1 i hi).1)
  · intro z hz
    rw [initial] at hz
    have mem : z ∈ bs.flatMap (fun b => b.2.2.1.toList) := by simpa [joinedInitial] using hz
    obtain ⟨b,hb,hz⟩ := List.mem_flatMap.mp mem
    have ⟨ch,msg⟩ := slot_in_block (blocks.2 b hb) (Array.mem_toList_iff.mp hz)
    rw [ch]; exact ⟨(valid b hb).1,(valid b hb).2.1,msg⟩
  · intro a b; rw [initial]
    exact bound_flat_blocks (fun x mem => (valid x mem).2.2) (keys.nodup_iff.mpr Std.HashMap.nodup_keys) blocks.2 (a,b)

/-- Every model of the generated program has a bounded decoded cut; the
receive-count pass does not manufacture messages outside the declared universe. -/
theorem build_cut_bounded_of_resolved (env : Env) (gs : Array Replay.Group)
    (pos : 0 < env.c.n) (n : env.header.declared.length = env.c.n)
    (resolves
      : ∀ i ∈ Instructions gs,
          match i with
          | .action (.receive a b _) _ =>
              ∃ x y,env.header.nodeId a = .ok x ∧ env.header.nodeId b = .ok y
          | _ => True)
    (σ : Assignment) (model : Accepts (build env gs).1 σ)
    : StateWithin env.c.n env.cfg.Q env.L
        (decodeCut σ closedEnv env.c.n (preparedMachine env gs).1) := by
  let items := (sortedChannels (receiveTable env gs)).toList
  have eq := preparedMachine_eq env gs resolves
  let s := idleCut env.c.n
  have frame := initMachine_spec env items s (fun _ => []) pos (idle_within ..) (fun _ => idle_check ..) (by simp)
  let w := actualWorld (build_inputsOK env gs) model.2 false
  have covers : w.Covers (preparedMachine env gs).2 := (prepared_prefix env gs pos).covers (same_initialWorld (build_inputsOK env gs) model.2)
  rw [eq] at covers ⊢
  have init := typed_alloc (w := w) frame rfl {}
  have cut := (init.2 (covers_checked covers) trivial (by simp [CommandsWF])).2
  exact decoded_initial_bounded n cut

private theorem countInst_prefix (env : Env) (m : Machine) (c : Counts)
    (i : Replay.Instruction)
    : ∃ c' m',
        runState env m (countInst i c) = (.yield c',m')
        ∧ ProgramPrefix m.2 m'.2
        ∧ (m'.2.falsified = none → resolvedAt env.header i) := by
  have node (name : String) (m : Machine) :
      let out := runState env m (Gen.nodeId name)
      ProgramPrefix m.2 out.2.2 ∧ (out.2.2.falsified = none → env.header.nodeId name = .ok out.1) := by
    refine ⟨Forward.name name env m.1 m.2 0,?_⟩
    cases eq : env.header.nodeId name with
    | ok k => rw [nodeId_resolves env _ _ eq]; exact fun _ => rfl
    | error err =>
        have fail : runState env m (Gen.nodeId name) = (0,m.1,(falsify err m.2 0).2) := by
          unfold runState Gen.nodeId; simp only [run_read,eq]; rfl
        rw [fail]; intro h; exact ((falsify_program m.2 err).2 h).elim
  cases i with
  | action st o =>
      cases st with
      | «local» | initAsBackup => exact ⟨_,m,rfl,.refl _,fun _ => trivial⟩
      | receive src dst p =>
          let x := runState env m (Gen.nodeId src)
          let y := runState env x.2 (Gen.nodeId dst)
          have h := node src m; have k := node dst x.2
          refine ⟨bump c (x.1,y.1),y.2,?_,h.1.trans k.1,fun ok => ⟨_,_,h.2 (k.1.live ok),k.2 ok⟩⟩
          simp only [countInst,runState_bind]; rfl
  | observeNodeState | observeSends => exact ⟨_,m,rfl,.refl _,fun _ => trivial⟩

private theorem countProgram_prefix (env : Env) (gs : Array Replay.Group) (m : Machine)
    : let out := (runState env m (countReceives gs)).2.2
      ProgramPrefix m.2 out
      ∧ (out.falsified = none → ∀ i ∈ Instructions gs, resolvedAt env.header i) := by
  have rows (env : Env) (xs : List Replay.Instruction) (m : Machine) (c : Counts) :
      let out := (runState env m (forIn xs c countInst)).2.2
      ProgramPrefix m.2 out ∧ (out.falsified = none → ∀ i ∈ xs, resolvedAt env.header i) := by
    induction xs generalizing c m with
    | nil => exact ⟨.refl _,by simp⟩
    | cons i xs ih =>
        obtain ⟨c',m',atI,frame,valid⟩ := countInst_prefix env m c i
        have ⟨tail,rest⟩ := ih m' c'
        simp only [List.forIn_cons,runState_bind,atI]
        exact ⟨frame.trans tail,fun nf => List.forall_mem_cons.mpr ⟨valid (tail.live nf),rest nf⟩⟩
  have groups (ls : List Replay.Group) (m : Machine) (c : Counts) :
      let out := (runState env m (forIn ls c countGroup)).2.2
      ProgramPrefix m.2 out ∧ (out.falsified = none → ∀ i ∈ ls.flatMap (fun g => g.instructions.toList), resolvedAt env.header i) := by
    induction ls generalizing c m with
    | nil => exact ⟨.refl _,by simp⟩
    | cons g ls ih =>
        let step := runState env m (forIn g.instructions.toList c countInst)
        have head := rows env g.instructions.toList m c
        have eq : runState env m (countGroup g c) = (.yield step.1,step.2) := by
          unfold countGroup; rw [runState_bind,← Array.forIn_toList]; rfl
        have ⟨tail,rest⟩ := ih step.2 step.1
        simp only [List.forIn_cons,runState_bind,eq]
        exact ⟨
          head.1.trans tail,
          fun nf => List.forall_mem_append.mpr ⟨head.2 (tail.live nf),rest nf⟩
        ⟩
  rw [countReceives_eq,← Array.forIn_toList]; exact groups gs.toList m ∅

private theorem prepared_raw (env : Env) (gs : Array Replay.Group)
    : let (h,p) := allocateHead env {} 0
      let (table,m) := runState env ({},p) (countReceives gs)
      let ((initial,s),out) := freshChannels env table env m.1 m.2 0
      preparedMachine env gs
      = (
        {
          s with
            initial := h.2.2,
            nodes := h.2.2.map Prod.fst,
            canonBases := h.1,
            initialSlots := initial
        },
        out
      ) := by
  have table (canon : Option SList) : ((Array.range env.c.n).mapM (fun _ => liftM (Gen.freshNode env canon)) : Gen.DM NodeTable) =
      liftM ((Array.range env.c.n).mapM (fun _ => Gen.freshNode env canon)) := by
    have list {α β} (ls : List α) (f : α → BuildM β)
        : (ls.mapM (fun x => liftM (f x)) : Gen.DM _) = liftM (ls.mapM f) := by
      induction ls with
      | nil => rfl
      | cons a ls ih => rw [List.mapM_cons,List.mapM_cons,ih];rfl
    generalize Array.range env.c.n = xs; cases xs; rw [List.mapM_toArray,List.mapM_toArray,list]; rfl
  have bindDM {α β} (a : Gen.DM α) (f : α → Gen.DM β) (s : Sys) (p : Program) :
      (a >>= f) env s p 0 = f (a env s p 0).1.1 env (a env s p 0).1.2 (a env s p 0).2 0 := rfl
  have liftDM {α} (m : BuildM α) (s : Sys) (p : Program) : (liftM m : Gen.DM α) env s p 0 = (((m p 0).1,s),(m p 0).2) := rfl
  have pureDM {α} (x : α) (s : Sys) (p : Program) : (pure x : Gen.DM α) env s p 0 = ((x,s),p) := rfl
  have runMod (f : Sys → Sys) (s : Sys) (p : Program) : (modifyThe Sys f : Gen.DM Unit) env s p 0 = (((),f s),p) := rfl
  unfold preparedMachine runState allocateCut withCut allocateHead
  by_cases on : (env.cfg.invariant && decide (1 < env.c.n)) = true
  all_goals simp only [on,Bool.false_eq_true,ite_true,ite_false,table,bindDM,liftDM,pureDM,runMod,pure_bind]; rfl

private theorem blocks_prefix (env : Env) (items : List (Channel × Nat)) (p : Program)
    : ProgramPrefix p (blocksFor env items p 0).2 := by
  have each (ch : Channel) (k : Nat) (p : Program) : ProgramPrefix p (allocChannel env ch k p 0).2 := by
    rw [allocChannel,channelMsgs_eq]
    induction k with
    | zero => exact .refl _
    | succ k ih =>
        apply ih.trans
        let prev := slotLoop env ch k p 0
        change ProgramPrefix prev.2 (slotAppend env ch prev.1 prev.2 0).2
        unfold slotAppend
        let d := declareBool prev.2 0
        have hd : ProgramPrefix prev.2 d.2 := Forward.bool prev.2 0
        cases old : prev.1.2.back? with
        | none => exact hd.trans (Forward.msg env d.2 0)
        | some x =>
            have require :=
              Forward.assertion (impliesT d.1 x.alive 0) "initial slot order" d.2 0
            exact hd.trans (require.trans (Forward.msg env _ 0))
  induction items generalizing p with
  | nil => exact .refl _
  | cons a xs ih =>
      rcases a with ⟨ch,k⟩; unfold blocksFor; rw [List.mapM_cons]
      exact (each ch (min k env.cfg.Q) p).trans (ih _)

theorem build_resolves_receives (env : Env) (gs : Array Replay.Group) (pos : 0 < env.c.n)
    (σ : Assignment) (model : Accepts (build env gs).1 σ)
    : ∀ i ∈ Instructions gs,
        match i with
        | .action (.receive a b _) _ =>
            ∃ x y,env.header.nodeId a = .ok x ∧ env.header.nodeId b = .ok y
        | _ => True := by
  let head := allocateHead env {} 0
  let c := runState env ({},head.2) (countReceives gs)
  have counted := countProgram_prefix env gs ({},head.2)
  apply counted.2
  have accepted := prepared_accepts_of_build pos model
  have eq : (preparedMachine env gs).2 = (freshChannels env c.1 env c.2.1 c.2.2 0).2 := congrArg Prod.snd (prepared_raw env gs)
  have block : (freshChannels env c.1 env c.2.1 c.2.2 0).2 = (blocksFor env (sortedChannels c.1).toList c.2.2 0).2 :=
    congrArg Prod.snd (run_freshChannels ..)
  rw [eq,block] at accepted
  exact (blocks_prefix env _ c.2.2).live accepted.1

theorem build_cut_bounded (env : Env) (gs : Array Replay.Group) (pos : 0 < env.c.n)
    (order : env.header.declared.length = env.c.n) (σ : Assignment)
    (model : Accepts (build env gs).1 σ)
    : StateWithin env.c.n env.cfg.Q env.L
        (decodeCut σ closedEnv env.c.n (preparedMachine env gs).1) :=
  build_cut_bounded_of_resolved env gs pos order
    (build_resolves_receives env gs pos σ model) σ model

/-! ## Exactly one occurrence is consumed by a delivery -/

private theorem candidate_indices {slots : Array Slot} {p : Replay.Packet}
    : ((channelCandidates slots p).toList.map Prod.snd).Nodup := by
  have original : (slots.zipIdx.toList.map Prod.snd).Nodup := by
    rw [← Array.toList_map,Array.zipIdx_map_snd,Array.toList_range']; exact List.nodup_range' _
  apply List.Nodup.sublist _ original
  simp only [channelCandidates,Array.toList_filter]; exact List.filter_sublist.map _

def SlotChange (w : InputWorld) (source target : Array Slot) (hit : Nat) (seen : Bool) :=
  target.size = source.size
  ∧ ∀ i (hi : i < source.size),
      target[i]!.msg = source[i].msg
      ∧ target[i]!.packet = source[i].packet
      ∧ TmWF w.I emptySlots 0 target[i]!.alive .bool
      ∧ (target[i]!.alive.eval w.σ closedEnv).b
        = ((source[i].alive.eval w.σ closedEnv).b && !(seen && decide (hit = i)))

private theorem slotScan_changes (w : InputWorld) (slots : Array Slot) (p : Replay.Packet)
    (m : SMsg) {sel : Tm} {j : Nat} (idx : j < (channelCandidates slots p).size)
    (ws : TmWF w.I emptySlots 0 sel .int) (ev : sel.eval w.σ closedEnv = .int j)
    (wt : ∀ s ∈ slots,TmWF w.I emptySlots 0 s.alive .bool) (ir : Program)
    : let cs := channelCandidates slots p
      SlotChange w slots (slotScan cs sel p m slots ir 0).1.1 cs[j].2 true := by
  let cs := channelCandidates slots p
  let hit := cs[j].2
  have injective (k : Nat) (hk : k < cs.size) : cs[k].2 = hit ↔ k = j := by
    have nd : (cs.toList.map Prod.snd).Nodup := candidate_indices
    have ix : k < (cs.toList.map Prod.snd).length := by simpa using hk
    have jx : j < (cs.toList.map Prod.snd).length := by change j < (cs.toList.map Prod.snd).length; simpa [cs] using idx
    exact (by simpa only [List.getElem_map,Array.getElem_toList] using nd.getElem_inj (hi := ix) (hj := jx))
  have step (k : Nat) (hk : k < cs.size) (seen : Bool) (acc : Picks) (old : SlotChange w slots acc.1 hit seen) :
      SlotChange w slots (afterTrial cs sel k acc).1 hit (seen || decide (k = j)) := by
    let a := cs[k]
    have src := Array.mem_zipIdx' (Array.mem_filter.mp (Array.getElem_mem (xs := cs) hk)).1
    have ai : a.2 < slots.size := src.1
    have atS : a.1 = slots[a.2] := src.2
    let g : Tm := eqK sel k 0
    let alive : Tm := andL [a.1.alive,notT g 0] 0
    have put : (afterTrial cs sel k acc).1 = acc.1.set! a.2 {a.1 with alive} := by simp [afterTrial,getElem!_pos,hk,a,alive,g]
    have same := old.1
    refine ⟨by rw [put]; simp [Array.set!_eq_setIfInBounds,same],?_⟩
    intro i hi
    rw [put,Array.set!_eq_setIfInBounds,getElem!_pos _ i (by simp [same,hi]),Array.getElem_setIfInBounds (same ▸ hi)]
    split
    · rename_i eq; subst i
      have prev := wt a.1 (atS ▸ Array.getElem_mem ..)
      have wf : TmWF w.I emptySlots 0 alive .bool := wf_andL (by simpa using And.intro prev (wf_not (wf_eqK ws k)))
      have gate : g.eval w.σ closedEnv = .bool (decide (k = j)) :=
        (actual_bool ((wf_eqK ws k).eval_hasSort _ _ w.typed (by intro i _ z; omega))).trans (congrArg Value.bool (selected_index ev k))
      have sameMsg := congrArg Slot.msg atS
      have samePacket := congrArg Slot.packet atS
      refine ⟨sameMsg,samePacket,wf,?_⟩
      change ((andL [a.1.alive,notT g 0] 0).eval w.σ closedEnv).b = _
      rw [eval_and,atS]; simp only [List.all_cons,List.all_nil,Bool.and_true,eval_not,gate,Value.neg,Value.b]
      by_cases equals : k = j
      · have key : a.2 = hit := (injective _ hk).2 equals; simp [equals,key]
      · have diff : hit ≠ a.2 := Ne.symm (fun equal => equals ((injective _ hk).1 equal)); simp [equals,diff]
    · rename_i notTarget
      have orig := old.2 i hi
      rw [getElem!_pos acc.1 i (same ▸ hi)] at orig
      refine ⟨orig.1,orig.2.1,orig.2.2.1,orig.2.2.2.trans ?_⟩
      by_cases v : k = j
      · have ne : hit ≠ i := (injective _ hk).2 v ▸ notTarget
        simp [ne]
      · simp [v]
  have fold (is : List Nat) (acc : Picks) (seen : Bool) (valid : ∀ i ∈ is,i < cs.size) (old : SlotChange w slots acc.1 hit seen) :
      SlotChange w slots (scanAlong cs sel p m acc is).1.1 hit (seen || is.contains j) := by
    induction is generalizing acc seen with
    | nil => simpa [scanAlong] using old
    | cons k ks ih =>
        have next :=
          ih _ _ (fun i mi => valid i (by simp [mi]))
            (step k (valid _ (by simp)) seen acc old)
        have eq : decide (k = j) = (j == k) :=
          Bool.eq_iff_iff.mpr (by rw [decide_eq_true_eq,beq_iff_eq]; exact eq_comm)
        simpa only [scanAlong,List.contains_cons,Bool.or_assoc,eq] using next
  have start : SlotChange w slots slots hit false := ⟨rfl,fun i hi => by
    rw [getElem!_pos slots i hi]; exact ⟨rfl,rfl,wt _ (Array.getElem_mem ..),by simp⟩⟩
  have state := fold (List.range cs.size) (slots,#[]) false (fun _ mi => List.mem_range.mp mi) start
  have atJ : (List.range cs.size).contains j := List.contains_iff_mem.mpr (List.mem_range.mpr idx)
  have expr := congrArg (fun z : Picks × Program => z.1.1) (run_slotScan cs sel p m slots ir)
  change SlotChange w slots (slotScan cs sel p m slots ir 0).1.1 hit true
  rw [expr]; simpa only [atJ,Bool.false_or] using state

theorem deliver_pool_change (env : Env) (sys : Sys) (src dst : Nat) (p : Replay.Packet)
    (ir : Program) (w : InputWorld)
    : let input := sys.pool.getD (src,dst) #[]
      let cs := channelCandidates input p
      let sel := (choice cs.size ir 0).1
      let result := (executeDelivery env sys src dst p ir 0).1
      ∀ j (hj : j < cs.size),
        TmWF w.I emptySlots 0 sel .int
        → sel.eval w.σ closedEnv = .int j
        → (∀ s ∈ input, TmWF w.I emptySlots 0 s.alive .bool)
        → ∃ slots,
            result.pool = sys.pool.insert (src,dst) slots
            ∧ SlotChange w input slots cs[j].2 true := by
  let input := sys.pool.getD (src,dst) #[]
  let cs := channelCandidates input p
  let sel := (choice cs.size ir 0).1
  let msg := rebuildMessage env.c cs sel p 0
  let q := (choice cs.size ir 0).2
  let after := slotScan cs sel p msg input q 0
  dsimp only; intro j hj ws ev good
  have valid : cs.isEmpty = false := Bool.eq_false_iff.mpr (fun bad => by
    have v := congrArg Array.size (Array.isEmpty_iff.mp bad); change cs.size = 0 at v
    exact Nat.not_lt_zero _ (v ▸ (show j < cs.size from hj)))
  rw [run_delivery_stages env sys src dst p ir valid,runStep_eq]
  exact ⟨after.1.1,rfl,slotScan_changes w input p msg hj ws ev good q⟩

private theorem queuePayloads (w : InputWorld) (n dst : Nat) (qs : Queue)
    : let rows := targetQueue dst qs
      atTarget dst (decodeSends w.σ closedEnv n qs)
      = (((List.range rows.size).filter (fun i => (rows[i]!.1.eval w.σ closedEnv).b)).map
          (fun i => decodeMessage w.σ closedEnv n rows[i]!.2.2)) := by
  let live (x : Tm × Nat × SMsg) := (x.1.eval w.σ closedEnv).b
  let image (x : Tm × Nat × SMsg) := decodeMessage w.σ closedEnv n x.2.2
  let rows := targetQueue dst qs
  have lhs (zs : List (Tm × Nat × SMsg)) :
      atTarget dst (decodeSends w.σ closedEnv n zs.toArray) = ((zs.filter fun x => x.2.1 == dst).filter live).map image := by
    induction zs with
    | nil => rfl
    | cons a zs ih =>
        rcases a with ⟨t,d,m⟩
        cases v : (t.eval w.σ closedEnv).b <;> by_cases deq : d = dst <;> simp_all [atTarget,decodeSends,live,image]
  have ord : rows.toList = (List.range rows.size).map (fun i => rows[i]!) := by
    apply List.ext_getElem (by simp); intro i hi _; simp [getElem!_pos,show i < rows.size by simpa using hi]
  have result : atTarget dst (decodeSends w.σ closedEnv n qs) = (rows.toList.filter live).map image := by
    simpa [rows,targetQueue] using lhs qs.toList
  rw [result,ord,List.filter_map,List.map_map]; rfl

def AppendedSends (w : InputWorld) (n dst : Nat) (queue : Array (Tm × Nat × SMsg))
    (before after : Array Slot) :=
  ∃ added : List Slot,
    after = before ++ added.toArray
    ∧ (∀ s ∈ added, s.alive = .bool true ∧ s.packet.isSome ∧ SlotRep w n s)
    ∧ (added.map (fun s => decodeMessage w.σ closedEnv n s.msg)).Perm
        ((decodeSends w.σ closedEnv n queue).filterMap
          (fun (d,m) => if d == dst then some m else none))

private theorem channel_appended (env : Env) (sys : Sys) (actor dst : Nat)
    (ps : List (Nat × Replay.Packet)) (p : Program) (w : InputWorld)
    (covers : w.Covers (checkSendChannel env sys actor dst ps p).2)
    (good : QueueGood w env.c.n sys.queued)
    (fits : (atTarget dst ps).length ≤ (targetQueue dst sys.queued).size)
    (accept : Accepts (checkSendChannel env sys actor dst ps p).2 w.σ)
    : let next := (checkSendChannel env sys actor dst ps p).1
      ∃ ss,
        next = {sys with pool := sys.pool.insert (actor,dst) ss}
        ∧ AppendedSends w env.c.n dst sys.queued (sys.pool.getD (actor,dst) #[]) ss := by
  let rows := targetQueue dst sys.queued
  by_cases pos : 0 < rows.size
  · obtain ⟨_,is,added,_,bounds,run,deq,reps,tags,law⟩ := sendChannel_spec w env sys actor dst ps p pos fits good covers
    refine ⟨_,run,added,rfl,fun s hs => ⟨(tags s hs).1,(tags s hs).2,reps accept s hs⟩,?_⟩
    obtain ⟨_,nd,cov,_⟩ := law.1 accept
    change (added.map _).Perm (atTarget dst (decodeSends w.σ closedEnv env.c.n sys.queued))
    rw [queuePayloads,matchPicks_iff]; exact ⟨is,nd,bounds,cov,deq.symm⟩
  · have empty : rows = #[] := Array.size_eq_zero_iff.mp (by omega)
    have none : atTarget dst ps = [] := List.length_eq_zero_iff.mp (by change _ ≤ rows.size at fits; omega)
    have shape := runChannel_eq env sys actor dst ps sys.queued p fits
    change targetQueue dst sys.queued = #[] at empty
    simp only [none,empty,pickBatch,List.foldlM_nil] at shape
    refine ⟨_,congrArg (fun z : (ForInStep ChanAcc × Sys) × Program => z.1.2) shape,[],by simp,by simp,?_⟩
    change ([] : List Model.Node.Message).Perm (atTarget dst (decodeSends w.σ closedEnv env.c.n sys.queued))
    rw [queuePayloads,empty]; exact .nil

private def FixedSys (a b : Sys) :=
  b.nodes = a.nodes
  ∧ b.initial = a.initial
  ∧ b.initialSlots = a.initialSlots
  ∧ b.canonBases = a.canonBases

private theorem channel_state (env : Env) (actor : Nat)
    (expected : List (Nat × Replay.Packet)) (qs : Queue) (idx : List Nat) (nd : idx.Nodup)
    (sys : Sys) (p : Program) (w : InputWorld) (same : sys.queued = qs)
    (good : QueueGood w env.c.n qs)
    (cov : w.Covers (channelRun env sys actor expected qs idx p).2)
    (acc : Accepts (channelRun env sys actor expected qs idx p).2 w.σ)
    : let ((cursor,last),_) := channelRun env sys actor expected qs idx p
      cursor.1 = none
      ∧ last.queued = qs
      ∧ FixedSys sys last
      ∧ ∀ ch,
          if ch.1 = actor ∧ ch.2 ∈ idx then
            AppendedSends w env.c.n ch.2 qs (sys.pool.getD ch #[]) (last.pool.getD ch #[])
          else
            last.pool.getD ch #[] = sys.pool.getD ch #[] := by
  induction idx generalizing sys p with
  | nil => exact ⟨rfl,same,⟨rfl,rfl,rfl,rfl⟩,fun _ => by simp⟩
  | cons dst ds ih =>
      rw [channelRun_cons] at acc cov ⊢
      by_cases small : (targetQueue dst qs).size < (atTarget dst expected).length
      · rw [runChannel_bad env sys actor dst expected qs p small] at acc
        exact ((falsify_program p _).2 acc.1).elim
      · have fits := Nat.le_of_not_gt small
        let next := checkSendChannel env sys actor dst expected p
        have ⟨step,nextQ⟩ := runChannel_good env sys actor dst expected qs p same fits
        rw [step] at acc cov ⊢
        have extending := channelRun_extends env next.1 actor expected qs ds next.2
        have c := (covers_checked cov).prefix extending
        have prior :=
          (channelRun_sound w env actor expected qs ds next.1 next.2 good nextQ cov).2 acc
        obtain ⟨ss,shape,cur⟩ :=
          channel_appended env sys actor dst expected p w
            (fun i hi => ⟨c.sort i hi,c.fits i hi⟩) (same ▸ good)
            (by simpa only [same] using fits) prior.1
        change next.1 = _ at shape
        obtain ⟨flag,qEq,fixed,channels⟩ :=
          ih (List.nodup_cons.mp nd).2 next.1 next.2 nextQ cov acc
        let last := (channelRun env next.1 actor expected qs ds next.2).1.2
        have freeze : FixedSys sys next.1 := by rw [shape]; exact ⟨rfl,rfl,rfl,rfl⟩
        have pool : next.1.pool = sys.pool.insert (actor,dst) ss :=
          congrArg Sys.pool shape
        refine ⟨flag,qEq,?_,?_⟩
        · exact ⟨fixed.1.trans freeze.1,fixed.2.1.trans freeze.2.1,fixed.2.2.1.trans freeze.2.2.1,fixed.2.2.2.trans freeze.2.2.2⟩
        · rintro ⟨a,b⟩; specialize channels (a,b)
          by_cases act : a = actor
          · subst a
            by_cases eq : b = dst
            · subst b
              have notLater := (List.nodup_cons.mp nd).1
              simp only [notLater,and_false,ite_false] at channels
              simp only [List.mem_cons_self,true_and,ite_true]; rw [channels,pool,Std.HashMap.getD_insert_self]
              exact same ▸ cur
            · have diff : ¬ (actor,dst) = (actor,b) := by simpa using Ne.symm eq
              change (if actor = actor ∧ b ∈ dst :: ds then AppendedSends w env.c.n b qs (sys.pool.getD (actor,b) #[]) (last.pool.getD (actor,b) #[]) else _)
              change (if actor = actor ∧ b ∈ ds then AppendedSends w env.c.n b qs (next.1.pool.getD (actor,b) #[]) (last.pool.getD (actor,b) #[]) else _) at channels
              simpa only [List.mem_cons,eq,false_or,true_and,pool,Std.HashMap.getD_insert,beq_iff_eq,diff,ite_false] using channels
          · have diff : ¬ (actor,dst) = (a,b) := by
              intro pair; exact act (congrArg Prod.fst pair).symm
            simp only [act,false_and,ite_false] at channels ⊢
            exact channels.trans (by rw [pool,Std.HashMap.getD_insert]; simp [diff])

theorem observeSends_state (env : Env) (sys : Sys) (actor : Nat)
    (ss : List Replay.NativeSend) (ir : Program) (expected : List (Nat × Replay.Packet))
    (resolve : nativeImages env.header ss = some expected) (w : InputWorld)
    (good
      : ∀ a ∈ sys.queued,
          TmWF w.I emptySlots 0 a.1 .bool
          ∧ (∃ L, MsgEnc w.I emptySlots 0 w.σ closedEnv env.c.n L a.2.2)
          ∧ WireOrigin w a.2.2)
    (cov : w.Covers (executeSends env sys actor ss ir 0).2)
    (acc : Accepts (executeSends env sys actor ss ir 0).2 w.σ)
    : let next := (executeSends env sys actor ss ir 0).1
      next.queued = #[]
      ∧ next.nodes = sys.nodes
      ∧ next.initial = sys.initial
      ∧ next.initialSlots = sys.initialSlots
      ∧ next.canonBases = sys.canonBases
      ∧ ∀ (ch : Channel),
          if ch.1 = actor ∧ ch.2 < env.c.n then
            AppendedSends w env.c.n ch.2 sys.queued (sys.pool.getD ch #[])
              (next.pool.getD ch #[])
          else
            next.pool.getD ch #[] = sys.pool.getD ch #[] := by
  have eq := sends_channel_program env sys actor ss expected resolve ir
  rw [eq] at cov acc
  let run := channelRun env sys actor expected sys.queued env.c.nodes ir
  have ⟨flag,_,fixed,channels⟩ := channel_state env actor expected sys.queued env.c.nodes List.nodup_range sys ir w rfl good cov acc
  have resolver := resolveTargets env.header ss expected resolve env rfl sys ir
  have bindDM {α β} (m : Gen.DM α) (f : α → Gen.DM β) (s : Sys) (p : Program) :
      (m >>= f) env s p 0 = f (m env s p 0).1.1 env (m env s p 0).1.2 (m env s p 0).2 0 := rfl
  have shape : (executeSends env sys actor ss ir 0).1 = {run.1.2 with queued := #[]} := by
    change (Gen.observeSends actor ss env sys ir 0).1.2 = _
    rw [sendStage_eq]; simp only [sendStage,bindDM,resolver]
    change ((match run.1.1.1 with | some r => pure r | none => modifyThe Sys (fun s => {s with queued := #[]}) : Gen.DM Unit) env run.1.2 run.2 0).1.2 = _
    rw [show run.1.1.1 = none from flag]; rfl
  dsimp only; rw [shape]
  refine ⟨rfl,fixed.1,fixed.2.1,fixed.2.2.1,fixed.2.2.2,?_⟩
  intro ch; have v := channels ch
  change (if ch.1 = actor ∧ ch.2 ∈ env.c.nodes then AppendedSends w env.c.n ch.2 sys.queued (sys.pool.getD ch #[]) (run.1.2.pool.getD ch #[]) else run.1.2.pool.getD ch #[] = sys.pool.getD ch #[]) at v
  simpa only [Ctx.nodes,List.mem_range] using v

private theorem actual_cut (env : Env) (gs : Array Replay.Group) (pos : 0 < env.c.n)
    (σ : Assignment) (model : Accepts (build env gs).1 σ)
    : let w := actualWorld (build_inputsOK env gs) model.2 false
      AtCut env (idleCut env.c.n) (fun _ => [])
        (sortedChannels (receiveTable env gs)).toList (preparedMachine env gs).1 w := by
  let items := (sortedChannels (receiveTable env gs)).toList
  have eq := preparedMachine_eq env gs (build_resolves_receives env gs pos σ model)
  let s := idleCut env.c.n
  have frame := initMachine_spec env items s (fun _ => []) pos (idle_within ..) (fun _ => idle_check ..) (by simp)
  let w := actualWorld (build_inputsOK env gs) model.2 false
  have covers : w.Covers (preparedMachine env gs).2 := (prepared_prefix env gs pos).covers (same_initialWorld (build_inputsOK env gs) model.2)
  rw [eq] at covers ⊢
  exact ((typed_alloc (w := w) frame rfl {}).2 (covers_checked covers) trivial
          (by simp [CommandsWF])).2

private theorem build_completed (env : Env) (gs : Array Replay.Group) (pos : 0 < env.c.n)
    (σ : Assignment) (model : Accepts (build env gs).1 σ)
    : let initial := preparedMachine env gs
      let final := walkMachine env 0 initial (flattenSuffix gs)
      final.1.1 = none
      ∧ (build env gs).2 = final.2.1
      ∧ Accepts final.2.2 σ
      ∧ ∀ a ∈ finishTerms env initial.1.initial initial.1.canonBases.isSome final.2.1,a.1.eval
                                                                                        σ
                                                                                        closedEnv
                                                                                      = .bool
                                                                                          true := by
  let init := preparedMachine env gs
  let out := walkMachine env 0 init (flattenSuffix gs)
  have eq := build_as_machine env gs pos
  change build env gs = ((buildMachine env gs init).2,(buildMachine env gs init).1) at eq
  have sat := model
  rw [eq] at sat ⊢
  have done : out.1.1 = none := by
    cases stop : out.1.1 with
    | none => rfl
    | some u =>
        have fail : out.2.2.falsified.isSome :=
          walkMachine_stopped env 0 init (flattenSuffix gs)
            (by change out.1.1.isSome = true; rw [stop];rfl)
        have q : buildMachine env gs init = out.2 := by
          change (if out.1.1.isSome then _ else _) = _; rw [stop];rfl
        rw [q] at sat; rw [sat.1] at fail; contradiction
  have endEq : buildMachine env gs init = (out.2.1,finishProgram env out.2.1 init.1.initial init.1.canonBases.isSome out.2.2) := by
    change (if out.1.1.isSome then _ else _) = _; rw [done]; rfl
  have run := finishTrace_eq env init.1.initial init.1.canonBases.isSome out.2.1 out.2.2
  have q : (buildMachine env gs init).2 = (requireBatch (finishTerms env init.1.initial init.1.canonBases.isSome out.2.1).toArray out.2.2 0).2 :=
    (congrArg Prod.snd endEq).trans (congrArg Prod.snd run)
  change Accepts (buildMachine env gs init).2 σ at sat; rw [q] at sat
  obtain ⟨before,terms⟩ := (require_clauses_iff _ _ σ).1 sat
  have endSys := congrArg Prod.fst endEq
  exact ⟨done,endSys,before,fun a ma => terms a (List.mem_toArray.mpr ma)⟩

theorem build_noUnused (env : Env) (gs : Array Replay.Group) (pos : 0 < env.c.n)
    (σ : Assignment) (model : Accepts (build env gs).1 σ)
    : let final := (build env gs).2
      ∀ (ch : Channel) (ss : Array Slot),
        final.pool[ch]? = some ss
        → ∀ s ∈ ss, s.packet = none → s.alive.eval σ closedEnv = .bool false := by
  obtain ⟨_,eq,_,terms⟩ := build_completed env gs pos σ model
  dsimp only; rw [eq]
  intro ch ss found s mem init
  let start := preparedMachine env gs
  let final := (walkMachine env 0 start (flattenSuffix gs)).2.1
  have present : (ch,ss) ∈ (sortedChannels final.pool).toList := Array.mem_toList_iff.mpr
    ((sortedChannels_perm _).mem_iff.mpr (Std.HashMap.mem_toArray_iff_getElem?_eq_some.mpr found))
  have t : (notT s.alive 0,"unused initial packet") ∈ unusedPool final.pool := by
    refine List.mem_flatMap.mpr ⟨(ch,ss),present,List.mem_flatMap.mpr ⟨s,Array.mem_toList_iff.mpr mem,?_⟩⟩
    simp [unusedTerms,init]
  have h := terms (notT s.alive 0,"unused initial packet") (List.mem_append_left _ t)
  change (notT s.alive 0).eval σ closedEnv = .bool true at h; rw [eval_not,Value.bool.injEq] at h
  cases a : s.alive.eval σ closedEnv with
  | bool b => cases b <;> first | rfl | rw [a] at h; contradiction
  | _ => rw [a] at h; contradiction

theorem build_cut_nodes_checked (inv : InvariantSpecs) (env : Env)
    (gs : Array Replay.Group) (pos : 0 < env.c.n)
    (boot : ∀ i ∈ env.header.bootstrap,i < env.c.n) (σ : Assignment)
    (model : Accepts (build env gs).1 σ) (enabled : env.cfg.invariant = true)
    : let s0 := decodeCut σ closedEnv env.c.n (preparedMachine env gs).1
      InitInvariant.check env.header.bootstrap {s0 with network := []} = .ok () := by
  let start := preparedMachine env gs
  let w := actualWorld (build_inputsOK env gs) model.2 false
  have cut := actual_cut env gs pos σ model
  obtain ⟨canon,bs,nodes,cs,_⟩ := cut
  have atI (i : Nat) : (start.1.initial.map Prod.fst)[i]! = start.1.initial[i]!.1 := by
    by_cases h : i < start.1.initial.size
    · simp [getElem!_pos,h]
    · simp [getElem!_neg,h];rfl
  have valid := inv.nodesIff (I := w.I) (B := emptySlots) (d := 0) (σ := σ) (e := closedEnv) (L := env.L)
    (start.1.initial.map Prod.fst) env.header.bootstrap start.1.canonBases.isSome (fun i hi => by rw [atI]; exact (nodes.2.1 i hi).1) boot
  simp only [atI] at valid
  apply valid.1
  refine ⟨?_,fun h => nodes.2.2.1 (cs.trans h)⟩
  intro pair mem
  have terms := (build_completed env gs pos σ model).2.2.2
  have root := terms pair (List.mem_append_right _ (by simpa only [enabled,ite_true,Array.mem_toList_iff] using mem))
  exact congrArg Value.b root

private def owed (w : InputWorld) (n : Nat) (slots : Array Slot)
    : List Model.Node.Message :=
  (slots.toList.filter (fun s => s.packet.isNone && (s.alive.eval w.σ closedEnv).b)).map
    (fun s => decodeMessage w.σ closedEnv n s.msg)

private theorem indexed_payloads (w : InputWorld) (n : Nat) (slots : Array Slot)
    (initials : Bool)
    : ((slots.toList.filter
          (fun s => (!initials || s.packet.isNone) && (s.alive.eval w.σ closedEnv).b)).map
        (fun s => decodeMessage w.σ closedEnv n s.msg))
      = (((List.range slots.size).filter
            (fun i =>
              (!initials || slots[i]!.packet.isNone)
              && (slots[i]!.alive.eval w.σ closedEnv).b)).map
          (fun i => decodeMessage w.σ closedEnv n slots[i]!.msg)) := by
  have ord : slots.toList = (List.range slots.size).map (fun i => slots[i]!) := by
    apply List.ext_getElem (by simp); intro i hi _
    simp [getElem!_pos,show i < slots.size by simpa using hi]
  rw [ord,List.filter_map,List.map_map]; rfl

private theorem slotChange_counts {w : InputWorld} (n : Nat) {input out : Array Slot}
    {j : Nat} (hj : j < input.size) (step : SlotChange w input out j true)
    (initials : Bool) (live : (input[j].alive.eval w.σ closedEnv).b = true)
    : let rows :=
        fun (slots : Array Slot) =>
          (slots.toList.filter
            (fun s =>
              (!initials || s.packet.isNone) && (s.alive.eval w.σ closedEnv).b)).map
            (fun s => decodeMessage w.σ closedEnv n s.msg)
      (rows input).Perm
        ((if !initials || input[j].packet.isNone then
            [decodeMessage w.σ closedEnv n input[j].msg]
          else
            [])
          ++ rows out) := by
  let indices := List.range input.size
  let active (i : Nat) := (!initials || input[i]!.packet.isNone) && (input[i]!.alive.eval w.σ closedEnv).b
  let image (i : Nat) := decodeMessage w.σ closedEnv n input[i]!.msg
  let present := indices.filter active
  have members (i : Nat) (hi : i < input.size) :
      ((!initials || out[i]!.packet.isNone) && (out[i]!.alive.eval w.σ closedEnv).b) = (active i && (i != j)) := by
    obtain ⟨_,pkt,_,flag⟩ := step.2 i hi
    simp only [pkt,flag,active,getElem!_pos input i hi,Bool.true_and,Bool.and_assoc]
    have same : decide (j = i) = (i == j) := Bool.eq_iff_iff.mpr (by rw [decide_eq_true_eq,beq_iff_eq];exact eq_comm)
    rw [same]; rfl
  let outRows := ((out.toList.filter (fun s => (!initials || s.packet.isNone) && (s.alive.eval w.σ closedEnv).b)).map (fun s => decodeMessage w.σ closedEnv n s.msg))
  have after : outRows = (present.erase j).map image := by
    unfold outRows; rw [indexed_payloads,step.1]
    have same := List.filter_congr (fun i hi => members i (List.mem_range.mp hi))
    rw [same,show present.erase j = present.filter (· != j) from List.Nodup.erase_eq_filter (List.nodup_range.filter active) j]
    simp only [present,indices,List.filter_filter]
    rw [show (fun a => (a != j) && active a) = (fun a => active a && (a != j)) from funext (fun a => Bool.and_comm ..)]
    apply List.map_congr_left; intro i hi
    have lt := List.mem_range.mp (List.mem_filter.mp hi).1
    have msg := (step.2 i lt).1
    simp only [image,getElem!_pos input i lt,msg]
  dsimp only; rw [indexed_payloads]
  change (present.map image).Perm ((if !initials || input[j].packet.isNone then _ else _) ++ outRows)
  rw [after]
  by_cases on : (!initials || input[j].packet.isNone) = true
  · have mem : j ∈ present := by simp [present,indices,active,hj,getElem!_pos,on,live]
    simpa only [on,ite_true,List.singleton_append,List.map_cons,image,getElem!_pos input j hj] using (List.perm_cons_erase mem).map image
  · have mem : j ∉ present := by simp [present,indices,active,hj,getElem!_pos,on]
    simp [on,List.erase_of_not_mem mem]

theorem SlotChange.account {w : InputWorld} (n : Nat) {input out : Array Slot} {j : Nat}
    (hj : j < input.size) (step : SlotChange w input out j true)
    (live : (input[j].alive.eval w.σ closedEnv).b)
    : (channelPayloads w n input).Perm
        (decodeMessage w.σ closedEnv n input[j].msg :: channelPayloads w n out)
      ∧ ((input.toList.filter
            (fun s => s.packet.isNone && (s.alive.eval w.σ closedEnv).b)).map
          (fun s => decodeMessage w.σ closedEnv n s.msg)).Perm
          ((if input[j].packet.isNone then
              [decodeMessage w.σ closedEnv n input[j].msg]
            else
              [])
            ++ (out.toList.filter
                  (fun s => s.packet.isNone && (s.alive.eval w.σ closedEnv).b)).map
                (fun s => decodeMessage w.σ closedEnv n s.msg)) := by
  constructor
  · simpa only [Bool.not_false,Bool.true_or,Bool.true_and,ite_true,List.singleton_append,channelPayloads] using slotChange_counts n hj step false live
  · simpa only [Bool.not_true,Bool.false_or] using slotChange_counts n hj step true live

theorem SlotChange.rep {w : InputWorld} {n input out j seen}
    (step : SlotChange w input out j seen) (rep : ∀ s ∈ input,SlotRep w n s)
    : ∀ s ∈ out, SlotRep w n s := by
  intro s mem; obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem mem; have lt : i < input.size := step.1 ▸ hi
  obtain ⟨msg,pkt,wt,_⟩ := step.2 i lt; rw [getElem!_pos out i hi] at msg pkt wt
  obtain ⟨_,m,origin,shown⟩ := rep input[i] (Array.getElem_mem ..)
  exact ⟨wt,msg ▸ m,msg ▸ origin,by rw [pkt,msg]; exact shown⟩

private theorem AppendedSends.ledger {w n d q a b} (h : AppendedSends w n d q a b)
    : (channelPayloads w n b).Perm
        (channelPayloads w n a ++ atTarget d (decodeSends w.σ closedEnv n q))
      ∧ owed w n b = owed w n a := by
  obtain ⟨ls,rfl,good,messages⟩ := h
  have all : ls.filter (fun s => (s.alive.eval w.σ closedEnv).b) = ls := List.filter_eq_self.mpr (fun x mem => by rw [(good x mem).1]; rfl)
  have none : ls.filter (fun s => s.packet.isNone && (s.alive.eval w.σ closedEnv).b) = [] := by
    rw [List.filter_eq_nil_iff]; intro a mem; have tag := (good a mem).2.1
    cases eq : a.packet <;> simp_all
  simp only [channelPayloads,owed,Array.toList_append,List.filter_append,List.map_append,all,none,List.append_nil]
  exact ⟨messages.append_left _,trivial⟩

/-! The reference queue carries a source on each envelope; symbolic emissions
carry only a destination. Derive the missing source from the recording host. -/

namespace Sender
open Model.Node
class Host where
  owner : Nat

private abbrev Output := CCF.Outputs Nat Message Notification

def Owned (src : Nat) (o : CCF.Outputs Nat Message Notification) :=
  ∀ e ∈ o.outgoing,e.source = src

local instance [owner : Host] : Frame NodeEffect where
  good m := ∀ o a next, Owned owner.owner o → m o = some (a,next) → Owned owner.owner next
  ret _ _ _ _ valid run := by cases run; exact valid
  seq := by
    intro α β x f hx hf o a out valid run
    change (x o >>= fun p => f p.1 p.2) = some _ at run
    cases first : x o with
    | none => rw [first] at run; contradiction
    | some pair =>
        rw [first] at run; exact hf pair.1 _ _ _ (hx o pair.1 pair.2 valid first) run

section
variable [ρ : Host]

private theorem send (m : Message) (to : Nat)
    : Frame.good (((CCF.Capabilities.record ρ.owner : Caps).send m to)) := by
  intro o a next before step; cases step
  intro packet mem
  change packet ∈ o.outgoing ++ [⟨ρ.owner,to,m⟩] at mem
  rcases List.mem_append.mp mem with old|here
  · exact before _ old
  · cases List.mem_singleton.mp here; rfl

private theorem checked (P : Prop) [Decidable P]
    : Frame.good (guard P : NodeEffect Unit) := by
  by_cases h : P
  · simp [guard,h]; exact Frame.ret _
  · intro o a next _ step; simp [guard,h] at step
    change (none : Option (Unit × Output)) = some (a,next) at step; contradiction

private theorem folding {α β} (xs : List α) (v : β) (f : β → α → NodeEffect β)
    (h : ∀ a b, Frame.good (f a b))
    : Frame.good (xs.foldlM f v) := by
  induction xs generalizing v with
  | nil => exact Frame.ret _
  | cons x xs ih => rw [List.foldlM_cons]; exact Frame.seq (h _ _) ih

local macro "own_step" : tactic =>
  `(tactic| with_reducible first
    | assumption | apply Frame.ret | apply Frame.seq | apply frame_list_forIn | apply folding
    | exact send _ _ | exact checked _ | apply frame_map | apply frame_if | dsimp only | intro _ | split)

private theorem nomination (s : NodeState) (self : Nat) (excluded : CCF.Finset Nat)
    : Frame.good (Model.Node.nominateSuccessor (.record ρ.owner) s self excluded) := by
  unfold Model.Node.nominateSuccessor; repeat' own_step

private theorem commit (s : NodeState) (self : Nat)
    : Frame.good (Model.Node.advanceCommit (.record ρ.owner) s self) := by
  unfold Model.Node.advanceCommit; repeat' first | with_reducible exact nomination _ _ _ | own_step

private theorem emit (self : Nat) (s : NodeState) (dst k : Nat)
    : Frame.good (Model.Node.sendEntries (.record ρ.owner) self s dst k) := by
  unfold Model.Node.sendEntries; repeat' own_step

private theorem entry (self : Nat) (s : NodeState) (v : EntryContent)
    : Frame.good (Model.Node.appendEntry (.record ρ.owner) self s v) := by
  unfold Model.Node.appendEntry; repeat' own_step

private theorem batch (self : Nat) (s : NodeState) (xs : List AppendEntryInput)
    : Frame.good (Model.Node.appendBatch (.record ρ.owner) self s xs) := by
  unfold Model.Node.appendBatch
  repeat' first | with_reducible exact entry _ _ _ | with_reducible exact emit _ _ _ _ | with_reducible exact commit _ _ | own_step

private theorem promote (self : Nat) (s : NodeState)
    : Frame.good (Model.Node.becomePrimary (.record ρ.owner) self s) := by
  unfold Model.Node.becomePrimary; repeat' first | with_reducible exact commit _ _ | own_step

private theorem elect (self : Nat) (s : NodeState)
    : Frame.good (Model.Node.electIfQuorum (.record ρ.owner) self s) := by
  unfold Model.Node.electIfQuorum;repeat' first | with_reducible exact promote _ _ | own_step

private theorem broadcast (self : Nat) (s : NodeState) (m : Message)
    : Frame.good (Model.Node.broadcastToOthers (.record ρ.owner) self s m) := by
  unfold Model.Node.broadcastToOthers;repeat' own_step

private theorem candidate (self : Nat) (s : NodeState)
    : Frame.good (Model.Node.becomeCandidate (.record ρ.owner) s self) := by
  unfold Model.Node.becomeCandidate;repeat' first | with_reducible exact elect _ _ | with_reducible exact broadcast _ _ _ | own_step

private theorem preCandidate (self : Nat) (s : NodeState)
    : Frame.good (Model.Node.becomePreVoteCandidate (.record ρ.owner) s self) := by
  unfold Model.Node.becomePreVoteCandidate;repeat' first | with_reducible exact candidate _ _ | with_reducible exact broadcast _ _ _ | own_step

private theorem election (self : Nat) (s : NodeState)
    : Frame.good (Model.Node.startElection (.record ρ.owner) s self) := by
  unfold Model.Node.startElection;repeat' first | with_reducible exact preCandidate _ _ | own_step

private theorem receiveAE (self src : Nat) (s : NodeState) (r : AppendEntriesRequest)
    : Frame.good
        (Model.Node.handleAppendEntriesRequest (.record ρ.owner) self src s r) := by
  unfold Model.Node.handleAppendEntriesRequest; repeat' own_step

private theorem receiveAER (self src : Nat) (s : NodeState) (r : AppendEntriesResponse)
    : Frame.good
        (Model.Node.handleAppendEntriesResponse (.record ρ.owner) self s src r) := by
  unfold Model.Node.handleAppendEntriesResponse; repeat' first | with_reducible exact commit _ _ | own_step

private theorem rx (self src : Nat) (s : NodeState) (m : Message)
    : Frame.good (Model.Node.receive (.record ρ.owner) self src s m) := by
  cases m <;> simp only [Model.Node.receive,Bool.false_eq_true,false_and,ite_false,true_and] <;> try (with_reducible apply frame_if)
  all_goals first | exact Frame.ret (m := NodeEffect) _ | exact receiveAE _ _ _ _ | exact receiveAER _ _ _ _ |
    unfold Model.Node.handleRequestVoteRequest | unfold Model.Node.handleRequestPreVoteRequest |
    unfold Model.Node.handleRequestVoteResponse | unfold Model.Node.handleRequestPreVoteResponse | unfold Model.Node.handleProposeRequestVoteRequest
  all_goals repeat' first | with_reducible exact elect _ _ | with_reducible exact candidate _ _ | with_reducible exact election _ _ | own_step

private theorem localAction (self : Nat) (s : NodeState) (i : Input)
    : Frame.good (Model.Node.act (.record ρ.owner) self s i) := by
  cases i with
  | append xs => exact batch self s xs
  | sendEntries dst k => exact emit self s dst k
  | nominateSuccessor => exact nomination s self ∅
  | initAsBackup => unfold Model.Node.act Model.Node.initAsBackup; repeat' own_step
  | timeout t =>
      cases t with
      | election => exact election self s
      | checkQuorum => unfold Model.Node.act Model.Node.checkQuorum; repeat' own_step
end

theorem step_owner (self : Nat) (state : Model.Node.NodeState) (event : Model.Node.Event)
    {next out}
    (run : Model.Node.step (.record self) self state event {} = some (next,out))
    : ∀ env ∈ out.outgoing,env.source = self := by
  letI : Host := ⟨self⟩
  have f : Frame.good (Model.Node.step (.record self) self state event) := by
    cases event with
    | internal i => exact localAction self state i
    | receive src m => exact rx self src state m
  exact f {} next out (by simp [Owned]) run

end Sender

/-! ## Observations and cut invariants ignore the two undeclared peer-map tails -/

def restrictNode (n : Nat) (s : Model.Node.NodeState) : Model.Node.NodeState :=
  {
    s with
      sentIndex := fun i => if i < n then s.sentIndex i else 0,
      matchIndex := fun i => if i < n then s.matchIndex i else 0
  }

def restrictedNodes (n : Nat) (s : Model.State) :=
  s.nodes.map (fun v => (v.1,restrictNode n v.2))

private theorem restrictNode_rep {n : Nat} {s t : Model.Node.NodeState}
    (eq : NodeStateEqOn n s t)
    : restrictNode n s = restrictNode n t :=
  eq

private theorem checkNode_ext {n i a b} (boot : CCF.Finset Nat) (eq : NodeStateEqOn n a b)
    : InitInvariant.checkNode boot i a = InitInvariant.checkNode boot i b := by
  have v := congrArg (InitInvariant.checkNode boot i) (restrictNode_rep eq); exact v

private theorem snapshot_ext {n i a b} (name : String) (s : Replay.StateSnapshot)
    (eq : NodeStateEqOn n a b)
    : SnapshotFits i a name s ↔ SnapshotFits i b name s := by
  have v := congrArg (fun x => SnapshotFits i x name s) (restrictNode_rep eq); exact Iff.of_eq v

private theorem observe_ext (header : Replay.Header) (n : Nat) (a b : Replay.ReplayState)
    (same : restrictedNodes n a.state = restrictedNodes n b.state) (name : String)
    (s : Replay.StateSnapshot)
    : Replay.observeState header name s a = .ok ()
      ↔ Replay.observeState header name s b = .ok () := by
  have node (state : Model.State) (i : Nat) :
      ((CCF.MultiNodeTransitionSystem.nodeState state i).map (restrictNode n)) =
        CCF.MultiNodeTransitionSystem.nodeState ({nodes := restrictedNodes n state} : Model.State) i := by
    unfold CCF.MultiNodeTransitionSystem.nodeState restrictedNodes
    simp only [List.find?_map,Option.map_map,Function.comp_def]
  cases id : header.nodeId name with
  | error err => simp [Replay.observeState,Replay.lookup,id,Bind.bind,Except.bind]
  | ok i =>
      have look :=
        (node a.state i).trans
          ((congrArg
              (fun ns =>
                CCF.MultiNodeTransitionSystem.nodeState ({nodes := ns} : Model.State) i)
              same).trans
            (node b.state i).symm)
      cases x : CCF.MultiNodeTransitionSystem.nodeState a.state i <;> cases y : CCF.MultiNodeTransitionSystem.nodeState b.state i <;> rw [x,y] at look
      · simp [Replay.observeState,Replay.lookup,id,x,y,Bind.bind,Except.bind]
      · contradiction
      · contradiction
      · rw [replay_snapshot header a i _ name s id x,replay_snapshot header b i _ name s id y]
        exact snapshot_ext name s (Option.some.inj look)

private theorem cutNodes_ext {n : Nat} (h : Replay.Header) (a b : Model.State)
    (same : restrictedNodes n a = restrictedNodes n b)
    : InitInvariant.check h.bootstrap {a with network := []}
      = InitInvariant.check h.bootstrap {b with network := []} := by
  have loop {α γ : Type} (xs : List α) (f : α → γ)
      (g : γ → Unit → Except String (ForInStep Unit)) : forIn (xs.map f) () g = forIn xs () (fun x s => g (f x) s) := by
    induction xs with
    | nil => rfl
    | cons x xs ih =>
        rw [List.map_cons,List.forIn_cons,List.forIn_cons]; congr 1; funext z; cases
          z with
        | done => rfl
        | yield v => cases v; exact ih
  have restrictCheck (ss : Model.State) :
      InitInvariant.check h.bootstrap {nodes := restrictedNodes n ss} = InitInvariant.check h.bootstrap {ss with network := []} := by
    unfold InitInvariant.check restrictedNodes
    dsimp only
    simp only [loop]
    rfl
  rw [← restrictCheck a,← restrictCheck b,same]

private theorem current_restricted (w : InputWorld) (env : Env) (sys : Sys)
    (seed : Model.State) {f : Nat → Model.Node.NodeState}
    (ordered : seed.nodes = (List.range env.c.n).map (fun i => (i,f i)))
    (same
      : ∀ i < env.c.n,
          NodeStateEqOn env.c.n (decodeNode w.σ closedEnv env.c.n sys.nodes[i]!) (f i))
    : restrictedNodes env.c.n {nodes := currentNodes w env sys}
      = restrictedNodes env.c.n seed := by
  simp only [restrictedNodes,currentNodes,cutNodes,ordered,List.map_map]
  exact List.map_congr_left (fun i mem => congrArg (i,·) (restrictNode_rep (same i (List.mem_range.mp mem))))

/-! End-to-end instance of the machine induction. State observations do not
allocate selectors and can be repeated across any number of groups. -/

def IsSnapshot : Replay.Instruction → Prop
  | .observeNodeState .. => True
  | _ => False

def SnapshotsOnly (gs : Array Replay.Group) := ∀ i ∈ Instructions gs, IsSnapshot i

private theorem snapshot_noChannels {h : Replay.Header} {gs : Array Replay.Group}
    (only : SnapshotsOnly gs)
    : (Instructions gs).filterMap (receiveChannel h) = []
      ∧ ∀ i ∈ Instructions gs,resolvedAt h i := by
  constructor
  · rw [List.filterMap_eq_nil_iff]; intro i hi; have snap := only i hi; cases i <;> first | contradiction | rfl
  · intro i hi; have snap := only i hi; cases i <;> first | contradiction | trivial

private theorem snapshot_prepare (env : Env) (gs : Array Replay.Group)
    (only : SnapshotsOnly gs)
    : let (h,p) := allocateHead env {} 0
      preparedMachine env gs
      = ({nodes := h.2.2.map Prod.fst,initial := h.2.2,canonBases := h.1},p) := by
  obtain ⟨empty,good⟩ := snapshot_noChannels (h := env.header) only
  rw [preparedMachine_eq env gs good]
  have zero : receiveTable env gs = ∅ := by simp [receiveTable,channelCounts,empty]
  rw [zero]; unfold sortedChannels; rw [map_empty,sort_empty]
  change initMachine env [] {} 0 = _
  rfl

private theorem positioned (w : InputWorld) (idx : Nat) (p : Program)
    : let out := (setInstruction idx p 0).2
      (CommandsWF w.I p → CommandsWF w.I out) ∧ (Accepts out w.σ ↔ Accepts p w.σ) := by
  constructor
  · intro prev c mem
    change c ∈ p.cmds.push (.instr idx) at mem
    rcases Array.mem_push.mp mem with old|rfl; exact prev c old; trivial
  · change (p.falsified = none ∧ (ProgramModels {p with instruction := idx,cmds := p.cmds.push (.instr idx)} w.σ)) ↔ Accepts p w.σ
    simp [Accepts,ProgramModels]

private theorem observe_ref (header : Replay.Header) (n : Nat) (a b : Replay.ReplayState)
    (eq : restrictedNodes n a.state = restrictedNodes n b.state) (name : String)
    (s : Replay.StateSnapshot) (o : Replay.Origin)
    : Replay.runInstruction header a (.observeNodeState name s o) = .ok a
      ↔ Replay.runInstruction header b (.observeNodeState name s o) = .ok b := by
  have iff (r : Replay.ReplayState)
      : Replay.runInstruction header r (.observeNodeState name s o) = .ok r
        ↔ Replay.observeState header name s r = .ok () := by
    change ((Replay.observeState header name s r >>= fun _ => pure r) : Except String Replay.ReplayState) = .ok r ↔ _
    cases Replay.observeState header name s r with
    | error => simp [Bind.bind,Except.bind]
    | ok u => cases u; exact iff_of_true rfl rfl
  rw [iff,iff]; exact observe_ext header n a b eq name s

private theorem snapshot_advance (spec : NodeModelSpecs) (env : Env) (m : Machine)
    (idx : Nat) (w : InputWorld) (ref : Replay.ReplayState)
    (eq
      : restrictedNodes env.c.n {nodes := currentNodes w env m.1}
        = restrictedNodes env.c.n ref.state)
    (fields : StateFields w env.c.n m.1) (n : env.header.declared.length = env.c.n)
    (pos : 0 < env.c.n) (owner name : String) (snap : Replay.StateSnapshot)
    (o : Replay.Origin)
    : let a : Located := (owner,.observeNodeState name snap o)
      let next := advance env idx a m
      next.1 = m.1
      ∧ next.2.inputs = m.2.inputs
      ∧ (CommandsWF w.I m.2 → CommandsWF w.I next.2)
      ∧ (Accepts next.2 w.σ
          ↔ Accepts m.2 w.σ ∧ Replay.runInstruction env.header ref a.2 = .ok ref) := by
  let pre := (setInstruction idx m.2 0).2
  let r : Replay.ReplayState := {state := {nodes := currentNodes w env m.1}}
  have sim := observeNodeState_exact spec w env m.1 r fields rfl n pos name snap o pre
  have stateEq : (advance env idx (owner,.observeNodeState name snap o) m).1 = m.1 := by
    change ((Gen.nodeId name >>= fun self => do
      let sys ← getThe Sys
      liftM (snapshot env.c self name sys.nodes[self]! snap) : Gen.DM Unit) env m.1 pre 0).1.2 = _
    unfold Gen.nodeId; cases id : env.header.nodeId name <;> simp only [bind_assoc,run_read,id,pure_bind] <;> rfl
  refine ⟨stateEq,sim.2.1,sim.1 ∘ (positioned w idx m.2).1,sim.2.2.trans ?_⟩
  exact and_congr (positioned w idx m.2).2 (observe_ref env.header _ r ref eq name snap o)

private theorem located_snap {gs} (h : SnapshotsOnly gs) (a : Located)
    (m : a ∈ flattenSuffix gs)
    : IsSnapshot a.2 := by
  obtain ⟨g,mg,mi⟩ := List.mem_flatMap.mp m
  obtain ⟨i,hi,eq⟩ := List.mem_map.mp mi; cases eq
  exact h i (List.mem_flatMap.mpr ⟨g,mg,hi⟩)

private theorem snapshot_walk (spec : NodeModelSpecs) (env : Env) (r : Replay.ReplayState)
    (w : InputWorld) (idx : Nat) (m : Machine) (xs : List Located)
    (state : StateFields w env.c.n m.1)
    (eq
      : restrictedNodes env.c.n {nodes := currentNodes w env m.1}
        = restrictedNodes env.c.n r.state)
    (n : env.header.declared.length = env.c.n) (pos : 0 < env.c.n)
    (only : ∀ a ∈ xs,IsSnapshot a.2)
    : let final := walkMachine env idx m xs
      final.2.1 = m.1
      ∧ final.2.2.inputs = m.2.inputs
      ∧ (CommandsWF w.I m.2 → CommandsWF w.I final.2.2)
      ∧ (Accepts final.2.2 w.σ
          ↔ Accepts m.2 w.σ
            ∧ Walk (fun r a s => Replay.runInstruction env.header r a.2 = .ok s) r xs
                r) := by
  induction xs generalizing idx m with
  | nil => exact ⟨rfl,rfl,id,iff_self_and.mpr (fun _ => .nil _)⟩
  | cons a xs ih =>
      rcases a with ⟨owner,inst⟩
      have snap := only (owner,inst) (by simp)
      cases inst with
      | action | observeSends => contradiction
      | observeNodeState name ss o =>
          let a : Located := (owner,.observeNodeState name ss o)
          let mid := advance env idx a m
          obtain ⟨sys,ins,wf,law⟩ :=
            snapshot_advance spec env m idx w r eq state n pos owner name ss o
          change mid.1 = m.1 at sys
          have tail :=
            ih
              (idx + 1)
              mid
              (sys ▸ state)
              (by rw [sys]; exact eq)
              (fun x mem => only x (by simp [mem]))
          have join
              : Walk (fun r a s => Replay.runInstruction env.header r a.2 = .ok s) r
                  (a :: xs) r
                ↔ Replay.runInstruction env.header r a.2 = .ok r
                  ∧ Walk (fun r a s => Replay.runInstruction env.header r a.2 = .ok s) r
                      xs r := by
            constructor
            · intro run; cases run with
              | cons first later =>
                  change ((Replay.observeState env.header name ss r >>= fun _ => pure r) : Except String Replay.ReplayState) = .ok _ at first
                  cases check : Replay.observeState env.header name ss r with
                  | error => rw [check] at first; contradiction
                  | ok u =>
                      rw [check] at first; cases first; exact ⟨
                        by
                          simp [a,Replay.runInstruction,check,Bind.bind,Except.bind]; rfl,
                        later
                      ⟩
            · rintro ⟨first,rest⟩; exact .cons first rest
          change (walkMachine env idx m (a::xs)).2.1 = _ ∧ _
          by_cases fail : mid.2.falsified.isSome = true
          · have go : walkMachine env idx m (a :: xs) = ((some (),idx + 1),mid) := by
              change (if mid.2.falsified.isSome then _ else _) = _;rw [fail];rfl
            rw [go]
            refine ⟨sys,ins,wf,iff_of_false (fun h => ?_) (fun h => ?_)⟩
            · rw [show mid.2.falsified = none from h.1] at fail; contradiction
            · have bad := (law.2 ⟨h.1,(join.1 h.2).1⟩).1; rw [show mid.2.falsified = none from bad] at fail; contradiction
          · have go
                : walkMachine env idx m (a :: xs) = walkMachine env (idx + 1) mid xs := by
              change (if mid.2.falsified.isSome then _ else _) = _;rw [ite_eq_right fail]
            rw [go]
            refine ⟨
              tail.1.trans sys,
              tail.2.1.trans ins,
              tail.2.2.1 ∘ wf,
              tail.2.2.2.trans ?_
            ⟩
            exact (and_congr_left (fun _ => law)).trans (by rw [join,and_assoc])

private theorem snapshot_replay_end (env : Env) (gs : Array Replay.Group)
    (only : SnapshotsOnly gs) (r : Replay.ReplayState)
    : (Replay.replayFrom env.header r gs).isOk
      ↔ Walk (fun r a s => Replay.runInstruction env.header r a.2 = .ok s) r
          (flattenSuffix gs) r := by
  have stationary (xs : List Located) (ini fin : Replay.ReplayState) (w : Walk (fun r a s => Replay.runInstruction env.header r a.2 = .ok s) ini xs fin)
      (only : ∀ a ∈ xs,IsSnapshot a.2) : fin = ini := by
    induction w with
    | nil => rfl
    | @cons r u f a xs h tail ih =>
        have step : u = r := by
          have snap := only a (by simp); rcases a with ⟨owner,i⟩; cases i with
          | action | observeSends => contradiction
          | observeNodeState name ss o =>
              change ((Replay.observeState env.header name ss r >>= fun _ => pure r) : Except String Replay.ReplayState) = .ok u at h
              cases q : Replay.observeState env.header name ss r <;> rw [q] at h <;> first | contradiction | cases h; rfl
        exact (ih (fun x mem => only x (by simp [mem]))).trans step
  rw [← replay_located]
  cases run : Replay.replayFrom env.header r gs with
  | error => simp [Except.isOk,Except.toBool]
  | ok fin =>
      have eq := stationary _ r fin ((replay_located ..).1 run) (located_snap only)
      rw [eq]; exact iff_of_true rfl rfl

private theorem snapshot_complete_machine (spec : NodeModelSpecs) (inv : InvariantSpecs)
    (env : Env) (gs : Array Replay.Group) (only : SnapshotsOnly gs)
    (positive : 0 < env.c.n) (n : env.header.declared.length = env.c.n) (w : InputWorld)
    (ref : Replay.ReplayState) (fields : StateFields w env.c.n (preparedMachine env gs).1)
    (related
      : restrictedNodes env.c.n {nodes := currentNodes w env (preparedMachine env gs).1}
        = restrictedNodes env.c.n ref.state)
    (boot : ∀ i ∈ env.header.bootstrap,i < env.c.n) {seed : Model.State}
    (cut : AtCut env seed (fun _ => []) [] (preparedMachine env gs).1 w)
    : let m := preparedMachine env gs
      let built := (build env gs).1
      built.inputs = m.2.inputs
      ∧ (CommandsWF w.I m.2 → CommandsWF w.I built)
      ∧ (Accepts built w.σ
          ↔ Accepts m.2 w.σ
            ∧ (Replay.replayFrom env.header ref gs).isOk
            ∧ (env.cfg.invariant = true
                → InitInvariant.check env.header.bootstrap {ref.state with network := []}
                  = .ok ())) := by
  let m := preparedMachine env gs
  let final := walkMachine env 0 m (flattenSuffix gs)
  have sim := snapshot_walk spec env ref w 0 m (flattenSuffix gs) fields related n positive (located_snap only)
  have sys : final.2.1 = m.1 := sim.1
  have inputs : final.2.2.inputs = m.2.inputs := sim.2.1
  have law : Accepts final.2.2 w.σ ↔ Accepts m.2 w.σ ∧ (Replay.replayFrom env.header ref gs).isOk :=
    sim.2.2.2.trans (and_congr_right (fun _ => (snapshot_replay_end env gs only ref).symm))
  obtain ⟨canon,bs,nodes,shared,ns,_,blocks,_,pool⟩ := cut
  have empty : bs = [] := by simpa [BlocksOK] using (List.length_eq_zero_iff.mp (by simpa using congrArg List.length blocks.1) : bs = [])
  subst bs
  have emptyPool : m.1.pool = ∅ := pool
  have noUnused : NoUnused w m.1 := by intro ch slots h; rw [emptyPool] at h; simp at h
  let rows := cutNodes w.σ closedEnv env.c.n (fun i => m.1.initial[i]!.1)
  have sameNodes : currentNodes w env m.1 = rows := by
    have atI (i : Nat) : (m.1.initial.map Prod.fst)[i]! = m.1.initial[i]!.1 := by
      by_cases h : i < m.1.initial.size
      · simp [getElem!_pos,h]
      · simp [getElem!_neg,h];rfl
    unfold currentNodes rows; rw [show m.1.nodes = m.1.initial.map Prod.fst from ns]; simp only [atI]
  have checkEq := cutNodes_ext env.header (a := {nodes := rows}) (b := ref.state) (by rw [← sameNodes]; exact related)
  have fin := finishProgram_exact inv w env m.1 m.1.initial m.1.canonBases.isSome final.2.2 boot
    (fun ch slots h => by rw [emptyPool] at h;simp at h) (fun i hi => (nodes.2.1 i hi).1) (fun h => nodes.2.2.1 (shared.trans h))
  have construction : (build env gs).1 = (if final.1.1.isSome then final.2 else (final.2.1,
      finishProgram env final.2.1 m.1.initial m.1.canonBases.isSome final.2.2)).2 := congrArg Prod.fst (build_as_machine env gs positive)
  dsimp only; rw [construction]; split
  · rename_i broke
    have dead := walkMachine_stopped env 0 m (flattenSuffix gs) broke
    have rejected : ¬Accepts final.2.2 w.σ := fun a => by rw [show final.2.2.falsified = none from a.1] at dead; contradiction
    exact ⟨inputs,sim.2.2.1,iff_of_false rejected (fun h => rejected (law.2 ⟨h.1,h.2.1⟩))⟩
  · dsimp only; rw [sys]
    refine ⟨fin.2.1.trans inputs,fin.1 ∘ sim.2.2.1,fin.2.2.trans ?_⟩
    rw [law]; change _ ∧ NoUnused w m.1 ∧ (env.cfg.invariant = true → InitInvariant.check env.header.bootstrap {nodes := rows} = .ok ()) ↔ _
    rw [show InitInvariant.check env.header.bootstrap {nodes := rows} = _ from checkEq]
    simp only [noUnused,true_and,and_assoc]; rfl

private theorem snapshot_initial_model (env : Env) (gs : Array Replay.Group)
    (only : SnapshotsOnly gs) (pos : 0 < env.c.n) (s : Model.State)
    (bound : StateWithin env.c.n env.cfg.Q env.L s)
    (inv : env.cfg.invariant = true → InitInvariant.check env.header.bootstrap s = .ok ())
    : let m := preparedMachine env gs
      ∃ w : InputWorld,
        w.I = inputSorts m.2
        ∧ Accepts m.2 w.σ
        ∧ ProgramWF m.2
        ∧ AtCut env s (fun _ => []) [] m.1 w
        ∧ StateFields w env.c.n m.1
        ∧ restrictedNodes env.c.n {nodes := currentNodes w env m.1}
          = restrictedNodes env.c.n s := by
  obtain ⟨none,valid⟩ := snapshot_noChannels (h := env.header) only
  have items : (sortedChannels (receiveTable env gs)).toList = [] := by
    have tab : receiveTable env gs = ∅ := by simp [receiveTable,channelCounts,none]
    rw [tab,sortedChannels,map_empty,sort_empty]
  have eq := preparedMachine_eq env gs valid; rw [items] at eq
  have frame := initMachine_spec env [] s (fun _ => []) pos bound inv (by simp)
  have ok : InputsOK (initMachine env [] {} 0).2 := init_inputs env [] {} 0 (by simp [InputsOK])
  obtain ⟨τ,h,_,nf,wf,layout⟩ := frame.realize {} (by simp [ProgramWF]) (by simp [InputsOK]) (fun _ => .int 0) (by simp [Accepts,ProgramModels]) ok
  let w := actualWorld ok h true
  let sys := (initMachine env [] {} 0).1
  have saved : AtCut env s (fun _ => []) [] sys w := layout
  obtain ⟨canon,bs,ns,_,curr,queue,_⟩ := layout
  have get (i : Nat) : sys.nodes[i]! = sys.initial[i]!.1 := by
    rw [show sys.nodes = sys.initial.map Prod.fst from curr]
    by_cases v : i < sys.initial.size
    · simp [getElem!_pos,v]
    · simp [getElem!_neg,v];rfl
  have mat : StateFields w env.c.n sys := ⟨by rw [show sys.nodes = _ from curr];simp [ns.1],
    fun i hi => ⟨env.L,by rw [get];exact (ns.2.1 i hi).1⟩,by intro pc d m mem;rw [show sys.queued = #[] from queue] at mem;simp at mem⟩
  obtain ⟨f,order,sub⟩ := ns.2.2.2 rfl
  rw [eq]; exact ⟨
    w,
    rfl,
    ⟨nf,h⟩,
    wf,
    saved,
    mat,
    current_restricted w env sys s order (fun i hi => by rw [get];exact sub i hi)
  ⟩

/-- End-to-end exactness for arbitrary-length multi-group snapshot traces. No
side condition says that names, snapshots, or the reference replay succeed. -/
theorem build_exact_snapshots (spec : NodeModelSpecs) (inv : InvariantSpecs)
    (header : Replay.Header) (cfg : Config) (gs : Array Replay.Group)
    (valid : validateInputs header gs = .ok ()) (only : SnapshotsOnly gs)
    : let env := makeEnv header gs cfg
      let p := (build env gs).1
      (ProgramWF p ∧ InputsOK p)
      ∧ ((p.falsified = none ∧ ∃ σ,ProgramModels p σ)
          ↔ ∃ s,StateWithin header.declared.length cfg.Q env.L s
                ∧ (cfg.invariant = true → InitInvariant.check header.bootstrap s = .ok ())
                ∧ (Replay.replayFrom header {state := s} gs).isOk) := by
  let env := makeEnv header gs cfg
  have n : header.declared.length = env.c.n := rfl
  by_cases zero : header.declared = []
  · exact ⟨build_programWF_empty (env := env) (by rw [← n,zero];rfl) gs,build_exact_empty header cfg gs zero⟩
  · have pos : 0 < env.c.n := n ▸ List.length_pos_iff.mpr zero
    have boot : ∀ i ∈ env.header.bootstrap,i < env.c.n := (validateInputs_spec valid).1
    have inside (s : Model.State) (bound : StateWithin env.c.n cfg.Q env.L s) (ck : cfg.invariant = true → InitInvariant.check header.bootstrap s = .ok ()) :
        ProgramWF (build env gs).1 ∧ ((Replay.replayFrom header {state := s} gs).isOk → ∃ σ, Accepts (build env gs).1 σ) := by
      obtain ⟨w,sort,initial,wf,layout,fields,corr⟩ := snapshot_initial_model env gs only pos s bound ck
      have sim := snapshot_complete_machine spec inv env gs only pos n w {state := s} fields corr boot layout
      have pre : CommandsWF w.I (preparedMachine env gs).2 := by rw [sort];exact wf
      have endSort : w.I = inputSorts (build env gs).1 := sort.trans (funext fun i => by simp only [inputSorts,sim.1])
      refine ⟨wf_iff_raw endSort (sim.2.1 pre),fun replay => ⟨w.σ,sim.2.2.2 ⟨initial,replay,?_⟩⟩⟩
      exact fun yes => check_trim_network (ck yes) (List.nil_sublist _)
    refine ⟨⟨(inside (idleCut env.c.n) (idle_within ..) (fun _ => idle_check ..)).1,build_inputsOK _ _⟩,?_⟩
    constructor
    · rintro ⟨no,σ,sat⟩
      have accepted : Accepts (build env gs).1 σ := ⟨no,sat⟩
      let sys := (preparedMachine env gs).1
      let cut := decodeCut σ closedEnv env.c.n sys
      let w := actualWorld (build_inputsOK env gs) sat false
      have layout := actual_cut env gs pos σ accepted
      have tab : receiveTable env gs = ∅ := by simp [receiveTable,channelCounts,(snapshot_noChannels only).1]
      have items : (sortedChannels (receiveTable env gs)).toList = [] := by rw [tab,sortedChannels,map_empty,sort_empty]
      rw [items] at layout
      have saved := layout
      obtain ⟨canon,bs,nodes,_,curr,q,blocks,initial,_⟩ := layout
      have nils : bs = [] := List.length_eq_zero_iff.mp (by simpa using congrArg List.length blocks.1)
      subst bs
      have outNet : cut.network = [] := by
        change sys.initialSlots.toList.filterMap _ = []
        rw [show sys.initialSlots = joinedInitial #[] [] from initial];rfl
      have cell (i : Nat) : sys.nodes[i]! = sys.initial[i]!.1 := by
        rw [show sys.nodes = sys.initial.map Prod.fst from curr]
        by_cases hi : i < sys.initial.size
        · simp [getElem!_pos,hi]
        · simp [getElem!_neg,hi];rfl
      have fields : StateFields w env.c.n sys := ⟨by rw [show sys.nodes = _ from curr];simp [nodes.1],
        fun i hi => ⟨env.L,by rw [cell];exact (nodes.2.1 i hi).1⟩,by intro pc d m mem;rw [show sys.queued = #[] from q] at mem;simp at mem⟩
      have same : currentNodes w env sys = cut.nodes := by
        unfold currentNodes cut decodeCut; simp only [cutNodes,cell];rfl
      have rel : restrictedNodes env.c.n {nodes := currentNodes w env sys} = restrictedNodes env.c.n cut := by simp [restrictedNodes,same]
      have result := (snapshot_complete_machine spec inv env gs only pos n w {state := cut} fields rel boot saved).2.2.1 accepted
      refine ⟨cut,build_cut_bounded env gs pos n σ accepted,fun yes => ?_,result.2.1⟩
      have shape : {cut with network := []} = cut := by cases c : cut; simp_all
      rw [← shape]; exact result.2.2 yes
    · rintro ⟨s,bound,ck,ok⟩
      obtain ⟨σ,accepted⟩ := (inside s bound ck).2 ok
      exact ⟨accepted.1,σ,accepted.2⟩

/-! ## Network accounting across action and observation boundaries -/

private def contents (net : Network) (ch : Channel) := (channelNet net ch).map (·.payload)

/-- The concrete network includes outgoing messages immediately, whereas the
encoder moves them into per-channel pools when their native sends are observed. -/
structure NetworkAccount (w : InputWorld) (n : Nat) (sys : Sys) (r : Replay.ReplayState)
    (reported : List Model.Envelope)
    : Prop where
  network : (reported ++ r.queued).Perm r.state.network
  pool
    : ∀ ch,(channelPayloads w n (sys.pool.getD ch #[])).Perm
            ((reported.filter (fun m => chOf m == ch)).map (·.payload))
  queue
    : decodeSends w.σ closedEnv n sys.queued
      = r.queued.map (fun x => (x.target,x.payload))
  slots : ∀ ch, ∀ s ∈ sys.pool.getD ch #[],SlotRep w n s

private theorem contents_as_queued (all : Network) (src : Nat)
    (own : ∀ e ∈ all,e.source = src) (ch : Channel)
    : contents all ch
      = (if ch.1 = src then
            atTarget ch.2 (all.map (fun e => (e.target,e.payload)))
          else
            []) := by
  induction all with
  | nil => simp [contents,channelNet,atTarget]
  | cons e es ih =>
      rcases e with ⟨a,b,msg⟩
      have me : a = src := own ⟨a,b,msg⟩ (by simp)
      have tail := ih (fun x mem => own x (by simp [mem]))
      rcases ch with ⟨k,d⟩
      change (List.map _ (List.filter _ (_::es))) = _
      rw [List.filter_cons]; simp only [List.map_cons,atTarget,List.filterMap_cons] at tail ⊢
      have base := tail; unfold contents channelNet at base
      by_cases who : k = src
      · subst k
        by_cases whereTo : b = d <;> simp [chOf,me,whereTo] at base ⊢ <;> assumption
      · have diff := Ne.symm who
        simp [chOf,me,who,diff] at base ⊢
        exact base

private theorem NetworkAccount.enqueued {w n r sys reported}
    (h : NetworkAccount w n sys r reported) (next : Sys) (u : Replay.ReplayState)
    (out : Network) (same : next.pool = sys.pool)
    (emitted
      : decodeSends w.σ closedEnv n next.queued
        = decodeSends w.σ closedEnv n sys.queued
          ++ out.map (fun x => (x.target,x.payload)))
    (queue : u.queued = r.queued ++ out)
    (network : u.state.network = r.state.network ++ out)
    : NetworkAccount w n next u reported := by
  refine ⟨?_,?_,?_,?_⟩
  · rw [queue,network,← List.append_assoc]; exact h.network.append_right _
  · rw [same]; exact h.pool
  · rw [emitted,h.queue,queue,List.map_append]
  · rw [same];exact h.slots

private theorem NetworkAccount.observed {w n r sys reported}
    (h : NetworkAccount w n sys r reported) (next : Sys) (actor : Nat)
    (owner : ∀ e ∈ r.queued, e.source = actor) (bounds : ∀ e ∈ r.queued,e.target < n)
    (clear : next.queued = #[])
    (changed
      : ∀ ch : Channel,
          if ch.1 = actor ∧ ch.2 < n then
            AppendedSends w n ch.2 sys.queued (sys.pool.getD ch #[])
              (next.pool.getD ch #[])
          else
            next.pool.getD ch #[] = sys.pool.getD ch #[])
    : NetworkAccount w n next {r with queued := []} (reported ++ r.queued) := by
  refine ⟨by simpa using h.network,?_,by rw [clear];rfl,?_⟩
  · intro ch
    change (channelPayloads w n _).Perm (contents (reported ++ r.queued) ch)
    have append : contents (reported ++ r.queued) ch = contents reported ch ++ contents r.queued ch := by simp [contents,channelNet,List.filter_append]
    rw [append,contents_as_queued _ actor owner,← h.queue]
    by_cases active : ch.1 = actor ∧ ch.2 < n
    · have data := changed ch; rw [ite_eq_left active] at data; rw [ite_eq_left active.1]
      exact (AppendedSends.ledger data).1.trans ((h.pool ch).append_right _)
    · have data := changed ch;rw [ite_eq_right active] at data;rw [data]
      have no : (if ch.1 = actor then atTarget ch.2 (decodeSends w.σ closedEnv n sys.queued) else []) = [] := by
        split
        · rename_i same; rw [h.queue,atTarget,List.filterMap_eq_nil_iff]
          intro a mem; obtain ⟨e,he,rfl⟩ := List.mem_map.mp mem
          have ne : e.target ≠ ch.2 := fun z => active ⟨same,z ▸ bounds e he⟩
          simp [ne]
        · rfl
      rw [no,List.append_nil]; exact h.pool ch
  · intro ch s mem; have post := changed ch
    split at post
    · obtain ⟨added,eq,valid,_⟩ := post; rw [eq] at mem
      rcases Array.mem_append.mp mem with prior|fresh
      · exact h.slots ch s prior
      · exact (valid s (List.mem_toArray.mp fresh)).2.2
    · exact h.slots ch s (post ▸ mem)

private theorem contents_cons_perm {net : Network} {x : Model.Envelope}
    (present : x ∈ net) (ch : Channel)
    : (contents net ch).Perm
        ((if chOf x == ch then [x.payload] else []) ++ contents (net.erase x) ch) := by
  have perm := ((List.perm_cons_erase present).filter (fun z => chOf z == ch)).map (fun z => z.payload)
  unfold contents channelNet
  cases eq : chOf x == ch <;> simpa only [List.filter_cons,eq,Bool.false_eq_true,ite_true,ite_false,List.nil_append,List.singleton_append,List.map_cons] using perm

private theorem NetworkAccount.delivered {w n r sys reported}
    (h : NetworkAccount w n sys r reported) (next : Sys) (u : Replay.ReplayState)
    (x : Model.Envelope) (outgoing : Network) (empty : r.queued = [])
    (present : x ∈ r.state.network)
    (net : u.state.network = r.state.network.erase x ++ outgoing)
    (queue : u.queued = outgoing)
    (emitted
      : decodeSends w.σ closedEnv n next.queued
        = outgoing.map (fun z => (z.target,z.payload)))
    (after : Array Slot) (hit : Nat) (hi : hit < (sys.pool.getD (chOf x) #[]).size)
    (pool : next.pool = sys.pool.insert (chOf x) after)
    (step : SlotChange w (sys.pool.getD (chOf x) #[]) after hit true)
    (live : (((sys.pool.getD (chOf x) #[])[hit]).alive.eval w.σ closedEnv).b)
    (same
      : decodeMessage w.σ closedEnv n ((sys.pool.getD (chOf x) #[])[hit]).msg = x.payload)
    : NetworkAccount w n next u (reported.erase x) := by
  have oldNet : reported.Perm r.state.network := by simpa [empty] using h.network
  have incl := oldNet.mem_iff.mpr present
  refine ⟨
    by rw [net,queue];exact (oldNet.erase x).append_right _,?_,
    by rw [queue,emitted],?_
  ⟩
  · intro ch;rw [pool,Std.HashMap.getD_insert]; by_cases on : chOf x = ch
    · subst ch; simp only [beq_self_eq_true,ite_true]
      have changed := SlotChange.account n hi step live
      rw [same] at changed
      have before := (changed.1.symm.trans (h.pool (chOf x))).trans (contents_cons_perm incl (chOf x))
      simp only [beq_self_eq_true,ite_true,List.singleton_append] at before; exact before.cons_inv
    · rw [ite_eq_right (by simpa using on)]
      have back := contents_cons_perm incl ch
      simp only [beq_iff_eq,on,ite_false,List.nil_append] at back
      exact (h.pool ch).trans back
  · intro ch; rw [pool,Std.HashMap.getD_insert]; split
    · rename_i eq; obtain rfl := eq_of_beq eq; exact SlotChange.rep step (h.slots (chOf x))
    · exact h.slots ch

private theorem block_links {env ch msgs count init pool w}
    (b : ChannelBlock env ch msgs count init pool w)
    : (∀ s ∈ pool, s.packet = none ∧ SlotRep w env.c.n s)
      ∧ init.toList.filterMap (decodeSlot w.σ closedEnv env.c.n)
        = (channelPayloads w env.c.n pool).map
            (fun m => (⟨ch.1,ch.2,m⟩ : Model.Envelope)) := by
  have pair (i : Nat) (hi : i < count) := b.slot i hi
  constructor
  · intro s hs; obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem hs
    obtain ⟨_,eq,pc,msg,origin,_⟩ := pair i (b.poolSize ▸ hi)
    rw [eq]; exact ⟨rfl,pc.wf,⟨env.L,msg⟩,fun _ _ => congrArg (num w.σ closedEnv) origin,by simp⟩
  · have enumerate {α} [Inhabited α] (xs : Array α) (len : xs.size = count) : xs.toList = (List.range count).map (fun i => xs[i]!) := by
      apply List.ext_getElem (by simp [len]); intro i hi _
      simp [getElem!_pos,show i < xs.size from hi]
    letI : Inhabited InitialSlot := ⟨⟨ch,.bool false,#[],#[]⟩⟩
    unfold channelPayloads
    rw [enumerate init b.initialSize,enumerate pool b.poolSize,List.filterMap_map,List.filter_map,List.map_map,List.map_map]
    have key (i : Nat) (hi : i ∈ List.range count) :
        decodeSlot w.σ closedEnv env.c.n init[i]! =
          (if (pool[i]!.alive.eval w.σ closedEnv).b then some (⟨ch.1,ch.2,decodeMessage w.σ closedEnv env.c.n pool[i]!.msg⟩ : Model.Envelope) else none) := by
      have h := List.mem_range.mp hi
      have v := pair i h
      simp only [decodeSlot,getElem!_pos init i (b.initialSize ▸ h),getElem!_pos pool i (b.poolSize ▸ h),v.1,v.2.1]
    have go (is : List Nat) (ok : ∀ i ∈ is, i ∈ List.range count) :
        (is.filterMap (fun i => decodeSlot w.σ closedEnv env.c.n init[i]!)) =
          (is.filter (fun i => (pool[i]!.alive.eval w.σ closedEnv).b)).map (fun i => (⟨ch.1,ch.2,decodeMessage w.σ closedEnv env.c.n pool[i]!.msg⟩ : Model.Envelope)) := by
      induction is with
      | nil => rfl
      | cons i is ih =>
          rw [List.filterMap_cons,key _ (ok i (by simp)),List.filter_cons]
          cases (pool[i]!.alive.eval w.σ closedEnv).b <;> simp [ih (fun x mem => ok x (by simp [mem]))]
    exact go _ (fun _ => id)

private theorem installed_channel (bs : List BlockResult)
    (base : Std.HashMap Channel (Array Slot)) (ch : Channel)
    (clean : (bs.map (·.1)).Nodup)
    : (bs.foldl
        (fun (t : Std.HashMap Channel (Array Slot)) (b : BlockResult) =>
          t.insert b.1 b.2.2.2)
        base).getD
        ch #[]
      = ((bs.find? (fun b => b.1 == ch)).map (·.2.2.2)).getD (base.getD ch #[]) := by
  induction bs generalizing base with
  | nil => rfl
  | cons b bs ih =>
      have nd := List.nodup_cons.mp clean
      rw [List.foldl_cons,ih _ nd.2,List.find?_cons,Std.HashMap.getD_insert]
      by_cases same : b.1 = ch
      · have none : bs.find? (fun b => b.1 == ch) = none :=
          List.find?_eq_none.mpr
            (fun z hz => by
              have ne : z.1 ≠ ch := fun eq => nd.1 (List.mem_map.mpr ⟨z,hz,eq.trans same.symm⟩); simp [ne])
        simp [same,none]
      · have diff : (b.1 == ch) = false :=
          Bool.eq_false_iff.mpr (fun h => same (eq_of_beq h))
        simp [diff]

private theorem init_account {env gs s msgs sys w}
    (account : AtCut env s msgs (sortedChannels (receiveTable env gs)).toList sys w)
    : let r : Replay.ReplayState := {state := decodeCut w.σ closedEnv env.c.n sys}
      NetworkAccount w env.c.n sys r r.state.network := by
  obtain ⟨canon,bs,nodes,_,_,queued,valid,initial,pool⟩ := account
  let net (b : BlockResult) := b.2.2.1.toList.filterMap (decodeSlot w.σ closedEnv env.c.n)
  let payload (ss : Array Slot) := channelPayloads w env.c.n ss
  have link (b : BlockResult) (hb : b ∈ bs) := block_links (valid.2 b hb)
  have distinct := (countedKeys valid).nodup_iff.mpr Std.HashMap.nodup_keys
  have state (ch : Channel) : sys.pool.getD ch #[] = ((bs.find? (fun b => b.1 == ch)).map (·.2.2.2)).getD #[] := by
    rw [pool]; simpa only [installPools,Std.HashMap.getD_empty] using installed_channel bs ∅ ch distinct
  have read : (decodeCut w.σ closedEnv env.c.n sys).network = bs.flatMap net := by
    simp [decodeCut,initial,joinedInitial,net,List.filterMap_flatMap]
  have parts (ls : List BlockResult) (unique : (ls.map (·.1)).Nodup) (ok : ∀ b ∈ ls, b ∈ bs) (ch : Channel) :
      contents (ls.flatMap net) ch = payload (((ls.find? (fun b => b.1 == ch)).map (·.2.2.2)).getD #[]) := by
    induction ls with
    | nil => rfl
    | cons b ls ih =>
        have nd := List.nodup_cons.mp unique
        have tl := ih nd.2 (fun z hz => ok z (by simp [hz]))
        have blk
            : net b
              = (payload b.2.2.2).map (fun m => (⟨b.1.1,b.1.2,m⟩ : Model.Envelope)) :=
          (link b (ok b (by simp))).2
        have cat (as ds : Network)
            : contents (as ++ ds) ch = contents as ch ++ contents ds ch := by
          simp [contents,channelNet,List.filter_append]
        have vals : contents (net b) ch = (if b.1 = ch then payload b.2.2.2 else []) := by
          rw [blk]; simp only [contents,channelNet,List.filter_map,List.map_map,Function.comp_def,chOf]
          split <;> simp_all
        rw [List.flatMap_cons,cat,vals,tl,List.find?_cons]
        by_cases same : b.1 = ch
        · have none : ls.find? (fun b => b.1 == ch) = none :=
            List.find?_eq_none.mpr
              (fun z hz => by
                have diff : z.1 ≠ ch := fun eq => nd.1 (List.mem_map.mpr ⟨z,hz,eq.trans same.symm⟩); simp [diff])
          simp [same,none,payload,channelPayloads]
        · have diff : (b.1 == ch) = false :=
            Bool.eq_false_iff.mpr (fun h => same (eq_of_beq h))
          simp [same,diff]
  refine ⟨by simp,?_,by rw [queued];rfl,?_⟩
  · intro ch; change (payload (sys.pool.getD ch #[])).Perm (contents _ ch)
    rw [state,read,parts bs distinct (fun _ => id)]
  · intro ch slot mem; rw [state] at mem
    cases find : bs.find? (fun b => b.1 == ch) with
    | none => rw [find] at mem; simp at mem
    | some b =>
        rw [find] at mem
        exact ((link b (List.mem_of_find?_eq_some find)).1 slot mem).2

namespace Destinations
class Limit where
  n : Nat

def InUniverse (n : Nat) (e : Eff) := ∀ pc dst m,(pc,dst,m) ∈ e.sends → dst < n

local instance [c : Limit] : Frame EM where
  good m := ∀ st d, InUniverse c.n st → InUniverse c.n (m st d).2
  ret _ _ _ h := h
  seq a f st d h := f _ _ d (a st d h)
section
variable [u : Limit]
private theorem send (m : SMsg) (dst : Nat) (h : dst < u.n)
    : Frame.good (sendE m dst) := by
  intro st d old pc j msg mem
  rcases Array.mem_push.mp mem with prev|last
  · exact old pc j msg prev
  · cases last; exact h

private theorem sendTo (m : SMsg) (dst : Tm) : Frame.good (sendAtE m dst u.n) := by
  intro st d old; rw [sendAt_normal]
  have loop (k : Nat) (bound : k ≤ u.n) : InUniverse u.n ((List.range k).foldl (sendStep m dst d) st) := by
    induction k with
    | zero => exact old
    | succ k ih =>
        rw [List.range_succ,List.foldl_append]; simp only [List.foldl_cons,List.foldl_nil,sendStep]
        have prev := ih (by omega)
        split
        · intro pc j msg mem; rcases Array.mem_push.mp mem with h|eq; exact prev _ _ _ h; cases eq; omega
        · exact prev
  exact loop _ (by omega)

private theorem readOnly {α} (x : GM α) : Frame.good (m := EM) (liftM x) := fun _ _ h => h
private theorem guardOnly (g : Tm) : Frame.good (guardE g) := fun _ _ h => h

private theorem branch {α} [Merge α] (c : Tm) (a b : EM α) (ha : Frame.good a)
    (hb : Frame.good b)
    : Frame.good (sif c a b) := by
  intro st d h; rw [sif_cases]; split
  · exact ha st d h
  · exact hb st d h
  · apply hb _ d; exact ha _ d h

private theorem when_ (c : Tm) (a : EM Unit) (ha : Frame.good a)
    : Frame.good (swhen c a) :=
  branch c a _ ha (Frame.ret ())

private theorem discardM {α} (m : EM α) (h : Frame.good m) : Frame.good (discard m) := by
  exact Frame.seq h (fun _ => Frame.ret ())

private theorem nodeLT {k : Nat} (h : k ∈ (⟨u.n⟩ : Ctx).nodes) : k < u.n :=
  List.mem_range.mp h

local macro "dest_step" : tactic =>
  `(tactic| with_reducible first
    | assumption | apply Frame.ret | apply Frame.seq | apply frame_array_mapM | apply frame_list_mapM | apply frame_list_forIn
    | apply frame_map | apply discardM | apply frame_if | apply branch | apply when_ | exact readOnly _ | exact guardOnly _
    | exact sendTo _ _ | apply send <;> (first | assumption | apply nodeLT; assumption | omega)
    | dsimp only | intro _ | split)

private theorem nominate (st : SNode) (self : Nat) (excluded : SSet)
    : Frame.good (Gen.nominateSuccessor ⟨u.n⟩ st self excluded) := by
  unfold Gen.nominateSuccessor;repeat' dest_step

private theorem adv (st : SNode) (self : Nat)
    : Frame.good (Gen.advanceCommit ⟨u.n⟩ st self) := by
  unfold Gen.advanceCommit;repeat' first | with_reducible exact nominate _ _ _ | dest_step

private theorem entries (st : SNode) (self dst : Nat) (k : Tm)
    : Frame.good (Gen.sendEntries ⟨u.n⟩ self st dst k) := by
  unfold Gen.sendEntries
  by_cases outside : dst ≥ u.n
  · simp only [ite_eq_left outside];repeat' dest_step
  · have bound := Nat.lt_of_not_ge outside
    simp only [ite_eq_right outside];repeat' dest_step

private theorem add (st : SNode) (self : Nat) (v : Model.Node.EntryContent)
    : Frame.good (Gen.appendEntry ⟨u.n⟩ self st v) := by
  unfold Gen.appendEntry; repeat' dest_step

private theorem addBatch (st : SNode) (self : Nat) (xs : List Model.Node.AppendEntryInput)
    : Frame.good (Gen.appendBatch ⟨u.n⟩ self st xs) := by
  unfold Gen.appendBatch;repeat' first | with_reducible exact adv _ _ | with_reducible exact add _ _ _ | with_reducible exact entries _ _ _ _ | dest_step

private theorem promote (st : SNode) (self : Nat)
    : Frame.good (Gen.becomePrimary ⟨u.n⟩ self st) := by
  unfold Gen.becomePrimary;repeat' first | with_reducible exact adv _ _ | dest_step

private theorem elect (st : SNode) (self : Nat)
    : Frame.good (Gen.electIfQuorum ⟨u.n⟩ self st) := by
  unfold Gen.electIfQuorum;repeat' first | with_reducible exact promote _ _ | dest_step

private theorem broadcast (st : SNode) (self : Nat) (msg : SMsg)
    : Frame.good (Gen.broadcastToOthers ⟨u.n⟩ self st msg) := by
  unfold Gen.broadcastToOthers;repeat' dest_step

private theorem candidate (st : SNode) (self : Nat)
    : Frame.good (Gen.becomeCandidate ⟨u.n⟩ st self) := by
  unfold Gen.becomeCandidate;repeat' first | with_reducible exact elect _ _ | with_reducible exact broadcast _ _ _ | dest_step

private theorem preVote (st : SNode) (self : Nat)
    : Frame.good (Gen.becomePreVoteCandidate ⟨u.n⟩ st self) := by
  unfold Gen.becomePreVoteCandidate;repeat' first | with_reducible exact candidate _ _ | with_reducible exact broadcast _ _ _ | dest_step

private theorem election (st : SNode) (self : Nat)
    : Frame.good (Gen.startElection ⟨u.n⟩ st self) := by
  unfold Gen.startElection;repeat' first | with_reducible exact preVote _ _ | dest_step

private theorem act (st : SNode) (self : Nat) (input : Model.Node.Input)
    : Frame.good (Gen.act ⟨u.n⟩ self st input) := by
  cases input with
  | append xs => exact addBatch st self xs
  | sendEntries dst k => exact entries st self dst (.int k)
  | nominateSuccessor => exact nominate st self _
  | initAsBackup xs => unfold Gen.act Gen.initAsBackup;repeat' dest_step
  | timeout k =>
      cases k with
      | election => exact election st self
      | checkQuorum => unfold Gen.act Gen.checkQuorum; repeat' dest_step

private theorem rx (st : SNode) (self src : Nat) (msg : SMsg) (valid : src < u.n)
    : Frame.good (Gen.receive ⟨u.n⟩ self src st msg) := by
  have aa (s : SNode) : Frame.good (Gen.handleAppendEntriesRequest ⟨u.n⟩ self src s msg) := by unfold Gen.handleAppendEntriesRequest; repeat' dest_step
  have ar (s : SNode) : Frame.good (Gen.handleAppendEntriesResponse ⟨u.n⟩ self s src msg) := by
    unfold Gen.handleAppendEntriesResponse;repeat' first | with_reducible exact adv _ _ | dest_step
  have vr (s : SNode) : Frame.good (Gen.handleRequestVoteResponse ⟨u.n⟩ self s src msg) := by
    unfold Gen.handleRequestVoteResponse;repeat' first | with_reducible exact elect _ _ | dest_step
  have pr (s : SNode) : Frame.good (Gen.handleRequestPreVoteResponse ⟨u.n⟩ self s src msg) := by
    unfold Gen.handleRequestPreVoteResponse;repeat' first | with_reducible exact candidate _ _ | dest_step
  have proposal (s : SNode) (t : Tm) : Frame.good (Gen.handleProposeRequestVoteRequest ⟨u.n⟩ s self t) := by
    unfold Gen.handleProposeRequestVoteRequest;repeat' first | with_reducible exact candidate _ _ | dest_step
  have vote (s : SNode) : Frame.good (Gen.handleRequestVoteRequest ⟨u.n⟩ s src msg) := by unfold Gen.handleRequestVoteRequest; repeat' dest_step
  have pv (s : SNode) : Frame.good (Gen.handleRequestPreVoteRequest ⟨u.n⟩ s src msg) := by unfold Gen.handleRequestPreVoteRequest; repeat' dest_step
  unfold Gen.receive
  repeat' first | with_reducible exact aa _ | with_reducible exact ar _ | with_reducible exact vr _ | with_reducible exact pr _
                | with_reducible exact proposal _ _ | with_reducible exact vote _ | with_reducible exact pv _ | dest_step
end
theorem act_targets (env : Env) (self : Nat) (st : SNode) (i : Model.Node.Input) (d : Nat)
    : InUniverse env.c.n (Gen.act env.c self st i {} d).2 := by
  letI : Limit := ⟨env.c.n⟩; exact act st self i {} d (by simp [InUniverse])

theorem receive_targets (env : Env) (self src : Nat) (st : SNode) (msg : SMsg) (d : Nat)
    (valid : src < env.c.n)
    : InUniverse env.c.n (Gen.receive env.c self src st msg {} d).2 := by
  letI : Limit := ⟨env.c.n⟩; exact rx st self src msg valid {} d (by simp [InUniverse])
end Destinations

def TableRel (w : InputWorld) (n : Nat) (sys : Sys) (r : Replay.ReplayState) :=
  ∃ f : Nat → Model.Node.NodeState,
    r.state.nodes = (List.range n).map (fun i => (i,f i))
    ∧ ∀ i < n, NodeStateEqOn n (decodeNode w.σ closedEnv n sys.nodes[i]!) (f i)

private theorem table_lookup {n} (f : Nat → Model.Node.NodeState) (self : Nat)
    (legal : self < n)
    : CCF.MultiNodeTransitionSystem.nodeState
        ({nodes := (List.range n).map (fun i => (i,f i))} : Model.State) self
      = some (f self) := by
  unfold CCF.MultiNodeTransitionSystem.nodeState
  rw [List.find?_map];simp [Function.comp_def]
  exact ⟨self,⟨rfl,legal,fun j lt => Nat.ne_of_lt lt⟩,rfl⟩

private def replaceState (nodes : List (Nat × Model.Node.NodeState)) (self : Nat)
    (s : Model.Node.NodeState) :=
  nodes.map (fun p => if p.1 == self then (self,s) else p)

private theorem table_replace {w n sys r} (before : TableRel w n sys r) {self}
    (_hd : self < n) {after s sym}
    (actual : NodeStateEqOn n (decodeNode w.σ closedEnv n after.nodes[self]!) sym)
    (same : ∀ i < n,i ≠ self → after.nodes[i]! = sys.nodes[i]!) (u : Replay.ReplayState)
    (frame : u.state.nodes = replaceState r.state.nodes self s)
    (eq : NodeStateEqOn n sym s)
    : TableRel w n after u := by
  obtain ⟨f,order,old⟩ := before
  let g (i : Nat) := if i = self then s else f i
  refine ⟨g,?_,?_⟩
  · rw [frame,replaceState,order,List.map_map]
    apply List.map_congr_left; intro i _; by_cases h : i = self <;> simp [g,h]
  · intro i hi; by_cases here : i = self
    · subst i; exact (by simpa [g] using actual.trans eq)
    · rw [same i hi here]; simpa [g,here] using old i hi

private theorem restrict_lookup {n : Nat} {a b : Model.State}
    (eq : restrictedNodes n a = restrictedNodes n b) (i : Nat)
    : (a.nodes.lookup i).map (restrictNode n)
      = (b.nodes.lookup i).map (restrictNode n) := by
  have f (xs : List (Nat × Model.Node.NodeState)) : ((xs.map (fun v => (v.1,restrictNode n v.2))).lookup i) =
      (xs.lookup i).map (restrictNode n) := by
    induction xs with
    | nil => rfl
    | cons hd xs ih =>
        cases hd with
        | mk k s => cases eq : i == k <;> simp [List.lookup,eq,ih]
  exact (f a.nodes).symm.trans
    ((congrArg (fun ns : List (Nat × Model.Node.NodeState) => ns.lookup i) eq).trans
      (f b.nodes))

private theorem message_ext {n : Nat} {a b : Model.State}
    (eq : restrictedNodes n a = restrictedNodes n b) (msg : Model.Envelope)
    : messageCheck a msg = messageCheck b msg := by
  let term (s : Model.Node.NodeState) := s.currentTerm
  have terms (i : Nat) : (a.nodes.lookup i).map term = (b.nodes.lookup i).map term := by
    have v := congrArg (fun o : Option Model.Node.NodeState => o.map term) (restrict_lookup eq i)
    simpa only [Option.map_map,Function.comp_def,term,restrictNode] using v
  have sa := terms msg.source
  have ta := terms msg.target
  unfold messageCheck InitInvariant.checkMessage
  cases l : a.nodes.lookup msg.source <;> cases r : b.nodes.lookup msg.source <;> rw [l,r] at sa
  all_goals first | contradiction | rfl | skip
  rename_i sender sender'
  have termEq := Option.some.inj sa
  change sender.currentTerm = sender'.currentTerm at termEq
  simp only [termEq]
  cases msg.payload <;> try rfl
  rename_i request
  cases t : a.nodes.lookup msg.target <;> cases u : b.nodes.lookup msg.target <;> rw [t,u] at ta
  all_goals first | contradiction | rfl | skip
  rename_i x y
  have v := Option.some.inj ta
  change x.currentTerm = y.currentTerm at v
  simp only [Option.any_some,v]

private theorem committed_ext {n : Nat} {a b : Model.State}
    (eq : restrictedNodes n a = restrictedNodes n b) (xs : List Model.Node.Entry)
    : Model.committedPrefixOf a xs = Model.committedPrefixOf b xs := by
  have v := congrArg (fun ns => Model.committedPrefixOf ({nodes := ns} : Model.State) xs) eq
  simp only [Model.committedPrefixOf,restrictedNodes,List.any_map,Function.comp_def,restrictNode] at v
  exact v

private theorem local_run_effects {h : Replay.Header} {r : Replay.ReplayState}
    {self input name} {before after : Model.Node.NodeState} {out}
    (enabled : ConcreteGate r.state.nodes input)
    (look : CCF.MultiNodeTransitionSystem.nodeState r.state self = some before)
    (step : Model.Node.act (.record self) self before input {} = some (after,out))
    : r.run h (.local self input) name
      = .ok
          {
            state :=
              {
                nodes := replaceState r.state.nodes self after,
                network := r.state.network ++ out.outgoing
              },
            queued := r.queued ++ out.outgoing
          } := by
  have ef : effects r.state.nodes self (.internal input) = some (replaceState r.state.nodes self after,out.outgoing) := by
    unfold effects
    rw [show CCF.MultiNodeTransitionSystem.nodeState ({nodes := r.state.nodes} : Model.State) self = _ from look]
    change (Model.Node.act (.record self) self before input {} >>= fun v => pure _) = _
    rw [step]; rfl
  have run : localEffects r.state.nodes self input = some (replaceState r.state.nodes self after,out.outgoing) := by
    cases input <;> first | exact ef | skip
    rename_i xs
    change Model.committedPrefixOf {nodes := r.state.nodes} xs = true at enabled
    simpa only [localEffects,enabled,ite_true] using ef
  unfold Replay.ReplayState.run
  rw [network_local,run]; simp [Pure.pure,Except.pure]

theorem localStep_state (spec : NodeModelSpecs) (env : Env) (sys : Sys)
    (r : Replay.ReplayState) (w : InputWorld) (fields : StateFields w env.c.n sys)
    (table : TableRel w env.c.n sys r) (reported : List Model.Envelope)
    (net : NetworkAccount w env.c.n sys r reported)
    (n : env.header.declared.length = env.c.n) (self : Nat) (hs : self < env.c.n)
    (name : String) (id : env.header.nodeId name = .ok self) (i : Model.Node.Input)
    (o : Replay.Origin) (ir : Program) (within : InputWithin env.c.n i)
    (ok : Accepts (executeLocal env sys self i ir 0).2 w.σ)
    : let result := (executeLocal env sys self i ir 0).1
      ∃ (next : Replay.ReplayState) (sent : List Model.Envelope),
        Replay.runInstruction env.header r (.action (.local name i) o) = .ok next
        ∧ TableRel w env.c.n result next
        ∧ NetworkAccount w env.c.n result next reported
        ∧ next.queued = r.queued ++ sent
        ∧ (∀ x ∈ sent, x.source = self ∧ x.target < env.c.n)
        ∧ result.initial = sys.initial
        ∧ result.initialSlots = sys.initialSlots
        ∧ result.canonBases = sys.canonBases := by
  let rs := {r with state.nodes := currentNodes w env sys}
  have op := localStep_spec spec w env sys rs fields n self hs name id rfl i o ir within
  have accept := (op.2.2.1.1 ok).2
  rw [local_checks_skip env.header rs name self id i (n ▸ within) o] at accept
  obtain ⟨gate,step⟩ := (local_run_iff env sys w rs self hs rfl i _).1 accept
  obtain ⟨f,order,same⟩ := table
  have chk : ConcreteGate r.state.nodes i := by
    cases i <;> first | trivial | skip
    have equiv := current_restricted w env sys r.state order same
    rename_i xs
    change Model.committedPrefixOf r.state xs = true
    exact (committed_ext equiv xs).symm.trans gate
  obtain ⟨L,enc⟩ := fields.2.1 self hs
  have transfer := spec.step_congr (L := L) (.internal i) hs (nodeEnc_within enc) (same self hs) within
  cases symbolic : concreteAct env w sys self i with
  | none => rw [symbolic] at step; contradiction
  | some pair =>
      obtain ⟨s',out⟩ := pair
      change Option.Rel _ (concreteAct env w sys self i) (Model.Node.act (.record self) self (f self) i {}) at transfer
      rw [symbolic] at transfer
      cases concrete : Model.Node.act (.record self) self (f self) i {} with
      | none => rw [concrete] at transfer;cases transfer
      | some res =>
          rcases res with ⟨s'',out'⟩
          rw [concrete] at transfer
          obtain ⟨nodesEq,outs⟩ := Option.rel_some_some.mp transfer
          have look
              : CCF.MultiNodeTransitionSystem.nodeState r.state self = some (f self) := by
            change CCF.MultiNodeTransitionSystem.nodeState ({nodes := r.state.nodes} : Model.State) self = _;rw [order];exact table_lookup f self hs
          have ref :=
            local_run_effects (h := env.header) (name := (Replay.Step.local name i).name)
              chk look concrete
          let next : Replay.ReplayState :=
            {
              state :=
                {
                  nodes := replaceState r.state.nodes self s'',
                  network := r.state.network ++ out'.outgoing
                },
              queued := r.queued ++ out'.outgoing
            }
          have ⟨resultEq,msgs⟩ := op.2.2.2.2 _ _ symbolic
          have run :=
            congrArg (fun z : (Unit × Sys) × Program => (z.1.2,z.2))
              (local_eq env sys self i within ir)
          change executeLocal env sys self i ir 0 = executeNode env sys self (fun st => Gen.act env.c self st i) (Replay.Step.local "" i).name (emitLocal env sys i ir 0).2 0 at run
          rw [runStep_eq] at run
          have samePool : (executeLocal env sys self i ir 0).1.pool = sys.pool :=
            congrArg (fun z : Machine => z.1.pool) run
          have owner := Sender.step_owner self (f self) (.internal i) concrete
          refine ⟨
            next,
            out'.outgoing,?_,
            table_replace ⟨f,order,same⟩ hs resultEq op.2.2.2.1 next rfl nodesEq,
            net.enqueued _ _ out'.outgoing samePool (outs ▸ msgs) rfl rfl,
            rfl,?_,?_,?_,?_
          ⟩
          · rw [local_checks_skip env.header r name self id i (n ▸ within) o]; exact ref
          · intro x hx; refine ⟨owner x hx,?_⟩
            have ⟨bound,model⟩ := spec.act i hs within enc
            have sends := (model.success _ _ symbolic).2
            have mem
                : (x.target,x.payload)
                  ∈ decodeSends w.σ closedEnv env.c.n
                      (Gen.act env.c self sys.nodes[self]! i {} 0).2.sends := by
              rw [sends,outs]; exact List.mem_map.mpr ⟨x,hx,rfl⟩
            obtain ⟨⟨pc,d,m⟩,hmem,eq⟩ := List.mem_filterMap.mp mem
            change (if (pc.eval w.σ closedEnv).b then some (d,decodeMessage w.σ closedEnv env.c.n m) else none) = some (x.target,x.payload) at eq
            split at eq <;> try contradiction
            exact (Prod.mk.inj (Option.some.inj eq)).1
            ▸ Destinations.act_targets env self sys.nodes[self]! i 0 pc d m
                (Array.mem_toList_iff.mp hmem)
          · exact congrArg (fun z : Machine => z.1.initial) run
          · exact congrArg (fun z : Machine => z.1.initialSlots) run
          · exact congrArg (fun z : Machine => z.1.canonBases) run

private theorem run_received {h : Replay.Header} {r : Replay.ReplayState}
    (e : Model.Envelope) (present : e ∈ r.state.network)
    {state after : Model.Node.NodeState} {out}
    (lookup : CCF.MultiNodeTransitionSystem.nodeState r.state e.target = some state)
    (step
      : Model.Node.receive (.record e.target) e.target e.source state e.payload {}
        = some (after,out))
    : r.run h (.deliver e) "receive"
      = .ok
          {
            state :=
              {
                nodes := replaceState r.state.nodes e.target after,
                network := r.state.network.erase e ++ out.outgoing
              },
            queued := r.queued ++ out.outgoing
          } := by
  have ef : effects r.state.nodes e.target (.receive e.source e.payload) = some (replaceState r.state.nodes e.target after,out.outgoing) := by
    unfold effects
    rw [show CCF.MultiNodeTransitionSystem.nodeState ({nodes := r.state.nodes} : Model.State) e.target = _ from lookup]
    change (Model.Node.receive (.record e.target) e.target e.source state e.payload {} >>= fun a => pure _) = _
    rw [step]; rfl
  unfold Replay.ReplayState.run
  rw [network_deliver h r.state e present,ef]
  have length := List.length_erase_of_mem present
  simp [Pure.pure,Except.pure,← length]

private theorem received_bound {env : Env} {w : InputWorld} {sys : Sys} {self src}
    {m : SMsg} (hs : self < env.c.n) (srcN : src < env.c.n) {L}
    (st : NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n L sys.nodes[self]!)
    (msg : MsgEnc w.I emptySlots 0 w.σ closedEnv env.c.n L m) (spec : NodeModelSpecs)
    {after out}
    (step
      : concreteReceive w env sys src self (decodeMessage w.σ closedEnv env.c.n m)
        = some (after,out))
    : ∀ x ∈ out.outgoing, x.target < env.c.n := by
  obtain ⟨_,sim⟩ := spec.receive hs srcN st msg
  have sends := (sim.success _ _ step).2
  intro x mem
  have found : (x.target,x.payload) ∈ decodeSends w.σ closedEnv env.c.n (Gen.receive env.c self src sys.nodes[self]! m {} 0).2.sends := by
    rw [sends]; exact List.mem_map.mpr ⟨x,mem,rfl⟩
  obtain ⟨⟨pc,d,z⟩,member,eq⟩ := List.mem_filterMap.mp found
  change (if (pc.eval w.σ closedEnv).b then some (d,decodeMessage w.σ closedEnv env.c.n z) else none) = some (x.target,x.payload) at eq
  split at eq <;> try contradiction
  exact (Prod.mk.inj (Option.some.inj eq)).1
  ▸ Destinations.receive_targets env self src sys.nodes[self]! m 0 srcN pc d z
      (Array.mem_toList_iff.mp member)

theorem deliver_state (spec : NodeModelSpecs) (inv : InvariantSpecs) (env : Env)
    (sys : Sys) (r : Replay.ReplayState) (src dst : Nat) (hs : src < env.c.n)
    (hd : dst < env.c.n) (source target : String) (p : Replay.Packet) (o : Replay.Origin)
    (ids : env.header.nodeId source = .ok src) (idt : env.header.nodeId target = .ok dst)
    (w : InputWorld) (typed : StateFields w env.c.n sys)
    (table : TableRel w env.c.n sys r) (reported : List Model.Envelope)
    (net : NetworkAccount w env.c.n sys r reported) (empty : r.queued = []) (ir : Program)
    (cut : Model.State)
    (cutNodesAgree
      : cut.nodes = cutNodes w.σ closedEnv env.c.n (fun i => sys.initial[i]!.1))
    (initial
      : ∀ i < env.c.n,
          NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L sys.initial[i]!.1)
    (covers
      : w.Covers (choice (channelCandidates (sys.pool.getD (src,dst) #[]) p).size ir 0).2)
    (accept : Accepts (executeDelivery env sys src dst p ir 0).2 w.σ)
    : let result := (executeDelivery env sys src dst p ir 0).1
      ∃ (next : Replay.ReplayState) (x : Model.Envelope),
        selectWire r src dst p = .ok x
        ∧ Replay.runInstruction env.header r (.action (.receive source target p) o)
          = .ok next
        ∧ TableRel w env.c.n result next
        ∧ NetworkAccount w env.c.n result next (reported.erase x)
        ∧ StateFields w env.c.n result
        ∧ (∀ e ∈ next.queued, e.source = dst ∧ e.target < env.c.n)
        ∧ result.initial = sys.initial
        ∧ result.initialSlots = sys.initialSlots
        ∧ result.canonBases = sys.canonBases := by
  let input := sys.pool.getD (src,dst) #[]
  let cs := channelCandidates input p
  let sel := (choice cs.size ir 0).1
  let q := (choice cs.size ir 0).2
  let m := rebuildMessage env.c cs sel p 0
  let post := slotScan cs sel p m input q 0
  let cutIR := (checkDeliveryCut env.cfg.invariant src dst (fun i => sys.initial[i]!.1) post.1.2 m post.2 0).2
  let middle := {sys with pool := sys.pool.insert (src,dst) post.1.1}
  let normalized := {r with state.nodes := currentNodes w env sys}
  have account : ChannelRep w env.c.n src dst normalized input := by
    have same : reported.Perm normalized.state.network := by simpa [normalized,empty] using net.network
    exact (net.pool (src,dst)).trans ((same.filter (fun x => chOf x == (src,dst))).map (·.payload))
  have slot := net.slots (src,dst)
  have h := deliver_sound spec inv w env sys src dst hs hd source target p ids idt o normalized rfl typed cut cutNodesAgree initial ir account slot covers accept
  obtain ⟨_,ok,other,hother,_,_,chosen,_⟩ := h
  have nonempty : 0 < cs.size := Nat.zero_lt_of_lt hother
  have nz : cs.isEmpty = false := Bool.eq_false_iff.mpr (fun z => by
    have size := congrArg Array.size (Array.isEmpty_iff.mp z); change cs.size = 0 at size;omega)
  obtain ⟨j,hj,ev,ws,_,_⟩ := choice_actual w cs.size nonempty ir covers
  have run : executeDelivery env sys src dst p ir 0 = executeNode env middle dst (fun st => Gen.receive env.c dst src st m) "receive" cutIR 0 :=
    run_delivery_stages env sys src dst p ir nz
  have sat := accept;rw [run] at sat
  have before : Accepts cutIR w.σ := by rw [runStep_eq] at sat;exact ((require_accepts_iff ..).1 sat).1
  have scan : Accepts post.2 w.σ := cut_before env.cfg.invariant src dst _ post.1.2 m post.2 w.σ before
  obtain ⟨_,gates,all⟩ := scan_accepts (w := w) cs sel p m input q scan
  have select := (deliveryGuards_iff w input normalized slot account p sel j hj ws ev).1 ⟨gates,all⟩
  have x := decodeMessage w.σ closedEnv env.c.n cs[j].1.msg
  have wire := ((selectWire_iff ..).1 select.2).2.1.2.2
  have reps (a : Slot × Nat) (mem : a ∈ cs) : SlotRep w env.c.n a.1 := slot _ (Array.fst_mem_of_mem_zipIdx (Array.mem_filter.mp mem).1)
  obtain ⟨⟨L,enc⟩,read⟩ := rebuildMessage_spec spec w cs sel p j hj reps ws ev wire
  let envl : Model.Envelope := ⟨src,dst,decodeMessage w.σ closedEnv env.c.n m⟩
  have both : selectWire r src dst p = .ok envl := by
    apply (selectWire_iff ..).2
    have facts := (selectWire_iff ..).1 select.2
    simpa only [envl,show decodeMessage w.σ closedEnv env.c.n m = _ from read,normalized] using facts
  have inNet := ((selectWire_iff ..).1 both).1
  obtain ⟨k,node⟩ := typed.2.1 dst hd
  let bound := max k L
  have st := nodeEnc_widen node (Nat.le_max_left k L)
  have msg := msgEnc_widen enc (Nat.le_max_right k L)
  obtain ⟨lim,step⟩ := spec.receive hd hs st msg
  have effect := runStep_spec env middle dst (fun s => Gen.receive env.c dst src s m) "receive" cutIR w hd typed _ step
  have enabled := (effect.2.2.1.1 sat).2
  change (concreteReceive w env sys src dst envl.payload).isSome = true at enabled
  cases executed : concreteReceive w env sys src dst envl.payload with
  | none => rw [executed] at enabled;contradiction
  | some pair =>
      rcases pair with ⟨s',out⟩
      obtain ⟨f,order,related⟩ := table
      have cong :=
        spec.step_congr (L := bound) (.receive src envl.payload) hd (nodeEnc_within st)
          (related dst hd) ⟨hs,msgEnc_within msg⟩
      change Option.Rel _ (concreteReceive w env sys src dst envl.payload) (Model.Node.receive (.record dst) dst src (f dst) envl.payload {}) at cong
      rw [executed] at cong
      cases actual : Model.Node.receive (.record dst) dst src (f dst) envl.payload {} with
      | none => rw [actual] at cong;cases cong
      | some res =>
          rcases res with ⟨s'',out'⟩; rw [actual] at cong
          obtain ⟨eq,outs⟩ := Option.rel_some_some.mp cong
          have here
              : CCF.MultiNodeTransitionSystem.nodeState r.state dst = some (f dst) := by
            change CCF.MultiNodeTransitionSystem.nodeState ({nodes := r.state.nodes} : Model.State) dst = _;rw [order];exact table_lookup f dst hd
          let next : Replay.ReplayState :=
            {
              state :=
                {
                  nodes := replaceState r.state.nodes dst s'',
                  network := r.state.network.erase envl ++ out'.outgoing
                },
              queued := out'.outgoing
            }
          have nextRun
              : Replay.runInstruction env.header r (.action (.receive source target p) o)
                = .ok next := by
            simp only [Replay.runInstruction,ids,idt,Bind.bind,Except.bind,show Replay.selectPacket r src dst p = .ok envl from both]
            simpa only [empty,List.nil_append,next] using (run_received (h := env.header) envl inNet here actual)
          let result :=
            (executeNode env middle dst (fun st => Gen.receive env.c dst src st m)
              "receive" cutIR 0).1
          have messages
              : decodeSends w.σ closedEnv env.c.n result.queued
                = decodeSends w.σ closedEnv env.c.n middle.queued
                  ++ out.outgoing.map (fun x => (x.target,x.payload)) :=
            (effect.2.2.2.1 _ _ executed).2
          have delta : SlotChange w input post.1.1 cs[j].2 true :=
            slotScan_changes w input p m hj ws ev (fun s hs => (slot s hs).1) q
          have location :=
            Array.mem_zipIdx' (Array.mem_filter.mp (Array.getElem_mem (xs := cs) hj)).1
          have hi : cs[j].2 < input.size := location.1
          have equals : cs[j].1 = input[cs[j].2] := location.2
          have alive :=
            ((slotReady_spec (reps cs[j] (Array.getElem_mem ..)) p
                (Bool.and_eq_true_iff.mp
                  (Array.mem_filter.mp (Array.getElem_mem (xs := cs) hj)).2).1).2.1
              select.1).1
          rw [run]
          refine ⟨
            next,
            envl,
            both,
            nextRun,
            table_replace ⟨f,order,related⟩ hd (effect.2.2.2.1 _ _ executed).1
              effect.2.2.2.2.1 next rfl eq,?_,
            effect.2.1,?_,
            effect.2.2.2.2.2.2.1,
            effect.2.2.2.2.2.2.2,?_
          ⟩
          · apply NetworkAccount.delivered (w := w) (n := env.c.n) net _ next envl
              out'.outgoing empty inNet rfl rfl _ post.1.1 cs[j].2 hi effect.2.2.2.2.2.1
              delta
            · exact equals ▸ alive
            · change decodeMessage w.σ closedEnv env.c.n input[cs[j].2].msg = decodeMessage w.σ closedEnv env.c.n m; rw [← equals]; exact read.symm
            · have queue0 : decodeSends w.σ closedEnv env.c.n middle.queued = [] := by
                simpa [empty] using net.queue
              change decodeSends w.σ closedEnv env.c.n result.queued = out'.outgoing.map _
              rw [messages,queue0,List.nil_append,
                show out.outgoing = out'.outgoing from outs]
          · intro e he
            exact ⟨Sender.step_owner dst (f dst) (.receive src envl.payload) actual e he,received_bound hd hs st msg spec executed e (outs ▸ he)⟩
          · rw [runStep_eq]

private theorem source_ext {n : Nat} {a b : Replay.ReplayState}
    (eq : restrictedNodes n a.state = restrictedNodes n b.state) (k v : Nat)
    (xs : List Model.Node.Entry)
    : CorrectSource a k v xs → CorrectSource b k v xs := by
  have f (r : Replay.ReplayState) :
      ((restrictedNodes n r.state).find? (fun p => sourceReady k v p.2)).map (fun p => p.2.log.take k) =
        (r.state.nodes.find? (fun p => sourceReady k v p.2)).map (fun p => p.2.log.take k) := by
    rw [restrictedNodes,List.find?_map,Option.map_map];rfl
  rintro ⟨pair,found,rfl⟩
  have common := (f a).symm.trans ((congrArg (fun ns : Nodes => (ns.find? (fun p => sourceReady k v p.2)).map (fun p => p.2.log.take k)) eq).trans (f b))
  rw [found] at common
  cases pick : b.state.nodes.find? (fun p => sourceReady k v p.2) with
  | none => rw [pick] at common; contradiction
  | some chosen => rw [pick] at common; exact ⟨chosen,pick,Option.some.inj common⟩

def Origins (w : InputWorld) (n : Nat) (sys : Sys) :=
  (∀ i < n,num w.σ closedEnv sys.nodes[i]!.log.off = 0)
  ∧ ∀ a ∈ sys.queued,WireOrigin w a.2.2

private theorem node_origins_step (w : InputWorld) (n : Nat) (sys : Sys) (self : Nat)
    (next : SNode) (eff : Eff) (before : Origins w n sys) (size : sys.nodes.size = n)
    (zero : num w.σ closedEnv next.log.off = 0)
    (coords : ∀ a ∈ eff.sends,WireOrigin w a.2.2)
    : Origins w n
        {
          sys with
            nodes := sys.nodes.set! self next,queued := sys.queued ++ eff.sends
        } := by
  constructor
  · intro j hj
    have v : j < sys.nodes.size := size ▸ hj
    change num w.σ closedEnv (sys.nodes.set! self next)[j]!.log.off = 0
    rw [Array.set!_eq_setIfInBounds,getElem!_pos (sys.nodes.setIfInBounds self next) j (by simp [v]),Array.getElem_setIfInBounds v]
    split
    · exact zero
    · simpa only [getElem!_pos sys.nodes j v] using before.1 j hj
  · intro a ha; exact (Array.mem_append.mp ha).elim (before.2 a) (coords a)

theorem localStep_origins (spec : NodeModelSpecs) (env : Env) (sys : Sys) (w : InputWorld)
    (self : Nat) (hs : self < env.c.n) (orig : Origins w env.c.n sys)
    (size : sys.nodes.size = env.c.n) (i : Model.Node.Input) (ir : Program)
    (within : InputWithin env.c.n i)
    : Origins w env.c.n (executeLocal env sys self i ir 0).1 := by
  have eq := congrArg (fun z : (Unit × Sys) × Program => (z.1.2,z.2)) (local_eq env sys self i within ir)
  change executeLocal env sys self i ir 0 = executeNode env sys self (fun st => Gen.act env.c self st i) (Replay.Step.local "" i).name (emitLocal env sys i ir 0).2 0 at eq
  rw [eq,runStep_eq]
  obtain ⟨zero,packets⟩ := spec.act_coordinates w.σ closedEnv 0 env.c sys.nodes[self]! self i (orig.1 self hs)
  exact node_origins_step w _ sys self _ _ orig size zero (fun (pc,d,m) mem => packets pc d m mem)

theorem deliver_origins (spec : NodeModelSpecs) (env : Env) (sys : Sys) (w : InputWorld)
    (src dst : Nat) (hd : dst < env.c.n) (orig : Origins w env.c.n sys)
    (size : sys.nodes.size = env.c.n) (p : Replay.Packet) (ir : Program)
    (accept : Accepts (executeDelivery env sys src dst p ir 0).2 w.σ)
    : Origins w env.c.n (executeDelivery env sys src dst p ir 0).1 := by
  let input := sys.pool.getD (src,dst) #[]
  let cs := channelCandidates input p
  by_cases empty : cs.isEmpty = true
  · have eq : executeDelivery env sys src dst p ir 0 = (sys,(falsify "no pending packet" ir 0).2) := by
      change (fun z : (Unit × Sys) × Program => (z.1.2,z.2)) (Gen.deliver src dst p env sys ir 0) = _
      rw [deliverStage_eq]
      have sysRead {α} (k : Sys → Gen.DM α) : ((getThe Sys : Gen.DM Sys) >>= k) env sys ir 0 = k sys env sys ir 0 := rfl
      simp only [deliverStage,run_read,sysRead,show (channelCandidates (sys.pool.getD (src,dst) #[]) p).isEmpty = true from empty,ite_true];rfl
    rw [eq] at accept; exact ((falsify_program ir _).2 accept.1).elim
  · let sel := (choice cs.size ir 0).1; let q := (choice cs.size ir 0).2
    let m := rebuildMessage env.c cs sel p 0; let post := slotScan cs sel p m input q 0
    let middle := {sys with pool := sys.pool.insert (src,dst) post.1.1}
    rw [run_delivery_stages env sys src dst p ir (Bool.eq_false_iff.mpr empty),runStep_eq]
    have coords := spec.receive_coordinates w.σ closedEnv 0 env.c sys.nodes[dst]! dst src m (orig.1 dst hd)
    exact node_origins_step w _ middle dst _ _ orig size coords.1 (fun (pc,d,m) mem => coords.2 pc d m mem)

private theorem chosen_origin (w : InputWorld) (env : Env) (sys : Sys)
    (fields : StateFields w env.c.n sys) (orig : Origins w env.c.n sys) (k v : Nat) {self}
    (hd : self < env.c.n) (ir : Program)
    (covers : k ≠ 0 → w.Covers (choice sys.nodes.size ir 0).2)
    : num w.σ closedEnv (chooseBackup env sys k v ir 0).1.off = 0 := by
  cases k with
  | zero => rfl
  | succ k =>
      let sel := (choice sys.nodes.size ir 0).1
      have nonempty : 0 < sys.nodes.size := fields.1 ▸ Nat.zero_lt_of_lt hd
      obtain ⟨j,hj,ev,wf,_,_⟩ :=
        choice_actual w sys.nodes.size nonempty ir (covers (by omega))
      let vals : Array SList := sys.nodes.map (fun s => s.log.take (.int (k+1)) 0)
      have ix : j < vals.size := by simpa [vals] using hj
      have each (a : SList) (mem : a ∈ vals) : num w.σ closedEnv a.off = 0 := by
        obtain ⟨s,hs,rfl⟩ := Array.mem_map.mp mem
        obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem hs
        change num w.σ closedEnv sys.nodes[i].log.off = 0
        simpa only [getElem!_pos sys.nodes i hi] using orig.1 i (fields.1 ▸ hi)
      have read :=
        mux_spec vals sel 0 ix (fun a => num w.σ closedEnv a.off = 0) (fun _ => ()) each
          (by
            intro i hi a wa; constructor
            · change num w.σ closedEnv (Merge.merge (eqK sel i 0) vals[i].off a.off 0) = 0
              simp only [num,eval_mergeTm]; split <;> first | exact wa | exact each _ (Array.getElem_mem ..)
            · split <;> rfl)
      change num w.σ closedEnv (chosenLog sys.nodes sel (k+1) 0).off = 0
      have eq : chosenLog sys.nodes sel (k + 1) 0 = chooseValue vals sel 0 := by
        simp [chosenLog,vals,chooseValue,reader_arrayMap]
      rw [eq]; exact read.1

theorem initFrom_state (spec : NodeModelSpecs) (env : Env) (sys : Sys)
    (r : Replay.ReplayState) (w : InputWorld) (fields : StateFields w env.c.n sys)
    (table : TableRel w env.c.n sys r) (reported : List Model.Envelope)
    (net : NetworkAccount w env.c.n sys r reported) (orig : Origins w env.c.n sys)
    (self k v : Nat) (hs : self < env.c.n) (name : String)
    (id : env.header.nodeId name = .ok self) (o : Replay.Origin) (ir : Program)
    (covers : k ≠ 0 → w.Covers (choice sys.nodes.size ir 0).2)
    (ok : Accepts (executeInit env sys self k v ir 0).2 w.σ)
    : let result := (executeInit env sys self k v ir 0).1
      ∃ next : Replay.ReplayState,
        Replay.runInstruction env.header r (.action (.initAsBackup name k v) o) = .ok next
        ∧ TableRel w env.c.n result next
        ∧ NetworkAccount w env.c.n result next reported
        ∧ StateFields w env.c.n result
        ∧ Origins w env.c.n result
        ∧ next.queued = r.queued
        ∧ result.initial = sys.initial
        ∧ result.initialSlots = sys.initialSlots
        ∧ result.canonBases = sys.canonBases := by
  let norm : Replay.ReplayState := {r with state.nodes := currentNodes w env sys}
  let l := (chooseBackup env sys k v ir 0).1; let pre := (chooseBackup env sys k v ir 0).2
  have choice := backupChoice_spec spec env sys w fields norm rfl hs k v ir covers
  have accepted := ok; rw [executeInit_eq] at accepted
  obtain ⟨L,st⟩ := fields.2.1 self hs
  let limit := max L (num w.σ closedEnv l.len).toNat
  have le : num w.σ closedEnv l.len ≤ limit := by dsimp [limit];omega
  have step := spec.initAsBackup st choice.1 (Nat.le_max_left L _) le
  have run := runStep_spec env sys self (fun st => Gen.initAsBackup st l) "initAsBackup" pre w hs fields _ step
  have ⟨before,enabled⟩ := run.2.2.1.1 accepted
  have selected := choice.2.2.2 ((choice.2.2.1.1 before).2)
  obtain ⟨f,order,rel⟩ := table
  have eq := current_restricted w env sys r.state order rel
  obtain ⟨src,first,snapshotEq⟩ := source_ext (a := norm) (b := r) eq k v _ selected
  let xs := decodeLog w.σ closedEnv env.c.n l
  have within : InputWithin env.c.n (.initAsBackup xs) := fun e he => log_entries_within env.c.n l e he
  have congr := spec.step_congr (L := L) (.internal (.initAsBackup xs)) hs (nodeEnc_within st) (rel self hs) within
  cases sym
        : Model.Node.initAsBackup (decodeNode w.σ closedEnv env.c.n sys.nodes[self]!) xs
            {} with
  | none =>
      change (Model.Node.initAsBackup _ xs {}).isSome = true at enabled
      rw [sym] at enabled; contradiction
  | some out =>
      rcases out with ⟨z,out⟩
      change Option.Rel _ (Model.Node.initAsBackup _ xs {}) (Model.Node.initAsBackup (f self) xs {}) at congr
      rw [sym] at congr
      cases concrete : Model.Node.initAsBackup (f self) xs {} with
      | none => rw [concrete] at congr; cases congr
      | some res =>
          rcases res with ⟨s,out'⟩; rw [concrete] at congr
          obtain ⟨eq',outs⟩ := Option.rel_some_some.mp congr
          have noOut : out'.outgoing = [] := by
            unfold Model.Node.initAsBackup at concrete
            simp only [guard] at concrete; split at concrete
            · cases concrete; rfl
            · contradiction
          have sourceOK : sourceReady k v src.2 = true :=
            List.find?_some
              (p := fun p : Nat × Model.Node.NodeState => sourceReady k v p.2) first
          have precheck :=
            prefix_of_source (s := r.state) (List.mem_of_find?_eq_some first) sourceOK
          have look
              : CCF.MultiNodeTransitionSystem.nodeState r.state self = some (f self) := by
            change CCF.MultiNodeTransitionSystem.nodeState ({nodes := r.state.nodes} : Model.State) self = _;rw [order];exact table_lookup f self hs
          let next : Replay.ReplayState :=
            {r with state.nodes := replaceState r.state.nodes self s}
          have ref :=
            local_run_effects (h := env.header)
              (name := (Replay.Step.local name (.initAsBackup xs)).name)
              (input := .initAsBackup xs)
              (by
                change Model.committedPrefixOf r.state xs = true; rw [show xs = _ from snapshotEq];exact precheck)
              look concrete
          have replay
              : Replay.runInstruction env.header r (.action (.initAsBackup name k v) o)
                = .ok next := by
            rw [run_initFirst env.header r self name id k v o src.2 ⟨src.1,first⟩,← snapshotEq]
            change (Replay.runInstruction env.header r (.action (.local name (.initAsBackup xs)) o)) = .ok next
            simp only [Replay.runInstruction,id,Bind.bind,Except.bind]
            simpa [next,noOut] using ref
          let result :=
            (executeNode env sys self (fun st => Gen.initAsBackup st l) "initAsBackup" pre
              0).1
          have raw :=
            congrArg Prod.fst
              (runStep_eq env sys self (fun st => Gen.initAsBackup st l) "initAsBackup"
                pre)
          have rSys : result.queued = sys.queued := by
            change (executeNode ..).1.queued = _; rw [runStep_eq];simp; rfl
          have pool := run.2.2.2.2.2.1
          rw [executeInit_eq]
          refine ⟨
            next,
            replay,
            table_replace ⟨f,order,rel⟩ hs (run.2.2.2.1 _ _ sym).1 run.2.2.2.2.1 next rfl
              eq',
            ⟨
              net.network,
              fun ch => pool ▸ net.pool ch,
              rSys ▸ net.queue,
              fun ch => pool ▸ net.slots ch
            ⟩,
            run.2.1,?_,
            rfl,
            run.2.2.2.2.2.2.1,
            run.2.2.2.2.2.2.2,?_
          ⟩
          · rw [runStep_eq]
            apply node_origins_step w env.c.n sys self _ _ orig fields.1
              (chosen_origin w env sys fields orig k v hs ir covers)
            intro a mem; change a ∈ (#[] : Array (Tm × Nat × SMsg)) at mem;simp at mem
          · rw [runStep_eq]

private def Owes (w : InputWorld) (env : Env) (cut : Model.State) (sys : Sys) :=
  ∀ x ∈ cut.network,
    env.cfg.invariant = true
    → messageCheck cut x ≠ .ok ()
    → x.payload ∈ owed w env.c.n (sys.pool.getD (chOf x) #[])

private theorem init_owes {w env s sys gs msgs}
    (layout : AtCut env s msgs (sortedChannels (receiveTable env gs)).toList sys w)
    : Owes w env (decodeCut w.σ closedEnv env.c.n sys) sys := by
  have net := init_account layout
  obtain ⟨_,bs,_,_,_,_,blocks,_,pool⟩ := layout
  intro x mem _ _
  let ch := chOf x
  let ss := sys.pool.getD ch #[]
  have live : x.payload ∈ channelPayloads w env.c.n ss := (net.pool ch).mem_iff.mpr (List.mem_map.mpr ⟨x,List.mem_filter.mpr ⟨mem,by simp [ch]⟩,rfl⟩)
  have keys := (countedKeys blocks).nodup_iff.mpr Std.HashMap.nodup_keys
  have lookup : ss = ((bs.find? (fun b => b.1 == ch)).map (·.2.2.2)).getD #[] := by
    unfold ss; rw [pool]; simpa only [installPools,Std.HashMap.getD_empty] using installed_channel bs ∅ ch keys
  have init (v : Slot) (present : v ∈ ss) : v.packet = none := by
    rw [lookup] at present
    cases found : bs.find? (fun b => b.1 == ch) <;> rw [found] at present
    · simp at present
    · exact ((block_links (blocks.2 _ (List.mem_of_find?_eq_some found))).1 _ present).1
  obtain ⟨v,hv,eq⟩ := List.mem_map.mp live
  have ⟨member,active⟩ := List.mem_filter.mp hv
  exact List.mem_map.mpr
    ⟨
      v,
      List.mem_filter.mpr
        ⟨member,by simp [init v (Array.mem_toList_iff.mp member),active]⟩,
      eq
    ⟩

private theorem owed_at_end {w env cut sys} (debt : Owes w env cut sys)
    (done : NoUnused w sys) (on : env.cfg.invariant = true)
    : ∀ x ∈ cut.network,messageCheck cut x = .ok () := by
  intro x mem
  by_cases ok : messageCheck cut x = .ok ()
  · exact ok
  · obtain ⟨s,sel,_⟩ := List.mem_map.mp (debt x mem on ok)
    have ⟨atSlot,bits⟩ := List.mem_filter.mp sel
    obtain ⟨initial,active⟩ := Bool.and_eq_true_iff.mp bits
    have hi := Array.mem_toList_iff.mp atSlot
    rw [Std.HashMap.getD_eq_getD_getElem?] at hi
    cases h : sys.pool[chOf x]? with
    | none => rw [h] at hi;simp at hi
    | some ss =>
        rw [h] at hi
        have no := done _ ss h s hi (Option.isNone_iff_eq_none.mp initial)
        rw [no] at active; contradiction

private theorem Owes.observe {w env cut sys next} (before : Owes w env cut sys)
    {act : Nat}
    (changed
      : ∀ ch : Channel,
          if ch.1 = act ∧ ch.2 < env.c.n then
            AppendedSends w env.c.n ch.2 sys.queued (sys.pool.getD ch #[])
              (next.pool.getD ch #[])
          else
            next.pool.getD ch #[] = sys.pool.getD ch #[])
    : Owes w env cut next := by
  intro x mem on bad; let ch := chOf x
  have data := changed ch; split at data
  · change x.payload ∈ owed w env.c.n (next.pool.getD ch #[]);rw [(AppendedSends.ledger data).2];exact before x mem on bad
  · change x.payload ∈ owed w env.c.n (next.pool.getD ch #[]);rw [data];exact before x mem on bad

private theorem Owes.receive {w env cut sys next} (before : Owes w env cut sys)
    (ch : Channel) (ss : Array Slot) (j : Nat) (hj : j < (sys.pool.getD ch #[]).size)
    (live : (((sys.pool.getD ch #[])[j]).alive.eval w.σ closedEnv).b)
    (pool : next.pool = sys.pool.insert ch ss)
    (change_ : SlotChange w (sys.pool.getD ch #[]) ss j true)
    (checked
      : env.cfg.invariant = true
        → ((sys.pool.getD ch #[])[j]).packet = none
        → messageCheck cut
            ⟨
              ch.1,
              ch.2,
              decodeMessage w.σ closedEnv env.c.n ((sys.pool.getD ch #[])[j]).msg
            ⟩
          = .ok ())
    : Owes w env cut next := by
  intro x mem on bad; have old := before x mem on bad
  by_cases different : ch ≠ chOf x
  · rw [pool,Std.HashMap.getD_insert,ite_eq_right (by simpa using different)]
    exact old
  · have eq := Classical.not_not.mp different
    rw [← eq,pool,Std.HashMap.getD_insert_self]
    rw [← eq] at old
    have moved := ((SlotChange.account env.c.n hj change_ live).2.mem_iff.mp old)
    rcases List.mem_append.mp moved with consumed|keep
    · split at consumed
      · rename_i ini
        have same := List.mem_singleton.mp consumed
        have no := checked on (Option.isNone_iff_eq_none.mp ini)
        rw [← same] at no
        exact (bad (by cases x;simpa [eq,chOf] using no)).elim
      · contradiction
    · exact keep

private theorem name_cont {α} (env : Env) (m : Machine) (name : String)
    (k : Nat → Gen.DM α) (frame : ∀ i m,ProgramPrefix m.2 (runState env m (k i)).2.2)
    (live : (runState env m (Gen.nodeId name >>= k)).2.2.falsified = none)
    : ∃ i,
        env.header.nodeId name = .ok i
        ∧ runState env m (Gen.nodeId name >>= k) = runState env m (k i) := by
  cases eq : env.header.nodeId name with
  | ok i => exact ⟨i,rfl,by rw [runState_bind,nodeId_resolves env _ _ eq]⟩
  | error why =>
      have failed : runState env m (Gen.nodeId name) = (0,m.1,(falsify why m.2 0).2) := by
        unfold runState Gen.nodeId;simp only [run_read,eq];rfl
      rw [runState_bind,failed] at live
      exact ((falsify_program m.2 why).2 ((frame 0 _).live live)).elim

private theorem resolve_send_names (env : Env) (sys : Sys) (actor : Nat)
    (sends : List Replay.NativeSend) (ir : Program)
    (live : (executeSends env sys actor sends ir 0).2.falsified = none)
    : ∃ ps,nativeImages env.header sends = some ps
            ∧ ∀ x ∈ ps, x.1 < env.header.declared.length := by
  let resolve (s : Replay.NativeSend) : Gen.DM (Nat × Replay.Packet) := do return (← Gen.nodeId s.target,s.packet)
  let resolveAll (xs : List Replay.NativeSend) := xs.mapM resolve
  have forward (xs : List Replay.NativeSend) (start : Machine) : ProgramPrefix start.2 (runState env start (resolveAll xs)).2.2 := by
    induction xs generalizing start with
    | nil => exact .refl _
    | cons s xs ih =>
        let a := runState env start (Gen.nodeId s.target)
        let b := runState env a.2 (resolveAll xs)
        have one := Forward.name s.target env start.1 start.2 0
        change ProgramPrefix start.2 a.2.2 at one
        have eq
            : runState env start (resolveAll (s :: xs))
              = ((a.1,s.packet) :: b.1,b.2) := by
          simp only [resolveAll,resolve,List.mapM_cons,runState_bind,a,b];rfl
        rw [eq]; exact one.trans (ih a.2)
  have found (xs : List Replay.NativeSend) (start : Machine) (valid : (runState env start (resolveAll xs)).2.2.falsified = none) :
      ∃ ps,nativeImages env.header xs = some ps ∧ ∀ x ∈ ps,x.1 < env.header.declared.length := by
    induction xs generalizing start with
    | nil => exact ⟨[],rfl,by simp⟩
    | cons s xs ih =>
        let a := runState env start (Gen.nodeId s.target)
        let b := runState env a.2 (resolveAll xs)
        have eq
            : runState env start (resolveAll (s :: xs))
              = ((a.1,s.packet) :: b.1,b.2) := by
          simp only [resolveAll,resolve,List.mapM_cons,runState_bind,a,b];rfl
        rw [eq] at valid
        have aliveA := (forward xs a.2).live valid
        cases id : env.header.nodeId s.target with
        | error err =>
            have fail : a.2.2 = (falsify err start.2 0).2 := by
              simp only [a,runState,Gen.nodeId,run_read,id];rfl
            exact ((falsify_program start.2 err).2 (fail ▸ aliveA)).elim
        | ok d =>
            obtain ⟨ps,tail,all⟩ := ih a.2 valid
            exact ⟨
              (d,s.packet) :: ps,
              by rw [images_cons,id,tail];rfl,
              List.forall_mem_cons.mpr ⟨declared_index id,all⟩
            ⟩
  let before := runState env (sys,ir) (resolveAll sends)
  have eq : (executeSends env sys actor sends ir 0).2 =
      (channelRun env before.2.1 actor before.1 before.2.1.queued env.c.nodes before.2.2).2 := by
    have bindDM {α β} (m : Gen.DM α) (f : α → Gen.DM β) (s : Sys) (p : Program) :
        (m >>= f) env s p 0 = f (m env s p 0).1.1 env (m env s p 0).1.2 (m env s p 0).2 0 := rfl
    change (Gen.observeSends ..).2 = _
    rw [sendStage_eq]; simp only [sendStage,bindDM]
    let mid := channelRun env before.2.1 actor before.1 before.2.1.queued env.c.nodes before.2.2
    change ((match mid.1.1.1 with | some r => pure r | none => modifyThe Sys (fun s => {s with queued := #[]}) : Gen.DM Unit) env mid.1.2 mid.2 0).2 = _
    cases mid.1.1.1 <;> rfl
  have loop (idx : List Nat) (sys : Sys) (p : Program) : ProgramPrefix p (channelRun env sys actor before.1 before.2.1.queued idx p).2 := by
    have batch (qs : Queue) (ps : List Replay.Packet) (acc : Picks) (p : Program) : ProgramPrefix p (pickBatch qs acc ps p 0).2 := by
      have order (ts : Array Tm) (sel : Tm) (program : Program) : ProgramPrefix program (distinctPicks sel ts program 0).2 := by
        have one (xs : List Tm) (program : Program) : ProgramPrefix program (seqList xs (fun prev => do require (← neT sel prev) "send used twice") program 0).2 := by
          induction xs generalizing program with
          | nil => exact .refl _
          | cons a xs ih =>
              simp only [seqList,List.forIn_cons] at *
              exact (Forward.assertion (neT sel a 0) _ program 0).trans (ih _)
        have v := one ts.toList program
        have eta : (fun _ : Unit => (pure () : BuildM Unit)) = pure := by funext u;cases u;rfl
        simp only [distinctPicks,seqList,Array.forIn_toList,eta,bind_pure,bind_assoc] at v ⊢
        exact v
      induction ps generalizing acc p with
      | nil => exact .refl _
      | cons msg ps ih =>
          let sel := choice qs.size p 0; let middle := distinctPicks sel.1 acc.2 sel.2 0
          let chosen := chooseValue (qs.map (·.2.2)) sel.1 0
          have frame : ProgramPrefix p (pickSend qs acc msg p 0).2 :=
            (Forward.choose qs.size p 0).trans
              ((order acc.2 sel.1 sel.2).trans
                (Forward.assertion (matchesPacket chosen msg 0) _ middle.2 0))
          exact frame.trans (ih _ _)
    have multi (qs : Queue) (ts : Array Tm) (p : Program)
        : ProgramPrefix p (emitMultiplicity qs ts p 0).2 := by
      let term (i : Nat) : BuildM Unit := do
        require (← sendMultiplicity qs[i]!.1 ts i) "send multiplicity"
      have go (is : List Nat) (p : Program)
          : ProgramPrefix p (seqList is term p 0).2 := by
        induction is generalizing p with
        | nil => exact .refl _
        | cons i xs ih =>
            simp only [seqList,List.forIn_cons] at *;exact (Forward.assertion (sendMultiplicity qs[i]!.1 ts i 0) _ p 0).trans (ih _)
      have v := go (List.range qs.size) p
      have eta : (fun _ : Unit => (pure () : BuildM Unit)) = pure := by
        funext u;cases u;rfl
      simp only [emitMultiplicity,term,seqList,Std.Legacy.Range.forIn_eq_forIn_range',Std.Legacy.Range.size,Nat.sub_zero,Nat.add_sub_cancel,
        Nat.div_one,← List.range_eq_range',eta,bind_pure,bind_assoc] at v ⊢;exact v
    induction idx generalizing sys p with
    | nil => exact .refl _
    | cons d idx ih =>
        rw [channelRun_cons]
        by_cases fail : (targetQueue d before.2.1.queued).size < (atTarget d before.1).length
        · rw [runChannel_bad env sys actor d before.1 before.2.1.queued p fail];exact Forward.falseOp _ p 0
        · rw [runChannel_eq env sys actor d before.1 before.2.1.queued p (Nat.le_of_not_gt fail)]
          exact (batch _ _ _ p).trans ((multi _ _ _).trans (ih _ _))
  rw [eq] at live; exact found sends (sys,ir) ((loop _ _ _).live live)

private theorem init_choice_inputs (env : Env) (sys : Sys) (self k v : Nat) (ne : k ≠ 0)
    (p : Program)
    : (executeInit env sys self k v p 0).2.inputs
      = (choice sys.nodes.size p 0).2.inputs := by
  let sel := (choice sys.nodes.size p 0).1
  let q := (choice sys.nodes.size p 0).2
  have emit (ls : List Tm) (q : Program)
      : (seqList ls (fun t => require t "no committed source") q 0).2.inputs
        = q.inputs := by
    induction ls generalizing q with
    | nil => rfl
    | cons t xs ih =>
        simp only [seqList,List.forIn_cons] at *; exact (ih (require t _ q 0).2).trans (require_inputs ..)
  rw [executeInit_eq,runStep_eq,require_inputs]
  change (chooseBackup env sys k v p 0).2.inputs = q.inputs
  unfold chooseBackup; simp only [beq_iff_eq,ne,ite_false]
  change (firstSearch sel sys.nodes k v q 0).2.inputs = q.inputs
  rw [firstSearch_eq];exact emit _ _

private theorem deliver_choice_inputs (env : Env) (sys : Sys) (src dst : Nat)
    (p : Replay.Packet) (ir : Program)
    (nonempty : (channelCandidates (sys.pool.getD (src,dst) #[]) p).isEmpty = false)
    : (executeDelivery env sys src dst p ir 0).2.inputs
      = (choice (channelCandidates (sys.pool.getD (src,dst) #[]) p).size ir
          0).2.inputs := by
  let cut (on : Bool) (atC : Nat → SNode) (flags : Array Tm) (m : SMsg) (p : Program) :
      (checkDeliveryCut on src dst atC flags m p 0).2.inputs = p.inputs := by
    unfold checkDeliveryCut; split
    · exact requireBatch_inputs (InitInvariant.constrainMessage src dst atC (orL flags.toList 0) m 0) p
    · rfl
  let ss := sys.pool.getD (src,dst) #[]; let cs := channelCandidates ss p
  let c := choice cs.size ir 0; let m := rebuildMessage env.c cs c.1 p 0
  rw [run_delivery_stages env sys src dst p ir nonempty,runStep_eq,require_inputs,cut]
  change (slotScan cs c.1 p m ss c.2 0).2.inputs = c.2.inputs
  rw [run_slotScan];exact requireBatch_inputs ..

private theorem changed_state_copies (w : InputWorld) (env : Env) (r : Replay.ReplayState)
    (sys next : Sys) (q : StateFields w env.c.n sys) (table : TableRel w env.c.n sys r)
    (nodes : next.nodes = sys.nodes) (empty : next.queued = #[])
    (origin : Origins w env.c.n sys)
    : StateFields w env.c.n next
      ∧ TableRel w env.c.n next {r with queued := []}
      ∧ Origins w env.c.n next := by
  obtain ⟨f,order,rel⟩ := table
  exact ⟨
    ⟨nodes ▸ q.1,nodes ▸ q.2.1,by intro pc d m mem;rw [empty] at mem;simp at mem⟩,
    ⟨f,order,nodes ▸ rel⟩,
    nodes ▸ origin.1,
    by intro a mem;rw [empty] at mem;simp at mem
  ⟩

private structure SimulationAt (env : Env) (w : InputWorld) (start : Sys) (sys : Sys)
    (r : Replay.ReplayState) (owner : Option String)
    : Prop where
  fields : StateFields w env.c.n sys
  origins : Origins w env.c.n sys
  rows : TableRel w env.c.n sys r
  reported : ∃ net, NetworkAccount w env.c.n sys r net
  source
    : ∀ x ∈ r.queued, ∃ name,owner = some name ∧ env.header.nodeId name = .ok x.source
  bounded : ∀ x ∈ r.queued,x.target < env.c.n
  debt : Owes w env (decodeCut w.σ closedEnv env.c.n start) sys
  initial : sys.initial = start.initial
  initialSlots : sys.initialSlots = start.initialSlots
  canon : sys.canonBases = start.canonBases

private theorem simulation_start {env gs s msgs sys w}
    (layout : AtCut env s msgs (sortedChannels (receiveTable env gs)).toList sys w)
    : SimulationAt env w sys sys {state := decodeCut w.σ closedEnv env.c.n sys} none := by
  have account := init_account layout
  have debt := init_owes layout
  obtain ⟨canon,bs,nodes,_,state,empty,_⟩ := layout
  have cell (i : Nat) : sys.nodes[i]! = sys.initial[i]!.1 := by
    rw [state]; by_cases hi : i < sys.initial.size
    · simp [getElem!_pos,hi]
    · simp [getElem!_neg,hi];rfl
  have fields : StateFields w env.c.n sys := ⟨by rw [state];simp [nodes.1],
    fun i hi => ⟨env.L,cell i ▸ (nodes.2.1 i hi).1⟩,by intro a b c mem;rw [empty] at mem;simp at mem⟩
  have origin : Origins w env.c.n sys := ⟨fun i hi => by rw [cell,(nodes.2.1 i hi).2];rfl,by intro a mem;rw [empty] at mem;simp at mem⟩
  refine ⟨
    fields,
    origin,
    ⟨fun i => decodeNode w.σ closedEnv env.c.n sys.initial[i]!.1,rfl,?_⟩,
    ⟨_,account⟩,
    by simp,
    by simp,
    debt,
    rfl,
    rfl,
    rfl
  ⟩
  intro i hi;rw [cell];exact NodeStateEqOn.refl ..

private theorem origin_queue {env w start sys r own}
    (sim : SimulationAt env w start sys r own)
    : QueueGood w env.c.n sys.queued :=
  fun (pc,d,m) mem =>
    ⟨(sim.fields.2.2 pc d m mem).1,(sim.fields.2.2 pc d m mem).2,sim.origins.2 _ mem⟩

private theorem simulation_local (spec : NodeModelSpecs) {env w start sys r own}
    (sim : SimulationAt env w start sys r own) (self : Nat) (name : String)
    (i : Model.Node.Input) (o : Replay.Origin) (id : env.header.nodeId name = .ok self)
    (n : env.header.declared.length = env.c.n) (owner : ∀ s,own = some s → s = name)
    (ir : Program) (accept : Accepts (executeLocal env sys self i ir 0).2 w.σ)
    : ∃ next,Replay.runInstruction env.header r (.action (.local name i) o) = .ok next
              ∧ SimulationAt env w start (executeLocal env sys self i ir 0).1 next
                  (some name) := by
  have hs : self < env.c.n := n ▸ declared_index id
  have within : InputWithin env.c.n i := by
    by_cases valid : InputWithin env.c.n i; exact valid
    obtain ⟨reason,bad⟩ := rejected_local env sys self i valid ir
    rw [bad] at accept;exact ((falsify_program ir reason).2 accept.1).elim
  let norm : Replay.ReplayState := {r with state.nodes := currentNodes w env sys}
  have step := localStep_spec spec w env sys norm sim.fields n self hs name id rfl i o ir within
  obtain ⟨base,acct⟩ := sim.reported
  obtain ⟨next,sent,ref,table,net,queue,targets,ic,slots,canon⟩ := localStep_state spec env sys r w sim.fields sim.rows base acct n self hs name id i o ir within accept
  have eq := congrArg (fun z : (Unit × Sys) × Program => (z.1.2,z.2)) (local_eq env sys self i within ir)
  change executeLocal env sys self i ir 0 = executeNode env sys self (fun st => Gen.act env.c self st i) (Replay.Step.local "" i).name _ 0 at eq
  have samePool : (executeLocal env sys self i ir 0).1.pool = sys.pool := by rw [eq,runStep_eq]
  refine ⟨
    next,
    ref,
    step.2.1,
    localStep_origins spec env sys w self hs sim.origins sim.fields.1 i ir within,
    table,
    ⟨_,net⟩,?_,?_,?_,
    ic.trans sim.initial,
    slots.trans sim.initialSlots,
    canon.trans sim.canon
  ⟩
  · intro x mem;rw [queue] at mem;rcases List.mem_append.mp mem with old|new
    · obtain ⟨s,atS,sender⟩ := sim.source x old;exact ⟨name,rfl,owner s atS ▸ sender⟩
    · exact ⟨name,rfl,(targets x new).1 ▸ id⟩
  · intro x mem;rw [queue] at mem;exact (List.mem_append.mp mem).elim (sim.bounded x) (fun h => (targets x h).2)
  · unfold Owes;rw [samePool];exact sim.debt

private theorem simulation_init (spec : NodeModelSpecs) {env w start sys r own}
    (sim : SimulationAt env w start sys r own) (self k v : Nat) (name : String)
    (o : Replay.Origin) (id : env.header.nodeId name = .ok self)
    (n : env.header.declared.length = env.c.n) (previous : ∀ s,own = some s → s = name)
    (ir : Program) (cov : w.Covers (executeInit env sys self k v ir 0).2)
    (accept : Accepts (executeInit env sys self k v ir 0).2 w.σ)
    : ∃ next,Replay.runInstruction env.header r (.action (.initAsBackup name k v) o)
                = .ok next
              ∧ SimulationAt env w start (executeInit env sys self k v ir 0).1 next
                  (some name) := by
  have hs : self < env.c.n := n ▸ declared_index id
  have covers (ne : k ≠ 0) : w.Covers (choice sys.nodes.size ir 0).2 := by
    have eq := init_choice_inputs env sys self k v ne ir
    simpa only [InputWorld.Covers,eq] using cov
  obtain ⟨base,acct⟩ := sim.reported
  obtain ⟨next,ref,rows,net,fields,orig,queue,i,s,c⟩ := initFrom_state spec env sys r w sim.fields sim.rows base acct sim.origins self k v hs name id o ir covers accept
  have pool : (executeInit env sys self k v ir 0).1.pool = sys.pool := by rw [executeInit_eq,runStep_eq]
  refine ⟨
    next,
    ref,
    fields,
    orig,
    rows,
    ⟨_,net⟩,?_,
    queue ▸ sim.bounded,?_,
    i.trans sim.initial,
    s.trans sim.initialSlots,
    c.trans sim.canon
  ⟩
  · intro x mem; obtain ⟨s,old,h⟩ := sim.source x (queue ▸ mem)
    exact ⟨name,rfl,previous s old ▸ h⟩
  · unfold Owes;rw [pool];exact sim.debt

private theorem simulation_receive (spec : NodeModelSpecs) (inv : InvariantSpecs)
    {env w start sys r own} (sim : SimulationAt env w start sys r own) (src dst : Nat)
    (source target : String) (p : Replay.Packet) (o : Replay.Origin)
    (ids : env.header.nodeId source = .ok src) (idt : env.header.nodeId target = .ok dst)
    (n : env.header.declared.length = env.c.n) (pending : own = none)
    (initial
      : ∀ i < env.c.n,NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L
                      start.initial[i]!.1)
    (ir : Program) (cov : w.Covers (executeDelivery env sys src dst p ir 0).2)
    (accept : Accepts (executeDelivery env sys src dst p ir 0).2 w.σ)
    : ∃ next,
        Replay.runInstruction env.header r (.action (.receive source target p) o)
          = .ok next
        ∧ SimulationAt env w start (executeDelivery env sys src dst p ir 0).1 next
            (some target) := by
  have hs : src < env.c.n := n ▸ declared_index ids
  have hd : dst < env.c.n := n ▸ declared_index idt
  have empty : r.queued = [] := by
    cases h : r.queued with
    | nil => rfl
    | cons x xs =>
        obtain ⟨_,bad,_⟩ := sim.source x (by rw [h];simp)
        rw [pending] at bad;contradiction
  obtain ⟨reported,net⟩ := sim.reported
  let input := sys.pool.getD (src,dst) #[]
  let cs := channelCandidates input p
  let norm : Replay.ReplayState := {r with state.nodes := currentNodes w env sys}
  let cut := decodeCut w.σ closedEnv env.c.n start
  have initialAt : ∀ i < env.c.n,NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L sys.initial[i]!.1 := by rw [sim.initial];exact initial
  have nodes : cut.nodes = cutNodes w.σ closedEnv env.c.n (fun i => sys.initial[i]!.1) := by rw [sim.initial];rfl
  have account : ChannelRep w env.c.n src dst norm input :=
    (net.pool (src,dst)).trans (((show reported.Perm norm.state.network by simpa [norm,empty] using net.network).filter (fun x => chOf x == (src,dst))).map (·.payload))
  have rep := net.slots (src,dst)
  have nz : cs.isEmpty = false := Bool.eq_false_iff.mpr (fun bad => by
    have eq := (deliver_noCandidates w env sys norm src dst source target p o ir ids idt account rep bad).1
    rw [eq] at accept;exact (falsify_program ir _).2 accept.1)
  have eq := deliver_choice_inputs env sys src dst p ir nz
  have cover : w.Covers (choice cs.size ir 0).2 := by simpa only [InputWorld.Covers,eq] using cov
  obtain ⟨next,x,_,ref,rows,net',fields,emitted,i,s,c⟩ := deliver_state spec inv env sys r src dst hs hd source target p o ids idt w sim.fields sim.rows reported net empty ir cut nodes initialAt cover accept
  have srcSound := deliver_sound spec inv w env sys src dst hs hd source target p ids idt o norm rfl sim.fields cut nodes initialAt ir account rep cover accept
  obtain ⟨_,_,j,hj,ev,ready,_,checked⟩ := srcSound
  let a := cs[j]
  have info := Array.mem_filter.mp (Array.getElem_mem (xs := cs) hj)
  have loc := Array.mem_zipIdx' info.1
  have hit : a.2 < input.size := loc.1
  have matchS : a.1 = input[a.2] := loc.2
  have slot := ((slotReady_spec (rep a.1 (matchS ▸ Array.getElem_mem ..)) p (Bool.and_eq_true_iff.mp info.2).1).2.1 ready).1
  obtain ⟨_,_,_,wf,_,_⟩ := choice_actual w cs.size (Nat.zero_lt_of_lt hj) ir cover
  obtain ⟨ss,pool,removed⟩ := deliver_pool_change env sys src dst p ir w j hj wf ev (fun z hz => (rep z hz).1)
  refine ⟨
    next,
    ref,
    fields,
    deliver_origins spec env sys w src dst hd sim.origins sim.fields.1 p ir accept,
    rows,
    ⟨_,net'⟩,
    fun e he => ⟨target,rfl,(emitted _ he).1 ▸ idt⟩,
    fun e he => (emitted _ he).2,?_,
    i.trans sim.initial,
    s.trans sim.initialSlots,
    c.trans sim.canon
  ⟩
  exact Owes.receive sim.debt (src,dst) ss a.2 hit (matchS ▸ slot) pool removed
    (by rw [← matchS];exact checked)

private theorem simulation_sends {env w start sys r pending}
    (sim : SimulationAt env w start sys r pending) (act : Nat)
    (ss : List Replay.NativeSend) (o : Replay.Origin) (ir : Program)
    (n : env.header.declared.length = env.c.n)
    (actualOwner : ∀ x ∈ r.queued,x.source = act)
    (cov : w.Covers (executeSends env sys act ss ir 0).2)
    (acc : Accepts (executeSends env sys act ss ir 0).2 w.σ)
    : Replay.runInstruction env.header r (.observeSends ss o) = .ok {r with queued := []}
      ∧ SimulationAt env w start (executeSends env sys act ss ir 0).1
          {r with queued := []} none := by
  obtain ⟨base,net⟩ := sim.reported
  obtain ⟨expected,resolve,bound⟩ := resolve_send_names env sys act ss ir acc.1
  have targets := fun a mem => n ▸ bound a mem
  have wire : r.queued.map wireImage = (decodeSends w.σ closedEnv env.c.n sys.queued).map (fun (d,m) => (d,Replay.Packet.ofMessage m)) := by
    rw [net.queue];simp [wireImage,List.map_map,Function.comp_def]
  have ok := ((observeSends_sound w env sys act ss r o expected ir resolve targets sim.bounded wire (origin_queue sim) cov).2 acc).2
  obtain ⟨clear,nodes,init,initial,canon,updates⟩ := observeSends_state env sys act ss ir expected resolve w (origin_queue sim) cov acc
  have ⟨f,t,orig⟩ := changed_state_copies w env r sys _ sim.fields sim.rows nodes clear sim.origins
  exact ⟨
    ok,
    f,
    orig,
    t,
    ⟨_,NetworkAccount.observed net _ act actualOwner sim.bounded clear updates⟩,
    by simp,
    by simp,
    Owes.observe sim.debt updates,
    init.trans sim.initial,
    initial.trans sim.initialSlots,
    canon.trans sim.canon
  ⟩

private theorem located_validation {header : Replay.Header} {gs : Array Replay.Group}
    (v : validateInputs header gs = .ok ())
    : ∃ last,Walk (fun before a after => ValidInstruction a.1 before a.2 after) none
              (flattenSuffix gs) last := by
  obtain ⟨_,final,rows⟩ := validateInputs_spec v
  refine ⟨final,?_⟩
  have group (g : Replay.Group) (xs : List Replay.Instruction) (a b)
      (h : Walk (ValidInstruction g.node) a xs b)
      : Walk (fun before (a : Located) after => ValidInstruction a.1 before a.2 after) a
          (xs.map (g.node,·)) b := by
    induction h with
    | nil => exact .nil _
    | cons step _ ih => exact .cons step ih
  have flatten (xs : List Replay.Group) (a b) (walk : Walk ValidGroup a xs b)
      : Walk (fun before (x : Located) after => ValidInstruction x.1 before x.2 after) a
          (xs.flatMap (fun g => g.instructions.toList.map (g.node,·))) b := by
    induction walk with
    | nil => exact .nil _
    | cons step rest ih => exact (walk_split ..).2 ⟨_,group _ _ _ _ step,ih⟩
  exact flatten _ _ _ rows

private theorem advance_sound (spec : NodeModelSpecs) (inv : InvariantSpecs) (env : Env)
    (w : InputWorld) (start : Sys) (owner after : Option String) (m : Machine)
    (r : Replay.ReplayState) (sim : SimulationAt env w start m.1 r owner)
    (initial
      : ∀ i < env.c.n,NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L
                      start.initial[i]!.1)
    (n : env.header.declared.length = env.c.n) (pos : 0 < env.c.n) (idx : Nat)
    (item : Located) (valid : ValidInstruction item.1 owner item.2 after)
    (cov : w.Covers (advance env idx item m).2)
    (acc : Accepts (advance env idx item m).2 w.σ)
    : ∃ next,Replay.runInstruction env.header r item.2 = .ok next
              ∧ SimulationAt env w start (advance env idx item m).1 next after := by
  let pre := (setInstruction idx m.2 0).2
  let sys := m.1
  let base : Machine := (sys,pre)
  rcases item with ⟨group,i⟩
  cases i with
  | action st o =>
      obtain ⟨actor,pending,prior,rfl⟩ := valid
      cases st with
      | «local» name input =>
          change name = group at actor; subst group
          let step (i : Nat) := Gen.localStep i input
          have resolved :=
            name_cont env base name step (fun i s => Forward.action i input env s.1 s.2 0)
              acc.1
          obtain ⟨self,id,e⟩ := resolved
          have eq
              : advance env idx (name,.action (.local name input) o) m
                = executeLocal env sys self input pre 0 :=
            congrArg Prod.snd e
          rw [eq] at acc ⊢
          exact simulation_local spec sim self name input o id n prior pre acc
      | initAsBackup name k v =>
          change name = group at actor; subst group
          let step (i : Nat) := Gen.initFrom i k v
          obtain ⟨self,id,e⟩ :=
            name_cont env base name step (fun i s => Forward.init i k v env s.1 s.2 0)
              acc.1
          have eq
              : advance env idx (name,.action (.initAsBackup name k v) o) m
                = executeInit env sys self k v pre 0 :=
            congrArg Prod.snd e
          rw [eq] at acc cov ⊢;exact simulation_init spec sim self k v name o id n prior
            pre cov acc
      | receive src dst p =>
          change dst = group at actor; subst group
          let go (a : Nat) : Gen.DM Unit := do Gen.deliver a (← Gen.nodeId dst) p
          have safe (a : Nat) (m : Machine)
              : ProgramPrefix m.2 (runState env m (go a)).2.2 := by
            let b := runState env m (Gen.nodeId dst)
            exact (Forward.name dst env m.1 m.2 0).trans (Forward.deliver a b.1 p env b.2.1 b.2.2 0)
          obtain ⟨a,ida,e⟩ := name_cont env base src go safe acc.1
          have through
              : advance env idx (dst,.action (.receive src dst p) o) m
                = (runState env base (go a)).2 :=
            congrArg Prod.snd e
          rw [through] at acc cov ⊢
          obtain ⟨b,idb,f⟩ :=
            name_cont env base dst (fun b => Gen.deliver a b p)
              (fun b m => Forward.deliver a b p env m.1 m.2 0) acc.1
          have eq : (runState env base (go a)).2 = executeDelivery env sys a b p pre 0 :=
            congrArg Prod.snd f
          rw [eq] at acc cov ⊢;exact simulation_receive spec inv sim a b src dst p o ida
            idb n (pending rfl) initial pre cov acc
  | observeNodeState name s o =>
      change after = owner at valid; subst after
      obtain ⟨f,order,related⟩ := sim.rows
      have same := current_restricted w env sys r.state order related
      have h := snapshot_advance spec env m idx w r same sim.fields n pos group name s o
      exact ⟨r,(h.2.2.2.1 acc).2,h.1 ▸ sim⟩
  | observeSends ss o =>
      obtain ⟨prior,rfl⟩ := valid
      have finish (act : Nat)
          (eq
            : advance env idx (group,.observeSends ss o) m
              = executeSends env sys act ss pre 0)
          (owned : ∀ x ∈ r.queued,x.source = act)
          : ∃ next,Replay.runInstruction env.header r (.observeSends ss o) = .ok next
                    ∧ SimulationAt env w start
                        (advance env idx (group,.observeSends ss o) m).1 next none := by
        rw [eq] at acc cov ⊢
        exact ⟨_,simulation_sends sim act ss o pre n owned cov acc⟩
      cases ss with
      | cons hd tl =>
          let k (i : Nat) := Gen.observeSends i (hd::tl)
          obtain ⟨act,id,e⟩ :=
            name_cont env base group k (fun i s => Forward.obs i (hd :: tl) env s.1 s.2 0)
              acc.1
          apply finish act (congrArg Prod.snd e)
          intro x mem;obtain ⟨name,own,hx⟩ := sim.source x mem
          have eq := prior name own;rw [eq] at hx; exact Except.ok.inj (hx.symm.trans id)
      | nil =>
          have eq
              : advance env idx (group,.observeSends [] o) m
                = executeSends env sys 0 [] pre 0 :=
            rfl
          apply finish 0 eq
          obtain ⟨_,net⟩ := sim.reported
          have same
              : r.queued.map wireImage
                = (decodeSends w.σ closedEnv env.c.n sys.queued).map
                    (fun (d,m) => (d,Replay.Packet.ofMessage m)) := by
            rw [net.queue];simp [wireImage,List.map_map,Function.comp_def]
          have ok :=
            ((observeSends_sound w env sys 0 [] r o [] pre rfl (by simp) sim.bounded same
                (origin_queue sim) (eq ▸ cov)).2
              (eq ▸ acc)).2
          obtain ⟨ps,empty,perm⟩ := (replay_observeSends_iff ..).1 ok
          cases empty; have len := perm.length_eq
          have q : r.queued = [] := List.length_eq_zero_iff.mp (by simpa using len.symm)
          simp [q]

/-- Every model of the generated program supplies a bounded initial cut whose
messages and nodes pass the configured invariant and whose entire suffix replays. -/
theorem build_sound (spec : NodeModelSpecs) (inv : InvariantSpecs)
    (header : Replay.Header) (gs : Array Replay.Group) (cfg : Config)
    (valid : validateInputs header gs = .ok ())
    : let env := makeEnv header gs cfg
      let p := (build env gs).1
      p.falsified = none
      → (∃ σ,ProgramModels p σ)
      → ∃ s,StateWithin header.declared.length cfg.Q env.L s
            ∧ (cfg.invariant = true → InitInvariant.check header.bootstrap s = .ok ())
            ∧ (Replay.replayFrom header {state := s} gs).isOk := by
  let env := makeEnv header gs cfg; let start := preparedMachine env gs
  dsimp only; intro no model
  by_cases zero : header.declared = []
  · exact (build_exact_empty header cfg gs zero).1 ⟨no,model⟩
  · obtain ⟨σ,holds⟩ := model
    have sat : Accepts (build env gs).1 σ := ⟨no,holds⟩
    have n : header.declared.length = env.c.n := rfl
    have pos : 0 < env.c.n := n ▸ List.length_pos_iff.mpr zero
    let w := actualWorld (build_inputsOK env gs) holds false
    let cut := decodeCut σ closedEnv env.c.n start.1
    let trace := walkMachine env 0 start (flattenSuffix gs)
    have initial := actual_cut env gs pos σ sat
    have launch := simulation_start initial
    obtain ⟨canon,bs,nodes,_⟩ := initial
    have fields (i : Nat) (hi : i < env.c.n) : NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L start.1.initial[i]!.1 := (nodes.2.1 i hi).1
    obtain ⟨finished,finalSys,accepted,_⟩ := build_completed env gs pos σ sat
    have cover : w.Covers trace.2.2 := by
      have h : (build env gs).1 = finishProgram env trace.2.1 start.1.initial start.1.canonBases.isSome trace.2.2 := by
        rw [build_as_machine env gs pos];change (if trace.1.1.isSome then trace.2 else (trace.2.1,finishProgram env trace.2.1 start.1.initial start.1.canonBases.isSome trace.2.2)).2 = _
        rw [show trace.1.1 = none from finished];rfl
      have finalW : w.Covers (build env gs).1 := same_initialWorld (build_inputsOK env gs) holds
      rw [h] at finalW;exact (final_prefix ..).covers finalW
    obtain ⟨last,owners⟩ := located_validation valid
    have walk (is : List Located) (idx : Nat) (machine : Machine) (r : Replay.ReplayState) (a b : Option String)
        (validation : Walk (fun before (x : Located) after => ValidInstruction x.1 before x.2 after) a is b)
        (sim : SimulationAt env w start.1 machine.1 r a) (accepted : Accepts (walkMachine env idx machine is).2.2 σ)
        (covered : w.Covers (walkMachine env idx machine is).2.2) :
        ∃ result,Walk (fun r x s => Replay.runInstruction header r x.2 = .ok s) r is result ∧
          SimulationAt env w start.1 (walkMachine env idx machine is).2.1 result b := by
      induction validation generalizing idx machine r with
      | nil => exact ⟨r,.nil _,sim⟩
      | @cons a mid b x xs head tail ih =>
          let next := advance env idx x machine
          have pass : next.2.falsified.isSome = false := by
            cases val : next.2.falsified.isSome
            · rfl
            · have bad
                  : walkMachine env idx machine (x :: xs) = ((some (),idx + 1),next) := by
                change (if next.2.falsified.isSome then _ else _) = _;rw [val];rfl
              rw [bad] at accepted;rw [show next.2.falsified = none from accepted.1] at val;contradiction
          have go
              : walkMachine env idx machine (x :: xs)
                = walkMachine env (idx + 1) next xs := by
            change (if next.2.falsified.isSome then _ else _) = _; rw [pass];rfl
          rw [go] at accepted covered ⊢
          have pre := walkMachine_prefix env (idx+1) next xs
          obtain ⟨s,step,link⟩ :=
            advance_sound spec inv env w start.1 a mid machine r sim fields n pos idx x
              head (pre.covers covered) (pre.accepts accepted)
          obtain ⟨fin,steps,st⟩ := ih (idx+1) next s link accepted covered
          exact ⟨fin,.cons step steps,st⟩
    obtain ⟨fin,steps,endState⟩ := walk (flattenSuffix gs) 0 start {state := cut} none last owners launch accepted cover
    have done : NoUnused w trace.2.1 := by
      intro ch ss id s mem init
      have no := build_noUnused env gs pos σ sat
      rw [finalSys] at no;exact congrArg Value.b (no ch ss id s mem init)
    have bootstrap := (validateInputs_spec valid).1
    refine ⟨cut,build_cut_bounded env gs pos n σ sat,fun yes => ?_,?_⟩
    · apply (inv.check_decompose header.bootstrap cut).2
      exact ⟨build_cut_nodes_checked inv env gs pos bootstrap σ sat yes,owed_at_end endState.debt done yes⟩
    · rw [show Replay.replayFrom header {state := cut} gs = .ok fin from (replay_located ..).2 steps];rfl

private def OrderedSlots (ss : Array Slot) :=
  ∀ j (hj : j < ss.size),ss[j].packet = none → ∀ i < j, ss[i]!.packet = none

private theorem filterMap_eq_of_mem {α β} {xs : List α} {f g : α → Option β}
    (same : ∀ a ∈ xs,f a = g a)
    : xs.filterMap f = xs.filterMap g := by
  induction xs with
  | nil => rfl
  | cons a xs ih =>
      simp only [List.filterMap_cons,same a (by simp),ih (fun x mem => same x (by simp [mem]))]

private theorem ExtendsWorld.slot {a b : InputWorld} (h : ExtendsWorld a b) {n s}
    (rep : SlotRep a n s)
    : SlotRep b n s
      ∧ s.alive.eval b.σ closedEnv = s.alive.eval a.σ closedEnv
      ∧ decodeMessage b.σ closedEnv n s.msg = decodeMessage a.σ closedEnv n s.msg := by
  obtain ⟨wf,⟨L,enc⟩,org,wire⟩ := rep
  have msg := h.message enc; have alive := h.term wf
  exact ⟨⟨alive.1,⟨L,msg.1⟩,msg.2.2 org,fun p obs => (congrArg Replay.Packet.ofMessage msg.2.1).trans (wire _ obs)⟩,congrFun alive.2 _,msg.2.1⟩

private theorem ExtendsWorld.slots {a b : InputWorld} (h : ExtendsWorld a b) {ss n}
    (rep : ∀ s ∈ ss,SlotRep a n s)
    : channelPayloads b n ss = channelPayloads a n ss ∧ owed b n ss = owed a n ss := by
  have lists (p : Slot → Bool) :
      ((ss.toList.filter (fun s => p s && (s.alive.eval b.σ closedEnv).b)).map (fun s => decodeMessage b.σ closedEnv n s.msg)) =
        ((ss.toList.filter (fun s => p s && (s.alive.eval a.σ closedEnv).b)).map (fun s => decodeMessage a.σ closedEnv n s.msg)) := by
    rw [List.filter_congr (fun s mem => congrArg (fun t : Value => p s && t.b) (ExtendsWorld.slot h (rep s (Array.mem_toList_iff.mp mem))).2.1)]
    exact List.map_congr_left (fun s mem => (ExtendsWorld.slot h (rep s (Array.mem_toList_iff.mp (List.mem_filter.mp mem).1))).2.2)
  exact ⟨
    by simpa only [channelPayloads,Bool.true_and] using lists (fun _ => true),
    lists (fun s => s.packet.isNone)
  ⟩

private theorem ExtendsWorld.queue {a b : InputWorld} (h : ExtendsWorld a b) {n qs}
    (q : QueueGood a n qs)
    : decodeSends b.σ closedEnv n qs = decodeSends a.σ closedEnv n qs := by
  apply filterMap_eq_of_mem; rintro ⟨pc,d,m⟩ mem
  have ⟨ev,read⟩ := (queue_extends h q).2 (pc,d,m) (Array.mem_toList_iff.mp mem)
  simp only [ev,read]

private structure BackwardAt (env : Env) (start : Sys) (seed : Model.State)
    (w : InputWorld) (m : Machine) (r : Replay.ReplayState) (owner : Option String)
    (kept : Network)
    : Prop where
  sim : SimulationAt env w start m.1 r owner
  wf : ProgramWF m.2
  legal : InputsOK m.2
  sorts : w.I = inputSorts m.2
  cutNodes
    : ∀ i < env.c.n,NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L
                    start.initial[i]!.1
  cutSlots
    : ∀ s ∈ start.initialSlots,
        TmWF w.I emptySlots 0 s.present .bool
        ∧ MsgEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L s.msg
  cutRelation
    : restrictedNodes env.c.n (decodeCut w.σ closedEnv env.c.n start)
      = restrictedNodes env.c.n seed
  cutNetwork : (decodeCut w.σ closedEnv env.c.n start).network.Perm seed.network
  initialCheck
    : env.cfg.invariant = true → InitInvariant.check env.header.bootstrap seed = .ok ()
  canonical
    : start.canonBases.isSome = true
      → ∃ canon,sharedPrefix env.c.n
                (fun i => decodeNode w.σ closedEnv env.c.n start.initial[i]!.1) canon
  remaining : ∀ ch, owed w env.c.n (m.1.pool.getD ch #[]) = contents kept ch
  ordered : ∀ ch,OrderedSlots (m.1.pool.getD ch #[])

private theorem stable_cut {env a b start seed m r owner kept}
    (old : BackwardAt env start seed a m r owner kept) (h : ExtendsWorld a b)
    : decodeCut b.σ closedEnv env.c.n start = decodeCut a.σ closedEnv env.c.n start := by
  have nodes : cutNodes b.σ closedEnv env.c.n (fun i => start.initial[i]!.1) = cutNodes a.σ closedEnv env.c.n (fun i => start.initial[i]!.1) :=
    List.map_congr_left (fun i hi => congrArg (i,·) (h.node (old.cutNodes i (List.mem_range.mp hi))).2)
  have net : start.initialSlots.toList.filterMap (decodeSlot b.σ closedEnv env.c.n) =
      start.initialSlots.toList.filterMap (decodeSlot a.σ closedEnv env.c.n) := by
    apply filterMap_eq_of_mem; intro slot mem
    have ⟨flag,msg⟩ := old.cutSlots slot (Array.mem_toList_iff.mp mem)
    simp only [decodeSlot,congrFun (h.term flag).2 closedEnv,(h.message msg).2.1]
  simp only [decodeCut,nodes,net]

private theorem extend_sim {env a b start seed m r owner kept}
    (old : BackwardAt env start seed a m r owner kept) (h : ExtendsWorld a b)
    : SimulationAt env b start m.1 r owner := by
  have src := old.sim
  obtain ⟨reported,net⟩ := src.reported
  have core := stepFields_extend h (env := env) src.fields
  have q := origin_queue src
  obtain ⟨f,order,rel⟩ := src.rows
  have origN (i) (hi : i < env.c.n) : num b.σ closedEnv m.1.nodes[i]!.log.off = 0 := by
    obtain ⟨_,node⟩ := src.fields.2.1 i hi
    exact (congrArg Value.i (congrFun (h.term node.log.wf.off).2 closedEnv)).trans (src.origins.1 _ hi)
  refine ⟨
    core.1,
    ⟨origN,fun x mem => ((queue_extends h q).1 x mem).2.2⟩,
    ⟨f,order,?_⟩,
    ⟨
      reported,
      net.network,
      fun ch => (ExtendsWorld.slots h (net.slots ch)).1 ▸ net.pool ch,(ExtendsWorld.queue
                                                                        h q).trans
                                                                        net.queue,
      fun ch x hx => (ExtendsWorld.slot h (net.slots ch x hx)).1
    ⟩,
    src.source,
    src.bounded,?_,
    src.initial,
    src.initialSlots,
    src.canon
  ⟩
  · intro i hi; obtain ⟨_,node⟩ := src.fields.2.1 i hi;exact (h.node node).2 ▸ rel i hi
  · unfold Owes; rw [stable_cut old h];intro x mem on bad
    rw [(ExtendsWorld.slots h (net.slots (chOf x))).2];exact src.debt x mem on bad

private theorem extend_restricted {env a b start seed m r owner kept}
    (old : BackwardAt env start seed a m r owner kept) (h : ExtendsWorld a b)
    : (∀ i < env.c.n,NodeEnc b.I emptySlots 0 b.σ closedEnv env.c.n env.L
                      start.initial[i]!.1)
      ∧ (∀ s ∈ start.initialSlots,
          TmWF b.I emptySlots 0 s.present .bool
          ∧ MsgEnc b.I emptySlots 0 b.σ closedEnv env.c.n env.L s.msg)
      ∧ (start.canonBases.isSome = true
          → ∃ canon,sharedPrefix env.c.n
                    (fun i => decodeNode b.σ closedEnv env.c.n start.initial[i]!.1)
                    canon) := by
  refine ⟨fun i hi => (h.node (old.cutNodes i hi)).1,fun s mem => ⟨(h.term (old.cutSlots s mem).1).1,(h.message (old.cutSlots s mem).2).1⟩,?_⟩
  intro on; obtain ⟨canon,prefixEq⟩ := old.canonical on
  refine ⟨canon,?_⟩; intro i hi;dsimp only;rw [(h.node (old.cutNodes i hi)).2];exact prefixEq i hi

private def initialLive (w : InputWorld) (ss : Array Slot) (i : Nat) :=
  ss[i]!.packet.isNone && (ss[i]!.alive.eval w.σ closedEnv).b

private theorem owed_as_indices (w : InputWorld) (n : Nat) (slots : Array Slot)
    : owed w n slots
      = (((List.range slots.size).filter (initialLive w slots)).map
          (fun i => decodeMessage w.σ closedEnv n slots[i]!.msg)) := by
  unfold initialLive;simpa only [owed,Bool.not_true,Bool.false_or] using indexed_payloads w n slots true

private theorem choose_initial (w : InputWorld) (n : Nat) (ss : Array Slot)
    (m : Model.Node.Message) (rest : List Model.Node.Message)
    (list : owed w n ss = m :: rest) (order : OrderedSlots ss)
    : ∃ (i : Nat) (hi : i < ss.size),
        ss[i].packet = none
        ∧ (ss[i].alive.eval w.σ closedEnv).b = true
        ∧ decodeMessage w.σ closedEnv n ss[i].msg = m
        ∧ (∀ k < i, (ss[k]!.alive.eval w.σ closedEnv).b = false) := by
  rw [owed_as_indices] at list
  let indices := (List.range ss.size).filter (initialLive w ss)
  have elements : indices ≠ [] := by intro nil; change indices.map _ = _ at list;rw [nil] at list;contradiction
  cases found : (List.range ss.size).find? (initialLive w ss) with
  | none =>
      exact (elements (List.filter_eq_nil_iff.mpr (List.find?_eq_none.mp found))).elim
  | some i =>
      have hi := List.mem_range.mp (List.mem_of_find?_eq_some found)
      have first := (first_range hi (initialLive w ss)).1 found
      have ⟨init,alive⟩ := Bool.and_eq_true_iff.mp first.1
      have id : ss[i].packet = none := by simpa [getElem!_pos,hi] using init
      have read := congrArg List.head? list
      rw [List.head?_map,List.head?_filter,found] at read
      refine ⟨
        i,
        hi,
        id,
        by simpa only [getElem!_pos ss i hi] using alive,
        by
          simpa only [Option.map_some,List.head?_cons,Option.some.injEq,
            getElem!_pos ss i hi]
            using read,?
                        _
      ⟩
      intro k hk;have no := first.2 k hk
      simpa [initialLive,order i hi id k hk] using no

private theorem erase_selected (w : InputWorld) (n : Nat) (ss after : Array Slot)
    (hit : Nat) (hi : hit < ss.size) (change_ : SlotChange w ss after hit true)
    (live : (ss[hit].alive.eval w.σ closedEnv).b = true)
    (first
      : ss[hit].packet = none → ∀ i < hit,(ss[i]!.alive.eval w.σ closedEnv).b = false)
    : owed w n ss
      = (if ss[hit].packet.isNone then
            [decodeMessage w.σ closedEnv n ss[hit].msg]
          else
            [])
        ++ owed w n after := by
  have ok (i : Nat) (small : i < ss.size) : initialLive w after i = (initialLive w ss i && (i != hit)) := by
    have eq := change_.2 i small
    simp only [initialLive,eq.2.1,eq.2.2.2,getElem!_pos ss i small,Bool.true_and,Bool.and_assoc]
    have diff : decide (hit = i) = (i == hit) := Bool.eq_iff_iff.mpr (by rw [decide_eq_true_eq,beq_iff_eq];exact eq_comm)
    rw [diff];rfl
  let ps := (List.range ss.size).filter (initialLive w ss)
  let image (i : Nat) := decodeMessage w.σ closedEnv n ss[i]!.msg
  have tail : owed w n after = (ps.erase hit).map image := by
    rw [owed_as_indices,change_.1,List.filter_congr (fun i mem => ok i (List.mem_range.mp mem))]
    rw [show ps.erase hit = ps.filter (· != hit) from List.Nodup.erase_eq_filter (List.nodup_range.filter _) _]
    simp only [ps,List.filter_filter]
    rw [show (fun i => (i != hit) && initialLive w ss i) = (fun i => initialLive w ss i && (i != hit)) from funext (fun _ => Bool.and_comm ..)]
    apply List.map_congr_left;intro i mem
    have lt := List.mem_range.mp (List.mem_filter.mp mem).1
    simp only [image,(change_.2 i lt).1,getElem!_pos ss i lt]
  rw [tail,owed_as_indices];change ps.map image = _
  cases ini : ss[hit].packet with
  | none =>
      have atHead : firstOK (initialLive w ss) hit :=
        ⟨
          by simp [initialLive,getElem!_pos,hi,ini,live],
          fun i hi => by simp [initialLive,first ini i hi]
        ⟩
      have head : ps.head? = some hit := by
        unfold ps;rw [List.head?_filter];exact (first_range hi _).2 atHead
      cases eq : ps with
      | nil => rw [eq] at head;contradiction
      | cons h t =>
          rw [eq] at head;cases head
          simp [image,getElem!_pos,hi]
  | some val =>
      have not : hit ∉ ps := by simp [ps,initialLive,ini,hi,getElem!_pos]
      rw [List.erase_of_not_mem not];rfl

private theorem preserved_order {w a b hit seen} (delta : SlotChange w a b hit seen)
    (old : OrderedSlots a)
    : OrderedSlots b := by
  intro j hj initial i lt
  have ja : j < a.size := delta.1 ▸ hj
  have k := (delta.2 j ja).2.1; rw [getElem!_pos b j hj] at k
  rw [(delta.2 i (Nat.lt_trans lt ja)).2.1]
  simpa only [getElem!_pos a i (Nat.lt_trans lt ja)] using old j ja (k ▸ initial) i lt

private theorem appended_order {w n d q a b} (append : AppendedSends w n d q a b)
    (old : OrderedSlots a)
    : OrderedSlots b := by
  obtain ⟨added,rfl,good,_⟩ := append
  intro j hj initial i lt
  by_cases earlier : j < a.size
  · rw [Array.getElem_append_left earlier] at initial
    have ii := Nat.lt_trans lt earlier
    rw [getElem!_pos _ i (by simp;omega),Array.getElem_append_left ii]
    simpa only [getElem!_pos a i ii] using old j earlier initial i lt
  · rw [Array.getElem_append_right (Nat.le_of_not_gt earlier)] at initial
    have bound : j - a.size < added.length := by simp at hj;omega
    have tag := (good added[j-a.size] (List.getElem_mem ..)).2.1
    rw [show added[j-a.size].packet = none from initial] at tag;contradiction

private theorem contents_mem {net : Network} {ch : Channel} {m : Model.Node.Message}
    : m ∈ contents net ch ↔ (⟨ch.1,ch.2,m⟩ : Model.Envelope) ∈ net := by
  unfold contents channelNet; rw [List.mem_map]; constructor
  · rintro ⟨⟨src,dst,x⟩,mem,rfl⟩
    obtain ⟨h,eq⟩ := List.mem_filter.mp mem
    have same := eq_of_beq eq; rcases ch with ⟨a,b⟩;cases same;exact h
  · intro hm;exact ⟨_,List.mem_filter.mpr ⟨hm,by simp [chOf]⟩,rfl⟩

private theorem eligible_candidate {w : InputWorld} {n : Nat} {ss : Array Slot} {i : Nat}
    (hi : i < ss.size) {p : Replay.Packet} (ini : ss[i].packet = none)
    (live : (ss[i].alive.eval w.σ closedEnv).b = true)
    (wire : Replay.Packet.ofMessage (decodeMessage w.σ closedEnv n ss[i].msg) = p)
    (rep : ∀ s ∈ ss,SlotRep w n s)
    : ∃ (j : Nat) (hj : j < (channelCandidates ss p).size),
        (channelCandidates ss p)[j] = (ss[i],i)
        ∧ (slotReady ss[i] p 0).eval w.σ closedEnv = .bool true := by
  have flag : ss[i].alive ≠ .bool false := by intro eq;rw [eq] at live;contradiction
  have mem : (ss[i],i) ∈ channelCandidates ss p := Array.mem_filter.mpr ⟨Array.mk_mem_zipIdx_iff_getElem?.mpr (getElem?_pos ss i hi),by simp [ini,flag]⟩
  have ready := (slotReady_spec (rep ss[i] (Array.getElem_mem ..)) p (by simp [ini])).2.2 ⟨live,wire⟩
  obtain ⟨j,hj,atJ⟩ := Array.getElem_of_mem mem; exact ⟨j,hj,atJ,ready⟩

private theorem choose_received {w env start seed machine r own kept}
    (v : BackwardAt env start seed w machine r own kept) (src dst : Nat)
    (p : Replay.Packet) (x : Model.Envelope) (pick : selectWire r src dst p = .ok x)
    (empty : r.queued = []) (head : x ∈ kept → ∃ rest, kept = x :: rest)
    : let input := machine.1.pool.getD (src,dst) #[]
      let cs := channelCandidates input p
      ∃ (j : Nat) (hj : j < cs.size),
        (slotReady cs[j].1 p 0).eval w.σ closedEnv = .bool true
        ∧ x = ⟨src,dst,decodeMessage w.σ closedEnv env.c.n cs[j].1.msg⟩
        ∧ (cs[j].1.packet = none ↔ x ∈ kept)
        ∧ (cs[j].1.packet = none
            → ∀ i < cs[j].2, (input[i]!.alive.eval w.σ closedEnv).b = false) := by
  let ss := machine.1.pool.getD (src,dst) #[]
  let cs := channelCandidates ss p
  obtain ⟨base,net⟩ := v.sim.reported
  obtain ⟨inNet,⟨srcEq,dstEq,wire⟩,_⟩ := (selectWire_iff ..).1 pick
  have payload := v.remaining (src,dst)
  have pack : (⟨src,dst,x.payload⟩ : Model.Envelope) = x := by cases x; simp_all
  by_cases initial : x ∈ kept
  · obtain ⟨rest,h⟩ := head initial
    have first : owed w env.c.n ss = x.payload::contents rest (src,dst) := by
      rw [payload,h];simp [contents,channelNet,chOf,srcEq,dstEq]
    obtain ⟨i,hi,ini,alive,m,pre⟩ := choose_initial w env.c.n ss x.payload _ first (v.ordered _)
    obtain ⟨j,hj,eq,ready⟩ := eligible_candidate hi ini alive ((congrArg Replay.Packet.ofMessage m).trans wire) (net.slots (src,dst))
    refine ⟨j,hj,?_,?_,?_,?_⟩
    · rw [eq];exact ready
    · rw [eq,m,pack]
    · rw [eq];exact iff_of_true ini initial
    · rw [eq];exact fun _ => pre
  · have pool : ChannelRep w env.c.n src dst r ss := (net.pool (src,dst)).trans
      (((show base.Perm r.state.network by simpa [empty] using net.network).filter (fun x => chOf x == (src,dst))).map (·.payload))
    have selected := (delivery_selection_iff pool (net.slots (src,dst)) p x.payload).1 (pack ▸ pick)
    obtain ⟨slot,k,mem,ready,eq⟩ := selected.1
    have member := Array.fst_mem_of_mem_zipIdx (Array.mem_filter.mp mem).1
    obtain ⟨j,hj,atJ⟩ := Array.getElem_of_mem mem
    have reported : slot.packet ≠ none := by
      intro no
      have lit := ((slotReady_spec (net.slots _ _ member) p (by simp [no])).2.1 ready).1
      have owedSlot : x.payload ∈ owed w env.c.n ss := List.mem_map.mpr ⟨slot,List.mem_filter.mpr
        ⟨Array.mem_toList_iff.mpr member,by simp [no,lit]⟩,eq⟩
      exact initial (pack ▸ contents_mem.mp (payload ▸ owedSlot))
    refine ⟨j,hj,?_,?_,?_,?_⟩
    · rw [atJ];exact ready
    · rw [atJ,eq,pack]
    · rw [atJ];exact iff_of_false reported initial
    · rw [atJ];exact fun impossible => (reported impossible).elim

private theorem trial_types {w : InputWorld} {n : Nat} (ss : Array Slot)
    (p : Replay.Packet) (m : SMsg) {sel : Tm} (ws : TmWF w.I emptySlots 0 sel .int)
    (rep : ∀ s ∈ ss,SlotRep w n s)
    (msg : ListWF w.I emptySlots 0 (Ctx.entrySrts ⟨n⟩) (msgEntries m)) (ir : Program)
    : let out := (slotScan (channelCandidates ss p) sel p m ss ir 0).2
      (CommandsWF w.I ir → CommandsWF w.I out) ∧ out.inputs = ir.inputs := by
  let cs := channelCandidates ss p
  let valid (acc : Picks) := acc.1.size = ss.size ∧ ∀ s ∈ acc.1, TmWF w.I emptySlots 0 s.alive .bool
  have step (i : Nat) (hi : i < cs.size) (acc : Picks) (v : valid acc) :
      valid (afterTrial cs sel i acc) ∧ ∀ a ∈ trialGuards cs sel p m i acc,TmWF w.I emptySlots 0 a.1 .bool := by
    let a := cs[i]
    have mem := Array.mem_filter.mp (Array.getElem_mem (xs := cs) hi)
    have src := Array.mem_zipIdx' mem.1
    have sr := rep a.1 (Array.fst_mem_of_mem_zipIdx mem.1)
    let g : Tm := eqK sel i 0
    have wg : TmWF w.I emptySlots 0 g .bool := wf_eqK ws i
    let live := andL [a.1.alive,notT g 0] 0
    have wl : TmWF w.I emptySlots 0 live .bool := wf_andL (by simpa using And.intro sr.1 (wf_not wg))
    have put : (afterTrial cs sel i acc).1 = acc.1.set! a.2 {a.1 with alive := live} := by simp [afterTrial,getElem!_pos,hi,a,live,g]
    have wr := (slotReady_spec sr p (Bool.and_eq_true_iff.mp mem.2).1).1
    have sym : TmWF w.I emptySlots 0 (if a.1.packet.isNone && a.2 > 0 then impliesT g (notT acc.1[a.2-1]!.alive 0) 0 else .bool true) .bool := by
      split
      · have hk : a.2-1 < acc.1.size := v.1 ▸ Nat.lt_of_le_of_lt (Nat.sub_le ..) src.1
        rw [getElem!_pos acc.1 _ hk];exact wf_implies wg (wf_not (v.2 _ (Array.getElem_mem ..)))
      · exact .bool
    have amb : TmWF w.I emptySlots 0 (ambiguityGuard p cs.size m a.1 0) .bool := by
      cases p <;> first | exact .bool | skip
      rename_i aep
      by_cases why : (cs.size > 1 && aep.prev_idx < aep.idx) = true
      · simp only [ambiguityGuard,why,ite_true,reader_bind];obtain ⟨L,enc⟩ := sr.2.1;exact wf_implies wr (comparePayload_wf msg enc.entries.wf _ _)
      · simp only [ambiguityGuard,why];exact .bool
    constructor
    · refine ⟨by rw [put];simp [Array.set!_eq_setIfInBounds,v.1],?_⟩
      intro s hs;rw [put] at hs
      obtain ⟨j,hj,eq⟩ := Array.getElem_of_mem hs
      simp only [Array.set!_eq_setIfInBounds,Array.size_setIfInBounds] at hj eq
      rw [Array.getElem_setIfInBounds hj] at eq
      split at eq <;> cases eq <;> first | exact wl | exact v.2 _ (Array.getElem_mem ..)
    · simp only [trialGuards,getElem!_pos cs i hi,List.forall_mem_cons,List.not_mem_nil,false_implies,implies_true,and_true]
      exact ⟨wf_implies wg wr,sym,amb⟩
  have loop (is : List Nat) (acc : Picks) (legal : ∀ i ∈ is,i < cs.size) (ok : valid acc) :
      ∀ a ∈ (scanAlong cs sel p m acc is).2,TmWF w.I emptySlots 0 a.1 .bool := by
    induction is generalizing acc with
    | nil => simp [scanAlong]
    | cons h is ih =>
        have v := step h (legal h (by simp)) acc ok
        exact List.forall_mem_append.mpr
          ⟨v.2,ih _ (fun x mem => legal x (by simp [mem])) v.1⟩
  let checks := (scanAlong cs sel p m (ss,#[]) (List.range cs.size)).2
  have all := loop (List.range cs.size) (ss,#[]) (fun i hi => List.mem_range.mp hi) ⟨rfl,fun x mem => (rep x mem).1⟩
  have eq : (slotScan cs sel p m ss ir 0).2 = (requireBatch checks.toArray ir 0).2 := congrArg Prod.snd (run_slotScan cs sel p m ss ir)
  dsimp only;rw [eq]
  exact ⟨
    fun old =>
      (require_batch_wf checks.toArray (fun a ha => all a (List.mem_toArray.mp ha))
        old).1,
    requireBatch_inputs ..
  ⟩

private theorem related_lookup {w n sys r} (table : TableRel w n sys r) {i : Nat}
    (hi : i < n)
    : ∃ st,CCF.MultiNodeTransitionSystem.nodeState r.state i = some st
            ∧ NodeStateEqOn n (decodeNode w.σ closedEnv n sys.nodes[i]!) st := by
  obtain ⟨f,order,eq⟩ := table
  refine ⟨f i,?_,eq i hi⟩
  change CCF.MultiNodeTransitionSystem.nodeState ({nodes := r.state.nodes} : Model.State) i = _;rw [order];exact table_lookup f i hi

private theorem replay_entries_legal {w n sys r} (table : TableRel w n sys r)
    : ∀ a ∈ r.state.nodes,∀ x ∈ a.2.log,Gen.EntryWithin n x := by
  obtain ⟨f,order,eq⟩ := table;intro a mem x hx;rw [order] at mem
  obtain ⟨i,hi,rfl⟩ := List.mem_map.mp mem
  have log := congrArg Model.Node.NodeState.log (restrictNode_rep (eq i (List.mem_range.mp hi)))
  change decodeLog w.σ closedEnv n sys.nodes[i]!.log = (f i).log at log
  exact log_entries_within n _ x (log ▸ hx)

private theorem local_enabled (header : Replay.Header) (r : Replay.ReplayState)
    (self : Nat) (i : Model.Node.Input) (name : String) {state : Model.Node.NodeState}
    (found : CCF.MultiNodeTransitionSystem.nodeState r.state self = some state)
    : (r.run header (.local self i) name).isOk
      ↔ ConcreteGate r.state.nodes i
        ∧ (Model.Node.act (.record self) self state i {}).isSome := by
  rw [run_exists,network_local]
  have eff : (∃ z, effects r.state.nodes self (.internal i) = some z) ↔ (Model.Node.act (.record self) self state i {}).isSome := by
    unfold effects
    rw [show CCF.MultiNodeTransitionSystem.nodeState ({nodes := r.state.nodes} : Model.State) self = _ from found]
    change (∃ z,(Model.Node.act (.record self) self state i {} >>= fun v => pure _) = some z) ↔ _
    cases Model.Node.act (.record self) self state i {} <;> simp [Bind.bind,Option.bind,Pure.pure]
  have existsMap {α β} (opt : Option α) (f : α → β) : (∃ y,opt.map f = some y) ↔ ∃ x,opt = some x := by cases opt <;> simp
  rw [existsMap]
  cases i <;> first | exact iff_true_intro trivial | simpa only [localEffects,ConcreteGate,true_and] using eff | skip
  rename_i xs
  simp only [localEffects,ConcreteGate]
  split <;> simp_all

private def normalizedReplay (w : InputWorld) (env : Env) (sys : Sys)
    (r : Replay.ReplayState) :=
  {r with state.nodes := currentNodes w env sys}

private theorem related_some {α β} {R : α → β → Prop} {a b} (r : Option.Rel R a b)
    : a.isSome = b.isSome := by cases r <;> rfl

private theorem local_to_normal (spec : NodeModelSpecs) {w env sys r}
    (fields : StateFields w env.c.n sys) (table : TableRel w env.c.n sys r) {self : Nat}
    (hs : self < env.c.n) {name} (id : env.header.nodeId name = .ok self)
    (i : Model.Node.Input) (o : Replay.Origin) (n : env.header.declared.length = env.c.n)
    (success : (Replay.runInstruction env.header r (.action (.local name i) o)).isOk)
    : InputWithin env.c.n i
      ∧ (Replay.runInstruction env.header (normalizedReplay w env sys r)
          (.action (.local name i) o)).isOk := by
  have legal := local_run_ids env r self name id n.symm (replay_entries_legal table) i o success
  let norm := normalizedReplay w env sys r
  obtain ⟨st,lookup,rel⟩ := related_lookup table hs
  obtain ⟨L,enc⟩ := fields.2.1 self hs
  have both := spec.step_congr (L := L) (.internal i) hs (nodeEnc_within enc) rel legal
  have rs := local_checks_skip env.header r name self id i (n ▸ legal) o
  rw [rs] at success
  obtain ⟨gate,node⟩ := (local_enabled env.header r self i _ lookup).1 success
  obtain ⟨f,ordered,equiv⟩ := table
  have allow : ConcreteGate (currentNodes w env sys) i := by
    cases i <;> first | trivial | skip
    rename_i xs
    have v := committed_ext (current_restricted w env sys r.state ordered equiv) xs
    exact v.trans gate
  refine ⟨legal,?_⟩; rw [local_checks_skip env.header norm name self id i (n ▸ legal) o]
  apply (local_run_iff env sys w norm self hs rfl i _).2
  exact ⟨allow,(related_some both).trans node⟩

private theorem backup_to_normal (spec : NodeModelSpecs) {w env sys r}
    (fields : StateFields w env.c.n sys) (table : TableRel w env.c.n sys r) {self : Nat}
    (hs : self < env.c.n) {name} (id : env.header.nodeId name = .ok self) (k v : Nat)
    (o : Replay.Origin)
    (success
      : (Replay.runInstruction env.header r (.action (.initAsBackup name k v) o)).isOk)
    : (Replay.runInstruction env.header (normalizedReplay w env sys r)
        (.action (.initAsBackup name k v) o)).isOk := by
  let norm := normalizedReplay w env sys r
  obtain ⟨st,lookup,rel⟩ := related_lookup table hs
  obtain ⟨pair,found,enabled⟩ := (backup_reference env.header r name self k v o id st lookup).1 success
  let entries := pair.2.log.take k
  have legal : InputWithin env.c.n (.initAsBackup entries) := fun x hx =>
    replay_entries_legal table pair (List.mem_of_find?_eq_some found) _ (List.mem_of_mem_take hx)
  obtain ⟨L,enc⟩ := fields.2.1 self hs
  have both := spec.step_congr (L := L) (.internal (.initAsBackup entries)) hs (nodeEnc_within enc) rel legal
  obtain ⟨f,ord,equiv⟩ := table
  have nodes := current_restricted w env sys r.state ord equiv
  obtain ⟨choice,hit,same⟩ := source_ext (a := r) (b := norm) nodes.symm k v entries ⟨pair,found,rfl⟩
  refine (backup_reference env.header norm name self k v o id _ (lookup_current w env sys rfl self hs)).2 ⟨choice,hit,?_⟩
  rw [← same]
  change Option.Rel _ (Model.Node.initAsBackup _ entries {}) (Model.Node.initAsBackup st entries {}) at both
  exact (related_some both).trans enabled

private theorem receive_to_normal (spec : NodeModelSpecs) {w env sys r}
    (fields : StateFields w env.c.n sys) (table : TableRel w env.c.n sys r)
    {src dst : Nat} (hs : src < env.c.n) (hd : dst < env.c.n) {a b}
    (ids : env.header.nodeId a = .ok src) (idt : env.header.nodeId b = .ok dst)
    (m : Model.Node.Message) (bounded : ∃ L,MessageWithin env.c.n L m) (p : Replay.Packet)
    (o : Replay.Origin) (selected : selectWire r src dst p = .ok ⟨src,dst,m⟩)
    (success : (Replay.runInstruction env.header r (.action (.receive a b p) o)).isOk)
    : (Replay.runInstruction env.header (normalizedReplay w env sys r)
        (.action (.receive a b p) o)).isOk := by
  let norm := normalizedReplay w env sys r
  let e : Model.Envelope := ⟨src,dst,m⟩
  obtain ⟨st,lookup,rel⟩ := related_lookup table hd
  obtain ⟨k,enc⟩ := fields.2.1 dst hd;obtain ⟨L,legal⟩ := bounded
  have within : MessageWithin env.c.n (max k L) m := by
    have le := Nat.le_max_right k L
    cases m <;> simp_all [MessageWithin] <;> omega
  have both := spec.step_congr (L := max k L) (.receive src m) hd (nodeEnc_within (nodeEnc_widen enc (Nat.le_max_left ..))) rel ⟨hs,within⟩
  rw [show (Replay.runInstruction env.header r (.action (.receive a b p) o)) = r.run env.header (.deliver e) "receive" from (by
    simp only [Replay.runInstruction,ids,idt,Bind.bind,Except.bind,show Replay.selectPacket r src dst p = .ok e from selected])] at success
  obtain ⟨out,next⟩ := (run_exists ..).1 success
  rw [network_deliver _ _ _ ((selectWire_iff ..).1 selected).1] at next
  have exec : (Model.Node.receive (.record dst) dst src st m {}).isSome := by
    unfold effects at next
    rw [show CCF.MultiNodeTransitionSystem.nodeState ({nodes := r.state.nodes} : Model.State) e.target = _ from lookup] at next
    cases ok : Model.Node.receive (.record dst) dst src st m {}
    · change (Option.map _ ((Model.Node.receive (.record dst) dst src st m {}) >>= fun pair => pure _) : Option Model.State) = some out at next
      rw [ok] at next;contradiction
    · rfl
  have pick : selectWire norm src dst p = .ok e := (selectWire_iff ..).2 ((selectWire_iff ..).1 selected)
  rw [run_selected_receive w env sys norm hd rfl a b ids idt o m pick]
  change Option.Rel _ (concreteReceive w env sys src dst m) (Model.Node.receive (.record dst) dst src st m {}) at both
  exact (related_some both).trans exec

private theorem all_initial {w : InputWorld} (n : Nat) (slots : Array Slot)
    (init : ∀ s ∈ slots,s.packet = none)
    : owed w n slots = channelPayloads w n slots ∧ OrderedSlots slots := by
  have f := List.filter_congr (l := slots.toList) (p := fun s => s.packet.isNone && (s.alive.eval w.σ closedEnv).b)
    (q := fun s => (s.alive.eval w.σ closedEnv).b) (fun s mem => by simp [init s (Array.mem_toList_iff.mp mem)])
  exact ⟨congrArg (List.map (fun s : Slot => decodeMessage w.σ closedEnv n s.msg)) f,fun j hj _ i hi => by
    rw [getElem!_pos slots i (Nat.lt_trans hi hj)];exact init _ (Array.getElem_mem ..)⟩

private theorem owes_seed {env gs seed sys w}
    (layout
      : AtCut env seed (cutMessages seed) (sortedChannels (receiveTable env gs)).toList
          sys w)
    (yes : w.seeded = true)
    (fit
      : ∀ ch,(channelNet seed.network ch).length
              ≤ min ((receiveTable env gs).getD ch 0) env.cfg.Q)
    : ∀ ch,
        owed w env.c.n (sys.pool.getD ch #[]) = contents seed.network ch
        ∧ OrderedSlots (sys.pool.getD ch #[]) := by
  obtain ⟨_,bs,_,_,_,_,blocks,_,pool⟩ := layout
  intro ch
  have keys := countedKeys blocks
  have lookup : sys.pool.getD ch #[] = ((bs.find? (fun b => b.1 == ch)).map (·.2.2.2)).getD #[] := by
    rw [pool];simpa only [installPools,Std.HashMap.getD_empty] using installed_channel bs ∅ ch (keys.nodup_iff.mpr Std.HashMap.nodup_keys)
  rw [lookup]
  cases pick : bs.find? (fun b => b.1 == ch) with
  | none =>
      have notIn : ch ∉ bs.map (·.1) := by
        intro mem; obtain ⟨b,hb,eq⟩ := List.mem_map.mp mem;exact (List.find?_eq_none.mp pick b hb) (beq_iff_eq.mpr eq)
      have absent : ch ∉ receiveTable env gs :=
        fun hm => notIn (keys.mem_iff.mpr (by simpa using hm))
      have cap := fit ch;rw [Std.HashMap.getD_eq_fallback absent] at cap
      have empty : channelNet seed.network ch = [] :=
        List.length_eq_zero_iff.mp (by omega)
      exact ⟨by simp [contents,empty,owed],by intro i hi; contradiction⟩
  | some b =>
      have mem := List.mem_of_find?_eq_some pick
      have key : b.1 = ch :=
        eq_of_beq (List.find?_some (p := fun b : BlockResult => b.1 == ch) pick)
      have block := blocks.2 b mem
      obtain ⟨initial,all⟩ := block_links block
      have pair : (b.1,b.2.1) ∈ bs.map (fun x => (x.1,x.2.1)) :=
        List.mem_map.mpr ⟨b,mem,rfl⟩
      rw [blocks.1] at pair
      obtain ⟨⟨c,k⟩,found,eq⟩ := List.mem_map.mp pair
      have count : (receiveTable env gs)[c]? = some k :=
        Std.HashMap.mem_toArray_iff_getElem?_eq_some.mp
          ((sortedChannels_perm _).mem_iff.mp (Array.mem_toList_iff.mp found))
      have get : (receiveTable env gs).getD c 0 = k := by
        simp [Std.HashMap.getD_eq_getD_getElem?,count]
      have capacity := fit c;rw [get,(Prod.mk.inj eq).1,(Prod.mk.inj eq).2] at capacity
      have seeded :=
        channel_decode_seeded block (by simpa [cutMessages] using capacity) yes
      have vals :=
        congrArg (List.map (fun z : Model.Envelope => z.payload)) (all.symm.trans seeded)
      simp only [List.map_map,Function.comp_def] at vals
      have flags := all_initial (w := w) env.c.n b.2.2.2 (fun z hz => (initial z hz).1)
      change (channelPayloads w env.c.n b.2.2.2).map id = (cutMessages seed b.1).map id at vals
      simp only [List.map_id] at vals
      exact ⟨flags.1.trans (key ▸ vals),flags.2⟩

private theorem begin_backward (env : Env) (gs : Array Replay.Group) (pos : 0 < env.c.n)
    (seed : Model.State) (bounds : StateWithin env.c.n env.cfg.Q env.L seed)
    (inv
      : env.cfg.invariant = true → InitInvariant.check env.header.bootstrap seed = .ok ())
    (replay : (Replay.replayFrom env.header {state := seed} gs).isOk)
    (trimmed
      : (seed.network.map chOf).Sublist
          ((Instructions gs).filterMap (receiveChannel env.header)))
    : let m := preparedMachine env gs
      ∃ (w : InputWorld),Accepts m.2 w.σ
                          ∧ BackwardAt env m.1 seed w m {state := seed} none
                              seed.network := by
  let items := (sortedChannels (receiveTable env gs)).toList
  have eq := preparedMachine_eq env gs (replay_resolves_receives replay)
  have legal (ch : Channel) (x) (mem : x ∈ cutMessages seed ch) : MessageWithin env.c.n env.L x := by
    obtain ⟨e,he,rfl⟩ := List.mem_map.mp mem;exact (bounds.2.2.1 e (List.mem_filter.mp he).1).2.2
  have frame := initMachine_spec env items seed (cutMessages seed) pos bounds inv legal
  let p := (initMachine env items {} 0).2; let sys := (initMachine env items {} 0).1
  have ok : InputsOK p := init_inputs env items {} 0 (by simp [InputsOK])
  obtain ⟨τ,h,_,nf,wf,layout⟩ := frame.realize {} (by simp [ProgramWF]) (by simp [InputsOK]) (fun _ => .int 0) (by simp [Accepts,ProgramModels]) ok
  let w := actualWorld ok h true
  have cap (ch : Channel) : (channelNet seed.network ch).length ≤ min ((receiveTable env gs).getD ch 0) env.cfg.Q := by
    simpa [receiveTable,channelCounts,count_value,Nat.min_comm,channelNet]
      using trim_channel_capacity bounds trimmed ch
  obtain ⟨perm,f,ord,rel⟩ := cutReadback layout rfl cap
  obtain ⟨reported,linked⟩ := (simulation_start layout).reported
  have base := simulation_start layout
  have initSeq := owes_seed layout rfl cap
  obtain ⟨canon,bs,nodes,shared,table,queued,blocks,initial,_⟩ := layout
  have cell (i : Nat) : sys.nodes[i]! = sys.initial[i]!.1 := by
    rw [show sys.nodes = sys.initial.map Prod.fst from table];by_cases hi : i < sys.initial.size
    · simp [getElem!_pos,hi]
    · simp [getElem!_neg,hi];rfl
  have rows : TableRel w env.c.n sys {state := seed} := ⟨f,ord,fun i hi => cell i ▸ rel i hi⟩
  have simulation : SimulationAt env w sys sys {state := seed} none := {base with
    rows := rows,reported := ⟨reported,linked.network.trans perm,linked.pool,linked.queue,linked.slots⟩}
  have cutEq : restrictedNodes env.c.n (decodeCut w.σ closedEnv env.c.n sys) = restrictedNodes env.c.n seed := by
    simp only [restrictedNodes,decodeCut,cutNodes,ord,List.map_map]
    exact List.map_congr_left (fun i hi => congrArg (i,·) (restrictNode_rep (rel i (List.mem_range.mp hi))))
  rw [eq]
  refine ⟨
    w,
    ⟨nf,h⟩,
    simulation,
    wf,
    ok,
    rfl,
    fun i hi => (nodes.2.1 i hi).1,?_,
    cutEq,
    perm,
    inv,
    fun yes => nodes.2.2.1 (shared.trans yes),
    fun ch => (initSeq ch).1,
    fun ch => (initSeq ch).2
  ⟩
  intro slot mem;rw [show sys.initialSlots = joinedInitial #[] bs from initial] at mem
  obtain ⟨b,hb,hx⟩ := List.mem_flatMap.mp (show slot ∈ bs.flatMap (fun b => b.2.2.1.toList) by simpa [joinedInitial] using mem)
  obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem (Array.mem_toList_iff.mp hx)
  have row := (blocks.2 b hb).slot i ((blocks.2 b hb).initialSize ▸ hi)
  exact ⟨row.2.2.1.wf,row.2.2.2.1⟩

private theorem world_refl (w : InputWorld) : ExtendsWorld w w := fun _ _ h => ⟨h,rfl⟩

private theorem world_comp {a b c} (ab : ExtendsWorld a b) (bc : ExtendsWorld b c)
    : ExtendsWorld a c := by
  intro i s h;have old := ab i s h;have new := bc i s old.1;exact ⟨new.1,new.2.trans old.2⟩

private theorem equal_world {a b : InputWorld} (sort : a.I = b.I) (value : a.σ = b.σ)
    : ExtendsWorld a b :=
  fun i _ h => ⟨congrFun sort i ▸ h, (congrFun value i).symm⟩

private def StepWitness (env : Env) (old new : InputWorld) (m : Machine)
    (kept : Network) :=
  ExtendsWorld old new
  ∧ new.I = inputSorts m.2
  ∧ ProgramWF m.2
  ∧ Accepts m.2 new.σ
  ∧ ∀ ch,
      owed new env.c.n (m.1.pool.getD ch #[]) = contents kept ch
      ∧ OrderedSlots (m.1.pool.getD ch #[])

private theorem back_step_eqPool {env start seed w m r own kept}
    (old : BackwardAt env start seed w m r own kept) {new out} (ext : ExtendsWorld w new)
    (sort : new.I = inputSorts out.2) (wf : ProgramWF out.2)
    (accepted : Accepts out.2 new.σ) (pool : out.1.pool = m.1.pool)
    : StepWitness env w new out kept := by
  obtain ⟨base,net⟩ := old.sim.reported
  refine ⟨ext,sort,wf,accepted,?_⟩; intro ch;rw [pool]
  exact ⟨(ExtendsWorld.slots ext (net.slots ch)).2.trans (old.remaining ch),old.ordered ch⟩

private theorem snapshot_witness (spec : NodeModelSpecs) {env start seed w m r own kept}
    (old : BackwardAt env start seed w m r own kept) (pos : 0 < env.c.n)
    (n : env.header.declared.length = env.c.n) (idx : Nat) (group name : String)
    (s : Replay.StateSnapshot) (o : Replay.Origin) (next : Replay.ReplayState)
    (success : Replay.runInstruction env.header r (.observeNodeState name s o) = .ok next)
    (sat : Accepts m.2 w.σ)
    : StepWitness env w w (advance env idx (group,.observeNodeState name s o) m)
        kept := by
  obtain ⟨f,order,rows⟩ := old.sim.rows
  have h := snapshot_advance spec env m idx w r (current_restricted w env m.1 r.state order rows) old.sim.fields n pos group name s o
  have observe : Replay.runInstruction env.header r (.observeNodeState name s o) = .ok r := by
    change ((Replay.observeState env.header name s r >>= fun _ => pure r) : Except String Replay.ReplayState) = .ok _ at success ⊢
    cases chk : Replay.observeState env.header name s r <;> rw [chk] at success <;> first | contradiction | rfl
  have sort : w.I = inputSorts (advance env idx (group,.observeNodeState name s o) m).2 :=
    old.sorts.trans (funext fun i => by simp only [inputSorts,h.2.1])
  have pre : CommandsWF w.I m.2 := old.sorts ▸ old.wf
  exact back_step_eqPool old (world_refl w) sort (wf_iff_raw sort (h.2.2.1 pre))
    (h.2.2.2.2 ⟨sat,observe⟩) (congrArg Sys.pool h.1)

private theorem local_witness (spec : NodeModelSpecs) {env start seed w m r own kept}
    (old : BackwardAt env start seed w m r own kept)
    (n : env.header.declared.length = env.c.n) (idx : Nat) (group name : String)
    (input : Model.Node.Input) (o : Replay.Origin) (next : Replay.ReplayState)
    (success
      : Replay.runInstruction env.header r (.action (.local name input) o) = .ok next)
    (sat : Accepts m.2 w.σ)
    : StepWitness env w w (advance env idx (group,.action (.local name input) o) m)
        kept := by
  let pre := (setInstruction idx m.2 0).2
  cases id : env.header.nodeId name with
  | error err =>
      simp only [Replay.runInstruction,id,Bind.bind,Except.bind] at success;contradiction
  | ok self =>
      have hs : self < env.c.n := n ▸ declared_index id
      let norm := normalizedReplay w env m.1 r
      have ⟨legal,replay⟩ := local_to_normal spec old.sim.fields old.sim.rows hs id input o n (by rw [success];rfl)
      have sim :=
        localStep_exact spec w env m.1 norm old.sim.fields rfl n self hs name id input o
          pre
      let out := executeLocal env m.1 self input pre 0
      have eq : advance env idx (group,.action (.local name input) o) m = out := by
        change (runState env (m.1,pre) (Gen.nodeId name >>= fun self => Gen.localStep self input)).2 = _
        rw [runState_bind,nodeId_resolves env _ _ id];rfl
      rw [eq]
      have ins : out.2.inputs = m.2.inputs := sim.2.1
      have sort : w.I = inputSorts out.2 :=
        old.sorts.trans (funext fun i => by simp only [inputSorts,ins])
      have before : CommandsWF w.I m.2 := old.sorts ▸ old.wf
      have position := positioned w idx m.2
      have raw :=
        congrArg (fun z : (Unit × Sys) × Program => (z.1.2,z.2))
          (local_eq env m.1 self input legal pre)
      change out = executeNode env m.1 self (fun st => Gen.act env.c self st input) (Replay.Step.local "" input).name _ 0 at raw
      have pool : out.1.pool = m.1.pool := by rw [raw,runStep_eq]
      exact back_step_eqPool old (world_refl w) sort
        (wf_iff_raw sort (sim.1 (position.1 before)))
        (sim.2.2.2.2 ⟨position.2.2 sat,replay⟩) pool

private theorem init_input_frame (env : Env) (sys : Sys) (self k v : Nat) (p : Program)
    : (executeInit env sys self k v p 0).2.inputs
      = if k = 0 then p.inputs else (choice sys.nodes.size p 0).2.inputs := by
  split
  · rename_i eq;subst k;rw [executeInit_eq,runStep_eq,require_inputs];exact require_inputs p _ _
  · exact init_choice_inputs env sys self k v (by assumption) p

private theorem init_witness (spec : NodeModelSpecs) {env start seed w m r own kept}
    (old : BackwardAt env start seed w m r own kept)
    (n : env.header.declared.length = env.c.n) (idx : Nat) (group name : String)
    (k v : Nat) (o : Replay.Origin) (next : Replay.ReplayState)
    (success
      : Replay.runInstruction env.header r (.action (.initAsBackup name k v) o)
        = .ok next)
    (sat : Accepts m.2 w.σ)
    : ∃ new,
        StepWitness env w new
          (advance env idx (group,.action (.initAsBackup name k v) o) m) kept := by
  let pre := (setInstruction idx m.2 0).2
  cases id : env.header.nodeId name with
  | error err =>
      simp only [Replay.runInstruction,id,Bind.bind,Except.bind] at success;contradiction
  | ok self =>
      have hs : self < env.c.n := n ▸ declared_index id
      let norm := normalizedReplay w env m.1 r
      have replay :=
        backup_to_normal spec old.sim.fields old.sim.rows hs id k v o
          (by rw [success];rfl)
      have eq
          : advance env idx (group,.action (.initAsBackup name k v) o) m
            = executeInit env m.1 self k v pre 0 := by
        change (runState env (m.1,pre) (Gen.nodeId name >>= fun self => Gen.initFrom self k v)).2 = _
        rw [runState_bind,nodeId_resolves env _ _ id];rfl
      rw [eq]
      let out := executeInit env m.1 self k v pre 0
      have preOk : InputsOK pre := old.legal
      have preWF : ProgramWF pre :=
        (positioned w idx m.2).1 (old.sorts ▸ old.wf)
        |> wf_iff_raw (q := pre) (new := w) old.sorts
      have preSat : Accepts pre w.σ := (positioned w idx m.2).2.2 sat
      let previous := actualWorld preOk preSat.2 false
      have ex : ExtendsWorld w previous := equal_world old.sorts rfl
      have same := (stepFields_extend (env := env) ex old.sim.fields)
      have outOk : InputsOK out.2 := frame_initFrom self k v env m.1 pre 0 preOk
      obtain ⟨new,e,accepted,wf⟩ :=
        initFrom_complete spec env m.1 norm self k v hs name id o pre preWF preOk w.σ
          preSat same.1 same.2.symm replay
      let final := actualWorld outOk accepted.2 false
      have extending : ExtendsWorld w final := by
        intro i s h
        have atP : inputSorts pre i = some s := congrFun old.sorts i ▸ h
        by_cases inside : i < pre.inputs.size
        · have val := (world_comp ex e i s h).2
          refine ⟨?_,val⟩
          have big : ProgramPrefix pre out.2 := Forward.init self k v env m.1 pre 0
          have cv := big.covers (same_initialWorld outOk accepted.2)
          have sortVal : pre.inputs[i].2 = s := by
            simpa [inputSorts,inside,getElem?_pos] using atP
          exact (cv i inside).1.trans (congrArg some sortVal)
        · simp [inputSorts,getElem?_neg pre.inputs i inside] at atP
      have pool : out.1.pool = m.1.pool := by unfold out;rw [executeInit_eq,runStep_eq]
      exact ⟨final,back_step_eqPool old extending rfl wf accepted pool⟩

private theorem send_finished (h : Replay.Header) (a b : Replay.ReplayState)
    (ss : List Replay.NativeSend) (o : Replay.Origin)
    (done : Replay.runInstruction h a (.observeSends ss o) = .ok b)
    : Replay.runInstruction h a (.observeSends ss o) = .ok {a with queued := []} := by
  unfold Replay.runInstruction at done ⊢
  change ((forIn ss a.queued (matchSent h)) >>= fun q => _) = _ at done ⊢
  cases run : forIn ss a.queued (matchSent h) with
  | error => rw [run] at done;contradiction
  | ok q =>
      rw [run] at done
      cases q <;> first | rfl | simp [Bind.bind,Except.bind,throw,throwThe,MonadExceptOf.throw] at done

private theorem send_witness {env start seed w m r own kept}
    (old : BackwardAt env start seed w m r own kept)
    (_n : env.header.declared.length = env.c.n) (idx : Nat) (group : String)
    (ss : List Replay.NativeSend) (o : Replay.Origin)
    (previous : ∀ s, own = some s → s = group) (next : Replay.ReplayState)
    (success : Replay.runInstruction env.header r (.observeSends ss o) = .ok next)
    (sat : Accepts m.2 w.σ)
    : ∃ new,
        StepWitness env w new (advance env idx (group,.observeSends ss o) m) kept := by
  let pre := (setInstruction idx m.2 0).2
  let sys := m.1
  have preOk : InputsOK pre := old.legal
  have preWF : ProgramWF pre := wf_iff_raw (q := pre) (new := w) old.sorts ((positioned w idx m.2).1 (old.sorts ▸ old.wf))
  have preSat : Accepts pre w.σ := (positioned w idx m.2).2.2 sat
  let prev := actualWorld preOk preSat.2 false
  have ex : ExtendsWorld w prev := equal_world old.sorts rfl
  obtain ⟨base,net⟩ := old.sim.reported
  have replay := send_finished env.header r next ss o success
  obtain ⟨expected,resolve,perm⟩ := (replay_observeSends_iff ..).1 replay
  have targets : ∀ a ∈ expected,a.1 < env.c.n := by
    intro a ma;obtain ⟨e,he,rfl⟩ := List.mem_map.mp (perm.mem_iff.mp ma);exact old.sim.bounded e he
  have image : r.queued.map wireImage = (decodeSends w.σ closedEnv env.c.n sys.queued).map (fun (d,m) => (d,Replay.Packet.ofMessage m)) := by
    rw [net.queue];simp [wireImage,List.map_map,Function.comp_def]
  have actor : ∃ act,advance env idx (group,.observeSends ss o) m = executeSends env sys act ss pre 0 := by
    cases ss with
    | nil => exact ⟨0,rfl⟩
    | cons hd tl =>
        have nonempty : expected ≠ [] := by
          intro nil;rw [nil,images_cons] at resolve
          cases hx : env.header.nodeId hd.target <;> rw [hx] at resolve <;>
            first | contradiction | (cases h : nativeImages env.header tl <;> rw [h] at resolve <;> simp [Except.toOption,Bind.bind,Option.bind,Pure.pure] at resolve)
        have queued : r.queued ≠ [] := by
          intro nil;rw [nil] at perm;exact nonempty (List.perm_nil.mp perm)
        obtain ⟨e,rest,rq⟩ := List.exists_cons_of_ne_nil queued
        obtain ⟨name,owner,lookup⟩ := old.sim.source e (by rw [rq];simp)
        have id := previous name owner ▸ lookup
        refine ⟨e.source,?_⟩
        change (runState env (sys,pre) (Gen.nodeId group >>= fun self => Gen.observeSends self (hd::tl))).2 = _
        rw [runState_bind,nodeId_resolves env _ _ id];rfl
  obtain ⟨act,normal⟩ := actor;rw [normal]
  obtain ⟨new,sort,extend,model,wf⟩ := observeSends_complete env sys act ss r o expected resolve targets old.sim.bounded pre preWF preOk w.σ preSat
    (queue_extends ex (origin_queue old.sim)).1 image replay
  have ext := world_comp ex extend
  let out := executeSends env sys act ss pre 0
  have outOK : InputsOK out.2 := frame_observeSends act ss env sys pre 0 preOk
  have cov : new.Covers out.2 := by intro i hi;exact ⟨by rw [show new.I = inputSorts out.2 from sort];simp [inputSorts,hi,getElem?_pos],actual_fits outOK model.2 hi⟩
  obtain ⟨_,_,_,_,_,changes⟩ := observeSends_state env sys act ss pre expected resolve new (queue_extends ext (origin_queue old.sim)).1 cov model
  refine ⟨new,ext,sort,wf,model,?_⟩
  intro ch; have prior := (ExtendsWorld.slots ext (net.slots ch)).2.trans (old.remaining ch)
  have effect := changes ch; split at effect
  · exact ⟨(AppendedSends.ledger effect).2.trans prior,appended_order effect (old.ordered ch)⟩
  · rw [effect];exact ⟨prior,old.ordered ch⟩

private theorem fixed_cut_valid {env start seed w m r own kept}
    (old : BackwardAt env start seed w m r own kept) (x : Model.Envelope)
    (mem : x ∈ seed.network) (inv : InvariantSpecs) (on : env.cfg.invariant = true)
    : messageCheck (decodeCut w.σ closedEnv env.c.n start) x = .ok () :=
  (message_ext old.cutRelation x).trans
    (((inv.check_decompose _ _).1 (old.initialCheck on)).2 x mem)

private theorem delivery_types (spec : NodeModelSpecs) (inv : InvariantSpecs)
    (w : InputWorld) (env : Env) (sys : Sys) (src dst : Nat) (ss : Array Slot)
    (eq : sys.pool.getD (src,dst) #[] = ss) (fields : StateFields w env.c.n sys)
    (rep : ∀ s ∈ ss,SlotRep w env.c.n s)
    (initial
      : ∀ i < env.c.n,NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n env.L
                      sys.initial[i]!.1)
    (hs : src < env.c.n) (hd : dst < env.c.n) (p : Replay.Packet) (ir : Program) (j : Nat)
    (hj : j < (channelCandidates ss p).size)
    (cov : w.Covers (choice (channelCandidates ss p).size ir 0).2)
    (ev : (choice (channelCandidates ss p).size ir 0).1.eval w.σ closedEnv = .int j)
    (wire
      : Replay.Packet.ofMessage
          (decodeMessage w.σ closedEnv env.c.n (channelCandidates ss p)[j].1.msg)
        = p)
    : CommandsWF w.I ir → CommandsWF w.I (executeDelivery env sys src dst p ir 0).2 := by
  subst ss
  let input := sys.pool.getD (src,dst) #[]
  let cs := channelCandidates input p
  let sel := (choice cs.size ir 0).1; let q := (choice cs.size ir 0).2
  let msg := rebuildMessage env.c cs sel p 0; let post := slotScan cs sel p msg input q 0
  let mid := {sys with pool := sys.pool.insert (src,dst) post.1.1}
  have nonempty : cs.isEmpty = false := Bool.eq_false_iff.mpr (fun bad => by
    have v := congrArg Array.size (Array.isEmpty_iff.mp bad);change cs.size = 0 at v
    exact Nat.not_lt_zero _ (v ▸ (show j < cs.size from hj)))
  obtain ⟨_,_,_,ws,_,wf⟩ := choice_actual w cs.size (Nat.zero_lt_of_lt hj) ir cov
  have reps (a : Slot × Nat) (mem : a ∈ cs) : SlotRep w env.c.n a.1 := rep _ (Array.fst_mem_of_mem_zipIdx (Array.mem_filter.mp mem).1)
  obtain ⟨⟨L,enc⟩,_⟩ := rebuildMessage_spec spec w cs sel p j hj reps ws ev wire
  have scan := trial_types (n := env.c.n) (w := w) input p msg ws rep enc.entries.wf q
  let cut : Model.State := {nodes := cutNodes w.σ closedEnv env.c.n (fun i => sys.initial[i]!.1)}
  have initialW := checkDeliveryCut_spec inv w env.cfg.invariant src dst hs hd _ initial cut rfl msg enc cs sel j hj ws ev post.2
  have flags : post.1.2 = (initialSelectors cs sel 0).toArray := by
    apply Array.toList_inj.mp
    have ex := congrArg (fun z : Picks × Program => z.1.2.toList) (run_slotScan cs sel p msg input q)
    exact ex.trans (by simp [scan_flags,initialSelectors])
  obtain ⟨k,st⟩ := fields.2.1 dst hd
  obtain ⟨_,step⟩ := spec.receive hd hs (nodeEnc_widen st (Nat.le_max_left k L)) (msgEnc_widen enc (Nat.le_max_right k L))
  rw [run_delivery_stages env sys src dst p ir nonempty]
  let pre := (checkDeliveryCut env.cfg.invariant src dst (fun i => sys.initial[i]!.1) post.1.2 msg post.2 0).2
  have run := runStep_spec env mid dst (fun s => Gen.receive env.c dst src s msg) "receive" pre w hd fields _ step
  intro before;apply run.1
  unfold pre; rw [flags]; exact initialW.1 (scan.1 (wf before))

private theorem contents_erase_other (net : Network) (x : Model.Envelope) (ch : Channel)
    (other : ch ≠ chOf x)
    : contents (net.erase x) ch = contents net ch := by
  have filtered : x ∉ channelNet net ch := fun h => other (eq_of_beq (List.mem_filter.mp h).2).symm
  have eq := List.erase_filter (a := x) (l := net) (f := fun z => chOf z == ch)
  unfold contents channelNet;rw [← eq];unfold channelNet at filtered;rw [List.erase_of_not_mem filtered]

private theorem receive_witness (spec : NodeModelSpecs) (inv : InvariantSpecs)
    {env start seed w m r own kept} (old : BackwardAt env start seed w m r own kept)
    (subset : kept ⊆ seed.network) (n : env.header.declared.length = env.c.n) (idx : Nat)
    (group source target : String) (p : Replay.Packet) (o : Replay.Origin)
    (empty : r.queued = []) (src dst : Nat) (ids : env.header.nodeId source = .ok src)
    (idt : env.header.nodeId target = .ok dst) (x : Model.Envelope)
    (pick : selectWire r src dst p = .ok x) (head : x ∈ kept → ∃ rest,kept = x :: rest)
    (next : Replay.ReplayState)
    (success
      : Replay.runInstruction env.header r (.action (.receive source target p) o)
        = .ok next)
    (sat : Accepts m.2 w.σ)
    : ∃ new,StepWitness env w new
            (advance env idx (group,.action (.receive source target p) o) m)
            (kept.erase x) := by
  let pre := (setInstruction idx m.2 0).2; let sys := m.1
  let ss := sys.pool.getD (src,dst) #[]; let cs := channelCandidates ss p
  let sel := (choice cs.size pre 0).1; let q := (choice cs.size pre 0).2
  have hd : dst < env.c.n := n ▸ declared_index idt
  have hs : src < env.c.n := n ▸ declared_index ids
  obtain ⟨j,hj,ready,payload,initial,order⟩ := choose_received old src dst p x pick empty head
  let a := cs[j]
  obtain ⟨reported,net⟩ := old.sim.reported
  have origSlot := net.slots (src,dst)
  obtain ⟨L,enc⟩ := (origSlot a.1 (Array.fst_mem_of_mem_zipIdx (Array.mem_filter.mp (Array.getElem_mem (xs := cs) hj)).1)).2.1
  have chk := (slotReady_spec (origSlot a.1 (Array.fst_mem_of_mem_zipIdx (Array.mem_filter.mp (Array.getElem_mem (xs := cs) hj)).1)) p
    (Bool.and_eq_true_iff.mp (Array.mem_filter.mp (Array.getElem_mem (xs := cs) hj)).2).1).2.1 ready
  have bound : ∃ k,MessageWithin env.c.n k x.payload := ⟨L,by rw [payload];exact msgEnc_within enc⟩
  have sourceEq := ((selectWire_iff ..).1 pick).2.1
  have xEq : x = (⟨src,dst,x.payload⟩ : Model.Envelope) := by cases x; obtain ⟨a,b,_⟩ := sourceEq;cases a;cases b;rfl
  have chooseEq : selectWire r src dst p = .ok ⟨src,dst,x.payload⟩ := pick.trans (congrArg Except.ok xEq)
  have ref := receive_to_normal spec old.sim.fields old.sim.rows hs hd ids idt x.payload bound p o chooseEq (by rw [success];rfl)
  let preOk : InputsOK pre := old.legal
  have preSort : w.I = inputSorts pre := old.sorts
  have positioned := positioned w idx m.2
  have preWF := wf_iff_raw preSort (positioned.1 (old.sorts ▸ old.wf))
  have preSat := positioned.2.2 sat
  have qOK : InputsOK q := frame_choose _ pre 0 preOk
  obtain ⟨new,sort,covers,extend,model,select⟩ := (choice_supplies cs.size j hj pre).realize preWF preOk qOK w.σ preSat
  have extension : ExtendsWorld w new := world_comp (equal_world (b := actualWorld preOk preSat.2 false) old.sorts rfl) extend
  let cut := decodeCut new.σ closedEnv env.c.n start
  have sim := extend_sim old extension
  obtain ⟨base,account⟩ := sim.reported
  let normalized := normalizedReplay new env sys r
  have curr := (stepFields_extend (env := env) extension old.sim.fields).2
  have normEq : normalized = normalizedReplay w env sys r := by unfold normalized normalizedReplay;rw [show currentNodes new env sys = currentNodes w env sys from curr]
  have pools : ChannelRep new env.c.n src dst normalized ss := (account.pool (src,dst)).trans
    (((show base.Perm normalized.state.network by simpa [normalized,normalizedReplay,empty] using account.network).filter (fun z => chOf z == (src,dst))).map (·.payload))
  have newRep := account.slots (src,dst)
  have whereAt := Array.mem_filter.mp (Array.getElem_mem (xs := cs) hj)
  have orig := origSlot a.1 (Array.fst_mem_of_mem_zipIdx whereAt.1)
  have st := ExtendsWorld.slot extension orig
  have actualMsg : x = ⟨src,dst,decodeMessage new.σ closedEnv env.c.n a.1.msg⟩ := by rw [st.2.2];exact payload
  have gate := (slotReady_spec st.1 p (Bool.and_eq_true_iff.mp whereAt.2).1).2.2
    ⟨by rw [st.2.1];exact chk.1,(congrArg Replay.Packet.ofMessage st.2.2).trans chk.2⟩
  have wire : selectWire normalized src dst p = .ok ⟨src,dst,decodeMessage new.σ closedEnv env.c.n a.1.msg⟩ := by
    apply (selectWire_iff ..).2
    have facts := (selectWire_iff ..).1 pick;rw [actualMsg] at facts;exact facts
  have hit := Array.mem_zipIdx' whereAt.1
  have hitBound : a.2 < ss.size := hit.1
  have hitSlot : a.1 = ss[a.2] := hit.2
  have oldMember : ∀ i (hi : i < ss.size), ss[i]! ∈ ss := fun i hi => by rw [getElem!_pos ss i hi];exact Array.getElem_mem ..
  have earlier (ini : a.1.packet = none) (i : Nat) (lt : i < a.2) : (ss[i]!.alive.eval new.σ closedEnv).b = false := by
    have keptValue := (ExtendsWorld.slot extension (origSlot _ (oldMember i (Nat.lt_trans lt hitBound)))).2.1
    rw [keptValue];exact order ini i lt
  have inOrder : InSlotOrder new ss a := fun ini pos => earlier ini _ (by omega)
  have cutValid : env.cfg.invariant = true → a.1.packet = none → messageCheck cut ⟨src,dst,decodeMessage new.σ closedEnv env.c.n a.1.msg⟩ = .ok () := by
    intro on ini;rw [← actualMsg,show cut = _ from stable_cut old extension];exact fixed_cut_valid old x (subset ((initial).1 ini)) inv on
  have atCut : ∀ i < env.c.n,NodeEnc new.I emptySlots 0 new.σ closedEnv env.c.n env.L sys.initial[i]!.1 := by
    rw [show sys.initial = start.initial from sim.initial];exact (extend_restricted old extension).1
  have cutOrder : cut.nodes = cutNodes new.σ closedEnv env.c.n (fun i => sys.initial[i]!.1) := by rw [show sys.initial = start.initial from sim.initial];rfl
  obtain ⟨_,_,_,ws,baseEq,wfSel⟩ := choice_actual new cs.size (Nat.zero_lt_of_lt hj) pre covers
  have accept := deliver_complete_at spec inv new env sys src dst hs hd source target p ids idt o normalized rfl sim.fields cut cutOrder atCut pre pools newRep j hj ws select
    (baseEq.2 model) inOrder gate wire cutValid (normEq ▸ ref)
  let result := executeDelivery env sys src dst p pre 0
  have mapped : advance env idx (group,.action (.receive source target p) o) m = result := by
    change (runState env (sys,pre) (do Gen.deliver (← Gen.nodeId source) (← Gen.nodeId target) p)).2 = _
    rw [runState_bind,nodeId_resolves env _ _ ids];dsimp only;rw [runState_bind,nodeId_resolves env _ _ idt];rfl
  rw [mapped]
  have nonempty : cs.isEmpty = false := Bool.eq_false_iff.mpr (fun bad => by
    have v := congrArg Array.size (Array.isEmpty_iff.mp bad);change cs.size = 0 at v;exact Nat.not_lt_zero _ (v ▸ (show j < cs.size from hj)))
  have eqI : result.2.inputs = q.inputs := deliver_choice_inputs env sys src dst p pre nonempty
  have outSort : new.I = inputSorts result.2 := (show new.I = inputSorts q from sort).trans (funext fun i => by simp only [inputSorts,eqI])
  have beforeWF : CommandsWF new.I pre := by
    intro cmd hm;cases cmd with
    | instr => trivial
    | require t why =>
        have original : CommandsWF w.I pre := preSort ▸ preWF
        exact (extension.term (show TmWF w.I emptySlots 0 t .bool from original _ hm)).1
  have wf := delivery_types spec inv new env sys src dst ss rfl sim.fields newRep atCut hs hd p pre j hj covers select (by rw [st.2.2];exact chk.2)
  refine ⟨new,extension,outSort,wf_iff_raw outSort (wf beforeWF),accept,?_⟩
  obtain ⟨after,pool,removed⟩ := deliver_pool_change env sys src dst p pre new j hj ws select (fun s mem => (newRep s mem).1)
  have startEq (ch) := (ExtendsWorld.slots extension (net.slots ch)).2.trans (old.remaining ch)
  have channel : chOf x = (src,dst) := Prod.ext sourceEq.1 sourceEq.2.1
  intro ch; rw [pool,Std.HashMap.getD_insert]
  by_cases same : (src,dst) = ch
  · subst ch;rw [ite_eq_left (by simp)]
    refine ⟨?_,preserved_order removed (old.ordered _)⟩
    have delta := erase_selected new env.c.n ss after a.2 hitBound removed (hitSlot ▸ (st.2.1 ▸ chk.1)) (hitSlot ▸ earlier)
    rw [show owed new env.c.n ss = _ from startEq (src,dst)] at delta
    have payloadHit : decodeMessage new.σ closedEnv env.c.n ss[a.2].msg = x.payload := by rw [← hitSlot];exact (congrArg (fun e : Model.Envelope => e.payload) actualMsg).symm
    rw [payloadHit,← hitSlot] at delta
    by_cases inCut : x ∈ kept
    · obtain ⟨rest,list⟩ := head inCut; rw [initial.2 inCut,list] at delta
      have tail : contents (x::rest) (src,dst) = x.payload::contents rest (src,dst) := by simp [contents,channelNet,channel]
      rw [tail] at delta
      rw [list,List.erase_cons_head];exact (List.cons.inj delta).2.symm
    · have non : a.1.packet.isNone = false := Bool.eq_false_iff.mpr (fun no => inCut (initial.1 (Option.isNone_iff_eq_none.mp no)))
      rw [non] at delta;rw [List.erase_of_not_mem inCut];exact delta.symm
  · rw [ite_eq_right (by simpa using same)]
    exact ⟨(startEq ch).trans (contents_erase_other kept x ch (by rw [channel];exact Ne.symm same)).symm,old.ordered ch⟩

private theorem instruction_inputsOK (env : Env) (idx : Nat) (a : Located) (m : Machine)
    (p : InputsOK m.2)
    : InputsOK (advance env idx a m).2 := by
  have run : Frame.good (dispatch env a.1 a.2) := by
    unfold dispatch
    repeat' first | with_reducible exact frame_observeSends _ _ | with_reducible exact frame_deliver _ _ _ |
      with_reducible exact frame_localStep _ _ | with_reducible exact frame_initFrom _ _ _ | with_reducible exact frame_snapshot _ _ _ _ _ | channel_step
  exact run env m.1 _ 0 p

private theorem finish_witness (spec : NodeModelSpecs) (inv : InvariantSpecs)
    {env start seed w m r own kept} (old : BackwardAt env start seed w m r own kept)
    (new : InputWorld) (n : env.header.declared.length = env.c.n) (pos : 0 < env.c.n)
    (idx : Nat) (a : Located) (after : Option String)
    (valid : ValidInstruction a.1 own a.2 after) (r' : Replay.ReplayState)
    (kept' : Network) (step : Replay.runInstruction env.header r a.2 = .ok r')
    (proof : StepWitness env w new (advance env idx a m) kept')
    : BackwardAt env start seed new (advance env idx a m) r' after kept' := by
  let out := advance env idx a m
  obtain ⟨extend,sort,wf,model,remain⟩ := proof
  have fields := extend_restricted old extend
  have ok : InputsOK out.2 := instruction_inputsOK env idx a m old.legal
  have cov : new.Covers out.2 := by
    intro i hi;exact ⟨by rw [show new.I = inputSorts out.2 from sort];simp [inputSorts,hi,getElem?_pos],actual_fits ok model.2 hi⟩
  obtain ⟨res,run,sim⟩ := advance_sound spec inv env new start own after m r (extend_sim old extend) fields.1 n pos idx a valid cov model
  cases Except.ok.inj (step.symm.trans run)
  have cut := stable_cut old extend
  exact ⟨
    sim,
    wf,
    ok,
    sort,
    fields.1,
    fields.2.1,
    cut ▸ old.cutRelation,
    cut ▸ old.cutNetwork,
    old.initialCheck,
    fields.2.2,
    fun ch => (remain ch).1,
    fun ch => (remain ch).2
  ⟩

private theorem witness_step (spec : NodeModelSpecs) (inv : InvariantSpecs)
    {env start seed w m r own kept} (old : BackwardAt env start seed w m r own kept)
    (incl : kept ⊆ seed.network) (n : env.header.declared.length = env.c.n)
    (pos : 0 < env.c.n) (idx : Nat) (a : Located) (after : Option String)
    (valid : ValidInstruction a.1 own a.2 after) (next : Replay.ReplayState)
    (kept' : Network) (concrete : CutAdvance env.header (r,kept) a.2 (next,kept'))
    (sat : Accepts m.2 w.σ)
    : ∃ new,BackwardAt env start seed new (advance env idx a m) next after kept'
            ∧ Accepts (advance env idx a m).2 new.σ := by
  have build (new : InputWorld) (proof : StepWitness env w new (advance env idx a m) kept') :
      ∃ v,BackwardAt env start seed v (advance env idx a m) next after kept' ∧ Accepts (advance env idx a m).2 v.σ :=
    ⟨new,finish_witness spec inv old new n pos idx a after valid next kept' concrete.1 proof,proof.2.2.2.1⟩
  rcases a with ⟨group,i⟩
  cases i with
  | observeNodeState name ss o =>
      have eq : kept' = kept := concrete.2.1
      exact build w
        (eq ▸ snapshot_witness spec old pos n idx group name ss o next concrete.1 sat)
  | observeSends ss o =>
      have eq : kept' = kept := concrete.2.1
      obtain ⟨new,step⟩ := send_witness old n idx group ss o valid.1 next concrete.1 sat
      exact build new (eq ▸ step)
  | action st o =>
      cases st with
      | «local» name input =>
          have eq : kept' = kept := concrete.2.1
          exact build w
            (eq ▸ local_witness spec old n idx group name input o next concrete.1 sat)
      | initAsBackup name k v =>
          have eq : kept' = kept := concrete.2.1
          obtain ⟨new,step⟩ :=
            init_witness spec old n idx group name k v o next concrete.1 sat
          exact build new (eq ▸ step)
      | receive src dst p =>
          have empty : r.queued = [] := by
            cases q : r.queued with
            | nil => rfl
            | cons e es =>
                obtain ⟨name,owner,_⟩ := old.sim.source e (by rw [q];simp);rw [valid.2.1 rfl] at owner;contradiction
          have run := concrete.1
          cases ida : env.header.nodeId src with
          | error => simp [Replay.runInstruction,ida,Bind.bind,Except.bind] at run
          | ok x =>
              cases idb : env.header.nodeId dst with
              | error => simp [Replay.runInstruction,ida,idb,Bind.bind,Except.bind] at run
              | ok y =>
                  cases pick : selectWire r x y p with
                  | error err =>
                      simp [Replay.runInstruction,ida,idb,show Replay.selectPacket r x y p = .error err from pick,Bind.bind,Except.bind] at run
                  | ok e =>
                      have eq
                          : selectedEnvelope env.header r (.action (.receive src dst p) o)
                            = some e := by
                        simp only [selectedEnvelope,ida,idb];change (selectWire r x y p).toOption = some e;rw [pick];rfl
                      have keep := concrete.2.1; dsimp only at keep;rw [eq] at keep
                      have head (h : e ∈ kept) : ∃ rest,kept = e :: rest :=
                        ⟨kept',concrete.2.2 e eq h⟩
                      obtain ⟨new,step⟩ :=
                        receive_witness spec inv old incl n idx group src dst p o empty x
                          y ida idb e pick head next run sat
                      exact build new ((show kept' = kept.erase e from keep) ▸ step)

private theorem cut_located {env : Env} (gs : Array Replay.Group)
    (s r : Replay.ReplayState × Network)
    (walk : Walk (CutAdvance env.header) s (Instructions gs) r)
    : Walk (fun a (i : Located) b => CutAdvance env.header a i.2 b) s (flattenSuffix gs)
        r := by
  have seq {α β γ} (f : α → β) (R : γ → β → γ → Prop) (xs : List α) (s t : γ) :
      Walk R s (xs.map f) t → Walk (fun a x b => R a (f x) b) s xs t := by
    induction xs generalizing s with
    | nil => intro h;cases h;exact .nil _
    | cons x xs ih =>
        intro h;cases h with
        | cons a rest => exact .cons a (ih _ rest)
  apply seq Prod.snd (CutAdvance env.header)
  have eq : (flattenSuffix gs).map Prod.snd = Instructions gs := by simp [flattenSuffix,Instructions,List.map_flatMap,Function.comp_def]
  rw [eq];exact walk

private theorem witness_walk (spec : NodeModelSpecs) (inv : InvariantSpecs) {env : Env}
    (start : Sys) (seed : Model.State) (n : env.header.declared.length = env.c.n)
    (pos : 0 < env.c.n) (xs : List Located) (idx : Nat) (m : Machine)
    (a b : Replay.ReplayState × Network) (owner last : Option String) (w : InputWorld)
    (old : BackwardAt env start seed w m a.1 owner a.2) (incl : a.2 ⊆ seed.network)
    (model : Accepts m.2 w.σ)
    (valid
      : Walk (fun p (loc : Located) q => ValidInstruction loc.1 p loc.2 q) owner xs last)
    (replay : Walk (fun p (loc : Located) q => CutAdvance env.header p loc.2 q) a xs b)
    : let result := walkMachine env idx m xs
      result.1.1 = none
      ∧ ∃ v,BackwardAt env start seed v result.2 b.1 last b.2
            ∧ Accepts result.2.2 v.σ := by
  induction replay generalizing idx m owner w with
  | nil => cases valid;exact ⟨rfl,w,old,model⟩
  | @cons a next b loc xs step tail ih =>
      cases valid with
      | cons head groups =>
          obtain ⟨v,rel,accept⟩ :=
            witness_step spec inv old incl n pos idx loc _ head next.1 next.2 step model
          have included : next.2 ⊆ seed.network := by
            rw [step.2.1];cases selectedEnvelope env.header a.1 loc.2 with
            | none => exact incl
            | some x => exact fun _ mem => incl (List.mem_of_mem_erase mem)
          let mid := advance env idx loc m
          have pass
              : walkMachine env idx m (loc :: xs) = walkMachine env (idx + 1) mid xs := by
            change (if mid.2.falsified.isSome then _ else _) = _;rw [show mid.2.falsified = none from accept.1];rfl
          rw [pass];exact ih (idx+1) mid _ v rel included accept groups

/-- Every successful bounded replay has a model of the actual encoder. Initial
packets not consumed by replay are trimmed, then each surviving occurrence is
consumed in order, even when native packet images collide. -/
theorem build_complete_wf (spec : NodeModelSpecs) (inv : InvariantSpecs)
    (header : Replay.Header) (gs : Array Replay.Group) (cfg : Config)
    (valid : validateInputs header gs = .ok ())
    : let env := makeEnv header gs cfg
      let p := (build env gs).1
      (∃ s,StateWithin header.declared.length cfg.Q env.L s
            ∧ (cfg.invariant = true → InitInvariant.check header.bootstrap s = .ok ())
            ∧ (Replay.replayFrom header {state := s} gs).isOk)
      → ProgramWF p ∧ (p.falsified = none ∧ ∃ σ,ProgramModels p σ) := by
  let env := makeEnv header gs cfg
  dsimp only
  by_cases zero : header.declared = []
  · intro h
    exact ⟨(build_programWF_empty (env := env) (by simp [env, makeEnv, zero]) gs).1,
      (build_exact_empty header cfg gs zero).2 h⟩
  · rintro ⟨s,bounded,ck,replay⟩
    have pos : 0 < env.c.n := List.length_pos_iff.mpr zero
    obtain ⟨kept,dropped,r,perm,budget,bound,trim,good,walk⟩ := replayFrom_trim bounded replay
    let seed := {s with network := kept}
    have init := begin_backward env gs pos seed bound (fun yes => trim (ck yes)) (by rw [show Replay.replayFrom env.header {state := seed} gs = .ok r from good];rfl) budget
    let start := preparedMachine env gs
    obtain ⟨w,model,rows⟩ := init
    obtain ⟨last,owners⟩ := located_validation valid
    obtain ⟨done,new,endState,accept⟩ := witness_walk spec inv start.1 seed rfl pos (flattenSuffix gs) 0 start ({state := seed},kept) (r,[]) none last w
      rows (fun _ x => x) model owners (cut_located (env := env) gs _ _ walk)
    let fin := walkMachine env 0 start (flattenSuffix gs)
    have noDebt : NoUnused new fin.2.1 := by
      intro ch slots atCh z mem ini
      have no := endState.remaining ch
      change owed new env.c.n (fin.2.1.pool.getD ch #[]) = [] at no
      have initial : fin.2.1.pool.getD ch #[] = slots := by simp [Std.HashMap.getD_eq_getD_getElem?,atCh]
      rw [initial] at no
      cases live : (z.alive.eval new.σ closedEnv).b
      · rfl
      · have member : decodeMessage new.σ closedEnv env.c.n z.msg ∈ owed new env.c.n slots :=
          List.mem_map.mpr ⟨z,List.mem_filter.mpr ⟨Array.mem_toList_iff.mpr mem,by simp [ini,live]⟩,rfl⟩
        rw [no] at member;contradiction
    obtain ⟨reported,net⟩ := endState.sim.reported
    have types (ch : Channel) (ss : Array Slot) (atCh : fin.2.1.pool[ch]? = some ss) (s : Slot) (mem : s ∈ ss) :
        TmWF new.I emptySlots 0 s.alive .bool := by
      apply (net.slots ch s _).1
      change s ∈ fin.2.1.pool.getD ch #[];simpa [Std.HashMap.getD_eq_getD_getElem?,atCh] using mem
    have final := finishProgram_exact inv new env fin.2.1 start.1.initial start.1.canonBases.isSome fin.2.2
      (validateInputs_spec valid).1 types endState.cutNodes endState.canonical
    have ckNodes (on : env.cfg.invariant = true) : InitInvariant.check env.header.bootstrap
        {nodes := cutNodes new.σ closedEnv env.c.n (fun i => start.1.initial[i]!.1)} = .ok () := by
      have readable := cutNodes_ext env.header _ _ endState.cutRelation
      exact readable.trans (((inv.check_decompose _ _).1 (endState.initialCheck on)).1)
    have sat := final.2.2.2 ⟨accept,noDebt,ckNodes⟩
    have actual : (build env gs).1 = finishProgram env fin.2.1 start.1.initial start.1.canonBases.isSome fin.2.2 := by
      rw [build_as_machine env gs pos];change (if fin.1.1.isSome then fin.2 else (fin.2.1,finishProgram env fin.2.1 start.1.initial start.1.canonBases.isSome fin.2.2)).2 = _
      rw [show fin.1.1 = none from done];rfl
    change ProgramWF (build env gs).1 ∧ (build env gs).1.falsified = none ∧ ∃ σ,ProgramModels (build env gs).1 σ
    rw [actual]
    have sorts : new.I = inputSorts (finishProgram env fin.2.1 start.1.initial start.1.canonBases.isSome fin.2.2) := by
      rw [endState.sorts]; unfold inputSorts; rw [final.2.1]
    exact ⟨wf_iff_raw sorts (final.1 (endState.sorts ▸ endState.wf)), sat.1,new.σ,sat.2⟩

theorem build_complete (spec : NodeModelSpecs) (inv : InvariantSpecs)
    (header : Replay.Header) (gs : Array Replay.Group) (cfg : Config)
    (valid : validateInputs header gs = .ok ())
    : let env := makeEnv header gs cfg
      let p := (build env gs).1
      (∃ s,StateWithin header.declared.length cfg.Q env.L s
            ∧ (cfg.invariant = true → InitInvariant.check header.bootstrap s = .ok ())
            ∧ (Replay.replayFrom header {state := s} gs).isOk)
      → p.falsified = none ∧ ∃ σ,ProgramModels p σ :=
  fun h => (build_complete_wf spec inv header gs cfg valid h).2

theorem build_exact (spec : NodeModelSpecs) (inv : InvariantSpecs)
    (header : Replay.Header) (gs : Array Replay.Group) (cfg : Config)
    (valid : validateInputs header gs = .ok ())
    : let env := makeEnv header gs cfg
      let p := (build env gs).1
      (p.falsified = none ∧ ∃ σ,ProgramModels p σ)
      ↔ ∃ s,StateWithin header.declared.length cfg.Q env.L s
            ∧ (cfg.invariant = true → InitInvariant.check header.bootstrap s = .ok ())
            ∧ (Replay.replayFrom header {state := s} gs).isOk :=
  ⟨
    fun h => build_sound spec inv header gs cfg valid h.1 h.2,
    build_complete spec inv header gs cfg valid
  ⟩

/-! A legal assignment for the declarations need not satisfy the assertions. -/

theorem inputsOK_world {p : Program} (ok : InputsOK p)
    : ∃ w : InputWorld, w.I = inputSorts p ∧ w.seeded = false ∧ w.Covers p := by
  have fits (i : Nat) (hi : i < p.inputs.size) : ∃ v, InputFits p.inputs[i] v := by
    rcases ok i hi with ⟨lo,hi,op,_,_,v,sort,bounds⟩ | ⟨lo,hi,op,_,_,v,sort,bounds⟩ <;>
      exact ⟨v,sort,by simp [op,bounds]⟩
  let σ : Assignment := fun i =>
    if h : i < p.inputs.size then Classical.choose (fits i h) else .int 0
  have typed (i : Nat) (hi : i < p.inputs.size) : InputFits p.inputs[i] (σ i) := by
    simpa [σ,hi] using Classical.choose_spec (fits i hi)
  let w : InputWorld := ⟨inputSorts p,σ,false,by
    intro i s eq
    by_cases h : i < p.inputs.size
    · have sort : p.inputs[i].2 = s := by simpa [inputSorts,getElem?_pos p.inputs i h] using eq
      exact sort ▸ (typed i h).1
    · simp [inputSorts,getElem?_neg p.inputs i h] at eq⟩
  exact ⟨
    w,
    rfl,
    rfl,
    fun i hi => ⟨by simp [w,inputSorts,getElem?_pos p.inputs i hi],typed i hi⟩
  ⟩

namespace CountShape

private structure Preserves (a b : Machine) : Prop where
  sys : b.1 = a.1
  inputs : b.2.inputs = a.2.inputs
  cmds : ∀ I, CommandsWF I a.2 → CommandsWF I b.2

@[no_expose]
local instance (priority := high) : Frame (ReaderT Env (StateT Sys BuildM)) where
  good op := ∀ env m, Preserves m (runState env m op).2
  ret _ _ _ := ⟨rfl,rfl,fun _ => id⟩
  seq h f env m := by
    rw [runState_bind]
    exact ⟨(f _ env _).sys.trans (h env m).sys,(f _ env _).inputs.trans (h env m).inputs,
      fun I => (f _ env _).cmds I ∘ (h env m).cmds I⟩

private theorem name (s : String) : Frame.good (Gen.nodeId s) := by
  intro env m
  cases he : env.header.nodeId s with
  | ok i => rw [nodeId_resolves env _ _ he];exact ⟨rfl,rfl,fun _ => id⟩
  | error why =>
      have eq : runState env m (Gen.nodeId s) = (0,m.1,(falsify why m.2 0).2) := by
        unfold runState Gen.nodeId; simp only [run_read,he]; rfl
      rw [eq]; exact ⟨rfl,(falsify_program ..).1,fun I => false_frame I m.2 why⟩

private theorem pass (gs : Array Replay.Group) : Frame.good (countReceives gs) := by
  rw [countReceives_eq]
  apply frame_array_forIn; intro g _ c
  unfold countGroup
  apply Frame.seq _ (fun _ => Frame.ret _)
  apply frame_array_forIn; intro inst _ acc
  cases inst with
  | observeNodeState | observeSends => exact Frame.ret _
  | action step o =>
      cases step with
      | «local» | initAsBackup => exact Frame.ret _
      | receive src dst p =>
          exact Frame.seq (name src) (fun _ => Frame.seq (name dst) (fun _ => Frame.ret _))

end CountShape

private theorem prepared_shape (env : Env) (gs : Array Replay.Group) (pos : 0 < env.c.n)
    (w : InputWorld) (arbitrary : w.seeded = false)
    (covered : w.Covers (preparedMachine env gs).2)
    : CommandsWF w.I (preparedMachine env gs).2
      ∧ ∃ items,
          AtCut env (idleCut env.c.n) (fun _ => []) items (preparedMachine env gs).1
            w := by
  let hd := allocateHead env {} 0
  let counted := runState env ({},hd.2) (countReceives gs)
  let items := (sortedChannels counted.1).toList
  let rows := blocksFor env items counted.2.2 0
  let sys : Sys :=
    {installPools counted.2.1 rows.1 with nodes := hd.1.2.2.map Prod.fst, initial := hd.1.2.2, canonBases := hd.1.1, initialSlots := joinedInitial #[] rows.1}
  have eq : preparedMachine env gs = (sys,rows.2) := by
    let pack (x : (Array InitialSlot × Sys) × Program) : Machine :=
      ({x.1.2 with nodes := hd.1.2.2.map Prod.fst, initial := hd.1.2.2, canonBases := hd.1.1, initialSlots := x.1.1},x.2)
    exact (prepared_raw env gs).trans (congrArg pack (run_freshChannels env counted.1 counted.2.1 counted.2.2))
  rw [eq] at covered ⊢
  have hw := headSpec env (idleCut env.c.n) pos (idle_within ..) (fun _ => idle_check ..) {}
  obtain ⟨block,eqH,_,headOK⟩ := hw
  have count := CountShape.pass gs env (({},hd.2) : Machine)
  have before := (blocks_prefix env items counted.2.2).covers covered
  have base : w.Covers hd.2 := by
    have equal : counted.2.2.inputs = hd.2.inputs := count.inputs
    intro i hi; simpa only [equal] using before i (equal ▸ hi)
  have headInputs := congrArg Program.inputs eqH
  have head := headOK w (loaded_checked headInputs (covers_checked base) arbitrary)
  have headCmds : CommandsWF w.I hd.2 := by
    change CommandsWF w.I (allocateHead env {} 0).2; rw [eqH]; simp [CommandsWF]
  have bw := allBlocks env items (fun _ => []) (by simp)
  have tail := (typed_alloc bw arbitrary counted.2.2).2 (covers_checked covered) trivial (count.cmds w.I headCmds)
  refine ⟨tail.1,items,hd.1.2.1,rows.1,head.1,head.2.symm,rfl,?_,tail.2,rfl,?_⟩
  · change counted.2.1.queued = #[];rw [show counted.2.1 = {} from count.sys]
  · change (installPools counted.2.1 rows.1).pool = _;rw [show counted.2.1 = {} from count.sys]

/-- Even failed receive-name resolution types the whole cut, including slot-order assertions. -/
theorem prepared_programWF (env : Env) (gs : Array Replay.Group) (pos : 0 < env.c.n)
    : ProgramWF (preparedMachine env gs).2 := by
  let start := preparedMachine env gs
  have ok : InputsOK start.2 := by
    obtain ⟨extra,eq⟩ := (prepared_prefix env gs pos).inputs
    have size := congrArg List.length eq; simp only [List.length_append,Array.length_toList] at size
    intro i hi
    change i < (preparedMachine env gs).2.inputs.size at hi
    have larger : i < (build env gs).1.inputs.size := by omega
    have cell := congrArg (·[i]?) eq
    simp only [List.getElem?_append_left (show i < (preparedMachine env gs).2.inputs.toList.length from hi),Array.getElem?_toList,
      getElem?_pos (preparedMachine env gs).2.inputs i hi,getElem?_pos (build env gs).1.inputs i larger,Option.some.injEq] at cell
    exact cell ▸ build_inputsOK env gs i larger
  obtain ⟨small,same,notSeeded,cov⟩ := inputsOK_world ok
  exact wf_iff_raw same (prepared_shape env gs pos small notSeeded cov).1

abbrev MessageFields (I B : SortEnv) (d n : Nat) (m : SMsg) :=
  FieldsWF I B d (msgHeaderSorts ++ (Ctx.entrySrts ⟨n⟩).map Srt.arr) m

theorem messageFields_entries {I B d n m} (h : MessageFields I B d n m)
    : ListWF I B d (Ctx.entrySrts ⟨n⟩) (msgEntries m) := by
  have header : msgHeaderSorts.size = M_ENTS := rfl
  have width : m.size = M_ENTS + ((Ctx.entrySrts ⟨n⟩).map Srt.arr).size := by
    rw [h.width,Array.size_append,header]
  refine ⟨
    wf_packetField (i := M_ENT_OFF) h (by decide),
    wf_packetField (i := M_ENT_LEN) h (by decide),?_,?_
  ⟩
  · simp [msgEntries,width]
  · intro j hj
    let ss := (Ctx.entrySrts ⟨n⟩).map Srt.arr
    have k : M_ENTS + j < m.size := by rw [width]; omega
    have ks : M_ENTS + j < (msgHeaderSorts ++ ss).size := h.width ▸ k
    have term := h.field (M_ENTS + j) ks
    change TmWF I B d (m.extract M_ENTS m.size)[j]! ss[j]!
    have cut : j < (m.extract M_ENTS m.size).size := by simp; omega
    rw [getElem!_pos (m.extract M_ENTS m.size) j cut,Array.getElem_extract,getElem!_pos ss j hj]
    rw [getElem!_pos m _ k,getElem!_pos (msgHeaderSorts++ss) _ ks,Array.getElem_append_right (by rw [header];omega)] at term
    simpa only [header,Nat.add_sub_cancel_left] using term

private def SlotShape (I : SortEnv) (n : Nat) (slot : Slot) :=
  TmWF I emptySlots 0 slot.alive .bool ∧ MessageFields I emptySlots 0 n slot.msg

private theorem slotReady_wf {I n s} (h : SlotShape I n s) (p : Replay.Packet)
    : TmWF I emptySlots 0 (slotReady s p 0) .bool := by
  cases he : s.packet.isSome <;> simp only [slotReady,he,Bool.false_eq_true,ite_true,ite_false,reader_bind,pure_apply]
  · exact wf_andL (by simpa using And.intro h.1 (packetMatches_wf h.2 p))
  · exact wf_andL (by simpa using And.intro h.1 (TmWF.bool (x := true)))

private theorem ambiguityGuard_wf (w : InputWorld) {n s m} (hs : SlotShape w.I n s)
    (hm : MessageFields w.I emptySlots 0 n m) (p : Replay.Packet) (k : Nat)
    : TmWF w.I emptySlots 0 (ambiguityGuard p k m s 0) .bool := by
  cases p <;> first | exact .bool | skip
  rename_i a
  by_cases check : (decide (k > 1) && decide (a.prev_idx < a.idx)) = true
  · simp only [ambiguityGuard,check,ite_true,reader_bind]
    exact wf_implies (slotReady_wf hs _) (comparePayload_wf (w := w) (messageFields_entries hm) (messageFields_entries hs.2) ..)
  · simp only [ambiguityGuard,check];exact .bool

private structure PicksShape (I : SortEnv) (n width : Nat) (acc : Picks) : Prop where
  size : acc.1.size = width
  slots : ∀ s ∈ acc.1, SlotShape I n s
  flags : ∀ t ∈ acc.2, TmWF I emptySlots 0 t .bool

private theorem trial_shape (w : InputWorld) {n : Nat} {ss : Array Slot} {m : SMsg}
    {sel : Tm} (p : Replay.Packet) (ws : TmWF w.I emptySlots 0 sel .int)
    (hm : MessageFields w.I emptySlots 0 n m) (hs : ∀ s ∈ ss,SlotShape w.I n s)
    (acc : Picks) (shape : PicksShape w.I n ss.size acc) (j : Nat)
    (hj : j < (channelCandidates ss p).size)
    : let cs := channelCandidates ss p
      PicksShape w.I n ss.size (afterTrial cs sel j acc)
      ∧ ∀ a ∈ trialGuards cs sel p m j acc,TmWF w.I emptySlots 0 a.1 .bool := by
  let cs := channelCandidates ss p
  let z := cs[j]
  have indexed := (Array.mem_filter.mp (Array.getElem_mem (xs := cs) hj)).1
  have typed := hs z.1 (Array.fst_mem_of_mem_zipIdx indexed)
  have zi : z.2 < ss.size := (Array.mem_zipIdx' indexed).1
  let choice := eqK sel j 0
  have wc : TmWF w.I emptySlots 0 choice .bool := wf_eqK ws j
  let fresh := {z.1 with alive := andL [z.1.alive,notT choice 0] 0}
  have wf : SlotShape w.I n fresh := ⟨wf_andL (by simpa using And.intro typed.1 (wf_not wc)),typed.2⟩
  have eq : afterTrial cs sel j acc =
      (acc.1.set! z.2 fresh,if z.1.packet.isNone then acc.2.push choice else acc.2) := by
    simp only [afterTrial,getElem!_pos cs j hj]; rfl
  refine ⟨?_,?_⟩
  · rw [eq]
    refine ⟨by simp [Array.set!_eq_setIfInBounds,shape.size],?_,?_⟩
    · intro s mem
      rw [Array.set!_eq_setIfInBounds] at mem
      rcases Array.getElem_of_mem mem with ⟨i,hi,rfl⟩
      have bi : i < acc.1.size := by simpa using hi
      rw [Array.getElem_setIfInBounds bi]; split
      · exact wf
      · exact shape.slots _ (Array.getElem_mem ..)
    · intro t h
      change t ∈ (if z.1.packet.isNone then acc.2.push choice else acc.2) at h
      split at h
      · exact (Array.mem_push.mp h).elim (shape.flags t) (fun x => x ▸ wc)
      · exact shape.flags t h
  · have sym : TmWF w.I emptySlots 0 (if z.1.packet.isNone && z.2 > 0 then
        impliesT choice (notT acc.1[z.2-1]!.alive 0) 0 else .bool true) .bool := by
      split
      · have idx : z.2 - 1 < acc.1.size := by rw [shape.size];omega
        have old := shape.slots acc.1[z.2-1] (Array.getElem_mem ..)
        rw [getElem!_pos acc.1 _ idx];exact wf_implies wc (wf_not old.1)
      · exact .bool
    have hd := wf_implies wc (slotReady_wf typed p)
    have amb := ambiguityGuard_wf w typed hm p cs.size
    change ∀ a ∈ trialGuards cs sel p m j acc,TmWF w.I emptySlots 0 a.1 .bool
    simp only [trialGuards,getElem!_pos cs j hj,List.forall_mem_cons]
    exact ⟨hd,sym,amb,by simp⟩

/-- Every guard in the mutable candidate loop is typed, regardless of readiness,
ambiguity, the sign of the reconstructed length, or the choice of candidate. -/
private theorem deliveryScan_wf (w : InputWorld) {n : Nat} (slots : Array Slot)
    (p : Replay.Packet) {sel : Tm} (nonempty : 0 < (channelCandidates slots p).size)
    (ws : TmWF w.I emptySlots 0 sel .int)
    (typed
      : ∀ s ∈ slots,
          TmWF w.I emptySlots 0 s.alive .bool ∧ MessageFields w.I emptySlots 0 n s.msg)
    (ir : Program) (old : CommandsWF w.I ir)
    : let cs := channelCandidates slots p
      let msg := rebuildMessage ⟨n⟩ cs sel p 0
      let (acc,out) := slotScan cs sel p msg slots ir 0
      CommandsWF w.I out
      ∧ (∀ s ∈ acc.1,
          TmWF w.I emptySlots 0 s.alive .bool ∧ MessageFields w.I emptySlots 0 n s.msg)
      ∧ (∀ t ∈ acc.2,TmWF w.I emptySlots 0 t .bool) := by
  let cs := channelCandidates slots p
  let msg := rebuildMessage ⟨n⟩ cs sel p 0
  have hm : MessageFields w.I emptySlots 0 n msg := rebuildMessage_wf nonempty ws (fun a mem =>
    (messageFields_entries (typed a.1 (Array.fst_mem_of_mem_zipIdx (Array.mem_filter.mp mem).1)).2).arrays) p
  have sweep (xs : List Nat) (valid : ∀ i ∈ xs,i < cs.size) (acc : Picks) (start : PicksShape w.I n slots.size acc) :
      let out := scanAlong cs sel p msg acc xs
      PicksShape w.I n slots.size out.1 ∧ ∀ g ∈ out.2, TmWF w.I emptySlots 0 g.1 .bool := by
    induction xs generalizing acc with
    | nil => exact ⟨start,by simp [scanAlong]⟩
    | cons j xs ih =>
        have one := trial_shape w p ws hm typed acc start j (valid j (by simp))
        have tail := ih (fun i hi => valid i (by simp [hi])) _ one.1
        exact ⟨tail.1,List.forall_mem_append.mpr ⟨one.2,tail.2⟩⟩
  have all := sweep (List.range cs.size) (fun i hi => List.mem_range.mp hi) (slots,#[]) ⟨rfl,typed,by simp⟩
  let outcome := scanAlong cs sel p msg (slots,#[]) (List.range cs.size)
  have q : slotScan cs sel p msg slots ir 0 = (outcome.1,(requireBatch outcome.2.toArray ir 0).2) := run_slotScan ..
  change CommandsWF w.I (slotScan cs sel p msg slots ir 0).2 ∧
    (∀ s ∈ (slotScan cs sel p msg slots ir 0).1.1, SlotShape w.I n s) ∧
    (∀ t ∈ (slotScan cs sel p msg slots ir 0).1.2,TmWF w.I emptySlots 0 t .bool)
  rw [q]; exact ⟨
    (require_batch_wf outcome.2.toArray (by simpa using all.2) old).1,
    all.1.slots,
    all.1.flags
  ⟩

private theorem deliveryCut_wf (inv : InvariantSpecs) {I n src dst} (hs : src < n)
    (hd : dst < n) {atCut : Nat → SNode}
    (initial : ∀ i < n, NodeWF I emptySlots 0 n (atCut i)) (on : Bool) {msg flags}
    (hm : MessageFields I emptySlots 0 n msg)
    (bits : ∀ t ∈ flags,TmWF I emptySlots 0 t .bool) (ir : Program)
    (old : CommandsWF I ir)
    : CommandsWF I (checkDeliveryCut on src dst atCut flags msg ir 0).2 := by
  by_cases run : (on && !flags.isEmpty) = true
  · let terms := InitInvariant.constrainMessage src dst atCut (orL flags.toList 0) msg 0
    have eq : (checkDeliveryCut on src dst atCut flags msg ir 0).2 = (requireBatch terms ir 0).2 := by
      simp only [checkDeliveryCut,run,ite_true];rfl
    have gate : TmWF I emptySlots 0 (orL flags.toList 0) .bool := wf_orL (fun t ht => bits t (Array.mem_toList_iff.mp ht))
    have typed := inv.messageWF hs hd initial gate (fun j hj => wf_packetField hm hj) (messageFields_entries hm)
    rw [eq]; exact (require_batch_wf terms typed old).1
  · have eq : (checkDeliveryCut on src dst atCut flags msg ir 0).2 = ir := by simp only [checkDeliveryCut,run];rfl
    rw [eq];exact old

/-- For typing the emitted delivery commands, the only node-model obligation is
that its guard is boolean on structurally typed input. No payload-match, choice,
invariant-check, or satisfiability premise is needed. -/
theorem deliver_wf_of_receive_guard (inv : InvariantSpecs) (env : Env) (sys : Sys)
    (src dst : Nat) (hs : src < env.c.n) (hd : dst < env.c.n) (w : InputWorld)
    (p : Replay.Packet) (ir : Program)
    (input
      : ∀ s ∈ sys.pool.getD (src,dst) #[],TmWF w.I emptySlots 0 s.alive .bool
                                          ∧ MessageFields w.I emptySlots 0 env.c.n s.msg)
    (initial : ∀ i < env.c.n,NodeWF w.I emptySlots 0 env.c.n sys.initial[i]!.1)
    (guard
      : let cs := channelCandidates (sys.pool.getD (src,dst) #[]) p
        let msg := rebuildMessage env.c cs (choice cs.size ir 0).1 p 0
        MessageFields w.I emptySlots 0 env.c.n msg
        → TmWF w.I emptySlots 0 (Gen.receive env.c dst src sys.nodes[dst]! msg {} 0).2.ok
            .bool)
    (covered
      : w.Covers (choice (channelCandidates (sys.pool.getD (src,dst) #[]) p).size ir 0).2)
    (old : CommandsWF w.I ir)
    : CommandsWF w.I (executeDelivery env sys src dst p ir 0).2 := by
  let slots := sys.pool.getD (src,dst) #[]
  let cs := channelCandidates slots p
  by_cases empty : cs.isEmpty = true
  · let failed : Gen.DM Unit := do falsify "no pending packet"; return
    have shape : ∃ rest : Gen.DM Unit, Gen.deliver src dst p env sys ir 0 = (if cs.isEmpty then failed else rest) env sys ir 0 := ⟨_,rfl⟩
    obtain ⟨rest,eq⟩ := shape
    simp only [empty,ite_true] at eq
    have out : (executeDelivery env sys src dst p ir 0).2 = (falsify "no pending packet" ir 0).2 := congrArg Prod.snd eq
    rw [out];exact false_frame _ _ _ old
  · have nonempty : 0 < cs.size := Nat.pos_of_ne_zero (fun z => empty (Array.isEmpty_iff.mpr (Array.size_eq_zero_iff.mp z)))
    let c := choice cs.size ir 0
    let m := rebuildMessage env.c cs c.1 p 0
    let scan := slotScan cs c.1 p m slots c.2 0
    let checked := (checkDeliveryCut env.cfg.invariant src dst (fun i => sys.initial[i]!.1) scan.1.2 m scan.2 0).2
    obtain ⟨j,hj,_,sel,_,frame⟩ := choice_actual w cs.size nonempty ir covered
    have msg : MessageFields w.I emptySlots 0 env.c.n m := rebuildMessage_wf nonempty sel (fun a mem =>
      (messageFields_entries (input a.1 (Array.fst_mem_of_mem_zipIdx (Array.mem_filter.mp mem).1)).2).arrays) p
    have sweep := deliveryScan_wf w slots p nonempty sel input c.2 (frame old)
    have checkedWF : CommandsWF w.I checked := deliveryCut_wf inv hs hd initial _ msg sweep.2.2 _ sweep.1
    have eq := run_delivery_stages env sys src dst p ir (Bool.eq_false_iff.mpr empty)
    rw [eq,runStep_eq]
    exact require_wfAt checkedWF (guard msg) _

namespace RawAppend

local instance (priority := high) : Frame EM where
  good op := ∀ st d, (op st d).2.ok = st.ok
  ret _ _ _ := rfl
  seq h f st d := (f _ _ d).trans (h st d)

private theorem reading {α} (m : GM α) : Frame.good (m := EM) (liftM m) := fun _ _ => rfl
private theorem sending (m : SMsg) (to : Nat) : Frame.good (sendE m to) := fun _ _ => rfl

private theorem branch {α} [Merge α] (c : Tm) (a b : EM α) (ha : Frame.good a)
    (hb : Frame.good b)
    : Frame.good (sif c a b) := by
  intro st d;rw [sif_cases];split
  · exact ha st d
  · exact hb st d
  · exact (hb _ d).trans (ha _ d)

private theorem request (c : Ctx) (self src : Nat) (st : SNode) (msg : SMsg)
    : Frame.good (Gen.handleAppendEntriesRequest c self src st msg) := by
  unfold Gen.handleAppendEntriesRequest
  repeat' with_reducible first
    | apply Frame.ret | apply Frame.seq | apply branch | exact sending _ _ | exact reading _ | intro _ | dsimp only

/-- In the native append arm `receive` can send a denial but never adds a
model action guard. This holds even for a negative reconstructed length. -/
theorem receive_ok (c : Ctx) (self src : Nat) (st : SNode) (msg : SMsg)
    (tag : msg[M_TAG]! = .int TAG_AE) (eff : Eff) (d : Nat)
    : (Gen.receive c self src st msg eff d).2.ok = eff.ok := by
  have picked : Gen.receive c self src st msg eff d =
      Gen.handleAppendEntriesRequest c self src (Gen.observeTerm st msg d) msg eff d := by
    have readAt {α β} (x : GM α) (f : α → EM β) : ((liftM x >>= f) : EM β) eff d = f (x d) eff d := rfl
    have skip (x : Tm) : andL [orL [eqK (.int TAG_AE) TAG_AER d,eqK (.int TAG_AE) TAG_RVR d,eqK (.int TAG_AE) TAG_RPVR d] d,x] d = .bool false := rfl
    have no (x y : EM SNode) : sif (.bool false) x y eff d = y eff d := rfl
    have yes (x y : EM SNode) : sif (eqK (.int TAG_AE) TAG_AE d) x y eff d = x eff d := rfl
    unfold Gen.receive
    simp only [tag,readAt,skip,no,yes]
  rw [picked];exact request c self src _ msg eff d

private theorem tag (n : Nat) (cs : Array (Slot × Nat)) (sel : Tm)
    (r : Replay.Packet.AppendEntries)
    : let m : SMsg := rebuildMessage ⟨n⟩ cs sel (.appendEntries r) 0
      m[M_TAG]! = .int TAG_AE := by
  dsimp only
  let l := nativeWindow cs sel r 0
  let h : Array Tm := #[.int TAG_AE,.int r.term,.int r.prev_idx,.int r.prev_term,.int r.leader_commit_idx,
    .bool false,.int 0,.int 0,.int 0,.bool false,l.off,l.len]
  have eq : rebuildMessage ⟨n⟩ cs sel (.appendEntries r) 0 = h ++ l.arrs := rfl
  have ht : M_TAG < h.size := by change 0 < 12;decide
  rw [eq,getElem!_pos (h++l.arrs) M_TAG (by simp;omega),Array.getElem_append_left ht];rfl

end RawAppend

private theorem literalPacket_enc (spec : NodeModelSpecs) (w : InputWorld) (n : Nat)
    (p : Replay.Packet)
    : let f := Gen.packetFields p
      ∃ limit,MsgEnc w.I emptySlots 0 w.σ closedEnv n limit
              (Gen.mkMsg ⟨n⟩ f.1 (.int f.2.1) f.2.2 none 0) := by
  let fs := (Gen.packetFields p).2.2
  let weight (x : Nat × Tm) := (num w.σ closedEnv x.2).toNat
  let limit := (fs.map weight).sum
  have bounded (xs : List (Nat × Tm)) (x : Nat × Tm) (h : x ∈ xs) : weight x ≤ (xs.map weight).sum := by
    induction xs with
    | nil => contradiction
    | cons hd tl ih =>
        simp only [List.map_cons,List.sum_cons]; rcases List.mem_cons.mp h with rfl|sub
        · omega
        · exact Nat.le_add_left_of_le (ih sub)
  have tag : 0 ≤ (Gen.packetFields p).1 ∧ (Gen.packetFields p).1 ≤ TAG_PROPOSE := by
    cases p <;> simp only [Gen.packetFields,ite_true,Bool.false_eq_true,ite_false] <;> decide
  refine ⟨
    limit,(spec.mkMsg (n := n) (L := limit) fs none
            (term := .int (Gen.packetFields p).2.1) (I := w.I) (B := emptySlots) (d := 0)
            (σ := w.σ) (e := closedEnv) ⟨.int,trivial⟩ (Int.natCast_nonneg _) tag ?_
            (by simp)).2
  ⟩
  intro x mem
  obtain ⟨lo,hi,typed,nonneg⟩ := fieldForm w p x mem
  refine ⟨lo,hi,typed,nonneg,fun _ => ?_⟩
  have b := bounded fs x mem; dsimp only [limit,weight] at *; omega

/-- Type every command of the actual delivery instruction, including rejected
packets. No correspondence between the candidates and a concrete network is needed. -/
theorem deliver_program_wf (spec : NodeModelSpecs) (inv : InvariantSpecs) (env : Env)
    (sys : Sys) (src dst : Nat) (hs : src < env.c.n) (hd : dst < env.c.n) (w : InputWorld)
    (p : Replay.Packet) (ir : Program)
    (input
      : ∀ s ∈ sys.pool.getD (src,dst) #[],TmWF w.I emptySlots 0 s.alive .bool
                                          ∧ MessageFields w.I emptySlots 0 env.c.n s.msg)
    (initial : ∀ i < env.c.n,NodeWF w.I emptySlots 0 env.c.n sys.initial[i]!.1) {L : Nat}
    (node : NodeEnc w.I emptySlots 0 w.σ closedEnv env.c.n L sys.nodes[dst]!)
    (covered
      : w.Covers (choice (channelCandidates (sys.pool.getD (src,dst) #[]) p).size ir 0).2)
    (old : CommandsWF w.I ir)
    : CommandsWF w.I (executeDelivery env sys src dst p ir 0).2 := by
  apply deliver_wf_of_receive_guard inv env sys src dst hs hd w p ir input initial _
    covered old
  let cs := channelCandidates (sys.pool.getD (src,dst) #[]) p
  let sel := (choice cs.size ir 0).1
  let msg : SMsg := rebuildMessage env.c cs sel p 0
  change MessageFields w.I emptySlots 0 env.c.n msg → TmWF w.I emptySlots 0 (Gen.receive env.c dst src sys.nodes[dst]! msg {} 0).2.ok .bool
  intro _
  by_cases some : ∃ a,p = .appendEntries a
  · obtain ⟨a,rfl⟩ := some
    have tag : msg[M_TAG]! = .int TAG_AE := RawAppend.tag ..
    rw [RawAppend.receive_ok _ _ _ _ _ tag];exact .bool
  · have eq : msg = Gen.mkMsg env.c (Gen.packetFields p).1 (.int (Gen.packetFields p).2.1) (Gen.packetFields p).2.2 none 0 := by
      cases p <;> first | rfl | exact False.elim (some ⟨_,rfl⟩)
    obtain ⟨lim,enc⟩ := literalPacket_enc spec w env.c.n p
    have we : MsgEnc w.I emptySlots 0 w.σ closedEnv env.c.n (max L lim) msg := eq ▸ msgEnc_widen enc (Nat.le_max_right ..)
    obtain ⟨_,step⟩ := spec.receive hd hs (nodeEnc_widen node (Nat.le_max_left L lim)) we
    exact step.effectsWF.ok

/-! ## Typing without a model of the requirements -/

abbrev TransitionWF (I B : SortEnv) (d n : Nat) (out : SNode × Eff) :=
  NodeWF I B d n out.1
  ∧ TmWF I B d out.2.ok .bool
  ∧ ∀ p ∈ out.2.sends, TmWF I B d p.1 .bool ∧ MessageFields I B d n p.2.2

structure NodeWFSpecs : Prop where
  literalLog_wf
    : ∀ {I B d n} (xs : List Model.Node.Entry),
        ListWF I B d (Ctx.entrySrts ⟨n⟩) (Gen.literalLog ⟨n⟩ xs d)
  retirement_wf
    : ∀ {I B d n self s},
        NodeWF I B d n s
        → self < n
        → let r := s.retirement ⟨n⟩ self d
          OptWF I B d .int r.index
          ∧ OptWF I B d .int r.committableIndex
          ∧ TmWF I B d r.phase .int
  initAsBackup_wf
    : ∀ {I B d n s l},
        NodeWF I B d n s
        → ListWF I B d (Ctx.entrySrts ⟨n⟩) l
        → TransitionWF I B d n (Gen.initAsBackup s l {} d)
  act_wf
    : ∀ {I B d n self s} (i : Model.Node.Input),
        self < n → NodeWF I B d n s → TransitionWF I B d n (Gen.act ⟨n⟩ self s i {} d)
  receive_wf
    : ∀ {I B d n self src s m},
        self < n
        → src < n
        → NodeWF I B d n s
        → MessageFields I B d n m
        → TransitionWF I B d n (Gen.receive ⟨n⟩ self src s m {} d)

namespace Structural

private abbrev Flag (I : SortEnv) (t : Tm) := TmWF I emptySlots 0 t .bool

private structure Shape (I : SortEnv) (n : Nat) (s : Sys) : Prop where
  size : s.nodes.size = n
  nodes : ∀ i < n, NodeWF I emptySlots 0 n s.nodes[i]!
  initial : ∀ i < n, NodeWF I emptySlots 0 n s.initial[i]!.1
  slots : ∀ ch, ∀ z ∈ s.pool.getD ch #[], SlotShape I n z
  queue : ∀ z ∈ s.queued, Flag I z.1 ∧ MessageFields I emptySlots 0 n z.2.2

private theorem Shape.member {I n s} (h : Shape I n s) {x} (hx : x ∈ s.nodes)
    : NodeWF I emptySlots 0 n x := by
  obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem hx
  simpa only [getElem!_pos s.nodes i hi] using h.nodes i (h.size ▸ hi)

private theorem Shape.install {I n s} (h : Shape I n s) (ch : Channel) {xs : Array Slot}
    (typed : ∀ z ∈ xs,SlotShape I n z)
    : Shape I n {s with pool := s.pool.insert ch xs} := by
  refine { h with slots := ?_ }
  intro k; change ∀ z ∈ (s.pool.insert ch xs).getD k #[], _
  rw [Std.HashMap.getD_insert];split
  · exact typed
  · exact h.slots k

private theorem Shape.step {I env s} (h : Shape I env.c.n s) (self : Nat)
    (step : SNode → EM SNode) (name : String) (p : Program) (wf : CommandsWF I p)
    (tr : TransitionWF I emptySlots 0 env.c.n (step s.nodes[self]! {} 0))
    : let (next,q) := executeNode env s self step name p 0
      Shape I env.c.n next ∧ CommandsWF I q := by
  rw [runStep_eq]
  refine ⟨
    ⟨by simpa [Array.set!_eq_setIfInBounds] using h.size,?_,h.initial,h.slots,?_⟩,
    require_wfAt wf tr.2.1 _
  ⟩
  · intro j hj
    have v : j < s.nodes.size := h.size ▸ hj
    let out := step s.nodes[self]! {} 0
    change NodeWF I emptySlots 0 env.c.n (s.nodes.set! self out.1)[j]!
    rw [Array.set!_eq_setIfInBounds,getElem!_pos (s.nodes.setIfInBounds self out.1) j (by simp [v]),Array.getElem_setIfInBounds v]
    split
    · exact tr.1
    · simpa only [getElem!_pos s.nodes j v] using h.nodes j hj
  · intro z hz; exact (Array.mem_append.mp hz).elim (h.queue z) (tr.2.2 z)

private theorem cut_shape {env s msgs items sys w} (v : AtCut env s msgs items sys w)
    : Shape w.I env.c.n sys := by
  obtain ⟨canon,bs,nodes,_,table,empty,blocks,_,pool⟩ := v
  have nw (i : Nat) (hi : i < env.c.n) := (nodes.2.1 i hi).1.wf
  refine ⟨by rw [table];simp [nodes.1],?_,nw,?_,by rw [empty];simp⟩
  · intro i hi;rw [table];have h : i < sys.initial.size := nodes.1 ▸ hi
    simpa [getElem!_pos,h] using nw i hi
  · have one (b : BlockResult) (hb : b ∈ bs) : ∀ z ∈ b.2.2.2, SlotShape w.I env.c.n z := by
      intro z hz;obtain ⟨i,hi,rfl⟩ := Array.getElem_of_mem hz
      have bl := blocks.2 b hb
      have row := bl.slot i (bl.poolSize ▸ hi)
      rw [row.2.1];exact ⟨row.2.2.1.wf,row.2.2.2.1.wf⟩
    have go (ls : List BlockResult) (good : ∀ b ∈ ls,∀ z ∈ b.2.2.2,SlotShape w.I env.c.n z)
        (base : Sys) (old : ∀ ch,∀ z ∈ base.pool.getD ch #[],SlotShape w.I env.c.n z) :
        ∀ ch, ∀ z ∈ (installPools base ls).pool.getD ch #[],SlotShape w.I env.c.n z := by
      induction ls generalizing base with
      | nil => exact old
      | cons a xs ih =>
          apply ih (fun b hb => good b (by simp [hb]))
            {base with pool := base.pool.insert a.1 a.2.2.2}
          intro ch; change ∀ z ∈ (base.pool.insert _ _).getD ch #[], _
          rw [Std.HashMap.getD_insert];split
          · exact good a (by simp)
          · exact old ch
    rw [pool];exact go bs one {} (by simp)

private theorem seq_wf {α I} (ls : List α) (t : α → Tm) (name : α → String)
    (types : ∀ a ∈ ls,Flag I (t a)) (p : Program) (old : CommandsWF I p)
    : CommandsWF I (seqList ls (fun a => require (t a) (name a)) p 0).2 := by
  induction ls generalizing p with
  | nil => exact old
  | cons a ls ih =>
      simp only [seqList,List.forIn_cons] at ih ⊢
      exact ih (fun b hb => types b (by simp [hb])) _
        (require_wfAt old (types a (by simp)) (name a))

private theorem snapshot_wf (model : NodeWFSpecs) {I n st self}
    (hs : NodeWF I emptySlots 0 n st) (within : self < n) (name : String)
    (s : Replay.StateSnapshot) (ir : Program) (old : CommandsWF I ir)
    : CommandsWF I (Gen.observeNodeState ⟨n⟩ self name st s ir 0).2 := by
  let Good (xs : List (String × Tm)) := ∀ p ∈ xs,Flag I p.2
  have cat {xs ys} (a : Good xs) (b : Good ys) : Good (xs ++ ys) := List.forall_mem_append.mpr ⟨a,b⟩
  have opt {α : Type} (f : String) (o : Option α) (mk : α → Tm) (h : ∀ x,Flag I (mk x)) : Good (ifObserved f o mk) := by
    cases o <;> simp [Good,ifObserved,h]
  have ints (xs : List (String × Option Nat × Tm)) (h : ∀ p ∈ xs,TmWF I emptySlots 0 p.2.2 .int) : Good (scalarObservations xs) := by
    intro p hp;obtain ⟨a,ha,mem⟩ := List.mem_flatMap.mp hp
    exact opt a.1 a.2.1 _ (fun v => wf_eqK (h a ha) v) p mem
  have opts (xs : List (String × Option Nat × SOpt Tm)) (h : ∀ p ∈ xs,OptWF I emptySlots 0 .int p.2.2) : Good (optObservations xs) := by
    intro p hp;obtain ⟨a,ha,mem⟩ := List.mem_flatMap.mp hp
    exact opt a.1 a.2.1 _ (fun v => wf_two_and (h a ha).flag (wf_eqK (h a ha).val v)) p mem
  let r := st.retirement ⟨n⟩ self 0
  obtain ⟨wi,wc,wp⟩ := model.retirement_wf hs within
  have ret : Good (retirementRoots r s) := by
    unfold retirementRoots
    apply cat (cat (opt _ _ _ ?_) (opt _ _ _ (fun _ => wf_eqK wp _)))
    · apply opts;simpa using And.intro wi wc
    · intro a;unfold memberTerm;split <;> first | exact wf_eqK wp _ | exact wf_not (wf_eqK wp _) | exact TmWF.bool
  have all : Good (snapshotRoots ⟨n⟩ self name st s) := by
    unfold snapshotRoots
    apply cat (cat (cat (cat ?_ (opt _ _ _ (fun _ => wf_eqK (hs.ints _ (by simp)) _))) ?_) (opt _ _ _ (committableIs_wf hs)))
    · split;exact fun _ h => nomatch h;exact ret
    · intro p hp;simp only [List.mem_singleton] at hp;subst p;exact .bool
    · apply ints;simpa using And.intro (hs.ints st.ct (by simp)) (And.intro hs.log.len (And.intro (hs.ints st.ci (by simp)) (hs.ints st.rci (by simp))))
  rw [obsProgram_eq]
  exact seq_wf _ Prod.snd (fun p => s!"state {name}.{p.1}") all ir old

private theorem mux_wf {α : Type} [Inhabited α] [Merge α] (P : α → Prop)
    (xs : Array α) (nonempty : 0 < xs.size) (sel : Tm) (items : ∀ a ∈ xs,P a)
    (merge : ∀ j a b,P a → P b → P (Merge.merge (eqK sel j 0) a b 0))
    : P (chooseValue xs sel 0) :=
  (mux_spec xs sel 0 (j := 0) nonempty P (fun _ => ()) items
    (fun i _ a ha =>
      ⟨merge i _ a (items _ (Array.getElem_mem ..)) ha,by split <;> rfl⟩)).1

private theorem prefixTerm (w : InputWorld) {n : Nat} {s : SNode} {l : SList}
    (ns : NodeWF w.I emptySlots 0 n s)
    (ll : ListWF w.I emptySlots 0 (Ctx.entrySrts ⟨n⟩) l) (es : List Model.Node.Entry)
    : Flag w.I (prefixCheckNode es l s 0) := by
  have typed : HasSorts (assign closedEnv 0 (.int 0)) (bind emptySlots 0 .int) 1 := by
    intro i r hi eq;have z : i = 0 := by omega
    subst i;cases Option.some.inj eq;rw [assign_here];trivial
  have ok : Flag w.I (sameWindow l s.log es.length 0) := wf_foldAll .int .int
    ((eqRows (w := w) typed (wf_get (under_list ll) (wf_fresh .int)) (wf_get (under_list ns.log) (wf_fresh .int))).1)
  exact wf_andL
    (by
      simpa using And.intro (wf_le ll.len (ns.ints _ (by simp))) (And.intro (wf_le ll.len ns.log.len) ok))

private theorem local_shape (model : NodeWFSpecs) (env : Env) (sys : Sys) (w : InputWorld)
    (sh : Shape w.I env.c.n sys) (self : Nat) (hs : self < env.c.n) (i : Model.Node.Input)
    (ir : Program) (old : CommandsWF w.I ir)
    : let out := executeLocal env sys self i ir 0
      Shape w.I env.c.n out.1 ∧ CommandsWF w.I out.2 := by
  by_cases valid : InputWithin env.c.n i
  · let pre := (emitLocal env sys i ir 0).2
    have wf : CommandsWF w.I pre := by
      cases i <;> first | exact old | skip
      rename_i es
      let log := literalLog env.c es 0
      let roots := sys.nodes.map (fun s => prefixCheckNode es log s 0)
      have eq : committedGuard env.c sys es 0 = orL roots.toList 0 := by simp [roots,log,committedGuard]
      apply require_wfAt old
      rw [eq];apply wf_orL;intro t ht
      obtain ⟨s,mem,rfl⟩ := Array.mem_map.mp (Array.mem_toList_iff.mp ht)
      exact prefixTerm w (sh.member mem) (model.literalLog_wf es) es
    have real := congrArg (fun z : (Unit × Sys) × Program => (z.1.2,z.2)) (local_eq env sys self i valid ir)
    change executeLocal env sys self i ir 0 = executeNode env sys self (fun st => Gen.act env.c self st i) (Replay.Step.local "" i).name pre 0 at real
    change Shape _ _ (executeLocal env sys self i ir 0).1 ∧ CommandsWF _ (executeLocal env sys self i ir 0).2
    rw [real];exact sh.step self (fun st => Gen.act env.c self st i) (Replay.Step.local "" i).name _ wf (model.act_wf i hs (sh.nodes self hs))
  · obtain ⟨why,eq⟩ := rejected_local env sys self i valid ir
    change Shape _ _ (executeLocal env sys self i ir 0).1 ∧ CommandsWF _ (executeLocal env sys self i ir 0).2
    rw [eq];exact ⟨sh,false_frame _ _ _ old⟩

private theorem source_wf {I n s} (w : NodeWF I emptySlots 0 n s) (k v : Nat)
    : Flag I (sourceTerm k v s 0) := by
  have h : E_TERM < (Ctx.entrySrts ⟨n⟩).size := by simp [Ctx.entrySrts,E_TERM];omega
  have sort : entrySort n E_TERM = .int := by rw [entrySort_at h];simp
  have term : TmWF I emptySlots 0 (Gen.termAt s.log (.int k) 0) .int := by
    apply wf_ite (wf_two_and (wf_le .int .int) (wf_le .int w.log.len)) (sort ▸ wf_getF w.log (wf_addK TmWF.int (-1)) h) .int
  exact wf_andL
    (by
      simpa using And.intro (wf_le .int (w.ints _ (by simp))) (And.intro (signature_wf w.log (.int (x := k))) (wf_eqK term v)))

private theorem init_shape (model : NodeWFSpecs) (env : Env) (sys : Sys) (w : InputWorld)
    (sh : Shape w.I env.c.n sys) (self k v : Nat) (hs : self < env.c.n) (ir : Program)
    (old : CommandsWF w.I ir) (cov : w.Covers (executeInit env sys self k v ir 0).2)
    : let out := executeInit env sys self k v ir 0
      Shape w.I env.c.n out.1 ∧ CommandsWF w.I out.2 := by
  let mid := chooseBackup env sys k v ir 0
  have pre
      : ListWF w.I emptySlots 0 (Ctx.entrySrts env.c) mid.1 ∧ CommandsWF w.I mid.2 := by
    by_cases zero : k = 0
    · subst k;exact ⟨model.literalLog_wf [],require_wfAt old .bool _⟩
    · let c := choice sys.nodes.size ir 0
      let sel := c.1
      let src := fun (j : Nat) => sourceTerm k v sys.nodes[j]! 0
      have eq := init_choice_inputs env sys self k v zero ir
      have covered : w.Covers c.2 := by
        intro i hi;have x := cov i (eq ▸ hi);simpa only [eq] using x
      obtain ⟨_,_,_,sw,_,frame⟩ :=
        choice_actual w sys.nodes.size (sh.size ▸ Nat.zero_lt_of_lt hs) ir covered
      have typed (j) (hj : j < sys.nodes.size) : Flag w.I (src j) :=
        source_wf (sh.nodes j (sh.size ▸ hj)) k v
      have hist (j : Nat) (hj : j ≤ sys.nodes.size) : Flag w.I (choicePrefix src j) := by
        induction j with
        | zero => exact .bool
        | succ j ih =>
            exact wf_orL (by simpa using And.intro (ih (by omega)) (typed j (by omega)))
      have guards (g : Tm) (hg : g ∈ sourceGuards sel sys.nodes k v) : Flag w.I g := by
        obtain ⟨j,hj,rfl⟩ := List.mem_map.mp hg;have bound := List.mem_range.mp hj
        exact wf_implies (wf_eqK sw j)
          (wf_two_and (typed j bound) (wf_not (hist j (by omega))))
      have next : CommandsWF w.I (firstSearch sel sys.nodes k v c.2 0).2 := by
        rw [firstSearch_eq];exact seq_wf _ id (fun _ => "no committed source") guards _ (frame old)
      let vals : Array SList := sys.nodes.map (fun s => s.log.take (.int k) 0)
      have log
          : ListWF w.I emptySlots 0 (Ctx.entrySrts env.c)
              (chosenLog sys.nodes sel k 0) := by
        have equal : chosenLog sys.nodes sel k 0 = chooseValue vals sel 0 := by
          simp [chosenLog,vals,chooseValue,reader_arrayMap]
        rw [equal];apply mux_wf _ vals (by simp [vals,sh.size];omega) sel
        · intro l mem;obtain ⟨s,h,rfl⟩ := Array.mem_map.mp mem;exact wf_take (sh.member h).log .int
        · intro j _ _ a b;exact wf_mergeList (wf_eqK sw j) a b
      dsimp only [mid,chooseBackup];simp only [beq_iff_eq,zero,ite_false];exact ⟨
        log,
        next
      ⟩
  change Shape _ _ (executeInit env sys self k v ir 0).1 ∧ CommandsWF _ (executeInit env sys self k v ir 0).2
  rw [executeInit_eq];exact sh.step self (fun st => Gen.initAsBackup st mid.1)
    "initAsBackup" _ pre.2 (model.initAsBackup_wf (sh.nodes self hs) pre.1)

private theorem transfer_cover {w : InputWorld} {a b : Program} (eq : a.inputs = b.inputs)
    (cov : w.Covers a)
    : w.Covers b := by
  intro i hi;simpa only [eq] using cov i (eq ▸ hi)

private theorem receive_shape (model : NodeWFSpecs) (inv : InvariantSpecs) (env : Env)
    (sys : Sys) (w : InputWorld) (sh : Shape w.I env.c.n sys) (src dst : Nat)
    (hs : src < env.c.n) (hd : dst < env.c.n) (p : Replay.Packet) (ir : Program)
    (old : CommandsWF w.I ir) (cov : w.Covers (executeDelivery env sys src dst p ir 0).2)
    : let out := executeDelivery env sys src dst p ir 0
      Shape w.I env.c.n out.1 ∧ CommandsWF w.I out.2 := by
  let slots := sys.pool.getD (src,dst) #[]
  let cs := channelCandidates slots p
  change Shape _ _ (executeDelivery env sys src dst p ir 0).1 ∧ CommandsWF _ (executeDelivery env sys src dst p ir 0).2
  by_cases empty : cs.isEmpty = true
  · let failed : Gen.DM Unit := do falsify "no pending packet"; return
    have shape : ∃ rest : Gen.DM Unit, Gen.deliver src dst p env sys ir 0 = (if cs.isEmpty then failed else rest) env sys ir 0 := ⟨_,rfl⟩
    obtain ⟨rest,eq⟩ := shape;simp only [empty,ite_true] at eq
    have out : executeDelivery env sys src dst p ir 0 = (sys,(falsify "no pending packet" ir 0).2) :=
      congrArg (fun z : (Unit × Sys) × Program => (z.1.2,z.2)) eq
    rw [out];exact ⟨sh,false_frame _ _ _ old⟩
  · have ne := Bool.eq_false_iff.mpr empty
    have pos : 0 < cs.size := Nat.pos_of_ne_zero (fun z => empty (Array.isEmpty_iff.mpr (Array.size_eq_zero_iff.mp z)))
    let c := choice cs.size ir 0
    let m := rebuildMessage env.c cs c.1 p 0
    let scan := slotScan cs c.1 p m slots c.2 0
    obtain ⟨_,_,_,sel,_,frame⟩ := choice_actual w cs.size pos ir (transfer_cover (deliver_choice_inputs env sys src dst p ir ne) cov)
    have input := sh.slots (src,dst)
    have msg : MessageFields w.I emptySlots 0 env.c.n m := rebuildMessage_wf pos sel (fun a mem =>
      (messageFields_entries (input a.1 (Array.fst_mem_of_mem_zipIdx (Array.mem_filter.mp mem).1)).2).arrays) p
    have sweep := deliveryScan_wf w slots p pos sel input c.2 (frame old)
    have checked := deliveryCut_wf inv hs hd sh.initial env.cfg.invariant msg sweep.2.2 _ sweep.1
    have mid : Shape w.I env.c.n {sys with pool := sys.pool.insert (src,dst) scan.1.1} := sh.install _ sweep.2.1
    rw [run_delivery_stages env sys src dst p ir ne]
    exact mid.step dst (fun st => Gen.receive env.c dst src st m) "receive" _ checked (model.receive_wf hd hs (sh.nodes dst hd) msg)

private theorem picks_shape (w : InputWorld) {n : Nat} (qs : Queue)
    (ps : List Replay.Packet) (bound : ps ≠ [] → 0 < qs.size)
    (typed : ∀ a ∈ qs,MessageFields w.I emptySlots 0 n a.2.2) (acc : Picks)
    (ss : ∀ a ∈ acc.1,SlotShape w.I n a)
    (flags : ∀ t ∈ acc.2,TmWF w.I emptySlots 0 t .int) (ir : Program)
    (old : CommandsWF w.I ir) (cov : w.Covers (pickBatch qs acc ps ir 0).2)
    : let (a,q) := pickBatch qs acc ps ir 0
      (∀ x ∈ a.1,SlotShape w.I n x)
      ∧ (∀ t ∈ a.2,TmWF w.I emptySlots 0 t .int)
      ∧ CommandsWF w.I q := by
  induction ps generalizing acc ir with
  | nil => exact ⟨ss,flags,old⟩
  | cons p ps ih =>
      let mid := pickSend qs acc p ir 0
      let c := choice qs.size ir 0
      have pos := bound (by simp)
      have before := (covers_checked cov).prefix (pickBatch_extends qs mid.1 ps mid.2)
      have cc : w.Covers c.2 :=
        transfer_cover (pickSend_inputs qs acc p ir)
          (fun i hi => ⟨before.sort i hi,before.fits i hi⟩)
      obtain ⟨_,_,_,sw,_,frame⟩ := choice_actual w qs.size pos ir cc
      let vs := qs.map (·.2.2)
      let m := chooseValue vs c.1 0
      have msg : MessageFields w.I emptySlots 0 n m :=
        mux_wf _ vs
          (by simpa [vs] using pos)
          c.1
          (fun a mem => by obtain ⟨b,hb,rfl⟩ := Array.mem_map.mp mem;exact typed b hb)
          (fun j _ _ a b => wf_mergeArray (wf_eqK sw j) a b)
      have tags : ∀ s ∈ mid.1.1,SlotShape w.I n s := by
        intro s mem;rcases Array.mem_push.mp mem with x|rfl;exact ss s x;exact ⟨.bool,msg⟩
      have fs : ∀ t ∈ mid.1.2,TmWF w.I emptySlots 0 t .int :=
        fun t h => (Array.mem_push.mp h).elim (flags t) (fun e => e ▸ sw)
      have roots := (distinctPicks_spec w c.2 acc.2 c.1 sw flags).1 (frame old)
      exact ih (fun _ => pos) mid.1 tags fs mid.2
        (require_wfAt roots (packetMatches_wf msg p) "send packet mismatch") cov

private theorem channel_shape (env : Env) (w : InputWorld) (actor : Nat)
    (ps : List (Nat × Replay.Packet)) (qs : Queue) (idx : List Nat) (sys : Sys)
    (same : sys.queued = qs) (sh : Shape w.I env.c.n sys) (ir : Program)
    (old : CommandsWF w.I ir) (cov : w.Covers (channelRun env sys actor ps qs idx ir).2)
    : let run := channelRun env sys actor ps qs idx ir
      Shape w.I env.c.n run.1.2 ∧ CommandsWF w.I run.2 := by
  induction idx generalizing sys ir with
  | nil => exact ⟨sh,old⟩
  | cons d ds ih =>
      rw [channelRun_cons] at cov ⊢
      by_cases small : (targetQueue d qs).size < (atTarget d ps).length
      · rw [runChannel_bad env sys actor d ps qs ir small];exact ⟨sh,false_frame _ _ _ old⟩
      · let rows := targetQueue d qs
        let want := atTarget d ps
        let mid := pickBatch rows (sys.pool.getD (actor,d) #[],#[]) want ir 0
        let endIR := (emitMultiplicity rows mid.1.2 mid.2 0).2
        let more := {sys with pool := sys.pool.insert (actor,d) mid.1.1}
        have h := runChannel_eq env sys actor d ps qs ir (Nat.le_of_not_gt small)
        change sendChannel actor ps qs d (none,()) env sys ir 0 = ((.yield (none,()),more),endIR) at h
        rw [h] at cov ⊢
        have endCov :=
          (covers_checked cov).prefix (channelRun_extends env more actor ps qs ds endIR)
        have cv : w.Covers mid.2 :=
          transfer_cover (emitMultiplicity_inputs rows mid.1.2 mid.2)
            (fun i hi => ⟨endCov.sort i hi,endCov.fits i hi⟩)
        have shapeQ (a) (mem : a ∈ rows) :=
          sh.queue a (same ▸ (Array.mem_filter.mp mem).1)
        have pos (h : want ≠ []) : 0 < rows.size := by
          have h' := List.length_pos_iff.mpr h;change ¬ rows.size < want.length at small;omega
        have ⟨pool,picks,wf⟩ := picks_shape w rows want pos (fun a h => (shapeQ a h).2) (sys.pool.getD (actor,d) #[],#[])
          (sh.slots _) (by simp) ir old cv
        have finish :=
          (sendMultiplicity_batch w rows mid.1.2 mid.2 picks
            (fun a h => (shapeQ a h).1)).1
            wf
        exact ih more same (sh.install _ pool) endIR finish cov

private def MachineOK (env : Env) (w : InputWorld) (m : Machine) :=
  Shape w.I env.c.n m.1 ∧ CommandsWF w.I m.2

private theorem send_shape (env : Env) (w : InputWorld) (actor : Nat)
    (ss : List Replay.NativeSend) (m : Machine) (old : MachineOK env w m)
    (cov : w.Covers (runState env m (Gen.observeSends actor ss)).2.2)
    : MachineOK env w (runState env m (Gen.observeSends actor ss)).2 := by
  let resolve (s : Replay.NativeSend) : Gen.DM (Nat × Replay.Packet) := do return (← Gen.nodeId s.target,s.packet)
  let before := runState env m (ss.mapM resolve)
  let mid := channelRun env before.2.1 actor before.1 before.2.1.queued env.c.nodes before.2.2
  have names (xs : List Replay.NativeSend) (m : Machine) (h : MachineOK env w m) :
      MachineOK env w (runState env m (xs.mapM resolve)).2 := by
    induction xs generalizing m with
    | nil => exact h
    | cons s xs ih =>
        let a := runState env m (Gen.nodeId s.target)
        let b := runState env a.2 (xs.mapM resolve)
        have eq : runState env m ((s::xs).mapM resolve) = ((a.1,s.packet)::b.1,b.2) := by
          simp only [resolve,List.mapM_cons,runState_bind,a,b];rfl
        rw [eq];have f := CountShape.name s.target env m
        exact ih a.2 ⟨f.sys ▸ h.1,f.cmds _ h.2⟩
  have eq : (runState env m (Gen.observeSends actor ss)).2 =
      (match mid.1.1.1 with | some _ => mid.1.2 | none => {mid.1.2 with queued := #[]},mid.2) := by
    have bindDM {α β} (a : Gen.DM α) (f : α → Gen.DM β) (s : Sys) (p : Program) :
        (a >>= f) env s p 0 = f (a env s p 0).1.1 env (a env s p 0).1.2 (a env s p 0).2 0 := rfl
    unfold runState;rw [sendStage_eq];simp only [sendStage,bindDM]
    let tail : Gen.DM Unit := match mid.1.1.1 with | some r => pure r | none => modifyThe Sys (fun s => {s with queued := #[]})
    change (runState env (mid.1.2,mid.2) tail).2 = _
    cases h : mid.1.1.1 <;> simp only [tail,h] <;> rfl
  rw [eq] at cov ⊢
  have initial := names ss m old
  obtain ⟨sh,wf⟩ := channel_shape env w actor before.1 before.2.1.queued env.c.nodes before.2.1 rfl initial.1 before.2.2 initial.2 cov
  change MachineOK env w (_,mid.2)
  cases h : mid.1.1.1 with
  | some => exact ⟨sh,wf⟩
  | none => exact ⟨{sh with queue := by simp},wf⟩

private def Safe {α} (env : Env) (w : InputWorld) (op : Gen.DM α) :=
  ∀ m : Machine,
    MachineOK env w m
    → w.Covers (runState env m op).2.2
    → MachineOK env w (runState env m op).2

private theorem named {α env w} (pos : 0 < env.c.n)
    (ids : env.header.declared.length ≤ env.c.n) (name : String) (k : Nat → Gen.DM α)
    (safe : ∀ i < env.c.n,Safe env w (k i))
    : Safe env w (Gen.nodeId name >>= k) := by
  intro m old cov
  rw [runState_bind] at cov ⊢
  have f := CountShape.name name env m
  let a := runState env m (Gen.nodeId name)
  have wf : MachineOK env w a.2 := ⟨f.sys ▸ old.1,f.cmds _ old.2⟩
  have hi : a.1 < env.c.n := by
    cases h : env.header.nodeId name with
    | ok i =>
        rw [show a = (i,m) from nodeId_resolves env _ _ h m];exact Nat.lt_of_lt_of_le (declared_index h) ids
    | error err =>
        have z : a.1 = 0 := by simp only [a,runState,Gen.nodeId,run_read,h];rfl
        rw [z];exact pos
  exact safe a.1 hi a.2 wf cov

private theorem one (model : NodeWFSpecs) (inv : InvariantSpecs) (env : Env)
    (w : InputWorld) (pos : 0 < env.c.n) (ids : env.header.declared.length ≤ env.c.n)
    (owner : String) (inst : Replay.Instruction)
    : Safe env w (dispatch env owner inst) := by
  cases inst with
  | action step o =>
      cases step with
      | «local» name i =>
          apply named pos ids;intro self hs m prev _
          exact local_shape model env m.1 w prev.1 self hs i m.2 prev.2
      | initAsBackup name k v =>
          apply named pos ids;intro self hs m prev cov
          exact init_shape model env m.1 w prev.1 self k v hs m.2 prev.2 cov
      | receive src dst p =>
          apply named pos ids;intro a ha;apply named pos ids;intro b hb m prev cov
          exact receive_shape model inv env m.1 w prev.1 a b ha hb p m.2 prev.2 cov
  | observeNodeState name s o =>
      apply named pos ids;intro self hs m prev _
      exact ⟨prev.1,snapshot_wf model (prev.1.nodes self hs) hs name s m.2 prev.2⟩
  | observeSends ss o =>
      cases ss with
      | nil => exact fun m prev cov => send_shape env w 0 [] m prev cov
      | cons hd tl =>
          exact named pos ids owner (fun a => Gen.observeSends a (hd::tl)) (fun a _ => send_shape env w a (hd::tl))

private theorem walk (model : NodeWFSpecs) (inv : InvariantSpecs) (env : Env)
    (w : InputWorld) (pos : 0 < env.c.n) (ids : env.header.declared.length ≤ env.c.n)
    (xs : List Located) (m : Machine) (idx : Nat) (old : MachineOK env w m)
    (cov : w.Covers (walkMachine env idx m xs).2.2)
    : MachineOK env w (walkMachine env idx m xs).2 := by
  induction xs generalizing idx m with
  | nil => exact old
  | cons a xs ih =>
      let next := advance env idx a m
      have onestep (checked : w.Covers next.2) : MachineOK env w next :=
        one model inv env w pos ids a.1 a.2 (m.1,(setInstruction idx m.2 0).2) ⟨old.1,(positioned w idx m.2).1 old.2⟩ checked
      change w.Covers (if next.2.falsified.isSome then ((some (),idx+1),next) else walkMachine env (idx+1) next xs).2.2 at cov
      change MachineOK env w (if next.2.falsified.isSome then ((some (),idx+1),next) else walkMachine env (idx+1) next xs).2
      cases h : next.2.falsified.isSome <;> simp only [h,Bool.false_eq_true,ite_true,ite_false] at cov ⊢
      · exact ih next (idx+1) (onestep ((walkMachine_prefix ..).covers cov)) cov
      · exact onestep cov

private theorem finish (inv : InvariantSpecs) (env : Env) (w : InputWorld) (m : Machine)
    (old : MachineOK env w m) (initial : NodeTable) (shared : Bool)
    (cut : ∀ i < env.c.n,NodeWF w.I emptySlots 0 env.c.n initial[i]!.1)
    : CommandsWF w.I (finishProgram env m.1 initial shared m.2) := by
  have slots (ch) (ss : Array Slot) (h : m.1.pool[ch]? = some ss) (s : Slot) (mem : s ∈ ss) : Flag w.I s.alive :=
    (old.1.slots ch s (by simpa [Std.HashMap.getD_eq_getD_getElem?,h] using mem)).1
  have nodes (i : Nat) (hi : i < env.c.n) : NodeWF w.I emptySlots 0 env.c.n (initial.map Prod.fst)[i]! := by
    by_cases h : i < initial.size
    · simpa [getElem!_pos,h] using cut i hi
    · rw [getElem!_neg (initial.map Prod.fst) i (by simpa using h)]
      have v := cut i hi;rw [getElem!_neg initial i h] at v;exact v
  have base := (unusedPool_spec w m.1 slots).1
  have roots : ∀ g ∈ finishTerms env initial shared m.1,Flag w.I g.1 := by
    unfold finishTerms;cases env.cfg.invariant <;> simp only [Bool.false_eq_true,ite_false,List.append_nil,ite_true,List.forall_mem_append,Array.mem_toList_iff]
    · exact base
    · exact ⟨base,inv.nodesWF _ _ _ nodes⟩
  have eq := congrArg Prod.snd (finishTrace_eq env initial shared m.1 m.2)
  change finishProgram env m.1 initial shared m.2 = _ at eq
  rw [eq];exact (require_batch_wf _ (by simpa using roots) old.2).1

end Structural

/-- Every generated command is typed, irrespective of validation, falsification,
or satisfiability. Name lookup must not index beyond the allocated node table. -/
theorem build_programWF (wf : NodeWFSpecs) (inv : InvariantSpecs) (env : Env)
    (suffix : Array Replay.Group) (sizeBound : env.header.declared.length ≤ env.c.n)
    : ProgramWF (Gen.build env suffix).1 := by
  by_cases z : env.c.n = 0
  · exact (build_programWF_empty z suffix).1
  have pos := Nat.pos_of_ne_zero z
  let start := preparedMachine env suffix
  let path := walkMachine env 0 start (flattenSuffix suffix)
  let p := (build env suffix).1
  obtain ⟨w,sort,arbitrary,covered⟩ := inputsOK_world (build_inputsOK env suffix)
  have launch := prepared_shape env suffix pos w arbitrary ((prepared_prefix env suffix pos).covers covered)
  obtain ⟨items,cut⟩ := launch.2
  have first := Structural.cut_shape cut
  have eq : p = (if path.1.1.isSome then path.2 else (path.2.1,finishProgram env path.2.1 start.1.initial start.1.canonBases.isSome path.2.2)).2 :=
    congrArg Prod.fst (build_as_machine env suffix pos)
  apply wf_iff_raw sort
  change CommandsWF w.I p
  change w.Covers p at covered
  rw [eq] at covered ⊢
  cases ended : path.1.1.isSome <;> simp only [ended,Bool.false_eq_true,ite_false,ite_true] at covered ⊢
  · have final := Structural.walk wf inv env w pos sizeBound (flattenSuffix suffix) start 0 ⟨first,launch.1⟩ ((final_prefix ..).covers covered)
    exact Structural.finish inv env w path.2 final _ _ first.initial
  · exact (Structural.walk wf inv env w pos sizeBound (flattenSuffix suffix) start 0 ⟨first,launch.1⟩ covered).2

theorem build_programWF_makeEnv (wf : NodeWFSpecs) (inv : InvariantSpecs)
    (header : Replay.Header) (suffix : Array Replay.Group) (cfg : Config)
    : ProgramWF (Gen.build (makeEnv header suffix cfg) suffix).1 :=
  build_programWF wf inv _ suffix (Nat.le_refl _)

end Consensus.MidTrace.Proofs.PureEncode
