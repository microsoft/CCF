module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import Consensus.Replay.Interpreter
public import MidTrace.Encoder.Encode
public import MidTrace.Encoder.OrderGroups
public import MidTrace.Encoder.Stretch
public import MidTrace.Properties.Certificate

import all Consensus.Replay.Interpreter
import all MidTrace.Encoder.OrderGroups
import all MidTrace.Encoder.Stretch
import all MidTrace.Model.InitInvariant
import all MidTrace.Properties.Certificate
import all Init.Control.State
import all Init.Data.Array.Basic
import all Init.Data.Array.QSort.Basic
import all Init.Data.Range.Basic
import all Init.ShareCommon
import all Std.Data.HashMap.Lemmas
import all Std.Data.HashSet.Lemmas
import all Consensus.Model
import all MidTrace.Encoder.Compress
import all MidTrace.Encoder.Encode
import all MidTrace.Encoder.GenLib
import all MidTrace.Encoder.GenLower
import all MidTrace.Encoder.InitInvariant
import all MidTrace.Encoder.PureAst
import all MidTrace.Encoder.Reify
import all MidTrace.Encoder.SmtCore
import all MidTrace.Proofs.GenLower
import all MidTrace.Proofs.Reify
import MidTrace.Proofs.Encode

namespace Consensus.MidTrace.Proofs.Witnesses

open CCF (Finset)
open Model.Node (NodeID)
open Replay (Group Header ReplayState)
open Consensus.MidTrace.Properties (certify certifyStretched stretchGroupsSeams)

section ObservedCut

open Gen

private def header : Header := ⟨{0}, ["A"]⟩

private def observed : Array Group :=
  let snap :=
    {
      (default : Replay.StateSnapshot) with
        node_id := "A",
        last_idx := some 0,
        commit_idx := some 0,
        current_view := some 0,
        leadership_state := some "None"
    }
  #[⟨"A", 0, 0, none, #[.observeNodeState "A" snap default]⟩]

private def cut : Model.State := {nodes := [(0, Model.initialNodeState ∅ 0)]}

private def program := (build (makeEnv header observed {}) observed).1

private theorem within : StateWithin 1 4 4 cut := by
  refine ⟨rfl, ?_, by simp [cut], by simp [cut]⟩
  intro x hx
  change x ∈ [(0, Model.initialNodeState ∅ 0)] at hx
  rcases List.mem_singleton.mp hx with rfl
  refine ⟨by decide +kernel, by decide +kernel, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro j _; exact ⟨by decide +revert +kernel, by decide +revert +kernel⟩
  · intro j; exact nofun
  · intro j hj; contradiction
  · intro j hj; contradiction
  · intro j; exact nofun
  · intro x hx; contradiction

-- CBV cannot evaluate opaque hash primitives. Use the extensional map equations and
-- compare canonical applications by their payload before considering their digest.
attribute [local cbv_opaque] Reify.calcDigest Std.HashMap.getD Std.HashMap.contains
  Std.HashMap.get?

@[local cbv_eval]
private theorem makeEq (op : Op) (s : Srt) (ts : Array Tm)
    : Tm.make op s ts
      = .app (Reify.calcDigest op s (ts.foldr Args.cons .nil)) op s
          (ts.foldr Args.cons .nil) :=
  Reify.make_canonical op s ts

@[local cbv_eval]
private theorem emptyArray {α β} [BEq α] [Hashable α] (c : Nat)
    : (Std.HashMap.emptyWithCapacity c : Std.HashMap α β).toArray = #[] := by
  rw [← Std.HashMap.toArray_toList, Std.HashMap.toList_emptyWithCapacity]

private def argsMatch : Args → Args → Bool
  | .nil, .nil => true
  | .cons x a, .cons y b => if x == y then argsMatch a b else false
  | _, _ => false

private theorem argsMatch_iff (a b : Args) : argsMatch a b = true ↔ a = b := by
  match a, b with
  | .nil, .nil | .nil, .cons .. | .cons .., .nil => simp [argsMatch]
  | .cons x a, .cons y b => simp [argsMatch, argsMatch_iff a b]

@[local cbv_opaque] private def digestEq (h k : UInt64) : Bool := h == k

@[local cbv_eval]
private theorem digestEq_refl (h : UInt64) : digestEq h h = true := by
  simp [digestEq]

@[local cbv_eval]
private theorem digestEq_calc (o q : Op) (s r : Srt) (a b : Args)
    : digestEq (Reify.calcDigest o s a) (Reify.calcDigest q r b)
      = (if o == q && s == r && argsMatch a b then
            true
          else
            Reify.calcDigest o s a == Reify.calcDigest q r b) := by
  split
  · rename_i h
    simp only [Bool.and_eq_true, beq_iff_eq, argsMatch_iff] at h
    obtain ⟨⟨rfl,rfl⟩,rfl⟩ := h; exact digestEq_refl _
  · rfl

private def termMatch : Tm → Tm → Bool
  | .int x, .int y => x == y
  | .bool x, .bool y => x == y
  | .ref i s, .ref j r => i == j && s == r
  | .app h o s a, .app k q r b =>
      if o == q && s == r then if argsMatch a b then digestEq h k else false else false
  | _, _ => false

@[local cbv_eval]
private theorem cmpAny (a b : Tm) : (a == b) = termMatch a b := by
  apply Bool.eq_iff_iff.mpr
  cases a <;> cases b <;> simp [termMatch, argsMatch_iff, digestEq] <;> grind

-- Expose the Boolean guard as data, rather than a dependent conditional between
-- state transformers. The evaluator can now reduce the branch on a concrete encoder.
@[local cbv_eval]
private theorem residual (a b : Smt.Tm)
    : Smt.eqResidual a b
      = fun enc =>
          let (l, enc) := Smt.range a enc
          let (r, enc) := Smt.range b enc
          bif Smt.ltB l.2 r.1 || Smt.ltB r.2 l.1 then
            (.bool false, enc)
          else
            let (ex, enc) := Smt.eqExcluded a b enc
            bif ex then (.bool false, enc) else Smt.eqEmit a b enc := by
  funext enc
  simp only [Smt.eqResidual, Bind.bind, StateT.bind, Pure.pure]
  generalize Smt.range a enc = left
  obtain ⟨⟨la,ha⟩,s⟩ := left
  dsimp only
  generalize Smt.range b s = right
  obtain ⟨⟨lb,hb⟩,s⟩ := right
  dsimp only
  cases ht : (Smt.ltB ha lb || Smt.ltB hb la) <;>
    simp only [Bool.false_eq_true, ↓reduceIte, Bool.cond_false, Bool.cond_true]
  all_goals try rfl
  simp only [StateT.bind, Bind.bind]
  generalize Smt.eqExcluded a b s = r
  obtain ⟨c,s⟩ := r
  cases c <;> rfl

attribute [local cbv_opaque] Smt.eqResidual

set_option cbv.maxSteps 2000000 in
set_option maxHeartbeats 2000000 in
set_option maxRecDepth 20240 in
private theorem supported
    : (Dag.lower (reify program) {}).2.unsupported.isNone = true := by
  decide_cbv

public theorem encode_exact_witness
    : ∃ (header : Header) (original : Array Group) (bounds : Bounds)
        (script : Array SmtAst.Cmd),
        header.bootstrap.Nonempty
        ∧ header.declared ≠ []
        ∧ original ≠ #[]
        ∧ Gen.encode header {invariant := true} original = .ok (bounds, script)
        ∧ SmtAst.Sat script := by
  let e := makeEnv header observed {}
  let sys := (build e observed).2
  let b : Bounds := ⟨1,4,4,[],observed⟩
  let en := Gen.finish b program sys
  have hs := Option.isNone_iff_eq_none.mp supported
  have flags : en.enc.unsupported = none ∧ en.bounds = b := by
    change (Gen.finish b program sys).enc.unsupported = none ∧ (Gen.finish b program sys).bounds = b
    cases hp : program.falsified <;> simp [Gen.finish, Reify.reify_falsified, Reify.reify_unsupported, hp, hs]
  have hv : validateInputs header observed = .ok () := rfl
  have compressed : compressGroups observed 4 = (observed, []) := by cbv
  have lengthBound : (makeEnv header observed {}).L = 4 := rfl
  have ok : Gen.encode header {invariant := true} observed = .ok (b,en.script) := by
    simp only [Gen.encode, Gen.encodeFull, hv, compressed, Bind.bind, Except.bind, Pure.pure, Except.pure]
    dsimp only [en, b, program, sys, e] at flags ⊢
    simp only [lengthBound, show header.declared.length = 1 from rfl, flags.1, flags.2]
  refine ⟨header, observed, b, en.script, ⟨0, by decide +kernel⟩, by decide, ?_, ok, ?_⟩
  · intro hn; exact Nat.noConfusion (show (1:Nat) = 0 from congrArg Array.size hn)
  · exact (Encode.encode_exact _ _ _ _ _ ok).mpr
      ⟨cut, ⟨cut, rfl, within⟩, fun _ => rfl, by decide +kernel⟩

public theorem encode_sound_witness
    : ∃ (header : Header) (original : Array Group) (bounds : Bounds)
        (script : Array SmtAst.Cmd),
        header.bootstrap.Nonempty
        ∧ header.declared ≠ []
        ∧ original ≠ #[]
        ∧ Gen.encode header {invariant := true} original = .ok (bounds, script)
        ∧ SmtAst.Sat script :=
  encode_exact_witness

end ObservedCut

public theorem certify_sound_witness
    : exists (header : Header) (s0 : Model.State),
    exists (groups : Array Group) (final : ReplayState),
      header.bootstrap.Nonempty
      /\ header.declared ≠ []
      /\ groups ≠ #[]
      /\ certify header true s0 groups = .ok final := by
  let header : Header := ⟨{0}, ["A"]⟩
  let groups : Array Group :=
    #[⟨"A", 0, 0, none,
      #[.action (.local "A" (.append [{ content := .signature }])) ⟨"", 0, "append"⟩]⟩]
  let start : ReplayState := { state := header.initial }
  let final := (certify header true start.state groups).toOption.getD start
  refine ⟨header, start.state, groups, final, ?_, by decide, ?_, rfl⟩
  · exact ⟨0, by decide +kernel⟩
  · intro empty
    have sizes : (1 : Nat) = 0 := congrArg Array.size empty
    exact Nat.noConfusion sizes

public theorem replayFrom_sound_witness
    : exists (header : Header) (s0 : Model.State),
    exists (groups : Array Group) (final : ReplayState),
      header.bootstrap.Nonempty
      /\ header.declared ≠ []
      /\ groups ≠ #[]
      /\ Replay.replayFrom header { state := s0 } groups = .ok final := by
  let header : Header := ⟨{0}, ["A"]⟩
  let groups : Array Group :=
    #[⟨"A", 0, 0, none,
      #[.action (.local "A" (.append [{ content := .signature }])) ⟨"", 0, "append"⟩]⟩]
  let start : ReplayState := { state := header.initial }
  let final := (Replay.replayFrom header start groups).toOption.getD start
  refine ⟨header, start.state, groups, final, ?_, by decide, ?_, rfl⟩
  · exact ⟨0, by decide +kernel⟩
  · intro empty
    have sizes : (1 : Nat) = 0 := congrArg Array.size empty
    exact Nat.noConfusion sizes

public theorem certifyStretched_sound_witness
    : exists (header : Header) (s0 : Model.State),
    exists (compressed original : Array Group),
    exists (seams : List (Nat × Nat)) (final : ReplayState),
      header.bootstrap.Nonempty
      /\ header.declared ≠ []
      /\ compressed ≠ #[]
      /\ seams ≠ []
      /\ certifyStretched header true s0 compressed seams original = .ok final := by
  let header : Header := ⟨{0}, ["A"]⟩
  let primary := Model.initialNodeState header.bootstrap 0
  let signature : Model.Node.Entry := ⟨2, .signature⟩
  let node := { primary with log := primary.log ++ [signature], commitIndex := 2 }
  let start : ReplayState := { state := { nodes := [(0, node)] } }
  let compressed : Array Group :=
    #[⟨"A", 0, 0, none,
      #[.action (.local "A" (.append [{ content := .signature }])) ⟨"", 0, "append"⟩]⟩]
  let seams := [(1, 100)]
  let original := stretchGroupsSeams seams compressed
  let final := (certifyStretched header true start.state compressed seams original).toOption.getD start
  refine ⟨
    header,
    start.state,
    compressed,
    original,
    seams,
    final,
    ?_,
    by decide,
    ?_,
    by decide,
    ?_
  ⟩
  · exact ⟨0, by decide +kernel⟩
  · intro empty
    have sizes : (1 : Nat) = 0 := congrArg Array.size empty
    exact Nat.noConfusion sizes
  · have checked : (certifyStretched header true start.state compressed seams original).isOk = true := by
      decide +kernel
    dsimp only [final]
    cases eq : certifyStretched header true start.state compressed seams original with
    | error error => rw [eq] at checked; contradiction
    | ok _ => rfl

public theorem reachable_implies_initInvariant_witness
    : exists (bootstrap : Finset NodeID) (nodes : List NodeID) (s0 : Model.State),
        bootstrap.Nonempty /\ (Model.transitionSystem bootstrap nodes).Reachable s0 := by
  let s0 : Model.State := { nodes := [(0, Model.initialNodeState {0} 0)] }
  have nonempty : ({0} : Finset NodeID).Nonempty := ⟨0, by decide +kernel⟩
  refine ⟨{0}, [0], s0, nonempty, .initial ⟨nonempty, rfl, by decide, rfl, ?_⟩⟩
  rintro entry member
  simp only [s0, List.mem_singleton] at member
  subst entry
  rfl

public theorem orderGroups_perm_witness
    : exists (queues : Array (Array Group)),
        queues.size = 2 /\ (orderGroups queues).size = 2 := by
  let g1 : Group := ⟨"A", 0, 1, none, #[]⟩
  let g2 : Group := ⟨"B", 0, 2, none, #[]⟩
  exact ⟨#[#[g1], #[g2]], rfl, rfl⟩

end Consensus.MidTrace.Proofs.Witnesses
