module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Proofs.PureEncode
public import MidTrace.Proofs.PureInvariant
public import MidTrace.Proofs.PureNode

import all MidTrace.Proofs.PureInvariant
import all MidTrace.Proofs.PureEncode

@[expose] public section

namespace Consensus.MidTrace.Proofs.ProgramBridge

open Gen PureAst PureLists

theorem nodeWF : PureEncode.NodeWFSpecs :=
  ⟨
    fun xs => PureNode.literalLog_wf xs,
    fun h w => PureNode.retirement_wf h w,
    fun h w => PureNode.initAsBackup_wf h w,
    fun i h w => PureNode.act_wf i h w,
    fun h k s m => PureNode.receive_wf h k s m
  ⟩

private theorem step {I B d σ e n L m c} (h : PureNode.StepSimulates I B d σ e n L m c)
    : PureEncode.StepSpec I B d σ e n L m c :=
  ⟨h.guardExact, h.success, h.stateEnc, h.effectsWF, h.messages⟩

theorem nodeModel : PureEncode.NodeModelSpecs where
  literalLog := by
    intro I B d σ e n xs b
    have h := PureNode.literalLog_spec (I := I) (B := B) (d := d) (σ := σ) (e := e) xs b
    exact ⟨h.1, h.2.1⟩
  mkMsg := by
    intro I B d σ e n L t tag fields es ht hn hg args logs
    have h := PureNode.mkMsg_spec fields es ht hn hg (fun p hp => by
      obtain ⟨a,b,c,d,e⟩ := args p hp
      exact ⟨a,b,c,d,e⟩) logs
    exact ⟨h.1, h.2.1⟩
  retirement := by
    intro I B d σ e n L self s hs hid
    have h := PureNode.retirement_spec hs hid
    exact ⟨h.index, h.committable, h.phase, h.wfIdx, h.wfCommit, h.wfPhase⟩
  initAsBackup := fun s l h k => step (PureNode.initAsBackup_spec s l h k)
  act := by
    intro I B d σ e n L self s i h w hs
    obtain ⟨b, hb⟩ := PureNode.act_spec hs h i w
    exact ⟨b, step hb⟩
  receive := by
    intro I B d σ e n L self src s m h k hs hm
    obtain ⟨b, hb⟩ := PureNode.receive_spec hs hm h k
    exact ⟨b, step hb⟩
  step_congr := by
    intro n L self a b ev _ within rel he
    obtain ⟨_, _, _, votes, granted, pre, _, log⟩ := within
    have agree :=
      rel.step_congr ⟨log, votes, granted, pre⟩ (.record self) self ev
        (by
          cases ev with
          | internal => exact he
          | receive src m =>
              refine ⟨he.1, ?_⟩
              cases m <;> first | exact he.2.2.2.2 | trivial)
        {}
    dsimp only
    split at agree <;> simp_all
  act_coordinates := by
    intro σ e d c st self i h
    exact ⟨PureNode.act_log_origin c st self i {} h,
      fun _ _ _ mem => PureNode.act_nonempty_append_offset c st self i h mem⟩
  receive_coordinates := by
    intro σ e d c st self src m h
    exact ⟨(PureNode.receive_log_origin (σ := σ) (e := e) (d := d) c st self src m {}).trans h,
      fun _ _ _ mem => PureNode.receive_nonempty_append_offset c st self src m mem⟩

theorem invariant : PureEncode.InvariantSpecs where
  messageWF :=
    fun hs hd hn hp hh he =>
      PureInvariant.constrainMessage_wf hs hd hn hp ⟨hh, he⟩
  messageIff :=
    fun s hs hd hn hm hp he =>
      PureInvariant.constrainMessage_iff _ _ hs hd hn hm hp s he
  nodesWF := fun _ boot shared hn => PureInvariant.constrain_wf hn boot shared
  nodesIff := fun _ _ shared hn hb => PureInvariant.constrain_iff _ _ hn hb shared
  check_decompose := fun boot s => PureInvariant.check_decompose boot s.nodes s.network

private theorem termMake {ins : Array (Op × Srt)} {B d op s} (args : Array Tm)
    (shape : Reify.Shape B d op s (args.foldr Args.cons .nil))
    (children
      : ∀ i t,
          args.toList[i]? = some t
          → let c := Reify.childCtx op s B d i
            Reify.TmValid ins c.1 c.2 t t.sort)
    : Reify.TmValid ins B d (Tm.make op s args) s := by
  rw [Reify.make_canonical]
  exact .app shape (by simpa only [Reify.terms_foldr] using children)

private theorem regular {ins : Array (Op × Srt)} {B d op s} (xs : List Tm)
    (ordinary : ∀ i, Reify.underBinder op i = false)
    (shape : ∀ args, Reify.terms args = xs → Reify.Shape B d op s args)
    (children : ∀ t ∈ xs, Reify.TmValid ins B d t t.sort)
    : Reify.TmValid ins B d (Tm.make op s xs.toArray) s := by
  apply termMake
  · exact shape _ (Reify.terms_foldr xs.toArray)
  · intro i t h
    simp only [Reify.childCtx, ordinary, Bool.not_false, ↓reduceIte]
    exact children _ (List.mem_of_getElem? (by simpa using h))

private theorem valid {p : Program} {B d t s} (h : TmWF (inputSorts p) B d t s)
    : Reify.TmValid p.inputs B d t s := by
  induction h with
  | int => exact .int _
  | bool => exact .bool _
  | @ref b d i s h =>
      by_cases hi : i < p.inputs.size
      · exact .ref hi (by simpa [inputSorts, hi] using h)
      · simp [inputSorts, getElem?_neg p.inputs i hi] at h
  | bound h h' => exact .bvar h h'
  | weaken _ hd hb ih => exact .weaken ih hd hb
  | nary sig w ih =>
      apply regular
      · cases sig <;> intro i <;> rfl
      · intro a ha
        cases sig <;> exact ⟨rfl, fun _ mem => by
          obtain ⟨_, hm, rfl⟩ := List.mem_map.mp mem
          exact (w _ (ha ▸ hm)).sort_eq⟩
      · exact fun t ht => (w t ht).sort_eq.symm ▸ ih t ht
  | zero | not | binary | ite | double | select | store =>
      all_goals try cases ‹BinarySort _ _ _›
      all_goals apply regular (xs := _)
      all_goals first
        | exact fun _ => rfl
        | (intro a ha; simp [Reify.Shape, Reify.Signature, ha]; done)
        | (intro a ha; simp [Reify.Shape, Reify.Signature, ha]; grind [→ TmWF.sort_eq])
        | (intro t ht; simp at ht <;> grind [→ TmWF.sort_eq])
  | lam | scan | fold =>
      all_goals apply termMake
      all_goals first
        | simp only [Reify.Shape, Reify.terms_foldr]
          repeat' first | exact rfl | assumption | apply And.intro | apply Exists.intro _ | exact TmWF.sort_eq (by assumption)
          try (cases ‹FoldSort _ _ _ _› <;> simp [Reify.FoldSignature] <;> grind [→ TmWF.sort_eq])
          done
        | intro i t h
          rcases i with _ | (_ | (_ | (_ | (_ | (_ | i)))))
          all_goals first
            | contradiction
            | cases h; rw [TmWF.sort_eq (by assumption)]; assumption
            | cases h; apply Reify.TmValid.bvar <;>
                simp [Reify.childCtx, Reify.underBinder, Reify.bindSort] <;> rfl

private theorem inputValid {op s} (h : PureEncode.InputOK op s)
    : Reify.InputValid op s := by
  have leaf (q : Srt) : Reify.leafSort q = PureEncode.leafSort q := by
    induction q with
    | arr _ ih => exact ih
    | _ => rfl
  simpa only [PureEncode.InputOK, Reify.InputValid, PureEncode.BoolBounds,
    Reify.BoolBounds, leaf]
    using h

theorem programValid (e : Env) (gs : Array Replay.Group) (wf : ProgramWF (build e gs).1)
    : Reify.ProgramValid (build e gs).1 :=
  ⟨
    fun i hi => inputValid (PureEncode.build_inputsOK e gs i hi),
    fun t why h =>
      valid (wf (.require t why) (Array.mem_toList_iff.mp h))
  ⟩

end Consensus.MidTrace.Proofs.ProgramBridge
