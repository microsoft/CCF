module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Proofs.Compress
public import MidTrace.Proofs.DagBridge
public import MidTrace.Proofs.ProgramBridge

import all MidTrace.Encoder.Encode

@[expose] public section

namespace Consensus.MidTrace.Proofs.Encode

open Gen

private theorem lowered {p : Program} (v : Reify.ProgramValid p)
    (supported : (Dag.lower (reify p) {}).2.unsupported = none)
    : let enc := (Dag.lower (reify p) {}).2
      SmtAst.Sat
        (if enc.falsified.isSome then
            enc.cmds.push (.assert (.atom (.bool false)))
          else
            enc.cmds)
      ↔ ∃ σ, PureEncode.ProgramModels p σ := by
  let ir := reify p
  have wf : IrSem.IrWF ir := Reify.reify_wf v
  have typed := DagBridge.typed (Reify.reify_typed v)
  have inhabited := DagBridge.nonempty (Reify.reify_bounds_nonempty v)
  have valid := GenLower.lower_exact ir wf typed inhabited (Reify.reify_unsupported p) supported
  apply Iff.trans _ (valid.trans ((DagBridge.exists_models ir).trans
    (exists_congr fun σ => Reify.reify_models_iff v σ)))
  split
  · rename_i h
    have no := GenLower.lower_falsified ir wf typed inhabited (Reify.reify_unsupported p) supported h
    refine ⟨fun ⟨σ, hm⟩ => ?_, fun sat => (no sat).elim⟩
    exact ⟨σ, fun c hc => hm c (by simpa using Or.inl hc)⟩
  · rfl

private theorem script_exact (p : Program) (v : Reify.ProgramValid p) (sys : Sys)
    (bounds : Bounds) (script : Array SmtAst.Cmd) (b : Bounds)
    (ok
      : (match (Gen.finish b p sys).enc.unsupported with
          | some (_, why) => Except.error why
          | none => .ok ((Gen.finish b p sys).bounds, (Gen.finish b p sys).script))
        = .ok (bounds, script))
    : bounds = b
      ∧ (SmtAst.Sat script ↔ p.falsified = none ∧ ∃ σ, PureEncode.ProgramModels p σ) := by
  simp only [Gen.finish, Reify.reify_unsupported, Reify.reify_falsified, Bool.or_false, Option.isSome_none] at ok
  cases h : p.falsified with
  | some why =>
      simp [h] at ok
      obtain ⟨rfl, rfl⟩ := ok
      refine ⟨rfl, ?_⟩
      simp only [reduceCtorEq, false_and, iff_false]
      rintro ⟨σ, hm⟩
      exact Bool.noConfusion
        (Option.some.inj (hm _ (List.mem_singleton_self _)) |> SmtAst.Val.bool.inj)
  | none =>
      cases hs : (Dag.lower (reify p) {}).2.unsupported with
      | some why =>
          simp [h, hs] at ok
      | none =>
          simp [h, hs] at ok
          obtain ⟨rfl, rfl⟩ := ok
          exact ⟨rfl, by simpa only [h, true_and] using lowered v hs⟩

/-- Successful encoding is satisfiable exactly when a cut within its bounds replays. -/
theorem encode_exact (header : Replay.Header) (cfg : Config)
    (original : Array Replay.Group) (bounds : Bounds) (script : Array SmtAst.Cmd)
    (ok : Gen.encode header cfg original = .ok (bounds, script))
    : SmtAst.Sat script
      ↔ ∃ s0,
          bounds.holds s0
          ∧ (cfg.invariant = true → InitInvariant.check header.bootstrap s0 = .ok ())
          ∧ (Replay.replayFrom header {state := s0} original).isOk := by
  unfold Gen.encode Gen.encodeFull at ok
  cases hv : validateInputs header original with
  | error why => simp [hv, Bind.bind, Except.bind] at ok
  | ok u =>
      cases u
      obtain ⟨gs, seams, hc⟩
        : ∃ gs seams, compressGroups original cfg.slack = (gs, seams) :=
        ⟨_, _, rfl⟩
      let e := makeEnv header gs cfg
      let p := (build e gs).1
      let b : Bounds := ⟨header.declared.length, cfg.Q, e.L, seams, gs⟩
      have wf :=
        PureEncode.build_programWF_makeEnv ProgramBridge.nodeWF ProgramBridge.invariant
          header gs cfg
      have vp := ProgramBridge.programValid e gs wf
      obtain ⟨rfl, eq⟩ := script_exact p vp (build e gs).2 bounds script b (by
        simp only [hv, hc, Bind.bind, Except.bind, Pure.pure, Except.pure] at ok
        cases hs : (Gen.finish b p (build e gs).2).enc.unsupported with
        | none => dsimp only [b, p, e] at hs; simpa only [hs] using ok
        | some pair =>
          cases pair
          dsimp only [b, p, e] at hs
          simp [hs, throw] at ok)
      have exactBuild :=
        PureEncode.build_exact ProgramBridge.nodeModel ProgramBridge.invariant header gs
          cfg (Compress.compressGroups_validateInputs hc hv)
      apply (eq.trans exactBuild).trans
      have valid := (Compress.compressGroups_stretch hc).1
      constructor
      · rintro ⟨s, within, inv, replay⟩
        exact ⟨
          _,
          ⟨s, rfl, within⟩,
          fun enabled =>
            (Compress.check_stretchSeams_iff valid header s).mpr (inv enabled),
          (Compress.replayFrom_stretchSeams_iff s hc).mpr replay
        ⟩
      · rintro ⟨_, ⟨s, rfl, within⟩, inv, replay⟩
        exact ⟨
          s,
          within,
          fun enabled =>
            (Compress.check_stretchSeams_iff valid header s).mp (inv enabled),
          (Compress.replayFrom_stretchSeams_iff s hc).mp replay
        ⟩

/-- SAT implies concrete replay of the original suffix, without any bound in the conclusion. -/
theorem encode_sound (header : Replay.Header) (cfg : Config)
    (original : Array Replay.Group) (bounds : Bounds) (script : Array SmtAst.Cmd)
    (ok : Gen.encode header cfg original = .ok (bounds, script)) (sat : SmtAst.Sat script)
    : ∃ s0,
        (cfg.invariant = true → InitInvariant.check header.bootstrap s0 = .ok ())
        ∧ (Replay.replayFrom header {state := s0} original).isOk := by
  obtain ⟨s, _, h⟩ := (encode_exact header cfg original bounds script ok).mp sat
  exact ⟨s, h⟩

end Consensus.MidTrace.Proofs.Encode
