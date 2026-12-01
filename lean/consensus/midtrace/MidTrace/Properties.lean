module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Model.InitInvariant
public import MidTrace.Model.SmtAst
public import MidTrace.Encoder.Bounds
public import MidTrace.Encoder.Encode
public import Consensus.Replay.Interpreter

import MidTrace.Proofs.Encode
import MidTrace.Proofs.Witnesses

@[expose] public section

/-!
Top-level theorems for SMT mid-trace validation, each paired with a non-vacuity witness.
-/

namespace Consensus.MidTrace.Properties

open Replay (Group Header)

/-- A satisfying assignment proves the existence of a starting state for concrete replay
of the original suffix. No search bound is needed in this conclusion. -/
theorem encode_sound (header : Header) (cfg : Gen.Config) (original : Array Group)
    : ∀ (bounds : Gen.Bounds) (script : Array SmtAst.Cmd),
        Gen.encode header cfg original = .ok (bounds, script) ∧ SmtAst.Sat script
        → ∃ s0,
            (cfg.invariant = true → InitInvariant.check header.bootstrap s0 = .ok ())
            ∧ (Replay.replayFrom header {state := s0} original).isOk := by
  intro bounds script ⟨ok, sat⟩
  exact Proofs.Encode.encode_sound header cfg original bounds script ok sat

/-- Witness: an invariant-enabled nonempty snapshot from a declared node encodes to a
satisfiable script with a nonempty bootstrap configuration. -/
theorem encode_sound_witness
    : ∃ (header : Header) (original : Array Group) (bounds : Gen.Bounds)
        (script : Array SmtAst.Cmd),
        header.bootstrap.Nonempty
        ∧ header.declared ≠ []
        ∧ original ≠ #[]
        ∧ Gen.encode header {invariant := true} original = .ok (bounds, script)
        ∧ SmtAst.Sat script :=
  Proofs.Witnesses.encode_sound_witness

/-- A successfully encoded script is satisfiable exactly when a cut within the returned
bounds satisfies the selected invariant and replays the original suffix. -/
theorem encode_exact (header : Header) (cfg : Gen.Config) (original : Array Group)
    : ∀ (bounds : Gen.Bounds) (script : Array SmtAst.Cmd),
        Gen.encode header cfg original = .ok (bounds, script)
        → (SmtAst.Sat script
            ↔ ∃ s0,
                bounds.holds s0
                ∧ (cfg.invariant = true
                    → InitInvariant.check header.bootstrap s0 = .ok ())
                ∧ (Replay.replayFrom header {state := s0} original).isOk) := by
  intro bounds script ok
  exact Proofs.Encode.encode_exact header cfg original bounds script ok

/-- Witness: the observed empty log of an inactive node replays from a bounded cut
and the corresponding invariant-enabled script is satisfiable. -/
theorem encode_exact_witness
    : ∃ (header : Header) (original : Array Group) (bounds : Gen.Bounds)
        (script : Array SmtAst.Cmd),
        header.bootstrap.Nonempty
        ∧ header.declared ≠ []
        ∧ original ≠ #[]
        ∧ Gen.encode header {invariant := true} original = .ok (bounds, script)
        ∧ SmtAst.Sat script :=
  Proofs.Witnesses.encode_exact_witness

end Consensus.MidTrace.Properties
