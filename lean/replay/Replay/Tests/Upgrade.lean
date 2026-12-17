-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

module

import Replay.Model
import all Init.Data.List.Sort.Basic

namespace Replay.Tests

open Model

private def accepted (retain : Nat) (xs : List Action) : Bool :=
  (xs.foldlM (submit retain) ({} : State)).isSome

private def first : Proposal := ⟨5, 1, 9⟩
private def resigned : Proposal := { first with sig := 2 }

-- An old primary neither writes nor checks TBS keys.
example : accepted 1 [⟨.old, first⟩, ⟨.bridge, resigned⟩] := by decide +kernel
example : accepted 1 [⟨.bridge, first⟩, ⟨.old, resigned⟩] := by decide +kernel
example : ¬accepted 1 [⟨.bridge, first⟩, ⟨.bridge, resigned⟩] := by decide +kernel

-- An old primary can evict the signature without removing the TBS key.
private def evicted : List Action := [⟨.bridge, first⟩, ⟨.old, ⟨5, 3, 10⟩⟩]
example : accepted 0 evicted := by decide +kernel
example : ¬accepted 0 (evicted ++ [⟨.bridge, resigned⟩]) := by decide +kernel

-- With two slots, a re-admitted minimum is evicted on the next bridge write.
private def readmitted :=
  evicted ++ [⟨.old, ⟨5, 2, 11⟩⟩, ⟨.old, first⟩, ⟨.bridge, ⟨5, 4, 12⟩⟩]

example
    : (readmitted.foldlM (submit 1) ({} : State)).map State.v2 = some [⟨5, 4, 12⟩] := by
  cbv

-- Strict at cutover, non-strict afterwards, including a return to the bridge.
private def mixed : List Action := [⟨.old, first⟩, ⟨.bridge, ⟨6, 3, 10⟩⟩]
example : ¬accepted 1 (mixed ++ [⟨.eight, ⟨6, 4, 11⟩⟩]) := by decide +kernel

example : accepted 1 (mixed ++ [⟨.eight, ⟨7, 4, 11⟩⟩, ⟨.bridge, ⟨7, 5, 12⟩⟩]) := by
  decide +kernel

-- Bounded retention is not permanent uniqueness: equal timestamps can outlive eviction.
example : accepted 0 [⟨.eight, first⟩, ⟨.eight, ⟨5, 3, 10⟩⟩, ⟨.eight, first⟩] := by
  decide +kernel

end Replay.Tests
