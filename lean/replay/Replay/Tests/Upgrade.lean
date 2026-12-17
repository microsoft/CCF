-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

module

import Replay.Model
import all Init.Data.List.Sort.Basic

namespace Replay.Tests

open Model

private def accepted (xs : List Action) : Bool :=
  (xs.foldlM submit ({} : State)).isSome

private def first : Proposal := ⟨5, 1, 9⟩
private def resigned : Proposal := { first with sig := 2 }

-- An old primary neither writes nor checks TBS keys.
example : accepted [⟨.old, first, 1⟩, ⟨.bridge, resigned, 1⟩] := by decide +kernel
example : accepted [⟨.bridge, first, 1⟩, ⟨.old, resigned, 1⟩] := by decide +kernel
example : ¬accepted [⟨.bridge, first, 1⟩, ⟨.bridge, resigned, 1⟩] := by decide +kernel

-- An old primary can evict the signature without removing the TBS key.
private def evicted : List Action := [⟨.bridge, first, 0⟩, ⟨.old, ⟨5, 3, 10⟩, 0⟩]
example : accepted evicted := by decide +kernel
example : ¬accepted (evicted ++ [⟨.bridge, resigned, 0⟩]) := by decide +kernel

-- Strict at cutover, non-strict afterwards, including a return to the bridge.
private def mixed : List Action := [⟨.old, first, 1⟩, ⟨.bridge, ⟨6, 3, 10⟩, 1⟩]
example : ¬accepted (mixed ++ [⟨.eight, ⟨6, 4, 11⟩, 1⟩]) := by decide +kernel

example : accepted (mixed ++ [⟨.eight, ⟨7, 4, 11⟩, 1⟩, ⟨.bridge, ⟨7, 5, 12⟩, 1⟩]) := by
  decide +kernel

-- Bounded retention is not permanent uniqueness: equal timestamps can outlive eviction.
example : accepted [⟨.eight, first, 0⟩, ⟨.eight, ⟨5, 3, 10⟩, 0⟩, ⟨.eight, first, 0⟩] := by
  decide +kernel

end Replay.Tests
