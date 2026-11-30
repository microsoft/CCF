module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

meta import MidTrace.Encoder.GenLower

public import MidTrace.Encoder.GenLower

@[expose] public section

namespace Consensus.MidTrace.Tests

open Gen
open Smt (Tm)

/-- Compare lowered results, not just the satisfiability of the emitted assertions. -/
private def check (build : GM (Array Tm)) (expected : Array Tm) (initial : LState := {})
    : IO LState := do
  let (terms, ir) := build.run {}
  let act := terms.mapM fun t => do Smt.norm (← lowerS {} t)
  let ((actual, ls), enc) := ((act.run ir).run initial).run {}
  if let some (_, reason) := enc.unsupported then throw (IO.userError reason)
  unless actual == expected do
    throw (IO.userError s!"got {repr actual}, expected {repr expected}")
  return ls

private def overwrites : IO Unit := do
  let build := do
    let base ← zeroArr (.arr .int)
    let i ← declare false (some 0) (some 99)
    let writes ← store (← store base i (.int 1)) i (.int 2)
    let count (a : Tm) :=
      foldSum (.int 1) (.int 50) (fun _ => pure (.bool true)) (select a)
    let sumThrough (a : Tm) := scan .int (.int 0) fun k acc => do addT acc (← select a k)
    let a ← store base (.int 5) (.int 3)
    let b ← store a (.int 40) (.int 7)
    return #[
      ← select writes i,
      ← select writes (← addK i 1),
      ← count a,
      ← count b,
      ← select (← sumThrough a) (.int 50),
      ← select (← sumThrough b) (.int 50)
    ]
  let expected := #[.int 2, .int 0, .int 3, .int 10, .int 3, .int 10]
  discard <| check build expected

#eval overwrites

#eval
  show IO Unit from do
    let ((choice, observation), ir) :=
      (do
        let choice ← declare false (some 0) (some 32) (selector := true)
        let state ← declare false (some 0) (some 4)
        return (choice, ← eqK state 2)).run
        {}
    let action := do
      discard <| lowerS {} observation
      lowerS {} choice
    let ((selected, _), enc) := ((action.run ir).run {}).run {}
    let .ref id := selected | throw (IO.userError "expected a symbolic choice")
    unless enc.selectors.size == 1 && enc.selectors.contains id do
      throw (IO.userError "only the explicit branch choice should be probed")

-- An unbounded term may equal any literal, however large.
#eval
  show IO Unit from do
    let big : Int := 2 ^ 64 - 1
    let act : Smt.M (Tm × Tm) := do
      let x ← Smt.declare false (some 0)
      let eq ← Smt.eqK (← Smt.addK x 1) (big + 1)
      Smt.require eq "large"
      return (eq, ← Smt.norm x)
    let ((eq, x), enc) := act.run {}
    unless eq != .bool false && enc.falsified.isNone && x == .int big do
      throw (IO.userError "large literal folded as out of bounds")

-- Reading a constant-1 lambda at an unbounded large index must report unsupported,
-- not collapse the range to empty and return 0.
#eval
  show IO Unit from do
    let big : Int := 4611686018427387905
    let (term, ir) :=
      (do
        let ones ← lam .int fun _ => pure (.int 1)
        let i ← declare false (some big) none
        select ones i
        : GM Tm).run
        {}
    let ((val, _), enc) := (((lowerS {} term).run ir).run {}).run {}
    unless enc.unsupported.isSome do
      throw
        (IO.userError
          s!"expected unsupported for unbounded read above 2^62, got {repr val}")

-- A store at an unbounded large index must not be skipped by a read above it.
#eval
  show IO Unit from do
    let big : Int := 4611686018427387905
    let (term, ir) :=
      (do
        let base ← zeroArr (.arr .int)
        let j ← declare false (some big) none
        let arr ← store base j (.int 7)
        select arr (.int (big + 1))
        : GM Tm).run
        {}
    let ((val, _), enc) := (((lowerS {} term).run ir).run {}).run {}
    if val == .int 0 && enc.unsupported.isNone then
      throw (IO.userError "store above 2^62 was wrongly skipped")

-- Folding with an unbounded upper bound above 2^62 must report unsupported, not empty.
#eval
  show IO Unit from do
    let big : Int := 4611686018427387905
    let (term, ir) :=
      (do
        let lo ← declare false (some big) none
        let hi ← declare false (some big) none
        foldAll lo hi fun _ => pure (.bool false)
        : GM Tm).run
        {}
    let ((val, _), enc) := (((lowerS {} term).run ir).run {}).run {}
    unless enc.unsupported.isSome do
      throw
        (IO.userError
          s!"expected unsupported for unbounded fold above 2^62, got {repr val}")

end Consensus.MidTrace.Tests
