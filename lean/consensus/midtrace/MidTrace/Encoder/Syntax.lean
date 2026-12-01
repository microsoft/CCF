module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

@[expose] public section

namespace Consensus.MidTrace.Gen

inductive Srt where
  | bool
  | int
  /-- Total functions `Int -> elem`. -/
  | arr (elem : Srt)
deriving BEq, DecidableEq, Hashable, Inhabited, Repr

def Srt.elem : Srt → Srt
  | .arr elem => elem
  | other => other

inductive FoldKind where
  | last
  | first
  | any
  | all
  /-- `default` plus the sum of the values whose condition holds. -/
  | sum
  /-- The largest of `default` and the values whose condition holds. -/
  | max
deriving BEq, DecidableEq, Hashable, Inhabited, Repr

inductive Op where
  /-- A scalar unknown with bounds (`none` is unbounded). -/
  | var (lo hi : Option Int)
  /-- Scalar cells at any depth have these bounds. -/
  | arrVar (lo hi : Option Int)
  /-- The array whose cells are all `0`, `false` or `zero`. -/
  | zero (srt : Srt)
  /-- A bound index (or accumulator) variable: `bvar level boolean`. Binders
  take the next level, so structurally equal binders share their nodes. -/
  | bvar
  | not
  | and
  | or
  | ite
  | eq
  | le
  | add
  | sub
  | mul2
  | min
  | max
  | count
  /-- `select a i` -/
  | select
  /-- `store a i v` -/
  | store
  /-- `lam k body` -/
  | lam
  /-- `fold k lo hi cond value default` -/
  | fold (kind : FoldKind)
  /-- `scan k acc init step` -/
  | scan
deriving BEq, DecidableEq, Hashable, Inhabited, Repr

end Consensus.MidTrace.Gen
