-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

module

public import CCF.TransitionSystem

@[expose] public section

namespace Replay.Model

/-- Opaque digest tokens, not a model of hashing or signature verification. -/
structure Proposal where
  createdAt : Nat
  sig : Nat
  tbs : Nat
deriving DecidableEq

def Proposal.sigKey (p : Proposal) := (p.createdAt, p.sig)
def Proposal.tbsKey (p : Proposal) := (p.createdAt, p.tbs)

inductive Version where
  | old
  | bridge
  | eight
deriving DecidableEq

structure State where
  legacy : List Proposal := []
  v2 : List Proposal := []

structure Action where
  version : Version
  proposal : Proposal
  /-- Window size minus one: the new entry always has a slot. -/
  retain : Nat

def sorted (digest : Proposal → Nat) (w : List Proposal) :=
  w.mergeSort
    fun a b =>
      decide
        (a.createdAt < b.createdAt ∨ (a.createdAt = b.createdAt ∧ digest a ≤ digest b))

def median (w : List Proposal) : Nat :=
  (w[w.length / 2]?.map Proposal.createdAt).getD 0

def keep (w : List Proposal) (n : Nat) := w.drop (w.length - n)

/-- `none` rejects the proposal. -/
def submit (s : State) (a : Action) : Option State :=
  let p := a.proposal
  if s.legacy = [] ∧ s.v2 ≠ [] then
    -- After cutover, only the TBS window matters.
    let w := sorted Proposal.tbs s.v2
    -- We assume pre-transition binaries cannot become primary after cutover.
    if a.version ≠ .old
        ∧ median w ≤ p.createdAt
        ∧ p.tbsKey ∉ s.v2.map Proposal.tbsKey then
      some { v2 := p :: keep w a.retain }
    else
      none
  else if a.version = .eight then
    -- Start the 8.0 window with a proposal newer than both windows.
    if ∀ q ∈ s.legacy ++ s.v2, q.createdAt < p.createdAt then
      some { v2 := [p] }
    else
      none
  else
    -- Before cutover, both 7.0 versions use the legacy window for freshness.
    let w := sorted Proposal.sig s.legacy
    if median w ≤ p.createdAt ∧ p.sigKey ∉ s.legacy.map Proposal.sigKey then
      let rest := keep w a.retain
      if a.version = .old then
        some { s with legacy := p :: rest }
      else if p.tbsKey ∉ s.v2.map Proposal.tbsKey then
        some ⟨p :: rest, p :: s.v2.filter (· ∈ rest)⟩
      else
        none
    else
      none

/-- Rejected attempts leave the committed maps unchanged. -/
def transitionSystem : CCF.TransitionSystem where
  State := State
  Action := Action
  init s := s = {}
  step s a := some ((submit s a).getD s)

end Replay.Model
