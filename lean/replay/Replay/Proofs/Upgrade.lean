-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

module

public import Replay.Model
public import CCF.Execution

public section

namespace Replay.Proofs

open Model

theorem fresh_keys {k : Nat} {s t : State} {a : Action} (h : submit k s a = some t)
    : a.proposal.sigKey ∉ s.legacy.map Proposal.sigKey
      ∧ (a.version ≠ .old → a.proposal.tbsKey ∉ s.v2.map Proposal.tbsKey) := by
  simp only [submit, List.mem_map, List.mem_append, Proposal.sigKey, Proposal.tbsKey] at *
  grind

private def Above (n : Nat) (s : State) : Prop :=
  s.legacy = [] ∧ s.v2 ≠ [] ∧ ∀ p ∈ s.v2, n < p.createdAt

private theorem above_median {n : Nat} {s : State} (h : Above n s)
    : n < median (sorted Proposal.tbsKey s.v2) := by
  let w := sorted Proposal.tbsKey s.v2
  have pos : 0 < w.length := by simpa [w, sorted] using List.length_pos_iff.mpr h.2.1
  have idx : w.length / 2 < w.length := by omega
  rw [median, List.getElem?_eq_getElem idx]
  exact h.2.2 _ (List.mem_mergeSort.mp (List.getElem_mem idx))

private theorem advance {n k : Nat} {s t : State} {a : Action}
    (hs : Above n s) (h : submit k s a = some t)
    : n < a.proposal.createdAt ∧ Above n t := by
  have := above_median hs
  simp only [submit, hs.1] at h
  grind [Above, keep, sorted, List.mem_mergeSort, List.mem_of_mem_drop]

private theorem preserve {n k : Nat} {s t : (transitionSystem k).State}
    {xs : List (transitionSystem k).Action}
    (run : CCF.Execution.Run (transitionSystem k) s xs t) (hs : Above n s)
    : Above n t := by
  induction run with
  | nil => exact hs
  | @cons before middle after a rest step _ ih =>
      apply ih
      change some ((submit k before a).getD before) = some middle at step
      cases step
      cases h : submit k before a with
      | none => exact hs
      | some _ => exact (advance hs h).2

theorem no_replay_after_cutover {s cut t : State} {p : Proposal} {k : Nat}
    {xs : List Action} (old : s.legacy ≠ []) (ok : submit k s ⟨.eight, p⟩ = some cut)
    (run : CCF.Execution.Run (transitionSystem k) cut xs t)
    : ∀ q ∈ s.legacy ++ s.v2,
        ∀ a : Action, a.proposal.createdAt ≤ q.createdAt → submit k t a = none := by
  simp only [submit, old, false_and, ite_false, ite_true] at ok
  split at ok
  · rename_i greater
    cases ok
    intro q hq a earlier
    have floor : Above q.createdAt t := preserve run (by simp [Above, greater q hq])
    cases h : submit k t a with
    | none => rfl
    | some _ => exact False.elim (Nat.not_lt_of_ge earlier (advance floor h).1)
  · contradiction

theorem fresh_keys_witness
    : ∃ (k : Nat) (s t : State) (a : Action), submit k s a = some t := by
  exact ⟨1, {}, _, ⟨.eight, ⟨1, 2, 3⟩⟩, rfl⟩

theorem no_replay_after_cutover_witness
    : ∃ (s cut : State) (p : Proposal) (k : Nat),
        s.legacy ≠ []
        ∧ submit k s ⟨.eight, p⟩ = some cut
        ∧ CCF.Execution.Run (transitionSystem k) cut [] cut := by
  exact ⟨{ legacy := [⟨1, 2, 3⟩] }, _, ⟨2, 3, 4⟩, 1, by decide, rfl, .nil _⟩

end Replay.Proofs
