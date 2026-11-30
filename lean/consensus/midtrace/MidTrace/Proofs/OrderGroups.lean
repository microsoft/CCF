module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Encoder.OrderGroups

import all MidTrace.Encoder.OrderGroups

namespace Consensus.MidTrace.Proofs.OrderGroups

open Replay (Group)

/-- The remaining unemitted suffix of every queue, concatenated in queue order. -/
private def remaining (queues : Array (Array Group)) (next : Array Nat) : List Group :=
  (queues.toList.zip next.toList).flatMap fun (q, k) => q.toList.drop k

private theorem remaining_zero (queues : Array (Array Group))
    : remaining queues (Array.replicate queues.size 0)
      = queues.toList.flatMap Array.toList := by
  unfold remaining
  have hlen : queues.toList.length = (Array.replicate queues.size 0).toList.length := by
    simp
  have hrep : (Array.replicate queues.size 0).toList = List.replicate queues.toList.length 0 := by
    simp
  rw [hrep]
  induction queues.toList with
  | nil => rfl
  | cons q qs ih =>
      simp [List.replicate_succ, List.zip_cons_cons, List.flatMap_cons, ih]

private theorem remaining_length_zero (queues : Array (Array Group))
    : (remaining queues (Array.replicate queues.size 0)).length
      = queues.foldl (· + ·.size) 0 := by
  rw [remaining_zero]
  rw [← Array.foldl_toList]
  have aux (acc : Nat) (qs : List (Array Group))
      : qs.foldl (· + ·.size) acc = acc + (qs.flatMap Array.toList).length := by
    induction qs generalizing acc with
    | nil => simp
    | cons q qs ih =>
        simp only [List.foldl_cons, List.flatMap_cons, List.length_append, Array.length_toList]
        rw [ih]
        omega
  simpa using (aux 0 queues.toList).symm

private theorem list_set_eq_take_cons_drop {α : Type} (xs : List α) (i : Nat) (v : α)
    (hi : i < xs.length)
    : xs.set i v = xs.take i ++ v :: xs.drop (i + 1) := by
  induction xs generalizing i with
  | nil => simp at hi
  | cons x xs ih =>
      cases i with
      | zero => rfl
      | succ i =>
          simp only [List.set_cons_succ, List.take_succ_cons, List.drop_succ_cons,
            List.cons_append]
          congr 1
          exact ih i (by simpa using hi)

private theorem remaining_modify_perm (queues : Array (Array Group)) (next : Array Nat)
    (hlen : next.size = queues.size) (i : Nat) (hi : i < queues.size) (g : Group)
    (hg : queues[i][next[i]'(hlen.symm ▸ hi)]? = some g)
    : (g :: remaining queues (next.modify i (· + 1))).Perm (remaining queues next) := by
  have hi' : i < next.size := hlen.symm ▸ hi
  have hlt : next[i] < queues[i].size := by
    cases h : queues[i][next[i]]? with
    | none => rw [h] at hg; cases hg
    | some x => exact (Array.getElem?_eq_some_iff.mp h).1
  have hg_eq : queues[i][next[i]] = g := by
    rw [Array.getElem?_eq_getElem hlt] at hg
    exact Option.some.inj hg
  unfold remaining
  have hdrop : queues[i].toList.drop next[i] = g :: queues[i].toList.drop (next[i] + 1) := by
    have hlt' : next[i] < queues[i].toList.length := by simpa using hlt
    rw [List.drop_eq_getElem_cons hlt']
    simp [hg_eq]
  have hzip_mod
      : (queues.toList.zip (next.modify i (· + 1)).toList)
        = (queues.toList.zip next.toList).set i (queues[i], next[i] + 1) := by
    apply List.ext_getElem
    · simp [hlen]
    · intro j hj1 hj2
      by_cases hji : j = i
      · subst hji
        simp
      · have hj_next : j < next.size := by simp [hlen] at hj1; omega
        have hmod : (next.modify i (· + 1))[j]'(by simp [hj_next]) = next[j]'hj_next :=
          Array.getElem_modify_of_ne (Ne.symm hji) _ _
        simp only [List.getElem_zip, Array.getElem_toList, List.getElem_set_ne (Ne.symm hji), hmod]
  rw [hzip_mod]
  have hidx : i < (queues.toList.zip next.toList).length := by simp [hlen, hi]
  have hget : (queues.toList.zip next.toList)[i] = (queues[i], next[i]) := by simp
  let pairs := queues.toList.zip next.toList
  have hsplit : pairs = pairs.take i ++ (queues[i], next[i]) :: pairs.drop (i + 1) := by
    conv => lhs; rw [← List.take_append_drop i pairs]
    rw [List.drop_eq_getElem_cons hidx, hget]
  have hset : pairs.set i (queues[i], next[i] + 1)
      = pairs.take i ++ (queues[i], next[i] + 1) :: pairs.drop (i + 1) :=
    list_set_eq_take_cons_drop pairs i (queues[i], next[i] + 1) hidx
  change (g :: (pairs.set i (queues[i], next[i] + 1)).flatMap fun (q, k) => q.toList.drop k).Perm
    (pairs.flatMap fun (q, k) => q.toList.drop k)
  rw [hset]
  conv => rhs; rw [hsplit]
  simp only [List.flatMap_append, List.flatMap_cons, hdrop]
  have h1 :
      (g :: ((pairs.take i |>.flatMap fun (q, k) => q.toList.drop k)
        ++ (queues[i].toList.drop (next[i] + 1)
            ++ (pairs.drop (i + 1) |>.flatMap fun (q, k) => q.toList.drop k)))).Perm
      ((pairs.take i |>.flatMap fun (q, k) => q.toList.drop k)
        ++ g :: (queues[i].toList.drop (next[i] + 1)
            ++ (pairs.drop (i + 1) |>.flatMap fun (q, k) => q.toList.drop k))) :=
    List.perm_middle.symm
  simpa [List.cons_append, List.append_assoc] using h1

private theorem ite_some_eq {α : Type} {c : Bool} {x : α} {o : Option α} {p : α}
    (h : (if c = true then some x else o) = some p)
    : p = x ∨ o = some p := by
  cases c <;> simp_all

private theorem pickQueue_isSome_of_nonempty (queues : Array (Array Group))
    (next : Array Nat) (sent pending : Std.HashMap Wire Nat)
    (hlen : next.size = queues.size)
    (hrem : remaining queues next ≠ [])
    : ∃ i,
      ∃ hi : i < queues.size,
        pickQueue queues next sent pending = some i ∧ (queues[i][next[i]!]?).isSome := by
  have hex : ∃ i, ∃ hi : i < queues.size, next[i]'(hlen.symm ▸ hi) < queues[i].size := by
    apply Classical.byContradiction
    intro hall
    apply hrem
    unfold remaining
    rw [List.flatMap_eq_nil_iff]
    intro ⟨q, k⟩ hmem
    obtain ⟨idx, hidx, hget⟩ := List.getElem_of_mem hmem
    have hq : idx < queues.size := by
      simp [hlen] at hidx
      exact hidx
    have hpair : (queues[idx], next[idx]'(hlen.symm ▸ hq)) = (q, k) := by
      simpa using hget
    cases hpair
    have hge : queues[idx].size ≤ next[idx]'(hlen.symm ▸ hq) :=
      Nat.le_of_not_lt fun hlt => hall ⟨idx, hq, hlt⟩
    rw [List.drop_eq_nil_iff]
    simpa using hge
  have hvalid (r a : Option (Nat × Nat)) (j : Nat)
      (hr : ∀ p, r = some p → p.2 < queues.size ∧ (queues[p.2]![next[p.2]!]?).isSome)
      (ha : ∀ p, a = some p → p.2 < queues.size ∧ (queues[p.2]![next[p.2]!]?).isSome)
      : (∀ p, (pickQueueStep queues next sent pending (r, a) j).1 = some p
            → p.2 < queues.size ∧ (queues[p.2]![next[p.2]!]?).isSome)
        ∧ (∀ p, (pickQueueStep queues next sent pending (r, a) j).2 = some p
            → p.2 < queues.size ∧ (queues[p.2]![next[p.2]!]?).isSome)
        ∧ (a.isSome ∨ (∃ hj : j < queues.size, (queues[j][next[j]!]?).isSome)
            → (pickQueueStep queues next sent pending (r, a) j).2.isSome) := by
    dsimp only [pickQueueStep]
    by_cases hj : j < queues.size
    · rw [dite_eq_left hj]
      cases hq : queues[j][next[j]!]? with
      | none =>
          dsimp only
          refine ⟨hr, ha, fun h => ?_⟩
          rcases h with h | ⟨_, h⟩
          · exact h
          · simp [hq] at h
      | some g =>
          dsimp only
          refine ⟨?_, ?_, ?_⟩
          · intro p hp
            rcases ite_some_eq hp with rfl | hpr
            · exact ⟨hj, by simp [getElem!_pos queues j hj, hq]⟩
            · exact hr p hpr
          · intro p hp
            rcases ite_some_eq hp with rfl | hpa
            · exact ⟨hj, by simp [getElem!_pos queues j hj, hq]⟩
            · exact ha p hpa
          · intro _
            cases hcond : a.all (g.ts.getD g.m_ts < ·.1)
            · cases a with
              | none => simp at hcond
              | some _ => simp
            · simp
    · rw [dite_eq_right hj]
      dsimp only
      refine ⟨hr, ha, fun h => ?_⟩
      rcases h with h | ⟨hjh, _⟩
      · exact h
      · exact absurd hjh hj
  have hfold :
      let res := (List.range queues.size).foldl (pickQueueStep queues next sent pending) (none, none)
      (∀ p, res.1 = some p → p.2 < queues.size ∧ (queues[p.2]![next[p.2]!]?).isSome)
      ∧ (∀ p, res.2 = some p → p.2 < queues.size ∧ (queues[p.2]![next[p.2]!]?).isSome)
      ∧ res.2.isSome := by
    have aux (k : Nat) (hk : k ≤ queues.size) :
        let res := (List.range k).foldl (pickQueueStep queues next sent pending) (none, none)
        (∀ p, res.1 = some p → p.2 < queues.size ∧ (queues[p.2]![next[p.2]!]?).isSome)
        ∧ (∀ p, res.2 = some p → p.2 < queues.size ∧ (queues[p.2]![next[p.2]!]?).isSome)
        ∧ ((∃ i < k, ∃ hi : i < queues.size, (queues[i][next[i]!]?).isSome) → res.2.isSome) := by
      induction k with
      | zero => simp
      | succ k ih =>
          obtain ⟨hr, ha, hsome⟩ := ih (Nat.le_of_succ_le hk)
          rw [List.range_succ, List.foldl_append, List.foldl_cons, List.foldl_nil]
          obtain ⟨hr', ha', hstep⟩ := hvalid _ _ k hr ha
          refine ⟨hr', ha', ?_⟩
          rintro ⟨i, hik, hi, hget⟩
          by_cases heq : i = k
          · subst heq; exact hstep (Or.inr ⟨hi, hget⟩)
          · exact hstep (Or.inl (hsome ⟨i, Nat.lt_of_le_of_ne (Nat.le_of_lt_succ hik) heq, hi, hget⟩))
    obtain ⟨hr, ha, hsome⟩ := aux queues.size (Nat.le_refl _)
    obtain ⟨i0, hi0, hlt0⟩ := hex
    refine ⟨hr, ha, hsome ⟨i0, hi0, hi0, ?_⟩⟩
    have hni0 : next[i0]! = next[i0]'(hlen.symm ▸ hi0) := getElem!_pos next i0 (hlen.symm ▸ hi0)
    rw [hni0, Array.getElem?_eq_getElem hlt0]
    rfl
  unfold pickQueue
  obtain ⟨hr, ha, hsome⟩ := hfold
  cases hres
        : (List.range queues.size).foldl (pickQueueStep queues next sent pending)
            (none, none) with
  | mk r a =>
      rw [hres] at hr ha hsome
      dsimp only at hr ha hsome ⊢
      cases r with
      | some p =>
          obtain ⟨hp, hget⟩ := hr p rfl
          refine ⟨p.2, hp, by simp [Option.orElse], ?_⟩
          simpa [getElem!_pos queues p.2 hp] using hget
      | none =>
          cases a with
          | none => simp at hsome
          | some p =>
              obtain ⟨hp, hget⟩ := ha p rfl
              refine ⟨p.2, hp, by simp [Option.orElse], ?_⟩
              simpa [getElem!_pos queues p.2 hp] using hget

/-- `orderGroups` returns a permutation of the concatenation of its input queues. -/
public theorem orderGroups_perm (queues : Array (Array Group))
    : (orderGroups queues).toList.Perm (queues.toList.flatMap Array.toList) := by
  unfold orderGroups
  have hloop :
      ∀ (steps : Nat) (next : Array Nat) (sent pending : Std.HashMap Wire Nat)
        (ordered : Array Group),
        next.size = queues.size →
        steps = (remaining queues next).length →
        (orderGroups.loop queues steps next sent pending ordered).toList.Perm
          (ordered.toList ++ remaining queues next) := by
    intro steps
    induction steps with
    | zero =>
        intro next sent pending ordered _ hlen
        have hnil : remaining queues next = [] := List.eq_nil_of_length_eq_zero hlen.symm
        simp [orderGroups.loop, hnil]
    | succ steps ih =>
        intro next sent pending ordered hsz hlen
        have hne : remaining queues next ≠ [] := by
          intro h; rw [h] at hlen; simp at hlen
        obtain ⟨i, hi, hpick, hsome⟩ :=
          pickQueue_isSome_of_nonempty queues next sent pending hsz hne
        have hni : next[i]! = next[i]'(hsz.symm ▸ hi) := getElem!_pos next i (hsz.symm ▸ hi)
        cases hg : queues[i][next[i]'(hsz.symm ▸ hi)]? with
        | none =>
            rw [hni, hg] at hsome
            cases hsome
        | some g =>
            have hbind : (queues[i]? >>= fun q => q[next[i]!]?) = some g := by
              rw [Array.getElem?_eq_getElem hi]
              simp [hni, hg]
            have hperm := remaining_modify_perm queues next hsz i hi g hg
            have hlen' : steps = (remaining queues (next.modify i (· + 1))).length := by
              have hpeq := hperm.length_eq
              simp only [List.length_cons] at hpeq
              omega
            have hsz' : (next.modify i (· + 1)).size = queues.size := by simp [hsz]
            unfold orderGroups.loop
            rw [hpick]
            dsimp only
            rw [hbind]
            dsimp only
            have hstep :
                ((ordered.push g).toList ++ remaining queues (next.modify i (· + 1))).Perm
                  (ordered.toList ++ remaining queues next) := by
              rw [Array.toList_push, List.append_assoc, List.singleton_append]
              exact List.Perm.append_left ordered.toList hperm
            exact (ih (next.modify i (· + 1)) _ _ (ordered.push g) hsz' hlen').trans hstep
  have hmain := hloop (queues.foldl (· + ·.size) 0) (Array.replicate queues.size 0) {}
    (queues.foldl
      (fun acc q =>
        q.foldl (fun acc g => (sends g).foldl (fun acc w => bump acc w 1) acc) acc)
      {})
    #[]
    (by simp) (remaining_length_zero queues).symm
  simpa [remaining_zero] using hmain

end Consensus.MidTrace.Proofs.OrderGroups
