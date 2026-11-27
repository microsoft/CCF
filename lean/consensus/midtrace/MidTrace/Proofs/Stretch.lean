module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Properties.Stretch

import all MidTrace.Proofs.Certificate
import all Init.Control.State
import all Consensus.Replay.Interpreter
import all MidTrace.Properties.InitInvariant

namespace Consensus.MidTrace.Proofs.Stretch

open Model.Node
open Properties
open Replay
  (
  Envelope Group Header Instruction NativeSend Origin Packet ReplayState StateSnapshot
    Step
  )

private theorem eq_of_zip_all {α : Type} {test : α -> α -> Bool}
    (sound : forall a b, test a b = true -> a = b)
    {a b : List α} (size : a.length = b.length)
    (same : (a.zip b).all (fun (x, y) => test x y) = true)
    : a = b := by
  induction a generalizing b with
  | nil => simpa using size.symm
  | cons x xs ih =>
      cases b with
      | nil => simp at size
      | cons y ys =>
          simp only [List.length_cons, Nat.add_right_cancel_iff] at size
          simp only [List.zip_cons_cons, List.all_cons, Bool.and_eq_true] at same
          rw [sound x y same.1, ih size same.2]

private theorem sameOrigin_eq {a b : Origin} (same : sameOrigin a b = true) : a = b := by
  cases a
  cases b
  simp_all [sameOrigin]

private theorem sameSnapshot_eq {a b : StateSnapshot} (same : sameSnapshot a b = true)
    : a = b := by
  cases a
  cases b
  simp_all [sameSnapshot]

private theorem sameNativeSend_eq {a b : NativeSend} (same : sameNativeSend a b = true)
    : a = b := by
  cases a
  cases b
  simp_all [sameNativeSend]
  exact sameOrigin_eq same.2

private theorem sameStep_eq {a b : Step} (same : sameStep a b = true) : a = b := by
  cases a <;> cases b <;> simp_all [sameStep]

private theorem sameInstruction_eq {a b : Instruction} (same : sameInstruction a b = true)
    : a = b := by
  cases a <;> cases b <;>
    simp only [sameInstruction, Bool.and_eq_true, beq_iff_eq,
      Instruction.action.injEq, Instruction.observeNodeState.injEq,
      Instruction.observeSends.injEq] at same ⊢
  all_goals try contradiction
  · exact ⟨sameStep_eq same.1, sameOrigin_eq same.2⟩
  · exact ⟨same.1.1, sameSnapshot_eq same.1.2, sameOrigin_eq same.2⟩
  · exact ⟨eq_of_zip_all (fun _ _ => sameNativeSend_eq) same.1.1 same.1.2,
      sameOrigin_eq same.2⟩

private theorem sameGroup_eq {a b : Group} (same : sameGroup a b = true) : a = b := by
  cases a
  cases b
  simp only [sameGroup, Bool.and_eq_true, beq_iff_eq, Group.mk.injEq] at same ⊢
  obtain ⟨⟨⟨⟨⟨rfl, rfl⟩, rfl⟩, rfl⟩, size⟩, same⟩ := same
  simp only [true_and]
  apply Array.toList_inj.mp
  exact eq_of_zip_all (fun _ _ => sameInstruction_eq) (by simpa using size) same

public theorem sameGroups_eq {a b : Array Group} (same : sameGroups a b = true)
    : a = b := by
  simp only [sameGroups, Bool.and_eq_true, beq_iff_eq] at same
  apply Array.toList_inj.mp
  exact eq_of_zip_all (fun _ _ => sameGroup_eq) (by simpa using same.1) same.2

section Log

variable {p D : Nat}

private theorem idx_le {i j : Nat} : stretchIdx p D i <= stretchIdx p D j ↔ i <= j := by
  unfold stretchIdx
  split <;> split <;> omega

private theorem idx_lt {i j : Nat} : stretchIdx p D i < stretchIdx p D j ↔ i < j := by
  simp only [← Nat.not_le, idx_le]

private theorem idx_eq {i j : Nat} : stretchIdx p D i = stretchIdx p D j ↔ i = j := by
  simp only [Nat.le_antisymm_iff, idx_le]

private theorem idx_zero : stretchIdx p D 0 = 0 := by
  simp [stretchIdx]

private theorem idx_beq_zero (i : Nat) : (stretchIdx p D i == 0) = (i == 0) := by
  apply Bool.eq_iff_iff.mpr
  simp only [beq_iff_eq]
  change (stretchIdx p D i = stretchIdx p D 0) ↔ i = 0
  exact idx_eq

private theorem idx_min (i j : Nat)
    : stretchIdx p D (min i j) = min (stretchIdx p D i) (stretchIdx p D j) := by
  rcases Nat.le_total i j with le | le
  · rw [Nat.min_eq_left le, Nat.min_eq_left (idx_le.mpr le)]
  · rw [Nat.min_eq_right le, Nat.min_eq_right (idx_le.mpr le)]

private theorem idx_max (i j : Nat)
    : stretchIdx p D (max i j) = max (stretchIdx p D i) (stretchIdx p D j) := by
  rcases Nat.le_total i j with le | le
  · rw [Nat.max_eq_right le, Nat.max_eq_right (idx_le.mpr le)]
  · rw [Nat.max_eq_left le, Nat.max_eq_left (idx_le.mpr le)]

private def pad (D : Nat) (xs : List Entry) : List Entry :=
  match xs with
  | [] => []
  | head :: _ => List.replicate D (stretchFiller head.term) ++ xs

private theorem stretchLog_eq (log : List Entry)
    : stretchLog p D log = log.take p ++ pad D (log.drop p) := by
  by_cases h : log.length <= p
  · simp [stretchLog, h, List.take_of_length_le h, List.drop_eq_nil_of_le h, pad]
  · rw [stretchLog, ite_eq_right h]
    rw [termAt, entryAt?, ite_eq_right (by omega : p + 1 ≠ 0)]
    simp only [Nat.add_sub_cancel]
    rw [← List.head?_drop]
    cases eq : log.drop p with
    | nil =>
        have := List.length_drop (i := p) (l := log)
        rw [eq] at this
        simp only [List.length_nil] at this
        omega
    | cons head tail => simp [pad, List.append_assoc]

private theorem stretchLog_length (log : List Entry)
    : (stretchLog p D log).length = stretchIdx p D log.length := by
  by_cases h : log.length <= p
  · simp [stretchLog, stretchIdx, h]
  · simp [stretchLog, stretchIdx, h, List.length_take, List.length_drop,
      Nat.min_eq_left (by omega : p <= log.length)]
    omega

private theorem stretchLog_get (log : List Entry) (i : Nat)
    : (stretchLog p D log)[stretchIdx p D (i + 1) - 1]? = log[i]? := by
  by_cases long : log.length <= p
  · rw [stretchLog, ite_eq_left long]
    by_cases small : i < p
    · simp [stretchIdx, show i + 1 <= p by omega]
    · have h₁ : i < stretchIdx p D (i + 1) := by
        unfold stretchIdx
        split <;> omega
      rw [List.getElem?_eq_none_iff.mpr (by omega : log.length <= i)]
      exact List.getElem?_eq_none_iff.mpr (by omega)
  · have takeLen : (log.take p).length = p := by simp [Nat.min_eq_left (by omega : p <= log.length)]
    rw [stretchLog, ite_eq_right long, List.append_assoc, List.getElem?_append, takeLen]
    by_cases small : i < p
    · simp [stretchIdx, show i + 1 <= p by omega, small]
    · simp only [stretchIdx, ite_eq_right (by omega : ¬ i + 1 <= p)]
      rw [ite_eq_right (by omega), List.getElem?_append, List.length_replicate,
        ite_eq_right (by omega), List.getElem?_drop]
      congr 1
      omega

private theorem stretchEntryAt (log : List Entry) (i : Nat)
    : entryAt? (stretchLog p D log) (stretchIdx p D i) = entryAt? log i := by
  cases i with
  | zero => simp [entryAt?, idx_zero]
  | succ i =>
      have nonzero : stretchIdx p D (i + 1) ≠ 0 := by
        rw [← idx_zero (p := p) (D := D), ne_eq, idx_eq]
        omega
      simp only [entryAt?, ite_eq_right nonzero, Nat.succ_ne_zero, ↓reduceIte,
        Nat.add_sub_cancel]
      exact stretchLog_get log i

private theorem stretchTermAt (log : List Entry) (i : Nat)
    : termAt (stretchLog p D log) (stretchIdx p D i) = termAt log i := by
  simp [termAt, stretchEntryAt]

private theorem stretchSignatureAt (log : List Entry) (i : Nat)
    : isSignatureAt (stretchLog p D log) (stretchIdx p D i) = isSignatureAt log i := by
  simp [isSignatureAt, stretchEntryAt]

private theorem stretchLog_take (log : List Entry) (i : Nat)
    : (stretchLog p D log).take (stretchIdx p D i) = stretchLog p D (log.take i) := by
  by_cases short : log.length <= p
  · by_cases hi : i <= p
    · simp [stretchLog, stretchIdx, short, hi, List.length_take,
        Nat.le_trans (Nat.min_le_left ..) hi]
    · have long : log.length <= i := by omega
      have long' : log.length <= stretchIdx p D i := by simp [stretchIdx, hi]; omega
      rw [List.take_of_length_le long, stretchLog, ite_eq_left short,
        List.take_of_length_le long']
  · have takeLen : (log.take p).length = p := by
      simp [Nat.min_eq_left (by omega : p <= log.length)]
    by_cases hi : i <= p
    · rw [stretchLog, ite_eq_right short, List.append_assoc, stretchIdx, ite_eq_left hi,
        List.take_append_of_le_length (by omega), List.take_take, Nat.min_eq_left hi]
      simp [stretchLog, List.length_take, Nat.le_trans (Nat.min_le_left ..) hi]
    · have longer : ¬ (log.take i).length <= p := by
        rw [List.length_take]
        omega
      rw [stretchLog, ite_eq_right short, stretchIdx, ite_eq_right hi,
        List.append_assoc, List.take_append, takeLen,
        List.take_of_length_le (l := log.take p) (by omega),
        List.take_append, List.length_replicate,
        List.take_of_length_le (l := List.replicate D _) (by simp; omega),
        show i + D - p - D = i - p by omega]
      rw [stretchLog, ite_eq_right longer, List.take_take,
        Nat.min_eq_left (by omega : p <= i), List.drop_take, List.append_assoc]
      have term :
          termAt (log.take i) (p + 1) = termAt log (p + 1) := by
        simp [termAt, entryAt?, show p < i by omega]
      rw [term]

private theorem stretchLog_head (hp : 1 <= p) (log : List Entry)
    : (stretchLog p D log).head? = log.head? := by
  rw [stretchLog_eq]
  cases log with
  | nil => simp [pad]
  | cons head tail =>
      obtain ⟨p, rfl⟩ : ∃ k, p = k + 1 := ⟨p - 1, by omega⟩
      rfl

private theorem stretchLog_all (log : List Entry) (test : Entry -> Bool)
    (filler : forall e, test (stretchFiller e.term) = test e)
    : (stretchLog p D log).all test = log.all test := by
  rw [stretchLog_eq]
  have eq := List.take_append_drop p log
  generalize log.take p = xs at eq ⊢
  generalize log.drop p = ys at eq ⊢
  rw [← eq]
  rw [List.all_append, List.all_append]
  cases ys <;> simp [pad, List.all_replicate, filler]
  grind

private theorem stretchLog_nil (log : List Entry)
    : stretchLog p D log = [] ↔ log = [] := by
  rw [← List.length_eq_zero_iff, stretchLog_length, ← idx_zero (p := p) (D := D), idx_eq,
    List.length_eq_zero_iff]

private theorem stretchLog_isEmpty (log : List Entry)
    : (stretchLog p D log).isEmpty = log.isEmpty := by
  apply Bool.eq_iff_iff.mpr
  simp [stretchLog_nil]

private theorem sorted_iff (log : List Entry)
    : ((log.zip log.tail).all fun (a, b) => a.term <= b.term) = true
      ↔ log.Pairwise (fun a b => a.term <= b.term) := by
  induction log with
  | nil => simp
  | cons a rest ih =>
      cases rest with
      | nil => simp
      | cons b tail =>
          simp only [List.tail_cons, List.zip_cons_cons, List.all_cons, Bool.and_eq_true,
            decide_eq_true_eq]
          rw [List.tail_cons] at ih
          rw [ih]
          constructor
          · rintro ⟨le, sorted⟩
            refine List.pairwise_cons.mpr ⟨?_, sorted⟩
            intro c mem
            rcases List.mem_cons.mp mem with rfl | mem
            · exact le
            · exact Nat.le_trans le ((List.pairwise_cons.mp sorted).1 c mem)
          · intro sorted
            exact ⟨(List.pairwise_cons.mp sorted).1 b List.mem_cons_self,
              (List.pairwise_cons.mp sorted).2⟩

private theorem stretchLog_sorted (log : List Entry)
    : (stretchLog p D log).Pairwise (fun a b => a.term <= b.term)
      ↔ log.Pairwise (fun a b => a.term <= b.term) := by
  rw [stretchLog_eq]
  have eq := List.take_append_drop p log
  generalize log.take p = xs at eq ⊢
  generalize log.drop p = ys at eq ⊢
  rw [← eq]
  cases ys with
  | nil => simp [pad]
  | cons b ys =>
      simp only [pad, List.pairwise_append, List.pairwise_replicate, List.mem_append,
        List.mem_replicate, stretchFiller, Nat.le_refl, or_true, true_and]
      constructor
      · rintro ⟨l, ⟨r, _⟩, cross⟩
        exact ⟨l, r, fun a ha c hc => cross a ha c (.inr hc)⟩
      · rintro ⟨l, r, cross⟩
        refine ⟨l, ⟨r, ?_⟩, ?_⟩
        · rintro _ ⟨_, rfl⟩ c hc
          rcases List.mem_cons.mp hc with rfl | hc
          · exact Nat.le_refl _
          · exact (List.pairwise_cons.mp r).1 c hc
        · intro a ha c hc
          rcases hc with ⟨_, rfl⟩ | hc
          · exact cross a ha b List.mem_cons_self
          · exact cross a ha c hc

private theorem stretchAE_entries (r : AppendEntriesRequest)
    : (stretchAE p D r).entries
      = if r.prevLogIndex <= p then
          stretchLog (p - r.prevLogIndex) D r.entries
        else
          r.entries := by
  by_cases h : r.prevLogIndex <= p
  · by_cases s : r.entries.length <= p - r.prevLogIndex
    · simp [stretchAE, stretchLog, h, s, show ¬ p < r.prevLogIndex + r.entries.length by omega]
    · simp [stretchAE, stretchLog, h, s, show p < r.prevLogIndex + r.entries.length by omega]
  · simp [stretchAE, h]

private theorem stretchLog_append (xs ys : List Entry)
    (avoids : xs.length + ys.length <= p \/ p < xs.length)
    : stretchLog p D (xs ++ ys) = stretchLog p D xs ++ ys := by
  rcases avoids with short | long
  · simp [stretchLog, short, show xs.length <= p by omega]
  · have xsBound : p <= xs.length := by omega
    have wholeBound : ¬ (xs ++ ys).length <= p := by simp; omega
    have term : termAt (xs ++ ys) (p + 1) = termAt xs (p + 1) := by
      simp [termAt, entryAt?, List.getElem?_append, long]
    rw [stretchLog, ite_eq_right wholeBound, stretchLog,
      ite_eq_right (by omega : ¬ xs.length <= p), term, List.take_append_of_le_length xsBound,
      List.drop_append]
    simp [Nat.sub_eq_zero_of_le xsBound, List.append_assoc]

private theorem stretchLog_drop (log : List Entry) (i : Nat)
    : (stretchLog p D log).drop (stretchIdx p D i)
      = if i <= p then stretchLog (p - i) D (log.drop i) else log.drop i := by
  by_cases short : log.length <= p
  · rw [stretchLog, ite_eq_left short]
    by_cases small : i <= p
    · have dropShort : (log.drop i).length <= p - i := by
        rw [List.length_drop]
        omega
      rw [stretchIdx, ite_eq_left small, ite_eq_left small, stretchLog, ite_eq_left dropShort]
    · rw [ite_eq_right small, List.drop_eq_nil_of_le (as := log) (i := i) (by omega)]
      exact List.drop_eq_nil_of_le (by simp [stretchIdx, small]; omega)
  · have len : (log.take p).length = p := by simp [Nat.min_eq_left (by omega : p <= log.length)]
    rw [stretchLog_eq, List.drop_append, len]
    by_cases small : i <= p
    · rw [stretchIdx, ite_eq_left small, ite_eq_left small, List.drop_take,
        Nat.sub_eq_zero_of_le small, List.drop_zero, stretchLog_eq, List.drop_drop,
        Nat.add_sub_of_le small]
    · rw [stretchIdx, ite_eq_right small, ite_eq_right small,
        List.drop_eq_nil_of_le (as := log.take p) (by omega), List.nil_append]
      cases eq : log.drop p with
      | nil =>
          have := List.length_drop (i := p) (l := log)
          rw [eq] at this
          simp only [List.length_nil] at this
          omega
      | cons head tail =>
          rw [pad, List.drop_append, List.length_replicate,
            List.drop_eq_nil_of_le (as := List.replicate D _) (by simp; omega),
            List.nil_append, show i + D - p - D = i - p by omega,
            ← eq, List.drop_drop, Nat.add_sub_of_le (by omega : p <= i)]

private theorem messageEntries_stretch (log : List Entry) (before after : Nat)
    : messageEntries (stretchLog p D log) (stretchIdx p D before) (stretchIdx p D after)
      = if before <= p then
          stretchLog (p - before) D (messageEntries log before after)
        else
          messageEntries log before after := by
  unfold messageEntries
  rw [← List.drop_take, stretchLog_take, stretchLog_drop]
  simp only [List.drop_take]

private theorem stretchLog_injective {a b : List Entry}
    (same : stretchLog p D a = stretchLog p D b)
    : a = b := by
  apply List.ext_getElem?
  intro i
  have observe := congrArg (fun xs : List Entry => xs[stretchIdx p D (i + 1) - 1]?) same
  simpa only [stretchLog_get] using observe

private theorem stretchLog_getLast (log : List Entry)
    : (stretchLog p D log).getLast? = log.getLast? := by
  rw [stretchLog_eq]
  have eq := List.take_append_drop p log
  generalize log.take p = xs, log.drop p = ys at eq ⊢
  rw [← eq]
  cases ys with
  | nil => simp [pad]
  | cons y ys =>
      have nonempty : (y :: ys).getLast?.isSome = true := by simp
      simp only [pad, List.getLast?_append]
      cases he : (y :: ys).getLast? <;> simp_all

private theorem stretchLog_gap (log : List Entry) {i : Nat} (lo : p < i) (hi : i <= p + D)
    : entryAt? (stretchLog p D log) i
      = if p < log.length then some (stretchFiller (termAt log (p + 1))) else none := by
  have nz : i ≠ 0 := by omega
  rw [entryAt?, ite_eq_right nz]
  by_cases long : p < log.length
  · have len : (log.take p).length = p := by simp [Nat.min_eq_left (by omega : p <= log.length)]
    rw [ite_eq_left long, stretchLog, ite_eq_right (by omega), List.append_assoc,
      List.getElem?_append, len, ite_eq_right (by omega), List.getElem?_append,
      List.length_replicate, ite_eq_left (by omega), List.getElem?_replicate,
      ite_eq_left (by omega)]
  · rw [ite_eq_right long, stretchLog, ite_eq_left (by omega)]
    exact List.getElem?_eq_none_iff.mpr (by omega)

private theorem signature_gap (log : List Entry) {i : Nat} (lo : p < i) (hi : i <= p + D)
    : isSignatureAt (stretchLog p D log) i = false := by
  rw [isSignatureAt, stretchLog_gap log lo hi]
  by_cases long : p < log.length
  · rw [ite_eq_left long]
    rfl
  · rw [ite_eq_right long]

private theorem foldl_skip {α β : Type} {xs : List α} {step : β -> α -> β} {a : β}
    (unchanged : forall x, x ∈ xs -> step a x = a)
    : xs.foldl step a = a := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
      rw [List.foldl_cons, unchanged x List.mem_cons_self]
      exact ih (fun y mem => unchanged y (List.mem_cons_of_mem _ mem))

private theorem foldl_map_result {α β γ : Type} (f : α -> β)
    (orig : α -> γ -> α) (next : β -> γ -> β) (xs : List γ) (start : α)
    (commute : forall a x, x ∈ xs -> next (f a) x = f (orig a x))
    : xs.foldl next (f start) = f (xs.foldl orig start) := by
  induction xs generalizing start with
  | nil => rfl
  | cons x xs ih =>
      rw [List.foldl_cons, List.foldl_cons, commute start x List.mem_cons_self]
      exact ih (orig start x) (fun a y mem => commute a y (List.mem_cons_of_mem _ mem))

-- The inserted positions and seam successor form one block. A term-based retry
-- can visit the inserted positions, but the successor dominates them.
private theorem foldl_stretch_range_blocks {α β : Type} (f : α -> β)
    (orig : α -> Nat -> α) (next : β -> Nat -> β)
    (commute : forall a i, next (f a) (stretchIdx p D i) = f (orig a i))
    (block
      : forall a,
          next ((List.range' (p + 1) D).foldl next (f a)) (stretchIdx p D (p + 1))
          = f (orig a (p + 1)))
    (n : Nat) (start : α)
    : (List.range (stretchIdx p D n + 1)).foldl next (f start)
      = f ((List.range (n + 1)).foldl orig start) := by
  induction n with
  | zero => simpa [idx_zero] using commute start 0
  | succ n ih =>
      have step (before : β) :
          ([stretchIdx p D (n + 1)] : List Nat).foldl next before =
            next before (stretchIdx p D (n + 1)) := rfl
      rw [List.range_succ, List.foldl_append, step]
      rw [show List.range (n + 1 + 1) = List.range (n + 1) ++ [n + 1] from List.range_succ,
        List.foldl_append]
      by_cases gap : p = n
      · subst n
        have range : List.range (stretchIdx p D (p + 1)) =
            List.range (p + 1) ++ List.range' (p + 1) D := by
          rw [show stretchIdx p D (p + 1) = (p + 1) + D by
            simp [stretchIdx, show ¬p + 1 <= p by omega], List.range_add, List.range'_eq_map_range]
        have before :
            (List.range (p + 1)).foldl next (f start) =
              f ((List.range (p + 1)).foldl orig start) := by
          simpa [stretchIdx] using ih
        rw [range, List.foldl_append, before, block]
        rfl
      · have nextIdx : stretchIdx p D (n + 1) = stretchIdx p D n + 1 := by
          unfold stretchIdx
          split <;> split <;> omega
        have prev : (List.range (stretchIdx p D (n + 1))).foldl next (f start) =
            f ((List.range (n + 1)).foldl orig start) := by rw [nextIdx]; exact ih
        rw [prev, commute]
        rfl

private theorem foldl_stretch_range {α β : Type} (f : α -> β)
    (orig : α -> Nat -> α) (next : β -> Nat -> β)
    (commute : forall a i, next (f a) (stretchIdx p D i) = f (orig a i))
    (skip : forall a i, p < i -> i <= p + D -> next (f a) i = f a)
    (n : Nat) (start : α)
    : (List.range (stretchIdx p D n + 1)).foldl next (f start)
      = f ((List.range (n + 1)).foldl orig start) := by
  refine foldl_stretch_range_blocks f orig next commute ?_ n start
  intro a
  have inert : (List.range' (p + 1) D).foldl next (f a) = f a := by
    apply foldl_skip
    intro i mem
    obtain ⟨j, lt, eq⟩ := List.mem_range'.mp mem
    simp only [Nat.one_mul] at eq
    exact skip _ _ (by omega) (by omega)
  rw [inert, commute]

private theorem stretchMaxCommittable (log : List Entry)
    : maxCommittableIndex (stretchLog p D log)
      = stretchIdx p D (maxCommittableIndex log) := by
  simp only [maxCommittableIndex, stretchLog_length]
  change (List.range (stretchIdx p D log.length + 1)).foldl _ (stretchIdx p D 0) = _
  apply foldl_stretch_range
  · intro best i
    simp only [stretchSignatureAt]
    split <;> simp only [idx_max]
  · intro best i lo hi
    simp [signature_gap log lo hi]

private theorem stretchLastCommittable (s : NodeState)
    : lastCommittableIndex (stretchNode p D s)
      = stretchIdx p D (lastCommittableIndex s) := by
  simp only [lastCommittableIndex, stretchNode, stretchMaxCommittable, idx_max]

private theorem filterMap_congr_on {α β : Type} {xs : List α} {f g : α -> Option β}
    (eq : forall x, x ∈ xs -> f x = g x)
    : xs.filterMap f = xs.filterMap g := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
      rw [List.filterMap_cons, List.filterMap_cons, eq x List.mem_cons_self,
        ih (fun y mem => eq y (List.mem_cons_of_mem _ mem))]

private theorem zipIdx_offset {α : Type} (xs : List α) (start offset : Nat)
    : xs.zipIdx (start + offset)
      = (xs.zipIdx start).map fun (x, i) => (x, i + offset) := by
  induction xs generalizing start with
  | nil => rfl
  | cons x xs ih =>
      simp only [List.zipIdx_cons, List.map_cons]
      rw [show start + offset + 1 = start + 1 + offset by omega, ih]

private theorem stretchFilterIdx {α β : Type} (log : List Entry)
    (f : Entry × Nat -> Option α) (g : Entry × Nat -> Option β) (convert : α -> β)
    (entries : forall e i, g (e, stretchIdx p D i) = (f (e, i)).map convert)
    (fillers : forall term i, g (stretchFiller term, i) = none)
    : ((stretchLog p D log).zipIdx 1).filterMap g
      = ((log.zipIdx 1).filterMap f).map convert := by
  rw [List.map_filterMap]
  have small {xs : List Entry} (len : xs.length <= p) :
      (xs.zipIdx 1).filterMap g = (xs.zipIdx 1).filterMap (fun x => (f x).map convert) := by
    apply filterMap_congr_on
    rintro ⟨e, i⟩ mem
    have bound := (List.mem_zipIdx mem).2.1
    simpa [stretchIdx, show i <= p by omega] using entries e i
  by_cases short : log.length <= p
  · rw [stretchLog, ite_eq_left short]
    exact small short
  · have len : (log.take p).length = p := by simp [Nat.min_eq_left (by omega : p <= log.length)]
    have eq := List.take_append_drop p log
    rw [stretchLog, ite_eq_right short, List.append_assoc]
    generalize log.take p = xs, log.drop p = ys at eq len ⊢
    rw [← eq, List.zipIdx_append, List.zipIdx_append, len, List.zipIdx_append,
      List.length_replicate, List.filterMap_append, List.filterMap_append, List.filterMap_append]
    have inert (term : Nat) :
        ((List.replicate D (stretchFiller term)).zipIdx (1 + p)).filterMap g = [] := by
      apply List.filterMap_eq_nil_iff.mpr
      rintro ⟨e, i⟩ mem
      have row := (List.mem_zipIdx mem).2.2
      simp only [List.getElem_replicate] at row
      rw [row]
      exact fillers _ _
    rw [inert, List.nil_append, small (by omega), len, zipIdx_offset, List.filterMap_map]
    congr 1
    apply filterMap_congr_on
    rintro ⟨e, i⟩ mem
    have low := (List.mem_zipIdx mem).1
    simpa [Function.comp_def, stretchIdx, show ¬i <= p by omega] using entries e i

end Log

section Membership

variable {p D : Nat}

private def stretchConfig (p D : Nat) (c : Configuration) : Configuration :=
  { c with index := stretchIdx p D c.index }

private theorem configurationHistory_stretch (log : List Entry)
    : configurationHistory (stretchLog p D log)
      = (configurationHistory log).map (stretchConfig p D) := by
  unfold configurationHistory
  apply stretchFilterIdx
  · intro e i
    simp only [Option.map_map]
    rfl
  · intro term i
    rfl

private theorem filterIdx_configs (cs : List Configuration) (idx : Nat)
    : (cs.map (stretchConfig p D)).filter (·.index <= stretchIdx p D idx)
      = (cs.filter (·.index <= idx)).map (stretchConfig p D) := by
  simp only [List.filter_map, Function.comp_def, stretchConfig, idx_le]

private theorem activeConfigurations_stretch (log : List Entry) (idx : Nat)
    : activeConfigurations (stretchLog p D log) (stretchIdx p D idx)
      = (activeConfigurations log idx).map (stretchConfig p D) := by
  simp only [activeConfigurations, configurationHistory_stretch, filterIdx_configs,
    List.length_map, ← List.map_drop]

private theorem configurationMembers_stretch (cs : List Configuration)
    : configurationMembers (cs.map (stretchConfig p D)) = configurationMembers cs := by
  rw [configurationMembers, configurationMembers, List.foldl_map]
  rfl

private theorem latestConfigurationMembers_stretch (cs : List Configuration)
    : latestConfigurationMembers (cs.map (stretchConfig p D))
      = latestConfigurationMembers cs := by
  simp only [latestConfigurationMembers, List.getLast?_map, Option.map_map]
  rfl

private theorem removedNodes_stretch (log : List Entry)
    : removedNodes (stretchLog p D log) = removedNodes log := by
  simp only [removedNodes, configurationHistory_stretch, configurationMembers_stretch,
    latestConfigurationMembers_stretch]

private theorem activeMembers_stretch (s : NodeState)
    : (stretchNode p D s).activeMembers = s.activeMembers := by
  simp only [NodeState.activeMembers, NodeState.activeConfigurations, stretchNode,
    activeConfigurations_stretch, configurationMembers_stretch]

private theorem latestMembershipIndex_stretch (cs : List Configuration) (node : NodeID)
    : latestMembershipIndex (cs.map (stretchConfig p D)) node
      = stretchIdx p D (latestMembershipIndex cs node) := by
  rw [latestMembershipIndex, latestMembershipIndex, List.foldl_map]
  change cs.foldl _ (stretchIdx p D 0) = _
  apply foldl_map_result
  intro best c _
  change (if node ∈ c.nodes then max (stretchIdx p D best) (stretchIdx p D c.index)
    else stretchIdx p D best) = stretchIdx p D (if node ∈ c.nodes then max best c.index else best)
  split <;> simp only [idx_max]

private theorem retiredCommittedNodes_stretch (log : List Entry)
    : retiredCommittedNodes (stretchLog p D log) = retiredCommittedNodes log := by
  by_cases short : log.length <= p
  · rw [stretchLog, ite_eq_left short]
  · rw [stretchLog, ite_eq_right short]
    let step (retired : CCF.Finset NodeID) (entry : Entry) :=
      retired ∪ entry.content.metadata.retirementConfirmations
    let start : CCF.Finset NodeID := ∅
    change (log.take p ++ List.replicate D _ ++ log.drop p).foldl step start =
      log.foldl step start
    have same : (List.replicate D (stretchFiller (termAt log (p + 1)))).foldl step
        ((log.take p).foldl step start) = (log.take p).foldl step start := by
      apply foldl_skip
      intro e mem
      obtain ⟨_, rfl⟩ := List.mem_replicate.mp mem
      rfl
    rw [List.foldl_append, List.foldl_append, same, ← List.foldl_append, List.take_append_drop]

private theorem retirementCompletedNodes_stretch (s : NodeState)
    : (stretchNode p D s).retirementCompletedNodes = s.retirementCompletedNodes := by
  simp only [NodeState.retirementCompletedNodes, NodeState.committedLog, stretchNode,
    stretchLog_take, configurationHistory_stretch, configurationMembers_stretch,
    latestConfigurationMembers_stretch, retiredCommittedNodes_stretch]

private theorem eligiblePeers_stretch (s : NodeState) (self : NodeID)
    : eligiblePeers (stretchNode p D s) self = eligiblePeers s self := by
  simp only [eligiblePeers, activeMembers_stretch, retirementCompletedNodes_stretch]

private theorem findMapIdx {α β : Type} (xs : List α) (test : α -> Bool) (value : α -> β)
    : (xs.find? test).map value
      = (xs.filterMap fun x => if test x then some (value x) else none).head? := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
      cases eq : test x <;> simp [eq, ih]

private theorem firstLogIndexAfter_stretch (log : List Entry) (i : Nat)
    (test : EntryContent -> Bool)
    (inert : forall t, test (stretchFiller t).content = false)
    : firstLogIndexAfter (stretchLog p D log) (stretchIdx p D i) test
      = (firstLogIndexAfter log i test).map (stretchIdx p D) := by
  rw [firstLogIndexAfter, firstLogIndexAfter, findMapIdx, findMapIdx, ← List.head?_map]
  congr 1
  apply stretchFilterIdx
  · intro e j
    simp only [idx_lt]
    split <;> rfl
  · intro t j
    simp [inert]

private theorem retirementIndex_stretch (log : List Entry) (self : NodeID)
    : retirementIndexInLog self (stretchLog p D log)
      = (retirementIndexInLog self log).map (stretchIdx p D) := by
  simp only [retirementIndexInLog, configurationHistory_stretch, ← List.map_tail, List.zip_map,
    List.find?_map, Option.map_map]
  rfl

private theorem retirement_stretch (s : NodeState) (self : NodeID)
    : (stretchNode p D s).retirement self
      = {
        index := (s.retirement self).index.map (stretchIdx p D)
        committableIndex := (s.retirement self).committableIndex.map (stretchIdx p D)
        phase := (s.retirement self).phase
      } := by
  simp only [NodeState.retirement, stretchNode, retirementIndex_stretch, Option.isSome_map,
    Option.map_bind]
  cases eq : retirementIndexInLog self s.log with
  | none => rfl
  | some idx =>
      have first := firstLogIndexAfter_stretch (p := p) (D := D) s.log idx
        EntryContent.isSignature (fun _ => rfl)
      simp only [Option.map_some, Option.bind_some, first, Option.isSome_map, idx_le]
      rfl

private theorem maxCommittableUpTo_stretch (log : List Entry) (idx : Nat)
    : maxCommittableIndexUpTo (stretchLog p D log) (stretchIdx p D idx)
      = stretchIdx p D (maxCommittableIndexUpTo log idx) := by
  simp only [maxCommittableIndexUpTo, stretchLog_take, stretchMaxCommittable]

private theorem hasQuorum_stretch (cs : List Configuration) (voters : CCF.Finset NodeID)
    : hasQuorum (cs.map (stretchConfig p D)) voters ↔ hasQuorum cs voters := by
  unfold hasQuorum
  simp only [ne_eq, List.map_eq_nil_iff, List.all_map]
  rfl

private theorem highestCommittableIndex_stretch (s : NodeState) (self : NodeID)
    : highestCommittableIndex (stretchNode p D s) self
      = stretchIdx p D (highestCommittableIndex s self) := by
  unfold highestCommittableIndex
  dsimp only
  rw [activeMembers_stretch]
  simp only [stretchNode, stretchLog_length]
  apply foldl_stretch_range
  · intro commit idx
    simp only [idx_lt, stretchSignatureAt, stretchTermAt, activeConfigurations_stretch,
      filterIdx_configs, idx_le, hasQuorum_stretch]
    split <;> rfl
  · intro commit idx lo hi
    simp [signature_gap s.log lo hi]

end Membership

section Packet

variable {p D : Nat}

private theorem stretchAE_end (r : AppendEntriesRequest)
    : (stretchAE p D r).prevLogIndex + (stretchAE p D r).entries.length
      = stretchIdx p D (r.prevLogIndex + r.entries.length) := by
  have prev : (stretchAE p D r).prevLogIndex = stretchIdx p D r.prevLogIndex := rfl
  rw [prev, stretchAE_entries]
  by_cases low : r.prevLogIndex <= p
  · rw [ite_eq_left low, stretchLog_length]
    unfold stretchIdx
    split
    · split <;> split <;> omega
    · contradiction
  · rw [ite_eq_right low]
    unfold stretchIdx
    split <;> split <;> omega

private theorem stretchAE_last (r : AppendEntriesRequest)
    : (stretchAE p D r).entries.getLast? = r.entries.getLast? := by
  rw [stretchAE_entries]
  split
  · exact stretchLog_getLast r.entries
  · rfl

private theorem packet_stretch (message : Message)
    : Packet.ofMessage (stretchMessage p D message)
      = stretchPacket p D (Packet.ofMessage message) := by
  cases message with
  | appendEntriesRequest r =>
      simp only [stretchMessage, Replay.Packet.ofMessage, stretchPacket, stretchAE_end, stretchAE_last]
      rfl
  | appendEntriesResponse _ => rfl
  | requestVoteRequest _ => rfl
  | requestPreVoteRequest _ => rfl
  | requestVoteResponse _ => rfl
  | requestPreVoteResponse _ => rfl
  | proposeRequestVoteRequest _ => rfl

private theorem stretchPacket_injective : Function.Injective (stretchPacket p D) := by
  intro a b eq
  cases a <;> cases b <;> simp only [stretchPacket] at eq
  all_goals try (cases eq; rfl)
  all_goals
    rename_i x y
    cases x <;> cases y <;> simp_all [idx_eq]

private theorem stretchAE_injective : Function.Injective (stretchAE p D) := by
  intro a b eq
  have prev := idx_eq.mp (show stretchIdx p D a.prevLogIndex = stretchIdx p D b.prevLogIndex from
    congrArg AppendEntriesRequest.prevLogIndex eq)
  have commit := idx_eq.mp (show stretchIdx p D a.primaryCommit = stretchIdx p D b.primaryCommit from
    congrArg AppendEntriesRequest.primaryCommit eq)
  have term := congrArg AppendEntriesRequest.term eq
  have prevTerm := congrArg AppendEntriesRequest.prevLogTerm eq
  change a.term = b.term at term
  change a.prevLogTerm = b.prevLogTerm at prevTerm
  have entriesEq := congrArg AppendEntriesRequest.entries eq
  rw [stretchAE_entries, stretchAE_entries, prev] at entriesEq
  split at entriesEq
  · replace entriesEq := stretchLog_injective entriesEq
    cases a
    cases b
    simp_all
  · cases a
    cases b
    simp_all

private theorem stretchMessage_injective : Function.Injective (stretchMessage p D) := by
  intro a b eq
  cases a <;> cases b <;> simp only [stretchMessage] at eq
  all_goals try (cases eq; rfl)
  · exact congrArg Message.appendEntriesRequest (stretchAE_injective (Message.appendEntriesRequest.inj eq))
  all_goals
    rename_i x y
    cases x <;> cases y <;> simp_all [idx_eq]

private theorem stretchEnvelope_injective : Function.Injective (stretchEnvelope p D) := by
  intro a b eq
  cases a
  cases b
  simp only [stretchEnvelope, CCF.Envelope.mk.injEq] at eq ⊢
  exact ⟨eq.1, eq.2.1, stretchMessage_injective eq.2.2⟩

end Packet

section LocalStep

variable {p D : Nat}

open CCF (Capabilities Finset Outputs)

private abbrev NodeOutputs := Outputs NodeID Message Notification

private def stretchOutputs (p D : Nat) (out : NodeOutputs) : NodeOutputs :=
  { out with outgoing := out.outgoing.map (stretchEnvelope p D) }

private def EffectSimulation (p D : Nat) {α β : Type} (f : α -> β)
    (before : NodeEffect α) (after : NodeEffect β)
    : Prop :=
  forall out result next,
    before.run out = some (result, next)
    -> after.run (stretchOutputs p D out) = some (f result, stretchOutputs p D next)

private theorem sim_pure {α β : Type} (f : α -> β) (value : α)
    : EffectSimulation p D f (pure value) (pure (f value)) := by
  intro out result next eq
  change some (value, out) = some (result, next) at eq
  cases eq
  rfl

private theorem sim_bind {α β γ δ : Type} {f : α -> β} {g : γ -> δ}
    {a : NodeEffect α} {b : NodeEffect β}
    {k : α -> NodeEffect γ} {l : β -> NodeEffect δ}
    (first : EffectSimulation p D f a b)
    (rest : forall x, EffectSimulation p D g (k x) (l (f x)))
    : EffectSimulation p D g (a >>= k) (b >>= l) := by
  intro out result next ok
  rw [StateT.run_bind] at ok ⊢
  obtain ⟨⟨value, out'⟩, ran, step⟩ := Option.bind_eq_some_iff.mp ok
  rw [first out value out' ran]
  exact rest value out' result next step

private theorem sim_guard {a b : Prop} [Decidable a] [Decidable b] (preserve : a -> b)
    : EffectSimulation p D id (guard a) (guard b) := by
  by_cases h : a
  · rw [guard, guard, ite_eq_left h, ite_eq_left (preserve h)]
    exact sim_pure id ()
  · rw [guard, ite_eq_right h]
    intro out result next impossible
    change (StateT.failure : NodeEffect Unit).run out = _ at impossible
    simp only [StateT.failure, StateT.run] at impossible
    cases impossible

private theorem sim_send (self dest : NodeID) (message : Message)
    : EffectSimulation p D id ((Capabilities.record self).send message dest)
        ((Capabilities.record self).send (stretchMessage p D message) dest) := by
  intro out result next ok
  change some (PUnit.unit, {out with outgoing := out.outgoing ++ [⟨self, dest, message⟩]}) =
    some (result, next) at ok
  cases ok
  simp only [Capabilities.record, StateT.run_modify, stretchOutputs, List.map_append,
    List.map_cons, List.map_nil]
  rfl

private theorem sim_foldlM {α β γ δ : Type} (xs : List α) (convert : α -> β)
    (state : γ -> δ) (start : γ)
    {f : γ -> α -> NodeEffect γ} {g : δ -> β -> NodeEffect δ}
    (pointwise
      : forall (s : γ) (x : α),
          x ∈ xs -> EffectSimulation p D state (f s x) (g (state s) (convert x)))
    : EffectSimulation p D state (xs.foldlM f start)
        ((xs.map convert).foldlM g (state start)) := by
  induction xs generalizing start with
  | nil => exact sim_pure state start
  | cons x rest ih =>
      simp only [List.map_cons, List.foldlM_cons]
      apply sim_bind (pointwise start x List.mem_cons_self)
      intro middle
      exact ih middle (fun s y mem => pointwise s y (List.mem_cons_of_mem _ mem))

private theorem phase_stretch (s : NodeState) (self : NodeID)
    : ((stretchNode p D s).retirement self).phase = (s.retirement self).phase := by
  have eq := congrArg RetirementInfo.phase (retirement_stretch (p := p) (D := D) s self)
  exact eq

private theorem recordCommit_stretch (s : NodeState) (self : NodeID) (idx : Nat)
    : (stretchNode p D s).recordCommit self (stretchIdx p D idx)
      = stretchNode p D (s.recordCommit self idx) := by
  let test (c : EntryContent) := decide (self ∈ c.metadata.retirementConfirmations)
  let result := firstLogIndexAfter (s.log.take idx) 0 test
  let oldBase := { s with
    commitIndex := idx
    retiredCommittedIndex := s.retiredCommittedIndex.orElse fun _ => result }
  have inert : forall term, test (stretchFiller term).content = false := by
    intro term
    rfl
  have confirmation := firstLogIndexAfter_stretch (p := p) (D := D) (s.log.take idx) 0 test inert
  rw [idx_zero, ← stretchLog_take] at confirmation
  have latch :
      ((s.retiredCommittedIndex.map (stretchIdx p D)).orElse fun _ =>
        firstLogIndexAfter ((stretchLog p D s.log).take (stretchIdx p D idx)) 0 test) =
        (s.retiredCommittedIndex.orElse fun _ => result).map (stretchIdx p D) := by
    cases h : s.retiredCommittedIndex
    · exact confirmation
    · rfl
  let stretched := stretchNode p D s
  have base : { stretched with
      commitIndex := stretchIdx p D idx
      retiredCommittedIndex := stretched.retiredCommittedIndex.orElse fun _ =>
        firstLogIndexAfter (stretched.log.take (stretchIdx p D idx)) 0 test } =
      stretchNode p D oldBase := by
    change { stretched with
      commitIndex := stretchIdx p D idx
      retiredCommittedIndex := (s.retiredCommittedIndex.map (stretchIdx p D)).orElse fun _ =>
        firstLogIndexAfter ((stretchLog p D s.log).take (stretchIdx p D idx)) 0 test } = _
    rw [latch]
    rfl
  unfold NodeState.recordCommit
  dsimp only
  rw [base]
  simp only [NodeState.isRetiredCommitted, phase_stretch]
  have prev : (stretchNode p D s).retiredCommittedIndex.isSome = s.retiredCommittedIndex.isSome :=
    Option.isSome_map ..
  rw [prev]
  have cleared := congrArg (fun a : NodeState => { a with role := .none, primaryKnown := false }) base
  dsimp only at cleared
  rw [cleared]
  have clearEquiv :
      (if !s.retiredCommittedIndex.isSome /\ oldBase.isRetiredCommitted self then
        { (stretchNode p D oldBase) with role := .none, primaryKnown := false }
      else stretchNode p D oldBase) =
        stretchNode p D (if !s.retiredCommittedIndex.isSome /\ oldBase.isRetiredCommitted self then
          { oldBase with role := .none, primaryKnown := false }
        else oldBase) := by
    split <;> rfl
  exact clearEquiv

private theorem rankBelow_stretch (i j k x y z : Nat)
    : rankBelow (stretchIdx p D i, stretchIdx p D j, k)
        (stretchIdx p D x, stretchIdx p D y, z)
      = rankBelow (i, j, k) (x, y, z) := by
  simp only [rankBelow, Prod.lexLt, idx_lt, idx_eq]
  rfl

private theorem findSuccessor_stretch (s : NodeState) (self : NodeID)
    (excluded : Finset NodeID)
    : findSuccessor (stretchNode p D s) self excluded
      = findSuccessor s self excluded := by
  unfold findSuccessor
  dsimp only
  rw [eligiblePeers_stretch]
  change _ = id _
  apply foldl_map_result (f := id)
  intro best candidate _
  cases best with
  | none => rfl
  | some selected =>
      simp only [stretchNode, NodeState.activeConfigurations, activeConfigurations_stretch,
        latestMembershipIndex_stretch, rankBelow_stretch]
      rfl

private theorem nominateSuccessor_stretch (s : NodeState) (self : NodeID)
    (excluded : Finset NodeID)
    : EffectSimulation p D (stretchNode p D)
        (nominateSuccessor (Capabilities.record self) s self excluded)
        (nominateSuccessor (Capabilities.record self) (stretchNode p D s) self
          excluded) := by
  unfold nominateSuccessor
  rw [findSuccessor_stretch]
  apply sim_bind (sim_guard (fun h => h))
  intro _
  cases eq : findSuccessor s self excluded with
  | none => exact sim_pure _ _
  | some candidate =>
      apply sim_bind (sim_send self candidate (.proposeRequestVoteRequest s.currentTerm))
      intro _
      exact sim_pure _ _

private theorem advanceCommit_stretch (s : NodeState) (self : NodeID)
    : EffectSimulation p D (stretchNode p D)
        (advanceCommit (Capabilities.record self) s self)
        (advanceCommit (Capabilities.record self) (stretchNode p D s) self) := by
  unfold advanceCommit
  dsimp only
  rw [highestCommittableIndex_stretch]
  have canCommit : ((stretchNode p D s).commitIndex = stretchIdx p D s.commitIndex) := rfl
  rw [canCommit]
  simp only [idx_le, recordCommit_stretch, NodeState.isRetiredCommitted, phase_stretch]
  split
  · exact sim_pure _ _
  · let committed := s.recordCommit self (highestCommittableIndex s self)
    have excluded :
        retiredCommittedNodes ((stretchNode p D committed).log.take
          ((stretchNode p D committed).retiredCommittedIndex.getD
            (stretchIdx p D (highestCommittableIndex s self)))) =
        retiredCommittedNodes (committed.log.take
          (committed.retiredCommittedIndex.getD (highestCommittableIndex s self))) := by
      change retiredCommittedNodes ((stretchLog p D committed.log).take
         ((committed.retiredCommittedIndex.map _).getD (stretchIdx p D _))) = _
      simp only [Option.getD_map, stretchLog_take, retiredCommittedNodes_stretch]
    rw [excluded]
    have role : (stretchNode p D s).role = s.role := rfl
    rw [role]
    split
    · split
      · apply sim_bind (nominateSuccessor_stretch s self _)
        intro _
        exact sim_pure _ _
      · exact sim_pure _ _
    · exact sim_pure _ _

private theorem makeAE_stretch (s : NodeState) (dest : NodeID) (idx : Nat)
    : makeAppendEntriesRequest (stretchNode p D s) dest (stretchIdx p D idx)
      = stretchAE p D (makeAppendEntriesRequest s dest idx) := by
  have ext {a b : AppendEntriesRequest}
      (same : a.term = b.term /\ a.prevLogIndex = b.prevLogIndex /\ a.prevLogTerm = b.prevLogTerm
        /\ a.entries = b.entries /\ a.primaryCommit = b.primaryCommit) : a = b := by
    cases a
    cases b
    simpa only [AppendEntriesRequest.mk.injEq] using same
  apply ext
  refine ⟨rfl, rfl, stretchTermAt _ _, ?_, rfl⟩
  rw [stretchAE_entries]
  exact messageEntries_stretch s.log (s.sentIndex dest) idx

private theorem updateIndex_stretch (index : NodeID -> Nat) (dest : NodeID) (idx : Nat)
    : CCF.Function.update (fun peer => stretchIdx p D (index peer)) dest
        (stretchIdx p D idx)
      = fun peer => stretchIdx p D (CCF.Function.update index dest idx peer) := by
  funext peer
  unfold CCF.Function.update
  split <;> rfl

private theorem sendEntries_stretch (s : NodeState) (self dest : NodeID) (idx : Nat)
    : EffectSimulation p D (stretchNode p D)
        (sendEntries (Capabilities.record self) self s dest idx)
        (sendEntries (Capabilities.record self) self (stretchNode p D s) dest
          (stretchIdx p D idx)) := by
  unfold sendEntries
  dsimp only
  rw [eligiblePeers_stretch, makeAE_stretch]
  refine sim_bind (sim_guard ?_) ?_
  · intro test
    refine ⟨test.1, test.2.1, idx_le.mpr test.2.2.1, ?_, ?_, ?_⟩
    · exact (stretchLog_length s.log).symm ▸ idx_le.mpr test.2.2.2.1
    · change ((messageEntries (stretchLog p D s.log) (stretchIdx p D (s.sentIndex dest))
          (stretchIdx p D idx)).all
        fun entry => entry.term == termAt (stretchLog p D s.log) (stretchIdx p D idx)) = true
      rw [messageEntries_stretch, stretchTermAt]
      split
      · rw [stretchLog_all _ (fun entry => entry.term == termAt s.log idx) (fun _ => rfl)]
        exact test.2.2.2.2.1
      · exact test.2.2.2.2.1
    · rcases test.2.2.2.2.2 with notRetired | multiple
      · exact .inl (fun retired =>
          notRetired (show (s.retirement self).phase = _ from (phase_stretch s self).symm ▸ retired))
      · right
        change stretchIdx p D (s.sentIndex dest) + 1 < stretchIdx p D idx
        unfold stretchIdx
        split <;> split <;> omega
  · intro _
    refine sim_bind (sim_send self dest (.appendEntriesRequest (makeAppendEntriesRequest s dest idx))) ?_
    intro _
    let stretched := stretchNode p D s
    have endState :
        { stretched with
          sentIndex := CCF.Function.update stretched.sentIndex dest (stretchIdx p D idx) } =
        stretchNode p D { s with sentIndex := CCF.Function.update s.sentIndex dest idx } := by
      change { stretched with
        sentIndex := CCF.Function.update (fun peer => stretchIdx p D (s.sentIndex peer)) dest
          (stretchIdx p D idx) } = _
      rw [updateIndex_stretch]
      rfl
    rw [endState]
    exact sim_pure _ _

private theorem sim_forIn {α : Type} (xs : List α) {f g : α -> NodeEffect Unit}
    (pointwise : forall x, EffectSimulation p D id (f x) (g x))
    : EffectSimulation p D id
        (forIn xs PUnit.unit fun x _ => do f x; pure (.yield PUnit.unit))
        (forIn xs PUnit.unit fun x _ => do g x; pure (.yield PUnit.unit)) := by
  induction xs with
  | nil => exact sim_pure id PUnit.unit
  | cons x xs ih =>
      simp only [List.forIn_cons]
      refine sim_bind (f := id) (sim_bind (pointwise x) (fun _ => sim_pure id _)) ?_
      intro step
      cases step with
      | done a => exact sim_pure id a
      | yield a =>
          cases a
          exact ih

private theorem appendEntry_stretch (s : NodeState) (self : NodeID)
    (content : EntryContent) (avoids : s.log.length + 1 <= p \/ p < s.log.length)
    : EffectSimulation p D (stretchNode p D)
        (appendEntry (Capabilities.record self) self s content)
        (appendEntry (Capabilities.record self) self (stretchNode p D s) content) := by
  have append (a : NodeState) (same : a.log = s.log) :
      EffectSimulation p D (stretchNode p D)
        (pure { a with log := a.log ++ [⟨a.currentTerm, content⟩] })
        (pure { (stretchNode p D a) with
          log := (stretchNode p D a).log ++ [⟨a.currentTerm, content⟩] }) := by
    let appended : List Entry := [⟨a.currentTerm, content⟩]
    have legal : a.log.length + appended.length <= p \/ p < a.log.length := by
      rw [same]
      exact avoids
    have eq : { (stretchNode p D a) with log := stretchLog p D a.log ++ appended } =
        stretchNode p D { a with log := a.log ++ appended } := by
      unfold stretchNode
      dsimp only
      rw [stretchLog_append _ _ legal]
    change EffectSimulation p D (stretchNode p D) (pure _) (pure
      { (stretchNode p D a) with log := stretchLog p D a.log ++ appended })
    rw [eq]
    exact sim_pure _ _
  unfold appendEntry
  dsimp only
  have signature : Not (s.log = []) -> Not ((stretchNode p D s).log = []) :=
    fun notEmpty => fun empty => notEmpty ((stretchLog_nil s.log).mp empty)
  have confirmations : content.metadata.retirementConfirmations
      ⊆ s.retirementCompletedNodes \ retiredCommittedNodes s.log ->
      content.metadata.retirementConfirmations ⊆
        (stretchNode p D s).retirementCompletedNodes \
          retiredCommittedNodes (stretchNode p D s).log := by
    rw [retirementCompletedNodes_stretch]
    change _ -> content.metadata.retirementConfirmations ⊆
      s.retirementCompletedNodes \ retiredCommittedNodes (stretchLog p D s.log)
    rw [retiredCommittedNodes_stretch]
    exact id
  -- The optional guards run before the configuration hook and share its continuation.
  generalize eq : content.metadata.configuration = config
  have hook (nodes : Finset NodeID) :
      EffectSimulation p D (stretchNode p D)
        (do
          guard (nodes.Nonempty /\
            nodes ≠ latestConfigurationMembers (configurationHistory s.log) /\
            nodes.Disjoint (removedNodes s.log))
          let peers := (nodes \ eligiblePeers s self).erase self
          let a := { s with sentIndex := fun peer => if peer ∈ peers then s.log.length else s.sentIndex peer }
          for peer in peers.sort do
            (Capabilities.record self).send (.appendEntriesRequest (makeAppendEntriesRequest a peer s.log.length)) peer
          pure { a with log := a.log ++ [⟨a.currentTerm, content⟩] })
        (do
          let t := stretchNode p D s
          guard (nodes.Nonempty /\
            nodes ≠ latestConfigurationMembers (configurationHistory t.log) /\
            nodes.Disjoint (removedNodes t.log))
          let peers := (nodes \ eligiblePeers t self).erase self
          let a := { t with sentIndex := fun peer => if peer ∈ peers then t.log.length else t.sentIndex peer }
          for peer in peers.sort do
            (Capabilities.record self).send (.appendEntriesRequest (makeAppendEntriesRequest a peer t.log.length)) peer
          pure { a with log := a.log ++ [⟨a.currentTerm, content⟩] }) := by
    dsimp only
    rw [eligiblePeers_stretch]
    let peers := (nodes \ eligiblePeers s self).erase self
    let a := { s with sentIndex := fun peer => if peer ∈ peers then s.log.length else s.sentIndex peer }
    have state : { (stretchNode p D s) with sentIndex := fun peer =>
      if peer ∈ peers then (stretchNode p D s).log.length else (stretchNode p D s).sentIndex peer } =
      stretchNode p D a := by
      have index : (fun peer => if peer ∈ peers then (stretchNode p D s).log.length else
          (stretchNode p D s).sentIndex peer) = (stretchNode p D a).sentIndex := by
        funext peer
        change (if peer ∈ peers then (stretchLog p D s.log).length else stretchIdx p D (s.sentIndex peer))
          = stretchIdx p D (if peer ∈ peers then s.log.length else s.sentIndex peer)
        rw [stretchLog_length]
        split <;> rfl
      rw [index]
      rfl
    have returned := congrArg (fun ns : NodeState =>
      { ns with log := ns.log ++ ([⟨ns.currentTerm, content⟩] : List Entry) }) state
    dsimp only at returned
    rw [state]
    rw [returned]
    refine sim_bind (sim_guard ?_) ?_
    · change _ -> nodes.Nonempty /\
        nodes ≠ latestConfigurationMembers (configurationHistory (stretchLog p D s.log)) /\
        nodes.Disjoint (removedNodes (stretchLog p D s.log))
      rw [configurationHistory_stretch, latestConfigurationMembers_stretch, removedNodes_stretch]
      exact id
    · intro _
      have len : (stretchNode p D s).log.length = stretchIdx p D s.log.length :=
        stretchLog_length _
      rw [len]
      refine sim_bind (sim_forIn peers.sort ?_) ?_
      · intro peer
        rw [makeAE_stretch]
        exact sim_send self peer (.appendEntriesRequest (makeAppendEntriesRequest a peer s.log.length))
      · intro _
        exact append a rfl
  by_cases sig : content.isSignature = true
  · rw [ite_eq_left sig, ite_eq_left sig]
    refine sim_bind (sim_guard signature) ?_
    intro _
    by_cases confirm : content.metadata.retirementConfirmations.Nonempty
    · rw [ite_eq_left confirm, ite_eq_left confirm]
      refine sim_bind (sim_guard confirmations) ?_
      intro _
      cases config with
      | none => exact append s rfl
      | some nodes => exact hook nodes
    · rw [ite_eq_right confirm, ite_eq_right confirm]
      cases config with
      | none => exact append s rfl
      | some nodes => exact hook nodes
  · rw [ite_eq_right sig, ite_eq_right sig]
    by_cases confirm : content.metadata.retirementConfirmations.Nonempty
    · rw [ite_eq_left confirm, ite_eq_left confirm]
      refine sim_bind (sim_guard confirmations) ?_
      intro _
      cases config with
      | none => exact append s rfl
      | some nodes => exact hook nodes
    · rw [ite_eq_right confirm, ite_eq_right confirm]
      cases config with
      | none => exact append s rfl
      | some nodes => exact hook nodes

private theorem effect_bind_ok {α β : Type} {a : NodeEffect α} {k : α -> NodeEffect β}
    {out next : NodeOutputs} {result : β} (ok : (a >>= k).run out = some (result, next))
    : exists value intermediate,
        a.run out = some (value, intermediate)
        /\ (k value).run intermediate = some (result, next) := by
  rw [StateT.run_bind] at ok
  obtain ⟨⟨value, intermediate⟩, first, rest⟩ := Option.bind_eq_some_iff.mp ok
  exact ⟨value, intermediate, first, rest⟩

private theorem appendEntry_log {s after : NodeState} {self : NodeID}
    {content : EntryContent} {out next : NodeOutputs}
    (ok
      : (appendEntry (Capabilities.record self) self s content).run out
        = some (after, next))
    : after.log = s.log ++ [⟨s.currentTerm, content⟩] := by
  unfold appendEntry at ok
  dsimp only at ok
  split at ok
  all_goals
    try (obtain ⟨_, _, _, ok⟩ := effect_bind_ok ok)
    split at ok
  all_goals
    try (obtain ⟨_, _, _, ok⟩ := effect_bind_ok ok)
    split at ok
  all_goals
    simp only [pure_bind] at ok
    repeat first | (obtain ⟨_, _, _, ok⟩ := effect_bind_ok ok)
    rw [StateT.run_pure] at ok
    change some (_, _) = some (after, next) at ok
    cases ok
    rfl

private theorem sendEntries_log {s after : NodeState} {self dest : NodeID} {idx : Nat}
    {out next : NodeOutputs}
    (ok
      : (sendEntries (Capabilities.record self) self s dest idx).run out
        = some (after, next))
    : after.log = s.log := by
  unfold sendEntries at ok
  dsimp only at ok
  obtain ⟨_, _, _, ok⟩ := effect_bind_ok ok
  obtain ⟨_, _, _, ok⟩ := effect_bind_ok ok
  rw [StateT.run_pure] at ok
  change some (_, _) = some (after, next) at ok
  cases ok
  rfl

private def flushes (self : NodeID) (s : NodeState) (entries : List (NodeID × Nat))
    : NodeEffect NodeState :=
  entries.foldlM
    (fun s (peer, idx) => sendEntries (Capabilities.record self) self s peer idx) s

private theorem flushes_log (self : NodeID) (entries : List (NodeID × Nat))
    {s after : NodeState} {out next : NodeOutputs}
    (ok : (flushes self s entries).run out = some (after, next))
    : after.log = s.log := by
  induction entries generalizing s out with
  | nil =>
      change some (s, out) = some (after, next) at ok
      cases ok
      rfl
  | cons head rest ih =>
      rcases head with ⟨peer, idx⟩
      have work : _ = some (after, next) := ok
      unfold flushes at work
      rw [List.foldlM_cons] at work
      obtain ⟨mid, midOut, sent, tail⟩ := effect_bind_ok work
      exact (ih tail).trans (sendEntries_log sent)

private def stretchFlush (p D : Nat) : NodeID × Nat -> NodeID × Nat :=
  fun (peer, idx) => (peer, stretchIdx p D idx)

private def stretchAppend (p D : Nat) (entry : AppendEntryInput) : AppendEntryInput :=
  { entry with flushes := entry.flushes.map (stretchFlush p D) }

private theorem flushes_stretch (self : NodeID) (s : NodeState)
    (entries : List (NodeID × Nat))
    : EffectSimulation p D (stretchNode p D) (flushes self s entries)
        (flushes self (stretchNode p D s) (entries.map (stretchFlush p D))) := by
  unfold flushes
  apply sim_foldlM
  rintro ns ⟨peer, idx⟩ _
  exact sendEntries_stretch ns self peer idx

private def appendFold (self : NodeID) (s : NodeState) (entries : List AppendEntryInput)
    : NodeEffect NodeState :=
  entries.foldlM
    (fun s entry => do
      let s ← appendEntry (Capabilities.record self) self s entry.content
      flushes self s entry.flushes)
    s

private theorem appendFold_stretch (self : NodeID) (s : NodeState)
    (entries : List AppendEntryInput)
    (avoids : s.log.length + entries.length <= p \/ p < s.log.length)
    : EffectSimulation p D (stretchNode p D) (appendFold self s entries)
        (appendFold self (stretchNode p D s) (entries.map (stretchAppend p D))) := by
  induction entries generalizing s with
  | nil => exact sim_pure _ _
  | cons head rest ih =>
      intro out after next ok
      simp only [appendFold, List.map_cons, List.foldlM_cons] at ok ⊢
      obtain ⟨flushed, outputs, first, tail⟩ := effect_bind_ok ok
      obtain ⟨appended, appendOut, appendOk, flushOk⟩ := effect_bind_ok first
      have safe : s.log.length + 1 <= p \/ p < s.log.length := by
        simp only [List.length_cons] at avoids
        omega
      have stretchedAppend := appendEntry_stretch (p := p) (D := D) s self head.content safe
        _ _ _ appendOk
      have stretchedFlush := flushes_stretch (p := p) (D := D) self appended head.flushes
        _ _ _ flushOk
      have len : flushed.log.length = s.log.length + 1 := by
        rw [flushes_log _ _ flushOk, appendEntry_log appendOk]
        simp
      have tailSafe : flushed.log.length + rest.length <= p \/ p < flushed.log.length := by
        simp only [List.length_cons] at avoids
        omega
      have stretchedTail := ih flushed tailSafe _ _ _ tail
      simp only [StateT.run_bind, stretchAppend]
      rw [stretchedAppend]
      change ((flushes self (stretchNode p D appended) (head.flushes.map (stretchFlush p D))).run
        (stretchOutputs p D appendOut) >>= _) = _
      rw [stretchedFlush]
      exact stretchedTail

private theorem appendBatch_stretch (s : NodeState) (self : NodeID)
    (entries : List AppendEntryInput)
    (avoids : s.log.length + entries.length <= p \/ p < s.log.length)
    : EffectSimulation p D (stretchNode p D)
        (appendBatch (Capabilities.record self) self s entries)
        (appendBatch (Capabilities.record self) self (stretchNode p D s)
          (entries.map (stretchAppend p D))) := by
  unfold appendBatch
  refine sim_bind (sim_guard ?_) ?_
  · rintro ⟨primary, notRetired, nonempty⟩
    exact ⟨primary, fun retired => notRetired (show (s.retirement self).phase = _ from
      (phase_stretch s self).symm ▸ retired),
      fun empty => nonempty (List.map_eq_nil_iff.mp empty)⟩
  · intro _
    exact sim_bind (appendFold_stretch self s entries avoids) (fun ns => advanceCommit_stretch ns self)

private theorem updateTerm_stretch (s : NodeState) (term : Nat)
    : updateTerm (stretchNode p D s) term = stretchNode p D (updateTerm s term) := by
  unfold updateTerm
  change (if s.currentTerm < term then _ else _) = _
  split <;> rfl

private theorem observeTerm_stretch (s : NodeState) (message : Message)
    : observeTerm (stretchNode p D s) (stretchMessage p D message)
      = stretchNode p D (observeTerm s message) := by
  cases message with
  | appendEntriesResponse response =>
      by_cases role : s.role = .primary
      · simpa only [stretchMessage, observeTerm, show (stretchNode p D s).role = s.role from rfl,
          role, ite_true] using updateTerm_stretch (p := p) (D := D) s response.term
      · simp only [stretchMessage, observeTerm, show (stretchNode p D s).role = s.role from rfl,
          role, ite_false]
  | appendEntriesRequest r => exact updateTerm_stretch s r.term
  | requestVoteRequest r => exact updateTerm_stretch s r.term
  | requestPreVoteRequest r => exact updateTerm_stretch s r.term
  | requestVoteResponse r => exact updateTerm_stretch s r.term
  | requestPreVoteResponse r => exact updateTerm_stretch s r.term
  | proposeRequestVoteRequest _ => rfl

private theorem initAsBackup_stretch (s : NodeState) (entries : List Entry)
    : EffectSimulation p D (stretchNode p D) (initAsBackup s entries)
        (initAsBackup (stretchNode p D s) (stretchLog p D entries)) := by
  unfold initAsBackup
  refine sim_bind (sim_guard ?_) ?_
  · rintro ⟨⟨role, term, log, commit⟩, empty | signature⟩
    · refine ⟨⟨role, term, (stretchLog_nil s.log).mpr log, ?_⟩,
        .inl ((stretchLog_nil entries).mpr empty)⟩
      change stretchIdx p D s.commitIndex = 0
      rw [commit, idx_zero]
    · refine ⟨⟨role, term, (stretchLog_nil s.log).mpr log, ?_⟩, .inr ?_⟩
      · change stretchIdx p D s.commitIndex = 0
        rw [commit, idx_zero]
      · rw [stretchLog_length, stretchSignatureAt]
        exact signature
  · intro _
    rw [stretchLog_length, stretchTermAt]
    exact sim_pure _ _

private theorem primaryState_stretch (s : NodeState)
    : primaryState (stretchNode p D s) = stretchNode p D (primaryState s) := by
  unfold primaryState
  have pos : 0 < (stretchNode p D s).commitIndex ↔ 0 < s.commitIndex := by
    change (stretchIdx p D 0 < stretchIdx p D s.commitIndex) ↔ _
    exact idx_lt
  simp only [pos, stretchLastCommittable]
  by_cases h : s.commitIndex > 0
  · rw [ite_eq_left h, ite_eq_left h]
    simp only [stretchNode, stretchLog_take, stretchLog_length, idx_zero]
  · rw [ite_eq_right h, ite_eq_right h]
    simp only [stretchNode, stretchLog_length, idx_zero]

private theorem becomePrimary_stretch (s : NodeState) (self : NodeID)
    : EffectSimulation p D (stretchNode p D)
        (becomePrimary (Capabilities.record self) self s)
        (becomePrimary (Capabilities.record self) self (stretchNode p D s)) := by
  unfold becomePrimary
  dsimp only
  rw [primaryState_stretch]
  refine sim_bind (advanceCommit_stretch _ self) ?_
  intro elected
  rw [eligiblePeers_stretch]
  refine sim_bind (sim_forIn _ ?_) ?_
  · intro peer
    have len : (stretchNode p D elected).log.length = stretchIdx p D elected.log.length :=
      stretchLog_length elected.log
    rw [len, makeAE_stretch]
    exact sim_send self peer (.appendEntriesRequest (makeAppendEntriesRequest elected peer elected.log.length))
  · intro _
    exact sim_pure _ _

private theorem quorum_stretch (s : NodeState) (voters : Finset NodeID)
    : hasQuorum (stretchNode p D s).activeConfigurations voters
      ↔ hasQuorum s.activeConfigurations voters := by
  change hasQuorum (activeConfigurations (stretchLog p D s.log) (stretchIdx p D s.commitIndex)) voters ↔ _
  rw [activeConfigurations_stretch, hasQuorum_stretch]
  rfl

private theorem electIfQuorum_stretch (s : NodeState) (self : NodeID)
    : EffectSimulation p D (stretchNode p D)
        (electIfQuorum (Capabilities.record self) self s)
        (electIfQuorum (Capabilities.record self) self (stretchNode p D s)) := by
  unfold electIfQuorum
  have same : ((stretchNode p D s).role = .candidate
      /\ hasQuorum (stretchNode p D s).activeConfigurations (stretchNode p D s).votesGranted
      /\ ¬(stretchNode p D s).isRetiredCommitted self) ↔
      (s.role = .candidate /\ hasQuorum s.activeConfigurations s.votesGranted
        /\ ¬s.isRetiredCommitted self) := by
    change (s.role = .candidate /\ hasQuorum (stretchNode p D s).activeConfigurations s.votesGranted
      /\ ¬(stretchNode p D s).isRetiredCommitted self) ↔ _
    simp only [quorum_stretch, NodeState.isRetiredCommitted, phase_stretch]
  simp only [same]
  split
  · exact becomePrimary_stretch s self
  · exact sim_pure _ _

private theorem request_stretch (s : NodeState)
    : makeRequestVoteRequest (stretchNode p D s)
      = {
        makeRequestVoteRequest s with
          lastCommittableIndex :=
            stretchIdx p D (makeRequestVoteRequest s).lastCommittableIndex
      } := by
  simp only [makeRequestVoteRequest, lastCommittableTerm, stretchLastCommittable]
  change RequestVoteRequest.mk s.currentTerm
    (termAt (stretchLog p D s.log) (stretchIdx p D (lastCommittableIndex s))) _ = _
  rw [stretchTermAt]

private theorem broadcast_stretch (s : NodeState) (self : NodeID) (message : Message)
    : EffectSimulation p D id
        (broadcastToOthers (Capabilities.record self) self s message)
        (broadcastToOthers (Capabilities.record self) self (stretchNode p D s)
          (stretchMessage p D message)) := by
  unfold broadcastToOthers
  rw [activeMembers_stretch]
  exact sim_bind (sim_forIn _ (fun peer => sim_send self peer message))
    (fun _ => sim_pure id ())

private theorem becomeCandidate_stretch (s : NodeState) (self : NodeID)
    : EffectSimulation p D (stretchNode p D)
        (becomeCandidate (Capabilities.record self) s self)
        (becomeCandidate (Capabilities.record self) (stretchNode p D s) self) := by
  let candidate : NodeState := { s with
    role := .candidate
    currentTerm := s.currentTerm + 1
    votedFor := some self
    primaryKnown := false
    votesGranted := {self}
    preVotesGranted := ∅ }
  unfold becomeCandidate
  change EffectSimulation p D (stretchNode p D)
    (do
      let elected ← electIfQuorum (Capabilities.record self) self candidate
      broadcastToOthers (Capabilities.record self) self candidate
        (.requestVoteRequest (makeRequestVoteRequest candidate))
      pure elected)
    (do
      let elected ← electIfQuorum (Capabilities.record self) self (stretchNode p D candidate)
      broadcastToOthers (Capabilities.record self) self (stretchNode p D candidate)
        (.requestVoteRequest (makeRequestVoteRequest (stretchNode p D candidate)))
      pure elected)
  rw [request_stretch]
  refine sim_bind (electIfQuorum_stretch candidate self) ?_
  intro mid
  refine sim_bind (broadcast_stretch candidate self (.requestVoteRequest (makeRequestVoteRequest candidate))) ?_
  intro _
  exact sim_pure _ _

private theorem becomePreVoteCandidate_stretch (s : NodeState) (self : NodeID)
    : EffectSimulation p D (stretchNode p D)
        (becomePreVoteCandidate (Capabilities.record self) s self)
        (becomePreVoteCandidate (Capabilities.record self) (stretchNode p D s) self) := by
  let candidate : NodeState := { s with role := .preVoteCandidate, primaryKnown := false, preVotesGranted := {self} }
  unfold becomePreVoteCandidate
  change EffectSimulation p D (stretchNode p D)
    (if hasQuorum candidate.activeConfigurations candidate.preVotesGranted then _ else _)
    (if hasQuorum (stretchNode p D candidate).activeConfigurations candidate.preVotesGranted then
      becomeCandidate (Capabilities.record self) (stretchNode p D candidate) self
    else do
      broadcastToOthers (Capabilities.record self) self (stretchNode p D candidate)
        (.requestPreVoteRequest (makeRequestVoteRequest (stretchNode p D candidate)))
      pure (stretchNode p D candidate))
  rw [request_stretch]
  simp only [quorum_stretch]
  split
  · exact becomeCandidate_stretch candidate self
  · refine sim_bind (broadcast_stretch candidate self
      (.requestPreVoteRequest (makeRequestVoteRequest candidate))) ?_
    intro _
    exact sim_pure _ _

private theorem election_stretch (s : NodeState) (self : NodeID)
    : canStartElection (stretchNode p D s) self ↔ canStartElection s self := by
  have signed : configurationMembers (stretchNode p D s).signedActiveConfigurations =
      configurationMembers s.signedActiveConfigurations := by
    change configurationMembers ((activeConfigurations (stretchLog p D s.log) (stretchIdx p D s.commitIndex)).filter
      (·.index <= maxCommittableIndex (stretchLog p D s.log))) = _
    rw [stretchMaxCommittable, activeConfigurations_stretch, filterIdx_configs,
      configurationMembers_stretch]
    rfl
  unfold canStartElection
  simp only [signed, retirementCompletedNodes_stretch, NodeState.isRetiredCommitted, phase_stretch]
  rfl

private theorem startElection_stretch (s : NodeState) (self : NodeID)
    : EffectSimulation p D (stretchNode p D)
        (startElection (Capabilities.record self) s self)
        (startElection (Capabilities.record self) (stretchNode p D s) self) := by
  unfold startElection
  exact sim_bind (sim_guard (election_stretch s self).mpr)
    (fun _ => becomePreVoteCandidate_stretch s self)

private theorem checkQuorum_stretch (s : NodeState) (self : NodeID)
    : EffectSimulation p D (stretchNode p D) (checkQuorum s self)
        (checkQuorum (stretchNode p D s) self) := by
  unfold checkQuorum
  rw [activeMembers_stretch]
  exact sim_bind (sim_guard (fun h => h)) (fun _ => sim_pure _ _)

private def stretchVote (p D : Nat) (r : RequestVoteRequest) :=
  { r with lastCommittableIndex := stretchIdx p D r.lastCommittableIndex }

private theorem voteLogUpToDate_stretch (s : NodeState) (r : RequestVoteRequest)
    : voteLogUpToDate (stretchNode p D s) (stretchVote p D r) ↔ voteLogUpToDate s r := by
  have term : maxCommittableTerm (stretchNode p D s).log = maxCommittableTerm s.log := by
    change termAt (stretchLog p D s.log) (maxCommittableIndex (stretchLog p D s.log)) = _
    rw [stretchMaxCommittable, stretchTermAt]
    rfl
  unfold voteLogUpToDate CCF.TxID.le
  rw [term]
  change (maxCommittableTerm s.log < r.lastCommittableTerm \/
    maxCommittableTerm s.log = r.lastCommittableTerm /\
      maxCommittableIndex (stretchLog p D s.log) <= stretchIdx p D r.lastCommittableIndex) ↔ _
  simp only [stretchMaxCommittable, idx_le]

private theorem voteRequest_stretch (s : NodeState) (self source : NodeID)
    (r : RequestVoteRequest)
    : EffectSimulation p D (stretchNode p D)
        (handleRequestVoteRequest (Capabilities.record self) s source r)
        (handleRequestVoteRequest (Capabilities.record self) (stretchNode p D s) source
          (stretchVote p D r)) := by
  unfold handleRequestVoteRequest
  dsimp only
  have granted :
      decide ((stretchVote p D r).term = (stretchNode p D s).currentTerm
        /\ voteLogUpToDate (stretchNode p D s) (stretchVote p D r)
        /\ !(stretchNode p D s).primaryKnown /\ ((stretchNode p D s).votedFor = none
          \/ (stretchNode p D s).votedFor = some source)) =
      decide (r.term = s.currentTerm /\ voteLogUpToDate s r /\ !s.primaryKnown
        /\ (s.votedFor = none \/ s.votedFor = some source)) := by
    apply Bool.eq_iff_iff.mpr
    simp only [decide_eq_true_eq, voteLogUpToDate_stretch]
    rfl
  rw [granted]
  refine sim_bind (sim_send self source (.requestVoteResponse _)) ?_
  intro _
  split <;> exact sim_pure _ _

private theorem preVoteRequest_stretch (s : NodeState) (self source : NodeID)
    (r : RequestVoteRequest)
    : EffectSimulation p D (stretchNode p D)
        (handleRequestPreVoteRequest (Capabilities.record self) s source r)
        (handleRequestPreVoteRequest (Capabilities.record self) (stretchNode p D s) source
          (stretchVote p D r)) := by
  unfold handleRequestPreVoteRequest
  dsimp only
  have granted : decide ((stretchVote p D r).term = (stretchNode p D s).currentTerm
      /\ voteLogUpToDate (stretchNode p D s) (stretchVote p D r)) =
    decide (r.term = s.currentTerm /\ voteLogUpToDate s r) := by
      apply Bool.eq_iff_iff.mpr
      simp only [decide_eq_true_eq, voteLogUpToDate_stretch]
      rfl
  rw [granted]
  exact sim_bind (sim_send self source (.requestPreVoteResponse _))
    (fun _ => sim_pure _ _)

private theorem voteResponse_stretch (s : NodeState) (self source : NodeID)
    (r : RequestVoteResponse)
    : EffectSimulation p D (stretchNode p D)
        (handleRequestVoteResponse (Capabilities.record self) self s source r)
        (handleRequestVoteResponse (Capabilities.record self) self (stretchNode p D s)
          source r) := by
  unfold handleRequestVoteResponse
  change EffectSimulation p D (stretchNode p D)
    (if s.role = .candidate /\ r.term = s.currentTerm /\ r.voteGranted then _ else _)
    (if s.role = .candidate /\ r.term = s.currentTerm /\ r.voteGranted then _ else _)
  split
  · exact electIfQuorum_stretch {s with votesGranted := insert source s.votesGranted} self
  · exact sim_pure _ _

private theorem preVoteResponse_stretch (s : NodeState) (self source : NodeID)
    (r : RequestVoteResponse)
    : EffectSimulation p D (stretchNode p D)
        (handleRequestPreVoteResponse (Capabilities.record self) self s source r)
        (handleRequestPreVoteResponse (Capabilities.record self) self (stretchNode p D s)
          source r) := by
  let voted := { s with preVotesGranted := insert source s.preVotesGranted }
  unfold handleRequestPreVoteResponse
  change EffectSimulation p D (stretchNode p D)
    (if s.role = .preVoteCandidate /\ r.term = s.currentTerm /\ r.voteGranted then
      if hasQuorum voted.activeConfigurations voted.preVotesGranted then
        becomeCandidate (Capabilities.record self) voted self
      else pure voted
    else pure s)
    (if s.role = .preVoteCandidate /\ r.term = s.currentTerm /\ r.voteGranted then
      if hasQuorum (stretchNode p D voted).activeConfigurations voted.preVotesGranted then
        becomeCandidate (Capabilities.record self) (stretchNode p D voted) self
      else pure (stretchNode p D voted)
    else pure (stretchNode p D s))
  simp only [quorum_stretch]
  split
  · split
    · exact becomeCandidate_stretch voted self
    · exact sim_pure _ _
  · exact sim_pure _ _

private theorem propose_stretch (s : NodeState) (self : NodeID) (term : Nat)
    : EffectSimulation p D (stretchNode p D)
        (handleProposeRequestVoteRequest (Capabilities.record self) s self term)
        (handleProposeRequestVoteRequest (Capabilities.record self) (stretchNode p D s)
          self term) := by
  unfold handleProposeRequestVoteRequest
  change EffectSimulation p D (stretchNode p D) _
    (if term = s.currentTerm /\ canStartElection (stretchNode p D s) self then _ else _)
  simp only [election_stretch]
  split
  · exact becomeCandidate_stretch s self
  · exact sim_pure _ _

private theorem termAt_gap (log : List Entry) {i : Nat} (lo : p < i) (hi : i <= p + D)
    : termAt (stretchLog p D log) i = termAt log (p + 1) := by
  unfold termAt
  rw [stretchLog_gap log lo hi]
  by_cases long : p < log.length
  · rw [ite_eq_left long]
    rfl
  · rw [ite_eq_right long, entryAt?, ite_eq_right (by omega : p + 1 ≠ 0),
      Nat.add_sub_cancel, List.getElem?_eq_none_iff.mpr (by omega)]

private theorem max_dominates_fold (xs : List Nat) (f : Nat -> Nat -> Nat) (limit : Nat)
    (small : forall a x, x ∈ xs -> max (f a x) limit = max a limit) (start : Nat)
    : max (xs.foldl f start) limit = max start limit := by
  induction xs generalizing start with
  | nil => rfl
  | cons x xs ih =>
      rw [List.foldl_cons, ih (fun a y mem => small a y (List.mem_cons_of_mem _ mem)),
        small _ _ List.mem_cons_self]

private theorem findHighestMatch_stretch (log : List Entry) (idx term : Nat)
    : findHighestPossibleMatch (stretchLog p D log) (stretchIdx p D idx) term
      = stretchIdx p D (findHighestPossibleMatch log idx term) := by
  let step (entries : List Entry) (best i : Nat) :=
    if i > 0 /\ termAt entries i <= term then max best i else best
  unfold findHighestPossibleMatch
  rw [stretchLog_length, ← idx_min]
  change (List.range (stretchIdx p D (min idx log.length) + 1)).foldl
      (step (stretchLog p D log)) (stretchIdx p D 0) = _
  apply foldl_stretch_range_blocks
  · intro best i
    change (if stretchIdx p D 0 < stretchIdx p D i /\ termAt (stretchLog p D log)
      (stretchIdx p D i) <= term then _ else _) = _
    simp only [idx_lt, stretchTermAt]
    split
    · rw [idx_max]
    · rfl
  · intro best
    let tail := List.range' (p + 1) D
    let upper := stretchIdx p D (p + 1)
    have bounds {i : Nat} (mem : i ∈ tail) : p < i /\ i <= p + D := by
      obtain ⟨j, below, eq⟩ := List.mem_range'.mp mem
      simp only [Nat.one_mul] at eq
      omega
    have upperValue : upper = p + 1 + D := by
      simp [upper, stretchIdx, show ¬p + 1 <= p by omega]
    have termUpper : termAt (stretchLog p D log) upper = termAt log (p + 1) :=
      stretchTermAt _ _
    by_cases accept : termAt log (p + 1) <= term
    · have h : max (tail.foldl (step (stretchLog p D log)) (stretchIdx p D best)) upper =
          max (stretchIdx p D best) upper := by
        apply max_dominates_fold
        intro a i mem
        have hi : i <= upper := by have := (bounds mem).2; omega
        unfold step
        split
        · rw [Nat.max_assoc, Nat.max_eq_right hi]
        · rfl
      change step (stretchLog p D log) _ upper = stretchIdx p D (step log best (p + 1))
      simp only [step, termUpper, accept, and_true, show 0 < upper by omega,
        show 0 < p + 1 by omega, ite_true]
      rw [h, idx_max]
    · have skip : tail.foldl (step (stretchLog p D log)) (stretchIdx p D best) =
          stretchIdx p D best := by
        apply foldl_skip
        intro i mem
        simp only [step, termAt_gap log (bounds mem).1 (bounds mem).2, accept,
          and_false, ite_false]
      change step (stretchLog p D log) _ upper = stretchIdx p D (step log best (p + 1))
      simp only [step, termUpper, accept, and_false, ite_false]
      exact skip

private theorem appendResponse_stretch (s : NodeState) (self source : NodeID)
    (r : AppendEntriesResponse)
    : EffectSimulation p D (stretchNode p D)
        (handleAppendEntriesResponse (Capabilities.record self) self s source r)
        (handleAppendEntriesResponse (Capabilities.record self) self (stretchNode p D s)
          source { r with lastLogIndex := stretchIdx p D r.lastLogIndex }) := by
  unfold handleAppendEntriesResponse
  dsimp only
  have role : (stretchNode p D s).role = s.role := rfl
  rw [role]
  split
  · exact sim_pure _ _
  · split
    · have term : (stretchNode p D s).currentTerm = s.currentTerm := rfl
      rw [term]
      split
      · let a := { s with matchIndex :=
          CCF.Function.update s.matchIndex source (max (s.matchIndex source) r.lastLogIndex) }
        have update : CCF.Function.update (stretchNode p D s).matchIndex source
            (max ((stretchNode p D s).matchIndex source) (stretchIdx p D r.lastLogIndex)) =
            (stretchNode p D a).matchIndex := by
          change CCF.Function.update (fun peer => stretchIdx p D (s.matchIndex peer)) source
            (max (stretchIdx p D (s.matchIndex source)) (stretchIdx p D r.lastLogIndex)) = _
          rw [← idx_max, updateIndex_stretch]
          rfl
        rw [update]
        exact advanceCommit_stretch a self
      · exact sim_pure _ _
    · have matchIdx := findHighestMatch_stretch (p := p) (D := D) s.log r.lastLogIndex r.term
      change EffectSimulation p D (stretchNode p D) _ (pure { (stretchNode p D s) with
        sentIndex := CCF.Function.update (fun peer => stretchIdx p D (s.sentIndex peer)) source
          (max (min (findHighestPossibleMatch (stretchLog p D s.log) (stretchIdx p D r.lastLogIndex) r.term)
            (stretchIdx p D (s.sentIndex source))) (stretchIdx p D (s.matchIndex source))) })
      rw [matchIdx, ← idx_min, ← idx_max, updateIndex_stretch]
      exact sim_pure _ _

end LocalStep

section AppendEntries

variable {p D : Nat}

open CCF (Capabilities)

private theorem stretchLog_cons (q D : Nat) (head : Entry) (tail : List Entry)
    : stretchLog (q + 1) D (head :: tail) = head :: stretchLog q D tail := by
  simp only [stretchLog_eq, List.take_succ_cons, List.drop_succ_cons, List.cons_append]

-- Compare truncation lengths, not conflict positions: a conflict at the seam
-- successor moves to the first filler, but both roll back to the same prefix.
private def conflictTrim (start : Nat) : List (Entry × Entry) -> Option Nat
  | [] => none
  | (x, y) :: rest =>
      if x.term = y.term then conflictTrim (start + 1) rest else some start

private theorem conflictTrim_offset (start offset : Nat) (pairs : List (Entry × Entry))
    : conflictTrim (start + offset) pairs
      = (conflictTrim start pairs).map (· + offset) := by
  induction pairs generalizing start with
  | nil => rfl
  | cons pair pairs ih =>
      rcases pair with ⟨x, y⟩
      simp only [conflictTrim]
      split
      · rw [show start + offset + 1 = start + 1 + offset by omega, ih]
      · rfl

private theorem conflictTrim_ge {start i : Nat} {pairs : List (Entry × Entry)}
    (eq : conflictTrim start pairs = some i)
    : start <= i := by
  induction pairs generalizing start with
  | nil => cases eq
  | cons pair pairs ih =>
      rcases pair with ⟨x, y⟩
      simp only [conflictTrim] at eq
      split at eq
      · have := ih eq
        omega
      · cases eq
        omega

private theorem conflictTrim_zipIdx (start : Nat) (pairs : List (Entry × Entry))
    : ((pairs.zipIdx (start + 1)).find? (fun ((x, y), _) => x.term != y.term)).map
        (fun (_, i) => i - 1)
      = conflictTrim start pairs := by
  induction pairs generalizing start with
  | nil => rfl
  | cons pair pairs ih =>
      rcases pair with ⟨x, y⟩
      by_cases eq : x.term = y.term
      · simpa [List.zipIdx_cons, conflictTrim, bne, eq] using ih (start + 1)
      · simp [List.zipIdx_cons, conflictTrim, bne, eq]

private theorem zip_replicate (D : Nat) (x y : Entry)
    : (List.replicate D x).zip (List.replicate D y) = List.replicate D (x, y) := by
  induction D with
  | zero => rfl
  | succ D ih => simp only [List.replicate_succ, List.zip_cons_cons, ih]

private theorem conflictTrim_skip (start n : Nat) (x y : Entry) (same : x.term = y.term)
    (rest : List (Entry × Entry))
    : conflictTrim start (List.replicate n (x, y) ++ rest)
      = conflictTrim (start + n) rest := by
  induction n generalizing start with
  | zero => simp
  | succ n ih =>
      simp only [List.replicate_succ, List.cons_append, conflictTrim, same, ite_true]
      rw [ih, show start + 1 + n = start + (n + 1) by omega]

private theorem conflictTrim_stretch (start q : Nat) (xs ys : List Entry)
    : conflictTrim start ((stretchLog q D xs).zip (stretchLog q D ys))
      = (conflictTrim start (xs.zip ys)).map (stretchIdx (start + q) D) := by
  induction q generalizing start xs ys with
  | zero =>
      cases xs with
      | nil => simp [stretchLog, conflictTrim]
      | cons x xs =>
          cases ys with
          | nil => simp [stretchLog, conflictTrim]
          | cons y ys =>
              simp only [stretchLog_eq, List.take_zero, List.drop_zero, List.nil_append, pad,
                Nat.add_zero]
              rw [List.zip_append (by simp), zip_replicate]
              by_cases eq : x.term = y.term
              · have fill : (stretchFiller x.term).term = (stretchFiller y.term).term := eq
                rw [conflictTrim_skip _ _ _ _ fill]
                simp only [List.zip_cons_cons, conflictTrim, eq, ite_true]
                rw [show start + D + 1 = start + 1 + D by omega, conflictTrim_offset]
                cases h : conflictTrim (start + 1) (xs.zip ys) with
                | none => rfl
                | some i =>
                    have ge := conflictTrim_ge h
                    simp [stretchIdx, show ¬i <= start by omega]
              · cases D with
                | zero => simp [conflictTrim, eq, stretchIdx]
                | succ D =>
                    simp [List.replicate_succ, conflictTrim, stretchFiller, eq, stretchIdx]
  | succ q ih =>
      cases xs with
      | nil => simp [stretchLog, conflictTrim]
      | cons x xs =>
          cases ys with
          | nil => simp [stretchLog, conflictTrim]
          | cons y ys =>
              simp only [stretchLog_cons, List.zip_cons_cons, conflictTrim]
              by_cases eq : x.term = y.term
              · rw [ite_eq_left eq, ite_eq_left eq, ih, show start + 1 + q = start + (q + 1) by omega]
              · simp [eq, stretchIdx]

private def requestClip (s : NodeState) (r : AppendEntriesRequest) : Option Nat :=
  (firstTermConflictIndex s r).map (· - 1)

private theorem requestClip_eq (s : NodeState) (r : AppendEntriesRequest)
    : requestClip s r
      = conflictTrim r.prevLogIndex ((s.log.drop r.prevLogIndex).zip r.entries) := by
  unfold requestClip firstTermConflictIndex
  rw [Option.map_map]
  exact conflictTrim_zipIdx _ _

private theorem requestClip_stretch (s : NodeState) (r : AppendEntriesRequest)
    : requestClip (stretchNode p D s) (stretchAE p D r)
      = (requestClip s r).map (stretchIdx p D) := by
  rw [requestClip_eq, requestClip_eq]
  have prev : (stretchAE p D r).prevLogIndex = stretchIdx p D r.prevLogIndex := rfl
  rw [prev, stretchAE_entries]
  change conflictTrim (stretchIdx p D r.prevLogIndex) (((stretchLog p D s.log).drop
    (stretchIdx p D r.prevLogIndex)).zip _) = _
  rw [stretchLog_drop]
  by_cases low : r.prevLogIndex <= p
  · rw [ite_eq_left low, ite_eq_left low, stretchIdx, ite_eq_left low, conflictTrim_stretch,
      Nat.add_sub_of_le low]
  · rw [ite_eq_right low, ite_eq_right low, stretchIdx, ite_eq_right low, conflictTrim_offset]
    cases eq
          : conflictTrim r.prevLogIndex ((s.log.drop r.prevLogIndex).zip r.entries) with
    | none => rfl
    | some i =>
        have ge := conflictTrim_ge eq
        simp [stretchIdx, show ¬i <= p by omega]

private def cleanConflict (s : NodeState) (clip : Option Nat) : NodeState :=
  match clip with
  | none => s
  | some i => { s with log := s.log.take i, isNewFollower := false }

private theorem cleanConflict_stretch (s : NodeState) (clip : Option Nat)
    : cleanConflict (stretchNode p D s) (clip.map (stretchIdx p D))
      = stretchNode p D (cleanConflict s clip) := by
  cases clip with
  | none => rfl
  | some i => simp only [Option.map_some, cleanConflict, stretchNode, stretchLog_take]

private theorem cleanConflict_bound (s : NodeState) (r : AppendEntriesRequest)
    (bound : r.prevLogIndex <= s.log.length)
    : r.prevLogIndex <= (cleanConflict s (requestClip s r)).log.length := by
  rw [requestClip_eq]
  cases eq : conflictTrim r.prevLogIndex ((s.log.drop r.prevLogIndex).zip r.entries) with
  | none => exact bound
  | some i =>
      have ge := conflictTrim_ge eq
      simp only [cleanConflict, List.length_take]
      omega

private def appendFromPrimary (s : NodeState) (entry : Entry) : NodeState :=
  { s with log := s.log ++ [entry] }

private def commitFromPrimary (self : NodeID) (limit : Nat) (s : NodeState) : NodeState :=
  s.recordCommit self (max s.commitIndex (maxCommittableIndexUpTo s.log limit))

private theorem commitFromPrimary_stretch (self : NodeID) (limit : Nat) (s : NodeState)
    : commitFromPrimary self (stretchIdx p D limit) (stretchNode p D s)
      = stretchNode p D (commitFromPrimary self limit s) := by
  unfold commitFromPrimary
  have log : (stretchNode p D s).log = stretchLog p D s.log := rfl
  have commit : (stretchNode p D s).commitIndex = stretchIdx p D s.commitIndex := rfl
  rw [log, commit, maxCommittableUpTo_stretch, ← idx_max, recordCommit_stretch]

private def appendPrimaryStep (self : NodeID) (limit : Nat) (s : NodeState)
    (entry : Entry)
    : NodeState :=
  let s := appendFromPrimary s entry
  if entry.content.isSignature then commitFromPrimary self limit s else s

private theorem appendPrimaryStep_len (self : NodeID) (limit : Nat) (s : NodeState)
    (entry : Entry)
    : (appendPrimaryStep self limit s entry).log.length = s.log.length + 1 := by
  unfold appendPrimaryStep
  dsimp only
  split <;> simp [commitFromPrimary, appendFromPrimary]

private theorem appendPrimaryStep_stretch (self : NodeID) (limit : Nat) (s : NodeState)
    (entry : Entry) (avoids : s.log.length + 1 <= p \/ p < s.log.length)
    : appendPrimaryStep self (stretchIdx p D limit) (stretchNode p D s) entry
      = stretchNode p D (appendPrimaryStep self limit s entry) := by
  have log : appendFromPrimary (stretchNode p D s) entry =
      stretchNode p D (appendFromPrimary s entry) := by
    unfold appendFromPrimary
    have eq := stretchLog_append (p := p) (D := D) s.log [entry] avoids
    unfold stretchNode
    dsimp only
    rw [eq]
  simp only [appendPrimaryStep, log]
  split
  · exact commitFromPrimary_stretch _ _ _
  · rfl

private theorem fold_fillers (self : NodeID) (limit : Nat) (s : NodeState) (D term : Nat)
    : (List.replicate D (stretchFiller term)).foldl (appendPrimaryStep self limit) s
      = { s with log := s.log ++ List.replicate D (stretchFiller term) } := by
  induction D generalizing s with
  | zero =>
      simp only [List.replicate_zero, List.foldl_nil, List.append_nil]
  | succ D ih =>
      rw [List.replicate_succ, List.foldl_cons, ih]
      change { s with log := (s.log ++ [stretchFiller term]) ++ List.replicate D (stretchFiller term) } =
        { s with log := s.log ++ stretchFiller term :: List.replicate D (stretchFiller term) }
      simp only [List.append_assoc, List.singleton_append]

private theorem appendPrimaryStep_cross (self : NodeID) (limit : Nat) (s : NodeState)
    (entry : Entry) (seam : s.log.length = p)
    : (List.replicate D (stretchFiller entry.term) ++ [entry]).foldl
        (appendPrimaryStep self (stretchIdx p D limit)) (stretchNode p D s)
      = stretchNode p D (appendPrimaryStep self limit s entry) := by
  have beforeLog : stretchLog p D s.log = s.log := by simp [stretchLog, seam]
  have afterLog : stretchLog p D (s.log ++ [entry]) =
      (s.log ++ List.replicate D (stretchFiller entry.term)) ++ [entry] := by
    rw [stretchLog_eq, List.take_append_of_le_length (by omega), List.drop_append,
      List.take_of_length_le (by omega), List.drop_eq_nil_of_le (by omega),
      List.nil_append, show p - s.log.length = 0 by omega, List.drop_zero]
    simp [pad, List.append_assoc]
  have sameAppend :
      appendFromPrimary { (stretchNode p D s) with
        log := (stretchNode p D s).log ++ List.replicate D (stretchFiller entry.term) } entry =
      stretchNode p D (appendFromPrimary s entry) := by
    unfold appendFromPrimary stretchNode
    dsimp only
    rw [beforeLog, afterLog]
  rw [List.foldl_append, fold_fillers, List.foldl_cons, List.foldl_nil]
  simp only [appendPrimaryStep, sameAppend]
  split
  · exact commitFromPrimary_stretch _ _ _
  · rfl

private def incoming (p D len : Nat) (entries : List Entry) : List Entry :=
  if len <= p then stretchLog (p - len) D entries else entries

private theorem fold_primary_stretch (self : NodeID) (limit : Nat) (s : NodeState)
    (entries : List Entry)
    : (incoming p D s.log.length entries).foldl
        (appendPrimaryStep self (stretchIdx p D limit)) (stretchNode p D s)
      = stretchNode p D (entries.foldl (appendPrimaryStep self limit) s) := by
  induction entries generalizing s with
  | nil => simp [incoming, stretchLog]
  | cons head rest ih =>
      have len := appendPrimaryStep_len self limit s head
      by_cases before : s.log.length < p
      · have offset : p - s.log.length = (p - (s.log.length + 1)) + 1 := by omega
        rw [incoming, ite_eq_left (by omega), offset, stretchLog_cons, List.foldl_cons,
          List.foldl_cons, appendPrimaryStep_stretch _ _ _ _ (.inl (by omega))]
        simpa [incoming, len, show s.log.length + 1 <= p by omega]
          using ih (appendPrimaryStep self limit s head)
      · by_cases eq : s.log.length = p
        · have next : ¬ (appendPrimaryStep self limit s head).log.length <= p := by omega
          rw [incoming, ite_eq_left (by omega), eq, Nat.sub_self, stretchLog_eq]
          simp only [List.take_zero, List.drop_zero, List.nil_append, pad]
          rw [show List.replicate D (stretchFiller head.term) ++ head :: rest =
              (List.replicate D (stretchFiller head.term) ++ [head]) ++ rest by
                simp only [List.append_assoc, List.singleton_append],
            List.foldl_append, appendPrimaryStep_cross _ _ _ _ eq, List.foldl_cons]
          simpa [incoming, next] using ih (appendPrimaryStep self limit s head)
        · have long : p < s.log.length := by omega
          have next : ¬ (appendPrimaryStep self limit s head).log.length <= p := by omega
          rw [incoming, ite_eq_right (by omega), List.foldl_cons, List.foldl_cons,
            appendPrimaryStep_stretch _ _ _ _ (.inr long)]
          simpa [incoming, next] using ih (appendPrimaryStep self limit s head)

private theorem requestSuffix_stretch (r : AppendEntriesRequest) (len : Nat)
    (bound : r.prevLogIndex <= len)
    : (stretchAE p D r).entries.drop (stretchIdx p D len - (stretchAE p D r).prevLogIndex)
      = incoming p D len (r.entries.drop (len - r.prevLogIndex)) := by
  have prev : (stretchAE p D r).prevLogIndex = stretchIdx p D r.prevLogIndex := rfl
  rw [prev, stretchAE_entries]
  by_cases low : r.prevLogIndex <= p
  · have diff : stretchIdx p D len - stretchIdx p D r.prevLogIndex =
        stretchIdx (p - r.prevLogIndex) D (len - r.prevLogIndex) := by
      unfold stretchIdx
      split <;> split <;> omega
    rw [ite_eq_left low, diff, stretchLog_drop]
    unfold incoming
    by_cases small : len <= p
    · rw [ite_eq_left small, ite_eq_left (by omega), show p - r.prevLogIndex - (len - r.prevLogIndex) =
        p - len by omega]
    · rw [ite_eq_right small, ite_eq_right (by omega)]
  · have diff : stretchIdx p D len - stretchIdx p D r.prevLogIndex = len - r.prevLogIndex := by
      unfold stretchIdx
      split <;> omega
    rw [ite_eq_right low, diff, incoming, ite_eq_right (by omega)]

private theorem handlePrimaryAE_stretch (s : NodeState) (self : NodeID)
    (r : AppendEntriesRequest) (bound : r.prevLogIndex <= s.log.length)
    : handleAppendEntiresFromPrimary self (stretchNode p D s) (stretchAE p D r)
      = let out := handleAppendEntiresFromPrimary self s r
        (
          stretchNode p D out.1,
          { out.2 with lastLogIndex := stretchIdx p D out.2.lastLogIndex }
        ) := by
  let limit := min r.primaryCommit (r.prevLogIndex + r.entries.length)
  let suffix := r.entries.drop (s.log.length - r.prevLogIndex)
  have commit : (stretchAE p D r).primaryCommit = stretchIdx p D r.primaryCommit := rfl
  have len : (stretchNode p D s).log.length = stretchIdx p D s.log.length := stretchLog_length _
  unfold handleAppendEntiresFromPrimary
  dsimp only
  rw [commit, stretchAE_end, ← idx_min, len, requestSuffix_stretch r s.log.length bound]
  let new := commitFromPrimary self (stretchIdx p D limit)
    ((incoming p D s.log.length suffix).foldl (appendPrimaryStep self (stretchIdx p D limit))
      (stretchNode p D s))
  let old := commitFromPrimary self limit (suffix.foldl (appendPrimaryStep self limit) s)
  let endIdx := stretchIdx p D (r.prevLogIndex + r.entries.length)
  have equivalent : new = stretchNode p D old := by
    dsimp only [new, old]
    rw [fold_primary_stretch, commitFromPrimary_stretch]
  change (new, AppendEntriesResponse.mk new.currentTerm true endIdx) =
    (stretchNode p D old, AppendEntriesResponse.mk old.currentTerm true endIdx)
  rw [equivalent]
  rfl

private def prepareFollower (s : NodeState) (r : AppendEntriesRequest) : NodeState :=
  if r.term = s.currentTerm /\ (s.role = .candidate \/ s.role = .preVoteCandidate) then
    becomeAwareOfNewTerm s r.term
  else
    s

private theorem prepareFollower_stretch (s : NodeState) (r : AppendEntriesRequest)
    : prepareFollower (stretchNode p D s) (stretchAE p D r)
      = stretchNode p D (prepareFollower s r) := by
  unfold prepareFollower
  change (if r.term = s.currentTerm /\ (s.role = .candidate \/ s.role = .preVoteCandidate) then
    _ else _) = _
  split <;> rfl

private def acceptAppend (self source : NodeID) (s : NodeState) (r : AppendEntriesRequest)
    : NodeEffect NodeState := do
  let clip := requestClip s r
  if r.prevLogIndex < s.commitIndex \/ (clip.isSome /\ !s.isNewFollower) then
    return s
  let (next, response) := handleAppendEntiresFromPrimary self (cleanConflict s clip) r
  (Capabilities.record self).send (.appendEntriesResponse response) source
  return next

private theorem acceptAppend_stretch (self source : NodeID) (s : NodeState)
    (r : AppendEntriesRequest) (bound : r.prevLogIndex <= s.log.length)
    : EffectSimulation p D (stretchNode p D) (acceptAppend self source s r)
        (acceptAppend self source (stretchNode p D s) (stretchAE p D r)) := by
  unfold acceptAppend
  dsimp only
  rw [requestClip_stretch]
  have less : (stretchAE p D r).prevLogIndex < (stretchNode p D s).commitIndex ↔
      r.prevLogIndex < s.commitIndex := by
    exact idx_lt (p := p) (D := D)
  have newFollower : (stretchNode p D s).isNewFollower = s.isNewFollower := rfl
  simp only [less, Option.isSome_map, newFollower]
  split
  · exact sim_pure _ _
  · rw [cleanConflict_stretch, handlePrimaryAE_stretch _ _ _ (cleanConflict_bound s r bound)]
    dsimp only
    cases eq
          : handleAppendEntiresFromPrimary self (cleanConflict s (requestClip s r)) r with
    | mk next response =>
        exact sim_bind (sim_send self source (.appendEntriesResponse response))
          (fun _ => sim_pure _ _)

private def processAppend (self source : NodeID) (s : NodeState)
    (r : AppendEntriesRequest)
    : NodeEffect NodeState := do
  if r.term < s.currentTerm \/ Not (appendEntryMatchesLog s r) then
    if r.term < s.currentTerm \/ termAt s.log r.prevLogIndex = 0 then
      (Capabilities.record self).send
        (.appendEntriesResponse ⟨s.currentTerm, false, s.log.length⟩) source
    else
      let i := findHighestPossibleMatch s.log r.prevLogIndex r.prevLogTerm
      (Capabilities.record self).send (.appendEntriesResponse ⟨termAt s.log i, false, i⟩)
        source
    return s
  else
    acceptAppend self source {s with primaryKnown := true} r

private theorem acceptAppend_eq (self source : NodeID) (s : NodeState)
    (r : AppendEntriesRequest)
    : acceptAppend self source s r
      = (do
          let conflict := firstTermConflictIndex s r
          if r.prevLogIndex < s.commitIndex \/ (conflict.isSome /\ !s.isNewFollower) then
            return s
          let s :=
            match conflict with
            | none => s
            | some i => { s with log := s.log.take (i - 1), isNewFollower := false }
          let (next, response) := handleAppendEntiresFromPrimary self s r
          (Capabilities.record self).send (.appendEntriesResponse response) source
          return next) := by
  unfold acceptAppend requestClip
  cases firstTermConflictIndex s r <;> rfl

private theorem processAppend_eq (self source : NodeID) (s : NodeState)
    (r : AppendEntriesRequest)
    : handleAppendEntriesRequest (Capabilities.record self) self source s r
      = processAppend self source (prepareFollower s r) r := by
  unfold handleAppendEntriesRequest processAppend
  let a := prepareFollower s r
  change (if r.term < a.currentTerm \/ Not (appendEntryMatchesLog a r) then _ else _) =
    (if r.term < a.currentTerm \/ Not (appendEntryMatchesLog a r) then _ else _)
  split
  · rfl
  · rw [acceptAppend_eq]
    rfl

private theorem processAppend_stretch (self source : NodeID) (s : NodeState)
    (r : AppendEntriesRequest)
    : EffectSimulation p D (stretchNode p D) (processAppend self source s r)
        (processAppend self source (stretchNode p D s) (stretchAE p D r)) := by
  have overlap : appendEntryMatchesLog (stretchNode p D s) (stretchAE p D r)
      ↔ appendEntryMatchesLog s r := by
    change (stretchIdx p D r.prevLogIndex <= (stretchLog p D s.log).length
      /\ termAt (stretchLog p D s.log) (stretchIdx p D r.prevLogIndex) = r.prevLogTerm) ↔ _
    simp only [stretchLog_length, idx_le, stretchTermAt]
  have late : (stretchAE p D r).term < (stretchNode p D s).currentTerm ↔ r.term < s.currentTerm := .rfl
  have beforeTerm : termAt (stretchNode p D s).log (stretchAE p D r).prevLogIndex =
      termAt s.log r.prevLogIndex := stretchTermAt _ _
  unfold processAppend
  simp only [overlap, late, beforeTerm]
  split
  · split
    · have len : (stretchNode p D s).log.length = stretchIdx p D s.log.length := stretchLog_length _
      rw [len]
      exact sim_bind (sim_send self source (.appendEntriesResponse ⟨s.currentTerm, false, s.log.length⟩))
        (fun _ => sim_pure _ _)
    · let hint := findHighestPossibleMatch s.log r.prevLogIndex r.prevLogTerm
      have hintEq : findHighestPossibleMatch (stretchNode p D s).log
          (stretchAE p D r).prevLogIndex (stretchAE p D r).prevLogTerm = stretchIdx p D hint :=
        findHighestMatch_stretch _ _ _
      rw [hintEq]
      have hintTerm : termAt (stretchNode p D s).log (stretchIdx p D hint) = termAt s.log hint :=
        stretchTermAt _ _
      rw [hintTerm]
      exact sim_bind (sim_send self source (.appendEntriesResponse ⟨termAt s.log hint, false, hint⟩))
        (fun _ => sim_pure _ _)
  · rename_i accepts
    have matched : appendEntryMatchesLog s r := by
      by_cases good : appendEntryMatchesLog s r
      · exact good
      · exact (accepts (.inr good)).elim
    exact acceptAppend_stretch self source {s with primaryKnown := true} r matched.1

private theorem appendRequest_stretch (s : NodeState) (self source : NodeID)
    (r : AppendEntriesRequest)
    : EffectSimulation p D (stretchNode p D)
        (handleAppendEntriesRequest (Capabilities.record self) self source s r)
        (handleAppendEntriesRequest (Capabilities.record self) self source
          (stretchNode p D s) (stretchAE p D r)) := by
  rw [processAppend_eq, processAppend_eq, prepareFollower_stretch]
  exact processAppend_stretch self source _ _

private def requiresPeer : Message -> Bool
  | .appendEntriesResponse _ | .requestVoteResponse _ | .requestPreVoteResponse _ => true
  | _ => false

private theorem receive_stretch (s : NodeState) (self source : NodeID) (message : Message)
    : EffectSimulation p D (stretchNode p D)
        (receive (Capabilities.record self) self source s message)
        (receive (Capabilities.record self) self source (stretchNode p D s)
          (stretchMessage p D message)) := by
  have needsPeer : requiresPeer (stretchMessage p D message) = requiresPeer message := by
    cases message <;> rfl
  unfold receive
  dsimp only
  rw [eligiblePeers_stretch, observeTerm_stretch]
  change EffectSimulation p D _
    (if requiresPeer message /\ source ∉ eligiblePeers s self then _ else _)
    (if requiresPeer (stretchMessage p D message) /\ source ∉ eligiblePeers s self then _ else _)
  rw [needsPeer]
  split
  · exact sim_pure _ _
  · cases message with
    | appendEntriesRequest r => exact appendRequest_stretch _ self source r
    | appendEntriesResponse r => exact appendResponse_stretch _ self source r
    | requestVoteRequest r => exact voteRequest_stretch _ self source r
    | requestPreVoteRequest r => exact preVoteRequest_stretch _ self source r
    | requestVoteResponse r => exact voteResponse_stretch _ self source r
    | requestPreVoteResponse r => exact preVoteResponse_stretch _ self source r
    | proposeRequestVoteRequest t => exact propose_stretch _ self t

end AppendEntries

section NetworkStep

variable {p D : Nat}

open CCF (Capabilities Finset)
open CCF.MultiNodeTransitionSystem (nodeState removeOne)

private theorem beq_image {α β : Type} [BEq α] [LawfulBEq α] [BEq β] [LawfulBEq β]
    {f : α -> β} (injective : Function.Injective f) (a b : α)
    : (f a == f b) = (a == b) := by
  apply Bool.eq_iff_iff.mpr
  simp only [beq_iff_eq]
  exact ⟨fun eq => injective eq, congrArg f⟩

private def stretchRow (p D : Nat) (row : NodeID × NodeState) : NodeID × NodeState :=
  (row.1, stretchNode p D row.2)

private theorem nodeState_stretch (state : Model.State) (self : NodeID)
    : nodeState (stretchState p D state) self
      = (nodeState state self).map (stretchNode p D) := by
  unfold nodeState
  change (((state.nodes.map (stretchRow p D)).find? _).map Prod.snd) = _
  simp only [List.find?_map, Option.map_map]
  rfl

private theorem removeOne_stretch (network : List Envelope) (e : Envelope)
    : removeOne (stretchEnvelope p D e) (network.map (stretchEnvelope p D))
      = (removeOne e network).map (stretchEnvelope p D) := by
  induction network with
  | nil => rfl
  | cons head rest ih =>
      simp only [List.map_cons, removeOne, beq_image stretchEnvelope_injective]
      split
      · rfl
      · rw [ih]
        rfl

private theorem contains_stretch (network : List Envelope) (e : Envelope)
    : (network.map (stretchEnvelope p D)).contains (stretchEnvelope p D e)
      = network.contains e := by
  apply Bool.eq_iff_iff.mpr
  simp only [List.contains_iff_mem]
  constructor
  · intro mem
    obtain ⟨other, listed, same⟩ := List.mem_map.mp mem
    exact stretchEnvelope_injective same ▸ listed
  · intro listed
    exact List.mem_map.mpr ⟨e, listed, rfl⟩

private theorem committedPrefix_stretch (state : Model.State) (entries : List Entry)
    (isPrefix : Model.committedPrefixOf state entries = true)
    : Model.committedPrefixOf (stretchState p D state) (stretchLog p D entries)
      = true := by
  unfold Model.committedPrefixOf at isPrefix ⊢
  apply List.any_eq_true.mpr
  obtain ⟨⟨id, ns⟩, listed, ok⟩ := List.any_eq_true.mp isPrefix
  refine ⟨(id, stretchNode p D ns), List.mem_map.mpr ⟨(id, ns), listed, rfl⟩, ?_⟩
  simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at ok ⊢
  change (stretchLog p D entries).length <= stretchIdx p D ns.commitIndex /\
    (stretchLog p D ns.log).take (stretchLog p D entries).length = stretchLog p D entries
  rw [stretchLog_length, stretchLog_take, ok.2]
  exact ⟨idx_le.mpr ok.1, rfl⟩

private def applyNode (state : Model.State) (node : NodeID) (event : Event)
    (pending : List Envelope)
    : Option Model.State := do
  let localState ← nodeState state node
  let (next, sent) ← (step (Capabilities.record node) node localState event).run {}
  pure
    {
      nodes :=
        state.nodes.map fun entry => if entry.1 == node then (node, next) else entry
      network := pending ++ sent.outgoing
    }

private theorem applyNode_stretch (state : Model.State) (node : NodeID)
    (before after : Event) (pending : List Envelope)
    (simulate
      : forall s,
          nodeState state node = some s
          -> EffectSimulation p D (stretchNode p D)
              (step (Capabilities.record node) node s before)
              (step (Capabilities.record node) node (stretchNode p D s) after))
    {final : Model.State} (ok : applyNode state node before pending = some final)
    : applyNode (stretchState p D state) node after (pending.map (stretchEnvelope p D))
      = some (stretchState p D final) := by
  unfold applyNode at ok ⊢
  obtain ⟨localState, found, result⟩ := Option.bind_eq_some_iff.mp ok
  obtain ⟨⟨next, outputs⟩, ran, finalEq⟩ := Option.bind_eq_some_iff.mp result
  rw [nodeState_stretch, found]
  have ran' := simulate localState found _ next outputs ran
  change (step (Capabilities.record node) node (stretchNode p D localState) after).run {}
    = some (stretchNode p D next, stretchOutputs p D outputs) at ran'
  change (do
    let (a, out) ← (step (Capabilities.record node) node (stretchNode p D localState) after).run {}
    pure ({ nodes := _, network := _ } : Model.State)) = _
  rw [ran']
  change some _ = some final at finalEq
  cases finalEq
  change some ({ nodes := _, network := _ } : Model.State) = some _
  apply congrArg some
  congr 1
  · simp only [stretchState, List.map_map]
    apply congrArg (fun f => state.nodes.map f)
    funext row
    rcases row with ⟨id, ns⟩
    by_cases idEq : id = node <;> simp [idEq]
  · simp only [stretchOutputs, List.map_append]

private def allowedInput (p : Nat) (s : NodeState) : Input -> Prop
  | .append entries => s.log.length + entries.length <= p \/ p < s.log.length
  | _ => True

private theorem internal_stretch (s : NodeState) (self : NodeID) (input : Input)
    (safe : allowedInput p s input)
    : EffectSimulation p D (stretchNode p D)
        (step (Capabilities.record self) self s (.internal input))
        (step (Capabilities.record self) self (stretchNode p D s)
          (.internal (stretchInput p D input))) := by
  cases input with
  | append entries => exact appendBatch_stretch s self entries safe
  | sendEntries dest index => exact sendEntries_stretch s self dest index
  | timeout kind =>
      cases kind
      · exact startElection_stretch s self
      · exact checkQuorum_stretch s self
  | nominateSuccessor => exact nominateSuccessor_stretch s self ∅
  | initAsBackup entries => exact initAsBackup_stretch s entries

private theorem networkLocal_stretch (bootstrap : Finset NodeID) (state : Model.State)
    (node : NodeID) (input : Input)
    (safe : forall ns, nodeState state node = some ns -> allowedInput p ns input)
    {final : Model.State}
    (ok : Model.networkStep bootstrap state (.local node input) = some final)
    : Model.networkStep bootstrap (stretchState p D state)
        (.local node (stretchInput p D input))
      = some (stretchState p D final) := by
  have action (base : Model.State) (i : Input) :
      CCF.MultiNodeTransitionSystem.next (Model.protocol bootstrap) base (.local node i) =
        applyNode base node (.internal i) base.network := rfl
  unfold Model.networkStep at ok ⊢
  cases input with
  | initAsBackup entries =>
      change (if Model.committedPrefixOf state entries then _ else _) = _ at ok
      change (if Model.committedPrefixOf (stretchState p D state) (stretchLog p D entries) then _ else _) = _
      split at ok
      · rename_i admitted
        rw [ite_eq_left (committedPrefix_stretch state entries admitted), action]
        exact applyNode_stretch _ _ _ _ _ (fun s found => internal_stretch s node _ (safe s found)) ok
      · cases ok
  | append entries =>
      exact applyNode_stretch _ _ _ _ _ (fun s found => internal_stretch s node _ (safe s found)) ok
  | sendEntries dest index =>
      exact applyNode_stretch _ _ _ _ _ (fun s found => internal_stretch s node _ (safe s found)) ok
  | timeout kind =>
      exact applyNode_stretch _ _ _ _ _ (fun s found => internal_stretch s node _ (safe s found)) ok
  | nominateSuccessor =>
      exact applyNode_stretch _ _ _ _ _ (fun s found => internal_stretch s node _ (safe s found)) ok

private theorem networkDeliver_stretch (bootstrap : Finset NodeID) (state : Model.State)
    (e : Envelope) {final : Model.State}
    (ok : Model.networkStep bootstrap state (.deliver e) = some final)
    : Model.networkStep bootstrap (stretchState p D state)
        (.deliver (stretchEnvelope p D e))
      = some (stretchState p D final) := by
  have action (base : Model.State) (packet : Envelope) :
      Model.networkStep bootstrap base (.deliver packet) =
        (do
          guard (base.network.contains packet)
          applyNode base packet.target (.receive packet.source packet.payload)
            (removeOne packet base.network)) := by
    change CCF.MultiNodeTransitionSystem.next (Model.protocol bootstrap) base (.deliver packet) = _
    unfold CCF.MultiNodeTransitionSystem.next
    simp only [pure_bind]
    rfl
  rw [action] at ok ⊢
  have present : (stretchState p D state).network.contains (stretchEnvelope p D e) =
      state.network.contains e := contains_stretch _ _
  simp only [present]
  by_cases queued : state.network.contains e
  · simp only [guard, queued, ite_true, pure_bind] at ok ⊢
    change applyNode (stretchState p D state) e.target (.receive e.source (stretchMessage p D e.payload))
      (removeOne (stretchEnvelope p D e) (state.network.map (stretchEnvelope p D))) = _
    rw [removeOne_stretch]
    exact applyNode_stretch _ _ _ _ _ (fun s _ => receive_stretch s e.target e.source e.payload) ok
  · simp only [guard, queued] at ok
    change none = _ at ok
    cases ok

end NetworkStep

section Invariant

variable {p D : Nat}

private theorem lookup_stretch (state : Model.State) (id : NodeID)
    : (stretchState p D state).nodes.lookup id
      = (state.nodes.lookup id).map (stretchNode p D) := by
  change (state.nodes.map _).lookup id = _
  induction state.nodes with
  | nil => rfl
  | cons pair nodes ih =>
      obtain ⟨node, localState⟩ := pair
      simp only [List.map_cons, List.lookup_cons]
      split <;> simp [ih]

private theorem same_stretched_frontier (s : NodeState)
    : ((stretchNode p D s).commitIndex <= (stretchNode p D s).log.length
        && ((stretchNode p D s).commitIndex == 0
            || isSignatureAt (stretchNode p D s).log (stretchNode p D s).commitIndex))
      = (s.commitIndex <= s.log.length
          && (s.commitIndex == 0 || isSignatureAt s.log s.commitIndex)) := by
  simp only [stretchNode, stretchLog_length, stretchSignatureAt, idx_le, idx_beq_zero]

private theorem checkNode_congr (bootstrap : CCF.Finset NodeID) (self : NodeID)
    {a b : NodeState}
    (role : a.role = b.role) (term : a.currentTerm = b.currentTerm)
    (vote : a.votedFor = b.votedFor) (votes : a.votesGranted = b.votesGranted)
    (known : a.primaryKnown = b.primaryKnown)
    (frontier
      : (a.commitIndex <= a.log.length
          && (a.commitIndex == 0 || isSignatureAt a.log a.commitIndex))
        = (b.commitIndex <= b.log.length
            && (b.commitIndex == 0 || isSignatureAt b.log b.commitIndex)))
    (bounded : a.log.all (·.term <= a.currentTerm) = b.log.all (·.term <= b.currentTerm))
    (strict : a.log.all (·.term < a.currentTerm) = b.log.all (·.term < b.currentTerm))
    (sorted
      : ((a.log.zip a.log.tail).all fun (x, y) => x.term <= y.term)
        = ((b.log.zip b.log.tail).all fun (x, y) => x.term <= y.term))
    (empty : a.log.isEmpty = b.log.isEmpty) (head : a.log.head? = b.log.head?)
    : InitInvariant.checkNode bootstrap self a
      = InitInvariant.checkNode bootstrap self b := by
  rcases a with ⟨_, _, aLog, _, _, _, _, _, _, _, _, _⟩
  rcases b with ⟨_, _, bLog, _, _, _, _, _, _, _, _, _⟩
  dsimp only at *
  subst_vars
  unfold InitInvariant.checkNode
  dsimp only
  rw [frontier, bounded, strict, sorted, empty]
  cases aLog <;> cases bLog <;>
    simp only [List.head?_nil, List.head?_cons, Option.some.injEq] at head
  all_goals first | contradiction | rfl | (subst_vars; rfl)

private theorem checkNode_stretch (hp : 1 <= p) (bootstrap : CCF.Finset NodeID)
    (self : NodeID) (s : NodeState)
    : InitInvariant.checkNode bootstrap self (stretchNode p D s)
      = InitInvariant.checkNode bootstrap self s := by
  have sorted :
      (((stretchLog p D s.log).zip (stretchLog p D s.log).tail).all
        fun (a, b) => a.term <= b.term) = ((s.log.zip s.log.tail).all fun (a, b) => a.term <= b.term) :=
    Bool.eq_iff_iff.mpr (by simp only [sorted_iff, stretchLog_sorted])
  exact checkNode_congr bootstrap self rfl rfl rfl rfl rfl (same_stretched_frontier s)
    (stretchLog_all s.log (fun e => decide (e.term <= s.currentTerm)) (fun _ => rfl))
    (stretchLog_all s.log (fun e => decide (e.term < s.currentTerm)) (fun _ => rfl))
    sorted (stretchLog_isEmpty s.log) (stretchLog_head hp s.log)

private theorem stretchLog_headTerm (log : List Entry)
    : (stretchLog p D log).head?.map Entry.term = log.head?.map Entry.term := by
  cases p with
  | zero =>
      cases log with
      | nil => simp [stretchLog]
      | cons a xs =>
          cases D with
          | zero => simp [stretchLog_eq, pad]
          | succ d => simp [stretchLog_eq, pad, List.replicate_succ, stretchFiller]
  | succ p => rw [stretchLog_head (by omega)]

private theorem checkMessage_stretch (state : Model.State) (e : Envelope)
    : InitInvariant.checkMessage (stretchState p D state) (stretchEnvelope p D e)
      = InitInvariant.checkMessage state e := by
  obtain ⟨source, target, message⟩ := e
  unfold InitInvariant.checkMessage
  simp only [stretchEnvelope, lookup_stretch]
  cases found : state.nodes.lookup source with
  | none => rfl
  | some sender =>
      cases message <;> simp only [stretchMessage, Message.term, Option.map_some, stretchNode]
      · rename_i r
        have zero : ((stretchAE p D r).prevLogIndex == 0) = (r.prevLogIndex == 0) := by
          exact idx_beq_zero r.prevLogIndex
        simp only [bne, zero, stretchAE_entries]
        split <;> try rfl
        have heads (log : List Entry) (t : Nat) :
            (stretchLog (p - r.prevLogIndex) D log).head?.all (·.term == t) =
              log.head?.all (·.term == t) := by
          have eq := congrArg (Option.all (· == t))
            (stretchLog_headTerm (p := p - r.prevLogIndex) (D := D) log)
          simpa only [Option.all_map] using eq
        let test (x : Entry) := decide (r.prevLogTerm <= x.term) && decide (x.term <= r.term)
          && r.entries.head?.all (·.term == x.term)
        have allTerms := stretchLog_all (p := p - r.prevLogIndex) (D := D) r.entries
          test (fun _ => rfl)
        simp only [heads]
        let context := s!"message_invariants: {source} -> {target}"
        let run (terms : Bool) : Except String Unit := do
          InitInvariant.ensure (source != target && r.term <= sender.currentTerm) context
          InitInvariant.ensure (2 <= r.term && r.prevLogTerm <= r.term &&
            (r.prevLogIndex != 0 || r.prevLogTerm == 0) && terms) context
        exact congrArg run allTerms
      · rfl
      · rfl
      · cases state.nodes.lookup target <;> rfl
      · rfl
      · rfl
      · rfl

private theorem bind_eq_ok {α β ε : Type} {a : Except ε α} {f : α -> Except ε β}
    {result : β} (ok : a >>= f = .ok result)
    : exists value, a = .ok value /\ f value = .ok result := by
  cases a with
  | error => contradiction
  | ok x => exact ⟨x, rfl, ok⟩

private theorem ok_bind {α β : Type} (value : α) (next : α -> Except String β)
    : (Except.ok value >>= next) = next value :=
  rfl

private theorem mapError_ok {α : Type} (value : α) (f : String -> String)
    : (Except.ok value).mapError f = .ok value :=
  rfl

private theorem ensure_eq_ok {test : Bool} {reason : String}
    (ok : InitInvariant.ensure test reason = .ok ())
    : test = true := by
  cases test <;> first | rfl | contradiction

private theorem forInYield_eq_ok {α : Type} (body : α -> Except String (ForInStep PUnit))
    (notDone : forall item, body item ≠ .ok (.done PUnit.unit)) (items : List α)
    : (forIn items PUnit.unit fun item _ => body item) = .ok PUnit.unit
      ↔ (forall item, item ∈ items -> body item = .ok (.yield PUnit.unit)) := by
  induction items with
  | nil => simp; rfl
  | cons item rest ih =>
      rw [List.forIn_cons]
      cases eq : body item with
      | error error =>
          refine iff_of_false
            (by
              intro impossible; change Except.error _ = _ at impossible; cases impossible)
            ?_
          intro test
          have := test item List.mem_cons_self
          simp [eq] at this
      | ok step =>
          cases step with
          | done a =>
              cases a
              exact (notDone item eq).elim
          | yield a =>
              cases a
              change (forIn rest PUnit.unit fun item _ => body item) = .ok PUnit.unit ↔ _
              simpa [List.mem_cons, forall_eq_or_imp, eq] using ih

private theorem forM_map_check {α β : Type} (items : List α) (f : α -> β)
    (a : α -> Except String Unit) (b : β -> Except String Unit)
    (same : forall x, b (f x) = a x)
    : (items.map f).forM b = items.forM a := by
  induction items with
  | nil => rfl
  | cons x xs ih =>
      change (do b (f x); (xs.map f).forM b) = (do a x; xs.forM a)
      rw [same, ih]

private def checkPair (x y : NodeID × NodeState) : Except String (ForInStep PUnit) := do
  let (i, a) := x
  let (j, b) := y
  if i < j then
    InitInvariant.ensure
      (!(a.role == .primary && b.role == .primary && a.currentTerm == b.currentTerm))
      s!"nodes {i}, {j}: election_safety"
    let k := min a.commitIndex b.commitIndex
    InitInvariant.ensure (a.log.take k == b.log.take k)
      s!"nodes {i}, {j}: committed_logs_comparable"
    pure (.yield PUnit.unit)
  else
    pure (.yield PUnit.unit)

private def checkRow (bootstrap : CCF.Finset NodeID) (nodes : List (NodeID × NodeState))
    (x : NodeID × NodeState)
    : Except String (ForInStep PUnit) := do
  let (i, a) := x
  InitInvariant.checkNode bootstrap i a
  let _ ← forIn nodes PUnit.unit fun y _ => checkPair (i, a) y
  pure (.yield PUnit.unit)

private def checkTable (bootstrap : CCF.Finset NodeID) (nodes : List (NodeID × NodeState))
    : Except String PUnit :=
  forIn nodes PUnit.unit fun x _ => checkRow bootstrap nodes x

private theorem checkPair_notDone (x y : NodeID × NodeState)
    : checkPair x y ≠ .ok (.done PUnit.unit) := by
  rcases x with ⟨i, a⟩
  rcases y with ⟨j, b⟩
  unfold checkPair
  dsimp only
  split
  · intro ok
    obtain ⟨_, _, rest⟩ := bind_eq_ok ok
    obtain ⟨_, _, impossible⟩ := bind_eq_ok rest
    change Except.ok (ForInStep.yield PUnit.unit) = _ at impossible
    cases impossible
  · intro impossible
    change Except.ok (ForInStep.yield PUnit.unit) = _ at impossible
    cases impossible

private theorem checkRow_notDone (bootstrap : CCF.Finset NodeID)
    (nodes : List (NodeID × NodeState)) (x : NodeID × NodeState)
    : checkRow bootstrap nodes x ≠ .ok (.done PUnit.unit) := by
  rcases x with ⟨i, a⟩
  intro ok
  obtain ⟨_, _, rest⟩ := bind_eq_ok (show ((do
    InitInvariant.checkNode bootstrap i a
    let _ ← forIn nodes PUnit.unit fun y _ => checkPair (i, a) y
    pure (.yield PUnit.unit)) : Except String (ForInStep PUnit)) = .ok (.done PUnit.unit) from ok)
  obtain ⟨_, _, impossible⟩ := bind_eq_ok rest
  change Except.ok (ForInStep.yield PUnit.unit) = _ at impossible
  cases impossible

private theorem checkPair_stretch {i j : NodeID} {a b : NodeState}
    (ok : checkPair (i, a) (j, b) = .ok (.yield PUnit.unit))
    : checkPair (i, stretchNode p D a) (j, stretchNode p D b)
      = .ok (.yield PUnit.unit) := by
  by_cases lt : i < j
  · simp only [checkPair, lt, ite_true] at ok ⊢
    obtain ⟨⟨⟩, safe, rest⟩ := bind_eq_ok ok
    obtain ⟨⟨⟩, comparable, _⟩ := bind_eq_ok rest
    have same := beq_iff_eq.mp (ensure_eq_ok comparable)
    dsimp only [stretchNode]
    rw [safe]
    change (do InitInvariant.ensure _ _; pure _) = .ok _
    rw [← idx_min, stretchLog_take, stretchLog_take, same]
    simp [InitInvariant.ensure]
    rfl
  · simp [checkPair, lt]
    rfl

private theorem checkTable_stretch (hp : 1 <= p) (bootstrap : CCF.Finset NodeID)
    (nodes : List (NodeID × NodeState)) (ok : checkTable bootstrap nodes = .ok PUnit.unit)
    : checkTable bootstrap (nodes.map fun (id, ns) => (id, stretchNode p D ns))
      = .ok PUnit.unit := by
  unfold checkTable at ok ⊢
  rw [forInYield_eq_ok _ (checkRow_notDone _ _)] at ok ⊢
  rintro x member
  obtain ⟨⟨id, ns⟩, listed, rfl⟩ := List.mem_map.mp member
  have row := ok (id, ns) listed
  unfold checkRow at row ⊢
  dsimp only at row ⊢
  obtain ⟨⟨⟩, first, rest⟩ := bind_eq_ok row
  rw [checkNode_stretch hp, first]
  obtain ⟨⟨⟩, rest, _⟩ := bind_eq_ok rest
  rw [forInYield_eq_ok _ (checkPair_notDone _)] at rest
  have pairs : (forIn (nodes.map (fun (id, ns) => (id, stretchNode p D ns))) PUnit.unit
      fun y _ => checkPair (id, stretchNode p D ns) y)
      = .ok PUnit.unit := by
    rw [forInYield_eq_ok _ (checkPair_notDone _)]
    rintro y mem
    obtain ⟨⟨j, b⟩, listed, rfl⟩ := List.mem_map.mp mem
    exact checkPair_stretch (rest (j, b) listed)
  change (do let _ ← _; pure (ForInStep.yield PUnit.unit)) =
    Except.ok (ForInStep.yield PUnit.unit)
  rw [pairs]
  rfl

public theorem check_stretch {bootstrap : CCF.Finset NodeID} {s0 : Model.State}
    (hp : 1 <= p) (ok : InitInvariant.check bootstrap s0 = .ok ())
    : InitInvariant.check bootstrap (stretchState p D s0) = .ok () := by
  change (checkTable bootstrap s0.nodes >>= fun _ =>
    s0.network.forM (InitInvariant.checkMessage s0)) = .ok () at ok
  change (checkTable bootstrap (stretchState p D s0).nodes >>= fun _ =>
    (stretchState p D s0).network.forM (InitInvariant.checkMessage (stretchState p D s0))) = .ok ()
  obtain ⟨⟨⟩, table, network⟩ := bind_eq_ok ok
  rw [show (stretchState p D s0).nodes = s0.nodes.map
        (fun (id, ns) => (id, stretchNode p D ns)) from rfl, checkTable_stretch hp _ _ table]
  change (s0.network.map (stretchEnvelope p D)).forM
    (InitInvariant.checkMessage (stretchState p D s0)) = .ok ()
  rw [forM_map_check _ _ (InitInvariant.checkMessage s0) _
    (checkMessage_stretch (p := p) (D := D) s0)]
  exact network

end Invariant

section ReplayObservation

variable {p D : Nat}

open CCF.MultiNodeTransitionSystem (nodeState removeOne)

private theorem run_stretch (header : Header) (replay : ReplayState) (a b : Model.Action)
    (name : String) (delivers : (a matches .deliver _) = (b matches .deliver _))
    (preserve
      : forall state,
          Model.networkStep header.bootstrap replay.state a = some state
          -> Model.networkStep header.bootstrap (stretchState p D replay.state) b
              = some (stretchState p D state))
    {final : ReplayState} (ok : Replay.ReplayState.run replay header a name = .ok final)
    : Replay.ReplayState.run (stretchReplayState p D replay) header b name
      = .ok (stretchReplayState p D final) := by
  unfold Replay.ReplayState.run at ok ⊢
  split at ok
  · rename_i state next
    have sim := preserve state next
    change Model.networkStep header.bootstrap (stretchReplayState p D replay).state b = _ at sim
    rw [sim]
    cases ok
    simp only [stretchReplayState, stretchState, List.map_append, ← List.map_drop,
      List.length_map]
    cases a <;> cases b <;> first | rfl | cases delivers
  · cases ok

private theorem cachedSignatures_stretch (ns : NodeState)
    : (((stretchNode p D ns).log.zipIdx 1).filterMap
        fun x =>
          if x.2 > stretchIdx p D ns.commitIndex && x.1.content.isSignature then
            some x.2
          else
            none)
      = (((ns.log.zipIdx 1).filterMap
            fun x =>
              if x.2 > ns.commitIndex && x.1.content.isSignature then
                some x.2
              else
                none).map
          (stretchIdx p D)) := by
  apply stretchFilterIdx
  · intro entry idx
    simp only [idx_lt]
    split <;> rfl
  · intro term idx
    simp [stretchFiller, EntryContent.isSignature]

private theorem cachedEnds_map (xs : List Nat) (f : Nat -> Nat)
    : (match xs.map f with
        | [] => []
        | first :: rest => first :: rest.getLast?.toList)
      = (match xs with
          | [] => []
          | first :: rest => first :: rest.getLast?.toList).map
          f := by
  cases xs with
  | nil => rfl
  | cons first rest =>
      simp only [List.map_cons, List.getLast?_map, Option.toList_map]

private theorem field_ok {α β : Type} [BEq α] [LawfulBEq α] [Repr α] [BEq β] [Repr β]
    [ReflBEq β] (field : String) (f : α -> β) (obs : Option α) (model : α)
    (ok : Replay.check field obs (fun _ => model) = .ok ())
    : Replay.check field (obs.map f) (fun _ => f model) = .ok () := by
  cases obs with
  | none => rfl
  | some observed =>
      by_cases eq : observed = model
      · subst observed
        unfold Replay.check
        simp only [Option.map_some, beq_self_eq_true, ite_true]
        rfl
      · have test : (observed == model) = false := Bool.eq_false_iff.mpr (by simpa using eq)
        unfold Replay.check at ok
        dsimp only at ok
        simp only [test, Bool.false_eq_true, ite_false] at ok
        cases ok

private theorem passes_then {a b c d : Except String Unit}
    (first : a = .ok () -> b = .ok ()) (rest : c = .ok () -> d = .ok ())
    (ok
      : (do
          a; c)
        = .ok ())
    : (do
        b; d)
      = .ok () := by
  obtain ⟨⟨⟩, ran, tail⟩ := bind_eq_ok ok
  rw [first ran]
  exact rest tail

private theorem lookup_replay_stretch (header : Header) (replay : ReplayState)
    (node : String) {ns : NodeState} (ok : Replay.lookup header replay node = .ok ns)
    : Replay.lookup header (stretchReplayState p D replay) node
      = .ok (stretchNode p D ns) := by
  unfold Replay.lookup at ok ⊢
  obtain ⟨self, named, ok⟩ := bind_eq_ok ok
  rw [named, ok_bind]
  have lookup : nodeState (stretchReplayState p D replay).state self =
      (nodeState replay.state self).map (stretchNode p D) := nodeState_stretch _ _
  rw [lookup]
  split at ok
  · rename_i state found
    rw [found]
    cases ok
    rfl
  · cases ok

private theorem observeState_stretch (header : Header) (node : String)
    (expected : StateSnapshot) (replay : ReplayState)
    (ok : Replay.observeState header node expected replay = .ok ())
    : Replay.observeState header node (stretchSnapshot p D expected)
        (stretchReplayState p D replay)
      = .ok () := by
  unfold Replay.observeState at ok ⊢
  obtain ⟨ns, present, ok⟩ := bind_eq_ok ok
  obtain ⟨self, named, ok⟩ := bind_eq_ok ok
  rw [lookup_replay_stretch header replay node present]
  change (do let self ← header.nodeId node; _) = _
  rw [named]
  have len : (stretchNode p D ns).log.length = stretchIdx p D ns.log.length := stretchLog_length _
  have commit : (stretchNode p D ns).commitIndex = stretchIdx p D ns.commitIndex := rfl
  have retired : (stretchNode p D ns).retiredCommittedIndex =
      ns.retiredCommittedIndex.map (stretchIdx p D) := rfl
  have optional (index : Option Nat) : (index.map (stretchIdx p D)).map some =
      (index.map some).map (Option.map (stretchIdx p D)) := by
    simp only [Option.map_map]
    rfl
  simp only [ok_bind] at *
  simp only [stretchSnapshot, len, commit, cachedSignatures_stretch,
    retirement_stretch, retired, optional]
  -- The field order is the replay interpreter's order, including optional observations.
  refine passes_then id (passes_then id (passes_then id ?_)) ok
  intro ok
  refine passes_then (field_ok _ (stretchIdx p D) _ _) ?_ ok
  intro ok
  refine passes_then (field_ok _ (stretchIdx p D) _ _) ?_ ok
  intro ok
  refine passes_then ?_ ?_ ok
  · intro cached
    let indices := (ns.log.zipIdx 1).filterMap fun x =>
      if x.2 > ns.commitIndex && x.1.content.isSignature then some x.2 else none
    change (Replay.check "committable_indices"
      (expected.committable_indices.map (List.map (stretchIdx p D))) fun _ =>
        match indices.map (stretchIdx p D) with
        | [] => []
        | first :: rest => first :: rest.getLast?.toList) = .ok ()
    rw [cachedEnds_map]
    exact field_ok _ (List.map (stretchIdx p D)) _ _ cached
  intro ok
  refine passes_then id (passes_then id ?_) ok
  intro ok
  refine passes_then (field_ok _ (Option.map (stretchIdx p D)) _ _) ?_ ok
  intro ok
  refine passes_then (field_ok _ (Option.map (stretchIdx p D)) _ _) ?_ ok
  exact field_ok _ (Option.map (stretchIdx p D)) _ _

private theorem checkPacket_isOk (packet : Packet) (message : Message)
    : (Replay.checkPacket packet message).isOk
      = (packet == Packet.ofMessage message) := by
  unfold Replay.checkPacket
  dsimp only
  split
  · rename_i eq
    rw [eq]
    rfl
  · rename_i eq
    have incorrect : (packet == Packet.ofMessage message) = false := Bool.eq_false_iff.mpr eq
    rw [incorrect]
    rfl

private theorem checkPacket_stretch (packet : Packet) (message : Message)
    (ok : Replay.checkPacket packet message = .ok ())
    : Replay.checkPacket (stretchPacket p D packet) (stretchMessage p D message)
      = .ok () := by
  have equivalent : (stretchPacket p D packet == Packet.ofMessage (stretchMessage p D message))
      = true := by
    rw [packet_stretch, beq_image stretchPacket_injective]
    exact Certificate.checkPacket_ok ok
  unfold Replay.checkPacket
  dsimp only
  rw [ite_eq_left equivalent]
  rfl

private theorem findPacket_stretch (packet : Packet) (network : List Envelope)
    : ((network.map (stretchEnvelope p D)).find?
        (fun e => (Replay.checkPacket (stretchPacket p D packet) e.payload).isOk))
      = (network.find? (fun e => (Replay.checkPacket packet e.payload).isOk)).map
          (stretchEnvelope p D) := by
  rw [List.find?_map]
  congr 2
  funext e
  simp only [Function.comp_def, checkPacket_isOk, stretchEnvelope, packet_stretch,
    beq_image stretchPacket_injective]

private theorem firstSelected (packet : Packet) (network : List Envelope) (e : Envelope)
    (choice : (Replay.closest packet network <|> network.head?) = some e)
    (ok : Replay.checkPacket packet e.payload = .ok ())
    : network.find? (fun e => (Replay.checkPacket packet e.payload).isOk) = some e := by
  cases eq : network.find? (fun e => (Replay.checkPacket packet e.payload).isOk) with
  | some first =>
      simpa [Replay.closest, eq] using choice
  | none =>
      have mem : e ∈ network := by
        cases closest : Replay.closest packet network with
        | none => exact List.mem_of_head? (by simpa [closest] using choice)
        | some first =>
            have same : first = e := by simpa [closest] using choice
            exact same ▸ Certificate.closest_mem closest
      exact ((List.find?_eq_none.mp eq) e mem (by rw [ok]; rfl)).elim

private theorem firstClosest (packet : Packet) (network : List Envelope) (e : Envelope)
    (choice : Replay.closest packet network = some e)
    (ok : Replay.checkPacket packet e.payload = .ok ())
    : network.find? (fun e => (Replay.checkPacket packet e.payload).isOk) = some e := by
  apply firstSelected packet network e _ ok
  simp [choice]

private theorem pendingBetween_stretch (replay : ReplayState) (source target : NodeID)
    : Replay.pendingBetween (stretchReplayState p D replay) source target
      = (Replay.pendingBetween replay source target).map (stretchEnvelope p D) := by
  unfold Replay.pendingBetween
  change ((replay.state.network.map (stretchEnvelope p D)).filter _) = _
  rw [List.filter_map]
  rfl

private theorem selectPacket_stretch (before : ReplayState) (source target : NodeID)
    (packet : Packet) {envelope : Envelope}
    (ok : Replay.selectPacket before source target packet = .ok envelope)
    : Replay.selectPacket (stretchReplayState p D before) source target
        (stretchPacket p D packet)
      = .ok (stretchEnvelope p D envelope) := by
  unfold Replay.selectPacket at ok ⊢
  dsimp only at ok ⊢
  split at ok
  · rename_i picked choice
    obtain ⟨⟨⟩, checked, rest⟩ := bind_eq_ok ok
    let pending := Replay.pendingBetween before source target
    have testTrue : pending.all (fun e =>
        !(Replay.checkPacket packet e.payload).isOk || e.payload == picked.payload) = true := by
      split at rest
      · assumption
      · cases rest
    have same : picked = envelope := by
      split at rest
      · exact Except.ok.inj rest
      · rename_i failed
        exact (failed testTrue).elim
    subst envelope
    have first := firstSelected packet pending picked choice checked
    rw [pendingBetween_stretch]
    have selected : Replay.closest (stretchPacket p D packet) (pending.map (stretchEnvelope p D)) =
        some (stretchEnvelope p D picked) := by
      rw [Replay.closest, findPacket_stretch, first]
      rfl
    rw [selected]
    change (do
      Replay.checkPacket (stretchPacket p D packet) (stretchMessage p D picked.payload)
      _) = _
    rw [checkPacket_stretch packet picked.payload checked]
    have unambiguous :
        (pending.map (stretchEnvelope p D)).all
          (fun other => !(Replay.checkPacket (stretchPacket p D packet) other.payload).isOk
            || other.payload == (stretchEnvelope p D picked).payload) = true := by
      simp only [List.all_map, Function.comp_def, stretchEnvelope,
        checkPacket_isOk, packet_stretch, beq_image stretchPacket_injective,
        beq_image stretchMessage_injective]
      simpa only [checkPacket_isOk] using testTrue
    rw [ok_bind, ite_eq_left unambiguous]
    rfl
  · cases ok

private theorem initSource_stretch (before : ReplayState) (idx view : Nat)
    {source : NodeState} (ok : Replay.initSource before idx view = .ok source)
    : Replay.initSource (stretchReplayState p D before) (stretchIdx p D idx) view
      = .ok (stretchNode p D source) := by
  unfold Replay.initSource at ok ⊢
  let test (i : Nat) : NodeID × NodeState -> Bool := fun (_, ns) =>
    i <= ns.commitIndex && (i == 0 || isSignatureAt ns.log i) && termAt ns.log i == view
  have selected : (stretchReplayState p D before).state.nodes.find? (test (stretchIdx p D idx)) =
      (before.state.nodes.find? (test idx)).map (stretchRow p D) := by
    change ((before.state.nodes.map (stretchRow p D)).find? (test (stretchIdx p D idx))) = _
    rw [List.find?_map]
    congr 2
    funext row
    rcases row with ⟨id, ns⟩
    simp only [Function.comp_def, test, stretchRow, stretchNode, idx_le, idx_beq_zero,
      stretchSignatureAt, stretchTermAt]
  rw [selected]
  split at ok
  · rename_i id src found
    rw [found]
    cases ok
    rfl
  · cases ok

private def stretchSend (p D : Nat) (send : NativeSend) : NativeSend :=
  { send with packet := stretchPacket p D send.packet }

private def consumeSend (header : Header) (queued : List Envelope) (send : NativeSend)
    : Except String (List Envelope) := do
  let context := s!"{send.origin.label}: send to '{send.target}'"
  let target ← (header.nodeId send.target).mapError (s!"{context}: " ++ ·)
  let some envelope := Replay.closest send.packet (queued.filter (·.target == target))
  | throw s!"{context}: not queued by the model: {Replay.render send.packet}"
  (Replay.checkPacket send.packet envelope.payload).mapError (s!"{context}: " ++ ·)
  return removeOne envelope queued

private theorem mapError_success {α : Type} {x : Except String α} {f : String -> String}
    {value : α} (ok : x.mapError f = .ok value)
    : x = .ok value := by
  cases x <;> cases ok <;> rfl

private theorem consumeSend_stretch (header : Header) (queued : List Envelope)
    (send : NativeSend) {remaining : List Envelope}
    (ok : consumeSend header queued send = .ok remaining)
    : consumeSend header (queued.map (stretchEnvelope p D)) (stretchSend p D send)
      = .ok (remaining.map (stretchEnvelope p D)) := by
  unfold consumeSend at ok ⊢
  obtain ⟨target, named, ok⟩ := bind_eq_ok ok
  have actual := mapError_success named
  simp only [stretchSend, actual, mapError_ok, ok_bind]
  split at ok
  · rename_i matched found
    obtain ⟨⟨⟩, checked, ok⟩ := bind_eq_ok ok
    have accepted := mapError_success checked
    let packets := queued.filter (·.target == target)
    have first := firstClosest send.packet packets matched found accepted
    have filter : (queued.map (stretchEnvelope p D)).filter (·.target == target) =
        packets.map (stretchEnvelope p D) := by rw [List.filter_map]; rfl
    have selected : Replay.closest (stretchPacket p D send.packet) (packets.map (stretchEnvelope p D))
        = some (stretchEnvelope p D matched) := by
      rw [Replay.closest, findPacket_stretch, first]
      rfl
    rw [filter, selected]
    have check := checkPacket_stretch (p := p) (D := D) send.packet matched.payload accepted
    change (do
      (Replay.checkPacket (stretchPacket p D send.packet) (stretchMessage p D matched.payload)).mapError _
      _) = _
    rw [check]
    cases ok
    change Except.ok (removeOne (stretchEnvelope p D matched) (queued.map (stretchEnvelope p D))) = _
    rw [removeOne_stretch]
  · cases ok

private theorem observeSendsLoop_eq (header : Header) (sends : List NativeSend)
    (queued : List Envelope)
    : (forIn sends queued
        fun send queued => do
          let context := s!"{send.origin.label}: send to '{send.target}'"
          let target ← (header.nodeId send.target).mapError (s!"{context}: " ++ ·)
          let some envelope := Replay.closest send.packet
                                (queued.filter (·.target == target))
          | do
            throw s!"{context}: not queued by the model: {Replay.render send.packet}"
            pure (.yield queued)
          (Replay.checkPacket send.packet envelope.payload).mapError
            (s!"{context}: " ++ ·)
          pure (.yield (removeOne envelope queued)))
      = sends.foldlM (consumeSend header) queued := by
  induction sends generalizing queued with
  | nil => rfl
  | cons send rest ih =>
      rw [List.forIn_cons, List.foldlM_cons]
      have body :
          (do
            let context := s!"{send.origin.label}: send to '{send.target}'"
            let target ← (header.nodeId send.target).mapError (s!"{context}: " ++ ·)
            let some envelope := Replay.closest send.packet (queued.filter (·.target == target))
              | do
                throw s!"{context}: not queued by the model: {Replay.render send.packet}"
                pure (.yield queued)
            (Replay.checkPacket send.packet envelope.payload).mapError (s!"{context}: " ++ ·)
            pure (.yield (removeOne envelope queued))) =
          (do let remaining ← consumeSend header queued send; pure (ForInStep.yield remaining)) := by
        unfold consumeSend
        simp only [bind_assoc]
        apply congrArg (fun f => _ >>= f)
        funext target
        split
        · rw [bind_assoc, pure_bind]
        · rfl
      rw [body, bind_assoc]
      cases consumeSend header queued send with
      | error error => rfl
      | ok remaining => exact ih remaining

private theorem observeSendsLoop_stretch (header : Header) (sends : List NativeSend)
    {start final : List Envelope}
    (ok : sends.foldlM (consumeSend header) start = .ok final)
    : (sends.map (stretchSend p D)).foldlM (consumeSend header)
        (start.map (stretchEnvelope p D))
      = .ok (final.map (stretchEnvelope p D)) := by
  induction sends generalizing start with
  | nil => cases ok; rfl
  | cons send rest ih =>
      rw [List.foldlM_cons] at ok
      obtain ⟨middle, first, tail⟩ := bind_eq_ok ok
      rw [List.map_cons, List.foldlM_cons, consumeSend_stretch header start send first]
      exact ih tail

private theorem observeSends_stretch (header : Header) (before after : ReplayState)
    (sends : List NativeSend) (origin : Origin)
    (ok : Replay.runInstruction header before (.observeSends sends origin) = .ok after)
    : Replay.runInstruction header (stretchReplayState p D before)
        (stretchInstruction p D (.observeSends sends origin))
      = .ok (stretchReplayState p D after) := by
  simp only [stretchInstruction, Replay.runInstruction] at ok ⊢
  have loop := observeSendsLoop_eq header sends before.queued
  have loop' := observeSendsLoop_eq header (sends.map (stretchSend p D))
    (stretchReplayState p D before).queued
  obtain ⟨final, ran, ok⟩ := bind_eq_ok ok
  have ran' := observeSendsLoop_stretch (p := p) (D := D) header sends
    (loop.symm.trans ran)
  have stretched : _ = Except.ok (final.map (stretchEnvelope p D)) := loop'.trans ran'
  have thenOk {α β : Type} {a : Except String α} {x : α} {f : α -> Except String β}
      {result : β} (first : a = .ok x) (second : f x = .ok result) :
      a >>= f = .ok result := by rw [first]; exact second
  refine thenOk stretched ?_
  cases final with
  | nil =>
      cases ok
      rfl
  | cons head rest => cases ok

end ReplayObservation

section Replay

private theorem seamTest {header : Header} {seams : List (Nat × Nat)}
    {replay : ReplayState} {node : String} {entries : List AppendEntryInput}
    {origin : Origin}
    : checkInstructionSeams header seams replay
          (.action (.local node (.append entries)) origin)
        = .ok ()
      ↔ exists id ns,
          header.nodeId node = .ok id
          /\ replay.state.nodes.lookup id = some ns
          /\ forall seam,
              seam ∈ seams
              -> ns.log.length + entries.length <= seam.1 \/ seam.1 < ns.log.length := by
  simp only [checkInstructionSeams]
  cases named : header.nodeId node with
  | error error =>
      constructor
      · intro impossible
        change Except.error _ = _ at impossible
        cases impossible
      · rintro ⟨_, _, h, _, _⟩
        cases h
  | ok id =>
      simp only [show Except.ok id = (pure id : Except String NodeID) from rfl, pure_bind]
      cases found : replay.state.nodes.lookup id with
      | none =>
          constructor
          · intro impossible
            change Except.error _ = _ at impossible
            cases impossible
          · rintro ⟨_, _, h, mem, _⟩
            cases h
            rw [found] at mem
            cases mem
      | some ns =>
          let body : Nat × Nat -> Except String (ForInStep PUnit) := fun seam =>
            if (decide (ns.log.length + entries.length <= seam.1)
                || decide (seam.1 < ns.log.length)) = true then
              pure (.yield PUnit.unit)
            else do
              throw s!"append on '{node}' crosses stretch seam {seam.1}"
              pure (.yield PUnit.unit)
          have shape : forall seam, body seam ≠ .ok (.done PUnit.unit) := by
            rintro ⟨q, d⟩
            dsimp only [body]
            split <;> intro impossible <;> cases impossible
          change (do let _ ← forIn seams PUnit.unit fun x _ => body x; pure ()) = Except.ok () ↔ _
          constructor
          · intro checked
            obtain ⟨⟨⟩, loop, _⟩ := bind_eq_ok checked
            refine ⟨id, ns, rfl, ?_, ?_⟩
            · first | exact found | rfl
            rintro ⟨q, d⟩ mem
            have yielded := (forInYield_eq_ok body shape seams).mp loop (q, d) mem
            dsimp only [body] at yielded
            split at yielded
            · rename_i good
              simpa using good
            · cases yielded
          · rintro ⟨_, _, h, selected, good⟩
            cases h
            try rw [found] at selected
            cases selected
            rw [(forInYield_eq_ok body shape seams).mpr ?_]
            · rfl
            · rintro ⟨q, d⟩ mem
              have test : (decide (ns.log.length + entries.length <= q)
                  || decide (q < ns.log.length)) = true := by
                simpa using good (q, d) mem
              simp only [body, test, ite_true]
              rfl

private theorem seam_checks {header : Header} {p D : Nat} {tail : List (Nat × Nat)}
    {before : ReplayState} {instr : Instruction}
    (lower : forall seam, seam ∈ tail -> seam.1 < p)
    (ok : checkInstructionSeams header ((p, D) :: tail) before instr = .ok ())
    : checkInstructionSeams header [(p, D)] before instr = .ok ()
      /\ checkInstructionSeams header tail (stretchReplayState p D before)
            (stretchInstruction p D instr)
          = .ok () := by
  cases instr with
  | action step origin =>
      cases step with
      | «local» node input =>
          cases input with
          | append entries =>
              obtain ⟨id, ns, named, found, avoids⟩ := seamTest.mp ok
              constructor
              · apply seamTest.mpr
                exact ⟨id, ns, named, found, fun seam mem => avoids seam (List.mem_cons.mpr (.inl
                  (List.mem_singleton.mp mem)))⟩
              · apply seamTest.mpr
                refine ⟨id, stretchNode p D ns, named, ?_, ?_⟩
                · change (stretchState p D before.state).nodes.lookup id = _
                  simp only [lookup_stretch, found, Option.map_some]
                · intro seam member
                  simp only [stretchNode, stretchLog_length, List.length_map]
                  have h := avoids seam (List.mem_cons_of_mem _ member)
                  have lt := lower seam member
                  by_cases low : ns.log.length <= p
                  · simpa only [stretchIdx, ite_eq_left low] using h
                  · exact .inr (by simp only [stretchIdx, ite_eq_right low]; omega)
          | initAsBackup entries => cases ok
          | sendEntries _ _ => exact ⟨rfl, rfl⟩
          | timeout _ => exact ⟨rfl, rfl⟩
          | nominateSuccessor => exact ⟨rfl, rfl⟩
      | receive _ _ _ => exact ⟨rfl, rfl⟩
      | initAsBackup _ _ _ => exact ⟨rfl, rfl⟩
  | observeNodeState _ _ _ => exact ⟨rfl, rfl⟩
  | observeSends _ _ => exact ⟨rfl, rfl⟩

private theorem seamsValid_spec {seams : List (Nat × Nat)} (ok : seamsValid seams = true)
    : (forall seam, seam ∈ seams -> 1 <= seam.1)
      /\ seams.Pairwise (fun a b => b.1 < a.1) := by
  induction seams with
  | nil => simp
  | cons first tail ih =>
      rcases first with ⟨p, D⟩
      cases tail with
      | nil => simpa [seamsValid] using ok
      | cons second rest =>
          rcases second with ⟨q, E⟩
          simp only [seamsValid, Bool.and_eq_true, decide_eq_true_eq] at ok
          obtain ⟨positive, ordered⟩ := ih ok.2
          have lower : forall seam, seam ∈ (q, E) :: rest -> seam.1 < p := by
            intro seam mem
            rcases List.mem_cons.mp mem with rfl | mem
            · exact ok.1
            · exact Nat.lt_trans ((List.pairwise_cons.mp ordered).1 seam mem) ok.1
          exact ⟨
            fun seam mem =>
              (List.mem_cons.mp mem).elim
                (fun eq =>
                  eq
                  ▸ Nat.le_trans (positive (q, E) List.mem_cons_self) (Nat.le_of_lt ok.1))
                (positive seam),
            List.pairwise_cons.mpr ⟨lower, ordered⟩
          ⟩

private def checkedStep (header : Header) (seams : List (Nat × Nat))
    (before : ReplayState) (instr : Instruction)
    : Except String ReplayState := do
  checkInstructionSeams header seams before instr
  Replay.runInstruction header before instr

private theorem foldlM_flatMap {α β γ : Type} (step : β -> γ -> Except String β)
    (items : List α) (expand : α -> List γ) (start : β)
    : items.foldlM (fun before item => (expand item).foldlM step before) start
      = (items.flatMap expand).foldlM step start := by
  induction items generalizing start with
  | nil => rfl
  | cons x xs ih =>
      rw [List.foldlM_cons, List.flatMap_cons, List.foldlM_append]
      exact congrArg (fun f => (expand x).foldlM step start >>= f) (funext ih)

private def instructions (groups : Array Group) : List Instruction :=
  groups.toList.flatMap fun group => group.instructions.toList

private theorem replayFromChecked_eq (header : Header) (seams : List (Nat × Nat))
    (start : ReplayState) (groups : Array Group)
    : replayFromChecked header seams start groups
      = (instructions groups).foldlM (checkedStep header seams) start := by
  simp only [replayFromChecked, ← Array.foldlM_toList]
  exact foldlM_flatMap (checkedStep header seams) groups.toList
    (fun group => group.instructions.toList) start

private theorem replayFrom_eq (header : Header) (start : ReplayState)
    (groups : Array Group)
    : Replay.replayFrom header start groups
      = (instructions groups).foldlM
          (fun before instr =>
            (Replay.runInstruction header before instr).mapError
              (s!"{instr.origin.label}: " ++ ·)) start := by
  rw [Replay.replayFrom, ← Array.foldlM_toList]
  let step before instr := (Replay.runInstruction header before instr).mapError
    (s!"{instr.origin.label}: " ++ ·)
  have group : Replay.runGroup header = fun before (g : Group) =>
      g.instructions.toList.foldlM step before := by
    funext before g
    rw [Replay.runGroup, ← Array.foldlM_toList]
  rw [group]
  exact foldlM_flatMap step groups.toList (fun g => g.instructions.toList) start

private theorem instructions_stretch (p D : Nat) (groups : Array Group)
    : instructions (stretchGroups p D groups)
      = (instructions groups).map (stretchInstruction p D) := by
  simp only [instructions, stretchGroups, Array.toList_map, List.flatMap_map,
    stretchGroup, List.map_flatMap]

private theorem nodeState_lookup (state : Model.State) (id : NodeID)
    : CCF.MultiNodeTransitionSystem.nodeState state id = state.nodes.lookup id := by
  unfold CCF.MultiNodeTransitionSystem.nodeState
  induction state.nodes with
  | nil => rfl
  | cons row rest ih =>
      rcases row with ⟨node, ns⟩
      simp only [List.find?_cons, List.lookup_cons]
      by_cases eq : node = id
      · subst node
        simp
      · have a : (node == id) = false := Bool.eq_false_iff.mpr (by simpa using eq)
        have b : (id == node) = false := Bool.eq_false_iff.mpr (by simpa using Ne.symm eq)
        rw [a, b]
        exact ih

private def checkAppendEntry (header : Header) (entry : AppendEntryInput)
    : Except String (ForInStep PUnit) := do
  let metadata := entry.content.metadata
  for member in (metadata.configuration.getD ∅ ∪ metadata.retirementConfirmations).sort do
    unless member < header.declared.length do
      throw s!"undeclared model node {member}"
  for (destination, _) in entry.flushes do
    unless destination < header.declared.length do
      throw s!"undeclared model node {destination}"
  pure (.yield PUnit.unit)

private theorem checkAppendEntry_stretch (header : Header) (p D : Nat)
    (entry : AppendEntryInput)
    : checkAppendEntry header (stretchAppend p D entry)
      = checkAppendEntry header entry := by
  unfold checkAppendEntry
  simp only [stretchAppend, List.forIn_map]
  congr 2

private theorem checkAppendEntries_stretch (header : Header) (p D : Nat)
    (entries : List AppendEntryInput)
    : (forIn (entries.map (stretchAppend p D)) PUnit.unit
        (fun entry _ => checkAppendEntry header entry))
      = (forIn entries PUnit.unit (fun entry _ => checkAppendEntry header entry)) := by
  simp only [List.forIn_map, checkAppendEntry_stretch]

private theorem runLocal_stretch {p D : Nat} (header : Header)
    (before after : ReplayState) (name : String) (self : NodeID) (input : Input)
    (safe
      : forall ns, before.state.nodes.lookup self = some ns -> allowedInput p ns input)
    (ok : Replay.ReplayState.run before header (.local self input) name = .ok after)
    : Replay.ReplayState.run (stretchReplayState p D before) header
        (.local self (stretchInput p D input)) name
      = .ok (stretchReplayState p D after) := by
  refine run_stretch header before (.local self input) (.local self (stretchInput p D input))
    name rfl ?_ ok
  intro state ran
  exact networkLocal_stretch header.bootstrap before.state self input
    (fun ns found => safe ns (nodeState_lookup before.state self ▸ found)) ran

private theorem ordinaryLocal (header : Header) (before : ReplayState) (node : String)
    (input : Input) (origin : Origin)
    (ordinary
      : match input with
        | .timeout _ | .nominateSuccessor => True
        | _ => False)
    : Replay.runInstruction header before (.action (.local node input) origin)
      = (do
          let self ← header.nodeId node
          Replay.ReplayState.run before header (.local self input)
            (Step.name (.local node input))) := by
  cases input <;> first | rfl | cases ordinary

private theorem ordinaryLocal_stretch {p D : Nat} (header : Header)
    (before after : ReplayState) (node : String) (input : Input) (origin : Origin)
    (ordinary
      : match input with
        | .timeout _ | .nominateSuccessor => True
        | _ => False)
    (ok
      : Replay.runInstruction header before (.action (.local node input) origin)
        = .ok after)
    : Replay.runInstruction header (stretchReplayState p D before)
        (stretchInstruction p D (.action (.local node input) origin))
      = .ok (stretchReplayState p D after) := by
  obtain ⟨self, named, ran⟩ := bind_eq_ok ((ordinaryLocal header before node input origin ordinary) ▸ ok)
  have unchanged : stretchInput p D input = input := by
    cases input <;> first | rfl | cases ordinary
  rw [stretchInstruction, stretchStep, unchanged, ordinaryLocal _ _ _ _ _ ordinary, named, ok_bind]
  have safe (ns : NodeState) : allowedInput p ns input := by
    cases input <;> first | trivial | cases ordinary
  simpa only [unchanged]
    using runLocal_stretch (p := p) (D := D) header before after
      (Step.name (.local node input)) self input (fun ns _ => safe ns) ran

public theorem runInstruction_stretch {p D : Nat} {header : Header}
    {before after : ReplayState} {instr : Instruction} (_hp : 1 <= p)
    (checked : checkInstructionSeams header [(p, D)] before instr = .ok ())
    (ok : Replay.runInstruction header before instr = .ok after)
    : Replay.runInstruction header (stretchReplayState p D before)
        (stretchInstruction p D instr)
      = .ok (stretchReplayState p D after) := by
  cases instr with
  | observeNodeState node expected origin =>
      simp only [Replay.runInstruction, stretchInstruction] at ok ⊢
      obtain ⟨⟨⟩, observed, rest⟩ := bind_eq_ok ok
      rw [observeState_stretch header node expected before observed]
      cases rest
      rfl
  | observeSends sends origin =>
      exact observeSends_stretch header before after sends origin ok
  | action step origin =>
      cases step with
      | receive source dest packet =>
          simp only [Replay.runInstruction, stretchInstruction, stretchStep] at ok ⊢
          obtain ⟨sender, src, ok⟩ := bind_eq_ok ok
          obtain ⟨receiver, dst, ok⟩ := bind_eq_ok ok
          obtain ⟨envelope, chosen, ok⟩ := bind_eq_ok ok
          rw [src, ok_bind, dst, ok_bind, selectPacket_stretch before sender receiver packet chosen, ok_bind]
          exact run_stretch header before (.deliver envelope) (.deliver (stretchEnvelope p D envelope))
            "receive" rfl (fun _ state => networkDeliver_stretch header.bootstrap before.state envelope state) ok
      | initAsBackup node idx view =>
          simp only [Replay.runInstruction, stretchInstruction, stretchStep] at ok ⊢
          obtain ⟨self, named, ok⟩ := bind_eq_ok ok
          obtain ⟨source, found, ok⟩ := bind_eq_ok ok
          rw [named, ok_bind, initSource_stretch before idx view found, ok_bind]
          have prefixEq : (stretchNode p D source).log.take (stretchIdx p D idx) =
              stretchLog p D (source.log.take idx) := stretchLog_take _ _
          rw [prefixEq]
          exact runLocal_stretch header before after "initAsBackup" self
            (.initAsBackup (source.log.take idx)) (fun _ _ => trivial) ok
      | «local» node input =>
          cases input with
          | initAsBackup _ => cases checked
          | timeout kind =>
              exact ordinaryLocal_stretch header before after node (.timeout kind) origin trivial ok
          | nominateSuccessor =>
              exact ordinaryLocal_stretch header before after node .nominateSuccessor origin trivial ok
          | sendEntries dest index =>
              simp only [Replay.runInstruction, stretchInstruction, stretchStep, stretchInput] at ok ⊢
              obtain ⟨self, named, ran⟩ := bind_eq_ok ok
              rw [named, ok_bind]
              split at ran
              · rename_i declared
                rw [ite_eq_left declared]
                exact runLocal_stretch header before after "sendEntries" self
                  (.sendEntries dest index) (fun _ _ => trivial) ran
              · cases ran
          | append entries =>
              obtain ⟨self, ns, named, found, avoids⟩ := seamTest.mp checked
              simp only [Replay.runInstruction, stretchInstruction, stretchStep, stretchInput] at ok ⊢
              rw [named, ok_bind] at ok ⊢
              have body : (forIn (entries.map (stretchAppend p D)) PUnit.unit
                  (fun entry _ => checkAppendEntry header entry)) =
                (forIn entries PUnit.unit (fun entry _ => checkAppendEntry header entry)) :=
                checkAppendEntries_stretch header p D entries
              change (do
                let _ ← forIn (entries.map (stretchAppend p D)) PUnit.unit
                  (fun entry _ => checkAppendEntry header entry)
                Replay.ReplayState.run (stretchReplayState p D before) header
                  (.local self (stretchInput p D (.append entries))) "append") = _
              rw [body]
              obtain ⟨⟨⟩, prelude, ran⟩ := bind_eq_ok ok
              change (forIn entries PUnit.unit (fun entry _ => checkAppendEntry header entry)) =
                Except.ok PUnit.unit at prelude
              rw [prelude, ok_bind]
              apply runLocal_stretch header before after "append" self (.append entries) _ ran
              intro localState here
              rw [found] at here
              cases here
              exact avoids (p, D) List.mem_cons_self

private theorem fold_stretch {p D : Nat} (hp : 1 <= p) {header : Header}
    {tail : List (Nat × Nat)} (lower : forall seam, seam ∈ tail -> seam.1 < p)
    {before after : ReplayState} {instrs : List Instruction}
    (ok : instrs.foldlM (checkedStep header ((p, D) :: tail)) before = .ok after)
    : (instrs.map (stretchInstruction p D)).foldlM (checkedStep header tail)
        (stretchReplayState p D before)
      = .ok (stretchReplayState p D after) := by
  induction instrs generalizing before with
  | nil => cases ok; rfl
  | cons instr rest ih =>
      rw [List.foldlM_cons] at ok
      obtain ⟨next, first, rest⟩ := bind_eq_ok ok
      obtain ⟨⟨⟩, admissible, run⟩ := bind_eq_ok (show checkedStep header ((p, D) :: tail) before instr
        = .ok next from first)
      obtain ⟨head, tail⟩ := seam_checks lower admissible
      have step := runInstruction_stretch hp head run
      simp only [List.map_cons, List.foldlM_cons, checkedStep, tail, step]
      exact ih rest

private theorem fold_replay (header : Header) (instrs : List Instruction)
    {before after : ReplayState}
    (ok : instrs.foldlM (checkedStep header []) before = .ok after)
    : instrs.foldlM
        (fun st instr =>
          (Replay.runInstruction header st instr).mapError
            (s!"{instr.origin.label}: " ++ ·))
        before
      = .ok after := by
  induction instrs generalizing before with
  | nil => exact ok
  | cons instr rest ih =>
      rw [List.foldlM_cons] at ok
      obtain ⟨next, first, rest⟩ := bind_eq_ok ok
      obtain ⟨⟨⟩, _, run⟩ := bind_eq_ok (show checkedStep header [] before instr = .ok next from first)
      rw [List.foldlM_cons, run]
      exact ih rest

private theorem replayFrom_stretch {header : Header}
    {seams : List (Nat × Nat)} {groups : Array Group} {before after : ReplayState}
    (positive : forall seam, seam ∈ seams -> 1 <= seam.1)
    (ordered : seams.Pairwise (fun a b => b.1 < a.1))
    (ok : replayFromChecked header seams before groups = .ok after)
    : Replay.replayFrom header (stretchReplayStateSeams seams before)
        (stretchGroupsSeams seams groups)
      = .ok (stretchReplayStateSeams seams after) := by
  induction seams generalizing groups before after with
  | nil =>
      rw [replayFromChecked_eq] at ok
      change Replay.replayFrom header before groups = .ok after
      rw [replayFrom_eq]
      exact fold_replay _ _ ok
  | cons seam tail ih =>
      obtain ⟨p, D⟩ := seam
      obtain ⟨lower, orderedTail⟩ := List.pairwise_cons.mp ordered
      have hp := positive (p, D) List.mem_cons_self
      change Replay.replayFrom header
        (stretchReplayStateSeams tail (stretchReplayState p D before))
        (stretchGroupsSeams tail (stretchGroups p D groups))
        = .ok (stretchReplayStateSeams tail (stretchReplayState p D after))
      apply ih (fun seam mem => positive seam (List.mem_cons_of_mem _ mem)) orderedTail
      rw [replayFromChecked_eq, instructions_stretch]
      rw [replayFromChecked_eq] at ok
      exact fold_stretch hp lower ok

private theorem check_stretchSeams {bootstrap : CCF.Finset NodeID} {s : Model.State}
    {seams : List (Nat × Nat)} (positive : forall seam, seam ∈ seams -> 1 <= seam.1)
    (ok : InitInvariant.check bootstrap s = .ok ())
    : InitInvariant.check bootstrap (stretchStateSeams seams s) = .ok () := by
  induction seams generalizing s with
  | nil => exact ok
  | cons seam rest ih =>
      obtain ⟨p, D⟩ := seam
      exact ih (fun seam mem => positive seam (List.mem_cons_of_mem _ mem))
        (check_stretch (positive (p, D) List.mem_cons_self) ok)

private theorem stretch_start (seams : List (Nat × Nat)) (s : Model.State)
    : stretchReplayStateSeams seams { state := s }
      = { state := stretchStateSeams seams s } := by
  induction seams generalizing s with
  | nil => rfl
  | cons seam rest ih =>
      obtain ⟨p, D⟩ := seam
      exact ih (stretchState p D s)

public theorem certifyStretched_sound (header : Header) (checkInvariant : Bool)
    (s0 : Model.State) (compressed original : Array Group)
    (seams : List (Nat × Nat)) (final : ReplayState)
    (success
      : certifyStretched header checkInvariant s0 compressed seams original = .ok final)
    : (checkInvariant = true
        -> InitInvariant.check header.bootstrap (stretchStateSeams seams s0) = .ok ())
      /\ exists actions,
          ValidInstructions header { state := stretchStateSeams seams s0 }
            (original.toList.flatMap fun group => group.instructions.toList)
            actions (stretchReplayStateSeams seams final)
          /\ CCF.Execution.Run (Model.transitionSystem header.bootstrap [])
              (stretchStateSeams seams s0) actions
              (stretchReplayStateSeams seams final).state := by
  unfold certifyStretched at success
  dsimp only at success
  split at success
  · rename_i valid
    split at success
    · rename_i same
      obtain ⟨positive, ordered⟩ := seamsValid_spec valid
      obtain ⟨invariant, checked⟩ :
          (checkInvariant = true -> InitInvariant.check header.bootstrap s0 = .ok ())
          /\ replayFromChecked header seams { state := s0 } compressed = .ok final := by
        cases checkInvariant with
        | false =>
            refine ⟨?_, success⟩
            intro impossible
            cases impossible
        | true =>
            obtain ⟨⟨⟩, inv, ran⟩ := bind_eq_ok success
            exact ⟨fun _ => inv, ran⟩
      refine ⟨fun enabled => check_stretchSeams positive (invariant enabled), ?_⟩
      have replayed := replayFrom_stretch positive ordered checked
      rw [stretch_start, sameGroups_eq same] at replayed
      exact Certificate.replayFrom_sound header _ original _ replayed
    · cases success
  · cases success

end Replay

end Consensus.MidTrace.Proofs.Stretch
