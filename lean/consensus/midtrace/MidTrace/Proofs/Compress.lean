module

-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

public import MidTrace.Encoder.Encode

import all MidTrace.Encoder.Compress
import all MidTrace.Proofs.Stretch
import all Consensus.Replay.Interpreter
import all MidTrace.Model.InitInvariant

@[expose] public section

/-!
The compressor's round-trip test identifies the stretched trace. Its gap check
also provides the observation and index bounds needed to validate each append
during replay. Reflection additionally checks that stretching cannot turn a
failed observation, packet selection, or disabled model action into a success.
-/

namespace Consensus.MidTrace.Proofs.Compress

open Model.Node
open Properties
open Replay (Group Header Instruction Origin ReplayState StateSnapshot Step)
open Stretch (bind_eq_ok ok_bind mapError_success)

private theorem pair_stretch (p D : Nat) (i j : NodeID) (a b : NodeState)
    : Stretch.checkPair (i, stretchNode p D a) (j, stretchNode p D b)
      = Stretch.checkPair (i, a) (j, b) := by
  have comparable (k : Nat) :
      ((stretchLog p D a.log).take (stretchIdx p D k)
          == (stretchLog p D b.log).take (stretchIdx p D k))
        = (a.log.take k == b.log.take k) := by
    rw [Stretch.stretchLog_take, Stretch.stretchLog_take]
    apply Bool.eq_iff_iff.mpr
    simp only [beq_iff_eq]
    exact ⟨Stretch.stretchLog_injective, congrArg _⟩
  unfold Stretch.checkPair
  simp only [stretchNode, ← Stretch.idx_min, comparable]

private theorem forIn_map_congr {α β σ : Type} {m : Type → Type} [Monad m]
    [LawfulMonad m] (xs : List α) (f : α → β) (a : α → σ → m (ForInStep σ))
    (b : β → σ → m (ForInStep σ)) (init : σ) (h : ∀ x s, b (f x) s = a x s)
    : forIn (xs.map f) init b = forIn xs init a := by
  rw [List.forIn_map]
  congr
  funext x s
  exact h x s

private theorem check_stretch_eq (p D : Nat) (hp : 1 ≤ p)
    (bootstrap : CCF.Finset NodeID) (s : Model.State)
    : InitInvariant.check bootstrap (stretchState p D s)
      = InitInvariant.check bootstrap s := by
  let f : NodeID × NodeState → NodeID × NodeState := fun (i, a) => (i, stretchNode p D a)
  let nodes := s.nodes
  change (Stretch.checkTable bootstrap (nodes.map f) >>= fun _ =>
      (s.network.map (stretchEnvelope p D)).forM (InitInvariant.checkMessage (stretchState p D s)))
    = (Stretch.checkTable bootstrap nodes >>= fun _ => s.network.forM (InitInvariant.checkMessage s))
  rw [Stretch.forM_map_check _ _ (InitInvariant.checkMessage s) _
    (Stretch.checkMessage_stretch (p := p) (D := D) s)]
  congr 1
  unfold Stretch.checkTable
  apply forIn_map_congr
  rintro ⟨i, a⟩ _
  change Stretch.checkRow bootstrap (nodes.map f) (i, stretchNode p D a)
    = Stretch.checkRow bootstrap nodes (i, a)
  unfold Stretch.checkRow
  dsimp only
  rw [Stretch.checkNode_stretch hp]
  have pair : (forIn (nodes.map f) PUnit.unit fun y _ =>
      Stretch.checkPair (i, stretchNode p D a) y)
      = (forIn nodes PUnit.unit fun y _ => Stretch.checkPair (i, a) y) := by
    apply forIn_map_congr
    rintro ⟨j, b⟩ _
    exact pair_stretch p D i j a b
  rw [pair]

/-- Insertion of filler entries preserves every initial-invariant check, including failures. -/
theorem check_stretchSeams_eq {seams : List (Nat × Nat)}
    (valid : seamsValid seams = true) (bootstrap : CCF.Finset NodeID) (s : Model.State)
    : InitInvariant.check bootstrap (stretchStateSeams seams s)
      = InitInvariant.check bootstrap s := by
  have pos := (Stretch.seamsValid_spec valid).1
  clear valid
  revert pos
  induction seams generalizing s with
  | nil => intro _; rfl
  | cons seam rest ih =>
      intro pos
      obtain ⟨p, D⟩ := seam
      change InitInvariant.check bootstrap (stretchStateSeams rest (stretchState p D s)) = _
      rw [ih _ (fun t ht => pos t (List.mem_cons_of_mem _ ht)),
        check_stretch_eq p D (pos (p, D) List.mem_cons_self)]

theorem check_stretchSeams_iff {seams : List (Nat × Nat)}
    (valid : seamsValid seams = true) (header : Header) (s : Model.State)
    : InitInvariant.check header.bootstrap (stretchStateSeams seams s) = .ok ()
      ↔ InitInvariant.check header.bootstrap s = .ok () := by
  rw [check_stretchSeams_eq valid]

/-- Compressing indices preserves each instruction's actor and therefore the pending
actor carried into the next group, including when a group has no send observation. -/
private theorem validateInputs_map (header : Header) (groups : Array Group)
    (f : Nat → Nat)
    : Gen.validateInputs header (groups.map (compressGroup f))
      = Gen.validateInputs header groups := by
  unfold Gen.validateInputs
  simp only [Array.forIn_map, compressGroup]
  congr 1
  funext _
  congr 1
  congr 1
  funext g pendingActor
  try simp only [Array.forIn_map]
  congr 1
  congr 1
  funext inst pending
  cases inst with
  | observeSends _ _ | observeNodeState _ _ _ => rfl
  | action step _ =>
      cases step with
      | receive _ _ _ | initAsBackup _ _ _ => rfl
      | «local» node input => cases input <;> rfl

private def shiftSum (seams : List (Nat × Nat)) : Nat := (seams.map Prod.snd).sum

private def seamGaps : List (Nat × Nat) → List (Nat × Nat)
  | [] => []
  | (p, d) :: rest => (p + shiftSum rest, p + shiftSum rest + d) :: seamGaps rest

private theorem forIn_id_invariant {α σ : Type} (xs : List α)
    (body : α → σ → Id (ForInStep σ)) (P : σ → Prop)
    (preserve
      : ∀ x s,
          P s
          → match (body x s).run with
            | .done t | .yield t => P t) (s : σ) (init : P s)
    : P ((forIn xs s body).run) := by
  induction xs generalizing s with
  | nil => exact init
  | cons x xs ih =>
      rw [List.forIn_cons, Id.run_bind]
      have h := preserve x s init
      cases hb : (body x s).run with
      | done t => rw [hb] at h; exact h
      | yield t => rw [hb] at h; exact ih t h

private abbrev Cuts := Array (Nat × Nat) × Array (Nat × Nat) × Array (Nat × Nat) × Nat

private def dedup (raw : Array Nat) : Array Nat :=
  Id.run do
    let mut pts := #[]
    for x in raw do
      if pts.back? != some x then pts := pts.push x
    return pts

private def cutStep (pts : Array Nat) (k i : Nat) (acc : Cuts) : Id (ForInStep Cuts) :=
  let (cuts, gaps, seams, shift) := acc
  let a := pts[i]!
  let b := pts[i + 1]!
  if b - a > 2 * k + 1 then
    let p := a + k
    let d := b - a - (2 * k + 1)
    if p - shift >= 1 && d > 0 then
      pure
        (.yield
          (cuts.push (p, d), gaps.push (p, p + d), seams.push (p - shift, d), shift + d))
    else
      pure (.yield acc)
  else
    pure (.yield acc)

private def collectCuts (pts : Array Nat) (k : Nat) : Cuts :=
  (forIn [0:pts.size - 1] (#[], #[], #[], 0) (cutStep pts k)).run

private theorem collectCuts_spec (pts : Array Nat) (k : Nat)
    : let (_, gaps, seams, shift) := collectCuts pts k
      gaps.toList.reverse = seamGaps seams.toList.reverse
      ∧ shift = shiftSum seams.toList.reverse := by
  unfold collectCuts
  rw [Std.Legacy.Range.forIn_eq_forIn_range']
  let P (acc : Cuts) := acc.2.1.toList.reverse = seamGaps acc.2.2.1.toList.reverse
    ∧ acc.2.2.2 = shiftSum acc.2.2.1.toList.reverse
  change P _
  apply forIn_id_invariant _ _ P _ _ ⟨rfl, rfl⟩
  intro i acc inv
  obtain ⟨cuts, gaps, seams, shift⟩ := acc
  rcases inv with ⟨hg, hs⟩
  dsimp only at hg hs
  by_cases wide : pts[i + 1]! - pts[i]! > 2 * k + 1
  · by_cases h : (decide (pts[i]! + k - shift >= 1)
        && decide (pts[i + 1]! - pts[i]! - (2 * k + 1) > 0)) = true
    · simp only [cutStep, wide, h, ite_true, Id.run_pure]
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      simp only [P, Array.toList_push, List.reverse_append, List.reverse_singleton, List.singleton_append,
        seamGaps, shiftSum, List.map_cons, List.sum_cons]
      rw [hg, show (seams.toList.reverse.map Prod.snd).sum = shift from hs.symm]
      constructor
      · congr 2 <;> omega
      · omega
    · simpa only [cutStep, wide, h, ite_true, Bool.false_eq_true, ite_false, Id.run_pure] using And.intro hg hs
  · simpa only [cutStep, wide, ite_false, Id.run_pure] using And.intro hg hs

private theorem compressGroups_spec {original compressed : Array Group} {margin : Nat}
    {seams : List (Nat × Nat)} (h : compressGroups original margin = (compressed, seams))
    : (compressed = original ∧ seams = [])
      ∨ (∃ f, compressed = original.map (compressGroup f))
        ∧ seamsValid seams = true
        ∧ stretchGroupsSeams seams compressed = original
        ∧ ∃ gaps : Array (Nat × Nat),
            gaps.toList.reverse = seamGaps seams
            ∧ gapsAdmissible original gaps = true := by
  unfold compressGroups at h
  dsimp only at h
  split at h
  · cases h; exact .inl ⟨rfl, rfl⟩
  · rename_i _
    simp only [Id.run_bind] at h
    let cuts := collectCuts (dedup ((mentionedIndices original).qsort (· < ·))) (max margin 3)
    let asc := cuts.2.2.1
    let gaps := cuts.2.1
    let mapped := original.map (compressGroup (compressIdx cuts.1))
    change (if asc.isEmpty then (original, []) else
      if gapsAdmissible original gaps then
        if seamsValid asc.toList.reverse && stretchGroupsSeams asc.toList.reverse mapped == original
          then (mapped, asc.toList.reverse) else (original, [])
      else (original, [])) = (compressed, seams) at h
    split at h
    · cases h; exact .inl ⟨rfl, rfl⟩
    · rename_i nonempty
      split at h
      · rename_i admissible
        split at h
        · rename_i roundtrip
          simp only [Bool.and_eq_true, beq_iff_eq] at roundtrip
          obtain ⟨hc, hs⟩ := Prod.mk.inj h
          refine .inr ⟨⟨_, hc.symm⟩, hs ▸ roundtrip.1, hc ▸ hs ▸ roundtrip.2, gaps, ?_, admissible⟩
          rw [← hs]
          exact (collectCuts_spec _ _).1
        · cases h; exact .inl ⟨rfl, rfl⟩
      · cases h; exact .inl ⟨rfl, rfl⟩

theorem compressGroups_validateInputs {header : Header}
    {original compressed : Array Group} {margin : Nat} {seams : List (Nat × Nat)}
    (h : compressGroups original margin = (compressed, seams))
    (validated : Gen.validateInputs header original = .ok ())
    : Gen.validateInputs header compressed = .ok () := by
  rcases compressGroups_spec h with ⟨rfl, _⟩ | ⟨⟨f, rfl⟩, _⟩
  · exact validated
  · rwa [validateInputs_map]

private abbrev Previous := Option (String × Nat)

private def nextObs : Instruction → Previous
  | .observeNodeState node snap _ => snap.last_idx.map (node, ·)
  | _ => none

private def Allowed (fits : Nat → Nat → Prop) (prev : Previous) : Instruction → Prop
  | .action (.local node (.append es)) _ =>
      ∃ len, prev = some (node, len) ∧ fits len es.length
  | .action (.local _ (.initAsBackup _)) _ => False
  | _ => True

private def Admissible (fits : Nat → Nat → Prop) : Previous → List Instruction → Prop
  | _, [] => True
  | prev, i :: is => Allowed fits prev i ∧ Admissible fits (nextObs i) is

private def avoids (gaps : List (Nat × Nat)) (len count : Nat) : Prop :=
  ∀ gap ∈ gaps, len + count ≤ gap.1 ∨ gap.2 < len

private def gapStep (len count : Nat) (gap : Nat × Nat) (_ : Option Bool × Unit)
    : Id (ForInStep (Option Bool × Unit)) :=
  if len + count <= gap.1 || gap.2 < len then
    pure (.yield (none, ()))
  else
    pure (.done (some false, ()))

open Classical in
private theorem gapLoop (gaps : List (Nat × Nat)) (len count : Nat)
    : (forIn gaps (none, ()) (gapStep len count)).run
      = if avoids gaps len count then (none, ()) else (some false, ()) := by
  classical
  induction gaps with
  | nil => simp [avoids]
  | cons g gs ih =>
      obtain ⟨lo, hi⟩ := g
      rw [List.forIn_cons, Id.run_bind]
      by_cases good : len + count ≤ lo ∨ hi < len
      · have hb : (decide (len + count ≤ lo) || decide (hi < len)) = true := by
          simpa only [Bool.or_eq_true, decide_eq_true_eq] using good
        simp only [gapStep, hb, ite_true, Id.run_pure]
        rw [ih]
        simp [avoids, good]
      · have hb : (decide (len + count ≤ lo) || decide (hi < len)) ≠ true := by
          simpa only [Bool.or_eq_true, decide_eq_true_eq, ne_eq] using good
        simp [gapStep, hb, avoids, good, Id.run_pure]

private def admissibleStep (gs : Array (Nat × Nat)) (i : Instruction)
    (acc : Option Bool × Previous)
    : Id (ForInStep (Option Bool × Previous)) := do
  let prev := acc.2
  match i with
  | .observeNodeState node snap _ => return .yield (none, snap.last_idx.map (node, ·))
  | .observeSends _ _ => return .yield (none, none)
  | .action step _ =>
      match step with
      | .local node (.append es) =>
          match prev with
          | some (obsNode, len) =>
              if obsNode != node then return .done (some false, prev)
              let result ← forIn gs (none, ()) (gapStep len es.length)
              match result.1 with
              | some b => return .done (some b, prev)
              | none => return .yield (none, none)
          | none => return .done (some false, prev)
      | .local _ (.initAsBackup _) => return .done (some false, prev)
      | _ => return .yield (none, none)

open Classical in
private theorem admissibleStep_spec (gs : Array (Nat × Nat)) (i : Instruction)
    (prev : Previous) (k : Option Bool × Previous → Bool)
    : (match (admissibleStep gs i (none, prev)).run with
        | .done b => b.1.getD true
        | .yield b => k b)
      = if Allowed (avoids gs.toList) prev i then k (none, nextObs i) else false := by
  classical
  cases i with
  | observeNodeState _ _ _ | observeSends _ _ => simp [admissibleStep, Allowed, nextObs]
  | action step o =>
      cases step with
      | receive _ _ _ | initAsBackup _ _ _ => simp [admissibleStep, Allowed, nextObs]
      | «local» node input =>
          cases input with
          | initAsBackup _ | timeout _ | sendEntries _ _ | nominateSuccessor =>
              simp [admissibleStep, Allowed, nextObs]
          | append es =>
              cases prev with
              | none => simp [admissibleStep, Allowed]
              | some prev =>
                  obtain ⟨who, len⟩ := prev
                  by_cases eq : who = node
                  · subst who
                    simp only [admissibleStep, nextObs, bne_self_eq_false, Bool.false_eq_true,
                      ite_false, Id.run_bind, ← Array.forIn_toList, gapLoop, Allowed, Option.some.injEq,
                      Prod.mk.injEq, true_and, exists_eq_left']
                    by_cases good : avoids gs.toList len es.length <;> simp [good]
                  · have test : (who != node) = true := by simpa using eq
                    simp [admissibleStep, test, Allowed, eq]

private theorem admissibleLoop (gs : Array (Nat × Nat)) (is : List Instruction)
    (prev : Previous)
    : ((forIn is (none, prev) (admissibleStep gs)).run.1.getD true = true)
      ↔ Admissible (avoids gs.toList) prev is := by
  classical
  induction is generalizing prev with
  | nil => simp [Admissible, List.forIn_nil, Id.run_pure]
  | cons i is ih =>
      rw [List.forIn_cons, Id.run_bind]
      have step := admissibleStep_spec gs i prev (fun b =>
        (forIn is b (admissibleStep gs)).run.1.getD true)
      simp only [Admissible]
      cases eq : (admissibleStep gs i (none, prev)).run with
      | done b =>
          change b.1.getD true = true ↔ _
          rw [eq] at step
          change b.1.getD true = _ at step
          rw [step]
          by_cases ok : Allowed (avoids gs.toList) prev i <;> simp [ok, ih]
      | yield b =>
          change (forIn is b (admissibleStep gs)).run.1.getD true = true ↔ _
          rw [eq] at step
          change (forIn is b (admissibleStep gs)).run.1.getD true = _ at step
          rw [step]
          by_cases ok : Allowed (avoids gs.toList) prev i <;> simp [ok, ih]

private theorem gaps_spec {groups : Array Group} {gs : Array (Nat × Nat)}
    (ok : gapsAdmissible groups gs = true) (g : Group) (mem : g ∈ groups.toList)
    : Admissible (avoids gs.toList) none g.instructions.toList := by
  unfold gapsAdmissible at ok
  rw [← Array.all_toList, List.all_eq_true] at ok
  have hg := ok g mem
  simp only [Id.run_bind] at hg
  conv at hg =>
    pattern (forIn g.instructions _ _)
    tactic =>
      refine Eq.trans ?_ (rfl : forIn g.instructions (none, none) (admissibleStep gs) = _)
      congr 1
      funext i acc
      cases i with
      | observeNodeState _ _ _ | observeSends _ _ => rfl
      | action step o =>
          cases step with
          | receive _ _ _ | initAsBackup _ _ _ => rfl
          | «local» node input =>
              cases input with
              | initAsBackup _ | timeout _ | sendEntries _ _ | nominateSuccessor => rfl
              | append es =>
                  rcases acc with ⟨prior, _ | ⟨who, len⟩⟩
                  · rfl
                  · simp only [admissibleStep]
                    congr 1
                    congr 1
                    funext x
                    cases x.1 <;> rfl
  apply (admissibleLoop gs _ _).mp
  rw [Array.forIn_toList]
  generalize (forIn g.instructions (none, none) (admissibleStep gs)).run.1 = out at hg ⊢
  cases out <;> exact hg

private def idxSeams (ss : List (Nat × Nat)) (len : Nat) : Nat :=
  ss.foldl (fun x (p, d) => stretchIdx p d x) len

private theorem idxSeams_above (ss : List (Nat × Nat)) (len : Nat)
    (above : ∀ s ∈ ss, s.1 < len)
    : idxSeams ss len = len + shiftSum ss := by
  induction ss generalizing len with
  | nil => rfl
  | cons s ss ih =>
      obtain ⟨p, d⟩ := s
      have hp := above (p, d) List.mem_cons_self
      have ht (s : Nat × Nat) (hs : s ∈ ss) := above s (List.mem_cons_of_mem _ hs)
      change idxSeams ss (stretchIdx p d len) = _
      rw [show stretchIdx p d len = len + d by simp [stretchIdx, Nat.not_le.mpr hp]]
      rw [ih _ (fun s hs => by have := ht s hs; omega)]
      simp [shiftSum, Nat.add_assoc]

/-- In original coordinates, avoiding all gaps precludes crossing a compressed seam. -/
private theorem avoids_seams (ss : List (Nat × Nat)) (len count : Nat)
    (descending : ss.Pairwise (fun a b => b.1 < a.1))
    (good : avoids (seamGaps ss) (idxSeams ss len) count)
    : ∀ s ∈ ss, len + count ≤ s.1 ∨ s.1 < len := by
  induction ss with
  | nil => simp
  | cons seam ss ih =>
      obtain ⟨p, d⟩ := seam
      obtain ⟨lower, ordered⟩ := List.pairwise_cons.mp descending
      by_cases hp : p < len
      · intro s hs
        rcases List.mem_cons.mp hs with rfl | hs
        · exact .inr hp
        · exact .inr (Nat.lt_trans (lower _ hs) hp)
      · have idx : idxSeams ((p, d) :: ss) len = idxSeams ss len := by
          change idxSeams ss (stretchIdx p d len) = _
          rw [show stretchIdx p d len = len by simp [stretchIdx, Nat.le_of_not_gt hp]]
        rw [idx] at good
        have tail := ih ordered (fun s hs => good s (List.mem_cons_of_mem _ hs))
        intro s hs
        rcases List.mem_cons.mp hs with rfl | hs
        · left
          change len + count ≤ p
          apply Nat.le_of_not_gt
          intro cross
          have above (t : Nat × Nat) (ht : t ∈ ss) : t.1 < len := by
            rcases tail t ht with h | h
            · have := lower t ht
              omega
            · exact h
          have atGap := good (p + shiftSum ss, p + shiftSum ss + d)
            (show _ ∈ seamGaps ((p, d) :: ss) from List.mem_cons_self)
          rw [idxSeams_above ss len above] at atGap
          dsimp only at atGap
          omega
        · exact tail s hs

private def stretchPrev (p d : Nat) (prev : Previous) : Previous :=
  prev.map fun (node, len) => (node, stretchIdx p d len)

private theorem nextObs_stretch (p d : Nat) (i : Instruction)
    : nextObs (stretchInstruction p d i) = stretchPrev p d (nextObs i) := by
  cases i with
  | observeNodeState node snap _ => cases snap.last_idx <;> simp [stretchInstruction,
      nextObs, stretchPrev, stretchSnapshot, Option.map_map, Function.comp_def]
  | action _ _ | observeSends _ _ => rfl

private theorem allowed_stretch_iff (p d : Nat) (fits : Nat → Nat → Prop)
    (prev : Previous) (i : Instruction)
    : Allowed fits (stretchPrev p d prev) (stretchInstruction p d i)
      ↔ Allowed (fun len n => fits (stretchIdx p d len) n) prev i := by
  cases i with
  | observeNodeState _ _ _ | observeSends _ _ => simp [Allowed, stretchInstruction]
  | action step o =>
      cases step with
      | receive _ _ _ | initAsBackup _ _ _ =>
          simp [Allowed, stretchInstruction, stretchStep]
      | «local» node input =>
          cases input with
          | initAsBackup _ | timeout _ | sendEntries _ _ | nominateSuccessor =>
              simp [Allowed, stretchInstruction, stretchStep, stretchInput]
          | append es =>
              rcases prev with _ | ⟨who, len⟩
              · simp [Allowed, stretchInstruction, stretchStep, stretchInput, stretchPrev]
              · simp [Allowed, stretchInstruction, stretchStep, stretchInput, stretchPrev,
                  and_assoc]

private theorem admissible_unstretch (p d : Nat) (fits : Nat → Nat → Prop)
    (prev : Previous) (is : List Instruction)
    (h : Admissible fits (stretchPrev p d prev) (is.map (stretchInstruction p d)))
    : Admissible (fun len n => fits (stretchIdx p d len) n) prev is := by
  induction is generalizing prev with
  | nil => trivial
  | cons i is ih =>
      simp only [List.map_cons, Admissible, nextObs_stretch] at h ⊢
      exact ⟨(allowed_stretch_iff p d fits prev i).mp h.1, ih _ h.2⟩

private def groupSeams (ss : List (Nat × Nat)) (g : Group) : Group :=
  ss.foldl (fun g (p, d) => stretchGroup p d g) g

private theorem groupsSeams_map (ss : List (Nat × Nat)) (gs : Array Group)
    : stretchGroupsSeams ss gs = gs.map (groupSeams ss) := by
  induction ss generalizing gs with
  | nil =>
      change gs = gs.map id
      simp
  | cons seam ss ih =>
      obtain ⟨p, d⟩ := seam
      change stretchGroupsSeams ss (gs.map (stretchGroup p d)) = _
      rw [ih, Array.map_map]
      rfl

private theorem admissible_groupSeams (ss : List (Nat × Nat)) (fits : Nat → Nat → Prop)
    (g : Group) (h : Admissible fits none (groupSeams ss g).instructions.toList)
    : Admissible (fun len n => fits (idxSeams ss len) n) none g.instructions.toList := by
  induction ss generalizing g with
  | nil => exact h
  | cons seam ss ih =>
      obtain ⟨p, d⟩ := seam
      have h := ih (stretchGroup p d g) h
      rw [stretchGroup, Array.toList_map] at h
      exact admissible_unstretch p d _ none _ h

private theorem admissible_mono {f g : Nat → Nat → Prop}
    (impl : ∀ len n, f len n → g len n) {prev : Previous} {is : List Instruction}
    (h : Admissible f prev is)
    : Admissible g prev is := by
  induction is generalizing prev with
  | nil => trivial
  | cons i is ih =>
      refine ⟨?_, ih h.2⟩
      have test := h.1
      cases i with
      | observeNodeState _ _ _ | observeSends _ _ => trivial
      | action step _ =>
          cases step with
          | receive _ _ _ | initAsBackup _ _ _ => trivial
          | «local» _ input =>
              cases input with
              | append es =>
                  obtain ⟨len, eq, fit⟩ := test
                  exact ⟨len, eq, impl _ _ fit⟩
              | initAsBackup _ => exact test
              | timeout _ | sendEntries _ _ | nominateSuccessor => trivial

private def noCross (ss : List (Nat × Nat)) (len count : Nat) : Prop :=
  ∀ s ∈ ss, len + count ≤ s.1 ∨ s.1 < len

private theorem compressed_admissible {original compressed : Array Group}
    {seams : List (Nat × Nat)} {gaps : Array (Nat × Nat)}
    (valid : seamsValid seams = true)
    (roundtrip : stretchGroupsSeams seams compressed = original)
    (geometry : gaps.toList.reverse = seamGaps seams)
    (safe : gapsAdmissible original gaps = true) (g : Group) (mem : g ∈ compressed.toList)
    : Admissible (noCross seams) none g.instructions.toList := by
  have listed : groupSeams seams g ∈ original.toList := by
    rw [← roundtrip, groupsSeams_map, Array.toList_map]
    exact List.mem_map.mpr ⟨g, mem, rfl⟩
  apply admissible_mono (f := fun len n => avoids gaps.toList (idxSeams seams len) n)
  · intro len n ok
    apply avoids_seams seams len n (Stretch.seamsValid_spec valid).2
    intro s hs
    exact ok s (List.mem_reverse.mp (geometry ▸ hs))
  · exact admissible_groupSeams seams _ g (gaps_spec safe _ listed)

private def Observed (header : Header) (r : ReplayState) (prev : Previous) : Prop :=
  ∀ node len,
    prev = some (node, len)
    → ∃ id ns,
        header.nodeId node = .ok id
        ∧ r.state.nodes.lookup id = some ns
        ∧ ns.log.length = len

private theorem observe_last {header : Header} {r : ReplayState} {node : String}
    {snap : StateSnapshot} {len : Nat} (reading : snap.last_idx = some len)
    (ok : Replay.observeState header node snap r = .ok ())
    : ∃ id ns,
        header.nodeId node = .ok id
        ∧ r.state.nodes.lookup id = some ns
        ∧ ns.log.length = len := by
  unfold Replay.observeState at ok
  obtain ⟨ns, found, ok⟩ := bind_eq_ok ok
  obtain ⟨_, _, ok⟩ := bind_eq_ok ok
  obtain ⟨_, _, ok⟩ := bind_eq_ok ok
  obtain ⟨_, _, ok⟩ := bind_eq_ok ok
  obtain ⟨_, _, ok⟩ := bind_eq_ok ok
  obtain ⟨_, last, _⟩ := bind_eq_ok ok
  unfold Replay.lookup at found
  obtain ⟨id, named, found⟩ := bind_eq_ok found
  refine ⟨id, ns, named, ?_, ?_⟩
  · rw [← Stretch.nodeState_lookup]
    split at found
    · rename_i s h
      cases found
      exact h
    · cases found
  · rw [reading] at last
    unfold Replay.check at last
    dsimp only at last
    split at last
    · rename_i eq
      exact (beq_iff_eq.mp eq).symm
    · cases last

private theorem observed_next {header : Header} {before after : ReplayState}
    {i : Instruction} (ok : Replay.runInstruction header before i = .ok after)
    : Observed header after (nextObs i) := by
  intro node len prev
  cases i with
  | action _ _ | observeSends _ _ => cases prev
  | observeNodeState who snap o =>
      cases reading : snap.last_idx with
      | none => simp [nextObs, reading] at prev
      | some n =>
          simp only [nextObs, reading, Option.map_some, Option.some.injEq, Prod.mk.injEq] at prev
          obtain ⟨rfl, rfl⟩ := prev
          obtain ⟨⟨⟩, seen, same⟩ := bind_eq_ok (show
            (Replay.observeState header who snap before >>= fun _ => pure before) = .ok after from ok)
          cases same
          exact observe_last reading seen

private theorem append_node {header : Header} {before after : ReplayState} {node : String}
    {es : List AppendEntryInput} {o : Origin}
    (ok
      : Replay.runInstruction header before (.action (.local node (.append es)) o)
        = .ok after)
    : ∃ id ns, header.nodeId node = .ok id ∧ before.state.nodes.lookup id = some ns := by
  simp only [Replay.runInstruction] at ok
  obtain ⟨id, named, ok⟩ := bind_eq_ok ok
  obtain ⟨_, _, ran⟩ := bind_eq_ok ok
  unfold Replay.ReplayState.run at ran
  split at ran
  · rename_i s next
    change Stretch.applyNode before.state id (.internal (.append es)) before.state.network = some s at next
    obtain ⟨ns, present, _⟩ := Option.bind_eq_some_iff.mp next
    exact ⟨id, ns, named, (Stretch.nodeState_lookup _ _) ▸ present⟩
  · cases ran

private theorem instruction_checked {header : Header} {seams : List (Nat × Nat)}
    {before after : ReplayState} {prev : Previous} {i : Instruction}
    (safe : seams = [] ∨ Allowed (noCross seams) prev i)
    (obs : Observed header before prev)
    (ran : Replay.runInstruction header before i = .ok after)
    : checkInstructionSeams header seams before i = .ok () := by
  cases i with
  | observeSends _ _ | observeNodeState _ _ _ => rfl
  | action step o =>
      cases step with
      | receive _ _ _ | initAsBackup _ _ _ => rfl
      | «local» node input =>
          cases input with
          | timeout _ | sendEntries _ _ | nominateSuccessor => rfl
          | initAsBackup _ =>
              rcases safe with rfl | bad
              · rfl
              · exact False.elim bad
          | append es =>
              apply Stretch.seamTest.mpr
              rcases safe with rfl | ⟨len, eq, fit⟩
              · obtain ⟨id, ns, named, found⟩ := append_node ran
                exact ⟨id, ns, named, found, by simp⟩
              · obtain ⟨id, ns, named, found, size⟩ := obs node len eq
                exact ⟨id, ns, named, found, size.symm ▸ fit⟩

private def locatedStep (header : Header) (before : ReplayState) (i : Instruction)
    : Except String ReplayState :=
  (Replay.runInstruction header before i).mapError (s!"{i.origin.label}: " ++ ·)

private theorem fold_checked {header : Header} {seams : List (Nat × Nat)}
    {is : List Instruction} {prev : Previous} {before after : ReplayState}
    (safe : seams = [] ∨ Admissible (noCross seams) prev is)
    (obs : Observed header before prev)
    (ran : is.foldlM (locatedStep header) before = .ok after)
    : is.foldlM (Stretch.checkedStep header seams) before = .ok after := by
  induction is generalizing before prev with
  | nil => exact ran
  | cons i is ih =>
      rw [List.foldlM_cons] at ran ⊢
      obtain ⟨next, first, rest⟩ := bind_eq_ok ran
      have step := mapError_success first
      have check := instruction_checked (safe.imp id And.left) obs step
      have nextChecked : Stretch.checkedStep header seams before i = .ok next := by
        unfold Stretch.checkedStep
        rw [check, ok_bind, step]
      rw [nextChecked, ok_bind]
      exact ih (safe.imp id And.right) (observed_next step) rest

private theorem replay_checked {header : Header} {seams : List (Nat × Nat)}
    {groups : Array Group} {before after : ReplayState}
    (safe
      : seams = []
        ∨ ∀ g ∈ groups.toList, Admissible (noCross seams) none g.instructions.toList)
    (ran : Replay.replayFrom header before groups = .ok after)
    : replayFromChecked header seams before groups = .ok after := by
  have group : Replay.runGroup header = fun r (g : Group) =>
      g.instructions.toList.foldlM (locatedStep header) r := by
    funext before g
    rw [Replay.runGroup, ← Array.foldlM_toList]
    rfl
  simp only [Replay.replayFrom, group, ← Array.foldlM_toList] at ran
  simp only [replayFromChecked, ← Array.foldlM_toList]
  change groups.toList.foldlM (fun r g => g.instructions.toList.foldlM
    (Stretch.checkedStep header seams) r) before = .ok after
  generalize groups.toList = gs at safe ran ⊢
  induction gs generalizing before with
  | nil => exact ran
  | cons g gs ih =>
      rw [List.foldlM_cons] at ran ⊢
      obtain ⟨next, first, rest⟩ := bind_eq_ok ran
      rw [fold_checked (prev := none) (safe.imp id (fun h => h g List.mem_cons_self))
        (by simp [Observed]) first, ok_bind]
      exact ih (safe.imp id (fun h g hg => h g (List.mem_cons_of_mem _ hg))) rest

/-- Every successful replay of a compressor output also passes the seam checks. -/
theorem compressGroups_replayFromChecked {header : Header}
    {original compressed : Array Group} {margin : Nat} {seams : List (Nat × Nat)}
    {before after : ReplayState}
    (h : compressGroups original margin = (compressed, seams))
    (ran : Replay.replayFrom header before compressed = .ok after)
    : replayFromChecked header seams before compressed = .ok after := by
  apply replay_checked _ ran
  rcases compressGroups_spec h with ⟨_, hs⟩ | ⟨_, valid, roundtrip, _, geometry, safe⟩
  · exact .inl hs
  · exact .inr (compressed_admissible valid roundtrip geometry safe)

/-- Accepted seams are valid and recover the original groups exactly. -/
theorem compressGroups_stretch {original compressed : Array Group} {margin : Nat}
    {seams : List (Nat × Nat)} (h : compressGroups original margin = (compressed, seams))
    : seamsValid seams = true ∧ stretchGroupsSeams seams compressed = original := by
  rcases compressGroups_spec h with ⟨rfl, rfl⟩ | ⟨_, valid, roundtrip, _⟩
  · exact ⟨rfl, rfl⟩
  · exact ⟨valid, roundtrip⟩

theorem compressGroups_certify {header : Header} {original compressed : Array Group}
    {margin : Nat} {seams : List (Nat × Nat)} {checkInvariant : Bool} {s0 : Model.State}
    {final : ReplayState} (h : compressGroups original margin = (compressed, seams))
    (hinv : checkInvariant = true → InitInvariant.check header.bootstrap s0 = .ok ())
    (hrep : Replay.replayFrom header {state := s0} compressed = .ok final)
    : certifyStretched header checkInvariant s0 compressed seams original
      = .ok final := by
  obtain ⟨valid, roundtrip⟩ := compressGroups_stretch h
  have ran := compressGroups_replayFromChecked h hrep
  unfold certifyStretched
  dsimp only
  simp only [valid, beq_iff_eq.mpr roundtrip, ite_true]
  cases checkInvariant with
  | false => exact ran
  | true =>
      simp only [ite_true, hinv rfl, ok_bind]
      exact ran

theorem compressGroups_sound {header : Header} {original compressed : Array Group}
    {margin : Nat} {seams : List (Nat × Nat)} {checkInvariant : Bool} {s0 : Model.State}
    {final : ReplayState} (h : compressGroups original margin = (compressed, seams))
    (hinv : checkInvariant = true → InitInvariant.check header.bootstrap s0 = .ok ())
    (hrep : Replay.replayFrom header {state := s0} compressed = .ok final)
    : (checkInvariant = true
        → InitInvariant.check header.bootstrap (stretchStateSeams seams s0) = .ok ())
      ∧ Replay.replayFrom header {state := stretchStateSeams seams s0} original
        = .ok (stretchReplayStateSeams seams final) := by
  obtain ⟨valid, roundtrip⟩ := compressGroups_stretch h
  obtain ⟨positive, ordered⟩ := Stretch.seamsValid_spec valid
  refine ⟨fun enabled => (check_stretchSeams_iff valid header s0).mpr (hinv enabled), ?_⟩
  have ran := Stretch.replayFrom_stretch positive ordered (compressGroups_replayFromChecked h hrep)
  rwa [Stretch.stretch_start, roundtrip] at ran

section Reflection

open CCF (Capabilities)
open Stretch (
  EffectSimulation NodeOutputs stretchOutputs stretchFlush stretchAppend
    phase_stretch effect_bind_ok
  )

private def Enabled {α : Type} (a : NodeEffect α) (test : Prop) : Prop :=
  ∀ out, (a.run out).isSome ↔ test

private theorem enabled_pure {α : Type} (a : α) : Enabled (pure a : NodeEffect α) True :=
  fun _ => ⟨fun _ => trivial, fun _ => rfl⟩

private theorem enabled_bind {α β : Type} {a : NodeEffect α} {k : α → NodeEffect β}
    {P Q : Prop} (first : Enabled a P) (tail : ∀ x, Enabled (k x) Q)
    : Enabled (a >>= k) (P ∧ Q) := by
  intro out
  rw [StateT.run_bind]
  cases run : a.run out with
  | none => simpa [run] using fun h : P ∧ Q => (first out).mpr h.1
  | some result =>
      obtain ⟨x, next⟩ := result
      have h := (first out).mp (by simp [run])
      change (StateT.run (k x) next).isSome ↔ P ∧ Q
      simpa only [true_and, h] using tail x next

private theorem enabled_then {α β : Type} {a : NodeEffect α} {k : α → NodeEffect β}
    {P : Prop} (first : Enabled a P) (tail : ∀ x, Enabled (k x) True)
    : Enabled (a >>= k) P :=
  fun out => (enabled_bind first tail out).trans (by simp)

private theorem total_then {α β : Type} {a : NodeEffect α} {k : α → NodeEffect β}
    {Q : Prop} (first : Enabled a True) (tail : ∀ x, Enabled (k x) Q)
    : Enabled (a >>= k) Q :=
  fun out => (enabled_bind first tail out).trans (by simp)

private theorem enabled_guard (P : Prop) [Decidable P]
    : Enabled (guard P : NodeEffect Unit) P := by
  intro out
  by_cases h : P
  · rw [guard, ite_eq_left h]
    exact (enabled_pure () out).trans (iff_true_intro h).symm
  · rw [guard, ite_eq_right h]
    change (none : Option (Unit × NodeOutputs)).isSome ↔ P
    simp [h]

private theorem enabled_send (self dest : NodeID) (msg : Message)
    : Enabled ((Capabilities.record self).send msg dest : NodeEffect Unit) True :=
  fun _ => ⟨fun _ => trivial, fun _ => rfl⟩

private theorem enabled_forIn {α : Type} (xs : List α) (f : α → NodeEffect Unit)
    (total : ∀ x, Enabled (f x) True)
    : Enabled (forIn xs PUnit.unit fun x _ => do f x; pure (.yield PUnit.unit)) True := by
  induction xs with
  | nil => exact enabled_pure _
  | cons x xs ih =>
      simp only [List.forIn_cons, bind_assoc, pure_bind]
      exact total_then (total x) (fun _ => ih)

private theorem enabled_nominate (s : NodeState) (self : NodeID)
    (excluded : CCF.Finset NodeID)
    : Enabled (nominateSuccessor (Capabilities.record self) s self excluded)
        (s.role = .primary) := by
  unfold nominateSuccessor
  apply enabled_then (enabled_guard _)
  intro _
  dsimp only
  split
  · exact total_then (enabled_send _ _ _) (fun _ => enabled_pure _)
  · exact enabled_pure _

private theorem total_advance (s : NodeState) (self : NodeID)
    : Enabled (advanceCommit (Capabilities.record self) s self) True := by
  unfold advanceCommit
  dsimp only
  split
  · exact enabled_pure _
  · split
    · split
      · rename_i primary
        exact total_then (fun out => (enabled_nominate _ _ _ out).trans (iff_true_intro primary))
          (fun _ => enabled_pure _)
      · exact enabled_pure _
    · exact enabled_pure _

private theorem total_primary (s : NodeState) (self : NodeID)
    : Enabled (becomePrimary (Capabilities.record self) self s) True := by
  unfold becomePrimary
  exact total_then (total_advance _ _) (fun _ =>
    total_then (enabled_forIn _ _ (fun _ => enabled_send _ _ _)) (fun _ => enabled_pure _))

private theorem total_elect (s : NodeState) (self : NodeID)
    : Enabled (electIfQuorum (Capabilities.record self) self s) True := by
  unfold electIfQuorum
  split
  · exact total_primary _ _
  · exact enabled_pure _

private theorem total_broadcast (s : NodeState) (self : NodeID) (msg : Message)
    : Enabled (broadcastToOthers (Capabilities.record self) self s msg) True := by
  unfold broadcastToOthers
  exact total_then (enabled_forIn _ _ (fun _ => enabled_send _ _ _)) (fun _ => enabled_pure _)

private theorem total_candidate (s : NodeState) (self : NodeID)
    : Enabled (becomeCandidate (Capabilities.record self) s self) True := by
  unfold becomeCandidate
  exact total_then (total_elect _ _) (fun _ =>
    total_then (total_broadcast _ _ _) (fun _ => enabled_pure _))

private theorem total_preVote (s : NodeState) (self : NodeID)
    : Enabled (becomePreVoteCandidate (Capabilities.record self) s self) True := by
  unfold becomePreVoteCandidate
  dsimp only
  split
  · exact total_candidate _ _
  · exact total_then (total_broadcast _ _ _) (fun _ => enabled_pure _)

private theorem total_appendRequest (s : NodeState) (self source : NodeID)
    (r : AppendEntriesRequest)
    : Enabled (handleAppendEntriesRequest (Capabilities.record self) self source s r)
        True := by
  unfold handleAppendEntriesRequest
  dsimp only
  repeat' first
    | exact enabled_pure _
    | exact total_then (enabled_send _ _ _) (fun _ => enabled_pure _)
    | split

private theorem total_receive (s : NodeState) (self source : NodeID) (msg : Message)
    : Enabled (receive (Capabilities.record self) self source s msg) True := by
  cases msg <;> unfold receive <;> dsimp only <;> split <;> try exact enabled_pure _
  all_goals
    first
    | exact total_appendRequest _ _ _ _
    | exact total_then (enabled_send _ _ _) (fun _ => enabled_pure _)
    | (unfold handleAppendEntriesResponse; repeat' first
      | exact enabled_pure _
      | exact total_advance _ _
      | split)
    | (unfold handleRequestVoteResponse; split
       · exact total_elect _ _
       · exact enabled_pure _)
    | (unfold handleRequestPreVoteResponse; repeat' first
      | exact enabled_pure _
      | exact total_candidate _ _
      | split
      | dsimp only)
    | (unfold handleProposeRequestVoteRequest; split
       · exact total_candidate _ _
       · exact enabled_pure _)

private def SendGuard (s : NodeState) (self dest : NodeID) (idx : Nat) : Prop :=
  s.role = .primary
  ∧ dest ∈ eligiblePeers s self
  ∧ s.sentIndex dest ≤ idx
  ∧ idx ≤ s.log.length
  ∧ (messageEntries s.log (s.sentIndex dest) idx).all
      (fun e => e.term == termAt s.log idx)
  ∧ (¬s.isRetiredCommitted self ∨ s.sentIndex dest < idx)

private theorem enabled_sendEntries (s : NodeState) (self dest : NodeID) (idx : Nat)
    : Enabled (sendEntries (Capabilities.record self) self s dest idx)
        (SendGuard s self dest idx) := by
  unfold sendEntries
  exact enabled_then (enabled_guard _) (fun _ =>
    total_then (enabled_send _ _ _) (fun _ => enabled_pure _))

private theorem sendGuard_stretch (p D : Nat) (s : NodeState) (self dest : NodeID)
    (idx : Nat)
    : SendGuard (stretchNode p D s) self dest (stretchIdx p D idx)
      ↔ SendGuard s self dest idx := by
  have terms :
      (messageEntries (stretchLog p D s.log) (stretchIdx p D (s.sentIndex dest))
          (stretchIdx p D idx)).all (fun e => e.term == termAt (stretchLog p D s.log) (stretchIdx p D idx))
        = (messageEntries s.log (s.sentIndex dest) idx).all (fun e => e.term == termAt s.log idx) := by
    rw [Stretch.messageEntries_stretch, Stretch.stretchTermAt]
    split
    · exact Stretch.stretchLog_all _ _ (fun _ => rfl)
    · rfl
  unfold SendGuard NodeState.isRetiredCommitted
  rw [Stretch.eligiblePeers_stretch, phase_stretch]
  change (s.role = .primary ∧ _ ∧ stretchIdx p D (s.sentIndex dest) ≤ stretchIdx p D idx ∧
    stretchIdx p D idx ≤ (stretchLog p D s.log).length ∧ _ ∧
    (_ ∨ stretchIdx p D (s.sentIndex dest) < stretchIdx p D idx)) ↔ _
  rw [Stretch.stretchLog_length]
  simp only [stretchNode, terms, Stretch.idx_le, Stretch.idx_lt]

private def ConfirmGuard (s : NodeState) (c : EntryContent) : Prop :=
  c.metadata.retirementConfirmations.Nonempty
  → c.metadata.retirementConfirmations
    ⊆ s.retirementCompletedNodes \ retiredCommittedNodes s.log

private def ConfigGuard (s : NodeState) (c : EntryContent) : Prop :=
  ∀ nodes,
    c.metadata.configuration = some nodes
    → nodes.Nonempty
      ∧ nodes ≠ latestConfigurationMembers (configurationHistory s.log)
      ∧ nodes.Disjoint (removedNodes s.log)

private def EntryGuard (s : NodeState) (c : EntryContent) : Prop :=
  (c.isSignature = true → s.log ≠ []) ∧ ConfirmGuard s c ∧ ConfigGuard s c

private theorem enabled_appendEntry (s : NodeState) (self : NodeID) (c : EntryContent)
    : Enabled (appendEntry (Capabilities.record self) self s c) (EntryGuard s c) := by
  unfold appendEntry EntryGuard
  dsimp only
  by_cases sig : c.isSignature = true <;>
    simp only [sig, ite_true, ite_false, false_implies, true_implies, true_and, Bool.false_eq_true]
  all_goals try (apply enabled_bind (enabled_guard _); intro _)
  all_goals
    unfold ConfirmGuard
    by_cases confirm : c.metadata.retirementConfirmations.Nonempty <;>
      simp only [confirm, ite_true, ite_false, true_implies, false_implies, true_and]
  all_goals try (apply enabled_bind (enabled_guard _); intro _)
  all_goals
    unfold ConfigGuard
    cases c.metadata.configuration with
    | none =>
        exact fun out => (enabled_pure _ out).trans (iff_true_intro (by simp)).symm
    | some nodes =>
        simp only [Option.some.injEq, forall_eq']
        exact enabled_then (enabled_guard _) (fun _ =>
          total_then (enabled_forIn _ _ (fun _ => enabled_send _ _ _)) (fun _ =>
            total_then (enabled_pure _) (fun _ => enabled_pure _)))

private theorem entryGuard_stretch (p D : Nat) (s : NodeState) (c : EntryContent)
    : EntryGuard (stretchNode p D s) c ↔ EntryGuard s c := by
  unfold EntryGuard ConfirmGuard ConfigGuard
  rw [Stretch.retirementCompletedNodes_stretch]
  change ((c.isSignature = true → stretchLog p D s.log ≠ []) ∧
    (c.metadata.retirementConfirmations.Nonempty → c.metadata.retirementConfirmations ⊆
      s.retirementCompletedNodes \ retiredCommittedNodes (stretchLog p D s.log)) ∧ _) ↔ _
  simp only [ne_eq, Stretch.stretchLog_nil, Stretch.retiredCommittedNodes_stretch, stretchNode,
    Stretch.configurationHistory_stretch, Stretch.latestConfigurationMembers_stretch,
    Stretch.removedNodes_stretch]

private def Reflects (p D : Nat) {α β : Type} (a : NodeEffect α) (b : NodeEffect β)
    : Prop :=
  ∀ out, (b.run (stretchOutputs p D out)).isSome → (a.run out).isSome

private theorem reflects_enabled {p D : Nat} {α β : Type} {a : NodeEffect α}
    {b : NodeEffect β} {P Q : Prop} (ha : Enabled a P) (hb : Enabled b Q) (impl : Q → P)
    : Reflects p D a b :=
  fun out h => (ha out).mpr (impl ((hb _).mp h))

private theorem reflects_total {p D : Nat} {α β : Type} {a : NodeEffect α}
    {b : NodeEffect β} (ha : Enabled a True)
    : Reflects p D a b :=
  fun out _ => (ha out).mpr trivial

private theorem reflects_bind {p D : Nat} {α β γ δ : Type}
    {a : NodeEffect α} {b : NodeEffect β} {f : α → β}
    {k : α → NodeEffect γ} {l : β → NodeEffect δ}
    (sim : EffectSimulation p D f a b) (first : Reflects p D a b)
    (rest
      : ∀ x out,
        ∀ mid,
          a.run out = some (x, mid)
          → ((l (f x)).run (stretchOutputs p D mid)).isSome
          → ((k x).run mid).isSome)
    : Reflects p D (a >>= k) (b >>= l) := by
  intro out ran
  have ran' := Option.isSome_iff_exists.mp ran
  obtain ⟨⟨y, next⟩, ran'⟩ := ran'
  obtain ⟨_, _, known, _⟩ := effect_bind_ok ran'
  have h := first out (Option.isSome_iff_exists.mpr ⟨_, known⟩)
  obtain ⟨⟨x, mid⟩, hx⟩ := Option.isSome_iff_exists.mp h
  have stretched := sim out x mid hx
  simp only [StateT.run_bind, stretched] at ran
  rw [StateT.run_bind, hx]
  exact rest x out mid hx ran

private theorem sendEntries_reflect (p D : Nat) (s : NodeState) (self dest : NodeID)
    (idx : Nat)
    : Reflects p D
        (sendEntries (Capabilities.record self) self s dest idx)
        (sendEntries (Capabilities.record self) self (stretchNode p D s) dest
          (stretchIdx p D idx)) :=
  reflects_enabled (enabled_sendEntries _ _ _ _) (enabled_sendEntries _ _ _ _)
    (sendGuard_stretch _ _ _ _ _ _).mp

private theorem flushes_reflect (p D : Nat) (self : NodeID) (s : NodeState)
    (xs : List (NodeID × Nat))
    : Reflects p D (Stretch.flushes self s xs)
        (Stretch.flushes self (stretchNode p D s) (xs.map (stretchFlush p D))) := by
  induction xs generalizing s with
  | nil => exact reflects_total (enabled_pure _)
  | cons x xs ih =>
      obtain ⟨dest, idx⟩ := x
      simp only [Stretch.flushes, List.map_cons, List.foldlM_cons, stretchFlush]
      exact reflects_bind (Stretch.sendEntries_stretch s self dest idx)
        (sendEntries_reflect p D s self dest idx) (fun mid _ _ _ => ih mid _)

private theorem appendFold_reflect (p D : Nat) (self : NodeID) (s : NodeState)
    (xs : List AppendEntryInput) (safe : s.log.length + xs.length ≤ p ∨ p < s.log.length)
    : Reflects p D (Stretch.appendFold self s xs)
        (Stretch.appendFold self (stretchNode p D s) (xs.map (stretchAppend p D))) := by
  induction xs generalizing s with
  | nil => exact reflects_total (enabled_pure _)
  | cons x xs ih =>
      have one : s.log.length + 1 ≤ p ∨ p < s.log.length := by simp at safe; omega
      have hd := Stretch.appendEntry_stretch (p := p) (D := D) s self x.content one
      have hR : Reflects p D (appendEntry (Capabilities.record self) self s x.content)
          (appendEntry (Capabilities.record self) self (stretchNode p D s) x.content) :=
        reflects_enabled (enabled_appendEntry _ _ _) (enabled_appendEntry _ _ _)
          (entryGuard_stretch p D s x.content).mp
      simp only [Stretch.appendFold, List.map_cons, List.foldlM_cons]
      refine reflects_bind (Stretch.sim_bind hd fun mid =>
        Stretch.flushes_stretch self mid x.flushes)
        (reflects_bind hd hR fun mid _ _ _ => flushes_reflect p D self mid x.flushes _) ?_
      intro mid _ _ first
      obtain ⟨app, _, appended, flushed⟩ := effect_bind_ok first
      have len : mid.log.length = s.log.length + 1 := by
        rw [Stretch.flushes_log _ _ flushed, Stretch.appendEntry_log appended]
        simp
      apply ih mid
      simp at safe
      omega

private theorem appendBatch_reflect (p D : Nat) (self : NodeID) (s : NodeState)
    (xs : List AppendEntryInput) (safe : s.log.length + xs.length ≤ p ∨ p < s.log.length)
    : Reflects p D (appendBatch (Capabilities.record self) self s xs)
        (appendBatch (Capabilities.record self) self (stretchNode p D s)
          (xs.map (stretchAppend p D))) := by
  have guard_iff :
      ((stretchNode p D s).role = .primary ∧ ¬(stretchNode p D s).isRetiredCommitted self
        ∧ xs.map (stretchAppend p D) ≠ [])
        ↔ (s.role = .primary ∧ ¬s.isRetiredCommitted self ∧ xs ≠ []) := by
    unfold NodeState.isRetiredCommitted
    rw [phase_stretch]
    simp only [stretchNode, ne_eq, List.map_eq_nil_iff]
  unfold appendBatch
  refine reflects_bind (f := id) (Stretch.sim_guard guard_iff.mpr)
    (reflects_enabled (enabled_guard _) (enabled_guard _) guard_iff.mp) ?_
  intro _ _ mid _
  exact reflects_bind (Stretch.appendFold_stretch self s xs safe)
    (appendFold_reflect p D self s xs safe)
    (fun s _ out _ _ => (total_advance s self out).mpr trivial) mid

private theorem internal_reflect (p D : Nat) (s : NodeState) (self : NodeID) (i : Input)
    (safe : Stretch.allowedInput p s i)
    : Reflects p D (step (Capabilities.record self) self s (.internal i))
        (step (Capabilities.record self) self (stretchNode p D s)
          (.internal (stretchInput p D i))) := by
  cases i with
  | append es => exact appendBatch_reflect _ _ _ _ _ safe
  | sendEntries dest idx => exact sendEntries_reflect _ _ _ _ _ _
  | nominateSuccessor =>
      exact reflects_enabled (enabled_nominate _ _ _) (enabled_nominate _ _ _) id
  | timeout kind =>
      cases kind with
      | checkQuorum =>
          simp only [step, act, stretchInput, checkQuorum]
          apply reflects_enabled
            (enabled_then (enabled_guard _) (fun _ => enabled_pure _))
            (enabled_then (enabled_guard _) (fun _ => enabled_pure _))
          rw [Stretch.activeMembers_stretch]
          exact id
      | election =>
          simp only [step, act, stretchInput, startElection]
          apply reflects_enabled
            (enabled_then (enabled_guard _) (fun _ => total_preVote _ _))
            (enabled_then (enabled_guard _) (fun _ => total_preVote _ _))
          exact (Stretch.election_stretch s self).mp
  | initAsBackup es =>
      simp only [step, act, stretchInput, initAsBackup]
      apply reflects_enabled
        (enabled_then (enabled_guard _) (fun _ => enabled_pure _))
        (enabled_then (enabled_guard _) (fun _ => enabled_pure _))
      unfold NodeState.isFresh
      have zero : stretchIdx p D s.commitIndex = 0 ↔ s.commitIndex = 0 := by
        conv => lhs; rhs; rw [← Stretch.idx_zero (p := p) (D := D)]
        exact Stretch.idx_eq
      simp only [stretchNode, Stretch.stretchLog_nil, Stretch.stretchLog_length,
        Stretch.stretchSignatureAt, zero]
      exact id

private theorem applyNode_reflect {p D : Nat} {s : Model.State} {self : NodeID}
    {a b : Event} {pending pending' : List Model.Envelope}
    (reflect
      : ∀ ns,
          CCF.MultiNodeTransitionSystem.nodeState s self = some ns
          → Reflects p D (step (Capabilities.record self) self ns a)
              (step (Capabilities.record self) self (stretchNode p D ns) b))
    (ok : (Stretch.applyNode (stretchState p D s) self b pending').isSome)
    : (Stretch.applyNode s self a pending).isSome := by
  obtain ⟨_, ok⟩ := Option.isSome_iff_exists.mp ok
  obtain ⟨ns', found', step'⟩ := Option.bind_eq_some_iff.mp ok
  rw [Stretch.nodeState_stretch] at found'
  obtain ⟨ns, found, rfl⟩ := Option.map_eq_some_iff.mp found'
  obtain ⟨⟨_, _⟩, ran, _⟩ := Option.bind_eq_some_iff.mp step'
  have ran' := reflect ns found {} (Option.isSome_iff_exists.mpr ⟨_, ran⟩)
  obtain ⟨⟨_, _⟩, original⟩ := Option.isSome_iff_exists.mp ran'
  unfold Stretch.applyNode
  rw [found]
  simp only [show some ns = (pure ns : Option NodeState) from rfl, pure_bind, original]
  rfl

private theorem committedPrefix_reflect {p D : Nat} (s : Model.State)
    (entries : List Entry)
    (ok : Model.committedPrefixOf (stretchState p D s) (stretchLog p D entries) = true)
    : Model.committedPrefixOf s entries = true := by
  unfold Model.committedPrefixOf at ok ⊢
  obtain ⟨row, listed, ok⟩ := List.any_eq_true.mp ok
  obtain ⟨⟨node, ns⟩, original, rfl⟩ := List.mem_map.mp listed
  refine List.any_eq_true.mpr ⟨(node, ns), original, ?_⟩
  simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq, stretchNode] at ok ⊢
  simp only [Stretch.stretchLog_length, decide_eq_true_eq, Stretch.idx_le, Stretch.stretchLog_take] at ok
  exact ⟨ok.1, Stretch.stretchLog_injective ok.2⟩

private theorem networkLocal_reflect {p D : Nat} {bootstrap : CCF.Finset NodeID}
    (s : Model.State) (self : NodeID) (input : Input)
    (safe : ∀ ns, s.nodes.lookup self = some ns → Stretch.allowedInput p ns input)
    (ok
      : (Model.networkStep bootstrap (stretchState p D s)
          (.local self (stretchInput p D input))).isSome)
    : (Model.networkStep bootstrap s (.local self input)).isSome := by
  have apply :
      (Stretch.applyNode (stretchState p D s) self (.internal (stretchInput p D input))
        (stretchState p D s).network).isSome →
      (Stretch.applyNode s self (.internal input) s.network).isSome :=
    applyNode_reflect (fun ns seen => internal_reflect p D ns self input
      (safe ns (Stretch.nodeState_lookup _ _ ▸ seen)))
  cases input with
  | initAsBackup es =>
      simp only [stretchInput, Model.networkStep] at ok
      simp only [Model.networkStep]
      split at ok
      · rename_i committed
        rw [ite_eq_left (committedPrefix_reflect s es committed)]
        exact apply ok
      · cases ok
  | append _ | sendEntries _ _ | timeout _ | nominateSuccessor => exact apply ok

private theorem networkDeliver_reflect {p D : Nat} {bootstrap : CCF.Finset NodeID}
    (s : Model.State) (e : Model.Envelope)
    (ok
      : (Model.networkStep bootstrap (stretchState p D s)
          (.deliver (stretchEnvelope p D e))).isSome)
    : (Model.networkStep bootstrap s (.deliver e)).isSome := by
  have shape (s : Model.State) (e : Model.Envelope) :
      Model.networkStep bootstrap s (.deliver e) = (do
        guard (s.network.contains e)
        Stretch.applyNode s e.target (.receive e.source e.payload)
          (CCF.MultiNodeTransitionSystem.removeOne e s.network)) := by
    change CCF.MultiNodeTransitionSystem.next (Model.protocol bootstrap) s (.deliver e) = _
    unfold CCF.MultiNodeTransitionSystem.next
    simp only [pure_bind]
    rfl
  rw [shape] at ok ⊢
  have present : (stretchState p D s).network.contains (stretchEnvelope p D e)
      = s.network.contains e := Stretch.contains_stretch _ _
  rw [present] at ok
  by_cases queued : s.network.contains e
  · simp only [guard, queued, ite_true, pure_bind] at ok ⊢
    exact applyNode_reflect (p := p) (D := D)
      (fun ns _ => reflects_total (total_receive ns e.target e.source e.payload)) ok
  · simp only [guard, queued] at ok
    cases ok

private theorem run_reflect {p D : Nat} {header : Header} {before : ReplayState}
    {a b : Model.Action} {name name' : String} {after : ReplayState}
    (domain
      : (Model.networkStep header.bootstrap (stretchState p D before.state) b).isSome
        → (Model.networkStep header.bootstrap before.state a).isSome)
    (ok
      : Replay.ReplayState.run (stretchReplayState p D before) header b name' = .ok after)
    : ∃ final, Replay.ReplayState.run before header a name = .ok final := by
  unfold Replay.ReplayState.run at ok ⊢
  split at ok
  · rename_i s ran
    obtain ⟨final, fin⟩ := Option.isSome_iff_exists.mp (domain (Option.isSome_iff_exists.mpr ⟨s, ran⟩))
    rw [fin]
    exact ⟨_, rfl⟩
  · cases ok

private theorem field_reflect {α β : Type} [BEq α] [ReflBEq α] [Repr α] [BEq β]
    [LawfulBEq β] [Repr β] (field : String) (f : α → β) (inj : Function.Injective f)
    (obs : Option α) (model : α)
    (ok : Replay.check field (obs.map f) (fun _ => f model) = .ok ())
    : Replay.check field obs (fun _ => model) = .ok () := by
  cases obs with
  | none => rfl
  | some observed =>
      simp only [Option.map_some, Replay.check] at ok
      simp only [Replay.check]
      split at ok
      · rename_i eq
        have same := inj (beq_iff_eq.mp eq)
        subst observed
        rw [ite_eq_left (beq_self_eq_true _)]
        rfl
      · cases ok

private theorem listMap_injective {α β : Type} {f : α → β} (inj : Function.Injective f)
    : Function.Injective (List.map f) := by
  intro a
  induction a with
  | nil => intro b h; exact (List.map_eq_nil_iff.mp h.symm).symm
  | cons x xs ih =>
      intro b h
      cases b with
      | nil => cases h
      | cons y ys =>
          obtain ⟨same, rest⟩ := List.cons.inj h
          rw [inj same, ih rest]

private theorem observeState_reflect {p D : Nat} (header : Header) (node : String)
    (snap : StateSnapshot) (before : ReplayState)
    (ok
      : Replay.observeState header node (stretchSnapshot p D snap)
          (stretchReplayState p D before)
        = .ok ())
    : Replay.observeState header node snap before = .ok () := by
  have lookup : ∃ ns, Replay.lookup header before node = .ok ns := by
    unfold Replay.observeState at ok
    obtain ⟨_, found, _⟩ := bind_eq_ok ok
    unfold Replay.lookup at found ⊢
    obtain ⟨self, named, found⟩ := bind_eq_ok found
    rw [named, ok_bind]
    have table : CCF.MultiNodeTransitionSystem.nodeState (stretchReplayState p D before).state self =
        (CCF.MultiNodeTransitionSystem.nodeState before.state self).map (stretchNode p D) :=
      Stretch.nodeState_stretch _ _
    rw [table] at found
    generalize CCF.MultiNodeTransitionSystem.nodeState before.state self = ns at found ⊢
    cases ns with
    | none => cases found
    | some ns => exact ⟨ns, rfl⟩
  obtain ⟨ns, found⟩ := lookup
  have found' := Stretch.lookup_replay_stretch (p := p) (D := D) header before node found
  unfold Replay.observeState at ok ⊢
  rw [found', ok_bind] at ok
  rw [found, ok_bind]
  obtain ⟨self, named, ok⟩ := bind_eq_ok ok
  rw [named, ok_bind]
  have len : (stretchNode p D ns).log.length = stretchIdx p D ns.log.length := Stretch.stretchLog_length _
  have commit : (stretchNode p D ns).commitIndex = stretchIdx p D ns.commitIndex := rfl
  have retired : (stretchNode p D ns).retiredCommittedIndex =
      ns.retiredCommittedIndex.map (stretchIdx p D) := rfl
  have optional (index : Option Nat) : (index.map (stretchIdx p D)).map some =
      (index.map some).map (Option.map (stretchIdx p D)) := by
    simp only [Option.map_map]
    rfl
  simp only [stretchSnapshot, len, commit, Stretch.cachedSignatures_stretch,
    Stretch.retirement_stretch, retired, optional] at ok
  have inj : Function.Injective (stretchIdx p D) := fun _ _ h => Stretch.idx_eq.mp h
  refine Stretch.passes_then id (Stretch.passes_then id (Stretch.passes_then id ?_)) ok
  intro ok
  refine Stretch.passes_then (field_reflect _ _ inj _ _) ?_ ok
  intro ok
  refine Stretch.passes_then (field_reflect _ _ inj _ _) ?_ ok
  intro ok
  refine Stretch.passes_then ?_ ?_ ok
  · intro cached
    let indices := (ns.log.zipIdx 1).filterMap fun x =>
      if x.2 > ns.commitIndex && x.1.content.isSignature then some x.2 else none
    change (Replay.check "committable_indices"
      (snap.committable_indices.map (List.map (stretchIdx p D))) fun _ =>
        match indices.map (stretchIdx p D) with
        | [] => []
        | first :: rest => first :: rest.getLast?.toList) = .ok () at cached
    have same := congrArg (fun model =>
      Replay.check "committable_indices" (snap.committable_indices.map (List.map (stretchIdx p D)))
        (fun _ => model) = .ok ()) (Stretch.cachedEnds_map indices (stretchIdx p D))
    exact field_reflect _ _ (listMap_injective inj) _ _ (same.mp cached)
  intro ok
  refine Stretch.passes_then id (Stretch.passes_then id ?_) ok
  intro ok
  refine Stretch.passes_then (field_reflect _ _ (Option.map_injective inj) _ _) ?_ ok
  intro ok
  refine Stretch.passes_then (field_reflect _ _ (Option.map_injective inj) _ _) ?_ ok
  exact field_reflect _ _ (Option.map_injective inj) _ _

private theorem packet_reflect {p D : Nat} (pkt : Replay.Packet) (msg : Message)
    (ok : Replay.checkPacket (stretchPacket p D pkt) (stretchMessage p D msg) = .ok ())
    : Replay.checkPacket pkt msg = .ok () := by
  have valid := (Stretch.checkPacket_isOk _ _).symm.trans (congrArg Except.isOk ok)
  rw [Stretch.packet_stretch, Stretch.beq_image Stretch.stretchPacket_injective] at valid
  unfold Replay.checkPacket
  simp only [valid]
  rfl

private theorem select_reflect {p D : Nat} (before : ReplayState) (src dst : NodeID)
    (pkt : Replay.Packet) {selected : Model.Envelope}
    (ok
      : Replay.selectPacket (stretchReplayState p D before) src dst
          (stretchPacket p D pkt)
        = .ok selected)
    : ∃ e,
        Replay.selectPacket before src dst pkt = .ok e
        ∧ selected = stretchEnvelope p D e := by
  unfold Replay.selectPacket at ok ⊢
  dsimp only at ok ⊢
  split at ok
  · rename_i picked choice
    let pending := Replay.pendingBetween before src dst
    rw [Stretch.pendingBetween_stretch] at choice ok
    obtain ⟨⟨⟩, checked, rest⟩ := bind_eq_ok ok
    have first := Stretch.firstSelected _ _ _ choice checked
    rw [Stretch.findPacket_stretch] at first
    obtain ⟨e, found, rfl⟩ := Option.map_eq_some_iff.mp first
    have chosen : (Replay.closest pkt pending <|> pending.head?) = some e := by
      rw [Replay.closest, found]
      rfl
    rw [chosen]
    dsimp only
    rw [packet_reflect pkt e.payload checked, ok_bind]
    have testTrue : (pending.map (stretchEnvelope p D)).all
        (fun other => !(Replay.checkPacket (stretchPacket p D pkt) other.payload).isOk ||
          other.payload == (stretchEnvelope p D e).payload) = true := by
      split at rest
      · assumption
      · cases rest
    have allTrue : pending.all (fun other => !(Replay.checkPacket pkt other.payload).isOk ||
        other.payload == e.payload) = true := by
      simpa only [List.all_map, Function.comp_def, stretchEnvelope,
        Stretch.checkPacket_isOk, Stretch.packet_stretch,
        Stretch.beq_image Stretch.stretchPacket_injective,
        Stretch.beq_image Stretch.stretchMessage_injective]
        using testTrue
    rw [ite_eq_left allTrue]
    rw [ite_eq_left testTrue] at rest
    exact ⟨e, rfl, (Except.ok.inj rest).symm⟩
  · cases ok

private theorem initSource_reflect {p D : Nat} (before : ReplayState) (idx view : Nat)
    {selected : NodeState}
    (ok
      : Replay.initSource (stretchReplayState p D before) (stretchIdx p D idx) view
        = .ok selected)
    : ∃ src,
        Replay.initSource before idx view = .ok src ∧ selected = stretchNode p D src := by
  let test (i : Nat) : NodeID × NodeState → Bool := fun (_, ns) =>
    i <= ns.commitIndex && (i == 0 || isSignatureAt ns.log i) && termAt ns.log i == view
  have seen : (stretchReplayState p D before).state.nodes.find? (test (stretchIdx p D idx)) =
      (before.state.nodes.find? (test idx)).map (Stretch.stretchRow p D) := by
    change (before.state.nodes.map (Stretch.stretchRow p D)).find? _ = _
    rw [List.find?_map]
    congr 2
    funext row
    rcases row with ⟨id, ns⟩
    simp only [Function.comp_def, test, Stretch.stretchRow, stretchNode, Stretch.idx_le,
      Stretch.idx_beq_zero, Stretch.stretchSignatureAt, Stretch.stretchTermAt]
  unfold Replay.initSource at ok ⊢
  dsimp only at ok ⊢
  rw [seen] at ok
  cases h : before.state.nodes.find? (test idx) with
  | none => rw [h] at ok; cases ok
  | some row =>
      obtain ⟨id, ns⟩ := row
      rw [h] at ok
      have eq : stretchNode p D ns = selected := Except.ok.inj ok
      exact ⟨ns, rfl, eq.symm⟩

private theorem consumeSend_reflect {p D : Nat} (header : Header)
    (queued : List Model.Envelope) (send : Replay.NativeSend)
    {remaining : List Model.Envelope}
    (ok
      : Stretch.consumeSend header (queued.map (stretchEnvelope p D))
          (Stretch.stretchSend p D send)
        = .ok remaining)
    : ∃ rest,
        Stretch.consumeSend header queued send = .ok rest
        ∧ remaining = rest.map (stretchEnvelope p D) := by
  unfold Stretch.consumeSend at ok ⊢
  obtain ⟨target, named, ok⟩ := bind_eq_ok ok
  dsimp only [Stretch.stretchSend] at named
  dsimp only
  rw [named, ok_bind]
  have filter : (queued.map (stretchEnvelope p D)).filter (·.target == target) =
      (queued.filter (·.target == target)).map (stretchEnvelope p D) := by
    rw [List.filter_map]
    rfl
  dsimp only [Stretch.stretchSend] at ok
  rw [filter] at ok
  split at ok
  · rename_i selected closest
    obtain ⟨⟨⟩, checked, rest⟩ := bind_eq_ok ok
    have first := Stretch.firstClosest _ _ _ closest (mapError_success checked)
    rw [Stretch.findPacket_stretch] at first
    obtain ⟨env, found, rfl⟩ := Option.map_eq_some_iff.mp first
    have closest : Replay.closest send.packet (queued.filter (·.target == target)) = some env := by
      rw [Replay.closest, found]
      rfl
    rw [closest]
    dsimp only
    have checked := packet_reflect send.packet env.payload (mapError_success checked)
    rw [checked]
    refine ⟨_, rfl, ?_⟩
    change Except.ok (CCF.MultiNodeTransitionSystem.removeOne (stretchEnvelope p D env)
      (queued.map (stretchEnvelope p D))) = .ok remaining at rest
    rw [Stretch.removeOne_stretch] at rest
    exact (Except.ok.inj rest).symm
  · cases ok

private theorem sendsLoop_reflect {p D : Nat} (header : Header)
    (sends : List Replay.NativeSend) {queue remaining : List Model.Envelope}
    (ok
      : (sends.map (Stretch.stretchSend p D)).foldlM (Stretch.consumeSend header)
          (queue.map (stretchEnvelope p D))
        = .ok remaining)
    : ∃ rest,
        sends.foldlM (Stretch.consumeSend header) queue = .ok rest
        ∧ remaining = rest.map (stretchEnvelope p D) := by
  induction sends generalizing queue with
  | nil => exact ⟨queue, rfl, (Except.ok.inj ok).symm⟩
  | cons send sends ih =>
      simp only [List.map_cons, List.foldlM_cons] at ok ⊢
      obtain ⟨q, first, rest⟩ := bind_eq_ok ok
      obtain ⟨q', consumed, rfl⟩ := consumeSend_reflect header queue send first
      rw [consumed, ok_bind]
      exact ih rest

private theorem sends_reflect {p D : Nat} (header : Header) (before after : ReplayState)
    (sends : List Replay.NativeSend) (o : Origin)
    (ok
      : Replay.runInstruction header (stretchReplayState p D before)
          (stretchInstruction p D (.observeSends sends o))
        = .ok after)
    : ∃ final,
        Replay.runInstruction header before (.observeSends sends o) = .ok final := by
  simp only [stretchInstruction, Replay.runInstruction] at ok ⊢
  obtain ⟨_, running, rest⟩ := bind_eq_ok ok
  have loop := Stretch.observeSendsLoop_eq header sends before.queued
  have loop' := Stretch.observeSendsLoop_eq header (sends.map (Stretch.stretchSend p D))
    (stretchReplayState p D before).queued
  obtain ⟨remaining, ran, rfl⟩ := sendsLoop_reflect header sends (loop'.symm.trans running)
  have done := loop.trans ran
  dsimp only at done
  cases remaining with
  | nil => exact ⟨_, (congrArg (fun x => x >>= _) done).trans rfl⟩
  | cons _ _ => cases rest

private theorem runLocal_reflect {p D : Nat} {header : Header}
    {before after : ReplayState} {self : NodeID} {input : Input} {name name' : String}
    (safe
      : ∀ ns, before.state.nodes.lookup self = some ns → Stretch.allowedInput p ns input)
    (ok
      : Replay.ReplayState.run (stretchReplayState p D before) header
          (.local self (stretchInput p D input)) name'
        = .ok after)
    : ∃ final,
        Replay.ReplayState.run before header (.local self input) name = .ok final :=
  run_reflect (networkLocal_reflect before.state self input safe) ok

private theorem ordinaryLocal_reflect {p D : Nat} (header : Header)
    (before after : ReplayState) (node : String) (input : Input) (o : Origin)
    (ordinary
      : match input with
        | .timeout _ | .nominateSuccessor => True
        | _ => False)
    (ok
      : Replay.runInstruction header (stretchReplayState p D before)
          (stretchInstruction p D (.action (.local node input) o))
        = .ok after)
    : ∃ final,
        Replay.runInstruction header before (.action (.local node input) o)
        = .ok final := by
  have unchanged : stretchInput p D input = input := by
    cases input <;> first | rfl | cases ordinary
  simp only [stretchInstruction, stretchStep, unchanged, Stretch.ordinaryLocal _ _ _ _ _ ordinary] at ok ⊢
  obtain ⟨self, named, ok⟩ := bind_eq_ok ok
  rw [named, ok_bind]
  refine runLocal_reflect (input := input) (fun ns _ => ?_) (unchanged.symm ▸ ok)
  cases input <;> first | trivial | cases ordinary

private theorem runInstruction_reflect {p D : Nat} {header : Header}
    {before after : ReplayState} {i : Instruction}
    (checked : checkInstructionSeams header [(p, D)] before i = .ok ())
    (ok
      : Replay.runInstruction header (stretchReplayState p D before)
          (stretchInstruction p D i)
        = .ok after)
    : ∃ final, Replay.runInstruction header before i = .ok final := by
  cases i with
  | observeNodeState node snap o =>
      simp only [Replay.runInstruction, stretchInstruction] at ok ⊢
      obtain ⟨⟨⟩, seen, _⟩ := bind_eq_ok ok
      rw [observeState_reflect header node snap before seen]
      exact ⟨_, rfl⟩
  | observeSends sends o => exact sends_reflect header before after sends o ok
  | action step o =>
      cases step with
      | receive src dst pkt =>
          simp only [Replay.runInstruction, stretchInstruction, stretchStep] at ok ⊢
          obtain ⟨sender, fromId, ok⟩ := bind_eq_ok ok
          obtain ⟨receiver, toId, ok⟩ := bind_eq_ok ok
          obtain ⟨_, selected, ok⟩ := bind_eq_ok ok
          obtain ⟨e, chosen, rfl⟩ := select_reflect before sender receiver pkt selected
          rw [fromId, ok_bind, toId, ok_bind, chosen, ok_bind]
          exact run_reflect (networkDeliver_reflect before.state e) ok
      | initAsBackup node idx view =>
          simp only [Replay.runInstruction, stretchInstruction, stretchStep] at ok ⊢
          obtain ⟨self, named, ok⟩ := bind_eq_ok ok
          obtain ⟨_, selected, ok⟩ := bind_eq_ok ok
          obtain ⟨src, chosen, rfl⟩ := initSource_reflect before idx view selected
          rw [named, ok_bind, chosen, ok_bind]
          have prefixEq : (stretchNode p D src).log.take (stretchIdx p D idx)
              = stretchLog p D (src.log.take idx) := Stretch.stretchLog_take _ _
          rw [prefixEq] at ok
          exact runLocal_reflect (input := .initAsBackup (src.log.take idx)) (fun _ _ => trivial) ok
      | «local» node input =>
          cases input with
          | initAsBackup _ => cases checked
          | timeout kind =>
              exact ordinaryLocal_reflect header before after node (.timeout kind) o trivial ok
          | nominateSuccessor =>
              exact ordinaryLocal_reflect header before after node .nominateSuccessor o trivial ok
          | sendEntries dest index =>
              simp only [Replay.runInstruction, stretchInstruction, stretchStep, stretchInput] at ok ⊢
              obtain ⟨self, named, ran⟩ := bind_eq_ok ok
              rw [named, ok_bind]
              split at ran
              · rename_i declared
                rw [ite_eq_left declared]
                exact runLocal_reflect (input := .sendEntries dest index) (fun _ _ => trivial) ran
              · cases ran
          | append es =>
              obtain ⟨self, ns, named, found, avoids⟩ := Stretch.seamTest.mp checked
              simp only [Replay.runInstruction, stretchInstruction, stretchStep, stretchInput] at ok ⊢
              rw [named, ok_bind] at ok ⊢
              change (do
                let _ ← forIn (es.map (stretchAppend p D)) PUnit.unit
                  (fun entry _ => Stretch.checkAppendEntry header entry)
                Replay.ReplayState.run (stretchReplayState p D before) header
                  (.local self (stretchInput p D (.append es))) "append") = .ok after at ok
              rw [Stretch.checkAppendEntries_stretch] at ok
              obtain ⟨⟨⟩, prelude, ran⟩ := bind_eq_ok ok
              change (forIn es PUnit.unit (fun entry _ => Stretch.checkAppendEntry header entry)) =
                Except.ok PUnit.unit at prelude
              change ∃ final, (do
                let _ ← forIn es PUnit.unit (fun entry _ => Stretch.checkAppendEntry header entry)
                Replay.ReplayState.run before header (.local self (.append es)) "append") = .ok final
              rw [prelude, ok_bind]
              apply runLocal_reflect (input := .append es) _ ran
              intro ns' here
              rw [found] at here
              cases here
              exact avoids (p, D) List.mem_cons_self

private theorem allowed_single_checked {p D : Nat} {header : Header}
    {before : ReplayState} {prev : Previous} {i : Instruction}
    (safe : Allowed (noCross [(p, D)]) prev i) (obs : Observed header before prev)
    : checkInstructionSeams header [(p, D)] before i = .ok () := by
  cases i with
  | observeSends _ _ | observeNodeState _ _ _ => rfl
  | action step o =>
      cases step with
      | receive _ _ _ | initAsBackup _ _ _ => rfl
      | «local» node input =>
          cases input with
          | timeout _ | sendEntries _ _ | nominateSuccessor => rfl
          | initAsBackup _ => exact False.elim safe
          | append es =>
              obtain ⟨len, eq, fit⟩ := safe
              obtain ⟨id, ns, named, found, size⟩ := obs node len eq
              exact Stretch.seamTest.mpr ⟨id, ns, named, found, size.symm ▸ fit⟩

private theorem fold_replay_reflect {p D : Nat} (hp : 1 ≤ p) {header : Header}
    {is : List Instruction} {prev : Previous} {before after : ReplayState}
    (safe : Admissible (noCross [(p, D)]) prev is) (obs : Observed header before prev)
    (ok
      : (is.map (stretchInstruction p D)).foldlM (locatedStep header)
          (stretchReplayState p D before)
        = .ok after)
    : ∃ final,
        is.foldlM (locatedStep header) before = .ok final
        ∧ after = stretchReplayState p D final := by
  induction is generalizing prev before with
  | nil => exact ⟨before, rfl, (Except.ok.inj ok).symm⟩
  | cons i is ih =>
      simp only [List.map_cons, List.foldlM_cons] at ok ⊢
      obtain ⟨_, first, rest⟩ := bind_eq_ok ok
      have step := mapError_success first
      have checked := allowed_single_checked safe.1 obs
      obtain ⟨mid, ran⟩ := runInstruction_reflect checked step
      have same := Except.ok.inj ((Stretch.runInstruction_stretch hp checked ran).symm.trans step)
      rw [← same] at rest
      have located : locatedStep header before i = .ok mid := by
        rw [locatedStep, ran]
        rfl
      rw [located, ok_bind]
      exact ih safe.2 (observed_next ran) rest

private theorem replay_reflect_one {p D : Nat} (hp : 1 ≤ p) {header : Header}
    {groups : Array Group} {before after : ReplayState}
    (safe : ∀ g ∈ groups.toList, Admissible (noCross [(p, D)]) none g.instructions.toList)
    (ok
      : Replay.replayFrom header (stretchReplayState p D before)
          (stretchGroups p D groups)
        = .ok after)
    : ∃ final,
        Replay.replayFrom header before groups = .ok final
        ∧ after = stretchReplayState p D final := by
  have group : Replay.runGroup header = fun r (g : Group) =>
    g.instructions.toList.foldlM (locatedStep header) r := by
    funext before g
    rw [Replay.runGroup, ← Array.foldlM_toList]
    rfl
  simp only [Replay.replayFrom, group, ← Array.foldlM_toList, stretchGroups, Array.toList_map] at ok ⊢
  generalize groups.toList = gs at safe ok ⊢
  induction gs generalizing before with
  | nil => exact ⟨before, rfl, (Except.ok.inj ok).symm⟩
  | cons g gs ih =>
      simp only [List.map_cons, List.foldlM_cons, stretchGroup, Array.toList_map] at ok ⊢
      obtain ⟨_, first, rest⟩ := bind_eq_ok ok
      obtain ⟨mid, ran, rfl⟩ := fold_replay_reflect hp (safe g List.mem_cons_self) (by simp [Observed]) first
      rw [ran, ok_bind]
      exact ih (fun g hg => safe g (List.mem_cons_of_mem _ hg)) rest

private theorem admissible_stretch_of {p D : Nat} (f g : Nat → Nat → Prop)
    (impl : ∀ len n, f len n → g (stretchIdx p D len) n)
    {prev : Previous} {is : List Instruction} (h : Admissible f prev is)
    : Admissible g (stretchPrev p D prev) (is.map (stretchInstruction p D)) := by
  replace h := admissible_mono impl h
  induction is generalizing prev with
  | nil => trivial
  | cons i is ih =>
      simp only [List.map_cons, Admissible, nextObs_stretch]
      exact ⟨(allowed_stretch_iff p D g prev i).mpr h.1, ih h.2⟩

private theorem replay_reflect_all {header : Header} {groups : Array Group}
    {seams : List (Nat × Nat)} {before after : ReplayState}
    (pos : ∀ s ∈ seams, 1 ≤ s.1) (descending : seams.Pairwise (fun a b => b.1 < a.1))
    (safe : ∀ g ∈ groups.toList, Admissible (noCross seams) none g.instructions.toList)
    (ok
      : Replay.replayFrom header (stretchReplayStateSeams seams before)
          (stretchGroupsSeams seams groups)
        = .ok after)
    : ∃ final,
        Replay.replayFrom header before groups = .ok final
        ∧ after = stretchReplayStateSeams seams final := by
  induction seams generalizing before groups with
  | nil => exact ⟨after, ok, rfl⟩
  | cons seam seams ih =>
      obtain ⟨p, D⟩ := seam
      obtain ⟨lower, ordered⟩ := List.pairwise_cons.mp descending
      have admissible : ∀ g ∈ (stretchGroups p D groups).toList,
          Admissible (noCross seams) none g.instructions.toList := by
        intro g mem
        rw [stretchGroups, Array.toList_map] at mem
        obtain ⟨g, hg, rfl⟩ := List.mem_map.mp mem
        rw [stretchGroup, Array.toList_map]
        apply admissible_stretch_of (p := p) (D := D) (noCross ((p, D) :: seams)) _ _ (safe g hg)
        intro len n ok seam hs
        by_cases le : len ≤ p
        · simpa only [stretchIdx, ite_eq_left le] using ok seam (List.mem_cons_of_mem _ hs)
        · have lo := lower seam hs
          exact .inr (by simp only [stretchIdx, ite_eq_right le]; omega)
      obtain ⟨middle, hmid, same⟩ := ih
        (before := stretchReplayState p D before) (groups := stretchGroups p D groups)
        (fun s hs => pos s (List.mem_cons_of_mem _ hs)) ordered admissible ok
      obtain ⟨final, ran, eq⟩ := replay_reflect_one (pos (p, D) List.mem_cons_self)
        (fun g mem => admissible_mono (fun _ _ ok s hs => ok s
          (List.mem_cons.mpr (.inl (List.mem_singleton.mp hs)))) (safe g mem)) hmid
      exact ⟨final, ran, same.trans (congrArg (stretchReplayStateSeams seams) eq)⟩

private theorem compressGroups_replay_reflect {header : Header}
    {original compressed : Array Group} {margin : Nat} {seams : List (Nat × Nat)}
    {before after : ReplayState}
    (h : compressGroups original margin = (compressed, seams))
    (ok
      : Replay.replayFrom header (stretchReplayStateSeams seams before) original
        = .ok after)
    : ∃ final,
        Replay.replayFrom header before compressed = .ok final
        ∧ after = stretchReplayStateSeams seams final := by
  rcases compressGroups_spec h with ⟨rfl, rfl⟩ | ⟨_, valid, roundtrip, _, geometry, safe⟩
  · exact ⟨after, ok, rfl⟩
  · obtain ⟨pos, descending⟩ := Stretch.seamsValid_spec valid
    apply replay_reflect_all pos descending (compressed_admissible valid roundtrip geometry safe)
    rwa [roundtrip]

/-- Successful original replay reflects to a compressed replay with the corresponding final state. -/
theorem replayFrom_stretchSeams_ok_iff {header : Header}
    {original compressed : Array Group} {margin : Nat} {seams : List (Nat × Nat)}
    {before after : ReplayState}
    (h : compressGroups original margin = (compressed, seams))
    : Replay.replayFrom header (stretchReplayStateSeams seams before) original = .ok after
      ↔ ∃ final,
          Replay.replayFrom header before compressed = .ok final
          ∧ after = stretchReplayStateSeams seams final := by
  refine ⟨compressGroups_replay_reflect h, ?_⟩
  rintro ⟨final, ran, rfl⟩
  obtain ⟨valid, roundtrip⟩ := compressGroups_stretch h
  obtain ⟨pos, descending⟩ := Stretch.seamsValid_spec valid
  rw [← roundtrip]
  exact Stretch.replayFrom_stretch pos descending (compressGroups_replayFromChecked h ran)

theorem replayFrom_stretchSeams_iff {header : Header} {original compressed : Array Group}
    {margin : Nat} {seams : List (Nat × Nat)} (s0 : Model.State)
    (h : compressGroups original margin = (compressed, seams))
    : (Replay.replayFrom header {state := stretchStateSeams seams s0} original).isOk
      ↔ (Replay.replayFrom header {state := s0} compressed).isOk := by
  have isOk_iff (x : Except String ReplayState) : x.isOk ↔ ∃ r, x = .ok r := by
    cases x <;> simp [Except.isOk, Except.toBool]
  rw [← Stretch.stretch_start, isOk_iff, isOk_iff]
  constructor
  · rintro ⟨after, ran⟩
    obtain ⟨final, ran, _⟩ := (replayFrom_stretchSeams_ok_iff h).mp ran
    exact ⟨final, ran⟩
  · rintro ⟨final, ran⟩
    exact ⟨_, (replayFrom_stretchSeams_ok_iff h).mpr ⟨final, ran, rfl⟩⟩

end Reflection

end Consensus.MidTrace.Proofs.Compress
