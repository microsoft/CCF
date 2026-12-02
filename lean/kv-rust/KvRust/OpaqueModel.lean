-- Copyright (c) Microsoft Corporation. All rights reserved.
-- Licensed under the Apache 2.0 License.

module

public import Kv.Properties

@[expose] public section

namespace KvRust

open Kv.Model
open Kv.Properties

/-- Extended model state carrying per-frame and per-snapshot identities alongside
`Kv.Model.State`. Identical to `Kv.Model` on every transition except `.acquire`, where
lazily acquiring a map after rollback discarded the captured snapshot frame returns
`.unavailable` instead of clamping to a different frame. -/
structure OpaqueState where
  base : State := {}
  /-- Newest-first frame identities per store, parallel to `s.history`. -/
  frameIds : Assoc Nat (List Nat) := []
  /-- Captured snapshot frame identity per attempt (present iff `t.snapshot.isSome`). -/
  snapIds : Assoc Nat Nat := []
deriving DecidableEq

/-- Newest-first frame identities for store `sid`. -/
def storeFrameIds (ow : OpaqueState) (sid : Nat) : List Nat :=
  (find ow.frameIds sid).getD [0]

/-- Frame identity of the current head of store `sid`. -/
def headFrameId (ow : OpaqueState) (sid : Nat) : Nat :=
  (storeFrameIds ow sid).headD 0

/-- Walk `history` and `ids` in lockstep using the same cut predicate as `Kv.Model.atCut`. -/
def atCutWithId : List Frame → List Nat → Nat → Option (Frame × Nat)
  | [], _, _ => none
  | _, [], _ => none
  | f :: fs, fid :: fids, cut =>
      if f.version ≤ cut then some (f, fid) else atCutWithId fs fids cut

/-- Check whether `snap`'s captured frame is still on store `sid`'s surviving branch
with the same version and frame identity. -/
def snapshotAvailable (ow : OpaqueState) (sid tid : Nat) (s : Store) (snap : Snapshot)
    : Bool :=
  match atCutWithId s.history (storeFrameIds ow sid) snap.current.version,
        find ow.snapIds tid with
  | some (f, fid), some sid' => f.version == snap.current.version && fid == sid'
  | _, _ => false

/-- Availability predicate for the opaque KV model: the captured snapshot frame must
survive on the branch and the requested map must be available at that cut. -/
def opaqueAvailable (ow : OpaqueState) (sid tid : Nat) (s : Store) (snap : Snapshot)
    (m : String)
    : Bool :=
  snapshotAvailable ow sid tid s snap && available s snap m

/-- Drop the same rolled-back prefix from `ids` that `rollbackStore` drops from `s.history`. -/
def rollbackFrameIds (history : List Frame) (ids : List Nat) (cut : Nat) : List Nat :=
  ((history.zip ids).dropWhile fun p => p.1.version > cut).map Prod.snd

/-- One step of the opaque reference model. Agrees with `Kv.Model.execute` everywhere
except `.acquire`, where a rolled-back snapshot returns `.unavailable`. -/
def opaqueExecute (ow : OpaqueState) (action : Action) : Option (OpaqueState × Output) :=
  match action with
  | .storeCreate sid _ =>
      (execute ow.base action).map
        fun (w', out) =>
          ({ ow with base := w', frameIds := Kv.Model.set ow.frameIds sid [0] }, out)
  | .storeEnd sid =>
      (execute ow.base action).map
        fun (w', out) =>
          ({ ow with base := w', frameIds := Kv.Model.erase ow.frameIds sid }, out)
  | .txCreate _ tid =>
      (execute ow.base action).map
        fun (w', out) =>
          ({ ow with base := w', snapIds := Kv.Model.erase ow.snapIds tid }, out)
  | .txEnd _ tid =>
      (execute ow.base action).map
        fun (w', out) =>
          ({ ow with base := w', snapIds := Kv.Model.erase ow.snapIds tid }, out)
  | .snapshot sid tid =>
      (execute ow.base action).map
        fun (w', out) =>
          (
            {
              ow with
                base := w'
                snapIds := Kv.Model.set ow.snapIds tid (headFrameId ow sid)
            },
            out
          )
  | .acquire sid tid m => do
      let (s, t) ← lookupTx ow.base sid tid
      let snap ← t.snapshot
      if t.phase != .active
          || (find t.globalViews m).isSome
          || !t.normal.log.all (fun op => op.map != m) then
        none
      else if opaqueAvailable ow sid tid s snap m then
        let view := captureGlobal s snap m
        let next :=
          {
            t with
              globalViews := Kv.Model.set t.globalViews m view
              data := pinData t.data m view.current.data
          }
        some
          (
            { ow with base := { ow.base with txs := Kv.Model.set ow.base.txs tid next } },
            .acquired (revision view.current m).version (revision view.frame m).version
          )
      else
        some
          (
            {
              ow with
                base :=
                  {
                    ow.base with
                      txs := Kv.Model.set ow.base.txs tid { t with unavailable := true }
                  }
            },
            .unavailable
          )
  | .apply sid _ =>
      match find ow.base.stores sid with
      | none => none
      | some s =>
          (execute ow.base action).map
            fun (w', out) =>
              (
                {
                  ow with
                    base := w'
                    frameIds :=
                      Kv.Model.set ow.frameIds sid
                        (s.nextIdentity :: storeFrameIds ow sid)
                },
                out
              )
  | .rollback sid requested _ =>
      match find ow.base.stores sid with
      | none => none
      | some s =>
          (execute ow.base action).map
            fun (w', out) =>
              let nextIds :=
                if requested < s.global then
                  storeFrameIds ow sid
                else
                  rollbackFrameIds s.history (storeFrameIds ow sid) requested
              (
                { ow with base := w', frameIds := Kv.Model.set ow.frameIds sid nextIds },
                out
              )
  | _ =>
      (execute ow.base action).map fun (w', out) => ({ ow with base := w' }, out)

/-- Transition step of the opaque model, discarding the observation. -/
def opaqueStep (ow : OpaqueState) (action : Action) : Option OpaqueState :=
  (opaqueExecute ow action).map Prod.fst

/-- Transition system for the opaque KV model. -/
abbrev opaqueTransitionSystem : CCF.TransitionSystem where
  State := OpaqueState
  Action := Action
  init ow := ow = {}
  step := opaqueStep

/-- Every attempt has an opaque normal view at every accepted prefix of an opaque-model run. -/
def OpaqueModelExecution (start : OpaqueState) (inputs : List Action) : Prop :=
  ∀ (n : Nat) (ow : OpaqueState),
    CCF.Execution.Run opaqueTransitionSystem start (inputs.take n) ow
    → ∀ (tid : Nat) (t : Tx), find ow.base.txs tid = some t → OpaqueView t

private theorem map_base_snd {α : Type} (f : State × Output → α)
    (o : Option (State × Output)) (g : α → State × Output) (hfg : ∀ p, g (f p) = p)
    : (o.map f).map g = o := by
  cases o with
  | none => rfl
  | some p => simp [hfg p]

/-- Whenever `action` is not a stale-snapshot `.acquire`, `opaqueExecute` agrees
step-for-step with upstream `Kv.Model.execute`. -/
theorem opaque_execute_agrees_with_model (ow : OpaqueState) (action : Action)
    (hNonStale
      : ∀ sid tid m s t snap,
          action = .acquire sid tid m
          → lookupTx ow.base sid tid = some (s, t)
          → t.snapshot = some snap
          → t.phase = .active
          → find t.globalViews m = none
          → snapshotAvailable ow sid tid s snap = true)
    : (opaqueExecute ow action).map (fun p => (p.1.base, p.2))
      = execute ow.base action := by
  cases action with
  | storeCreate sid term =>
      exact map_base_snd _ _ _ (fun _ => rfl)
  | storeEnd sid =>
      exact map_base_snd _ _ _ (fun _ => rfl)
  | txCreate sid tid =>
      exact map_base_snd _ _ _ (fun _ => rfl)
  | txEnd sid tid =>
      exact map_base_snd _ _ _ (fun _ => rfl)
  | setTerm sid term =>
      exact map_base_snd _ _ _ (fun _ => rfl)
  | snapshot sid tid =>
      exact map_base_snd _ _ _ (fun _ => rfl)
  | acquire sid tid m =>
      simp only [opaqueExecute, execute]
      cases hl : lookupTx ow.base sid tid with
      | none => rfl
      | some st =>
          rcases st with ⟨s, t⟩
          simp only [Option.bind_eq_bind, Option.bind_some]
          cases hs : t.snapshot with
          | none => rfl
          | some snap =>
              simp only [Option.bind_some]
              by_cases hp : t.phase != .active
              · simp [hp]
              · have hpEq : t.phase = .active := by
                  cases hph : t.phase with
                  | active => rfl
                  | committing => exact (hp (by rw [hph]; rfl)).elim
                  | applied _ => exact (hp (by rw [hph]; rfl)).elim
                  | finished => exact (hp (by rw [hph]; rfl)).elim
                by_cases hg : (find t.globalViews m).isSome
                · simp [hp, hg]
                · have hgNone : find t.globalViews m = none := by
                    cases hgf : find t.globalViews m <;> simp [hgf] at hg ⊢
                  by_cases hlog : t.normal.log.all (fun op => op.map != m)
                  · have hsa := hNonStale sid tid m s t snap rfl hl hs hpEq hgNone
                    simp [hp, hg, hlog, opaqueAvailable, hsa]
                    cases available s snap m <;> rfl
                  · simp [hp, hg, hlog]
  | operation sid tid op =>
      exact map_base_snd _ _ _ (fun _ => rfl)
  | commitBegin sid tid =>
      exact map_base_snd _ _ _ (fun _ => rfl)
  | apply sid tid =>
      simp only [opaqueExecute]
      cases hst : find ow.base.stores sid with
      | none =>
          simp [execute, lookupTx, hst]
      | some s =>
          exact map_base_snd _ _ _ (fun _ => rfl)
  | commitResult sid tid outcome =>
      exact map_base_snd _ _ _ (fun _ => rfl)
  | compact sid v =>
      exact map_base_snd _ _ _ (fun _ => rfl)
  | rollback sid requested term =>
      simp only [opaqueExecute]
      cases hst : find ow.base.stores sid with
      | none => simp [execute, hst]
      | some s => exact map_base_snd _ _ _ (fun _ => rfl)

/-! ### Helper lemmas for `OpaqueState` invariants -/

private theorem find_set_self {K V : Type} [DecidableEq K] (xs : Assoc K V) (k : K)
    (v : V)
    : find (Kv.Model.set xs k v) k = some v := by
  simp [Kv.Model.set, Kv.Model.find]

private theorem find_erase_ne {K V : Type} [DecidableEq K] (xs : Assoc K V) {k k' : K}
    (hne : k' ≠ k)
    : find (Kv.Model.erase xs k) k' = find xs k' := by
  induction xs with
  | nil => rfl
  | cons p rest ih =>
      obtain ⟨pk, pv⟩ := p
      unfold Kv.Model.erase
      simp only [List.filter_cons]
      by_cases hpk : pk = k
      · subst hpk
        have h1 : (pk != pk) = false := bne_self_eq_false pk
        simp only [h1, Bool.false_eq_true, ↓reduceIte]
        show find (Kv.Model.erase rest pk) k' = if pk = k' then some pv else find rest k'
        rw [ih]
        simp [Ne.symm hne]
      · have h1 : (pk != k) = true := bne_iff_ne.mpr hpk
        simp only [h1, ↓reduceIte]
        show (if pk = k' then some pv else find (Kv.Model.erase rest k) k')
          = (if pk = k' then some pv else find rest k')
        by_cases hpk' : pk = k'
        · simp [hpk']
        · simp [hpk', ih]

private theorem find_erase_self {K V : Type} [DecidableEq K] (xs : Assoc K V) (k : K)
    : find (Kv.Model.erase xs k) k = none := by
  induction xs with
  | nil => rfl
  | cons p rest ih =>
      obtain ⟨pk, pv⟩ := p
      unfold Kv.Model.erase
      simp only [List.filter_cons]
      by_cases hpk : pk = k
      · subst hpk
        have h1 : (pk != pk) = false := bne_self_eq_false pk
        simp only [h1, Bool.false_eq_true, ↓reduceIte]
        exact ih
      · have h1 : (pk != k) = true := bne_iff_ne.mpr hpk
        simp only [h1, ↓reduceIte]
        show (if pk = k then some pv else find (Kv.Model.erase rest k) k) = none
        simp [hpk, ih]

private theorem find_set_ne {K V : Type} [DecidableEq K] (xs : Assoc K V) {k k' : K}
    (v : V) (hne : k' ≠ k)
    : find (Kv.Model.set xs k v) k' = find xs k' := by
  show (if k = k' then some v else find (Kv.Model.erase xs k) k') = find xs k'
  simp [Ne.symm hne, find_erase_ne xs hne]

private theorem atCutWithId_fst (fs : List Frame) (ids : List Nat) (cut : Nat)
    (hlen : ids.length = fs.length)
    : (atCutWithId fs ids cut).map Prod.fst
      = fs.find? (fun f => decide (f.version ≤ cut)) := by
  induction fs generalizing ids with
  | nil =>
      cases ids with
      | nil => rfl
      | cons _ _ => simp at hlen
  | cons f fs ih =>
      cases ids with
      | nil => simp at hlen
      | cons fid fids =>
          simp only [List.length_cons, Nat.succ.injEq] at hlen
          unfold atCutWithId
          by_cases hle : f.version ≤ cut
          · simp [hle]
          · simp [hle, ih fids hlen]

private theorem atCutWithId_mem {fs : List Frame} {ids : List Nat} {cut : Nat}
    {f : Frame} {fid : Nat} (h : atCutWithId fs ids cut = some (f, fid))
    : (f, fid) ∈ fs.zip ids := by
  induction fs generalizing ids with
  | nil => simp [atCutWithId] at h
  | cons g gs ih =>
      cases ids with
      | nil => simp [atCutWithId] at h
      | cons gid gids =>
          unfold atCutWithId at h
          by_cases hle : g.version ≤ cut
          · simp only [hle, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at h
            rcases h with ⟨rfl, rfl⟩
            exact List.mem_cons_self
          · simp only [hle, ↓reduceIte] at h
            exact List.mem_cons_of_mem _ (ih h)

private theorem history_dropWhile_spec {fs : List Frame} {n : Nat}
    (shape : History fs n) (cut : Nat) (hle : cut ≤ n)
    : History (fs.dropWhile fun f => f.version > cut) cut
      ∧ (fs.dropWhile fun f => f.version > cut).head?.isSome
      ∧ ((fs.dropWhile fun f => f.version > cut).head?.getD {}).version = cut := by
  induction shape with
  | zero =>
      have hc : cut = 0 := Nat.eq_zero_of_le_zero hle
      subst hc
      simp [History.zero]
  | succ f m fs hfv heff tail ih =>
      by_cases hlt : cut < m + 1
      · have hgt : (decide (f.version > cut)) = true := by
          simp [hfv]; omega
        rw [List.dropWhile_cons, hgt]
        exact ih (Nat.le_of_lt_succ hlt)
      · have heq : cut = m + 1 := by omega
        subst heq
        have hgt : (decide (f.version > m + 1)) = false := by
          simp [hfv]
        rw [List.dropWhile_cons, hgt]
        exact ⟨.succ f m fs hfv heff tail, rfl, hfv⟩

private theorem history_atCut_spec {fs : List Frame} {n : Nat}
    (shape : History fs n) (cut : Nat) (hle : cut ≤ n)
    : ∃ f, fs.find? (fun f => decide (f.version ≤ cut)) = some f ∧ f.version = cut := by
  induction shape with
  | zero =>
      have hc : cut = 0 := Nat.eq_zero_of_le_zero hle
      subst hc
      exact ⟨{}, by simp, rfl⟩
  | succ f m fs hfv heff tail ih =>
      by_cases hlt : cut < m + 1
      · have hle' : (decide (f.version ≤ cut)) = false := by
          simp [hfv]; omega
        simpa [List.find?_cons, hle'] using ih (Nat.le_of_lt_succ hlt)
      · have heq : cut = m + 1 := by omega
        subst heq
        have hle' : (decide (f.version ≤ m + 1)) = true := by
          simp [hfv]
        exact ⟨f, by simp [hle'], hfv⟩

private theorem history_filter_eq_dropWhile {fs : List Frame} {n : Nat}
    (shape : History fs n) (cut : Nat)
    : fs.filter (fun f => decide (f.version ≤ cut))
      = fs.dropWhile (fun f => decide (f.version > cut)) := by
  induction shape with
  | zero =>
      simp
  | succ f m fs hfv _ tail ih =>
      by_cases hgt : f.version > cut
      · have hle : ¬ f.version ≤ cut := by omega
        simp only [List.filter_cons, List.dropWhile_cons, decide_eq_true hgt, decide_eq_false hle]
        exact ih
      · have hle : f.version ≤ cut := by omega
        have hall : ∀ g ∈ fs, g.version ≤ cut := by
          have hgen : ∀ gs k, History gs k → ∀ g ∈ gs, g.version ≤ k := by
            intro gs k sh
            induction sh with
            | zero => intro g hg; rw [List.mem_singleton.mp hg]; exact Nat.le_refl 0
            | succ g' k' gs' hgv _ _ ih' =>
                intro x hx
                rcases List.mem_cons.mp hx with rfl | htail
                · rw [hgv]; exact Nat.le_refl _
                · exact Nat.le_trans (ih' x htail) (Nat.le_succ _)
          intro g hg
          have hgm := hgen fs m tail g hg
          omega
        have hfilt : fs.filter (fun g => decide (g.version ≤ cut)) = fs :=
          List.filter_eq_self.mpr fun g hg => decide_eq_true (hall g hg)
        simp only [List.filter_cons, List.dropWhile_cons, decide_eq_true hle,
          decide_eq_false hgt, Bool.false_eq_true, ↓reduceIte, hfilt]

private theorem zip_dropWhile_fst {α β : Type} (p : α → Bool) (xs : List α) (ys : List β)
    (hlen : ys.length = xs.length)
    : ((xs.zip ys).dropWhile fun q => p q.1).map Prod.fst = xs.dropWhile p := by
  induction xs generalizing ys with
  | nil =>
      cases ys with
      | nil => rfl
      | cons _ _ => simp at hlen
  | cons x xs ih =>
      cases ys with
      | nil => simp at hlen
      | cons y ys =>
          simp only [List.length_cons, Nat.succ.injEq] at hlen
          simp only [List.zip_cons_cons, List.dropWhile_cons]
          cases p x
          · simp only [Bool.false_eq_true, ↓reduceIte, List.map_cons,
              List.map_fst_zip (Nat.le_of_eq hlen.symm)]
          · exact ih ys hlen

private theorem zip_dropWhile_zip {α β : Type} (p : α → Bool) (xs : List α) (ys : List β)
    (hlen : ys.length = xs.length)
    : (xs.dropWhile p).zip (((xs.zip ys).dropWhile fun q => p q.1).map Prod.snd)
      = (xs.zip ys).dropWhile fun q => p q.1 := by
  have hfst := zip_dropWhile_fst p xs ys hlen
  rw [← hfst]
  generalize (xs.zip ys).dropWhile (fun q => p q.1) = zs
  induction zs with
  | nil => rfl
  | cons z zs ih => simp [ih]

private theorem zip_dropWhile_length {α β : Type} (p : α → Bool) (xs : List α)
    (ys : List β) (hlen : ys.length = xs.length)
    : (((xs.zip ys).dropWhile fun q => p q.1).map Prod.snd).length
      = (xs.dropWhile p).length := by
  rw [← zip_dropWhile_fst p xs ys hlen, List.length_map, List.length_map]

private theorem dropWhile_mem {α : Type} {p : α → Bool} {xs : List α} {x : α}
    (h : x ∈ xs.dropWhile p)
    : x ∈ xs :=
  (List.dropWhile_suffix p).subset h

private theorem dropWhile_map_snd_nodup {α β : Type} (p : α → Bool) (xs : List α)
    (ys : List β) (hlen : ys.length = xs.length) (h : ys.Nodup)
    : (((xs.zip ys).dropWhile fun q => p q.1).map Prod.snd).Nodup := by
  have hsub : ((xs.zip ys).dropWhile fun q => p q.1).Sublist (xs.zip ys) :=
    (List.dropWhile_suffix _).sublist
  have hmap := hsub.map Prod.snd
  rw [List.map_snd_zip (Nat.le_of_eq hlen)] at hmap
  exact hmap.nodup h

private theorem dropWhile_map_snd_mem {α β : Type} {p : α → Bool} {xs : List α}
    {ys : List β} (hlen : ys.length = xs.length) {y : β}
    (h : y ∈ ((xs.zip ys).dropWhile fun q => p q.1).map Prod.snd)
    : y ∈ ys := by
  have hsub : ((xs.zip ys).dropWhile fun q => p q.1).Sublist (xs.zip ys) :=
    (List.dropWhile_suffix _).sublist
  have hmap := hsub.map Prod.snd
  rw [List.map_snd_zip (Nat.le_of_eq hlen)] at hmap
  exact hmap.subset h

private theorem find_image_eq {db : Data} {m k : String}
    : find (image db m) k = find db (m, k) := by
  induction db with
  | nil => rfl
  | cons p rest ih =>
      obtain ⟨⟨pm, pk⟩, pv⟩ := p
      unfold image
      simp only [List.filterMap_cons]
      by_cases hm : pm = m
      · subst hm
        simp only [↓reduceIte]
        show (if pk = k then some pv else find (image rest pm) k)
          = (if (pm, pk) = (pm, k) then some pv else find rest (pm, k))
        by_cases hk : pk = k
        · subst hk; simp
        · rw [ite_eq_right hk, ite_eq_right (by intro h; exact hk (Prod.mk.inj h).2)]
          exact ih
      · simp only [hm, ↓reduceIte]
        show find (image rest m) k = if (pm, pk) = (m, k) then some pv else find rest (m, k)
        rw [ih]
        simp [hm]

private theorem image_eq_nil_iff {db : Data} {m : String}
    : image db m = [] ↔ ∀ k, find db (m, k) = none := by
  constructor
  · intro h k
    rw [← find_image_eq, h]; rfl
  · intro h
    induction db with
    | nil => rfl
    | cons p rest ih =>
        obtain ⟨⟨pm, pk⟩, pv⟩ := p
        unfold image
        simp only [List.filterMap_cons]
        by_cases hm : pm = m
        · subst hm
          have hcontra := h pk
          simp [Kv.Model.find] at hcontra
        · simp only [hm, ↓reduceIte]
          apply ih
          intro k
          have hk := h k
          unfold Kv.Model.find at hk
          rw [ite_eq_right (by intro he; exact hm (Prod.mk.inj he).1)] at hk
          exact hk

private theorem image_pinData_self (db other : Data) (m : String)
    : image (pinData db m other) m = image other m := by
  unfold pinData image
  rw [List.filterMap_append]
  have hleft :
      (db.filter fun p => p.1.1 != m).filterMap
        (fun p => if p.1.1 = m then some (p.1.2, p.2) else none) = [] := by
    induction db with
    | nil => rfl
    | cons p rest ih =>
        simp only [List.filter_cons]
        by_cases h : p.1.1 = m
        · simp [h, ih]
        · have h1 : (p.1.1 != m) = true := bne_iff_ne.mpr h
          simp [h1, h, ih]
  have hright :
      (other.filter fun p => p.1.1 == m).filterMap
        (fun p => if p.1.1 = m then some (p.1.2, p.2) else none)
      = other.filterMap (fun p => if p.1.1 = m then some (p.1.2, p.2) else none) := by
    induction other with
    | nil => rfl
    | cons p rest ih =>
        simp only [List.filter_cons, List.filterMap_cons]
        by_cases h : p.1.1 = m
        · simp [h, ih]
        · have h1 : (p.1.1 == m) = false := beq_false_of_ne h
          simp [h1, h, ih]
  rw [hleft, List.nil_append, hright]

private theorem image_pinData_ne (db other : Data) {m m' : String} (hne : m' ≠ m)
    : image (pinData db m other) m' = image db m' := by
  unfold pinData image
  rw [List.filterMap_append]
  have hright :
      (other.filter fun p => p.1.1 == m).filterMap
        (fun p => if p.1.1 = m' then some (p.1.2, p.2) else none) = [] := by
    induction other with
    | nil => rfl
    | cons p rest ih =>
        simp only [List.filter_cons]
        by_cases h : p.1.1 = m
        · simp [h, Ne.symm hne, ih]
        · have h1 : (p.1.1 == m) = false := beq_false_of_ne h
          simp [h1, ih]
  have hleft :
      (db.filter fun p => p.1.1 != m).filterMap
        (fun p => if p.1.1 = m' then some (p.1.2, p.2) else none)
      = db.filterMap (fun p => if p.1.1 = m' then some (p.1.2, p.2) else none) := by
    induction db with
    | nil => rfl
    | cons p rest ih =>
        simp only [List.filter_cons, List.filterMap_cons]
        by_cases h : p.1.1 = m
        · simp [h, Ne.symm hne, ih]
        · have h1 : (p.1.1 != m) = true := bne_iff_ne.mpr h
          simp only [h1, ↓reduceIte, List.filterMap_cons]
          by_cases h' : p.1.1 = m'
          · simp only [h', ↓reduceIte]; exact congrArg _ ih
          · simp only [h', ↓reduceIte]; exact ih
  rw [hleft, hright, List.append_nil]

private theorem advance_births_none_of_mem {writes : Pending}
    (init : Assoc String Stamp) (v id : Nat) {m : String}
    (hnone
      : (find
          (writes.foldl
            (fun bs (a, _) =>
              if (find bs a.1).isSome then
                bs
              else
                Kv.Model.set bs a.1 { version := v, identity := id })
            init)
          m).isNone
        = true)
    : (find init m).isNone = true ∧ ∀ k, find writes (m, k) = none := by
  induction writes generalizing init with
  | nil => exact ⟨hnone, fun _ => rfl⟩
  | cons p rest ih =>
      obtain ⟨⟨am, ak⟩, aw⟩ := p
      simp only [List.foldl_cons] at hnone
      obtain ⟨hstep, hrest⟩ := ih _ hnone
      by_cases ham : am = m
      · subst ham
        by_cases his : (find init am).isSome
        · simp only [his, ↓reduceIte] at hstep
          cases hf : find init am <;> simp [hf] at his hstep
        · simp only [his, Bool.false_eq_true, ↓reduceIte, find_set_self] at hstep
          simp at hstep
      · have hinit : (find init m).isNone = true := by
          by_cases his : (find init am).isSome
          · simpa [his] using hstep
          · simpa [his, find_set_ne init _ (Ne.symm ham)] using hstep
        refine ⟨hinit, fun k => ?_⟩
        show (if (am, ak) = (m, k) then some aw else find rest (m, k)) = none
        rw [ite_eq_right (by intro h; exact ham (Prod.mk.inj h).1)]
        exact hrest k

private theorem advance_unborn_empty (s : Store) (writes : Pending)
    (hbefore : ∀ m, (find s.head.births m).isNone → image s.head.data m = [])
    : ∀ m,
        (find (advance s writes).head.births m).isNone
        → image (advance s writes).head.data m = [] := by
  intro m hnone
  unfold advance at hnone ⊢
  dsimp only at hnone ⊢
  obtain ⟨hprev, hnoWrite⟩ := advance_births_none_of_mem s.head.births (s.head.version + 1) s.nextIdentity hnone
  rw [image_eq_nil_iff]
  intro k
  rw [Kv.Properties.publish_lookup, hnoWrite k]
  exact (image_eq_nil_iff.mp (hbefore m hprev)) k

private theorem serialStep_eq_of_image_eq {db₁ db₂ : Data} {ws : Pending}
    {op : NormalOp String String String} (himg : image db₁ op.map = image db₂ op.map)
    : serialStep db₁ ws op = serialStep db₂ ws op := by
  have hfind : ∀ k, find db₁ (op.map, k) = find db₂ (op.map, k) := by
    intro k
    rw [← find_image_eq, ← find_image_eq, himg]
  cases op with
  | read a observed =>
      obtain ⟨m, k⟩ := a
      simp only [NormalOp.map] at hfind
      have hv : valueAt db₁ ws (m, k) = valueAt db₂ ws (m, k) := by
        unfold valueAt; rw [hfind k]
      simp [serialStep, hv]
  | previous a observed =>
      obtain ⟨m, k⟩ := a
      simp only [NormalOp.map] at hfind
      have hp : previousAt db₁ (m, k) = previousAt db₂ (m, k) := by
        unfold previousAt; rw [hfind k]
      simp [serialStep, hp]
  | scan m observed =>
      simp only [NormalOp.map] at himg
      have hs : scanAt db₁ ws m = scanAt db₂ ws m := by
        unfold scanAt; rw [himg]
      simp [serialStep, hs]
  | write a value =>
      rfl

private theorem serialRun_eq_of_image_eq {db₁ db₂ : Data} {ws : Pending}
    {ops : List (NormalOp String String String)}
    (himg : ∀ op ∈ ops, image db₁ op.map = image db₂ op.map)
    : serialRun db₁ ws ops = serialRun db₂ ws ops := by
  induction ops generalizing ws with
  | nil => rfl
  | cons op rest ih =>
      simp only [serialRun]
      rw [serialStep_eq_of_image_eq (himg op List.mem_cons_self)]
      cases serialStep db₂ ws op with
      | none => rfl
      | some next => exact ih (fun o ho => himg o (List.mem_cons_of_mem _ ho))

private theorem serialRun_append {db : Data} {ws₁ ws₂ : Pending}
    {ops₁ ops₂ : List (NormalOp String String String)}
    (h₁ : serialRun db ws₁ ops₁ = some ws₂)
    : serialRun db ws₁ (ops₁ ++ ops₂) = serialRun db ws₂ ops₂ := by
  induction ops₁ generalizing ws₁ with
  | nil =>
      simp [serialRun] at h₁
      subst h₁; rfl
  | cons op rest ih =>
      simp only [List.cons_append, serialRun] at h₁ ⊢
      cases hs : serialStep db ws₁ op with
      | none => simp [hs] at h₁
      | some mid =>
          simp only [hs, Option.bind_some] at h₁ ⊢
          exact ih h₁

private theorem recordOp_preserves_opaque {db snapDb : Data}
    {n : Normal String String String} {nop : NormalOp String String String}
    (himg : image db nop.map = image snapDb nop.map)
    (hser : serialRun snapDb [] n.log = some n.writes)
    (hstep : serialStep db n.writes nop = some (recordOp db n nop).writes)
    (hlog : (recordOp db n nop).log = n.log ++ [nop])
    : serialRun snapDb [] (recordOp db n nop).log = some (recordOp db n nop).writes := by
  rw [hlog, serialRun_append hser]
  simp only [serialRun]
  rw [← serialStep_eq_of_image_eq himg, hstep]
  rfl

private theorem executeOperation_preserves_opaque (t : Tx) (op : Operation)
    (snapDb : Data) (himg : image t.data op.map = image snapDb op.map)
    (hser : serialRun snapDb [] t.normal.log = some t.normal.writes)
    (hlog : ∀ o ∈ t.normal.log, (find t.globalViews o.map).isSome)
    (hmap : (find t.globalViews op.map).isSome)
    : (executeOperation t op).1.snapshot = t.snapshot
      ∧ (executeOperation t op).1.globalViews = t.globalViews
      ∧ (executeOperation t op).1.data = t.data
      ∧ (executeOperation t op).1.store = t.store
      ∧ (∀ o ∈ (executeOperation t op).1.normal.log, (find t.globalViews o.map).isSome)
      ∧ serialRun snapDb [] (executeOperation t op).1.normal.log
        = some (executeOperation t op).1.normal.writes := by
  cases op with
  | get m k global =>
      cases global with
      | true =>
          exact ⟨rfl, rfl, rfl, rfl, hlog, hser⟩
      | false =>
          refine ⟨rfl, rfl, rfl, rfl, ?_, ?_⟩
          · intro o ho
            simp only [executeOperation, recordOp, List.mem_append, List.mem_singleton] at ho
            rcases ho with ho | rfl
            · exact hlog o ho
            · exact hmap
          · exact recordOp_preserves_opaque himg hser (by simp [recordOp, stage, serialStep]) rfl
  | has m k global =>
      cases global with
      | true =>
          exact ⟨rfl, rfl, rfl, rfl, hlog, hser⟩
      | false =>
          refine ⟨rfl, rfl, rfl, rfl, ?_, ?_⟩
          · intro o ho
            simp only [executeOperation, recordOp, List.mem_append, List.mem_singleton] at ho
            rcases ho with ho | rfl
            · exact hlog o ho
            · exact hmap
          · exact recordOp_preserves_opaque himg hser (by simp [recordOp, stage, serialStep]) rfl
  | previous m k =>
      refine ⟨rfl, rfl, rfl, rfl, ?_, ?_⟩
      · intro o ho
        simp only [executeOperation, recordOp, List.mem_append, List.mem_singleton] at ho
        rcases ho with ho | rfl
        · exact hlog o ho
        · exact hmap
      · exact recordOp_preserves_opaque himg hser (by simp [recordOp, stage, serialStep]) rfl
  | scan m =>
      refine ⟨rfl, rfl, rfl, rfl, ?_, ?_⟩
      · intro o ho
        simp only [executeOperation, recordOp, List.mem_append, List.mem_singleton] at ho
        rcases ho with ho | rfl
        · exact hlog o ho
        · exact hmap
      · exact recordOp_preserves_opaque himg hser
          (by simp [recordOp, stage, serialStep, List.Perm.refl]) rfl
  | size m =>
      refine ⟨rfl, rfl, rfl, rfl, ?_, ?_⟩
      · intro o ho
        simp only [executeOperation, recordOp, List.mem_append, List.mem_singleton] at ho
        rcases ho with ho | rfl
        · exact hlog o ho
        · exact hmap
      · exact recordOp_preserves_opaque himg hser
          (by simp [recordOp, stage, serialStep, List.Perm.refl]) rfl
  | range m lower upper =>
      by_cases he : emptyRange lower upper
      · have heq : (executeOperation t (.range m lower upper)).1 = t := by
          simp [executeOperation, he]
        rw [heq]
        exact ⟨rfl, rfl, rfl, rfl, hlog, hser⟩
      · have heq :
            (executeOperation t (.range m lower upper)).1
            = { t with normal := recordOp t.data t.normal (.scan m (scanAt t.data t.normal.writes m)) } := by
          simp [executeOperation, he]
        rw [heq]
        refine ⟨rfl, rfl, rfl, rfl, ?_, ?_⟩
        · intro o ho
          simp only [recordOp, List.mem_append, List.mem_singleton] at ho
          rcases ho with ho | rfl
          · exact hlog o ho
          · exact hmap
        · exact recordOp_preserves_opaque himg hser
            (by simp [recordOp, stage, serialStep, List.Perm.refl]) rfl
  | write m k v =>
      refine ⟨rfl, rfl, rfl, rfl, ?_, ?_⟩
      · intro o ho
        simp only [executeOperation, recordOp, List.mem_append, List.mem_singleton] at ho
        rcases ho with ho | rfl
        · exact hlog o ho
        · exact hmap
      · exact recordOp_preserves_opaque himg hser (by simp [recordOp, stage, serialStep]) rfl
  | clear m =>
      simp only [executeOperation]
      have hfold :
          ∀ (rows : List (String × String)) (acc : Tx),
            acc.snapshot = t.snapshot
            → acc.globalViews = t.globalViews
            → acc.data = t.data
            → acc.store = t.store
            → (∀ o ∈ acc.normal.log, (find t.globalViews o.map).isSome)
            → serialRun snapDb [] acc.normal.log = some acc.normal.writes
            → let res :=
                rows.foldl
                  (fun acc (k, _) =>
                    { acc with normal := recordOp acc.data acc.normal (.write (m, k) none) })
                  acc
              res.snapshot = t.snapshot
              ∧ res.globalViews = t.globalViews
              ∧ res.data = t.data
              ∧ res.store = t.store
              ∧ (∀ o ∈ res.normal.log, (find t.globalViews o.map).isSome)
              ∧ serialRun snapDb [] res.normal.log = some res.normal.writes := by
        intro rows
        induction rows with
        | nil =>
            intro acc h1 h2 h3 h4 h5 h6
            exact ⟨h1, h2, h3, h4, h5, h6⟩
        | cons row rest ih =>
            intro acc h1 h2 h3 h4 h5 h6
            apply ih
            · exact h1
            · exact h2
            · exact h3
            · exact h4
            · intro o ho
              simp only [recordOp, List.mem_append, List.mem_singleton] at ho
              rcases ho with ho | rfl
              · exact h5 o ho
              · exact hmap
            · exact recordOp_preserves_opaque (h3 ▸ himg) h6
                (by simp [recordOp, stage, serialStep]) rfl
      apply hfold
      · rfl
      · rfl
      · rfl
      · rfl
      · intro o ho
        simp only [recordOp, List.mem_append, List.mem_singleton] at ho
        rcases ho with ho | rfl
        · exact hlog o ho
        · exact hmap
      · exact recordOp_preserves_opaque himg hser
          (by simp [recordOp, stage, serialStep, List.Perm.refl]) rfl

/-! ### Reachable invariant for `OpaqueState` -/

/-- Store-level invariant preserved by every step of `opaqueTransitionSystem`. -/
structure OpaqueStoreInv (frameIds : Assoc Nat (List Nat)) (sid : Nat) (s : Store)
    : Prop where
  historyShape : History s.history s.head.version
  headFirst : s.history.head? = some s.head
  globalBound : s.global ≤ s.head.version
  unbornEmpty : ∀ f ∈ s.history, ∀ m, (find f.births m).isNone → image f.data m = []
  ids
    : ∃ ids,
        find frameIds sid = some ids
        ∧ ids.length = s.history.length
        ∧ ids.Nodup
        ∧ ∀ fid ∈ ids, fid < s.nextIdentity

/-- Attempt-level invariant preserved by every step of `opaqueTransitionSystem`. -/
structure OpaqueTxInv (stores : Assoc Nat Store) (frameIds : Assoc Nat (List Nat))
    (snapIds : Assoc Nat Nat) (tid : Nat) (t : Tx)
    : Prop where
  storeExists : (find stores t.store).isSome
  noSnap
    : t.snapshot = none
      → t.normal.log = []
        ∧ t.normal.writes = []
        ∧ t.globalViews = []
        ∧ find snapIds tid = none
  withSnap
    : ∀ snap,
        t.snapshot = some snap
        → ∃ snapId,
            find snapIds tid = some snapId
            ∧ (∀ s,
                find stores t.store = some s
                → snapId < s.nextIdentity
                  ∧ ∀ p ∈ s.history.zip ((find frameIds t.store).getD [0]),
                      p.2 = snapId → p.1 = snap.current)
            ∧ (∀ m,
                (find t.globalViews m).isSome
                → image t.data m = image snap.current.data m)
            ∧ (∀ op ∈ t.normal.log, (find t.globalViews op.map).isSome)
            ∧ serialRun snap.current.data [] t.normal.log = some t.normal.writes

/-- Global invariant for every reachable `OpaqueState`. -/
structure OpaqueInvariant (ow : OpaqueState) : Prop where
  stores : ∀ sid s, find ow.base.stores sid = some s → OpaqueStoreInv ow.frameIds sid s
  txs
    : ∀ tid t,
        find ow.base.txs tid = some t
        → OpaqueTxInv ow.base.stores ow.frameIds ow.snapIds tid t

private theorem opaque_init_invariant : OpaqueInvariant {} :=
  ⟨fun _ _ h => by simp [Kv.Model.find] at h, fun _ _ h => by simp [Kv.Model.find] at h⟩

private theorem find_lookupTx {w : State} {sid tid : Nat} {s : Store} {t : Tx}
    (h : lookupTx w sid tid = some (s, t))
    : find w.stores sid = some s ∧ find w.txs tid = some t ∧ t.store = sid := by
  unfold lookupTx at h
  cases hs : find w.stores sid with
  | none => simp [hs] at h
  | some s' =>
      simp only [hs, Option.bind_eq_bind, Option.bind_some] at h
      cases ht : find w.txs tid with
      | none => simp [ht] at h
      | some t' =>
          simp only [ht, Option.bind_some] at h
          by_cases he : t'.store == sid
          · simp only [he, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at h
            rcases h with ⟨rfl, rfl⟩
            exact ⟨rfl, rfl, beq_iff_eq.mp he⟩
          · simp [he] at h

private theorem find_mem_assoc {K V : Type} [DecidableEq K] {xs : Assoc K V} {k : K}
    {v : V} (h : find xs k = some v)
    : (k, v) ∈ xs := by
  induction xs with
  | nil => simp [Kv.Model.find] at h
  | cons p rest ih =>
      obtain ⟨pk, pv⟩ := p
      unfold Kv.Model.find at h
      by_cases he : pk = k
      · subst he
        rw [ite_eq_left rfl] at h
        cases h
        exact List.mem_cons_self
      · rw [ite_eq_right he] at h
        exact List.mem_cons_of_mem _ (ih h)

private theorem storeFrameIds_of_find {ow : OpaqueState} {sid : Nat} {ids : List Nat}
    (h : find ow.frameIds sid = some ids)
    : storeFrameIds ow sid = ids := by
  simp [storeFrameIds, h]

private theorem opaque_step_preserves_invariant {ow ow' : OpaqueState} {action : Action}
    (inv : OpaqueInvariant ow) (hstep : opaqueStep ow action = some ow')
    : OpaqueInvariant ow' := by
  unfold opaqueStep at hstep
  cases hExec : opaqueExecute ow action with
  | none => simp [hExec] at hstep
  | some pair =>
      rcases pair with ⟨ow1, out⟩
      simp only [hExec, Option.map_some, Option.some.injEq] at hstep
      subst ow1
      cases action with
      | storeCreate sid term =>
          simp only [opaqueExecute, execute] at hExec
          by_cases hpres : (find ow.base.stores sid).isSome
          · simp [hpres] at hExec
          · simp only [hpres, Bool.false_eq_true, ↓reduceIte, Option.map_some, Option.some.injEq,
              Prod.mk.injEq] at hExec
            rcases hExec with ⟨rfl, _⟩
            constructor
            · intro sid' s' hs'
              by_cases heq : sid' = sid
              · subst heq
                rw [find_set_self] at hs'
                cases hs'
                refine ⟨History.zero, rfl, Nat.le_refl 0, ?_, ?_⟩
                · intro f hf m _
                  rw [List.mem_singleton.mp hf]; rfl
                · exact ⟨[0], find_set_self _ _ _, rfl, by simp,
                    fun fid hfid => by rw [List.mem_singleton.mp hfid]; exact Nat.zero_lt_one⟩
              · rw [find_set_ne ow.base.stores _ heq] at hs'
                have old := inv.stores sid' s' hs'
                obtain ⟨ids, hids, hlen, hnd, hlt⟩ := old.ids
                exact ⟨old.historyShape, old.headFirst, old.globalBound, old.unbornEmpty,
                  ⟨ids, by rw [find_set_ne ow.frameIds _ heq]; exact hids, hlen, hnd, hlt⟩⟩
            · intro tid t ht
              have old := inv.txs tid t ht
              have hne : t.store ≠ sid := by
                intro heq
                have hsome := old.storeExists
                rw [heq] at hsome
                exact hpres hsome
              refine ⟨?_, old.noSnap, ?_⟩
              · rw [find_set_ne ow.base.stores _ hne]; exact old.storeExists
              · intro snap hsnap
                obtain ⟨snapId, hsid, hmatch, hdata, hlog, hser⟩ := old.withSnap snap hsnap
                refine ⟨snapId, hsid, ?_, hdata, hlog, hser⟩
                intro s hs
                rw [find_set_ne ow.base.stores _ hne] at hs
                rw [find_set_ne ow.frameIds _ hne]
                exact hmatch s hs
      | storeEnd sid =>
          simp only [opaqueExecute, execute] at hExec
          cases hfind : find ow.base.stores sid with
          | none => simp [hfind] at hExec
          | some s =>
              simp only [hfind, Option.bind_eq_bind, Option.bind_some] at hExec
              by_cases hany : ow.base.txs.any fun (_, t) => t.store == sid
              · simp [hany] at hExec
              · simp only [hany, Bool.false_eq_true, ↓reduceIte, Option.map_some, Option.some.injEq,
                  Prod.mk.injEq] at hExec
                rcases hExec with ⟨rfl, _⟩
                constructor
                · intro sid' s' hs'
                  by_cases heq : sid' = sid
                  · subst heq; rw [find_erase_self] at hs'; cases hs'
                  · rw [find_erase_ne ow.base.stores heq] at hs'
                    have old := inv.stores sid' s' hs'
                    obtain ⟨ids, hids, hlen, hnd, hlt⟩ := old.ids
                    exact ⟨old.historyShape, old.headFirst, old.globalBound, old.unbornEmpty,
                      ⟨ids, by rw [find_erase_ne ow.frameIds heq]; exact hids, hlen, hnd, hlt⟩⟩
                · intro tid t ht
                  have old := inv.txs tid t ht
                  have hne : t.store ≠ sid := by
                    intro heq
                    have hmem := find_mem_assoc ht
                    have htrue : ow.base.txs.any (fun (_, t) => t.store == sid) = true :=
                      List.any_eq_true.mpr ⟨(tid, t), hmem, beq_iff_eq.mpr heq⟩
                    exact hany htrue
                  refine ⟨?_, old.noSnap, ?_⟩
                  · rw [find_erase_ne ow.base.stores hne]; exact old.storeExists
                  · intro snap hsnap
                    obtain ⟨snapId, hsid, hmatch, hdata, hlog, hser⟩ := old.withSnap snap hsnap
                    refine ⟨snapId, hsid, ?_, hdata, hlog, hser⟩
                    intro s' hs'
                    rw [find_erase_ne ow.base.stores hne] at hs'
                    rw [find_erase_ne ow.frameIds hne]
                    exact hmatch s' hs'
      | txCreate sid tid =>
          simp only [opaqueExecute, execute] at hExec
          cases hfind : find ow.base.stores sid with
          | none => simp [hfind] at hExec
          | some s =>
              simp only [hfind, Option.bind_eq_bind, Option.bind_some] at hExec
              by_cases hpres : (find ow.base.txs tid).isSome
              · simp [hpres] at hExec
              · simp only [hpres, Bool.false_eq_true, ↓reduceIte, Option.map_some, Option.some.injEq,
                  Prod.mk.injEq] at hExec
                rcases hExec with ⟨rfl, _⟩
                constructor
                · intro sid' s' hs'
                  exact inv.stores sid' s' hs'
                · intro tid' t' ht'
                  by_cases heq : tid' = tid
                  · subst heq
                    rw [find_set_self] at ht'
                    cases ht'
                    refine ⟨by simp [hfind], ?_, ?_⟩
                    · intro _; exact ⟨rfl, rfl, rfl, find_erase_self ow.snapIds tid'⟩
                    · intro _ h; cases h
                  · rw [find_set_ne ow.base.txs _ heq] at ht'
                    have old := inv.txs tid' t' ht'
                    refine ⟨old.storeExists, ?_, ?_⟩
                    · intro hnone
                      obtain ⟨h1, h2, h3, h4⟩ := old.noSnap hnone
                      exact ⟨h1, h2, h3, by rw [find_erase_ne ow.snapIds heq]; exact h4⟩
                    · intro snap hsnap
                      obtain ⟨snapId, hsid, hmatch, hdata, hlog, hser⟩ := old.withSnap snap hsnap
                      exact ⟨snapId, by rw [find_erase_ne ow.snapIds heq]; exact hsid,
                        hmatch, hdata, hlog, hser⟩
      | txEnd sid tid =>
          simp only [opaqueExecute, execute] at hExec
          cases hl : lookupTx ow.base sid tid with
          | none => simp [hl] at hExec
          | some st =>
              simp only [hl, Option.bind_eq_bind, Option.bind_some, Option.map_some, Option.some.injEq, Prod.mk.injEq] at hExec
              rcases hExec with ⟨rfl, _⟩
              constructor
              · intro sid' s' hs'
                exact inv.stores sid' s' hs'
              · intro tid' t' ht'
                by_cases heq : tid' = tid
                · subst heq; rw [find_erase_self] at ht'; cases ht'
                · rw [find_erase_ne ow.base.txs heq] at ht'
                  have old := inv.txs tid' t' ht'
                  refine ⟨old.storeExists, ?_, ?_⟩
                  · intro hnone
                    obtain ⟨h1, h2, h3, h4⟩ := old.noSnap hnone
                    exact ⟨h1, h2, h3, by rw [find_erase_ne ow.snapIds heq]; exact h4⟩
                  · intro snap hsnap
                    obtain ⟨snapId, hsid, hmatch, hdata, hlog, hser⟩ := old.withSnap snap hsnap
                    exact ⟨snapId, by rw [find_erase_ne ow.snapIds heq]; exact hsid,
                      hmatch, hdata, hlog, hser⟩
      | setTerm sid term =>
          simp only [opaqueExecute, execute] at hExec
          cases hfind : find ow.base.stores sid with
          | none => simp [hfind] at hExec
          | some s =>
              simp only [hfind, Option.bind_eq_bind, Option.bind_some] at hExec
              by_cases hltT : term < s.term
              · simp [hltT] at hExec
              · simp only [hltT, ↓reduceIte, Option.map_some, Option.some.injEq,
                  Prod.mk.injEq] at hExec
                rcases hExec with ⟨rfl, _⟩
                constructor
                · intro sid' s' hs'
                  by_cases heq : sid' = sid
                  · subst heq
                    rw [find_set_self] at hs'
                    cases hs'
                    have old := inv.stores sid' s hfind
                    exact ⟨old.historyShape, old.headFirst, old.globalBound, old.unbornEmpty, old.ids⟩
                  · rw [find_set_ne ow.base.stores _ heq] at hs'
                    exact inv.stores sid' s' hs'
                · intro tid t ht
                  have old := inv.txs tid t ht
                  refine ⟨?_, old.noSnap, ?_⟩
                  · by_cases heq : t.store = sid
                    · rw [heq, find_set_self]; rfl
                    · rw [find_set_ne ow.base.stores _ heq]; exact old.storeExists
                  · intro snap hsnap
                    obtain ⟨snapId, hsid, hmatch, hdata, hlog, hser⟩ := old.withSnap snap hsnap
                    refine ⟨snapId, hsid, ?_, hdata, hlog, hser⟩
                    intro s' hs'
                    by_cases heq : t.store = sid
                    · rw [heq, find_set_self] at hs'
                      cases hs'
                      exact hmatch s (heq ▸ hfind)
                    · rw [find_set_ne ow.base.stores _ heq] at hs'
                      exact hmatch s' hs'
      | snapshot sid tid =>
          simp only [opaqueExecute, execute] at hExec
          cases hl : lookupTx ow.base sid tid with
          | none => simp [hl] at hExec
          | some st =>
              rcases st with ⟨s, t⟩
              obtain ⟨hs, ht, hstore⟩ := find_lookupTx hl
              simp only [hl, Option.bind_eq_bind, Option.bind_some] at hExec
              by_cases hdis : t.phase != .active || t.snapshot.isSome
              · simp [hdis] at hExec
              · simp only [hdis, Bool.false_eq_true, ↓reduceIte, Option.map_some, Option.some.injEq,
                  Prod.mk.injEq] at hExec
                rcases hExec with ⟨rfl, _⟩
                have hnone : t.snapshot = none := by
                  cases hsn : t.snapshot with
                  | none => rfl
                  | some _ => simp [hsn] at hdis
                have htxOld := inv.txs tid t ht
                obtain ⟨hlog0, hwr0, hgv0, _⟩ := htxOld.noSnap hnone
                have hstOld := inv.stores sid s hs
                obtain ⟨ids, hids, hlen, hnd, hlt⟩ := hstOld.ids
                constructor
                · intro sid' s' hs'
                  exact inv.stores sid' s' hs'
                · intro tid' t' ht'
                  by_cases heq : tid' = tid
                  · subst heq
                    rw [find_set_self] at ht'
                    cases ht'
                    refine ⟨by rw [hstore]; simp [hs], (fun h => by cases h), ?_⟩
                    intro snap hsnap
                    cases hsnap
                    refine ⟨headFrameId ow sid, find_set_self _ _ _, ?_, ?_, ?_, ?_⟩
                    · intro s' hs'
                      rw [hstore, hs] at hs'
                      cases hs'
                      cases hhist : s.history with
                      | nil =>
                          have hhd := hstOld.headFirst
                          rw [hhist] at hhd; cases hhd
                      | cons f fs =>
                          cases hidsCons : ids with
                          | nil => rw [hhist, hidsCons] at hlen; simp at hlen
                          | cons fid fids =>
                              have hhd : f = s.head := by
                                have h1 := hstOld.headFirst
                                rw [hhist] at h1
                                exact Option.some.inj h1
                              have hheadId : headFrameId ow sid = fid := by
                                simp [headFrameId, storeFrameIds, hids, hidsCons]
                              rw [hheadId]
                              refine ⟨hlt fid (hidsCons ▸ List.mem_cons_self), ?_⟩
                              rw [hstore, hids, Option.getD_some, hidsCons]
                              intro p hp hpid
                              rcases List.mem_cons.mp hp with rfl | htail
                              · exact hhd
                              · have hmem : p.2 ∈ fids := (List.of_mem_zip htail).2
                                rw [hpid] at hmem
                                have hnd' := hnd
                                rw [hidsCons, List.nodup_cons] at hnd'
                                exact (hnd'.1 hmem).elim
                    · intro m hm; rw [hgv0] at hm; simp [Kv.Model.find] at hm
                    · intro op hop; rw [hlog0] at hop; cases hop
                    · rw [hlog0, hwr0]; rfl
                  · rw [find_set_ne ow.base.txs _ heq] at ht'
                    have old := inv.txs tid' t' ht'
                    refine ⟨old.storeExists, ?_, ?_⟩
                    · intro hno
                      obtain ⟨h1, h2, h3, h4⟩ := old.noSnap hno
                      exact ⟨h1, h2, h3, by rw [find_set_ne ow.snapIds _ heq]; exact h4⟩
                    · intro snap hsnap
                      obtain ⟨snapId, hsid, hmatch, hdata, hlog, hser⟩ := old.withSnap snap hsnap
                      exact ⟨snapId, by rw [find_set_ne ow.snapIds _ heq]; exact hsid,
                        hmatch, hdata, hlog, hser⟩
      | acquire sid tid m =>
          simp only [opaqueExecute] at hExec
          cases hl : lookupTx ow.base sid tid with
          | none => simp [hl] at hExec
          | some st =>
              rcases st with ⟨s, t⟩
              obtain ⟨hs, ht, hstore⟩ := find_lookupTx hl
              simp only [hl, Option.bind_eq_bind, Option.bind_some] at hExec
              cases hsn : t.snapshot with
              | none => simp [hsn] at hExec
              | some snap =>
                  simp only [hsn, Option.bind_some] at hExec
                  by_cases hdis :
                      t.phase != .active
                      || (find t.globalViews m).isSome
                      || !t.normal.log.all (fun op => op.map != m)
                  · simp [hdis] at hExec
                  · simp only [hdis, Bool.false_eq_true, ↓reduceIte] at hExec
                    by_cases hav : opaqueAvailable ow sid tid s snap m
                    · simp only [hav, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hExec
                      rcases hExec with ⟨rfl, _⟩
                      have hsa : snapshotAvailable ow sid tid s snap = true :=
                        (Bool.and_eq_true _ _).mp hav |>.1
                      have htxOld := inv.txs tid t ht
                      obtain ⟨snapId, hsid, hmatch, hdata, hlog, hser⟩ := htxOld.withSnap snap hsn
                      have hstOld := inv.stores sid s hs
                      obtain ⟨ids, hids, hlen, hnd, hlt⟩ := hstOld.ids
                      -- Show `atCut s snap.current.version = snap.current` via `snapshotAvailable`.
                      have hatCut : atCut s snap.current.version = snap.current := by
                        unfold snapshotAvailable at hsa
                        rw [hsid] at hsa
                        cases hci
                              : atCutWithId s.history (storeFrameIds ow sid)
                                  snap.current.version with
                        | none => simp [hci] at hsa
                        | some pf =>
                            rcases pf with ⟨f, fid⟩
                            simp only [hci, Bool.and_eq_true, beq_iff_eq] at hsa
                            have hmem := atCutWithId_mem hci
                            have hfeq : f = snap.current :=
                              (hmatch s (hstore ▸ hs)).2 (f, fid) (hstore ▸ hmem) hsa.2
                            have hfst := atCutWithId_fst s.history (storeFrameIds ow sid)
                              snap.current.version (by rw [storeFrameIds_of_find hids]; exact hlen)
                            rw [hci] at hfst
                            unfold atCut
                            rw [← hfst]
                            simpa using hfeq
                      have hcapImg : image (captureGlobal s snap m).current.data m = image snap.current.data m := by
                        have hcur : (captureGlobal s snap m).current = captureLocal s snap m := by
                          unfold captureGlobal
                          by_cases hb : (find (captureLocal s snap m).births m).isNone <;> simp [hb]
                        rw [hcur]
                        unfold captureLocal
                        rw [hatCut]
                        by_cases hb : (find snap.current.births m).isSome
                        · simp [hb]
                        · simp only [hb, Bool.false_eq_true, ↓reduceIte]
                          have hnone : (find snap.current.births m).isNone = true := by
                            cases hf : find snap.current.births m <;> simp [hf] at hb ⊢
                          have hmemSnap : snap.current ∈ s.history := by
                            unfold snapshotAvailable at hsa
                            rw [hsid] at hsa
                            cases hci
                                  : atCutWithId s.history (storeFrameIds ow sid)
                                      snap.current.version with
                            | none => simp [hci] at hsa
                            | some pf =>
                                rcases pf with ⟨f, fid⟩
                                simp only [hci, Bool.and_eq_true, beq_iff_eq] at hsa
                                have hmem := atCutWithId_mem hci
                                have hfeq := (hmatch s (hstore ▸ hs)).2 (f, fid) (hstore ▸ hmem) hsa.2
                                exact hfeq ▸ (List.of_mem_zip hmem).1
                          exact (hstOld.unbornEmpty snap.current hmemSnap m hnone).symm
                      constructor
                      · intro sid' s' hs'
                        exact inv.stores sid' s' hs'
                      · intro tid' t' ht'
                        by_cases heq : tid' = tid
                        · subst heq
                          rw [find_set_self] at ht'
                          cases ht'
                          refine ⟨htxOld.storeExists, (fun h => by cases h), ?_⟩
                          intro snap' hsnap'
                          cases hsnap'
                          refine ⟨snapId, hsid, hmatch, ?_, ?_, hser⟩
                          · intro m' hm'
                            by_cases hmm : m' = m
                            · subst hmm
                              rw [image_pinData_self]
                              exact hcapImg
                            · rw [image_pinData_ne _ _ hmm]
                              rw [find_set_ne t.globalViews _ hmm] at hm'
                              exact hdata m' hm'
                          · intro op hop
                            by_cases hmm : op.map = m
                            · rw [hmm, find_set_self]; rfl
                            · rw [find_set_ne t.globalViews _ hmm]; exact hlog op hop
                        · rw [find_set_ne ow.base.txs _ heq] at ht'
                          exact inv.txs tid' t' ht'
                    · simp only [hav, Bool.false_eq_true, ↓reduceIte, Option.some.injEq,
                        Prod.mk.injEq] at hExec
                      rcases hExec with ⟨rfl, _⟩
                      constructor
                      · intro sid' s' hs'
                        exact inv.stores sid' s' hs'
                      · intro tid' t' ht'
                        by_cases heq : tid' = tid
                        · subst heq
                          rw [find_set_self] at ht'
                          cases ht'
                          have old := inv.txs tid' t ht
                          exact ⟨old.storeExists, (fun h => by cases h),
                            fun snap' hsnap' => by cases hsnap'; exact old.withSnap snap hsn⟩
                        · rw [find_set_ne ow.base.txs _ heq] at ht'
                          exact inv.txs tid' t' ht'
      | operation sid tid op =>
          simp only [opaqueExecute, execute] at hExec
          cases hl : lookupTx ow.base sid tid with
          | none => simp [hl] at hExec
          | some st =>
              rcases st with ⟨s, t⟩
              obtain ⟨hs, ht, hstore⟩ := find_lookupTx hl
              simp only [hl, Option.bind_eq_bind, Option.bind_some] at hExec
              by_cases hdis :
                t.phase != .active
                || t.snapshot.isNone
                || (find t.globalViews op.map).isNone
              · simp [hdis] at hExec
              · simp only [hdis, Bool.false_eq_true, ↓reduceIte, Option.map_some, Option.some.injEq,
                  Prod.mk.injEq] at hExec
                rcases hExec with ⟨rfl, _⟩
                have hsnSome : t.snapshot.isSome := by
                  cases hsn : t.snapshot <;> simp [hsn] at hdis ⊢
                cases hsn : t.snapshot with
                | none => simp [hsn] at hsnSome
                | some snap =>
                    have hmapSome : (find t.globalViews op.map).isSome := by
                      cases hgv : find t.globalViews op.map <;> simp [hgv] at hdis ⊢
                    have old := inv.txs tid t ht
                    obtain ⟨snapId, hsid, hmatch, hdata, hlog, hser⟩ :=
                      old.withSnap snap hsn
                    obtain ⟨heSnap, heGV, heData, heStore, heLog, heSer⟩ :=
                      executeOperation_preserves_opaque t op snap.current.data
                        (hdata op.map hmapSome) hser hlog hmapSome
                    constructor
                    · intro sid' s' hs'
                      exact inv.stores sid' s' hs'
                    · intro tid' t' ht'
                      by_cases heq : tid' = tid
                      · subst heq
                        rw [find_set_self] at ht'
                        cases ht'
                        refine ⟨by rw [heStore]; exact old.storeExists, ?_, ?_⟩
                        · intro hno; rw [heSnap, hsn] at hno; cases hno
                        · intro snap' hsnap'
                          rw [heSnap, hsn] at hsnap'
                          cases hsnap'
                          refine ⟨snapId, hsid, ?_, ?_, ?_, heSer⟩
                          · rw [heStore]; exact hmatch
                          · rw [heGV, heData]; exact hdata
                          · rw [heGV]; exact heLog
                      · rw [find_set_ne ow.base.txs _ heq] at ht'
                        exact inv.txs tid' t' ht'
      | commitBegin sid tid =>
          simp only [opaqueExecute, execute] at hExec
          cases hl : lookupTx ow.base sid tid with
          | none => simp [hl] at hExec
          | some st =>
              rcases st with ⟨s, t⟩
              obtain ⟨hs, ht, hstore⟩ := find_lookupTx hl
              simp only [hl, Option.bind_eq_bind, Option.bind_some] at hExec
              by_cases hdis : t.phase != .active
              · simp [hdis] at hExec
              · simp only [hdis, Bool.false_eq_true, ↓reduceIte, Option.map_some, Option.some.injEq,
                  Prod.mk.injEq] at hExec
                rcases hExec with ⟨rfl, _⟩
                constructor
                · intro sid' s' hs'
                  exact inv.stores sid' s' hs'
                · intro tid' t' ht'
                  by_cases heq : tid' = tid
                  · subst heq
                    rw [find_set_self] at ht'
                    cases ht'
                    have old := inv.txs tid' t ht
                    exact ⟨old.storeExists, old.noSnap, old.withSnap⟩
                  · rw [find_set_ne ow.base.txs _ heq] at ht'
                    exact inv.txs tid' t' ht'
      | apply sid tid =>
          simp only [opaqueExecute] at hExec
          cases hfind : find ow.base.stores sid with
          | none => simp [hfind] at hExec
          | some s =>
              simp only [hfind, execute] at hExec
              cases hl : lookupTx ow.base sid tid with
              | none => simp [hl] at hExec
              | some st =>
                  rcases st with ⟨s0, t⟩
                  obtain ⟨hs0, ht, hstore⟩ := find_lookupTx hl
                  rw [hfind] at hs0; cases hs0
                  simp only [hl, Option.bind_eq_bind, Option.bind_some] at hExec
                  by_cases hdis : t.phase != .committing || t.normal.writes.isEmpty
                  · simp [hdis] at hExec
                  · simp only [hdis, Bool.false_eq_true, ↓reduceIte] at hExec
                    cases htry : tryApply s t with
                    | none => simp [htry] at hExec
                    | some nextStore =>
                        simp only [htry, Option.bind_some, Option.map_some, Option.some.injEq,
                          Prod.mk.injEq] at hExec
                        rcases hExec with ⟨rfl, _⟩
                        unfold tryApply at htry
                        by_cases hcan : canApply s t
                        · simp only [hcan, ↓reduceIte, Option.some.injEq] at htry
                          subst nextStore
                          have hstOld := inv.stores sid s hfind
                          obtain ⟨ids, hids, hlen, hnd, hlt⟩ := hstOld.ids
                          constructor
                          · intro sid' s' hs'
                            by_cases heq : sid' = sid
                            · subst heq
                              rw [find_set_self] at hs'
                              cases hs'
                              refine ⟨?_, rfl, ?_, ?_, ?_⟩
                              · exact History.succ (advance s t.normal.writes).head
                                  s.head.version s.history rfl
                                  ⟨
                                    t.normal.writes,
                                    by
                                      simp [advance, hstOld.headFirst]
                                  ⟩
                                  hstOld.historyShape
                              · exact Nat.le_trans hstOld.globalBound (Nat.le_succ _)
                              · intro f hf m hnone
                                rcases List.mem_cons.mp hf with rfl | htail
                                · exact advance_unborn_empty s t.normal.writes
                                    (fun m' h' => hstOld.unbornEmpty s.head
                                      (List.mem_of_head? hstOld.headFirst) m' h')
                                    m hnone
                                · exact hstOld.unbornEmpty f htail m hnone
                              · refine ⟨s.nextIdentity :: ids, ?_, ?_, ?_, ?_⟩
                                · rw [find_set_self, storeFrameIds_of_find hids]
                                · simp [advance, hlen]
                                · rw [List.nodup_cons]
                                  exact ⟨fun hmem => Nat.lt_irrefl _ (hlt _ hmem), hnd⟩
                                · intro fid hfid
                                  rcases List.mem_cons.mp hfid with rfl | hmem
                                  · simp [advance]
                                  · exact Nat.lt_trans (hlt fid hmem) (Nat.lt_succ_self _)
                            · rw [find_set_ne ow.base.stores _ heq] at hs'
                              have old := inv.stores sid' s' hs'
                              obtain ⟨ids', hids', hlen', hnd', hlt'⟩ := old.ids
                              exact ⟨old.historyShape, old.headFirst, old.globalBound, old.unbornEmpty,
                                ⟨ids', by rw [find_set_ne ow.frameIds _ heq]; exact hids',
                                  hlen', hnd', hlt'⟩⟩
                          · intro tid' t' ht'
                            have htxBase :
                                find ow.base.txs tid' = some (if tid' = tid then t else t') := by
                              by_cases heq : tid' = tid
                              · subst heq; simpa using ht
                              · rw [find_set_ne ow.base.txs _ heq] at ht'
                                simpa [heq] using ht'
                            have old :=
                              inv.txs tid' (if tid' = tid then t else t') htxBase
                            have ht'Eq :
                                t' = if tid' = tid
                                     then { t with phase := .applied (advance s t.normal.writes).head.version }
                                     else t' := by
                              by_cases heq : tid' = tid
                              · subst heq; rw [find_set_self] at ht'; cases ht'; simp
                              · simp [heq]
                            have hfields :
                                t'.store = (if tid' = tid then t else t').store
                                ∧ t'.snapshot = (if tid' = tid then t else t').snapshot
                                ∧ t'.normal = (if tid' = tid then t else t').normal
                                ∧ t'.globalViews = (if tid' = tid then t else t').globalViews
                                ∧ t'.data = (if tid' = tid then t else t').data := by
                              by_cases heq : tid' = tid
                              · rw [ht'Eq]; simp [heq]
                              · simp [heq]
                            refine ⟨?_, ?_, ?_⟩
                            · rw [hfields.1]
                              by_cases heq : (if tid' = tid then t else t').store = sid
                              · rw [heq, find_set_self]; rfl
                              · rw [find_set_ne ow.base.stores _ heq]; exact old.storeExists
                            · rw [hfields.2.1, hfields.2.2.1, hfields.2.2.2.1]
                              exact old.noSnap
                            · intro snap hsnap
                              rw [hfields.2.1] at hsnap
                              obtain ⟨snapId, hsid, hmatch, hdata, hlog, hser⟩ :=
                                old.withSnap snap hsnap
                              refine ⟨snapId, hsid, ?_, ?_, ?_, ?_⟩
                              · intro s' hs'
                                rw [hfields.1] at hs' ⊢
                                by_cases heq : (if tid' = tid then t else t').store = sid
                                · rw [heq, find_set_self] at hs'
                                  cases hs'
                                  obtain ⟨hsnapLt, hsnapMem⟩ := hmatch s (heq ▸ hfind)
                                  refine ⟨Nat.lt_trans hsnapLt (Nat.lt_succ_self _), ?_⟩
                                  rw [heq, find_set_self, Option.getD_some]
                                  intro p hp hpid
                                  simp only [advance, List.zip_cons_cons, List.mem_cons] at hp
                                  rcases hp with rfl | htail
                                  · exact (Nat.ne_of_lt hsnapLt hpid.symm).elim
                                  · exact hsnapMem p (heq ▸ htail) hpid
                                · rw [find_set_ne ow.base.stores _ heq] at hs'
                                  rw [find_set_ne ow.frameIds _ heq]
                                  exact hmatch s' hs'
                              · rw [hfields.2.2.2.1, hfields.2.2.2.2]; exact hdata
                              · rw [hfields.2.2.1, hfields.2.2.2.1]; exact hlog
                              · rw [hfields.2.2.1]; exact hser
                        · simp [hcan] at htry
      | commitResult sid tid outcome =>
          simp only [opaqueExecute, execute] at hExec
          cases hl : lookupTx ow.base sid tid with
          | none => simp [hl] at hExec
          | some st =>
              rcases st with ⟨s, t⟩
              obtain ⟨hs, ht, hstore⟩ := find_lookupTx hl
              simp only [hl, Option.bind_eq_bind, Option.bind_some] at hExec
              have hfin :
                  ow' = {
                    ow with
                      base := {
                        ow.base with
                          txs := Kv.Model.set ow.base.txs tid { t with phase := .finished }
                      }
                  } := by
                cases hph : t.phase with
                | active => simp [hph] at hExec
                | finished => simp [hph] at hExec
                | applied v =>
                    simp only [hph] at hExec
                    by_cases hc : outcome == Outcome.conflict
                    · simp [hc] at hExec
                    · simp only [hc, Bool.false_eq_true, ↓reduceIte,
                        Option.map_some, Option.some.injEq, Prod.mk.injEq] at hExec
                      exact hExec.1.symm
                | committing =>
                    simp only [hph] at hExec
                    by_cases hc : outcome == Outcome.success && (!t.normal.writes.isEmpty || t.unavailable)
                    · simp [hc] at hExec
                    · simp only [hc, Bool.false_eq_true, ↓reduceIte,
                        Option.map_some, Option.some.injEq, Prod.mk.injEq] at hExec
                      exact hExec.1.symm
              subst hfin
              constructor
              · intro sid' s' hs'
                exact inv.stores sid' s' hs'
              · intro tid' t' ht'
                by_cases heq : tid' = tid
                · subst heq
                  rw [find_set_self] at ht'
                  cases ht'
                  have old := inv.txs tid' t ht
                  exact ⟨old.storeExists, old.noSnap, old.withSnap⟩
                · rw [find_set_ne ow.base.txs _ heq] at ht'
                  exact inv.txs tid' t' ht'
      | compact sid v =>
          simp only [opaqueExecute, execute] at hExec
          cases hfind : find ow.base.stores sid with
          | none => simp [hfind] at hExec
          | some s =>
              simp only [hfind, Option.bind_eq_bind, Option.bind_some, Option.map_some, Option.some.injEq, Prod.mk.injEq] at hExec
              rcases hExec with ⟨rfl, _⟩
              have hstOld := inv.stores sid s hfind
              constructor
              · intro sid' s' hs'
                by_cases heq : sid' = sid
                · subst heq
                  rw [find_set_self] at hs'
                  cases hs'
                  refine ⟨?_, ?_, ?_, ?_, ?_⟩
                  · unfold compactStore; split <;> exact hstOld.historyShape
                  · unfold compactStore; split <;> exact hstOld.headFirst
                  · unfold compactStore; split
                    · rename_i hle
                      exact Nat.max_le.mpr ⟨hstOld.globalBound, hle⟩
                    · exact hstOld.globalBound
                  · unfold compactStore; split <;> exact hstOld.unbornEmpty
                  · unfold compactStore; split <;> exact hstOld.ids
                · rw [find_set_ne ow.base.stores _ heq] at hs'
                  exact inv.stores sid' s' hs'
              · intro tid t ht
                have old := inv.txs tid t ht
                refine ⟨?_, old.noSnap, ?_⟩
                · by_cases heq : t.store = sid
                  · rw [heq, find_set_self]; rfl
                  · rw [find_set_ne ow.base.stores _ heq]; exact old.storeExists
                · intro snap hsnap
                  obtain ⟨snapId, hsid, hmatch, hdata, hlog, hser⟩ := old.withSnap snap hsnap
                  refine ⟨snapId, hsid, ?_, hdata, hlog, hser⟩
                  intro s' hs'
                  by_cases heq : t.store = sid
                  · rw [heq, find_set_self] at hs'
                    cases hs'
                    have heqFields : (compactStore s v).history = s.history
                        ∧ (compactStore s v).nextIdentity = s.nextIdentity := by
                      unfold compactStore; split <;> exact ⟨rfl, rfl⟩
                    rw [heqFields.1, heqFields.2]
                    exact hmatch s (heq ▸ hfind)
                  · rw [find_set_ne ow.base.stores _ heq] at hs'
                    exact hmatch s' hs'
      | rollback sid requested term =>
          simp only [opaqueExecute] at hExec
          cases hfind : find ow.base.stores sid with
          | none => simp [hfind] at hExec
          | some s =>
              simp only [hfind, execute, Option.bind_eq_bind, Option.bind_some] at hExec
              by_cases hltG : requested < s.global
              · simp only [hltG, ↓reduceIte, Option.map_some, Option.some.injEq, Prod.mk.injEq] at hExec
                rcases hExec with ⟨rfl, _⟩
                have hstOld := inv.stores sid s hfind
                obtain ⟨ids, hids, hlen, hnd, hlt⟩ := hstOld.ids
                constructor
                · intro sid' s' hs'
                  by_cases heq : sid' = sid
                  · subst heq
                    rw [hfind] at hs'; cases hs'
                    exact ⟨hstOld.historyShape, hstOld.headFirst, hstOld.globalBound,
                      hstOld.unbornEmpty,
                      ⟨ids, by rw [find_set_self, storeFrameIds_of_find hids], hlen, hnd, hlt⟩⟩
                  · have old := inv.stores sid' s' hs'
                    obtain ⟨ids', hids', hlen', hnd', hlt'⟩ := old.ids
                    exact ⟨old.historyShape, old.headFirst, old.globalBound, old.unbornEmpty,
                      ⟨ids', by rw [find_set_ne ow.frameIds _ heq]; exact hids', hlen', hnd', hlt'⟩⟩
                · intro tid t ht
                  have old := inv.txs tid t ht
                  refine ⟨old.storeExists, old.noSnap, ?_⟩
                  intro snap hsnap
                  obtain ⟨snapId, hsid, hmatch, hdata, hlog, hser⟩ := old.withSnap snap hsnap
                  refine ⟨snapId, hsid, ?_, hdata, hlog, hser⟩
                  intro s' hs'
                  by_cases heq : t.store = sid
                  · rw [heq, find_set_self, Option.getD_some]
                    exact heq ▸ hmatch s' hs'
                  · rw [find_set_ne ow.frameIds _ heq]
                    exact hmatch s' hs'
              · simp only [hltG, ↓reduceIte] at hExec
                by_cases hltT : term < s.term
                · simp [hltT] at hExec
                · simp only [hltT, ↓reduceIte, Option.map_some, Option.some.injEq,
                    Prod.mk.injEq] at hExec
                  rcases hExec with ⟨rfl, _⟩
                  have hstOld := inv.stores sid s hfind
                  obtain ⟨ids, hids, hlen, hnd, hlt⟩ := hstOld.ids
                  let cut := rollbackCut s requested
                  have hcutLe : cut ≤ s.head.version := by
                    dsimp only [cut, rollbackCut]
                    exact Nat.max_le.mpr ⟨hstOld.globalBound, Nat.min_le_left _ _⟩
                  have hcutGe : s.global ≤ cut := by
                    dsimp only [cut, rollbackCut]
                    exact Nat.le_max_left _ _
                  have hdropHist :
                      s.history.dropWhile (fun f => decide (f.version > requested))
                      = s.history.dropWhile (fun f => decide (f.version > cut)) := by
                    have hbound : ∀ f ∈ s.history, f.version ≤ s.head.version := by
                      have hgen : ∀ fs n, History fs n → ∀ f ∈ fs, f.version ≤ n := by
                        intro fs n sh
                        induction sh with
                        | zero =>
                            intro f hf; rw [List.mem_singleton.mp hf]; exact Nat.le_refl 0
                        | succ f m fs hfv _ _ ih =>
                            intro g hg
                            rcases List.mem_cons.mp hg with rfl | htail
                            · rw [hfv]; exact Nat.le_refl _
                            · exact Nat.le_trans (ih g htail) (Nat.le_succ _)
                      exact hgen s.history s.head.version hstOld.historyShape
                    have hagree : ∀ f ∈ s.history,
                        decide (f.version > requested) = decide (f.version > cut) := by
                      intro f hf
                      have hle := hbound f hf
                      dsimp only [cut, rollbackCut]
                      by_cases hgt : f.version > requested <;> simp <;> omega
                    have hdrop_eq : ∀ (fs : List Frame),
                        (∀ f ∈ fs, decide (f.version > requested) = decide (f.version > cut))
                        → fs.dropWhile (fun f => decide (f.version > requested))
                          = fs.dropWhile (fun f => decide (f.version > cut)) := by
                      intro fs
                      induction fs with
                      | nil => intro _; rfl
                      | cons f fs ih =>
                          intro hag
                          simp only [List.dropWhile_cons, hag f List.mem_cons_self]
                          cases decide (f.version > cut)
                          · rfl
                          · exact ih (fun g hg => hag g (List.mem_cons_of_mem _ hg))
                    exact hdrop_eq s.history hagree
                  have hdropSpec := history_dropWhile_spec hstOld.historyShape cut hcutLe
                  have hfiltEq :
                      s.history.filter (fun f => decide (f.version ≤ cut))
                      = s.history.dropWhile (fun f => decide (f.version > requested)) := by
                    rw [history_filter_eq_dropWhile hstOld.historyShape cut, hdropHist]
                  have hkept : (s.history.dropWhile fun f => decide (f.version > requested))
                      = (rollbackStore s requested term).history := by
                    unfold rollbackStore
                    exact hfiltEq.symm
                  have hheadFirst : (rollbackStore s requested term).history.head?
                      = some (rollbackStore s requested term).head := by
                    unfold rollbackStore atCut
                    dsimp only
                    rw [List.head?_filter]
                    obtain ⟨f, hf, _⟩ := history_atCut_spec hstOld.historyShape cut hcutLe
                    rw [hf]; rfl
                  have hheadVer : (rollbackStore s requested term).head.version = cut := by
                    have h1 := hdropSpec.2.2
                    rw [← hdropHist, hkept, hheadFirst, Option.getD_some] at h1
                    exact h1
                  constructor
                  · intro sid' s' hs'
                    by_cases heq : sid' = sid
                    · subst heq
                      rw [find_set_self] at hs'
                      cases hs'
                      refine ⟨?_, hheadFirst, ?_, ?_, ?_⟩
                      · rw [hheadVer, ← hkept, hdropHist]; exact hdropSpec.1
                      · rw [hheadVer]; exact hcutGe
                      · intro f hf m hnone
                        rw [← hkept] at hf
                        exact hstOld.unbornEmpty f (dropWhile_mem hf) m hnone
                      · refine ⟨rollbackFrameIds s.history ids requested, ?_, ?_, ?_, ?_⟩
                        · rw [find_set_self, storeFrameIds_of_find hids]
                        · unfold rollbackFrameIds
                          rw [← hkept]
                          exact zip_dropWhile_length (fun f => decide (f.version > requested)) s.history ids hlen
                        · unfold rollbackFrameIds
                          exact dropWhile_map_snd_nodup (fun f => decide (f.version > requested)) s.history ids hlen hnd
                        · intro fid hfid
                          unfold rollbackFrameIds at hfid
                          exact hlt fid (dropWhile_map_snd_mem (p := fun f => decide (f.version > requested)) hlen hfid)
                    · rw [find_set_ne ow.base.stores _ heq] at hs'
                      have old := inv.stores sid' s' hs'
                      obtain ⟨ids', hids', hlen', hnd', hlt'⟩ := old.ids
                      exact ⟨old.historyShape, old.headFirst, old.globalBound, old.unbornEmpty,
                        ⟨ids', by rw [find_set_ne ow.frameIds _ heq]; exact hids', hlen', hnd', hlt'⟩⟩
                  · intro tid t ht
                    have old := inv.txs tid t ht
                    refine ⟨?_, old.noSnap, ?_⟩
                    · by_cases heq : t.store = sid
                      · rw [heq, find_set_self]; rfl
                      · rw [find_set_ne ow.base.stores _ heq]; exact old.storeExists
                    · intro snap hsnap
                      obtain ⟨snapId, hsid, hmatch, hdata, hlog, hser⟩ := old.withSnap snap hsnap
                      refine ⟨snapId, hsid, ?_, hdata, hlog, hser⟩
                      intro s' hs'
                      by_cases heq : t.store = sid
                      · rw [heq, find_set_self] at hs'
                        cases hs'
                        obtain ⟨hsnapLt, hsnapMem⟩ := hmatch s (heq ▸ hfind)
                        have hnextId : (rollbackStore s requested term).nextIdentity = s.nextIdentity := rfl
                        refine ⟨hnextId ▸ hsnapLt, ?_⟩
                        rw [heq, find_set_self, Option.getD_some, storeFrameIds_of_find hids, ← hkept]
                        intro p hp hpid
                        unfold rollbackFrameIds at hp
                        rw [zip_dropWhile_zip (fun f => decide (f.version > requested)) s.history ids hlen] at hp
                        have hpOrig : p ∈ s.history.zip ((find ow.frameIds t.store).getD [0]) := by
                          rw [heq, hids, Option.getD_some]
                          exact dropWhile_mem hp
                        exact hsnapMem p hpOrig hpid
                      · rw [find_set_ne ow.base.stores _ heq] at hs'
                        rw [find_set_ne ow.frameIds _ heq]
                        exact hmatch s' hs'

/-- Every state reachable in `opaqueTransitionSystem` satisfies `OpaqueInvariant`. -/
theorem opaque_reachable_invariant (ow : OpaqueState)
    (h : opaqueTransitionSystem.Reachable ow)
    : OpaqueInvariant ow := by
  have aux : ∀ {s : opaqueTransitionSystem.State},
      opaqueTransitionSystem.Reachable s → OpaqueInvariant s := by
    intro s hs
    induction hs with
    | initial h0 =>
        subst h0; exact opaque_init_invariant
    | step _ hstep ih =>
        exact opaque_step_preserves_invariant ih hstep
  exact aux h

/-- All opaque-model-reachable stores have complete publication histories and valid global cuts. -/
theorem opaque_reachable_store_invariants (ow : OpaqueState) (sid : Nat) (s : Store)
    (h : opaqueTransitionSystem.Reachable ow) (hs : find ow.base.stores sid = some s)
    : History s.history s.head.version
      ∧ s.history.head? = some s.head
      ∧ s.global ≤ s.head.version
      ∧ (atCut s s.global).version = s.global := by
  have inv := (opaque_reachable_invariant ow h).stores sid s hs
  obtain ⟨f, hf, hfv⟩ := history_atCut_spec inv.historyShape s.global inv.globalBound
  exact ⟨inv.historyShape, inv.headFirst, inv.globalBound, by simp [atCut, hf, hfv]⟩

/-- Every live attempt in any reachable state of `opaqueTransitionSystem` satisfies
`Kv.Properties.OpaqueView`. -/
theorem opaque_reachable_opaque_view (ow : OpaqueState)
    (h : opaqueTransitionSystem.Reachable ow)
    (tid : Nat) (t : Tx) (ht : find ow.base.txs tid = some t)
    : OpaqueView t := by
  have inv := (opaque_reachable_invariant ow h).txs tid t ht
  unfold OpaqueView
  cases hsn : t.snapshot with
  | none =>
      obtain ⟨hlog, hwr, _, _⟩ := inv.noSnap hsn
      exact ⟨hlog, hwr⟩
  | some snap =>
      obtain ⟨_, _, _, _, _, hser⟩ := inv.withSnap snap hsn
      exact hser

/-- Every execution of the opaque KV model satisfies `OpaqueView` for every live attempt
at every prefix — replacing `Kv.Properties.transaction_view_opacity_counterexample` with
a universal theorem. -/
theorem opaque_model_opaque_execution (inputs : List Action)
    : OpaqueModelExecution {} inputs := by
  intro n ow hrun tid t ht
  have hreach : ∀ {start dest : opaqueTransitionSystem.State} {acts : List opaqueTransitionSystem.Action},
      opaqueTransitionSystem.Reachable start
      → CCF.Execution.Run opaqueTransitionSystem start acts dest
      → opaqueTransitionSystem.Reachable dest := by
    intro start dest acts h0 hr
    induction hr with
    | nil _ => exact h0
    | cons hstep _ ih => exact ih (.step h0 hstep)
  exact opaque_reachable_opaque_view ow
    (hreach (CCF.TransitionSystem.Reachable.initial rfl) hrun) tid t ht

end KvRust
